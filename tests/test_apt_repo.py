"""Tools/apt-repo.sh builds a repository apt accepts, signs it only with the configured key, and uploads
it in an order where an apt reading at any moment finds every file its InRelease names.

Every test runs on throwaway material: two ed25519 keys made in a temp GnuPG home (deleted afterwards),
dummy `Architecture: all` packages, a working tree in tmp_path, and — for upload — a local directory as the
rclone remote. The real-apt tests serve the tree on a loopback port with `python3 -m http.server` and run
apt-get as this user with its own APT_CONFIG (Dir = a temp root): this machine's /etc/apt and apt state are
never read or written. Skipped where the tools are missing, as the packaging tests are."""
import os
import shutil
import socket
import subprocess
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from hashlib import sha256
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "apt-repo.sh"
NEEDS = ("apt-ftparchive", "gpg", "gpgv", "dpkg-deb", "xz", "flock")
pytestmark = pytest.mark.skipif(not all(shutil.which(t) for t in NEEDS),
                                reason="needs " + ", ".join(NEEDS))
ARCHES = ("all", "amd64", "arm64")
SUITES = ("stable", "testing")


# --- throwaway keys and packages ---------------------------------------------------------------------
def _gpg(home, *args, **kw):
    return subprocess.run(["gpg", "--homedir", str(home), "--batch", "--quiet", *args], check=True,
                          capture_output=True, **kw)


def _new_key(home, name):
    _gpg(home, "--passphrase", "", "--quick-generate-key", f"{name} <{name}@example.org>", "ed25519", "cert", "1y")
    rows = _gpg(home, "--with-colons", "--list-keys", f"{name}@example.org", text=True).stdout
    fpr = next(r.split(":")[9] for r in rows.splitlines() if r.startswith("fpr:"))
    _gpg(home, "--passphrase", "", "--quick-add-key", fpr, "ed25519", "sign", "1y")
    return fpr


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    """Two keys, A (the repository's) and B (any other). Separate homes hold one secret each, so a run can be
    given a keyring that cannot sign with A."""
    base = tmp_path_factory.mktemp("keys")
    out = {}
    for name in ("a", "b"):
        home = base / f"gnupg-{name}"
        home.mkdir(mode=0o700)
        fpr = _new_key(home, name)
        pub = base / f"{name}.gpg"
        pub.write_bytes(_gpg(home, "--export", fpr).stdout)
        out[name] = {"home": home, "fpr": fpr, "pub": pub}
    yield out
    for k in out.values():
        subprocess.run(["gpgconf", "--homedir", str(k["home"]), "--kill", "all"], capture_output=True)
    shutil.rmtree(base, ignore_errors=True)


def make_deb(dirpath, pkg, ver, arch="all", extra=""):
    build = dirpath / f"build-{pkg}-{ver}-{arch}{len(extra)}"
    (build / "DEBIAN").mkdir(parents=True)
    (build / "DEBIAN" / "control").write_text(
        f"Package: {pkg}\nVersion: {ver}\nArchitecture: {arch}\nMaintainer: T <t@example.org>\n"
        f"Description: test package{extra}\n")
    out = dirpath / f"{pkg}_{ver}_{arch}.deb"
    subprocess.run(["dpkg-deb", "--root-owner-group", "-b", str(build), str(out)], check=True, capture_output=True)
    shutil.rmtree(build)
    return out


class Repo:
    """One working tree, the script's environment, and the .debs given to it (with their SHA256SUMS)."""

    def __init__(self, tmp, keys, name="repo", remote=None, path_prefix=None):
        self.tmp, self.keys = tmp, keys
        self.dir = tmp / name
        self.debs = tmp / f"{name}-debs"
        self.debs.mkdir(exist_ok=True)
        self.env = {
            "PATH": f"{path_prefix + ':' if path_prefix else ''}/usr/bin:/bin",
            "HOME": str(tmp / "home"), "TMPDIR": str(tmp),
            "GNUPGHOME": str(keys["a"]["home"]),
            "SWIRLGATE_APT_CONFIG": str(tmp / "no-such-config"),
            "SWIRLGATE_APT_KEY": keys["a"]["fpr"],
            "SWIRLGATE_APT_PUBKEY": str(keys["a"]["pub"]),
            "SWIRLGATE_APT_DIR": str(self.dir),
            "SWIRLGATE_APT_HOST": "",
            "SWIRLGATE_APT_REMOTE": remote or "",
        }
        (tmp / "home").mkdir(exist_ok=True)

    @property
    def tree(self):
        return self.dir / "tree"

    def run(self, *args, check=True, **env):
        r = subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True,
                           env={**self.env, **env})
        if check:
            assert r.returncode == 0, r.stdout + r.stderr
        return r

    def deb(self, pkg, ver, **kw):
        return make_deb(self.debs, pkg, ver, **kw)

    def add(self, suite, *pkgvers, check=True, **env):
        files = [self.deb(p, v) if not (self.debs / f"{p}_{v}_all.deb").exists() else self.debs / f"{p}_{v}_all.deb"
                 for p, v in pkgvers]
        self.run("sums", *map(str, files))
        return self.run("add", suite, *map(str, files), check=check, **env)

    def listed(self, suite, arch="all"):
        text = (self.tree / f"dists/{suite}/main/binary-{arch}/Packages").read_text()
        rows, cur = [], {}
        for line in text.splitlines() + [""]:
            if not line:
                if cur:
                    rows.append((cur["Package"], cur["Version"], cur["Filename"]))
                cur = {}
            elif ": " in line:
                k, v = line.split(": ", 1)
                cur[k] = v
        return rows

    def versions(self, suite, pkg):
        return [v for p, v, _ in self.listed(suite) if p == pkg]


def release(path):
    fields, sums, in_sha = {}, [], False
    for line in Path(path).read_text().splitlines():
        if line == "SHA256:":
            in_sha = True
        elif in_sha and line.startswith(" "):
            s, size, name = line.split()
            sums.append((s, int(size), name))
        else:
            in_sha = False
            k, v = line.split(": ", 1)
            fields[k] = v
    return fields, sums


def gpgv_ok(pub, *files):
    return subprocess.run(["gpgv", "--keyring", str(pub), *map(str, files)], capture_output=True).returncode == 0


def snapshot(root):
    return {str(p.relative_to(root)): sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file()}


# --- the tree --------------------------------------------------------------------------------------
def test_release_fields_signature_and_by_hash(tmp_path, keys):
    r = Repo(tmp_path, keys)
    r.add("testing", ("foo", "1.0"), ("bar", "1.0"))
    for suite in SUITES:
        d = r.tree / "dists" / suite
        fields, sums = release(d / "Release")
        assert {k: fields[k] for k in ("Origin", "Label", "Suite", "Codename", "Components", "Architectures",
                                       "Acquire-By-Hash")} == {
            "Origin": "Swirlgate", "Label": "Swirlgate", "Suite": suite, "Codename": suite, "Components": "main",
            "Architectures": "all amd64 arm64", "Acquire-By-Hash": "yes"}
        date, until = parsedate_to_datetime(fields["Date"]), parsedate_to_datetime(fields["Valid-Until"])
        assert until - date == timedelta(days=30)
        assert abs(datetime.now(timezone.utc) - date) < timedelta(minutes=5)
        assert fields["Date"].endswith(" UTC") and "MD5Sum" not in fields and "SHA1" not in fields
        assert sorted(n for _, _, n in sums) == sorted(f"main/binary-{a}/{f}" for a in ARCHES
                                                       for f in ("Packages", "Packages.xz"))
        assert not list(d.rglob("*.gz"))
        for s, size, name in sums:
            plain = d / name
            byhash = plain.parent / "by-hash" / "SHA256" / s
            for f in (plain, byhash):
                assert sha256(f.read_bytes()).hexdigest() == s and f.stat().st_size == size, f
        # the signed text is exactly Release; it verifies against A and not against B
        assert gpgv_ok(keys["a"]["pub"], d / "InRelease")
        assert gpgv_ok(keys["a"]["pub"], d / "Release.gpg", d / "Release")
        assert not gpgv_ok(keys["b"]["pub"], d / "InRelease")
        assert not gpgv_ok(keys["b"]["pub"], d / "Release.gpg", d / "Release")
        signed = subprocess.run(["gpgv", "--keyring", str(keys["a"]["pub"]), "--output", "-", str(d / "InRelease")],
                                capture_output=True, check=True).stdout
        assert signed == (d / "Release").read_bytes()
        # one stanza list for all three arches
        assert len({(d / f"main/binary-{a}/Packages").read_bytes() for a in ARCHES}) == 1
    assert r.versions("testing", "foo") == ["1.0"] and r.listed("stable") == []
    assert (r.tree / "swirlgate.gpg").read_bytes() == keys["a"]["pub"].read_bytes()
    assert (r.tree / "pool/main/f/foo/foo_1.0_all.deb").is_file()
    v = r.run("verify", "local")
    assert "all checks passed" in v.stdout


def test_promotion_shares_the_pool_and_keeps_the_newest_three(tmp_path, keys):
    r = Repo(tmp_path, keys)
    r.add("testing", ("foo", "1.0"), ("bar", "1.0"))
    r.run("promote", "1.0")
    assert r.versions("stable", "foo") == ["1.0"] == r.versions("stable", "bar")
    # a candidate goes to testing only; testing lists it beside the release
    r.add("testing", ("foo", "1.1~rc1"))
    assert r.versions("testing", "foo") == ["1.1~rc1", "1.0"] and r.versions("stable", "foo") == ["1.0"]
    refused = r.run("promote", "1.1~rc1", check=False)
    assert refused.returncode != 0 and "release candidate" in refused.stderr
    # the release is its own file, added to testing, then the same file to stable
    r.add("testing", ("foo", "1.1"))
    assert r.versions("testing", "foo") == ["1.1", "1.1~rc1", "1.0"]
    r.run("promote", "1.1")
    assert r.versions("stable", "foo") == ["1.1", "1.0"]
    assert r.versions("testing", "foo") == ["1.1", "1.0"]            # the rc older than stable's newest is gone
    same = {f for p, v, f in r.listed("stable") if (p, v) == ("foo", "1.1")}
    assert same == {f for p, v, f in r.listed("testing") if (p, v) == ("foo", "1.1")}
    assert len(list((r.tree / "pool/main/f/foo").glob("foo_1.1_all.deb"))) == 1
    for v in ("1.2", "1.3"):
        r.add("testing", ("foo", v))
        r.run("promote", v)
    assert r.versions("stable", "foo") == ["1.3", "1.2", "1.1"]
    assert r.versions("testing", "foo") == ["1.3", "1.2", "1.1"]
    assert r.versions("stable", "bar") == ["1.0"]
    # the pool keeps every file; only the indexes drop old versions
    assert sorted(p.name for p in (r.tree / "pool/main/f/foo").iterdir()) == [
        "foo_1.0_all.deb", "foo_1.1_all.deb", "foo_1.1~rc1_all.deb", "foo_1.2_all.deb", "foo_1.3_all.deb"]
    # candidates newer than stable: at most three, beside the three releases
    for n in range(1, 5):
        r.add("testing", ("foo", f"1.4~rc{n}"))
    assert r.versions("testing", "foo") == ["1.4~rc4", "1.4~rc3", "1.4~rc2", "1.3", "1.2", "1.1"]
    assert "all checks passed" in r.run("verify", "local").stdout


def test_add_refusals(tmp_path, keys):
    r = Repo(tmp_path, keys)
    r.add("testing", ("foo", "1.0"))
    before = snapshot(r.tree)

    def refused(*args, why):
        res = r.run(*args, check=False)
        assert res.returncode != 0 and why in res.stderr, res.stderr
        assert snapshot(r.tree) == before

    # stable takes no candidate, and only a file testing already lists
    rc = r.deb("foo", "2.0~rc1")
    r.run("sums", str(rc))
    refused("add", "stable", str(rc), why="release candidate")
    new = r.deb("foo", "2.0")
    r.run("sums", str(new))
    refused("add", "stable", str(new), why="add it to testing first")
    # a version is never rebuilt
    other = tmp_path / "other"
    other.mkdir()
    rebuilt = make_deb(other, "foo", "1.0", extra=" rebuilt")
    r.run("sums", str(rebuilt))
    refused("add", "testing", str(rebuilt), why="other bytes")
    # what came from the build machine must match its SHA256SUMS, and be listed there
    bad = r.deb("bar", "1.0")
    (r.debs / "SHA256SUMS").write_text(f"{'0' * 64}  {bad.name}\n")
    refused("add", "testing", str(bad), why="does not match its sum")
    (r.debs / "SHA256SUMS").write_text("")
    refused("add", "testing", str(bad), why="not listed in")
    (r.debs / "SHA256SUMS").unlink()
    refused("add", "testing", str(bad), why="no ")
    # --sums names a SHA256SUMS kept elsewhere, before or after the suite; an internal flag is no option
    elsewhere = tmp_path / "sums-elsewhere"
    elsewhere.write_text(f"{sha256(bad.read_bytes()).hexdigest()}  {bad.name}\n")
    refused("add", "--from-pool", "testing", str(bad), why="unknown option")
    r.run("add", "testing", "--sums", str(elsewhere), str(bad))
    assert r.versions("testing", "bar") == ["1.0"]
    before = snapshot(r.tree)
    arch = r.deb("baz", "1.0", arch="amd64")
    r.run("sums", str(arch))
    refused("add", "testing", str(arch), why="'all' packages only")


def test_refresh_changes_only_the_signed_indexes(tmp_path, keys):
    r = Repo(tmp_path, keys)
    r.add("testing", ("foo", "1.0"))
    r.run("promote", "1.0")
    before = snapshot(r.tree)
    old = release(r.tree / "dists/stable/Release")[0]["Date"]
    time.sleep(1.1)
    r.run("refresh")
    after = snapshot(r.tree)
    assert set(before) == set(after)
    changed = {p for p in after if after[p] != before[p]}
    assert changed == {f"dists/{s}/{f}" for s in SUITES for f in ("Release", "InRelease", "Release.gpg")}
    assert release(r.tree / "dists/stable/Release")[0]["Date"] != old
    # and the previous indexes come back, signed again (rollback): newer Date, previous Packages
    r.add("testing", ("foo", "1.1"))
    assert r.versions("testing", "foo") == ["1.1", "1.0"]
    r.run("rollback")
    assert r.versions("testing", "foo") == ["1.0"]
    assert "all checks passed" in r.run("verify", "local").stdout


def test_signing_refusals(tmp_path, keys):
    r = Repo(tmp_path, keys)
    r.add("testing", ("foo", "1.0"))
    before = snapshot(r.tree)
    deb = r.deb("foo", "1.1")
    r.run("sums", str(deb))
    cases = [
        ({"SWIRLGATE_APT_KEY": ""}, "no signing key"),
        ({"SWIRLGATE_APT_KEY": keys["a"]["fpr"][-16:]}, "full 40-hex"),
        ({"SWIRLGATE_APT_KEY": keys["b"]["fpr"]}, "is not the key in"),          # another key: never
        ({"GNUPGHOME": str(keys["b"]["home"])}, "could not sign"),                # A's secret is not there
        ({"SWIRLGATE_APT_PUBKEY": str(tmp_path / "missing.gpg")}, "no public key file"),
    ]
    both = tmp_path / "both.gpg"
    both.write_bytes(keys["a"]["pub"].read_bytes() + keys["b"]["pub"].read_bytes())
    cases.append(({"SWIRLGATE_APT_PUBKEY": str(both)}, "exactly one key"))
    armored = tmp_path / "a.asc"
    armored.write_bytes(_gpg(keys["a"]["home"], "--armor", "--export", keys["a"]["fpr"]).stdout)
    cases.append(({"SWIRLGATE_APT_PUBKEY": str(armored)}, "ASCII-armored"))
    for env, why in cases:
        for args in (("add", "testing", str(deb)), ("refresh",)):
            res = r.run(*args, check=False, **env)
            assert res.returncode != 0 and why in res.stderr, (env, args, res.stderr)
            assert snapshot(r.tree) == before, (env, args)
    # the config file is read when the environment does not say, and the environment wins
    cfg = tmp_path / "apt-repo.env"
    cfg.write_text(f'# test\nSWIRLGATE_APT_KEY="{keys["b"]["fpr"]}"\n')
    res = r.run("refresh", check=False, SWIRLGATE_APT_CONFIG=str(cfg), SWIRLGATE_APT_KEY="")
    assert res.returncode != 0 and "no signing key" in res.stderr             # set-but-empty env wins
    env = {k: v for k, v in r.env.items() if k != "SWIRLGATE_APT_KEY"}
    res = subprocess.run(["bash", str(SCRIPT), "refresh"], capture_output=True, text=True,
                         env={**env, "SWIRLGATE_APT_CONFIG": str(cfg)})
    assert res.returncode != 0 and "is not the key in" in res.stderr
    cfg.write_text("SWIRLGATE_APT_KEY=x\nrm -rf /\n")
    res = r.run("status", check=False, SWIRLGATE_APT_CONFIG=str(cfg))
    assert res.returncode != 0 and "not a setting" in res.stderr


# --- upload ----------------------------------------------------------------------------------------
RCLONE_WRAPPER = """#!/bin/sh
# the real rclone, then a copy of the remote as it stands after each call
"$REAL_RCLONE" --config /dev/null "$@" || exit $?
if [ "$1" = copy ] && [ "$UPLOAD_SNAPSHOTS" ] && [ -d "$REMOTE_DIR" ]; then
    n=$(ls "$UPLOAD_SNAPSHOTS" | wc -l)
    cp -a "$REMOTE_DIR" "$UPLOAD_SNAPSHOTS/$(printf %03d "$n")"
    printf '%s\\n' "$*" >> "$UPLOAD_SNAPSHOTS.calls"
fi
"""


def consistent(root):
    """At this moment, every suite's InRelease names files the remote has (by hash), and the Packages they
    name point at pool files that are there."""
    for suite in SUITES:
        d = root / "dists" / suite
        if not (d / "InRelease").exists():
            continue
        fields, sums = release(d / "Release")
        for s, size, name in sums:
            f = d / Path(name).parent / "by-hash" / "SHA256" / s
            assert f.exists() and sha256(f.read_bytes()).hexdigest() == s, f
            if name.endswith("/Packages"):
                for line in f.read_text().splitlines():
                    if line.startswith("Filename: "):
                        assert (root / line.split(": ", 1)[1]).exists(), line


@pytest.fixture
def rclone(tmp_path):
    real = shutil.which("rclone")
    if not real:
        pytest.skip("needs rclone")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    w = bindir / "rclone"
    w.write_text(RCLONE_WRAPPER)
    w.chmod(0o755)
    remote = tmp_path / "remote"
    snaps = tmp_path / "snaps"
    snaps.mkdir()
    return {"bin": str(bindir), "remote": remote, "snaps": snaps,
            "env": {"REAL_RCLONE": real, "REMOTE_DIR": str(remote), "UPLOAD_SNAPSHOTS": str(snaps)}}


def test_upload_puts_the_indexes_last_and_refuses_a_diverged_remote(tmp_path, keys, rclone):
    r = Repo(tmp_path, keys, remote=str(rclone["remote"]), path_prefix=rclone["bin"])
    r.env.update(rclone["env"])
    r.add("testing", ("foo", "1.0"), ("bar", "1.0"))
    r.run("upload")
    assert snapshot(rclone["remote"]) == snapshot(r.tree)
    first_calls = len(list(rclone["snaps"].iterdir()))
    # a second generation: every intermediate state of its upload is consistent for a reader
    r.run("promote", "1.0")
    r.add("testing", ("foo", "1.1~rc1"))
    old_inrelease = (rclone["remote"] / "dists/testing/InRelease").read_bytes()
    r.run("upload")
    snaps = sorted(rclone["snaps"].iterdir())[first_calls:]
    assert len(snaps) == 6
    for s in snaps:
        consistent(s)
    for s in snaps[:-1]:                                    # InRelease changes in the last call only
        assert (s / "dists/testing/InRelease").read_bytes() == old_inrelease
    assert (snaps[-1] / "dists/testing/InRelease").read_bytes() == (r.tree / "dists/testing/InRelease").read_bytes()
    assert snapshot(rclone["remote"]).items() >= snapshot(r.tree).items()     # nothing deleted, all there
    calls = (Path(str(rclone["snaps"]) + ".calls")).read_text().splitlines()[first_calls:]
    assert all("--checksum" in c for c in calls)
    assert "--immutable" in calls[0] and "--immutable" in calls[2]
    # a second machine pulls, publishes; the first one's own change is then refused, not overwritten
    r2 = Repo(tmp_path, keys, name="second", remote=str(rclone["remote"]), path_prefix=rclone["bin"])
    r2.env.update(rclone["env"], UPLOAD_SNAPSHOTS="")
    r2.add("testing", ("bar", "1.1~rc1"))
    r2.run("upload")
    r.env["UPLOAD_SNAPSHOTS"] = ""
    res = r.add("testing", ("foo", "1.1~rc2"), check=True)       # pulls first: the second machine's work arrives
    assert "pulling" in res.stderr and r.versions("testing", "bar")[0] == "1.1~rc1"
    r2.add("testing", ("bar", "1.1~rc2"))
    r2.run("upload")
    res = r.run("upload", check=False)
    assert res.returncode != 0 and "pull first" in res.stderr
    res = r.add("testing", ("foo", "1.1~rc3"), check=False)
    assert res.returncode != 0 and "changes of its own" in res.stderr
    consistent(rclone["remote"])


# --- real apt ----------------------------------------------------------------------------------------
@pytest.fixture
def served(tmp_path):
    """A loopback http.server on whatever `served/current` points at; swap the link to change what it serves."""
    link = tmp_path / "served"
    link.mkdir()
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    log = (tmp_path / "http.log").open("w")
    p = subprocess.Popen(["python3", "-m", "http.server", "--bind", "127.0.0.1", "--directory", str(link), str(port)],
                         stdout=log, stderr=log)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    yield {"url": f"http://127.0.0.1:{port}/current", "dir": link, "log": tmp_path / "http.log"}
    p.terminate()
    p.wait(timeout=10)
    log.close()


def serve(served, tree):
    """Serve a fresh copy whose files are dated strictly later (whole seconds) than any copy served before: the
    server answers 304 to an If-Modified-Since that is not older than the file's mtime, and a copy made within
    the same second as the one apt already holds would be taken for unchanged."""
    target = served["dir"] / f"t{len(list(served['dir'].iterdir()))}"
    shutil.copytree(tree, target, copy_function=shutil.copy)
    stamp = max(int(time.time()), served.get("stamp", 0) + 1)
    served["stamp"] = stamp
    for p in [target, *target.rglob("*")]:
        os.utime(p, (stamp, stamp), follow_symlinks=False)
    cur = served["dir"] / "current"
    if cur.is_symlink():
        cur.unlink()
    cur.symlink_to(target.name)
    return target


class Apt:
    """apt-get as this user against a temp root: its own config, sources, keyring, lists and cache."""

    def __init__(self, base, url, key, suite="testing"):
        self.root = base
        for d in ("etc/apt/sources.list.d", "etc/apt/apt.conf.d", "etc/apt/preferences.d", "etc/apt/trusted.gpg.d",
                  "var/lib/apt/lists/partial", "var/cache/apt/archives/partial", "var/lib/dpkg", "keyrings", "dl"):
            (base / d).mkdir(parents=True, exist_ok=True)
        (base / "var/lib/dpkg/status").write_text("")
        shutil.copy(key, base / "keyrings/swirlgate.gpg")
        (base / "apt.conf").write_text(
            f'Dir "{base}/";\nDir::State::status "{base}/var/lib/dpkg/status";\n'
            'Debug::NoLocking "true";\nAPT::Sandbox::User "";\nAcquire::Languages "none";\n')
        (base / "etc/apt/sources.list.d/swirlgate.sources").write_text(
            f"Types: deb\nURIs: {url}\nSuites: {suite}\nComponents: main\n"
            f"Signed-By: {base}/keyrings/swirlgate.gpg\n")

    def __call__(self, *args):
        return subprocess.run(["apt-get", "-q", *args], capture_output=True, text=True, cwd=self.root / "dl",
                              env={"APT_CONFIG": str(self.root / "apt.conf"), "PATH": "/usr/bin:/bin",
                                   "LC_ALL": "C", "HOME": str(self.root)})

    def candidate(self, pkg):
        r = subprocess.run(["apt-cache", "policy", pkg], capture_output=True, text=True,
                           env={"APT_CONFIG": str(self.root / "apt.conf"), "PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        return next((l.split(":", 1)[1].strip() for l in r.stdout.splitlines() if "Candidate:" in l), None)


def notices(out):
    return [l for l in out.splitlines() if l[:2] in ("W:", "E:", "N:")]


def resign(tree, keys, edit):
    """A copy of a suite's Release changed by `edit`, signed by the test's own hand with key A."""
    for suite in SUITES:
        d = tree / "dists" / suite
        (d / "Release").write_text(edit((d / "Release").read_text()))
        for f in ("InRelease", "Release.gpg"):
            (d / f).unlink()
        _gpg(keys["a"]["home"], "--local-user", keys["a"]["fpr"], "--clearsign", "-o", str(d / "InRelease"),
             str(d / "Release"))


apt_needed = pytest.mark.skipif(not shutil.which("apt-get"), reason="needs apt-get")


@apt_needed
def test_apt_takes_the_repository_without_a_warning(tmp_path, keys, served):
    r = Repo(tmp_path, keys)
    r.add("testing", ("foo", "1.0"), ("bar", "1.0"))
    r.run("promote", "1.0")
    r.add("testing", ("foo", "1.1~rc1"))
    serve(served, r.tree)
    for suite, want in (("testing", "1.1~rc1"), ("stable", "1.0")):
        apt = Apt(tmp_path / f"apt-{suite}", served["url"], keys["a"]["pub"], suite)
        res = apt("update")
        assert res.returncode == 0 and notices(res.stdout + res.stderr) == [], res.stdout + res.stderr
        assert apt.candidate("foo") == want
        dl = apt("download", "foo")
        assert dl.returncode == 0 and notices(dl.stdout + dl.stderr) == [], dl.stdout + dl.stderr
        assert (apt.root / "dl" / f"foo_{want.replace('~', '%7e')}_all.deb").exists() or \
            list((apt.root / "dl").glob("foo_*_all.deb"))
    log = served["log"].read_text()
    assert "/by-hash/SHA256/" in log                        # apt fetched the indexes by hash
    assert "Packages.gz" not in log and "/main/binary-all/Packages.xz" not in log.replace("by-hash", "")
    # verify http checks the same tree over the network
    v = r.run("verify", "http", served["url"])
    assert v.returncode == 0 and "all checks passed" in v.stdout, v.stdout + v.stderr


@apt_needed
def test_apt_refuses_another_key_a_tampered_index_and_an_expired_release(tmp_path, keys, served):
    r = Repo(tmp_path, keys)
    r.add("testing", ("foo", "1.0"))

    def fresh(name, key=keys["a"]["pub"]):
        return Apt(tmp_path / name, served["url"], key)

    # another key
    serve(served, r.tree)
    apt = fresh("other-key", keys["b"]["pub"])
    res = apt("update")
    assert "NO_PUBKEY" in res.stdout + res.stderr or "not signed" in res.stdout + res.stderr, res.stdout + res.stderr
    assert apt.candidate("foo") in (None, "(none)")
    # a Packages file changed after signing (by name and by hash alike)
    t = serve(served, r.tree)
    for p in (t / "dists/testing/main").rglob("*"):
        if not p.is_file():
            continue
        data = p.read_bytes()
        if data.startswith(b"\xfd7zXZ"):                    # Packages.xz, and its by-hash copy
            data = subprocess.run(["xz", "-dc"], input=data, capture_output=True, check=True).stdout
            p.write_bytes(subprocess.run(["xz", "-c"], input=data.replace(b"test package", b"evil package"),
                                         capture_output=True, check=True).stdout)
        else:
            p.write_bytes(data.replace(b"test package", b"evil package"))
    apt = fresh("tampered")
    res = apt("update")
    out = res.stdout + res.stderr
    assert res.returncode != 0 and ("Hash Sum mismatch" in out or "unexpected size" in out), out
    assert apt.candidate("foo") in (None, "(none)")
    # a validly signed Release whose Valid-Until has passed
    t = serve(served, r.tree)
    past = datetime.now(timezone.utc) - timedelta(days=40)
    fmt = "%a, %d %b %Y %H:%M:%S UTC"

    def expire(text):
        lines = []
        for l in text.splitlines():
            if l.startswith("Date: "):
                l = "Date: " + past.strftime(fmt)
            elif l.startswith("Valid-Until: "):
                l = "Valid-Until: " + (past + timedelta(days=30)).strftime(fmt)
            lines.append(l)
        return "\n".join(lines) + "\n"
    resign(t, keys, expire)
    apt = fresh("expired")
    res = apt("update")
    out = res.stdout + res.stderr
    assert "expired" in out, out
    assert apt.candidate("foo") in (None, "(none)")
    v = r.run("verify", "http", served["url"], check=False)
    assert v.returncode != 0 and "less than 10 days away" in v.stdout


@apt_needed
def test_apt_and_an_older_still_valid_index(tmp_path, keys, served):
    """A freeze: an older, validly signed index is taken by an apt that never saw a
    newer one; an apt that has the newer one keeps it (apt ignores a Release dated before the one it holds),
    without a warning either way. Valid-Until is what ends a freeze; rollback re-signs for that reason."""
    r = Repo(tmp_path, keys)
    r.add("testing", ("foo", "1.0"))
    old = tmp_path / "gen1"
    shutil.copytree(r.tree, old)
    time.sleep(1.1)
    r.add("testing", ("foo", "1.1~rc1"))
    serve(served, r.tree)
    seen = Apt(tmp_path / "seen", served["url"], keys["a"]["pub"])
    assert seen("update").returncode == 0 and seen.candidate("foo") == "1.1~rc1"
    serve(served, old)
    res = seen("update")
    assert res.returncode == 0 and notices(res.stdout + res.stderr) == []
    assert seen.candidate("foo") == "1.1~rc1"
    fresh = Apt(tmp_path / "fresh", served["url"], keys["a"]["pub"])
    res = fresh("update")
    assert res.returncode == 0 and notices(res.stdout + res.stderr) == []
    assert fresh.candidate("foo") == "1.0"
    # rollback: the old indexes signed again with a new Date, which an apt that saw the newer one does take
    r.run("rollback")
    serve(served, r.tree)
    res = seen("update")
    assert res.returncode == 0 and seen.candidate("foo") == "1.0"


def test_a_new_subkey_signs_only_once_the_key_file_carries_it(tmp_path, keys):
    """Rotation: a signing subkey added to the keyring is refused until packaging/apt/swirlgate.gpg holds it
    (an apt with the old file could not verify it); a subkey's fingerprint as SWIRLGATE_APT_KEY signs with
    exactly that subkey."""
    home = tmp_path / "gnupg"
    shutil.copytree(keys["a"]["home"], home, ignore=shutil.ignore_patterns("S.*"))
    r = Repo(tmp_path, keys)
    r.env["GNUPGHOME"] = str(home)
    r.add("testing", ("foo", "1.0"))
    rows = _gpg(home, "--with-colons", "--list-keys", keys["a"]["fpr"], text=True).stdout.splitlines()
    old_sub = [rows[i + 1].split(":")[9] for i, l in enumerate(rows) if l.startswith("sub:")][0]
    time.sleep(1.1)
    _gpg(home, "--passphrase", "", "--quick-add-key", keys["a"]["fpr"], "ed25519", "sign", "1y")
    before = snapshot(r.tree)
    res = r.run("refresh", check=False)
    assert res.returncode != 0 and "does not verify against" in res.stderr and snapshot(r.tree) == before
    r.run("refresh", SWIRLGATE_APT_KEY=old_sub)                      # the old subkey, named exactly
    st = subprocess.run(["gpgv", "--status-fd", "1", "--keyring", str(keys["a"]["pub"]),
                         str(r.tree / "dists/stable/InRelease")], capture_output=True, text=True).stdout
    assert f"VALIDSIG {old_sub} " in st
    new_pub = tmp_path / "new.gpg"
    new_pub.write_bytes(_gpg(home, "--export", keys["a"]["fpr"]).stdout)
    r.run("refresh", SWIRLGATE_APT_PUBKEY=str(new_pub))               # the re-exported file: the new subkey signs
    assert not gpgv_ok(keys["a"]["pub"], r.tree / "dists/stable/InRelease")   # and the old file cannot check it
    assert gpgv_ok(new_pub, r.tree / "dists/stable/InRelease")
    subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], capture_output=True)
