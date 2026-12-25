"""Tools/release-sign.sh lists a release's files, signs the list only with the configured key, and accepts
a list only when its signature and every file beside it agree.

Every test runs on throwaway material: two ed25519 keys made in a temp GnuPG home (deleted afterwards)
and small files in tmp_path. Skipped where gpg is missing."""
import shutil
import subprocess
from hashlib import sha256
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "release-sign.sh"
NEEDS = ("gpg", "gpgv", "sha256sum")
pytestmark = pytest.mark.skipif(not all(shutil.which(t) for t in NEEDS),
                                reason="needs " + ", ".join(NEEDS))
FILES = {"swirlgate-installer-9.9.9-amd64.iso": b"an iso\n", "swirlgate_9.9.9_all.deb": b"a package\n"}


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
    """Two keys, A (the release key) and B (any other), each secret in a home of its own."""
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


class Release:
    """A directory with a release's files, and the script's environment."""

    def __init__(self, tmp, keys, name="dist"):
        self.keys = keys
        self.dir = tmp / name
        self.dir.mkdir()
        for n, body in FILES.items():
            (self.dir / n).write_bytes(body)
        (tmp / "home").mkdir(exist_ok=True)
        self.env = {
            "PATH": "/usr/bin:/bin", "HOME": str(tmp / "home"), "TMPDIR": str(tmp),
            "GNUPGHOME": str(keys["a"]["home"]),
            "SWIRLGATE_RELEASE_CONFIG": str(tmp / "no-such-config"),
            "SWIRLGATE_RELEASE_KEY": keys["a"]["fpr"],
            "SWIRLGATE_RELEASE_PUBKEY": str(keys["a"]["pub"]),
        }

    @property
    def list(self):
        return self.dir / "SHA256SUMS"

    @property
    def sig(self):
        return self.dir / "SHA256SUMS.asc"

    def run(self, *args, check=True, **env):
        r = subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True,
                           env={**self.env, **env})
        if check:
            assert r.returncode == 0, r.stdout + r.stderr
        return r

    def signed(self):
        self.run("sums", *(str(self.dir / n) for n in FILES))
        self.run("sign", str(self.list))
        return self


def test_the_list_names_files_without_a_directory(tmp_path, keys):
    rel = Release(tmp_path, keys)
    rel.run("sums", *(str(rel.dir / n) for n in FILES))
    assert rel.list.read_text().splitlines() == [f"{sha256(b).hexdigest()}  {n}" for n, b in FILES.items()]
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / "x.deb").write_bytes(b"x")
    r = rel.run("sums", str(rel.dir / "swirlgate_9.9.9_all.deb"), str(other / "x.deb"), check=False)
    assert r.returncode != 0 and "one directory" in r.stderr
    (rel.dir / "a name.iso").write_bytes(b"x")
    r = rel.run("sums", str(rel.dir / "a name.iso"), check=False)
    assert r.returncode != 0 and "cannot carry" in r.stderr


def test_the_signature_verifies_against_the_key_file_alone(tmp_path, keys):
    rel = Release(tmp_path, keys).signed()
    assert rel.sig.read_text().startswith("-----BEGIN PGP SIGNATURE-----")
    # what a reader runs: gpgv with nothing but the published key file, then sha256sum
    home = tmp_path / "reader"
    home.mkdir(mode=0o700)
    subprocess.run(["gpgv", "--homedir", str(home), "--keyring", str(keys["a"]["pub"]), str(rel.sig), str(rel.list)],
                   check=True, capture_output=True)
    subprocess.run(["sha256sum", "-c", "--quiet", "SHA256SUMS"], cwd=rel.dir, check=True, capture_output=True)
    out = rel.run("verify", "--all", str(rel.list)).stdout
    assert f"ok   signature by {keys['a']['fpr']}" in out
    assert all(f"ok   {n}" in out for n in FILES)


def test_signing_refusals(tmp_path, keys):
    rel = Release(tmp_path, keys)
    rel.run("sums", *(str(rel.dir / n) for n in FILES))
    lst = str(rel.list)

    r = rel.run("sign", lst, check=False, SWIRLGATE_RELEASE_KEY="")
    assert r.returncode != 0 and "no signing key" in r.stderr
    r = rel.run("sign", lst, check=False, SWIRLGATE_RELEASE_KEY=keys["a"]["fpr"][-16:])
    assert r.returncode != 0 and "full 40-hex-digit" in r.stderr
    # a key that is not the one in the key file
    r = rel.run("sign", lst, check=False, SWIRLGATE_RELEASE_KEY=keys["b"]["fpr"], GNUPGHOME=str(keys["b"]["home"]))
    assert r.returncode != 0 and "refusing to sign" in r.stderr
    # the right fingerprint, a keyring without its secret
    r = rel.run("sign", lst, check=False, GNUPGHOME=str(keys["b"]["home"]))
    assert r.returncode != 0 and "could not sign" in r.stderr
    # an armored key file is not a keyring
    armored = tmp_path / "a.asc"
    armored.write_bytes(_gpg(keys["a"]["home"], "--armor", "--export", keys["a"]["fpr"]).stdout)
    r = rel.run("sign", lst, check=False, SWIRLGATE_RELEASE_PUBKEY=str(armored))
    assert r.returncode != 0 and "ASCII-armored" in r.stderr
    assert not rel.sig.exists()

    # a file beside the list that is not the one it names
    (rel.dir / "swirlgate_9.9.9_all.deb").write_bytes(b"another build\n")
    r = rel.run("sign", lst, check=False)
    assert r.returncode != 0 and "FAIL swirlgate_9.9.9_all.deb" in r.stdout
    assert not rel.sig.exists()


def test_a_list_with_a_path_or_a_repeated_name_is_refused(tmp_path, keys):
    rel = Release(tmp_path, keys)
    digest = sha256(b"x").hexdigest()
    for body, word in ((f"{digest}  ../x.iso\n", "not a"), (f"{digest}  sub/x.iso\n", "not a"),
                       (f"{digest} *x.iso\n", "not a"), (f"{digest}  x.iso\n{digest}  x.iso\n", "twice"),
                       ("", "missing or empty")):
        rel.list.write_text(body)
        r = rel.run("sign", str(rel.list), check=False)
        assert r.returncode != 0 and word in r.stderr, body
        assert not rel.sig.exists()


def test_signing_names_the_files_that_are_not_on_the_signing_machine(tmp_path, keys):
    rel = Release(tmp_path, keys)
    rel.run("sums", *(str(rel.dir / n) for n in FILES))
    (rel.dir / "swirlgate-installer-9.9.9-amd64.iso").unlink()
    r = rel.run("sign", str(rel.list))
    assert "not checked: swirlgate-installer-9.9.9-amd64.iso" in r.stderr
    assert "ok   swirlgate_9.9.9_all.deb" in r.stdout
    r = rel.run("verify", "--all", str(rel.list), check=False)
    assert r.returncode != 0 and "listed but not beside" in r.stderr
    rel.run("verify", str(rel.list))


def test_verify_refuses_a_changed_list_a_changed_file_and_another_key(tmp_path, keys):
    rel = Release(tmp_path, keys).signed()
    lst = str(rel.list)
    good = rel.list.read_text()

    rel.list.write_text(good.replace("9.9.9_all", "9.9.8_all"))
    r = rel.run("verify", lst, check=False)
    assert r.returncode != 0 and "not a good signature" in r.stderr
    rel.list.write_text(good)

    (rel.dir / "swirlgate-installer-9.9.9-amd64.iso").write_bytes(b"another iso\n")
    r = rel.run("verify", lst, check=False)
    assert r.returncode != 0 and "FAIL swirlgate-installer-9.9.9-amd64.iso" in r.stdout
    (rel.dir / "swirlgate-installer-9.9.9-amd64.iso").write_bytes(FILES["swirlgate-installer-9.9.9-amd64.iso"])

    # a good signature by a key that is not the published one
    _gpg(keys["b"]["home"], "--yes", "--local-user", keys["b"]["fpr"], "--armor", "--detach-sign",
         "--output", str(rel.sig), lst)
    r = rel.run("verify", lst, check=False)
    assert r.returncode != 0 and "not a good signature" in r.stderr
    rel.sig.unlink()
    r = rel.run("verify", lst, check=False)
    assert r.returncode != 0 and "no signature" in r.stderr


def test_the_release_key_is_not_the_apt_key(tmp_path, keys):
    """A checkout whose release key file is a copy of its apt key file signs nothing."""
    tree = tmp_path / "checkout"
    (tree / "tools").mkdir(parents=True)
    (tree / "packaging" / "apt").mkdir(parents=True)
    (tree / "packaging" / "release").mkdir(parents=True)
    shutil.copy(SCRIPT, tree / "tools" / "release-sign.sh")
    shutil.copy(keys["a"]["pub"], tree / "packaging" / "apt" / "swirlgate.gpg")
    shutil.copy(keys["a"]["pub"], tree / "packaging" / "release" / "swirlgate-release.gpg")
    rel = Release(tmp_path, keys)
    rel.run("sums", *(str(rel.dir / n) for n in FILES))
    env = {k: v for k, v in rel.env.items() if k != "SWIRLGATE_RELEASE_PUBKEY"}
    r = subprocess.run(["bash", str(tree / "tools" / "release-sign.sh"), "sign", str(rel.list)],
                       capture_output=True, text=True, env=env)
    assert r.returncode != 0 and "apt repository's key" in r.stderr
    assert not rel.sig.exists()


# --- the committed key --------------------------------------------------------------------------------
KEY_FILE = ROOT / "packaging" / "release" / "swirlgate-release.gpg"
APT_KEY_FILE = ROOT / "packaging" / "apt" / "swirlgate.gpg"


def _fingerprints(path, tmp_path):
    """(primary, [subkeys]) of a key file, read in an empty GnuPG home."""
    home = tmp_path / f"show-{path.stem}"
    home.mkdir(mode=0o700)
    rows = _gpg(home, "--with-colons", "--with-subkey-fingerprint", "--show-keys", str(path), text=True).stdout
    fprs = [r.split(":")[9] for r in rows.splitlines() if r.startswith("fpr:")]
    assert sum(r.startswith("pub:") for r in rows.splitlines()) == 1
    return fprs[0], fprs[1:]


def test_the_committed_release_key_is_one_binary_key_and_not_the_apt_key(tmp_path):
    assert KEY_FILE.read_bytes()[:5] != b"-----"
    primary, subkeys = _fingerprints(KEY_FILE, tmp_path)
    assert subkeys, "a signing subkey: the primary only certifies"
    assert primary != _fingerprints(APT_KEY_FILE, tmp_path)[0]


def test_the_pages_print_the_fingerprint_of_the_committed_key(tmp_path):
    primary, subkeys = _fingerprints(KEY_FILE, tmp_path)

    def spaced(fpr):
        groups = [fpr[i:i + 4] for i in range(0, 40, 4)]
        return " ".join(groups[:5]) + "  " + " ".join(groups[5:])

    security = (ROOT / "SECURITY.md").read_text()
    assert spaced(primary) in security
    assert any(spaced(s) in security for s in subkeys)
    assert primary in (ROOT / "docs" / "install-quick.md").read_text()
