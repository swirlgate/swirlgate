import subprocess
from pathlib import Path

import pytest

from swirlgate.addons import REGISTRY, Addon, Source, install
from swirlgate.addons.install import AddonError


class Runner:
    def __init__(self, fpr="ABCDEF0123456789ABCDEF0123456789ABCDEF01", installed=True, fail=None):
        self.calls, self.fpr, self.installed, self.fail = [], fpr, installed, fail or {}

    def __call__(self, argv):
        self.calls.append(argv)
        joined = " ".join(argv)
        for prefix, err in self.fail.items():
            if prefix in joined:
                return subprocess.CompletedProcess(argv, 1, "", err)
        if argv[:2] == ["gpg", "--batch"] and "--show-keys" in argv:
            return subprocess.CompletedProcess(argv, 0, f"pub:-:255:22:X:::::\nfpr:::::::::{self.fpr}:\n", "")
        if argv[0] == "dpkg-query" and argv[-1] == "swirlagent":        # the brain is off: it would hold the AI add-on
            return subprocess.CompletedProcess(argv, 1, "", "")
        if argv[0] == "dpkg-query":
            out = "installed 1:7.0.10-1" if self.installed else "not-installed "
            return subprocess.CompletedProcess(argv, 0 if self.installed else 1, out, "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def index(self, needle):
        return next(i for i, a in enumerate(self.calls) if needle in " ".join(a))


def test_suricata_masks_the_debian_unit_before_installing():
    run = Runner()
    out = install.install("suricata", run)
    assert run.index("systemctl mask suricata.service") < run.index("apt-get -q -y -o DPkg::Lock::Timeout=120 install")
    assert "--no-install-recommends suricata suricata-update" in " ".join(run.calls[run.index("install --no")])
    assert run.index("suricata-update --no-reload") > run.index("apt-get -q -y -o DPkg::Lock::Timeout=120 install")
    assert ["systemctl", "enable", "--now", "swirlgate-suricata-update.timer"] in run.calls
    assert out == {"name": "suricata", "installed": True,
                   "versions": {"suricata": "1:7.0.10-1", "suricata-update": "1:7.0.10-1"}}


def test_suricatas_first_ruleset_is_built_by_its_own_user():
    """The user and its directories first, then suricata-update as that user: never as root."""
    run = Runner()
    install.install("suricata", run)
    update = ["setpriv", "--reuid=suricata", "--regid=suricata", "--clear-groups", "suricata-update", "--no-reload"]
    prep = ["/usr/bin/python3", "-I", "-m", "swirlgate.suricata_prep"]
    assert run.calls.index(prep) < run.calls.index(update)
    assert [a for a in run.calls if a[-1:] == ["--no-reload"]] == [update]


def test_unknown_addon_is_refused():
    with pytest.raises(AddonError, match="no add-on named"):
        install.install("netcat", Runner())


def test_install_failure_is_reported():
    with pytest.raises(AddonError, match="apt-get install failed: E: oops"):
        install.install("suricata", Runner(fail={"apt-get -q -y -o DPkg::Lock::Timeout=120 install": "E: oops"}))


def test_status_not_installed():
    assert install.status("suricata", Runner(installed=False))["installed"] is False


def test_the_ipsec_addon_is_debian_main_with_no_source():
    """strongSwan ships in Debian: no vendor repo, no key, nothing pinned."""
    a = REGISTRY["ipsec"]
    assert a.packages == ("charon-systemd", "strongswan-swanctl")
    assert a.source is None
    assert a.mask == ()                      # its unit is enabled for boot, never started here
    assert a.units == ("strongswan.service",)
    run = Runner()
    out = install.install("ipsec", run)
    assert ["systemctl", "enable", "strongswan.service"] in run.calls
    assert not any("mask" in " ".join(c) for c in run.calls)
    assert out["installed"] is True
    assert " ".join(run.calls[run.index("install --no")]) == \
        "env DEBIAN_FRONTEND=noninteractive apt-get -q -y -o DPkg::Lock::Timeout=120 install --no-install-recommends charon-systemd strongswan-swanctl"


VENDOR = Addon(name="demo", title="Demo", summary="", packages=("demo", "demo-tools"),
               source=Source(name="demo", uri="https://repo.example.org/debian/", suite="/",
                             key_url="https://repo.example.org/key.asc",
                             key_fingerprint="ABCDEF0123456789ABCDEF0123456789ABCDEF01"))


@pytest.fixture
def vendor(monkeypatch):
    monkeypatch.setitem(REGISTRY, "demo", VENDOR)


def test_vendor_source_pins_key_and_packages(vendor, tmp_path):
    run = Runner()
    install.install("demo", run, root=tmp_path, fetch_key=lambda url: b"-----BEGIN PGP-----")
    src = (tmp_path / "etc/apt/sources.list.d/swirlgate-demo.sources").read_text()
    assert "URIs: https://repo.example.org/debian/" in src and "Suites: /" in src
    assert "Signed-By: /usr/share/keyrings/swirlgate-demo.gpg" in src
    pref = (tmp_path / "etc/apt/preferences.d/swirlgate-demo").read_text()
    assert 'Package: *\nPin: origin "repo.example.org"\nPin-Priority: -1' in pref
    assert 'Package: demo demo-tools\nPin: origin "repo.example.org"\nPin-Priority: 500' in pref
    assert run.index("--dearmor") < run.index("apt-get -q -y -o DPkg::Lock::Timeout=120 update")


def test_wrong_key_fingerprint_stops_everything(vendor, tmp_path):
    run = Runner(fpr="0000000000000000000000000000000000000000")
    with pytest.raises(AddonError, match="fingerprint mismatch"):
        install.install("demo", run, root=tmp_path, fetch_key=lambda url: b"x")
    assert not (tmp_path / "etc/apt/sources.list.d/swirlgate-demo.sources").exists()
    assert not any("apt-get" in " ".join(a) for a in run.calls)


def test_remove_drops_the_source(vendor, tmp_path):
    install.install("demo", Runner(), root=tmp_path, fetch_key=lambda url: b"x")
    run = Runner(installed=False)
    install.remove("demo", run, root=tmp_path)
    assert not (tmp_path / "etc/apt/sources.list.d/swirlgate-demo.sources").exists()
    assert not (tmp_path / "etc/apt/preferences.d/swirlgate-demo").exists()
    assert any(a[:len(install.APT) + 1] == [*install.APT, "remove"] for a in run.calls)


def test_suricata_section_is_a_known_config_section():
    from swirlgate import config
    cfg, errors = config.loads('[suricata]\nenabled = true\n')
    assert errors == [] and cfg.extra == {"suricata": {"enabled": True}}
    assert config.loads(config.dumps(cfg))[0].extra == cfg.extra


def test_zeek_manifest_pins_obs_and_core_packages():
    z = REGISTRY["zeek"]
    assert z.packages == ("zeek-lts-core", "zeekctl-lts")
    assert z.source.key_fingerprint == "F9FA0223B56B116C363737EF5DA57BDD6DD785CA"
    assert z.source.uri.startswith("https://download.opensuse.org/") and z.source.suite == "/"


def test_refresh_keys_only_for_installed_sources(vendor, tmp_path):
    run = Runner()
    assert install.refresh_keys(run, tmp_path, fetch_key=lambda u: b"x") == []      # nothing installed
    install.install("demo", Runner(), root=tmp_path, fetch_key=lambda u: b"x")
    assert install.refresh_keys(Runner(), tmp_path, fetch_key=lambda u: b"x") == ["demo"]


def test_refresh_keys_refuses_a_new_fingerprint(vendor, tmp_path):
    install.install("demo", Runner(), root=tmp_path, fetch_key=lambda u: b"x")
    keyring = tmp_path / "usr/share/keyrings/swirlgate-demo.gpg"
    keyring.write_text("old")
    with pytest.raises(AddonError, match="fingerprint mismatch"):
        install.refresh_keys(Runner(fpr="0" * 40), tmp_path, fetch_key=lambda u: b"x")
    assert keyring.read_text() == "old"


def test_key_download_failure_is_an_addon_error(vendor, tmp_path):
    def boom(url):
        raise OSError("timed out")
    with pytest.raises(AddonError, match="downloading the demo repository key failed"):
        install.install("demo", Runner(), root=tmp_path, fetch_key=boom)


# --- the AI add-on is built in: a marker file, no apt -------------------------------------------

def _console_db(root):
    from swirlgate import db
    from swirlgate.addons import ai
    return db.connect(ai._state(root))


def test_the_ai_addon_is_built_in_with_no_packages():
    from swirlgate.addons import SECTIONS
    a = REGISTRY["ai"]
    assert a.builtin and a.title == "AI" and a.packages == () and a.source is None
    assert a.mask == a.units == a.timers == a.after_install == ()
    assert "MCP access for AI clients" in a.summary
    assert "ai" not in SECTIONS                       # [ai] is no config section


def test_installing_ai_writes_the_marker_and_runs_nothing(tmp_path):
    from swirlgate.addons import marker
    run = Runner()
    assert install.status("ai", run, tmp_path) == {"name": "ai", "installed": False, "versions": {}}
    out = install.install("ai", run, root=tmp_path)
    assert out == {"name": "ai", "installed": True, "versions": {}}
    m = marker("ai", tmp_path)
    assert m == tmp_path / "var/lib/swirlgate/addons/ai" and m.is_file()
    assert m.stat().st_mode & 0o777 == 0o644 and m.parent.stat().st_mode & 0o777 == 0o755
    assert run.calls == []                            # no apt, no dpkg, no systemctl, no key


def test_removing_unused_ai_drops_the_marker_and_runs_nothing(tmp_path):
    install.install("ai", Runner(), root=tmp_path)
    _console_db(tmp_path).close()                     # a console database with nothing of AI's in it
    run = Runner()
    assert install.remove("ai", run, root=tmp_path)["installed"] is False
    assert not (tmp_path / "var/lib/swirlgate/addons/ai").exists()
    assert [c[0] for c in run.calls] == ["dpkg-query"]      # is the brain, which needs it, installed? nothing else runs


def test_removing_ai_is_refused_while_a_token_a_brain_or_brain_section_uses_it(tmp_path):
    from swirlgate import mcp_tokens
    install.install("ai", Runner(), root=tmp_path)
    conn = _console_db(tmp_path)
    mcp_tokens.create(conn, "laptop", "status", actor="admin")
    mcp_tokens.create(conn, "desk", "status", actor="admin")
    conn.execute("INSERT INTO brain (id, name, token_hash, paired_at, paired_by) VALUES (1, 'gpu-box', 'x', 1, 'admin')")
    running = tmp_path / "etc/swirlgate/swirlgate.toml"
    running.parent.mkdir(parents=True)
    running.write_text('[brain]\nlink = "lan"\n')
    with pytest.raises(AddonError) as e:
        install.remove("ai", Runner(), root=tmp_path)
    msg = str(e.value)
    assert msg.startswith("the AI add-on is in use: ")
    assert "2 MCP tokens" in msg and "the paired brain gpu-box" in msg and "[brain] in the applied configuration" in msg
    assert (tmp_path / "var/lib/swirlgate/addons/ai").is_file()
    # nothing was deleted to make room: the owner does that, on purpose
    assert conn.execute("SELECT COUNT(*) FROM mcp_tokens").fetchone()[0] == 2
    assert conn.execute("SELECT COUNT(*) FROM brain").fetchone()[0] == 1
    # one at a time: each signal alone is enough, and the message names only what is there
    conn.execute("DELETE FROM mcp_tokens")
    conn.execute("DELETE FROM brain")
    with pytest.raises(AddonError, match=r"in use: \[brain\] in the applied configuration \(remove it and apply\)$"):
        install.remove("ai", Runner(), root=tmp_path)
    running.write_text("")
    mcp_tokens.create(conn, "laptop", "status", actor="admin")
    with pytest.raises(AddonError, match=r"in use: 1 MCP token \(revoke it on Add-ons → MCP\)$"):
        install.remove("ai", Runner(), root=tmp_path)
    conn.execute("DELETE FROM mcp_tokens")
    conn.close()
    assert install.remove("ai", Runner(), root=tmp_path)["installed"] is False


def test_a_running_config_that_does_not_parse_still_counts_its_brain_section(tmp_path):
    from swirlgate.addons import ai
    running = tmp_path / "etc/swirlgate/swirlgate.toml"
    running.parent.mkdir(parents=True)
    running.write_text('[brain]\nlink = \n')
    assert ai.in_use(tmp_path) == ["[brain] in the applied configuration (remove it and apply)"]


def test_refresh_keys_skips_the_built_in_addon(tmp_path):
    install.install("ai", Runner(), root=tmp_path)
    run = Runner()
    assert install.refresh_keys(run, tmp_path, fetch_key=lambda u: b"x") == [] and run.calls == []


def test_another_sources_failure_does_not_stop_an_add_on_install():
    """Apt-get update exits 100 for one expired source while it fetched the rest; the install goes
    on and says which source failed. With nothing fetched at all it stops."""
    class Expired(Runner):
        def __call__(self, argv):
            if argv[-1] == "update":
                self.calls.append(argv)
                return subprocess.CompletedProcess(argv, 100, "Hit:1 http://deb.debian.org/debian trixie InRelease\n",
                                                   "E: Release file for http://x.example/ is expired\n")
            return super().__call__(argv)
    run = Expired()
    out = install.install("ipsec", run, Path("/nonexistent"))
    assert "is expired" in out["warning"] and any("install" in a for a in run.calls)

    class Down(Runner):
        def __call__(self, argv):
            if argv[-1] == "update":
                return subprocess.CompletedProcess(argv, 100, "Err:1 http://deb.debian.org/debian trixie InRelease\n",
                                                   "W: Some index files failed to download.\n")
            return super().__call__(argv)
    with pytest.raises(install.AddonError, match="apt-get update failed"):
        install.install("ipsec", Down(), Path("/nonexistent"))


def test_the_add_ons_own_source_failing_stops_its_install(tmp_path):
    """With Debian's sources answering, the add-on's own expired Release must not install a stale version."""
    a = next(x for x in REGISTRY.values() if x.source) if isinstance(REGISTRY, dict) else next(x for x in REGISTRY if x.source)
    host = a.source.uri.split("://", 1)[-1].split("/", 1)[0]

    class Own(Runner):
        def __call__(self, argv):
            if argv[-1] == "update":
                return subprocess.CompletedProcess(argv, 100, "Hit:1 http://deb.debian.org/debian trixie InRelease\n",
                                                   f"E: Release file for https://{host}/x is expired\n")
            return super().__call__(argv)
    with pytest.raises(AddonError, match="apt-get update failed"):
        install.install(a.name, Own(fpr=a.source.key_fingerprint), tmp_path, fetch_key=lambda url: b"KEY")


def test_install_waits_for_dpkgs_lock_and_retries_the_lists_lock(monkeypatch):
    """apt waits for dpkg's lock by itself (DPkg::Lock::Timeout on install and remove); `apt-get update`
    does not wait for the lists' lock even with it, so the install retries that one."""
    slept = []
    monkeypatch.setattr(install, "_sleep", slept.append)

    class Daily(Runner):
        held = 3

        def __call__(self, argv):
            if argv[-1] == "update" and self.held:
                self.held -= 1
                self.calls.append(argv)
                return subprocess.CompletedProcess(argv, 100, "", "E: Could not get lock /var/lib/apt/lists/lock. "
                                                   "It is held by process 4242 (apt-get)\n"
                                                   "E: Unable to lock directory /var/lib/apt/lists/\n")
            return super().__call__(argv)
    run = Daily()
    assert install.install("ipsec", run, Path("/nonexistent"))["installed"] is True
    assert sum(a[-1] == "update" for a in run.calls) == 4 and slept == [install.LISTS_LOCK_POLL_S] * 3
    inst = run.calls[run.index("--no-install-recommends")]
    assert "DPkg::Lock::Timeout=120" in inst and inst.index("-o") < inst.index("install")


def test_a_lock_that_stays_held_is_named_in_the_refusal(monkeypatch):
    monkeypatch.setattr(install, "_sleep", lambda s: None)
    held = "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 4242 (apt-get)"
    with pytest.raises(AddonError, match=r"apt-get update failed: another apt run .* held apt's lock for more than 120 s"):
        install.install("ipsec", Runner(fail={"update": held}), Path("/nonexistent"))
    frontend = "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?"
    with pytest.raises(AddonError, match=r"apt-get install failed: another apt run .*held apt's lock .*Try again"):
        install.install("ipsec", Runner(fail={"install --no": frontend}), Path("/nonexistent"))
    with pytest.raises(AddonError, match="apt-get remove failed: another apt run"):
        install.remove("ipsec", Runner(fail={"remove": frontend}))


def test_an_install_retries_the_archives_lock_apt_does_not_wait_for(monkeypatch):
    """DPkg::Lock::Timeout covers dpkg's frontend lock only; the download's lock on the archives fails at
    once, and unattended-upgrades holds it while it downloads. The install is tried again."""
    slept = []
    monkeypatch.setattr(install, "_sleep", slept.append)

    class Downloading(Runner):
        held = 2

        def __call__(self, argv):
            if "--no-install-recommends" in argv and self.held:
                self.held -= 1
                self.calls.append(argv)
                return subprocess.CompletedProcess(argv, 100, "", "E: Could not get lock /var/cache/apt/archives/lock. "
                                                   "It is held by process 4242 (unattended-upgr)\n")
            return super().__call__(argv)
    run = Downloading()
    assert install.install("ipsec", run, Path("/nonexistent"))["installed"] is True
    assert sum("--no-install-recommends" in a for a in run.calls) == 3 and slept == [install.LISTS_LOCK_POLL_S] * 2
    held = "E: Could not get lock /var/cache/apt/archives/lock. It is held by process 4242 (unattended-upgr)"
    with pytest.raises(AddonError, match="apt-get install failed: another apt run .* more than 120 s"):
        install.install("ipsec", Runner(fail={"install --no": held}), Path("/nonexistent"))


NFS_LINE = "nas.example.org:/x /srv/nas nfs4 rw 0 0\n"


@pytest.mark.parametrize("table, text, refused", [
    ("etc/fstab", "/dev/sda1 / ext4 rw 0 1\n" + NFS_LINE, True), ("proc/mounts", NFS_LINE.replace("nfs4", "nfs"), True),
    ("etc/fstab", "#" + NFS_LINE + "# " + NFS_LINE + "\nLABEL=nfs /srv ext4 nfs 0 0\n", False),
])
def test_the_nfs_client_stays_while_the_box_mounts_a_share_of_the_owners(tmp_path, table, text, refused):
    (tmp_path / table).parent.mkdir()
    (tmp_path / table).write_text(text)
    plan = install.data_plan("nfs-client", tmp_path, tmp_path / "none", tmp_path / "none")
    assert (plan["blocked"] == install.NFS_IN_USE) is refused
    for delete in (False, True):
        run = Runner(installed=False)
        if refused:
            with pytest.raises(AddonError, match="/etc/fstab"):
                install.remove("nfs-client", run, tmp_path, delete=delete)
            assert run.calls == []
        else:
            assert install.remove("nfs-client", run, tmp_path, delete=delete)["installed"] is False


@pytest.mark.parametrize("answers, refused", [
    ({"is-enabled": "enabled"}, True), ({"is-enabled": "disabled", "is-active": "active"}, True),
    ({"is-enabled": "masked", "is-active": "inactive"}, False), ({"is-enabled": "disabled"}, False), ({}, False),
])
def test_an_rpcbind_that_the_owner_uses_is_not_masked(tmp_path, answers, refused):
    class Box(Runner):
        def __call__(self, argv):
            r = super().__call__(argv)
            return subprocess.CompletedProcess(argv, 0, answers.get(argv[1], "") + "\n", "") if argv[1] in ("is-enabled", "is-active") else r
    run = Box()
    if refused:
        with pytest.raises(AddonError, match="rpcbind"):
            install.install("nfs-client", run, tmp_path)
        assert not [c for c in run.calls if "mask" in c or "env" in c]
    else:
        install.install("nfs-client", run, tmp_path)
        assert ["systemctl", "mask", "rpcbind.socket"] in run.calls
