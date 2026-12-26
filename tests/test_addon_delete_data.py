"""Removing an add-on and deleting its data: exactly the manifest's data paths go, nothing outside them, nothing
through a link or across a mount point; a path that cannot go is named and the rest still goes; the root helper
refuses while a configuration still names the add-on; and a later install starts as a first install."""
import json
import os
import subprocess
from pathlib import Path

import pytest

from swirlgate import priv
from swirlgate.addons import REGISTRY, Addon, install
from swirlgate.addons.install import AddonError
from swirlgate.apply import Paths
from tests.test_addons import Runner

DATA_ADDONS = [n for n, a in REGISTRY.items() if not a.builtin]


def populate(root: Path, name: str) -> list[Path]:
    """Every data path of the add-on, as a directory with a nested file (and a hidden one)."""
    made = []
    for k in REGISTRY[name].keeps:
        d = root / k.lstrip("/")
        (d / "sub" / "deeper").mkdir(parents=True)
        (d / "sub" / "deeper" / "file").write_text("x")
        (d / ".hidden").write_text("y")
        made.append(d)
    return made


def bystanders(root: Path) -> dict[Path, str]:
    """What is next to the data and must survive: swirlgate's own files, another add-on's data, the system's."""
    files = {"etc/swirlgate/swirlgate.toml": "cfg", "etc/swirlgate/suricata.local.rules": "mine",
             "etc/swirlgate/sources/other/x.secret": "o", "var/lib/swirlgate/console/accounts.db": "db",
             "etc/swirlgate/history/1.toml": "h", "etc/passwd": "root:x", "var/log/syslog": "log",
             "etc/swirlgate/ipsec-not-ours/file": "n", "etc/crowdsec-other/file": "n"}
    out = {}
    for rel, text in files.items():
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
        out[f] = text
    return out


class Kept(Runner):
    """dpkg still has the package's configuration files: there is something to purge."""

    def __call__(self, argv):
        if argv[0] == "dpkg-query":
            self.calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, "config-files 1.0", "")
        return super().__call__(argv)


def deleted_with_data(name, tmp_path, **kw):
    run = Kept(installed=False, **kw)
    return install.remove(name, run, root=tmp_path, delete=True), run


# --- what goes, per add-on

@pytest.mark.parametrize("name", DATA_ADDONS)
def test_every_data_path_of_the_manifest_is_deleted_and_nothing_else(name, tmp_path):
    made = populate(tmp_path, name)
    keep = bystanders(tmp_path)
    for other in DATA_ADDONS:                    # the other add-ons' data is not this one's to delete
        if other != name:
            for d in populate(tmp_path, other):
                keep.setdefault(d / ".hidden", "y")
    out, run = deleted_with_data(name, tmp_path)
    assert out["installed"] is False and out["left"] == [] and out["kept"] == []
    assert out["deleted"] == [k for k in REGISTRY[name].keeps]
    assert not any(d.exists() for d in made)
    for f, text in keep.items():
        # a path that another add-on lists survives, unless it lies under this add-on's own data
        under_ours = any(str(f).startswith(str(d) + os.sep) for d in made)
        assert f.exists() != under_ours, f
        if not under_ours:
            assert f.read_text() == text


@pytest.mark.parametrize("name", DATA_ADDONS)
def test_the_packages_are_purged_not_only_removed(name, tmp_path):
    _, run = deleted_with_data(name, tmp_path)
    words = {w for c in run.calls for w in c}
    assert "purge" in words and "remove" not in words and "autoremove" not in words
    if REGISTRY[name].units or REGISTRY[name].timers:
        assert run.index("apt-get -q -y -o DPkg::Lock::Timeout=120 purge") > run.index("disable --now")
    assert ["systemctl", "reset-failed"] not in run.calls          # bare, it clears the failed units of the whole box


def test_a_plain_removal_is_unchanged_and_deletes_nothing(tmp_path):
    made = populate(tmp_path, "openvpn")
    out = install.remove("openvpn", Runner(installed=False), root=tmp_path)
    assert "deleted" not in out and "left" not in out and out["kept"] == list(REGISTRY["openvpn"].keeps)
    assert all(d.exists() for d in made)


def test_the_secrets_stored_for_an_add_on_are_part_of_its_data(tmp_path):
    """Written by the same code the secret verbs use, so a new location there fails here."""
    from swirlgate import crowdsec_console, ipsec_psk, suricata_sources
    written = {"ipsec": ipsec_psk.write(tmp_path, "site1", "k" * 32),
               "suricata": suricata_sources.write(tmp_path, "vendor/name", "c" * 16),
               "crowdsec": crowdsec_console.write(tmp_path, "Enr0llmentKey2026")}
    for name, f in written.items():
        assert f.is_file(), name
        out, _ = deleted_with_data(name, tmp_path)
        assert not f.exists(), name
        assert out["left"] == []


# --- the manifest's own paths are checked again before anything is deleted

@pytest.mark.parametrize("bad", ["/", "/etc", "/var/lib", "etc/x", "/etc/../x", "/etc//x", "/etc/./x", "/etc/swirlgate",
                                 "/var/lib/swirlgate", "/var/lib/swirlgate/console", "/usr/lib/x", "/root/x"])
def test_a_manifest_path_outside_what_may_be_deleted_stops_everything_before_apt(bad, monkeypatch, tmp_path):
    victim = tmp_path / "etc/x"
    victim.mkdir(parents=True)
    monkeypatch.setitem(REGISTRY, "demo", Addon(name="demo", title="Demo", summary="", packages=("demo",),
                                                 keeps=("/etc/ok-dir", bad)))
    run = Runner(installed=False)
    with pytest.raises(AddonError, match="not one swirlgate deletes"):
        install.remove("demo", run, root=tmp_path, delete=True)
    assert run.calls == [] and victim.exists()


def test_every_registry_data_path_passes_the_check_and_stays_off_swirlgates_state():
    for name in DATA_ADDONS:
        assert install._data_paths(REGISTRY[name]) == list(REGISTRY[name].keeps)
        for k in REGISTRY[name].keeps:
            assert not k.startswith("/var/lib/swirlgate") and k != "/etc/swirlgate"
            assert not k.endswith((".toml", "local.rules"))


def test_the_data_paths_of_two_add_ons_never_nest():
    paths = [(n, k) for n in DATA_ADDONS for k in REGISTRY[n].keeps]
    for n1, a in paths:
        for n2, b in paths:
            if (n1, a) != (n2, b):
                assert not (b + "/").startswith(a + "/"), (a, b)


# --- no way out of the tree

def test_a_data_path_that_is_a_link_is_left_alone_and_its_target_is_untouched(tmp_path):
    target = tmp_path / "elsewhere"
    (target / "precious").mkdir(parents=True)
    (target / "precious/file").write_text("keep")
    link = tmp_path / "etc/crowdsec"
    link.parent.mkdir(parents=True)
    link.symlink_to(target)
    (tmp_path / "var/lib/crowdsec").mkdir(parents=True)
    out, _ = deleted_with_data("crowdsec", tmp_path)
    assert out["installed"] is False
    assert out["left"] == [{"path": "/etc/crowdsec", "why": "is a symbolic link: left alone"}]
    assert link.is_symlink() and (target / "precious/file").read_text() == "keep"
    assert out["deleted"] == ["/var/lib/crowdsec"] and out["kept"] == ["/etc/crowdsec"]


def test_a_link_inside_the_tree_is_removed_as_a_link_and_never_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file").write_text("keep")
    d = tmp_path / "etc/openvpn"
    d.mkdir(parents=True)
    (d / "dir-link").symlink_to(outside)
    (d / "file-link").symlink_to(outside / "file")
    (d / "dangling").symlink_to(tmp_path / "nowhere")
    out, _ = deleted_with_data("openvpn", tmp_path)
    assert out["deleted"] == ["/etc/openvpn"] and out["left"] == []
    assert not d.exists() and (outside / "file").read_text() == "keep"


def test_a_link_in_a_directory_above_the_data_path_is_left_alone(tmp_path):
    real = tmp_path / "real-etc-swirlgate"
    (real / "openvpn").mkdir(parents=True)
    (real / "openvpn/ca.key").write_text("keep")
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/swirlgate").symlink_to(real)
    out, _ = deleted_with_data("openvpn", tmp_path)
    assert out["left"] == [{"path": "/etc/swirlgate/openvpn",
                            "why": "a directory above it is a symbolic link: left alone"}]
    assert (real / "openvpn/ca.key").read_text() == "keep"


def test_a_mount_point_is_named_and_not_entered(monkeypatch, tmp_path):
    zeek = tmp_path / "opt/zeek"
    (zeek / "logs").mkdir(parents=True)
    (zeek / "logs/current.log").write_text("keep")
    (zeek / "etc").mkdir()
    (zeek / "etc/node.cfg").write_text("gone")
    logs_ino = os.stat(zeek / "logs").st_ino
    monkeypatch.setattr(install, "_dev_of", lambda st: 99 if st.st_ino == logs_ino else st.st_dev)
    out, _ = deleted_with_data("zeek", tmp_path)
    assert out["installed"] is False and out["deleted"] == []
    assert out["left"] == [{"path": "/opt/zeek/logs", "why": "is a mount point: left alone"}]
    assert (zeek / "logs/current.log").read_text() == "keep" and not (zeek / "etc").exists()
    assert out["kept"] == ["/opt/zeek"]


def test_a_data_path_that_is_a_mount_point_is_left_whole(monkeypatch, tmp_path):
    d = tmp_path / "opt/zeek"
    d.mkdir(parents=True)
    (d / "f").write_text("keep")
    ino = os.stat(d).st_ino
    monkeypatch.setattr(install, "_dev_of", lambda st: 99 if st.st_ino == ino else st.st_dev)
    out, _ = deleted_with_data("zeek", tmp_path)
    assert out["left"] == [{"path": "/opt/zeek", "why": "is a mount point: left alone"}]
    assert (d / "f").read_text() == "keep"


# --- a failure is named, the rest goes, and the removal stands

def test_a_file_that_cannot_be_deleted_is_named_and_everything_else_is_deleted(monkeypatch, tmp_path):
    made = populate(tmp_path, "suricata")
    stuck = tmp_path / "var/lib/suricata/sub/deeper/file"
    real_unlink = os.unlink

    def unlink(path, *a, **kw):
        if path == "file" and kw.get("dir_fd") is not None and os.fstat(kw["dir_fd"]).st_ino == stuck.parent.stat().st_ino:
            raise PermissionError(1, "Operation not permitted")
        return real_unlink(path, *a, **kw)
    monkeypatch.setattr(os, "unlink", unlink)
    out, _ = deleted_with_data("suricata", tmp_path)
    assert out["installed"] is False
    assert out["left"] == [{"path": "/var/lib/suricata/sub/deeper/file", "why": "Operation not permitted"}]
    assert set(out["deleted"]) == {"/etc/suricata", "/var/log/suricata", "/etc/swirlgate/sources/suricata"}
    assert out["kept"] == ["/var/lib/suricata"]
    assert stuck.exists() and not made[0].exists() and (tmp_path / "var/lib/suricata/.hidden").exists() is False


def test_a_long_list_of_failures_is_cut_and_counted(monkeypatch, tmp_path):
    d = tmp_path / "opt/zeek"
    d.mkdir(parents=True)
    for i in range(30):
        (d / f"f{i}").write_text("x")
    real_unlink = os.unlink

    def unlink(path, *a, **kw):
        if kw.get("dir_fd") is not None:
            raise PermissionError(1, "Operation not permitted")
        return real_unlink(path, *a, **kw)
    monkeypatch.setattr(os, "unlink", unlink)
    out, _ = deleted_with_data("zeek", tmp_path)
    assert len(out["left"]) == install.MAX_LEFT_REPORTED and out["left_more"] == 10


def test_a_failed_purge_deletes_nothing(tmp_path):
    made = populate(tmp_path, "crowdsec")
    run = Runner(fail={"purge": "E: oops"})
    with pytest.raises(AddonError, match="apt-get purge failed"):
        install.remove("crowdsec", run, root=tmp_path, delete=True)
    assert all(d.exists() for d in made)


class PurgeTakesSome(Runner):
    """apt's purge removes some of the listed paths itself (the package owns its configuration directory)."""
    def __init__(self, root, owned, **kw):
        super().__init__(installed=False, **kw)
        self.root, self.owned = root, owned

    def __call__(self, argv):
        if "purge" in argv:
            import shutil
            for k in self.owned:
                shutil.rmtree(self.root / k.lstrip("/"))
        return super().__call__(argv)


@pytest.mark.parametrize("name", DATA_ADDONS)
def test_a_path_the_purge_removed_is_reported_as_deleted_like_one_swirlgate_removed(name, tmp_path):
    """The result and the audit row answer "which of the listed paths existed and are gone", whoever removed
    them: a purge that took the configuration directory first must not turn the answer into "nothing"."""
    made = populate(tmp_path, name)
    keeps = list(REGISTRY[name].keeps)
    run = PurgeTakesSome(tmp_path, keeps[:1])
    out = install.remove(name, run, root=tmp_path, delete=True)
    assert out["deleted"] == keeps and out["left"] == [] and out["kept"] == []
    assert not any(d.exists() for d in made)


def test_a_path_that_was_never_there_is_not_claimed_as_deleted(tmp_path):
    made = populate(tmp_path, "crowdsec")
    import shutil
    shutil.rmtree(made[0])
    out = install.remove("crowdsec", Runner(installed=False), root=tmp_path, delete=True)
    assert out["deleted"] == list(REGISTRY["crowdsec"].keeps)[1:]


def test_a_path_that_stays_is_left_with_its_reason_not_deleted(monkeypatch, tmp_path):
    populate(tmp_path, "crowdsec")
    keeps = list(REGISTRY["crowdsec"].keeps)
    link = tmp_path / keeps[1].lstrip("/")
    import shutil
    shutil.rmtree(link)
    link.symlink_to(tmp_path)
    out = install.remove("crowdsec", PurgeTakesSome(tmp_path, keeps[:1]), root=tmp_path, delete=True)
    assert out["deleted"] == keeps[:1] + keeps[2:]
    assert [l["path"] for l in out["left"]] == keeps[1:2] and out["kept"] == keeps[1:2]


def test_the_builtin_add_on_has_no_data_to_delete(tmp_path):
    run = Runner()
    with pytest.raises(AddonError, match="no data of its own"):
        install.remove("ai", run, root=tmp_path, delete=True)
    assert run.calls == []


# --- a later install is a first install

# (the brain is switched on with a pairing: tests/test_brain_local.py)
@pytest.mark.parametrize("name", [n for n in DATA_ADDONS if n != "brain"])
def test_installing_again_after_the_deletion_does_what_a_first_install_does(name, tmp_path):
    populate(tmp_path, name)
    deleted_with_data(name, tmp_path)
    fresh_root = tmp_path / "fresh"
    fresh_root.mkdir()
    fpr = REGISTRY[name].source.key_fingerprint if REGISTRY[name].source else "A" * 40
    calls = []
    for root in (tmp_path, fresh_root):
        run = Runner(fpr=fpr)
        out = install.install(name, run, root, fetch_key=lambda url: b"key")
        assert out["installed"] is True
        calls.append([["TMPFILE" if a.endswith(("key.asc", ".debconf")) else a.replace(str(root), "ROOT") for a in c]
                      for c in run.calls])
    assert calls[0] == calls[1]
    # nothing the install runs reads a data path: they are all absent in both roots and it did not matter
    assert not any(os.path.lexists(tmp_path / k.lstrip("/")) for k in REGISTRY[name].keeps)


# --- the root helper

class Helper:
    def __init__(self, tmp_path, monkeypatch, capsys):
        self.root, self.capsys, self.audits = tmp_path, capsys, []
        self.paths = Paths(tmp_path)
        self.staged = tmp_path / "var/lib/swirlgate/console/staged.toml"
        self.staged.parent.mkdir(parents=True)
        self.paths.running.parent.mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(priv, "_audit", lambda a, d, who, limit=200: self.audits.append((a, d, who, limit)) or True)
        monkeypatch.setattr("sys.stdin", __import__("io").StringIO("alice\n"))

    def ask(self, *argv, run=None):
        code = priv.main(list(argv), self.paths, run or Runner(installed=False), self.staged)
        return code, json.loads(self.capsys.readouterr().out)


@pytest.fixture
def helper(tmp_path, monkeypatch, capsys):
    return Helper(tmp_path, monkeypatch, capsys)


def test_the_helper_deletes_the_data_and_audits_the_paths_not_the_contents(helper):
    populate(helper.root, "openvpn")
    (helper.root / "etc/openvpn/secret.key").write_text("TOP-SECRET-CONTENT")
    code, out = helper.ask("addon-remove-data", "openvpn")
    assert code == 0 and out["installed"] is False and out["deleted"] == ["/etc/swirlgate/openvpn", "/etc/openvpn"]
    (action, detail, actor, limit), = helper.audits
    assert action == "addon.remove_data" and actor == "alice" and limit == 500
    assert detail == "openvpn: deleted /etc/swirlgate/openvpn, /etc/openvpn"
    assert "TOP-SECRET" not in detail and "ca.key" not in detail


def test_the_audit_row_of_a_partial_deletion_names_what_is_left(helper):
    target = helper.root / "elsewhere"
    target.mkdir()
    (helper.root / "etc").mkdir(exist_ok=True)
    (helper.root / "etc/crowdsec").symlink_to(target)
    (helper.root / "var/lib/crowdsec").mkdir(parents=True)
    code, out = helper.ask("addon-remove-data", "crowdsec")
    assert code == 0 and out["left"][0]["path"] == "/etc/crowdsec"
    assert helper.audits[0][1] == "crowdsec: deleted /var/lib/crowdsec; left /etc/crowdsec"


def test_the_plain_removal_writes_no_deletion_row(helper):
    populate(helper.root, "openvpn")
    code, out = helper.ask("addon-remove", "openvpn")
    assert code == 0 and helper.audits == [] and (helper.root / "etc/openvpn").is_dir()


@pytest.mark.parametrize("name,section", [("openvpn", "[openvpn]\nclients = []\n"), ("crowdsec", "[crowdsec]\n"),
                                           ("suricata", "[suricata]\nenabled = true\n"),
                                           ("zeek", "[zeek]\nenabled = true\n"),
                                           ("unbound", "[unbound]\nenabled = true\n"),
                                           ("ipsec", '[[ipsec]]\nname = "site1"\n')])
@pytest.mark.parametrize("where", ["running", "staged", "on trial", "boot fallback"])
def test_data_is_not_deleted_while_a_configuration_still_names_the_add_on(name, section, where, helper):
    populate(helper.root, name)
    target = {"running": helper.paths.running, "staged": helper.staged, "on trial": helper.paths.pending,
              "boot fallback": helper.paths.history / "20261101-100000.toml"}[where]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(section)
    if where == "boot fallback":
        helper.paths.state_file.write_text(json.dumps({"state": "idle", "boot_fallback": {"used": target.name}}))
    code, out = helper.ask("addon-remove-data", name)
    assert code == 2 and where in out["error"] and "take it out" in out["error"]
    assert all((helper.root / k.lstrip("/")).is_dir() for k in REGISTRY[name].keeps)
    assert helper.audits == []
    plan = helper.ask("addon-data", name)[1]
    assert plan["blocked"] == out["error"] and plan["paths"] == list(REGISTRY[name].keeps)


def test_a_switched_off_section_does_not_hold_the_data_back(helper):
    populate(helper.root, "suricata")
    helper.paths.running.write_text("[suricata]\nenabled = false\n")
    assert helper.ask("addon-remove-data", "suricata")[0] == 0


def test_a_configuration_that_cannot_be_parsed_holds_the_data_back(helper):
    populate(helper.root, "zeek")
    helper.staged.write_text("[zeek\n")
    code, out = helper.ask("addon-remove-data", "zeek")
    assert code == 2 and "could not be parsed" in out["error"] and (helper.root / "opt/zeek").is_dir()


def test_the_plain_removal_is_still_allowed_while_the_configuration_names_the_add_on(helper):
    populate(helper.root, "openvpn")
    helper.paths.running.write_text("[openvpn]\n")
    assert helper.ask("addon-remove", "openvpn")[0] == 0


def test_the_ai_add_ons_removal_rules_and_its_lack_of_data(helper):
    code, out = helper.ask("addon-remove-data", "ai")
    assert code == 2 and "no data of its own" in out["error"]
    assert helper.ask("addon-data", "ai")[1]["blocked"].startswith("the AI add-on has no data")


def test_an_unknown_name_is_refused_by_both_verbs(helper):
    assert helper.ask("addon-remove-data", "netcat")[0] == 2
    assert helper.ask("addon-data", "netcat")[0] == 2


def test_the_helper_takes_a_name_and_never_a_path(helper):
    from swirlgate import verbs
    assert verbs.check_args(["addon-remove-data", "openvpn", "/etc"]) is None
    assert verbs.check_args(["addon-remove-data"]) is None
    v = verbs.VERBS["addon-remove-data"]
    assert v.argnames == ("NAME",) and v.console and not v.read_only and v.stdin == verbs.STDIN_ACTOR
    assert verbs.VERBS["addon-data"].read_only
    helper.root.joinpath("etc/x").mkdir(parents=True)
    assert helper.ask("addon-remove-data", "../etc/x")[0] == 2 and (helper.root / "etc/x").is_dir()


def test_the_listing_names_only_the_paths_that_exist(helper):
    (helper.root / "etc/swirlgate/openvpn").mkdir(parents=True)
    out = helper.ask("addon-data", "openvpn")[1]
    assert out == {"name": "openvpn", "paths": ["/etc/swirlgate/openvpn"], "blocked": None}


# --- the command line

class Socket:
    """What `swirlgate addon-remove` asks the root helper, and what it answers."""
    def __init__(self, monkeypatch, plan=None, final=None, final_code=0):
        from swirlgate import privsock
        self.asked = []
        self.plan = plan if plan is not None else {"name": "openvpn", "paths": ["/etc/swirlgate/openvpn"],
                                                    "blocked": None}
        self.final = final if final is not None else {"installed": False, "deleted": ["/etc/swirlgate/openvpn"],
                                                      "left": []}
        self.final_code = final_code
        monkeypatch.setattr(privsock, "request", self)

    def __call__(self, argv, input=""):
        self.asked.append((argv, input))
        if argv[0] == "addon-data":
            return 0, json.dumps(self.plan) + "\n", ""
        if argv[0] == "addon-remove-data":
            return self.final_code, json.dumps(self.final) + "\n", ""
        return 0, "{}\n", ""

    @property
    def verbs(self):
        return [a[0][0] for a in self.asked]


@pytest.fixture
def cli(monkeypatch):
    from swirlgate import cli as cli_mod
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    return cli_mod


def test_without_the_option_the_command_is_the_plain_removal(cli, monkeypatch, capsys):
    sock = Socket(monkeypatch)
    assert cli.main(["addon-remove", "openvpn"]) == 0
    assert sock.asked == [(["addon-remove", "openvpn"], cli._who() + "\n")]


def test_the_option_without_yes_and_without_a_terminal_refuses_and_deletes_nothing(cli, monkeypatch, capsys):
    sock = Socket(monkeypatch)
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO("y\n"))      # not a terminal
    assert cli.main(["addon-remove", "openvpn", "--delete-data"]) == 2
    err = capsys.readouterr()
    assert "pass --yes" in err.err and "/etc/swirlgate/openvpn" in err.out
    assert sock.verbs == ["addon-data"]


@pytest.mark.parametrize("answer,deleted", [("y", True), ("yes", True), ("", False), ("n", False), ("maybe", False)])
def test_on_a_terminal_only_a_yes_deletes(cli, monkeypatch, capsys, answer, deleted):
    sock = Socket(monkeypatch)
    monkeypatch.setattr("sys.stdin", type("T", (), {"isatty": lambda self: True, "readline": lambda self: ""})())
    monkeypatch.setattr("builtins.input", lambda prompt="": answer)
    code = cli.main(["addon-remove", "openvpn", "--delete-data"])
    assert ("addon-remove-data" in sock.verbs) is deleted and code == (0 if deleted else 2)
    if not deleted:
        assert "left as it was" in capsys.readouterr().out


def test_yes_deletes_without_asking_and_names_the_acting_account(cli, monkeypatch, capsys):
    sock = Socket(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda prompt="": pytest.fail("asked"))
    assert cli.main(["addon-remove", "openvpn", "--delete-data", "--yes"]) == 0
    assert sock.verbs == ["addon-data", "addon-remove-data"]
    argv, who = sock.asked[1]
    assert argv == ["addon-remove-data", "openvpn"] and who == cli._who() + "\n"
    assert "deleted: /etc/swirlgate/openvpn" in capsys.readouterr().out


def test_yes_alone_does_nothing_destructive(cli, monkeypatch, capsys):
    sock = Socket(monkeypatch)
    assert cli.main(["addon-remove", "openvpn", "--yes"]) == 2 and sock.asked == []


def test_a_refusal_by_the_helper_stops_before_the_question(cli, monkeypatch, capsys):
    sock = Socket(monkeypatch, plan={"name": "openvpn", "paths": [], "blocked": "the running configuration still has [openvpn]"})
    assert cli.main(["addon-remove", "openvpn", "--delete-data", "--yes"]) == 2
    assert "still has [openvpn]" in capsys.readouterr().err and sock.verbs == ["addon-data"]


def test_what_could_not_be_deleted_is_named_and_the_exit_code_says_so(cli, monkeypatch, capsys):
    Socket(monkeypatch, final={"installed": False, "deleted": ["/etc/openvpn"],
                               "left": [{"path": "/opt/zeek/logs", "why": "is a mount point: left alone"}], "left_more": 3})
    assert cli.main(["addon-remove", "openvpn", "--delete-data", "--yes"]) == 1
    out = capsys.readouterr()
    assert "openvpn is removed" in out.out and "NOT deleted: /opt/zeek/logs (is a mount point: left alone)" in out.err
    assert "and 3 more" in out.err


def test_the_command_needs_root(cli, monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    sock = Socket(monkeypatch)
    assert cli.main(["addon-remove", "openvpn", "--delete-data", "--yes"]) == 2 and sock.asked == []
