"""[[ssh_key]]: the key check, the config section, the rendered files, the doctor check."""
import subprocess

import pytest

from swirlgate import config, doctor, priv, sshkeys
from swirlgate.config import SshKey
from swirlgate.modules import ssh_keys
from tests.ssh_test_keys import EC, EC_FP, ED, ED_FP, R2, R3, R3_FP

BASE = '[[port]]\nname = "lan1"\nmac = "02:00:00:00:00:01"\n'


def keys_cfg(*pairs):
    return BASE + "".join(f'[[ssh_key]]\nuser = "{u}"\nkey = "{k}"\n' for u, k in pairs)


# --- the key check ---------------------------------------------------------------------------------

@pytest.mark.parametrize("line, fp", [(ED, ED_FP), (R3, R3_FP), (EC, EC_FP)])
def test_accepted_keys_and_their_fingerprints_match_ssh_keygen(line, fp):
    assert sshkeys.fingerprint(line) == fp
    assert sshkeys.normalize("  " + line.replace(" ", "   ", 1) + "  ") == line


@pytest.mark.parametrize("line, why", [
    (R2, "RSA key of 2048 bits"),
    ("ssh-dss AAAAB3NzaC1kc3MAAACB", "DSA"),
    ('command="/bin/sh" ' + ED, "options in front"),
    ("no-pty " + ED, "options in front"),
    ("ssh-ed25519", "missing"),
    ("ssh-ed25519 !!!notbase64", "base64"),
    ("ssh-rsa " + ED.split()[1], "not 'ssh-rsa'"),           # an ed25519 blob declared as RSA
    ("ssh-ed25519 AAAAC3NzaC1lZDI1", "cut short"),
    (ED + "\n" + R3, "one key per line"),
    (ED.rsplit(" ", 1)[0] + " bad\x07comment", "comment"),
    ("", "empty"),
    ("ecdsa-sha2-nistp999 AAAA", "not a key type"),
])
def test_refused_keys_say_why(line, why):
    with pytest.raises(sshkeys.SshKeyError, match=why):
        sshkeys.parse(line)


# --- the config section ----------------------------------------------------------------------------

def test_the_section_parses_and_round_trips():
    cfg, errors = config.loads(keys_cfg(("admin", ED), ("admin", R3), ("ops", EC)))
    assert not errors and [k.user for k in cfg.ssh_keys] == ["admin", "admin", "ops"]
    again, errors = config.loads(config.dumps(cfg))
    assert not errors and again.ssh_keys == cfg.ssh_keys


@pytest.mark.parametrize("user, key, path, why", [
    ("root", ED, "ssh_key[0].user", "not root"),
    ("Admin", ED, "ssh_key[0].user", "login name"),
    ("a b", ED, "ssh_key[0].user", "login name"),
    ("admin", R2, "ssh_key[0].key", "3072"),
    ("admin", "no-pty " + ED, "ssh_key[0].key", "options"),
])
def test_the_section_refuses(user, key, path, why):
    _, errors = config.loads(keys_cfg((user, key)))
    assert any(e.path == path and why in e.message for e in errors), errors


def test_the_same_key_twice_for_one_user_is_refused_but_for_two_users_is_fine():
    _, errors = config.loads(keys_cfg(("admin", ED), ("admin", ED.rsplit(" ", 1)[0] + " other")))
    assert any("listed twice" in e.message for e in errors)
    _, errors = config.loads(keys_cfg(("admin", ED), ("ops", ED)))
    assert not errors


def test_unknown_keys_in_the_table_are_refused():
    _, errors = config.loads(BASE + f'[[ssh_key]]\nuser = "admin"\nkey = "{ED}"\noptions = "x"\n')
    assert any(e.path == "ssh_key[0].options" for e in errors)


# --- the rendered files ----------------------------------------------------------------------------

def test_one_file_per_user_sorted_and_normalised():
    cfg, _ = config.loads(keys_cfg(("ops", EC), ("admin", R3), ("admin", ED)))
    files = ssh_keys.MODULE.render(cfg)
    assert sorted(files) == [ssh_keys.DIR / "admin.keys", ssh_keys.DIR / "ops.keys"]
    assert files[ssh_keys.DIR / "admin.keys"] == ssh_keys.HEADER + "".join(sorted([ED + "\n", R3 + "\n"]))
    assert files[ssh_keys.DIR / "ops.keys"] == ssh_keys.HEADER + EC + "\n"
    assert ssh_keys.MODULE.reload(set(files)) == []          # sshd reads the file at each login


def test_no_section_renders_nothing_and_a_bad_key_does_not_crash_a_preview():
    assert ssh_keys.MODULE.render(config.Config()) == {}
    cfg = config.Config(ssh_keys=[SshKey("admin", "junk"), SshKey("admin", ED)])
    assert ssh_keys.MODULE.render(cfg) == {ssh_keys.DIR / "admin.keys": ssh_keys.HEADER + ED + "\n"}


def test_the_sshd_dropin_reads_swirlgates_files_after_debians_defaults():
    text = open("packaging/ssh/09-swirlgate-keys.conf").read()
    line = next(l for l in text.splitlines() if l.startswith("AuthorizedKeysFile"))
    assert line.split()[1:] == [".ssh/authorized_keys", ".ssh/authorized_keys2", doctor.SWIRLGATE_KEYS]
    assert ssh_keys.DIR.as_posix() + "/%u.keys" == doctor.SWIRLGATE_KEYS


# --- doctor ----------------------------------------------------------------------------------------

def tree(root, cfg_text, users=("admin",)):
    (root / "etc/swirlgate").mkdir(parents=True)
    (root / "etc/swirlgate/swirlgate.toml").write_text(cfg_text)
    (root / "etc/passwd").write_text("".join(f"{u}:x:1000:1000::/home/{u}:/bin/bash\n" for u in users))
    (root / "usr/sbin").mkdir(parents=True)
    (root / "usr/sbin/sshd").write_text("")


def sshd_t(files):
    return lambda argv: subprocess.CompletedProcess(argv, 0, f"port 22\nauthorizedkeysfile {files}\n", "")


def test_doctor_ok_when_sshd_reads_the_keys(tmp_path):
    tree(tmp_path, keys_cfg(("admin", ED)))
    c = doctor.check_ssh_keys(tmp_path, sshd_t(f".ssh/authorized_keys {doctor.SWIRLGATE_KEYS}"), True)
    assert c.level == "ok" and c.detail == "1 key for admin"


def test_doctor_fails_when_sshd_does_not_read_them(tmp_path):
    tree(tmp_path, keys_cfg(("admin", ED)))
    c = doctor.check_ssh_keys(tmp_path, sshd_t(".ssh/authorized_keys"), True)
    assert c.level == "fail" and "09-swirlgate-keys.conf" in c.fix


def test_doctor_warns_about_a_user_the_box_lacks(tmp_path):
    tree(tmp_path, keys_cfg(("admin", ED), ("ghost", R3)))
    c = doctor.check_ssh_keys(tmp_path, sshd_t(doctor.SWIRLGATE_KEYS), True)
    assert c.level == "warn" and c.detail.endswith("ghost")


def test_doctor_without_keys_or_root(tmp_path):
    tree(tmp_path, BASE)
    assert doctor.check_ssh_keys(tmp_path, sshd_t(""), True).level == "ok"
    (tmp_path / "etc/swirlgate/swirlgate.toml").write_text(keys_cfg(("admin", ED)))
    assert doctor.check_ssh_keys(tmp_path, sshd_t(""), False).level == "skip"


def test_the_doctor_verb_prints_one_json_line(monkeypatch, capsys):
    import json
    monkeypatch.setattr(doctor, "run_all", lambda: [doctor.Check("x", "warn", "d", "f")])
    assert priv.main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    (check,) = json.loads(out)["checks"]
    assert {k: check[k] for k in ("name", "level", "detail", "fix")} == {"name": "x", "level": "warn", "detail": "d", "fix": "f"}
    assert check["key"] and check["accepted"] is None       # its finding key; nobody accepted it


def test_a_key_pasted_with_its_line_end_is_one_key():
    """A browser sends a textarea's line end as CR LF, and a key copied from a terminal usually ends with one."""
    from tests.ssh_test_keys import ED
    for end in ("\n", "\r\n", "\r\n\r\n", " \r\n"):
        assert sshkeys.normalize(ED + end) == ED
    for two in (ED + "\r\n" + ED, ED.replace(" ", "\r\n", 1)):
        with pytest.raises(sshkeys.SshKeyError, match="one key per line"):
            sshkeys.normalize(two)
