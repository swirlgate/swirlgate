"""The console must come up when its certificate files are gone or unusable: a matching pair is never touched,
the install-time pair comes back when it is intact (same key), else a new self-signed pair is made, and the
doctor says so."""
import errno
import os
import subprocess
import tempfile
from pathlib import Path

import pytest

from swirlgate import console_cert, doctor

UNIT = Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-web.service"


def real(argv):
    return subprocess.run(argv, capture_output=True, text=True)


def pair(crt: Path, cn: str = "fw.example.net") -> None:
    crt.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-days", "30", "-subj", f"/CN={cn}", "-keyout", str(crt.with_suffix(".key")), "-out", str(crt)],
                   check=True, capture_output=True)


def served(root: Path) -> tuple[Path, Path]:
    return console_cert.paths_of(root)


def test_a_matching_pair_is_left_exactly_as_it_is(tmp_path):
    crt, key = served(tmp_path)
    pair(crt)
    before = crt.read_bytes(), key.read_bytes()
    assert console_cert.ensure(tmp_path, real) == {"made": None, "key_changed": False, "why": None}
    assert (crt.read_bytes(), key.read_bytes()) == before
    assert console_cert.read_state(tmp_path) == {}


def test_both_files_gone_a_new_self_signed_pair_is_made_for_the_host_name(tmp_path):
    out = console_cert.ensure(tmp_path, real, host="gw.example.net")
    crt, key = served(tmp_path)
    assert out["made"] == "new" and out["key_changed"] is True and "does not exist" in out["why"]
    assert console_cert.check_pair(crt, key) is None
    assert oct(key.stat().st_mode & 0o777) == "0o600"
    info = console_cert.cert_info(crt, real)
    assert info["self_signed"] and info["names"] == ["gw.example.net"] and info["subject"].endswith("gw.example.net")
    st = console_cert.read_state(tmp_path)
    assert st[console_cert.REMADE_KEY] is True and st["key_changed_at"] == st[console_cert.REMADE]


def test_a_key_that_does_not_belong_to_the_certificate_is_replaced(tmp_path):
    crt, key = served(tmp_path)
    pair(crt)
    other = tmp_path / "other.crt"
    pair(other)
    key.write_bytes(other.with_suffix(".key").read_bytes())
    assert console_cert.ensure(tmp_path, real, host="gw.example.net")["made"] == "new"
    assert console_cert.check_pair(crt, key) is None


def test_one_file_gone_counts_as_unusable(tmp_path):
    crt, key = served(tmp_path)
    pair(crt)
    key.unlink()
    assert console_cert.ensure(tmp_path, real, host="gw.example.net")["made"] == "new"


def test_the_saved_install_pair_comes_back_with_its_key_and_says_no_new_key(tmp_path):
    ss_crt, ss_key = console_cert._selfsigned_of(tmp_path)
    pair(ss_crt)
    out = console_cert.ensure(tmp_path, real)
    crt, key = served(tmp_path)
    assert out["made"] == "restored" and out["key_changed"] is False
    assert key.read_bytes() == ss_key.read_bytes() and crt.read_bytes() == ss_crt.read_bytes()
    assert "key_changed_at" not in console_cert.read_state(tmp_path)


def test_an_unusable_saved_pair_is_not_trusted(tmp_path):
    ss_crt, ss_key = console_cert._selfsigned_of(tmp_path)
    pair(ss_crt)
    ss_key.write_text("garbage")
    assert console_cert.ensure(tmp_path, real, host="gw.example.net")["made"] == "new"


def test_an_openssl_that_fails_raises_and_writes_nothing(tmp_path):
    with pytest.raises(console_cert.CertError, match="cannot make a certificate"):
        console_cert.ensure(tmp_path, lambda a: subprocess.CompletedProcess(a, 1, "", "no entropy"))
    assert not served(tmp_path)[0].exists() and not served(tmp_path)[1].exists()


def test_the_command_prints_what_the_owner_has_to_do_and_never_blocks_the_start(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(console_cert, "ensure", lambda root, run: {"made": "new", "key_changed": True, "why": "gone"})
    assert console_cert.main(["ensure"]) == 0
    assert "pair it again" in capsys.readouterr().out

    def broken(root, run):
        raise console_cert.CertError("cannot make a certificate: x")
    monkeypatch.setattr(console_cert, "ensure", broken)
    assert console_cert.main(["ensure"]) == 0
    assert "could not be made again" in capsys.readouterr().err
    assert console_cert.main(["nonsense"]) == 2


def test_the_unit_runs_it_as_root_before_the_console_and_ignores_its_failure():
    text = UNIT.read_text()
    pre = "ExecStartPre=-+/usr/bin/python3 -m swirlgate.console_cert ensure\n"
    assert pre in text and text.index(pre) < text.index("ExecStart=/usr/bin/python3 -m swirlgate.web.serve")


def doctor_root(tmp_path: Path, config: str = "") -> Path:
    cfg = tmp_path / doctor.CONFIG_FILE
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(config)
    return tmp_path


def test_the_doctor_says_a_new_key_needs_pairing_again_for_a_week_and_then_stops(tmp_path):
    root = doctor_root(tmp_path)
    console_cert.ensure(root, real, host="gw.example.net", now=1_000_000)
    c = doctor.check_console_cert(root, real, now=1_000_000 + 3600)
    assert c.level == "warn" and "new self-signed certificate" in c.detail and "pair it again" in c.detail
    assert doctor.check_console_cert(root, real, now=1_000_000 + 8 * 86400).level == "skip"


def test_the_doctor_says_a_restored_pair_keeps_the_key(tmp_path):
    root = doctor_root(tmp_path)
    pair(console_cert._selfsigned_of(root)[0])
    console_cert.ensure(root, real, now=1_000_000)
    c = doctor.check_console_cert(root, real, now=1_000_100)
    assert c.level == "warn" and "same key" in c.detail and "pair it again" not in c.detail


def test_a_box_that_never_lost_its_files_is_not_warned(tmp_path):
    root = doctor_root(tmp_path)
    assert doctor.check_console_cert(root, real).level == "skip"


def test_a_unit_sandbox_that_splits_the_two_directories_still_gives_the_console_a_pair(tmp_path, monkeypatch):
    """Every ReadWritePaths entry is a mount of its own in the unit's namespace: a rename across them is EXDEV."""
    real_rename = os.rename

    def rename(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        if src_dir_fd != dst_dir_fd:
            raise OSError(errno.EXDEV, "Invalid cross-device link")
        return real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(os, "rename", rename)
    assert console_cert.ensure(tmp_path, real, host="gw.example.net")["made"] == "new"
    crt, key = served(tmp_path)
    assert console_cert.check_pair(crt, key) is None
    assert sorted(p.name for p in crt.parent.iterdir()) == ["tls.crt", "tls.key"]


def test_a_read_only_keep_directory_still_gives_the_console_a_pair(tmp_path, monkeypatch):
    keep = tmp_path / console_cert.KEEP_DIR
    real_mkdtemp = tempfile.mkdtemp

    def mkdtemp(*a, dir=None, **k):
        if dir is not None and Path(dir) == keep:
            raise OSError(errno.EROFS, "Read-only file system")
        return real_mkdtemp(*a, dir=dir, **k)

    monkeypatch.setattr(tempfile, "mkdtemp", mkdtemp)
    assert console_cert.ensure(tmp_path, real, host="gw.example.net")["made"] == "new"
    assert console_cert.check_pair(*served(tmp_path)) is None


def test_a_read_only_keep_directory_does_not_stop_the_saved_pair_coming_back(tmp_path, monkeypatch):
    ss_crt, ss_key = console_cert._selfsigned_of(tmp_path)
    pair(ss_crt)
    # the old place holds a pair too: moving it would need to write the keep directory
    pair(served(tmp_path)[0].parent / "selfsigned.crt")

    def refuse(self, name, data, mode):
        raise OSError(errno.EROFS, "Read-only file system")

    monkeypatch.setattr(console_cert._Dirs, "keep_file", refuse)
    out = console_cert.ensure(tmp_path, real)
    assert out["made"] == "restored" and served(tmp_path)[1].read_bytes() == ss_key.read_bytes()


def test_the_unit_can_write_the_keep_directory_and_a_bad_file_never_ends_the_console_for_good():
    text = UNIT.read_text()
    assert "/var/lib/swirlgate/console-keys" in text.split("ReadWritePaths=", 1)[1].splitlines()[0]
    assert "StartLimitIntervalSec=0" in text and "RestartSec=" in text


def test_the_doctor_fails_while_the_served_files_are_unusable_and_says_why_the_repair_did_not_work(tmp_path):
    root = doctor_root(tmp_path)
    crt, key = served(root)
    crt.parent.mkdir(parents=True)
    crt.write_text("garbage")
    key.write_text("garbage")
    c = doctor.check_console_cert(root, real)
    assert c.level == "fail" and "cannot start" in c.detail and "ensure" in c.fix
    console_cert._note_failure(root, "Read-only file system")
    assert "Read-only file system" in doctor.check_console_cert(root, real).detail
    console_cert.ensure(root, real, host="gw.example.net")
    console_cert._note_failure(root, None)
    assert doctor.check_console_cert(root, real).level != "fail"
    assert console_cert.ENSURE_FAILED not in console_cert.read_state(root)


def test_the_command_remembers_a_failure_and_forgets_it_after_a_success(tmp_path, monkeypatch):
    monkeypatch.setattr(console_cert, "_p", lambda root, rel: tmp_path / rel)

    def broken(root, run):
        raise OSError("disk full")
    monkeypatch.setattr(console_cert, "ensure", broken)
    console_cert.main(["ensure"])
    assert "disk full" in console_cert.read_state(tmp_path)[console_cert.ENSURE_FAILED]["error"]
    monkeypatch.setattr(console_cert, "ensure", lambda root, run: {"made": None, "key_changed": False, "why": None})
    console_cert.main(["ensure"])
    assert console_cert.ENSURE_FAILED not in console_cert.read_state(tmp_path)


def test_a_new_self_signed_pair_is_a_servers_certificate_and_cannot_sign_another(tmp_path):
    console_cert.ensure(tmp_path, real, host="gw.example.net")
    crt, key = served(tmp_path)
    text = real(["openssl", "x509", "-in", str(crt), "-noout", "-text"]).stdout
    assert "CA:FALSE" in text and "CA:TRUE" not in text
    assert "Digital Signature" in text and "Certificate Sign" not in text and "TLS Web Server Authentication" in text
    leaf = tmp_path / "leaf"
    subprocess.run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj",
                    "/CN=other.example", "-keyout", f"{leaf}.key", "-out", f"{leaf}.csr"], check=True, capture_output=True)
    subprocess.run(["openssl", "x509", "-req", "-in", f"{leaf}.csr", "-CA", str(crt), "-CAkey", str(key),
                    "-CAcreateserial", "-days", "1", "-out", f"{leaf}.crt"], check=True, capture_output=True)
    assert real(["openssl", "verify", "-CAfile", str(crt), f"{leaf}.crt"]).returncode != 0
    assert real(["openssl", "verify", "-CAfile", str(crt), str(crt)]).returncode == 0      # itself is still trusted when pinned


def test_the_install_makes_its_first_pair_with_the_same_extensions():
    postinst = (UNIT.parent.parent / "debian/postinst").read_text()
    for ext in console_cert.SELF_SIGNED_EXT[1::2]:
        assert f'-addext "{ext}"' in postinst, ext


def self_signed(crt: Path, *ext: str, cn: str = "gw.example.net") -> None:
    """A self-signed pair with exactly these extensions (openssl's own default is a certificate that may sign)."""
    crt.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-days", "30", "-subj", f"/CN={cn}", *(a for e in ext for a in ("-addext", e)),
                    "-keyout", str(crt.with_suffix(".key")), "-out", str(crt)], check=True, capture_output=True)


def test_cert_info_reads_the_addresses_and_whether_it_may_sign(tmp_path):
    crt = tmp_path / "a.crt"
    self_signed(crt, "subjectAltName=DNS:gw.example.net,IP:192.0.2.1,DNS:gw,IP:2001:db8:0:10::1", "basicConstraints=critical,CA:FALSE")
    info = console_cert.cert_info(crt, real)
    assert info["names"] == ["gw.example.net", "gw"]
    assert info["addresses"] == ["192.0.2.1", "2001:db8:0:10::1"]
    assert info["ca"] is False and info["self_signed"] is True


def test_cert_info_of_a_certificate_with_an_address_alone_or_no_names_that_may_sign(tmp_path):
    self_signed(tmp_path / "ip.crt", "subjectAltName=IP:192.0.2.1", "basicConstraints=critical,CA:TRUE,pathlen:0")
    info = console_cert.cert_info(tmp_path / "ip.crt", real)
    assert (info["names"], info["addresses"], info["ca"]) == ([], ["192.0.2.1"], True)
    self_signed(tmp_path / "none.crt", cn="CA:FALSE DNS:gw")
    info = console_cert.cert_info(tmp_path / "none.crt", real)
    assert (info["names"], info["addresses"], info["ca"]) == ([], [], True)       # nothing is read out of the subject
