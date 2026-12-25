"""The console must come up when its certificate files are gone or unusable: a matching pair is never touched,
the install-time pair comes back when it is intact (same key), else a new self-signed pair is made, and the
doctor says so."""
import errno
import ipaddress
import json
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
    assert "switch it on again" in capsys.readouterr().out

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


def test_the_doctor_says_a_new_key_needs_the_brain_switched_on_again_for_a_week_and_then_stops(tmp_path):
    root = doctor_root(tmp_path)
    console_cert.ensure(root, real, host="gw.example.net", now=1_000_000)
    c = doctor.check_console_cert(root, real, now=1_000_000 + 3600)
    assert c.level == "warn" and "new self-signed certificate" in c.detail and "switch it on again" in c.detail
    assert doctor.check_console_cert(root, real, now=1_000_000 + 8 * 86400).level == "skip"


def test_the_doctor_says_a_restored_pair_keeps_the_key(tmp_path):
    root = doctor_root(tmp_path)
    pair(console_cert._selfsigned_of(root)[0])
    console_cert.ensure(root, real, now=1_000_000)
    c = doctor.check_console_cert(root, real, now=1_000_100)
    assert c.level == "warn" and "same key" in c.detail and "switch it on again" not in c.detail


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


# --- the names of the self-signed certificate ---------------------------------------------------

ADDRESSES = ["192.0.2.1", "2001:db8:0:10::1"]
SERVER_ONLY = ("basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature", "extendedKeyUsage=serverAuth")


class Named:
    """A box that serves a self-signed certificate for its host name alone, and the names its config gives it."""

    def __init__(self, root: Path):
        self.root = root
        self.crt, self.key = served(root)
        self.calls: list[list[str]] = []
        self_signed(self.crt, "subjectAltName=DNS:gw", *SERVER_ONLY, cn="gw")
        self.want("gw", ADDRESSES)

    def _run_file(self, path: Path) -> Path:
        p = self.root / str(path).lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def want(self, host, addresses):
        self._run_file(console_cert.NAMES).write_text(json.dumps({"host": host, "addresses": addresses}))

    def settings(self, **doc):
        self._run_file(console_cert.SETTINGS).write_text(json.dumps(doc))

    def run(self, argv):
        self.calls.append(argv)
        return real(argv) if argv[0] == "openssl" else subprocess.CompletedProcess(argv, 0, "", "")

    def renew(self) -> dict:
        self.calls.clear()
        return console_cert.renew(self.root, self.run)

    def restarts(self) -> int:
        return sum(c[0] == "systemd-run" for c in self.calls)

    def files(self) -> tuple[bytes, bytes]:
        return self.crt.read_bytes(), self.key.read_bytes()

    def verify(self, address: str) -> int:
        """A client that trusts exactly this certificate and checks the address it connected to."""
        return real(["openssl", "verify", "-x509_strict", "-CAfile", str(self.crt), "-verify_ip", address, str(self.crt)]).returncode


@pytest.fixture
def named(tmp_path):
    return Named(tmp_path)


RENAMED = {"ok": True, "action": "renamed", "error": None}
NOTHING = {"ok": True, "action": "none", "error": None}


def test_a_certificate_without_the_addresses_is_made_again_from_the_same_key(named):
    old_crt, old_key = named.files()
    assert named.renew() == RENAMED
    crt, key = named.files()
    assert key == old_key and crt != old_crt and console_cert.check_pair(named.crt, named.key) is None
    info = console_cert.cert_info(named.crt, real)
    assert info["names"] == ["gw"] and info["addresses"] == ADDRESSES
    assert info["ca"] is False and info["self_signed"] and info["days_left"] >= 3648
    assert info["subject"].replace(" ", "") == "CN=gw"
    text = real(["openssl", "x509", "-in", str(named.crt), "-noout", "-text"]).stdout
    assert "Digital Signature" in text and "Certificate Sign" not in text and "TLS Web Server Authentication" in text
    assert oct(named.crt.stat().st_mode & 0o777) == "0o644" and named.restarts() == 1
    state = console_cert.read_state(named.root)
    assert (state["ok"], state["action"], state["mode"]) == (True, "renamed", "self-signed")
    assert "key_changed_at" not in state                                # a paired brain has nothing to do
    assert list((named.root / console_cert.KEEP_DIR).iterdir()) == []   # no copy of the key is left behind


def test_a_client_that_trusts_the_certificate_accepts_the_boxs_addresses_and_no_other(named):
    assert named.verify("192.0.2.1") != 0                               # before: the host name alone
    named.renew()
    assert named.verify("192.0.2.1") == 0 and named.verify("2001:db8:0:10::1") == 0
    assert named.verify("192.0.2.2") != 0 and named.verify("2001:db8:0:10::2") != 0


def test_a_certificate_with_the_right_names_is_left_as_it_is(named):
    named.renew()
    before = named.files(), named.crt.stat().st_ino, console_cert.read_state(named.root)
    named.want("GW", [str(ipaddress.ip_address(a).exploded) for a in reversed(ADDRESSES)])
    assert named.renew() == NOTHING                                     # order, case and spelling are not names
    assert (named.files(), named.crt.stat().st_ino, console_cert.read_state(named.root)) == before
    assert named.restarts() == 0


@pytest.mark.parametrize("host, addresses", [("other", ADDRESSES), ("gw", ["192.0.2.9", ADDRESSES[1]]), ("gw", [])])
def test_a_new_host_name_and_a_new_or_dropped_address_make_it_again(named, host, addresses):
    named.renew()
    key = named.key.read_bytes()
    named.want(host, addresses)
    assert named.renew() == RENAMED and named.key.read_bytes() == key
    info = console_cert.cert_info(named.crt, real)
    assert info["names"] == [host] and info["addresses"] == addresses


def test_a_certificate_that_may_sign_others_is_made_again_though_its_names_are_right(named):
    self_signed(named.crt, "subjectAltName=DNS:gw," + ",".join(f"IP:{a}" for a in ADDRESSES), cn="gw")
    assert console_cert.cert_info(named.crt, real)["ca"] is True
    key = named.key.read_bytes()
    assert named.renew() == RENAMED
    assert console_cert.cert_info(named.crt, real)["ca"] is False and named.key.read_bytes() == key


def test_a_config_without_a_host_name_takes_the_boxs_own(named, monkeypatch):
    monkeypatch.setattr(console_cert.socket, "gethostname", lambda: "debian")
    named.want(None, ADDRESSES)
    assert named.renew() == RENAMED
    assert console_cert.cert_info(named.crt, real)["names"] == ["debian"]


@pytest.mark.parametrize("text", [None, "", "{", "[]", "null", '{"host": "gw"}', '{"host": "gw", "addresses": ["x"]}',
                                  '{"host": "gw", "addresses": null}', '{"host": 7, "addresses": []}',
                                  '{"host": "", "addresses": []}'])
def test_names_that_cannot_be_read_change_nothing(named, text):
    f = named.root / str(console_cert.NAMES).lstrip("/")
    f.unlink() if text is None else f.write_text(text)
    before = named.files()
    assert named.renew() == NOTHING and named.files() == before and named.calls == []


@pytest.mark.parametrize("mode", ["file", "acme"])
def test_the_other_modes_keep_their_certificate(named, mode):
    """Self-signed as well, so that nothing but the mode protects it."""
    if mode == "file":
        for src, name in ((named.crt, "c.pem"), (named.key, "k.pem")):
            (named.root / name).write_bytes(src.read_bytes())
        named.settings(tls="file", name=None, cert="/c.pem", key="/k.pem")
    else:
        named.settings(tls="acme", name="fw.example.net", provider="cloudflare", staging=False, email=None)
    before = named.files()
    assert named.renew()["action"] in ("current", "failed")             # (acme: this box has no token)
    assert named.files() == before and named.restarts() == 0


def test_a_certificate_somebody_else_signed_is_left_alone(named, tmp_path):
    ca = tmp_path / "ca.crt"
    self_signed(ca, cn="an internal CA")
    csr = tmp_path / "x.csr"
    subprocess.run(["openssl", "req", "-new", "-key", str(named.key), "-subj", "/CN=gw", "-out", str(csr)], check=True,
                   capture_output=True)
    subprocess.run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca.with_suffix(".key")),
                    "-CAcreateserial", "-days", "30", "-out", str(named.crt)], check=True, capture_output=True)
    before = named.files()
    assert named.renew() == NOTHING and named.files() == before


def test_a_link_in_place_of_the_certificate_is_not_followed(named, tmp_path):
    target = tmp_path / "elsewhere.crt"
    target.write_bytes(named.crt.read_bytes())
    named.crt.unlink()
    named.crt.symlink_to(target)
    before = target.read_bytes()
    assert named.renew() == NOTHING
    assert named.crt.is_symlink() and target.read_bytes() == before


def test_a_link_put_there_while_the_certificate_is_made_is_replaced_not_written_through(named, tmp_path):
    target = tmp_path / "elsewhere.crt"
    target.write_text("not the console's")

    def run(argv):
        if argv[:2] == ["openssl", "req"]:
            named.crt.unlink()
            named.crt.symlink_to(target)
        return named.run(argv)

    assert console_cert.renew(named.root, run) == RENAMED
    assert not named.crt.is_symlink() and target.read_text() == "not the console's"


def test_a_pair_that_does_not_match_is_left_to_the_repair_at_the_start(named):
    pair(named.root / "other.crt")
    named.key.write_bytes((named.root / "other.key").read_bytes())
    before = named.files()
    assert named.renew() == NOTHING and named.files() == before


def test_the_saved_pair_follows_and_still_passes_for_this_boxs_own(named):
    ss_crt, ss_key = console_cert._selfsigned_of(named.root)
    ss_crt.parent.mkdir(parents=True)
    ss_crt.write_bytes(named.crt.read_bytes())
    ss_key.write_bytes(named.key.read_bytes())
    assert named.renew() == RENAMED
    assert (ss_crt.read_bytes(), ss_key.read_bytes()) == named.files()
    assert named.renew() == NOTHING                                     # and it does not bring the old names back
    # a copy in the console's directory, where earlier versions kept it, is judged before it is trusted
    for f in (ss_crt, ss_key):
        f.rename(named.crt.parent / f.name)
    with console_cert._Dirs(named.root) as d:
        console_cert._migrate(d, real, "gw")
    assert ss_crt.read_bytes() == named.crt.read_bytes()


def test_the_way_back_from_another_mode_serves_the_names_of_now(named):
    pair(named.root / "own.crt")
    named.settings(tls="file", name=None, cert="/own.crt", key="/own.key")
    key = named.key.read_bytes()
    assert named.renew()["action"] == "deployed" and named.key.read_bytes() != key
    (named.root / str(console_cert.SETTINGS).lstrip("/")).unlink()
    assert named.renew() == RENAMED
    assert named.key.read_bytes() == key and console_cert.cert_info(named.crt, real)["addresses"] == ADDRESSES


def test_an_openssl_that_fails_leaves_the_served_pair_and_says_why(named):
    before = named.files()

    def run(argv):
        if argv[:2] == ["openssl", "req"]:
            return subprocess.CompletedProcess(argv, 1, "", "no entropy")
        return named.run(argv)

    out = console_cert.renew(named.root, run)
    assert out["ok"] is False and out["action"] == "failed" and "no entropy" in out["error"]
    assert named.files() == before and named.restarts() == 0
    state = console_cert.read_state(named.root)
    assert state["ok"] is False and "no entropy" in state["error"] and state["mode"] == "self-signed"
    # the address is taken back: nothing is left to do, and nothing is left to report
    named.want("gw", [])
    assert named.renew() == NOTHING and console_cert.read_state(named.root)["ok"] is True


def test_a_certificate_that_does_not_come_out_as_wanted_is_not_served(named):
    before = named.files()

    def run(argv):
        return named.run([a.replace("IP:192.0.2.1", "IP:192.0.2.7") for a in argv])

    assert console_cert.renew(named.root, run)["action"] == "failed"
    assert named.files() == before and named.restarts() == 0


def test_a_failure_between_the_two_copies_ends_in_the_new_names(named, monkeypatch):
    ss_crt, ss_key = console_cert._selfsigned_of(named.root)
    ss_crt.parent.mkdir(parents=True)
    ss_crt.write_bytes(named.crt.read_bytes())
    ss_key.write_bytes(named.key.read_bytes())

    def full(self, name, data, mode):
        raise OSError(errno.ENOSPC, "No space left on device")

    with monkeypatch.context() as m:
        m.setattr(console_cert._Dirs, "serve", full)
        assert "No space left" in named.renew()["error"]
    assert named.renew()["ok"] is True
    assert console_cert.cert_info(named.crt, real)["addresses"] == ADDRESSES


def test_as_many_addresses_as_a_certificate_may_name_fit(named):
    addresses = [f"192.0.2.{i}" for i in range(1, console_cert.MAX_ADDRESSES + 1)]
    named.want("gw", [*addresses, "198.51.100.1"])
    assert named.renew() == RENAMED
    assert console_cert.cert_info(named.crt, real)["addresses"] == addresses
    assert named.renew() == NOTHING


def _restart_runner(first: int, timer: int):
    """A runner for schedule_web_restart: `first` is what systemd-run answers for the usual unit name, `timer` what
    `systemctl is-active` answers for that name's timer."""
    calls = []

    def run(argv):
        calls.append(argv)
        if argv[0] == "systemd-run":
            usual = f"--unit={console_cert.WEB_RESTART_UNIT}" in argv
            return subprocess.CompletedProcess(argv, first if usual else 0, "", "")
        return subprocess.CompletedProcess(argv, timer, "", "")
    return run, calls


def test_a_restart_is_queued_once_under_the_usual_name():
    run, calls = _restart_runner(first=0, timer=0)
    console_cert.schedule_web_restart(run)
    assert len(calls) == 1 and calls[0][0] == "systemd-run"
    # on time: a timer left to its default accuracy fires up to a minute late
    assert "--on-active=3" in calls[0] and "--timer-property=AccuracySec=100ms" in calls[0]


def test_a_restart_that_waits_is_as_good_as_a_second_one():
    run, calls = _restart_runner(first=1, timer=0)        # the name is taken, its timer has not fired
    console_cert.schedule_web_restart(run)
    assert [c[0] for c in calls] == ["systemd-run", "systemctl"]


def test_a_restart_that_is_running_does_not_swallow_the_next_one():
    # the console may have read the pair from before; systemd refuses the same name until that unit is gone
    run, calls = _restart_runner(first=1, timer=3)
    console_cert.schedule_web_restart(run)
    assert [c[0] for c in calls] == ["systemd-run", "systemctl", "systemd-run"]
    unit = next(a for a in calls[2] if a.startswith("--unit="))
    assert unit.startswith(f"--unit={console_cert.WEB_RESTART_UNIT}-") and calls[2][-3:] == ["systemctl", "restart", console_cert.WEB_UNIT]
