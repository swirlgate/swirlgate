"""The box's own CA for [openvpn] (swirlgate/modules/openvpn_pki.py)."""
from __future__ import annotations

import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from swirlgate.modules import openvpn_pki as pki
from swirlgate.modules.openvpn import SERVER_CN, Settings


def st(*clients: str) -> Settings:
    return Settings(zone="vpn", network="10.9.0.0/24", clients=tuple(clients))


class FakeOpenssl:
    """Records argv and plays openssl: writes the -out file and keeps index.txt like `openssl ca`."""

    def __init__(self):
        self.calls: list[list[str]] = []

    def __call__(self, argv, input=None):
        self.calls.append(list(argv))
        out = Path(argv[argv.index("-out") + 1]) if "-out" in argv else None
        if argv[1] == "ca" and "-in" in argv:
            d = Path(argv[argv.index("-config") + 1]).parent
            serial = (d / "serial").read_text().strip()
            cn = self._subjects[0]                    # the last request's CN
            with (d / "index.txt").open("a") as f:
                f.write(f"V\t301231000000Z\t\t{serial}\tunknown\t/CN={cn}\n")
            (d / "newcerts" / f"{serial}.pem").write_text("CERT\n")
            (d / "serial").write_text(f"{int(serial, 16) + 1:X}\n")
        if argv[1] == "req" and "-subj" in argv:
            self._subjects = [argv[argv.index("-subj") + 1][4:]]
        if argv[1] == "ca" and "-revoke" in argv:
            serial = Path(argv[argv.index("-revoke") + 1]).stem
            d = Path(argv[argv.index("-config") + 1]).parent
            lines = (d / "index.txt").read_text().splitlines()
            lines = [("R" + ln[1:]) if ln.split("\t")[3] == serial else ln for ln in lines]
            (d / "index.txt").write_text("\n".join(lines) + "\n")
        if out is not None:
            out.write_text("KEY\n" if argv[1] == "genpkey" else "PEM\n")
        return subprocess.CompletedProcess(argv, 0, "", "")

    _subjects: list[str] = []          # set by the req call that precedes each `ca -in`


def test_first_run_makes_the_ca_server_and_clients(tmp_path):
    run = FakeOpenssl()
    issued, crl = pki.ensure(st("laptop", "phone"), tmp_path, run)
    assert issued == [pki.CA_CN, SERVER_CN, "laptop", "phone"]
    assert crl is True
    d = pki.pki_dir(tmp_path)
    for f in ("ca.key", "ca.crt", "server.key", "server.crt", "tls-crypt.key", "crl.pem",
              "clients/laptop.key", "clients/laptop.crt"):
        assert (d / f).exists(), f
    assert "-----BEGIN OpenVPN Static key V1-----" in (d / "tls-crypt.key").read_text()


def test_no_key_or_certificate_content_in_argv(tmp_path):
    run = FakeOpenssl()
    pki.ensure(st("laptop"), tmp_path, run)
    d = pki.pki_dir(tmp_path)
    secret = (d / "tls-crypt.key").read_text().splitlines()[4]
    for argv in run.calls:
        assert argv[0] == "openssl"
        assert not any("BEGIN" in a or secret in a for a in argv)


def test_the_exact_calls_for_one_client(tmp_path):
    run = FakeOpenssl()
    pki.ensure(st(), tmp_path, run)
    run.calls.clear()
    pki.ensure(st("laptop"), tmp_path, run)
    d = pki.pki_dir(tmp_path)
    cnf = str(d / "ca.cnf")
    key, crt = pki.client_files(tmp_path, "laptop")
    assert run.calls == [
        ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key)],
        ["openssl", "req", "-new", "-config", cnf, "-key", str(key), "-subj", "/CN=laptop",
         "-out", str(d / ".laptop.csr")],
        ["openssl", "ca", "-batch", "-config", cnf, "-extensions", "client", "-days", "825", "-notext",
         "-in", str(d / ".laptop.csr"), "-out", str(crt)],
    ]
    assert not (d / ".laptop.csr").exists()


def test_modes(tmp_path):
    pki.ensure(st("laptop"), tmp_path, FakeOpenssl())
    d = pki.pki_dir(tmp_path)

    def mode(p):
        return stat.S_IMODE(p.stat().st_mode)
    assert mode(d) == 0o711
    assert mode(d / "clients") == 0o700 and mode(d / "newcerts") == 0o700
    for f in ("ca.key", "server.key", "tls-crypt.key", "clients/laptop.key", "index.txt"):
        assert mode(d / f) == 0o600, f
    for f in ("ca.crt", "crl.pem"):
        assert mode(d / f) == 0o644, f


def test_a_second_run_changes_nothing(tmp_path):
    pki.ensure(st("laptop"), tmp_path, FakeOpenssl())
    d = pki.pki_dir(tmp_path)
    before = {p: p.read_text() for p in d.rglob("*") if p.is_file()}
    run = FakeOpenssl()
    assert pki.ensure(st("laptop"), tmp_path, run) == ([], False)
    assert pki.revoke_unlisted(st("laptop"), tmp_path, run) == ([], [])
    assert run.calls == []
    assert {p: p.read_text() for p in d.rglob("*") if p.is_file()} == before


def test_ensure_revokes_nothing(tmp_path):
    # ensure runs for a change on trial too; a revocation cannot be taken back
    pki.ensure(st("laptop", "phone"), tmp_path, FakeOpenssl())
    run = FakeOpenssl()
    assert pki.ensure(st("laptop"), tmp_path, run) == ([], False)
    assert run.calls == [] and ("V", "1002", "phone") in pki.index(pki.pki_dir(tmp_path))


def test_a_client_the_confirmed_config_lacks_is_revoked_and_the_crl_rewritten(tmp_path):
    pki.ensure(st("laptop", "phone"), tmp_path, FakeOpenssl())
    run = FakeOpenssl()
    assert pki.revoke_unlisted(st("laptop"), tmp_path, run) == (["phone"], [])
    assert [a[1:4] for a in run.calls] == [["ca", "-batch", "-config"]] * 2
    assert "-revoke" in run.calls[0] and "-gencrl" in run.calls[1]
    key, crt = pki.client_files(tmp_path, "phone")
    assert key.exists() and crt.exists()          # the files stay; the CRL is what counts


def test_a_revoked_name_coming_back_gets_a_new_certificate(tmp_path):
    pki.ensure(st("phone"), tmp_path, FakeOpenssl())
    pki.revoke_unlisted(st(), tmp_path, FakeOpenssl())
    issued, _ = pki.ensure(st("phone"), tmp_path, FakeOpenssl())
    assert issued == ["phone"]


def test_one_failed_revocation_does_not_stop_the_others(tmp_path):
    pki.ensure(st("laptop", "phone", "tablet"), tmp_path, FakeOpenssl())
    fake = FakeOpenssl()
    laptop = next(serial for _, serial, cn in pki.index(pki.pki_dir(tmp_path)) if cn == "laptop")

    def run(argv, input=None):
        if "-revoke" in argv and argv[-1].endswith(f"{laptop}.pem"):
            return subprocess.CompletedProcess(argv, 1, "", "database locked")
        return fake(argv)
    revoked, problems = pki.revoke_unlisted(st(), tmp_path, run)
    assert revoked == ["phone", "tablet"] and len(problems) == 1 and "revoking laptop" in problems[0]
    assert any("-gencrl" in a for a in fake.calls)              # the CRL has the two that went


def test_nothing_to_revoke_without_a_ca(tmp_path):
    assert pki.revoke_unlisted(st(), tmp_path, FakeOpenssl()) == ([], [])


def test_a_lost_ca_certificate_is_not_replaced(tmp_path):
    pki.ensure(st("laptop"), tmp_path, FakeOpenssl())
    (pki.pki_dir(tmp_path) / "ca.crt").unlink()
    with pytest.raises(pki.PkiError, match="restore it from a backup"):
        pki.ensure(st("laptop"), tmp_path, FakeOpenssl())


def test_openssl_failing_is_an_error(tmp_path):
    def run(argv, input=None):
        return subprocess.CompletedProcess(argv, 1, "", "unable to load key")
    with pytest.raises(pki.PkiError, match="unable to load key"):
        pki.ensure(st(), tmp_path, run)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not installed")
def test_real_openssl_verify_and_revoke(tmp_path):
    def run(argv, input=None):
        return subprocess.run(argv, capture_output=True, text=True, timeout=60)
    pki.ensure(st("laptop", "phone"), tmp_path, run)
    d = pki.pki_dir(tmp_path)

    def verify(name: str, crl: bool) -> subprocess.CompletedProcess:
        argv = ["openssl", "verify", "-CAfile", str(d / "ca.crt")]
        if crl:
            argv += ["-crl_check", "-CRLfile", str(d / "crl.pem")]
        return subprocess.run(argv + [str(pki.client_files(tmp_path, name)[1])], capture_output=True, text=True)

    assert verify("laptop", crl=True).returncode == 0
    assert verify("phone", crl=True).returncode == 0
    srv = subprocess.run(["openssl", "x509", "-noout", "-subject", "-ext", "extendedKeyUsage",
                          "-in", str(d / "server.crt")], capture_output=True, text=True)
    assert "CN=swirlgate-server" in srv.stdout.replace(" ", "") and "TLS Web Server" in srv.stdout
    assert pki.ensure(st("laptop"), tmp_path, run) == ([], False)
    assert verify("phone", crl=True).returncode == 0              # still valid: ensure revokes nothing
    assert pki.revoke_unlisted(st("laptop"), tmp_path, run) == (["phone"], [])
    assert verify("laptop", crl=True).returncode == 0
    r = verify("phone", crl=True)
    assert r.returncode != 0 and "revoked" in (r.stdout + r.stderr)
    assert pki.ensure(st("laptop"), tmp_path, run) == ([], False)
