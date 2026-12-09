"""A change on trial destroys no OpenVPN client certificate. The server's allow-list (ccd-exclusive) shuts a
removed client out during the trial; revocation waits for a confirmed config. Real openssl in the test's root,
every other command recorded."""
import shutil
import subprocess

import pytest

from swirlgate import apply
from swirlgate.apply import Paths
from swirlgate.modules import openvpn
from swirlgate.modules import openvpn_pki as pki
from tests.conftest import EXAMPLE

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not installed")
M = [openvpn.MODULE]
RESTART = ["systemctl", "try-restart", openvpn.UNIT]


def conf(*clients: str) -> str:
    names = ", ".join(f'"{c}"' for c in clients)
    return EXAMPLE.read_text() + f'\n[openvpn]\nzone = "lab"\nnetwork = "10.9.0.0/24"\nclients = [{names}]\n'


class Run:
    """openssl for real, every other command recorded and answered 0."""

    def __init__(self):
        self.calls = []

    def __call__(self, argv):
        self.calls.append(list(argv))
        if argv[0] == "openssl":
            return subprocess.run(argv, capture_output=True, text=True, timeout=60)
        return subprocess.CompletedProcess(argv, 0, "", "")

    def restarted(self) -> bool:
        return any(c == RESTART or (c[:2] == ["sh", "-c"] and openvpn.UNIT in c[2]) for c in self.calls)


@pytest.fixture
def box(tmp_path):
    p = Paths(root=tmp_path / "root")
    p.running.parent.mkdir(parents=True)
    p.running.write_text(conf("laptop", "phone"))
    apply.reactivate(p, Run(), modules=M)          # the confirmed config, its CA and certificates
    return p


def allowed(box) -> set[str]:
    d = box.real(openvpn.CCD)
    return {f.name for f in d.iterdir()} - {openvpn.CCD_README.name} if d.is_dir() else set()


def test_a_trial_without_a_client_shuts_it_out_and_the_rollback_lets_it_in(box):
    assert allowed(box) == {"laptop", "phone"}
    run = Run()
    apply.apply(conf("phone"), box, run, modules=M)
    assert allowed(box) == {"phone"} and run.restarted()      # its open session ends with the trial
    apply.rollback(box, Run(), modules=M)
    assert allowed(box) == {"laptop", "phone"}


@pytest.mark.parametrize("verb", ["apply", "boot"])
def test_the_allow_list_is_readable_by_nobody_whatever_the_umask(tmp_path, verb):
    # the server reads ccd/<name> as nobody: a 077 umask would refuse every client
    import os
    import stat
    p = Paths(root=tmp_path / "root")
    p.running.parent.mkdir(parents=True)
    p.running.write_text(conf("laptop"))
    old = os.umask(0o077)
    try:
        if verb == "apply":
            apply.apply(conf("laptop", "phone"), p, Run(), modules=M)
        else:
            apply.boot(p, modules=M)
    finally:
        os.umask(old)
    for d in (openvpn.DIR, openvpn.CCD):
        assert stat.S_IMODE(p.real(d).stat().st_mode) == 0o755, d


def test_a_trial_that_only_adds_a_client_restarts_nothing(box):
    run = Run()
    apply.apply(conf("laptop", "phone", "tablet"), box, run, modules=M)
    assert allowed(box) == {"laptop", "phone", "tablet"} and not run.restarted()


def verify(box, name: str) -> bool:
    """`openssl verify` of the client's certificate against the CA and the CRL, as the server checks it."""
    d = pki.pki_dir(box.root)
    r = subprocess.run(["openssl", "verify", "-CAfile", str(d / "ca.crt"), "-crl_check", "-CRLfile",
                        str(d / "crl.pem"), str(pki.client_files(box.root, name)[1])], capture_output=True, text=True)
    return r.returncode == 0


def test_a_removed_client_keeps_its_certificate_through_an_unconfirmed_trial(box):
    # a revocation during the trial and a new certificate at rollback would leave the old profile dead
    crt = pki.client_files(box.root, "laptop")[1]
    before = crt.read_bytes()
    rows = []
    apply.apply(conf("phone"), box, Run(), modules=M)
    assert verify(box, "laptop"), "a change on trial revoked the certificate"
    out = apply.rollback(box, Run(), modules=M, audit=lambda *a: rows.append(a))
    assert crt.read_bytes() == before, "the rollback issued a new certificate: the old profile is dead"
    assert verify(box, "laptop") and rows == [] and out["removed"] == []


def test_a_confirmed_removal_revokes_with_one_audit_row(box):
    rows = []
    apply.apply(conf("phone"), box, Run(), modules=M)
    out = apply.confirm(box, Run(), audit=lambda action, detail: rows.append((action, detail)))
    assert not verify(box, "laptop") and verify(box, "phone")
    assert rows == [("openvpn.revoke", "laptop (the client left [openvpn] clients)")]
    assert out["removed"] == ["openvpn.revoke laptop (the client left [openvpn] clients)"]
    assert out["failures"] == [] and allowed(box) == {"phone"}


def test_a_rename_rolled_back_keeps_the_old_certificate_and_revokes_the_new(box):
    old = pki.client_files(box.root, "laptop")[1].read_bytes()
    rows = []
    apply.apply(conf("laptop2", "phone"), box, Run(), modules=M)
    assert verify(box, "laptop") and verify(box, "laptop2") and allowed(box) == {"laptop2", "phone"}
    apply.rollback(box, Run(), modules=M, audit=lambda action, detail: rows.append((action, detail)))
    assert pki.client_files(box.root, "laptop")[1].read_bytes() == old and verify(box, "laptop")
    assert not verify(box, "laptop2") and allowed(box) == {"laptop", "phone"}
    assert rows == [("openvpn.revoke", "laptop2 (the change that listed it was rolled back)")]


def test_a_client_added_on_trial_and_rolled_back_is_revoked(box):
    rows = []
    apply.apply(conf("laptop", "phone", "tablet"), box, Run(), modules=M)
    assert verify(box, "tablet")
    apply.rollback(box, Run(), modules=M, audit=lambda *a: rows.append(a))
    assert not verify(box, "tablet") and [r[0] for r in rows] == ["openvpn.revoke"]


def test_the_section_removed_and_confirmed_revokes_nothing(box):
    d = pki.pki_dir(box.root)
    before = {p: p.read_bytes() for p in d.rglob("*") if p.is_file()}
    rows = []
    apply.apply(EXAMPLE.read_text(), box, Run(), modules=M)
    out = apply.confirm(box, Run(), audit=lambda *a: rows.append(a))
    assert rows == [] and out["removed"] == []
    assert {p: p.read_bytes() for p in d.rglob("*") if p.is_file()} == before      # CA, server, every client
    assert allowed(box) == set()


def test_reactivate_revokes_what_the_running_config_lacks(box):
    # a box whose PKI holds a certificate the confirmed config does not list (a revocation that failed earlier)
    box.running.write_text(conf("phone"))
    rows = []
    out = apply.reactivate(box, Run(), modules=M, audit=lambda *a: rows.append(a))
    assert not verify(box, "laptop") and rows == [("openvpn.revoke", "laptop (not in the running [openvpn] clients)")]
    assert out["failures"] == []


def test_a_revocation_that_fails_at_confirm_is_reported_not_raised(box):
    class Failing(Run):
        def __call__(self, argv):
            if argv[0] == "openssl" and "-revoke" in argv:
                self.calls.append(list(argv))
                return subprocess.CompletedProcess(argv, 1, "", "unable to open the database")
            return super().__call__(argv)
    apply.apply(conf("phone"), box, Run(), modules=M)
    out = apply.confirm(box, Failing())
    assert out["state"] == "idle" and box.running.read_text() == conf("phone")
    assert len(out["failures"]) == 1 and "revoking laptop" in out["failures"][0]
    assert verify(box, "laptop") and allowed(box) == {"phone"}          # still valid, but shut out


@pytest.mark.parametrize("verb,due", [("rollback", False), ("rollback-due", True)])
def test_the_root_helper_audits_a_rollback_revocation(tmp_path, monkeypatch, verb, due):
    from swirlgate import priv
    seen = []

    def rollback(paths, run, modules=None, only_if_due=False, audit=None):
        seen.append((only_if_due, audit))
        return {"state": "idle", "failures": [], "removed": []}
    monkeypatch.setattr(apply, "rollback", rollback)
    priv.main([verb], paths=Paths(root=tmp_path), run=Run())
    assert seen == [(due, priv._secret_audit)]
