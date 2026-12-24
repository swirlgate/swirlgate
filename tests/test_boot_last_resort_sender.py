"""A boot that cannot render the config starts the sender after the management network was handed to the network
manager, not before."""
import subprocess

from swirlgate import apply
from tests.test_lifeline import LAN_MAC, WAN_MAC, box, doc, nics


class Calls:
    def __init__(self):
        self.calls = []

    def __call__(self, argv):
        self.calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    def ran(self, prefix):
        return any(c[:len(prefix)] == prefix for c in self.calls)


def last_resort(tmp_path, running, history=(), modules=()):
    p = box(tmp_path, running, history)
    nics(tmp_path, nic0=LAN_MAC, nic1=WAN_MAC)
    p.boot_failed.parent.mkdir(parents=True, exist_ok=True)
    p.boot_failed.write_text("the running config is invalid\n")
    run = Calls()
    failures = apply.boot_state(p, run, list(modules) if modules is not None else None)
    return p, run, failures


def test_the_sender_is_started_after_the_management_network_was_activated(tmp_path, monkeypatch):
    order = []
    real = apply.activate
    monkeypatch.setattr(apply, "activate", lambda *a, **k: (order.append("activate"), real(*a, **k))[1])
    p = box(tmp_path, doc(address=5))
    nics(tmp_path, nic0=LAN_MAC, nic1=WAN_MAC)
    p.boot_failed.parent.mkdir(parents=True, exist_ok=True)
    p.boot_failed.write_text("x\n")

    def run(argv):
        order.append(" ".join(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")
    apply.boot_state(p, run, [])
    start = order.index("systemctl start --no-block swirlgate-notify.service")
    assert order.index("activate") < start
    assert order.index("systemctl try-restart --no-block systemd-networkd-wait-online.service") < start


def test_with_nothing_to_activate_the_sender_is_still_started(tmp_path):
    p, run, _ = last_resort(tmp_path, {"network": "x"})
    assert run.ran(["systemctl", "start", "--no-block", "swirlgate-notify.service"])


def test_a_normal_boot_does_not_start_the_sender(tmp_path):
    p = box(tmp_path, doc())
    apply.boot(p, [])
    run = Calls()
    apply.boot_state(p, run, [])
    assert not run.ran(["systemctl", "start", "--no-block", "swirlgate-notify.service"])
