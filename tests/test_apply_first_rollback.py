"""What an unconfirmed first apply leaves behind when it rolls back: a box that never had a confirmed config goes back
to having none (real modules, a recording runner, a temp root)."""
from pathlib import Path

import pytest

from swirlgate import apply
from swirlgate.apply import Paths
from tests.conftest import EXAMPLE
from tests.test_apply import Runner


@pytest.fixture
def fresh(tmp_path):
    """A box with the package installed and nothing ever applied: no /etc/swirlgate/swirlgate.toml, no history."""
    return Paths(tmp_path)


def files(root: Path) -> set[str]:
    return {"/" + str(f.relative_to(root)) for f in root.rglob("*") if f.is_file()}


def swirlgate_files(root: Path) -> set[str]:
    """What the apply rendered: the network, the naming and the service files, not the bookkeeping."""
    return {f for f in files(root) if f.startswith(("/run/systemd/network", "/etc/systemd/network", "/run/swirlgate"))}


def test_a_first_apply_that_is_not_confirmed_leaves_nothing_of_its_config(fresh):
    run = Runner()
    out = apply.apply(EXAMPLE.read_text(), fresh, run, window=30)
    assert out["state"] == "pending" and len(swirlgate_files(fresh.root)) > 5
    assert not fresh.running.exists()                           # /etc is written by confirm alone

    run.calls.clear()
    done = apply.rollback(fresh, run)

    assert done["state"] == "idle" and done["failures"] == []
    # the rendered files are gone; the two that every config renders are the empty one's
    assert swirlgate_files(fresh.root) <= {"/run/swirlgate/logs.json", "/run/swirlgate/console-names.json"}
    assert '"addresses": []' in (fresh.root / "run/swirlgate/console-names.json").read_text()
    assert not fresh.running.exists() and not fresh.pending.exists() and apply.history_names(fresh) == []
    state = apply.read_state(fresh)
    assert state["state"] == "idle" and "rolled_back" in state and "confirmed" not in state
    ran = [" ".join(c) for c in run.calls]
    assert "systemctl stop swirlgate-dnsmasq.service" in ran                    # the DHCP and DNS server is stopped
    assert "systemctl restart swirlgate-dnsmasq.service" not in ran            # stopped, not restarted first
    assert {"nft delete table inet swirlgate", "nft destroy table bridge swirlgate",
            "nft destroy table netdev swirlgate"} <= set(ran)                    # no ruleset stays loaded
    assert "networkctl reload" in ran                                           # networkd forgets the network files
    assert "systemctl stop swirlgate-rollback.timer" in ran


def test_a_reboot_before_the_confirm_boots_without_the_first_config(fresh):
    """`apply` never writes /etc: the boot after an unconfirmed first apply renders nothing and forgets the trial."""
    apply.apply(EXAMPLE.read_text(), fresh, Runner(), window=30)
    for f in swirlgate_files(fresh.root):                         # /run goes with the reboot
        (fresh.root / f.lstrip("/")).unlink()
    apply.boot(fresh)
    assert "/run/swirlgate/dnsmasq.conf" not in swirlgate_files(fresh.root)
    assert not [f for f in swirlgate_files(fresh.root) if f.startswith(("/run/systemd/network", "/run/swirlgate/nftables"))]
    apply.boot_state(fresh, Runner())
    assert apply.read_state(fresh)["state"] == "idle" and not fresh.pending.exists()
