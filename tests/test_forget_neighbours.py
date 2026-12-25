"""Once a MAC is isolated the box forgets the neighbour entries that point at it (actions.forget_neighbours)."""
import json
import subprocess

import pytest

from swirlgate import actions, config, db
from tests.conftest import EXAMPLE

NOW = 1_800_000_000
VICTIM_IP = "192.168.50.7"           # the example's `srv` network (br-srv)
ATTACKER = "02:00:00:00:66:66"       # an inside host that took over that address (ARP spoofing)


class Neigh:
    """A runner like actions.nft_run: `ip -j neigh show` from `rows`, `ip -j addr show` empty, nft recorded."""
    def __init__(self, rows=()):
        self.rows, self.scripts, self.calls = list(rows), [], []

    def __call__(self, argv, input=None):
        self.calls.append(argv)
        if argv[:3] == ["ip", "-j", "neigh"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps(self.rows), "")
        if argv[:2] == ["ip", "-j"]:
            return subprocess.CompletedProcess(argv, 0, "[]", "")
        self.scripts.append(input)
        return subprocess.CompletedProcess(argv, 0, "", "")


def neigh(dev, ip, mac, state="REACHABLE"):
    return {"dst": ip, "dev": dev, "lladdr": mac, "state": [state]}


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "console"))
    c = db.connect()
    yield c
    c.close()


def test_isolating_an_impersonator_frees_the_address_it_took_over(conn):
    cfg, errors = config.loads(EXAMPLE.read_text())
    assert errors == []
    run = Neigh([neigh("br-srv", VICTIM_IP, ATTACKER)])
    assert actions.add(conn, cfg, "isolate_device", ATTACKER, 30, actor="root", reason="", run=run, now=NOW).target == ATTACKER
    nft = run.calls.index(["nft", "-f", "-"])
    assert not any(c[:3] == ["ip", "-j", "neigh"] for c in run.calls[:nft])  # the decision never asks the table
    # the box's answers to the address's owner stop going to the isolated MAC
    assert run.calls[nft + 1:] == [["ip", "-j", "neigh", "show"], ["ip", "neigh", "del", VICTIM_IP, "dev", "br-srv"]]


def test_only_entries_of_the_isolated_mac_are_forgotten_and_never_a_permanent_one(conn):
    run = Neigh([neigh("br-srv", VICTIM_IP, ATTACKER), neigh("br-srv", "192.168.50.140", ATTACKER),
                 neigh("br-srv", "192.168.50.9", "02:00:5e:00:53:09"), neigh("lan3", "192.168.40.2", ATTACKER,
                                                                             "PERMANENT")])
    assert actions.forget_neighbours(ATTACKER, run) == [f"{VICTIM_IP} on br-srv", "192.168.50.140 on br-srv"]
    assert actions.forget_neighbours(ATTACKER, lambda *a, **k: (_ for _ in ()).throw(OSError())) == []
