"""status.pending_renames — ports whose configured name differs from the kernel name of
the NIC with that MAC (the .link takes effect at the next boot)."""
from swirlgate import config, status
from tests.test_discovery import nic

CFG = '[[port]]\nname = "lan1"\nmac = "02:e2:69:00:00:03"\n[[port]]\nname = "lan2"\nmac = "02:e2:69:00:00:04"\n'


def test_nothing_pending_when_names_match(tmp_path):
    nic(tmp_path, "lan1", "02:e2:69:00:00:03")
    nic(tmp_path, "lan2", "02:e2:69:00:00:04")
    assert status.pending_renames(tmp_path, config.loads(CFG)[0]) == []


def test_new_name_waits_for_reboot(tmp_path):
    nic(tmp_path, "enp2s0", "02:e2:69:00:00:03")
    nic(tmp_path, "lan2", "02:e2:69:00:00:04")
    assert status.pending_renames(tmp_path, config.loads(CFG)[0]) == [("enp2s0", "lan1")]


def test_missing_nic_is_not_a_rename(tmp_path):
    nic(tmp_path, "lan1", "02:E2:69:00:00:03")      # MAC case must not matter
    assert status.pending_renames(tmp_path, config.loads(CFG)[0]) == []
