"""Finding the box's physical NICs (status.physical) and showing the unconfigured ones."""
from pathlib import Path

from swirlgate import config, status
from tests.test_status import fake_iface


def nic(root: Path, name: str, mac: str, driver: str = "igc", **kw):
    d = fake_iface(root, name, address=mac, **kw)
    dev = root / "sys/devices/pci0000:00" / name
    (dev / "driver").mkdir(parents=True)
    (root / "sys/bus/pci/drivers" / driver).mkdir(parents=True, exist_ok=True)
    (dev / "driver").rmdir()
    (dev / "driver").symlink_to(root / "sys/bus/pci/drivers" / driver)
    (d / "device").symlink_to(dev)
    return d


def test_physical_lists_only_nics_with_a_device(tmp_path):
    nic(tmp_path, "enp3s0", "02:e2:69:00:00:04")
    nic(tmp_path, "enp2s0", "02:e2:69:00:00:03")
    fake_iface(tmp_path, "br-srv", address="02:00:00:00:99:99")      # virtual: no device link
    fake_iface(tmp_path, "lo", address="00:00:00:00:00:00")
    found = status.physical(tmp_path)
    assert [(n.name, n.mac, n.driver) for n in found] == [
        ("enp2s0", "02:e2:69:00:00:03", "igc"), ("enp3s0", "02:e2:69:00:00:04", "igc")]


def test_physical_carries_link_state(tmp_path):
    nic(tmp_path, "enp2s0", "02:e2:69:00:00:03", carrier="1", speed="2500")
    nic(tmp_path, "enp3s0", "02:e2:69:00:00:04", carrier="0", speed="-1", operstate="down")
    a, b = status.physical(tmp_path)
    assert (a.carrier, a.speed) == (True, 2500)
    assert (b.carrier, b.speed) == (False, None)


def test_unconfigured_matches_by_mac_not_name(tmp_path):
    # A configured port is renamed by its .link file after boot, so the kernel name may differ.
    nic(tmp_path, "lan1", "02:e2:69:00:00:03")
    nic(tmp_path, "enp3s0", "02:e2:69:00:00:04")
    cfg, errors = config.loads('[[port]]\nname = "lan1"\nmac = "02:E2:69:00:00:03"\n')
    assert errors == []
    assert [n.name for n in status.unconfigured(tmp_path, cfg)] == ["enp3s0"]


def test_no_sysfs(tmp_path):
    assert status.physical(tmp_path) == []
