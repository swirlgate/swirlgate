"""status.py reads the running system through a root prefix, so a fake sysfs works in tests."""
from pathlib import Path

from swirlgate import config, status


def fake_iface(root: Path, name: str, **attrs):
    d = root / "sys/class/net" / name
    (d / "statistics").mkdir(parents=True)
    defaults = {"address": "02:00:00:00:00:01", "operstate": "up", "carrier": "1", "speed": "2500",
                "mtu": "1500", "statistics/rx_bytes": "1000", "statistics/tx_bytes": "2000",
                "statistics/rx_errors": "0", "statistics/tx_errors": "0"}
    defaults.update({k.replace("__", "/"): v for k, v in attrs.items()})
    for key, value in defaults.items():
        if value is not None:
            (d / key).write_text(value + "\n")
    return d


def test_port_status_reads_sysfs(tmp_path):
    fake_iface(tmp_path, "lan1")
    [p] = status.interfaces(tmp_path, ["lan1"])
    assert p == status.Iface(name="lan1", present=True, mac="02:00:00:00:00:01", up=True, carrier=True,
                             speed=2500, mtu=1500, rx_bytes=1000, tx_bytes=2000, rx_errors=0, tx_errors=0)


def test_no_cable(tmp_path):
    # Without carrier the kernel reports speed -1 (and some drivers make reading `speed` fail).
    fake_iface(tmp_path, "lan2", operstate="down", carrier="0", speed="-1")
    [p] = status.interfaces(tmp_path, ["lan2"])
    assert p.carrier is False and p.up is False and p.speed is None


def test_admin_down_has_no_carrier_file(tmp_path):
    fake_iface(tmp_path, "lan6", operstate="down", carrier=None, speed=None)
    [p] = status.interfaces(tmp_path, ["lan6"])
    assert p.present and p.carrier is False and p.speed is None


def test_missing_interface(tmp_path):
    [p] = status.interfaces(tmp_path, ["lan9"])
    assert p == status.Iface(name="lan9", present=False)


def test_order_is_the_asked_order(tmp_path):
    for n in ("b", "a"):
        fake_iface(tmp_path, n)
    assert [p.name for p in status.interfaces(tmp_path, ["a", "b"])] == ["a", "b"]


LEASES = """1795090000 02:00:00:00:00:aa 192.168.30.120 cam-1 01:02:00:00:00:00:aa
1795090100 02:00:00:00:00:bb 192.168.40.101 * *
0 02:00:00:00:00:cc 192.168.50.150 nas-ish *
garbage line
"""


def test_leases_parse_and_map_to_networks(tmp_path, home):
    f = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
    f.parent.mkdir(parents=True)
    f.write_text(LEASES)
    leases = status.leases(tmp_path, home)
    assert leases == [
        status.Lease(expires=1795090000, mac="02:00:00:00:00:aa", ip="192.168.30.120", hostname="cam-1", network="iot",
                     client_id="01:02:00:00:00:00:aa"),
        status.Lease(expires=1795090100, mac="02:00:00:00:00:bb", ip="192.168.40.101", hostname=None, network="home"),
        status.Lease(expires=None, mac="02:00:00:00:00:cc", ip="192.168.50.150", hostname="nas-ish", network="srv"),
    ]


def test_no_lease_file(tmp_path, home):
    assert status.leases(tmp_path, home) == []


def test_ports_overview_joins_config_and_sysfs(tmp_path, home):
    fake_iface(tmp_path, "lan4")
    rows = status.ports(tmp_path, home)
    assert [r.port for r in rows] == ["lan1", "lan2", "lan3", "lan4", "lan5", "lan6"]
    lan4 = rows[3]
    assert lan4.network == "srv" and lan4.zone == "srv" and lan4.iface.present
    assert rows[5].network is None and rows[5].zone is None and not rows[5].iface.present
