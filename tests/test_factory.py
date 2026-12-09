"""The installer's factory config: nic0 WAN (DHCP), nic1 LAN 192.168.2.1/24 with DHCP, the rest unassigned."""
import pytest

from swirlgate import apply, cli, config, factory
from tests.test_discovery import nic
from tests.test_status import fake_iface


def box(root):
    nic(root, "enp1s0", "02:E2:69:00:00:01")
    nic(root, "enp2s0", "02:e2:69:00:00:02")
    nic(root, "enp3s0", "02:e2:69:00:00:03")
    w = nic(root, "wlp4s0", "02:e2:69:00:00:09", driver="iwlwifi")
    (w / "wireless").mkdir()
    fake_iface(root, "br0", address="02:00:00:00:00:99")          # virtual


def test_wired_skips_wifi_and_virtual(tmp_path):
    box(tmp_path)
    assert [n.name for n in factory.wired(tmp_path)] == ["enp1s0", "enp2s0", "enp3s0"]


def pci_nic(root, name, mac, bdf, usb=False):
    """A NIC whose sysfs device sits at a real-looking PCI (or USB) path."""
    from tests.test_status import fake_iface
    d = fake_iface(root, name, address=mac)
    dev = root / ("sys/devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0" if usb else
                  f"sys/devices/pci0000:00/0000:00:1c.0/{bdf}")
    dev.mkdir(parents=True)
    (d / "device").symlink_to(dev)
    return d


def test_ports_are_named_by_pci_address_usb_last(tmp_path):
    pci_nic(tmp_path, "enp3s0", "02:e2:69:00:00:03", "0000:03:00.0")
    pci_nic(tmp_path, "eno1", "02:e2:69:00:00:1f", "0000:00:1f.6")     # onboard: lowest bus number
    pci_nic(tmp_path, "enx0011", "02:e2:69:00:00:55", "", usb=True)     # a dongle never becomes nic0
    pci_nic(tmp_path, "enp2s0", "02:e2:69:00:00:02", "0000:02:00.0")
    assert [n.name for n in factory.wired(tmp_path)] == ["eno1", "enp2s0", "enp3s0", "enx0011"]
    cfg, errors = config.loads(factory.factory_config(factory.wired(tmp_path), "enx0011"))
    assert errors == []
    assert [(p.name, p.mac) for p in cfg.ports] == [
        ("nic0", "02:e2:69:00:00:1f"), ("nic1", "02:e2:69:00:00:02"), ("nic2", "02:e2:69:00:00:03"),
        ("nic3", "02:e2:69:00:00:55")]


def test_nic0_wan_dhcp_nic1_lan_the_rest_unassigned(tmp_path):
    box(tmp_path)
    cfg, errors = config.loads(factory.factory_config(factory.wired(tmp_path), "enp2s0"))
    assert errors == []
    wan, lan = cfg.network("wan"), cfg.network("lan")
    assert (wan.ports, wan.proto, wan.zone) == (["nic0"], "dhcp", "wan")
    assert (lan.ports, lan.address, lan.zone) == (["nic1"], "192.168.2.1/24", "lan")
    assert len(cfg.networks) == 2                                       # nic2: named, in no network
    zones = {z.name: z for z in cfg.zones}
    assert (zones["wan"].input, zones["wan"].forward, zones["wan"].masquerade) == ("drop", "drop", True)
    assert (zones["lan"].input, zones["lan"].forward) == ("accept", "reject")   # out only by lan -> wan
    assert [(f.src, f.dest) for f in cfg.forwardings] == [("lan", "wan")]
    d = cfg.dhcp["lan"]
    assert (d.start, d.limit, d.lease) == (100, 151, "12h")             # .100 – .250
    assert cfg.dns.upstream == [] and cfg.dns.doh == []                 # the WAN's DHCP servers


def test_one_nic_is_a_reachable_dhcp_client_and_routes_nothing(tmp_path):
    nic(tmp_path, "enp1s0", "02:e2:69:00:00:01")
    cfg, errors = config.loads(factory.factory_config(factory.wired(tmp_path), "enp1s0"))
    assert errors == []
    [net] = cfg.networks
    assert (net.name, net.ports, net.proto, net.zone) == ("mgmt", ["nic0"], "dhcp", "mgmt")
    assert cfg.forwardings == []


def test_factory_config_renders_a_firewall_and_links(tmp_path):
    box(tmp_path)
    cfg, _ = config.loads(factory.factory_config(factory.wired(tmp_path), "enp1s0", "edge"))
    files, _ = apply.render(cfg)
    names = {str(p) for p in files}
    assert any(n.endswith(".link") for n in names)
    nft = next(v for p, v in files.items() if str(p).endswith(".nft"))
    assert "policy drop" in nft and "nic0" in nft and "nic1" in nft
    conf = next(v for p, v in files.items() if str(p).endswith("dnsmasq.conf"))
    assert "dhcp-range=set:lan,192.168.2.100,192.168.2.250,255.255.255.0,12h" in conf.splitlines()
    assert cfg.system.hostname == "edge"


def test_unknown_mgmt_nic_is_refused(tmp_path):
    box(tmp_path)
    with pytest.raises(factory.FactoryError, match="wlp4s0 is not a wired NIC"):
        factory.factory_config(factory.wired(tmp_path), "wlp4s0")


# --- the keyboard the install was typed on -----------------------------------------------
# The layout goes under [system] keymap, which config.validate checks against KEYMAP_RE; the factory
# config runs through config.loads, so a bad value never reaches the box.

def test_keymap_lands_under_system(tmp_path):
    box(tmp_path)
    text = factory.factory_config(factory.wired(tmp_path), "enp1s0", keymap="tr:f")
    cfg, errors = config.loads(text)
    assert errors == []
    assert cfg.system.keymap == "tr:f"
    assert 'keymap = "tr:f"' in text


def test_no_keymap_means_no_key(tmp_path):
    box(tmp_path)
    text = factory.factory_config(factory.wired(tmp_path), "enp1s0")
    assert "keymap" not in text
    cfg, errors = config.loads(text)
    assert errors == [] and cfg.system.keymap is None


def test_a_keymap_that_is_not_a_layout_is_refused(tmp_path):
    box(tmp_path)
    for bad in ("US", "tr:", "12", "us; rm -rf /", "tr:f:g"):
        with pytest.raises(factory.FactoryError, match="system.keymap"):
            factory.factory_config(factory.wired(tmp_path), "enp1s0", keymap=bad)


def test_cli_factory_config_takes_a_keymap(tmp_path, monkeypatch, capsys):
    box(tmp_path)
    real = factory.wired
    monkeypatch.setattr(factory, "wired", lambda root: real(tmp_path))
    assert cli.main(["factory-config", "--mgmt", "enp1s0", "--keymap", "de"]) == 0
    out = capsys.readouterr().out
    assert 'keymap = "de"' in out
    assert config.loads(out)[1] == []


def test_cli_factory_config_without_keymap_writes_none(tmp_path, monkeypatch, capsys):
    box(tmp_path)
    real = factory.wired
    monkeypatch.setattr(factory, "wired", lambda root: real(tmp_path))
    assert cli.main(["factory-config"]) == 0                       # --mgmt is optional
    out = capsys.readouterr().out
    assert "keymap" not in out and config.loads(out)[1] == []

