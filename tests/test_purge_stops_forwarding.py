"""`apt purge swirlgate` turns forwarding off on every interface before it deletes the nft tables, so the box
never routes with no rules. networkd turns forwarding on per interface (IPv4Forwarding= in swirlgate's .network
files), so net.ipv4.ip_forward already reads 0 on a running router; writing 0 to it changes nothing (the kernel
passes a write on to the interfaces only when the value changes), and the ports would keep forwarding = 1.

The real postrm runs against a fake /proc/sys tree (and /run, /var, /etc moved into a temporary root, as in
test_remove_keeps_network_up). The stubs of the commands that matter (systemctl stop, networkctl, nft) log the forwarding
switches as they are at the moment they run, so the order of operations is asserted, not assumed."""
from pathlib import Path

import pytest

from tests.test_remove_keeps_network_up import Box, stub

V4 = ("all", "default", "lo", "eth0", "lan1", "lan2", "br-srv", "wg0")
V6 = ("all", "default", "lo", "eth0", "lan1", "br-srv")


class RouterBox(Box):
    """A box swirlgate made a router: networkd's per-port switches on, the global IPv4 one 0, as networkd leaves them."""

    def __init__(self, tmp_path: Path):
        super().__init__(tmp_path)
        sys_net = self.root / "proc/sys/net"
        for d in V4:
            (sys_net / "ipv4/conf" / d).mkdir(parents=True)
            (sys_net / "ipv4/conf" / d / "forwarding").write_text("0\n" if d in ("all", "default", "lo") else "1\n")
        (sys_net / "ipv4/ip_forward").write_text("0\n")
        for d in V6:
            (sys_net / "ipv6/conf" / d).mkdir(parents=True)
            (sys_net / "ipv6/conf" / d / "forwarding").write_text("0\n" if d == "lo" else "1\n")
        net = self.root / "run/systemd/network"
        net.mkdir(parents=True)
        for f in ("30-swirlgate-lan1.network", "40-swirlgate-lan.network", "40-swirlgate-wan.network",
                  "20-swirlgate-br-srv.netdev", "50-swirlgate-wg0.netdev", "50-swirlgate-wg0.network"):
            (net / f).write_text("[Network]\nIPv4Forwarding=yes\n")
        (net / "60-other.network").write_text("[Match]\nName=dummy0\n")                # not ours
        (self.root / "run/systemd/networkd.conf.d").mkdir(parents=True)
        (self.root / "run/systemd/networkd.conf.d/swirlgate.conf").write_text("[Network]\nIPv6Forwarding=yes\n")
        (self.root / "run/systemd/networkd.conf.d/50-admin.conf").write_text("[Network]\n")  # not ours
        on = (f'$(for f in {sys_net}/ipv4/conf/*/forwarding {sys_net}/ipv6/conf/*/forwarding {sys_net}/ipv4/ip_forward; '
              f'do [ "$(cat $f)" = 1 ] && echo "$f"; done | sed "s#{sys_net}/##" | tr "\\n" " ")')
        # networkd as it behaves: a reload while swirlgate's .network files are still there turns the ports' switch
        # back on; once they are gone it leaves the switches alone.
        stub(self.bin, "networkctl", f'''echo "networkctl $* on=[{on}]" >> {self.log}
if [ -e {net}/30-swirlgate-lan1.network ]; then echo 1 > {sys_net}/ipv4/conf/lan1/forwarding; fi
''')
        stub(self.bin, "nft", f'echo "nft $* on=[{on}]" >> {self.log}\n')
        stub(self.bin, "systemctl", f'''if [ "$1" = stop ]; then echo "systemctl $* on=[{on}]" >> {self.log}
else echo "systemctl $*" >> {self.log}; fi
exit 0
''')

    def switches(self) -> dict[str, str]:
        sys_net = self.root / "proc/sys/net"
        out = {str(p.relative_to(sys_net)): p.read_text().strip() for p in sys_net.glob("ipv*/conf/*/forwarding")}
        out["ipv4/ip_forward"] = (sys_net / "ipv4/ip_forward").read_text().strip()
        return out


@pytest.fixture
def router(tmp_path):
    b = RouterBox(tmp_path)
    b.record_units()
    return b


def on_of(call: str) -> str:
    return call.split("on=[", 1)[1].rstrip("]").strip()


def purge(box) -> list[str]:
    # dpkg --purge on an installed package: prerm remove, postrm remove, postrm purge
    return box.run("prerm", "remove") + box.run("postrm", "remove") + box.run("postrm", "purge")


def test_purge_turns_every_interfaces_forwarding_off_before_anything_stops_and_before_the_tables_go(router):
    assert router.switches()["ipv4/conf/lan1/forwarding"] == "1" and router.switches()["ipv4/ip_forward"] == "0"
    calls = purge(router)
    assert set(router.switches().values()) == {"0"}, router.switches()
    stops = [c for c in calls if c.startswith("systemctl stop")]
    nfts = [c for c in calls if c.startswith("nft")]
    assert len(stops) == 2 and len(nfts) == 4
    for c in stops + nfts:
        assert on_of(c) == "", c                          # nothing stopped, no table deleted while a port forwards


def test_swirlgate_networkd_files_go_and_networkd_is_reloaded_without_them_before_the_tables(router):
    calls = purge(router)
    reloads = [i for i, c in enumerate(calls) if c.startswith("networkctl reload")]
    nft0 = next(i for i, c in enumerate(calls) if c.startswith("nft"))
    assert len(reloads) == 1 and reloads[0] < nft0
    net = router.root / "run/systemd/network"
    assert sorted(p.name for p in net.iterdir()) == ["60-other.network"]
    conf_d = router.root / "run/systemd/networkd.conf.d"
    assert sorted(p.name for p in conf_d.iterdir()) == ["50-admin.conf"]
    # the reload found no swirlgate file, so it turned nothing back on
    assert router.switches()["ipv4/conf/lan1/forwarding"] == "0"


def test_a_switch_turned_on_again_while_the_units_stop_is_turned_off_before_the_tables(router):
    # a port that comes back (a link flap, networkd still holding the old config) while the units stop
    sys_net = router.root / "proc/sys/net"
    stub(router.bin, "systemctl", f'''if [ "$1" = stop ]; then echo 1 > {sys_net}/ipv4/conf/lan2/forwarding;
echo "systemctl $*" >> {router.log}; else echo "systemctl $*" >> {router.log}; fi
exit 0
''')
    calls = purge(router)
    assert [on_of(c) for c in calls if c.startswith("nft")] == ["", "", "", ""]
    assert router.switches()["ipv4/conf/lan2/forwarding"] == "0"


def test_remove_changes_no_forwarding_and_no_networkd_file(router):
    before = router.switches()
    calls = router.run("prerm", "remove") + router.run("postrm", "remove")
    assert router.switches() == before
    assert not [c for c in calls if c.startswith(("networkctl", "nft", "systemctl stop"))]
    assert (router.root / "run/systemd/network/30-swirlgate-lan1.network").exists()
    assert (router.root / "run/systemd/networkd.conf.d/swirlgate.conf").exists()


def test_purge_of_a_box_swirlgate_never_made_a_router_leaves_its_forwarding(router):
    (router.root / "run/swirlgate/nftables.nft").unlink()
    before = router.switches()
    calls = purge(router)
    assert router.switches() == before
    assert not [c for c in calls if c.startswith("networkctl")]               # its networkd left alone too
    assert (router.root / "run/systemd/network/30-swirlgate-lan1.network").exists()


@pytest.mark.parametrize("args", [("upgrade", "0.0.61"), ("failed-upgrade", "0.0.59")])
def test_an_upgrade_touches_no_forwarding(router, args):
    before = router.switches()
    router.run("prerm", *args)
    router.run("postrm", args[0], *args[1:])
    assert router.switches() == before
    assert (router.root / "run/systemd/network/30-swirlgate-lan1.network").exists()
