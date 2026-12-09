"""`apt purge swirlgate` removes the bridges swirlgate made. networkd does not delete a netdev on a reload, so
a bridge left behind would keep bridging its ports once `table bridge swirlgate` is gone, and an isolated client
on a bridged network would be reachable from its bridge neighbours until a reboot.

The purge takes down every bridge swirlgate's own .netdev files name, with forwarding off and before anything
stops, and deletes them after networkd let go of them, before the tables. A bridge an admin made is never touched;
`remove` touches none. The purge also runs to the end when its SSH session hangs up (the purge takes the box's
inside addresses away). The real postrm, stubbed as in test_purge_stops_forwarding."""
import pytest

from tests.test_purge_stops_forwarding import RouterBox, on_of, purge
from tests.test_remove_keeps_network_up import stub


class BridgedBox(RouterBox):
    def __init__(self, tmp_path):
        super().__init__(tmp_path)
        net = self.root / "run/systemd/network"
        (net / "20-swirlgate-br-srv.netdev").write_text("# swirlgate\n\n[NetDev]\nName=br-srv\nKind=bridge\n")
        (net / "20-swirlgate-br-lan.netdev").write_text("# swirlgate\n\n[NetDev]\nName=br-lan\nKind=bridge\n\n"
                                                         "[Bridge]\nSTP=no\n")
        (net / "25-swirlgate-lan1.30.netdev").write_text("[NetDev]\nName=lan1.30\nKind=vlan\n\n[VLAN]\nId=30\n")
        (net / "50-swirlgate-wg0.netdev").write_text("[NetDev]\nName=wg0\nKind=wireguard\n")
        (net / "60-admin.netdev").write_text("[NetDev]\nName=br-admin\nKind=bridge\n")      # not ours
        sys_net = self.root / "proc/sys/net"
        on = (f'$(for f in {sys_net}/ipv4/conf/*/forwarding {sys_net}/ipv4/ip_forward; '
              f'do [ "$(cat $f)" = 1 ] && echo "$f"; done | sed "s#{sys_net}/##" | tr "\\n" " ")')
        stub(self.bin, "ip", f'echo "ip $* on=[{on}]" >> {self.log}\n')


@pytest.fixture
def box(tmp_path):
    b = BridgedBox(tmp_path)
    b.record_units()
    return b


def index(calls, prefix):
    return [i for i, c in enumerate(calls) if c.startswith(prefix)]


def test_purge_takes_swirlgates_bridges_down_first_and_deletes_them_before_the_tables(box):
    calls = purge(box)
    downs = index(calls, "ip link set dev")
    deletes = index(calls, "ip link delete dev")
    assert sorted(calls[i].split(" on=")[0] for i in downs) == ["ip link set dev br-lan down",
                                                                "ip link set dev br-srv down"]
    assert sorted(calls[i].split(" on=")[0] for i in deletes) == ["ip link delete dev br-lan type bridge",
                                                                  "ip link delete dev br-srv type bridge"]
    stops, reload, nfts = index(calls, "systemctl stop"), index(calls, "networkctl reload"), index(calls, "nft")
    assert max(downs) < min(stops)                    # down before anything stops: no bridged packet at any moment
    assert all(on_of(calls[i]) == "" for i in downs)  # and after forwarding went off
    assert reload[0] < min(deletes) and max(deletes) < min(nfts)
    assert not [c for c in calls if c.startswith("ip ") and ("wg0" in c or "lan1.30" in c or "br-admin" in c)]


def test_remove_and_a_box_never_made_a_router_touch_no_bridge(box, tmp_path):
    calls = box.run("prerm", "remove") + box.run("postrm", "remove")
    assert not [c for c in calls if c.startswith("ip ")]
    (tmp_path / "b").mkdir()
    other = BridgedBox(tmp_path / "b")
    other.record_units()
    (other.root / "run/swirlgate/nftables.nft").unlink()
    assert not [c for c in purge(other) if c.startswith("ip ")]


def test_a_hangup_mid_purge_does_not_stop_it(box):
    """The SSH session that ran the purge hangs up while the units stop: the purge still deletes the bridges and
    the tables (it ignores SIGHUP; dpkg itself, if killed, is finished by running the purge again)."""
    stub(box.bin, "systemctl", f'''echo "systemctl $*" >> {box.log}
if [ "$1" = stop ]; then kill -HUP $PPID; sleep 0.2; fi
exit 0
''')
    calls = purge(box)
    assert len(index(calls, "ip link delete dev")) == 2 and len(index(calls, "nft")) == 4
    assert not (box.root / "run/systemd/network/20-swirlgate-br-srv.netdev").exists()
