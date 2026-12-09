# Sizing: DeskMini H470 (i3-10100)

Runs `i3-10100-0.0.43-2026-11-25T1757Z`, `T1807Z`, `T1821Z`. Test config: management on a USB NIC, no gateway
for PPPoE scenarios, no WireGuard; Suricata 7.0.10 and Zeek 9.0.1 installed for the run.

Box: 4 cores / 8 threads, 32 GB. WAN `nic0` I219-V **1G**, LAN `nic1` RTL8125 2.5G. So every
scenario has a 1G ceiling; what the run says is how much of the box that 1G takes.

| scenario | down Mbit/s | up Mbit/s | busiest core (down / up) |
|---|---|---|---|
| nat | 862 | 934 | 19 / 8 % |
| cake (920) | 663 | 762 | 27 / 11 % |
| pppoe | 885 | 929 | 21 / 14 % |
| pppoe + cake | 665 | 757 | 30 / 17 % |
| zeek, 1 worker | 820 | 934 | 22 / 10 % |
| suricata ids | 839 (0 % drop) | 934 (0 % drop) | 30 / 21 % |
| suricata ips | 797 | 934 | 42 / 40 % |
| all | 611 | 757 | 62 / 46 % |

- **Nothing on this box is CPU-bound at 1G.** The busiest core stays ≤ 62 % even with PPPoE +
  cake + Suricata inline + Zeek; ids mode drops nothing (the N6005 dropped 15 % at 2.3 Gbit/s).
- **Download is the rig, not the box:** the sink sends at 2.5G into a 1G switch port, the switch
  drops (~10 000 retransmits per 30 s test in every download, ~250 in uploads), TCP backs off. So
  download rates are `unknown`-limited in the coefficients and the cake rates (663/762 against a
  920 shaper with cores at ≤ 30 %) read low for the same reason plus cake's own overhead
  accounting. A clean 1G download needs a 1G sink or a sink shaped to 1G.
- **I219 TSO hang** (dev/BUGS.md): plain NAT and Zeek uploads hung the NIC until TSO/GSO were
  turned off on `nic0`; T1821Z is with them off.
- Suricata on a freshly installed box refused its config until `suricata.local.rules` existed —
  a bug fixed after this run; the file was
  created by hand.
