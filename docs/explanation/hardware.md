# Hardware

There is no single size that fits every box: what a firewall needs depends on the speed of your line and on what
you switch on. Plain routing and NAT cost little. **PPPoE** and **SQM** (cake) are single-threaded paths: they show
up as one busy core long before the box as a whole is busy.

**Suricata** costs the most, and in two
different ways: in `ids` mode it inspects a copy of the traffic, so it never slows what passes but drops copies it
cannot keep up with (it then sees less); in `ips` mode every packet waits for it, so it sets the rate the box
forwards ([an example with two uplinks](#suricata-inline-with-two-loaded-uplinks)). **Zeek** reads a copy too. CrowdSec, ad blocking and the VPNs add their own load, which has not been
measured yet.

The [brain](../guides/brain.md)'s agent is small and runs on the box; the model it uses does not. The load of its polls of the
console's MCP endpoint has not been measured either.

Throughput on the two boxes below was measured up to 2.5 Gbit/s and not above; for a faster line those tables say nothing. A firewall VM, which has no line, is [measured separately](#a-firewall-vm-on-proxmox).

The tables below are measurements, not recommendations. Each row is one scenario of the project's sizing
runner (`tools/sizing/`); every number comes from the run file named under the table, except where a section says that it has none.

## How it was measured

- A generator on the box's LAN port and a sink on its WAN port, each with its own NIC; `iperf3` with 4 streams for
  30 seconds, download and upload, while the box is sampled every second.
- **Rate**: what `iperf3` carried through the box, in Mbit/s.
- **Busiest core**: the mean over the test of the busiest core at each sample; **all cores**: the mean over every
  core. The headroom is what is left of the busiest core.
- **Limited by**: `line` when the busiest core stayed under 90 % and the rate was near the port's speed (the box
  could have carried more); `box` when a core was the limit; `unknown` when neither is clear (see the notes).
- **Loss** is not measured as such. The run files record TCP retransmits and, for Suricata in `ids` mode, the share
  of copies the kernel dropped before Suricata saw them (*IDS drops*).
- Scenarios: `nat` plain NAT on a static WAN; `cake` NAT and cake shaped just under the port's speed; `pppoe` NAT
  over PPPoE; `pppoe_cake` PPPoE and cake; `suricata_ids` NAT and Suricata `ids` with ET Open watching the LAN;
  `suricata_ips` NAT and Suricata inline (NFQUEUE) with ET Open; `zeek_1` NAT and Zeek with one worker; `all` PPPoE,
  cake, Suricata inline and Zeek together.

## Intel Pentium Silver N6005

4 cores, 15841 MiB of RAM, 2.5 Gbit/s ports. Swirlgate 0.0.43, measured 2026-11-25. CrowdSec was running during
these runs (its memory is in the run files).

| Scenario | Down Mbit/s | Up Mbit/s | Busiest core down / up | All cores down / up | Limited by down / up | Run |
|---|---|---|---|---|---|---|
| nat | 2337.8 | 2337.8 | 12.7 / 12.8 % | 7.4 / 8.5 % | line / line | T1340Z |
| cake | 1902.5 | 1902.2 | 33.4 / 33.9 % | 25.3 / 16.7 % | unknown / unknown | T1340Z |
| pppoe | 2326.0 | 2327.2 | 75.2 / 60.5 % | 24.5 / 22.8 % | line / line | T1518Z |
| pppoe_cake | 1832.7 | 1890.8 | 93.2 / 56.6 % | 26.9 / 27.3 % | box / unknown | T1518Z |
| suricata_ids | 2343.5 (IDS drops 0.01 %) | 2335.7 (IDS drops 15.02 %) | 68.8 / 93.3 % | 46.3 / 71.1 % | line / box | T1401Z |
| suricata_ips | 1596.4 | 1342.7 | 75.6 / 79.2 % | 71.5 / 73.9 % | unknown / unknown | T1401Z |
| zeek_1 | 2342.2 | 2337.5 | 40.2 / 28.4 % | 19.2 / 17.6 % | line / line | T1424Z |
| all | 1003.8 | 855.7 | 73.2 / 78.2 % | 67.4 / 73.6 % | unknown / unknown | T1518Z |

Run files: [`dev/sizing/runs/n6005-0.0.43-2026-11-25T1340Z.json`](https://github.com/swirlgate/swirlgate/blob/main/dev/sizing/runs/n6005-0.0.43-2026-11-25T1340Z.json), `…T1401Z.json`, `…T1424Z.json`,
`…T1518Z.json`; the limits as [`dev/sizing/coefficients.json`](https://github.com/swirlgate/swirlgate/blob/main/dev/sizing/coefficients.json) derives them. Earlier runs the same day
(`T1346Z`, `T1416Z`) measured `suricata_ids`, `suricata_ips` and the PPPoE scenarios again, the PPPoE ones with
the PPPoE server behind a 1 Gbit/s port; they are not in this table.

- **Suricata `ids` upload:** the traffic passed at the port's speed, but 15 % of the copies were dropped. With
  four large flows, Suricata puts each flow on one worker for its life, and two workers carried them all; one
  N6005 core inspected about 0.9 Gbit/s of ET Open ([`dev/sizing/notes-suricata-ids.md`](https://github.com/swirlgate/swirlgate/blob/main/dev/sizing/notes-suricata-ids.md)). Many small flows spread
  over all four workers; a few large ones do not.

## Intel Core i3-10100

4 cores / 8 threads (the run files record 8), 31770 MiB of RAM; WAN port 1 Gbit/s (Intel I219-V), LAN port
2.5 Gbit/s (Realtek RTL8125). Swirlgate 0.0.43, measured 2026-11-25. Every scenario has a 1 Gbit/s ceiling.

| Scenario | Down Mbit/s | Up Mbit/s | Busiest core down / up | All cores down / up | Limited by down / up | Run |
|---|---|---|---|---|---|---|
| nat | 861.9 | 934.0 | 19.3 / 7.5 % | 4.4 / 1.5 % | unknown / line | T1821Z |
| cake | 662.9 | 761.6 | 27.3 / 10.8 % | 5.5 / 2.4 % | unknown / unknown | T1757Z |
| pppoe | 884.5 | 929.1 | 20.7 / 14.2 % | 4.6 / 3.0 % | unknown / line | T1757Z |
| pppoe_cake | 665.1 | 757.3 | 29.8 / 16.8 % | 6.0 / 4.0 % | unknown / unknown | T1757Z |
| suricata_ids | 838.6 (IDS drops 0 %) | 934.2 (IDS drops 0 %) | 29.9 / 20.5 % | 7.6 / 5.3 % | unknown / line | T1807Z |
| suricata_ips | 797.4 | 934.3 | 42.3 / 39.5 % | 21.4 / 22.8 % | unknown / line | T1807Z |
| zeek_1 | 820.3 | 933.9 | 21.6 / 10.0 % | 5.6 / 2.3 % | unknown / line | T1821Z |
| all | 611.4 | 757.4 | 61.8 / 45.8 % | 27.2 / 29.0 % | unknown / unknown | T1807Z |

Run files: [`dev/sizing/runs/i3-10100-0.0.43-2026-11-25T1757Z.json`](https://github.com/swirlgate/swirlgate/blob/main/dev/sizing/runs/i3-10100-0.0.43-2026-11-25T1757Z.json), `…T1807Z.json`, `…T1821Z.json`; notes in
[`dev/sizing/notes-deskmini.md`](https://github.com/swirlgate/swirlgate/blob/main/dev/sizing/notes-deskmini.md).

- **No scenario was CPU-bound at 1 Gbit/s:** the busiest core stayed at or under 62 %, all add-ons together
  included.
- **The download rates are the test rig's limit, not the box's:** the sink sent at 2.5 Gbit/s into a 1 Gbit/s
  switch port, which dropped packets (about 10,000 retransmits per download test), so TCP backed off. The cake
  rates read low for the same reason. A clean 1 Gbit/s download needs a sink at 1 Gbit/s.
- The upload of `nat` and `zeek_1` needed TSO/GSO turned off on the I219-V port (`T1821Z`), because the NIC hung
  with them on.

### Suricata inline with two loaded uplinks

This is one measurement, on a real install with this processor and not on the test rig, so it has no run file. Take it as
an example, not as a rule for other hardware. Two uplinks, each with its own shaper, were loaded together:

| [`[suricata] mode`](../reference/configuration.md#suricata) | Download, both lines | Added latency under load | Suricata's CPU use (100 % is one thread of 8) |
|---|---|---|---|
| `"ips"` | about 1,400 Mbit/s | about 39 ms | 300 to 390 % |
| `"ids"` | about 1,670 Mbit/s | about 6 ms | 20 to 60 % |

- **In `ips` mode the box was the limit, not the lines.** Neither line reached its shaper's rate, so the queue built up
  in front of the CPU, where the shaper (SQM) does not see it and cannot keep it short.
- **One line alone** at about 890 Mbit/s showed no added latency in `ips` mode.
- **What to do on such a box:** use `mode = "ids"`, or keep `ips` and set the shapers' `download` rates
  ([`[sqm]` and `[[sqm.also]]`](../guides/uplink.md#keeping-latency-low-sqm)) so that their sum is no more than the box can
  inspect. On this box that was about 1,100 Mbit/s for both lines together.

## A firewall VM on Proxmox

The firewall can also run as a VM that routes between the segments of one host
([Swirlgate in a VM on Proxmox](../guides/proxmox.md)). This is a different measurement from the two boxes above:
the generator, the sink and the firewall are three VMs on **one** physical machine, joined by Linux bridges with no
physical port. **There is no line.** What the rig carries is memory-speed virtual switching, limited by the host's
CPU, and the rates below are not the rates of any cable. Read them as "what this VM does on this host", and read the
busiest-vCPU columns to see whether the VM was the limit.

- **The host:** Intel Core i3-10100T (4 cores / 8 threads), 32 GB, Proxmox VE 9.3.1, kernel 7.0.14-30-pve, QEMU 11.1.3.
  Five other VMs were running, idle, during every run; the rig's VMs were the only load.
- **The firewall VM:** Debian 13 with the standard kernel and a `swirlgate` 0.0.60 pre-release build, SeaBIOS, CPU type `host`, virtio-net,
  Suricata 7.0.10 (ET Open) and Zeek 9.0.2. Swirlgate then set TSO and GSO off on every port; the VM ran with that default,
  except where a table below says otherwise (a virtio port keeps them on now; see the TSO and GSO item below).
- **The generator and the sink:** VMs with 2 vCPUs each, `iperf3` with 4 streams for 30 seconds, download and upload,
  as for the boxes. The generator is in the inference segment and the sink in the storage segment, so every byte is
  routed by the firewall. A third, management segment was configured and idle.
- **Sampled** once a second: the firewall VM, the generator, the sink and the host's 8 threads. *Busiest vCPU* and *All
  vCPUs* are the firewall's, as *Busiest core* and *All cores* are above; *Host threads* is the mean busy share of all 8
  host threads.
- **Repeats:** every row is the **median of three runs** made one after the other. *Spread* is (highest − lowest) /
  median of the three rates. No rate varied by more than 10 % between runs (the largest is 8.5 %, Suricata `ids`
  download); the share of copies Suricata dropped varied much more, see below.
- **Limited by** is `box` when the firewall's busiest vCPU was at 90 % or more, `suricata` when Suricata's capture dropped more
  than 1 % of the copies, `generator` or `sink` when one of those was full, and `unknown` when no vCPU was full. There is
  no `line`. In every `unknown` row the host's threads were between 49 and 83 % busy, so the host or the virtio queues
  may be the limit rather than a vCPU of the firewall; this was not isolated further.
- **The rig's own ceiling:** with the firewall VM stopped and the generator and the sink on one bridge, the same test
  carried 26.3 Gbit/s down and 26.6 up (median of three; the sender or the receiver was at about 91 % of one vCPU). So the
  6 Gbit/s through the firewall below is not the ceiling of the generator and the sink: the path through the firewall VM,
  two bridges and its virtio queues costs more than they do.

Scenarios: `nat` plain NAT between the two segments (the project's own scenario, for comparison); `cake` NAT and cake
shaped at 9 Gbit/s (cake's maximum is 10); `routed` the segmentation case, **no NAT between the segments**, three zones, two
forwardings and three rules ([the guide](../guides/proxmox.md#the-config)); `routed_ids` `routed` and Suricata `ids`
watching the inference segment; `routed_ips` `routed` and Suricata inline (NFQUEUE); `routed_zeek` `routed` and Zeek with one
worker. PPPoE was not measured in a VM.

### 4 vCPUs, 8 GB, one NIC per segment, no multiqueue

| Scenario | Down Mbit/s | Up Mbit/s | Spread down / up | Busiest vCPU down / up | All vCPUs down / up | Host threads down / up | Limited by down / up |
|---|---|---|---|---|---|---|---|
| nat | 6264.3 | 6375.6 | 0.6 / 3.0 % | 24.0 / 40.4 % | 11.5 / 14.4 % | 62.0 / 62.1 % | unknown / unknown |
| cake | 2133.0 | 5315.3 | 1.3 / 3.2 % | 93.1 / 89.1 % | 38.1 / 27.3 % | 74.1 / 63.1 % | box / unknown |
| routed | 6178.9 | 6326.9 | 5.3 / 0.6 % | 24.9 / 39.6 % | 10.9 / 14.0 % | 61.1 / 61.1 % | unknown / unknown |
| routed_ids | 4881.3 (IDS drops 43.0 %) | 5277.1 (IDS drops 15.7 %) | 8.5 / 2.8 % | 91.9 / 87.6 % | 77.4 / 54.5 % | 76.9 / 71.2 % | suricata / suricata |
| routed_ips | 965.3 | 980.7 | 2.9 / 3.4 % | 61.7 / 66.9 % | 56.7 / 58.7 % | 63.8 / 63.9 % | unknown / unknown |
| routed_zeek | 5301.7 | 5897.3 | 4.2 / 1.4 % | 92.1 / 55.3 % | 41.6 / 26.2 % | 69.0 / 64.4 % | box / unknown |

Run files: [`dev/sizing/runs/vm-4vcpu-0.0.60~rc53-2026-12-06T2055Z.json`](https://github.com/swirlgate/swirlgate/blob/main/dev/sizing/runs/vm-4vcpu-0.0.60~rc53-2026-12-06T2055Z.json), `…T2114Z.json`, `…T2144Z.json`. The `nat`
scenario of the third run was measured again (2026-12-07, same VMs and settings) because the first measurement
overlapped a short loss of the runner's network; the run file says so.

### 2 vCPUs, 4 GB, one NIC per segment, no multiqueue

This is the size of the project's own test VM.

| Scenario | Down Mbit/s | Up Mbit/s | Spread down / up | Busiest vCPU down / up | All vCPUs down / up | Host threads down / up | Limited by down / up |
|---|---|---|---|---|---|---|---|
| nat | 6459.1 | 6353.5 | 2.8 / 1.4 % | 39.8 / 41.7 % | 28.2 / 27.0 % | 62.0 / 61.0 % | unknown / unknown |
| cake | 1866.3 | 5347.8 | 1.4 / 2.6 % | 92.4 / 88.6 % | 69.2 / 53.5 % | 70.9 / 62.6 % | box / unknown |
| routed | 6407.2 | 6462.1 | 1.6 / 1.4 % | 41.3 / 40.5 % | 28.7 / 27.8 % | 61.7 / 61.9 % | unknown / unknown |
| routed_ids | 6011.9 (IDS drops 93.1 %) | 5893.0 (IDS drops 29.6 %) | 3.1 / 0.2 % | 89.8 / 92.4 % | 88.7 / 91.8 % | 70.2 / 71.5 % | suricata / suricata |
| routed_ips | 762.4 | 767.1 | 5.0 / 3.0 % | 84.3 / 85.5 % | 83.3 / 84.7 % | 49.1 / 49.2 % | unknown / unknown |
| routed_zeek | 5613.1 | 6060.2 | 1.0 / 0.4 % | 91.5 / 60.6 % | 79.8 / 51.2 % | 66.9 / 63.1 % | box / unknown |

Run files: [`dev/sizing/runs/vm-2vcpu-0.0.60~rc53-2026-12-06T2216Z.json`](https://github.com/swirlgate/swirlgate/blob/main/dev/sizing/runs/vm-2vcpu-0.0.60~rc53-2026-12-06T2216Z.json), `…T2234Z.json`, `…T2305Z.json`.

### What is particular to a VM

- **Plain routing was not CPU-bound in the VM.** `nat` and `routed` carried about 6.2 to 6.5 Gbit/s at both sizes. With 4
  vCPUs the firewall's busiest vCPU was at 22 to 41 % and the load was uneven (one vCPU at about a quarter, the others at 0
  to 11 %); with 2 vCPUs the busiest was at about 40 %.
- **Suricata `ips` is the expensive one, as on the boxes:** about 0.97 Gbit/s at 4 vCPUs and 0.76 at 2, against 6 Gbit/s
  without it. It was not refused on the 4 GB VM: it reports about 3.8 GB, above the 3.5 GB bar. At 2 vCPUs the busiest
  vCPU was at 84 to 86 %; at 4 vCPUs it was at 62 to 67 % and what limited the rate was not found.
- **Suricata `ids` forwards at nearly the rate of `routed` and sees only part of it:** the capture dropped between 39 and
  72 % of the copies in the download test at 4 vCPUs (three runs: 72, 39 and 43 %) and 92 to 95 % at 2 vCPUs; in the upload
  test 9 to 31 % and 29 to 51 %. The share varied a lot from run to run, so read it as "a large share", not as a figure. At 5 to 6
  Gbit/s with four large flows this VM cannot inspect everything, as the N6005 could not at 2.3.
- **Zeek with one worker** left the forwarding rate at 5.3 to 6.1 Gbit/s with its vCPU at 92 % in the download test; the
  runner has no counter for what Zeek missed.
- **cake** is single-threaded: it carried 1.9 Gbit/s down at 2 vCPUs and 2.1 at 4, with one vCPU full, and 5.3 up.
- **TSO and GSO.** Swirlgate then turned both off on every port. On this virtio NIC that left the rate at **half** of what it is
  with them on: with `ethtool -K <port> tso on gso on` on the VM's ports, `routed` carried 13.6 Gbit/s down and up
  (median of three), with the busiest vCPU at 45 %.

| Scenario | Down Mbit/s | Up Mbit/s | Spread down / up | Busiest vCPU down / up | All vCPUs down / up | Host threads down / up | Limited by down / up |
|---|---|---|---|---|---|---|---|
| routed | 13630.1 | 13604.4 | 0.9 / 1.1 % | 44.9 / 46.4 % | 21.0 / 23.8 % | 83.1 / 83.2 % | unknown / unknown |

Run files: [`dev/sizing/runs/vm-4vcpu-tso-0.0.60~rc53-2026-12-07T0036Z.json`](https://github.com/swirlgate/swirlgate/blob/main/dev/sizing/runs/vm-4vcpu-tso-0.0.60~rc53-2026-12-07T0036Z.json), `…T0037Z.json`, `…T0038Z.json`. The setting
is lost at the next reboot. Suricata and Zeek were not measured with it on.
What this means for a VM: a port whose NIC is a virtio network device keeps the offloads at the NIC's own
(on) setting, so a VM no longer needs the manual `ethtool` step, unless Suricata or Zeek is on, when every port stays
off. A physical NIC keeps them off, as on the I219-V above. The numbers on this page were measured with them off on every port.

- **Multiqueue** (`queues=4` on the firewall VM's NICs, `queues=2` on the generator's and the sink's, and the guests' channels
  set with `ethtool -L`) raised `routed` by about 20 % and lowered `routed_ips` by about a third:

| Scenario | Down Mbit/s | Up Mbit/s | Spread down / up | Busiest vCPU down / up | All vCPUs down / up | Host threads down / up | Limited by down / up |
|---|---|---|---|---|---|---|---|
| routed | 7386.8 | 7790.1 | 4.3 / 5.4 % | 50.6 / 51.2 % | 25.4 / 34.8 % | 75.1 / 79.9 % | unknown / unknown |
| routed_ips | 655.9 | 648.1 | 2.4 / 3.9 % | 54.6 / 56.4 % | 52.9 / 54.8 % | 62.7 / 62.6 % | unknown / unknown |

Run files: [`dev/sizing/runs/vm-4vcpu-mq-0.0.60~rc53-2026-12-06T2337Z.json`](https://github.com/swirlgate/swirlgate/blob/main/dev/sizing/runs/vm-4vcpu-mq-0.0.60~rc53-2026-12-06T2337Z.json), `…T2342Z.json`, `…T2352Z.json`. Why `routed_ips`
fell was not found.

- **One trunk NIC with a VLAN per segment**, against one NIC per segment (the 4 vCPU VM, no multiqueue): `routed` was about
  4 to 6 % lower and `routed_ips` about 40 % lower:

| Scenario | Down Mbit/s | Up Mbit/s | Spread down / up | Busiest vCPU down / up | All vCPUs down / up | Host threads down / up | Limited by down / up |
|---|---|---|---|---|---|---|---|
| routed_trunk | 5934.0 | 5977.4 | 1.5 / 2.9 % | 21.6 / 20.0 % | 8.7 / 7.6 % | 54.3 / 53.7 % | unknown / unknown |
| routed_trunk_ips | 578.1 | 603.7 | 7.6 / 4.7 % | 61.7 / 63.5 % | 47.2 / 49.8 % | 58.9 / 59.7 % | unknown / unknown |

Run files: [`dev/sizing/runs/vm-4vcpu-trunk-0.0.60~rc53-2026-12-07T0002Z.json`](https://github.com/swirlgate/swirlgate/blob/main/dev/sizing/runs/vm-4vcpu-trunk-0.0.60~rc53-2026-12-07T0002Z.json), `…T0007Z.json`, `…T0017Z.json`.

### The limits of this measurement

- **Measured inside one host:** the generator, the sink and the firewall shared its 4 cores. A physical uplink, a NIC passed
  through to the VM (SR-IOV or PCI passthrough) and a second host were not part of it.
- **The rate does not carry over to other hardware.** A different CPU, kernel or QEMU, or other VMs busy on the same host,
  would change it. The five other VMs were idle and were not stopped.
- **Large flows only:** four TCP streams, as for the boxes. Many small flows were not tried.
- **Not measured in a VM:** PPPoE, WireGuard, OpenVPN and IPsec, CrowdSec, ad blocking, Secure Boot (the VM booted in
  legacy BIOS mode), a CPU type other than `host`, CPU pinning, and Suricata or Zeek with TSO on.
- **The calculator does not read these runs.** `tools/sizing/derive.py` leaves out run files whose box is virtual, so they
  are not in [`dev/sizing/coefficients.json`](https://github.com/swirlgate/swirlgate/blob/main/dev/sizing/coefficients.json): a rate that is memory-speed switching says nothing a line speed can be scaled by.

## Not measured

- **CrowdSec** on its own (it ran in the background on the N6005), **ad blocking**, **WireGuard, OpenVPN and
  IPsec**: no scenario covers them yet (a VPN scenario needs a tunnel on the test rig).
- **Zeek with more than one worker**, and Suricata with a ruleset other than ET Open.
- **The brain's load** on the firewall (its polls of the MCP endpoint).
- **Memory as a limit:** both boxes had far more RAM than any scenario used (at most 2361 MiB in use, all add-ons
  on); a box with little RAM has not been tried. Suricata's IPS mode is refused on a box with less than 4 GB (see
  [Suricata](../guides/suricata.md#from-ids-to-ips-on-the-console)).
- **Many small flows** (the mix of a real network): every run used 4 large TCP streams.
- **A clean 1 Gbit/s download** on the i3-10100, and **any version after 0.0.43** on the two boxes with the scenarios above (the VM was measured on a 0.0.60 pre-release build).
- **A firewall VM with a physical uplink or a passed-through NIC, and PPPoE in a VM:** see [the limits of the VM measurement](#the-limits-of-this-measurement).
