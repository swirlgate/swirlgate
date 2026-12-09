# Suricata ids on the N6005: why upload drops

Scenario `suricata_ids` (ET Open, 53 586 rules, af-packet on the LAN port, `cluster_flow`, 4 workers),
iperf3 upload, 4 streams, 2.33 Gbit/s through the box.

**ids mode never slows the traffic.** The kernel hands Suricata a copy of each packet through the
af-packet ring and forwards the original at once; when a worker falls behind, the ring fills and
the kernel drops the copies (`capture.kernel_drops`). The box forwards at line rate while Suricata
sees less of it. That is why the run files record Suricata's drops: the rate alone would say
"2.3 Gbit/s with Suricata", which is not true.

**What drops is a worker, not the box.** `cluster_flow` puts a flow on one worker for its life. With
four large flows the hash put them on two workers (sometimes three): those ran at 100 % of a core,
the others idled, and the NICs' RSS showed the same skew (one queue of four almost unused).

| Run (upload, 30 s) | Drops | Workers busy |
|---|---|---|
| default ring #1 / #2 / #3 | 20.4 % / 11.0 % / 20.1 % | 2 / 3 / 2 |
| ring-size 8192 + block-size 1 MiB #1 / #2 / #3 | 41.5 % / 65.4 % / 58.6 % | 3 / 3 / 4 |

A larger ring with 1 MiB tpacket-v3 blocks made it **worse** (likely the bigger blocks: a block is
handed to the worker only when full or on its timeout, so the bursts get larger). Not a fix; the
default stays. (One earlier single run with the larger ring showed 1.6 % — luck of the hash.)

**Per worker:** a worker holding two of the four ~585 Mbit/s flows (~1.17 Gbit/s) drops ~20 %, so one
N6005 core inspects about **0.9 Gbit/s of ET Open** in ids mode. Download dropped 0.01 % in the same
setup: there the flows happened to spread.

What it means for sizing: Suricata ids on an N6005 keeps up to roughly 0.9 Gbit/s *per flow group a
worker gets*; with many small flows the load spreads over all four workers, with a few
big ones (a backup, a download) one worker is the ceiling. A 1 Gbit/s line is inside it; a 2.5G
line is not, for large single flows. For sizing: model ids capacity as cores × ~0.9 Gbit/s minus the
softirq share, with a warning for single large flows.

Not tried yet: `cluster_qm` (follows the NIC's RSS queues), pinning workers away from the IRQ cores
(`cpu-affinity`), `autofp` runmode.
