# Known upstream bugs and limits

Behaviour of the software swirlgate builds on that surprised it, with what swirlgate does about each. The
state column says whether the cause is still there or only the workaround.

| Software | Behaviour | Effect | State |
|---|---|---|---|
| `softflowd` 1.1.1-1 | Live capture stalls: `pcap_set_timeout(0)` plus `pcap_dispatch(max_flows, …)` means libpcap 1.10 never returns packets to the callback at ordinary rates (`Packets processed: 0` while `Packets received by libpcap` climbs). | A NetFlow feed sends nothing on a quiet network and only delayed batches on a busy one. | Open upstream. swirlgate exports with pmacctd instead; measurements and reproduction in `NOTES-softflowd.md` and `NOTES-pmacctd.md`. |
| Intel I219 (`e1000e`) | `Detected Hardware Unit Hang` under forwarded upload with TSO on. | A plain NAT upload from the LAN out through the I219 at line rate stalls within seconds (iperf3 moves 13 MB, then nothing), the kernel logs the hang every 2 s and finally `NIC Link is Down`. | Known long-standing on I217/I218/I219. Worked around: every port's `.link` sets `TCPSegmentationOffload=false`, `TCP6SegmentationOffload=false` and `GenericSegmentationOffload=false`. |
| `pppd` | Exits with code 5 on SIGTERM, so any stop or restart leaves the unit `failed`. | `swirlgate-pppoe.service` stays failed and `systemctl is-system-running` says `degraded` until `reset-failed`. | Worked around: the unit has `SuccessExitStatus=5`. |
| `pppd` | Sends log messages to stdout by default, besides syslog. | Every line is in the journal twice. | Worked around: the unit runs `pppd nodetach nolog …`, which keeps syslog and its priorities. |
| `suricata -T` | Fails when a rule file named in the config does not exist; `suricata.local.rules` is created only by the unit's `ExecStartPre`. | The first apply with `[suricata]` on a fresh box would be refused. | Worked around: `apply.check` creates the file first. |
| `suricata -T` | Takes about 17 s with 53,586 rules (ET Open). | Slow apply when Suricata is on. | Mitigated: it runs once per apply, and is skipped when its inputs (rendered file, HOME_NET, rules, Debian's config, the binary) match the last passing test. |
| Suricata `eve.json` | With the default `eve-log` types, 97 % of the output is metadata, and each stats record is about 8 KB every 8 s (about 86 MB a day on its own). | Needless disk writes. | Worked around: types are `alert` and `stats` only, stats every 60 s. Because counter values move only at that sync, the sizing runner reads drops with `suricatasc -c dump-counters` after the sync. |
| `zeekctl stop` | Cannot run without `node.cfg`. | Removing `[zeek]` removes the file before the restart's stop, which left `swirlgate-zeek.service` failed. | Worked around: `ExecStop=-…` (systemd still ends the cgroup; no Zeek process is left). |
| `systemd-networkd` | Applies a `.link` file when the NIC is added, so a running box takes changed link settings (offloads) at the next boot. | New TSO settings do not take effect until a reboot. | Inherent. |
| `wg pubkey` keys | swirlgate expects keys exactly as `wg pubkey` prints them (44 characters, `=` padding); an unpadded 43-character key is rejected. | A key pasted without its padding fails validation. | By design; `test_wg_key_must_be_padded_base64` pins it. |
