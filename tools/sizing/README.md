# Sizing: measure what a box can carry

These scripts measure each scenario on a reference box. Whatever calculates from the numbers (a calculator on the site
and a check on the box are planned, `dev/ROADMAP.md`) only reads what they produce. Made-up
coefficients are worse than none: every figure in `dev/sizing/coefficients.json` points back to a run
file in `dev/sizing/runs/`, and the run file to a commit.

## The rig

```
generator ──(LAN port)── DUT ──(WAN port)── sink
  iperf3 -c                swirlgate          iperf3 -s   (and pppoe-server for the PPPoE scenarios)
              management port: untouched by every scenario, the runner's SSH path
```

- **DUT**: the box under test, reached over SSH on its management port with passwordless sudo
  (for example `lan1`).
- **generator**: a host on the DUT's LAN port that can push more than the box forwards (a 2.5G USB NIC
  on an x86 notebook is enough for a 2.5G port; a Raspberry Pi is not — it measures itself).
- **sink**: a host on the WAN side, on its own subnet (a second address on its NIC is enough), so the
  DUT's WAN is not the home LAN its management port is on.

`rig.example.toml` describes one; copy it to `rig.toml` (not committed: host names and addresses are
the operator's) and fill it in.

## A run

```sh
python3 tools/sizing/run.py tools/sizing/rig.toml                  # every scenario
python3 tools/sizing/run.py tools/sizing/rig.toml --only nat,pppoe  # some
python3 tools/sizing/run.py tools/sizing/rig.toml --dry-run         # print the configs and commands only
```

For each scenario the runner:

1. reads the DUT's running config, appends the scenario's fragment (`scenarios/<id>.toml`, with the
   rig's ports and addresses filled in), checks it with `swirlgate validate`, applies it and confirms;
2. runs iperf3 download (`-R`) and upload, `streams` × `seconds`, while it samples the DUT every second:
   per-core busy (from `/proc/stat`, softirq kept apart: that is where forwarding, NAT and PPPoE land),
   memory, conntrack entries and the add-ons' resident memory;
3. puts the original config back (apply + confirm) — also when the scenario failed.

The result is one JSON file, `dev/sizing/runs/<box>-<swirlgate version>-<UTC date and time>Z.json` (format
below). A failed scenario keeps its error, with each rig host's SSH address replaced by its role
(`<dut>`, `<generator>`, …), so a run file can be committed. `derive.py` turns run files into
`dev/sizing/coefficients.json`.

Repeat a run before you trust it. `summarize.py` puts the repeats of one box in one table: the median and the spread of
each scenario and direction, what was busy, and which part of the rig had no room left.

```sh
python3 tools/sizing/summarize.py dev/sizing/runs/<box>-*.json --md
```

## Run file (schema 1)

```json
{
  "schema": 1,
  "swirlgate": "0.0.43", "commit": "7ea4503", "started": "2026-11-25T14:02:11Z",
  "box": {"name": "n6005", "cpu": "Intel(R) Pentium(R) Silver N6005 @ 2.00GHz", "cores": 4,
          "mem_mib": 15841, "wan_port": "lan2", "lan_port": "lan3", "link_mbit": 2500},
  "rig": {"generator": "x86 notebook, USB 2.5G", "sink": "desktop, onboard 2.5G", "note": ""},
  "scenarios": [{
    "id": "nat", "desc": "plain NAT, no add-on",
    "error": null,
    "results": [{
      "direction": "down", "streams": 4, "seconds": 30,
      "mbit": 2341.5, "retransmits": 12,
      "cpu": {"busiest_core_pct": 61.0, "avg_pct": 34.2, "softirq_pct": 27.9,
              "per_core_pct": [61.0, 30.1, 25.4, 20.3]},
      "mem_used_mib": 812, "conntrack": 9, "rss_mib": {"suricata": 0}
    }]
  }]
}
```

`busiest_core_pct` is the mean over the test of the busiest core at each sample (not the peak of
one sample): a single-threaded path (PPPoE, a cake qdisc) shows up there while `avg_pct` still
looks idle. A result whose busiest core is under 90 % and whose rate is near `link_mbit` was
limited by the line, not the box: `derive.py` marks it so and does not extrapolate past it.

## Coefficients (schema 1)

```json
{
  "schema": 1,
  "from": ["dev/sizing/runs/n6005-0.0.43-2026-11-25.json"],
  "boxes": {"n6005": {"cpu": "…", "cores": 4, "mem_mib": 15841}},
  "scenarios": {
    "nat": {"n6005": {"mbit": 2341.5, "busiest_core_pct": 61.0, "limited_by": "line",
                      "mbit_per_core": 3838.5,
                      "directions": {"down": {"mbit": 2341.5, "busiest_core_pct": 61.0, "limited_by": "line"},
                                     "up": {"mbit": 2336.3, "busiest_core_pct": 58.2, "limited_by": "line"}}}}
  }
}
```

`mbit_per_core` = the rate one fully busy core would carry on that path (rate × 100 / busiest
core %): what a calculator scales by. It is only given when the box, not the line, was the limit
or the core was at least half busy — below that the ratio is noise. `directions` keeps both directions with
their own limit: the busier one is what a box has to carry.
