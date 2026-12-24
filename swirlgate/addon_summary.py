"""The Status page's Suricata, Zeek and CrowdSec cards.

The Status page reloads every 10 s and its reads must be cheap, while Suricata's and Zeek's logs grow
all day (eve.json, conn.log). So a minute timer (swirlgate-addon-summary.timer, root) reads only what
was appended since its last run (a cursor per file: inode and offset) and writes a few counters to
SUMMARY, world-readable like state.json; the page reads that file and nothing else.

What it keeps, and nothing more (no addresses: the card is a glance, the add-on's own page has the
detail):
  suricata  alerts in the last 24 h by severity (hourly buckets) and by rule (sid, name, category,
            count: the Suricata page's table, where a noisy rule is turned off), the time of the
            newest one, the capture's drop share between the last two stats records, rules loaded;
            in ips mode the inline counters of the newest stats record (see `inline`)
  zeek      connections in the last hour (per-minute buckets), local devices seen in 24 h, the
            size of its log directory, its processes running
  scans     not in the summary: per local originating address, over the last 10 minutes, what it
            did to other local hosts (distinct responders and ports, connections, failed ones), in
            SCANS, root:swirlgate 0640: inside addresses are activity data. See `scans()`
  crowdsec  (only while [crowdsec] is in the running config and cscli is installed) the engine
            and the bouncer running, how many addresses are banned (from the community and its
            lists, by the Console, by this box), alerts in 24 h and the top scenario, how many lists.
            Only the cheap local cscli calls (crowdsec_status.PARTS): never `capi status`, `console
            status` or `decisions list -a`, which ask CrowdSec's servers or send megabytes.

The logs belong to the users the engines run as, and those engines parse what strangers send. So the files are opened
through safefs (never a link, never a FIFO that would block the timer for good), a line may hold any JSON, and one
sensor's bad log costs that sensor's figures only: a line that cannot be used is stepped over, never read again."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
import tomllib
from datetime import datetime
from pathlib import Path

from swirlgate import fsio, safefs, textclean
from swirlgate.addons import crowdsec_status as cs
from swirlgate.addons import zeek_status

SUMMARY = Path("/var/lib/swirlgate/addon-summary.json")
CURSOR = Path("/var/lib/swirlgate/addon-summary-cursor.json")     # root-only: inode, offset, buckets
SCANS = Path("/var/lib/swirlgate/zeek-scans.json")     # root:swirlgate 0640, read by `swirlgate-priv zeek-scans`
SCANS_GROUP = "swirlgate"
EVE = Path("/var/log/suricata/eve.json")
ZEEK_LOGS = Path("/opt/zeek/logs")
RUNNING_CONFIG = Path("/etc/swirlgate/swirlgate.toml")
CSCLI_PATH = Path("/usr/bin/cscli")      # the crowdsec package's CLI: there = the add-on is installed
BOUNCER_ARGV = ["systemctl", "is-active", "crowdsec-firewall-bouncer.service"]
# The card's 24 h alert count: plain `cscli alerts list` stops at cscli's default limit of 50, so a box
# under real attack would read "50". Only the summary asks this way; PARTS (the CrowdSec page) has
# cscli's default. The created_at filter below stays as a second guard.
ALERTS_24H_ARGV = [cs.CSCLI, "alerts", "list", "--since", "24h", "--limit", "0", "-o", "json"]
BOUNCER_FRESH = 300         # the bouncer pulls every few seconds: none for 5 minutes = it is not enforcing
CSCLI_TIMEOUT = 30           # per call, as for crowdsec-status: a dying Local API must not hold the timer
MAX_READ = 64 << 20          # per file per run: a backlog is caught up over a few minutes, not at once
DAY = 86400

# The inside scan. An infected device mapping the house matches no Suricata rule written for
# outside -> inside, while Zeek's conn.log shows it plainly. Per local origin, per minute of the
# connection's start, only connections to a local responder count: browsing the internet never does. A
# connection failed when its state is one of FAILED_STATES and the responder sent no bytes (an RSTO that
# carried data was a conversation). The caps bound the cursor file a full-port scan would otherwise fill:
# past them the distinct counts are lower bounds and the origin says `capped`.
SCAN_SLACK = 120             # seconds: a minute dated later than now by more is of a clock that was ahead
SCAN_WINDOW = 600            # seconds: the sliding window, in whole minutes of conn.log's `ts`
SCAN_FILE_ORIGINS = 50       # origins written to SCANS, the busiest first
SCAN_TRACKED = 256           # origins kept in the cursor (the busiest)
SCAN_RESPONDERS = 1024       # distinct responders per origin per minute
SCAN_PAIRS = 2048            # distinct (responder, port) pairs per origin per minute
SCAN_TOP = 10                # top_responders per origin
# Every responder of an origin is listed for the protected match: as many as the window can hold
# (SCAN_RESPONDERS per minute over its minutes), so one origin's list is never cut by address (a cut at
# 1024 would push a protected host out behind 1100 lower addresses). The whole file lists at most
# SCAN_LIST_TOTAL responders, the busiest origins first (an origin past it says `responder_list_cut`):
# with IPv6 addresses (up to 42 bytes each in the file) that is at most about 2.8 MB of responders,
# 1 MB with IPv4 (50 origins of 11,264 each would be 9 MB with IPv4 and 24 MB with IPv6).
SCAN_LIST = SCAN_RESPONDERS * (SCAN_WINDOW // 60 + 1)
SCAN_LIST_TOTAL = 65536
FAILED_STATES = frozenset({"S0", "REJ", "RSTO", "RSTOS0", "SH", "OTH"})
# Which inside hosts an origin reached in the last hour ({responder: minute}, under the origin's key
# SEEN beside its minutes), so a minute's "first reached" counts a host the origin had not reached for an
# hour, not merely one its 10-minute window does not hold (otherwise every minute that became the oldest
# of the window would count all its hosts again, and ordinary traffic to five hosts a minute would
# "reach" ten in twelve minutes). At most REACH_KEEP per origin, the most recent kept.
SEEN = "seen"
REACH_MINUTES = 60
REACH_KEEP = 1024
# The memory stays for its hour also while the origin is quiet (otherwise a device quiet for 10 minutes
# would forget its usual hosts, and its next connections to them would count as "first reached" and
# re-arm a release). At most REACH_ORIGINS quiet origins keep it (the most recently active); one past
# that keeps only LOST, the minute it was forgotten (at most LOST_KEEP of those), and for the hour after
# it nothing it reaches counts as first reached: a forgotten memory is unknown, not empty, so ordinary
# traffic never looks like a sweep (an unanswered scan still counts by its unanswered connections).
LOST = "lost"
REACH_ORIGINS = 512
LOST_KEEP = 4096
# A device the firewall knows (a DHCP lease or a `[[host]]` reservation of its address) is never pushed
# out by quiet origins it does not know, and an unknown origin that reached one host only (a spoofed
# source's one packet) keeps no memory at all; every memory lost is written to the journal (stderr) with
# its origin. Worst case of the memory in the root-only cursor: 512 origins x 1,024 hosts, about 20 MB;
# a home network holds a few KB.


def read_appended(path: Path, cur: dict, dir_fd: int | None = None) -> tuple[list[bytes], dict]:
    """The complete lines appended to `path` since `cur` ({"ino", "off"}). A new inode or a shorter
    file (rotated, truncated) starts from the top. A last line without its newline waits for the next
    run. `dir_fd`: the open directory that holds the file, where the way to it is not root's."""
    try:
        f = safefs.open_log(path) if dir_fd is None else safefs.open_regular(path.name, dir_fd)
    except OSError:
        return [], {}
    with f:
        st = os.fstat(f.fileno())
        off = cur.get("off", 0) if cur.get("ino") == st.st_ino and st.st_size >= cur.get("off", 0) else 0
        f.seek(off)
        data = f.read(MAX_READ)
    end = data.rfind(b"\n") + 1
    if not end and len(data) == MAX_READ:
        end = len(data)              # no event is that long: past it, or this read would come back every minute
    return data[:end].splitlines(), {"ino": st.st_ino, "off": off + end}


def event(raw: bytes) -> dict | None:
    """The record on a line of a log, None when it is not a JSON object."""
    try:
        ev = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return ev if isinstance(ev, dict) else None


def _ts(value) -> float | None:
    """eve's "YYYY-MM-DDTHH:MM:SS.ffffff+0300" or Zeek's epoch float."""
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except (TypeError, ValueError):
        return None


def _running(comm: str, root: Path) -> int:
    n = 0
    for d in (root / "proc").glob("[0-9]*"):
        try:
            if (d / "comm").read_text().strip() == comm:
                n += 1
        except OSError:
            pass
    return n


# The inline counters. In ips mode Suricata's stats record carries `stats.ips`: packets the verdict accepted,
# dropped (`blocked`), rejected and replaced. They count from Suricata's start and fall back to zero when it
# restarts. A packet the stream engine drops by itself (invalid TCP state, ...) is `blocked` without any
# alert, so the share of blocked packets is what tells an owner that ips breaks something no rule explains.
IPS_KEYS = (("accepted", "a"), ("blocked", "b"), ("rejected", "r"), ("replaced", "p"))
PENDING_MAX = 5000          # blocked-alert times kept between two stats records
INLINE_FRESH = 900          # seconds: a sample older than this describes a Suricata that is no longer writing
INLINE_WARN_PCT = 1.0       # share of packets dropped without a rule that the doctor calls a warning
INLINE_MIN_PACKETS = 1000   # fewer packets than this in the interval say nothing about a share

# Packets the capture missed (ids mode: the kernel's `kernel_drops` of `kernel_packets`), over the last
# CAPTURE_WINDOW seconds of the stats records, not since Suricata started (the counters only ever grow until a
# restart) and not between two records (a minute of traffic is a poor sample). An hour: a burst that dropped
# packets stays visible for that long after it is over. A tenth of a percent or two is the normal noise of
# a busy AF_PACKET capture; Suricata's own guidance treats a share of a few tenths of a percent upward as
# a capture that needs attention, so the product says so from half a percent. With fewer packets in the window than
# CAPTURE_MIN_PACKETS a share means nothing. A reading older than CAPTURE_FRESH seconds describes a Suricata
# that is no longer reporting.
CAPTURE_WINDOW = 3600
CAPTURE_WARN_PCT = 0.5
CAPTURE_MIN_PACKETS = 10000
CAPTURE_FRESH = 600
CAPTURE_KEEP = 130          # samples kept: an hour of one record a minute, with room


# `stats.ips.drop_reason` of Suricata 7: why each blocked packet was dropped. The names are Suricata's; a
# reason this table does not know is counted as "other", so a newer Suricata cannot break the numbers.
REASON_NAME = re.compile(r"[a-z_]{1,40}\Z")
REASONS_MAX = 40            # names kept from one record; a record is not trusted to be small
# What an owner's own rules caused. `flow_drop` is not a cause but a consequence: the packets that follow
# the one that got its flow dropped, whatever dropped it; it is shared out by SHARES below.
RULE_REASONS = ("rules", "threshold_detection_filter")
GROUPS = {"midstream": ("stream_midstream",),
          "invalid": ("decode_error", "defrag_error", "stream_error", "stream_urgent", "tunnel_packet_drop"),
          "memory": ("defrag_memcap", "flow_memcap", "stream_memcap", "stream_reassembly", "applayer_memcap"),
          "other": ("applayer_error", "nfq_error")}
# The reasons that drop the whole flow after the packet they hit: the packets `flow_drop` counts belong to
# these, in the proportion of the flows they started.
FLOW_STARTERS = {"rule": ("rules",), "midstream": ("stream_midstream",),
                 "invalid": ("stream_error", "stream_urgent"),
                 "memory": ("stream_memcap", "stream_reassembly", "applayer_memcap"),
                 "other": ("applayer_error",)}
BREAKDOWN_KEYS = ("rule", "rule_flow", "midstream", "invalid", "memory", "other")


def _whole(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _reasons(ips: dict) -> dict | None:
    """The per-reason counters of one record, or None when the record has none (an older Suricata)."""
    got = ips.get("drop_reason")
    if not isinstance(got, dict):
        return None
    out: dict = {}
    for name, n in got.items():
        if len(out) >= REASONS_MAX:
            break
        if isinstance(name, str) and REASON_NAME.match(name) and _whole(n) is not None:
            out[name] = n
    return out


def _ips_sample(t: float, s: dict, ips: dict) -> dict | None:
    cur = {short: _whole(ips.get(name)) for name, short in IPS_KEYS}
    if cur["a"] is None or cur["b"] is None:
        return None
    up = s.get("uptime")
    cur["t"], cur["up"] = t, (float(up) if isinstance(up, (int, float)) and not isinstance(up, bool) and up >= 0 else None)
    cur["d"] = _reasons(ips)
    return cur


def _ips_record(state: dict, run: dict, t: float, s: dict) -> None:
    """Fold one stats record into the inline state. `run` carries what this call of `suricata` has seen so
    far: the sample the previous call ended with (`base`), whether Suricata restarted since, and the blocked
    alerts counted over that span."""
    ips = s.get("ips")
    sample = _ips_sample(t, s, ips) if isinstance(ips, dict) else None
    pending = state.get("blk_pending", [])
    if sample is None:                  # ids mode, stats without the inline block, an older Suricata: no zeros
        for k in ("ips", "inline", "blk_pending", "blk_since"):
            state.pop(k, None)
        run["seen"] = False
        return
    last = state.get("ips")
    if last is None:
        restart = True
    elif sample["up"] is not None and last.get("up") is not None:
        restart = sample["up"] < last["up"]
    else:
        restart = any(sample[k] < last.get(k, 0) for _, k in IPS_KEYS)
    if restart:
        # Alerts written since Suricata started and before its first stats record belong to this run.
        begin = t - (sample["up"] or 0.0)
        since = sum(1 for x in pending if x >= begin - 2)
        state["blk_since"] = run["rule"] = since
        # With no earlier sample there is no interval: the counters may span days.
        run["restarted"] = run["fresh"] = last is not None
    else:
        state["blk_since"] = state.get("blk_since", 0) + len(pending)
        run["rule"] += len(pending)
    state["blk_pending"] = []
    state["ips"] = sample
    run["seen"] = True


def _inline(state: dict, run: dict) -> None:
    cur, base = state["ips"], run["base"]
    out = {"at": int(cur["t"]), "uptime_s": int(cur["up"]) if cur["up"] is not None else None,
           "rule_blocked": state.get("blk_since", 0), "restarted": run["restarted"]}
    out.update({name: cur[k] for name, k in IPS_KEYS})
    if run["fresh"]:
        # The counters are those since Suricata's start: they are the interval too.
        span = cur["up"] if cur["up"] is not None else None
        delta = {name: cur[k] or 0 for name, k in IPS_KEYS}
    elif base is not None:
        span = cur["t"] - base["t"]
        delta = {name: (cur[k] or 0) - (base.get(k) or 0) for name, k in IPS_KEYS}
    else:
        span, delta = None, None
    out["interval_s"] = int(span) if span is not None else None
    out["interval"] = delta if span else None
    out["interval_rule_blocked"] = run["rule"] if span else None
    if cur.get("d") is not None:
        out["drop_reasons"] = cur["d"]
        if not span:
            pass
        elif run["fresh"]:
            out["interval_drop_reasons"] = cur["d"]
        elif base is not None and base.get("d") is not None:
            out["interval_drop_reasons"] = {k: max(v - base["d"].get(k, 0), 0) for k, v in cur["d"].items()}
    state["inline"] = out


def _capture_window(samples: list, now: float) -> dict | None:
    """The packets seen and missed by the capture over the samples [t, packets, drops] of the last
    CAPTURE_WINDOW seconds, or None while there are fewer than two. Between two samples the difference
    counts; a counter that went down means Suricata restarted, and the new sample's own value is then what
    happened since that start (never a negative number)."""
    pts = [x for x in samples if now - x[0] <= CAPTURE_WINDOW]
    if len(pts) < 2:
        return None
    seen = missed = 0
    for a, b in zip(pts, pts[1:]):
        if b[1] < a[1] or b[2] < a[2]:
            seen, missed = seen + b[1], missed + min(b[2], b[1])
        else:
            seen, missed = seen + (b[1] - a[1]), missed + (b[2] - a[2])
    return {"at": int(pts[-1][0]), "window_s": int(pts[-1][0] - pts[0][0]), "packets": seen, "missed": missed,
            "pct": round(100.0 * min(missed, seen) / seen, 2) if seen else 0.0}


def _eve_event(ev: dict, state: dict, hours: dict, rules: dict, run: dict, now: float) -> None:
    """Fold one record of eve.json into the state."""
    kind = ev.get("event_type")
    if kind == "alert":
        t = _ts(ev.get("timestamp")) or now
        al = ev.get("alert") or {}
        # An alert without a severity counts as low, but its rule's severity stays unknown (None): whoever judges the
        # rule must not take it for a harmless one.
        sev = min(max(int(al["severity"]), 1), 3) if al.get("severity") else None
        hours.setdefault(int(t // 3600), [0, 0, 0])[(sev or 3) - 1] += 1
        state["last_alert"] = max(state.get("last_alert") or 0, t)
        if al.get("action") == "blocked":
            state["blk_pending"] = (state.get("blk_pending", []) + [t])[-PENDING_MAX:]
        if _whole(al.get("signature_id")) is not None:
            r = rules.setdefault(str(al["signature_id"]), {"hours": {}})
            r.update(sig=str(al.get("signature") or "")[:200], cat=str(al.get("category") or "")[:100],
                     sev=sev, last=max(r.get("last") or 0, t))
            h = str(int(t // 3600))
            r["hours"][h] = r["hours"].get(h, 0) + 1
    elif kind == "stats":
        s = ev.get("stats") or {}
        cap = s.get("capture") or {}
        engines = (s.get("detect") or {}).get("engines") or [{}]
        state["prev_stats"], state["stats"] = state.get("stats"), {
            "packets": cap.get("kernel_packets"), "drops": cap.get("kernel_drops"),
            "rules": engines[0].get("rules_loaded")}
        _ips_record(state, run, _ts(ev.get("timestamp")) or now, s)
        if _whole(cap.get("kernel_packets")) is not None and _whole(cap.get("kernel_drops")) is not None:
            t = _ts(ev.get("timestamp")) or now
            state["cap"] = [x for x in state.get("cap", []) if now - x[0] <= CAPTURE_WINDOW][-CAPTURE_KEEP:] + \
                [[t, cap["kernel_packets"], cap["kernel_drops"]]]
        else:                      # ips mode (a queue, no capture) or stats without the capture block
            state.pop("cap", None)


def suricata(state: dict, now: float, eve: Path = EVE, root: Path = Path("/")) -> dict:
    lines, state["cur"] = read_appended(eve, state.get("cur", {}))
    hours = {int(k): v for k, v in state.get("hours", {}).items()}
    rules = state.get("rules", {})
    run = {"base": state.get("ips"), "restarted": False, "fresh": False, "rule": 0, "seen": None}
    for raw in lines:
        if b'"alert"' not in raw and b'"stats"' not in raw:
            continue
        try:
            _eve_event(event(raw) or {}, state, hours, rules, run, now)
        except Exception:            # noqa: BLE001 — an event of an unexpected shape: stepped over
            continue
    if run["seen"]:
        _inline(state, run)
    hours = {h: v for h, v in hours.items() if h * 3600 > now - DAY}
    state["hours"] = hours
    for sid in list(rules):
        rules[sid]["hours"] = {h: n for h, n in rules[sid]["hours"].items() if int(h) * 3600 > now - DAY}
        if not rules[sid]["hours"]:
            del rules[sid]
    state["rules"] = rules
    by_rule = sorted(({"sid": int(sid), "signature": r["sig"], "category": r["cat"], "severity": r["sev"],
                       "count": sum(r["hours"].values()), "last": r.get("last")} for sid, r in rules.items()),
                     key=lambda x: (-x["count"], x["sid"]))[:500]
    sev = [sum(v[i] for v in hours.values()) for i in range(3)]
    drop = None
    a, b = state.get("prev_stats") or {}, state.get("stats") or {}
    if None not in (a.get("packets"), b.get("packets"), a.get("drops"), b.get("drops")):
        seen = b["packets"] - a["packets"]
        if seen > 0:
            drop = round(100.0 * max(b["drops"] - a["drops"], 0) / seen, 2)
    out = {"running": _running("Suricata-Main", root) > 0, "alerts_24h": sum(sev),
           "high": sev[0], "medium": sev[1], "low": sev[2], "last_alert": state.get("last_alert"),
           "drop_pct": drop, "rules": b.get("rules"), "by_rule": by_rule}
    if state.get("inline"):
        out["inline"] = state["inline"]
    cap_window = _capture_window(state.get("cap", []), now)
    if cap_window:
        out["capture"] = cap_window
    return out


def capture_view(sur: dict | None, now: float) -> dict | None:
    """The capture's missed-packet share of a summary's suricata section, ready to show, or None while there is
    none (ips mode, no stats yet, or a reading too old to describe the box now). `warn` is set when the share
    passes CAPTURE_WARN_PCT with at least CAPTURE_MIN_PACKETS packets behind it."""
    raw = (sur or {}).get("capture")
    if not isinstance(raw, dict) or _whole(raw.get("at")) is None or now - raw["at"] > CAPTURE_FRESH:
        return None
    nums = [_whole(raw.get(k)) for k in ("packets", "missed", "window_s")]
    pct = raw.get("pct")
    if None in nums or not isinstance(pct, (int, float)) or isinstance(pct, bool) or pct < 0:
        return None
    enough = nums[0] >= CAPTURE_MIN_PACKETS
    return {"packets": nums[0], "missed": nums[1], "window_s": nums[2], "pct": float(pct),
            "minutes": max(1, round(nums[2] / 60)), "enough": enough,
            "warn": enough and pct > CAPTURE_WARN_PCT}


def inline_view(sur: dict | None, now: float) -> dict | None:
    """The inline numbers of a summary's suricata section, ready to show, or None when there are none (ids
    mode, stats off, an older Suricata, or a sample too old to describe the box now). `since_pct` is the
    share of dropped packets since Suricata started, `interval_pct` the share in the last interval, and
    `unexplained_pct` that share without the alerts a rule blocked (a rule drop is an alert, so those are
    the owner's own choice; the rest is the stream engine's)."""
    raw = (sur or {}).get("inline")
    if not isinstance(raw, dict) or _whole(raw.get("at")) is None or now - raw["at"] > INLINE_FRESH:
        return None
    nums = [_whole(raw.get(k)) for k, _ in IPS_KEYS]
    if None in nums:
        return None
    out = dict(raw)
    own = _breakdown(raw.get("drop_reasons"), raw["blocked"])
    if own is not None:
        out["breakdown"] = own
    total = sum(nums)
    out["since_pct"] = round(100.0 * raw["blocked"] / total, 2) if total else 0.0
    out["since_total"] = total
    iv = raw.get("interval")
    ivn = [_whole(iv.get(k)) for k, _ in IPS_KEYS] if isinstance(iv, dict) else [None]
    if None in ivn or not sum(ivn):
        out["interval"] = None
        out["interval_total"] = out["interval_pct"] = out["unexplained_pct"] = out["interval_per_min"] = None
        return out
    itotal = sum(ivn)
    by_rule = _whole(raw.get("interval_rule_blocked")) or 0
    out["interval_total"] = itotal
    out["interval_pct"] = round(100.0 * iv["blocked"] / itotal, 2)
    span = _whole(raw.get("interval_s"))
    out["interval_per_min"] = round(iv["blocked"] * 60.0 / span, 1) if span else None
    ivb = _breakdown(raw.get("interval_drop_reasons"), iv["blocked"])
    if ivb is not None:
        # Known reasons: what is not the owner's own rule (the packet a rule dropped and the rest of that flow).
        out["interval_breakdown"] = ivb
        out["unexplained_pct"] = round(100.0 * max(iv["blocked"] - ivb["rule"] - ivb["rule_flow"], 0) / itotal, 2)
        out["unexplained_estimate"] = False
    else:
        # An older Suricata: only the alerts a rule blocked are known to be the owner's, so the rest of a flow
        # that a rule dropped counts as unexplained. Labelled as an estimate wherever it is shown.
        out["unexplained_pct"] = round(100.0 * max(iv["blocked"] - by_rule, 0) / itotal, 2)
        out["unexplained_estimate"] = True
    return out


BREAKDOWN_WORDS = (("rule", "dropped by a rule"), ("rule_flow", "the rest of a flow a rule dropped"),
                   ("midstream", "midstream"), ("invalid", "invalid"), ("memory", "memory limit"),
                   ("other", "other"))


def breakdown_text(b: dict | None, skip=("rule", "rule_flow")) -> str:
    """The non-zero groups of a breakdown as `1213 midstream, 4 invalid`, for the doctor; the groups in `skip`
    (the owner's own rules) are left out."""
    if not isinstance(b, dict):
        return ""
    return ", ".join(f"{b[k]} {word}" for k, word in BREAKDOWN_WORDS if k not in skip and b.get(k))


def _apportion(total: int, weights: dict[str, int]) -> dict[str, int]:
    """Share `total` among the keys in proportion to their weights, in whole numbers that add up to `total`
    (the largest remainders get the extra ones). Nobody is given a share when all weights are zero."""
    whole = sum(weights.values())
    if total <= 0 or whole <= 0:
        return {k: 0 for k in weights}
    out = {k: total * w // whole for k, w in weights.items()}
    order = sorted(weights, key=lambda k: (-(total * weights[k] % whole), k))
    for k in order[: total - sum(out.values())]:
        out[k] += 1
    return out


def _breakdown(reasons, blocked) -> dict | None:
    """Blocked packets in six plain groups: dropped by a rule, the rest of a flow a rule dropped, flows picked up
    midstream, invalid packets, memory limits and everything else. None without per-reason counters. The packets
    of `flow_drop` (the rest of a dropped flow) are shared among the reasons that started such flows, in
    proportion; with none to share them with they stay in `other`. Packets the reasons do not add up to are
    `other` too, so the groups always add up to `blocked`."""
    if not isinstance(reasons, dict):
        return None
    n = lambda k: _whole(reasons.get(k)) or 0
    started = {g: sum(n(k) for k in names) for g, names in FLOW_STARTERS.items()}
    share = _apportion(n("flow_drop"), started)
    out = {"rule": sum(n(k) for k in RULE_REASONS), "rule_flow": share["rule"]}
    for g, names in GROUPS.items():
        out[g] = sum(n(k) for k in names) + share[g]
    if not any(started.values()):
        out["other"] += n("flow_drop")
    known = sum(out.values())
    blocked = _whole(blocked) or 0
    if blocked > known:
        out["other"] += blocked - known
    return {k: out[k] for k in BREAKDOWN_KEYS}


def _dir_bytes(dir_fd: int) -> int:
    """The sizes of the files under the open directory, links not followed (what `du --apparent-size` adds up)."""
    return sum(e.st.st_size for e in safefs.walk(dir_fd))


def zeek(state: dict, now: float, logs: Path = ZEEK_LOGS, root: Path = Path("/")) -> dict:
    own = box_addresses(root)            # the box itself is never a scanning origin (its DHCP offers, ...)
    served = box_service_ports(root)     # what it serves, from the running configuration
    bcast = broadcast_addresses(root)    # no scan evidence
    current = logs / "current"
    # Devices: the local addresses seen in the last 24 h, each with when it was last seen. Zeek's
    # known_hosts.log alone undercounts: it logs a host once per day of its own store, so a device
    # seen at 23:00 is not logged again after midnight. So every connection a local host starts
    # (conn.log's local_orig, from networks.cfg) counts too.
    # Nothing was seen after now: a time of a clock that was ahead, kept as it came, would outlast its day and hold
    # the entry (and any later "newest") in the future.
    seen = {h: min(float(t), now) for h, t in state.get("seen", {}).items()}

    def saw(host, t) -> None:
        if host and isinstance(host, str):
            seen[host] = max(seen.get(host, 0.0), min(t or now, now))

    size = 0
    lines, known, state["conn"], state["known"] = [], [], state.get("conn", {}), state.get("known", {})
    try:
        fd, linked = zeek_status.open_current(current)
    except OSError:
        pass
    else:
        try:
            lines, state["conn"] = read_appended(current / "conn.log", state["conn"], fd)
            known, state["known"] = read_appended(current / "known_hosts.log", state["known"], fd)
            if linked:               # in the spool: not below `logs`, whose size is added up on its own
                size = _dir_bytes(fd)
        finally:
            os.close(fd)
    minutes = {int(k): v for k, v in state.get("minutes", {}).items()}
    if lines:
        minutes[int(now // 60)] = minutes.get(int(now // 60), 0) + len(lines)
    scan = _scan_unfuture(state.get("scan") if isinstance(state.get("scan"), dict) else {}, now)
    for raw in lines:
        if b'"local_orig":true' not in raw and b'"local_orig": true' not in raw:
            continue
        ev = event(raw)
        if ev is None:
            continue
        try:
            saw(ev.get("id.orig_h"), _ts(ev.get("ts")))
            _scan_add(scan, ev, now, own, served, bcast)
        except Exception:            # noqa: BLE001 — a record of an unexpected shape: stepped over
            continue
    state["scan"] = _scan_trim(scan, now, known_addresses(root))
    minutes = {m: v for m, v in minutes.items() if m * 60 > now - 3600}
    state["minutes"] = minutes
    for raw in known:
        ev = event(raw)
        if ev is not None:
            saw(ev.get("host"), _ts(ev.get("ts")))
    seen = {h: t for h, t in seen.items() if t > now - DAY}
    state["seen"] = seen                 # root-only cursor file; the summary carries the count only
    state.pop("hosts", None), state.pop("day", None)      # an older per-day form
    try:
        fd = safefs.descend(logs)
        try:
            size += _dir_bytes(fd)
        finally:
            os.close(fd)
    except OSError:
        pass
    return {"processes": _running("zeek", root), "connections_1h": sum(minutes.values()),
            "hosts_24h": len(seen), "log_bytes": size}


def _addr(value) -> str | None:
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


# The box's own services: an unanswered connection to one of them is ordinary traffic (a DHCP release,
# a lookup the resolver dropped), not scan evidence. Any other port of the box is. These are the ones
# every device uses towards its gateway whatever the configuration (DNS, DNS over TLS that a phone tries
# at its resolver, DHCP, NTP, mDNS, SSH and the console); the rest come from the running configuration
# (`box_service_ports`): a VPN's or the brain proxy's port only when the box serves it, so a probe of an
# unserved port is scan evidence with its time.
BOX_SERVICE_PORTS = frozenset({53, 853, 67, 68, 546, 547, 123, 5353, 22, 8443})
BRAIN_PROXY_PORT = 3128          # swirlgate.config.BRAIN_PROXY_PORT (this module reads the TOML, not Config)
IPSEC_PORTS = (500, 4500)
METRICS_PORTS = (9100, 10099)    # swirlgate/modules/metrics.py's
OPENVPN_PORT = 1194              # swirlgate/modules/openvpn.py's default


def box_service_ports(root: Path = Path("/")) -> frozenset:
    """The ports the box serves to its networks, from the running configuration: the fixed ones above,
    every WireGuard `listen_port`, IKE/NAT-T with an `[[ipsec]]`, OpenVPN's port with `[openvpn]`, the brain
    proxy's with `[brain]`, the exporters' two with `[metrics]` on. A configuration that cannot be read: the fixed ones."""
    out = set(BOX_SERVICE_PORTS)
    try:
        data = tomllib.loads((root / RUNNING_CONFIG.relative_to("/")).read_text())
    except (OSError, ValueError):
        return frozenset(out)
    for w in data.get("wireguard") or []:
        port = w.get("listen_port") if isinstance(w, dict) else None
        if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
            out.add(port)
    if data.get("ipsec"):
        out.update(IPSEC_PORTS)
    ovpn = data.get("openvpn")
    if isinstance(ovpn, dict):
        port = ovpn.get("port", OPENVPN_PORT)
        out.add(port if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535 else OPENVPN_PORT)
    if isinstance(data.get("brain"), dict):
        out.add(BRAIN_PROXY_PORT)
    if isinstance(data.get("metrics"), dict) and data["metrics"].get("enabled") is True:
        out.update(METRICS_PORTS)
    return frozenset(out)


def _scan_add(scan: dict, ev: dict, now: float, own: frozenset = frozenset(),
              ports: frozenset = BOX_SERVICE_PORTS, bcast: frozenset = frozenset()) -> None:
    """One conn.log record of a local origin into its minute's bucket: {"c": connections, "f": failed, "sf": the
    failed ones that are scan evidence, "r": {responder: [connections, [ports]]}, "x": a cap was hit}. Not a local
    responder, not an address, the origin itself, one of the box's own addresses (`own`), or older than the window:
    nothing. `ports`: the ports the box serves (`box_service_ports`)."""
    if ev.get("local_orig") is not True or ev.get("local_resp") is not True:
        return
    orig, resp = _addr(ev.get("id.orig_h")), _addr(ev.get("id.resp_h"))
    if orig is None or resp is None or orig == resp or orig in own:
        return
    # A multicast or broadcast destination (mDNS, SSDP, a DHCP broadcast, a network's broadcast
    # address: `bcast`) is no host reached and no unanswered connection to one: never scan evidence.
    if ipaddress.ip_address(resp).is_multicast or resp == "255.255.255.255" or resp in bcast:
        return
    t = min(_ts(ev.get("ts")) or now, now)
    if t <= now - SCAN_WINDOW:
        return
    port = ev.get("id.resp_p")
    port = port if isinstance(port, int) and not isinstance(port, bool) and 0 <= port <= 65535 else None
    minute = int(t // 60)
    buckets = scan.setdefault(orig, {})
    b = buckets.setdefault(str(minute), {"c": 0, "f": 0, "sf": 0, "n": 0, "r": {}, "x": False, "v": 3})
    b["c"] += 1
    mem = buckets.setdefault(SEEN, {})
    last = mem.get(resp)
    lost = buckets.get(LOST)
    forgot = isinstance(lost, int) and 0 <= minute - lost <= REACH_MINUTES
    if resp not in own and resp not in b["r"] and not forgot and (last is None or minute - last > REACH_MINUTES):
        b["n"] = b.get("n", 0) + 1          # first reached in an hour
    if last is None or minute > last:
        mem.pop(resp, None)                 # the most recent last, the oldest first: O(1) each
        mem[resp] = minute
        if len(mem) > REACH_KEEP:
            del mem[next(iter(mem))]
    rb = ev.get("resp_bytes")
    if ev.get("conn_state") in FAILED_STATES and not (isinstance(rb, int) and rb > 0):
        b["f"] += 1
        # The newest second of what makes a scan: an unanswered or refused connection to another inside
        # host (never the box's own addresses: a DHCP release or a lookup at the box is not scanning).
        # "Newest connection of any kind" would let a released device's ordinary traffic count as new
        # evidence. The box's own addresses count too, but not on the ports it serves to its networks
        # (DNS, DHCP, NTP, the console, SSH, VPNs, the brain's proxy): a scan of the box is a scan, a
        # lookup is not.
        if resp not in own or port not in ports:
            b["s"] = max(b.get("s", 0), int(t))
            b["fs"] = min(b.get("fs", int(t)), int(t))   # and the first such second of the minute
            # The count per minute the agent sums after a decision is of these only (ten lookups the
            # resolver dropped would re-arm a release); "f" keeps every failed one for the signal's share.
            b["sf"] = b.get("sf", 0) + 1
    r = b["r"].get(resp)
    if r is None:
        if len(b["r"]) >= SCAN_RESPONDERS:
            b["x"] = True
            return
        r = b["r"][resp] = [0, []]
    r[0] += 1
    if port is not None and port not in r[1]:
        if sum(len(v[1]) for v in b["r"].values()) >= SCAN_PAIRS:
            b["x"] = True
        else:
            r[1].append(port)


def box_addresses(root: Path = Path("/")) -> frozenset:
    """The box's own addresses on its networks (`[[network]] address`, as in the running config)."""
    try:
        data = tomllib.loads((root / RUNNING_CONFIG.relative_to("/")).read_text())
    except (OSError, ValueError):
        return frozenset()
    out = set()
    for n in data.get("network") or []:
        a = n.get("address") if isinstance(n, dict) else None
        try:
            out.add(str(ipaddress.ip_interface(a).ip))
        except (TypeError, ValueError):
            pass
    return frozenset(out)


def broadcast_addresses(root: Path = Path("/")) -> frozenset:
    """The broadcast address of each IPv4 `[[network]]` (its `address` with its prefix)."""
    try:
        data = tomllib.loads((root / RUNNING_CONFIG.relative_to("/")).read_text())
    except (OSError, ValueError):
        return frozenset()
    out = set()
    for n in data.get("network") or []:
        try:
            net = ipaddress.ip_interface(n.get("address") if isinstance(n, dict) else None).network
        except (TypeError, ValueError):
            continue
        if net.version == 4 and net.prefixlen < 31:
            out.add(str(net.broadcast_address))
    return frozenset(out)


def known_addresses(root: Path = Path("/")) -> frozenset:
    """The inside addresses of devices the firewall knows: its DHCP leases and `[[host]]` reservations."""
    out = set()
    try:
        data = tomllib.loads((root / RUNNING_CONFIG.relative_to("/")).read_text())
        out |= {_addr(h.get("ip")) for h in data.get("host") or [] if isinstance(h, dict)}
    except (OSError, ValueError):
        pass
    try:
        out |= {_addr(f[2]) for f in (line.split() for line in
                                      (root / "var/lib/swirlgate/dnsmasq.leases").read_text().splitlines()) if len(f) >= 3}
    except OSError:
        pass
    return frozenset(a for a in out if a)


def _scan_unfuture(scan: dict, now: float) -> dict:
    """The memory of what an origin reached and when it was forgotten, less the minutes after now (written while the
    clock was ahead): they are minutes that never were on this clock, and kept they would hold "first reached" back
    for the hour the clock needs to catch up with them."""
    limit = int((now + SCAN_SLACK) // 60)
    for buckets in scan.values():
        if not isinstance(buckets, dict):
            continue
        mem = buckets.get(SEEN)
        if isinstance(mem, dict):
            buckets[SEEN] = {r: m for r, m in mem.items() if not isinstance(m, int) or m <= limit}
        if isinstance(buckets.get(LOST), int) and buckets[LOST] > limit:
            del buckets[LOST]
    return scan


def _scan_trim(scan: dict, now: float, known: frozenset = frozenset()) -> dict:
    """Minutes that ended before the window drop, then origins with nothing left, then all but the
    SCAN_TRACKED busiest."""
    out: dict = {}
    quiet: dict = {}
    hour = now - REACH_MINUTES * 60
    for orig, buckets in scan.items():
        if not isinstance(buckets, dict):
            continue
        keep = {m: b for m, b in buckets.items() if str(m).lstrip("-").isdigit() and isinstance(b, dict)
                and now - SCAN_WINDOW < (int(m) + 1) * 60 and int(m) * 60 <= now + SCAN_SLACK}
        mem = buckets.get(SEEN)
        mem = {r: m for r, m in mem.items() if isinstance(m, int) and m * 60 > hour} if isinstance(mem, dict) else {}
        lost = buckets.get(LOST)
        if isinstance(lost, int) and lost * 60 > hour:
            keep[LOST] = lost
        if mem:
            keep[SEEN] = mem                    # kept for its hour, minutes in the window or not
        if any(str(m).lstrip("-").isdigit() for m in keep):
            out[orig] = keep
        elif keep:
            quiet[orig] = keep
    if len(out) > SCAN_TRACKED:
        busy = sorted(out, key=lambda o: -sum(b["c"] for m, b in out[o].items() if str(m).lstrip("-").isdigit()))
        for o in busy[SCAN_TRACKED:]:
            quiet[o] = {k: v for k, v in out.pop(o).items() if k in (SEEN, LOST)}
    # Quiet origins: a known device first, then the most recently active; REACH_ORIGINS keep their
    # memory, the next LOST_KEEP only when it was lost; an unknown origin that reached one host keeps nothing.
    for o in [o for o, b in quiet.items() if o not in known and LOST not in b and len(b.get(SEEN, {})) <= 1]:
        del quiet[o]
    recent = sorted(quiet, key=lambda o: (o not in known,
                                          -max([*quiet[o].get(SEEN, {}).values(), quiet[o].get(LOST, 0)])))
    for i, o in enumerate(recent):
        if i < REACH_ORIGINS:
            out[o] = quiet[o]
        elif i < REACH_ORIGINS + LOST_KEEP:
            if SEEN in quiet[o]:
                print(f"zeek scans: the memory of hosts reached by {o} is lost (more than {REACH_ORIGINS} quiet "
                      "origins this hour): for an hour, nothing it reaches counts as first reached", file=sys.stderr)
            out[o] = {LOST: max([*quiet[o].get(SEEN, {}).values(), quiet[o].get(LOST, 0)])}
    return out


def _addr_key(a: str):
    try:
        ip = ipaddress.ip_address(a)
        return (ip.version, int(ip))
    except ValueError:
        return (9, 0)


def protected_networks(root: Path = Path("/")) -> list:
    """What `[actions] protected` names, as the minute timer can tell it: its addresses and prefixes,
    and the addresses a protected MAC holds by a `[[host]]` reservation or a DHCP lease. Those come first in an origin's
    `responder_list`, before any cut (mcp.py matches the full protected list, the neighbour table's static hosts too)."""
    try:
        data = tomllib.loads((root / RUNNING_CONFIG.relative_to("/")).read_text())
    except (OSError, ValueError):
        return []
    actions = data.get("actions") if isinstance(data.get("actions"), dict) else {}
    nets, macs = [], set()
    for item in actions.get("protected") or []:
        text = str(item).strip().lower()
        if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", text):
            macs.add(text)
            continue
        try:
            nets.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            pass
    addrs = [h.get("ip") for h in data.get("host") or [] if isinstance(h, dict) and str(h.get("mac", "")).lower() in macs]
    if macs:
        try:
            for line in (root / "var/lib/swirlgate/dnsmasq.leases").read_text().splitlines():
                f = line.split()
                if len(f) >= 3 and f[1].lower() in macs:
                    addrs.append(f[2])
        except OSError:
            pass
    for a in addrs:
        if _addr(a):
            nets.append(ipaddress.ip_network(_addr(a)))
    return nets


def scans(state: dict, now: float, own: frozenset = frozenset(), protected: list | None = None) -> dict:
    """SCANS's content from the zeek state's window. Per local origin: its distinct local `responders`,
    distinct responder `ports` (over all of them) and `max_responder_ports` (the most on any one responder),
    its `conns` and the `failed` ones, `top_responders` (at most SCAN_TOP, most connections first) and
    `capped`, and `last_at` (the second of its newest unanswered connection to another inside host, the
    scan's own evidence; None when it has none). At most SCAN_FILE_ORIGINS origins, the busiest first: the
    most distinct responder/port pairs, then the most connections. Addresses and counts only: no names, no
    payload, no URIs."""
    rows = []
    for orig, buckets in (state.get("scan") or {}).items():
        conns = failed = 0
        capped = False
        per: dict[str, list] = {}
        buckets = {m: b for m, b in buckets.items() if not str(m).lstrip("-").isdigit()
                   or int(m) * 60 <= now + SCAN_SLACK}       # a minute of a clock that was ahead is no evidence
        for m, b in buckets.items():
            if not str(m).lstrip("-").isdigit():
                continue
            conns, failed, capped = conns + b["c"], failed + b["f"], capped or bool(b.get("x"))
            for resp, (n, ports) in b["r"].items():
                e = per.setdefault(resp, [0, set()])
                e[0] += n
                e[1].update(ports)
        if not conns:
            continue
        top = sorted(per, key=lambda r: (-per[r][0], r))[:SCAN_TOP]
        # When the origin's newest connection was, so a reader can tell a scan that goes on from one
        # that only stays in the window. It is that connection's own second (a person's change a few
        # seconds after the scan stopped is after it); the end of its minute only for a minute written
        # by an older version (no "t"), which is the later of the two and so never makes new evidence
        # look old. Of the scan itself: its newest unanswered connection to an inside host, the box's
        # own addresses on ports it does not serve included (bucket key "s", "v": 2); none: no time.
        # A minute written by an older version (no "v") gives no time either: it may hold ordinary
        # traffic, and a time it does not have must not make old evidence look newer than a person's
        # decision (the agent then cannot tell, and the decision stands).
        times = [b["s"] for m, b in buckets.items() if str(m).lstrip("-").isdigit() and b.get("v") in (2, 3)
                 and isinstance(b.get("s"), int) and not isinstance(b.get("s"), bool)]
        last = int(min(max(times), now)) if times else None
        rows.append((sum(len(e[1]) for e in per.values()), {
            "origin": orig, "responders": len(per), "ports": len(set().union(*(e[1] for e in per.values()))),
            "max_responder_ports": max((len(e[1]) for e in per.values()), default=0),
            "conns": conns, "failed": failed, "top_responders": top, "capped": capped,
            "last_at": last,
            # Every responder (the protected match must not depend on the top ten: a host probed once
            # among forty probed twice would be missed), never cut (SCAN_LIST is what the window can
            # hold), so no number of lower addresses pushes a protected host out. And the unanswered
            # connections per minute (start of the minute, count), so a reader can count what a scan
            # did after a given time.
            "responder_list": sorted(per, key=_addr_key)[:SCAN_LIST],
            # [minute start, unanswered connections that are scan evidence (not a lookup or a DHCP
            # message at the box's served ports), the first such second or None, the inside hosts first
            # reached in that minute (a sweep of hosts that answer grows too; the box's own addresses
            # not counted)]. Minutes an older version wrote (no "sf") are left out: their count may hold
            # lookups at the box.
            "failed_minutes": _scan_minutes(buckets, own)}))
    rows.sort(key=lambda r: (-r[0], -r[1]["conns"], r[1]["origin"]))
    origins, budget = [r for _, r in rows[:SCAN_FILE_ORIGINS]], SCAN_LIST_TOTAL
    nets = protected or []
    for o in origins:                           # the file's bound
        if len(o["responder_list"]) > budget:
            # The protected hosts the timer knows are kept whatever the cut; the cut says so (mcp: the
            # brain is told its protected match is incomplete, not that there is none).
            mine = [a for a in o["responder_list"] if any(ipaddress.ip_address(a) in n for n in nets
                                                           if n.version == ipaddress.ip_address(a).version)]
            rest = [a for a in o["responder_list"] if a not in set(mine)]
            o["responder_list"], o["responder_list_cut"] = mine + rest[:max(budget - len(mine), 0)], True
        budget -= len(o["responder_list"])
    return {"updated": int(now), "window_s": SCAN_WINDOW, "origins": origins, "truncated": len(rows) > SCAN_FILE_ORIGINS}


def _scan_minutes(buckets: dict, own: frozenset) -> list:
    """`failed_minutes` rows, oldest first: [start, scan-evidence failed, first second, inside hosts
    first reached in that minute (not reached by the origin in the hour before)]."""
    out = []
    for m in sorted((m for m in buckets if str(m).lstrip("-").isdigit()), key=int):
        b = buckets[m]
        if b.get("v") == 3:
            # Hosts first reached in an hour (`n`, counted when the connection came); a minute an older
            # timer wrote has none (0: never more than the window could prove).
            out.append([int(m) * 60, int(b.get("sf", 0)), b.get("fs"), int(b.get("n", 0))])
    return out


def read_scans(path: Path = SCANS) -> dict:
    """`swirlgate-priv zeek-scans`: SCANS as the timer wrote it, with `available`; no file (no Zeek, or the
    timer has not run yet) or not ours is {"available": False}."""
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {"available": False}
    if not isinstance(data, dict) or not isinstance(data.get("origins"), list):
        return {"available": False}
    return {"available": True, **data}


def _chown_group(p: Path) -> None:
    """root:swirlgate when root writes it (the timer); a test, or a box without that group, keeps the owner."""
    if os.geteuid() == 0:
        try:
            shutil.chown(p, user="root", group=SCANS_GROUP)
        except LookupError:
            pass


def _cscli_run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=CSCLI_TIMEOUT)


def _iso(value) -> float | None:
    """cscli's "YYYY-MM-DDTHH:MM:SSZ" (fractions up to nanoseconds) as an epoch, None when it is not
    one. fromisoformat takes at most six fractional digits, so the rest is cut first."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = re.sub(r"(\.\d{6})\d+", r"\1", value.strip())
    try:
        t = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t.timestamp() if t.tzinfo else None


def crowdsec_on(root: Path = Path("/")) -> bool:
    """[crowdsec] in the running config and the add-on installed: the only time the timer asks cscli."""
    if not (root / CSCLI_PATH.relative_to("/")).exists():
        return False
    try:
        data = tomllib.loads((root / RUNNING_CONFIG.relative_to("/")).read_text())
    except (OSError, ValueError):
        return False
    return "crowdsec" in data


def crowdsec(run: cs.Run, now: float) -> dict:
    """CrowdSec's figures for the card, counts only (no addresses). The unit first, as in
    crowdsec_status.status(): with crowdsec.service down every cscli call retries the Local API for
    minutes, so a stopped engine answers at once without a cscli call. Then PARTS — the local calls
    only — each parsed by crowdsec_status's own parsers. A failing call costs its own figures and
    leaves one `error` line; the rest still comes back."""
    out: dict = {"running": False, "bouncer": False, "banned": None, "community": None, "console": None,
                 "local": None, "alerts_24h": None, "top_scenario": None, "lists": None, "error": None}
    try:
        bouncer_unit = (run(BOUNCER_ARGV).stdout or "").strip() == "active"
    except (OSError, subprocess.TimeoutExpired):
        bouncer_unit = False
    state = cs.service_state(run)
    if state != "active":
        out["error"] = f"CrowdSec is not running (crowdsec.service is {state})"
        return out
    out["running"] = True
    errors: list[str] = []
    pulled = False
    for name, argv in cs.PARTS:
        kind, value = cs._attempt(run, ALERTS_24H_ARGV if name == "alerts" else argv)
        if kind == "missing":
            errors.append("cscli is not here: CrowdSec is not installed, or its CLI is not on PATH")
            break
        if kind == "error":
            errors.append(f"{name}: {value}")
            continue
        if value.returncode:
            errors.append(f"{name}: {cs._first_line(value.stderr) or f'cscli exited {value.returncode}'}")
            continue
        data = cs._json(value.stdout)
        if data is None:
            if value.stdout.strip():
                errors.append(f"{name}: cscli's answer is not JSON")
            data = []
        if name == "decisions":
            # without -a: this box's own decisions, a Console one among them, counted apart
            rows = [r for r in cs.decisions(data) if not cs.is_community(r)]
            out["console"] = sum(1 for r in rows if cs.is_console(r))
            out["local"] = len(rows) - out["console"]
        elif name == "alerts":
            # one alert counts one (not its events): those created in the last 24 h, and those cscli
            # gave no time for
            recent = [r for r in cs._rows(data) if (_iso(r.get("created_at")) or now) > now - DAY]
            counts = cs.alert_counts([{"scenario": cs._text(r, "scenario", "scenario_hash")} for r in recent])
            out["alerts_24h"] = sum(c["count"] for c in counts)
            out["top_scenario"] = {"name": counts[0]["scenario"], "count": counts[0]["count"]} if counts else None
        elif name == "metrics":
            lists = cs.metric_lists(data)
            out["community"] = sum(entry["count"] or 0 for entry in lists)
            out["lists"] = sum(1 for entry in lists if entry["name"] != "community")
        else:
            pulled = any((_iso(b.get("last_pull")) or 0) > now - BOUNCER_FRESH for b in cs.bouncers(data))
    # enforced = the unit runs AND it has pulled lately (a unit up but stuck enforces nothing new)
    out["bouncer"] = bouncer_unit and pulled
    if None not in (out["community"], out["local"], out["console"]):
        out["banned"] = out["community"] + out["local"] + out["console"]
    out["error"] = errors[0][:200] if errors else None
    return out


def _has_current(logs: Path) -> bool:
    try:
        os.close(zeek_status.open_current(logs / "current")[0])
    except OSError:
        return False
    return True


def _section(out: dict, state: dict, name: str, fill) -> None:
    """One sensor's figures into `out`, at the cost of nobody else's. When its log or what was kept of it cannot be
    used, the card has no figures this minute and counting starts again behind what was read: only the cursors stay, so
    that nothing that broke it once is met again."""
    st = state.get(name)
    if not isinstance(st, dict):
        st = state[name] = {}
    try:
        out[name] = fill(st)
    except Exception as e:           # noqa: BLE001
        state[name] = {k: v for k, v in st.items() if k in ("cur", "conn", "known") and isinstance(v, dict)}
        why = textclean.clean(f"{type(e).__name__}: {e}", 200)          # it may quote the log
        print(f"<3>{name} counters: started again after {why}", file=sys.stderr)


def update(now: float | None = None, cursor: Path = CURSOR, summary: Path = SUMMARY,
           eve: Path = EVE, logs: Path = ZEEK_LOGS, root: Path = Path("/"), run: cs.Run | None = None,
           scans_file: Path | None = None) -> dict:
    """`scans_file`: SCANS's name beside `summary` unless given (/var/lib/swirlgate on the box)."""
    now = time.time() if now is None else now
    scans_file = scans_file or summary.with_name(SCANS.name)
    try:
        state = json.loads(cursor.read_text())
    except (OSError, ValueError):
        state = {}
    out: dict = {"at": int(now)}
    if not isinstance(state, dict):
        state = {}
    scan_window = None

    def zeek_and_scans(st: dict) -> dict:
        nonlocal scan_window
        section = zeek(st, now, logs, root)
        scan_window = scans(st, now, box_addresses(root), protected_networks(root))
        return section

    if safefs.is_log(eve):
        _section(out, state, "suricata", lambda st: suricata(st, now, eve, root))
    if _has_current(logs):
        _section(out, state, "zeek", zeek_and_scans)
    if crowdsec_on(root):
        try:
            out["crowdsec"] = crowdsec(run or _cscli_run, now)
        except Exception as e:           # never at the cost of the other two sections or of the file
            out["crowdsec"] = {"running": False, "bouncer": False, "error": f"crowdsec: {e}"[:200]}
    for path, data, mode in ((cursor, state, 0o600), (summary, out, 0o644)):
        fsio.atomic_write(path, json.dumps(data), mode=mode)
    if scan_window is not None:
        fsio.atomic_write(scans_file, json.dumps(scan_window), mode=0o640, prepare=_chown_group)
    else:                                # no Zeek: no window of an earlier one is left behind
        scans_file.unlink(missing_ok=True)
    return out


def read(summary: Path) -> dict:
    """The page's side: the last summary, or {} when there is none (yet)."""
    try:
        data = json.loads(summary.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}
