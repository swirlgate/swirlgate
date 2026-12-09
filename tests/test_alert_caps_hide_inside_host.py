"""The alert answer's caps must not hide an inside host's severe alert behind outside noise or louder
sources without saying so. Three cases:

  - more than 2,000 distinct severity-1 rows from outside in the window: the helper's row cap (newest first
    within a severity) must not cut the inside host's older severe row
  - more than 50 distinct severity-1 SIDs from outside: the inside host's SID must stay in `by_sid`
    (count-sorted)
  - three louder inside sources of one severe SID: a fourth must be in `top_src` (3 kept) or `truncated` is true

Each runs eve.json -> the helper (ranked as swirlgate-priv ranks it) -> the MCP `alerts` tool -> the agent's
signals, at scale. Test addresses only: the reference config's `home` network and TEST-NET /
benchmarking ranges outside."""
import ipaddress
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from swirlgate import config, mcp
from swirlgate.addons import suricata_alerts
from swirlagent import signals
from tests.conftest import EXAMPLE

INSIDE_55, INSIDE_56, INSIDE_57 = "192.168.40.155", "192.168.40.156", "192.168.40.157"
LOUD = ["192.168.40.161", "192.168.40.162", "192.168.40.163"]
VICTIM = "192.168.40.170"
SHELLSHOCK = 2014520
OUTSIDE = ipaddress.ip_network("198.18.0.0/15")     # RFC 2544 benchmarking range: no real host


def line(at, src, dst, sid=SHELLSHOCK, sev=1):
    return json.dumps({"timestamp": datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
                       "event_type": "alert", "src_ip": src, "dest_ip": dst, "proto": "TCP",
                       "alert": {"signature": "x", "signature_id": sid, "severity": sev, "category": "c",
                                 "action": "allowed"}}, separators=(",", ":"))


def outside(k):
    return str(OUTSIDE[1000 + k])


def answer(eve: Path, now: float, minutes=1, text=None):
    text = text or EXAMPLE.read_text()
    cfg, _ = config.loads(text)

    def priv(verb, *args, input=None):
        if verb != "suricata-window":
            return 2, {}
        m, h = suricata_alerts.window_args(list(args))
        rank = suricata_alerts.ranker(cfg) if hasattr(suricata_alerts, "ranker") else None
        kw = {"rank": rank} if rank is not None else {}
        return 0, suricata_alerts.window(m, h, eve=eve, now=now, **kw)
    ctx = mcp.Context(running_text=lambda: text, priv=priv, sys_root=Path("/"))
    return next(t for t in mcp.TOOLS if t.name == "alerts").run(ctx, {"minutes": minutes})


def severe_hosts(res, now):
    found = signals.evaluate(None, signals.Poll(now, "management", {"alerts": res}), signals.SignalState())
    return {s.host for s in found if s.code == "ids.severe"}


def write(tmp_path, lines):
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join(lines) + "\n")
    return eve


def inside_row_then_outside_rows(now):
    # the inside host's severe alert first (the oldest), then 2,500 distinct severity-1 rows from outside
    return [line(now - 50, INSIDE_55, VICTIM)] + [line(now - 40 + k * 0.01, outside(k), VICTIM) for k in range(2500)]


def test_an_inside_hosts_severe_row_survives_2500_outside_severe_rows(tmp_path):
    now = time.time()
    res = answer(write(tmp_path, inside_row_then_outside_rows(now)), now)
    suri = res["suricata"]
    assert suri["read"]["rows_cut"] > 0 and suri["truncated"] is True           # the cut still says so
    assert any(r["src"] == INSIDE_55 for r in suri["sources"])
    assert INSIDE_55 in severe_hosts(res, now)


def test_an_inside_hosts_sid_survives_60_outside_severe_sids(tmp_path):
    now = time.time()
    lines = [line(now - 50, INSIDE_56, VICTIM, sid=2_100_000)]
    lines += [line(now - 40 + k * 0.01, outside(j), VICTIM, sid=2_200_100 - 90_000 + j)
              for j in range(60) for k in range(10)]
    res = answer(write(tmp_path, lines), now)
    suri = res["suricata"]
    assert suri["truncated"] is True
    assert 2_100_000 in [r["sid"] for r in suri["by_sid"]]                       # inside first within severity 1
    assert INSIDE_56 in severe_hosts(res, now)


def test_a_quiet_inside_source_behind_three_louder_ones_is_listed_or_the_answer_says_cut(tmp_path):
    now = time.time()
    lines = [line(now - 50 + k * 0.1, h, VICTIM) for h in LOUD for k in range(20)] + [line(now - 3, INSIDE_57, VICTIM)]
    res = answer(write(tmp_path, lines), now)
    suri = res["suricata"]
    row = next(r for r in suri["by_sid"] if r["sid"] == SHELLSHOCK)
    assert INSIDE_57 in [a["address"] for a in row["top_src"]]
    assert INSIDE_57 in severe_hosts(res, now)


# --- the caps rank inside and protected first, and every cut that matters is said ------------------------------

PROTECTED = "192.168.40.131"
WITH_PROTECTED = EXAMPLE.read_text() + f'\n[actions]\nprotected = ["{PROTECTED}"]\n'


def test_an_outside_attack_on_a_protected_host_ranks_before_outside_noise_in_every_cap(tmp_path):
    now = time.time()
    lines = [line(now - 55, outside(9999), PROTECTED, sid=2_100_001)]
    lines += [line(now - 40 + k * 0.01, outside(k), outside(k + 5000), sid=2_110_000 + (k % 60)) for k in range(2500)]
    res = answer(write(tmp_path, lines), now, text=WITH_PROTECTED)
    suri = res["suricata"]
    assert suri["by_sid"][0]["sid"] == 2_100_001                 # severity 1 and ours: first, before the louder ones
    assert suri["by_sid"][0]["top_dst"] == [{"address": PROTECTED, "count": 1}]
    assert suri["sources"][0]["src"] == outside(9999)           # the only source that hits a protected host
    assert suri["cut"]["severe_rows"] > 0 and suri["cut_hosts"] == []      # cut, but nothing of ours


def test_shape_past_the_inside_list_the_answer_says_cut_and_names_who(tmp_path):
    now = time.time()
    hosts = [f"192.168.40.{100 + k}" for k in range(20)]
    lines = [line(now - 50 + k * 0.01, h, VICTIM) for k, h in enumerate(hosts) for _ in range(k + 1)]
    suri = answer(write(tmp_path, lines), now)["suricata"]
    row = next(r for r in suri["by_sid"] if r["sid"] == SHELLSHOCK)
    assert len(row["top_src"]) == 16 and row["sources"] == 20
    assert suri["truncated"] is True and suri["cut"]["addresses"] == 4
    assert suri["cut_hosts"] == hosts[:4]                        # the four quietest, named


def test_the_helper_names_inside_sources_of_severe_rows_it_had_to_cut(tmp_path, monkeypatch):
    monkeypatch.setattr(suricata_alerts, "ROWS_MAX", 5)
    now = time.time()
    hosts = [f"192.168.40.{100 + k}" for k in range(8)]
    lines = [line(now - 50 + k, h, VICTIM) for k, h in enumerate(hosts)]
    lines += [line(now - 30 + k * 0.01, outside(k), VICTIM) for k in range(50)]
    out = suricata_alerts.window(1, None, eve=write(tmp_path, lines), now=now, index=None,
                                 rank=suricata_alerts.ranker(config.loads(EXAMPLE.read_text())[0]))
    assert all(r["src_ip"] in hosts for r in out["rows"])        # ours first, the outside ones cut
    assert out["severe_rows_cut"] == 53 and out["cut_hosts"] == hosts[:3]     # the oldest three of ours cut, named


def test_without_a_rank_the_helper_keeps_its_plain_order():
    assert suricata_alerts.window.__defaults__[-1] is None


# --- the owner is told once -----------------------------------------------------------------------------------

from swirlagent import cutnotice                       # noqa: E402
from tests.agent.pipeline_fakes import Chan           # noqa: E402


def poll_of(res, at):
    return signals.Poll(at, "management", {"alerts": res})


def test_the_owner_is_told_once_that_the_picture_is_cut(tmp_path):
    now = time.time()
    res = answer(write(tmp_path, inside_row_then_outside_rows(now)), now)
    ch, n = Chan(), cutnotice.CutNotice()
    assert n.on_poll(ch, poll_of(res, now), now) is True
    [msg] = ch.told("notify")
    assert msg["title"] == "The alert picture is cut" and msg["severity"] == "warn"
    assert "severe alert row(s) past the read's cap" in msg["text"] and INSIDE_55 in msg["text"]
    assert len(msg["text"]) <= 1000
    for k in range(1, 30):                              # the same cut every poll for half an hour: nothing more
        assert n.on_poll(ch, poll_of(res, now + 60 * k), now + 60 * k) is False
    assert len(ch.told("notify")) == 1


def test_a_new_host_in_the_same_episode_is_told_at_most_once_an_hour_and_a_new_episode_again():
    def res(hosts):
        return {"minutes": 10, "suricata": {"available": True, "truncated": True, "by_sid": [], "sources": [],
                                            "cut": {"rows": 9, "severe_rows": 9, "sids": 0, "severe_sids": 0,
                                                    "addresses": 0, "sources": 0, "inside_sources": 0},
                                            "cut_hosts": hosts, "cut_hosts_more": 0,
                                            "read": {"complete": True, "severe_complete": True}}}
    whole = {"minutes": 10, "suricata": {"available": True, "truncated": False, "by_sid": [], "sources": [],
                                         "cut": {"rows": 0, "severe_rows": 0, "sids": 0, "severe_sids": 0,
                                                 "addresses": 0, "sources": 0, "inside_sources": 0},
                                         "cut_hosts": [], "read": {"complete": True, "severe_complete": True}}}
    ch, n, t = Chan(), cutnotice.CutNotice(), 1_800_000_000.0
    assert n.on_poll(ch, poll_of(res([INSIDE_55]), t), t)
    assert not n.on_poll(ch, poll_of(res([INSIDE_55, INSIDE_56]), t + 600), t + 600)     # new, but within the hour
    assert n.on_poll(ch, poll_of(res([INSIDE_55, INSIDE_56]), t + 3600), t + 3600)       # new, an hour on
    assert ch.told("notify")[-1]["text"].index(INSIDE_56) < ch.told("notify")[-1]["text"].index(INSIDE_55)
    assert not n.on_poll(ch, poll_of(whole, t + 3700), t + 3700)
    assert not n.on_poll(ch, poll_of(res([INSIDE_55]), t + 3800), t + 3800)              # whole only briefly
    assert not n.on_poll(ch, poll_of(whole, t + 3900), t + 3900)
    assert not n.on_poll(ch, poll_of(whole, t + 3900 + cutnotice.QUIET_S), t + 3900 + cutnotice.QUIET_S)
    assert n.on_poll(ch, poll_of(res([INSIDE_55]), t + 6000), t + 6000)                  # a new episode
    assert len(ch.told("notify")) == 3


def test_a_cut_of_cheap_alerts_only_or_outside_sources_is_no_message():
    res = {"minutes": 10, "suricata": {"available": True, "truncated": True, "by_sid": [], "sources": [],
                                       "cut": {"rows": 900, "severe_rows": 0, "sids": 30, "severe_sids": 0,
                                               "addresses": 0, "sources": 70, "inside_sources": 0},
                                       "cut_hosts": [], "read": {"complete": True, "severe_complete": True}}}
    ch = Chan()
    assert cutnotice.CutNotice().on_poll(ch, poll_of(res, 0.0), 0.0) is False and ch.calls == []


def test_an_older_firewall_without_the_cut_fields_is_told_on_its_flag():
    res = {"minutes": 10, "suricata": {"available": True, "truncated": True, "by_sid": [], "sources": []}}
    ch = Chan()
    assert cutnotice.CutNotice().on_poll(ch, poll_of(res, 0.0), 0.0) is True
    assert "No inside or protected host was named" in ch.told("notify")[0]["text"]


def test_the_pipeline_tells_it_from_its_round(tmp_path):
    from swirlagent.pipeline import Pipeline
    now = time.time()
    res = answer(write(tmp_path, inside_row_then_outside_rows(now)), now)
    p = Pipeline(None, save=False)
    ch = Chan()
    p.on_poll(ch, None, poll_of(res, now))
    assert [m["title"] for m in ch.told("notify")].count("The alert picture is cut") == 1
