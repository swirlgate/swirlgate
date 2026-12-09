"""Two ways an inside attacker must not hide in the `alerts` answer.

The helper's 2,000-row cap can cut an inside host's one severity-1 row behind 2,500 distinct outside severe
rows at a *protected* victim (all of them rank "ours", so the newest wins). Every inside source that lost a
severity-1 row is therefore counted per source before the cap (`severe_sources`), the MCP answer's per-source view
is built from that too, and `read.severe_complete` is false while a cut severe row is counted nowhere.

`sources[]` keeps 50 sources sorted by inside destinations; 55 inside decoys, each severe at two inside
hosts, must not push out an attacker with one destination. A source with a severity-1 alert sorts first and
every such inside source is kept up to ALERT_SEVERE_SOURCES; past that, the answer says so (`cut`, `cut_hosts`)
and the owner is told once (cutnotice)."""
import time

from swirlagent import cutnotice
from swirlgate import config, mcp
from swirlgate.addons import suricata_alerts
from tests.conftest import EXAMPLE
from tests.test_alert_caps_hide_inside_host import INSIDE_55, INSIDE_57, VICTIM, answer, line, outside, severe_hosts, write

PROTECTED_VICTIM = EXAMPLE.read_text() + f'\n[actions]\nprotected = ["{VICTIM}"]\n'


def inside_row_then_outside_rows(now, n=2500):
    """The inside host's severe alert 15 s back (inside the agent's 1-minute window), then n distinct severity-1 rows
    from outside at the protected victim."""
    return [line(now - 15, INSIDE_55, VICTIM)] + [line(now - 14 + k * 0.004, outside(k), VICTIM) for k in range(n)]


def test_the_inside_hosts_cut_severe_row_is_counted_per_source_and_makes_its_signal(tmp_path):
    now = time.time()
    res = answer(write(tmp_path, inside_row_then_outside_rows(now)), now, text=PROTECTED_VICTIM)
    suri = res["suricata"]
    assert suri["read"]["rows_cut"] > 0                                  # the cap still cut rows
    [src] = [r for r in suri["sources"] if r["src"] == INSIDE_55]       # not in sources (nor by_sid)
    assert src["severe"][0]["sid"] == 2014520 and src["severe"][0]["inside_dst_list"] == [VICTIM]
    assert INSIDE_55 in severe_hosts(res, now)
    # honest: outside severe rows were cut and no per-source count holds them
    assert suri["read"]["severe_complete"] is False and suri["cut"]["severe_rows_uncounted"] > 0


def test_the_helper_counts_before_the_cap_and_says_what_it_could_not(tmp_path):
    now = time.time()
    eve = write(tmp_path, inside_row_then_outside_rows(now))
    cfg = config.loads(PROTECTED_VICTIM)[0]
    out = suricata_alerts.window(1, None, eve=eve, now=now, rank=suricata_alerts.ranker(cfg), index=None)
    assert out["severe_rows_cut"] > 0
    assert [s["src"] for s in out["severe_sources"]] == [INSIDE_55]
    assert out["severe_sources"][0]["sids"] == [{"sid": 2014520, "count": 1, "dsts": [VICTIM]}]
    assert out["severe_rows_uncounted"] == out["severe_rows_cut"] - 1 and out["severe_complete"] is False


def test_when_every_cut_severe_row_is_an_inside_sources_the_answer_stays_complete(tmp_path):
    now = time.time()
    inside = [f"192.168.40.{h}" for h in range(10, 60)]               # 50 inside sources, many distinct rows each
    lines = [line(now - 14 + k * 0.004, inside[k % 50], f"192.168.40.{200 + (k // 50) % 50}") for k in range(2600)]
    out = suricata_alerts.window(1, None, eve=write(tmp_path, lines), now=now, index=None,
                                 rank=suricata_alerts.ranker(config.loads(EXAMPLE.read_text())[0]))
    assert out["severe_rows_cut"] > 0 and out["severe_rows_uncounted"] == 0 and out["severe_complete"] is True
    for src in out["severe_sources"]:                                 # all of its alerts, kept rows and cut ones
        assert sum(x["count"] for x in src["sids"]) == 52


def decoys_then_attacker(now, decoys=55):
    """55 inside decoys each severe at two inside hosts, then the attacker once at one."""
    lines = []
    for d in range(decoys):
        src = f"192.168.40.{100 + d}" if d < 50 else f"192.168.40.{200 + d - 50}"
        lines += [line(now - 20 + d * 0.01, src, "192.168.40.10"), line(now - 20 + d * 0.01, src, "192.168.40.11")]
    return lines + [line(now - 10, INSIDE_57, VICTIM)]


def test_an_attacker_with_one_destination_is_not_pushed_out_by_55_decoys(tmp_path):
    now = time.time()
    res = answer(write(tmp_path, decoys_then_attacker(now)), now)
    suri = res["suricata"]
    assert INSIDE_57 in [r["src"] for r in suri["sources"]]             # kept, and not cut
    assert suri["sources_truncated"] is False and suri["cut"]["inside_sources"] == 0
    assert INSIDE_57 in severe_hosts(res, now)


def test_severe_sources_sort_first_even_before_a_protected_destination_without_one(tmp_path):
    now = time.time()
    text = EXAMPLE.read_text() + '\n[actions]\nprotected = ["192.168.40.9"]\n'
    lines = [line(now - 20 + i * 0.01, f"192.168.40.{100 + i}", "192.168.40.9", sid=2_000_000 + i, sev=2)
             for i in range(60)]                                          # 60 at the protected host, severity 2
    lines += [line(now - 5, INSIDE_57, VICTIM)]
    suri = answer(write(tmp_path, lines), now, text=text)["suricata"]
    assert suri["sources"][0]["src"] == INSIDE_57


def test_past_the_severe_cap_the_answer_and_the_owner_are_told(tmp_path, monkeypatch):
    monkeypatch.setattr(mcp, "ALERT_SEVERE_SOURCES", 52)
    now = time.time()
    res = answer(write(tmp_path, decoys_then_attacker(now)), now)
    suri = res["suricata"]
    assert len(suri["sources"]) == 52 and suri["sources_truncated"] is True
    assert suri["cut"]["severe_sources"] == 4 and suri["cut"]["inside_sources"] == 4
    kept = {r["src"] for r in suri["sources"]}
    lost = {f"192.168.40.{h}" for h in range(100, 150)} | {f"192.168.40.{h}" for h in range(200, 205)} | {INSIDE_57}
    lost -= kept
    assert len(lost) == 4 and len(suri["cut_hosts"]) + suri["cut_hosts_more"] >= 4
    reasons = cutnotice.why_cut(suri)
    assert "4 inside source(s) past the answer's cap" in reasons
    hosts, _ = cutnotice.hosts_seen(suri)
    assert hosts[:len(suri["cut_hosts"][:cutnotice.HOSTS])] == suri["cut_hosts"][:cutnotice.HOSTS]   # named first


def test_the_sources_past_fifty_list_fewer_sids(tmp_path):
    now = time.time()
    lines = []
    for d in range(60):
        lines += [line(now - 20 + d * 0.01 + k * 0.0001, f"192.168.40.{100 + d}", VICTIM, sid=2_000_000 + k)
                  for k in range(20)]
    suri = answer(write(tmp_path, lines), now)["suricata"]
    assert len(suri["sources"]) == 60
    assert {len(r["sids"]) for r in suri["sources"][:50]} == {20}
    assert {len(r["sids"]) for r in suri["sources"][50:]} == {mcp.ALERT_SOURCE_SIDS_PAST}
    assert all(r["sid_count"] == 20 for r in suri["sources"])
