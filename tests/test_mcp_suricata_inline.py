"""The `alerts` tool's `suricata.inline`: the inline counters of ips mode."""
import json

from tests.test_mcp_tools import CS, Priv, alert, call, ctx, rows

NOW = 1795600000.0


def summary(tmp_path, inline):
    path = tmp_path / "var/lib/swirlgate/addon-summary.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    sur = {"running": True}
    if inline is not None:
        sur["inline"] = inline
    path.write_text(json.dumps({"suricata": sur}))


def inline(**over):
    base = {"at": int(NOW) - 20, "uptime_s": 1560, "accepted": 421415, "blocked": 585, "rejected": 2, "replaced": 1,
            "rule_blocked": 3, "restarted": False, "interval_s": 60,
            "interval": {"accepted": 8800, "blocked": 200, "rejected": 0, "replaced": 0},
            "interval_rule_blocked": 50}
    return base | over


def run(tmp_path):
    priv = Priv(suricata_window=(0, rows([alert(2001, 60)])), crowdsec_status=(0, CS),
                zeek_status=(0, {"nodes": [], "logs": []}))
    c = ctx(tmp_path, priv)
    c.clock = lambda: NOW
    return call("alerts", c)["suricata"]


def test_the_numbers_are_in_the_answer(tmp_path):
    summary(tmp_path, inline())
    got = run(tmp_path)["inline"]
    assert got["packets_passed"] == 421415 and got["packets_dropped"] == 585 and got["dropped_pct"] == 0.14
    assert got["alerts_blocked_by_rule"] == 3 and got["restarted"] is False and got["uptime_s"] == 1560
    assert got["interval"] == {"seconds": 60, "packets": 9000, "packets_dropped": 200, "dropped_pct": 2.22,
                               "dropped_per_minute": 200.0, "alerts_blocked_by_rule": 50,
                               "dropped_without_rule_pct": 1.67, "dropped_without_rule_is_estimate": True}
    assert "dropped_by_reason" not in got and "dropped_by_reason" not in got["interval"]


def test_a_first_reading_has_no_interval(tmp_path):
    summary(tmp_path, inline(interval=None, interval_s=None, interval_rule_blocked=None))
    got = run(tmp_path)["inline"]
    assert "interval" not in got and got["packets_dropped"] == 585


def test_no_counters_no_field(tmp_path):
    summary(tmp_path, None)
    assert "inline" not in run(tmp_path)
    assert "inline" not in run(tmp_path / "empty")


def test_an_old_sample_is_left_out(tmp_path):
    summary(tmp_path, inline(at=int(NOW) - 7200))
    assert "inline" not in run(tmp_path)


def test_the_tool_text_names_the_field():
    from swirlgate import mcp
    tool = next(t for t in mcp.TOOLS if t.name == "alerts")
    assert "suricata.inline" in tool.description


def test_the_reasons_are_optional_keys_beside_the_numbers(tmp_path):
    summary(tmp_path, inline(
        drop_reasons={"rules": 1, "flow_drop": 7}, interval_drop_reasons={"rules": 1, "flow_drop": 7},
        blocked=8, interval={"accepted": 992, "blocked": 8, "rejected": 0, "replaced": 0}, interval_rule_blocked=1))
    got = run(tmp_path)["inline"]
    want = {"rule": 1, "rule_flow": 7, "midstream": 0, "invalid": 0, "memory": 0, "other": 0}
    assert got["dropped_by_reason"] == want and got["interval"]["dropped_by_reason"] == want
    assert got["interval"]["dropped_without_rule_pct"] == 0.0
    assert got["interval"]["dropped_without_rule_is_estimate"] is False
