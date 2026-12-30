"""The Suricata page's block on packets dropped inline (ips mode)."""
import json
import re
import time
from pathlib import Path

from tests.test_web_i18n import real_tr, set_language  # noqa: F401
from tests.web_util import env, viewer  # noqa: F401


def summary(client, inline, drops=0):
    path = Path(client.app.state.sys_root) / "var/lib/swirlgate/addon-summary.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    sur = {"running": True, "alerts_24h": 0, "high": 0, "medium": 0, "low": 0, "rules": 10, "drop_pct": None,
           "by_rule": []}
    if inline is not None:
        sur["inline"] = inline
    path.write_text(json.dumps({"suricata": sur}))


def sample(**over):
    base = {"at": int(time.time()) - 5, "uptime_s": 1560, "accepted": 421415, "blocked": 585, "rejected": 0,
            "replaced": 0, "rule_blocked": 0, "restarted": False, "interval_s": 60,
            "interval": {"accepted": 900, "blocked": 12, "rejected": 0, "replaced": 0},
            "interval_rule_blocked": 0}
    return base | over


def stage_mode(env, mode, drop=None):
    client, csrf, stage, priv, _ = env
    priv.installed.add("suricata")
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["iot"], "mode": mode})
    if drop:
        client.post("/suricata/rules/drop", data={"csrf": csrf, "sid": str(drop)})


def test_ips_shows_what_passed_and_what_was_dropped(env):
    stage_mode(env, "ips")
    summary(env[0], sample())
    page = env[0].get("/suricata").text
    assert "Packets in the path" in page
    assert "421415 packets passed, 585 dropped (0.14%)" in page
    assert "In the last 60 seconds: 12 dropped (12.0 a minute)" in page
    assert "0 alerts were blocked by a rule" in page
    assert "/docs/guides/suricata/#what-ips-mode-drops" in page


def test_a_restart_is_said(env):
    stage_mode(env, "ips")
    summary(env[0], sample(restarted=True))
    assert "Suricata restarted since the last reading" in env[0].get("/suricata").text


def test_the_first_reading_has_no_interval_line(env):
    stage_mode(env, "ips")
    summary(env[0], sample(interval=None, interval_s=None, interval_rule_blocked=None))
    page = env[0].get("/suricata").text
    assert "585 dropped" in page and "In the last" not in page


def test_ids_mode_shows_no_block_even_with_old_numbers(env):
    stage_mode(env, "ids")
    summary(env[0], sample())
    assert "Packets in the path" not in env[0].get("/suricata").text


def test_ips_without_stats_shows_no_zeros(env):
    stage_mode(env, "ips")
    summary(env[0], None)
    assert "Packets in the path" not in env[0].get("/suricata").text


def test_a_stale_sample_is_not_shown(env):
    stage_mode(env, "ips")
    summary(env[0], sample(at=int(time.time()) - 7200))
    assert "Packets in the path" not in env[0].get("/suricata").text


def test_ips_without_a_drop_entry_says_no_rule_drops_anything(env):
    stage_mode(env, "ips")
    page = env[0].get("/suricata").text
    assert "nothing is blocked yet" in page and "list it under drop" in page


def test_ips_with_a_drop_entry_does_not_say_it(env):
    stage_mode(env, "ips", drop=2024279)
    assert "nothing is blocked yet" not in env[0].get("/suricata").text


def test_the_block_is_in_turkish(env, real_tr):
    client, csrf, *_ = env
    stage_mode(env, "ips")
    summary(client, sample())
    set_language(client, csrf, "tr")
    page = client.get("/suricata").text
    assert "Yoldaki paketler" in page
    assert "421415 paket geçti, 585 düşürüldü (%0.14)" in page
    assert "Son 60 saniyede: 12 paket düşürüldü (dakikada 12.0)" in page
    assert "henüz hiçbir şey engellenmiyor" in page and "drop listesine ekleyin" in page
    assert "Packets in the path" not in page and "packets passed" not in page


def test_a_viewer_sees_the_block_too(viewer):
    client, csrf, stage = viewer
    summary(client, sample())
    assert client.get("/suricata").status_code == 200


def test_the_reasons_are_a_small_table_in_plain_words(env):
    stage_mode(env, "ips")
    summary(env[0], sample(
        drop_reasons={"rules": 1, "flow_drop": 7}, blocked=8,
        interval_drop_reasons={"rules": 1, "flow_drop": 7}, interval={"accepted": 900, "blocked": 8, "rejected": 0, "replaced": 0},
        interval_rule_blocked=1))
    page = env[0].get("/suricata").text
    assert "Why packets were dropped" in page and "The rest of a flow a rule dropped" in page
    assert "Flows picked up midstream" in page and "Memory limits" in page
    text = " ".join(re.sub(r"<[^>]+>", " ", page).split())
    assert "The rest of a flow a rule dropped 7 7" in text and "Flows picked up midstream 0 0" in text
    assert "is an estimate" not in page


def test_without_reasons_the_page_says_the_share_is_an_estimate(env):
    stage_mode(env, "ips")
    summary(env[0], sample())
    page = env[0].get("/suricata").text
    assert "Why packets were dropped" not in page and "is an estimate" in page


def test_the_reasons_table_is_in_turkish(env, real_tr):
    stage_mode(env, "ips")
    summary(env[0], sample(drop_reasons={"rules": 1, "flow_drop": 7}, blocked=8))
    set_language(env[0], env[1], "tr")
    page = env[0].get("/suricata").text
    assert "Paketler neden düşürüldü" in page and "Bir kuralın düşürdüğü akışın geri kalanı" in page
