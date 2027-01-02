"""The firewall's refusal words are pinned (tests/fixtures/refusal_wording.json): they go into the audit log and the
agent's journal. What an agent acts on is beside them: `error.data` (`reason`, and for "not_granted" the `mode`), and
`structuredContent.reason` "feature_off" for `dns_queries` with query logging off. Only the "still on trial" mark of a
protected target is read from the words."""
import json
from pathlib import Path

from swirlgate import mcp
from swirlgate.mcp_tokens import Client
from tests.test_brain_act import conn, make_cfg, make_ctx  # noqa: F401 — conn is a fixture

WORDS = json.loads((Path(__file__).parent / "fixtures/refusal_wording.json").read_text())


def call(client, ctx, name, args=None):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args or {}}}
    return mcp.handle(msg, client, ctx)[0]


def test_not_granted_says_the_pinned_words_and_the_mode_in_data(conn):  # noqa: F811
    w = WORDS["not_granted"]
    cfg = make_cfg()
    client = Client(1, "b", "brain", kind="brain", mode=w["mode"], groups=frozenset({"health"}))
    err = call(client, make_ctx(conn, cfg, client, None), w["tool"])["error"]
    assert err["message"] == w["message"]
    assert err["data"] == {"reason": "not_granted", "mode": w["mode"]}
    assert mcp.NOT_GRANTED.format(name=w["tool"], group=w["group"], mode=w["mode"]) == w["message"]


def test_offline_says_the_pinned_words(conn):  # noqa: F811
    cfg = make_cfg()
    client = Client(1, "b", "brain", kind="brain", mode="monitoring", groups=frozenset({"health"}), online=False)
    err = call(client, make_ctx(conn, cfg, client, None), "alerts")["error"]
    assert err["message"] == WORDS["offline"]["message"] == mcp.OFFLINE and err["data"] == {"reason": "offline"}


def test_dns_queries_with_logging_off_is_feature_off(conn):  # noqa: F811
    w = WORDS["feature_off"]
    cfg = make_cfg()
    assert cfg.dns.log_queries is False
    client = Client(1, "b", "brain", kind="brain", mode="monitoring", groups=frozenset({"dns", "health"}))
    res = call(client, make_ctx(conn, cfg, client, None), w["tool"], {"minutes": 1})["result"]
    assert res["isError"] is True and res["content"][0]["text"] == w["message"] == mcp.DNS_QUERIES_OFF
    assert res["structuredContent"] == {"reason": "feature_off"}


def test_the_on_trial_protected_refusal_says_the_pinned_words():
    from swirlgate import brain_act
    w = WORDS["protected_on_trial"]
    assert brain_act.PROTECTED_ON_TRIAL_MESSAGE == w["message"]
    assert brain_act.PROTECTED_ON_TRIAL_MESSAGE.endswith(w["mark"])
    assert brain_act.PROTECTED_ON_TRIAL_MESSAGE.startswith(brain_act.PROTECTED_MESSAGE)
