"""The `notify` tool — the [brain] prefix, the hourly cap, the audit row, who may call it."""
import time
from pathlib import Path

import pytest

from swirlgate import db, mcp, notify
from swirlgate.mcp_tokens import SCOPES, Client
from tests.conftest import EXAMPLE


class Sent:
    def __init__(self, ok=True):
        self.msgs, self.ok = [], ok

    def __call__(self, event, severity, title, text, **kw):
        self.msgs.append((event, severity, title, text, kw))
        return self.ok


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path)
    yield c
    c.close()


@pytest.fixture
def sent(monkeypatch):
    s = Sent()
    monkeypatch.setattr(notify, "emit", s)
    return s


def ctx(conn, kind="brain", groups=frozenset({"brain", "notify"}), scope="brain"):
    text = EXAMPLE.read_text()
    return mcp.Context(running_text=lambda: text, priv=lambda *a, **k: (2, {}), sys_root=Path("/"), conn=conn,
                       client=Client(1, "test", scope, kind=kind, mode="management", groups=groups))


def send(c, **over):
    args = {"severity": "warn", "title": "Scan from outside", "text": "198.51.100.7 probed ssh"} | over
    return next(t for t in mcp.TOOLS if t.name == "notify").run(c, args)


def test_the_title_is_prefixed_and_goes_out_as_the_brains_event(conn, sent):
    assert send(ctx(conn)) == {"queued": True}
    assert sent.msgs == [("brain", "warn", "[brain] Scan from outside", "198.51.100.7 probed ssh",
                          {"source": "brain:test"})]


def test_a_title_of_120_characters_keeps_the_prefix_and_fits_the_delivered_limit(conn, sent):
    send(ctx(conn), title="t" * 120)
    delivered = sent.msgs[0][2]
    assert delivered.startswith("[brain] ") and len(delivered) <= notify.TITLE_MAX


def test_text_is_optional_and_up_to_1000_characters(conn, sent):
    send(ctx(conn), text="x" * 1000)
    c = ctx(conn)
    tool = next(t for t in mcp.TOOLS if t.name == "notify")
    assert tool.run(c, {"severity": "info", "title": "short"}) == {"queued": True}
    assert sent.msgs[1][3] == ""


@pytest.mark.parametrize("over", [{"severity": "high"}, {"severity": None}, {"title": ""}, {"title": "   "},
                                  {"title": "t" * 121}, {"title": 7}, {"text": "x" * 1001}, {"text": 5}])
def test_arguments_are_checked(conn, sent, over):
    with pytest.raises(mcp.ToolError):
        send(ctx(conn), **over)
    assert sent.msgs == [] and conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0] == 0


def test_the_audit_row_has_severity_and_title_not_the_text(conn, sent):
    send(ctx(conn), severity="urgent", title="Isolating 198.51.100.7", text="secret-looking details")
    rows = conn.execute("SELECT actor, action, detail FROM audit WHERE action = 'brain.notify'").fetchall()
    assert [(r["actor"], r["detail"]) for r in rows] == [("brain:test", "urgent: Isolating 198.51.100.7")]


def test_twenty_an_hour_and_the_21st_is_refused_with_a_message(conn, sent):
    c = ctx(conn)
    for i in range(20):
        send(c, title=f"n{i}")
    with pytest.raises(mcp.ToolError, match="at most 20 notifications an hour"):
        send(c, title="n20")
    assert len(sent.msgs) == 21 and sent.msgs[20][2] == mcp.HELD_TITLE       # the firewall says so, once
    with pytest.raises(mcp.ToolError):
        send(c, title="n21")
    assert len(sent.msgs) == 21
    del sent.msgs[20]
    # an hour on, the cap has room again (the count is the audit rows of the last hour)
    conn.execute("UPDATE audit SET at = ? WHERE action LIKE 'brain.notify%'", (int(time.time()) - 3700,))
    send(c, title="again")
    assert len(sent.msgs) == 21


def test_a_full_spool_is_an_error_and_not_counted(conn, monkeypatch):
    monkeypatch.setattr(notify, "emit", Sent(ok=False))
    with pytest.raises(mcp.ToolError, match="spool is full"):
        send(ctx(conn))
    assert conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'brain.notify'").fetchone()[0] == 0


def test_a_client_that_is_not_the_brain_cannot_send(conn, sent):
    with pytest.raises(mcp.ToolError, match="no brain"):
        send(ctx(conn, kind="token", groups=None, scope="traffic"))
    assert sent.msgs == []


@pytest.mark.parametrize("scope", SCOPES)
def test_no_token_scope_has_the_notify_tool(scope):
    assert "notify" not in {t.name for t in mcp.tools_for(Client(1, "x", scope))}


def test_notify_is_a_write_in_the_notify_group():
    tool = next(t for t in mcp.TOOLS if t.name == "notify")
    assert tool.group == "notify" and tool.writes is True and tool.required == ("severity", "title")
    assert "notify" in {t.name for t in mcp.tools_for(ctx(None).client)}
    assert "notify" not in {t.name for t in mcp.tools_for(ctx(None, groups=frozenset({"brain"})).client)}


# --- budgets the brain cannot stretch -------------------------------------------------

def started(conn, actor="brain:test", ago=60, kind="isolate_device", target="02:00:00:aa:bb:cc", minutes=30):
    now = int(time.time())
    cur = conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) VALUES (?, ?, ?, ?, ?, ?)",
                       (kind, target, now - ago, now - ago + minutes * 60, actor, "x"))
    return cur.lastrowid


def fill(conn, c, n=20, **over):
    for i in range(n):
        send(c, title=f"n{i}", **over)


def test_a_message_about_an_action_it_just_started_passes_a_full_hour(conn, sent):
    c = ctx(conn)
    fill(conn, c)
    aid = started(conn)
    assert send(c, severity="urgent", title="isolated", about={"action": aid}) == {"queued": True}
    row = conn.execute("SELECT action, detail FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    assert (row["action"], row["detail"]) == ("brain.notify.act", f"action {aid} | urgent: isolated")
    with pytest.raises(mcp.ToolError, match="has had its message"):                  # once per action
        send(c, title="again", about={"action": aid})


@pytest.mark.parametrize("make", [
    lambda conn: started(conn, actor="brain:other"),                     # another brain's (or a person's) action
    lambda conn: started(conn, actor="root"),
    lambda conn: started(conn, ago=1000),                                # older than 15 minutes
    lambda conn: started(conn, ago=600, minutes=5),                      # already ended
    lambda conn: 999,                                                    # no such action
])
def test_about_an_action_the_firewall_cannot_confirm_is_refused_and_not_sent(conn, sent, make):
    aid = make(conn)
    with pytest.raises(mcp.ToolError, match="about.action"):
        send(ctx(conn), about={"action": aid})
    assert sent.msgs == []


def test_a_released_action_is_no_news_either(conn, sent):
    aid = started(conn)
    conn.execute("UPDATE actions SET released_at = ? WHERE id = ?", (int(time.time()), aid))
    with pytest.raises(mcp.ToolError, match="about.action"):
        send(ctx(conn), about={"action": aid})


def test_a_host_to_isolate_once_an_hour_and_only_a_mac_or_an_address(conn, sent):
    c = ctx(conn)
    fill(conn, c)
    assert send(c, severity="urgent", title="isolate it", about={"isolate": "02:00:00:AA:BB:CC"}) == {"queued": True}
    with pytest.raises(mcp.ToolError, match="in the last hour"):
        send(c, title="isolate it again", about={"isolate": "02:00:00:aa:bb:cc"})
    assert send(c, title="isolate another", about={"isolate": "192.168.40.50"}) == {"queued": True}
    for bad in ("x' OR 1=1 --", "", 7, "300.1.1.1"):
        with pytest.raises(mcp.ToolError, match="about"):
            send(c, title="t", about={"isolate": bad})
    for bad in ({}, {"action": 1, "isolate": "02:00:00:aa:bb:cc"}, {"mode": "defense"}, [1], "action"):
        with pytest.raises(mcp.ToolError, match="about"):
            send(c, title="t", about=bad)


def test_one_address_does_not_shadow_a_longer_one(conn, sent):
    """`fe80::1` is a prefix of `fe80::1:2`; the key's delimiter keeps them apart."""
    c = ctx(conn)
    assert send(c, about={"isolate": "fe80::1:2"}) == {"queued": True}
    assert send(c, about={"isolate": "fe80::1"}) == {"queued": True}


def test_the_held_notice_reaches_any_channel_and_names_the_routine_cap(conn, sent):
    c = ctx(conn)
    fill(conn, c, mcp.NOTIFY_ROUTINE_PER_HOUR, **{"class": "routine"})
    with pytest.raises(mcp.ToolError):
        send(c, **{"class": "routine"})
    [held] = [m for m in sent.msgs if m[2] == mcp.HELD_TITLE]
    assert "digests and checkups" in held[3] and held[4]["also"] == ("system", "actions")


def test_the_about_class_has_a_ceiling_of_its_own(conn, sent):
    c = ctx(conn)
    for i in range(mcp.NOTIFY_ISOLATE_PER_HOUR):
        send(c, about={"isolate": f"192.168.40.{i + 1}"})
    with pytest.raises(mcp.CapFull, match=f"at most {mcp.NOTIFY_ISOLATE_PER_HOUR} notifications an hour about hosts"):
        send(c, about={"isolate": "192.168.40.99"})
    assert send(c, title="ordinary") == {"queued": True}                  # the shared 20 are untouched by it


def test_hosts_to_isolate_and_actions_taken_do_not_share_a_budget(conn, sent):
    """The rules' messages about the actions they took (decoys can make the rules act) cannot
    spend the room of "a person should isolate it", nor the other way round."""
    c = ctx(conn)
    for i in range(mcp.NOTIFY_ACT_PER_HOUR):
        send(c, title=f"acted {i}", about={"action": started(conn, target=f"02:00:00:00:00:{i + 1:02x}")})
    with pytest.raises(mcp.CapFull, match="actions this brain took"):
        send(c, about={"action": started(conn, target="02:00:00:00:00:99")})
    assert send(c, title="NOT isolated", about={"isolate": "02:00:00:00:01:01"}) == {"queued": True}
    held = [m for m in sent.msgs if m[2] == mcp.HELD_TITLE]
    assert len(held) == 1 and "about actions it took" in held[0][3]


def test_the_held_notice_comes_once_an_hour_per_budget(conn, sent):
    c = ctx(conn)
    fill(conn, c)
    with pytest.raises(mcp.CapFull):
        send(c, title="more")
    for i in range(mcp.NOTIFY_ISOLATE_PER_HOUR):
        send(c, about={"isolate": f"192.168.40.{i + 1}"})
    for _ in range(2):
        with pytest.raises(mcp.CapFull):
            send(c, about={"isolate": "192.168.40.99"})
    held = [m[3] for m in sent.msgs if m[2] == mcp.HELD_TITLE]
    assert len(held) == 2 and "20 notifications" in held[0] and "a person should isolate" in held[1]
    assert "A person should look at Firewall" in held[1]


def test_the_busy_notice_is_once_an_hour_outside_the_20(conn, sent):
    c = ctx(conn)
    fill(conn, c)
    assert send(c, title="The brain is being kept busy", **{"class": "busy"}) == {"queued": True}
    with pytest.raises(mcp.CapFull, match="once an hour"):
        send(c, title="The brain is being kept busy", **{"class": "busy"})
    row = conn.execute("SELECT action FROM audit WHERE action LIKE 'brain.notify%' ORDER BY id DESC LIMIT 1").fetchone()
    assert row["action"] == "brain.notify.busy"


def test_routine_messages_take_at_most_8_of_the_20(conn, sent):
    c = ctx(conn)
    fill(conn, c, mcp.NOTIFY_ROUTINE_PER_HOUR, **{"class": "routine"})
    with pytest.raises(mcp.ToolError, match="routine notifications"):
        send(c, title="digest", **{"class": "routine"})
    fill(conn, c, mcp.NOTIFY_PER_HOUR - mcp.NOTIFY_ROUTINE_PER_HOUR)       # verdicts still have their room
    with pytest.raises(mcp.ToolError, match="at most 20"):
        send(c, title="one more verdict")
    with pytest.raises(mcp.ToolError, match="class"):
        send(c, **{"class": "urgent"})


def test_the_owner_hears_once_an_hour_that_brain_notifications_are_held(conn, sent):
    c = ctx(conn)
    fill(conn, c)
    for _ in range(3):
        with pytest.raises(mcp.ToolError):
            send(c, title="more")
    held = [m for m in sent.msgs if m[2] == mcp.HELD_TITLE]
    assert len(held) == 1 and held[0][0:2] == ("brain", "warn") and held[0][4]["source"] == "swirlgate"
    assert conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'brain.notify.held'").fetchone()[0] == 1


def test_the_tool_lists_class_and_about():
    tool = next(t for t in mcp.TOOLS if t.name == "notify")
    assert set(tool.properties) == {"severity", "title", "text", "class", "about", "device"}


def test_an_action_the_brain_started_is_an_urgent_message_from_the_firewall_with_its_reason():
    from swirlgate import actions
    a = actions.Action(id=3, kind="isolate_device", target="02:00:00:aa:bb:cc", created_at=0, expires_at=1800,
                       actor="brain:test", reason="20251128-002: scanning the protected host", released_at=None,
                       released_by=None)
    assert actions.severity("action.add", a) == "urgent"
    title, text = actions.announcement("action.add", a)
    assert title == "Isolated 02:00:00:aa:bb:cc for 30 min (the brain)"
    assert "20251128-002: scanning the protected host" in text and "Release it on the Actions page." in text
    person = actions.Action(**{**a.__dict__, "actor": "alice"})
    assert actions.severity("action.add", person) == "warn" and actions.severity("action.release", a) == "info"


# --- the firewall names the device a person should act on -----------------------------------

DEV_MAC = "02:00:5e:00:53:78"              # documentation-range test values, not a real device
DEV_IP = "192.168.40.78"


def dev_ctx(conn, tmp_path, lease=True, neighbours=()):
    text = EXAMPLE.read_text()
    if lease:
        f = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"0 {DEV_MAC} {DEV_IP} phone *\n0 02:00:5e:00:53:79 192.168.40.79 other *\n")
    answer = (0, {"error": None, "neighbours": [{"dev": "lan3", "address": a, "mac": m, "state": "reachable"}
                                                for a, m in neighbours]})
    return mcp.Context(running_text=lambda: text, priv=lambda *a, **k: answer, sys_root=tmp_path, conn=conn,
                       client=Client(1, "test", "brain", kind="brain", mode="management",
                                     groups=frozenset({"brain", "notify"})))


def test_a_host_to_isolate_by_address_is_named_by_its_mac_from_the_lease_and_the_brain_learns_nothing(conn, sent,
                                                                                                       tmp_path):
    out = send(dev_ctx(conn, tmp_path), severity="urgent",
               title=f"Incident 20251129-023: NOT isolated {DEV_IP}: the mode is monitoring — a person should isolate it",
               text=f"A person should isolate {DEV_IP}.", about={"isolate": DEV_IP})
    assert out == {"queued": True}                          # no MAC in the brain's answer: no grant widened
    title, text = sent.msgs[0][2], sent.msgs[0][3]
    assert title.startswith(f"[brain] Incident 20251129-023: NOT isolated {DEV_MAC} (address {DEV_IP}): the mode")
    assert len(title) <= notify.TITLE_MAX                   # the end of a long title is what is cut
    assert text.splitlines() == [f"A person should isolate {DEV_IP}.",
                                 f'Device: MAC {DEV_MAC}, address {DEV_IP}, lease name "phone" (chosen by the '
                                 "device) (the firewall's own tables)."]


def test_device_names_a_static_host_from_the_neighbour_table_and_says_so_when_nothing_knows_it(conn, sent, tmp_path):
    send(dev_ctx(conn, tmp_path, lease=False, neighbours=[("192.168.40.90", DEV_MAC)]), severity="urgent",
         title="Incident 1: a person should isolate 192.168.40.90", text="x", device="192.168.40.90")
    assert sent.msgs[-1][2] == f"[brain] Incident 1: a person should isolate {DEV_MAC} (address 192.168.40.90)"
    assert sent.msgs[-1][3] == f"x\nDevice: MAC {DEV_MAC}, address 192.168.40.90 (the firewall's own tables)."
    send(dev_ctx(conn, tmp_path, lease=False), severity="urgent", title="Incident 2: isolate 192.168.40.91",
         text="y", device="192.168.40.91")
    assert sent.msgs[-1][2] == "[brain] Incident 2: isolate 192.168.40.91"
    assert sent.msgs[-1][3].startswith("y\nDevice 192.168.40.91: the firewall has no lease, static host or neighbour")


def test_device_does_not_touch_a_longer_address_and_keeps_the_text_within_its_limit(conn, sent, tmp_path):
    send(dev_ctx(conn, tmp_path), severity="urgent", title=f"{DEV_IP}0 and {DEV_IP}", text="z" * 1000, device=DEV_IP)
    assert sent.msgs[-1][2] == f"[brain] {DEV_IP}0 and {DEV_MAC} (address {DEV_IP})"
    assert len(sent.msgs[-1][3]) <= mcp.NOTIFY_TEXT_MAX and "\nDevice: MAC" in sent.msgs[-1][3]


def test_a_mac_device_gets_its_address_and_a_bad_device_is_refused(conn, sent, tmp_path):
    send(dev_ctx(conn, tmp_path), severity="urgent", title=f"NOT isolated {DEV_MAC}", text="t", device=DEV_MAC)
    assert sent.msgs[-1][2] == f"[brain] NOT isolated {DEV_MAC}"
    assert sent.msgs[-1][3].startswith(f"t\nDevice: MAC {DEV_MAC}, address {DEV_IP}, lease name")
    # a first line that names the device both ways already (the NOT-done headline) is left as it is
    first = f"NOT isolated {DEV_MAC} (address {DEV_IP}): the mode is monitoring — a person should isolate it"
    send(dev_ctx(conn, tmp_path), severity="urgent", title=first, text=first + "\nmore", device=DEV_MAC)
    assert sent.msgs[-1][3] == first + "\nmore"
    with pytest.raises(mcp.ToolError, match="device"):
        send(dev_ctx(conn, tmp_path), device=7)
    send(dev_ctx(conn, tmp_path), title="plain", text="no device", device="not-an-address")
    assert sent.msgs[-1][2:4] == ("[brain] plain", "no device")


def test_the_mac_never_reaches_the_brain_through_the_audit_trail(conn, sent, tmp_path):
    c = dev_ctx(conn, tmp_path)
    send(c, severity="urgent", title=f"NOT isolated {DEV_IP}: a person should isolate it", text="t", device=DEV_IP)
    assert DEV_MAC in sent.msgs[-1][2]                       # the owner's copy names it
    rows = [r["detail"] for r in conn.execute("SELECT detail FROM audit")]
    assert rows and not any(DEV_MAC in d for d in rows)       # what `events` hands the brain does not
    out = next(t for t in mcp.TOOLS if t.name == "events").run(c, {"since_id": 0})
    assert DEV_MAC not in str(out)


def test_an_address_ending_a_sentence_is_named_and_a_full_title_is_left_alone(conn, sent, tmp_path):
    send(dev_ctx(conn, tmp_path), title=f"isolate {DEV_IP}.", text="t", device=DEV_IP)
    assert sent.msgs[-1][2] == f"[brain] isolate {DEV_MAC} (address {DEV_IP})."
    long = "x" * 60 + f" {DEV_IP} " + "y" * 30
    send(dev_ctx(conn, tmp_path), title=long, text="t", device=DEV_IP)
    assert sent.msgs[-1][2] == "[brain] " + long and f"Device: MAC {DEV_MAC}" in sent.msgs[-1][3]


def test_a_lease_name_is_cleaned_before_the_owner_sees_it():
    assert mcp._clean_name('tv"\x1b[31m<b>x') == "tv31mbx"
