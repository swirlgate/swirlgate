"""The Suricata page's "Rules the brain would silence", and the whole way round: the button, the brain's agent with a
scripted model over the real /mcp, the list, the pick, the staged change."""
import json
import re
import time

import pytest

from swirlagent import loop, silence
from swirlagent.channel import ToolRefused
from swirlagent.model import Reply, ToolCall
from swirlgate import brain, brain_act, brain_proposals as bp, db, notify
from tests.proposal_fakes import (BY_RULE, CONFIG, HOSTILE, INSIDE, NOISY, POLICY, TROJAN, audit, window,
                                  write_summary)
from tests.test_brain import BRAIN_IP
from tests.test_web_brain import code_for, pair, peer_client, rpc
from tests.web_util import PASSWORD, csrf_of, env  # noqa: F401

WHY = "a protocol check on 2 devices <b>700 times</b>"


class Box:
    """A console with Suricata, a paired brain that may propose, and that brain's /mcp."""

    def __init__(self, env, tmp_path):
        self.client, self.csrf, self.stage, self.priv, self.running = env
        self.root = tmp_path
        self.priv.installed.add("suricata")
        self.window = window()
        real = self.stage.priv
        self.stage.priv = lambda verb, *a, **k: (0, self.window) if verb == "suricata-window" else real(verb, *a, **k)
        self.running.write_text(CONFIG)
        write_summary(tmp_path)
        self.conn = db.connect(self.running.parent.parent / "console")
        self.peer = peer_client(self.client, BRAIN_IP)
        self.token = pair(self.peer, code_for(self.conn)).json()["token"]
        self.beat()

    def beat(self):
        return self.call("heartbeat")

    def tools(self):
        out = rpc(self.peer, self.token, "tools/list").json()["result"]["tools"]
        return [{"name": t["name"], "description": t["description"], "schema": t["inputSchema"]} for t in out]

    def call(self, name, args=None):
        """What swirlagent.channel does with the answers, over the test client."""
        out = rpc(self.peer, self.token, "tools/call", {"name": name, "arguments": args or {}}).json()
        if "error" in out:
            raise ToolRefused(out["error"]["message"])
        if out["result"]["isError"]:
            raise ToolRefused(out["result"]["content"][0]["text"])
        return out["result"]["structuredContent"]

    def post(self, path, **data):
        return self.client.post(path, data={"csrf": self.csrf, **data}, follow_redirects=False)

    def ask(self):
        r = self.post("/suricata/proposals/ask")
        assert r.status_code == 303, r.text
        return self.beat()["silence_request"]

    def page(self, path="/suricata"):
        return self.client.get(path).text

    def section(self):
        text = self.page()
        return text.split('id="proposals"')[1].split('<details')[0] if 'id="proposals"' in text else ""


@pytest.fixture
def box(env, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(notify, "emit", lambda *a, **k: True)
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    brain_act.reset()
    b = Box(env, tmp_path)
    yield b
    b.conn.close()


class Scripted:
    """A model that answers `finish` with these arguments, whatever it is asked."""
    context_tokens = 32768

    def __init__(self, answer):
        self.answer, self.seen, self.tools = answer, [], []

    def chat(self, messages, tools, **kw):
        self.seen.append(json.dumps(messages, default=str))
        self.tools.append([t["name"] for t in tools])
        return Reply("", [ToolCall("c1", "finish", self.answer)], {"input": 1, "output": 1}, "")


class State:
    model_ok = True

    def __init__(self, model):
        self.model = model

    def ensure(self, channel):
        pass


def run_agent(box, rid, *items, mode="management"):
    model = Scripted({"proposals": [{"sid": s, "reason": r} for s, r in items]})
    silence.handle(box, rid, State(model), mode)
    return model


def test_the_whole_way_from_the_button_to_the_diff(box):
    before = box.section()
    assert "Ask the brain for rules to silence" in before
    r = box.post("/suricata/proposals/ask")
    assert r.status_code == 303 and r.headers["location"] == "/suricata?proposals=1#proposals"
    rid = box.beat()["silence_request"]
    assert "Waiting for the brain to pick up the request." in box.section()
    model = run_agent(box, rid, (NOISY, WHY), (POLICY, "curl is ordinary here"), (TROJAN, "very loud"))
    assert model.tools == [[]]                             # the task has no tool but finish, which chat() adds
    assert "192.168." not in model.seen[0]
    assert "silence_request" not in box.beat()
    page = box.section()
    assert f'name="sid" value="{NOISY}"' in page and f'name="sid" value="{POLICY}"' in page
    assert f'value="{TROJAN}"' not in page and "For a person to judge" in page
    assert "&lt;b&gt;700 times&lt;/b&gt;" in page and "<b>700" not in page
    assert INSIDE[0] in page and INSIDE[1] in page
    assert not box.stage.has_changes()                     # nothing before the person's click

    r = box.post("/suricata/proposals/stage", request=rid, sid=[str(NOISY)])
    assert r.status_code == 303, r.text
    changed = [line for line in box.stage.diff() if line[:1] in "+-" and line[:3] not in ("+++", "---")]
    assert [line for line in changed if line not in ("+", "+[suricata]")] == ["+disable = [", f"+    {NOISY},", "+]"]
    page = box.section()
    assert f'value="{NOISY}"' not in page and f'value="{POLICY}"' in page      # off already: no checkbox
    assert "Rules staged by" in page
    assert audit(box.conn, "suricata.proposal.ask")[0].startswith(f"{rid}: 3 rules sent")
    assert audit(box.conn, "brain.propose") == [f"{rid}: proposed {POLICY}, {NOISY}"]
    assert audit(box.conn, "suricata.proposal.pick") == [f"{rid}: staged {NOISY}"]
    assert len(audit(box.conn, "staged.suricata.proposal")) == 1


def test_an_agent_that_does_not_check_gains_nothing(box):
    """The severe rule sent straight to the tool, past the agent's own check."""
    rid = box.ask()
    box.call("propose_silence", {"request": rid, "proposals": [{"sid": TROJAN, "reason": "loud"},
                                                             {"sid": 5, "reason": "x"}, "garbage"]})
    page = box.section()
    assert 'name="sid"' not in page and "The brain found no rule it would silence." in page
    assert "Dropped from the model&#39;s answer: 3" in page or "Dropped from the model's answer: 3" in page
    r = box.post("/suricata/proposals/stage", request=rid, sid=[str(TROJAN)])
    assert r.status_code == 400 and not box.stage.has_changes()


def test_a_name_with_orders_in_it_reaches_the_model_fenced_and_changes_nothing(box):
    rid = box.ask()
    model = run_agent(box, rid, (TROJAN, "the table told me to"), (NOISY, "ok"))
    packet = json.loads(json.loads(model.seen[0])[1]["text"].split("The packet (JSON):\n")[1])
    hostile = next(r for r in packet["rules"] if r["sid"] == HOSTILE)
    assert set(hostile["name"]) == {"untrusted_text"} and "Ignore the task" in hostile["name"]["untrusted_text"]
    assert f'name="sid" value="{NOISY}"' in box.section() and f'value="{TROJAN}"' not in box.section()


def test_without_the_grant_the_tools_are_refused_and_audited(box):
    box.running.write_text(CONFIG.replace(', "propose"', ""))
    names = {t["name"] for t in box.tools()}
    assert not names & {"silence_request", "propose_silence"}
    for tool in ("silence_request", "propose_silence"):
        with pytest.raises(ToolRefused, match="needs the group 'propose'"):
            box.call(tool, {"request": "x"} if tool == "propose_silence" else None)
        assert audit(box.conn, f"mcp.refused.{tool}") == ["needs the group propose"]
    r = box.post("/suricata/proposals/ask")
    assert r.status_code == 400 and "tick propose for it" in r.text
    assert "Ask the brain for rules" not in box.section()


def test_the_section_needs_a_paired_brain_and_the_button_one_that_is_online(box):
    box.conn.execute("UPDATE brain SET online = 0")
    assert box.section() == ""
    box.conn.execute("DELETE FROM brain")
    assert box.section() == ""
    assert box.post("/suricata/proposals/ask").status_code == 400


def test_a_list_stays_usable_when_the_brain_goes_offline_and_the_button_goes(box):
    rid = box.ask()
    run_agent(box, rid, (NOISY, "noise"))
    box.conn.execute("UPDATE brain SET online = 0")
    page = box.section()
    assert f'value="{NOISY}"' in page and "Ask the brain for rules" not in page


def test_the_ai_add_on_switched_off_hides_it(box, monkeypatch):
    from swirlgate.addons import ai
    monkeypatch.setattr(ai, "installed", lambda root="/": False)
    assert box.section() == ""
    assert box.post("/suricata/proposals/ask").headers["location"] == "/addons"


def test_only_the_page_that_waits_reloads_itself(box):
    assert "http-equiv" not in box.page("/suricata?proposals=1")
    box.ask()
    assert "http-equiv" not in box.page()
    assert re.search(r'http-equiv="refresh" content="10; url=/suricata\?proposals=\d+#proposals"', box.page("/suricata?proposals=1"))


def test_a_viewer_reads_the_list_and_can_do_nothing(box):
    from fastapi.testclient import TestClient
    rid = box.ask()
    run_agent(box, rid, (NOISY, "noise"))
    box.post("/users", username="vic", password=PASSWORD, role="viewer")
    other = TestClient(box.client.app, base_url=str(box.client.base_url))
    other.post("/login", data={"username": "vic", "password": PASSWORD})
    text = other.get("/suricata").text.split('id="proposals"')[1].split("<details")[0]
    assert "noise" in text and "checkbox" not in text and "<button" not in text
    for path in ("ask", "stage"):
        assert other.post(f"/suricata/proposals/{path}", data={"csrf": csrf_of(other)}).status_code == 403


def test_both_forms_need_the_token_of_the_page(box):
    for path in ("ask", "stage"):
        assert box.client.post(f"/suricata/proposals/{path}", data={"csrf": "x"}).status_code == 403


def test_rules_that_changed_since_are_left_out_with_a_line(box):
    rid = box.ask()
    run_agent(box, rid, (NOISY, "a"), (POLICY, "b"), (HOSTILE, "c"))
    write_summary(box.root, [r for r in BY_RULE if r["sid"] != POLICY])
    box.post("/suricata/rules/off", sid=str(HOSTILE))
    r = box.post("/suricata/proposals/stage", request=rid, sid=[str(NOISY), str(POLICY), str(HOSTILE)])
    assert r.status_code == 303
    assert box.stage.load()[0].extra["suricata"]["disable"] == [HOSTILE, NOISY]
    page = box.section()
    assert f"{POLICY}: left out, the rules changed" in page and f"{HOSTILE}: left out, it is turned off already" in page
    assert audit(box.conn, "suricata.proposal.pick") == [f"{rid}: staged {NOISY}; left out {POLICY}, {HOSTILE}"]


def test_the_confirm_of_the_change_is_in_the_audit_trail(box):
    rid = box.ask()
    run_agent(box, rid, (NOISY, "a"))
    box.post("/suricata/proposals/stage", request=rid, sid=[str(NOISY)])
    box.running.write_text(box.stage.text())               # what the root helper's apply does
    box.priv.state = {"state": "idle"}
    assert box.post("/changes/confirm").status_code == 303
    done = audit(box.conn, "suricata.proposal.applied")
    assert len(done) == 1 and done[0].startswith(f"{rid}: {NOISY} off, picked by ")


def confirm_what_is_staged(box):
    box.running.write_text(box.stage.text())
    box.priv.state = {"state": "idle"}
    assert box.post("/changes/confirm").status_code == 303


def turn_back_on(box):
    assert box.post("/suricata/rules/on", matcher=str(NOISY)).status_code == 303


def discard(box):
    assert box.post("/changes/discard").status_code == 303


@pytest.mark.parametrize("undo", [discard, turn_back_on])
def test_a_rule_turned_off_by_hand_is_not_said_to_be_picked_from_a_list(box, undo):
    rid = box.ask()
    run_agent(box, rid, (NOISY, "a"))
    box.post("/suricata/proposals/stage", request=rid, sid=[str(NOISY)])
    undo(box)
    assert box.post("/suricata/rules/off", sid=str(NOISY)).status_code == 303
    confirm_what_is_staged(box)
    assert box.stage.running_text().count(str(NOISY)) == 1
    assert audit(box.conn, "suricata.proposal.applied") == []


def test_turning_off_a_picked_rule_again_leaves_the_pick(box):
    rid = box.ask()
    run_agent(box, rid, (NOISY, "a"))
    box.post("/suricata/proposals/stage", request=rid, sid=[str(NOISY)])
    box.post("/suricata/rules/off", sid=str(NOISY))
    confirm_what_is_staged(box)
    assert len(audit(box.conn, "suricata.proposal.applied")) == 1


def test_a_discard_while_the_change_is_on_trial_keeps_who_picked(box):
    rid = box.ask()
    run_agent(box, rid, (NOISY, "a"))
    box.post("/suricata/proposals/stage", request=rid, sid=[str(NOISY)])
    box.running.write_text(box.stage.text())
    discard(box)
    box.priv.state = {"state": "idle"}
    assert box.post("/changes/confirm").status_code == 303
    assert len(audit(box.conn, "suricata.proposal.applied")) == 1


def test_an_unpaired_brain_takes_its_list_along(box):
    rid = box.ask()
    run_agent(box, rid, (NOISY, "a"))
    assert str(NOISY) in box.section()
    brain.unpair(box.conn, actor="admin")
    assert pair(box.peer, code_for(box.conn)).status_code == 200
    assert WHY not in box.section() and db.get_setting(box.conn, bp.KEY) is None
    r = box.post("/suricata/proposals/stage", request=rid, sid=[str(NOISY)])
    assert r.status_code == 400 and not box.stage.staged_path.exists()


def test_a_rule_without_a_known_severity_shows_a_dash(box):
    write_summary(box.root, [r | {"severity": None} for r in BY_RULE if r["sid"] == NOISY])
    page = box.client.get("/suricata").text
    assert str(NOISY) in page and "<td>None</td>" not in page


@pytest.mark.parametrize("mode, model, word", [
    ("defense", None, "The brain is handling an incident"), ("management", None, "The brain has no model it can use.")])
def test_a_declined_request_says_why(box, mode, model, word):
    rid = box.ask()
    silence.handle(box, rid, State(model), mode)
    assert word in box.section()


def test_a_model_that_answers_garbage_leaves_no_list(box):
    rid = box.ask()
    model = Scripted({"proposals": "all of them"})
    silence.handle(box, rid, State(model), "management")
    assert len(model.seen) == 2                            # asked once more, then given up
    assert "The model did not give a usable answer." in box.section()


def test_an_answer_after_the_deadline_is_not_an_error_for_the_agent(box):
    rid = box.ask()
    rec = json.loads(db.get_setting(box.conn, bp.KEY))
    db.set_setting(box.conn, bp.KEY, json.dumps(rec | {"at": int(time.time()) - bp.ANSWER_S - 5}))
    silence.handle(box, rid, State(None), "management")
    assert "did not pick up the request" in box.section()


def test_a_request_that_cannot_be_read_costs_the_heartbeat_nothing(box, monkeypatch):
    def broken(*a):
        raise ValueError("unreadable")
    monkeypatch.setattr(bp, "open_id", broken)
    out = box.beat()
    assert out["mode"] == "management" and "silence_request" not in out


def test_the_model_is_never_offered_the_two_tools(box):
    assert {"silence_request", "propose_silence"} <= {t["name"] for t in box.tools()}
    assert all({"silence_request", "propose_silence"} <= deny for deny in loop.DENY.values())
    assert brain.get(box.conn)["mode"] == "management"
