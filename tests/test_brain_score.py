"""`[brain.model] powers`, the agent's measurement of the model as the firewall keeps and shows it, and the button that asks
for one."""
import html
import json
import re
import time

import pytest

from swirlagent import modelcfg, powers, score
from swirlgate import brain, brain_reports, brain_score, config, db
from tests.conftest import EXAMPLE
from tests.test_brain import GRANTS, LINK
from tests.test_brain_agent_version import call
from tests.test_web_brain import brain_env, paired_token, sent  # noqa: F401
from tests.test_web_i18n import real_tr, set_language  # noqa: F401
from tests.web_util import csrf_of, env, viewer  # noqa: F401

LOCAL = '\n[brain.model]\napi = "openai"\nurl = "http://192.168.50.21:8081/v1"\nmodel = "small-one"\n'
HOSTED = '\n[brain.model]\napi = "openai"\nurl = "https://api.example.net/v1"\nmodel = "small-one"\nallow_external = true\n'
NAMES = {"api": "openai", "url": "http://192.168.50.21:8081/v1", "model": "small-one"}


def result(level="judges", found=None, at=None, **over):
    """The agent's report, made by the agent's own code."""
    r = score.Result()
    for g in score.GROUPS:
        r.groups[g] = {"asked": 36, "right": 30, "false_alarm": 1}
    r.first_try = 170
    st = {"key": {**NAMES, "set": 1, "prompt": "p"}, "level": level, "last": {
        "at": int(time.time()) if at is None else at, "level": found or level, "answers": r.answers, "first_try": r.first_try, "groups": r.groups}}
    return {**score.report_of(st), **over}


# --- the key ---------------------------------------------------------------------------------------------------------------------

def load(extra):
    return config.loads(EXAMPLE.read_text() + LINK + GRANTS + LOCAL + extra)


@pytest.mark.parametrize("value", config.BRAIN_POWERS)
def test_the_four_values_load_and_the_default_stays_out_of_the_file(value):
    cfg, errors = load(f'powers = "{value}"\n')
    assert errors == [] and cfg.brain.model.powers == value
    text = config.dumps(cfg)
    assert ("powers" in text) is (value != "measured")          # an older version refuses a key it does not know
    assert config.loads(text)[0].brain.model.powers == value
    assert "powers" not in config.dumps(load("")[0]) and load("")[0].brain.model.powers == "measured"


@pytest.mark.parametrize("value", ['"god"', '""', "true", "1", '["full"]'])
def test_another_value_is_refused(value):
    _, errors = load(f"powers = {value}\n")
    assert [e.path for e in errors] == ["brain.model.powers"]
    assert errors[0].message == ("one of measured, explains, judges, full" if value in ('"god"', '""') else "text (a quoted string)")


def test_the_two_packages_know_the_same_words():
    assert config.BRAIN_LEVELS == powers.LEVELS and config.BRAIN_LEVEL_UNMEASURED == powers.UNMEASURED
    assert config.BRAIN_POWERS[0] == powers.MEASURED and brain_score.GROUPS == score.GROUPS
    assert brain_score.CALLS == len(score.questions(score.load_cases())) and brain_score.ASK_AGAIN_S == score.SAME_REASON_S


# --- brain_config and the request --------------------------------------------------------------------------------------------------

@pytest.fixture
def box(brain_env):  # noqa: F811
    """A paired, online brain with a model on the owner's network."""
    class Box:
        admin, bc, conn, _ = brain_env
        token = paired_token(brain_env)
        running = brain_env[0].app.state.staging.running

        def model(self, text):
            self.running.write_text(EXAMPLE.read_text() + LINK + GRANTS + text)

        def ask_agent(self, tool, **args):
            return call(self.bc, self.token, tool, args)["result"]

        def powers(self):
            return self.ask_agent("brain_config")["structuredContent"].get("powers")

        def report(self, body, kind="score"):
            return self.ask_agent("report", kind=kind, severity="info", title="The model's level", body=json.dumps(body))

        def press(self, **data):
            return self.admin.post("/brain/model/measure", data={"csrf": csrf_of(self.admin), **data}, follow_redirects=False)

        def page(self):
            return self.admin.get("/brain/model").text
    b = Box()
    b.model(LOCAL)
    return b


def test_the_agent_is_told_the_setting_where_the_model_is_and_whether_a_person_asked(box):
    assert box.powers() == {"setting": "measured", "outside": False, "measure": None}
    box.model(HOSTED + 'powers = "full"\n')
    assert box.powers() == {"setting": "full", "outside": True, "measure": None}
    box.model("")
    assert box.powers() is None                                             # no model, nothing to say

    class Chan:
        def call(self, tool, args=None):
            return box.ask_agent(tool)["structuredContent"]
    box.model(HOSTED + 'powers = "explains"\n')
    ms = modelcfg.ModelState()
    ms.fetch(Chan())
    assert (ms.level, ms.outside, ms.measure) == ("explains", True, None) and ms.settings["model"] == "small-one"


def test_a_request_changes_the_stamp_and_the_heartbeats_so_that_the_agent_looks_at_once(box):
    before = box.ask_agent("heartbeat")["structuredContent"]["config"]
    assert box.ask_agent("heartbeat")["structuredContent"]["config"] == before
    assert box.press().status_code == 303
    stamp = box.powers()["measure"]
    assert re.fullmatch(r"[0-9a-f]{16}", stamp) and box.powers()["measure"] == stamp
    assert box.ask_agent("heartbeat")["structuredContent"]["config"] != before
    rows = [tuple(r) for r in box.conn.execute("SELECT actor, detail FROM audit WHERE action = 'brain.model.measure'")]
    assert rows == [("admin", "small-one at 192.168.50.21")]
    assert box.admin.app.state.staging.load()[0].brain.model.powers == "measured"      # nothing is staged by it


def test_a_request_is_about_the_model_it_was_made_for_and_for_a_day(box):
    box.press()
    cfg, now = config.loads(box.running.read_text())[0], time.time()
    assert brain_score.stamp(box.conn, cfg, now + 86000) and brain_score.stamp(box.conn, cfg, now + 86500) is None
    assert brain_score.stamp(box.conn, cfg, now - 90000) is None                # a clock set back: it says nothing
    box.model(LOCAL.replace("small-one", "other"))
    assert box.powers()["measure"] is None


def test_a_second_request_within_six_hours_is_refused_with_the_reason(box):
    box.press()
    r = box.press()
    assert r.status_code == 400 and brain_score.ASKED in r.text
    rec = json.loads(db.get_setting(box.conn, brain_score.ASK_KEY))
    db.set_setting(box.conn, brain_score.ASK_KEY, json.dumps({**rec, "at": rec["at"] - 6 * 3600 - 1}))
    assert box.press().status_code == 303


def test_a_model_outside_the_network_is_confirmed_first_with_the_number_of_calls(box):
    box.model(HOSTED)
    r = box.press()
    assert r.status_code == 200 and 'id="confirm-measure"' in r.text and 'id="confirm-external"' not in r.text
    assert "<code>api.example.net</code>" in r.text and "about 113 calls" in r.text and "may charge" in r.text
    assert box.powers()["measure"] is None
    assert box.press(confirm="on").status_code == 303 and box.powers()["measure"]


@pytest.mark.parametrize("change, why", [
    ("UPDATE brain SET online = 0", brain_score.NO_BRAIN), ("UPDATE brain SET last_seen_at = 5", brain_score.NO_BRAIN),
    ("DELETE FROM brain", brain_score.NO_BRAIN), ("UPDATE brain SET agent_version = '0.0.66'", brain_score.OLD_AGENT)])
def test_when_nobody_can_measure_the_button_says_why(box, change, why):
    box.conn.execute(change)
    box.conn.commit()
    r, page = box.press(), html.unescape(box.page())
    assert r.status_code == 400 and why in html.unescape(r.text)
    assert re.search(r'<button class="small" disabled>Measure this model', page) and why in page
    assert db.get_setting(box.conn, brain_score.ASK_KEY) in (None, "")


def test_without_an_applied_model_there_is_nothing_to_measure(box):
    box.model("")
    assert brain_score.NO_MODEL in box.press().text and 'id="model-level"' not in box.page()


def test_the_button_needs_the_form_token_and_an_admin(box, viewer):  # noqa: F811
    assert box.admin.post("/brain/model/measure", data={"csrf": "x"}, follow_redirects=False).status_code == 403
    client, *_ = viewer
    assert client.post("/brain/model/measure", data={"csrf": csrf_of(client)}, follow_redirects=False).status_code == 403
    page = client.get("/brain/model").text
    assert 'id="model-level"' in page and "Measure this model" not in page


# --- the report -------------------------------------------------------------------------------------------------------------------------

def test_the_agents_report_is_kept_apart_from_the_reports_and_shown_with_the_model(box):
    assert 'id="model-not-measured"' in box.page()
    out = box.report(result("judges"))
    assert out["isError"] is False and out["structuredContent"] == {"stored": True}
    page = box.page()
    assert re.search(r'id="model-level-now"><span class="badge">judges</span>', page) and 'id="model-not-measured"' not in page
    assert page.count("<tr data-group=") == 5 and "170 of 180 answers had the right form at the first try." in page
    assert '<tr data-group="device_text">' in page and "<td>36</td><td>30</td><td>1</td>" in page
    assert brain_reports.newest(box.conn) == [] and "<h2>Reports</h2>" not in page
    [row] = box.conn.execute("SELECT actor, detail FROM audit WHERE action = 'brain.report'").fetchall()
    assert tuple(row) == ("brain:test", "score info: the model's level by measurement: judges")


@pytest.mark.parametrize("level, words", [("explains", "as words only"), ("judges", "written down for you and not done"),
                                          ("full", "and close only one path of a device.")])
def test_every_level_is_said_in_plain_words(box, level, words):
    box.report(result(level))
    assert words in box.page() and f">{level}</span>" in box.page()


def test_one_measurement_that_differs_is_shown_as_such(box):
    box.report(result("full", found="explains"))
    page = box.page()
    assert ">full</span>" in page and "This measurement says explains, the ones before said full." in page


def test_a_level_set_by_hand_is_shown_as_what_decides(box):
    box.report(result("full"))
    assert 'id="model-level-by-hand"' not in box.page()
    box.model(LOCAL + 'powers = "explains"\n')
    page = box.page()
    assert 'id="model-level-by-hand"' in page and ">explains</span>" in page and '<table id="model-score">' in page


def test_a_result_about_another_model_is_not_shown(box):
    box.report(result("full"))
    box.model(LOCAL.replace("small-one", "other"))
    assert 'id="model-not-measured"' in box.page() and ">judges</span>" in box.page()


def test_a_brain_switched_off_leaves_neither_its_score_nor_a_request(box):
    box.report(result("full"))
    box.press()
    brain.unpair(box.conn, actor="admin", emit=lambda *a, **k: True)
    assert not db.get_setting(box.conn, brain_score.KEY) and not db.get_setting(box.conn, brain_score.ASK_KEY)


def test_the_page_says_that_a_measurement_was_asked_for_until_it_came(box):
    box.press()
    assert 'id="model-measure-asked"' in box.page()
    box.report(result("full", at=int(time.time()) + 1))
    assert 'id="model-measure-asked"' not in box.page()


LAST = result()["last"]


@pytest.mark.parametrize("body", [
    "no json", "[" * 100000, [], {}, result(level="god"), result(url=""), result(model="x" * 600), result(set=True),
    result(last={**LAST, "level": None}), result(last={**LAST, "at": "now"}), result(last={**LAST, "answers": -1}),
    result(last={**LAST, "groups": {"attack": {"asked": 1, "right": "<b>", "false_alarm": 0}}}), result(last=[1])])
def test_anything_else_in_a_report_is_refused_and_changes_nothing(box, body):
    box.report(result("full"))
    out = box.ask_agent("report", kind="score", severity="info", title="t", body=body if isinstance(body, str) else json.dumps(body)) \
        if not isinstance(body, str) or len(body) < 8000 else None
    assert out is None or out["isError"] is True
    with pytest.raises(brain_score.ScoreError):
        brain_score.clean(body if isinstance(body, str) else json.dumps(body))
    assert ">full</span>" in box.page()


def test_what_this_version_does_not_know_of_a_report_is_left_out(box):
    groups = {**LAST["groups"], "new_group": {"asked": 1, "right": 1, "false_alarm": 0}}
    kept = brain_score.clean(json.dumps(result(last={**LAST, "groups": groups, "words": "x"}, note="x")))
    assert set(kept) == {"api", "url", "model", "set", "level", "last"} and set(kept["last"]["groups"]) == set(brain_score.GROUPS)
    assert "words" not in kept["last"]


def test_the_hour_has_a_cap_of_its_own(box):
    for _ in range(brain_score.PER_HOUR):
        assert box.report(result())["isError"] is False
    out = box.report(result())
    assert out["isError"] is True and "score reports an hour" in out["content"][0]["text"]
    assert box.report("a checkup", kind="checkup")["isError"] is False


def test_a_plain_token_cannot_report_a_score(box):
    from swirlgate import mcp
    from swirlgate.mcp_tokens import Client
    assert "report" not in {t.name for t in mcp.tools_for(Client(1, "p", "traffic"))}


def test_staging_the_model_again_keeps_the_owners_setting(box):
    stage = box.admin.app.state.staging
    box.model(LOCAL + 'powers = "explains"\n')
    box.admin.post("/brain/model", data={"csrf": csrf_of(box.admin), "api": "openai", "url": "http://192.168.50.21:8081/v1",
                                         "model": "other", "context_tokens": "16384"}, follow_redirects=False)
    assert (stage.load()[0].brain.model.model, stage.load()[0].brain.model.powers) == ("other", "explains")


def test_the_page_in_turkish(box, real_tr):  # noqa: F811
    box.report(result("judges", found="full"))
    set_language(box.admin, csrf_of(box.admin), "tr")
    page = box.page()
    assert "Modelin neye karar verebileceği" in page and "Bu modeli ölç" in page and "açık bir saldırı" in page
    assert "Bu ölçüm full diyor, öncekiler judges diyordu." in page
    box.press()
    assert "altı saatten kısa bir süre önce" in box.page()
    assert brain.get(box.conn)["online"]
