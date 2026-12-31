"""Brain → Model — the endpoint form, the confirmation step for an endpoint outside
the network, the same list on the permissions form, and the key form. Fixtures come from test_web_brain.py."""
import re

import pytest

from swirlgate import brain_model, config
from tests.conftest import EXAMPLE
from tests.test_brain import LINK
from tests.test_web_brain import audit_actions, brain_env, sent  # noqa: F401
from tests.web_util import csrf_of, env, viewer  # noqa: F401

KEY = "sk-test-NOT-a-real-key-4242"
LOCAL = {"api": "openai", "url": "http://192.168.50.21:8081/v1", "model": "local-one", "context_tokens": "16384"}
HOSTED = {"api": "anthropic", "url": "https://api.example.net/v1", "model": "hosted-one", "context_tokens": "65536"}


def staged_model(stage):
    return stage.load()[0].brain.model


def post_model(admin, **data):
    return admin.post("/brain/model", data={"csrf": csrf_of(admin), **data}, follow_redirects=False)


def spans(html):
    """The activity groups the confirmation lists, in page order."""
    return re.findall(r'<span class="activity" data-group="(\w+)">', html)


def test_the_model_section_with_no_model_offers_the_form(brain_env):
    admin, bc, conn, sent = brain_env
    page = admin.get("/brain/model").text
    assert "No model is set" in page and "Stage the model" in page and 'placeholder="http://192.0.2.20:8081/v1"' in page
    assert '<option value="openai"' in page and '<option value="anthropic"' in page
    assert "Set key" not in page and "Remove the model" not in page


def test_a_local_model_is_staged_at_once_and_says_where_it_is(brain_env):
    admin, bc, conn, sent = brain_env
    r = post_model(admin, **LOCAL)
    assert r.status_code == 303, r.text
    m = staged_model(admin.app.state.staging)
    assert (m.api, m.url, m.model, m.context_tokens, m.allow_external) == ("openai", LOCAL["url"], "local-one", 16384, False)
    assert ("admin", "staged.brain.model") in audit_actions(conn)
    assert not any(a == "brain.model.external" for _, a in audit_actions(conn))
    page = admin.get("/brain/model").text
    assert "on your network" in page and "What the brain sees stays on your network" in page
    assert "staged, not applied yet" in page and 'value="local-one"' in page and 'value="16384"' in page


def test_a_model_on_your_network_is_staged_at_once(brain_env):
    admin, bc, conn, sent = brain_env
    assert post_model(admin, **{**LOCAL, "url": "http://192.168.50.20:8080/v1"}).status_code == 303
    page = admin.get("/brain/model").text
    assert "on your network" in page and "What the brain sees stays on your network" in page
    assert '<strong class="warn">' not in page


def test_a_model_on_this_box_is_not_staged_and_an_applied_one_is_shown_as_not_allowed(brain_env):
    admin, bc, conn, sent = brain_env
    r = post_model(admin, **{**LOCAL, "url": "http://127.0.0.1:8081/v1"})
    assert r.status_code == 400 and "the model runs on another machine" in r.text
    assert staged_model(admin.app.state.staging) is None
    admin.app.state.staging.running.write_text(admin.app.state.staging.running_text() + (
        '\n[brain.model]\napi = "openai"\nurl = "http://127.0.0.1:8081/v1"\nmodel = "m"\n'))
    page = admin.get("/brain/model").text
    assert "on this box, which is not allowed" in page and "stays on your network" not in page


@pytest.mark.parametrize("url, says", [
    ("http://192.168.50.1:8081/v1", "on this box, which is not allowed"),            # an address of the box's own
    ("http://169.254.7.7:8081/v1", "a multicast or link-local address cannot be a model&#39;s")])
def test_an_applied_model_the_box_opens_no_way_to_is_shown_so(brain_env, url, says):
    admin, bc, conn, sent = brain_env
    stage = admin.app.state.staging
    stage.running.write_text(stage.running_text() + f'\n[brain.model]\napi = "openai"\nurl = "{url}"\nmodel = "m"\n')
    page = admin.get("/brain/model").text
    assert says in page and "The firewall lets the brain reach no model at this address." in page
    assert "stays on your network" not in page and "goes to that provider" not in page


def test_the_reach_row_says_what_the_firewall_holds_the_brain_to(brain_env):
    admin, bc, conn, sent = brain_env
    post_model(admin, **{**LOCAL, "url": "http://192.168.50.20:8080/v1"})
    page = admin.get("/brain/model").text
    assert "The firewall lets the brain reach this address and port and nothing else." in page
    assert "not to your account there" not in page and "Whoever answers for the name" not in page


def test_an_external_model_without_the_confirmation_is_not_staged(brain_env):
    admin, bc, conn, sent = brain_env
    stage = admin.app.state.staging
    r = post_model(admin, **HOSTED)
    assert r.status_code == 200 and 'id="confirm-external"' in r.text
    assert "api.example.net" in r.text and "outside your network" in r.text
    assert staged_model(stage) is None and "allow_external" not in stage.text()
    assert not any(a in ("staged.brain.model", "brain.model.external") for _, a in audit_actions(conn))
    # nothing staged means the page afterwards has no confirmation either
    assert 'id="confirm-external"' not in admin.get("/brain/model").text


def test_the_confirmation_lists_exactly_the_granted_activity_groups_per_mode(brain_env):
    admin, bc, conn, sent = brain_env
    ticked = {"management": ["health", "notify"], "monitoring": ["health", "dns"], "defense": ["alerts", "traffic", "block"]}
    data = {"csrf": csrf_of(admin), "may_enter": "defense", "defense_minutes": "60"}
    data |= {f"g_{m}_{g}": "on" for m, groups in ticked.items() for g in groups}
    assert admin.post("/brain/grants", data=data, follow_redirects=False).status_code == 303
    page = post_model(admin, **HOSTED).text
    assert spans(page) == ["dns", "traffic"]                         # devices is not granted anywhere
    assert "the names your devices look up" in page and "traffic totals" in page
    assert "device names and addresses" not in page
    mode_lines = re.findall(r"<li><strong>(\w+)</strong>:", page)
    assert mode_lines == ["management", "monitoring", "defense"]
    assert "what the brain asks the model goes to that provider" in page


def test_the_confirmation_with_every_activity_group_granted(brain_env):
    admin, bc, conn, sent = brain_env                                      # the grants: monitoring and defense hold all three
    page = post_model(admin, **HOSTED).text
    assert spans(page) == ["devices", "dns", "traffic"] * 2
    assert 'data-group="devices">device names and addresses</span>, <span class="activity" data-group="dns">' in page


def test_with_no_grants_the_confirmation_says_nothing_is_read(env):
    admin, csrf, stage, priv, running = env
    running.write_text(EXAMPLE.read_text() + LINK)                    # a link and no grants
    page = post_model(admin, **HOSTED).text
    assert spans(page) == [] and "No group that reads anything is granted" in page


def test_only_the_confirm_button_stages_allow_external_and_audits_the_host(brain_env):
    admin, bc, conn, sent = brain_env
    stage = admin.app.state.staging
    page = post_model(admin, **HOSTED).text
    # the button posts the form's values back with confirm=on
    assert re.search(r'name="confirm" value="on"', page) and 'name="url" value="https://api.example.net/v1"' in page
    r = post_model(admin, **HOSTED, confirm="on")
    assert r.status_code == 303, r.text
    m = staged_model(stage)
    assert m.allow_external is True and m.url == HOSTED["url"] and m.api == "anthropic"
    assert "allow_external = true" in stage.text()
    rows = [(r["actor"], r["action"], r["detail"]) for r in conn.execute("SELECT actor, action, detail FROM audit")]
    assert ("admin", "brain.model.external", "api.example.net") in rows
    assert config.validate(stage.load()[0]) == []
    after = admin.get("/brain/model").text
    assert "outside your network" in after and "goes to that provider" in after


def test_changing_only_the_name_of_an_allowed_external_model_needs_no_new_confirmation(brain_env):
    admin, bc, conn, sent = brain_env
    post_model(admin, **HOSTED, confirm="on")
    r = post_model(admin, **{**HOSTED, "model": "hosted-two"})
    assert r.status_code == 303 and staged_model(admin.app.state.staging).model == "hosted-two"
    assert staged_model(admin.app.state.staging).allow_external is True


def test_a_host_name_is_external_even_if_it_looks_local(brain_env):
    admin, bc, conn, sent = brain_env
    r = post_model(admin, **{**LOCAL, "url": "http://llm.lan:8081/v1"})
    assert r.status_code == 200 and 'id="confirm-external"' in r.text and "llm.lan" in r.text
    # the confirmed endpoint then must be https
    r = post_model(admin, **{**LOCAL, "url": "http://llm.lan:8081/v1"}, confirm="on")
    assert r.status_code == 400 and "https" in r.text and staged_model(admin.app.state.staging) is None


@pytest.mark.parametrize("data,message", [
    ({**LOCAL, "api": "mistral"}, "brain.model.api"),
    ({**LOCAL, "url": "ftp://127.0.0.1/v1"}, "brain.model.url"),
    ({**LOCAL, "model": "two words"}, "brain.model.model"),
    ({**LOCAL, "context_tokens": "12"}, "brain.model.context_tokens"),
    ({**LOCAL, "context_tokens": "lots"}, "context tokens"),
])
def test_a_bad_model_form_says_why_and_stages_nothing(brain_env, data, message):
    admin, bc, conn, sent = brain_env
    r = post_model(admin, **data)
    assert r.status_code == 400 and message in r.text
    assert staged_model(admin.app.state.staging) is None


def test_removing_the_model(brain_env):
    admin, bc, conn, sent = brain_env
    post_model(admin, **LOCAL)
    r = admin.post("/brain/model/remove", data={"csrf": csrf_of(admin)}, follow_redirects=False)
    assert r.status_code == 303 and staged_model(admin.app.state.staging) is None
    assert ("admin", "staged.brain.model.remove") in audit_actions(conn)
    again = admin.post("/brain/model/remove", data={"csrf": csrf_of(admin)})
    assert again.status_code == 400 and "no model is staged" in again.text


def test_a_viewer_sees_the_state_and_no_forms(brain_env, viewer):
    admin, bc, conn, sent = brain_env                          # the viewer fixture has signed this client in as a viewer
    client, csrf, stage = viewer
    cfg = stage.load()[0]
    cfg.brain.model = config.BrainModel(api="openai", url=LOCAL["url"], model="local-one", context_tokens=16384)
    stage.save(cfg)
    page = client.get("/brain/model").text
    assert "on your network" in page and "Stage the model" not in page and "Set key" not in page
    client.post("/brain/model", data={"csrf": csrf, **HOSTED, "confirm": "on"})
    client.post("/brain/model/key", data={"csrf": csrf, "key": KEY})
    assert staged_model(stage).url == LOCAL["url"]                   # the admin's, unchanged


def apply_model(admin, fields):
    """Put the model in the running config, as an apply would."""
    stage = admin.app.state.staging
    cfg = stage.load()[0]
    cfg.brain.model = config.BrainModel(api=fields["api"], url=fields["url"], model=fields["model"],
                                        context_tokens=int(fields["context_tokens"]),
                                        allow_external=fields["url"].startswith("https://api"))
    stage.running.write_text(config.dumps(cfg))


# --- the key form -----------------------------------------------------------------------------------------

def test_the_key_form_takes_a_key_for_a_model_that_is_only_staged(brain_env):
    admin, bc, conn, sent = brain_env
    post_model(admin, **LOCAL)
    page = admin.get("/brain/model").text
    assert "Set key" in page and "Apply the model first" not in page
    priv = admin.app.state.staging.priv
    r = admin.post("/brain/model/key", data={"csrf": csrf_of(admin), "key": KEY})
    assert r.status_code == 200 and "the key is stored on this box" in r.text and KEY not in r.text
    assert priv.inputs[-1] == ("brain-model-key", KEY + "\n")


def test_the_key_form_refuses_a_key_when_no_model_is_staged(brain_env):
    admin, bc, conn, sent = brain_env
    priv = admin.app.state.staging.priv
    r = admin.post("/brain/model/key", data={"csrf": csrf_of(admin), "key": KEY})
    assert r.status_code == 400 and "set the model first" in r.text
    assert "brain-model-key" not in str(priv.calls) and KEY not in r.text


def test_the_key_goes_to_the_helpers_stdin_and_nowhere_else(brain_env):
    admin, bc, conn, sent = brain_env
    apply_model(admin, HOSTED)
    priv = admin.app.state.staging.priv
    page = admin.get("/brain/model").text
    assert "Set key" in page and 'type="password" name="key"' in page and "not set (required for anthropic)" in page
    r = admin.post("/brain/model/key", data={"csrf": csrf_of(admin), "key": f"  {KEY}  "})
    assert r.status_code == 200 and "the key is stored on this box" in r.text and KEY not in r.text
    assert priv.inputs[-1] == ("brain-model-key", KEY + "\n")
    assert "brain-model-key" in priv.calls and not any(KEY in str(c) for c in priv.calls)
    rows = [(r["actor"], r["action"], r["detail"]) for r in conn.execute("SELECT actor, action, detail FROM audit")]
    assert ("admin", "brain.model.key", "set") in rows
    assert KEY not in str([tuple(r) for r in conn.execute("SELECT * FROM audit")])
    assert KEY not in admin.app.state.staging.text() and KEY not in admin.app.state.staging.running_text()


def test_a_key_that_is_set_is_said_so_and_never_shown(brain_env):
    admin, bc, conn, sent = brain_env
    apply_model(admin, HOSTED)
    brain_model.write(admin.app.state.sys_root, KEY, chown=lambda p: None)
    page = admin.get("/brain/model").text
    assert '<span class="ok">set</span>' in page and "Remove the key" in page and KEY not in page
    assert KEY not in admin.get("/audit").text


def test_removing_the_key_sends_an_empty_line(brain_env):
    admin, bc, conn, sent = brain_env
    apply_model(admin, HOSTED)
    brain_model.write(admin.app.state.sys_root, KEY, chown=lambda p: None)
    r = admin.post("/brain/model/key", data={"csrf": csrf_of(admin), "remove": "1", "key": KEY})
    assert r.status_code == 200 and "removed" in r.text
    assert admin.app.state.staging.priv.inputs[-1] == ("brain-model-key", "\n")
    assert ("admin", "brain.model.key") in [(a, b) for a, b in audit_actions(conn)]


def test_an_empty_key_or_a_refusal_says_so(brain_env):
    admin, bc, conn, sent = brain_env
    apply_model(admin, HOSTED)
    assert "type the key" in admin.post("/brain/model/key", data={"csrf": csrf_of(admin), "key": "  "}).text
    admin.app.state.staging.priv.bm_refuse = "1-512 printable characters without a space"
    r = admin.post("/brain/model/key", data={"csrf": csrf_of(admin), "key": "has space"})
    assert r.status_code == 400 and "printable characters" in r.text and "has space" not in r.text


# --- the same list on the permissions form ---------------------------------------------------------------

def grants_form(admin, ticked, **extra):
    data = {"csrf": csrf_of(admin), "may_enter": "defense", "defense_minutes": "60", **extra}
    data |= {f"g_{m}_{g}": "on" for m, groups in ticked.items() for g in groups}
    return admin.post("/brain/grants", data=data, follow_redirects=False)


NARROW = {"management": ["health"], "monitoring": ["health"], "defense": ["health"]}


def test_granting_activity_data_to_an_external_model_shows_the_list_first(brain_env):
    admin, bc, conn, sent = brain_env
    stage = admin.app.state.staging
    grants_form(admin, NARROW)
    post_model(admin, **HOSTED, confirm="on")
    wider = {"management": ["health"], "monitoring": ["health", "devices", "dns"], "defense": ["health"]}
    r = grants_form(admin, wider)
    assert r.status_code == 200 and 'id="confirm-external"' in r.text and "api.example.net" in r.text
    assert spans(r.text) == ["devices", "dns"]
    assert stage.load()[0].brain.grants.monitoring == ["health"]       # nothing staged yet
    # the button posts the whole form again, with the confirmation
    assert 'name="confirm_external" value="on"' in r.text and 'name="g_monitoring_devices" value="on"' in r.text
    done = grants_form(admin, wider, confirm_external="on")
    assert done.status_code == 303
    assert stage.load()[0].brain.grants.monitoring == ["health", "devices", "dns"]


def test_a_grant_that_adds_no_activity_data_or_a_local_model_needs_no_confirmation(brain_env):
    admin, bc, conn, sent = brain_env
    grants_form(admin, NARROW)
    post_model(admin, **HOSTED, confirm="on")
    assert grants_form(admin, {**NARROW, "management": ["health", "config", "notify"]}).status_code == 303
    # ... and activity data already granted before is not asked again
    assert grants_form(admin, {**NARROW, "monitoring": ["health", "traffic"]}, confirm_external="on").status_code == 303
    assert grants_form(admin, {**NARROW, "monitoring": ["health", "traffic"], "defense": ["health", "block"]}).status_code == 303
    admin.post("/brain/model/remove", data={"csrf": csrf_of(admin)})
    post_model(admin, **LOCAL)
    wide = {"management": ["devices", "dns", "traffic"], "monitoring": [], "defense": []}
    assert grants_form(admin, wide).status_code == 303


def test_the_page_hides_no_key_anywhere_even_with_one_on_disk(brain_env):
    admin, bc, conn, sent = brain_env
    apply_model(admin, HOSTED)
    brain_model.write(admin.app.state.sys_root, KEY, chown=lambda p: None)
    for path in ("/brain", "/audit", "/changes", "/backup", "/general", "/"):
        assert KEY not in admin.get(path).text, path


# ---- fields of the model server's own (`request`) ------------------------------------------------------------------

def test_the_request_fields_are_staged_from_the_form_shown_back_and_taken_away_by_an_empty_field(brain_env):
    admin, bc, conn, sent = brain_env
    stage = admin.app.state.staging
    r = post_model(admin, **LOCAL, has_request="1", request_fields='{"reasoning_budget_tokens": 1024}')
    assert r.status_code == 303, r.text
    assert staged_model(stage).request == {"reasoning_budget_tokens": 1024}
    page = admin.get("/brain/model").text
    assert "<details open>" in page and "name='request_fields'" not in page
    assert 'name="request_fields"' in page and "reasoning_budget_tokens" in page
    assert post_model(admin, **LOCAL).status_code == 303                       # a form without the field keeps the table
    assert staged_model(stage).request == {"reasoning_budget_tokens": 1024}
    assert post_model(admin, **LOCAL, has_request="1", request_fields="").status_code == 303
    assert staged_model(stage).request == {}


@pytest.mark.parametrize("text,says", [
    ("reasoning_budget_tokens = 1024", "request fields: a JSON object"),
    ("[1024]", "request fields: a JSON object"),
    ('{"temperature": 0.9}', "the brain sets this field of a request itself"),
    ('{"messages": []}', "the brain sets this field of a request itself"),
])
def test_request_fields_that_cannot_be_used_are_refused_and_nothing_is_staged(brain_env, text, says):
    admin, bc, conn, sent = brain_env
    r = post_model(admin, **LOCAL, has_request="1", request_fields=text)
    assert r.status_code == 400 and says in r.text
    brain = admin.app.state.staging.load()[0].brain
    assert brain is None or brain.model is None
