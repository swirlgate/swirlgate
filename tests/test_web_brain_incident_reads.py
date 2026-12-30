"""The consent on Brain \u2192 Permissions that shares a triggered device's logs with the model (`[brain] incident_reads`)."""
import re

import pytest

from swirlgate import config
from tests.test_web_brain import brain_env, sent  # noqa: F401
from tests.test_web_brain_model import HOSTED, LOCAL, NARROW, grants_form, post_model
from tests.test_web_i18n import real_tr, set_language  # noqa: F401
from tests.web_util import csrf_of, env, viewer  # noqa: F401

EN = ("While a device is triggered, its logs are shared with the model: its alerts, its connections, the DNS names it "
      "asked for and its lease, whatever the mode grants. It ends 15 minutes after the last trigger.")
TR = ("Bir cihaz tetiklendiğinde, tetikleme boyunca o cihazın logları modelle paylaşılacaktır: uyarıları, bağlantıları, "
      "sorduğu DNS adları ve kira kaydı; modun izinleri ne olursa olsun. Son tetiklemeden 15 dakika sonra sona erer.")
LEAVES = "these logs go to that provider, <code>api.example.net</code>"


def section(html):
    """The consent and what stands under it, tags kept."""
    return re.search(r'<label id="incident-reads">.*?</label>.*?<div class="help" id="incident-triggers">.*?</div>', html, re.S)[0]


def ticked(html):
    return re.search(r'<input type="checkbox" name="incident_reads"[^>]*>', html)[0].count(" checked") == 1


def staged(admin):
    return admin.app.state.staging.load()[0].brain.incident_reads


def test_ticking_stages_it_and_unticking_takes_it_back(brain_env):  # noqa: F811
    admin, *_ = brain_env
    page = admin.get("/brain/permissions").text
    assert EN in section(page) and not ticked(page) and staged(admin) is False
    assert grants_form(admin, NARROW, incident_reads="on").status_code == 303
    assert staged(admin) is True and ticked(admin.get("/brain/permissions").text)
    assert config.loads(admin.app.state.staging.running_text())[0].brain.incident_reads is False      # not applied by it
    assert grants_form(admin, NARROW).status_code == 303
    assert staged(admin) is False and not ticked(admin.get("/brain/permissions").text)


def test_what_triggers_is_said_with_the_numbers_in_force(brain_env):  # noqa: F811
    admin, *_ = brain_env
    running = admin.app.state.staging.running
    says = section(admin.get("/brain/permissions").text)
    assert says.count("<li>") == 3
    assert "In the last 15 minutes Suricata logged 1 or more alerts of severity 1 or worse" in says
    assert "reached 10 or more inside hosts, or tried 50 or more ports of one of them, and at least 70 percent" in says
    assert "Within 5 minutes 10 or more sign-ins to this box failed from the device, the last of them in the last 15" in says
    running.write_text(running.read_text() + "\n[brain.thresholds]\nscan_hosts = 6\nlogin_failures = 20\n")
    says = section(admin.get("/brain/permissions").text)
    assert "reached 6 or more" in says and "Within 5 minutes 20 or more" in says


def test_the_page_in_turkish(brain_env, real_tr):  # noqa: F811
    admin, *_ = brain_env
    set_language(admin, csrf_of(admin), "tr")
    says = section(admin.get("/brain/permissions").text)
    assert TR in says and "1 veya daha ağır" in says and "yüzde 70" in says


def test_an_outside_model_is_named_beside_it_and_ticking_is_the_whole_consent(brain_env):  # noqa: F811
    admin, *_ = brain_env
    post_model(admin, **LOCAL)
    assert "go to that provider" not in section(admin.get("/brain/permissions").text)
    grants_form(admin, NARROW)
    post_model(admin, **HOSTED, confirm="on")
    assert LEAVES in section(admin.get("/brain/permissions").text)
    assert grants_form(admin, NARROW, incident_reads="on").status_code == 303 and staged(admin) is True


@pytest.mark.parametrize("ticked_groups", [NARROW, {}])
def test_the_confirmation_of_an_outside_model_lists_it(brain_env, ticked_groups):  # noqa: F811
    admin, *_ = brain_env
    grants_form(admin, ticked_groups)
    assert 'id="confirm-incident"' not in post_model(admin, **HOSTED).text
    grants_form(admin, ticked_groups, incident_reads="on")
    page = post_model(admin, **HOSTED).text
    assert f'<li id="confirm-incident">{EN}</li>' in page and "No group that reads anything" not in page


def test_the_confirmation_on_the_permissions_form_lists_it_and_keeps_the_tick(brain_env):  # noqa: F811
    admin, *_ = brain_env
    grants_form(admin, NARROW)
    post_model(admin, **HOSTED, confirm="on")
    wider = {**NARROW, "monitoring": ["health", "dns"]}
    r = grants_form(admin, wider, incident_reads="on")
    assert 'id="confirm-incident"' in r.text and '<input type="hidden" name="incident_reads" value="on">' in r.text
    assert staged(admin) is False
    r = grants_form(admin, wider)
    assert 'id="confirm-external"' in r.text and 'id="confirm-incident"' not in r.text
    assert '<input type="hidden" name="incident_reads"' not in r.text


def test_a_viewer_sees_it_and_cannot_change_it(brain_env, viewer):  # noqa: F811
    client, *_ = viewer
    assert re.search(r'name="incident_reads" value="on"\s+disabled', client.get("/brain/permissions").text)
