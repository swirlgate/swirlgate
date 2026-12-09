"""The console reads state.json itself instead of a root unit per page load."""
import json

from tests.web_util import env  # noqa: F401


def test_pages_read_state_json_without_asking_the_helper(env):
    client, csrf, stage, priv, running = env
    st = running.parent.parent / "var/lib/swirlgate/state.json"
    st.parent.mkdir(parents=True, exist_ok=True)
    st.write_text(json.dumps({"state": "pending", "deadline": 10**10, "started": 1}))
    priv.calls.clear()
    r = client.get("/")
    assert r.status_code == 200 and "state" not in priv.calls
    assert 'action="/changes/confirm"' in r.text or "/changes" in r.text     # the pending banner


def test_without_a_readable_state_json_the_helper_answers(env):
    client, csrf, stage, priv, running = env
    priv.calls.clear()
    client.get("/")
    assert "state" in priv.calls
