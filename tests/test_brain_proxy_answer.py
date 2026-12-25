"""The firewall tells the brain about its update proxy — `updates` in the pair answer and in brain_config:
{"port": 3128} on a direct link with updates on, null on a `lan` link and with updates = false. It follows the
config alone (a missing squid is the doctor's to say), and it never carries an address."""
from pathlib import Path

import pytest

from swirlgate import brain, config, db
from tests.test_brain import GRANTS
from tests.test_web_brain import call, pair, peer_client, sent  # noqa: F401
from tests.web_util import env  # noqa: F401

DIRECT = (Path(__file__).resolve().parent / "golden" / "brain" / "swirlgate.toml").read_text()
BRAIN_IP = "198.51.100.2"
NO_UPDATES = DIRECT.replace(f'address = "{BRAIN_IP}"\n', f'address = "{BRAIN_IP}"\nupdates = false\n')


@pytest.fixture
def direct_box(env, sent):                                              # noqa: F811
    admin, csrf, stage, priv_, running = env
    running.write_text(DIRECT + GRANTS)
    conn = db.connect(running.parent.parent / "console")
    yield admin, peer_client(admin, BRAIN_IP), conn, running
    conn.close()


def paired(direct_box, text=DIRECT):
    admin, bc, conn, running = direct_box
    cfg, errors = config.loads(text + GRANTS)
    assert errors == [], errors
    r = pair(bc, brain.make_code(conn, cfg, actor="admin")[0])
    assert r.status_code == 200, r.text
    return r.json()


def test_the_pair_answer_says_the_port_on_a_direct_link(direct_box):
    body = paired(direct_box)
    assert body["updates"] == {"port": 3128}


def test_the_pair_answer_says_null_with_updates_off(direct_box):
    admin, bc, conn, running = direct_box
    running.write_text(NO_UPDATES + GRANTS)
    assert paired(direct_box, NO_UPDATES)["updates"] is None


def test_the_answer_follows_the_config_not_squid(direct_box, squid):
    squid.on = False
    assert paired(direct_box)["updates"] == {"port": 3128}


def test_brain_config_follows_the_running_config(direct_box):
    admin, bc, conn, running = direct_box
    token = paired(direct_box)["token"]
    out = call(bc, token, "brain_config")["result"]["structuredContent"]
    assert out["updates"] == {"port": 3128}
    assert set(out["updates"]) == {"port"}              # never an address: the brain uses pairing.json's
    running.write_text(NO_UPDATES + GRANTS)
    assert call(bc, token, "brain_config")["result"]["structuredContent"]["updates"] is None


def test_a_lan_link_says_null_in_brain_config():
    from swirlgate.modules import brain_proxy
    from tests.conftest import EXAMPLE
    from tests.test_brain import LINK
    cfg, errors = config.loads(EXAMPLE.read_text() + LINK)
    assert errors == [] and cfg.brain.updates is True
    assert brain_proxy.answer(cfg) is None
    cfg, _ = config.loads(DIRECT)
    assert brain_proxy.answer(cfg) == {"port": config.BRAIN_PROXY_PORT}
