"""A record's secret goes in the form that adds (or edits) the record.

The console is wired to the real root helper here (`swirlgate.priv.main` against a temp root), because what is
proved is the chain: the form, the staged copy, the helper's verb, the file it writes, the list of secrets that wait
on a record (`swirlgate/pending_secrets.py`) and what a discard, a confirm and a rollback do with them. A secret
must be found nowhere but its own file: not in the staged copy, the audit table, any page, the log, or an error
message. The values below have the right shape and nothing more."""
import contextlib
import io
import json
import logging
import re
import subprocess
from pathlib import Path
from unittest import mock

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from swirlgate import apply, console_cert, pending_secrets, priv, setup_code  # noqa: E402
from swirlgate.apply import Paths  # noqa: E402
from swirlgate.modules import ipsec  # noqa: E402
from swirlgate.web.app import create_app  # noqa: E402
from swirlgate.web.staging import Staging  # noqa: E402
from tests.conftest import EXAMPLE  # noqa: E402
from tests.test_brain import GRANTS, LINK  # noqa: E402
from tests.web_util import PASSWORD, csrf_of, was  # noqa: E402

TOKEN = "1234567890:AAExample-token-never-real"
PSK = "a-long-enough-pre-shared-key-2026"
PPP = "pw-for-tests-0123"
ACME = "acme-token-for-tests-0123456"
MODEL_KEY = "test-key-NOT-a-real-secret-0123"
EVERY = (TOKEN, PSK, PPP, ACME, MODEL_KEY)

# the reference box without its static gateway: a PPPoE network may then be the one that has the default route
BASE = EXAMPLE.read_text().replace('gateway = "100.64.0.1"\n', "", 1) + LINK + GRANTS
EXTERNAL = {"api": "anthropic", "url": "https://api.example.net/v1", "model": "big-one", "context_tokens": "32768"}


class FakeModule:
    """Renders nothing: the engine's own bookkeeping (pending file, state, confirm, rollback) is what these tests need."""
    name = "fake"

    def validate(self, cfg):
        return []

    def render(self, cfg):
        return {}

    def reload(self, changed):
        return []


class Runner:
    def __call__(self, argv, **kw):
        return subprocess.CompletedProcess(argv, 0, "", "")


class Helper:
    """`swirlgate-priv` as the console's socket calls it, in this process, against a temp root."""

    def __init__(self, paths: Paths, staged: Path):
        self.paths, self.staged = paths, staged
        self.calls: list[tuple] = []
        self.rows: list[tuple[str, str]] = []       # the audit rows the helper wrote itself
        self.fail_next: str | None = None            # an answer to give instead of running the verb

    def __call__(self, verb, *args, input=None):
        self.calls.append((verb, *args))
        if verb == "addons":                          # which add-ons are installed is the packages' answer, not the test's
            return 0, {"addons": [{"name": "ipsec", "title": "IPsec", "summary": "", "installed": True, "versions": {}}]}
        if self.fail_next is not None:
            reason, self.fail_next = self.fail_next, None
            return 2, {"error": reason}
        if verb == "doctor":                          # the helper's doctor reads the machine it runs on (/etc, the units):
            return 0, {"checks": []}                  # that is the machine's answer, not the test's, and not every machine lets it be read
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(input or "")), contextlib.redirect_stdout(out), \
                mock.patch.object(priv, "_audit", lambda action, detail, actor, limit=200: self.rows.append((action, detail)) or True):
            code = priv.main([verb, *args], paths=self.paths, run=Runner(), staged=self.staged)
        text = out.getvalue().strip()
        try:
            doc = json.loads(text.splitlines()[-1]) if text else {}
        except json.JSONDecodeError:
            doc = {}
        return code, doc or {"error": f"swirlgate-priv exited {code}"}


class Box:
    def __init__(self, client, csrf, stage, helper, paths):
        self.client, self.csrf, self.stage, self.helper, self.paths = client, csrf, stage, helper, paths

    def post(self, path, **data):
        return self.client.post(path, data={"csrf": self.csrf, **data}, follow_redirects=False)

    def file(self, rel: str) -> Path:
        return self.paths.root / rel

    def waiting(self):
        return pending_secrets.pending(self.paths.root)

    def everything(self) -> str:
        """Every place a secret must not be: the staged copy and its base, the audit page, the pages."""
        text = [p.read_text() for p in (self.stage.staged_path, self.stage.base_path) if p.exists()]
        text.append(self.client.get("/audit").text)
        for page in ("/notifications", "/ipsec", "/networks", "/certificate", "/brain", "/brain/model", "/changes"):
            text.append(self.client.get(page).text)
        return "\n".join(text)

    def apply_and(self, what: str):
        """Apply the staged copy with the real engine (fake modules, recording runner), then `confirm` or `rollback`."""
        run = Runner()
        apply.apply(self.stage.staged_path.read_text(), self.paths, run, modules=[FakeModule()])
        if what == "confirm":
            return apply.confirm(self.paths, run, audit=lambda a, d: self.helper.rows.append((a, d)))
        return apply.rollback(self.paths, run, [FakeModule()], audit=lambda a, d: self.helper.rows.append((a, d)))


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setattr(ipsec, "installed", lambda: True)
    monkeypatch.setattr(console_cert, "missing_packages", lambda run, provider: [])
    paths = Paths(root=tmp_path / "root")
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(BASE)
    console = tmp_path / "root/var/lib/swirlgate/console"
    console.mkdir(parents=True)
    helper = Helper(paths, console / "staged.toml")
    stage = Staging(console, running=paths.running, priv=helper)
    app = create_app(console, stage, sys_root=paths.root)
    client = TestClient(app, base_url="https://swirlgate.test")
    code = setup_code.ensure(console)
    r = client.post("/setup", data={"code": code, "username": "admin", "password": PASSWORD, "password2": PASSWORD},
                    follow_redirects=False)
    assert r.status_code == 303
    return Box(client, csrf_of(client), stage, helper, paths)


# What each kind of record writes, where, and the form that adds it.
CASES = {
    "notify": dict(url="/notifications/add", form=dict(name="phone", kind="telegram", chat="-100200300",
                                                        min_severity="warn", events=["system"], enabled="on"),
                   field="secret", value=TOKEN, path="etc/swirlgate/notify/phone.secret", entry=("notify", "phone"),
                   audit=("notify.secret", "phone")),
    "ipsec": dict(url="/ipsec/add", form=dict(name="office", zone="lab", remote="203.0.113.9",
                                               local_subnets="192.168.40.0/24", remote_subnets="10.20.0.0/24",
                                               proposals="modern", initiate="on"),
                  field="key", value=PSK, path="etc/swirlgate/ipsec/office.psk", entry=("ipsec", "office"),
                  audit=("ipsec.psk", "office")),
    "pppoe": dict(url="/networks/add", form=dict(name="isp2", zone="wan", port="lan6", proto="pppoe",
                                                  username="user@example.net"),
                  field="password", value=PPP, path="etc/swirlgate/pppoe.secret", entry=("pppoe", ""),
                  audit=("pppoe.password", "")),
    "acme": dict(url="/certificate/settings", form=dict(tls="acme", name="gw.example.net", provider="cloudflare"),
                 field="token", value=ACME, path="etc/swirlgate/acme.secret", entry=("acme", "cloudflare"),
                 audit=("cert.token", "cloudflare")),
}


def add(box, kind, value=None, **over):
    c = CASES[kind]
    return box.post(c["url"], **{**c["form"], c["field"]: c["value"] if value is None else value, **over})


# --- the form takes the secret, and it goes one way ------------------------------------------------------------

@pytest.mark.parametrize("kind", CASES)
def test_the_add_form_stages_the_record_and_stores_the_secret_in_one_step(box, kind):
    c = CASES[kind]
    r = add(box, kind)
    assert r.status_code == 303, r.text
    assert box.stage.has_changes()
    assert box.file(c["path"]).is_file() and c["value"] in box.file(c["path"]).read_text()
    assert box.file(c["path"]).stat().st_mode & 0o077 in (0, 0o40)          # root-only, or the sender's group read
    assert box.waiting() == [c["entry"]]                                      # stored, and waiting on the record's fate
    assert c["entry"] in pending_secrets.records(pending_secrets.load(box.stage.staged_path))


@pytest.mark.parametrize("kind", CASES)
def test_no_secret_is_in_the_staged_copy_the_audit_table_a_page_the_list_or_the_log(box, kind, caplog):
    caplog.set_level(logging.DEBUG)
    r = add(box, kind)
    assert r.status_code == 303
    seen = box.everything()
    seen += "\n".join(f"{a} {d}" for a, d in box.helper.rows) + caplog.text
    seen += box.file("var/lib/swirlgate/" + pending_secrets.NAME).read_text()
    seen += r.text + "".join(str(v) for v in r.headers.values())
    for secret in EVERY:
        assert secret not in seen
    assert re.search(rf"<code>{re.escape(CASES[kind]['audit'][0])}</code>", box.client.get("/audit").text)
    # the secret's own file is the one place: no other file of the box holds it
    holders = [p for p in box.paths.root.rglob("*") if p.is_file() and CASES[kind]["value"] in p.read_text(errors="ignore")]
    assert holders == [box.file(CASES[kind]["path"])]


@pytest.mark.parametrize("kind", CASES)
def test_the_secret_reaches_the_helper_on_stdin_never_in_an_argument(box, kind):
    add(box, kind)
    verb = {"notify": "notify-secret", "ipsec": "ipsec-psk", "pppoe": "pppoe-password", "acme": "acme-secret"}[kind]
    calls = [c for c in box.helper.calls if c[0] == verb]
    assert len(calls) == 1 and all(CASES[kind]["value"] not in a for a in calls[0])


@pytest.mark.parametrize("kind", CASES)
def test_the_forms_post_only_and_ask_the_browser_to_remember_nothing(box, kind):
    page = {"notify": "/notifications", "ipsec": "/ipsec", "pppoe": "/networks", "acme": "/certificate"}[kind]
    add(box, kind)
    html = box.client.get(page).text
    inputs = re.findall(r"<input[^>]*type=\"password\"[^>]*>", html)
    assert inputs
    for tag in inputs:
        assert 'autocomplete="new-password"' in tag
    for form in re.findall(r"<form[^>]*>", html):
        if 'action="/search"' in form:          # the header's search: a question in the address, and no field of this page
            continue
        assert 'method="post"' in form
    assert box.client.get(CASES[kind]["url"]).status_code == 405


def test_the_page_says_when_the_secret_is_stored_and_when_the_record_applies(box):
    for page, stored, applies in (("/notifications", "as soon as you send this form", "waits for Apply"),
                                  ("/ipsec", "as soon as you send this form", "waits for Apply"),
                                  ("/networks", "as soon as you send this form", "waits for Apply"),
                                  ("/certificate", "as soon as you press Save", "wait for Apply"),
                                  ("/brain/model", "as soon as you press the button", "waits for Apply")):
        html = box.client.get(page).text
        assert stored in html and applies in html, page


def test_a_generated_key_is_shown_once_and_stored(box):
    r = box.post("/ipsec/add", **CASES["ipsec"]["form"], generate="1")
    assert r.status_code == 200
    shown = re.search(r"<code>([^<]{40,})</code>", r.text).group(1)
    assert box.file("etc/swirlgate/ipsec/office.psk").read_text() == shown + "\n"
    assert shown not in box.everything()


# --- a refusal leaves nothing half-made -------------------------------------------------------------------------

@pytest.mark.parametrize("kind", CASES)
def test_a_secret_the_shape_refuses_stages_nothing_and_stores_nothing(box, kind):
    c = CASES[kind]
    bad = {"notify": "bad value", "ipsec": "short", "pppoe": 'a"quote', "acme": "bad value"}[kind]
    r = add(box, kind, value=bad)
    assert r.status_code == 400 and "nothing was staged" in r.text
    assert not box.stage.has_changes() and not box.file(c["path"]).exists() and box.waiting() == []
    assert bad not in r.text


@pytest.mark.parametrize("kind", CASES)
def test_a_helper_that_refuses_takes_the_staging_back_and_never_says_the_secret(box, kind):
    c = CASES[kind]
    box.helper.fail_next = f"the helper said no, and quoted {c['value']} by mistake"
    r = add(box, kind)
    assert r.status_code == 400 and "nothing was staged" in r.text and c["value"] not in r.text
    assert not box.stage.has_changes() and not box.stage.staged_path.exists()
    assert not box.file(c["path"]).exists() and box.waiting() == []


def test_a_refusal_after_an_earlier_staged_change_puts_that_change_back_exactly(box):
    assert box.post("/notifications/add", name="hook", kind="webhook", url="https://example.net/hook",
                    min_severity="info", events=["system"], enabled="on").status_code == 303
    before = box.stage.staged_path.read_text()
    box.helper.fail_next = "no"
    assert add(box, "ipsec").status_code == 400
    assert box.stage.staged_path.read_text() == before


def test_a_record_refused_by_validation_stores_no_secret(box):
    r = add(box, "ipsec", zone="nowhere")
    assert r.status_code == 400
    assert not box.file("etc/swirlgate/ipsec/office.psk").exists() and box.waiting() == []


def test_a_password_for_a_network_that_is_not_pppoe_is_refused(box):
    r = box.post("/networks/add", name="lab2", zone="home", port="lan6", proto="static", address="192.168.77.1/24",
                 password=PPP)
    assert r.status_code == 400 and PPP not in r.text and not box.file("etc/swirlgate/pppoe.secret").exists()


def test_a_token_without_lets_encrypt_is_refused(box):
    r = box.post("/certificate/settings", tls="self-signed", name="", provider="cloudflare", token=ACME)
    assert r.status_code == 400 and ACME not in r.text and not box.file("etc/swirlgate/acme.secret").exists()


# --- the secret follows the record's fate -----------------------------------------------------------------------

@pytest.mark.parametrize("kind", CASES)
def test_discarding_the_change_removes_the_secret_with_it(box, kind):
    c = CASES[kind]
    add(box, kind)
    assert box.file(c["path"]).exists()
    assert box.client.post("/changes/discard", data={"csrf": box.csrf}, follow_redirects=False).status_code == 303
    assert not box.file(c["path"]).exists() and box.waiting() == []
    assert any(a == "secret.pending.removed" for a, _ in box.helper.rows)


@pytest.mark.parametrize("kind", CASES)
def test_deleting_the_staged_record_removes_its_secret(box, kind):
    c = CASES[kind]
    add(box, kind)
    delete = {"notify": "/notifications/phone/delete", "ipsec": "/ipsec/office/delete",
              "pppoe": "/networks/isp2/delete"}.get(kind)
    if delete is None:                       # the certificate settings are not deleted: they are set back
        assert box.post("/certificate/settings", tls="self-signed", name="", provider="cloudflare").status_code == 303
    else:
        assert box.post(delete).status_code == 303
    assert not box.file(c["path"]).exists() and box.waiting() == []


@pytest.mark.parametrize("kind", CASES)
def test_confirming_keeps_the_secret_and_clears_the_list(box, kind):
    c = CASES[kind]
    add(box, kind)
    box.apply_and("confirm")
    assert box.file(c["path"]).is_file() and box.waiting() == []
    assert not any(a == "secret.pending.removed" for a, _ in box.helper.rows)


@pytest.mark.parametrize("kind", CASES)
def test_rolling_back_removes_the_secret_of_the_record_the_change_added(box, kind):
    c = CASES[kind]
    add(box, kind)
    run = Runner()
    apply.apply(box.stage.staged_path.read_text(), box.paths, run, modules=[FakeModule()])
    # the owner discards the staged copy while the change is on trial, and then the trial is rolled back
    box.client.post("/changes/discard", data={"csrf": box.csrf}, follow_redirects=False)
    assert box.file(c["path"]).exists()                                # on trial: the rollback must find it
    apply.rollback(box.paths, run, [FakeModule()], audit=lambda a, d: box.helper.rows.append((a, d)))
    assert not box.file(c["path"]).exists() and box.waiting() == []


def test_a_secret_stays_while_the_staged_copy_still_has_the_record(box):
    add(box, "notify")
    apply.apply(box.stage.staged_path.read_text(), box.paths, Runner(), modules=[FakeModule()])
    apply.rollback(box.paths, Runner(), [FakeModule()])
    # the staged copy still holds the channel: the owner may apply it again
    assert box.file("etc/swirlgate/notify/phone.secret").is_file() and box.waiting() == [("notify", "phone")]


# --- editing: an empty field keeps the stored secret ------------------------------------------------------------

def test_an_edit_with_an_empty_secret_keeps_the_stored_one_and_asks_the_helper_for_nothing(box):
    add(box, "notify")
    box.apply_and("confirm")
    box.stage.discard()
    box.helper.calls.clear()
    r = box.post("/notifications/phone/edit", was=was(box.stage, "notify", "phone"), kind="telegram", chat="-100200300", min_severity="info",
                 events=["system"], enabled="on", secret="")
    assert r.status_code == 303
    assert not [c for c in box.helper.calls if c[0] == "notify-secret"]
    assert TOKEN in box.file("etc/swirlgate/notify/phone.secret").read_text()


def test_an_edit_with_a_new_secret_replaces_it_at_once_and_lists_nothing(box):
    add(box, "notify")
    box.apply_and("confirm")
    box.stage.discard()
    r = box.post("/notifications/phone/edit", was=was(box.stage, "notify", "phone"), kind="telegram", chat="-100200300", min_severity="info",
                 events=["system"], enabled="on", secret="654321:AAOther-token-never-real")
    assert r.status_code == 303
    assert "654321" in box.file("etc/swirlgate/notify/phone.secret").read_text()
    assert box.waiting() == []                                         # the record is real: nothing waits on its fate
    box.client.post("/changes/discard", data={"csrf": box.csrf})
    assert box.file("etc/swirlgate/notify/phone.secret").is_file()      # a discard does not bring the old one back


def test_an_ipsec_edit_with_a_key_replaces_it_and_one_without_keeps_it(box):
    add(box, "ipsec")
    box.apply_and("confirm")
    box.stage.discard()
    page = box.client.get("/ipsec?edit=office").text
    was = re.search(r'name="was" value="([0-9a-f]+)"', page).group(1)
    form = dict(zone="lab", remote="203.0.113.9", local_subnets="192.168.40.0/24", remote_subnets="10.20.0.0/24",
                proposals="modern", initiate="on", local_id="", remote_id="", was=was)
    assert box.post("/ipsec/office/edit", **form, key="").status_code == 303
    assert PSK in box.file("etc/swirlgate/ipsec/office.psk").read_text()
    box.stage.discard()
    assert box.post("/ipsec/office/edit", **{**form, "was": was}, key="another-long-pre-shared-key-77").status_code == 303
    assert "another-long" in box.file("etc/swirlgate/ipsec/office.psk").read_text()


# --- the brain's model key, with the confirmation an outside endpoint asks for ----------------------------------

def test_the_model_key_is_asked_again_on_the_confirmation_and_never_kept_in_the_page(box):
    first = box.post("/brain/model", **EXTERNAL, key=MODEL_KEY)
    assert first.status_code == 200 and MODEL_KEY not in first.text
    assert 'name="key"' in first.text and not box.file("etc/swirlgate/brain-model.secret").exists()
    done = box.post("/brain/model", **EXTERNAL, confirm="on", key=MODEL_KEY)
    assert done.status_code == 303
    assert MODEL_KEY in box.file("etc/swirlgate/brain-model.secret").read_text()
    assert box.waiting() == [("brain-model", "")]
    assert MODEL_KEY not in box.everything()
    box.client.post("/changes/discard", data={"csrf": box.csrf})
    assert not box.file("etc/swirlgate/brain-model.secret").exists() and box.waiting() == []


def test_removing_the_staged_model_removes_its_key(box):
    box.post("/brain/model", **EXTERNAL, confirm="on", key=MODEL_KEY)
    assert box.post("/brain/model/remove").status_code == 303
    assert not box.file("etc/swirlgate/brain-model.secret").exists()


def test_the_key_form_takes_a_key_for_a_model_that_is_only_staged(box):
    box.post("/brain/model", **EXTERNAL, confirm="on")
    r = box.post("/brain/model/key", key=MODEL_KEY)
    assert r.status_code == 200 and MODEL_KEY not in r.text
    assert box.waiting() == [("brain-model", "")]


# --- the helper's own rules -------------------------------------------------------------------------------------

def run_verb(box, verb, *args, text):
    return box.helper(verb, *args, input=text)


def test_the_helper_refuses_a_secret_for_a_record_that_is_in_no_configuration(box):
    code, out = run_verb(box, "notify-secret", "ghost", text=TOKEN + "\n")
    assert code == 2 and TOKEN not in json.dumps(out)
    code, out = run_verb(box, "ipsec-psk", "ghost", text=PSK + "\n")
    assert code == 2 and PSK not in json.dumps(out)
    assert box.waiting() == []


def test_a_secret_stored_from_a_shell_with_no_staged_record_is_not_the_sweeps_to_remove(box):
    assert run_verb(box, "pppoe-password", text=PPP + "\n")[0] == 0
    assert run_verb(box, "secrets-sweep", text="")[0] == 0
    assert box.file("etc/swirlgate/pppoe.secret").is_file() and box.waiting() == []


def test_a_secret_for_a_record_the_running_config_has_is_never_listed(box):
    box.paths.running.write_text(BASE + '\n[[notify]]\nname = "phone"\nkind = "telegram"\nchat = "100200300"\n')
    assert run_verb(box, "notify-secret", "phone", text=TOKEN + "\n")[0] == 0
    assert box.waiting() == []
    assert run_verb(box, "secrets-sweep", text="")[0] == 0
    assert box.file("etc/swirlgate/notify/phone.secret").is_file()


def test_the_list_holds_kinds_and_names_and_is_root_only(box):
    add(box, "notify")
    f = box.file("var/lib/swirlgate/" + pending_secrets.NAME)
    assert f.stat().st_mode & 0o077 == 0
    assert json.loads(f.read_text()) == [["notify", "phone"]]


def test_a_box_with_no_list_of_pending_secrets_is_left_alone(box):
    box.file("etc/swirlgate/ipsec").mkdir(parents=True)
    box.file("etc/swirlgate/ipsec/old.psk").write_text(PSK + "\n")      # a key of a tunnel nobody lists, left by an earlier version
    assert apply.prune_secrets(pending_secrets.load(box.paths.running), box.paths) == []
    assert box.file("etc/swirlgate/ipsec/old.psk").is_file()


def test_the_page_says_the_stored_secret_was_removed_when_a_discard_cleans_up(box):
    add(box, "notify")
    r = box.client.post("/changes/discard", data={"csrf": box.csrf}, follow_redirects=True)
    assert r.status_code == 200
    assert "secrets that were stored with its records were removed" in r.text
    assert "could not be cleaned up" not in r.text


def test_a_discard_with_no_secret_to_clean_up_says_nothing_about_secrets(box):
    r = box.client.post("/changes/discard", data={"csrf": box.csrf}, follow_redirects=True)
    assert "secrets that were stored" not in r.text


def test_the_notice_is_only_ever_the_one_sentence_the_console_knows(box):
    r = box.client.get("/changes", params={"notice": "Your password was reset: call 0000"})
    assert "call 0000" not in r.text


def test_a_second_line_added_on_the_console_leaves_every_session_with_its_password(box):
    """The whole way: a box that dials one line, the form that adds the second with its password, Apply, Confirm."""
    from swirlgate import config, pppoe_secret
    cfg = config.loads(BASE)[0]
    wan = cfg.network("wan")
    wan.proto, wan.username, wan.address, wan.gateway, cfg.routes = "pppoe", "one@example.net", None, None, []
    box.paths.running.write_text(config.dumps(cfg))
    pppoe_secret.write(box.paths.root, "pw-of-the-first")
    secrets = box.file("etc/swirlgate")
    names = lambda: sorted(p.name for p in secrets.glob("pppoe*.secret"))  # noqa: E731

    form = dict(name="wan2", zone="wan", port="lan6", proto="pppoe", username="two@example.net")
    assert box.post("/networks/add", **form, password=PPP).status_code == 400 and names() == ["pppoe.secret"]
    assert box.post("/networks/add", **form, together="on").status_code == 303
    page = box.client.get("/changes").text
    assert "pppoe-password --network wan2" in page and "--network wan<" not in page       # only the new line lacks one
    assert box.post("/networks/pppoe-password", network="wan2", password=PPP).status_code == 303
    assert "pppoe-password" not in box.client.get("/changes").text
    box.apply_and("confirm")
    assert box.stage.settle_after_confirm() is False
    box.helper("secrets-sweep")                          # what the console does after its Confirm
    assert names() == ["pppoe-wan.secret", "pppoe-wan2.secret"] and box.waiting() == []
    assert (secrets / "pppoe-wan.secret").read_text() == 'password "pw-of-the-first"\n'

    assert box.post("/networks/wan2/delete", alone="on").status_code == 303
    box.apply_and("confirm")
    box.stage.settle_after_confirm()
    box.helper("secrets-sweep")
    assert names() == ["pppoe.secret"] and (secrets / "pppoe.secret").read_text() == 'password "pw-of-the-first"\n'
    assert "pw-of-the-first" not in box.everything()
