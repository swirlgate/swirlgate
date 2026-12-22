"""Dynamic DNS: the [ddns] keys, the Cloudflare client against a fake transport, what the updater decides to send,
the rendered settings, the units, the doctor check and the helper's verbs. Names under example.org, addresses from
the documentation ranges."""
import io
import os
import json
import subprocess
from pathlib import Path

import pytest

from swirlgate import apply, config, ddns, ddns_secret, doctor, priv, verbs
from swirlgate.modules import ddns as ddns_module

ROOT = Path(__file__).resolve().parent.parent
TOKEN = "cf-token-not-real-0123456789"
NAME = "home.example.org"

NETS = '''
[[port]]
name = "lan1"
mac = "02:00:00:00:00:01"

[[zone]]
name = "wan"

[[network]]
name = "wan"
ports = ["lan1"]
proto = "dhcp"
zone = "wan"
'''
PPPOE = NETS.replace('proto = "dhcp"', 'proto = "pppoe"\nusername = "user@example.org"')


def _errors(text: str, base: str = NETS) -> list[str]:
    cfg, errors = config.loads(base + text)
    return [str(e) for e in errors + config.validate(cfg) if "ddns" in str(e)]


# --- config ------------------------------------------------------------------------------------

def test_no_section_renders_nothing():
    cfg, errors = config.loads(NETS)
    assert errors == [] and cfg.ddns is None
    assert ddns_module.MODULE.render(cfg) == {}


def test_the_narrowest_section_is_valid_and_the_provider_default_stays_out_of_the_file():
    text = f'\n[ddns]\nname = "{NAME}"\n'
    assert _errors(text) == []
    cfg, _ = config.loads(NETS + text)
    assert (cfg.ddns.provider, cfg.ddns.zone, cfg.ddns.network) == ("cloudflare", None, None)
    dumped = config.dumps(cfg)
    assert "[ddns]" in dumped and "provider" not in dumped.split("[ddns]")[1]
    assert config.loads(dumped)[0].ddns == cfg.ddns


@pytest.mark.parametrize("name", ["home", "Home.example.org", "home.example.org.", "*.example.org", "a b.example.org",
                                  "192.0.2.1", "home.example.org/x"])
def test_the_name_must_be_a_lower_case_fqdn(name):
    assert _errors(f'\n[ddns]\nname = "{name}"\n')


def test_unknown_provider_is_refused_with_the_known_ones():
    errs = _errors(f'\n[ddns]\nname = "{NAME}"\nprovider = "nonesuch"\n')
    assert errs and '"cloudflare"' in errs[0]


def test_the_name_is_required_and_unknown_keys_are_refused():
    assert _errors('\n[ddns]\nprovider = "cloudflare"\n')
    assert _errors(f'\n[ddns]\nname = "{NAME}"\nttl = 60\n') == ["ddns.ttl: unknown key"]


def test_the_zone_must_contain_the_name():
    assert _errors(f'\n[ddns]\nname = "{NAME}"\nzone = "example.org"\n') == []
    assert _errors(f'\n[ddns]\nname = "example.org"\nzone = "example.org"\n') == []
    assert _errors(f'\n[ddns]\nname = "{NAME}"\nzone = "example.net"\n')
    assert _errors(f'\n[ddns]\nname = "{NAME}"\nzone = "ample.org"\n')


def test_the_uplink_is_named_when_there_is_more_than_one_and_must_be_one():
    two = NETS + '''
[[port]]
name = "lan2"
mac = "02:00:00:00:00:02"

[[network]]
name = "backup"
ports = ["lan2"]
proto = "dhcp"
zone = "wan"
'''
    assert "more than one uplink" in _errors(f'\n[ddns]\nname = "{NAME}"\n', two)[0]
    assert _errors(f'\n[ddns]\nname = "{NAME}"\nnetwork = "backup"\n', two) == []
    assert _errors(f'\n[ddns]\nname = "{NAME}"\nnetwork = "nonesuch"\n', two)
    assert "no uplink" in _errors(f'\n[ddns]\nname = "{NAME}"\n', "")[0]


def test_control_characters_are_refused():
    assert _errors(f'\n[ddns]\nname = "{NAME}\\nx"\n')


# --- the module --------------------------------------------------------------------------------

def test_the_module_renders_the_device_and_nothing_secret():
    cfg, _ = config.loads(PPPOE + f'\n[ddns]\nname = "{NAME}"\nzone = "example.org"\n')
    files = ddns_module.MODULE.render(cfg)
    assert list(files) == [ddns.SETTINGS]
    doc = json.loads(files[ddns.SETTINGS])
    assert doc == {"provider": "cloudflare", "name": NAME, "network": "wan", "device": "ppp-wan", "zone": "example.org"}
    cfg, _ = config.loads(NETS + f'\n[ddns]\nname = "{NAME}"\n')
    assert json.loads(ddns_module.MODULE.render(cfg)[ddns.SETTINGS])["device"] == "lan1"


def test_the_updater_is_started_without_waiting_when_the_file_changes():
    assert ddns_module.MODULE.reload({ddns.SETTINGS}) == [["systemctl", "start", "--no-block", ddns.UNIT]]
    assert ddns_module.MODULE.reload({Path("/etc/other")}) == []


def test_the_module_is_registered_with_apply():
    from swirlgate.modules import all_modules
    assert "ddns" in [m.name for m in all_modules()]


# --- the public address rule -------------------------------------------------------------------

@pytest.mark.parametrize("address", ["10.1.2.3", "172.16.0.9", "172.31.255.1", "192.168.99.5", "100.64.0.2", "100.127.255.254",
                                     "127.0.0.1", "169.254.1.1", "0.1.2.3", "224.0.0.1", "240.0.0.1"])
def test_private_shared_and_special_addresses_are_not_published(address):
    assert ddns.public_problem(address)


@pytest.mark.parametrize("address", ["192.0.2.10", "198.51.100.7", "203.0.113.9", "172.32.0.1", "100.128.0.1", "100.63.255.1"])
def test_other_addresses_are_published(address):
    assert ddns.public_problem(address) is None


def test_cgnat_is_named_as_such():
    assert "carrier-grade NAT" in ddns.public_problem("100.64.0.2")


def ip_json(*addrs):
    return json.dumps([{"ifname": "ppp-wan", "addr_info": [{"family": "inet", "local": a} for a in addrs]}])


def test_the_uplink_address_is_read_from_the_kernel_not_from_a_service():
    seen = []

    def run(argv):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, ip_json("192.168.1.2", "203.0.113.9"), "")
    assert ddns.uplink_address("ppp-wan", run) == "203.0.113.9"          # a public one wins over the first
    assert seen == [["ip", "-j", "-4", "addr", "show", "dev", "ppp-wan", "scope", "global"]]
    assert ddns.uplink_address("ppp-wan", lambda a: subprocess.CompletedProcess(a, 0, ip_json("100.64.0.2"), "")) == "100.64.0.2"
    assert ddns.uplink_address("ppp-wan", lambda a: subprocess.CompletedProcess(a, 1, "", "no device")) is None
    assert ddns.uplink_address("ppp-wan", lambda a: subprocess.CompletedProcess(a, 0, "[]", "")) is None
    assert ddns.uplink_address("ppp-wan", lambda a: subprocess.CompletedProcess(a, 0, "not json", "")) is None


# --- the Cloudflare client ---------------------------------------------------------------------

class Fake:
    """A transport that answers by (method, path) and keeps every request."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, method, url, headers, body, timeout):
        path = url.split("/client/v4", 1)[1]
        self.calls.append((method, path, headers, json.loads(body) if body else None, timeout))
        answer = self.routes[(method, path.split("?")[0])] if (method, path.split("?")[0]) in self.routes else self.routes[(method, path)]
        if isinstance(answer, list):
            answer = answer.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        status, doc = answer
        return status, json.dumps(doc).encode() if not isinstance(doc, bytes) else doc

    def writes(self):
        return [(m, p, b) for m, p, _, b, _ in self.calls if m != "GET"]


def ok(result):
    return 200, {"success": True, "errors": [], "result": result}


ZONE = ("GET", "/zones")
RECS = ("GET", "/zones/z1/dns_records")


def record(content, rid="r1", proxied=True):
    return {"id": rid, "type": "A", "name": NAME, "content": content, "proxied": proxied, "ttl": 1}


def test_a_record_that_already_has_the_address_is_not_written():
    fake = Fake({ZONE: ok([{"id": "z1"}]), RECS: ok([record("203.0.113.9")])})
    assert ddns.Cloudflare(TOKEN, fake).sync(NAME, None, "203.0.113.9") == "unchanged"
    assert fake.writes() == []


def test_a_different_address_is_one_patch_of_the_content_only():
    fake = Fake({ZONE: ok([{"id": "z1"}]), RECS: ok([record("198.51.100.1")]),
                 ("PATCH", "/zones/z1/dns_records/r1"): ok(record("203.0.113.9"))})
    assert ddns.Cloudflare(TOKEN, fake).sync(NAME, None, "203.0.113.9") == "updated"
    assert fake.writes() == [("PATCH", "/zones/z1/dns_records/r1", {"content": "203.0.113.9"})]   # proxied and ttl stay


def test_a_missing_record_is_created_unproxied_with_a_short_ttl():
    fake = Fake({ZONE: ok([{"id": "z1"}]), RECS: ok([]), ("POST", "/zones/z1/dns_records"): ok(record("203.0.113.9"))})
    assert ddns.Cloudflare(TOKEN, fake).sync(NAME, None, "203.0.113.9") == "created"
    assert fake.writes() == [("POST", "/zones/z1/dns_records",
                              {"type": "A", "name": NAME, "content": "203.0.113.9", "ttl": 120, "proxied": False})]


def test_the_lookup_asks_for_that_name_and_type_only_and_never_lists_or_deletes():
    fake = Fake({ZONE: ok([{"id": "z1"}]), RECS: ok([record("203.0.113.9")])})
    ddns.Cloudflare(TOKEN, fake).sync(NAME, None, "203.0.113.9")
    queries = [p for _, p, *_ in fake.calls]
    assert any("type=A" in p and f"name={NAME}" in p for p in queries if "dns_records" in p)
    assert not [c for c in fake.calls if c[0] == "DELETE"]


def test_the_zone_is_found_by_the_longest_suffix_the_token_sees():
    fake = Fake({ZONE: [ok([]), ok([]), ok([{"id": "z1"}])], RECS: ok([record("203.0.113.9")])})
    ddns.Cloudflare(TOKEN, fake).sync("a.b.example.org", None, "203.0.113.9")
    zone_queries = [p for _, p, *_ in fake.calls if p.startswith("/zones?")]
    assert [q.split("name=")[1].split("&")[0] for q in zone_queries] == ["a.b.example.org", "b.example.org", "example.org"]


def test_a_configured_zone_is_the_only_one_asked_for():
    fake = Fake({ZONE: ok([{"id": "z1"}]), RECS: ok([record("203.0.113.9")])})
    ddns.Cloudflare(TOKEN, fake).sync(NAME, "example.org", "203.0.113.9")
    assert [p for _, p, *_ in fake.calls if p.startswith("/zones?")] == ["/zones?name=example.org&status=active"]


def test_no_zone_is_a_clear_error():
    fake = Fake({ZONE: ok([])})
    with pytest.raises(ddns.DdnsError, match="no zone for home.example.org"):
        ddns.Cloudflare(TOKEN, fake).sync(NAME, None, "203.0.113.9")


def test_two_records_of_one_name_are_not_guessed_between():
    fake = Fake({ZONE: ok([{"id": "z1"}]), RECS: ok([record("198.51.100.1", "r1"), record("198.51.100.2", "r2")])})
    with pytest.raises(ddns.DdnsError, match="2 A records"):
        ddns.Cloudflare(TOKEN, fake).sync(NAME, None, "203.0.113.9")
    assert fake.writes() == []


@pytest.mark.parametrize("status", [401, 403])
def test_a_refused_token_says_so_without_the_token(status):
    fake = Fake({ZONE: (status, {"success": False, "errors": [{"code": 9109, "message": f"bad {TOKEN}"}]})})
    with pytest.raises(ddns.DdnsError) as e:
        ddns.Cloudflare(TOKEN, fake).sync(NAME, None, "203.0.113.9")
    assert str(status) in str(e.value) and "Zone → DNS → Edit" in str(e.value) and TOKEN not in str(e.value)
    assert len(fake.calls) == 1                                       # a refusal is not retried


def test_the_provider_message_is_cleaned_of_the_token_and_control_characters():
    fake = Fake({ZONE: (400, {"success": False, "errors": [{"code": 1, "message": f"x {TOKEN}\n\x1b[31my"}]})})
    with pytest.raises(ddns.DdnsError) as e:
        ddns.Cloudflare(TOKEN, fake).sync(NAME, None, "203.0.113.9")
    assert TOKEN not in str(e.value) and "\n" not in str(e.value) and "\x1b" not in str(e.value)


def test_a_timeout_is_tried_once_more_and_then_reported():
    fake = Fake({ZONE: [TimeoutError("timed out"), TimeoutError("timed out")]})
    with pytest.raises(ddns.DdnsError, match="failed \\(TimeoutError\\)"):
        ddns.Cloudflare(TOKEN, fake).sync(NAME, None, "203.0.113.9")
    assert len(fake.calls) == 2


def test_a_momentary_failure_is_retried_once_and_succeeds():
    fake = Fake({ZONE: [(502, b"bad gateway"), ok([{"id": "z1"}])], RECS: ok([record("203.0.113.9")])})
    assert ddns.Cloudflare(TOKEN, fake).sync(NAME, None, "203.0.113.9") == "unchanged"


def test_every_request_has_a_timeout_and_the_token_only_in_the_header():
    fake = Fake({ZONE: ok([{"id": "z1"}]), RECS: ok([record("203.0.113.9")])})
    ddns.Cloudflare(TOKEN, fake).sync(NAME, None, "203.0.113.9")
    for _, path, headers, body, timeout in fake.calls:
        assert headers["Authorization"] == f"Bearer {TOKEN}" and TOKEN not in path and timeout == ddns.TIMEOUT


# --- what the updater decides ------------------------------------------------------------------

SETTINGS = {"provider": "cloudflare", "name": NAME, "network": "wan", "device": "ppp-wan"}


def run_update(state, address, now=1_900_000_000, forced=False, token=TOKEN, routes=None):
    fake = Fake(routes or {ZONE: ok([{"id": "z1"}]), RECS: ok([record("203.0.113.9")])})
    return ddns.update(SETTINGS, token, address, state, now, forced, fake), fake


def test_a_first_run_asks_the_provider_and_records_the_result():
    new, fake = run_update({}, "203.0.113.9")
    assert new["ok"] is True and new["address"] == "203.0.113.9" and new["action"] == "unchanged"
    assert new["checked_at"] == 1_900_000_000 and new["name"] == NAME and new["error"] is None
    assert fake.calls


def test_a_good_recent_answer_for_the_same_address_makes_no_request():
    state, _ = run_update({}, "203.0.113.9")
    new, fake = run_update(state, "203.0.113.9", now=1_900_000_000 + 600)
    assert new is state and fake.calls == []


def test_the_slow_check_asks_again_after_the_recheck_interval():
    state, _ = run_update({}, "203.0.113.9")
    new, fake = run_update(state, "203.0.113.9", now=1_900_000_000 + ddns.RECHECK_AFTER + 1)
    assert fake.calls and new["checked_at"] == 1_900_000_000 + ddns.RECHECK_AFTER + 1


def test_a_new_address_is_sent_at_once_and_remembered_as_a_change():
    state, _ = run_update({}, "203.0.113.9")
    routes = {ZONE: ok([{"id": "z1"}]), RECS: ok([record("203.0.113.9")]), ("PATCH", "/zones/z1/dns_records/r1"): ok(record("198.51.100.7"))}
    new, fake = run_update(state, "198.51.100.7", now=1_900_000_100, routes=routes)
    assert new["address"] == "198.51.100.7" and new["action"] == "updated" and new["changed_at"] == 1_900_000_100
    assert len(fake.writes()) == 1


def test_a_forced_run_asks_even_when_nothing_is_due():
    state, _ = run_update({}, "203.0.113.9")
    _, fake = run_update(state, "203.0.113.9", now=1_900_000_030, forced=True)
    assert fake.calls


def test_a_private_address_is_never_sent_and_the_reason_is_recorded():
    new, fake = run_update({}, "100.64.0.2")
    assert fake.calls == [] and new["ok"] is False and new["private"] is True
    assert "carrier-grade NAT" in new["error"] and new["local"] == "100.64.0.2"
    new, fake = run_update({}, "192.168.1.2")
    assert fake.calls == [] and "not a public address" in new["error"]


def test_no_address_on_the_uplink_is_recorded():
    new, fake = run_update({}, None)
    assert fake.calls == [] and new["ok"] is False and "ppp-wan" in new["error"]


def test_an_address_that_is_back_after_a_redial_clears_the_failure_without_a_request():
    """The run at the moment of a redial finds no address and records it; the next run, in the same second, finds
    the address that is already published. It asks nothing and the state is good again, not held for the retry
    wait."""
    good, _ = run_update({}, "203.0.113.9")
    gone, _ = run_update(good, None, now=1_900_000_100)
    assert gone["ok"] is False and gone["address"] == "203.0.113.9"
    back, fake = run_update(gone, "203.0.113.9", now=1_900_000_100)
    assert fake.calls == [] and back["ok"] is True and back["error"] is None
    assert back["address"] == "203.0.113.9" and back["local"] == "203.0.113.9" and back["checked_at"] == good["checked_at"]


def test_a_new_address_after_a_redial_is_sent_at_once():
    good, _ = run_update({}, "203.0.113.9")
    gone, _ = run_update(good, None, now=1_900_000_100)
    routes = {ZONE: ok([{"id": "z1"}]), RECS: ok([record("203.0.113.9")]), ("PATCH", "/zones/z1/dns_records/r1"): ok(record("198.51.100.7"))}
    back, fake = run_update(gone, "198.51.100.7", now=1_900_000_101, routes=routes)
    assert fake.calls and back["ok"] is True and back["address"] == "198.51.100.7"


def test_no_token_is_recorded_and_nothing_is_sent():
    new, fake = run_update({}, "203.0.113.9", token=None)
    assert fake.calls == [] and new["ok"] is False and "no API token" in new["error"]


def test_a_failure_keeps_the_last_good_address_and_waits_before_trying_again():
    good, _ = run_update({}, "203.0.113.9")
    bad_routes = {ZONE: (403, {"success": False, "errors": []})}
    bad, _ = run_update(good, "198.51.100.7", now=1_900_000_100, routes=bad_routes)
    assert bad["ok"] is False and bad["address"] == "203.0.113.9" and TOKEN not in json.dumps(bad)
    soon, fake = run_update(bad, "198.51.100.7", now=1_900_000_110)
    assert soon is bad and fake.calls == []
    routes = {ZONE: ok([{"id": "z1"}]), RECS: ok([record("203.0.113.9")]), ("PATCH", "/zones/z1/dns_records/r1"): ok(record("198.51.100.7"))}
    later, fake = run_update(bad, "198.51.100.7", now=1_900_000_100 + ddns.RETRY_AFTER, routes=routes)
    assert fake.calls and later["ok"] is True


def test_the_state_file_round_trips_and_a_broken_one_is_empty(tmp_path):
    f = tmp_path / "state.json"
    assert ddns.read_state(f) == {}
    ddns.write_state({"ok": True, "address": "203.0.113.9"}, f)
    assert ddns.read_state(f) == {"ok": True, "address": "203.0.113.9"} and (f.stat().st_mode & 0o777) == 0o664
    f.write_text("[1]")
    assert ddns.read_state(f) == {}


def test_settings_of_an_unknown_provider_are_not_read(tmp_path):
    f = tmp_path / "ddns.json"
    f.write_text(json.dumps(SETTINGS))
    assert ddns.read_settings(f)["name"] == NAME
    f.write_text(json.dumps({**SETTINGS, "provider": "nonesuch"}))
    assert ddns.read_settings(f) is None
    f.write_text("nonsense")
    assert ddns.read_settings(f) is None


def test_every_configured_provider_has_a_client():
    assert set(ddns.PROVIDERS) == set(config.DDNS_PROVIDERS)


# --- the secret --------------------------------------------------------------------------------

def test_the_token_is_stored_root_only_and_checked(tmp_path):
    path = ddns_secret.write(tmp_path, TOKEN, chown=lambda p: None)
    assert path == tmp_path / "etc/swirlgate/ddns.secret" and path.read_text() == TOKEN + "\n"
    assert (path.stat().st_mode & 0o777) == 0o600
    assert ddns_secret.read_token(tmp_path) == TOKEN and ddns_secret.is_set(tmp_path)
    for bad in ("short", "has space in it 123", 'quote"d-token-0123456', "x" * 300, "new\nline-token-0123456"):
        with pytest.raises(ddns_secret.SecretError):
            ddns_secret.write(tmp_path, bad, chown=lambda p: None)
    assert ddns_secret.remove(tmp_path) is True and ddns_secret.remove(tmp_path) is False
    assert not ddns_secret.is_set(tmp_path) and ddns_secret.read_token(tmp_path) is None


def test_the_token_travels_in_the_backup_with_the_rest_of_etc_swirlgate():
    from swirlgate import backup
    assert backup.__doc__ and "etc/swirlgate/" in backup.__doc__
    assert ddns_secret.SECRET.startswith("etc/swirlgate/")


# --- the helper's verbs ------------------------------------------------------------------------

class Runner:
    def __init__(self, ip_out=""):
        self.calls, self.ip_out = [], ip_out

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, self.ip_out, "")


@pytest.fixture
def box(tmp_path):
    p = apply.Paths(root=tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(NETS + f'\n[ddns]\nname = "{NAME}"\n')
    return p


def ask(box, verb, text, monkeypatch, capsys, run=None):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))
    code = priv.main([verb], paths=box, run=run or Runner())
    return code, capsys.readouterr().out


def test_the_verbs_are_in_the_table_as_the_console_may_use_them():
    assert verbs.VERBS["ddns-status"].read_only and verbs.VERBS["ddns-status"].console
    s = verbs.VERBS["ddns-secret"]
    assert s.stdin == verbs.STDIN_SECRET and s.clears and s.console and not s.argnames
    assert verbs.VERBS["ddns-update"].console and not verbs.VERBS["ddns-update"].read_only


def test_ddns_secret_stores_the_token_and_never_prints_it(box, monkeypatch, capsys):
    code, out = ask(box, "ddns-secret", TOKEN + "\n", monkeypatch, capsys)
    assert code == 0 and json.loads(out) == {"set": True} and TOKEN not in out
    assert (box.root / ddns_secret.SECRET).read_text() == TOKEN + "\n"
    code, out = ask(box, "ddns-secret", "\n", monkeypatch, capsys)
    assert code == 0 and json.loads(out) == {"set": False, "removed": True} and not (box.root / ddns_secret.SECRET).exists()


def test_ddns_secret_refuses_a_bad_token_and_no_input(box, monkeypatch, capsys):
    code, out = ask(box, "ddns-secret", "has space 0123456789\n", monkeypatch, capsys)
    assert code == 2 and "8-256 characters" in json.loads(out)["error"] and "has space" not in out
    code, out = ask(box, "ddns-secret", "", monkeypatch, capsys)
    assert code == 2 and "got no input" in json.loads(out)["error"]
    assert not (box.root / ddns_secret.SECRET).exists()


def test_ddns_status_reads_the_applied_settings_and_the_state_and_no_token(box, monkeypatch, capsys):
    settings = box.real(ddns.SETTINGS)
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text(json.dumps(SETTINGS))
    state = box.real(ddns.STATE)
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text(json.dumps({"ok": True, "address": "203.0.113.9", "name": NAME, "provider": "cloudflare"}))
    ddns_secret.write(box.root, TOKEN, chown=lambda p: None)
    code, out = ask(box, "ddns-status", "", monkeypatch, capsys, Runner(ip_json("203.0.113.9")))
    st = json.loads(out)
    assert code == 0 and st["enabled"] and st["secret_set"] and st["local"] == "203.0.113.9" and st["problem"] is None
    assert st["state"]["address"] == "203.0.113.9" and TOKEN not in out


def test_the_state_of_another_name_is_not_shown(tmp_path):
    (tmp_path / "run/swirlgate").mkdir(parents=True)
    (tmp_path / "run/swirlgate/ddns.json").write_text(json.dumps(SETTINGS))
    (tmp_path / "var/lib/swirlgate/ddns").mkdir(parents=True)
    (tmp_path / "var/lib/swirlgate/ddns/state.json").write_text(json.dumps({"ok": True, "address": "x", "name": "old.example.org",
                                                                            "provider": "cloudflare"}))
    assert ddns.status(tmp_path, Runner(""))["state"] == {}


def test_ddns_update_without_an_applied_section_is_refused(box, monkeypatch, capsys):
    run = Runner()
    code, out = ask(box, "ddns-update", "", monkeypatch, capsys, run)
    assert code == 2 and "apply" in json.loads(out)["error"] and run.calls == []


def test_ddns_update_leaves_the_marker_and_starts_the_unit_and_answers_the_state(box, monkeypatch, capsys):
    settings = box.real(ddns.SETTINGS)
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text(json.dumps(SETTINGS))
    run = Runner(ip_json("203.0.113.9"))
    code, out = ask(box, "ddns-update", "", monkeypatch, capsys, run)
    assert code == 0 and ["systemctl", "start", ddns.UNIT] in run.calls
    assert box.real(ddns.FORCE).exists() and json.loads(out)["enabled"] is True


# --- the units ---------------------------------------------------------------------------------

def unit(name):
    out = {}
    for line in (ROOT / "packaging/systemd" / name).read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out.setdefault(k, []).append(v)
    return out


def test_the_service_is_a_sandboxed_oneshot_as_the_unprivileged_user_that_writes_only_its_state():
    s = unit("swirlgate-ddns.service")
    assert s["Type"] == ["oneshot"] and s["User"] == ["swirlgate"] and s["Group"] == ["swirlgate"]
    assert s["ExecStart"] == ["/usr/bin/python3 -m swirlgate.ddns update"]
    assert s["ConditionPathExists"] == [str(ddns.SETTINGS), "/etc/" + ddns_secret.SECRET.split("/", 1)[1]]
    assert s["ReadWritePaths"] == [str(ddns.STATE_DIR)]
    assert s["CapabilityBoundingSet"] == [""] and s["ProtectSystem"] == ["strict"] and s["NoNewPrivileges"] == ["yes"]
    assert "AF_NETLINK" in s["RestrictAddressFamilies"][0] and "AF_INET" in s["RestrictAddressFamilies"][0]
    assert s["StartLimitIntervalSec"] == ["0"]


def test_the_service_lets_ip_give_up_its_capabilities():
    """`ip` calls capset as it starts and prints nothing when the call is refused, which the updater reads as an
    uplink without an address. The allow line has to come after the line that takes @privileged away."""
    s = unit("swirlgate-ddns.service")
    filters = s["SystemCallFilter"]
    assert filters[-1] == "capset" and any(f.startswith("~") and "@privileged" in f for f in filters[:-1])
    assert s["CapabilityBoundingSet"] == [""] and s["AmbientCapabilities"] == [""]


def test_the_timer_runs_every_five_minutes_and_the_path_unit_watches_the_two_places_an_address_change_shows():
    t = unit("swirlgate-ddns.timer")
    assert t["OnUnitActiveSec"] == ["300"] and t["WantedBy"] == ["timers.target"]
    p = unit("swirlgate-ddns.path")
    assert set(p["PathChanged"]) == {"/run/systemd/netif/links", "/run/swirlgate/uplink-dns"}
    assert p["Unit"] == ["swirlgate-ddns.service"]
    assert p["PathChanged"] == unit("swirlgate-uplink-dns.path")["PathChanged"]


def test_the_package_makes_the_state_directory_enables_the_units_and_the_doctor_watches_the_timer():
    postinst = (ROOT / "packaging/debian/postinst").read_text()
    assert "-g swirlgate /var/lib/swirlgate/ddns" in postinst
    assert "systemctl enable swirlgate-ddns.path" in postinst and "systemctl start swirlgate-ddns.path" in postinst
    assert postinst.count("swirlgate-ddns.timer") == 2
    assert "swirlgate-ddns.timer" in doctor.PACKAGE_TIMERS
    assert "swirlgate-ddns.path" in (ROOT / "packaging/debian/prerm").read_text()


# --- the doctor --------------------------------------------------------------------------------

NOW = 1_900_000_000


def tree(root, local="203.0.113.9", state=None, token=True, enabled=True):
    if enabled:
        (root / "run/swirlgate").mkdir(parents=True, exist_ok=True)
        (root / "run/swirlgate/ddns.json").write_text(json.dumps(SETTINGS))
    if state is not None:
        d = root / "var/lib/swirlgate/ddns"
        d.mkdir(parents=True, exist_ok=True)
        (d / "state.json").write_text(json.dumps({"name": NAME, "provider": "cloudflare", **state}))
    if token:
        ddns_secret.write(root, TOKEN, chown=lambda p: None)
    return lambda argv: subprocess.CompletedProcess(argv, 0, ip_json(local) if local else "[]", "")


def check(root, run):
    return doctor.check_ddns(root, run, NOW)


GOOD = {"ok": True, "address": "203.0.113.9", "checked_at": NOW - 100, "attempt_at": NOW - 100}


def test_quiet_when_dynamic_dns_is_off(tmp_path):
    assert check(tmp_path, tree(tmp_path, enabled=False)).level == "skip"


def test_ok_when_the_name_follows_the_uplink(tmp_path):
    c = check(tmp_path, tree(tmp_path, state=GOOD))
    assert c.level == "ok" and NAME in c.detail and "203.0.113.9" in c.detail


def test_ok_before_the_first_update_has_run(tmp_path):
    assert check(tmp_path, tree(tmp_path)).level == "ok"


def test_warns_when_the_token_is_missing(tmp_path):
    c = check(tmp_path, tree(tmp_path, state=GOOD, token=False))
    assert c.level == "warn" and "no API token" in c.detail and "ddns-secret" in c.fix


def test_warns_when_the_last_update_failed(tmp_path):
    c = check(tmp_path, tree(tmp_path, state={**GOOD, "ok": False, "error": "Cloudflare refused the token (HTTP 403)"}))
    assert c.level == "warn" and "last update failed" in c.detail and "HTTP 403" in c.detail and "journalctl" in c.fix


def test_warns_when_the_name_has_an_old_address(tmp_path):
    c = check(tmp_path, tree(tmp_path, local="198.51.100.7", state={**GOOD, "attempt_at": NOW - 3600, "checked_at": NOW - 3600}))
    assert c.level == "warn" and "203.0.113.9" in c.detail and "198.51.100.7" in c.detail


def test_a_fresh_difference_is_not_yet_a_warning(tmp_path):
    assert check(tmp_path, tree(tmp_path, local="198.51.100.7", state=GOOD)).level == "ok"


def test_warns_that_a_cgnat_uplink_cannot_keep_the_name(tmp_path):
    c = check(tmp_path, tree(tmp_path, local="100.64.0.2", state={"ok": False, "error": "x", "private": True}))
    assert c.level == "warn" and "cannot be kept" in c.detail and "carrier-grade NAT" in c.detail


def test_warns_when_the_uplink_has_no_address(tmp_path):
    c = check(tmp_path, tree(tmp_path, local=None, state=GOOD))
    assert c.level == "warn" and "no IPv4 address" in c.detail


def test_the_check_is_in_the_run_and_the_token_never_in_a_detail(tmp_path):
    run = tree(tmp_path, state={**GOOD, "ok": False, "error": "failed"})
    assert TOKEN not in json.dumps(check(tmp_path, run).__dict__)
    import inspect
    assert "check_ddns(root, run)" in inspect.getsource(doctor.run_all)


# --- who can read the token --------------------------------------------------------------------

def test_the_verb_writes_root_only_and_asks_for_root_as_owner(tmp_path, monkeypatch):
    owners = []
    monkeypatch.setattr(ddns_secret.shutil, "chown", lambda p, user=None, group=None: owners.append((user, group)))
    monkeypatch.setattr(ddns_secret.os, "geteuid", lambda: 0)
    path = ddns_secret.write(tmp_path, TOKEN)
    assert owners == [("root", "root")] and (path.stat().st_mode & 0o777) == 0o600


def test_the_unit_hands_the_token_over_as_a_credential_and_is_skipped_without_one():
    s = unit("swirlgate-ddns.service")
    assert s["LoadCredential"] == [f"{ddns_secret.CREDENTIAL}:/etc/swirlgate/ddns.secret"]
    assert "/etc/swirlgate/ddns.secret" in s["ConditionPathExists"]       # absent token: skipped, not failed
    assert not any(k.startswith(("InaccessiblePaths", "TemporaryFileSystem")) for k in s)   # the credentials stay visible


def test_the_updater_reads_the_unit_credential_when_there_is_one(tmp_path, monkeypatch):
    cred = tmp_path / "cred"
    cred.mkdir()
    (cred / ddns_secret.CREDENTIAL).write_text(TOKEN + "\n")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(cred))
    assert ddns_secret.read_token(tmp_path) == TOKEN                      # nothing under tmp_path: the file is not read
    (cred / ddns_secret.CREDENTIAL).unlink()
    assert ddns_secret.read_token(tmp_path) is None                       # no credential: the clean "no token" state
    ddns_secret.write(tmp_path, "otherTOKEN-0123456789", chown=lambda p: None)
    assert ddns_secret.read_token(tmp_path) is None                       # under systemd the file is not a fallback
    monkeypatch.delenv("CREDENTIALS_DIRECTORY")
    assert ddns_secret.read_token(tmp_path) == "otherTOKEN-0123456789"    # outside systemd: the file itself


def test_a_run_without_a_credential_ends_quietly_in_the_no_token_state(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    new = ddns.update(SETTINGS, ddns_secret.read_token("/"), "203.0.113.9", {}, 1_900_000_000, False)
    assert new["ok"] is False and "no API token is stored" in new["error"]


def test_whether_a_token_is_set_is_known_without_reading_the_file(tmp_path, monkeypatch):
    ddns_secret.write(tmp_path, TOKEN, chown=lambda p: None)
    secret = tmp_path / ddns_secret.SECRET
    real_open, real_read = open, Path.read_text

    def guarded_open(file, *a, **k):
        assert str(file) != str(secret), "the token file was opened"
        return real_open(file, *a, **k)

    def guarded_read(self, *a, **k):
        assert self != secret, "the token file was read"
        return real_read(self, *a, **k)
    monkeypatch.setattr("builtins.open", guarded_open)
    monkeypatch.setattr(Path, "read_text", guarded_read)
    assert ddns_secret.is_set(tmp_path) is True
    assert ddns.status(tmp_path, lambda argv: subprocess.CompletedProcess(argv, 0, "[]", ""))["secret_set"] is True
    c = doctor.check_ddns(tmp_path, lambda argv: subprocess.CompletedProcess(argv, 0, "[]", ""), 1_900_000_000)
    assert "no API token" not in c.detail


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
def test_the_status_works_on_a_file_this_user_cannot_read(tmp_path):
    path = ddns_secret.write(tmp_path, TOKEN, chown=lambda p: None)
    path.chmod(0)
    assert ddns_secret.is_set(tmp_path) and ddns_secret.read_token(tmp_path) is None
    assert ddns.status(tmp_path, lambda argv: subprocess.CompletedProcess(argv, 0, "[]", ""))["secret_set"] is True


def _tighten(tmp_path, mode):
    """Run postinst's token step on a copy of the file system under tmp_path (chown is a no-op for a test user)."""
    text = (ROOT / "packaging/debian/postinst").read_text()
    block = text[text.index("    if [ -f /etc/swirlgate/ddns.secret ]"):text.index("    # MCP and the brain")]
    secret = tmp_path / "ddns.secret"
    if mode is not None:
        secret.write_text(TOKEN + "\n")
        secret.chmod(mode)
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    (bindir / "chown").write_text("#!/bin/sh\nexit 0\n")
    (bindir / "chown").chmod(0o755)
    script = tmp_path / "step.sh"
    script.write_text("set -e\n" + block.replace("/etc/swirlgate/ddns.secret", str(secret)) + "\necho done\n")
    r = subprocess.run(["sh", str(script)], capture_output=True, text=True,
                       env={"PATH": f"{bindir}:/usr/bin:/bin"})
    return r, secret


def test_the_upgrade_tightens_a_group_readable_token_and_is_quiet_without_one(tmp_path):
    r, secret = _tighten(tmp_path, 0o640)
    assert r.returncode == 0 and r.stdout == "done\n" and r.stderr == "" and (secret.stat().st_mode & 0o777) == 0o600
    r, secret = _tighten(tmp_path, 0o600)                       # again: nothing changes
    assert r.returncode == 0 and r.stderr == "" and (secret.stat().st_mode & 0o777) == 0o600
    secret.unlink()
    r, _ = _tighten(tmp_path, None)
    assert r.returncode == 0 and r.stdout == "done\n" and r.stderr == ""
