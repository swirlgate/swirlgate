"""The console answers only under names that are the box's own (swirlgate/web/hostcheck.py)."""
import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from swirlgate import config  # noqa: E402
from swirlgate.config import Console  # noqa: E402
from swirlgate.web import hostcheck  # noqa: E402
from swirlgate.web.app import create_app  # noqa: E402
from swirlgate.web.staging import Staging  # noqa: E402
from tests.web_util import FakePriv, env  # noqa: E402,F401

BASE = """
[system]
hostname = "fw1"

[console]
tls = "self-signed"
name = "fw.example.net"
allowed_hosts = ["console.proxy.example"]

[[dns_record]]
name = "gate.example.net"
ip = "192.0.2.10"

[[dns_record]]
name = "apps.example.org"
ip = "192.0.2.11"
subdomains = true

[dns]
rebind_domains = ["split.example.com"]
"""


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.delenv(hostcheck.ESCAPE_ENV, raising=False)
    running = tmp_path / "swirlgate.toml"
    running.write_text(BASE)
    stage = Staging(tmp_path / "console", running=running, priv=FakePriv())
    app = create_app(tmp_path / "console", stage, sys_root=tmp_path, docs_dir=tmp_path / "none")
    return app, stage, running


def ask(app, host, path="/healthz", method="get", **kw):
    client = TestClient(app, base_url="https://swirlgate.test")
    headers = {} if host is None else {"Host": host}
    return getattr(client, method)(path, headers=headers, **kw)


@pytest.mark.parametrize("host", [
    "192.0.2.1", "192.0.2.1:8443", "198.51.100.77:8443", "[2001:db8::1]", "[2001:db8::1]:8443", "[::1]:8443",
    "localhost", "localhost:8443", "LOCALHOST", "x.localhost",
    "fw1", "fw1:8443", "fw1.local", "FW1.Local.",
    "fw.example.net", "fw.example.net:8443", "console.proxy.example",
    "gate.example.net", "apps.example.org", "deep.apps.example.org", "split.example.com", "a.b.split.example.com",
])
def test_a_name_or_address_of_the_box_is_answered(box, host):
    assert ask(box[0], host).status_code == 200


@pytest.mark.parametrize("host", [
    "attacker.example", "attacker.example:8443", "fw1.attacker.example", "fw.example.net.attacker.example",
    "xapps.example.org", "other.example.net", "gate.example.net.evil.test", "evilsplit.example.com",
    "192.0.2.1.nip.example", "2001:db8::1", "fw1:port", "fw1:99999999", "a b", "fw1/x",
    "user@fw1", "fw1,attacker.example", "-fw1", "fw1..local",
])
def test_any_other_host_is_refused(box, host):
    r = ask(box[0], host)
    assert r.status_code == 421 and "version" not in r.text.lower()


@pytest.mark.parametrize("header", ["[2001:db8::1", "[2001:db8::1]x", "[2001:db8::1]:", "[nothex]", ":8443", "fw1:"])
def test_a_malformed_host_is_not_parsed(header):
    assert hostcheck.parse(header) is None


@pytest.mark.parametrize("path", ["/healthz", "/login", "/setup", "/", "/static/missing.css", "/docs/",
                                  "/mcp", "/brain", "/changes", "/nope"])
def test_every_route_refuses_a_foreign_host_before_any_page_logic(box, path):
    assert ask(box[0], "attacker.example", path).status_code == 421
    assert ask(box[0], "attacker.example", path, method="post", data={"a": "b"}).status_code == 421


def test_the_refusal_carries_the_security_headers_and_no_server_banner(box):
    r = ask(box[0], "attacker.example")
    assert r.headers["x-frame-options"] == "DENY" and "content-security-policy" in r.headers
    assert "server" not in r.headers


def test_a_request_without_a_host_is_answered(box):
    check = hostcheck.HostCheck(box[1])
    assert check.allowed(None) and check.allowed("")


def test_the_box_s_own_kernel_name_is_answered(tmp_path, monkeypatch):
    monkeypatch.delenv(hostcheck.ESCAPE_ENV, raising=False)
    stage = Staging(tmp_path / "console", running=tmp_path / "none.toml", priv=FakePriv())
    check = hostcheck.HostCheck(stage, hostname=lambda: "Edge-Box.Corp.Example")
    assert all(check.allowed(h) for h in ("edge-box", "edge-box.local", "edge-box.corp.example", "192.0.2.5"))
    assert not check.allowed("corp.example") and not check.allowed("attacker.example")


def test_first_boot_with_no_config_answers_to_addresses_and_the_built_in_names_only(tmp_path, monkeypatch):
    monkeypatch.delenv(hostcheck.ESCAPE_ENV, raising=False)
    stage = Staging(tmp_path / "console", running=tmp_path / "missing.toml", priv=FakePriv())
    check = hostcheck.HostCheck(stage, hostname=lambda: "swirlgate")
    assert check.allowed("192.0.2.1:8443") and check.allowed("[2001:db8::1]:8443")
    assert check.allowed("swirlgate") and check.allowed("localhost")
    assert not check.allowed("attacker.example")


def test_setup_and_sign_in_work_by_address_before_any_account_exists(box):
    app = box[0]
    client = TestClient(app, base_url="https://192.0.2.1:8443")
    assert client.get("/setup").status_code == 200
    assert client.get("/login", follow_redirects=False).status_code in (200, 303)
    foreign = TestClient(app, base_url="https://attacker.example:8443")
    assert foreign.get("/setup").status_code == 421


def test_a_name_added_by_a_staged_edit_works_before_it_is_applied(box):
    app, stage, running = box
    assert ask(app, "new.example.net").status_code == 421
    stage.write_text(BASE + '\n[[dns_record]]\nname = "new.example.net"\nip = "192.0.2.12"\n')
    assert ask(app, "new.example.net").status_code == 200


def test_a_name_removed_from_the_staged_copy_still_works_while_the_running_config_has_it(box):
    """The change on trial: the running config is what a rollback returns to, so the old name keeps
    answering until the change is confirmed."""
    app, stage, running = box
    stage.write_text(BASE.replace('name = "fw.example.net"', 'name = "other.example.net"'))
    assert ask(app, "fw.example.net").status_code == 200
    assert ask(app, "other.example.net").status_code == 200


def test_a_confirmed_removal_stops_the_name(box):
    app, stage, running = box
    assert ask(app, "gate.example.net").status_code == 200
    running.write_text(BASE.replace('name = "gate.example.net"', 'name = "gone.example.net"'))
    assert ask(app, "gate.example.net").status_code == 421
    assert ask(app, "gone.example.net").status_code == 200


def test_a_config_that_cannot_be_read_keeps_the_last_names(box):
    app, stage, running = box
    assert ask(app, "console.proxy.example").status_code == 200
    running.write_text("this is [not toml")
    assert ask(app, "console.proxy.example").status_code == 200
    assert ask(app, "attacker.example").status_code == 421
    assert ask(app, "192.0.2.1").status_code == 200


def test_the_root_escape_turns_the_check_off(box, monkeypatch):
    monkeypatch.setenv(hostcheck.ESCAPE_ENV, "1")
    assert ask(box[0], "attacker.example").status_code == 200
    monkeypatch.setenv(hostcheck.ESCAPE_ENV, "0")
    assert ask(box[0], "attacker.example").status_code == 421


def test_the_origin_check_still_compares_with_the_host(box):
    """A post under an allowed Host with another site's Origin is still refused by the Origin check."""
    app = box[0]
    client = TestClient(app, base_url="https://192.0.2.1:8443")
    r = client.post("/login", data={"username": "a", "password": "b"},
                    headers={"Origin": "https://attacker.example"})
    assert r.status_code == 403


def test_a_refused_name_is_logged_once(box, capsys):
    app = box[0]
    for _ in range(3):
        ask(app, "attacker.example")
    ask(app, "other.attacker.example")
    err = capsys.readouterr().err
    assert err.count("attacker.example") == 2 and "allowed_hosts" in err


def test_the_certificate_form_keeps_the_allowed_names(env):
    client, csrf, stage, *_ = env
    cfg, _ = stage.load()
    cfg.console = Console(allowed_hosts=["console.proxy.example"], docs_public=True)
    stage.save(cfg)
    r = client.post("/certificate/settings", data={"csrf": csrf, "tls": "self-signed", "name": ""},
                    follow_redirects=False)
    assert r.status_code == 303
    cfg, errors = stage.load()
    assert not errors and cfg.console.allowed_hosts == ["console.proxy.example"] and cfg.console.docs_public


def test_allowed_hosts_is_validated_and_written_only_when_set():
    cfg, errors = config.loads('[console]\nallowed_hosts = ["Bad Name", "ok.example", 5]\n')
    assert any("console.allowed_hosts" in str(e) for e in errors)
    cfg, errors = config.loads('[console]\nallowed_hosts = ["proxy.example"]\n')
    assert not errors and cfg.console.allowed_hosts == ["proxy.example"]
    assert '"proxy.example"' in config.dumps(cfg)
    cfg.console.allowed_hosts = []
    assert "allowed_hosts" not in config.dumps(cfg)
    too_many = ", ".join(f'"h{i}.example"' for i in range(33))
    assert config.loads(f"[console]\nallowed_hosts = [{too_many}]\n")[1]


def test_a_box_without_the_key_loads_as_before():
    cfg, errors = config.loads('[console]\ntls = "self-signed"\ndocs_public = true\n')
    assert not errors and cfg.console.allowed_hosts == []


@pytest.mark.parametrize("host", ["fw1:0", "fw1:65536", "fw1:08443", "fw1:000", "[2001:db8::1]:0", "[2001:db8::1]:65536",
                                  "fw1:١٢٣", "fwK.example.net", "FW1İ", "fw1​", "gate.example.net。"])
def test_a_port_out_of_range_or_with_leading_zeros_and_a_non_ascii_name_are_refused(box, host):
    assert hostcheck.parse(host) is None
    assert ask(box[0], host.encode("utf-8")).status_code == 421


@pytest.mark.parametrize("host", ["fw1:1", "fw1:65535", "[2001:db8::1]:65535"])
def test_the_ends_of_the_port_range_are_answered(box, host):
    assert ask(box[0], host).status_code == 200


def test_the_refusal_says_what_to_do_in_one_sentence(box):
    r = ask(box[0], "attacker.example")
    assert r.status_code == 421 and "[console] allowed_hosts" in r.text and "attacker.example" not in r.text


def test_an_allowed_name_reaches_the_mcp_endpoint_instead_of_the_refusal(box):
    mcp = ask(box[0], "fw.example.net", "/mcp", method="post", json={})
    assert mcp.status_code != 421
    assert ask(box[0], "console.proxy.example", "/mcp", method="post", json={}).status_code != 421
    assert ask(box[0], "attacker.example", "/mcp", method="post", json={}).status_code == 421


def test_the_docs_gates_redirect_stays_on_the_name_it_was_asked_under(box):
    ok = ask(box[0], "fw.example.net", "/docs/", follow_redirects=False)
    assert ok.status_code in (303, 307, 200, 404)
    if "location" in ok.headers:
        assert ok.headers["location"].startswith("/") and "//" not in ok.headers["location"].split("?")[0]
    assert ask(box[0], "attacker.example", "/docs/", follow_redirects=False).status_code == 421
