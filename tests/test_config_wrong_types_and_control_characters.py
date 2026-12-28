"""A value of the wrong TOML type, or a string with a line break in it, is a refusal that names the key: never a
traceback, and never a line smuggled into a rendered file. The type sweep runs over every key of the reference
(tools/config-keys.toml) through the same checks `swirlgate validate` runs and, when they pass, the render."""
import copy
import tomllib
from pathlib import Path

import pytest

from swirlgate import apply, config, configcheck
from swirlgate.addons import ai
from tests.conftest import EXAMPLE

KEYS = tomllib.loads((Path(__file__).resolve().parent.parent / "tools" / "config-keys.toml").read_text())
BASE = tomllib.loads(EXAMPLE.read_text())
WRONG = (["x"], True, 7, "x", {"a": 1}, 1.5, [1], [[1]], [], "x\n", -1, 0)
ARRAYS = {"port", "vlan", "network", "route", "host", "zone", "forwarding", "rule", "redirect", "quarantine",
          "block_feed", "notify", "dns_record", "wireguard", "wireguard_peer", "ipsec", "ssh_key"}


def slot(data: dict, section: str) -> dict:
    """The table (the first of an array of tables) of `section` in `data`, made when the document has none."""
    if section == "dhcp":
        return data.setdefault("dhcp", {}).setdefault("home", {})
    if section in ARRAYS or section in ("dns.feed", "dns.doh", "dns.policy"):
        holder = data.setdefault("dns", {}) if section.startswith("dns.") else data
        items = holder.setdefault(section.split(".")[-1], [])
        if not items:
            items.append({})
        return items[0]
    table = data
    for part in section.split("."):
        table = table.setdefault(part, {})
    return table


def everything(data: dict) -> list:
    cfg, errors = config.parse(copy.deepcopy(data))
    errors = list(errors) + ai.config_errors(cfg, running=None)
    errors += [e for m in apply.all_modules() for e in m.validate(cfg)]
    if not errors:
        apply.render(cfg)
    return errors


CASES = [(s, k) for s, t in KEYS.items() if s != "_page" for k in t if k != "_"]


@pytest.mark.parametrize("section,key", CASES, ids=[f"{s}.{k}" for s, k in CASES])
def test_a_wrong_type_for_any_key_is_a_refusal_not_a_traceback(section, key):
    for value in WRONG:
        data = copy.deepcopy(BASE)
        slot(data, section)[key] = value
        everything(data)             # raises on a traceback


@pytest.mark.parametrize("text,path", [
    ('[[zone]]\nname = ["dmz"]\ninput = "drop"\n', "zone[5].name"),
    ('[[wireguard]]\nname = "wg0"\naddress = "10.9.0.1/24"\nzone = "lan"\nlisten_port = true\n', "wireguard[0].listen_port"),
    ('[[network]]\nname = "x"\nports = "lan1"\nzone = "lan"\n', "network[4].ports"),
])
def test_a_wrong_type_names_its_key(text, path):
    _, errors = config.loads(EXAMPLE.read_text() + "\n" + text)
    assert any(str(e).startswith(path) or e.path == path for e in errors), [str(e) for e in errors]


@pytest.mark.parametrize("section,key,value", [
    ("suricata", "drop", ["re:x\n1000001"]),
    ("suricata", "disable", ["1000001\n1000002"]),
    ("zone", "name", "dmz\nforward = accept"),
    ("host", "name", "nas\nserver=198.51.100.1"),
    ("network", "username", "a\nb"),
    ("dns", "upstream", ["198.51.100.1\nserver=198.51.100.2"]),
    ("system", "hostname", "gw\n[Service]"),
    ("quarantine", "note", "ok\x1b[31m"),
    ("quarantine", "note", "one two"),
    ("rule", "name", "a\tb"),
    ("ntp", "servers", ["pool.example\nserver evil"]),
])
def test_a_string_with_a_line_break_or_control_character_is_refused(section, key, value):
    data = copy.deepcopy(BASE)
    slot(data, section)[key] = value
    if section == "suricata":
        data["suricata"].update(enabled=True, networks=["home"])
    errors = everything(data)
    assert any("control character" in str(e) for e in errors), [str(e) for e in errors]


def test_a_control_character_in_a_key_is_refused_too():
    data = copy.deepcopy(BASE)
    data.setdefault("suricata", {})["a\nb"] = 1
    assert any("control character" in str(e) for e in config.parse(data)[1])


def test_plain_text_with_spaces_and_non_ascii_letters_stays_valid():
    data = copy.deepcopy(BASE)
    slot(data, "quarantine").update(mac="02:00:5e:00:53:99", name="kid-tablet", note="Misafirin tableti — ok")
    assert [e for e in config.parse(data)[1] if "quarantine" in e.path] == []


@pytest.mark.parametrize("pattern,text", [
    (config.NAME_RE, "lan\n"), (config.MAC_RE, "02:00:00:00:00:01\n"), (config.HOSTNAME_RE, "gw\n"),
    (config.PORTSPEC_RE, "80\n"), (config.RULE_NAME_RE, "r\n"), (config.TIME_RE, "07:00\n"),
    (config.PORTRANGE_RE, "80\n"), (config.WG_NAME_RE, "wg0\n"), (config.ZONE_RE, "Europe/Berlin\n"),
    (config.KEYMAP_RE, "us\n"), (config.DOMAIN_RE, "example.org\n"), (config.ENDPOINT_RE, "h.example:80\n"),
    (config.LEASE_RE, "12h\n"), (config.LEASE_RE, "infinite\n"), (config.EMAIL_RE, "a@example.org\n"),
    (config.CERT_PATH_RE, "/etc/x\n"), (config.WG_KEY_RE, "A" * 42 + "A=\n"),
])
def test_an_anchored_pattern_does_not_accept_a_trailing_newline(pattern, text):
    assert pattern.match(text) is None
    assert pattern.match(text.rstrip("\n")) is not None or pattern in (config.WG_KEY_RE,)


def test_the_other_validators_patterns_do_not_accept_a_trailing_newline():
    from swirlgate import accepted, blockfeed, brain, brain_model, mcp_tokens, notify_secret, pppoe_secret, users
    for pattern, ok in ((users.USERNAME, "ab"), (brain.NAME_RE, "x"), (mcp_tokens.NAME_RE, "x"),
                        (notify_secret.NAME_RE, "x"), (notify_secret.SECRET_RE, "x"), (brain_model.KEY_RE, "x"),
                        (accepted.CHECK_RE, "x"), (pppoe_secret.PASSWORD_RE, "x"), (blockfeed.MAC_RE, "02:00:00:00:00:01")):
        assert pattern.match(ok) is not None and pattern.match(ok + "\n") is None, pattern.pattern


def test_a_mistyped_address_of_a_network_with_dhcp_is_named_and_not_a_crash():
    text = EXAMPLE.read_text().replace('address = "192.168.30.1/24"', 'address = "192.168.3o.1/24"')
    _, errors = config.loads(text)
    assert any(e.path == "network[1].address" for e in errors)


@pytest.mark.parametrize("text", ["a = " + "9" * 5000, "a = " + "[" * 5000, "a = " + "{a = " * 5000, "[" + ".".join("a" * 5000) + "]"],
                         ids=["a number of 5000 digits", "lists", "tables", "a dotted name"])
def test_a_document_python_itself_gives_up_on_is_a_syntax_error(text):
    with pytest.raises(tomllib.TOMLDecodeError):
        config.loads(text)
    _, problems, _ = configcheck.examine(text)
    assert len(problems) == 1


@pytest.mark.parametrize("old, new, path", [
    ('dest_port = "80,443"', 'dest_port = "\u0668\u0660"', "rule["),
    ('lease = "12h"', 'lease = "\u0661\u0662h"', "dhcp."),
])
def test_digits_nft_and_dnsmasq_do_not_read_are_refused(old, new, path):
    text = EXAMPLE.read_text()
    assert old in text
    _, errors = config.loads(text.replace(old, new))
    assert errors and all(e.path.startswith(path) for e in errors)
