"""The channel against a fake HTTPS firewall on 127.0.0.1 (a throwaway certificate)."""
import pytest

from agent_fakes import FAKE_TOKEN, firewall  # noqa: F401  (the fixture)
from swirlagent import channel


def make(fw, **kw):
    return channel.Channel(kw.get("url", fw.url), kw.get("fingerprint", fw.fingerprint), kw.get("token", FAKE_TOKEN))


def test_a_pinned_call_returns_the_structured_content(firewall):
    out = make(firewall).call("heartbeat", {"agent_version": "1"})
    assert out["mode"] == "management"
    path, headers, body = firewall.requests[-1]
    assert path == "/mcp" and headers["Authorization"] == "Bearer " + FAKE_TOKEN
    assert body["method"] == "tools/call" and body["params"] == {"name": "heartbeat", "arguments": {"agent_version": "1"}}


def test_the_fingerprint_may_be_written_with_colons_and_capitals(firewall):
    fp = firewall.fingerprint.upper()
    fp = ":".join(fp[i:i + 2] for i in range(0, len(fp), 2))
    assert make(firewall, fingerprint=fp).call("heartbeat")["mode"] == "management"


def test_tools_lists_name_description_schema(firewall):
    assert make(firewall).tools() == [{"name": "heartbeat", "description": "alive", "schema": {"type": "object"}}]


def test_a_pin_mismatch_stops_before_anything_is_sent(firewall):
    with pytest.raises(channel.PinMismatch) as e:
        make(firewall, fingerprint="00" * 32).call("heartbeat")
    assert "sudo swirlagent unpair, then pair" in str(e.value) and "key" in str(e.value)
    assert "certificate" not in str(e.value) and len(str(e.value)) <= 200     # the log line holds all of it
    assert firewall.requests == []                 # not even the token went out
    assert isinstance(e.value, channel.ChannelDown)


def test_a_401_is_unauthorized_and_says_to_pair_again(firewall):
    with pytest.raises(channel.Unauthorized) as e:
        make(firewall, token="swirlgate_brain_wrong").call("heartbeat")
    text = str(e.value)
    # both causes, each with its own remedy, within the log's 200 characters
    assert "[brain] left its running config, apply it again" in text and "sudo swirlagent unpair, then pair" in text
    assert len(text) <= 200


def test_a_tool_error_is_tool_refused_with_the_servers_text(firewall):
    firewall.tool_results["heartbeat"] = {"content": [{"type": "text", "text": "no brain is paired"}], "isError": True}
    with pytest.raises(channel.ToolRefused, match="no brain is paired"):
        make(firewall).call("heartbeat")


def test_a_json_rpc_error_is_tool_refused(firewall):
    firewall.rpc_errors["status"] = "tool 'status' needs scope 'brain'"
    with pytest.raises(channel.ToolRefused, match="needs scope"):
        make(firewall).call("status")


def test_a_server_error_is_channel_down(firewall):
    firewall.status = 503
    with pytest.raises(channel.ChannelDown):
        make(firewall).call("heartbeat")


def test_a_timeout_is_channel_down(firewall, monkeypatch):
    monkeypatch.setattr(channel, "READ_TIMEOUT", 0.3)
    firewall.delay = 5
    with pytest.raises(channel.ChannelDown, match="timed out"):
        make(firewall).call("heartbeat")


def test_nobody_listening_is_channel_down(firewall):
    url = firewall.url
    firewall.stop()
    with pytest.raises(channel.ChannelDown, match="cannot connect"):
        make(firewall, url=url).call("heartbeat")


def test_the_environment_proxy_is_not_used(firewall, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
    assert make(firewall).call("heartbeat")["mode"] == "management"


def test_the_token_is_not_in_the_repr_or_the_error(firewall):
    ch = make(firewall)
    assert FAKE_TOKEN not in repr(ch)
    firewall.status = 503
    with pytest.raises(channel.ChannelDown) as e:
        ch.call("heartbeat")
    assert FAKE_TOKEN not in str(e.value)


def test_only_https_urls_are_accepted():
    with pytest.raises(channel.ChannelDown):
        channel.Channel("http://127.0.0.1:1", "00" * 32, FAKE_TOKEN)


def test_peek_returns_the_fingerprint_and_the_address_without_sending(firewall):
    fp, addr = channel.peek(firewall.url)
    assert fp == firewall.fingerprint and addr == "127.0.0.1"
    assert firewall.requests == []


def test_a_token_given_as_a_callable_is_read_at_each_call_and_its_failure_sends_nothing(firewall):
    ch = channel.Channel(firewall.url, firewall.fingerprint, lambda: FAKE_TOKEN)
    assert ch.call("heartbeat")["mode"] == "management"

    def unreadable():
        raise channel.TokenUnreadable("the token file cannot be read")
    n = len(firewall.requests)
    with pytest.raises(channel.TokenUnreadable) as e:
        channel.Channel(firewall.url, firewall.fingerprint, unreadable).call("heartbeat")
    assert isinstance(e.value, channel.ChannelDown) and len(firewall.requests) == n


# --- the pin is the console's public key, not its certificate ----------------------------------

def test_the_key_pin_is_the_sha256_of_the_subject_public_key_info_as_openssl_prints_it(firewall):
    from agent_fakes import key_pin_with_openssl
    import ssl
    der = ssl.PEM_cert_to_DER_cert(firewall.crt.read_text())
    assert channel.key_pin_of(der) == key_pin_with_openssl(firewall.crt) == firewall.fingerprint
    assert channel.key_pin_of(der) != firewall.cert_hash
    assert channel.peek(firewall.url)[0] == firewall.fingerprint


def test_a_renewed_certificate_with_the_same_key_passes(firewall, tmp_path):
    cert_hash, key_pin = firewall.renew(tmp_path, same_key=True)
    assert cert_hash != firewall.cert_hash and key_pin == firewall.fingerprint
    assert make(firewall).call("heartbeat")["mode"] == "management"


def test_a_different_key_is_a_hard_stop_before_anything_is_sent(firewall, tmp_path):
    _, key_pin = firewall.renew(tmp_path, same_key=False)
    assert key_pin != firewall.fingerprint
    with pytest.raises(channel.PinMismatch) as e:
        make(firewall).call("heartbeat")
    assert "sudo swirlagent unpair, then pair" in str(e.value) and firewall.requests == []


def test_a_certificate_pin_from_an_old_pairing_upgrades_to_the_key_pin_once(firewall, tmp_path):
    seen = []
    ch = channel.Channel(firewall.url, None, FAKE_TOKEN, cert_pin=firewall.cert_hash, on_upgrade=seen.append)
    assert ch.call("heartbeat")["mode"] == "management"
    assert seen == [firewall.fingerprint]
    ch.call("heartbeat")
    assert seen == [firewall.fingerprint]                       # once
    # after the upgrade only the key counts: a renewed certificate with the same key is fine
    firewall.renew(tmp_path, same_key=True)
    assert ch.call("heartbeat")["mode"] == "management"


def test_an_old_certificate_pin_that_does_not_match_is_a_hard_stop(firewall):
    seen = []
    ch = channel.Channel(firewall.url, None, FAKE_TOKEN, cert_pin="00" * 32, on_upgrade=seen.append)
    with pytest.raises(channel.PinMismatch):
        ch.call("heartbeat")
    assert seen == [] and firewall.requests == []


def test_after_an_upgrade_the_old_certificate_alone_is_no_longer_enough(firewall, tmp_path):
    ch = channel.Channel(firewall.url, None, FAKE_TOKEN, cert_pin=firewall.cert_hash)
    ch.call("heartbeat")
    firewall.renew(tmp_path, same_key=False)                    # a new key, though...
    with pytest.raises(channel.PinMismatch):
        ch.call("heartbeat")


def test_the_cli_keeps_the_upgrade_in_the_state_directory_and_logs_it_once(tmp_path, monkeypatch, firewall, capsys):
    import json
    from swirlagent import cli, paths
    for var, name in (("SWIRLAGENT_ETC", "etc"), ("SWIRLAGENT_STATE", "state")):
        (tmp_path / name).mkdir()
        monkeypatch.setenv(var, str(tmp_path / name))
    paths.pairing_file().write_text(json.dumps({"url": firewall.url, "fingerprint": firewall.cert_hash, "name": "b"}))
    ch = cli._channel(paths.load_pairing())
    paths.token_file().write_text(FAKE_TOKEN + "\n")
    paths.token_file().chmod(0o400)
    ch.call("heartbeat")
    assert json.loads(paths.pin_file().read_text())["key_pin"] == firewall.fingerprint
    assert capsys.readouterr().err.count("pin_upgraded") == 1
    # the next process starts with the key pin and the old hash is not consulted
    key, cert = paths.pins(paths.load_pairing())
    assert (key, cert) == (firewall.fingerprint, None)
    cli._channel(paths.load_pairing()).call("heartbeat")
    assert "pin_upgraded" not in capsys.readouterr().err


def test_the_doctor_looks_at_an_old_pin_without_swapping_it(tmp_path, monkeypatch, firewall, capsys):
    """`sudo swirlagent doctor` does not upgrade the pin: an upgrade by root would leave pin.json root:root with no
    pin_upgraded line, and the doctor would never show its own "paired before key pins" warning."""
    import json
    from swirlagent import doctor, paths
    for var, name in (("SWIRLAGENT_ETC", "etc"), ("SWIRLAGENT_STATE", "state")):
        (tmp_path / name).mkdir()
        monkeypatch.setenv(var, str(tmp_path / name))
    paths.pairing_file().write_text(json.dumps({"url": firewall.url, "fingerprint": firewall.cert_hash, "name": "b"}))
    paths.token_file().write_text(FAKE_TOKEN + "\n")
    paths.token_file().chmod(0o400)
    assert doctor.open_channel(paths.load_pairing()).call("heartbeat")["mode"] == "management"
    assert not paths.pin_file().exists() and "pin_upgraded" not in capsys.readouterr().err
    assert paths.pins(paths.load_pairing()) == (None, firewall.cert_hash)            # still the old pairing
    monkeypatch.setattr(doctor, "peek", lambda url: (firewall.fingerprint, "127.0.0.1"))
    monkeypatch.setattr(doctor, "owner", lambda p: {"pairing.json": ("root", "swirlagent", 0o640),
                                                    "token": ("swirlagent", "swirlagent", 0o400)}[p.name])
    monkeypatch.setenv("SWIRLAGENT_UNIT_DROPIN", str(tmp_path))
    (tmp_path / "10-addresses.conf").write_text("[Service]\nIPAddressAllow=127.0.0.1\n")
    c = doctor.check_pairing(paths.load_pairing(), None)
    assert c.level == "warn" and "paired before key pins" in c.detail


def test_the_checkup_command_does_not_swap_an_old_pin_either(tmp_path, monkeypatch):
    """`sudo swirlagent checkup` runs as root too."""
    from swirlagent import cli
    seen = []
    monkeypatch.setattr(cli, "_channel", lambda pairing, upgrade=True: seen.append(upgrade) or (_ for _ in ()).throw(
        channel.ChannelDown("stop here")))
    monkeypatch.setattr(cli.paths, "load_pairing", lambda: {"url": "https://192.0.2.1:8443", "name": "b"})
    from agent_fakes import FakeSystemctl, FakeTerminal
    assert cli.main(["checkup", "--no-send"], term=FakeTerminal(), ctl=FakeSystemctl()) == 3
    assert seen == [False]
