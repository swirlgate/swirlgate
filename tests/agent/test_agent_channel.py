"""The channel against a fake console on a real Unix socket."""
import os
import socket

import pytest

from agent_fakes import FAKE_TOKEN, firewall, unit_token  # noqa: F401  (the fixtures)
from swirlagent import channel


def make(token=FAKE_TOKEN, path=None):
    return channel.Channel(token, path)


def test_a_call_returns_the_structured_content(firewall):
    out = make().call("heartbeat", {"agent_version": "1"})
    assert out["mode"] == "management"
    path, headers, body = firewall.requests[-1]
    assert path == "/mcp" and headers["Authorization"] == "Bearer " + FAKE_TOKEN and headers["Host"] == "localhost"
    assert body["method"] == "tools/call" and body["params"] == {"name": "heartbeat", "arguments": {"agent_version": "1"}}


def test_the_path_can_be_given(firewall, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_CONSOLE_SOCKET", "/nowhere/agent.sock")
    assert make(path=firewall.path).call("heartbeat")["mode"] == "management"


def test_tools_lists_name_description_schema(firewall):
    assert make().tools() == [{"name": "heartbeat", "description": "alive", "schema": {"type": "object"}}]


def test_a_401_is_unauthorized_and_says_what_to_do(firewall):
    with pytest.raises(channel.Unauthorized) as e:
        make(token="swirlgate_brain_wrong").call("heartbeat")
    text = str(e.value)
    assert "Switch it on under Add-ons" in text and "[brain]" in text and "swirlgate_brain_wrong" not in text
    assert len(text) <= 200 and len(channel.NO_TOKEN) <= 200                  # the log line holds all of it


def test_a_tool_error_is_tool_refused_with_the_servers_text(firewall):
    firewall.tool_results["heartbeat"] = {"content": [{"type": "text", "text": "no brain is paired"}], "isError": True}
    with pytest.raises(channel.ToolRefused, match="no brain is paired"):
        make().call("heartbeat")


def test_a_json_rpc_error_is_tool_refused(firewall):
    firewall.rpc_errors["status"] = "tool 'status' needs scope 'brain'"
    with pytest.raises(channel.ToolRefused, match="needs scope"):
        make().call("status")


def test_a_server_error_is_channel_down(firewall):
    firewall.status = 503
    with pytest.raises(channel.ChannelDown):
        make().call("heartbeat")


REFUSED_NAME = (b"421 Misdirected Request\nThis name is not one the console answers to. Add the name the client asked "
                b"for to [console] allowed_hosts in swirlgate.toml and apply the change.\n")


def test_a_client_error_with_a_short_text_body_says_what_the_body_says(firewall):
    firewall.status, firewall.status_body = 421, REFUSED_NAME
    with pytest.raises(channel.ChannelDown) as e:
        make().call("heartbeat")
    assert "HTTP 421" in str(e.value) and "allowed_hosts" in str(e.value) and "Misdirected" not in str(e.value)


@pytest.mark.parametrize("body", [
    b"<!doctype html><html><body><h1>Bad</h1> allowed_hosts</body></html>",
    b"<p>nope</p>", b"x" * 5000, b"\xff\xfe\x00bad", b"", b"\n \n\t\n"])
def test_a_body_that_is_html_long_binary_or_empty_adds_nothing(firewall, body):
    firewall.status, firewall.status_body = 421, body
    with pytest.raises(channel.ChannelDown) as e:
        make().call("heartbeat")
    assert str(e.value).endswith("HTTP 421 and no JSON-RPC message")


def test_the_bodys_text_is_stripped_of_control_characters_and_cut(firewall):
    firewall.status, firewall.status_body = 400, b"\x1b[31mred\x07 " + b"a" * 400 + b"\n"
    with pytest.raises(channel.ChannelDown) as e:
        make().call("heartbeat")
    text = str(e.value)
    assert "\x1b" not in text and "\x07" not in text and "red" in text and len(text) < 300


def test_a_server_error_body_is_not_quoted(firewall):
    firewall.status, firewall.status_body = 503, b"upstream is down\n"
    with pytest.raises(channel.ChannelDown) as e:
        make().call("heartbeat")
    assert "upstream" not in str(e.value)


def test_a_timeout_is_channel_down(firewall, monkeypatch):
    monkeypatch.setattr(channel, "READ_TIMEOUT", 0.3)
    firewall.delay = 5
    with pytest.raises(channel.ChannelDown, match="timed out"):
        make().call("heartbeat")


def test_nobody_listening_is_channel_down(firewall):
    firewall.stop()                                       # the socket's file stays, as after a killed console
    with pytest.raises(channel.ChannelDown, match="cannot connect"):
        make().call("heartbeat")
    firewall.path.unlink()
    with pytest.raises(channel.ChannelDown, match="cannot connect.*is the console running"):
        make().call("heartbeat")


def test_a_console_that_hangs_up_unread_is_channel_down(firewall):
    """What the console does to a caller that is not the agent's user."""
    firewall.stop()
    firewall.path.unlink()
    import threading
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(str(firewall.path))
        s.listen()
        t = threading.Thread(target=lambda: s.accept()[0].close())
        t.start()
        with pytest.raises(channel.ChannelDown, match="did not answer"):
            make().call("heartbeat")
        t.join(5)


def test_the_environment_proxy_is_not_used(firewall, monkeypatch):
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    assert make().call("heartbeat")["mode"] == "management"


def test_the_token_is_not_in_the_repr_the_error_or_the_log(firewall, capsys):
    from swirlagent import log
    ch = make()
    assert FAKE_TOKEN not in repr(ch)
    seen = []
    for status in (503, 401, 421):
        firewall.status, firewall.status_body = status, b"no"
        with pytest.raises(channel.ChannelDown) as e:
            ch.call("heartbeat")
        seen.append(repr(e.value))
        log.event("heartbeat_failed", error=str(e.value))
    assert FAKE_TOKEN not in "".join(seen) + capsys.readouterr().err


# --- the unit's token --------------------------------------------------------------------------

def test_the_units_token_is_read_at_each_call(firewall, unit_token):
    ch = make(token=channel.unit_token)
    assert ch.call("heartbeat")["mode"] == "management"
    unit_token.unlink()
    n = len(firewall.requests)
    with pytest.raises(channel.TokenUnreadable, match="no credential `token`"):
        ch.call("heartbeat")
    assert len(firewall.requests) == n                    # nothing was sent


def test_without_credentials_nothing_is_sent(firewall, monkeypatch):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    with pytest.raises(channel.TokenUnreadable) as e:
        make(token=channel.unit_token).call("heartbeat")
    assert isinstance(e.value, channel.ChannelDown) and firewall.requests == []


# --- where the socket is -----------------------------------------------------------------------

@pytest.mark.parametrize("mode", [0o770, 0o707, 0o777, 0o1777])
def test_a_directory_others_can_write_gets_no_token(firewall, mode):
    firewall.path.parent.chmod(mode)
    with pytest.raises(channel.ChannelDown, match="nothing was sent"):
        make().call("heartbeat")
    assert firewall.requests == []
    firewall.path.parent.chmod(0o755)                     # the mode it has on a box
    assert make().call("heartbeat")["mode"] == "management"


def test_a_directory_of_the_agents_own_gets_no_token(firewall, monkeypatch):
    monkeypatch.setattr(channel, "_own_uid", os.geteuid)
    with pytest.raises(channel.ChannelDown, match="nothing was sent"):
        make().call("heartbeat")
    assert firewall.requests == []


def test_a_socket_of_the_agents_own_gets_no_token(firewall, monkeypatch):
    real, agent = os.lstat, os.geteuid() + 1

    def lstat(p, **kw):
        st = real(p, **kw)
        return os.stat_result([*st[:4], agent, *st[5:]]) if str(p) == str(firewall.path) else st
    monkeypatch.setattr(channel.os, "lstat", lstat)
    with pytest.raises(channel.ChannelDown, match="not the console's socket"):
        make().call("heartbeat")
    assert firewall.requests == []


def test_a_link_in_place_of_the_socket_or_its_directory_is_not_followed(firewall, tmp_path):
    link = tmp_path / "l"
    link.symlink_to(firewall.path)
    tmp_path.chmod(0o700)
    with pytest.raises(channel.ChannelDown, match="not the console's socket"):
        make(path=link).call("heartbeat")
    directory = tmp_path / "d"
    directory.symlink_to(firewall.path.parent)
    with pytest.raises(channel.ChannelDown, match="nothing was sent"):
        make(path=directory / "agent.sock").call("heartbeat")
    assert firewall.requests == []
