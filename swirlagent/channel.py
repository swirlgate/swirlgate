"""The channel to the console: JSON-RPC over HTTP to `/mcp`, on the console's Unix socket for the agent, with the
pairing's token.

The agent and the console run on the same box, so there is no wire: no TLS, no certificate, no address. Each end knows
the other by something the box itself vouches for:

- the console asks the kernel which user opened the connection, and takes nobody but the agent's; the token then ties
  that user to the pairing;
- the agent looks at where the socket is before it sends the token. Only root and the console's user can make a file in
  the socket's directory, so the listener there is the console. A directory or a socket that belongs to the agent's own
  user, or a directory the group or others can write, could hold anybody's listener: nothing is sent (`_check_place`).

The only connection made is to that socket. Connect timeout 10 s, read timeout 30 s.

  Channel(token, path=None).call(tool, args) -> dict    the tool's `structuredContent`
  Channel(...).tools() -> list of {name, description, schema}   what the server lists now

`token` is the string or a callable that returns it; `unit_token` is the one the agent's unit uses.

Errors: ToolRefused (the server answered "no": a tool error or a JSON-RPC error, with its message), ChannelDown
(nothing usable came back: no console there, a timeout, a bad status; its subclasses Unauthorized and TokenUnreadable
say more)."""
from __future__ import annotations

import http.client
import json
import os
import re
import socket
import stat
from pathlib import Path

from . import paths

CONNECT_TIMEOUT = 10
READ_TIMEOUT = 30
MAX_ANSWER = 4 * 1024 * 1024


# All of it within the log's 200 characters (log._fmt cuts there) and swirlagent status's line, so the remedy is not cut.
TOKEN_REFUSED = ("the console refused the agent's token: the brain was switched off there, or [brain] left the running "
                 "config. Switch it on under Add-ons, or apply [brain] again")
NO_TOKEN = ("no pairing token: swirlagent.service has no credential `token` (it is made when the brain is switched on "
            "under Add-ons; a command by hand needs sudo and the running service)")


class ChannelDown(Exception):
    """No usable answer: the console is not there, too slow, or answered something that is no answer."""


class Unauthorized(ChannelDown):
    """The console refused the token (401/403): the pairing ended there, or [brain] is gone from its config."""


class TokenUnreadable(ChannelDown):
    """The unit has no token to give; nothing was sent."""


class ToolRefused(Exception):
    """The server's `isError` result or JSON-RPC error; the message is the server's. `reason`: why, in
    the firewall's machine-readable words — "offline" (the brain is switched offline), "not_granted" (the mode or
    the grants do not allow the tool), "unknown_tool", "arguments" — or None: the tool itself failed or refused
    for a passing cause (the root helper, an hourly cap), or the firewall did not say. The firewall sends it as the
    JSON-RPC error's `data.reason`; for an older one it is read from its fixed messages."""

    def __init__(self, message: str = "", reason: str | None = None, mode: str | None = None) -> None:
        super().__init__(message)
        self.reason = reason
        self.mode = mode            # for "not_granted", the mode the firewall says does not grant it


REASONS = frozenset({"offline", "not_granted", "unknown_tool", "arguments"})
MODES = frozenset({"management", "monitoring", "defense"})
# A tool's own refusal because the box has the feature off (the firewall says `structuredContent.reason`
# "feature_off"; an older one only these words, swirlgate/mcp.py DNS_QUERIES_OFF)
TOOL_REASONS = frozenset({"feature_off"})
_OLD_TOOL_REASONS = ((re.compile(r"^query logging is off on this box \(\[dns\] log_queries = false\)$"), "feature_off"),)
# the mode in the fixed "not granted" words (swirlgate/mcp.py NOT_GRANTED): the fallback for an older firewall, which
# does not send `data.mode`
NOT_GRANTED_IN = re.compile(r"which the ([a-z]{1,16}) mode does not grant")
# What an older firewall says for each (swirlgate/mcp.py `handle`), matched whole, never in a tool's text
_OLD_REASONS = ((re.compile(r"^the brain is offline$"), "offline"),
                (re.compile(r"^tool '[a-z_]{1,64}' needs the group '[a-z_]{1,32}', which the [a-z]{1,16} mode does not "
                            r"grant$"), "not_granted"),
                (re.compile(r"^no tool named '[^']{0,80}'$"), "unknown_tool"),
                (re.compile(r"^unknown arguments$"), "arguments"))


def refusal_reason(err: dict) -> str | None:
    """A JSON-RPC error object's reason: its `data.reason` when it is one we know, else the older firewall's fixed
    message, else None."""
    data = err.get("data")
    if isinstance(data, dict) and data.get("reason") in REASONS:
        return data["reason"]
    message = err.get("message")
    if isinstance(message, str):
        for rx, reason in _OLD_REASONS:
            if rx.match(message):
                return reason
    return None


def refusal_mode(err: dict) -> str | None:
    """The mode a "not granted" refusal names: `data.mode`, else the mode in an older firewall's fixed words, else
    None."""
    data = err.get("data")
    if isinstance(data, dict) and data.get("mode") in MODES:
        return data["mode"]
    message = err.get("message")
    m = NOT_GRANTED_IN.search(message) if isinstance(message, str) else None
    return m.group(1) if m is not None and m.group(1) in MODES else None


def tool_refusal_reason(result: dict, text: str) -> str | None:
    """An `isError` result's reason: `structuredContent.reason` when it is one we know, else an older
    firewall's fixed words, else None (the tool failed for a passing cause)."""
    data = result.get("structuredContent")
    if isinstance(data, dict) and data.get("reason") in TOOL_REASONS:
        return data["reason"]
    for rx, reason in _OLD_TOOL_REASONS:
        if rx.match(text):
            return reason
    return None


def unit_token() -> str:
    """The pairing's token from the unit's credentials, read at each call: a missing one is a failed call, not a crash."""
    token = paths.credential("token")
    if token is None:
        raise TokenUnreadable(NO_TOKEN)
    return token


def _own_uid() -> int:
    return os.geteuid()


def _check_place(path: Path) -> None:
    """Could only root or the console's user have put a socket at `path`? ChannelDown when not, or when none is there."""
    try:
        d, s = os.lstat(path.parent), os.lstat(path)
    except OSError as e:
        raise ChannelDown(f"cannot connect to {path}: {type(e).__name__}: is the console running?") from None
    me = _own_uid()
    if not stat.S_ISDIR(d.st_mode) or d.st_uid == me or d.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ChannelDown(f"{path.parent} is not a directory only the console can write: nothing was sent")
    if not stat.S_ISSOCK(s.st_mode) or s.st_uid == me:
        raise ChannelDown(f"{path} is not the console's socket: nothing was sent")


class _Connection(http.client.HTTPConnection):
    """HTTP over a Unix socket; the console is asked for as `localhost`."""

    def __init__(self, path: Path) -> None:
        super().__init__("localhost", timeout=CONNECT_TIMEOUT)
        self.path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(CONNECT_TIMEOUT)
        self.sock.connect(str(self.path))
        self.sock.settimeout(READ_TIMEOUT)


def _post(path: Path, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
    _check_place(path)
    conn = _Connection(path)
    try:
        try:
            conn.connect()
        except OSError as e:
            raise ChannelDown(f"cannot connect to {path}: {type(e).__name__}") from None
        try:
            conn.request("POST", "/mcp", body=body, headers={"Content-Type": "application/json",
                                                             "Content-Length": str(len(body)), **headers})
            resp = conn.getresponse()
            data = resp.read(MAX_ANSWER + 1)
        except (OSError, http.client.HTTPException) as e:
            kind = "timed out" if isinstance(e, TimeoutError) else type(e).__name__
            raise ChannelDown(f"the firewall did not answer ({kind})") from None
        if len(data) > MAX_ANSWER:
            raise ChannelDown("the firewall's answer is too large")
        return resp.status, data
    finally:
        conn.close()


REFUSAL_TEXT_MAX = 200
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def refusal_text(status: int, data: bytes) -> str:
    """The first meaningful line of a client-error answer's short plain-text body, for the message that says what the
    firewall answered (a console that refuses the name the agent reached it by says what to do in its body). The body is
    the peer's text: control characters are removed and the line is cut; a body that looks like HTML, a long one or one
    that is not text says nothing."""
    if not 400 <= status < 500 or not data or len(data) > 2048 or b"\0" in data:
        return ""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    if re.search(r"<\s*(!doctype|html|head|body|title|h1|p|div|pre)\b", text, re.I):
        return ""
    for line in text.splitlines():
        line = _CONTROL.sub("", line).strip()
        if any(c.isalnum() for c in line) and not line.startswith(str(status)):    # (a line that only echoes the status)
            return line[:REFUSAL_TEXT_MAX]
    return ""


class Channel:
    def __init__(self, token, path: Path | None = None) -> None:
        """`token`: the string, or a callable that returns it at each call and raises TokenUnreadable when it cannot.
        `path`: the console's socket."""
        self.path = Path(path) if path is not None else paths.console_socket()
        self._token = token
        self._id = 0

    def __repr__(self) -> str:                      # the token must not leak through a log line or a traceback
        return f"Channel({str(self.path)!r})"

    def _rpc(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        message = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            message["params"] = params
        token = self._token() if callable(self._token) else self._token
        status, data = _post(self.path, json.dumps(message).encode(),
                             {"Authorization": "Bearer " + token, "Accept": "application/json"})
        if status in (401, 403):
            raise Unauthorized(TOKEN_REFUSED)
        try:
            answer = json.loads(data)
        except ValueError:
            answer = None
        if not isinstance(answer, dict):
            raise ChannelDown(f"the firewall answered HTTP {status}"
                              + (f" ({refusal_text(status, data)})" if refusal_text(status, data) else "")
                              + " and no JSON-RPC message")
        if "error" in answer:
            err = answer["error"] if isinstance(answer["error"], dict) else {}
            raise ToolRefused(str(err.get("message", "refused"))[:300], refusal_reason(err), refusal_mode(err))
        if status >= 400 or not isinstance(answer.get("result"), dict):
            hint = refusal_text(status, data)
            raise ChannelDown(f"the firewall answered HTTP {status}" + (f" ({hint})" if hint else ""))
        return answer["result"]

    def call(self, tool: str, args: dict | None = None) -> dict:
        result = self._rpc("tools/call", {"name": tool, "arguments": args or {}})
        if result.get("isError"):
            text = " ".join(str(c.get("text", "")) for c in result.get("content", []) if isinstance(c, dict))
            raise ToolRefused(text[:300] or "the tool failed", tool_refusal_reason(result, text))
        data = result.get("structuredContent")
        if isinstance(data, dict):
            return data
        for c in result.get("content", []):             # a server that sent only text: JSON in it
            try:
                data = json.loads(c.get("text", ""))
            except (ValueError, AttributeError):
                continue
            if isinstance(data, dict):
                return data
        raise ChannelDown("the tool answered no data")

    def tools(self) -> list[dict]:
        listed = self._rpc("tools/list").get("tools")
        if not isinstance(listed, list):
            raise ChannelDown("tools/list answered no list")
        return [{"name": t.get("name"), "description": t.get("description", ""), "schema": t.get("inputSchema", {})}
                for t in listed if isinstance(t, dict) and isinstance(t.get("name"), str)]
