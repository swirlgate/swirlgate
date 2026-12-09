"""The channel to the firewall: HTTPS to `/mcp`, the console's public key pinned, one Bearer token.

The firewall's console certificate is usually self-signed, so the usual chain check cannot work. Instead the
connection is made with `CERT_NONE` and the peer's **public key** is compared with the pin made at pairing time
(SHA-256 of the certificate's SubjectPublicKeyInfo, DER) on **every** connection, before a single byte of the
request (the token among them) is sent. Pinning the key, not the certificate, lets the console renew its
certificate (Let's Encrypt, every two months) with the same key and keep every brain paired. A mismatch is a hard
stop: `PinMismatch`, never a retry on the spot, and the message says to pair again (the daemon pauses every job and
tries again slowly, so a key put back heals by itself: daemon.py). There is no other way in: no CA fallback.

A pairing made before the key pin existed holds the SHA-256 of the whole certificate. It is accepted as long as the
certificate is that one, and the first such connection hands the key's pin to `on_upgrade`, which keeps it in place
of the old one (once; after that only the key counts). No proxy from the environment is ever used (http.client does
not read one); connect timeout 10 s, read timeout 30 s.

  Channel(url, key_pin, token, cert_pin=None, on_upgrade=None).call(tool, args) -> dict    the tool's `structuredContent`
  Channel(...).tools() -> list of {name, description, schema}   what the server lists now

Errors: ToolRefused (the server answered "no": a tool error or a JSON-RPC error, with its message), ChannelDown
(nothing usable came back: the network, a timeout, a bad status; its subclasses PinMismatch and Unauthorized say
more). The pairing exchange (`pair_request`) and the fingerprint peek (`peek`) share the same pinned connection
code.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import socket
import ssl
import urllib.parse

from .paths import normalize_fingerprint

CONNECT_TIMEOUT = 10
READ_TIMEOUT = 30
MAX_ANSWER = 4 * 1024 * 1024


# The remedy first, and all of it within the log's 200 characters (log._fmt cuts there) and swirlagent status's
# line, so neither is cut mid-word before the command.
PIN_MISMATCH = ("the console's key is not the one this box paired with (it is {seen}…), nothing was sent: if it was "
                "replaced on purpose, sudo swirlagent unpair, then pair; if not, something sits in between")
TOKEN_REFUSED = ("the firewall refused this box's token: if [brain] left its running config, apply it again (this "
                 "pairing works again); if the brain was unpaired there, sudo swirlagent unpair, then pair")


class ChannelDown(Exception):
    """No usable answer: the firewall is unreachable, too slow, or answered something that is no answer."""


class PinMismatch(ChannelDown):
    """The certificate is not the one pinned at pairing. Nothing was sent."""


class Unauthorized(ChannelDown):
    """The firewall refused the token (401/403): unpaired there, or the link is gone from its config."""


class TokenUnreadable(ChannelDown):
    """The token file is missing or has the wrong mode; nothing was sent."""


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


def _context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                 # the pin below replaces the chain check
    return ctx


def split_url(url: str) -> tuple[str, int, str]:
    """(host, port, path-prefix) of an https:// URL; ChannelDown with a sentence for anything else."""
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise ChannelDown("the firewall's address must be an https:// URL")
    try:
        port = u.port or 443
    except ValueError:
        raise ChannelDown("the firewall's address has a bad port") from None
    return u.hostname, port, u.path.rstrip("/")


def fingerprint_of(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def _tlv(b: bytes, i: int) -> tuple[int, int]:
    """(start of the content, end of the element) of the DER element at `i`."""
    n = b[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[j:j + k], "big")
        j += k
    return j, j + n


def spki_of(cert_der: bytes) -> bytes:
    """The certificate's SubjectPublicKeyInfo, DER (what `openssl x509 -pubkey | openssl pkey -pubin -outform
    DER` prints): the sixth element of the TBSCertificate, after the optional [0] version."""
    start, _ = _tlv(cert_der, 0)                    # Certificate
    i, _ = _tlv(cert_der, start)                    # TBSCertificate
    if cert_der[i] == 0xA0:
        i = _tlv(cert_der, i)[1]
    for _ in range(5):                              # serial, signature, issuer, validity, subject
        i = _tlv(cert_der, i)[1]
    return cert_der[i:_tlv(cert_der, i)[1]]


def key_pin_of(cert_der: bytes) -> str:
    """The pin: SHA-256 hex of the SubjectPublicKeyInfo."""
    return hashlib.sha256(spki_of(cert_der)).hexdigest()


def _connect(host: str, port: int) -> http.client.HTTPSConnection:
    conn = http.client.HTTPSConnection(host, port, timeout=CONNECT_TIMEOUT, context=_context())
    try:
        conn.connect()
    except (OSError, ssl.SSLError, http.client.HTTPException) as e:
        conn.close()
        raise ChannelDown(f"cannot connect to {host}:{port}: {type(e).__name__}") from None
    conn.sock.settimeout(READ_TIMEOUT)
    return conn


def _peer(conn: http.client.HTTPSConnection) -> tuple[str, str, str]:
    """(the key's pin, the certificate's SHA-256 hex, the address connected to)."""
    der = conn.sock.getpeercert(binary_form=True)
    if not der:
        raise ChannelDown("the firewall presented no certificate")
    try:
        pin = key_pin_of(der)
    except (IndexError, ValueError):
        raise ChannelDown("the firewall's certificate cannot be read") from None
    return pin, fingerprint_of(der), str(conn.sock.getpeername()[0])


def peek(url: str) -> tuple[str, str]:
    """The key pin of the certificate at `url` and the address that answered, **without trusting it**:
    nothing is sent, the connection is closed at once. For `swirlagent pair`, which shows it to a person."""
    host, port, _ = split_url(url)
    conn = _connect(host, port)
    try:
        pin, _cert, address = _peer(conn)
        return pin, address
    finally:
        conn.close()


class Pin:
    """What a connection's certificate must match: the key's pin (`key`), or, for a pairing made before key
    pins, the whole certificate's hash (`cert`). A match on `cert` swaps it for the key's pin at once and tells
    `on_upgrade` (once: `cert` is gone afterwards)."""

    def __init__(self, key: str | None = None, cert: str | None = None, on_upgrade=None) -> None:
        self.key = normalize_fingerprint(key) if key else None
        self.cert = normalize_fingerprint(cert) if cert and not key else None
        self.on_upgrade = on_upgrade

    def accepts(self, key_pin: str, cert_hash: str) -> bool:
        if self.key is not None:
            return key_pin == self.key
        if self.cert is not None and cert_hash == self.cert:
            self.key, self.cert = key_pin, None
            if self.on_upgrade is not None:
                try:
                    self.on_upgrade(key_pin)
                except Exception:               # a pin that could not be kept is tried again next time
                    pass
            return True
        return False


def _post(url: str, pin: Pin, path: str, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
    host, port, prefix = split_url(url)
    conn = _connect(host, port)
    try:
        seen, cert_hash, _addr = _peer(conn)
        if not pin.accepts(seen, cert_hash):
            raise PinMismatch(PIN_MISMATCH.format(seen=seen[:16]))
        try:
            conn.request("POST", prefix + path, body=body, headers={"Content-Type": "application/json",
                                                                    "Content-Length": str(len(body)), **headers})
            resp = conn.getresponse()
            data = resp.read(MAX_ANSWER + 1)
        except (OSError, ssl.SSLError, http.client.HTTPException) as e:
            kind = "timed out" if isinstance(e, (TimeoutError, socket.timeout)) else type(e).__name__
            raise ChannelDown(f"the firewall did not answer ({kind})") from None
        if len(data) > MAX_ANSWER:
            raise ChannelDown("the firewall's answer is too large")
        return resp.status, data
    finally:
        conn.close()


def pair_request(url: str, fingerprint: str, payload: dict) -> tuple[int, dict]:
    """POST /brain/pair, pinned to `fingerprint`. The answer's status and its JSON object ({} when it has none)."""
    status, data = _post(url, Pin(key=fingerprint), "/brain/pair", json.dumps(payload).encode(), {})
    try:
        obj = json.loads(data)
    except ValueError:
        obj = {}
    return status, obj if isinstance(obj, dict) else {}


class Channel:
    def __init__(self, url: str, key_pin: str | None, token, cert_pin: str | None = None, on_upgrade=None) -> None:
        """`token` is the string, or a callable that returns it (read from its file at each call, raising
        TokenUnreadable when it cannot). `key_pin`: the console key's pin; `cert_pin`: the certificate hash of
        a pairing made before key pins (accepted once, then replaced through `on_upgrade(key_pin)`)."""
        split_url(url)
        self.url = url
        self.pin = Pin(key_pin, cert_pin, on_upgrade)
        self._token = token
        self._id = 0

    def __repr__(self) -> str:                      # the token must not leak through a log line or a traceback
        return f"Channel({self.url!r})"

    def _rpc(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        message = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            message["params"] = params
        token = self._token() if callable(self._token) else self._token
        status, data = _post(self.url, self.pin, "/mcp", json.dumps(message).encode(),
                             {"Authorization": "Bearer " + token, "Accept": "application/json"})
        if status in (401, 403):
            raise Unauthorized(TOKEN_REFUSED)
        try:
            answer = json.loads(data)
        except ValueError:
            answer = None
        if not isinstance(answer, dict):
            raise ChannelDown(f"the firewall answered HTTP {status} and no JSON-RPC message")
        if "error" in answer:
            err = answer["error"] if isinstance(answer["error"], dict) else {}
            raise ToolRefused(str(err.get("message", "refused"))[:300], refusal_reason(err), refusal_mode(err))
        if status >= 400 or not isinstance(answer.get("result"), dict):
            raise ChannelDown(f"the firewall answered HTTP {status}")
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
