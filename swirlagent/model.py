"""The model client: one neutral message and tool format, two wire formats behind it.

  Model.from_config(cfg).chat(messages, tools, max_tokens=…, json_schema=None) -> Reply(text, tool_calls, usage, stop)

`Reply.stop` is why the model stopped, as the server said it (OpenAI `finish_reason`, Anthropic
`stop_reason`; "" when it said nothing). `Reply.cut` is True when that was the length limit (`length`,
`max_tokens`): the answer, a tool call's arguments too, may be cut off.

`cfg` is the `model` object of the firewall's `brain_config` result (api, url, model, context_tokens, `temperature`
when it is not the default, and `addresses` for a model by name). The API key is not in it: the caller hands it over.

Sampling: every request carries `temperature` (default 0.2, so a server's own default, often 1.0, is never what
the agent runs with; the Anthropic API takes 0 to 1, so it is sent as at most 1 there). No seed is sent. A server
that answers HTTP 400 and names the temperature (a model that takes no sampling settings) is asked again at once
without it, and this object leaves it out from then on (`on_temperature_refused` tells the holder, so a
replacement object for the same endpoint can start without it).

The owner's own fields (`request` in `cfg`, from `[brain.model] request`): fields of the model server's own, such as a
cap on thinking, added to every request as they are. A field the agent sets itself is never taken from there
(RESERVED: the firewall refuses it in the config, and this object drops it again).
Neutral formats (what the loop speaks; the adapters translate):

  message   {"role": "system"|"user", "text": str}
            {"role": "assistant", "text": str, "tool_calls": [ToolCall, …]}
            {"role": "tool", "id": <ToolCall.id>, "name": str, "text": str, "is_error": bool}
  tool      {"name": str, "description": str, "schema": {JSON Schema object}}     (what Channel.tools() lists)

Wire formats, checked against the public references:

* OpenAI-compatible: POST <url>/chat/completions. Request: `model`, `messages` (roles system / user /
  assistant / tool; an assistant message carries `tool_calls` [{id, type "function", function {name,
  arguments: JSON *string*}}]; a result is {role "tool", tool_call_id, content}), `tools` [{type
  "function", function {name, description, parameters}}], `tool_choice` ("auto"), `max_tokens`.
  Response: choices[0].message {content: string|null, tool_calls}, choices[0].finish_reason, usage
  {prompt_tokens, completion_tokens}. OpenAI itself deprecates `max_tokens` for `max_completion_tokens`
  (o-series reject the old one); this adapter is for the local servers a person runs (Ollama, llama.cpp,
  vLLM, Strata), which all know `max_tokens` and some ignore the new name, so `max_tokens` is sent.
  Source: https://developers.openai.com/api/reference/resources/chat
* Anthropic: POST <url>/v1/messages with headers `x-api-key`, `anthropic-version`. Request: `model`,
  `max_tokens` (required), `system` (top level), `messages` (user / assistant; content a string or blocks:
  text, tool_use {id, name, input}, and in a user message tool_result {tool_use_id, content, is_error}),
  `tools` [{name, description, input_schema}], `tool_choice`. Response: `content` blocks (text,
  tool_use), `stop_reason`, `usage` {input_tokens, output_tokens}. The version header is the long-stable
  "2023-06-01" (the current examples show a newer date; the reference lists it as optional).
  Sources: https://platform.claude.com/docs/en/api/messages and
  https://platform.claude.com/docs/en/agents-and-tools/tool-use/define-tools

The final answer: a **`finish` tool** on both adapters, never `response_format`. Why: forced tool use
(`tool_choice` any / tool) is a 400 on the current Anthropic model families, so a forced `finish` cannot be used;
`tool_choice` stays `auto` and the loop asks again when the model answers with neither a call nor `finish`.
`response_format` json_schema is an OpenAI feature that the local servers implement unevenly (grammar-constrained
on some, ignored on others); a tool call is the one shape every server that does tools at all returns. So
`json_schema` here means "add the tool `finish` whose input schema is this schema"; the loop checks the arguments
itself.

Where it connects: to the host of the configured URL and nowhere else. A model by name is dialled at `addresses`, what
the firewall resolved the name to, in their order; the name stays the HTTP `Host` and the name the TLS certificate is
checked for. The agent looks no name up: it has no DNS, and a name without addresses is an error.

Transport: `urllib` only, no proxy from the environment, no redirects (a redirect would carry the key
elsewhere), connect timeout 10 s and read timeout 180 s, no streaming, no retry (the loop decides). The
API key lives in this object only: it is in a header, never in a log line, a message or an exception text
(an error text from the server has it cut out)."""
from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field

CONNECT_TIMEOUT = 10
DIAL_TOTAL = 30             # for all addresses of a name together: a dead list must not hold a caller for minutes
READ_TIMEOUT = 180
DEFAULT_TEMPERATURE = 0.2                  # the firewall's [brain.model] temperature default
PROBE_READ = 10             # the probe runs beside the heartbeat: it must not hold anything for long
MAX_ANSWER = 8 * 1024 * 1024
FINISH = "finish"
FINISH_DESCRIPTION = ("Give your final answer. Call it exactly once, when you are done: its arguments are the answer "
                      "and must follow this schema.")
ANTHROPIC_VERSION = "2023-06-01"
NOT_AN_OBJECT = "the model's answer is not a JSON object"
CUT_AT_LENGTH = frozenset({"length", "max_tokens"})     # OpenAI finish_reason, Anthropic stop_reason


class ModelError(Exception):
    """The model did not give a usable answer. `status` is the HTTP status when there was one; the text
    never holds the key."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict
    invalid: bool = False        # the model's arguments were not a JSON object: `args` is empty


@dataclass
class Reply:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: dict = field(default_factory=lambda: {"input": 0, "output": 0})
    stop: str = ""               # finish_reason (OpenAI) / stop_reason (Anthropic), as the server sent it

    @property
    def cut(self) -> bool:
        """The reply ended at the `max_tokens` limit."""
        return self.stop in CUT_AT_LENGTH


def host_of(url: str) -> str | None:
    try:
        return urllib.parse.urlsplit(url).hostname
    except ValueError:
        return None


def is_address(host) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return isinstance(host, str)


def _dial(addresses: list[str], failed: Callable[[], None] | None = None) -> Callable:
    """A replacement for http.client's way to open its socket: the first of `addresses` that answers, whatever the
    host of the URL is. `failed` is called when none does."""
    def create(address, timeout=None, source_address=None):
        deadline, last = time.monotonic() + DIAL_TOTAL, None
        for a in addresses:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            try:
                return socket.create_connection((a, address[1]), min(timeout or DIAL_TOTAL, left), source_address)
            except OSError as e:
                last = e
        if failed is not None:
            failed()
        raise last or TimeoutError("no address answered in time")
    return create


class _Plain(http.client.HTTPConnection):
    read_timeout = READ_TIMEOUT
    dial: Callable | None = None

    def connect(self) -> None:
        if self.dial is not None:
            self._create_connection = self.dial
        super().connect()                       # self.timeout (10 s) applied to the connect
        self.sock.settimeout(self.read_timeout)


class _Secure(http.client.HTTPSConnection):
    read_timeout = READ_TIMEOUT
    dial: Callable | None = None

    def connect(self) -> None:
        if self.dial is not None:
            self._create_connection = self.dial
        super().connect()
        self.sock.settimeout(self.read_timeout)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_TLS: ssl.SSLContext | None = None
_TLS_LOCK = threading.Lock()


def _tls() -> ssl.SSLContext:
    """The one verifying TLS context of the process, made at the first https:// request. A new one per request
    loads the whole system CA store each time (about 150 certificates of OpenSSL memory) and is freed only by
    Python's rare full garbage collection, so the agent would grow by about 0.7 MB a minute with the model probe
    once a minute. A CA store changed on disk is read at the agent's next start."""
    global _TLS
    with _TLS_LOCK:
        if _TLS is None:
            _TLS = ssl.create_default_context()
        return _TLS


def _opener(read: float, dial: Callable) -> urllib.request.OpenerDirector:
    plain = type("P", (_Plain,), {"read_timeout": read, "dial": staticmethod(dial)})
    secure = type("S", (_Secure,), {"read_timeout": read, "dial": staticmethod(dial)})

    class Http(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(plain, req)

    class Https(urllib.request.HTTPSHandler):
        def __init__(self) -> None:
            # Not HTTPSHandler's own __init__, which (Python 3.12 on) loads a fresh default context
            # with the whole CA store for every opener, even one that only ever speaks plain HTTP
            urllib.request.AbstractHTTPHandler.__init__(self)

        def https_open(self, req):
            return self.do_open(secure, req, context=_tls())

    return urllib.request.build_opener(urllib.request.ProxyHandler({}), Http, Https, _NoRedirect)


def finish_tool(schema: dict) -> dict:
    return {"name": FINISH, "description": FINISH_DESCRIPTION, "schema": schema}


def _parse_args(raw) -> tuple[dict, bool]:
    if isinstance(raw, dict):
        return raw, False
    if raw in (None, ""):
        return {}, False
    try:
        obj = json.loads(raw)
    except (TypeError, ValueError):
        return {}, True
    return (obj, False) if isinstance(obj, dict) else ({}, True)


def _id(raw, n: int) -> str:
    return raw if isinstance(raw, str) and raw else f"call_{n}"


# The fields of a request that are the agent's own: never taken from the owner's `request` table
RESERVED = frozenset({"model", "messages", "system", "tools", "tool_choice", "functions", "function_call", "stream",
                      "max_tokens", "max_completion_tokens", "temperature", "n", "response_format"})


def own_fields(request) -> dict:
    """The owner's `request` table as it goes into a request: what is no table is nothing, and a field that is the
    agent's own is left out."""
    if not isinstance(request, dict):
        return {}
    return {k: v for k, v in request.items() if isinstance(k, str) and k not in RESERVED}


class Model:
    def __init__(self, api: str, url: str, model: str, key: str | None = None, *, context_tokens: int = 32768,
                 connect_timeout: float = CONNECT_TIMEOUT, read_timeout: float = READ_TIMEOUT,
                 temperature: float | None = DEFAULT_TEMPERATURE, addresses: list[str] | None = None,
                 request: dict | None = None) -> None:
        if api not in ("openai", "anthropic"):
            raise ModelError(f"unknown model api '{api}'")
        parts = urllib.parse.urlsplit(url or "")
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ModelError("the model's address is not an http(s):// URL")
        if api == "anthropic" and not key:
            raise ModelError("the Anthropic API needs a key and the firewall has none")
        self.api, self.url, self.model, self.context_tokens = api, url.rstrip("/"), model, context_tokens
        self._key = key or None
        self._connect, self._read = connect_timeout, read_timeout
        self.host = parts.hostname
        # Only literal addresses: anything else would be looked up when it is dialled
        self.addresses = [self.host] if is_address(self.host) else [a for a in addresses or [] if is_address(a)]
        self.on_unreachable = None              # called when a model by name answered at none of its addresses, or has none
        self.unlisted = False                   # the last probe's list did not name `model`
        self.temperature = temperature          # None: left out of the request (the server refused it)
        self.request = own_fields(request)      # the owner's own fields, added to every request
        self.on_temperature_refused = None      # called once when the server refused it

    @classmethod
    def from_config(cls, cfg: dict, key: str | None = None, **kw) -> "Model":
        """`key` is the unit's credential. One in `cfg` is not looked at."""
        if not isinstance(cfg, dict):
            raise ModelError("no model is configured")
        ctx = cfg.get("context_tokens")
        temp = cfg.get("temperature")
        found = cfg.get("addresses")
        usable = isinstance(temp, (int, float)) and not isinstance(temp, bool) and 0 <= temp <= 2
        return cls(str(cfg.get("api", "")), str(cfg.get("url", "")), str(cfg.get("model", "")), key,
                   context_tokens=ctx if isinstance(ctx, int) and not isinstance(ctx, bool) else 32768,
                   temperature=float(temp) if usable else DEFAULT_TEMPERATURE,
                   addresses=found if isinstance(found, list) else None, request=cfg.get("request"), **kw)

    def __repr__(self) -> str:                  # the key must not leak through a log line or a traceback
        return f"Model({self.api}, {self.url!r}, {self.model!r})"

    def _clean(self, text: str) -> str:
        text = str(text).replace("\n", " ")
        if self._key:
            text = text.replace(self._key, "[key]")
        return text[:200]

    def _unreachable(self) -> None:
        if self.on_unreachable is not None and not is_address(self.host):
            self.on_unreachable()

    def _request(self, method: str, url: str, headers: dict, body: dict | None = None, read: float | None = None) -> dict:
        if not self.addresses:
            self._unreachable()
            raise ModelError("the firewall has not resolved the model's name yet")
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={**({"Content-Type": "application/json"} if data else {}),
                                              "Accept": "application/json", **headers})
        try:
            with _opener(read or self._read, _dial(self.addresses, self._unreachable)).open(req, timeout=self._connect) as resp:
                raw = resp.read(MAX_ANSWER + 1)
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                err = json.loads(e.read(4096))
                err = err.get("error", err) if isinstance(err, dict) else {}
                detail = err.get("message", "") if isinstance(err, dict) else str(err)
            except (ValueError, OSError):
                pass
            raise ModelError(f"the model answered HTTP {e.code}" + (f": {self._clean(detail)}" if detail else ""),
                             e.code) from None
        except (TimeoutError, socket.timeout):
            raise ModelError("the model did not answer in time") from None
        except urllib.error.URLError as e:
            if isinstance(e.reason, (TimeoutError, socket.timeout)):
                raise ModelError("the model did not answer in time") from None
            raise ModelError(f"cannot reach the model ({type(e.reason).__name__})") from None
        except (OSError, http.client.HTTPException) as e:
            raise ModelError(f"cannot reach the model ({type(e).__name__})") from None
        if len(raw) > MAX_ANSWER:
            raise ModelError("the model's answer is too large")
        try:
            out = json.loads(raw)
        except ValueError:
            raise ModelError("the model's answer is not JSON") from None
        if not isinstance(out, dict):
            raise ModelError(NOT_AN_OBJECT)
        return out

    def probe(self) -> bool | None:
        """Does the endpoint answer with a model behind it (`GET <url>/models`, openai only; None for anthropic: no
        probe, a call costs money). A gateway with nothing loaded answers 200 `{"data": []}`, so an empty `data` list
        is False. An answer without a `data` list (another shape) and a 404/405 (a server without /models) are True:
        it answers, and the agent cannot tell more. When `data` lists models and the configured name is not among
        them the probe is still True (servers list aliases, or ignore the name) and `self.unlisted` is True, for
        `swirlagent status`. Never raises."""
        self.unlisted = False
        if self.api != "openai":
            return None
        try:
            out = self._request("GET", self.url + "/models", self._headers(), read=min(self._read, PROBE_READ))
        except ModelError as e:
            if e.status is None and str(e) == NOT_AN_OBJECT:
                return True                     # a 200 in another shape (a bare list): it answers
            return e.status in (404, 405)       # a server without /models is up; a 401 or a 5xx is not an answer
        data = out.get("data")
        if not isinstance(data, list):
            return True
        if not data:
            return False
        names = {str(d.get("id")) for d in data if isinstance(d, dict)}
        self.unlisted = bool(self.model) and self.model not in names
        return True

    def _headers(self) -> dict:
        if self.api == "anthropic":
            return {"x-api-key": self._key or "", "anthropic-version": ANTHROPIC_VERSION}
        return {"Authorization": "Bearer " + self._key} if self._key else {}

    def chat(self, messages: list[dict], tools: list[dict], *, max_tokens: int, json_schema: dict | None = None,
             timeout: float | None = None) -> Reply:
        """`timeout`: the read timeout of this one call when it is shorter than the model's own
        (the loop passes what is left of the task's budget)."""
        tools = list(tools) + ([finish_tool(json_schema)] if json_schema is not None else [])
        read = self._read if timeout is None else max(1.0, min(self._read, timeout))
        try:
            return self._chat(messages, tools, max_tokens, read)
        except ModelError as e:
            if e.status != 400 or self.temperature is None or "temperature" not in str(e).lower():
                raise
            self.temperature = None             # a model that takes no sampling settings: ask again without
            if self.on_temperature_refused is not None:
                self.on_temperature_refused()
            return self._chat(messages, tools, max_tokens, read)

    def _chat(self, messages, tools, max_tokens, read) -> Reply:
        if self.api == "anthropic":
            path = "/messages" if urllib.parse.urlsplit(self.url).path.endswith("/v1") else "/v1/messages"
            out = self._request("POST", self.url + path, self._headers(), self._anthropic_body(messages, tools, max_tokens),
                                read=read)
            return self._anthropic_reply(out)
        out = self._request("POST", self.url + "/chat/completions", self._headers(),
                            self._openai_body(messages, tools, max_tokens), read=read)
        return self._openai_reply(out)

    def _openai_body(self, messages, tools, max_tokens) -> dict:
        wire = []
        for m in messages:
            role = m["role"]
            if role == "assistant":
                item: dict = {"role": "assistant", "content": m.get("text") or None}
                if m.get("tool_calls"):
                    item["tool_calls"] = [{"id": c.id, "type": "function",
                                           "function": {"name": c.name, "arguments": json.dumps(c.args)}}
                                          for c in m["tool_calls"]]
                wire.append(item)
            elif role == "tool":
                wire.append({"role": "tool", "tool_call_id": m["id"], "content": m["text"]})
            else:
                wire.append({"role": role, "content": m["text"]})
        body = {"model": self.model, "messages": wire, "max_tokens": max_tokens, "stream": False}
        if self.temperature is not None:
            body["temperature"] = self.temperature
        if tools:
            body["tools"] = [{"type": "function", "function": {"name": t["name"], "description": t.get("description", ""),
                                                                 "parameters": t.get("schema") or {"type": "object"}}}
                             for t in tools]
            body["tool_choice"] = "auto"
        return {**self.request, **body}

    def _openai_reply(self, out: dict) -> Reply:
        try:
            choice = out["choices"][0]
            msg = choice["message"]
        except (KeyError, IndexError, TypeError):
            raise ModelError("the model's answer has no message") from None
        if not isinstance(msg, dict):
            raise ModelError("the model's answer has no message")
        calls = []
        for n, c in enumerate(msg.get("tool_calls") or []):
            fn = c.get("function") if isinstance(c, dict) else None
            if not isinstance(fn, dict) or not isinstance(fn.get("name"), str):
                continue
            args, bad = _parse_args(fn.get("arguments"))
            calls.append(ToolCall(_id(c.get("id"), n), fn["name"], args, bad))
        text = msg.get("content")
        u = out.get("usage") if isinstance(out.get("usage"), dict) else {}
        return Reply(text if isinstance(text, str) else "", calls,
                     {"input": _int(u.get("prompt_tokens")), "output": _int(u.get("completion_tokens"))},
                     _str(choice.get("finish_reason")))

    def _anthropic_body(self, messages, tools, max_tokens) -> dict:
        system, wire = [], []
        for m in messages:
            role = m["role"]
            if role == "system":
                system.append(m["text"])
            elif role == "tool":
                block = {"type": "tool_result", "tool_use_id": m["id"], "content": m["text"]}
                if m.get("is_error"):
                    block["is_error"] = True
                if wire and wire[-1]["role"] == "user" and isinstance(wire[-1]["content"], list) \
                        and wire[-1]["content"][0]["type"] == "tool_result":
                    wire[-1]["content"].append(block)       # all results of one turn travel in one user message
                else:
                    wire.append({"role": "user", "content": [block]})
            elif role == "assistant":
                blocks = ([{"type": "text", "text": m["text"]}] if m.get("text") else [])
                blocks += [{"type": "tool_use", "id": c.id, "name": c.name, "input": c.args}
                           for c in m.get("tool_calls") or []]
                wire.append({"role": "assistant", "content": blocks or [{"type": "text", "text": "(no text)"}]})
            else:
                wire.append({"role": "user", "content": m["text"]})
        body: dict = {"model": self.model, "max_tokens": max_tokens, "messages": wire}
        if self.temperature is not None:
            body["temperature"] = min(self.temperature, 1.0)          # this API's range is 0 to 1
        if system:
            body["system"] = "\n\n".join(system)
        if tools:
            body["tools"] = [{"name": t["name"], "description": t.get("description", ""),
                              "input_schema": t.get("schema") or {"type": "object"}} for t in tools]
            body["tool_choice"] = {"type": "auto"}
        return {**self.request, **body}

    def _anthropic_reply(self, out: dict) -> Reply:
        blocks = out.get("content")
        if not isinstance(blocks, list):
            raise ModelError("the model's answer has no content")
        texts, calls = [], []
        for n, b in enumerate(blocks):
            if not isinstance(b, dict):
                continue
            if b.get("type") == "text" and isinstance(b.get("text"), str):
                texts.append(b["text"])
            elif b.get("type") == "tool_use" and isinstance(b.get("name"), str):
                args, bad = _parse_args(b.get("input"))
                calls.append(ToolCall(_id(b.get("id"), n), b["name"], args, bad))
        u = out.get("usage") if isinstance(out.get("usage"), dict) else {}
        return Reply("".join(texts), calls, {"input": _int(u.get("input_tokens")), "output": _int(u.get("output_tokens"))},
                     _str(out.get("stop_reason")))


def _int(v) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0


def _str(v) -> str:
    return v[:40] if isinstance(v, str) else ""
