"""The MCP endpoint and its tokens (swirlgate/mcp.py has the protocol and the tools).

POST /mcp takes JSON-RPC from an MCP client with `Authorization: Bearer <token>`. It takes no session
cookie and needs no CSRF token: a browser cannot send the Bearer header cross-site
without a preflight, and an Origin that is not this host is refused (MCP's DNS rebinding rule). GET /mcp
answers 405: this server sends no server-initiated messages (no SSE). The token list is admins only, since
a token is a key to the box's data; a new token is shown once, on the page that answers. Tool calls go to
the audit log as `mcp:<token name>`; read tools once per hour per token and tool.

The paired brain's token (`swirlgate_brain_…`) is accepted here too, but only from the agent's user on the
agent's own socket and only while `[brain]` is in the running config (swirlgate/brain.py); no other token is
accepted on that socket. The brain's calls are audited as `brain:<name>`:
a read tool as one counted row an hour (`×N`), anything else on every call, except `heartbeat`, which is
every few seconds and would drown the log, and `wait`, which is asked all the time and tells nothing.
"""
from __future__ import annotations

import json
import sqlite3
import time

from swirlgate.web.rowid import RowId
from fastapi import Depends, FastAPI, Form, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, Response

from swirlgate import audit, brain, brain_act, brain_local, db, mcp, mcp_tokens, users
from swirlgate.web.pages_brain import running_config

MAX_BODY = 64 * 1024
READ_AUDIT_EVERY = 3600        # a read tool is audited once per hour per token and tool
REFUSED_AUDIT_EVERY = 60         # a refused call (a tool outside the client's groups) is audited once a minute per tool


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    # (token id, tool) -> time of the last audit row. In memory on purpose: it is only a throttle, so
    # a console restart simply audits the next call again and nothing is written to keep it.
    audited: dict[tuple[str, int, str], float] = {}   # (client kind, id, tool): a brain and a token can share an id
    app.state.mcp_audited = audited
    # A brain polls every 10-300 s, so its read calls are counted, not listed: one row per tool per
    # hour ("×N"), written when the hour turns (checked on every call) or when the process stops.
    counted: dict[tuple[str, int, str, str], dict] = {}     # (kind, id, tool, actor)
    app.state.mcp_counted = counted

    def flush_counted(conn: sqlite3.Connection, now: float, force: bool = False) -> None:
        for key, e in list(counted.items()):
            if force or now - e["start"] >= READ_AUDIT_EVERY:
                del counted[key]
                audit.record(conn, e["actor"], f"mcp.call.{key[2]}", f"×{e['count']}")

    def flush_all() -> None:
        if True:
            c = db.connect(app.state.state_dir)
            try:
                flush_counted(c, time.monotonic(), force=True)
                brain_act.flush_refused(c, force=True)
            finally:
                c.close()
    app.state.mcp_flush = flush_all
    admin, get_conn, check_origin, page = h["admin"], h["get_conn"], h["check_origin"], h["page"]

    def tokens_page(request: Request, session: users.Session, conn: sqlite3.Connection, status_code: int = 200,
                    error: str | None = None, new: tuple[str, str] | None = None) -> HTMLResponse:
        return page(request, "mcp_tokens.html", session, status_code, tokens=mcp_tokens.all_tokens(conn),
                    scopes=mcp_tokens.SCOPES, error=error, new=new,
                    endpoint=f"{request.url.scheme}://{request.headers.get('host', '')}/mcp")

    @app.get("/mcp-tokens", response_class=HTMLResponse)
    def tokens_view(request: Request, session: users.Session = Depends(admin),
                    conn: sqlite3.Connection = Depends(get_conn)):
        return tokens_page(request, session, conn)

    @app.post("/mcp-tokens/add", dependencies=[Depends(check_origin)])
    def tokens_add(request: Request, csrf: str = Form(""), name: str = Form(""), scope: str = Form("status"),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        try:
            token = mcp_tokens.create(conn, name.strip(), scope, actor=session.user.username)
        except mcp_tokens.TokenError as e:
            return tokens_page(request, session, conn, 400, str(e))
        return tokens_page(request, session, conn, 200, new=(name.strip(), token))

    @app.post("/mcp-tokens/{token_id}/revoke", dependencies=[Depends(check_origin)])
    def tokens_revoke(request: Request, token_id: RowId, csrf: str = Form(""),
                      session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        try:
            mcp_tokens.revoke(conn, token_id, actor=session.user.username)
        except mcp_tokens.TokenError as e:
            return tokens_page(request, session, conn, 400, str(e))
        return h["back"]("/mcp-tokens")

    def refused_row(conn: sqlite3.Connection, client: mcp_tokens.Client, actor: str, tool: str, detail: str,
                    cap: bool = False) -> None:
        """One `mcp.refused.<tool>` row a minute per client and tool (`unknown` for a tool that does not exist).
        A brain's refusal goes through brain_act.counted like its other refusals (the first row, then "×N more
        in that minute"), so three refused mode_set calls in a minute count three. A refusal for a full cap or
        a dedupe (`cap — …`, not steering) keeps the plain once-a-minute row: a "×N more" row does not say
        `cap —`, and the agent would count it as steering."""
        # A mode_set above `[brain] may_enter` is the administrator's gate, which the agent itself meets in a
        # real attack: not steering either (the agent does not count it), so it keeps the plain row and no
        # "×N" row
        plain = cap or (tool == "mode_set" and detail.startswith("the brain may not enter "))
        if client.kind == "brain" and not plain:
            brain_act.counted(conn, actor, tool, "refused", f"mcp.refused.{tool}", detail[:200])
            return
        key = (client.kind, client.id, "refused:" + tool)
        now = time.monotonic()
        if now - audited.get(key, -REFUSED_AUDIT_EVERY) >= REFUSED_AUDIT_EVERY:
            audited[key] = now
            audit.record(conn, actor, f"mcp.refused.{tool}", detail[:200])

    def record_unknown(conn: sqlite3.Connection, client: mcp_tokens.Client, name: str) -> None:
        """A call to a tool that does not exist (`apply_config`, `../apply`) is the most direct
        probing there is: a refusal row, the name shortened to printable ASCII."""
        actor = f"brain:{client.name}" if client.kind == "brain" else f"mcp:{client.name}"
        if client.kind == "brain" and not client.online:
            brain.audit_offline(conn, app.state.brain_throttle, client.name, "unknown")
            return
        shown = "".join(c if c.isascii() and c.isprintable() else "?" for c in str(name)[:40])
        refused_row(conn, client, actor, "unknown", f"no tool named '{shown}'")

    def record_call(conn: sqlite3.Connection, client: mcp_tokens.Client, tool: str, failed: str = "",
                    refused: tuple[bool, str] | None = None) -> None:
        """A client polling a read tool every 10 s would add ~8,600 audit rows a day, so a read tool is
        audited once per hour per token and tool (the first call of the hour). Anything that is not a read (a
        write: report, notify, mode_set) is audited on every call. A paired brain's read calls are counted
        instead: one row per tool per hour, `×N`, written when the hour turns or the process stops.

        A call to a tool the client's groups do not have is a refusal, not a call: the brain's act tools
        write `brain.refused` (one row per tool and rule a minute, then a `×N more` row), any other client
        `mcp.refused.<tool>` once a minute. A brain's `mcp.refused.<tool>` is counted like its act refusals
        (the first row, then `×N more in that minute`), so a brain hammering one tool is seen. An act tool
        that came back as an error (the tool wrote its own refusal row) is not also a `mcp.call` row; a
        successful one is, every time."""
        now = time.monotonic()
        spec = next((t for t in mcp.TOOLS if t.name == tool), None)
        actor = f"brain:{client.name}" if client.kind == "brain" else f"mcp:{client.name}"
        if client.kind == "brain":
            brain_act.flush_refused(conn)
        if client.kind == "brain" and not client.online:             # switched offline
            if tool not in mcp.OFFLINE_TOOLS:
                brain.audit_offline(conn, app.state.brain_throttle, client.name, tool)
            return
        if tool == "brain_config":                     # a secret may have left: every call, no detail
            # Only when it did. A refused call (offline, above; an error: no [brain] section, not this
            # client's) handed nothing out, and `brain.config` is the row that says the key may have left
            if not failed:
                audit.record(conn, actor, "brain.config", "")
            return
        if spec is not None and not spec.available(client):          # no group in this mode / scope
            if spec.granted(client):                   # an act tool of the brain's its agent is too old for
                brain_act.refuse(conn, actor, tool, "agent", mcp.tool_too_new(spec, client))
                return
            if client.kind == "brain" and spec.act:
                brain_act.refuse(conn, actor, tool, "group", f"needs the group {spec.needs}")
                return
            if client.kind == "brain":                 # counted, "×N more in that minute"
                brain_act.counted(conn, actor, tool, "group", f"mcp.refused.{tool}", f"needs the group {spec.needs}")
                return
            key = (client.kind, client.id, "refused:" + tool)
            if now - audited.get(key, -REFUSED_AUDIT_EVERY) >= REFUSED_AUDIT_EVERY:
                audited[key] = now
                audit.record(conn, actor, f"mcp.refused.{tool}", f"needs the group {spec.needs}")
            return
        if failed and spec is not None and spec.act:
            if failed == "protocol":                   # unknown arguments: handle() answered before the tool ran
                brain_act.refuse(conn, actor, tool, "arguments", "unknown arguments")
            return                                     # a tool's own refusal wrote its row already
        if failed and spec is not None and spec.writes:
            # A refused mode_set, report or notify is a refusal row, not a `mcp.call` row (which would
            # read as done and never count for brain.refused); one for a full cap says so (not steering)
            cap, text = refused or (False, "unknown arguments" if failed == "protocol" else "refused")
            refused_row(conn, client, actor, tool, (mcp.CAP_DETAIL if cap else "") + " ".join(text.split()), cap=cap)
            return
        reads = spec is not None and not spec.writes and (spec.group in mcp_tokens.read_groups()
                                                          or spec.group == mcp_tokens.BRAIN_GROUP)
        if reads and client.kind == "brain":                      # counted, one row an hour
            flush_counted(conn, now)
            # A brain's row id is always 1, and a re-pair within the hour would keep the old brain's counter
            # (and name): keyed by the actor too, so each brain's calls are written under its own name
            e = counted.setdefault((client.kind, client.id, tool, actor), {"start": now, "count": 0, "actor": actor})
            e["count"] += 1
            return
        if reads:
            key = (client.kind, client.id, tool)
            last = audited.get(key)
            if last is not None and now - last < READ_AUDIT_EVERY:
                return
            audited[key] = now
            detail = "first call this hour"
        else:
            detail = ""
        audit.record(conn, actor, f"mcp.call.{tool}", detail)

    @app.get("/mcp")
    def mcp_get():
        return Response(status_code=405, headers={"Allow": "POST"})

    @app.post("/mcp")
    async def mcp_post(request: Request, conn: sqlite3.Connection = Depends(get_conn)):
        origin = request.headers.get("origin")
        if origin and origin.split("://", 1)[-1] != request.headers.get("host"):
            return JSONResponse(mcp._error(None, -32600, "origin not allowed"), status_code=403)
        auth, peer = request.headers.get("authorization"), (request.client.host if request.client else None)
        if brain.is_brain_token(auth):
            client, why = brain.client_for(conn, auth, peer, running_config(stage))
            if client is None:
                brain.audit_refused(conn, app.state.brain_throttle, peer, why or "refused")
        elif brain_local.is_socket_peer(peer):         # the socket is the brain's: no other client has business there
            client = None
            brain.audit_refused(conn, app.state.brain_throttle, peer, "no brain token on the agent's socket")
        else:
            client = mcp_tokens.client_for(conn, auth)
        if client is None:
            return JSONResponse(mcp._error(None, -32001, "a valid Bearer token is required"), status_code=401,
                                headers={"WWW-Authenticate": 'Bearer realm="swirlgate"'})
        body = await request.body()
        if len(body) > MAX_BODY:
            return JSONResponse(mcp._error(None, -32600, "request too large"), status_code=413)
        try:
            message = json.loads(body)
        except ValueError:
            return JSONResponse(mcp._error(None, -32700, "parse error"), status_code=400)
        if isinstance(message, list):
            return JSONResponse(mcp._error(None, -32600, "batches are not supported"), status_code=400)
        ctx = mcp.Context(running_text=stage.running_text, priv=stage.priv, sys_root=app.state.sys_root,
                          sampler=app.state.sampler, conn=conn, client=client, loads=stage.loads)
        # a thread of its own: `maintain` waits for a root helper that can take minutes (a block list refresh), and the
        # console must keep answering meanwhile (as the pages do: their handlers are plain `def`)
        response, tool = await run_in_threadpool(mcp.handle, message, client, ctx)
        if tool is not None and not (client.kind == "brain" and tool in ("heartbeat", "wait")):
            failed = ("protocol" if "error" in response else "tool" if (response.get("result") or {}).get("isError")
                      else "") if response else ""
            record_call(conn, client, tool, failed, ctx.refused)
        elif tool is None and ctx.unknown is not None:
            record_unknown(conn, client, ctx.unknown)
        if response is None:
            return Response(status_code=202)
        return JSONResponse(response)
