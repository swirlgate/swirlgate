"""Status → Logs: the box's journal, read through the root helper, for an admin.

The boot's log is readable without SSH. The console's user is not in
systemd-journal and never reads the journal itself: the read-only `journal` verb does
(swirlgate/journal_log.py: closed lists, at most 2000 entries, newest first, control characters
stripped, secrets blanked). The text is untrusted (DHCP host names, peer data): the template
escapes it, never `|safe`, and the download is text/plain with `nosniff` and an attachment header.

Routes (admin only — a viewer gets 403 and no menu entry):
  GET /logs            the filter form (boot, priority, source) and the table; GET parameters
  GET /logs/download   the same selection as a text/plain attachment, from the same verb

Not offered to the MCP or the brain: log text is a prompt-injection carrier.
"""
from __future__ import annotations

from fastapi import Depends, FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse

from swirlgate import journal_log, users

BOOT_PARAM = {"0": "this", "-1": "previous"}      # the page's words; the helper's socket takes no "-1"
DEFAULTS = {"boot": "0", "priority": "warning", "source": "swirlgate"}


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    admin, page = h["admin"], h["page"]

    def selection(request: Request) -> tuple[dict, str | None]:
        """The GET parameters against the closed lists: (values, a refusal or None)."""
        q = {k: request.query_params.get(k, v) for k, v in DEFAULTS.items()}
        if q["boot"] not in BOOT_PARAM or q["priority"] not in journal_log.PRIORITIES \
                or q["source"] not in journal_log.SOURCES:
            return dict(DEFAULTS), "That selection is not one of the offered choices."
        return q, None

    def read(q: dict) -> dict:
        code, out = stage.priv("journal", BOOT_PARAM[q["boot"]], q["priority"], q["source"])
        if code or not isinstance(out, dict):
            return {"error": "The journal could not be read: "
                             + ((out or {}).get("error") or "the root helper did not answer"),
                    "entries": [], "count": 0, "cut": False, "available": True, "limit": journal_log.MAX_ENTRIES}
        return out

    @app.get("/logs", response_class=HTMLResponse)
    def logs_view(request: Request, session: users.Session = Depends(admin)):
        q, refused = selection(request)
        doc = read(q)
        return page(request, "logs.html", session, 400 if refused else 200, q=q, doc=doc, refused=refused,
                    priorities=list(journal_log.PRIORITIES), sources=list(journal_log.SOURCES))

    @app.get("/logs/download")
    def logs_download(request: Request, session: users.Session = Depends(admin)):
        q, refused = selection(request)
        if refused:
            return PlainTextResponse(refused + "\n", status_code=400)
        doc = read(q)
        if doc.get("error"):
            return PlainTextResponse(doc["error"] + "\n", status_code=502)
        if not doc.get("available", True):
            return PlainTextResponse("There is no previous boot in the journal.\n", status_code=404)
        name = f"swirlgate-journal-{q['source']}-{'previous' if q['boot'] == '-1' else 'this'}-boot.txt"
        return PlainTextResponse(journal_log.to_text(doc), headers={
            "Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})
