"""System → Maintenance → Backup: the [backup] section (a nightly archive into a directory the admin mounted, onto a USB disk or
onto an NFS share), and how the last run went.

Routes: GET /backup; POST /backup  enabled ("on"), place (dir, usb, nfs), dir, usb_uuid, nfs_server, nfs_export, folder,
                                   keep, time.
        POST /backup/run  start the nightly backup of the applied settings now.
        POST /backup/download  password (the admin's own, asked again) → the archive as a download.
        GET  /backup/download  405 (no audit row: anyone signed in could flood the table).

The archive holds every secret on the box, so the download is the console's most sensitive answer: admins
only, the CSRF token and the origin, the admin's password again (the sign-in's throttle), an audit row for
every download and every refusal (never the bytes, never the password), `no-store`. The root helper makes
the archive in memory (`swirlgate-priv backup-download`); here it lives in this process's memory for the
length of the response and nowhere on a disk. Not offered to the read-only helper (it is not a read
verb) or to MCP (no tool asks for it)."""
from __future__ import annotations

import base64
import binascii
import re
import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, Response

from swirlgate import audit, users
from swirlgate.config import BACKUP_TIME, Backup, Config
from swirlgate.web import signin_wait
from swirlgate.web.pages import FormError, editor

FILE_NAME = re.compile(r"swirlgate-[A-Za-z0-9.-]{1,63}-\d{8}-\d{6}\.tar\.gz")


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    check_csrf, password_gate, Forbidden = h["check_csrf"], h["password_gate"], h["forbidden"]
    edit = editor(app)

    def backup_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None):
        # The archives and the last result are what the last run wrote down: no page view mounts a target.
        code, st = stage.priv("backup-status")
        return page(request, "backup.html", session, status_code, backup=stage.load()[0].backup, error=error,
                    st=st if code == 0 and isinstance(st, dict) else None)

    @app.get("/backup", response_class=HTMLResponse)
    def backup_view(request: Request, session: users.Session = Depends(current)):
        return backup_page(request, session)

    @app.post("/backup", dependencies=[Depends(check_origin)])
    def backup_save(request: Request, csrf: str = Form(""), enabled: str = Form(""), dir: str = Form(""),
                    place: str = Form("dir"), usb_uuid: str = Form(""), nfs_server: str = Form(""),
                    nfs_export: str = Form(""), folder: str = Form(""), keep: str = Form("14"), time: str = Form(BACKUP_TIME), session: users.Session = Depends(admin),
                    conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if not enabled:
                cfg.backup = None
                return
            try:
                k = int(keep.strip() or "14")
            except ValueError:
                raise FormError("keep: a whole number") from None
            typed = {"dir": dir.strip(), "usb_uuid": usb_uuid.strip(), "nfs_server": nfs_server.strip().lower(),
                     "nfs_export": nfs_export.strip(), "folder": folder.strip()}
            wanted = {"dir": ("dir",), "usb": ("usb_uuid", "folder"), "nfs": ("nfs_server", "nfs_export", "folder")}.get(place, ())
            # A field of a place that was not chosen goes when it only shows what was set before. One that was typed now is
            # kept, and the validation refuses it with both names: the person meant one of the two.
            kept = {k: v or None for k, v in typed.items()
                    if k in wanted or v != (getattr(cfg.backup, k, None) or "")}
            if place == "dir":
                kept["dir"] = typed["dir"]
            cfg.backup = Backup(keep=k, time=time.strip(), target=None if place == "dir" else place, **kept)
        return edit(request, session, conn, csrf, "backup", fn, "/backup",
                    lambda e: backup_page(request, session, 400, e))

    @app.post("/backup/run", dependencies=[Depends(check_origin)])
    def backup_run(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                   conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        code, out = stage.priv("backup-run")
        audit.record(conn, session.user.username, "backup.run", "started" if code == 0 else "refused")
        if code:
            return backup_page(request, session, 400, (out or {}).get("error") or "the root helper did not answer")
        return h["back"]("/backup")

    def refuse(conn: sqlite3.Connection, session: users.Session, why: str) -> None:
        audit.record(conn, session.user.username, "backup.download.refused", why)

    @app.post("/backup/download")
    def backup_download(request: Request, csrf: str = Form(""), password: str = Form(""),
                        session: users.Session = Depends(current),
                        conn: sqlite3.Connection = Depends(get_conn)):
        # Each check refuses on its own and leaves its audit row (the actor is the signed-in user).
        try:
            check_origin(request)
        except Forbidden:
            refuse(conn, session, "origin")
            raise
        if not session.user.is_admin:
            refuse(conn, session, "not an admin")
            raise Forbidden()
        try:
            check_csrf(session, csrf)
        except Forbidden:
            refuse(conn, session, "csrf token")
            raise
        gate = password_gate(request, session, conn, password, "backup")
        if gate != "ok":
            refuse(conn, session, "too many wrong passwords" if gate == "throttled" else "wrong password")
            if gate == "throttled":
                wait = request.state.signin_wait
                response = backup_page(request, session, 429, signin_wait.wait_saying(wait))
                response.headers["Retry-After"] = str(wait)
                return response
            return backup_page(request, session, 401, "Wrong password.")
        code, out = stage.priv("backup-download")
        data, name = None, out.get("name") if isinstance(out, dict) else None
        if code == 0 and isinstance(out, dict) and isinstance(out.get("data"), str) \
                and isinstance(name, str) and FILE_NAME.fullmatch(name):
            try:
                data = base64.b64decode(out["data"], validate=True)
            except (binascii.Error, ValueError):
                data = None
            if data is not None and (len(data) != out.get("size") or data[:2] != b"\x1f\x8b"):
                data = None
        if data is None:
            why = str((out or {}).get("error") or "the root helper did not make the archive")
            refuse(conn, session, f"helper: {why[:200]}")
            return backup_page(request, session, 500, "The backup could not be made. The reason is in the audit log.")
        audit.record(conn, session.user.username, "backup.download", f"{name} {len(data)} bytes")
        return Response(data, media_type="application/gzip", headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "Cache-Control": "no-store"})

    @app.get("/backup/download")
    def backup_download_get(session: users.Session = Depends(current),
                            conn: sqlite3.Connection = Depends(get_conn)):
        # no audit row: a viewer, or a cross-site <img>, could flood the audit table with GETs
        return Response("The download is a POST from System → Maintenance → Backup.", status_code=405,
                        media_type="text/plain", headers={"Allow": "POST", "Cache-Control": "no-store"})
