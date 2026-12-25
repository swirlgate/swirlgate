"""The console's request guard, in front of every route.

The console parses forms before anyone signs in (`/login`), with Debian's python-multipart, which has
open CVEs in trixie. The console needs none of what they sit in, so the guard refuses it before a
parser sees it:

- `multipart/*` bodies: no page has a file upload or `enctype`, so a multipart body is never ours
  (CVE-2026-40347, CVE-2026-42561: preamble/epilogue and part-header parsing that eat the CPU).
- a raw `;` in an `application/x-www-form-urlencoded` body: a browser always writes it as `%3B`, while
  the parser takes it for a field separator (CVE-2026-53538) and, with no `&` in the body, looks for
  the next one across the whole rest of the body for every field (CVE-2026-53539, quadratic time).
- a body over `MAX_BODY`, and a Content-Length that is not a plain number.
- a Content-Type that is not `type/subtype`, alone or followed by `;` and parameters, in printable ASCII, or that
  comes twice. The guard and the parser must read the same type out of the header, and they read it with different
  code: the parser decodes the header as Latin-1, strips what Unicode calls white space (0xA0, 0x85) where bytes know
  only the ASCII kind, and takes `type=; x=y` for the type `type`. Either hid a form from the guard and not from the
  parser. So the guard does not try to read every header the parser's way: a header of any other shape is refused,
  and in the shape that is left the two agree. No browser and no client of the console sends another.

A path holding a NUL is refused first, with 400, whatever the method or the route. The decoded path
(`scope["path"]`) and the raw one (`scope["raw_path"]`, for `%00`) are both checked. `%00` has no upper/lower
case, and a double-encoded `%2500` decodes to the text `%00`, not to a NUL, so nothing else is a NUL.
Without this rule Starlette's `StaticFiles` (the `/static` and `/docs` mounts) answers 500 and logs a
traceback for such a path (`os.path.realpath`: embedded null character). The path is refused as it is:
nothing is stripped or cut.

A `Range` header that asks for more than one range is taken off the request, and the answer is the whole file
(a server may ignore the header; one range still works). No page asks for several ranges, while Starlette's
`FileResponse` (the `/static` and `/docs` mounts, before sign-in) builds one part per range with no limit on
their number, a few thousand in one header, and declares a Content-Length one byte short of that body.

The body is read here (at most `MAX_BODY` + 1 bytes) and handed on unchanged, so a route sees the same
request it would without the guard. The routes keep their own, smaller limits (`/mcp`, `/brain/*`).
"""

from __future__ import annotations

import re

MAX_BODY = 1024 * 1024        # the largest real form (an allow list, SSH keys) is a few tens of KiB
# The one shape of Content-Type that is let through (the module text says why): type/subtype, then nothing or `;` and
# printable ASCII.
_CTYPE = re.compile(rb" *[A-Za-z0-9.+_-]+/[A-Za-z0-9.+_-]+ *(;[\x20-\x7e]*)?")


def _reply(status: int, text: str, extra: dict[str, str]):
    body = text.encode()
    start = {"type": "http.response.start", "status": status,
             "headers": [(b"content-type", b"text/plain; charset=utf-8"),
                         (b"content-length", str(len(body)).encode()),
                         (b"cache-control", b"no-store"), (b"connection", b"close"),
                         *((k.lower().encode(), v.encode()) for k, v in extra.items())]}
    return start, {"type": "http.response.body", "body": body}


class BodyGuard:
    def __init__(self, app, max_body: int = MAX_BODY, headers: dict[str, str] | None = None):
        self.app = app
        self.max_body = max_body
        self.headers = dict(headers or {})     # the console's security headers, on a refusal too

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        raw = scope.get("raw_path") or b""
        if "\x00" in scope.get("path", "") or b"%00" in raw or b"\x00" in raw:
            start, body = _reply(400, "a NUL in the path", self.headers)
            await send(start)
            return await send(body)
        headers = {}
        for k, v in scope.get("headers", []):
            headers.setdefault(k.lower(), v)
        raw_ctype = headers.get(b"content-type", b"")
        ctype = raw_ctype.split(b";", 1)[0].strip().lower()
        ctypes = sum(1 for k, _ in scope.get("headers", []) if k.lower() == b"content-type")
        ranges = [v for k, v in scope.get("headers", []) if k.lower() == b"range"]
        if len(ranges) > 1 or (ranges and b"," in ranges[0]):
            scope = {**scope, "headers": [(k, v) for k, v in scope["headers"] if k.lower() not in (b"range", b"if-range")]}

        async def refuse(status: int, text: str):
            start, body = _reply(status, text, self.headers)
            await send(start)
            await send(body)

        if ctypes > 1 or (raw_ctype and _CTYPE.fullmatch(raw_ctype) is None):
            return await refuse(400, "bad Content-Type")
        if ctype.startswith(b"multipart/"):
            return await refuse(415, "multipart bodies are not accepted here")
        length = headers.get(b"content-length")
        if length is not None:
            if not length.isdigit():
                return await refuse(400, "bad Content-Length")
            if int(length) > self.max_body:
                return await refuse(413, "request too large")

        # Read the body here (bounded), then replay it: chunked requests have no Content-Length.
        chunks, size, more = [], 0, True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_body:
                return await refuse(413, "request too large")
            chunks.append(chunk)
            more = message.get("more_body", False)
        body = b"".join(chunks)
        if ctype == b"application/x-www-form-urlencoded" and b";" in body:
            return await refuse(400, "a raw ';' in a form body (a browser sends %3B)")

        sent = False

        async def replay():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()                    # after the body: wait for the disconnect

        return await self.app(scope, replay, send)
