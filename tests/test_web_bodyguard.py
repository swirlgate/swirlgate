"""The console's request-body guard (swirlgate/web/bodyguard.py): the open python-multipart CVEs in
trixie never reach the parser."""
import asyncio

from swirlgate.web.bodyguard import MAX_BODY, BodyGuard
from tests.web_util import env  # noqa: F401


def run(guard, headers, chunks):
    """Drive the guard as an ASGI server would; answer (status, body, what the inner app received)."""
    seen = {}

    async def inner(scope, receive, send):
        body = b""
        while True:
            m = await receive()
            body += m.get("body", b"")
            if not m.get("more_body"):
                break
        seen["body"] = body
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    g = BodyGuard(inner, **guard)
    queue = [{"type": "http.request", "body": c, "more_body": i < len(chunks) - 1} for i, c in enumerate(chunks)]
    out = []

    async def receive():
        return queue.pop(0) if queue else {"type": "http.disconnect"}

    async def send(m):
        out.append(m)

    scope = {"type": "http", "method": "POST", "path": "/login",
             "headers": [(k.encode(), v.encode()) for k, v in headers]}
    asyncio.run(g(scope, receive, send))
    status = out[0]["status"]
    return status, b"".join(m.get("body", b"") for m in out[1:]), seen.get("body"), dict(out[0]["headers"])


FORM = [("content-type", "application/x-www-form-urlencoded")]


def test_a_plain_form_reaches_the_route_unchanged_even_in_chunks():
    status, _, body, _ = run({}, FORM, [b"username=a&pass", b"word=b%3Bc"])
    assert status == 200 and body == b"username=a&password=b%3Bc"


def test_multipart_is_refused_before_the_parser():
    for ct in ("multipart/form-data; boundary=x", "Multipart/Mixed"):
        status, text, body, _ = run({}, [("content-type", ct)], [b"--x\r\n"])
        assert status == 415 and body is None and b"multipart" in text


def test_a_raw_semicolon_in_a_form_body_is_refused():
    status, _, body, _ = run({}, FORM, [b"a=1;b=2"])
    assert status == 400 and body is None
    # elsewhere a ';' is data (JSON for /mcp and /brain)
    status, _, body, _ = run({}, [("content-type", "application/json")], [b'{"a":";"}'])
    assert status == 200 and body == b'{"a":";"}'


def test_too_large_by_content_length_or_by_counting():
    status, *_ = run({"max_body": 10}, FORM + [("content-length", "11")], [b"x" * 11])
    assert status == 413
    status, _, body, _ = run({"max_body": 10}, FORM, [b"x" * 6, b"x" * 6])     # chunked: no length
    assert status == 413 and body is None
    status, *_ = run({"max_body": 10}, FORM, [b"x" * 10])
    assert status == 200
    assert MAX_BODY == 1024 * 1024


def test_a_content_length_that_is_not_a_number_is_refused():
    for bad in ("-1", "1e3", " 5", "abc"):
        status, _, body, _ = run({}, FORM + [("content-length", bad)], [b"a=1"])
        assert status == 400 and body is None


def test_a_refusal_carries_the_security_headers():
    _, _, _, headers = run({"headers": {"X-Content-Type-Options": "nosniff"}}, [("content-type", "multipart/form-data")], [b""])
    assert headers[b"x-content-type-options"] == b"nosniff" and headers[b"cache-control"] == b"no-store"


def test_the_console_has_the_guard_in_front_of_login(env):
    client, *_ = env
    client.cookies.clear()
    r = client.post("/login", files={"username": (None, "a"), "password": (None, "b")})
    assert r.status_code == 415 and r.headers["x-content-type-options"] == "nosniff"
    r = client.post("/login", content=b"username=a;password=b",
                    headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 400
    r = client.post("/login", content=b"x" * (MAX_BODY + 1),
                    headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413
    r = client.post("/login", data={"username": "nobody", "password": "a;b"})    # ';' encoded: a normal attempt
    assert r.status_code not in (400, 413, 415)


def test_the_type_is_read_the_way_starlette_reads_it():
    # parameters and case do not hide a form; two Content-Type headers are refused
    for ct in ("application/x-www-form-urlencoded; charset=utf-8", "Application/X-WWW-Form-Urlencoded"):
        status, *_ = run({}, [("content-type", ct)], [b"a=1;b=2"])
        assert status == 400
    status, *_ = run({}, [("content-type", "multipart/form-data; boundary=x"), ("content-type", "multipart/form-data; boundary=x")], [b""])
    assert status == 400


def run_raw(ctype: bytes, body: bytes):
    """As run(), with the Content-Type as bytes: what a client can put on the wire, not what str can hold."""
    out = []

    async def inner(scope, receive, send):
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    queue = [{"type": "http.request", "body": body, "more_body": False}]

    async def receive():
        return queue.pop(0) if queue else {"type": "http.disconnect"}

    async def send(m):
        out.append(m)

    asyncio.run(BodyGuard(inner)({"type": "http", "method": "POST", "path": "/login",
                                  "headers": [(b"content-type", ctype)]}, receive, send))
    return out[0]["status"]


def test_a_type_the_parser_would_read_differently_is_refused():
    # the parser strips what Unicode calls white space from the Latin-1 text of the header; bytes.strip does not
    for ct in (b"\xa0application/x-www-form-urlencoded", b"application/x-www-form-urlencoded\xa0",
               b"\x85application/x-www-form-urlencoded; charset=utf-8", b"\xa0multipart/form-data; boundary=x",
               b"\x1fapplication/x-www-form-urlencoded", b"application/x-www-form-urlencoded\x0b",
               b"application/x-www-form-urlenc\xf6ded", b"text/plain\x7f",
               # the parser takes `name=` in front of the first ';' for the type `name`
               b"application/x-www-form-urlencoded=; boundary=x", b"multipart/form-data=;boundary=x",
               b'"application/x-www-form-urlencoded"', b"application/x-www-form-urlencoded, text/plain", b"form"):
        assert run_raw(ct, b"a;" * 2000) == 400, ct
    # two Content-Type headers: nobody sends them, and which one counts is the parser's choice
    status, *_ = run({}, [("content-type", "text/plain"), ("content-type", "application/x-www-form-urlencoded")], [b"a;b"])
    assert status == 400


def test_the_types_real_clients_send_pass():
    for ct in (b"application/json", b"application/json; charset=utf-8", b"text/plain;charset=UTF-8",
               b" application/vnd.example+json ", b"application/x-www-form-urlencoded; charset=UTF-8", b""):
        assert run_raw(ct, b"a=1") == 200, ct


def test_whatever_passes_the_guard_is_no_form_the_parser_sees_and_the_guard_does_not():
    # every single byte in front of, behind and inside the two types the parser acts on, through Starlette's own
    # reading of the header: a header the guard lets through with a ';' body is never a form to the parser
    from python_multipart.multipart import parse_options_header
    parsed = (b"application/x-www-form-urlencoded", b"multipart/form-data")
    for base in parsed:
        for byte in range(256):
            one = bytes([byte])
            for ct in (one + base, base + one, base[:5] + one + base[5:], base + one + b"; boundary=x",
                       one + base + b"; boundary=x", base + b";" + one, b" " + one + b" " + base,
                       base + one + b";", base + b" " + one + b"; a=b", one + b";" + base, base + one + one + b";x"):
                if run_raw(ct, b"a;b") != 200:
                    continue
                try:
                    seen = parse_options_header(ct)[0]
                except Exception:
                    continue
                assert seen not in parsed, ct


def test_other_scopes_pass_through():
    seen = []

    async def inner(scope, receive, send):
        seen.append(scope["type"])

    g = BodyGuard(inner)
    for kind in ("lifespan", "websocket"):
        asyncio.run(g({"type": kind, "headers": [(b"content-type", b"multipart/form-data")]}, None, None))
    assert seen == ["lifespan", "websocket"]


# --- a NUL in the path: StaticFiles would answer 500 and log a traceback ---------------------------

import urllib.parse  # noqa: E402

import pytest  # noqa: E402

from swirlgate.web.app import create_app  # noqa: E402
from swirlgate.web.staging import Staging  # noqa: E402
from tests.conftest import EXAMPLE  # noqa: E402
from tests.web_util import FakePriv  # noqa: E402

NUL_PATHS = ["/static/style.css%00.txt", "/static/..%00/style.css", "/docs/%00x",
             "/login%00", "/healthz%00", "/mcp%00", "/%00",
             "/%00static/style.css", "/static/style.css%00", "/docs/guides/x.html%00"]


@pytest.fixture
def raw_app(tmp_path):
    """The real console app with a /docs mount (the test client would normalise paths, so the tests
    below build the ASGI scope by hand, as uvicorn does: raw_path as sent, path percent-decoded)."""
    docs = tmp_path / "docs"
    (docs / "guides").mkdir(parents=True)
    (docs / "index.html").write_text("<p>index</p>")
    (docs / "guides/x.html").write_text("<p>x</p>")
    running = tmp_path / "etc/swirlgate.toml"
    running.parent.mkdir()
    running.write_text(EXAMPLE.read_text() + "\n[console]\ndocs_public = true\n")      # served without a sign-in
    return create_app(tmp_path / "console", Staging(tmp_path / "console", running=running, priv=FakePriv()),
                      sys_root=tmp_path, docs_dir=docs)


def call(app, raw_path: str, method: str = "GET", body: bytes = b""):
    """One request straight into the ASGI app; (status, headers, body). Exceptions are not caught."""
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "https",
             "path": urllib.parse.unquote(raw_path), "raw_path": raw_path.encode(), "query_string": b"",
             "root_path": "", "client": ("192.0.2.1", 40000), "server": ("192.0.2.2", 443),
             "headers": [(b"host", b"swirlgate.test"), (b"content-length", str(len(body)).encode())]}
    out = []

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(m):
        out.append(m)

    asyncio.run(app(scope, receive, send))
    return out[0]["status"], dict(out[0]["headers"]), b"".join(m.get("body", b"") for m in out[1:])


def test_the_nul_really_arrives_in_the_hand_built_scope():
    # the check the other tests lean on: the decoded path holds a real NUL, the raw one keeps %00
    assert "\x00" in urllib.parse.unquote("/static/style.css%00.txt")


@pytest.mark.parametrize("raw", NUL_PATHS)
def test_a_nul_in_the_path_is_a_400_and_never_a_500(raw_app, raw):
    status, headers, body = call(raw_app, raw)          # no exception may escape the app
    assert status == 400 and b"NUL" in body
    assert headers[b"x-content-type-options"] == b"nosniff" and headers[b"cache-control"] == b"no-store"


def test_the_nul_rule_holds_for_every_method(raw_app):
    for method in ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"):
        status, _, _ = call(raw_app, "/static/style.css%00.txt", method, b"a=1" if method == "POST" else b"")
        assert status == 400, method
    status, *_ = call(raw_app, "/login%00", "POST", b"username=a&password=b")
    assert status == 400


def test_a_decoded_nul_alone_or_a_raw_one_alone_is_enough():
    seen = []

    async def inner(scope, receive, send):
        seen.append(1)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    out = []

    async def send(m):
        out.append(m)

    g = BodyGuard(inner)
    for scope in ({"path": "/a\x00b", "raw_path": b"/ab"}, {"path": "/ab", "raw_path": b"/a%00b"},
                  {"path": "/a\x00b"}):
        asyncio.run(g({"type": "http", "headers": [], **scope}, receive, send))
    assert not seen and [m["status"] for m in out if m["type"] == "http.response.start"] == [400, 400, 400]
    # the double-encoded form is the text "%00", not a NUL: it goes on
    asyncio.run(g({"type": "http", "headers": [], "path": "/a%00b", "raw_path": b"/a%2500b"}, receive, send))
    assert seen == [1]


def test_the_files_still_answer_and_the_other_malformed_paths_are_not_a_500(raw_app):
    assert call(raw_app, "/static/style.css")[0] == 200
    assert call(raw_app, "/docs/")[0] == 200
    assert call(raw_app, "/docs/guides/x.html")[0] == 200
    for raw in ("/static/" + "a" * 5000, "/docs/" + "a" * 5000, "/static/%2e%2e/%2e%2e/etc/passwd",
                "/static/%2E%2E%2fstyle.css", "/docs/%2e%2e/%2e%2e/etc/passwd", "/static/%", "/docs/%",
                "/static/%zz", "/static/%ff", "/docs/%ff", "/static/a\\b", "/static/..\\style.css", "/docs/a%5cb"):
        assert call(raw_app, raw)[0] in (400, 404), raw


def headers_seen(headers):
    seen = {}

    async def inner(scope, receive, send):
        seen["headers"] = scope["headers"]
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(m):
        pass

    asyncio.run(BodyGuard(inner)({"type": "http", "method": "GET", "path": "/static/style.css",
                                  "headers": headers}, receive, send))
    return seen["headers"]


def test_one_range_is_handed_on_and_several_are_taken_off_the_request():
    one = [(b"host", b"x"), (b"range", b"bytes=0-9")]
    assert headers_seen(one) == one
    assert headers_seen([(b"host", b"x"), (b"Range", b"bytes=0-0,2-2"), (b"if-range", b'"e"')]) == [(b"host", b"x")]
    assert headers_seen([(b"range", b"bytes=0-0"), (b"range", b"bytes=2-2")]) == []


def call_with(app, path, extra):
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "https",
             "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
             "client": ("192.0.2.1", 40000), "server": ("192.0.2.2", 443),
             "headers": [(b"host", b"swirlgate.test"), *extra]}
    out = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(m):
        out.append(m)

    asyncio.run(app(scope, receive, send))
    return out[0]["status"], dict(out[0]["headers"]), b"".join(m.get("body", b"") for m in out[1:])


def test_a_static_file_asked_for_in_thousands_of_ranges_is_answered_whole_with_a_true_length(raw_app):
    whole = call_with(raw_app, "/static/style.css", [])[2]
    many = ",".join(f"{i}-{i}" for i in range(0, 6000, 2)).encode()
    status, headers, body = call_with(raw_app, "/static/style.css", [(b"range", b"bytes=" + many)])
    assert status == 200 and body == whole and int(headers[b"content-length"]) == len(body)
    status, headers, body = call_with(raw_app, "/static/style.css", [(b"range", b"bytes=0-9,20-29")])
    assert status == 200 and int(headers[b"content-length"]) == len(body)
    status, headers, body = call_with(raw_app, "/static/style.css", [(b"range", b"bytes=0-9")])
    assert status == 206 and body == whole[:10] and headers[b"content-range"].startswith(b"bytes 0-9/")
