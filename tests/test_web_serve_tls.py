"""The console's TLS: a TLS 1.2 client gets a suite with forward secrecy and an authenticated cipher, or nothing."""
import os
import shutil
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("uvicorn")
from uvicorn.main import main as uvicorn_cli  # noqa: E402

from swirlgate.web import serve  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
APP = """
async def app(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})
"""
KEYS = {"ECDSA": ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"], "RSA": ["rsa:2048"]}


def test_the_cipher_list_wins_over_one_on_the_command_line(monkeypatch):
    seen = {}
    monkeypatch.setattr(sys.modules["uvicorn.main"], "Server", None)               # main() puts its own there
    monkeypatch.setattr(serve.uvicorn_main, "main", lambda args, prog_name: seen.update(args=args))
    monkeypatch.setitem(serve.uvicorn_config.HTTP_PROTOCOLS, serve.NAME, "untouched")
    serve.main(["app:app", "--ssl-ciphers", "ALL"])
    assert uvicorn_cli.make_context("uvicorn", seen["args"]).params["ssl_ciphers"] == serve.CIPHERS


def test_the_list_holds_nothing_but_ephemeral_keys_and_authenticated_ciphers():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_ciphers(serve.CIPHERS)
    old = [c for c in ctx.get_ciphers() if c["protocol"] != "TLSv1.3"]
    assert {c["name"] for c in old} == set(serve.CIPHERS.split(":"))               # each name is one OpenSSL knows
    assert all(c["aead"] and c["kea"] == "kx-ecdhe" for c in old), old


@pytest.fixture(scope="module", params=list(KEYS))
def console(request, tmp_path_factory):
    """The module started as the unit starts it, with a certificate of this key type; (key type, port)."""
    if shutil.which("openssl") is None:
        pytest.skip("no openssl to make a certificate with")
    d = tmp_path_factory.mktemp("tls")
    (d / "tls_app.py").write_text(APP)
    subprocess.run(["openssl", "req", "-x509", "-newkey", *KEYS[request.param], "-nodes", "-days", "2", "-subj",
                    "/CN=console.example", "-keyout", d / "tls.key", "-out", d / "tls.crt"],
                   check=True, capture_output=True, timeout=60)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with open(d / "log", "wb") as log:
        server = subprocess.Popen([sys.executable, "-m", "swirlgate.web.serve", "tls_app:app", "--host", "127.0.0.1",
                                   "--port", str(port), "--lifespan", "off", "--ssl-keyfile", d / "tls.key",
                                   "--ssl-certfile", d / "tls.crt"],
                                  env={**os.environ, "PYTHONPATH": f"{ROOT}:{d}"}, stdout=log, stderr=log)
    try:
        for _ in range(300):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                assert server.poll() is None, (d / "log").read_text()
                time.sleep(0.1)
        else:
            pytest.fail("the server did not listen: " + (d / "log").read_text())
        yield request.param, port
    finally:
        server.terminate()
        server.wait(20)


def agreed(port: int, version: ssl.TLSVersion, ciphers: str | None = None) -> str | None:
    """The suite the server chose for a client that offers only these; None when it refused the handshake."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.minimum_version = ctx.maximum_version = version
    if ciphers:
        ctx.set_ciphers(ciphers)
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        try:
            with ctx.wrap_socket(raw) as s:
                return s.cipher()[0]
        except (ssl.SSLError, ConnectionResetError):
            return None


@pytest.mark.parametrize("suite", ["AES256-GCM-SHA384", "AES128-GCM-SHA256", "CHACHA20-POLY1305"])
def test_a_tls_1_2_client_gets_an_authenticated_cipher(console, suite):
    key, port = console
    assert agreed(port, ssl.TLSVersion.TLSv1_2, f"ECDHE-{key}-{suite}") == f"ECDHE-{key}-{suite}"


@pytest.mark.parametrize("suite", ["ECDHE-{key}-AES256-SHA", "ECDHE-{key}-AES128-SHA", "ECDHE-{key}-AES256-SHA384",
                                   "AES256-SHA", "AES256-GCM-SHA384"])
def test_a_tls_1_2_client_with_nothing_but_cbc_or_an_rsa_key_exchange_is_refused(console, suite):
    key, port = console
    assert agreed(port, ssl.TLSVersion.TLSv1_2, suite.format(key=key) + ":@SECLEVEL=0") is None


def test_tls_1_3_is_served(console):
    _key, port = console
    assert agreed(port, ssl.TLSVersion.TLSv1_3) in ("TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
                                                    "TLS_AES_128_GCM_SHA256")
