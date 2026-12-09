"""Fakes for the agent's tests: a firewall's HTTPS endpoint on 127.0.0.1 (a port the OS picks), a
throwaway certificate, a terminal, a systemctl. Nothing here reaches any other address."""
import http.server
import json
import shutil
import ssl
import subprocess
import threading

import pytest

# Not a real token: the fixtures that look like secrets are made of obviously fake text.
FAKE_TOKEN = "swirlgate_brain_FAKE-TOKEN-FOR-TESTS"
FAKE_CODE = "ABCD-EFGH-JKLM"


def make_cert(directory):
    """(cert path, key path, key pin, certificate hash) of a new self-signed certificate; skip without openssl."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl is not installed: no throwaway certificate")
    crt, key = directory / "tls.crt", directory / "tls.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-days", "2", "-subj", "/CN=fake-firewall", "-keyout", str(key), "-out", str(crt)],
                   check=True, capture_output=True)
    import hashlib
    der = ssl.PEM_cert_to_DER_cert(crt.read_text())
    return crt, key, key_pin_with_openssl(crt), hashlib.sha256(der).hexdigest()


def key_pin_with_openssl(crt):
    """SHA-256 hex of the certificate's SubjectPublicKeyInfo, by openssl (independent of swirlagent's parser)."""
    import hashlib
    pub = subprocess.run(["openssl", "x509", "-in", str(crt), "-pubkey", "-noout"], check=True, capture_output=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub, check=True, capture_output=True).stdout
    return hashlib.sha256(der).hexdigest()


class FakeFirewall:
    """Answers /mcp and /brain/pair the way swirlgate does, with knobs a test turns."""

    def __init__(self, directory):
        self.crt, self.key, self.fingerprint, self.cert_hash = make_cert(directory)   # fingerprint = the key pin
        self.token = FAKE_TOKEN
        self.code = FAKE_CODE
        self.requests = []                 # (path, headers dict, body dict)
        self.status = None                 # force this HTTP status with an empty body
        self.delay = 0.0                   # sleep this long before answering
        self.tool_results = {}             # tool name -> result dict (the whole MCP result)
        self.rpc_errors = {}               # tool name -> JSON-RPC error message
        self.pair_status = 200
        self.pair_extra = {}               # more keys in the pair answer (`updates`); none, like an older firewall
        self.release = threading.Event()
        fw = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def answer(self, status, obj=None):
                body = b"" if obj is None else json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = {}
                fw.requests.append((self.path, dict(self.headers), body))
                if fw.delay:
                    fw.release.wait(fw.delay)
                if fw.status is not None:
                    return self.answer(fw.status)
                if self.path == "/brain/pair":
                    if fw.pair_status != 200:
                        return self.answer(fw.pair_status, {"error": "refused"})
                    if body.get("code") != fw.code:
                        return self.answer(403, {"error": "refused"})
                    return self.answer(200, {"token": fw.token, "hostname": "fake-firewall", "version": "0.0.0",
                                             **fw.pair_extra})
                if self.path != "/mcp":
                    return self.answer(404)
                if self.headers.get("Authorization") != "Bearer " + fw.token:
                    return self.answer(401, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "no"}})
                method, id_ = body.get("method"), body.get("id")
                params = body.get("params") or {}
                if method == "tools/list":
                    return self.answer(200, {"jsonrpc": "2.0", "id": id_, "result": {"tools": [
                        {"name": "heartbeat", "description": "alive", "inputSchema": {"type": "object"}}]}})
                tool = params.get("name")
                if tool in fw.rpc_errors:
                    return self.answer(200, {"jsonrpc": "2.0", "id": id_,
                                             "error": {"code": -32602, "message": fw.rpc_errors[tool]}})
                result = fw.tool_results.get(tool)
                if result is None:
                    result = {"content": [{"type": "text", "text": "{}"}], "structuredContent": {"mode": "management",
                              "time": "2026-11-26T10:00:00Z"}, "isError": False}
                return self.answer(200, {"jsonrpc": "2.0", "id": id_, "result": result})

        class Quiet(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):      # a client that hangs up (a pin check) is no news
                pass

        self.server = Quiet(("127.0.0.1", 0), Handler)
        ctx = self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(self.crt), str(self.key))
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = f"https://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def renew(self, directory, same_key=True):
        """Present a new certificate from now on: the same key (a renewal) or a new one (a replacement).
        Returns the certificate's own hash."""
        crt = directory / ("renewed.crt" if same_key else "replaced.crt")
        key = self.key if same_key else directory / "replaced.key"
        cmd = ["openssl", "req", "-x509", "-days", "2", "-subj", "/CN=fake-firewall", "-out", str(crt)]
        cmd += ["-key", str(key)] if same_key else ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                                                    "-keyout", str(key)]
        subprocess.run(cmd, check=True, capture_output=True)
        self.ctx.load_cert_chain(str(crt), str(key))
        import hashlib
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(crt.read_text())).hexdigest(), key_pin_with_openssl(crt)

    def stop(self):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def firewall(tmp_path):
    fw = FakeFirewall(tmp_path)
    yield fw
    fw.stop()


class FakeTerminal:
    """Stands in for the operator's terminal: records what is said and asked, answers from a script."""

    def __init__(self, answers=(), code=FAKE_CODE):
        self.events = []                   # ("say"|"ask"|"secret", text) in order
        self.answers = list(answers)
        self.code = code

    def say(self, text):
        self.events.append(("say", text))

    def ask(self, prompt):
        self.events.append(("ask", prompt))
        return self.answers.pop(0) if self.answers else ""

    def secret(self, prompt):
        self.events.append(("secret", prompt))
        return self.code

    def said(self):
        return "\n".join(t for k, t in self.events if k == "say")


class FakeSystemctl:
    def __init__(self, active="active"):
        self.calls = []
        self.active = active

    def __call__(self, *args):
        self.calls.append(args)
        if args[:1] == ("is-active",):
            return 0 if self.active == "active" else 3, self.active
        return 0, ""


# what swirlgate/brain_reports.py answers once the brain has written PER_HOUR reports in the last hour
REPORT_LIMIT = ("at most 30 reports an hour: this one was not taken; fold what you have into one report and try "
                "again later")


class FakeTools:
    """A channel that answers `call(tool, args)` from a dict of results; a value that is an exception is raised.
    Everything called is kept in `calls` as (tool, args)."""

    def __init__(self, results, down=None):
        self.results = dict(results)
        self.calls = []
        self.down = down                    # an exception to raise for every call

    def call(self, tool, args=None):
        self.calls.append((tool, args))
        if self.down is not None:
            raise self.down
        out = self.results.get(tool, {"stored": True, "queued": True})
        if isinstance(out, Exception):
            raise out
        return out

    def told(self, tool):
        return [a for t, a in self.calls if t == tool]


def heartbeat_answer(state="online", online_since="2026-11-27T07:00:00Z", offline_at=None, mode="management"):
    """The firewall's heartbeat answer (swirlgate/brain.py `_heartbeat`): `online_since` only while
    online, `offline_at` when the brain last went offline (None: never)."""
    return {"mode": mode, "time": "2026-11-27T07:00:00Z", "state": state,
            "online_since": online_since if state == "online" else None, "offline_at": offline_at}
