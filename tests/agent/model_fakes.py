"""A fake model endpoint on 127.0.0.1 (a port the OS picks): replays canned answers and records requests.
Nothing here reaches any other address."""
import http.server
import json
import threading
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
FAKE_KEY = "sk-FAKE-KEY-FOR-TESTS-0000"


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


class FakeModel:
    """`queue` holds the next answers: (status, body bytes) or a callable(request body) -> (status, body)
    or an Exception-free sentinel ("sleep", seconds). The last answer repeats when the queue runs out
    unless `strict`."""

    def __init__(self):
        self.queue = []
        self.requests = []          # (method, path, headers dict, body dict)
        self.delay = 0.0
        self.release = threading.Event()
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def respond(self):
                length = int(self.headers.get("Content-Length", 0) or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw) if raw else {}
                except ValueError:
                    body = {}
                fake.requests.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, body))
                if fake.delay:
                    fake.release.wait(fake.delay)
                if not fake.queue:
                    status, out = 404, b"{}"
                else:
                    item = fake.queue.pop(0) if len(fake.queue) > 1 else fake.queue[0]
                    status, out = item(body) if callable(item) else item
                self.send_response(status)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            do_GET = do_POST = respond

        class Quiet(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass

        self.server = Quiet(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fake_model():
    fake = FakeModel()
    yield fake
    fake.stop()
