"""The console's reading of the `Host` header (swirlgate/web/hostcheck.py), the guard against DNS rebinding.

Input: the header's value.

Expected: an answer for any text, never an exception. A name the check lets through is one of the box's own."""
from __future__ import annotations

import ipaddress
from pathlib import Path
from types import SimpleNamespace

from swirlgate import config
from swirlgate.web import hostcheck

CONFIG = Path(__file__).resolve().parent / "host_header.toml"
OWN = {"localhost", "gate", "gate.local", "fw", "fw.local", "console.example.org", "alias.example.org", "nas.example.org"}
BELOW = (".localhost", ".wild.example.org", ".inside.example.org")
# the parts of the console's staging the check uses: the two files, and its way to parse a configuration text
_check = hostcheck.HostCheck(SimpleNamespace(running=CONFIG, staged_path=CONFIG.with_name("no-such-file"), loads=config.loads),
                             hostname=lambda: "gate")


def fuzz_one(data: bytes) -> None:
    header = data.decode("latin-1")             # as Starlette reads a header
    parsed = hostcheck.parse(header)
    allowed = _check.allowed(header)
    if parsed is None:
        assert not allowed or not header
        return
    name, literal = parsed
    if literal:
        ipaddress.ip_address(name.split("%", 1)[0])
        assert allowed
        return
    assert name.isascii() and name == name.lower() and 0 < len(name) <= 253 and not set(name) & set(" /:@[]%")
    assert allowed == (name in OWN or name in {b[1:] for b in BELOW} or name.endswith(BELOW))


if __name__ == "__main__":
    from fuzz import engine
    engine.run("host_header")
