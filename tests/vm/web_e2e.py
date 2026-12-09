"""Console end to end on the test machine, against the installed .deb (the root helper socket, real swirlgate-priv).

Run as root on the VM: python3 /opt/swirlgate/tests/vm/web_e2e.py
Signs up with the setup code, moves one port into (or back out of) a network on the Ports page, applies,
confirms on the pending page, and checks the result in /etc and in the kernel.
"""
import re
import subprocess
import sys
import time
import tomllib
from pathlib import Path

import httpx

BASE = "https://127.0.0.1:8443"
PW = "correct horse battery staple"


def sh(*a):
    return subprocess.run(a, capture_output=True, text=True).stdout.strip()


def csrf(c):
    return re.search(r'name="csrf" value="([^"]+)"', c.get("/").text).group(1)


def main() -> int:
    fails = 0

    def check(name, cond):
        nonlocal fails
        print(("PASS  " if cond else "FAIL  ") + name)
        fails += not cond

    c = httpx.Client(base_url=BASE, verify=False, follow_redirects=True, timeout=60)
    for _ in range(30):                     # the service may be restarting after a package install
        try:
            if c.get("/healthz").status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(1)
    code = sh("sudo", "-u", "swirlgate", "env", "SWIRLGATE_STATE_DIR=/var/lib/swirlgate/console", "swirlgate", "setup-code")
    if code and "already" not in code:
        r = c.post("/setup", data={"code": code, "username": "admin", "password": PW, "password2": PW})
        check("first admin created with the setup code", r.status_code == 200 and "Status" in r.text)
    else:
        r = c.post("/login", data={"username": "admin", "password": PW})
        check("signed in", r.status_code == 200)
    t = csrf(c)
    # Toggle one port in and out of a network, whatever config is running: an unassigned port goes
    # into the first network; on the next run, the test's own port (last port of a multi-port
    # network) comes back out.
    cfg = tomllib.loads(Path("/etc/swirlgate/swirlgate.toml").read_text())
    nets = cfg.get("network", [])
    used = {p for n in nets for p in n["ports"]}
    free = [p["name"] for p in cfg.get("port", []) if p["name"] not in used]
    if free:
        port, net, joined = free[0], next(n["name"] for n in nets if n.get("proto", "static") != "none"), True
    else:
        n = next(n for n in nets if len(n["ports"]) > 1)
        port, net, joined = n["ports"][-1], n["name"], False
    r = c.post("/ports/assign", data={"csrf": t, "port": port, "network": net if joined else ""})
    check(f"{port} staged {'into' if joined else 'out of'} {net}", r.status_code == 200 and "unapplied" in r.text)
    r = c.post("/changes/apply", data={"csrf": t})
    check("apply went through the real root helper", "Keep this change?" in r.text)
    time.sleep(3)
    def in_net() -> bool:
        after = tomllib.loads(Path("/etc/swirlgate/swirlgate.toml").read_text())
        return port in next(n for n in after["network"] if n["name"] == net)["ports"]
    check(f"{port} is down before confirm when taken out, up when added",
          ("state UP" in sh("ip", "link", "show", port)) == joined or not Path(f"/sys/class/net/{port}").exists())
    r = c.post("/changes/confirm", data={"csrf": t})
    check("confirmed", "Applied" in r.text)
    check("/etc/swirlgate/swirlgate.toml follows", in_net() == joined)
    newest = sorted(Path("/var/lib/swirlgate/history").glob("*.toml"))[-1].stem
    r = c.get("/history")
    check("history lists the newest confirmed version", newest in r.text)
    check("history version page opens", c.get(f"/history/{newest}").status_code == 200)
    check("no reboot banner (names match)", "Reboot required" not in r.text)
    check("state idle", '"idle"' in Path("/var/lib/swirlgate/state.json").read_text())
    r = c.get("/audit")
    check("audit shows apply and confirm", "changes.apply" in r.text and "changes.confirm" in r.text)
    check("no unapplied changes left", "unapplied" not in c.get("/").text)
    print(f"{'ok' if not fails else 'FAILED'}: {fails} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
