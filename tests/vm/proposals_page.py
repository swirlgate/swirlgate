"""The Suricata page's "Rules the brain would silence", and the model's level on Brain → Model, as an admin uses them, one
step per call, for bench.sh.

    proposals_page.py STATE signin | ask | says TEXT | show | offers SID | hides SID | stage SID | staged-only SID | discard | cleanup
                             | brain-says TEXT | measure

Run as root on the test machine. `signin` makes an admin account of its own (removed by `cleanup`) and keeps its
session in STATE (0600). Exit status 0: the step did, or the page shows, what its name says."""
import json
import os
import re
import sys

import httpx

from swirlgate import db, users
from swirlgate.web.staging import Staging

BASE = "https://127.0.0.1:8443"
NAME = "bench-proposals"


def section(c: httpx.Client) -> str:
    text = c.get("/suricata").text
    return text.split('id="proposals"')[1].split("<details")[0] if 'id="proposals"' in text else ""


def account(conn):
    return conn.execute("SELECT id FROM users WHERE username = ?", (NAME,)).fetchone()


def main(path: str, step: str, *args: str) -> bool:
    if step in ("signin", "cleanup"):
        conn = db.connect()
        try:
            old = account(conn)
            if old is not None:
                users.delete(conn, old["id"], actor="bench")
            if step == "cleanup":
                if os.path.exists(path):
                    os.unlink(path)
                return account(conn) is None
            uid = users.create(conn, NAME, os.urandom(16).hex(), "admin", actor="bench")
            token = users.start_session(conn, users.User(uid, NAME, "admin"))
        finally:
            conn.close()
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump({"swirlgate_session": token}, f)
        return True
    with open(path) as f:
        cookies = json.load(f)
    with httpx.Client(base_url=BASE, verify=False, follow_redirects=True, timeout=120, cookies=cookies) as c:
        def post(url: str, **data) -> bool:
            token = re.search(r'name="csrf" value="([^"]+)"', c.get("/").text).group(1)
            return c.post(url, data={"csrf": token, **data}).status_code == 200
        if step == "ask":
            return post("/suricata/proposals/ask")
        if step == "brain-says":
            return args[0] in c.get("/brain/model").text
        if step == "measure":
            return post("/brain/model/measure")
        if step == "says":
            return args[0] in section(c)
        if step == "show":                           # for a person reading a failed run
            print(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", section(c))) or "(the section is not on the page)")
            return True
        if step == "offers":
            return f'name="sid" value="{args[0]}"' in section(c)
        if step == "hides":                          # the list is there, and the rule is not one to tick
            page = section(c)
            return 'name="sid"' in page and f'name="sid" value="{args[0]}"' not in page
        if step == "stage":
            rid = re.search(r'name="request" value="([0-9a-f]+)"', section(c)).group(1)
            return post("/suricata/proposals/stage", request=rid, sid=args[0])
        if step == "staged-only":                    # the staged change is this rule in [suricata] disable
            stage = Staging(db.state_dir())
            lines = [x[1:].strip() for x in stage.diff() if x[:1] in "+-" and x[:3] not in ("+++", "---")]
            print("\n".join(lines))
            return "".join(x for x in lines if x not in ("", "[suricata]")).replace(",]", "]") == f"disable = [{args[0]}]"
        if step == "discard":
            return post("/changes/discard")
    print(f"no step {step}", file=sys.stderr)
    return False


if __name__ == "__main__":
    sys.exit(0 if main(*sys.argv[1:]) else 1)
