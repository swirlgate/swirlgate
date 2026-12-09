"""swirlgate/web/static/updates-watch.js, run under node with a fake document, fetch and timers: the page keeps
asking while the console is away, reloads only when a fresh copy of the page says `idle`, and does nothing on a
page that is not following a run. Skipped without node (the page's markup is tested in test_web_updates.py)."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

JS = Path(__file__).resolve().parents[1] / "swirlgate/web/static/updates-watch.js"
pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="needs node")

HARNESS = r"""
const fs = require("fs");
const script = fs.readFileSync(process.argv[1], "utf8");
const steps = JSON.parse(process.argv[2]);          // what each fetch does, in order
const hasNote = process.argv[3] !== "none";
const log = {reloads: 0, fetches: 0, texts: [], timers: 0, urls: []};
const text = {textContent: "running now"};
const note = {getAttribute: (k) => (k === "data-down" ? "console is restarting" : null)};
const timers = [];
const sandbox = {
  document: {getElementById: (id) => (!hasNote ? null : id === "upgrade-watch" ? note : text)},
  location: {pathname: "/updates", reload: () => { log.reloads++; }},
  setTimeout: (fn) => { log.timers++; timers.push(fn); },
};
sandbox.window = {fetch: true};
sandbox.fetch = (url, opts) => {
  log.fetches++; log.urls.push([url, opts.credentials, opts.cache, opts.redirect]);
  const step = steps[log.fetches - 1];
  if (step === "refused") return Promise.reject(new TypeError("Failed to fetch"));
  if (step === "redirect") return Promise.resolve({type: "opaqueredirect", ok: false});
  if (step === "500") return Promise.resolve({type: "basic", ok: false});
  const body = '<head><meta name="swirlgate-upgrade" content="' + step + '"></head>';
  return Promise.resolve({type: "basic", ok: true, text: () => Promise.resolve(body)});
};
require("vm").runInNewContext(script, sandbox);
(async () => {
  for (let i = 0; i < steps.length && timers.length; i++) {
    const fn = timers.shift(); fn();
    await new Promise((r) => setImmediate(r)); await new Promise((r) => setImmediate(r));
    log.texts.push(text.textContent);
  }
  console.log(JSON.stringify(log));
})();
"""


def drive(steps, note=True):
    r = subprocess.run(["node", "-e", HARNESS, str(JS), json.dumps(steps), "note" if note else "none"],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_it_keeps_asking_through_a_restart_and_reloads_when_the_page_says_idle():
    out = drive(["running", "refused", "refused", "unknown", "running", "idle"])
    assert out["fetches"] == 6 and out["reloads"] == 1
    assert out["texts"][1] == "console is restarting" and out["texts"][2] == "console is restarting"
    assert out["texts"][3] == "running now" and out["texts"][4] == "running now"      # back, still running
    assert out["urls"][0] == ["/updates", "same-origin", "no-store", "manual"]


def test_unknown_is_not_the_end_of_the_run():
    """The root helper not answering yet (the console is back first) must not end the following."""
    out = drive(["unknown", "unknown", "running"])
    assert out["reloads"] == 0 and out["fetches"] == 3


def test_an_ended_session_reloads_at_once():
    assert drive(["redirect"])["reloads"] == 1


def test_an_error_status_waits_one_interval_before_the_reload():
    """The console may be half up (a 5xx while it starts): the reload is a timer, not immediate."""
    out = drive(["500"])
    assert out["reloads"] == 0 and out["fetches"] == 1 and out["timers"] == 2
    out = drive(["500", "running"])                  # the second timer to fire is the reload
    assert out["reloads"] == 1 and out["fetches"] == 1


def test_it_does_nothing_on_a_page_that_is_not_following_a_run():
    out = drive(["idle"], note=False)
    assert out["fetches"] == 0 and out["reloads"] == 0 and out["timers"] == 0


def test_every_poll_is_a_timer_not_a_tight_loop():
    out = drive(["running", "running", "running"])
    assert out["fetches"] == 3 and out["timers"] >= 3
