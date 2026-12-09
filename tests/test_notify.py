"""Notifications — emit into the spool, send with a fake opener, state, status."""
import json
import urllib.error

from swirlgate import config, notify

T0 = 1_800_000_000.0          # an arbitrary fixed clock, a few seconds into an hour
T0 -= T0 % 3600
T0 += 5
TOKEN = "123456:FAKE-token-not-real"
HOOK_URL = "https://hooks.example.net/h?key=FAKE-query-key"


class Resp:
    def __init__(self, status=200):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Net:
    """The fake opener: records every request; `fail` makes it raise, `status` changes the answer."""
    def __init__(self):
        self.reqs = []
        self.fail = None
        self.status = 200

    def __call__(self, req, timeout=None):
        self.reqs.append((req, timeout))
        if self.fail:
            raise self.fail
        return Resp(self.status)

    def bodies(self):
        return [json.loads(r.data) for r, _ in self.reqs]


def tg(name="phone", **kw):
    return config.Notify(name=name, kind="telegram", chat="-100200300", **kw)


def hook(name="hook", **kw):
    return config.Notify(name=name, kind="webhook", url=kw.pop("url", "https://hooks.example.net/h"), **kw)


class Box:
    def __init__(self, tmp_path, *channels):
        self.spool = tmp_path / "spool"
        self.state = tmp_path / "notify" / "state.json"
        self.secrets = tmp_path / "secrets"
        self.secrets.mkdir()
        self.cfg = config.Config(notify=list(channels))
        self.net = Net()

    def secret(self, name, value):
        (self.secrets / f"{name}.secret").write_text(value + "\n")

    def emit(self, event="system", severity="warn", title="t", text="x", now=T0, **kw):
        return notify.emit(event, severity, title, text, spool=self.spool, state=self.state, now=now, **kw)

    def send(self, now=T0):
        return notify.send(self.cfg, self.net, now=now, spool=self.spool, state=self.state,
                           secrets_dir=self.secrets, host="gw-test")

    def waiting(self):
        return notify._spool_files(self.spool)

    def rec(self, name):
        return json.loads(self.state.read_text())["channels"][name]


def test_filters_by_event_class_and_severity(tmp_path):
    b = Box(tmp_path, tg("a", events=["system"], min_severity="warn"), hook("b", events=["actions", "brain"], min_severity="urgent"),
            hook("c", enabled=False, url="https://c.example.net/h"))
    b.secret("a", TOKEN)
    b.emit("system", "info", "quiet")             # below a's min_severity, wrong class for b, c disabled
    b.emit("system", "warn", "to-a")
    b.emit("actions", "warn", "nobody")           # a wants system only; b wants urgent
    b.emit("brain", "urgent", "to-b")
    b.send()
    got = [(r.full_url.split("/")[2], j["text"] if "chat_id" in j else j["title"])
           for (r, _), j in zip(b.net.reqs, b.net.bodies())]
    assert ("api.telegram.org", "to-a\n\nx") in got and ("hooks.example.net", "to-b") in got and len(got) == 2
    assert b.waiting() == []


def test_telegram_request_shape(tmp_path):
    b = Box(tmp_path, tg())
    b.secret("phone", TOKEN)
    b.emit("system", "warn", "Apply rolled back", "Nobody confirmed <b>it</b>")
    b.send()
    (req, timeout), = b.net.reqs
    assert req.full_url == f"https://api.telegram.org/bot{TOKEN}/sendMessage"
    assert req.get_method() == "POST" and timeout == 10
    body = json.loads(req.data)
    assert body == {"chat_id": "-100200300", "text": "Apply rolled back\n\nNobody confirmed <b>it</b>"}
    assert "parse_mode" not in body
    assert b.rec("phone")["sent"] == 1 and b.rec("phone")["last_success"] == notify._iso(T0)


def test_webhook_request_shape_with_and_without_bearer(tmp_path):
    b = Box(tmp_path, hook())
    b.emit("actions", "urgent", "Blocked 203.0.113.9", "for one hour", source="actions")
    b.send()
    (req, _), = b.net.reqs
    assert req.full_url == "https://hooks.example.net/h" and req.get_method() == "POST"
    assert json.loads(req.data) == {"title": "Blocked 203.0.113.9", "text": "for one hour", "severity": "urgent",
                                    "event": "actions", "source": "actions", "at": notify._iso(T0), "host": "gw-test"}
    assert req.get_header("Authorization") is None
    assert req.get_header("Content-type") == "application/json"
    b.secret("hook", "FAKE-bearer")
    b.emit("actions", "urgent", "again", "")
    b.send(T0 + 1)
    assert b.net.reqs[-1][0].get_header("Authorization") == "Bearer FAKE-bearer"


def test_failure_keeps_the_file_and_a_later_run_delivers(tmp_path):
    b = Box(tmp_path, hook())
    b.emit("system", "warn", "t")
    b.net.fail = urllib.error.URLError("connection refused")
    b.send()
    assert len(b.waiting()) == 1
    assert b.rec("hook")["last_error"] and b.rec("hook")["last_error_at"] == notify._iso(T0)
    assert b.rec("hook")["sent"] == 0
    b.net.fail = None
    b.send(T0 + 60)
    assert b.waiting() == [] and b.rec("hook")["sent"] == 1


def test_partial_delivery_is_not_repeated(tmp_path):
    b = Box(tmp_path, hook("one"), hook("two", url="https://two.example.net/h"))
    b.emit("system", "warn", "t")
    real = b.net.__call__

    def flaky(req, timeout=None):
        if "two.example.net" in req.full_url:
            raise urllib.error.URLError("down")
        return real(req, timeout)
    b.net = flaky
    notify.send(b.cfg, flaky, now=T0, spool=b.spool, state=b.state, secrets_dir=b.secrets, host="h")
    assert len(b.waiting()) == 1
    b.net = Net()
    b.send(T0 + 60)
    assert [r.full_url for r, _ in b.net.reqs] == ["https://two.example.net/h"] and b.waiting() == []


def test_message_expires_after_a_day(tmp_path):
    b = Box(tmp_path, hook())
    b.emit("system", "warn", "t")
    b.net.fail = urllib.error.URLError("down")
    b.send(T0 + 23 * 3600)
    assert len(b.waiting()) == 1 and b.rec("hook")["dropped"] == 0
    b.send(T0 + 24 * 3600)
    assert b.waiting() == [] and b.rec("hook")["dropped"] == 1


def test_hourly_cap_then_one_summary_when_the_hour_turns(tmp_path):
    b = Box(tmp_path, hook())
    for i in range(35):
        assert b.emit("system", "warn", f"m{i}")
    b.send()
    assert len(b.net.reqs) == 30 and b.waiting() == []
    assert b.rec("hook")["suppressed"] == 5 and b.rec("hook")["sent"] == 30
    b.send(T0 + 600)                              # same hour: nothing more, no summary
    assert len(b.net.reqs) == 30
    b.send(T0 + 3600)                             # the hour turned
    assert len(b.net.reqs) == 31
    last = b.net.bodies()[-1]
    # the titles, not a bare count, and at warn when warnings were among them
    assert last["title"] == "swirlgate: messages held back" and last["severity"] == "warn"
    assert last["text"].startswith("5 more suppressed: \u201cm") and last["text"].count("\u201c") == 5
    b.send(T0 + 3700)
    assert len(b.net.reqs) == 31                  # said once


def test_the_summary_of_info_messages_is_info_and_names_the_rest_by_count(tmp_path):
    b = Box(tmp_path, hook(min_severity="info"))
    for i in range(30 + notify.SUMMARY_TITLES + 3):
        b.emit("system", "info", f"i{i}", now=T0 + i * 0.01)
    b.send(T0 + 1)
    b.send(T0 + 3600)
    last = b.net.bodies()[-1]
    assert last["severity"] == "info"
    assert last["text"].endswith(f"\u201ci{30 + notify.SUMMARY_TITLES - 1}\u201d and 3 more.")


def test_urgent_messages_do_not_count_towards_the_30_and_are_never_suppressed(tmp_path):
    """30 warnings filled the hour; every urgent one still goes at once."""
    b = Box(tmp_path, hook())
    for i in range(30):
        b.emit("system", "warn", f"w{i}", now=T0 + i * 0.01)
    for i in range(12):
        b.emit("actions", "urgent", f"u{i}", now=T0 + 1 + i * 0.01)
    b.emit("system", "warn", "late", now=T0 + 2)
    b.send(T0 + 3)
    assert len(b.net.reqs) == 42
    assert b.rec("hook")["suppressed"] == 1                     # only the late warning
    assert [m["title"] for m in b.net.bodies()[30:]] == [f"u{i}" for i in range(12)]


def test_urgent_past_the_ceiling_is_held_and_goes_first_when_the_hour_turns(tmp_path):
    b = Box(tmp_path, hook())
    for i in range(notify.URGENT_CAP + 2):
        b.emit("actions", "urgent", f"u{i}", now=T0 + i * 0.01)
    b.emit("system", "warn", "w", now=T0 + 2)
    b.send(T0 + 3)
    titles = [m["title"] for m in b.net.bodies()]
    assert len(titles) == notify.URGENT_CAP + 1 and titles[-1] == "w"
    assert len(b.waiting()) == 2 and b.rec("hook")["suppressed"] == 0 and b.rec("hook")["dropped"] == 0
    b.send(T0 + 600)                                            # same hour: still held
    assert len(b.net.reqs) == notify.URGENT_CAP + 1
    b.send(T0 + 3600)
    new = b.net.bodies()[notify.URGENT_CAP + 1:]
    assert new[0]["title"] == "swirlgate: messages held back" and new[0]["severity"] == "warn"
    assert "2 urgent messages were held" in new[0]["text"]
    assert [m["title"] for m in new[1:]] == [f"u{notify.URGENT_CAP}", f"u{notify.URGENT_CAP + 1}"]
    assert b.waiting() == []


def test_a_message_of_two_classes_reaches_a_channel_of_either_once(tmp_path):
    """An action the brain started is `actions` and `brain`: a brain-only channel gets it, a channel of both
    gets it once, a system-only channel not at all."""
    b = Box(tmp_path, hook("brainonly", events=["brain"]), hook("both", url="https://b.example.net/h",
                                                                 events=["actions", "brain"]),
            hook("sys", url="https://s.example.net/h", events=["system"]))
    assert b.emit("actions", "urgent", "Isolated x (the brain)", also=("brain", "nonsense"))
    b.send()
    assert sorted(r.full_url for r, _ in b.net.reqs) == ["https://b.example.net/h", "https://hooks.example.net/h"]
    assert [m["event"] for m in b.net.bodies()] == ["actions", "actions"]


def test_the_brains_urgent_messages_cannot_take_the_boxs_room(tmp_path):
    """A steered brain sending urgent messages stops at its share; the box's own still go."""
    b = Box(tmp_path, hook())
    for i in range(notify.BRAIN_URGENT_CAP):
        b.emit("brain", "urgent", f"b{i}", now=T0 + i * 0.01, source="brain:test")
    b.emit("brain", "urgent", "one more from the brain", now=T0 + 1, source="brain:test")
    b.emit("actions", "urgent", "Isolated x (the brain)", now=T0 + 2, source="actions")
    b.send(T0 + 3)
    titles = [m["title"] for m in b.net.bodies()]
    assert len(titles) == notify.BRAIN_URGENT_CAP + 1 and "one more from the brain" not in titles
    assert titles[-1] == "Isolated x (the brain)"
    assert len(b.waiting()) == 1                                # held, not dropped
    b.send(T0 + 3600)
    assert [m["title"] for m in b.net.bodies()][-1] == "one more from the brain"


def test_full_spool_drops_and_counts(tmp_path):
    b = Box(tmp_path, hook())
    for i in range(notify.SPOOL_MAX):
        assert b.emit("system", "warn", f"m{i}")
    assert b.emit("system", "warn", "one too many") is False
    assert len(b.waiting()) == notify.SPOOL_MAX
    assert json.loads(b.state.read_text())["spool_dropped"] == 1


def test_error_text_has_no_token_and_no_query(tmp_path):
    b = Box(tmp_path, tg(), hook(url=HOOK_URL))
    b.secret("phone", TOKEN)
    b.secret("hook", "FAKE-bearer")
    b.emit("system", "warn", "t")
    b.net.fail = urllib.error.URLError(f"cannot reach https://api.telegram.org/bot{TOKEN}/sendMessage "
                                       f"or {HOOK_URL} with FAKE-bearer")
    b.send()
    for name, own in (("phone", TOKEN), ("hook", "FAKE-bearer")):
        err = b.rec(name)["last_error"]
        assert err and own not in err and "FAKE-query-key" not in err and "?" not in err
    b.net.fail = urllib.error.HTTPError(HOOK_URL, 500, "boom", {}, None)
    b.send(T0 + 1)
    assert "FAKE-query-key" not in b.rec("hook")["last_error"] and "500" in b.rec("hook")["last_error"]


def test_telegram_without_secret_is_an_error_and_a_non_2xx_is_a_failure(tmp_path):
    b = Box(tmp_path, tg(), hook())
    b.emit("system", "warn", "t")
    b.net.status = 502
    b.send()
    assert b.rec("phone")["last_error"] == "RuntimeError: no secret set for this channel"
    assert "502" in b.rec("hook")["last_error"] and len(b.waiting()) == 1
    assert [r.full_url for r, _ in b.net.reqs] == ["https://hooks.example.net/h"]


def test_emit_validates_and_strips(tmp_path):
    b = Box(tmp_path, hook())
    assert not b.emit("weather", "warn") and not b.emit("system", "loud") and not b.emit("system", "warn", title="  ")
    assert b.waiting() == []
    assert b.emit("system", "warn", "ti\x1b[31mtle\nline" + "x" * 200, "a\x00b\nc\td\x7f" + "y" * 3000, source="s\x01rc")
    msg = json.loads(b.waiting()[0].read_text())
    assert msg["title"].startswith("ti [31mtle line") and len(msg["title"]) == notify.TITLE_MAX
    assert msg["text"].startswith("ab\nc\td") and len(msg["text"]) == notify.TEXT_MAX and msg["source"] == "s rc"
    assert not any(p.name.startswith(".") for p in b.spool.iterdir())


def test_emit_never_raises(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("not a directory")
    assert notify.emit("system", "warn", "t", "x", spool=blocker / "spool", state=tmp_path / "s.json") is False
    assert notify.emit("system", "warn", None, object()) is not None


def test_only_goes_to_one_channel_and_skips_filters_and_enabled(tmp_path):
    b = Box(tmp_path, hook("quiet", enabled=False, min_severity="urgent", events=["brain"]), hook("other", url="https://o.example.net/h"))
    b.emit("system", "info", "Test", "hello", only="quiet")
    b.send()
    assert [r.full_url for r, _ in b.net.reqs] == ["https://hooks.example.net/h"]
    assert b.rec("quiet")["sent"] == 1 and b.rec("other")["sent"] == 0 and b.waiting() == []
    b.emit("system", "info", "Test", "hello", only="gone")      # a channel that is not configured: dropped, kept nowhere
    b.send(T0 + 1)
    assert len(b.net.reqs) == 1 and b.waiting() == []


def test_status_lists_every_channel_with_secret_and_spool(tmp_path):
    b = Box(tmp_path, tg(), hook())
    b.secret("phone", TOKEN)
    s = notify.status(b.cfg, state=b.state, spool=b.spool, secrets_dir=b.secrets)
    zero = {"last_success": None, "last_error": None, "last_error_at": None, "sent": 0, "dropped": 0, "suppressed": 0}
    assert s == {"channels": {"phone": {**zero, "secret": True}, "hook": {**zero, "secret": False}},
                 "spool_dropped": 0, "spool": 0}
    b.emit("system", "warn", "t")
    b.send()
    s = notify.status(b.cfg, state=b.state, spool=b.spool, secrets_dir=b.secrets)
    assert s["channels"]["phone"]["sent"] == 1 and s["channels"]["phone"]["last_success"] == notify._iso(T0)
    assert all(not k.startswith("_") for k in s["channels"]["phone"]) and TOKEN not in json.dumps(s)
    b.emit("system", "warn", "waiting")
    assert notify.status(b.cfg, state=b.state, spool=b.spool, secrets_dir=b.secrets)["spool"] == 1


def test_main_usage():
    assert notify.main(["nope"]) == 2


def test_a_kept_message_is_never_suppressed_whatever_its_severity(tmp_path):
    """"the brain is being kept busy" and "held back" are warnings the firewall bounds itself (once an hour);
    a noisy hour's 30 must not swallow them."""
    b = Box(tmp_path, hook())
    for i in range(30):
        b.emit("system", "warn", f"w{i}", now=T0 + i * 0.01)
    b.emit("brain", "warn", "Brain notifications are being held back", now=T0 + 1, keep=True)
    b.emit("system", "warn", "late", now=T0 + 2)
    b.send(T0 + 3)
    titles = [m["title"] for m in b.net.bodies()]
    assert titles[-1] == "Brain notifications are being held back" and "late" not in titles


def test_the_last_places_of_the_spool_are_the_boxs_own(tmp_path):
    """Held brain messages must not fill the spool against an action's own message."""
    b = Box(tmp_path, hook())
    for i in range(notify.SPOOL_MAX - notify.BOX_RESERVE):
        assert b.emit("brain", "urgent", f"b{i}", now=T0 + i * 0.001, source="brain:test")
    assert not b.emit("brain", "urgent", "one more", now=T0 + 1, source="brain:test")
    assert b.emit("actions", "urgent", "Isolated x (the brain)", now=T0 + 2, source="actions")


def test_the_brains_urgent_share_is_45_of_80_and_the_box_keeps_35():
    """The brain's urgent classes can sum to 41 an hour, which fits in its share."""
    assert notify.BRAIN_URGENT_CAP == 45 and notify.URGENT_CAP - notify.BRAIN_URGENT_CAP == 35


def test_silent_and_back_both_waiting_go_as_one_message_that_says_it_is_over(tmp_path):
    """The hook is down for hours: "The brain is silent since 01:13" (urgent) and "The brain is back" (info) both
    wait and would arrive in the same second, an urgent about a state that ended hours before. They go as one."""
    b = Box(tmp_path, hook(events=["brain"], min_severity="info"))
    b.emit("brain", "urgent", "The brain is silent since 01:13", "No heartbeat for 90 seconds.", now=T0)
    b.emit("brain", "info", "The brain is back", "It is sending heartbeats again.", now=T0 + 480)
    b.net.fail = urllib.error.URLError("connection refused")
    b.send(T0 + 600)
    b.net.fail, b.net.reqs = None, []
    b.send(T0 + 8 * 3600)
    [one] = b.net.bodies()
    assert one["severity"] == "info" and one["title"].startswith("The brain was silent from 01:13 to ")
    assert "Sent late" in one["text"] and b.waiting() == []


def test_a_message_that_waited_says_it_is_sent_late(tmp_path):
    b = Box(tmp_path, hook())
    b.emit("system", "warn", "Disk", "full", now=T0)
    b.net.fail = urllib.error.URLError("connection refused")
    b.send(T0 + 60)
    b.net.fail, b.net.reqs = None, []
    b.send(T0 + 3600)
    [one] = b.net.bodies()
    assert one["text"].startswith("(Sent late: queued at ")
    b.emit("system", "warn", "Disk again", "full", now=T0 + 3700)
    b.send(T0 + 3720)
    assert not b.net.bodies()[-1]["text"].startswith("(Sent late")
