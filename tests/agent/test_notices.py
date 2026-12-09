"""The agent's notify calls carry the class the firewall can check, and survive an older firewall."""
from swirlagent import defense, notices
from swirlagent.channel import ToolRefused


class Chan:
    def __init__(self, refuse=()):
        self.calls, self.refuse = [], list(refuse)

    def call(self, tool, args=None):
        self.calls.append((tool, dict(args or {})))
        if self.refuse:
            why = self.refuse.pop(0)
            if why:
                raise ToolRefused(why)
        return {"queued": True}


ARGS = {"severity": "urgent", "title": "t", "text": "x"}


def test_about_and_class_go_with_the_call():
    ch = Chan()
    assert notices.send(ch, ARGS, "e", about={"action": 4})
    assert ch.calls == [("notify", {**ARGS, "about": {"action": 4}})]
    ch = Chan()
    assert notices.send(ch, ARGS, "e", routine=True)
    assert ch.calls == [("notify", {**ARGS, "class": "routine"})]


def test_an_older_firewall_gets_the_call_again_without_them():
    ch = Chan(refuse=["unknown arguments", None])
    assert notices.send(ch, ARGS, "e", routine=True)
    assert ch.calls == [("notify", {**ARGS, "class": "routine"}), ("notify", ARGS)]


def test_an_about_the_firewall_does_not_accept_goes_as_an_ordinary_message():
    ch = Chan(refuse=["about.action: action 4 is not one this brain started in the last 15 minutes and that still "
                      "runs", None])
    assert notices.send(ch, ARGS, "e", about={"action": 4})
    assert ch.calls[1] == ("notify", ARGS)


def test_a_refusal_that_is_the_dedupe_is_not_sent_again():
    """A refusal that says "has had its message" / "in the last hour" is the firewall's dedupe; a retry would send it twice."""
    for why in ("about.action: action 4 has had its message",
                "about.isolate: 02:00:00:aa:bb:cc has had such a message in the last hour"):
        ch = Chan(refuse=[why])
        assert notices.send(ch, ARGS, "e", about={"action": 4}) is False and len(ch.calls) == 1


def test_a_cap_refusal_is_not_retried_and_never_raises(capsys):
    ch = Chan(refuse=["at most 20 notifications an hour from the brain: this one was not sent"])
    assert notices.send(ch, ARGS, "checkup_notify_refused", routine=True) is False
    assert len(ch.calls) == 1
    assert "checkup_notify_refused" in capsys.readouterr().err


def test_the_rule_says_which_action_or_which_host_it_is_about():
    class I:
        acted = [{"id": 5, "by": "model"}, {"id": 9, "by": "rule"}, {"id": None, "by": "rule"}]
    assert defense.acted_about(I(), "rule") == {"action": 9}
    assert defense.acted_about(I(), "calibration") is None
    assert defense.isolate_about(Chan(), "02:00:00:AA:BB:CC") == {"isolate": "02:00:00:aa:bb:cc"}


def test_the_protected_host_rule_without_a_verdict_names_its_own_action():
    """The protected-host rule's action is `by: calibration` (backstop._act): its message is about that action."""
    class I:
        acted = [{"id": 12, "by": "calibration"}]
    assert defense.acted_about(I(), "calibration") == {"action": 12}


def test_a_not_done_message_whose_isolate_budget_is_full_goes_as_an_ordinary_one():
    """Decoys can fill the 10 an hour about hosts a person should isolate; a verdict's NOT-done (or the
    framed) message then goes in the ordinary 20 instead of being lost. Without plain_on_dup it is not retried."""
    full = "at most 10 notifications an hour about hosts a person should isolate: this one was not sent"
    ch = Chan(refuse=[full, None])
    assert notices.send(ch, ARGS, "e", about={"isolate": "02:00:00:aa:bb:cc"}, plain_on_dup=True)
    assert ch.calls[1] == ("notify", ARGS)
    ch = Chan(refuse=["about.isolate: a MAC or an address", None])
    assert notices.send(ch, ARGS, "e", about={"isolate": "x"}, plain_on_dup=True) and ch.calls[1] == ("notify", ARGS)
    ch = Chan(refuse=[full])
    assert notices.send(ch, ARGS, "e", about={"isolate": "02:00:00:aa:bb:cc"}) is False and len(ch.calls) == 1


def test_a_not_done_message_names_a_real_target_in_about_or_none():
    from swirlagent import verdicts
    assert verdicts._isolate_about([{"target": "(not an address or a MAC)"}, {"target": "02:00:00:AA:BB:CC"}]) == \
        {"isolate": "02:00:00:aa:bb:cc"}
    assert verdicts._isolate_about([{"target": "(not an address or a MAC)"}]) is None
    assert verdicts._isolate_about([{"target": " 192.0.2.7 "}]) == {"isolate": "192.0.2.7"}
