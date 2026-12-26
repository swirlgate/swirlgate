"""The order of the agent-side checks in `defense.decide`, pinned as it is (a reference, not a statement of what
is right).

Every row takes two adjacent rules, builds an input that trips both and says which one answers. The same input is
also built with each rule alone, so a row proves that both really trip: a row that passed only because the second
rule never fired would pin nothing. The rules of the gate-passes branch, in order:

    spared, released, other (the ruling), not_granted, limit, minutes, held, conflict, not_seen, covered, device_isolated

(`spared`..`other` are the `or` chain in `decide`, `not_granted`..`covered` are `_check`, `device_isolated` is
`_one_device_one_action` after it.) "covered" answering before "not seen" would swallow the attacker when a verdict names another device's isolated MAC:
the rows `held_before_not_seen` and `not_seen_before_covered` are that pair, both ways round.

The second half pairs the two branches of `decide` (the gate passes, the gate fails) for the same input. Where the two
answer differently, the difference is pinned and, if it looks wrong, said so in a comment "pinned as is; looks wrong
because ...".

Addresses and MACs are invented (documentation ranges, locally administered MACs).
"""
import pytest
from pipeline_fakes import Chan, incident

from swirlagent import calibration, defense, device
from swirlagent.signals import Signal

HOST = "192.0.2.10"
MAC = "02:00:5e:00:53:10"
MAC2 = "02:00:5e:00:53:99"
ADDRS = ["198.51.100.7", "198.51.100.8", "198.51.100.9", "198.51.100.20"]
ALL = {"block_ip", "isolate_device"}
CLAIM = {"mac": MAC2, "action": 7, "since": 1_795_000_000.0}
OTHER_WHY = defense.other_why(CLAIM, None)
LIMIT3 = "at most 3 actions for one verdict"
MINUTES = "minutes must be 5-240"
NOT_ADDRESS = "not an address from this incident"


@pytest.fixture(autouse=True)
def _clean_conflict(monkeypatch):
    monkeypatch.setattr(device, "_CONFLICT", {})


class Case:
    """One call of `decide`: the incident the verdict is about and everything `decide` is given. The proposal under
    test is the LAST action of `actions`."""

    def __init__(self, kind="isolate_device", target=MAC, minutes=30):
        self.actions = [(kind, target, minutes)]
        self.addrs = list(ADDRS)
        self.seen_mac = True
        self.listed = set(ALL)
        self.running: set[str] = set()
        self.owner: dict[str, list[str]] = {}
        self.released: set[str] = set()
        self.other = None
        self.held: set[str] = set()
        self.lease = None
        self.neighbours: tuple = ()
        self.conflict = False
        self.mode = "defense"
        self.verdict, self.severity = "real", "urgent"

    @property
    def kind(self):
        return self.actions[-1][0]

    @property
    def target(self):
        return self.actions[-1][1]

    def run(self):
        facts = {"targets": self.addrs, **({"mac": MAC} if self.seen_mac else {})}
        _, inc = incident(Signal("ids.severe", HOST, 5, facts), host=HOST)
        answer = {"verdict": self.verdict, "severity": self.severity, "summary": "s", "reasons": [], "mode": "stay",
                  "actions": [{"kind": k, "target": t, "minutes": m, "reason": "r"} for k, t, m in self.actions]}
        if self.conflict:
            device._CONFLICT[HOST] = (MAC, MAC2)
        return defense.decide(inc, answer, self.mode, listed=set(self.listed), running=set(self.running),
                              lease=self.lease, owner=calibration.Owner.from_config(self.owner) if self.owner else None,
                              neighbours=self.neighbours, released=set(self.released), other=self.other,
                              held=set(self.held))

    def why(self):
        return self.run()[-1].why


# --- what trips each rule ----------------------------------------------------------------------------------------

def trip_spared(c):
    c.owner = {"testers": [c.target]}


def trip_released(c):
    c.released = {c.target}


def trip_other(c):
    c.other = ({c.target}, OTHER_WHY, defense.other_record(CLAIM, None))


def trip_not_granted(c):
    c.listed = ALL - {c.kind}


def trip_limit(c):
    c.actions = [("block_ip", a, 30) for a in ADDRS[:3]] + c.actions       # three that go, so this is the fourth


def trip_minutes(c):
    c.actions[-1] = (c.kind, c.target, 1)


def trip_held(c):
    c.held = {c.target}


def trip_conflict(c):
    c.conflict = True                                                  # only an address can be in conflict


def trip_not_seen(c):
    c.seen_mac = False                                                 # an address is never a MAC: always tripped


def trip_not_in_incident(c):
    c.addrs = [a for a in ADDRS if a != c.target]


def trip_covered(c):
    c.running = {c.target}


TRIPS = {"spared": trip_spared, "released": trip_released, "other": trip_other, "not_granted": trip_not_granted,
         "limit": trip_limit, "minutes": trip_minutes, "held": trip_held, "conflict": trip_conflict,
         "not_seen": trip_not_seen, "not_in_incident": trip_not_in_incident, "covered": trip_covered}


def says(rule: str, why: str | None) -> bool:
    """Does `why` come from `rule`?"""
    if why is None:
        return False
    return {
        "spared": lambda: why == calibration.TESTER_WHY,
        "released": lambda: why == defense.PERSON_RELEASED,
        "other": lambda: why == OTHER_WHY,
        "not_granted": lambda: why == defense.not_granted_why("isolate_device"),
        "limit": lambda: why == LIMIT3,
        "minutes": lambda: why == MINUTES,
        "held": lambda: why == defense.COVERED,
        "conflict": lambda: why.startswith(defense.NO_MAC_WHY) and "two devices claim this address" in why,
        "not_seen": lambda: why.startswith(defense.NOT_SEEN),
        "not_in_incident": lambda: why == NOT_ADDRESS,
        "covered": lambda: why == defense.COVERED,
    }[rule]()


def case(rules, kind="isolate_device", target=MAC):
    c = Case(kind, target)
    for r in rules:
        TRIPS[r](c)
    return c


# --- adjacent pairs: the first answers, the second only when it is alone -------------------------------------------
# (higher rule, lower rule, kind, target). The wording of the two answers is told apart by `says`.

ADJACENT = [
    ("spared", "released", "isolate_device", MAC),
    ("released", "other", "isolate_device", MAC),
    ("other", "not_granted", "isolate_device", MAC),
    ("not_granted", "limit", "isolate_device", MAC),
    ("limit", "minutes", "isolate_device", MAC),
    ("minutes", "held", "isolate_device", MAC),
    ("held", "conflict", "isolate_device", HOST),
    ("conflict", "not_seen", "isolate_device", HOST),
    ("not_seen", "covered", "isolate_device", MAC),
    # the same for the block of an address: its "not seen" is "not an address from this incident"
    ("limit", "minutes", "block_ip", "198.51.100.20"),
    ("minutes", "not_in_incident", "block_ip", "198.51.100.20"),
    ("not_in_incident", "covered", "block_ip", "198.51.100.20"),
    # not adjacent, but the pair that matters (a verdict naming another device's isolated MAC)
    ("held", "not_seen", "isolate_device", MAC),
]
# an input that trips "conflict" and not "not_seen" does not exist: an address is never a MAC
IMPOSSIBLE_ALONE = {("conflict", "isolate_device")}


@pytest.mark.parametrize("hi, lo, kind, target", ADJACENT, ids=[f"{a}-before-{b}-{k[:3]}" for a, b, k, _ in ADJACENT])
def test_the_higher_rule_answers_when_both_trip(hi, lo, kind, target):
    assert says(hi, case([hi, lo], kind, target).why()), case([hi, lo], kind, target).why()


@pytest.mark.parametrize("hi, lo, kind, target", ADJACENT, ids=[f"{a}-before-{b}-{k[:3]}" for a, b, k, _ in ADJACENT])
def test_each_rule_of_the_pair_answers_when_it_trips_alone(hi, lo, kind, target):
    low = case([lo], kind, target).why()
    assert says(lo, low) and not says(hi, low), low
    if (hi, kind) not in IMPOSSIBLE_ALONE:
        high = case([hi], kind, target).why()
        assert says(hi, high), high


def test_held_and_covered_say_the_same_words_so_their_order_is_not_visible_in_the_text():
    """Not a defect: both mean nobody has anything to do; what tells a held device from a covered target is the report's
    hold line (`held_line`), not this text. The order of the two matters only through the rule between them (not_seen)."""
    held, covered = case(["held"]).why(), case(["covered"]).why()
    assert held == covered == defense.COVERED


def test_a_held_device_that_is_not_seen_is_covered_not_unknown():
    """The side that is right: the device behind the address is held, its MAC is in no signal."""
    assert case(["held", "not_seen"]).why() == defense.COVERED


def test_another_devices_covered_mac_that_is_not_seen_is_unknown_not_covered():
    """The other side: a running action covers the MAC, but the incident never saw it."""
    why = case(["covered", "not_seen"]).why()
    assert why.startswith(defense.NOT_SEEN) and why != defense.COVERED


def test_the_full_texts_of_not_seen_and_conflict_as_they_stand():
    assert case(["not_seen"]).why() == ("not a device this incident saw "
                                        "(its MAC is not in the signals, the host's lease or the neighbour table)")
    why = case(["conflict"], target=HOST).why()
    assert why == (f"its MAC is not known for sure: two devices claim this address (its lease names {MAC}, the "
                   f"neighbour table sees {MAC2} on it now), so the firewall cannot isolate it")


def test_a_held_device_with_a_bad_minutes_count_says_minutes_not_covered():
    """Not a defect: the verdict is malformed, and a malformed proposal is refused as such before anything is read about
    the device; the held device needs nothing either way."""
    assert case(["minutes", "held"]).why() == MINUTES


def test_a_target_the_tool_is_not_granted_for_says_so_even_when_it_is_already_covered():
    """Not a defect: without the grant the brain cannot act, whatever covers the target. The "NOT isolated" message for a
    device a running isolation holds is refused by the firewall as held, so the owner is not told to isolate it."""
    assert says("not_granted", case(["not_granted", "covered"]).why())


def test_a_spared_target_does_not_count_toward_the_limit():
    """The limit counts only what goes: a fourth action that is spared says spared, not 'at most 3'."""
    assert says("spared", case(["limit", "spared"]).why())


# --- the order inside `spared` (calibration.Owner.spared): a tester, then a protected host ---------

@pytest.mark.parametrize("lists, why", [
    ({"testers": [MAC], "protected": [MAC]}, calibration.TESTER_WHY),
    ({"protected": [MAC]}, calibration.PROTECTED_WHY),
])
def test_an_owner_list_answers_in_the_order_tester_protected(lists, why):
    c = Case()
    c.owner = lists
    assert c.why() == why


# --- the line between decide() and what follows it: one device, one action --------------------------------------

def test_a_block_of_an_isolated_devices_address_is_dropped_after_the_checks():
    c = Case("isolate_device", MAC)
    c.actions = [("isolate_device", MAC, 30), ("block_ip", HOST, 30)]
    c.addrs = [HOST, *ADDRS]
    c.lease = {"ip": HOST, "mac": MAC}
    out = c.run()
    assert out[0].go and out[1].why == defense.DEVICE_ISOLATED.format(mac=MAC)


def test_covered_answers_before_the_one_device_rule_for_the_same_block():
    c = Case("isolate_device", MAC)
    c.actions = [("isolate_device", MAC, 30), ("block_ip", HOST, 30)]
    c.addrs = [HOST, *ADDRS]
    c.lease = {"ip": HOST, "mac": MAC}
    c.running = {HOST}
    out = c.run()
    assert out[0].go and out[1].why == defense.COVERED


# --- the gate fails: the other branch of decide() --------------------------------------------------------------------
# Its order: spared target, the host's own sparing (for the incident's device, or any isolate), covered, the gate's text.

def fail_case(kind="isolate_device", target=MAC, mode="monitoring"):
    c = Case(kind, target)
    c.mode = mode
    return c


def mode_text(mode="monitoring"):
    return f"the mode is {mode}, not defense"


def test_the_gate_fail_branch_answers_a_spared_target_before_the_hosts_own_sparing():
    c = fail_case(target=MAC2)
    c.owner = {"protected": [MAC2], "testers": [HOST]}
    assert c.why() == calibration.PROTECTED_WHY          # the target's, not the tester host's


def test_the_gate_fail_branch_answers_the_hosts_sparing_before_covered():
    c = fail_case()
    c.owner = {"testers": [HOST]}
    c.running = {MAC}
    assert c.why() == calibration.TESTER_WHY


def test_the_gate_fail_branch_answers_covered_before_the_mode():
    c = fail_case()
    c.running = {MAC}
    assert c.why() == defense.COVERED


@pytest.mark.parametrize("mode, verdict, severity, text", [
    ("management", "real", "urgent", mode_text("management")),
    ("monitoring", "real", "urgent", mode_text("monitoring")),
    ("defense", "unclear", "urgent", "the verdict is unclear, not real"),
    ("defense", "false_alarm", "urgent", "the verdict is false_alarm, not real"),
    ("defense", "real", "warn", "the severity is warn, not urgent"),
    ("defense", "real", "info", "the severity is info, not urgent"),
])
def test_the_gate_text(mode, verdict, severity, text):
    c = fail_case(mode=mode)
    c.verdict, c.severity = verdict, severity
    assert c.why() == text


def test_the_gate_names_the_mode_before_the_verdict_and_the_verdict_before_the_severity():
    c = fail_case(mode="monitoring")
    c.verdict, c.severity = "false_alarm", "warn"
    assert c.why() == mode_text()
    c.mode = "defense"
    assert c.why() == "the verdict is false_alarm, not real"


# --- the two branches side by side, one input each -----------------------------------------------------------------
# (rules tripped, kind, target, the gate-passes answer, the gate-fails answer); a rule name is read with `says`,
# None is "it may go", "mode" is the gate's own text.

PAIRED = [
    ([], "isolate_device", MAC, None, "mode"),
    (["spared"], "isolate_device", MAC, "spared", "spared"),
    (["released"], "isolate_device", MAC, "released", "mode"),
    (["other"], "isolate_device", MAC, "other", "mode"),
    (["not_granted"], "isolate_device", MAC, "not_granted", "mode"),
    (["limit"], "isolate_device", MAC, "limit", "mode"),
    (["minutes"], "isolate_device", MAC, "minutes", "mode"),
    (["held"], "isolate_device", MAC, "held", "mode"),
    (["conflict", "not_seen"], "isolate_device", HOST, "conflict", "mode"),
    (["not_seen"], "isolate_device", MAC, "not_seen", "mode"),
    (["covered"], "isolate_device", MAC, "covered", "covered"),
    (["held", "covered"], "isolate_device", MAC, "held", "covered"),
    (["not_seen", "covered"], "isolate_device", MAC, "not_seen", "covered"),
    ([], "block_ip", "198.51.100.20", None, "mode"),
    (["not_in_incident"], "block_ip", "198.51.100.20", "not_in_incident", "mode"),
    (["covered"], "block_ip", "198.51.100.20", "covered", "covered"),
]


@pytest.mark.parametrize("rules, kind, target, passes, fails", PAIRED,
                         ids=["+".join(r) or "clean" for r, *_ in PAIRED[:13]]
                         + ["block-" + ("+".join(r) or "clean") for r, *_ in PAIRED[13:]])
def test_the_same_input_under_a_passing_and_a_failing_gate(rules, kind, target, passes, fails):
    up = case(rules, kind, target)
    up.mode = "defense"
    down = case(rules, kind, target)
    down.mode = "monitoring"
    got_up, got_down = up.why(), down.why()
    assert (got_up is None) if passes is None else says(passes, got_up), got_up
    assert got_down == mode_text() if fails == "mode" else says(fails, got_down), got_down


def test_a_covered_mac_the_incident_never_saw_is_covered_below_defense_and_unknown_in_defense():
    """The pure function answers differently by mode: below defense 'already covered', in defense 'not a device this
    incident saw'. The pipeline does not leave it there: a real, urgent verdict that asks for defense raises it, the
    second look runs at once and says the true reason (`test_verdict_names_other_devices_mac.py`, every mode)."""
    below = case(["not_seen", "covered"])
    below.mode = "monitoring"
    assert below.why() == defense.COVERED
    assert case(["not_seen", "covered"]).why().startswith(defense.NOT_SEEN)


def test_a_held_device_is_covered_in_defense_and_gets_the_mode_text_below_it_unless_it_also_runs():
    """`decide` reads `held` only when the gate passes; the real path (act_on_verdict) also puts the held names into
    `running` for both branches, which is why it answers 'covered' in both. Not a defect of the real path: this row
    pins the pure function, whose caller supplies `running`."""
    below = case(["held"])
    below.mode = "monitoring"
    assert below.why() == mode_text()
    below.running = {MAC}
    assert below.why() == defense.COVERED


def test_a_testers_host_spares_any_isolate_below_defense_but_only_its_own_device_in_defense():
    """The same verdict (isolate another device's MAC, the host a declared tester) is held for the tester below defense
    and goes in defense: the gate-fail branch reads the host's sparing for every isolate, the gate-passes branch only
    for the target's own names. Not a defect of the pipeline: the incident's permit (`_execute`) refuses every action
    of a declared tester's or protected host's own incident, whatever `decide` answered."""
    up = Case("isolate_device", MAC)
    up.owner = {"testers": [HOST]}
    assert up.why() is None
    down = Case("isolate_device", MAC)
    down.owner = {"testers": [HOST]}
    down.mode = "monitoring"
    assert down.why() == calibration.TESTER_WHY
    tied = Case("isolate_device", MAC)
    tied.owner = {"testers": [HOST]}
    tied.lease = {"ip": HOST, "mac": MAC}
    assert tied.why() == calibration.TESTER_WHY            # with the lease tying the host to that MAC, in defense too


def test_a_block_of_a_covered_hosts_address_is_covered_below_defense_and_in_defense():
    """A block of the incident's own address while an isolate of this incident holds its device is covered, below
    defense and in defense alike (the second leg of `_covered`; with a lease that ties the address to the isolated MAC
    `_one_device_one_action` says it first, in its own words): one action per device."""
    def make(mode, lease):
        c = Case("block_ip", HOST)
        c.mode, c.lease, c.addrs = mode, lease, [HOST, *ADDRS]
        _, inc = incident(Signal("ids.severe", HOST, 5, {"targets": c.addrs, "mac": MAC}), host=HOST)
        inc.acted = [{"kind": "isolate_device", "target": MAC, "minutes": 30, "at": 0.0, "released": False}]
        answer = {"verdict": "real", "severity": "urgent", "summary": "s", "reasons": [], "mode": "stay",
                  "actions": [{"kind": "block_ip", "target": HOST, "minutes": 30, "reason": "r"}]}
        return defense.decide(inc, answer, mode, listed=set(ALL), running={MAC}, lease=lease)[0].why

    assert make("monitoring", None) == defense.COVERED
    assert make("defense", None) == defense.COVERED
    assert make("defense", {"ip": HOST, "mac": MAC}) == defense.DEVICE_ISOLATED.format(mac=MAC)


# --- the verdict's own path: two branches of act_on_verdict read the firewall's ledger differently --------------

LEDGER = {"live": [{"id": 5, "kind": "isolate_device", "target": MAC, "created_at": 1_794_999_000.0}]}


def _act(mode):
    _, inc = incident(Signal("ids.severe", HOST, 5, {"mac": MAC, "targets": ADDRS}), host=HOST)
    ch = Chan({"actions": LEDGER})
    answer = {"verdict": "real", "severity": "urgent", "summary": "s", "reasons": [], "mode": "defense",
              "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "r"}]}
    lines = defense.Defense().act_on_verdict(ch, inc, answer, mode, 1_795_000_000.0)
    return inc.not_done, lines, ch


def test_a_verdict_naming_a_mac_the_ledger_holds_is_covered_in_defense_and_gets_the_mode_text_below_it():
    """The record's text differs by mode: act_on_verdict puts the firewall's running targets into `running` only when the
    gate passes, so below defense a device a person already isolated is recorded as 'the mode is monitoring', not as
    'already covered'. What the owner reads is the same: the verdict's message leaves out every device a running
    isolation holds (`test_another_named_device_held_is_not_called_not_isolated`)."""
    done, lines, ch = _act("defense")
    assert [e["why"] for e in done] == [defense.COVERED]
    done, lines, ch = _act("monitoring")
    assert [e["why"] for e in done] == [mode_text("monitoring")]
    assert ch.names().count("actions") == 1                   # asked once, by the held check alone
