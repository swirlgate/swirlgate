"""Monitoring's first stage: signals.

Rules notice, never the model. A *poll* is what one round of reads returned (`Poll`); the signal rules are
pure functions from two consecutive polls (`prev`, `cur`) to `Signal`s. `incidents.py` groups signals into
incidents; only an incident is ever shown to a model.

The public entry point is `evaluate(prev, cur, history)`; the per-code functions behind it are private.

Design choices:

* Windows. `ids.many`, `ids.spread`, `brain.refused`, `login.failures` need 5 or 10 minutes and `dns.burst`
  24 hours, which one poll cannot hold. `SignalState` is the small rolling memory the caller (the poll job)
  keeps between rounds and passes as `history`; `evaluate` updates it. Without one, `evaluate` builds a
  throwaway state seeded from `prev`, so the rules still work on two polls alone (windows then cover
  only those two).
  - The state is bounded: per-poll sets for 10 minutes, row ids for 10 minutes, 24 hourly buckets for at most
    DNS_CLIENTS clients.
  - Time is only ever `Poll.at`; nothing calls time.time(). Audit rows count from the poll that first saw them,
    backdated by their age relative to the newest row of the same answer (a backlog read after the brain could not
    reach the firewall is not all "now"; a difference of the firewall's own times needs no agreement between the
    two clocks).
* Windowed rules (`ids.many`, `ids.spread`, `brain.refused`, `login.failures`, `dns.burst`) fire on every
  poll while their condition holds, so an incident keeps seeing them; event rules (`ids.severe`,
  `ban.local`, `uplink.down`, `box.fail`) fire once, on the poll that shows the change. A transition needs
  a baseline: with none (`prev` is None and the state has seen nothing) they stay quiet, except
  `ids.severe`, whose baseline is "nothing".
* `doctor` is polled less often than the rest, so its baseline is the last doctor result the state saw.
* `alerts` must be called with minutes <= IDS_WINDOW for the two windowed ids rules: its per-SID counts
  carry no times, so a longer view cannot be cut to 10 minutes. A longer result disables those two rules.
* Inside = the networks the `alerts` answer names as the firewall's own (`inside_networks`, and `vpn_networks` for the
  clients of its VPN); the private ranges (INSIDE) stand in while no answer names them.
* The per-SID rows of `alerts` name no direction and do not pair a source with a destination: each side is a list of
  top addresses (three; on a severity-1 rule more, so that the inside and protected ones are all there, up to a cap).
  - `ids.spread` from the rows alone pairs a source with destinations only on rows with a single source (then the
    pairing is certain) and sees only the listed destinations: it is a lower bound.
  - When the result has `sources` (the firewall's per-source view: distinct destinations and SIDs per source,
    inside as the firewall's own networks decide it), `ids.spread` counts the union of each inside source's
    `inside_dst_list` over the polls of the last 10 minutes. The single answer's `inside_dsts` stays a lower bound
    (the list is capped by the firewall, the count is not); a source without the list gives only the count
    (largest over the window).
  - With `sources`, `ids.many` adds each inside source's SIDs to what the per-SID rows say about the destination
    side. An answer without `sources` gets the approximation above.
* Protocol anomalies: Suricata's own decoder/stream/app-layer event rules (SIDs 2200000-2299999) fire in the
  packet's direction, so a flood makes the answering servers their "source".
  - They count towards `ids.many` only for a host that also sent another rule in the window, never towards
    `ids.spread`'s destinations (the firewall leaves them out of `sources`' too); `ids.severe` is unchanged (any
    severity-1 rule, from any host).
  - The firewall's `sources` counts a severity-3 alert or an anomaly on a server's answer (the packet went to the
    flow's client) for the client, so with `sources` in the answer the inside sources' SIDs come from it alone (the
    per-SID rows still key the inside destinations of an outside source). Severity 1 and 2 stay with the packet's
    source, so a compromised server's own attack responses and outbound alerts still count for it.
* Inside->inside IDS alerts are keyed on the source only: an inside destination of a row whose listed sources are
  all inside is the victim, and gets no `ids.severe` or `ids.many` from that row (a row with an outside source
  among its sources, or none, still keys its inside destinations, as outside->inside does). `ids.severe` names its
  victims in `targets`:
  - from the firewall's per-source view (`sources[].severe`: each inside source's own severity-1 rules and the
    inside destinations each hit, so two hosts sending the same rule each keep their own victims);
  - from an answer without `sources`, the inside destinations of its new severe rows whose only source is the host
    (then the pairing is certain), only when there is one.
* `ids.crossing`: one inside host sent a severe alert at a host in another network of this firewall. An attack on one
  host touches no second host and trips no scan threshold, so neither `ids.spread` nor `zeek.scan` ever sees it, and one
  request that works is enough. Only traffic from one network into another: the firewall carries it whatever is cabled
  behind a port, while two hosts of one network meet at the firewall only when they sit on two of its bridged ports, so
  a rule on those would act by the cabling. Which alerts cross is the firewall's to say (`sources[].crossed_last_at`,
  `crossed`): not the ones at the firewall itself or at an address that is everyone's, and not at a host the firewall
  calls protected (`protected_dsts`: the rule for attacks on protected hosts takes those, under its own name). It fires
  with `ids.severe`, on every read that brings a newer such alert (`SignalState.cross_last`). A firewall that does not
  say it gives none: the agent does not know the firewall's networks.
* `ids.sustained`: one inside host keeps sending severe alerts at other hosts, inside neighbours or hosts outside
  (`sources[].outside_last_at`, `outside`). One severe alert at an outside address is an everyday sight (a rule that reads
  a download or a lookup wrong), so an attack on a host outside is told from it by time alone: such alerts were newer in
  two reads or more, the newest at least `alert_repeat_seconds` after the first read's (`SignalState.sev_run`). A firewall
  that does not say which they are: the reads whose severe rows with inside targets counted more, by the reads' own
  times. It fires with `ids.severe`, on every read that brings a newer such alert while that holds. A run ends when none
  came for IDS_WINDOW (or for two reads, when they are further apart).
* `zeek.scan` reads the firewall's `scans` tool, which is already a 10-minute window: it fires on every poll
  while an origin is over the thresholds (SCAN_*), keyed on the origin only, its top responders in `targets`.
* Fresh. A windowed signal says the same thing for as long as its window holds it, so a scan that stopped would
  stay a "signal" for 10 minutes, renew defense and keep "quiet" from starting. Each signal says whether it is
  `fresh`: `zeek.scan` when the origin's newest connection time (`last_at`) moved on or its counts grew since the
  last poll, `ids.many`/`ids.spread` when the newest poll has alerts from the host. The incidents use only fresh
  ones for their last-signal time (incidents.py).
* A rule of an informational or policy class is not `ids.severe` on its severity 1 alone (`informational`): the class
  description and the rule's name come with the `alerts` answer (`by_sid[].category`, `signature`), are only matched
  against fixed words and never kept. An unknown class counts as it always did.
* Expected flows. The firewall matches the owner's `[[actions.expected]]` itself (it sees ports, pairs and MACs, the
  agent does not) and names, per inside address, the rules whose alerts all were in such a flow (`expected`). Those of
  an informational or policy class by this module's own reading are not counted for `ids.many`; nothing else reads the
  list, so `ids.severe`, `ids.spread` and `zeek.scan` are what they are without it. The signal's time is then that of
  the address's newest other alert, or a flow that goes on would keep renewing it.
* Device-chosen text never enters `facts` (no signature, category, hostname, DNS name, user name, audit detail):
  only addresses that parse as addresses, SIDs, counts, and names of firewall checks/networks that match NAME_RE.
* `login.failures` also fires at fewer failures when enough tries are for a name that is no account on the box: the
  firewall marks a `login.fail` row, and a `login.limited` row (a try the console's own limit refused), `unknown_user`
  when the typed name is no account, and `login_probes` marked rows together fire the signal. A refused try is never
  a failed login of its own: `count` is the real failures only, so a person hammering their own account counts
  towards nothing here, whatever the limit refuses. `rate_limited` in the facts says how many refused tries the
  window held. A firewall that sends neither marks nor rows leaves the signal as it was.
* `login.failures`: the console writes `login.fail` audit rows (actor = the fixed `(not signed in)`; detail =
  `<address> name: <typed>`, the typed name being untrusted text cut to 64 characters with control characters
  removed), and `events` returns them. The firewall also writes the failed SSH logins on the box from
  inside addresses (actor `sshd`, detail `<address>` or `<address> ×<n>`, counted as n), so an inside device
  brute-forcing the box's SSH counts with the same thresholds.
* A tool that is absent from `Poll.results`, listed in `Poll.refused`, or that answered something that is not a
  dict, disables only the rules that need it."""
from __future__ import annotations

import ipaddress
import re
from collections import deque
from dataclasses import dataclass, field, replace
from typing import Any


@dataclass(frozen=True)
class Signal:
    """One thing a rule saw. `host` is an inside address or MAC when the signal has one, else "box".
    `facts` is small, JSON-serialisable, and holds no device-chosen text outside an untrusted wrapper."""
    code: str                   # e.g. "ids.spread"
    host: str                   # inside address / MAC, or "box"
    weight: int
    facts: dict = field(default_factory=dict)
    # False for a windowed signal whose evidence did not grow since the last poll (a scan that
    # only stays in Zeek's 10-minute window): it changes no incident's last-signal time and opens no incident
    fresh: bool = True
    # When the evidence happened, on the firewall's clock (UTC seconds), when the firewall says (the
    # newest alert of the source, the scan's newest unanswered connection);
    # None: not known, the poll's time stands for it
    at: float | None = None
    # For a windowed signal with no firewall time (a source whose rows the read's cap cut), the agent-clock time of
    # an earlier poll with the same window after which the evidence demonstrably grew (a count above that poll's, or a
    # row it did not have); None: not demonstrably newer than anything (a re-read, or a window of another size)
    after: float | None = None


@dataclass
class Poll:
    """One poll round. `results[tool]` is the tool's raw JSON result as `Channel.call` returned it; a tool that
    was not called this round, not granted, or refused is simply absent (and `refused` names the refused ones).
    `at` is the brain's wall clock (seconds) when the round started; `mode` is the firewall's mode then."""
    at: float
    mode: str
    results: dict[str, Any] = field(default_factory=dict)
    refused: frozenset[str] = frozenset()
    # The agent's monotonic clock when the round's reads began (the daemon's poller sets it), so the
    # time of a later call in the round counts the reads too; None: the round's own clock is taken when it is handled
    started: float | None = field(default=None, compare=False)
    # The tools the firewall refused as not granted in ANOTHER mode than the round's (the round's mode
    # had gone stale: a person changed it just before): their refusal rows are not the brain being steered
    stale: frozenset[str] = field(default=frozenset(), compare=False)

    def get(self, tool: str) -> Any:
        return self.results.get(tool)


IDS_WINDOW = 600                # seconds: ids.many, ids.spread, brain.refused
IDS_SEVERE_WEIGHT = 5
IDS_MANY_SIDS, IDS_MANY_WEIGHT = 5, 3
IDS_SPREAD_HOSTS, IDS_SPREAD_WEIGHT = 10, 5
IDS_CROSSING_WEIGHT = 5        # like ids.severe: it comes with one
# ids.sustained: seconds between the first and the newest of one inside host's severe alerts at other hosts. One
# request trips several rules within a second and a retry follows within a few, so a short span is one attempt; an attacker
# who is still at it after this long is not stopped by waiting
IDS_SUSTAINED_S, IDS_SUSTAINED_WEIGHT = 30, 5
IDS_SUSTAINED_READS = 2         # ... seen as new in this many reads: the second proves it went on after the first sight
SEV_RUN_KEPT = 2 * 3600 + 600        # a run is remembered over two of the longest reads an owner may set
IDS_SPREAD_LIST = 64            # destinations taken from one source row (the firewall sends at most 16)
# Suricata's own protocol-anomaly rules (decoder, stream, app-layer events; SIDs 2200000-2299999)
# fire on the packet's direction, so the server answering a flood "sends" them. On their own they make nobody a
# suspect: they count towards ids.many only for a host that also sent another rule, and never towards ids.spread
ENGINE_SIDS = range(2_200_000, 2_300_000)


def engine_sid(sid: int) -> bool:
    return sid in ENGINE_SIDS
BAN_LOCAL_WEIGHT = 2
LOCAL_ORIGINS = frozenset({"crowdsec", "cscli"})   # CrowdSec's own detection / a local manual decision
LOGIN_WINDOW, LOGIN_FAILURES, LOGIN_WEIGHT = 300, 10, 3
# Failed logins that are one of two kinds a person rarely makes (a name that is no account here, a try the console's own
# limit refused) fire the signal at fewer: someone who mistypes their own password never counts towards it
LOGIN_PROBES = 8
UPLINK_DOWN_WEIGHT = 2
BOX_FAIL_WEIGHT = 3
DNS_FACTOR, DNS_MIN_QUERIES, DNS_WEIGHT = 10, 500, 2
DNS_HISTORY = 86400             # seconds of per-client mean
DNS_MIN_SAMPLES = 3             # prior samples a client needs before its mean means anything
DNS_CLIENTS = 256               # clients remembered
DNS_BUCKET = 3600
REFUSED_WINDOW, REFUSED_COUNT, REFUSED_WEIGHT = 600, 3, 3
MAX_SIDS_IN_FACTS = 10
# zeek.scan: an inside scan matches no Suricata rule written for outside -> inside, but Zeek's
# conn.log shows it (the firewall's `scans` tool: per local origin, its last 10 minutes towards local hosts). The
# thresholds are a starting point: a sweep touches many hosts, a port scan
# many ports of one, and either is mostly unanswered. A home device rarely talks to 10 inside hosts in 10 minutes,
# and when it does (discovery, a NAS backup) its connections are answered, so the failed share keeps it out.
SCAN_RESPONDERS = 10            # distinct local responders in the window ...
SCAN_PORTS = 50                 # ... or distinct ports on one responder
SCAN_FAILED_PCT = 70            # ... and at least this share of the origin's connections failed
SCAN_WEIGHT = 5                 # like ids.severe: one is enough for triage


@dataclass(frozen=True)
class Thresholds:
    """The counts that decide whether the scan, failed-sign-in, alert, refusal and DNS-burst signals exist at all.
    The constants above are the defaults; the firewall's `[brain.thresholds]` (brain_config's `thresholds`) replaces them per box. The
    weights are not here: they stay the same on every box. The firewall checks the bounds; this side keeps any
    positive whole number, so a firewall with wider bounds than this agent still gets what it set."""
    scan_hosts: int = SCAN_RESPONDERS
    scan_ports: int = SCAN_PORTS
    scan_unanswered_percent: int = SCAN_FAILED_PCT
    login_failures: int = LOGIN_FAILURES
    login_window_minutes: int = LOGIN_WINDOW // 60
    login_probes: int = LOGIN_PROBES
    alert_rules: int = IDS_MANY_SIDS
    alert_targets: int = IDS_SPREAD_HOSTS
    brain_refusals: int = REFUSED_COUNT
    dns_queries_per_round: int = DNS_MIN_QUERIES
    alert_repeat_seconds: int = IDS_SUSTAINED_S

    @property
    def login_window_s(self) -> int:
        return self.login_window_minutes * 60

    @classmethod
    def from_config(cls, raw) -> "Thresholds":
        """From brain_config's `thresholds`: a key that is absent (a firewall that does not send it), unknown, or
        not a whole number of at least 1 (and at most 100 for a percentage) keeps its default."""
        if not isinstance(raw, dict):
            return cls()
        out = {}
        for key, default in cls.__dataclass_fields__.items():
            v = raw.get(key)
            top = 100 if key == "scan_unanswered_percent" else None
            if isinstance(v, int) and not isinstance(v, bool) and v >= 1 and (top is None or v <= top):
                out[key] = v
        return cls(**out)


DEFAULT_THRESHOLDS = Thresholds()

# What counts as an inside address while the firewall has not said which networks are its own (an older firewall, or
# before the first read): the private ranges. A firewall that says it (`alerts.inside_networks`) is believed instead:
# the provider's router on the uplink has a private address and is no device of this firewall, and an inside device
# with a global IPv6 address is one.
INSIDE = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
INSIDE_LISTED = 64              # prefixes taken from the firewall's list
_told: tuple | None = None      # the firewall's own inside networks, from the newest read that named them
_vpn: tuple = ()                # the networks of its own VPN's clients (`alerts.vpn_networks`), from the same read


def inside_told(poll: "Poll | None") -> None:
    """Take the firewall's inside networks from a read of `alerts`: its list when it sends one (an empty list: it has
    no inside network), the private ranges again when it sends none; a read without `alerts` changes nothing."""
    global _told, _vpn
    res = poll.results.get("alerts") if poll is not None and isinstance(poll.results, dict) else None
    if not isinstance(res, dict) or "alerts" in (getattr(poll, "refused", None) or ()):
        return
    listed = res.get("inside_networks")
    _vpn = _networks(res.get("vpn_networks"))
    _told = _networks(listed) if isinstance(listed, list) else None


def _networks(listed) -> tuple:
    nets = []
    for x in listed[:INSIDE_LISTED] if isinstance(listed, list) else []:
        try:
            nets.append(ipaddress.ip_network(x)) if isinstance(x, str) else None
        except ValueError:
            pass
    return tuple(nets)


def is_vpn(value) -> bool:
    """Is this the address of a client of the firewall's own VPN? Such a device is judged as an inside host is, and has
    no MAC on this firewall: what contains it is a block of its address."""
    try:
        ip = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return False
    return any(ip.version == n.version and ip in n for n in _vpn)
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")


def _ip(value) -> str | None:
    """A normalised address, or None: nothing but a parsed address leaves this function."""
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        return None


def _inside(value) -> bool:
    a = _ip(value)
    if a is None:
        return False
    ip = ipaddress.ip_address(a)
    return any(ip.version == n.version and ip in n for n in (INSIDE if _told is None else _told)) or is_vpn(a)


def _name(value) -> str | None:
    return value if isinstance(value, str) and NAME_RE.fullmatch(value) else None


def _int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _has(poll: Poll | None, tool: str) -> bool:
    return (poll is not None and tool not in poll.refused and isinstance(poll.results.get(tool), dict))


def _rows(obj, key) -> list[dict]:
    v = obj.get(key) if isinstance(obj, dict) else None
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


class SignalState:
    """What the rules need to remember between polls, bounded. The poll job keeps one and passes it to every
    `evaluate`; it is plain data (no clock, no I/O)."""

    def __init__(self) -> None:
        self.last: dict[str, Any] = {}                       # tool -> the last result seen (the transition baseline)
        self.ids: deque[tuple[float, dict]] = deque()        # (at, {"hosts": {host: {sid}}, "pairs": {src: {dst}}})
        self.audit: dict[str, dict[int, float]] = {"refused": {}, "login": {}}   # row id -> arrival `at`
        # Did this poll bring a row of the kind the state did not have? The signals are new evidence
        # only then (`fresh`); the rows they are counted from stay in the window and fire again in later polls, which
        # must not be news (a person's release or lowering in between was overridden by them)
        self.audit_new: dict[str, bool] = {"refused": False, "login": False}
        # Row id -> the row's own firewall time (`time`), when it has one. The signals carry the
        # newest as `at`, so they are dated by the firewall's stamps like every other dated code: rows read again (a
        # later poll, a fresh state after a restart, the same rows under new ids) keep their old time
        self.audit_fw: dict[int, int] = {}
        # Row id -> the firewall's marks of a `login.fail` row ("tester", "protected"; a firewall that marks the
        # rows of declared testers and protected hosts does so as its alerts and scans mark sources)
        self.login_mark: dict[int, frozenset] = {}
        self.login_hosts: dict[int, str] = {}                # row id -> client address, "" if not an address
        self.login_n: dict[int, int] = {}                    # row id -> failures it stands for
        # Row id -> "unknown" (a failed login for a name that is no account on the box), "limited" (a try the
        # console's limit refused) or "limited_unknown" (a refused try for such a name). A refused try is no failed
        # login of its own: it is kept out of the failures' total
        self.login_kind: dict[int, str] = {}
        self.refused_what: dict[int, str] = {}               # row id -> "<tool>: <rule>" (the firewall's words)
        self.refused_n: dict[int, int] = {}                  # row id -> refusals it stands for (×N rows)
        self.dns: dict[str, dict[int, list[float]]] = {}     # client -> bucket -> [sum of rates, samples]
        self.seen = False
        # The ids.many / ids.spread signals of the last poll that read alerts: a host that was one stays news while
        # it goes on, one that becomes one by a changed threshold is news only for evidence it did not have before
        self.ids_over: set[tuple[str, str]] = set()
        # The thresholds in force; the poll job sets them from brain_config before each `evaluate`. Rows and polls are
        # kept as read, never as counts against a threshold, so a change applies to what the state already holds
        self.th = DEFAULT_THRESHOLDS
        self.scans: dict[str, tuple] = {}                    # origin -> (last_at, conns, responders, ports)
        # Origin -> the poll at which its zeek.scan last met the thresholds (the signal goes on
        # below them for SCAN_CONTINUE_S, so a scan that turns to hosts that answer still brings its minutes)
        self.scan_up: dict[str, float] = {}
        # The answers give scans' times (decided once), and per origin the newest time seen (and
        # when), for an hour
        self.scan_timed = False
        self.scan_last: dict[str, tuple] = {}
        # Per inside source the newest severe-alert time seen (firewall clock) and when, for an hour: an
        # alert newer than it is new evidence even when the window's count did not grow (a steady rate). Forgotten
        # on a step of the firewall's clock (pipeline `_step_seen`), as scan_last
        self.sev_last: dict[str, tuple] = {}
        # Per inside source the newest severe alert into another network seen (firewall clock) and when, as sev_last
        self.cross_last: dict[str, tuple] = {}
        # Per inside source its run of severe alerts at other hosts: [the first read's newest one, the newest one,
        # the reads that brought a newer one, when the last of them was read]. Forgotten when it is over, and on a step
        # of the firewall's clock, as sev_last
        self.sev_run: dict[str, list] = {}
        # (at, window minutes, {(sid, host): count}) of the recent `alerts` reads, severity 1
        self.sev_hist: deque[tuple[float, int, dict]] = deque()
        # When this agent itself knew its token was refused, as (start, end) on its own wall clock (end None:
        # still); the poll job sets it before each evaluate. A token refusal of the firewall's inside such a period is
        # this brain's own story, not someone steering it (see _own_refusal).
        self.own_refused: list[tuple[float, float | None]] = []
        # Tool -> when (agent clock) a round whose mode had gone stale was refused it (Poll.stale)
        self.stale_refused: dict[str, float] = {}

    def _trim(self, now: float) -> None:
        while self.ids and now - self.ids[0][0] > IDS_WINDOW:
            self.ids.popleft()
        while self.sev_hist and now - self.sev_hist[0][0] > IDS_WINDOW:
            self.sev_hist.popleft()
        self.sev_run = dict(sorted(((h, r) for h, r in self.sev_run.items() if 0 <= now - r[3] <= SEV_RUN_KEPT),
                                   key=lambda x: x[1][3])[-4096:])
        for kind, window in (("refused", REFUSED_WINDOW), ("login", self.th.login_window_s)):
            rows = self.audit[kind]
            for rid in [r for r, t in rows.items() if now - t > window]:
                del rows[rid]
                self.audit_fw.pop(rid, None)
                self.login_mark.pop(rid, None)
                self.login_hosts.pop(rid, None)
                self.login_n.pop(rid, None)
                self.login_kind.pop(rid, None)
                self.refused_what.pop(rid, None)
                self.refused_n.pop(rid, None)


def _before(tool: str, prev: Poll | None, state: SignalState):
    """The result of `tool` before `cur`: from `prev` when it has it, else the last one the state saw."""
    if _has(prev, tool):
        return prev.results[tool]
    return state.last.get(tool)


def _suricata(poll: Poll | None) -> dict | None:
    if not _has(poll, "alerts"):
        return None
    s = poll.results["alerts"].get("suricata")
    return s if isinstance(s, dict) and s.get("available") is True else None


IDS_CODES = ("ids.severe", "ids.crossing", "ids.sustained", "ids.many", "ids.spread")


def _read_cut(poll: Poll | None) -> bool:
    """The firewall's `alerts` answer for this poll left something out (`truncated`, a read that did
    not reach the window's start, or a full sample): its severity-1 rows are still acted on, and
    the signals say the picture is cut."""
    suri = _suricata(poll)
    if suri is None:
        return False
    read = suri.get("read")
    return suri.get("truncated") is True or suri.get("sample_full") is True or \
        (isinstance(read, dict) and read.get("complete") is False)


# The classes a rule's own text calls informational or about policy (Suricata's classification names). A rule of one of
# them can carry priority 1 (the class "Potential Corporate Privacy Violation" does), which the firewall passes on as
# severity 1: that number alone does not make a rule's alert an attack signal. The words are matched, never kept.
INFO_CATEGORIES = frozenset({
    "potential corporate privacy violation", "not suspicious traffic", "unknown traffic", "misc activity",
    "generic protocol command decode", "generic icmp event", "detection of a non-standard protocol or event",
    "device retrieving external ip address detected"})
INFO_PREFIXES = ("ET INFO ", "ET POLICY ")      # the rule set's own names for its informational and policy rules
# A category with one of these words is an attack class whatever the rule's name says
ATTACK_WORDS = ("trojan", "exploit", "attack", "privilege", "denial of service", "shellcode", "executable code", "malware",
                "command and control", "scan", "successful")


def informational(row: dict) -> bool:
    """Is this `by_sid` row a rule of an informational or policy class? Its category (the class description the firewall
    passes on) names one, or the rule set's own prefix does (`INFO_PREFIXES`: ET INFO, ET POLICY) and the category is
    empty or "Potentially Bad Traffic". A category with an attack word is never weak, and a category the brain does not
    know leaves the rule severe on its severity alone."""
    cat = " ".join(str(row.get("category") or "").split()).casefold()
    if cat in INFO_CATEGORIES:
        return True
    if any(w in cat for w in ATTACK_WORDS):
        return False
    sig = str(row.get("signature") or "").lstrip()
    return sig.startswith(INFO_PREFIXES) and cat in ("", "potentially bad traffic")


def _info_sids(suri: dict | None) -> set[int]:
    return {sid for sid, r in _sid_rows(suri) if informational(r)}


def _sid_rows(suri: dict | None):
    for r in _rows(suri, "by_sid"):
        sid = _int(r.get("sid"))
        if sid is not None:
            yield sid, r


def _row_addrs(row: dict, key: str) -> list[str]:
    out = []
    for e in row.get(key) or []:
        a = _ip(e.get("address")) if isinstance(e, dict) else None
        if a:
            out.append(a)
    return out


def _keyed(src: list[str], dst: list[str], sources: bool = True) -> set[str]:
    """The inside hosts an alert row is about: its inside sources, and its inside destinations unless every source
    it lists is inside (then they are the victims of an inside host). `sources` False: the
    answer has the firewall's per-source view, which says who an alert counts for (a server's answer counts for the
    flow's client): the row's sources are left to it."""
    from_inside = bool(src) and all(_inside(a) for a in src)
    return ({a for a in src if _inside(a)} if sources else set()) | \
        (set() if from_inside else {a for a in dst if _inside(a)})


def _severe(prev: Poll | None, cur: Poll, state: SignalState) -> list[Signal]:
    now = _suricata(cur)
    if now is None:
        return []

    def counts(suri):
        out: dict[tuple[int, str], int] = {}
        for sid, r in _sid_rows(suri):
            if r.get("severity") != 1 or informational(r):      # severity 1 alone does not make a weak class severe
                continue
            for a in _keyed(_row_addrs(r, "top_src"), _row_addrs(r, "top_dst")):
                out[(sid, a)] = _int(r.get("count")) or 1
        # A source's own count of the rule (the row's count is every source's together), and a
        # source past the row's top three still counts
        for key, (n, _) in (_severe_pairs(suri) or {}).items():
            out[key] = n
        return out

    victims: dict[tuple[int, str], set[str]] = {}       # (sid, source) -> its inside destinations
    paired = _severe_pairs(now)
    if paired is not None:
        # The firewall pairs each inside source with its own severe destinations, so a second host
        # sending the same rule does not leave both without `targets` (and the protected-host rule silent)
        for (sid, src), (n, dsts) in paired.items():
            victims[(sid, src)] = set(dsts)
    else:                                               # no `sources`: rows with a single source only
        for sid, r in _sid_rows(now):
            src = _row_addrs(r, "top_src")
            if r.get("severity") == 1 and not informational(r) and len(src) == 1 and _inside(src[0]):
                victims.setdefault((sid, src[0]), set()).update(
                    d for d in _row_addrs(r, "top_dst") if _inside(d) and d != src[0])

    old_res = _before("alerts", prev, state)
    old = counts(old_res.get("suricata") if isinstance(old_res, dict) and
                 isinstance(old_res.get("suricata"), dict) else None)
    per_host: dict[str, dict[int, int]] = {}
    times = _source_times(now)
    severe_times = _source_times(now, "severe_last_at")
    cnow = counts(now)
    for (sid, host), n in cnow.items():
        last = state.sev_last.get(host, (None, 0.0))[0]
        moved = host in severe_times and (last is None or severe_times[host] > last)
        if (sid, host) not in old or n > old[(sid, host)] or moved:
            # Or its newest SEVERE alert is newer than any read before (a steady rate keeps the window's
            # count); that time only (`severe_last_at`), never its newest alert of any severity (an
            # ordinary low alert re-armed a release); a source without it: count growth only
            per_host.setdefault(host, {})[sid] = n
    for host, t in severe_times.items():
        last = state.sev_last.get(host, (None, 0.0))[0]
        state.sev_last[host] = (t if last is None or t > last else last, cur.at)
    state.sev_last = dict(sorted(((h, v) for h, v in state.sev_last.items() if 0 <= cur.at - v[1] <= 3600),
                                 key=lambda x: x[1][1])[-4096:])
    out = []
    attacks = _attack_times(now)
    # A run lasts over a quiet window, and over two reads when the owner set them further apart than that
    lifetime = max(IDS_WINDOW, 2 * (cur.at - prev.at) if prev is not None else 0)
    flagged = _protected_listed(now.get("protected_dsts"))      # the firewall's own protected match
    minutes = _int(cur.results["alerts"].get("minutes"))
    for host, sids in sorted(per_host.items()):
        facts = {"sids": sorted(sids)[:MAX_SIDS_IN_FACTS], "count": sum(sids.values())}
        hit = set().union(*(victims.get((sid, host), set()) for sid in sids))
        if hit:
            facts["targets"] = sorted(hit)[:MAX_SIDS_IN_FACTS]
            if hit & flagged:
                facts["protected_targets"] = sorted(hit & flagged)[:MAX_SIDS_IN_FACTS]
        after = None if times.get(host) else _grew_after(state, cur.at, minutes, cnow, [(sid, host) for sid in sids])
        at = severe_times.get(host, times.get(host))      # the newest severe alert's time
        out.append(Signal("ids.severe", host, IDS_SEVERE_WEIGHT, facts, at=at, after=after))
        outside: set[str] = set()
        if host in attacks:
            near, aimed, far, outside, over, crossed = attacks[host]
            seen = state.cross_last.get(host, (0.0, 0.0))[0]
            plain = crossed - flagged                   # an attack on a protected host has a rule of its own
            if over and plain and over > seen:
                state.cross_last[host] = (over, cur.at)
                out.append(Signal("ids.crossing", host, IDS_CROSSING_WEIGHT,
                                  {"targets": sorted(plain)[:MAX_SIDS_IN_FACTS]}, at=over))
            ev = max(near, far)
        else:
            # A firewall that does not tell which severe alerts went at another host (or a source past its cap): the
            # read's own time, when a rule with inside targets is new or counted more
            grew = any(victims.get((sid, host)) and n > old.get((sid, host), 0) for sid, n in sids.items())
            ev, aimed = (cur.at if grew else 0.0), hit
        run = _sustained(state, host, ev, bool(aimed or outside), cur.at, lifetime)
        if run is not None:
            for name, hosts in (("targets", aimed), ("outside_targets", outside)):
                if hosts:
                    run[name] = sorted(hosts)[:MAX_SIDS_IN_FACTS]
            out.append(Signal("ids.sustained", host, IDS_SUSTAINED_WEIGHT, run, at=at, after=after))
    state.cross_last = dict(sorted(((h, v) for h, v in state.cross_last.items() if 0 <= cur.at - v[1] <= 3600),
                                key=lambda x: x[1][1])[-4096:])
    if minutes is not None:
        state.sev_hist.append((cur.at, minutes, cnow))
    return out


def _attack_times(suri: dict) -> dict[str, tuple[float, set[str], float, set[str], float, set[str]]]:
    """Inside source -> the time of the newest severe alert it sent at an inside neighbour and those neighbours
    (`sources[].attack_last_at`, `attacked`), then the same for the hosts outside (`outside_last_at`, `outside`), then for the neighbours in another
    network of the firewall than the source (`crossed_last_at`, `crossed`): 0 and none when no severe alert of its went
    there (all of them at the firewall itself, say). A source the firewall gives
    no such time is absent."""
    out: dict[str, tuple[float, set[str], float, set[str], float, set[str]]] = {}

    def side(e: dict, a: str, key: str, names: str) -> tuple[float, set[str]]:
        t = e.get(key)
        if isinstance(t, bool) or not isinstance(t, int) or t <= 0:
            return 0.0, set()
        aimed = {d for d in (_ip(x) for x in (e.get(names) if isinstance(e.get(names), list) else [])
                             if isinstance(x, str)) if d is not None and d != a}
        return (float(t), aimed) if aimed else (0.0, set())

    for e in _rows(suri, "sources") if isinstance(suri.get("sources"), list) else ():
        a, t = _ip(e.get("src")), e.get("attack_last_at")
        if a is None or isinstance(t, bool) or not isinstance(t, int) or t < 0:
            continue
        out[a] = side(e, a, "attack_last_at", "attacked") + side(e, a, "outside_last_at", "outside") \
            + side(e, a, "crossed_last_at", "crossed")
    return out


def _sustained(state: SignalState, host: str, ev: float, aimed: bool, poll_at: float, lifetime: float) -> dict | None:
    """`host`'s run of severe alerts at other hosts (`SignalState.sev_run`: the first read's newest such alert, the
    newest one, the reads that brought a newer one, the last of those reads). `ev`: the time of the newest such alert
    this read shows (0: none). Returns the run's facts when this read brought a newer one and the run is an attack that
    goes on (IDS_SUSTAINED_READS reads, the newest alert `alert_repeat_seconds` after the first read's), else None. A
    read that shows nothing newer (other alerts moved, a count that grew within the same second, a re-read) changes
    nothing; a run nothing was added to for `lifetime` seconds is over, and the next alert begins one."""
    if not aimed or not ev or not _inside(host):
        return None
    run = state.sev_run.get(host)
    if run is None or not 0 <= poll_at - run[3] <= lifetime:
        state.sev_run[host] = [ev, ev, 1, poll_at]
        return None
    if ev <= run[1]:
        return None
    run[1], run[2], run[3] = ev, run[2] + 1, poll_at
    seconds = int(run[1] - run[0])
    if run[2] < IDS_SUSTAINED_READS or seconds < state.th.alert_repeat_seconds:
        return None
    return {"seconds": seconds, "reads": run[2]}


def _grew_after(state: SignalState, at: float, minutes: int | None, now: dict, keys: list) -> float | None:
    """A source whose rows the read's cap cut has no alert time, and a re-read of the same window (or a wider one
    after a mode change) looks like new evidence at the poll's time. The newest earlier read with the same window size
    Q: when a count is above Q's (a row Q did not have: 0), at least one alert came after Q was read (a window of the same
    size loses at its old end what it gains at its new one). Returns Q's time (the agent's clock), else None."""
    if minutes is None:
        return None
    q = next((h for h in reversed(state.sev_hist) if h[1] == minutes and h[0] < at), None)
    if q is None:
        return None
    return q[0] if any(now.get(k, 0) > q[2].get(k, 0) for k in keys) else None


def _source_times(suri: dict | None, key: str = "last_at") -> dict[str, float]:
    """Inside source -> the time of its newest alert in the window (`sources[].last_at`); with `key`
    "severe_last_at", of its newest severity-1 alert. A source whose rows the read's cap cut has none."""
    out: dict[str, float] = {}
    if suri is None or not isinstance(suri.get("sources"), list):
        return out
    for e in _rows(suri, "sources"):
        a, t = _ip(e.get("src")), _int(e.get(key))
        if a is not None and t:
            out[a] = float(t)
    return out


def _protected_listed(value) -> set[str]:
    """The addresses the firewall says are protected hosts (`protected_dsts`, `protected_responders`): a host
    protected by its MAC alone, which the agent cannot match itself without the leases (`devices`)."""
    return {a for a in (_ip(x) for x in (value if isinstance(value, list) else [])[:64]) if a}


def _severe_pairs(suri: dict | None) -> dict[tuple[int, str], tuple[int, list[str]]] | None:
    """From the firewall's per-source view, (sid, inside source) -> (its count, the inside destinations
    of its severity-1 alerts); None when the answer has no `sources`."""
    if suri is None or not isinstance(suri.get("sources"), list):
        return None
    out: dict[tuple[int, str], tuple[int, list[str]]] = {}
    weak = _info_sids(suri)
    for e in _rows(suri, "sources"):
        a = _ip(e.get("src"))
        if a is None or e.get("inside") is not True or not isinstance(e.get("severe"), list):
            continue
        for v in e["severe"]:
            sid = _int(v.get("sid")) if isinstance(v, dict) else None
            if sid is None or sid in weak:
                continue
            listed = v.get("inside_dst_list") if isinstance(v.get("inside_dst_list"), list) else []
            dsts = [d for d in map(_ip, listed[:IDS_SPREAD_LIST]) if d and d != a and _inside(d)]
            out[(sid, a)] = (_int(v.get("count")) or 1, dsts)
    return out


def _expected_flows(suri: dict | None) -> tuple[dict[str, set[int]], dict[str, float]]:
    """(host -> the rules that do not count towards ids.many, host -> the time of its newest alert that is none of them).
    A rule the answer does not describe, or not as a weak one, stays counted; a host with such a rule keeps the time of its
    newest alert of any kind. Both empty from a firewall that sends no `expected`."""
    left: dict[str, set[int]] = {}
    times: dict[str, float] = {}
    weak = _info_sids(suri)
    for e in _rows(suri, "expected"):
        a = _ip(e.get("address"))
        listed = {s for s in map(_int, e["sids"]) if s is not None} if isinstance(e.get("sids"), list) else set()
        if a is None or not listed & weak:
            continue
        left[a] = listed & weak
        if listed <= weak and (t := _int(e.get("other_last_at"))):
            times[a] = float(t)
    return left, times


def _observe_ids(cur: Poll, state: SignalState) -> bool:
    """Record this poll's per-host SIDs and source->destination pairs; False when `alerts` cannot be windowed."""
    suri = _suricata(cur)
    if suri is None:
        return False
    minutes = _int(cur.results["alerts"].get("minutes"))
    if minutes is None or minutes * 60 > IDS_WINDOW:
        return False
    hosts: dict[str, set[int]] = {}
    pairs: dict[str, set[str]] = {}
    view = isinstance(suri.get("sources"), list)
    for sid, r in _sid_rows(suri):
        src, dst = _row_addrs(r, "top_src"), _row_addrs(r, "top_dst")
        for a in _keyed(src, dst, sources=not view):
            hosts.setdefault(a, set()).add(sid)
        if engine_sid(sid):                         # an anomaly's direction pairs nobody
            continue
        if len(src) == 1 and _inside(src[0]):       # a single source: the pairing is certain
            for d in dst:
                if _inside(d) and d != src[0]:
                    pairs.setdefault(src[0], set()).add(d)
    counts: dict[str, int] | None = None
    if isinstance(suri.get("sources"), list):       # the firewall's own per-source view (not in every answer)
        counts, pairs = {}, {}                      # exact counts replace the single-source-row approximation
        for e in _rows(suri, "sources"):
            a, n = _ip(e.get("src")), _int(e.get("inside_dsts"))
            if a is None or e.get("inside") is not True:    # inside as the firewall decides it
                continue
            hosts.setdefault(a, set()).update(x for x in map(_int, e.get("sids") or []) if x is not None)
            if n:
                counts[a] = n
            listed = e.get("inside_dst_list")       # which destinations, so polls can be united
            if isinstance(listed, list):
                got = {d for d in map(_ip, listed[:IDS_SPREAD_LIST]) if d and d != a}
                if got:
                    pairs[a] = got
    left, other = _expected_flows(suri)
    hosts = {h: s - left.get(h, set()) for h, s in hosts.items() if h not in left or s - left[h]}
    last = _source_times(suri)
    state.ids.append((cur.at, {"hosts": hosts, "pairs": pairs, "counts": counts or {}, "last": last, "minutes": minutes,
                               "many_last": {h: min(t, other.get(h, t)) for h, t in last.items()}}))
    return True


def _ids_grew_after(state: SignalState, host: str) -> float | None:
    """For ids.many/ids.spread of a host with no alert time (a source whose rows the read's cap cut, an inside
    destination of an outside source): the newest earlier read with the same window Q; a SID or an
    inside destination of the host's that Q did not have, or a larger count, proves an alert after Q was read. Returns Q's time, else None."""
    if not state.ids:
        return None
    at, now = state.ids[-1]
    q = next((e for t, e in reversed(list(state.ids)[:-1]) if e.get("minutes") == now.get("minutes")
              and now.get("minutes") is not None), None)
    if q is None:
        return None
    qt = next(t for t, e in reversed(state.ids) if e is q)
    grew = (set(now["hosts"].get(host, ())) - set(q["hosts"].get(host, ()))
            or set(now["pairs"].get(host, ())) - set(q["pairs"].get(host, ()))
            or now["counts"].get(host, 0) > q["counts"].get(host, 0))
    return qt if grew else None


def _ids_union(entries) -> tuple[dict[str, set[int]], dict[str, set[str]], dict[str, int]]:
    """Per host over `entries` (poll records of `state.ids`): the SIDs, the inside destinations and the largest exact
    destination count (a count cannot be united across polls)."""
    sids: dict[str, set[int]] = {}
    dsts: dict[str, set[str]] = {}
    counts: dict[str, int] = {}
    for e in entries:
        for h, n in e.get("counts", {}).items():
            counts[h] = max(counts.get(h, 0), n)
        for h, s in e["hosts"].items():
            sids.setdefault(h, set()).update(s)
        for h, d in e["pairs"].items():
            dsts.setdefault(h, set()).update(d)
    for h in counts:                                   # exact, from `sources`
        dsts.setdefault(h, set())
    return sids, dsts, counts


def _many_over(s: set[int], th: Thresholds) -> bool:
    return len(s) >= th.alert_rules and any(not engine_sid(x) for x in s)


def _spread_over(d: set[str], n: int, th: Thresholds) -> bool:
    return max(len(d), n) >= th.alert_targets


def _many_and_spread(state: SignalState) -> list[Signal]:
    """Both are `fresh` only when the newest poll has alerts from the host; the union over
    10 minutes still decides whether they fire (the 10th destination within 10 minutes is new evidence itself).
    A host that was a signal at the poll before keeps that; one that only now is over the thresholds in force
    (a lowered threshold) is fresh only when this poll brought something the earlier ones did not, so evidence
    read below a threshold is never news when the threshold is lowered."""
    th = state.th
    newest = state.ids[-1][1] if state.ids else {}
    last = newest.get("last", {})                      # the evidence's own time, when known
    many_last = newest.get("many_last", {})
    now_many = set(newest.get("hosts", {}))
    now_spread = set(newest.get("pairs", {})) | set(newest.get("counts", {}))
    sids, dsts, counts = _ids_union(e for _, e in state.ids)
    p_sids, p_dsts, p_counts = _ids_union(e for _, e in list(state.ids)[:-1])

    was = state.ids_over

    def many_fresh(h: str) -> bool:
        return h in now_many and (("ids.many", h) in was or sids[h] != p_sids.get(h, set()))

    def spread_fresh(h: str) -> bool:
        return h in now_spread and (("ids.spread", h) in was or dsts[h] != p_dsts.get(h, set())
                                    or counts.get(h, 0) > p_counts.get(h, 0))

    out = [Signal("ids.many", h, IDS_MANY_WEIGHT, {"sids": sorted(s)[:MAX_SIDS_IN_FACTS], "distinct_sids": len(s)},
                  fresh=many_fresh(h), at=many_last.get(h), after=None if last.get(h) else _ids_grew_after(state, h))
           for h, s in sorted(sids.items()) if _many_over(s, th)]
    out += [Signal("ids.spread", h, IDS_SPREAD_WEIGHT,
                   {"inside_targets": max(len(d), counts.get(h, 0)), "targets": sorted(d)[:MAX_SIDS_IN_FACTS]},
                   fresh=spread_fresh(h), at=last.get(h), after=None if last.get(h) else _ids_grew_after(state, h))
            for h, d in sorted(dsts.items()) if _spread_over(d, counts.get(h, 0), th)]
    state.ids_over = {(x.code, x.host) for x in out}
    return out


SCAN_CONTINUE_S = 15 * 60       # an incident's window (incidents.WINDOW_S)


def scan_over(responders: int, ports: int, conns: int, failed: int, th: Thresholds = DEFAULT_THRESHOLDS) -> bool:
    """Is an origin's view of the window over the scan thresholds: many hosts or many ports of one host, and mostly
    unanswered."""
    return (responders >= th.scan_hosts or ports >= th.scan_ports) \
        and failed * 100 >= th.scan_unanswered_percent * conns


def _scan_grew(before: tuple | None, now: tuple) -> bool:
    """Is this poll's view of a scan new evidence, for an answer without scan times: it has more
    connections, responders or ports than the last poll saw. The view's first number, the scan's newest
    connection time, is not compared here: an answer that has it is judged by that time alone, in
    `_zeek_scan`, and never reaches this function."""
    if before is None:
        return True
    (_, c0, r0, p0), (_, c1, r1, p1) = before, now
    return c1 > c0 or r1 > r0 or p1 > p0


def _zeek_scan(cur: Poll, state: SignalState | None = None) -> list[Signal]:
    """Windowed (fires on every poll while it holds), keyed on the origin only (the responders are its
    victims, named in `targets`). The firewall decided the origin is local (Zeek's networks.cfg); only an address
    that parses is ever a host. `fresh` only when the scan grew since the last poll (`_scan_grew`)."""
    if not _has(cur, "scans") or cur.results["scans"].get("available") is not True:
        return []
    seen: dict[str, tuple] = {}
    out = []
    th = state.th if state is not None else DEFAULT_THRESHOLDS
    for r in _rows(cur.results["scans"], "origins"):
        host = _ip(r.get("origin"))
        responders, ports = _int(r.get("responders")) or 0, _int(r.get("max_responder_ports")) or 0
        conns, failed = _int(r.get("conns")) or 0, _int(r.get("failed")) or 0
        if host is None or conns <= 0:
            continue
        view = (_int(r.get("last_at")), conns, responders, _int(r.get("ports")) or 0)
        if state is not None and "last_at" in r:
            state.scan_timed = True
        # What this origin looked like before is judged for every origin, over the thresholds or not: a scan read
        # below them is evidence already seen, so lowering a threshold never turns it into news
        if state is not None and state.scan_timed:
            # A firewall that gives scans' times (once seen, for every origin and poll from
            # then on, not only while this poll has a time): only the scan's own time moving past the newest one seen
            # for this origin is new evidence, also for an origin that left the answer and came back; answered
            # connections that grow the counts bring their minutes, but never renew defense or hold the quiet clocks
            last = state.scan_last.get(host, (None, 0.0))[0]
            fresh = view[0] is not None and (last is None or view[0] > last)
            state.scan_last[host] = (view[0] if last is None or (view[0] or 0) > last else last, cur.at)
        else:
            fresh = _scan_grew(state.scans.get(host) if state is not None else None, view)
        seen[host] = view
        above = scan_over(responders, ports, conns, failed, th)
        if above and state is not None:
            state.scan_up[host] = cur.at
        elif not above:
            # Below the thresholds a scan is no signal, unless this origin was a scan in the last
            # SCAN_CONTINUE_S (its incident is open): then it goes on, marked, so its per-minute counts (hosts first
            # reached, unanswered connections) still reach the incident; it never opens an incident (it is not fresh
            # unless the scan grew, and an incident needs its first signal above the thresholds anyway)
            up = state.scan_up.get(host) if state is not None else None
            if up is None or not 0 <= cur.at - up <= SCAN_CONTINUE_S:
                continue
        targets = [a for a in (_ip(x) for x in (r.get("top_responders") or [])[:MAX_SIDS_IN_FACTS]) if a and a != host]
        facts = {"responders": responders, "ports": _int(r.get("ports")) or 0, "max_responder_ports": ports,
                 "conns": conns, "failed": failed, "failed_pct": round(100 * min(failed, conns) / conns),
                 "window_s": _int(cur.results["scans"].get("window_s")) or 0, "targets": targets}
        # The firewall matches every responder, not only the top ten, so a protected host it
        # names is a target even when it is not among them
        flagged = _protected_listed(r.get("protected_responders"))
        if r.get("protected_responders_incomplete") is True:
            # The firewall's list of its responders was cut: which of them are protected is not all
            # known (the model is told; the rule acts on the ones named)
            facts["protected_unknown"] = True
        if flagged:
            facts["protected_targets"] = sorted(flagged)[:MAX_SIDS_IN_FACTS]
            # first: the incident keeps at most ten targets when it unites polls (incidents._keep_targets)
            facts["targets"] = (sorted(flagged) + [t for t in targets if t not in flagged])[:MAX_SIDS_IN_FACTS]
        fm = r.get("failed_minutes")
        if isinstance(fm, list):            # the scan's unanswered connections per minute (firewall clock)
            # [start, unanswered, first second, inside hosts first reached]; a row of 2 or 3 numbers
            # is filled up (no first second, no hosts: 0)
            facts["failed_minutes"] = [(list(x) + [None, 0][len(x) - 2:])[:4] for x in fm[-12:]
                                       if isinstance(x, list) and len(x) in (2, 3, 4)
                                       and all(isinstance(v, int) and not isinstance(v, bool) for v in x[:2])
                                       and (len(x) == 2 or x[2] is None or isinstance(x[2], int))
                                       and (len(x) < 4 or isinstance(x[3], int) and not isinstance(x[3], bool))]
        if not above:
            facts["below_thresholds"] = True
        out.append(Signal("zeek.scan", host, SCAN_WEIGHT, facts, fresh=fresh, at=view[0]))
    if state is not None:
        state.scans = seen                                   # an origin gone from the answer starts afresh
        state.scan_last = dict(sorted(((h, v) for h, v in state.scan_last.items() if 0 <= cur.at - v[1] <= 3600),
                                      key=lambda x: x[1][1])[-4096:])
        state.scan_up = {h: t for h, t in state.scan_up.items() if 0 <= cur.at - t <= SCAN_CONTINUE_S}
    return sorted(out, key=lambda s: s.host)


def _bans(result) -> set[tuple[str, str]] | None:
    cs = result.get("crowdsec") if isinstance(result, dict) else None
    if not isinstance(cs, dict) or cs.get("available") is not True or cs.get("running") is not True:
        return None
    return {(str(b.get("value")), str(b.get("created_at"))) for b in _rows(cs, "newest")
            if b.get("origin") in LOCAL_ORIGINS}


def _ban_local(prev: Poll | None, cur: Poll, state: SignalState) -> list[Signal]:
    if not _has(cur, "alerts"):
        return []
    now, old = _bans(cur.results["alerts"]), _bans(_before("alerts", prev, state))
    if now is None or old is None:                  # no baseline: every existing ban would look new
        return []
    out = []
    for value, _ in sorted(now - old):
        a = _ip(value)
        if a is None:
            continue
        out.append(Signal("ban.local", a if _inside(a) else "box", BAN_LOCAL_WEIGHT, {"address": a}))
    return out


def _uplink_down(prev: Poll | None, cur: Poll, state: SignalState) -> list[Signal]:
    if not _has(cur, "uplink"):
        return []
    old = _before("uplink", prev, state)
    was = {r.get("network"): r for r in _rows(old, "uplinks")}
    out = []
    for r in _rows(cur.results["uplink"], "uplinks"):
        o = was.get(r.get("network"))
        if o is None or not (o.get("address_present") and o.get("default_route")):
            continue
        if not (r.get("address_present") and r.get("default_route")):
            out.append(Signal("uplink.down", "box", UPLINK_DOWN_WEIGHT,
                              {"network": _name(r.get("network")) or "?",
                               "address_present": bool(r.get("address_present")),
                               "default_route": bool(r.get("default_route"))}))
    return out


def _box_fail(prev: Poll | None, cur: Poll, state: SignalState) -> list[Signal]:
    if not _has(cur, "doctor"):
        return []
    old = _before("doctor", prev, state)
    if not isinstance(old, dict):
        return []
    was = {c.get("name"): c.get("level") for c in _rows(old, "checks")}
    return [Signal("box.fail", "box", BOX_FAIL_WEIGHT, {"check": _name(c.get("name")) or "?"})
            for c in _rows(cur.results["doctor"], "checks")
            if c.get("level") == "fail" and was.get(c.get("name")) != "fail"]


# The firewall's refusals of the brain's own credential, written while its link or its switch was the cause. They
# are not a brain being steered, which is what `brain.refused` is for: the backlog of these rows after `[brain]`
# came back would otherwise make an urgent incident about the box. The rule names are the firewall's
# (swirlgate/brain.py).
LINK_GONE = "the [brain] link is not in the running configuration"
OFFLINE_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}: the brain is offline")   # exactly audit_offline's row: an act
# refusal ("<tool>: <rule> — <message>") can end in text the brain chose and must never match
TOKEN_REFUSALS = ("unknown token",)                  # a bad token: ours only inside our own refused period
OWN_SLACK = 120                                      # seconds either side of that period (two clocks, one heartbeat)


def _own_refusal(e: dict, state: SignalState) -> bool:
    """A `brain.refused` row that is this brain's own credential trouble: the link left the running configuration or
    the brain was switched offline (always), or an unknown token while the agent itself knew it was refused. Every
    other refusal (a tool outside the mode, an act call refused: group, arguments, lifetime, limit, protected, …, a
    brain token from another address) still counts."""
    if e.get("action") != "brain.refused":
        return False
    detail = e.get("detail") if isinstance(e.get("detail"), str) else ""
    if detail.startswith(LINK_GONE) or OFFLINE_RE.fullmatch(detail):
        return True
    if detail.startswith(TOKEN_REFUSALS):
        # the row's own time (the firewall's clock) against the agent's period (its clock): the doctor's clock check
        # warns well inside OWN_SLACK; the arrival time would not do, a backlog is read up to a round after the heal
        stamp = _int(e.get("time"))
        if stamp is None:
            return False
        return any(start - OWN_SLACK <= stamp <= (stamp if end is None else end) + OWN_SLACK
                   for start, end in state.own_refused)
    return False


def _stale_refusal(e: dict, state: SignalState) -> bool:
    """An `mcp.refused.<tool>` row ("needs the group …", or its "×N more" row) for a tool a round whose
    mode had gone stale was refused (a person changed the mode just before the round's reads): the brain asked in the
    mode it last knew, not something steering it. Matched by tool and time (the row's firewall time against the round's
    agent time, OWN_SLACK either side, as `_own_refusal`)."""
    action = str(e.get("action") or "")
    tool = action.removeprefix("mcp.refused.")
    detail = e.get("detail") if isinstance(e.get("detail"), str) else ""
    at = state.stale_refused.get(tool) if action.startswith("mcp.refused.") else None
    stamp = _int(e.get("time"))
    if at is None or stamp is None or not (detail.startswith("needs the group ") or detail.startswith("\u00d7")):
        return False
    return at - OWN_SLACK <= stamp <= at + OWN_SLACK


CAP_DETAIL = "cap \u2014 "         # swirlgate/mcp.py CAP_DETAIL
MAY_ENTER_DETAIL = "the brain may not enter "     # swirlgate/brain.py set_mode's refusal above [brain] may_enter


NOT_STEERING = ("limit", "lifetime", "tester", "refusals", "covered")   # an action already covers it


def _cap_refusal(e: dict) -> bool:
    """A `report` or `notify` refused only because an hourly cap is full (or as a dedupe) is a busy hour, not a
    brain being steered: counting it would make the brain raise an alarm about itself every busy hour. So is an act
    call refused for the hourly limit, the lifetime ceiling, a declared tester or the cut-off (the agent asks the
    firewall past the limit, so it can name the device): a steered brain shows in the rest (group, arguments,
    protected, engine, unknown tools, modes)."""
    detail = e.get("detail") if isinstance(e.get("detail"), str) else ""
    if str(e.get("action")).startswith("mcp.refused."):
        # The owner's `may_enter` refusal is the brain's own asking in a real attack (the verdict, the fallback rule and
        # the backstop each ask once): with `may_enter = "monitoring"` it would make the brain alarm about itself in every
        # attack. A model can only ask, never pass it: not steering.
        return detail.startswith(CAP_DETAIL) or (e.get("action") == "mcp.refused.mode_set"
                                                 and detail.startswith(MAY_ENTER_DETAIL))
    m = _LABEL_RE.match(detail) if e.get("action") == "brain.refused" else None
    return m is not None and m.group(2) in NOT_STEERING


def _observe_events(cur: Poll, state: SignalState) -> None:
    rows = _rows(cur.results.get("events") if _has(cur, "events") else None, "events")
    # A backlog (the rows of the minutes the brain could not read) is not all "now". Each row carries the firewall's
    # time; its age relative to the newest row of the same answer backdates it, which needs no agreement between the two
    # clocks (the newest row arrives at the poll's time).
    times = [t for t in (_int(e.get("time")) for e in rows) if t is not None]
    newest = max(times) if times else None
    for e in rows:
        rid, action = _int(e.get("id")), e.get("action")
        if rid is None or not isinstance(action, str):
            continue
        t = _int(e.get("time"))
        arrived = cur.at - max(0, newest - t) if t is not None and newest is not None else cur.at
        if action == "brain.refused" or action.startswith("mcp.refused."):
            if _own_refusal(e, state) or _cap_refusal(e) or _stale_refusal(e, state):
                continue
            if rid not in state.audit["refused"]:
                state.audit_new["refused"] = True
                if t is not None:
                    state.audit_fw[rid] = t
            state.audit["refused"].setdefault(rid, arrived)
            state.refused_what.setdefault(rid, _refused_label(action, e.get("detail")))
            state.refused_n.setdefault(rid, _multiplicity(action, e.get("detail")))
        elif action in ("login.fail", "login.limited", "login.fail.more"):
            m = _LOGIN_UNLISTED_RE.fullmatch(str(e.get("detail"))) if action == "login.fail.more" else None
            if action == "login.fail.more" and m is None:
                continue
            if rid not in state.audit["login"]:
                state.audit["login"][rid] = arrived
                state.audit_new["login"] = True
                if t is not None:
                    state.audit_fw[rid] = t
                host, n = _login_detail(e.get("detail")) if m is None else ("", int(m.group(1)))
                state.login_hosts[rid] = host     # the actor is the typed user name (or `sshd`): dropped
                state.login_n[rid] = n
                unknown = e.get("unknown_user") is True
                if m is not None:
                    state.login_kind[rid] = "unlisted"
                elif action == "login.limited":
                    state.login_kind[rid] = "limited_unknown" if unknown else "limited"
                elif unknown:
                    state.login_kind[rid] = "unknown"
                state.login_mark[rid] = frozenset(k for k in ("tester", "protected") if e.get(k) is True)


# The firewall writes the failed SSH logins it read at once from one inside address as one row,
# exactly "<address> ×<n>" (swirlgate/mcp.py import_ssh_failures); a console login failure is the bare address
_LOGIN_MORE_RE = re.compile(r"([0-9A-Fa-f.:]{2,45}) \u00d7([1-9][0-9]{0,6})")


# Failures past what the firewall lists in a minute are one `login.fail.more` row (swirlgate/web/login_rows.py)
_LOGIN_UNLISTED_RE = re.compile(r"([1-9][0-9]{0,6}) more failed sign-ins from (?:at least )?[0-9]{1,4} sources? in this "
                                r"minute were not listed")


def _login_detail(detail) -> tuple[str, int]:
    """(the client address or "", the failures the row stands for)."""
    m = _LOGIN_MORE_RE.fullmatch(detail) if isinstance(detail, str) else None
    if m is not None and _ip(m.group(1)):
        return _ip(m.group(1)), int(m.group(2))
    return _ip(detail) or "", 1


_LABEL_RE = re.compile(r"^([a-z_]{1,32}): ([a-z_]{1,16}) \u2014")


def _refused_label(action: str, detail) -> str:
    """What was refused, in the firewall's own fixed words only (never the brain's text):
    `isolate_device: protected` from a brain.refused row, `mode_set` from mcp.refused.mode_set, `token` otherwise."""
    if action.startswith("mcp.refused."):
        tool = action.removeprefix("mcp.refused.")
        return tool if re.fullmatch(r"[a-z_]{1,32}", tool) else "a tool"
    m = _LABEL_RE.match(detail) if isinstance(detail, str) else None
    return f"{m.group(1)}: {m.group(2)}" if m else "token or address"


# The firewall writes the first refusal of a minute as a row and the rest as one row, exactly
# "<tool>: <rule> — ×N more in that minute" (brain_act.flush_refused) or "×N more in that minute" for an
# mcp.refused.<tool> row; the signal counts the refusals, so three calls of one forbidden tool fire it too. Only that
# fixed form (fullmatch) counts as more than one: the first row's detail can end in words the brain chose.
_MORE_RE = re.compile(r"(?:[a-z0-9_]{1,32}: [a-z_]{1,16} \u2014 )?\u00d7([1-9][0-9]{0,5}) more in that minute")


def _multiplicity(action: str, detail) -> int:
    m = _MORE_RE.fullmatch(detail) if isinstance(detail, str) else None
    if m is None or (action.startswith("mcp.refused.") and not detail.startswith("\u00d7")) \
            or (action == "brain.refused" and detail.startswith("\u00d7")):
        return 1
    return int(m.group(1))


def _audit_at(state: SignalState, kind: str) -> float | None:
    """The firewall's time of the newest row the signal counts, so the signal is dated by the
    firewall's own stamps (`Book.add` -> `code_at`), compared by the second with a person's decision (the same
    second counts as after it). None when a row of the window has no readable time: then the
    signal is dated by the poll that read it, and only a poll that brought a new row is news (`fresh`)."""
    rows = state.audit[kind]
    times = [state.audit_fw.get(r) for r in rows]
    return float(max(times)) if times and None not in times else None


def _brain_refused(state: SignalState) -> list[Signal]:
    # `count` is the refusals the rows stand for (the ×N), and so is each label's number
    n = sum(state.refused_n.get(rid, 1) for rid in state.audit["refused"])
    if n < state.th.brain_refusals:
        return []
    what: dict[str, int] = {}
    for rid in state.audit["refused"]:
        label = state.refused_what.get(rid, "token or address")
        what[label] = what.get(label, 0) + state.refused_n.get(rid, 1)
    return [Signal("brain.refused", "box", REFUSED_WEIGHT, {"count": n, "what": dict(sorted(what.items()))},
                   fresh=state.audit_new["refused"], at=_audit_at(state, "refused"))]


def _login_failures(state: SignalState) -> list[Signal]:
    kind = {rid: state.login_kind.get(rid, "") for rid in state.audit["login"]}
    n = sum(state.login_n.get(rid, 1) for rid, k in kind.items() if not k.startswith("limited"))
    unknown = sum(state.login_n.get(rid, 1) for rid, k in kind.items() if k in ("unknown", "limited_unknown"))
    limited = sum(1 for k in kind.values() if k.startswith("limited"))
    if n < state.th.login_failures and unknown < state.th.login_probes:
        return []
    addrs = {a for a in (state.login_hosts.get(r, "") for r in state.audit["login"]) if a}
    # Unlisted failures are of many sources: no single one is the incident's
    host = next(iter(addrs)) if len(addrs) == 1 and _inside(next(iter(addrs))) and "unlisted" not in kind.values() else "box"
    facts = {"count": n, "addresses": len(addrs)}
    facts.update({k: v for k, v in (("unknown_user", unknown), ("rate_limited", limited)) if v})
    marks = [state.login_mark.get(r, frozenset()) for r in state.audit["login"]]
    if host != "box":           # the firewall marked every row of the window: a tester's / protected host's
        facts.update({"tester": True} if all("tester" in m for m in marks) else {})
        facts.update({"protected_source": True} if all("protected" in m for m in marks) else {})
    return [Signal("login.failures", host, LOGIN_WEIGHT, facts,
                   fresh=state.audit_new["login"], at=_audit_at(state, "login"))]


def _dns_burst(cur: Poll, state: SignalState) -> list[Signal]:
    if not _has(cur, "dns_queries"):
        return []
    res = cur.results["dns_queries"]
    minutes = _int(res.get("minutes"))
    if not minutes or minutes < 1:
        return []
    out = []
    for c in _rows(res, "clients"):
        client, n = _ip(c.get("client")), _int(c.get("queries"))
        if client is None or n is None:
            continue
        buckets = state.dns.get(client, {})
        horizon = int((cur.at - DNS_HISTORY) // DNS_BUCKET)
        total = samples = 0.0
        for b, (s, k) in buckets.items():
            if b >= horizon:
                total, samples = total + s, samples + k
        if samples >= DNS_MIN_SAMPLES and n >= state.th.dns_queries_per_round:
            expected = total / samples * minutes           # queries a window of this length usually holds
            if n >= DNS_FACTOR * max(expected, 1.0):
                out.append(Signal("dns.burst", client if _inside(client) else "box", DNS_WEIGHT,
                                  {"client": client, "queries": n, "minutes": minutes, "usual": round(expected)}))
        b = state.dns.setdefault(client, {}).setdefault(int(cur.at // DNS_BUCKET), [0.0, 0])
        b[0] += n / minutes
        b[1] += 1
    horizon = int((cur.at - DNS_HISTORY) // DNS_BUCKET)
    for client in list(state.dns):
        for b in [b for b in state.dns[client] if b < horizon]:
            del state.dns[client][b]
        if not state.dns[client]:
            del state.dns[client]
    while len(state.dns) > DNS_CLIENTS:                    # drop the client seen longest ago
        del state.dns[min(state.dns, key=lambda k: max(state.dns[k]))]
    return sorted(out, key=lambda s: s.host)


def _tester_sources(cur: Poll, mark: str = "tester") -> set[str]:
    """The owner: the inside sources the firewall marks as declared testers (`alerts` sources[].tester, `scans`
    origins[].tester; the firewall resolves a tester listed by MAC without handing it over)."""
    out: set[str] = set()
    suri = _suricata(cur)
    if suri is not None:
        out |= {a for a in (_ip(e.get("src")) for e in _rows(suri, "sources") if e.get(mark) is True) if a}
    if _has(cur, "scans"):
        out |= {a for a in (_ip(r.get("origin")) for r in _rows(cur.results["scans"], "origins")
                            if r.get(mark) is True) if a}
    return out


def evaluate(prev: Poll | None, cur: Poll, history: SignalState | None = None) -> list[Signal]:
    """The signals `cur` shows. `prev` is the poll before it (None on the first); `history` is the caller's
    `SignalState`, updated here. Deterministic: the same polls and state give the same signals, in a fixed
    order (code, then host)."""
    state = history
    if state is None:
        state = SignalState()
        if prev is not None:
            _observe_ids(prev, state)
            _observe_events(prev, state)
            state.last = {k: v for k, v in prev.results.items() if k not in prev.refused}
    inside_told(cur)
    out: list[Signal] = []
    out += _severe(prev, cur, state)
    out += _ban_local(prev, cur, state)
    out += _uplink_down(prev, cur, state)
    out += _box_fail(prev, cur, state)
    state._trim(cur.at)
    if _observe_ids(cur, state):
        out += _many_and_spread(state)
    state.audit_new = {"refused": False, "login": False}
    for tool in cur.stale:
        state.stale_refused[tool] = cur.at
    for tool in [t for t, at in state.stale_refused.items() if cur.at - at > REFUSED_WINDOW + OWN_SLACK]:
        del state.stale_refused[tool]
    _observe_events(cur, state)
    state._trim(cur.at)
    out += _brain_refused(state)
    out += _login_failures(state)
    out += _dns_burst(cur, state)
    out += _zeek_scan(cur, state)
    testers, kept = _tester_sources(cur), _tester_sources(cur, "protected")
    if testers or kept:                     # the firewall's marks for these sources
        out = [replace(x, facts={**x.facts, **({"tester": True} if x.host in testers else {}),
                                 **({"protected_source": True} if x.host in kept else {})})
               if (x.host in testers or x.host in kept) and isinstance(x.facts, dict) else x for x in out]
    if _read_cut(cur):                      # the evidence of a cut read says so
        out = [replace(x, facts={**x.facts, "read_cut": True}) if x.code in IDS_CODES and isinstance(x.facts, dict)
               else x for x in out]
    for tool, res in cur.results.items():
        if tool not in cur.refused and isinstance(res, dict):
            state.last[tool] = res
    state.seen = True
    return out


__all__ = ["Signal", "Poll", "SignalState", "evaluate"]
