"""Every `swirlgate-priv` verb, once: its arguments, who may ask for it, and how it is run.

swirlgate-priv's argument check, the socket's allow-list, its timeouts and its quiet list are all read
from this table, and a test checks that swirlgate-priv handles and documents every row.

Fields:
  args       how many arguments after the verb (a NAME, or wg-psk's interface and peer)
  console    the console may ask for it over the root helper's socket (`privsock`); everything else
             is for root at a shell, a systemd unit or the package scripts
  read_only  changes nothing on the box: it reads state, logs, counters and prints them. Those verbs
             can run in a narrower sandbox than apply
  quiet      logged at info, which the helper's LogLevelMax=notice drops (the console asks these
             on every page load, and Status reloads itself every 10 s). Everything that changes the box,
             and every refusal, stays in the journal
  timeout    seconds the socket waits for an answer

Kept free of imports beyond the standard library: the console, the root helper and the socket all read it."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Verb:
    name: str
    args: int = 0
    console: bool = False
    read_only: bool = False
    quiet: bool = False
    timeout: int = 120


def _ro(name: str, args: int = 0, quiet: bool = True) -> Verb:
    """A read-only verb the console asks for."""
    return Verb(name, args, console=True, read_only=True, quiet=quiet)


def _admin(name: str, args: int = 0, timeout: int = 120) -> Verb:
    """A console verb that changes the box."""
    return Verb(name, args, console=True, timeout=timeout)


_ALL = (
    # the apply path
    _admin("apply"), _admin("confirm"), _admin("rollback"),
    Verb("rollback-due"),                  # the rollback timer's call (apply.rollback only_if_due)
    Verb("boot"), Verb("boot-state"), Verb("reactivate"),
    _ro("state"),
    # add-ons
    _ro("addons"),
    _admin("addon-install", 1, timeout=900), _admin("addon-remove", 1, timeout=900),  # apt can take minutes
    _admin("brain-proxy-install", timeout=900),   # squid for the direct-link brain's update proxy, no argument
    Verb("addon-keys"), Verb("addon-summary"),
    Verb("ai-upgrade"),                    # the postinst, once per box: keep AI on where it is in use
    _ro("suricata-alerts"), _ro("zeek-status"),
    _ro("suricata-window", 2),             # the brain's `alerts`: MINUTES (1-1440) and HOST (`any`)
    _ro("zeek-scans"),                     # the brain's `scans` tool (the timer's file, 0640)
    Verb("suricata-source-secret", 1),     # root at a shell; the code on stdin, never argv
    # CrowdSec
    _ro("crowdsec-status"),
    _ro("crowdsec-capi-check"),            # the page's "check now" (one CAPI login, throttled)
    _admin("crowdsec-unban", 1),           # one address, validated again by swirlgate-priv
    _admin("crowdsec-enroll"), _admin("crowdsec-reload"),   # the Console key on stdin, never argv
    # uplink, VPNs
    _admin("pppoe-password"), _ro("pppoe-status"),
    _ro("wg-status"),
    Verb("wg-psk", 2),                     # root only: the console never asks for a preshared key
    _ro("openvpn-status"),
    _admin("openvpn-profile", 1),          # a client's private key leaves the box (admin, audited)
    _ro("ipsec-status"),                   # a tunnel's state, never a key
    _admin("ipsec-psk", 1),                # a tunnel name; the key crosses as input, never argv
    # the console's certificate
    _ro("cert-status"),                    # mode, name, issuer, expiry, last renewal; the token only as set / not set
    _admin("acme-secret", 1),              # a provider name; the DNS API token crosses as input, never argv
    _admin("cert-renew", timeout=300),     # get / renew / re-deploy now (a DNS-01 challenge takes up to a minute or two)
    Verb("cert-activate"),                 # put the applied certificate in front of the console now: root at a shell
    # DNS, lists, traffic
    _ro("ntp-status"), _ro("doh-status"),
    _ro("dns-queries", 1),                 # MINUTES (1-1440)
    _ro("ssh-failures"),                   # inside sshd failures for `events`; the cursor on stdin
    _ro("journal", 3),                     # Status → Logs: BOOT PRIORITY SOURCE, each from a closed list
    _admin("blocklist-update", timeout=400),   # must outlast the unit's TimeoutStartSec (360 s)
    _ro("blockfeed-status"), _admin("blockfeed-update"),
    _ro("ipv6-status"),
    _ro("neighbours"),                     # the ARP/NDP table, for the brain's `neighbours`
    # One datagram so the kernel resolves an address the table lacks; sends, changes nothing.
    _ro("neighbour-probe", 1),
    _ro("counters"),
    _ro("netflow-status"), _ro("journal-status"),
    # the system
    _ro("doctor"),                         # the Security page
    Verb("logs-tune"), Verb("logs-trim"),  # the unit and the timer
    _ro("snapshots-status"),
    _admin("snapshots-rollback", 1),       # the snapshot number, checked by snapper
    _admin("snapshots-rollback-cancel"),
    _admin("snapshots-drop-old-root", 1),  # a name checked against the listing
    _ro("updates-status"),
    _ro("services-status"),                # systemctl show for swirlgate's own units and the add-ons
    _admin("updates-refresh", timeout=150),    # outlasts the 120 s apt-get update ceiling inside
    _admin("updates-run"),                 # only starts a unit and answers at once
    _admin("reboot"), _admin("poweroff"),  # admin only, refused while apt is busy, audited
    # notifications
    _ro("notify-status"),                  # each channel's last success/error and counts, secret set?
    _admin("notify-secret", 1),            # a channel name; the secret crosses as input, never argv
    _admin("notify-test", 1),              # a channel name; queues one message, starts the sender
    _admin("brain-model-key"),             # the model's API key crosses as input, never argv
    # timed actions. actions-status only reads, but it opens the console's SQLite database,
    # which writes its -wal/-shm beside it: not possible in the read-only helper's sandbox.
    Verb("actions-status", console=True, quiet=True),
    # the console's backup download: the whole box's secrets leave in one archive (admin, password asked again,
    # audited). No argument, so nothing the caller says can pick a path; built in memory by the helper.
    _admin("backup-download"),
    _admin("action-add"),                  # one JSON request on stdin; the helper validates it again
    _admin("action-release", 1),           # an action id; the actor on stdin
)

VERBS: dict[str, Verb] = {v.name: v for v in _ALL}
assert len(VERBS) == len(_ALL), "a verb is listed twice"

CONSOLE_VERBS = frozenset(n for n, v in VERBS.items() if v.console)
READ_ONLY_VERBS = frozenset(n for n, v in VERBS.items() if v.read_only)


def timeout_for(verb: str) -> int:
    v = VERBS.get(verb)
    return v.timeout if v else 120


def quiet(verb: str) -> bool:
    v = VERBS.get(verb)
    return bool(v and v.quiet)


def check_args(argv: list[str]) -> Verb | None:
    """The verb if `argv` names one with the right number of arguments, else None."""
    v = VERBS.get(argv[0]) if argv else None
    return v if v is not None and len(argv) == 1 + v.args else None
