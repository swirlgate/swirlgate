"""Every `swirlgate-priv` verb, once: what it does, its arguments, who may ask for it, and how it is run.

swirlgate-priv's argument check, its usage text, the socket's allow-list, its timeouts and its quiet list are all
read from this table, and a test checks that swirlgate-priv handles every row.

Fields:
  desc       one line for the usage text: what the verb does
  argnames   the arguments after the verb, as the usage text names them (NAME, or wg-psk's IFACE and PEER)
  console    the console may ask for it over the root helper's socket (`privsock`); everything else
             is for root at a shell, a systemd unit or the package scripts
  read_only  changes nothing on the box: it reads state, logs, counters and prints them. Those verbs
             can run in a narrower sandbox than apply
  quiet      logged at info, which the helper's LogLevelMax=notice drops (the console asks these
             on every page load, and Status reloads itself every 10 s). Everything that changes the box,
             and every refusal, stays in the journal
  timeout    seconds the socket waits for an answer
  stdin      what the verb reads from standard input (the STDIN_* kinds below), "" for nothing. This is the
             one place that says so: `swirlgate priv` hands the caller's input on by it, and a test checks that
             `swirlgate-priv` reads stdin for exactly these verbs
  clears     a secret verb whose empty line removes the stored secret (no input at all never does)

Kept free of imports beyond the standard library: the console, the root helper and the socket all read it."""
from __future__ import annotations

from dataclasses import dataclass


# What a verb reads from stdin.
STDIN_SECRET = "secret"      # one line: a password, key or token. Never on argv, never printed back
STDIN_REQUEST = "request"    # one JSON object (action-add, action-extend, doctor-accept, doctor-withdraw)
STDIN_ACTOR = "actor"        # the name of whoever asked, for the audit line (none: root)
STDIN_BASE = "base"        # apply: the fingerprint of the running config the staged copy was made from (none: not checked)
STDIN_CURSOR = "cursor"      # an optional journal cursor (none: the last ten minutes)


@dataclass(frozen=True)
class Verb:
    name: str
    desc: str
    argnames: tuple[str, ...] = ()
    console: bool = False
    read_only: bool = False
    quiet: bool = False
    timeout: int = 120
    stdin: str = ""
    clears: bool = False

    @property
    def args(self) -> int:
        """How many arguments after the verb."""
        return len(self.argnames)


def _ro(name: str, desc: str, *argnames: str, quiet: bool = True, stdin: str = "") -> Verb:
    """A read-only verb the console asks for."""
    return Verb(name, desc, argnames, console=True, read_only=True, quiet=quiet, stdin=stdin)


def _admin(name: str, desc: str, *argnames: str, timeout: int = 120, stdin: str = "", clears: bool = False) -> Verb:
    """A console verb that changes the box."""
    return Verb(name, desc, argnames, console=True, timeout=timeout, stdin=stdin, clears=clears)


_ALL = (
    # the apply path
    _admin("apply", "try /var/lib/swirlgate/console/staged.toml (arms the rollback timer)", stdin=STDIN_BASE),
    _admin("confirm", "keep the change that is waiting"),
    _admin("rollback", "put the running config back"),
    # the rollback timer's call (apply.rollback only_if_due)
    Verb("rollback-due", "the timer's rollback: only a pending change past its deadline"),
    Verb("boot", "early boot: render /etc/swirlgate/swirlgate.toml into /run"),
    Verb("boot-state", "after /var/lib/swirlgate is mounted: drop an unconfirmed change, fall back to the last confirmed config when /etc's cannot be rendered, sync the initramfs"),
    Verb("boot-fallback-rest", "after a boot on an earlier config: the rest of that config (the add-ons), outside the boot unit's timeout"),
    Verb("reactivate", "(postinst) the confirmed config, rendered by the new code; nothing while one is pending"),
    _ro("state", "print state.json"),
    # add-ons
    _ro("addons", "every add-on and whether it is installed"),
    # apt can take minutes
    _admin("addon-install", "install an add-on from swirlgate's own registry (NAME only)", "NAME", timeout=900,
           stdin=STDIN_ACTOR),
    _admin("addon-remove", "remove an add-on (NAME only)", "NAME", timeout=900, stdin=STDIN_ACTOR),
    # which of the add-on's data paths exist, and whether the configuration still uses it
    _ro("addon-data", "the data an add-on's removal would delete: the paths that exist here (NAME only; changes nothing)", "NAME"),
    # purge + the manifest's data paths; the actor on stdin for the audit line
    _admin("addon-remove-data", "remove an add-on and delete its data: the paths of its manifest only (NAME only; audited)",
           "NAME", timeout=900, stdin=STDIN_ACTOR),
    Verb("addon-keys", "refresh vendor repository keys (same fingerprint only)"),
    Verb("addon-summary", "Suricata's, Zeek's and CrowdSec's counters for the Status page (the timer, every minute)"),
    # the postinst, once per box: keep AI on where it is in use
    Verb("ai-upgrade", "(postinst) once per box: the AI add-on stays on if MCP or the brain is in use"),
    _ro("suricata-alerts", "the newest Suricata alerts (fixed fields only)"),
    _ro("zeek-status", "Zeek node states and current log sizes"),
    _ro("zeek-intel", "each [[zeek.intel]] feed: its matches in Zeek's intel.log in the last day, the lines of it that were skipped (counts only)"),
    # the brain's `alerts`: MINUTES (1-1440) and HOST (`any`)
    _ro("suricata-window", "the window's Suricata alerts as counted rows (HOST: any)", "MINUTES", "HOST"),
    # `host_view`'s alerts: MINUTES (1-1440) and HOST, one address
    _ro("suricata-host", "one address's Suricata alerts in the window: counts per rule and the newest rows", "MINUTES", "HOST"),
    # the brain's `scans` tool (the timer's file, 0640)
    _ro("zeek-scans", "per local origin, the last 10 minutes of connections to local hosts (counts, addresses)"),
    # `host_view`'s connections: ADDRESS and MINUTES (1-60)
    _ro("zeek-conns", "the connections one address started, from Zeek's log: totals and its outside peers", "ADDRESS", "MINUTES"),
    # root at a shell; the code on stdin, never argv
    Verb("suricata-source-secret", "store a rule source's secret code read from STDIN (NAME on argv, the code never)", argnames=("NAME",),
         stdin=STDIN_SECRET),
    # CrowdSec
    _ro("crowdsec-status", "CrowdSec: its decisions, alert counts, sources, bouncers, CAPI state"),
    # the page's "check now" (one CAPI login, throttled)
    _ro("crowdsec-capi-check", "crowdsec-status, asking the Central API again (at most once a minute)"),
    # one address, validated again by swirlgate-priv
    _admin("crowdsec-unban", "lift every CrowdSec decision for one address (validated first)", "IP"),
    # the Console key on stdin, never argv
    _admin("crowdsec-enroll", "enroll this box in the CrowdSec Console with the key on STDIN", stdin=STDIN_SECRET),
    _admin("crowdsec-reload", "reload crowdsec after the Console accepted the instance"),
    # uplink, VPNs
    _admin("pppoe-password", "store the PPPoE password read from STDIN (never an argument)", stdin=STDIN_SECRET),
    _admin("pppoe-network-password", "store the PPPoE password of one session (NETWORK on argv, the password on STDIN; "
           "for several PPPoE uplinks)", "NETWORK", stdin=STDIN_SECRET),
    _ro("pppoe-status", "password stored?, ppp device up, address and peer"),
    _ro("multiwan-status", "the uplinks used together ([multiwan]): each one's state, since when, address, last probe and share"),
    _ro("wg-status", "WireGuard public keys and peer state (never a private key)"),
    # root only: the console never asks for a preshared key
    Verb("wg-psk", "print that peer's preshared key (root only; not a console verb)", argnames=("IFACE", "PEER",)),
    _ro("openvpn-status", "OpenVPN: running, client certificates, who is connected (no key)"),
    _ro("metrics-status", "the Prometheus exporters: units, where they listen, age of the figures, last scrape"),
    # a client's private key leaves the box (admin, audited)
    _admin("openvpn-profile", "OpenVPN: one client's inline .ovpn — its private key inside (admin download)", "NAME"),
    # the UPS add-on: what the UPS says, which of its services run; a password only as set / not set
    _ro("ups-status", "the UPS ([ups]): on mains or battery, charge, runtime, load, and whether its services run (no password)"),
    # the account at another machine's NUT server; the password crosses as input, never argv
    _admin("ups-secret", "store the password for the NUT server in [ups] server read from STDIN (an empty line removes it)",
           stdin=STDIN_SECRET, clears=True),
    # a tunnel's state, never a key
    _ro("ipsec-status", "IPsec: strongSwan active?, each tunnel's state and traffic (never a key)"),
    # a tunnel name; the key crosses as input, never argv
    _admin("ipsec-psk", "IPsec: store a tunnel's pre-shared key read from STDIN (NAME on argv, the key never)", "NAME", stdin=STDIN_SECRET),
    # the console's certificate
    # mode, name, issuer, expiry, last renewal; the token only as set / not set
    _ro("cert-status", "the console's certificate: mode, name, issuer, expiry, last renewal (never the token)"),
    # a provider name; the DNS API token crosses as input, never argv
    _admin("acme-secret", "store the DNS API token for ACME read from STDIN (an empty line removes it)", "PROVIDER",
           stdin=STDIN_SECRET, clears=True),
    # dynamic DNS: the applied name, the last update, the uplink's address now; the token only as set / not set
    _ro("ddns-status", "dynamic DNS: the name, the last update, the uplink's address, the token only as set / not set"),
    # the token crosses as input, never argv
    _admin("ddns-secret", "store the DNS API token for dynamic DNS read from STDIN (an empty line removes it)",
           stdin=STDIN_SECRET, clears=True),
    # one provider round trip, two attempts of 10 s at most
    _admin("ddns-update", "ask the provider now whether the name has to change, and change it", timeout=90),
    # get / renew / re-deploy now (a DNS-01 challenge takes up to a minute or two)
    _admin("cert-renew", "get or renew the console's certificate now and put it in front of the console", timeout=300),
    # put the applied certificate in front of the console now: root at a shell
    Verb("cert-activate", "put the applied certificate in front of the console now if it differs"),
    # DNS, lists, traffic
    _ro("ntp-status", "chrony: synchronised?, stratum, offset, sources"),
    _ro("doh-status", "the DoH proxy: unit up, and is a real query answered"),
    _ro("unbound-status", "Unbound: unit up, is a signed name answered and validated, cache hits, the last names that failed"),
    # MINUTES (1-1440)
    _ro("dns-queries", "the DNS queries dnsmasq logged ([dns] log_queries), per client", "MINUTES"),
    # inside sshd failures for `events`; the cursor on stdin
    _ro("ssh-failures", "failed SSH logins from inside addresses since the journal cursor on STDIN (none: the last 10 min)", stdin=STDIN_CURSOR),
    # Status → Logs: BOOT PRIORITY SOURCE, each from a closed list
    _ro("journal", "the journal for Status → Logs (BOOT this|previous, PRIORITY warning|info|all, SOURCE swirlgate|uplink|kernel|all)", "BOOT", "PRIORITY", "SOURCE"),
    # must outlast the unit's TimeoutStartSec (360 s)
    _admin("blocklist-update", "run the blocklist job now (the daily unit) and print its state", timeout=400),
    _ro("sources-status", "every source the box downloads on a schedule: last update, entries, last error, is its credential stored"),
    _ro("blockfeed-status", "each [[block_feed]], and [geoip]: entries, last success, last error"),
    _admin("blockfeed-update", "fetch every feed (and the GeoIP file) now and refill the sets"),
    _ro("ipv6-status", "global IPv6 addresses per interface and the IPv6 default route"),
    # the ARP/NDP table, for the brain's `neighbours`
    _ro("neighbours", "the ARP and NDP entries: interface, address, MAC, state"),
    # One datagram so the kernel resolves an address the table lacks; sends, changes nothing.
    _ro("neighbour-probe", "one ARP/NDP probe of an address on a network the box is on, then its entries", "ADDR"),
    _ro("counters", "the traffic counters (bytes per network, per device MAC)"),
    _ro("netflow-status", "each pmacctd: packets received and dropped by the kernel"),
    _ro("upnp-mappings", "the port mappings devices asked for ([upnp]): is the engine up, and each mapping's ports, address and time left"),
    # tcp:<port> or udp:<port>, the external port
    _admin("upnp-remove", "remove one port mapping (PROTO:PORT, the external port): the engine restarts without it", "MAPPING"),
    _ro("journal-status", "the journal uploader: state, restarts, its last lines"),
    # the system
    # the Security page
    _ro("doctor", "swirlgate doctor's checks as one JSON line (the Security page)"),
    # root writes /var/lib/swirlgate/accepted-warnings.json; the actor on stdin is the audit row's
    _admin("doctor-accept", "accept the warning a doctor check has now (one JSON object on STDIN: check, key, reason, actor; never a failing check)",
           stdin=STDIN_REQUEST),
    _admin("doctor-withdraw", "take back an accepted doctor warning (one JSON object on STDIN: check, actor)", stdin=STDIN_REQUEST),
    # the unit and the timer
    Verb("logs-tune", "journald, mount options and add-on log caps from /run/swirlgate/logs.json"),
    Verb("logs-trim", "keep each add-on's logs under its cap (the timer, every 10 min)"),
    _ro("snapshots-status", "the btrfs root, snapper's snapshots and the space on the device"),
    # the snapshot number, checked by snapper
    _admin("snapshots-rollback", "stage a rollback to snapshot N (rename; reboot finishes it)", "N", stdin=STDIN_ACTOR),
    _admin("snapshots-rollback-cancel", "undo a staged rollback", stdin=STDIN_ACTOR),
    # a name checked against the listing
    _admin("snapshots-drop-old-root", "delete one @rootfs.before-* (NAME from the listing)", "NAME", stdin=STDIN_ACTOR),
    _ro("updates-status", "pending updates, the nightly run, the reboot marker, is apt busy"),
    _ro("updates-running", "is swirlgate's own upgrade running (one systemctl call; what the Updates page polls)"),
    # systemctl show for swirlgate's own units and the add-ons
    _ro("services-status", "swirlgate's own units and the add-ons that are on: state, since when, restarts"),
    # outlasts the 120 s apt-get update ceiling inside
    _admin("updates-refresh", "apt-get update now (refused while apt is busy)", timeout=150),
    # only starts a unit and answers at once
    _admin("updates-run", "start the whole-system upgrade in a transient unit"),
    # admin only, refused while apt is busy, audited
    _admin("reboot", "systemctl reboot, refused while apt is busy (admin, audited)"),
    _admin("poweroff", "systemctl poweroff, refused while apt is busy (admin, audited)"),
    # the console's Discard, and a delete of a staged record: a secret stored with a record that never became real goes
    _admin("secrets-sweep", "remove the secrets stored for a record that is in no configuration (running, on trial or staged)"),
    # notifications
    # each channel's last success/error and counts, secret set?
    _ro("notify-status", "each [[notify]] channel: last success, last error, counts, secret set?"),
    # a channel name; the secret crosses as input, never argv
    _admin("notify-secret", "store a notification channel's secret read from STDIN (an empty line removes it)", "NAME",
           stdin=STDIN_SECRET, clears=True),
    # a channel name; queues one message, starts the sender
    _admin("notify-test", "queue one test message for that channel and start the sender", "NAME"),
    # the model's API key crosses as input, never argv
    _admin("brain-model-key", "store the brain's model API key read from STDIN (an empty line removes it)",
           stdin=STDIN_SECRET, clears=True),
    # after a switch of the brain, online or offline. No argument: root reads the switch itself
    _admin("brain-alert-watch", "run the watch for severe alerts while the brain is online and Suricata is on, else stop it", timeout=60),
    # timed actions. actions-status only reads, but it opens the console's SQLite database,
    # which writes its -wal/-shm beside it: not possible in the read-only helper's sandbox.
    Verb("actions-status", "timed actions: the live ones with seconds left, and the last 50 ended", console=True, quiet=True),
    # the console's backup download: the whole box's secrets leave in one archive (admin, password asked again,
    # audited). No argument, so nothing the caller says can pick a path; built in memory by the helper.
    _admin("backup-download", "the box's state as one base64 tar.gz line, built in memory (the console's download)"),
    _ro("backup-status", "the nightly backup: the last run, the archives it left, the removable disks, is the NFS client there"),
    # only starts the unit and answers at once
    _admin("backup-run", "start the nightly backup now, in its own service"),
    # one JSON request on stdin; the helper validates it again
    _admin("action-add", "start a timed action (one JSON object on STDIN; validated again here)", stdin=STDIN_REQUEST),
    # the same: {id, minutes, reason, actor, max_total_minutes}
    _admin("action-extend", "let a running timed action run longer (one JSON object on STDIN; validated again here)",
           stdin=STDIN_REQUEST),
    # an action id; the actor on stdin
    _admin("action-release", "end a timed action now (the actor on STDIN)", "ID", stdin=STDIN_ACTOR),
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


# Not rows: `swirlgate-priv serve` and `serve-ro` are the socket's own entry points, answered before the table is asked.
SERVE = (("serve", "answer one console request on fd 0 (swirlgate-priv@.service only)"),
         ("serve-ro", "the same for a read-only verb (swirlgate-priv-ro@.service, sandboxed)"))


def usage() -> str:
    """The usage text of `swirlgate-priv`: one line per verb, in the table's order, descriptions in one column."""
    left = [(f"swirlgate-priv {' '.join((v.name, *v.argnames))}", v.desc) for v in VERBS.values()]
    left += [(f"swirlgate-priv {name}", desc) for name, desc in SERVE]
    width = max(len(a) for a, _ in left) + 2
    return "\n".join(f"  {a.ljust(width)}{d}" for a, d in left)


def check_args(argv: list[str]) -> Verb | None:
    """The verb if `argv` names one with the right number of arguments, else None."""
    v = VERBS.get(argv[0]) if argv else None
    return v if v is not None and len(argv) == 1 + v.args else None
