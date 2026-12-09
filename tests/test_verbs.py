"""The one verb table: swirlgate-priv, the socket and the docs all
follow it, so a new verb is one row — and a row nobody handles fails here, not on the box."""
import re
from pathlib import Path

from swirlgate import priv, privsock, verbs

PRIV_SRC = Path(priv.__file__).read_text()


def test_every_verb_is_documented_in_swirlgate_priv():
    documented = set(re.findall(r"^  swirlgate-priv ([a-z0-9-]+)", priv.__doc__, re.M)) - {"serve", "serve-ro"}
    assert documented == set(verbs.VERBS)


def test_every_verb_has_a_branch_in_swirlgate_priv():
    body = PRIV_SRC[PRIV_SRC.index("def main("):]
    # "state" is the fall-through at the end of main
    unhandled = [n for n in verbs.VERBS if n != "state" and f'"{n}"' not in body
                 and n not in priv.ROLLBACK_VERBS]
    assert unhandled == []


def test_argument_counts_come_from_the_table():
    assert priv.main(["confirm", "extra"]) == 2
    assert priv.main(["wg-psk", "wg0"]) == 2
    assert priv.main(["no-such-verb"]) == 2


def test_the_socket_follows_the_table():
    assert privsock.CONSOLE_VERBS == verbs.CONSOLE_VERBS
    assert privsock.NAMED_VERBS == {n for n in verbs.CONSOLE_VERBS if verbs.VERBS[n].args == 1}
    for n in ("boot", "boot-state", "reactivate", "rollback-due", "wg-psk", "suricata-source-secret",
              "addon-keys", "logs-tune"):
        assert n not in privsock.CONSOLE_VERBS


def test_read_only_verbs_are_console_reads():
    # nothing that changes the box may be marked read-only: these run in a narrower sandbox
    for n in verbs.READ_ONLY_VERBS:
        v = verbs.VERBS[n]
        assert v.console and v.quiet and v.args <= 3
    for n in ("apply", "confirm", "rollback", "pppoe-password", "ipsec-psk", "openvpn-profile",
              "crowdsec-unban", "blocklist-update", "blockfeed-update", "updates-run", "reboot"):
        assert n not in verbs.READ_ONLY_VERBS


def test_quiet_and_timeouts_per_verb():
    assert all(privsock.quiet(n) for n in verbs.VERBS if n.endswith("-status"))
    assert not privsock.quiet("apply") and not privsock.quiet("pppoe-password")
    assert privsock.timeout_for("addon-install") == 900
    assert privsock.timeout_for("blocklist-update") == 400
    assert privsock.timeout_for("updates-refresh") == 150
    assert privsock.timeout_for("apply") == 120
