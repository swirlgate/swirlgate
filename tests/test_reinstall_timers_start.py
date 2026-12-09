"""After `apt remove swirlgate` and an install again, every enabled timer of the package starts, also one that
postinst's start list does not name (swirlgate-suricata-update.timer, enabled by the Suricata add-on's install).
postinst's start step runs here with systemctl stubbed: every enabled timer of the package has its failed state
cleared and is started; a timer nobody enabled is left alone."""
from tests.test_remove_keeps_network_up import REPO, UNITS, Box, stub

TIMERS = [u for u in UNITS if u.endswith(".timer")]
ENABLED_ELSEWHERE = "swirlgate-suricata-update.timer"


def start_step(box) -> list[str]:
    text = (REPO / "packaging/debian/postinst").read_text()
    block = text[text.index("    if [ -d /run/systemd/system ]; then\n        systemctl start swirlgate-blocklist.timer"):
                 text.index("        # Both helper sockets")]
    return box.run("postinst-start", text="#!/bin/sh\nset -e\n" + block + "    fi\n")


def test_every_enabled_timer_of_the_package_is_reset_and_started_after_a_reinstall(tmp_path):
    box = Box(tmp_path)
    box.record_units()
    postinst = (REPO / "packaging/debian/postinst").read_text()
    named = postinst.split("systemctl start swirlgate-blocklist.timer", 1)[1].split(">/dev/null", 1)[0]
    assert ENABLED_ELSEWHERE not in named and ENABLED_ELSEWHERE in TIMERS     # the shape
    # swirlgate-cert.timer is disabled; swirlgate-backup.timer is static (is-enabled exits 0 for it too)
    enabled = [t for t in TIMERS if t not in ("swirlgate-cert.timer", "swirlgate-backup.timer")]
    stub(box.bin, "systemctl", f'''echo "systemctl $*" >> {box.log}
if [ "$1" = is-enabled ]; then case " {' '.join(enabled)} " in *" $2 "*) echo enabled; exit 0;; esac
    [ "$2" = swirlgate-backup.timer ] && {{ echo static; exit 0; }}; echo disabled; exit 1; fi
exit 0
''')
    calls = start_step(box)
    for t in enabled:
        i_reset = calls.index(f"systemctl reset-failed {t}")
        assert calls.index(f"systemctl start {t}") > i_reset
    for t in ("swirlgate-cert.timer", "swirlgate-backup.timer"):
        assert f"systemctl reset-failed {t}" not in calls and f"systemctl start {t}" not in calls
    assert not [c for c in calls if c.startswith(("systemctl restart swirlgate-", "systemctl stop"))
                and ".timer" in c]                                             # a running timer is not re-armed


def test_without_the_unit_list_the_step_still_starts_its_own_timers(tmp_path):
    box = Box(tmp_path)                                                        # never configured: no package-units
    calls = start_step(box)
    assert any(c.startswith("systemctl start swirlgate-blocklist.timer") for c in calls)
    assert not [c for c in calls if c.startswith("systemctl reset-failed")]
