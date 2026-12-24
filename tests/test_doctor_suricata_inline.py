"""The suricata-ips check's line about packets dropped inline."""
import json

from swirlgate import doctor
from tests.test_doctor import IPS, MINIMAL, hardened_tree, put, runner  # noqa: F401

NOW = 1795600000


def write(tmp_path, inline):
    put(tmp_path, "var/lib/swirlgate/addon-summary.json", json.dumps({"suricata": {"running": True, "inline": inline}}))


def sample(blocked, accepted, by_rule=0, at=NOW - 10, secs=60):
    return {"at": at, "uptime_s": 900, "accepted": 50000, "blocked": 300, "rejected": 0, "replaced": 0,
            "rule_blocked": 0, "restarted": False, "interval_s": secs,
            "interval": {"accepted": accepted, "blocked": blocked, "rejected": 0, "replaced": 0},
            "interval_rule_blocked": by_rule}


def check(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + IPS)
    return doctor.check_suricata_ips(tmp_path, runner(), now=NOW)


def test_a_low_share_is_information_only(tmp_path):
    write(tmp_path, sample(blocked=12, accepted=9988))
    c = check(tmp_path)
    assert c.level == "ok"
    assert "50000 packets passed, 300 dropped (0.6%)" in c.detail and "0.12% dropped without a rule" in c.detail


def test_a_share_over_the_limit_warns_with_the_number_and_the_docs(tmp_path):
    write(tmp_path, sample(blocked=250, accepted=9750))
    c = check(tmp_path)
    assert c.level == "warn"
    assert "2.5% of the last 60 s of packets (10000) were dropped inline without a rule" in c.detail
    assert "what-ips-mode-drops" in c.fix
    assert doctor.report([c])[1] == 0                       # a warning, never a failure


def test_the_limit_is_one_percent_exactly_the_number_itself_does_not_warn(tmp_path):
    write(tmp_path, sample(blocked=100, accepted=9900))
    assert check(tmp_path).level == "ok"
    write(tmp_path, sample(blocked=101, accepted=9899))
    assert check(tmp_path).level == "warn"


def test_drops_a_rule_accounts_for_do_not_warn(tmp_path):
    write(tmp_path, sample(blocked=400, accepted=9600, by_rule=350))
    assert check(tmp_path).level == "ok"


def test_too_few_packets_say_nothing_about_a_share(tmp_path):
    write(tmp_path, sample(blocked=20, accepted=80))
    assert check(tmp_path).level == "ok"


def test_without_numbers_the_check_is_what_it_was(tmp_path):
    c = check(tmp_path)
    assert c.level == "ok" and c.detail == "the forward path is queued to Suricata"


def test_an_old_sample_is_left_out(tmp_path):
    write(tmp_path, sample(blocked=250, accepted=9750, at=NOW - 3600))
    assert check(tmp_path).level == "ok" and "dropped" not in check(tmp_path).detail


def test_a_unit_that_is_down_still_warns_about_that(tmp_path):
    write(tmp_path, sample(blocked=250, accepted=9750))
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + IPS)
    c = doctor.check_suricata_ips(tmp_path, runner(suricata_state="inactive"), now=NOW)
    assert c.level == "warn" and "traffic passes uninspected" in c.detail


def with_reasons(blocked, accepted, reasons, **over):
    base = sample(blocked, accepted)
    base["drop_reasons"] = base["interval_drop_reasons"] = {"flow_drop": 0, "rules": 0, "stream_midstream": 0, **reasons}
    return base | over


def test_the_rest_of_a_flow_a_rule_dropped_does_not_warn(tmp_path):
    """A rule drops one packet of a long flow and Suricata drops the rest without an alert."""
    write(tmp_path, with_reasons(1500, 8500, {"rules": 3, "flow_drop": 1497}, interval_rule_blocked=3))
    c = check(tmp_path)
    assert c.level == "ok" and "0.0% dropped without a rule" in c.detail
    assert "estimate" not in c.detail


def test_flows_picked_up_midstream_warn_and_are_named(tmp_path):
    write(tmp_path, with_reasons(1213, 8787, {"flow_drop": 1059, "stream_midstream": 154}))
    c = check(tmp_path)
    assert c.level == "warn" and "12.13% of the last 60 s of packets (10000)" in c.detail
    assert "1213 flows picked up midstream" not in c.detail and "1213 midstream" in c.detail


def test_without_the_reasons_the_number_is_an_estimate(tmp_path):
    write(tmp_path, sample(blocked=250, accepted=9750))
    c = check(tmp_path)
    assert c.level == "warn" and "estimate" in c.detail
