"""What the console and the doctor say about the exporters."""
import json
import os
import subprocess

import pytest

from swirlgate import doctor, metrics
from swirlgate.addons import metrics_status
from swirlgate.modules import metrics as module
from tests.metrics_util import BASE, METRICS, cfg_of
from tests.test_metrics_snapshot import put

GOOD = ("tcp LISTEN 0 64 192.0.2.1:9100 0.0.0.0:*\n" "tcp LISTEN 0 64 192.0.2.1:10099 0.0.0.0:*\n"
        "tcp LISTEN 0 9 0.0.0.0:22 0.0.0.0:*\n")


def box(tmp_path, extra=METRICS, age=5):
    put(tmp_path, "etc/swirlgate/swirlgate.toml", BASE + extra)
    for path, text in module.MODULE.render(cfg_of(extra)).items():
        put(tmp_path, path, text)
    if age is not None:
        put(tmp_path, metrics.SNAPSHOT, json.dumps({"at": metrics.uptime() - age, "samples": []}))
    return tmp_path


def runner(ss=GOOD, node="active", own="active"):
    def run(argv):
        if argv[0] == "ss":
            return subprocess.CompletedProcess(argv, 0, ss, "")
        state = {module.NODE_UNIT: node, module.UNIT: own}[argv[-1]]
        return subprocess.CompletedProcess(argv, 0 if state == "active" else 3, state + "\n", "")
    return run


def test_the_status_of_a_running_pair(tmp_path):
    last = put(box(tmp_path), metrics.LAST_SCRAPE, "")
    os.utime(last, (1_700_000_000, 1_700_000_000))
    assert metrics_status.status(tmp_path, runner()) == {
        "configured": True, "units": {module.NODE_UNIT: "active", module.UNIT: "active"}, "missing": [], "elsewhere": [],
        "snapshot_age": 5, "last_scrape": 1_700_000_000}


def test_nothing_applied_is_asked_nothing(tmp_path):
    assert metrics_status.status(tmp_path, lambda argv: pytest.fail("asked"))["configured"] is False


def test_the_doctor_is_quiet_without_the_section_or_with_it_off(tmp_path):
    assert doctor.check_metrics(tmp_path, runner()).level == "skip"
    for extra in ("", METRICS.replace("true", "false")):
        assert doctor.check_metrics(box(tmp_path, extra), runner()).level == "skip"


def test_a_good_pair_is_ok(tmp_path):
    c = doctor.check_metrics(box(tmp_path), runner())
    assert (c.name, c.level) == ("metrics", "ok") and "1 network(s)" in c.detail


@pytest.mark.parametrize("run,words", [
    (runner(node="failed"), "swirlgate-node-exporter.service is failed"),
    (runner(own="activating"), "swirlgate-metrics.service is activating"),
    (runner(ss=GOOD + "tcp LISTEN 0 64 *:9100 *:*\n"), "also answered at *:9100"),
    (runner(ss=GOOD + "tcp LISTEN 0 64 203.0.113.9:10099 0.0.0.0:*\n"), "also answered at 203.0.113.9:10099"),
    (runner(ss=GOOD.replace(":9100", ":9101")), "nothing listens on 192.0.2.1:9100")])
def test_a_promise_that_is_not_kept_is_a_warning(tmp_path, run, words):
    c = doctor.check_metrics(box(tmp_path), run)
    assert c.level == "warn" and words in c.detail and c.fix


@pytest.mark.parametrize("age,words", [(None, "were never collected"), (900, "are 900 s old")])
def test_figures_that_stopped_are_a_warning(tmp_path, age, words):
    c = doctor.check_metrics(box(tmp_path, age=age), runner())
    assert c.level == "warn" and words in c.detail


def test_a_missing_addon_is_named(tmp_path, addon_files):
    addon_files.missing = {"metrics"}
    c = doctor.check_metrics(box(tmp_path), runner())
    assert c.level == "warn" and "addon-install metrics" in c.fix


def listen(root, ss):
    return doctor.check_listen(lambda argv: subprocess.CompletedProcess(argv, 0, ss, ""), True, root)


def test_the_listen_check_knows_the_exporters_on_their_addresses_only(tmp_path):
    good = ('tcp LISTEN 0 64 192.0.2.1:9100 0.0.0.0:* users:(("prometheus-node",pid=5,fd=3))\n'
            'tcp LISTEN 0 64 192.0.2.1:10099 0.0.0.0:* users:(("python3",pid=6,fd=3))\n')
    assert listen(box(tmp_path), good).level == "ok"
    assert listen(tmp_path, good.replace("192.0.2.1:9100", "*:9100")).level == "warn"
    assert listen(tmp_path, good.replace("prometheus-node", "nc")).level == "warn"
    assert listen(tmp_path / "bare", good).level == "warn"                              # no [metrics]: nobody expects them
