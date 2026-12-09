"""Apt on a direct-link brain through the firewall's update proxy — the request word the sandboxed agent
writes, the root helper that turns it into /etc/apt/apt.conf.d/80swirlagent-proxy (the address always from the
root-owned pairing.json), `pair` writing it from the pair answer, `unpair` removing it."""
import json
import os
import stat

import pytest
from agent_fakes import FakeSystemctl, FakeTerminal, firewall  # noqa: F401

from swirlagent import aptproxy, cli, modelcfg, paths, selfupgrade

FW = "https://198.51.100.1:8443"
PROXY = ('Acquire::http::Proxy "http://198.51.100.1:3128/";\n'
         'Acquire::https::Proxy "http://198.51.100.1:3128/";\n')


@pytest.fixture(autouse=True)
def no_apt_cache(monkeypatch):
    """apply-apt also derives swirlagent's upgrade origin; here no source offers it (test_selfupgrade.py has those)."""
    monkeypatch.setattr(selfupgrade, "_policy", lambda *a: None)


@pytest.fixture
def box(tmp_path, monkeypatch):
    for var, name in (("SWIRLAGENT_ETC", "etc"), ("SWIRLAGENT_STATE", "state"), ("SWIRLAGENT_UNIT_DROPIN", "dropin"),
                      ("SWIRLAGENT_APT_CONF", "apt")):
        (tmp_path / name).mkdir()
        monkeypatch.setenv(var, str(tmp_path / name))
    paths.pairing_file().write_text(json.dumps({"url": FW, "key_pin": "ab" * 32, "name": "brain"}))
    return tmp_path


def apply_apt():
    term = FakeTerminal()
    return cli.main(["apply-apt"], term=term, ctl=FakeSystemctl(), euid=0), term


@pytest.mark.parametrize("updates, word", [
    ({"port": 3128}, "3128"), (None, "off"), ({}, "off"), ({"port": "3128"}, "off"), ({"port": 0}, "off"),
    ({"port": 8443}, "off"),
    ({"port": 70000}, "off"), ({"port": True}, "off"), ("3128", "off"), ({"port": 3128, "host": "203.0.113.5"}, "3128")])
def test_the_firewalls_answer_as_a_word(updates, word):
    assert aptproxy.word_of(updates) == word


def test_the_agent_writes_one_word_and_only_a_change_returns_true(box):
    assert aptproxy.write_request("3128") is True and aptproxy.write_request("3128") is False
    assert aptproxy.request_file().read_text() == "3128\n"
    assert aptproxy.write_request("off") is True
    for bad in ("http://203.0.113.5:3128/", "3128\nAcquire::http::Proxy", "0", "65536", "", "on", "8080", "8443"):
        with pytest.raises(ValueError):
            aptproxy.write_request(bad)


def test_apply_apt_writes_the_file_with_the_pairings_address(box):
    aptproxy.write_request("3128")
    rc, term = apply_apt()
    assert rc == 0
    f = paths.apt_proxy_file()
    assert f.read_text().endswith(PROXY) and f.read_text().startswith("//")
    assert stat.S_IMODE(f.stat().st_mode) == 0o644
    assert "http_proxy" not in f.read_text()           # apt only, never the environment


def test_the_address_comes_from_pairing_json_whatever_the_request_says(box):
    """The request cannot carry an address: a word with one is refused, and the port alone picks nothing else."""
    aptproxy.request_file().write_text("203.0.113.5:3128\n")
    assert apply_apt()[0] == 1 and not paths.apt_proxy_file().exists()
    aptproxy.request_file().write_text("8443\n")              # another port of the firewall: refused too
    assert apply_apt()[0] == 1 and not paths.apt_proxy_file().exists()
    aptproxy.request_file().write_text("3128\n")
    assert apply_apt()[0] == 0
    assert "http://198.51.100.1:3128/" in paths.apt_proxy_file().read_text()
    assert "203.0.113.5" not in paths.apt_proxy_file().read_text()


def test_off_removes_the_file(box):
    aptproxy.write_request("3128")
    apply_apt()
    assert paths.apt_proxy_file().exists()
    aptproxy.write_request("off")
    rc, term = apply_apt()
    assert rc == 0 and not paths.apt_proxy_file().exists() and "off" in term.said()
    assert apply_apt()[0] == 0                          # already off: still fine


@pytest.mark.parametrize("make", ["symlink", "oversized", "garbage", "binary", "directory", "missing"])
def test_a_bad_request_changes_nothing(box, make, tmp_path):
    aptproxy.write_request("3128")
    apply_apt()
    before = paths.apt_proxy_file().read_text()
    req = aptproxy.request_file()
    req.unlink()
    if make == "symlink":
        target = tmp_path / "elsewhere"
        target.write_text("off\n")
        os.symlink(target, req)
    elif make == "oversized":
        req.write_text("off" + " " * 40 + "\n")
    elif make == "garbage":
        req.write_text('3128";\nAcquire::http::Proxy "http://203.0.113.5:80/\n')
    elif make == "binary":
        req.write_bytes(b"\xff\xfe3128")
    elif make == "directory":
        req.mkdir()
    rc, term = apply_apt()
    assert rc == 1 and "unchanged" in term.said()
    assert paths.apt_proxy_file().read_text() == before


def test_apply_apt_needs_root(box):
    term = FakeTerminal()
    assert cli.main(["apply-apt"], term=term, ctl=FakeSystemctl(), euid=1000) == 1 and "root" in term.said()
    assert "apply-apt" in cli.ROOT_ONLY


def test_an_unpaired_box_writes_no_proxy(box):
    paths.pairing_file().unlink()
    aptproxy.write_request("3128")
    assert apply_apt()[0] == 1 and not paths.apt_proxy_file().exists()


def test_an_ipv6_firewall_url_is_bracketed():
    assert aptproxy.proxy_url("https://[2001:db8::1]:8443", 3128) == "http://[2001:db8::1]:3128/"
    assert aptproxy.proxy_url("https://firewall.example.org:8443", 3128) is None


# --- pair / unpair --------------------------------------------------------------------------------------------

def pair(firewall):
    term = FakeTerminal(answers=["y"])
    return cli.main(["pair", firewall.url], term=term, ctl=FakeSystemctl(), euid=0), term


@pytest.fixture
def fresh(box):
    paths.pairing_file().unlink()
    return box


def test_pair_writes_the_proxy_from_the_pair_answer(fresh, firewall):
    firewall.pair_extra = {"updates": {"port": 3128}}
    rc, term = pair(firewall)
    assert rc == 0
    host = firewall.url.split("//")[1].rsplit(":", 1)[0]
    assert f'Acquire::http::Proxy "http://{host}:3128/";' in paths.apt_proxy_file().read_text()
    assert "update proxy" in term.said()


@pytest.mark.parametrize("extra", [{"updates": None}, {}])
def test_pair_with_null_or_an_older_firewall_writes_nothing(fresh, firewall, extra):
    firewall.pair_extra = extra
    rc, term = pair(firewall)
    assert rc == 0 and not paths.apt_proxy_file().exists()


def test_unpair_removes_the_proxy_and_the_request(fresh, firewall):
    firewall.pair_extra = {"updates": {"port": 3128}}
    pair(firewall)
    aptproxy.write_request("3128")
    assert cli.main(["unpair"], term=FakeTerminal(), ctl=FakeSystemctl(), euid=0) == 0
    assert not paths.apt_proxy_file().exists() and not aptproxy.request_file().exists()


# --- the agent asks -------------------------------------------------------------------------------------------

class Chan:
    def __init__(self, result):
        self.result = result

    def call(self, tool, args=None):
        return self.result


def test_brain_config_writes_the_request(box):
    m = modelcfg.ModelState(clock=lambda: 0.0)
    m.fetch(Chan({"model": None, "updates": {"port": 3128}}))
    assert aptproxy.request_file().read_text() == "3128\n"
    m.fetch(Chan({"model": None, "updates": None}))
    assert aptproxy.request_file().read_text() == "off\n"
    m.fetch(Chan({"model": None, "updates": {"port": 3128}}))
    m.fetch(Chan({"model": None}))                      # an older firewall: no key means off
    assert aptproxy.request_file().read_text() == "off\n"


def test_the_units_are_shipped_and_the_package_removes_the_files():
    from pathlib import Path
    repo = Path(__file__).resolve().parents[2]
    path_unit = (repo / "packaging/agent/swirlagent-apt.path").read_text()
    assert "PathChanged=/var/lib/swirlagent/apt-request" in path_unit and "Unit=swirlagent-apt.service" in path_unit
    assert "ExecStart=/usr/bin/swirlagent apply-apt" in (repo / "packaging/agent/swirlagent-apt.service").read_text()
    assert "Wants=swirlagent-apt.path" in (repo / "packaging/agent/swirlagent.service").read_text()
    build = (repo / "packaging/build-agent-deb.sh").read_text()
    assert "swirlagent-apt.service" in build and "swirlagent-apt.path" in build
    postrm = (repo / "packaging/agent/postrm").read_text()
    assert "/etc/apt/apt.conf.d/80swirlagent-proxy" in postrm and 'remove ] || [ "$1" = purge' in postrm
    assert "swirlagent-apt.path" in (repo / "packaging/agent/prerm").read_text()
