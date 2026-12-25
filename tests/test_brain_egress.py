"""Where the brain's agent on this box may connect: the rules on its user, the unit's drop-in, and a model by name, which
the box looks up for it (swirlgate/brain_egress.py, swirlgate/modules/brain_agent.py). No network, no root."""
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import threading
from pathlib import Path

import pytest

from swirlgate import apply, brain_egress, config, egress
from swirlgate.apply import Paths
from swirlgate.modules import brain_agent, firewall
from tests.conftest import EXAMPLE
from tests.golden_util import chain_body

ROOT = Path(__file__).resolve().parent.parent
NFT = firewall.PATH
BRAIN = '\n[brain]\nlink = "lan"\nnetwork = "srv"\naddress = "192.168.50.7"\n'
V4 = "http://192.168.50.20:8081/v1"
V6 = "https://[2001:db8::7]:8443/v1"
NAME = "https://model.example.net/v1"
LOCAL = 'meta skuid 990 fib daddr type local jump reject_any comment "brain agent: this box"'
REST = 'meta skuid 990 counter jump reject_any comment "brain agent"'


def cfg_for(url: str | None = None, brain: str = BRAIN, base: str | None = None, refused: bool = False) -> config.Config:
    model = "" if url is None else f'\n[brain.model]\napi = "openai"\nurl = "{url}"\nmodel = "m"\nallow_external = true\n'
    cfg, errors = config.loads((base or EXAMPLE.read_text()) + brain + model)
    assert bool(errors) == refused, errors
    return cfg


def lines(cfg, chain: str) -> list[str]:
    return [x.strip() for x in chain_body(firewall.MODULE.render(cfg)[NFT], chain).splitlines()]


def agent_lines(cfg) -> list[str]:
    return [x for x in lines(cfg, "output") if "skuid 990" in x]


# --- the ruleset ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("url, accepts", [
    (None, []),
    (V4, ['ip daddr 192.168.50.20 tcp dport 8081']),
    ("http://[::ffff:c0a8:3214]:8081/v1", ['ip daddr 192.168.50.20 tcp dport 8081']),    # the kernel sends IPv4
    (V6, ['ip6 daddr 2001:db8::7 tcp dport 8443']),
    (NAME, ['ip daddr @agent_model_v4 tcp dport 443', 'ip6 daddr @agent_model_v6 tcp dport 443']),
])
def test_the_agents_user_may_reach_the_model_and_nothing_else(url, accepts):
    cfg = cfg_for(url)
    assert agent_lines(cfg) == [LOCAL, *(f'meta skuid 990 {a} accept comment "brain agent: model"' for a in accepts), REST]
    out = lines(cfg, "output")
    assert out[1:len(accepts) + 3] == agent_lines(cfg)                  # right after the hook line
    assert out.index(REST) < out.index('oif "lo" accept')
    text = firewall.MODULE.render(cfg)[NFT]
    assert ("\tset agent_model_v4 {\n\t\ttype ipv4_addr\n\t}\n" in text) == (url == NAME)
    assert ("\tset agent_model_v6 {\n\t\ttype ipv6_addr\n\t}\n" in text) == (url == NAME)


def test_a_box_without_a_brain_holds_the_agents_user_all_the_same(home):
    assert agent_lines(home) == [LOCAL, REST]


def test_a_box_without_the_agents_user_has_no_rule_for_it(monkeypatch):
    """nft refuses the whole ruleset for a user it cannot find, so a missing user renders nothing."""
    monkeypatch.setattr(brain_egress, "agent_uid", lambda: None)
    for url in (None, V4, NAME):
        assert not any("brain agent" in x for x in firewall.MODULE.render(cfg_for(url))[NFT].splitlines())


def test_the_agents_rules_come_before_the_older_links(monkeypatch):
    direct = (ROOT / "tests/golden/brain/swirlgate.toml").read_text()
    out = lines(cfg_for(base=direct, brain=""), "output")
    assert out.index(REST) < next(i for i, x in enumerate(out) if "skuid 13" in x) < out.index('oif "lo" accept')


@pytest.mark.parametrize("url", ["http://127.0.0.1:8081/v1", "http://localhost/v1", "http://[::1]/v1", "http://127.1/v1",
                                 "http://192.168.50.1:8081/v1", "ftp://192.0.2.1"])
def test_a_refused_url_that_is_already_in_a_config_opens_nothing_and_breaks_nothing(url):
    cfg = cfg_for(url, refused=True)
    assert brain_egress.target(cfg) is None and agent_lines(cfg) == [LOCAL, REST]
    assert brain_agent.MODULE.render(cfg) == {brain_egress.DROPIN: brain_egress.dropin(cfg_for())}


def test_nothing_from_outside_is_the_loopback(home):
    got = lines(home, "input")
    guard = [f'iif != "lo" {m} drop comment "loopback from outside"' for m in
             ("ip saddr 127.0.0.0/8", "ip daddr 127.0.0.0/8", "ip6 saddr ::1", "ip6 daddr ::1")]
    assert got[1:6] == ['iif "lo" accept', *guard]
    from swirlgate.doctor import parse_sysctl
    want = parse_sysctl((ROOT / "packaging/sysctl/90-swirlgate.conf").read_text())
    assert want["net.ipv4.conf.all.route_localnet"] == want["net.ipv4.conf.default.route_localnet"] == "0"


@pytest.mark.skipif(not (shutil.which("nft") and shutil.which("unshare")), reason="nft or unshare not installed")
@pytest.mark.parametrize("url", [None, V4, V6, NAME])
def test_nft_takes_the_ruleset_and_the_sets(tmp_path, url):
    probe = subprocess.run(["unshare", "-rn", "nft", "list", "ruleset"], capture_output=True, text=True)
    if probe.returncode != 0:
        pytest.skip("no user namespace for nft here")
    f = tmp_path / "r.nft"
    f.write_text(firewall.MODULE.render(cfg_for(url))[NFT]
                 + (brain_egress.sets_script(["192.0.2.1", "2001:db8::1"]) if url == NAME else ""))
    r = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", str(f)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


# --- the unit's drop-in --------------------------------------------------------------------------------

def allowed(text: str) -> list[str]:
    assert text.count("[Service]\n") == 1
    return [w for line in text.splitlines() if line.startswith("IPAddressAllow=") for w in line.split("=", 1)[1].split()]


def test_the_drop_in_allows_the_models_address_and_no_other():
    assert allowed(brain_egress.dropin(cfg_for(V4))) == ["192.168.50.20"]
    assert allowed(brain_egress.dropin(cfg_for(V6))) == ["2001:db8::7"]
    assert allowed(brain_egress.dropin(cfg_for())) == []


def test_the_drop_in_for_a_name_allows_every_unicast_address_but_loopback_and_link_local():
    text = brain_egress.dropin(cfg_for(NAME))
    nets = [ipaddress.ip_network(n) for n in allowed(text)]
    assert "The ruleset (table inet swirlgate" in text

    def may(a: str) -> bool:
        a = ipaddress.ip_address(a)
        return any(a in n for n in nets if n.version == a.version)
    for a in ("1.0.0.0", "10.1.2.3", "126.255.255.255", "128.0.0.0", "169.253.255.255", "169.255.0.0", "192.168.50.20",
              "198.51.100.1", "223.255.255.255", "2001:db8::7", "fd12::1"):
        assert may(a), a
    for a in ("0.0.0.0", "0.255.255.255", "127.0.0.1", "127.255.255.255", "169.254.0.0", "169.254.255.255", "224.0.0.1",
              "255.255.255.255", "::1", "::", "fe80::1", "ff02::1", "::ffff:7f00:1"):
        assert not may(a), a


def test_the_module_restarts_the_agent_for_a_changed_drop_in_and_looks_up_a_changed_name():
    files = brain_agent.MODULE.render(cfg_for(NAME))
    assert set(files) == {brain_egress.DROPIN, brain_egress.NAME_FILE}
    assert json.loads(files[brain_egress.NAME_FILE]) == {"host": "model.example.net", "port": 443}
    assert set(brain_agent.MODULE.render(cfg_for(V4))) == {brain_egress.DROPIN}
    cmds = brain_agent.MODULE.reload({brain_egress.DROPIN})
    assert cmds[0] == ["systemctl", "daemon-reload"] and "systemctl try-restart swirlagent.service" in cmds[1][-1]
    assert len(cmds) == 2
    assert brain_agent.MODULE.reload({brain_egress.NAME_FILE}) == [
        ["systemctl", "start", "--no-block", "swirlgate-brain-model.service"]]
    assert brain_agent.MODULE.reload({NFT}) == []


def test_an_apply_without_a_brain_leaves_no_drop_in(home):
    assert brain_agent.MODULE.render(home) == {}


class Runner:
    def __init__(self):
        self.calls = []

    def __call__(self, argv):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")


def test_an_apply_writes_the_drop_in_and_a_rollback_puts_the_old_one_back(tmp_path):
    p, run, mods = Paths(root=tmp_path), Runner(), [firewall.MODULE, brain_agent.MODULE]
    dropin, answers = p.real(brain_egress.DROPIN), p.real(brain_egress.ANSWERS)

    def did(url):
        run.calls.clear()
        assert apply.activate(cfg_for(url) if url != "none" else config.loads(EXAMPLE.read_text())[0], p, run, mods) == []
        calls = [" ".join(c) for c in run.calls]
        at = [next((i for i, c in enumerate(calls) if word in c), None)
              for word in ("swirlgate.egress reload", "daemon-reload", "try-restart swirlagent.service", "start --no-block")]
        return [i for i in at if i is not None] == sorted(i for i in at if i is not None), [i is not None for i in at]
    assert did(V4) == (True, [True, True, True, False]) and allowed(dropin.read_text()) == ["192.168.50.20"]
    assert did(V4) == (True, [False] * 4)                               # nothing changed: nothing restarts
    assert did(NAME) == (True, [True] * 4)
    answers.write_text("{}")
    assert did(V4) == (True, [True] * 4) and allowed(dropin.read_text()) == ["192.168.50.20"]
    assert not p.real(brain_egress.NAME_FILE).exists() and answers.exists()     # the sweep leaves the answers
    assert did("none") == (True, [True, True, True, False]) and not dropin.exists()


def test_the_boot_reads_the_drop_in_the_early_boot_wrote(tmp_path):
    p = Paths(root=tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(EXAMPLE.read_text())
    apply.boot(p, [brain_agent.MODULE])
    run = Runner()
    apply.boot_state(p, run, [brain_agent.MODULE])
    assert ["systemctl", "daemon-reload"] not in run.calls
    p.running.write_text(config.dumps(cfg_for(V4)))
    apply.boot(p, [brain_agent.MODULE])
    assert p.real(brain_egress.DROPIN).is_file()
    apply.boot_state(p, run, [brain_agent.MODULE])
    assert ["systemctl", "daemon-reload"] in run.calls


# --- a model by name: the box resolves -------------------------------------------------------------------

class Box:
    """A root with the rendered files of a model by name, a name server and nft that say what a test tells them."""

    def __init__(self, root: Path):
        self.root, self.now, self.answer, self.asked, self.scripts, self.nft_rc = root, 1_000_000.0, [], [], [], 0
        self.ours = set()
        self.name("model.example.net", 443)
        f = root / "run/swirlgate/nftables.nft"
        f.write_text("")
        self.file = root / "run/swirlgate/brain/model.json"

    def name(self, host: str, port: int) -> None:
        f = self.root / "run/swirlgate/brain/model-name.json"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps({"host": host, "port": port}))

    def getaddrinfo(self, host, port, type=0):
        self.asked.append((host, port, type))
        if isinstance(self.answer, Exception):
            raise self.answer
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, type, 6, "", (a, port)) for a in self.answer]

    def nft(self, script):
        self.scripts.append(script)
        return subprocess.CompletedProcess(["nft"], self.nft_rc, "", "Error: no such set" if self.nft_rc else "")

    def resolve(self, **kw) -> int:
        return brain_egress.resolve(self.root, **{"getaddrinfo": self.getaddrinfo, "nft": self.nft, "clock": lambda: self.now,
                                                  "is_ours": lambda a: a in self.ours, **kw})

    def told(self) -> list[str]:
        return brain_egress.addresses(cfg_for(NAME), self.root, self.now)


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def test_the_answers_are_kept_and_fill_both_sets_in_one_transaction(box):
    box.answer = ["203.0.113.9", "2001:db8::9", "203.0.113.10", "203.0.113.9"]
    assert box.resolve() == 0
    assert box.asked == [("model.example.net", 443, socket.SOCK_STREAM)]
    assert box.scripts == ["flush set inet swirlgate agent_model_v4\nflush set inet swirlgate agent_model_v6\n"
                           "add element inet swirlgate agent_model_v4 { 203.0.113.9, 203.0.113.10 }\n"
                           "add element inet swirlgate agent_model_v6 { 2001:db8::9 }\n"]
    assert json.loads(box.file.read_text()) == {"host": "model.example.net", "port": 443, "addresses": {
        "203.0.113.9": box.now, "2001:db8::9": box.now, "203.0.113.10": box.now}}
    assert box.file.stat().st_mode & 0o777 == 0o640
    assert box.told() == ["203.0.113.9", "2001:db8::9", "203.0.113.10"]


def test_an_answer_no_other_machine_can_have_is_left_out(box, capsys):
    box.ours = {"192.0.2.1"}
    box.answer = ["127.0.0.1", "0.0.0.0", "169.254.1.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::1", "::", "fe80::1",
                  "fe80::1%eth0", "ff02::1", "::ffff:192.168.50.20", "nonsense", "192.0.2.1", "192.168.50.20", "fd12::5"]
    assert box.resolve() == 0
    assert box.told() == ["192.168.50.20", "fd12::5"]
    assert "14 address(es)" in capsys.readouterr().err


def test_only_this_boxs_own_addresses_are_its_own():
    assert brain_egress._is_ours("127.0.0.1")
    assert not brain_egress._is_ours("203.0.113.9") and not brain_egress._is_ours("2001:db8::9")


def test_one_answer_gives_at_most_sixteen_addresses_per_family(box):
    box.answer = [f"203.0.113.{i}" for i in range(1, 40)] + [f"2001:db8::{i:x}" for i in range(1, 40)]
    box.resolve()
    kept = json.loads(box.file.read_text())["addresses"]
    assert [a for a in kept if "." in a] == box.answer[:16] and len(kept) == 32 and len(box.told()) == 16


def test_an_address_stays_an_hour_after_it_was_last_answered(box):
    box.answer = ["203.0.113.1", "203.0.113.2"]
    box.resolve()
    box.now += 1800
    box.answer = ["203.0.113.2", "203.0.113.3"]
    box.resolve()
    assert box.told() == ["203.0.113.2", "203.0.113.3", "203.0.113.1"]          # the newest first
    box.now += 1801
    box.answer = ["203.0.113.3"]
    box.resolve()
    assert box.told() == ["203.0.113.3", "203.0.113.2"]
    assert "203.0.113.1" not in box.scripts[-1] and "{ 203.0.113.3, 203.0.113.2 }" in box.scripts[-1]


def test_a_lookup_that_fails_keeps_what_is_there_until_its_hour_is_over(box, capsys):
    box.answer = ["203.0.113.1"]
    box.resolve()
    box.answer = socket.gaierror(-3, "Temporary failure in name resolution")
    box.now += 3599
    assert box.resolve() == 0 and box.told() == ["203.0.113.1"] and "{ 203.0.113.1 }" in box.scripts[-1]
    box.now += 1
    assert box.resolve() == 0 and box.told() == [] and "add element" not in box.scripts[-1]
    assert "was not resolved" in capsys.readouterr().err


def test_a_lookup_that_hangs_is_given_up(box):
    gate = threading.Event()
    try:
        assert box.resolve(getaddrinfo=lambda *a, **k: gate.wait(30) and [], seconds=0.05) == 0
    finally:
        gate.set()
    assert box.told() == []


def test_the_answers_of_another_name_are_not_this_ones(box):
    box.answer = ["203.0.113.1"]
    box.resolve()
    box.name("other.example.net", 443)
    box.answer = OSError("down")
    box.resolve()
    assert json.loads(box.file.read_text()) == {"host": "other.example.net", "port": 443, "addresses": {}}
    assert box.told() == []


def test_a_name_that_changes_during_the_lookup_is_looked_up_instead(box):
    def slow(host, port, type=0):
        if host == "model.example.net":
            box.name("other.example.net", 8443)
            return [(2, type, 6, "", ("203.0.113.1", port))]
        return [(2, type, 6, "", ("203.0.113.2", port))]
    assert box.resolve(getaddrinfo=slow) == 0
    assert list(json.loads(box.file.read_text())["addresses"]) == ["203.0.113.2"]
    assert len(box.scripts) == 1 and "203.0.113.1 " not in box.scripts[0]


def test_a_link_in_place_of_the_answers_is_replaced_and_not_followed(box, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text(json.dumps({"host": "model.example.net", "port": 443, "addresses": {"203.0.113.66": box.now}}))
    before = elsewhere.read_text()
    box.file.symlink_to(elsewhere)
    assert box.told() == []
    box.answer = ["203.0.113.1"]
    box.resolve()
    assert elsewhere.read_text() == before and not box.file.is_symlink() and box.told() == ["203.0.113.1"]


def test_without_a_name_or_a_ruleset_nft_is_not_called(box):
    box.answer = ["203.0.113.1"]
    (box.root / "run/swirlgate/nftables.nft").unlink()              # no [[zone]]: swirlgate loads no ruleset
    assert box.resolve() == 0 and box.told() == ["203.0.113.1"]
    (box.root / "run/swirlgate/brain/model-name.json").unlink()
    assert box.resolve() == 0 and len(box.asked) == 1 and box.scripts == []
    assert brain_egress.current_script(box.root) == ""


def test_a_refusal_of_nft_fails_the_run(box, capsys):
    box.answer, box.nft_rc = ["203.0.113.1"], 1
    assert box.resolve() == 1 and "no such set" in capsys.readouterr().err


def test_replacing_the_ruleset_fills_the_sets_in_the_same_transaction(box):
    """An apply never leaves the agent without its model until the next lookup."""
    assert ("brain model", brain_egress.current_script) in egress._set_scripts()
    box.answer = ["203.0.113.1"]
    box.resolve()
    assert brain_egress.current_script(box.root, box.now) == box.scripts[-1]
    assert brain_egress.load(box.root, box.nft) == 0
    unit = (ROOT / "packaging/systemd/swirlgate-firewall.service").read_text()
    assert unit.index("nft -f") < unit.index("ExecStart=-/usr/bin/python3 -m swirlgate.brain_egress load")


# --- the package ---------------------------------------------------------------------------------------

def test_the_lookups_unit_has_one_capability_and_writes_one_directory():
    unit = (ROOT / "packaging/systemd/swirlgate-brain-model.service").read_text()
    for line in ("ConditionPathExists=/run/swirlgate/brain/model-name.json", "CapabilityBoundingSet=CAP_NET_ADMIN",
                 "ExecStart=/usr/bin/python3 -m swirlgate.brain_egress resolve", "NoNewPrivileges=yes", "ProtectSystem=strict",
                 "ReadWritePaths=/run/swirlgate/brain", "RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK",
                 "SystemCallFilter=~@privileged @resources", "MemoryMax=64M", "TimeoutStartSec=30", "Group=swirlgate"):
        assert line in unit.splitlines(), line
    postinst = (ROOT / "packaging/debian/postinst").read_text()
    assert len(re.findall(r"systemctl (?:enable|start) [^\n]*swirlgate-brain-model\.timer", postinst)) == 2


def test_the_agents_user_comes_with_the_firewall_and_outlives_the_agents_package():
    postinst = (ROOT / "packaging/debian/postinst").read_text()
    assert postinst.index("adduser --system --group --home /var/lib/swirlagent") < postinst.index("swirlgate-priv reactivate")
    agent = (ROOT / "packaging/agent/postrm").read_text()
    assert "deluser" not in agent and "delgroup" not in agent


def test_the_agents_uid_is_the_systems_answer(monkeypatch):
    monkeypatch.undo()
    monkeypatch.setattr(brain_egress.pwd, "getpwnam", lambda name: {"swirlagent": os.stat_result}[name] and
                        type("P", (), {"pw_uid": 123}))
    assert brain_egress.agent_uid() == 123

    def nobody(name):
        raise KeyError(name)
    monkeypatch.setattr(brain_egress.pwd, "getpwnam", nobody)
    assert brain_egress.agent_uid() is None
