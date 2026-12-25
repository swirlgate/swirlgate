"""Swirlgate doctor's brain-updates — each skip, ok and fail branch, with fake `ss` and `systemctl`."""
import subprocess
from pathlib import Path

import pytest

from swirlgate import config, doctor
from swirlgate.modules import brain_proxy
from tests.test_doctor import put

DIRECT = (Path(__file__).resolve().parent / "golden" / "brain" / "swirlgate.toml").read_text()
LINK = "198.51.100.1"
SS_OK = (f'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
         f'tcp LISTEN 0 256 {LINK}:3128 0.0.0.0:* users:(("squid",pid=7,fd=12))\n'
         'udp UNCONN 0 0 0.0.0.0:41234 0.0.0.0:* users:(("squid",pid=7,fd=9))\n')


def fake(state="active", ss=SS_OK, ss_rc=0):
    def run(argv):
        if argv[0] == "systemctl":
            return subprocess.CompletedProcess(argv, 0 if state == "active" else 3, state + "\n", "")
        if argv[0] == "ss":
            return subprocess.CompletedProcess(argv, ss_rc, ss, "")
        raise AssertionError(argv)
    return run


def box(root: Path, text: str = DIRECT, rendered: bool = True):
    put(root, doctor.CONFIG_FILE, text)
    cfg, errors = config.loads(text)
    assert errors == [], errors
    conf = brain_proxy.conf(cfg)
    if rendered and conf is not None:
        put(root, str(brain_proxy.PATH).lstrip("/"), conf)
    return root


def check(root, run=None, is_root=True):
    return doctor.check_brain_updates(root, run or fake(), is_root)


def test_skips_without_a_config_without_brain_and_on_lan(tmp_path):
    assert check(tmp_path).level == "skip"
    lan = DIRECT.replace('link = "direct"\nnetwork = "brain"\naddress = "198.51.100.2"',
                         'link = "lan"\nnetwork = "home"\naddress = "192.168.40.9"')
    nobrain = DIRECT.split("[brain]")[0]
    for text, words in ((nobrain, "no [brain]"), (lan, "own way out")):
        c = check(box(tmp_path, text))
        assert c.level == "skip" and words in c.detail, (c, words)


def test_updates_off_on_a_direct_link_is_a_warning_that_says_what_it_costs(tmp_path):
    """A skip would read as "not applicable", but with updates off the brain gets none at all."""
    off = DIRECT.replace('address = "198.51.100.2"\n', 'address = "198.51.100.2"\nupdates = false\n')
    c = check(box(tmp_path, off))
    assert c.level == "warn" and c.detail == ("[brain] updates = false: the brain gets no OS security updates and no new "
                                              "swirlagent through this box")
    assert "updates = true" in c.fix


def test_ok_says_how_many_hosts_and_nothing_else(tmp_path):
    c = check(box(tmp_path))
    assert c.level == "ok" and c.detail == ("the brain reaches 7 update hosts by plain HTTP and no HTTPS tunnel "
                                            "through this box, nothing else")
    https = DIRECT.replace('address = "198.51.100.2"\n', 'address = "198.51.100.2"\nupdate_https_hosts = ["apt.example.org"]\n')
    c = check(box(tmp_path, https))
    assert c.level == "ok" and "1 by HTTPS" in c.detail


def test_fails_without_squid_with_the_install_fix(tmp_path, squid):
    squid.on = False
    c = check(box(tmp_path))
    assert c.level == "fail" and "squid" in c.detail
    assert "Add-ons → Brain → Install the update proxy" in c.fix and "sudo swirlgate brain proxy-install" in c.fix


def test_fails_when_the_unit_is_not_active(tmp_path):
    c = check(box(tmp_path), fake(state="failed"))
    assert c.level == "fail" and "swirlgate-brain-proxy.service is failed" in c.detail


@pytest.mark.parametrize("line", [
    'tcp LISTEN 0 256 0.0.0.0:3128 0.0.0.0:* users:(("squid",pid=7,fd=12))',
    'tcp LISTEN 0 256 192.168.40.1:3128 0.0.0.0:* users:(("nc",pid=9,fd=3))',
    'tcp LISTEN 0 256 [::]:3128 [::]:* users:(("squid",pid=7,fd=13))',
    f'tcp LISTEN 0 256 {LINK}:8080 0.0.0.0:* users:(("squid",pid=7,fd=14))',
])
def test_fails_when_more_than_the_links_address_listens(tmp_path, line):
    c = check(box(tmp_path), fake(ss=SS_OK + line + "\n"))
    assert c.level == "fail" and "more than the link's address" in c.detail


def test_fails_when_nothing_listens_on_the_link(tmp_path):
    c = check(box(tmp_path), fake(ss='tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'))
    assert c.level == "fail" and f"nothing listens on {LINK}:3128" in c.detail


def test_the_https_list_is_part_of_the_fresh_render(tmp_path):
    """A file rendered before an https host was added (or by hand with one) is not what the config renders."""
    https = DIRECT.replace('address = "198.51.100.2"\n', 'address = "198.51.100.2"\nupdate_https_hosts = ["apt.example.org"]\n')
    root = box(tmp_path)                    # the file of the default config ...
    put(root, doctor.CONFIG_FILE, https)    # ... and a config that lists an https host
    c = check(root)
    assert c.level == "fail" and "not what the running config renders" in c.detail
    root = box(tmp_path, https)
    f = root / str(brain_proxy.PATH).lstrip("/")
    f.write_text(f.read_text().replace("update_https_hosts dstdomain -n apt.example.org",
                                       "update_https_hosts dstdomain -n apt.example.org evil.example.net"))
    assert check(root).level == "fail"


@pytest.mark.parametrize("mutate", ["missing", "edited"])
def test_fails_when_the_file_is_not_a_fresh_render(tmp_path, mutate):
    root = box(tmp_path, rendered=mutate != "missing")
    if mutate == "edited":
        f = root / str(brain_proxy.PATH).lstrip("/")
        f.write_text(f.read_text().replace("http_access deny all", "http_access allow all"))
    c = check(root)
    assert c.level == "fail" and "not what the running config renders" in c.detail


def test_ss_failing_is_a_warning(tmp_path):
    assert check(box(tmp_path), fake(ss_rc=1)).level == "warn"


def test_listen_accepts_the_proxy_and_its_dns_socket(tmp_path):
    c = doctor.check_listen(fake(ss=SS_OK), True, tmp_path)
    assert c.level == "ok", c


def test_registered_beside_brain_model():
    import inspect
    src = inspect.getsource(doctor.run_all)
    assert src.index("check_brain_model(root, run, is_root)") < src.index("check_brain_updates(root, run, is_root)")


# --- brain-link reads the live input chain -----------------------------------------------

def _chain(text: str = DIRECT) -> str:
    from swirlgate.modules import firewall
    from tests.golden_util import chain_body
    cfg, errors = config.loads(text)
    assert errors == []
    nft = firewall.MODULE.render(cfg)[Path("/run/swirlgate/nftables.nft")]
    return "table inet swirlgate {\n\tchain input {\n" + chain_body(nft, "input") + "\t}\n}\n"


def nft_run(stdout: str, rc: int = 0):
    def run(argv):
        assert argv == ["nft", "list", "chain", "inet", "swirlgate", "input"], argv
        return subprocess.CompletedProcess(argv, rc, stdout, "" if rc == 0 else "Error: No such file or directory")
    return run


def test_brain_link_ok_when_the_link_address_is_dropped_from_elsewhere(tmp_path):
    box(tmp_path)
    c = doctor.check_brain_link(tmp_path, nft_run(_chain()), is_root=True)
    assert c.level == "ok" and "198.51.100.1 answers only there" in c.detail


def test_brain_link_ok_with_a_quarantined_device(tmp_path):
    """The quarantine's DHCP-only accept precedes the brain block; it is not a hole."""
    text = DIRECT + '\n[[quarantine]]\nmac = "02:00:00:00:99:01"\nname = "camera"\n'
    box(tmp_path, text)
    assert "@quarantine udp dport 67 accept" in _chain(text)
    assert doctor.check_brain_link(tmp_path, nft_run(_chain(text)), is_root=True).level == "ok"


def test_brain_link_fails_without_the_drop(tmp_path):
    box(tmp_path)
    old = "\n".join(line for line in _chain().splitlines() if "brain link address" not in line)
    c = doctor.check_brain_link(tmp_path, nft_run(old), is_root=True)
    assert c.level == "fail" and "no drop for 198.51.100.1" in c.detail and "update proxy" in c.detail
    assert "apply the configuration again" in c.fix


def test_brain_link_fails_when_a_zone_comes_before_the_drop(tmp_path):
    box(tmp_path)
    lines = _chain().splitlines()
    at = next(i for i, line in enumerate(lines) if "brain link address" in line)
    lines.insert(at, '\t\tiifname "br-srv" jump input_srv')
    c = doctor.check_brain_link(tmp_path, nft_run("\n".join(lines)), is_root=True)
    assert c.level == "fail" and "jump input_srv" in c.detail
    lines[at] = '\t\tip daddr 198.51.100.1 tcp dport 3128 accept'
    assert doctor.check_brain_link(tmp_path, nft_run("\n".join(lines)), is_root=True).level == "fail"


def test_brain_link_without_root_or_nft_says_what_it_can(tmp_path):
    box(tmp_path)
    assert doctor.check_brain_link(tmp_path, nft_run(""), is_root=False).level == "ok"
    assert doctor.check_brain_link(tmp_path).level == "ok"
    c = doctor.check_brain_link(tmp_path, nft_run("", rc=1), is_root=True)
    assert c.level == "fail" and "nft could not list" in c.detail


# --- listed names that resolve inside ------------------------------------

REGISTRY = DIRECT.replace('address = "198.51.100.2"\n', 'address = "198.51.100.2"\n'
                          'update_https_hosts = ["reg.example.org"]\n')
OPTED = REGISTRY.replace('update_https_hosts = ["reg.example.org"]\n',
                         'update_https_hosts = ["reg.example.org"]\nupdate_inside_hosts = ["reg.example.org"]\n')


def resolving(monkeypatch, table):
    monkeypatch.setattr(brain_proxy, "resolve_v4", lambda host: table.get(host, []))


def test_a_listed_name_resolving_inside_without_the_opt_in_is_named_with_the_fix(tmp_path, monkeypatch):
    """A listed registry that resolves inside the network is refused until it is opted in; the warning says how."""
    resolving(monkeypatch, {"reg.example.org": ["192.168.40.20"], "deb.debian.org": ["1.1.1.1"]})
    c = check(box(tmp_path, REGISTRY))
    assert c.level == "warn" and c.detail == ("refused by the proxy: reg.example.org resolves inside your network "
                                              "(192.168.40.20) and is not in [brain] update_inside_hosts")
    assert "update_inside_hosts" in c.fix and "reverse proxy shared with other services" in c.fix


def test_an_opted_in_name_is_ok_and_still_named(tmp_path, monkeypatch):
    resolving(monkeypatch, {"reg.example.org": ["192.168.40.20"]})
    c = check(box(tmp_path, OPTED))
    assert c.level == "ok" and ("inside your network by your choice: reg.example.org (192.168.40.20, HTTPS): the brain "
                                "can reach that host by that name") in c.detail


def test_an_opt_in_that_resolves_to_this_box_is_still_refused(tmp_path, monkeypatch):
    for addr in ("192.168.40.1", "127.0.0.1", "0.0.0.0", "169.254.1.1"):
        resolving(monkeypatch, {"reg.example.org": [addr]})
        c = check(box(tmp_path, OPTED))
        assert c.level == "warn" and (f"reg.example.org resolves to this box, loopback or link-local ({addr}): refused "
                                      "even opted in") in c.detail, addr


def test_names_that_resolve_outside_or_not_at_all_change_nothing(tmp_path, monkeypatch):
    resolving(monkeypatch, {"reg.example.org": ["1.1.1.1"]})
    assert check(box(tmp_path, REGISTRY)).level == "ok"
    resolving(monkeypatch, {})
    assert check(box(tmp_path, REGISTRY)).detail.endswith("through this box, nothing else")
