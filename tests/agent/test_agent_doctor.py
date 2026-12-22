"""`swirlagent doctor` — each check ok and not ok from faked command output, `--json`, the exit codes.

Every command the doctor runs goes through `doctor.run`, and every look at the firewall through
`doctor.open_channel` and `doctor.peek`; the tests put fakes in their place. The doctor never calls the model. Nothing here
runs a real command or connects anywhere. Addresses are from the documentation ranges."""
import json
import os
import subprocess

import pytest

from agent_fakes import FAKE_TOKEN, FakeTerminal, FakeTools
from swirlagent import channel, cli, doctor, paths

FW = "192.0.2.1"
PIN = "ab" * 32
NOW = 1_800_000_000

SHOW_OK = "\n".join([
    "ActiveState=active", "IPAddressDeny=0.0.0.0/0 ::/0", f"IPAddressAllow={FW}/32 127.0.0.0/8",
    "User=swirlagent", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
    "PrivateDevices=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectControlGroups=yes",
    "RestrictSUIDSGID=yes", "LockPersonality=yes", "MemoryDenyWriteExecute=yes", "CapabilityBoundingSet="])

SS_OK = "\n".join([
    'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=600,fd=3))',
    'tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=600,fd=4))',
    'tcp LISTEN 0 512 127.0.0.1:8081 0.0.0.0:* users:(("strata-server",pid=900,fd=7))',
    'udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=500,fd=14))',
    'udp UNCONN 0 0 0.0.0.0:68 0.0.0.0:* users:(("dhclient",pid=550,fd=6))',
])

ADDR_DIRECT = [
    {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"}]},
    {"ifname": "enp1s0", "addr_info": [{"family": "inet", "local": "192.0.2.2", "prefixlen": 30, "scope": "global"},
                                       {"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"}]},
    {"ifname": "wlan0", "addr_info": []},
]
ROUTE_GET = [{"dst": FW, "dev": "enp1s0", "prefsrc": "192.0.2.2"}]
DEFAULT_OK = [{"dst": "default", "gateway": FW, "dev": "enp1s0"}]

SSHD_OK = "port 22\npasswordauthentication no\nkbdinteractiveauthentication no\npermitemptypasswords no\npermitrootlogin no\n"


class Commands:
    """doctor.run's stand-in: the first prefix of `answers` that starts the argv decides (rc, stdout)."""

    def __init__(self, **over):
        self.answers = {
            "systemctl show": (0, SHOW_OK),
            "ss -H -lntup": (0, SS_OK),
            "ip -j addr show": (0, json.dumps(ADDR_DIRECT)),
            "ip -j route get": (0, json.dumps(ROUTE_GET)),
            "ip -j route show default": (0, json.dumps(DEFAULT_OK)),
            "sshd -T": (0, SSHD_OK),
            "apt-config dump": (0, 'APT::Periodic::Unattended-Upgrade "1";\n'),
            "findmnt": (0, "/dev/mapper/root\n"),
            "lsblk": (0, "crypt\npart\ndisk\n"),
        }
        self.answers.update({k.replace("_", " "): v for k, v in over.items()})
        self.calls = []

    def __call__(self, argv):
        self.calls.append(argv)
        line = " ".join(argv)
        for prefix, answer in self.answers.items():
            if line.startswith(prefix):
                if isinstance(answer, Exception):
                    raise answer
                rc, out = answer
                return subprocess.CompletedProcess(argv, rc, out, "")
        raise FileNotFoundError(argv[0])


class Firewall(FakeTools):
    """The channel: heartbeat and brain_config, as the firewall answers them."""

    def __init__(self, model=None, time_="2027-01-15T08:00:00Z", down=None, **extra):
        results = {"heartbeat": {"mode": "management", "time": time_, "state": "online"},
                   "brain_config": {"model": model, "fallback": "act", "poll": {}}}
        results.update(extra)
        super().__init__(results, down=down)


@pytest.fixture
def box(tmp_path, monkeypatch):
    """A paired box (files with the modes the install writes, as owner() reports them), healthy commands, a firewall
    that answers, the clock at the firewall's time, a fake / with sshd, unattended-upgrades and no sudo rule."""
    for var, name in (("SWIRLAGENT_ETC", "etc"), ("SWIRLAGENT_STATE", "state"), ("SWIRLAGENT_UNIT_DROPIN", "dropin")):
        (tmp_path / name).mkdir()
        monkeypatch.setenv(var, str(tmp_path / name))
    (tmp_path / "etc/pairing.json").write_text(json.dumps({"url": f"https://{FW}:8443", "key_pin": PIN,
                                                           "name": "brain-example"}))
    (tmp_path / "etc/token").write_text(FAKE_TOKEN + "\n")
    (tmp_path / "dropin/10-addresses.conf").write_text(f"[Service]\nIPAddressAllow={FW}\n")
    modes = {"pairing.json": ("root", "swirlagent", 0o640), "token": ("swirlagent", "swirlagent", 0o400)}
    monkeypatch.setattr(doctor, "owner", lambda p: modes[p.name])
    root = tmp_path / "root"
    for f in ("usr/sbin/sshd", "usr/bin/unattended-upgrade", "etc/sudoers"):
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        (root / f).write_text("")
    (root / "etc/sudoers").write_text("root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n")
    (root / "etc/sudoers.d").mkdir()
    security_index(root, "deb.debian.org_debian-security_dists_trixie-security_InRelease", FW_TIME - 3600)
    cmds = Commands()
    monkeypatch.setattr(doctor, "run", cmds)
    fw = Firewall(model={"api": "openai", "url": "http://127.0.0.1:8081/v1", "model": "m", "key": None})
    monkeypatch.setattr(doctor, "open_channel", lambda pairing: fw)
    monkeypatch.setattr(doctor, "peek", lambda url: (PIN, FW))
    monkeypatch.setattr(doctor, "proxy_refusal", lambda site, scheme, pairing: None)   # no proxy to ask in a test
    agent_saw(tmp_path, True, "127.0.0.1")
    # swirlagent came from a package source (what the package's postinst writes)
    from swirlagent import selfupgrade
    paths.apt_origin_file().parent.mkdir(parents=True, exist_ok=True)
    paths.apt_origin_file().write_text(selfupgrade.render("origin=reg,codename=trixie,site=reg.example.org"))
    return {"root": root, "cmds": cmds, "fw": fw, "modes": modes, "dir": tmp_path, "mp": monkeypatch}


FW_TIME = NOW             # 2027-01-15T08:00:00Z, the fake firewall's heartbeat time (the tests' "now")


def security_index(root, name, mtime):
    """A file in apt's lists with the archive's Last-Modified as its mtime, as apt leaves it."""
    f = root / "var/lib/apt/lists" / name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("Origin: Example\n")
    os.utime(f, (mtime, mtime))
    return f


def agent_saw(box_dir, model_ok, entry):
    """What the sandboxed daemon leaves: its last probe in state.json, its allow-list word in allow-request."""
    state = {"last_ok": NOW, "mode": "management"}
    if model_ok is not None:
        state["model_ok"] = model_ok
    (box_dir / "state/state.json").write_text(json.dumps(state))
    req = box_dir / "state/allow-request"
    req.unlink(missing_ok=True)
    if entry is not None:
        req.write_text(entry + "\n")


def checks(box, now=None):
    return {c.name: c for c in doctor.run_all(box["root"], now=now if now is not None else
                                              doctor._firewall_time(box["fw"].results["heartbeat"]))}


def test_a_healthy_brain_is_ok_everywhere_in_the_order_of_the_table(box):
    out = doctor.run_all(box["root"], now=doctor._firewall_time(box["fw"].results["heartbeat"]))
    assert [c.name for c in out] == ["pairing", "channel", "unit", "listen", "routes", "ssh", "sudo", "updates",
                                     "agent-updates", "disk", "model", "clock"]
    assert {c.name: c.level for c in out} == {c.name: "ok" for c in out}, [c for c in out if c.level != "ok"]
    assert doctor.exit_code(out) == 0


# --- pairing ---------------------------------------------------------------------------------------------

def test_pairing_not_paired_fails_and_the_checks_that_need_it_skip(box):
    (box["dir"] / "etc/pairing.json").unlink()
    c = checks(box)
    assert c["pairing"].level == "fail" and "swirlagent pair" in c["pairing"].fix
    assert c["channel"].level == c["routes"].level == c["clock"].level == "skip"
    assert box["fw"].calls == []


def test_pairing_a_token_file_with_the_wrong_mode_fails(box):
    box["modes"]["token"] = ("swirlagent", "swirlagent", 0o644)
    c = checks(box)["pairing"]
    assert c.level == "fail" and "token is swirlagent:swirlagent 0644 (want swirlagent:swirlagent 0400)" in c.detail


def test_pairing_a_pairing_file_owned_by_someone_else_fails(box):
    box["modes"]["pairing.json"] = ("swirlagent", "swirlagent", 0o640)
    assert checks(box)["pairing"].level == "fail"


def test_pairing_a_missing_allow_list_fails(box):
    (box["dir"] / "dropin/10-addresses.conf").unlink()
    c = checks(box)["pairing"]
    assert c.level == "fail" and "allow-list" in c.detail


def test_pairing_a_key_that_is_not_the_pinned_one_fails(box):
    box["mp"].setattr(doctor, "peek", lambda url: ("cd" * 32, FW))
    c = checks(box)["pairing"]
    assert c.level == "fail" and "not the pinned one" in c.detail and "pair again" in c.fix


def test_pairing_a_firewall_that_cannot_be_reached_to_compare_is_a_warning(box):
    def down(url):
        raise channel.ChannelDown("cannot connect to 192.0.2.1:8443: TimeoutError")
    box["mp"].setattr(doctor, "peek", down)
    assert checks(box)["pairing"].level == "warn"


def test_pairing_an_old_certificate_pin_is_a_warning(box):
    (box["dir"] / "etc/pairing.json").write_text(json.dumps({"url": f"https://{FW}:8443", "fingerprint": PIN,
                                                             "name": "brain-example"}))
    assert checks(box)["pairing"].level == "warn"


# --- channel and clock -----------------------------------------------------------------------------------

def test_channel_a_heartbeat_is_sent_and_says_the_firewalls_state(box):
    c = checks(box)["channel"]
    assert c.level == "ok" and "online" in c.detail
    assert box["fw"].calls[0][0] == "heartbeat" and "agent_version" in box["fw"].calls[0][1]


def test_channel_down_fails_and_the_clock_skips(box):
    box["fw"].down = channel.ChannelDown("cannot connect to 192.0.2.1:8443: ConnectionRefusedError")
    c = checks(box)
    assert c["channel"].level == "fail" and "ConnectionRefusedError" in c["channel"].detail
    assert c["clock"].level == "skip"


def test_channel_a_refused_heartbeat_fails(box):
    box["fw"].results["heartbeat"] = channel.ToolRefused("no brain is paired")
    assert checks(box, now=NOW)["channel"].level == "fail"


def test_clock_within_sixty_seconds_is_ok_and_beyond_it_a_warning(box):
    fw_time = doctor._firewall_time(box["fw"].results["heartbeat"])
    assert checks(box, now=fw_time + 59)["clock"].level == "ok"
    late = checks(box, now=fw_time - 61)["clock"]
    assert late.level == "warn" and "61 s behind" in late.detail and "timedatectl" in late.fix


def test_clock_a_heartbeat_without_time_skips(box):
    del box["fw"].results["heartbeat"]["time"]
    assert checks(box, now=NOW)["clock"].level == "skip"


# --- the unit --------------------------------------------------------------------------------------------

def test_unit_asks_systemctl_show_for_the_sandbox_and_the_allow_list(box):
    checks(box)
    show = next(a for a in box["cmds"].calls if a[:2] == ["systemctl", "show"])
    assert show[2] == "swirlagent.service" and "IPAddressAllow" in show[-1] and "NoNewPrivileges" in show[-1]


def test_unit_not_active_fails(box):
    box["cmds"].answers["systemctl show"] = (0, SHOW_OK.replace("ActiveState=active", "ActiveState=failed"))
    c = checks(box)["unit"]
    assert c.level == "fail" and "failed" in c.detail


@pytest.mark.parametrize("old,new,named", [
    ("NoNewPrivileges=yes", "NoNewPrivileges=no", "NoNewPrivileges=no"),
    ("User=swirlagent", "User=root", "User=root"),
    ("CapabilityBoundingSet=", "CapabilityBoundingSet=cap_net_admin", "CapabilityBoundingSet=cap_net_admin"),
    ("IPAddressDeny=0.0.0.0/0 ::/0", "IPAddressDeny=", "IPAddressDeny=(empty)"),
    (f"IPAddressAllow={FW}/32 127.0.0.0/8", "IPAddressAllow=", "no IPAddressAllow")])
def test_unit_a_sandbox_directive_or_the_allow_list_taken_away_fails(box, old, new, named):
    box["cmds"].answers["systemctl show"] = (0, SHOW_OK.replace(old, new))
    c = checks(box)["unit"]
    assert c.level == "fail" and named in c.detail


# --- listen ----------------------------------------------------------------------------------------------

def test_listen_a_model_server_on_all_addresses_warns_names_the_socket_and_says_bind_it_to_loopback(box):
    box["cmds"].answers["ss -H -lntup"] = (0, SS_OK + '\ntcp LISTEN 0 4096 *:11434 *:* users:(("ollama",pid=901,fd=3))')
    c = checks(box)["listen"]
    assert c.level == "warn" and "tcp *:11434 ollama" in c.detail
    assert "model server" in c.fix and "127.0.0.1" in c.fix


def test_listen_a_service_on_one_lan_address_warns_without_the_model_server_words(box):
    box["cmds"].answers["ss -H -lntup"] = (0, SS_OK + '\ntcp LISTEN 0 5 192.0.2.2:9090 0.0.0.0:* users:(("prometheus",pid=7,fd=3))')
    c = checks(box)["listen"]
    assert c.level == "warn" and "192.0.2.2:9090 prometheus" in c.detail and "model server" not in c.fix


LLMNR = 'udp UNCONN 0 0 *:5355 *:* users:(("systemd-resolve",pid=300,fd=12))'


def test_listen_the_llmnr_port_of_systemd_resolved_gets_its_own_hint_and_stays_a_warning(box):
    box["cmds"].answers["ss -H -lntup"] = (0, SS_OK + "\n" + LLMNR)
    c = checks(box)["listen"]
    assert c.level == "warn" and "udp *:5355 systemd-resolve" in c.detail
    assert "LLMNR=no" in c.fix and "resolved.conf" in c.fix
    assert "model server" not in c.fix and "127.0.0.1" not in c.fix


def test_listen_llmnr_beside_a_model_server_keeps_both_hints_and_binds_once(box):
    box["cmds"].answers["ss -H -lntup"] = (0, SS_OK + "\n" + LLMNR + '\ntcp LISTEN 0 4096 *:11434 *:* users:(("ollama",pid=901,fd=3))')
    c = checks(box)["listen"]
    assert "LLMNR=no" in c.fix and "model server" in c.fix and c.fix.count("127.0.0.1") == 1


def test_listen_ss_failing_is_a_warning(box):
    box["cmds"].answers["ss -H -lntup"] = (1, "")
    assert checks(box)["listen"].level == "warn"


def test_parse_ss_reads_the_process_and_loopback_forms():
    rows = doctor.parse_ss(SS_OK)
    assert ("tcp", "[::]", 22, "sshd") in rows and ("udp", "127.0.0.53%lo", 53, "systemd-resolve") in rows
    assert doctor.is_loopback("[::1]") and doctor.is_loopback("127.0.0.53%lo") and not doctor.is_loopback("*")


# --- routes ----------------------------------------------------------------------------------------------

def test_routes_a_default_route_past_the_firewall_warns(box):
    box["cmds"].answers["ip -j route show default"] = (0, json.dumps([{"dst": "default", "gateway": "198.51.100.1",
                                                                       "dev": "wlan0"}]))
    c = checks(box)["routes"]
    assert c.level == "warn" and "another way out" in c.detail and "198.51.100.1" in c.detail


def test_routes_another_interface_with_an_address_warns(box):
    addrs = json.loads(json.dumps(ADDR_DIRECT))
    addrs[2]["addr_info"] = [{"family": "inet", "local": "198.51.100.7", "prefixlen": 24, "scope": "global"}]
    box["cmds"].answers["ip -j addr show"] = (0, json.dumps(addrs))
    c = checks(box)["routes"]
    assert c.level == "warn" and "wlan0 198.51.100.7" in c.detail


def test_routes_the_fix_names_only_what_is_still_wrong(box):
    """With the default already via the firewall the fix does not ask for it."""
    addrs = json.loads(json.dumps(ADDR_DIRECT))
    addrs[2]["addr_info"] = [{"family": "inet", "local": "198.51.100.7", "prefixlen": 24, "scope": "global"}]
    box["cmds"].answers["ip -j addr show"] = (0, json.dumps(addrs))
    c = checks(box)["routes"]
    assert c.fix == "take the address off every other interface (unplug Wi-Fi and spare ports)"
    box["cmds"].answers["ip -j route show default"] = (0, json.dumps([{"dst": "default", "gateway": "198.51.100.1",
                                                                       "dev": "wlan0"}]))
    c = checks(box)["routes"]
    assert c.fix.startswith("take the address off every other interface (unplug Wi-Fi and spare ports) and route "
                            f"through the firewall: default via {FW} dev enp1s0, and make it persistent")
    assert c.detail.startswith("this box has another way out: the default route is 198.51.100.1")
    box["cmds"].answers["ip -j addr show"] = (0, json.dumps(ADDR_DIRECT))
    assert checks(box)["routes"].fix.startswith(f"route through the firewall: default via {FW} dev enp1s0, and make it "
                                                "persistent")


def test_routes_on_a_shared_network_skips(box):
    addrs = json.loads(json.dumps(ADDR_DIRECT))
    addrs[1]["addr_info"][0]["prefixlen"] = 24
    box["cmds"].answers["ip -j addr show"] = (0, json.dumps(addrs))
    assert checks(box)["routes"].level == "skip"


def test_routes_ip_failing_is_a_warning(box):
    box["cmds"].answers["ip -j addr show"] = (1, "")
    assert checks(box)["routes"].level == "warn"


# --- ssh, sudo, updates, disk ----------------------------------------------------------------------------

def test_ssh_without_a_server_is_ok(box):
    (box["root"] / "usr/sbin/sshd").unlink()
    assert checks(box)["ssh"].level == "ok"


@pytest.mark.parametrize("line", ["passwordauthentication yes", "permitrootlogin prohibit-password"])
def test_ssh_passwords_or_root_login_warn(box, line):
    key = line.split()[0]
    box["cmds"].answers["sshd -T"] = (0, "\n".join(x for x in SSHD_OK.splitlines() if not x.startswith(key)) + "\n" + line)
    c = checks(box)["ssh"]
    assert c.level == "warn" and line in c.detail


def test_ssh_a_config_that_does_not_parse_warns(box):
    box["cmds"].answers["sshd -T"] = (255, "")
    assert checks(box)["ssh"].level == "warn"


def test_sudo_a_nopasswd_rule_warns_and_names_the_file(box):
    (box["root"] / "etc/sudoers.d/90-admin").write_text("admin ALL=(ALL) NOPASSWD: ALL\n")
    (box["root"] / "etc/sudoers.d/ignored.conf").write_text("x ALL=(ALL) NOPASSWD: ALL\n")   # sudo skips dotted names
    c = checks(box)["sudo"]
    assert c.level == "warn" and c.detail == "passwordless sudo: 90-admin: admin"


def test_updates_not_installed_or_turned_off_warn(box):
    box["cmds"].answers["apt-config dump"] = (0, 'APT::Periodic::Unattended-Upgrade "0";\n')
    assert checks(box)["updates"].level == "warn"
    (box["root"] / "usr/bin/unattended-upgrade").unlink()
    c = checks(box)["updates"]
    assert c.level == "warn" and "not installed" in c.detail


def test_updates_the_newest_security_index_decides(box):
    """Installed and on is not enough; apt must have heard from a security archive lately."""
    lists = box["root"] / "var/lib/apt/lists"
    old = FW_TIME - 20 * 86400
    os.utime(lists / "deb.debian.org_debian-security_dists_trixie-security_InRelease", (old, old))
    security_index(box["root"], "deb.debian.org_debian_dists_trixie-updates_InRelease", FW_TIME)   # not a security pocket
    c = checks(box)["updates"]
    assert c.level == "warn" and c.detail.startswith("configured, but no package source has answered for 20 days")
    assert "direct link" in c.fix and "mirror" in c.fix
    # another security source that answered (Ubuntu's naming, any mirror) is enough
    security_index(box["root"], "ports.ubuntu.com_ubuntu-ports_dists_noble-security_InRelease", FW_TIME - 6 * 86400)
    assert checks(box)["updates"].level == "ok"


def test_updates_fourteen_days_is_still_ok_and_a_file_from_the_future_counts_as_fresh(box):
    f = box["root"] / "var/lib/apt/lists/deb.debian.org_debian-security_dists_trixie-security_InRelease"
    for mtime, level in ((FW_TIME - 14 * 86400 - 3600, "ok"), (FW_TIME - 15 * 86400, "warn"), (FW_TIME + 86400, "ok")):
        os.utime(f, (mtime, mtime))
        assert checks(box)["updates"].level == level, mtime


def test_updates_no_security_index_at_all_warns(box):
    lists = box["root"] / "var/lib/apt/lists"
    (lists / "deb.debian.org_debian-security_dists_trixie-security_InRelease").unlink()
    security_index(box["root"], "deb.debian.org_debian_dists_trixie_InRelease", FW_TIME)
    security_index(box["root"], "security.example.org_dists_trixie_Release.gpg", FW_TIME)
    c = checks(box)["updates"]
    assert c.level == "warn" and "no index of a security archive" in c.detail
    lists.rename(lists.with_name("gone"))
    assert checks(box)["updates"].level == "warn"


def test_updates_not_installed_warns_before_looking_at_the_lists(box):
    (box["root"] / "usr/bin/unattended-upgrade").unlink()
    (box["root"] / "var/lib/apt/lists/deb.debian.org_debian-security_dists_trixie-security_InRelease").unlink()
    assert "not installed" in checks(box)["updates"].detail


def test_disk_not_encrypted_warns_about_the_token(box):
    box["cmds"].answers["lsblk"] = (0, "part\ndisk\n")
    c = checks(box)["disk"]
    assert c.level == "warn" and "pairing token" in c.detail


def test_disk_reads_the_device_under_a_btrfs_subvolume(box):
    box["cmds"].answers["findmnt"] = (0, "/dev/mapper/root[/@rootfs]\n")
    assert checks(box)["disk"].level == "ok"
    lsblk = next(a for a in box["cmds"].calls if a[0] == "lsblk")
    assert lsblk[-1] == "/dev/mapper/root"


def test_disk_an_unknown_root_skips(box):
    box["cmds"].answers["findmnt"] = (0, "overlay\n")
    assert checks(box)["disk"].level == "skip"


# --- model -----------------------------------------------------------------------------------------------
# The root doctor never calls the model (its URL is the firewall's choice, and root is outside the unit's
# allow-list): it reads what the sandboxed agent last saw.

def test_model_the_doctor_makes_no_model_request_and_no_brain_config_call(box, monkeypatch):
    import urllib.request
    import http.client

    def forbidden(*a, **k):
        raise AssertionError("the doctor opened a connection")
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(http.client.HTTPConnection, "connect", forbidden)
    c = checks(box)["model"]
    assert c.level == "ok"
    assert [tool for tool, _ in box["fw"].calls] == ["heartbeat"]        # the pinned firewall's heartbeat, nothing else
    assert not hasattr(doctor, "probe_model")


@pytest.mark.parametrize("entry,level,words", [
    ("127.0.0.1", "ok", "nothing leaves this box"),
    ("localhost", "ok", "nothing leaves this box"),
    ("192.168.40.20", "ok", "stays on your network"),
    ("203.0.113.9", "warn", "outside your network: what the brain is shown goes there"),
    ("any", "warn", "outside your network")])
def test_model_where_it_is_comes_from_the_agents_allow_list_word_in_the_firewalls_words(box, entry, level, words):
    agent_saw(box["dir"], True, entry)
    c = checks(box)["model"]
    assert c.level == level and words in c.detail
    if level == "warn":
        assert "devices, dns and traffic" in c.fix


def test_model_a_recorded_model_ok_false_warns(box):
    agent_saw(box["dir"], False, "127.0.0.1")
    (box["dir"] / "dropin/10-addresses.conf").write_text(f"[Service]\nIPAddressAllow={FW}\nIPAddressAllow=127.0.0.1\n")
    c = checks(box)["model"]
    assert c.level == "warn" and "did not answer the agent's last probe" in c.detail and "start the model" in c.fix


def test_model_unreachable_because_the_allow_list_lacks_it_says_so(box):
    """When the drop-in holds only the firewall (as after a re-pair), the doctor says the allow-list lacks the model, not that the model server is down."""
    agent_saw(box["dir"], False, "127.0.0.1")                     # the fixture's drop-in: the firewall only
    c = checks(box)["model"]
    assert c.level == "warn" and "may not reach its model" in c.detail and "allow-list" in c.detail
    assert "systemctl restart swirlagent" in c.fix and "start the model server" not in c.fix
    (box["dir"] / "dropin/10-addresses.conf").write_text("[Service]\nIPAddressAllow=any\n")
    assert "did not answer the agent's last probe" in checks(box)["model"].detail


def test_model_answers_but_does_not_list_the_configured_name(box):
    """The endpoint answers and lists models, but not the one configured: a warning, not a dead model."""
    agent_saw(box["dir"], True, "127.0.0.1")
    st = json.loads((box["dir"] / "state/state.json").read_text())
    (box["dir"] / "state/state.json").write_text(json.dumps({**st, "model_unlisted": "qwen-x"}))
    c = checks(box)["model"]
    assert c.level == "warn" and "answers, but does not list qwen-x" in c.detail
    assert "outside your network" not in c.detail


def test_model_unlisted_and_outside_the_network_says_both(box):
    """The unlisted note must not hide that the model is outside your network."""
    agent_saw(box["dir"], True, "198.51.100.4")
    st = json.loads((box["dir"] / "state/state.json").read_text())
    (box["dir"] / "state/state.json").write_text(json.dumps({**st, "model_unlisted": "qwen-x"}))
    c = checks(box)["model"]
    assert c.level == "warn" and "does not list qwen-x" in c.detail and "outside your network" in c.detail


def test_model_no_record_skips(box):
    agent_saw(box["dir"], None, "127.0.0.1")
    assert checks(box)["model"].level == "skip"
    (box["dir"] / "state/state.json").unlink()
    assert checks(box)["model"].level == "skip"


# The way to the model: `ip route get <model address>` against the route to the firewall (the link's interface).

def model_goes(box, address, dev, **extra):
    """`ip route get <address>` answers `dev`; every other lookup stays as the fixture has it."""
    old = {k: v for k, v in box["cmds"].answers.items() if k != f"ip -j route get {address}"}
    box["cmds"].answers = {f"ip -j route get {address}": (0, json.dumps([{"dst": address, "dev": dev, **extra}])), **old}


def test_model_on_the_link_is_ok_and_says_which_interface_it_went_over(box):
    agent_saw(box["dir"], True, "192.168.40.20")
    model_goes(box, "192.168.40.20", "enp1s0")
    c = checks(box)["model"]
    assert c.level == "ok" and "stays on your network" in c.detail and c.detail.endswith("(reached via enp1s0)")


def test_model_over_a_second_interface_is_not_ok_and_points_at_routes(box):
    """The agent's own probe answered, but the kernel sends it round the firewall: routes warns about the second
    card's address, the model line warns with it and keeps the probe's result in its text."""
    addrs = json.loads(json.dumps(ADDR_DIRECT))
    addrs[2]["addr_info"] = [{"family": "inet", "local": "198.51.100.7", "prefixlen": 24, "scope": "global"}]
    box["cmds"].answers["ip -j addr show"] = (0, json.dumps(addrs))
    agent_saw(box["dir"], True, "198.51.100.20")
    model_goes(box, "198.51.100.20", "wlan0")
    out = checks(box)
    assert out["routes"].level == "warn"
    c = out["model"]
    assert c.level == "warn" and "over wlan0, round the firewall: see routes" in c.detail
    assert "the model answers" in c.detail and "fix what `routes` names" in c.fix


def test_model_and_routes_both_fail_when_the_default_route_that_wins_leaves_round_the_firewall(box):
    box["cmds"].answers["ip -j route show default"] = (0, json.dumps(DEFAULT_OK + [
        {"dst": "default", "gateway": "198.51.100.1", "dev": "wlan0"}]))
    box["cmds"].answers = {"ip -j route get 203.0.113.1": (0, json.dumps([
        {"dst": "203.0.113.1", "gateway": "198.51.100.1", "dev": "wlan0"}])), **box["cmds"].answers}
    agent_saw(box["dir"], True, "192.168.40.20")
    model_goes(box, "192.168.40.20", "wlan0")
    out = checks(box)
    assert out["routes"].level == "fail" and out["model"].level == "fail"
    assert "over wlan0, round the firewall" in out["model"].detail


def test_model_over_a_second_interface_stays_a_warning_when_it_was_already_one_and_names_both(box):
    agent_saw(box["dir"], False, "192.168.40.20")
    (box["dir"] / "dropin/10-addresses.conf").write_text(f"[Service]\nIPAddressAllow={FW}\nIPAddressAllow=192.168.40.20\n")
    model_goes(box, "192.168.40.20", "wlan0")
    c = checks(box)["model"]
    assert c.level == "warn" and "did not answer the agent's last probe" in c.detail and "over wlan0" in c.detail


@pytest.mark.parametrize("entry", ["127.0.0.1", "localhost", "::1"])
def test_model_on_this_box_has_no_path_to_judge(box, entry):
    agent_saw(box["dir"], True, entry)
    model_goes(box, "192.168.40.20", "wlan0")                       # would be wrong for any other address
    c = checks(box)["model"]
    assert c.level == "ok" and "reached via" not in c.detail and "path" not in c.detail


def test_model_at_one_of_this_boxs_own_addresses_has_no_path_to_judge(box):
    agent_saw(box["dir"], True, "192.0.2.2")
    model_goes(box, "192.0.2.2", "lo", type="local")
    c = checks(box)["model"]
    assert "reached via" not in c.detail and "round the firewall" not in c.detail and "path" not in c.detail


def test_model_route_lookup_failing_keeps_the_rating_and_says_the_path_was_not_checked(box):
    agent_saw(box["dir"], True, "192.168.40.20")
    box["cmds"].answers["ip -j route get"] = (1, "")
    c = checks(box)["model"]
    assert c.level == "ok" and "path not checked: ip could not show the route" in c.detail
    box["cmds"].answers["ip -j route get"] = (0, "not json")
    assert checks(box)["model"].level == "ok"
    del box["cmds"].answers["ip -j route get"]                   # no `ip` at all
    c = checks(box)["model"]
    assert c.level == "ok" and "path not checked" in c.detail


def test_model_on_a_shared_network_names_the_interface_without_judging_it(box):
    addrs = json.loads(json.dumps(ADDR_DIRECT))
    addrs[1]["addr_info"][0]["prefixlen"] = 24
    box["cmds"].answers["ip -j addr show"] = (0, json.dumps(addrs))
    agent_saw(box["dir"], True, "192.168.40.20")
    model_goes(box, "192.168.40.20", "wlan0")
    c = checks(box)["model"]
    assert c.level == "ok" and c.detail.endswith("(reached via wlan0)")


def with_host(box, entry, host):
    agent_saw(box["dir"], True, entry)
    st = json.loads((box["dir"] / "state/state.json").read_text())
    (box["dir"] / "state/state.json").write_text(json.dumps({**st, "model_host": host}))


def test_model_by_name_is_resolved_and_the_address_judged(box, monkeypatch):
    with_host(box, "any", "model.example.org")
    monkeypatch.setattr(doctor, "_resolve", lambda host: ["198.51.100.20", "203.0.113.20"] if host == "model.example.org" else [])
    model_goes(box, "198.51.100.20", "wlan0")
    c = checks(box)["model"]
    assert c.level == "warn" and "over wlan0, round the firewall: see routes" in c.detail
    model_goes(box, "198.51.100.20", "enp1s0")
    c = checks(box)["model"]
    assert "outside your network" in c.detail and "round the firewall" not in c.detail      # the name's own warning stays


def test_model_by_name_that_resolves_to_loopback_or_not_at_all(box, monkeypatch):
    with_host(box, "any", "model.example.org")
    monkeypatch.setattr(doctor, "_resolve", lambda host: ["127.0.0.1"])
    model_goes(box, "127.0.0.1", "wlan0")
    assert "round the firewall" not in checks(box)["model"].detail
    monkeypatch.setattr(doctor, "_resolve", lambda host: [])
    c = checks(box)["model"]
    assert c.level == "warn" and "round the firewall" not in c.detail         # `any` is outside by itself
    with_host(box, "any", None)
    assert checks(box)["model"].level == "warn"


def test_resolve_gives_addresses_in_order_without_zone_and_nothing_for_a_bad_name(monkeypatch):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::20%eth0", 0, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.20", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.20", 0))])
    assert doctor._resolve("model.example.org") == ["2001:db8::20", "198.51.100.20"]

    def fail(*a, **k):
        raise socket.gaierror("no")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    assert doctor._resolve("nowhere.example.org") == []


def test_model_at_an_ipv6_address_is_judged_the_same_way(box):
    agent_saw(box["dir"], True, "2001:db8::20")
    model_goes(box, "2001:db8::20", "enp1s0")
    c = checks(box)["model"]
    assert "(reached via enp1s0)" in c.detail
    model_goes(box, "2001:db8::20", "wlan0")
    c = checks(box)["model"]
    assert c.level == "warn" and "over wlan0, round the firewall" in c.detail


def test_model_not_paired_says_the_path_was_not_checked(box):
    (box["dir"] / "etc/pairing.json").unlink()
    c = checks(box)["model"]
    assert c.level == "ok" and "path not checked: not paired" in c.detail


def test_where_of_classes_the_word_like_the_firewall():
    assert [doctor.where_of(w) for w in ("localhost", "::1", "10.0.0.5", "fd00::1", "198.51.100.4", "any", "", None)] \
        == ["on-brain", "on-brain", "private", "private", "external", "external", None, None]


def test_the_daemon_keeps_its_own_probe_for_the_doctor(tmp_path):
    from swirlagent import daemon
    from agent_fakes import FakeTools
    ch = FakeTools({"heartbeat": {"mode": "management", "state": "online"}})
    d = daemon.Daemon(ch, state_path=tmp_path / "state.json", signals=False, beat_args=lambda: {"model_ok": False})
    assert d.beat()
    assert json.loads((tmp_path / "state.json").read_text())["model_ok"] is False
    assert ch.calls[0][1]["model_ok"] is False


def test_the_model_host_goes_to_state_json_for_the_doctor_and_never_to_the_firewall(tmp_path):
    from swirlagent import daemon
    ch = FakeTools({"heartbeat": {"mode": "management", "time": "2027-01-15T08:00:00Z", "state": "online"}})
    d = daemon.Daemon(ch, state_path=tmp_path / "state.json", signals=False,
                      beat_args=lambda: {"model_ok": True, "model_host": "model.example.org"})
    d.beat()
    assert json.loads((tmp_path / "state.json").read_text())["model_host"] == "model.example.org"
    assert "model_host" not in ch.calls[0][1]


def test_the_unlisted_note_stays_on_the_brain(tmp_path):
    """`model_unlisted` goes to state.json for the doctor, never in the heartbeat to the firewall."""
    from swirlagent import daemon
    from agent_fakes import FakeTools
    ch = FakeTools({"heartbeat": {"mode": "management", "state": "online"}})
    d = daemon.Daemon(ch, state_path=tmp_path / "state.json", signals=False,
                      beat_args=lambda: {"model_ok": True, "model_unlisted": "m"})
    assert d.beat()
    assert json.loads((tmp_path / "state.json").read_text())["model_unlisted"] == "m"
    assert "model_unlisted" not in ch.calls[0][1]


# --- exit codes, text, --json ----------------------------------------------------------------------------

@pytest.mark.parametrize("levels,code", [(["ok", "skip"], 0), (["ok", "warn", "skip"], 1), (["warn", "fail", "ok"], 2)])
def test_exit_code_is_the_worst_result(levels, code):
    assert doctor.exit_code([doctor.Check(str(i), lv, "") for i, lv in enumerate(levels)]) == code


def test_the_text_shows_the_fix_only_where_something_is_wrong():
    text, code = doctor.report([doctor.Check("ssh", "ok", "keys only", "never shown"),
                                doctor.Check("disk", "warn", "not encrypted", "reinstall")])
    assert "never shown" not in text and "→ reinstall" in text and code == 1


def test_cli_doctor_needs_root():
    term = FakeTerminal()
    assert cli.main(["doctor"], term=term, euid=1000) == 1 and "needs root" in term.said()


def test_cli_doctor_json_prints_every_check_and_keeps_them_for_the_checkup(box):
    box["cmds"].answers["lsblk"] = (0, "part\ndisk\n")
    term = FakeTerminal()
    assert cli.main(["doctor", "--json"], term=term, euid=0) == 1
    printed = json.loads(term.said())
    assert {c["name"]: c["level"] for c in printed}["disk"] == "warn" and len(printed) == 12
    kept = json.loads(paths.doctor_file().read_text())
    assert kept["checks"] == printed and isinstance(kept["at"], int)
    assert paths.doctor_file().stat().st_mode & 0o777 == 0o640
    assert FAKE_TOKEN not in paths.doctor_file().read_text()


def test_cli_doctor_text_exit_two_on_a_failure(box):
    box["fw"].down = channel.ChannelDown("no route")
    term = FakeTerminal()
    assert cli.main(["doctor"], term=term, euid=0) == 2
    assert "FAIL  channel" in term.said()


# --- updates through the firewall's proxy, and swirlagent's own ---------------------------------------------

def stale(box):
    old = FW_TIME - 20 * 86400
    os.utime(box["root"] / "var/lib/apt/lists/deb.debian.org_debian-security_dists_trixie-security_InRelease", (old, old))


def test_updates_fix_points_at_the_firewalls_proxy_when_apt_goes_through_it(box):
    from swirlgate_agent_apt import write_proxy
    stale(box)
    write_proxy()
    c = checks(box)["updates"]
    assert c.level == "warn" and "brain-updates" in c.fix and "update_hosts" in c.fix


def test_updates_fix_says_the_file_is_missing_when_the_firewall_says_on(box):
    from swirlagent import aptproxy
    stale(box)
    aptproxy.write_request("3128")
    c = checks(box)["updates"]
    assert c.level == "warn" and c.fix == doctor.UPDATES_FIX_MISSING
    assert "sudo systemctl start swirlagent-apt" in c.fix


def test_updates_fix_without_a_proxy_says_the_direct_link_needs_it(box):
    from swirlagent import aptproxy
    stale(box)
    aptproxy.write_request("off")
    c = checks(box)["updates"]
    assert c.level == "warn" and c.detail == doctor.UPDATES_OFF          # the link is the only way out here
    box["cmds"].answers["ip -j route show default"] = (0, json.dumps([{"dst": "default", "gateway": "192.0.2.9",
                                                                       "dev": "enp1s0"}]))
    c = checks(box)["updates"]
    assert c.level == "warn" and c.fix == doctor.UPDATES_FIX and "update proxy" in c.fix


def test_updates_warns_at_once_when_the_firewall_turned_the_proxy_off_on_the_only_way_out(box):
    """With `updates = false` on the firewall (the request word `off`) and the link the only way out, `updates`
    warns at once although the index is still fresh (it must not say "security updates install by themselves")."""
    from swirlagent import aptproxy
    aptproxy.write_request("off")
    c = checks(box)["updates"]
    assert c.level == "warn" and c.detail == doctor.UPDATES_OFF and "updates = true" in c.fix
    # another default route: apt may still reach its sources that way, so the index age decides
    box["cmds"].answers["ip -j route show default"] = (0, json.dumps([{"dst": "default", "gateway": "192.0.2.9",
                                                                       "dev": "enp1s0"}]))
    assert checks(box)["updates"].level == "ok"


def test_updates_with_the_proxy_on_or_no_request_is_unchanged(box):
    from swirlagent import aptproxy
    assert checks(box)["updates"].level == "ok"                 # no request yet (an older firewall)
    aptproxy.write_request("3128")
    assert checks(box)["updates"].level == "ok"


def test_agent_updates_ok_names_the_site_and_warns_after_a_hand_install(box):
    c = checks(box)["agent-updates"]
    assert c.level == "ok" and c.detail == "new swirlagent versions install by themselves from reg.example.org"
    paths.apt_origin_file().unlink()
    c = checks(box)["agent-updates"]
    assert c.level == "warn" and c.detail.startswith("installed from a file: no package source offers swirlagent")
    assert "apply-apt --origin-only" in c.fix


POLICY_AHEAD = """swirlagent:
  Installed: 1.2~rc2
  Candidate: 1.2~rc2
  Version table:
 *** 1.2~rc2 100
        100 /var/lib/dpkg/status
     1.1 500
        500 https://reg.example.org/api/packages/owner/debian trixie/main all Packages
"""
POLICY_BEHIND = POLICY_AHEAD.replace("Candidate: 1.2~rc2", "Candidate: 1.3").replace(
    " *** 1.2~rc2 100", "     1.3 500\n        500 https://reg.example.org/api/packages/owner/debian trixie/main all "
    "Packages\n *** 1.2~rc2 100")
POLICY_FROM = POLICY_AHEAD.replace("Installed: 1.2~rc2", "Installed: 1.1").replace(
    "Candidate: 1.2~rc2", "Candidate: 1.1").replace(" *** 1.2~rc2 100\n        100 /var/lib/dpkg/status\n", "").replace(
    "     1.1 500\n", " *** 1.1 500\n        100 /var/lib/dpkg/status\n")


def policy(box, text):
    box["cmds"].answers["env LC_ALL=C LANG=C apt-cache policy swirlagent"] = (0, text)


def test_agent_updates_installed_from_a_file_ahead_of_the_source_says_so(box):
    """Installed from a file, ahead of what the registry offers: the WARN says so."""
    policy(box, POLICY_AHEAD)
    c = checks(box)["agent-updates"]
    assert c.level == "warn" and c.detail == ("installed from a file (1.2~rc2); reg.example.org offers up to 1.1: "
                                              "it upgrades by itself when the source has a newer one")
    policy(box, POLICY_BEHIND)                    # the registry caught up: the next unattended-upgrades run takes it
    assert checks(box)["agent-updates"].level == "ok"
    policy(box, POLICY_FROM)                      # installed from the registry itself
    c = checks(box)["agent-updates"]
    assert c.level == "ok" and c.detail == "new swirlagent versions install by themselves from reg.example.org"


def test_agent_updates_a_source_without_an_origin_file_is_named(box):
    policy(box, POLICY_AHEAD)
    paths.apt_origin_file().unlink()
    c = checks(box)["agent-updates"]
    assert c.level == "warn" and "offers swirlagent (up to 1.1), but no upgrade origin is written" in c.detail
    assert "apply-apt --origin-only" in c.fix


def test_an_https_swirlagent_source_names_update_https_hosts(box):
    """CONNECT through the firewall's proxy is only for [brain] update_https_hosts."""
    from swirlgate_agent_apt import write_proxy
    from swirlagent import selfupgrade
    paths.apt_origin_file().write_text(selfupgrade.render("origin=reg,codename=trixie,site=reg.example.org", "https"))
    write_proxy()
    c = checks(box)["agent-updates"]
    assert c.level == "ok" and "update_https_hosts" in c.detail
    stale(box)
    c = checks(box)["updates"]
    assert c.level == "warn" and "https://reg.example.org" in c.fix and "update_https_hosts" in c.fix
    paths.apt_origin_file().write_text(selfupgrade.render("origin=reg,codename=trixie,site=reg.example.org", "http"))
    assert "https://reg" not in checks(box)["updates"].fix
    assert "update_https_hosts" not in checks(box)["agent-updates"].detail


@pytest.mark.parametrize("error,words", [
    (channel.Unauthorized(channel.TOKEN_REFUSED), "Applying it again revives this pairing"),
    (channel.PinMismatch(channel.PIN_MISMATCH.format(seen="ab" * 8)), "compare the console key")])
def test_channel_a_refused_token_or_key_is_not_blamed_on_the_cable(box, monkeypatch, error, words):
    """`[brain]` gone from the firewall's config is not blamed on the cable or the network."""
    class Refusing:
        def call(self, tool, args=None):
            raise error
    monkeypatch.setattr(doctor, "open_channel", lambda pairing: Refusing())
    c = checks(box)["channel"]
    assert c.level == "fail" and words in c.fix and "cable" not in c.fix
    assert str(error) in c.detail


def test_the_projects_repository_by_https_names_update_https_hosts_and_by_http_nothing(box):
    """The documented source is http://apt.swirlgate.org, in the firewall's default update_hosts. An
    agent whose source is that host by https:// is told to add it to update_https_hosts (or to use http://)."""
    from swirlgate_agent_apt import write_proxy
    from swirlagent import selfupgrade
    entry = "origin=swirlgate,codename=stable,site=apt.swirlgate.org"
    paths.apt_origin_file().write_text(selfupgrade.render(entry, "https"))
    write_proxy()
    stale(box)
    c = checks(box)["updates"]
    assert c.level == "warn" and "https://apt.swirlgate.org" in c.fix and "update_https_hosts" in c.fix
    assert "http://apt.swirlgate.org needs nothing on the firewall" in c.fix
    assert "update_https_hosts" in checks(box)["agent-updates"].detail
    paths.apt_origin_file().write_text(selfupgrade.render(entry, "http"))
    assert "https://apt.swirlgate.org" not in checks(box)["updates"].fix
    assert "update_https_hosts" not in checks(box)["agent-updates"].detail


def test_channel_sends_no_heartbeat_while_the_agent_is_stopped(box):
    """While the agent is stopped the doctor sends no heartbeat (it would keep a stopped brain from going "silent" on the firewall)."""
    box["cmds"].answers["systemctl show"] = (0, SHOW_OK.replace("ActiveState=active", "ActiveState=inactive"))
    c = checks(box)
    assert c["unit"].level == "fail" and c["channel"].level == "skip" and "no heartbeat sent" in c["channel"].detail
    assert [t for t, _ in box["fw"].calls] == [] and c["clock"].level == "skip"
    assert c["pairing"].level == "ok"                    # the key was still compared (peek sends nothing)


def test_a_unit_that_cannot_be_read_still_gets_the_heartbeat(box):
    box["cmds"].answers["systemctl show"] = (1, "")
    assert checks(box)["channel"].level == "ok" and box["fw"].calls[0][0] == "heartbeat"


def test_a_source_the_proxy_refuses_is_said_by_agent_updates_and_updates(box, monkeypatch):
    """An opted-in registry on the local network that the firewall's proxy refuses (it resolves inside) is said by
    `agent-updates` and `updates`, not reported as "upgrades by itself" and ok."""
    from swirlgate_agent_apt import write_proxy
    from swirlagent import selfupgrade
    paths.apt_origin_file().write_text(selfupgrade.render("origin=reg,codename=trixie,site=reg.example.org", "https"))
    asked = []

    def refusal(site, scheme, pairing):
        asked.append((site, scheme))
        return "HTTP/1.1 403 Forbidden"
    monkeypatch.setattr(doctor, "proxy_refusal", refusal)
    assert checks(box)["agent-updates"].level == "ok" and asked == []        # no proxy file: apt goes its own way
    write_proxy()
    got = checks(box)
    c = got["agent-updates"]
    assert c.level == "warn" and "refuses swirlagent's own source reg.example.org" in c.detail
    assert "[brain] update_inside_hosts" in c.fix and "reverse proxy shared" in c.fix
    assert got["updates"].level == "ok" and "refused by the firewall's proxy" in got["updates"].detail
    assert ("reg.example.org", "https") in asked


class FakeProxy:
    def __init__(self, answer):
        self.answer, self.sent = answer, b""

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def sendall(self, data):
        self.sent += data

    def recv(self, n):
        out, self.answer = self.answer[:n], self.answer[n:]
        return out


@pytest.mark.parametrize("answer, refused", [
    (b"HTTP/1.1 403 Forbidden\r\nX-Squid-Error: ERR_ACCESS_DENIED 0\r\n\r\n", True),
    (b"HTTP/1.1 403 Forbidden\r\nServer: the-registry\r\n\r\n", False),       # the source's own 403
    (b"HTTP/1.1 200 Connection established\r\n\r\n", False)])
def test_the_proxy_probe_believes_only_squids_own_refusal(monkeypatch, answer, refused):
    import socket
    made = []

    def connect(addr, timeout=None):
        made.append(addr)
        return FakeProxy(answer)
    monkeypatch.setattr(socket, "create_connection", connect)
    out = doctor.proxy_refusal("reg.example.org", "https", {"url": "https://198.18.0.1:8443"})
    assert (out is not None) is refused and made == [("198.18.0.1", 3128)]
    assert doctor.proxy_refusal("bad host; x", "https", {"url": "https://198.18.0.1:8443"}) is None


def test_no_default_route_on_a_direct_link_warns_and_the_proxy_off_warning_still_comes(box):
    """A link bounce takes a runtime-only default route with it: `routes` warns of "no default route at all" (not
    only of another interface) and `updates` still warns that the proxy is off."""
    from swirlagent import aptproxy
    box["cmds"].answers["ip -j route show default"] = (0, "[]")
    c = checks(box)["routes"]
    assert c.level == "warn" and c.detail.startswith("no default route at all")
    assert "netplan" in c.fix and "persistent" in c.fix
    aptproxy.write_request("off")
    assert checks(box)["updates"].detail == doctor.UPDATES_OFF


def test_the_default_route_that_wins_past_the_firewall_fails_and_says_so(box):
    """When another default route (both metric 0) wins over the link's, the brain's traffic goes round the firewall:
    the check fails, it does not only warn of "another way out"."""
    box["cmds"].answers["ip -j route show default"] = (0, json.dumps([
        {"dst": "default", "gateway": "198.51.100.1", "dev": "enp4s0"},
        {"dst": "default", "gateway": "198.18.0.1", "dev": "fw0"}]))
    box["cmds"].answers = {f"ip -j route get {doctor.WIN_PROBE}": (0, json.dumps([      # first: the first match wins
        {"dst": doctor.WIN_PROBE, "gateway": "198.51.100.1", "dev": "enp4s0"}])), **box["cmds"].answers}
    c = checks(box)["routes"]
    assert c.level == "fail" and c.detail.startswith("traffic to the outside leaves round the firewall")
    assert "via 198.51.100.1 dev enp4s0" in c.detail and "persistently" in c.fix
