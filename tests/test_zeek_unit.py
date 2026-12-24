"""Zeek parses what strangers send: the unit that keeps it off root must not quietly lose that."""
from pathlib import Path

import pytest

SYSTEMD = Path(__file__).resolve().parent.parent / "packaging/systemd"


def directives(name: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in (SYSTEMD / name).read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            out.setdefault(key, []).append(value)
    return out


def test_zeek_runs_unprivileged_and_confined():
    unit = directives("swirlgate-zeek.service")
    assert unit["User"] == ["swirlgate-zeek"] and unit["Group"] == ["swirlgate-zeek"]
    assert unit["CapabilityBoundingSet"] == ["CAP_NET_RAW"]
    assert unit["AmbientCapabilities"] == ["CAP_NET_RAW"]
    assert unit["NoNewPrivileges"] == ["yes"]
    assert unit["ProtectSystem"] == ["strict"]
    assert unit["ReadWritePaths"] == ["/opt/zeek/spool /opt/zeek/logs"]
    # a '+' or '!' prefix would run that command as root, on a spool the zeek user can write
    commands = [c for key, values in unit.items() if key.startswith("Exec") for c in values]
    assert commands and not any(c.lstrip("-@:").startswith(("+", "!")) for c in commands)


def test_the_user_is_made_by_a_unit_that_does_not_need_it():
    prepare = directives("swirlgate-zeek-prepare.service")
    assert "User" not in prepare and "RemainAfterExit" not in prepare
    zeek = directives("swirlgate-zeek.service")
    # Wants, never Requires: a "dependency" failure is not retried by Restart=
    assert zeek["Wants"] == ["swirlgate-zeek-prepare.service"] and "Requires" not in zeek
    assert prepare["StartLimitIntervalSec"] == ["0"]       # it starts as often as Zeek does
    assert "swirlgate-zeek-prepare.service" in zeek["After"][0].split()


@pytest.mark.parametrize("key, values", [
    ("SystemCallFilter", ["@system-service", "~@privileged"]),
    ("SystemCallArchitectures", ["native"]),
    ("RestrictAddressFamilies", ["AF_PACKET AF_INET AF_INET6 AF_UNIX AF_NETLINK"]),
    ("MemoryDenyWriteExecute", ["yes"]),
    ("RestrictNamespaces", ["yes"]),
    ("RestrictRealtime", ["yes"]),
    ("RestrictSUIDSGID", ["yes"]),
    ("LockPersonality", ["yes"]),
    ("PrivateDevices", ["yes"]),
    ("PrivateTmp", ["yes"]),
    ("ProtectHome", ["yes"]),
    ("ProtectKernelTunables", ["yes"]),
    ("ProtectKernelModules", ["yes"]),
    ("ProtectKernelLogs", ["yes"]),
    ("ProtectControlGroups", ["yes"]),
    ("ProtectClock", ["yes"]),
    ("ProtectHostname", ["yes"]),
    ("UMask", ["0027"]),
])
def test_the_rest_of_the_sandbox_stays(key, values):
    assert directives("swirlgate-zeek.service")[key] == values


def test_the_prepare_script_hands_over_only_what_zeek_writes():
    script = (SYSTEMD.parent / "lib/zeek-prepare").read_text()
    code = [line.split("#")[0].strip() for line in script.splitlines()]
    chowns = [line for line in code if line.startswith("chown")]
    assert chowns and all(line.startswith("chown -R -h ") for line in chowns)      # -h: never follow a link
    loops = [line for line in code if line.startswith("for ")]
    assert loops == ["for d in $Z/spool $Z/logs; do"]
    for word in ("$Z/etc", "$Z/bin", "$Z/lib"):
        assert not any(word in line for line in code)
    # share/ is named once, for the root-made link into the spool
    assert [line for line in code if "$Z/share" in line] == ["S=$Z/share/zeekctl/scripts"]
