"""The units that read and trim the add-ons' logs as root. The one that writes the Status page's add-on counters runs as root every minute over files an attacker on
the wire can shape (Suricata's and Zeek's logs): it has the sandbox the root helper's read-only requests have,
with the one state directory it writes."""
from pathlib import Path

UNITS = Path(__file__).resolve().parent.parent / "packaging" / "systemd"


def settings(unit: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in (UNITS / unit).read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out.setdefault(k, []).append(v)
    return out


def test_the_summary_unit_is_sandboxed_like_the_read_only_helper():
    s, ro = settings("swirlgate-addon-summary.service"), settings("swirlgate-priv-ro@.service")
    for key in ("ProtectSystem", "ProtectHome", "PrivateTmp", "NoNewPrivileges", "RestrictSUIDSGID",
                "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs", "ProtectControlGroups",
                "ProtectClock", "ProtectHostname", "LockPersonality", "RestrictRealtime", "RestrictNamespaces",
                "SystemCallArchitectures"):
        assert s.get(key) == ro[key], key


def test_the_summary_unit_may_write_only_what_the_summary_writes():
    from swirlgate import addon_summary
    paths = " ".join(settings("swirlgate-addon-summary.service")["ReadWritePaths"]).split()
    state = str(addon_summary.SUMMARY.parent)
    assert state in paths
    assert all(p.lstrip("-") in (state, "/run/swirlgate", "/var/lib/crowdsec/data") for p in paths)
    for written in (addon_summary.SUMMARY, addon_summary.CURSOR, addon_summary.SCANS):
        assert str(written.parent) in paths


SANDBOX = ("ProtectSystem", "ProtectHome", "PrivateTmp", "NoNewPrivileges", "RestrictSUIDSGID",
           "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs", "ProtectControlGroups",
           "ProtectClock", "ProtectHostname", "LockPersonality", "RestrictRealtime", "RestrictNamespaces",
           "SystemCallArchitectures")


def test_the_trim_is_sandboxed_and_writes_only_the_directories_it_trims():
    from swirlgate.modules import logs
    trim, ro = settings("swirlgate-logtrim.service"), settings("swirlgate-priv-ro@.service")
    for key in SANDBOX:
        assert trim.get(key) == ro[key], key
    paths = " ".join(trim["ReadWritePaths"]).split()
    # "-": a box without the add-on has no such directory, and the unit still starts
    assert sorted(paths) == sorted("-" + d for a in logs.ADDON_LOGS.values() for d in a["dirs"])


def test_each_root_unit_holds_exactly_the_capabilities_it_needs():
    """One more is a way out for whoever takes the process over; one fewer fails quietly: without CAP_SYS_PTRACE the
    trim sees no open file and deletes live logs."""
    needs = {"swirlgate-logtrim.service": {"CAP_DAC_OVERRIDE", "CAP_SYS_PTRACE"},
             "swirlgate-addon-summary.service": {"CAP_DAC_READ_SEARCH", "CAP_CHOWN"},
             "swirlgate-priv-ro@.service": {"CAP_DAC_READ_SEARCH", "CAP_NET_ADMIN", "CAP_SYS_ADMIN", "CAP_SYS_PTRACE",
                                            "CAP_SETUID", "CAP_SETGID", "CAP_SETPCAP", "CAP_KILL"}}
    for unit, caps in needs.items():
        s = settings(unit)
        assert len(s["CapabilityBoundingSet"]) == 1 and set(s["CapabilityBoundingSet"][0].split()) == caps, unit
        assert "AmbientCapabilities" not in s, unit


def test_a_oneshot_that_reads_hostile_files_has_a_start_timeout():
    from swirlgate import addon_summary
    for unit in ("swirlgate-logtrim.service", "swirlgate-addon-summary.service", "swirlgate-priv-ro@.service"):
        assert 0 < int(settings(unit)["TimeoutStartSec"][0]) <= 600, unit
    assert int(settings("swirlgate-addon-summary.service")["TimeoutStartSec"][0]) > 4 * addon_summary.CSCLI_TIMEOUT
