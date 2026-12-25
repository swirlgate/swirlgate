"""The unit names the code and the maintainer scripts call the package's own match the unit files the package
ships, and the units that start by themselves are enabled by somebody."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UNITS = ROOT / "packaging" / "systemd"
SCRIPTS = ("postinst", "prerm", "postrm")
NAME = re.compile(r"\bswirlgate-[A-Za-z0-9_-]+(?:@[A-Za-z0-9_-]*)?\.(?:service|timer|path|socket)\b")

# Names that are not files of the package: units started through `systemd-run` and gone when they finish.
TRANSIENT = {
    "swirlgate-web-return.timer": "a transient timer the console starts with systemd-run",
    "swirlgate-web-return.service": "the transient service of the timer above",
    "swirlgate-rollback.timer": "armed by apply with systemd-run",
    "swirlgate-rollback.service": "the transient service of the timer above",
    "swirlgate-boot-fallback-rest.service": "started with systemd-run by the boot fallback",
    "swirlgate-upgrade.service": "started with systemd-run by the updates module",
}

# Unit files that start only because another unit or a program starts them, never by being enabled.
STARTED_BY_OTHERS = {
    "swirlgate-dnsmasq-policy@.service": "a template the DHCP module starts per policy",
    "swirlgate-actions.service": "enabled by name with reenable in postinst, and started by the actions timer",
    "swirlgate-ups-event.path": "wanted by the UPS monitor's unit",
    "swirlgate-ups-event.timer": "wanted by the UPS monitor's unit",
    "swirlgate-ups-shutdown.path": "required by the UPS monitor's unit",
}


# Units an earlier version shipped, which the postinst stops and takes out of the boot.
RETIRED = {"swirlgate-brain-proxy.service"}


def shipped() -> set[str]:
    return {p.name for p in UNITS.glob("swirlgate-*")}


def named_in_code() -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    files = [*(ROOT / "swirlgate").rglob("*.py"), *(ROOT / "packaging" / "debian" / s for s in SCRIPTS)]
    for path in files:
        for name in NAME.findall(path.read_text()):
            found.setdefault(name, set()).add(str(path.relative_to(ROOT)))
    return found


def normal(name: str) -> str:
    """`swirlgate-dnsmasq-policy@lan.service` is an instance of the template file `swirlgate-dnsmasq-policy@.service`."""
    return re.sub(r"@[A-Za-z0-9_-]+\.", "@.", name)


def test_every_unit_the_code_names_is_a_file_of_the_package():
    have = shipped() | RETIRED
    missing = {n: sorted(w) for n, w in named_in_code().items()
               if normal(n) not in have and n not in TRANSIENT}
    assert not missing, f"named as a package unit but not in packaging/systemd/: {missing}"


def test_the_allow_lists_name_real_things():
    have = shipped()
    assert not [n for n in STARTED_BY_OTHERS if n not in have]
    assert not [n for n in TRANSIENT if n in have]


def test_a_unit_that_starts_by_itself_is_enabled_somewhere():
    """A timer or path file, or a service with an [Install] section, that nothing enables never runs."""
    from swirlgate.addons import REGISTRY
    from swirlgate.doctor import PACKAGE_TIMERS
    enabled = set(PACKAGE_TIMERS)
    for a in REGISTRY.values():
        enabled |= {*a.units, *a.package_units}
    scripts = "\n".join((ROOT / "packaging" / "debian" / s).read_text() for s in SCRIPTS)
    # add-on timers are enabled by the add-on's own install, and the module code names the rest
    code = "\n".join(p.read_text() for p in (ROOT / "swirlgate").rglob("*.py"))
    loose = []
    for name in sorted(shipped()):
        if name in STARTED_BY_OTHERS or "@" in name:
            continue
        text = (UNITS / name).read_text()
        if not (name.endswith((".timer", ".path")) or "[Install]" in text):
            continue
        if name in enabled or name in scripts or name in code:
            continue
        loose.append(name)
    assert not loose, f"shipped, startable by itself, and enabled nowhere: {loose}"
