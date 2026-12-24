"""A unit an admin masked must not abort the package's configure step: every enable, start and restart of swirlgate's
own units in postinst says on stderr that it failed and goes on. Steps whose failure must stop the upgrade stay strict."""
import re
from pathlib import Path

POSTINST = (Path(__file__).resolve().parent.parent / "packaging/debian/postinst").read_text()
LOGICAL = re.sub(r"\\\n\s*", " ", POSTINST).splitlines()


def lines_with(pattern):
    return [ln.strip() for ln in LOGICAL if re.search(pattern, ln) and not ln.strip().startswith("#")]


def test_every_enable_of_a_swirlgate_unit_tolerates_a_masked_unit():
    enables = lines_with(r"^\s*systemctl (re)?enable swirlgate-")
    assert len(enables) >= 8
    for ln in enables:
        assert "|| " in ln, ln


def test_the_timer_enable_and_start_name_the_unit_class_and_doctor():
    for verb in ("enable", "start"):
        ln = next(x for x in lines_with(r"systemctl %s swirlgate-blocklist\.timer" % verb))
        assert "|| echo" in ln and "swirlgate doctor will show it" in ln and ln.endswith(">&2"), ln


def test_restarts_of_the_console_and_its_sockets_tolerate_failure_and_say_so():
    for unit in ("swirlgate-priv.socket swirlgate-priv-ro.socket", "swirlgate-web.service"):
        ln = next(x for x in lines_with(r"systemctl restart " + re.escape(unit)))
        assert "|| echo" in ln and "doctor will show it" in ln, ln


def test_daemon_reload_stays_strict():
    assert lines_with(r"systemctl daemon-reload") == ["systemctl daemon-reload"]


def test_the_upgrade_restarts_the_sandboxed_services_and_leaves_pppd_alone():
    ln = next(x for x in lines_with(r"try-restart swirlgate-dnsmasq"))
    for unit in ("swirlgate-dnsmasq.service", "'swirlgate-dnsmasq-policy@*.service'", "swirlgate-netflow.service",
                 "swirlgate-mdns.service", "swirlgate-node-exporter.service", "swirlgate-metrics.service",
                 "swirlgate-upsmon.service", "swirlgate-unbound.service"):
        assert unit in ln
    assert ln.endswith("|| true")
    crowdsec = next(x for x in lines_with(r"try-restart crowdsec"))
    assert "crowdsec-firewall-bouncer.service" in crowdsec and crowdsec.endswith("|| true")
    assert not lines_with(r"systemctl .*restart.*swirlgate-pppoe")
