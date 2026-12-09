"""[[dns_record]]: names swirlgate's dnsmasq answers itself."""
from pathlib import Path

from swirlgate import config
from swirlgate.modules import dhcp
from tests.test_render_dhcp import BASE

CONF = Path("/run/swirlgate/dnsmasq.conf")
ON = BASE + "[dhcp.lan]\n"


def _load(extra: str, base: str = ON):
    return config.loads(base + extra)


def test_render_exact_and_subdomains():
    cfg, errors = _load('[[dns_record]]\nname = "printer.lan"\nip = "172.16.5.3"\n'
                        '[[dns_record]]\nname = "example.org"\nip = "172.16.5.6"\nsubdomains = true\n')
    assert errors == []
    text = dhcp.MODULE.render(cfg)[CONF]
    assert "\n# local records\nhost-record=printer.lan,172.16.5.3\naddress=/example.org/172.16.5.6\n\n# DHCP\n" in text


def test_no_records_no_section():
    cfg, _ = _load("")
    assert "# local records" not in dhcp.MODULE.render(cfg)[CONF]


def test_round_trip():
    cfg, _ = _load('[[dns_record]]\nname = "printer"\nip = "172.16.5.9"\n')
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and again.dns_records == [config.DnsRecord(name="printer", ip="172.16.5.9")]


def test_validation():
    bad = {'name = "Printer.LAN"\nip = "172.16.5.3"': "dns_record[0].name",
           'name = "-x.lan"\nip = "172.16.5.3"': "dns_record[0].name",
           'name = "a..b"\nip = "172.16.5.3"': "dns_record[0].name",
           'name = "printer.lan"\nip = "nas"': "dns_record[0].ip",
           'name = "printer.lan"\nip = "fd00::1/64"': "dns_record[0].ip",
           'name = "printer.lan"\nip = "172.16.5.3"\nsubdomains = "yes"': "dns_record[0].subdomains"}
    for body, path in bad.items():
        _, errors = _load(f"[[dns_record]]\n{body}\n")
        assert path in {e.path for e in errors}, body
    _, errors = _load('[[dns_record]]\nname = "a.lan"\nip = "172.16.5.3"\n'
                      '[[dns_record]]\nname = "a.lan"\nip = "172.16.5.4"\n')
    assert any("two records" in str(e) for e in errors)


def test_records_need_dhcp_somewhere():
    _, errors = _load('[[dns_record]]\nname = "printer.lan"\nip = "172.16.5.3"\n', base=BASE)
    assert any(e.path == "dns_record" and "DHCP" in str(e) for e in errors)


DOH = '[dns]\n[[dns.doh]]\nname = "cf"\nurl = "https://cloudflare-dns.com/dns-query"\nip = "1.1.1.1"\n'


def test_a_record_may_not_undo_a_doh_canary():
    _, errors = _load(DOH + '[[dns_record]]\nname = "use-application-dns.net"\nip = "172.16.5.3"\n')
    assert any(e.path == "dns_record[0].name" and "NXDOMAIN" in str(e) for e in errors)
    _, errors = _load(DOH + '[[dns_record]]\nname = "icloud.com"\nip = "172.16.5.3"\nsubdomains = true\n')
    assert any(e.path == "dns_record[0].name" and "NXDOMAIN" in str(e) for e in errors)
    # without DoH the name is ordinary, and so is one that only sits next to a canary
    _, errors = _load('[[dns_record]]\nname = "use-application-dns.net"\nip = "172.16.5.3"\n')
    assert errors == []
    _, errors = _load(DOH + '[[dns_record]]\nname = "icloud.com"\nip = "172.16.5.3"\n')
    assert errors == []
