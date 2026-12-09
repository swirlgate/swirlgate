"""[dns] nxdomain: names swirlgate answers NXDOMAIN for, itself.

The name and everything below it, in the config every dnsmasq shares — so a [[dns.policy]] instance
answers it the same way. The form is the one the DoH canaries and the blocklist already use
(local=/name/).
"""
from swirlgate import config
from swirlgate.modules import dhcp
from tests.conftest import EXAMPLE
from tests.web_util import env, viewer  # noqa: F401

CONF = dhcp.PATH
# The reference config already has a [dns] section, so these keys go into it rather than opening a
# second one (TOML refuses that).
DNS_AT = 'rebind_domains = ["example.org"]'


def base(dns_lines: str = "", extra: str = "") -> str:
    text = EXAMPLE.read_text()
    if dns_lines:
        text = text.replace(DNS_AT, DNS_AT + "\n" + dns_lines)
    return text + extra


def load(dns_lines: str = "", extra: str = "") -> config.Config:
    cfg, errors = config.loads(base(dns_lines, extra))
    assert errors == [], errors
    return cfg


NX = 'nxdomain = ["resolver.arpa"]'


def test_render_main_and_policy_instances():
    cfg = load(NX, '\n[[dns.policy]]\nname = "strict"\nnetworks = ["iot"]\n')
    out = dhcp.MODULE.render(cfg)
    text = out[CONF]
    assert "\n# answered NXDOMAIN ([dns] nxdomain)\nlocal=/resolver.arpa/\n" in text
    pol = out[dhcp.policy_path("strict")]
    assert "local=/resolver.arpa/" in pol
    assert "dhcp-range" not in pol                       # still DNS only
    # a name next to the one listed is untouched
    assert "local=/arpa/" not in text


def test_no_nxdomain_no_lines():
    text = dhcp.MODULE.render(load())[CONF]
    assert "nxdomain" not in text and "# local records" not in text


def test_round_trip_and_an_empty_list_says_nothing():
    cfg = load(NX)
    written = config.dumps(cfg)
    assert "nxdomain = [" in written and '"resolver.arpa"' in written
    again, errors = config.loads(written)
    assert errors == [] and again.dns.nxdomain == ["resolver.arpa"]
    # empty, like [dns] allow: it round-trips and renders no lines
    empty = config.loads(config.dumps(load()))[0]
    assert empty.dns.nxdomain == []
    assert "nxdomain" not in dhcp.MODULE.render(empty)[CONF]


def test_validation():
    for bad, at in (('nxdomain = ["Resolver.ARPA"]', "dns.nxdomain[0]"),
                    ('nxdomain = ["not a name"]', "dns.nxdomain[0]"),
                    ('nxdomain = ["-x.example"]', "dns.nxdomain[0]"),
                    ('nxdomain = ["a..b"]', "dns.nxdomain[0]")):
        _, errors = config.loads(base(bad))
        assert any(e.path == at for e in errors), bad
    assert any("listed twice" in str(e) for e in config.loads(base('nxdomain = ["a.example", "a.example"]'))[1])
    many = "nxdomain = [" + ", ".join(f'"n{i}.example"' for i in range(65)) + "]"
    _, errors = config.loads(base(many))
    assert any(e.path == "dns.nxdomain" and "64" in str(e) for e in errors)
    _, errors = config.loads(base('nxdomain = "resolver.arpa"'))
    assert any(e.path == "dns.nxdomain" for e in errors)
    # 64 is fine
    ok = "nxdomain = [" + ", ".join(f'"n{i}.example"' for i in range(64)) + "]"
    assert config.loads(base(ok))[1] == []


def test_a_name_here_cannot_also_have_a_record():
    """The same name as a record is refused; a record below the name is a carve-out and allowed
    (dnsmasq answers a host-record under local=/name/)."""
    _, errors = config.loads(base(NX, '\n[[dns_record]]\nname = "resolver.arpa"\nip = "192.0.2.9"\n'))
    assert any("not both" in str(e) for e in errors)
    for sub in ("false", "true"):
        _, errors = config.loads(base(NX, '\n[[dns_record]]\nname = "x.resolver.arpa"\nip = "192.0.2.9"\n'
                                           f'subdomains = {sub}\n'))
        assert errors == [], sub
    # a record that only sits next to the name, and one whose subdomains stop above it, are fine
    _, errors = config.loads(base(NX, '\n[[dns_record]]\nname = "resolver.example"\nip = "192.0.2.9"\n'
                                       'subdomains = true\n'))
    assert errors == []
    _, errors = config.loads(base('nxdomain = ["sub.example.net"]',
                                  '\n[[dns_record]]\nname = "example.net"\nip = "192.0.2.9"\n'
                                  'subdomains = true\n'))
    assert errors == []


def test_it_needs_dhcp_somewhere_like_records_do():
    """With no DHCP anywhere dnsmasq is not run at all, so the list would be dead config."""
    text = ('[[port]]\nname = "lan1"\nmac = "02:00:00:00:00:01"\n[[zone]]\nname = "lan"\n'
            '[[network]]\nname = "lan"\nports = ["lan1"]\naddress = "192.0.2.1/24"\nzone = "lan"\n'
            '[dns]\nupstream = ["198.51.100.1"]\nnxdomain = ["resolver.arpa"]\n')
    cfg, errors = config.loads(text)
    assert any(e.path == "dns.nxdomain" and "DHCP" in str(e) for e in errors)
    # the same config with DHCP on is accepted, and renders the line
    cfg.dhcp = {"lan": config.Dhcp()}
    assert dhcp.MODULE.render(cfg)[CONF].count("local=/resolver.arpa/") == 1


def test_dns_page(env):
    client, csrf, stage, *_ = env
    r = client.get("/dns")
    assert r.status_code == 200 and "Names answered NXDOMAIN" in r.text and "None." in r.text
    r = client.post("/dns/nxdomain/add", data={"csrf": csrf, "name": "resolver.arpa"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dns"
    assert stage.load()[0].dns.nxdomain == ["resolver.arpa"]
    page = client.get("/dns").text
    assert "resolver.arpa" in page and "every name below it" in page
    # the usual staged-config path: another name, then remove one
    r = client.post("/dns/nxdomain/add", data={"csrf": csrf, "name": "ads.example"}, follow_redirects=False)
    assert r.status_code == 303
    assert stage.load()[0].dns.nxdomain == ["resolver.arpa", "ads.example"]
    r = client.post("/dns/nxdomain/delete", data={"csrf": csrf, "name": "ads.example"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert stage.load()[0].dns.nxdomain == ["resolver.arpa"]
    # an upper-case name comes back lower-case, and a trailing dot is dropped, as a record's is
    r = client.post("/dns/nxdomain/add", data={"csrf": csrf, "name": "Ads.Example."}, follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].dns.nxdomain == ["resolver.arpa", "ads.example"]
    # refusals: the same name twice, a name that is not there, one with a record
    r = client.post("/dns/nxdomain/add", data={"csrf": csrf, "name": "resolver.arpa"})
    assert r.status_code == 400 and "already answered NXDOMAIN" in r.text
    assert client.post("/dns/nxdomain/delete", data={"csrf": csrf, "name": "nope"}).status_code == 400
    r = client.post("/dns/records/add", data={"csrf": csrf, "name": "box.example", "ip": "192.0.2.7"},
                    follow_redirects=False)
    assert r.status_code == 303
    r = client.post("/dns/nxdomain/add", data={"csrf": csrf, "name": "box.example"})
    assert r.status_code == 400 and "not both" in r.text


def test_viewer_cannot_change(viewer):
    client, csrf, stage = viewer
    assert client.get("/dns").status_code == 200
    assert client.post("/dns/nxdomain/add", data={"csrf": csrf, "name": "resolver.arpa"}).status_code == 403
    assert client.post("/dns/nxdomain/delete", data={"csrf": csrf, "name": "resolver.arpa"}).status_code == 403
