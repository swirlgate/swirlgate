"""The [crowdsec] section (a plain table in cfg.extra, owned by this module), the add-on's
manifest entry, and what the module renders.

The section is validated here, not in swirlgate/config.py — that is how [suricata] and [zeek] are owned
(swirlgate/modules/suricata.py). Values are documentation ranges only: 192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24, 2001:db8::/32.
"""
import ipaddress
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from swirlgate import config
from swirlgate.addons import REGISTRY
from swirlgate.addons import install
from swirlgate.modules import crowdsec
from tests.conftest import EXAMPLE

FPR = "6A89E3C2303A901A889971D3376ED5326E93CD0C"
# One source by hand, for the cases that only test something else.
ONE = 'sources = ["sshd"]\n'
# A network with no address of its own, for the `remote` checks: lan6 is free in the reference
# layout and the "lab" zone there is unused.
NO_ADDR = '''
[[network]]
name = "mgmt"
ports = ["lan6"]
proto = "none"
zone = "lab"
'''
MGMT = '''
[[network]]
name = "mgmt"
ports = ["lan6"]
address = "192.0.2.1/24"
zone = "lab"
'''

# The messages, once each, so the tests below read as rules.
E_COMMUNITY = ('crowdsec.community: "share", "receive" or "off" (share sends our signals and pulls '
               'the community blocklist, receive only pulls it, off uses no Central API)')
E_BAN = 'crowdsec.ban: a duration like "30m", "4h" or "24h"'
E_BAN_SHORT = "crowdsec.ban: at least 1m"
E_SOURCES = "crowdsec.sources: a list of sshd, console, suricata"
E_SOURCES_EMPTY = ("crowdsec.sources: at least one source: crowdsec refuses to start with no "
                   "datasource at all")
E_SOURCES_SURICATA = ("crowdsec.sources: 'suricata' reads the Suricata add-on's eve.json: turn on "
                      "[suricata] (enabled = true) or drop that source")
E_PORTSCAN = "crowdsec.portscan: a list of zone names"
E_ALLOW = "crowdsec.allow: a list of IPv4/IPv6 addresses or networks"
E_ALLOW_DUP = "crowdsec.allow: an address is listed twice"
E_OUTBOUND = "crowdsec.outbound: true or false"
E_REMOTE = "crowdsec.remote: a list of network names"
E_REMOTE_DUP = "crowdsec.remote: a network is listed twice"
E_REMOTE_WAN = ("crowdsec.remote: network 'wan' is in zone 'wan', which the default route leaves by: "
                "the local API is never offered to the uplink")
E_REMOTE_NOADDR = ("crowdsec.remote: network 'mgmt' has no address of its own: the local API is "
                   "opened to its network, which swirlgate cannot name")
E_BLOCKLISTS = "crowdsec.blocklists: true or false"
E_CONSOLE_MGMT = "crowdsec.console_management: true or false"
E_CONSOLE_MGMT_API = ('crowdsec.console_management: the Console reaches this box through the Central API: '
                      'community must be share or receive')
E_BLOCKLISTS_API = ('crowdsec.blocklists: Console blocklists come through the Central API: set '
                    'community to share or receive')


def load(extra: str):
    cfg, errors = config.loads(EXAMPLE.read_text() + extra)
    return cfg, errors + crowdsec.MODULE.validate(cfg)


def errs(extra: str) -> list[str]:
    return [str(e) for e in load(extra)[1]]


def section(body: str) -> crowdsec.Settings:
    """Parse a [crowdsec] table on its own (nothing to cross-check zones against)."""
    raw = config.loads("[crowdsec]\n" + body)[0].extra["crowdsec"]
    return crowdsec.parse(raw)[0]


# --- the manifest --------------------------------------------------------------------------------

def test_crowdsec_manifest_uses_the_vendor_repo():
    c = REGISTRY["crowdsec"]
    assert c.title == "CrowdSec"
    assert c.summary == ("Bans attackers from the box's logs and the community blocklist; "
                         "drops them in nftables.")
    assert c.packages == ("crowdsec", "crowdsec-firewall-bouncer-nftables")
    s = c.source
    assert s.uri == "https://packagecloud.io/crowdsec/crowdsec/debian/"
    assert s.suite == "bookworm" and s.components == ("main",)      # that repo has no trixie suite
    assert s.key_url == "https://packagecloud.io/crowdsec/crowdsec/gpgkey"
    assert s.key_fingerprint == FPR
    assert c.after_install == (("/usr/lib/swirlgate/crowdsec-setup",),)   # the script itself is tested elsewhere


def test_crowdsec_masks_nothing_and_enables_the_vendor_units(tmp_path):
    """Masking breaks the bouncer's install (its unit is a conffile under
    /etc/systemd/system) and crowdsec's postinst unmasks its own unit anyway. So the units swirlgate
    enables are the vendor's, and the install never starts anything."""
    from tests.test_addons import Runner
    c = REGISTRY["crowdsec"]
    assert c.mask == ()
    assert c.units == ("crowdsec.service", "crowdsec-firewall-bouncer.service")
    run = Runner(fpr=FPR)
    install.install("crowdsec", run, root=tmp_path, fetch_key=lambda url: b"x")
    assert not any(a[:2] == ["systemctl", "mask"] for a in run.calls)
    for unit in c.units:
        assert ["systemctl", "enable", unit] in run.calls      # enabled for boot, not started here
    assert not any("--now" in " ".join(a) for a in run.calls)
    assert ["/usr/lib/swirlgate/crowdsec-setup"] in run.calls


def test_crowdsec_install_says_no_to_the_central_api_before_apt(tmp_path):
    """The vendor postinst registers with CAPI unless debconf says no; swirlgate registers
    only when community is share or receive."""
    from tests.test_addons import Runner
    seen = {}

    class Capture(Runner):
        def __call__(self, argv):
            if argv[0] == "debconf-set-selections":
                seen["text"] = Path(argv[1]).read_text()
            return super().__call__(argv)

    run = Capture(fpr=FPR)
    install.install("crowdsec", run, root=tmp_path, fetch_key=lambda url: b"x")
    i = next(n for n, a in enumerate(run.calls) if a[0] == "debconf-set-selections")
    j = next(n for n, a in enumerate(run.calls) if "install" in a and "apt-get" in a)
    assert i < j and seen["text"] == "crowdsec crowdsec/capi boolean false\n"
    assert not Path(run.calls[i][1]).exists()                     # the answers file is gone again


def test_crowdsec_pinning_lets_the_repo_supply_only_its_own_packages(tmp_path):
    from tests.test_addons import Runner
    install.install("crowdsec", Runner(fpr=FPR), root=tmp_path, fetch_key=lambda url: b"x")
    src = (tmp_path / "etc/apt/sources.list.d/swirlgate-crowdsec.sources").read_text()
    assert "Suites: bookworm" in src and "Components: main" in src
    assert "Signed-By: /usr/share/keyrings/swirlgate-crowdsec.gpg" in src
    pref = (tmp_path / "etc/apt/preferences.d/swirlgate-crowdsec").read_text()
    assert 'Package: *\nPin: origin "packagecloud.io"\nPin-Priority: -1' in pref
    assert 'Package: crowdsec crowdsec-firewall-bouncer-nftables\nPin: origin "packagecloud.io"' in pref


# --- the section as a table, and its round trip ---------------------------------------------------

def test_crowdsec_section_is_a_known_config_section():
    cfg, errors = config.loads('[crowdsec]\nban = "4h"\n')
    assert errors == [] and cfg.extra == {"crowdsec": {"ban": "4h"}}


def test_section_survives_a_load_dump_round_trip():
    text = ('[crowdsec]\ncommunity = "receive"\nban = "30m"\n'
            'sources = ["sshd", "console"]\nportscan = ["wan"]\n'
            'allow = ["198.51.100.7", "203.0.113.0/28", "2001:db8::5"]\noutbound = true\nremote = ["iot"]\n')
    cfg, errors = config.loads(EXAMPLE.read_text() + "\n" + text)
    assert errors == [] and crowdsec.MODULE.validate(cfg) == []
    again, errors2 = config.loads(config.dumps(cfg))
    assert errors2 == [] and again.extra == cfg.extra == {"crowdsec": {
        "community": "receive", "ban": "30m", "sources": ["sshd", "console"], "portscan": ["wan"],
        "allow": ["198.51.100.7", "203.0.113.0/28", "2001:db8::5"], "outbound": True, "remote": ["iot"]}}
    assert crowdsec.settings(again) == crowdsec.settings(cfg)
    assert config.dumps(again) == config.dumps(cfg)       # an Apply compares these texts


def test_absent_section_is_off():
    cfg, errors = load("")
    assert errors == [] and crowdsec.settings(cfg) is None
    assert crowdsec.MODULE.validate(cfg) == []


def test_defaults():
    empty = crowdsec.Settings(community="share", ban="4h", sources=("sshd", "console"),
                              portscan=(), allow=(), outbound=False, remote=(), blocklists=True)
    assert section("") == empty
    assert crowdsec.settings(load("[crowdsec]\n")[0]) == empty
    # Suricata on and sources not chosen by hand: its alerts are read too
    on = load('[crowdsec]\n[suricata]\nenabled = true\nnetworks = ["iot"]\n')[0]
    assert crowdsec.settings(on).sources == ("sshd", "console", "suricata")
    off = load('[crowdsec]\n[suricata]\nenabled = false\nnetworks = ["iot"]\n')[0]
    assert crowdsec.settings(off).sources == ("sshd", "console")
    chosen = load('[crowdsec]\nsources = ["sshd"]\n[suricata]\nenabled = true\nnetworks = ["iot"]\n')[0]
    assert crowdsec.settings(chosen).sources == ("sshd",)


def test_settings_are_read_back_from_the_config():
    cfg, errors = load(f"[crowdsec]\n{ONE}ban = \"2h\"\nportscan = [\"wan\"]\n")
    assert errors == []
    st = crowdsec.settings(cfg)
    assert st.ban == "2h" and st.portscan == ("wan",) and st.community == "share"
    assert st.sources == ("sshd",) and st.allow == () and st.remote == ()


# --- validation: every rule -----------------------------------------------------------------------

def test_community_three_ways_and_nothing_else():
    for word in ("share", "receive", "off"):
        assert errs(f'[crowdsec]\n{ONE}community = "{word}"\n') == [], word
    assert errs(f'[crowdsec]\n{ONE}community = "yes"\n') == [E_COMMUNITY]
    assert errs(f'[crowdsec]\n{ONE}community = 0\n') == [E_COMMUNITY]
    assert errs(f'[crowdsec]\n{ONE}communty = "share"\n') == ["crowdsec.communty: unknown key"]


def test_ban_is_a_go_duration_of_at_least_a_minute():
    for good in ('"30m"', '"4h"', '"24h"', '"1h30m"', '"90s"', '"1h30m10s"', '"2h30m500ms"'):
        assert errs(f"[crowdsec]\n{ONE}ban = {good}\n") == [], good
    assert errs(f'[crowdsec]\n{ONE}ban = "30s"\n') == [E_BAN_SHORT]
    assert errs(f'[crowdsec]\n{ONE}ban = "59s"\n') == [E_BAN_SHORT]
    assert errs(f'[crowdsec]\n{ONE}ban = "4 hours"\n') == [E_BAN]
    assert errs(f'[crowdsec]\n{ONE}ban = ""\n') == [E_BAN]
    assert errs(f"[crowdsec]\n{ONE}ban = 240\n") == [E_BAN]
    assert errs(f'[crowdsec]\n{ONE}ban = "4d"\n') == [E_BAN]       # Go has no day unit
    assert errs(f'[crowdsec]\n{ONE}ban = "30m1h"\n') == [E_BAN]    # Go wants the big unit first


def test_ban_ns():
    assert crowdsec.ban_ns("4h") == 4 * 3600 * 10 ** 9
    assert crowdsec.ban_ns("1m") == 60 * 10 ** 9
    assert crowdsec.ban_ns("1h30m") == 5400 * 10 ** 9
    assert crowdsec.ban_ns("1.5h") == 5400 * 10 ** 9
    assert crowdsec.ban_ns("1h30m500ms") == 5400 * 10 ** 9 + 500 * 10 ** 6
    assert crowdsec.ban_ns("4 hours") is None and crowdsec.ban_ns("") is None
    assert crowdsec.ban_ns(None) is None and crowdsec.ban_ns(240) is None
    assert crowdsec.ban_ns("30m1h") is None and crowdsec.ban_ns("1h1h") is None


def test_sources_are_the_three_at_least_one_no_duplicates():
    assert errs('[crowdsec]\nsources = ["sshd"]\n') == []
    assert errs('[crowdsec]\nsources = ["console"]\n') == []
    assert errs('[crowdsec]\nsources = ["sshd", "console", "suricata"]\n'
                '[suricata]\nenabled = true\nnetworks = ["iot"]\n') == []
    assert errs('[crowdsec]\nsources = "sshd"\n') == [E_SOURCES]
    assert errs('[crowdsec]\nsources = [42]\n') == [E_SOURCES]
    assert errs('[crowdsec]\nsources = ["sshd", "syslog"]\n') == \
           ["crowdsec.sources: not one of sshd, console, suricata: 'syslog'"]
    assert errs('[crowdsec]\nsources = ["sshd", "sshd"]\n') == ["crowdsec.sources: a source is listed twice"]
    # crowdsec refuses to start with no datasource at all
    assert errs('[crowdsec]\nsources = []\n') == [E_SOURCES_EMPTY]


def test_suricata_source_needs_the_suricata_section():
    assert errs('[crowdsec]\nsources = ["sshd", "suricata"]\n') == [E_SOURCES_SURICATA]
    # the default does not name suricata, so a bare [crowdsec] is fine on a box without it
    assert errs('[crowdsec]\n') == []
    assert errs('[crowdsec]\n[suricata]\nenabled = true\nnetworks = ["iot"]\n') == []
    # a Suricata section that is switched off writes no eve.json: naming the source is an error
    assert errs('[crowdsec]\nsources = ["suricata"]\n[suricata]\nenabled = false\nnetworks = ["iot"]\n') \
        == [E_SOURCES_SURICATA]


def test_portscan_names_zones_and_defaults_off():
    assert errs(f'[crowdsec]\n{ONE}portscan = ["wan", "iot"]\n') == []
    assert errs(f'[crowdsec]\n{ONE}portscan = []\n') == []
    assert errs(f'[crowdsec]\n{ONE}portscan = ["lab2"]\n') == ["crowdsec.portscan: no zone named 'lab2'"]
    twice = errs(f'[crowdsec]\n{ONE}portscan = ["wan", "wan"]\n')
    assert twice == ["crowdsec.portscan: a zone is listed twice"]
    assert errs(f'[crowdsec]\n{ONE}portscan = "wan"\n') == [E_PORTSCAN]
    assert section(f"{ONE}portscan = []\n").portscan == ()


def test_allow_is_addresses_and_prefixes_of_either_family():
    good = ('"198.51.100.7"', '"203.0.113.0/28"', '"192.0.2.0/24"', '"192.0.2.50"',
            '"2001:db8::5"', '"2001:db8::/48"')
    assert errs(f'[crowdsec]\n{ONE}allow = [{", ".join(good)}]\n') == []
    assert errs(f'[crowdsec]\n{ONE}allow = ["198.51.100.7/33"]\n') == \
           ["crowdsec.allow: not an address or a network: '198.51.100.7/33'"]
    assert errs(f'[crowdsec]\n{ONE}allow = ["example.com"]\n') == \
           ["crowdsec.allow: not an address or a network: 'example.com'"]
    assert errs(f'[crowdsec]\n{ONE}allow = ["198.51.100.7-9"]\n') == \
           ["crowdsec.allow: not an address or a network: '198.51.100.7-9'"]
    assert errs(f'[crowdsec]\n{ONE}allow = [""]\n') == ["crowdsec.allow: not an address or a network: ''"]
    assert errs(f'[crowdsec]\n{ONE}allow = "198.51.100.7"\n') == [E_ALLOW]
    assert errs(f'[crowdsec]\n{ONE}allow = ["198.51.100.7", "198.51.100.7"]\n') == [E_ALLOW_DUP]
    assert errs(f'[crowdsec]\n{ONE}allow = ["2001:db8::/48", "2001:db8::/48"]\n') == [E_ALLOW_DUP]
    # never banned does not mean nothing banned: an entry covering every address would switch the
    # add-on off, and that is never what someone meant
    assert errs(f'[crowdsec]\n{ONE}allow = ["0.0.0.0/0"]\n') == \
           ["crowdsec.allow: '0.0.0.0/0' is every address there is: an allow entry may not cover the whole world"]
    assert errs(f'[crowdsec]\n{ONE}allow = ["::/0"]\n') == \
           ["crowdsec.allow: '::/0' is every address there is: an allow entry may not cover the whole world"]


def test_allow_keeps_the_text_as_written():
    """198.51.100.7/28 is a range nft accepts. The renderer writes the entry as given, so parse keeps it as typed."""
    assert section(f'{ONE}allow = ["198.51.100.7/28"]\n').allow == ("198.51.100.7/28",)


def test_outbound_is_a_bool_off_by_default():
    assert errs(f'[crowdsec]\n{ONE}outbound = true\n') == []
    assert section(f"{ONE}outbound = true\n").outbound is True
    assert section(ONE).outbound is False
    assert errs(f'[crowdsec]\n{ONE}outbound = "yes"\n') == [E_OUTBOUND]


def test_remote_networks_may_reach_the_local_api():
    assert errs(f'[crowdsec]\n{ONE}remote = ["iot", "home", "srv"]\n') == []
    assert errs(f'[crowdsec]\n{ONE}remote = []\n') == []
    assert errs(f'[crowdsec]\n{ONE}remote = ["mars"]\n') == ["crowdsec.remote: no network named 'mars'"]
    assert errs(f'[crowdsec]\n{ONE}remote = ["iot", "iot"]\n') == [E_REMOTE_DUP]
    assert errs(f'[crowdsec]\n{ONE}remote = 42\n') == [E_REMOTE]
    # the local API is never offered to the uplink
    assert errs(f'[crowdsec]\n{ONE}remote = ["wan"]\n') == [E_REMOTE_WAN]
    assert errs(MGMT + f'\n[crowdsec]\n{ONE}remote = ["mgmt"]\n') == []      # lab is not the uplink


def test_remote_needs_a_network_with_an_address_of_its_own():
    """The rule that opens tcp 8080 names the network's prefix: a dhcp (or pppoe) network's address
    comes from elsewhere, so swirlgate has no prefix to name. A dhcp network that is not the way out is
    refused for the same reason."""
    dhcp = NO_ADDR.replace('proto = "none"', 'proto = "dhcp"')
    assert errs(dhcp + f'\n[crowdsec]\n{ONE}remote = ["mgmt"]\n') == [E_REMOTE_NOADDR]


def test_unknown_key_is_reported_by_the_module():
    assert errs(f'[crowdsec]\n{ONE}colour = "red"\n') == ["crowdsec.colour: unknown key"]


def test_config_parse_itself_says_nothing_about_the_values():
    """The shared schema only checks that the section is a table; the owner says what is wrong
    (suricata's and zeek's way), so the console hears about a section from one place."""
    cfg, errors = config.loads('[crowdsec]\nban = 4\n')
    assert errors == []
    assert [str(e) for e in crowdsec.MODULE.validate(cfg)] == [E_BAN]


def test_a_section_that_is_not_a_table_is_refused_by_the_shared_parse():
    assert "crowdsec: must be a table" in [str(e) for e in config.loads("crowdsec = 4\n")[1]]


def test_an_unknown_section_name_is_still_refused():
    assert "crowdsec2: unknown section" in errs('[crowdsec2]\nban = "4h"\n')


def test_every_wrong_value_in_the_table_is_reported_at_once():
    e = errs('[crowdsec]\ncommunity = "yes"\nban = "5s"\nsources = ["syslog"]\nportscan = ["nope"]\n'
             'allow = ["0.0.0.0/0", "nope"]\noutbound = 1\nremote = ["wan"]\n')
    # the table's own problems, in key order; the cross-checks (zones, networks) wait for clean values
    assert e == [E_COMMUNITY, E_BAN_SHORT,
                 "crowdsec.sources: not one of sshd, console, suricata: 'syslog'",
                 "crowdsec.allow: '0.0.0.0/0' is every address there is: an allow entry may not cover "
                 "the whole world",
                 "crowdsec.allow: not an address or a network: 'nope'", E_OUTBOUND], e


def test_parse_is_the_path_the_module_uses():
    st, e = crowdsec.parse({"ban": "4h", "sources": ["sshd"]})
    assert e == [] and st.ban == "4h" and st.sources == ("sshd",)
    assert st.community == "share" and st.outbound is False and st.remote == ()


# --- the module itself, as it stands -------------------------------------------------------

def test_module_is_registered():
    from swirlgate.modules import all_modules
    assert "crowdsec" in [m.name for m in all_modules()]
    assert crowdsec.MODULE.reload(set()) == []


def test_apply_refuses_a_bad_crowdsec_section():
    from swirlgate import apply
    with pytest.raises(apply.ApplyError, match="crowdsec.ban: at least 1m"):
        apply.render(load(f'[crowdsec]\n{ONE}ban = "5s"\n')[0])


# --- render and reload -------------------------------------------------------------------

def render(extra: str):
    cfg, errors = load(extra)
    assert errors == [], errors
    return crowdsec.MODULE.render(cfg)


def test_absent_section_renders_nothing():
    assert render("") == {}


def test_defaults_render_the_engine_bouncer_and_two_sources():
    out = render("[crowdsec]\n")
    assert out[crowdsec.MARKER] == ""
    local = out[crowdsec.LOCAL]
    assert "acquisition_dir: /run/swirlgate/crowdsec/acquis.d" in local and 'acquisition_path: ""' in local
    assert "listen_uri: 127.0.0.1:8080" in local and "sharing: true" in local and "community: true" in local
    assert "set-only: true" in out[crowdsec.BOUNCER_LOCAL] and "api_key" not in out[crowdsec.BOUNCER_LOCAL]
    acq = sorted(p.name for p in out if p.parent == crowdsec.ACQ)
    assert acq == ["console.yaml", "sshd.yaml"]
    assert "_SYSTEMD_UNIT=swirlgate-web.service" in out[crowdsec.ACQ / "console.yaml"]
    assert "_SYSTEMD_UNIT=ssh.service" in out[crowdsec.ACQ / "sshd.yaml"]
    assert "duration: 4h" in out[crowdsec.PROFILES]


def test_community_choices():
    def flags(choice):
        return render(f'[crowdsec]\ncommunity = "{choice}"\n')[crowdsec.LOCAL]
    assert "sharing: false" in flags("receive") and "community: true" in flags("receive")
    assert "sharing: false" in flags("off") and "community: false" in flags("off")
    # blocklists is on by default, and it only means anything while the Central API is used
    assert "blocklists: true" in flags("share") and "blocklists: true" in flags("receive")
    assert "blocklists: false" in flags("off")


# --- blocklists: the Console's own lists ---------------------------------------------

def test_blocklists_default_true_with_a_central_api():
    assert section(ONE).blocklists is True
    assert errs(f'[crowdsec]\n{ONE}blocklists = false\n') == []
    assert section(f"{ONE}blocklists = false\n").blocklists is False
    assert errs(f'[crowdsec]\n{ONE}blocklists = "yes"\n') == [E_BLOCKLISTS]
    assert errs(f'[crowdsec]\n{ONE}blocklists = 1\n') == [E_BLOCKLISTS]


def test_blocklists_true_needs_the_central_api():
    """An unenrolled box pulls nothing either way, so the default is true; saying true next to
    community = "off" is a mistake worth naming."""
    assert errs(f'[crowdsec]\n{ONE}community = "off"\n') == []
    assert errs(f'[crowdsec]\n{ONE}community = "off"\nblocklists = true\n') == [E_BLOCKLISTS_API]
    assert errs(f'[crowdsec]\n{ONE}community = "off"\nblocklists = false\n') == []


def test_blocklists_renders_with_the_central_api():
    def local(extra):
        return render(f"[crowdsec]\n{extra}")[crowdsec.LOCAL]
    assert "blocklists: true" in local("")                    # default, community share
    assert "blocklists: false" in local("blocklists = false\n")
    assert "blocklists: true" in local('community = "receive"\n')
    assert "blocklists: false" in local('community = "off"\n')


def test_blocklists_is_in_the_state_the_sync_helper_reads():
    assert json.loads(render("[crowdsec]\n")[crowdsec.STATE])["blocklists"] is True
    got = json.loads(render(f"[crowdsec]\n{ONE}blocklists = false\n")[crowdsec.STATE])
    assert got["blocklists"] is False
    got = json.loads(render('[crowdsec]\ncommunity = "off"\n')[crowdsec.STATE])
    assert got["blocklists"] is False


# --- console_management: the Console's write path into this box ----------------------

def test_console_management_is_a_bool_off_by_default():
    assert section(ONE).console_management is False
    assert crowdsec.settings(load("[crowdsec]\n")[0]).console_management is False
    assert errs(f'[crowdsec]\n{ONE}console_management = true\n') == []
    assert section(f"{ONE}console_management = true\n").console_management is True
    assert errs(f'[crowdsec]\n{ONE}console_management = false\n') == []
    assert errs(f'[crowdsec]\n{ONE}console_management = "yes"\n') == [E_CONSOLE_MGMT]
    assert errs(f'[crowdsec]\n{ONE}console_management = 1\n') == [E_CONSOLE_MGMT]


def test_console_management_true_needs_the_central_api():
    """The Console is the Central API's web side: community "off" means there is no connection to it,
    so the key is refused there (and only when it is actually asked for — the default never fires)."""
    assert errs(f'[crowdsec]\n{ONE}community = "off"\n') == []
    assert errs(f'[crowdsec]\n{ONE}community = "off"\nconsole_management = true\n') == [E_CONSOLE_MGMT_API]
    assert errs(f'[crowdsec]\n{ONE}community = "off"\nconsole_management = false\n') == []
    assert errs(f'[crowdsec]\n{ONE}community = "receive"\nconsole_management = true\n') == []
    assert errs(f'[crowdsec]\n{ONE}community = "share"\nconsole_management = true\n') == []


def test_console_management_survives_the_load_dump_round_trip():
    cfg, errors = load('[crowdsec]\nconsole_management = true\n')
    assert errors == []
    again, errors2 = config.loads(config.dumps(cfg))
    assert errors2 == [] and again.extra == cfg.extra == {"crowdsec": {"console_management": True}}


def test_console_management_is_in_the_state_the_sync_helper_reads():
    assert json.loads(render("[crowdsec]\n")[crowdsec.STATE])["console_management"] is False
    got = json.loads(render(f"[crowdsec]\n{ONE}console_management = true\n")[crowdsec.STATE])
    assert got["console_management"] is True


def test_off_means_the_bouncer_takes_only_the_local_origins():
    """CrowdSec 1.8 ignores its own console_management switch, so the bouncer enforces it: off
    lists the origins it pulls (a Console decision, origin `console`, never reaches nftables)."""
    off = render("[crowdsec]\n")[crowdsec.BOUNCER_LOCAL]
    assert off.endswith("origins:\n  - crowdsec\n  - cscli\n  - CAPI\n  - lists\n  - appsec\n")
    assert "console" not in off.split("origins:")[1]
    on = render(f"[crowdsec]\n{ONE}console_management = true\n")[crowdsec.BOUNCER_LOCAL]
    assert "origins" not in on and on == crowdsec.BOUNCER_TEXT


def test_remote_listens_beyond_loopback():
    out = render('[crowdsec]\nremote = ["srv"]\n')
    assert "listen_uri: 0.0.0.0:8080" in out[crowdsec.LOCAL]


def test_portscan_and_suricata_acquisition():
    out = render('[crowdsec]\nportscan = ["wan"]\n[suricata]\nenabled = true\nnetworks = ["iot"]\n')
    assert "_TRANSPORT=kernel" in out[crowdsec.ACQ / "portscan.yaml"]
    assert "/var/log/suricata/eve.json" in out[crowdsec.ACQ / "suricata.yaml"]


def test_allow_is_the_inside_networks_and_the_owners_list_never_the_uplink():
    out = render('[crowdsec]\nallow = ["203.0.113.7", "2001:db8:1::/48"]\n')
    allow = json.loads(out[crowdsec.STATE])["allow"]
    assert "203.0.113.7/32" in allow and "2001:db8:1::/48" in allow
    cfg = load("")[0]
    wan = next(n for n in cfg.networks if n.name == "wan")
    assert str(wan.interface.network) not in allow
    for n in cfg.networks:
        if n.name != "wan":
            assert str(n.interface.network) in allow
    assert "2001:db8:1::/48" in out[crowdsec.TABLE] and "203.0.113.7/32" in out[crowdsec.TABLE]


def test_table_keeps_ban_sets_and_orders_outbound_first():
    text = render('[crowdsec]\noutbound = true\n')[crowdsec.TABLE]
    assert "flush set inet swirlgate_crowdsec ban_v4" not in text          # the bouncer's elements survive
    assert "flush set inet swirlgate_crowdsec allow_v4" in text
    fwd = [l for l in text.splitlines() if l.startswith("add rule inet swirlgate_crowdsec forward")]
    assert "daddr @ban_v4 drop" in fwd[0]                                # before the allow accept
    assert "ct direction original ip saddr @ban_v4 drop" in "\n".join(fwd)
    assert "daddr" not in render("[crowdsec]\n")[crowdsec.TABLE]


# --- the own-network guard -------------------------------------------------------

OWN_V4 = ("100.64.0.0/30", "192.168.30.0/24", "192.168.40.0/24", "192.168.50.0/24")


def own_elements(text: str, name: str) -> list[str]:
    line = next((l for l in text.splitlines() if l.startswith(f"add element inet swirlgate_crowdsec {name} ")), None)
    return [] if line is None else [x.strip() for x in line.split("{", 1)[1].rstrip("}").split(",")]


def test_own_sets_are_declared_and_empty_when_console_management_is_off():
    """The table's shape does not change between applies: the sets are there either way, and they are
    flushed so an old run's contents never survive turning the flag off."""
    text = render("[crowdsec]\n")[crowdsec.TABLE]
    assert "  set own_v4 { type ipv4_addr; flags interval; }" in text
    assert "  set own_v6 { type ipv6_addr; flags interval; }" in text
    assert "flush set inet swirlgate_crowdsec own_v4" in text
    assert "flush set inet swirlgate_crowdsec own_v6" in text
    assert own_elements(text, "own_v4") == [] and own_elements(text, "own_v6") == []


def test_own_sets_hold_the_boxs_own_networks_when_the_flag_is_on():
    """swirlgate.blockfeed.own_networks: every static network of the config (WAN included) and the
    WireGuard networks. Not CrowdSec's allowlist — the Console cannot reach these sets."""
    text = render('[crowdsec]\nconsole_management = true\n')[crowdsec.TABLE]
    assert own_elements(text, "own_v4") == sorted(OWN_V4, key=lambda s: ipaddress.ip_network(s))
    # The reference layout has no IPv6 address anywhere, so the v6 set stays empty (never a stale one).
    assert own_elements(text, "own_v6") == []
    assert not any(n in text for n in ("198.51.100.7", "203.0.113.0/28"))     # the owner's allow list is separate


def test_wireguard_networks_are_in_the_own_sets():
    out = render('[crowdsec]\nconsole_management = true\n[[wireguard]]\nname = "wg0"\n'
                 'address = "10.13.14.1/24"\naddress6 = "fd00::1/64"\nzone = "srv"\n')
    assert "10.13.14.0/24" in own_elements(out[crowdsec.TABLE], "own_v4")
    assert "fd00::/64" in own_elements(out[crowdsec.TABLE], "own_v6")


def own_before_ban(text: str, chain: str) -> None:
    """In one chain, every `@own_* accept` line comes before every `@ban_*` line (a chain with no ban
    rule at all — output without outbound — still has to carry the own accepts)."""
    lines = [l for l in text.splitlines() if l.startswith(f"add rule inet swirlgate_crowdsec {chain}")]
    own = [i for i, l in enumerate(lines) if "@own_v4 accept" in l or "@own_v6 accept" in l]
    ban = [i for i, l in enumerate(lines) if "@ban_v4" in l or "@ban_v6" in l]
    assert own, (chain, lines)
    assert not ban or max(own) < min(ban), (chain, lines)


def test_own_accepts_come_first_in_every_chain_when_the_flag_is_on():
    """Before the outbound drops and before the ban drops — in input, forward and output, so a Console
    decision naming one of these networks can never take effect."""
    for extra in ("console_management = true\n", "console_management = true\noutbound = true\n"):
        text = render(f"[crowdsec]\n{extra}")[crowdsec.TABLE]
        for chain in ("input", "forward", "output"):
            own_before_ban(text, chain)
        own = [l for l in text.splitlines() if "@own_v4 accept" in l]
        assert len(own) == 6 and all("ip saddr" in l or "ip daddr" in l for l in own)


def test_no_own_rules_when_the_flag_is_off():
    """With the flag off the sets are declared and flushed (so an old run's contents never survive),
    and no own rule is added anywhere: the shape of the chains does not depend on the flag."""
    text = render("[crowdsec]\n")[crowdsec.TABLE]
    assert "  set own_v4 { type ipv4_addr; flags interval; }" in text
    assert "  set own_v6 { type ipv6_addr; flags interval; }" in text
    assert "flush set inet swirlgate_crowdsec own_v4" in text
    assert "flush set inet swirlgate_crowdsec own_v6" in text
    assert "@own_v4" not in text and "@own_v6" not in text         # no rule references them
    for chain in ("input", "forward", "output"):
        lines = [l for l in text.splitlines() if l.startswith(f"add rule inet swirlgate_crowdsec {chain}")]
        assert all("@own_" not in l for l in lines)


def test_own_networks_are_not_added_to_crowdsecs_allowlist():
    """The guard is swirlgate's nft sets alone. Turning the flag on changes
    nothing about what goes to CrowdSec — not the cscli allowlist (state.json's allow list) and not the
    table's allow_v4 set, which stay exactly as they were with the flag off."""
    off = load('[crowdsec]\nallow = ["198.51.100.7"]\n')[1]
    on_out = render('[crowdsec]\nconsole_management = true\nallow = ["198.51.100.7"]\n')
    off_out = render('[crowdsec]\nallow = ["198.51.100.7"]\n')
    assert off == []
    assert json.loads(on_out[crowdsec.STATE])["allow"] == json.loads(off_out[crowdsec.STATE])["allow"]
    def elements(text: str, name: str) -> list[str]:
        return own_elements(text, name)
    assert elements(on_out[crowdsec.TABLE], "allow_v4") == elements(off_out[crowdsec.TABLE], "allow_v4")
    assert "198.51.100.7/32" in elements(on_out[crowdsec.TABLE], "allow_v4")
    # The guard sets are separate from the allow list: the uplink is never allowed, the inside networks
    # always are, and the owner's extra address is the only other entry.
    allow = json.loads(on_out[crowdsec.STATE])["allow"]
    assert "100.64.0.0/30" not in allow
    assert {"192.168.30.0/24", "192.168.40.0/24", "192.168.50.0/24", "198.51.100.7/32"} <= set(allow)


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_nft_accepts_the_crowdsec_table_with_the_own_guard(tmp_path):
    """`nft -c` parses without touching the kernel's ruleset; it needs root, so it is skipped otherwise."""
    f = tmp_path / "crowdsec.nft"
    f.write_text(render('[crowdsec]\nconsole_management = true\noutbound = true\n')[crowdsec.TABLE])
    r = subprocess.run(["sudo", "-n", "nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if r.returncode != 0 and "nft" not in r.stderr.split(":", 1)[0] and "Error:" not in r.stderr:
        pytest.skip(f"cannot run nft as root here: {r.stderr.strip()[:80]}")
    assert r.returncode == 0, r.stderr


# --- the install script itself (packaging/lib/crowdsec-setup) ------------------------------------

SETUP_SCRIPT = Path(__file__).resolve().parents[1] / "packaging" / "lib" / "crowdsec-setup"


def test_crowdsec_setup_runs_nothing_that_needs_the_local_api():
    """At install time the engine never starts (the drop-ins' ConditionPathExists), so the local
    API answers nothing. `cscli allowlists` and `cscli decisions` talk to it and wait it out, which
    would stall the add-on install for minutes. The allowlist is crowdsec_sync's
    job on the first reload with the engine running (tests/test_crowdsec_sync.py)."""
    lines = [l.strip() for l in SETUP_SCRIPT.read_text().splitlines()]
    code = [l for l in lines if l and not l.startswith("#")]
    for line in code:
        if "cscli" in line:
            for needs_lapi in ("allowlists", "decisions"):
                assert needs_lapi not in line, \
                    f"{SETUP_SCRIPT.name}: cscli {needs_lapi} needs the local API: {line}"
    assert any("allowlist" in l for l in lines if l.startswith("#"))      # the script says where it is made


def test_reload_runs_the_sync_helper_with_engine_only_when_its_files_changed():
    sync = ["python3", "-m", "swirlgate.crowdsec_sync"]
    assert crowdsec.MODULE.reload({Path("/run/swirlgate/nftables.nft")}) == []
    assert crowdsec.MODULE.reload({crowdsec.TABLE}) == [sync]
    assert crowdsec.MODULE.reload({crowdsec.STATE, crowdsec.BOUNCER_LOCAL}) == [sync + ["--bouncer"]]
    assert crowdsec.MODULE.reload({crowdsec.LOCAL, crowdsec.BOUNCER_LOCAL}) == [sync + ["--engine", "--bouncer"]]
    assert crowdsec.MODULE.reload({crowdsec.LOCAL}) == [sync + ["--engine"]]
    assert crowdsec.MODULE.reload({crowdsec.ACQ / "sshd.yaml"}) == [sync + ["--engine"]]
    assert crowdsec.MODULE.reload({crowdsec.MARKER}) == [sync]            # removed = section gone
