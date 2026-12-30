"""The menus: which sub-menu entry and which tab each page marks, for an admin and a viewer, with and without the
add-ons. A sub-menu entry can stand for several pages, which show as a strip of tabs under the sub-menu."""
import re

import pytest

from tests.web_util import env, viewer  # noqa: F401

ADDONS = ("openvpn", "ipsec")
# group in the header, the entry's address and label, its tabs
GROUPED = [
    ("Firewall", "/firewall/quarantine", "Blocking",
     ["/firewall/quarantine", "/firewall/feeds", "/firewall/countries", "/firewall/canary"]),
    ("Network", "/dns", "Names", ["/dns", "/adblock", "/dhcp", "/mdns", "/ddns"]),
    ("Network", "/wireguard", "VPN", ["/wireguard", "/openvpn", "/ipsec"]),
    ("System", "/updates", "Maintenance", ["/updates", "/snapshots", "/history", "/backup", "/export"]),
]
SINGLE = [("Network", p) for p in ("/networks", "/ports", "/ntp", "/upnp", "/multiwan", "/networks/sqm", "/networks/ipv6")] + \
         [("Firewall", p) for p in ("/firewall", "/firewall/rules", "/firewall/redirects", "/firewall/actions")] + \
         [("System", p) for p in ("/general", "/users", "/notifications", "/certificate")]
MOVED = [(group, entry, label, tabs, path) for group, entry, label, tabs in GROUPED for path in tabs]


def nav(html, cls):
    found = re.search(rf'<nav class="{cls}"[^>]*>(.*?)</nav>', html, re.S)
    return found.group(1) if found else None


def links(part):
    return re.findall(r'<a href="([^"]+)"', part)


def active(part):
    return re.findall(r'<a href="([^"]+)" class="active"', part)


def group_marked(html):
    return re.findall(r'class="active">([^<]+?)(?: <|<)', html.split("<header>")[1].split("</header>")[0])


@pytest.mark.parametrize("who", ["env", "viewer"])
@pytest.mark.parametrize("group,entry,label,tabs,path", MOVED)
def test_a_page_of_a_group_marks_its_entry_and_its_tab(request, who, group, entry, label, tabs, path):
    client, csrf, stage, *_ = request.getfixturevalue(who)
    stage.priv.installed |= set(ADDONS)
    html = client.get(path, follow_redirects=False).text
    assert group_marked(html) == [group]
    sub, strip = nav(html, "subnav"), nav(html, "tabs")
    assert active(sub) == [entry] and f'<a href="{entry}" class="active">{label}</a>' in sub
    assert not (set(tabs) - {entry}) & set(links(sub))          # the other pages are tabs, not entries
    assert links(strip) == tabs and active(strip) == [path]
    assert f'aria-label="{label}"' in html


@pytest.mark.parametrize("who", ["env", "viewer"])
@pytest.mark.parametrize("group,path", SINGLE)
def test_a_page_of_its_own_marks_itself_and_shows_no_strip(request, who, group, path):
    client, *_ = request.getfixturevalue(who)
    html = client.get(path).text
    assert group_marked(html) == [group]
    assert active(nav(html, "subnav")) == [path] and nav(html, "tabs") is None


def test_the_vpn_entry_shows_the_tunnels_that_are_installed(env, monkeypatch):
    from swirlgate.web import app as web_app
    monkeypatch.setattr(web_app, "ADDONS_CACHE_SECS", -1)          # every page asks again
    client, csrf, stage, priv, _ = env
    html = client.get("/wireguard").text                       # WireGuard alone: the entry, and no strip of one
    assert '<a href="/wireguard" class="active">VPN</a>' in nav(html, "subnav") and nav(html, "tabs") is None
    for name in ADDONS:
        assert client.get(f"/{name}", follow_redirects=False).headers["location"] == "/addons"
    priv.installed.add("ipsec")
    assert links(nav(client.get("/wireguard").text, "tabs")) == ["/wireguard", "/ipsec"]
    priv.installed.add("openvpn")
    assert links(nav(client.get("/wireguard").text, "tabs")) == ["/wireguard", "/openvpn", "/ipsec"]
    addons = client.get("/addons").text
    assert not {"/openvpn", "/ipsec"} & set(links(nav(addons, "subnav")))        # they are under Network
    assert 'action="/addons/openvpn/remove' in addons                          # and installed and removed here


def test_one_confirmed_version_keeps_the_history_tab(env, tmp_path):
    client, csrf, stage, priv, _ = env
    kept = tmp_path / "var/lib/swirlgate/history"
    kept.mkdir(parents=True, exist_ok=True)
    (kept / "20260101-100000.toml").write_text(stage.running_text())
    html = client.get("/history/20260101-100000").text
    assert active(nav(html, "subnav")) == ["/updates"] and active(nav(html, "tabs")) == ["/history"]


def test_a_refused_form_keeps_its_tab(env):
    client, csrf, *_ = env
    r = client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": "no", "name": "", "note": ""})
    assert r.status_code == 400
    assert active(nav(r.text, "subnav")) == ["/firewall/quarantine"] == active(nav(r.text, "tabs"))


def test_a_viewer_is_offered_no_page_that_refuses_them(viewer):
    """Every entry and tab a viewer sees opens for them."""
    client, csrf, stage = viewer
    stage.priv.installed |= {"suricata", "zeek", "crowdsec", "openvpn", "ipsec", "ups", "metrics"}
    seen = set()
    for start in ("/", "/networks", "/firewall", "/addons", "/brain", "/changes", "/general"):
        for path in links(nav(client.get(start).text, "subnav")):
            strip = nav(client.get(path).text, "tabs")
            seen |= {path, *(links(strip) if strip else ())}
    assert len(seen) > 30 and not seen & {"/audit", "/logs", "/mcp-tokens"}
    assert {p: client.get(p, follow_redirects=False).status_code for p in seen} == dict.fromkeys(seen, 200)
