"""The Status page: the system strip, the traffic cards, the rate columns, the auto-refresh link.

The fake /proc + /sys tree from test_sysinfo drives the figures; the sampler is handed to create_app
and sampled by hand, so the rates are exact and no thread runs.
"""
import re
import shutil

from fastapi.testclient import TestClient

from swirlgate import setup_code, sysinfo
from swirlgate.web.app import create_app, fmt_bps, fmt_dur, fmt_pct
from swirlgate.web.staging import Staging
from tests.conftest import EXAMPLE
from tests.test_sysinfo import coretemp_box, set_net, write
from tests.web_util import PASSWORD, FakePriv

# the reference layout with wan dialed over PPPoE: its device is ppp-wan, not lan1
PPP = (EXAMPLE.read_text()
       .replace('name = "wan"\nports = ["lan1"]\naddress = "100.64.0.2/30"\ngateway = "100.64.0.1"',
                'name = "wan"\nports = ["lan1"]\nproto = "pppoe"\nusername = "demo@example.net"')
       .replace('[[route]]\ntarget = "10.9.0.0/24"\nvia = "100.64.0.1"\n', ""))


def console(base, sysroot=None, running_text=None):
    """A signed-in console whose fake /proc + /sys tree is `base`/root — one `base` per case,
    because the state dir holds the account: two apps in one dir is a signed-out app."""
    sysroot = sysroot or base / "root"
    running = base / "etc/swirlgate.toml"
    running.parent.mkdir(parents=True, exist_ok=True)
    running.write_text(running_text or EXAMPLE.read_text())
    sampler = sysinfo.Sampler(sysroot)
    stage = Staging(base / "console", running=running, priv=FakePriv())
    client = TestClient(create_app(base / "console", stage, sys_root=sysroot, sampler=sampler),
                        base_url="https://swirlgate.test")
    code = setup_code.ensure(base / "console")
    r = client.post("/setup", data={"code": code, "username": "admin", "password": PASSWORD,
                                    "password2": PASSWORD}, follow_redirects=False)
    assert r.status_code == 303
    return client, sampler


def set_cpu(sysroot, user: int, idle: int):
    write(sysroot, "proc/stat", f"cpu  {user} 0 0 {idle} 0 0 0 0\n")


def card_class(html: str, label: str) -> str:
    """The colour class of the card labelled `label`; "no card" when there is none."""
    found = re.search(rf'<div class="card([^"]*)">\s*<div class="label">{re.escape(label)}</div>', html)
    return found.group(1).strip() if found else "no card"


def test_the_strip_shows_every_figure(tmp_path):
    base = tmp_path / "coretemp"
    coretemp_box(base / "root")
    client, sampler = console(base)
    set_cpu(base / "root", 100, 400)
    set_net(base / "root", "lan1", 1000, 500)
    sampler.sample(0.0)
    set_cpu(base / "root", 160, 440)
    set_net(base / "root", "lan1", 3000, 1500)
    sampler.sample(5.0)
    r = client.get("/")
    assert r.status_code == 200 and "The running config has problems" not in r.text
    html = r.text
    assert card_class(html, "CPU") == "" and "60%" in html          # 60 busy ticks of 100
    assert "load 0.42 0.31 0.25" in html
    assert card_class(html, "Memory") == "" and "43% used" in html and "GiB" in html
    assert card_class(html, "CPU temperature") == "" and "47.0 °C" in html
    assert "hottest core 55.0 °C" in html
    assert card_class(html, "NVMe temperature") == "" and "36.0 °C" in html
    assert card_class(html, "Uptime") == "" and "1d 10h" in html    # 123456 s
    assert "↓ 3.2 kb/s ↑ 1.6 kb/s" in html                          # the wan card, on lan1
    assert "<th>Rate in</th>" in html and "<th>Rate out</th>" in html
    assert "style=" not in html                                     # strict CSP: classes only


def test_a_tree_with_no_hwmon_has_no_temperature_cards(tmp_path):
    base = tmp_path / "nohwmon"
    coretemp_box(base / "root")
    shutil.rmtree(base / "root" / "sys/class/hwmon")
    client, _ = console(base)
    html = client.get("/").text
    assert card_class(html, "CPU temperature") == "no card"
    assert card_class(html, "NVMe temperature") == "no card"
    assert card_class(html, "Memory") == "" and card_class(html, "Uptime") == ""


def test_nothing_to_read_gives_no_system_cards(tmp_path):
    client, _ = console(tmp_path / "empty")
    html = client.get("/").text
    for label in ("CPU", "Memory", "Uptime"):
        assert card_class(html, label) == "no card"
    assert "↓ — ↑ —" in html                                        # the traffic cards still show


def test_the_card_colour_at_its_thresholds(tmp_path):
    for value, colour in ((79.9, ""), (80.0, "warn"), (89.9, "warn"), (90.0, "crit")):
        root = tmp_path / f"temp{value}" / "root"
        write(root, "sys/class/hwmon/hwmon0/name", "coretemp\n")
        write(root, "sys/class/hwmon/hwmon0/temp1_label", "Package id 0\n")
        write(root, "sys/class/hwmon/hwmon0/temp1_input", f"{int(value * 1000)}\n")
        client, _ = console(tmp_path / f"temp{value}")
        assert card_class(client.get("/").text, "CPU temperature") == colour, value


def test_the_memory_card_at_its_thresholds(tmp_path):
    # the colour follows the number the card prints: 79.999% is shown as 80%, and is warn
    for available, colour in ((21000, ""), (20001, "warn"), (20000, "warn"), (5000, "crit")):
        root = tmp_path / f"mem{available}" / "root"
        write(root, "proc/meminfo", f"MemTotal: 100000 kB\nMemAvailable: {available} kB\n")
        client, _ = console(tmp_path / f"mem{available}")
        assert card_class(client.get("/").text, "Memory") == colour, available


def test_the_cpu_card_at_its_thresholds(tmp_path):
    for busy, colour in ((79, ""), (80, "warn"), (95, "crit")):
        root = tmp_path / f"cpu{busy}" / "root"
        client, sampler = console(tmp_path / f"cpu{busy}")
        set_cpu(root, 0, 100)                                       # 100 ticks of idle first
        sampler.sample(0.0)
        set_cpu(root, busy, 200 - busy)                             # Δtotal 100, Δbusy `busy`
        sampler.sample(5.0)
        assert card_class(client.get("/").text, "CPU") == colour, busy


def test_a_pppoe_network_is_measured_on_its_ppp_device(tmp_path):
    base = tmp_path / "pppoe"
    client, sampler = console(base, running_text=PPP)
    set_net(base / "root", "ppp-wan", 1000, 1000)
    sampler.sample(0.0)
    set_net(base / "root", "ppp-wan", 2000, 3000)
    sampler.sample(5.0)
    html = client.get("/").text
    assert "The running config has problems" not in html
    assert "↓ 1.6 kb/s ↑ 3.2 kb/s" in html and "<code>ppp-wan</code>" in html
    assert "↓ — ↑ —" in html                                        # the lan networks have nothing


def test_the_rate_columns_next_to_the_totals(tmp_path):
    base = tmp_path / "rates"
    client, sampler = console(base)
    set_net(base / "root", "lan2", 0, 0)
    sampler.sample(0.0)
    set_net(base / "root", "lan2", 1_250_000, 0)                          # 2 Mb/s in, nothing out
    sampler.sample(5.0)
    row = client.get("/").text.split("<td>lan2</td>")[1].split("</tr>")[0]
    assert "2.0 Mb/s" in row and "0 b/s" in row


def test_auto_refresh_is_only_every_ten_seconds(tmp_path):
    client, _ = console(tmp_path / "refresh")
    # on by default; ?refresh=0 is the Stop link
    for url in ("/", "/?refresh=10", "/?auto=1"):
        page = client.get(url).text
        assert '<meta http-equiv="refresh" content="10; url=/?auto=1">' in page and "Stop auto-refresh" in page
    stopped = client.get("/?refresh=0").text
    assert 'http-equiv="refresh"' not in stopped and "Auto-refresh 10 s" in stopped
    for other in ("1", "600", "off"):          # never faster or slower than 10 s, whatever is asked
        assert 'content="10; url=/?auto=1"' in client.get(f"/?refresh={other}").text


def test_the_number_formats():
    assert fmt_bps(None) == "—" and fmt_bps(0) == "0 b/s" and fmt_bps(999) == "999 b/s"
    assert fmt_bps(1000) == "1.0 kb/s" and fmt_bps(1_500_000) == "1.5 Mb/s"
    assert fmt_bps(2_400_000_000) == "2.4 Gb/s"                  # decimal: a NIC is not a disk
    assert fmt_bps(999.6) == "1.0 kb/s"                           # never "1000 b/s"
    assert fmt_dur(None) == "—" and fmt_dur(45) == "45s" and fmt_dur(90) == "1m 30s"
    assert fmt_dur(3600) == "1h 0m" and fmt_dur(90000) == "1d 1h"
    assert fmt_pct(None) == "—" and fmt_pct(43.49) == "43%"


def test_a_viewer_sees_the_page_and_the_csp_is_unchanged(tmp_path):
    client, _ = console(tmp_path / "viewer")
    csrf = client.get("/").text.split('name="csrf" value="')[1].split('"')[0]
    client.post("/users", data={"csrf": csrf, "username": "eve", "password": PASSWORD, "role": "viewer"})
    client.post("/logout", data={"csrf": csrf})
    client.post("/login", data={"username": "eve", "password": PASSWORD})
    r = client.get("/?refresh=10")
    assert r.status_code == 200 and "Stop auto-refresh" in r.text
    csp = r.headers["content-security-policy"]
    assert csp == client.get("/ports").headers["content-security-policy"]
    assert "unsafe-inline" not in csp and "default-src 'self'" in csp


def test_a_sparkline_appears_only_once_there_are_two_samples(tmp_path):
    base = tmp_path / "spark"
    root = base / "root"
    client, sampler = console(base)
    assert 'class="spark"' not in client.get("/").text       # one sample is not a shape
    set_cpu(root, 0, 100)
    set_net(root, "lan1", 0, 0)
    sampler.sample(0.0)
    set_cpu(root, 40, 160)
    set_net(root, "lan1", 5000, 1000)
    sampler.sample(5.0)
    set_cpu(root, 80, 220)
    sampler.sample(10.0)
    html = client.get("/").text
    assert html.count('class="spark"') == 2                  # the CPU card and the one link that moved
    assert 'aria-hidden="true"' in html and "<polyline " in html and "style=" not in html
    assert 'points="0.0,0.0 120.0,24.0"' in html             # down, on the scale the pair shares
    assert 'points="0.0,19.2 120.0,24.0"' in html            # up: 1600 of the same 8000 bit/s
    assert 'points="0.0,14.4 120.0,14.4"' in html            # CPU, on its own 0-100 scale


def steady(html: str, now: str) -> str:
    """The hidden widest form printed beside the line that reads `now`; "" when it has none."""
    found = re.search(rf'<span class="steady"><span>{re.escape(now)}</span>'
                      r'<span class="ghost" aria-hidden="true">([^<]*)</span></span>', html)
    return found.group(1) if found else ""


def test_a_card_keeps_its_width_while_its_figures_change(tmp_path):
    """Every line whose figures move on a refresh sits in one grid cell with its widest form
    (hidden, out of the accessibility tree), so 5% → 100% or 980 b/s → 999.9 Mb/s does not
    resize the card, and the slack is after the line, not between a figure and its unit."""
    import json
    base = tmp_path / "steady"
    root = base / "root"
    coretemp_box(root)
    write(root, "sys/block/vda/stat", "1 0 8 1 100 0 20480 5 0 6 6 0 0 0 0 0 0\n")
    write(root, "run/swirlgate/storage.json", json.dumps({"disk": "vda", "mode": "disk"}))
    client, sampler = console(base)
    set_cpu(root, 100, 400)
    set_net(root, "lan1", 1000, 500)
    sampler.sample(0.0)
    set_cpu(root, 160, 440)
    set_net(root, "lan1", 3000, 1500)
    sampler.sample(5.0)
    html = client.get("/").text
    assert steady(html, "60%") == "100%"
    assert steady(html, "load 0.42 0.31 0.25") == "load 99.99 99.99 99.99"
    assert re.search(r"<span>[\d.]+ GiB / ([\d.]+ GiB)</span><span class=\"ghost\" aria-hidden=\"true\">"
                     r"1023\.9 MiB / \1</span>", html)                 # the total is the box's own
    assert steady(html, "43% used") == "100% used"
    assert steady(html, "47.0 °C") == "105.5 °C" and steady(html, "36.0 °C") == "105.5 °C"
    assert steady(html, "hottest core 55.0 °C") == "hottest core 105.5 °C"
    assert steady(html, "1d 10h") == "999d 23h"
    assert steady(html, "↓ 3.2 kb/s ↑ 1.6 kb/s") == "↓ 999.9 Mb/s ↑ 999.9 Mb/s"
    assert steady(html, "↓ — ↑ —") == "↓ 999.9 Mb/s ↑ 999.9 Mb/s"      # a link not measured yet
    # the disk-writes card in four rows: the total and the logs' place are lines of their own
    assert re.search(r"since boot</span></span></div>\s*<div class=\"sub\">logs on disk</div>", html)
    assert " · " not in html.split("Disk writes", 1)[1].split("</div>\n  </div>", 1)[0]
    assert "style=" not in html                                     # strict CSP: classes only


def test_the_card_is_four_rows_and_the_widest_form_is_hidden():
    from pathlib import Path
    css = (Path(__file__).parent.parent / "swirlgate/web/static/style.css").read_text()
    card = css.split("\n.card {", 1)[1].split("}", 1)[0]
    assert "min-height: calc(var(--text-xs) * var(--leading) + (var(--text-lg) + var(--text-sm))" in card
    assert "+ var(--space-2) + 24px" in card                         # the fourth row: a sparkline's room
    assert ".card > div { white-space: nowrap; }" in css             # no line wraps into a fifth row
    assert ".steady > span { grid-area: 1 / 1; }" in css
    assert ".steady > .ghost { visibility: hidden; }" in css


def fake_disk(monkeypatch, used: int, free: int):
    class St:
        f_frsize, f_blocks, f_bfree, f_bavail = 1 << 20, used + free, free, free
    monkeypatch.setattr(sysinfo.os, "statvfs", lambda path: St)


def test_the_disk_card_at_its_thresholds(tmp_path, monkeypatch):
    # coloured by the whole number it prints, as the memory card is
    for used, colour in ((844, ""), (846, "warn"), (944, "warn"), (946, "crit")):
        fake_disk(monkeypatch, used, 1000 - used)
        client, _ = console(tmp_path / f"disk{used}")
        html = client.get("/").text
        assert card_class(html, "Disk") == colour, used
    assert "946.0 MiB" in html and "1000.0 MiB" in html and "95% used" in html


def test_a_filesystem_that_cannot_be_asked_has_no_disk_card(tmp_path, monkeypatch):
    def refuse(path):
        raise OSError("no such filesystem")
    monkeypatch.setattr(sysinfo.os, "statvfs", refuse)
    client, _ = console(tmp_path / "nodisk")
    assert card_class(client.get("/").text, "Disk") == "no card"


def test_the_tracked_connections_card_at_its_thresholds(tmp_path):
    for count, colour in ((794, ""), (796, "warn"), (944, "warn"), (946, "crit")):
        root = tmp_path / f"ct{count}" / "root"
        write(root, "proc/sys/net/netfilter/nf_conntrack_count", f"{count}\n")
        write(root, "proc/sys/net/netfilter/nf_conntrack_max", "1000\n")
        client, _ = console(tmp_path / f"ct{count}")
        html = client.get("/").text
        assert card_class(html, "Tracked connections") == colour, count
    assert "95% of 1000" in html
    client, _ = console(tmp_path / "untracked")
    assert card_class(client.get("/").text, "Tracked connections") == "no card"


def test_the_fans_card_shows_the_fastest_and_names_the_slowest(tmp_path):
    root = tmp_path / "one" / "root"
    write(root, "sys/class/hwmon/hwmon0/name", "nct6798\n")
    write(root, "sys/class/hwmon/hwmon0/fan1_input", "1180\n")
    client, _ = console(tmp_path / "one")
    html = client.get("/").text
    assert card_class(html, "Fans") == "" and "1180 rpm" in html and "slowest" not in html
    root = tmp_path / "two" / "root"
    write(root, "sys/class/hwmon/hwmon0/name", "nct6798\n")
    write(root, "sys/class/hwmon/hwmon0/fan1_input", "1180\n")
    write(root, "sys/class/hwmon/hwmon0/fan2_input", "0\n")
    client, _ = console(tmp_path / "two")
    html = client.get("/").text
    assert "1180 rpm" in html and "2 fans · slowest 0 rpm" in html
    client, _ = console(tmp_path / "fanless")
    assert card_class(client.get("/").text, "Fans") == "no card"
