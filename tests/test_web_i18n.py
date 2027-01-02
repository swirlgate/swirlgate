"""Each console user sees the console in their own language.

The frame: a `language` column (default 'en'), the account page's Language form, POST
/account/language (csrf + origin, any signed-in role, own account only, an unknown value gets 400),
the catalog installed per request from the signed-in user, and `<html lang>` following the choice.
The login and setup pages have no user to ask: they take the language the browser last had, and the source language
without one.

The tr catalog here is a handful of labels compiled into a temp locale dir: the repo's own tr .po
is checked in its own section. A box whose .mo is missing (a source tree, before the build compiles it) must
still serve pages — in English.
"""
import functools
import html
import re
import struct
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from swirlgate import apply, brain_reports, db, sources
from swirlgate.addons import REGISTRY, install
from swirlgate.config import Ipv6, Network, Zone
from swirlgate.web.app import FAIL_LIMIT
from tests.ssh_test_keys import ED
from tests.web_util import PASSWORD, csrf_of, env, viewer, was  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent
MSGFMT = ROOT / "tools" / "msgfmt.py"

TR_PO = '''\
msgid ""
msgstr ""
"Content-Type: text/plain; charset=UTF-8\\n"

msgid "Sign out"
msgstr "Çıkış yap"

msgid "Status"
msgstr "Durum"
'''


@pytest.fixture
def tr_catalog(tmp_path, monkeypatch):
    """A tr catalog the console can read: compiled into a temp locale dir and pointed at.

    app.catalog() caches by language, so the cache goes with the patched directory.
    """
    from swirlgate.web import app as web_app
    lc = tmp_path / "tr" / "LC_MESSAGES"
    lc.mkdir(parents=True)
    po = lc / "swirlgate.po"
    po.write_text(TR_PO, encoding="utf-8")
    r = subprocess.run([sys.executable, str(MSGFMT), str(po), str(lc / "swirlgate.mo")],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    monkeypatch.setattr(web_app, "LOCALE_DIR", tmp_path)
    monkeypatch.setattr(web_app, "_catalogs", {})
    return tmp_path


def set_language(client, csrf, language):
    return client.post("/account/language", data={"csrf": csrf, "language": language},
                       follow_redirects=False)


def test_the_account_page_offers_the_two_languages(env):
    client, *_ = env
    page = client.get("/account").text
    assert 'name="language" value="en"' in page and 'name="language" value="tr"' in page
    assert "English" in page and "Türkçe" in page


def test_an_en_user_sees_english_and_lang_en(env):
    client, *_ = env
    page = client.get("/").text
    assert '<html lang="en"' in page
    assert ">Sign out<" in page and ">Status<" in page


def test_a_tr_user_sees_turkish_menu_labels_and_lang_tr(env, tr_catalog):
    client, csrf, *_ = env
    assert set_language(client, csrf, "tr").status_code == 303
    page = client.get("/").text
    assert '<html lang="tr"' in page
    assert ">Çıkış yap<" in page and ">Durum<" in page
    assert ">Sign out<" not in page


def test_the_choice_survives_a_new_session(env, tr_catalog):
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    client.post("/logout", data={"csrf": csrf})
    client.post("/login", data={"username": "admin", "password": PASSWORD})
    assert '<html lang="tr"' in client.get("/").text
    assert ">Çıkış yap<" in client.get("/account").text


def test_a_viewer_can_pick_their_own_language(viewer, tr_catalog):
    client, csrf, *_ = viewer
    assert set_language(client, csrf, "tr").status_code == 303
    assert '<html lang="tr"' in client.get("/").text


def test_one_users_choice_does_not_change_another_s(viewer, tr_catalog):
    """eve (from the viewer fixture) picks tr; a second client signed in as admin stays en.
    Each page carries its own user's language, and the stored choices stay apart."""
    eve, eve_csrf, stage, *_ = viewer
    set_language(eve, eve_csrf, "tr")
    assert '<html lang="tr"' in eve.get("/").text
    admin = TestClient(eve.app, base_url="https://swirlgate.test")
    admin.post("/login", data={"username": "admin", "password": PASSWORD})
    assert '<html lang="en"' in admin.get("/").text
    assert ">Sign out<" in admin.get("/").text
    assert '<html lang="tr"' in eve.get("/").text


def test_an_unknown_language_gets_400_and_the_page_says_so(env):
    client, csrf, *_ = env
    r = set_language(client, csrf, "de")
    assert r.status_code == 400
    assert "English or Türkçe" in r.text
    assert '<html lang="en"' in client.get("/account").text      # nothing changed


def test_the_post_without_csrf_is_refused(env):
    client, *_ = env
    assert client.post("/account/language", data={"language": "tr"}).status_code == 403
    assert '<html lang="en"' in client.get("/account").text


def test_the_post_from_another_origin_is_refused(env):
    client, csrf, *_ = env
    r = client.post("/account/language", data={"csrf": csrf, "language": "tr"},
                    headers={"origin": "https://elsewhere.test"})
    assert r.status_code == 403


def test_the_signed_out_pages_are_in_the_language_the_browser_last_had(env, real_tr):
    """The setup and sign-in pages have no user to ask. A browser that never chose a language gets the source language;
    one whose user chose Turkish keeps it across the sign-out, by the look cookie."""
    client, csrf, *_ = env
    client.post("/logout", data={"csrf": csrf})
    page = client.get("/login").text
    assert '<html lang="en">' in page and "<h1>Sign in</h1>" in page
    client.post("/login", data={"username": "admin", "password": PASSWORD})
    set_language(client, csrf_of(client), "tr")
    client.post("/logout", data={"csrf": csrf_of(client)})
    page = client.get("/login").text
    assert '<html lang="tr"' in page and "<h1>Oturum aç</h1>" in page and "Sign in" not in page
    r = client.post("/login", data={"username": "admin", "password": "not-the-password"})
    assert r.status_code == 401 and "Kullanıcı adı ya da şifre yanlış." in r.text


def test_a_box_with_no_tr_catalog_falls_back_to_english(env, monkeypatch):
    """A .mo that is not there (a source tree, before the build compiles it) must not break a page."""
    from swirlgate.web import app as web_app
    monkeypatch.setattr(web_app, "LOCALE_DIR", Path("/nonexistent-locale"))
    monkeypatch.setattr(web_app, "_catalogs", {})
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    page = client.get("/").text
    assert '<html lang="tr"' in page           # the user's choice still shows on the page
    assert ">Sign out<" in page                # ... and the words are English


# --- what the Jinja i18n frame lets a template write --------------------------------------------

def _jinja_env(seen: list[str] | None = None):
    import jinja2
    from jinja2.ext import i18n
    env = jinja2.Environment(extensions=[i18n], autoescape=True)

    def gettext(s: str) -> str:
        if seen is not None:
            seen.append(s)
        return "⟦" + s + "⟧"
    env.install_gettext_callables(gettext, lambda s, p, n: "⟦" + (s if n == 1 else p) + "⟧")
    return env


def test_trans_wraps_a_plain_sentence():
    out = _jinja_env().from_string('{% trans %}Sign out{% endtrans %}').render()
    assert out == "⟦Sign out⟧"


def test_trans_keeps_a_named_placeholder_out_of_the_catalog():
    seen: list[str] = []
    out = _jinja_env(seen).from_string(
        '{% trans name="wan" %}The port {{ name }} is renamed at the next boot{% endtrans %}'
    ).render()
    assert seen == ["The port %(name)s is renamed at the next boot"]   # the catalog key
    assert out == "⟦The port wan is renamed at the next boot⟧"


def test_html_inside_a_sentence_stays_in_the_catalog():
    seen: list[str] = []
    out = _jinja_env(seen).from_string(
        '{% trans %}<a href="/x">Confirm it</a> before the countdown ends.{% endtrans %}').render()
    assert seen == ['<a href="/x">Confirm it</a> before the countdown ends.']
    assert out == '⟦<a href="/x">Confirm it</a> before the countdown ends.⟧'


# --- base.html fully wrapped, the tr catalog, the pseudo-locale check ------------

TR_DIR = ROOT / "swirlgate" / "web" / "locale" / "tr" / "LC_MESSAGES"
TR_PO_PATH = TR_DIR / "swirlgate.po"

# words that may sit outside the pseudo-locale marks: product names, which pages print as names
# (including swirlgate itself, in the footer and the brand link).
PRODUCT_NAMES = {"CrowdSec", "Suricata", "Zeek", "WireGuard", "PPPoE", "DNS", "DHCP", "NTP", "SQM",
                 "MCP", "swirlgate",
                 # the names a page offers as a preset: the DoH providers on the DNS page and the
                 # blocklists on the Adblock page, printed as their own names
                 "Cloudflare", "Google", "Quad9",
                 "HaGeZi", "Multi", "StevenBlack", "Hosts", "OISD", "Small", "1Hosts", "Lite"}


def _compile(src: Path, dest_dir: Path) -> Path:
    mo = dest_dir / "swirlgate.mo"
    r = subprocess.run([sys.executable, str(MSGFMT), str(src), str(mo)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return mo


@functools.cache
def _read_tr():
    from tools.msgfmt import parse_po
    return parse_po(TR_PO_PATH.read_text(encoding="utf-8"))


def _tr_entries():
    """The repo's tr .po, read once per process; every caller gets a dict of its own."""
    return dict(_read_tr())


_COMPILED: list[Path] = []


def _compiled_tr(tmp_path_factory) -> Path:
    """A locale directory with the repo's own tr catalog, compiled once per process: no test writes into it. Not a
    fixture, because other test files import `real_tr` alone."""
    if not _COMPILED:
        root = tmp_path_factory.mktemp("locale")
        lc = root / "tr" / "LC_MESSAGES"
        lc.mkdir(parents=True)
        _compile(TR_PO_PATH, lc)
        _COMPILED.append(root)
    return _COMPILED[0]


@pytest.fixture
def real_tr(tmp_path_factory, monkeypatch):
    """The repo's own tr catalog, compiled and pointed at the console."""
    from swirlgate.web import app as web_app
    monkeypatch.setattr(web_app, "LOCALE_DIR", _compiled_tr(tmp_path_factory))
    monkeypatch.setattr(web_app, "_catalogs", {})


@pytest.fixture
def pseudo_tr(tmp_path, monkeypatch):
    """A fake "language" that puts every translated string between ⟦…⟧, built from the tr .po's msgids.

    A page in it shows at a glance which words went through gettext: any word of three letters or
    more outside the marks was never wrapped. The marks are not letters, so they survive the tag
    strip. The msgids come from the real file, so the check is against what we ship, not a copy.
    """
    from swirlgate.web import app as web_app
    msgids = {k for k in _tr_entries() if k}
    monkeypatch.setattr(web_app, "translate_as", lambda language: web_app.TEMPLATES.env.\
        install_gettext_callables(lambda s: f"⟦{s}⟧" if s in msgids else s,
                                  lambda s, p, n: (f"⟦{s if n == 1 else p}⟧" if s in msgids else s if n == 1 else p)))


def _banners_on(env, tmp_path):
    """A box with base.html's banners on: unapplied changes, a staged rollback, a pending rename.

    The pending-apply banner and the unapplied one are an either/or in base.html, so the caller
    turns the first on separately (priv.state) when it wants both sentences.
    """
    import json
    import time
    from tests.test_discovery import nic
    client, csrf, stage, priv, running = env
    # A real change (a comment alone is not one since the staged copy is compared in swirlgate's
    # written form): so the unapplied banner shows.
    cfg, _ = stage.load()
    cfg.system.hostname = "staged-for-the-banner"
    stage.save(cfg)
    (tmp_path / "proc").mkdir(exist_ok=True)
    (tmp_path / "proc/uptime").write_text("60.00 120.00\n")
    # the status page's disk-writes card (the root disk's write counter and logs-tune's state)
    (tmp_path / "sys/block/vda").mkdir(parents=True, exist_ok=True)
    (tmp_path / "sys/block/vda/stat").write_text("1 0 8 1 100 0 20480 5 0 6 6 0 0 0 0 0 0\n")
    (tmp_path / "run/swirlgate").mkdir(parents=True, exist_ok=True)
    (tmp_path / "run/swirlgate/storage.json").write_text(json.dumps({"disk": "vda", "mode": "disk"}))
    marker = tmp_path / "var/lib/swirlgate/rollback.json"
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(json.dumps({"number": 3, "snapshot_date": "2026-11-20 07:15:02",
                                  "description": "apt", "old_root": "@rootfs.before-3",
                                  "staged_at": int(time.time()) - 10}))
    nic(tmp_path, "enp2s0", "02:00:00:00:00:01")      # the example's lan1 MAC, on a NIC with another name
    return client, csrf, stage, priv


def _frame_pages(client, priv):
    """base.html as every nav group shows it, plus the status page with an apply waiting.

    The sub-menu is per group and the tabs per entry, so no single page holds all the menu labels; and the apply banner
    replaces the unapplied one, so one page has to be fetched with an apply pending. Together these
    pages say everything base.html can ask for.
    """
    texts = [client.get(path).text for path in
             ("/", "/networks", "/ports", "/dns", "/firewall", "/firewall/feeds", "/addons", "/changes",
              "/general", "/updates", "/account")]
    priv.state = {"state": "pending", "deadline": 10 ** 10, "started": 1}
    texts.append(client.get("/").text)
    return "\n".join(texts)


def test_the_tr_po_compiles_and_has_no_empty_translation():
    entries = _tr_entries()                           # tools/msgfmt.py reads it or raises PoError
    def filled(v) -> bool:                            # a plural entry is (plural form, its msgstr)
        return v[1].strip() != "" if isinstance(v, tuple) else v.strip() != ""
    empty = [k for k, v in entries.items() if k and not filled(v)]
    assert empty == []


def test_the_tr_po_lands_next_to_its_po_when_the_build_compiles_it(tmp_path):
    mo = _compile(TR_PO_PATH, tmp_path)
    assert mo.name == "swirlgate.mo" and mo.stat().st_size > 0


def _account_messages(client, csrf):
    """The account page printed with every message its routes can hand over.

    The errors come from the posts that are refused (a theme that is not one of the three, a
    language the console does not have, the three password refusals); the "saved" lines come from
    the pages the successful posts redirect to, and the password one from the post that succeeds.
    """
    post = lambda url, **kw: client.post(url, data={"csrf": csrf, **kw})
    texts = [post("/account/theme", theme="neon").text, post("/account/theme", mode="neon").text,
             post("/account/theme").text,
             post("/account/language", language="de").text,
             post("/account/password", current_password="not the password",
                  new_password="a fresh long pass1", new_password2="a fresh long pass1").text,
             post("/account/password", current_password=PASSWORD, new_password="a fresh long pass1",
                  new_password2="another new pass2").text,
             post("/account/password", current_password=PASSWORD, new_password="short",
                  new_password2="short").text,
             post("/account/password", current_password=PASSWORD, new_password="aaaaaaaaaaaa",
                  new_password2="aaaaaaaaaaaa").text]
    post("/account/theme", mode="dark")
    post("/account/language", language="en")            # the post succeeds, so its line comes back
    texts += [client.get("/account?saved=theme").text, client.get("/account?saved=language").text]
    texts.append(post("/account/password", current_password=PASSWORD,
                      new_password="a fresh long pass1", new_password2="a fresh long pass1").text)
    for _ in range(FAIL_LIMIT):                       # the rate-limit line, after too many guesses
        texts.append(post("/account/password", current_password="guess",
                          new_password="a fresh long pass1", new_password2="a fresh long pass1").text)
    texts.append(post("/account/password", current_password="guess",
                      new_password="a fresh long pass1", new_password2="a fresh long pass1").text)
    return texts


def _status_tree(root):
    """A fake /proc + /sys tree that shows every card and every link state, plus two leases.

    One port (lan6) is left out of sysfs, so its row says `missing`; lan2 has no cable and lan3 is
    down. One lease has already run out, so it never expires.
    """
    from tests.test_status import fake_iface
    from tests.test_sysinfo import coretemp_box, set_net
    coretemp_box(root)
    fake_iface(root, "lan1")                                              # carrier, 2500 Mb/s
    fake_iface(root, "lan2", operstate="up", carrier="0", speed="-1")     # no cable
    fake_iface(root, "lan3", operstate="down", carrier="0", speed=None)   # down
    for n in ("lan4", "lan5"):
        fake_iface(root, n)
    set_net(root, "lan1", 4096, 8192)
    leases = root / "var/lib/swirlgate/dnsmasq.leases"
    leases.parent.mkdir(parents=True, exist_ok=True)
    leases.write_text("1795090000 02:00:00:00:00:aa 192.168.30.120 cam-1 *\n"
                      "0 02:00:00:00:00:bb 192.168.40.101 nas-ish *\n")


def _crowdsec_page(client, csrf, stage, priv):
    """The CrowdSec page as it shows: the add-on installed, the section on, the Console's write
    path ticked, and one ban that came from the Console — the shapes that print those sentences."""
    priv.installed.add("crowdsec")
    cfg, _ = stage.load()
    cfg.extra["crowdsec"] = {"community": "share", "ban": "4h", "sources": ["sshd"],
                             "console_management": True}
    stage.save(cfg)
    priv.cs = dict(priv.cs,
                   bans=[{"value": "203.0.113.9", "scope": "Ip", "origin": "console",
                          "scenario": None, "type": "ban", "duration": None, "until": None}],
                   local_count=1, community_count=10, console_count=1,
                   capi={"state": "ok", "detail": "ok", "enrolled": True}, capi_checked=1764300000.0)
    page = client.get("/crowdsec").text
    # the Central API refused the box (403): its hint
    ok = priv.cs
    priv.cs = dict(ok, capi={"state": "error", "detail": "403 Forbidden", "enrolled": None})
    page += client.get("/crowdsec").text
    priv.cs = ok
    # the service stopped: one sentence instead of the tables
    priv.cs = dict(priv.cs, running=False, errors=["CrowdSec is not running (crowdsec.service is inactive)"])
    page += client.get("/crowdsec").text
    # a save on a box without the add-on: the only way its "not on this box yet" paragraph is printed (a GET goes to /addons)
    had = "crowdsec" in priv.installed
    priv.installed.discard("crowdsec")
    page += client.post("/crowdsec", data={"csrf": csrf_of(client), "on": "on"}).text
    if had:
        priv.installed.add("crowdsec")
    return page


def _wizard_pages(client, csrf):
    """The wizard's front door and its six steps, plus one refusal per message its
    routes hand to a step page. Every one of them stages nothing, so this reads the wizard without
    changing the box.

    The refusals are the wizard's own sentences (pages_welcome.py's FormError texts); the ones a
    route builds around a port or a network name are not in the catalog — they stay English."""
    client.post("/changes/discard", data={"csrf": csrf})     # step 6's empty state needs nothing staged
    texts = [client.get(path).text for path in ("/welcome", *(f"/welcome/{n}" for n in range(1, 7)))]
    # a staged `mgmt` network on a free port and a staged PPPoE `wan`: step 3 and 4 must show their
    # port notes and both PPPoE password placeholders, and a staged change makes step 6 the review
    # rather than the "nothing is staged" half.
    stage = client.app.state.staging
    stage.write_text(stage.text() + '\n[[network]]\nname = "mgmt"\nports = ["lan6"]\nzone = "mgmt"'
                     '\nproto = "dhcp"\n\n[[network]]\nname = "wan"\nports = ["lan5"]\nzone = "wan"'
                     '\nproto = "pppoe"\nusername = "me@isp.example"\n\n[[zone]]\nname = "mgmt"'
                     '\ninput = "accept"\n\n[[zone]]\nname = "wan"\ninput = "drop"\n')
    stage.priv.pppoe["password_set"] = True
    texts += [client.get(path).text for path in ("/welcome/3", "/welcome/4", "/welcome/6")]
    post = lambda n, **kw: client.post(f"/welcome/{n}", data={"csrf": csrf, **kw}).text
    texts.append(post(1, hostname="gw-test", timezone="", keymap=""))
    texts.append(post(3, port="lan6", proto="carrier", address="", gateway="", dns="", username=""))
    texts.append(post(3, port="nosuchport", proto="dhcp", address="", gateway="", dns="", username=""))
    texts.append(post(4, ports=[], address="192.168.10.1/24", dhcp="on", start="100", limit="150"))
    texts.append(post(5, move="on"))
    texts.append(client.post("/welcome/3/pppoe-password", data={"csrf": csrf, "password": ""}).text)
    # step 2 with a key: the staged key is what makes its "the config already holds N key(s)" line
    texts.append(post(2, key=ED))
    texts.append(client.get("/welcome/2").text)
    # a staged `lan`: step 4 shows its own ports' note ("this LAN today"), step 5 the "join the LAN"
    # half, and the refuse above (no LAN yet) already said the other one.
    cfg, _ = stage.load()
    cfg.networks.append(Network(name="lan", ports=["lan6"], zone="lan", address="192.168.10.1/24"))
    cfg.zones.append(Zone(name="lan", input="reject"))
    stage.save(cfg)
    texts += [client.get("/welcome/4").text, client.get("/welcome/5").text]
    # a box with no internet link: step 4 says the forwarding waits for step 3
    cfg, _ = stage.load()
    cfg.networks = [n for n in cfg.networks if n.name != "wan"]
    cfg.zones = [z for z in cfg.zones if z.name != "wan"]
    stage.save(cfg)
    texts.append(client.get("/welcome/4").text)
    # a staged LAN with no address of its own: step 5's panel names it instead of an address
    cfg, _ = stage.load()
    cfg.network("lan").address = None
    stage.save(cfg)
    texts.append(client.get("/welcome/5").text)
    # and a box whose management port already joined the LAN: step 5 says there is nothing to change
    cfg, _ = stage.load()
    cfg.networks = [n for n in cfg.networks if n.name != "mgmt"]
    cfg.zones = [z for z in cfg.zones if z.name != "mgmt"]
    cfg.network("lan").ports.append("lan1")
    stage.save(cfg)
    texts.append(client.get("/welcome/5").text)
    return texts


def _changes_shapes(client, stage, priv):
    """The Changes page in each of its shapes — nothing staged, a staged diff with its
    two buttons, a change waiting for confirmation, and a staged copy that does not parse (so its
    Problems list shows). The staged copy is left as it was found."""
    before = stage.staged_path.read_text() if stage.staged_path.exists() else None
    stage.discard()                                       # the "nothing staged" shape, whatever came before
    texts = [client.get("/changes").text]
    cfg, _ = stage.load()
    cfg.system.hostname = "gw-renamed"
    stage.save(cfg)
    texts.append(client.get("/changes").text)
    priv.state = {"state": "pending", "deadline": 10 ** 10, "started": 1}
    texts.append(client.get("/changes").text)
    stage.write_text('[system]\nhostname = "gw-test"\n\n[[bogus]]\nname = "x"\n')
    texts.append(client.get("/changes").text)
    priv.state = {"state": "idle"}
    stage.discard()
    if before is not None:
        stage.write_text(before)
    return texts


def _pending_shapes(client, priv):
    """The Pending page in each of its four shapes — an apply waiting for confirmation, a
    confirmed one, a rolled-back one, and a box with nothing pending. The fake helper's state is
    what the page reads, so it is set directly and put back as it was."""
    before = dict(priv.state)
    texts = [client.get("/changes/pending").text]                       # nothing pending
    priv.state = {"state": "pending", "deadline": 10 ** 10, "started": 1}
    texts.insert(0, client.get("/changes/pending").text)
    priv.state = {"state": "idle", "confirmed": 1795253471}
    texts.append(client.get("/changes/pending").text)
    priv.state = {"state": "idle", "rolled_back": 1795253500}
    texts.append(client.get("/changes/pending").text)
    priv.state = before
    return texts


def _pending_blocked_shapes(client, priv):
    """The Pending page for a change on trial that cannot be confirmed, and for one that nothing will roll back."""
    before = dict(priv.state)
    priv.state = {"state": "pending", "deadline": 10 ** 10, "started": 1, "unsettled": {"why": "x", "at": 1}}
    texts = [client.get("/changes/pending").text]
    priv.state = {"state": "pending", "deadline": 10 ** 10, "started": 1, "no_timer": "x"}
    texts.append(client.get("/changes/pending").text)
    priv.state = {"state": "pending", "deadline": 10 ** 10, "started": 1, "unsettled": {"why": "x", "at": 1, "repair": True}}
    texts.append(client.get("/changes/pending").text)
    priv.state = before
    return texts


def _history_pages(client, tmp_path):
    """The History page with two confirmed versions in it, and with none; then each of
    those two versions' own page — one differs from the running config, one is identical to it (so
    its diff block is replaced by the "Identical…" line).

    The versions are the names apply.confirm gives them."""
    from tests.conftest import EXAMPLE
    page_empty = client.get("/history").text
    d = tmp_path / "var/lib/swirlgate/history"
    d.mkdir(parents=True, exist_ok=True)
    (d / "20251119-120000.toml").write_text(EXAMPLE.read_text().replace("192.168.30.1/24",
                                                                        "192.168.33.1/24"))
    (d / "20251119-130000.toml").write_text(EXAMPLE.read_text())
    return [page_empty, client.get("/history").text,
            client.get("/history/20251119-120000").text,
            client.get("/history/20251119-130000").text]


def _brain_all(client):
    """The five Brain pages as they are now, as one text."""
    return "".join(client.get(p).text for p in ("/brain", "/brain/model", "/brain/permissions", "/brain/schedule", "/brain/reports"))


def _brain_pages(client, csrf, stage, priv, running):
    """The Brain pages in every state it has (switched off with no section, with one staged, with one applied and with a
    package that lost its pairing; switched on, alive and silent, and with the section gone) and the messages its
    routes hand over, plus the Overview's Brain card."""
    from unittest import mock
    from swirlgate import notify
    link = '\n[brain]\n'
    with mock.patch.object(notify, "emit", lambda *a, **k: True):     # nothing may reach a real spool
        texts = _brain_texts(client, csrf, stage, priv, running, link)
    from swirlgate import config
    from tests.conftest import EXAMPLE
    from tests.test_brain import GRANTS
    running.write_text(EXAMPLE.read_text() + link + GRANTS)        # the thresholds staged apart from the running ones
    staged = stage.load()[0]
    staged.brain.thresholds = config.BrainThresholds(scan_ports=100)
    stage.save(staged)
    texts.append(_brain_all(client))
    from tests.ai_switch import AI
    with mock.patch.object(AI, "on", False):                       # the menu without the AI add-on
        texts.append(_brain_all(client))
    return texts


def _brain_model_answers(client, conn, running, link):
    """What the page and the card say of the model of a brain that is online: it answers, it has not come up yet, it
    does not answer (with each fallback)."""
    import json
    import time
    from swirlgate import brain, db
    from tests.conftest import EXAMPLE
    model = ('\n[brain.model]\napi = "openai"\nurl = "http://192.168.50.20:8080/v1"\nmodel = "m"\n'
             'request = { reasoning_budget_tokens = 1024 }\n')        # the row of the owner's own request fields
    before, now, texts = running.read_text(), int(time.time()), []
    for ok, since, fallback in ((True, now, "act"), (False, now, "act"), (False, now - 7200, "act"), (False, now - 7200, "notify")):
        running.write_text(EXAMPLE.read_text() + link + f'fallback = "{fallback}"\n' + model)
        conn.execute("UPDATE brain SET online = 1, came_up = 1, online_since = ?, last_seen_at = ?", (since, now))
        db.set_setting(conn, brain.MODEL_SEEN_KEY, json.dumps({"period": since, "ok": ok, "ok_at": now if ok else None}))
        texts += [_brain_all(client), client.get("/").text]
    running.write_text(before)
    return texts


def _brain_score_texts(client, csrf, conn, running, link):
    """What the page says of the model's level: each level, by measurement and by hand, never measured, a measurement that
    differs, one asked for, the confirmation for a model outside the network, and why none can be asked for."""
    import json
    import time
    from swirlgate import brain_score, db
    from tests.conftest import EXAMPLE
    at, now, before, texts = "http://192.168.50.20:8080/v1", int(time.time()), running.read_text(), []

    def model(url=at, **keys):
        lines = {"api": "openai", "url": url, "model": "m", **keys}
        running.write_text(EXAMPLE.read_text() + link + "\n[brain.model]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in lines.items()))

    def show():
        texts.append(_brain_all(client))

    def press(**data):
        texts.append(client.post("/brain/model/measure", data={"csrf": csrf, **data}).text)
    conn.execute("UPDATE brain SET online = 1, came_up = 1, online_since = ?, last_seen_at = ?, agent_version = '0.0.67'", (now, now))
    counts = {"asked": 9, "right": 8, "false_alarm": 1}
    for level, found in (("explains", "explains"), ("judges", "full"), ("full", "full")):
        db.set_setting(conn, brain_score.KEY, json.dumps({"api": "openai", "url": at, "model": "m", "set": 1, "level": level, "last": {
            "at": now, "level": found, "answers": 98, "first_try": 97, "groups": {g: counts for g in brain_score.GROUPS}}}))
        model()
        show()
    model(powers="explains")
    show()
    model(url="https://api.example.net/v1", allow_external=True)
    show()                                              # not measured, outside the network
    press()                                             # the confirmation
    press(confirm="on")
    press(confirm="on")                                 # a second one too soon
    conn.execute("UPDATE brain SET agent_version = '0.0.66'")
    press()
    conn.execute("UPDATE brain SET online = 0")
    press()
    conn.execute("UPDATE brain SET online = 1, agent_version = '0.0.67'")
    running.write_text(EXAMPLE.read_text() + link)
    press()                                             # no model
    running.write_text(before)
    return texts


def _brain_model_texts(client, csrf, priv, running, link):
    """The Model section in each of its shapes, the confirmation on both forms, the key form and its messages."""
    from swirlgate import brain_model, config
    from tests.conftest import EXAMPLE
    post = lambda path, **kw: client.post(path, data={"csrf": csrf, **kw})
    local = {"api": "openai", "url": "http://192.168.50.21:8081/v1", "model": "local-one", "context_tokens": "16384"}
    hosted = {"api": "anthropic", "url": "https://api.example.net/v1", "model": "hosted-one", "context_tokens": "65536"}
    texts = [_brain_all(client)]                              # no model yet
    texts.append(post("/brain/model", **{**local, "context_tokens": "lots"}).text)
    texts.append(post("/brain/model", **{**local, "api": "mistral"}).text)
    texts.append(post("/brain/model", **local).text)                 # staged, not applied
    for refused in ("http://127.0.0.1:8081/v1", "http://[fe80::1]:8081/v1", "http://llm:8081/v1"):
        texts.append(post("/brain/model", **{**local, "url": refused}).text)
    texts.append(post("/brain/model/key", key="x").text)             # not applied: no key yet
    texts.append(post("/brain/model", **{**local, "url": "http://192.168.50.20:8080/v1"}).text)   # on your network
    texts.append(post("/brain/model", **hosted).text)                # the confirmation, with no grants
    texts.append(post("/brain/model", **hosted, key="k").text)       # the confirmation that asks for the key again
    post("/brain/grants", may_enter="defense", defense_minutes="60", g_management_health="on")
    texts.append(post("/brain/model", **hosted).text)                # the confirmation, with a grant
    texts.append(post("/brain/model", **hosted, confirm="on").text)  # staged, outside the network, by name
    texts.append(post("/brain/model", **{**hosted, "url": "https://203.0.113.9/v1"}, confirm="on").text)   # by address
    wide = {"may_enter": "defense", "defense_minutes": "60", "incident_reads": "on", "g_management_health": "on", "g_monitoring_devices": "on",
            "g_monitoring_dns": "on", "g_defense_traffic": "on", "g_defense_alerts": "on", "g_defense_config": "on",
            "g_management_propose": "on"}
    texts.append(post("/brain/grants", **wide).text)                 # the same list on the permissions form
    texts.append(post("/brain/grants", **wide, confirm_external="on").text)
    cfg, _ = config.loads(client.app.state.staging.text())
    running.write_text(config.dumps(cfg))                            # applied
    root = client.app.state.sys_root
    texts.append(_brain_all(client))                          # the key form, anthropic without a key
    texts.append(post("/brain/model/key", key=" ").text)
    priv.bm_refuse = "1-512 printable characters without a space"
    texts.append(post("/brain/model/key", key="a b").text)
    priv.bm_refuse = None
    texts.append(post("/brain/model/key", key="sk-not-real-0000").text)
    brain_model.write(root, "sk-not-real-0000", chown=lambda p: None)
    texts.append(_brain_all(client))                          # key set, the remove button
    texts.append(post("/brain/model/key", remove="1").text)
    (root / brain_model.SECRET).unlink(missing_ok=True)
    texts.append(post("/brain/model/remove").text)
    texts.append(post("/brain/model/remove").text)                   # nothing staged any more
    post("/brain/model", **{**local, "api": "openai", "url": "http://192.168.50.20:8080/v1"})
    texts.append(_brain_all(client))                          # openai: the key is optional
    client.post("/changes/discard", data={"csrf": csrf})
    for url in ("http://127.0.0.1:8081/v1", "http://192.168.50.1:8081/v1", "http://169.254.7.7:8081/v1"):
        running.write_text(EXAMPLE.read_text() + link + f'\n[brain.model]\napi = "openai"\nurl = "{url}"\nmodel = "m"\n')
        texts.append(_brain_all(client))                      # a running config from before the refusal
    client.post("/changes/discard", data={"csrf": csrf})
    running.write_text(EXAMPLE.read_text() + link)
    return texts


def _brain_texts(client, csrf, stage, priv, running, link):
    from swirlgate import brain, db
    from tests.conftest import EXAMPLE
    client.post("/changes/discard", data={"csrf": csrf})            # the page reads the staged copy first
    running.write_text(EXAMPLE.read_text())
    texts = [_brain_all(client)]                             # switched off, no section anywhere
    running.write_text(EXAMPLE.read_text() + link)
    cfg = stage.load()[0]
    running.write_text(EXAMPLE.read_text())
    stage.save(cfg)
    texts.append(_brain_all(client))                         # the section staged, not applied
    client.post("/changes/discard", data={"csrf": csrf})
    running.write_text(EXAMPLE.read_text() + link)
    texts.append(_brain_all(client))                         # the section applied: ready
    client.post("/brain/on", data={"csrf": csrf})                   # the fake helper installs and pairs nothing
    texts.append(_brain_all(client))
    client.post("/brain/off", data={"csrf": csrf})
    conn = db.connect(client.app.state.state_dir)
    db.set_setting(conn, brain.ENDED_KEY, "rack")
    texts.append(_brain_all(client))                         # a pairing with another machine ended
    conn.close()
    texts += _brain_model_texts(client, csrf, priv, running, link)
    conn = db.connect(client.app.state.state_dir)
    try:
        brain.pair(conn, actor="admin", name="test", emit=lambda *a, **k: True)
        conn.execute("UPDATE brain SET came_up = 1, last_seen_at = ?", (int(__import__("time").time()),))
        texts.append(_brain_all(client))                     # paired, alive
        # offline (its agent running), the refused mode, a bad switch, starting, the Schedule with a window
        texts.append(client.post("/brain/online", data={"csrf": csrf, "online": "x"}).text)
        client.post("/brain/online", data={"csrf": csrf, "online": "0"})
        texts.append(_brain_all(client))                     # offline, its agent is running
        texts.append(client.post("/brain/mode", data={"csrf": csrf, "mode": "defense", "reason": "x"}).text)
        texts.append(client.get("/").text)                          # the card, offline
        client.post("/brain/online", data={"csrf": csrf, "online": "1"})
        texts.append(_brain_all(client))                     # starting
        texts.append(client.get("/").text)                          # the card, starting
        import time
        lt = time.localtime()
        m = lt.tm_hour * 60 + lt.tm_min
        hm = lambda x: f"{x % 1440 // 60:02d}:{x % 60:02d}"
        for a, b in ((m + 30, m + 90), (m - 30, m + 30)):          # the next edge: a start, then an end
            running.write_text(EXAMPLE.read_text() + link + f'window = "{hm(a)}-{hm(b)}"\n')
            texts.append(_brain_all(client))
        running.write_text(EXAMPLE.read_text() + link)
        conn.execute("UPDATE brain SET came_up = 1")
        conn.execute("INSERT INTO brain_reports (at, actor, kind, severity, title, body, incident) VALUES "
                     "(1000000, 'brain:test', 'checkup', 'info', 'First checkup', 'all quiet', '')")
        texts.append(_brain_all(client))                     # with a report
        client.post("/brain/mode", data={"csrf": csrf, "mode": "defense", "reason": "a drill"})
        texts.append(_brain_all(client))                     # paired, in defense (its clock)
        texts.append(client.post("/brain/mode", data={"csrf": csrf, "mode": "defense", "reason": " "}).text)
        texts.append(client.post("/brain/mode", data={"csrf": csrf, "mode": "panic", "reason": "x"}).text)
        texts.append(client.post("/brain/grants", data={"csrf": csrf, "defense_minutes": "soon"}).text)
        client.post("/brain/mode", data={"csrf": csrf, "mode": "management", "reason": "calm"})
        texts.append(client.get("/").text)                          # the Overview card
        texts += _brain_model_answers(client, conn, running, link)
        texts += _brain_score_texts(client, csrf, conn, running, link)
        conn.execute("UPDATE brain SET last_seen_at = 1000000")
        texts.append(_brain_all(client))                     # silent
        texts.append(client.get("/").text)
        running.write_text(EXAMPLE.read_text())
        texts.append(_brain_all(client))                     # switched on, the section gone
        brain.unpair(conn, actor="admin", emit=lambda *a, **k: True)
    finally:
        conn.close()
    running.write_text(EXAMPLE.read_text())
    return texts


def _page_texts(client, csrf, stage, priv, running, tmp_path):
    """Everything the console can print on its own pages: the frame, the status page in each of its
    shapes, the account page with every message its routes hand over, the CrowdSec page with the
    sentences the CrowdSec page adds, the setup wizard's pages, and the Changes page in each of its shapes."""
    from tests.conftest import EXAMPLE
    texts = [_frame_pages(client, priv)]        # the empty leases row is in its first "/"
    texts.append(client.get("/?refresh=10").text)
    _status_tree(tmp_path)                      # every card, every link state, the leases
    texts.append(client.get("/").text)
    # and the status page of a box with no ports at all, whose running config does not parse cleanly
    running.write_text('[system]\nhostname = "gw-test"\n\n[[bogus]]\nname = "x"\n')
    texts.append(client.get("/").text)
    running.write_text(EXAMPLE.read_text())
    texts += _wizard_pages(client, csrf)
    texts += _changes_shapes(client, stage, priv)
    texts += _pending_shapes(client, priv)
    texts += _pending_blocked_shapes(client, priv)
    texts += _history_pages(client, tmp_path)
    texts += _firewall_pages(client, csrf, stage)
    texts += _rule_pages(client, stage)
    texts.append(client.get("/firewall/redirects").text)   # its headers, form and empty line
    texts += _quarantine_pages(client, csrf, stage)
    texts += _feeds_pages(client, csrf, stage, priv)
    texts += _account_messages(client, csrf) + [_crowdsec_page(client, csrf, stage, priv)]
    texts += _backup_and_error_pages(client, csrf, priv)
    texts += _networks_pages(client, csrf, stage, priv)
    texts += _ipv6_pages(client, csrf, stage, priv)
    texts += _sqm_pages(client, csrf, stage, priv)
    texts += _dhcp_pages(client, csrf, stage, priv, tmp_path)
    texts.append(client.post("/dhcp/net/iot", data={"csrf": csrf, "enabled": "on", "start": "200",
                                                    "end": "100", "lease": "12h"}).text)   # refused: reversed

    texts += _dns_pages(client, csrf, stage, priv)
    texts += _adblock_pages(client, csrf, stage, tmp_path)
    texts += _mdns_pages(client, csrf, stage)
    texts += _upnp_pages(client, csrf, stage, priv)
    texts += _ntp_pages(client, csrf, priv)

    texts += _wireguard_pages(client, csrf, stage, priv)   # its interfaces, peers and empty shapes
    texts += _openvpn_pages(client, csrf, stage, priv)     # its server, its clients, its live half
    texts += _ipsec_pages(client, csrf, stage, priv)      # its tunnels, keys and live states
    texts += _ups_pages(client, csrf, stage, priv)        # both shapes, each state and error

    texts += _suricata_pages(client, csrf, stage, priv)
    texts += _zeek_pages(client, csrf, stage, priv)
    texts += _zeek_intel_pages(client, csrf, stage, priv)
    texts += _security_pages(client, csrf, stage, priv)
    texts += _addons_pages(client, csrf, stage, priv)
    texts += _traffic_mcp_export_pages(client, csrf, priv, running)
    texts += _brain_pages(client, csrf, stage, priv, running)
    texts += _device_pages(client, csrf, priv, running, tmp_path)

    texts += _general_pages(client, csrf, stage)
    texts += _module_lock_pages(client, csrf, stage)
    texts += _updates_pages(client, csrf, stage, priv)
    texts += _snapshots_pages(client, csrf, stage, priv)
    texts += _notify_pages(client, stage, priv)
    texts += _certificate_pages(client, csrf, stage, priv)
    texts += _ddns_pages(client, csrf, stage, priv)
    texts += _canary_pages(client, csrf, stage)
    texts += _actions_pages(client, csrf, tmp_path)
    texts += _edit_pages(client, csrf, stage, priv)       # the forms that open a record
    texts += _tr_coverage_pages(client, csrf, stage, priv, running)
    texts += _audit_pages(client, stage)      # last: it empties the audit table
    return texts


def _tr_coverage_pages(client, csrf, stage, priv, running):
    """Pages in the shapes that print what the other helpers do not reach: the Ports page with no port
    configured and one without a link, the CrowdSec page in each of its states (an admin's and a
    viewer's), and the refusals the forms hand back for an empty or a wrong field."""
    from fastapi.testclient import TestClient
    texts = []
    post = lambda path, **kw: texts.append(client.post(path, data={"csrf": csrf, **kw}).text)
    # Ports: the table, a box with no port at all, the VLAN form refusing a non-number
    texts.append(client.get("/ports").text)
    saved = stage.text()
    cfg, _ = stage.load()
    cfg.ports, cfg.vlans, cfg.networks = [], [], []
    stage.save(cfg)
    texts.append(client.get("/ports").text)
    stage.write_text(saved)
    post("/ports/vlans/add", name="guest", port="lan1", id="abc")
    # CrowdSec: the section off, on with the Central API off, on with no zone and no network, the Console
    # not told apart and not enrolled, a key left empty; then the same page as a viewer reads it
    viewer = TestClient(client.app, base_url=str(client.base_url))
    client.post("/users", data={"csrf": csrf, "username": "cv", "password": PASSWORD, "role": "viewer"})
    viewer.post("/login", data={"username": "cv", "password": PASSWORD})
    viewer.post("/account/language", data={"csrf": csrf_of(viewer), "language": "tr"})
    priv.installed.add("crowdsec")
    cfg, _ = stage.load()
    cfg.extra.pop("crowdsec", None)
    stage.save(cfg)
    texts += [client.get("/crowdsec").text, viewer.get("/crowdsec").text]
    cfg.extra["crowdsec"] = {"community": "off", "ban": "4h", "sources": ["sshd"], "outbound": True,
                             "portscan": []}
    stage.save(cfg)
    texts += [client.get("/crowdsec").text, viewer.get("/crowdsec").text]
    ok = priv.cs
    priv.cs = dict(ok, running=True, errors=[], capi={})
    cfg.extra["crowdsec"] = {"community": "off", "ban": "4h", "sources": ["sshd"]}
    stage.save(cfg)
    texts.append(client.get("/crowdsec").text)
    cfg.extra["crowdsec"] = {"community": "share", "ban": "4h", "sources": ["sshd"]}
    stage.save(cfg)
    priv.cs = dict(ok, running=True, errors=[], lists=[{"name": "community", "count": 7, "last": 1764300000}],
                   capi={"state": "ok", "detail": "", "enrolled": False}, bans=[], alerts=[], sources=[],
                   bouncers=[])
    texts.append(client.get("/crowdsec").text)
    priv.cs = dict(priv.cs, capi={"state": "ok", "detail": "", "enrolled": None})
    texts.append(client.get("/crowdsec").text)
    priv.cs = ok
    cfg.zones, cfg.networks = [], []
    stage.save(cfg)
    texts.append(client.get("/crowdsec").text)
    stage.write_text(saved)
    post("/crowdsec/enroll", key="")
    # forms that come back with a sentence
    post("/firewall/actions/add", kind="", target="", minutes="5")
    post("/firewall/actions/add", kind="block_pair", inside="192.0.2.9", outside="")
    post("/firewall/actions/add", kind="block_ip", target="192.0.2.9", minutes="0")
    post("/firewall/actions/protected", protected="\n".join(f"10.0.{n}.1" for n in range(65)))
    post("/adblock/feeds/add", name="", url="", preset="")
    post("/adblock/feeds/add", name="", url="https://lists.example/a.txt", preset="hagezi-multi")
    post("/adblock/policy/add", name="kids")
    post("/backup", enabled="on", dir="/srv/b", keep="many")
    post("/firewall/countries", countries="", direction="in", every="7d")
    post("/dns/doh/add", name="", url="", ip="", preset="")
    post("/dns/doh/add", name="", url="https://dns.example.org/dns-query", ip="192.0.2.53", preset="quad9")
    post("/networks/add", name="pw", zone="home", proto="dhcp", ports=["lan6"], password="secret-pass")
    post("/notifications/add", name="", kind="webhook", url="https://example.net/hook")
    post("/notifications/add", name="mine", kind="webhook", url="https://example.net/hook", min_severity="info",
         events=["system"], enabled="on")
    post("/notifications/mine/secret", secret="")
    post("/brain/model/key", key="k")
    post("/certificate/settings", tls="self-signed", name="", token="abc")
    texts.append(client.get("/history/nosuchversion").text)
    # Brain: a box with no [brain] section yet
    running_was = running.read_text()
    from tests.conftest import EXAMPLE
    running.write_text(EXAMPLE.read_text())
    stage.write_text(running.read_text())
    texts.append(_brain_all(client))
    running.write_text(running_was)
    stage.write_text(saved)
    return texts


def _edit_pages(client, csrf, stage, priv):
    """The pages that edit a record in place, in the shapes that print their sentences: each record's own
    form filled in, a refused save that keeps the typed values, a save from a form that is out of date, and
    a record that is not there any more. The staged copy is put back afterwards."""
    from tests.test_web_edit_in_place import was_of
    staged = stage.text()
    had_staged = stage.staged_path.exists()
    texts = []
    rule = {"name": "home-to-web", "src": "home", "dest": "srv", "proto": "tcp", "dest_ip": "192.168.50.6",
            "dest_port": "80,443", "target": "accept"}
    texts.append(client.get("/firewall/rules?edit=home-to-web").text)
    texts.append(client.post("/firewall/rules/home-to-web/edit", data={            # refused, typed value kept
        "csrf": csrf, "was": was_of(client, "/firewall/rules?edit=home-to-web"), **rule,
        "dest_port": "22 } accept"}).text)
    texts.append(client.post("/firewall/rules/home-to-web/edit", data={            # a form that is out of date
        "csrf": csrf, "was": "0" * 16, **rule}).text)
    texts.append(client.get("/firewall/rules?edit=nothing-here").text)             # not there any more
    client.post("/firewall/redirects/add", data={"csrf": csrf, "name": "web-tls", "src": "wan", "proto": "tcp",
                                                 "src_dport": "8443", "dest_ip": "192.168.50.6", "dest_port": "443"})
    texts.append(client.get("/firewall/redirects?edit=web-tls").text)
    texts.append(client.get("/firewall/redirects?edit=nothing-here").text)
    from tests.test_web_edit_in_place import peer_edit, wg_edit
    before_wg = dict(priv.wg)
    post = lambda url, **kw: client.post(url, data={"csrf": csrf, **kw})
    post("/wireguard/add", name="wg0", address="10.44.14.1/24", zone="lab", listen_port="51820")
    post("/wireguard/wg0/peers/add", peer="phone", public_key="A" * 42 + "E=", allowed_ips="10.44.14.2/32")
    post("/wireguard/wg0/peers/add", peer="laptop", public_key="B" * 42 + "E=", allowed_ips="10.44.14.3/32",
         preshared_key="on")
    texts.append(client.get("/wireguard?edit=wg0").text)                           # an interface's form
    texts.append(client.get("/wireguard?edit=wg0&peer=phone").text)                # a peer without a key
    texts.append(client.get("/wireguard?edit=wg0&peer=laptop").text)               # a peer with one
    texts.append(peer_edit(client, csrf, "laptop", **{"peer": "notebook"}).text)   # its rename, refused
    texts.append(wg_edit(client, csrf, was="0" * 16).text)                         # out of date
    texts.append(client.get("/wireguard?edit=wg9").text)                           # not there
    priv.wg = before_wg
    from tests.test_web_edit_in_place import TUNNEL, host_edit, tunnel_edit
    from swirlgate.modules import ipsec as ipsec_module
    swanctl_on_the_box = ipsec_module.installed
    ipsec_module.installed = lambda: True
    priv.installed.add("ipsec")
    post("/ipsec/add", name="office", **TUNNEL)
    texts.append(client.get("/ipsec?edit=office").text)                            # a tunnel's form
    texts.append(tunnel_edit(client, csrf, local_subnets="10.0.0.0/8").text)       # refused, typed value kept
    texts.append(tunnel_edit(client, csrf, was="0" * 16).text)                     # out of date
    texts.append(client.get("/ipsec?edit=nothing").text)                           # not there
    ipsec_module.installed = swanctl_on_the_box
    priv.installed.discard("ipsec")
    texts.append(client.get("/dhcp?edit=web").text)                                # a static lease's form
    post("/dhcp/hosts/add", name="printer", mac="02:00:00:00:10:aa", ip="192.168.50.7")
    texts.append(host_edit(client, csrf, "printer", name="web", mac="02:00:00:00:10:aa",
                           ip="192.168.50.7").text)                                # its name taken
    texts.append(client.get("/dhcp?edit=nothing").text)                            # not there
    post("/dns/records/add", name="printer.lan", ip="192.0.2.30")
    texts.append(client.get("/dns?edit=printer.lan").text)                         # a local record's form
    client.post("/dns/doh/add", data={"csrf": csrf, "name": "one", "url": "https://a.example.org/dns-query",
                                      "ip": "192.0.2.53"})
    texts.append(client.get("/dns?doh=one").text)                                  # a DoH server's form
    client.post("/firewall/feeds/add", data={"csrf": csrf, "name": "drop", "url": "https://lists.example/d.txt",
                                             "kind": "ip", "every": "1d"})
    texts.append(client.get("/firewall/feeds?edit=drop").text)                     # a block feed's form
    client.post("/adblock/feeds/add", data={"csrf": csrf, "name": "ads", "url": "https://lists.example/a.txt"})
    client.post("/adblock/policy/add", data={"csrf": csrf, "name": "strict", "networks": "iot", "feeds": "ads"})
    texts.append(client.get("/adblock?feed=ads").text)                             # an ad-blocking feed's form
    texts.append(client.post("/adblock/feeds/ads/edit", data={                     # a rename a policy forbids
        "csrf": csrf, "was": was_of(client, "/adblock?feed=ads"), "name": "other",
        "url": "https://lists.example/a.txt"}).text)
    client.post("/ports/vlans/add", data={"csrf": csrf, "name": "guest", "port": "lan6", "id": "20"})
    texts.append(client.get("/ports?edit=guest").text)                             # a VLAN's form
    client.post("/networks/add", data={"csrf": csrf, "name": "visit", "zone": "iot", "port": "guest",
                                       "proto": "static", "address": "192.0.2.1/24"})
    texts.append(client.post("/ports/vlans/guest/edit", data={                     # a rename a network forbids
        "csrf": csrf, "was": was_of(client, "/ports?edit=guest"), "name": "other", "port": "lan6", "id": "20"}).text)
    client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": "02:00:00:00:00:99", "name": "cam"})
    texts.append(client.get("/firewall/quarantine?edit=02:00:00:00:00:99").text)   # a quarantined device's form
    if had_staged:
        stage.write_text(staged)
    else:
        stage.discard()
    return texts


def _notify_pages(client, stage, priv):
    """The System -> Notifications page with two channels (one off, one with an error) and the
    helper not answering."""
    from tests.test_web_notify import _stage_channels
    texts = [client.get("/notifications").text]           # no channels yet
    _stage_channels(stage, priv)
    texts.append(client.get("/notifications").text)
    priv.nt_fail = "the helper died"
    texts.append(client.get("/notifications").text)
    priv.nt_fail = None
    return texts


def _ddns_pages(client, csrf, stage, priv):
    """The Network -> Names -> Dynamic DNS page in its shapes: off, applied and published, a failed attempt, a private uplink
    address, no address at all, a token set, the helper not answering, and every sentence the routes put on it."""
    base = dict(priv.ddns)
    texts = [client.get("/ddns").text]
    on = {"enabled": True, "name": "home.example.org", "provider": "cloudflare", "local": "203.0.113.9", "secret_set": True}
    priv.ddns.update(on, state={"ok": True, "address": "203.0.113.9", "checked_at": 1795253471, "action": "updated"})
    texts.append(client.get("/ddns").text)
    priv.ddns["state"] = {"ok": False, "error": "Cloudflare refused the token (HTTP 403)", "attempt_at": 1795253500}
    texts.append(client.get("/ddns").text)
    priv.ddns.update(local="100.64.0.2", secret_set=False, problem="100.64.0.2 is a shared (carrier-grade NAT) address")
    texts.append(client.get("/ddns").text)
    priv.ddns.update(local=None, problem=None)
    texts.append(client.get("/ddns").text)
    texts.append(client.post("/ddns/settings", data={"csrf": csrf, "enabled": "on", "name": ""}).text)
    texts.append(client.post("/ddns/settings", data={"csrf": csrf, "enabled": "on", "name": "Home"}).text)
    texts.append(client.post("/ddns/token", data={"csrf": csrf, "token": ""}).text)
    texts.append(client.post("/ddns/token", data={"csrf": csrf, "token": "has space"}).text)
    texts.append(client.post("/ddns/token", data={"csrf": csrf, "token": "abcdefghij123"}).text)
    texts.append(client.post("/ddns/token/remove", data={"csrf": csrf}).text)
    priv.ddns_update_state = {"ok": True, "address": "203.0.113.9", "action": "unchanged", "checked_at": 1795253471}
    texts.append(client.post("/ddns/update", data={"csrf": csrf}).text)
    priv.ddns_update_state = {"ok": False, "error": "", "attempt_at": 1795253471}
    texts.append(client.post("/ddns/update", data={"csrf": csrf}).text)
    priv.ddns.update(enabled=False)
    texts.append(client.post("/ddns/update", data={"csrf": csrf}).text)
    priv.ddns_fail = "the helper died"
    texts.append(client.get("/ddns").text)
    priv.ddns_fail = None
    priv.ddns.clear()
    priv.ddns.update(base)
    return texts


def _certificate_pages(client, csrf, stage, priv):
    """The System -> Certificate page in its shapes: the self-signed box, an ACME box after each kind of
    attempt (issued, renewed, deployed, made again, nothing due, failed after a success), packages missing, a certificate
    about to end and an expired one, a file of its own, the helper not answering, and every sentence the
    routes put on it. The fake helper's status is put back afterwards."""
    from swirlgate.web import pages_certificate
    base = {k: (dict(v) if isinstance(v, dict) else v) for k, v in priv.cert.items()}
    texts = [client.get("/certificate").text]
    stage_acme = {"csrf": csrf, "tls": "acme", "name": "fw.example.net", "provider": "cloudflare",
                  "email": "", "cert": "", "key": ""}
    client.post("/certificate/settings", data=stage_acme)
    priv.cert.update(mode="acme", name="fw.example.net", provider="cloudflare", secret_set=True,
                     secret_provider="cloudflare")
    for action in ("issued", "renewed", "deployed", "renamed", "current"):
        priv.cert["last"] = {"ok": True, "action": action, "at": 1795253471, "ok_at": 1795253471}
        texts.append(client.get("/certificate").text)
    priv.cert["last"] = {"ok": False, "action": "failed", "at": 1795253500, "ok_at": 1795253471,
                         "error": "Some challenges have failed."}
    priv.cert["staging"] = True
    texts.append(client.get("/certificate").text)
    priv.cert.update(staging=False, missing=["certbot"], secret_set=False, secret_provider=None, last=None)
    priv.cert["cert"]["days_left"] = 5
    texts.append(client.get("/certificate").text)
    priv.cert["cert"]["days_left"] = -2
    texts.append(client.get("/certificate").text)
    priv.cert["cert"] = None
    texts.append(client.get("/certificate").text)
    priv.cert.update(base)
    client.post("/certificate/settings", data={**stage_acme, "tls": "file", "cert": "/srv/c.pem", "key": "/srv/k.pem"})
    priv.cert.update(mode="file", own_key=False)
    texts.append(client.get("/certificate").text)
    texts.append(client.post("/certificate/settings", data={**stage_acme, "tls": "bogus"}).text)
    texts.append(client.post("/certificate/token", data={"csrf": csrf, "token": ""}).text)
    texts.append(client.post("/certificate/token", data={"csrf": csrf, "token": "abcdefghij123"}).text)
    texts.append(client.post("/certificate/token/remove", data={"csrf": csrf}).text)
    for action in ("issued", "renewed", "deployed", "renamed", "current", "none"):
        priv.cert_renew = {"ok": True, "action": action, "error": None}
        texts.append(client.post("/certificate/renew", data={"csrf": csrf}).text)
    priv.cert_secret_silent = True
    texts.append(client.post("/certificate/token", data={"csrf": csrf, "token": "abcdefghij123"}).text)
    texts.append(client.post("/certificate/token/remove", data={"csrf": csrf}).text)
    priv.cert_secret_silent = False
    priv.cert_renew = {"ok": False, "action": "failed", "error": None}
    texts.append(client.post("/certificate/renew", data={"csrf": csrf}).text)
    priv.cert_renew = {"ok": True, "action": "issued", "error": None}
    priv.cert_fail = "the helper died"
    texts.append(client.get("/certificate").text)
    priv.cert_fail = None
    priv.cert.update(base)
    client.post("/certificate/settings", data={"csrf": csrf, "tls": "self-signed", "name": ""})
    assert pages_certificate.DONE
    return texts


def _expected_flow_pages(client, csrf):
    """The expected flows on Firewall -> Actions: what the form refuses, and the list with an entry that hides a lot. The
    entry is taken out again."""
    post = lambda path, **kw: client.post(f"/firewall/actions/expected{path}", data={"csrf": csrf, **kw}).text    # noqa: E731
    texts = [post(""), post("", source="192.0.2.40", port="x"), post("", source="192.0.2.40\n192.0.2.41"),
             post("/remove", source="192.0.2.40"), post("", source="192.0.2.0/24")]
    post("/remove", source="192.0.2.0/24")
    return texts


def _actions_pages(client, csrf, tmp_path):
    """The Firewall -> Actions page: empty, with a running and an ended action, a device's own name,
    the helper's refusal, and the helper not answering."""
    priv = client.app.state.staging.priv
    texts = [client.get("/firewall/actions").text]
    leases = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
    leases.parent.mkdir(parents=True, exist_ok=True)
    leases.write_text("1795090000 02:00:00:00:00:aa 192.168.30.120 cam-1 *\n")
    for kind, target, minutes in (("block_ip", "192.168.30.120", "240"), ("block_ip", "203.0.113.9", "10"),
                                  ("isolate_device", "02:00:00:00:00:aa", "60"),
                                  ("isolate_device", "02:00:00:00:00:bb", "1440")):
        client.post("/firewall/actions/add", data={"csrf": csrf, "kind": kind, "target": target,
                                                   "minutes": minutes, "reason": "test"})
    client.post("/firewall/actions/2/release", data={"csrf": csrf})
    client.post("/firewall/actions/4/extend", data={"csrf": csrf, "minutes": "240"})
    priv.act["live"][0]["seconds_left"] = 30            # "under a minute"
    priv.act["recent"].append(dict(priv.act["recent"][0], id=9, released_at=None, released_by=None))
    texts.append(client.get("/firewall/actions").text)
    priv.act_refuse = "no"
    texts.append(client.post("/firewall/actions/add", data={"csrf": csrf, "kind": "block_ip",
                                                            "target": "203.0.113.5", "minutes": "30"}).text)
    priv.act_refuse = None
    priv.act_fail = "the helper died"
    texts.append(client.get("/firewall/actions").text)
    priv.act_fail = None
    texts.append(client.post("/firewall/actions/protected",           # a refused line, the form's error
                             data={"csrf": csrf, "protected": "nope"}).text)
    texts += _expected_flow_pages(client, csrf)
    from swirlgate import db
    import time
    conn = db.connect(tmp_path / "console")
    conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) "
                 "VALUES ('block_ip', '203.0.113.9', ?, ?, 'admin', '')", (int(time.time()), int(time.time()) + 600))
    conn.close()
    texts.append(client.get("/").text)                                # the Overview's one timed action
    return texts


def _fixed_zones(monkeypatch):
    """The zone select from one fixed list, so the page says the same words on every box: the real
    list is this machine's tzdata, which is the box's own vocabulary, not the page's."""
    import zoneinfo
    monkeypatch.setattr(zoneinfo, "available_timezones",
                        lambda: {"Europe/Berlin", "America/New_York"})


def _module_lock_pages(client, csrf, stage):
    """The General page with the module lock on and off, over a kernel that is locked and one that is not. The staged copy
    is put back afterwards."""
    staged, texts = stage.text(), []
    disabled = client.app.state.sys_root / "proc/sys/kernel/modules_disabled"
    disabled.parent.mkdir(parents=True, exist_ok=True)
    for setting in ("on", ""):
        client.post("/general", data={"csrf": csrf, "module_lock": setting})
        for kernel in ("1", "0"):
            disabled.write_text(kernel)
            texts.append(client.get("/general").text)
    disabled.unlink()
    stage.write_text(staged)
    return texts


def _general_pages(client, csrf, stage):
    """The General page in its shapes — an admin's page with nothing set (the three "not set"
    cells), the same page after a save that sets all three, the page of a refused save (config's own
    sentence, built around a config path), and the page of a viewer (no form, no wizard button).
    The staged copy is put back afterwards."""
    from fastapi.testclient import TestClient
    from tests.web_util import PASSWORD, csrf_of
    staged = stage.text()
    texts = [client.get("/general").text]                                  # nothing set
    p = client.app.state.sys_root / "usr/share/zoneinfo/Europe/Berlin"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("TZ placeholder\n")
    client.post("/general", data={"csrf": csrf, "hostname": "gw-renamed",
                                  "timezone": "Europe/Berlin", "keymap": "de"})
    texts.append(client.get("/general").text)                              # all three set
    texts.append(client.post("/general", data={"csrf": csrf, "hostname": "Edge 01",
                                               "timezone": "", "keymap": ""}).text)
    stage.write_text(staged)
    client.post("/users", data={"csrf": csrf, "username": "gh", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "gh", "password": PASSWORD})
    other.post("/account/language", data={"csrf": csrf_of(other), "language": "tr"})
    texts.append(other.get("/general").text)                               # the viewer's half
    stage.write_text(staged)
    return texts


def _suricata_pages(client, csrf, stage, priv):
    """The Suricata page in its shapes — the admin's form with no alert yet, the same page with
    one alert, a refused save (watching with no network ticked), a box with no network at all (the
    fieldset's own line), the page of a save refused after the add-on was taken off the box (the only
    way its "not installed yet" paragraph is ever printed: a GET redirects to /addons), and a viewer's
    half with watching on (one network) and off (nothing). The staged copy is put back afterwards."""
    from fastapi.testclient import TestClient
    from tests.web_util import PASSWORD, csrf_of
    staged = stage.text()
    priv.installed.add("suricata")
    texts = [client.get("/suricata").text]
    priv.alerts = [{"timestamp": "2026-11-19T10:00:01", "in_iface": "lan2", "src_ip": "192.168.30.10",
                    "src_port": 4000, "dest_ip": "198.51.100.1", "dest_port": 80, "proto": "TCP",
                    "signature": "ET test-sig", "signature_id": 2000001, "severity": 2,
                    "category": "testcat"}]
    texts.append(client.get("/suricata").text)
    texts.append(client.post("/suricata", data={"csrf": csrf, "enabled": "on"}).text)
    stage.write_text('[system]\nhostname = "gw-test"\n')
    texts.append(client.get("/suricata").text)                        # no network to watch
    stage.write_text(staged)
    client.post("/users", data={"csrf": csrf, "username": "sh", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "sh", "password": PASSWORD})
    other.post("/account/language", data={"csrf": csrf_of(other), "language": "tr"})
    cfg, _ = stage.load()
    cfg.extra["suricata"] = {"enabled": True, "networks": ["iot"], "mode": "ips"}
    stage.save(cfg)
    texts.append(other.get("/suricata").text)                         # watching: iot, in ips mode
    client.post("/suricata", data={"csrf": csrf, "networks": ["iot"]})
    texts.append(other.get("/suricata").text)                         # off, still watching iot
    cfg, _ = stage.load()
    cfg.extra["suricata"] = {"enabled": False, "networks": []}
    stage.save(cfg)
    texts.append(other.get("/suricata").text)                         # off, and nothing to watch
    priv.installed.discard("suricata")
    texts.append(client.post("/suricata", data={"csrf": csrf, "enabled": "on"}).text)
    priv.installed.add("suricata")
    priv.alerts = []
    stage.write_text(staged)
    return texts


def _feeds_pages(client, csrf, stage, priv):
    """The block feeds page in the shapes that print every one of its sentences.

    The reference box has no [[block_feed]] and no [geoip], which is where `No feeds.` and the
    `Block countries` summary come from. Then: two feeds, one switched off (`off`, `Turn on`), and
    a [geoip] with both directions, with a downloaded database and without one (the never-downloaded
    line and its last error). A helper then answers with a feed whose credential is stored, one
    without it and none for a third, which waits for Apply. The last fetch goes through a root helper that says nothing, which
    is what makes the page answer that the status may be out of date. Everything staged here goes
    back afterwards, and the fake helper's geo record with it.
    """
    texts = [client.get("/firewall/feeds").text, client.get("/firewall/countries").text]
    staged = stage.text()
    add = lambda name, kind: client.post("/firewall/feeds/add", data={
        "csrf": csrf, "name": name, "url": f"https://lists.example/{name}.txt",
        "kind": kind, "every": "1d"})
    add("drop", "ip")
    add("mac-list", "mac")
    client.post("/firewall/feeds/toggle", data={"csrf": csrf, "name": "mac-list"})
    feeds_staged = stage.text()                     # the reference config plus the two feeds
    geo = {"tried": 1700000000, "ok": 1700000000, "entries": 41233, "error": None}
    for direction in ("both", "in"):
        priv.geo = {"geoip": geo}
        stage.write_text(feeds_staged + f'\n[geoip]\ncountries = ["RU", "CN"]\ndirection = "{direction}"\n')
        texts.append(client.get("/firewall/countries").text)
    priv.geo = {"geoip": {"tried": 1700000000, "error": "dbip-country-lite-2026-11.csv.gz: HTTP 404"}}
    texts.append(client.get("/firewall/countries").text)
    loud = stage.priv
    add("signed", "ip")
    rows = [sources.row("block_feed", "drop", secret=False), sources.row("block_feed", "mac-list", secret=True, updated=1)]
    stage.priv = lambda verb, *a, **k: (0, {"sources": rows}) if verb == "sources-status" else loud(verb, *a, **k)
    texts.append(client.get("/firewall/feeds").text)
    silent = lambda verb, *a, **k: (1, {}) if verb == "sources-status" else loud(verb, *a, **k)
    stage.priv = silent
    texts.append(client.get("/firewall/feeds").text)
    stage.priv, priv.geo = loud, {}
    stage.write_text(staged)
    return texts


def _quarantine_pages(client, csrf, stage):
    """The quarantine page with no device (the empty-table line) and with one, whose MAC has no
    lease — the shape that prints `none` and the Release button."""
    texts = [client.get("/firewall/quarantine").text]
    client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": "02:00:00:00:00:99",
                                                  "name": "cam", "note": "", "back": ""})
    texts.append(client.get("/firewall/quarantine").text)
    stage.write_text(stage.running_text())
    return texts


def _rule_pages(client, stage):
    """The rules page of the reference box (four rules, two of them with no time window) and of
    a box with no rule at all, which is what prints the empty-table line."""
    texts = [client.get("/firewall/rules").text]
    staged = stage.text()
    stage.write_text('[system]\nhostname = "gw-test"\n')
    texts.append(client.get("/firewall/rules").text)
    stage.write_text(staged)
    return texts


def _firewall_pages(client, csrf, stage):
    """The zones page in its three shapes — the reference box's four zones as an admin sees it
    (its edit form), as a viewer sees it (the yes/no columns), and on a box with no zone at all,
    which is what prints the empty-table line. The page reads the staged config, so the zone-less
    box goes there and is put back afterwards."""
    texts = [client.get("/firewall").text]
    staged = stage.text()
    stage.write_text('[system]\nhostname = "gw-test"\n')
    texts.append(client.get("/firewall").text)
    stage.write_text(staged)
    client.post("/users", data={"csrf": csrf, "username": "eve", "password": PASSWORD, "role": "viewer"})
    eve = TestClient(client.app, base_url="https://swirlgate.test")
    eve.post("/login", data={"username": "eve", "password": PASSWORD})
    # a viewer's table prints the two switches as words, so one zone has each of them on
    cfg, _ = stage.load()
    cfg.zones[0].masquerade = True
    cfg.zones[1].force_dns = True
    stage.save(cfg)
    texts.append(eve.get("/firewall").text)
    stage.write_text(staged)
    return texts


def _msgid_shown(msgid: str, pages: str, plain: str) -> bool:
    """A msgid with named placeholders prints with its placeholders filled in, so what has to be
    on the page is the text around each of them.

    A page escapes what a template prints outside a `{% trans %}` body, so a sentence with an
    apostrophe or a quote in it arrives as `&#x27;` / `&quot;`: the second check compares the
    unescaped page with the unescaped sentence. `plain` is `html.unescape(pages)`: the caller has it made once,
    the pages are megabytes and the catalog has thousands of sentences."""
    # a literal % next to a placeholder is %% in the msgid (gettext's escape) and % on the page
    parts = [p.replace("%%", "%").replace("&", "&amp;") for p in re.split(r"%\([a-z_]+\)s", msgid) if p]
    return all(part in pages or html.unescape(part) in plain for part in parts)


def _applying_texts(client, csrf, stage, priv, tmp_path) -> str:
    """The slow-apply progress page in each of its steps. The apply has ended when this returns: while its thread is
    alive the console answers any other Apply with the progress page."""
    import threading
    from swirlgate.web import app as web_app
    old_wait, web_app.APPLY_WAIT = web_app.APPLY_WAIT, 0.05
    priv.apply_gate, priv.refuse = threading.Event(), None
    try:
        cfg, _ = stage.load()
        cfg.system.hostname = "applying"
        stage.save(cfg)
        client.post("/changes/apply", data={"csrf": csrf})
        prog = tmp_path / "var/lib/swirlgate/apply-progress.json"
        prog.parent.mkdir(parents=True, exist_ok=True)
        out = ""
        for step, detail in (("check", ""), ("check-suricata", ""), ("suricata-rules", ""), ("install", ""),
                             ("restart", "swirlgate-zeek.service"), ("restart", "")):
            prog.write_text(f'{{"step": "{step}", "detail": "{detail}"}}')
            out += client.get("/changes/applying").text
        before = dict(priv.state)
        priv.state = {"state": "pending", "deadline": 10 ** 10, "started": 1}      # a rollback at work
        prog.write_text('{"step": "rollback", "detail": ""}')
        out += client.get("/changes/pending").text
        prog.write_text('{"step": "restart", "detail": ""}')       # as the loop left it
        priv.state = before
    finally:
        priv.apply_gate.set()
        web_app.APPLY_WAIT = old_wait
    for _ in range(500):
        if client.get("/changes/applying", follow_redirects=False).status_code == 303:     # to the countdown: it ended
            return out
        threading.Event().wait(0.02)
    raise AssertionError("the apply did not end after its gate opened")


def _unmatched_texts(client, csrf, stage, priv) -> str:
    """An Apply refused because no port of the configuration is a NIC of this machine (with the machine's cards, and
    with none), and the confirm page of an apply that went on with a port missing."""
    out = ""
    nic = {"nic": "enp1s0", "mac": "02:00:00:bb:00:09", "link": "1000 Mb/s", "driver": "igc"}
    try:
        cfg, _ = stage.load()
        cfg.system.hostname = "mine"
        stage.save(cfg)
        for nics in ([nic], []):
            priv.apply_answer = (2, {"error": "x", "unmatched": {"ports": [{"name": "lan1", "mac": "02:00:00:00:00:01"}],
                                                                "nics": nics}})
            out += client.post("/changes/apply", data={"csrf": csrf}).text
        priv.state = {"state": "pending", "deadline": 10 ** 10, "started": 1,
                      "ports_missing": [{"name": "spare", "mac": "02:00:00:00:00:02"}],
                      "pppoe_silent": [{"network": "wan", "command": "sudo swirlgate pppoe-password"}]}
        out += client.get("/changes/pending").text
        cfg.network("wan").proto = "pppoe"
        stage.save(cfg)
        priv.pppoe["staged_without"] = priv.state["pppoe_silent"]
        out += client.get("/changes").text
    finally:
        priv.pppoe.pop("staged_without", None)
        priv.apply_answer = None
        priv.state = {"state": "idle"}
        stage.discard()
    return out


def _moved_texts(client, csrf, stage, running) -> str:
    """The Changes page when the running config changed under the staged copy: the notice, the refused Apply
    and the refused carry-over."""
    before = running.read_text()
    out = ""
    try:
        cfg, _ = stage.load()
        cfg.system.hostname = "mine"
        stage.save(cfg)
        running.write_text(before.replace('hostname = "', 'hostname = "other-', 1) if 'hostname = "' in before
                           else '[system]\nhostname = "other"\n' + before)
        out += client.get("/changes").text
        out += client.post("/changes/apply", data={"csrf": csrf}).text
        out += client.post("/changes/rebase", data={"csrf": csrf}).text
        stage.priv.sweep_fails = True                    # the discard that could not clean up the secrets
        out += client.post("/changes/discard", data={"csrf": csrf}).text
        stage.priv.sweep_fails, stage.priv.sweep_removes = False, True       # one that cleaned up a stored secret
        out += client.post("/changes/discard", data={"csrf": csrf}).text
    finally:
        stage.priv.sweep_fails = stage.priv.sweep_removes = False
        stage.discard()
        running.write_text(before)
    return out


def _inspection_texts(client, running, tmp_path) -> str:
    """The Status page's Suricata and Zeek cards: no figures yet, figures, and not running."""
    import json
    before = running.read_text()
    running.write_text(before + '\n[suricata]\nenabled = true\nnetworks = ["home"]\n'
                       '\n[zeek]\nenabled = true\nnetworks = ["home"]\n')
    s = tmp_path / "var/lib/swirlgate/addon-summary.json"
    s.parent.mkdir(parents=True, exist_ok=True)
    s.unlink(missing_ok=True)
    out = client.get("/").text
    for up in (True, False):
        s.write_text(json.dumps({"suricata": {"running": up, "alerts_24h": 7, "high": 1, "medium": 2, "low": 4,
                                              "last_alert": 1795600000, "drop_pct": 0.5, "rules": 53586},
                                 "zeek": {"processes": 4 if up else 0, "connections_1h": 12, "hosts_24h": 3,
                                          "log_bytes": 1024}}))
        out += client.get("/").text
    # The CrowdSec card in its states — figures, the bouncer down, the engine down
    running.write_text(before + '\n[crowdsec]\n')
    for up, bouncer in ((True, True), (True, False), (False, False)):
        s.write_text(json.dumps({"crowdsec": {"running": up, "bouncer": bouncer, "banned": 14457, "community": 14454,
                                              "console": 1, "local": 2, "alerts_24h": 3, "lists": 2,
                                              "top_scenario": {"name": "crowdsecurity/ssh-bf", "count": 2}}}))
        out += client.get("/").text
    running.write_text(before)
    return out


def _proposal_texts(client, csrf, stage, running, tmp_path) -> str:
    """The Suricata page's "Rules the brain would silence" in every state: no answer yet, no answer at all, each word
    the brain declines with, a list (with and without rules, facts known and not, each reason a rule is left out), a
    list too old; and every refusal of its two buttons."""
    import time
    from swirlgate import brain_proposals as bp
    from swirlgate import db
    from tests import proposal_fakes as fakes
    now = int(time.time())
    before, staged = running.read_text(), stage.staged_path.read_text() if stage.staged_path.exists() else None
    conn = db.connect(running.parent.parent / "console")
    kept = [tuple(r) for r in conn.execute("SELECT * FROM brain")]
    summary = tmp_path / "var/lib/swirlgate/addon-summary.json"
    was = summary.read_text() if summary.exists() else None
    out = ""

    def ask():
        return client.post("/suricata/proposals/ask", data={"csrf": csrf}).text

    def stage_it(**data):
        return client.post("/suricata/proposals/stage", data={"csrf": csrf, **data}).text
    try:
        stage.discard()
        running.write_text(fakes.CONFIG)
        fakes.write_summary(tmp_path)
        fakes.pair(conn)
        out += client.get("/suricata").text
        fact = {"name": "ET INFO X", "class": "c", "kind": "Information: not a threat by itself", "severity": 3, "count": 3,
                "share": 1.0}
        rows = [fact | {"sid": 1, "devices": None, "who": [], "at_least": True, "severe_too": None},
                fact | {"sid": 2, "devices": 0, "who": [], "at_least": False, "severe_too": False},
                fact | {"sid": 3, "devices": 9, "who": ["192.168.50.20"], "at_least": True, "severe_too": True}]
        base = {"id": "r", "state": "asked", "at": now, "by": "admin", "taken": None, "rules": rows, "judge": rows[:1]}
        late = now - bp.ANSWER_S - 60
        listed = base | {"state": "answered", "reasons": {"1": "a", "2": "b", "3": "c"},
                         "dropped": {"severe": 1, "not_sent": 0, "malformed": 0},
                         "pick": {"by": "admin", "at": now, "staged": [9], "left": [
                             [n, why] for n, why in enumerate(("off", "drops", "enabled", "gone", "severe", "not_listed"))]}}
        for rec in (base, base | {"taken": now}, base | {"at": late}, base | {"at": late, "taken": late},
                    *(base | {"state": "declined", "cannot": word} for word in bp.CANNOT), listed,
                    listed | {"reasons": {}}, listed | {"at": now - bp.LIVES_S - 60}):
            bp._store(conn, rec)
            out += client.get("/suricata").text
        out += stage_it(request="r", sid=["1"])                                  # the list is too old
        bp._store(conn, listed)
        out += stage_it(request="r") + stage_it(request="r", sid=["77"])         # nothing ticked; nothing left
        bp._store(conn, base)
        out += ask()                                                             # one is open
        bp._store(conn, {})
        fakes.write_summary(tmp_path, [])
        out += ask()                                                             # nothing to send
        for change in ({"mode": "defense"}, {"mode": "monitoring"}, {"online": 0}):
            fakes.pair(conn, **change)
            out += ask()
        fakes.pair(conn)
        running.write_text(fakes.CONFIG.replace(fakes.MODEL, ""))
        out += ask()
        running.write_text(fakes.CONFIG)
        for _ in range(bp.PER_HOUR):
            conn.execute("INSERT INTO audit (at, actor, action) VALUES (?, 'admin', ?)", (now, bp.ASK))
        out += ask()
        conn.execute("DELETE FROM audit WHERE action = ?", (bp.ASK,))
    finally:
        conn.execute("DELETE FROM brain")
        for r in kept:
            conn.execute(f"INSERT INTO brain VALUES ({', '.join('?' * len(r))})", r)
        conn.close()
        running.write_text(before)
        stage.staged_path.write_text(staged) if staged is not None else stage.discard()
        summary.write_text(was) if was is not None else summary.unlink()
    return out


def _suricata_rules_texts(client, csrf, priv, running, tmp_path) -> str:
    """The Suricata page's rules table with one rule of each kind, a turned-off rule, an empty
    table, the refusals of its two forms, and the Status card's DoH hint."""
    import json
    from swirlgate.web import pages_suricata
    priv.installed.add("suricata")
    s = tmp_path / "var/lib/swirlgate/addon-summary.json"
    s.parent.mkdir(parents=True, exist_ok=True)
    s.write_text(json.dumps({"suricata": {"by_rule": []}}))
    out = client.get("/suricata").text
    sigs = [prefix + "X" for prefix, _ in pages_suricata.KINDS] + ["ET MALWARE X", "ET INFO DNS over HTTPS X"]
    rules = [{"sid": i + 1, "signature": sig, "category": "c", "severity": 3, "count": 1, "last": 1}
             for i, sig in enumerate(sigs)]
    s.write_text(json.dumps({"suricata": {"running": True, "by_rule": rules}}))
    before = running.read_text()
    running.write_text(before + '\n[suricata]\nenabled = true\nnetworks = ["home"]\n')
    out += client.get("/").text
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"]})
    client.post("/suricata/rules/off", data={"csrf": csrf, "sid": "1"})
    out += client.get("/suricata").text
    out += client.post("/suricata/rules/off", data={"csrf": csrf, "sid": "0"}).text
    out += client.post("/suricata/rules/on", data={"csrf": csrf, "matcher": "999"}).text
    out += client.get("/suricata?sid=1").text          # recent alerts of one rule: the notice and its link
    client.post("/suricata/rules/on", data={"csrf": csrf, "matcher": "group:stream-events.rules"})
    out += client.get("/suricata").text                # the stream rules turned on as a group: the line that undoes it
    client.post("/suricata/rules/stream-off", data={"csrf": csrf})
    # the capture's missed share: the page's line and the card's qualifier, with a share that warns
    import time
    s.write_text(json.dumps({"suricata": {"running": True, "by_rule": rules, "capture": {
        "at": int(time.time()), "window_s": 3000, "packets": 1_000_000, "missed": 37_000, "pct": 3.7}}}))
    out += client.get("/suricata").text + client.get("/").text
    # the mode and the drop list: ips with nothing to drop, a rule marked Drop in ids and in ips,
    # a blocked alert, and the refusals of the mode radio and the two drop buttons
    out += client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"], "mode": "x"}).text
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"], "mode": "ips"})
    out += client.get("/suricata").text
    # the packets in the path: with an interval and after a restart
    import time
    inline = {"at": int(time.time()), "uptime_s": 900, "accepted": 5000, "blocked": 30, "rejected": 0, "replaced": 0,
              "rule_blocked": 1, "restarted": True, "interval_s": 60, "interval_rule_blocked": 0,
              "interval": {"accepted": 900, "blocked": 4, "rejected": 0, "replaced": 0}}
    s.write_text(json.dumps({"suricata": {"running": True, "by_rule": rules, "inline": inline}}))
    out += client.get("/suricata").text
    # the same numbers with Suricata's reasons: the table of why packets were dropped
    why = {"rules": 1, "flow_drop": 3}
    s.write_text(json.dumps({"suricata": {"running": True, "by_rule": rules, "inline": {
        **inline, "drop_reasons": why, "interval_drop_reasons": why}}}))
    out += client.get("/suricata").text
    s.write_text(json.dumps({"suricata": {"running": True, "by_rule": rules}}))
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"], "mode": "ids"})
    client.post("/suricata/rules/drop", data={"csrf": csrf, "sid": "2"})
    out += client.get("/suricata").text
    out += client.post("/suricata/rules/drop", data={"csrf": csrf, "sid": "1"}).text
    out += client.post("/suricata/rules/off", data={"csrf": csrf, "sid": "2"}).text
    out += client.post("/suricata/rules/alert", data={"csrf": csrf, "matcher": "999"}).text
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"], "mode": "ips"})
    priv.alerts = [{"timestamp": "t", "in_iface": "lan3", "src_ip": "198.51.100.9", "src_port": 1,
                    "dest_ip": "192.168.40.10", "dest_port": 22, "proto": "TCP", "signature": "ET SCAN X",
                    "signature_id": 2, "severity": 2, "category": "c", "action": "blocked"}]
    out += client.get("/suricata").text
    priv.alerts = []
    # before IPS: a box too small for it (the note and the refusal), and the IDS counter's shapes
    import time
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"], "mode": "ids"})
    mem = tmp_path / "proc/meminfo"
    mem.parent.mkdir(parents=True, exist_ok=True)
    mem.write_text("MemTotal: 1900000 kB\nMemAvailable: 900000 kB\n")
    out += client.get("/suricata").text
    out += client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"], "mode": "ips"}).text
    mem.unlink()
    hist = tmp_path / "var/lib/swirlgate/history"
    hist.mkdir(parents=True, exist_ok=True)
    kept = {f: f.read_text() for f in hist.glob("*.toml")}      # the earlier applies' confirmed configs
    for f in kept:
        f.unlink()
    ids = '[suricata]\nenabled = true\nnetworks = ["home"]\n'
    for days in (0, 1, 9):          # today + at least, 1 day, N days
        made = hist / time.strftime("%Y%m%d-%H%M%S.toml", time.localtime(time.time() - days * 86400 - 60))
        made.write_text(ids)
        out += client.get("/suricata").text
    for f in hist.glob("*.toml"):
        f.unlink()
    for f, text in kept.items():
        f.write_text(text)
    running.write_text(before)
    return out


def test_every_msgid_in_the_tr_catalog_is_used(env, tmp_path, monkeypatch):
    """Each msgid must be something the console actually prints, or it does not belong in the file.

    The English pages say the msgids themselves (no catalog), so the pages fetched with every
    banner on (across all seven nav groups, since the sub-menu is per group), plus the pages fetched
    in the shapes that show each of their messages, are the list of what is asked for.
    """
    client, csrf, stage, priv, running = env
    client.get("/")                      # the status page before the banners are switched on
    client, csrf, stage, priv = _banners_on((client, csrf, stage, priv, running), tmp_path)
    pages = "".join(_page_texts(client, csrf, stage, priv, running, tmp_path))
    import json
    (tmp_path / "run/swirlgate/storage.json").write_text(json.dumps({"disk": "vda", "mode": "ram"}))
    for name, text in (("sys/class/hwmon/hwmon0/name", "nct6798"), ("sys/class/hwmon/hwmon0/fan1_input", "1180"),
                       ("sys/class/hwmon/hwmon0/fan2_input", "900"),
                       ("proc/sys/net/netfilter/nf_conntrack_count", "97"),
                       ("proc/sys/net/netfilter/nf_conntrack_max", "262144")):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text + "\n")
    pages += client.get("/").text                    # the disk-writes card's other mode, two fans, tracked connections
    pages += client.get("/?refresh=0").text          # auto-refresh stopped: the link to start it
    from fastapi.testclient import TestClient
    stranger = TestClient(client.app, base_url="https://swirlgate.test")      # nobody signed in: the sign-in page, and a refusal
    pages += stranger.get("/login").text + stranger.post("/login", data={"username": "admin", "password": "not-it"}).text
    pages += _setup_texts(tmp_path / "new-box", running)
    pages += _applying_texts(client, csrf, stage, priv, tmp_path)
    pages += _moved_texts(client, csrf, stage, running)
    was, priv.state = priv.state, {"state": "idle"}
    pages += client.post("/changes/rollback", data={"csrf": csrf}).text      # the button with no change on trial
    priv.state = was
    priv.confirm_refused = apply.NOT_CONFIRMABLE                         # a restart's trial, which no confirm keeps
    pages += client.post("/changes/confirm", data={"csrf": csrf}).text
    priv.confirm_refused = None
    pages += "".join(_canary_hits_pages(client, stage))
    pages += _unmatched_texts(client, csrf, stage, priv)
    pages += "".join(_ups_card_pages(client, priv, running))
    pages += _inspection_texts(client, running, tmp_path)
    pages += _suricata_rules_texts(client, csrf, priv, running, tmp_path)
    pages += _proposal_texts(client, csrf, stage, running, tmp_path)
    # Status → Logs: the form, a cut table, a missing previous boot, the uplink note
    priv.journal_cut = True
    pages += client.get("/logs?source=uplink").text
    priv.journal_cut, priv.journal_previous = False, False
    pages += client.get("/logs?boot=-1").text + client.get("/logs?boot=-2").text
    priv.journal_entries = []
    pages += client.get("/logs").text
    state = tmp_path / "var/lib/swirlgate/state.json"          # the banner of a box that started on an earlier config
    for rec in ({"used": "20251201-100000.toml", "why": "x"}, {"used": None, "why": "x"},
                {"used": None, "why": "x", "lifeline": {"source": "swirlgate.toml", "where": "m0 at 192.0.2.1/24"}}):
        state.write_text(json.dumps({"state": "idle", "boot_fallback": rec}))
        pages += client.get("/").text
    state.write_text(json.dumps({"state": "idle", "config_refused": {"problems": ["x"], "fix": "y"}}))
    pages += client.get("/").text
    state.unlink()
    for name in ("openvpn", "ipsec", "suricata", "zeek", "crowdsec", "ups", "brain", "ai"):     # the question for each add-on
        priv.installed.add(name)
        pages += client.post(f"/addons/{name}/remove", data={"csrf": csrf, "delete_data": "1"}).text
    priv.data_left = [{"path": "/opt/zeek/logs", "why": "is a mount point: left alone"},
                      {"path": "/etc/crowdsec", "why": "is a symbolic link: left alone"},
                      {"path": "/etc/openvpn", "why": "a directory above it is a symbolic link: left alone"}]
    priv.data_paths = ["/etc/openvpn"]
    pages += client.post("/addons/openvpn/remove-data", data={"csrf": csrf}).text
    priv.data_paths, priv.data_left, priv.data_audit_fail = [], [], True
    pages += client.post("/addons/zeek/remove-data", data={"csrf": csrf}).text
    pages += client.post("/addons/zeek/remove", data={"csrf": csrf, "delete_data": "1"}).text
    original = type(priv).__call__
    for refusal in (install.NFS_IN_USE, install.RPCBIND_IN_USE):
        monkeypatch.setattr(type(priv), "__call__", lambda self, verb, *a, input=None, why=refusal: (
            (2, {"error": why}) if verb == "addon-remove" else original(self, verb, *a, input=input)))
        pages += client.post("/addons/nfs-client/remove", data={"csrf": csrf}).text
    box = lambda argv: __import__("subprocess").CompletedProcess(argv, 1, "", "")          # noqa: E731 (nothing installed)
    for refusal in (install.NO_BRAIN_SECTION, install._missing_needs(REGISTRY["brain"], box, tmp_path / "no-addons"),
                    "the AI add-on is needed by the Brain add-on: remove Brain first"):     # (test_brain_addon.py asks for it)
        monkeypatch.setattr(type(priv), "__call__", lambda self, verb, *a, input=None, why=refusal: (
            (2, {"error": why}) if verb == "addon-install" else original(self, verb, *a, input=input)))
        pages += client.post("/addons/brain/install", data={"csrf": csrf}).text
    # a removal that leaves data on the box
    monkeypatch.setattr(type(priv), "__call__", lambda self, verb, *a, input=None: (
        (0, {"name": "crowdsec", "installed": False, "kept": ["/etc/crowdsec"]}) if verb == "addon-remove"
        else original(self, verb, *a, input=input)))
    pages += client.post("/addons/crowdsec/remove", data={"csrf": csrf}).text
    priv.doctor = {"checks": [{"name": "sudo", "level": "warn", "detail": "passwordless sudo: 90-dev: dev", "fix": "x",
                               "key": "k1", "accepted": {"by": "admin", "at": 1790000000, "reason": "dev box"}},
                              {"name": "listen", "level": "warn", "detail": "unexpected: tcp 0.0.0.0:8123 python3",
                               "fix": "y", "key": "k2", "accepted": None}]}
    pages += client.get("/health").text                  # an accepted warning, and one that can be accepted
    pages += _verdict_pages(client, priv)
    pages += _multiwan_pages(client, csrf, stage, priv, running)
    pages += _metrics_pages(client, csrf, stage, priv)
    pages += _restart_pages(client)
    priv.installed |= {"openvpn", "ipsec", "suricata", "zeek", "crowdsec", "ups", "metrics"}
    monkeypatch.setattr("swirlgate.web.app.ADDONS_CACHE_SECS", -1)
    pages += client.get("/search").text + client.get("/search?q=nosuchword").text       # every page's words, and no match
    plain = html.unescape(pages)
    missing = [m for m in _tr_entries() if m and not _msgid_shown(m, pages, plain)]
    assert missing == []


def _setup_texts(root, running) -> str:
    """The first page of a box with no account yet, and each refusal it can show."""
    from swirlgate import setup_code
    from swirlgate.web.app import create_app
    from swirlgate.web.staging import Staging
    from tests.web_util import FakePriv
    fresh = TestClient(create_app(root / "console", Staging(root / "console", running=running, priv=FakePriv()),
                                  sys_root=root), base_url="https://swirlgate.test")
    code = setup_code.ensure(root / "console")
    form = {"code": code, "username": "admin", "password": PASSWORD, "password2": PASSWORD}
    return fresh.get("/setup").text + "".join(fresh.post("/setup", data={**form, **wrong}).text for wrong in (
        {"code": "AAAA-AAAA-AAAA-AAAA"}, {"password2": PASSWORD + "x"}, {"username": "9"}))


def _verdict_pages(client, priv) -> str:
    """The Overview with each verdict of the health checks: nothing found and one warning accepted, a failure and a warning,
    an old answer, checks that could not run, and a first run that is not done."""
    import dataclasses
    from unittest import mock
    from swirlgate.web import pages_health
    kept, was, pages = client.app.state.checks, priv.doctor, ""
    ok, accepted = {"name": "ssh", "level": "ok", "detail": "keys only"}, {"by": "admin", "at": 1790000000, "reason": ""}
    warn = {"name": "sudo", "level": "warn", "detail": "passwordless sudo", "fix": "x", "key": "k1"}
    for checks in ([{**warn, "accepted": accepted}], [{**ok, "level": "fail"}, warn]):
        priv.doctor = {"checks": checks}
        kept.run()
        pages += client.get("/").text
    kept._last = dataclasses.replace(kept._last, at=kept._last.at - 2 * pages_health.KEEP)
    pages += client.get("/").text
    for answer in (pages_health.Answer(0.0, [], "the helper died"), None):
        with mock.patch.object(kept, "latest", return_value=answer):
            pages += client.get("/").text
    priv.doctor = was
    kept.run()
    return pages


def _restart_pages(client) -> str:
    """The Status page after a restart nobody asked for, with and without the watchdog's word."""
    root, pages = client.app.state.sys_root, ""
    for rel, text in (("proc/uptime", "120.0 100.0\n"), ("proc/sys/kernel/random/boot_id", "b\n")):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    record = root / "var/lib/swirlgate/boot.json"
    record.parent.mkdir(parents=True, exist_ok=True)
    for restart in ("watchdog", "unasked"):
        record.write_text(f'{{"boot": "b", "ended": false, "restart": "{restart}"}}')
        pages += client.get("/").text
    return pages


def _metrics_pages(client, csrf, stage, priv) -> str:
    """The Metrics page: not installed (only a refused save prints that), off, a refused save, on and staged, running
    with and without a scrape, a unit that is down, no answer from the helper, no network at all, and a viewer's."""
    from fastapi.testclient import TestClient
    from tests.web_util import PASSWORD
    staged = stage.text()
    priv.installed.discard("metrics")
    pages = client.post("/metrics", data={"csrf": csrf, "enabled": "on"}).text
    priv.installed.add("metrics")
    pages += client.get("/addons").text + client.get("/metrics").text
    pages += client.post("/metrics", data={"csrf": csrf, "enabled": "on"}).text          # no network ticked
    client.post("/metrics", data={"csrf": csrf, "enabled": "on", "networks": ["srv"], "allow": ""})
    pages += client.get("/metrics").text
    up = {"swirlgate-node-exporter.service": "active", "swirlgate-metrics.service": "active"}
    for units, scraped in ((up, None), (up, 1_700_000_000), ({**up, "swirlgate-metrics.service": "failed"}, None)):
        priv.metrics = {"configured": True, "units": units, "missing": [], "elsewhere": [], "snapshot_age": 3,
                        "last_scrape": scraped}
        pages += client.get("/metrics").text
    priv.metrics = None
    pages += client.get("/metrics").text
    client.post("/users", data={"csrf": csrf, "username": "mx", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "mx", "password": PASSWORD})
    pages += other.get("/metrics").text
    cfg, _ = stage.load()
    cfg.extra["metrics"]["allow"] = [str(cfg.network("srv").interface.network.network_address + 9)]
    stage.save(cfg)
    pages += other.get("/metrics").text
    stage.write_text('[system]\nhostname = "gw-test"\n')
    pages += client.get("/metrics").text
    stage.write_text(staged)
    return pages


def _multiwan_pages(client, csrf, stage, priv, running) -> str:
    """The Multi-WAN page with one uplink, with two (off, then on), every state the table shows, and the UPnP page that
    asks which uplink the ports are opened on."""
    pages = client.get("/multiwan").text
    second = {"csrf": csrf, "name": "wan2", "zone": "wan", "port": "lan6", "proto": "pppoe", "username": "u", "password": "x"}
    pages += client.post("/networks/add", data=second).text                  # a second uplink, the tick left out
    pages += client.post("/networks/add", data={**second, "proto": "none", "password": "", "together": "on"}).text
    client.post("/networks/add", data={**second, "together": "on"})
    pages += client.post("/networks/wan2/delete", data={"csrf": csrf}).text
    stage.staged_path.unlink(missing_ok=True)                                # the pages show the staged config, if any
    running.write_text(running.read_text() + '\n[[network]]\nname = "wan2"\nports = ["lan6"]\nproto = "dhcp"\nzone = "wan"\n')
    pages += client.get("/multiwan").text                                    # off, the helper says so
    row = {"name": "wan", "device": "wan", "state": "up", "since": 1_900_000_000, "reason": "answering",
           "address": "198.51.100.9", "weight": 1, "share": 50, "good": 5, "bad": 0,
           "probe": {"ok": True, "target": "198.51.100.1", "method": "icmp", "rtt_ms": 4.2},
           "connections": 12, "rx_bytes": 1_500_000, "tx_bytes": 90_000}
    for extra in ({"state": "down", "reason": "no carrier", "share": 0, "probe": {"ok": False}},
                  {"state": "unknown", "reason": "not seen yet", "probe": None, "address": None}):
        priv.multiwan = {"enabled": True, "running": True, "stale": False, "age": 2, "mode": "balance", "all_down": False,
                         "errors": ["nft refused the table"], "uplinks": [row, {**row, "name": "wan2", "device": "wan2"} | extra]}
        pages += client.get("/multiwan").text
    priv.multiwan["stale"], priv.multiwan["all_down"] = True, True
    pages += client.get("/multiwan").text
    client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "balance"})      # staged: the section is on
    pages += client.get("/upnp").text
    client.post("/networks/sqm/uplinks", data={"csrf": csrf, "enabled_wan": "on", "download_wan": "900", "upload_wan": "90"})
    pages += client.get("/networks/sqm").text                                # one uplink shaped, the other said not to be
    client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "balance"})
    client.post("/multiwan/rules/add", data={"csrf": csrf, "name": "game_pc", "uplink": "wan", "network": "iot"})
    client.post("/multiwan/rules/add", data={"csrf": csrf, "name": "bank", "uplink": "wan2", "dest": "203.0.113.9"})
    priv.multiwan = {"enabled": True, "running": True, "stale": False, "age": 2, "mode": "balance", "all_down": False, "errors": [],
                     "uplinks": [row, {**row, "name": "wan2", "device": "wan2"}],
                     "rules": [{"name": "game_pc", "uplink": "wan", "fallback": "any", "state": "fallback", "since": 1, "connections": 2, "addresses": None},
                               {"name": "bank", "uplink": "wan2", "fallback": "block", "state": "blocking", "since": 1, "connections": 0, "addresses": None}]}
    pages += client.get("/multiwan").text + client.get("/multiwan?edit=bank").text
    # a tunnel the box dials, tied to an uplink: the field in the peer's form and the note beside its endpoint
    client.post("/wireguard/add", data={"csrf": csrf, "name": "wg7", "address": "10.44.15.1/24", "zone": "lab"})
    client.post("/wireguard/wg7/peers/add", data={"csrf": csrf, "peer": "far", "public_key": "D" * 42 + "E=",
                                                  "allowed_ips": "10.44.15.2/32", "endpoint": "198.51.100.77:51820", "uplink": "wan2"})
    pages += client.get("/wireguard").text
    priv.multiwan["rules"][1]["state"] = "backup"
    priv.multiwan["rules"][1]["using"] = "wan2"
    priv.multiwan.update(restricted_only=True, restricted_rules=1)
    pages += client.get("/multiwan").text
    priv.multiwan["rules"][1]["state"] = "active"
    pages += client.get("/multiwan").text
    client.post("/multiwan/rules/add", data={"csrf": csrf, "name": "x", "uplink": "wan2", "host": "nobody"})
    priv.multiwan = None                                                     # the helper does not answer
    pages += client.get("/multiwan").text
    client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "balance", "weight_wan": "x"})   # a refused form
    return pages


# --- the own-account sections and the messages their routes hand over

def test_a_tr_user_sees_the_own_account_sections_in_turkish(env, real_tr):
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    page = client.get("/account").text            # -> /users
    assert "<summary>Görünüm</summary>" in page
    assert "<summary>Dil</summary>" in page and "<summary>Şifreyi değiştir</summary>" in page
    assert ">Kaydet<" in page
    assert "Açık" in page and "Koyu" in page and "Otomatik" in page
    assert "<summary>Appearance</summary>" not in page and ">Save<" not in page
    assert "Dark</label>" not in page and "Auto — follows" not in page


def test_the_saved_line_after_the_theme_post_is_turkish(env, real_tr):
    """The theme post answers with a redirect, so the line comes back with the page it redirects to."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    r = client.post("/account/theme", data={"csrf": csrf, "mode": "dark"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/users?saved=theme"
    page = client.get(r.headers["location"]).text
    assert "Görünüm kaydedildi." in page and "Appearance saved" not in page


def test_the_saved_line_after_the_language_post_is_turkish(env, real_tr):
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    r = set_language(client, csrf, "tr")                # the same choice: the post still succeeds
    assert r.status_code == 303 and r.headers["location"] == "/users?saved=language"
    page = client.get(r.headers["location"]).text
    assert "Dil kaydedildi." in page and "Language saved" not in page


def test_an_unknown_language_shows_its_error_in_turkish(env, real_tr):
    """The sentence is users.py's English one; the page translates it where it prints it."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    r = set_language(client, csrf, "de")
    assert r.status_code == 400
    assert "Dil: English ya da Türkçe seçin." in r.text
    assert "Language: choose English or" not in r.text


def test_an_unknown_theme_shows_its_error_in_turkish(env, real_tr):
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    r = client.post("/account/theme", data={"csrf": csrf, "theme": "neon"}, follow_redirects=False)
    assert r.status_code == 400
    assert "Tema: Swirlgate, Terminal ya da Grafit seçin." in r.text
    r = client.post("/account/theme", data={"csrf": csrf, "mode": "neon"}, follow_redirects=False)
    assert r.status_code == 400 and "Kip: Otomatik, Açık ya da Koyu seçin." in r.text


def test_the_password_page_and_its_messages_are_turkish(env, real_tr):
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    post = lambda cur, new, new2: client.post("/account/password", data={
        "csrf": csrf, "current_password": cur, "new_password": new, "new_password2": new2})
    r = post("not the password", "a fresh long pass1", "a fresh long pass1")
    assert r.status_code == 400 and "Şimdiki şifre yanlış." in r.text
    r = post(PASSWORD, "a fresh long pass1", "another new pass2")
    assert r.status_code == 400 and "Yeni şifrelerin ikisi aynı değil." in r.text
    r = post(PASSWORD, "short", "short")
    assert r.status_code == 400 and "En az 10 karakter kullanın." in r.text
    r = post(PASSWORD, "a fresh long pass1", "a fresh long pass1")
    assert r.status_code == 200
    assert "Şifre değiştirildi. Diğer oturumlarınız kapatıldı." in r.text
    assert "Password changed" not in r.text and "Current password" not in r.text


def test_an_en_user_sees_the_own_account_sections_in_english(env, real_tr):
    client, *_ = env
    page = client.get("/account").text            # -> /users
    assert "<summary>Change password</summary>" in page
    assert ">Save</button>" in page and "Dark</label>" in page
    assert "Auto — follows your browser" in page


def test_the_repo_catalog_translates_the_frame(env, real_tr, tmp_path):
    client, csrf, stage, priv = _banners_on(env, tmp_path)
    set_language(client, csrf, "tr")
    page = client.get("/").text
    assert ">Çıkış yap<" in page and ">Durum<" in page
    assert ">Hesabım<" not in page and ">My account<" not in page   # no such header link
    assert "Uygulanmamış değişiklikler" in page       # the unapplied banner is base.html's too
    assert "Ağlar" in client.get("/networks").text    # a sub-menu label
    assert ">Sign out<" not in page and ">Changes<" not in page


def _unmarked_words(part: str, allowed: set[str]) -> set[str]:
    """Words of three characters or more that sit outside the pseudo-locale marks of one page part.

    A name with a digit or a dash in it is one word (lan1, br-srv), so those stay with the word."""
    unmarked = part
    while (inner := re.sub(r"⟦[^⟦⟧]*⟧", " ", unmarked)) != unmarked:    # everything that went through gettext,
        unmarked = inner                                                  # a mark inside a mark included
    return set(re.findall(r"[A-Za-zÀ-ÿ][A-Za-z0-9À-ÿ]{2,}",
                          re.sub(r"<[^>]*>", " ", unmarked))) - allowed


# The box's own words and the units the figures print with, on top of the product names: none of
# them is a word the catalog has anything to say about.
BOX_WORDS = ("gw-test wan iot home srv lan1 lan2 lan3 lan4 lan5 lan6 br-srv cam-1 nas-ish ppp-wan")
UNITS = {"GiB", "MiB", "KiB", "TiB", "NVMe"}


def test_no_untranslated_word_is_left_in_the_header_or_footer(env, pseudo_tr):
    """The pseudo-locale check: in a language that marks every translated string, the header and
    the footer of the status page may contain no plain word that is not a product name."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    page = client.get("/").text
    head = page.split("<header>")[1].split("</header>")[0]
    foot = page.split("<footer>")[1].split("</footer>")[0]
    # the device name is the box's own word and never translated: allow its parts (gw-test -> gw, test)
    allowed = PRODUCT_NAMES | set(re.split(r"[^A-Za-z0-9]+", BOX_WORDS))
    for part in (head, foot):
        assert _unmarked_words(part, allowed) == set(), part
    assert "⟦Sign out⟧" in page and "⟦Status⟧" in page


def test_the_search_page_wraps_its_own_words(env, pseudo_tr):
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    for path in ("/search", "/search?q=nosuchword"):
        body = client.get(path).text.split("<main>")[1].split("</main>")[0]
        assert "⟦Quarantine⟧" in body and _unmarked_words(body, {"nosuchword"}) == set()


def test_the_repo_catalog_translates_the_status_page(env, real_tr, tmp_path):
    """A tr user's status page: the headings and card labels in Turkish, the figures untouched."""
    client, csrf, *_ = env
    _status_tree(tmp_path)
    set_language(client, csrf, "tr")
    page = client.get("/").text
    assert "<h1>Durum</h1>" in page and "<h2>Ağ trafiği</h2>" in page
    assert "<h2>Bellek</h2>" not in page                     # only the cards say it
    assert '<div class="label">Bellek</div>' in page
    assert '<div class="label">Açık kalma süresi</div>' in page
    assert "kullanımda" in page and "en sıcak çekirdek 55.0 °C" in page
    assert "<th>Giriş hızı</th>" in page and "<th>Çıkış hızı</th>" in page
    assert "<th>Kablo yok</th>" not in page and ">kablo yok<" in page and ">kapalı<" in page
    assert "süresiz" in page and "Kiralama yok." not in page     # a lease is on the tree, so the row shows
    for english in ("<h2>Ports</h2>", "Memory", "Uptime", "Received", "Rate in", "Expires", "down"):
        assert english not in page


def test_a_tr_user_reads_the_verdict_in_turkish(env, real_tr):
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    pages = _verdict_pages(client, priv)
    for said in ("1 kontrol yapıldı, ilgilenmeniz gereken bir şey yok", "1 kabul edilmiş uyarı", "1 başarısız", "1 uyarı",
                 ">Sağlık denetimleri</a> çalışıyor", "Denetimler yapılamadı: the helper died", "önce kontrol edildi"):
        assert said in pages, said
    for english in ("nothing to see to", "failure", "accepted warning", "ago</span>", "health checks"):
        assert english not in pages


def test_a_tr_user_reads_the_crowdsec_card_in_turkish(env, real_tr, tmp_path):
    """The CrowdSec card's lines in Turkish; the scenario name stays CrowdSec's own."""
    import json
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text() + "\n[crowdsec]\n")
    set_language(client, csrf, "tr")
    s = tmp_path / "var/lib/swirlgate/addon-summary.json"
    s.parent.mkdir(parents=True, exist_ok=True)
    s.unlink(missing_ok=True)
    assert "henüz veri yok: dakikada bir gelir" in client.get("/").text
    s.write_text(json.dumps({"crowdsec": {"running": True, "bouncer": False, "banned": 14457, "community": 14454,
                                          "console": 1, "local": 2, "alerts_24h": 3, "lists": 2,
                                          "top_scenario": {"name": "crowdsecurity/ssh-bf", "count": 2}}}))
    page = client.get("/").text
    assert "<h2>İnceleme</h2>" in page and "14457 yasaklı" in page
    assert "yasaklar uygulanmıyor: bouncer çalışmıyor" in page
    assert "2 bu kutudan · 3 uyarı / 24 sa" in page and "en sık: crowdsecurity/ssh-bf (2)" in page
    assert "14454 topluluktan, 2 liste" in page
    for english in ("banned", "by this box", "from the community", "not enforced"):
        assert english not in page


def test_every_string_the_two_pages_ask_for_is_in_the_catalog():
    """The other half of the check: anything status.html, users.html or metrics.html asks for with {% trans %}
    or prints through gettext() has a msgid, or a tr user reads it in English.

    The strings the routes hand over (the errors) are not in the templates, so they are listed by
    hand here — the exact sentences users.py and the own-account routes put on the page."""
    templates = ROOT / "swirlgate" / "web" / "templates"
    asked: set[str] = set()
    for name in ("status.html", "users.html", "metrics.html"):
        text = (templates / name).read_text(encoding="utf-8")
        for body in re.findall(r"{% trans %}(.*?){% endtrans %}|{% trans [^%]*%}(.*?){% endtrans %}",
                               text, re.S):
            # the template writes {{ name }}, the catalog keys the same sentence with %(name)s
            # (and, as Jinja does when a body has a placeholder, a literal % becomes %%)
            s = " ".join((body[0] or body[1]).split()).split("{% pluralize %}")[0]   # the catalog keys the singular
            if "{{" in s:
                s = s.replace("%", "%%")
            asked.add(re.sub(r"\{\{\s*(\w+)\s*\}\}", r"%(\1)s", s))
    shown_elsewhere = {
        "The current password is wrong.", "The two new passwords differ.",
        "Use at least 10 characters.", "Use at least 4 different characters.",
        "Too many failed attempts. Wait %(minutes)s min and try again.",
        "Theme: choose Swirlgate, Terminal or Graphite.", "Mode: choose Auto, Light or Dark.",
        "Appearance: choose a theme or a mode.", "Language: choose English or Türkçe.",
    }
    catalog = set(_tr_entries()) - {""}
    missing = {a for a in asked if a not in catalog} - shown_elsewhere
    assert missing == set()
    assert shown_elsewhere <= catalog


def test_no_untranslated_word_is_left_in_the_two_page_bodies(env, pseudo_tr, tmp_path):
    """The same check over the whole body of the status page and over
    the three own-account sections on the Users page.

    Every word of three letters or more left outside the marks was never wrapped. What may stay is
    the box's own vocabulary — the product names, the names written into its config, the units the
    figures print with — never a word the page itself says. The status page is read with its cards,
    its four link states, a lease and its auto-refresh link on; the Users page as it opens (only
    the sections marked "own" are checked, not the admin half).
    """
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", BOX_WORDS))
    pages = [client.get("/").text, client.get("/?refresh=10").text]
    _status_tree(tmp_path)
    pages.append(client.get("/").text)
    client.app.state.staging.running.write_text('[system]\nhostname = "gw-test"\n')
    pages.append(client.get("/").text)               # no ports, no leases
    # what the health checks found is the doctor's own text; the line above it is the page's
    bodies = [re.sub(r'<ul class="findings">.*?</ul>', "", p.split("<main>")[1].split("</main>")[0], flags=re.S) for p in pages]
    assert "⟦1 warning⟧" in bodies[0]
    users_page = client.get("/account").text         # -> /users
    sections = re.findall(r'<details class="own".*?</details>', users_page, re.S)
    assert len(sections) == 3
    bodies.extend(sections)
    for part in bodies:
        assert _unmarked_words(part, allowed) == set(), part[:400]
    assert "⟦Memory⟧" in "".join(pages) and "⟦DHCP leases⟧" in "".join(pages)
    assert "⟦Change password⟧" in users_page and "⟦Türkçe⟧" in users_page


def test_the_crowdsec_console_sentences_go_through_gettext(env, pseudo_tr):
    """The three sentences the CrowdSec page adds for the Console's write path are wrapped, and
    the console's own word for the origin is not one of them."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    page = _crowdsec_page(client, csrf, stage, priv)
    assert "⟦CrowdSec Console management⟧" in page
    assert "⟦Apply the bans the CrowdSec Console sends⟧" in page
    assert "⟦The Console sends bans only on a paid CrowdSec plan" in page
    assert "⟦1 of them came from the CrowdSec Console.⟧" in page
    assert "⟦The Console writes them itself" in page
    assert "⟦CrowdSec Console (remote)⟧" in page


def test_a_tr_user_reads_the_console_fieldset_in_turkish(env, real_tr):
    """The other half: the repo's own catalog carries those msgids, so a tr user reads them in
    Turkish — and the English sentence is gone."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    page = _crowdsec_page(client, csrf, stage, priv)
    assert "CrowdSec Console yönetimi" in page
    assert "CrowdSec Console'un gönderdiği yasakları uygula" in page
    assert "Kutunun kendi ağları hiçbir zaman yasaklanmaz." in page
    assert "Bunlardan 1 tanesi CrowdSec Console tarafından yasaklandı." in page
    assert "Console bunları kendisi yazar" in page
    assert "CrowdSec Console (uzaktan)" in page
    for english in ("Apply the bans the CrowdSec Console sends", "of them came from the CrowdSec Console",
                    "CrowdSec Console (remote)"):
        assert english not in page


def test_the_banners_are_wrapped_too(env, pseudo_tr, tmp_path):
    """The banners live in base.html, so they belong to the page frame and must be translated."""
    client, csrf, stage, priv = _banners_on(env, tmp_path)
    set_language(client, csrf, "tr")
    pages = _frame_pages(client, priv)
    assert "⟦<a href=\"/changes\">Unapplied changes</a>" in pages
    assert "⟦Reboot required⟧" in pages
    assert "<strong>⟦A rollback to snapshot" not in pages      # the sentence wraps its own <strong>
    assert "⟦<strong>A rollback to snapshot 3 is staged.</strong>" in pages
    assert "⟦<strong>An apply is waiting to be confirmed.</strong>" in pages


# --- the first-login wizard, one template at a time ----------------------------------

def _wizard_tr(env, n: int | None = None):
    """A tr admin's wizard page: the front door, or step `n`."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    return client.get("/welcome" if n is None else f"/welcome/{n}").text


def test_the_wizard_shell_is_turkish_for_a_tr_user(env, real_tr):
    """welcome_step.html: the heading (with the step's own title inside it), the buttons, the help
    line. The step titles and blurbs are pages_welcome.py's, so they are the shell's words too."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    page = client.get("/welcome/1").text
    assert "Bu kutuyu kurun" in page and "adım 1 / 6: Bu kutu" in page
    assert "<title>Kurulum 1 · Bu kutu · swirlgate</title>" in page
    assert "Bu makinenin adı, saati ve klavyesi." in page        # the step's blurb
    assert ">Sonraki<" in page and ">Geri<" in page and ">Kalanı atla<" in page
    assert "Değişiklikler</a> sayfası onu zaten gösterir" in page
    for english in ("Set up this box", "step 1 of 6", ">Next<", ">Back<", "Skip the rest",
                    "The name, the clock and the keyboard"):
        assert english not in page


def test_the_shell_translates_the_refusal_it_shows(env, real_tr):
    """The wizard's refusals are pages_welcome.py's English sentences; the shell wraps them where it
    prints them, so a tr user reads the reason in Turkish."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    r = client.post("/welcome/1", data={"csrf": csrf, "hostname": "gw-test",
                                        "timezone": "", "keymap": ""})
    assert r.status_code == 400
    assert "Bir saat dilimi seçin: sihirbaz" in r.text
    assert "Pick a time zone" not in r.text


def test_every_step_shows_its_title_and_blurb_in_turkish(env, real_tr):
    """The steps the shell renders (1-5; step 6 has its own page, tested with its own template): its
    title in the heading, its blurb under it."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    wanted = {1: ("Bu kutu", "Bu makinenin adı, saati ve klavyesi."),
              2: ("SSH anahtarı", "swirlgateadmin olarak oturum açabilen bir anahtar"),
              3: ("İnternet bağlantısı", "Hangi portunuz operatöre bakar"),
              4: ("İlk yerel ağ", "Cihazlarınızın bağlandığı portlar"),
              5: ("Yönetim", "Konsolu kendi portunda bırakın")}
    for n, (title, blurb) in wanted.items():
        page = client.get(f"/welcome/{n}").text
        assert f"adım {n} / 6: {title}" in page, n
        assert blurb in page, n
        assert f"step {n} of 6" not in page, n


def test_the_wizard_front_door_is_turkish_for_a_tr_user(env, real_tr):
    """welcome.html: its heading, its intro sentence, the Start and Skip buttons, and under the list
    the six step titles and blurbs (pages_welcome.py's, translated where the page prints them)."""
    page = _wizard_tr(env)
    assert "<title>Kurulum · swirlgate</title>" in page
    assert "<h1>Bu kutuyu kurun</h1>" in page
    assert "Birkaç soru, her sayfada biri." in page
    assert ">Başla<" in page and ">Sihirbazı atla<" in page
    assert "Bu kutu</a><span class=\"muted\"> — Bu makinenin adı, saati ve klavyesi.</span>" in page
    assert "İnceleme ve uygulama</a>" in page
    for english in ("Set up this box", "A few questions, one per page", ">Start<",
                    "Skip the wizard", "Review and apply"):
        assert english not in page


def test_a_tr_user_reads_step_two_in_turkish(env, real_tr):
    """welcome_step2.html: the label, the help line and the count sentence. A staged key is what
    makes the box answer that line, and Turkish says the same thing for one key or several."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    page = client.get("/welcome/2").text
    assert "<label><span><code>swirlgateadmin</code> için açık anahtar</span>" in page
    assert "Elinizdeki bir anahtarın <em>açık</em> yarısını buraya yapıştırın" in page
    assert "diğer her değişiklik gibi hazırlanır ve denetim kaydına girer" in page
    for english in ("Public key for", "Paste the <em>public</em>", "audit log"):
        assert english not in page
    client.post("/welcome/2", data={"csrf": csrf, "key": ED})
    page = client.get("/welcome/2").text
    assert "Yapılandırma zaten 1 anahtar içeriyor; SSH anahtarları sayfası onları listeler" in page
    assert "The config already holds" not in page


def test_a_tr_user_reads_step_three_in_turkish(env, real_tr):
    """welcome_step3.html: the two selects and their placeholders, the three static-link fields, the
    PPPoE rows. A port's note is the route's English, translated where the option prints it."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    client.app.state.staging.write_text(
        client.app.state.staging.text()
        + '\n[[network]]\nname = "mgmt"\nports = ["lan6"]\nzone = "mgmt"\nproto = "dhcp"\n\n'
          '[[zone]]\nname = "mgmt"\ninput = "accept"\n')
    page = client.get("/welcome/3").text
    assert "<label>Port" in page and "— bir port seçin —" in page
    assert "lan6" in page and "— yönetim, kullanımda</option>" in page
    assert "<label>Adresi nasıl alacak" in page and "— seçin —" in page
    assert "<label>Önekiyle adres" in page and "<label>Ağ geçidi" in page
    assert "<label>DNS sunucuları" in page and "<label>PPPoE kullanıcı adı" in page
    assert ">PPPoE şifresini kaydet<" in page and "tanımlı değil — swirlgate olmadan" in page
    assert "Hiçbir ağa ait olmayan portlar." in page
    assert 'placeholder="192.0.2.2/24"' in page and ">dhcp</code>" in page   # examples stay
    for english in ("How it gets its address", "Address with prefix", "Gateway", "DNS servers",
                    "PPPoE login", "Store the PPPoE password", "management, in use",
                    "pick a port"):
        assert english not in page


def test_a_tr_user_reads_step_four_in_turkish(env, real_tr):
    """welcome_step4.html: the port fieldset, the address field and its help line, the DHCP pool
    fields, and the line the page adds when there is no internet link yet."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    cfg, _ = client.app.state.staging.load()
    cfg.networks.append(Network(name="lan", ports=["lan6"], zone="lan", address="192.168.10.1/24"))
    cfg.zones.append(Zone(name="lan", input="reject"))
    client.app.state.staging.save(cfg)
    page = client.get("/welcome/4").text
    assert "<legend>Portlar <button" in page
    assert "— bugünkü yerel ağ</span>" in page
    assert "<label>Bu kutunun alacağı adres, önekiyle" in page
    assert "Bu kutu segmentin <code>.1</code> adresi olur" in page
    assert "Bu yerel ağda adres ver (DHCP)</label>" in page
    assert "<label>Havuzdaki ilk adres (segment içindeki numara)" in page
    assert "<label>Havuzdaki son adres" in page
    assert "kiralama orada değiştirene kadar burada varsayılanında kalır (12h)" in page
    assert "İkiden fazlasını işaret ederseniz tek anahtar olurlar" in page
    for english in ("Address this box takes", "Hand out addresses on this LAN", "How many addresses",
                    "First address in the pool", "this LAN today"):
        assert english not in page
    cfg, _ = client.app.state.staging.load()
    cfg.networks = [n for n in cfg.networks if n.name != "wan"]
    cfg.zones = [z for z in cfg.zones if z.name != "wan"]
    client.app.state.staging.save(cfg)
    page = client.get("/welcome/4").text
    assert "Henüz internet bağlantısı yok: bu yerel ağın <em>lan → wan</em> yönlendirmesi" in page
    assert "<em>İnternet bağlantısı</em> adımı biter bitmez" in page
    assert "No internet link yet" not in page


def test_a_tr_user_reads_step_five_in_turkish(env, real_tr):
    """welcome_step5.html: the three shapes the step has — a factory mgmt network, a LAN the port
    already joined, and no staged LAN at all. The network names and the address are the box's,
    printed as named placeholders inside the Turkish sentence."""
    client, csrf, stage, *_ = env
    set_language(client, csrf, "tr")
    cfg, _ = stage.load()
    cfg.networks.append(Network(name="mgmt", ports=["lan6"], zone="mgmt", proto="dhcp"))
    cfg.networks.append(Network(name="lan", ports=["lan3"], zone="lan", address="192.168.10.1/24"))
    cfg.zones += [Zone(name="mgmt", input="accept"), Zone(name="lan", input="reject")]
    stage.save(cfg)
    page = client.get("/welcome/5").text
    assert "Şu anda bu konsol <strong>lan6</strong> üzerinden cevap veriyor" in page
    assert "ağı <code>mgmt</code> ve zone'u <code>mgmt</code> içinde, adresini ağınızdan alarak" in page
    assert "Yönetimi yerel ağa taşı</label>" in page
    assert "yönetim portu <code>lan</code> ağına (lan3) katılır" in page
    assert "<h2>Bunu uyguladıktan sonra</h2>" in page
    assert "Konsol, yerel ağ adresi üzerinden cevap verir — <code>192.168.10.1/24</code>" in page
    for english in ("Right now this console answers", "Move management onto the LAN",
                    "After you apply this", "taking its address from your network"):
        assert english not in page
    # a LAN with no address of its own: the panel names it instead
    cfg, _ = stage.load()
    cfg.network("lan").address = None
    stage.save(cfg)
    assert "Konsol, yerel ağ adresi üzerinden cevap verir — <code>lan adresinin</code>" in \
        client.get("/welcome/5").text
    # the port already joined the LAN
    cfg, _ = stage.load()
    cfg.networks = [n for n in cfg.networks if n.name != "mgmt"]
    cfg.zones = [z for z in cfg.zones if z.name != "mgmt"]
    cfg.network("lan").ports.append("lan1")
    stage.save(cfg)
    page = client.get("/welcome/5").text
    assert "Yönetim portu zaten <code>lan</code> ağının içinde: burada değiştirilecek bir şey yok." in page
    assert "The management port is already part of" not in page
    # and no staged LAN at all
    cfg, _ = stage.load()
    cfg.networks = [n for n in cfg.networks if n.name != "lan"]
    cfg.zones = [z for z in cfg.zones if z.name != "lan"]
    stage.save(cfg)
    page = client.get("/welcome/5").text
    assert "Taşınacak hazırlanmış bir yerel ağ henüz yok" in page
    assert 'href="/welcome/4">İlk yerel ağ</a>' in page
    assert "There is no staged LAN" not in page


def test_a_tr_user_reads_step_one_in_turkish(env, real_tr):
    """welcome_step1.html: the three fields System → General has, their help lines and the two
    'leave it alone' placeholders. The zone list and the keymap codes are the box's own words."""
    page = _wizard_tr(env, 1)
    # the label's own line: `<label>` then the translated word, then the field on the next line
    assert "<label>Makine adı" in page and "<label>Saat dilimi" in page and "<label>Klavye" in page
    assert "bir saat dilimi seçin…" in page and "kurulduğu gibi kalsın" in page
    assert "kutu kendi adında kalsın" in page
    assert "en çok 63 karakter" in page and "22:00'dan sonra" in page
    assert 'name="hostname"' in page and 'name="keymap"' in page    # the fields are unchanged
    for english in ("Host name", "Time zone", "Keyboard", "choose a time zone",
                    "leave as installed", "Lowercase letters"):
        assert english not in page


def test_a_tr_user_reads_the_review_step_in_turkish(env, real_tr):
    """welcome_step6.html: the shell's heading, then — with nothing staged — the empty state, and with
    a staged change the section list, the Apply / Finish without applying buttons."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    page = client.get("/welcome/6").text
    assert "Hazırlanmış bir şey yok" in page and ">Bitir<" in page
    assert "Uygula'ya siz basmadıkça" in page
    client.post("/welcome/2", data={"csrf": csrf, "key": ED})
    page = client.get("/welcome/6").text
    assert "<h2>Bu sihirbazın değiştirdikleri</h2>" in page
    assert ">Uygula<" in page and ">Uygulamadan bitir<" in page
    for english in ("What this wizard changed", "Finish without applying", "Nothing here is applied"):
        assert english not in page

# --- the Changes / Pending pages -----------------------------------------------------

def test_a_tr_user_reads_the_changes_page_in_turkish(env, real_tr):
    """changes.html: the h1 (the menu's word, reused), the Apply help line, its two buttons, and the
    empty-box line. The diff block itself is the config's own text (changes_diff.html has no words)."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    pages = _changes_shapes(client, stage, priv)

    assert "<h1>Değişiklikler</h1>" in pages[0]
    assert "Uygulanmamış değişiklik yok. Çalışan yapılandırma ile hazırlanan aynı." in pages[0]
    assert "Uygula değişikliği kurar ve bir geri sayım başlatır" in pages[1]
    assert ">Uygula<" in pages[1] and ">Vazgeç<" in pages[1]
    assert "Onay bekleyen bir değişiklik var" in pages[2]
    assert "onaylayın ya da geri alın</a>" in pages[2]
    assert "<h2>Sorunlar</h2>" in pages[3]
    joined = "".join(pages)
    for english in ("<h1>Changes</h1>", "No unapplied changes", "Apply installs the change",
                    ">Apply<", ">Discard<", "A change is waiting for confirmation", "<h2>Problems</h2>"):
        assert english not in joined


def test_the_changes_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the Changes page, in three of its shapes: nothing
    staged, a staged diff with its two buttons, and a change waiting for confirmation.

    The diff block itself is stripped: it is the config's own text — its keys and section names, the
    values written into it, and difflib's two file labels — not words the page says. The fourth
    shape (a staged copy that does not parse) is left to the tr test: its list is the validator's
    sentences, which are not translated."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    parts = _changes_shapes(client, stage, priv)[:3]
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", BOX_WORDS + " gw-renamed"))
    for part in parts:
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r'<pre class="diff">.*?</pre>', " ", body, flags=re.S)
        assert _unmarked_words(body, allowed) == set(), body[:400]
    assert "⟦Apply⟧" in "".join(parts)


def test_a_tr_user_reads_the_pending_page_in_turkish(env, real_tr):
    """pending.html: its four shapes. The countdown figure and its `s` are not words; the rolled-back
    line carries the timestamp as a named placeholder, so the sentence stays one piece."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    pending_page, empty_page, applied_page, rolled_page = _pending_shapes(client, priv)

    assert "<h1>Bu değişiklik kalsın mı?</h1>" in pending_page
    assert "Bu sayfayı hâlâ görebiliyorsanız konsola ulaşabiliyorsunuz" in pending_page
    assert ">Onayla<" in pending_page and ">Şimdi geri al<" in pending_page
    assert "Uygulandı</h1>" in applied_page
    assert "Değişiklik kaldı; artık çalışan yapılandırma bu." in applied_page
    assert "Geri alındı</h1>" in rolled_page
    assert "Önceki yapılandırma " in rolled_page and " tarihinde geri konuldu." in rolled_page
    assert "hâlâ <a href=\"/changes\">Değişiklikler</a> sayfasında duruyor." in rolled_page
    assert "Bekleyen bir şey yok</h1>" in empty_page
    assert ">Değişiklikler sayfasına dön<" in empty_page
    joined = "".join(_pending_shapes(client, priv))
    for english in ("Keep this change?", "You can still see this page", ">Confirm<",
                    "Roll back now", "The change is kept and is now", "Rolled back", "Nothing pending",
                    "Back to Changes", "was put back"):
        assert english not in joined


def test_a_tr_user_reads_the_pending_page_of_a_change_that_cannot_be_kept_in_turkish(env, real_tr):
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    restart, no_timer, undone = _pending_blocked_shapes(client, priv)
    assert "Denemedeki değişiklik</h1>" in restart and "yeniden başlatma onu onaylamaz" in restart
    assert "kendiliğinden geri alacak hiçbir şey kalmadı" in no_timer
    assert "kutunun artık çalıştırmadığı" in undone
    for page in (restart, no_timer, undone):
        assert ">Şimdi geri al<" in page and ">Onayla<" not in page and "Bu değişiklik kalsın mı?" not in page
    for english in ("Change on trial", "Nothing will roll this change back", "could not be put back", "does not confirm it"):
        assert english not in "".join((restart, no_timer, undone))


def test_the_pending_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the Pending page, in each of its four shapes. The
    countdown figure and its unit, and the timestamp the rolled-back line passes as a placeholder,
    are not words."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", BOX_WORDS))
    for part in _pending_shapes(client, priv):
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{2,4}", " ", body)   # the ts filter's stamp
        assert _unmarked_words(body, allowed) == set(), body[:400]
    for part in _pending_blocked_shapes(client, priv):
        body = part.split("<main>")[1].split("</main>")[0]
        assert _unmarked_words(body, allowed) == set(), body[:400]
    pages = _pending_shapes(client, priv)
    assert "⟦Keep this change?⟧" in "".join(pages) and "⟦Confirm⟧" in "".join(pages)


def test_a_tr_user_reads_the_history_page_in_turkish(env, real_tr, tmp_path):
    """history.html: the intro line, the table header, the row's link text, and the empty-box line.
    The version names in the table are the file names apply.confirm makes."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    empty_page, list_page = _history_pages(client, tmp_path)[:2]

    assert "<h1>Geçmiş</h1>" in list_page and "<h1>History</h1>" not in list_page
    assert "Bir değişiklik sonrası onaylanmış her yapılandırma" in list_page
    assert "<th>Onaylanma</th>" in list_page and "<th>Confirmed</th>" not in list_page
    assert ">çalışan yapılandırma ile farkı görüntüle<" in list_page
    assert "view, diff to running" not in list_page
    assert "20251119-130000" in list_page                      # the name prints as it is
    assert "Henüz onaylanmış değişiklik yok." in empty_page
    assert "No confirmed changes yet" not in empty_page


def test_the_history_page_wraps_its_own_words(env, pseudo_tr, tmp_path):
    """The pseudo-locale check over the body of the History page, with two confirmed versions in it
    and with none. The version names (20251119-120000.toml) are the box's own words: a file name,
    its extension with it."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    allowed = (PRODUCT_NAMES | UNITS
               | set(re.split(r"[^A-Za-z0-9]+", BOX_WORDS + " 20261119 120000 130000 toml")))
    for part in _history_pages(client, tmp_path)[:2]:
        body = part.split("<main>")[1].split("</main>")[0]
        assert _unmarked_words(body, allowed) == set(), body[:400]
    assert "⟦view, diff to running⟧" in client.get("/history").text


def test_a_tr_user_reads_one_confirmed_version_in_turkish(env, real_tr, tmp_path):
    """history_one.html: the heading with the version's name inside it as a named placeholder, the
    back link, the admin's button and its help line, the two h2s, and the no-diff line. The version's
    own text and its diff block are the config's text and stay as they are."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    diff_page, same_page = _history_pages(client, tmp_path)[2:]

    assert "<h1>Seçilen yapılandırma 20251119-120000</h1>" in diff_page
    assert "Confirmed config 20251119-120000" not in diff_page
    assert ">Tüm sürümler<" in diff_page and ">All versions<" not in diff_page
    assert ">Bu yapılandırmaya geri dön<" in diff_page
    assert "Bu yapılandırma, <a href=\"/changes\">Değişiklikler</a> sayfasında uyguladığınızda geçerli olur" in diff_page
    assert "<a href=\"/changes\">Değişiklikler</a> sayfasında uyguladığınızda geçerli olur." in diff_page
    assert "<h2>Yapılandırma</h2>" in diff_page and "<h2>Its own text</h2>" not in diff_page
    assert "Fark: çalışan yapılandırma ile seçili yapılandırma farkı" in diff_page
    assert "Diff: running → this version" not in diff_page
    assert "Çalışan yapılandırmanın aynısı." in same_page
    assert "Identical to the running config" not in same_page


def test_one_confirmed_version_wraps_its_own_words(env, pseudo_tr, tmp_path):
    """The pseudo-locale check over the body of one version's page, with a diff and without one. The
    version's own text (`<pre>`) and the diff block are stripped: both are the config's text."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    allowed = (PRODUCT_NAMES | UNITS
               | set(re.split(r"[^A-Za-z0-9]+", BOX_WORDS + " 20261119 120000 130000 toml")))
    for part in _history_pages(client, tmp_path)[2:]:
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r"<pre>.*?</pre>|<pre class=\"diff\">.*?</pre>", " ", body, flags=re.S)
        assert _unmarked_words(body, allowed) == set(), body[:400]
    pages = "".join(_history_pages(client, tmp_path)[2:])
    assert "⟦Its own text⟧" in pages and "⟦All versions⟧" in pages


def _backup_and_error_pages(client, csrf, priv=None):
    """The Backup page as an admin (the form); as a viewer — on a second client, so the admin
    stays signed in — with the backup off and then staged on (the read-only line); and the "Not
    allowed" page the viewer gets for an admin-only action."""
    from fastapi.testclient import TestClient
    texts = [client.get("/backup").text]
    client.post("/users", data={"csrf": csrf, "username": "vic", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "vic", "password": PASSWORD})
    texts.append(other.get("/backup").text)
    client.post("/backup", data={"csrf": csrf, "enabled": "on", "dir": "/srv/b", "keep": "3"})
    texts.append(other.get("/backup").text)
    texts.append(other.post("/backup", data={"csrf": csrf_of(other), "enabled": "on", "dir": "/x",
                                              "keep": "3"}).text)
    if priv is not None:
        texts += _backup_places(client, csrf, priv, other)
    # the download's two refusals on the page (a wrong password; the helper failing)
    texts.append(client.post("/backup/download", data={"csrf": csrf, "password": "not it"}).text)
    if priv is not None:
        priv.backup_answer = (2, {"error": "boom"})
        # the account pages above changed the admin's password to this one
        texts.append(client.post("/backup/download", data={"csrf": csrf, "password": "a fresh long pass1"}).text)
        priv.backup_answer = None
    return texts


def _backup_places(client, csrf, priv, other):
    """The Backup page with each kind of place staged (the form, and the viewer's line), each thing a plugged-in disk can
    be, and each way the last run can have gone."""
    form = {"csrf": csrf, "enabled": "on", "keep": "3", "folder": "gw", "dir": ""}
    disk = {"uuid": "4A21-9C07", "label": "BACKUP", "fstype": "exfat", "size": 1000, "model": "", "problem": None}
    texts = [client.post("/backup/run", data={"csrf": csrf}).text]
    was = priv.backup_state
    good = {"at": 1790000000, "ok": True, "error": None, "archive": "swirlgate-gw-20261001-031500.tar.gz"}
    archives = [{"name": good["archive"], "size": 2048, "at": 1790000000}]
    shapes = [({"last": good, "good": 1790000000, "archives": archives, "own_disk": True}, False), ({}, False), ({}, True),
              ({"last": good | {"ok": False, "error": "x"}, "good": 1790000000, "archives": []}, False),
              ({"last": good | {"ok": None}, "good": None, "archives": []}, False)]
    client.post("/backup", data=form | {"place": "usb", "usb_uuid": "1111-2222"})
    for state, running in shapes:
        priv.backup_state = was | {"applied": True, "state": state, "running": running, "disks": [
            disk, *(disk | {"problem": p} for p in ("mounted", "twice", "filesystem"))]}
        texts.append(client.get("/backup").text)
    texts.append(other.get("/backup").text)
    client.post("/backup", data=form | {"place": "nfs", "usb_uuid": "1111-2222", "nfs_server": "nas.example.org", "nfs_export": "/x"})
    texts.append(other.get("/backup").text)
    priv.backup_state = was
    return texts


def _networks_pages(client, csrf, stage, priv):
    """The Networks page as an admin (its table with the edit rows, the add form), then the pages
    its routes refuse (each of the five sentences those routes hand back), then the same page with a
    PPPoE network staged — applied and up with its password stored, then applied and not up, then not
    applied with the password gone — then as a viewer, then a box with no networks at all. The viewer
    is switched to Turkish as well, so the pseudo-locale check reads the same page in both halves.
    The staged copy and the fake helper's PPPoE state are left as they were found."""
    from fastapi.testclient import TestClient
    before = stage.staged_path.read_text() if stage.staged_path.exists() else None
    before_pppoe = dict(priv.pppoe)
    stage.discard()                       # the running config's own networks: wan, iot, home, srv
    post = lambda url, **kw: client.post(url, data={"csrf": csrf, **kw}).text

    def add(name="", zone="wan", port="lan6", proto="static", address="192.168.9.1/24",
            gateway="", username="", mtu=""):
        return post("/networks/add", name=name, zone=zone, port=port, proto=proto, address=address,
                    gateway=gateway, username=username, mtu=mtu)

    texts = [client.get("/networks").text]
    texts.append(add())                                                   # give the network a name
    texts.append(add(name="lab1", port="nosuchport"))                     # pick the port it lives on
    texts.append(add(name="lab1", proto="carrier"))                       # proto: one of ...
    texts.append(add(name="lab1", address=""))                            # a static network needs ...
    texts.append(post("/networks/wan/edit", was=was(stage, "network", "wan"), zone="wan", proto="pppoe", address="", gateway="",
                      username="me@isp.example", mtu="abc"))              # MTU must be a whole number
    cfg, _ = stage.load()
    cfg.network("wan").proto, cfg.network("wan").username = "pppoe", "me@isp.example"
    cfg.network("wan").mtu = 1492
    stage.save(cfg)
    priv.pppoe = dict(priv.pppoe, password_set=True, device="ppp-wan", up=True,
                      address="100.64.0.2/30", peer="100.64.0.1")
    texts.append(client.get("/networks").text)                            # connected, with a peer
    priv.pppoe = dict(priv.pppoe, up=False, address=None, peer=None)
    texts.append(client.get("/networks").text)                            # applied, not connected
    priv.pppoe = dict(priv.pppoe, password_set=False, device=None)
    texts.append(client.get("/networks").text)                            # not applied, no password
    client.post("/users", data={"csrf": csrf, "username": "nat", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "nat", "password": PASSWORD})
    other.post("/account/language", data={"csrf": csrf_of(other), "language": "tr"})
    texts.append(other.get("/networks").text)
    cfg, _ = stage.load()
    cfg.networks = []
    stage.save(cfg)
    texts.append(client.get("/networks").text)                            # the empty table
    stage.discard()
    if before is not None:
        stage.write_text(before)
    priv.pppoe = before_pppoe
    return texts


def test_a_tr_user_reads_backup_in_turkish(env, real_tr):
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    page = client.get("/backup").text
    assert "<h1>Yedekleme</h1>" in page and "Gecelik yedek" in page and ">Kaydet<" in page.replace("Kaydet</button>", ">Kaydet<")
    assert "Every night at about" not in page and "Nightly backup" not in page
    assert "Hemen yedek oluştur ve indir" in page and "WireGuard anahtarları" in page and "Download a backup" not in page
    bad = client.post("/backup/download", data={"csrf": csrf, "password": "not it"}).text
    assert "Şifre yanlış." in bad and "Wrong password." not in bad


def test_a_tr_user_reads_the_brain_page_in_turkish(env, real_tr):
    client, csrf, stage, priv, running = env
    set_language(client, csrf, "tr")
    page = client.get("/brain").text
    assert "<h1>Beyin</h1>" in page and "Beyni aç" in page and "Değişiklikler sayfasında uygulayın" in page
    assert "Switch it on" not in page and "Switch the brain on" not in page
    for path, title in (("/brain/model", "Model"), ("/brain/permissions", "İzinler"), ("/brain/schedule", "Zamanlama"), ("/brain/reports", "Raporlar")):
        page = client.get(path).text
        assert f"<h1>{title}</h1>" in page and f'<a href="{path}" class="active">{title}</a>' in page
        assert '<a href="/brain" class="active">Beyin</a>' in page and '<a href="/brain">Durum</a>' in page


def test_a_tr_user_reads_the_networks_page_in_turkish(env, real_tr):
    """networks.html: the h1 (the menu's word, reused), the table's headers, the on/off cells, the
    admin's edit row and add form, and the PPPoE panel in both of its shapes. The proto values, the
    example addresses, the MTU and the device names print as they are; the two refusals a name is
    built into stay English (a name is part of the sentence)."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    (table, add_named, add_port, add_proto, add_addr, bad_mtu,
     up_page, off_page, not_applied, viewer_page, empty_page) = _networks_pages(client, csrf, stage, priv)

    assert "<h1>Ağlar</h1>" in table and "<h1>Networks</h1>" not in table
    for header in ("Ağ", "Cihaz", "Portlar", "Zone", "Adres", "Ağ geçidi"):
        assert f"<th>{header}</th>" in table
    for english in ("<th>Device</th>", "<th>Gateway</th>", "No networks yet"):
        assert english not in table
    assert ">Sil<" in table and ">Kaydet<" in table
    assert "Portların ağlara atamalarını <a href=\"/ports\">Portlar</a> sayfasından" in table
    assert ">Ağ ekle<" in add_named and "bir port seçin" in add_named
    assert "ağa bir ad verin" in add_named and "give the network a name" not in add_named
    assert "bu ağın üzerinde duracağı portu seçin" in add_port
    assert "proto: şunlardan biri olmalı: static, dhcp, none, pppoe" in add_proto
    assert "static bir ağ için önekiyle bir adres gerekir" in add_addr
    assert "MTU tam sayı olmalı" in bad_mtu
    assert ">Bağlı<" in up_page and "kayıtlı" in up_page and ">Şifreyi değiştir<" in up_page
    assert "eş 100.64.0.1" in up_page and ", peer" not in up_page
    assert "Bağlı değil." in off_page and "Henüz uygulanmadı" not in off_page
    assert "Henüz uygulanmadı: değişikliği" in not_applied and "<strong>tanımlı değil</strong>" in not_applied
    assert "Şifreyi kaydet" in not_applied and "Connected" not in not_applied
    assert "PPPoE şifresi" in not_applied and 'placeholder="PPPoE password"' not in not_applied
    assert "Ağ ekle" not in viewer_page and ">Sil<" not in viewer_page
    assert "Henüz ağ yok. Aşağıdan bir tane ekleyin." in empty_page


def test_the_networks_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the Networks page: the admin's table with its edit
    rows, each refusal the routes hand back, the PPPoE panel connected and not applied, the viewer's
    page and the empty table. The proto values, the device and port names, the addresses and the
    MTU are the box's own words; so is `Proto`, the config key's name."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = BOX_WORDS + " proto pppoe static dhcp none lab lab1 nat"
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    for part in _networks_pages(client, csrf, stage, priv):
        body = part.split("<main>")[1].split("</main>")[0]
        assert _unmarked_words(body, allowed) == set(), body[:400]
    pages = "".join(_networks_pages(client, csrf, stage, priv))
    assert "⟦Delete⟧" in pages and "⟦Add a network⟧" in pages and "⟦Not connected.⟧" in pages


def _ipv6_pages(client, csrf, stage, priv):
    """The IPv6 page as an admin (every network off, as the box is configured), then the pages its
    routes refuse (the mode, the missing static address, the two whole-number fields), then the same
    page with a staged IPv6 on every network — a dhcpv6 uplink, a delegated network with its subnet
    number, a static uplink with its gateway and a static inside network without one, one network with
    anti-spoofing off — plus a ULA /48; then as a viewer with no ULA at all; then with the root helper
    not answering; then a box with no networks and no default route. The staged copy and the fake
    helper's IPv6 state are left as they were found."""
    from fastapi.testclient import TestClient
    before = stage.staged_path.read_text() if stage.staged_path.exists() else None
    before_v6 = dict(priv.ipv6)
    stage.discard()
    post = lambda url, **kw: client.post(url, data={"csrf": csrf, **kw}).text
    texts = [client.get("/networks/ipv6").text]
    def edit(name, ipv6="off", address6="", gateway6="", pd_length="", subnet_id="", antispoof="on"):
        return post(f"/networks/{name}/ipv6", ipv6=ipv6, address6=address6, gateway6=gateway6,
                    pd_length=pd_length, subnet_id=subnet_id, antispoof=antispoof)
    texts.append(edit("nosuchnet"))                                   # no network named 'x'
    texts.append(edit("wan", ipv6="six"))                             # ipv6: one of ...
    texts.append(edit("wan", ipv6="static", address6=""))             # needs address6
    texts.append(edit("wan", ipv6="dhcpv6", pd_length="wide"))        # pd_length: a whole number
    texts.append(edit("iot", ipv6="delegated", subnet_id="wide"))     # subnet_id: a whole number
    cfg, _ = stage.load()
    cfg.network("wan").ipv6, cfg.network("wan").pd_length = "dhcpv6", 60
    cfg.network("iot").ipv6, cfg.network("iot").subnet_id = "delegated", 3
    cfg.network("srv").ipv6 = "static"
    cfg.network("srv").address6, cfg.network("srv").gateway6 = "2001:db8:0:40::1/64", "fe80::1"
    cfg.network("home").ipv6, cfg.network("home").address6 = "static", "2001:db8:0:30::1/64"
    cfg.network("home").antispoof = False
    cfg.ipv6 = Ipv6(ula_prefix="fd12:3456:789a::/48")
    stage.save(cfg)
    texts.append(client.get("/networks/ipv6").text)
    client.post("/users", data={"csrf": csrf, "username": "v6", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "v6", "password": PASSWORD})
    other.post("/account/language", data={"csrf": csrf_of(other), "language": "tr"})
    texts.append(other.get("/networks/ipv6").text)
    cfg, _ = stage.load()
    cfg.ipv6 = None
    stage.save(cfg)
    texts.append(other.get("/networks/ipv6").text)                    # the viewer, no ULA
    priv.ipv6_fail = True
    texts.append(client.get("/networks/ipv6").text)                   # the helper did not answer
    priv.ipv6_fail = False
    cfg, _ = stage.load()
    cfg.networks = []
    stage.save(cfg)
    priv.ipv6 = {"addresses": {}, "default": None}
    texts.append(client.get("/networks/ipv6").text)                   # no networks, no default route
    stage.discard()
    if before is not None:
        stage.write_text(before)
    priv.ipv6 = before_v6
    return texts


def test_a_tr_user_reads_the_ipv6_page_in_turkish(env, real_tr):
    """networks_ipv6.html: the h1 and the h2s, the table's six headers, the four mode shapes' address
    cells, the edit row's checkbox, the anti-spoofing help line, the ULA section in both shapes and the
    live half (the default route, and the helper that did not answer). The mode values, the addresses,
    the prefix sizes and the subnet number print as they are; the refusal built around a network name
    stays English (a name is part of the sentence)."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    (all_off, no_name, bad_mode, no_addr, bad_pd, bad_subnet, staged,
     viewer_ula, viewer_none, helper_down, empty_page) = _ipv6_pages(client, csrf, stage, priv)

    assert "<h1>IPv6</h1>" in all_off and "<h2>Ağlar</h2>" in all_off
    for header in ("Ağ", "Cihaz", "Adres", "Sahte kaynak engelleme", "Şimdi"):
        assert f"<th>{header}</th>" in all_off
    for english in ("<th>Anti-spoofing</th>", "<th>Now</th>", "Unique local prefix"):
        assert english not in all_off
    assert "Sahte kaynak engelleme" in all_off and "Şu an" in all_off
    assert "sahte kaynak engelleme" in staged and ">Kaydet<" in staged
    assert "(uplink)" in staged and "operatörden, /60 ister" in staged
    assert "devredilen önekin bir /64'ü, alt ağ 3" in staged
    assert "2001:db8:0:40::1/64, fe80::1 üzerinden" in staged
    assert "<h2>Benzersiz yerel önek</h2>" in staged and "Öneki rastgele seçin (RFC 4193)" in staged
    assert "ipv6: şunlardan biri olmalı: off, dhcpv6, static, delegated" in bad_mode
    assert "static bir IPv6 ağ için address6 gerekir" in no_addr
    assert "pd_length tam sayı olmalı" in bad_pd and "subnet_id tam sayı olmalı" in bad_subnet
    assert "no network named" in no_name                          # built around a name: English
    assert "Yok." in viewer_none and "fd12:3456:789a::/48" in viewer_ula
    assert "kök yardımcı yanıt vermedi" in helper_down
    assert "Henüz ağ yok: onları <a href=\"/networks\">Ağlar</a> sayfasından ekleyin." in empty_page
    assert "<h2>Şu an</h2>" in staged and "Varsayılan yol:" in staged
    assert "<code>fe80::1</code> <code>lan1</code> üzerinde" in staged and "(ra)" in staged
    assert "yok" in empty_page and "Henüz ağ yok" in empty_page


def test_the_ipv6_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the IPv6 page: the admin's table in both shapes, each
    refusal, the viewer's half, the helper that did not answer and the empty box. The mode values (off,
    dhcpv6, static, delegated), the addresses, the prefix and subnet numbers, the device names and the
    route protocol the helper reports are the box's own words, as is the one refusal built around a
    network's name ("no network named 'nosuchnet'"), which stays English."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = (BOX_WORDS + " ipv6 off dhcpv6 static delegated pd_length subnet_id ula prefix subnet"
             " ra fe80 db8 fd12 fd00 v6 wan iot home srv no network named nosuchnet")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    for part in _ipv6_pages(client, csrf, stage, priv):
        body = part.split("<main>")[1].split("</main>")[0]
        assert _unmarked_words(body, allowed) == set(), body[:400]
    pages = "".join(_ipv6_pages(client, csrf, stage, priv))
    assert "⟦Unique local prefix⟧" in pages and "⟦Right now⟧" in pages


def _sqm_pages(client, csrf, stage, priv):
    """The SQM page as an admin with the shaper off (the form), then with it staged on (the form
    ticked, its three rates filled), then the page after a refused save (the three fields were not
    whole numbers), then as a viewer with the shaper on and with it off (the one read-only line in each
    shape). The staged copy is left as it was found."""
    from fastapi.testclient import TestClient
    before = stage.staged_path.read_text() if stage.staged_path.exists() else None
    stage.discard()
    post = lambda **kw: client.post("/networks/sqm", data={"csrf": csrf, **kw}).text
    texts = [client.get("/networks/sqm").text]
    client.post("/networks/sqm", data={"csrf": csrf, "enabled": "on", "network": "wan",
                                       "download": "940", "upload": "74", "overhead": ""})
    texts.append(client.get("/networks/sqm").text)
    texts.append(post(enabled="on", network="wan", download="fast", upload="74", overhead=""))
    client.post("/users", data={"csrf": csrf, "username": "sq", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "sq", "password": PASSWORD})
    other.post("/account/language", data={"csrf": csrf_of(other), "language": "tr"})
    texts.append(other.get("/networks/sqm").text)                      # on, overhead cake's own
    client.post("/networks/sqm", data={"csrf": csrf, "enabled": "", "network": "wan",
                                       "download": "", "upload": "", "overhead": ""})
    texts.append(other.get("/networks/sqm").text)                      # off
    stage.discard()
    if before is not None:
        stage.write_text(before)
    return texts


def test_a_tr_user_reads_the_sqm_page_in_turkish(env, real_tr):
    """networks_sqm.html: the h1 (SQM, the menu's word, with its gloss), the intro line, the form's
    five labels and its button, and the viewer's one line in both shapes. The rates, the units and the
    tool's own names (cake, tc-cake(8), ifb) print as they are."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    off_form, on_form, refused, viewer_on, viewer_off = _sqm_pages(client, csrf, stage, priv)

    assert "<h1>SQM (akıllı kuyruklama)</h1>" in off_form
    assert "SQM (smart queueing)" not in off_form
    assert "Uplink'i şekillendir" in off_form and ">Kaydet<" in off_form
    for label in ("İndirme, Mbit/s", "Yükleme, Mbit/s", "Ek yük, bayt"):
        assert label in off_form
    assert "cake hattı yük altında akıcı tutar" in off_form and "hız testinin gösterdiğinin yaklaşık" in off_form
    assert 'value="940"' in on_form and 'value="74"' in on_form and "checked" in on_form
    assert "indirme, yükleme ve ek yük tam sayı olmalı" in refused
    assert "download, upload and overhead are whole numbers" not in refused
    assert "wan ağında: 940/74 Mbit/s, ek yük" in viewer_on
    assert "temkinli değeri." in viewer_on and "cake" in viewer_on
    assert "On wan:" not in viewer_on and "Shape the uplink" not in viewer_on
    assert "Kapalı." in viewer_off


def test_the_sqm_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the SQM page: the admin's form with the shaper off and
    on, the refused save, and the viewer's line in both shapes. cake, bufferbloat, tc-cake(8), the ppp
    and ifb devices, the rates and Mbit/s are the tools' and the box's own words."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = BOX_WORDS + " sqm cake bufferbloat tc ifb network ppp pppoe sq"
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    for part in _sqm_pages(client, csrf, stage, priv):
        body = part.split("<main>")[1].split("</main>")[0]
        assert _unmarked_words(body, allowed) == set(), body[:400]
    pages = "".join(_sqm_pages(client, csrf, stage, priv))
    assert "⟦Shape the uplink⟧" in pages and "⟦Off.⟧" in pages


def _dhcp_pages(client, csrf, stage, priv, tmp_path):
    """The DHCP page as an admin (its three tables with the reference box's three static networks,
    one static lease and the two leases the status tree left), then the page after a refused save (the
    pool's two fields were not whole numbers), then with one lease's MAC quarantined, then as a viewer
    (the pool as one line, no forms), then a box with no static network, no static lease and no lease
    at all (the three empty-table lines). The staged copy and the lease file are left as they were."""
    from fastapi.testclient import TestClient
    from swirlgate.config import Quarantine
    before = stage.staged_path.read_text() if stage.staged_path.exists() else None
    leases = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
    before_leases = leases.read_text() if leases.exists() else None
    stage.discard()
    texts = [client.get("/dhcp").text]
    texts.append(client.post("/dhcp/net/iot", data={"csrf": csrf, "enabled": "on", "start": "wide",
                                                    "end": "249", "lease": "12h"}).text)
    cfg, _ = stage.load()
    cfg.quarantine.append(Quarantine(mac="02:00:00:00:00:aa", name="cam-1"))
    stage.save(cfg)
    texts.append(client.get("/dhcp").text)
    client.post("/users", data={"csrf": csrf, "username": "dh", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "dh", "password": PASSWORD})
    other.post("/account/language", data={"csrf": csrf_of(other), "language": "tr"})
    texts.append(other.get("/dhcp").text)
    cfg, _ = stage.load()
    cfg.networks, cfg.hosts, cfg.dhcp, cfg.quarantine = [], {}, {}, []
    stage.save(cfg)
    leases.write_text("")
    texts.append(client.get("/dhcp").text)                             # the three empty tables
    stage.discard()
    if before is not None:
        stage.write_text(before)
    if before_leases is not None:
        leases.write_text(before_leases)
    return texts


def test_a_tr_user_reads_the_dhcp_page_in_turkish(env, real_tr, tmp_path):
    """dhcp.html: the h1 (the menu's word, reused), the three h2s and the tables' headers, the admin's
    pool fields' titles and its buttons, the viewer's one pool line, the quarantined cell, and the three
    empty-table lines. The pool numbers, the lease time, the addresses, the MACs and the host names
    print as they are."""
    client, csrf, stage, priv, _ = env
    _status_tree(tmp_path)                      # the two live leases, one of them never expiring
    set_language(client, csrf, "tr")
    admin_page, refused, quarantined, viewer_page, empty_page = _dhcp_pages(client, csrf, stage, priv, tmp_path)

    assert "<h1>DHCP</h1>" in admin_page
    for heading in ("<h2>Ağ başına</h2>", "<h2>Sabit kiralamalar</h2>", "<h2>Güncel kiralamalar</h2>"):
        assert heading in admin_page
    for header in ("<th>Dağıttığı aralık</th>", "<th>Ayarlar</th>", "<th>Bitiş</th>"):
        assert header in admin_page
    for english in ("Hands out", "Static leases", "Current leases", "Per network"):
        assert english not in admin_page
    assert "ilk adres (makine numarası, ör. 100)" in admin_page and "son adres (makine numarası, ör. 250)" in admin_page
    assert 'title="kiralama süresi, örneğin 12h"' in admin_page
    assert ">Kaldır<" in admin_page and ">Karantina<" in admin_page
    assert "ilk ve son adres tam sayı olmalı" in refused
    assert "must be whole numbers" not in refused
    assert '<span class="error">karantinada</span>' in quarantined
    assert "quarantined" not in quarantined
    assert ".100 – .249" in viewer_page and ">Kaydet<" not in viewer_page
    assert "Sabit adresli ağ yok." in empty_page and "Yok." in empty_page and "Kiralama yok." in empty_page


def test_the_dhcp_page_wraps_its_own_words(env, pseudo_tr, tmp_path):
    """The pseudo-locale check over the body of the DHCP page: the admin's three tables, the refused
    save, the quarantined lease, the viewer's half and the box with nothing to show. The pool numbers,
    the lease time, the addresses, the MACs, the host names and the two refusals built around a name
    are the box's own words."""
    client, csrf, stage, priv, _ = env
    _status_tree(tmp_path)
    set_language(client, csrf, "tr")
    words = (BOX_WORDS + " dhcp mac ip name lease start limit on off no network named iot"
             " static lease web cam nas ish aa bb cc dd ee ff h")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    for part in _dhcp_pages(client, csrf, stage, priv, tmp_path):
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{2,4}", " ", body)   # the ts filter's stamp
        assert _unmarked_words(body, allowed) == set(), body[:400]
    pages = "".join(_dhcp_pages(client, csrf, stage, priv, tmp_path))
    assert "⟦Static leases⟧" in pages and "⟦No leases.⟧" in pages


def _dns_staged(client, csrf, priv):
    """The staged shapes that print every sentence of the DNS page.

    One DoH server from a preset (so the table has a row and the fallback form appears), a local
    record with subdomains and one without (the two Covers cells), one NXDOMAIN name, and a fake
    helper that answers DoH — which is what prints `DoH is answering in N ms.` The caller puts the
    config back.
    """
    client.post("/dns/doh/add", data={"csrf": csrf, "preset": "cloudflare",
                                      "name": "", "url": "", "ip": ""})
    client.post("/dns/records/add", data={"csrf": csrf, "name": "printer.lan",
                                          "ip": "192.168.10.30", "subdomains": "on"})
    client.post("/dns/records/add", data={"csrf": csrf, "name": "nas.home", "ip": "192.168.40.5"})
    client.post("/dns/nxdomain/add", data={"csrf": csrf, "name": "resolver.arpa"})
    priv.doh = {"active": True, "answered": True, "ms": 42, "error": None}


def _dns_pages(client, csrf, stage, priv):
    """The DNS page in every shape — the reference box (no DoH, no record, no NXDOMAIN name, so
    the empty-table lines and the plain `Upstream servers` label), the same page once each of those
    exists, and the page as a viewer sees it: the read-only summary line with the query log off and
    then on, and the `When DoH is down:` sentence in both directions. Everything staged here goes
    back afterwards, and the fake helper's DoH record with it."""
    from fastapi.testclient import TestClient
    texts = [client.get("/dns").text]
    staged = stage.text()
    doh = priv.doh
    _dns_staged(client, csrf, priv)
    texts.append(client.get("/dns").text)
    priv.doh = {"active": True, "answered": False, "ms": None, "error": "the DoH service is not running"}
    texts.append(client.get("/dns").text)          # the proxy up but answering nothing
    client.post("/users", data={"csrf": csrf, "username": "dna", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "dna", "password": PASSWORD})
    texts.append(other.get("/dns").text)                    # query log off, fallback none
    client.post("/dns/settings", data={"csrf": csrf, "upstream": "100.64.0.1",
                                       "rebind_domains": "example.org", "log_queries": "on"})
    client.post("/dns/doh/fallback", data={"csrf": csrf, "fallback": "plain"})
    texts.append(other.get("/dns").text)                    # query log on, fallback plain
    priv.doh = doh
    stage.write_text(staged)
    # the Unbound section: refused next to an upstream and next to DoH, on in each state, off, and as a viewer reads it
    unbound = priv.unbound
    cfg, _ = stage.load()
    cfg.dns.upstream = ["192.0.2.53"]
    stage.save(cfg)
    texts.append(client.post("/dns/unbound", data={"csrf": csrf, "enabled": "on"}).text)
    cfg.dns.upstream = []
    cfg.extra["unbound"] = {"enabled": True}
    stage.save(cfg)
    texts.append(client.post("/dns/doh/add", data={"csrf": csrf, "preset": "quad9"}).text)
    good = {"active": True, "answered": True, "validating": True, "ms": 12, "error": None, "queries": 200, "cached": 50,
            "failures": [{"name": "dns.example", "type": "A", "reason": "x"}]}
    from swirlgate.addons import unbound_status
    replies = [b"", *(struct.pack(">HHHHHH", 7, flags, 1, n, 0, 0) for flags, n in ((0x8182, 0), (0x8183, 0), (0x8180, 1)))]
    for state in [good, unbound, *({**good, "validating": False, "error": unbound_status.verdict(r, 7)[2]} for r in replies)]:
        priv.unbound = state
        texts.append(client.get("/dns").text)
    del cfg.extra["unbound"]
    stage.save(cfg)
    priv.installed.add("unbound")
    texts += [client.get("/dns").text, other.get("/dns").text]
    priv.installed.discard("unbound")
    priv.unbound = unbound
    stage.write_text(staged)
    return texts


def _adblock_stage(client, csrf):
    """The Adblock entries that print every one of the page's sentences — the never-block list,
    two feeds (one switched off, so `off` and `Turn on`), a policy that names a feed and one that
    names none (`none (only the local records)`), a third feed with no build state at all
    (`never fetched`), and the built-in list (`comes with the package`)."""
    client.post("/adblock/allow", data={"csrf": csrf, "allow": "cdn.example.com tracker.example"})
    client.post("/adblock/feeds/add", data={"csrf": csrf, "preset": "hagezi-multi",
                                            "name": "multi", "url": ""})
    client.post("/adblock/feeds/add", data={"csrf": csrf, "name": "extra",
                                            "url": "https://lists.example/extra.txt", "preset": ""})
    client.post("/adblock/feeds/multi/toggle", data={"csrf": csrf})
    client.post("/adblock/policy/add", data={"csrf": csrf, "name": "strict",
                                             "networks": "iot", "feeds": "extra"})
    client.post("/adblock/policy/add", data={"csrf": csrf, "name": "plain", "networks": "home"})
    client.post("/adblock/feeds/add", data={"csrf": csrf, "name": "no-state",
                                            "url": "https://lists.example/no-state.txt", "preset": ""})
    client.post("/adblock/feeds/add", data={"csrf": csrf, "preset": "ai-services", "name": "", "url": ""})


def _adblock_state(tmp_path, entries: int):
    """Write the blocklist build state where blocklist.read_state looks: one feed built from the
    cache, one with an error, and `no-state` missing from it entirely."""
    import json
    state = tmp_path / "var/lib/swirlgate/dns-block"
    state.mkdir(parents=True, exist_ok=True)
    (state / "state.json").write_text(json.dumps({
        "built_at": 1700000100, "entries": entries,
        "feeds": {"multi": {"url": "https://lists.example/multi.txt", "fetched_at": 1700000000,
                            "entries": 41233, "error": None, "from_cache": True},
                  "extra": {"url": "https://lists.example/extra.txt", "fetched_at": None,
                            "entries": None, "error": "https://lists.example/extra.txt: 503",
                            "from_cache": False},
                  "ai-services": {"url": "builtin:ai-services", "fetched_at": 1700000000, "entries": 30,
                                  "error": None, "from_cache": False, "builtin": True}}}), encoding="utf-8")


def _adblock_pages(client, csrf, stage, tmp_path):
    """The Adblock page in the shapes that print every one of its sentences.

    The reference box has no feed, no policy and no build state, which is where `None — nothing is
    blocked.`, `No policies: ...` and `The block list has never been built.` come from. Then the
    staged entries of _adblock_stage with a build state below and above the 300 000-name warning,
    and the page as a viewer sees it (the never-blocked line, no forms). The staged config goes back
    and the state file is removed afterwards.
    """
    from fastapi.testclient import TestClient
    texts = [client.get("/adblock").text]
    staged = stage.text()
    _adblock_stage(client, csrf)
    for entries in (41233, 412345):
        _adblock_state(tmp_path, entries)
        texts.append(client.get("/adblock").text)
    texts.append(client.get("/adblock?edit=strict").text)  # the form under the table, holding a policy
    client.post("/users", data={"csrf": csrf, "username": "adb", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "adb", "password": PASSWORD})
    texts.append(other.get("/adblock").text)               # Never blocked: ...; no forms
    (tmp_path / "var/lib/swirlgate/dns-block/state.json").unlink()
    stage.write_text(staged)
    return texts


def _mdns_pages(client, csrf, stage):
    """The mDNS page in its shapes — the reference box with no [mdns] (the off line), the same
    page with two networks reflected (the admin's status line), the page as a viewer sees it with
    and without [mdns] (the read-only line in both directions), and the checkbox list of a box with
    no network that has an address of its own. The staged config goes back afterwards."""
    from fastapi.testclient import TestClient
    texts = [client.get("/mdns").text]
    staged = stage.text()
    stage.write_text(staged + '\n[mdns]\nnetworks = ["iot", "home"]\n')
    texts.append(client.get("/mdns").text)
    client.post("/users", data={"csrf": csrf, "username": "mdn", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "mdn", "password": PASSWORD})
    texts.append(other.get("/mdns").text)                   # Reflecting between ...; admin note
    stage.write_text('[system]\nhostname = "gw-test"\n')
    texts.append(client.get("/mdns").text)                  # no network with an address
    texts.append(other.get("/mdns").text)                   # nothing reflected, admin note
    stage.write_text(staged)
    return texts


def _ntp_pages(client, csrf, priv):
    """The NTP page with chrony down, then synced with a source, then not synced; managed with
    no servers (the pool, nothing served) — and, on a second client, a viewer's read-only line."""
    from fastapi.testclient import TestClient
    texts = [client.get("/ntp").text]
    priv.ntp = {"running": True, "tracking": {"synced": True, "reference": "192.0.2.123",
                                               "stratum": 2, "offset": 0.0012},
                "sources": [{"name": "192.0.2.123", "state": "*", "stratum": 1, "reach": 377}]}
    texts.append(client.get("/ntp").text)
    priv.ntp = {"running": True, "tracking": {"synced": False}, "sources": []}
    texts.append(client.get("/ntp").text)
    priv.ntp = {"running": False, "tracking": {}, "sources": []}
    other = TestClient(client.app, base_url=str(client.base_url))
    client.post("/users", data={"csrf": csrf, "username": "nina", "password": PASSWORD, "role": "viewer"})
    other.post("/login", data={"username": "nina", "password": PASSWORD})
    texts.append(other.get("/ntp").text)
    client.post("/ntp/settings", data={"csrf": csrf, "managed": "on", "servers": ""})
    texts.append(other.get("/ntp").text)
    return texts


def _wireguard_pages(client, csrf, stage, priv):
    """The WireGuard page in the shapes that print each of its sentences: a box with no interface,
    an interface with no peer yet (its key not made yet, `not running`, `No peers.`, the Delete button),
    the same box with two peers plus an interface with no listen port, the same with the live state on
    (`up`, its public key, the handshake, the traffic, the `Config for a new device` panel), the
    viewer's half, and a box with no zone at all. The staged copy and the fake helper's wg state are
    left as they were found."""
    from fastapi.testclient import TestClient
    before = stage.staged_path.read_text() if stage.staged_path.exists() else None
    before_wg = dict(priv.wg)
    post = lambda url, **kw: client.post(url, data={"csrf": csrf, **kw})
    texts = [client.get("/wireguard").text]                        # no interface yet
    post("/wireguard/add", name="wg0", address="10.44.14.1/24", zone="lab", listen_port="51820")
    texts.append(client.get("/wireguard").text)                    # no peer, key not made, no live state
    post("/wireguard/wg0/peers/add", peer="phone", public_key="A" * 42 + "E=",
         allowed_ips="10.44.14.2/32", endpoint="vpn.example.net:51820", keepalive="25")
    post("/wireguard/wg0/peers/add", peer="laptop", public_key="B" * 42 + "E=",
         allowed_ips="10.44.14.3/32", endpoint="", keepalive="", preshared_key="on")
    post("/wireguard/add", name="wg1", address="10.44.15.1/24", zone="srv", listen_port="")
    texts.append(client.get("/wireguard").text)                    # two peers, wg1 with no listen port
    priv.wg = {"interfaces": [
        {"name": "wg0", "up": True, "public_key": "D" * 42 + "4=", "listen_port": 51820,
         "peers": {"A" * 42 + "E=": {"endpoint": "vpn.example.net:51820",
                                     "latest_handshake": 1700000000, "rx": 1234567, "tx": 7654321},
                   "B" * 42 + "E=": {"endpoint": "203.0.113.9:51820",
                                     "latest_handshake": 1700000100, "rx": 0, "tx": 0}}},
        {"name": "wg1", "up": False, "public_key": None, "listen_port": None, "peers": {}}]}
    texts.append(client.get("/wireguard").text)                    # up, live peers, the device panel
    client.post("/users", data={"csrf": csrf, "username": "wgview", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "wgview", "password": PASSWORD})
    other.post("/account/language", data={"csrf": csrf_of(other), "language": "tr"})
    texts.append(other.get("/wireguard").text)                     # the viewer's half
    staged = stage.text()
    stage.write_text('[system]\nhostname = "gw-test"\n')
    texts.append(client.get("/wireguard").text)                    # a box with no zone at all
    stage.write_text(staged)
    priv.wg = before_wg
    if before is not None:
        stage.write_text(before)
    else:
        stage.discard()
    return texts


def test_a_tr_user_reads_the_wireguard_page_in_turkish(env, real_tr):
    """wireguard.html: the empty page, the interface panel (its headers, the up / not running spans,
    the two listen-port shapes), a peer row and its form, the device panel and the new-interface
    form. The interface and peer names, the keys, the addresses, the endpoint and the byte figures
    print as they are; so does the zone name the box was given."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    empty, no_peer, peers, live, view, no_zone = _wireguard_pages(client, csrf, stage, priv)
    assert "Henüz WireGuard arayüzü yok." in empty and "No WireGuard interface yet" not in empty
    assert "<th>Eş</th>" in peers and "<th>Genel anahtar</th>" in peers and "<th>Uç nokta</th>" in peers
    assert ">çalışmıyor<" in no_peer and "ilk uygulamada üretilir" in no_peer and "Eş yok." in no_peer
    assert ">çalışıyor<" in live and "Genel anahtar:" in live
    assert "UDP 51820 üzerinden dinliyor" in live and "Yeni bir cihaz için yapılandırma" in live
    assert "yalnızca dışarı arar" in peers
    assert ">Eş ekle<" in peers and "Önceden paylaşılan anahtar" in peers
    assert "Yeni arayüz" in no_zone and "New interface" not in no_zone and "zone'a aittir" in no_zone
    joined = empty + no_peer + peers + live + view + no_zone
    for english in ("No peers.", "Add peer", "Last handshake", "no listen port",
                    "made on the first apply", "Public key:"):
        assert english not in joined


def test_the_wireguard_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the WireGuard page, in the shapes of the tr test. The
    interface and peer names, the zone names, the two ends of a public key and the host part of an
    endpoint are the box's own words; the diff block is the config's own text."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = BOX_WORDS + " wg0 wg1 phone laptop lab vpn example net AAE BBE DD4"
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    parts = _wireguard_pages(client, csrf, stage, priv)
    for part in parts:
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r'<pre class="diff">.*?</pre>', " ", body, flags=re.S)
        assert _unmarked_words(body, allowed) == set(), body[:400]
    pages = "".join(parts)
    assert "⟦Add peer⟧" in pages and "⟦No WireGuard interface yet.⟧" in pages and "⟦New interface⟧" in pages


def _openvpn_pages(client, csrf, stage, priv):
    """The OpenVPN page in the shapes that print each of its sentences: a save refused while the
    add-on is off the box (the only way its "not installed yet" paragraph is ever printed: a GET
    redirects to /addons), the page of a box with the add-on on and no server yet (the two intro
    lines and the "Turn the server on" summary), the answer to an add refused because there is no
    server section yet, the same box after the server is turned on (its status line, the empty client
    table, the add form, the settings form with both help lines and the off button), the same with
    one client and no live state, the same with the live state on (running, the two certificate
    dates, an issued certificate, a connected client, a revoked one, the profile button), a viewer's
    half, and a box with no zone at all. The staged copy, the add-on's installed state and the fake
    helper's openvpn record go back afterwards."""
    from fastapi.testclient import TestClient
    from tests.web_util import PASSWORD, csrf_of
    staged = stage.text()
    before_ovpn = dict(priv.ovpn)
    on = {"zone": "lab", "network": "10.9.0.0/24", "port": "1194", "proto": "udp", "dns": "on",
          "routes": "", "host": ""}
    # a refused save is the only way the "not installed yet" paragraph is ever printed: a GET
    # redirects to /addons
    texts = [client.post("/openvpn", data={"csrf": csrf, **on, "port": "x"}).text]
    priv.installed.add("openvpn")
    texts.append(client.get("/openvpn").text)                                 # no server section yet
    texts.append(client.post("/openvpn", data={"csrf": csrf, **on, "port": "x"}).text)
    texts.append(client.post("/openvpn/clients/add", data={"csrf": csrf, "name": "laptop"}).text)
    client.post("/openvpn", data={"csrf": csrf, **on})
    texts.append(client.get("/openvpn").text)                                 # server on, no client
    client.post("/openvpn/clients/add", data={"csrf": csrf, "name": "laptop"})
    texts.append(client.get("/openvpn").text)                                 # one client, no live
    priv.ovpn = {"configured": True, "running": True, "server_expires": "2029-02-26",
                 "ca_expires": "2036-11-22",
                 "clients": [{"name": "laptop", "state": "issued", "expires": "2029-02-26"},
                             {"name": "old", "state": "revoked", "expires": None},
                             {"name": "phone", "state": "revoking", "expires": None}],
                 "connected": [{"name": "laptop", "real": "198.51.100.7:51234", "virtual": "10.9.0.2",
                                "since": 1795253471, "rx": 2048, "tx": 4096}]}
    texts.append(client.get("/openvpn").text)                                 # the live half
    client.post("/users", data={"csrf": csrf, "username": "ov", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "ov", "password": PASSWORD})
    other.post("/account/language", data={"csrf": csrf_of(other), "language": "tr"})
    texts.append(other.get("/openvpn").text)                                  # the viewer's half
    stage.write_text('[system]\nhostname = "gw-test"\n')
    texts.append(client.get("/openvpn").text)                                 # a box with no zone
    stage.write_text(staged)
    priv.ovpn = before_ovpn
    priv.installed.discard("openvpn")
    return texts


def test_a_tr_user_reads_the_openvpn_page_in_turkish(env, real_tr):
    """openvpn.html: the h1 and the title (the menu's word, reused), the not-installed line, the two
    intro lines, the server's status line with its two certificate dates, the client table's six
    headers and its empty line, the certificate and connection cells, the removed line, the two
    buttons and the add form, both help lines, the settings form's labels and the two summary words.
    A client's name, an address, a port, a protocol, a certificate date and the byte figures print as
    they are; so does the zone name the box was given."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    not_installed, no_server, port_refused, add_refused, no_client, one_client, live, view, no_zone = \
        _openvpn_pages(client, csrf, stage, priv)

    assert "<h1>OpenVPN</h1>" in no_server and "<title>OpenVPN · swirlgate</title>" in no_server
    assert "OpenVPN bir eklentidir ve bu kutuda henüz yok." in not_installed
    assert "Önce <a href=\"/addons\">OpenVPN eklentisini kurun</a>" in not_installed
    assert "kurulduktan sonra ayarları burada görünür" in not_installed
    assert "port tam sayı olmalı" in port_refused and "whole number" not in port_refused
    assert "uzak cihazlar için VPN sunucusu" in no_server
    assert ">Sunucuyu aç</span>" in no_server and ">Sunucuyu kapat<" not in no_server
    assert "Kutu kendi sertifika otoritesidir" in no_server
    assert "önce sunucu ayarlarını kaydedin" in add_refused
    assert "save the server settings first" not in add_refused
    assert ">Sunucu:" in no_client and "bir sonraki uygulamada başlar" in no_client
    assert "havuz <code>10.9.0.0/24</code> · zone <strong>lab</strong>" in no_client
    for header in ("<th>Ad</th>", "<th>Sertifika</th>", "<th>Bağlı</th>", "<th>Nereden</th>",
                   "<th>Adres</th>", "<th>Trafik (alınan / gönderilen)</th>"):
        assert header in no_client
    assert "<h2>İstemciler</h2>" in no_client and "İstemci yok." in no_client
    assert ">İstemci ekle<" in no_client and "istemcinin özel anahtarını da içeren</strong> tek bir" in no_client
    assert "bir sonraki uygulamada üretilir" in one_client and "İstemci yok." not in one_client
    assert ">hayır<" in one_client and ">Kaldır<" in one_client and ">Profili indir<" not in one_client
    assert ">çalışıyor<" in live and "sunucu sertifikası bitiş: 2029-02-26" in live
    assert "CA bitiş: 2036-11-22" in live
    assert ">verildi<" in live and "bitiş: 2029-02-26" in live and ">Profili indir<" in live
    assert "tarihinden beri" in live and "198.51.100.7:51234" in live and "10.9.0.2" in live
    assert "Kaldırılanlar: old (iptal edildi), phone (bir sonraki değişiklik onaylandığında iptal edilir)" in live
    assert ">Sunucu ayarlarını değiştir</span>" in live and ">Sunucuyu kapat<" in live
    for label in ("Zone", "İstemci havuzu", "Protokol", "Port", "İstemciler için rotalar",
                  "Profillerin aradığı adres", "İstemciler DNS için bu kutuyu kullanır",
                  "Tüm istemci trafiğini bu kutu üzerinden geçir"):
        assert label in live
    assert "VPN'e kendi zone'unu verin" in live and "uplink zone'una bir yönlendirme de gerekir" in live
    assert "vpn.example.org (isteğe bağlı)" in live
    assert "Önce <a href=\"/firewall\">Firewall</a> sayfasında bir zone ekleyin: sunucu bir zone'a aittir." in no_zone
    assert "Add a zone on the" not in no_zone
    assert ">İstemci ekle<" not in view and ">Profili indir<" not in view and "İstemci yok." not in view
    joined = not_installed + no_server + add_refused + no_client + one_client + live + view + no_zone
    for english in ("No clients.", "Download profile", "Add client", "Certificate", "Removed:",
                    "made on the next apply", "Turn the server on", "Client pool",
                    "starts on the next apply", "vpn.example.org (optional)"):
        assert english not in joined


def test_the_openvpn_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the OpenVPN page, in the shapes of the tr test. The
    client names, the addresses, the port, the protocol and the byte figures are the box's own words,
    and so is the refusal its routes hand over, built around a name."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = (BOX_WORDS + " openvpn ipsec lab laptop phone old vpn example org udp tcp ca ov"
             " is already a client taken by ssh")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    parts = _openvpn_pages(client, csrf, stage, priv)
    for part in parts:
        body = part.split("<main>")[1].split("</main>")[0]
        assert _unmarked_words(body, allowed) == set(), body[:400]
    pages = "".join(parts)
    assert "⟦No clients.⟧" in pages and "⟦Add client⟧" in pages
    assert "⟦OpenVPN is an add-on, and it is not on this box yet." in pages
    assert "⟦Turn the server off⟧" in pages


UPS_SAYS = {"error": None, "state": "online", "charging": True, "replace_battery": False, "charge": 97.0,
            "runtime": 2130.0, "load": 12.0, "simulated": False, "model": "Line 850"}
UPS_LIVE = {"configured": True, "on_box": True, "driver": "usbhid-ups", "target": "ups@127.0.0.1", "shutdown_after": None,
            "units": {"driver": True, "server": True, "monitor": True}, "refused": False, "secret_set": False,
            "ups": UPS_SAYS}


def _ups_pages(client, csrf, stage, priv):
    """The UPS page in the shapes that print each of its sentences: a save refused while the add-on is off the box (the
    only way its "not installed yet" paragraph is printed), off, each state and each error of a UPS on the box, the
    client shape with its password missing, refused and set, the refusals of both forms, a helper that does not answer
    or fails without a word, and a viewer's half. What was staged, installed and answered goes back afterwards."""
    staged, before = stage.text(), priv.ups
    texts = [client.post("/ups", data={"csrf": csrf, "shape": "elsewhere"}).text]
    priv.installed.add("ups")
    texts.append(client.get("/ups").text)
    texts.append(client.post("/ups", data={"csrf": csrf, "shape": "elsewhere"}).text)
    for says in ({}, {"state": "battery", "charging": False}, {"state": "battery-low", "replace_battery": True},
                 {"state": "off"}, {"state": "unknown", "simulated": True},
                 *({"error": e} for e in ("stale", "no-driver", "unknown-ups", "denied", "no-server", "failed"))):
        priv.ups = UPS_LIVE | {"ups": UPS_SAYS | says, "shutdown_after": 10 if says else None}
        texts.append(client.get("/ups").text)
    priv.ups = UPS_LIVE | {"units": {"driver": False, "server": True, "monitor": True}}
    texts.append(client.post("/ups", data={"csrf": csrf, "shape": "usb", "shutdown_after": "x"}).text)
    priv.ups = UPS_LIVE | {"on_box": False, "units": {"monitor": False}, "ups": UPS_SAYS | {"told_to_stop": True}}
    texts.append(client.get("/ups").text)
    texts.append(client.post("/ups", data={"csrf": csrf, "shape": "server"}).text)
    client.post("/ups", data={"csrf": csrf, "shape": "server", "server": "192.0.2.10", "user": "monitor"})
    client_shape = UPS_LIVE | {"on_box": False, "target": "ups@192.0.2.10", "units": {"monitor": True}}
    for more in ({}, {"secret_set": True, "refused": True}, {"secret_set": True}):
        priv.ups = client_shape | more
        texts.append(client.get("/ups").text)
    for path, value in (("/ups/password", ""), ("/ups/password", "two words"), ("/ups/password", "Correct-Horse-9"),
                        ("/ups/password/remove", "")):
        texts.append(client.post(path, data={"csrf": csrf, "password": value}).text)
    loud = stage.priv
    stage.priv = lambda verb, *a, **k: (2, {}) if verb == "ups-secret" else loud(verb, *a, **k)
    texts.append(client.post("/ups/password", data={"csrf": csrf, "password": "Correct-Horse-9"}).text)
    texts.append(client.post("/ups/password/remove", data={"csrf": csrf}).text)
    stage.priv = loud
    priv.ups = None
    texts.append(client.get("/ups").text)
    stage.write_text(staged)
    priv.ups = before
    priv.installed.discard("ups")
    return texts


def _ups_card_pages(client, priv, running):
    """The Status page with the UPS card: on mains power, without a monitor and with a battery to replace, unreadable."""
    before, config_text = priv.ups, running.read_text()
    running.write_text(config_text + '\n[ups]\nenabled = true\ndriver = "usbhid-ups"\n')
    priv.installed.add("ups")
    client.app.state.helpers["installed_addons"](force=True)
    texts = []
    for more in ({}, {"units": {"monitor": False}, "ups": UPS_SAYS | {"replace_battery": True}}, {"ups": {"error": "stale"}}):
        priv.ups = UPS_LIVE | more
        texts.append(client.get("/").text)
    running.write_text(config_text)
    priv.ups = before
    priv.installed.discard("ups")
    client.app.state.helpers["installed_addons"](force=True)
    return texts


def test_a_tr_user_reads_the_ups_page_and_card_in_turkish(env, real_tr):
    client, csrf, stage, priv, running = env
    set_language(client, csrf, "tr")
    pages = _ups_pages(client, csrf, stage, priv)
    assert "UPS bir eklentidir ve bu kutuda henüz yok." in pages[0]
    joined = "".join(pages)
    for turkish in ("şebekede", "aküde", "akü zayıf", "Sürücü UPS'i bulamadı.", "NUT sunucusuna erişilemiyor.",
                    "UPS nereye bağlı", "hâlâ kapanmasını söylüyor", "Parolayı kaydet", "aktif olur", "parola bu kutuya kaydedildi"):
        assert turkish in joined, turkish
    card = "".join(_ups_card_pages(client, priv, running))
    assert "akü %97" in card and "yaklaşık 35 dk" in card and "izlenmiyor: izleyici çalışmıyor" in card
    for english in ("on mains power", "battery low", "Set password", "about 35 min", "not watched"):
        assert english not in joined + card


def test_the_ups_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the page: drivers, units, the UPS's model and its address are the box's."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = (BOX_WORDS + " UPS ups usbhid nutdrv blazer usb bcmxcp riello richcomm tripplite atcl Line 850 swirlgate"
             " driver service upsd upsmon")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    for part in _ups_pages(client, csrf, stage, priv):
        body = part.split("<main>")[1].split("</main>")[0]
        assert _unmarked_words(body, allowed) == set(), body[:400]


def _ipsec_pages(client, csrf, stage, priv):
    """The IPsec page in the shapes that print each of its sentences. strongSwan's own tool is
    what the config's gate looks for, so the helper swaps `installed` the way
    tests/test_web_ipsec.py does and puts it back at the end — off for the first add, which is the
    only way the page's "not on this box yet" paragraph is ever printed (a GET redirects to /addons),
    on for the rest. The shapes: that refused add (the config's own line, built around a name), the page of a box with
    the add-on on and no tunnel yet (the two intro lines, the not-started status line, the empty
    table, the add form with its titles and help line), the same with one dialing tunnel (its row,
    the key form, the "The other end" panel), the same with a second tunnel that does not dial (the
    other "Dials" cell), the same with the live state on (running, up, connecting, the traffic) and
    with strongSwan configured but stopped (the page's other status cell), the
    answer to a typed key (strongSwan's own reload line), the answer to a key the helper says
    nothing about (the page's own reload line), a generated key (the shown-key panel), an empty key
    form, a helper that refuses without a word, a box with no zone at all, and a viewer's half. The
    staged copy, the add-on's installed state and the fake helper's ipsec records go back after."""
    from fastapi.testclient import TestClient
    from swirlgate.modules import ipsec as ipsec_module
    from tests.web_util import PASSWORD, csrf_of
    staged = stage.text()
    swanctl_on_the_box = ipsec_module.installed
    before_ip, before_psk = dict(priv.ip), priv.ip_psk
    on = {"name": "office", "zone": "lab", "remote": "203.0.113.9",
          "local_subnets": "192.168.40.0/24", "remote_subnets": "10.20.0.0/24",
          "proposals": "modern", "initiate": "on", "local_id": "", "remote_id": ""}
    ipsec_module.installed = lambda: False
    texts = [client.post("/ipsec/add", data={"csrf": csrf, **on}).text]      # not on the box yet
    ipsec_module.installed = lambda: True
    priv.installed.add("ipsec")
    texts.append(client.get("/ipsec").text)                                 # no tunnel yet
    client.post("/ipsec/add", data={"csrf": csrf, **on})
    texts.append(client.get("/ipsec").text)                                 # one dialing tunnel
    client.post("/ipsec/add", data={"csrf": csrf, **on, "name": "shop", "remote": "vpn.example.net",
                                    "remote_subnets": "172.16.9.0/24", "proposals": "compatible",
                                    "initiate": "", "local_id": "gw.example.org"})
    texts.append(client.get("/ipsec").text)                                 # and one that does not
    priv.ip = {"configured": True, "running": True,
               "tunnels": [{"name": "office", "psk": True, "state": "up",
                            "established": 1795254000, "rx": 2048, "tx": 4096},
                           {"name": "shop", "psk": False, "state": "connecting",
                            "established": None, "rx": 0, "tx": 0}]}
    texts.append(client.get("/ipsec").text)                                 # the live half
    priv.ip = {"configured": True, "running": False, "tunnels": []}
    texts.append(client.get("/ipsec").text)                                 # configured, not running
    key = "a-long-enough-pre-shared-key-2026"
    texts.append(client.post("/ipsec/office/psk", data={"csrf": csrf, "key": key}).text)
    priv.ip_psk = (0, {"set": True, "name": "shop"})
    texts.append(client.post("/ipsec/shop/psk", data={"csrf": csrf, "key": key}).text)
    texts.append(client.post("/ipsec/shop/psk", data={"csrf": csrf, "generate": "1"}).text)
    texts.append(client.post("/ipsec/office/psk", data={"csrf": csrf, "key": ""}).text)
    priv.ip_psk = (2, {})
    texts.append(client.post("/ipsec/office/psk", data={"csrf": csrf, "key": key}).text)
    client.post("/users", data={"csrf": csrf, "username": "ip", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "ip", "password": PASSWORD})
    other.post("/account/language", data={"csrf": csrf_of(other), "language": "tr"})
    texts.append(other.get("/ipsec").text)                                  # the viewer's half
    stage.write_text('[system]\nhostname = "gw-test"\n')
    texts.append(client.get("/ipsec").text)                                 # a box with no zone
    stage.write_text(staged)
    ipsec_module.installed = swanctl_on_the_box
    priv.ip, priv.ip_psk = before_ip, before_psk
    priv.installed.discard("ipsec")
    return texts


def test_a_tr_user_reads_the_ipsec_page_in_turkish(env, real_tr):
    """ipsec.html: the h1 and the title (the registry's own name, kept), the not-installed line, the
    two intro lines, the status line's three cells, the tunnel table's ten headers and its empty
    line, the key and state cells, the key form's three words, the two help lines, the add form's
    labels and its titles, the two summary lines and the shown-key panel. A tunnel's name, its zone,
    its address, its subnets, its proposal names, a byte figure and the config sample print as they
    are; so does strongSwan's own reload line, built around a name."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    (not_installed, no_tunnel, one_tunnel, two, live, not_running, helper_line, page_line,
     shown_key, empty_key, silent_helper, view, no_zone) = _ipsec_pages(client, csrf, stage, priv)

    assert "<h1>IPsec site-to-site</h1>" in no_tunnel
    assert "<title>IPsec · swirlgate</title>" in no_tunnel
    assert "strongSwan bir eklentidir ve bu kutuda henüz yok." in not_installed
    assert "Önce <a href=\"/addons\">IPsec eklentisini kurun</a>" in not_installed
    assert "kurulduktan sonra tünelleri burada görünür" in not_installed
    assert "Başka bir ağ geçidine kurulan tüneller" in no_tunnel
    assert "Anahtarı olmayan tünel uygulamada atlanır" in no_tunnel
    assert ">Tüneller:" in no_tunnel and "bir sonraki uygulamada başlar" in no_tunnel
    for header in ("<th>Ad</th>", "<th>Zone</th>", "<th>Karşı uç</th>",
                   "<th>Yerel → karşı alt ağlar</th>", "<th>Öneriler</th>", "<th>Arayan</th>",
                   "<th>Anahtar</th>", "<th>Durum</th>", "<th>Başlama</th>",
                   "<th>Trafik (alınan / gönderilen)</th>"):
        assert header in no_tunnel
    assert "Tünel yok." in no_tunnel and ">Tünel ekle</span>" in no_tunnel
    assert ">Tünel ekle<" in no_tunnel and "Bu kutu arar" in no_tunnel
    assert "isteğe bağlı; varsayılan: bu kutunun adresi" in no_tunnel
    assert "isteğe bağlı; varsayılan: karşı uç" in no_tunnel
    assert "en fazla 10 karakter" in no_tunnel and "Tünele kendi zone'unu verin" in no_tunnel
    assert ">bu kutu<" in one_tunnel and ">yok<" in one_tunnel and ">tanımlı<" not in one_tunnel
    assert ">kapalı<" in one_tunnel and ">Anahtarı tanımla<" in one_tunnel and ">Üret<" in one_tunnel
    assert "önceden paylaşılan anahtar" in one_tunnel and "Karşı uç: office" in one_tunnel
    assert "iki yarısı yer değiştirmiş olarak aynı biçim" in one_tunnel
    assert "ipsec-psk office-peer" in one_tunnel
    assert "Burada yazılan ya da üretilen anahtar hemen saklanır" in one_tunnel
    assert ">karşı uç<" in two and "compatible" in two and "gw.example.org" in two
    assert "strongSwan çalışıyor" in live and ">çalışıyor<" in live and ">bağlanıyor<" in live
    assert "2.0 KiB / 4.0 KiB" in live and ">tanımlı<" in live
    assert "strongSwan çalışmıyor" in not_running and "strongSwan not running" not in not_running
    assert "apply to (re)load the tunnel office" in helper_line   # strongSwan's line, built on a name
    assert "tünelleri yeniden yüklemek için uygulayın" in page_line
    assert "apply to (re)load the tunnel" not in page_line
    assert "Bu anahtar bir kez gösterilir ve bir daha okunamaz" in shown_key
    assert "önceden paylaşılan anahtarı yazın" in empty_key
    assert "type the pre-shared key" not in empty_key
    assert "root yardımcısı anahtarı saklamadı" in silent_helper
    assert "the root helper did not store the key" not in silent_helper
    assert ">Anahtarı tanımla<" not in view and ">Üret<" not in view and "Tünel yok." not in view
    assert "Önce <a href=\"/firewall\">Firewall</a> sayfasında bir zone ekleyin: her tünel bir zone'a aittir." in no_zone
    assert "a tunnel belongs to one" not in no_zone
    joined = (not_installed + no_tunnel + one_tunnel + two + live + not_running + helper_line
              + page_line + shown_key + empty_key + silent_helper + view + no_zone)
    for english in ("No tunnels.", "Add a tunnel", "Set key", "Generate", "Since", "Dials",
                    "Local subnets", "Remote subnets", "connecting", "Tunnels:", "the peer"):
        assert english not in joined


def test_the_ipsec_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the IPsec page, in the shapes of the tr test. The
    tunnel names, the zone names, the addresses and host names, the subnets, the proposal names, the
    byte figures, the config's refusal and strongSwan's own reload line are the box's own words; the
    diff block is the config sample's own text."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = (BOX_WORDS + " ipsec strongSwan swanctl lab office shop vpn example net org gw"
             " modern compatible xfrm peer IKE ESP not installed install the add on first"
             " apply to re load tunnel is already")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    parts = _ipsec_pages(client, csrf, stage, priv)
    for part in parts:
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r'<pre class="diff">.*?</pre>', " ", body, flags=re.S)
        body = re.sub(r"[A-Za-z0-9/+=]{20,}", " ", body)        # a generated key is not a word
        assert _unmarked_words(body, allowed) == set(), body[:400]
    pages = "".join(parts)
    assert "⟦No tunnels.⟧" in pages and "⟦Add a tunnel⟧" in pages
    assert "⟦strongSwan is an add-on, and it is not on this box yet." in pages
    assert "⟦strongSwan running⟧" in pages and "⟦connecting⟧" in pages


def _device_pages(client, csrf, priv, running, tmp_path):
    """Status → Devices: the list with every mark, with no device and with the neighbour table unread; a device with
    everything known of it, one on a network nothing watches, one whose logs cannot be read, one the box does not know,
    what is no device, the sections with their sources off, and a viewer's page."""
    import time
    from fastapi.testclient import TestClient
    from tests.test_web_devices import CAM, LAPTOP, SETTINGS, action, leases
    now, before = int(time.time()), (running.read_text(), priv.act, priv.neigh)
    lease_file = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
    kept = lease_file.read_text() if lease_file.exists() else None
    conn = db.connect(tmp_path / "console")
    brain_reports.add(conn, kind="incident", severity="warn", title="t", body="192.168.40.21", actor="brain:local")
    conn.close()
    text = running.read_text()
    running.write_text(text.replace("[dns]\n", "[dns]\nlog_queries = true\n", 1) + SETTINGS)
    leases(tmp_path, (0, LAPTOP, "192.168.40.21", "laptop"), (now + 60, CAM, "192.168.30.12", "cam"))
    priv.neigh = [{"dev": "lan3", "address": a, "mac": LAPTOP, "state": "reachable"} for a in ("192.168.40.21", "192.168.40.22")]
    priv.neigh.append({"dev": "br-srv", "address": "192.168.50.9", "mac": "02:00:00:00:50:09", "state": "stale"})
    priv.act = {"live": [action(1, "isolate_device", CAM, now)], "recent": [action(2, "block_ip", "192.168.40.21", now)]}
    part = {"complete": False, "covered_s": 300}
    peers = [{"address": "203.0.113.80", "port": 443, "proto": "tcp", "connections": 1, "bytes_out": 1, "bytes_in": 1,
              "first_at": now, "last_at": now}]
    scans = {"available": True, "updated": now, "window_s": 600, "origins": [
        {"origin": "192.168.40.21", "responders": 1, "conns": 1, "failed": 1, "top_responders": ["192.168.50.6"]}]}
    priv.reads = {
        "suricata-window": {"available": True, "rows": [{"src_ip": "192.168.40.21", "dest_ip": "203.0.113.9"}]},
        "suricata-host": {"available": True, "count": 2, "severity": {"high": 1, "medium": 0, "low": 1}, "sids": 1,
                          "by_sid": [{"sid": 1, "count": 2, "severity": 1, "signature": "s", "category": "c", "expected": True}],
                          "rows": [{"at": now, "sid": 1, "severity": 1, "direction": d, "peer": "203.0.113.9", "peer_port": 1}
                                   for d in ("from", "to")], **part},
        "zeek-conns": {"available": True, "connections": 9, "peers_total": 9, "peers": peers, **part}, "zeek-scans": scans,
        "dns-queries": {"truncated": True, "clients": [{"client": "192.168.40.21", "queries": 9,
                                                        "top": [{"name": "n", "type": "A", "count": 1}]}]}}
    get = lambda *paths: [client.get("/devices" + p).text for p in paths]              # noqa: E731
    texts = get("", f"/{LAPTOP}", f"/{CAM}", "/192.168.50.9", "/192.168.50.200", "/nothing")
    named = get(f"?edit={LAPTOP}")                                                     # the name's field in a row
    client.post("/users", data={"csrf": csrf, "username": "dv", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "dv", "password": PASSWORD})
    other.post("/account/language", data={"csrf": csrf_of(other), "language": "tr"})
    texts.append(other.get(f"/devices/{LAPTOP}").text)
    priv.reads = {"neighbours": {"error": "x"}, "suricata-host": {"available": False}, "zeek-conns": {"available": False},
                  "suricata-window": {"available": False}, "dns-queries": {"error": "x"}}
    priv.act_fail = "x"
    texts += get("", f"/{LAPTOP}")
    priv.reads, priv.act_fail = {}, None
    running.write_text(text)
    texts += get(f"/{LAPTOP}")                                                         # every source off
    lease_file.unlink()
    priv.neigh = []
    running.write_text('[system]\nhostname = "gw-test"\n')
    texts += get("")
    if kept is not None:
        lease_file.write_text(kept)
    running.write_text(before[0])
    priv.act, priv.neigh = before[1:]
    return texts + named


def test_a_tr_user_reads_the_device_pages_in_turkish(env, real_tr, tmp_path):
    client, csrf, stage, priv, running = env
    set_language(client, csrf, "tr")
    texts = _device_pages(client, csrf, priv, running, tmp_path)
    assert "<h1>Cihazlar</h1>" in texts[0] and ">Cihazlar</a>" in texts[0] and ">karantinada<" in texts[0]
    assert "<h2>Son 15 dakika</h2>" in texts[1] and "Bu cihaz için ayarlananlar" in texts[1]
    assert "yalnızca yöneticiye gösterilir" in texts[6]
    assert "Sorgu günlüğü kapalı" in texts[9]
    assert 'title="Adı değiştir"' in texts[0] and "Yalnızca konsolda görünür" in texts[1] and ">Vazgeç</a>" in texts[-1]


def test_the_device_pages_wrap_their_own_words(env, pseudo_tr, tmp_path):
    client, csrf, stage, priv, running = env
    set_language(client, csrf, "tr")
    words = BOX_WORDS + (" laptop cam web until updated off at night one other device reject nightly copy admin why warn"
                         " tcp udp SID Multi WAN swirlgate")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    for part in _device_pages(client, csrf, priv, running, tmp_path):
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{2,4}", " ", body)
        assert _unmarked_words(re.sub(r"<code>[^<]*</code>", " ", body), allowed) == set(), body[:400]


def _traffic_mcp_export_pages(client, csrf, priv, running):
    """Traffic with counters, with none and with the helper down; MCP with no token, then with a
    new one; Export off, then with both feeds staged in each status shape the template knows, and on
    a second client the viewer's read-only lines."""
    from fastapi.testclient import TestClient
    texts = [client.get("/traffic").text]
    saved = priv.counters
    priv.counters = {"networks": {}, "devices": []}
    texts.append(client.get("/traffic").text)
    priv.counters_fail = True
    texts.append(client.get("/traffic").text)
    priv.counters_fail, priv.counters = False, saved
    from tests.conftest import EXAMPLE
    client.post("/changes/discard", data={"csrf": csrf})
    running.write_text('[system]\nhostname = "gw-test"\n')   # a box with no networks at all
    texts.append(client.get("/traffic").text)
    running.write_text(EXAMPLE.read_text())
    texts.append(client.get("/mcp-tokens").text)
    texts.append(client.post("/mcp-tokens/add", data={"csrf": csrf, "name": "agent", "scope": "status"}).text)
    texts.append(client.get("/mcp-tokens").text)
    other = TestClient(client.app, base_url=str(client.base_url))
    client.post("/users", data={"csrf": csrf, "username": "olga", "password": PASSWORD, "role": "viewer"})
    other.post("/login", data={"username": "olga", "password": PASSWORD})
    texts.append(client.get("/export").text)
    texts.append(other.get("/export").text)
    client.post("/export/netflow", data={"csrf": csrf, "managed": "on", "collector": "192.0.2.10:2055",
                                         "networks": ["home"]})
    client.post("/export/journal", data={"csrf": csrf, "managed": "on", "url": "http://192.0.2.10:19532"})
    texts.append(client.get("/export").text)              # staged, nothing configured yet
    texts.append(other.get("/export").text)
    stats = {"received_by_interface": 5, "dropped_by_interface": 0, "flows_exported": None}
    priv.flows = {"configured": True, "active": True, "collector": "192.0.2.10:2055",
                  "instances": [{"network": "home", "interface": "br-home", "error": None, "stats": stats}]}
    priv.upload = {"configured": True, "active": True, "state": "active", "substate": "running",
                   "restarts": 1, "lines": [], "error": None}
    texts.append(client.get("/export").text)
    priv.flows = {"configured": True, "active": False, "collector": "192.0.2.10:2055", "instances": []}
    priv.upload = {"configured": True, "active": False, "state": "failed", "substate": "failed",
                   "restarts": 0, "lines": [], "error": None}
    texts.append(client.get("/export").text)
    priv.upload = {"configured": True, "active": False, "state": None, "substate": None,
                   "restarts": None, "lines": [], "error": None}
    texts.append(client.get("/export").text)
    return texts


def _audit_pages(client, stage):
    """The Audit page with the rows the setup and the sign-in already left in the state
    DB, then with the table emptied (the page's other branch). The rows themselves are the console's
    own record — an action code, an actor, an IP — and print as they are."""
    from swirlgate import db
    filled = client.get("/audit").text
    conn = db.connect(stage.state)
    try:
        conn.execute("DELETE FROM audit")
    finally:
        conn.close()
    return [filled, client.get("/audit").text]


def test_a_tr_user_reads_the_audit_page_in_turkish(env, real_tr):
    """audit.html: the h1 (the menu's word, reused), the four column headers, the empty-table line
    and the help line. The rows are the console's own record and stay as they are."""
    client, csrf, stage, *_ = env
    set_language(client, csrf, "tr")
    filled_page, empty_page = _audit_pages(client, stage)

    assert "<h1>Denetim</h1>" in filled_page and "<h1>Audit</h1>" not in filled_page
    for header in ("Ne zaman", "Kim", "Ne", "Ayrıntı"):
        assert f"<th>{header}</th>" in filled_page
    for english in ("When", "Who", "Detail"):
        assert f"<th>{english}</th>" not in filled_page
    assert "setup.complete" in filled_page and "user.create" in filled_page    # the record, as it is
    assert "Henüz bir kayıt yok." in empty_page and "Nothing recorded yet" not in empty_page
    assert "Son 200 kayıt: kim neyi değiştirdi, ne zaman. Oturum açmalar da kaydedilir." in filled_page
    assert "The latest 200 entries" not in filled_page


def test_the_audit_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the Audit page, with rows and without them. The rows
    are the console's own record (an action code, an actor, a client address), so those words are
    allowed; the page's own words are the four headers, the empty line and the help line."""
    client, csrf, stage, *_ = env
    set_language(client, csrf, "tr")
    words = BOX_WORDS + " setup complete login ok user create admin testclient staged system"
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    pages = _audit_pages(client, stage)
    for part in pages:
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{2,4}", " ", body)   # the ts filter's stamp
        assert _unmarked_words(body, allowed) == set(), body[:400]
    assert "⟦What⟧" in pages[0] and "⟦Nothing recorded yet.⟧" in pages[1]


def test_a_tr_viewer_reads_the_zone_switches_in_turkish(viewer, real_tr):
    """The viewer's table has no form: it prints the two switches as the words yes and no."""
    client, csrf, stage, *_ = viewer
    set_language(client, csrf, "tr")
    cfg, _ = stage.load()
    cfg.zones[0].masquerade = True
    stage.save(cfg)
    page = client.get("/firewall").text
    assert "evet" in page and "hayır" in page and ">no<" not in page


def test_the_zones_page_says_no_zones_in_turkish(env, real_tr):
    """A box with no zone at all: both empty-table lines (the zones table and the forwarding table)."""
    client, csrf, stage, *_ = env
    set_language(client, csrf, "tr")
    staged = stage.text()
    stage.write_text('[system]\nhostname = "gw-test"\n')
    page = client.get("/firewall").text
    assert page.count("Henüz zone yok.") == 2
    assert "No zones yet." not in page
    stage.write_text(staged)


def test_a_tr_user_reads_the_rules_page_in_turkish(env, real_tr):
    """firewall_rules.html: the heading (the menu label's msgid), the table headers, the add form's
    fields and its help line. A rule's own words (its name, its zone, tcp, accept) stay."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    page = client.get("/firewall/rules").text
    assert "<h1>Kurallar</h1>" in page and "<title>Kurallar · swirlgate</title>" in page
    assert "<th>Kaynak</th>" in page and "<th>Saat aralığı</th>" in page and "<th>Eylem</th>" in page
    assert "<label>Kaynak zone" in page and "<label>Bitiş saati" in page
    assert '<span class="days">Günler' in page
    assert ">Kural ekle<" in page and ">Sil<" in page
    assert "her zaman" in page and ">bu kutu<" in page and "— bu kutu —" in page
    assert "Kurallar, zone'un yönlendirme politikasından önce denenir" in page
    assert "Gece yarısını aşan bir aralık" in page
    assert 'value="mon">Pzt</label>' in page and 'value="sun">Paz</label>' in page
    for english in ("<th>Source</th>", "Time window", "Add a rule", "Source zone", "Days",
                    "always", "this box", "A rule is checked before"):
        assert english not in page


def test_a_tr_user_reads_the_rule_and_port_forwarding_forms_in_turkish(env, real_tr):
    """The edit forms of the two firewall lists: the heading with the record's name, the buttons, the
    sentence about the place in the list, and the two refusals a stale or missing record gets."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    rule, refused, stale, gone, redirect, redirect_gone = _edit_pages(client, csrf, stage, priv)[:6]
    assert "home-to-web kuralını düzenle" in rule and ">Kaydet<" in rule and ">Vazgeç<" in rule
    assert "Kural listedeki yerini korur" in rule and "Edit rule" not in rule
    assert 'value="22 } accept"' in refused
    assert "bu kayıt sayfa yüklendikten sonra değiştirildi" in stale
    assert "bu kayıt sayfa yüklendikten sonra silindi ya da yeniden adlandırıldı" in gone
    assert "web-tls port yönlendirmesini düzenle" in redirect and "Edit port forwarding" not in redirect
    assert "silindi ya da yeniden adlandırıldı" in redirect_gone


def test_the_rule_and_port_forwarding_forms_wrap_their_own_words(env, pseudo_tr):
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = (BOX_WORDS + " lab home-to-web web-tls nothing-here tcp udp icmp any accept reject drop "
             "mon tue wed thu fri sat sun dns dhcp vpn")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    parts = _edit_pages(client, csrf, stage, priv)
    # the second page says the config's own refusal, which is English wherever it is shown (the add form's too)
    for part in parts[:1] + parts[2:6]:
        body = part.split("<main>")[1].split("</main>")[0]
        assert _unmarked_words(body, allowed) == set(), body[:400]
    assert "⟦The rule keeps its place in the list. The change is staged like any other.⟧" in "".join(parts)


def test_a_tr_user_reads_the_wireguard_edit_forms_in_turkish(env, real_tr):
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    iface, phone, laptop, renamed, stale, gone = _edit_pages(client, csrf, stage, priv)[6:12]
    assert "wg0 düzenle" in iface and "Ad değişmez" in iface and ">Vazgeç<" in iface
    assert "phone düzenle" in phone and 'name="preshared_key"' in phone
    assert "önceden paylaşılan anahtar: açık (korunur)" in laptop
    assert "Genel anahtar eşin kimliğidir" in laptop and "Edit " not in laptop
    assert "adı değişmez" in renamed and "Edit " not in renamed
    assert "değiştirildi" in stale and "silindi ya da yeniden adlandırıldı" in gone


def test_the_wireguard_edit_forms_wrap_their_own_words(env, pseudo_tr):
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = BOX_WORDS + " lab wg0 wg9 phone laptop notebook AAE BBE"
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    for part in _edit_pages(client, csrf, stage, priv)[6:12]:
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r'<pre class="diff">.*?</pre>', " ", body, flags=re.S)
        assert _unmarked_words(body, allowed) == set(), body[:400]


def test_a_tr_user_reads_the_tunnel_and_static_lease_edit_forms_in_turkish(env, real_tr):
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    form, refused, stale, gone, lease, taken, lease_gone = _edit_pages(client, csrf, stage, priv)[12:19]
    assert "office tünelini düzenle" in form and "Ad değiştirilemez. Saklı anahtarı korumak için" in form
    assert ">Vazgeç<" in form and "Edit tunnel" not in form
    assert "overlaps remote_subnets" in refused and 'value="10.0.0.0/8"' in refused
    assert "değiştirildi" in stale and "silindi ya da yeniden adlandırıldı" in gone
    assert "web düzenle" in lease and "Edit web" not in lease
    assert "başka bir sabit kiralamanın adı zaten bu" in taken
    assert "silindi ya da yeniden adlandırıldı" in lease_gone


def test_the_tunnel_and_static_lease_edit_forms_wrap_their_own_words(env, pseudo_tr):
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = BOX_WORDS + " lab office nothing printer web modern compatible"
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    parts = _edit_pages(client, csrf, stage, priv)[12:19]
    for i, part in enumerate(parts):
        if i == 1:              # the config's own refusal, English wherever it is shown
            continue
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r'<pre class="diff">.*?</pre>', " ", body, flags=re.S)
        assert _unmarked_words(body, allowed) == set(), body[:400]


def test_a_rule_s_days_are_named_in_turkish(env, real_tr):
    """The table shows a rule's days in the reader's language; the config keeps its own codes."""
    client, csrf, stage, *_ = env
    r = client.post("/firewall/rules/add", data={
        "csrf": csrf, "name": "night", "src": "home", "dest": "", "proto": "tcp", "src_ip": "", "dest_ip": "",
        "dest_port": "22", "target": "reject", "start_time": "22:00", "stop_time": "06:00",
        "weekdays": ["mon", "sat"]}, follow_redirects=False)
    assert r.status_code == 303
    assert next(x for x in stage.load()[0].rules if x.name == "night").weekdays == ["mon", "sat"]
    assert "<code>mon, sat \u00b7 22:00\u201306:00</code>" in client.get("/firewall/rules").text
    set_language(client, csrf, "tr")
    assert "<code>Pzt, Cmt \u00b7 22:00\u201306:00</code>" in client.get("/firewall/rules").text


def test_the_rules_page_says_no_rules_in_turkish(env, real_tr):
    client, csrf, stage, *_ = env
    set_language(client, csrf, "tr")
    staged = stage.text()
    stage.write_text('[system]\nhostname = "gw-test"\n')
    page = client.get("/firewall/rules").text
    assert "Henüz kural yok." in page and "No rules yet." not in page
    stage.write_text(staged)


def test_a_tr_user_reads_the_port_forwarding_page_in_turkish(env, real_tr):
    """firewall_redirects.html: the heading, the table headers, the add form. The reference box has
    no [[redirect]], so one is staged to show a row; a name, a zone and tcp are the box's own words."""
    client, csrf, stage, *_ = env
    set_language(client, csrf, "tr")
    client.post("/firewall/redirects/add", data={"csrf": csrf, "name": "web-tls", "src": "wan",
                                                 "proto": "tcp", "src_dport": "8443",
                                                 "dest_ip": "192.168.50.6", "dest_port": "443"})
    page = client.get("/firewall/redirects").text
    assert "<h1>Port yönlendirme</h1>" in page
    assert "<th>Geldiği zone</th>" in page and "<th>Geldiği port</th>" in page
    assert "<th>Gittiği yer</th>" in page
    assert "web-tls" in page and "192.168.50.6:443" in page
    assert "Bir port yönlendirme, bir zone'dan" in page
    assert 'placeholder="yukarıdakiyle aynı"' in page and "yukarıdakiyle aynı" in page
    assert ">Port yönlendirme ekle<" in page and ">Sil<" in page
    for english in ("Port forwarding", "From zone", "Arriving on", "Goes to", "same as above",
                    "Add a port forwarding", "A port forwarding sends traffic"):
        assert english not in page


def test_the_port_forwarding_page_says_none_in_turkish(env, real_tr):
    """The reference box has no port forwarding at all, which is what prints the empty-table line."""
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    page = client.get("/firewall/redirects").text
    assert "Henüz port yönlendirme yok." in page and "No port forwardings yet." not in page


def test_a_tr_user_reads_the_quarantine_page_in_turkish(env, real_tr):
    """firewall_quarantine.html: the heading, the table headers, the form's placeholders and its help
    line. One quarantined MAC has no lease, so its row says `none`."""
    client, csrf, stage, *_ = env
    set_language(client, csrf, "tr")
    client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": "02:00:00:00:00:99",
                                                  "name": "cam", "note": "", "back": ""})
    page = client.get("/firewall/quarantine").text
    assert "<h1>Cihaz karantinası</h1>" in page
    assert "<th>Şu anki kiralama</th>" in page and "<th>Not</th>" in page
    assert ">Serbest bırak<" in page and ">Karantina<" in page
    assert "<h2>Bir cihazı karantinaya al</h2>" in page
    assert 'placeholder="ad (isteğe bağlı)"' in page and 'placeholder="neden (isteğe bağlı)"' in page
    assert "Karantinaya alınan cihaz DHCP kiralamasını yine alır" in page
    assert "doğrudan <a href=\"/dhcp\">DHCP</a> sayfasından da karantinaya" in page     # the link kept
    assert "02:00:00:00:00:99" in page and "yok" in page
    for english in ("Device quarantine", "Current lease", "Release", "Quarantine a device",
                    "name (optional)", "why (optional)", "A quarantined device still gets"):
        assert english not in page
    stage.write_text(stage.running_text())


def test_the_quarantine_page_says_nothing_is_quarantined_in_turkish(env, real_tr):
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    page = client.get("/firewall/quarantine").text
    assert "Karantinada cihaz yok." in page and "No device is quarantined." not in page


def test_a_tr_user_reads_the_block_feeds_page_in_turkish(env, real_tr):
    """firewall_feeds.html: the heading (the menu label's msgid), the table headers, the buttons,
    the Countries line in both directions and the two forms. ip, mac, DB-IP, a URL, a schedule and
    a country code are names, keys or figures and stay as they are."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    client.post("/firewall/feeds/add", data={"csrf": csrf, "name": "drop",
                                             "url": "https://lists.example/d.txt",
                                             "kind": "ip", "every": "1d"})
    page = client.get("/firewall/feeds").text
    assert "<h1>Engelleme listeleri</h1>" in page
    assert "<th>Tür</th>" in page and "<th>Sıklık</th>" in page and "<th>Girdi</th>" in page
    assert "<th>Son güncelleme</th>" in page and "<th>Son hata</th>" in page and ">gecikti<" in page
    assert ">Kapat<" in page and ">Sil<" in page and ">Şimdi güncelle<" in page
    assert "uygulanmış her listeyi hemen indirir" in page
    assert "İndirilemeyen bir liste son iyi halini korur." in page and "çekilen listeler direkt engellenir" in page
    assert "<summary>Liste ekle</summary>" in page and ">Ekle<" in page
    assert "ip — bu adresleri düşür" in page and "mac — bu cihazları karantinaya al" in page
    assert "http:// yalnızca özel bir adreste" in page
    for english in ("Block feeds", "<th>Kind</th>", "<th>Every</th>", "Turn off", "Add a feed",
                    "A block feed is a URL", "Update now", "fetches every applied feed now"):
        assert english not in page


def test_a_tr_user_reads_the_countries_line_in_turkish(env, real_tr):
    """The Countries line, both directions, with a downloaded database and without one. The range
    count and the timestamp are figures; `RU, CN` are codes."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    stage.write_text(stage.running_text() + '\n[geoip]\ncountries = ["RU", "CN"]\ndirection = "both"\n')
    priv.geo = {"geoip": {"tried": 1700000000, "ok": 1700000000, "entries": 41233, "error": None}}
    page = client.get("/firewall/countries").text
    assert "<h2>Engellenen ülkeler</h2>" in page and "RU, CN" in page and "<th>Ülke</th>" in page
    assert "Bu ülkelerden gelen ve bu ülkelere giden trafik kutuda düşürülür" in page
    assert "<th>Son güncelleme</th>" in page and "<td>41233</td>" in page
    assert ">Ülkeleri engelleme" not in page and "Engellenen ülkeleri değiştir" in page
    assert "IP konum belirleme" in page and "DB-IP" in page and "/docs/guides/geoip/" in page
    for english in ("Last update", "Traffic from and to these countries", "Blocked countries",
                    "never fetched", "IP geolocation by"):
        assert english not in page
    # the other direction, and a database that has never come down
    priv.geo = {"geoip": {"tried": 1700000000, "error": "dbip-country-lite-2026-11.csv.gz: HTTP 404"}}
    stage.write_text(stage.running_text() + '\n[geoip]\ncountries = ["DE"]\n')
    page = client.get("/firewall/countries").text
    assert "Bu ülkelerden gelen trafik kutuda düşürülür" in page
    assert "hiç indirilmedi" in page and "<th>Son hata</th>" in page
    assert "from these countries" not in page and "Last error" not in page


def test_a_tr_user_reads_the_helper_refusal_in_turkish(env, real_tr):
    """The one line the page adds when the root helper does not answer."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    loud = stage.priv
    stage.priv = lambda verb, *a, **k: (1, {}) if verb == "sources-status" else loud(verb, *a, **k)
    page = client.get("/firewall/feeds").text
    assert "Yetkili yardımcı cevap vermedi: yukarıdaki durum eskimiş olabilir." in page
    assert "The root helper did not answer" not in page
    stage.priv = loud


def test_no_untranslated_word_is_left_in_the_firewall_pages(env, pseudo_tr):
    """The pseudo-locale check over the body of the six firewall pages.

    In a language that marks every translated string, any word of three letters or more outside
    the marks was never wrapped. What may stay is the box's own vocabulary: the policy values a
    select offers (accept, reject, drop), a protocol, a weekday code, a feed kind, the names in the
    reference config, and the words of the DB-IP attribution.
    """
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    client.post("/firewall/feeds/add", data={"csrf": csrf, "name": "drop-list",
                                             "url": "https://lists.example/d.txt",
                                             "kind": "ip", "every": "1d"})
    client.post("/firewall/redirects/add", data={"csrf": csrf, "name": "web-tls", "src": "wan",
                                                 "proto": "tcp", "src_dport": "8443",
                                                 "dest_ip": "192.168.50.6", "dest_port": "443"})
    client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": "02:00:00:00:00:99",
                                                  "name": "cam", "note": "", "back": ""})
    stage.write_text(stage.text() + '\n[geoip]\ncountries = ["RU", "CN"]\ndirection = "both"\n')
    priv.geo = {"geoip": {"tried": 1700000000, "ok": 1700000000, "entries": 41233, "error": None}}
    allowed = (PRODUCT_NAMES | UNITS | {"accept", "reject", "drop", "tcp", "udp", "icmp", "any",
                                        "ip", "mac", "http", "https", "tls", "doh", "iso", "cc",
                                        "by", "db", "loopback", "link", "local", "multicast",
                                        "ipv4", "ipv6", "mon", "tue", "wed", "thu", "fri", "sat",
                                        "sun", "lists", "example", "txt", "ru", "cn"}
               | set(re.split(r"[^A-Za-z0-9]+", BOX_WORDS))
               # the names the reference config writes and the entries this test stages: four
               # rules, a zone, a feed, a port forwarding, a quarantine entry
               | set(re.split(r"[^A-Za-z0-9]+", "dns-dhcp-iot dns-dhcp-home home-to-web vpn-to-srv"
                                                " lab drop-list web-tls cam wan iot home srv")))
    for path in ("/firewall", "/firewall/rules", "/firewall/redirects",
                 "/firewall/quarantine", "/firewall/feeds", "/firewall/actions"):
        page = client.get(path).text
        body = page.split("<main>")[1].split("</main>")[0]
        left = _unmarked_words(body, {w.lower() for w in allowed})
        assert left == set(), (path, left)
    assert "⟦Masquerade⟧" in client.get("/firewall").text


# --- the DNS / Adblock / mDNS / NTP pages, one template at a time --------------------


def test_a_tr_user_reads_the_dns_page_in_turkish(env, real_tr):
    """dns.html: the heading (the menu label's msgid), the two table headers, the buttons, the DoH
    status line and the fallback form. A DoH name, its URL and its address, the example in a
    placeholder and NXDOMAIN / DoH / dnsmasq / rebind are names, figures or the box's own words."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    page = client.get("/dns").text
    assert "<h1>DNS</h1>" in page and "<title>DNS · swirlgate</title>" in page
    assert ">DNS over HTTPS</span>" in page and "<h2>Yanıtlar nereden gelir</h2>" in page
    assert "<th>Ad</th>" in page and "<th>Adres</th>" in page and "<th>Neyi kapsar</th>" in page
    assert "Yok — DNS kutudan şifrelenmeden çıkar." in page
    assert "Yok." in page
    assert "Üst akış sunucuları" in page and "rebind istisnaları" in page
    assert "Soru logu" not in page       # the summary line belongs to a viewer
    assert "Yerel DNS kayıtları" in page
    for english in ("None — DNS leaves the box unencrypted.", "Upstream servers",
                    "Local DNS records", "Names answered NXDOMAIN", "custom…", "Add<"):
        assert english not in page
    staged = stage.text()
    _dns_staged(client, csrf, priv)
    page = client.get("/dns").text
    assert "DoH 42 ms içinde yanıt veriyor." in page
    assert "ad ve altındaki her ad" in page and "yalnızca bu ad" in page
    assert "printer.lan" in page and "resolver.arpa" in page
    assert "DoH hiçbir sunucuya ulaşamadığında" in page
    assert "Hiçbiri: DoH kapalıysa hiçbir şey çözümlenmez." in page
    assert "Düz: şifrelemeden üst akış sunucularına döner." in page
    assert ">Kaldır<" in page and ">Kaydet<" in page
    assert "Yerel DNS kayıtları" in page and "NXDOMAIN yanıtı verilen adlar" in page
    assert "swirlgate, DHCP çalıştırdığı ağlarda" in page
    assert "kendi vekiline sorar" not in page and "With a server below" not in page
    assert "Firefox ve iCloud Private Relay kenara çekilmeye çağrılır" in page
    assert "'printer.lan' için" not in page and "the name and every name below it" not in page
    stage.write_text(staged)


def test_a_tr_viewer_reads_the_dns_summary_in_turkish(viewer, real_tr):
    """The viewer's half of the page: the one summary line (upstream, rebind, query log), and the
    `When DoH is down:` sentence in both directions — which needs a DoH server in the config."""
    client, csrf, stage, *_ = viewer
    set_language(client, csrf, "tr")
    page = client.get("/dns").text
    assert "Üst akış: 100.64.0.1." in page
    assert "Rebind istisnaları: example.org." in page
    assert "Soru logu: kapalı." in page
    staged = stage.text()
    stage.write_text(staged + '\n[[dns.doh]]\nname = "cloudflare"\n'
                               'url = "https://cloudflare-dns.com/dns-query"\nip = "1.1.1.1"\n')
    page = client.get("/dns").text
    assert "DoH kapalıyken: hiçbir şey çözümlenmez." in page
    assert "Query log:" not in page and "When DoH is down:" not in page
    stage.write_text(staged.replace("[dns]\nupstream",
                                    '[dns]\ndoh_fallback = "plain"\nlog_queries = true\nupstream')
                     + '\n[[dns.doh]]\nname = "cloudflare"\n'
                       'url = "https://cloudflare-dns.com/dns-query"\nip = "1.1.1.1"\n')
    page = client.get("/dns").text
    assert "DoH kapalıyken: şifrelenmemiş upstream sunucuları." in page
    assert "Soru logu: açık." in page
    stage.write_text(staged)


def test_the_dns_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the DNS page, in the shapes that print every one of
    its sentences: the reference box (no DoH, no record, no NXDOMAIN name), the same page with each
    of them, and the viewer's read-only line. What may stay is a DoH provider's name, a name the
    config or this test writes, an address or a domain in a placeholder, and the box's own words
    (NXDOMAIN, DoH, HTTPS, dnsmasq, rebind, MCP, journal, Firefox, iCloud Private Relay, traffic).
    """
    from fastapi.testclient import TestClient
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    staged = stage.text()
    doh = priv.doh
    allowed = (PRODUCT_NAMES | UNITS | {"doh", "nxdomain", "https", "dnsmasq", "rebind", "ms",
                                        "canary", "journal", "firefox", "icloud", "relay",
                                        "traffic", "scope", "url", "ip", "x", "y", "custom",
                                        "example", "org", "com", "arpa", "lan", "home", "nas",
                                        "printer", "cloudflare", "google", "quad9", "name",
                                        "dns", "query"}
               | set(re.split(r"[^A-Za-z0-9]+", BOX_WORDS))
               | set(re.split(r"[^A-Za-z0-9]+", "printer.lan nas.home resolver.arpa dns.example.org")))
    pages = [client.get("/dns").text]
    _dns_staged(client, csrf, priv)
    pages.append(client.get("/dns").text)
    priv.doh = {"active": True, "answered": False, "ms": None, "error": "the DoH service is not running"}
    pages.append(client.get("/dns").text)
    client.post("/users", data={"csrf": csrf, "username": "dna", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "dna", "password": PASSWORD})
    set_language(other, csrf_of(other), "tr")
    pages.append(other.get("/dns").text)
    client.post("/dns/doh/fallback", data={"csrf": csrf, "fallback": "plain"})
    client.post("/dns/settings", data={"csrf": csrf, "upstream": "100.64.0.1",
                                       "rebind_domains": "example.org", "log_queries": "on"})
    pages.append(other.get("/dns").text)
    priv.doh = doh
    stage.write_text(staged)
    for page in pages:
        body = page.split("<main>")[1].split("</main>")[0]
        left = _unmarked_words(body, {w.lower() for w in allowed} | PRODUCT_NAMES)
        assert left == set(), left
    assert "⟦Covers⟧" in "".join(pages) and "⟦Query log: on.⟧" in "".join(pages)


def test_a_tr_user_reads_the_adblock_page_in_turkish(env, real_tr, tmp_path):
    """adblock.html: the heading (the menu label's msgid plus its parenthetical), the three tables'
    headers, the buttons, the empty-table lines, the build-status sentence and its warning. A feed
    name, a policy name, a URL, a domain and NXDOMAIN / dnsmasq / systemd / EasyList / IoT are
    names, figures or the box's own words."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    page = client.get("/adblock").text
    assert "<h1>Reklam engelleme (DNS engelleme listesi)</h1>" in page
    assert "<title>Reklam engelleme · swirlgate</title>" in page
    assert "<h2>Listeler</h2>" in page and "<h2>İlkeler</h2>" in page
    assert "<h2>Üretim durumu</h2>" in page
    assert "<th>Kaynak</th>" in page and "<th>Durum</th>" in page and "liste yok" in page.lower()
    assert "Yok — hiçbir şey engellenmiyor." in page
    assert "Uygulanan ilke bulunmuyor: her ağ açık olan listeleri kullanır." in page
    assert "Engelleme listesi hiç üretilmedi." in page
    assert "Hiç engellenmeyecekler (alt alan adları dahil)" in page
    assert "swirlgate bu listelerdeki her ad için NXDOMAIN yanıtı verir" in page
    for english in ("None — nothing is blocked.", "No policy is applied: every network", "Build status",
                    "Never block (subdomains included)", "custom URL"):
        assert english not in page
    staged = stage.text()
    _adblock_stage(client, csrf)
    _adblock_state(tmp_path, 412345)
    page = client.get("/adblock").text
    assert 'name="allow"' in page and "cdn.example.com" in page and "tracker.example" in page
    assert ">açık<" in page and ">kapalı<" in page and "Kapat<" in page and "Aç<" in page
    assert ">Kaldır<" in page and ">Sil<" in page and ">Şimdi güncelle<" in page
    assert "yok (yalnızca yerel kayıtlar)" in page
    assert "Ağlar (DHCP olanlar)" in page and ">İlke ekle<" in page
    editing = client.get("/adblock?edit=strict").text
    assert "<h3>strict ilkesini düzenle</h3>" in editing and ">Vazgeç<" in editing and "Edit policy" not in editing
    assert "Son üretim:" in page and " ad." in page
    assert "300 000 adın üzerinde: küçük bir kutuda dnsmasq çok bellek ister" in page
    assert "<th>Son güncelleme</th>" in page and "hiç indirilmedi" in page and "paketle birlikte gelir" in page
    assert "Her gün kendiliğinden yapılan indirmeyi şimdi çalıştırır." in page
    assert "İki ya da üç liste genellikle yeter" in page
    assert "burada yalnız alan adı listeleri kullanılabilir" in page
    assert "Kendi şifreli DNS" in page
    assert "Last build" not in page and "from cache" not in page and "never fetched" not in page
    stage.write_text(staged)
    (tmp_path / "var/lib/swirlgate/dns-block/state.json").unlink(missing_ok=True)


def test_a_tr_viewer_reads_the_adblock_page_in_turkish(viewer, real_tr):
    """The viewer's half: the never-blocked summary line and the tables without their forms."""
    client, csrf, stage, *_ = viewer
    set_language(client, csrf, "tr")
    page = client.get("/adblock").text
    assert "Hiç engellenmeyenler: —." in page
    assert "/adblock/allow" not in page and "/adblock/update" not in page
    assert "/adblock/policy/add" not in page and "/adblock/feeds/add" not in page
    assert "Listeler" in page and "İlkeler" in page


def test_the_adblock_page_wraps_its_own_words(env, pseudo_tr, tmp_path):
    """The pseudo-locale check over the body of the Adblock page, in every shape _adblock_pages
    builds (it also puts the staged config and the build state back). What may stay is a feed or
    policy name this test writes, a URL or a domain, the preset names the page offers, and the
    box's own words (NXDOMAIN, dnsmasq, systemd, DNS-over-HTTPS, EasyList, IoT, Apply, hosts)."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    allowed = (PRODUCT_NAMES | UNITS | {"nxdomain", "dnsmasq", "systemd", "https", "easylist",
                                        "iot", "apply", "hosts", "domain", "domains", "url", "com",
                                        "org", "example", "cdn", "tracker", "multi", "extra",
                                        "strict", "plain", "lists", "txt", "hagezi", "stevenblack",
                                        "oisd", "small", "1hosts", "lite", "custom", "ad", "block", "http",
                                        "raw", "githubusercontent", "main", "no", "state", "wildcard",
                                        "onlydomains", "domainswild2",
                                        "blocklists", "ai", "services", "builtin"}
               | set(re.split(r"[^A-Za-z0-9]+", BOX_WORDS)))
    pages = _adblock_pages(client, csrf, stage, tmp_path)
    for text in pages:
        body = text.split("<main>")[1].split("</main>")[0]
        left = _unmarked_words(body, {w.lower() for w in allowed} | PRODUCT_NAMES)
        assert left == set(), left
    joined = "".join(pages)
    assert "⟦Build status⟧" in joined and "⟦Never blocked: " in joined
    assert "⟦None — nothing is blocked.⟧" in joined and "⟦Policies⟧" in joined


def test_a_tr_user_reads_the_mdns_page_in_turkish(env, real_tr):
    """mdns.html: the heading, the status line in both directions, the fieldset's legend, the help
    line and the Save button. A network name, its port and its address, mDNS, Chromecast, AirPlay,
    .local and avahi-daemon are the box's own words or a name."""
    client, csrf, stage, *_ = env
    set_language(client, csrf, "tr")
    page = client.get("/mdns").text
    assert "<h1>mDNS yansıtıcısı</h1>" in page
    assert "<title>mDNS · swirlgate</title>" in page
    assert "Kapalı: ağlar arasında hiçbir şey yansıtılmıyor." in page
    assert "mDNS ile bulunan bir Chromecast" in page
    assert "Kendi adresi olan ağ yok" not in page        # the reference box has four networks
    assert "En az iki ağ seçmelisiniz." in page
    assert "<code>avahi-daemon</code> kurulu değilse" in page
    assert ">Kaydet<" in page and "yansıtılacağı ağlar" in page
    for english in ("mDNS reflector", "Off: nothing is reflected", "Reflect mDNS between",
                    "At least two networks"):
        assert english not in page
    staged = stage.text()
    stage.write_text(staged + '\n[mdns]\nnetworks = ["iot", "home"]\n')
    page = client.get("/mdns").text
    assert "<strong>iot, home</strong> arasında yansıtılıyor." in page
    assert "Kapalı:" not in page
    stage.write_text(staged)


def test_a_tr_viewer_reads_the_mdns_page_in_turkish(viewer, real_tr):
    """The viewer's one line: what is reflected, and the note that only an admin may change it."""
    client, csrf, stage, *_ = viewer
    set_language(client, csrf, "tr")
    page = client.get("/mdns").text
    assert "Ağlar arasında hiçbir şey yansıtılmıyor. Bunu yalnızca bir yönetici değiştirebilir." in page
    assert 'name="networks"' not in page and ">Kaydet<" not in page
    staged = stage.text()
    stage.write_text(staged + '\n[mdns]\nnetworks = ["iot", "home"]\n')
    page = client.get("/mdns").text
    assert "iot, home arasında yansıtılıyor." in page
    stage.write_text(staged)


def test_the_mdns_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the mDNS page, in every shape _mdns_pages builds.
    What may stay is the network names, ports and addresses the reference config writes, and the
    box's own words (mDNS, Chromecast, AirPlay, local, apt, avahi-daemon)."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    allowed = (PRODUCT_NAMES | UNITS | {"mdns", "chromecast", "airplay", "local", "apt",
                                        "avahi", "daemon", "apply", "mdn"}
               | set(re.split(r"[^A-Za-z0-9]+", BOX_WORDS)))
    pages = _mdns_pages(client, csrf, stage)
    for text in pages:
        body = text.split("<main>")[1].split("</main>")[0]
        left = _unmarked_words(body, {w.lower() for w in allowed} | PRODUCT_NAMES)
        assert left == set(), left
    joined = "".join(pages)
    assert "⟦mDNS reflector⟧" in joined and "⟦Only an admin can change this.⟧" in joined


def test_a_tr_user_reads_the_ntp_page_in_turkish(env, real_tr):
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    priv.ntp = {"running": True, "tracking": {"synced": True, "reference": "192.0.2.123",
                                               "stratum": 2, "offset": 0.0012}, "sources": []}
    page = client.get("/ntp").text
    assert "<h1>Saat (NTP)</h1>" in page
    assert "192.0.2.123 ile <span class=\"ok\">eşitlendi</span>, stratum 2, sapma 1.200 ms." in page
    assert "NTP'ye yanıt verilecek ağlar" in page
    for english in ("Time (NTP)", "Synchronised", "Answer NTP on", "Time servers"):
        assert english not in page


def test_a_tr_user_reads_the_suricata_page_in_turkish(env, real_tr):
    """suricata.html: the heading (the menu's word, reused), the two intro lines, the form's legend
    and its button, the alert table's headers and its empty line, and the viewer's one watching line.
    Suricata itself, ID, an interface, an address, a protocol and a signature stay as they are."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    admin_page, one_alert, refused, no_networks, viewer_page, viewer_off, nothing_page, \
        not_installed = _suricata_pages(client, csrf, stage, priv)

    assert "Suricata bir eklentidir ve bu kutuda henüz yok." in not_installed
    assert "Önce <a href=\"/addons\">Suricata eklentisini kurun</a>" in not_installed
    assert "<h1>Suricata</h1>" in admin_page and "<title>Suricata · swirlgate</title>" in admin_page
    assert "Suricata yalnızca aşağıda seçtiğiniz ağlardaki trafiğin bir kopyasını izler" in admin_page
    assert "Trafiği izle (enabled)" in admin_page and "<legend>İzlenecek ağlar</legend>" in admin_page
    assert ">Kaydet<" in admin_page and "<h2>Nereye bakar</h2>" in admin_page
    assert "Dinlenecek yeri ağ olarak seçersiniz" in admin_page
    assert "<summary>Son uyarılar <span" in admin_page and "Uyarı yok." in admin_page
    for header in ("<th>Zaman</th>", "<th>Arayüz</th>", "<th>Seviye</th>", "<th>İmza</th>",
                   "<th>Kategori</th>"):
        assert header in admin_page
    assert "<th>Kaynak</th>" in admin_page and "<th>Hedef</th>" in admin_page    # the rules page's words
    assert "<th>Protokol</th>" in admin_page
    assert "2000001" in one_alert and "test-sig" in one_alert and "Uyarı yok." not in one_alert
    assert "izlemek için en az bir ağ seçin" in refused
    assert "pick at least one network to watch" not in refused
    assert "Yapılandırmada henüz ağ yok." in no_networks
    assert "İzlenen:" in viewer_page and "iot" in viewer_page
    assert "Kapalı." in viewer_off and ">Kaydet<" not in viewer_page
    assert "hiçbiri" in nothing_page
    for english in ("<th>Time</th>", "<th>Interface</th>", "Recent alerts", "No alerts.",
                    "Networks to watch", "Where it looks", "Watching:", "A capture point is"):
        assert english not in admin_page


def test_the_suricata_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the Suricata page: the not-installed line, the
    admin's form in three shapes, the alert table with one alert and without, the fieldset's own
    line on a box with no network, and the viewer's half. The add-on names, the config keys, the
    alert's own fields and the names in the reference config are the box's own words."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = (BOX_WORDS + " suricata zeek crowdsec openvpn ipsec charon systemd ids metadata bans vpn"
             " enabled id tcp test sig cat networks watch watching nothing alerts time interface"
             " source destination proto sev signature category on off save add install remove"
             " TCP SID testcat T10 lan2 4000 80 2000001")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    pages = _suricata_pages(client, csrf, stage, priv)
    for part in pages:
        body = part.split("<main>")[1].split("</main>")[0]
        assert _unmarked_words(body, allowed) == set(), body[:400]
    assert "⟦Recent alerts⟧" in pages[0] and "⟦No alerts.⟧" in pages[0]
    assert "⟦nothing⟧" in pages[-2]
    assert "⟦Suricata is an add-on, and it is not on this box yet." in pages[-1]


def test_the_proposals_wrap_their_own_words_and_are_turkish(env, pseudo_tr, tmp_path):
    client, csrf, stage, priv, running = env
    set_language(client, csrf, "tr")
    priv.installed.add("suricata")
    text = _proposal_texts(client, csrf, stage, running, tmp_path)
    for want in ("⟦Rules the brain would silence⟧", "⟦The model's reason⟧", "⟦For a person to judge⟧",
                 "⟦left out, it counts as severe now⟧"):
        assert want in text.replace("&#39;", "'")
    from swirlgate import brain_proposals as bp
    for sentence in (bp.NO_BRAIN, bp.NOT_GRANTED, bp.IN_DEFENSE, bp.NO_MODEL, bp.OPEN, bp.TOO_MANY, bp.NOTHING_TO_SEND,
                     bp.NO_LIST, bp.PICK_ONE, bp.NONE_LEFT):
        assert f"⟦{sentence}⟧" in text, sentence
        assert _tr_entries().get(sentence), sentence


def _zeek_pages(client, csrf, stage, priv):
    """The Zeek page in its shapes — a save refused while the add-on is off the box (the only way
    its "not installed yet" paragraph is ever printed: a GET redirects to /addons), the admin's form
    with both tables empty, a refused save (watching with no network ticked), the same page with a
    node and two logs (one running, one crashed), a box with no network at all (the fieldset's own
    line), and a viewer's half with watching on (one network) and with nothing watched. The staged
    copy is put back afterwards."""
    from fastapi.testclient import TestClient
    from tests.web_util import PASSWORD, csrf_of
    staged = stage.text()
    texts = [client.post("/zeek", data={"csrf": csrf, "enabled": "on"}).text]   # not installed
    priv.installed.add("zeek")
    texts.append(client.get("/zeek").text)                                      # both tables empty
    texts.append(client.post("/zeek", data={"csrf": csrf, "enabled": "on"}).text)   # nothing ticked
    priv.zeek = {"nodes": [{"name": "worker-iot", "type": "worker", "status": "crashed", "pid": None},
                           {"name": "manager", "type": "manager", "status": "running", "pid": 1240}],
                 "logs": [{"name": "conn", "bytes": 2048}, {"name": "dns", "bytes": 0}]}
    texts.append(client.get("/zeek").text)
    stage.write_text('[system]\nhostname = "gw-test"\n')
    texts.append(client.get("/zeek").text)                        # no network to watch
    stage.write_text(staged)
    client.post("/users", data={"csrf": csrf, "username": "zh", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "zh", "password": PASSWORD})
    other.post("/account/language", data={"csrf": csrf_of(other), "language": "tr"})
    cfg, _ = stage.load()
    cfg.extra["zeek"] = {"enabled": True, "networks": ["srv"]}
    stage.save(cfg)
    texts.append(other.get("/zeek").text)                         # watching: srv
    cfg, _ = stage.load()
    cfg.extra["zeek"] = {"enabled": False, "networks": []}
    stage.save(cfg)
    texts.append(other.get("/zeek").text)                         # off, and nothing to watch
    priv.zeek = {"nodes": [], "logs": []}
    stage.write_text(staged)
    return texts


def _zeek_intel_pages(client, csrf, stage, priv):
    """The Zeek page with one intel feed: its matches counted whole, counted in part, and the save refused that switches
    Zeek off under it."""
    staged, counts = stage.text(), priv.zeek_intel
    cfg, _ = stage.load()
    cfg.extra["zeek"] = {"enabled": True, "networks": [cfg.networks[-1].name],
                         "intel": [{"name": "vendor", "url": "https://feeds.example/i.txt"}]}
    stage.save(cfg)
    texts = []
    for complete in (True, False):
        priv.zeek_intel = {"hours": 24, "available": True, "complete": complete, "matches": {"vendor": 3},
                           "skipped": {"vendor": 14}}
        texts.append(client.get("/zeek").text)
    texts.append(client.post("/zeek", data={"csrf": csrf, "networks": [cfg.networks[-1].name]}).text)
    priv.zeek_intel = counts
    stage.write_text(staged)
    return texts


def test_a_tr_user_reads_the_zeek_pages_intel_feeds_in_turkish(env, real_tr):
    client, csrf, stage, priv, _ = env
    priv.installed.add("zeek")
    set_language(client, csrf, "tr")
    whole, part, refused = _zeek_intel_pages(client, csrf, stage, priv)
    assert "<h2>Tehdit istihbaratı listeleri</h2>" in whole and "<td>3</td>" in whole and "<td>14</td>" in whole
    assert "<th>Eşleşme, son 24 saat</th>" in whole and "<th>Atlanan satır</th>" in whole
    assert "<td>en az 3</td>" in part
    assert "tehdit istihbaratı listeleri ile kapalı bir Zeek birbiriyle çelişiyor" in refused


def test_a_tr_user_reads_the_zeek_page_in_turkish(env, real_tr):
    """zeek.html: the heading (the menu's word, reused), the two intro lines, the form (its legend and
    button, shared with the Suricata page), the two h2s and the four + two table headers, the two
    empty-table lines, the running cell, and the viewer's one watching line. A node's own name and
    type, its pid, a log name and a size print as they are, and so does a status that is not running."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    not_installed, admin_page, refused, with_rows, no_networks, viewer_page, nothing_page = \
        _zeek_pages(client, csrf, stage, priv)

    assert "Zeek bir eklentidir ve bu kutuda henüz yok." in not_installed
    assert "Önce <a href=\"/addons\">Zeek eklentisini kurun</a>" in not_installed
    assert "izlemek için en az bir ağ seçin" in refused
    assert "pick at least one network to watch" not in refused
    assert "<h1>Zeek</h1>" in admin_page and "<title>Zeek · swirlgate</title>" in admin_page
    assert "Zeek, seçtiğiniz ağlardaki her bağlantının kaydını tutar" in admin_page
    assert "<legend>İzlenecek ağlar</legend>" in admin_page and ">Kaydet<" in admin_page
    assert "<h2>Nereye bakar</h2>" in admin_page and "Dinlenecek yeri ağ olarak seçersiniz" in admin_page
    assert "<h2>Düğümler</h2>" in admin_page and "<h2>Güncel loglar</h2>" in admin_page
    for header in ("<th>Ad</th>", "<th>Tür</th>", "<th>Durum</th>", "<th>PID</th>",
                   "<th>Log</th>", "<th>Boyut</th>"):
        assert header in admin_page
    assert "Düğüm yok." in admin_page and "Henüz log yok." in admin_page
    assert "Yapılandırmada henüz ağ yok." in no_networks
    assert "<span class=\"ok\">çalışıyor</span>" in with_rows
    assert "worker-iot" in with_rows and "crashed" in with_rows and "1240" in with_rows
    assert "2 KiB" in with_rows or "2.0 KiB" in with_rows
    assert "Düğüm yok." not in with_rows and "Henüz log yok." not in with_rows
    assert "İzlenen:" in viewer_page and "srv" in viewer_page
    assert "Kapalı." in nothing_page and "hiçbiri" in nothing_page
    assert ">Kaydet<" not in viewer_page
    for english in ("<h2>Nodes</h2>", "Current logs", "No nodes.", "No logs yet.", "<th>Type</th>",
                    "<th>Size</th>", "Sizes only", "You pick what to watch"):
        assert english not in admin_page


def test_the_zeek_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the Zeek page: the not-installed line with the
    refusal, both empty tables, the tables with their rows, the fieldset's own line and the viewer's
    half. Zeek's node names and types, its status values, a pid, a log name, a size and the path of
    its log directory are the box's own words."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = (BOX_WORDS + " suricata zeek crowdsec openvpn ipsec charon systemd ids metadata bans vpn"
             " enabled pid conn dns worker manager proxy logger crashed running kib mib"
             " networks watch watching nothing alerts on off save add install remove logs opt 1240")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    pages = _zeek_pages(client, csrf, stage, priv)
    for part in pages:
        body = part.split("<main>")[1].split("</main>")[0]
        assert _unmarked_words(body, allowed) == set(), body[:400]
    assert "⟦Nodes⟧" in pages[1] and "⟦No nodes.⟧" in pages[1] and "⟦No logs yet.⟧" in pages[1]
    assert "⟦running⟧" in pages[3] and "⟦nothing⟧" in pages[-1]
    assert "⟦Zeek is an add-on, and it is not on this box yet." in pages[0]


def _canary_hits_pages(client, stage):
    """The Canary page's hits: a section with no hit yet, the same with a hit, and a hit that outlived the
    section. The row is put in the audit log and taken out again, so no other page carries it."""
    from swirlgate import db
    staged = stage.text()
    stage.write_text(staged + '\n[canary]\naddress = "192.168.30.250"\n')
    texts = [client.get("/firewall/canary").text]
    stage.write_text(staged)
    conn = db.connect(client.app.state.state_dir)
    try:
        conn.execute("INSERT INTO audit (at, actor, action, detail) VALUES (1700000000, 'canary', 'canary.hit', "
                     "'192.0.2.50 02:00:5e:00:53:21 tcp/23')")
        texts.append(client.get("/firewall/canary").text)
        stage.write_text(staged + '\n[canary]\naddress = "192.168.30.250"\n')
        texts.append(client.get("/firewall/canary").text)
        stage.write_text(staged)
        conn.execute("DELETE FROM audit WHERE action = 'canary.hit'")
    finally:
        conn.close()
    texts.append(client.get("/firewall/canary").text)                       # no section, no hit: off
    applied = staged + '\n[canary]\naddress = "192.168.30.250"\n'
    stage.running.write_text(applied)
    try:
        stage.write_text(applied)
        texts.append(client.get("/firewall/canary").text)                   # applied: on
        stage.write_text(staged)
        texts.append(client.get("/firewall/canary").text)                   # its removal staged
    finally:
        stage.running.write_text(staged)
    from unittest import mock
    stage.write_text(staged + '\n[canary]\nwan_tcp_ports = "23"\n')      # tries waiting for the next daily row
    with mock.patch("swirlgate.canary.wan_waiting", return_value={"attempts": 3, "sources": 2, "over": False}):
        texts.append(client.get("/firewall/canary").text)
    stage.write_text(staged)
    return texts


def _canary_pages(client, csrf, stage):
    """The Canary page: off, a section staged, applied, its removal staged, a refused save with the values kept, and the
    viewer's line is in the test beside it. The staged copy and the running config are put back afterwards."""
    staged = stage.text()
    texts = [client.get("/firewall/canary").text]
    stage.write_text(staged + '\n[canary]\naddress = "192.168.30.250"\ntcp_ports = "23"\nudp_ports = "1900"\n'
                     'networks = ["iot"]\n')
    texts.append(client.get("/firewall/canary").text)
    stage.running.write_text(stage.text())
    try:
        texts.append(client.get("/firewall/canary").text)
        stage.write_text(staged)
        texts.append(client.get("/firewall/canary").text)
    finally:
        stage.running.write_text(staged)
    texts.append(client.post("/firewall/canary", data={"csrf": csrf, "address": "192.168.30.1"}).text)
    texts.append(client.post("/firewall/canary", data={"csrf": csrf, "tcp_ports": "23"}).text)
    stage.write_text(staged.replace('[dhcp.iot]\nstart = 100\nlimit = 150\nlease = "12h"\n', ""))
    texts.append(client.get("/firewall/canary").text)                  # a network with no DHCP pool
    stage.write_text(staged)
    from unittest import mock
    with mock.patch("swirlgate.canary.inside_networks", return_value=[]):
        texts.append(client.get("/firewall/canary").text)              # no network with devices behind it
    # the internet side: nothing bans, CrowdSec bans, and a config without an uplink
    wan = staged + '\n[canary]\nwan_tcp_ports = "23"\n'
    stage.write_text(wan)
    texts.append(client.get("/firewall/canary").text)
    stage.write_text(wan + '[crowdsec]\ncommunity = "off"\n')
    with mock.patch.dict(client.app.state.helpers, {"installed_addons": lambda force=False: {"crowdsec"}}):
        texts.append(client.get("/firewall/canary").text)
    with mock.patch("swirlgate.config.uplinks", return_value=[]):
        texts.append(client.get("/firewall/canary").text)
    stage.write_text(staged)
    return texts


def _security_pages(client, csrf, stage, priv):
    """The Health and the SSH keys page in their shapes — the box's two doctor checks, the same table
    with a failed and a skipped check, the page of a helper that did not answer (the checks line), no key,
    the key table with two keys, a remove of a key that is no longer there (the page's own refusal),
    and a refused add (root has no key here). The staged copy is put back afterwards, and the pages
    are read before anything is staged, so no "unapplied changes" banner rides along."""
    from tests.ssh_test_keys import ED, R3
    staged = stage.text()
    stage.discard()
    texts = [client.get("/health").text]                                # two checks
    priv.doctor = {"checks": [{"name": "ssh", "level": "fail", "detail": "root login is on", "fix": ""},
                              {"name": "ntp", "level": "skipped", "detail": "no ntp section", "fix": ""}]}
    texts.append(client.get("/health").text)
    priv.doctor_fail = True
    texts.append(client.get("/health").text)                            # the checks could not run
    priv.doctor_fail = False
    texts.append(client.get("/security").text)                          # no key
    client.post("/security/keys/add", data={"csrf": csrf, "user": "admin", "key": ED})
    client.post("/security/keys/add", data={"csrf": csrf, "user": "admin", "key": R3})
    texts.append(client.get("/security").text)                          # two keys
    texts.append(client.post("/security/keys/remove", data={"csrf": csrf, "user": "admin",
                                                            "fingerprint": "nope"}).text)
    texts.append(client.post("/security/keys/add", data={"csrf": csrf, "user": "root", "key": ED}).text)
    stage.write_text(staged)
    return texts


def test_a_tr_user_reads_the_health_and_ssh_keys_pages_in_turkish(env, real_tr):
    """health.html: the h1 (the menu's word, reused), the intro line, the checks table's three
    headers and its four level cells; security.html: the SSH keys heading, its long help line, the key table's four
    headers and its Remove button, the empty-keys line and the add form. A check's own name, detail
    and fix, a user name, a key type, a fingerprint and a comment stay as they are."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    checks, other_levels, helper_down, no_keys, keys_page, gone, refused = _security_pages(client, csrf, stage, priv)

    assert "<h1>Sağlık</h1>" in checks and "<title>Sağlık · swirlgate</title>" in checks
    assert "<code>swirlgate doctor</code>'ın bu kutuda buldukları" in checks
    for header in ("<th>Kontrol</th>", "<th>Sonuç</th>", "<th>Ayrıntı</th>"):
        assert header in checks
    assert '<span class="ok">Tamam</span>' in checks and '<span class="warn">Uyarı</span>' in checks
    assert '<span class="error">Başarısız</span>' in other_levels
    assert '<span class="muted">Atlandı</span>' in other_levels
    assert "Denetimler yapılamadı: " in helper_down and "the helper died" in helper_down
    assert "The checks could not run" not in helper_down
    assert "<h1>SSH anahtarları</h1>" in keys_page and "<title>SSH anahtarları · swirlgate</title>" in keys_page
    assert "Buraya eklenen bir anahtar, firewall'da shell açar" in keys_page
    for header in ("<th>Kullanıcı</th>", "<th>Tür</th>", "<th>Parmak izi</th>", "<th>Yorum</th>"):
        assert header in keys_page
    assert ">Kaldır<" in keys_page and "admin" in keys_page
    assert "Burada anahtar tanımlı değil." in no_keys and "No keys set here." not in no_keys
    assert "Genel anahtar (tek satır: tür, anahtar, isteğe bağlı yorum)" in no_keys
    assert "özel anahtarı yapıştırmadığınıza dikkat edin" in no_keys and ">Anahtar ekle<" in no_keys
    assert "o anahtar artık yapılandırmada değil" in gone
    assert "that key is not in the config any more" not in gone
    assert "not root" in refused                       # config's own message, built around a name
    for english in ("<th>Check</th>", "<th>Result</th>", "SSH keys", "Add key", "Public key",
                    "No keys set here.", "recommended", "never the private key"):
        assert english not in checks + no_keys


def test_the_health_and_ssh_keys_pages_wrap_their_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the Health and the SSH keys page in their shapes. What may stay
    outside the marks is the doctor's own record (a check's name, its detail and its fix, both read
    from the box) and the config's own refusal, which is built around a name."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = (BOX_WORDS + " ssh key keys user type fingerprint comment admin root login on off ok"
             " warn warning fail skipped check result detail sysctl secure-boot Secure Boot ntp"
             " section settings effect turn on in the firmware root login is"
             " ed25519 ecdsa fido sk rsa bits pub private paste"
             " doctor swirlgate admin laptop add remove any more config"
             " refuses log in as an admin user root logins not SSH 3072 34 2048 SHA256 rsa3072")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    pages = _security_pages(client, csrf, stage, priv)
    for part in pages:
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r"[A-Za-z0-9/+]{20,}", " ", body)      # a key blob and a fingerprint are not words
        assert _unmarked_words(body, allowed) == set(), body[:400]
    assert "⟦SSH keys⟧" in pages[3] and "⟦No keys set here.⟧" in pages[3]
    assert "⟦Skipped⟧" in pages[1] and "⟦Remove⟧" in pages[4]


def test_the_canary_hits_wrap_their_own_words(env, pseudo_tr):
    """The pseudo-locale check over the Canary page's hits: a section with no hit, the same with a hit,
    and a hit that outlived the section. The hit's own text is the reader's."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", BOX_WORDS + " canary audit log sent hit"
                                                   " swirlgate doctor ssh sysctl"))
    pages = _canary_hits_pages(client, stage)
    for part in pages:
        body = part.split("<h2>⟦Hits⟧</h2>")[1].split("<h2>")[0]
        assert _unmarked_words(body, allowed | {"192", "0", "2", "50", "02", "5e", "00", "53", "21", "tcp", "23"}) == set(), body[:400]
    assert "⟦Nothing has touched a decoy.⟧" in pages[0] and "⟦Hit⟧" in pages[2] and "⟦No " in pages[1]
    assert "⟦Off: no decoy is set.⟧" in pages[3] and "⟦On: the decoys below are being watched.⟧" in pages[4]


def test_the_canary_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the Canary page in every shape _canary_pages builds. What may stay is
    the network names, addresses and ports of the reference box and what config validation says."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", BOX_WORDS + " canary decoy address udp tcp"
                                                   " dhcp the box is own network"
                                                   " 192 168 30 250 1 23 1900 40 50 24 100 249 0 sqm"))
    pages = _canary_pages(client, csrf, stage)
    for part in pages[:5] + pages[7:]:
        body = part.split("<main>")[1].split("</main>")[0]
        left = _unmarked_words(body, {w.lower() for w in allowed} | PRODUCT_NAMES)
        assert left == set(), left
    assert "⟦Off: no decoy is set.⟧" in pages[0] and "⟦Networks for the ports⟧" in pages[0]


def _addons_pages(client, csrf, stage, priv):
    """The Add-ons page in its shapes — the registry's add-ons as an admin sees them (none
    installed: the Install buttons), with two of them installed (the Installed cells, the Remove
    buttons and their package versions), the page after a refused install of something the registry
    does not hold (the helper's own line, built around a name), the table of a box whose helper
    answers with an empty registry (the empty-table line), and the same table as a viewer sees it (no
    buttons). The box's installed set and the helper are put back afterwards."""
    from fastapi.testclient import TestClient
    from tests.ai_switch import AI
    from tests.web_util import PASSWORD, csrf_of
    AI.on = False                                    # "none installed" includes the AI add-on
    texts = [client.get("/addons").text]
    priv.installed |= {"suricata", "zeek"}
    texts.append(client.get("/addons").text)
    texts.append(client.post("/addons/netcat/install", data={"csrf": csrf}).text)
    loud = stage.priv
    stage.priv = lambda verb, *a, **k: (0, {"addons": []}) if verb == "addons" else loud(verb, *a, **k)
    texts.append(client.get("/addons").text)                          # the empty registry
    stage.priv = loud
    client.post("/users", data={"csrf": csrf, "username": "ah", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "ah", "password": PASSWORD})
    other.post("/account/language", data={"csrf": csrf_of(other), "language": "tr"})
    texts.append(other.get("/addons").text)
    priv.installed = set()
    AI.on = True
    return texts


def test_a_tr_user_reads_the_addons_page_in_turkish(env, real_tr):
    """addons.html: the h1 (the menu's word, reused), the intro line, the four table headers, the
    two state cells, the two buttons (Install and Remove are the catalog's own words) and the help
    line. A package name and a version stay."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    none_installed, two_installed, refused, empty_page, viewer_page = \
        _addons_pages(client, csrf, stage, priv)

    assert "<h1>Eklentiler</h1>" in none_installed
    assert "<title>Eklentiler · swirlgate</title>" in none_installed
    assert "swirlgate'in bu kutuya kurabildiği ve kendi yapılandırmasından yönetebildiği uygulamalar" in none_installed
    for header in ("<th>Eklenti</th>", "<th>Nedir</th>", "<th>Durum</th>", "<th>Paketler</th>"):
        assert header in none_installed
    assert "Kurulu değil" in none_installed and ">Kur<" in none_installed
    assert ">Kaldır<" not in none_installed
    assert "Kurulu" in two_installed and ">Kaldır<" in two_installed and ">Kur<" in two_installed
    assert "7.0.10-1" in two_installed and "suricata" in two_installed
    assert "Bir eklenti kurmak bu kutuda apt çalıştırır" in none_installed
    assert "<a href=\"/audit\">denetim</a>" in none_installed
    assert "no add-on named" in refused                       # the helper's line, built around a name
    assert "Katalogda eklenti yok." in empty_page and "No add-ons in the registry." not in empty_page
    assert "/addons/suricata/install" not in viewer_page and "/addons/suricata/remove" not in viewer_page
    assert "Kurulu değil" in viewer_page
    for english in ("<th>What it is</th>", "<th>State</th>", "<th>Packages</th>", "Not installed",
                    "No add-ons in the registry.", "Installing an add-on runs apt",
                    "Applications swirlgate can put on this box"):
        assert english not in none_installed


def test_the_addons_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the Add-ons page: the table with nothing installed,
    with two add-ons installed, the helper's own refusal and the viewer's table. The registry's own
    names, the package names and their versions are the box's words."""
    client, csrf, stage, priv, *_ = env
    set_language(client, csrf, "tr")
    words = (BOX_WORDS + " suricata zeek crowdsec openvpn unbound ipsec charon systemd"
             " IPsec OpenVPN site to lts core crowdsec netcat add on addons install remove installed not registry named"
             " apt log config staged rollback system right away minutes fetches packages"
             " AI nfs common nut server prometheus node exporter swirlagent")       # the registry's own titles, and the packages' names
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    pages = _addons_pages(client, csrf, stage, priv)
    for part in pages:
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r"\d[\w.~+-]*", " ", body)              # a package version is not a word
        assert _unmarked_words(body, allowed) == set(), body[:400]
    assert "⟦Not installed⟧" in pages[0] and "⟦Installed⟧" in pages[1]
    assert "⟦Packages⟧" in pages[0]


def test_a_tr_user_reads_traffic_mcp_and_export_in_turkish(env, real_tr):
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    page = client.get("/traffic").text
    assert "<h2>Cihaz başına</h2>" in page and "Ağa giren" in page and "Per device" not in page
    page = client.get("/mcp-tokens").text
    assert "<h1>MCP istemcileri</h1>" in page and ">Anahtar üret<" in page and "Make token" not in page
    page = client.get("/export").text
    assert "Kapalı: [netflow] bölümü yok" in page and "<h2>Sistem logu</h2>" in page
    assert "Export flows" not in page and "Journal" not in page


def test_a_tr_user_reads_the_general_page_in_turkish(env, real_tr, monkeypatch):
    """general.html: the h1 (the menu's word, reused), the intro line, the table's three headers and
    its three "not set" cells, the three setting names, the two help lines of the form, the wizard
    button and its help line. The zone names come from one fixed list here; a keymap code and
    config.validate's own refusal (built around a config path) are the box's words."""
    client, csrf, stage, priv, _ = env
    _fixed_zones(monkeypatch)
    set_language(client, csrf, "tr")
    nothing_set, all_set, refused, viewer_page = _general_pages(client, csrf, stage)

    assert "<h1>Genel</h1>" in nothing_set and "<title>Genel · swirlgate</title>" in nothing_set
    for header in ("<th>Ayar</th>", "<th>Yapılandırmada</th>", "<th>Ne yapar</th>"):
        assert header in nothing_set
    assert nothing_set.count("ayarlanmadı — kutu kendi değerinde kalır") == 2
    assert "Ağdaki ve konsol başlığındaki ad" in nothing_set
    assert "her log satırı bu saate göre işler" in nothing_set
    assert "Kutunun kendi ekranındaki ve oturum açma istemindeki klavye dili" in nothing_set
    assert "<label>Makine adı" in nothing_set and "kutu kendi adında kalsın" in nothing_set
    assert "en çok 63 karakter" in nothing_set and "kurulduğu gibi kalsın" in nothing_set
    assert "Bulunduğunuz saat dilimi" in nothing_set
    assert "<code>layout:variant</code> olarak yazılır" in nothing_set and ">Kaydet<" in nothing_set
    assert ">Kurulum sihirbazını tekrar çalıştır<" in nothing_set
    assert "İlk oturum sihirbazı: bu kutunun adını, saatini ve klavye dilini" in nothing_set
    assert "Europe/Berlin" in all_set and "gw-renamed" in all_set and "de" in all_set
    assert "ayarlanmadı — kutu kendi değerinde kalır" not in all_set
    assert "system.hostname: lowercase letters, digits and" in refused   # config's own sentence
    assert "gw-renamed" in refused      # the form re-shows the staged value, not the refused one
    assert 'action="/general"' not in viewer_page and ">Kaydet<" not in viewer_page
    assert "ayarlanmadı — kutu kendi değerinde kalır" in viewer_page
    for english in ("<th>Setting</th>", "<th>What it does</th>", "not set — the box keeps its own",
                    "The layout at the box's own screen", "Run the setup wizard again",
                    "Other layouts work too", "first-login wizard", "In the config"):
        assert english not in nothing_set


def test_a_tr_user_reads_the_module_lock_in_turkish(env, real_tr, monkeypatch):
    client, csrf, stage, priv, _ = env
    _fixed_zones(monkeypatch)
    set_language(client, csrf, "tr")
    on_locked, on_open, off_locked, off_open = _module_lock_pages(client, csrf, stage)
    assert "bir sonraki yeniden başlatmaya kadar kilitli." in on_locked and "Kilit, ayar uygulanınca kapanır" in on_open
    assert "Ayarı kapatmak kilidi açmaz." in off_locked and "Şu an: kilitli değil.</strong>" in off_open
    for page in (on_locked, on_open, off_locked, off_open):
        assert "Kutu açıldıktan sonra çekirdek modüllerini kilitle" in page and "yeni türde bir cihaz" in page
        assert "Module lock" not in page and "Now:" not in page


def _unmarked_error_lines(body: str) -> str:
    """Take out of a page body the error paragraphs that carry no pseudo-locale marks: those
    sentences are not the page's own (a root helper's refusal, config.validate's message built
    around a config path), so the page prints them as they arrive.

    A sentence the page itself says goes through gettext and therefore carries the marks, so an
    unmarked paragraph is exactly the foreign one. Taking it out is what lets the allow-list hold
    only the box's real vocabulary — never a word the page says."""
    return re.sub(r"<p class=\"error\">(?:(?!⟦)[\s\S])*?</p>", " ", body)


def test_the_general_page_wraps_its_own_words(env, pseudo_tr, monkeypatch):
    """The pseudo-locale check over the body of the General page: the table with nothing set and with
    all three set, a refused save and the viewer's half. What may stay outside the marks is the
    box's own vocabulary — a host name and the fixed zone list; config.validate's own sentence is
    taken out as a foreign line, and a keymap code is two letters, never a word here."""
    client, csrf, stage, priv, _ = env
    _fixed_zones(monkeypatch)
    set_language(client, csrf, "tr")
    words = BOX_WORDS + " gw renamed Europe Berlin America New York"
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    pages = _general_pages(client, csrf, stage) + _module_lock_pages(client, csrf, stage)
    for part in pages:
        body = _unmarked_error_lines(part.split("<main>")[1].split("</main>")[0])
        assert _unmarked_words(body, allowed) == set(), body[:400]
    assert "⟦In the config⟧" in pages[0] and "⟦not set — the box keeps its own⟧" in pages[0]
    assert "⟦Run the setup wizard again⟧" in pages[0] and "⟦Save⟧" in pages[0]


def _updates_pages(client, csrf, stage, priv):
    """The Updates page in its shapes — a box with nothing at all (no package, no run of either
    kind, no reboot), one with a single pending update (the count sentence in its one form), one with
    two of them plus kept back / new / held and apt busy with its own reason, an upgrade running
    (its own start, and the second button's own title), an interrupted run, the two last runs with
    the audit's who, an auto run with nothing installed, one with nothing to do, one that failed with
    no reason, one whose outcome the page does not know, the reboot confirmation page, a refused
    check (the helper's own reason), a helper that is not reachable, and a viewer's half. The fake
    helper's status is put back afterwards."""
    from fastapi.testclient import TestClient
    from tests.web_util import PASSWORD, csrf_of
    up = dict(priv.up)
    texts = [client.get("/updates").text]                                    # nothing at all
    priv.up.update(pending=[{"name": "openssh-client", "from": "9.6p1-1", "to": "9.9p1-1",
                              "security": True}],
                   lists_age=60, security_count=1)
    texts.append(client.get("/updates").text)                                # one update, fresh lists
    priv.up.update(pending=[{"name": "example-tool", "from": "1.0", "to": "1.1",
                              "security": False},
                             {"name": "openssh-client", "from": "9.6p1-1", "to": "9.9p1-1",
                              "security": True}],
                   lists_age=3 * 86400, security_count=1, kept_back=["linux-image-amd64"],
                   new=["libnew-dep"], held=["firmware-bnx2"], reboot={"required": True,
                                                                        "packages": ["linux-image-amd64"]},
                   busy={"busy": True, "reasons": ["another process holds dpkg's lock"],
                         "active_units": []})
    texts.append(client.get("/updates").text)                                # two, busy, reboot wanted
    texts.append(client.post("/updates/reboot", data={"csrf": csrf}).text)    # the confirmation page
    texts.append(client.post("/updates/poweroff", data={"csrf": csrf}).text)  # the shutdown's
    priv.up.update(busy={"busy": False, "reasons": [], "active_units": []},
                   upgrade={"running": True, "started": 1763810000, "interrupted": None})
    texts.append(client.get("/updates?refresh=5").text)                      # a run in progress
    priv.up.update(upgrade={"running": True, "started": None, "interrupted": None}, lists_age=None)
    texts.append(client.get("/updates").text)                                # running, no start, no age
    priv.up.update(upgrade={"running": False, "started": 1763810000, "interrupted": 1763810000})
    texts.append(client.get("/updates").text)                                # an interrupted run
    priv.up.update(upgrade={"running": False, "started": None, "interrupted": None},
                   last_auto={"started": "2026-11-22 06:20:11+0300", "packages": ["openssh-client"],
                              "outcome": "ok", "error": None},
                   last_manual={"started": 1, "finished": 2, "outcome": "failed",
                                "packages": [], "reboot_required": False, "apt_exit": 1})
    client.post("/updates/run", data={"csrf": csrf})                         # the audit's "who"
    texts.append(client.get("/updates").text)                                # both last runs
    priv.up.update(last_auto={"started": "2026-11-22 06:20:11+0300", "packages": [],
                              "outcome": "ok", "error": None})
    texts.append(client.get("/updates").text)                                # an ok run with no names
    priv.up.update(last_auto={"started": "2026-11-22 06:20:11+0300", "packages": [],
                              "outcome": "nothing", "error": None})
    texts.append(client.get("/updates").text)                                # nothing to do
    priv.up.update(last_auto={"started": "2026-11-22 06:20:11+0300", "packages": [],
                              "outcome": "error", "error": None})
    texts.append(client.get("/updates").text)                                # failed, no reason
    priv.up.update(last_auto={"started": "2026-11-22 06:20:11+0300", "packages": [],
                              "outcome": "partly", "error": None},
                   last_manual=None, errors=["last_auto: the log could not be read"])
    texts.append(client.get("/updates").text)          # an outcome the page does not know, one status error
    priv.up_refresh = {"ok": False, "refused": "apt is busy: swirlgate-upgrade.service is running"}
    texts.append(client.post("/updates/refresh", data={"csrf": csrf}).text)  # the helper's own reason
    priv.up_refresh = {"ok": True}
    priv.up_fail = "the root helper is not reachable"
    texts.append(client.get("/updates").text)                                # the helper did not answer
    priv.up_fail = None
    client.post("/users", data={"csrf": csrf, "username": "ui", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "ui", "password": PASSWORD})
    other.post("/account/language", data={"csrf": csrf_of(other), "language": "tr"})
    priv.up.update(reboot={"required": True, "packages": []})
    texts.append(other.get("/updates").text)                                 # the viewer's half
    # the outcome of a manual run, in each of its shapes (swirlgate/updates.py read_record)
    base = {"started": 1795000000, "finished": 1795000042, "packages": [], "reboot_required": False,
            "apt_exit": 0, "legacy": False, "upgraded": [], "held": [], "kept_back": [], "refresh_ok": True,
            "refresh_error": "", "error": ""}
    priv.up.update(upgrade={"running": False, "started": None, "interrupted": None}, last_manual=None)
    for rec in (
        dict(base, outcome="held back", result="upgraded", held=["swirlgate"], kept_back=["libnew-dep"],
             upgraded=[{"name": "openssh-client", "from": "9.6p1-1", "to": "9.9p1-1"}, {"name": "libnew-dep",
                                                                                         "from": None, "to": "2.0"}]),
        dict(base, outcome="ok", result="upgraded", upgraded=[{"name": "openssh-client", "from": "9.6p1-1",
                                                                "to": "9.9p1-1"}],
             config_rewritten={"notes": ["a tab inside the text became a space"], "history": "20251101-100000.toml"}),
        dict(base, outcome="ok", result="nothing"),
        dict(base, outcome="held back", result="held", held=["swirlgate"]),
        dict(base, outcome="lists not refreshed", result="refresh_failed", refresh_ok=False,
             refresh_error="W: Failed to fetch http://repo.example.org/InRelease  Connection failed"),
        dict(base, outcome="failed: apt-get upgrade", result="failed", apt_exit=100, error="E: Unable to fetch"),
        dict(base, outcome="failed: apt-get upgrade", result="failed", apt_exit=100, error="E: dpkg",
             failed_packages=["crowdsec"], not_fetched=["vendor-x"], restarted=["crowdsec.service"],
             upgraded=[{"name": "libnew-dep", "from": None, "to": "2.0"}]),
        dict(base, outcome="ok", result="finished", legacy=True),
        dict(base, outcome="ok", result="upgraded", legacy=True,
             upgraded=[{"name": "openssh-client", "from": None, "to": None}]),
        dict(base, outcome="ok", result="upgraded", versions_known=False,
             upgraded=[{"name": "openssh-client", "from": None, "to": None}]),
    ):
        priv.up.update(last_manual=rec)
        texts.append(client.get("/updates").text)
    # a run that is going, the page not following it, and the pending list not asked for meanwhile
    priv.up.update(last_manual=None, pending_skipped=True,
                   upgrade={"running": True, "started": 1763810000, "interrupted": None})
    texts.append(client.get("/updates?refresh=0").text)
    priv.up.update(upgrade={"running": True, "started": None, "interrupted": None})
    texts.append(client.get("/updates?refresh=0").text)
    for age in (60, 3 * 86400):                                           # the skipped line's other two ages
        priv.up.update(lists_age=age)
        texts.append(client.get("/updates?refresh=0").text)
    priv.up.update(pending_skipped=False, upgrade={"running": False, "started": None, "interrupted": True})
    texts.append(client.get("/updates").text)                          # interrupted, no usable time
    # a package dpkg has not finished: the one-package and the several-packages sentence
    stuck = {"name": "crowdsec", "version": "1.8.3", "state": "half-configured"}
    priv.up.update(unfinished=[stuck], upgrade={"running": False, "started": None, "interrupted": None}, last_manual=None, errors=[])
    texts.append(client.get("/updates").text)
    priv.up.update(unfinished=[stuck, dict(stuck, name="adduser")])
    texts.append(client.get("/updates").text)
    priv.up.update(unfinished=[])
    priv.up.update(lists_age=0.0, lists_clock_behind=86400.0, pending_skipped=True,
                   upgrade={"running": True, "started": None, "interrupted": None})   # lists dated after the clock
    texts.append(client.get("/updates?refresh=0").text)
    priv.up.update(pending_skipped=False, upgrade={"running": False, "started": None, "interrupted": None})
    texts.append(client.get("/updates").text)
    priv.up.update(lists_clock_behind=None)
    failed = "Err:1 http://apt.example.org stable InRelease"       # a source failed: the incomplete lists, both shapes
    priv.up.update(lists_age=60.0, lists_failed=failed, pending=[{"name": "example-tool", "from": "1.0", "to": "1.1", "security": False}], pending_skipped=False)
    texts.append(client.get("/updates").text)
    priv.up.update(pending_skipped=True, upgrade={"running": True, "started": None, "interrupted": None})
    texts.append(client.get("/updates?refresh=0").text)
    priv.up.update(lists_failed="", pending_skipped=False, upgrade={"running": False, "started": None, "interrupted": None})
    priv.up = up
    return texts


def test_a_tr_user_reads_the_updates_page_in_turkish(env, real_tr):
    """updates.html: the h1 (the menu's word, reused), the count sentence in both of its English
    forms, the three shapes of the lists' age, the running / interrupted upgrade lines, the two
    buttons and their help line, the pending table's three headers and its security mark, the kept
    back / new / held lines, the two last-run headings and their four shapes, the reboot half and its
    confirmation page. Package names, versions, dates, an upgrade outcome and everything the root
    helper says (a busy reason, a refused check, an unreachable helper, a status error line) stay."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    empty, one, two, confirm, confirm_off, running, running2, interrupted, last_runs, ok_no_names, \
        nothing, failed, unknown, refused, helper_down, viewer_page, *runs = _updates_pages(client, csrf, stage, priv)
    r_mixed, r_up, r_nothing, r_held, r_refresh, r_failed, r_failed_names, r_finished, r_legacy, r_unknownver, r_still, r_still2, r_fresh, r_days, r_notime, r_stuck1, r_stuck2, r_behind1, r_behind2, r_incomplete, r_incomplete2 = runs
    assert "Kutunun saati paket listelerinin gerisinde, bu yüzden yaşları söylenemez" in r_behind1
    assert "kutunun saati paket listelerinin gerisinde." in r_behind2
    assert "en az 1 güncelleme bekliyor" in r_incomplete and "paket listeleri eksik, bir kaynak" in r_incomplete
    assert "Paket listeleri eksik: bir kaynak başarısız oldu (Err:1 http://apt.example.org" in r_incomplete2
    assert "Kutu şimdi kapatılsın mı?" in confirm_off and "Şimdi kapat" in confirm_off

    assert "<h1>Güncellemeler</h1>" in empty and "<title>Güncellemeler · swirlgate</title>" in empty
    assert "Bekleyen bir şey yok." in empty
    assert "Son otomatik çalışma" in empty and "Son elle yapılan çalışma" in empty
    assert "Bu konsoldan henüz elle bir yükseltme çalıştırılmadı." in empty
    assert "bekliyor" in empty and "güvenlik)" in empty
    assert "1 güncelleme bekliyor (1 güvenlik)" in one and "paket listeleri taze." in one
    assert "2 güncelleme bekliyor (1 güvenlik)" in two and "paket listeleri 3.0 günlük." in two
    assert "1 güncelleme bekliyor" not in two
    for header in ("<th>Paket</th>", "<th>Nereden</th>", "<th>Yeni sürüm</th>"):   # "From" is shared with OpenVPN (no msgctxt yet)
        assert header in two
    assert ">güvenlik</span>" in two and "<h2>Beklemede</h2>" in two
    assert "Geri bırakılanlar (apt bunlara dokunmak için bir şey kaldırmak zorunda kalırdı): linux-image-amd64" in two
    assert "Yükseltmenin kuracağı yeni paketler: libnew-dep" in two
    assert "Sizin beklettiğiniz (<code>apt-mark hold</code>): firmware-bnx2" in two
    assert "apt meşgul: başka bir süreç dpkg kilidini tutuyor. Bitene kadar ne kontrol ne kurulum yapılabilir." in two
    assert ">Şimdi kontrol et<" in two and ">Şimdi kur<" in two
    assert "Şimdi kur, tamamını kendi hizmetiyle" in two and "asla paket seçmez" in two
    assert "Yeniden başlatma gerekiyor — bu paketler bunu istedi: linux-image-amd64." in two
    assert ">Yeniden başlat…<" in two and "<h2>Yeniden başlat</h2>" in two
    assert "Kutu şimdi yeniden başlatılsın mı?" in confirm
    assert "Ağı yaklaşık bir dakika kapalı kalacak" in confirm
    assert ">Şimdi yeniden başlat<" in confirm and ">Vazgeç<" in confirm
    from swirlgate.web.app import fmt_ts
    assert f"Şu anda bir yükseltme çalışıyor (başlangıç {fmt_ts(1763810000)}). Bu sayfa yükseltmeyi izler" in running
    assert "zaten bir yükseltme çalışıyor" in running
    assert "izlemeyi bırak</a>" in running
    assert 'data-down="Konsol yükseltme için yeniden başlıyor. Bu sayfa kendiliğinden geri gelir."' in running
    assert "Şu anda bir yükseltme çalışıyor. Bu sayfa yükseltmeyi izler" in running2
    assert "paket listeleri bilinmiyor." in running2
    assert f"{fmt_ts(1763810000)} tarihinde başlayan bir yükseltme hiçbir kayıt bırakmadan bitti" in interrupted
    when = fmt_ts(1795000042)
    assert f"{when} — 2 paket yükseltildi" in r_mixed and f"{when} — 1 paket yükseltildi" in r_up
    assert "Sizin beklettiğiniz (<code>apt-mark hold</code>): swirlgate" in r_mixed
    assert "Geri bırakılanlar (apt bunlara dokunmak için bir şey kaldırmak zorunda kalırdı): libnew-dep" in r_mixed
    assert f"{when} — yapılacak bir şey yok: her şey güncel" in r_nothing
    assert f"{when} — tutuldu: hiçbir şey yükseltilmedi" in r_held
    assert f"{when} — hiçbir şey yükseltilmedi: paket listeleri yenilenemedi" in r_refresh
    assert "Paket listeleri yenilenemedi: W: Failed to fetch http://repo.example.org/InRelease" in r_refresh
    assert f"{when} — başarısız: apt-get upgrade" in r_failed and "E: Unable to fetch" in r_failed
    assert "dpkg şunların kurulumunu bitiremedi: crowdsec." in r_failed_names
    assert "İndirilemeyenler: vendor-x." in r_failed_names and "yeniden başlattığı eklenti servisleri: crowdsec.service" in r_failed_names
    assert "hatayla durdu, ancak şu paketler yükseltildi" in r_failed_names
    assert f"{when} — bitti; hiçbir paket kurulmadı" in r_finished
    assert "sürümleri bilinmiyor" in r_unknownver
    assert "başlangıç zamanı bilinmiyor" in r_notime
    assert "listelenmez.</b> Paket listelerinin yaşı bilinmiyor." in r_still2
    assert "listelenmez.</b> Paket listeleri taze." in r_fresh and "listelenmez.</b> Paket listeleri 3.0 günlük." in r_days
    assert "Bu sayfa onu izlemiyor: sonucu görmek için sayfayı yenileyin." in r_still
    assert "Bu sayfa onu izlemiyor" in r_still2 and "izlemeyi bırak" not in r_still
    assert "Bir yükseltme çalışırken bekleyen güncellemeler listelenmez." in r_still and "Bekleyen bir şey yok" not in r_still
    assert "Bu kaydı eski bir sürüm yazdı" in r_finished and "Bu kaydı eski bir sürüm yazdı" in r_legacy
    assert "<code>journalctl -u swirlgate-upgrade</code> komutuna" in interrupted
    assert "2026-11-22 06:20:11+0300 — openssh-client kuruldu" in last_runs
    assert "(başlatan: admin)" in last_runs and "failed" in last_runs
    assert "kuruldu" in ok_no_names and "yükseltmeler" in ok_no_names
    assert "yapılacak bir şey yok" in nothing
    assert "başarısız oldu" in failed
    assert ("dpkg şu paketlerin kurulumunu bitirmedi: crowdsec 1.8.3. Bunlar bitene kadar her güncelleme çalıştırması "
            "başarısız olur. Kutuda <code>sudo dpkg --configure -a</code> komutunu çalıştırın.") in r_stuck1
    assert "crowdsec 1.8.3, adduser 1.8.3." in r_stuck2 and "dpkg has not finished" not in r_stuck2
    assert r_stuck1.index("dpkg şu paketlerin") < r_stuck1.index("güncelleme bekliyor")
    assert "nasıl bittiği, bu sayfanın tanımadığı bir söz" in unknown
    assert "last_auto: the log could not be read" in unknown      # the status line, the helper's words
    assert "apt is busy: swirlgate-upgrade.service is running" in refused   # the helper's own reason
    assert "the root helper is not reachable" in helper_down and "<h1>Güncellemeler</h1>" in helper_down
    assert 'action="/updates/refresh"' not in viewer_page and ">Şimdi kur<" not in viewer_page
    assert "Yeniden başlatma gerekiyor." in viewer_page
    for english in ("<h1>Updates</h1>", "Nothing is pending.", "Last automatic run",
                    "No manual upgrade has run", "Check now", "Install now", "Package</th>",
                    "Kept back", "A reboot is needed", "Reboot this box now?", "No reboot pending.",
                    "package lists", "started by", "its end is not a word"):
        assert english not in two


def test_the_updates_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the Updates page in all the shapes _updates_pages builds. The
    allow-list holds only the box's real vocabulary: a package name, an upgrade record's own outcome
    word, the audit's actor, apt itself and the names inside the code spans the page quotes.
    Everything the root helper says — a busy reason, a refused check, an unreachable helper, a
    status error line — is taken out of the body as a foreign sentence rather than allowed word by
    word, so no English word this page itself says can hide in the list."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = (BOX_WORDS + " openssh client swirlgate tool linux image amd libnew dep"
             " firmware bnx2 apt mark hold journalctl unattended upgrades log admin"
             " failed partly lists not refreshed held back apt get upgrade unable fetch repo example org inrelease"
             " connection")
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    pages = _updates_pages(client, csrf, stage, priv)
    for part in pages:
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r"[\d][\w.~:+-]*", " ", body)            # a version, a date, a pid are not words
        body = _unmarked_error_lines(body)
        # the pseudo fixture's ngettext hands back the plural form unmarked, so the one count
        # sentence never carries marks: the tr test above is what checks it.
        body = re.sub(r"<b>(?:(?!⟦)[\s\S])*?</b>", " ", body)
        assert _unmarked_words(body, allowed) == set(), body[:400]
    joined = "".join(pages)
    assert "⟦Nothing is pending.⟧" in joined and "⟦Last manual run⟧" in joined
    assert "⟦Package⟧" in joined and "⟦security⟧" in joined and "⟦Reboot…⟧" in joined
    assert "⟦Cancel⟧" in joined and "⟦upgrades⟧" in joined and "⟦it failed⟧" in joined
    assert "⟦package lists fresh.⟧" in joined and "⟦package lists unknown.⟧" in joined


def _snapshots_pages(client, csrf, stage, priv):
    """The Snapshots page in its shapes — the reference read (a pre with its post, a single with
    no description, nothing left behind), the same list with nothing in it, the same list with two old
    roots (one with a size, one with the quotas off), a staged rollback (its banner and its help
    line), a finished one, a box whose layout is not the rollback's one (the helper's own reason), the
    rollback's own confirmation panel (with a rollback already staged), the drop panel, the page after
    a rollback asked for a post (the route's own sentence, built around a number), a helper that did
    not answer, and a viewer's half. The fake helper's status is put back afterwards."""
    from fastapi.testclient import TestClient
    from tests.web_util import PASSWORD, csrf_of
    snap = dict(priv.snap)
    rb = dict(snap["rollback"])
    texts = [client.get("/snapshots").text]                                # the list, nothing staged
    priv.snap["snapshots"] = []
    texts.append(client.get("/snapshots").text)                            # no snapshot at all
    priv.snap = dict(snap)
    rb.update(old_roots=[{"name": "@rootfs.before-3-20251121-123111", "size": 9126805504},
                         {"name": "@rootfs.before-4-20251121-130000", "size": None}])
    priv.snap["rollback"] = rb
    texts.append(client.get("/snapshots").text)                            # two old roots
    rb.update(staged={"number": 3, "snapshot_date": "2026-11-20 07:15:02", "description": "apt",
                      "old_root": "@rootfs.before-3-20251121-123111", "staged_at": 1795253471})
    texts.append(client.get("/snapshots").text)                            # a staged rollback
    texts.append(client.post("/snapshots/rollback/5", data={"csrf": csrf}).text)   # the panel + staged line
    rb.update(staged=None, old_roots=[], done={"number": 3, "snapshot_date": "2026-11-20 07:15:02",
                                 "description": "apt", "old_root": "@rootfs.before-3-20251121-123111",
                                 "rolled_back_at": 1795253471})
    texts.append(client.get("/snapshots").text)                            # a finished one
    texts.append(client.post("/snapshots/drop-old-root/@rootfs.before-3-20251121-123111",
                             data={"csrf": csrf}).text)                    # the drop panel
    rb.update(done=None, old_roots=[])
    priv.snap["rollback"] = dict(rb, layout_ok=False, reason="the root filesystem is ext4")
    texts.append(client.get("/snapshots").text)                            # no OS rollback here
    texts.append(client.post("/snapshots/rollback/4", data={"csrf": csrf}).text)   # a post, the route's line
    priv.snap = dict(snap, snapshots=[{"number": 3, "type": "pre", "pre_number": "",
                                        "date": "2026-11-20 07:15:02", "description": "apt",
                                        "cleanup": "number", "important": True}])
    texts.append(client.post("/snapshots/rollback/3", data={"csrf": csrf}).text)   # the panel, nothing staged
    priv.snap_fail = "the root helper is not reachable"
    texts.append(client.get("/snapshots").text)                            # the helper did not answer
    priv.snap_fail = None
    client.post("/users", data={"csrf": csrf, "username": "sn", "password": PASSWORD, "role": "viewer"})
    other = TestClient(client.app, base_url=str(client.base_url))
    other.post("/login", data={"username": "sn", "password": PASSWORD})
    other.post("/account/language", data={"csrf": csrf_of(other), "language": "tr"})
    texts.append(other.get("/snapshots").text)                             # the viewer's half
    priv.snap = snap
    return texts


def test_a_tr_user_reads_the_snapshots_page_in_turkish(env, real_tr):
    """snapshots.html: the h1, the staged-rollback banner and its help line, the finished-rollback
    line, the rollback panel (its heading with the number, its three what-goes-back paragraphs, the
    already-staged line, Stage it / Cancel), the drop panel, the list's heading and its help line with
    snapper's own limit, the table's three headers, its (important) mark and its button, the empty-list
    line, the old roots' heading, its help line, its two headers and its button, the two "nothing left
    behind" lines and the shell help line. A snapshot number, date, type and description, an old root's
    name and size, and everything the helper or the route says stay English."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    rows, empty_list, old_roots, staged, panel_staged, done, drop_panel, no_rollback, post_refused, \
        panel, helper_down, viewer_page = _snapshots_pages(client, csrf, stage, priv)

    assert "<h1>Snapshot'lar &amp; Geri yükleme</h1>" in rows
    assert "<title>Snapshot'lar · swirlgate</title>" in rows
    assert "<h2>Snapshot listesi</h2>" in rows
    assert "En yeni 10 çift saklanır" in rows
    for header in ("<th>Tarih</th>", "<th>Tür</th>", "<th>Açıklama</th>"):
        assert header in rows
    assert "(önemli)" in rows and ">Buraya geri yükle…<" in rows
    assert "Bir geri yükleme geride bir şey bırakmadı." in rows
    assert "Henüz snapshot yok. Bir sonraki apt çalışmasıyla başlarlar." in empty_list
    assert "Kontenjanlar kapalı" not in rows and "(kontenjanlar kapalı)" in old_roots
    assert "<h2>Eski root dizinleri</h2>" in old_roots and "<th>Yalnız tuttuğu alan</th>" in old_roots
    assert "8.5 GiB" in old_roots or "9126805504" in old_roots
    assert ">Eski root'u sil…<" in old_roots
    assert "Her geri yükleme, değiştirdiği sistemi, siz silene kadar kendi adı altında saklar" in old_roots
    assert "Snapshot 3 için geri yükleme hazırlandı." in staged
    assert "Bir sonraki açılış onunla olur; o zamana kadar vazgeçilebilir." in staged
    assert ">Vazgeç<" in staged and ">Hazırla<" not in staged   # the banner's Cancel it
    assert "Vazgeçmek, bu kutunun kendi root dizinini" in staged
    assert "Bu kutu snapshot 3 (2026-11-20 07:15:02) sürümüne geri yüklendi ve şu anda onu çalıştırıyor." in done
    assert "Geriye bir şey kalmadı — eski root zaten silinmişti." in done
    assert "<h2>Sistem snapshot 5 sürümüne geri yüklensin mi?</h2>" in panel_staged
    assert "tek bir snapshot" in panel_staged and "Geri dönen:" in panel_staged
    assert "Dönmeyen:" in panel_staged and "Onaylanmış daha yeni yapılandırmalar" in panel_staged
    assert "bunu bitirmek için" in panel_staged and ">Hazırla<" in panel_staged and ">Vazgeç<" in panel_staged
    assert "Snapshot 3 için bir geri yükleme zaten hazırlandı — önce ona yeniden başlayın" in panel_staged
    assert "<h2>Eski root @rootfs.before-3-20251121-123111 silinsin mi?</h2>" in drop_panel
    assert ">Sil<" in drop_panel and "Bu, son geri yüklemenin değiştirdiği sistemdir" in drop_panel
    assert "Bu kutuda işletim sistemi geri yükleme yok: the root filesystem is ext4." in no_rollback
    assert "swirlgate'in ISO'sundan yapılan bir kurulum" in no_rollback
    assert "Durum → Sağlık</a>" in no_rollback
    assert "is not a snapshot this box can roll back to" in post_refused   # the route's own line
    assert "açıklama yok" in panel_staged and "tek bir snapshot" in panel_staged
    assert "bir apt çalışmasından önce" in panel and "açıklama yok" not in panel
    assert "the root helper is not reachable" in helper_down
    assert "<h1>Snapshot'lar &amp; Geri yükleme</h1>" in helper_down
    assert ">Buraya geri yükle…<" not in viewer_page and "Snapshot listesi" in viewer_page
    for english in ("<h2>Snapshot list</h2>", "The old roots", "Nothing left behind",
                    "No snapshots yet", "Roll back to here", "Stage it", "Delete it",
                    "What goes back", "Description</th>", "Alone it holds", "Cancel it"):
        assert english not in rows


def test_the_snapshots_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the Snapshots page in its twelve shapes. The
    allow-list holds only the box's real vocabulary: a snapshot's own type word (pre, post, single),
    its description, an old root's name, snapper's setting names and the commands the page quotes.
    The helper's own lines and the route's own refusal are taken out of the body as foreign
    sentences instead of being allowed word by word."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = BOX_WORDS + " pre post single apt"
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    pages = _snapshots_pages(client, csrf, stage, priv)
    for part in pages:
        body = part.split("<main>")[1].split("</main>")[0]
        body = body.replace("&amp;", " ")                      # the h1's ampersand is not a word
        body = re.sub(r"\d[\w.~:+-]*", " ", body)              # a number, a date, a size are not words
        body = re.sub(r"@rootfs[\w.-]*", " ", body)            # an old root's name is not words
        body = _unmarked_error_lines(body)
        assert _unmarked_words(body, allowed) == set(), body[:400]
    joined = "".join(pages)
    assert "⟦Snapshot list⟧" in joined and "⟦The old roots⟧" in joined
    assert "⟦Roll back to here…⟧" in joined and "⟦(important)⟧" in joined
    assert "⟦Stage it⟧" in joined and "⟦Delete it⟧" in joined and "⟦no description⟧" in joined
    assert "⟦No snapshots yet. They start with the next apt run.⟧" in joined


def test_the_certificate_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the Certificate page in its shapes. What may stay outside the
    marks is the box's own vocabulary: the mode names, a provider's name, an issuer, a host name, a path,
    the helper's and certbot's own lines (taken out as foreign sentences) and the command the page quotes."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = BOX_WORDS + " acme file self signed fw example net swirlgate certbot python3 dns cloudflare apt install issued renewed deployed current"
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    pages = _certificate_pages(client, csrf, stage, priv)
    for part in pages:
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r"<code>[^<]*</code>", " ", body)            # an issuer, a name, a path, certbot's own line
        body = _unmarked_error_lines(body)
        assert _unmarked_words(body, allowed) == set(), body[:600]
    joined = "".join(pages)
    assert "⟦Renew now⟧" in joined and "⟦In use now⟧" in joined and "⟦Valid until⟧" in joined
    assert "⟦the token is stored on this box⟧" in joined and "⟦type the token⟧" in joined


def test_the_dynamic_dns_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the Dynamic DNS page in its shapes. What may stay outside the marks is the
    box's own vocabulary: host names, addresses, the provider's name, the updater's and the provider's own lines."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    words = BOX_WORDS + " example org home api token cloudflare updated unchanged etc swirlgate ddns secret"
    allowed = PRODUCT_NAMES | UNITS | set(re.split(r"[^A-Za-z0-9]+", words))
    pages = _ddns_pages(client, csrf, stage, priv)
    for part in pages:
        body = part.split("<main>")[1].split("</main>")[0]
        body = re.sub(r"<code>[^<]*</code>", " ", body)
        body = _unmarked_error_lines(body)
        assert _unmarked_words(body, allowed) == set(), body[:600]
    joined = "".join(pages)
    assert "⟦Update now⟧" in joined and "⟦Uplink address now⟧" in joined and "⟦the token is stored on this box⟧" in joined


def test_a_tr_user_reads_the_dynamic_dns_page_in_turkish(env, real_tr):
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    page = client.get("/ddns").text
    assert "<h1>Dinamik DNS</h1>" in page and "Uygulanan" in page and ">Kaydet<" in page
    assert "Updated" not in page and ">Update now<" not in page and ">Save<" not in page
    stored = client.post("/ddns/token", data={"csrf": csrf, "token": "abcdefghij123"}).text
    assert "belirteç bu kutuda saklandı" in stored and "abcdefghij123" not in stored


def test_a_tr_user_reads_the_certificate_page_in_turkish(env, real_tr):
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    page = client.get("/certificate").text
    assert "<h1>Sertifika</h1>" in page and "Şu an kullanılan" in page and "Geçerlilik sonu" in page
    assert ">Şimdi yenile<" in page and ">Belirteci tanımla<" in page and "DNS API belirteci" in page
    assert "Kurulumda üretilen kendinden imzalı sertifika" in page
    assert "In use now" not in page and ">Renew now<" not in page
    stored = client.post("/certificate/token", data={"csrf": csrf, "token": "abcdefghij123"}).text
    assert "belirteç bu kutuda saklandı" in stored and "abcdefghij123" not in stored
    renewed = client.post("/certificate/renew", data={"csrf": csrf}).text
    assert "oturumunuz açık kalır" in renewed


def test_every_sentence_a_template_asks_for_is_in_the_tr_catalog():
    """The other direction of the used-msgid check: a `{% trans %}` body or a literal `gettext()` in a
    template that has no entry in the tr catalog shows in English to a Turkish user. The two signed-out
    pages ask for the product's own name, which stays."""
    import jinja2
    from jinja2.ext import extract_from_ast, i18n
    env = jinja2.Environment(extensions=[i18n])
    have = {k for k in _tr_entries() if k}
    missing = []
    for path in sorted((ROOT / "swirlgate" / "web" / "templates").glob("*.html")):
        for line, _, message in extract_from_ast(env.parse(path.read_text(encoding="utf-8"))):
            asked = message[0] if isinstance(message, tuple) else message
            if asked is not None and asked not in have and asked != "Swirlgate":
                missing.append((path.name, line, asked[:80]))
    assert missing == []


# --- the UPnP page ---------------------------------------------------------------------------------

def _upnp_pages(client, csrf, stage, priv):
    """The UPnP page in its shapes: the reference box with no [upnp] (the off line), with it on and one mapping open (the
    list, the Remove button), with it on and the engine down, and with it on and the helper not answering."""
    texts = [client.get("/upnp").text]
    staged = stage.text()
    stage.write_text(staged + '\n[upnp]\nnetworks = ["iot"]\n')
    priv.upnp = {"running": True, "mappings": [{"proto": "udp", "external": 27015, "address": "192.0.2.10",
                                                 "internal": 27015, "left": 3725, "description": "console"}]}
    texts.append(client.get("/upnp").text)
    priv.upnp = {"running": True, "mappings": []}
    texts.append(client.get("/upnp").text)
    priv.upnp = {"running": False, "mappings": []}
    texts.append(client.get("/upnp").text)
    priv.upnp = None                                         # the helper answers with an error
    texts.append(client.get("/upnp").text)
    priv.upnp = {"running": True, "mappings": []}
    stage.write_text('[system]\nhostname = "gw-test"\n')
    texts.append(client.get("/upnp").text)                   # no inside network with an address
    stage.write_text(staged)
    return texts


def test_a_tr_user_reads_the_upnp_page_in_turkish(env, real_tr):
    """upnp.html: the heading, the warning, the form's legends and labels, the help line, and the list's headings and
    lines. UPnP, NAT-PMP, PCP, tcp, udp, a network's name with its device and address, and a mapping's device,
    ports and description are the box's own words or text a device sent."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    page = client.get("/upnp").text
    assert "<h1>UPnP ve port eşleme</h1>" in page and "<title>UPnP · swirlgate</title>" in page
    assert "Kapalı: hiçbir cihaz port açamaz." in page
    assert "Bu ağlardaki cihazlar isteyebilir" in page and "Bir cihazın isteyebileceği dış portlar" in page
    assert "apt install" not in page and ">Kaydet<" in page
    for english in ("UPnP and port mapping", "Off: no device", "Devices on these networks", "External ports a device"):
        assert english not in page
    stage.write_text(stage.text() + '\n[upnp]\nnetworks = ["iot"]\n')
    priv.upnp = {"running": True, "mappings": [{"proto": "udp", "external": 27015, "address": "192.0.2.10",
                                                 "internal": 27015, "left": 3725, "description": "console"}]}
    page = client.get("/upnp").text
    assert "<strong>iot</strong> için açık." in page and "Açık eşlemeler" in page
    assert "<th>Kalan süre</th>" in page and ">Kaldır<" in page
    priv.upnp = {"running": True, "mappings": []}
    assert "Hiçbir cihaz port istemedi." in client.get("/upnp").text
    priv.upnp = {"running": False, "mappings": []}
    assert "Motor çalışmıyor" in client.get("/upnp").text


def test_a_tr_viewer_reads_the_upnp_page_in_turkish(viewer, real_tr):
    client, csrf, stage, *_ = viewer
    set_language(client, csrf, "tr")
    page = client.get("/upnp").text
    assert "Bunu yalnızca bir yönetici değiştirebilir." in page
    assert 'name="networks"' not in page and ">Kaydet<" not in page


def test_the_upnp_page_wraps_its_own_words(env, pseudo_tr):
    """The pseudo-locale check over the body of the UPnP page, in every shape _upnp_pages builds."""
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    allowed = (PRODUCT_NAMES | UNITS | {"upnp", "nat", "pmp", "pcp", "tcp", "udp", "apt", "miniupnpd", "nftables",
                                        "apply", "console", "pcp", "igd"}
               | set(re.split(r"[^A-Za-z0-9]+", BOX_WORDS)))
    pages = _upnp_pages(client, csrf, stage, priv)
    for text in pages:
        body = text.split("<main>")[1].split("</main>")[0]
        left = _unmarked_words(body, {w.lower() for w in allowed} | PRODUCT_NAMES | {"UPnP", "NAT", "PMP", "PCP"})
        assert left == set(), left
    joined = "".join(pages)
    assert "⟦UPnP and port mapping⟧" in joined and "⟦Remove⟧" in joined and "⟦Open mappings⟧" in joined


def test_a_tr_user_reads_the_expected_flows_in_turkish(env, real_tr):
    client, csrf, *_ = env
    set_language(client, csrf, "tr")
    *refused, listed = _expected_flow_pages(client, csrf)
    for page, words in zip(refused, ("bir kaynak yazın", "1 ile 65535 arasında", "tek bir kaynak", "böyle bir giriş artık yok")):
        assert words in page
    assert "<h2>Beklenen trafik</h2>" in listed and "en çok uyarıyı bu giriş gizler" in listed
    assert "sayfasında uygulanınca aktif olur" in listed and "her hedef" in listed and "her port" in listed
    for english in ("Expected traffic", "hides the most", "every destination", "every port", "Source:", "Destination:"):
        assert english not in listed
