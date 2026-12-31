#!/usr/bin/env python3
"""Console pictures from the dev console (tools/devserver.py), with traffic on every link.

An idle box's Status page draws flat lines. This runs the demo console in-process,
fills the sampler's window with ten minutes of made-up traffic before the first picture, and keeps
the same traffic going while the pictures are taken. Two sets, light and dark each:

  docs/images/console/NAME.png         1280x860, the pictures the docs and the landing page show
  website/console/shots/ID.webp + pages.json  full-page pictures of every console page the top bar
                                         and its sub-bars reach, with where each nav link sits, for
                                         /console/; hover/KEY.webp is each link as it looks hovered

  .venv/bin/pip install playwright pillow    (Chromium: python -m playwright install chromium-headless-shell)
  .venv/bin/python tools/website-shots.py [--docs] [--ui]   (both when neither is given)

countries.png is taken here too (the demo blocks three countries); tools/screenshots.py, which
runs against a real console, leaves it out (a real console blocks none).
"""
from __future__ import annotations

import argparse
import io
import os
import json
import math
import random
import shutil
import sys
import threading
import time
from pathlib import Path

# Pictures go public: times in them read UTC, never the clock of the machine that took them.
os.environ["TZ"] = "UTC"
time.tzset()

sys.path.insert(0, str(Path(__file__).resolve().parent))
import devserver as dev  # noqa: E402
from swirlgate import config, sysinfo  # noqa: E402

# The version the pictures show (the footer, the brain's agent): pyproject.toml's, not whatever an older install in
# the venv says; SHOTS_VERSION=0.0.60 for pictures of a release not bumped yet.
import tomllib  # noqa: E402
import swirlgate.web.app as _webapp  # noqa: E402
VERSION = os.environ.get("SHOTS_VERSION") or tomllib.loads((dev.ROOT / "pyproject.toml").read_text())["project"]["version"]
_webapp.__version__ = dev.__version__ = VERSION

ROOT = dev.ROOT
DOCS_OUT = ROOT / "docs/images/console"
UI_OUT = ROOT / "website/console/shots"
DOCS_PAGES = dev.DOCS_PAGES
# pictures the demo can take and a real console cannot (tools/screenshots.py leaves them out)
DEMO_ONLY = {"countries": "/firewall/countries"}
# pictures of a part further down a page: name -> (path, the heading scrolled to the top)
SCROLLED = {"brain-reports": ("/brain/reports", "h1:text-is('Reports')")}
PORT = 8765
INTERVAL = 5.0
KEEP = 120

# Mbit/s (rx, tx) seen on each device, before the wave. The WAN carries roughly what the inside
# networks pull; the server network uploads; IoT is a trickle.
PROFILE = {"wan": (180.0, 34.0), "iot": (1.5, 4.0), "home": (22.0, 150.0), "srv": (40.0, 18.0),
           "guestv": (0.8, 6.0)}


def profile(name: str, devices: dict[str, str]) -> tuple[float, float]:
    net = devices.get(name, name)
    return PROFILE.get(net, (3.0, 1.5))


class TrafficSampler(sysinfo.Sampler):
    """Moves every counter by a smooth, per-link rate instead of DemoSampler's dice."""

    def __init__(self, root: Path, devices: dict[str, str]):
        super().__init__(root, interval=INTERVAL, keep=KEEP)
        self.devices = devices
        self.phase = {}

    def advance(self, t: float, seconds: float) -> None:
        for d in (dev.SYSROOT / "sys/class/net").iterdir():
            if (d / "carrier").is_file() and (d / "carrier").read_text().strip() == "0":
                continue                   # no cable, no traffic
            rx, tx = profile(d.name, self.devices)
            ph = self.phase.setdefault(d.name, random.uniform(0, 2 * math.pi))
            for stat, mbit in (("rx_bytes", rx), ("tx_bytes", tx)):
                wave = 1 + 0.45 * math.sin(t / 70 + ph) + 0.25 * math.sin(t / 17 + 2 * ph)
                wave *= random.uniform(0.8, 1.2)
                p = d / "statistics" / stat
                if p.is_file():
                    p.write_text(str(int(p.read_text()) + int(max(0.05, wave) * mbit * 1e6 / 8 * seconds)) + "\n")
        p = dev.SYSROOT / "proc/stat"
        fields = p.read_text().split()[1:]
        fields[0] = str(int(fields[0]) + random.randrange(5, 25))
        fields[3] = str(int(fields[3]) + random.randrange(60, 90))
        p.write_text("cpu  " + " ".join(fields) + "\n")

    def backfill(self) -> None:
        now = time.monotonic()
        for i in range(KEEP):
            t = now - (KEEP - i) * INTERVAL
            self.advance(t, INTERVAL)
            super().sample(t)

    def sample(self, now: float) -> None:
        last = self.snapshot()[-1].t if self.snapshot() else now - INTERVAL
        self.advance(now, max(0.5, now - last))
        dev.touch_brain()
        super().sample(now)


STAGE = None          # the demo console's Staging (serve)


def prepare(path: str) -> None:
    """The Changes page is taken with an edit staged (a new static lease, a slower SQM download), so it
    shows a diff; every other page is taken with nothing staged, so no "unapplied" badge or banner."""
    if path != "/changes":
        STAGE.discard()
        return
    cfg = STAGE.load()[0]
    if not any(h.name == "printer" for h in cfg.hosts):
        cfg.hosts.append(config.Host(name="printer", mac="02:00:00:00:40:30", ip="192.168.4.30"))
    if cfg.sqm is not None:
        cfg.sqm.download = 900
    STAGE.save(cfg)


def serve() -> None:
    # Its own state directory: `make dev`'s .dev/ (and the edits kept there) is left alone.
    dev.use_dir(ROOT / ".dev-shots")
    shutil.rmtree(dev.DEV, ignore_errors=True)
    dev.RUNNING.parent.mkdir(parents=True, exist_ok=True)
    # the box's name is in every picture's top bar: no "-dev" there
    dev.RUNNING.write_text(dev.DEMO_CONFIG.read_text().replace('hostname = "swirlgate-dev"', 'hostname = "gateway"'))
    cfg, errors = config.loads(dev.RUNNING.read_text())
    if errors:
        sys.exit(f"demo config does not validate: {errors}")
    dev.seed_all(cfg, dev.RUNNING.read_text())
    conn = dev.db.connect(dev.CONSOLE)     # set up already: no "finish the wizard" banner
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, '1')", (dev.db.WELCOME_DONE,))
    conn.commit()
    conn.close()
    devices = {p: n.name for n in cfg.networks for p in n.ports}
    devices.update({n.device: n.name for n in cfg.networks})
    sampler = TrafficSampler(dev.SYSROOT, devices)
    sampler.backfill()
    global STAGE
    stage = STAGE = dev.Staging(dev.CONSOLE, running=dev.RUNNING, priv=dev.DemoPriv(cfg))
    app = dev.create_app(dev.CONSOLE, stage, sys_root=dev.SYSROOT, sampler=sampler)
    sampler.start()
    import uvicorn
    threading.Thread(target=uvicorn.run, args=(app,),
                     kwargs={"host": "127.0.0.1", "port": PORT, "log_level": "warning"},
                     daemon=True).start()
    import urllib.request
    for _ in range(100):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{PORT}/login")
            return
        except OSError:
            time.sleep(0.2)
    sys.exit("dev console did not come up")


def page_id(path: str) -> str:
    return "status" if path == "/" else path.strip("/").replace("/", "-")


NAV_JS = """() => [...document.querySelectorAll('header nav a, nav.subnav a, nav.tabs a')]
  .map((a, i) => (a.dataset.shotIndex = i, a))
  .filter(a => a.getAttribute('href') && a.getAttribute('href').startsWith('/')
               && !a.getAttribute('href').startsWith('/docs'))
  .map(a => { const r = a.getBoundingClientRect();
              return {href: a.getAttribute('href'), x: r.x + scrollX, y: r.y + scrollY, w: r.width, h: r.height,
                      label: a.textContent.trim(), sub: !!a.closest('nav.subnav'), tab: !!a.closest('nav.tabs'),
                      active: a.classList.contains('active'), i: +a.dataset.shotIndex}; })"""


TOUR_SCALE = 2


def hover_key(link: dict) -> str:
    return ("tab-" if link["tab"] else "sub-" if link["sub"] else "top-") + (page_id(link["href"].split("#")[0]))


def login(pg, base: str) -> None:
    pg.goto(base + "/login")
    pg.fill("input[name=username]", dev.ADMIN)
    pg.fill("input[name=password]", dev.PASSWORD)
    pg.click("form button")
    pg.wait_for_load_state("networkidle")


def shoot(docs: bool, ui: bool) -> None:
    from PIL import Image
    from playwright.sync_api import sync_playwright
    base = f"http://127.0.0.1:{PORT}"
    pages: dict[str, dict] = {}
    hovered: dict[str, set] = {"light": set(), "dark": set()}
    with sync_playwright() as p:
        b = p.chromium.launch()
        for scheme, suffix in (("light", ""), ("dark", "-dark")):
            ctx = b.new_context(viewport={"width": 1280, "height": 860}, color_scheme=scheme,
                                timezone_id="UTC")
            pg = ctx.new_page()
            login(pg, base)
            if docs:
                for name, path in (DOCS_PAGES | DEMO_ONLY).items():
                    prepare(path)
                    pg.goto(base + path)
                    pg.wait_for_load_state("networkidle")
                    if name in dev.DOCS_SCROLL:
                        pg.locator(dev.DOCS_SCROLL[name]).first.evaluate(
                            "e => window.scrollTo(0, e.getBoundingClientRect().top + scrollY - 84)")
                        pg.wait_for_timeout(150)
                    pg.screenshot(path=str(DOCS_OUT / f"{name}{suffix}.png"))
                    print(scheme, "docs", name)
                for name, (path, heading) in SCROLLED.items():
                    prepare(path)
                    pg.goto(base + path)
                    pg.wait_for_load_state("networkidle")
                    pg.locator(heading).first.evaluate(
                        "e => window.scrollTo(0, e.getBoundingClientRect().top + scrollY - 84)")
                    pg.wait_for_timeout(150)
                    pg.screenshot(path=str(DOCS_OUT / f"{name}{suffix}.png"))
                    print(scheme, "docs", name)
            if ui:
                # The tour's pictures have TOUR_SCALE pixels for each of the page's: the tour shows them as wide as
                # the reader's window allows, and on a dense screen a picture of one pixel each has soft letters.
                ctx.close()
                ctx = b.new_context(viewport={"width": 1280, "height": 860}, color_scheme=scheme,
                                    timezone_id="UTC", device_scale_factor=TOUR_SCALE)
                pg = ctx.new_page()
                login(pg, base)
                # Breadth-first over the top bar and every sub-bar and tab strip it reaches.
                queue, seen = ["/"], {"/"}
                while queue:
                    path = queue.pop(0)
                    prepare(path)
                    r = pg.goto(base + path)
                    pg.wait_for_load_state("networkidle")
                    if r is None or r.status != 200 or not pg.url.startswith(base + path.split("?")[0]):
                        print(scheme, "skip", path, r.status if r else None)
                        continue
                    links = pg.evaluate(NAV_JS)
                    for link in links:
                        href = link["href"].split("#")[0]
                        if href not in seen:
                            seen.add(href)
                            queue.append(href)
                    pid = page_id(path)
                    # Each link as it looks under the mouse, once per link and theme: the page shows
                    # it over the picture on hover. An active link looks the same hovered.
                    for link in links:
                        if link["active"]:
                            continue
                        key = hover_key(link)
                        if key in hovered[scheme]:
                            continue
                        el = pg.locator("header nav a, nav.subnav a, nav.tabs a").nth(link["i"])
                        el.hover()
                        pg.wait_for_timeout(150)
                        crop = Image.open(io.BytesIO(el.screenshot()))
                        crop.save(UI_OUT / "hover" / f"{key}{suffix}.webp", "WEBP", quality=90, method=6)
                        hovered[scheme].add(key)
                    pg.mouse.move(0, 700)
                    pg.wait_for_timeout(150)
                    png = pg.screenshot(full_page=True)
                    img = Image.open(io.BytesIO(png))
                    img.save(UI_OUT / f"{pid}{suffix}.webp", "WEBP", quality=82, method=6)
                    title = pg.locator("h1").first.inner_text() if pg.locator("h1").count() else pid
                    entry = pages.setdefault(pid, {"path": path, "title": title.strip(),
                                                   "w": img.width // TOUR_SCALE, "h": {}, "links": None})
                    entry["h"][scheme] = img.height // TOUR_SCALE      # the page's own size: the links are in it
                    if entry["links"] is None:
                        entry["links"] = links
                    print(scheme, "ui", pid, img.size)
            ctx.close()
        b.close()
    if ui:
        known = {v["path"]: k for k, v in pages.items()}
        for entry in pages.values():
            entry["links"] = [dict(l, to=known[l["href"].split("#")[0]],
                                   hover=None if l["active"] else hover_key(l))
                              for l in entry["links"] if l["href"].split("#")[0] in known]
        (UI_OUT / "pages.json").write_text(json.dumps(pages, indent=1) + "\n")
        print(f"{len(pages)} pages → {UI_OUT}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--docs", action="store_true")
    ap.add_argument("--ui", action="store_true")
    a = ap.parse_args()
    docs, ui = (a.docs, a.ui) if (a.docs or a.ui) else (True, True)
    DOCS_OUT.mkdir(parents=True, exist_ok=True)
    if ui:
        shutil.rmtree(UI_OUT, ignore_errors=True)
        (UI_OUT / "hover").mkdir(parents=True)
    serve()
    shoot(docs, ui)
    return 0


if __name__ == "__main__":
    sys.exit(main())
