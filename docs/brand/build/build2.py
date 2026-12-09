"""Swirlgate logo v2: the shield filled with a double Archimedean spiral (S-shaped centre).

Grooves are cut with a mask, so they show whatever is behind the logo (works on any background).
Reuses text outlining from build.py (v1). Writes SVGs + preview.png to ./out2.
"""
import math, pathlib, sys
HERE = pathlib.Path(__file__).parent
src = (HERE / "build.py").read_text().split("files = {")[0]
ns = {"__file__": str(HERE / "build.py")}; exec(src, ns)
text_path, width, svg, SHIELD = ns["text_path"], ns["width"], ns["svg"], ns["SHIELD"]
CORAL, TEAL, NAVY, WHITE, INK = ns["CORAL"], ns["TEAL"], ns["NAVY"], ns["WHITE"], ns["INK"]
OUT = HERE / "out2"; OUT.mkdir(exist_ok=True)

CX, CY = 60, 70
def spiral(gap, rmax=72, step=0.03):
    """r = a*t for t in [-T, T]; arm 2 is arm 1 turned by pi, so the two meet in an S at the centre."""
    a = gap / math.pi                    # two interleaved arms -> line spacing = pi*a
    T = rmax / a; pts = []; t = -T
    while t <= T:
        r = a * t; u = abs(t)
        pts.append((CX + r * math.cos(u), CY + r * math.sin(u))); t += step
    return "M" + " L".join(f"{x:.2f} {y:.2f}" for x, y in pts)

def mark(uid, gap, groove, fill=CORAL, border=TEAL, bw=7):
    return (f'<defs><mask id="k{uid}" maskUnits="userSpaceOnUse" x="0" y="0" width="120" height="140">'
            f'<path d="{SHIELD}" fill="#fff"/>'
            f'<path d="{spiral(gap)}" fill="none" stroke="#000" stroke-width="{groove}" stroke-linecap="round"/></mask></defs>'
            f'<path d="{SHIELD}" fill="{fill}" mask="url(#k{uid})"/>'
            f'<path d="{SHIELD}" fill="none" stroke="{border}" stroke-width="{bw}" stroke-linejoin="round"/>')

FULL = dict(gap=13.0, groove=4.5, bw=9)   # every size: the mark-small proportions
SMALL = dict(gap=13.0, groove=4.5, bw=9)  # favicons, 16-48 px

def words(first, x0, base, size):
    """The lettering "SwirlGate", outlined, baseline at base. No tagline: the logos carry the mark and the name only."""
    w1 = width("Swirl", 700, size)
    d1, _ = text_path("Swirl", 700, size, x0, base); d2, _ = text_path("Gate", 700, size, x0 + w1, base)
    return f'<path d="{d1}" fill="{first}"/><path d="{d2}" fill="{CORAL}"/>'

def stacked(uid, bg, first):
    # mark top 54 (outline from y 49+14), lettering baseline 386: equal margins above the mark and below the lettering
    W, H = 900, 450; cx = W / 2; size = 96
    x0 = cx - (width("Swirl", 700, size) + width("Gate", 700, size)) / 2
    body = (f'<g transform="translate({cx-60*1.6} 54) scale(1.6)">{mark(uid, **FULL)}</g>'
            + words(first, x0, 386, size))
    return svg(W, H, body, bg)

def horizontal(uid, bg, first, tight=False):
    body = (f'<g transform="translate(25 20) scale(1.07)">{mark(uid, **FULL)}</g>'
            + words(first, 170, 120, 72))  # cap height centre on the shield centre (y 95)
    if not tight:
        return svg(760, 190, body, bg)
    # the canvas hugs the drawing with the same margin on every side, so centring the file centres the logo:
    # the shield's outline runs from x 35 to 144 and y 26 to 164, the lettering ends at 170 + its width
    m = 14; x0, y0 = 35 - m, 26 - m
    right = 170 + width("Swirl", 700, 72) + width("Gate", 700, 72)
    return svg(round(right + m - x0), 164 + m - y0, f'<g transform="translate({-x0} {-y0})">{body}</g>', bg)

def wordmark(bg, first):
    """The lettering alone: "SwirlGate", no mark."""
    size = 72; pad = 25
    W = round(pad * 2 + width("Swirl", 700, size) + width("Gate", 700, size))
    return svg(W, 150, words(first, pad, 100, size), bg)

files = {
    "swirlgate-wordmark-dark.svg": wordmark(NAVY, WHITE),
    "swirlgate-wordmark-light.svg": wordmark(WHITE, INK),
    "swirlgate-mark.svg": svg(120, 140, mark("m", **FULL)),
    "swirlgate-mark-small.svg": svg(120, 140, mark("s", **SMALL)),
    "swirlgate-mark-mono.svg": svg(120, 140, mark("mo", fill="currentColor", border="currentColor", **FULL)),
    "swirlgate-logo-dark.svg": stacked("d", NAVY, WHITE),
    "swirlgate-logo-light.svg": stacked("l", WHITE, INK),
    "swirlgate-horizontal-dark.svg": horizontal("hd", NAVY, WHITE),
    "swirlgate-horizontal-light.svg": horizontal("hl", WHITE, INK),
    # the same two without the background rectangle and with an even margin, for a page that has its own
    # background (a README header)
    "swirlgate-horizontal-dark-transparent.svg": horizontal("hdt", None, WHITE, tight=True),
    "swirlgate-horizontal-light-transparent.svg": horizontal("hlt", None, INK, tight=True),
}
for n, c in files.items():
    (OUT / n).write_text(c)
PNGS = [n for n in files if n not in ("swirlgate-mark-small.svg", "swirlgate-mark-mono.svg")]

# --- preview sheet ---
def inline(name, px, uid):
    s = (OUT / name).read_text().replace('id="k', f'id="k{uid}').replace('url(#k', f'url(#k{uid}')
    return s.replace("<svg ", f'<svg style="width:{px}px;height:auto" ', 1)
def row(name, bg, color="#fff"):
    cells = "".join(f'<span style="margin:6px;vertical-align:bottom;display:inline-block">{inline(name, s, f"{name[:6]}{bg[1:]}{s}")}</span>'
                    for s in (16, 24, 32, 48, 64, 128))
    return f'<div style="background:{bg};color:{color};padding:10px">{cells}</div>'
html = ('<html><body style="margin:0;background:#888"><div style="display:flex;flex-wrap:wrap;gap:16px;padding:16px">'
        + "".join(f'<img src="{n}" style="width:600px">' for n in
                  ("swirlgate-logo-dark.svg", "swirlgate-logo-light.svg", "swirlgate-horizontal-dark.svg", "swirlgate-horizontal-light.svg",
                   "swirlgate-wordmark-dark.svg", "swirlgate-wordmark-light.svg"))
        + row("swirlgate-mark.svg", "#141C2E") + row("swirlgate-mark.svg", "#FFFFFF")
        + row("swirlgate-mark-small.svg", "#141C2E") + row("swirlgate-mark-small.svg", "#FFFFFF")
        + row("swirlgate-mark-mono.svg", "#FFFFFF", "#141C2E") + row("swirlgate-mark-mono.svg", "#141C2E", "#FFFFFF")
        + "</div></body></html>")
(OUT / "preview.html").write_text(html)
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=sys.argv[1]) if len(sys.argv) > 1 else p.chromium.launch()
    pg = b.new_page(viewport={"width": 1280, "height": 900})
    pg.goto((OUT / "preview.html").as_uri()); pg.screenshot(path=str(OUT / "preview.png"), full_page=True)
    # --- PNG copies, 512 and 1024 px wide (the mark keeps its transparent background) ---
    PNG = OUT / "png"; PNG.mkdir(exist_ok=True)
    for n in PNGS:
        for px in (512, 1024):
            pg.set_content(f'<html><body style="margin:0;background:transparent">'
                           f'<img id="i" src="{(OUT / n).as_uri()}" style="width:{px}px;display:block"></body></html>')
            pg.locator("#i").screenshot(path=str(PNG / f"{n[:-4]}-{px}.png"), omit_background=True)
    b.close()
print(OUT / "preview.png")

# --- one archive with every file: fixed times and order, so the same input gives the same zip ---
import zipfile
with zipfile.ZipFile(OUT / "swirlgate-brand.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for f in sorted([*OUT.glob("*.svg"), *(OUT / "png").glob("*.png")]):
        zi = zipfile.ZipInfo(f"swirlgate-brand/{f.relative_to(OUT)}", (2026, 1, 1, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED; zi.external_attr = 0o644 << 16
        z.writestr(zi, f.read_bytes())
print(OUT / "swirlgate-brand.zip")
