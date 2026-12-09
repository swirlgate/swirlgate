"""Build Swirlgate logo SVGs (text outlined to paths) and a PNG preview sheet."""
import sys, pathlib
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen

HERE = pathlib.Path(__file__).parent
OUT = HERE / "out"; OUT.mkdir(exist_ok=True)
VF = HERE / "font" / "Montserrat.ttf"

CORAL = "#EF4F5F"   # warmer than Debian red (#D70A53), on purpose
TEAL = "#2BA3B5"
NAVY = "#141C2E"
INK = "#141C2E"
WHITE = "#FFFFFF"

_fonts = {}
def font(w):
    if w not in _fonts:
        _fonts[w] = instantiateVariableFont(TTFont(VF), {"wght": w})
    return _fonts[w]

def text_path(s, w, size, x, y, tracking=0.0):
    """Return (svg path d, advance width) for s, baseline at y."""
    f = font(w); gs = f.getGlyphSet(); cmap = f.getBestCmap()
    upm = f["head"].unitsPerEm; k = size / upm
    pen = SVGPathPen(gs); cx = 0.0
    for ch in s:
        g = cmap[ord(ch)]
        tp = TransformPen(pen, (k, 0, 0, -k, x + cx, y))
        gs[g].draw(tp)
        cx += gs[g].width * k + tracking * size
    return pen.getCommands(), cx - tracking * size

def width(s, w, size, tracking=0.0):
    return text_path(s, w, size, 0, 0, tracking)[1]

# --- the mark: a shield with our own geometric spiral (semicircle arcs, even stroke) ---
SHIELD = "M60 10 L106 27 V64 C106 96 87 118 60 130 C33 118 14 96 14 64 V27 Z"
# spiral of semicircles, radii 6,12,18 + tail that reaches toward the shield wall = the "gate"
SPIRAL = "M0 0 A6 6 0 0 1 12 0 A12 12 0 0 1 -12 0 A18 18 0 0 1 24 0 L24 10"
SP_T = "translate(51.2 73.6) scale(1.6)"

def mark(shield=TEAL, swirl=CORAL, sw_shield=9, sw_swirl=5.6):
    return (f'<path d="{SHIELD}" fill="none" stroke="{shield}" stroke-width="{sw_shield}" stroke-linejoin="round"/>'
            f'<path d="{SPIRAL}" transform="{SP_T}" fill="none" stroke="{swirl}" stroke-width="{sw_swirl}" '
            f'stroke-linecap="round" stroke-linejoin="round"/>')

def svg(w, h, body, bg=None):
    b = f'<rect width="{w}" height="{h}" fill="{bg}"/>' if bg else ""
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}">{b}{body}</svg>\n'

def wordmark(first_col, second_col, cx, top):
    size = 96
    w1 = width("Swirl", 700, size); w2 = width("Gate", 700, size)
    total = w1 + w2; x0 = cx - total / 2; base = top + size * 0.75
    d1, _ = text_path("Swirl", 700, size, x0, base)
    d2, _ = text_path("Gate", 700, size, x0 + w1, base)
    return f'<path d="{d1}" fill="{first_col}"/><path d="{d2}" fill="{second_col}"/>', total

def stacked(bg, first):
    W, H = 900, 450
    body = f'<g transform="translate({W/2-60*1.6} 40) scale(1.6)">{mark()}</g>'
    wm, _ = wordmark(first, CORAL, W / 2, 300)
    return svg(W, H, body + wm, bg)

def horizontal(bg, first):
    size = 72; W, H = 760, 190
    w1 = width("Swirl", 700, size); w2 = width("Gate", 700, size)
    x0 = 170; base = 112
    d1, _ = text_path("Swirl", 700, size, x0, base)
    d2, _ = text_path("Gate", 700, size, x0 + w1, base)
    body = (f'<g transform="translate(25 20) scale(1.07)">{mark()}</g>'
            f'<path d="{d1}" fill="{first}"/><path d="{d2}" fill="{CORAL}"/>')
    return svg(W, H, body, bg)

files = {
    "swirlgate-mark.svg": svg(120, 140, mark()),
    "swirlgate-mark-mono.svg": svg(120, 140, mark("currentColor", "currentColor")),
    "swirlgate-logo-dark.svg": stacked(NAVY, WHITE),
    "swirlgate-logo-light.svg": stacked("#FFFFFF", INK),
    "swirlgate-horizontal-dark.svg": horizontal(NAVY, WHITE),
    "swirlgate-horizontal-light.svg": horizontal("#FFFFFF", INK),
}
for n, c in files.items():
    (OUT / n).write_text(c)
print("\n".join(files))
