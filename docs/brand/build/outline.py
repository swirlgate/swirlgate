"""The parts build.py draws with: the colours, the shield and lettering outlined to paths."""
import pathlib
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen

HERE = pathlib.Path(__file__).parent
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

SHIELD = "M60 10 L106 27 V64 C106 96 87 118 60 130 C33 118 14 96 14 64 V27 Z"

def svg(w, h, body, bg=None):
    b = f'<rect width="{w}" height="{h}" fill="{bg}"/>' if bg else ""
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}">{b}{body}</svg>\n'
