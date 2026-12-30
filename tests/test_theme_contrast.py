"""Theme tests for the console stylesheet.

First: every colour literal lives inside a palette block (:root), and
every var(...) used in the sheet is declared by some palette.
Second: every palette (each theme's dark and light one) clears WCAG 2.1 AA
contrast for the pairs the console actually paints as text.

Pure Python: a small regex/brace parse over style.css, no CSS library.
"""

import re
from pathlib import Path

CSS = Path(__file__).resolve().parent.parent / "swirlgate" / "web" / "static" / "style.css"

HEX = re.compile(r"#[0-9a-fA-F]{3,8}\b")
RGB = re.compile(r"\brgba?\(")
VAR = re.compile(r"var\((--[a-z0-9-]+)")
DECL = re.compile(r"^(--[a-z0-9-]+|color-scheme):")

MIN_CONTRAST = 4.5


def _source() -> str:
    """style.css with comments removed, so comments are never scanned."""
    return re.sub(r"/\*.*?\*/", "", CSS.read_text(encoding="utf-8"), flags=re.S)


def _rules(text: str, base: int):
    """Yield (selector, body, body_start) for each rule at this level.

    body_start is the index in *text* where the body begins, so a caller can
    map an offset back into the file. Brace matching is enough for style.css:
    it holds no strings or escapes that contain braces.
    """
    i, n = 0, len(text)
    while i < n:
        brace = text.find("{", i)
        if brace < 0:
            return
        selector = text[i:brace].strip()
        depth, end = 1, brace + 1
        while end < n and depth:
            if text[end] == "{":
                depth += 1
            elif text[end] == "}":
                depth -= 1
            end += 1
        yield selector, text[brace + 1:end - 1], base + brace + 1
        i = end


def _is_palette(selector: str) -> bool:
    return selector.startswith(":root")


def palettes(text: str) -> list:
    """Every palette block: (selector, {variable: value}, enclosing at-rule).

    A palette block is a :root rule, at the top level (the dark default, whose
    at-rule is "") or inside an at-rule such as the prefers-color-scheme media
    query.
    """
    found = []

    def walk(chunk: str, base: int, at: str):
        for selector, body, body_start in _rules(chunk, base):
            if selector.startswith("@"):
                walk(body, body_start, selector)
            elif _is_palette(selector):
                decls = {}
                for line in body.splitlines():
                    line = line.strip()
                    if DECL.match(line):
                        name, _, value = line.partition(":")
                        decls[name] = value.rstrip(";").strip()
                found.append((selector, decls, at))

    walk(text, 0, "")
    return found


def palette_spans(text: str) -> list:
    """(start, end) index pairs covering each :root palette block, braces in."""
    spans = []

    def walk(chunk: str, base: int):
        for selector, body, body_start in _rules(chunk, base):
            if selector.startswith("@"):
                walk(body, body_start)
            elif _is_palette(selector):
                spans.append((body_start - 1, body_start + len(body) + 1))

    walk(text, 0)
    return spans


THEMES = ("swirlgate", "terminal", "graphite")
NAMED_THEMES = THEMES[1:]                 # the ones a data-theme attribute names; swirlgate is the page without one
LIGHT_MEDIA = "@media (prefers-color-scheme: light)"


def _root(theme: str) -> str:
    return ":root" if theme == "swirlgate" else f':root[data-theme="{theme}"]'


def _blocks(selector: str, at: str) -> list:
    return [decls for sel, decls, where in palettes(_source()) if sel == selector and where == at]


def dark_palette(theme: str = "swirlgate") -> dict:
    blocks = _blocks(_root(theme), "")
    assert len(blocks) == 1, f"expected exactly one {_root(theme)} palette"
    return blocks[0]


def light_palette(theme: str = "swirlgate") -> dict:
    """The theme's light palette, from the data-mode hook; the media block must match (tested below)."""
    blocks = _blocks(_root(theme) + '[data-mode="light"]', "")
    assert len(blocks) == 1, f"expected exactly one light hook palette for {theme}"
    return blocks[0]


def media_light_palette(theme: str) -> dict:
    blocks = _blocks(_root(theme) + ':not([data-mode="dark"])', LIGHT_MEDIA)
    assert len(blocks) == 1, f"expected exactly one light media palette for {theme}"
    return blocks[0]


def _colours(palette: dict) -> set:
    return {name for name, value in palette.items() if value.startswith("#") or value.startswith("rgba")}


# --- every literal colour lives in a palette block -------------

def test_no_color_literals_outside_palettes():
    text = _source()
    spans = palette_spans(text)
    outside = []
    for match in list(HEX.finditer(text)) + list(RGB.finditer(text)):
        if not any(start <= match.start() < end for start, end in spans):
            outside.append(match.group(0))
    assert not outside, f"colour literals outside the palette blocks: {sorted(set(outside))}"


def test_all_var_references_are_declared():
    """Every var(...) in the sheet names a variable some palette declares."""
    text = _source()
    declared = set()
    for _, decls, _at in palettes(text):
        declared |= set(decls)
    missing = sorted(set(VAR.findall(text)) - declared)
    assert not missing, f"var() used with no palette declaration: {missing}"


# --- the hooks are there and agree -----------------------------

def test_every_theme_has_a_dark_and_a_light_palette_and_the_two_light_blocks_agree():
    """A theme's dark block, its light block in the media query and its light hook: each exactly once (the
    helpers assert that), the two light ones equal, and each a whole palette."""
    every = _colours(dark_palette())
    for theme in THEMES:
        dark, hook, media = dark_palette(theme), light_palette(theme), media_light_palette(theme)
        assert media == hook, f"{theme}: the media and data-mode light palettes differ"
        assert dark["color-scheme"] == "dark" and hook["color-scheme"] == "light", theme
        for name, palette in (("dark", dark), ("light", hook)):
            missing = sorted(every - set(palette))
            assert not missing, f"{theme} {name} palette does not set: {missing}"
        # the typeface and the corners belong to the theme, not to a mode: only the dark block sets them
        assert set(hook) == every | {"color-scheme"}, f"{theme}: its light palette sets more than colour"


def test_a_page_set_to_dark_is_never_painted_light():
    """Every palette inside the light media query steps aside for data-mode="dark", and so does the header's rule."""
    text = _source()
    for selector, _decls, at in palettes(text):
        if at and "reduced-motion" not in at:
            assert at == LIGHT_MEDIA and selector.endswith(':not([data-mode="dark"])'), \
                f"a palette in a media query that a dark page would get: {at} {selector}"
    lines = [line.strip() for line in text.splitlines() if ".theme-toggle" in line and "html" in line]
    assert len(lines) == 4
    assert all(line.startswith(('html:not([data-mode="dark"]) ', 'html[data-mode="light"] ')) for line in lines), lines


def test_no_palette_block_outside_the_themes_and_modes():
    """Every palette block is one of the nine: three themes, each dark, light by the browser and light by the user."""
    from swirlgate import users
    assert users.THEMES == THEMES and users.MODES == ("auto", "light", "dark")
    expected = set()
    for theme in THEMES:
        expected |= {(_root(theme), ""), (_root(theme) + '[data-mode="light"]', ""),
                     (_root(theme) + ':not([data-mode="dark"])', LIGHT_MEDIA)}
    found = {(sel, at) for sel, _decls, at in palettes(_source()) if "reduced-motion" not in at}
    assert found == expected, f"unexpected: {sorted(found - expected)}; missing: {sorted(expected - found)}"


# --- WCAG 2.1 AA contrast, both palettes -----------------------

def _channel(c: str) -> float:
    v = int(c, 16) / 255
    return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4


def _luminance(color: str) -> float:
    color = color.strip()
    m = re.fullmatch(r"#([0-9a-fA-F]{6})", color)
    if not m:
        m = re.fullmatch(r"#([0-9a-fA-F]{3})", color)
        assert m, f"not a plain hex colour: {color!r}"
        digits = m.group(1)
        r, g, b = (digits[i] * 2 for i in range(3))
    else:
        digits = m.group(1)
        r, g, b = digits[0:2], digits[2:4], digits[4:6]
    return 0.2126 * _channel(r) + 0.7152 * _channel(g) + 0.0722 * _channel(b)


def contrast(foreground: str, background: str) -> float:
    a, b = _luminance(foreground), _luminance(background)
    hi, lo = max(a, b), min(a, b)
    return (hi + 0.05) / (lo + 0.05)


# (foreground variable, background variable) pairs the console paints as text
PAIRS = [
    ("--text", "--bg"),
    ("--text", "--panel"),
    ("--text", "--panel-2"),
    ("--muted", "--bg"),
    ("--muted", "--panel"),
    ("--muted", "--panel-2"),
    ("--accent", "--bg"),
    ("--accent", "--panel"),
    ("--ok", "--bg"),
    ("--ok", "--panel"),
    ("--danger", "--bg"),
    ("--danger", "--panel"),
    ("--warn", "--bg"),
    ("--warn", "--panel"),
    ("--accent-ink", "--accent"),
    ("--danger-ink", "--panel"),
]


def _check(palette: dict, name: str):
    worst = []
    for fg, bg in PAIRS:
        assert fg in palette, f"{name}: {fg} not declared"
        assert bg in palette, f"{name}: {bg} not declared"
        ratio = contrast(palette[fg], palette[bg])
        if ratio < MIN_CONTRAST:
            worst.append(f"{fg} on {bg}: {palette[fg]} on {palette[bg]} = {ratio:.2f}")
    assert not worst, f"{name} palette fails WCAG AA ({MIN_CONTRAST}):\n" + "\n".join(worst)


def test_every_palette_clears_the_contrast():
    for theme in THEMES:
        _check(dark_palette(theme), f"{theme} dark")
        _check(light_palette(theme), f"{theme} light")
