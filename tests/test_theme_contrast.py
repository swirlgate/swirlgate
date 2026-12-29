"""Theme tests for the console stylesheet.

First: every colour literal lives inside a palette block (:root), and
every var(...) used in the sheet is declared by some palette.
Second: every palette (dark default, light, terminal, graphite) clears WCAG 2.1 AA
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


def dark_palette() -> dict:
    for selector, decls, at in palettes(_source()):
        if selector == ":root" and not at:
            return decls
    raise AssertionError("style.css has no plain :root palette block")


def light_palette() -> dict:
    """The light palette, from the data-theme hook; the media query must match."""
    blocks = [decls for sel, decls, at in palettes(_source())
              if "data-theme" in sel and "light" in sel and not at]
    assert blocks, "style.css has no light palette block"
    return blocks[0]


NAMED_THEMES = ("terminal", "graphite")   # dark palettes only the user's choice leads to


def named_palette(name: str) -> dict:
    blocks = [decls for sel, decls, at in palettes(_source())
              if sel == f':root[data-theme="{name}"]' and not at]
    assert len(blocks) == 1, f'expected exactly one :root[data-theme="{name}"] palette'
    return blocks[0]


def terminal_palette() -> dict:
    return named_palette("terminal")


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

def test_light_blocks_agree_and_declare_color_scheme():
    text = _source()
    blocks = palettes(text)
    media = [d for sel, d, at in blocks
             if at.startswith("@media") and "prefers-color-scheme" in at and sel != ":root"]
    hook = [d for sel, d, at in blocks if "data-theme" in sel and "light" in sel and not at]
    root = [d for sel, d, at in blocks if sel == ":root" and not at]
    assert len(media) == 1, "expected exactly one prefers-color-scheme light palette"
    assert len(hook) == 1, 'expected exactly one :root[data-theme="light"] palette'
    assert len(root) == 1, "expected exactly one plain :root palette"
    assert media[0] == hook[0], "the media and data-theme light palettes differ"
    assert root[0]["color-scheme"] == "dark"
    assert media[0]["color-scheme"] == "light"
    assert hook[0]["color-scheme"] == "light"
    # every dark *colour* variable has a light counterpart (skip --radius/--mono)
    colors = {name for name, value in root[0].items() if value.startswith("#") or value.startswith("rgba")}
    missing = sorted(colors - set(media[0]))
    assert not missing, f"light palette does not override: {missing}"
    # the media block must not paint dark when the browser asks for light
    assert 'data-theme="dark"' in media_sel_of(blocks), \
        "the media palette must be guarded with :root:not([data-theme=\"dark\"])"


def test_terminal_is_a_whole_dark_palette_no_browser_setting_reaches():
    """Every colour of the default has its terminal value, and the light media block and the
    header's light-page rules both step aside for it."""
    text = _source()
    terminal = terminal_palette()
    assert terminal["color-scheme"] == "dark"
    colors = {name for name, value in dark_palette().items() if value.startswith("#") or value.startswith("rgba")}
    missing = sorted(colors - set(terminal))
    assert not missing, f"terminal palette does not override: {missing}"
    assert 'data-theme="terminal"' in media_sel_of(palettes(text))
    for line in text.splitlines():
        if line.lstrip().startswith('html:not([data-theme="dark"])'):
            assert ':not([data-theme="terminal"])' in line, f"a light-page rule that terminal would get: {line.strip()}"


def test_graphite_is_a_whole_dark_palette_no_browser_setting_reaches():
    """The same as for terminal: every colour has its graphite value, and the light media block and
    the header's light-page rules step aside for it."""
    text = _source()
    graphite = named_palette("graphite")
    assert graphite["color-scheme"] == "dark"
    colors = {name for name, value in dark_palette().items() if value.startswith("#") or value.startswith("rgba")}
    missing = sorted(colors - set(graphite))
    assert not missing, f"graphite palette does not override: {missing}"
    assert 'data-theme="graphite"' in media_sel_of(palettes(text))
    for line in text.splitlines():
        if line.lstrip().startswith('html:not([data-theme="dark"])'):
            assert ':not([data-theme="graphite"])' in line, f"a light-page rule that graphite would get: {line.strip()}"


def test_no_palette_block_for_an_unknown_theme():
    """A data-theme block is one of the themes a user can pick: a block under another name would never be shown."""
    from swirlgate import users
    for selector, _decls, _at in palettes(_source()):
        for name in re.findall(r'^:root\[data-theme="([a-z]+)"\]$', selector):
            assert name in users.THEMES, f"palette block for a theme nobody can pick: {selector}"
    for name in NAMED_THEMES:
        assert name in users.THEMES


def media_sel_of(blocks) -> str:
    for sel, _d, at in blocks:
        if at.startswith("@media"):
            return sel
    return ""


def test_no_data_theme_dark_block():
    """data-theme="dark" needs no block: the :root defaults are already dark."""
    for selector, _decls, at in palettes(_source()):
        assert not (at and "prefers-color-scheme" in at and "data-theme" not in selector), \
            f"unscoped palette inside a media query: {selector}"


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


def test_dark_palette_contrast():
    _check(dark_palette(), "dark")


def test_light_palette_contrast():
    _check(light_palette(), "light")


def test_terminal_palette_contrast():
    _check(terminal_palette(), "terminal")


def test_graphite_palette_contrast():
    _check(named_palette("graphite"), "graphite")
