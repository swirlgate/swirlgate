"""Token tests for the console stylesheet.

Outside the palette blocks, the properties that carry design tokens —
font-size, line-height, font-weight, the font shorthand, padding/margin/gap,
border-radius, box-shadow, transition — may hold only var(--…), the plain
keywords below, the listed em exceptions, or calc() of tokens. Every token
declared in :root must be used at least once (except --density, a documented
hook), and tokens must not hide in the light palette blocks. A named theme
may set its typeface and its corners again, and only those.

Pure Python: the same small regex/brace parse as test_theme_contrast.py.
"""

import re
from pathlib import Path

CSS = Path(__file__).resolve().parent.parent / "swirlgate" / "web" / "static" / "style.css"

VAR = re.compile(r"var\(\s*(--[a-z0-9-]+)\s*\)")
DECL = re.compile(r"^(--[a-z0-9-]+|[a-z-]+)\s*:")

# properties that must consume tokens, not hand-written values
RESTRICTED = {
    "font", "font-size", "line-height", "font-weight",
    "padding", "padding-top", "padding-right", "padding-bottom", "padding-left",
    "margin", "margin-top", "margin-right", "margin-bottom", "margin-left",
    "gap", "row-gap", "column-gap",
    "border-radius", "border-top-left-radius", "border-top-right-radius",
    "border-bottom-left-radius", "border-bottom-right-radius",
    "box-shadow", "transition", "transition-duration",
}

# plain values that carry no design decision
PLAIN = {"@", "0", "auto", "inherit", "none", "50%", "0s", "calc"}  # "@" is a masked var()

# em-relative values allowed outside :root, each with its reason
EM_EXCEPTIONS = {
    ".86em",  # code/pre read smaller next to *any* text size; a rem step cannot
}

# token families declared in :root; every one must be consumed by a rule
TOKEN_PREFIXES = (
    "--font-", "--text-", "--leading", "--weight-", "--space-",
    "--radius", "--border-", "--shadow-", "--duration-", "--density",
)
TOKEN_EXEMPT = {"--density"}  # documented hook for a later compact mode

# what a named theme's own palette block may set besides colour
THEME_TOKENS = {"--font-sans", "--radius", "--radius-sm", "--radius-pill"}
NAMED_THEMES = (':root[data-theme="terminal"]', ':root[data-theme="graphite"]')

CALC_OK = re.compile(r"[0-9a-zA-Z.()+\-*/% \t]*")


def _source() -> str:
    return re.sub(r"/\*.*?\*/", "", CSS.read_text(encoding="utf-8"), flags=re.S)


def _rules(text: str, base: int):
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


def _walk(text: str):
    """Yield (selector, body, inside_palette, at_rule) for every rule."""

    def walk(chunk: str, base: int, at: str):
        for selector, body, body_start in _rules(chunk, base):
            if selector.startswith("@"):
                yield from walk(body, body_start, selector)
            elif selector.startswith(":root"):
                yield selector, body, True, at
                walk(body, body_start, at)  # no nested rules in a palette, but be safe
            else:
                yield selector, body, False, at

    yield from walk(text, 0, "")


def _declarations(body: str):
    """Declarations of a rule body; declarations end at ';' or a newline,
    and no value in style.css holds either."""
    for chunk in re.split(r"[;\n]", body):
        chunk = chunk.strip()
        if not chunk or not DECL.match(chunk):
            continue
        name, _, value = chunk.partition(":")
        yield name.strip().lower(), value.strip()


# --- the restricted properties hold only tokens and plain keywords ---------

def test_restricted_properties_hold_only_tokens():
    bad = []
    for selector, body, inside_palette, _at in _walk(_source()):
        if inside_palette:
            continue
        for prop, value in _declarations(body):
            if prop not in RESTRICTED:
                continue
            for offence in _offences(prop, value):
                bad.append(f"{selector} {{ {prop}: {value}; }}  ->  {offence}")
    assert not bad, "hand-written values outside the token blocks:\n" + "\n".join(bad)


# bare keywords are only legitimate where CSS has no numeric value to hide in
IDENT_PROPS = {"transition", "transition-duration", "box-shadow"}


def _offences(prop: str, value: str) -> list:
    """Names every token in *value* that is not a var(), a plain keyword,
    a listed em exception, a bare identifier (motion/shadow keywords only)
    or a calc() of tokens."""
    problems = []
    masked = VAR.sub("@", value)
    for whole in re.findall(r"calc\([^)]*\)", masked):
        if not CALC_OK.fullmatch(whole[len("calc("):-1]):
            problems.append(f"calc() of something that is not a token: {whole}")
    masked = re.sub(r"calc\([^)]*\)", "calc", masked)
    for token in masked.split():
        if token in PLAIN or token in EM_EXCEPTIONS:
            continue
        if prop in IDENT_PROPS and re.fullmatch(r"[a-zA-Z-]+", token):  # ease, transform, inset…
            continue
        problems.append(f"literal {token!r}")
    return problems


# --- every token is declared once in :root and used ------------------------

def _token_names(declared: set) -> set:
    return {n for n in declared if n.startswith(TOKEN_PREFIXES)}


def test_tokens_declared_in_root_only_and_all_used():
    text = _source()
    root_tokens, other_tokens = set(), {}
    for selector, body, inside_palette, at in _walk(text):
        names = {name for name, _ in _declarations(body) if name.startswith(TOKEN_PREFIXES)}
        if not names:
            continue
        if selector == ":root" and not at:
            root_tokens |= names
        elif "reduced-motion" in at and selector == ":root" and names == {"--duration-fast"}:
            continue  # the motion override is the one token a media block may set
        elif selector in NAMED_THEMES and not at and names <= THEME_TOKENS:
            continue  # a named theme has its own typeface and corners
        else:
            other_tokens[f"{at} {selector}".strip()] = names
    assert not other_tokens, f"tokens declared outside :root: {other_tokens}"

    used = set(VAR.findall(text))
    unused = sorted(_token_names(root_tokens) - used - TOKEN_EXEMPT)
    assert not unused, f"tokens declared but never used: {unused}"


def test_reduced_motion_override_exists():
    for selector, body, inside_palette, at in _walk(_source()):
        if "reduced-motion" in at and selector == ":root":
            values = dict(_declarations(body))
            assert values.get("--duration-fast") == "0s", \
                f"prefers-reduced-motion sets {values}"
            return
    raise AssertionError("style.css has no @media (prefers-reduced-motion: reduce) { :root { … } }")
