# Console theme guide

Read this before touching the console's look. One stylesheet, four palettes (dark, light, terminal, graphite), a handful of rules
the tests enforce. Nothing here is optional: the tests named below fail the build when broken.

## 1. How it works

`swirlgate/web/static/style.css` holds everything, in section order: palette blocks first, then
`header`, `subnav`, `layout`, `banners & panels`, `status cards`, `tables`, `code`, `forms`,
`buttons`, `status bits`. Colour literals live **only** in the palette blocks at the top:

```
:root { … }                                          ← dark palette, the default; color-scheme: dark
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]):not([data-theme="terminal"]):not([data-theme="graphite"]) { … }
                                                     ← light, when the browser asks and the user said Auto
}
:root[data-theme="light"] { … }                      ← light, forced by the user's choice
:root[data-theme="terminal"] { … }                   ← terminal, a named theme: only the user's choice leads here
:root[data-theme="graphite"] { … }                   ← graphite, a named theme too
```

The two light blocks must hold **the same values** — a test compares them. There is deliberately
no `[data-theme="dark"]` block: dark is what plain `:root` already is.

**Terminal** is a named theme: a whole dark palette of its own (every colour variable), plus the
only non-colour tokens a theme may set, its typeface (`--font-sans` becomes the fixed-width stack)
and its corners (`--radius`, `--radius-sm`, `--radius-pill` are 0). It adds no font file: the
stack is the system's. Rules that only it needs are written `html[data-theme="terminal"] …`, never
`:root[…] …`: a selector that starts with `:root` is read as a palette block by the tests.

**Graphite** is the second named theme: a dark palette of greys with no hue, so the only colours on a
page report a state. Its `--accent` is the text's own light grey, which is why it has rules of its own
(`html[data-theme="graphite"] …`, each next to the rule it changes): a link in `main` and in the footer
is underlined, the header's group in use is underlined instead of filled, a banner has no bar on its
left, the cards of a section are one strip cut by lines, a card's label is a plain word and its figure
is in the text typeface, a page's own `h2` is a quiet label and the table's header row has the table's
ground. Those rules take every size, weight and space from the tokens, like any other rule. Its
`--font-sans` names IBM Plex Sans and Inter before the system stack; it adds no font file either, so a
machine without them shows the system's typeface. Its corners are `6px` and `4px`.

A new named theme needs: its palette block, `:not([data-theme="…"])` in the light media block and in
the header's two light-page rules, its name in `users.THEMES` and in a new migration that widens the
column's CHECK (`swirlgate/db.py`), its radio on *System → Users*, its name in `NAMED_THEMES` in both
theme tests, and its row in `docs/first-setup.md`.

How the theme is chosen:

- The signed-in user picks **Auto / Light / Dark / Terminal / Graphite** under *System → Users* (Appearance, below Add a user). The choice is
  stored per user (`users.theme`) and `base.html` writes `<html … data-theme="light|dark|terminal|graphite">` for
  every choice but Auto.
- **Auto** writes no attribute, so the browser's `prefers-color-scheme` decides via the media
  block. The sign-in and setup pages never carry the attribute — they are always Auto.

| User choice | Browser wants | Result |
|---|---|---|
| Auto | light | light (media block) |
| Auto | dark | dark (`:root`) |
| Light | any | light (`[data-theme="light"]`) |
| Dark | any | dark (`:root`; the media block is skipped by `:not([data-theme="dark"])`) |
| Terminal | any | terminal (`[data-theme="terminal"]`; the media block is skipped the same way) |
| Graphite | any | graphite (`[data-theme="graphite"]`; the media block is skipped the same way) |

The header's sun and moon button knows light and dark only. On a terminal or a graphite page it shows
the sun and goes to Light; the way back to the named theme is *System → Users*.

## 2. Variable reference

Every variable has a dark and a light value. Brand colours are not variables — see §7.

### Base

| Variable | Dark | Light | Used for |
|---|---|---|---|
| `--bg` | `#0e1319` | `#fafafa` | page background (`body`) |
| `--panel` | `#161d26` | `#ffffff` | panels, cards, banners, `.table-wrap`, `section.narrow` |
| `--panel-2` | `#1e2733` | `#f2f2f2` | `thead th`, inline `code`, buttons, nav hover, `a.button` |
| `--line` | `#2a3542` | `#d8d8d8` | default borders: header, panels, cards, tables, inputs, fieldset, footer |
| `--text` | `#e8edf3` | `#1e1e1e` | main text: body, brand, headings, active subnav |
| `--muted` | `#8fa0b0` | `#5e5c64` | nav links, card labels, footer, `legend`, `.help`, `.tag`, Sign out (`header nav .nav-button`, shares the nav link rule) |
| `--accent` | `#57a8ff` | `#1668bd` | links, active nav pill, focus outlines/borders, sparklines, `accent-color` |
| `--accent-ink` | `#0b2c4d` | `#f0f6ff` | text sitting on an `--accent` background (active nav) |
| `--ok` | `#46b981` | `#0f7a4d` | `.ok`, `.add`, `.dot.up`, sparkline up |
| `--danger` | `#e15555` | `#b3261e` | `.error`, `.del`, `.card.crit` border and value |
| `--warn` | `#d9a441` | `#7a5600` | `.warn`, `.card.warn`, `.banner.pending`, `.countdown`, `.badge` background |

### Component

| Variable | Dark | Light | Used for |
|---|---|---|---|
| `--selection` | `#2b527a` | `#cfe3f7` | `::selection` background |
| `--field` | `#10161d` | `#f6f6f6` | input/select/textarea background; `header` and `.subnav` background |
| `--code-bg` | `#0b1017` | `#f2f2f2` | `pre` background |
| `--alert-line` | `#5a3030` | `#e0b4ae` | `.panel[role="alert"]` border |
| `--alert-bg` | `#241a1a` | `#fbeaea` | `.panel[role="alert"]` background |
| `--row-line` | `#222c38` | `#e4e4e4` | `tbody tr + tr` separator |
| `--row-hover` | `#1b2430` | `#f2f2f2` | `tbody tr:hover` background |
| `--hover-line` | `#3a4859` | `#b9b9b9` | hover border on inputs, buttons, `a.button` |
| `--hover-bg` | `#26313f` | `#e8e8e8` | hover background on buttons, `a.button` |
| `--danger-line` | `#7a3535` | `#e0b4ae` | `button.danger` border |
| `--danger-ink` | `#f1928b` | `#b3261e` | `button.danger` text |
| `--danger-hover` | `#3a1f1f` | `#fbeaea` | `button.danger:hover` background |
| `--warn-ink` | `#211a08` | `#fdf6e7` | text on a `--warn` background (`.badge`) |
| `--focus-ring` | `rgba(87, 168, 255, .18)` | `rgba(22, 104, 189, .20)` | focus `box-shadow` on inputs |
| `--ok-glow` | `rgba(70, 185, 129, .6)` | `rgba(15, 122, 77, .35)` | `.dot.up` glow |

### Non-colour

| Variable | Value | Used for |
|---|---|---|
| `--radius` | `8px` | corner radius of panels, cards, banners, `pre`, fieldsets, `.table-wrap` |
| `--mono` | `ui-monospace, "Cascadia Mono", "JetBrains Mono", Consolas, monospace` | brand, `code`/`pre`, numbers, footer |

## 3. Tokens beyond colour

The theme is more than colour. Type, space, shape and motion are tokens too — declared
in the plain `:root` **only** (they are not colour, so the two light blocks do not repeat
them), and consumed by every component rule. A later white-label theme (accent, font,
density) is a token change, not a CSS rewrite. The one exception: `--duration-fast` is also
set to `0s` inside `@media (prefers-reduced-motion: reduce)`, because the user's own motion
setting outranks the theme.

| Group | Tokens | Values | What it is for |
|---|---|---|---|
| Font | `--font-sans`, `--mono` | system-ui stack; `ui-monospace, …` | body text; code, numbers, brand |
| Type size | `--text-xs … --text-2xl`, `--text-base` | .75 / .82 / .9 / **15px** / 1.15 / 1.5 / 2 rem | the ladder every `font-size` picks from; `--text-base` is body's 15px |
| Leading | `--leading-tight`, `--leading` | 1.25 / 1.55 | headings; body |
| Weight | `--weight-medium/semibold/bold` | 500 / 600 / 700 | nav links; labels, `summary`; brand, badges |
| Space | `--space-0 … --space-8` | 2 4 6 8 12 16 24 32 40 px | every padding, margin, gap; a 1px line is a border, not space |
| Radius | `--radius-sm`, `--radius`, `--radius-pill` | 6 / 8 / 999 px | fields, buttons, code; panels, cards; nav pills, tags (50% circles stay a keyword) |
| Border | `--border-w` | 1px | every `solid` line |
| Shadow | `--shadow-focus`, `--shadow-glow`, `--shadow-tab` | built from `--focus-ring`, `--ok-glow`, `--accent` | field focus; the up-dot; active subnav |
| Motion | `--duration-fast` | .15s (`0s` under reduced motion) | the transitions |
| Density | `--density` | 1 | hook for a later compact mode; multiplies nothing yet |

A component rule may not hand-write a size, weight, radius, shadow or duration —
`tests/test_theme_tokens.py` (`make test T=test_theme_tokens`) enforces that; see §4.

### Styling a new component with tokens only

```css
/* before */
.callout { padding: 13px 17px; font-size: 13px; border-radius: 7px; }

/* after */
.callout {
  padding: var(--space-3) var(--space-5);
  font-size: var(--text-sm);
  border-radius: var(--radius-sm);
}
```

Pick the nearest step by eye in every theme; never add a one-off value.

## 4. Rules the tests enforce

`tests/test_theme_contrast.py` (`make test T=test_theme_contrast`):

- `test_no_color_literals_outside_palettes` — no hex, `rgb(` or `rgba(` anywhere in
  `style.css` outside a `:root` palette block.
- `test_all_var_references_are_declared` — every `var(--x)` names a variable some palette
  declares.
- `test_light_blocks_agree_and_declare_color_scheme` — exactly one plain `:root` (dark), one
  media-query light palette (guarded with `:root:not([data-theme="dark"])…`) and one
  `:root[data-theme="light"]`; the two light blocks are identical and all three set
  `color-scheme`; every dark colour variable is overridden in light.
- `test_no_data_theme_dark_block` — no unscoped palette inside a media query; dark needs no
  `data-theme` block.
- `test_terminal_is_a_whole_dark_palette_no_browser_setting_reaches` — the terminal block overrides
  every dark colour variable, and the light media block and the header's light-page rules exclude it.
- `test_graphite_is_a_whole_dark_palette_no_browser_setting_reaches` — the same for graphite.
- `test_no_palette_block_for_an_unknown_theme` — a `:root[data-theme="…"]` block names a theme a user
  can pick (`users.THEMES`).
- `test_dark_palette_contrast` / `test_light_palette_contrast` / `test_terminal_palette_contrast` /
  `test_graphite_palette_contrast` —
  WCAG 2.1 AA (**4.5:1**) for these foreground/background pairs, in **every** palette:
  `--text` on `--bg` / `--panel` / `--panel-2`; `--muted` on `--bg` / `--panel` / `--panel-2`;
  `--accent` on `--bg` / `--panel`; `--ok` on `--bg` / `--panel`; `--danger` on `--bg` /
   `--panel`; `--warn` on `--bg` / `--panel`; `--accent-ink` on `--accent`; `--danger-ink` on
   `--panel`.

`tests/test_theme_tokens.py` (`make test T=test_theme_tokens`):

- `test_restricted_properties_hold_only_tokens` — outside the palette blocks, `font`,
  `font-size`, `line-height`, `font-weight`, `padding*`, `margin*`, `gap`, `border-radius`,
  `box-shadow` and `transition` hold only `var(--…)`, `0` / `auto` / `inherit` / `none` /
  `50%` / `0s`, `calc()` of tokens, or the em exceptions the test lists with a reason
  (`.86em` on `code`/`pre`).
- `test_tokens_declared_in_root_only_and_all_used` — tokens live in the plain `:root` only
  and every one is consumed (except the `--density` hook).
- `test_reduced_motion_override_exists` — `@media (prefers-reduced-motion: reduce)` sets
  `--duration-fast: 0s`.

Other rules that bite UI work:

- **No inline `style=`, and no JavaScript except one small same-origin file on the Updates page** (the page follows a running upgrade through the console's restart; no inline script). The CSP in `swirlgate/web/app.py`
  (`SECURITY_HEADERS`) is `default-src 'self'` — inline styles and scripts are blocked by the
  browser, so they must not appear in templates.
- **No `<form>` inside a `<form>`** (`tests/test_web_html_forms.py`,
  `test_no_page_nests_a_form`). The browser drops the inner form and breaks the outer one.
- **Every visible English string** in a template goes through `{% trans %}…{% endtrans %}` or
  `gettext(...)`, with named placeholders (`tests/test_i18n.py`, pseudo-locale check).

## 5. Recipes

### Adding a new colour

Name it by **role, not hue** (`--row-hover`, not `--grey-3`), and give it a value in **all
five** palette blocks — the dark `:root`, the media-query block, the `[data-theme="light"]` block,
the `[data-theme="terminal"]` block and the `[data-theme="graphite"]` block. The two light blocks must match exactly.

```css
/* before — nowhere */
/* after — one line in each of the five blocks */
:root {                              /* dark */
  --tooltip-bg: #26313f;
}
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]) {   /* light */
    --tooltip-bg: #e8e8e8;
  }
}
:root[data-theme="light"] {          /* light, again — same value */
  --tooltip-bg: #e8e8e8;
}
:root[data-theme="terminal"] {       /* terminal */
  --tooltip-bg: #1c2821;
}
:root[data-theme="graphite"] {       /* graphite */
  --tooltip-bg: #2a2a2a;
}
```

Then run the contrast test: every dark colour variable must have a light counterpart, and if
the new colour is painted as text, add its pair to `PAIRS` in the test and check it clears 4.5:1.

### Styling a new component with existing variables only

Reach for the existing roles first; a new component needs no new colours. Sizes, spacing and
shape come from the tokens of §3.

```css
/* before */
.callout { background: #161d26; border: 1px solid #2a3542; padding: 13px; }

/* after */
.callout {
  background: var(--panel);
  border: var(--border-w) solid var(--line);
  border-radius: var(--radius);
  padding: var(--space-4);
}
```

### A hover / focus state

Hover uses `--hover-line` / `--hover-bg`; focus uses `--focus-ring` and the global
`:focus-visible` outline. Never invent a hover colour per component.

```css
/* before */
.tool:hover { border-color: #444; background: #333; }

/* after */
.tool:hover { border-color: var(--hover-line); background: var(--hover-bg); }
.tool:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
```

(`:focus-visible` is already set globally in the sheet; restate it only when overriding.)

### A status colour used as text

Text must meet **4.5:1 on both `--bg` and `--panel`, in every theme**. Put the colour in the
palette, use it via `var()`, and add the pairs to `PAIRS`:

```python
# tests/test_theme_contrast.py
PAIRS = [
    ...,
    ("--info", "--bg"),
    ("--info", "--panel"),
]
```

If the ratio fails, darken/lighten the value until every theme passes — do not special-case one.

## 6. Checklist before committing UI work

```
make test T=test_theme_contrast
make test T=test_theme_tokens
WEB=1 make test T=test_web_html_forms
make test T=test_i18n
WEB=1 make test
```

Then look at the console in **every theme**: sign in → *System → Users* → Appearance → Light, then
Dark, then Terminal, then Graphite (Auto follows the browser's light/dark setting). Check the page you changed, plus hover
and focus states.

## 7. Don'ts

- **No colour literals** (hex, `rgb()`, `rgba()`, `hsl()`) outside the palette blocks.
- **No hand-written sizes, weights, radii, shadows or durations** in component rules — take
  them from the tokens of §3; `test_theme_tokens` fails otherwise.
- **No inline `style=` and no inline script** — the CSP rejects both. The one script is a file of the console's own (`static/updates-watch.js`, Updates page only).
- **No `<form>` inside a `<form>`.**
- **No unwrapped English strings** in templates — every one goes through `{% trans %}` or
  `gettext(...)`.
- **No dark-only or light-only value** — every colour variable is declared in the dark block
  and overridden identically in *both* light blocks.
- **Don't touch the brand mark for theme reasons.** `swirlgate/web/static/brand/swirlgate-mark.svg`
  is a byte-for-byte copy of `docs/brand/swirlgate-mark.svg` (drift test:
  `tests/test_web_brand.py::test_static_copy_matches_the_brand_folder`). It carries its own
  colours (coral `#EF4F5F`, teal `#2BA3B5`) and works on both themes.
