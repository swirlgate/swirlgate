# Brand: logos and how to use them

The logos of swirlgate, for an article, a talk, a link or a package listing. Every file is an SVG with the
lettering outlined (no font needed) and a PNG copy 512 and 1024 pixels wide.

**[Download everything (zip)](swirlgate-brand.zip)**

## The logos

| Logo | On a dark background | On a light background |
|---|---|---|
| **Mark and name, side by side**<br>headers, link previews | ![Swirlgate, horizontal, dark](swirlgate-horizontal-dark.svg)<br>[SVG](swirlgate-horizontal-dark.svg) · [PNG 512](png/swirlgate-horizontal-dark-512.png) · [PNG 1024](png/swirlgate-horizontal-dark-1024.png) | ![Swirlgate, horizontal, light](swirlgate-horizontal-light.svg)<br>[SVG](swirlgate-horizontal-light.svg) · [PNG 512](png/swirlgate-horizontal-light-512.png) · [PNG 1024](png/swirlgate-horizontal-light-1024.png) |
| **Side by side, no background**<br>on a page with its own background, such as a README | ![Swirlgate, horizontal, for dark pages](swirlgate-horizontal-dark-transparent.svg#gh-dark-mode-only)![Swirlgate, horizontal, for dark pages, shown on its own dark background](swirlgate-horizontal-dark.svg#gh-light-mode-only)<br>[SVG](swirlgate-horizontal-dark-transparent.svg) · [PNG 512](png/swirlgate-horizontal-dark-transparent-512.png) · [PNG 1024](png/swirlgate-horizontal-dark-transparent-1024.png) | ![Swirlgate, horizontal, for light pages](swirlgate-horizontal-light-transparent.svg#gh-light-mode-only)![Swirlgate, horizontal, for light pages, shown on its own light background](swirlgate-horizontal-light.svg#gh-dark-mode-only)<br>[SVG](swirlgate-horizontal-light-transparent.svg) · [PNG 512](png/swirlgate-horizontal-light-transparent-512.png) · [PNG 1024](png/swirlgate-horizontal-light-transparent-1024.png) |
| **Mark above the name**<br>title slides, covers | ![Swirlgate, stacked, dark](swirlgate-logo-dark.svg)<br>[SVG](swirlgate-logo-dark.svg) · [PNG 512](png/swirlgate-logo-dark-512.png) · [PNG 1024](png/swirlgate-logo-dark-1024.png) | ![Swirlgate, stacked, light](swirlgate-logo-light.svg)<br>[SVG](swirlgate-logo-light.svg) · [PNG 512](png/swirlgate-logo-light-512.png) · [PNG 1024](png/swirlgate-logo-light-1024.png) |
| **Name only**<br>where the mark is already shown | ![Swirlgate, name only, dark](swirlgate-wordmark-dark.svg)<br>[SVG](swirlgate-wordmark-dark.svg) · [PNG 512](png/swirlgate-wordmark-dark-512.png) · [PNG 1024](png/swirlgate-wordmark-dark-1024.png) | ![Swirlgate, name only, light](swirlgate-wordmark-light.svg)<br>[SVG](swirlgate-wordmark-light.svg) · [PNG 512](png/swirlgate-wordmark-light-512.png) · [PNG 1024](png/swirlgate-wordmark-light-1024.png) |

The two "no background" logos have nothing behind them, so a logo that would be unreadable on this page's colour scheme is shown as the file with its own background instead (the dark logo on a light page, the light logo on a dark page).

## The mark alone

| File | Use |
|---|---|
| <img src="swirlgate-mark.svg" alt="the mark" width="72"> | **In colour**, any size, on any background: the grooves are cut out, so the background shows through. [SVG](swirlgate-mark.svg) · [PNG 512](png/swirlgate-mark-512.png) · [PNG 1024](png/swirlgate-mark-1024.png) |
| <img src="swirlgate-mark-mono.svg" alt="the mark, one colour" width="72"> | **One colour**: it takes the colour of the text around it (`currentColor`). [SVG](swirlgate-mark-mono.svg) |

`swirlgate-mark-small.svg` is the same drawing as `swirlgate-mark.svg`, kept so older links work.

## Colours and type

| Colour | Hex |
|---|---|
| Coral (spiral, "Gate") | `#EF4F5F` |
| Teal (shield) | `#2BA3B5` |
| Navy (dark background, ink) | `#141C2E` |

The lettering is **Montserrat** Bold. The logos carry the mark and the name only, no tagline. Montserrat is
under the SIL Open Font License 1.1 (github.com/JulietaUla/Montserrat). The SVGs hold no font. The console
and the docs use no web fonts (the visitor's system fonts); swirlgate.org's landing page serves Montserrat for
its headings from the site itself.

Spelling, three forms and where each belongs:

- **SwirlGate**, with the capital G, only in the logo's lettering: there the two colours and the capital mark the
  two words. It is a drawing, not a way to write the name.
- **swirlgate** in running text, in commands and as the package's name.
- **Swirlgate** where a sentence or a title begins with the name, and in plain prose outside the documentation
  (an announcement, a video title, the name of a signing key).

## Using the name and the logos

Swirlgate's code is free software under the GPL-3.0-or-later. **The name and the logos are not part of that
licence: they are the project's marks**, so that "swirlgate" always means this project's software. The project is
not a legal body, so today the marks belong to its maintainer, Orkun Soylu.

You may, without asking:

- use the name and the logos to **refer to the project**: articles, reviews, talks, videos, comparisons;
- use them to **link to the project** or to say that something works with swirlgate;
- use them when you **pass on swirlgate unchanged** (the project's own packages and ISO).

Please ask first (open an issue in the project's repository):

- before you offer a **changed version** under the name or with the logos; a changed version needs a name
  and a look of its own, and may say "based on swirlgate";
- before you use them for **another product or service**, or in a way that suggests the project endorses it;
- before you put them on things you sell.

When you show a logo:

- keep its shape and colours as they are: no stretching, recolouring, outlines or effects;
- leave clear space around it, about the height of the letter "S";
- use the dark files on dark backgrounds and the light files on light ones;
- do not combine it with another logo into one sign. **Never use or copy Debian's logo with it**: "Debian"
  appears only as a description ("Debian-based"), never in the logo or as part of the product's name.

## For the project: making the files again

`build/build.py` draws everything (the lettering and the shield come from `build/outline.py`) and writes the SVGs, the
PNG copies, `preview.png` and `swirlgate-brand.zip` to `build/out/`; copy them here. It needs a venv with
`fonttools` and `playwright`, and `Montserrat[wght].ttf` (Google Fonts, `ofl/montserrat`) saved as
`build/font/Montserrat.ttf`: `python build.py [chromium]`. Spacing lives in `FULL` / `SMALL` at the top of the
script; both are the small mark's proportions (gap 13, groove 4.5, border 9).

The link-preview picture of swirlgate.org, `website/assets/og-cover.png`, is a screenshot of `build/og-cover.html` at
1200x630, which needs the same font file.

What else swirlgate uses
from others: `docs/explanation/third-party.md`.

![every file at a glance](preview.png)
