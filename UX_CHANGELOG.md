# UX Changelog — branch `ux-review/2026-11-29`

Every change cites a finding ID from `UX_AUDIT.md` and a principle. Scope: `app.py`
templates/CSS only. No business logic, routing, scoring, or dependency changes.

## Tier 1 — token / CSS only
- **A11Y-01** — Added `.skip-link` styles in `BASE_STYLE` (off-screen until `:focus`,
  `--neon` on `--bg`, visible focus outline). *WCAG 2.4.1.*
- **A11Y-04** — `.site-header nav a` given `padding:0.35rem 0; display:inline-block`
  so each link's tap target is ≥24px tall. *WCAG 2.5.8 Target Size (Minimum).*
- **A11Y-04** — `.copy-btn` given `min-height:24px` (progressive-enhancement control). *WCAG 2.5.8.*

## Tier 2 — markup
- **A11Y-01** — Skip link `<a class="skip-link" href="#main-content">` added once in the
  shared `SITE_HEADER` (so it precedes nav on all 7 header pages). *WCAG 2.4.1.*
- **A11Y-02** — `<main id="main-content">` now wraps the page content on all 8 templates
  (index, module, challenge, docs, games, theme-ctfs, instructor, splash); header stays
  outside `main` as the banner landmark. *WCAG 1.3.1 / landmark best practice.*
- **A11Y-03** — Visual page titles promoted from `<div>` to `<h1>`: challenge `.ctitle`
  and the `.page-title` on docs / games / theme-ctfs / instructor. The classes already
  set font-size/weight, so rendering is pixel-identical. *WCAG 1.3.1 + Krug scannability.*
- **A11Y-05** — Instructor table: added `<caption class="visually-hidden">` and
  `scope="col"` on all 8 header cells. *WCAG 1.3.1.*
- **SEC-01** — Docs "Open" link: added `rel="noopener"` to the `target="_blank"` anchor
  (parity with the games/theme links). *Reverse-tabnabbing hardening.*

## Verification
- Flask test client: `/`, `/module/foundations`, `/challenge/1`, `/docs`, `/games`,
  `/theme-ctfs`, `/instructor`, `/welcome` all return **200**, each with exactly **one**
  balanced `<main>` and exactly **one** `<h1>`; skip link present on all header pages.
- Contrast script: all token pairs still pass AA (unchanged — no color edits).
- Not run (tooling absent): Lighthouse, axe/pa11y, pixel screenshots.

## Not changed (deliberately)
- No color/token values altered (contrast already passes).
- No light theme / toggle (Tier-3 owner decision).
- POLISH-01 ("opens in new tab" cue) left open pending owner call.
