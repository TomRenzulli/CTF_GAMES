# UX / Accessibility Audit — Cyber Training Academy (core platform)

**Date:** 2026-11-29 · **Reviewer:** senior product-design / a11y pass
**Scope:** Flask-served pages in `app.py` — splash (`/welcome`), index (`/`),
module (`/module/<slug>`), challenge (`/challenge/<id>`), docs (`/docs`),
instructor (`/instructor`). Learning Games and the self-contained Theme CTF HTML
files are out of scope. **Mode:** audit + fix (Tiers 1–2 applied on branch
`ux-review/2026-11-29`).

## Assumptions (inferred; stated per brief)
- **Audience:** beginner club members; secondary: the instructor.
- **Primary goals:** task completion (read challenge → submit flag → progress) and reading (docs).
- **Brand constraints kept:** the "🛡 CYBER / TRAINING ACADEMY" wordmark, the neon-on-near-black
  terminal aesthetic, self-hosted JetBrains Mono, and the `--neon`/`--neon2` accents.

## Tooling note (reported honestly, not faked)
Headless-browser screenshots, Lighthouse, and axe/pa11y are **not installed** in this
environment, so Phase-1 screenshots and Phase-5 automated scans could not be produced.
Verification was done against the **real rendered HTML** (Flask test client) plus a
WCAG contrast script run over every token pair. If you want pixel screenshots / Lighthouse,
install Playwright + lighthouse and I'll regenerate `/ux-review/before` and `/after`.

## Scores by area (1–5)
| Area | Score | Notes |
|------|:----:|-------|
| A. Self-evidence (Krug) | 4 | Clear purpose, specific link labels, honest witty copy. Lost 1: page titles weren't real headings. |
| B. Scannability | 4 | Good category rows, short blurbs, hints as `details`. Lost 1: missing `<h1>` on 5 pages. |
| C. Typography | 5 | Two families (JetBrains Mono + system fallback), rem units, line-height 1.5–1.7, clamp hero. |
| D. Color & contrast | 5 | **Every** text/token pair ≥4.5:1 on its background (see table). Color never the only signal. |
| E. Layout / proportion / whitespace | 4 | 8pt-ish spacing, one idea per section, responsive grid. |
| F. Themes | 4 | Single dark theme, `color-scheme` set; no light mode (by design — owner decision). |
| G. Accessibility (WCAG 2.2 AA) | 3→5 | Was missing skip link, `<main>`, headings, target size. Fixed in Tier 1–2. |
| H. Copy | 5 | Plain, active, verb CTAs ("Let me in →"), honest lab warnings, one moment of wit. |
| I. Responsive / perceived perf | 4 | Breakpoints present, reduced-motion honored, font-display swap. |

## Contrast check (measured)
All pairs pass WCAG AA for normal text (≥4.5:1):

| Pair | Ratio |
|------|:-----:|
| `--text` #c8d0d8 / `--bg` #05060a | 12.99 |
| `--text` / `--surface` #0d0f18 | 12.26 |
| `--neon` #00ff9d / `--bg` | 15.23 |
| `--neon2` #2de2ff / `--bg` | 12.96 |
| `--neon2` / block-code #0a0c14 | 12.49 |
| `--dim` #7c8696 / `--bg` | 5.50 |
| `--dim` / `--surface` | 5.20 |
| `--red` #ff3860 / `--bg` | 5.77 |
| `--amber` #ffb347 / `--bg` | 11.37 |

No contrast remediation required.

## Findings
| ID | Sev | Area | Location | Principle | Status |
|----|-----|------|----------|-----------|--------|
| A11Y-01 | Blocker | G | all header pages | WCAG 2.4.1 Bypass Blocks — no skip link | **Fixed** |
| A11Y-02 | Major | G/B | every template | WCAG 1.3.1 — no `<main>` landmark | **Fixed** |
| A11Y-03 | Major | A/B | challenge, docs, games, theme, instructor | WCAG 1.3.1 + Krug scannability — page title was a `<div>`, no `<h1>` | **Fixed** |
| A11Y-04 | Minor | G | header `nav a` | WCAG 2.5.8 Target Size — links ~15px tall (<24px) | **Fixed** |
| A11Y-05 | Minor | G | instructor table | WCAG 1.3.1 — no `<caption>`, no `scope` on `<th>` | **Fixed** |
| SEC-01  | Minor | — | docs "Open" link | reverse-tabnabbing — `target="_blank"` without `rel="noopener"` | **Fixed** |
| POLISH-01 | Polish | A | docs / further-reading links | WCAG 3.2.5 advisory — new-tab links give no "opens in new tab" cue | Open (owner) |

## Plan (as applied)
- **Tier 1 (token/CSS only):** `.skip-link` styles; header-nav vertical padding for target size; `.copy-btn { min-height:24px }`.
- **Tier 2 (markup):** skip link in shared header; `<main id="main-content">` on every page; `<div class="page-title">`/`.ctitle` → `<h1>`; `rel="noopener"` on docs link; instructor table `<caption>` + `scope="col"`.
- **Tier 3 (owner decisions — not done):** optional light theme + manual toggle; "(opens in new tab)" cue (POLISH-01).

## Open questions for the owner
1. Light theme + toggle, or stay dark-only (intentional aesthetic)?
2. Add a visually-hidden "(opens in new tab)" note on external/doc links? (POLISH-01)
3. Should these deliverables live in the repo root, or stay in `~/Downloads`?
