---
name: NeuroCivitas Architectural Editorial
colors:
  surface: '#ffffff'
  surface-dim: '#eceee6'
  surface-bright: '#ffffff'
  surface-container-lowest: '#ffffff'
  surface-container-low: '#f2f3ee'
  surface-container: '#eeeeee'
  surface-container-high: '#ced8d3'
  surface-container-highest: '#cacdbf'
  on-surface: '#1d1d1b'
  on-surface-variant: '#5a615c'
  inverse-surface: '#1d1d1b'
  inverse-on-surface: '#f2f3ee'
  outline: '#6a6f6b'
  outline-variant: '#cacdbf'
  surface-tint: '#738079'
  primary: '#1d1d1b'
  on-primary: '#d7ff3b'
  primary-container: '#738079'
  on-primary-container: '#f2f3ee'
  inverse-primary: '#d7ff3b'
  secondary: '#738079'
  on-secondary: '#f2f3ee'
  secondary-container: '#ced8d3'
  on-secondary-container: '#1d1d1b'
  tertiary: '#d7ff3b'
  on-tertiary: '#1d1d1b'
  tertiary-container: '#c6f01f'
  on-tertiary-container: '#4a5a10'
  error: '#c83726'
  on-error: '#ffffff'
  error-container: '#f9deda'
  on-error-container: '#7a1c11'
  background: '#ffffff'
  on-background: '#1d1d1b'
  surface-variant: '#eeeeee'
  ink-canvas: '#121211'
  ink-surface: '#232321'
  ink-text: '#e9ebe6'
  ink-muted: '#9aa29c'
  status-allow: '#2d6a4f'
  status-monitor: '#a87209'
  status-stepup: '#2f5d8a'
  status-block: '#c83726'
typography:
  display-lg:
    fontFamily: Instrument Serif
    fontSize: 64px
    fontWeight: '400'
    lineHeight: 68px
    letterSpacing: -0.02em
  headline-md:
    fontFamily: DM Sans
    fontSize: 36px
    fontWeight: '600'
    lineHeight: 40px
    letterSpacing: -0.02em
  body-base:
    fontFamily: DM Sans
    fontSize: 16px
    fontWeight: '400'
    lineHeight: 24px
    letterSpacing: -0.005em
  body-bold:
    fontFamily: DM Sans
    fontSize: 16px
    fontWeight: '700'
    lineHeight: 24px
    letterSpacing: -0.005em
  label-caps:
    fontFamily: IBM Plex Mono
    fontSize: 12px
    fontWeight: '500'
    lineHeight: 16px
    letterSpacing: 0.1em
  stat-lg:
    fontFamily: IBM Plex Mono
    fontSize: 36px
    fontWeight: '600'
    lineHeight: 40px
    letterSpacing: -0.02em
rounded:
  sm: 4px
  DEFAULT: 10px
  md: 12px
  lg: 16px
  xl: 20px
  full: 999px
spacing:
  unit: 4px
  xs: 4px
  sm: 8px
  md: 10px
  lg: 16px
  xl: 24px
  gutter: 10px
  margin-mobile: 10px
  margin-desktop: 24px
---

# Design System: NeuroCīvitās Architectural Editorial (Adapted for Nexus Zero Trust)

Extracted from **NeuroCīvitās** (`https://neurocivitas.group.cam.ac.uk/`, CRASSH, University of Cambridge — `main.css`, `readable.css`, `styles.css`) and mapped to the **Nexus Zero Trust AI Broker** interactive live demo.

## 1. Visual Theme & Atmosphere

NeuroCīvitās balances calm **Swiss architectural gallery minimalism** with a single **high-voltage signal accent**. Rather than floating cards over soft shadows or glossy gradients, the interface behaves like precision-cut architectural plates—neutral mineral plaster (`#eeeeee`), mist celadon (`#ced8d3`), deep architectural sage (`#738079`), and matte obsidian ink (`#1d1d1b`)—assembled with razor-tight `1px` to `10px` structural seams. Subtle diagonal light beams, four-corner registration dots, and fine film grain lend tactile depth to hero and active stage panels without visual clutter.

Against this serene, scholarly mineral field, **Electric Acid Lime (`#d7ff3b`)** is strictly reserved for **anything live, active, or primary**: live-status telemetry pills, primary call-to-action bars, hovered obsidian controls, and active packet flows. The system also carries an official **Obsidian Ink (`style-ink`)** dark mode (`#121211` canvas, `#232321` charcoal plates, `#e9ebe6` warm ivory ink, `#d7ff3b` acid-lime accents) so presenters can switch effortlessly between bright gallery daylight and dark auditorium projection while preserving the exact same architectural grammar.

## 2. Color Palette & Roles

### Primary Foundation
- **Gallery White (`#ffffff`)** — Outer page canvas and crisp architectural seam background framing monolithic tiles.
- **Plaster Gray (`#eeeeee`)** — Primary light tile and panel fill (`--color-gray`), calm enough for dense control rails and metadata strips.
- **Warm Chalk (`#f2f3ee`)** — High-legibility text on Architectural Sage (`#738079`) and Obsidian Ink (`#1d1d1b`), and subtle lifted card surface.
- **Mist Celadon (`#ced8d3` / `#cacdbf`)** — Secondary mineral surface (`--color-green`) for subtle highlights, dividers, and soft contrast chips.
- **Architectural Sage (`#738079`)** — Signature Cambridge NeuroArchitecture hero & active stage canvas; pairs organically with diagonal light beams, registration dots, and acid-lime telemetry.
- **Obsidian Ink (`#1d1d1b`)** — Primary structural ink, active pill backgrounds, hovered CTA inversions, and dark console panels.
- **Ink Mode Canvas (`#121211`) & Charcoal Plate (`#232321`)** — Official `style-ink` dark mode foundation for low-light presentation venues.

### Accent & Interactive
- **Electric Acid Lime (`#d7ff3b`)** — The sole brand accent (`--neon`): live status chips (`.livechip`), primary CTA bar (`.livecard__row--cta`), active filter ink on dark pills, and live broker packet highlight.
- **Volt Lime Hover (`#c6f01f`)** — Hover/pressed refinement on solid acid-lime surfaces.
- **Olive Key Ink (`#4a5a10`)** — Secondary key/meta label color seated directly on acid-lime fills for crisp legibility.
- **Moss Highlight (`#a7b36a`)** — Secondary metadata tint on obsidian hover states (`#1d1d1b` background with `#d7ff3b` primary text).

### Typography & Text Hierarchy
- **Obsidian Primary (`#1d1d1b`)** — Headings, primary control labels, and high-contrast numbers on light plaster plates.
- **Graphite Reading (`#3d3d3d`)** — Comfortable body prose (`--color-text-soft`) preventing harsh `#000` glare.
- **Slate Moss Secondary (`#5a615c` / `#6a6f6b`)** — Eyebrow labels, metadata keys, timestamps, and secondary descriptions.
- **Stone Mist on Dark (`#9aa29c`)** — Muted metadata and secondary captions on Obsidian Ink (`#1d1d1b` / `#232321`) surfaces.

### Functional States (Security Decisions)
- **Allow — Mineral Forest (`#246b4c` on light, `#6ee7a8` on dark)** — Verified legitimate tool execution.
- **Monitor — Ochre Brass (`#9a6700` on light, `#f0be52` on dark)** — Flagged for SOC review or redacted untrusted text.
- **Step-Up — Architectural Slate Blue (`#265885` on light, `#7fb2e6` on dark)** — Paused for explicit human approval.
- **Block — Oxide Vermilion (`#c83726` on light, `#ff5c47` on dark)** — Deterministic policy refusal and chain tamper alert.

## 3. Typography Rules

NeuroCīvitās pairs a disciplined Swiss neo-grotesque (**ABC Diatype** → web fallback **DM Sans** / **Inter**) with an architectural technical monospace (**ABC Gaisyr Mono** → **IBM Plex Mono**) and an editorial book serif (**Gaisyr Book** → **Instrument Serif**) for marquee titles and wordmarks.

### Hierarchy & Weights
- **Display Hero (`Instrument Serif`, 56–68px, weight 400, line-height 1.04, tracking `-0.02em`)** — Idle stage headline and large editorial callouts; italics highlighted in Electric Acid Lime.
- **Section & Scene Titles (`DM Sans`, 30–44px, weight 600–700, line-height 1.12, tracking `-0.02em`)** — Scenario headlines and modal titles.
- **Body & Descriptions (`DM Sans`, 15–20px, weight 400, line-height 1.45, tracking `-0.005em`)** — Regular weight with generous leading (explicitly avoiding walls of bold copy, per `readable.css`).
- **Mono Kickers, Pills & Telemetry (`IBM Plex Mono`, 11–14px, weight 500–600, uppercase, tracking `0.08em–0.12em`)** — Section eyebrows, `.livechip` indicators, decision badges, audit hashes, and latency counters.
- **Display Stat Numerals (`IBM Plex Mono`, 32–48px, weight 600, tabular-nums)** — Decision tallies, stage verdict stamps, and millisecond readouts.

### Spacing Principles
- Reading measures stay comfortable (`24em–34em` max-width on prose descriptions).
- Mono kickers sit `6px–10px` above their titles with generous uppercase letter-spacing (`0.08em–0.12em`), while display headings tighten to `-0.02em`.
- Big Text presenter mode (`B`) scales body, console, and outcome typography by `1.25×–1.4×` and collapses the left control rail for back-of-room readability.

## 4. Component Stylings

### Buttons & Action Rows (`.livecard__row`)
- **Primary Stage CTA (`.livecard__row--cta`):** Solid Electric Acid Lime (`#d7ff3b`) fill, Obsidian Ink (`#1d1d1b`) bold text, `10px` (`0.625rem`) radius, and a crisp right-pointing geometric triangle caret. On hover, snaps cleanly to **Obsidian Ink (`#1d1d1b`) fill with Acid Lime (`#d7ff3b`) text** (`transition: 150ms ease`).
- **Secondary Action Rows:** Plaster Gray (`#eeeeee`) fill, `#1d1d1b` text, `10px` radius, hairline border, and right-aligned caret; hover shifts into `#1d1d1b` fill with `#d7ff3b` text (or subtle Mist Celadon `#ced8d3` for compact dense grids).
- **Pill Controls & Filters (`.pubs__filter`):** Full pill (`border-radius: 999px`), `1px solid #1d1d1b`, transparent background; active state fills `#1d1d1b` with `#d7ff3b` ink.

### Cards & Architectural Tiles
- **Monolithic Tile Radius:** Consistent `10px` (`0.625rem`) corners (`4px` for micro badges/bars), zero diffuse drop-shadows.
- **Architectural Separation:** Tiles sit inside crisp `8px–10px` (or `1px` stacked) seams rather than floating with shadows.
- **Stage Hero Board (`.brand-panel` / `.ncposter`):** Architectural Sage (`#738079`) surface layered with subtle angled light beams (`rgba(255,255,255,0.14)`), four-corner `6px` circular registration dots (`opacity: 0.35`), and ultra-fine subtle grain.

### Navigation & Telemetry Header
- Clean horizontal architectural strip combining the `NEXUS` editorial wordmark, a pulsing **Acid-Lime `.livechip`** connection pill (`Real broker live · policy …`), and minimal pill utilities (`Talk to an agent`, `Open Lab`, `Reset`, `Guide`, `Classic UI`, `Ink mode`, `Big text`, `Full screen`).

### Inputs & Forms
- Sharp architectural fields (`6px–10px` radius) with `1px solid` borders (`rgba(29,29,27,0.22)` in light mode, `rgba(233,235,230,0.2)` in Ink mode), monospace text for JSON/prompts, and high-contrast `:focus-visible` outlines (`2px solid #1d1d1b` / `#d7ff3b`, `outline-offset: 2px`).

### Domain-Specific Components
- **Pulsing Live Chip (`.livechip`):** Acid-lime pill (`#d7ff3b`) with Obsidian uppercase mono text and a gently pulsing `7px` status dot (`nc-pulse`, disabled on reduced motion).
- **Broker Pipeline Diagram (SVG):** Monolithic obsidian/plaster nodes on the Architectural Sage canvas, dashed architectural flow vectors, glowing acid-lime active packet, segmented radial stage ring (`READ · DECIDE · INSPECT · SIGN`), and oxide-vermilion deterministic block burst.
- **Signed Audit Chain Blocks:** Crisp obsidian/plaster hash tiles linked by horizontal connectors that fracture into oxide-vermilion on tamper verification.

## 5. Layout Principles

### Grid & Structure
- **Desktop Presenter Canvas:** Precision `1920×1080` scaled stage (`transform: scale(...)`) organized into a **3-column architectural bento** (`410px` control rail · flexible center stage & live console · `420px` comparison & audit column) separated by uniform `10px` architectural seams.
- **Classic / Guide Views:** Centered `max-width: 1360px` (classic) / `780px` (guide) editorial grid with `1px` top rules (`.pubs__year` rhythm) and responsive single-column collapse below `960px` / `700px`.

### Whitespace Strategy
- Tight `1px–10px` inter-tile seams create a unified Swiss poster sheet, while **internal tile padding stays generous (`16px–28px`)** so typography breathes inside every plate.

### Alignment & Visual Balance
- Left-aligned editorial hierarchy on all data panels, controls, and forensic logs; centered monumental balance on the idle hero, broker SVG centerpiece, and verdict stamps.

### Responsive Behavior & Touch
- All interactive buttons maintain `>= 36px` height (`>= 24×24px` minimum WCAG AA target), keyboard shortcuts (`Right`/`Space`, `Left`, `R`, `L`, `A`, `B`, `I`, `F`, `Esc`) remain ignored inside inputs/textareas, and native `<dialog>` provides accessible zoom-in inspection of outcome cards.

## 6. Design System Notes for Stitch Generation

### Language to Use
Describe screens as **Swiss architectural editorial**, **Cambridge research lab gallery aesthetic**, **monolithic plaster and mineral sage tiles separated by crisp seams**, **zero drop shadows**, **electric acid-lime reserved exclusively for live telemetry and primary CTAs**, **four-corner registration dots**, and **hover inversion to matte obsidian ink with acid-lime typography**.

### Color References
- Gallery White (`#ffffff`) outer seams and background
- Plaster Gray (`#eeeeee`) & Warm Chalk (`#f2f3ee`) control and data plates
- Architectural Sage (`#738079`) & Mist Celadon (`#ced8d3`) hero and stage backdrop
- Obsidian Ink (`#1d1d1b`) primary typography, dark console, and hover inversion
- Electric Acid Lime (`#d7ff3b`) live status pills, primary CTA bar, and active indicators
- Oxide Vermilion (`#c83726`) security block verdict and tamper alerts

### Component Prompts
- **Live Telemetry Header:** "Minimal horizontal bar on Gallery White (`#ffffff`) with a serif wordmark in Obsidian Ink (`#1d1d1b`), a pulsing Electric Acid Lime (`#d7ff3b`) rounded pill badge in uppercase monospace reading 'REAL BROKER LIVE', and crisp 1px-bordered pill navigation buttons that invert to Obsidian Ink with Acid Lime text on hover."
- **Architectural Stage Panel:** "Large `10px`-rounded Architectural Sage (`#738079`) canvas with faint diagonal light beams, subtle 6px circular registration dots in all four corners, uppercase monospace eyebrow kicker, bold sans headline in Warm Chalk (`#f2f3ee`), and a centered minimalist SVG security checkpoint diagram."
- **Primary Stage CTA Card:** "Monolithic `10px`-rounded Electric Acid Lime (`#d7ff3b`) action block with bold Obsidian Ink (`#1d1d1b`) monospace title, olive subtitle (`#4a5a10`), right-pointing triangle caret, and thin bottom progress rule; inverts cleanly to `#1d1d1b` background with `#d7ff3b` text on hover."

### Incremental Iteration
- Keep **Electric Acid Lime (`#d7ff3b`)** disciplined—never use it for large body paragraphs or decorative borders; reserve it strictly for live indicators, primary CTA, and active selection contrast.
- Maintain flat surface-contrast elevation; avoid adding heavy blurs or drop shadows that break the architectural plate aesthetic.
- Preserve both **Plaster Light** (default) and **Obsidian Ink (`style-ink`)** tokens so every visual change stays legible in both bright and dark presentation rooms.
