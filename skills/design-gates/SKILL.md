---
name: design-gates
description: The pre-ship gate checklist for new pages. Run before any new page ships, alongside the project's design review: pre-emit critique, hard fails, reflex checks with recorded waivers, finish pass, fresh-eyes review pattern.
metadata:
  version: '0.1.0'
  protocol: HHOP
  source: Extracted 2026-12-27 from the gate list of Hallmark (by Hassan El Mghari / Together AI, MIT licensed, github.com/Nutlope/hallmark), paraphrased and adapted, with a deslop-ui extraction (gwevans/skills, MIT) folded in the same day. Extraction only; no upstream files are vendored.
---

# Design Gates: the pre-ship checklist for new pages

Run this list alongside the project's own design review and the visual
validation standard (screenshots actually looked at, desktop and
mobile). Nothing ships with an open Hard Fail; a Reflex item is fixed or
its waiver is recorded with the build's notes, with a reason specific to
that page. Where this list and a project's locked brand kit disagree,
the kit wins (see Overrides at the end).

## Pre-emit critique (before building, 1 to 5 each)

Score the planned page; anything under 3 gets revised before code.

- Philosophy: has a tone; at 5, an argument a reader could disagree with.
- Hierarchy: survives the squint test.
- Execution: would pass the gates below first time.
- Specificity: could belong to no other product.
- Restraint: lost something you liked.
- Variety: differs from the last three builds on most structural axes.

Name the weakest axis and the fix taken. Never invent a weakness.

## Hard fails (never ship)

- Every colour and font comes from a token declared at `:root` or a theme
  block; no literals past the token block.
- No pure `#000` / `#fff` (or oklch 0% / 100%) as a colour outside tokens;
  tint neutrals toward the anchor hue.
- Never `transition: all`; never animate `width`, `height`, `top`, `left`.
  Transform and opacity only.
- `overflow-x: clip` on both `html` and `body`; never `hidden`, never `100vw`
  widths; no horizontal scroll at any width from 320 to 1920.
- Image-bearing grid tracks use `minmax(0, 1fr)`; display heads carry
  `overflow-wrap: break-word; min-width: 0`.
- Every interactive element has `:focus-visible`, appearing instantly, ring
  at 3:1 or better against its background; no outline removed without a
  replacement.
- Every animation has a `prefers-reduced-motion: reduce` fallback, and
  content is visible with scripting off (no reveal pattern that ships blank
  when a script fails).
- Contrast: body text 4.5:1; large text, icons, focus rings and field edges
  3:1. Button text is never within a hair of its fill; a dark panel swaps
  its text colour.
- No purple-to-blue (or purple-to-pink, cyan-on-dark) gradient anywhere.
- No card inside a card. One containment layer.
- No invented metric, testimonial, logo wall or case-study count. A number
  on the page is the user's number or it is absent.
- No fake send: a form that prints "Sent" or "You're on the list" with no
  request behind it. An unwired form says so plainly.
- Copy tells: no placeholder names or startup cliches (Acme, Nexus), no
  buzzwords (seamless, robust, empower, supercharge, elevate, effortless,
  unlock, unleash, next-generation, world-class), no filler openers, no em
  or en dashes, no stock second action beside the primary ("Learn more",
  "Get started").
- Hero: headline, one sentence, primary action and the visual's focal point
  all visible at 1280 x 800 without scrolling. Heroes are sized in `dvh` or
  `svh`, never `vh`.
- At 1920 wide the container is capped (about 1360 to 1520) and centred;
  gutters grow, the measure and grids do not.
- Spacing uses the space tokens where they exist; no raw lengths beside a
  token scale.
- No italic word inside an otherwise roman heading; an uppercase display
  head that can wrap keeps line-height at 1.0 or above.
- Button labels and primary nav links never wrap at any width.
- No emoji as icons; one icon library; a decorative SVG or canvas is
  `aria-hidden` or labelled.
- No hand-drawn browser bars, OS window chrome, or fake device frames
  around real content.
- No broken image; a library photo carries its credit on the page.
- Autoplay video is muted with a poster; the LCP element is never
  lazy-loaded and carries its priority hint.
- Input states do not shift layout: constant border width, focus ring from
  `outline`, input and adjacent button share a height, disabled state uses
  more than opacity alone.
- Tooltip focus delay is 0 (hover may wait); auto-rotating content pauses
  on hover and focus, with a visible pause control past 5 seconds.
- Two sticky elements never stack at `top: 0`; the second offsets below
  the first.

## Reflex checks (fix, or record a waiver with a page-specific reason)

- No framework default palette (Tailwind indigo/violet/slate and kin) as
  the page's colours; mix the colour for the page.
- Accent colour stays near 5% of any viewport unless the page declares a
  committed colour posture.
- No glow and wash: aurora or mesh blobs, floating blurred orbs, chromatic
  halos behind text. Depth comes from lightness steps and offset shadows.
- Display face is a real display face, not Inter, Roboto, Open Sans,
  Poppins, Lato or a system face. At most three font families.
- Running prose measures 45 to 75ch; body text 16px at 1.5 to 1.65 leading;
  nothing functional under 11px.
- No three equal columns of icon-above-heading tiles; vary widths and
  heights, icons inline, hairline or no border.
- Sections are not all separated the same way with the same gap; gaps of
  about 120px or more, varied, except where the surface itself changes.
- Hover: one signal per element, on the container, never a scaling or
  rotating image; non-interactive elements do not react. No bounce or
  overshoot easing on UI state; exponential ease-out.
- Every interactive element carries its states (hover, focus, active,
  disabled as applicable).
- Say each fact once, where it does work: no price, date or count repeated
  across four or more sections, and no section ending by restating its
  heading.
- No wireframe page: empty slots standing in for material the page does
  not have. Set the set in type; a slot that stays holds a real photo or
  the built product.
- No drawn illustration of a thing where a photograph or the product
  belongs; no gradient block standing in for a picture; no row of identical
  marks counting a quantity (set the number in type instead).
- Photographs below the hero stay under about a third of the page; a wall
  of photos reads as a stock gallery.
- If the product exists and can be run, show captures of it, not a built
  mock or a styled-div imitation of its UI.
- The page does not close on a stock email sign-up band unless the page's
  job is one where a list is native; end on what the visitor came to do.
- Nav and footer are chosen shapes, not the reflex pair (wordmark left,
  links, button right; four link columns and a copyright row) by default.
- No decoration text: rotated labels, scroll cues, version or BETA pills,
  locale strips, credit lines under stand-ins. A fact stays; a decoration
  goes.
- A bare figure is not a hero headline unless the page is built around it
  and it carries its unit and source.

## Finish pass (read and answer, never blocking)

- Straight quotes in prose; a real ellipsis character; `text-wrap: balance`
  on display heads.
- One filled-primary button recipe per page; display figures use tabular
  numerals.
- Heading levels never skip; the document has `lang`, a title and a meta
  description.
- Justified text carries `hyphens: auto`.
- No paragraph or head ends on a single stub word at phone or desktop
  widths.
- Browser surfaces themed with the palette: `::selection`, `caret-color`,
  `scrollbar-color`.
- Nothing meaningful is hidden from the phone version that the desktop
  shows (about 40 words or more), navigation aside.

## Review pattern

The thread that built the page is its weakest reviewer. Where a second
seat is available, run two fresh-eyes reviews: a hero review once the hero
exists and before anything below the fold is built, and a finish review at
the end against this list. Score each finding resolved, partial or
unresolved against a recapture; record the outcome with the build's notes.

## Deslop checks (folded in 2026-12-27)

From deslop-ui by Grant Evans (gwevans/skills, MIT). Items marked HARD
join the hard fails; the rest are reflex checks.

- HARD: never nest modals; find or propose a different mechanism.
- HARD: one label per input; a sublabel appears only when displaying an
  error.
- HARD: never a coloured left border used as an accent.
- HARD: tabs and filters live in the URL, so views are shareable and
  survive a refresh.
- Delete any text the user does not need in order to act; helpful but
  secondary explanation goes in a tooltip, not on the page as a sublabel
  or a wall of text. Plain, literal copy: no slogans, no cute headings,
  no "X, not Y" phrasing.
- Buttons name the exact action ("Create X", not "Submit"). One term per
  concept on every surface; no codebase details or tech jargon in the UI
  unless the jargon is the product.
- Delete low-value data: counts, timestamps, KPI tiles and share bars the
  user cannot act on.
- Use the fewest borders possible, and never nest them. A badge marks
  only an exception the user must notice, never the default case or plain
  metadata.
- Colour only for meaning; build hierarchy with type size and weight
  first.
- Hide a section that does not apply. An empty state says what the user
  will get from the feature, and carries a call to action only when the
  user can add the missing data.
- Proximity: related items sit close together, larger gaps separate
  groups. Each control sits next to the thing it changes. One dominant
  element per view. Padding goes on the parent, not on each child; one
  alignment per section; sibling controls share a size.
- Make the full row clickable, with a cue visible before hover. Show a
  summary first and cap long lists with "Show more".
- One skeleton that matches the final layout; never chain skeletons and
  never flash an empty state while loading.
- Reuse the existing component, and apply each change to all sibling
  pages. Show logos instead of words for brands, dependencies and
  integrations where possible. Monospace only for literal machine text;
  dropdown and menu options use the body font.
- Charts use straight lines and square marks, and always show isolated
  points.
- Process: critique your own screen, then delete more, before showing
  it. When removing UI, clean up the obsolete plumbing and zombie code
  behind it.

## Overrides (adoption notes from the extracting organization)

- Locked brand kits win. The extracting organization's project kits
  (PNG, Olalla, PDD, PSP) follow their kits even where this list
  disagrees.
- The eyebrow ban and tracked-caps label ban are NOT adopted: the kits
  use kickers and labels by design. The test that survives: a label
  must carry a fact, a destination or an identifier, or it comes out.
- The ~80-words-per-screen budget applies to landing and marketing
  pages, not to guide, directory or article pages, whose job is the
  content.
- The cream-paper / serif / terracotta "named look" warning does not
  apply to Olalla, whose kit is deliberately cream and Fraunces.
- No dealt themes: direction comes from the brand kit and the brief,
  never from a rotation.
- The separator-join ban ("word · word") is NOT adopted where a kit
  uses it deliberately (Olalla's rating line). In new body UI copy it
  stays a reflex: prefer a layout that fits over a joined string.
- The "draw about three redesign options and wait for a choice" rule
  is NOT adopted: visual work iterates in the open, stills every round,
  weakest part fixed next.
