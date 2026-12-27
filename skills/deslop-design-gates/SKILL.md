---
name: deslop-design-gates
description: Remove AI slop from any user interface and keep it out. Run before a new page, component or screen ships, and when cleaning up an existing one.
metadata:
  version: '0.1.0'
  protocol: HHOP
  source: Extracted 2026-12-27 from deslop-ui by Grant Evans (gwevans/skills, MIT License, copyright 2026 Grant Evans), paraphrased and adapted. Extraction only; no upstream files are vendored.
---

# Deslop Design Gates

Apply these checks to every UI you build or change. To clean up an
existing screen, check it against each section, fix each violation, then
delete more. If the project's own design rules or locked brand kit
conflict with these, follow the project.

## Hard fails (never ship)

- Never nest modals. Find or propose a different mechanism.
- One label per input; a sublabel appears only when displaying an error.
- Never a coloured left border used as an accent.
- Tabs and filters live in the URL, so views are shareable and survive a
  refresh.
- No invented metric, testimonial or count. A number on the page is the
  product's real number or it is absent.

## Text

- Delete any text the user does not need in order to act. Helpful but
  secondary explanation goes in a tooltip, not on the page as a sublabel
  or a wall of text.
- Plain, literal copy. No slogans, no cute headings, no "X, not Y"
  phrasing.
- Buttons name the exact action ("Create X", not "Submit").
- One term per concept on every surface. No codebase details or tech
  jargon in the UI unless the jargon is the product.
- Show each fact once per page.

## Less UI

- Delete low-value data: counts, timestamps, KPI tiles and share bars
  the user cannot act on.
- Use the fewest borders possible, and never nest them.
- A badge marks only an exception the user must notice, never the
  default case or plain metadata.
- Colour only for meaning. Build hierarchy with type size and weight
  first. No glows, gradients, pulsing dots or decorative icons, and
  never sparkle icons or emojis as UI icons.
- Hide a section that does not apply. An empty state says what the user
  will get from the feature, and carries a call to action only when the
  user can add the missing data.

## Layout

- Proximity: related items sit close together, and larger gaps separate
  groups. Each control sits next to the thing it changes.
- One dominant element per view. Keep the main content above the fold on
  a 14-inch laptop, and check narrow widths.
- Padding goes on the parent, not on each child. One alignment per
  section. Sibling controls share a size.
- No layout shift: reserve space for loading, hover and selected
  states, and never change font weight on selection.

## Behaviour

- Make the full row clickable, with a cue visible before hover.
- Show a summary first, and cap long lists with "Show more".
- One skeleton that matches the final layout. Never chain skeletons or
  flash an empty state while loading.
- One filled primary button per view.

## Consistency

- Reuse the existing component, and apply each change to all sibling
  pages.
- Show logos instead of words for brands, dependencies and integrations
  where possible.
- Monospace only for literal machine text (code, commands, IDs).
  Dropdown and menu options use the body font.
- Charts use straight lines and square marks, and always show isolated
  points.

## Process

- Critique your own screen, then delete more, before showing it.
- When removing UI, clean up the obsolete plumbing and zombie code
  behind it.

## Adoption notes (from the extracting organization)

- Label bans in the upstream (eyebrows, all caps, zero-padded numbering,
  separator joins such as "word · word") are not adopted where a locked
  brand kit uses them deliberately. The surviving test: a label must
  carry a fact, a destination or an identifier, or it comes out.
- The upstream suggestion to draw about three redesign options and wait
  for a choice is not adopted; visual work iterates in the open, with
  stills each round and the weakest part fixed next.
