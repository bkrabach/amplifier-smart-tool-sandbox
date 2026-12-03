---
name: Sandbox Computer
description: A calm, evidence-led visual system for the early preview.
colors:
  ground: '#f7fafd'
  paper: '#fff'
  ink: '#17374a'
  muted: '#4b6370'
  signal: '#08696b'
  line: '#c5d4dc'
  tint: '#e8f1f2'
  pending: '#74501a'
  pending-bg: '#fbf0dc'
  primary-hover: '#064f51'
  observed: '#145749'
  observed-bg: '#e4f3ea'
  copy-bg: '#e4f3f1'
  copy-ink: '#124c4d'
  copy-hover: '#bedfd9'
typography:
  display:
    fontFamily: Atkinson, sans-serif
    fontSize: clamp(2.3rem, 4.4vw, 4rem)
    fontWeight: 650
    lineHeight: 1.06
    letterSpacing: -0.035em
  headline:
    fontFamily: Atkinson, sans-serif
    fontSize: clamp(1.8rem, 2.8vw, 2.6rem)
    fontWeight: 620
    lineHeight: 1.14
    letterSpacing: -0.025em
  title:
    fontFamily: Atkinson, sans-serif
    fontSize: 1.18rem
    fontWeight: 650
    lineHeight: 1.3
  body:
    fontFamily: Atkinson, sans-serif
    fontSize: 1rem
    fontWeight: 400
    lineHeight: 1.6
  lead:
    fontFamily: Atkinson, sans-serif
    fontSize: 1.22rem
    fontWeight: 400
    lineHeight: 1.45
  label:
    fontFamily: Atkinson, sans-serif
    fontSize: 0.8rem
    fontWeight: 600
    lineHeight: 1.4
  code:
    fontFamily: ui-monospace, SFMono-Regular, Consolas, monospace
    fontSize: 0.82rem
    fontWeight: 400
    lineHeight: 1.7
rounded:
  focus: 3px
  compact: 5px
  action: 8px
  media: 10px
  surface: 14px
spacing:
  '8': 8px
  '12': 12px
  '18': 18px
  '22': 22px
  '24': 24px
  '28': 28px
  '36': 36px
  '40': 40px
  '48': 48px
components:
  button-primary:
    backgroundColor: '{colors.signal}'
    textColor: '{colors.paper}'
    rounded: '{rounded.action}'
    padding: 13px 23px
  button-primary-hover:
    backgroundColor: '{colors.primary-hover}'
  button-copy:
    backgroundColor: '{colors.copy-bg}'
    textColor: '{colors.copy-ink}'
    rounded: '{rounded.compact}'
    padding: 8px 10px
  button-copy-hover:
    backgroundColor: '{colors.copy-hover}'
  preview-notice:
    backgroundColor: '{colors.tint}'
    textColor: '{colors.ink}'
    rounded: '{rounded.surface}'
    padding: 16px 22px
  status-observed:
    backgroundColor: '{colors.observed-bg}'
    textColor: '{colors.observed}'
    typography: '{typography.label}'
    rounded: '{rounded.compact}'
    padding: 3px 9px
  status-pending:
    backgroundColor: '{colors.pending-bg}'
    textColor: '{colors.pending}'
    typography: '{typography.label}'
    rounded: '{rounded.compact}'
    padding: 3px 9px
  coverage-container:
    backgroundColor: '{colors.paper}'
    rounded: '{rounded.surface}'
  installation-panel:
    backgroundColor: '{colors.ink}'
    textColor: '{colors.paper}'
    rounded: '{rounded.surface}'
    padding: 22px 25px 15px
---

# Design System: Sandbox Computer

## Overview

**Creative North Star: "The Qualification Field Notebook"**

A daylight reading surface presents the tool with blue ink, muted teal actions and unembellished evidence. Atkinson Hyperlegible Next gives headings and practical instructions a shared, readable voice.

The system is calm and direct: generous section spacing separates topics, thin rules establish structure, and actual desktop imagery supplies the visual detail. Status colors support explicit words so progress remains understandable without color.

**Key Characteristics:**

- Readable blue ink on pale ground and white surfaces.
- A single teal action family with separate evidence-status colors.
- Flat sections, thin dividers and a single documentary image shadow.
- Plain navigation and progressively enhanced command copying.

This records the implemented static preview in `site/index.html`, `site/style.css` and `site/app.js`. Frontmatter is the normative token record; the companion `.impeccable/design.json` contains extensions and component examples. It describes visual implementation, not engine qualification.

## Colors

The palette reads as cool paper and blue ink, with muted teal for actions and separate green/amber evidence states.

### Primary

- **Teal Signal** (`signal`): links, the main action, workflow numbers and keyboard outlines. `primary-hover` darkens the main action.
- **Copy Surface / Copy Ink** (`copy-bg`, `copy-ink`): the small command-copy control on the dark installation panel. `copy-hover` marks hover.

### Secondary

- **Observed Green** (`observed`, `observed-bg`): the text and pale background of observed-evidence labels.
- **Pending Amber** (`pending`, `pending-bg`): the text and pale background of work-in-progress labels.

### Neutral

- **Daylight Ground** (`ground`): page canvas.
- **White Paper** (`paper`): coverage surface and text on the installation panel.
- **Blue Ink** (`ink`): headings, primary reading text and installation-panel background.
- **Slate Annotation** (`muted`): supporting copy, captions and table details.
- **Rule Gray** (`line`): quiet section and table dividers.
- **Pale Teal Wash** (`tint`): preview notice and coverage header.

**The Words Before Color Rule.** Every coverage status names its state in text; color alone never carries qualification.

## Typography

**Display and Body Font:** Atkinson Hyperlegible Next, locally served under the CSS family name `Atkinson`, with a sans-serif fallback. The variable face supports the observed intermediate weights. **Code Font:** the platform monospace stack in frontmatter.

Display, headline and title roles map to the three heading levels. Display text is closely tracked and balanced; headings share the same family as body copy. Body paragraphs use a generous line height and a normal maximum measure (72ch). Figure captions use a shorter measure (65ch). Labels are sentence case rather than tracked uppercase.

The root size is (18px), changing to (17px) at the narrow breakpoint. Display headings use the fluid frontmatter scale on larger screens, then (2.8rem) below the narrow breakpoint; their measure grows from (12ch) to (16ch). Introductory lead copy changes from its frontmatter size to (1.18rem). Captions use (0.85rem), and table body text uses (0.96rem). Do not flatten these secondary roles into heading weight.

## Layout

The header, main content and footer share a centered outer maximum width (1320px), including horizontal gutters (48px). At the medium breakpoint, gutters become (28px); at the narrow breakpoint they become (22px). The desktop introduction is an asymmetric copy/image grid (0.83fr / 1.17fr, 58px gap); the installation section uses a related two-column layout. Workflow and reading links use three columns.

The medium breakpoint is (1000px): the introduction gap reduces to (30px), and the copy/image ratio becomes (1fr / 1.1fr). The narrow breakpoint is (700px): navigation moves below the identity, content grids become one column, section padding becomes (40px) vertically, and evidence stays after its introduction in source order. There is no collapsed navigation menu.

On wide screens coverage uses a semantic three-column table with a bordered white container, tinted header and cell padding (22px 24px). On narrow screens each guest path becomes a stacked row with padding (20px), visible repeated column labels and no horizontal scrolling. The semantic header stays available to assistive technology. The container itself has no extra padding: the cells and rows supply the inset.

Spacing is intentionally varied by role rather than a strict arithmetic scale; frontmatter records recurring steps only. Section dividers and generous vertical gaps do more work than card boundaries.

## Elevation & Depth

Ordinary sections are flat. Pale tonal fills identify the notice, table header and status labels; thin rules organize long content. The documentary desktop image has the only shadow (`0 16px 38px -16px #17374a50`), a downward soft shadow on a light page.

**The Documentary Depth Rule.** Reserve the implemented soft shadow for desktop evidence; ordinary content stays flat.

## Shapes

Corners are gently curved, with the largest radius assigned to notices, coverage and installation surfaces. Action links use the action radius; small status labels and the copy button use the compact radius; desktop media uses the media radius. Narrow coverage uses the media radius. Borders are thin (1px), with no repeated decorative strokes inside the status labels. Keyboard focus is a (3px) signal-colored outline offset by (5px), with the focus radius; the copy button uses a lighter outline on blue ink.

## Components

### Buttons

The primary action is a solid teal anchor with white text, weight (620) and no resting underline. Hover darkens its background. The adjacent text action keeps the regular link treatment. Ordinary links thicken their underline on hover. Focus remains explicit on both links and buttons.

The copy control is a compact pale-teal button in the installation panel. JavaScript reveals it only when its required elements exist. Success changes its label to “Copied” and announces success through a polite live status. Clipboard failure selects the real command, changes the label to “Select command” and supplies keyboard-copy instructions. Preserve these actual states; there is no invented loading animation or disabled variant.

### Status Labels

Compact filled labels use observed green or pending amber, with descriptive words and a small, softly curved silhouette. They are informational text, not interactive chips. Do not apply button hover or focus behavior to them.

### Containers

The preview notice uses a tinted fill and wraps its explanation beneath its status on narrow screens. The coverage container pairs a white fill with a thin rule and preserves row labels in the mobile presentation. The installation panel is the blue-ink surface, with wrapping, selectable monospace commands and a reserved live-status line. It uses a subtle internal rule between installation and discovery commands. There are no input fields or reusable elevated cards in this implementation.

### Navigation

Identity and navigation sit on one horizontal row at wide widths. Navigation is plain teal text without resting underlines; hover adds an underline and focus uses the shared outline. Narrow navigation remains visible beneath the identity. A skip link appears at keyboard focus and leads to main content. Reading links pair a strong action title with a muted descriptive line and become a single column on narrow screens.

### Documentary Evidence

Use actual desktop imagery at its natural aspect ratio, with a concise caption that identifies what was observed. Preserve the caption as reading content rather than an overlay. This signature component carries the sole soft shadow.

### Motion

Anchor navigation scrolls smoothly. The reduced-motion preference changes scrolling to automatic. The current system has no CSS transition or animation duration tokens; hover and copy-status changes are immediate.

## Do's and Don'ts

### Do:

- **Do** preserve the readable Atkinson hierarchy and visible keyboard focus.
- **Do** keep evidence captions and explicit observed/pending words with their content.
- **Do** preserve source order and repeat coverage column labels in narrow layouts.
- **Do** keep installation text selectable and readable when JavaScript is unavailable.

### Don't:

- **Don't** add decorative shadows to ordinary sections or status labels.
- **Don't** turn the coverage display into an all-green support claim.
- **Don't** replace documentary imagery with simulated terminal activity.
- **Don't** introduce a second display typeface or a dark page theme without a deliberate system revision.

## Plain-language guidance

Lead with the user's task and say what setup involves. Explain a starting image
before using baseline, and a test computer before instance. VM software is an
engine; a model service is an AI provider. Keep exact developer commands and
contracts in linked reference guides. Green labels name a verified workflow and
keep the tested configuration and remaining checks beside it. Saving memory and
stopping for a cold restart remain distinct. Do not imply a graphical setup app.
