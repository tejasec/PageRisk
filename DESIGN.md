# PhishLens live website design

## Reference and capture

- Live page: [https://phishlens.dev/](https://phishlens.dev/)
- Captured on 2026-12-06 with a fresh Firecrawl scrape (`maxAge: 0`), requesting page text, HTML, branding data, images, and a full-page screenshot.
- The live response was successful (HTTP 200). The page content and markup were inspected; the screenshot was returned as a hosted image URL but its pixels were not available for direct visual inspection in this environment. Layout details below are grounded in the live HTML and its published stylesheet, and the branding fields are machine-extracted.
- The repository copy of the matching stylesheet is [site/style.css](site/style.css), and the page source is [site/index.html](site/index.html).

## Overall look and feel

A restrained, dark technical product site. It uses a near-black charcoal canvas, warm coral-orange accents, cool gray body copy, thin separators, small-radius panels, and compact monospaced labels. The layout favors readable editorial sections and evidence over decorative effects. There are no gradients, large shadows, or rounded “bubble” cards in the core system. Product screenshots and interface diagrams provide most of the visual detail.

## Design tokens

Values below come from the live site's CSS custom properties and component rules.

| Role | Value | Use |
|---|---|---|
| Page background | `#16181c` | Main canvas and form controls |
| Raised surface | `#1d2025` | Panels, image frames, code blocks |
| Deeper surface | `#252930` | Inline code, selected tabs, meter tracks |
| Divider / border | `#2c3037` | Section rules, panel borders, input outlines |
| Main text | `#e7e9ec` | Headings, brand, primary copy |
| Secondary text | `#a6acb5` | Body descriptions, nav, helper text |
| Muted text | `#8a919b` | Captions, quiet labels, inactive values |
| Accent | `#f08a5d` | Links, primary CTA, icons, metrics, focus ring |
| Accent text | `#16181c` | Text on coral CTA |
| Positive | `#6fcf8a` | Online status and safe result |
| Negative | `#f2877b` | Phishing / error result |
| Caution | `#e3b55b` | Warning state |
| Corner radius | `4px` | Buttons, inputs, panels, framed illustrations |
| Main content width | `1040px` | Centered page wrapper, with `28px` side padding |

The site declares a dark color scheme. Typography uses the system sans stack (`-apple-system`, BlinkMacSystemFont, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif); monospace labels and code use the system monospace stack. Body text is `16.5px` with `1.6` line-height. The hero heading scales with the viewport from `2.4rem` to `3.6rem`, with tight `1.04` line-height and negative tracking. Section headings scale from `1.4rem` to `1.7rem`.

## Page structure and layout

1. **Sticky header:** A 64px-high desktop bar with bottom border, left-aligned 28px icon and PhishLens wordmark, then right-aligned section links, language selector, and coral install button. It shares the page background rather than using a contrasting surface.
2. **Hero:** Spacious top padding (64px), left-aligned uppercase monospaced coral eyebrow, large narrow headline, muted lead paragraph limited to about 60 characters per line, CTA and small monospace server/version status. Beneath this is a nearly full-width product illustration inside a thin-bordered raised frame with a caption.
3. **Results:** A large coral percentage and explanatory text arranged on a shared baseline, followed by a compact evidence paragraph and expandable methodology note. A four-cell operational-stat strip uses raised background, hairline dividers, and large numeric values. On narrower screens it becomes a two-column grid.
4. **What it checks:** Intro paragraph followed by a five-row checklist. Each row pairs a coral outline icon and bold label with muted explanatory copy. A tall product popup illustration sits in a bordered frame alongside the list on wide screens; the attachment example spans the content width below it.
5. **Features:** Six concise feature items in a two-column grid, with outline icon, bold label, supporting text, and only top hairline dividers. It collapses to one column on smaller screens.
6. **How it works:** Four numbered rows with two-digit monospaced coral numbers, bold verbs, and muted descriptions.
7. **Interactive demo:** Two equal-width raised panels on desktop: input form on the left, result area on the right. The form uses a segmented text/file tab control, dark textarea or dashed upload target, quiet utility buttons, and a pale high-emphasis submit button. Panels stack below 860px.
8. **Why it exists:** Narrower, prose-focused section with a muted paragraph and small monospaced signature.
9. **Install:** Two-column instructions for extension and backend, with a code sample in a raised bordered block. The columns stack on narrower screens; store and GitHub actions follow.
10. **Footer:** Top border, subdued license line and compact links, wrapping as needed. A back-to-top control sits separately near the lower-right edge.

Sections are separated by a single `1px` divider and typically have `52px` vertical padding. The design uses generous whitespace around the hero, then denser, information-led sections. Most panels are distinguished by background and border, not shadows.

## Components and visual rules

- **Primary CTA:** Coral fill, dark text, semibold, 4px radius, 9×16px padding. Hover slightly brightens it.
- **Secondary/action buttons:** Raised dark fill, thin border, light text, compact padding. Strong form action uses the light text color as its fill and dark text.
- **Links:** Coral, with a 3px underline offset; hover thickens the underline.
- **Icons:** Custom 24px line icons with no fill, 1.7px stroke, rounded caps and joins. Accent color is used for checklist and upload icons.
- **Status:** Tiny green/gray dot plus monospace text; success, failure, and warning use green, coral-red, and amber respectively.
- **Data display:** Large tabular numerals; small explanatory labels underneath. Result meters use a 6px dark track with green/amber/red fills.
- **Inputs:** Same charcoal as the page, thin divider border, 4px radius, light text. Upload area uses a dashed muted border and centered content.
- **Accessibility treatment:** Visible focus uses a 2px coral outline with offset; reduced-motion preference slows the spinner. Text colors are intentionally high contrast against the dark background.

## Responsive behavior

- At `860px`, the check-list illustration, demo panels, and installation columns stack vertically.
- At `760px`, the desktop nav links hide (the brand, language control, and CTA remain), feature grid becomes one column, and the stat strip becomes two columns.
- At `700px`, checklist rows become a two-column icon/content arrangement.
- At `600px`, header height and CTA sizing shrink; the hero artwork switches to a dedicated mobile illustration.
- At `420px`, the header CTA is hidden, leaving the hero CTA as the main install action.

These breakpoints and behaviors are observed in the published CSS. The responsive screenshot itself was not separately captured.

## Image references

The live page exposes these content images, all used as product UI illustrations rather than decorative backgrounds:

- [Gmail verdict banners](https://phishlens.dev/img/gmail-verdicts.svg) — hero image; phishing and safe verdict examples.
- [Mobile Gmail verdict banners](https://phishlens.dev/img/gmail-verdicts-mobile.svg) — hero variant selected at 600px and below.
- [Extension popup](https://phishlens.dev/img/popup.svg) — tall scan-result panel beside the checks list.
- [Attachment results](https://phishlens.dev/img/attachments.svg) — wide illustration below the checks list.
- [PhishLens icon](https://phishlens.dev/icon.png) — header mark and favicon family.

## Guidance for a similar site

Keep the palette and component rhythm consistent: charcoal page, slightly lifted surfaces, fine cool-gray borders, coral used sparingly for action and emphasis, and green/red/amber reserved for states. Use one centered max-width wrapper; alternate dense evidence sections with larger breathing space. Prefer borders and typography hierarchy over shadows. Pair operational claims with compact evidence, and use clear product screenshots in lightly framed containers. Keep labels, statuses, and metrics in monospace while using a system sans family for prose. On mobile, collapse multi-column groups and keep only the most important header action visible.

## Evidence limits

The page's source CSS and HTML establish the listed tokens, structure, image placement, and breakpoints. Branding extraction reports the same dark/coral palette and system-font family. The captured full-page screenshot URL was not visually opened, so this document does not make pixel-level claims about screenshot rendering, transient states, or browser-specific font rasterization. No hover/focus states beyond the CSS rules, mobile screenshot, or alternate page theme were captured.
