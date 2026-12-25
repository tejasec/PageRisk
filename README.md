# PageRisk

Calm, local-first Chrome Manifest V3 extension and companion web checker for spotting page vulnerabilities, explaining scam signals, and preventing risky actions before harm happens.

- **Live Web Checker & Simulator:** https://pagerisk.vercel.app
- **Chrome MV3 Extension (.zip):** [Download v1.0.0 Release](https://github.com/tejasec/PageRisk/releases/download/v1.0.0/pagerisk-extension.zip)

---

## Screenshots

### Web Checker — High-Risk Verdict, Evidence & Guided Actions
![PageRisk web checker showing a High Risk verdict, masked PII count, expandable evidence signals, guided next steps, and recent checks](./docs/screenshots/check-high-risk.png)

### Interactive Browser Scenario Simulator
![PageRisk live browser page simulator with 5 switchable scenarios and telemetry strip](./docs/screenshots/simulator-popup.png)

### Pre-Action Friction Modal (In-Page Extension Preview)
![PageRisk Shadow DOM pre-action friction modal pausing a cross-origin credential form submission](./docs/screenshots/friction-modal.png)

### Mobile Responsive Check View
<img src="./docs/screenshots/check-mobile.png" alt="PageRisk mobile view showing the single-column checker and High Risk verdict" width="320" />

---

## What It Does

- **Local-first vulnerability check (`<50 ms`):** Evaluates pages, links, emails, offers, and pasted messages across four pillars—**Credentials & Forms**, **Links & Domain**, **Page & 3rd-Party Surface**, and **Scam / Social Engineering**—with zero network requirement for detection.
- **Evidence-first risk breakdown:** Separates deterministic **Detected Facts** (`Strong`, `Moderate`, or `Context needed` with source tags) from optional **AI Interpretation**, paired with plain-English *What Bad Can Happen* summaries and scenario-tailored *What to Do* steps.
- **Pre-action friction:** Intercepts risky form submissions, suspicious link clicks, and sensitive field pastes with an isolated Shadow DOM confirmation modal before data leaves the browser. The floating in-page overlay stays **disabled by default** in both the web preview and extension settings until you turn it on.
- **PII & ID redaction:** Masks `<input>` values, emails, phone numbers, Aadhaar/PAN-like IDs, bank account numbers, payment cards, OTPs, and URL query tokens locally before any optional cloud review. **Local-Only Mode** is enabled by default on the web checker.
- **Optional Gemini AI review:** Supports user-supplied Gemini API keys (`gemini-3.5-flash-lite` default, configurable to `gemini-3.8-flash` or a custom model ID) for deeper text and uploaded screenshot analysis, with automatic fallback to local heuristics when no key is set or a request fails.
- **Calm light-first design:** Uses a neutral, high-contrast light palette by default with an optional dark-navy theme toggle in both the web app and extension popup.

---

## Quick Start

### Install the Chrome MV3 Extension (Unpacked)

1. Download and unzip [`pagerisk-extension.zip`](https://github.com/tejasec/PageRisk/releases/download/v1.0.0/pagerisk-extension.zip).
2. Open `chrome://extensions` in Chrome and enable **Developer mode**.
3. Click **Load unpacked** and select the unzipped folder.

The extension toolbar popup provides the live page briefing, trust allowlist, theme toggle, **Privacy & AI Settings** (API key, model selector, Local-Only Mode, and the optional **In-Page Overlay** toggle).

### Run Locally

Requires Node.js 20+.

```bash
git clone https://github.com/tejasec/PageRisk.git
cd PageRisk
npm install
npm test        # Run Vitest unit tests (heuristics, redactor, Gemini client)
npm run build   # Typecheck and build dist/sandbox/, dist/extension/, and pagerisk-extension.zip
npm run dev     # Start local Vite dev server for the web checker
```

---

## Architecture

A single TypeScript + Vite codebase builds both the web app (`dist/sandbox/`) and the unpacked Chrome MV3 extension (`dist/extension/` + `dist/sandbox/pagerisk-extension.zip`) from a shared core:

- `src/core/` — Deterministic detection engine (`heuristics.ts`), local PII/ID redactor (`redactor.ts`), Gemini REST client with fallback (`gemini.ts`), interactive scenarios (`scenarios.ts`), and shared types (`types.ts`).
- `src/ui/` — Shadow DOM isolated components: alert/pill overlay (`overlay.ts`), pre-action friction modal (`friction.ts`), and element trap highlighter (`highlighter.ts`).
- `src/extension/` — MV3 manifest (`manifest.json`), background service worker (`background.ts`), content script (`content.ts`), and toolbar popup (`popup.html`, `popup.css`, `popup.ts`).
- `src/sandbox/` — Standalone web checker and interactive scenario simulator (`index.html`, `main.ts`, `styles.css`).
- `scripts/build-extension.mjs` — Bundles the extension and packages `dist/sandbox/pagerisk-extension.zip`.
- `tests/` — Vitest suites covering heuristics, redaction, and Gemini fallback behavior.

---

## Privacy & Limitations

- **No backend database or tracking:** PageRisk has no server, account system, or analytics. Settings, trusted domains, theme choice, and recent web checks stay in local browser storage (`localStorage` / `chrome.storage.local`).
- **Local-Only Mode:** Leave **Local-Only Mode** checked (or omit an API key) to keep 100% of text and screenshot previews inside your browser.
- **No guarantees of 100% safety:** PageRisk never claims a page or message is `"100% safe"`. Clean checks report `"No strong scam signals found"` as a reminder to keep verifying payments, links, and unexpected requests independently.
- **Browser restrictions:** Chrome prevents extensions from running on internal pages such as `chrome://` or the Chrome Web Store, and cross-origin `<iframe>` internals remain inaccessible under browser Same-Origin Policy.

---

## License

Released under the [MIT License](./LICENSE).
