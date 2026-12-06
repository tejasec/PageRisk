# AI Scam Shield — Design Document

**Date:** 2026-12-06  
**Event:** PromptWars x Sphoorthy Engineering College (Hack2Skill / Google for Developers – Build with AI)  
**Submission Window:** 06 Dec 2026, 10:00 AM – 11:59 PM IST (Solo)  
**Project Size:** Full project (Chrome MV3 Extension + Shared Detection/AI Core + Bundled Demo Sandbox)

---

## 1. Intent & Why

Traditional browser warnings (such as Chrome Safe Browsing) rely primarily on known URL blocklists. Newly registered phishing domains, lookalike checkout/login pages, fake UPI/giveaway offers, and social-engineering messages inside webmail or web-chat tabs regularly bypass blocklists—and generic "Dangerous site" screens neither explain *why* content is manipulative nor intercept impulsive clicks inside trusted apps.

**AI Scam Shield** is a live browser/page guard that:
1. **Detects** digital scams in real time using fast local DOM/URL/linguistic signals plus Gemini reasoning on suspicious content.
2. **Explains** the exact manipulation tactics and risky elements directly on the page in plain language.
3. **Prevents** harm through **pre-action friction** right before a user submits sensitive forms or clicks dangerous links.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **Live browser protection (Chrome MV3):** Guard standalone web pages (fake logins, deceptive payment/offer pages) and message/email surfaces inside webmail or web-chat tabs.
- **Instant, private two-stage pipeline:** Run deterministic DOM/URL/text checks locally in <50 ms so benign pages never leave the browser; escalate only flagged, PII-redacted snippets to Gemini for deep tactical analysis.
- **In-page clarity:** Render an isolated Shadow DOM alert card + inline highlights on offending phrases/links without breaking page layout.
- **Pre-action friction:** Intercept high/medium-risk form submissions, sensitive pastes, and flagged link clicks with an informed "Wait — this looks unsafe" confirmation step before the action executes.
- **Out-of-the-box judge demoability:** Include a bundled Demo Sandbox containing realistic scam scenarios and a safe control page—supporting both real extension testing and a zero-install interactive preview mode, plus deterministic fallback explanations when no Gemini API key is configured.

### Non-Goals
- Sending full browsing history or unflagged page DOMs to an external cloud backend.
- Building a persistent cloud backend, user accounts, telemetry database, or WHOIS/DNS crawler service.
- Inspecting cross-origin third-party `<iframe>` internals blocked by browser Same-Origin Policy, or scanning downloaded binary/PDF files.
- Permanently locking users out of pages without an explicit override option.

### Anti-Goals (Failure Conditions)
- **Alert fatigue:** Flagging legitimate login portals (e.g., `accounts.google.com`, `paypal.com`, `github.com`) or clean articles.
- **Blocking UI wait states:** Freezing page interaction or form interception while waiting on a remote LLM API response.
- **Secret leakage:** Forwarding raw typed passwords, OTPs, card numbers, emails, phone numbers, or URL auth tokens to Gemini.
- **CSS bleed:** Breaking host site styling or having host CSS obscure the warning/friction overlay.

---

## 3. Constraints

- **Timeline:** Solo hackathon build; implementation, unit tests, and live Chromium verification must finish cleanly well before **11:59 PM IST on 06 Dec 2026**.
- **Manifest V3 Compliance:** No remote executable code; API calls happen only in the isolated extension background service worker (never in untrusted page scripts); all injected page UI uses `textContent` and Shadow DOM isolation.
- **Zero-Key Resilience:** Judges must be able to experience alerts, explanations, highlights, and pre-action friction immediately even without adding a Gemini API key, while configuring a Gemini key unlocks rich LLM tactic analysis and safe-reply suggestions.

---

## 4. Approaches Considered

| Approach | How It Works | Tradeoffs | Decision |
| --- | --- | --- | --- |
| **1. Local-First Chrome Extension (MV3) + Gemini API + Bundled Demo Sandbox** | Instant local DOM/URL scanner arms friction immediately; background worker sends sanitized flagged snippets to Gemini (with local fallback); bundled web playground tests real extension & offers zero-install preview. | Fast, private, works with or without a key, easy for judges to verify; skips server-side WHOIS/redirect lookups to avoid backend deployment overhead. | **Chosen** |
| **2. Thin Chrome Extension + Hosted Backend Risk API** | Extension ships DOM/URL payloads to a Node server for redirect/DNS checks + Gemini calls. | Keeps API key server-side and enables CORS-free redirect checks, but adds deployment risk, latency before friction arms, and off-device data exposure. | Rejected |
| **3. 100% Standalone Client Extension (Rules + Chrome Built-in AI)** | Pure MV3 extension using heuristics and experimental `LanguageModel` (Gemini Nano) with no external API or demo site. | Maximum locality, but Chrome Built-in AI requires special browser flags/model downloads missing on most judge machines, and lacks a guided demo testbed. | Rejected |

---

## 5. System Architecture & Components

### 5.1 Design Calls Made on Your Behalf
*(Highlighted for easy review—override any of these if preferred)*
- **Tech stack:** TypeScript + Vite + Vitest + Playwright (Chromium) in a single project workspace under `AI Scam Shield/`, producing two build outputs from one shared core: `dist/extension/` (unpacked Chrome MV3 extension) and `dist/sandbox/` (static Demo Sandbox site).
- **Shared engine (`src/core/`):** Both the Chrome extension and the Demo Sandbox's zero-install preview import the exact same detection, redaction, and scoring engine so behavior never drifts.
- **Webmail vs. Standalone Page Distinction:** On trusted webmail/chat hosts (e.g., `mail.google.com`, `web.whatsapp.com`, or Sandbox webmail/chat containers), the scanner evaluates message containers independently rather than flagging the trusted host domain itself.
- **Gemini Key Handling:** Extension Options/Popup accepts a user-provided Gemini API key stored in `chrome.storage.local`, plus an optional localhost proxy toggle (`http://localhost:8787/api/analyze`) for safe screen-share demos without exposing a key in browser storage.
- **Graceful Override & Allowlist:** Friction modals default focus to **Cancel & Stay Safe** while keeping **Proceed Anyway** accessible; the alert card includes **Trust This Domain** (persisted in `chrome.storage.local` allowlist).

### 5.2 Module Architecture

```text
+-----------------------------------------------------------------------+
|                       Shared Core (src/core/)                         |
|  - heuristics.ts: URL/brand lookalike, link mismatch, form/OTP checks,|
|                   psychological tactic scoring + phrase spans         |
|  - redactor.ts:   strips form input values, PII, auth query tokens    |
|  - gemini.ts:     structured JSON prompt + safe parser + fallback     |
|  - scenarios.ts:  built-in scam & safe control definitions for sandbox|
+-----------------------+-------------------------------+---------------+
                        |                               |
          imports directly                    imports directly
                        v                               v
+-----------------------------------+   +-------------------------------+
|   Chrome MV3 Extension            |   | Bundled Demo Sandbox          |
|   (src/extension/)                |   | (src/sandbox/)                |
|                                   |   |                               |
|  Content Script:                  |   |  Real HTML/DOM Scenario Pages:|
|  - DOM/Message extraction         |   |  1. Fake Bank/PayPal Login    |
|  - Instant Stage 1 scoring (<50ms)|   |  2. Fake UPI/Prize Offer      |
|  - Shadow DOM Alert Card          |   |  3. Webmail Phishing Email    |
|  - Inline Phrase/Link Highlighter |   |  4. Scam Job/Chat Thread      |
|  - Capture-phase Friction Modal   |   |  5. Safe Control Page         |
|  - Debounced MutationObserver     |   |                               |
|                                   |   |  + Zero-Install Preview Toggle|
|  Background Service Worker:       |   |    (runs Shadow-DOM-like UI + |
|  - Stage 2 Gemini REST calls      |   |     same core engine in-page) |
|  - URL+content hash cache         |   +-------------------------------+
|  - Badge updates & domain trust   |
|                                   |
|  Popup & Options Pages:           |
|  - Current tab risk & reasons     |
|  - API key, proxy URL, allowlist  |
+-----------------------------------+
```

### 5.3 Two-Stage Detection & Scoring Flow

1. **Stage 1 — Local Instant Scanner (`<50 ms`, 100% in-browser):**
   - **URL & Brand Integrity:** Detects Punycode (`xn--`), homoglyphs, suspicious subdomains (`brand.com.verify-x.top`), raw IP hosts, `@` URL credentials, and brand typosquatting against common targeted brands/payment services when the registered domain does not match official domains.
   - **Link & Anchor Mismatch:** Flags `<a>` tags whose visible text resembles a URL/domain different from `href`, or links using deceptive redirects/`javascript:`.
   - **Form & Sensitive Field Risk:** Flags password, OTP/PIN, or payment card fields on HTTP pages, cross-origin form `action` targets, or brand-mismatched domains.
   - **Manipulation Tactics (with exact text spans):** Scores weighted cues across four categories:
     - *Artificial Urgency / Fear* (account suspension, KYC expiry deadlines, legal threats)
     - *Unrealistic Reward / Fake Offer* (lottery/cashback claims, "pay small fee / enter PIN to receive")
     - *Credential / OTP Harvesting* (asking for OTP, CVV, PIN, remote-access code)
     - *Authority Impersonation* (HR/CEO urgent transfer, bank compliance, parcel customs hold)
   - **Thresholds:**
     - `0–24` (**SAFE**): Silent on page; green extension badge.
     - `25–54` (**CAUTION**): Compact warning banner + highlights; pre-action friction on risky submits/links.
     - `55–100` (**HIGH RISK**): Full alert card + inline highlights + pre-action friction on credential/payment forms, sensitive pastes, and flagged outbound links.
   - **False-Positive Damping:** Known official domains on a curated allowlist (and user-trusted domains) skip host-domain phishing penalties; when running on webmail/chat UIs, scanning scopes to message bodies and links inside those messages.

2. **Stage 2 — Privacy-Redacted Gemini Analysis (Async, Background Worker):**
   - Triggered only when Stage 1 score ≥ `25` (or when the user manually clicks **Deep Scan Page** from the extension popup).
   - `redactor.ts` strips all form `<input>` values, emails, phone numbers, card/account digit sequences, and sensitive query params, capping visible context size.
   - Service worker caches results by `(normalizedUrl + contentHash)` to prevent duplicate API calls during DOM mutations.
   - Calls Gemini `generateContent` requesting strict JSON:
     - `riskLevel`: `"safe" | "caution" | "high"`
     - `scamType`: short label (e.g., `"Credential Phishing"`, `"Advance-Fee / UPI Scam"`)
     - `summary`: 1–2 sentence plain-English explanation
     - `tactics`: array of `{ tactic, quote, explanation }` (used to refine inline highlights)
     - `safeActions`: 2–3 concrete user steps (plus optional `safeReply` for message/email scams)
   - Stage 2 can upgrade explanations, add quoted inline highlights, or adjust the final verdict (while never silently disabling Stage 1 hard structural warnings like a cross-origin password form without noting why).
   - If no Gemini API key/proxy is present or the call fails, Stage 1's deterministic explanation generator populates the exact same UI card structure cleanly.

### 5.4 In-Page Alert Card, Inline Highlights & Pre-Action Friction

- **Shadow DOM Overlay (`overlay.ts`):** Mounted as a fixed corner card with keyboard focus management (`Escape` minimizes, never steals focus unexpectedly while typing). Displays Risk Level, Scam Type, bulleted reasons ("Why this looks risky"), `Highlight Traps` toggle, `Safe Next Steps`, `Trust This Site` / `Dismiss`, and analysis source badge (`Local Guard` / `Gemini AI`).
- **Inline Highlights (`highlighter.ts`):** Safely wraps matched dangerous phrases and mismatched links using non-destructive DOM range/text-node wrapping (`data-scam-shield-mark`), showing a concise hover tooltip explaining the specific red flag.
- **Pre-Action Friction (`friction.ts`):** Capture-phase listeners intercept:
  - `submit` on forms inside Caution/High-Risk pages (or any form with cross-origin/HTTP password/payment fields).
  - `click` on flagged outbound/mismatched links or suspicious CTA buttons (`Claim Now`, `Verify Account`).
  - `paste` into password/OTP/card inputs on flagged pages.
  - Displays a Shadow DOM confirmation modal listing the concrete danger (e.g., *"This login form sits on `paypa1-verify.example`, not `paypal.com`."*), with **[Cancel & Stay Safe]** (primary) and **[Proceed Anyway (Once)]** (secondary).

---

## 6. Error Handling & Edge Cases

- **No Gemini API key / Offline / Rate limit:** Automatically falls back to Stage 1 local explanations with a discreet status note in the card (`Local Guard active — add Gemini key in Settings for AI deep dive`).
- **Dynamic SPAs (Gmail, React sites):** Debounced `MutationObserver` (400 ms) re-evaluates meaningful text/form changes without re-alerting if the user already dismissed that exact content hash.
- **Malicious / malformed page HTML:** Strict `textContent`-only rendering inside Shadow DOM; zero `eval` or HTML injection from page content or LLM JSON strings.
- **False-positive recovery:** User can click `Proceed Anyway` for one action or `Trust This Domain` to pause alerts on that site (reversible anytime from the extension popup/options).

---

## 7. Verification Strategy

- **Unit Tests (Vitest):**
  - `heuristics.test.ts`: Lookalike domains, Punycode, link-text mismatch, cross-origin password forms, urgency/UPI/OTP phrases, webmail message-container scoping, and low false positives on clean/official sites.
  - `redactor.test.ts`: Guarantees passwords, emails, phone numbers, card numbers, and URL tokens are redacted before leaving the browser.
  - `gemini.test.ts`: Validates strict JSON parsing, malformed-response handling, and automatic fallback to local explanations.
- **Live Browser E2E Verification (Playwright + Chromium with unpacked MV3 extension):**
  - Build `dist/extension` and `dist/sandbox`.
  - Launch Chromium with `--load-extension=dist/extension` against the served Demo Sandbox.
  - Verify end-to-end on real rendered pages:
    1. Phishing login & fake UPI offer trigger the Shadow DOM alert card + inline highlights.
    2. Submitting the phishing form is intercepted by the pre-action friction modal (`submit` prevented), and clicking **Cancel & Stay Safe** prevents navigation while **Proceed Anyway** permits submission.
    3. Safe control page produces zero alert card injection.
    4. Zero-install Sandbox preview toggle works independently without the extension loaded.

---

## 8. Left to the Builder

- Exact bundler/build config (`vite.config.ts` / multi-entry MV3 manifest copy script) and CSS styling details inside Shadow DOM / popup / sandbox UI.
- Exact Gemini model identifier (configurable default such as `gemini-2.5-flash` with user-editable model override in Options).
- Specific curated brand-domain table entries and regex weights (tuned against the Vitest benign/scam test suite).
- Optional minimal `dev-proxy.mjs` script for reading `GEMINI_API_KEY` from environment variables during a live screen-share demo.
