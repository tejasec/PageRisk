# PageRisk — AI Scam Shield & Live Web Vulnerability Guard

> **PromptWars x Sphoorthy Engineering College** (Hack2Skill / Google for Developers – Build with AI)  
> **Live Hub, Checker & Simulator (Vercel):** https://pagerisk.vercel.app  
> **Chrome MV3 Extension (.zip):** [Download v1.0.0 Release Bundle](https://github.com/tejasec/PageRisk/releases/download/v1.0.0/pagerisk-extension.zip) · [Direct Vercel Zip](https://pagerisk.vercel.app/pagerisk-extension.zip)  
> **Demo Video (2 min):** `[ADD_DEMO_VIDEO_LINK_HERE]`  
> **Screenshots:** `[ADD_SCREENSHOT_CHECK.png]` · `[ADD_SCREENSHOT_POPUP.png]` · `[ADD_SCREENSHOT_FRICTION.png]`

**PageRisk** is a calm decision-support **Chrome Manifest V3 extension** and companion web checker that works across any webpage, link, message, email, offer, or screenshot—answering three questions in seconds: **Is this risky? Why? What should I do now?**

---

## Problem Statement Alignment

| Scam Vector | Detect (4-Pillar Local + Gemini) | Explain (Calm Progressive Cards) | Prevent (Pre-Action Friction) |
| --- | --- | --- | --- |
| **Phishing Messages** (SMS / WhatsApp / DMs) | Flags urgency/OTP hooks, registration-fee demands, and shortened links (`bit.ly`, etc.) | Separates **Detected Facts** (`Strong` / `Moderate` / `Context needed` + source badges) from **AI Interpretation** | Intercepts clicks on suspicious CTA links before leaving the page |
| **Fraudulent Websites** (Fake Bank / HTTP Portals) | Detects lookalike domains (`paypa1`), Punycode, `@` URL tricks, unencrypted HTTP forms, hidden autofill traps, and 3rd-party script surface | Displays plain-English **What Bad Can Happen** cards (*Account Takeover*, *Network Eavesdropping*) | Blocks risky `submit` and sensitive `paste` events with a consequence-explicit **[Do not proceed (Stay safe)]** modal |
| **Fake Offers** (UPI Cashback / Prize Scams) | Spots fake prize countdowns, `"enter UPI PIN to receive"` traps, and `₹1 verification fee` patterns | Tailors **What to do** steps (verify in official UPI/bank app, never enter PIN to receive) | Halts form submission and claim clicks before credentials/PINs leave |
| **Suspicious Emails** (Webmail Phishing) | Evaluates message containers inside trusted hosts (`mail.google.com`) independently of the host domain | Reveals disguised destination URLs (`hxxps://...`) and authority impersonation | Intercepts spoofed `<a>` links whose visible text hides a different `href` domain |
| **Social Engineering** (Advance-Fee / Impersonation) | Scores 4 manipulation tactic groups with official-domain damping; never overpromises (`"No strong scam signals found"`, never `"100% safe"`) | Quiet `PageRisk` corner pill on low-exposure sites; expandable **Technical Details** drawer | Forces an informed pause-and-confirm step before high-risk actions execute |

---

## Architecture Overview

1. **4-Pillar Local Engine (`src/core/heuristics.ts`, <50 ms):**  
   Evaluates **Credentials & Forms**, **Links & Domain**, **Page & 3rd-Party Surface**, and **Scam / Social Engineering**, assigning signal strengths (`Strong`, `Moderate`, `Context needed`), source tags (`URL signals`, `Domain signals`, `Language patterns`, `Page structure`), inferred scenario (`phishing`, `upi-kyc`, `fake-job`, `investment-crypto`, `counterfeit-shopping`, `romance-scam`, `impersonation`), and tailored guided steps.
2. **Privacy Redactor & Local-Only Mode (`src/core/redactor.ts`):**  
   Masks `<input>` values, emails, phone numbers, Aadhaar/PAN-like IDs, bank account numbers, payment cards, OTPs, and URL query tokens before optional cloud review—with an explicit **Local-Only Mode** toggle.
3. **Gemini Deep & Multimodal Review (`src/core/gemini.ts`):**  
   Calls Gemini (`gemini-3.5-flash-lite` default, configurable to `gemini-3.8-flash` or custom model) for text or uploaded screenshots when Local-Only Mode is off and a key is set, with deterministic Stage 1 fallback.
4. **Chrome MV3 Extension & Companion Hub (`src/extension/`, `src/ui/`, `src/sandbox/`):**  
   - **Check Workspace:** Unified tabs (**Paste message** | **Check link** | **Upload screenshot** | **Check email** | **Check offer/listing**), **Analyze for scams** CTA, progressive 4-card results, **[Copy safe advice]**, **[Report scam]** evidence download, local feedback bar, and **Recent checks**.
   - **Live Extension + Simulator:** Side-by-side popup preview, 5 realistic scenarios, **Privacy Inspector**, Shadow DOM Alert Card / Safe Pill, and Pre-Action Friction.

---

## 30-Second Judge Guide

### Option A: Live Vercel Hub & Checker (Zero Install)
1. Open https://pagerisk.vercel.app (or run `npm run dev` locally).
2. Use the top **Check** section to analyze messages, links, emails, offers, or blurred screenshots—or click one of the quick examples.
3. Scroll to the **Live Browser Extension & Vulnerability Simulator** to test all 5 live webpage scenarios and the side-by-side **PageRisk** popup preview.

### Option B: Install the Chrome MV3 Extension (`.zip`)
1. Download the extension zip from [GitHub Releases](https://github.com/tejasec/PageRisk/releases/download/v1.0.0/pagerisk-extension.zip) or click **Download Chrome Extension (.zip)** at https://pagerisk.vercel.app/pagerisk-extension.zip, then unzip it.
2. Open `chrome://extensions`, enable **Developer mode**, and click **Load unpacked** on the unzipped folder.
3. Reload the PageRisk Hub (`Live Chrome Extension Detected`) or browse any live site.

---

## Local Development & Verification

```bash
npm install
npm test        # Runs Vitest unit tests (heuristics, redactor, Gemini client)
npm run build   # Typechecks & builds dist/sandbox/, dist/extension/, and pagerisk-extension.zip
npm run dev     # Starts local Vite dev server
```
