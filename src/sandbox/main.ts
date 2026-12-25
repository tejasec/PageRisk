import {
  analyzeWithGemini,
  buildFallbackAnalysis,
  DEFAULT_GEMINI_MODEL,
  GEMINI_MODEL_OPTIONS,
} from '../core/gemini';
import { analyzePage, getRiskCopy } from '../core/heuristics';
import { buildRedactedPayload } from '../core/redactor';
import { SCENARIOS } from '../core/scenarios';
import type {
  AnalysisResult,
  HeuristicResult,
  RedactedPayload,
  RiskLevel,
  ScenarioDefinition,
} from '../core/types';
import { attachPreActionFriction, type FrictionController } from '../ui/friction';
import { createAlertOverlay, type OverlayController } from '../ui/overlay';

declare global {
  interface Window {
    __PAGERISK_EXT__?: boolean;
  }
}

const KEY_STORAGE = 'pagerisk_gemini_key';
const MODEL_STORAGE = 'pagerisk_gemini_model';
const LOCAL_ONLY_STORAGE = 'pagerisk_local_only';
const RECENT_CHECKS_STORAGE = 'pagerisk_recent_checks';
const THEME_STORAGE = 'pagerisk_theme';

type CheckMode = 'message' | 'link' | 'screenshot' | 'email' | 'offer';

interface RecentCheckEntry {
  id: string;
  mode: CheckMode;
  url: string;
  text: string;
  riskLevel: RiskLevel;
  headline: string;
  summary: string;
  timestamp: string;
}

const SAMPLE_PRESETS: Record<string, { mode: CheckMode; url: string; text: string }> = {
  'kyc-sms': {
    mode: 'message',
    url: 'https://hdfc-kyc-update.top/verify?token=u912secret',
    text: 'Dear customer, your HDFC bank account KYC will be blocked today. Share your OTP within 2 hours at bit.ly/hdfc-kyc-update or call +91 98765 43210. PAN ABCDE1234F.',
  },
  'job-dm': {
    mode: 'message',
    url: 'https://web.whatsapp.com/',
    text: 'Hello from Binance VIP Desk! You are selected for guaranteed earnings ₹4,500/day. Deposit 0.05 ETH to unlock your payout wallet and pay a verification fee.',
  },
  'safe-receipt': {
    mode: 'email',
    url: 'https://amazon.in/gp/your-account/order-details',
    text: 'Your order #402-1192831 for USB-C Hub has been shipped and arrives Tuesday. View tracking updates anytime inside your official Amazon orders dashboard.',
  },
};

const CHECK_LABELS: Record<CheckMode, { label: string; placeholder: string }> = {
  message: {
    label: 'Suspicious SMS or chat message',
    placeholder: 'Paste the SMS, WhatsApp, or Telegram message here...',
  },
  link: {
    label: 'Optional message context around this link',
    placeholder: 'Optional: paste any text that came with the link...',
  },
  screenshot: {
    label: 'Optional text or note from the screenshot',
    placeholder: 'Optional: describe what the screenshot asks you to do (or leave blank)...',
  },
  email: {
    label: 'Suspicious email body',
    placeholder: 'Paste the email text (without passwords or private keys)...',
  },
  offer: {
    label: 'Offer, prize, or listing details',
    placeholder: 'Paste the job offer, prize notice, or product listing copy...',
  },
};

// Header & Settings Controls
const extStatusPill = document.getElementById('ext-status-pill') as HTMLElement;
const extStatusText = document.getElementById('ext-status-text') as HTMLElement;
const themeToggleBtn = document.getElementById('theme-toggle-btn') as HTMLButtonElement;
const previewToggleChip = document.getElementById('preview-toggle-chip') as HTMLElement;
const previewToggle = document.getElementById('preview-toggle') as HTMLInputElement;
const previewLabel = document.getElementById('preview-mode-label') as HTMLElement;
const localOnlyToggle = document.getElementById('local-only-toggle') as HTMLInputElement;
const geminiKeyInput = document.getElementById('gemini-key-input') as HTMLInputElement;
const geminiModelSelect = document.getElementById('gemini-model-select') as HTMLSelectElement;
const geminiCustomModelInput = document.getElementById('gemini-custom-model') as HTMLInputElement;

// Simulator Telemetry & Privacy Controls
const verdictPillEl = document.getElementById('verdict-pill') as HTMLElement;
const scanTimeBadgeEl = document.getElementById('scan-time-badge') as HTMLElement;
const redactedCountBadgeEl = document.getElementById('redacted-count-badge') as HTMLElement;
const scanMetaEl = document.getElementById('scan-meta') as HTMLElement;
const privacyToggleBtn = document.getElementById('privacy-toggle-btn') as HTMLButtonElement;
const privacyCloseBtn = document.getElementById('privacy-close-btn') as HTMLButtonElement;
const privacyDrawer = document.getElementById('privacy-drawer') as HTMLElement;
const privacyCountsEl = document.getElementById('privacy-counts') as HTMLElement;
const privacyPayloadEl = document.getElementById('privacy-payload') as HTMLElement;

// Check Workspace Elements
const checkModeTabsEl = document.getElementById('check-mode-tabs') as HTMLElement;
const checkUrlInput = document.getElementById('check-url-input') as HTMLInputElement;
const checkTextLabel = document.getElementById('check-text-label') as HTMLLabelElement;
const checkTextInput = document.getElementById('check-text-input') as HTMLTextAreaElement;
const checkScreenshotGroup = document.getElementById('check-screenshot-group') as HTMLElement;
const checkImageInput = document.getElementById('check-image-input') as HTMLInputElement;
const blurPreviewToggle = document.getElementById('blur-preview-toggle') as HTMLInputElement;
const screenshotPreviewWrap = document.getElementById('screenshot-preview-wrap') as HTMLElement;
const screenshotPreviewImg = document.getElementById('screenshot-preview-img') as HTMLImageElement;
const screenshotStatusNote = document.getElementById('screenshot-status-note') as HTMLElement;
const analyzeScamsBtn = document.getElementById('analyze-scams-btn') as HTMLButtonElement;
const checkRedactionPreview = document.getElementById('check-redaction-preview') as HTMLElement;
const checkEmptyState = document.getElementById('check-empty-state') as HTMLElement;
const checkResultsArea = document.getElementById('check-results-area') as HTMLElement;
const resultVerdictCard = document.getElementById('result-verdict-card') as HTMLElement;
const resultEvidenceCard = document.getElementById('result-evidence-card') as HTMLElement;
const resultActionsCard = document.getElementById('result-actions-card') as HTMLElement;
const resultTechDrawer = document.getElementById('result-tech-drawer') as HTMLElement;
const recentChecksList = document.getElementById('recent-checks-list') as HTMLElement;
const clearRecentBtn = document.getElementById('clear-recent-btn') as HTMLButtonElement;

// Simulator Elements
const tabsEl = document.getElementById('scenario-tabs') as HTMLElement;
const stageEl = document.getElementById('sandbox-stage') as HTMLElement;
const urlDisplayEl = document.getElementById('virtual-url-display') as HTMLElement;
const lockIconEl = document.getElementById('lock-icon') as HTMLElement;
const scenarioDescEl = document.getElementById('scenario-desc') as HTMLElement;
const deepScanBtn = document.getElementById('deep-scan-btn') as HTMLButtonElement;
const actionToastEl = document.getElementById('action-toast') as HTMLElement;

// Side-by-side Extension Popup Preview Elements
const simDomainLabelEl = document.getElementById('sim-domain-label') as HTMLElement;
const simTlsBadgeEl = document.getElementById('sim-tls-badge') as HTMLElement;
const simStatusBadgeEl = document.getElementById('sim-status-badge') as HTMLElement;
const simVerdictHeadlineEl = document.getElementById('sim-verdict-headline') as HTMLElement;
const simSourcePillEl = document.getElementById('sim-source-pill') as HTMLElement;
const simScoreBarEl = document.getElementById('sim-score-bar') as HTMLElement;
const simExposureSummaryEl = document.getElementById('sim-exposure-summary') as HTMLElement;
const simPillarsGridEl = document.getElementById('sim-pillars-grid') as HTMLElement;
const simConsequencesListEl = document.getElementById('sim-consequences-list') as HTMLElement;
const simHighlightBtn = document.getElementById('sim-highlight-btn') as HTMLButtonElement;
const simTrustBtn = document.getElementById('sim-trust-btn') as HTMLButtonElement;

let activeCheckMode: CheckMode = 'message';
let uploadedImageBase64: string | undefined;
let uploadedImageMimeType: string | undefined;

let activeScenario: ScenarioDefinition = SCENARIOS[0]!;
let currentHeuristic: HeuristicResult | null = null;
let currentAnalysis: AnalysisResult | null = null;
let currentRedacted: RedactedPayload | null = null;
let highlightsEnabled = true;
const trustedDomains = new Set<string>();

let overlay: OverlayController | null = null;
let friction: FrictionController | null = null;

function applyTheme(theme: 'light' | 'dark'): void {
  if (theme === 'dark') {
    document.documentElement.setAttribute('data-theme', 'dark');
    themeToggleBtn.textContent = 'Light mode';
  } else {
    document.documentElement.removeAttribute('data-theme');
    themeToggleBtn.textContent = 'Dark mode';
  }
  if (currentHeuristic && currentAnalysis) {
    renderPopupPreview(currentHeuristic, currentAnalysis);
  }
}

themeToggleBtn.addEventListener('click', () => {
  const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
  const next = isDark ? 'light' : 'dark';
  localStorage.setItem(THEME_STORAGE, next);
  applyTheme(next);
});

function initSettings(): void {
  const savedTheme = localStorage.getItem(THEME_STORAGE) === 'dark' ? 'dark' : 'light';
  applyTheme(savedTheme);
  previewToggle.checked = false;

  const savedKey = localStorage.getItem(KEY_STORAGE) ?? '';
  geminiKeyInput.value = savedKey;

  const savedLocalOnly = localStorage.getItem(LOCAL_ONLY_STORAGE);
  localOnlyToggle.checked = savedLocalOnly !== null ? savedLocalOnly === 'true' : !savedKey;

  const savedModel = localStorage.getItem(MODEL_STORAGE)?.trim() || DEFAULT_GEMINI_MODEL;
  if ((GEMINI_MODEL_OPTIONS as readonly string[]).includes(savedModel)) {
    geminiModelSelect.value = savedModel;
    geminiCustomModelInput.classList.add('hidden');
  } else {
    geminiModelSelect.value = '__custom__';
    geminiCustomModelInput.value = savedModel;
    geminiCustomModelInput.classList.remove('hidden');
  }
}

function getSelectedModel(): string {
  if (geminiModelSelect.value === '__custom__') {
    return geminiCustomModelInput.value.trim() || DEFAULT_GEMINI_MODEL;
  }
  return geminiModelSelect.value || DEFAULT_GEMINI_MODEL;
}

geminiKeyInput.addEventListener('change', () => {
  const val = geminiKeyInput.value.trim();
  if (val) {
    localStorage.setItem(KEY_STORAGE, val);
  } else {
    localStorage.removeItem(KEY_STORAGE);
  }
});

localOnlyToggle.addEventListener('change', () => {
  localStorage.setItem(LOCAL_ONLY_STORAGE, String(localOnlyToggle.checked));
});

geminiModelSelect.addEventListener('change', () => {
  if (geminiModelSelect.value === '__custom__') {
    geminiCustomModelInput.classList.remove('hidden');
    geminiCustomModelInput.focus();
  } else {
    geminiCustomModelInput.classList.add('hidden');
    localStorage.setItem(MODEL_STORAGE, geminiModelSelect.value);
  }
});

geminiCustomModelInput.addEventListener('change', () => {
  localStorage.setItem(MODEL_STORAGE, getSelectedModel());
});

// Handshake detection
function isExtensionPresent(): boolean {
  return Boolean(
    window.__PAGERISK_EXT__ ||
      document.documentElement.dataset.pageriskExt === 'active' ||
      document.documentElement.dataset.pageriskExt === 'true',
  );
}

function syncExtensionDetection(): void {
  if (isExtensionPresent()) {
    previewToggle.checked = false;
    previewToggle.disabled = true;
    previewLabel.textContent = 'Extension Handshake OK';
    previewToggleChip.classList.add('hidden');
    extStatusPill.classList.add('live');
    extStatusText.textContent = 'Live extension';
    overlay?.destroy();
    friction?.destroy();
    overlay = null;
    friction = null;
  } else {
    previewToggle.disabled = false;
    previewLabel.textContent = 'Chrome Extension Preview (before downloading)';
    previewToggleChip.classList.remove('hidden');
    extStatusPill.classList.remove('live');
    extStatusText.textContent = 'Preview mode';
  }
}

// ==========================================
// Calm "Check" Workspace Logic
// ==========================================
function switchCheckMode(mode: CheckMode): void {
  activeCheckMode = mode;
  checkModeTabsEl.querySelectorAll('.seg-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.getAttribute('data-mode') === mode);
  });
  const cfg = CHECK_LABELS[mode];
  checkTextLabel.textContent = cfg.label;
  checkTextInput.placeholder = cfg.placeholder;
  checkScreenshotGroup.classList.toggle('hidden', mode !== 'screenshot');
}

checkModeTabsEl.querySelectorAll('.seg-tab').forEach((btn) => {
  btn.addEventListener('click', () => {
    const mode = (btn.getAttribute('data-mode') as CheckMode) || 'message';
    switchCheckMode(mode);
  });
});

document.querySelectorAll<HTMLButtonElement>('.sample-chip').forEach((chip) => {
  chip.addEventListener('click', () => {
    const key = chip.getAttribute('data-sample') ?? '';
    const preset = SAMPLE_PRESETS[key];
    if (!preset) return;
    switchCheckMode(preset.mode);
    checkUrlInput.value = preset.url;
    checkTextInput.value = preset.text;
    void runCalmCheck();
  });
});

checkImageInput.addEventListener('change', () => {
  const file = checkImageInput.files?.[0];
  if (!file) {
    uploadedImageBase64 = undefined;
    uploadedImageMimeType = undefined;
    screenshotPreviewWrap.classList.add('hidden');
    return;
  }

  const reader = new FileReader();
  reader.onload = () => {
    const dataUrl = String(reader.result ?? '');
    screenshotPreviewImg.src = dataUrl;
    screenshotPreviewWrap.classList.remove('hidden');
    const commaIdx = dataUrl.indexOf(',');
    if (commaIdx > 0) {
      uploadedImageBase64 = dataUrl.slice(commaIdx + 1);
      uploadedImageMimeType = file.type || 'image/png';
    }
    screenshotStatusNote.textContent = localOnlyToggle.checked
      ? 'Local-Only Mode is ON: screenshot stays 100% in your browser.'
      : geminiKeyInput.value.trim()
        ? 'Screenshot ready for optional Gemini multimodal review.'
        : 'No Gemini key configured: screenshot preview stays local; paste any text below for instant checks.';
  };
  reader.readAsDataURL(file);
});

blurPreviewToggle.addEventListener('change', () => {
  screenshotPreviewImg.classList.toggle('blurred', blurPreviewToggle.checked);
});

function loadRecentChecks(): RecentCheckEntry[] {
  try {
    const raw = localStorage.getItem(RECENT_CHECKS_STORAGE);
    const parsed = raw ? (JSON.parse(raw) as RecentCheckEntry[]) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveRecentCheck(entry: RecentCheckEntry): void {
  const list = loadRecentChecks().filter((item) => item.id !== entry.id);
  const updated = [entry, ...list].slice(0, 5);
  localStorage.setItem(RECENT_CHECKS_STORAGE, JSON.stringify(updated));
  renderRecentChecks();
}

function renderRecentChecks(): void {
  const list = loadRecentChecks();
  while (recentChecksList.firstChild) recentChecksList.firstChild.remove();

  if (list.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'mono-muted';
    empty.textContent = 'No recent checks yet.';
    recentChecksList.append(empty);
    return;
  }

  for (const item of list) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'recent-item';

    const left = document.createElement('div');
    left.className = 'recent-left';

    const icon = item.riskLevel === 'high' ? '⚠️' : item.riskLevel === 'caution' ? '❓' : '🛡️';
    const chip = document.createElement('span');
    chip.className = `recent-chip ${item.riskLevel}`;
    chip.textContent = `${icon} ${getRiskCopy(item.riskLevel).label}`;

    const summary = document.createElement('span');
    summary.className = 'recent-summary';
    summary.textContent = `${item.headline} — ${item.summary}`;

    const time = document.createElement('span');
    time.className = 'mono-muted';
    time.textContent = item.timestamp;

    left.append(chip, summary);
    btn.append(left, time);
    btn.addEventListener('click', () => {
      switchCheckMode(item.mode);
      checkUrlInput.value = item.url;
      checkTextInput.value = item.text;
      void runCalmCheck();
    });
    recentChecksList.append(btn);
  }
}

clearRecentBtn.addEventListener('click', () => {
  localStorage.removeItem(RECENT_CHECKS_STORAGE);
  renderRecentChecks();
});

function renderCheckResults(
  heuristic: HeuristicResult,
  analysis: AnalysisResult,
  redacted: RedactedPayload,
): void {
  checkEmptyState.classList.add('hidden');
  checkResultsArea.classList.remove('hidden');

  const level = analysis.riskLevel;
  const copy = getRiskCopy(level);
  const icon = level === 'high' ? '⚠️' : level === 'caution' ? '❓' : '🛡️';

  // 1. Verdict Card
  resultVerdictCard.className = `inner-card verdict-card ${level}`;
  while (resultVerdictCard.firstChild) resultVerdictCard.firstChild.remove();

  const vTop = document.createElement('div');
  vTop.className = 'verdict-top';
  const vBadge = document.createElement('span');
  vBadge.className = `badge ${level}`;
  vBadge.textContent =
    level === 'high'
      ? '⚠ High risk — likely scam'
      : level === 'caution'
        ? '⚠ Caution — verify before acting'
        : '✓ No strong scam signals detected';

  const vMeta = document.createElement('span');
  vMeta.className = 'mono-pill pos';
  vMeta.textContent = `${redacted.counts.total} masked · ${heuristic.scanDurationMs} ms`;
  vTop.append(vBadge, vMeta);

  const vTitle = document.createElement('h3');
  vTitle.className = 'verdict-title';
  vTitle.textContent = copy.headline;

  const vSub = document.createElement('p');
  vSub.className = 'verdict-sub';
  vSub.textContent = `${copy.supportiveNote} ${analysis.summary}`;

  const primaryAction = document.createElement('div');
  primaryAction.className = `primary-action-banner ${level}`;
  primaryAction.textContent = `Primary step: ${copy.primaryAction}`;

  resultVerdictCard.append(vTop, vTitle, vSub, primaryAction);

  // 2. Evidence Card ("Why this looks risky")
  while (resultEvidenceCard.firstChild) resultEvidenceCard.firstChild.remove();
  const evHead = document.createElement('h4');
  evHead.className = 'evidence-group-title';
  evHead.textContent = 'Why this looks risky — Detected Facts vs AI Interpretation';
  resultEvidenceCard.append(evHead);

  if (heuristic.findings.length === 0) {
    const cleanNote = document.createElement('p');
    cleanNote.className = 'verdict-sub';
    cleanNote.textContent =
      'Detected Facts: No suspicious links, impersonated brands, unsafe forms, or pressure language were found.';
    resultEvidenceCard.append(cleanNote);
  } else {
    for (const f of heuristic.findings.slice(0, 5)) {
      const box = document.createElement('div');
      box.className = 'signal-card-item';

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'signal-toggle-btn';

      const name = document.createElement('span');
      name.className = 'signal-name';
      name.textContent = f.title;

      const tags = document.createElement('span');
      tags.className = 'signal-meta-tags';
      const strengthTag = document.createElement('span');
      strengthTag.className = `strength-tag ${f.strength === 'Strong' ? 'strong' : f.strength === 'Moderate' ? 'moderate' : ''}`;
      strengthTag.textContent = f.strength;
      const sourceTag = document.createElement('span');
      sourceTag.className = 'source-tag';
      sourceTag.textContent = f.source;

      tags.append(strengthTag, sourceTag);
      btn.append(name, tags);

      const body = document.createElement('div');
      body.className = 'signal-detail-body hidden';
      body.textContent = `${f.whyDangerous}${f.evidenceValue ? ` Evidence: ${f.evidenceValue}` : ''}`;

      btn.addEventListener('click', () => {
        body.classList.toggle('hidden');
      });

      box.append(btn, body);
      resultEvidenceCard.append(box);
    }
  }

  const aiBox = document.createElement('div');
  aiBox.className = 'ai-interp-box';
  if (analysis.source === 'gemini') {
    aiBox.textContent = `AI Interpretation (Gemini ${analysis.model ?? DEFAULT_GEMINI_MODEL}): ${analysis.howYouAreVulnerable} — AI can be wrong, so confirm via an official source.`;
  } else {
    aiBox.textContent = `Local-Only Summary: ${analysis.howYouAreVulnerable}${
      analysis.fallbackReason ? ` (${analysis.fallbackReason})` : ''
    }`;
  }
  resultEvidenceCard.append(aiBox);

  // 3. Guided Actions Card ("What to do")
  while (resultActionsCard.firstChild) resultActionsCard.firstChild.remove();
  const actHead = document.createElement('h4');
  actHead.className = 'evidence-group-title';
  actHead.textContent = `What to do (${heuristic.inferredScenario.replace('-', ' ')})`;
  resultActionsCard.append(actHead);

  const ol = document.createElement('ol');
  ol.className = 'guided-ol';
  for (const step of analysis.safeActions) {
    const li = document.createElement('li');
    li.textContent = step;
    ol.append(li);
  }
  resultActionsCard.append(ol);

  const btnRow = document.createElement('div');
  btnRow.className = 'action-row';

  const copyBtn = document.createElement('button');
  copyBtn.type = 'button';
  copyBtn.className = 'btn btn-brand btn-xs';
  copyBtn.textContent = 'Copy safe advice';
  copyBtn.addEventListener('click', () => {
    const adviceText = [
      `PageRisk Verdict: ${copy.headline}`,
      ...analysis.safeActions.map((s, idx) => `${idx + 1}. ${s}`),
    ].join('\n');
    navigator.clipboard?.writeText(adviceText).catch(() => {});
    copyBtn.textContent = 'Copied advice!';
    setTimeout(() => {
      copyBtn.textContent = 'Copy safe advice';
    }, 1500);
  });

  const reportBtn = document.createElement('button');
  reportBtn.type = 'button';
  reportBtn.className = 'btn btn-raised btn-xs';
  reportBtn.textContent = 'Report scam';

  const techBtn = document.createElement('button');
  techBtn.type = 'button';
  techBtn.className = 'btn btn-raised btn-xs';
  techBtn.textContent = 'See technical details';

  btnRow.append(copyBtn, reportBtn, techBtn);
  resultActionsCard.append(btnRow);

  const reportBox = document.createElement('div');
  reportBox.className = 'report-box hidden';
  reportBox.textContent =
    'Reporting steps: (1) Report phishing SMS/calls to your national cybercrime portal (cybercrime.gov.in / 1930 in India, reportfraud.ftc.gov in US), (2) Block the sender in WhatsApp/Gmail, (3) Download the redacted evidence summary below. ';

  const dlSummaryBtn = document.createElement('button');
  dlSummaryBtn.type = 'button';
  dlSummaryBtn.className = 'btn btn-raised btn-xs';
  dlSummaryBtn.textContent = 'Download evidence (.txt)';
  dlSummaryBtn.addEventListener('click', () => {
    const content = [
      `PageRisk Evidence Summary (${new Date().toISOString()})`,
      `Verdict: ${copy.label} — ${copy.headline}`,
      `Redacted URL: ${redacted.redactedUrl}`,
      `Signals:`,
      ...redacted.signalsSummary,
      '',
      `Redacted Text:`,
      redacted.redactedText,
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'pagerisk-evidence-summary.txt';
    a.click();
    URL.revokeObjectURL(a.href);
  });
  reportBox.append(dlSummaryBtn);
  resultActionsCard.append(reportBox);

  reportBtn.addEventListener('click', () => {
    reportBox.classList.toggle('hidden');
  });

  techBtn.addEventListener('click', () => {
    resultTechDrawer.classList.toggle('hidden');
    techBtn.textContent = resultTechDrawer.classList.contains('hidden')
      ? 'See technical details'
      : 'Hide technical details';
  });

  const fbStrip = document.createElement('div');
  fbStrip.className = 'feedback-strip';
  const fbMsg = document.createElement('span');
  fbMsg.textContent = 'AI can be wrong · Was this warning helpful?';
  const fbBtns = document.createElement('div');
  fbBtns.className = 'fb-btns';
  for (const label of ['Helpful', 'Not helpful', 'Incorrect']) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'fb-btn';
    b.textContent = label;
    b.addEventListener('click', () => {
      fbBtns.querySelectorAll('.fb-btn').forEach((x) => x.classList.remove('selected'));
      b.classList.add('selected');
      fbMsg.textContent = 'Feedback saved locally. AI can be wrong.';
    });
    fbBtns.append(b);
  }
  fbStrip.append(fbMsg, fbBtns);
  resultActionsCard.append(fbStrip);

  // 4. Technical Details Drawer
  while (resultTechDrawer.firstChild) resultTechDrawer.firstChild.remove();
  const tHead = document.createElement('h4');
  tHead.className = 'evidence-group-title';
  tHead.textContent = 'Technical Details (Plain-English Breakdown)';
  const tList = document.createElement('p');
  tList.className = 'verdict-sub';
  tList.textContent = `Host: ${heuristic.hostname} · Encryption: ${
    heuristic.surface.isHttps
      ? 'HTTPS (traffic encrypted between browser and server)'
      : 'HTTP (unencrypted—anyone on the network can read inputs)'
  } · External scripts: ${heuristic.surface.thirdPartyScriptCount} · External form targets: ${
    heuristic.surface.externalFormCount
  } · Mismatched links: ${heuristic.surface.mismatchedLinkCount} · Redacted: ${
    redacted.counts.inputsStripped
  } inputs, ${redacted.counts.emails} emails, ${redacted.counts.phones} phones, ${
    redacted.counts.idsOrAccounts
  } ID/accounts, ${redacted.counts.cardsOrOtps} cards/OTPs, ${redacted.counts.urlTokens} URL tokens.`;
  resultTechDrawer.append(tHead, tList);
}

async function runCalmCheck(): Promise<void> {
  const url = checkUrlInput.value.trim() || 'https://example.com/check';
  const text = checkTextInput.value.trim();

  const tempContainer = document.createElement('div');
  const p = document.createElement('p');
  p.textContent = text;
  tempContainer.append(p);

  const heuristic = analyzePage(tempContainer, {
    url,
    isMessageContainer: activeCheckMode === 'message' || activeCheckMode === 'email',
  });
  const redacted = buildRedactedPayload({ url, root: tempContainer, heuristic });

  checkRedactionPreview.textContent = `Masked ${redacted.counts.total} sensitive item(s) locally (IDs/accts: ${redacted.counts.idsOrAccounts}, phones: ${redacted.counts.phones}, emails: ${redacted.counts.emails}, OTP/cards: ${redacted.counts.cardsOrOtps})`;

  analyzeScamsBtn.disabled = true;
  analyzeScamsBtn.textContent = 'Checking...';

  try {
    const analysis = await analyzeWithGemini(redacted, heuristic, {
      apiKey: geminiKeyInput.value.trim(),
      model: getSelectedModel(),
      localOnly: localOnlyToggle.checked,
      imageBase64: activeCheckMode === 'screenshot' ? uploadedImageBase64 : undefined,
      imageMimeType: activeCheckMode === 'screenshot' ? uploadedImageMimeType : undefined,
    });

    renderCheckResults(heuristic, analysis, redacted);

    const copy = getRiskCopy(analysis.riskLevel);
    saveRecentCheck({
      id: `${activeCheckMode}::${url}::${text.slice(0, 40)}`,
      mode: activeCheckMode,
      url,
      text,
      riskLevel: analysis.riskLevel,
      headline: copy.headline,
      summary: text.slice(0, 65) || url,
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    });
  } finally {
    analyzeScamsBtn.disabled = false;
    analyzeScamsBtn.textContent = 'Analyze for scams';
  }
}

analyzeScamsBtn.addEventListener('click', () => {
  void runCalmCheck();
});

// ==========================================
// Live Browser Simulator & Extension Preview
// ==========================================
function showActionToast(outcome: 'cancelled' | 'proceeded', message: string): void {
  actionToastEl.className = `action-toast ${outcome}`;
  actionToastEl.textContent =
    outcome === 'cancelled' ? `Protected: ${message}` : `Override: ${message}`;
  actionToastEl.classList.remove('hidden');
}

function updatePrivacyInspector(heuristic: HeuristicResult): RedactedPayload {
  const redacted = buildRedactedPayload({
    url: activeScenario.virtualUrl,
    root: stageEl,
    heuristic,
  });
  currentRedacted = redacted;

  const c = redacted.counts;
  privacyCountsEl.textContent =
    `${c.total} masked (${c.inputsStripped} inputs, ${c.emails} emails, ${c.phones} phones, ${c.idsOrAccounts} ID/accts, ${c.cardsOrOtps} OTP/cards, ${c.urlTokens} URL tokens)`;
  redactedCountBadgeEl.textContent = `${c.total} PII masked`;

  privacyPayloadEl.textContent = JSON.stringify(
    {
      redactedUrl: redacted.redactedUrl,
      signalsSummary: redacted.signalsSummary,
      redactedLinks: redacted.redactedLinks,
      redactedText: redacted.redactedText,
    },
    null,
    2,
  );

  return redacted;
}

function ensurePreviewControllers(): void {
  if (isExtensionPresent() || !previewToggle.checked) {
    overlay?.destroy();
    friction?.destroy();
    overlay = null;
    friction = null;
    return;
  }

  if (!overlay) {
    overlay = createAlertOverlay({
      targetHighlightRoot: stageEl,
      initialHighlights: highlightsEnabled,
      showSafePill: true,
      onTrustDomain: (hostname) => {
        trustedDomains.add(hostname);
        runLocalEvaluation();
      },
    });
  }

  if (!friction) {
    friction = attachPreActionFriction({
      targetRoot: stageEl,
      getHeuristic: () => currentHeuristic,
      simulateProceedInSandbox: true,
      onOutcome: showActionToast,
    });
  }
}

function renderPopupPreview(heuristic: HeuristicResult, analysis: AnalysisResult): void {
  const effectiveLevel = analysis.riskLevel;
  const copy = getRiskCopy(effectiveLevel);
  const vScore = heuristic.vulnerabilityScore;

  simDomainLabelEl.textContent = heuristic.hostname;
  simTlsBadgeEl.textContent = heuristic.surface.isHttps ? 'HTTPS' : 'HTTP';
  simTlsBadgeEl.className = `tls-badge ${heuristic.surface.isHttps ? '' : 'http'}`;

  const icon = effectiveLevel === 'high' ? '⚠' : effectiveLevel === 'caution' ? '⚠' : '✓';
  simStatusBadgeEl.className = `badge ${effectiveLevel}`;
  simStatusBadgeEl.textContent =
    effectiveLevel === 'high'
      ? `${icon} High risk`
      : effectiveLevel === 'caution'
        ? `${icon} Caution`
        : `${icon} Likely safe`;

  simVerdictHeadlineEl.textContent = copy.headline;
  simSourcePillEl.textContent =
    analysis.source === 'gemini'
      ? `Gemini (${analysis.model ?? getSelectedModel()})`
      : 'Detected Facts';
  simScoreBarEl.style.width = `${Math.max(6, vScore)}%`;
  const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
  simScoreBarEl.style.background = isDark
    ? effectiveLevel === 'high'
      ? '#F87171'
      : effectiveLevel === 'caution'
        ? '#FBBF24'
        : '#34D399'
    : effectiveLevel === 'high'
      ? '#B91C1C'
      : effectiveLevel === 'caution'
        ? '#B45309'
        : '#047857';

  simExposureSummaryEl.textContent = analysis.howYouAreVulnerable || heuristic.exposureSummary;

  while (simPillarsGridEl.firstChild) simPillarsGridEl.firstChild.remove();
  for (const pillar of heuristic.pillars) {
    const row = document.createElement('div');
    row.className = 'pillar-row';

    const dot = document.createElement('span');
    dot.className = `pillar-dot ${pillar.status}`;

    const info = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'pillar-title';
    title.textContent = pillar.label;

    const summary = document.createElement('div');
    summary.className = 'pillar-summary';
    summary.textContent = pillar.summary;

    info.append(title, summary);
    row.append(dot, info);
    simPillarsGridEl.append(row);
  }

  while (simConsequencesListEl.firstChild) simConsequencesListEl.firstChild.remove();
  const harms =
    analysis.source === 'gemini' && analysis.whatBadCanHappen.length > 0
      ? analysis.whatBadCanHappen.map((h) => ({
          severity: effectiveLevel === 'safe' ? ('low' as const) : ('high' as const),
          title: h.title,
          body: h.impact,
        }))
      : heuristic.consequences.map((c) => ({
          severity: c.severity,
          title: c.title,
          body: c.whatCanHappen,
        }));

  for (const harm of harms.slice(0, 3)) {
    const card = document.createElement('div');
    const levelClass = harm.severity === 'low' ? 'low' : harm.severity === 'medium' ? 'medium' : 'high';
    card.className = `consequence-card ${levelClass}`;

    const hTitle = document.createElement('div');
    hTitle.className = 'consequence-title';
    hTitle.textContent = harm.title;

    const hBody = document.createElement('div');
    hBody.className = 'consequence-body';
    hBody.textContent = harm.body;

    card.append(hTitle, hBody);
    simConsequencesListEl.append(card);
  }

  simHighlightBtn.textContent = highlightsEnabled ? 'Highlight Traps: ON' : 'Highlight Traps: OFF';
  simTrustBtn.textContent = trustedDomains.has(heuristic.hostname) ? 'Untrust Site' : 'Trust This Site';
}

function updateTelemetryUI(heuristic: HeuristicResult, analysis: AnalysisResult): void {
  const copy = getRiskCopy(analysis.riskLevel);
  verdictPillEl.className = `badge ${analysis.riskLevel}`;
  verdictPillEl.textContent = `${copy.label.toUpperCase()} · ${heuristic.vulnerabilityScore}/100`;
  scanTimeBadgeEl.textContent = `Local scan: ${heuristic.scanDurationMs} ms`;
  if (analysis.source === 'gemini') {
    scanMetaEl.textContent = `Gemini AI (${analysis.model ?? getSelectedModel()})`;
  } else if (analysis.fallbackReason) {
    scanMetaEl.textContent = analysis.fallbackReason;
  } else {
    scanMetaEl.textContent = 'Source: Detected Facts (Local)';
  }
}

function runLocalEvaluation(): { heuristic: HeuristicResult; redacted: RedactedPayload } {
  const heuristic = analyzePage(stageEl, {
    url: activeScenario.virtualUrl,
    isMessageContainer: activeScenario.isMessageContainer,
    trustedDomains: Array.from(trustedDomains),
  });
  currentHeuristic = heuristic;
  currentAnalysis = buildFallbackAnalysis(heuristic);

  const redacted = updatePrivacyInspector(heuristic);
  updateTelemetryUI(heuristic, currentAnalysis);
  renderPopupPreview(heuristic, currentAnalysis);

  ensurePreviewControllers();
  if (overlay && previewToggle.checked && !isExtensionPresent()) {
    overlay.render(heuristic, currentAnalysis, { redactedCount: redacted.counts.total });
  }

  return { heuristic, redacted };
}

async function runDeepScanSimulator(): Promise<void> {
  const { heuristic, redacted } = currentHeuristic && currentRedacted
    ? { heuristic: currentHeuristic, redacted: currentRedacted }
    : runLocalEvaluation();

  deepScanBtn.disabled = true;
  deepScanBtn.textContent = 'Analyzing...';

  try {
    const result = await analyzeWithGemini(redacted, heuristic, {
      apiKey: geminiKeyInput.value.trim(),
      model: getSelectedModel(),
      localOnly: localOnlyToggle.checked,
    });
    currentAnalysis = result;
    updateTelemetryUI(heuristic, result);
    renderPopupPreview(heuristic, result);

    ensurePreviewControllers();
    if (overlay && previewToggle.checked && !isExtensionPresent()) {
      overlay.render(heuristic, result, { redactedCount: redacted.counts.total });
    }
  } finally {
    deepScanBtn.disabled = false;
    deepScanBtn.textContent = 'Deep Scan Page';
  }
}

function selectScenario(scenario: ScenarioDefinition): void {
  activeScenario = scenario;
  actionToastEl.classList.add('hidden');
  overlay?.destroy();
  friction?.destroy();
  overlay = null;
  friction = null;

  urlDisplayEl.textContent = scenario.virtualUrl;
  lockIconEl.textContent = scenario.expectedLevel === 'safe' ? '🔒' : '⚠️';
  scenarioDescEl.textContent = scenario.description;

  stageEl.setAttribute('data-pagerisk-virtual-url', scenario.virtualUrl);
  stageEl.setAttribute(
    'data-pagerisk-is-message',
    scenario.isMessageContainer ? 'true' : 'false',
  );
  stageEl.innerHTML = scenario.html;

  tabsEl.querySelectorAll('.scenario-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.getAttribute('data-id') === scenario.id);
  });

  stageEl.querySelectorAll('input, textarea').forEach((input) => {
    input.addEventListener('input', () => {
      if (currentHeuristic) updatePrivacyInspector(currentHeuristic);
    });
  });

  runLocalEvaluation();

  window.dispatchEvent(
    new CustomEvent('pagerisk:scenario-changed', {
      detail: { id: scenario.id, url: scenario.virtualUrl },
    }),
  );
}

function renderTabs(): void {
  for (const scenario of SCENARIOS) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'scenario-tab';
    btn.setAttribute('role', 'tab');
    btn.setAttribute('data-id', scenario.id);

    const dot = document.createElement('span');
    dot.className = `tab-dot ${scenario.expectedLevel === 'safe' ? 'safe' : ''}`;

    const text = document.createElement('span');
    text.textContent = scenario.shortTitle;

    btn.append(dot, text);
    btn.addEventListener('click', () => selectScenario(scenario));
    tabsEl.append(btn);
  }
}

previewToggle.addEventListener('change', () => {
  runLocalEvaluation();
});

deepScanBtn.addEventListener('click', () => {
  void runDeepScanSimulator();
});

privacyToggleBtn.addEventListener('click', () => {
  privacyDrawer.classList.toggle('hidden');
});

privacyCloseBtn.addEventListener('click', () => {
  privacyDrawer.classList.add('hidden');
});

simHighlightBtn.addEventListener('click', () => {
  highlightsEnabled = !highlightsEnabled;
  overlay?.setHighlightEnabled(highlightsEnabled);
  simHighlightBtn.textContent = highlightsEnabled ? 'Highlight Traps: ON' : 'Highlight Traps: OFF';
});

simTrustBtn.addEventListener('click', () => {
  if (!currentHeuristic) return;
  const host = currentHeuristic.hostname;
  if (trustedDomains.has(host)) {
    trustedDomains.delete(host);
  } else {
    trustedDomains.add(host);
  }
  runLocalEvaluation();
});

window.addEventListener('pagerisk-ext-ready', syncExtensionDetection);

const extAttrObserver = new MutationObserver(() => {
  if (isExtensionPresent()) {
    syncExtensionDetection();
    extAttrObserver.disconnect();
  }
});
extAttrObserver.observe(document.documentElement, {
  attributes: true,
  attributeFilter: ['data-pagerisk-ext'],
});

initSettings();
renderRecentChecks();
renderTabs();
syncExtensionDetection();
selectScenario(SCENARIOS[0]!);
