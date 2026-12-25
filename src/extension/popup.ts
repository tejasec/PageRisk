import { DEFAULT_GEMINI_MODEL, GEMINI_MODEL_OPTIONS } from '../core/gemini';
import { getRiskCopy } from '../core/heuristics';
import type { AnalysisResult, HeuristicResult } from '../core/types';

interface TabReportResponse {
  heuristic: HeuristicResult;
  analysis: AnalysisResult;
  redactedCount?: number;
  highlightsEnabled?: boolean;
  isTrusted?: boolean;
}

const domainLabelEl = document.getElementById('domain-label') as HTMLElement;
const tlsBadgeEl = document.getElementById('tls-badge') as HTMLElement;
const statusBadgeEl = document.getElementById('status-badge') as HTMLElement;
const verdictHeadlineEl = document.getElementById('verdict-headline') as HTMLElement;
const supportiveNoteEl = document.getElementById('supportive-note') as HTMLElement;
const primaryActionChipEl = document.getElementById('primary-action-chip') as HTMLElement;
const scanMsPillEl = document.getElementById('scan-ms-pill') as HTMLElement;
const piiPillEl = document.getElementById('pii-pill') as HTMLElement;
const scoreBarFillEl = document.getElementById('score-bar-fill') as HTMLElement;
const pillarsGridEl = document.getElementById('pillars-grid') as HTMLElement;
const signalsListEl = document.getElementById('signals-list') as HTMLElement;
const consequencesListEl = document.getElementById('consequences-list') as HTMLElement;
const guidedStepsEl = document.getElementById('guided-steps') as HTMLOListElement;

const deepScanBtn = document.getElementById('deep-scan-btn') as HTMLButtonElement;
const highlightToggleBtn = document.getElementById('highlight-toggle-btn') as HTMLButtonElement;
const trustToggleBtn = document.getElementById('trust-toggle-btn') as HTMLButtonElement;
const settingsToggleBtn = document.getElementById('settings-toggle-btn') as HTMLButtonElement;
const settingsDrawer = document.getElementById('settings-drawer') as HTMLElement;

const localOnlyCheckbox = document.getElementById('local-only-checkbox') as HTMLInputElement;
const overlayToggleCheckbox = document.getElementById('overlay-toggle-checkbox') as HTMLInputElement;
const apiKeyInput = document.getElementById('api-key-input') as HTMLInputElement;
const modelSelect = document.getElementById('model-select') as HTMLSelectElement;
const modelInput = document.getElementById('model-input') as HTMLInputElement;
const saveKeyBtn = document.getElementById('save-key-btn') as HTMLButtonElement;
const saveStatusEl = document.getElementById('save-status') as HTMLElement;
const trustedCountEl = document.getElementById('trusted-count') as HTMLElement;
const resetTrustedBtn = document.getElementById('reset-trusted-btn') as HTMLButtonElement;
const feedbackGroup = document.getElementById('popup-feedback-group') as HTMLElement;
const aiDisclaimerEl = document.getElementById('ai-disclaimer') as HTMLElement;
const themeToggleBtn = document.getElementById('theme-toggle-btn') as HTMLButtonElement;

function applyTheme(theme: 'light' | 'dark'): void {
  if (theme === 'dark') {
    document.documentElement.setAttribute('data-theme', 'dark');
    themeToggleBtn.textContent = 'Light';
  } else {
    document.documentElement.removeAttribute('data-theme');
    themeToggleBtn.textContent = 'Dark';
  }
}

themeToggleBtn.addEventListener('click', () => {
  const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
  const next = isDark ? 'light' : 'dark';
  applyTheme(next);
  void chrome.storage.local.set({ pageriskTheme: next });
});

async function getActiveTab(): Promise<chrome.tabs.Tab | null> {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs[0] ?? null;
}

function getSelectedModel(): string {
  if (modelSelect.value === '__custom__') {
    return modelInput.value.trim() || DEFAULT_GEMINI_MODEL;
  }
  return modelSelect.value || DEFAULT_GEMINI_MODEL;
}

function syncModelControls(savedModel: string): void {
  const normalized = savedModel.trim() || DEFAULT_GEMINI_MODEL;
  if ((GEMINI_MODEL_OPTIONS as readonly string[]).includes(normalized)) {
    modelSelect.value = normalized;
    modelInput.classList.add('hidden');
  } else {
    modelSelect.value = '__custom__';
    modelInput.value = normalized;
    modelInput.classList.remove('hidden');
  }
}

function renderReport(report: TabReportResponse): void {
  const { heuristic, analysis } = report;
  const effectiveLevel = analysis.riskLevel;
  const copy = getRiskCopy(effectiveLevel);
  const vScore = heuristic.vulnerabilityScore;

  domainLabelEl.textContent = heuristic.hostname;
  tlsBadgeEl.textContent = heuristic.surface.isHttps ? 'HTTPS' : 'HTTP';
  tlsBadgeEl.className = `tls-badge ${heuristic.surface.isHttps ? '' : 'http'}`;

  const icon = effectiveLevel === 'high' ? '⚠' : effectiveLevel === 'caution' ? '⚠' : '✓';
  statusBadgeEl.className = `badge ${effectiveLevel}`;
  statusBadgeEl.textContent =
    effectiveLevel === 'high'
      ? '⚠ High risk'
      : effectiveLevel === 'caution'
        ? '⚠ Caution'
        : '✓ Likely safe';

  verdictHeadlineEl.textContent = copy.headline;
  supportiveNoteEl.textContent =
    analysis.source === 'gemini'
      ? `${copy.supportiveNote} (Gemini: ${analysis.model ?? DEFAULT_GEMINI_MODEL})`
      : analysis.fallbackReason
        ? `${copy.supportiveNote} ${analysis.fallbackReason}`
        : copy.supportiveNote;

  primaryActionChipEl.className = `primary-action-chip ${effectiveLevel}`;
  primaryActionChipEl.textContent = copy.primaryAction;

  scanMsPillEl.textContent = `Local scan: ${heuristic.scanDurationMs} ms`;
  piiPillEl.textContent = `${report.redactedCount ?? 0} PII masked`;

  scoreBarFillEl.style.width = `${Math.max(6, vScore)}%`;
  const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
  scoreBarFillEl.style.background = isDark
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

  // 4-Pillar Grid
  while (pillarsGridEl.firstChild) pillarsGridEl.firstChild.remove();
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
    pillarsGridEl.append(row);
  }

  // Expandable Detected Facts
  while (signalsListEl.firstChild) signalsListEl.firstChild.remove();
  for (const f of heuristic.findings.slice(0, 4)) {
    const item = document.createElement('div');
    item.className = 'signal-item';

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'signal-btn';

    const title = document.createElement('span');
    title.className = 'signal-title';
    title.textContent = f.title;

    const tag = document.createElement('span');
    tag.className = `signal-tag ${f.strength === 'Strong' ? 'strong' : f.strength === 'Moderate' ? 'moderate' : ''}`;
    tag.textContent = `${f.strength} · ${f.source}`;

    btn.append(title, tag);

    const explain = document.createElement('div');
    explain.className = 'signal-explain hidden';
    explain.textContent = `${f.whyDangerous}${f.evidenceValue ? ` (${f.evidenceValue})` : ''}`;

    btn.addEventListener('click', () => {
      explain.classList.toggle('hidden');
    });

    item.append(btn, explain);
    signalsListEl.append(item);
  }

  // What Bad Can Happen
  while (consequencesListEl.firstChild) consequencesListEl.firstChild.remove();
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
    consequencesListEl.append(card);
  }

  // Guided Actions ("What to do")
  while (guidedStepsEl.firstChild) guidedStepsEl.firstChild.remove();
  for (const step of analysis.safeActions.slice(0, 3)) {
    const li = document.createElement('li');
    li.textContent = step;
    guidedStepsEl.append(li);
  }

  if (typeof report.highlightsEnabled === 'boolean') {
    highlightToggleBtn.textContent = report.highlightsEnabled
      ? 'Highlight Traps: ON'
      : 'Highlight Traps: OFF';
  }
  if (typeof report.isTrusted === 'boolean') {
    trustToggleBtn.textContent = report.isTrusted ? 'Untrust Site' : 'Trust This Site';
  }
}

function renderRestrictedTab(): void {
  domainLabelEl.textContent = 'Browser internal page';
  tlsBadgeEl.textContent = 'LOCAL';
  tlsBadgeEl.className = 'tls-badge';
  statusBadgeEl.className = 'badge safe';
  statusBadgeEl.textContent = '🛡️ PROTECTED TAB';
  verdictHeadlineEl.textContent = 'No strong scam signals found';
  supportiveNoteEl.textContent =
    'Chrome blocks extensions on internal chrome:// or Web Store tabs for security. Open any website or the PageRisk Hub to see live briefings.';
  primaryActionChipEl.className = 'primary-action-chip';
  primaryActionChipEl.textContent = 'Protected browser page';
  scoreBarFillEl.style.width = '100%';
  scoreBarFillEl.style.background = '#6fcf8a';
  deepScanBtn.disabled = true;
  highlightToggleBtn.disabled = true;
  trustToggleBtn.disabled = true;
}

async function loadSettings(): Promise<void> {
  const data = await chrome.storage.local.get([
    'geminiApiKey',
    'geminiModel',
    'trustedDomains',
    'localOnlyMode',
    'pageriskOverlayEnabled',
    'pageriskTheme',
  ]);
  applyTheme(data.pageriskTheme === 'dark' ? 'dark' : 'light');
  localOnlyCheckbox.checked = Boolean(data.localOnlyMode);
  overlayToggleCheckbox.checked = data.pageriskOverlayEnabled === true;
  apiKeyInput.value = typeof data.geminiApiKey === 'string' ? data.geminiApiKey : '';
  const savedModel =
    typeof data.geminiModel === 'string' && data.geminiModel.trim()
      ? data.geminiModel
      : DEFAULT_GEMINI_MODEL;
  syncModelControls(savedModel);
  const trusted = Array.isArray(data.trustedDomains) ? data.trustedDomains : [];
  trustedCountEl.textContent = `Trusted domains: ${trusted.length}`;
}

async function loadActiveTabReport(): Promise<void> {
  const tab = await getActiveTab();
  if (!tab?.id) {
    renderRestrictedTab();
    return;
  }

  try {
    const response = (await chrome.tabs.sendMessage(tab.id, {
      type: 'GET_PAGE_STATE',
    })) as TabReportResponse | undefined;
    if (response?.heuristic && response?.analysis) {
      renderReport(response);
      return;
    }
  } catch {
    // Fallback to background cache or restricted tab state
  }

  const cached = (await chrome.runtime.sendMessage({
    type: 'GET_TAB_REPORT',
    tabId: tab.id,
  })) as TabReportResponse | null;

  if (cached?.heuristic && cached?.analysis) {
    renderReport(cached);
  } else {
    renderRestrictedTab();
  }
}

modelSelect.addEventListener('change', () => {
  if (modelSelect.value === '__custom__') {
    modelInput.classList.remove('hidden');
    modelInput.focus();
  } else {
    modelInput.classList.add('hidden');
  }
});

settingsToggleBtn.addEventListener('click', () => {
  settingsDrawer.classList.toggle('hidden');
});

localOnlyCheckbox.addEventListener('change', () => {
  void chrome.storage.local.set({ localOnlyMode: localOnlyCheckbox.checked });
});

overlayToggleCheckbox.addEventListener('change', () => {
  const enabled = overlayToggleCheckbox.checked;
  void (async () => {
    await chrome.storage.local.set({ pageriskOverlayEnabled: enabled });
    const tab = await getActiveTab();
    if (tab?.id) {
      await chrome.tabs
        .sendMessage(tab.id, { type: 'SET_OVERLAY_ENABLED', enabled })
        .catch(() => null);
    }
  })();
});

saveKeyBtn.addEventListener('click', () => {
  void chrome.storage.local
    .set({
      geminiApiKey: apiKeyInput.value.trim(),
      geminiModel: getSelectedModel(),
      localOnlyMode: localOnlyCheckbox.checked,
    })
    .then(() => {
      saveStatusEl.textContent = 'Settings saved locally.';
      setTimeout(() => {
        saveStatusEl.textContent = '';
      }, 2000);
    });
});

deepScanBtn.addEventListener('click', () => {
  void (async () => {
    const tab = await getActiveTab();
    if (!tab?.id) return;
    deepScanBtn.disabled = true;
    deepScanBtn.textContent = 'Analyzing...';
    try {
      const response = (await chrome.tabs.sendMessage(tab.id, {
        type: 'TRIGGER_DEEP_SCAN',
      })) as TabReportResponse | undefined;
      if (response?.heuristic && response?.analysis) {
        renderReport(response);
      }
    } catch {
      supportiveNoteEl.textContent = 'Cannot deep-analyze internal browser tabs.';
    } finally {
      deepScanBtn.disabled = false;
      deepScanBtn.textContent = 'Deep Analyze with Gemini';
    }
  })();
});

highlightToggleBtn.addEventListener('click', () => {
  void (async () => {
    const tab = await getActiveTab();
    if (!tab?.id) return;
    try {
      const res = (await chrome.tabs.sendMessage(tab.id, { type: 'TOGGLE_HIGHLIGHTS' })) as
        | { highlightsEnabled?: boolean }
        | undefined;
      if (typeof res?.highlightsEnabled === 'boolean') {
        highlightToggleBtn.textContent = res.highlightsEnabled
          ? 'Highlight Traps: ON'
          : 'Highlight Traps: OFF';
      }
    } catch {
      // Ignore on restricted pages
    }
  })();
});

trustToggleBtn.addEventListener('click', () => {
  void (async () => {
    const tab = await getActiveTab();
    if (!tab?.id) return;
    try {
      const response = (await chrome.tabs.sendMessage(tab.id, {
        type: 'TOGGLE_TRUST_DOMAIN',
      })) as TabReportResponse | undefined;
      if (response?.heuristic && response?.analysis) {
        renderReport(response);
        await loadSettings();
      }
    } catch {
      // Ignore on restricted pages
    }
  })();
});

resetTrustedBtn.addEventListener('click', () => {
  void (async () => {
    await chrome.storage.local.set({ trustedDomains: [] });
    await loadSettings();
    const tab = await getActiveTab();
    if (tab?.id) {
      const response = (await chrome.tabs
        .sendMessage(tab.id, { type: 'RESCAN_PAGE' })
        .catch(() => null)) as TabReportResponse | null;
      if (response?.heuristic && response?.analysis) {
        renderReport(response);
      }
    }
  })();
});

feedbackGroup.querySelectorAll('.fb-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    feedbackGroup.querySelectorAll('.fb-btn').forEach((b) => b.classList.remove('selected'));
    btn.classList.add('selected');
    aiDisclaimerEl.textContent = 'Feedback saved locally. AI can be wrong · Always verify.';
  });
});

void loadSettings();
void loadActiveTabReport();
