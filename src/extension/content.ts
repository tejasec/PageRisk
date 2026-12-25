import { buildFallbackAnalysis } from '../core/gemini';
import { analyzePage } from '../core/heuristics';
import { buildRedactedPayload } from '../core/redactor';
import type { AnalysisResult, HeuristicResult, RedactedPayload } from '../core/types';
import { attachPreActionFriction, type FrictionController } from '../ui/friction';
import { createAlertOverlay, type OverlayController } from '../ui/overlay';

const STORAGE_TRUSTED_KEY = 'trustedDomains';
const STORAGE_OVERLAY_KEY = 'pageriskOverlayEnabled';

let currentHeuristic: HeuristicResult | null = null;
let currentAnalysis: AnalysisResult | null = null;
let currentRedactedCount = 0;
let highlightsEnabled = true;
let overlayEnabled = false;
let overlay: OverlayController | null = null;
let friction: FrictionController | null = null;
let dismissedForKey = '';

// Signal to PageRisk Companion Hub / Simulator so Zero-Install Preview auto-disables
document.documentElement.dataset.pageriskExt = 'active';
window.dispatchEvent(new CustomEvent('pagerisk-ext-ready'));

function simpleHash(input: string): string {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(16);
}

function getScanTarget(): {
  root: Document | HTMLElement;
  url: string;
  isMessageContainer: boolean;
  isSandbox: boolean;
} {
  const sandboxStage = document.getElementById('sandbox-stage');
  const virtualUrl = sandboxStage?.getAttribute('data-pagerisk-virtual-url');
  if (sandboxStage && virtualUrl) {
    return {
      root: sandboxStage,
      url: virtualUrl,
      isMessageContainer: sandboxStage.getAttribute('data-pagerisk-is-message') === 'true',
      isSandbox: true,
    };
  }
  return {
    root: document,
    url: window.location.href,
    isMessageContainer: false,
    isSandbox: false,
  };
}

async function getTrustedDomains(): Promise<string[]> {
  try {
    const res = await chrome.storage.local.get(STORAGE_TRUSTED_KEY);
    const list = res[STORAGE_TRUSTED_KEY];
    return Array.isArray(list) ? list.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

async function getOverlayEnabled(): Promise<boolean> {
  try {
    const res = await chrome.storage.local.get(STORAGE_OVERLAY_KEY);
    return res[STORAGE_OVERLAY_KEY] === true;
  } catch {
    return false;
  }
}

async function addTrustedDomain(hostname: string): Promise<void> {
  const existing = await getTrustedDomains();
  if (!existing.includes(hostname)) {
    await chrome.storage.local.set({ [STORAGE_TRUSTED_KEY]: [...existing, hostname] });
  }
}

async function toggleTrustedDomain(hostname: string): Promise<boolean> {
  const existing = await getTrustedDomains();
  if (existing.includes(hostname)) {
    await chrome.storage.local.set({
      [STORAGE_TRUSTED_KEY]: existing.filter((d) => d !== hostname),
    });
    return false;
  }
  await chrome.storage.local.set({ [STORAGE_TRUSTED_KEY]: [...existing, hostname] });
  return true;
}

function ensureControllers(isSandbox: boolean, highlightRoot: Document | HTMLElement): void {
  if (!overlayEnabled) {
    overlay?.destroy();
    overlay = null;
  } else if (!overlay) {
    overlay = createAlertOverlay({
      targetHighlightRoot: highlightRoot,
      initialHighlights: highlightsEnabled,
      showSafePill: true,
      onTrustDomain: (hostname) => {
        void addTrustedDomain(hostname).then(() => runScan(false));
      },
      onDismiss: () => {
        dismissedForKey = `${currentHeuristic?.url ?? ''}::${currentHeuristic?.score ?? 0}`;
      },
    });
  }

  if (!friction) {
    friction = attachPreActionFriction({
      targetRoot: isSandbox && highlightRoot instanceof HTMLElement ? highlightRoot : document,
      getHeuristic: () => currentHeuristic,
      simulateProceedInSandbox: isSandbox,
    });
  }
}

function toSerializableHeuristic(h: HeuristicResult): HeuristicResult {
  return {
    ...h,
    flaggedElements: h.flaggedElements.map(({ element: _el, ...rest }) => rest),
  };
}

async function runScan(forceDeepScan = false): Promise<{
  heuristic: HeuristicResult;
  analysis: AnalysisResult;
  redactedCount: number;
  highlightsEnabled: boolean;
  overlayEnabled: boolean;
  isTrusted: boolean;
}> {
  const target = getScanTarget();
  const [trustedDomains, storedOverlayEnabled] = await Promise.all([
    getTrustedDomains(),
    getOverlayEnabled(),
  ]);
  overlayEnabled = storedOverlayEnabled;

  const heuristic = analyzePage(target.root, {
    url: target.url,
    isMessageContainer: target.isMessageContainer,
    trustedDomains,
  });

  currentHeuristic = heuristic;
  const fallback = buildFallbackAnalysis(heuristic);
  currentAnalysis = fallback;

  const redacted: RedactedPayload = buildRedactedPayload({
    url: target.url,
    root: target.root,
    heuristic,
  });
  currentRedactedCount = redacted.counts.total;

  const scanKey = `${heuristic.url}::${heuristic.score}`;
  ensureControllers(target.isSandbox, target.root);

  if (dismissedForKey !== scanKey || forceDeepScan) {
    overlay?.render(heuristic, fallback, { redactedCount: currentRedactedCount });
  }

  const contentHash = simpleHash(`${redacted.redactedUrl}|${redacted.redactedText.slice(0, 600)}`);

  try {
    const response = (await chrome.runtime.sendMessage({
      type: forceDeepScan ? 'DEEP_SCAN' : 'STAGE1_REPORT',
      payload: {
        url: target.url,
        contentHash,
        heuristic: toSerializableHeuristic(heuristic),
        redacted,
      },
    })) as { analysis?: AnalysisResult } | undefined;

    if (response?.analysis && currentHeuristic?.url === target.url) {
      currentAnalysis = response.analysis;
      if (dismissedForKey !== scanKey || forceDeepScan) {
        overlay?.render(heuristic, response.analysis, {
          redactedCount: currentRedactedCount,
        });
      }
    }
  } catch {
    // Background worker unavailable or sleeping; local Stage 1 remains active
  }

  return {
    heuristic: toSerializableHeuristic(heuristic),
    analysis: currentAnalysis,
    redactedCount: currentRedactedCount,
    highlightsEnabled,
    overlayEnabled,
    isTrusted: trustedDomains.includes(heuristic.hostname),
  };
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message !== 'object') return false;

  if (message.type === 'GET_PAGE_STATE') {
    if (currentHeuristic && currentAnalysis) {
      void getTrustedDomains().then((trusted) => {
        sendResponse({
          heuristic: toSerializableHeuristic(currentHeuristic!),
          analysis: currentAnalysis!,
          redactedCount: currentRedactedCount,
          highlightsEnabled,
          overlayEnabled,
          isTrusted: trusted.includes(currentHeuristic!.hostname),
        });
      });
      return true;
    }
    void runScan(false).then(sendResponse);
    return true;
  }

  if (message.type === 'TRIGGER_DEEP_SCAN') {
    dismissedForKey = '';
    void runScan(true).then(sendResponse);
    return true;
  }

  if (message.type === 'TOGGLE_HIGHLIGHTS') {
    highlightsEnabled = !highlightsEnabled;
    overlay?.setHighlightEnabled(highlightsEnabled);
    sendResponse({ highlightsEnabled });
    return false;
  }

  if (message.type === 'SET_OVERLAY_ENABLED') {
    overlayEnabled = Boolean((message as { enabled?: boolean }).enabled);
    dismissedForKey = '';
    const target = getScanTarget();
    ensureControllers(target.isSandbox, target.root);
    if (overlayEnabled && currentHeuristic && currentAnalysis) {
      overlay?.render(currentHeuristic, currentAnalysis, { redactedCount: currentRedactedCount });
    }
    sendResponse({ overlayEnabled });
    return false;
  }

  if (message.type === 'TOGGLE_TRUST_DOMAIN' && currentHeuristic) {
    const host = currentHeuristic.hostname;
    dismissedForKey = '';
    void toggleTrustedDomain(host).then(() => runScan(false)).then(sendResponse);
    return true;
  }

  if (message.type === 'RESCAN_PAGE') {
    dismissedForKey = '';
    void runScan(false).then(sendResponse);
    return true;
  }

  return false;
});

window.addEventListener('pagerisk:scenario-changed', () => {
  dismissedForKey = '';
  overlay?.destroy();
  overlay = null;
  friction?.destroy();
  friction = null;
  void runScan(false);
});

void runScan(false);
