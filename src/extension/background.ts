import { analyzeWithGemini, buildFallbackAnalysis, DEFAULT_GEMINI_MODEL } from '../core/gemini';
import type { AnalysisResult, HeuristicResult, RedactedPayload, RiskLevel } from '../core/types';

interface ScanReportMessage {
  type: 'STAGE1_REPORT' | 'DEEP_SCAN';
  payload: {
    url: string;
    contentHash: string;
    heuristic: HeuristicResult;
    redacted: RedactedPayload;
  };
}

interface TabStateRecord {
  heuristic: HeuristicResult;
  analysis: AnalysisResult;
}

const analysisCache = new Map<string, AnalysisResult>();
const tabStates = new Map<number, TabStateRecord>();

function normalizeCacheKey(url: string, contentHash: string): string {
  try {
    const parsed = new URL(url);
    return `${parsed.origin}${parsed.pathname}::${contentHash}`;
  } catch {
    return `${url}::${contentHash}`;
  }
}

function cacheSet(key: string, value: AnalysisResult): void {
  if (analysisCache.size >= 60) {
    const oldest = analysisCache.keys().next().value;
    if (oldest) analysisCache.delete(oldest);
  }
  analysisCache.set(key, value);
}

async function updateBadge(tabId: number | undefined, level: RiskLevel): Promise<void> {
  if (tabId === undefined) return;
  const text = level === 'high' ? '!!' : level === 'caution' ? '!' : 'OK';
  const color = level === 'high' ? '#dc2626' : level === 'caution' ? '#d97706' : '#2563eb';
  try {
    await chrome.action.setBadgeText({ tabId, text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color });
  } catch {
    // Tab might already be closed
  }
}

async function getGeminiConfig(): Promise<{
  apiKey: string;
  model: string;
  localOnly: boolean;
}> {
  const res = await chrome.storage.local.get(['geminiApiKey', 'geminiModel', 'localOnlyMode']);
  return {
    apiKey: typeof res.geminiApiKey === 'string' ? res.geminiApiKey.trim() : '',
    model:
      typeof res.geminiModel === 'string' && res.geminiModel.trim()
        ? res.geminiModel.trim()
        : DEFAULT_GEMINI_MODEL,
    localOnly: Boolean(res.localOnlyMode),
  };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== 'object') return false;

  if (message.type === 'GET_TAB_REPORT' && typeof message.tabId === 'number') {
    sendResponse(tabStates.get(message.tabId) ?? null);
    return false;
  }

  if (message.type === 'STAGE1_REPORT' || message.type === 'DEEP_SCAN') {
    const msg = message as ScanReportMessage;
    const { url, contentHash, heuristic, redacted } = msg.payload;
    const tabId = sender.tab?.id;
    const forceDeep = msg.type === 'DEEP_SCAN';

    void (async () => {
      await updateBadge(tabId, heuristic.riskLevel);

      const { apiKey, model, localOnly } = await getGeminiConfig();
      if (localOnly) {
        const localResult = buildFallbackAnalysis(
          heuristic,
          'Local-Only Mode enabled — analysis stayed 100% in your browser.',
        );
        if (tabId !== undefined) tabStates.set(tabId, { heuristic, analysis: localResult });
        sendResponse({ analysis: localResult });
        return;
      }

      const cacheKey = normalizeCacheKey(url, contentHash);
      if (!forceDeep && analysisCache.has(cacheKey)) {
        const cached = analysisCache.get(cacheKey)!;
        if (tabId !== undefined) tabStates.set(tabId, { heuristic, analysis: cached });
        await updateBadge(tabId, cached.riskLevel);
        sendResponse({ analysis: cached });
        return;
      }

      if (heuristic.riskLevel === 'safe' && !forceDeep) {
        const localSafe = buildFallbackAnalysis(heuristic);
        if (tabId !== undefined) tabStates.set(tabId, { heuristic, analysis: localSafe });
        sendResponse({ analysis: localSafe });
        return;
      }

      const analysis = await analyzeWithGemini(redacted, heuristic, { apiKey, model, localOnly });
      if (analysis.source === 'gemini') {
        cacheSet(cacheKey, analysis);
      }

      if (tabId !== undefined) {
        tabStates.set(tabId, { heuristic, analysis });
      }
      await updateBadge(tabId, analysis.riskLevel);
      sendResponse({ analysis });
    })();

    return true;
  }

  return false;
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabStates.delete(tabId);
});
