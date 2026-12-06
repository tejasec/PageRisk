import { getRiskCopy } from '../core/heuristics';
import type { AnalysisResult, HeuristicResult } from '../core/types';
import { applyTrapHighlights, clearTrapHighlights } from './highlighter';

const OVERLAY_HOST_ID = 'pagerisk-root';

export interface OverlayOptions {
  targetHighlightRoot?: Document | HTMLElement;
  onTrustDomain?: (hostname: string) => void;
  onDismiss?: () => void;
  onFeedback?: (rating: 'helpful' | 'not-helpful' | 'incorrect') => void;
  initialHighlights?: boolean;
  showSafePill?: boolean;
}

export interface OverlayRenderMeta {
  redactedCount?: number;
}

export interface OverlayController {
  render: (heuristic: HeuristicResult, analysis: AnalysisResult, meta?: OverlayRenderMeta) => void;
  setHighlightEnabled: (enabled: boolean) => void;
  destroy: () => void;
}

export function createAlertOverlay(options: OverlayOptions = {}): OverlayController {
  let highlightEnabled = options.initialHighlights ?? true;
  const showSafePill = options.showSafePill ?? true;
  let currentHeuristic: HeuristicResult | null = null;
  let currentAnalysis: AnalysisResult | null = null;
  let currentRedactedCount: number | undefined;
  let minimized = false;
  let safeExpanded = false;
  let techOpen = false;
  let feedbackChosen: string | null = null;

  const getHighlightRoot = () => options.targetHighlightRoot ?? document;

  const ensureHost = (): { host: HTMLElement; shadow: ShadowRoot } => {
    let host = document.getElementById(OVERLAY_HOST_ID);
    if (host && host.shadowRoot) {
      return { host, shadow: host.shadowRoot };
    }
    if (host) host.remove();

    host = document.createElement('div');
    host.id = OVERLAY_HOST_ID;
    host.setAttribute('data-pagerisk-ignore', 'true');
    const shadow = host.attachShadow({ mode: 'open' });
    document.documentElement.append(host);
    return { host, shadow };
  };

  const paint = () => {
    if (!currentHeuristic || !currentAnalysis) return;

    const effectiveLevel = currentAnalysis.riskLevel;
    const isSafe = effectiveLevel === 'safe' && currentHeuristic.riskLevel === 'safe';

    if (isSafe && !showSafePill) {
      destroy();
      return;
    }

    const { shadow } = ensureHost();
    while (shadow.firstChild) shadow.firstChild.remove();

    const copy = getRiskCopy(effectiveLevel);
    const isHigh = effectiveLevel === 'high';
    const statusBg = isSafe ? '#ECFDF5' : isHigh ? '#FEF2F2' : '#FFFBEB';
    const statusFg = isSafe ? '#047857' : isHigh ? '#B91C1C' : '#B45309';
    const statusBorder = isSafe ? '#A7F3D0' : isHigh ? '#FECACA' : '#FDE68A';
    const statusIcon = isSafe ? '✓' : '⚠';
    const statusPhrase = isSafe
      ? 'No strong scam signals detected'
      : isHigh
        ? 'High risk — likely scam'
        : 'Caution — verify before acting';

    const style = document.createElement('style');
    style.textContent = `
      :host {
        all: initial;
        position: fixed;
        right: 18px;
        bottom: 18px;
        z-index: 2147483646;
        font-family: Inter, "Plus Jakarta Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      }
      .pill-wrap {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        background: #FFFFFF;
        border: 1px solid ${statusBorder};
        border-left: 4px solid ${statusFg};
        border-radius: 12px;
        padding: 8px 11px 8px 13px;
        box-shadow: 0 8px 24px rgba(15, 23, 42, 0.12);
      }
      .pill-btn {
        background: transparent;
        border: none;
        color: #0F172A;
        font-family: inherit;
        font-size: 12.5px;
        font-weight: 600;
        cursor: pointer;
        padding: 0;
        display: inline-flex;
        align-items: center;
        gap: 6px;
      }
      .pill-dot {
        color: ${statusFg};
        font-weight: 700;
      }
      .pill-close {
        background: transparent;
        border: none;
        color: #475569;
        font-size: 14px;
        line-height: 1;
        cursor: pointer;
        padding: 2px 5px;
        border-radius: 8px;
      }
      .pill-close:hover {
        color: #0F172A;
        background: #F1F5F9;
      }
      .card {
        width: 396px;
        max-width: calc(100vw - 24px);
        max-height: calc(100vh - 34px);
        overflow-y: auto;
        background: #FFFFFF;
        color: #0F172A;
        border: 1px solid #E2E8F0;
        border-top: 4px solid ${statusFg};
        border-radius: 14px;
        box-shadow: 0 14px 36px rgba(15, 23, 42, 0.14);
        padding: 16px;
        box-sizing: border-box;
      }
      .header {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 8px;
        margin-bottom: 10px;
      }
      .badges {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        align-items: center;
      }
      .risk-badge {
        background: ${statusBg};
        color: ${statusFg};
        border: 1px solid ${statusBorder};
        border-radius: 999px;
        padding: 3px 10px;
        font-size: 11.5px;
        font-weight: 700;
      }
      .source-badge {
        background: #EEF2FF;
        color: #3730A3;
        border: 1px solid #C7D2FE;
        border-radius: 999px;
        padding: 3px 9px;
        font-size: 11px;
        font-weight: 600;
      }
      .icon-btn {
        background: #F8FAFC;
        border: 1px solid #E2E8F0;
        color: #475569;
        border-radius: 8px;
        width: 28px;
        height: 28px;
        cursor: pointer;
        font-size: 14px;
        line-height: 1;
        flex-shrink: 0;
      }
      .icon-btn:hover {
        background: #F1F5F9;
        color: #0F172A;
      }
      .headline {
        font-size: 16px;
        font-weight: 700;
        color: #0F172A;
        margin: 0 0 4px 0;
        line-height: 1.3;
      }
      .supportive {
        font-size: 13px;
        color: #475569;
        margin: 0 0 10px 0;
        line-height: 1.5;
      }
      .primary-pill {
        display: inline-block;
        font-size: 12px;
        font-weight: 600;
        color: #FFFFFF;
        background: ${isHigh ? '#B91C1C' : '#1E3A8A'};
        padding: 5px 11px;
        border-radius: 8px;
        margin-bottom: 10px;
      }
      .meta-pills {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        margin: 0 0 10px 0;
      }
      .meta-pill {
        background: #F8FAFC;
        border: 1px solid #E2E8F0;
        color: #475569;
        border-radius: 999px;
        padding: 2px 9px;
        font-size: 11px;
        font-weight: 500;
      }
      .meta-pill.privacy {
        background: #ECFDF5;
        border-color: #A7F3D0;
        color: #047857;
      }
      .section-label {
        font-size: 11.5px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        color: #475569;
        margin: 12px 0 6px 0;
      }
      .harm-card {
        background: ${statusBg};
        border: 1px solid ${statusBorder};
        border-left: 4px solid ${statusFg};
        border-radius: 12px;
        padding: 9px 11px;
        margin-bottom: 6px;
      }
      .harm-title {
        font-size: 12.8px;
        font-weight: 700;
        color: #0F172A;
        margin-bottom: 2px;
      }
      .harm-impact {
        font-size: 12.2px;
        line-height: 1.45;
        color: #475569;
      }
      .signal-item {
        background: #F8FAFC;
        border: 1px solid #E2E8F0;
        border-radius: 12px;
        padding: 8px 10px;
        margin-bottom: 6px;
      }
      .signal-btn {
        width: 100%;
        background: transparent;
        border: none;
        padding: 0;
        text-align: left;
        cursor: pointer;
        color: #0F172A;
        font-family: inherit;
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 6px;
      }
      .signal-title {
        font-size: 12.5px;
        font-weight: 600;
      }
      .signal-tags {
        display: flex;
        gap: 4px;
        flex-shrink: 0;
      }
      .tag {
        font-size: 10.5px;
        font-weight: 600;
        padding: 2px 7px;
        border-radius: 999px;
        background: #E2E8F0;
        color: #475569;
      }
      .tag.strong {
        background: #FEF2F2;
        color: #B91C1C;
      }
      .tag.moderate {
        background: #FFFBEB;
        color: #B45309;
      }
      .signal-explain {
        margin-top: 6px;
        padding-top: 6px;
        border-top: 1px solid #E2E8F0;
        font-size: 12px;
        line-height: 1.45;
        color: #475569;
      }
      .ai-box {
        background: #EEF2FF;
        border: 1px solid #C7D2FE;
        border-radius: 12px;
        padding: 9px 11px;
        font-size: 12.2px;
        line-height: 1.45;
        color: #3730A3;
      }
      ol {
        margin: 0;
        padding-left: 18px;
      }
      li {
        font-size: 12.6px;
        line-height: 1.5;
        color: #0F172A;
        margin-bottom: 5px;
      }
      .reply-box {
        background: #EEF2FF;
        border: 1px solid #C7D2FE;
        border-radius: 12px;
        padding: 9px 11px;
        font-size: 12.2px;
        line-height: 1.45;
        color: #3730A3;
      }
      .reply-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 8px;
        margin-bottom: 4px;
      }
      .copy-btn {
        background: #1E3A8A;
        color: #FFFFFF;
        border: none;
        border-radius: 8px;
        padding: 3px 9px;
        font-size: 11px;
        font-weight: 600;
        cursor: pointer;
      }
      .footer {
        display: flex;
        flex-wrap: wrap;
        gap: 7px;
        margin-top: 12px;
        padding-top: 10px;
        border-top: 1px solid #E2E8F0;
      }
      .btn {
        font-family: inherit;
        font-size: 12px;
        font-weight: 600;
        border-radius: 10px;
        padding: 7px 11px;
        cursor: pointer;
        border: 1px solid #E2E8F0;
        background: #F8FAFC;
        color: #0F172A;
      }
      .btn:hover {
        background: #F1F5F9;
      }
      .btn:focus-visible,
      .icon-btn:focus-visible,
      .pill-btn:focus-visible {
        outline: 2px solid #1E3A8A;
        outline-offset: 2px;
      }
      .btn-active {
        background: #1E3A8A;
        border-color: #1E3A8A;
        color: #FFFFFF;
      }
      .btn-active:hover {
        background: #172554;
      }
      .feedback-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 6px;
        margin-top: 10px;
        font-size: 11.5px;
        color: #475569;
      }
      .fb-btns {
        display: flex;
        gap: 4px;
      }
      .fb-btn {
        background: #F8FAFC;
        border: 1px solid #E2E8F0;
        color: #475569;
        border-radius: 8px;
        padding: 3px 8px;
        font-size: 11px;
        cursor: pointer;
      }
      .fb-btn.selected {
        border-color: #1E3A8A;
        color: #1E3A8A;
        background: #EEF2FF;
      }
      .note {
        margin-top: 8px;
        font-size: 11.5px;
        color: #475569;
        line-height: 1.45;
      }
    `;

    shadow.append(style);

    if ((isSafe && !safeExpanded) || (!isSafe && minimized)) {
      const wrap = document.createElement('div');
      wrap.className = 'pill-wrap';

      const pill = document.createElement('button');
      pill.type = 'button';
      pill.className = 'pill-btn';

      const dot = document.createElement('span');
      dot.className = 'pill-dot';
      dot.textContent = statusIcon;

      const label = document.createElement('span');
      label.textContent = isSafe
        ? 'PageRisk · No strong scam signals detected'
        : `PageRisk · ${statusPhrase}`;

      pill.append(dot, label);
      pill.addEventListener('click', () => {
        if (isSafe) {
          safeExpanded = true;
        } else {
          minimized = false;
        }
        paint();
      });

      const closePill = document.createElement('button');
      closePill.type = 'button';
      closePill.className = 'pill-close';
      closePill.title = 'Hide PageRisk Pill';
      closePill.textContent = '×';
      closePill.addEventListener('click', () => {
        destroy();
        options.onDismiss?.();
      });

      wrap.append(pill, closePill);
      shadow.append(wrap);
      return;
    }

    const card = document.createElement('section');
    card.className = 'card';
    card.setAttribute('role', 'status');
    card.setAttribute('aria-label', 'PageRisk Safety Verdict');

    const header = document.createElement('div');
    header.className = 'header';

    const badges = document.createElement('div');
    badges.className = 'badges';

    const riskBadge = document.createElement('span');
    riskBadge.className = 'risk-badge';
    riskBadge.textContent = `${statusIcon} ${statusPhrase}`;

    const sourceBadge = document.createElement('span');
    sourceBadge.className = 'source-badge';
    sourceBadge.textContent =
      currentAnalysis.source === 'gemini'
        ? `Gemini AI (${currentAnalysis.model ?? 'flash'})`
        : 'Detected Facts (Local)';

    badges.append(riskBadge, sourceBadge);

    const controls = document.createElement('div');
    controls.style.display = 'flex';
    controls.style.gap = '4px';

    const minBtn = document.createElement('button');
    minBtn.type = 'button';
    minBtn.className = 'icon-btn';
    minBtn.title = 'Minimize to pill';
    minBtn.textContent = '–';
    minBtn.addEventListener('click', () => {
      if (isSafe) {
        safeExpanded = false;
      } else {
        minimized = true;
      }
      paint();
    });

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'icon-btn';
    closeBtn.title = 'Dismiss';
    closeBtn.textContent = '×';
    closeBtn.addEventListener('click', () => {
      destroy();
      options.onDismiss?.();
    });

    controls.append(minBtn, closeBtn);
    header.append(badges, controls);

    const headline = document.createElement('h3');
    headline.className = 'headline';
    headline.textContent = copy.headline;

    const supportive = document.createElement('p');
    supportive.className = 'supportive';
    supportive.textContent = copy.supportiveNote;

    const primaryPill = document.createElement('div');
    primaryPill.className = 'primary-pill';
    primaryPill.textContent = `Recommended: ${copy.primaryAction}`;

    const metaPills = document.createElement('div');
    metaPills.className = 'meta-pills';

    const scanPill = document.createElement('span');
    scanPill.className = 'meta-pill';
    scanPill.textContent = `Local scan: ${currentHeuristic.scanDurationMs} ms`;
    metaPills.append(scanPill);

    if (typeof currentRedactedCount === 'number') {
      const piiPill = document.createElement('span');
      piiPill.className = 'meta-pill privacy';
      piiPill.textContent = `${currentRedactedCount} PII masked`;
      metaPills.append(piiPill);
    }

    card.append(header, headline, supportive, primaryPill, metaPills);

    if (currentAnalysis.whatBadCanHappen.length > 0) {
      const harmLabel = document.createElement('div');
      harmLabel.className = 'section-label';
      harmLabel.textContent = isSafe ? 'Page Status' : 'What Bad Can Happen';
      card.append(harmLabel);
      for (const harm of currentAnalysis.whatBadCanHappen.slice(0, 2)) {
        const hCard = document.createElement('div');
        hCard.className = 'harm-card';
        const hTitle = document.createElement('div');
        hTitle.className = 'harm-title';
        hTitle.textContent = harm.title;
        const hImpact = document.createElement('div');
        hImpact.className = 'harm-impact';
        hImpact.textContent = harm.impact;
        hCard.append(hTitle, hImpact);
        card.append(hCard);
      }
    }

    if (currentHeuristic.findings.length > 0) {
      const evLabel = document.createElement('div');
      evLabel.className = 'section-label';
      evLabel.textContent = 'Why this looks risky (Detected Facts)';
      card.append(evLabel);

      for (const f of currentHeuristic.findings.slice(0, 4)) {
        const item = document.createElement('div');
        item.className = 'signal-item';

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'signal-btn';

        const titleSpan = document.createElement('span');
        titleSpan.className = 'signal-title';
        titleSpan.textContent = f.title;

        const tags = document.createElement('span');
        tags.className = 'signal-tags';

        const strTag = document.createElement('span');
        strTag.className = `tag ${f.strength === 'Strong' ? 'strong' : f.strength === 'Moderate' ? 'moderate' : ''}`;
        strTag.textContent = f.strength;

        const srcTag = document.createElement('span');
        srcTag.className = 'tag';
        srcTag.textContent = f.source;

        tags.append(strTag, srcTag);
        btn.append(titleSpan, tags);

        const explain = document.createElement('div');
        explain.className = 'signal-explain';
        explain.style.display = 'none';
        explain.textContent = `${f.whyDangerous}${f.evidenceValue ? ` (${f.evidenceValue})` : ''}`;

        btn.addEventListener('click', () => {
          explain.style.display = explain.style.display === 'none' ? 'block' : 'none';
        });

        item.append(btn, explain);
        card.append(item);
      }
    }

    if (currentAnalysis.source === 'gemini') {
      const aiLabel = document.createElement('div');
      aiLabel.className = 'section-label';
      aiLabel.textContent = 'AI Explanation (Gemini)';
      const aiBox = document.createElement('div');
      aiBox.className = 'ai-box';
      aiBox.textContent = `ℹ ${currentAnalysis.howYouAreVulnerable} (AI can be wrong — verify important actions.)`;
      card.append(aiLabel, aiBox);
    }

    if (currentAnalysis.safeActions.length > 0) {
      const sLabel = document.createElement('div');
      sLabel.className = 'section-label';
      sLabel.textContent = 'What to do';
      const ol = document.createElement('ol');
      for (const step of currentAnalysis.safeActions.slice(0, 3)) {
        const li = document.createElement('li');
        li.textContent = step;
        ol.append(li);
      }
      card.append(sLabel, ol);
    }

    if (currentAnalysis.safeReply && !isSafe) {
      const rLabel = document.createElement('div');
      rLabel.className = 'section-label';
      rLabel.textContent = 'Suggested Safe Reply';

      const rBox = document.createElement('div');
      rBox.className = 'reply-box';
      const rRow = document.createElement('div');
      rRow.className = 'reply-row';
      const rTag = document.createElement('strong');
      rTag.textContent = 'Copyable refusal';
      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'copy-btn';
      copyBtn.textContent = 'Copy';
      copyBtn.addEventListener('click', () => {
        navigator.clipboard?.writeText(currentAnalysis?.safeReply ?? '').catch(() => {});
        copyBtn.textContent = 'Copied!';
        setTimeout(() => {
          copyBtn.textContent = 'Copy';
        }, 1500);
      });
      rRow.append(rTag, copyBtn);

      const rText = document.createElement('div');
      rText.textContent = currentAnalysis.safeReply;
      rBox.append(rRow, rText);
      card.append(rLabel, rBox);
    }

    const techBtn = document.createElement('button');
    techBtn.type = 'button';
    techBtn.className = 'btn';
    techBtn.style.marginTop = '8px';
    techBtn.textContent = techOpen ? 'Hide technical details' : 'See technical details';
    techBtn.addEventListener('click', () => {
      techOpen = !techOpen;
      paint();
    });
    card.append(techBtn);

    if (techOpen) {
      const techBox = document.createElement('div');
      techBox.className = 'note';
      techBox.textContent = `Host: ${currentHeuristic.hostname} · Transport: ${
        currentHeuristic.surface.isHttps ? 'HTTPS (encrypted)' : 'HTTP (unencrypted)'
      } · 3rd-party scripts: ${currentHeuristic.surface.thirdPartyScriptCount} · External forms: ${
        currentHeuristic.surface.externalFormCount
      } · Mismatched links: ${currentHeuristic.surface.mismatchedLinkCount}`;
      card.append(techBox);
    }

    const footer = document.createElement('div');
    footer.className = 'footer';

    if (!isSafe) {
      const highlightBtn = document.createElement('button');
      highlightBtn.type = 'button';
      highlightBtn.className = `btn ${highlightEnabled ? 'btn-active' : ''}`;
      highlightBtn.textContent = highlightEnabled ? 'Highlights: ON' : 'Highlight Traps';
      highlightBtn.addEventListener('click', () => {
        highlightEnabled = !highlightEnabled;
        if (currentHeuristic) {
          applyTrapHighlights(currentHeuristic.flaggedElements, highlightEnabled, getHighlightRoot());
        }
        paint();
      });

      const trustBtn = document.createElement('button');
      trustBtn.type = 'button';
      trustBtn.className = 'btn';
      trustBtn.textContent = 'Trust This Site';
      trustBtn.addEventListener('click', () => {
        const host = currentHeuristic?.hostname ?? '';
        destroy();
        if (host) options.onTrustDomain?.(host);
      });

      footer.append(highlightBtn, trustBtn);
    }

    const dismissBtn = document.createElement('button');
    dismissBtn.type = 'button';
    dismissBtn.className = 'btn';
    dismissBtn.textContent = isSafe ? 'Close' : 'Dismiss';
    dismissBtn.addEventListener('click', () => {
      destroy();
      options.onDismiss?.();
    });

    footer.append(dismissBtn);
    card.append(footer);

    const fbRow = document.createElement('div');
    fbRow.className = 'feedback-row';
    const fbLabel = document.createElement('span');
    fbLabel.textContent = feedbackChosen ? 'Thanks for the feedback.' : 'Was this warning helpful?';
    const fbBtns = document.createElement('div');
    fbBtns.className = 'fb-btns';

    const fbChoices: Array<{ key: 'helpful' | 'not-helpful' | 'incorrect'; text: string }> = [
      { key: 'helpful', text: 'Helpful' },
      { key: 'not-helpful', text: 'Not helpful' },
      { key: 'incorrect', text: 'Incorrect' },
    ];
    for (const c of fbChoices) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = `fb-btn ${feedbackChosen === c.key ? 'selected' : ''}`;
      b.textContent = c.text;
      b.addEventListener('click', () => {
        feedbackChosen = c.key;
        options.onFeedback?.(c.key);
        paint();
      });
      fbBtns.append(b);
    }
    fbRow.append(fbLabel, fbBtns);
    card.append(fbRow);

    if (currentAnalysis.fallbackReason && !isSafe) {
      const note = document.createElement('div');
      note.className = 'note';
      note.textContent = `ℹ ${currentAnalysis.fallbackReason}`;
      card.append(note);
    }

    shadow.append(card);
  };

  const destroy = () => {
    clearTrapHighlights(getHighlightRoot());
    document.getElementById(OVERLAY_HOST_ID)?.remove();
  };

  return {
    render: (heuristic, analysis, meta) => {
      currentHeuristic = heuristic;
      currentAnalysis = analysis;
      if (meta && typeof meta.redactedCount === 'number') {
        currentRedactedCount = meta.redactedCount;
      }
      const isSafe = analysis.riskLevel === 'safe' && heuristic.riskLevel === 'safe';
      if (isSafe) {
        clearTrapHighlights(getHighlightRoot());
      } else {
        applyTrapHighlights(heuristic.flaggedElements, highlightEnabled, getHighlightRoot());
      }
      paint();
    },
    setHighlightEnabled: (enabled) => {
      highlightEnabled = enabled;
      if (currentHeuristic && currentHeuristic.riskLevel !== 'safe') {
        applyTrapHighlights(currentHeuristic.flaggedElements, highlightEnabled, getHighlightRoot());
      }
      paint();
    },
    destroy,
  };
}
