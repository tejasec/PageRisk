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
    const accent = isSafe ? '#3b82f6' : isHigh ? '#dc2626' : '#d97706';
    const accentSoft = isSafe
      ? 'rgba(59, 130, 246, 0.14)'
      : isHigh
        ? 'rgba(220, 38, 38, 0.15)'
        : 'rgba(217, 119, 6, 0.15)';
    const badgeColor = isSafe ? '#93c5fd' : isHigh ? '#fca5a5' : '#fde68a';
    const statusIcon = isSafe ? '🛡️' : isHigh ? '⚠️' : '❓';

    const style = document.createElement('style');
    style.textContent = `
      :host {
        all: initial;
        position: fixed;
        right: 18px;
        bottom: 18px;
        z-index: 2147483646;
        font-family: Inter, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      }
      .pill-wrap {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        background: #0f172a;
        border: 1.5px solid ${accent};
        border-radius: 999px;
        padding: 7px 10px 7px 13px;
        box-shadow: 0 10px 28px rgba(2, 6, 23, 0.45);
      }
      .pill-btn {
        background: transparent;
        border: none;
        color: #f8fafc;
        font-family: inherit;
        font-size: 12.5px;
        font-weight: 700;
        cursor: pointer;
        padding: 0;
        display: inline-flex;
        align-items: center;
        gap: 6px;
      }
      .pill-close {
        background: transparent;
        border: none;
        color: #94a3b8;
        font-size: 13px;
        line-height: 1;
        cursor: pointer;
        padding: 2px 5px;
        border-radius: 999px;
      }
      .pill-close:hover {
        color: #ffffff;
        background: #1e293b;
      }
      .card {
        width: 392px;
        max-width: calc(100vw - 24px);
        max-height: calc(100vh - 34px);
        overflow-y: auto;
        background: #0f172a;
        color: #f1f5f9;
        border: 1.5px solid ${accent};
        border-radius: 14px;
        box-shadow: 0 20px 50px rgba(2, 6, 23, 0.55);
        padding: 16px;
        box-sizing: border-box;
      }
      .header {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 8px;
        margin-bottom: 8px;
      }
      .badges {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        align-items: center;
      }
      .risk-badge {
        background: ${accentSoft};
        color: ${badgeColor};
        border: 1px solid ${accent};
        border-radius: 999px;
        padding: 3px 9px;
        font-size: 11px;
        font-weight: 800;
      }
      .source-badge {
        background: ${currentAnalysis.source === 'gemini' ? 'rgba(59, 130, 246, 0.18)' : 'rgba(148, 163, 184, 0.14)'};
        color: ${currentAnalysis.source === 'gemini' ? '#93c5fd' : '#cbd5e1'};
        border: 1px solid ${currentAnalysis.source === 'gemini' ? 'rgba(59, 130, 246, 0.45)' : 'rgba(148, 163, 184, 0.3)'};
        border-radius: 999px;
        padding: 3px 8px;
        font-size: 10.5px;
        font-weight: 600;
      }
      .icon-btn {
        background: transparent;
        border: 1px solid #334155;
        color: #94a3b8;
        border-radius: 7px;
        width: 26px;
        height: 26px;
        cursor: pointer;
        font-size: 13px;
        line-height: 1;
        flex-shrink: 0;
      }
      .icon-btn:hover {
        background: #1e293b;
        color: #f8fafc;
      }
      .headline {
        font-size: 16px;
        font-weight: 800;
        color: #ffffff;
        margin: 0 0 4px 0;
        line-height: 1.3;
      }
      .supportive {
        font-size: 12.6px;
        color: #cbd5e1;
        margin: 0 0 8px 0;
        line-height: 1.45;
      }
      .primary-pill {
        display: inline-block;
        font-size: 11.5px;
        font-weight: 700;
        color: ${isSafe ? '#bfdbfe' : '#ffffff'};
        background: ${isSafe ? 'rgba(59, 130, 246, 0.2)' : accent};
        padding: 4px 10px;
        border-radius: 7px;
        margin-bottom: 10px;
      }
      .meta-pills {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        margin: 0 0 10px 0;
      }
      .meta-pill {
        background: rgba(15, 23, 42, 0.7);
        border: 1px solid #334155;
        color: #94a3b8;
        border-radius: 999px;
        padding: 2px 8px;
        font-size: 10.5px;
        font-weight: 600;
      }
      .meta-pill.privacy {
        border-color: rgba(59, 130, 246, 0.45);
        color: #93c5fd;
        background: rgba(59, 130, 246, 0.1);
      }
      .section-label {
        font-size: 11px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        color: #94a3b8;
        margin: 12px 0 6px 0;
      }
      .harm-card {
        background: ${isSafe ? 'rgba(59, 130, 246, 0.08)' : 'rgba(220, 38, 38, 0.09)'};
        border-left: 3px solid ${accent};
        border-radius: 6px;
        padding: 8px 10px;
        margin-bottom: 6px;
      }
      .harm-title {
        font-size: 12.5px;
        font-weight: 700;
        color: #ffffff;
        margin-bottom: 2px;
      }
      .harm-impact {
        font-size: 12px;
        line-height: 1.44;
        color: #e2e8f0;
      }
      .signal-item {
        background: #111827;
        border: 1px solid #1e293b;
        border-radius: 8px;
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
        color: #f8fafc;
        font-family: inherit;
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 6px;
      }
      .signal-title {
        font-size: 12.2px;
        font-weight: 600;
      }
      .signal-tags {
        display: flex;
        gap: 4px;
        flex-shrink: 0;
      }
      .tag {
        font-size: 10px;
        font-weight: 700;
        padding: 2px 6px;
        border-radius: 999px;
        background: #1e293b;
        color: #cbd5e1;
      }
      .tag.strong {
        background: rgba(220, 38, 38, 0.22);
        color: #fca5a5;
      }
      .tag.moderate {
        background: rgba(217, 119, 6, 0.22);
        color: #fde68a;
      }
      .signal-explain {
        margin-top: 6px;
        padding-top: 6px;
        border-top: 1px solid #1e293b;
        font-size: 11.8px;
        line-height: 1.44;
        color: #cbd5e1;
      }
      ol {
        margin: 0;
        padding-left: 18px;
      }
      li {
        font-size: 12.4px;
        line-height: 1.48;
        color: #e2e8f0;
        margin-bottom: 5px;
      }
      .reply-box {
        background: rgba(59, 130, 246, 0.1);
        border: 1px solid rgba(59, 130, 246, 0.35);
        border-radius: 8px;
        padding: 8px 10px;
        font-size: 12px;
        line-height: 1.45;
        color: #dbeafe;
      }
      .reply-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 8px;
        margin-bottom: 4px;
      }
      .copy-btn {
        background: #1d4ed8;
        color: #ffffff;
        border: none;
        border-radius: 6px;
        padding: 3px 8px;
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
        border-top: 1px solid #1e293b;
      }
      .btn {
        font-family: inherit;
        font-size: 12px;
        font-weight: 600;
        border-radius: 8px;
        padding: 7px 10px;
        cursor: pointer;
        border: 1px solid #334155;
        background: #1e293b;
        color: #e2e8f0;
      }
      .btn:hover {
        background: #334155;
      }
      .btn-active {
        background: ${accentSoft};
        border-color: ${accent};
        color: #ffffff;
      }
      .feedback-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 6px;
        margin-top: 10px;
        font-size: 11px;
        color: #94a3b8;
      }
      .fb-btns {
        display: flex;
        gap: 4px;
      }
      .fb-btn {
        background: #111827;
        border: 1px solid #334155;
        color: #cbd5e1;
        border-radius: 6px;
        padding: 2px 7px;
        font-size: 10.5px;
        cursor: pointer;
      }
      .fb-btn.selected {
        border-color: #3b82f6;
        color: #93c5fd;
      }
      .note {
        margin-top: 8px;
        font-size: 11px;
        color: #94a3b8;
        line-height: 1.4;
      }
    `;

    shadow.append(style);

    if ((isSafe && !safeExpanded) || (!isSafe && minimized)) {
      const wrap = document.createElement('div');
      wrap.className = 'pill-wrap';

      const pill = document.createElement('button');
      pill.type = 'button';
      pill.className = 'pill-btn';
      pill.textContent = isSafe
        ? `🛡️ PageRisk · ${copy.headline}`
        : `${statusIcon} PageRisk · ${copy.label}`;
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
    riskBadge.textContent = `${statusIcon} ${copy.label}`;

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

    // What Bad Can Happen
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

    // Evidence Card (expandable Detected Facts)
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

    // AI Interpretation when Gemini ran
    if (currentAnalysis.source === 'gemini') {
      const aiLabel = document.createElement('div');
      aiLabel.className = 'section-label';
      aiLabel.textContent = 'AI Interpretation (Gemini)';
      const aiText = document.createElement('p');
      aiText.className = 'supportive';
      aiText.textContent = `${currentAnalysis.howYouAreVulnerable} (AI can be wrong — verify important actions.)`;
      card.append(aiLabel, aiText);
    }

    // Guided Actions ("What to do")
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

    // Expandable technical details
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

    // Footer actions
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

    // Feedback row + AI disclaimer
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
      note.textContent = currentAnalysis.fallbackReason;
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
