import type { FlaggedElementRef, HeuristicResult } from '../core/types';

const FRICTION_HOST_ID = 'pagerisk-friction-root';
const SENSITIVE_PASTE_RE = /(password|passcode|otp|pin|upi|cvv|cvc|card|mpin|secret)/i;

export interface FrictionOptions {
  targetRoot?: Document | HTMLElement;
  getHeuristic: () => HeuristicResult | null;
  onOutcome?: (outcome: 'cancelled' | 'proceeded', actionLabel: string) => void;
  simulateProceedInSandbox?: boolean;
}

export interface FrictionController {
  destroy: () => void;
}

function isSensitiveInput(el: HTMLElement): el is HTMLInputElement | HTMLTextAreaElement {
  if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)) return false;
  if (el instanceof HTMLInputElement && el.type.toLowerCase() === 'password') return true;
  const meta = `${el.name} ${el.id} ${el.placeholder} ${el.getAttribute('autocomplete') ?? ''}`;
  return SENSITIVE_PASTE_RE.test(meta);
}

function showFrictionModal(params: {
  title: string;
  dangerDetail: string;
  actionLabel: string;
  riskLabel: string;
  onCancel: () => void;
  onProceed: () => void;
}): void {
  const existing = document.getElementById(FRICTION_HOST_ID);
  if (existing) existing.remove();

  const host = document.createElement('div');
  host.id = FRICTION_HOST_ID;
  host.setAttribute('data-pagerisk-ignore', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = `
    :host {
      all: initial;
      position: fixed;
      inset: 0;
      z-index: 2147483647;
      font-family: Inter, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    .backdrop {
      position: fixed;
      inset: 0;
      background: rgba(15, 23, 42, 0.72);
      backdrop-filter: blur(4px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
    }
    .modal {
      width: 100%;
      max-width: 450px;
      background: #0f172a;
      color: #f8fafc;
      border: 1px solid rgba(239, 68, 68, 0.55);
      border-radius: 14px;
      box-shadow: 0 24px 56px rgba(0, 0, 0, 0.5);
      padding: 20px;
      box-sizing: border-box;
    }
    .pill {
      display: inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      background: rgba(239, 68, 68, 0.2);
      color: #fca5a5;
      border: 1px solid rgba(239, 68, 68, 0.45);
      margin-bottom: 10px;
    }
    h2 {
      margin: 0 0 8px 0;
      font-size: 18px;
      line-height: 1.3;
      color: #ffffff;
    }
    p {
      margin: 0 0 12px 0;
      font-size: 14px;
      line-height: 1.5;
      color: #cbd5e1;
    }
    .detail-box {
      background: rgba(239, 68, 68, 0.1);
      border-left: 3px solid #ef4444;
      border-radius: 6px;
      padding: 10px 12px;
      font-size: 13.5px;
      line-height: 1.48;
      color: #fee2e2;
      margin-bottom: 16px;
      word-break: break-word;
    }
    .actions {
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
    }
    button {
      font-family: inherit;
      font-size: 13px;
      font-weight: 600;
      border-radius: 8px;
      padding: 10px 14px;
      cursor: pointer;
      border: none;
      transition: background 0.15s ease;
    }
    button:focus-visible {
      outline: 2px solid #93c5fd;
      outline-offset: 2px;
    }
    .btn-safe {
      flex: 1;
      background: #2563eb;
      color: #ffffff;
    }
    .btn-safe:hover {
      background: #1d4ed8;
    }
    .btn-proceed {
      background: transparent;
      color: #94a3b8;
      border: 1px solid #334155;
    }
    .btn-proceed:hover {
      background: #1e293b;
      color: #f8fafc;
    }
  `;

  const backdrop = document.createElement('div');
  backdrop.className = 'backdrop';
  backdrop.setAttribute('role', 'dialog');
  backdrop.setAttribute('aria-modal', 'true');

  const modal = document.createElement('div');
  modal.className = 'modal';

  const pill = document.createElement('div');
  pill.className = 'pill';
  pill.textContent = `⚠ PageRisk Guard · ${params.riskLabel}`;

  const heading = document.createElement('h2');
  heading.textContent = params.title;

  const subtitle = document.createElement('p');
  subtitle.textContent = `Action paused: ${params.actionLabel}`;

  const detailBox = document.createElement('div');
  detailBox.className = 'detail-box';
  detailBox.textContent = params.dangerDetail;

  const actions = document.createElement('div');
  actions.className = 'actions';

  const cancelBtn = document.createElement('button');
  cancelBtn.type = 'button';
  cancelBtn.className = 'btn-safe';
  cancelBtn.textContent = 'Do not proceed (Stay safe)';

  const proceedBtn = document.createElement('button');
  proceedBtn.type = 'button';
  proceedBtn.className = 'btn-proceed';
  proceedBtn.textContent = 'I understand the risk — continue';

  const close = () => {
    window.removeEventListener('keydown', onKeyDown, true);
    host.remove();
  };

  const onKeyDown = (ev: KeyboardEvent) => {
    if (ev.key === 'Escape') {
      ev.preventDefault();
      close();
      params.onCancel();
    }
  };

  cancelBtn.addEventListener('click', () => {
    close();
    params.onCancel();
  });

  proceedBtn.addEventListener('click', () => {
    close();
    params.onProceed();
  });

  backdrop.addEventListener('click', (ev) => {
    if (ev.target === backdrop) {
      close();
      params.onCancel();
    }
  });

  actions.append(cancelBtn, proceedBtn);
  modal.append(pill, heading, subtitle, detailBox, actions);
  backdrop.append(modal);
  shadow.append(style, backdrop);
  document.documentElement.append(host);

  window.addEventListener('keydown', onKeyDown, true);
  cancelBtn.focus();
}

function findFlagForElement(
  el: HTMLElement,
  heuristic: HeuristicResult,
): FlaggedElementRef | undefined {
  const trapId = el.dataset.pageriskTrapId;
  if (trapId) {
    return heuristic.flaggedElements.find((f) => f.trapId === trapId);
  }
  return heuristic.flaggedElements.find((f) => f.element === el);
}

export function attachPreActionFriction(options: FrictionOptions): FrictionController {
  const root = options.targetRoot ?? document;

  const shouldIgnore = (target: EventTarget | null): boolean => {
    if (!(target instanceof Node)) return true;
    const el = target instanceof Element ? target : target.parentElement;
    if (!el) return true;
    return Boolean(
      el.closest('[data-pagerisk-ignore="true"], #pagerisk-root, #pagerisk-friction-root'),
    );
  };

  const onSubmit = (e: Event) => {
    if (shouldIgnore(e.target)) return;
    const heuristic = options.getHeuristic();
    if (!heuristic || heuristic.riskLevel === 'safe') return;

    const form = e.target as HTMLFormElement;
    if (form.dataset.pageriskApproved === '1') {
      delete form.dataset.pageriskApproved;
      if (options.simulateProceedInSandbox) {
        e.preventDefault();
        options.onOutcome?.('proceeded', 'Form submission override allowed (Sandbox stayed on page)');
      }
      return;
    }

    const flag = findFlagForElement(form, heuristic);
    const hasSensitive = Boolean(
      form.querySelector(
        'input[type="password"], input[name*="pin" i], input[name*="otp" i], input[name*="upi" i]',
      ),
    );
    if (!flag && !hasSensitive && heuristic.riskLevel !== 'high') return;

    e.preventDefault();
    e.stopPropagation();
    e.stopImmediatePropagation();

    const actionTarget = form.getAttribute('action') || heuristic.hostname;
    const consequenceLead = heuristic.consequences[0]?.whatCanHappen;
    const dangerDetail = [
      flag?.reason ??
        `Submitting this form sends data toward "${actionTarget}" on a page with ${heuristic.riskLevel === 'high' ? 'strong scam signals' : 'warning signs'}.`,
      consequenceLead ? `What can happen if you continue: ${consequenceLead}` : '',
    ]
      .filter(Boolean)
      .join(' ');

    showFrictionModal({
      title: 'Pause before submitting this form',
      dangerDetail,
      actionLabel: `Submit form to ${actionTarget}`,
      riskLabel: heuristic.riskLevel === 'high' ? 'High risk' : 'Caution',
      onCancel: () => {
        options.onOutcome?.('cancelled', 'Paused risky form submission');
      },
      onProceed: () => {
        form.dataset.pageriskApproved = '1';
        if (options.simulateProceedInSandbox) {
          options.onOutcome?.('proceeded', 'Form submission override allowed (Sandbox stayed on page)');
          delete form.dataset.pageriskApproved;
          return;
        }
        options.onOutcome?.('proceeded', 'Proceeded with form submission');
        form.requestSubmit();
      },
    });
  };

  const onClick = (e: Event) => {
    if (shouldIgnore(e.target)) return;
    const heuristic = options.getHeuristic();
    if (!heuristic || heuristic.riskLevel === 'safe') return;

    const targetEl = e.target as HTMLElement;
    const submitBtn = targetEl.closest(
      'button[type="submit"], button:not([type]), input[type="submit"]',
    );
    if (submitBtn && submitBtn.closest('form')) {
      return;
    }

    const interactive = targetEl.closest('a, button, [role="button"]') as HTMLElement | null;
    if (!interactive) return;

    if (interactive.dataset.pageriskApproved === '1') {
      delete interactive.dataset.pageriskApproved;
      if (options.simulateProceedInSandbox) {
        e.preventDefault();
        options.onOutcome?.('proceeded', 'Link/CTA override allowed (Sandbox stayed on page)');
      }
      return;
    }

    const flag = findFlagForElement(interactive, heuristic);
    const isAnchor = interactive instanceof HTMLAnchorElement;
    const rawHref = isAnchor ? (interactive.getAttribute('href') ?? '') : '';
    const isExternalOnHighRisk =
      isAnchor && heuristic.riskLevel === 'high' && rawHref.startsWith('http');

    if (!flag && !isExternalOnHighRisk) return;

    e.preventDefault();
    e.stopPropagation();
    e.stopImmediatePropagation();

    const label = (interactive.textContent ?? rawHref ?? 'Action').trim().slice(0, 60);
    const consequenceLead = heuristic.consequences[0]?.whatCanHappen;
    const dangerDetail = [
      flag?.reason ??
        `This link ("${rawHref}") sits inside a page with ${heuristic.riskLevel === 'high' ? 'strong scam signals' : 'warning signs'}.`,
      consequenceLead ? `What can happen if you continue: ${consequenceLead}` : '',
    ]
      .filter(Boolean)
      .join(' ');

    showFrictionModal({
      title: 'Pause before opening this link',
      dangerDetail,
      actionLabel: `Open "${label}"`,
      riskLabel: heuristic.riskLevel === 'high' ? 'High risk' : 'Caution',
      onCancel: () => {
        options.onOutcome?.('cancelled', `Paused click on "${label}"`);
      },
      onProceed: () => {
        interactive.dataset.pageriskApproved = '1';
        if (options.simulateProceedInSandbox) {
          options.onOutcome?.('proceeded', `Click override allowed for "${label}" (Sandbox stayed on page)`);
          delete interactive.dataset.pageriskApproved;
          return;
        }
        options.onOutcome?.('proceeded', `Proceeded to "${label}"`);
        interactive.click();
      },
    });
  };

  const onPaste = (e: Event) => {
    if (shouldIgnore(e.target)) return;
    const heuristic = options.getHeuristic();
    if (!heuristic || heuristic.riskLevel === 'safe') return;

    const target = e.target as HTMLElement;
    if (!isSensitiveInput(target)) return;

    if (target.dataset.pageriskPasteApproved === '1') {
      delete target.dataset.pageriskPasteApproved;
      return;
    }

    const clipEvent = e as ClipboardEvent;
    const pastedText = clipEvent.clipboardData?.getData('text') ?? '';

    e.preventDefault();
    e.stopPropagation();
    e.stopImmediatePropagation();

    const consequenceLead = heuristic.consequences[0]?.whatCanHappen;
    showFrictionModal({
      title: 'Verify before pasting sensitive details',
      dangerDetail: [
        `You are pasting into a sensitive field (${target.name || target.type}) on a page flagged by PageRisk.`,
        consequenceLead ? `What can happen if you continue: ${consequenceLead}` : '',
      ]
        .filter(Boolean)
        .join(' '),
      actionLabel: 'Paste into sensitive input',
      riskLabel: heuristic.riskLevel === 'high' ? 'High risk' : 'Caution',
      onCancel: () => {
        options.onOutcome?.('cancelled', 'Paused paste into sensitive field');
      },
      onProceed: () => {
        target.dataset.pageriskPasteApproved = '1';
        if (pastedText) {
          const start = target.selectionStart ?? target.value.length;
          const end = target.selectionEnd ?? target.value.length;
          target.value = `${target.value.slice(0, start)}${pastedText}${target.value.slice(end)}`;
          target.dispatchEvent(new Event('input', { bubbles: true }));
        }
        options.onOutcome?.('proceeded', 'Allowed paste into sensitive field');
      },
    });
  };

  root.addEventListener('submit', onSubmit, true);
  root.addEventListener('click', onClick, true);
  root.addEventListener('paste', onPaste, true);

  return {
    destroy: () => {
      root.removeEventListener('submit', onSubmit, true);
      root.removeEventListener('click', onClick, true);
      root.removeEventListener('paste', onPaste, true);
      document.getElementById(FRICTION_HOST_ID)?.remove();
    },
  };
}
