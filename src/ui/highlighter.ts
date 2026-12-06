import type { FlaggedElementRef } from '../core/types';

const STYLE_ID = 'pagerisk-highlight-styles';

function ensureHighlightStyles(doc: Document): void {
  if (doc.getElementById(STYLE_ID)) return;
  const style = doc.createElement('style');
  style.id = STYLE_ID;
  style.setAttribute('data-pagerisk-ignore', 'true');
  style.textContent = `
    [data-pagerisk-highlight="high"] {
      outline: 2.5px solid #dc2626 !important;
      outline-offset: 3px !important;
      background-color: rgba(220, 38, 38, 0.08) !important;
      border-radius: 6px !important;
    }
    [data-pagerisk-highlight="medium"] {
      outline: 2.5px solid #d97706 !important;
      outline-offset: 3px !important;
      background-color: rgba(217, 119, 6, 0.08) !important;
      border-radius: 6px !important;
    }
    .pagerisk-trap-badge {
      display: inline-flex !important;
      align-items: center !important;
      gap: 4px !important;
      margin-left: 6px !important;
      margin-bottom: 4px !important;
      padding: 2px 7px !important;
      border-radius: 999px !important;
      font-family: system-ui, -apple-system, sans-serif !important;
      font-size: 11px !important;
      font-weight: 700 !important;
      line-height: 1.3 !important;
      letter-spacing: 0.02em !important;
      color: #ffffff !important;
      background: #dc2626 !important;
      box-shadow: 0 2px 6px rgba(0, 0, 0, 0.2) !important;
      vertical-align: middle !important;
      user-select: none !important;
      pointer-events: none !important;
    }
    .pagerisk-trap-badge[data-severity="medium"] {
      background: #d97706 !important;
    }
  `;
  (doc.head ?? doc.documentElement).appendChild(style);
}

export function clearTrapHighlights(root: Document | HTMLElement = document): void {
  const highlighted = root.querySelectorAll('[data-pagerisk-highlight]');
  highlighted.forEach((el) => {
    el.removeAttribute('data-pagerisk-highlight');
  });
  const badges = root.querySelectorAll('[data-pagerisk-badge="true"]');
  badges.forEach((badge) => badge.remove());
}

export function applyTrapHighlights(
  flaggedElements: FlaggedElementRef[],
  enabled: boolean,
  root: Document | HTMLElement = document,
): void {
  const doc = 'ownerDocument' in root && root.ownerDocument ? root.ownerDocument : (root as Document);
  clearTrapHighlights(root);
  if (!enabled || flaggedElements.length === 0) return;

  ensureHighlightStyles(doc);

  for (const item of flaggedElements) {
    const el =
      item.element && elInRoot(item.element, root)
        ? item.element
        : (root.querySelector(`[data-pagerisk-trap-id="${item.trapId}"]`) as HTMLElement | null);

    if (!el) continue;

    el.setAttribute('data-pagerisk-highlight', item.severity);
    if (!el.getAttribute('title')) {
      el.setAttribute('title', `PageRisk: ${item.reason}`);
    }

    const badge = doc.createElement('span');
    badge.className = 'pagerisk-trap-badge';
    badge.setAttribute('data-pagerisk-badge', 'true');
    badge.setAttribute('data-pagerisk-ignore', 'true');
    badge.setAttribute('data-severity', item.severity);
    badge.textContent = `! ${item.label}`;

    if (item.kind === 'form' || item.kind === 'message') {
      el.insertBefore(badge, el.firstChild);
    } else if (el.parentNode) {
      el.parentNode.insertBefore(badge, el.nextSibling);
    }
  }
}

function elInRoot(el: HTMLElement, root: Document | HTMLElement): boolean {
  if ('contains' in root) {
    return root.contains(el);
  }
  return true;
}
