import type { FlaggedElementRef } from '../core/types';

const STYLE_ID = 'pagerisk-highlight-styles';

function ensureHighlightStyles(doc: Document): void {
  if (doc.getElementById(STYLE_ID)) return;
  const style = doc.createElement('style');
  style.id = STYLE_ID;
  style.setAttribute('data-pagerisk-ignore', 'true');
  style.textContent = `
    [data-pagerisk-highlight="high"] {
      outline: 2px solid #B91C1C !important;
      outline-offset: 3px !important;
      background-color: rgba(185, 28, 28, 0.06) !important;
      border-radius: 8px !important;
    }
    [data-pagerisk-highlight="medium"] {
      outline: 2px solid #B45309 !important;
      outline-offset: 3px !important;
      background-color: rgba(180, 83, 9, 0.06) !important;
      border-radius: 8px !important;
    }
    .pagerisk-trap-badge {
      display: inline-flex !important;
      align-items: center !important;
      gap: 4px !important;
      margin-left: 6px !important;
      margin-bottom: 4px !important;
      padding: 2px 8px !important;
      border-radius: 999px !important;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif !important;
      font-size: 11px !important;
      font-weight: 600 !important;
      line-height: 1.3 !important;
      color: #FFFFFF !important;
      background: #B91C1C !important;
      box-shadow: 0 2px 6px rgba(15, 23, 42, 0.14) !important;
      vertical-align: middle !important;
      user-select: none !important;
      pointer-events: none !important;
    }
    .pagerisk-trap-badge[data-severity="medium"] {
      background: #B45309 !important;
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
    badge.textContent = `⚠ ${item.label}`;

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
