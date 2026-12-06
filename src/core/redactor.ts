import type { HeuristicResult, RedactedPayload, RedactionCounts } from './types';

const SENSITIVE_QUERY_KEYS = new Set([
  'token',
  'auth',
  'code',
  'key',
  'api_key',
  'apikey',
  'session',
  'sid',
  'password',
  'pwd',
  'pass',
  'otp',
  'pin',
  'secret',
  'access_token',
  'refresh_token',
  'reset',
  'sig',
  'signature',
]);

const EMAIL_RE = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
const CARD_RE = /\b(?:\d[ -]*?){13,19}\b/g;
const AADHAAR_RE = /\b\d{4}[\s-]\d{4}[\s-]\d{4}\b|\b[2-9]\d{11}\b/g;
const PAN_RE = /\b[A-Z]{5}\d{4}[A-Z]\b/g;
const BANK_ACCOUNT_CONTEXT_RE =
  /\b((?:bank\s+)?(?:account|acct|a\/c|iban)\s*(?:(?:no\.?|number|#)\s*)?(?::|-|is)?\s*)(?=[A-Z0-9-]*\d{6,})([A-Z0-9-]{8,22})\b/gi;
const CONTEXT_OTP_RE =
  /\b((?:otp|mpin|upi\s*pin|pin\s*code|cvv|cvc|passcode|verification\s*code)\s*(?:is|:|=|-)?\s*)(\d{4,8})\b/gi;
const PHONE_RE =
  /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?\d{3,4}[\s.-]?\d{4}|\b\d{3}[\s.-]\d{3}[\s.-]\d{4}\b|\b[6-9]\d{4}[\s.-]?\d{5}\b)/g;
const INLINE_SECRET_KV_RE =
  /\b(password|passwd|pwd|otp|pin|cvv|token|secret)\s*[:=]\s*([^\s,;]+)/gi;

export function redactUrl(rawUrl: string): { redactedUrl: string; urlTokens: number } {
  let urlTokens = 0;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) {
      if (parsed.username) parsed.username = 'REDACTED';
      if (parsed.password) parsed.password = 'REDACTED';
      urlTokens += 1;
    }
    for (const [k] of Array.from(parsed.searchParams.entries())) {
      if (SENSITIVE_QUERY_KEYS.has(k.toLowerCase())) {
        parsed.searchParams.set(k, 'REDACTED');
        urlTokens += 1;
      }
    }
    return { redactedUrl: parsed.toString(), urlTokens };
  } catch {
    return { redactedUrl: rawUrl, urlTokens: 0 };
  }
}

export function redactTextString(
  rawText: string,
  counts: RedactionCounts,
): string {
  let text = rawText;

  // 1. Contextual bank/account numbers first so digits aren't misclassified
  text = text.replace(BANK_ACCOUNT_CONTEXT_RE, (_m, prefix: string) => {
    counts.idsOrAccounts += 1;
    return `${prefix}[REDACTED_ACCOUNT]`;
  });

  // 2. Payment card sequences (13-19 digits)
  text = text.replace(CARD_RE, (match) => {
    const digitsOnly = match.replace(/\D/g, '');
    if (digitsOnly.length >= 13 && digitsOnly.length <= 19) {
      counts.cardsOrOtps += 1;
      return '[REDACTED_CARD]';
    }
    return match;
  });

  // 3. Aadhaar-like (12 digits / 4-4-4) & PAN-like (AAAAA9999A) national ID patterns
  text = text.replace(AADHAAR_RE, () => {
    counts.idsOrAccounts += 1;
    return '[REDACTED_ID]';
  });

  text = text.replace(PAN_RE, () => {
    counts.idsOrAccounts += 1;
    return '[REDACTED_ID]';
  });

  // 4. Contextual OTP / PIN / CVV
  text = text.replace(CONTEXT_OTP_RE, (_m, prefix: string) => {
    counts.cardsOrOtps += 1;
    return `${prefix}[REDACTED_OTP]`;
  });

  // 5. Inline secret key-values
  text = text.replace(INLINE_SECRET_KV_RE, (_m, key: string) => {
    counts.inputsStripped += 1;
    return `${key}=[REDACTED]`;
  });

  // 6. Emails & Phone numbers
  text = text.replace(EMAIL_RE, () => {
    counts.emails += 1;
    return '[REDACTED_EMAIL]';
  });

  text = text.replace(PHONE_RE, () => {
    counts.phones += 1;
    return '[REDACTED_PHONE]';
  });

  return text;
}

export interface RedactOptions {
  url: string;
  root?: Document | HTMLElement | null;
  rawText?: string;
  heuristic?: HeuristicResult;
  maxLength?: number;
}

export function buildRedactedPayload(options: RedactOptions): RedactedPayload {
  const counts: RedactionCounts = {
    inputsStripped: 0,
    emails: 0,
    phones: 0,
    cardsOrOtps: 0,
    idsOrAccounts: 0,
    urlTokens: 0,
    total: 0,
  };

  const { redactedUrl, urlTokens } = redactUrl(options.url);
  counts.urlTokens += urlTokens;

  let textSource = options.rawText ?? '';
  const redactedLinks: Array<{ text: string; href: string }> = [];

  if (options.root) {
    const target = 'body' in options.root ? options.root.body : options.root;
    if (target) {
      const controls = Array.from(
        target.querySelectorAll('input, textarea, select'),
      ) as Array<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>;
      for (const ctrl of controls) {
        if (ctrl.closest('[data-pagerisk-ignore="true"]')) continue;
        const type = ('type' in ctrl ? (ctrl.type ?? '') : '').toLowerCase();
        if (type === 'submit' || type === 'button' || type === 'hidden') continue;
        const currentVal = (ctrl.value ?? '').trim();
        if (currentVal.length > 0) {
          counts.inputsStripped += 1;
        }
      }

      if (!textSource) {
        const clone = target.cloneNode(true) as HTMLElement;
        clone
          .querySelectorAll('script, style, noscript, input, textarea, select, [data-pagerisk-ignore="true"]')
          .forEach((el) => el.remove());
        textSource = (clone.textContent ?? '').replace(/\s+/g, ' ').trim();
      }

      const anchors = Array.from(target.querySelectorAll('a')) as HTMLAnchorElement[];
      for (const anchor of anchors.slice(0, 12)) {
        if (anchor.closest('[data-pagerisk-ignore="true"]')) continue;
        const rawHref = (anchor.getAttribute('href') ?? '').trim();
        const linkCheck = redactUrl(rawHref);
        counts.urlTokens += linkCheck.urlTokens;
        const linkText = redactTextString((anchor.textContent ?? '').trim(), counts);
        if (linkText || rawHref) {
          redactedLinks.push({
            text: linkText.slice(0, 120),
            href: linkCheck.redactedUrl.slice(0, 200),
          });
        }
      }
    }
  }

  let redactedText = redactTextString(textSource, counts).replace(/\s+/g, ' ').trim();
  const limit = options.maxLength ?? 2400;
  if (redactedText.length > limit) {
    redactedText = `${redactedText.slice(0, limit)}...`;
  }

  const signalsSummary = (options.heuristic?.findings ?? []).map(
    (f) => `[${f.strength.toUpperCase()}] ${f.title}: ${redactTextString(f.detail, counts)}`,
  );

  counts.total =
    counts.inputsStripped +
    counts.emails +
    counts.phones +
    counts.cardsOrOtps +
    counts.idsOrAccounts +
    counts.urlTokens;

  return {
    redactedUrl,
    redactedText,
    redactedLinks,
    signalsSummary,
    counts,
  };
}
