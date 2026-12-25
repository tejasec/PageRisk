import type {
  ConsequenceItem,
  ExposureVerdict,
  FlaggedElementRef,
  HeuristicResult,
  InferredScenario,
  PillarId,
  RiskLevel,
  SignalFinding,
  SurfaceTelemetry,
  TacticCategory,
  TacticMatch,
  VulnerabilityPillar,
} from './types';

export interface BrandRule {
  name: string;
  tokens: string[];
  officialDomains: string[];
}

export const BRAND_RULES: BrandRule[] = [
  { name: 'PayPal', tokens: ['paypal'], officialDomains: ['paypal.com', 'paypal.me'] },
  { name: 'Google', tokens: ['google', 'gmail'], officialDomains: ['google.com', 'accounts.google.com', 'mail.google.com', 'googleapis.com'] },
  { name: 'Microsoft', tokens: ['microsoft', 'outlook', 'office365', 'onedrive'], officialDomains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'] },
  { name: 'Apple', tokens: ['apple', 'icloud'], officialDomains: ['apple.com', 'icloud.com'] },
  { name: 'Amazon', tokens: ['amazon', 'amzn'], officialDomains: ['amazon.com', 'amazon.in'] },
  { name: 'GitHub', tokens: ['github'], officialDomains: ['github.com', 'githubusercontent.com'] },
  { name: 'SBI', tokens: ['onlinesbi', 'sbi'], officialDomains: ['sbi.co.in', 'onlinesbi.sbi', 'onlinesbi.com'] },
  { name: 'HDFC Bank', tokens: ['hdfcbank', 'hdfc'], officialDomains: ['hdfcbank.com'] },
  { name: 'ICICI Bank', tokens: ['icicibank', 'icici'], officialDomains: ['icicibank.com'] },
  { name: 'Paytm', tokens: ['paytm'], officialDomains: ['paytm.com'] },
  { name: 'PhonePe', tokens: ['phonepe'], officialDomains: ['phonepe.com'] },
  { name: 'WhatsApp', tokens: ['whatsapp'], officialDomains: ['whatsapp.com', 'web.whatsapp.com'] },
  { name: 'Netflix', tokens: ['netflix'], officialDomains: ['netflix.com'] },
  { name: 'LinkedIn', tokens: ['linkedin'], officialDomains: ['linkedin.com'] },
];

export const OFFICIAL_ALLOWLIST_DOMAINS: string[] = Array.from(
  new Set([
    ...BRAND_RULES.flatMap((b) => b.officialDomains),
    'stripe.com',
    'cloudflare.com',
    'vercel.app',
    'wikipedia.org',
  ]),
);

const TRUSTED_MESSAGE_HOSTS = [
  'mail.google.com',
  'outlook.live.com',
  'outlook.office.com',
  'web.whatsapp.com',
  'web.telegram.org',
  'discord.com',
];

const SUSPICIOUS_TLDS = new Set([
  'xyz',
  'top',
  'win',
  'click',
  'loan',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'zip',
  'mov',
  'ru',
  'work',
  'bid',
]);

interface TacticPatternGroup {
  tactic: TacticCategory;
  pointsPerMatch: number;
  maxPoints: number;
  explanation: string;
  patterns: RegExp[];
}

const TACTIC_GROUPS: TacticPatternGroup[] = [
  {
    tactic: 'Urgency & Fear',
    pointsPerMatch: 14,
    maxPoints: 32,
    explanation: 'Artificial deadlines or fear of suspension push you to act before verifying.',
    patterns: [
      /\baccount\s+(?:will\s+be\s+)?(?:suspended|blocked|locked|deactivated|terminated)\b/i,
      /\b(?:kyc|pan|bank\s+account|sim|card)\s+(?:will\s+be\s+)?(?:blocked|suspended|deactivated|frozen)\b/i,
      /\b(?:update|complete)\s+kyc\s+(?:immediately|today|now)\b/i,
      /\bwithin\s+\d+\s*(?:minutes?|hours?|hrs?)\b/i,
      /\b(?:kyc|verification|session|account)\s+(?:expired|pending|suspended|restricted)\b/i,
      /\bunauthorized\s+(?:login|access|transaction|activity)\s+detected\b/i,
      /\b(?:immediate|urgent)\s+(?:action|verification|attention|response)\s+required\b/i,
      /\bfinal\s+(?:warning|notice|reminder)\b/i,
      /\blegal\s+action\b/i,
      /\bverify\s+(?:now|immediately)\s+or\b/i,
      /\bexpires?\s+(?:today|tonight|in\s+\d+)\b/i,
    ],
  },
  {
    tactic: 'Unrealistic Reward / Fake UPI Offer',
    pointsPerMatch: 16,
    maxPoints: 36,
    explanation: 'Legitimate refunds, jobs, and offers never require paying a fee or entering a UPI PIN to receive money.',
    patterns: [
      /\bcongratulations[,!]?\s+you(?:'ve|\s+have)?\s+won\b/i,
      /\bclaim\s+(?:your\s+)?(?:₹|rs\.?|inr|\$)?\s*[\d,]+\s*(?:instant\s+)?(?:cashback|reward|prize|bonus)\b/i,
      /\b(?:enter|confirm)\s+(?:your\s+)?upi\s*pin\s+to\s+receive\b/i,
      /\b(?:pay|send)\s+(?:₹|rs\.?|inr|\$)?\s*1\b.*(?:verify|unlock|receive|claim)\b/i,
      /\b(?:deposit|send|transfer)\s+(?:\d+(?:\.\d+)?\s*(?:eth|btc|usdt|sol)|(?:₹|rs\.?|inr|\$)\s*[\d,]+)\s+to\s+(?:unlock|activate|verify|withdraw|double)\b/i,
      /\bdouble\s+your\s+(?:crypto|usdt|eth|btc|investment)\b/i,
      /\b(?:registration|processing|verification|activation)\s+fee\b/i,
      /\bguaranteed\s+(?:daily\s+)?(?:income|earnings|payout|return)\b/i,
      /\b₹\s*[\d,]+\s*(?:\/|\s*per\s*)\s*day\b/i,
      /\b(?:claim|collect)\s+instant\s+(?:cashback|refund)\b/i,
      /\b(?:90|95|99)%\s+off\b.*(?:today\s+only|flash\s+clearance|cod\s+unavailable)/i,
    ],
  },
  {
    tactic: 'Credential / OTP Harvesting',
    pointsPerMatch: 16,
    maxPoints: 34,
    explanation: 'Banks and services do not ask for OTPs, PINs, or CVVs to unblock or verify accounts.',
    patterns: [
      /\b(?:share|send|enter|provide|verify)\s+(?:your\s+)?(?:6-digit\s+)?(?:otp|mpin|upi\s*pin|cvv|pin\s*code)\b/i,
      /\bconfirm\s+(?:your\s+)?(?:password|card\s+details|bank\s+details|login\s+credentials)\b/i,
      /\bre-?enter\s+(?:your\s+)?(?:password|pin|card)\b/i,
      /\bsecurity\s+(?:code|pin)\s+to\s+(?:unlock|verify|receive)\b/i,
      /\bdo\s+not\s+skip\s+(?:otp|verification)\b/i,
    ],
  },
  {
    tactic: 'Authority Impersonation',
    pointsPerMatch: 13,
    maxPoints: 26,
    explanation: 'Impersonating HR, IT, bank compliance, or executives pressures targets to skip normal verification.',
    patterns: [
      /\b(?:hr\s+payroll|payroll\s+compliance|it\s+helpdesk|it\s+security\s+desk)\b/i,
      /\b(?:ceo|chief\s+executive|managing\s+director)\s+(?:urgent|request|wire|transfer)\b/i,
      /\b(?:bank\s+compliance|fraud\s+prevention\s+department|kyc\s+compliance\s+team)\b/i,
      /\b(?:binance|coinbase|telegram|whatsapp|hdfc|sbi|icici)\s+(?:vip|support|verification|security|compliance)\s+(?:desk|team|agent)\b/i,
      /\b(?:customs|tax|income\s+tax|cyber\s+cell)\s+(?:department|notice|clearance)\b/i,
      /\bmandatory\s+(?:employee|security|payroll)\s+(?:update|re-?verification)\b/i,
      /\b(?:stuck\s+at\s+airport|send\s+gift\s+card|customs\s+clearance\s+gift)\b/i,
    ],
  },
];

const SENSITIVE_FIELD_PATTERN =
  /(password|passcode|otp|pin|upi|cvv|cvc|card|cc-number|ssn|aadhaar|pan\b|mpin)/i;

const CTA_PATTERN =
  /(verify\s+now|claim|unlock|confirm\s+account|reactivate|login\s+to\s+secure|pay\s*₹?1|proceed\s+to\s+receive|reset\s+password)/i;

export function defangUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const proto = parsed.protocol.replace(/^http/i, 'hxxp');
    const host = parsed.hostname.replace(/\./g, '[.]');
    return `${proto}//${host}${parsed.pathname}${parsed.search}`;
  } catch {
    return rawUrl.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
  }
}

export function getRiskCopy(riskLevel: RiskLevel): {
  label: string;
  headline: string;
  primaryAction: string;
  supportiveNote: string;
} {
  if (riskLevel === 'high') {
    return {
      label: 'High risk',
      headline: 'Likely scam — stop and verify',
      primaryAction: 'Do not proceed',
      supportiveNote: 'Good instinct to check this. Pause before clicking links, paying, or replying.',
    };
  }
  if (riskLevel === 'caution') {
    return {
      label: 'Caution',
      headline: 'Several warning signs — verify independently',
      primaryAction: 'Check official source',
      supportiveNote: 'Good instinct to check this. Confirm using a trusted app or official website first.',
    };
  }
  return {
    label: 'Likely safe',
    headline: 'No strong scam signals found',
    primaryAction: 'Still verify payments and links',
    supportiveNote:
      'No strong scam patterns appeared here, though automated checks cannot replace personal verification.',
  };
}

function normalizeLeet(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/\$/g, 's')
    .replace(/@/g, 'a');
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const dp: number[] = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i++) {
    let prev = i - 1;
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j]!;
      if (a[i - 1] === b[j - 1]) {
        dp[j] = prev;
      } else {
        dp[j] = 1 + Math.min(prev, dp[j]!, dp[j - 1]!);
      }
      prev = temp;
    }
  }
  return dp[n]!;
}

export function safeParseUrl(rawUrl: string): URL | null {
  try {
    return new URL(rawUrl);
  } catch {
    return null;
  }
}

export function getRegistrableDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join('.');
  const multiPartTlds = new Set(['co.in', 'co.uk', 'org.in', 'ac.in', 'com.au', 'co.jp', 'ru.com']);
  if (multiPartTlds.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

export function isDomainInList(hostname: string, domains: string[]): boolean {
  const lower = hostname.toLowerCase();
  return domains.some((d) => lower === d || lower.endsWith(`.${d}`));
}

function isIpHost(hostname: string): boolean {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) || /^\[.*:.*\]$/.test(hostname);
}

function hasNonAscii(hostname: string): boolean {
  return /[^\x00-\x7F]/.test(hostname);
}

function extractQuoteSpan(fullText: string, matchIndex: number, matchLength: number): string {
  const startLookback = Math.max(0, matchIndex - 50);
  const endLookahead = Math.min(fullText.length, matchIndex + matchLength + 70);
  const slice = fullText.slice(startLookback, endLookahead).replace(/\s+/g, ' ').trim();
  if (slice.length <= 135) return slice;
  return `${slice.slice(0, 132).trim()}...`;
}

function getVisibleText(root: Document | HTMLElement): string {
  const target = 'body' in root ? root.body : root;
  if (!target) return '';
  const clone = target.cloneNode(true) as HTMLElement;
  clone
    .querySelectorAll('script, style, noscript, [data-pagerisk-ignore="true"]')
    .forEach((el) => el.remove());
  return (clone.textContent ?? '').replace(/\s+/g, ' ').trim();
}

function mapRiskLevel(score: number): RiskLevel {
  if (score >= 55) return 'high';
  if (score >= 25) return 'caution';
  return 'safe';
}

function mapExposureVerdict(riskLevel: RiskLevel, vulnerabilityScore: number): ExposureVerdict {
  if (riskLevel === 'high') return 'Active Scam Threat';
  if (vulnerabilityScore >= 55) return 'High Vulnerability';
  if (vulnerabilityScore >= 25 || riskLevel === 'caution') return 'Moderate Exposure';
  return 'Low Exposure';
}

export interface AnalyzeOptions {
  url?: string;
  isMessageContainer?: boolean;
  trustedDomains?: string[];
}

export function analyzePage(
  root: Document | HTMLElement,
  options: AnalyzeOptions = {},
): HeuristicResult {
  const startMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const rawUrl =
    options.url ??
    (typeof window !== 'undefined' && window.location ? window.location.href : 'https://localhost/');
  const parsedUrl = safeParseUrl(rawUrl);
  const hostname = parsedUrl?.hostname.toLowerCase() ?? 'unknown';
  const protocol = parsedUrl?.protocol ?? 'https:';
  const registrable = getRegistrableDomain(hostname);
  const isLocalHost = hostname === 'localhost' || hostname === '127.0.0.1';
  const isHttps = protocol === 'https:' || isLocalHost;

  const customTrusted = options.trustedDomains ?? [];
  const isUserTrusted = customTrusted.length > 0 && isDomainInList(hostname, customTrusted);
  const isAllowlistedHost = isDomainInList(hostname, OFFICIAL_ALLOWLIST_DOMAINS);
  const isMessageScoped =
    Boolean(options.isMessageContainer) ||
    isDomainInList(hostname, TRUSTED_MESSAGE_HOSTS) ||
    Boolean(
      'querySelector' in root &&
        root.querySelector('[data-pagerisk-message="true"], [data-message-container="true"]'),
    );

  const findings: SignalFinding[] = [];
  const flaggedElements: FlaggedElementRef[] = [];
  let trapSeq = 1;
  const nextTrapId = () => `pagerisk-trap-${trapSeq++}`;

  const emptySurface: SurfaceTelemetry = {
    isHttps,
    sensitiveInputCount: 0,
    hiddenSensitiveInputCount: 0,
    externalFormCount: 0,
    thirdPartyScriptCount: 0,
    thirdPartyScriptOrigins: [],
    crossOriginIframeCount: 0,
    mismatchedLinkCount: 0,
  };

  if (isUserTrusted) {
    const endMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
    const copy = getRiskCopy('safe');
    const pillars: VulnerabilityPillar[] = [
      { id: 'credentials', label: 'Credentials & Forms', status: 'safe', score: 0, signalCount: 0, summary: 'Paused for trusted domain.' },
      { id: 'links', label: 'Links & Domain', status: 'safe', score: 0, signalCount: 0, summary: 'Paused for trusted domain.' },
      { id: 'surface', label: 'Page & 3rd-Party Surface', status: 'safe', score: 0, signalCount: 0, summary: isHttps ? 'HTTPS encrypted.' : 'Unencrypted HTTP.' },
      { id: 'social', label: 'Scam / Social Engineering', status: 'safe', score: 0, signalCount: 0, summary: 'Paused for trusted domain.' },
    ];
    return {
      score: 0,
      vulnerabilityScore: 0,
      riskLevel: 'safe',
      verdictHeadline: copy.headline,
      primaryActionLabel: copy.primaryAction,
      supportiveNote: copy.supportiveNote,
      inferredScenario: 'general',
      exposureVerdict: 'Low Exposure',
      exposureSummary: 'Scanning is paused because you marked this domain as trusted.',
      scamType: 'Trusted Domain',
      summary: 'Alerts are paused because you marked this domain as trusted.',
      url: rawUrl,
      hostname,
      isAllowlistedHost: true,
      isMessageScoped,
      pillars,
      consequences: [
        {
          id: 'trusted-domain',
          severity: 'low',
          title: 'Trusted Domain Override Active',
          whatCanHappen: 'No alerts or pre-action friction will fire while this host stays on your allowlist.',
          whyHere: `You marked "${hostname}" as trusted.`,
          howToStaySafe: 'Remove this domain from Trusted Sites in the PageRisk popup anytime to resume checks.',
        },
      ],
      surface: emptySurface,
      findings: [],
      tactics: [],
      quotedPhrases: [],
      safeActions: ['You can re-enable scanning anytime from the PageRisk popup.'],
      flaggedElements: [],
      scanDurationMs: Math.max(1, Math.round(endMs - startMs)),
    };
  }

  let matchedImpersonatedBrand: BrandRule | null = null;
  let hasCrossOriginForm = false;
  let hasInsecureHttpWithInputs = false;
  let hasHiddenAutofillTrap = false;
  let hasHighThirdPartyScriptsOnForm = false;
  let hasRiskyIframe = false;
  let mismatchedLinkCount = 0;

  // 1. URL & Domain Integrity checks
  if (parsedUrl && !isAllowlistedHost && !isLocalHost) {
    if (hostname.includes('xn--') || hasNonAscii(hostname)) {
      findings.push({
        id: 'url-punycode',
        category: 'URL Integrity',
        pillar: 'links',
        severity: 'high',
        strength: 'Strong',
        source: 'Domain signals',
        points: 30,
        title: 'Lookalike / Punycode domain characters',
        detail: `The domain "${hostname}" uses encoded or non-ASCII characters often used to mimic real brands.`,
        whyDangerous: 'Attackers register visually similar characters so a fake link looks identical to a trusted bank or portal.',
        evidenceValue: defangUrl(rawUrl),
      });
    }

    if (isIpHost(hostname)) {
      findings.push({
        id: 'url-ip-host',
        category: 'URL Integrity',
        pillar: 'links',
        severity: 'high',
        strength: 'Strong',
        source: 'URL signals',
        points: 28,
        title: 'Direct IP address instead of domain name',
        detail: `Legitimate banks and portals rarely serve login or offer pages directly from IP "${hostname}".`,
        whyDangerous: 'Using a raw IP hides domain ownership and bypasses standard domain reputation checks.',
        evidenceValue: defangUrl(rawUrl),
      });
    }

    if (parsedUrl.username || parsedUrl.password || rawUrl.includes('@')) {
      const beforeAt = rawUrl.split('@')[0] ?? '';
      if (beforeAt.startsWith('http')) {
        findings.push({
          id: 'url-userinfo',
          category: 'URL Integrity',
          pillar: 'links',
          severity: 'high',
          strength: 'Strong',
          source: 'URL signals',
          points: 28,
          title: 'Deceptive "@" credential trick in URL',
          detail: 'This URL places text before "@" to disguise the actual destination domain.',
          whyDangerous: 'Everything before "@" is ignored as a username, sending you to the untrusted domain after "@".',
          evidenceValue: defangUrl(rawUrl),
        });
      }
    }

    const labels = hostname.split('.');
    const tld = labels[labels.length - 1] ?? '';
    if (SUSPICIOUS_TLDS.has(tld)) {
      findings.push({
        id: 'url-suspicious-tld',
        category: 'URL Integrity',
        pillar: 'links',
        severity: 'medium',
        strength: 'Context needed',
        source: 'Domain signals',
        points: 14,
        title: `Uncommon top-level domain (.${tld})`,
        detail: `Domain "${hostname}" uses a ".${tld}" domain frequently abused for disposable phishing campaigns.`,
        whyDangerous: 'Cheap disposable extensions are commonly used for short-lived scam sites, though context matters.',
        evidenceValue: hostname.replace(/\./g, '[.]'),
      });
    }

    const normalizedHost = normalizeLeet(hostname);
    for (const brand of BRAND_RULES) {
      if (isDomainInList(hostname, brand.officialDomains)) continue;
      const directHit = brand.tokens.some(
        (token) => hostname.includes(token) || normalizedHost.includes(token),
      );
      const labelFuzzyHit = labels.some((label) => {
        const cleanLabel = normalizeLeet(label).replace(/[^a-z]/g, '');
        if (cleanLabel.length < 4) return false;
        return brand.tokens.some(
          (token) =>
            token.length >= 5 &&
            Math.abs(cleanLabel.length - token.length) <= 1 &&
            levenshtein(cleanLabel, token) === 1,
        );
      });

      if (directHit || labelFuzzyHit) {
        matchedImpersonatedBrand = brand;
        findings.push({
          id: `brand-lookalike-${brand.name.toLowerCase()}`,
          category: 'Brand Impersonation',
          pillar: 'links',
          severity: 'high',
          strength: 'Strong',
          source: 'Domain signals',
          points: 38,
          title: `Domain imitates ${brand.name}`,
          detail: `"${hostname}" references or mimics ${brand.name}, but is not an official ${brand.officialDomains[0]} domain.`,
          whyDangerous: `Official ${brand.name} sign-ins only live on ${brand.officialDomains[0]}. Lookalike spellings are a classic credential-theft signal.`,
          evidenceValue: hostname.replace(/\./g, '[.]'),
        });
        break;
      }
    }

    if (labels.length >= 4 && !matchedImpersonatedBrand) {
      findings.push({
        id: 'url-deep-subdomains',
        category: 'URL Integrity',
        pillar: 'links',
        severity: 'medium',
        strength: 'Context needed',
        source: 'Domain signals',
        points: 12,
        title: 'Nested subdomain structure',
        detail: `"${hostname}" uses ${labels.length} domain levels, which can obscure the true owner (${registrable}).`,
        whyDangerous: 'Putting familiar words into early subdomains makes an unfamiliar root domain look trustworthy at a glance.',
        evidenceValue: hostname.replace(/\./g, '[.]'),
      });
    }
  }

  // 2. Link-text vs href mismatch & javascript: checks
  const links = Array.from(root.querySelectorAll('a')) as HTMLAnchorElement[];
  let linkMismatchPoints = 0;
  for (const anchor of links) {
    if (anchor.closest('[data-pagerisk-ignore="true"]')) continue;
    const rawHref = (anchor.getAttribute('href') ?? '').trim();
    const visibleLabel = (anchor.textContent ?? '').trim();

    if (/^javascript:/i.test(rawHref) && !/^javascript:\s*void\(0\)/i.test(rawHref)) {
      mismatchedLinkCount += 1;
      const trapId = nextTrapId();
      anchor.dataset.pageriskTrapId = trapId;
      flaggedElements.push({
        trapId,
        kind: 'link',
        severity: 'high',
        label: 'Script Link',
        reason: 'Link executes inline JavaScript instead of navigating safely.',
        element: anchor,
      });
      if (linkMismatchPoints < 35) {
        linkMismatchPoints += 20;
        findings.push({
          id: `link-js-${trapId}`,
          category: 'Deceptive Link',
          pillar: 'links',
          severity: 'high',
          strength: 'Strong',
          source: 'URL signals',
          points: 20,
          title: 'Executable javascript: link detected',
          detail: `Link "${visibleLabel || rawHref}" triggers script execution rather than a normal URL.`,
          whyDangerous: 'Links that run code directly can hijack page actions or redirect unexpectedly.',
          evidenceValue: visibleLabel || rawHref,
          quote: visibleLabel || undefined,
        });
      }
      continue;
    }

    const resolvedHref = safeParseUrl(
      rawHref.startsWith('http')
        ? rawHref
        : `${parsedUrl?.origin ?? 'https://localhost'}/${rawHref.replace(/^\/+/, '')}`,
    );

    const urlLikeInText = visibleLabel.match(
      /(?:https?:\/\/)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:\/[^\s]*)?/i,
    );
    if (urlLikeInText && resolvedHref && rawHref && !rawHref.startsWith('#')) {
      const textDomain = getRegistrableDomain(urlLikeInText[1] ?? '');
      const hrefDomain = getRegistrableDomain(resolvedHref.hostname);
      if (textDomain && hrefDomain && textDomain !== hrefDomain) {
        mismatchedLinkCount += 1;
        const trapId = nextTrapId();
        anchor.dataset.pageriskTrapId = trapId;
        flaggedElements.push({
          trapId,
          kind: 'link',
          severity: 'high',
          label: 'Spoofed Link',
          reason: `Displays "${textDomain}" but actually opens "${resolvedHref.hostname}".`,
          element: anchor,
        });
        if (linkMismatchPoints < 40) {
          linkMismatchPoints += 32;
          findings.push({
            id: `link-mismatch-${trapId}`,
            category: 'Deceptive Link',
            pillar: 'links',
            severity: 'high',
            strength: 'Strong',
            source: 'URL signals',
            points: 32,
            title: 'Link text hides real destination',
            detail: `Link displays "${urlLikeInText[0]}" but actually routes to ${defangUrl(resolvedHref.href)}.`,
            whyDangerous: 'Legitimate alerts do not disguise an unrelated external website behind a trusted URL label.',
            evidenceValue: defangUrl(resolvedHref.href),
            quote: visibleLabel,
          });
        }
        continue;
      }
    }

    if (resolvedHref && rawHref.startsWith('http')) {
      const hrefHost = resolvedHref.hostname.toLowerCase();
      const hrefTld = hrefHost.split('.').pop() ?? '';
      if (
        hrefHost !== hostname &&
        (SUSPICIOUS_TLDS.has(hrefTld) ||
          BRAND_RULES.some(
            (b) =>
              !isDomainInList(hrefHost, b.officialDomains) &&
              b.tokens.some((t) => normalizeLeet(hrefHost).includes(t)),
          ))
      ) {
        mismatchedLinkCount += 1;
        const trapId = nextTrapId();
        anchor.dataset.pageriskTrapId = trapId;
        flaggedElements.push({
          trapId,
          kind: 'link',
          severity: 'high',
          label: 'Risky Link',
          reason: `Points externally to suspicious host "${hrefHost}".`,
          element: anchor,
        });
        if (linkMismatchPoints < 40) {
          linkMismatchPoints += 22;
          findings.push({
            id: `link-suspicious-host-${trapId}`,
            category: 'Deceptive Link',
            pillar: 'links',
            severity: 'high',
            strength: 'Strong',
            source: 'URL signals',
            points: 22,
            title: 'Link routes to suspicious external site',
            detail: `Link "${visibleLabel || hrefHost}" sends you to ${defangUrl(resolvedHref.href)}.`,
            whyDangerous: 'External links on unfamiliar domains inside urgent messages are a primary phishing vector.',
            evidenceValue: defangUrl(resolvedHref.href),
            quote: visibleLabel || undefined,
          });
        }
      }
    }
  }

  // 3. Credential & Data Exposure
  const allInputs = Array.from(root.querySelectorAll('input, textarea')) as HTMLInputElement[];
  let sensitiveInputCount = 0;
  let hiddenSensitiveInputCount = 0;

  for (const input of allInputs) {
    if (input.closest('[data-pagerisk-ignore="true"]')) continue;
    const type = (input.getAttribute('type') ?? '').toLowerCase();
    const meta = `${input.name} ${input.id} ${input.placeholder} ${input.getAttribute('autocomplete') ?? ''} ${input.getAttribute('aria-label') ?? ''}`;
    const isSensitive = type === 'password' || SENSITIVE_FIELD_PATTERN.test(meta);
    if (!isSensitive) continue;

    sensitiveInputCount += 1;
    const inlineStyle = (input.getAttribute('style') ?? '').toLowerCase();
    const isVisuallyHidden =
      type === 'hidden' ||
      inlineStyle.includes('display:none') ||
      inlineStyle.includes('display: none') ||
      inlineStyle.includes('opacity:0') ||
      inlineStyle.includes('opacity: 0') ||
      inlineStyle.includes('visibility:hidden') ||
      inlineStyle.includes('visibility: hidden');

    if (isVisuallyHidden) {
      hiddenSensitiveInputCount += 1;
      hasHiddenAutofillTrap = true;
    }
  }

  if (hiddenSensitiveInputCount > 0) {
    findings.push({
      id: 'hidden-autofill-trap',
      category: 'Credential / Form Risk',
      pillar: 'credentials',
      severity: 'high',
      strength: 'Strong',
      source: 'Page structure',
      points: 24,
      title: 'Hidden sensitive input fields detected',
      detail: `Found ${hiddenSensitiveInputCount} hidden password/card/OTP field(s) that can capture autofill data.`,
      whyDangerous: 'Browser autofill can populate invisible fields without you noticing.',
    });
  }

  const forms = Array.from(root.querySelectorAll('form')) as HTMLFormElement[];
  const flaggedForms = new Set<HTMLFormElement>();
  let formRiskPoints = 0;
  let externalFormCount = 0;

  for (const form of forms) {
    if (form.closest('[data-pagerisk-ignore="true"]')) continue;
    const inputs = Array.from(form.querySelectorAll('input, textarea')) as HTMLInputElement[];
    const nonButtonInputs = inputs.filter((i) => {
      const t = (i.getAttribute('type') ?? '').toLowerCase();
      return t !== 'submit' && t !== 'button' && t !== 'hidden';
    });
    const sensitiveInputs = inputs.filter((input) => {
      const type = (input.getAttribute('type') ?? '').toLowerCase();
      if (type === 'password') return true;
      const meta = `${input.name} ${input.id} ${input.placeholder} ${input.getAttribute('autocomplete') ?? ''} ${input.getAttribute('aria-label') ?? ''}`;
      return SENSITIVE_FIELD_PATTERN.test(meta);
    });

    const rawAction = (form.getAttribute('action') ?? '').trim();
    const resolvedAction = rawAction
      ? safeParseUrl(
          rawAction.startsWith('http')
            ? rawAction
            : `${parsedUrl?.origin ?? 'https://localhost'}/${rawAction.replace(/^\/+/, '')}`,
        )
      : parsedUrl;

    const actionHost = resolvedAction?.hostname.toLowerCase() ?? hostname;
    const isCrossOriginAction =
      Boolean(resolvedAction) &&
      getRegistrableDomain(actionHost) !== registrable &&
      !isDomainInList(actionHost, OFFICIAL_ALLOWLIST_DOMAINS);

    if (isCrossOriginAction) {
      externalFormCount += 1;
    }

    const isInsecureHttp =
      (protocol === 'http:' || resolvedAction?.protocol === 'http:') && !isLocalHost;

    if (nonButtonInputs.length > 0 && isInsecureHttp) {
      hasInsecureHttpWithInputs = true;
    }

    if (sensitiveInputs.length === 0) continue;

    if (isCrossOriginAction || isInsecureHttp || matchedImpersonatedBrand) {
      const trapId = nextTrapId();
      form.dataset.pageriskTrapId = trapId;
      flaggedForms.add(form);

      const reasons: string[] = [];
      let pts = 0;
      if (isCrossOriginAction) {
        hasCrossOriginForm = true;
        pts += 32;
        reasons.push(`submits sensitive data cross-origin to "${actionHost}"`);
      }
      if (isInsecureHttp) {
        pts += 26;
        reasons.push('collects credentials over unencrypted HTTP');
      }
      if (matchedImpersonatedBrand) {
        pts += 18;
        reasons.push(`requests ${matchedImpersonatedBrand.name} credentials on an unofficial host`);
      }

      flaggedElements.push({
        trapId,
        kind: 'form',
        severity: 'high',
        label: 'Unsafe Form',
        reason: `This form ${reasons.join(' and ')}.`,
        element: form,
      });

      if (formRiskPoints < 48) {
        formRiskPoints += pts;
        findings.push({
          id: `form-risk-${trapId}`,
          category: 'Credential / Form Risk',
          pillar: 'credentials',
          severity: 'high',
          strength: 'Strong',
          source: 'Page structure',
          points: Math.min(48, pts),
          title: 'Sensitive form submits to an untrusted or unencrypted target',
          detail: `Form with password/PIN/payment fields ${reasons.join(' and ')}.`,
          whyDangerous: 'Once submitted, credentials or PINs go directly to an unverified server or travel unencrypted over the network.',
          evidenceValue: resolvedAction ? defangUrl(resolvedAction.href) : actionHost,
        });
      }
    }
  }

  // 4. Page & Third-Party Surface checks
  if (!isHttps && allInputs.length > 0) {
    hasInsecureHttpWithInputs = true;
    findings.push({
      id: 'surface-http-inputs',
      category: 'Page Surface',
      pillar: 'surface',
      severity: 'high',
      strength: 'Strong',
      source: 'Page structure',
      points: 14,
      title: 'Unencrypted HTTP connection with input fields',
      detail: `Page "${hostname}" loads over HTTP without encryption while collecting user input.`,
      whyDangerous: 'Without HTTPS encryption, anyone on the same Wi-Fi network can read what you type.',
      evidenceValue: defangUrl(rawUrl),
    });
  } else if (!isHttps) {
    findings.push({
      id: 'surface-http-transport',
      category: 'Page Surface',
      pillar: 'surface',
      severity: 'medium',
      strength: 'Moderate',
      source: 'Page structure',
      points: 10,
      title: 'Unencrypted HTTP connection',
      detail: `Page "${hostname}" does not use HTTPS encryption.`,
      whyDangerous: 'Unencrypted pages can be read or altered in transit on public networks.',
      evidenceValue: defangUrl(rawUrl),
    });
  }

  const scripts = Array.from(root.querySelectorAll('script[src]')) as HTMLScriptElement[];
  const thirdPartyScriptOriginsSet = new Set<string>();
  for (const script of scripts) {
    if (script.closest('[data-pagerisk-ignore="true"]')) continue;
    const src = (script.getAttribute('src') ?? '').trim();
    const resolved = safeParseUrl(
      src.startsWith('http') ? src : `${parsedUrl?.origin ?? 'https://localhost'}/${src.replace(/^\/+/, '')}`,
    );
    if (!resolved) continue;
    const scriptDomain = getRegistrableDomain(resolved.hostname);
    if (scriptDomain && scriptDomain !== registrable && resolved.hostname !== 'localhost') {
      thirdPartyScriptOriginsSet.add(resolved.hostname.toLowerCase());
    }
  }
  const thirdPartyScriptOrigins = Array.from(thirdPartyScriptOriginsSet);

  if (sensitiveInputCount > 0 && thirdPartyScriptOrigins.length >= 3) {
    hasHighThirdPartyScriptsOnForm = true;
    findings.push({
      id: 'surface-3p-scripts-sensitive',
      category: 'Page Surface',
      pillar: 'surface',
      severity: 'medium',
      strength: 'Moderate',
      source: 'Page structure',
      points: 16,
      title: `${thirdPartyScriptOrigins.length} third-party scripts run near sensitive fields`,
      detail: `External scripts from ${thirdPartyScriptOrigins.slice(0, 3).join(', ')} run alongside password/OTP/card inputs.`,
      whyDangerous: 'Extra external scripts on payment or login forms increase tracking and form-skimming exposure.',
      evidenceValue: thirdPartyScriptOrigins.slice(0, 3).join(', '),
    });
  }

  const iframes = Array.from(root.querySelectorAll('iframe')) as HTMLIFrameElement[];
  let crossOriginIframeCount = 0;
  for (const frame of iframes) {
    if (frame.closest('[data-pagerisk-ignore="true"]')) continue;
    const src = (frame.getAttribute('src') ?? '').trim();
    const resolved = src ? safeParseUrl(src.startsWith('http') ? src : '') : null;
    const frameDomain = resolved ? getRegistrableDomain(resolved.hostname) : '';
    const style = (frame.getAttribute('style') ?? '').toLowerCase();
    const isHiddenFrame =
      frame.getAttribute('width') === '0' ||
      frame.getAttribute('height') === '0' ||
      style.includes('display:none') ||
      style.includes('display: none') ||
      style.includes('visibility:hidden');

    if ((frameDomain && frameDomain !== registrable) || isHiddenFrame) {
      crossOriginIframeCount += 1;
    }
  }

  if (crossOriginIframeCount > 0) {
    hasRiskyIframe = true;
    findings.push({
      id: 'surface-risky-iframes',
      category: 'Page Surface',
      pillar: 'surface',
      severity: 'medium',
      strength: 'Moderate',
      source: 'Page structure',
      points: 14,
      title: `${crossOriginIframeCount} cross-origin or hidden iframe(s) detected`,
      detail: 'External or invisible frames can load untrusted content or overlay deceptive click targets.',
      whyDangerous: 'Hidden frames can mask what you are actually clicking on a page.',
    });
  }

  // 5. Linguistic / Social-Engineering Tactic analysis
  const visibleText = getVisibleText(root);
  const tactics: TacticMatch[] = [];
  const quotedPhrases: string[] = [];

  const plainShortlink = visibleText.match(
    /\b(?:https?:\/\/)?(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|is\.gd|shorturl\.at)\/[a-z0-9_-]{3,}/i,
  );
  if (plainShortlink && linkMismatchPoints < 35) {
    linkMismatchPoints += 18;
    mismatchedLinkCount += 1;
    const matchStr = plainShortlink[0];
    quotedPhrases.push(matchStr);
    findings.push({
      id: 'plain-shortlink',
      category: 'Deceptive Link',
      pillar: 'links',
      severity: 'medium',
      strength: 'Moderate',
      source: 'URL signals',
      points: 18,
      title: 'Shortened link hides destination',
      detail: `Shortened URL "${matchStr}" obscures where the link really leads.`,
      whyDangerous: 'Legitimate banks and employers rarely send shortened links for sensitive account verification.',
      evidenceValue: defangUrl(matchStr),
      quote: matchStr,
    });
  }

  for (const group of TACTIC_GROUPS) {
    let groupPoints = 0;
    for (const pattern of group.patterns) {
      const match = visibleText.match(pattern);
      if (match && match.index !== undefined) {
        const quote = extractQuoteSpan(visibleText, match.index, match[0].length);
        if (quote && !quotedPhrases.includes(quote)) {
          quotedPhrases.push(quote);
        }
        if (groupPoints < group.maxPoints) {
          const added = Math.min(group.pointsPerMatch, group.maxPoints - groupPoints);
          groupPoints += added;
          tactics.push({
            tactic: group.tactic,
            quote,
            explanation: group.explanation,
          });
          findings.push({
            id: `tactic-${group.tactic.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${findings.length}`,
            category: group.tactic,
            pillar: 'social',
            severity: added >= 15 ? 'high' : 'medium',
            strength: added >= 15 ? 'Strong' : 'Moderate',
            source: 'Language patterns',
            points: added,
            title: `${group.tactic} language`,
            detail: `Matched phrasing: "${quote}".`,
            whyDangerous: group.explanation,
            evidenceValue: quote,
            quote,
          });
        }
      }
    }
  }

  if (tactics.length > 0) {
    for (const form of forms) {
      if (flaggedForms.has(form) || form.closest('[data-pagerisk-ignore="true"]')) continue;
      const hasSensitiveOrSubmit = form.querySelector(
        'input[type="password"], input[name*="pin" i], input[name*="otp" i], input[name*="upi" i], button, input[type="submit"]',
      );
      if (hasSensitiveOrSubmit && !isAllowlistedHost) {
        const trapId = nextTrapId();
        form.dataset.pageriskTrapId = trapId;
        flaggedForms.add(form);
        flaggedElements.push({
          trapId,
          kind: 'form',
          severity: 'medium',
          label: 'Risky Form',
          reason: 'Form appears alongside high-pressure scam or credential-harvesting language.',
          element: form,
        });
      }
    }

    const buttons = Array.from(root.querySelectorAll('button, input[type="submit"], a[role="button"]')) as HTMLElement[];
    for (const btn of buttons) {
      if (btn.closest('[data-pagerisk-ignore="true"]')) continue;
      if (btn.dataset.pageriskTrapId) continue;
      const label = (btn.textContent ?? (btn as HTMLInputElement).value ?? '').trim();
      if (CTA_PATTERN.test(label)) {
        const trapId = nextTrapId();
        btn.dataset.pageriskTrapId = trapId;
        flaggedElements.push({
          trapId,
          kind: 'cta',
          severity: 'medium',
          label: 'Flagged CTA',
          reason: `Action "${label}" sits inside content with scam manipulation signals.`,
          element: btn,
        });
      }
    }

    const msgContainers = Array.from(
      root.querySelectorAll('[data-pagerisk-message="true"], [data-message-container="true"]'),
    ) as HTMLElement[];
    for (const box of msgContainers) {
      if (!box.dataset.pageriskTrapId) {
        const trapId = nextTrapId();
        box.dataset.pageriskTrapId = trapId;
        flaggedElements.push({
          trapId,
          kind: 'message',
          severity: 'high',
          label: 'Suspicious Message',
          reason: 'This message combines manipulation cues with risky verification or payment requests.',
          element: box,
        });
      }
    }
  }

  const dedupedFindings = deduplicateFindings(findings);

  let rawScore = dedupedFindings.reduce((acc, item) => acc + item.points, 0);
  if (isAllowlistedHost && !isMessageScoped) {
    rawScore = Math.max(0, Math.round(rawScore * 0.4));
  }
  const score = Math.max(0, Math.min(100, rawScore));
  const riskLevel = mapRiskLevel(score);
  const riskCopy = getRiskCopy(riskLevel);

  const surface: SurfaceTelemetry = {
    isHttps,
    sensitiveInputCount,
    hiddenSensitiveInputCount,
    externalFormCount,
    thirdPartyScriptCount: thirdPartyScriptOrigins.length,
    thirdPartyScriptOrigins: thirdPartyScriptOrigins.slice(0, 6),
    crossOriginIframeCount,
    mismatchedLinkCount,
  };

  const pillars = buildPillars(dedupedFindings, surface, matchedImpersonatedBrand);
  const vulnerabilityScore = Math.max(
    score,
    Math.min(100, Math.round(pillars.reduce((sum, p) => sum + p.score, 0) * 0.65)),
  );
  const exposureVerdict = mapExposureVerdict(riskLevel, vulnerabilityScore);

  const inferredScenario = inferScenario(
    visibleText,
    matchedImpersonatedBrand,
    tactics,
    hasCrossOriginForm,
    mismatchedLinkCount,
  );

  const consequences = buildConsequences({
    hostname,
    matchedImpersonatedBrand,
    hasCrossOriginForm,
    hasInsecureHttpWithInputs,
    isHttps,
    hasHiddenAutofillTrap,
    hasHighThirdPartyScriptsOnForm,
    thirdPartyScriptOrigins,
    hasRiskyIframe,
    crossOriginIframeCount,
    mismatchedLinkCount,
    tactics,
    riskLevel,
  });

  const exposureSummary = deriveExposureSummary(
    exposureVerdict,
    consequences,
    surface,
    hostname,
  );

  const scamType = deriveScamType(riskLevel, matchedImpersonatedBrand, tactics, dedupedFindings, hasInsecureHttpWithInputs);
  const summary = deriveSummary(riskLevel, scamType, dedupedFindings);
  const safeActions = deriveGuidedActions(
    riskLevel,
    inferredScenario,
    matchedImpersonatedBrand,
    hasInsecureHttpWithInputs,
  );
  const safeReply = isMessageScoped && riskLevel !== 'safe' ? deriveSafeReply(tactics) : undefined;

  const endMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
  return {
    score,
    vulnerabilityScore,
    riskLevel,
    verdictHeadline: riskCopy.headline,
    primaryActionLabel: riskCopy.primaryAction,
    supportiveNote: riskCopy.supportiveNote,
    inferredScenario,
    officialDomainHint: matchedImpersonatedBrand?.officialDomains[0],
    exposureVerdict,
    exposureSummary,
    scamType,
    summary,
    url: rawUrl,
    hostname,
    isAllowlistedHost,
    isMessageScoped,
    pillars,
    consequences,
    surface,
    findings: dedupedFindings.slice(0, 6),
    tactics,
    quotedPhrases: quotedPhrases.slice(0, 5),
    safeActions,
    safeReply,
    flaggedElements,
    scanDurationMs: Math.max(1, Math.round(endMs - startMs)),
  };
}

/** Merge findings sharing the same category/title and combine their matched quotes. */
function deduplicateFindings(items: SignalFinding[]): SignalFinding[] {
  const byKey = new Map<string, { finding: SignalFinding; quotes: string[] }>();

  for (const item of items) {
    const key = `${item.category}::${item.title}`;
    const snippet = (item.quote || item.evidenceValue || '').trim();
    const existing = byKey.get(key);

    if (!existing) {
      byKey.set(key, {
        finding: { ...item },
        quotes: snippet ? [snippet] : [],
      });
      continue;
    }

    existing.finding.points += item.points;
    if (item.severity === 'high' || (item.severity === 'medium' && existing.finding.severity === 'low')) {
      existing.finding.severity = item.severity;
    }
    if (
      item.strength === 'Strong' ||
      existing.finding.points >= 15 ||
      (item.strength === 'Moderate' && existing.finding.strength === 'Context needed')
    ) {
      existing.finding.strength = item.strength === 'Strong' || existing.finding.points >= 15 ? 'Strong' : 'Moderate';
    }
    if (snippet && !existing.quotes.includes(snippet)) {
      existing.quotes.push(snippet);
    }
  }

  return Array.from(byKey.values()).map(({ finding, quotes }) => {
    if (quotes.length > 1) {
      const combined = quotes.slice(0, 4).map((q) => `"${q}"`).join(' · ');
      finding.evidenceValue = combined;
      finding.quote = quotes[0];
      finding.detail = `Matched phrasing: ${combined}.`;
    }
    return finding;
  });
}

function inferScenario(
  text: string,
  brand: BrandRule | null,
  tactics: TacticMatch[],
  hasCrossOriginForm: boolean,
  mismatchedLinkCount: number,
): InferredScenario {
  if (/\b(?:eth|btc|usdt|crypto|trading\s+group|double\s+your)\b/i.test(text)) {
    return 'investment-crypto';
  }
  if (/\b(?:remote|part-time|recruiter|hr\s+payroll|registration\s+fee|job)\b/i.test(text)) {
    return 'fake-job';
  }
  if (/\b(?:upi|cashback|kyc|prize|lottery|₹\s*1\b)\b/i.test(text)) {
    return 'upi-kyc';
  }
  if (/\b(?:stuck\s+at\s+airport|gift\s+card|customs\s+clearance\s+gift)\b/i.test(text)) {
    return 'romance-scam';
  }
  if (/\b(?:flash\s+clearance|90%\s+off|cod\s+unavailable)\b/i.test(text)) {
    return 'counterfeit-shopping';
  }
  if (brand || hasCrossOriginForm || mismatchedLinkCount > 0) {
    return 'phishing';
  }
  if (tactics.some((t) => t.tactic === 'Authority Impersonation')) {
    return 'impersonation';
  }
  return 'general';
}

function buildPillars(
  findings: SignalFinding[],
  surface: SurfaceTelemetry,
  brand: BrandRule | null,
): VulnerabilityPillar[] {
  const sumByPillar = (id: PillarId) => findings.filter((f) => f.pillar === id);

  const credFindings = sumByPillar('credentials');
  const credPts = Math.min(100, credFindings.reduce((s, f) => s + f.points, 0));
  const credSummary =
    credFindings.length > 0
      ? credFindings[0]!.title
      : surface.sensitiveInputCount > 0
        ? `${surface.sensitiveInputCount} sensitive field(s) on same-origin HTTPS.`
        : 'No credential or payment forms exposed.';

  const linkFindings = sumByPillar('links');
  const linkPts = Math.min(100, linkFindings.reduce((s, f) => s + f.points, 0));
  const linkSummary = brand
    ? `Lookalike domain imitating ${brand.name}.`
    : surface.mismatchedLinkCount > 0
      ? `${surface.mismatchedLinkCount} deceptive/suspicious link(s) found.`
      : linkFindings.length > 0
        ? linkFindings[0]!.title
        : 'Domain and links match expected targets.';

  const surfaceFindings = sumByPillar('surface');
  const surfacePts = Math.min(100, surfaceFindings.reduce((s, f) => s + f.points, 0));
  const surfaceSummary =
    surfaceFindings.length > 0
      ? surfaceFindings[0]!.title
      : `${surface.isHttps ? 'HTTPS' : 'HTTP'} · ${surface.thirdPartyScriptCount} 3rd-party scripts · ${surface.crossOriginIframeCount} ext frames.`;

  const socialFindings = sumByPillar('social');
  const socialPts = Math.min(100, socialFindings.reduce((s, f) => s + f.points, 0));
  const socialSummary =
    socialFindings.length > 0
      ? `${socialFindings.length} manipulation cue(s) detected.`
      : 'No urgency, fake reward, or OTP traps.';

  const toStatus = (pts: number, count: number): 'safe' | 'warn' | 'danger' => {
    if (pts >= 28 || count >= 2) return 'danger';
    if (pts > 0 || count > 0) return 'warn';
    return 'safe';
  };

  return [
    {
      id: 'credentials',
      label: 'Credentials & Forms',
      status: toStatus(credPts, credFindings.length),
      score: credPts,
      signalCount: credFindings.length,
      summary: credSummary,
    },
    {
      id: 'links',
      label: 'Links & Domain',
      status: toStatus(linkPts, linkFindings.length),
      score: linkPts,
      signalCount: linkFindings.length,
      summary: linkSummary,
    },
    {
      id: 'surface',
      label: 'Page & 3rd-Party Surface',
      status: toStatus(surfacePts, surfaceFindings.length),
      score: surfacePts,
      signalCount: surfaceFindings.length,
      summary: surfaceSummary,
    },
    {
      id: 'social',
      label: 'Scam / Social Engineering',
      status: toStatus(socialPts, socialFindings.length),
      score: socialPts,
      signalCount: socialFindings.length,
      summary: socialSummary,
    },
  ];
}

function buildConsequences(ctx: {
  hostname: string;
  matchedImpersonatedBrand: BrandRule | null;
  hasCrossOriginForm: boolean;
  hasInsecureHttpWithInputs: boolean;
  isHttps: boolean;
  hasHiddenAutofillTrap: boolean;
  hasHighThirdPartyScriptsOnForm: boolean;
  thirdPartyScriptOrigins: string[];
  hasRiskyIframe: boolean;
  crossOriginIframeCount: number;
  mismatchedLinkCount: number;
  tactics: TacticMatch[];
  riskLevel: RiskLevel;
}): ConsequenceItem[] {
  const items: ConsequenceItem[] = [];

  if (ctx.hasCrossOriginForm || ctx.matchedImpersonatedBrand) {
    const brandName = ctx.matchedImpersonatedBrand?.name ?? 'your account';
    items.push({
      id: 'consequence-account-takeover',
      severity: 'critical',
      title: 'Account Takeover',
      whatCanHappen: `Typing your password or OTP here sends it to an unverified host (${ctx.hostname}), letting attackers hijack ${brandName}.`,
      whyHere: ctx.hasCrossOriginForm
        ? 'A sensitive form on this page posts credentials to a different external domain.'
        : `This domain imitates ${brandName} without matching its official domain.`,
      howToStaySafe: ctx.matchedImpersonatedBrand
        ? `Close this tab and go directly to ${ctx.matchedImpersonatedBrand.officialDomains[0]}.`
        : 'Do not enter passwords or recovery codes on unverified forms.',
    });
  }

  if (ctx.hasInsecureHttpWithInputs || !ctx.isHttps) {
    items.push({
      id: 'consequence-eavesdropping',
      severity: ctx.hasInsecureHttpWithInputs ? 'high' : 'medium',
      title: 'Network Eavesdropping',
      whatCanHappen: ctx.hasInsecureHttpWithInputs
        ? 'Anyone on the same Wi-Fi or network path can read or alter the passwords/data you type on this page.'
        : 'Traffic on this unencrypted HTTP site can be observed or tampered with in transit.',
      whyHere: `Page "${ctx.hostname}" is served over plain HTTP without encryption.`,
      howToStaySafe: 'Switch to HTTPS or avoid entering any personal information on this page.',
    });
  }

  if (
    ctx.tactics.some(
      (t) =>
        t.tactic === 'Unrealistic Reward / Fake UPI Offer' ||
        t.tactic === 'Credential / OTP Harvesting',
    )
  ) {
    items.push({
      id: 'consequence-financial-loss',
      severity: 'critical',
      title: 'Direct Financial Loss',
      whatCanHappen:
        'Sharing an OTP, paying a small verification fee, or entering your UPI PIN to "receive" money actually debits your bank account.',
      whyHere: 'The page uses fake prize/payout claims or requests sensitive OTP/UPI PIN codes.',
      howToStaySafe: 'Never enter a UPI PIN or share an OTP to receive money or claim rewards.',
    });
  }

  if (ctx.hasHiddenAutofillTrap) {
    items.push({
      id: 'consequence-autofill-harvest',
      severity: 'high',
      title: 'Silent Autofill Harvesting',
      whatCanHappen:
        'Hidden input fields can collect saved browser emails, phone numbers, or payment info without you seeing them.',
      whyHere: 'One or more sensitive inputs on this page are hidden from view.',
      howToStaySafe: 'Avoid using browser autofill on unfamiliar forms here.',
    });
  }

  if (ctx.mismatchedLinkCount > 0) {
    items.push({
      id: 'consequence-phishing-redirect',
      severity: 'high',
      title: 'Phishing Redirect Trap',
      whatCanHappen:
        'Clicking a disguised or shortened link opens an unexpected site designed to steal logins or push malware.',
      whyHere: `Detected ${ctx.mismatchedLinkCount} link(s) whose label or shortener obscures the real target.`,
      howToStaySafe: 'Check the real destination domain before opening any link.',
    });
  }

  if (ctx.hasHighThirdPartyScriptsOnForm) {
    items.push({
      id: 'consequence-form-skimming',
      severity: 'medium',
      title: 'Data Tracking / Form Skimming Risk',
      whatCanHappen:
        'Multiple external third-party scripts run alongside sensitive input fields, raising data-leakage or skimming risk.',
      whyHere: `${ctx.thirdPartyScriptOrigins.length} third-party script origin(s) execute on this form page.`,
      howToStaySafe: 'Verify you trust the merchant before typing payment or personal credentials.',
    });
  }

  if (ctx.hasRiskyIframe) {
    items.push({
      id: 'consequence-hidden-iframe',
      severity: 'medium',
      title: 'Cross-Origin / Hidden Frame Exposure',
      whatCanHappen:
        'External or invisible iframes can load untrusted content or disguise what you are clicking.',
      whyHere: `Detected ${ctx.crossOriginIframeCount} external or hidden iframe(s).`,
      howToStaySafe: 'Stay cautious of unexpected overlays or prompts inside embedded boxes.',
    });
  }

  if (
    ctx.tactics.some(
      (t) => t.tactic === 'Urgency & Fear' || t.tactic === 'Authority Impersonation',
    ) &&
    items.length === 0
  ) {
    items.push({
      id: 'consequence-coerced-fraud',
      severity: 'high',
      title: 'Coerced Decision & Impersonation Fraud',
      whatCanHappen:
        'High-pressure deadlines or fake authority claims rush you into leaking credentials or approving fraudulent requests.',
      whyHere: 'Urgency or authority-impersonation phrasing was flagged in the page/message text.',
      howToStaySafe: 'Pause and confirm the request independently via an official website or phone number.',
    });
  }

  if (items.length === 0 && ctx.riskLevel === 'safe') {
    items.push({
      id: 'consequence-low-exposure',
      severity: 'low',
      title: 'No strong scam signals found',
      whatCanHappen:
        'Local checks found no credential traps, spoofed links, or social-engineering hooks here, though you should still verify payments and links.',
      whyHere: `${ctx.isHttps ? 'Encrypted HTTPS connection' : 'Local environment'} with clean form and link checks.`,
      howToStaySafe: 'Always confirm the address bar before entering passwords, OTPs, or payment details.',
    });
  }

  return items.slice(0, 4);
}

function deriveExposureSummary(
  verdict: ExposureVerdict,
  consequences: ConsequenceItem[],
  surface: SurfaceTelemetry,
  hostname: string,
): string {
  if (verdict === 'Low Exposure') {
    return `No strong scam signals on ${hostname}: ${surface.isHttps ? 'HTTPS encrypted' : 'local host'}, ${surface.thirdPartyScriptCount} 3rd-party script origin(s), and 0 credential traps detected.`;
  }
  const lead = consequences[0];
  if (!lead) return `${verdict} detected on ${hostname}.`;
  return `${verdict} on ${hostname}: ${lead.title} — ${lead.whatCanHappen}`;
}

function deriveScamType(
  riskLevel: RiskLevel,
  brand: BrandRule | null,
  tactics: TacticMatch[],
  findings: SignalFinding[],
  hasInsecureHttpWithInputs: boolean,
): string {
  if (riskLevel === 'safe') return 'No strong scam signals found';
  if (brand) return `${brand.name} Credential Phishing`;
  const tacticNames = new Set(tactics.map((t) => t.tactic));
  if (tacticNames.has('Unrealistic Reward / Fake UPI Offer')) return 'Fake Reward / UPI Scam';
  if (tacticNames.has('Authority Impersonation') && findings.some((f) => f.category === 'Deceptive Link')) {
    return 'Impersonation & Spoofed Link Phishing';
  }
  if (tacticNames.has('Credential / OTP Harvesting')) return 'OTP / Advance-Fee Social Engineering';
  if (hasInsecureHttpWithInputs && findings.some((f) => f.category === 'Credential / Form Risk')) {
    return 'Unencrypted Credential Exposure';
  }
  if (findings.some((f) => f.category === 'Credential / Form Risk')) return 'Suspicious Credential Harvest';
  return 'Suspicious Page Exposure';
}

function deriveSummary(
  riskLevel: RiskLevel,
  scamType: string,
  findings: SignalFinding[],
): string {
  if (riskLevel === 'safe') {
    return 'No strong scam signals found in the URL, links, forms, or text. Still verify payments and links independently.';
  }
  const top = findings.slice(0, 2).map((f) => f.title.toLowerCase());
  const prefix = riskLevel === 'high' ? 'Likely scam signals' : 'Warning signs';
  if (top.length === 0) return `${prefix}: ${scamType}.`;
  return `${prefix} (${scamType}): ${top.join(' and ')}.`;
}

function deriveGuidedActions(
  riskLevel: RiskLevel,
  scenario: InferredScenario,
  brand: BrandRule | null,
  hasInsecureHttpWithInputs: boolean,
): string[] {
  if (riskLevel === 'safe') {
    return [
      'Still verify the sender and address bar before entering passwords or making payments.',
      'For unexpected requests, confirm directly inside the official app or website.',
    ];
  }

  switch (scenario) {
    case 'phishing':
      return [
        brand
          ? `Do not click links here—type ${brand.officialDomains[0]} directly into your browser.`
          : 'Do not click sign-in links here; open the service by typing its official address yourself.',
        hasInsecureHttpWithInputs
          ? 'Avoid entering any credentials over an unencrypted HTTP connection.'
          : 'If you already entered a password here, change it immediately from the official site.',
        'Enable two-factor authentication using an authenticator app rather than SMS where available.',
      ];
    case 'upi-kyc':
      return [
        'Open your official bank or UPI app directly—never tap links in urgent KYC or reward messages.',
        'Remember: receiving money via UPI never requires entering your UPI PIN or paying a ₹1 fee.',
        'Block and report the sender inside your messaging or SMS app.',
      ];
    case 'fake-job':
      return [
        'Never pay registration, training, or wallet-activation fees for a job offer.',
        'Never share 6-digit OTPs or banking credentials with a recruiter over chat.',
        'Verify the role directly on the company’s official careers page.',
      ];
    case 'investment-crypto':
      return [
        'Do not deposit crypto or cash based on guaranteed daily returns or VIP group invites.',
        'Check official financial regulator warnings (such as SEBI or SEC) before trusting any platform.',
        'Do not connect your primary wallet or share recovery phrases.',
      ];
    case 'counterfeit-shopping':
      return [
        'Search independent reviews for the store name before purchasing.',
        'Avoid instant bank/UPI transfers on unfamiliar discount sites; stick to trusted marketplaces.',
      ];
    case 'romance-scam':
      return [
        'Never send money, gift cards, or crypto to someone you cannot verify in person.',
        'Confirm any claimed travel or medical emergency via a known phone number.',
      ];
    case 'impersonation':
      return [
        'Call the organization or colleague using the official phone number on their website, not the number in this message.',
        'Verify urgent payroll, wire, or password requests through a second independent channel.',
      ];
    default:
      return [
        'Do not share passwords, OTPs, PINs, or ID numbers until you verify independently.',
        'Open the official website or app directly instead of following links here.',
      ];
  }
}

function deriveSafeReply(tactics: TacticMatch[]): string {
  if (tactics.some((t) => t.tactic === 'Authority Impersonation')) {
    return 'I received your message, but per security practice I will verify this request directly through our official internal directory/helpdesk before taking action.';
  }
  return 'I am not comfortable sharing OTPs, fees, or personal verification details over chat. Please share official verifiable details through an authorized channel.';
}
