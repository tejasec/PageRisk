export type RiskLevel = 'safe' | 'caution' | 'high';

export type VulnerabilitySeverity = 'low' | 'medium' | 'high' | 'critical';

export type ExposureVerdict =
  | 'Low Exposure'
  | 'Moderate Exposure'
  | 'High Vulnerability'
  | 'Active Scam Threat';

export type PillarId = 'credentials' | 'links' | 'surface' | 'social';

export type SignalStrength = 'Strong' | 'Moderate' | 'Context needed';

export type SignalSource =
  | 'URL signals'
  | 'Domain signals'
  | 'Language patterns'
  | 'Page structure'
  | 'Gemini AI';

export type InferredScenario =
  | 'phishing'
  | 'fake-job'
  | 'investment-crypto'
  | 'upi-kyc'
  | 'counterfeit-shopping'
  | 'romance-scam'
  | 'impersonation'
  | 'general';

export interface VulnerabilityPillar {
  id: PillarId;
  label: string;
  status: 'safe' | 'warn' | 'danger';
  score: number;
  signalCount: number;
  summary: string;
}

export interface ConsequenceItem {
  id: string;
  severity: VulnerabilitySeverity;
  title: string;
  whatCanHappen: string;
  whyHere: string;
  howToStaySafe: string;
}

export interface SurfaceTelemetry {
  isHttps: boolean;
  sensitiveInputCount: number;
  hiddenSensitiveInputCount: number;
  externalFormCount: number;
  thirdPartyScriptCount: number;
  thirdPartyScriptOrigins: string[];
  crossOriginIframeCount: number;
  mismatchedLinkCount: number;
}

export type TacticCategory =
  | 'Urgency & Fear'
  | 'Unrealistic Reward / Fake UPI Offer'
  | 'Credential / OTP Harvesting'
  | 'Authority Impersonation';

export interface SignalFinding {
  id: string;
  category: string;
  pillar?: PillarId;
  severity: 'low' | 'medium' | 'high';
  strength: SignalStrength;
  source: SignalSource;
  points: number;
  title: string;
  detail: string;
  whyDangerous: string;
  evidenceValue?: string;
  quote?: string;
}

export interface FlaggedElementRef {
  trapId: string;
  kind: 'form' | 'link' | 'cta' | 'input' | 'message';
  severity: 'medium' | 'high';
  label: string;
  reason: string;
  element?: HTMLElement;
}

export interface TacticMatch {
  tactic: TacticCategory;
  quote: string;
  explanation: string;
}

export interface HeuristicResult {
  score: number;
  vulnerabilityScore: number;
  riskLevel: RiskLevel;
  verdictHeadline: string;
  primaryActionLabel: string;
  supportiveNote: string;
  inferredScenario: InferredScenario;
  officialDomainHint?: string;
  exposureVerdict: ExposureVerdict;
  exposureSummary: string;
  scamType: string;
  summary: string;
  url: string;
  hostname: string;
  isAllowlistedHost: boolean;
  isMessageScoped: boolean;
  pillars: VulnerabilityPillar[];
  consequences: ConsequenceItem[];
  surface: SurfaceTelemetry;
  findings: SignalFinding[];
  tactics: TacticMatch[];
  quotedPhrases: string[];
  safeActions: string[];
  safeReply?: string;
  flaggedElements: FlaggedElementRef[];
  scanDurationMs: number;
}

export interface RedactionCounts {
  inputsStripped: number;
  emails: number;
  phones: number;
  cardsOrOtps: number;
  idsOrAccounts: number;
  urlTokens: number;
  total: number;
}

export interface RedactedPayload {
  redactedUrl: string;
  redactedText: string;
  redactedLinks: Array<{ text: string; href: string }>;
  signalsSummary: string[];
  counts: RedactionCounts;
}

export interface GeminiTacticExplanation {
  tactic: string;
  quote: string;
  explanation: string;
}

export interface GeminiConsequence {
  title: string;
  impact: string;
  prevention: string;
}

export interface AnalysisResult {
  source: 'local' | 'gemini';
  model?: string;
  riskLevel: RiskLevel;
  scamType: string;
  summary: string;
  howYouAreVulnerable: string;
  whatBadCanHappen: GeminiConsequence[];
  tactics: GeminiTacticExplanation[];
  safeActions: string[];
  safeReply?: string;
  fallbackReason?: string;
}

export interface ScenarioDefinition {
  id: string;
  title: string;
  shortTitle: string;
  badge: string;
  virtualUrl: string;
  isMessageContainer: boolean;
  description: string;
  expectedLevel: RiskLevel;
  html: string;
}
