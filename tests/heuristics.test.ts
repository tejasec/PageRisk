import { describe, expect, it } from 'vitest';
import { analyzePage, getRiskCopy } from '../src/core/heuristics';
import { SCENARIOS } from '../src/core/scenarios';

function mountHtml(html: string): HTMLElement {
  const container = document.createElement('div');
  container.innerHTML = html;
  return container;
}

describe('heuristics.analyzePage', () => {
  it('outputs 4-pillar vulnerability signals, calm verdict copy, and consequences across all 5 scenarios', () => {
    for (const scenario of SCENARIOS) {
      const root = mountHtml(scenario.html);
      const result = analyzePage(root, {
        url: scenario.virtualUrl,
        isMessageContainer: scenario.isMessageContainer,
      });

      expect(result.riskLevel, `Scenario ${scenario.id} riskLevel`).toBe(scenario.expectedLevel);
      expect(result.pillars).toHaveLength(4);
      expect(result.consequences.length).toBeGreaterThanOrEqual(1);
      expect(result.exposureSummary.length).toBeGreaterThan(10);

      if (scenario.expectedLevel === 'high') {
        expect(result.verdictHeadline).toBe('Likely scam — stop and verify');
        expect(result.primaryActionLabel).toBe('Do not proceed');
        expect(result.findings.some((f) => ['Strong', 'Moderate', 'Context needed'].includes(f.strength))).toBe(
          true,
        );
        expect(result.flaggedElements.length, `Scenario ${scenario.id} traps`).toBeGreaterThan(0);
      } else {
        expect(result.verdictHeadline).toBe('No strong scam signals found');
        expect(result.primaryActionLabel).toBe('Still verify payments and links');
        expect(result.verdictHeadline.toLowerCase()).not.toContain('100% safe');
        expect(result.exposureVerdict).toBe('Low Exposure');
        expect(result.flaggedElements).toHaveLength(0);
      }
    }
  });

  it('standardizes 3-level risk copy without overpromising', () => {
    expect(getRiskCopy('high').headline).toBe('Likely scam — stop and verify');
    expect(getRiskCopy('caution').headline).toBe('Several warning signs — verify independently');
    expect(getRiskCopy('safe').headline).toBe('No strong scam signals found');
    expect(getRiskCopy('safe').primaryAction).toBe('Still verify payments and links');
  });

  it('flags unencrypted HTTP credential forms with Network Eavesdropping consequence', () => {
    const httpRoot = mountHtml(`
      <main>
        <h2>Employee Login</h2>
        <form action="http://legacy-hr-portal.example/auth" method="POST">
          <input type="text" name="username" />
          <input type="password" name="password" />
          <button type="submit">Sign In</button>
        </form>
      </main>
    `);

    const result = analyzePage(httpRoot, { url: 'http://legacy-hr-portal.example/signin' });
    expect(result.surface.isHttps).toBe(false);
    expect(result.riskLevel).not.toBe('safe');
    expect(result.consequences.some((c) => c.title === 'Network Eavesdropping')).toBe(true);
    expect(result.findings.some((f) => f.source === 'Page structure')).toBe(true);
  });

  it('detects high 3rd-party script surface alongside sensitive inputs', () => {
    const skimmingRoot = mountHtml(`
      <main>
        <form action="https://shop-checkout.example/pay" method="POST">
          <input type="text" name="card_number" placeholder="Card number" />
          <input type="password" name="cvv" placeholder="CVV" />
        </form>
        <script src="https://tracker-a.thirdparty.net/a.js"></script>
        <script src="https://ads-b.analytics.io/b.js"></script>
        <script src="https://metrics-c.collect.org/c.js"></script>
      </main>
    `);

    const result = analyzePage(skimmingRoot, { url: 'https://shop-checkout.example/checkout' });
    expect(result.surface.thirdPartyScriptCount).toBe(3);
    expect(result.consequences.some((c) => c.title.includes('Form Skimming'))).toBe(true);
  });

  it('avoids false positives on legitimate official and generic HTTPS login pages', () => {
    const cleanRoot = mountHtml(`
      <main>
        <h1>Sign in to your workspace</h1>
        <p>Welcome back. Enter your email and password to continue.</p>
        <form action="https://mycleanapp.dev/session" method="POST">
          <input type="email" name="email" />
          <input type="password" name="password" />
          <button type="submit">Sign in</button>
        </form>
      </main>
    `);

    const genericClean = analyzePage(cleanRoot, { url: 'https://mycleanapp.dev/login' });
    expect(genericClean.riskLevel).toBe('safe');
    expect(genericClean.verdictHeadline).toBe('No strong scam signals found');

    const googleLogin = analyzePage(cleanRoot, { url: 'https://accounts.google.com/signin' });
    expect(googleLogin.riskLevel).toBe('safe');
    expect(googleLogin.isAllowlistedHost).toBe(true);
  });

  it('infers scam scenario and tailors guided actions for KYC SMS and crypto/job scams', () => {
    const kycSms = mountHtml(`
      <p>Dear customer, your HDFC bank account KYC will be blocked today. Share your OTP within 2 hours at bit.ly/hdfc-kyc-update to avoid suspension.</p>
    `);
    const kycResult = analyzePage(kycSms, {
      url: 'https://hdfc-kyc-update.top/verify',
    });
    expect(kycResult.riskLevel).toBe('high');
    expect(kycResult.inferredScenario).toBe('upi-kyc');
    expect(kycResult.safeActions.some((a) => a.toLowerCase().includes('upi pin'))).toBe(true);

    const cryptoJobDm = mountHtml(`
      <p>Hello from Binance VIP Desk! Guaranteed earnings ₹4,500/day. Deposit 0.05 ETH to unlock your payout wallet and pay a verification fee.</p>
    `);
    const cryptoResult = analyzePage(cryptoJobDm, {
      url: 'https://web.whatsapp.com/',
      isMessageContainer: true,
    });
    expect(['high', 'caution']).toContain(cryptoResult.riskLevel);
    expect(cryptoResult.inferredScenario).toBe('investment-crypto');
    expect(cryptoResult.safeActions.some((a) => a.includes('SEBI') || a.includes('SEC'))).toBe(true);
  });

  it('silences alerts when the host is in the user trustedDomains list', () => {
    const scam = SCENARIOS[0]!;
    const root = mountHtml(scam.html);
    const result = analyzePage(root, {
      url: scam.virtualUrl,
      trustedDomains: ['paypa1-secure-verify.xyz'],
    });

    expect(result.riskLevel).toBe('safe');
    expect(result.score).toBe(0);
    expect(result.scamType).toBe('Trusted Domain');
  });

  it('deduplicates repeated findings with the same title and combines matched quotes', () => {
    const repeatedOffer = mountHtml(`
      <p>Claim ₹5,000 cashback right away from this portal before the special voucher link closes tonight.</p>
      <p>Users also receive extra rewards after submitting details and confirming their wallet eligibility status here.</p>
      <p>Our remote desk promises guaranteed daily income for every new member plus a small verification fee.</p>
    `);
    const result = analyzePage(repeatedOffer, {
      url: 'https://web.whatsapp.com/',
      isMessageContainer: true,
    });

    const rewardFindings = result.findings.filter(
      (f) => f.title === 'Unrealistic Reward / Fake UPI Offer language',
    );
    expect(rewardFindings).toHaveLength(1);
    expect(rewardFindings[0]!.evidenceValue).toContain('·');
  });
});
