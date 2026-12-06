import { describe, expect, it } from 'vitest';
import { buildRedactedPayload } from '../src/core/redactor';

describe('redactor.buildRedactedPayload', () => {
  it('strips inputs, emails, phones, cards, OTPs, Aadhaar/PAN IDs, bank accounts, and URL tokens', () => {
    const container = document.createElement('div');
    container.innerHTML = `
      <div>
        <p>Contact support at scammer@evil-domain.com or +91 98765 43210.</p>
        <p>Card 4111 2222 3333 4444 and OTP is 849201.</p>
        <p>Aadhaar 2345 6789 0123, PAN ABCDE1234F, Account No: 918273645501.</p>
        <a href="https://evil-domain.com/claim?token=secret123&ref=mail">Click email scammer@evil-domain.com</a>
        <form action="https://evil-domain.com/submit">
          <input type="email" name="email" value="victim@example.com" />
          <input type="password" name="password" value="SuperSecretPassword!" />
          <input type="text" name="otp" value="654321" />
        </form>
      </div>
    `;

    const payload = buildRedactedPayload({
      url: 'https://paypa1-secure-verify.xyz/signin?token=abc999&auth=xyz&view=login',
      root: container,
    });

    expect(payload.redactedUrl).toContain('token=REDACTED');
    expect(payload.redactedUrl).toContain('auth=REDACTED');
    expect(payload.redactedUrl).toContain('view=login');

    expect(payload.redactedText).not.toContain('SuperSecretPassword!');
    expect(payload.redactedText).not.toContain('victim@example.com');
    expect(payload.redactedText).not.toContain('654321');
    expect(payload.redactedText).not.toContain('scammer@evil-domain.com');
    expect(payload.redactedText).not.toContain('98765');
    expect(payload.redactedText).not.toContain('4111 2222 3333 4444');
    expect(payload.redactedText).not.toContain('849201');
    expect(payload.redactedText).not.toContain('2345 6789 0123');
    expect(payload.redactedText).not.toContain('ABCDE1234F');
    expect(payload.redactedText).not.toContain('918273645501');

    expect(payload.redactedText).toContain('[REDACTED_EMAIL]');
    expect(payload.redactedText).toContain('[REDACTED_PHONE]');
    expect(payload.redactedText).toContain('[REDACTED_CARD]');
    expect(payload.redactedText).toContain('[REDACTED_OTP]');
    expect(payload.redactedText).toContain('[REDACTED_ID]');
    expect(payload.redactedText).toContain('[REDACTED_ACCOUNT]');

    expect(payload.redactedLinks[0]?.href).toContain('token=REDACTED');
    expect(payload.redactedLinks[0]?.text).not.toContain('scammer@evil-domain.com');

    expect(payload.counts.inputsStripped).toBe(3);
    expect(payload.counts.emails).toBeGreaterThanOrEqual(2);
    expect(payload.counts.phones).toBeGreaterThanOrEqual(1);
    expect(payload.counts.cardsOrOtps).toBeGreaterThanOrEqual(2);
    expect(payload.counts.idsOrAccounts).toBeGreaterThanOrEqual(3);
    expect(payload.counts.urlTokens).toBeGreaterThanOrEqual(3);
    expect(payload.counts.total).toBeGreaterThanOrEqual(14);
  });
});
