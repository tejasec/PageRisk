import { describe, expect, it, vi } from 'vitest';
import { analyzeWithGemini, DEFAULT_GEMINI_MODEL } from '../src/core/gemini';
import { analyzePage } from '../src/core/heuristics';
import { buildRedactedPayload } from '../src/core/redactor';

function makeSampleInput() {
  const el = document.createElement('div');
  el.innerHTML = `
    <p>Urgent: your account will be suspended within 2 hours. Share your OTP to verify now.</p>
  `;
  const url = 'https://paypa1-kyc-update.top/login?token=secret123';
  const heuristic = analyzePage(el, { url });
  const redacted = buildRedactedPayload({ url, root: el, heuristic });
  return { heuristic, redacted };
}

describe('gemini.analyzeWithGemini', () => {
  it('defaults to gemini-3.5-flash-lite, omits deprecated params, and parses multimodal & consequences', async () => {
    expect(DEFAULT_GEMINI_MODEL).toBe('gemini-3.5-flash-lite');

    const { heuristic, redacted } = makeSampleInput();
    let capturedUrl = '';
    let capturedBody: Record<string, unknown> = {};

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      capturedUrl = String(input);
      capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      return new Response(
        JSON.stringify({
          candidates: [
            {
              content: {
                parts: [
                  {
                    text: JSON.stringify({
                      riskLevel: 'high',
                      scamType: 'Credential Phishing',
                      summary: 'Mimics PayPal and uses urgent suspension threats.',
                      howYouAreVulnerable: 'Lookalike domain asking for your OTP under time pressure.',
                      whatBadCanHappen: [
                        {
                          title: 'Account Takeover',
                          impact: 'Sharing your OTP lets attackers bypass 2FA and drain your account.',
                          prevention: 'Close this tab and verify on paypal.com directly.',
                        },
                      ],
                      tactics: [
                        {
                          tactic: 'Urgency & Fear',
                          quote: 'suspended within 2 hours',
                          explanation: 'Artificial deadline to rush the user.',
                        },
                      ],
                      safeActions: ['Close the page and verify via the official site.'],
                    }),
                  },
                ],
              },
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }) as unknown as typeof fetch;

    const result = await analyzeWithGemini(redacted, heuristic, {
      apiKey: 'AIzaTestKey123',
      localOnly: false,
      imageBase64: 'ZmFrZWltYWdl',
      imageMimeType: 'image/png',
      fetchImpl: mockFetch,
    });

    expect(capturedUrl).toContain('models/gemini-3.5-flash-lite:generateContent');
    const genConfig = capturedBody.generationConfig as Record<string, unknown>;
    expect(genConfig.responseMimeType).toBe('application/json');
    expect(genConfig).not.toHaveProperty('temperature');
    expect(genConfig).not.toHaveProperty('thinking_budget');
    expect(genConfig).not.toHaveProperty('top_p');
    expect(genConfig).not.toHaveProperty('top_k');

    const contents = capturedBody.contents as Array<{ parts: unknown[] }>;
    expect(contents[0]?.parts).toHaveLength(2);

    expect(result.source).toBe('gemini');
    expect(result.model).toBe('gemini-3.5-flash-lite');
    expect(result.riskLevel).toBe('high');
    expect(result.howYouAreVulnerable).toContain('Lookalike domain');
    expect(result.whatBadCanHappen[0]?.title).toBe('Account Takeover');
  });

  it('respects Local-Only Mode and never invokes fetch even if an API key is present', async () => {
    const { heuristic, redacted } = makeSampleInput();
    const mockFetch = vi.fn();

    const result = await analyzeWithGemini(redacted, heuristic, {
      apiKey: 'AIzaTestKey123',
      localOnly: true,
      fetchImpl: mockFetch as unknown as typeof fetch,
    });

    expect(mockFetch).not.toHaveBeenCalled();
    expect(result.source).toBe('local');
    expect(result.fallbackReason).toContain('Local-Only Mode');
  });

  it('cleanly falls back to Local Guard on HTTP errors such as 404', async () => {
    const { heuristic, redacted } = makeSampleInput();
    const mockFetch = vi.fn(async () => new Response('Not Found', { status: 404 })) as unknown as typeof fetch;

    const result = await analyzeWithGemini(redacted, heuristic, {
      apiKey: 'AIzaTestKey123',
      fetchImpl: mockFetch,
    });

    expect(result.source).toBe('local');
    expect(result.fallbackReason).toBe('Gemini unavailable (404) — showing Local Guard');
    expect(result.riskLevel).toBe('high');
    expect(result.whatBadCanHappen.length).toBeGreaterThan(0);
  });
});
