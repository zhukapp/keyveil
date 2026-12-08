import { describe, expect, it } from 'vitest';
import {
  REDACTED_MARKER,
  buildScrubVariants,
  createScrubTransformStream,
  scrubHeaders,
  scrubString,
} from '../scrubber.js';

async function streamThroughScrubber(
  chunks: Uint8Array[],
  variants: string[],
): Promise<{ output: string; redactions: number }> {
  let redactions = 0;
  const transform = createScrubTransformStream(variants, (n) => {
    redactions += n;
  });

  const writer = transform.writable.getWriter();
  const reader = transform.readable.getReader();

  const writePromise = (async () => {
    for (const chunk of chunks) {
      await writer.write(chunk);
    }
    await writer.close();
  })();

  const decoder = new TextDecoder();
  let output = '';
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    output += decoder.decode(value, { stream: true });
  }
  output += decoder.decode();
  await writePromise;

  return { output, redactions };
}

describe('scrubber: variants, strings, and headers', () => {
  it('builds raw, URL-encoded, and Base64 variants while skipping < 6 char values', () => {
    const secret = 'sk-test/abc+123==';
    const variants = buildScrubVariants(['short', secret]);

    expect(variants).not.toContain('short');
    expect(variants).toContain(secret);
    expect(variants).toContain(encodeURIComponent(secret));
    expect(variants).toContain(Buffer.from(secret).toString('base64'));
    expect(variants).toContain(Buffer.from(secret).toString('base64url'));
    // Longest-first order
    for (let i = 1; i < variants.length; i++) {
      expect(variants[i - 1].length).toBeGreaterThanOrEqual(variants[i].length);
    }
  });

  it('scrubs raw, URL-encoded, and Base64 reflected secrets from strings', () => {
    const secret = 'sk-proj-echo/secret+9f2a';
    const variants = buildScrubVariants([secret]);
    const b64 = Buffer.from(secret).toString('base64');
    const urlEnc = encodeURIComponent(secret);

    const input = `raw=${secret} enc=${urlEnc} b64=${b64} safe=hello`;
    const res = scrubString(input, variants);

    expect(res.count).toBe(3);
    expect(res.text).toBe(
      `raw=${REDACTED_MARKER} enc=${REDACTED_MARKER} b64=${REDACTED_MARKER} safe=hello`,
    );
    expect(res.text).not.toContain(secret);
    expect(res.text).not.toContain(urlEnc);
    expect(res.text).not.toContain(b64);
  });

  it('strips set-cookie and spoofed x-keyveil-* headers while scrubbing reflected values', () => {
    const secret = 'sk-ant-top-secret-key-8844';
    const variants = buildScrubVariants([secret]);
    const upstream = new Headers({
      'content-type': 'application/json',
      'set-cookie': 'session=hijack; HttpOnly',
      'x-keyveil-decision': 'allow',
      'x-keyveil-redactions': '0',
      'x-echo-debug': `Bearer ${secret}`,
    });

    const { headers, count } = scrubHeaders(upstream, variants);
    expect(headers.get('set-cookie')).toBeNull();
    expect(headers.get('x-keyveil-decision')).toBeNull();
    expect(headers.get('x-keyveil-redactions')).toBeNull();
    expect(headers.get('content-type')).toBe('application/json');
    expect(headers.get('x-echo-debug')).toBe(`Bearer ${REDACTED_MARKER}`);
    expect(count).toBe(1);
  });
});

describe('scrubber: streaming SSE TransformStream', () => {
  it('catches secrets split across SSE chunks and even 1-byte chunks', async () => {
    const secret = 'sk-proj-streaming-secret-998877';
    const variants = buildScrubVariants([secret]);
    const encoder = new TextEncoder();

    const fullPayload = `data: {"delta":"prefix ${secret} middle ${Buffer.from(secret).toString('base64')} end"}\n\n`;
    const fullBytes = encoder.encode(fullPayload);

    // Split byte-by-byte (worst-case chunk boundary stress test!)
    const singleByteChunks = Array.from(fullBytes).map((b) => new Uint8Array([b]));
    const { output, redactions } = await streamThroughScrubber(singleByteChunks, variants);

    expect(redactions).toBe(2);
    expect(output).toBe(
      `data: {"delta":"prefix ${REDACTED_MARKER} middle ${REDACTED_MARKER} end"}\n\n`,
    );
    expect(output).not.toContain(secret);
  });

  it('handles overlapping shorter/longer secrets across chunk boundaries without leaking tails', async () => {
    const variants = buildScrubVariants(['secret123', 'secret123456789']);
    const encoder = new TextEncoder();

    const chunks = [encoder.encode('hello secret123'), encoder.encode('456789 world')];
    const { output, redactions } = await streamThroughScrubber(chunks, variants);

    expect(redactions).toBe(1);
    expect(output).toBe(`hello ${REDACTED_MARKER} world`);
  });

  it('preserves multi-byte UTF-8 characters split across chunks while scrubbing end-of-stream secrets', async () => {
    const secret = 'ghp_1234567890abcdef';
    const variants = buildScrubVariants([secret]);
    const encoder = new TextEncoder();
    const bytes = encoder.encode(`🔒 安全テスト ${secret}`);

    // Split right in the middle of the multi-byte emoji and the secret
    const chunks = [bytes.slice(0, 2), bytes.slice(2, 18), bytes.slice(18)];
    const { output, redactions } = await streamThroughScrubber(chunks, variants);

    expect(redactions).toBe(1);
    expect(output).toBe(`🔒 安全テスト ${REDACTED_MARKER}`);
  });
});
