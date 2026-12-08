export const REDACTED_MARKER = '[REDACTED_BY_KEYVEIL]';

const MIN_SCRUB_SECRET_LEN = 6;

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Build all scrub variants (raw, encodeURIComponent, encodeURI, standard Base64,
 * URL-safe Base64) for a set of secret strings. Values shorter than 6 chars are skipped.
 * Returned sorted longest-first for deterministic maximal matching.
 */
export function buildScrubVariants(secrets: string[]): string[] {
  const variantSet = new Set<string>();

  for (const secret of secrets) {
    if (typeof secret !== 'string' || secret.length < MIN_SCRUB_SECRET_LEN) {
      continue;
    }

    const candidates = [
      secret,
      encodeURIComponent(secret),
      encodeURI(secret),
      Buffer.from(secret, 'utf8').toString('base64'),
      Buffer.from(secret, 'utf8').toString('base64').replace(/=+$/, ''),
      Buffer.from(secret, 'utf8').toString('base64url'),
    ];

    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped !== secret) {
      candidates.push(jsonEscaped);
    }

    for (const candidate of candidates) {
      if (candidate.length >= MIN_SCRUB_SECRET_LEN) {
        variantSet.add(candidate);
      }
    }
  }

  return Array.from(variantSet).sort((a, b) => b.length - a.length);
}

function compileVariantsRegex(variants: string[]): RegExp | null {
  const cleaned = variants
    .filter((v) => typeof v === 'string' && v.length >= MIN_SCRUB_SECRET_LEN)
    .sort((a, b) => b.length - a.length);
  if (cleaned.length === 0) return null;
  return new RegExp(cleaned.map(escapeRegExp).join('|'), 'g');
}

/** Scrub all secret variants from a string, replacing with `[REDACTED_BY_KEYVEIL]`. */
export function scrubString(
  input: string,
  variants: string[],
): { text: string; count: number } {
  if (!input || variants.length === 0) {
    return { text: input, count: 0 };
  }
  const regex = compileVariantsRegex(variants);
  if (!regex) {
    return { text: input, count: 0 };
  }

  let count = 0;
  const text = input.replace(regex, () => {
    count += 1;
    return REDACTED_MARKER;
  });
  return { text, count };
}

/**
 * Scrub upstream response headers:
 * - Strips `set-cookie` and any spoofed `x-keyveil-*` headers.
 * - Scrubs all remaining header values against secret variants.
 */
export function scrubHeaders(
  headers: Headers | Record<string, string | string[] | undefined>,
  variants: string[],
): { headers: Headers; count: number } {
  const result = new Headers();
  let totalCount = 0;

  const processEntry = (rawName: string, rawValue: string) => {
    const lowerName = rawName.toLowerCase();
    if (lowerName === 'set-cookie' || lowerName.startsWith('x-keyveil-')) {
      return;
    }
    const { text, count } = scrubString(rawValue, variants);
    totalCount += count;
    result.append(rawName, text);
  };

  if (headers instanceof Headers) {
    headers.forEach((value, name) => {
      processEntry(name, value);
    });
  } else {
    for (const [name, value] of Object.entries(headers)) {
      if (value === undefined) continue;
      if (Array.isArray(value)) {
        for (const item of value) {
          processEntry(name, item);
        }
      } else {
        processEntry(name, value);
      }
    }
  }

  return { headers: result, count: totalCount };
}

/**
 * Streaming response body scrubber (`TransformStream<Uint8Array, Uint8Array>`).
 * Maintains a rolling tail buffer of `maxVariantLen - 1` so secrets split across
 * arbitrary SSE or TCP chunk boundaries are always caught before emission.
 */
export function createScrubTransformStream(
  variants: string[],
  onRedact?: (count: number) => void,
): TransformStream<Uint8Array, Uint8Array> {
  const cleaned = variants
    .filter((v) => typeof v === 'string' && v.length >= MIN_SCRUB_SECRET_LEN)
    .sort((a, b) => b.length - a.length);

  if (cleaned.length === 0) {
    return new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        controller.enqueue(chunk);
      },
    });
  }

  const regex = new RegExp(cleaned.map(escapeRegExp).join('|'), 'g');
  const maxVariantLen = cleaned[0].length;
  const tailLen = maxVariantLen - 1;
  const decoder = new TextDecoder('utf-8');
  const encoder = new TextEncoder();

  let pending = '';

  return new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      pending += decoder.decode(chunk, { stream: true });
      if (pending.length <= tailLen) {
        return;
      }

      const safeEnd = pending.length - tailLen;
      let emitParts = '';
      let pos = 0;
      let chunkRedactions = 0;

      regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = regex.exec(pending)) !== null) {
        if (match.index >= safeEnd) {
          // Match starts inside the rolling tail; wait for more bytes so longer variants can match
          break;
        }
        emitParts += pending.slice(pos, match.index);
        emitParts += REDACTED_MARKER;
        chunkRedactions += 1;
        pos = match.index + match[0].length;
        if (pos >= safeEnd) {
          break;
        }
      }

      if (pos < safeEnd) {
        emitParts += pending.slice(pos, safeEnd);
        pending = pending.slice(safeEnd);
      } else {
        pending = pending.slice(pos);
      }

      if (chunkRedactions > 0 && onRedact) {
        onRedact(chunkRedactions);
      }
      if (emitParts.length > 0) {
        controller.enqueue(encoder.encode(emitParts));
      }
    },

    flush(controller) {
      pending += decoder.decode();
      if (pending.length === 0) {
        return;
      }
      regex.lastIndex = 0;
      let finalRedactions = 0;
      const scrubbed = pending.replace(regex, () => {
        finalRedactions += 1;
        return REDACTED_MARKER;
      });
      pending = '';

      if (finalRedactions > 0 && onRedact) {
        onRedact(finalRedactions);
      }
      if (scrubbed.length > 0) {
        controller.enqueue(encoder.encode(scrubbed));
      }
    },
  });
}
