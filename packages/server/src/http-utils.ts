import { timingSafeEqual } from 'node:crypto';
import type { Context } from 'hono';
import {
  HONEY_TOKEN_PREFIX,
  KEYVEIL_HEADERS,
  OPERATOR_TOKEN_PREFIX,
  TOKEN_PREFIX,
  type AuditDecision,
  type ProblemDetails,
} from '@keyveil/shared';
import { KeyveilError } from '@keyveil/core';

export const SESSION_COOKIE_NAME = 'keyveil_session';
export const DEFAULT_CONTROL_PLANE_MAX_JSON_BYTES = 2 * 1024 * 1024; // 2 MiB

export class BodyTooLargeError extends KeyveilError {
  public readonly maxBytes: number;

  constructor(maxBytes: number) {
    super(
      `Request body exceeds maximum allowed size of ${maxBytes} bytes`,
      'PAYLOAD_TOO_LARGE',
      413,
    );
    this.name = 'BodyTooLargeError';
    this.maxBytes = maxBytes;
  }
}

export interface ExtractedDataPlaneToken {
  token: string;
  headerName: string;
  isHoneyPrefix: boolean;
}

export interface ExtractedOperatorToken {
  token: string;
  headerName: string;
}

/**
 * Extract Control Plane Operator Access Token (`kvo_...` ONLY) from:
 * 1. `X-Keyveil-Operator-Token: kvo_...`
 * 2. `Authorization: Bearer kvo_...`
 */
export function extractOperatorToken(headers: Headers): ExtractedOperatorToken | null {
  const explicitHeader = headers.get(KEYVEIL_HEADERS.OPERATOR_TOKEN)?.trim();
  if (explicitHeader && explicitHeader.startsWith(OPERATOR_TOKEN_PREFIX)) {
    return {
      token: explicitHeader,
      headerName: KEYVEIL_HEADERS.OPERATOR_TOKEN,
    };
  }

  const authHeader = headers.get('authorization')?.trim();
  if (authHeader) {
    const bearerMatch = authHeader.match(/^bearer\s+(.+)$/i);
    if (bearerMatch) {
      const candidate = bearerMatch[1].trim();
      if (candidate.startsWith(OPERATOR_TOKEN_PREFIX)) {
        return {
          token: candidate,
          headerName: 'authorization',
        };
      }
    }
  }

  return null;
}

/**
 * Exhaustively scan a Data Plane request for ANY Control Plane Operator Token (`kvo_...`)
 * across all candidate auth headers and URL query parameters (no short-circuit!).
 * Used to enforce the bidirectional Control-Plane / Data-Plane split.
 */
export function detectOperatorTokenOnDataPlane(
  headers: Headers,
  requestUrl?: string,
): ExtractedOperatorToken | null {
  const checkIfKvo = (raw: string | null | undefined, source: string): ExtractedOperatorToken | null => {
    const val = raw?.trim();
    if (!val) return null;
    if (val.startsWith(OPERATOR_TOKEN_PREFIX)) {
      return { token: val, headerName: source };
    }
    return null;
  };

  for (const headerName of [
    KEYVEIL_HEADERS.OPERATOR_TOKEN,
    KEYVEIL_HEADERS.TOKEN,
    'x-api-key',
    'x-goog-api-key',
    'apikey',
  ] as const) {
    const found = checkIfKvo(headers.get(headerName), headerName);
    if (found) return found;
  }

  const authHeader = headers.get('authorization')?.trim();
  if (authHeader) {
    const stripped = authHeader.replace(/^(bearer|token|apikey|basic)\s+/i, '').trim();
    const found = checkIfKvo(stripped, 'authorization') ?? checkIfKvo(authHeader, 'authorization');
    if (found) return found;
  }

  if (requestUrl) {
    try {
      const parsed = new URL(requestUrl);
      for (const [key, val] of parsed.searchParams.entries()) {
        const found = checkIfKvo(val, `query:${key}`);
        if (found) return found;
      }
    } catch {
      // Ignore malformed URLs
    }
  }

  return null;
}

/**
 * Parse a `kvp_...` token from an `Authorization` header supporting:
 * - `Authorization: Bearer kvp_...` (OpenAI, Stripe, Resend, standard OAuth/Bearer)
 * - `Authorization: token kvp_...` (GitHub Octokit legacy scheme)
 * - `Authorization: kvp_...` (Linear raw Authorization header)
 */
export function extractKeyveilTokenFromAuthHeader(authHeader: string): string | null {
  const trimmed = authHeader.trim();
  if (!trimmed) return null;

  const schemeMatch = trimmed.match(/^(?:bearer|token)\s+(.+)$/i);
  if (schemeMatch) {
    const candidate = schemeMatch[1].trim();
    return candidate.startsWith(TOKEN_PREFIX) ? candidate : null;
  }

  return trimmed.startsWith(TOKEN_PREFIX) ? trimmed : null;
}

/**
 * Extract caller agent token for Data Plane endpoints in documented priority order:
 * 1. X-Keyveil-Token
 * 2. Authorization: Bearer kvp_... | Authorization: token kvp_... | Authorization: kvp_...
 * 3. x-api-key: kvp_...
 * 4. x-goog-api-key: kvp_...
 * 5. apikey: kvp_...
 */
export function extractDataPlaneToken(headers: Headers): ExtractedDataPlaneToken | null {
  const xKeyveilToken = headers.get(KEYVEIL_HEADERS.TOKEN)?.trim();
  if (xKeyveilToken) {
    return {
      token: xKeyveilToken,
      headerName: KEYVEIL_HEADERS.TOKEN,
      isHoneyPrefix: xKeyveilToken.startsWith(HONEY_TOKEN_PREFIX),
    };
  }

  const authHeader = headers.get('authorization')?.trim();
  if (authHeader) {
    const candidate = extractKeyveilTokenFromAuthHeader(authHeader);
    if (candidate) {
      return {
        token: candidate,
        headerName: 'authorization',
        isHoneyPrefix: candidate.startsWith(HONEY_TOKEN_PREFIX),
      };
    }
  }

  for (const headerName of ['x-api-key', 'x-goog-api-key', 'apikey'] as const) {
    const val = headers.get(headerName)?.trim();
    if (val && val.startsWith(TOKEN_PREFIX)) {
      return {
        token: val,
        headerName,
        isHoneyPrefix: val.startsWith(HONEY_TOKEN_PREFIX),
      };
    }
  }

  return null;
}

function parseSessionCookieFromHeader(cookieHeader: string | null): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) continue;
    const name = trimmed.slice(0, eqIdx).trim();
    if (name === SESSION_COOKIE_NAME) {
      return trimmed.slice(eqIdx + 1).trim();
    }
  }
  return null;
}

/**
 * Exhaustively scan a Control Plane request for ANY `kvp_` or `kvp_honey_` data-plane token
 * without short-circuiting so a token cannot hide behind a decoy `X-Keyveil-Token: dummy` header.
 *
 * Checks independently:
 * - `x-keyveil-token`, `authorization` (Bearer / token / apikey / raw), `x-api-key`, `x-goog-api-key`, `apikey`
 * - URL query parameter values
 * - `keyveil_session` cookie value
 */
export function detectDataPlaneTokenOnControlPlane(
  headers: Headers,
  requestUrl?: string,
): ExtractedDataPlaneToken | null {
  const matches: ExtractedDataPlaneToken[] = [];

  const recordIfKvp = (raw: string | null | undefined, source: string) => {
    const val = raw?.trim();
    if (!val) return;
    if (val.startsWith(TOKEN_PREFIX)) {
      matches.push({
        token: val,
        headerName: source,
        isHoneyPrefix: val.startsWith(HONEY_TOKEN_PREFIX),
      });
    }
  };

  // 1. Direct candidate headers (no short-circuit!)
  recordIfKvp(headers.get(KEYVEIL_HEADERS.TOKEN), KEYVEIL_HEADERS.TOKEN);

  const authHeader = headers.get('authorization')?.trim();
  if (authHeader) {
    const stripped = authHeader.replace(/^(bearer|token|apikey|basic)\s+/i, '').trim();
    recordIfKvp(stripped, 'authorization');
    if (stripped !== authHeader) {
      recordIfKvp(authHeader, 'authorization');
    }
  }

  for (const headerName of ['x-api-key', 'x-goog-api-key', 'apikey'] as const) {
    recordIfKvp(headers.get(headerName), headerName);
  }

  // 2. Session cookie check (prevents stuffing kvp_ into keyveil_session cookie)
  const sessionCookieVal = parseSessionCookieFromHeader(headers.get('cookie'));
  recordIfKvp(sessionCookieVal, `cookie:${SESSION_COOKIE_NAME}`);

  // 3. URL query parameter values check
  if (requestUrl) {
    try {
      const parsed = new URL(requestUrl);
      for (const [key, val] of parsed.searchParams.entries()) {
        recordIfKvp(val, `query:${key}`);
      }
    } catch {
      // Ignore malformed URLs
    }
  }

  if (matches.length === 0) {
    return null;
  }

  // Prioritize honey-token hits if multiple tokens were supplied
  return matches.find((m) => m.isHoneyPrefix) ?? matches[0];
}

/** Constant-time string comparison for CSRF tokens and secrets. */
export function constantTimeEquals(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

/**
 * Extract source IP safely:
 * - When `trustProxy === true`, parses `X-Forwarded-For` from the RIGHT (`trustedProxyHops`, default 1)
 *   so client-spoofed leftmost entries cannot forge trusted CIDR IPs!
 * - When `trustProxy === false`, ignores forwarding headers and uses the TCP socket `remoteAddress`.
 */
export function extractClientIp(
  c: Context,
  trustProxy: boolean,
  trustedProxyHops = 1,
): string | null {
  if (trustProxy) {
    const xff = c.req.header('x-forwarded-for');
    if (xff) {
      const parts = xff
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      if (parts.length > 0) {
        const hops = Math.max(1, Math.floor(trustedProxyHops));
        const idx = Math.max(0, parts.length - hops);
        return parts[idx];
      }
    }
    const realIp = c.req.header('x-real-ip')?.trim();
    if (realIp) return realIp;
  }

  const env = c.env as
    | { incoming?: { socket?: { remoteAddress?: string } } }
    | undefined;
  const remoteAddress = env?.incoming?.socket?.remoteAddress;
  if (typeof remoteAddress === 'string' && remoteAddress.trim()) {
    return remoteAddress.trim();
  }

  return null;
}

/**
 * Read a request body into a Uint8Array while strictly enforcing a maximum byte limit.
 * Checks both Content-Length and actual streamed bytes so chunked bodies cannot bypass.
 */
export async function readRequestBodyLimited(
  req: Request,
  maxBytes: number,
): Promise<Uint8Array | null> {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD') {
    return null;
  }

  const contentLengthHeader = req.headers.get('content-length');
  if (contentLengthHeader !== null) {
    const parsed = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(parsed) && parsed > maxBytes) {
      throw new BodyTooLargeError(maxBytes);
    }
  }

  if (!req.body) {
    return null;
  }

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // Ignore cancel errors
        }
        throw new BodyTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  if (totalBytes === 0) {
    return null;
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

/**
 * Parse a JSON body cleanly for Control Plane endpoints with a strict 2 MiB size cap (413).
 * Throws 400 KeyveilError on malformed or non-object JSON.
 */
export async function parseJsonBody<T = Record<string, unknown>>(
  c: Context,
  options: { allowEmpty?: boolean; maxBytes?: number } = {},
): Promise<T> {
  const maxBytes = options.maxBytes ?? DEFAULT_CONTROL_PLANE_MAX_JSON_BYTES;
  const rawBytes = await readRequestBodyLimited(c.req.raw, maxBytes);
  const raw = rawBytes ? new TextDecoder('utf-8').decode(rawBytes) : '';

  if (!raw.trim()) {
    if (options.allowEmpty) {
      return {} as T;
    }
    throw new KeyveilError('Request body must be valid JSON', 'INVALID_JSON', 400);
  }
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new KeyveilError('Request body must be a JSON object', 'INVALID_JSON', 400);
    }
    return parsed as T;
  } catch (err) {
    if (err instanceof KeyveilError) throw err;
    throw new KeyveilError('Malformed JSON request body', 'INVALID_JSON', 400);
  }
}

export interface BuildProblemResponseOptions {
  status: number;
  code: string;
  title: string;
  detail: string;
  requestId: string;
  decision: AuditDecision;
  approvalId?: string;
  retryAfterSeconds?: number;
}

/** Build an RFC 7807 Problem Details response with deterministic Keyveil proxy headers. */
export function buildProblemResponse(opts: BuildProblemResponseOptions): Response {
  const problem: ProblemDetails = {
    type: `https://keyveil.dev/problems/${opts.code.toLowerCase()}`,
    title: opts.title,
    status: opts.status,
    detail: opts.detail,
    code: opts.code,
    requestId: opts.requestId,
    ...(opts.approvalId ? { approvalId: opts.approvalId } : {}),
  };

  const headers = new Headers({
    'content-type': 'application/problem+json; charset=utf-8',
    'cache-control': 'no-store',
    [KEYVEIL_HEADERS.REQUEST_ID]: opts.requestId,
    [KEYVEIL_HEADERS.DECISION]: opts.decision,
    [KEYVEIL_HEADERS.ERROR]: opts.code,
    [KEYVEIL_HEADERS.REDACTIONS]: '0',
  });

  if (opts.approvalId) {
    headers.set(KEYVEIL_HEADERS.APPROVAL_ID, opts.approvalId);
  }
  if (opts.retryAfterSeconds !== undefined && opts.retryAfterSeconds > 0) {
    headers.set('retry-after', String(Math.ceil(opts.retryAfterSeconds)));
  }

  return new Response(JSON.stringify(problem), {
    status: opts.status,
    headers,
  });
}
