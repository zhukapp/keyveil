import { KEYVEIL_HEADERS, type ProblemDetails } from '@keyveil/shared';
import { KeyveilProxyError } from './errors.js';

const PROXY_ERROR_DECISIONS = new Set([
  'deny',
  'approval_required',
  'honey_token',
  'error',
]);

export class KeyveilResponse {
  readonly response: Response;
  readonly requestId: string | null;
  readonly decision: string | null;
  readonly redactionsCount: number;
  readonly approvalId: string | null;
  readonly passthroughRefs: string | null;

  constructor(response: Response) {
    this.response = response;
    this.requestId = response.headers.get(KEYVEIL_HEADERS.REQUEST_ID);
    this.decision = response.headers.get(KEYVEIL_HEADERS.DECISION);
    this.approvalId = response.headers.get(KEYVEIL_HEADERS.APPROVAL_ID);
    this.passthroughRefs = response.headers.get(KEYVEIL_HEADERS.PASSTHROUGH_REFS);

    const rawRedactions = response.headers.get(KEYVEIL_HEADERS.REDACTIONS);
    const parsedRedactions = rawRedactions ? Number.parseInt(rawRedactions, 10) : 0;
    this.redactionsCount = Number.isFinite(parsedRedactions) && parsedRedactions >= 0
      ? parsedRedactions
      : 0;
  }

  get status(): number {
    return this.response.status;
  }

  get statusText(): string {
    return this.response.statusText;
  }

  get ok(): boolean {
    return this.response.ok;
  }

  get headers(): Headers {
    return this.response.headers;
  }

  json<T = unknown>(): Promise<T> {
    return this.response.json() as Promise<T>;
  }

  text(): Promise<string> {
    return this.response.text();
  }

  arrayBuffer(): Promise<ArrayBuffer> {
    return this.response.arrayBuffer();
  }

  bytes(): Promise<Uint8Array> {
    return this.response.bytes();
  }
}

export function isProxyErrorResponse(response: Response): boolean {
  const errorHeader = response.headers.get(KEYVEIL_HEADERS.ERROR);
  if (errorHeader) {
    return true;
  }

  const decision = response.headers.get(KEYVEIL_HEADERS.DECISION)?.toLowerCase() ?? null;
  if (decision && PROXY_ERROR_DECISIONS.has(decision)) {
    return true;
  }

  const contentType = response.headers.get('content-type')?.toLowerCase() ?? '';
  if (
    contentType.includes('application/problem+json') &&
    decision !== 'allow' &&
    decision !== 'redacted'
  ) {
    return true;
  }

  return false;
}

export async function parseProxyError(response: Response): Promise<KeyveilProxyError> {
  const errorHeader = response.headers.get(KEYVEIL_HEADERS.ERROR);
  const requestIdHeader = response.headers.get(KEYVEIL_HEADERS.REQUEST_ID) ?? '';
  const decisionHeader = response.headers.get(KEYVEIL_HEADERS.DECISION);
  const approvalIdHeader = response.headers.get(KEYVEIL_HEADERS.APPROVAL_ID) ?? undefined;

  let rawText = '';
  try {
    rawText = await response.text();
  } catch {
    rawText = '';
  }

  let parsed: Partial<ProblemDetails> & { error?: string; message?: string } = {};
  if (rawText) {
    try {
      const json = JSON.parse(rawText);
      if (json && typeof json === 'object') {
        parsed = json as Partial<ProblemDetails> & { error?: string; message?: string };
      }
    } catch {
      // Non-JSON body; handled via rawText fallback below
    }
  }

  const code =
    (typeof parsed.code === 'string' && parsed.code) ||
    errorHeader ||
    (decisionHeader && PROXY_ERROR_DECISIONS.has(decisionHeader.toLowerCase())
      ? decisionHeader.toLowerCase()
      : '') ||
    (response.status === 401
      ? 'unauthorized'
      : response.status === 403
        ? 'forbidden'
        : response.status === 429
          ? 'rate_limited'
          : 'proxy_error');

  const problem: ProblemDetails = {
    type:
      typeof parsed.type === 'string' && parsed.type
        ? parsed.type
        : `https://keyveil.dev/problems/${code}`,
    title:
      typeof parsed.title === 'string' && parsed.title
        ? parsed.title
        : response.statusText || 'Keyveil Proxy Error',
    status: typeof parsed.status === 'number' ? parsed.status : response.status,
    detail:
      typeof parsed.detail === 'string' && parsed.detail
        ? parsed.detail
        : typeof parsed.error === 'string' && parsed.error
          ? parsed.error
          : typeof parsed.message === 'string' && parsed.message
            ? parsed.message
            : rawText || response.statusText || `HTTP ${response.status}`,
    code,
    requestId:
      (typeof parsed.requestId === 'string' && parsed.requestId) || requestIdHeader,
    ...(parsed.approvalId || approvalIdHeader
      ? { approvalId: parsed.approvalId ?? approvalIdHeader }
      : {}),
  };

  return new KeyveilProxyError(problem);
}
