import { createHash, randomUUID } from 'node:crypto';
import path from 'node:path';
import { Hono, type Context } from 'hono';
import {
  KEYVEIL_HEADERS,
  TOKEN_PREFIX,
  type AllowedLocations,
  type AuditDecision,
  type AuditLogEntry,
  type ProxyRoute,
  type SecretPayload,
} from '@keyveil/shared';
import {
  SsrfError,
  assertSafeUpstreamUrl,
  buildScrubVariants,
  createScrubTransformStream,
  evaluateProxyPolicy,
  extractSecretValues,
  formatPassthroughRefsHeader,
  hasSuspiciousPathEncoding,
  isLocationAllowed,
  matchCidr,
  matchHost,
  matchMethod,
  matchPath,
  normalizePath,
  scrubHeaders,
  scrubString,
  substituteVaultRefs,
  substituteVaultRefsInJson,
  type DnsLookupFn,
  type KeyveilStore,
  type PassthroughRefDiagnostic,
  type SlidingWindowRateLimiter,
  type VaultRefResolverEntry,
} from '@keyveil/core';
import {
  BodyTooLargeError,
  buildProblemResponse,
  detectOperatorTokenOnDataPlane,
  extractClientIp,
  extractDataPlaneToken,
  extractKeyveilTokenFromAuthHeader,
  readRequestBodyLimited,
} from './http-utils.js';
import type { LiveEventHub } from './live-events.js';
import type { OAuth2Manager } from './oauth.js';
import { createPinnedFetch } from './pinned-fetch.js';
import type { WebhookDispatcher } from './webhooks.js';

export interface ProxyEngineOptions {
  store: KeyveilStore;
  rateLimiter: SlidingWindowRateLimiter;
  oauthManager: OAuth2Manager;
  webhookDispatcher: WebhookDispatcher;
  liveEvents: LiveEventHub;
  trustProxy: boolean;
  trustedProxyHops?: number;
  fetchImpl?: typeof fetch;
  lookupFn?: DnsLookupFn;
  upstreamTimeoutMs?: number;
}

const DEFAULT_UPSTREAM_TIMEOUT_MS = 60_000;
const MAX_RESPONSE_BUFFER_CAP_BYTES = 10 * 1024 * 1024; // 10 MiB hard ceiling for buffered responses

const VALID_PROXY_METHODS = new Set([
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
  'OPTIONS',
]);

const RESERVED_REQUEST_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
  'accept-encoding',
]);

const HOP_BY_HOP_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-encoding',
  'content-length',
]);

const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const CALLER_TOKEN_CANDIDATE_HEADERS = new Set([
  KEYVEIL_HEADERS.TOKEN,
  'authorization',
  'x-api-key',
  'x-goog-api-key',
  'apikey',
]);

function headerCarriesKeyveilToken(headerName: string, headerValue: string): boolean {
  const lower = headerName.toLowerCase();
  if (!CALLER_TOKEN_CANDIDATE_HEADERS.has(lower)) {
    return false;
  }
  const trimmed = headerValue.trim();
  if (lower === 'authorization') {
    return extractKeyveilTokenFromAuthHeader(trimmed) !== null;
  }
  return trimmed.startsWith(TOKEN_PREFIX);
}

function isReservedHeaderName(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    RESERVED_REQUEST_HEADERS.has(lower) ||
    lower.startsWith('x-keyveil-') ||
    lower.startsWith('x-target-')
  );
}

/**
 * Strictly narrow two allowlists: `undefined` or empty on EITHER side allows nothing (`[]`).
 * NEVER widens an outer (secret) restriction when an inner (route) policy adds new slots.
 */
function intersectStringList(
  outer?: string[],
  inner?: string[],
  caseInsensitive = false,
): string[] {
  const outerList = outer ?? [];
  const innerList = inner ?? [];
  if (outerList.length === 0 || innerList.length === 0) {
    return [];
  }

  const norm = (s: string) => (caseInsensitive ? s.toLowerCase() : s);
  const outerSet = new Set(outerList.map(norm));
  const innerSet = new Set(innerList.map(norm));

  if (outerSet.has('*')) return [...innerList];
  if (innerSet.has('*')) return [...outerList];

  return innerList.filter((item) => outerSet.has(norm(item)));
}

/**
 * Strictly intersect `secretLoc` and optional `routeLoc`.
 * Missing/undefined arrays are treated as `[]` and `allowBody !== true` as `false`
 * so a route can NEVER widen a header-only secret into query params or body fields.
 */
export function intersectAllowedLocations(
  secretLoc: AllowedLocations,
  routeLoc?: AllowedLocations | null,
): AllowedLocations {
  if (!routeLoc) {
    const allowBody = secretLoc.allowBody === true;
    return {
      headers: secretLoc.headers ? [...secretLoc.headers] : [],
      queryParams: secretLoc.queryParams ? [...secretLoc.queryParams] : [],
      bodyFields: allowBody && secretLoc.bodyFields ? [...secretLoc.bodyFields] : [],
      allowBody,
    };
  }

  const allowBody = secretLoc.allowBody === true && routeLoc.allowBody === true;
  const headers = intersectStringList(secretLoc.headers, routeLoc.headers, true);
  const queryParams = intersectStringList(secretLoc.queryParams, routeLoc.queryParams, false);
  const bodyFields = allowBody
    ? intersectStringList(secretLoc.bodyFields, routeLoc.bodyFields, false)
    : [];

  return {
    headers,
    queryParams,
    bodyFields,
    allowBody,
  };
}

function intersectHosts(secretHosts: string[], routeHosts?: string[] | null): string[] {
  if (!routeHosts) return [...secretHosts];
  const result: string[] = [];
  const seen = new Set<string>();

  for (const rHost of routeHosts) {
    const probe = rHost.startsWith('*.') ? `sub.${rHost.slice(2)}` : rHost;
    if (matchHost(probe, secretHosts)) {
      const lower = rHost.toLowerCase();
      if (!seen.has(lower)) {
        seen.add(lower);
        result.push(rHost);
      }
    }
  }
  for (const sHost of secretHosts) {
    const probe = sHost.startsWith('*.') ? `sub.${sHost.slice(2)}` : sHost;
    if (matchHost(probe, routeHosts)) {
      const lower = sHost.toLowerCase();
      if (!seen.has(lower)) {
        seen.add(lower);
        result.push(sHost);
      }
    }
  }
  return result;
}

function intersectMethods(routeMethods: string[], grantMethods: string[] | null): string[] {
  if (grantMethods === null) return [...routeMethods];
  const rUpper = routeMethods.map((m) => m.trim().toUpperCase()).filter(Boolean);
  const gUpper = grantMethods.map((m) => m.trim().toUpperCase()).filter(Boolean);
  if (rUpper.includes('*')) return gUpper;
  if (gUpper.includes('*')) return rUpper;
  return gUpper.filter((m) => matchMethod(m, rUpper));
}

function intersectPathGlobs(routeGlobs: string[], grantGlobs: string[] | null): string[] {
  if (grantGlobs === null) return [...routeGlobs];
  if (routeGlobs.includes('/**')) return [...grantGlobs];
  if (grantGlobs.includes('/**')) return [...routeGlobs];

  // Keep grant globs permitted by routeGlobs (or exact matches)
  const matched = grantGlobs.filter((g) => {
    const probe = g.replace(/\*\*/g, 'a/b').replace(/\*/g, 'x');
    return routeGlobs.includes(g) || matchPath(probe, routeGlobs);
  });
  return matched;
}

function effectivePort(url: URL): string {
  if (url.port) return url.port;
  return url.protocol === 'https:' ? '443' : '80';
}

function extractRawPathnameFromUrlString(rawUrl: string): string {
  const schemeEnd = rawUrl.indexOf('://');
  if (schemeEnd === -1) return rawUrl;
  const afterScheme = rawUrl.slice(schemeEnd + 3);
  const pathStart = afterScheme.indexOf('/');
  if (pathStart === -1) return '/';
  let rawPath = afterScheme.slice(pathStart);
  const qIdx = rawPath.indexOf('?');
  if (qIdx !== -1) rawPath = rawPath.slice(0, qIdx);
  const hIdx = rawPath.indexOf('#');
  if (hIdx !== -1) rawPath = rawPath.slice(0, hIdx);
  return rawPath || '/';
}

function primaryVaultRefValue(payload: SecretPayload): string {
  switch (payload.type) {
    case 'bearer':
      return payload.token;
    case 'oauth2':
      return payload.accessToken;
    case 'basic':
      return Buffer.from(`${payload.username}:${payload.password}`, 'utf8').toString('base64');
    case 'custom_header':
      return payload.headers[0]?.value ?? '';
    case 'query_param':
      return payload.params[0]?.value ?? '';
    case 'cookie':
      return payload.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
    case 'body_json':
      return Object.values(payload.fields)[0] ?? '';
  }
}

function setNestedJsonField(target: Record<string, unknown>, fieldPath: string, value: string): void {
  const parts = fieldPath.split('.').filter(Boolean);
  if (parts.length === 0) return;
  for (const part of parts) {
    if (FORBIDDEN_JSON_KEYS.has(part)) return;
  }

  let cursor: Record<string, unknown> = target;
  for (let i = 0; i < parts.length - 1; i++) {
    const key = parts[i];
    const existing = cursor[key];
    if (!existing || typeof existing !== 'object' || Array.isArray(existing)) {
      cursor[key] = {};
    }
    cursor = cursor[key] as Record<string, unknown>;
  }
  cursor[parts[parts.length - 1]] = value;
}

function mergeCookies(
  existingCookieHeader: string | null,
  injected: Array<{ name: string; value: string }>,
): string {
  const map = new Map<string, string>();
  if (existingCookieHeader) {
    for (const segment of existingCookieHeader.split(';')) {
      const part = segment.trim();
      if (!part) continue;
      const eq = part.indexOf('=');
      if (eq <= 0) continue;
      const name = part.slice(0, eq).trim();
      const val = part.slice(eq + 1).trim();
      if (name) map.set(name, val);
    }
  }
  for (const cookie of injected) {
    if (cookie.name) {
      map.set(cookie.name, cookie.value);
    }
  }
  return Array.from(map.entries())
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
}

/**
 * Determine whether an upstream response Content-Type should be text-scrubbed.
 * NEVER treats `image/svg+xml` or any `+xml`/`+json`/text/js MIME type as un-scrubbed binary!
 */
function isScrubbableTextContentType(contentType: string): boolean {
  const mime = (contentType.toLowerCase().split(';')[0] ?? '').trim();
  if (!mime) return true; // Unknown/empty defaults to scrubbing for safety
  if (mime.startsWith('text/')) return true;
  if (
    mime === 'image/svg+xml' ||
    mime.endsWith('+xml') ||
    mime.endsWith('+json') ||
    mime.includes('json') ||
    mime.includes('xml') ||
    mime.includes('javascript') ||
    mime.includes('ecmascript') ||
    mime.includes('x-www-form-urlencoded') ||
    mime.includes('graphql') ||
    mime.includes('yaml') ||
    mime.includes('csv')
  ) {
    return true;
  }
  return false;
}

function isStreamingContentType(contentType: string): boolean {
  const lower = contentType.toLowerCase();
  return lower.includes('text/event-stream') || lower.includes('application/x-ndjson');
}

function extractTokensUsed(rawJsonText: string): number | null {
  try {
    const parsed = JSON.parse(rawJsonText) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object') return null;

    const usage = parsed.usage as Record<string, unknown> | undefined;
    if (usage && typeof usage === 'object') {
      if (typeof usage.total_tokens === 'number' && Number.isFinite(usage.total_tokens)) {
        return Math.max(0, Math.floor(usage.total_tokens));
      }
      if (
        typeof usage.prompt_tokens === 'number' &&
        typeof usage.completion_tokens === 'number'
      ) {
        return Math.max(0, Math.floor(usage.prompt_tokens + usage.completion_tokens));
      }
      if (
        typeof usage.input_tokens === 'number' &&
        typeof usage.output_tokens === 'number'
      ) {
        return Math.max(0, Math.floor(usage.input_tokens + usage.output_tokens));
      }
    }

    const usageMeta = parsed.usageMetadata as Record<string, unknown> | undefined;
    if (
      usageMeta &&
      typeof usageMeta === 'object' &&
      typeof usageMeta.totalTokenCount === 'number' &&
      Number.isFinite(usageMeta.totalTokenCount)
    ) {
      return Math.max(0, Math.floor(usageMeta.totalTokenCount));
    }

    return null;
  } catch {
    return null;
  }
}

/**
 * Safely construct the Mode A reverse proxy upstream URL from `route.upstreamBaseUrl`,
 * the wildcard suffix after `/r/:routeSlug`, and the original query string.
 * Rejects suspicious encoded traversal/slashes, host overrides (`//evil.com`, `@evil.com`),
 * and any path escape outside `upstreamBaseUrl`.
 */
function buildReverseProxyTargetUrl(
  upstreamBaseUrl: string,
  reqUrl: URL,
): { url: URL } | { error: string; code: string } {
  let base: URL;
  try {
    base = new URL(upstreamBaseUrl);
  } catch {
    return { error: 'Route has an invalid upstreamBaseUrl', code: 'INVALID_UPSTREAM_URL' };
  }
  if (base.protocol !== 'http:' && base.protocol !== 'https:') {
    return {
      error: 'Route upstreamBaseUrl must use http or https',
      code: 'INVALID_UPSTREAM_URL',
    };
  }

  const rawPathname = extractRawPathnameFromUrlString(reqUrl.href);
  const match = rawPathname.match(/^\/r\/([^/]+)(\/.*)?$/);
  if (!match) {
    return { error: 'Invalid reverse proxy path', code: 'INVALID_PROXY_PATH' };
  }

  const rawWildcard = match[2] ?? '';

  // Reject protocol-relative host overrides, backslashes, or encoded traversal (%2e/%2f/%5c/%252e)
  if (rawWildcard.startsWith('//') || hasSuspiciousPathEncoding(rawWildcard)) {
    return {
      error: 'Malformed or suspiciously encoded proxy path rejected',
      code: 'PATH_NOT_ALLOWED',
    };
  }

  const basePath = base.pathname === '/' ? '' : base.pathname.replace(/\/+$/, '');
  const hadTrailingSlash = rawWildcard.length > 1 && rawWildcard.endsWith('/');

  let normalizedWildcard = '';
  if (rawWildcard && rawWildcard !== '/') {
    const cleanWildcard = normalizePath(rawWildcard);
    normalizedWildcard = cleanWildcard === '/' ? '' : cleanWildcard;
  } else if (rawWildcard === '/' && !basePath) {
    normalizedWildcard = '/';
  }

  let combinedPath = `${basePath}${normalizedWildcard}` || '/';
  if (hadTrailingSlash && !combinedPath.endsWith('/') && !rawWildcard.includes('..')) {
    combinedPath = `${combinedPath}/`;
  }

  // Ensure combined path remains strictly rooted under basePath when basePath is set
  const normalizedCombined = path.posix.normalize(combinedPath);
  if (
    basePath &&
    normalizedCombined !== basePath &&
    !normalizedCombined.startsWith(`${basePath}/`)
  ) {
    return {
      error: 'Path traversal outside route upstreamBaseUrl is forbidden',
      code: 'PATH_NOT_ALLOWED',
    };
  }

  const target = new URL(base.origin);
  target.pathname = combinedPath;

  if (base.search) {
    const merged = new URLSearchParams(base.search);
    for (const [k, v] of reqUrl.searchParams.entries()) {
      merged.append(k, v);
    }
    const qs = merged.toString();
    target.search = qs ? `?${qs}` : '';
  } else {
    target.search = reqUrl.search;
  }

  if (target.origin !== base.origin || target.username !== '' || target.password !== '') {
    return {
      error: 'Resolved proxy target violated route origin boundary',
      code: 'INVALID_PROXY_PATH',
    };
  }

  return { url: target };
}

/**
 * Read up to `maxBytes` from a Web ReadableStream.
 * If the stream finishes within `maxBytes`, returns `{ overflowed: false, bytes }`.
 * If it exceeds `maxBytes`, stops buffering immediately and returns a seamless combined
 * `ReadableStream<Uint8Array>` (`prefix + rest`) so callers can switch to streaming scrubbing!
 */
async function readStreamBoundedOrFallback(
  body: ReadableStream<Uint8Array>,
  maxBytes: number,
): Promise<
  | { overflowed: false; bytes: Uint8Array }
  | { overflowed: true; stream: ReadableStream<Uint8Array> }
> {
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      reader.releaseLock();
      const combined = new Uint8Array(total);
      let offset = 0;
      for (const c of chunks) {
        combined.set(c, offset);
        offset += c.byteLength;
      }
      return { overflowed: false, bytes: combined };
    }
    if (!value || value.byteLength === 0) continue;

    chunks.push(value);
    total += value.byteLength;

    if (total > maxBytes) {
      let prefixIdx = 0;
      const stream = new ReadableStream<Uint8Array>({
        async pull(controller) {
          if (prefixIdx < chunks.length) {
            controller.enqueue(chunks[prefixIdx++]);
            return;
          }
          try {
            const next = await reader.read();
            if (next.done) {
              reader.releaseLock();
              controller.close();
              return;
            }
            if (next.value) {
              controller.enqueue(next.value);
            }
          } catch (err) {
            reader.releaseLock();
            controller.error(err);
          }
        },
        async cancel(reason) {
          try {
            await reader.cancel(reason);
          } catch {
            // Ignore cancel errors
          } finally {
            try {
              reader.releaseLock();
            } catch {
              // Ignore
            }
          }
        },
      });
      return { overflowed: true, stream };
    }
  }
}

export function createProxyEngineRouter(options: ProxyEngineOptions): Hono {
  const {
    store,
    rateLimiter,
    oauthManager,
    webhookDispatcher,
    liveEvents,
    trustProxy,
    trustedProxyHops = 1,
    lookupFn,
  } = options;
  const customFetchImpl = options.fetchImpl;
  const upstreamTimeoutMs = options.upstreamTimeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;

  const publishProxyHit = (
    auditEntry: AuditLogEntry,
    organizationId: string | null,
    projectId: string | null,
  ) => {
    liveEvents.publish({
      type: 'proxy.hit',
      timestamp: auditEntry.timestamp,
      organizationId,
      projectId,
      auditEntry,
      summary: {
        decision: auditEntry.decision,
        statusCode: auditEntry.statusCode,
        targetHost: auditEntry.targetHost,
        targetPath: auditEntry.targetPath,
        actorLabel: auditEntry.actorLabel,
        redactionsCount: auditEntry.redactionsCount,
        tokensUsed: auditEntry.tokensUsed,
      },
    });
  };

  const router = new Hono();

  // =========================================================================
  // Data Plane Introspection: GET /v1/agent/whoami
  // =========================================================================
  router.get('/v1/agent/whoami', (c) => {
    const requestId = randomUUID();
    const startedAt = Date.now();
    const sourceIp = extractClientIp(c, trustProxy, trustedProxyHops);

    // Bidirectional Control-Plane / Data-Plane Split: reject kvo_ operator tokens immediately!
    const opTokenOnDataPlane = detectOperatorTokenOnDataPlane(c.req.raw.headers, c.req.url);
    if (opTokenOnDataPlane) {
      const auditEntry = store.appendAuditLog({
        actorType: 'human',
        actorId: 'operator-token',
        actorLabel: opTokenOnDataPlane.token.slice(0, 12),
        action: 'proxy.operator_token_rejected',
        resourceType: 'proxy',
        method: 'GET',
        targetPath: '/v1/agent/whoami',
        statusCode: 403,
        decision: 'deny',
        reason: `Control-plane operator token (${opTokenOnDataPlane.headerName}) is forbidden on Data Plane endpoints`,
        durationMs: Date.now() - startedAt,
        requestId,
        sourceIp,
      });
      publishProxyHit(auditEntry, null, null);
      return buildProblemResponse({
        status: 403,
        code: 'OPERATOR_TOKEN_FORBIDDEN_ON_DATA_PLANE',
        title: 'Operator Token Forbidden on Data Plane',
        detail:
          'Control Plane operator tokens (kvo_...) cannot be used on Data Plane proxy endpoints; mint a scoped Agent Grant token (kvp_...) instead',
        requestId,
        decision: 'deny',
      });
    }

    const extracted = extractDataPlaneToken(c.req.raw.headers);

    if (!extracted) {
      return buildProblemResponse({
        status: 401,
        code: 'MISSING_TOKEN',
        title: 'Missing Agent Token',
        detail: 'Provide a valid kvp_... token in X-Keyveil-Token or Authorization',
        requestId,
        decision: 'deny',
      });
    }

    const resolved = store.findGrantByToken(extracted.token);
    if (!resolved) {
      if (extracted.isHoneyPrefix) {
        const auditEntry = store.appendAuditLog({
          actorType: 'agent',
          actorId: 'unknown-honey-token',
          actorLabel: 'honey-token',
          action: 'proxy.whoami',
          resourceType: 'grant',
          method: 'GET',
          targetPath: '/v1/agent/whoami',
          statusCode: 403,
          decision: 'honey_token',
          reason: 'Honey token used on /v1/agent/whoami',
          durationMs: Date.now() - startedAt,
          requestId,
          sourceIp,
        });
        publishProxyHit(auditEntry, null, null);
        webhookDispatcher.dispatchEvent('security.honey_token', {
          surface: 'whoami',
          requestId,
          sourceIp,
        });
        return buildProblemResponse({
          status: 403,
          code: 'HONEY_TOKEN_TRIGGERED',
          title: 'Honey Token Triggered',
          detail: 'Honey token access detected and blocked',
          requestId,
          decision: 'honey_token',
        });
      }

      const auditEntry = store.appendAuditLog({
        actorType: 'agent',
        actorId: 'unknown',
        actorLabel: 'unknown-token',
        action: 'proxy.whoami',
        resourceType: 'grant',
        method: 'GET',
        targetPath: '/v1/agent/whoami',
        statusCode: 401,
        decision: 'deny',
        reason: 'Invalid agent token',
        durationMs: Date.now() - startedAt,
        requestId,
        sourceIp,
      });
      publishProxyHit(auditEntry, null, null);
      return buildProblemResponse({
        status: 401,
        code: 'INVALID_TOKEN',
        title: 'Invalid Agent Token',
        detail: 'The supplied proxy token is invalid',
        requestId,
        decision: 'deny',
      });
    }

    const { grant, agent, route, secret } = resolved;
    const system = store.getSystemState();

    // Honey token detection
    if (grant.isHoneyToken || secret.isHoneyToken) {
      const auditEntry = store.appendAuditLog({
        actorType: 'agent',
        actorId: agent.id,
        actorLabel: agent.name,
        action: 'proxy.whoami',
        resourceType: 'grant',
        resourceId: grant.id,
        method: 'GET',
        targetPath: '/v1/agent/whoami',
        statusCode: 403,
        decision: 'honey_token',
        reason: 'Honey token access detected and blocked',
        durationMs: Date.now() - startedAt,
        requestId,
        sourceIp,
      });
      publishProxyHit(auditEntry, store.getProjectOrganizationId(secret.projectId), secret.projectId);
      webhookDispatcher.dispatchEvent('security.honey_token', {
        surface: 'whoami',
        requestId,
        agentId: agent.id,
        agentName: agent.name,
        grantId: grant.id,
        secretId: secret.id,
        sourceIp,
      });
      return buildProblemResponse({
        status: 403,
        code: 'HONEY_TOKEN_TRIGGERED',
        title: 'Honey Token Triggered',
        detail: 'Honey token access detected and blocked',
        requestId,
        decision: 'honey_token',
      });
    }

    if (system.globalKillSwitch) {
      return buildProblemResponse({
        status: 503,
        code: 'GLOBAL_KILL_SWITCH',
        title: 'Global Kill Switch Active',
        detail: 'Global emergency kill switch is active; all proxy traffic is suspended',
        requestId,
        decision: 'deny',
      });
    }

    if (agent.killSwitch || !agent.enabled) {
      return buildProblemResponse({
        status: 403,
        code: agent.killSwitch ? 'AGENT_KILL_SWITCH' : 'AGENT_DISABLED',
        title: 'Agent Blocked',
        detail: agent.killSwitch
          ? `Agent "${agent.name}" kill switch is active`
          : `Agent "${agent.name}" is disabled`,
        requestId,
        decision: 'deny',
      });
    }

    if (grant.revokedAt !== null || !grant.enabled) {
      return buildProblemResponse({
        status: 403,
        code: grant.revokedAt !== null ? 'GRANT_REVOKED' : 'GRANT_DISABLED',
        title: 'Grant Revoked or Disabled',
        detail: 'Agent grant is no longer active',
        requestId,
        decision: 'deny',
      });
    }

    if (grant.expiresAt && new Date(grant.expiresAt).getTime() <= Date.now()) {
      return buildProblemResponse({
        status: 403,
        code: 'GRANT_EXPIRED',
        title: 'Grant Expired',
        detail: 'Agent grant has expired',
        requestId,
        decision: 'deny',
      });
    }

    if (agent.trustedCidrs.length > 0 && (!sourceIp || !matchCidr(sourceIp, agent.trustedCidrs))) {
      return buildProblemResponse({
        status: 403,
        code: 'IP_NOT_TRUSTED',
        title: 'IP Not Trusted',
        detail: `Source IP "${sourceIp ?? 'unknown'}" is not in agent trusted CIDR allowlist`,
        requestId,
        decision: 'deny',
      });
    }

    // Accurately intersect secret ∩ route hosts and route ∩ grant methods/paths
    const effectiveAllowedHosts = intersectHosts(secret.allowedHosts, route?.allowedHosts);
    const effectiveAllowedMethods = route
      ? intersectMethods(route.allowedMethods, grant.allowedMethods)
      : (grant.allowedMethods ?? ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
    const effectiveAllowedPathGlobs = route
      ? intersectPathGlobs(route.allowedPathGlobs, grant.allowedPathGlobs)
      : (grant.allowedPathGlobs ?? ['/**']);
    const effectiveAllowedLocations = intersectAllowedLocations(
      secret.allowedLocations,
      route?.allowedLocations,
    );

    return new Response(
      JSON.stringify({
        agentId: agent.id,
        agentName: agent.name,
        grantId: grant.id,
        routeId: route?.id ?? null,
        routeSlug: route?.slug ?? null,
        secretId: secret.id,
        secretName: secret.name,
        secretAlias: secret.alias,
        allowedHosts: effectiveAllowedHosts,
        allowedMethods: effectiveAllowedMethods,
        allowedPathGlobs: effectiveAllowedPathGlobs,
        allowedLocations: effectiveAllowedLocations,
        maxUses: grant.maxUses,
        useCount: grant.useCount,
        expiresAt: grant.expiresAt,
        requireApproval: Boolean(grant.requireApproval || route?.requireApproval),
        rateLimitRpm: grant.rateLimitRpm ?? agent.rateLimitRpm,
      }),
      {
        status: 200,
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
          [KEYVEIL_HEADERS.REQUEST_ID]: requestId,
          [KEYVEIL_HEADERS.DECISION]: 'allow',
          [KEYVEIL_HEADERS.REDACTIONS]: '0',
        },
      },
    );
  });

  // =========================================================================
  // Shared Hardened Proxy Pipeline for Mode A (/r/:routeSlug/*) & Mode B (/v1/proxy)
  // =========================================================================
  async function handleProxyRequest(
    c: Context,
    mode: 'reverse_proxy' | 'explicit_gateway',
    routeSlug?: string,
  ): Promise<Response> {
    const requestId = randomUUID();
    const startedAt = Date.now();
    const sourceIp = extractClientIp(c, trustProxy, trustedProxyHops);
    const system = store.getSystemState();
    const actionName =
      mode === 'reverse_proxy' ? 'proxy.reverse_request' : 'proxy.explicit_request';

    // -----------------------------------------------------------------------
    // Step 1: Enforce maximum request body size BEFORE any further work
    // -----------------------------------------------------------------------
    let rawRequestBody: Uint8Array | null;
    try {
      rawRequestBody = await readRequestBodyLimited(c.req.raw, system.maxBodyBytes);
    } catch (err) {
      if (err instanceof BodyTooLargeError) {
        const auditEntry = store.appendAuditLog({
          actorType: 'agent',
          actorId: 'unknown',
          actorLabel: 'proxy-caller',
          action: actionName,
          resourceType: 'proxy',
          method: c.req.method,
          targetPath: c.req.path,
          statusCode: 413,
          decision: 'deny',
          reason: err.message,
          durationMs: Date.now() - startedAt,
          requestId,
          sourceIp,
        });
        publishProxyHit(auditEntry, null, null);
        return buildProblemResponse({
          status: 413,
          code: 'PAYLOAD_TOO_LARGE',
          title: 'Request Body Too Large',
          detail: err.message,
          requestId,
          decision: 'deny',
        });
      }
      throw err;
    }

    // -----------------------------------------------------------------------
    // Step 1b: Bidirectional Split — IMMEDIATELY reject kvo_ operator tokens!
    // -----------------------------------------------------------------------
    const opTokenOnDataPlane = detectOperatorTokenOnDataPlane(c.req.raw.headers, c.req.url);
    if (opTokenOnDataPlane) {
      const auditEntry = store.appendAuditLog({
        actorType: 'human',
        actorId: 'operator-token',
        actorLabel: opTokenOnDataPlane.token.slice(0, 12),
        action: 'proxy.operator_token_rejected',
        resourceType: 'proxy',
        method: c.req.method,
        targetPath: c.req.path,
        statusCode: 403,
        decision: 'deny',
        reason: `Control-plane operator token (${opTokenOnDataPlane.headerName}) is forbidden on Data Plane endpoints`,
        durationMs: Date.now() - startedAt,
        requestId,
        sourceIp,
      });
      publishProxyHit(auditEntry, null, null);
      return buildProblemResponse({
        status: 403,
        code: 'OPERATOR_TOKEN_FORBIDDEN_ON_DATA_PLANE',
        title: 'Operator Token Forbidden on Data Plane',
        detail:
          'Control Plane operator tokens (kvo_...) cannot be used on Data Plane proxy endpoints; mint a scoped Agent Grant token (kvp_...) instead',
        requestId,
        decision: 'deny',
      });
    }

    // -----------------------------------------------------------------------
    // Step 2: Extract & lookup caller proxy token (0ms instant revocation)
    // -----------------------------------------------------------------------
    const extractedToken = extractDataPlaneToken(c.req.raw.headers);
    if (!extractedToken) {
      const auditEntry = store.appendAuditLog({
        actorType: 'agent',
        actorId: 'anonymous',
        actorLabel: 'missing-token',
        action: actionName,
        resourceType: 'proxy',
        method: c.req.method,
        targetPath: c.req.path,
        statusCode: 401,
        decision: 'deny',
        reason: 'Missing agent proxy token (kvp_...)',
        durationMs: Date.now() - startedAt,
        requestId,
        sourceIp,
      });
      publishProxyHit(auditEntry, null, null);
      return buildProblemResponse({
        status: 401,
        code: 'MISSING_TOKEN',
        title: 'Missing Agent Token',
        detail:
          'Provide a valid kvp_... token via X-Keyveil-Token, Authorization (Bearer/token/raw), x-api-key, x-goog-api-key, or apikey',
        requestId,
        decision: 'deny',
      });
    }

    const resolved = store.findGrantByToken(extractedToken.token);
    if (!resolved) {
      if (extractedToken.isHoneyPrefix) {
        const auditEntry = store.appendAuditLog({
          actorType: 'agent',
          actorId: 'unknown-honey-token',
          actorLabel: 'honey-token',
          action: actionName,
          resourceType: 'grant',
          method: c.req.method,
          targetPath: c.req.path,
          statusCode: 403,
          decision: 'honey_token',
          reason: 'Honey token prefix detected and blocked',
          durationMs: Date.now() - startedAt,
          requestId,
          sourceIp,
        });
        publishProxyHit(auditEntry, null, null);
        webhookDispatcher.dispatchEvent('security.honey_token', {
          surface: mode,
          requestId,
          path: c.req.path,
          method: c.req.method,
          sourceIp,
        });
        return buildProblemResponse({
          status: 403,
          code: 'HONEY_TOKEN_TRIGGERED',
          title: 'Honey Token Triggered',
          detail: 'Honey token access detected and blocked',
          requestId,
          decision: 'honey_token',
        });
      }

      const auditEntry = store.appendAuditLog({
        actorType: 'agent',
        actorId: 'unknown',
        actorLabel: 'invalid-token',
        action: actionName,
        resourceType: 'grant',
        method: c.req.method,
        targetPath: c.req.path,
        statusCode: 401,
        decision: 'deny',
        reason: 'Invalid or unknown agent proxy token',
        durationMs: Date.now() - startedAt,
        requestId,
        sourceIp,
      });
      publishProxyHit(auditEntry, null, null);
      return buildProblemResponse({
        status: 401,
        code: 'INVALID_TOKEN',
        title: 'Invalid Agent Token',
        detail: 'The supplied proxy token is invalid',
        requestId,
        decision: 'deny',
      });
    }

    const { grant, agent, secret } = resolved;
    const secretOrgId = store.getProjectOrganizationId(secret.projectId);

    const auditAgent = (input: {
      statusCode: number;
      decision: AuditDecision;
      reason?: string | null;
      method?: string;
      targetHost?: string | null;
      targetPath?: string | null;
      redactionsCount?: number;
      tokensUsed?: number | null;
      resourceType?: string;
      resourceId?: string | null;
    }): AuditLogEntry => {
      const auditEntry = store.appendAuditLog({
        actorType: 'agent',
        actorId: agent.id,
        actorLabel: agent.name,
        action: actionName,
        resourceType: input.resourceType ?? (mode === 'reverse_proxy' ? 'route' : 'secret'),
        resourceId: input.resourceId ?? grant.id,
        method: input.method ?? c.req.method,
        targetHost: input.targetHost ?? null,
        targetPath: input.targetPath ?? c.req.path,
        statusCode: input.statusCode,
        decision: input.decision,
        reason: input.reason ?? null,
        durationMs: Date.now() - startedAt,
        requestId,
        redactionsCount: input.redactionsCount ?? 0,
        tokensUsed: input.tokensUsed ?? null,
        sourceIp,
      });
      publishProxyHit(auditEntry, secretOrgId, secret.projectId);
      return auditEntry;
    };

    // -----------------------------------------------------------------------
    // Step 3: Honey Token Trap (checked BEFORE route resolution & decryption)
    // -----------------------------------------------------------------------
    if (grant.isHoneyToken || secret.isHoneyToken) {
      auditAgent({
        statusCode: 403,
        decision: 'honey_token',
        reason: 'Honey token access detected and blocked',
        resourceType: 'grant',
        resourceId: grant.id,
      });
      webhookDispatcher.dispatchEvent('security.honey_token', {
        surface: mode,
        requestId,
        agentId: agent.id,
        agentName: agent.name,
        grantId: grant.id,
        secretId: secret.id,
        secretAlias: secret.alias,
        path: c.req.path,
        method: c.req.method,
        sourceIp,
      });
      return buildProblemResponse({
        status: 403,
        code: 'HONEY_TOKEN_TRIGGERED',
        title: 'Honey Token Triggered',
        detail: 'Honey token access detected and blocked',
        requestId,
        decision: 'honey_token',
      });
    }

    // -----------------------------------------------------------------------
    // Resolve Target URL, Method, and Effective Route per Mode A / Mode B
    // -----------------------------------------------------------------------
    let effectiveRoute: ProxyRoute | null = null;
    let targetUrl: URL;
    let upstreamMethod = c.req.method.toUpperCase();

    if (mode === 'reverse_proxy') {
      const slug = routeSlug?.trim() ?? '';
      const route = store.getRouteBySlug(slug);
      if (!route) {
        auditAgent({
          statusCode: 404,
          decision: 'deny',
          reason: `Proxy route "${slug}" not found`,
          resourceType: 'route',
        });
        return buildProblemResponse({
          status: 404,
          code: 'ROUTE_NOT_FOUND',
          title: 'Proxy Route Not Found',
          detail: `No Keyveil proxy route found with slug "${slug}"`,
          requestId,
          decision: 'deny',
        });
      }

      const authorizedForRoute =
        grant.routeId !== null
          ? grant.routeId === route.id
          : grant.secretId === route.secretId;

      if (!authorizedForRoute) {
        auditAgent({
          statusCode: 403,
          decision: 'deny',
          reason: `Grant is not authorized for route "${route.slug}"`,
          resourceType: 'route',
          resourceId: route.id,
        });
        return buildProblemResponse({
          status: 403,
          code: 'ROUTE_NOT_AUTHORIZED',
          title: 'Route Not Authorized',
          detail: `This agent grant is not authorized to call route "${route.slug}"`,
          requestId,
          decision: 'deny',
        });
      }

      const reqUrl = new URL(c.req.url);
      const built = buildReverseProxyTargetUrl(route.upstreamBaseUrl, reqUrl);
      if ('error' in built) {
        auditAgent({
          statusCode: 403,
          decision: 'deny',
          reason: built.error,
          resourceType: 'route',
          resourceId: route.id,
        });
        return buildProblemResponse({
          status: 403,
          code: built.code,
          title: 'Invalid Reverse Proxy Path',
          detail: built.error,
          requestId,
          decision: 'deny',
        });
      }

      effectiveRoute = route;
      targetUrl = built.url;
    } else {
      // Mode B: Hardened Explicit Gateway (/v1/proxy)
      const rawTargetUrl = c.req.header(KEYVEIL_HEADERS.TARGET_URL)?.trim();
      if (!rawTargetUrl) {
        auditAgent({
          statusCode: 400,
          decision: 'deny',
          reason: 'Missing required X-Target-Url header',
        });
        return buildProblemResponse({
          status: 400,
          code: 'MISSING_TARGET_URL',
          title: 'Missing Target URL',
          detail: 'Explicit gateway requests require an X-Target-Url header',
          requestId,
          decision: 'deny',
        });
      }

      try {
        targetUrl = new URL(rawTargetUrl);
      } catch {
        auditAgent({
          statusCode: 400,
          decision: 'deny',
          reason: `Invalid X-Target-Url "${rawTargetUrl}"`,
        });
        return buildProblemResponse({
          status: 400,
          code: 'INVALID_TARGET_URL',
          title: 'Invalid Target URL',
          detail: 'X-Target-Url must be a valid http:// or https:// URL',
          requestId,
          decision: 'deny',
        });
      }

      if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
        auditAgent({
          statusCode: 400,
          decision: 'deny',
          reason: `Unsupported protocol "${targetUrl.protocol}" in X-Target-Url`,
          targetHost: targetUrl.hostname,
          targetPath: targetUrl.pathname,
        });
        return buildProblemResponse({
          status: 400,
          code: 'UNSUPPORTED_PROTOCOL',
          title: 'Unsupported Target Protocol',
          detail: 'Only http:// and https:// URLs are permitted',
          requestId,
          decision: 'deny',
        });
      }

      if (targetUrl.username !== '' || targetUrl.password !== '') {
        auditAgent({
          statusCode: 400,
          decision: 'deny',
          reason: 'Embedded credentials in X-Target-Url are forbidden',
          targetHost: targetUrl.hostname,
          targetPath: targetUrl.pathname,
        });
        return buildProblemResponse({
          status: 400,
          code: 'EMBEDDED_URL_CREDENTIALS',
          title: 'Embedded URL Credentials Forbidden',
          detail: 'Embedded username/password credentials in X-Target-Url are forbidden',
          requestId,
          decision: 'deny',
        });
      }

      effectiveRoute = resolved.route;

      // Reject double/percent-encoded traversal & backslashes BEFORE canonicalizing & forwarding!
      const rawTargetPathname = extractRawPathnameFromUrlString(rawTargetUrl);
      if (
        hasSuspiciousPathEncoding(rawTargetPathname) ||
        hasSuspiciousPathEncoding(targetUrl.pathname)
      ) {
        auditAgent({
          statusCode: 403,
          decision: 'deny',
          reason: `Suspicious path encoding detected in X-Target-Url pathname "${rawTargetPathname}"`,
          targetHost: targetUrl.hostname,
          targetPath: rawTargetPathname,
        });
        return buildProblemResponse({
          status: 403,
          code: 'SUSPICIOUS_PATH_ENCODING',
          title: 'Suspicious Path Encoding Blocked',
          detail: 'Encoded dot/slash traversal sequences (%2e, %2f, %5c, %252e) are forbidden',
          requestId,
          decision: 'deny',
        });
      }

      // Overwrite targetUrl.pathname with canonicalized path so evaluated path === upstream path!
      const hadTrailingSlash =
        targetUrl.pathname.length > 1 &&
        targetUrl.pathname.endsWith('/') &&
        !rawTargetPathname.includes('..');
      const canonicalPath = normalizePath(targetUrl.pathname);
      targetUrl.pathname =
        hadTrailingSlash && !canonicalPath.endsWith('/') ? `${canonicalPath}/` : canonicalPath;

      const targetMethodHeader = c.req.header(KEYVEIL_HEADERS.TARGET_METHOD)?.trim();
      if (targetMethodHeader) {
        upstreamMethod = targetMethodHeader.toUpperCase();
      }
      if (!VALID_PROXY_METHODS.has(upstreamMethod)) {
        auditAgent({
          statusCode: 400,
          decision: 'deny',
          reason: `Unsupported HTTP method "${upstreamMethod}"`,
          method: upstreamMethod,
          targetHost: targetUrl.hostname,
          targetPath: targetUrl.pathname,
        });
        return buildProblemResponse({
          status: 400,
          code: 'INVALID_METHOD',
          title: 'Invalid HTTP Method',
          detail: `Unsupported HTTP method "${upstreamMethod}"`,
          requestId,
          decision: 'deny',
        });
      }
    }

    const resourceId = effectiveRoute?.id ?? secret.id;
    const resourceType = effectiveRoute ? 'route' : 'secret';

    // Bind HITL approval fingerprint to exact request body SHA-256 (defeats payload-swapping!)
    const bodySha256 =
      rawRequestBody && rawRequestBody.byteLength > 0
        ? createHash('sha256').update(rawRequestBody).digest('hex')
        : '';

    // -----------------------------------------------------------------------
    // Step 4: Full Pre-Decryption Policy Evaluation
    // -----------------------------------------------------------------------
    const validApproval = store.findValidApproval(
      agent.id,
      grant.id,
      upstreamMethod,
      targetUrl.toString(),
      bodySha256,
    );

    const policy = evaluateProxyPolicy({
      system,
      agent,
      grant,
      secret,
      route: effectiveRoute,
      method: upstreamMethod,
      targetHost: targetUrl.hostname,
      targetPath: targetUrl.pathname,
      sourceIp,
      hasValidApproval: Boolean(validApproval),
      rateLimiter,
    });

    if (policy.decision === 'deny' || policy.decision === 'honey_token') {
      auditAgent({
        statusCode: policy.statusCode,
        decision: policy.decision,
        reason: policy.reason,
        method: upstreamMethod,
        targetHost: targetUrl.hostname,
        targetPath: targetUrl.pathname,
        resourceType,
        resourceId,
      });

      if (policy.code === 'HOST_NOT_ALLOWED') {
        webhookDispatcher.dispatchEvent('security.exfil_blocked', {
          requestId,
          agentId: agent.id,
          agentName: agent.name,
          grantId: grant.id,
          secretId: secret.id,
          secretAlias: secret.alias,
          attemptedHost: targetUrl.hostname,
          attemptedPath: targetUrl.pathname,
          allowedHosts: effectiveRoute?.allowedHosts ?? secret.allowedHosts,
          sourceIp,
        });
      }

      return buildProblemResponse({
        status: policy.statusCode,
        code: policy.code,
        title: policy.code.replace(/_/g, ' '),
        detail: policy.reason,
        requestId,
        decision: policy.decision,
        retryAfterSeconds: policy.retryAfterSeconds,
      });
    }

    // -----------------------------------------------------------------------
    // Step 5: Post-DNS SSRF Protection + IP Pinning (BEFORE HITL & decryption)
    // -----------------------------------------------------------------------
    let resolvedIps: string[];
    try {
      const safeResult = await assertSafeUpstreamUrl(targetUrl.toString(), {
        allowPrivateUpstream: effectiveRoute?.allowPrivateUpstream ?? false,
        lookupFn,
      });
      resolvedIps = safeResult.resolvedIps;
    } catch (err) {
      const code = err instanceof SsrfError ? err.code : 'SSRF_BLOCKED';
      const detail = err instanceof Error ? err.message : 'Upstream URL blocked by SSRF guard';
      auditAgent({
        statusCode: 403,
        decision: 'deny',
        reason: detail,
        method: upstreamMethod,
        targetHost: targetUrl.hostname,
        targetPath: targetUrl.pathname,
        resourceType,
        resourceId,
      });
      webhookDispatcher.dispatchEvent('security.ssrf_blocked', {
        requestId,
        agentId: agent.id,
        agentName: agent.name,
        grantId: grant.id,
        secretId: secret.id,
        targetUrl: `${targetUrl.origin}${targetUrl.pathname}`,
        reason: detail,
        sourceIp,
      });
      return buildProblemResponse({
        status: 403,
        code,
        title: 'SSRF Blocked',
        detail,
        requestId,
        decision: 'deny',
      });
    }

    // -----------------------------------------------------------------------
    // Step 5b: Mode B Scheme Downgrade & Route Scheme/Port Pinning (BEFORE HITL & decryption)
    // -----------------------------------------------------------------------
    if (mode === 'explicit_gateway') {
      let routeBaseUrl: URL | null = null;
      if (effectiveRoute) {
        try {
          routeBaseUrl = new URL(effectiveRoute.upstreamBaseUrl);
        } catch {
          routeBaseUrl = null;
        }
      }

      if (routeBaseUrl) {
        if (targetUrl.protocol !== routeBaseUrl.protocol) {
          auditAgent({
            statusCode: 403,
            decision: 'deny',
            reason: `Target scheme "${targetUrl.protocol}" does not match route scheme "${routeBaseUrl.protocol}"`,
            method: upstreamMethod,
            targetHost: targetUrl.hostname,
            targetPath: targetUrl.pathname,
            resourceType: 'route',
            resourceId: effectiveRoute!.id,
          });
          return buildProblemResponse({
            status: 403,
            code: 'SCHEME_NOT_ALLOWED',
            title: 'Scheme Downgrade Blocked',
            detail: `Target URL must use "${routeBaseUrl.protocol}" as configured on route "${effectiveRoute!.slug}"`,
            requestId,
            decision: 'deny',
          });
        }
        if (effectivePort(targetUrl) !== effectivePort(routeBaseUrl)) {
          auditAgent({
            statusCode: 403,
            decision: 'deny',
            reason: `Target port "${effectivePort(targetUrl)}" does not match route port "${effectivePort(routeBaseUrl)}"`,
            method: upstreamMethod,
            targetHost: targetUrl.hostname,
            targetPath: targetUrl.pathname,
            resourceType: 'route',
            resourceId: effectiveRoute!.id,
          });
          return buildProblemResponse({
            status: 403,
            code: 'PORT_NOT_ALLOWED',
            title: 'Port Not Allowed',
            detail: `Target port "${effectivePort(targetUrl)}" is not permitted on route "${effectiveRoute!.slug}"`,
            requestId,
            decision: 'deny',
          });
        }
      }

      const httpExplicitlyAllowed =
        Boolean(effectiveRoute?.allowPrivateUpstream) ||
        routeBaseUrl?.protocol === 'http:';

      if (targetUrl.protocol !== 'https:' && !httpExplicitlyAllowed) {
        auditAgent({
          statusCode: 403,
          decision: 'deny',
          reason: `Plaintext HTTP target "${targetUrl.origin}" is forbidden; HTTPS is required`,
          method: upstreamMethod,
          targetHost: targetUrl.hostname,
          targetPath: targetUrl.pathname,
          resourceType,
          resourceId,
        });
        return buildProblemResponse({
          status: 403,
          code: 'INSECURE_SCHEME_BLOCKED',
          title: 'HTTPS Required',
          detail:
            'Explicit gateway requires https:// upstream targets unless bound to an http:// or private-upstream route',
          requestId,
          decision: 'deny',
        });
      }
    }

    // -----------------------------------------------------------------------
    // Step 6: HITL Approval Gate (create pending OR atomically consume 1-time)
    // -----------------------------------------------------------------------
    const requireApprovalResponse = () => {
      const justification = c.req.header(KEYVEIL_HEADERS.JUSTIFICATION)?.trim() || null;
      const approval = store.createOrGetPendingApproval({
        agentId: agent.id,
        grantId: grant.id,
        routeId: effectiveRoute?.id ?? null,
        secretId: secret.id,
        method: upstreamMethod,
        targetUrl: targetUrl.toString(),
        bodySha256,
        justification,
      });

      const auditEntry = auditAgent({
        statusCode: 403,
        decision: 'approval_required',
        reason: `Human approval required (approvalId=${approval.id})`,
        method: upstreamMethod,
        targetHost: targetUrl.hostname,
        targetPath: targetUrl.pathname,
        resourceType: 'approval',
        resourceId: approval.id,
      });

      liveEvents.publish({
        type: 'approval.changed',
        timestamp: auditEntry.timestamp,
        organizationId: secretOrgId,
        projectId: secret.projectId,
        auditEntry,
      });

      webhookDispatcher.dispatchEvent('approval.requested', {
        requestId,
        approvalId: approval.id,
        agentId: agent.id,
        agentName: agent.name,
        grantId: grant.id,
        routeSlug: effectiveRoute?.slug ?? null,
        secretAlias: secret.alias,
        method: upstreamMethod,
        targetUrl: `${targetUrl.origin}${targetUrl.pathname}`,
        justification,
      });

      return buildProblemResponse({
        status: 403,
        code: 'approval_required',
        title: 'Human Approval Required',
        detail: `Human-in-the-loop approval is required before executing ${upstreamMethod} ${targetUrl.origin}${targetUrl.pathname}`,
        requestId,
        decision: 'approval_required',
        approvalId: approval.id,
      });
    };

    if (policy.decision === 'approval_required') {
      return requireApprovalResponse();
    }

    if (validApproval && validApproval.grantDurationMinutes === null) {
      const consumed = store.consumeOneTimeApproval(validApproval.id);
      if (!consumed) {
        return requireApprovalResponse();
      }
    }

    // -----------------------------------------------------------------------
    // Step 7: Atomically record grant use & enforce maxUses
    // -----------------------------------------------------------------------
    const useResult = store.consumeGrantUse(grant.id);
    if (!useResult.allowed) {
      auditAgent({
        statusCode: 403,
        decision: 'deny',
        reason: 'Agent grant has been revoked or exhausted its maximum allowed uses',
        method: upstreamMethod,
        targetHost: targetUrl.hostname,
        targetPath: targetUrl.pathname,
        resourceType,
        resourceId,
      });
      return buildProblemResponse({
        status: 403,
        code: 'GRANT_MAX_USES_EXCEEDED',
        title: 'Grant Uses Exhausted',
        detail: 'Agent grant has exhausted its maximum allowed uses or was revoked',
        requestId,
        decision: 'deny',
      });
    }

    // -----------------------------------------------------------------------
    // Step 8: ONLY NOW decrypt the secret from SQLite!
    // -----------------------------------------------------------------------
    let payload: SecretPayload;
    try {
      payload = store.decryptSecretForProxy(secret.id).payload;
    } catch (err) {
      const detail = err instanceof Error ? err.message : 'Failed to decrypt bound secret';
      auditAgent({
        statusCode: 500,
        decision: 'error',
        reason: detail,
        method: upstreamMethod,
        targetHost: targetUrl.hostname,
        targetPath: targetUrl.pathname,
        resourceType,
        resourceId,
      });
      return buildProblemResponse({
        status: 500,
        code: 'SECRET_DECRYPT_ERROR',
        title: 'Vault Decryption Error',
        detail: 'Unable to prepare credential for upstream request',
        requestId,
        decision: 'error',
      });
    }

    // Build initial scrub variants immediately so any downstream error message is scrubbed!
    let secretValues = extractSecretValues(payload);
    let scrubVariants = buildScrubVariants(secretValues);

    // -----------------------------------------------------------------------
    // Step 9: OAuth2 Auto-Refresh (per-secret stampede lock + error scrubbing)
    // -----------------------------------------------------------------------
    if (payload.type === 'oauth2') {
      try {
        payload = await oauthManager.ensureFreshToken(secret.id, payload, {
          allowPrivateUpstream: effectiveRoute?.allowPrivateUpstream ?? false,
        });
        // Merge refreshed secret values into scrub variants so BOTH old & new tokens are scrubbed
        secretValues = Array.from(new Set([...secretValues, ...extractSecretValues(payload)]));
        scrubVariants = buildScrubVariants(secretValues);
      } catch (err) {
        const rawDetail = err instanceof Error ? err.message : 'OAuth2 token refresh failed';
        const safeDetail = scrubString(rawDetail, scrubVariants).text;
        store.updateSecretHealth(secret.id, 'degraded', safeDetail);
        liveEvents.publish({
          type: 'secret.changed',
          timestamp: new Date().toISOString(),
          organizationId: secretOrgId,
          projectId: secret.projectId,
        });
        webhookDispatcher.dispatchEvent('secret.degraded', {
          requestId,
          secretId: secret.id,
          secretAlias: secret.alias,
          reason: safeDetail,
        });
        auditAgent({
          statusCode: 502,
          decision: 'error',
          reason: safeDetail,
          method: upstreamMethod,
          targetHost: targetUrl.hostname,
          targetPath: targetUrl.pathname,
          resourceType,
          resourceId,
        });
        return buildProblemResponse({
          status: 502,
          code: 'OAUTH2_REFRESH_FAILED',
          title: 'OAuth2 Token Refresh Failed',
          detail: safeDetail,
          requestId,
          decision: 'error',
        });
      }
    }

    // -----------------------------------------------------------------------
    // Step 10: Header Hygiene, {{vault:...}} Substitution & Credential Injection
    // -----------------------------------------------------------------------
    const stripSet = new Set<string>(
      (effectiveRoute?.stripRequestHeaders ?? []).map((h) => h.toLowerCase()),
    );
    stripSet.add(extractedToken.headerName.toLowerCase());

    const upstreamHeaders = new Headers();
    c.req.raw.headers.forEach((value, name) => {
      const lower = name.toLowerCase();
      if (
        isReservedHeaderName(lower) ||
        stripSet.has(lower) ||
        headerCarriesKeyveilToken(lower, value)
      ) {
        return;
      }
      upstreamHeaders.append(name, value);
    });

    // Always request uncompressed responses so secrets cannot be smuggled in compressed encodings
    upstreamHeaders.set('accept-encoding', 'identity');

    // Apply route-configured injected static headers
    if (effectiveRoute?.injectHeaders) {
      for (const [k, v] of Object.entries(effectiveRoute.injectHeaders)) {
        if (!isReservedHeaderName(k)) {
          upstreamHeaders.set(k, v);
        }
      }
    }

    const effectiveAllowedLocations = intersectAllowedLocations(
      secret.allowedLocations,
      effectiveRoute?.allowedLocations,
    );

    let upstreamBodyBytes: Uint8Array | null = rawRequestBody;
    const reqContentType = (upstreamHeaders.get('content-type') ?? '').toLowerCase();
    const bodyTextForCheck =
      upstreamBodyBytes &&
      (reqContentType.includes('json') ||
        reqContentType.startsWith('text/') ||
        reqContentType.includes('form-urlencoded') ||
        reqContentType === '')
        ? new TextDecoder('utf-8').decode(upstreamBodyBytes)
        : null;

    // Detect any {{vault:...}} placeholders across headers, query params, or text/JSON body
    let hasVaultRefCandidate = false;
    upstreamHeaders.forEach((v) => {
      if (v.includes('{{vault:')) hasVaultRefCandidate = true;
    });
    if (
      !hasVaultRefCandidate &&
      (targetUrl.search.includes('{{vault:') || /%7b%7bvault/i.test(targetUrl.search))
    ) {
      hasVaultRefCandidate = true;
    }
    if (!hasVaultRefCandidate && bodyTextForCheck && bodyTextForCheck.includes('{{vault:')) {
      hasVaultRefCandidate = true;
    }

    const passthroughRefs: PassthroughRefDiagnostic[] = [];
    let boundSecretSubstituted = false;

    if (hasVaultRefCandidate) {
      // Only populate the granted bound secret; all other refs normalize to `no-grant`
      // so attackers cannot enumerate whether ungranted secret aliases exist in the vault!
      const resolverMap = new Map<string, VaultRefResolverEntry>();
      resolverMap.set(secret.alias, {
        alias: secret.alias,
        granted: true,
        allowedLocations: effectiveAllowedLocations,
        value: primaryVaultRefValue(payload),
      });

      const normalizeDiagnostics = (diags: PassthroughRefDiagnostic[]): PassthroughRefDiagnostic[] =>
        diags.map((d) => (d.reason === 'unknown-ref' ? { ...d, reason: 'no-grant' } : d));

      // 10a. Substitute in headers
      const headerEntries: Array<[string, string]> = [];
      upstreamHeaders.forEach((v, k) => {
        headerEntries.push([k, v]);
      });
      for (const [k, v] of headerEntries) {
        if (!v.includes('{{vault:')) continue;
        const res = substituteVaultRefs({
          input: v,
          location: { kind: 'header', name: k },
          secrets: resolverMap,
        });
        if (res.substitutedAliases.includes(secret.alias)) {
          boundSecretSubstituted = true;
        }
        passthroughRefs.push(...normalizeDiagnostics(res.passthroughRefs));
        upstreamHeaders.set(k, res.output);
      }

      // 10b. Substitute in query params (case-insensitive %7b%7bvault check)
      if (targetUrl.search.includes('{{vault:') || /%7b%7bvault/i.test(targetUrl.search)) {
        const updatedParams = new URLSearchParams();
        for (const [k, v] of targetUrl.searchParams.entries()) {
          if (v.includes('{{vault:')) {
            const res = substituteVaultRefs({
              input: v,
              location: { kind: 'query', name: k },
              secrets: resolverMap,
            });
            if (res.substitutedAliases.includes(secret.alias)) {
              boundSecretSubstituted = true;
            }
            passthroughRefs.push(...normalizeDiagnostics(res.passthroughRefs));
            updatedParams.append(k, res.output);
          } else {
            updatedParams.append(k, v);
          }
        }
        const qs = updatedParams.toString();
        targetUrl.search = qs ? `?${qs}` : '';
      }

      // 10c. Substitute in JSON / text body
      if (bodyTextForCheck && bodyTextForCheck.includes('{{vault:')) {
        if (reqContentType.includes('json')) {
          try {
            const parsedBody = JSON.parse(bodyTextForCheck) as unknown;
            const res = substituteVaultRefsInJson(parsedBody, resolverMap);
            if (res.substitutedAliases.includes(secret.alias)) {
              boundSecretSubstituted = true;
            }
            passthroughRefs.push(...normalizeDiagnostics(res.passthroughRefs));
            if (res.substitutedCount > 0) {
              upstreamBodyBytes = new TextEncoder().encode(JSON.stringify(res.value));
            }
          } catch {
            const res = substituteVaultRefs({
              input: bodyTextForCheck,
              location: { kind: 'body' },
              secrets: resolverMap,
            });
            if (res.substitutedAliases.includes(secret.alias)) {
              boundSecretSubstituted = true;
            }
            passthroughRefs.push(...normalizeDiagnostics(res.passthroughRefs));
            if (res.substitutedCount > 0) {
              upstreamBodyBytes = new TextEncoder().encode(res.output);
            }
          }
        } else {
          const res = substituteVaultRefs({
            input: bodyTextForCheck,
            location: { kind: 'body' },
            secrets: resolverMap,
          });
          if (res.substitutedAliases.includes(secret.alias)) {
            boundSecretSubstituted = true;
          }
          passthroughRefs.push(...normalizeDiagnostics(res.passthroughRefs));
          if (res.substitutedCount > 0) {
            upstreamBodyBytes = new TextEncoder().encode(res.output);
          }
        }
      }
    }

    // Automatic credential injection per payload.type (unless bound secret was already injected via {{vault:...}})
    if (!boundSecretSubstituted) {
      const rejectLocation = (locationDesc: string) => {
        auditAgent({
          statusCode: 403,
          decision: 'deny',
          reason: `Credential injection into ${locationDesc} is disallowed by allowedLocations policy`,
          method: upstreamMethod,
          targetHost: targetUrl.hostname,
          targetPath: targetUrl.pathname,
          resourceType,
          resourceId,
        });
        return buildProblemResponse({
          status: 403,
          code: 'LOCATION_NOT_ALLOWED',
          title: 'Credential Location Disallowed',
          detail: `Injecting secret "${secret.alias}" into ${locationDesc} is blocked by allowedLocations policy`,
          requestId,
          decision: 'deny',
        });
      };

      switch (payload.type) {
        case 'bearer': {
          if (
            !isLocationAllowed({ kind: 'header', name: 'authorization' }, effectiveAllowedLocations)
          ) {
            return rejectLocation('header:authorization');
          }
          upstreamHeaders.set('authorization', `Bearer ${payload.token}`);
          break;
        }
        case 'oauth2': {
          if (
            !isLocationAllowed({ kind: 'header', name: 'authorization' }, effectiveAllowedLocations)
          ) {
            return rejectLocation('header:authorization');
          }
          upstreamHeaders.set('authorization', `Bearer ${payload.accessToken}`);
          break;
        }
        case 'basic': {
          if (
            !isLocationAllowed({ kind: 'header', name: 'authorization' }, effectiveAllowedLocations)
          ) {
            return rejectLocation('header:authorization');
          }
          const encoded = Buffer.from(`${payload.username}:${payload.password}`, 'utf8').toString(
            'base64',
          );
          upstreamHeaders.set('authorization', `Basic ${encoded}`);
          break;
        }
        case 'custom_header': {
          for (const h of payload.headers) {
            if (!h.name || isReservedHeaderName(h.name)) {
              return rejectLocation(`reserved header:${h.name}`);
            }
            if (!isLocationAllowed({ kind: 'header', name: h.name }, effectiveAllowedLocations)) {
              return rejectLocation(`header:${h.name.toLowerCase()}`);
            }
            upstreamHeaders.set(h.name, h.value);
          }
          break;
        }
        case 'query_param': {
          for (const p of payload.params) {
            if (!p.name) continue;
            if (!isLocationAllowed({ kind: 'query', name: p.name }, effectiveAllowedLocations)) {
              return rejectLocation(`query:${p.name}`);
            }
            targetUrl.searchParams.set(p.name, p.value);
          }
          break;
        }
        case 'cookie': {
          if (!isLocationAllowed({ kind: 'header', name: 'cookie' }, effectiveAllowedLocations)) {
            return rejectLocation('header:cookie');
          }
          const mergedCookie = mergeCookies(upstreamHeaders.get('cookie'), payload.cookies);
          if (mergedCookie) {
            upstreamHeaders.set('cookie', mergedCookie);
          }
          break;
        }
        case 'body_json': {
          if (effectiveAllowedLocations.allowBody !== true) {
            return rejectLocation('body');
          }
          const entries = Object.entries(payload.fields);
          for (const [fieldKey] of entries) {
            if (
              !isLocationAllowed(
                { kind: 'body', fieldPath: fieldKey },
                effectiveAllowedLocations,
              )
            ) {
              return rejectLocation(`body:${fieldKey}`);
            }
          }

          let jsonObj: Record<string, unknown> = {};
          if (upstreamBodyBytes && upstreamBodyBytes.byteLength > 0) {
            try {
              const decoded = new TextDecoder('utf-8').decode(upstreamBodyBytes);
              const parsed = JSON.parse(decoded) as unknown;
              if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                jsonObj = parsed as Record<string, unknown>;
              } else {
                return buildProblemResponse({
                  status: 400,
                  code: 'INVALID_JSON_BODY',
                  title: 'JSON Object Body Required',
                  detail: 'body_json credential injection requires a JSON object request body',
                  requestId,
                  decision: 'deny',
                });
              }
            } catch {
              return buildProblemResponse({
                status: 400,
                code: 'INVALID_JSON_BODY',
                title: 'Invalid JSON Request Body',
                detail: 'body_json credential injection requires valid JSON',
                requestId,
                decision: 'deny',
              });
            }
          }

          for (const [fieldKey, fieldVal] of entries) {
            setNestedJsonField(jsonObj, fieldKey, fieldVal);
          }
          upstreamBodyBytes = new TextEncoder().encode(JSON.stringify(jsonObj));
          if (!upstreamHeaders.has('content-type')) {
            upstreamHeaders.set('content-type', 'application/json');
          }
          break;
        }
      }
    }

    // -----------------------------------------------------------------------
    // Step 11: IP-Pinned Safe Upstream Fetch (zero DNS-rebinding TOCTOU + redirect: 'manual')
    // -----------------------------------------------------------------------
    const effectiveFetch = customFetchImpl ?? createPinnedFetch(resolvedIps);
    const controller = new AbortController();
    const timeoutTimer = setTimeout(() => {
      controller.abort(new Error(`Upstream request timed out after ${upstreamTimeoutMs}ms`));
    }, upstreamTimeoutMs);
    if (typeof timeoutTimer.unref === 'function') {
      timeoutTimer.unref();
    }

    const bodyForFetch: RequestInit['body'] =
      upstreamMethod === 'GET' || upstreamMethod === 'HEAD' || !upstreamBodyBytes
        ? undefined
        : Buffer.from(upstreamBodyBytes);

    let upstreamRes: Response;
    try {
      upstreamRes = await effectiveFetch(targetUrl.toString(), {
        method: upstreamMethod,
        headers: upstreamHeaders,
        body: bodyForFetch,
        redirect: 'manual',
        signal: controller.signal,
      });
    } catch (err) {
      const isAbort =
        err instanceof Error &&
        (err.name === 'AbortError' || err.message.includes('timed out'));
      const status = isAbort ? 504 : 502;
      const code = isAbort ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_ERROR';
      const rawDetail = err instanceof Error ? err.message : 'Upstream fetch failed';
      // Scrub error strings so query_param secrets in URLs never leak via error messages or audit logs!
      const safeDetail = scrubString(rawDetail, scrubVariants).text;

      auditAgent({
        statusCode: status,
        decision: 'error',
        reason: safeDetail,
        method: upstreamMethod,
        targetHost: targetUrl.hostname,
        targetPath: targetUrl.pathname,
        resourceType,
        resourceId,
      });

      return buildProblemResponse({
        status,
        code,
        title: isAbort ? 'Upstream Timeout' : 'Upstream Request Failed',
        detail: safeDetail,
        requestId,
        decision: 'error',
      });
    } finally {
      clearTimeout(timeoutTimer);
    }

    // -----------------------------------------------------------------------
    // Step 12: Passive Health Auto-Detection
    // -----------------------------------------------------------------------
    if (upstreamRes.status === 401) {
      store.updateSecretHealth(secret.id, 'expired', 'Upstream returned HTTP 401 Unauthorized');
      liveEvents.publish({
        type: 'secret.changed',
        timestamp: new Date().toISOString(),
        organizationId: secretOrgId,
        projectId: secret.projectId,
      });
      const healthPayload = {
        requestId,
        secretId: secret.id,
        secretAlias: secret.alias,
        status: 'expired',
        upstreamStatus: 401,
        targetHost: targetUrl.hostname,
      };
      webhookDispatcher.dispatchEvent('secret.expired', healthPayload);
      webhookDispatcher.dispatchEvent('secret.degraded', healthPayload);
    } else if (upstreamRes.status === 403) {
      store.updateSecretHealth(secret.id, 'degraded', 'Upstream returned HTTP 403 Forbidden');
      liveEvents.publish({
        type: 'secret.changed',
        timestamp: new Date().toISOString(),
        organizationId: secretOrgId,
        projectId: secret.projectId,
      });
      webhookDispatcher.dispatchEvent('secret.degraded', {
        requestId,
        secretId: secret.id,
        secretAlias: secret.alias,
        status: 'degraded',
        upstreamStatus: 403,
        targetHost: targetUrl.hostname,
      });
    } else if (upstreamRes.status >= 200 && upstreamRes.status < 300) {
      if (secret.healthStatus !== 'healthy') {
        store.updateSecretHealth(secret.id, 'healthy', null);
        liveEvents.publish({
          type: 'secret.changed',
          timestamp: new Date().toISOString(),
          organizationId: secretOrgId,
          projectId: secret.projectId,
        });
      }
      store.touchSecretLastUsed(secret.id);
    }

    // -----------------------------------------------------------------------
    // Step 13: Anti-Reflection Response Scrubbing (Headers + Bounded Body / Stream)
    // -----------------------------------------------------------------------
    const { headers: cleanHeaders, count: headerRedactions } = scrubHeaders(
      upstreamRes.headers,
      scrubVariants,
    );
    for (const hopHeader of HOP_BY_HOP_RESPONSE_HEADERS) {
      cleanHeaders.delete(hopHeader);
    }

    const resContentType = (upstreamRes.headers.get('content-type') ?? '').toLowerCase();
    const passthroughHeaderValue =
      passthroughRefs.length > 0 ? formatPassthroughRefsHeader(passthroughRefs) : null;

    const buildStreamingScrubbedResponse = (sourceStream: ReadableStream<Uint8Array>): Response => {
      let streamBodyRedactions = 0;
      let finalized = false;

      const finalizeStreamAudit = () => {
        if (finalized) return;
        finalized = true;
        const totalRedactions = headerRedactions + streamBodyRedactions;
        const decision: AuditDecision = totalRedactions > 0 ? 'redacted' : 'allow';

        auditAgent({
          statusCode: upstreamRes.status,
          decision,
          reason:
            totalRedactions > 0
              ? `Scrubbed ${totalRedactions} leaked secret occurrence(s) from streaming response`
              : null,
          method: upstreamMethod,
          targetHost: targetUrl.hostname,
          targetPath: targetUrl.pathname,
          redactionsCount: totalRedactions,
          resourceType,
          resourceId,
        });

        if (totalRedactions > 0) {
          webhookDispatcher.dispatchEvent('security.redaction', {
            requestId,
            agentId: agent.id,
            agentName: agent.name,
            secretId: secret.id,
            secretAlias: secret.alias,
            targetHost: targetUrl.hostname,
            redactionsCount: totalRedactions,
            streaming: true,
          });
        }
      };

      const scrubStream = createScrubTransformStream(scrubVariants, (count) => {
        streamBodyRedactions += count;
      });
      const scrubbedReadable = sourceStream.pipeThrough(scrubStream);
      const reader = scrubbedReadable.getReader();

      const outputStream = new ReadableStream<Uint8Array>({
        async pull(controller) {
          try {
            const { done, value } = await reader.read();
            if (done) {
              finalizeStreamAudit();
              controller.close();
              return;
            }
            if (value) {
              controller.enqueue(value);
            }
          } catch (err) {
            finalizeStreamAudit();
            controller.error(err);
          }
        },
        async cancel(reason) {
          finalizeStreamAudit();
          try {
            await reader.cancel(reason);
          } catch {
            // Ignore cancel errors
          }
        },
      });

      cleanHeaders.set(KEYVEIL_HEADERS.REQUEST_ID, requestId);
      cleanHeaders.set(
        KEYVEIL_HEADERS.DECISION,
        headerRedactions > 0 ? 'redacted' : 'allow',
      );
      cleanHeaders.set(KEYVEIL_HEADERS.REDACTIONS, String(headerRedactions));
      if (passthroughHeaderValue) {
        cleanHeaders.set(KEYVEIL_HEADERS.PASSTHROUGH_REFS, passthroughHeaderValue);
      }

      return new Response(outputStream, {
        status: upstreamRes.status,
        headers: cleanHeaders,
      });
    };

    // 13a. Bodyless status codes (204, 304, HEAD) — cancel unused body stream!
    if (upstreamRes.status === 204 || upstreamRes.status === 304 || upstreamMethod === 'HEAD') {
      try {
        await upstreamRes.body?.cancel();
      } catch {
        // Ignore
      }

      const decision: AuditDecision = headerRedactions > 0 ? 'redacted' : 'allow';
      cleanHeaders.set(KEYVEIL_HEADERS.REQUEST_ID, requestId);
      cleanHeaders.set(KEYVEIL_HEADERS.DECISION, decision);
      cleanHeaders.set(KEYVEIL_HEADERS.REDACTIONS, String(headerRedactions));
      if (passthroughHeaderValue) {
        cleanHeaders.set(KEYVEIL_HEADERS.PASSTHROUGH_REFS, passthroughHeaderValue);
      }

      auditAgent({
        statusCode: upstreamRes.status,
        decision,
        reason:
          headerRedactions > 0
            ? `Scrubbed ${headerRedactions} leaked secret occurrence(s) from response headers`
            : null,
        method: upstreamMethod,
        targetHost: targetUrl.hostname,
        targetPath: targetUrl.pathname,
        redactionsCount: headerRedactions,
        resourceType,
        resourceId,
      });

      if (headerRedactions > 0) {
        webhookDispatcher.dispatchEvent('security.redaction', {
          requestId,
          agentId: agent.id,
          agentName: agent.name,
          secretId: secret.id,
          secretAlias: secret.alias,
          targetHost: targetUrl.hostname,
          redactionsCount: headerRedactions,
        });
      }

      return new Response(null, {
        status: upstreamRes.status,
        headers: cleanHeaders,
      });
    }

    // 13b. Non-scrubbable true binary responses (PNG/JPEG/PDF/octet-stream) — stream zero-copy!
    if (!isScrubbableTextContentType(resContentType)) {
      const decision: AuditDecision = headerRedactions > 0 ? 'redacted' : 'allow';
      cleanHeaders.set(KEYVEIL_HEADERS.REQUEST_ID, requestId);
      cleanHeaders.set(KEYVEIL_HEADERS.DECISION, decision);
      cleanHeaders.set(KEYVEIL_HEADERS.REDACTIONS, String(headerRedactions));
      if (passthroughHeaderValue) {
        cleanHeaders.set(KEYVEIL_HEADERS.PASSTHROUGH_REFS, passthroughHeaderValue);
      }

      auditAgent({
        statusCode: upstreamRes.status,
        decision,
        method: upstreamMethod,
        targetHost: targetUrl.hostname,
        targetPath: targetUrl.pathname,
        redactionsCount: headerRedactions,
        resourceType,
        resourceId,
      });

      if (headerRedactions > 0) {
        webhookDispatcher.dispatchEvent('security.redaction', {
          requestId,
          agentId: agent.id,
          agentName: agent.name,
          secretId: secret.id,
          secretAlias: secret.alias,
          targetHost: targetUrl.hostname,
          redactionsCount: headerRedactions,
        });
      }

      return new Response(upstreamRes.body, {
        status: upstreamRes.status,
        headers: cleanHeaders,
      });
    }

    // 13c. Streaming text/SSE responses OR responses declaring Content-Length > buffer cap
    const maxBufferBytes =
      system.maxBodyBytes > 0
        ? Math.min(system.maxBodyBytes, MAX_RESPONSE_BUFFER_CAP_BYTES)
        : MAX_RESPONSE_BUFFER_CAP_BYTES;
    const upstreamContentLengthRaw = upstreamRes.headers.get('content-length');
    const upstreamContentLength = upstreamContentLengthRaw
      ? Number.parseInt(upstreamContentLengthRaw, 10)
      : NaN;

    if (
      upstreamRes.body &&
      (isStreamingContentType(resContentType) ||
        (Number.isFinite(upstreamContentLength) && upstreamContentLength > maxBufferBytes))
    ) {
      return buildStreamingScrubbedResponse(upstreamRes.body);
    }

    // 13d. Bounded buffering for text/JSON/SVG/XML responses (seamlessly falls back to streaming if > maxBufferBytes!)
    let rawBodyText = '';
    if (upstreamRes.body) {
      const bounded = await readStreamBoundedOrFallback(upstreamRes.body, maxBufferBytes);
      if (bounded.overflowed) {
        return buildStreamingScrubbedResponse(bounded.stream);
      }
      rawBodyText = new TextDecoder('utf-8').decode(bounded.bytes);
    }

    const tokensUsed =
      resContentType.includes('json') || rawBodyText.trimStart().startsWith('{')
        ? extractTokensUsed(rawBodyText)
        : null;

    const { text: scrubbedBody, count: bodyRedactions } = scrubString(rawBodyText, scrubVariants);
    const totalRedactions = headerRedactions + bodyRedactions;
    const finalDecision: AuditDecision = totalRedactions > 0 ? 'redacted' : 'allow';

    cleanHeaders.set(KEYVEIL_HEADERS.REQUEST_ID, requestId);
    cleanHeaders.set(KEYVEIL_HEADERS.DECISION, finalDecision);
    cleanHeaders.set(KEYVEIL_HEADERS.REDACTIONS, String(totalRedactions));
    if (passthroughHeaderValue) {
      cleanHeaders.set(KEYVEIL_HEADERS.PASSTHROUGH_REFS, passthroughHeaderValue);
    }

    auditAgent({
      statusCode: upstreamRes.status,
      decision: finalDecision,
      reason:
        totalRedactions > 0
          ? `Scrubbed ${totalRedactions} leaked secret occurrence(s) from upstream response`
          : null,
      method: upstreamMethod,
      targetHost: targetUrl.hostname,
      targetPath: targetUrl.pathname,
      redactionsCount: totalRedactions,
      tokensUsed,
      resourceType,
      resourceId,
    });

    if (totalRedactions > 0) {
      webhookDispatcher.dispatchEvent('security.redaction', {
        requestId,
        agentId: agent.id,
        agentName: agent.name,
        secretId: secret.id,
        secretAlias: secret.alias,
        targetHost: targetUrl.hostname,
        redactionsCount: totalRedactions,
      });
    }

    return new Response(scrubbedBody, {
      status: upstreamRes.status,
      headers: cleanHeaders,
    });
  }

  // Mode A — Drop-In Reverse Proxy
  router.all('/r/:routeSlug', (c) =>
    handleProxyRequest(c, 'reverse_proxy', c.req.param('routeSlug')),
  );
  router.all('/r/:routeSlug/*', (c) =>
    handleProxyRequest(c, 'reverse_proxy', c.req.param('routeSlug')),
  );

  // Mode B — Hardened Explicit Gateway
  router.all('/v1/proxy', (c) => handleProxyRequest(c, 'explicit_gateway'));

  return router;
}
