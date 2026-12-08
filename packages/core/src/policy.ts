import path from 'node:path';
import type {
  AgentGrant,
  AgentIdentity,
  ProxyRoute,
  SecretMetadata,
  SystemState,
} from '@keyveil/shared';
import { normalizeIpString, parseIpv4, parseIpv6 } from './ssrf.js';

/** Strip optional port and trailing dot from a hostname (supports bracketed IPv6). */
function normalizeHost(host: string): string {
  let clean = host.trim().toLowerCase();
  if (!clean) return '';

  // Bracketed IPv6 e.g. `[::1]:8080`
  if (clean.startsWith('[')) {
    const closeIdx = clean.indexOf(']');
    if (closeIdx !== -1) {
      clean = clean.slice(1, closeIdx);
    }
  } else {
    // Strip port only if there is a single colon (IPv4 or hostname)
    const firstColon = clean.indexOf(':');
    const lastColon = clean.lastIndexOf(':');
    if (firstColon !== -1 && firstColon === lastColon) {
      clean = clean.slice(0, firstColon);
    }
  }

  return clean.replace(/\.+$/, '');
}

/**
 * Match a target hostname against an explicit host allowlist.
 * Supports exact matches and `*.domain.com` subdomain wildcards (case-insensitive, port stripped).
 * Fails closed on empty allowlists or bare `*` patterns.
 */
export function matchHost(host: string, allowedHosts: string[]): boolean {
  if (!allowedHosts || allowedHosts.length === 0) {
    return false;
  }
  const normalizedTarget = normalizeHost(host);
  if (!normalizedTarget) {
    return false;
  }

  for (const rawPattern of allowedHosts) {
    const pattern = normalizeHost(rawPattern);
    if (!pattern || pattern === '*') {
      continue;
    }

    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(2);
      if (!suffix || suffix.includes('*')) continue;
      if (
        normalizedTarget.length > suffix.length + 1 &&
        normalizedTarget.endsWith(`.${suffix}`)
      ) {
        return true;
      }
    } else if (normalizedTarget === pattern) {
      return true;
    }
  }

  return false;
}

/** Match an HTTP method against an allowedMethods list (`*` or explicit verbs). */
export function matchMethod(method: string, allowedMethods: string[]): boolean {
  if (!allowedMethods || allowedMethods.length === 0) {
    return false;
  }
  const normalized = method.trim().toUpperCase();
  if (!normalized) {
    return false;
  }
  for (const entry of allowedMethods) {
    const upper = entry.trim().toUpperCase();
    if (upper === '*' || upper === normalized) {
      return true;
    }
  }
  return false;
}

/**
 * Detect encoded dot/slash/backslash or double-encoded traversal sequences
 * (`%2e`, `%2f`, `%5c`, `%252e`, `%252f`, `%255c`, case-insensitive) or raw backslashes in a path.
 */
export function hasSuspiciousPathEncoding(pathname: string): boolean {
  let pathOnly = pathname || '';
  const queryIdx = pathOnly.indexOf('?');
  if (queryIdx !== -1) pathOnly = pathOnly.slice(0, queryIdx);
  const hashIdx = pathOnly.indexOf('#');
  if (hashIdx !== -1) pathOnly = pathOnly.slice(0, hashIdx);

  if (pathOnly.includes('\\')) {
    return true;
  }
  return /%(?:25)*(?:2e|2f|5c)/i.test(pathOnly);
}

/**
 * Normalize a request pathname to prevent `..`, `%2e`, `%2f`, `%5c`, `%25` double-encoded traversal bypasses.
 */
export function normalizePath(pathname: string): string {
  let working = pathname || '/';

  // Strip query string or fragment if accidentally passed
  const queryIdx = working.indexOf('?');
  if (queryIdx !== -1) working = working.slice(0, queryIdx);
  const hashIdx = working.indexOf('#');
  if (hashIdx !== -1) working = working.slice(0, hashIdx);

  // Decode percent-encoded percent signs, dots, slashes, and backslashes iteratively
  // to defeat single, double, and multi-encoded traversal attempts (%252e, %252f, %255c).
  for (let pass = 0; pass < 4; pass++) {
    const next = working
      .replace(/%25/gi, '%')
      .replace(/%2e/gi, '.')
      .replace(/%2f/gi, '/')
      .replace(/%5c/gi, '/');
    if (next === working) break;
    working = next;
  }

  working = working.replace(/\\/g, '/');
  if (!working.startsWith('/')) {
    working = `/${working}`;
  }

  let normalized = path.posix.normalize(working);
  if (!normalized.startsWith('/')) {
    normalized = `/${normalized}`;
  }
  if (normalized.length > 1 && normalized.endsWith('/')) {
    normalized = normalized.slice(0, -1);
  }
  return normalized;
}

function escapeRegexChar(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function compilePathGlob(rawPattern: string): RegExp | null {
  let pattern = rawPattern.trim();
  if (!pattern) return null;
  if (!pattern.startsWith('/')) {
    pattern = `/${pattern}`;
  }
  if (pattern.length > 1 && pattern.endsWith('/')) {
    pattern = pattern.slice(0, -1);
  }

  if (pattern === '/**') {
    return /^\/.*$/;
  }

  const segments = pattern.split('/').slice(1); // skip leading empty string
  let regexStr = '^';

  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (seg === '**') {
      // Matches zero or more segments
      regexStr += '(?:/.*)?';
      continue;
    }

    regexStr += '/';
    if (/^:[a-zA-Z0-9_]+$/.test(seg) || /^\{[a-zA-Z0-9_]+\}$/.test(seg)) {
      regexStr += '[^/]+';
    } else if (seg === '*') {
      regexStr += '[^/]+';
    } else {
      // Support inline wildcards within a segment, e.g. `*.json` or `item-*`
      const parts = seg.split('*').map(escapeRegexChar);
      regexStr += parts.join('[^/]*');
    }
  }

  regexStr += '$';
  return new RegExp(regexStr);
}

/**
 * Match a pathname against path glob patterns after normalizing `..` traversal.
 * Supports exact paths, `:param`, `{param}`, `*` (single segment), and `**` (multi-segment).
 */
export function matchPath(pathname: string, allowedPathGlobs: string[]): boolean {
  if (!allowedPathGlobs || allowedPathGlobs.length === 0) {
    return false;
  }
  const normalized = normalizePath(pathname);

  for (const glob of allowedPathGlobs) {
    const regex = compilePathGlob(glob);
    if (regex && regex.test(normalized)) {
      return true;
    }
  }
  return false;
}

/** Extract IPv4 integer from plain IPv4 OR IPv4-mapped IPv6 (`::ffff:a.b.c.d`). */
function extractIpv4OrMapped(ip: string): number | null {
  const clean = normalizeIpString(ip);
  const direct = parseIpv4(clean);
  if (direct !== null) return direct;

  const v6 = parseIpv6(clean);
  if (v6 !== null) {
    const v4MappedPrefix = 0x00000000000000000000ffff00000000n;
    if ((v6 >> 32n) === (v4MappedPrefix >> 32n)) {
      return Number(v6 & 0xffffffffn);
    }
  }
  return null;
}

/**
 * Match a source IP against a list of trusted IPv4/IPv6 CIDRs or exact IPs.
 * Transparently handles IPv4-mapped IPv6 (`::ffff:10.0.0.1`).
 */
export function matchCidr(ip: string, trustedCidrs: string[]): boolean {
  if (!ip || !trustedCidrs || trustedCidrs.length === 0) {
    return false;
  }

  const cleanIp = normalizeIpString(ip);
  const targetV4 = extractIpv4OrMapped(cleanIp);
  const targetV6 = parseIpv6(cleanIp);

  if (targetV4 === null && targetV6 === null) {
    return false;
  }

  for (const rawCidr of trustedCidrs) {
    const entry = rawCidr.trim();
    if (!entry) continue;

    const slashIdx = entry.indexOf('/');
    const baseStr = normalizeIpString(slashIdx === -1 ? entry : entry.slice(0, slashIdx));
    const prefixStr = slashIdx === -1 ? null : entry.slice(slashIdx + 1).trim();

    const baseV4 = extractIpv4OrMapped(baseStr);
    if (baseV4 !== null && targetV4 !== null) {
      const prefixLen = prefixStr === null ? 32 : Number(prefixStr);
      if (!Number.isInteger(prefixLen) || prefixLen < 0 || prefixLen > 32) continue;
      if (prefixLen === 0) return true;
      const mask = (~0 << (32 - prefixLen)) >>> 0;
      if ((targetV4 & mask) === (baseV4 & mask)) {
        return true;
      }
      continue;
    }

    const baseV6 = parseIpv6(baseStr);
    if (baseV6 !== null && targetV6 !== null) {
      const prefixLen = prefixStr === null ? 128 : Number(prefixStr);
      if (!Number.isInteger(prefixLen) || prefixLen < 0 || prefixLen > 128) continue;
      if (prefixLen === 0) return true;
      const shift = BigInt(128 - prefixLen);
      if ((targetV6 >> shift) === (baseV6 >> shift)) {
        return true;
      }
    }
  }

  return false;
}

export interface RateLimitCheckOptions {
  rpmLimit?: number | null;
  dailyLimit?: number | null;
  nowMs?: number;
}

export interface RateLimitResult {
  allowed: boolean;
  remainingRpm: number | null;
  remainingDaily: number | null;
  retryAfterSeconds: number;
  limitType?: 'rpm' | 'daily';
}

interface DailyCounter {
  dayKey: string;
  count: number;
}

function getUtcDayKey(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

function secondsUntilNextUtcDay(nowMs: number): number {
  const nextDay = new Date(nowMs);
  nextDay.setUTCHours(24, 0, 0, 0);
  return Math.max(1, Math.ceil((nextDay.getTime() - nowMs) / 1000));
}

/**
 * In-memory per-key sliding-window RPM + UTC daily request counter.
 */
export class SlidingWindowRateLimiter {
  private readonly rpmWindows = new Map<string, number[]>();
  private readonly dailyCounters = new Map<string, DailyCounter>();

  private pruneRpmWindow(key: string, nowMs: number): number[] {
    const cutoff = nowMs - 60_000;
    const timestamps = this.rpmWindows.get(key);
    if (!timestamps || timestamps.length === 0) {
      return [];
    }
    let firstValid = 0;
    while (firstValid < timestamps.length && timestamps[firstValid] <= cutoff) {
      firstValid++;
    }
    if (firstValid > 0) {
      timestamps.splice(0, firstValid);
    }
    if (timestamps.length === 0) {
      this.rpmWindows.delete(key);
    }
    return timestamps;
  }

  private getDailyCount(key: string, dayKey: string): number {
    const entry = this.dailyCounters.get(key);
    if (!entry || entry.dayKey !== dayKey) {
      return 0;
    }
    return entry.count;
  }

  /** Check limits without recording a hit. */
  check(key: string, opts: RateLimitCheckOptions): RateLimitResult {
    const nowMs = opts.nowMs ?? Date.now();
    const dayKey = getUtcDayKey(nowMs);
    const rpmTimestamps = this.pruneRpmWindow(key, nowMs);
    const dailyCount = this.getDailyCount(key, dayKey);

    if (opts.dailyLimit !== undefined && opts.dailyLimit !== null && opts.dailyLimit > 0) {
      if (dailyCount >= opts.dailyLimit) {
        return {
          allowed: false,
          remainingRpm:
            opts.rpmLimit != null ? Math.max(0, opts.rpmLimit - rpmTimestamps.length) : null,
          remainingDaily: 0,
          retryAfterSeconds: secondsUntilNextUtcDay(nowMs),
          limitType: 'daily',
        };
      }
    }

    if (opts.rpmLimit !== undefined && opts.rpmLimit !== null && opts.rpmLimit > 0) {
      if (rpmTimestamps.length >= opts.rpmLimit) {
        const oldest = rpmTimestamps[0] ?? nowMs;
        const retryAfterSeconds = Math.max(1, Math.ceil((oldest + 60_000 - nowMs) / 1000));
        return {
          allowed: false,
          remainingRpm: 0,
          remainingDaily:
            opts.dailyLimit != null ? Math.max(0, opts.dailyLimit - dailyCount) : null,
          retryAfterSeconds,
          limitType: 'rpm',
        };
      }
    }

    return {
      allowed: true,
      remainingRpm:
        opts.rpmLimit != null && opts.rpmLimit > 0
          ? Math.max(0, opts.rpmLimit - rpmTimestamps.length)
          : null,
      remainingDaily:
        opts.dailyLimit != null && opts.dailyLimit > 0
          ? Math.max(0, opts.dailyLimit - dailyCount)
          : null,
      retryAfterSeconds: 0,
    };
  }

  /** Record a hit for `key` (typically called after check passes). */
  record(key: string, nowMs = Date.now()): void {
    const timestamps = this.pruneRpmWindow(key, nowMs);
    timestamps.push(nowMs);
    this.rpmWindows.set(key, timestamps);

    const dayKey = getUtcDayKey(nowMs);
    const existing = this.dailyCounters.get(key);
    if (!existing || existing.dayKey !== dayKey) {
      this.dailyCounters.set(key, { dayKey, count: 1 });
    } else {
      existing.count += 1;
    }
  }

  /** Atomically check and consume a request slot if allowed. */
  consume(key: string, opts: RateLimitCheckOptions): RateLimitResult {
    const nowMs = opts.nowMs ?? Date.now();
    const res = this.check(key, { ...opts, nowMs });
    if (!res.allowed) {
      return res;
    }
    this.record(key, nowMs);
    return {
      allowed: true,
      remainingRpm: res.remainingRpm !== null ? Math.max(0, res.remainingRpm - 1) : null,
      remainingDaily: res.remainingDaily !== null ? Math.max(0, res.remainingDaily - 1) : null,
      retryAfterSeconds: 0,
    };
  }

  reset(key?: string): void {
    if (key === undefined) {
      this.rpmWindows.clear();
      this.dailyCounters.clear();
    } else {
      this.rpmWindows.delete(key);
      this.dailyCounters.delete(key);
    }
  }
}

export interface ProxyPolicyContext {
  system: Pick<SystemState, 'globalKillSwitch' | 'defaultRateLimitRpm'>;
  agent: AgentIdentity;
  grant: AgentGrant;
  secret: SecretMetadata;
  route?: ProxyRoute | null;
  method: string;
  targetHost: string;
  targetPath: string;
  sourceIp?: string | null;
  hasValidApproval?: boolean;
  rateLimiter?: SlidingWindowRateLimiter;
  now?: Date;
}

export type PolicyDecisionType = 'allow' | 'deny' | 'approval_required' | 'honey_token';

export interface ProxyPolicyDecision {
  allowed: boolean;
  decision: PolicyDecisionType;
  statusCode: number;
  code: string;
  reason: string;
  retryAfterSeconds?: number;
}

/**
 * Evaluate full pre-decryption Data Plane proxy policy in strict security order:
 * 1. Global kill switch
 * 2. Honey token trap
 * 3. Agent enabled & per-agent kill switch
 * 4. Route enabled (if bound)
 * 5. Grant enabled / revoked / expired / maxUses (plus secret expiry)
 * 6. Trusted CIDR IP allowlist
 * 7. Host / Method / Path allowlists
 * 8. Sliding-window RPM & daily rate limits
 * 9. HITL approval requirement
 */
export function evaluateProxyPolicy(ctx: ProxyPolicyContext): ProxyPolicyDecision {
  const nowMs = (ctx.now ?? new Date()).getTime();

  // 1. Global kill switch
  if (ctx.system.globalKillSwitch) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 503,
      code: 'GLOBAL_KILL_SWITCH',
      reason: 'Global emergency kill switch is active; all proxy traffic is suspended',
    };
  }

  // 2. Honey token detection
  if (ctx.grant.isHoneyToken || ctx.secret.isHoneyToken) {
    return {
      allowed: false,
      decision: 'honey_token',
      statusCode: 403,
      code: 'HONEY_TOKEN_TRIGGERED',
      reason: 'Honey token access detected and blocked',
    };
  }

  // 3. Agent enabled & killSwitch
  if (ctx.agent.killSwitch) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 403,
      code: 'AGENT_KILL_SWITCH',
      reason: `Agent "${ctx.agent.name}" kill switch is active`,
    };
  }
  if (!ctx.agent.enabled) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 403,
      code: 'AGENT_DISABLED',
      reason: `Agent "${ctx.agent.name}" is disabled`,
    };
  }

  // 4. Route enabled
  if (ctx.route && !ctx.route.enabled) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 403,
      code: 'ROUTE_DISABLED',
      reason: `Proxy route "${ctx.route.slug}" is disabled`,
    };
  }

  // 5. Grant enabled / revoked / expired / maxUses & secret expiry
  if (ctx.grant.revokedAt !== null) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 403,
      code: 'GRANT_REVOKED',
      reason: 'Agent grant has been revoked',
    };
  }
  if (!ctx.grant.enabled) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 403,
      code: 'GRANT_DISABLED',
      reason: 'Agent grant is disabled',
    };
  }
  if (ctx.grant.expiresAt && new Date(ctx.grant.expiresAt).getTime() <= nowMs) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 403,
      code: 'GRANT_EXPIRED',
      reason: 'Agent grant has expired',
    };
  }
  if (ctx.secret.expiresAt && new Date(ctx.secret.expiresAt).getTime() <= nowMs) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 403,
      code: 'SECRET_EXPIRED',
      reason: `Secret "${ctx.secret.alias}" has expired`,
    };
  }
  if (ctx.grant.maxUses !== null && ctx.grant.useCount >= ctx.grant.maxUses) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 403,
      code: 'GRANT_MAX_USES_EXCEEDED',
      reason: 'Agent grant has exhausted its maximum allowed uses',
    };
  }

  // 6. Trusted CIDRs
  if (ctx.agent.trustedCidrs.length > 0) {
    if (!ctx.sourceIp || !matchCidr(ctx.sourceIp, ctx.agent.trustedCidrs)) {
      return {
        allowed: false,
        decision: 'deny',
        statusCode: 403,
        code: 'IP_NOT_TRUSTED',
        reason: `Source IP "${ctx.sourceIp ?? 'unknown'}" is not in agent trusted CIDR allowlist`,
      };
    }
  }

  // 7a. Host allowlist (mandatory on secret, and narrowed by route if present)
  if (!matchHost(ctx.targetHost, ctx.secret.allowedHosts)) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 403,
      code: 'HOST_NOT_ALLOWED',
      reason: `Target host "${ctx.targetHost}" is not in secret allowedHosts`,
    };
  }
  if (ctx.route && !matchHost(ctx.targetHost, ctx.route.allowedHosts)) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 403,
      code: 'HOST_NOT_ALLOWED',
      reason: `Target host "${ctx.targetHost}" is not in route "${ctx.route.slug}" allowedHosts`,
    };
  }

  // 7b. Method allowlist (route & grant intersection)
  if (ctx.route && !matchMethod(ctx.method, ctx.route.allowedMethods)) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 403,
      code: 'METHOD_NOT_ALLOWED',
      reason: `HTTP method "${ctx.method.toUpperCase()}" is not permitted on route "${ctx.route.slug}"`,
    };
  }
  if (ctx.grant.allowedMethods !== null && !matchMethod(ctx.method, ctx.grant.allowedMethods)) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 403,
      code: 'METHOD_NOT_ALLOWED',
      reason: `HTTP method "${ctx.method.toUpperCase()}" is not permitted by this grant`,
    };
  }

  // 7c. Path allowlist (route & grant intersection)
  if (ctx.route && !matchPath(ctx.targetPath, ctx.route.allowedPathGlobs)) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 403,
      code: 'PATH_NOT_ALLOWED',
      reason: `Path "${ctx.targetPath}" is not permitted on route "${ctx.route.slug}"`,
    };
  }
  if (
    ctx.grant.allowedPathGlobs !== null &&
    !matchPath(ctx.targetPath, ctx.grant.allowedPathGlobs)
  ) {
    return {
      allowed: false,
      decision: 'deny',
      statusCode: 403,
      code: 'PATH_NOT_ALLOWED',
      reason: `Path "${ctx.targetPath}" is not permitted by this grant`,
    };
  }

  // 8. Rate limits (check both grant-level and agent-level before consuming)
  if (ctx.rateLimiter) {
    const agentRpmLimit =
      ctx.agent.rateLimitRpm > 0 ? ctx.agent.rateLimitRpm : ctx.system.defaultRateLimitRpm;
    const agentCheck = ctx.rateLimiter.check(`agent:${ctx.agent.id}`, {
      rpmLimit: agentRpmLimit,
      dailyLimit: ctx.agent.dailyRequestLimit,
      nowMs,
    });
    if (!agentCheck.allowed) {
      return {
        allowed: false,
        decision: 'deny',
        statusCode: 429,
        code: 'RATE_LIMIT_EXCEEDED',
        reason:
          agentCheck.limitType === 'daily'
            ? `Agent "${ctx.agent.name}" daily request limit exceeded`
            : `Agent "${ctx.agent.name}" per-minute rate limit exceeded`,
        retryAfterSeconds: agentCheck.retryAfterSeconds,
      };
    }

    if (ctx.grant.rateLimitRpm !== null && ctx.grant.rateLimitRpm > 0) {
      const grantCheck = ctx.rateLimiter.check(`grant:${ctx.grant.id}`, {
        rpmLimit: ctx.grant.rateLimitRpm,
        nowMs,
      });
      if (!grantCheck.allowed) {
        return {
          allowed: false,
          decision: 'deny',
          statusCode: 429,
          code: 'RATE_LIMIT_EXCEEDED',
          reason: 'Grant per-minute rate limit exceeded',
          retryAfterSeconds: grantCheck.retryAfterSeconds,
        };
      }
      ctx.rateLimiter.record(`grant:${ctx.grant.id}`, nowMs);
    }

    ctx.rateLimiter.record(`agent:${ctx.agent.id}`, nowMs);
  }

  // 9. HITL approval requirement
  const routeRequiresApproval = Boolean(
    ctx.route?.requireApproval &&
      matchMethod(
        ctx.method,
        ctx.route.approvalMethods.length > 0 ? ctx.route.approvalMethods : ['*'],
      ),
  );
  const needsApproval = ctx.grant.requireApproval || routeRequiresApproval;

  if (needsApproval && !ctx.hasValidApproval) {
    return {
      allowed: false,
      decision: 'approval_required',
      statusCode: 403,
      code: 'APPROVAL_REQUIRED',
      reason: 'Human-in-the-loop approval is required before executing this request',
    };
  }

  return {
    allowed: true,
    decision: 'allow',
    statusCode: 200,
    code: 'ALLOWED',
    reason: 'Policy check passed',
  };
}
