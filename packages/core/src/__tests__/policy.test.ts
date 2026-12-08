import { describe, expect, it } from 'vitest';
import type { AgentGrant, AgentIdentity, ProxyRoute, SecretMetadata } from '@keyveil/shared';
import {
  SlidingWindowRateLimiter,
  evaluateProxyPolicy,
  hasSuspiciousPathEncoding,
  matchCidr,
  matchHost,
  matchMethod,
  matchPath,
  normalizePath,
} from '../policy.js';

function makeFixtures() {
  const agent: AgentIdentity = {
    id: 'agent-1',
    projectId: 'proj-1',
    name: 'coding-agent',
    description: '',
    kind: 'ai_agent',
    enabled: true,
    killSwitch: false,
    rateLimitRpm: 60,
    dailyRequestLimit: 1000,
    trustedCidrs: [],
    metadata: {},
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
  };

  const secret: SecretMetadata = {
    id: 'sec-1',
    projectId: 'proj-1',
    environment: 'prod',
    folder: '/',
    name: 'OpenAI Key',
    alias: 'openai-prod',
    provider: 'openai',
    authType: 'bearer',
    maskedPreview: 'sk-p••••9f2a',
    allowedHosts: ['api.openai.com'],
    allowedLocations: { headers: ['authorization'], allowBody: false },
    tags: [],
    metadata: {},
    currentVersion: 1,
    healthStatus: 'healthy',
    lastError: null,
    lastUsedAt: null,
    expiresAt: null,
    rotationIntervalDays: null,
    isHoneyToken: false,
    createdBy: 'admin',
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
  };

  const route: ProxyRoute = {
    id: 'route-1',
    projectId: 'proj-1',
    environment: 'prod',
    slug: 'openai',
    name: 'OpenAI Proxy',
    secretId: 'sec-1',
    upstreamBaseUrl: 'https://api.openai.com',
    allowedHosts: ['api.openai.com'],
    allowedMethods: ['GET', 'POST'],
    allowedPathGlobs: ['/v1/chat/**', '/v1/models'],
    allowedLocations: { headers: ['authorization'], allowBody: false },
    stripRequestHeaders: [],
    injectHeaders: {},
    allowPrivateUpstream: false,
    requireApproval: false,
    approvalMethods: ['DELETE'],
    enabled: true,
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
  };

  const grant: AgentGrant = {
    id: 'grant-1',
    agentId: 'agent-1',
    routeId: 'route-1',
    secretId: 'sec-1',
    tokenPrefix: 'kvp_12345678',
    allowedMethods: null,
    allowedPathGlobs: null,
    rateLimitRpm: null,
    maxUses: null,
    useCount: 0,
    expiresAt: null,
    requireApproval: false,
    enabled: true,
    isHoneyToken: false,
    lastUsedAt: null,
    createdAt: '2026-01-01T00:00:00.000Z',
    revokedAt: null,
  };

  return { agent, secret, route, grant };
}

describe('policy: host, method, path, CIDR matchers', () => {
  it('matches hosts case-insensitively with port stripping and subdomain wildcards', () => {
    expect(matchHost('API.OpenAI.com:443', ['api.openai.com'])).toBe(true);
    expect(matchHost('api.openai.com.', ['api.openai.com'])).toBe(true);
    expect(matchHost('myproj.supabase.co', ['*.supabase.co'])).toBe(true);
    expect(matchHost('a.b.supabase.co', ['*.supabase.co'])).toBe(true);
    expect(matchHost('supabase.co', ['*.supabase.co'])).toBe(false);
    expect(matchHost('evil-supabase.co', ['*.supabase.co'])).toBe(false);
    // Fail closed on empty or bare wildcard
    expect(matchHost('api.openai.com', [])).toBe(false);
    expect(matchHost('api.openai.com', ['*'])).toBe(false);
  });

  it('matches HTTP methods', () => {
    expect(matchMethod('post', ['GET', 'POST'])).toBe(true);
    expect(matchMethod('DELETE', ['GET', 'POST'])).toBe(false);
    expect(matchMethod('PATCH', ['*'])).toBe(true);
    expect(matchMethod('GET', [])).toBe(false);
  });

  it('matches path globs and defeats .. / percent-encoded / double-encoded traversal', () => {
    expect(normalizePath('/v1/chat/../admin')).toBe('/v1/admin');
    expect(normalizePath('/v1/chat/%2e%2e/admin')).toBe('/v1/admin');
    expect(normalizePath('/v1/chat/%2e%2e%2fadmin')).toBe('/v1/admin');
    expect(normalizePath('/v1/chat/%252e%252e/admin')).toBe('/v1/admin');
    expect(normalizePath('/v1/chat/%252e%252e%252fadmin')).toBe('/v1/admin');
    expect(normalizePath('/v1/chat/%25252e%25252e%25255cadmin')).toBe('/v1/admin');

    expect(hasSuspiciousPathEncoding('/v1/chat/%2e%2e/admin')).toBe(true);
    expect(hasSuspiciousPathEncoding('/v1/chat/%2Fadmin')).toBe(true);
    expect(hasSuspiciousPathEncoding('/v1/chat/%5cadmin')).toBe(true);
    expect(hasSuspiciousPathEncoding('/v1/chat/%252e%252e/admin')).toBe(true);
    expect(hasSuspiciousPathEncoding('/v1/chat/%252Fadmin')).toBe(true);
    expect(hasSuspiciousPathEncoding('/v1/chat/%255Cadmin')).toBe(true);
    expect(hasSuspiciousPathEncoding('/v1/chat\\admin')).toBe(true);
    expect(hasSuspiciousPathEncoding('/v1/chat/completions')).toBe(false);
    expect(hasSuspiciousPathEncoding('/v1/files/my%20doc.pdf')).toBe(false);
    expect(hasSuspiciousPathEncoding('/v1/discount/50%25')).toBe(false);
    expect(hasSuspiciousPathEncoding('/v1/search?q=%2e%2e')).toBe(false);

    expect(matchPath('/v1/chat/completions', ['/v1/chat/**'])).toBe(true);
    expect(matchPath('/v1/chat/../admin', ['/v1/chat/**'])).toBe(false);
    expect(matchPath('/v1/chat/%2e%2e/admin', ['/v1/chat/**'])).toBe(false);
    expect(matchPath('/v1/chat/%252e%252e/admin', ['/v1/chat/**'])).toBe(false);
    expect(matchPath('/v1/users/42/posts', ['/v1/users/:id/posts'])).toBe(true);
    expect(matchPath('/v1/users/42/posts', ['/v1/users/{id}/posts'])).toBe(true);
    expect(matchPath('/v1/users/42/extra/posts', ['/v1/users/:id/posts'])).toBe(false);
    expect(matchPath('/v1/files/report.json', ['/v1/files/*.json'])).toBe(true);
    expect(matchPath('/v1/files/a/report.json', ['/v1/files/*.json'])).toBe(false);
    expect(matchPath('/', ['/**'])).toBe(true);
  });

  it('matches IPv4/IPv6 CIDRs including ::ffff: IPv4-mapped IPv6', () => {
    expect(matchCidr('10.0.1.55', ['10.0.1.0/24'])).toBe(true);
    expect(matchCidr('10.0.2.55', ['10.0.1.0/24'])).toBe(false);
    expect(matchCidr('::ffff:10.0.1.55', ['10.0.1.0/24'])).toBe(true);
    expect(matchCidr('192.168.1.10', ['192.168.1.10'])).toBe(true);
    expect(matchCidr('2001:db8::42', ['2001:db8::/32'])).toBe(true);
    expect(matchCidr('2001:db9::42', ['2001:db8::/32'])).toBe(false);
    expect(matchCidr('10.0.0.1', [])).toBe(false);
  });
});

describe('policy: SlidingWindowRateLimiter', () => {
  it('enforces sliding-window RPM and UTC daily limits', () => {
    const limiter = new SlidingWindowRateLimiter();
    const t0 = Date.UTC(2026, 5, 1, 12, 0, 0);

    expect(limiter.consume('k1', { rpmLimit: 2, dailyLimit: 3, nowMs: t0 }).allowed).toBe(true);
    expect(limiter.consume('k1', { rpmLimit: 2, dailyLimit: 3, nowMs: t0 + 10_000 }).allowed).toBe(
      true,
    );

    const blockedRpm = limiter.consume('k1', { rpmLimit: 2, dailyLimit: 3, nowMs: t0 + 20_000 });
    expect(blockedRpm.allowed).toBe(false);
    expect(blockedRpm.limitType).toBe('rpm');
    expect(blockedRpm.retryAfterSeconds).toBeGreaterThan(0);

    // After 61s, RPM window frees up, 3rd daily request allowed, 4th hits daily limit
    expect(limiter.consume('k1', { rpmLimit: 2, dailyLimit: 3, nowMs: t0 + 61_000 }).allowed).toBe(
      true,
    );
    const blockedDaily = limiter.consume('k1', {
      rpmLimit: 2,
      dailyLimit: 3,
      nowMs: t0 + 62_000,
    });
    expect(blockedDaily.allowed).toBe(false);
    expect(blockedDaily.limitType).toBe('daily');

    // Next UTC day resets daily counter
    const nextDay = Date.UTC(2026, 5, 2, 0, 0, 1);
    expect(limiter.consume('k1', { rpmLimit: 2, dailyLimit: 3, nowMs: nextDay }).allowed).toBe(
      true,
    );
  });
});

describe('policy: evaluateProxyPolicy precedence & enforcement', () => {
  it('enforces global kill switch first (503)', () => {
    const f = makeFixtures();
    const res = evaluateProxyPolicy({
      system: { globalKillSwitch: true, defaultRateLimitRpm: 120 },
      ...f,
      method: 'POST',
      targetHost: 'api.openai.com',
      targetPath: '/v1/chat/completions',
    });
    expect(res.allowed).toBe(false);
    expect(res.statusCode).toBe(503);
    expect(res.code).toBe('GLOBAL_KILL_SWITCH');
  });

  it('triggers honey_token decision on honey grants or honey secrets', () => {
    const f = makeFixtures();
    f.grant.isHoneyToken = true;
    const res = evaluateProxyPolicy({
      system: { globalKillSwitch: false, defaultRateLimitRpm: 120 },
      ...f,
      method: 'POST',
      targetHost: 'api.openai.com',
      targetPath: '/v1/chat/completions',
    });
    expect(res.allowed).toBe(false);
    expect(res.decision).toBe('honey_token');
    expect(res.code).toBe('HONEY_TOKEN_TRIGGERED');
  });

  it('enforces agent kill switch, grant expiry, maxUses, trustedCidrs, host/method/path, rate limits, and HITL approvals', () => {
    const baseSystem = { globalKillSwitch: false, defaultRateLimitRpm: 120 };

    // Agent kill switch
    const f1 = makeFixtures();
    f1.agent.killSwitch = true;
    expect(
      evaluateProxyPolicy({
        system: baseSystem,
        ...f1,
        method: 'POST',
        targetHost: 'api.openai.com',
        targetPath: '/v1/chat/completions',
      }).code,
    ).toBe('AGENT_KILL_SWITCH');

    // Grant expired
    const f2 = makeFixtures();
    f2.grant.expiresAt = '2020-01-01T00:00:00.000Z';
    expect(
      evaluateProxyPolicy({
        system: baseSystem,
        ...f2,
        method: 'POST',
        targetHost: 'api.openai.com',
        targetPath: '/v1/chat/completions',
        now: new Date('2026-06-01T00:00:00.000Z'),
      }).code,
    ).toBe('GRANT_EXPIRED');

    // Grant maxUses reached
    const f3 = makeFixtures();
    f3.grant.maxUses = 5;
    f3.grant.useCount = 5;
    expect(
      evaluateProxyPolicy({
        system: baseSystem,
        ...f3,
        method: 'POST',
        targetHost: 'api.openai.com',
        targetPath: '/v1/chat/completions',
      }).code,
    ).toBe('GRANT_MAX_USES_EXCEEDED');

    // Trusted CIDR mismatch vs match
    const f4 = makeFixtures();
    f4.agent.trustedCidrs = ['10.10.0.0/16'];
    expect(
      evaluateProxyPolicy({
        system: baseSystem,
        ...f4,
        method: 'POST',
        targetHost: 'api.openai.com',
        targetPath: '/v1/chat/completions',
        sourceIp: '203.0.113.5',
      }).code,
    ).toBe('IP_NOT_TRUSTED');
    expect(
      evaluateProxyPolicy({
        system: baseSystem,
        ...f4,
        method: 'POST',
        targetHost: 'api.openai.com',
        targetPath: '/v1/chat/completions',
        sourceIp: '::ffff:10.10.5.9',
      }).allowed,
    ).toBe(true);

    // Host/Method/Path checks
    const f5 = makeFixtures();
    expect(
      evaluateProxyPolicy({
        system: baseSystem,
        ...f5,
        method: 'POST',
        targetHost: 'evil.example.com',
        targetPath: '/v1/chat/completions',
      }).code,
    ).toBe('HOST_NOT_ALLOWED');
    expect(
      evaluateProxyPolicy({
        system: baseSystem,
        ...f5,
        method: 'DELETE',
        targetHost: 'api.openai.com',
        targetPath: '/v1/chat/completions',
      }).code,
    ).toBe('METHOD_NOT_ALLOWED');
    expect(
      evaluateProxyPolicy({
        system: baseSystem,
        ...f5,
        method: 'GET',
        targetHost: 'api.openai.com',
        targetPath: '/v1/chat/../files',
      }).code,
    ).toBe('PATH_NOT_ALLOWED');

    // Rate limit
    const f6 = makeFixtures();
    f6.grant.rateLimitRpm = 1;
    const limiter = new SlidingWindowRateLimiter();
    const now = new Date('2026-06-01T12:00:00.000Z');
    expect(
      evaluateProxyPolicy({
        system: baseSystem,
        ...f6,
        method: 'POST',
        targetHost: 'api.openai.com',
        targetPath: '/v1/chat/completions',
        rateLimiter: limiter,
        now,
      }).allowed,
    ).toBe(true);
    const second = evaluateProxyPolicy({
      system: baseSystem,
      ...f6,
      method: 'POST',
      targetHost: 'api.openai.com',
      targetPath: '/v1/chat/completions',
      rateLimiter: limiter,
      now,
    });
    expect(second.statusCode).toBe(429);
    expect(second.code).toBe('RATE_LIMIT_EXCEEDED');

    // HITL Approval required on route POST vs allowed when approved
    const f7 = makeFixtures();
    f7.route.requireApproval = true;
    f7.route.approvalMethods = ['POST'];
    const pendingRes = evaluateProxyPolicy({
      system: baseSystem,
      ...f7,
      method: 'POST',
      targetHost: 'api.openai.com',
      targetPath: '/v1/chat/completions',
      hasValidApproval: false,
    });
    expect(pendingRes.decision).toBe('approval_required');
    expect(pendingRes.code).toBe('APPROVAL_REQUIRED');

    // GET does not require approval on this route
    expect(
      evaluateProxyPolicy({
        system: baseSystem,
        ...f7,
        method: 'GET',
        targetHost: 'api.openai.com',
        targetPath: '/v1/models',
        hasValidApproval: false,
      }).allowed,
    ).toBe(true);

    // Approved POST passes
    expect(
      evaluateProxyPolicy({
        system: baseSystem,
        ...f7,
        method: 'POST',
        targetHost: 'api.openai.com',
        targetPath: '/v1/chat/completions',
        hasValidApproval: true,
      }).allowed,
    ).toBe(true);
  });
});
