import { describe, expect, it, vi } from 'vitest';
import { KEYVEIL_HEADERS, type ProblemDetails } from '@keyveil/shared';
import {
  KeyveilClient,
  KeyveilProxyError,
  KeyveilResponse,
} from '../index.js';

function createMockFetch(
  handler: (input: string, init?: RequestInit) => Response | Promise<Response>,
): typeof fetch {
  return vi.fn(async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    return handler(url, init);
  }) as unknown as typeof fetch;
}

describe('@keyveil/sdk', () => {
  it('calls GET /v1/agent/whoami with Bearer token and returns grant metadata', async () => {
    const mockFetch = createMockFetch((url, init) => {
      expect(url).toBe('http://localhost:4040/v1/agent/whoami');
      expect(init?.method).toBe('GET');
      const headers = new Headers(init?.headers);
      expect(headers.get('authorization')).toBe('Bearer kvp_test_token');

      return new Response(
        JSON.stringify({
          agentName: 'research-bot',
          routeSlug: 'openai',
          secretAlias: 'openai_prod',
          allowedHosts: ['api.openai.com'],
          allowedMethods: ['POST', 'GET'],
          allowedPathGlobs: ['/v1/*'],
          maxUses: 100,
          useCount: 4,
          expiresAt: null,
          requireApproval: false,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    });

    const kv = new KeyveilClient({
      baseUrl: 'http://localhost:4040/',
      token: 'kvp_test_token',
      fetchImpl: mockFetch,
    });

    const info = await kv.whoami();
    expect(info.agentName).toBe('research-bot');
    expect(info.routeSlug).toBe('openai');
    expect(info.allowedHosts).toEqual(['api.openai.com']);
    expect(info.useCount).toBe(4);
  });

  it('calls ALL /v1/proxy with X-Target-Url, X-Target-Method, justification, and exposes KeyveilResponse metadata', async () => {
    const mockFetch = createMockFetch((url, init) => {
      expect(url).toBe('http://localhost:4040/v1/proxy');
      expect(init?.method).toBe('POST');
      const headers = new Headers(init?.headers);
      expect(headers.get(KEYVEIL_HEADERS.TARGET_URL)).toBe(
        'https://api.stripe.com/v1/charges?limit=5',
      );
      expect(headers.get(KEYVEIL_HEADERS.TARGET_METHOD)).toBe('POST');
      expect(headers.get('authorization')).toBe('Bearer kvp_stripe_123');
      expect(headers.get(KEYVEIL_HEADERS.JUSTIFICATION)).toBe('Issue customer refund');
      expect(headers.get('content-type')).toBe('application/json');
      expect(init?.body).toBe(JSON.stringify({ amount: 500 }));

      return new Response(JSON.stringify({ id: 'ch_123', echo: '[REDACTED_BY_KEYVEIL]' }), {
        status: 200,
        headers: {
          'content-type': 'application/json',
          [KEYVEIL_HEADERS.REQUEST_ID]: 'req_abc',
          [KEYVEIL_HEADERS.DECISION]: 'redacted',
          [KEYVEIL_HEADERS.REDACTIONS]: '2',
        },
      });
    });

    const kv = new KeyveilClient({
      baseUrl: 'http://localhost:4040',
      token: 'kvp_stripe_123',
      fetchImpl: mockFetch,
    });

    const res = await kv.proxy('https://api.stripe.com/v1/charges', {
      method: 'POST',
      query: { limit: 5 },
      json: { amount: 500 },
      justification: 'Issue customer refund',
    });

    expect(res).toBeInstanceOf(KeyveilResponse);
    expect(res.status).toBe(200);
    expect(res.ok).toBe(true);
    expect(res.requestId).toBe('req_abc');
    expect(res.decision).toBe('redacted');
    expect(res.redactionsCount).toBe(2);
    expect(await res.json()).toEqual({ id: 'ch_123', echo: '[REDACTED_BY_KEYVEIL]' });
  });

  it('throws typed KeyveilProxyError on application/problem+json proxy denial and approval_required', async () => {
    const problem: ProblemDetails = {
      type: 'https://keyveil.dev/problems/approval_required',
      title: 'Human Approval Required',
      status: 403,
      detail: 'DELETE requests on Stripe require operator approval',
      code: 'approval_required',
      requestId: 'req_approval_1',
      approvalId: 'apr_999',
    };

    const mockFetch = createMockFetch(() =>
      new Response(JSON.stringify(problem), {
        status: 403,
        headers: {
          'content-type': 'application/problem+json',
          [KEYVEIL_HEADERS.REQUEST_ID]: 'req_approval_1',
          [KEYVEIL_HEADERS.DECISION]: 'approval_required',
          [KEYVEIL_HEADERS.ERROR]: 'approval_required',
          [KEYVEIL_HEADERS.APPROVAL_ID]: 'apr_999',
        },
      }),
    );

    const kv = new KeyveilClient({
      baseUrl: 'http://localhost:4040',
      token: 'kvp_123',
      fetchImpl: mockFetch,
    });

    let caught: unknown;
    try {
      await kv.proxy('https://api.stripe.com/v1/customers/cus_1', { method: 'DELETE' });
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(KeyveilProxyError);
    const proxyErr = caught as KeyveilProxyError;
    expect(proxyErr.status).toBe(403);
    expect(proxyErr.code).toBe('approval_required');
    expect(proxyErr.requestId).toBe('req_approval_1');
    expect(proxyErr.approvalId).toBe('apr_999');
    expect(proxyErr.isApprovalRequired).toBe(true);
    expect(proxyErr.problem).toEqual(problem);
  });

  it('preserves caller-supplied Authorization header in proxy() and sends token via X-Keyveil-Token', async () => {
    const mockFetch = createMockFetch((url, init) => {
      expect(url).toBe('http://localhost:4040/v1/proxy');
      const headers = new Headers(init?.headers);
      expect(headers.get('authorization')).toBe('Bearer {{vault:custom_api_key}}');
      expect(headers.get(KEYVEIL_HEADERS.TOKEN)).toBe('kvp_proxy_tok');
      expect(headers.get(KEYVEIL_HEADERS.TARGET_URL)).toBe('https://api.example.com/v1/data');
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: {
          'content-type': 'application/json',
          [KEYVEIL_HEADERS.DECISION]: 'allow',
          [KEYVEIL_HEADERS.REQUEST_ID]: 'req_custom_auth',
        },
      });
    });

    const kv = new KeyveilClient({
      baseUrl: 'http://localhost:4040',
      token: 'kvp_proxy_tok',
      fetchImpl: mockFetch,
    });

    const res = await kv.proxy('https://api.example.com/v1/data', {
      headers: { Authorization: 'Bearer {{vault:custom_api_key}}' },
    });
    expect(res.ok).toBe(true);
    expect(res.requestId).toBe('req_custom_auth');
  });

  it('throws KeyveilProxyError when X-Keyveil-Error header is present even with plain text body', async () => {
    const mockFetch = createMockFetch(() =>
      new Response('Host evil.com is not in allowedHosts', {
        status: 403,
        headers: {
          'content-type': 'text/plain',
          [KEYVEIL_HEADERS.ERROR]: 'host_not_allowed',
          [KEYVEIL_HEADERS.REQUEST_ID]: 'req_err_2',
        },
      }),
    );

    const kv = new KeyveilClient({
      baseUrl: 'http://localhost:4040',
      token: 'kvp_123',
      fetchImpl: mockFetch,
    });

    await expect(kv.proxy('https://evil.com/leak')).rejects.toMatchObject({
      name: 'KeyveilProxyError',
      status: 403,
      code: 'host_not_allowed',
      requestId: 'req_err_2',
    });
  });

  it('returns KeyveilResponse (does not throw) when upstream returns 404 application/problem+json after Keyveil allow', async () => {
    const mockFetch = createMockFetch(() =>
      new Response(JSON.stringify({ title: 'Not Found', status: 404 }), {
        status: 404,
        headers: {
          'content-type': 'application/problem+json',
          [KEYVEIL_HEADERS.DECISION]: 'allow',
          [KEYVEIL_HEADERS.REQUEST_ID]: 'req_up_404',
        },
      }),
    );

    const kv = new KeyveilClient({
      baseUrl: 'http://localhost:4040',
      token: 'kvp_123',
      fetchImpl: mockFetch,
    });

    const res = await kv.for('github').get('/repos/org/missing');
    expect(res.status).toBe(404);
    expect(res.ok).toBe(false);
    expect(res.decision).toBe('allow');
    expect(res.requestId).toBe('req_up_404');
  });

  it('supports route() and for() alias with GET/POST/PUT/PATCH/DELETE and custom vault Authorization header', async () => {
    const seen: Array<{ url: string; method: string; auth: string | null; kvToken: string | null }> = [];

    const mockFetch = createMockFetch((url, init) => {
      const headers = new Headers(init?.headers);
      seen.push({
        url,
        method: init?.method ?? 'GET',
        auth: headers.get('authorization'),
        kvToken: headers.get(KEYVEIL_HEADERS.TOKEN),
      });
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: {
          'content-type': 'application/json',
          [KEYVEIL_HEADERS.DECISION]: 'allow',
          [KEYVEIL_HEADERS.REQUEST_ID]: 'req_route',
        },
      });
    });

    const kv = new KeyveilClient({
      baseUrl: 'http://localhost:4040',
      token: 'kvp_gh_token',
      fetchImpl: mockFetch,
    });

    const gh = kv.route('github');
    const ghAlias = kv.for('github');
    expect(gh.baseUrl).toBe('http://localhost:4040/r/github');
    expect(ghAlias.baseUrl).toBe('http://localhost:4040/r/github');

    await gh.get('/user');
    await ghAlias.post('/repos/o/r/issues', { json: { title: 'Hi' } });
    await gh.put('/repos/o/r/topics', { json: { names: ['security'] } });
    await gh.patch('/repos/o/r/issues/1', { json: { state: 'closed' } });
    await gh.delete('/repos/o/r/labels/old');
    await gh.fetch('/custom', {
      headers: { Authorization: 'Bearer {{vault:github_pat}}' },
    });

    expect(seen.map((s) => `${s.method} ${s.url}`)).toEqual([
      'GET http://localhost:4040/r/github/user',
      'POST http://localhost:4040/r/github/repos/o/r/issues',
      'PUT http://localhost:4040/r/github/repos/o/r/topics',
      'PATCH http://localhost:4040/r/github/repos/o/r/issues/1',
      'DELETE http://localhost:4040/r/github/repos/o/r/labels/old',
      'GET http://localhost:4040/r/github/custom',
    ]);
    expect(seen[0].auth).toBe('Bearer kvp_gh_token');
    expect(seen[0].kvToken).toBeNull();
    // Custom Authorization header preserved and authenticated via X-Keyveil-Token
    expect(seen[5].auth).toBe('Bearer {{vault:github_pat}}');
    expect(seen[5].kvToken).toBe('kvp_gh_token');
  });

  it('provides drop-in OpenAI and Anthropic SDK configs', () => {
    const kv = new KeyveilClient({
      baseUrl: 'https://vault.example.com/',
      token: 'kvp_agent_xyz',
    });

    expect(kv.openAIConfig()).toEqual({
      baseURL: 'https://vault.example.com/r/openai/v1',
      apiKey: 'kvp_agent_xyz',
    });
    expect(kv.openAIConfig('openai-prod')).toEqual({
      baseURL: 'https://vault.example.com/r/openai-prod/v1',
      apiKey: 'kvp_agent_xyz',
    });
    expect(kv.anthropicConfig()).toEqual({
      baseURL: 'https://vault.example.com/r/anthropic',
      apiKey: 'kvp_agent_xyz',
    });
    expect(kv.anthropicConfig('claude-ci')).toEqual({
      baseURL: 'https://vault.example.com/r/claude-ci',
      apiKey: 'kvp_agent_xyz',
    });
  });

  it('builds safe child process env, strips KEYVEIL_MASTER_KEY and unrelated raw secrets, and honors preserveEnvKeys', () => {
    const kv = new KeyveilClient({
      baseUrl: 'http://localhost:4040',
      token: 'kvp_scoped_123',
    });

    const fakeMasterKey = `v1:${'a'.repeat(64)}`;
    const fakeMasterRing = `v2:${'b'.repeat(64)},v1:${'c'.repeat(64)}`;

    const childEnv = kv.buildChildEnv(
      [
        { provider: 'openai', routeSlug: 'openai-prod' },
        { provider: 'anthropic', routeSlug: 'claude', token: 'kvp_claude_456' },
        { tokenEnvKey: 'ACME_API_KEY', routeSlug: 'acme' },
      ],
      {
        baseEnv: {
          PATH: '/usr/bin',
          NODE_ENV: 'production',
          KEYVEIL_MASTER_KEY: fakeMasterKey,
          OPENAI_API_KEY: 'sk-proj-RAW-SECRET-MUST-NOT-LEAK',
          OPENAI_KEY: 'sk-proj-ALT-RAW-SECRET',
          ANTHROPIC_API_KEY: 'sk-ant-RAW-ANTHROPIC-SECRET',
          CLAUDE_API_KEY: 'sk-ant-ALT-RAW-ANTHROPIC',
          STRIPE_SECRET_KEY: 'sk_live_UNRELATED_STRIPE_SECRET_999',
          GITHUB_TOKEN: 'ghp_UNRELATED_GITHUB_TOKEN_123456789',
          DB_PASSWORD: 'super-secret-db-password',
          SIGNING_PRIVATE_KEY: '-----BEGIN PRIVATE KEY-----',
          DATABASE_URL: 'postgres://admin:topsecret@db.internal:5432/app',
          OTHER_API_KEY: 'raw-other-service-key',
          SNEAKY_VAR_WITH_PROVIDER_VALUE: 'sk-proj-HIDDEN_IN_WEIRD_VAR_NAME_12345',
          SNEAKY_VAR_WITH_RING_VALUE: fakeMasterRing,
          PUBLIC_TOKEN_FORMAT: 'jwt-v2',
          EXTRA_SECRET: 'super-secret-value',
        },
        stripKeys: ['EXTRA_SECRET'],
        // Even if someone attempts to preserve KEYVEIL_MASTER_KEY, it MUST still be stripped
        preserveEnvKeys: ['PUBLIC_TOKEN_FORMAT', 'KEYVEIL_MASTER_KEY'],
      },
    );

    expect(childEnv.PATH).toBe('/usr/bin');
    expect(childEnv.NODE_ENV).toBe('production');
    expect(childEnv.PUBLIC_TOKEN_FORMAT).toBe('jwt-v2');
    expect(childEnv.OPENAI_BASE_URL).toBe('http://localhost:4040/r/openai-prod/v1');
    expect(childEnv.OPENAI_API_KEY).toBe('kvp_scoped_123');
    expect(childEnv.OPENAI_KEY).toBeUndefined();
    expect(childEnv.ANTHROPIC_BASE_URL).toBe('http://localhost:4040/r/claude');
    expect(childEnv.ANTHROPIC_API_KEY).toBe('kvp_claude_456');
    expect(childEnv.CLAUDE_API_KEY).toBeUndefined();
    expect(childEnv.ACME_BASE_URL).toBe('http://localhost:4040/r/acme');
    expect(childEnv.ACME_API_KEY).toBe('kvp_scoped_123');

    // KEYVEIL_MASTER_KEY and all unrelated raw secrets MUST be stripped
    expect(childEnv.KEYVEIL_MASTER_KEY).toBeUndefined();
    expect(childEnv.STRIPE_SECRET_KEY).toBeUndefined();
    expect(childEnv.GITHUB_TOKEN).toBeUndefined();
    expect(childEnv.DB_PASSWORD).toBeUndefined();
    expect(childEnv.SIGNING_PRIVATE_KEY).toBeUndefined();
    expect(childEnv.DATABASE_URL).toBeUndefined();
    expect(childEnv.OTHER_API_KEY).toBeUndefined();
    expect(childEnv.SNEAKY_VAR_WITH_PROVIDER_VALUE).toBeUndefined();
    expect(childEnv.SNEAKY_VAR_WITH_RING_VALUE).toBeUndefined();
    expect(childEnv.EXTRA_SECRET).toBeUndefined();

    expect(childEnv.KEYVEIL_URL).toBe('http://localhost:4040');
    expect(childEnv.KEYVEIL_TOKEN).toBe('kvp_scoped_123');

    // Ensure no raw secret value appears anywhere in serialized env
    const serialized = JSON.stringify(childEnv);
    expect(serialized).not.toContain(fakeMasterKey);
    expect(serialized).not.toContain(fakeMasterRing);
    expect(serialized).not.toContain('RAW-SECRET');
    expect(serialized).not.toContain('RAW-ANTHROPIC');
    expect(serialized).not.toContain('UNRELATED_STRIPE');
    expect(serialized).not.toContain('UNRELATED_GITHUB');
    expect(serialized).not.toContain('topsecret');
    expect(serialized).not.toContain('HIDDEN_IN_WEIRD_VAR_NAME');
    expect(serialized).not.toContain('super-secret-value');
  });

  it('aborts request when timeoutMs expires', async () => {
    const mockFetch = createMockFetch((_url, init) => {
      return new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(init.signal?.reason ?? new Error('Aborted'));
        });
      });
    });

    const kv = new KeyveilClient({
      baseUrl: 'http://localhost:4040',
      token: 'kvp_123',
      defaultTimeoutMs: 25,
      fetchImpl: mockFetch,
    });

    await expect(kv.whoami()).rejects.toThrow(/timed out/i);
  });
});
