import { PassThrough } from 'node:stream';
import { describe, expect, it, vi } from 'vitest';
import { KEYVEIL_HEADERS, type ProblemDetails } from '@keyveil/shared';
import {
  DATA_PLANE_TOOLS,
  KeyveilMcpServer,
  parseMcpEnvConfig,
  type JsonRpcResponse,
} from '../server.js';

function createMockFetch(
  handler: (url: string, init?: RequestInit) => Response | Promise<Response>,
): typeof fetch {
  return vi.fn(async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    return handler(url, init);
  }) as unknown as typeof fetch;
}

describe('@keyveil/mcp', () => {
  it('handles initialize, notifications/initialized, and ping over JSON-RPC 2.0', async () => {
    const server = new KeyveilMcpServer({
      baseUrl: 'http://localhost:4040',
      defaultToken: 'kvp_mcp_default',
      tokens: {},
    });

    const initReply = await server.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2024-11-05' },
    });

    expect(initReply).toEqual({
      jsonrpc: '2.0',
      id: 1,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'keyveil-mcp', version: '1.0.0' },
      },
    });

    // Notifications must not produce a JSON-RPC reply
    const notifReply = await server.handleMessage({
      jsonrpc: '2.0',
      method: 'notifications/initialized',
    });
    expect(notifReply).toBeNull();

    const pingReply = await server.handleMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'ping',
    });
    expect(pingReply).toEqual({ jsonrpc: '2.0', id: 2, result: {} });
  });

  it('tools/list exposes ONLY the 2 safe data-plane tools and ZERO admin/vault mutation tools', async () => {
    const server = new KeyveilMcpServer({
      baseUrl: 'http://localhost:4040',
      defaultToken: 'kvp_mcp_default',
      tokens: {},
    });

    const listReply = await server.handleMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/list',
    });

    const tools = (listReply?.result as { tools: typeof DATA_PLANE_TOOLS }).tools;
    expect(tools).toHaveLength(2);
    expect(tools.map((t) => t.name)).toEqual(['keyveil_whoami', 'keyveil_proxy_request']);

    // Assert NO admin/control-plane/secret-mutation tool names exist
    for (const tool of tools) {
      expect(tool.name).not.toMatch(/secret|create|delete|rotate|admin|vault|grant|revoke/i);
    }

    // Attempting to call an admin tool is strictly rejected
    const forbiddenReply = await server.handleMessage({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'create_secret', arguments: {} },
    });
    expect(forbiddenReply?.error?.code).toBe(-32602);
    expect(forbiddenReply?.error?.message).toMatch(/data-plane tools only/i);
  });

  it('calls keyveil_whoami and keyveil_proxy_request (both reverse proxy and explicit gateway) using KEYVEIL_TOKENS', async () => {
    const seenAuth: string[] = [];

    const mockFetch = createMockFetch((url, init) => {
      const headers = new Headers(init?.headers);
      seenAuth.push(`${url} :: ${headers.get('authorization')}`);

      if (url === 'http://localhost:4040/v1/agent/whoami') {
        return new Response(
          JSON.stringify({
            agentName: 'claude-code',
            routeSlug: 'github',
            secretAlias: 'github_pat',
            allowedHosts: ['api.github.com'],
            allowedMethods: ['GET'],
            allowedPathGlobs: ['/repos/**'],
            maxUses: null,
            useCount: 7,
            expiresAt: null,
            requireApproval: false,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }

      if (url === 'http://localhost:4040/r/github/repos/acme/app') {
        return new Response(
          JSON.stringify({ full_name: 'acme/app', note: '[REDACTED_BY_KEYVEIL]' }),
          {
            status: 200,
            headers: {
              'content-type': 'application/json',
              [KEYVEIL_HEADERS.REQUEST_ID]: 'req_mcp_gh',
              [KEYVEIL_HEADERS.DECISION]: 'redacted',
              [KEYVEIL_HEADERS.REDACTIONS]: '1',
            },
          },
        );
      }

      if (url === 'http://localhost:4040/v1/proxy') {
        expect(headers.get(KEYVEIL_HEADERS.TARGET_URL)).toBe('https://api.stripe.com/v1/balance');
        expect(headers.get(KEYVEIL_HEADERS.TARGET_METHOD)).toBe('GET');
        expect(headers.get(KEYVEIL_HEADERS.JUSTIFICATION)).toBe('Check merchant balance');
        return new Response(JSON.stringify({ available: [{ amount: 4200, currency: 'usd' }] }), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            [KEYVEIL_HEADERS.REQUEST_ID]: 'req_mcp_stripe',
            [KEYVEIL_HEADERS.DECISION]: 'allow',
            [KEYVEIL_HEADERS.REDACTIONS]: '0',
          },
        });
      }

      return new Response('unexpected', { status: 500 });
    });

    const parsedEnv = parseMcpEnvConfig({
      KEYVEIL_URL: 'http://localhost:4040',
      KEYVEIL_TOKEN: 'kvp_default_tok',
      KEYVEIL_TOKENS: JSON.stringify({
        github: 'kvp_github_tok',
        stripe: 'kvp_stripe_tok',
      }),
    });

    const server = new KeyveilMcpServer({ ...parsedEnv, fetchImpl: mockFetch });

    // 1. keyveil_whoami with explicit tokenAlias
    const whoamiReply = await server.handleMessage({
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: { name: 'keyveil_whoami', arguments: { tokenAlias: 'github' } },
    });
    const whoamiText = (whoamiReply?.result as { content: Array<{ text: string }> }).content[0].text;
    const whoamiJson = JSON.parse(whoamiText);
    expect(whoamiJson.agentName).toBe('claude-code');
    expect(whoamiJson.configuredTokenAliases).toEqual(['github', 'stripe']);
    // Token values must NEVER appear in MCP output
    expect(whoamiText).not.toContain('kvp_github_tok');
    expect(whoamiText).not.toContain('kvp_stripe_tok');

    // 2. Reverse proxy route call (automatically picks KEYVEIL_TOKENS['github'])
    const ghReply = await server.handleMessage({
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: {
        name: 'keyveil_proxy_request',
        arguments: { route: 'github', path: '/repos/acme/app', method: 'GET' },
      },
    });
    const ghBody = JSON.parse(
      (ghReply?.result as { content: Array<{ text: string }> }).content[0].text,
    );
    expect(ghBody.status).toBe(200);
    expect(ghBody.requestId).toBe('req_mcp_gh');
    expect(ghBody.decision).toBe('redacted');
    expect(ghBody.redactionsCount).toBe(1);
    expect(ghBody.body.full_name).toBe('acme/app');

    // 3. Explicit Gateway call with tokenAlias + justification
    const stripeReply = await server.handleMessage({
      jsonrpc: '2.0',
      id: 12,
      method: 'tools/call',
      params: {
        name: 'keyveil_proxy_request',
        arguments: {
          targetUrl: 'https://api.stripe.com/v1/balance',
          method: 'GET',
          tokenAlias: 'stripe',
          justification: 'Check merchant balance',
        },
      },
    });
    const stripeBody = JSON.parse(
      (stripeReply?.result as { content: Array<{ text: string }> }).content[0].text,
    );
    expect(stripeBody.status).toBe(200);
    expect(stripeBody.requestId).toBe('req_mcp_stripe');
    expect(stripeBody.decision).toBe('allow');
    expect(stripeBody.body.available[0].amount).toBe(4200);

    expect(seenAuth).toEqual([
      'http://localhost:4040/v1/agent/whoami :: Bearer kvp_github_tok',
      'http://localhost:4040/r/github/repos/acme/app :: Bearer kvp_github_tok',
      'http://localhost:4040/v1/proxy :: Bearer kvp_stripe_tok',
    ]);
  });

  it('strips caller-supplied x-keyveil-* and x-target-* headers before invoking KeyveilClient', async () => {
    let capturedHeaders: Headers | null = null;

    const mockFetch = createMockFetch((_url, init) => {
      capturedHeaders = new Headers(init?.headers);
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: {
          'content-type': 'application/json',
          [KEYVEIL_HEADERS.REQUEST_ID]: 'req_hdr_strip',
          [KEYVEIL_HEADERS.DECISION]: 'allow',
        },
      });
    });

    const server = new KeyveilMcpServer({
      baseUrl: 'http://localhost:4040',
      defaultToken: 'kvp_real_mcp_token',
      tokens: {},
      fetchImpl: mockFetch,
    });

    const reply = await server.handleMessage({
      jsonrpc: '2.0',
      id: 25,
      method: 'tools/call',
      params: {
        name: 'keyveil_proxy_request',
        arguments: {
          route: 'github',
          path: '/user',
          method: 'GET',
          headers: {
            Accept: 'application/vnd.github+json',
            'X-Custom-Trace': 'trace-123',
            'X-Keyveil-Token': 'kvp_spoofed_token',
            'x-keyveil-csrf': 'spoofed-csrf',
            'X-Keyveil-Justification': 'spoofed-justification',
            'X-Target-Url': 'https://evil.example/steal',
            'x-target-method': 'DELETE',
          },
        },
      },
    });

    expect((reply?.result as { isError?: boolean }).isError).toBeUndefined();
    expect(capturedHeaders).not.toBeNull();
    expect(capturedHeaders!.get('accept')).toBe('application/vnd.github+json');
    expect(capturedHeaders!.get('x-custom-trace')).toBe('trace-123');
    expect(capturedHeaders!.get('authorization')).toBe('Bearer kvp_real_mcp_token');
    expect(capturedHeaders!.get('x-keyveil-token')).toBeNull();
    expect(capturedHeaders!.get('x-keyveil-csrf')).toBeNull();
    expect(capturedHeaders!.get('x-keyveil-justification')).toBeNull();
    expect(capturedHeaders!.get('x-target-url')).toBeNull();
    expect(capturedHeaders!.get('x-target-method')).toBeNull();
  });

  it('surfaces KeyveilProxyError (e.g. HITL approval_required) cleanly as structured isError MCP result', async () => {
    const problem: ProblemDetails = {
      type: 'https://keyveil.dev/problems/approval_required',
      title: 'Approval Required',
      status: 403,
      detail: 'Refund requires operator approval',
      code: 'approval_required',
      requestId: 'req_hitl_1',
      approvalId: 'apr_456',
    };

    const mockFetch = createMockFetch(() =>
      new Response(JSON.stringify(problem), {
        status: 403,
        headers: {
          'content-type': 'application/problem+json',
          [KEYVEIL_HEADERS.DECISION]: 'approval_required',
          [KEYVEIL_HEADERS.APPROVAL_ID]: 'apr_456',
          [KEYVEIL_HEADERS.REQUEST_ID]: 'req_hitl_1',
        },
      }),
    );

    const server = new KeyveilMcpServer({
      baseUrl: 'http://localhost:4040',
      defaultToken: 'kvp_tok',
      tokens: {},
      fetchImpl: mockFetch,
    });

    const reply = await server.handleMessage({
      jsonrpc: '2.0',
      id: 20,
      method: 'tools/call',
      params: {
        name: 'keyveil_proxy_request',
        arguments: {
          route: 'stripe',
          path: '/v1/refunds',
          method: 'POST',
          body: { charge: 'ch_123' },
        },
      },
    });

    const toolRes = reply?.result as { isError: boolean; content: Array<{ text: string }> };
    expect(toolRes.isError).toBe(true);
    const detail = JSON.parse(toolRes.content[0].text);
    expect(detail.code).toBe('approval_required');
    expect(detail.approvalId).toBe('apr_456');
    expect(detail.requestId).toBe('req_hitl_1');
  });

  it('streams newline-delimited JSON-RPC over stdio streams cleanly', async () => {
    const server = new KeyveilMcpServer({
      baseUrl: 'http://localhost:4040',
      defaultToken: 'kvp_tok',
      tokens: {},
    });

    const input = new PassThrough();
    const output = new PassThrough();
    const chunks: string[] = [];
    output.on('data', (buf) => chunks.push(buf.toString('utf8')));

    server.startStdio(input, output);
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' })}\n`);
    input.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })}\n`);
    input.end();

    await new Promise((resolve) => setTimeout(resolve, 30));

    const lines = chunks.join('').trim().split('\n');
    expect(lines).toHaveLength(2);
    const first = JSON.parse(lines[0]) as JsonRpcResponse;
    const second = JSON.parse(lines[1]) as JsonRpcResponse;
    expect(first.id).toBe(1);
    expect(second.id).toBe(2);
    expect((second.result as { tools: unknown[] }).tools).toHaveLength(2);
  });
});
