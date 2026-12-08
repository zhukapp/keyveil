import { createInterface } from 'node:readline';
import type { Readable, Writable } from 'node:stream';
import { KeyveilClient, KeyveilProxyError } from '@keyveil/sdk';

export const MCP_PROTOCOL_VERSION = '2024-11-05';
const SUPPORTED_PROTOCOL_VERSIONS = new Set([
  '2024-11-05',
  '2025-03-26',
  '2025-06-18',
]);

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: JsonRpcErrorObject;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface McpToolCallResult {
  content: Array<{ type: 'text'; text: string }>;
  isError?: boolean;
}

export interface KeyveilMcpConfig {
  baseUrl: string;
  defaultToken?: string;
  tokens: Record<string, string>;
  fetchImpl?: typeof fetch;
  maxResponseChars?: number;
}

/**
 * Strictly Data-Plane-Only MCP tools.
 * ZERO control-plane, admin, secret-read, or vault-mutation tools are ever exposed.
 */
export const DATA_PLANE_TOOLS: readonly McpToolDefinition[] = Object.freeze([
  {
    name: 'keyveil_whoami',
    description:
      'Inspect the active Keyveil agent identity and granted proxy scope (allowed hosts, methods, path globs, usage counters, expiration, HITL approval status). Never reveals secret values.',
    inputSchema: {
      type: 'object',
      properties: {
        tokenAlias: {
          type: 'string',
          description:
            'Optional token alias from KEYVEIL_TOKENS when multiple scoped grants are configured.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'keyveil_proxy_request',
    description:
      'Call an upstream HTTP API through Keyveil without ever seeing raw credentials. Supports Drop-In Reverse Proxy (route + path) or Hardened Explicit Gateway (targetUrl). Responses are automatically scrubbed of secrets.',
    inputSchema: {
      type: 'object',
      properties: {
        route: {
          type: 'string',
          description:
            'Keyveil Reverse Proxy route slug (e.g. "openai", "github", "stripe"). Use with "path". Mutually exclusive with "targetUrl".',
        },
        path: {
          type: 'string',
          description:
            'Relative request path on the route (e.g. "/v1/models", "/repos/org/repo"). Defaults to "/".',
        },
        targetUrl: {
          type: 'string',
          description:
            'Full upstream https:// URL for Hardened Explicit Gateway (/v1/proxy) mode. Mutually exclusive with "route".',
        },
        method: {
          type: 'string',
          enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'],
          description: 'HTTP method (defaults to "GET").',
        },
        headers: {
          type: 'object',
          additionalProperties: { type: 'string' },
          description:
            'Optional upstream HTTP headers. Never pass raw credentials; Keyveil injects credentials automatically.',
        },
        body: {
          description:
            'Optional request body (string or JSON object; objects are serialized as application/json).',
        },
        justification: {
          type: 'string',
          description:
            'Optional human-readable reason sent as X-Keyveil-Justification for audit logs and HITL approval queues.',
        },
        tokenAlias: {
          type: 'string',
          description:
            'Optional alias key in KEYVEIL_TOKENS map. When omitted for route requests, KEYVEIL_TOKENS[route] is automatically selected if configured.',
        },
      },
      additionalProperties: false,
    },
  },
]);

const ALLOWED_HTTP_METHODS = new Set([
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
  'OPTIONS',
]);

export function parseMcpEnvConfig(
  env: Record<string, string | undefined> = process.env,
): KeyveilMcpConfig {
  const baseUrl = (env.KEYVEIL_URL ?? 'http://localhost:4040').trim().replace(/\/+$/, '');
  const defaultToken = env.KEYVEIL_TOKEN?.trim() || undefined;
  const tokens: Record<string, string> = {};

  if (env.KEYVEIL_TOKENS?.trim()) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(env.KEYVEIL_TOKENS);
    } catch {
      throw new Error('KEYVEIL_TOKENS must be a valid JSON object mapping route aliases to kvp_ tokens');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('KEYVEIL_TOKENS must be a JSON object (e.g. {"openai":"kvp_..."})');
    }
    for (const [alias, token] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof token === 'string' && token.trim()) {
        tokens[alias.trim()] = token.trim();
      }
    }
  }

  return {
    baseUrl,
    defaultToken,
    tokens,
  };
}

export class KeyveilMcpServer {
  private readonly baseUrl: string;
  private readonly defaultToken?: string;
  private readonly tokens: Record<string, string>;
  private readonly fetchImpl?: typeof fetch;
  private readonly maxResponseChars: number;

  constructor(config: KeyveilMcpConfig) {
    this.baseUrl = config.baseUrl.trim().replace(/\/+$/, '');
    this.defaultToken = config.defaultToken?.trim() || undefined;
    this.tokens = { ...config.tokens };
    this.fetchImpl = config.fetchImpl;
    this.maxResponseChars = config.maxResponseChars ?? 64_000;
  }

  async handleMessage(msg: JsonRpcRequest): Promise<JsonRpcResponse | null> {
    const isNotification = msg.id === undefined;

    if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      if (isNotification) return null;
      return {
        jsonrpc: '2.0',
        id: msg.id ?? null,
        error: { code: -32600, message: 'Invalid Request' },
      };
    }

    // Notifications produce no JSON-RPC response
    if (msg.method === 'notifications/initialized' || msg.method === 'notifications/cancelled') {
      return null;
    }
    if (isNotification) {
      return null;
    }

    const id = msg.id ?? null;

    try {
      switch (msg.method) {
        case 'initialize': {
          const requestedVersion =
            typeof msg.params?.protocolVersion === 'string'
              ? msg.params.protocolVersion
              : MCP_PROTOCOL_VERSION;
          const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.has(requestedVersion)
            ? requestedVersion
            : MCP_PROTOCOL_VERSION;
          return {
            jsonrpc: '2.0',
            id,
            result: {
              protocolVersion,
              capabilities: {
                tools: {
                  listChanged: false,
                },
              },
              serverInfo: {
                name: 'keyveil-mcp',
                version: '1.0.0',
              },
            },
          };
        }

        case 'ping':
          return { jsonrpc: '2.0', id, result: {} };

        case 'tools/list':
          return {
            jsonrpc: '2.0',
            id,
            result: {
              tools: DATA_PLANE_TOOLS,
            },
          };

        case 'tools/call': {
          const name = typeof msg.params?.name === 'string' ? msg.params.name : '';
          const args =
            msg.params?.arguments && typeof msg.params.arguments === 'object'
              ? (msg.params.arguments as Record<string, unknown>)
              : {};

          if (name === 'keyveil_whoami') {
            const result = await this.handleWhoami(args);
            return { jsonrpc: '2.0', id, result };
          }
          if (name === 'keyveil_proxy_request') {
            const result = await this.handleProxyRequest(args);
            return { jsonrpc: '2.0', id, result };
          }

          return {
            jsonrpc: '2.0',
            id,
            error: {
              code: -32602,
              message: `Unknown tool "${name}". Keyveil MCP exposes data-plane tools only (keyveil_whoami, keyveil_proxy_request).`,
            },
          };
        }

        default:
          return {
            jsonrpc: '2.0',
            id,
            error: {
              code: -32601,
              message: `Method not found: ${msg.method}`,
            },
          };
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        jsonrpc: '2.0',
        id,
        error: {
          code: -32603,
          message,
        },
      };
    }
  }

  async handleLine(line: string): Promise<string | null> {
    const trimmed = line.trim();
    if (!trimmed) return null;

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      const errResp: JsonRpcResponse = {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error: invalid JSON' },
      };
      return JSON.stringify(errResp);
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      const errResp: JsonRpcResponse = {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid Request' },
      };
      return JSON.stringify(errResp);
    }

    const response = await this.handleMessage(parsed as JsonRpcRequest);
    return response ? JSON.stringify(response) : null;
  }

  startStdio(input: Readable = process.stdin, output: Writable = process.stdout): void {
    const rl = createInterface({
      input,
      crlfDelay: Infinity,
    });

    // Process messages sequentially to preserve ordering over stdio
    let chain = Promise.resolve();
    rl.on('line', (line) => {
      chain = chain
        .then(async () => {
          const reply = await this.handleLine(line);
          if (reply !== null) {
            output.write(`${reply}\n`);
          }
        })
        .catch((err) => {
          process.stderr.write(
            `[keyveil-mcp] unhandled transport error: ${err instanceof Error ? err.message : String(err)}\n`,
          );
        });
    });
  }

  private resolveToken(tokenAlias?: string, routeHint?: string): string {
    if (tokenAlias) {
      const exact = this.tokens[tokenAlias];
      if (!exact) {
        const available = Object.keys(this.tokens);
        const hint =
          available.length > 0
            ? `Available aliases: ${available.join(', ')}.`
            : 'No KEYVEIL_TOKENS map is configured.';
        throw new Error(`Unknown tokenAlias "${tokenAlias}". ${hint}`);
      }
      return exact;
    }

    if (routeHint && this.tokens[routeHint]) {
      return this.tokens[routeHint];
    }

    if (this.defaultToken) {
      return this.defaultToken;
    }

    if (this.tokens.default) {
      return this.tokens.default;
    }

    const tokenValues = Object.values(this.tokens);
    if (tokenValues.length === 1) {
      return tokenValues[0];
    }

    throw new Error(
      'No Keyveil token available for this request. Set KEYVEIL_TOKEN or pass tokenAlias matching a key in KEYVEIL_TOKENS.',
    );
  }

  private createClient(token: string): KeyveilClient {
    return new KeyveilClient({
      baseUrl: this.baseUrl,
      token,
      fetchImpl: this.fetchImpl,
    });
  }

  private async handleWhoami(args: Record<string, unknown>): Promise<McpToolCallResult> {
    try {
      const tokenAlias =
        typeof args.tokenAlias === 'string' && args.tokenAlias.trim()
          ? args.tokenAlias.trim()
          : undefined;
      const token = this.resolveToken(tokenAlias);
      const client = this.createClient(token);
      const info = await client.whoami();

      const payload = {
        ...info,
        configuredTokenAliases: Object.keys(this.tokens),
      };
      return {
        content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
      };
    } catch (err) {
      return this.formatToolError(err);
    }
  }

  private async handleProxyRequest(args: Record<string, unknown>): Promise<McpToolCallResult> {
    try {
      const route =
        typeof args.route === 'string' && args.route.trim() ? args.route.trim() : undefined;
      const targetUrl =
        typeof args.targetUrl === 'string' && args.targetUrl.trim()
          ? args.targetUrl.trim()
          : undefined;
      const routePath = typeof args.path === 'string' ? args.path : '/';
      const method = (
        typeof args.method === 'string' && args.method.trim() ? args.method.trim() : 'GET'
      ).toUpperCase();
      const justification =
        typeof args.justification === 'string' && args.justification.trim()
          ? args.justification.trim()
          : undefined;
      const tokenAlias =
        typeof args.tokenAlias === 'string' && args.tokenAlias.trim()
          ? args.tokenAlias.trim()
          : undefined;

      if ((!route && !targetUrl) || (route && targetUrl)) {
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  error: true,
                  code: 'invalid_arguments',
                  detail:
                    'Provide either "route" (reverse proxy mode) OR "targetUrl" (explicit gateway mode), not both.',
                },
                null,
                2,
              ),
            },
          ],
        };
      }

      if (!ALLOWED_HTTP_METHODS.has(method)) {
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  error: true,
                  code: 'invalid_method',
                  detail: `Unsupported HTTP method "${method}".`,
                },
                null,
                2,
              ),
            },
          ],
        };
      }

      const headers: Record<string, string> = {};
      if (args.headers !== undefined) {
        if (typeof args.headers !== 'object' || args.headers === null || Array.isArray(args.headers)) {
          return {
            isError: true,
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  error: true,
                  code: 'invalid_headers',
                  detail: '"headers" must be a key-value string object.',
                }),
              },
            ],
          };
        }
        for (const [k, v] of Object.entries(args.headers as Record<string, unknown>)) {
          if (typeof v !== 'string') continue;
          const lower = k.trim().toLowerCase();
          // Strip internal Keyveil / gateway routing headers so callers cannot spoof them
          if (!lower || lower.startsWith('x-keyveil-') || lower.startsWith('x-target-')) {
            continue;
          }
          headers[k] = v;
        }
      }

      let bodyStr: string | undefined;
      let jsonBody: unknown;
      if (args.body !== undefined && args.body !== null) {
        if (typeof args.body === 'string') {
          bodyStr = args.body;
        } else {
          jsonBody = args.body;
        }
      }

      const token = this.resolveToken(tokenAlias, route);
      const client = this.createClient(token);

      const res = route
        ? await client.route(route).fetch(routePath, {
            method,
            headers,
            ...(jsonBody !== undefined ? { json: jsonBody } : bodyStr !== undefined ? { body: bodyStr } : {}),
            justification,
          })
        : await client.proxy(targetUrl!, {
            method,
            headers,
            ...(jsonBody !== undefined ? { json: jsonBody } : bodyStr !== undefined ? { body: bodyStr } : {}),
            justification,
          });

      const contentType = res.headers.get('content-type') ?? '';
      const rawText = await res.text();
      const truncated = rawText.length > this.maxResponseChars;
      const clipped = truncated ? rawText.slice(0, this.maxResponseChars) : rawText;

      let body: unknown = clipped;
      if (!truncated && contentType.toLowerCase().includes('application/json') && clipped.trim()) {
        try {
          body = JSON.parse(clipped);
        } catch {
          body = clipped;
        }
      }

      const output = {
        status: res.status,
        ok: res.ok,
        requestId: res.requestId,
        decision: res.decision,
        redactionsCount: res.redactionsCount,
        contentType,
        truncated,
        body,
      };

      return {
        content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
      };
    } catch (err) {
      return this.formatToolError(err);
    }
  }

  private formatToolError(err: unknown): McpToolCallResult {
    if (err instanceof KeyveilProxyError) {
      return {
        isError: true,
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                error: true,
                status: err.status,
                code: err.code,
                requestId: err.requestId,
                approvalId: err.approvalId,
                detail: err.problem.detail,
              },
              null,
              2,
            ),
          },
        ],
      };
    }

    return {
      isError: true,
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              error: true,
              code: 'mcp_execution_error',
              detail: err instanceof Error ? err.message : String(err),
            },
            null,
            2,
          ),
        },
      ],
    };
  }
}
