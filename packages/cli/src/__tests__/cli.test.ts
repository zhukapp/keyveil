import { mkdtemp, mkdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { KEYVEIL_HEADERS } from '@keyveil/shared';
import { prepareRunEnv, runCli } from '../commands.js';
import { loadCliConfig, saveProfile } from '../config.js';
import { runDoctor } from '../doctor.js';
import { importEnvFile } from '../import-env.js';
import { generateMasterKey, validateMasterKeyFormat } from '../keygen.js';
import { formatLensReport, scanDirectoryForSecrets } from '../lens.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'keyveil-cli-test-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

function createIo(overrides: Partial<Parameters<typeof runCli>[1]> = {}) {
  const out: string[] = [];
  const err: string[] = [];
  return {
    out,
    err,
    io: {
      stdout: (line: string) => out.push(line),
      stderr: (line: string) => err.push(line),
      ...overrides,
    },
  };
}

describe('@keyveil/cli', () => {
  describe('keygen', () => {
    it('generates cryptographically random v1:<64-hex> KEYVEIL_MASTER_KEY values', async () => {
      const a = generateMasterKey();
      const b = generateMasterKey();
      expect(a).toMatch(/^v1:[0-9a-f]{64}$/);
      expect(b).toMatch(/^v1:[0-9a-f]{64}$/);
      expect(a).not.toBe(b);

      const { out, io } = createIo();
      const code = await runCli(['keygen'], io);
      expect(code).toBe(0);
      expect(out[0]).toMatch(/^v1:[0-9a-f]{64}$/);

      const ring = `${generateMasterKey('v2')},${a}`;
      const validation = validateMasterKeyFormat(ring);
      expect(validation.valid).toBe(true);
      expect(validation.activeVersion).toBe('v2');
      expect(validation.versions).toEqual(['v2', 'v1']);
    });

    it('rejects malformed KEYVEIL_MASTER_KEY values', () => {
      expect(validateMasterKeyFormat('v1:too-short').valid).toBe(false);
      expect(validateMasterKeyFormat('').valid).toBe(false);
      const key = generateMasterKey('v1');
      expect(validateMasterKeyFormat(`${key},${key}`).valid).toBe(false);
    });
  });

  describe('lens', () => {
    it('recursively scans .env* files, skips node_modules/.git/dist, classifies providers, and NEVER leaks raw secrets', async () => {
      const root = await makeTempDir();

      const rawSecrets = {
        openai: 'sk-proj-ULTRASECRET9876543210abcdefOPENAI',
        anthropic: 'sk-ant-api03-SUPERSECRETANTHROPIC99887766',
        gemini: 'AIzaSyFakeSecretGeminiKeyValue1234567890',
        stripe: ['sk', 'live', '51FakeStripeLiveSecretKey9988776655'].join('_'),
        github: ['ghp', 'FakeGitHubPersonalAccessToken1234567890'].join('_'),
        resend: 're_FakeResendEmailApiKeyValue1234567890',
        slack: ['xoxb', '123456789012', '123456789012', 'FakeSlackBotToken'].join('-'),
      };

      await writeFile(
        path.join(root, '.env'),
        [
          '# App config',
          'PORT=3000',
          'NODE_ENV=development',
          `OPENAI_API_KEY=${rawSecrets.openai}`,
          `ANTHROPIC_API_KEY="${rawSecrets.anthropic}"`,
          `GEMINI_API_KEY=${rawSecrets.gemini}`,
          'ALREADY_SAFE={{vault:already_migrated}}',
          'PROXY_TOK=kvp_already_scoped_token_12345',
        ].join('\n'),
        'utf8',
      );

      await mkdir(path.join(root, 'apps/billing'), { recursive: true });
      await writeFile(
        path.join(root, 'apps/billing/.env.production'),
        [
          `STRIPE_SECRET_KEY=${rawSecrets.stripe}`,
          `GITHUB_TOKEN=${rawSecrets.github}`,
          `RESEND_API_KEY=${rawSecrets.resend}`,
          `SLACK_BOT_TOKEN=${rawSecrets.slack}`,
        ].join('\n'),
        'utf8',
      );

      // Ignored directories must NEVER be scanned
      for (const ignored of ['node_modules/pkg', '.git', 'dist']) {
        await mkdir(path.join(root, ignored), { recursive: true });
        await writeFile(
          path.join(root, ignored, '.env'),
          'OPENAI_API_KEY=sk-proj-IGNOREDDIRSECRET1234567890abcdef\n',
          'utf8',
        );
      }

      const report = await scanDirectoryForSecrets(root);
      expect(report.filesScanned).toBe(2);
      expect(report.findingsCount).toBe(7);

      const byProvider = new Map(report.findings.map((f) => [f.providerId, f]));
      expect(byProvider.get('openai')?.envKey).toBe('OPENAI_API_KEY');
      expect(byProvider.get('anthropic')?.envKey).toBe('ANTHROPIC_API_KEY');
      expect(byProvider.get('gemini')?.envKey).toBe('GEMINI_API_KEY');
      expect(byProvider.get('stripe')?.envKey).toBe('STRIPE_SECRET_KEY');
      expect(byProvider.get('github')?.envKey).toBe('GITHUB_TOKEN');
      expect(byProvider.get('resend')?.envKey).toBe('RESEND_API_KEY');
      expect(byProvider.get('slack')?.envKey).toBe('SLACK_BOT_TOKEN');

      expect(report.suggestedRoutes.length).toBe(7);
      expect(report.migrationChecklist.length).toBeGreaterThanOrEqual(4);

      const textOutput = formatLensReport(report);
      const jsonOutput = formatLensReport(report, { json: true });

      // SECURITY INVARIANT: ZERO raw secrets anywhere in text or JSON outputs!
      for (const secretValue of Object.values(rawSecrets)) {
        expect(textOutput).not.toContain(secretValue);
        expect(jsonOutput).not.toContain(secretValue);
      }
      expect(textOutput).not.toContain('IGNOREDDIRSECRET');
      expect(jsonOutput).not.toContain('IGNOREDDIRSECRET');

      // Also test CLI entrypoint invocation
      const { out, io } = createIo();
      const code = await runCli(['lens', root, '--json'], io);
      expect(code).toBe(0);
      const cliJson = out.join('\n');
      for (const secretValue of Object.values(rawSecrets)) {
        expect(cliJson).not.toContain(secretValue);
      }
    });

    it('detects KEYVEIL_MASTER_KEY by name and v<n>:<64hex> format without leaking plaintext', async () => {
      const root = await makeTempDir();
      const masterKey = generateMasterKey('v1');
      const rotatedRing = `${generateMasterKey('v2')},${masterKey}`;
      const customMasterKey = 'custom-master-secret-value-12345';

      await writeFile(
        path.join(root, '.env'),
        [
          `KEYVEIL_MASTER_KEY=${masterKey}`,
          `RENAMED_VAULT_RING=${rotatedRing}`,
          `SERVICE_MASTER_KEY=${customMasterKey}`,
          'KEYVEIL_MASTER_KEY_PLACEHOLDER=v1:REPLACE_WITH_OUTPUT_OF_KEYVEIL_KEYGEN',
        ].join('\n'),
        'utf8',
      );

      const report = await scanDirectoryForSecrets(root);
      expect(report.findingsCount).toBe(3);

      const byKey = new Map(report.findings.map((f) => [f.envKey, f]));
      expect(byKey.get('KEYVEIL_MASTER_KEY')?.matchReason).toBe('master_key_format');
      expect(byKey.get('RENAMED_VAULT_RING')?.matchReason).toBe('master_key_format');
      expect(byKey.get('SERVICE_MASTER_KEY')?.matchReason).toBe('env_key_pattern');

      const textOut = formatLensReport(report);
      const jsonOut = formatLensReport(report, { json: true });
      for (const raw of [masterKey, rotatedRing, customMasterKey]) {
        expect(textOut).not.toContain(raw);
        expect(jsonOut).not.toContain(raw);
      }
    });
  });

  describe('import-env', () => {
    it('creates clean .env.keyveil with *_BASE_URL and {{vault:<alias>}}, omits KEYVEIL_MASTER_KEY, and writes zero raw secrets', async () => {
      const root = await makeTempDir();
      const inputPath = path.join(root, '.env');
      const outPath = path.join(root, '.env.keyveil');

      const rawOpenAi = 'sk-proj-NEVERWRITETHISTODISK1234567890abcd';
      const rawAnthropic = 'sk-ant-api03-NEVERWRITETHISCLAUDE987654321';
      const rawMasterKey = generateMasterKey('v1');

      await writeFile(
        inputPath,
        [
          '# Core settings',
          'PORT=8080',
          `KEYVEIL_MASTER_KEY=${rawMasterKey}`,
          `OPENAI_API_KEY=${rawOpenAi}`,
          `ANTHROPIC_API_KEY=${rawAnthropic}`,
          'APP_NAME=keyveil-demo',
        ].join('\n'),
        'utf8',
      );

      const result = await importEnvFile(inputPath, {
        outPath,
        proxyUrl: 'http://localhost:4040',
      });

      expect(result.written).toBe(true);
      expect(result.secretsFound).toHaveLength(3);
      expect(result.nonSecretsPreserved).toBe(2);

      const writtenContent = await readFile(outPath, 'utf8');
      expect(writtenContent).toContain('PORT=8080');
      expect(writtenContent).toContain('APP_NAME=keyveil-demo');
      expect(writtenContent).toContain('OMITTED: KEYVEIL_MASTER_KEY');
      expect(writtenContent).toContain('OPENAI_BASE_URL=http://localhost:4040/r/openai/v1');
      expect(writtenContent).toContain('OPENAI_API_KEY={{vault:openai_api_key}}');
      expect(writtenContent).toContain('ANTHROPIC_BASE_URL=http://localhost:4040/r/anthropic');
      expect(writtenContent).toContain('ANTHROPIC_API_KEY={{vault:anthropic_api_key}}');

      // ZERO raw secrets (including KEYVEIL_MASTER_KEY) written to .env.keyveil or returned in summary
      expect(writtenContent).not.toContain(rawMasterKey);
      expect(writtenContent).not.toContain(rawOpenAi);
      expect(writtenContent).not.toContain(rawAnthropic);
      expect(JSON.stringify(result)).not.toContain(rawMasterKey);
      expect(JSON.stringify(result)).not.toContain(rawOpenAi);
      expect(JSON.stringify(result)).not.toContain(rawAnthropic);
    });
  });

  describe('doctor', () => {
    it('passes all checks when Node >= 24, KEYVEIL_MASTER_KEY valid, and /health is healthy', async () => {
      const mockFetch = vi.fn(async () =>
        new Response(
          JSON.stringify({
            ok: true,
            version: '1.0.0',
            initialized: true,
            globalKillSwitch: false,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
      ) as unknown as typeof fetch;

      const report = await runDoctor({
        url: 'http://localhost:4040',
        env: { KEYVEIL_MASTER_KEY: generateMasterKey('v1') },
        nodeVersion: 'v24.20.0',
        fetchImpl: mockFetch,
      });

      expect(report.ok).toBe(true);
      expect(report.summary.fail).toBe(0);
      expect(report.summary.warn).toBe(0);
      expect(report.summary.pass).toBe(4);
    });

    it('reports failures and warnings with actionable fixes when misconfigured or kill switch active', async () => {
      const mockFetch = vi.fn(async () =>
        new Response(
          JSON.stringify({
            ok: true,
            version: '1.0.0',
            initialized: true,
            globalKillSwitch: true,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
      ) as unknown as typeof fetch;

      const report = await runDoctor({
        url: 'http://localhost:4040',
        env: { KEYVEIL_MASTER_KEY: 'invalid-key' },
        nodeVersion: 'v20.11.0',
        fetchImpl: mockFetch,
      });

      expect(report.ok).toBe(false);
      expect(report.checks.find((c) => c.id === 'node-version')?.status).toBe('fail');
      expect(report.checks.find((c) => c.id === 'master-key')?.status).toBe('fail');
      expect(report.checks.find((c) => c.id === 'kill-switch')?.status).toBe('warn');
      for (const failed of report.checks.filter((c) => c.status !== 'pass')) {
        expect(failed.fix).toBeTruthy();
      }
    });
  });

  describe('whoami, proxy-test, and run', () => {
    it('runs whoami and proxy-test against mocked Keyveil server', async () => {
      const mockFetch = vi.fn(async (input: Parameters<typeof fetch>[0]) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url.endsWith('/v1/agent/whoami')) {
          return new Response(
            JSON.stringify({
              agentName: 'cli-tester',
              routeSlug: 'openai',
              secretAlias: 'openai_key',
              allowedHosts: ['api.openai.com'],
              allowedMethods: ['GET', 'POST'],
              allowedPathGlobs: ['/v1/*'],
              maxUses: 50,
              useCount: 1,
              expiresAt: null,
              requireApproval: false,
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
        return new Response(JSON.stringify({ data: ['gpt-4o'] }), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            [KEYVEIL_HEADERS.DECISION]: 'allow',
            [KEYVEIL_HEADERS.REQUEST_ID]: 'req_cli_1',
            [KEYVEIL_HEADERS.REDACTIONS]: '0',
          },
        });
      }) as unknown as typeof fetch;

      const who = createIo({ fetchImpl: mockFetch });
      expect(
        await runCli(
          ['whoami', '--url', 'http://localhost:4040', '--token', 'kvp_cli_token', '--json'],
          who.io,
        ),
      ).toBe(0);
      expect(JSON.parse(who.out.join('\n')).agentName).toBe('cli-tester');

      const testCmd = createIo({ fetchImpl: mockFetch });
      expect(
        await runCli(
          [
            'proxy-test',
            '--url',
            'http://localhost:4040',
            '--token',
            'kvp_cli_token',
            '--route',
            'openai',
            '--path',
            '/v1/models',
          ],
          testCmd.io,
        ),
      ).toBe(0);
      const output = testCmd.out.join('\n');
      expect(output).toContain('X-Keyveil-Decision:   allow');
      expect(output).toContain('X-Keyveil-Request-Id: req_cli_1');
      expect(output).toContain('gpt-4o');
    });

    it('prepareRunEnv injects safe *_BASE_URL & kvp_ token while stripping KEYVEIL_MASTER_KEY and raw secrets from child env', () => {
      const rawMaster = generateMasterKey('v1');
      const childEnv = prepareRunEnv({
        url: 'http://localhost:4040',
        token: 'kvp_run_token_123',
        routeSlug: 'openai-prod',
        provider: 'openai',
        preserveEnvKeys: ['CUSTOM_TOKEN_LABEL'],
        baseEnv: {
          PATH: '/usr/bin',
          KEYVEIL_MASTER_KEY: rawMaster,
          OPENAI_API_KEY: 'sk-proj-RAWSECRETINPARENTENV99999',
          OPENAI_KEY: 'sk-proj-ALTSECRET99999',
          STRIPE_SECRET_KEY: ['sk', 'live', 'UNRELATEDSECRET9999999999'].join('_'),
          DATABASE_URL: 'postgres://user:secretpass@localhost:5432/prod',
          CUSTOM_TOKEN_LABEL: 'safe-non-secret-label',
        },
      });

      expect(childEnv.OPENAI_BASE_URL).toBe('http://localhost:4040/r/openai-prod/v1');
      expect(childEnv.OPENAI_API_KEY).toBe('kvp_run_token_123');
      expect(childEnv.OPENAI_KEY).toBeUndefined();
      expect(childEnv.KEYVEIL_MASTER_KEY).toBeUndefined();
      expect(childEnv.STRIPE_SECRET_KEY).toBeUndefined();
      expect(childEnv.DATABASE_URL).toBeUndefined();
      expect(childEnv.CUSTOM_TOKEN_LABEL).toBe('safe-non-secret-label');
      expect(JSON.stringify(childEnv)).not.toContain(rawMaster);
      expect(JSON.stringify(childEnv)).not.toContain('RAWSECRETINPARENTENV');
      expect(JSON.stringify(childEnv)).not.toContain('UNRELATEDSECRET');
      expect(JSON.stringify(childEnv)).not.toContain('secretpass');
    });
  });

  describe('admin control plane CLI (kvo_ operator tokens & organizations)', () => {
    it('enforces 0700 dir / 0600 file permissions and refuses kvp_ & kvp_honey_ tokens on login', async () => {
      const root = await makeTempDir();
      const configPath = path.join(root, 'nested-dir', 'config.json');
      const mockFetch = vi.fn(async () => new Response('{}', { status: 200 })) as unknown as typeof fetch;

      // 1. Refuse kvp_ Data Plane token BEFORE hitting network
      const kvpAttempt = createIo({ env: { KEYVEIL_CONFIG_PATH: configPath }, fetchImpl: mockFetch });
      const kvpCode = await runCli(
        ['login', '--url', 'http://localhost:4040', '--token', 'kvp_agent_token_123456'],
        kvpAttempt.io,
      );
      expect(kvpCode).toBe(1);
      expect(kvpAttempt.err.join('\n')).toMatch(/Operator Access Token \(kvo_\.\.\.\)/i);
      expect(mockFetch).not.toHaveBeenCalled();

      // 2. Refuse kvp_honey_ token BEFORE hitting network
      const honeyAttempt = createIo({ env: { KEYVEIL_CONFIG_PATH: configPath }, fetchImpl: mockFetch });
      const honeyCode = await runCli(
        ['login', '--url', 'http://localhost:4040', '--token', 'kvp_honey_canary_123456'],
        honeyAttempt.io,
      );
      expect(honeyCode).toBe(1);
      expect(honeyAttempt.err.join('\n')).toMatch(/honey token/i);
      expect(mockFetch).not.toHaveBeenCalled();

      // 3. Succeed with mocked kvo_ token and verify 0700 dir + 0600 file permissions
      const kvoToken = 'kvo_0123456789abcdef0123456789abcdef0123456789abcdef';
      const authFetch = vi.fn(async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        expect(url).toBe('http://localhost:4040/api/v1/auth/status');
        expect(new Headers(init?.headers).get('authorization')).toBe(`Bearer ${kvoToken}`);
        return new Response(
          JSON.stringify({
            initialized: true,
            authenticated: true,
            authMethod: 'operator_token',
            user: {
              id: 'usr_1',
              email: 'admin@zhuk.dev',
              name: 'ZHUK Admin',
              role: 'admin',
              createdAt: '2026-01-01T00:00:00Z',
              lastLoginAt: null,
            },
            csrfToken: null,
            allowedOrgIds: ['org_zhuk'],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }) as unknown as typeof fetch;

      const okLogin = createIo({ env: { KEYVEIL_CONFIG_PATH: configPath }, fetchImpl: authFetch });
      const loginCode = await runCli(
        ['login', '--url', 'http://localhost:4040', '--token', kvoToken, '--profile', 'prod'],
        okLogin.io,
      );
      expect(loginCode).toBe(0);
      const loginText = okLogin.out.join('\n');
      expect(loginText).toContain('ZHUK Admin');
      expect(loginText).toContain('org_zhuk');
      // Never echo raw operator token in stdout
      expect(loginText).not.toContain(kvoToken);

      // Verify strict POSIX permissions (0700 directory, 0600 config file)
      const dirMode = (await stat(path.dirname(configPath))).mode & 0o777;
      const fileMode = (await stat(configPath)).mode & 0o777;
      expect(dirMode).toBe(0o700);
      expect(fileMode).toBe(0o600);

      const stored = await loadCliConfig({ KEYVEIL_CONFIG_PATH: configPath });
      expect(stored.profiles.prod?.serverUrl).toBe('http://localhost:4040');
      expect(stored.profiles.prod?.operatorToken).toBe(kvoToken);

      // 4. Logout removes saved profile cleanly
      const logoutRes = createIo({ env: { KEYVEIL_CONFIG_PATH: configPath } });
      expect(await runCli(['logout', '--profile', 'prod'], logoutRes.io)).toBe(0);
      const afterLogout = await loadCliConfig({ KEYVEIL_CONFIG_PATH: configPath });
      expect(afterLogout.profiles.prod).toBeUndefined();
    });

    it('manages orgs, projects, secrets (--stdin add/rotate), routes, agents, grants, approvals, and kill-switch', async () => {
      const root = await makeTempDir();
      const configPath = path.join(root, 'config.json');
      const kvoToken = 'kvo_fedcba9876543210fedcba9876543210fedcba9876543210';

      await saveProfile(
        'default',
        { serverUrl: 'http://localhost:4040', operatorToken: kvoToken },
        { KEYVEIL_CONFIG_PATH: configPath },
      );

      let killSwitchState = false;
      const calls: Array<{ method: string; url: string; body?: unknown }> = [];

      const mockFetch = vi.fn(async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const method = init?.method ?? 'GET';
        const body = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined;
        expect(new Headers(init?.headers).get('authorization')).toBe(`Bearer ${kvoToken}`);
        calls.push({ method, url, body });

        if (method === 'GET' && url.endsWith('/api/v1/organizations')) {
          return new Response(
            JSON.stringify({
              organizations: [
                {
                  id: 'org_1',
                  slug: 'zhuk',
                  name: 'ZHUK',
                  description: 'Primary org',
                  projectsCount: 2,
                  createdAt: '2026-01-01T00:00:00Z',
                  updatedAt: '2026-01-01T00:00:00Z',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (method === 'POST' && url.endsWith('/api/v1/organizations')) {
          return new Response(
            JSON.stringify({
              organization: {
                id: 'org_2',
                slug: body.slug ?? 'labs',
                name: body.name,
                description: body.description ?? '',
                createdAt: '2026-01-01T00:00:00Z',
                updatedAt: '2026-01-01T00:00:00Z',
              },
            }),
            { status: 201 },
          );
        }
        if (method === 'GET' && url.includes('/api/v1/projects')) {
          return new Response(
            JSON.stringify({
              projects: [
                {
                  id: 'proj_1',
                  organizationId: 'org_1',
                  organizationSlug: 'zhuk',
                  slug: 'core-api',
                  name: 'Core API',
                  description: '',
                  environments: ['dev', 'prod'],
                  createdAt: '2026-01-01T00:00:00Z',
                  updatedAt: '2026-01-01T00:00:00Z',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (method === 'POST' && url.endsWith('/api/v1/projects')) {
          return new Response(
            JSON.stringify({
              project: {
                id: 'proj_2',
                organizationId: body.organizationId,
                slug: body.slug ?? 'ai-workers',
                name: body.name,
                description: '',
                environments: ['dev', 'staging', 'prod'],
                createdAt: '2026-01-01T00:00:00Z',
                updatedAt: '2026-01-01T00:00:00Z',
              },
            }),
            { status: 201 },
          );
        }
        if (method === 'POST' && url.endsWith('/api/v1/secrets')) {
          return new Response(
            JSON.stringify({
              secret: {
                id: 'sec_1',
                projectId: body.projectId,
                environment: body.environment,
                folder: '/',
                name: body.name,
                alias: 'openai_prod',
                provider: body.provider,
                authType: body.authType,
                maskedPreview: 'sk-p••••9999',
                allowedHosts: body.allowedHosts,
                allowedLocations: { headers: ['authorization'], allowBody: false },
                tags: [],
                metadata: {},
                currentVersion: 1,
                healthStatus: 'unknown',
                lastError: null,
                lastUsedAt: null,
                expiresAt: null,
                rotationIntervalDays: null,
                isHoneyToken: false,
                createdBy: 'usr_1',
                createdAt: '2026-01-01T00:00:00Z',
                updatedAt: '2026-01-01T00:00:00Z',
              },
              route: {
                id: 'rt_1',
                slug: 'openai',
                upstreamBaseUrl: 'https://api.openai.com',
              },
            }),
            { status: 201 },
          );
        }
        if (method === 'GET' && url.endsWith('/api/v1/secrets/sec_1')) {
          return new Response(
            JSON.stringify({
              secret: {
                id: 'sec_1',
                name: 'OpenAI Prod',
                authType: 'bearer',
                provider: 'openai',
                allowedLocations: { headers: ['authorization'] },
              },
              versions: [],
            }),
            { status: 200 },
          );
        }
        if (method === 'POST' && url.endsWith('/api/v1/secrets/sec_1/rotate')) {
          return new Response(
            JSON.stringify({
              secret: {
                id: 'sec_1',
                name: 'OpenAI Prod',
                maskedPreview: 'sk-p••••new1',
                currentVersion: 2,
              },
            }),
            { status: 200 },
          );
        }
        if (method === 'GET' && url.includes('/api/v1/approvals')) {
          return new Response(
            JSON.stringify({
              approvals: [
                {
                  id: 'apr_1',
                  agentId: 'ag_1',
                  agentName: 'billing-bot',
                  grantId: 'gr_1',
                  routeId: 'rt_stripe',
                  routeSlug: 'stripe',
                  secretId: 'sec_stripe',
                  secretName: 'Stripe Live',
                  method: 'POST',
                  targetUrl: 'https://api.stripe.com/v1/refunds',
                  requestFingerprint: 'fp_1',
                  justification: 'Refund order #42',
                  status: 'pending',
                  grantDurationMinutes: null,
                  decidedBy: null,
                  decisionNote: null,
                  expiresAt: '2026-01-01T01:00:00Z',
                  createdAt: '2026-01-01T00:00:00Z',
                  decidedAt: null,
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (method === 'POST' && url.endsWith('/api/v1/approvals/apr_1/approve')) {
          return new Response(
            JSON.stringify({
              approval: {
                id: 'apr_1',
                status: 'approved',
                method: 'POST',
                targetUrl: 'https://api.stripe.com/v1/refunds',
                grantDurationMinutes: body.grantDurationMinutes ?? null,
              },
            }),
            { status: 200 },
          );
        }
        if (method === 'POST' && url.endsWith('/api/v1/approvals/apr_1/deny')) {
          return new Response(
            JSON.stringify({
              approval: {
                id: 'apr_1',
                status: 'denied',
                method: 'POST',
                targetUrl: 'https://api.stripe.com/v1/refunds',
              },
            }),
            { status: 200 },
          );
        }
        if (method === 'GET' && url.endsWith('/api/v1/system')) {
          return new Response(
            JSON.stringify({
              initialized: true,
              globalKillSwitch: killSwitchState,
              strictWriteOnly: true,
              maxBodyBytes: 1048576,
              defaultRateLimitRpm: 60,
              activeMasterKeyVersion: 'v1',
              masterKeyVersions: ['v1'],
              version: '1.0.0',
            }),
            { status: 200 },
          );
        }
        if (method === 'PATCH' && url.endsWith('/api/v1/system')) {
          killSwitchState = Boolean(body.globalKillSwitch);
          return new Response(
            JSON.stringify({
              initialized: true,
              globalKillSwitch: killSwitchState,
              strictWriteOnly: true,
              maxBodyBytes: 1048576,
              defaultRateLimitRpm: 60,
              activeMasterKeyVersion: 'v1',
              masterKeyVersions: ['v1'],
              version: '1.0.0',
            }),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify({ error: `Unhandled ${method} ${url}` }), {
          status: 404,
        });
      }) as unknown as typeof fetch;

      const baseEnv = { KEYVEIL_CONFIG_PATH: configPath };

      // Orgs ls & create
      const orgsLs = createIo({ env: baseEnv, fetchImpl: mockFetch });
      expect(await runCli(['orgs', 'ls', '--json'], orgsLs.io)).toBe(0);
      expect(JSON.parse(orgsLs.out.join('\n')).organizations[0].slug).toBe('zhuk');

      const orgsCreate = createIo({ env: baseEnv, fetchImpl: mockFetch });
      expect(await runCli(['orgs', 'create', 'ZHUK Labs', '--slug', 'labs', '--json'], orgsCreate.io)).toBe(0);
      expect(JSON.parse(orgsCreate.out.join('\n')).organization.slug).toBe('labs');

      // Projects ls & create (resolving --org slug -> org_1)
      const projCreate = createIo({ env: baseEnv, fetchImpl: mockFetch });
      expect(
        await runCli(['projects', 'create', 'AI Workers', '--org', 'zhuk', '--json'], projCreate.io),
      ).toBe(0);
      expect(JSON.parse(projCreate.out.join('\n')).project.organizationId).toBe('org_1');

      // Secrets add via --stdin (never leaks raw value in stdout!)
      const rawOpenAi = 'sk-proj-STDINSECRETVALUE99999999999999';
      const secAdd = createIo({
        env: baseEnv,
        fetchImpl: mockFetch,
        readStdin: async () => rawOpenAi,
      });
      expect(
        await runCli(
          [
            'secrets',
            'add',
            '--project',
            'proj_1',
            '--env',
            'prod',
            '--name',
            'OpenAI Prod',
            '--provider',
            'openai',
            '--auth-type',
            'bearer',
            '--host',
            'api.openai.com',
            '--stdin',
            '--create-route',
          ],
          secAdd.io,
        ),
      ).toBe(0);
      expect(secAdd.out.join('\n')).toContain('sk-p••••9999');
      expect(secAdd.out.join('\n')).not.toContain(rawOpenAi);

      // Secrets rotate via --stdin
      const rotatedSecret = 'sk-proj-ROTATEDSECRETVALUEnew1new1new1';
      const secRot = createIo({
        env: baseEnv,
        fetchImpl: mockFetch,
        readStdin: async () => rotatedSecret,
      });
      expect(
        await runCli(['secrets', 'rotate', 'sec_1', '--stdin', '--note', 'Q2 rotation'], secRot.io),
      ).toBe(0);
      expect(secRot.out.join('\n')).toContain('v2');
      expect(secRot.out.join('\n')).not.toContain(rotatedSecret);

      // Approvals ls, approve (with JIT duration), deny
      const aprLs = createIo({ env: baseEnv, fetchImpl: mockFetch });
      expect(await runCli(['approvals', 'ls', '--status', 'pending', '--json'], aprLs.io)).toBe(0);
      expect(JSON.parse(aprLs.out.join('\n')).approvals[0].id).toBe('apr_1');

      const aprApprove = createIo({ env: baseEnv, fetchImpl: mockFetch });
      expect(
        await runCli(
          ['approvals', 'approve', 'apr_1', '--duration', '30', '--note', 'LGTM'],
          aprApprove.io,
        ),
      ).toBe(0);
      expect(aprApprove.out.join('\n')).toContain('30m JIT window');

      const aprDeny = createIo({ env: baseEnv, fetchImpl: mockFetch });
      expect(await runCli(['approvals', 'deny', 'apr_1', '--note', 'No'], aprDeny.io)).toBe(0);
      expect(aprDeny.out.join('\n')).toContain('Denied request apr_1');

      // Kill switch status -> on -> off
      const ksOn = createIo({ env: baseEnv, fetchImpl: mockFetch });
      expect(await runCli(['kill-switch', 'on'], ksOn.io)).toBe(0);
      expect(ksOn.out.join('\n')).toContain('ACTIVE');

      const ksOff = createIo({ env: baseEnv, fetchImpl: mockFetch });
      expect(await runCli(['kill-switch', 'off', '--json'], ksOff.io)).toBe(0);
      expect(JSON.parse(ksOff.out.join('\n')).globalKillSwitch).toBe(false);
    });

    it('lists secrets, routes, agents, and mints/revokes grants', async () => {
      const kvoToken = 'kvo_aabbccddeeff00112233445566778899aabbccddeeff0011';
      const mockFetch = vi.fn(async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const method = init?.method ?? 'GET';
        const body = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined;

        if (method === 'GET' && url.includes('/api/v1/secrets')) {
          return new Response(
            JSON.stringify({
              secrets: [
                {
                  id: 'sec_1',
                  environment: 'prod',
                  alias: 'openai_prod',
                  maskedPreview: 'sk-p••••9999',
                  provider: 'openai',
                  authType: 'bearer',
                  healthStatus: 'healthy',
                  currentVersion: 1,
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (method === 'GET' && url.includes('/api/v1/routes')) {
          return new Response(
            JSON.stringify({
              routes: [
                {
                  id: 'rt_1',
                  slug: 'openai',
                  upstreamBaseUrl: 'https://api.openai.com',
                  enabled: true,
                  requireApproval: false,
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (method === 'GET' && url.includes('/api/v1/agents')) {
          return new Response(
            JSON.stringify({
              agents: [
                {
                  id: 'ag_1',
                  projectId: 'proj_1',
                  name: 'claude-code',
                  kind: 'ai_agent',
                  enabled: true,
                  killSwitch: false,
                  rateLimitRpm: 60,
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (method === 'POST' && url.endsWith('/api/v1/agents')) {
          return new Response(
            JSON.stringify({
              agent: {
                id: 'ag_2',
                projectId: body.projectId,
                name: body.name,
                kind: body.kind,
              },
            }),
            { status: 201 },
          );
        }
        if (method === 'GET' && url.includes('/api/v1/grants')) {
          return new Response(
            JSON.stringify({
              grants: [
                {
                  id: 'gr_1',
                  agentId: 'ag_1',
                  agentName: 'claude-code',
                  secretId: 'sec_1',
                  secretAlias: 'openai_prod',
                  tokenPrefix: 'kvp_1234abcd',
                  maxUses: 100,
                  useCount: 3,
                  enabled: true,
                  revokedAt: null,
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (method === 'POST' && url.endsWith('/api/v1/grants')) {
          return new Response(
            JSON.stringify({
              grant: { id: 'gr_2', tokenPrefix: 'kvp_minted01' },
              token: 'kvp_minted01_shown_once_token',
              snippets: {
                reverseProxyUrl: 'http://localhost:4040/r/openai',
                explicitGatewayUrl: 'http://localhost:4040/v1/proxy',
              },
            }),
            { status: 201 },
          );
        }
        if (method === 'POST' && url.endsWith('/api/v1/grants/gr_2/revoke')) {
          return new Response(
            JSON.stringify({
              grant: { id: 'gr_2', tokenPrefix: 'kvp_minted01', revokedAt: '2026-01-01T00:00:00Z' },
            }),
            { status: 200 },
          );
        }
        return new Response('not found', { status: 404 });
      }) as unknown as typeof fetch;

      const env = {
        KEYVEIL_SERVER_URL: 'http://localhost:4040',
        KEYVEIL_OPERATOR_TOKEN: kvoToken,
      };

      const secLs = createIo({ env, fetchImpl: mockFetch });
      expect(await runCli(['secrets', 'ls', '--project', 'proj_1', '--env', 'prod'], secLs.io)).toBe(0);
      expect(secLs.out.join('\n')).toContain('openai_prod');

      const rtLs = createIo({ env, fetchImpl: mockFetch });
      expect(await runCli(['routes', 'ls', '--project', 'proj_1'], rtLs.io)).toBe(0);
      expect(rtLs.out.join('\n')).toContain('/r/openai');

      const agLs = createIo({ env, fetchImpl: mockFetch });
      expect(await runCli(['agents', 'ls', '--project', 'proj_1'], agLs.io)).toBe(0);
      expect(agLs.out.join('\n')).toContain('claude-code');

      const agCreate = createIo({ env, fetchImpl: mockFetch });
      expect(
        await runCli(
          ['agents', 'create', 'cursor-agent', '--project', 'proj_1', '--kind', 'ai_agent'],
          agCreate.io,
        ),
      ).toBe(0);
      expect(agCreate.out.join('\n')).toContain('cursor-agent');

      const grLs = createIo({ env, fetchImpl: mockFetch });
      expect(await runCli(['grants', 'ls', '--agent', 'ag_1'], grLs.io)).toBe(0);
      expect(grLs.out.join('\n')).toContain('kvp_1234abcd');

      const grMint = createIo({ env, fetchImpl: mockFetch });
      expect(
        await runCli(
          [
            'grants',
            'mint',
            '--agent',
            'ag_1',
            '--secret',
            'sec_1',
            '--route',
            'rt_1',
            '--max-uses',
            '50',
            '--rpm',
            '30',
            '--require-approval',
          ],
          grMint.io,
        ),
      ).toBe(0);
      expect(grMint.out.join('\n')).toContain('kvp_minted01_shown_once_token');

      const grRevoke = createIo({ env, fetchImpl: mockFetch });
      expect(await runCli(['grants', 'revoke', 'gr_2'], grRevoke.io)).toBe(0);
      expect(grRevoke.out.join('\n')).toContain('Revoked grant gr_2');
    });

    it('import-env --push uploads secrets over kvo_ (excluding KEYVEIL_MASTER_KEY) and writes sanitized .env.keyveil', async () => {
      const root = await makeTempDir();
      const inputPath = path.join(root, '.env');
      const outPath = path.join(root, '.env.keyveil');
      const rawMaster = generateMasterKey('v1');
      const rawOpenAi = 'sk-proj-PUSHTOVAULTSECRET1234567890abcdef';
      const rawResend = 're_PushToVaultResendSecret1234567890';

      await writeFile(
        inputPath,
        [
          'PORT=4000',
          `KEYVEIL_MASTER_KEY=${rawMaster}`,
          `OPENAI_API_KEY=${rawOpenAi}`,
          `RESEND_API_KEY=${rawResend}`,
        ].join('\n'),
        'utf8',
      );

      let capturedPayload: Record<string, unknown> | null = null;
      const mockFetch = vi.fn(async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        expect(url).toBe('http://localhost:4040/api/v1/secrets/import-env');
        expect(init?.method).toBe('POST');
        capturedPayload = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            imported: [
              { id: 'sec_o', alias: 'openai_api_key', provider: 'openai', maskedPreview: 'sk-p••••cdef' },
              { id: 'sec_r', alias: 'resend_api_key', provider: 'resend', maskedPreview: 're_P••••7890' },
            ],
            routes: [
              { id: 'rt_o', slug: 'openai' },
              { id: 'rt_r', slug: 'resend' },
            ],
            sanitizedEnv: '',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }) as unknown as typeof fetch;

      const kvoToken = 'kvo_112233445566778811223344556677881122334455667788';
      const pushRes = createIo({
        env: {
          KEYVEIL_SERVER_URL: 'http://localhost:4040',
          KEYVEIL_OPERATOR_TOKEN: kvoToken,
        },
        fetchImpl: mockFetch,
      });

      const code = await runCli(
        [
          'import-env',
          inputPath,
          '--push',
          '--project',
          'proj_1',
          '--env',
          'prod',
          '--create-routes',
          '--out',
          outPath,
        ],
        pushRes.io,
      );

      expect(code).toBe(0);
      expect(capturedPayload).not.toBeNull();
      expect(capturedPayload!.projectId).toBe('proj_1');
      expect(capturedPayload!.environment).toBe('prod');
      expect(capturedPayload!.createDefaultRoutes).toBe(true);

      const pushedItems = capturedPayload!.items as Array<{ envKey: string }>;
      // KEYVEIL_MASTER_KEY must NEVER be uploaded into the vault
      expect(pushedItems.map((i) => i.envKey)).toEqual(['OPENAI_API_KEY', 'RESEND_API_KEY']);

      const written = await readFile(outPath, 'utf8');
      expect(written).toContain('PORT=4000');
      expect(written).toContain('OMITTED: KEYVEIL_MASTER_KEY');
      expect(written).toContain('OPENAI_BASE_URL=http://localhost:4040/r/openai/v1');
      expect(written).toContain('OPENAI_API_KEY={{vault:openai_api_key}}');
      expect(written).not.toContain(rawMaster);
      expect(written).not.toContain(rawOpenAi);
      expect(written).not.toContain(rawResend);

      const stdout = pushRes.out.join('\n');
      expect(stdout).toContain('Pushed 2 secrets write-only');
      expect(stdout).not.toContain(rawMaster);
      expect(stdout).not.toContain(rawOpenAi);
      expect(stdout).not.toContain(rawResend);
      expect(stdout).not.toContain(kvoToken);
    });
  });
});
