import { spawn } from 'node:child_process';
import { KeyveilClient, KeyveilProxyError } from '@keyveil/sdk';
import { getProviderTemplate } from '@keyveil/shared';
import {
  handleAgents,
  handleApprovals,
  handleGrants,
  handleKillSwitch,
  handleLogin,
  handleLogout,
  handleOrgs,
  handleProjects,
  handlePushImportEnv,
  handleRoutes,
  handleSecrets,
  type AdminCommandContext,
} from './admin-commands.js';
import { KeyveilAdminError } from './admin-client.js';
import { formatDoctorReport, runDoctor } from './doctor.js';
import { formatImportEnvResult, importEnvFile } from './import-env.js';
import { generateMasterKey } from './keygen.js';
import { formatLensReport, scanDirectoryForSecrets } from './lens.js';

export interface CliIO {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  env?: Record<string, string | undefined>;
  fetchImpl?: typeof fetch;
  nodeVersion?: string;
  readStdin?: () => Promise<string>;
}

async function defaultReadStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
}

const DEFAULT_IO: CliIO = {
  stdout: (text) => process.stdout.write(`${text}\n`),
  stderr: (text) => process.stderr.write(`${text}\n`),
  readStdin: defaultReadStdin,
};

export interface ParsedArgs {
  positionals: string[];
  flags: Record<string, string | boolean | string[]>;
  passthrough: string[];
}

export function parseArgv(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean | string[]> = {};
  const passthrough: string[] = [];

  const dashDashIdx = argv.indexOf('--');
  const mainArgs = dashDashIdx >= 0 ? argv.slice(0, dashDashIdx) : argv;
  if (dashDashIdx >= 0) {
    passthrough.push(...argv.slice(dashDashIdx + 1));
  }

  const multiValueFlags = new Set(['header', 'H', 'preserve-env', 'host']);
  const booleanFlags = new Set([
    'json',
    'help',
    'h',
    'version',
    'v',
    'dry-run',
    'stdin',
    'push',
    'create-route',
    'create-routes',
    'require-approval',
  ]);

  for (let i = 0; i < mainArgs.length; i++) {
    const arg = mainArgs[i];
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx >= 0) {
        const key = arg.slice(2, eqIdx);
        const val = arg.slice(eqIdx + 1);
        recordFlag(flags, key, val, multiValueFlags.has(key));
      } else {
        const key = arg.slice(2);
        if (booleanFlags.has(key)) {
          flags[key] = true;
        } else if (i + 1 < mainArgs.length && !mainArgs[i + 1].startsWith('--')) {
          recordFlag(flags, key, mainArgs[++i], multiValueFlags.has(key));
        } else {
          flags[key] = true;
        }
      }
    } else if (arg.startsWith('-') && arg.length === 2) {
      const key = arg.slice(1);
      if (booleanFlags.has(key)) {
        flags[key] = true;
      } else if (i + 1 < mainArgs.length) {
        recordFlag(flags, key, mainArgs[++i], multiValueFlags.has(key));
      } else {
        flags[key] = true;
      }
    } else {
      positionals.push(arg);
    }
  }

  return { positionals, flags, passthrough };
}

function recordFlag(
  flags: Record<string, string | boolean | string[]>,
  key: string,
  val: string,
  isMulti: boolean,
): void {
  if (isMulti) {
    const existing = flags[key];
    if (Array.isArray(existing)) {
      existing.push(val);
    } else if (typeof existing === 'string') {
      flags[key] = [existing, val];
    } else {
      flags[key] = [val];
    }
  } else {
    flags[key] = val;
  }
}

function getStringFlag(
  flags: Record<string, string | boolean | string[]>,
  ...keys: string[]
): string | undefined {
  for (const key of keys) {
    const val = flags[key];
    if (typeof val === 'string' && val.length > 0) return val;
  }
  return undefined;
}

function getBoolFlag(
  flags: Record<string, string | boolean | string[]>,
  ...keys: string[]
): boolean {
  return keys.some((k) => flags[k] === true || flags[k] === 'true');
}

function getArrayFlag(
  flags: Record<string, string | boolean | string[]>,
  ...keys: string[]
): string[] {
  const out: string[] = [];
  for (const key of keys) {
    const val = flags[key];
    if (Array.isArray(val)) out.push(...val);
    else if (typeof val === 'string') out.push(val);
  }
  return out;
}

export interface PrepareRunEnvInput {
  url: string;
  token: string;
  routeSlug: string;
  provider?: string;
  tokenEnvKey?: string;
  baseUrlEnvKey?: string;
  preserveEnvKeys?: string[];
  baseEnv?: Record<string, string | undefined>;
}

/**
 * Prepare a safe child process environment for `keyveil run`:
 * strips KEYVEIL_MASTER_KEY and all raw secret env vars from `baseEnv` and injects ONLY
 * the safe Keyveil Reverse Proxy base URL and `kvp_...` agent grant token.
 */
export function prepareRunEnv(input: PrepareRunEnvInput): Record<string, string> {
  const client = new KeyveilClient({
    baseUrl: input.url,
    token: input.token,
  });

  const providerId = input.provider?.toLowerCase();
  const tpl = providerId ? getProviderTemplate(providerId) : undefined;

  return client.buildChildEnv(
    [
      {
        provider: tpl?.id ?? (providerId === 'custom' ? 'custom' : undefined),
        routeSlug: input.routeSlug,
        tokenEnvKey: input.tokenEnvKey,
        baseUrlEnvKey: input.baseUrlEnvKey,
      },
    ],
    {
      baseEnv: input.baseEnv,
      preserveEnvKeys: input.preserveEnvKeys,
      includeKeyveilVars: true,
    },
  );
}

export function getHelpText(): string {
  return `Keyveil CLI — Zero-Exposure Secrets Vault & Credential-Injecting Proxy

Usage:
  keyveil <command> [options]

Admin / Control Plane Commands (require Operator Access Token kvo_...):
  login --url <url> --token <kvo_...> [--profile default] [--json]
      Authenticate against a Keyveil server and save profile (0600 permissions).
      Strictly refuses Data Plane agent tokens (kvp_...).

  logout [--profile default] [--json]
      Remove a saved server profile from ~/.keyveil/config.json.

  orgs ls [--json]
  orgs create <name> [--slug <slug>] [--description <desc>] [--json]
      List or create Organizations.

  projects ls [--org <id|slug>] [--json]
  projects create <name> --org <id|slug> [--slug <slug>] [--json]
      List or create Projects scoped to an Organization.

  secrets ls --project <id> [--env <env>] [--json]
  secrets add --project <id> --env <env> --name <name> --provider <provider>
              --auth-type <type> --host <host> (--value <val> | --stdin) [--create-route]
  secrets rotate <secretId> (--value <val> | --stdin) [--note <note>]
      Manage write-only vault secrets (use --stdin to keep values out of shell history).

  routes ls [--project <id>] [--env <env>] [--json]
      List Reverse Proxy routes (/r/<slug>).

  agents ls [--project <id>] [--json]
  agents create <name> --project <id> [--kind ai_agent|service|ci|human_cli] [--json]
      List or create Agent Identities.

  grants ls [--agent <id>] [--json]
  grants mint --agent <id> --secret <id> [--route <id>] [--max-uses <n>] [--rpm <n>] [--require-approval] [--json]
  grants revoke <grantId>
      Manage least-privilege Agent Grants (kvp_... tokens).

  approvals ls [--status pending] [--json]
  approvals approve <id> [--duration <mins>] [--note <note>]
  approvals deny <id> [--note <note>]
      Inspect and decide Human-in-the-Loop (HITL) approval requests.

  kill-switch <status|on|off> [--json]
      Inspect or toggle the Emergency Global Kill Switch.

Developer / Data Plane & Migration Commands:
  keygen [--version v1]
      Generate a cryptographically random KEYVEIL_MASTER_KEY (v1:<64-hex>).

  doctor [--url <url>] [--json]
      Check Node >= 24, KEYVEIL_MASTER_KEY, server /health, and kill switch state.

  lens [dir] [--json]
      Recursively scan .env* files for raw secrets (strictly masked output),
      identify providers, and print a migration checklist + suggested routes.

  import-env <file> [--out .env.keyveil] [--proxy-url http://localhost:4040]
             [--push --project <id> --env <env> [--create-routes]] [--json]
      Parse a .env file locally and write a zero-secret .env.keyveil template.
      With --push, uploads secrets write-only to Keyveil via your kvo_... profile.

  whoami [--url <url>] [--token <kvp_...>] [--json]
      Inspect the active agent identity and grant scope via /v1/agent/whoami.

  proxy-test [--url <url>] [--token <kvp_...>]
             (--target <url> | --route <slug> --path <path>)
             [--method GET] [--body <json>] [--header "K: V"] [--justification <text>] [--json]
      Execute a data-plane smoke test and print decision, request ID, redactions, and response.

  run [--url <url>] [--token <kvp_...>] --route <slug>
      [--provider openai|anthropic|github|stripe|resend|gemini|custom]
      [--token-env <VAR>] [--base-url-env <VAR>] [--preserve-env <VAR>] -- <cmd...>
      Spawn a child process with safe *_BASE_URL and kvp_... token in child env ONLY.

Environment overrides:
  KEYVEIL_SERVER_URL      Control Plane server URL (overrides saved profile)
  KEYVEIL_OPERATOR_TOKEN  Control Plane operator token (kvo_..., overrides saved profile)
  KEYVEIL_CONFIG_PATH     Custom path to CLI profile config (default: ~/.keyveil/config.json)
  KEYVEIL_URL             Data Plane Keyveil server URL (http://localhost:4040)
  KEYVEIL_TOKEN           Data Plane agent grant token (kvp_...)`;
}

export async function runCli(argv: string[], ioInput?: Partial<CliIO>): Promise<number> {
  const io: CliIO = {
    ...DEFAULT_IO,
    ...ioInput,
  };
  const env = io.env ?? process.env;

  if (argv.length === 0) {
    io.stdout(getHelpText());
    return 0;
  }

  const first = argv[0];
  if (first === '--help' || first === '-h' || first === 'help') {
    io.stdout(getHelpText());
    return 0;
  }
  if (first === '--version' || first === '-v') {
    io.stdout('keyveil 1.0.0');
    return 0;
  }

  const command = first;
  const parsed = parseArgv(argv.slice(1));
  if (getBoolFlag(parsed.flags, 'help', 'h')) {
    io.stdout(getHelpText());
    return 0;
  }

  const asJson = getBoolFlag(parsed.flags, 'json');
  const adminCtx: AdminCommandContext = {
    positionals: parsed.positionals,
    flags: parsed.flags,
    asJson,
    env,
    fetchImpl: io.fetchImpl,
    stdout: io.stdout,
    stderr: io.stderr,
    readStdin: io.readStdin ?? defaultReadStdin,
  };

  try {
    switch (command) {
      case 'login':
        return await handleLogin(adminCtx);
      case 'logout':
        return await handleLogout(adminCtx);
      case 'orgs':
        return await handleOrgs(adminCtx);
      case 'projects':
        return await handleProjects(adminCtx);
      case 'secrets':
        return await handleSecrets(adminCtx);
      case 'routes':
        return await handleRoutes(adminCtx);
      case 'agents':
        return await handleAgents(adminCtx);
      case 'grants':
        return await handleGrants(adminCtx);
      case 'approvals':
        return await handleApprovals(adminCtx);
      case 'kill-switch':
        return await handleKillSwitch(adminCtx);

      case 'keygen': {
        const version = getStringFlag(parsed.flags, 'version') ?? 'v1';
        const key = generateMasterKey(version);
        if (asJson) {
          io.stdout(JSON.stringify({ key, version }, null, 2));
        } else {
          io.stdout(key);
        }
        return 0;
      }

      case 'doctor': {
        const url = getStringFlag(parsed.flags, 'url') ?? env.KEYVEIL_URL;
        const report = await runDoctor({
          url,
          env,
          nodeVersion: io.nodeVersion,
          fetchImpl: io.fetchImpl,
        });
        io.stdout(formatDoctorReport(report, { json: asJson }));
        return report.ok ? 0 : 1;
      }

      case 'lens': {
        const targetDir = parsed.positionals[0] ?? '.';
        const report = await scanDirectoryForSecrets(targetDir);
        io.stdout(formatLensReport(report, { json: asJson }));
        return 0;
      }

      case 'import-env': {
        const inputFile = parsed.positionals[0];
        if (!inputFile) {
          io.stderr(
            'Error: missing required <file> argument. Usage: keyveil import-env <file> [--out .env.keyveil] [--push --project <id> --env <env>]',
          );
          return 1;
        }
        if (getBoolFlag(parsed.flags, 'push')) {
          return await handlePushImportEnv(inputFile, adminCtx);
        }
        const outPath = getStringFlag(parsed.flags, 'out');
        const proxyUrl =
          getStringFlag(parsed.flags, 'proxy-url') ?? env.KEYVEIL_URL ?? 'http://localhost:4040';
        const dryRun = getBoolFlag(parsed.flags, 'dry-run');
        const result = await importEnvFile(inputFile, { outPath, proxyUrl, dryRun });
        io.stdout(formatImportEnvResult(result, { json: asJson }));
        return 0;
      }

      case 'whoami': {
        const url = getStringFlag(parsed.flags, 'url') ?? env.KEYVEIL_URL;
        const token = getStringFlag(parsed.flags, 'token') ?? env.KEYVEIL_TOKEN;
        if (!url || !token) {
          io.stderr(
            'Error: --url and --token are required (or set KEYVEIL_URL and KEYVEIL_TOKEN).',
          );
          return 1;
        }
        const client = new KeyveilClient({
          baseUrl: url,
          token,
          fetchImpl: io.fetchImpl,
        });
        const info = await client.whoami();
        if (asJson) {
          io.stdout(JSON.stringify(info, null, 2));
        } else {
          io.stdout(`Agent:          ${info.agentName}`);
          io.stdout(`Route Slug:     ${info.routeSlug ?? '(explicit gateway / secret-bound)'}`);
          io.stdout(`Secret Alias:   ${info.secretAlias}`);
          io.stdout(`Allowed Hosts:  ${info.allowedHosts.join(', ')}`);
          io.stdout(`Allowed Methods:${info.allowedMethods.join(', ')}`);
          io.stdout(`Allowed Paths:  ${info.allowedPathGlobs.join(', ')}`);
          io.stdout(
            `Usage:          ${info.useCount}${info.maxUses !== null ? ` / ${info.maxUses}` : ' (unlimited)'}`,
          );
          io.stdout(`Expires At:     ${info.expiresAt ?? 'never'}`);
          io.stdout(`HITL Approval:  ${info.requireApproval ? 'required' : 'not required'}`);
        }
        return 0;
      }

      case 'proxy-test': {
        const url = getStringFlag(parsed.flags, 'url') ?? env.KEYVEIL_URL;
        const token = getStringFlag(parsed.flags, 'token') ?? env.KEYVEIL_TOKEN;
        const target = getStringFlag(parsed.flags, 'target');
        const route = getStringFlag(parsed.flags, 'route');
        const routePath = getStringFlag(parsed.flags, 'path') ?? '/';
        const method = (getStringFlag(parsed.flags, 'method') ?? 'GET').toUpperCase();
        const bodyRaw = getStringFlag(parsed.flags, 'body');
        const justification = getStringFlag(parsed.flags, 'justification');
        const rawHeaders = getArrayFlag(parsed.flags, 'header', 'H');

        if (!url || !token) {
          io.stderr(
            'Error: --url and --token are required (or set KEYVEIL_URL and KEYVEIL_TOKEN).',
          );
          return 1;
        }
        if ((!target && !route) || (target && route)) {
          io.stderr(
            'Error: specify either --target <url> OR --route <slug> [--path <path>].',
          );
          return 1;
        }

        const headers: Record<string, string> = {};
        for (const h of rawHeaders) {
          const idx = h.indexOf(':');
          if (idx > 0) {
            headers[h.slice(0, idx).trim()] = h.slice(idx + 1).trim();
          }
        }
        if (bodyRaw && !Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) {
          headers['content-type'] = 'application/json';
        }

        const client = new KeyveilClient({
          baseUrl: url,
          token,
          fetchImpl: io.fetchImpl,
        });

        const res = target
          ? await client.proxy(target, {
              method,
              headers,
              body: bodyRaw,
              justification,
            })
          : await client.route(route!).fetch(routePath, {
              method,
              headers,
              body: bodyRaw,
              justification,
            });

        const text = await res.text();
        const maxLen = 2000;
        const truncated = text.length > maxLen;
        const bodyPreview = truncated
          ? `${text.slice(0, maxLen)}\n... [truncated ${text.length - maxLen} chars]`
          : text;

        if (asJson) {
          io.stdout(
            JSON.stringify(
              {
                status: res.status,
                ok: res.ok,
                decision: res.decision,
                requestId: res.requestId,
                redactionsCount: res.redactionsCount,
                truncated,
                body: bodyPreview,
              },
              null,
              2,
            ),
          );
        } else {
          io.stdout(`Status:               ${res.status} ${res.statusText}`);
          io.stdout(`X-Keyveil-Decision:   ${res.decision ?? '(none)'}`);
          io.stdout(`X-Keyveil-Request-Id: ${res.requestId ?? '(none)'}`);
          io.stdout(`X-Keyveil-Redactions: ${res.redactionsCount}`);
          io.stdout('');
          io.stdout(bodyPreview);
        }
        return res.ok ? 0 : 1;
      }

      case 'run': {
        const url = getStringFlag(parsed.flags, 'url') ?? env.KEYVEIL_URL;
        const token = getStringFlag(parsed.flags, 'token') ?? env.KEYVEIL_TOKEN;
        const route = getStringFlag(parsed.flags, 'route');
        const provider = getStringFlag(parsed.flags, 'provider') ?? route;
        const tokenEnvKey = getStringFlag(parsed.flags, 'token-env');
        const baseUrlEnvKey = getStringFlag(parsed.flags, 'base-url-env');
        const preserveEnvKeys = getArrayFlag(parsed.flags, 'preserve-env');
        const cmdArgs = parsed.passthrough;

        if (!url || !token || !route) {
          io.stderr(
            'Error: --url, --token, and --route are required. Usage: keyveil run --url <url> --token <kvp_...> --route <slug> [--provider openai] -- <cmd...>',
          );
          return 1;
        }
        if (cmdArgs.length === 0) {
          io.stderr('Error: missing child command after `--`. Example: keyveil run ... -- node script.js');
          return 1;
        }

        const childEnv = prepareRunEnv({
          url,
          token,
          routeSlug: route,
          provider,
          tokenEnvKey,
          baseUrlEnvKey,
          preserveEnvKeys,
          baseEnv: env,
        });

        const [cmd, ...args] = cmdArgs;
        return await new Promise<number>((resolve) => {
          const child = spawn(cmd, args, {
            stdio: 'inherit',
            env: childEnv,
          });
          child.on('error', (err) => {
            io.stderr(`Failed to spawn "${cmd}": ${err.message}`);
            resolve(1);
          });
          child.on('exit', (code, signal) => {
            if (typeof code === 'number') {
              resolve(code);
            } else if (signal) {
              io.stderr(`Child process terminated by signal ${signal}`);
              resolve(1);
            } else {
              resolve(0);
            }
          });
        });
      }

      default:
        io.stderr(`Unknown command: "${command}". Run \`keyveil --help\` for usage.`);
        return 1;
    }
  } catch (err) {
    if (err instanceof KeyveilAdminError) {
      if (asJson) {
        io.stderr(
          JSON.stringify(
            {
              error: true,
              status: err.status,
              code: err.code,
              detail: err.detail,
            },
            null,
            2,
          ),
        );
      } else {
        const codePart = err.code ? ` ${err.code}` : '';
        io.stderr(`Keyveil API Error [${err.status}${codePart}]: ${err.detail}`);
      }
      return 1;
    }
    if (err instanceof KeyveilProxyError) {
      if (asJson) {
        io.stderr(
          JSON.stringify(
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
        );
      } else {
        io.stderr(`Keyveil Proxy Error [${err.status} ${err.code}]: ${err.problem.detail}`);
        if (err.requestId) io.stderr(`  Request ID:  ${err.requestId}`);
        if (err.approvalId) io.stderr(`  Approval ID: ${err.approvalId} (approve in Keyveil UI and retry)`);
      }
      return 1;
    }
    const msg = err instanceof Error ? err.message : String(err);
    io.stderr(`Error: ${msg}`);
    return 1;
  }
}
