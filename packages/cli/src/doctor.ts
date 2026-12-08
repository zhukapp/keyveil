import { TOKEN_PREFIX } from '@keyveil/shared';
import { validateMasterKeyFormat } from './keygen.js';

export type DoctorCheckStatus = 'pass' | 'warn' | 'fail';

export interface DoctorCheck {
  id: string;
  name: string;
  status: DoctorCheckStatus;
  message: string;
  fix?: string;
}

export interface DoctorReport {
  ok: boolean;
  url: string;
  summary: {
    pass: number;
    warn: number;
    fail: number;
  };
  checks: DoctorCheck[];
}

export interface DoctorOptions {
  url?: string;
  env?: Record<string, string | undefined>;
  nodeVersion?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

interface HealthPayload {
  ok?: boolean;
  version?: string;
  initialized?: boolean;
  globalKillSwitch?: boolean;
}

function parseNodeMajor(version: string): number {
  const clean = version.replace(/^v/i, '');
  const major = Number.parseInt(clean.split('.')[0] ?? '0', 10);
  return Number.isFinite(major) ? major : 0;
}

export async function runDoctor(options: DoctorOptions = {}): Promise<DoctorReport> {
  const env = options.env ?? process.env;
  const nodeVersion = options.nodeVersion ?? process.version;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const timeoutMs = options.timeoutMs ?? 5000;
  const rawUrl = options.url ?? env.KEYVEIL_URL ?? 'http://localhost:4040';
  const url = rawUrl.trim().replace(/\/+$/, '') || 'http://localhost:4040';

  const checks: DoctorCheck[] = [];

  // 1. Node.js >= 24 check
  const major = parseNodeMajor(nodeVersion);
  if (major >= 24) {
    checks.push({
      id: 'node-version',
      name: 'Node.js Runtime (>= 24)',
      status: 'pass',
      message: `Node.js ${nodeVersion} detected (native node:sqlite & ES2024 supported)`,
    });
  } else {
    checks.push({
      id: 'node-version',
      name: 'Node.js Runtime (>= 24)',
      status: 'fail',
      message: `Node.js ${nodeVersion} is unsupported; Keyveil requires Node >= 24.0.0`,
      fix: 'Install and switch to Node 24: `nvm install 24 && nvm use 24` (or `fnm use 24`)',
    });
  }

  // 2. KEYVEIL_MASTER_KEY check
  const masterKeyResult = validateMasterKeyFormat(env.KEYVEIL_MASTER_KEY);
  if (masterKeyResult.valid) {
    checks.push({
      id: 'master-key',
      name: 'KEYVEIL_MASTER_KEY Format',
      status: 'pass',
      message: `Valid master key ring detected (active: ${masterKeyResult.activeVersion}, versions: ${masterKeyResult.versions.join(', ')})`,
    });
  } else if (!env.KEYVEIL_MASTER_KEY?.trim()) {
    checks.push({
      id: 'master-key',
      name: 'KEYVEIL_MASTER_KEY Format',
      status: 'warn',
      message: 'KEYVEIL_MASTER_KEY is not set in the current shell environment (required when running the Keyveil server locally)',
      fix: 'Generate and export a master key: `export KEYVEIL_MASTER_KEY="$(keyveil keygen)"`',
    });
  } else {
    checks.push({
      id: 'master-key',
      name: 'KEYVEIL_MASTER_KEY Format',
      status: 'fail',
      message: `Invalid KEYVEIL_MASTER_KEY: ${masterKeyResult.errors.join('; ')}`,
      fix: 'Generate a valid 256-bit key: `export KEYVEIL_MASTER_KEY="$(keyveil keygen)"`',
    });
  }

  // 3. Server /health connectivity + 4. Kill switch state
  let healthData: HealthPayload | null = null;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  if (typeof timer.unref === 'function') timer.unref();

  try {
    const res = await fetchImpl(`${url}/health`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    if (!res.ok) {
      checks.push({
        id: 'server-health',
        name: 'Keyveil Server /health',
        status: 'fail',
        message: `GET ${url}/health returned HTTP ${res.status}`,
        fix: `Check Keyveil server logs and verify the URL (${url}) is correct`,
      });
    } else {
      healthData = (await res.json()) as HealthPayload;
      if (healthData.ok) {
        if (healthData.initialized === false) {
          checks.push({
            id: 'server-health',
            name: 'Keyveil Server /health',
            status: 'warn',
            message: `Server reachable at ${url} (v${healthData.version ?? 'unknown'}), but initial admin setup is not completed yet`,
            fix: `Open ${url} in your browser to create the first admin account`,
          });
        } else {
          checks.push({
            id: 'server-health',
            name: 'Keyveil Server /health',
            status: 'pass',
            message: `Server healthy at ${url} (v${healthData.version ?? 'unknown'}, initialized)`,
          });
        }
      } else {
        checks.push({
          id: 'server-health',
          name: 'Keyveil Server /health',
          status: 'fail',
          message: `GET ${url}/health responded with ok=false`,
          fix: 'Inspect server logs and SQLite database permissions at KEYVEIL_DB_PATH',
        });
      }
    }
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    checks.push({
      id: 'server-health',
      name: 'Keyveil Server /health',
      status: 'fail',
      message: `Cannot reach ${url}/health (${reason})`,
      fix: 'Start Keyveil locally with `pnpm start` or via Docker with `docker compose up -d`',
    });
  } finally {
    clearTimeout(timer);
  }

  if (healthData) {
    if (healthData.globalKillSwitch === true) {
      checks.push({
        id: 'kill-switch',
        name: 'Emergency Global Kill Switch',
        status: 'warn',
        message: 'Global kill switch is ACTIVE — all data-plane proxy traffic is currently blocked',
        fix: `Disable the kill switch in the Keyveil Dashboard (${url}) or via PATCH /api/v1/system`,
      });
    } else if (healthData.globalKillSwitch === false) {
      checks.push({
        id: 'kill-switch',
        name: 'Emergency Global Kill Switch',
        status: 'pass',
        message: 'Global kill switch is OFF (proxy traffic permitted per policy)',
      });
    }
  } else {
    checks.push({
      id: 'kill-switch',
      name: 'Emergency Global Kill Switch',
      status: 'warn',
      message: 'Skipped kill switch inspection because /health was unreachable',
      fix: `Re-run \`keyveil doctor --url ${url}\` once the server is running`,
    });
  }

  // 5. Optional data-plane token format check (only if configured in env)
  if (env.KEYVEIL_TOKEN?.trim()) {
    const token = env.KEYVEIL_TOKEN.trim();
    if (token.startsWith(TOKEN_PREFIX) && token.length >= 16) {
      checks.push({
        id: 'agent-token',
        name: 'KEYVEIL_TOKEN Format',
        status: 'pass',
        message: `KEYVEIL_TOKEN is configured with valid ${TOKEN_PREFIX} prefix`,
      });
    } else {
      checks.push({
        id: 'agent-token',
        name: 'KEYVEIL_TOKEN Format',
        status: 'warn',
        message: `KEYVEIL_TOKEN does not start with expected "${TOKEN_PREFIX}" agent grant prefix`,
        fix: 'Mint an agent grant token in Keyveil Dashboard -> Agents & Tokens',
      });
    }
  }

  const summary = {
    pass: checks.filter((c) => c.status === 'pass').length,
    warn: checks.filter((c) => c.status === 'warn').length,
    fail: checks.filter((c) => c.status === 'fail').length,
  };

  return {
    ok: summary.fail === 0,
    url,
    summary,
    checks,
  };
}

export function formatDoctorReport(
  report: DoctorReport,
  options: { json?: boolean } = {},
): string {
  if (options.json) {
    return JSON.stringify(report, null, 2);
  }

  const lines: string[] = [];
  lines.push('Keyveil Doctor — Environment & Health Diagnostics');
  lines.push(`Target URL: ${report.url}`);
  lines.push('');

  for (const check of report.checks) {
    const tag = check.status.toUpperCase().padEnd(4);
    lines.push(`  [${tag}] ${check.name}`);
    lines.push(`         ${check.message}`);
    if (check.fix) {
      lines.push(`         Fix: ${check.fix}`);
    }
  }

  lines.push('');
  lines.push(
    `Summary: ${report.summary.pass} passed, ${report.summary.warn} warnings, ${report.summary.fail} failed`,
  );

  return lines.join('\n');
}
