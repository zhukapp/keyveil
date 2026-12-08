import { chmod, mkdir, readFile, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  HONEY_TOKEN_PREFIX,
  OPERATOR_TOKEN_PREFIX,
  TOKEN_PREFIX,
} from '@keyveil/shared';

export interface CliProfile {
  serverUrl: string;
  operatorToken: string;
  operatorName?: string;
  operatorEmail?: string;
  operatorRole?: string;
  allowedOrgIds?: string[] | null;
  updatedAt: string;
}

export interface KeyveilCliConfig {
  version: 1;
  defaultProfile: string;
  profiles: Record<string, CliProfile>;
}

export interface ResolvedAdminConnection {
  serverUrl: string;
  operatorToken: string;
  profileName: string;
  source: 'flags' | 'env' | 'profile';
}

const EMPTY_CONFIG: KeyveilCliConfig = {
  version: 1,
  defaultProfile: 'default',
  profiles: {},
};

export function resolveConfigPath(
  env: Record<string, string | undefined> = process.env,
): string {
  const override = env.KEYVEIL_CONFIG_PATH?.trim();
  if (override) {
    return path.resolve(override);
  }
  return path.join(os.homedir(), '.keyveil', 'config.json');
}

export function normalizeServerUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Server URL must be non-empty (e.g. http://localhost:4040)');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid server URL: "${raw}"`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(
      `Server URL must use http:// or https:// (got "${parsed.protocol}")`,
    );
  }
  return trimmed.replace(/\/+$/, '');
}

/**
 * Hard safety check enforcing Keyveil's Control-Plane / Data-Plane split:
 * Control Plane CLI authentication MUST use an Operator Access Token (`kvo_...`)
 * and MUST refuse Data Plane agent proxy tokens (`kvp_...` / `kvp_honey_...`).
 */
export function assertOperatorToken(rawToken: string): string {
  const token = rawToken.trim();
  if (!token) {
    throw new Error(
      'Missing operator token. Mint an Operator Access Token (kvo_...) in Keyveil Web UI -> Settings & RBAC -> Operator Access Tokens.',
    );
  }

  if (token.startsWith(HONEY_TOKEN_PREFIX) || token.startsWith(TOKEN_PREFIX)) {
    const kind = token.startsWith(HONEY_TOKEN_PREFIX)
      ? 'honey token (kvp_honey_...)'
      : 'Data Plane agent token (kvp_...)';
    throw new Error(
      `Refused ${kind}: Control Plane CLI commands require an Operator Access Token (kvo_...), NOT a Data Plane agent proxy token. Mint a kvo_... token in Keyveil Web UI -> Settings & RBAC -> Operator Access Tokens.`,
    );
  }

  if (!token.startsWith(OPERATOR_TOKEN_PREFIX)) {
    throw new Error(
      `Invalid operator token: expected prefix "${OPERATOR_TOKEN_PREFIX}". Control Plane CLI requires an Operator Access Token (kvo_...) from Keyveil Web UI -> Settings & RBAC -> Operator Access Tokens.`,
    );
  }

  return token;
}

export async function loadCliConfig(
  env: Record<string, string | undefined> = process.env,
): Promise<KeyveilCliConfig> {
  const configPath = resolveConfigPath(env);
  try {
    const raw = await readFile(configPath, 'utf8');
    const parsed = JSON.parse(raw) as Partial<KeyveilCliConfig>;
    if (!parsed || typeof parsed !== 'object') {
      return { ...EMPTY_CONFIG, profiles: {} };
    }
    return {
      version: 1,
      defaultProfile:
        typeof parsed.defaultProfile === 'string' && parsed.defaultProfile.trim()
          ? parsed.defaultProfile.trim()
          : 'default',
      profiles:
        parsed.profiles && typeof parsed.profiles === 'object'
          ? { ...parsed.profiles }
          : {},
    };
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      return { ...EMPTY_CONFIG, profiles: {} };
    }
    throw new Error(
      `Failed to read Keyveil CLI config at ${configPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

/**
 * Persists CLI config with strict owner-only permissions (`0700` dir, `0600` file).
 */
export async function saveCliConfig(
  config: KeyveilCliConfig,
  env: Record<string, string | undefined> = process.env,
): Promise<string> {
  const configPath = resolveConfigPath(env);
  const dir = path.dirname(configPath);

  await mkdir(dir, { recursive: true, mode: 0o700 });
  try {
    await chmod(dir, 0o700);
  } catch {
    // Best-effort on non-POSIX filesystems
  }

  const serialized = `${JSON.stringify(config, null, 2)}\n`;
  await writeFile(configPath, serialized, { encoding: 'utf8', mode: 0o600 });
  try {
    await chmod(configPath, 0o600);
  } catch {
    // Best-effort on non-POSIX filesystems
  }

  return configPath;
}

export async function saveProfile(
  profileName: string,
  profile: Omit<CliProfile, 'updatedAt'>,
  env: Record<string, string | undefined> = process.env,
): Promise<{ configPath: string; profile: CliProfile }> {
  const cleanName = profileName.trim() || 'default';
  const serverUrl = normalizeServerUrl(profile.serverUrl);
  const operatorToken = assertOperatorToken(profile.operatorToken);

  const config = await loadCliConfig(env);
  const saved: CliProfile = {
    ...profile,
    serverUrl,
    operatorToken,
    updatedAt: new Date().toISOString(),
  };
  config.profiles[cleanName] = saved;
  if (!config.defaultProfile) {
    config.defaultProfile = cleanName;
  }

  const configPath = await saveCliConfig(config, env);
  return { configPath, profile: saved };
}

export async function removeProfile(
  profileName = 'default',
  env: Record<string, string | undefined> = process.env,
): Promise<{ removed: boolean; configPath: string }> {
  const cleanName = profileName.trim() || 'default';
  const configPath = resolveConfigPath(env);
  const config = await loadCliConfig(env);

  if (!(cleanName in config.profiles)) {
    return { removed: false, configPath };
  }

  delete config.profiles[cleanName];
  await saveCliConfig(config, env);
  return { removed: true, configPath };
}

export async function resolveAdminConnection(options: {
  profileName?: string;
  urlOverride?: string;
  tokenOverride?: string;
  env?: Record<string, string | undefined>;
}): Promise<ResolvedAdminConnection> {
  const env = options.env ?? process.env;
  const config = await loadCliConfig(env);
  const profileName = options.profileName?.trim() || config.defaultProfile || 'default';
  const saved = config.profiles[profileName];

  const envUrl = env.KEYVEIL_SERVER_URL?.trim();
  const envToken = env.KEYVEIL_OPERATOR_TOKEN?.trim();

  const rawUrl = options.urlOverride?.trim() || envUrl || saved?.serverUrl;
  const rawToken = options.tokenOverride?.trim() || envToken || saved?.operatorToken;

  if (!rawUrl || !rawToken) {
    throw new Error(
      `Not logged in (profile "${profileName}"). Run \`keyveil login --url <url> --token <kvo_...>\` or set KEYVEIL_SERVER_URL and KEYVEIL_OPERATOR_TOKEN.`,
    );
  }

  const serverUrl = normalizeServerUrl(rawUrl);
  const operatorToken = assertOperatorToken(rawToken);

  const source: ResolvedAdminConnection['source'] =
    options.urlOverride || options.tokenOverride
      ? 'flags'
      : envUrl || envToken
        ? 'env'
        : 'profile';

  return {
    serverUrl,
    operatorToken,
    profileName,
    source,
  };
}
