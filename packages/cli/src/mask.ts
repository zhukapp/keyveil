import { TOKEN_PREFIX, VAULT_REF_REGEX } from '@keyveil/shared';

/**
 * Strictly mask a secret string so raw credentials are NEVER printed or written to reports.
 * Short values (< 10 chars) are completely masked as `••••`.
 * Values 10-12 chars show at most 2 prefix + 2 suffix chars.
 * Longer values show at most 4 prefix + 4 suffix chars.
 */
export function maskSecretValue(raw: string): string {
  const value = raw.trim();
  if (value.length < 10) {
    return '••••';
  }
  if (value.length <= 12) {
    return `${value.slice(0, 2)}••••${value.slice(-2)}`;
  }
  return `${value.slice(0, 4)}••••${value.slice(-4)}`;
}

export function isAlreadyMigratedOrPlaceholder(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return true;

  // Already a Keyveil proxy token or {{vault:...}} reference
  if (trimmed.startsWith(TOKEN_PREFIX)) return true;
  if (new RegExp(VAULT_REF_REGEX.source).test(trimmed)) return true;

  const lower = trimmed.toLowerCase();
  const exactPlaceholders = new Set([
    'true',
    'false',
    'null',
    'undefined',
    'none',
    'dev',
    'development',
    'staging',
    'prod',
    'production',
    'test',
    'local',
    'localhost',
    'changeme',
    'change_me',
    'change-me',
    'replace_me',
    'replace-me',
    'placeholder',
    'example',
    'secret',
    'password',
    'todo',
    'tbd',
    'xxx',
    'xxxx',
    'xxxxx',
    'your_api_key',
    'your-api-key',
    'your_key_here',
    'your-key-here',
  ]);
  if (exactPlaceholders.has(lower)) return true;

  if (
    lower.startsWith('your_') ||
    lower.startsWith('your-') ||
    lower.startsWith('<your') ||
    lower.startsWith('replace_') ||
    lower.startsWith('replace-') ||
    lower.includes('replace_with') ||
    lower.startsWith('example_') ||
    lower.includes('placeholder') ||
    /^\*+$/.test(trimmed) ||
    /^x+$/i.test(trimmed) ||
    /^0+$/.test(trimmed)
  ) {
    return true;
  }

  return false;
}

export function toVaultAlias(envKey: string): string {
  return envKey
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '') || 'secret';
}
