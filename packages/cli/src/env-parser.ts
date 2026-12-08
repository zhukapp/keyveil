import {
  PROVIDER_TEMPLATES,
  detectProvider,
  type ProviderTemplate,
} from '@keyveil/shared';
import {
  isAlreadyMigratedOrPlaceholder,
  maskSecretValue,
  toVaultAlias,
} from './mask.js';

export interface ParsedEnvLine {
  lineNumber: number;
  rawLine: string;
  kind: 'blank' | 'comment' | 'entry';
  key?: string;
  value?: string;
  exported?: boolean;
}

export interface ClassifiedEnvEntry {
  lineNumber: number;
  envKey: string;
  maskedPreview: string;
  isLikelySecret: boolean;
  confidence: 'high' | 'medium' | 'none';
  matchReason: string;
  provider: ProviderTemplate;
  suggestedAlias: string;
  suggestedRouteSlug: string;
  /** True when the entry already uses kvp_... or {{vault:...}} */
  alreadyMigrated: boolean;
}

/** Additional well-known secret prefixes beyond PROVIDER_TEMPLATES */
const EXTRA_SECRET_PREFIXES: Array<{ prefix: string; label: string }> = [
  { prefix: 'AKIA', label: 'aws_access_key' },
  { prefix: 'ASIA', label: 'aws_session_key' },
  { prefix: 'SG.', label: 'sendgrid' },
  { prefix: 'hf_', label: 'huggingface' },
  { prefix: 'gsk_', label: 'groq' },
  { prefix: 'r8_', label: 'replicate' },
  { prefix: 'xai-', label: 'xai' },
  { prefix: 'whsec_', label: 'webhook_secret' },
  { prefix: 'glpat-', label: 'gitlab_pat' },
  { prefix: 'npm_', label: 'npm_token' },
  { prefix: 'pypi-', label: 'pypi_token' },
  { prefix: 'dop_v1_', label: 'digitalocean' },
  { prefix: 'eyJhbGciOi', label: 'jwt_token' },
];

const MASTER_KEY_RING_ENTRY_RE = /^v\d+:[0-9a-f]{64}$/i;

const SECRET_KEY_PATTERNS: RegExp[] = [
  /_API_KEY$/i,
  /^API_KEY$/i,
  /_MASTER_KEY$/i,
  /_SECRET_KEY$/i,
  /_SECRET$/i,
  /^SECRET$/i,
  /_ACCESS_KEY$/i,
  /_PRIVATE_KEY$/i,
  /_AUTH_TOKEN$/i,
  /_ACCESS_TOKEN$/i,
  /_REFRESH_TOKEN$/i,
  /_BOT_TOKEN$/i,
  /_API_TOKEN$/i,
  /_TOKEN$/i,
  /_PAT$/i,
  /_PASSWORD$/i,
  /_PASSWD$/i,
  /_CREDENTIALS$/i,
  /_SIGNING_KEY$/i,
  /_CLIENT_SECRET$/i,
  /_WEBHOOK_SECRET$/i,
  /^OPENAI_KEY$/i,
  /^ANTHROPIC_KEY$/i,
  /^CLAUDE_KEY$/i,
  /^STRIPE_KEY$/i,
  /^GITHUB_KEY$/i,
  /^GH_TOKEN$/i,
];

const NON_SECRET_KEY_PATTERNS: RegExp[] = [
  /_BASE_URL$/i,
  /_API_URL$/i,
  /_ENDPOINT$/i,
  /_HOST$/i,
  /_PORT$/i,
  /_REGION$/i,
  /_ENV$/i,
  /^NODE_ENV$/i,
  /^PORT$/i,
  /^HOST$/i,
  /^DEBUG$/i,
  /^LOG_LEVEL$/i,
  /_PUBLIC_URL$/i,
  /^NEXT_PUBLIC_/i,
  /^VITE_/i,
];

function stripInlineComment(unquoted: string): string {
  // Only strip `# ...` when preceded by whitespace so `#` inside values (e.g. passwords/URLs) stays intact
  const match = unquoted.match(/^(.*?)\s+#.*$/);
  return match ? match[1].trim() : unquoted.trim();
}

function parseRawValue(rawRight: string): string {
  const trimmed = rawRight.trim();
  if (!trimmed) return '';

  if (trimmed.startsWith('"')) {
    // Double-quoted value: find closing unescaped quote
    let out = '';
    for (let i = 1; i < trimmed.length; i++) {
      const ch = trimmed[i];
      if (ch === '\\' && i + 1 < trimmed.length) {
        const next = trimmed[i + 1];
        if (next === 'n') out += '\n';
        else if (next === 'r') out += '\r';
        else if (next === 't') out += '\t';
        else out += next;
        i++;
        continue;
      }
      if (ch === '"') {
        return out;
      }
      out += ch;
    }
    return out;
  }

  if (trimmed.startsWith("'")) {
    const endIdx = trimmed.indexOf("'", 1);
    return endIdx >= 0 ? trimmed.slice(1, endIdx) : trimmed.slice(1);
  }

  return stripInlineComment(trimmed);
}

export function parseEnvFileContent(content: string): ParsedEnvLine[] {
  const lines = content.split(/\r?\n/);
  const parsed: ParsedEnvLine[] = [];

  for (let idx = 0; idx < lines.length; idx++) {
    const rawLine = lines[idx];
    const lineNumber = idx + 1;
    const trimmed = rawLine.trim();

    if (!trimmed) {
      parsed.push({ lineNumber, rawLine, kind: 'blank' });
      continue;
    }

    if (trimmed.startsWith('#')) {
      parsed.push({ lineNumber, rawLine, kind: 'comment' });
      continue;
    }

    const match = trimmed.match(/^(export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!match) {
      parsed.push({ lineNumber, rawLine, kind: 'comment' });
      continue;
    }

    const exported = Boolean(match[1]);
    const key = match[2];
    const value = parseRawValue(match[3]);

    parsed.push({
      lineNumber,
      rawLine,
      kind: 'entry',
      key,
      value,
      exported,
    });
  }

  return parsed;
}

function matchKnownPrefix(value: string): { prefix: string; provider?: ProviderTemplate } | null {
  const trimmed = value.trim();
  for (const tpl of PROVIDER_TEMPLATES) {
    if (tpl.id === 'custom') continue;
    for (const prefix of tpl.keyPrefixes) {
      if (!prefix) continue;
      if (trimmed.startsWith(prefix)) {
        if (prefix === 'sk-' && (trimmed.startsWith('sk-ant-') || trimmed.startsWith('sk-or-'))) {
          continue;
        }
        // Require realistic minimum length for generic short prefixes like `re_` or `sk-`
        if (prefix.length <= 3 && trimmed.length < 16) {
          continue;
        }
        return { prefix, provider: tpl };
      }
    }
  }

  for (const extra of EXTRA_SECRET_PREFIXES) {
    if (trimmed.startsWith(extra.prefix) && trimmed.length >= 16) {
      return { prefix: extra.prefix };
    }
  }

  return null;
}

function isMasterKeyValue(value: string): boolean {
  const parts = value
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0) return false;
  return parts.some((part) => MASTER_KEY_RING_ENTRY_RE.test(part));
}

function hasEmbeddedUrlCredentials(value: string): boolean {
  const trimmed = value.trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) return false;
  try {
    const u = new URL(trimmed);
    return Boolean(u.password && u.password.length >= 4);
  } catch {
    return false;
  }
}

/**
 * Classify a single env entry WITHOUT retaining raw secret values in the returned metadata.
 */
export function classifyEnvEntry(
  envKey: string,
  rawValue: string,
  lineNumber = 0,
): ClassifiedEnvEntry {
  const trimmed = rawValue.trim();
  const provider = detectProvider(envKey, trimmed);
  const suggestedAlias = toVaultAlias(envKey);
  const suggestedRouteSlug =
    provider.id !== 'custom' ? provider.routeSlug : suggestedAlias.replace(/_/g, '-');

  const alreadyMigrated =
    trimmed.startsWith('kvp_') || /\{\{vault:[a-zA-Z0-9._-]+\}\}/.test(trimmed);

  // Check if placeholder or already migrated
  if (isAlreadyMigratedOrPlaceholder(trimmed)) {
    return {
      lineNumber,
      envKey,
      maskedPreview: alreadyMigrated ? maskSecretValue(trimmed) : '••••',
      isLikelySecret: false,
      confidence: 'none',
      matchReason: alreadyMigrated ? 'already_migrated' : 'placeholder_or_empty',
      provider,
      suggestedAlias,
      suggestedRouteSlug,
      alreadyMigrated,
    };
  }

  // 0. Keyveil master key / key ring format (`v<n>:<64-hex>`)
  if (isMasterKeyValue(trimmed)) {
    return {
      lineNumber,
      envKey,
      maskedPreview: maskSecretValue(trimmed),
      isLikelySecret: true,
      confidence: 'high',
      matchReason: 'master_key_format',
      provider,
      suggestedAlias,
      suggestedRouteSlug,
      alreadyMigrated: false,
    };
  }

  // 1. Known high-precision secret prefix match (always flagged, even on unexpected env var names)
  const prefixMatch = matchKnownPrefix(trimmed);
  if (prefixMatch) {
    return {
      lineNumber,
      envKey,
      maskedPreview: maskSecretValue(trimmed),
      isLikelySecret: true,
      confidence: 'high',
      matchReason: `prefix:${prefixMatch.prefix}`,
      provider: prefixMatch.provider ?? provider,
      suggestedAlias,
      suggestedRouteSlug:
        (prefixMatch.provider ?? provider).id !== 'custom'
          ? (prefixMatch.provider ?? provider).routeSlug
          : suggestedAlias.replace(/_/g, '-'),
      alreadyMigrated: false,
    };
  }

  // 2. Embedded credentials in connection string URLs (e.g., postgres://user:pass@host/db)
  if (hasEmbeddedUrlCredentials(trimmed)) {
    return {
      lineNumber,
      envKey,
      maskedPreview: maskSecretValue(trimmed),
      isLikelySecret: true,
      confidence: 'high',
      matchReason: 'url_embedded_credentials',
      provider,
      suggestedAlias,
      suggestedRouteSlug,
      alreadyMigrated: false,
    };
  }

  // Skip obvious non-secret config keys (URLs, ports, public frontend vars)
  if (NON_SECRET_KEY_PATTERNS.some((re) => re.test(envKey))) {
    return {
      lineNumber,
      envKey,
      maskedPreview: maskSecretValue(trimmed),
      isLikelySecret: false,
      confidence: 'none',
      matchReason: 'non_secret_key',
      provider,
      suggestedAlias,
      suggestedRouteSlug,
      alreadyMigrated: false,
    };
  }

  // Ignore Keyveil's own non-secret configuration variables
  if (
    envKey === 'KEYVEIL_PORT' ||
    envKey === 'KEYVEIL_HOST' ||
    envKey === 'KEYVEIL_DB_PATH' ||
    envKey === 'KEYVEIL_PUBLIC_URL' ||
    envKey === 'KEYVEIL_URL' ||
    envKey === 'KEYVEIL_COOKIE_SECURE' ||
    envKey === 'KEYVEIL_TRUST_PROXY'
  ) {
    return {
      lineNumber,
      envKey,
      maskedPreview: '••••',
      isLikelySecret: false,
      confidence: 'none',
      matchReason: 'keyveil_config',
      provider,
      suggestedAlias,
      suggestedRouteSlug,
      alreadyMigrated: false,
    };
  }

  // 3. Provider envKeyHints exact match
  const upperKey = envKey.toUpperCase();
  for (const tpl of PROVIDER_TEMPLATES) {
    if (tpl.id === 'custom') continue;
    if (tpl.envKeyHints.some((hint) => upperKey === hint || upperKey.includes(hint))) {
      return {
        lineNumber,
        envKey,
        maskedPreview: maskSecretValue(trimmed),
        isLikelySecret: true,
        confidence: 'high',
        matchReason: `provider_env_hint:${tpl.id}`,
        provider: tpl,
        suggestedAlias,
        suggestedRouteSlug: tpl.routeSlug,
        alreadyMigrated: false,
      };
    }
  }

  // 4. General secret env var naming pattern (with minimum value length to avoid flags/booleans)
  if (
    SECRET_KEY_PATTERNS.some((re) => re.test(envKey)) &&
    trimmed.length >= 8 &&
    !/^https?:\/\//i.test(trimmed)
  ) {
    return {
      lineNumber,
      envKey,
      maskedPreview: maskSecretValue(trimmed),
      isLikelySecret: true,
      confidence: 'medium',
      matchReason: 'env_key_pattern',
      provider,
      suggestedAlias,
      suggestedRouteSlug,
      alreadyMigrated: false,
    };
  }

  return {
    lineNumber,
    envKey,
    maskedPreview: maskSecretValue(trimmed),
    isLikelySecret: false,
    confidence: 'none',
    matchReason: 'not_secret',
    provider,
    suggestedAlias,
    suggestedRouteSlug,
    alreadyMigrated: false,
  };
}

export function classifyEnvContent(content: string): ClassifiedEnvEntry[] {
  const lines = parseEnvFileContent(content);
  const results: ClassifiedEnvEntry[] = [];
  for (const line of lines) {
    if (line.kind !== 'entry' || !line.key) continue;
    results.push(classifyEnvEntry(line.key, line.value ?? '', line.lineNumber));
  }
  return results;
}
