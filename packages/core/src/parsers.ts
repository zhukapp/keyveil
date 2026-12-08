import {
  PROVIDER_TEMPLATES,
  VAULT_REF_REGEX,
  detectProvider,
  getProviderTemplate,
  type AllowedLocations,
  type CurlParseResult,
  type EnvImportCandidate,
  type SecretAuthType,
} from '@keyveil/shared';
import { maskSecretValue } from './crypto.js';

const SECRET_KEY_HINTS = [
  'KEY',
  'SECRET',
  'TOKEN',
  'PASSWORD',
  'PASSWD',
  'PWD',
  'CREDENTIAL',
  'AUTH',
  'APIKEY',
  'PRIVATE',
  'SIGNING',
  'WEBHOOK',
  'COOKIE',
  'SESSION',
  'PAT',
  'BEARER',
  'JWT',
];

const NON_SECRET_KEY_SUFFIXES = [
  '_URL',
  '_BASE_URL',
  '_HOST',
  '_HOSTNAME',
  '_PORT',
  '_ENV',
  '_ENVIRONMENT',
  '_REGION',
  '_MODEL',
  '_DEBUG',
  '_LOG_LEVEL',
  '_TIMEOUT',
  '_ENABLED',
  '_PUBLIC_URL',
  '_ORIGIN',
];

const KNOWN_SECRET_VALUE_PREFIXES = [
  'sk-proj-',
  'sk-svcacct-',
  'sk-ant-',
  'sk-or-',
  'sk_live_',
  'sk_test_',
  'rk_live_',
  'rk_test_',
  'AIza',
  'ghp_',
  'github_pat_',
  'gho_',
  'ghs_',
  're_',
  'xoxb-',
  'xoxp-',
  'xoxa-',
  'lin_api_',
  'sbp_',
  'sb_secret_',
  'vcp_',
  'vck_',
  'AKIA',
  'whsec_',
  'eyJ',
];

function slugifyAlias(input: string): string {
  return input
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .replace(/-{2,}/g, '-') || 'secret';
}

function titleCaseEnvKey(envKey: string): string {
  return envKey
    .split('_')
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase())
    .join(' ');
}

function hasKnownSecretPrefix(value: string): boolean {
  const trimmed = value.trim();
  return KNOWN_SECRET_VALUE_PREFIXES.some((p) => trimmed.startsWith(p));
}

function isUrlWithEmbeddedCreds(value: string): boolean {
  try {
    const u = new URL(value.trim());
    return Boolean(u.password || (u.username && u.protocol !== 'http:' && u.protocol !== 'https:'));
  } catch {
    return false;
  }
}

function isLikelySecretEntry(envKey: string, value: string): boolean {
  const trimmed = value.trim();
  const upper = envKey.toUpperCase();

  if (!trimmed) return false;
  if (/^(true|false|yes|no|on|off|null|undefined)$/i.test(trimmed)) return false;
  if (/^\d{1,6}$/.test(trimmed)) return false;
  if (/^\{\{vault:[a-zA-Z0-9._-]+\}\}$/.test(trimmed)) return false;

  if (hasKnownSecretPrefix(trimmed)) return true;
  if (isUrlWithEmbeddedCreds(trimmed)) return true;

  if (
    upper === 'NODE_ENV' ||
    upper === 'PORT' ||
    upper === 'HOST' ||
    upper === 'DEBUG' ||
    upper === 'LOG_LEVEL' ||
    upper === 'TZ' ||
    NON_SECRET_KEY_SUFFIXES.some((suffix) => upper.endsWith(suffix))
  ) {
    return false;
  }

  // Plain http/https URL without credentials is not a secret
  if (/^https?:\/\/[^@\s]+$/i.test(trimmed)) {
    return false;
  }

  if (SECRET_KEY_HINTS.some((hint) => upper.includes(hint))) {
    return trimmed.length >= 4;
  }

  return false;
}

function unquoteEnvValue(rawVal: string): string {
  const trimmed = rawVal.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed
      .slice(1, -1)
      .replace(/\\n/g, '\n')
      .replace(/\\r/g, '\r')
      .replace(/\\t/g, '\t')
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, '\\');
  }
  if (trimmed.length >= 2 && trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1);
  }

  // Strip inline comments on unquoted values (preceded by whitespace)
  const commentMatch = trimmed.match(/^(.*?)\s+#.*$/);
  return (commentMatch ? commentMatch[1] : trimmed).trim();
}

/**
 * Parse `.env` content into structured import candidates with provider detection and safe previews.
 */
export function parseEnvContent(content: string): EnvImportCandidate[] {
  const candidates: EnvImportCandidate[] = [];
  const lines = content.replace(/\r\n/g, '\n').split('\n');

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    const withoutExport = line.startsWith('export ') ? line.slice(7).trim() : line;
    const eqIdx = withoutExport.indexOf('=');
    if (eqIdx <= 0) continue;

    const envKey = withoutExport.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(envKey)) continue;

    const rawVal = withoutExport.slice(eqIdx + 1);
    const value = unquoteEnvValue(rawVal);

    const provider = detectProvider(envKey, value);
    const isLikelySecret = isLikelySecretEntry(envKey, value);
    const suggestedAlias = slugifyAlias(envKey);
    const suggestedName =
      provider.id !== 'custom' ? `${provider.name} (${envKey})` : titleCaseEnvKey(envKey);

    candidates.push({
      envKey,
      suggestedName,
      suggestedAlias,
      detectedProvider: provider.id,
      authType: provider.authType,
      allowedHosts: [...provider.allowedHosts],
      upstreamBaseUrl: provider.upstreamBaseUrl,
      headerName: provider.defaultHeaderName ?? 'Authorization',
      maskedPreview: maskSecretValue(value),
      isLikelySecret,
      value,
    });
  }

  return candidates;
}

export interface SanitizedEnvItem {
  envKey: string;
  alias: string;
  provider?: string;
  routeSlug?: string;
}

function buildRouteBaseUrl(proxyBaseUrl: string, slug: string, providerId?: string): string {
  const base = proxyBaseUrl.replace(/\/+$/, '');
  switch (providerId) {
    case 'openai':
      return `${base}/r/${slug}/v1`;
    case 'openrouter':
      return `${base}/r/${slug}/api/v1`;
    case 'cloudflare':
      return `${base}/r/${slug}/client/v4`;
    default:
      return `${base}/r/${slug}`;
  }
}

/**
 * Generate a sanitized `.env.keyveil` file containing ONLY `*_BASE_URL` proxy pointers
 * and `{{vault:<alias>}}` placeholders — zero raw secrets.
 */
export function generateSanitizedEnv(
  items: SanitizedEnvItem[],
  proxyBaseUrl: string,
): string {
  const base = proxyBaseUrl.replace(/\/+$/, '');
  const lines: string[] = [
    '# Generated by Keyveil — Zero-Exposure Secrets Configuration',
    '# Raw credentials are stored encrypted in Keyveil and NEVER written to disk.',
    `KEYVEIL_URL=${base}`,
    '',
  ];

  const emittedBaseUrlKeys = new Set<string>();

  for (const item of items) {
    const template = item.provider ? getProviderTemplate(item.provider) : undefined;
    const slug = item.routeSlug || template?.routeSlug || item.alias;
    const baseUrlKey =
      template?.sdkBaseUrlEnvKey ||
      `${item.envKey.replace(/_(API_)?(KEY|TOKEN|SECRET|PAT)$/i, '')}_BASE_URL`;

    if (baseUrlKey && !emittedBaseUrlKeys.has(baseUrlKey)) {
      lines.push(`${baseUrlKey}=${buildRouteBaseUrl(base, slug, template?.id)}`);
      emittedBaseUrlKeys.add(baseUrlKey);
    }
    lines.push(`${item.envKey}={{vault:${item.alias}}}`);
    lines.push('');
  }

  return `${lines.join('\n').trimEnd()}\n`;
}

/** Tokenize a shell command supporting single quotes, double quotes, and backslash escapes. */
function tokenizeShellCommand(command: string): string[] {
  const normalized = command.replace(/\\\r?\n/g, ' ').trim();
  const tokens: string[] = [];
  let current = '';
  let inSingle = false;
  let inDouble = false;
  let tokenStarted = false;

  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i];

    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
      continue;
    }

    if (inDouble) {
      if (ch === '"') {
        inDouble = false;
      } else if (ch === '\\' && i + 1 < normalized.length) {
        const next = normalized[i + 1];
        if (next === '"' || next === '\\' || next === '$' || next === '`') {
          current += next;
          i++;
        } else {
          current += ch;
        }
      } else {
        current += ch;
      }
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      tokenStarted = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      tokenStarted = true;
      continue;
    }
    if (ch === '\\' && i + 1 < normalized.length) {
      current += normalized[i + 1];
      tokenStarted = true;
      i++;
      continue;
    }
    if (/\s/.test(ch)) {
      if (tokenStarted) {
        tokens.push(current);
        current = '';
        tokenStarted = false;
      }
      continue;
    }

    current += ch;
    tokenStarted = true;
  }

  if (tokenStarted) {
    tokens.push(current);
  }

  return tokens;
}

function suggestPathGlob(pathname: string): string {
  const segments = pathname.split('/').filter(Boolean);
  if (segments.length === 0) return '/**';

  const generalized = segments.map((seg) => {
    // Replace numeric IDs, UUIDs, prefixed IDs (cus_..., ch_..., req_...), or long hex hashes
    if (
      /^\d+$/.test(seg) ||
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg) ||
      /^[0-9a-f]{16,}$/i.test(seg) ||
      /^[a-z]{2,5}_[a-zA-Z0-9]{6,}$/.test(seg)
    ) {
      return '*';
    }
    return seg;
  });

  return `/${generalized.join('/')}`;
}

function detectProviderFromHost(hostname: string): string | null {
  const lower = hostname.toLowerCase();
  for (const tpl of PROVIDER_TEMPLATES) {
    if (tpl.id === 'custom') continue;
    for (const allowed of tpl.allowedHosts) {
      const norm = allowed.toLowerCase();
      if (norm === lower) return tpl.id;
      if (norm.startsWith('*.') && lower.endsWith(norm.slice(1))) return tpl.id;
    }
  }
  return null;
}

const KNOWN_QUERY_AUTH_PARAMS = ['api_key', 'apikey', 'key', 'token', 'access_token', 'auth'];
const KNOWN_HEADER_AUTH_NAMES = [
  'x-api-key',
  'x-goog-api-key',
  'apikey',
  'api-key',
  'x-auth-token',
  'x-access-token',
  'private-token',
];

/**
 * Parse a `curl` command into structured route/auth metadata.
 * Sensitive auth header values are masked in the returned `headers` map.
 */
export function parseCurlCommand(command: string): CurlParseResult {
  const tokens = tokenizeShellCommand(command);
  if (tokens.length === 0) {
    throw new Error('Empty cURL command');
  }

  let method: string | null = null;
  let targetUrl: string | null = null;
  let hasBodyData = false;
  let hasBasicUserFlag = false;
  let hasCookieFlag = false;
  let forceGet = false;
  const rawHeaders: Array<{ name: string; value: string }> = [];

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (i === 0 && tok.toLowerCase() === 'curl') continue;

    if ((tok === '-X' || tok === '--request') && i + 1 < tokens.length) {
      method = tokens[++i].toUpperCase();
    } else if (tok.startsWith('-X') && tok.length > 2) {
      method = tok.slice(2).toUpperCase();
    } else if ((tok === '-H' || tok === '--header') && i + 1 < tokens.length) {
      const headerStr = tokens[++i];
      const colonIdx = headerStr.indexOf(':');
      if (colonIdx > 0) {
        rawHeaders.push({
          name: headerStr.slice(0, colonIdx).trim(),
          value: headerStr.slice(colonIdx + 1).trim(),
        });
      }
    } else if ((tok === '-u' || tok === '--user') && i + 1 < tokens.length) {
      hasBasicUserFlag = true;
      i++;
    } else if ((tok === '-b' || tok === '--cookie') && i + 1 < tokens.length) {
      hasCookieFlag = true;
      i++;
    } else if (
      (tok === '-d' ||
        tok === '--data' ||
        tok === '--data-raw' ||
        tok === '--data-binary' ||
        tok === '--data-urlencode' ||
        tok === '--data-ascii' ||
        tok === '--json' ||
        tok === '-F' ||
        tok === '--form') &&
      i + 1 < tokens.length
    ) {
      hasBodyData = true;
      if (tok === '--json') {
        rawHeaders.push({ name: 'Content-Type', value: 'application/json' });
      }
      i++;
    } else if (tok === '-G' || tok === '--get') {
      forceGet = true;
    } else if (tok === '--url' && i + 1 < tokens.length) {
      targetUrl = tokens[++i];
    } else if (tok === '-A' || tok === '--user-agent' || tok === '-e' || tok === '--referer' || tok === '-o' || tok === '--output') {
      i++;
    } else if (!tok.startsWith('-') && !targetUrl) {
      if (/^https?:\/\//i.test(tok)) {
        targetUrl = tok;
      } else if (tok.includes('.') && !tok.includes(' ')) {
        targetUrl = `https://${tok}`;
      }
    }
  }

  if (!targetUrl) {
    throw new Error('Could not find target URL in cURL command');
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(targetUrl);
  } catch {
    throw new Error(`Invalid URL in cURL command: "${targetUrl}"`);
  }

  const finalMethod = forceGet ? 'GET' : method ?? (hasBodyData ? 'POST' : 'GET');

  let authType: SecretAuthType = 'bearer';
  let headerName: string | undefined;
  let queryParamName: string | undefined;
  let secretValueSample = '';
  const safeHeaders: Record<string, string> = {};

  if (hasBasicUserFlag) {
    authType = 'basic';
    headerName = 'Authorization';
  } else if (hasCookieFlag) {
    authType = 'cookie';
    headerName = 'Cookie';
  }

  for (const h of rawHeaders) {
    const lower = h.name.toLowerCase();
    if (lower === 'authorization') {
      headerName = h.name;
      if (/^bearer\s+/i.test(h.value)) {
        authType = 'bearer';
        secretValueSample = h.value.replace(/^bearer\s+/i, '').trim();
        safeHeaders[h.name] = `Bearer ${maskSecretValue(secretValueSample)}`;
      } else if (/^basic\s+/i.test(h.value)) {
        authType = 'basic';
        secretValueSample = h.value.replace(/^basic\s+/i, '').trim();
        safeHeaders[h.name] = `Basic ${maskSecretValue(secretValueSample)}`;
      } else {
        authType = 'custom_header';
        secretValueSample = h.value;
        safeHeaders[h.name] = maskSecretValue(h.value);
      }
    } else if (KNOWN_HEADER_AUTH_NAMES.includes(lower)) {
      authType = 'custom_header';
      headerName = h.name;
      secretValueSample = h.value;
      safeHeaders[h.name] = maskSecretValue(h.value);
    } else if (lower === 'cookie') {
      authType = 'cookie';
      headerName = h.name;
      safeHeaders[h.name] = '••••';
    } else {
      safeHeaders[h.name] = h.value;
    }
  }

  // Check query params if no explicit header auth was found
  if (!headerName && !hasBasicUserFlag && !hasCookieFlag) {
    for (const [k, v] of parsedUrl.searchParams.entries()) {
      if (KNOWN_QUERY_AUTH_PARAMS.includes(k.toLowerCase())) {
        authType = 'query_param';
        queryParamName = k;
        secretValueSample = v;
        break;
      }
    }
  }

  const hostProvider = detectProviderFromHost(parsedUrl.hostname);
  const detectedProvider =
    hostProvider ??
    (secretValueSample ? detectProvider('', secretValueSample).id : 'custom');

  // Redact secret query param in returned clean URL
  const cleanUrl = new URL(parsedUrl.toString());
  if (queryParamName) {
    cleanUrl.searchParams.set(queryParamName, maskSecretValue(secretValueSample));
  }

  return {
    method: finalMethod,
    url: cleanUrl.toString(),
    host: parsedUrl.hostname.toLowerCase(),
    origin: parsedUrl.origin,
    path: parsedUrl.pathname || '/',
    suggestedPathGlob: suggestPathGlob(parsedUrl.pathname || '/'),
    authType,
    ...(headerName ? { headerName } : {}),
    ...(queryParamName ? { queryParamName } : {}),
    detectedProvider,
    headers: safeHeaders,
  };
}

/**
 * Parse a raw browser DevTools `Cookie:` header string into `{ name, value }[]`.
 */
export function parseRawCookies(rawCookieHeader: string): Array<{ name: string; value: string }> {
  if (typeof rawCookieHeader !== 'string' || !rawCookieHeader.trim()) {
    return [];
  }

  const stripped = rawCookieHeader.trim().replace(/^cookie\s*:\s*/i, '');
  const results: Array<{ name: string; value: string }> = [];
  const seen = new Map<string, number>();

  for (const segment of stripped.split(';')) {
    const part = segment.trim();
    if (!part) continue;
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;

    const name = part.slice(0, eqIdx).trim();
    const value = part.slice(eqIdx + 1).trim();
    if (!name) continue;

    const existingIdx = seen.get(name);
    if (existingIdx !== undefined) {
      results[existingIdx] = { name, value };
    } else {
      seen.set(name, results.length);
      results.push({ name, value });
    }
  }

  return results;
}

export type VaultRefLocation =
  | { kind: 'header'; name: string }
  | { kind: 'query'; name: string }
  | { kind: 'body'; fieldPath?: string };

export type PassthroughRefReason = 'no-grant' | 'out-of-location' | 'unknown-ref';

export interface PassthroughRefDiagnostic {
  alias: string;
  reason: PassthroughRefReason;
  location: string;
}

export interface VaultRefResolverEntry {
  alias: string;
  granted: boolean;
  allowedLocations: AllowedLocations;
  /** Resolved plaintext value — only supplied when `granted` is true. */
  value?: string;
}

export interface SubstituteVaultRefsOptions {
  input: string;
  location: VaultRefLocation;
  secrets: Map<string, VaultRefResolverEntry> | Record<string, VaultRefResolverEntry>;
}

export interface SubstituteVaultRefsResult {
  output: string;
  substitutedCount: number;
  substitutedAliases: string[];
  passthroughRefs: PassthroughRefDiagnostic[];
}

function formatLocationLabel(location: VaultRefLocation): string {
  switch (location.kind) {
    case 'header':
      return `header:${location.name.toLowerCase()}`;
    case 'query':
      return `query:${location.name}`;
    case 'body':
      return location.fieldPath ? `body:${location.fieldPath}` : 'body';
  }
}

/** Check whether a target location is allowed by a secret/route's `AllowedLocations` policy. */
export function isLocationAllowed(
  location: VaultRefLocation,
  allowedLocations: AllowedLocations,
): boolean {
  switch (location.kind) {
    case 'header': {
      const allowed = allowedLocations.headers ?? [];
      const target = location.name.toLowerCase();
      return allowed.some((h) => h === '*' || h.toLowerCase() === target);
    }
    case 'query': {
      const allowed = allowedLocations.queryParams ?? [];
      return allowed.some((q) => q === '*' || q === location.name);
    }
    case 'body': {
      if (allowedLocations.allowBody === false) {
        return false;
      }
      const allowedFields = allowedLocations.bodyFields;
      if (allowedFields && allowedFields.length > 0) {
        if (!location.fieldPath) return false;
        return allowedFields.some((f) => f === '*' || f === location.fieldPath);
      }
      return allowedLocations.allowBody === true;
    }
  }
}

/**
 * Resolve `{{vault:<alias>}}` placeholders in a header, query parameter, or body field.
 * Enforces grant binding and `allowedLocations` pinning; disallowed or unknown placeholders
 * are passed through untouched with structured diagnostics (`no-grant`, `out-of-location`, `unknown-ref`).
 */
export function substituteVaultRefs(
  options: SubstituteVaultRefsOptions,
): SubstituteVaultRefsResult {
  const { input, location, secrets } = options;
  const locationLabel = formatLocationLabel(location);
  const substitutedAliases: string[] = [];
  const passthroughRefs: PassthroughRefDiagnostic[] = [];
  let substitutedCount = 0;

  const lookup = (alias: string): VaultRefResolverEntry | undefined =>
    secrets instanceof Map ? secrets.get(alias) : secrets[alias];

  const regex = new RegExp(VAULT_REF_REGEX.source, 'g');
  const output = input.replace(regex, (fullMatch, alias: string) => {
    const entry = lookup(alias);
    if (!entry) {
      passthroughRefs.push({
        alias,
        reason: 'unknown-ref',
        location: locationLabel,
      });
      return fullMatch;
    }

    if (!entry.granted || entry.value === undefined) {
      passthroughRefs.push({
        alias,
        reason: 'no-grant',
        location: locationLabel,
      });
      return fullMatch;
    }

    if (!isLocationAllowed(location, entry.allowedLocations)) {
      passthroughRefs.push({
        alias,
        reason: 'out-of-location',
        location: locationLabel,
      });
      return fullMatch;
    }

    substitutedCount += 1;
    if (!substitutedAliases.includes(alias)) {
      substitutedAliases.push(alias);
    }
    return entry.value;
  });

  return {
    output,
    substitutedCount,
    substitutedAliases,
    passthroughRefs,
  };
}

/** Recursively substitute `{{vault:<alias>}}` refs inside a parsed JSON body with field-path pinning. */
export function substituteVaultRefsInJson(
  value: unknown,
  secrets: Map<string, VaultRefResolverEntry> | Record<string, VaultRefResolverEntry>,
  prefix = '',
): {
  value: unknown;
  substitutedCount: number;
  substitutedAliases: string[];
  passthroughRefs: PassthroughRefDiagnostic[];
} {
  let substitutedCount = 0;
  const substitutedAliases = new Set<string>();
  const passthroughRefs: PassthroughRefDiagnostic[] = [];

  const walk = (node: unknown, fieldPath: string): unknown => {
    if (typeof node === 'string') {
      const res = substituteVaultRefs({
        input: node,
        location: { kind: 'body', fieldPath: fieldPath || undefined },
        secrets,
      });
      substitutedCount += res.substitutedCount;
      for (const a of res.substitutedAliases) substitutedAliases.add(a);
      passthroughRefs.push(...res.passthroughRefs);
      return res.output;
    }
    if (Array.isArray(node)) {
      return node.map((item, idx) => walk(item, fieldPath ? `${fieldPath}[${idx}]` : `[${idx}]`));
    }
    if (node !== null && typeof node === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        const nextPath = fieldPath ? `${fieldPath}.${k}` : k;
        out[k] = walk(v, nextPath);
      }
      return out;
    }
    return node;
  };

  const transformed = walk(value, prefix);
  return {
    value: transformed,
    substitutedCount,
    substitutedAliases: Array.from(substitutedAliases),
    passthroughRefs,
  };
}

/** Format passthrough diagnostics for the `X-Keyveil-Passthrough-Refs` response header. */
export function formatPassthroughRefsHeader(diagnostics: PassthroughRefDiagnostic[]): string {
  return diagnostics.map((d) => `${d.alias}:${d.reason}@${d.location}`).join(',');
}
