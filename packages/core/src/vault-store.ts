import { randomUUID } from 'node:crypto';
import type { DatabaseSync, SQLInputValue } from 'node:sqlite';
import {
  OPERATOR_TOKEN_PREFIX,
  getProviderTemplate,
  type AgentGrant,
  type AgentIdentity,
  type AllowedLocations,
  type ApprovalRequest,
  type ApprovalStatus,
  type AuditChainVerification,
  type AuditDecision,
  type AuditLogEntry,
  type CreateAgentInput,
  type CreateGrantInput,
  type CreateGrantResponse,
  type CreateMigrationAppInput,
  type CreateOperatorTokenInput,
  type CreateOperatorTokenResponse,
  type CreateOrganizationInput,
  type CreateRouteInput,
  type CreateSecretInput,
  type CreateWebhookInput,
  type DashboardOverview,
  type GrantIntegrationSnippets,
  type MigrationApp,
  type OperatorToken,
  type Organization,
  type Project,
  type ProxyRoute,
  type RotateSecretInput,
  type SecretAuthType,
  type SecretHealthStatus,
  type SecretMetadata,
  type SecretPayload,
  type SecretVersionSummary,
  type SystemState,
  type UpdateAgentInput,
  type UpdateOrganizationInput,
  type UpdateRouteInput,
  type UpdateSecretInput,
  type UserRole,
  type UserSummary,
  type WebhookConfig,
  type WebhookEventType,
} from '@keyveil/shared';
import {
  KeyRing,
  canonicalJson,
  decryptSecretPayload,
  decryptSystemSecret,
  encryptSecretPayload,
  encryptSystemSecret,
  generateOperatorToken,
  generateProjectDek,
  generateProxyToken,
  generateRandomToken,
  hashPassword,
  hashToken,
  maskSecretPayload,
  maskSecretValue,
  parseMasterKeyRing,
  rewrapProjectDek,
  unwrapProjectDek,
  verifyPassword,
  verifyPasswordAsync,
  wrapProjectDek,
} from './crypto.js';
import { openDatabase, runInTransaction } from './db.js';
import { KeyveilError } from './ssrf.js';

export const GENESIS_AUDIT_HASH = '0'.repeat(64);
const DEFAULT_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const DEFAULT_APPROVAL_TTL_MINUTES = 15;
const ONE_TIME_APPROVAL_EXECUTION_WINDOW_MINUTES = 10;
const DUMMY_PASSWORD_HASH = `scrypt$16384$8$1$${'a'.repeat(32)}$${'0'.repeat(128)}`;

export interface KeyveilStoreOptions {
  dbPath: string;
  masterKey: string | KeyRing;
  version?: string;
  sessionTtlMs?: number;
}

export interface SessionInfo {
  id: string;
  userId: string;
  csrfToken: string;
  expiresAt: string;
  user: UserSummary;
}

export interface CreatedSessionResult {
  sessionId: string;
  csrfToken: string;
  expiresAt: string;
  user: UserSummary;
}

export interface ResolvedGrantContext {
  grant: AgentGrant;
  agent: AgentIdentity;
  route: ProxyRoute | null;
  secret: SecretMetadata;
}

export interface AppendAuditLogInput {
  id?: string;
  timestamp?: string;
  actorType: 'human' | 'agent' | 'system';
  actorId: string;
  actorLabel: string;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  method?: string | null;
  targetHost?: string | null;
  targetPath?: string | null;
  statusCode?: number | null;
  decision: AuditDecision;
  reason?: string | null;
  durationMs?: number | null;
  requestId?: string | null;
  redactionsCount?: number;
  tokensUsed?: number | null;
  sourceIp?: string | null;
}

export interface AuditLogQueryFilter {
  limit?: number;
  offset?: number;
  decision?: AuditDecision;
  actorType?: 'human' | 'agent' | 'system';
  actorId?: string;
  resourceType?: string;
  q?: string;
}

export interface ProjectListFilter {
  organizationId?: string;
  allowedOrgIds?: string[] | null;
}

export interface SecretListFilter {
  projectId?: string;
  organizationId?: string;
  allowedOrgIds?: string[] | null;
  environment?: string;
  folder?: string;
  tag?: string;
  q?: string;
}

export interface RouteListFilter {
  projectId?: string;
  organizationId?: string;
  allowedOrgIds?: string[] | null;
  environment?: string;
  secretId?: string;
}

export interface AgentListFilter {
  projectId?: string;
  organizationId?: string;
  allowedOrgIds?: string[] | null;
}

export interface GrantListFilter {
  projectId?: string;
  agentId?: string;
  routeId?: string;
  secretId?: string;
  organizationId?: string;
  allowedOrgIds?: string[] | null;
}

export interface MigrationAppListFilter {
  projectId?: string;
  organizationId?: string;
  allowedOrgIds?: string[] | null;
}

export interface OverviewFilter {
  organizationId?: string;
  projectId?: string;
  allowedOrgIds?: string[] | null;
}

export interface CreateApprovalInput {
  agentId: string;
  grantId: string;
  routeId?: string | null;
  secretId: string;
  method: string;
  targetUrl: string;
  bodySha256?: string;
  justification?: string | null;
  ttlMinutes?: number;
}

interface SystemRow {
  initialized: number;
  global_kill_switch: number;
  strict_write_only: number;
  max_body_bytes: number;
  default_rate_limit_rpm: number;
}

interface UserRow {
  id: string;
  email: string;
  name: string;
  role: string;
  password_hash: string;
  created_at: string;
  last_login_at: string | null;
}

interface SessionJoinedRow {
  session_id: string;
  user_id: string;
  csrf_token: string;
  expires_at: string;
  u_id: string;
  u_email: string;
  u_name: string;
  u_role: string;
  u_created_at: string;
  u_last_login_at: string | null;
}

interface OrganizationRow {
  id: string;
  slug: string;
  name: string;
  description: string;
  created_at: string;
  updated_at: string;
  projects_count?: number;
}

interface OperatorTokenRow {
  id: string;
  user_id: string;
  name: string;
  token_prefix: string;
  token_hash: string;
  allowed_org_ids_json: string | null;
  expires_at: string | null;
  last_used_at: string | null;
  created_at: string;
  revoked_at: string | null;
  user_name?: string | null;
  user_email?: string | null;
  user_role?: string | null;
}

interface OperatorTokenJoinedUserRow extends OperatorTokenRow {
  u_id: string;
  u_email: string;
  u_name: string;
  u_role: string;
  u_created_at: string;
  u_last_login_at: string | null;
}

interface ProjectRow {
  id: string;
  organization_id: string;
  organization_name?: string | null;
  organization_slug?: string | null;
  slug: string;
  name: string;
  description: string;
  environments_json: string;
  wrapped_dek: string;
  dek_key_version: string;
  created_at: string;
  updated_at: string;
}

interface SecretRow {
  id: string;
  project_id: string;
  environment: string;
  folder: string;
  name: string;
  alias: string;
  provider: string;
  auth_type: string;
  masked_preview: string;
  allowed_hosts_json: string;
  allowed_locations_json: string;
  tags_json: string;
  metadata_json: string;
  current_version: number;
  health_status: string;
  last_error: string | null;
  last_used_at: string | null;
  expires_at: string | null;
  rotation_interval_days: number | null;
  is_honey_token: number;
  created_by: string;
  created_at: string;
  updated_at: string;
}

interface SecretVersionRow {
  id: string;
  secret_id: string;
  version: number;
  ciphertext: string;
  iv: string;
  auth_tag: string;
  masked_preview: string;
  key_version: string;
  note: string | null;
  created_by: string;
  created_at: string;
  creator_name?: string | null;
  creator_email?: string | null;
}

interface RouteRow {
  id: string;
  project_id: string;
  environment: string;
  slug: string;
  name: string;
  secret_id: string;
  upstream_base_url: string;
  allowed_hosts_json: string;
  allowed_methods_json: string;
  allowed_path_globs_json: string;
  allowed_locations_json: string;
  strip_request_headers_json: string;
  inject_headers_json: string;
  allow_private_upstream: number;
  require_approval: number;
  approval_methods_json: string;
  enabled: number;
  created_at: string;
  updated_at: string;
  secret_alias?: string | null;
  secret_name?: string | null;
  secret_health?: string | null;
}

interface AgentRow {
  id: string;
  project_id: string;
  name: string;
  description: string;
  kind: string;
  enabled: number;
  kill_switch: number;
  rate_limit_rpm: number;
  daily_request_limit: number | null;
  trusted_cidrs_json: string;
  metadata_json: string;
  created_at: string;
  updated_at: string;
  active_grants_count?: number;
}

interface GrantRow {
  id: string;
  agent_id: string;
  route_id: string | null;
  secret_id: string;
  token_prefix: string;
  token_hash: string;
  allowed_methods_json: string | null;
  allowed_path_globs_json: string | null;
  rate_limit_rpm: number | null;
  max_uses: number | null;
  use_count: number;
  expires_at: string | null;
  require_approval: number;
  enabled: number;
  is_honey_token: number;
  last_used_at: string | null;
  created_at: string;
  revoked_at: string | null;
  agent_name?: string | null;
  route_slug?: string | null;
  secret_name?: string | null;
  secret_alias?: string | null;
}

interface ApprovalRow {
  id: string;
  agent_id: string;
  agent_name: string;
  grant_id: string;
  route_id: string | null;
  route_slug: string | null;
  secret_id: string;
  secret_name: string;
  method: string;
  target_url: string;
  request_fingerprint: string;
  justification: string | null;
  status: string;
  grant_duration_minutes: number | null;
  decided_by: string | null;
  decision_note: string | null;
  expires_at: string;
  created_at: string;
  decided_at: string | null;
}

interface AuditRow {
  seq: number;
  id: string;
  timestamp: string;
  actor_type: string;
  actor_id: string;
  actor_label: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  method: string | null;
  target_host: string | null;
  target_path: string | null;
  status_code: number | null;
  decision: string;
  reason: string | null;
  duration_ms: number | null;
  request_id: string | null;
  redactions_count: number;
  tokens_used: number | null;
  source_ip: string | null;
  prev_hash: string;
  entry_hash: string;
}

interface WebhookRow {
  id: string;
  name: string;
  url: string;
  events_json: string;
  enabled: number;
  signing_secret_encrypted: string;
  signing_secret_key_version: string;
  signing_secret_preview: string;
  last_delivered_at: string | null;
  last_status: number | null;
  created_at: string;
}

interface MigrationAppRow {
  id: string;
  project_id: string;
  name: string;
  repo_or_path: string;
  environment: string;
  status: string;
  proxy_mode: string;
  assigned_secret_ids_json: string;
  agent_id: string | null;
  notes: string;
  created_at: string;
  updated_at: string;
}

function slugify(value: string, fallback = 'item'): string {
  const cleaned = value
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .replace(/-{2,}/g, '-');
  return cleaned || fallback;
}

/** Validate and normalize a project or route slug, rejecting `.`, `..`, and dot-traversal segments. */
function validateAndNormalizeSlug(raw: string, fallback = 'item'): string {
  const trimmed = raw.trim();
  if (
    trimmed === '.' ||
    trimmed === '..' ||
    trimmed.includes('..') ||
    /^\.+$/.test(trimmed)
  ) {
    throw new KeyveilError(
      `Invalid slug "${raw}": "." and ".." traversal segments are forbidden`,
      'INVALID_SLUG',
      400,
    );
  }
  const slug = slugify(trimmed, fallback);
  if (slug === '.' || slug === '..' || slug.includes('..') || /^\.+$/.test(slug)) {
    throw new KeyveilError(
      `Invalid slug "${raw}": "." and ".." traversal segments are forbidden`,
      'INVALID_SLUG',
      400,
    );
  }
  return slug;
}

function normalizeFolder(folder?: string): string {
  if (!folder || !folder.trim()) return '/';
  let cleaned = folder.trim().replace(/\\/g, '/');
  if (!cleaned.startsWith('/')) cleaned = `/${cleaned}`;
  if (cleaned.length > 1 && cleaned.endsWith('/')) cleaned = cleaned.slice(0, -1);
  return cleaned;
}

function buildOrgFilterClause(
  orgColumnExpr: string,
  organizationId?: string,
  allowedOrgIds?: string[] | null,
): { clause: string | null; params: SQLInputValue[]; impossible: boolean } {
  const allowed =
    allowedOrgIds !== undefined && allowedOrgIds !== null ? allowedOrgIds : null;

  if (allowed !== null && allowed.length === 0) {
    return { clause: null, params: [], impossible: true };
  }

  if (organizationId) {
    if (allowed !== null && !allowed.includes(organizationId)) {
      return { clause: null, params: [], impossible: true };
    }
    return { clause: `${orgColumnExpr} = ?`, params: [organizationId], impossible: false };
  }

  if (allowed !== null) {
    const placeholders = allowed.map(() => '?').join(', ');
    return {
      clause: `${orgColumnExpr} IN (${placeholders})`,
      params: [...allowed],
      impossible: false,
    };
  }

  return { clause: null, params: [], impossible: false };
}

function parseJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function deriveDefaultAllowedLocations(
  authType: SecretAuthType,
  payload: SecretPayload,
  provider?: string,
): AllowedLocations {
  if (provider) {
    const tpl = getProviderTemplate(provider);
    if (tpl && tpl.id !== 'custom') {
      return { ...tpl.allowedLocations };
    }
  }
  switch (authType) {
    case 'bearer':
    case 'basic':
    case 'oauth2':
      return { headers: ['authorization'], allowBody: false };
    case 'custom_header':
      return {
        headers:
          payload.type === 'custom_header'
            ? payload.headers.map((h) => h.name.toLowerCase())
            : ['x-api-key'],
        allowBody: false,
      };
    case 'query_param':
      return {
        queryParams: payload.type === 'query_param' ? payload.params.map((p) => p.name) : [],
        allowBody: false,
      };
    case 'cookie':
      return { headers: ['cookie'], allowBody: false };
    case 'body_json':
      return {
        bodyFields: payload.type === 'body_json' ? Object.keys(payload.fields) : [],
        allowBody: true,
      };
  }
}

export function computeRequestFingerprint(
  agentId: string,
  grantId: string,
  method: string,
  targetUrl: string,
  bodySha256 = '',
): string {
  let normalizedUrl = targetUrl.trim();
  try {
    const u = new URL(normalizedUrl);
    normalizedUrl = `${u.origin}${u.pathname}${u.search}`;
  } catch {
    // Keep raw if not parseable
  }
  return hashToken(
    `${agentId}|${grantId}|${method.toUpperCase()}|${normalizedUrl}|${bodySha256}`,
  );
}

export function computeAuditEntryHash(
  prevHash: string,
  payload: Omit<AuditLogEntry, 'seq' | 'prevHash' | 'entryHash'>,
): string {
  return hashToken(prevHash + canonicalJson(payload));
}

function csvEscape(val: unknown): string {
  if (val === null || val === undefined) return '';
  const str = String(val);
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function buildGrantSnippets(
  token: string,
  secret: SecretMetadata,
  route: ProxyRoute | null,
  publicBaseUrl: string,
): GrantIntegrationSnippets {
  const base = publicBaseUrl.replace(/\/+$/, '');
  const tpl = getProviderTemplate(secret.provider);
  const reverseProxyUrl = route ? `${base}/r/${route.slug}` : null;
  const explicitGatewayUrl = `${base}/v1/proxy`;
  const vaultRef = `{{vault:${secret.alias}}}`;

  const sdkBaseSuffix =
    secret.provider === 'openai'
      ? '/v1'
      : secret.provider === 'openrouter'
        ? '/api/v1'
        : secret.provider === 'cloudflare'
          ? '/client/v4'
          : '';
  const sdkBaseUrl = reverseProxyUrl ? `${reverseProxyUrl}${sdkBaseSuffix}` : explicitGatewayUrl;

  const envLines: string[] = [];
  if (tpl?.sdkBaseUrlEnvKey && reverseProxyUrl) {
    envLines.push(`${tpl.sdkBaseUrlEnvKey}=${sdkBaseUrl}`);
  }
  envLines.push(`${tpl?.sdkEnvKey ?? 'KEYVEIL_TOKEN'}=${token}`);
  if (!tpl?.sdkBaseUrlEnvKey) {
    envLines.push(`KEYVEIL_URL=${base}`);
  }
  const envSnippet = envLines.join('\n');

  const sampleTargetUrl = route
    ? `${route.upstreamBaseUrl.replace(/\/+$/, '')}/`
    : `https://${secret.allowedHosts[0] ?? 'api.example.com'}/`;

  const curlSnippet = reverseProxyUrl
    ? `curl -sS "${reverseProxyUrl}/" \\\n  -H "X-Keyveil-Token: ${token}"`
    : `curl -sS "${explicitGatewayUrl}" \\\n  -H "X-Keyveil-Token: ${token}" \\\n  -H "X-Target-Url: ${sampleTargetUrl}"`;

  const typescriptSnippet = reverseProxyUrl
    ? `const res = await fetch("${reverseProxyUrl}/", {\n  headers: { "X-Keyveil-Token": "${token}" },\n});\nconst data = await res.json();`
    : `const res = await fetch("${explicitGatewayUrl}", {\n  headers: {\n    "X-Keyveil-Token": "${token}",\n    "X-Target-Url": "${sampleTargetUrl}",\n  },\n});\nconst data = await res.json();`;

  const pythonSnippet = reverseProxyUrl
    ? `import httpx\n\nres = httpx.get(\n    "${reverseProxyUrl}/",\n    headers={"X-Keyveil-Token": "${token}"},\n)\nprint(res.json())`
    : `import httpx\n\nres = httpx.get(\n    "${explicitGatewayUrl}",\n    headers={\n        "X-Keyveil-Token": "${token}",\n        "X-Target-Url": "${sampleTargetUrl}",\n    },\n)\nprint(res.json())`;

  return {
    reverseProxyUrl,
    explicitGatewayUrl,
    vaultRef,
    envSnippet,
    curlSnippet,
    typescriptSnippet,
    pythonSnippet,
  };
}

export class KeyveilStore {
  public readonly db: DatabaseSync;
  public readonly keyRing: KeyRing;
  private readonly version: string;
  private readonly sessionTtlMs: number;
  private cachedAuditVerification: {
    maxSeq: number;
    rowCount: number;
    result: AuditChainVerification;
  } | null = null;

  constructor(options: KeyveilStoreOptions) {
    this.keyRing =
      options.masterKey instanceof KeyRing
        ? options.masterKey
        : parseMasterKeyRing(options.masterKey);
    this.version = options.version ?? '1.0.0';
    this.sessionTtlMs = options.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS;
    this.db = openDatabase(options.dbPath);
  }

  // ---------------------------------------------------------------------------
  // Row Mappers
  // ---------------------------------------------------------------------------

  private mapUser(row: UserRow): UserSummary {
    return {
      id: row.id,
      email: row.email,
      name: row.name,
      role: row.role as UserRole,
      createdAt: row.created_at,
      lastLoginAt: row.last_login_at,
    };
  }

  private mapOrganization(row: OrganizationRow): Organization {
    return {
      id: row.id,
      slug: row.slug,
      name: row.name,
      description: row.description,
      ...(row.projects_count !== undefined
        ? { projectsCount: Number(row.projects_count) }
        : {}),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  private mapOperatorToken(row: OperatorTokenRow): OperatorToken {
    return {
      id: row.id,
      userId: row.user_id,
      ...(row.user_name != null ? { userName: row.user_name } : {}),
      ...(row.user_email != null ? { userEmail: row.user_email } : {}),
      ...(row.user_role != null ? { userRole: row.user_role as UserRole } : {}),
      name: row.name,
      tokenPrefix: row.token_prefix,
      allowedOrgIds:
        row.allowed_org_ids_json !== null
          ? parseJson<string[]>(row.allowed_org_ids_json, [])
          : null,
      expiresAt: row.expires_at,
      lastUsedAt: row.last_used_at,
      createdAt: row.created_at,
      revokedAt: row.revoked_at,
    };
  }

  private mapProject(row: ProjectRow): Project {
    return {
      id: row.id,
      organizationId: row.organization_id,
      ...(row.organization_name != null ? { organizationName: row.organization_name } : {}),
      ...(row.organization_slug != null ? { organizationSlug: row.organization_slug } : {}),
      slug: row.slug,
      name: row.name,
      description: row.description,
      environments: parseJson<string[]>(row.environments_json, ['dev', 'staging', 'prod']),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  private mapSecret(row: SecretRow): SecretMetadata {
    return {
      id: row.id,
      projectId: row.project_id,
      environment: row.environment,
      folder: row.folder,
      name: row.name,
      alias: row.alias,
      provider: row.provider,
      authType: row.auth_type as SecretAuthType,
      maskedPreview: row.masked_preview,
      allowedHosts: parseJson<string[]>(row.allowed_hosts_json, []),
      allowedLocations: parseJson<AllowedLocations>(row.allowed_locations_json, {}),
      tags: parseJson<string[]>(row.tags_json, []),
      metadata: parseJson<Record<string, string>>(row.metadata_json, {}),
      currentVersion: row.current_version,
      healthStatus: row.health_status as SecretHealthStatus,
      lastError: row.last_error,
      lastUsedAt: row.last_used_at,
      expiresAt: row.expires_at,
      rotationIntervalDays: row.rotation_interval_days,
      isHoneyToken: row.is_honey_token === 1,
      createdBy: row.created_by,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  private mapSecretVersionSummary(row: SecretVersionRow): SecretVersionSummary {
    const resolvedCreator =
      row.creator_name && row.creator_email
        ? `${row.creator_name} <${row.creator_email}>`
        : row.created_by;
    return {
      id: row.id,
      secretId: row.secret_id,
      version: row.version,
      maskedPreview: row.masked_preview,
      keyVersion: row.key_version,
      note: row.note,
      createdBy: resolvedCreator,
      createdAt: row.created_at,
    };
  }

  private mapRoute(row: RouteRow): ProxyRoute {
    return {
      id: row.id,
      projectId: row.project_id,
      environment: row.environment,
      slug: row.slug,
      name: row.name,
      secretId: row.secret_id,
      ...(row.secret_alias != null ? { secretAlias: row.secret_alias } : {}),
      ...(row.secret_name != null ? { secretName: row.secret_name } : {}),
      ...(row.secret_health != null
        ? { secretHealth: row.secret_health as SecretHealthStatus }
        : {}),
      upstreamBaseUrl: row.upstream_base_url,
      allowedHosts: parseJson<string[]>(row.allowed_hosts_json, []),
      allowedMethods: parseJson<string[]>(row.allowed_methods_json, []),
      allowedPathGlobs: parseJson<string[]>(row.allowed_path_globs_json, ['/**']),
      allowedLocations: parseJson<AllowedLocations>(row.allowed_locations_json, {}),
      stripRequestHeaders: parseJson<string[]>(row.strip_request_headers_json, []),
      injectHeaders: parseJson<Record<string, string>>(row.inject_headers_json, {}),
      allowPrivateUpstream: row.allow_private_upstream === 1,
      requireApproval: row.require_approval === 1,
      approvalMethods: parseJson<string[]>(row.approval_methods_json, [
        'POST',
        'PUT',
        'PATCH',
        'DELETE',
      ]),
      enabled: row.enabled === 1,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  private mapAgent(row: AgentRow): AgentIdentity {
    return {
      id: row.id,
      projectId: row.project_id,
      name: row.name,
      description: row.description,
      kind: row.kind as AgentIdentity['kind'],
      enabled: row.enabled === 1,
      killSwitch: row.kill_switch === 1,
      rateLimitRpm: row.rate_limit_rpm,
      dailyRequestLimit: row.daily_request_limit,
      trustedCidrs: parseJson<string[]>(row.trusted_cidrs_json, []),
      metadata: parseJson<Record<string, string>>(row.metadata_json, {}),
      ...(row.active_grants_count !== undefined
        ? { activeGrantsCount: Number(row.active_grants_count) }
        : {}),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  private mapGrant(row: GrantRow): AgentGrant {
    return {
      id: row.id,
      agentId: row.agent_id,
      ...(row.agent_name != null ? { agentName: row.agent_name } : {}),
      routeId: row.route_id,
      ...(row.route_slug !== undefined ? { routeSlug: row.route_slug } : {}),
      secretId: row.secret_id,
      ...(row.secret_name != null ? { secretName: row.secret_name } : {}),
      ...(row.secret_alias != null ? { secretAlias: row.secret_alias } : {}),
      tokenPrefix: row.token_prefix,
      allowedMethods:
        row.allowed_methods_json !== null
          ? parseJson<string[]>(row.allowed_methods_json, [])
          : null,
      allowedPathGlobs:
        row.allowed_path_globs_json !== null
          ? parseJson<string[]>(row.allowed_path_globs_json, [])
          : null,
      rateLimitRpm: row.rate_limit_rpm,
      maxUses: row.max_uses,
      useCount: row.use_count,
      expiresAt: row.expires_at,
      requireApproval: row.require_approval === 1,
      enabled: row.enabled === 1,
      isHoneyToken: row.is_honey_token === 1,
      lastUsedAt: row.last_used_at,
      createdAt: row.created_at,
      revokedAt: row.revoked_at,
    };
  }

  private mapApproval(row: ApprovalRow): ApprovalRequest {
    return {
      id: row.id,
      agentId: row.agent_id,
      agentName: row.agent_name,
      grantId: row.grant_id,
      routeId: row.route_id,
      routeSlug: row.route_slug,
      secretId: row.secret_id,
      secretName: row.secret_name,
      method: row.method,
      targetUrl: row.target_url,
      requestFingerprint: row.request_fingerprint,
      justification: row.justification,
      status: row.status as ApprovalStatus,
      grantDurationMinutes: row.grant_duration_minutes,
      decidedBy: row.decided_by,
      decisionNote: row.decision_note,
      expiresAt: row.expires_at,
      createdAt: row.created_at,
      decidedAt: row.decided_at,
    };
  }

  private mapAudit(row: AuditRow): AuditLogEntry {
    return {
      id: row.id,
      seq: row.seq,
      timestamp: row.timestamp,
      actorType: row.actor_type as AuditLogEntry['actorType'],
      actorId: row.actor_id,
      actorLabel: row.actor_label,
      action: row.action,
      resourceType: row.resource_type,
      resourceId: row.resource_id,
      method: row.method,
      targetHost: row.target_host,
      targetPath: row.target_path,
      statusCode: row.status_code,
      decision: row.decision as AuditDecision,
      reason: row.reason,
      durationMs: row.duration_ms,
      requestId: row.request_id,
      redactionsCount: row.redactions_count,
      tokensUsed: row.tokens_used,
      sourceIp: row.source_ip,
      prevHash: row.prev_hash,
      entryHash: row.entry_hash,
    };
  }

  private mapWebhook(row: WebhookRow): WebhookConfig {
    return {
      id: row.id,
      name: row.name,
      url: row.url,
      events: parseJson<WebhookEventType[]>(row.events_json, []),
      enabled: row.enabled === 1,
      signingSecretPreview: row.signing_secret_preview,
      lastDeliveredAt: row.last_delivered_at,
      lastStatus: row.last_status,
      createdAt: row.created_at,
    };
  }

  private mapMigrationApp(row: MigrationAppRow): MigrationApp {
    return {
      id: row.id,
      projectId: row.project_id,
      name: row.name,
      repoOrPath: row.repo_or_path,
      environment: row.environment,
      status: row.status as MigrationApp['status'],
      proxyMode: row.proxy_mode as MigrationApp['proxyMode'],
      assignedSecretIds: parseJson<string[]>(row.assigned_secret_ids_json, []),
      agentId: row.agent_id,
      notes: row.notes,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  // ---------------------------------------------------------------------------
  // System & Auth
  // ---------------------------------------------------------------------------

  getSystemState(): SystemState {
    const row = this.db
      .prepare(
        `SELECT initialized, global_kill_switch, strict_write_only, max_body_bytes, default_rate_limit_rpm
         FROM system_settings WHERE id = 1`,
      )
      .get() as unknown as SystemRow;

    return {
      initialized: row.initialized === 1,
      globalKillSwitch: row.global_kill_switch === 1,
      strictWriteOnly: row.strict_write_only === 1,
      maxBodyBytes: row.max_body_bytes,
      defaultRateLimitRpm: row.default_rate_limit_rpm,
      activeMasterKeyVersion: this.keyRing.activeVersion,
      masterKeyVersions: [...this.keyRing.versions],
      version: this.version,
    };
  }

  updateSystemState(
    patch: Partial<
      Pick<SystemState, 'globalKillSwitch' | 'maxBodyBytes' | 'defaultRateLimitRpm' | 'strictWriteOnly'>
    >,
  ): SystemState {
    const current = this.getSystemState();
    const globalKillSwitch =
      patch.globalKillSwitch !== undefined ? (patch.globalKillSwitch ? 1 : 0) : current.globalKillSwitch ? 1 : 0;
    const strictWriteOnly =
      patch.strictWriteOnly !== undefined ? (patch.strictWriteOnly ? 1 : 0) : current.strictWriteOnly ? 1 : 0;
    const maxBodyBytes =
      patch.maxBodyBytes !== undefined
        ? Math.max(1024, Math.floor(patch.maxBodyBytes))
        : current.maxBodyBytes;
    const defaultRateLimitRpm =
      patch.defaultRateLimitRpm !== undefined
        ? Math.max(1, Math.floor(patch.defaultRateLimitRpm))
        : current.defaultRateLimitRpm;

    this.db
      .prepare(
        `UPDATE system_settings
         SET global_kill_switch = ?, strict_write_only = ?, max_body_bytes = ?, default_rate_limit_rpm = ?, updated_at = ?
         WHERE id = 1`,
      )
      .run(
        globalKillSwitch,
        strictWriteOnly,
        maxBodyBytes,
        defaultRateLimitRpm,
        new Date().toISOString(),
      );

    return this.getSystemState();
  }

  isInitialized(): boolean {
    return this.getSystemState().initialized;
  }

  setupInitialAdmin(input: {
    email: string;
    name: string;
    password: string;
    organizationName?: string;
  }): {
    user: UserSummary;
    organization: Organization;
    project: Project;
    sessionId: string;
    csrfToken: string;
  } {
    const email = input.email.trim().toLowerCase();
    const name = input.name.trim();
    if (!email || !email.includes('@')) {
      throw new KeyveilError('A valid email address is required', 'INVALID_EMAIL', 400);
    }
    if (!name) {
      throw new KeyveilError('Admin name is required', 'INVALID_NAME', 400);
    }
    if (!input.password || input.password.length < 8) {
      throw new KeyveilError(
        'Password must be at least 8 characters long',
        'WEAK_PASSWORD',
        400,
      );
    }

    return runInTransaction(this.db, () => {
      if (this.isInitialized()) {
        throw new KeyveilError('Keyveil has already been initialized', 'ALREADY_INITIALIZED', 409);
      }

      const now = new Date().toISOString();
      const userId = randomUUID();
      const passwordHash = hashPassword(input.password);

      this.db
        .prepare(
          `INSERT INTO users (id, email, name, role, password_hash, created_at, last_login_at)
           VALUES (?, ?, ?, 'admin', ?, ?, ?)`,
        )
        .run(userId, email, name, passwordHash, now, now);

      const customOrgName = input.organizationName?.trim();
      const organization = this.createOrganization({
        name: customOrgName || 'Default Organization',
        slug: customOrgName ? undefined : 'default',
        description: 'Primary Keyveil organization',
      });

      const project = this.createProject({
        organizationId: organization.id,
        name: 'Default Project',
        slug: 'default',
        description: 'Primary Keyveil zero-exposure vault project',
        environments: ['dev', 'staging', 'prod'],
      });

      this.db
        .prepare(`UPDATE system_settings SET initialized = 1, updated_at = ? WHERE id = 1`)
        .run(now);

      const session = this.createSession(userId);

      return {
        user: session.user,
        organization: this.getOrganization(organization.id)!,
        project,
        sessionId: session.sessionId,
        csrfToken: session.csrfToken,
      };
    });
  }

  authenticateUser(email: string, password: string): UserSummary | null {
    const normalizedEmail = email.trim().toLowerCase();
    const row = this.db
      .prepare(`SELECT * FROM users WHERE email = ?`)
      .get(normalizedEmail) as unknown as UserRow | undefined;

    if (!row) return null;
    if (!verifyPassword(password, row.password_hash)) return null;

    const now = new Date().toISOString();
    this.db.prepare(`UPDATE users SET last_login_at = ? WHERE id = ?`).run(now, row.id);
    return this.mapUser({ ...row, last_login_at: now });
  }

  /**
   * Non-blocking async user authentication using `verifyPasswordAsync`.
   * Executes a dummy scrypt check on unknown emails to mitigate timing-based user enumeration.
   */
  async authenticateUserAsync(email: string, password: string): Promise<UserSummary | null> {
    const normalizedEmail = email.trim().toLowerCase();
    const row = this.db
      .prepare(`SELECT * FROM users WHERE email = ?`)
      .get(normalizedEmail) as unknown as UserRow | undefined;

    if (!row) {
      await verifyPasswordAsync(password, DUMMY_PASSWORD_HASH);
      return null;
    }

    const valid = await verifyPasswordAsync(password, row.password_hash);
    if (!valid) return null;

    const now = new Date().toISOString();
    this.db.prepare(`UPDATE users SET last_login_at = ? WHERE id = ?`).run(now, row.id);
    return this.mapUser({ ...row, last_login_at: now });
  }

  createSession(userId: string): CreatedSessionResult {
    const userRow = this.db
      .prepare(`SELECT * FROM users WHERE id = ?`)
      .get(userId) as unknown as UserRow | undefined;
    if (!userRow) {
      throw new KeyveilError('User not found', 'USER_NOT_FOUND', 404);
    }

    const sessionId = generateRandomToken(32);
    const tokenHash = hashToken(sessionId);
    const csrfToken = generateRandomToken(32);
    const now = new Date();
    const createdAt = now.toISOString();
    const expiresAt = new Date(now.getTime() + this.sessionTtlMs).toISOString();

    this.db
      .prepare(
        `INSERT INTO sessions (id, token_hash, user_id, csrf_token, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(randomUUID(), tokenHash, userId, csrfToken, expiresAt, createdAt);

    return {
      sessionId,
      csrfToken,
      expiresAt,
      user: this.mapUser(userRow),
    };
  }

  getSession(sessionId: string): SessionInfo | null {
    if (!sessionId) return null;
    const tokenHash = hashToken(sessionId);
    const row = this.db
      .prepare(
        `SELECT s.id AS session_id, s.user_id, s.csrf_token, s.expires_at,
                u.id AS u_id, u.email AS u_email, u.name AS u_name, u.role AS u_role,
                u.created_at AS u_created_at, u.last_login_at AS u_last_login_at
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ?`,
      )
      .get(tokenHash) as unknown as SessionJoinedRow | undefined;

    if (!row) return null;
    if (new Date(row.expires_at).getTime() <= Date.now()) {
      this.db.prepare(`DELETE FROM sessions WHERE id = ?`).run(row.session_id);
      return null;
    }

    return {
      id: row.session_id,
      userId: row.user_id,
      csrfToken: row.csrf_token,
      expiresAt: row.expires_at,
      user: {
        id: row.u_id,
        email: row.u_email,
        name: row.u_name,
        role: row.u_role as UserRole,
        createdAt: row.u_created_at,
        lastLoginAt: row.u_last_login_at,
      },
    };
  }

  deleteSession(sessionId: string): void {
    if (!sessionId) return;
    const tokenHash = hashToken(sessionId);
    this.db
      .prepare(`DELETE FROM sessions WHERE token_hash = ? OR id = ?`)
      .run(tokenHash, sessionId);
  }

  listUsers(): UserSummary[] {
    const rows = this.db
      .prepare(`SELECT * FROM users ORDER BY created_at ASC`)
      .all() as unknown as UserRow[];
    return rows.map((r) => this.mapUser(r));
  }

  createUser(input: {
    email: string;
    name: string;
    password: string;
    role: UserRole;
  }): UserSummary {
    const email = input.email.trim().toLowerCase();
    const name = input.name.trim();
    if (!email || !email.includes('@')) {
      throw new KeyveilError('A valid email address is required', 'INVALID_EMAIL', 400);
    }
    if (!name) {
      throw new KeyveilError('User name is required', 'INVALID_NAME', 400);
    }
    if (!input.password || input.password.length < 8) {
      throw new KeyveilError(
        'Password must be at least 8 characters long',
        'WEAK_PASSWORD',
        400,
      );
    }

    const existing = this.db
      .prepare(`SELECT id FROM users WHERE email = ?`)
      .get(email) as unknown as { id: string } | undefined;
    if (existing) {
      throw new KeyveilError(`User with email "${email}" already exists`, 'EMAIL_EXISTS', 409);
    }

    const id = randomUUID();
    const now = new Date().toISOString();
    const passwordHash = hashPassword(input.password);

    this.db
      .prepare(
        `INSERT INTO users (id, email, name, role, password_hash, created_at, last_login_at)
         VALUES (?, ?, ?, ?, ?, ?, NULL)`,
      )
      .run(id, email, name, input.role, passwordHash, now);

    return {
      id,
      email,
      name,
      role: input.role,
      createdAt: now,
      lastLoginAt: null,
    };
  }

  deleteUser(id: string): boolean {
    const target = this.db
      .prepare(`SELECT id, role FROM users WHERE id = ?`)
      .get(id) as unknown as { id: string; role: string } | undefined;
    if (!target) return false;

    if (target.role === 'admin') {
      const adminCountRow = this.db
        .prepare(`SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin'`)
        .get() as unknown as { cnt: number };
      if (Number(adminCountRow.cnt) <= 1) {
        throw new KeyveilError(
          'Cannot delete the last remaining admin user',
          'LAST_ADMIN_PROTECTED',
          400,
        );
      }
    }

    const res = this.db.prepare(`DELETE FROM users WHERE id = ?`).run(id);
    return Number(res.changes) > 0;
  }

  // ---------------------------------------------------------------------------
  // Organizations
  // ---------------------------------------------------------------------------

  listOrganizations(allowedOrgIds?: string[] | null): Organization[] {
    const orgFilter = buildOrgFilterClause('o.id', undefined, allowedOrgIds);
    if (orgFilter.impossible) return [];

    const whereSql = orgFilter.clause ? `WHERE ${orgFilter.clause}` : '';
    const rows = this.db
      .prepare(
        `SELECT o.*,
           (SELECT COUNT(*) FROM projects p WHERE p.organization_id = o.id) AS projects_count
         FROM organizations o
         ${whereSql}
         ORDER BY o.created_at ASC`,
      )
      .all(...orgFilter.params) as unknown as OrganizationRow[];
    return rows.map((r) => this.mapOrganization(r));
  }

  getOrganization(idOrSlug: string): Organization | null {
    const row = this.db
      .prepare(
        `SELECT o.*,
           (SELECT COUNT(*) FROM projects p WHERE p.organization_id = o.id) AS projects_count
         FROM organizations o
         WHERE o.id = ? OR o.slug = ?
         LIMIT 1`,
      )
      .get(idOrSlug, idOrSlug) as unknown as OrganizationRow | undefined;
    return row ? this.mapOrganization(row) : null;
  }

  createOrganization(input: CreateOrganizationInput): Organization {
    const name = input.name.trim();
    if (!name) {
      throw new KeyveilError('Organization name is required', 'INVALID_ORGANIZATION_NAME', 400);
    }
    const slug = validateAndNormalizeSlug(input.slug ?? name, 'org');
    const existing = this.db
      .prepare(`SELECT id FROM organizations WHERE slug = ?`)
      .get(slug) as unknown as { id: string } | undefined;
    if (existing) {
      throw new KeyveilError(
        `Organization slug "${slug}" already exists`,
        'ORGANIZATION_SLUG_EXISTS',
        409,
      );
    }

    const id = randomUUID();
    const now = new Date().toISOString();
    const description = input.description?.trim() ?? '';

    this.db
      .prepare(
        `INSERT INTO organizations (id, slug, name, description, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(id, slug, name, description, now, now);

    return {
      id,
      slug,
      name,
      description,
      projectsCount: 0,
      createdAt: now,
      updatedAt: now,
    };
  }

  updateOrganization(id: string, input: UpdateOrganizationInput): Organization {
    const existing = this.db
      .prepare(`SELECT * FROM organizations WHERE id = ?`)
      .get(id) as unknown as OrganizationRow | undefined;
    if (!existing) {
      throw new KeyveilError(`Organization "${id}" not found`, 'ORGANIZATION_NOT_FOUND', 404);
    }

    const name = input.name !== undefined ? input.name.trim() : existing.name;
    if (!name) {
      throw new KeyveilError(
        'Organization name cannot be empty',
        'INVALID_ORGANIZATION_NAME',
        400,
      );
    }
    const description =
      input.description !== undefined ? input.description.trim() : existing.description;
    const now = new Date().toISOString();

    this.db
      .prepare(`UPDATE organizations SET name = ?, description = ?, updated_at = ? WHERE id = ?`)
      .run(name, description, now, id);

    return this.getOrganization(id)!;
  }

  deleteOrganization(id: string): void {
    runInTransaction(this.db, () => {
      const existing = this.db
        .prepare(`SELECT id FROM organizations WHERE id = ?`)
        .get(id) as unknown as { id: string } | undefined;
      if (!existing) {
        throw new KeyveilError(`Organization "${id}" not found`, 'ORGANIZATION_NOT_FOUND', 404);
      }

      const countRow = this.db
        .prepare(`SELECT COUNT(*) AS cnt FROM organizations`)
        .get() as unknown as { cnt: number };
      if (Number(countRow.cnt) <= 1) {
        throw new KeyveilError(
          'Cannot delete the last remaining organization',
          'LAST_ORGANIZATION_REQUIRED',
          400,
        );
      }

      this.db.prepare(`DELETE FROM organizations WHERE id = ?`).run(id);
    });
  }

  // ---------------------------------------------------------------------------
  // Operator Access Tokens (`kvo_...`)
  // ---------------------------------------------------------------------------

  createOperatorToken(
    userId: string,
    input: CreateOperatorTokenInput,
  ): CreateOperatorTokenResponse {
    const userRow = this.db
      .prepare(`SELECT id FROM users WHERE id = ?`)
      .get(userId) as unknown as { id: string } | undefined;
    if (!userRow) {
      throw new KeyveilError(`User "${userId}" not found`, 'USER_NOT_FOUND', 404);
    }

    const name = input.name.trim();
    if (!name) {
      throw new KeyveilError('Operator token name is required', 'INVALID_TOKEN_NAME', 400);
    }

    let allowedOrgIds: string[] | null = null;
    if (input.allowedOrgIds !== undefined && input.allowedOrgIds !== null) {
      const uniqueIds = Array.from(
        new Set(input.allowedOrgIds.map((orgId) => orgId.trim()).filter(Boolean)),
      );
      for (const orgId of uniqueIds) {
        const orgRow = this.db
          .prepare(`SELECT id FROM organizations WHERE id = ?`)
          .get(orgId) as unknown as { id: string } | undefined;
        if (!orgRow) {
          throw new KeyveilError(
            `Organization "${orgId}" not found`,
            'ORGANIZATION_NOT_FOUND',
            404,
          );
        }
      }
      allowedOrgIds = uniqueIds;
    }

    let expiresAt: string | null = null;
    if (input.expiresAt !== undefined && input.expiresAt !== null && input.expiresAt.trim()) {
      const parsedMs = Date.parse(input.expiresAt);
      if (Number.isNaN(parsedMs)) {
        throw new KeyveilError('Invalid expiresAt timestamp', 'INVALID_EXPIRES_AT', 400);
      }
      expiresAt = new Date(parsedMs).toISOString();
    }

    const { token, prefix, hash } = generateOperatorToken();
    const id = randomUUID();
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO operator_tokens (
          id, user_id, name, token_prefix, token_hash, allowed_org_ids_json,
          expires_at, last_used_at, created_at, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL)`,
      )
      .run(
        id,
        userId,
        name,
        prefix,
        hash,
        allowedOrgIds !== null ? JSON.stringify(allowedOrgIds) : null,
        expiresAt,
        now,
      );

    return {
      operatorToken: this.getOperatorToken(id)!,
      token,
    };
  }

  getOperatorToken(id: string): OperatorToken | null {
    const row = this.db
      .prepare(
        `SELECT t.*, u.name AS user_name, u.email AS user_email, u.role AS user_role
         FROM operator_tokens t
         LEFT JOIN users u ON u.id = t.user_id
         WHERE t.id = ?`,
      )
      .get(id) as unknown as OperatorTokenRow | undefined;
    return row ? this.mapOperatorToken(row) : null;
  }

  listOperatorTokens(filter: { userId?: string } = {}): OperatorToken[] {
    const rows = (
      filter.userId
        ? this.db
            .prepare(
              `SELECT t.*, u.name AS user_name, u.email AS user_email, u.role AS user_role
               FROM operator_tokens t
               LEFT JOIN users u ON u.id = t.user_id
               WHERE t.user_id = ?
               ORDER BY t.created_at DESC`,
            )
            .all(filter.userId)
        : this.db
            .prepare(
              `SELECT t.*, u.name AS user_name, u.email AS user_email, u.role AS user_role
               FROM operator_tokens t
               LEFT JOIN users u ON u.id = t.user_id
               ORDER BY t.created_at DESC`,
            )
            .all()
    ) as unknown as OperatorTokenRow[];
    return rows.map((r) => this.mapOperatorToken(r));
  }

  /**
   * Look up an active Control Plane operator access token (`kvo_...`) by SHA-256 hash.
   * Rejects tokens without `kvo_` prefix, revoked tokens, and expired tokens; updates `last_used_at`.
   */
  findActiveOperatorToken(
    rawToken: string,
  ): { operatorToken: OperatorToken; user: UserSummary } | null {
    if (!rawToken || !rawToken.startsWith(OPERATOR_TOKEN_PREFIX)) {
      return null;
    }

    const tokenHash = hashToken(rawToken);
    const row = this.db
      .prepare(
        `SELECT t.*,
                u.id AS u_id, u.email AS u_email, u.name AS u_name, u.role AS u_role,
                u.created_at AS u_created_at, u.last_login_at AS u_last_login_at
         FROM operator_tokens t
         JOIN users u ON u.id = t.user_id
         WHERE t.token_hash = ?`,
      )
      .get(tokenHash) as unknown as OperatorTokenJoinedUserRow | undefined;

    if (!row) return null;
    if (row.revoked_at !== null) return null;
    if (row.expires_at !== null && new Date(row.expires_at).getTime() <= Date.now()) {
      return null;
    }

    const now = new Date().toISOString();
    this.db.prepare(`UPDATE operator_tokens SET last_used_at = ? WHERE id = ?`).run(now, row.id);

    const operatorToken = this.mapOperatorToken({
      ...row,
      last_used_at: now,
      user_name: row.u_name,
      user_email: row.u_email,
      user_role: row.u_role,
    });
    const user: UserSummary = {
      id: row.u_id,
      email: row.u_email,
      name: row.u_name,
      role: row.u_role as UserRole,
      createdAt: row.u_created_at,
      lastLoginAt: row.u_last_login_at,
    };

    return { operatorToken, user };
  }

  /** Immediately revoke an operator access token (0ms instant revocation). */
  revokeOperatorToken(id: string): OperatorToken {
    const existing = this.getOperatorToken(id);
    if (!existing) {
      throw new KeyveilError(
        `Operator token "${id}" not found`,
        'OPERATOR_TOKEN_NOT_FOUND',
        404,
      );
    }

    const now = new Date().toISOString();
    this.db
      .prepare(`UPDATE operator_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?`)
      .run(now, id);

    return this.getOperatorToken(id)!;
  }

  // ---------------------------------------------------------------------------
  // Projects & DEK Envelope Management
  // ---------------------------------------------------------------------------

  private getProjectDek(projectId: string): { dek: Buffer; keyVersion: string } {
    const row = this.db
      .prepare(`SELECT id, wrapped_dek, dek_key_version FROM projects WHERE id = ?`)
      .get(projectId) as unknown as
      | { id: string; wrapped_dek: string; dek_key_version: string }
      | undefined;

    if (!row) {
      throw new KeyveilError(`Project "${projectId}" not found`, 'PROJECT_NOT_FOUND', 404);
    }

    const dek = unwrapProjectDek(row.wrapped_dek, this.keyRing, projectId, row.dek_key_version);
    return { dek, keyVersion: row.dek_key_version };
  }

  private getOrCreateDefaultOrganizationId(): string {
    const existing = this.db
      .prepare(
        `SELECT id FROM organizations
         ORDER BY CASE WHEN slug = 'default' THEN 0 ELSE 1 END, created_at ASC
         LIMIT 1`,
      )
      .get() as unknown as { id: string } | undefined;
    if (existing) {
      return existing.id;
    }
    return this.createOrganization({
      name: 'Default Organization',
      slug: 'default',
      description: 'Primary Keyveil organization',
    }).id;
  }

  getProjectOrganizationId(projectId: string): string | null {
    const row = this.db
      .prepare(`SELECT organization_id FROM projects WHERE id = ?`)
      .get(projectId) as unknown as { organization_id: string } | undefined;
    return row?.organization_id ?? null;
  }

  getSecretOrganizationId(secretId: string): string | null {
    const row = this.db
      .prepare(
        `SELECT p.organization_id
         FROM secrets s
         JOIN projects p ON p.id = s.project_id
         WHERE s.id = ?`,
      )
      .get(secretId) as unknown as { organization_id: string } | undefined;
    return row?.organization_id ?? null;
  }

  getRouteOrganizationId(routeId: string): string | null {
    const row = this.db
      .prepare(
        `SELECT p.organization_id
         FROM proxy_routes r
         JOIN projects p ON p.id = r.project_id
         WHERE r.id = ?`,
      )
      .get(routeId) as unknown as { organization_id: string } | undefined;
    return row?.organization_id ?? null;
  }

  getAgentOrganizationId(agentId: string): string | null {
    const row = this.db
      .prepare(
        `SELECT p.organization_id
         FROM agents a
         JOIN projects p ON p.id = a.project_id
         WHERE a.id = ?`,
      )
      .get(agentId) as unknown as { organization_id: string } | undefined;
    return row?.organization_id ?? null;
  }

  listProjects(filter?: ProjectListFilter | string): Project[] {
    const normalized: ProjectListFilter =
      typeof filter === 'string' ? { organizationId: filter } : filter ?? {};
    const orgFilter = buildOrgFilterClause(
      'p.organization_id',
      normalized.organizationId,
      normalized.allowedOrgIds,
    );
    if (orgFilter.impossible) return [];

    const whereSql = orgFilter.clause ? `WHERE ${orgFilter.clause}` : '';
    const rows = this.db
      .prepare(
        `SELECT p.*, o.name AS organization_name, o.slug AS organization_slug
         FROM projects p
         LEFT JOIN organizations o ON o.id = p.organization_id
         ${whereSql}
         ORDER BY p.created_at ASC`,
      )
      .all(...orgFilter.params) as unknown as ProjectRow[];
    return rows.map((r) => this.mapProject(r));
  }

  getProject(id: string): Project | null {
    const row = this.db
      .prepare(
        `SELECT p.*, o.name AS organization_name, o.slug AS organization_slug
         FROM projects p
         LEFT JOIN organizations o ON o.id = p.organization_id
         WHERE p.id = ?`,
      )
      .get(id) as unknown as ProjectRow | undefined;
    return row ? this.mapProject(row) : null;
  }

  getProjectBySlug(slug: string): Project | null {
    const row = this.db
      .prepare(
        `SELECT p.*, o.name AS organization_name, o.slug AS organization_slug
         FROM projects p
         LEFT JOIN organizations o ON o.id = p.organization_id
         WHERE p.slug = ?`,
      )
      .get(slug) as unknown as ProjectRow | undefined;
    return row ? this.mapProject(row) : null;
  }

  createProject(input: {
    organizationId?: string;
    name: string;
    slug?: string;
    description?: string;
    environments?: string[];
  }): Project {
    const name = input.name.trim();
    if (!name) {
      throw new KeyveilError('Project name is required', 'INVALID_PROJECT_NAME', 400);
    }

    let organizationId: string;
    if (input.organizationId !== undefined && input.organizationId.trim()) {
      const org = this.db
        .prepare(`SELECT id FROM organizations WHERE id = ?`)
        .get(input.organizationId.trim()) as unknown as { id: string } | undefined;
      if (!org) {
        throw new KeyveilError(
          `Organization "${input.organizationId}" not found`,
          'ORGANIZATION_NOT_FOUND',
          404,
        );
      }
      organizationId = org.id;
    } else {
      organizationId = this.getOrCreateDefaultOrganizationId();
    }

    const slug = validateAndNormalizeSlug(input.slug ?? name, 'project');
    const existing = this.db
      .prepare(`SELECT id FROM projects WHERE slug = ?`)
      .get(slug) as unknown as { id: string } | undefined;
    if (existing) {
      throw new KeyveilError(`Project slug "${slug}" already exists`, 'PROJECT_SLUG_EXISTS', 409);
    }

    const id = randomUUID();
    const now = new Date().toISOString();
    const environments =
      input.environments && input.environments.length > 0
        ? Array.from(new Set(input.environments.map((e) => e.trim()).filter(Boolean)))
        : ['dev', 'staging', 'prod'];

    const dek = generateProjectDek();
    const { wrappedDek, keyVersion } = wrapProjectDek(dek, this.keyRing, id);

    this.db
      .prepare(
        `INSERT INTO projects (id, organization_id, slug, name, description, environments_json, wrapped_dek, dek_key_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        organizationId,
        slug,
        name,
        input.description?.trim() ?? '',
        JSON.stringify(environments),
        wrappedDek,
        keyVersion,
        now,
        now,
      );

    return this.getProject(id)!;
  }

  updateProject(
    id: string,
    input: { name?: string; description?: string; environments?: string[] },
  ): Project | null {
    const existing = this.getProject(id);
    if (!existing) return null;

    const name = input.name !== undefined ? input.name.trim() : existing.name;
    if (!name) {
      throw new KeyveilError('Project name cannot be empty', 'INVALID_PROJECT_NAME', 400);
    }
    const description =
      input.description !== undefined ? input.description.trim() : existing.description;
    const environments =
      input.environments !== undefined && input.environments.length > 0
        ? Array.from(new Set(input.environments.map((e) => e.trim()).filter(Boolean)))
        : existing.environments;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `UPDATE projects SET name = ?, description = ?, environments_json = ?, updated_at = ? WHERE id = ?`,
      )
      .run(name, description, JSON.stringify(environments), now, id);

    return {
      ...existing,
      name,
      description,
      environments,
      updatedAt: now,
    };
  }

  deleteProject(id: string): boolean {
    const res = this.db.prepare(`DELETE FROM projects WHERE id = ?`).run(id);
    return Number(res.changes) > 0;
  }

  /** Re-wrap every project DEK (and encrypted webhook signing secrets) under a target master key version. */
  rewrapProjectDeks(targetKeyVersion?: string): {
    rewrappedCount: number;
    rewrappedWebhooks: number;
    targetKeyVersion: string;
  } {
    const version = targetKeyVersion ?? this.keyRing.activeVersion;
    // Validate target version exists in keyRing up front
    this.keyRing.getKey(version);

    return runInTransaction(this.db, () => {
      const now = new Date().toISOString();
      const projects = this.db
        .prepare(`SELECT id, wrapped_dek, dek_key_version FROM projects`)
        .all() as unknown as Array<{
        id: string;
        wrapped_dek: string;
        dek_key_version: string;
      }>;

      let rewrappedCount = 0;
      const updateProjectStmt = this.db.prepare(
        `UPDATE projects SET wrapped_dek = ?, dek_key_version = ?, updated_at = ? WHERE id = ?`,
      );

      for (const proj of projects) {
        if (proj.dek_key_version === version) continue;
        const { wrappedDek, keyVersion } = rewrapProjectDek(
          proj.wrapped_dek,
          this.keyRing,
          proj.id,
          version,
        );
        updateProjectStmt.run(wrappedDek, keyVersion, now, proj.id);
        rewrappedCount += 1;
      }

      // Also re-encrypt webhook signing secrets under the target master key version
      const webhooks = this.db
        .prepare(`SELECT id, signing_secret_encrypted, signing_secret_key_version FROM webhooks`)
        .all() as unknown as Array<{
        id: string;
        signing_secret_encrypted: string;
        signing_secret_key_version: string;
      }>;

      let rewrappedWebhooks = 0;
      const updateWebhookStmt = this.db.prepare(
        `UPDATE webhooks SET signing_secret_encrypted = ?, signing_secret_key_version = ? WHERE id = ?`,
      );
      for (const wh of webhooks) {
        if (wh.signing_secret_key_version === version) continue;
        const plainSecret = decryptSystemSecret(wh.signing_secret_encrypted, this.keyRing, wh.id);
        const reEncrypted = encryptSystemSecret(plainSecret, this.keyRing, wh.id, version);
        updateWebhookStmt.run(reEncrypted.encrypted, reEncrypted.keyVersion, wh.id);
        rewrappedWebhooks += 1;
      }

      return { rewrappedCount, rewrappedWebhooks, targetKeyVersion: version };
    });
  }

  // ---------------------------------------------------------------------------
  // Secrets (WRITE-ONLY Vault)
  // ---------------------------------------------------------------------------

  listSecrets(filter: SecretListFilter = {}): SecretMetadata[] {
    const orgFilter = buildOrgFilterClause(
      'p.organization_id',
      filter.organizationId,
      filter.allowedOrgIds,
    );
    if (orgFilter.impossible) return [];

    const clauses: string[] = [];
    const params: SQLInputValue[] = [];

    if (orgFilter.clause) {
      clauses.push(orgFilter.clause);
      params.push(...orgFilter.params);
    }
    if (filter.projectId) {
      clauses.push('s.project_id = ?');
      params.push(filter.projectId);
    }
    if (filter.environment) {
      clauses.push('s.environment = ?');
      params.push(filter.environment);
    }
    if (filter.folder) {
      clauses.push('s.folder = ?');
      params.push(normalizeFolder(filter.folder));
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(
        `SELECT s.*
         FROM secrets s
         JOIN projects p ON p.id = s.project_id
         ${whereSql}
         ORDER BY s.updated_at DESC`,
      )
      .all(...params) as unknown as SecretRow[];

    let results = rows.map((r) => this.mapSecret(r));

    if (filter.tag) {
      const targetTag = filter.tag.trim().toLowerCase();
      results = results.filter((s) => s.tags.some((t) => t.toLowerCase() === targetTag));
    }

    if (filter.q && filter.q.trim()) {
      const needle = filter.q.trim().toLowerCase();
      results = results.filter(
        (s) =>
          s.name.toLowerCase().includes(needle) ||
          s.alias.toLowerCase().includes(needle) ||
          s.provider.toLowerCase().includes(needle) ||
          s.folder.toLowerCase().includes(needle) ||
          s.tags.some((t) => t.toLowerCase().includes(needle)) ||
          s.allowedHosts.some((h) => h.toLowerCase().includes(needle)),
      );
    }

    return results;
  }

  getSecret(id: string): SecretMetadata | null {
    const row = this.db
      .prepare(`SELECT * FROM secrets WHERE id = ?`)
      .get(id) as unknown as SecretRow | undefined;
    return row ? this.mapSecret(row) : null;
  }

  getSecretByAlias(projectId: string, environment: string, alias: string): SecretMetadata | null {
    const row = this.db
      .prepare(`SELECT * FROM secrets WHERE project_id = ? AND environment = ? AND alias = ?`)
      .get(projectId, environment, alias) as unknown as SecretRow | undefined;
    return row ? this.mapSecret(row) : null;
  }

  getSecretWithVersions(
    id: string,
  ): { secret: SecretMetadata; versions: SecretVersionSummary[] } | null {
    const secret = this.getSecret(id);
    if (!secret) return null;

    const versionRows = this.db
      .prepare(
        `SELECT sv.*, u.name AS creator_name, u.email AS creator_email
         FROM secret_versions sv
         LEFT JOIN users u ON u.id = sv.created_by
         WHERE sv.secret_id = ?
         ORDER BY sv.version DESC`,
      )
      .all(id) as unknown as SecretVersionRow[];

    return {
      secret,
      versions: versionRows.map((v) => this.mapSecretVersionSummary(v)),
    };
  }

  private generateUniqueSecretAlias(
    projectId: string,
    environment: string,
    desired: string,
  ): string {
    const base = slugify(desired, 'secret');
    let candidate = base;
    let suffix = 2;
    while (
      this.db
        .prepare(`SELECT 1 FROM secrets WHERE project_id = ? AND environment = ? AND alias = ?`)
        .get(projectId, environment, candidate)
    ) {
      candidate = `${base}-${suffix++}`;
    }
    return candidate;
  }

  private generateUniqueRouteSlug(desired: string, environment: string): string {
    const base = slugify(desired, 'route');
    if (!this.db.prepare(`SELECT 1 FROM proxy_routes WHERE slug = ?`).get(base)) {
      return base;
    }
    const envBase = slugify(`${base}-${environment}`, 'route');
    let candidate = envBase;
    let suffix = 2;
    while (this.db.prepare(`SELECT 1 FROM proxy_routes WHERE slug = ?`).get(candidate)) {
      candidate = `${envBase}-${suffix++}`;
    }
    return candidate;
  }

  createSecret(
    input: CreateSecretInput,
    actorId: string,
    _publicBaseUrl?: string,
  ): { secret: SecretMetadata; route?: ProxyRoute } {
    if (!input.name || !input.name.trim()) {
      throw new KeyveilError('Secret name is required', 'INVALID_SECRET_NAME', 400);
    }
    if (!input.allowedHosts || input.allowedHosts.length === 0) {
      throw new KeyveilError(
        'At least one allowedHost is required (mandatory destination binding)',
        'ALLOWED_HOSTS_REQUIRED',
        400,
      );
    }
    if (input.payload.type !== input.authType) {
      throw new KeyveilError(
        `Secret payload type "${input.payload.type}" does not match authType "${input.authType}"`,
        'PAYLOAD_TYPE_MISMATCH',
        400,
      );
    }

    return runInTransaction(this.db, () => {
      const { dek, keyVersion } = this.getProjectDek(input.projectId);
      const id = randomUUID();
      const now = new Date().toISOString();
      const folder = normalizeFolder(input.folder);
      const provider = (input.provider ?? 'custom').trim() || 'custom';
      const alias = input.alias
        ? slugify(input.alias, 'secret')
        : this.generateUniqueSecretAlias(input.projectId, input.environment, input.name);

      if (
        input.alias &&
        this.db
          .prepare(`SELECT 1 FROM secrets WHERE project_id = ? AND environment = ? AND alias = ?`)
          .get(input.projectId, input.environment, alias)
      ) {
        throw new KeyveilError(
          `Secret alias "${alias}" already exists in environment "${input.environment}"`,
          'SECRET_ALIAS_EXISTS',
          409,
        );
      }

      const allowedHosts = Array.from(
        new Set(input.allowedHosts.map((h) => h.trim().toLowerCase()).filter(Boolean)),
      );
      if (allowedHosts.length === 0) {
        throw new KeyveilError(
          'At least one valid allowedHost is required',
          'ALLOWED_HOSTS_REQUIRED',
          400,
        );
      }

      const allowedLocations =
        input.allowedLocations ??
        deriveDefaultAllowedLocations(input.authType, input.payload, provider);
      const tags = Array.from(new Set((input.tags ?? []).map((t) => t.trim()).filter(Boolean)));
      const metadata = input.metadata ?? {};
      const maskedPreview = maskSecretPayload(input.payload);

      const encrypted = encryptSecretPayload(input.payload, dek, {
        projectId: input.projectId,
        secretId: id,
        version: 1,
        environment: input.environment,
      });

      this.db
        .prepare(
          `INSERT INTO secrets (
            id, project_id, environment, folder, name, alias, provider, auth_type,
            masked_preview, allowed_hosts_json, allowed_locations_json, tags_json,
            metadata_json, current_version, health_status, last_error, last_used_at,
            expires_at, rotation_interval_days, is_honey_token, created_by, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'unknown', NULL, NULL, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          id,
          input.projectId,
          input.environment,
          folder,
          input.name.trim(),
          alias,
          provider,
          input.authType,
          maskedPreview,
          JSON.stringify(allowedHosts),
          JSON.stringify(allowedLocations),
          JSON.stringify(tags),
          JSON.stringify(metadata),
          input.expiresAt ?? null,
          input.rotationIntervalDays ?? null,
          input.isHoneyToken ? 1 : 0,
          actorId,
          now,
          now,
        );

      this.db
        .prepare(
          `INSERT INTO secret_versions (
            id, secret_id, version, ciphertext, iv, auth_tag, masked_preview,
            key_version, note, created_by, created_at
          ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          randomUUID(),
          id,
          encrypted.ciphertext,
          encrypted.iv,
          encrypted.authTag,
          maskedPreview,
          keyVersion,
          'Initial version',
          actorId,
          now,
        );

      const secret = this.getSecret(id)!;

      let route: ProxyRoute | undefined;
      if (input.createDefaultRoute) {
        const tpl = getProviderTemplate(provider);
        const rawUpstream =
          input.upstreamBaseUrl?.trim() ||
          (tpl && tpl.id !== 'custom' && !tpl.upstreamBaseUrl.includes('YOUR_PROJECT')
            ? tpl.upstreamBaseUrl
            : `https://${allowedHosts[0].replace(/^\*\./, '')}`);
        const desiredSlug = tpl && tpl.id !== 'custom' ? tpl.routeSlug : alias;
        const slug = this.generateUniqueRouteSlug(desiredSlug, input.environment);

        route = this.createRoute({
          projectId: input.projectId,
          environment: input.environment,
          slug,
          name: `${secret.name} Proxy Route`,
          secretId: secret.id,
          upstreamBaseUrl: rawUpstream,
          allowedHosts,
          allowedMethods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
          allowedPathGlobs: ['/**'],
          allowedLocations,
          injectHeaders: tpl?.defaultInjectHeaders ? { ...tpl.defaultInjectHeaders } : {},
        });
      }

      return route ? { secret, route } : { secret };
    });
  }

  updateSecret(id: string, input: UpdateSecretInput): SecretMetadata | null {
    const existing = this.getSecret(id);
    if (!existing) return null;

    const name = input.name !== undefined ? input.name.trim() : existing.name;
    if (!name) {
      throw new KeyveilError('Secret name cannot be empty', 'INVALID_SECRET_NAME', 400);
    }
    const folder = input.folder !== undefined ? normalizeFolder(input.folder) : existing.folder;
    const provider = input.provider !== undefined ? input.provider.trim() : existing.provider;
    const allowedHosts =
      input.allowedHosts !== undefined
        ? Array.from(new Set(input.allowedHosts.map((h) => h.trim().toLowerCase()).filter(Boolean)))
        : existing.allowedHosts;
    if (allowedHosts.length === 0) {
      throw new KeyveilError(
        'At least one allowedHost is required',
        'ALLOWED_HOSTS_REQUIRED',
        400,
      );
    }
    const allowedLocations =
      input.allowedLocations !== undefined ? input.allowedLocations : existing.allowedLocations;
    const tags =
      input.tags !== undefined
        ? Array.from(new Set(input.tags.map((t) => t.trim()).filter(Boolean)))
        : existing.tags;
    const metadata = input.metadata !== undefined ? input.metadata : existing.metadata;
    const expiresAt = input.expiresAt !== undefined ? input.expiresAt : existing.expiresAt;
    const rotationIntervalDays =
      input.rotationIntervalDays !== undefined
        ? input.rotationIntervalDays
        : existing.rotationIntervalDays;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `UPDATE secrets
         SET name = ?, folder = ?, provider = ?, allowed_hosts_json = ?, allowed_locations_json = ?,
             tags_json = ?, metadata_json = ?, expires_at = ?, rotation_interval_days = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(
        name,
        folder,
        provider,
        JSON.stringify(allowedHosts),
        JSON.stringify(allowedLocations),
        JSON.stringify(tags),
        JSON.stringify(metadata),
        expiresAt,
        rotationIntervalDays,
        now,
        id,
      );

    return this.getSecret(id);
  }

  rotateSecret(id: string, input: RotateSecretInput, actorId: string): SecretMetadata {
    return runInTransaction(this.db, () => {
      const existing = this.getSecret(id);
      if (!existing) {
        throw new KeyveilError(`Secret "${id}" not found`, 'SECRET_NOT_FOUND', 404);
      }

      const { dek, keyVersion } = this.getProjectDek(existing.projectId);
      const nextVersion = existing.currentVersion + 1;
      const now = new Date().toISOString();
      const maskedPreview = maskSecretPayload(input.payload);

      const encrypted = encryptSecretPayload(input.payload, dek, {
        projectId: existing.projectId,
        secretId: existing.id,
        version: nextVersion,
        environment: existing.environment,
      });

      this.db
        .prepare(
          `INSERT INTO secret_versions (
            id, secret_id, version, ciphertext, iv, auth_tag, masked_preview,
            key_version, note, created_by, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          randomUUID(),
          existing.id,
          nextVersion,
          encrypted.ciphertext,
          encrypted.iv,
          encrypted.authTag,
          maskedPreview,
          keyVersion,
          input.note ?? 'Secret rotated',
          actorId,
          now,
        );

      const nextExpiresAt =
        input.expiresAt !== undefined ? input.expiresAt : existing.expiresAt;
      const nextHealth: SecretHealthStatus =
        existing.healthStatus === 'degraded' || existing.healthStatus === 'expired'
          ? 'unknown'
          : existing.healthStatus;

      this.db
        .prepare(
          `UPDATE secrets
           SET auth_type = ?, current_version = ?, masked_preview = ?, health_status = ?,
               last_error = NULL, expires_at = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(
          input.payload.type,
          nextVersion,
          maskedPreview,
          nextHealth,
          nextExpiresAt,
          now,
          existing.id,
        );

      return this.getSecret(existing.id)!;
    });
  }

  rollbackSecret(
    id: string,
    version: number,
    actorId: string,
    note?: string,
  ): SecretMetadata {
    return runInTransaction(this.db, () => {
      const existing = this.getSecret(id);
      if (!existing) {
        throw new KeyveilError(`Secret "${id}" not found`, 'SECRET_NOT_FOUND', 404);
      }

      const targetRow = this.db
        .prepare(`SELECT * FROM secret_versions WHERE secret_id = ? AND version = ?`)
        .get(id, version) as unknown as SecretVersionRow | undefined;

      if (!targetRow) {
        throw new KeyveilError(
          `Version ${version} not found for secret "${existing.alias}"`,
          'SECRET_VERSION_NOT_FOUND',
          404,
        );
      }

      const { dek } = this.getProjectDek(existing.projectId);
      const restoredPayload = decryptSecretPayload(
        {
          ciphertext: targetRow.ciphertext,
          iv: targetRow.iv,
          authTag: targetRow.auth_tag,
        },
        dek,
        {
          projectId: existing.projectId,
          secretId: existing.id,
          version: targetRow.version,
          environment: existing.environment,
        },
      );

      return this.rotateSecret(
        id,
        {
          payload: restoredPayload,
          note: note ?? `Rollback to version ${version}`,
        },
        actorId,
      );
    });
  }

  deleteSecret(id: string): boolean {
    const res = this.db.prepare(`DELETE FROM secrets WHERE id = ?`).run(id);
    return Number(res.changes) > 0;
  }

  updateSecretHealth(
    id: string,
    status: SecretHealthStatus,
    lastError?: string | null,
  ): SecretMetadata | null {
    const existing = this.getSecret(id);
    if (!existing) return null;

    const errValue = lastError !== undefined ? lastError : status === 'healthy' ? null : existing.lastError;
    this.db
      .prepare(`UPDATE secrets SET health_status = ?, last_error = ?, updated_at = ? WHERE id = ?`)
      .run(status, errValue, new Date().toISOString(), id);

    return this.getSecret(id);
  }

  touchSecretLastUsed(id: string): void {
    this.db
      .prepare(`UPDATE secrets SET last_used_at = ? WHERE id = ?`)
      .run(new Date().toISOString(), id);
  }

  /**
   * @internal DATA PLANE ONLY!
   * Decrypts the current version of a secret for immediate upstream credential injection.
   * MUST NEVER be exposed via any Control Plane endpoint or UI view.
   * Callers MUST verify policy, SSRF, and HITL approvals BEFORE calling this method.
   */
  decryptSecretForProxy(secretId: string): { payload: SecretPayload; metadata: SecretMetadata } {
    const metadata = this.getSecret(secretId);
    if (!metadata) {
      throw new KeyveilError(`Secret "${secretId}" not found`, 'SECRET_NOT_FOUND', 404);
    }

    const versionRow = this.db
      .prepare(`SELECT * FROM secret_versions WHERE secret_id = ? AND version = ?`)
      .get(secretId, metadata.currentVersion) as unknown as SecretVersionRow | undefined;

    if (!versionRow) {
      throw new KeyveilError(
        `Encrypted version ${metadata.currentVersion} missing for secret "${metadata.alias}"`,
        'SECRET_VERSION_NOT_FOUND',
        500,
      );
    }

    const { dek } = this.getProjectDek(metadata.projectId);
    const payload = decryptSecretPayload(
      {
        ciphertext: versionRow.ciphertext,
        iv: versionRow.iv,
        authTag: versionRow.auth_tag,
      },
      dek,
      {
        projectId: metadata.projectId,
        secretId: metadata.id,
        version: metadata.currentVersion,
        environment: metadata.environment,
      },
    );

    return { payload, metadata };
  }

  /**
   * @internal DATA PLANE ONLY!
   * Persists refreshed OAuth2 access/refresh tokens as a new encrypted version.
   */
  updateOAuth2Tokens(
    secretId: string,
    tokens: { accessToken: string; refreshToken?: string; expiresAt?: string },
    actorId = 'system:oauth2-refresher',
  ): SecretMetadata {
    return runInTransaction(this.db, () => {
      const { payload } = this.decryptSecretForProxy(secretId);
      if (payload.type !== 'oauth2') {
        throw new KeyveilError('Secret is not an OAuth2 credential', 'NOT_OAUTH2_SECRET', 400);
      }
      const nextPayload: SecretPayload = {
        ...payload,
        accessToken: tokens.accessToken,
        refreshToken: tokens.refreshToken ?? payload.refreshToken,
        expiresAt: tokens.expiresAt ?? payload.expiresAt,
      };
      return this.rotateSecret(
        secretId,
        {
          payload: nextPayload,
          note: 'Automatic OAuth2 token refresh',
          expiresAt: tokens.expiresAt ?? undefined,
        },
        actorId,
      );
    });
  }

  // ---------------------------------------------------------------------------
  // Proxy Routes
  // ---------------------------------------------------------------------------

  listRoutes(filter: RouteListFilter = {}): ProxyRoute[] {
    const orgFilter = buildOrgFilterClause(
      'p.organization_id',
      filter.organizationId,
      filter.allowedOrgIds,
    );
    if (orgFilter.impossible) return [];

    const clauses: string[] = [];
    const params: SQLInputValue[] = [];

    if (orgFilter.clause) {
      clauses.push(orgFilter.clause);
      params.push(...orgFilter.params);
    }
    if (filter.projectId) {
      clauses.push('r.project_id = ?');
      params.push(filter.projectId);
    }
    if (filter.environment) {
      clauses.push('r.environment = ?');
      params.push(filter.environment);
    }
    if (filter.secretId) {
      clauses.push('r.secret_id = ?');
      params.push(filter.secretId);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(
        `SELECT r.*, s.alias AS secret_alias, s.name AS secret_name, s.health_status AS secret_health
         FROM proxy_routes r
         JOIN projects p ON p.id = r.project_id
         LEFT JOIN secrets s ON s.id = r.secret_id
         ${whereSql}
         ORDER BY r.created_at DESC`,
      )
      .all(...params) as unknown as RouteRow[];

    return rows.map((r) => this.mapRoute(r));
  }

  getRoute(id: string): ProxyRoute | null {
    const row = this.db
      .prepare(
        `SELECT r.*, s.alias AS secret_alias, s.name AS secret_name, s.health_status AS secret_health
         FROM proxy_routes r
         LEFT JOIN secrets s ON s.id = r.secret_id
         WHERE r.id = ?`,
      )
      .get(id) as unknown as RouteRow | undefined;
    return row ? this.mapRoute(row) : null;
  }

  getRouteBySlug(slug: string): ProxyRoute | null {
    const row = this.db
      .prepare(
        `SELECT r.*, s.alias AS secret_alias, s.name AS secret_name, s.health_status AS secret_health
         FROM proxy_routes r
         LEFT JOIN secrets s ON s.id = r.secret_id
         WHERE r.slug = ?`,
      )
      .get(slug) as unknown as RouteRow | undefined;
    return row ? this.mapRoute(row) : null;
  }

  createRoute(input: CreateRouteInput): ProxyRoute {
    const secret = this.getSecret(input.secretId);
    if (!secret) {
      throw new KeyveilError(`Secret "${input.secretId}" not found`, 'SECRET_NOT_FOUND', 404);
    }

    let parsedUpstream: URL;
    try {
      parsedUpstream = new URL(input.upstreamBaseUrl);
      if (parsedUpstream.protocol !== 'http:' && parsedUpstream.protocol !== 'https:') {
        throw new Error('Protocol must be http or https');
      }
    } catch {
      throw new KeyveilError(
        `Invalid upstreamBaseUrl "${input.upstreamBaseUrl}"`,
        'INVALID_UPSTREAM_URL',
        400,
      );
    }

    const slug = validateAndNormalizeSlug(input.slug, 'route');
    if (this.db.prepare(`SELECT 1 FROM proxy_routes WHERE slug = ?`).get(slug)) {
      throw new KeyveilError(`Route slug "${slug}" already exists`, 'ROUTE_SLUG_EXISTS', 409);
    }

    const allowedHosts =
      input.allowedHosts && input.allowedHosts.length > 0
        ? Array.from(new Set(input.allowedHosts.map((h) => h.trim().toLowerCase()).filter(Boolean)))
        : secret.allowedHosts.length > 0
          ? [...secret.allowedHosts]
          : [parsedUpstream.hostname.toLowerCase()];

    const allowedMethods =
      input.allowedMethods && input.allowedMethods.length > 0
        ? input.allowedMethods.map((m) => m.trim().toUpperCase())
        : ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

    const allowedPathGlobs =
      input.allowedPathGlobs && input.allowedPathGlobs.length > 0
        ? input.allowedPathGlobs
        : ['/**'];

    const allowedLocations = input.allowedLocations ?? secret.allowedLocations;
    const stripRequestHeaders = (input.stripRequestHeaders ?? []).map((h) => h.toLowerCase());
    const injectHeaders = input.injectHeaders ?? {};
    const approvalMethods =
      input.approvalMethods && input.approvalMethods.length > 0
        ? input.approvalMethods.map((m) => m.trim().toUpperCase())
        : ['POST', 'PUT', 'PATCH', 'DELETE'];

    const id = randomUUID();
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO proxy_routes (
          id, project_id, environment, slug, name, secret_id, upstream_base_url,
          allowed_hosts_json, allowed_methods_json, allowed_path_globs_json,
          allowed_locations_json, strip_request_headers_json, inject_headers_json,
          allow_private_upstream, require_approval, approval_methods_json,
          enabled, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.projectId,
        input.environment,
        slug,
        input.name.trim(),
        input.secretId,
        input.upstreamBaseUrl.trim().replace(/\/+$/, ''),
        JSON.stringify(allowedHosts),
        JSON.stringify(allowedMethods),
        JSON.stringify(allowedPathGlobs),
        JSON.stringify(allowedLocations),
        JSON.stringify(stripRequestHeaders),
        JSON.stringify(injectHeaders),
        input.allowPrivateUpstream ? 1 : 0,
        input.requireApproval ? 1 : 0,
        JSON.stringify(approvalMethods),
        input.enabled === false ? 0 : 1,
        now,
        now,
      );

    return this.getRoute(id)!;
  }

  updateRoute(id: string, input: UpdateRouteInput): ProxyRoute | null {
    const existing = this.getRoute(id);
    if (!existing) return null;

    let upstreamBaseUrl = existing.upstreamBaseUrl;
    if (input.upstreamBaseUrl !== undefined) {
      try {
        const parsed = new URL(input.upstreamBaseUrl);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          throw new Error('Protocol must be http or https');
        }
        upstreamBaseUrl = input.upstreamBaseUrl.trim().replace(/\/+$/, '');
      } catch {
        throw new KeyveilError(
          `Invalid upstreamBaseUrl "${input.upstreamBaseUrl}"`,
          'INVALID_UPSTREAM_URL',
          400,
        );
      }
    }

    const name = input.name !== undefined ? input.name.trim() : existing.name;
    const allowedHosts =
      input.allowedHosts !== undefined
        ? Array.from(new Set(input.allowedHosts.map((h) => h.trim().toLowerCase()).filter(Boolean)))
        : existing.allowedHosts;
    const allowedMethods =
      input.allowedMethods !== undefined
        ? input.allowedMethods.map((m) => m.trim().toUpperCase())
        : existing.allowedMethods;
    const allowedPathGlobs =
      input.allowedPathGlobs !== undefined ? input.allowedPathGlobs : existing.allowedPathGlobs;
    const allowedLocations =
      input.allowedLocations !== undefined ? input.allowedLocations : existing.allowedLocations;
    const stripRequestHeaders =
      input.stripRequestHeaders !== undefined
        ? input.stripRequestHeaders.map((h) => h.toLowerCase())
        : existing.stripRequestHeaders;
    const injectHeaders =
      input.injectHeaders !== undefined ? input.injectHeaders : existing.injectHeaders;
    const allowPrivateUpstream =
      input.allowPrivateUpstream !== undefined
        ? input.allowPrivateUpstream
        : existing.allowPrivateUpstream;
    const requireApproval =
      input.requireApproval !== undefined ? input.requireApproval : existing.requireApproval;
    const approvalMethods =
      input.approvalMethods !== undefined
        ? input.approvalMethods.map((m) => m.trim().toUpperCase())
        : existing.approvalMethods;
    const enabled = input.enabled !== undefined ? input.enabled : existing.enabled;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `UPDATE proxy_routes
         SET name = ?, upstream_base_url = ?, allowed_hosts_json = ?, allowed_methods_json = ?,
             allowed_path_globs_json = ?, allowed_locations_json = ?, strip_request_headers_json = ?,
             inject_headers_json = ?, allow_private_upstream = ?, require_approval = ?,
             approval_methods_json = ?, enabled = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(
        name,
        upstreamBaseUrl,
        JSON.stringify(allowedHosts),
        JSON.stringify(allowedMethods),
        JSON.stringify(allowedPathGlobs),
        JSON.stringify(allowedLocations),
        JSON.stringify(stripRequestHeaders),
        JSON.stringify(injectHeaders),
        allowPrivateUpstream ? 1 : 0,
        requireApproval ? 1 : 0,
        JSON.stringify(approvalMethods),
        enabled ? 1 : 0,
        now,
        id,
      );

    return this.getRoute(id);
  }

  deleteRoute(id: string): boolean {
    const res = this.db.prepare(`DELETE FROM proxy_routes WHERE id = ?`).run(id);
    return Number(res.changes) > 0;
  }

  // ---------------------------------------------------------------------------
  // Agents & Grants
  // ---------------------------------------------------------------------------

  listAgents(filter?: string | AgentListFilter): AgentIdentity[] {
    const normalized: AgentListFilter =
      typeof filter === 'string' ? { projectId: filter } : filter ?? {};
    const orgFilter = buildOrgFilterClause(
      'p.organization_id',
      normalized.organizationId,
      normalized.allowedOrgIds,
    );
    if (orgFilter.impossible) return [];

    const now = new Date().toISOString();
    const clauses: string[] = [];
    const params: SQLInputValue[] = [now];

    if (orgFilter.clause) {
      clauses.push(orgFilter.clause);
      params.push(...orgFilter.params);
    }
    if (normalized.projectId) {
      clauses.push('a.project_id = ?');
      params.push(normalized.projectId);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(
        `SELECT a.*,
           (SELECT COUNT(*) FROM agent_grants g
            WHERE g.agent_id = a.id AND g.enabled = 1 AND g.revoked_at IS NULL
              AND (g.expires_at IS NULL OR g.expires_at > ?)) AS active_grants_count
         FROM agents a
         JOIN projects p ON p.id = a.project_id
         ${whereSql}
         ORDER BY a.created_at DESC`,
      )
      .all(...params) as unknown as AgentRow[];
    return rows.map((r) => this.mapAgent(r));
  }

  getAgent(id: string): AgentIdentity | null {
    const now = new Date().toISOString();
    const row = this.db
      .prepare(
        `SELECT a.*,
           (SELECT COUNT(*) FROM agent_grants g
            WHERE g.agent_id = a.id AND g.enabled = 1 AND g.revoked_at IS NULL
              AND (g.expires_at IS NULL OR g.expires_at > ?)) AS active_grants_count
         FROM agents a WHERE a.id = ?`,
      )
      .get(now, id) as unknown as AgentRow | undefined;
    return row ? this.mapAgent(row) : null;
  }

  createAgent(input: CreateAgentInput): AgentIdentity {
    if (!this.getProject(input.projectId)) {
      throw new KeyveilError(`Project "${input.projectId}" not found`, 'PROJECT_NOT_FOUND', 404);
    }
    const name = input.name.trim();
    if (!name) {
      throw new KeyveilError('Agent name is required', 'INVALID_AGENT_NAME', 400);
    }

    const id = randomUUID();
    const now = new Date().toISOString();
    const defaultRpm = this.getSystemState().defaultRateLimitRpm;

    this.db
      .prepare(
        `INSERT INTO agents (
          id, project_id, name, description, kind, enabled, kill_switch,
          rate_limit_rpm, daily_request_limit, trusted_cidrs_json, metadata_json,
          created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 1, 0, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.projectId,
        name,
        input.description?.trim() ?? '',
        input.kind ?? 'ai_agent',
        input.rateLimitRpm ?? defaultRpm,
        input.dailyRequestLimit ?? null,
        JSON.stringify(input.trustedCidrs ?? []),
        JSON.stringify(input.metadata ?? {}),
        now,
        now,
      );

    return this.getAgent(id)!;
  }

  updateAgent(id: string, input: UpdateAgentInput): AgentIdentity | null {
    const existing = this.getAgent(id);
    if (!existing) return null;

    const name = input.name !== undefined ? input.name.trim() : existing.name;
    const description =
      input.description !== undefined ? input.description.trim() : existing.description;
    const kind = input.kind ?? existing.kind;
    const enabled = input.enabled !== undefined ? input.enabled : existing.enabled;
    const killSwitch = input.killSwitch !== undefined ? input.killSwitch : existing.killSwitch;
    const rateLimitRpm =
      input.rateLimitRpm !== undefined ? input.rateLimitRpm : existing.rateLimitRpm;
    const dailyRequestLimit =
      input.dailyRequestLimit !== undefined ? input.dailyRequestLimit : existing.dailyRequestLimit;
    const trustedCidrs =
      input.trustedCidrs !== undefined ? input.trustedCidrs : existing.trustedCidrs;
    const metadata = input.metadata !== undefined ? input.metadata : existing.metadata;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `UPDATE agents
         SET name = ?, description = ?, kind = ?, enabled = ?, kill_switch = ?,
             rate_limit_rpm = ?, daily_request_limit = ?, trusted_cidrs_json = ?,
             metadata_json = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(
        name,
        description,
        kind,
        enabled ? 1 : 0,
        killSwitch ? 1 : 0,
        rateLimitRpm,
        dailyRequestLimit,
        JSON.stringify(trustedCidrs),
        JSON.stringify(metadata),
        now,
        id,
      );

    return this.getAgent(id);
  }

  deleteAgent(id: string): boolean {
    const res = this.db.prepare(`DELETE FROM agents WHERE id = ?`).run(id);
    return Number(res.changes) > 0;
  }

  listGrants(filter: GrantListFilter = {}): AgentGrant[] {
    const orgFilter = buildOrgFilterClause(
      'p.organization_id',
      filter.organizationId,
      filter.allowedOrgIds,
    );
    if (orgFilter.impossible) return [];

    const clauses: string[] = [];
    const params: SQLInputValue[] = [];

    if (orgFilter.clause) {
      clauses.push(orgFilter.clause);
      params.push(...orgFilter.params);
    }
    if (filter.projectId) {
      clauses.push('(s.project_id = ? OR a.project_id = ?)');
      params.push(filter.projectId, filter.projectId);
    }
    if (filter.agentId) {
      clauses.push('g.agent_id = ?');
      params.push(filter.agentId);
    }
    if (filter.routeId) {
      clauses.push('g.route_id = ?');
      params.push(filter.routeId);
    }
    if (filter.secretId) {
      clauses.push('g.secret_id = ?');
      params.push(filter.secretId);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(
        `SELECT g.*, a.name AS agent_name, r.slug AS route_slug,
                s.name AS secret_name, s.alias AS secret_alias
         FROM agent_grants g
         LEFT JOIN agents a ON a.id = g.agent_id
         LEFT JOIN proxy_routes r ON r.id = g.route_id
         LEFT JOIN secrets s ON s.id = g.secret_id
         LEFT JOIN projects p ON p.id = s.project_id
         ${whereSql}
         ORDER BY g.created_at DESC`,
      )
      .all(...params) as unknown as GrantRow[];

    return rows.map((r) => this.mapGrant(r));
  }

  getGrant(id: string): AgentGrant | null {
    const row = this.db
      .prepare(
        `SELECT g.*, a.name AS agent_name, r.slug AS route_slug,
                s.name AS secret_name, s.alias AS secret_alias
         FROM agent_grants g
         LEFT JOIN agents a ON a.id = g.agent_id
         LEFT JOIN proxy_routes r ON r.id = g.route_id
         LEFT JOIN secrets s ON s.id = g.secret_id
         WHERE g.id = ?`,
      )
      .get(id) as unknown as GrantRow | undefined;
    return row ? this.mapGrant(row) : null;
  }

  createGrant(
    input: CreateGrantInput,
    publicBaseUrl = 'http://localhost:4040',
  ): CreateGrantResponse {
    const agent = this.getAgent(input.agentId);
    if (!agent) {
      throw new KeyveilError(`Agent "${input.agentId}" not found`, 'AGENT_NOT_FOUND', 404);
    }
    const secret = this.getSecret(input.secretId);
    if (!secret) {
      throw new KeyveilError(`Secret "${input.secretId}" not found`, 'SECRET_NOT_FOUND', 404);
    }
    let route: ProxyRoute | null = null;
    if (input.routeId) {
      route = this.getRoute(input.routeId);
      if (!route) {
        throw new KeyveilError(`Route "${input.routeId}" not found`, 'ROUTE_NOT_FOUND', 404);
      }
      if (route.secretId !== input.secretId) {
        throw new KeyveilError(
          `Route "${route.slug}" is bound to a different secret`,
          'ROUTE_SECRET_MISMATCH',
          400,
        );
      }
    }

    const isHoney = Boolean(input.isHoneyToken || secret.isHoneyToken);
    const { token, prefix, hash } = generateProxyToken(isHoney);
    const id = randomUUID();
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO agent_grants (
          id, agent_id, route_id, secret_id, token_prefix, token_hash,
          allowed_methods_json, allowed_path_globs_json, rate_limit_rpm,
          max_uses, use_count, expires_at, require_approval, enabled,
          is_honey_token, last_used_at, created_at, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 1, ?, NULL, ?, NULL)`,
      )
      .run(
        id,
        input.agentId,
        input.routeId ?? null,
        input.secretId,
        prefix,
        hash,
        input.allowedMethods != null
          ? JSON.stringify(input.allowedMethods.map((m) => m.trim().toUpperCase()))
          : null,
        input.allowedPathGlobs != null ? JSON.stringify(input.allowedPathGlobs) : null,
        input.rateLimitRpm ?? null,
        input.maxUses ?? null,
        input.expiresAt ?? null,
        input.requireApproval ? 1 : 0,
        isHoney ? 1 : 0,
        now,
      );

    const grant = this.getGrant(id)!;
    const snippets = buildGrantSnippets(token, secret, route, publicBaseUrl);

    return { grant, token, snippets };
  }

  revokeGrant(id: string): AgentGrant | null {
    const existing = this.getGrant(id);
    if (!existing) return null;

    const now = new Date().toISOString();
    this.db
      .prepare(`UPDATE agent_grants SET enabled = 0, revoked_at = COALESCE(revoked_at, ?) WHERE id = ?`)
      .run(now, id);

    return this.getGrant(id);
  }

  /**
   * Look up a grant by raw `kvp_...` token hash without filtering revoked/disabled status
   * (useful for distinguishing invalid tokens from revoked tokens in audit logs).
   */
  findGrantByToken(rawToken: string): ResolvedGrantContext | null {
    if (!rawToken) return null;
    const tokenHash = hashToken(rawToken);
    const grantRow = this.db
      .prepare(
        `SELECT g.*, a.name AS agent_name, r.slug AS route_slug,
                s.name AS secret_name, s.alias AS secret_alias
         FROM agent_grants g
         LEFT JOIN agents a ON a.id = g.agent_id
         LEFT JOIN proxy_routes r ON r.id = g.route_id
         LEFT JOIN secrets s ON s.id = g.secret_id
         WHERE g.token_hash = ?`,
      )
      .get(tokenHash) as unknown as GrantRow | undefined;

    if (!grantRow) return null;

    const agent = this.getAgent(grantRow.agent_id);
    const secret = this.getSecret(grantRow.secret_id);
    if (!agent || !secret) return null;
    const route = grantRow.route_id ? this.getRoute(grantRow.route_id) : null;

    return {
      grant: this.mapGrant(grantRow),
      agent,
      route,
      secret,
    };
  }

  /**
   * Look up an active (enabled & unrevoked) grant by raw `kvp_...` token hash.
   * Immediately returns `null` after `revokeGrant()` (0ms instant revocation).
   */
  findActiveGrantByToken(rawToken: string): ResolvedGrantContext | null {
    const ctx = this.findGrantByToken(rawToken);
    if (!ctx) return null;
    if (!ctx.grant.enabled || ctx.grant.revokedAt !== null) {
      return null;
    }
    return ctx;
  }

  /** Atomically increment grant `use_count` and update `last_used_at`, enforcing `maxUses`. */
  consumeGrantUse(grantId: string): {
    allowed: boolean;
    useCount: number;
    maxUses: number | null;
  } {
    return runInTransaction(this.db, () => {
      const now = new Date().toISOString();
      const res = this.db
        .prepare(
          `UPDATE agent_grants
           SET use_count = use_count + 1, last_used_at = ?
           WHERE id = ?
             AND enabled = 1
             AND revoked_at IS NULL
             AND (max_uses IS NULL OR use_count < max_uses)`,
        )
        .run(now, grantId);

      const row = this.db
        .prepare(`SELECT use_count, max_uses FROM agent_grants WHERE id = ?`)
        .get(grantId) as unknown as { use_count: number; max_uses: number | null } | undefined;

      if (!row) {
        return { allowed: false, useCount: 0, maxUses: null };
      }
      return {
        allowed: Number(res.changes) === 1,
        useCount: row.use_count,
        maxUses: row.max_uses,
      };
    });
  }

  // ---------------------------------------------------------------------------
  // HITL Approvals
  // ---------------------------------------------------------------------------

  private expireStaleApprovals(): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE approvals SET status = 'expired'
         WHERE status IN ('pending', 'approved') AND expires_at <= ?`,
      )
      .run(now);
  }

  listApprovals(status?: ApprovalStatus): ApprovalRequest[] {
    this.expireStaleApprovals();
    const rows = (
      status
        ? this.db
            .prepare(`SELECT * FROM approvals WHERE status = ? ORDER BY created_at DESC`)
            .all(status)
        : this.db.prepare(`SELECT * FROM approvals ORDER BY created_at DESC`).all()
    ) as unknown as ApprovalRow[];
    return rows.map((r) => this.mapApproval(r));
  }

  getApproval(id: string): ApprovalRequest | null {
    this.expireStaleApprovals();
    const row = this.db
      .prepare(`SELECT * FROM approvals WHERE id = ?`)
      .get(id) as unknown as ApprovalRow | undefined;
    return row ? this.mapApproval(row) : null;
  }

  createOrGetPendingApproval(input: CreateApprovalInput): ApprovalRequest {
    return runInTransaction(this.db, () => {
      this.expireStaleApprovals();
      const now = new Date();
      const nowIso = now.toISOString();
      const method = input.method.trim().toUpperCase();
      const fingerprint = computeRequestFingerprint(
        input.agentId,
        input.grantId,
        method,
        input.targetUrl,
        input.bodySha256 ?? '',
      );

      const existing = this.db
        .prepare(
          `SELECT * FROM approvals
           WHERE agent_id = ? AND grant_id = ? AND request_fingerprint = ?
             AND status = 'pending' AND expires_at > ?
           ORDER BY created_at DESC LIMIT 1`,
        )
        .get(input.agentId, input.grantId, fingerprint, nowIso) as unknown as
        | ApprovalRow
        | undefined;

      if (existing) {
        if (input.justification && input.justification !== existing.justification) {
          this.db
            .prepare(`UPDATE approvals SET justification = ? WHERE id = ?`)
            .run(input.justification, existing.id);
          return this.mapApproval({ ...existing, justification: input.justification });
        }
        return this.mapApproval(existing);
      }

      const agent = this.getAgent(input.agentId);
      const secret = this.getSecret(input.secretId);
      if (!agent || !secret) {
        throw new KeyveilError(
          'Agent or secret not found when creating approval request',
          'APPROVAL_ENTITY_NOT_FOUND',
          404,
        );
      }
      const route = input.routeId ? this.getRoute(input.routeId) : null;

      const id = randomUUID();
      const ttlMinutes = input.ttlMinutes ?? DEFAULT_APPROVAL_TTL_MINUTES;
      const expiresAt = new Date(now.getTime() + ttlMinutes * 60_000).toISOString();

      this.db
        .prepare(
          `INSERT INTO approvals (
            id, agent_id, agent_name, grant_id, route_id, route_slug, secret_id, secret_name,
            method, target_url, request_fingerprint, justification, status,
            grant_duration_minutes, decided_by, decision_note, expires_at, created_at, decided_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, NULL, ?, ?, NULL)`,
        )
        .run(
          id,
          agent.id,
          agent.name,
          input.grantId,
          route?.id ?? null,
          route?.slug ?? null,
          secret.id,
          secret.name,
          method,
          input.targetUrl,
          fingerprint,
          input.justification ?? null,
          expiresAt,
          nowIso,
        );

      return this.getApproval(id)!;
    });
  }

  findValidApproval(
    agentId: string,
    grantId: string,
    method: string,
    targetUrl: string,
    bodySha256 = '',
  ): ApprovalRequest | null {
    this.expireStaleApprovals();
    const nowIso = new Date().toISOString();
    const fingerprint = computeRequestFingerprint(
      agentId,
      grantId,
      method.trim().toUpperCase(),
      targetUrl,
      bodySha256,
    );

    const row = this.db
      .prepare(
        `SELECT * FROM approvals
         WHERE agent_id = ? AND grant_id = ? AND request_fingerprint = ?
           AND status = 'approved' AND expires_at > ?
         ORDER BY decided_at DESC LIMIT 1`,
      )
      .get(agentId, grantId, fingerprint, nowIso) as unknown as ApprovalRow | undefined;

    return row ? this.mapApproval(row) : null;
  }

  approveRequest(
    id: string,
    approverLabel: string,
    grantDurationMinutes?: number | null,
    note?: string | null,
  ): ApprovalRequest | null {
    return runInTransaction(this.db, () => {
      this.expireStaleApprovals();
      const existing = this.getApproval(id);
      if (!existing) return null;
      if (existing.status !== 'pending') {
        throw new KeyveilError(
          `Approval "${id}" is already "${existing.status}"`,
          'APPROVAL_NOT_PENDING',
          409,
        );
      }

      const now = new Date();
      const duration =
        grantDurationMinutes && grantDurationMinutes > 0 ? Math.floor(grantDurationMinutes) : null;
      const validWindowMinutes = duration ?? ONE_TIME_APPROVAL_EXECUTION_WINDOW_MINUTES;
      const expiresAt = new Date(now.getTime() + validWindowMinutes * 60_000).toISOString();

      this.db
        .prepare(
          `UPDATE approvals
           SET status = 'approved', grant_duration_minutes = ?, decided_by = ?,
               decision_note = ?, expires_at = ?, decided_at = ?
           WHERE id = ?`,
        )
        .run(duration, approverLabel, note ?? null, expiresAt, now.toISOString(), id);

      return this.getApproval(id);
    });
  }

  denyRequest(
    id: string,
    approverLabel: string,
    note?: string | null,
  ): ApprovalRequest | null {
    return runInTransaction(this.db, () => {
      this.expireStaleApprovals();
      const existing = this.getApproval(id);
      if (!existing) return null;
      if (existing.status !== 'pending') {
        throw new KeyveilError(
          `Approval "${id}" is already "${existing.status}"`,
          'APPROVAL_NOT_PENDING',
          409,
        );
      }

      this.db
        .prepare(
          `UPDATE approvals
           SET status = 'denied', decided_by = ?, decision_note = ?, decided_at = ?
           WHERE id = ?`,
        )
        .run(approverLabel, note ?? null, new Date().toISOString(), id);

      return this.getApproval(id);
    });
  }

  /** Atomically consume a one-time approval (where `grantDurationMinutes === null`). */
  consumeOneTimeApproval(id: string): boolean {
    const nowIso = new Date().toISOString();
    const res = this.db
      .prepare(
        `UPDATE approvals
         SET status = 'consumed'
         WHERE id = ? AND status = 'approved' AND grant_duration_minutes IS NULL AND expires_at > ?`,
      )
      .run(id, nowIso);
    return Number(res.changes) === 1;
  }

  // ---------------------------------------------------------------------------
  // Hash-Chained Audit Log
  // ---------------------------------------------------------------------------

  appendAuditLog(input: AppendAuditLogInput): AuditLogEntry {
    return runInTransaction(this.db, () => {
      const latest = this.db
        .prepare(`SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1`)
        .get() as unknown as { entry_hash: string } | undefined;

      const prevHash = latest?.entry_hash ?? GENESIS_AUDIT_HASH;
      const payload: Omit<AuditLogEntry, 'seq' | 'prevHash' | 'entryHash'> = {
        id: input.id ?? randomUUID(),
        timestamp: input.timestamp ?? new Date().toISOString(),
        actorType: input.actorType,
        actorId: input.actorId,
        actorLabel: input.actorLabel,
        action: input.action,
        resourceType: input.resourceType,
        resourceId: input.resourceId ?? null,
        method: input.method ?? null,
        targetHost: input.targetHost ?? null,
        targetPath: input.targetPath ?? null,
        statusCode: input.statusCode ?? null,
        decision: input.decision,
        reason: input.reason ?? null,
        durationMs: input.durationMs ?? null,
        requestId: input.requestId ?? null,
        redactionsCount: input.redactionsCount ?? 0,
        tokensUsed: input.tokensUsed ?? null,
        sourceIp: input.sourceIp ?? null,
      };

      const entryHash = computeAuditEntryHash(prevHash, payload);

      const res = this.db
        .prepare(
          `INSERT INTO audit_logs (
            id, timestamp, actor_type, actor_id, actor_label, action,
            resource_type, resource_id, method, target_host, target_path,
            status_code, decision, reason, duration_ms, request_id,
            redactions_count, tokens_used, source_ip, prev_hash, entry_hash
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          payload.id,
          payload.timestamp,
          payload.actorType,
          payload.actorId,
          payload.actorLabel,
          payload.action,
          payload.resourceType,
          payload.resourceId,
          payload.method,
          payload.targetHost,
          payload.targetPath,
          payload.statusCode,
          payload.decision,
          payload.reason,
          payload.durationMs,
          payload.requestId,
          payload.redactionsCount,
          payload.tokensUsed,
          payload.sourceIp,
          prevHash,
          entryHash,
        );

      this.cachedAuditVerification = null;

      return {
        ...payload,
        seq: Number(res.lastInsertRowid),
        prevHash,
        entryHash,
      };
    });
  }

  queryAuditLogs(filter: AuditLogQueryFilter = {}): {
    entries: AuditLogEntry[];
    total: number;
  } {
    const clauses: string[] = [];
    const params: SQLInputValue[] = [];

    if (filter.decision) {
      clauses.push('decision = ?');
      params.push(filter.decision);
    }
    if (filter.actorType) {
      clauses.push('actor_type = ?');
      params.push(filter.actorType);
    }
    if (filter.actorId) {
      clauses.push('actor_id = ?');
      params.push(filter.actorId);
    }
    if (filter.resourceType) {
      clauses.push('resource_type = ?');
      params.push(filter.resourceType);
    }
    if (filter.q && filter.q.trim()) {
      const pattern = `%${filter.q.trim()}%`;
      clauses.push(
        `(actor_label LIKE ? OR action LIKE ? OR target_host LIKE ? OR target_path LIKE ? OR reason LIKE ? OR request_id LIKE ?)`,
      );
      params.push(pattern, pattern, pattern, pattern, pattern, pattern);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const countRow = this.db
      .prepare(`SELECT COUNT(*) AS total FROM audit_logs ${whereSql}`)
      .get(...params) as unknown as { total: number };

    const limit = Math.min(Math.max(1, filter.limit ?? 50), 500);
    const offset = Math.max(0, filter.offset ?? 0);

    const rows = this.db
      .prepare(`SELECT * FROM audit_logs ${whereSql} ORDER BY seq DESC LIMIT ? OFFSET ?`)
      .all(...params, limit, offset) as unknown as AuditRow[];

    return {
      entries: rows.map((r) => this.mapAudit(r)),
      total: Number(countRow.total),
    };
  }

  /** Verify the SHA-256 tamper-evident audit hash chain from genesis through latest entry. */
  verifyAuditChain(): AuditChainVerification {
    const rows = this.db
      .prepare(`SELECT * FROM audit_logs ORDER BY seq ASC`)
      .all() as unknown as AuditRow[];

    if (rows.length === 0) {
      return {
        valid: true,
        checkedEntries: 0,
        brokenAtSeq: null,
        latestHash: null,
      };
    }

    let expectedPrevHash = GENESIS_AUDIT_HASH;
    let checkedEntries = 0;

    for (const row of rows) {
      const entry = this.mapAudit(row);
      const { seq: _seq, prevHash, entryHash, ...payload } = entry;
      const recomputedHash = computeAuditEntryHash(expectedPrevHash, payload);

      if (prevHash !== expectedPrevHash || entryHash !== recomputedHash) {
        return {
          valid: false,
          checkedEntries,
          brokenAtSeq: row.seq,
          latestHash: expectedPrevHash === GENESIS_AUDIT_HASH ? null : expectedPrevHash,
        };
      }

      expectedPrevHash = entryHash;
      checkedEntries += 1;
    }

    return {
      valid: true,
      checkedEntries,
      brokenAtSeq: null,
      latestHash: expectedPrevHash,
    };
  }

  /**
   * Return cached audit chain verification when no new entries have been appended,
   * avoiding O(N) rescans on frequent dashboard overview polls. Invalidated on `appendAuditLog`.
   */
  getCachedOrVerifyAuditChain(): AuditChainVerification {
    const meta = this.db
      .prepare(`SELECT COALESCE(MAX(seq), 0) AS max_seq, COUNT(*) AS cnt FROM audit_logs`)
      .get() as unknown as { max_seq: number; cnt: number };
    const maxSeq = Number(meta?.max_seq ?? 0);
    const rowCount = Number(meta?.cnt ?? 0);

    if (
      this.cachedAuditVerification &&
      this.cachedAuditVerification.maxSeq === maxSeq &&
      this.cachedAuditVerification.rowCount === rowCount
    ) {
      return { ...this.cachedAuditVerification.result };
    }

    const result = this.verifyAuditChain();
    if (result.valid) {
      this.cachedAuditVerification = {
        maxSeq,
        rowCount,
        result: { ...result },
      };
    } else {
      this.cachedAuditVerification = null;
    }
    return result;
  }

  exportAuditLogs(format: 'jsonl' | 'csv'): string {
    const rows = this.db
      .prepare(`SELECT * FROM audit_logs ORDER BY seq ASC`)
      .all() as unknown as AuditRow[];
    const entries = rows.map((r) => this.mapAudit(r));

    if (format === 'jsonl') {
      return entries.map((e) => JSON.stringify(e)).join('\n');
    }

    const columns: Array<keyof AuditLogEntry> = [
      'seq',
      'id',
      'timestamp',
      'actorType',
      'actorId',
      'actorLabel',
      'action',
      'resourceType',
      'resourceId',
      'method',
      'targetHost',
      'targetPath',
      'statusCode',
      'decision',
      'reason',
      'durationMs',
      'requestId',
      'redactionsCount',
      'tokensUsed',
      'sourceIp',
      'prevHash',
      'entryHash',
    ];

    const header = columns.join(',');
    const lines = entries.map((entry) =>
      columns.map((col) => csvEscape(entry[col])).join(','),
    );
    return [header, ...lines].join('\n');
  }

  // ---------------------------------------------------------------------------
  // Webhooks
  // ---------------------------------------------------------------------------

  listWebhooks(): WebhookConfig[] {
    const rows = this.db
      .prepare(`SELECT * FROM webhooks ORDER BY created_at DESC`)
      .all() as unknown as WebhookRow[];
    return rows.map((r) => this.mapWebhook(r));
  }

  createWebhook(input: CreateWebhookInput): {
    webhook: WebhookConfig;
    signingSecret: string;
  } {
    try {
      const parsed = new URL(input.url);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error('Must be http or https');
      }
    } catch {
      throw new KeyveilError(`Invalid webhook URL "${input.url}"`, 'INVALID_WEBHOOK_URL', 400);
    }

    const id = randomUUID();
    const signingSecret = `whsec_${generateRandomToken(24)}`;
    const encrypted = encryptSystemSecret(signingSecret, this.keyRing, id);
    const preview = maskSecretValue(signingSecret);
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO webhooks (
          id, name, url, events_json, enabled, signing_secret_encrypted,
          signing_secret_key_version, signing_secret_preview, last_delivered_at,
          last_status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)`,
      )
      .run(
        id,
        input.name.trim(),
        input.url.trim(),
        JSON.stringify(Array.from(new Set(input.events))),
        input.enabled === false ? 0 : 1,
        encrypted.encrypted,
        encrypted.keyVersion,
        preview,
        now,
      );

    const row = this.db
      .prepare(`SELECT * FROM webhooks WHERE id = ?`)
      .get(id) as unknown as WebhookRow;

    return {
      webhook: this.mapWebhook(row),
      signingSecret,
    };
  }

  updateWebhook(id: string, input: Partial<CreateWebhookInput>): WebhookConfig | null {
    const existingRow = this.db
      .prepare(`SELECT * FROM webhooks WHERE id = ?`)
      .get(id) as unknown as WebhookRow | undefined;
    if (!existingRow) return null;

    const existing = this.mapWebhook(existingRow);
    const name = input.name !== undefined ? input.name.trim() : existing.name;
    let url = existing.url;
    if (input.url !== undefined) {
      try {
        const parsed = new URL(input.url);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          throw new Error('Must be http or https');
        }
        url = input.url.trim();
      } catch {
        throw new KeyveilError(`Invalid webhook URL "${input.url}"`, 'INVALID_WEBHOOK_URL', 400);
      }
    }
    const events =
      input.events !== undefined ? Array.from(new Set(input.events)) : existing.events;
    const enabled = input.enabled !== undefined ? input.enabled : existing.enabled;

    this.db
      .prepare(`UPDATE webhooks SET name = ?, url = ?, events_json = ?, enabled = ? WHERE id = ?`)
      .run(name, url, JSON.stringify(events), enabled ? 1 : 0, id);

    const updated = this.db
      .prepare(`SELECT * FROM webhooks WHERE id = ?`)
      .get(id) as unknown as WebhookRow;
    return this.mapWebhook(updated);
  }

  deleteWebhook(id: string): boolean {
    const res = this.db.prepare(`DELETE FROM webhooks WHERE id = ?`).run(id);
    return Number(res.changes) > 0;
  }

  getWebhookWithSecret(id: string): { webhook: WebhookConfig; signingSecret: string } | null {
    const row = this.db
      .prepare(`SELECT * FROM webhooks WHERE id = ?`)
      .get(id) as unknown as WebhookRow | undefined;
    if (!row) return null;
    const signingSecret = decryptSystemSecret(row.signing_secret_encrypted, this.keyRing, row.id);
    return { webhook: this.mapWebhook(row), signingSecret };
  }

  getWebhooksWithSecretsForEvent(
    event: WebhookEventType,
  ): Array<{ webhook: WebhookConfig; signingSecret: string }> {
    const rows = this.db
      .prepare(`SELECT * FROM webhooks WHERE enabled = 1 ORDER BY created_at ASC`)
      .all() as unknown as WebhookRow[];

    const matched: Array<{ webhook: WebhookConfig; signingSecret: string }> = [];
    for (const row of rows) {
      const webhook = this.mapWebhook(row);
      if (webhook.events.includes(event)) {
        const signingSecret = decryptSystemSecret(
          row.signing_secret_encrypted,
          this.keyRing,
          row.id,
        );
        matched.push({ webhook, signingSecret });
      }
    }
    return matched;
  }

  recordWebhookDelivery(id: string, status: number | null): void {
    this.db
      .prepare(`UPDATE webhooks SET last_delivered_at = ?, last_status = ? WHERE id = ?`)
      .run(new Date().toISOString(), status, id);
  }

  // ---------------------------------------------------------------------------
  // Migration Apps
  // ---------------------------------------------------------------------------

  listMigrationApps(filter?: string | MigrationAppListFilter): MigrationApp[] {
    const normalized: MigrationAppListFilter =
      typeof filter === 'string' ? { projectId: filter } : filter ?? {};
    const orgFilter = buildOrgFilterClause(
      'p.organization_id',
      normalized.organizationId,
      normalized.allowedOrgIds,
    );
    if (orgFilter.impossible) return [];

    const clauses: string[] = [];
    const params: SQLInputValue[] = [];

    if (orgFilter.clause) {
      clauses.push(orgFilter.clause);
      params.push(...orgFilter.params);
    }
    if (normalized.projectId) {
      clauses.push('m.project_id = ?');
      params.push(normalized.projectId);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(
        `SELECT m.*
         FROM migration_apps m
         JOIN projects p ON p.id = m.project_id
         ${whereSql}
         ORDER BY m.updated_at DESC`,
      )
      .all(...params) as unknown as MigrationAppRow[];
    return rows.map((r) => this.mapMigrationApp(r));
  }

  getMigrationApp(id: string): MigrationApp | null {
    const row = this.db
      .prepare(`SELECT * FROM migration_apps WHERE id = ?`)
      .get(id) as unknown as MigrationAppRow | undefined;
    return row ? this.mapMigrationApp(row) : null;
  }

  createMigrationApp(input: CreateMigrationAppInput): MigrationApp {
    if (!this.getProject(input.projectId)) {
      throw new KeyveilError(`Project "${input.projectId}" not found`, 'PROJECT_NOT_FOUND', 404);
    }
    const name = input.name.trim();
    if (!name) {
      throw new KeyveilError('Migration app name is required', 'INVALID_APP_NAME', 400);
    }

    const id = randomUUID();
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO migration_apps (
          id, project_id, name, repo_or_path, environment, status, proxy_mode,
          assigned_secret_ids_json, agent_id, notes, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.projectId,
        name,
        input.repoOrPath?.trim() ?? '',
        input.environment?.trim() ?? 'prod',
        input.status ?? 'not_started',
        input.proxyMode ?? 'reverse_proxy',
        JSON.stringify(input.assignedSecretIds ?? []),
        input.agentId ?? null,
        input.notes ?? '',
        now,
        now,
      );

    return this.getMigrationApp(id)!;
  }

  updateMigrationApp(
    id: string,
    input: Partial<Omit<CreateMigrationAppInput, 'projectId'>>,
  ): MigrationApp | null {
    const existing = this.getMigrationApp(id);
    if (!existing) return null;

    const name = input.name !== undefined ? input.name.trim() : existing.name;
    const repoOrPath =
      input.repoOrPath !== undefined ? input.repoOrPath.trim() : existing.repoOrPath;
    const environment =
      input.environment !== undefined ? input.environment.trim() : existing.environment;
    const status = input.status ?? existing.status;
    const proxyMode = input.proxyMode ?? existing.proxyMode;
    const assignedSecretIds =
      input.assignedSecretIds !== undefined ? input.assignedSecretIds : existing.assignedSecretIds;
    const agentId = input.agentId !== undefined ? input.agentId : existing.agentId;
    const notes = input.notes !== undefined ? input.notes : existing.notes;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `UPDATE migration_apps
         SET name = ?, repo_or_path = ?, environment = ?, status = ?, proxy_mode = ?,
             assigned_secret_ids_json = ?, agent_id = ?, notes = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(
        name,
        repoOrPath,
        environment,
        status,
        proxyMode,
        JSON.stringify(assignedSecretIds),
        agentId,
        notes,
        now,
        id,
      );

    return this.getMigrationApp(id);
  }

  deleteMigrationApp(id: string): boolean {
    const res = this.db.prepare(`DELETE FROM migration_apps WHERE id = ?`).run(id);
    return Number(res.changes) > 0;
  }

  // ---------------------------------------------------------------------------
  // Dashboard Overview
  // ---------------------------------------------------------------------------

  getDashboardOverview(filter?: OverviewFilter): DashboardOverview {
    this.expireStaleApprovals();
    const now = new Date();
    const nowIso = now.toISOString();
    const since24hIso = new Date(now.getTime() - 24 * 60 * 60 * 1000).toISOString();
    const expiringCutoffIso = new Date(now.getTime() + 14 * 24 * 60 * 60 * 1000).toISOString();

    const scalarCount = (sql: string, ...params: SQLInputValue[]): number => {
      const row = this.db.prepare(sql).get(...params) as unknown as { cnt: number };
      return Number(row?.cnt ?? 0);
    };

    // Always compute globalCounts respecting allowedOrgIds (without single-org or single-project restriction)
    const globalOrgFilter = buildOrgFilterClause(
      'p.organization_id',
      undefined,
      filter?.allowedOrgIds,
    );
    const globalOrgCountFilter = buildOrgFilterClause(
      'o.id',
      undefined,
      filter?.allowedOrgIds,
    );
    const globalOrgWhere = globalOrgFilter.clause ? `WHERE ${globalOrgFilter.clause}` : '';
    const globalOrgAnd = globalOrgFilter.clause ? `AND ${globalOrgFilter.clause}` : '';
    const globalOrgCountWhere = globalOrgCountFilter.clause
      ? `WHERE ${globalOrgCountFilter.clause}`
      : '';

    const globalCounts = {
      organizations: globalOrgCountFilter.impossible
        ? 0
        : scalarCount(
            `SELECT COUNT(*) AS cnt FROM organizations o ${globalOrgCountWhere}`,
            ...globalOrgCountFilter.params,
          ),
      projects: globalOrgFilter.impossible
        ? 0
        : scalarCount(
            `SELECT COUNT(*) AS cnt FROM projects p ${globalOrgWhere}`,
            ...globalOrgFilter.params,
          ),
      pendingApprovals: globalOrgFilter.impossible
        ? 0
        : scalarCount(
            `SELECT COUNT(*) AS cnt
             FROM approvals ap
             JOIN secrets s ON s.id = ap.secret_id
             JOIN projects p ON p.id = s.project_id
             WHERE ap.status = 'pending' AND ap.expires_at > ?
             ${globalOrgAnd}`,
            nowIso,
            ...globalOrgFilter.params,
          ),
      auditEntries: scalarCount(`SELECT COUNT(*) AS cnt FROM audit_logs`),
      webhooks: scalarCount(`SELECT COUNT(*) AS cnt FROM webhooks`),
    };

    const emptyTraffic24h = {
      totalRequests: 0,
      allowed: 0,
      denied: 0,
      redactions: 0,
      honeyTokenHits: 0,
      tokensUsed: 0,
    };

    const emptyOverview = (scope: NonNullable<DashboardOverview['scope']>): DashboardOverview => ({
      counts: {
        organizations: 0,
        projects: 0,
        secrets: 0,
        routes: 0,
        agents: 0,
        activeGrants: 0,
        pendingApprovals: 0,
        migrationAppsTotal: 0,
        migrationAppsCompleted: 0,
      },
      traffic24h: emptyTraffic24h,
      alerts: {
        degradedSecrets: [],
        expiringSecrets: [],
        staleSecrets: [],
      },
      recentAudit: [],
      system: this.getSystemState(),
      chainStatus: this.getCachedOrVerifyAuditChain(),
      scope,
      globalCounts,
    });

    interface TrafficAggRow {
      total_requests: number;
      allowed: number | null;
      denied: number | null;
      redactions: number | null;
      honey_token_hits: number | null;
      tokens_used: number | null;
    }

    const mapTrafficRow = (trafficRow: TrafficAggRow | undefined) => ({
      totalRequests: Number(trafficRow?.total_requests ?? 0),
      allowed: Number(trafficRow?.allowed ?? 0),
      denied: Number(trafficRow?.denied ?? 0),
      redactions: Number(trafficRow?.redactions ?? 0),
      honeyTokenHits: Number(trafficRow?.honey_token_hits ?? 0),
      tokensUsed: Number(trafficRow?.tokens_used ?? 0),
    });

    const orgFilter = buildOrgFilterClause(
      'p.organization_id',
      filter?.organizationId,
      filter?.allowedOrgIds,
    );
    const orgCountFilter = buildOrgFilterClause(
      'o.id',
      filter?.organizationId,
      filter?.allowedOrgIds,
    );

    const projectId = filter?.projectId?.trim() || undefined;

    if (projectId) {
      if (orgFilter.impossible) {
        return emptyOverview({
          organizationId: filter?.organizationId ?? null,
          projectId,
          projectName: null,
        });
      }

      const proj = this.getProject(projectId);
      if (!proj) {
        return emptyOverview({
          organizationId: filter?.organizationId ?? null,
          projectId,
          projectName: null,
        });
      }

      if (filter?.organizationId && proj.organizationId !== filter.organizationId) {
        return emptyOverview({
          organizationId: filter.organizationId,
          projectId,
          projectName: null,
        });
      }

      if (
        filter?.allowedOrgIds !== undefined &&
        filter?.allowedOrgIds !== null &&
        !filter.allowedOrgIds.includes(proj.organizationId)
      ) {
        return emptyOverview({
          organizationId: filter?.organizationId ?? null,
          projectId,
          projectName: null,
        });
      }

      const counts = {
        organizations: 1,
        projects: 1,
        secrets: scalarCount(
          `SELECT COUNT(*) AS cnt FROM secrets s JOIN projects p ON p.id = s.project_id WHERE p.id = ?`,
          projectId,
        ),
        routes: scalarCount(
          `SELECT COUNT(*) AS cnt FROM proxy_routes r JOIN projects p ON p.id = r.project_id WHERE p.id = ?`,
          projectId,
        ),
        agents: scalarCount(
          `SELECT COUNT(*) AS cnt FROM agents a JOIN projects p ON p.id = a.project_id WHERE p.id = ?`,
          projectId,
        ),
        activeGrants: scalarCount(
          `SELECT COUNT(*) AS cnt
           FROM agent_grants g
           JOIN secrets s ON s.id = g.secret_id
           JOIN projects p ON p.id = s.project_id
           WHERE g.enabled = 1 AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > ?)
             AND p.id = ?`,
          nowIso,
          projectId,
        ),
        pendingApprovals: scalarCount(
          `SELECT COUNT(*) AS cnt
           FROM approvals ap
           JOIN secrets s ON s.id = ap.secret_id
           JOIN projects p ON p.id = s.project_id
           WHERE ap.status = 'pending' AND ap.expires_at > ?
             AND p.id = ?`,
          nowIso,
          projectId,
        ),
        migrationAppsTotal: scalarCount(
          `SELECT COUNT(*) AS cnt FROM migration_apps m JOIN projects p ON p.id = m.project_id WHERE p.id = ?`,
          projectId,
        ),
        migrationAppsCompleted: scalarCount(
          `SELECT COUNT(*) AS cnt
           FROM migration_apps m
           JOIN projects p ON p.id = m.project_id
           WHERE m.status = 'migrated' AND p.id = ?`,
          projectId,
        ),
      };

      const trafficRow = this.db
        .prepare(
          `SELECT
             COUNT(*) AS total_requests,
             SUM(CASE WHEN decision IN ('allow', 'redacted') THEN 1 ELSE 0 END) AS allowed,
             SUM(CASE WHEN decision IN ('deny', 'approval_required', 'honey_token', 'error') THEN 1 ELSE 0 END) AS denied,
             COALESCE(SUM(redactions_count), 0) AS redactions,
             SUM(CASE WHEN decision = 'honey_token' THEN 1 ELSE 0 END) AS honey_token_hits,
             COALESCE(SUM(tokens_used), 0) AS tokens_used
           FROM audit_logs
           WHERE timestamp >= ?
             AND (actor_type = 'agent' OR action LIKE 'proxy.%')
             AND (
               (actor_type = 'agent' AND actor_id IN (SELECT id FROM agents WHERE project_id = ?))
               OR (resource_type = 'route' AND resource_id IN (SELECT id FROM proxy_routes WHERE project_id = ?))
               OR (resource_type = 'secret' AND resource_id IN (SELECT id FROM secrets WHERE project_id = ?))
               OR (resource_type = 'grant' AND resource_id IN (SELECT g.id FROM agent_grants g JOIN secrets s ON s.id = g.secret_id WHERE s.project_id = ?))
               OR (resource_type = 'approval' AND resource_id IN (SELECT ap.id FROM approvals ap JOIN secrets s ON s.id = ap.secret_id WHERE s.project_id = ?))
             )`,
        )
        .get(
          since24hIso,
          projectId,
          projectId,
          projectId,
          projectId,
          projectId,
        ) as unknown as TrafficAggRow | undefined;

      const recentAuditRows = this.db
        .prepare(
          `SELECT * FROM audit_logs
           WHERE (
             (actor_type = 'agent' AND actor_id IN (SELECT id FROM agents WHERE project_id = ?))
             OR (resource_type = 'agent' AND resource_id IN (SELECT id FROM agents WHERE project_id = ?))
             OR (resource_type = 'route' AND resource_id IN (SELECT id FROM proxy_routes WHERE project_id = ?))
             OR (resource_type = 'secret' AND resource_id IN (SELECT id FROM secrets WHERE project_id = ?))
             OR (resource_type = 'grant' AND resource_id IN (SELECT g.id FROM agent_grants g JOIN secrets s ON s.id = g.secret_id WHERE s.project_id = ?))
             OR (resource_type = 'approval' AND resource_id IN (SELECT ap.id FROM approvals ap JOIN secrets s ON s.id = ap.secret_id WHERE s.project_id = ?))
             OR (resource_type = 'migration_app' AND resource_id IN (SELECT id FROM migration_apps WHERE project_id = ?))
             OR (resource_type = 'project' AND resource_id = ?)
           )
           ORDER BY seq DESC LIMIT 15`,
        )
        .all(
          projectId,
          projectId,
          projectId,
          projectId,
          projectId,
          projectId,
          projectId,
          projectId,
        ) as unknown as AuditRow[];

      const degradedRows = this.db
        .prepare(
          `SELECT s.*
           FROM secrets s
           JOIN projects p ON p.id = s.project_id
           WHERE s.health_status IN ('degraded', 'expired') AND p.id = ?
           ORDER BY s.updated_at DESC`,
        )
        .all(projectId) as unknown as SecretRow[];

      const expiringRows = this.db
        .prepare(
          `SELECT s.*
           FROM secrets s
           JOIN projects p ON p.id = s.project_id
           WHERE s.expires_at IS NOT NULL AND s.expires_at <= ? AND p.id = ?
           ORDER BY s.expires_at ASC`,
        )
        .all(expiringCutoffIso, projectId) as unknown as SecretRow[];

      const allSecretsWithRotation = this.db
        .prepare(
          `SELECT s.*
           FROM secrets s
           JOIN projects p ON p.id = s.project_id
           WHERE s.rotation_interval_days IS NOT NULL AND p.id = ?`,
        )
        .all(projectId) as unknown as SecretRow[];

      const staleSecrets = allSecretsWithRotation
        .map((r) => this.mapSecret(r))
        .filter((s) => {
          if (!s.rotationIntervalDays || s.rotationIntervalDays <= 0) return false;
          const dueMs =
            new Date(s.updatedAt).getTime() + s.rotationIntervalDays * 24 * 60 * 60 * 1000;
          return dueMs <= now.getTime();
        });

      return {
        counts,
        traffic24h: mapTrafficRow(trafficRow),
        alerts: {
          degradedSecrets: degradedRows.map((r) => this.mapSecret(r)),
          expiringSecrets: expiringRows.map((r) => this.mapSecret(r)),
          staleSecrets,
        },
        recentAudit: recentAuditRows.map((r) => this.mapAudit(r)),
        system: this.getSystemState(),
        chainStatus: this.getCachedOrVerifyAuditChain(),
        scope: {
          organizationId: proj.organizationId,
          projectId: proj.id,
          projectName: proj.name,
        },
        globalCounts,
      };
    }

    if (orgFilter.impossible) {
      return emptyOverview({
        organizationId: filter?.organizationId ?? null,
        projectId: null,
        projectName: null,
      });
    }

    const orgWhere = orgFilter.clause ? `WHERE ${orgFilter.clause}` : '';
    const orgAnd = orgFilter.clause ? `AND ${orgFilter.clause}` : '';
    const orgCountWhere = orgCountFilter.clause ? `WHERE ${orgCountFilter.clause}` : '';

    let traffic24h: DashboardOverview['traffic24h'];
    let recentAudit: AuditLogEntry[];

    if (orgFilter.clause && orgCountFilter.clause) {
      const trafficRow = this.db
        .prepare(
          `SELECT
             COUNT(*) AS total_requests,
             SUM(CASE WHEN decision IN ('allow', 'redacted') THEN 1 ELSE 0 END) AS allowed,
             SUM(CASE WHEN decision IN ('deny', 'approval_required', 'honey_token', 'error') THEN 1 ELSE 0 END) AS denied,
             COALESCE(SUM(redactions_count), 0) AS redactions,
             SUM(CASE WHEN decision = 'honey_token' THEN 1 ELSE 0 END) AS honey_token_hits,
             COALESCE(SUM(tokens_used), 0) AS tokens_used
           FROM audit_logs
           WHERE timestamp >= ?
             AND (actor_type = 'agent' OR action LIKE 'proxy.%')
             AND (
               (actor_type = 'agent' AND actor_id IN (SELECT a.id FROM agents a JOIN projects p ON p.id = a.project_id WHERE ${orgFilter.clause}))
               OR (resource_type = 'route' AND resource_id IN (SELECT r.id FROM proxy_routes r JOIN projects p ON p.id = r.project_id WHERE ${orgFilter.clause}))
               OR (resource_type = 'secret' AND resource_id IN (SELECT s.id FROM secrets s JOIN projects p ON p.id = s.project_id WHERE ${orgFilter.clause}))
               OR (resource_type = 'grant' AND resource_id IN (SELECT g.id FROM agent_grants g JOIN secrets s ON s.id = g.secret_id JOIN projects p ON p.id = s.project_id WHERE ${orgFilter.clause}))
               OR (resource_type = 'approval' AND resource_id IN (SELECT ap.id FROM approvals ap JOIN secrets s ON s.id = ap.secret_id JOIN projects p ON p.id = s.project_id WHERE ${orgFilter.clause}))
             )`,
        )
        .get(
          since24hIso,
          ...orgFilter.params,
          ...orgFilter.params,
          ...orgFilter.params,
          ...orgFilter.params,
          ...orgFilter.params,
        ) as unknown as TrafficAggRow | undefined;

      traffic24h = mapTrafficRow(trafficRow);

      const recentAuditRows = this.db
        .prepare(
          `SELECT * FROM audit_logs
           WHERE (
             (actor_type = 'agent' AND actor_id IN (SELECT a.id FROM agents a JOIN projects p ON p.id = a.project_id WHERE ${orgFilter.clause}))
             OR (resource_type = 'agent' AND resource_id IN (SELECT a.id FROM agents a JOIN projects p ON p.id = a.project_id WHERE ${orgFilter.clause}))
             OR (resource_type = 'route' AND resource_id IN (SELECT r.id FROM proxy_routes r JOIN projects p ON p.id = r.project_id WHERE ${orgFilter.clause}))
             OR (resource_type = 'secret' AND resource_id IN (SELECT s.id FROM secrets s JOIN projects p ON p.id = s.project_id WHERE ${orgFilter.clause}))
             OR (resource_type = 'grant' AND resource_id IN (SELECT g.id FROM agent_grants g JOIN secrets s ON s.id = g.secret_id JOIN projects p ON p.id = s.project_id WHERE ${orgFilter.clause}))
             OR (resource_type = 'approval' AND resource_id IN (SELECT ap.id FROM approvals ap JOIN secrets s ON s.id = ap.secret_id JOIN projects p ON p.id = s.project_id WHERE ${orgFilter.clause}))
             OR (resource_type = 'migration_app' AND resource_id IN (SELECT m.id FROM migration_apps m JOIN projects p ON p.id = m.project_id WHERE ${orgFilter.clause}))
             OR (resource_type = 'project' AND resource_id IN (SELECT p.id FROM projects p WHERE ${orgFilter.clause}))
             OR (resource_type = 'organization' AND resource_id IN (SELECT o.id FROM organizations o WHERE ${orgCountFilter.clause}))
           )
           ORDER BY seq DESC LIMIT 15`,
        )
        .all(
          ...orgFilter.params,
          ...orgFilter.params,
          ...orgFilter.params,
          ...orgFilter.params,
          ...orgFilter.params,
          ...orgFilter.params,
          ...orgFilter.params,
          ...orgFilter.params,
          ...orgCountFilter.params,
        ) as unknown as AuditRow[];

      recentAudit = recentAuditRows.map((r) => this.mapAudit(r));
    } else {
      const trafficRow = this.db
        .prepare(
          `SELECT
             COUNT(*) AS total_requests,
             SUM(CASE WHEN decision IN ('allow', 'redacted') THEN 1 ELSE 0 END) AS allowed,
             SUM(CASE WHEN decision IN ('deny', 'approval_required', 'honey_token', 'error') THEN 1 ELSE 0 END) AS denied,
             COALESCE(SUM(redactions_count), 0) AS redactions,
             SUM(CASE WHEN decision = 'honey_token' THEN 1 ELSE 0 END) AS honey_token_hits,
             COALESCE(SUM(tokens_used), 0) AS tokens_used
           FROM audit_logs
           WHERE timestamp >= ? AND (actor_type = 'agent' OR action LIKE 'proxy.%')`,
        )
        .get(since24hIso) as unknown as TrafficAggRow | undefined;

      traffic24h = mapTrafficRow(trafficRow);
      recentAudit = this.queryAuditLogs({ limit: 15, offset: 0 }).entries;
    }

    const counts = {
      organizations: scalarCount(
        `SELECT COUNT(*) AS cnt FROM organizations o ${orgCountWhere}`,
        ...orgCountFilter.params,
      ),
      projects: scalarCount(
        `SELECT COUNT(*) AS cnt FROM projects p ${orgWhere}`,
        ...orgFilter.params,
      ),
      secrets: scalarCount(
        `SELECT COUNT(*) AS cnt FROM secrets s JOIN projects p ON p.id = s.project_id ${orgWhere}`,
        ...orgFilter.params,
      ),
      routes: scalarCount(
        `SELECT COUNT(*) AS cnt FROM proxy_routes r JOIN projects p ON p.id = r.project_id ${orgWhere}`,
        ...orgFilter.params,
      ),
      agents: scalarCount(
        `SELECT COUNT(*) AS cnt FROM agents a JOIN projects p ON p.id = a.project_id ${orgWhere}`,
        ...orgFilter.params,
      ),
      activeGrants: scalarCount(
        `SELECT COUNT(*) AS cnt
         FROM agent_grants g
         JOIN secrets s ON s.id = g.secret_id
         JOIN projects p ON p.id = s.project_id
         WHERE g.enabled = 1 AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > ?)
         ${orgAnd}`,
        nowIso,
        ...orgFilter.params,
      ),
      pendingApprovals: scalarCount(
        `SELECT COUNT(*) AS cnt
         FROM approvals ap
         JOIN secrets s ON s.id = ap.secret_id
         JOIN projects p ON p.id = s.project_id
         WHERE ap.status = 'pending' AND ap.expires_at > ?
         ${orgAnd}`,
        nowIso,
        ...orgFilter.params,
      ),
      migrationAppsTotal: scalarCount(
        `SELECT COUNT(*) AS cnt FROM migration_apps m JOIN projects p ON p.id = m.project_id ${orgWhere}`,
        ...orgFilter.params,
      ),
      migrationAppsCompleted: scalarCount(
        `SELECT COUNT(*) AS cnt
         FROM migration_apps m
         JOIN projects p ON p.id = m.project_id
         WHERE m.status = 'migrated' ${orgAnd}`,
        ...orgFilter.params,
      ),
    };

    const degradedRows = this.db
      .prepare(
        `SELECT s.*
         FROM secrets s
         JOIN projects p ON p.id = s.project_id
         WHERE s.health_status IN ('degraded', 'expired') ${orgAnd}
         ORDER BY s.updated_at DESC`,
      )
      .all(...orgFilter.params) as unknown as SecretRow[];

    const expiringRows = this.db
      .prepare(
        `SELECT s.*
         FROM secrets s
         JOIN projects p ON p.id = s.project_id
         WHERE s.expires_at IS NOT NULL AND s.expires_at <= ? ${orgAnd}
         ORDER BY s.expires_at ASC`,
      )
      .all(expiringCutoffIso, ...orgFilter.params) as unknown as SecretRow[];

    const allSecretsWithRotation = this.db
      .prepare(
        `SELECT s.*
         FROM secrets s
         JOIN projects p ON p.id = s.project_id
         WHERE s.rotation_interval_days IS NOT NULL ${orgAnd}`,
      )
      .all(...orgFilter.params) as unknown as SecretRow[];

    const staleSecrets = allSecretsWithRotation
      .map((r) => this.mapSecret(r))
      .filter((s) => {
        if (!s.rotationIntervalDays || s.rotationIntervalDays <= 0) return false;
        const dueMs =
          new Date(s.updatedAt).getTime() + s.rotationIntervalDays * 24 * 60 * 60 * 1000;
        return dueMs <= now.getTime();
      });

    return {
      counts,
      traffic24h,
      alerts: {
        degradedSecrets: degradedRows.map((r) => this.mapSecret(r)),
        expiringSecrets: expiringRows.map((r) => this.mapSecret(r)),
        staleSecrets,
      },
      recentAudit,
      system: this.getSystemState(),
      chainStatus: this.getCachedOrVerifyAuditChain(),
      scope: {
        organizationId: filter?.organizationId ?? null,
        projectId: null,
        projectName: null,
      },
      globalCounts,
    };
  }

  close(): void {
    this.db.close();
  }
}
