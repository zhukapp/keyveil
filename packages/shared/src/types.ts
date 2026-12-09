// Keyveil shared types, API contracts, and protocol constants

export const KEYVEIL_HEADERS = {
  REQUEST_ID: 'x-keyveil-request-id',
  DECISION: 'x-keyveil-decision',
  ERROR: 'x-keyveil-error',
  PASSTHROUGH_REFS: 'x-keyveil-passthrough-refs',
  APPROVAL_ID: 'x-keyveil-approval-id',
  REDACTIONS: 'x-keyveil-redactions',
  TOKEN: 'x-keyveil-token',
  OPERATOR_TOKEN: 'x-keyveil-operator-token',
  TARGET_URL: 'x-target-url',
  TARGET_METHOD: 'x-target-method',
  JUSTIFICATION: 'x-keyveil-justification',
  WEBHOOK_SIGNATURE: 'x-keyveil-signature',
  WEBHOOK_EVENT: 'x-keyveil-event',
  WEBHOOK_DELIVERY_ID: 'x-keyveil-delivery-id',
  CSRF_TOKEN: 'x-keyveil-csrf',
} as const;

export const TOKEN_PREFIX = 'kvp_';
export const HONEY_TOKEN_PREFIX = 'kvp_honey_';
export const OPERATOR_TOKEN_PREFIX = 'kvo_';
export const VAULT_REF_REGEX = /\{\{vault:([a-zA-Z0-9._-]+)\}\}/g;

export type UserRole = 'admin' | 'secret_writer' | 'approver' | 'auditor';

export interface UserSummary {
  id: string;
  email: string;
  name: string;
  role: UserRole;
  createdAt: string;
  lastLoginAt: string | null;
}

export interface AuthStatusResponse {
  initialized: boolean;
  authenticated: boolean;
  authMethod?: 'session' | 'operator_token' | null;
  user: UserSummary | null;
  csrfToken: string | null;
  allowedOrgIds?: string[] | null;
}

export interface Organization {
  id: string;
  slug: string;
  name: string;
  description: string;
  projectsCount?: number;
  createdAt: string;
  updatedAt: string;
}

export interface CreateOrganizationInput {
  name: string;
  slug?: string;
  description?: string;
}

export interface UpdateOrganizationInput {
  name?: string;
  description?: string;
}

export interface OperatorToken {
  id: string;
  userId: string;
  userName?: string;
  userEmail?: string;
  userRole?: UserRole;
  name: string;
  tokenPrefix: string;
  allowedOrgIds: string[] | null;
  expiresAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
  revokedAt: string | null;
}

export interface CreateOperatorTokenInput {
  name: string;
  allowedOrgIds?: string[] | null;
  expiresAt?: string | null;
}

export interface CreateOperatorTokenResponse {
  operatorToken: OperatorToken;
  /** Shown ONCE upon creation. Never persisted in plaintext. */
  token: string;
}

export interface Project {
  id: string;
  organizationId: string;
  organizationName?: string;
  organizationSlug?: string;
  slug: string;
  name: string;
  description: string;
  environments: string[];
  createdAt: string;
  updatedAt: string;
}

export type SecretAuthType =
  | 'bearer'
  | 'basic'
  | 'custom_header'
  | 'query_param'
  | 'cookie'
  | 'body_json'
  | 'oauth2';

export type SecretHealthStatus = 'healthy' | 'degraded' | 'expired' | 'unknown';

export interface AllowedLocations {
  headers?: string[];
  queryParams?: string[];
  bodyFields?: string[];
  allowBody?: boolean;
}

export type SecretPayload =
  | { type: 'bearer'; token: string }
  | { type: 'basic'; username: string; password: string }
  | { type: 'custom_header'; headers: Array<{ name: string; value: string }> }
  | { type: 'query_param'; params: Array<{ name: string; value: string }> }
  | { type: 'cookie'; cookies: Array<{ name: string; value: string }> }
  | { type: 'body_json'; fields: Record<string, string> }
  | {
      type: 'oauth2';
      accessToken: string;
      refreshToken?: string;
      tokenUrl: string;
      clientId: string;
      clientSecret: string;
      expiresAt?: string;
      scope?: string;
    };

/** Metadata-only representation of a secret. Plaintext is NEVER included. */
export interface SecretMetadata {
  id: string;
  projectId: string;
  environment: string;
  folder: string;
  name: string;
  alias: string;
  provider: string;
  authType: SecretAuthType;
  maskedPreview: string;
  allowedHosts: string[];
  allowedLocations: AllowedLocations;
  tags: string[];
  metadata: Record<string, string>;
  currentVersion: number;
  healthStatus: SecretHealthStatus;
  lastError: string | null;
  lastUsedAt: string | null;
  expiresAt: string | null;
  rotationIntervalDays: number | null;
  isHoneyToken: boolean;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface SecretVersionSummary {
  id: string;
  secretId: string;
  version: number;
  maskedPreview: string;
  keyVersion: string;
  note: string | null;
  createdBy: string;
  createdAt: string;
}

export interface CreateSecretInput {
  projectId: string;
  environment: string;
  folder?: string;
  name: string;
  alias?: string;
  provider?: string;
  authType: SecretAuthType;
  payload: SecretPayload;
  allowedHosts: string[];
  allowedLocations?: AllowedLocations;
  tags?: string[];
  metadata?: Record<string, string>;
  expiresAt?: string | null;
  rotationIntervalDays?: number | null;
  isHoneyToken?: boolean;
  createDefaultRoute?: boolean;
  upstreamBaseUrl?: string;
}

export interface RotateSecretInput {
  payload: SecretPayload;
  note?: string;
  expiresAt?: string | null;
}

export interface UpdateSecretInput {
  name?: string;
  folder?: string;
  provider?: string;
  allowedHosts?: string[];
  allowedLocations?: AllowedLocations;
  tags?: string[];
  metadata?: Record<string, string>;
  expiresAt?: string | null;
  rotationIntervalDays?: number | null;
}

export interface ProxyRoute {
  id: string;
  projectId: string;
  environment: string;
  slug: string;
  name: string;
  secretId: string;
  secretAlias?: string;
  secretName?: string;
  secretHealth?: SecretHealthStatus;
  upstreamBaseUrl: string;
  allowedHosts: string[];
  allowedMethods: string[];
  allowedPathGlobs: string[];
  allowedLocations: AllowedLocations;
  stripRequestHeaders: string[];
  injectHeaders: Record<string, string>;
  allowPrivateUpstream: boolean;
  requireApproval: boolean;
  approvalMethods: string[];
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface CreateRouteInput {
  projectId: string;
  environment: string;
  slug: string;
  name: string;
  secretId: string;
  upstreamBaseUrl: string;
  allowedHosts?: string[];
  allowedMethods?: string[];
  allowedPathGlobs?: string[];
  allowedLocations?: AllowedLocations;
  stripRequestHeaders?: string[];
  injectHeaders?: Record<string, string>;
  allowPrivateUpstream?: boolean;
  requireApproval?: boolean;
  approvalMethods?: string[];
  enabled?: boolean;
}

export interface UpdateRouteInput {
  name?: string;
  upstreamBaseUrl?: string;
  allowedHosts?: string[];
  allowedMethods?: string[];
  allowedPathGlobs?: string[];
  allowedLocations?: AllowedLocations;
  stripRequestHeaders?: string[];
  injectHeaders?: Record<string, string>;
  allowPrivateUpstream?: boolean;
  requireApproval?: boolean;
  approvalMethods?: string[];
  enabled?: boolean;
}

export type AgentKind = 'ai_agent' | 'service' | 'ci' | 'human_cli';

export interface AgentIdentity {
  id: string;
  projectId: string;
  name: string;
  description: string;
  kind: AgentKind;
  enabled: boolean;
  killSwitch: boolean;
  rateLimitRpm: number;
  dailyRequestLimit: number | null;
  trustedCidrs: string[];
  metadata: Record<string, string>;
  activeGrantsCount?: number;
  createdAt: string;
  updatedAt: string;
}

export interface CreateAgentInput {
  projectId: string;
  name: string;
  description?: string;
  kind?: AgentKind;
  rateLimitRpm?: number;
  dailyRequestLimit?: number | null;
  trustedCidrs?: string[];
  metadata?: Record<string, string>;
}

export interface UpdateAgentInput {
  name?: string;
  description?: string;
  kind?: AgentKind;
  enabled?: boolean;
  killSwitch?: boolean;
  rateLimitRpm?: number;
  dailyRequestLimit?: number | null;
  trustedCidrs?: string[];
  metadata?: Record<string, string>;
}

export interface AgentGrant {
  id: string;
  agentId: string;
  agentName?: string;
  routeId: string | null;
  routeSlug?: string | null;
  secretId: string;
  secretName?: string;
  secretAlias?: string;
  tokenPrefix: string;
  allowedMethods: string[] | null;
  allowedPathGlobs: string[] | null;
  rateLimitRpm: number | null;
  maxUses: number | null;
  useCount: number;
  expiresAt: string | null;
  requireApproval: boolean;
  enabled: boolean;
  isHoneyToken: boolean;
  lastUsedAt: string | null;
  createdAt: string;
  revokedAt: string | null;
}

export interface CreateGrantInput {
  agentId: string;
  routeId?: string | null;
  secretId: string;
  allowedMethods?: string[] | null;
  allowedPathGlobs?: string[] | null;
  rateLimitRpm?: number | null;
  maxUses?: number | null;
  expiresAt?: string | null;
  requireApproval?: boolean;
  isHoneyToken?: boolean;
}

export interface GrantIntegrationSnippets {
  reverseProxyUrl: string | null;
  explicitGatewayUrl: string;
  vaultRef: string;
  envSnippet: string;
  curlSnippet: string;
  typescriptSnippet: string;
  pythonSnippet: string;
}

export interface CreateGrantResponse {
  grant: AgentGrant;
  /** Shown ONCE upon creation. Never persisted in plaintext. */
  token: string;
  snippets: GrantIntegrationSnippets;
}

export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired' | 'consumed';

export interface ApprovalRequest {
  id: string;
  agentId: string;
  agentName: string;
  grantId: string;
  routeId: string | null;
  routeSlug: string | null;
  secretId: string;
  secretName: string;
  method: string;
  targetUrl: string;
  requestFingerprint: string;
  justification: string | null;
  status: ApprovalStatus;
  grantDurationMinutes: number | null;
  decidedBy: string | null;
  decisionNote: string | null;
  expiresAt: string;
  createdAt: string;
  decidedAt: string | null;
}

export type AuditDecision =
  | 'allow'
  | 'deny'
  | 'approval_required'
  | 'redacted'
  | 'honey_token'
  | 'error';

export interface AuditLogEntry {
  id: string;
  seq: number;
  timestamp: string;
  actorType: 'human' | 'agent' | 'system';
  actorId: string;
  actorLabel: string;
  action: string;
  resourceType: string;
  resourceId: string | null;
  method: string | null;
  targetHost: string | null;
  targetPath: string | null;
  statusCode: number | null;
  decision: AuditDecision;
  reason: string | null;
  durationMs: number | null;
  requestId: string | null;
  redactionsCount: number;
  tokensUsed: number | null;
  sourceIp: string | null;
  prevHash: string;
  entryHash: string;
}

export interface AuditChainVerification {
  valid: boolean;
  checkedEntries: number;
  brokenAtSeq: number | null;
  latestHash: string | null;
}

export type WebhookEventType =
  | 'secret.degraded'
  | 'secret.expired'
  | 'secret.rotated'
  | 'approval.requested'
  | 'approval.decided'
  | 'security.honey_token'
  | 'security.redaction'
  | 'security.ssrf_blocked'
  | 'security.exfil_blocked'
  | 'system.kill_switch';

export interface WebhookConfig {
  id: string;
  name: string;
  url: string;
  events: WebhookEventType[];
  enabled: boolean;
  signingSecretPreview: string;
  lastDeliveredAt: string | null;
  lastStatus: number | null;
  createdAt: string;
}

export interface CreateWebhookInput {
  name: string;
  url: string;
  events: WebhookEventType[];
  enabled?: boolean;
}

export interface MigrationApp {
  id: string;
  projectId: string;
  name: string;
  repoOrPath: string;
  environment: string;
  status: 'not_started' | 'in_progress' | 'migrated';
  proxyMode: 'reverse_proxy' | 'explicit_gateway' | 'cli_run' | 'mcp';
  assignedSecretIds: string[];
  agentId: string | null;
  notes: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateMigrationAppInput {
  projectId: string;
  name: string;
  repoOrPath?: string;
  environment?: string;
  status?: 'not_started' | 'in_progress' | 'migrated';
  proxyMode?: 'reverse_proxy' | 'explicit_gateway' | 'cli_run' | 'mcp';
  assignedSecretIds?: string[];
  agentId?: string | null;
  notes?: string;
}

export interface SystemState {
  initialized: boolean;
  globalKillSwitch: boolean;
  strictWriteOnly: boolean;
  maxBodyBytes: number;
  defaultRateLimitRpm: number;
  activeMasterKeyVersion: string;
  masterKeyVersions: string[];
  version: string;
}

export interface DashboardOverview {
  counts: {
    organizations: number;
    projects: number;
    secrets: number;
    routes: number;
    agents: number;
    activeGrants: number;
    pendingApprovals: number;
    migrationAppsTotal: number;
    migrationAppsCompleted: number;
  };
  traffic24h: {
    totalRequests: number;
    allowed: number;
    denied: number;
    redactions: number;
    honeyTokenHits: number;
    tokensUsed: number;
  };
  alerts: {
    degradedSecrets: SecretMetadata[];
    expiringSecrets: SecretMetadata[];
    staleSecrets: SecretMetadata[];
  };
  recentAudit: AuditLogEntry[];
  system: SystemState;
  chainStatus: AuditChainVerification;
  scope?: {
    organizationId: string | null;
    projectId: string | null;
    projectName: string | null;
  };
  globalCounts?: {
    organizations: number;
    projects: number;
    pendingApprovals: number;
    auditEntries: number;
    webhooks: number;
  };
}

export interface EnvImportCandidate {
  envKey: string;
  suggestedName: string;
  suggestedAlias: string;
  detectedProvider: string;
  authType: SecretAuthType;
  allowedHosts: string[];
  upstreamBaseUrl: string;
  headerName: string;
  maskedPreview: string;
  isLikelySecret: boolean;
  /** Only kept in client memory before submit; never returned back after vault storage */
  value?: string;
}

export interface CurlParseResult {
  method: string;
  url: string;
  host: string;
  origin: string;
  path: string;
  suggestedPathGlob: string;
  authType: SecretAuthType;
  headerName?: string;
  queryParamName?: string;
  detectedProvider: string;
  headers: Record<string, string>;
}

/** RFC 7807 Problem Details returned on proxy blocks/errors */
export interface ProblemDetails {
  type: string;
  title: string;
  status: number;
  detail: string;
  code: string;
  requestId: string;
  approvalId?: string;
}

export interface ProviderTemplate {
  id: string;
  name: string;
  category: 'llm' | 'payments' | 'devtools' | 'cloud' | 'comms' | 'database' | 'custom';
  authType: SecretAuthType;
  upstreamBaseUrl: string;
  allowedHosts: string[];
  allowedLocations: AllowedLocations;
  defaultHeaderName?: string;
  defaultInjectHeaders?: Record<string, string>;
  sdkEnvKey: string;
  sdkBaseUrlEnvKey?: string;
  keyPrefixes: string[];
  envKeyHints: string[];
  routeSlug: string;
  docsHint: string;
}

export type LiveConnectionStatus = 'live' | 'reconnecting' | 'disconnected';

export type LiveEventType =
  | 'connected'
  | 'proxy.hit'
  | 'secret.changed'
  | 'route.changed'
  | 'agent.changed'
  | 'grant.changed'
  | 'approval.changed'
  | 'organization.changed'
  | 'project.changed'
  | 'system.changed';

/** Metadata-only real-time SSE event pushed by GET /api/v1/events/stream. Plaintext secrets are NEVER included. */
export interface LiveEvent {
  type: LiveEventType;
  timestamp: string;
  organizationId?: string | null;
  projectId?: string | null;
  auditEntry?: AuditLogEntry;
  summary?: {
    decision?: AuditDecision;
    statusCode?: number | null;
    targetHost?: string | null;
    targetPath?: string | null;
    actorLabel?: string;
    redactionsCount?: number;
    tokensUsed?: number | null;
    globalKillSwitch?: boolean;
  };
}
