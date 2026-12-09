import { Hono, type Context } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import {
  PROVIDER_TEMPLATES,
  getProviderTemplate,
  type ApprovalStatus,
  type AuditDecision,
  type AuditLogEntry,
  type AuthStatusResponse,
  type CreateAgentInput,
  type CreateGrantInput,
  type CreateMigrationAppInput,
  type CreateOperatorTokenInput,
  type CreateOrganizationInput,
  type CreateRouteInput,
  type CreateSecretInput,
  type CreateWebhookInput,
  type LiveEvent,
  type LiveEventType,
  type ProxyRoute,
  type RotateSecretInput,
  type SecretAuthType,
  type SecretMetadata,
  type SecretPayload,
  type UpdateAgentInput,
  type UpdateOrganizationInput,
  type UpdateRouteInput,
  type UpdateSecretInput,
  type UserRole,
  type UserSummary,
} from '@keyveil/shared';
import {
  KeyveilError,
  generateSanitizedEnv,
  parseCurlCommand,
  parseEnvContent,
  parseRawCookies,
  runInTransaction,
  type KeyveilStore,
  type SanitizedEnvItem,
} from '@keyveil/core';
import {
  SESSION_COOKIE_NAME,
  constantTimeEquals,
  detectDataPlaneTokenOnControlPlane,
  extractClientIp,
  extractOperatorToken,
  parseJsonBody,
} from './http-utils.js';
import {
  DEFAULT_LIVE_PING_INTERVAL_MS,
  SSE_PING_FRAME,
  formatSseFrame,
  type LiveEventHub,
} from './live-events.js';
import type { WebhookDispatcher } from './webhooks.js';

const VALID_ROLES = new Set<UserRole>(['admin', 'secret_writer', 'approver', 'auditor']);
const VALID_AUTH_TYPES = new Set<SecretAuthType>([
  'bearer',
  'basic',
  'custom_header',
  'query_param',
  'cookie',
  'body_json',
  'oauth2',
]);
const VALID_APPROVAL_STATUSES = new Set<ApprovalStatus>([
  'pending',
  'approved',
  'denied',
  'expired',
  'consumed',
]);
const VALID_AUDIT_DECISIONS = new Set<AuditDecision>([
  'allow',
  'deny',
  'approval_required',
  'redacted',
  'honey_token',
  'error',
]);
const VALID_ACTOR_TYPES = new Set<'human' | 'agent' | 'system'>(['human', 'agent', 'system']);
const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const SESSION_MAX_AGE_SECONDS = 7 * 24 * 60 * 60;
const LOGIN_RATE_LIMIT_MAX_ATTEMPTS = 10;
const LOGIN_RATE_LIMIT_WINDOW_MS = 5 * 60 * 1000;

export interface ControlPlaneOptions {
  store: KeyveilStore;
  publicBaseUrl: string;
  cookieSecure: boolean;
  trustProxy: boolean;
  trustedProxyHops?: number;
  webhookDispatcher: WebhookDispatcher;
  liveEvents: LiveEventHub;
  livePingIntervalMs?: number;
}

export interface ControlPlaneAuthContext {
  user: UserSummary;
  authMethod: 'session' | 'operator_token';
  csrfToken: string | null;
  allowedOrgIds: string[] | null;
  sessionId?: string;
  operatorTokenId?: string;
}

interface ControlPlaneVariables {
  auth: ControlPlaneAuthContext | null;
}

interface EnvImportRequestItem {
  envKey: string;
  name: string;
  alias?: string;
  provider?: string;
  authType: SecretAuthType;
  value: string;
  allowedHosts?: string[];
  upstreamBaseUrl?: string;
  headerName?: string;
}

function validateSecretPayload(payload: unknown): asserts payload is SecretPayload {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new KeyveilError('Secret payload must be an object', 'INVALID_PAYLOAD', 400);
  }
  const p = payload as Record<string, unknown>;
  if (typeof p.type !== 'string' || !VALID_AUTH_TYPES.has(p.type as SecretAuthType)) {
    throw new KeyveilError(
      'Secret payload type must be one of bearer, basic, custom_header, query_param, cookie, body_json, oauth2',
      'INVALID_PAYLOAD',
      400,
    );
  }

  switch (p.type as SecretAuthType) {
    case 'bearer':
      if (typeof p.token !== 'string' || !p.token) {
        throw new KeyveilError(
          'Bearer payload requires a non-empty token string',
          'INVALID_PAYLOAD',
          400,
        );
      }
      break;
    case 'basic':
      if (typeof p.username !== 'string' || typeof p.password !== 'string') {
        throw new KeyveilError(
          'Basic payload requires string username and password',
          'INVALID_PAYLOAD',
          400,
        );
      }
      break;
    case 'custom_header':
      if (
        !Array.isArray(p.headers) ||
        p.headers.length === 0 ||
        !p.headers.every(
          (h) =>
            h &&
            typeof h === 'object' &&
            typeof (h as Record<string, unknown>).name === 'string' &&
            Boolean(((h as Record<string, unknown>).name as string).trim()) &&
            typeof (h as Record<string, unknown>).value === 'string',
        )
      ) {
        throw new KeyveilError(
          'custom_header payload requires a non-empty headers array of { name, value }',
          'INVALID_PAYLOAD',
          400,
        );
      }
      break;
    case 'query_param':
      if (
        !Array.isArray(p.params) ||
        p.params.length === 0 ||
        !p.params.every(
          (q) =>
            q &&
            typeof q === 'object' &&
            typeof (q as Record<string, unknown>).name === 'string' &&
            Boolean(((q as Record<string, unknown>).name as string).trim()) &&
            typeof (q as Record<string, unknown>).value === 'string',
        )
      ) {
        throw new KeyveilError(
          'query_param payload requires a non-empty params array of { name, value }',
          'INVALID_PAYLOAD',
          400,
        );
      }
      break;
    case 'cookie':
      if (
        !Array.isArray(p.cookies) ||
        p.cookies.length === 0 ||
        !p.cookies.every(
          (ck) =>
            ck &&
            typeof ck === 'object' &&
            typeof (ck as Record<string, unknown>).name === 'string' &&
            Boolean(((ck as Record<string, unknown>).name as string).trim()) &&
            typeof (ck as Record<string, unknown>).value === 'string',
        )
      ) {
        throw new KeyveilError(
          'cookie payload requires a non-empty cookies array of { name, value }',
          'INVALID_PAYLOAD',
          400,
        );
      }
      break;
    case 'body_json':
      if (
        !p.fields ||
        typeof p.fields !== 'object' ||
        Array.isArray(p.fields) ||
        Object.keys(p.fields as Record<string, unknown>).length === 0 ||
        !Object.values(p.fields as Record<string, unknown>).every((v) => typeof v === 'string')
      ) {
        throw new KeyveilError(
          'body_json payload requires a non-empty fields object mapping field paths to strings',
          'INVALID_PAYLOAD',
          400,
        );
      }
      break;
    case 'oauth2':
      if (
        typeof p.accessToken !== 'string' ||
        typeof p.tokenUrl !== 'string' ||
        !p.tokenUrl.trim() ||
        typeof p.clientId !== 'string' ||
        typeof p.clientSecret !== 'string'
      ) {
        throw new KeyveilError(
          'oauth2 payload requires accessToken, tokenUrl, clientId, and clientSecret strings',
          'INVALID_PAYLOAD',
          400,
        );
      }
      break;
  }
}

function buildPayloadFromEnvItem(item: EnvImportRequestItem): SecretPayload {
  const tpl = item.provider ? getProviderTemplate(item.provider) : undefined;
  switch (item.authType) {
    case 'bearer':
      return { type: 'bearer', token: item.value };
    case 'basic': {
      const colonIdx = item.value.indexOf(':');
      if (colonIdx !== -1) {
        return {
          type: 'basic',
          username: item.value.slice(0, colonIdx),
          password: item.value.slice(colonIdx + 1),
        };
      }
      return { type: 'basic', username: item.value, password: '' };
    }
    case 'custom_header':
      return {
        type: 'custom_header',
        headers: [
          {
            name: item.headerName?.trim() || tpl?.defaultHeaderName || 'x-api-key',
            value: item.value,
          },
        ],
      };
    case 'query_param':
      return {
        type: 'query_param',
        params: [
          {
            name: item.headerName?.trim() || 'api_key',
            value: item.value,
          },
        ],
      };
    case 'cookie': {
      const parsed = parseRawCookies(item.value);
      return {
        type: 'cookie',
        cookies: parsed.length > 0 ? parsed : [{ name: 'session', value: item.value }],
      };
    }
    case 'body_json':
      return {
        type: 'body_json',
        fields: {
          [item.headerName?.trim() || 'api_key']: item.value,
        },
      };
    case 'oauth2':
      return {
        type: 'oauth2',
        accessToken: item.value,
        tokenUrl: item.upstreamBaseUrl?.trim() || 'https://oauth.example.com/token',
        clientId: '',
        clientSecret: '',
      };
  }
}

export function createControlPlaneRouter(
  options: ControlPlaneOptions,
): Hono<{ Variables: ControlPlaneVariables }> {
  const {
    store,
    publicBaseUrl,
    cookieSecure,
    trustProxy,
    trustedProxyHops = 1,
    webhookDispatcher,
    liveEvents,
    livePingIntervalMs = DEFAULT_LIVE_PING_INTERVAL_MS,
  } = options;
  const api = new Hono<{ Variables: ControlPlaneVariables }>();

  // Sliding-window brute-force limiter for POST /api/v1/auth/login (10 attempts / 5 min per IP+email)
  const loginAttempts = new Map<string, number[]>();

  const checkAndRecordLoginAttempt = (
    key: string,
    nowMs = Date.now(),
  ): { allowed: boolean; retryAfterSeconds: number } => {
    const cutoff = nowMs - LOGIN_RATE_LIMIT_WINDOW_MS;
    const existing = loginAttempts.get(key) ?? [];
    let firstValid = 0;
    while (firstValid < existing.length && existing[firstValid] <= cutoff) {
      firstValid++;
    }
    if (firstValid > 0) {
      existing.splice(0, firstValid);
    }

    if (existing.length >= LOGIN_RATE_LIMIT_MAX_ATTEMPTS) {
      loginAttempts.set(key, existing);
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((existing[0] + LOGIN_RATE_LIMIT_WINDOW_MS - nowMs) / 1000),
      );
      return { allowed: false, retryAfterSeconds };
    }

    existing.push(nowMs);
    loginAttempts.set(key, existing);
    return { allowed: true, retryAfterSeconds: 0 };
  };

  const setSessionCookie = (c: Context, sessionId: string) => {
    setCookie(c, SESSION_COOKIE_NAME, sessionId, {
      httpOnly: true,
      sameSite: 'Lax',
      secure: cookieSecure,
      path: '/',
      maxAge: SESSION_MAX_AGE_SECONDS,
    });
  };

  const clearSessionCookie = (c: Context) => {
    deleteCookie(c, SESSION_COOKIE_NAME, {
      httpOnly: true,
      sameSite: 'Lax',
      secure: cookieSecure,
      path: '/',
    });
  };

  const getSourceIp = (c: Context) => extractClientIp(c, trustProxy, trustedProxyHops);

  const auditHuman = (
    c: Context<{ Variables: ControlPlaneVariables }>,
    auth: ControlPlaneAuthContext,
    input: {
      action: string;
      resourceType: string;
      resourceId?: string | null;
      statusCode?: number;
      decision?: AuditDecision;
      reason?: string | null;
    },
  ): AuditLogEntry => {
    return store.appendAuditLog({
      actorType: 'human',
      actorId: auth.user.id,
      actorLabel:
        auth.authMethod === 'operator_token'
          ? `${auth.user.email} (kvo)`
          : auth.user.email,
      action: input.action,
      resourceType: input.resourceType,
      resourceId: input.resourceId ?? null,
      method: c.req.method,
      targetPath: c.req.path,
      statusCode: input.statusCode ?? 200,
      decision: input.decision ?? 'allow',
      reason: input.reason ?? null,
      sourceIp: getSourceIp(c),
    });
  };

  const publishLive = (
    type: LiveEventType,
    payload: {
      organizationId?: string | null;
      projectId?: string | null;
      auditEntry?: AuditLogEntry;
      summary?: LiveEvent['summary'];
    } = {},
  ) => {
    liveEvents.publish({
      type,
      timestamp: payload.auditEntry?.timestamp ?? new Date().toISOString(),
      organizationId: payload.organizationId ?? null,
      projectId: payload.projectId ?? null,
      ...(payload.auditEntry ? { auditEntry: payload.auditEntry } : {}),
      ...(payload.summary ? { summary: payload.summary } : {}),
    });
  };

  const requireAuth = (
    c: Context<{ Variables: ControlPlaneVariables }>,
  ): ControlPlaneAuthContext => {
    const auth = c.get('auth');
    if (!auth) {
      throw new KeyveilError('Authentication required', 'UNAUTHORIZED', 401);
    }
    return auth;
  };

  const requireRoles = (
    c: Context<{ Variables: ControlPlaneVariables }>,
    roles: UserRole[],
  ): ControlPlaneAuthContext => {
    const auth = requireAuth(c);
    if (!roles.includes(auth.user.role)) {
      auditHuman(c, auth, {
        action: 'control_plane.rbac_denied',
        resourceType: 'control_plane',
        statusCode: 403,
        decision: 'deny',
        reason: `Role "${auth.user.role}" is not permitted; requires one of [${roles.join(', ')}]`,
      });
      throw new KeyveilError(
        `Insufficient permissions: requires ${roles.join(' or ')} role`,
        'FORBIDDEN',
        403,
      );
    }
    return auth;
  };

  // =========================================================================
  // Organization Scope Enforcement Helpers (for org-scoped kvo_ tokens)
  // =========================================================================

  const assertUnrestrictedOrgScope = (
    c: Context<{ Variables: ControlPlaneVariables }>,
    auth: ControlPlaneAuthContext,
    detail: string,
    resourceType = 'system',
    resourceId: string | null = null,
  ) => {
    if (auth.allowedOrgIds !== null) {
      auditHuman(c, auth, {
        action: 'control_plane.org_scope_denied',
        resourceType,
        resourceId,
        statusCode: 403,
        decision: 'deny',
        reason: detail,
      });
      throw new KeyveilError(detail, 'ORG_SCOPE_FORBIDDEN', 403);
    }
  };

  const assertOrgAllowed = (
    c: Context<{ Variables: ControlPlaneVariables }>,
    auth: ControlPlaneAuthContext,
    orgId: string | null | undefined,
    resourceType: string,
    resourceId: string | null = null,
  ) => {
    if (auth.allowedOrgIds === null) return;
    if (!orgId || !auth.allowedOrgIds.includes(orgId)) {
      auditHuman(c, auth, {
        action: 'control_plane.org_scope_denied',
        resourceType,
        resourceId,
        statusCode: 403,
        decision: 'deny',
        reason: `Operator token is not authorized for organization "${orgId ?? 'unknown'}"`,
      });
      throw new KeyveilError(
        'Operator token is not authorized for this organization',
        'ORG_SCOPE_FORBIDDEN',
        403,
      );
    }
  };

  const assertProjectAllowed = (
    c: Context<{ Variables: ControlPlaneVariables }>,
    auth: ControlPlaneAuthContext,
    projectId: string,
  ) => {
    if (auth.allowedOrgIds === null) return;
    const orgId = store.getProjectOrganizationId(projectId);
    if (!orgId) {
      throw new KeyveilError(`Project "${projectId}" not found`, 'PROJECT_NOT_FOUND', 404);
    }
    assertOrgAllowed(c, auth, orgId, 'project', projectId);
  };

  const assertSecretAllowed = (
    c: Context<{ Variables: ControlPlaneVariables }>,
    auth: ControlPlaneAuthContext,
    secretId: string,
  ) => {
    if (auth.allowedOrgIds === null) return;
    const orgId = store.getSecretOrganizationId(secretId);
    if (!orgId) {
      throw new KeyveilError(`Secret "${secretId}" not found`, 'SECRET_NOT_FOUND', 404);
    }
    assertOrgAllowed(c, auth, orgId, 'secret', secretId);
  };

  const assertRouteAllowed = (
    c: Context<{ Variables: ControlPlaneVariables }>,
    auth: ControlPlaneAuthContext,
    routeId: string,
  ) => {
    if (auth.allowedOrgIds === null) return;
    const orgId = store.getRouteOrganizationId(routeId);
    if (!orgId) {
      throw new KeyveilError(`Route "${routeId}" not found`, 'ROUTE_NOT_FOUND', 404);
    }
    assertOrgAllowed(c, auth, orgId, 'route', routeId);
  };

  const assertAgentAllowed = (
    c: Context<{ Variables: ControlPlaneVariables }>,
    auth: ControlPlaneAuthContext,
    agentId: string,
  ) => {
    if (auth.allowedOrgIds === null) return;
    const orgId = store.getAgentOrganizationId(agentId);
    if (!orgId) {
      throw new KeyveilError(`Agent "${agentId}" not found`, 'AGENT_NOT_FOUND', 404);
    }
    assertOrgAllowed(c, auth, orgId, 'agent', agentId);
  };

  const assertGrantAllowed = (
    c: Context<{ Variables: ControlPlaneVariables }>,
    auth: ControlPlaneAuthContext,
    grantId: string,
  ) => {
    if (auth.allowedOrgIds === null) return;
    const grant = store.getGrant(grantId);
    if (!grant) {
      throw new KeyveilError(`Grant "${grantId}" not found`, 'GRANT_NOT_FOUND', 404);
    }
    const secretOrg = store.getSecretOrganizationId(grant.secretId);
    const agentOrg = store.getAgentOrganizationId(grant.agentId);
    assertOrgAllowed(c, auth, secretOrg ?? agentOrg, 'grant', grantId);
  };

  const assertMigrationAppAllowed = (
    c: Context<{ Variables: ControlPlaneVariables }>,
    auth: ControlPlaneAuthContext,
    appId: string,
  ) => {
    if (auth.allowedOrgIds === null) return;
    const appItem = store.getMigrationApp(appId);
    if (!appItem) {
      throw new KeyveilError(`Migration app "${appId}" not found`, 'MIGRATION_NOT_FOUND', 404);
    }
    assertProjectAllowed(c, auth, appItem.projectId);
  };

  const assertApprovalAllowed = (
    c: Context<{ Variables: ControlPlaneVariables }>,
    auth: ControlPlaneAuthContext,
    approvalId: string,
  ) => {
    if (auth.allowedOrgIds === null) return;
    const approval = store.getApproval(approvalId);
    if (!approval) {
      throw new KeyveilError(`Approval "${approvalId}" not found`, 'APPROVAL_NOT_FOUND', 404);
    }
    const orgId =
      store.getSecretOrganizationId(approval.secretId) ??
      store.getAgentOrganizationId(approval.agentId);
    assertOrgAllowed(c, auth, orgId, 'approval', approvalId);
  };

  const resolveQueryOrgId = (
    c: Context<{ Variables: ControlPlaneVariables }>,
    auth: ControlPlaneAuthContext,
  ): string | undefined => {
    const rawOrgId = c.req.query('organizationId')?.trim() || undefined;
    if (rawOrgId && auth.allowedOrgIds !== null) {
      assertOrgAllowed(c, auth, rawOrgId, 'organization', rawOrgId);
    }
    return rawOrgId;
  };

  // =========================================================================
  // Global Control Plane Security Middleware
  // =========================================================================
  api.use('*', async (c, next) => {
    if (c.req.path !== '/api/v1/events/stream') {
      c.header('Cache-Control', 'no-store');
    }
    const sourceIp = getSourceIp(c);

    // 1. HARD CONTROL-PLANE / DATA-PLANE SPLIT:
    // Exhaustively scan ALL headers, query params, and session cookie (no short-circuit!).
    const dataPlaneToken = detectDataPlaneTokenOnControlPlane(c.req.raw.headers, c.req.url);
    if (dataPlaneToken) {
      const resolved = store.findGrantByToken(dataPlaneToken.token);
      const isHoney =
        dataPlaneToken.isHoneyPrefix ||
        Boolean(resolved?.grant.isHoneyToken || resolved?.secret.isHoneyToken);

      const auditEntry = store.appendAuditLog({
        actorType: 'agent',
        actorId: resolved?.agent.id ?? 'unknown-agent-token',
        actorLabel: resolved?.agent.name ?? 'agent-proxy-token',
        action: isHoney
          ? 'control_plane.honey_token_blocked'
          : 'control_plane.agent_token_rejected',
        resourceType: 'control_plane',
        resourceId: resolved?.grant.id ?? null,
        method: c.req.method,
        targetPath: c.req.path,
        statusCode: 403,
        decision: isHoney ? 'honey_token' : 'deny',
        reason: isHoney
          ? 'Honey token attempted to access Control Plane endpoint'
          : `Data-plane proxy token (${dataPlaneToken.headerName}) is forbidden on Control Plane endpoints`,
        sourceIp,
      });

      const resolvedOrgId = resolved
        ? store.getProjectOrganizationId(resolved.secret.projectId)
        : null;
      publishLive('proxy.hit', {
        organizationId: resolvedOrgId,
        projectId: resolved?.secret.projectId ?? null,
        auditEntry,
        summary: {
          decision: auditEntry.decision,
          statusCode: auditEntry.statusCode,
          targetHost: auditEntry.targetHost,
          targetPath: auditEntry.targetPath,
          actorLabel: auditEntry.actorLabel,
          redactionsCount: auditEntry.redactionsCount,
          tokensUsed: auditEntry.tokensUsed,
        },
      });

      if (isHoney) {
        webhookDispatcher.dispatchEvent('security.honey_token', {
          surface: 'control_plane',
          path: c.req.path,
          method: c.req.method,
          agentId: resolved?.agent.id ?? null,
          agentName: resolved?.agent.name ?? null,
          grantId: resolved?.grant.id ?? null,
          sourceIp,
        });
      }

      return c.json(
        {
          error: isHoney
            ? 'Honey token access detected and blocked'
            : 'Data-plane agent tokens (kvp_) are forbidden on Control Plane endpoints',
          detail: isHoney
            ? 'Honey token access detected and blocked'
            : 'Data-plane agent tokens (kvp_) are forbidden on Control Plane endpoints',
          code: isHoney ? 'HONEY_TOKEN_TRIGGERED' : 'CONTROL_PLANE_TOKEN_FORBIDDEN',
        },
        403,
      );
    }

    const reqPath = c.req.path;
    const method = c.req.method.toUpperCase();
    const isStatusEndpoint = method === 'GET' && reqPath === '/api/v1/auth/status';

    // 2. Dual Operator Authentication: Operator Access Token (`kvo_...`) OR Browser Session Cookie
    let auth: ControlPlaneAuthContext | null = null;
    const operatorTokenHeader = extractOperatorToken(c.req.raw.headers);

    if (operatorTokenHeader) {
      const found = store.findActiveOperatorToken(operatorTokenHeader.token);
      if (found) {
        auth = {
          user: found.user,
          authMethod: 'operator_token',
          csrfToken: null,
          allowedOrgIds: found.operatorToken.allowedOrgIds,
          operatorTokenId: found.operatorToken.id,
        };
      } else if (!isStatusEndpoint) {
        return c.json(
          {
            error: 'Invalid, expired, or revoked operator access token',
            detail: 'Invalid, expired, or revoked operator access token',
            code: 'INVALID_OPERATOR_TOKEN',
          },
          401,
        );
      }
    } else {
      const rawCookie = getCookie(c, SESSION_COOKIE_NAME);
      const session = rawCookie ? store.getSession(rawCookie) : null;
      if (session) {
        auth = {
          user: session.user,
          authMethod: 'session',
          csrfToken: session.csrfToken,
          allowedOrgIds: null,
          sessionId: session.id,
        };
      }
    }

    c.set('auth', auth);

    // Public auth endpoints (no session/CSRF required)
    if (
      isStatusEndpoint ||
      (method === 'POST' && (reqPath === '/api/v1/auth/setup' || reqPath === '/api/v1/auth/login'))
    ) {
      await next();
      return;
    }

    // Logout: if unauthenticated, allow clearing cookie cleanly; if authenticated via session, enforce CSRF below
    if (method === 'POST' && reqPath === '/api/v1/auth/logout' && !auth) {
      await next();
      return;
    }

    // 3. Require valid operator authentication on all other /api/v1/* routes
    if (!auth) {
      return c.json(
        {
          error: 'Authentication required',
          detail: 'Authentication required',
          code: 'UNAUTHORIZED',
        },
        401,
      );
    }

    // 4. CSRF protection on state-changing requests for browser cookie sessions ONLY
    // (Bearer/header `kvo_...` operator tokens are immune to CSRF and require no CSRF header!)
    if (auth.authMethod === 'session' && STATE_CHANGING_METHODS.has(method)) {
      const providedCsrf = c.req.header('x-keyveil-csrf')?.trim() ?? '';
      if (!auth.csrfToken || !providedCsrf || !constantTimeEquals(providedCsrf, auth.csrfToken)) {
        auditHuman(c, auth, {
          action: 'control_plane.csrf_rejected',
          resourceType: 'control_plane',
          statusCode: 403,
          decision: 'deny',
          reason: 'Missing or invalid X-Keyveil-CSRF header',
        });
        return c.json(
          {
            error: 'Invalid or missing CSRF token',
            detail: 'Invalid or missing CSRF token',
            code: 'CSRF_INVALID',
          },
          403,
        );
      }
    }

    await next();
  });

  // =========================================================================
  // Auth, Operator Tokens & Users
  // =========================================================================

  api.get('/auth/status', (c) => {
    const auth = c.get('auth');
    const body: AuthStatusResponse = {
      initialized: store.isInitialized(),
      authenticated: Boolean(auth),
      authMethod: auth?.authMethod ?? null,
      user: auth?.user ?? null,
      csrfToken: auth?.csrfToken ?? null,
      allowedOrgIds: auth?.allowedOrgIds ?? null,
    };
    return c.json(body);
  });

  api.post('/auth/setup', async (c) => {
    const body = await parseJsonBody<{
      email?: string;
      name?: string;
      password?: string;
      organizationName?: string;
    }>(c);
    const result = store.setupInitialAdmin({
      email: String(body.email ?? ''),
      name: String(body.name ?? ''),
      password: String(body.password ?? ''),
      organizationName:
        typeof body.organizationName === 'string' && body.organizationName.trim()
          ? body.organizationName.trim()
          : undefined,
    });

    setSessionCookie(c, result.sessionId);

    const auditEntry = store.appendAuditLog({
      actorType: 'human',
      actorId: result.user.id,
      actorLabel: result.user.email,
      action: 'auth.setup',
      resourceType: 'user',
      resourceId: result.user.id,
      method: 'POST',
      targetPath: c.req.path,
      statusCode: 201,
      decision: 'allow',
      reason: `Initial Keyveil admin, organization "${result.organization.name}", and default project initialized`,
      sourceIp: getSourceIp(c),
    });

    publishLive('organization.changed', {
      organizationId: result.organization.id,
      auditEntry,
    });
    publishLive('project.changed', {
      organizationId: result.organization.id,
      projectId: result.project.id,
      auditEntry,
    });

    return c.json(
      {
        user: result.user,
        csrfToken: result.csrfToken,
        organization: result.organization,
        project: result.project,
      },
      201,
    );
  });

  api.post('/auth/login', async (c) => {
    const body = await parseJsonBody<{ email?: string; password?: string }>(c);
    const email = String(body.email ?? '').trim().toLowerCase();
    const password = String(body.password ?? '');
    const sourceIp = getSourceIp(c);

    // IP + email sliding-window brute-force protection (10 attempts per 5 minutes)
    const rateKey = `${sourceIp ?? 'unknown'}|${email}`;
    const rateCheck = checkAndRecordLoginAttempt(rateKey);
    if (!rateCheck.allowed) {
      store.appendAuditLog({
        actorType: 'human',
        actorId: 'anonymous',
        actorLabel: email || 'unknown',
        action: 'auth.login_rate_limited',
        resourceType: 'session',
        method: 'POST',
        targetPath: c.req.path,
        statusCode: 429,
        decision: 'deny',
        reason: 'Login rate limit exceeded (max 10 attempts per 5 minutes)',
        sourceIp,
      });
      c.header('Retry-After', String(rateCheck.retryAfterSeconds));
      return c.json(
        {
          error: 'Too many login attempts; please try again later',
          detail: 'Too many login attempts; please try again later',
          code: 'RATE_LIMIT_EXCEEDED',
        },
        429,
      );
    }

    const user = await store.authenticateUserAsync(email, password);
    if (!user) {
      store.appendAuditLog({
        actorType: 'human',
        actorId: 'anonymous',
        actorLabel: email || 'unknown',
        action: 'auth.login_failed',
        resourceType: 'session',
        method: 'POST',
        targetPath: c.req.path,
        statusCode: 401,
        decision: 'deny',
        reason: 'Invalid email or password',
        sourceIp,
      });
      return c.json(
        {
          error: 'Invalid email or password',
          detail: 'Invalid email or password',
          code: 'INVALID_CREDENTIALS',
        },
        401,
      );
    }

    const session = store.createSession(user.id);
    setSessionCookie(c, session.sessionId);

    store.appendAuditLog({
      actorType: 'human',
      actorId: user.id,
      actorLabel: user.email,
      action: 'auth.login',
      resourceType: 'session',
      method: 'POST',
      targetPath: c.req.path,
      statusCode: 200,
      decision: 'allow',
      sourceIp,
    });

    return c.json({
      user: session.user,
      csrfToken: session.csrfToken,
    });
  });

  api.post('/auth/logout', (c) => {
    const auth = c.get('auth');
    if (auth?.authMethod === 'session' || !auth) {
      const rawCookie = getCookie(c, SESSION_COOKIE_NAME);
      if (rawCookie) {
        store.deleteSession(rawCookie);
      }
      clearSessionCookie(c);
    }
    if (auth) {
      auditHuman(c, auth, {
        action: 'auth.logout',
        resourceType: 'session',
        resourceId: auth.sessionId ?? auth.operatorTokenId ?? null,
      });
    }
    return c.json({ ok: true });
  });

  // Operator Access Tokens (`kvo_...`)
  api.get('/operator-tokens', (c) => {
    const auth = requireAuth(c);
    const operatorTokens =
      auth.user.role === 'admin' && auth.allowedOrgIds === null
        ? store.listOperatorTokens()
        : store.listOperatorTokens({ userId: auth.user.id });
    return c.json({ operatorTokens });
  });

  api.post('/operator-tokens', async (c) => {
    const auth = requireAuth(c);
    const body = await parseJsonBody<CreateOperatorTokenInput>(c);
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    if (!name) {
      throw new KeyveilError('Operator token name is required', 'INVALID_TOKEN_NAME', 400);
    }

    let requestedOrgIds: string[] | null = null;
    if (body.allowedOrgIds !== undefined && body.allowedOrgIds !== null) {
      if (!Array.isArray(body.allowedOrgIds)) {
        throw new KeyveilError(
          'allowedOrgIds must be an array of organization IDs or null',
          'INVALID_ORG_SCOPE',
          400,
        );
      }
      requestedOrgIds = Array.from(
        new Set(body.allowedOrgIds.map((id) => String(id).trim()).filter(Boolean)),
      );
    }

    // Prevent scope escalation: an org-scoped operator token can ONLY mint tokens within a subset of its own allowedOrgIds!
    if (auth.allowedOrgIds !== null) {
      if (
        requestedOrgIds === null ||
        requestedOrgIds.length === 0 ||
        !requestedOrgIds.every((orgId) => auth.allowedOrgIds!.includes(orgId))
      ) {
        auditHuman(c, auth, {
          action: 'control_plane.org_scope_denied',
          resourceType: 'operator_token',
          statusCode: 403,
          decision: 'deny',
          reason: 'Org-scoped operator token attempted to mint wider-scoped operator token',
        });
        throw new KeyveilError(
          'Org-scoped operator tokens may only mint tokens restricted to a subset of their own allowedOrgIds',
          'ORG_SCOPE_FORBIDDEN',
          403,
        );
      }
    }

    const created = store.createOperatorToken(auth.user.id, {
      name,
      allowedOrgIds: requestedOrgIds,
      expiresAt: body.expiresAt ?? null,
    });

    auditHuman(c, auth, {
      action: 'operator_token.create',
      resourceType: 'operator_token',
      resourceId: created.operatorToken.id,
      statusCode: 201,
      reason: `Created operator token "${created.operatorToken.name}" (${created.operatorToken.tokenPrefix}...)`,
    });

    return c.json(created, 201);
  });

  api.post('/operator-tokens/:id/revoke', (c) => {
    const auth = requireAuth(c);
    const id = c.req.param('id');
    const existing = store.getOperatorToken(id);
    if (!existing) {
      throw new KeyveilError(`Operator token "${id}" not found`, 'OPERATOR_TOKEN_NOT_FOUND', 404);
    }

    const isOwner = existing.userId === auth.user.id;
    const isUnrestrictedAdmin = auth.user.role === 'admin' && auth.allowedOrgIds === null;
    if (!isOwner && !isUnrestrictedAdmin) {
      auditHuman(c, auth, {
        action: 'control_plane.rbac_denied',
        resourceType: 'operator_token',
        resourceId: id,
        statusCode: 403,
        decision: 'deny',
        reason: 'Only the token owner or an unrestricted admin may revoke this operator token',
      });
      throw new KeyveilError(
        'Only the token owner or an unrestricted admin may revoke this operator token',
        'FORBIDDEN',
        403,
      );
    }

    const operatorToken = store.revokeOperatorToken(id);

    auditHuman(c, auth, {
      action: 'operator_token.revoke',
      resourceType: 'operator_token',
      resourceId: operatorToken.id,
      reason: `Revoked operator token "${operatorToken.name}" (${operatorToken.tokenPrefix}...)`,
    });

    return c.json({ operatorToken });
  });

  api.get('/users', (c) => {
    const auth = requireRoles(c, ['admin']);
    assertUnrestrictedOrgScope(
      c,
      auth,
      'Org-scoped operator tokens cannot manage global users',
      'user',
    );
    return c.json({ users: store.listUsers() });
  });

  api.post('/users', async (c) => {
    const auth = requireRoles(c, ['admin']);
    assertUnrestrictedOrgScope(
      c,
      auth,
      'Org-scoped operator tokens cannot manage global users',
      'user',
    );
    const body = await parseJsonBody<{
      email?: string;
      name?: string;
      password?: string;
      role?: UserRole;
    }>(c);

    const role = body.role;
    if (!role || !VALID_ROLES.has(role)) {
      throw new KeyveilError(
        'Invalid user role; must be one of admin, secret_writer, approver, auditor',
        'INVALID_ROLE',
        400,
      );
    }

    const user = store.createUser({
      email: String(body.email ?? ''),
      name: String(body.name ?? ''),
      password: String(body.password ?? ''),
      role,
    });

    auditHuman(c, auth, {
      action: 'user.create',
      resourceType: 'user',
      resourceId: user.id,
      statusCode: 201,
      reason: `Created ${user.role} user ${user.email}`,
    });

    return c.json({ user }, 201);
  });

  api.delete('/users/:id', (c) => {
    const auth = requireRoles(c, ['admin']);
    assertUnrestrictedOrgScope(
      c,
      auth,
      'Org-scoped operator tokens cannot manage global users',
      'user',
    );
    const id = c.req.param('id');
    const deleted = store.deleteUser(id);
    if (!deleted) {
      throw new KeyveilError(`User "${id}" not found`, 'USER_NOT_FOUND', 404);
    }

    auditHuman(c, auth, {
      action: 'user.delete',
      resourceType: 'user',
      resourceId: id,
    });

    return c.json({ ok: true });
  });

  // =========================================================================
  // Real-Time Live Events Stream (Server-Sent Events)
  // =========================================================================

  api.get('/events/stream', (c) => {
    const auth = requireAuth(c);
    if (!liveEvents.hasCapacity()) {
      return c.json(
        {
          error: 'Maximum active live event stream subscribers reached',
          detail: 'Maximum active live event stream subscribers reached; retry later',
          code: 'TOO_MANY_SUBSCRIBERS',
        },
        503,
      );
    }

    const encoder = new TextEncoder();
    const signal = c.req.raw.signal;
    let closed = false;
    let unsubscribe: (() => void) | null = null;
    let pingTimer: ReturnType<typeof setInterval> | null = null;
    let streamController: ReadableStreamDefaultController<Uint8Array> | null = null;

    const cleanup = () => {
      if (closed) return;
      closed = true;
      if (pingTimer !== null) {
        clearInterval(pingTimer);
        pingTimer = null;
      }
      if (unsubscribe) {
        const fn = unsubscribe;
        unsubscribe = null;
        fn();
      }
      signal.removeEventListener('abort', cleanup);
      if (streamController) {
        const ctrl = streamController;
        streamController = null;
        try {
          ctrl.close();
        } catch {
          // Stream controller already closed or errored
        }
      }
    };

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        streamController = controller;

        unsubscribe = liveEvents.subscribe({
          allowedOrgIds: auth.allowedOrgIds,
          onEvent: (event) => {
            if (closed || !streamController) return;
            try {
              streamController.enqueue(encoder.encode(formatSseFrame(event)));
            } catch {
              cleanup();
            }
          },
          onClose: cleanup,
        });

        // Immediately emit initial `connected` event frame so clients confirm liveness
        try {
          controller.enqueue(
            encoder.encode(
              formatSseFrame({
                type: 'connected',
                timestamp: new Date().toISOString(),
              }),
            ),
          );
        } catch {
          cleanup();
          return;
        }

        if (livePingIntervalMs > 0) {
          pingTimer = setInterval(() => {
            if (closed || !streamController) {
              cleanup();
              return;
            }
            try {
              streamController.enqueue(encoder.encode(SSE_PING_FRAME));
            } catch {
              cleanup();
            }
          }, livePingIntervalMs);
          if (typeof pingTimer.unref === 'function') {
            pingTimer.unref();
          }
        }

        if (signal.aborted) {
          cleanup();
        } else {
          signal.addEventListener('abort', cleanup, { once: true });
        }
      },
      cancel() {
        cleanup();
      },
    });

    return new Response(stream, {
      status: 200,
      headers: {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-transform',
        connection: 'keep-alive',
        'x-accel-buffering': 'no',
      },
    });
  });

  // =========================================================================
  // System, Key Re-wrapping, Overview, Providers
  // =========================================================================

  api.get('/system', (c) => {
    requireAuth(c);
    return c.json(store.getSystemState());
  });

  api.patch('/system', async (c) => {
    const auth = requireRoles(c, ['admin']);
    assertUnrestrictedOrgScope(
      c,
      auth,
      'Org-scoped operator tokens cannot modify global system settings',
      'system',
      'system_settings',
    );
    const before = store.getSystemState();
    const body = await parseJsonBody<{
      globalKillSwitch?: boolean;
      maxBodyBytes?: number;
      defaultRateLimitRpm?: number;
      strictWriteOnly?: boolean;
    }>(c);

    // Strict write-only invariant cannot be disabled via API
    if (body.strictWriteOnly === false) {
      throw new KeyveilError(
        'strictWriteOnly cannot be disabled; Keyveil enforces zero-plaintext write-only storage',
        'STRICT_WRITE_ONLY_IMMUTABLE',
        400,
      );
    }

    const updated = store.updateSystemState({
      ...(typeof body.globalKillSwitch === 'boolean'
        ? { globalKillSwitch: body.globalKillSwitch }
        : {}),
      ...(typeof body.maxBodyBytes === 'number' ? { maxBodyBytes: body.maxBodyBytes } : {}),
      ...(typeof body.defaultRateLimitRpm === 'number'
        ? { defaultRateLimitRpm: body.defaultRateLimitRpm }
        : {}),
    });

    const killSwitchChanged = before.globalKillSwitch !== updated.globalKillSwitch;
    const auditEntry = auditHuman(c, auth, {
      action: killSwitchChanged ? 'system.kill_switch' : 'system.update',
      resourceType: 'system',
      resourceId: 'system_settings',
      reason: killSwitchChanged
        ? `Global kill switch set to ${updated.globalKillSwitch ? 'ACTIVE' : 'OFF'}`
        : 'Updated system configuration',
    });

    if (killSwitchChanged) {
      webhookDispatcher.dispatchEvent('system.kill_switch', {
        globalKillSwitch: updated.globalKillSwitch,
        actorEmail: auth.user.email,
      });
    }

    publishLive('system.changed', {
      organizationId: null,
      projectId: null,
      auditEntry,
      summary: {
        globalKillSwitch: updated.globalKillSwitch,
      },
    });

    return c.json(updated);
  });

  api.post('/system/rewrap-keys', async (c) => {
    const auth = requireRoles(c, ['admin']);
    assertUnrestrictedOrgScope(
      c,
      auth,
      'Org-scoped operator tokens cannot re-wrap global encryption keys',
      'system',
      'master_key_ring',
    );
    const body = await parseJsonBody<{ targetKeyVersion?: string }>(c, { allowEmpty: true });
    const targetVersion =
      typeof body.targetKeyVersion === 'string' && body.targetKeyVersion.trim()
        ? body.targetKeyVersion.trim()
        : undefined;

    let result: { rewrappedCount: number; rewrappedWebhooks: number; targetKeyVersion: string };
    try {
      result = store.rewrapProjectDeks(targetVersion);
    } catch (err) {
      if (err instanceof KeyveilError) throw err;
      throw new KeyveilError(
        err instanceof Error ? err.message : 'Failed to re-wrap encryption keys',
        'KEY_REWRAP_FAILED',
        400,
      );
    }

    const auditEntry = auditHuman(c, auth, {
      action: 'system.rewrap_keys',
      resourceType: 'system',
      resourceId: 'master_key_ring',
      reason: `Re-wrapped ${result.rewrappedCount} project DEK(s) and ${result.rewrappedWebhooks} webhook secret(s) to key version ${result.targetKeyVersion}`,
    });

    publishLive('system.changed', {
      organizationId: null,
      projectId: null,
      auditEntry,
      summary: {
        globalKillSwitch: store.getSystemState().globalKillSwitch,
      },
    });

    return c.json({
      ok: true,
      rewrappedProjects: result.rewrappedCount,
      rewrappedCount: result.rewrappedCount,
      rewrappedWebhooks: result.rewrappedWebhooks,
      activeKeyVersion: result.targetKeyVersion,
      targetKeyVersion: result.targetKeyVersion,
    });
  });

  api.get('/overview', (c) => {
    const auth = requireAuth(c);
    const organizationId = resolveQueryOrgId(c, auth);
    const projectId = c.req.query('projectId')?.trim() || undefined;
    if (projectId) {
      assertProjectAllowed(c, auth, projectId);
    }
    return c.json(
      store.getDashboardOverview({
        organizationId,
        projectId,
        allowedOrgIds: auth.allowedOrgIds,
      }),
    );
  });

  api.get('/providers', (c) => {
    requireAuth(c);
    return c.json(PROVIDER_TEMPLATES);
  });

  // =========================================================================
  // Organizations
  // =========================================================================

  api.get('/organizations', (c) => {
    const auth = requireAuth(c);
    return c.json({ organizations: store.listOrganizations(auth.allowedOrgIds) });
  });

  api.post('/organizations', async (c) => {
    const auth = requireRoles(c, ['admin']);
    assertUnrestrictedOrgScope(
      c,
      auth,
      'Org-scoped operator tokens cannot create new organizations',
      'organization',
    );
    const body = await parseJsonBody<CreateOrganizationInput>(c);
    const organization = store.createOrganization({
      name: String(body.name ?? ''),
      slug: body.slug,
      description: body.description,
    });

    const auditEntry = auditHuman(c, auth, {
      action: 'organization.create',
      resourceType: 'organization',
      resourceId: organization.id,
      statusCode: 201,
      reason: `Created organization "${organization.name}" (${organization.slug})`,
    });

    publishLive('organization.changed', {
      organizationId: organization.id,
      auditEntry,
    });

    return c.json({ organization }, 201);
  });

  api.patch('/organizations/:id', async (c) => {
    const auth = requireRoles(c, ['admin']);
    const id = c.req.param('id');
    assertOrgAllowed(c, auth, id, 'organization', id);
    const body = await parseJsonBody<UpdateOrganizationInput>(c);
    const organization = store.updateOrganization(id, {
      ...(body.name !== undefined ? { name: String(body.name) } : {}),
      ...(body.description !== undefined ? { description: String(body.description) } : {}),
    });

    const auditEntry = auditHuman(c, auth, {
      action: 'organization.update',
      resourceType: 'organization',
      resourceId: organization.id,
    });

    publishLive('organization.changed', {
      organizationId: organization.id,
      auditEntry,
    });

    return c.json({ organization });
  });

  api.delete('/organizations/:id', (c) => {
    const auth = requireRoles(c, ['admin']);
    const id = c.req.param('id');
    assertUnrestrictedOrgScope(
      c,
      auth,
      'Org-scoped operator tokens cannot delete organizations',
      'organization',
      id,
    );
    store.deleteOrganization(id);

    const auditEntry = auditHuman(c, auth, {
      action: 'organization.delete',
      resourceType: 'organization',
      resourceId: id,
    });

    publishLive('organization.changed', {
      organizationId: id,
      auditEntry,
    });

    return c.json({ ok: true });
  });

  // =========================================================================
  // Projects
  // =========================================================================

  api.get('/projects', (c) => {
    const auth = requireAuth(c);
    const organizationId = resolveQueryOrgId(c, auth);
    return c.json({
      projects: store.listProjects({
        organizationId,
        allowedOrgIds: auth.allowedOrgIds,
      }),
    });
  });

  api.post('/projects', async (c) => {
    const auth = requireRoles(c, ['admin']);
    const body = await parseJsonBody<{
      organizationId?: string;
      name?: string;
      slug?: string;
      description?: string;
      environments?: string[];
    }>(c);

    let organizationId =
      typeof body.organizationId === 'string' && body.organizationId.trim()
        ? body.organizationId.trim()
        : undefined;

    if (auth.allowedOrgIds !== null) {
      if (organizationId) {
        assertOrgAllowed(c, auth, organizationId, 'organization', organizationId);
      } else if (auth.allowedOrgIds.length === 1) {
        organizationId = auth.allowedOrgIds[0];
      } else {
        throw new KeyveilError(
          'organizationId is required when creating a project with a multi-org scoped token',
          'ORG_SCOPE_FORBIDDEN',
          403,
        );
      }
    }

    const project = store.createProject({
      organizationId,
      name: String(body.name ?? ''),
      slug: body.slug,
      description: body.description,
      environments: Array.isArray(body.environments) ? body.environments : undefined,
    });

    const auditEntry = auditHuman(c, auth, {
      action: 'project.create',
      resourceType: 'project',
      resourceId: project.id,
      statusCode: 201,
    });

    publishLive('project.changed', {
      organizationId: project.organizationId,
      projectId: project.id,
      auditEntry,
    });

    return c.json({ project }, 201);
  });

  api.patch('/projects/:id', async (c) => {
    const auth = requireRoles(c, ['admin']);
    const id = c.req.param('id');
    assertProjectAllowed(c, auth, id);
    const body = await parseJsonBody<{
      name?: string;
      description?: string;
      environments?: string[];
    }>(c);

    const project = store.updateProject(id, {
      ...(body.name !== undefined ? { name: String(body.name) } : {}),
      ...(body.description !== undefined ? { description: String(body.description) } : {}),
      ...(Array.isArray(body.environments) ? { environments: body.environments } : {}),
    });

    if (!project) {
      throw new KeyveilError(`Project "${id}" not found`, 'PROJECT_NOT_FOUND', 404);
    }

    const auditEntry = auditHuman(c, auth, {
      action: 'project.update',
      resourceType: 'project',
      resourceId: project.id,
    });

    publishLive('project.changed', {
      organizationId: project.organizationId,
      projectId: project.id,
      auditEntry,
    });

    return c.json({ project });
  });

  api.delete('/projects/:id', (c) => {
    const auth = requireRoles(c, ['admin']);
    const id = c.req.param('id');
    assertProjectAllowed(c, auth, id);
    const orgId = store.getProjectOrganizationId(id);
    const deleted = store.deleteProject(id);
    if (!deleted) {
      throw new KeyveilError(`Project "${id}" not found`, 'PROJECT_NOT_FOUND', 404);
    }

    const auditEntry = auditHuman(c, auth, {
      action: 'project.delete',
      resourceType: 'project',
      resourceId: id,
    });

    publishLive('project.changed', {
      organizationId: orgId,
      projectId: id,
      auditEntry,
    });

    return c.json({ ok: true });
  });

  // =========================================================================
  // Secrets (Write-Only Vault — ZERO PLAINTEXT EVER RETURNED)
  // =========================================================================

  api.get('/secrets', (c) => {
    const auth = requireAuth(c);
    const organizationId = resolveQueryOrgId(c, auth);
    const projectId = c.req.query('projectId') || undefined;
    if (projectId) {
      assertProjectAllowed(c, auth, projectId);
    }
    const secrets = store.listSecrets({
      projectId,
      organizationId,
      allowedOrgIds: auth.allowedOrgIds,
      environment: c.req.query('environment') || undefined,
      folder: c.req.query('folder') || undefined,
      tag: c.req.query('tag') || undefined,
      q: c.req.query('q') || undefined,
    });
    return c.json({ secrets });
  });

  // Static subpaths registered BEFORE /:id
  api.post('/secrets/parse-env', async (c) => {
    requireRoles(c, ['admin', 'secret_writer']);
    const body = await parseJsonBody<{ content?: string }>(c);
    const content = typeof body.content === 'string' ? body.content : '';
    // Strip raw values so parse-env never echoes plaintext credentials back over HTTP
    const candidates = parseEnvContent(content).map(({ value: _redacted, ...safe }) => safe);
    return c.json({ candidates });
  });

  api.post('/secrets/import-env', async (c) => {
    const auth = requireRoles(c, ['admin', 'secret_writer']);
    const body = await parseJsonBody<{
      projectId?: string;
      environment?: string;
      folder?: string;
      createDefaultRoutes?: boolean;
      items?: EnvImportRequestItem[];
    }>(c);

    const projectId = String(body.projectId ?? '').trim();
    const environment = String(body.environment ?? '').trim();
    if (!projectId || !environment) {
      throw new KeyveilError('projectId and environment are required', 'INVALID_IMPORT_INPUT', 400);
    }
    assertProjectAllowed(c, auth, projectId);
    if (!Array.isArray(body.items) || body.items.length === 0) {
      throw new KeyveilError('At least one item is required for import', 'INVALID_IMPORT_INPUT', 400);
    }

    // Wrap the entire bulk import inside an atomic SQLite transaction (rolls back on any error)
    const { imported, routes, sanitizedItems } = runInTransaction(store.db, () => {
      const txImported: SecretMetadata[] = [];
      const txRoutes: ProxyRoute[] = [];
      const txSanitizedItems: SanitizedEnvItem[] = [];

      for (const item of body.items!) {
        if (!item || typeof item.value !== 'string' || !item.value) {
          throw new KeyveilError(
            `Missing secret value for envKey "${item?.envKey ?? 'unknown'}"`,
            'INVALID_IMPORT_ITEM',
            400,
          );
        }
        const authType: SecretAuthType = VALID_AUTH_TYPES.has(item.authType)
          ? item.authType
          : 'bearer';
        const payload = buildPayloadFromEnvItem({ ...item, authType });
        validateSecretPayload(payload);
        const tpl = item.provider ? getProviderTemplate(item.provider) : undefined;
        let allowedHosts = Array.isArray(item.allowedHosts)
          ? item.allowedHosts.map((h) => h.trim()).filter(Boolean)
          : [];
        if (allowedHosts.length === 0 && item.upstreamBaseUrl) {
          try {
            allowedHosts = [new URL(item.upstreamBaseUrl).hostname];
          } catch {
            // Fallback below
          }
        }
        if (allowedHosts.length === 0 && tpl && tpl.allowedHosts.length > 0) {
          allowedHosts = [...tpl.allowedHosts];
        }
        if (allowedHosts.length === 0) {
          allowedHosts = ['api.example.com'];
        }

        const created = store.createSecret(
          {
            projectId,
            environment,
            folder: body.folder,
            name: item.name?.trim() || item.envKey,
            alias: item.alias?.trim() || undefined,
            provider: item.provider?.trim() || 'custom',
            authType,
            payload,
            allowedHosts,
            createDefaultRoute: Boolean(body.createDefaultRoutes),
            upstreamBaseUrl: item.upstreamBaseUrl,
          },
          auth.user.id,
          publicBaseUrl,
        );

        txImported.push(created.secret);
        if (created.route) {
          txRoutes.push(created.route);
        }
        txSanitizedItems.push({
          envKey: item.envKey,
          alias: created.secret.alias,
          provider: created.secret.provider,
          routeSlug: created.route?.slug,
        });
      }

      return {
        imported: txImported,
        routes: txRoutes,
        sanitizedItems: txSanitizedItems,
      };
    });

    const sanitizedEnv = generateSanitizedEnv(sanitizedItems, publicBaseUrl);

    const orgId = store.getProjectOrganizationId(projectId);
    const auditEntry = auditHuman(c, auth, {
      action: 'secret.import_env',
      resourceType: 'secret',
      resourceId: projectId,
      statusCode: 201,
      reason: `Imported ${imported.length} secret(s) into ${environment}`,
    });

    publishLive('secret.changed', {
      organizationId: orgId,
      projectId,
      auditEntry,
    });
    if (routes.length > 0) {
      publishLive('route.changed', {
        organizationId: orgId,
        projectId,
        auditEntry,
      });
    }

    return c.json({ imported, routes, sanitizedEnv }, 201);
  });

  api.post('/secrets/parse-cookies', async (c) => {
    requireAuth(c);
    const body = await parseJsonBody<{ rawCookieHeader?: string }>(c);
    const cookies = parseRawCookies(
      typeof body.rawCookieHeader === 'string' ? body.rawCookieHeader : '',
    );
    return c.json({ cookies });
  });

  api.post('/secrets', async (c) => {
    const auth = requireRoles(c, ['admin', 'secret_writer']);
    const body = await parseJsonBody<CreateSecretInput>(c);
    if (!body.projectId || !body.environment || !body.authType || !body.payload) {
      throw new KeyveilError(
        'projectId, environment, authType, and payload are required',
        'INVALID_SECRET_INPUT',
        400,
      );
    }
    assertProjectAllowed(c, auth, body.projectId);
    validateSecretPayload(body.payload);

    const result = store.createSecret(body, auth.user.id, publicBaseUrl);

    const orgId = store.getProjectOrganizationId(result.secret.projectId);
    const auditEntry = auditHuman(c, auth, {
      action: 'secret.create',
      resourceType: 'secret',
      resourceId: result.secret.id,
      statusCode: 201,
      reason: `Created write-only secret "${result.secret.alias}" (${result.secret.authType})`,
    });

    publishLive('secret.changed', {
      organizationId: orgId,
      projectId: result.secret.projectId,
      auditEntry,
    });
    if (result.route) {
      publishLive('route.changed', {
        organizationId: orgId,
        projectId: result.secret.projectId,
        auditEntry,
      });
    }

    return c.json(result, 201);
  });

  api.get('/secrets/:id', (c) => {
    const auth = requireAuth(c);
    const id = c.req.param('id');
    assertSecretAllowed(c, auth, id);
    const result = store.getSecretWithVersions(id);
    if (!result) {
      throw new KeyveilError(`Secret "${id}" not found`, 'SECRET_NOT_FOUND', 404);
    }
    return c.json(result);
  });

  api.patch('/secrets/:id', async (c) => {
    const auth = requireRoles(c, ['admin', 'secret_writer']);
    const id = c.req.param('id');
    assertSecretAllowed(c, auth, id);
    const body = await parseJsonBody<UpdateSecretInput>(c);

    // Prevent secret_writer privilege escalation: only admins may alter destination/location bindings on existing secrets
    if (
      auth.user.role !== 'admin' &&
      (body.allowedHosts !== undefined || body.allowedLocations !== undefined)
    ) {
      auditHuman(c, auth, {
        action: 'control_plane.rbac_denied',
        resourceType: 'secret',
        resourceId: id,
        statusCode: 403,
        decision: 'deny',
        reason: 'Non-admin attempted to modify allowedHosts or allowedLocations on existing secret',
      });
      throw new KeyveilError(
        'Only admins may modify allowedHosts or allowedLocations on existing secrets',
        'ADMIN_REQUIRED',
        403,
      );
    }

    const secret = store.updateSecret(id, body);
    if (!secret) {
      throw new KeyveilError(`Secret "${id}" not found`, 'SECRET_NOT_FOUND', 404);
    }

    const auditEntry = auditHuman(c, auth, {
      action: 'secret.update',
      resourceType: 'secret',
      resourceId: secret.id,
    });

    publishLive('secret.changed', {
      organizationId: store.getProjectOrganizationId(secret.projectId),
      projectId: secret.projectId,
      auditEntry,
    });

    return c.json({ secret });
  });

  api.post('/secrets/:id/rotate', async (c) => {
    const auth = requireRoles(c, ['admin', 'secret_writer']);
    const id = c.req.param('id');
    assertSecretAllowed(c, auth, id);
    const body = await parseJsonBody<RotateSecretInput>(c);
    validateSecretPayload(body.payload);

    const secret = store.rotateSecret(id, body, auth.user.id);

    const auditEntry = auditHuman(c, auth, {
      action: 'secret.rotate',
      resourceType: 'secret',
      resourceId: secret.id,
      reason: `Rotated secret "${secret.alias}" to v${secret.currentVersion}`,
    });

    webhookDispatcher.dispatchEvent('secret.rotated', {
      secretId: secret.id,
      secretAlias: secret.alias,
      version: secret.currentVersion,
      actorEmail: auth.user.email,
    });

    publishLive('secret.changed', {
      organizationId: store.getProjectOrganizationId(secret.projectId),
      projectId: secret.projectId,
      auditEntry,
    });

    return c.json({ secret });
  });

  api.post('/secrets/:id/rollback', async (c) => {
    const auth = requireRoles(c, ['admin', 'secret_writer']);
    const id = c.req.param('id');
    assertSecretAllowed(c, auth, id);
    const body = await parseJsonBody<{ version?: number; note?: string }>(c);
    const version = Number(body.version);
    if (!Number.isInteger(version) || version < 1) {
      throw new KeyveilError('Valid target version integer is required', 'INVALID_VERSION', 400);
    }

    const secret = store.rollbackSecret(id, version, auth.user.id, body.note);

    const auditEntry = auditHuman(c, auth, {
      action: 'secret.rollback',
      resourceType: 'secret',
      resourceId: secret.id,
      reason: `Rolled back secret "${secret.alias}" to v${version} (created v${secret.currentVersion})`,
    });

    webhookDispatcher.dispatchEvent('secret.rotated', {
      secretId: secret.id,
      secretAlias: secret.alias,
      version: secret.currentVersion,
      rolledBackFrom: version,
      actorEmail: auth.user.email,
    });

    publishLive('secret.changed', {
      organizationId: store.getProjectOrganizationId(secret.projectId),
      projectId: secret.projectId,
      auditEntry,
    });

    return c.json({ secret });
  });

  api.delete('/secrets/:id', (c) => {
    const auth = requireRoles(c, ['admin']);
    const id = c.req.param('id');
    assertSecretAllowed(c, auth, id);
    const existing = store.getSecret(id);
    const orgId = store.getSecretOrganizationId(id);
    const deleted = store.deleteSecret(id);
    if (!deleted) {
      throw new KeyveilError(`Secret "${id}" not found`, 'SECRET_NOT_FOUND', 404);
    }

    const auditEntry = auditHuman(c, auth, {
      action: 'secret.delete',
      resourceType: 'secret',
      resourceId: id,
    });

    publishLive('secret.changed', {
      organizationId: orgId,
      projectId: existing?.projectId ?? null,
      auditEntry,
    });

    return c.json({ ok: true });
  });

  // =========================================================================
  // Proxy Routes & Policies
  // =========================================================================

  api.get('/routes', (c) => {
    const auth = requireAuth(c);
    const organizationId = resolveQueryOrgId(c, auth);
    const projectId = c.req.query('projectId') || undefined;
    const secretId = c.req.query('secretId') || undefined;
    if (projectId) assertProjectAllowed(c, auth, projectId);
    if (secretId) assertSecretAllowed(c, auth, secretId);

    const routes = store.listRoutes({
      projectId,
      organizationId,
      allowedOrgIds: auth.allowedOrgIds,
      environment: c.req.query('environment') || undefined,
      secretId,
    });
    return c.json({ routes });
  });

  api.post('/routes/parse-curl', async (c) => {
    requireAuth(c);
    const body = await parseJsonBody<{ command?: string }>(c);
    try {
      const parsed = parseCurlCommand(typeof body.command === 'string' ? body.command : '');
      return c.json({ parsed });
    } catch (err) {
      throw new KeyveilError(
        err instanceof Error ? err.message : 'Failed to parse cURL command',
        'INVALID_CURL',
        400,
      );
    }
  });

  api.post('/routes', async (c) => {
    const auth = requireRoles(c, ['admin', 'secret_writer']);
    const body = await parseJsonBody<CreateRouteInput & Record<string, unknown>>(c);
    if (
      !body.projectId ||
      !body.environment ||
      !body.slug ||
      !body.name ||
      !body.secretId ||
      !body.upstreamBaseUrl
    ) {
      throw new KeyveilError(
        'projectId, environment, slug, name, secretId, and upstreamBaseUrl are required',
        'INVALID_ROUTE_INPUT',
        400,
      );
    }
    assertProjectAllowed(c, auth, body.projectId);
    assertSecretAllowed(c, auth, body.secretId);

    // Strict boolean check prevents truthy-coercion bypasses like allowPrivateUpstream: 1 or "true"
    if (
      body.allowPrivateUpstream !== undefined &&
      typeof body.allowPrivateUpstream !== 'boolean'
    ) {
      throw new KeyveilError(
        'allowPrivateUpstream must be a boolean',
        'INVALID_ROUTE_INPUT',
        400,
      );
    }
    if (Boolean(body.allowPrivateUpstream) && auth.user.role !== 'admin') {
      auditHuman(c, auth, {
        action: 'control_plane.rbac_denied',
        resourceType: 'route',
        statusCode: 403,
        decision: 'deny',
        reason: 'Non-admin attempted to create route with allowPrivateUpstream enabled',
      });
      throw new KeyveilError(
        'Only admins may enable allowPrivateUpstream on a proxy route',
        'ADMIN_REQUIRED',
        403,
      );
    }

    const route = store.createRoute(body);

    const auditEntry = auditHuman(c, auth, {
      action: 'route.create',
      resourceType: 'route',
      resourceId: route.id,
      statusCode: 201,
      reason: `Created proxy route "/r/${route.slug}"`,
    });

    publishLive('route.changed', {
      organizationId: store.getProjectOrganizationId(route.projectId),
      projectId: route.projectId,
      auditEntry,
    });

    return c.json({ route }, 201);
  });

  api.patch('/routes/:id', async (c) => {
    const auth = requireRoles(c, ['admin', 'secret_writer']);
    const id = c.req.param('id');
    assertRouteAllowed(c, auth, id);
    const existing = store.getRoute(id);
    if (!existing) {
      throw new KeyveilError(`Route "${id}" not found`, 'ROUTE_NOT_FOUND', 404);
    }

    const body = await parseJsonBody<UpdateRouteInput & Record<string, unknown>>(c);

    // Strict boolean validation for allowPrivateUpstream
    if (
      body.allowPrivateUpstream !== undefined &&
      typeof body.allowPrivateUpstream !== 'boolean'
    ) {
      throw new KeyveilError(
        'allowPrivateUpstream must be a boolean',
        'INVALID_ROUTE_INPUT',
        400,
      );
    }

    if (auth.user.role !== 'admin') {
      if (existing.allowPrivateUpstream) {
        auditHuman(c, auth, {
          action: 'control_plane.rbac_denied',
          resourceType: 'route',
          resourceId: id,
          statusCode: 403,
          decision: 'deny',
          reason: 'Non-admin attempted to modify a private-upstream proxy route',
        });
        throw new KeyveilError(
          'Only admins may modify routes with allowPrivateUpstream enabled',
          'ADMIN_REQUIRED',
          403,
        );
      }

      const restrictedFieldsModified =
        body.upstreamBaseUrl !== undefined ||
        body.allowedHosts !== undefined ||
        body.allowedLocations !== undefined ||
        body.allowPrivateUpstream !== undefined ||
        body.requireApproval !== undefined ||
        body.approvalMethods !== undefined;

      if (restrictedFieldsModified) {
        auditHuman(c, auth, {
          action: 'control_plane.rbac_denied',
          resourceType: 'route',
          resourceId: id,
          statusCode: 403,
          decision: 'deny',
          reason:
            'Non-admin attempted to modify security-critical route policy fields (upstreamBaseUrl/allowedHosts/allowedLocations/allowPrivateUpstream/requireApproval/approvalMethods)',
        });
        throw new KeyveilError(
          'Only admins may modify upstreamBaseUrl, allowedHosts, allowedLocations, allowPrivateUpstream, requireApproval, or approvalMethods on existing routes',
          'ADMIN_REQUIRED',
          403,
        );
      }
    }

    const route = store.updateRoute(id, body);
    if (!route) {
      throw new KeyveilError(`Route "${id}" not found`, 'ROUTE_NOT_FOUND', 404);
    }

    const auditEntry = auditHuman(c, auth, {
      action: 'route.update',
      resourceType: 'route',
      resourceId: route.id,
    });

    publishLive('route.changed', {
      organizationId: store.getProjectOrganizationId(route.projectId),
      projectId: route.projectId,
      auditEntry,
    });

    return c.json({ route });
  });

  api.delete('/routes/:id', (c) => {
    const auth = requireRoles(c, ['admin']);
    const id = c.req.param('id');
    assertRouteAllowed(c, auth, id);
    const existing = store.getRoute(id);
    const orgId = store.getRouteOrganizationId(id);
    const deleted = store.deleteRoute(id);
    if (!deleted) {
      throw new KeyveilError(`Route "${id}" not found`, 'ROUTE_NOT_FOUND', 404);
    }

    const auditEntry = auditHuman(c, auth, {
      action: 'route.delete',
      resourceType: 'route',
      resourceId: id,
    });

    publishLive('route.changed', {
      organizationId: orgId,
      projectId: existing?.projectId ?? null,
      auditEntry,
    });

    return c.json({ ok: true });
  });

  // =========================================================================
  // Agents & Grants
  // =========================================================================

  api.get('/agents', (c) => {
    const auth = requireAuth(c);
    const organizationId = resolveQueryOrgId(c, auth);
    const projectId = c.req.query('projectId') || undefined;
    if (projectId) assertProjectAllowed(c, auth, projectId);
    return c.json({
      agents: store.listAgents({
        projectId,
        organizationId,
        allowedOrgIds: auth.allowedOrgIds,
      }),
    });
  });

  api.post('/agents', async (c) => {
    const auth = requireRoles(c, ['admin']);
    const body = await parseJsonBody<CreateAgentInput>(c);
    if (!body.projectId || !body.name) {
      throw new KeyveilError('projectId and name are required', 'INVALID_AGENT_INPUT', 400);
    }
    assertProjectAllowed(c, auth, body.projectId);

    const agent = store.createAgent(body);

    const auditEntry = auditHuman(c, auth, {
      action: 'agent.create',
      resourceType: 'agent',
      resourceId: agent.id,
      statusCode: 201,
      reason: `Created agent identity "${agent.name}"`,
    });

    publishLive('agent.changed', {
      organizationId: store.getProjectOrganizationId(agent.projectId),
      projectId: agent.projectId,
      auditEntry,
    });

    return c.json({ agent }, 201);
  });

  api.patch('/agents/:id', async (c) => {
    const auth = requireRoles(c, ['admin']);
    const id = c.req.param('id');
    assertAgentAllowed(c, auth, id);
    const before = store.getAgent(id);
    if (!before) {
      throw new KeyveilError(`Agent "${id}" not found`, 'AGENT_NOT_FOUND', 404);
    }
    const body = await parseJsonBody<UpdateAgentInput>(c);
    const agent = store.updateAgent(id, body);
    if (!agent) {
      throw new KeyveilError(`Agent "${id}" not found`, 'AGENT_NOT_FOUND', 404);
    }

    const killSwitchChanged = before.killSwitch !== agent.killSwitch;
    const auditEntry = auditHuman(c, auth, {
      action: killSwitchChanged ? 'agent.kill_switch' : 'agent.update',
      resourceType: 'agent',
      resourceId: agent.id,
      reason: killSwitchChanged
        ? `Agent "${agent.name}" kill switch set to ${agent.killSwitch ? 'ACTIVE' : 'OFF'}`
        : `Updated agent "${agent.name}"`,
    });

    publishLive('agent.changed', {
      organizationId: store.getProjectOrganizationId(agent.projectId),
      projectId: agent.projectId,
      auditEntry,
    });

    return c.json({ agent });
  });

  api.delete('/agents/:id', (c) => {
    const auth = requireRoles(c, ['admin']);
    const id = c.req.param('id');
    assertAgentAllowed(c, auth, id);
    const existing = store.getAgent(id);
    const orgId = store.getAgentOrganizationId(id);
    const deleted = store.deleteAgent(id);
    if (!deleted) {
      throw new KeyveilError(`Agent "${id}" not found`, 'AGENT_NOT_FOUND', 404);
    }

    const auditEntry = auditHuman(c, auth, {
      action: 'agent.delete',
      resourceType: 'agent',
      resourceId: id,
    });

    publishLive('agent.changed', {
      organizationId: orgId,
      projectId: existing?.projectId ?? null,
      auditEntry,
    });

    return c.json({ ok: true });
  });

  api.get('/grants', (c) => {
    const auth = requireAuth(c);
    const organizationId = resolveQueryOrgId(c, auth);
    const projectId = c.req.query('projectId') || undefined;
    const agentId = c.req.query('agentId') || undefined;
    const routeId = c.req.query('routeId') || undefined;
    const secretId = c.req.query('secretId') || undefined;
    if (projectId) assertProjectAllowed(c, auth, projectId);
    if (agentId) assertAgentAllowed(c, auth, agentId);
    if (routeId) assertRouteAllowed(c, auth, routeId);
    if (secretId) assertSecretAllowed(c, auth, secretId);

    const grants = store.listGrants({
      projectId,
      agentId,
      routeId,
      secretId,
      organizationId,
      allowedOrgIds: auth.allowedOrgIds,
    });
    return c.json({ grants });
  });

  api.post('/grants', async (c) => {
    const auth = requireRoles(c, ['admin']);
    const body = await parseJsonBody<CreateGrantInput>(c);
    if (!body.agentId || !body.secretId) {
      throw new KeyveilError('agentId and secretId are required', 'INVALID_GRANT_INPUT', 400);
    }
    assertAgentAllowed(c, auth, body.agentId);
    assertSecretAllowed(c, auth, body.secretId);
    if (body.routeId) {
      assertRouteAllowed(c, auth, body.routeId);
    }

    const created = store.createGrant(body, publicBaseUrl);

    const auditEntry = auditHuman(c, auth, {
      action: 'grant.create',
      resourceType: 'grant',
      resourceId: created.grant.id,
      statusCode: 201,
      reason: created.grant.isHoneyToken
        ? `Minted honey token grant (${created.grant.tokenPrefix}...)`
        : `Minted grant (${created.grant.tokenPrefix}...) for agent ${created.grant.agentId}`,
    });

    const grantSecret = store.getSecret(created.grant.secretId);
    publishLive('grant.changed', {
      organizationId:
        store.getSecretOrganizationId(created.grant.secretId) ??
        store.getAgentOrganizationId(created.grant.agentId),
      projectId: grantSecret?.projectId ?? null,
      auditEntry,
    });

    return c.json(created, 201);
  });

  api.post('/grants/:id/revoke', (c) => {
    const auth = requireRoles(c, ['admin']);
    const id = c.req.param('id');
    assertGrantAllowed(c, auth, id);
    const grant = store.revokeGrant(id);
    if (!grant) {
      throw new KeyveilError(`Grant "${id}" not found`, 'GRANT_NOT_FOUND', 404);
    }

    const auditEntry = auditHuman(c, auth, {
      action: 'grant.revoke',
      resourceType: 'grant',
      resourceId: grant.id,
      reason: `Revoked grant (${grant.tokenPrefix}...)`,
    });

    const grantSecret = store.getSecret(grant.secretId);
    publishLive('grant.changed', {
      organizationId:
        store.getSecretOrganizationId(grant.secretId) ??
        store.getAgentOrganizationId(grant.agentId),
      projectId: grantSecret?.projectId ?? null,
      auditEntry,
    });

    return c.json({ grant });
  });

  // =========================================================================
  // HITL Approvals
  // =========================================================================

  api.get('/approvals', (c) => {
    const auth = requireAuth(c);
    const organizationId = resolveQueryOrgId(c, auth);
    const rawStatus = c.req.query('status');
    const status =
      rawStatus && VALID_APPROVAL_STATUSES.has(rawStatus as ApprovalStatus)
        ? (rawStatus as ApprovalStatus)
        : undefined;
    let approvals = store.listApprovals(status);

    if (organizationId || auth.allowedOrgIds !== null) {
      approvals = approvals.filter((a) => {
        const orgId =
          store.getSecretOrganizationId(a.secretId) ?? store.getAgentOrganizationId(a.agentId);
        if (!orgId) return false;
        if (organizationId && orgId !== organizationId) return false;
        if (auth.allowedOrgIds !== null && !auth.allowedOrgIds.includes(orgId)) return false;
        return true;
      });
    }

    return c.json({ approvals });
  });

  api.post('/approvals/:id/approve', async (c) => {
    const auth = requireRoles(c, ['admin', 'approver']);
    const id = c.req.param('id');
    assertApprovalAllowed(c, auth, id);
    const body = await parseJsonBody<{ grantDurationMinutes?: number; note?: string }>(c, {
      allowEmpty: true,
    });

    const approval = store.approveRequest(
      id,
      auth.user.email,
      body.grantDurationMinutes ?? null,
      body.note ?? null,
    );
    if (!approval) {
      throw new KeyveilError(`Approval "${id}" not found`, 'APPROVAL_NOT_FOUND', 404);
    }

    const auditEntry = auditHuman(c, auth, {
      action: 'approval.approve',
      resourceType: 'approval',
      resourceId: approval.id,
      reason: approval.grantDurationMinutes
        ? `Approved for ${approval.grantDurationMinutes} minutes`
        : 'Approved (one-time execution)',
    });

    webhookDispatcher.dispatchEvent('approval.decided', {
      approvalId: approval.id,
      status: approval.status,
      decidedBy: auth.user.email,
      agentId: approval.agentId,
      agentName: approval.agentName,
      method: approval.method,
      targetUrl: approval.targetUrl,
      grantDurationMinutes: approval.grantDurationMinutes,
    });

    const approvalSecret = store.getSecret(approval.secretId);
    publishLive('approval.changed', {
      organizationId:
        store.getSecretOrganizationId(approval.secretId) ??
        store.getAgentOrganizationId(approval.agentId),
      projectId: approvalSecret?.projectId ?? null,
      auditEntry,
    });

    return c.json({ approval });
  });

  api.post('/approvals/:id/deny', async (c) => {
    const auth = requireRoles(c, ['admin', 'approver']);
    const id = c.req.param('id');
    assertApprovalAllowed(c, auth, id);
    const body = await parseJsonBody<{ note?: string }>(c, { allowEmpty: true });

    const approval = store.denyRequest(id, auth.user.email, body.note ?? null);
    if (!approval) {
      throw new KeyveilError(`Approval "${id}" not found`, 'APPROVAL_NOT_FOUND', 404);
    }

    const auditEntry = auditHuman(c, auth, {
      action: 'approval.deny',
      resourceType: 'approval',
      resourceId: approval.id,
      reason: body.note ?? 'Denied by approver',
    });

    webhookDispatcher.dispatchEvent('approval.decided', {
      approvalId: approval.id,
      status: approval.status,
      decidedBy: auth.user.email,
      agentId: approval.agentId,
      agentName: approval.agentName,
      method: approval.method,
      targetUrl: approval.targetUrl,
    });

    const approvalSecret = store.getSecret(approval.secretId);
    publishLive('approval.changed', {
      organizationId:
        store.getSecretOrganizationId(approval.secretId) ??
        store.getAgentOrganizationId(approval.agentId),
      projectId: approvalSecret?.projectId ?? null,
      auditEntry,
    });

    return c.json({ approval });
  });

  // =========================================================================
  // Audit Logs & Webhooks
  // =========================================================================

  api.get('/audit', (c) => {
    requireAuth(c);
    const limitRaw = c.req.query('limit');
    const offsetRaw = c.req.query('offset');
    const decisionRaw = c.req.query('decision');
    const actorTypeRaw = c.req.query('actorType');

    const limit = limitRaw ? Number.parseInt(limitRaw, 10) : undefined;
    const offset = offsetRaw ? Number.parseInt(offsetRaw, 10) : undefined;

    const result = store.queryAuditLogs({
      limit: limit !== undefined && Number.isFinite(limit) ? limit : undefined,
      offset: offset !== undefined && Number.isFinite(offset) ? offset : undefined,
      decision:
        decisionRaw && VALID_AUDIT_DECISIONS.has(decisionRaw as AuditDecision)
          ? (decisionRaw as AuditDecision)
          : undefined,
      actorType:
        actorTypeRaw && VALID_ACTOR_TYPES.has(actorTypeRaw as 'human' | 'agent' | 'system')
          ? (actorTypeRaw as 'human' | 'agent' | 'system')
          : undefined,
      actorId: c.req.query('actorId') || undefined,
      resourceType: c.req.query('resourceType') || undefined,
      q: c.req.query('q') || undefined,
    });

    return c.json(result);
  });

  api.get('/audit/verify', (c) => {
    requireAuth(c);
    return c.json(store.verifyAuditChain());
  });

  api.get('/audit/export', (c) => {
    requireAuth(c);
    const formatRaw = (c.req.query('format') ?? 'jsonl').toLowerCase();
    if (formatRaw !== 'jsonl' && formatRaw !== 'csv') {
      throw new KeyveilError('format must be "jsonl" or "csv"', 'INVALID_FORMAT', 400);
    }

    const exported = store.exportAuditLogs(formatRaw);
    const contentType =
      formatRaw === 'csv'
        ? 'text/csv; charset=utf-8'
        : 'application/x-ndjson; charset=utf-8';

    return new Response(exported, {
      status: 200,
      headers: {
        'content-type': contentType,
        'content-disposition': `attachment; filename="keyveil-audit.${formatRaw}"`,
        'cache-control': 'no-store',
      },
    });
  });

  api.get('/webhooks', (c) => {
    const auth = requireRoles(c, ['admin', 'auditor']);
    assertUnrestrictedOrgScope(
      c,
      auth,
      'Org-scoped operator tokens cannot access global webhook configurations',
      'webhook',
    );
    return c.json({ webhooks: store.listWebhooks() });
  });

  api.post('/webhooks', async (c) => {
    const auth = requireRoles(c, ['admin']);
    assertUnrestrictedOrgScope(
      c,
      auth,
      'Org-scoped operator tokens cannot manage global webhooks',
      'webhook',
    );
    const body = await parseJsonBody<CreateWebhookInput>(c);
    if (!body.name || !body.url || !Array.isArray(body.events)) {
      throw new KeyveilError(
        'name, url, and events array are required',
        'INVALID_WEBHOOK_INPUT',
        400,
      );
    }

    const created = store.createWebhook(body);

    auditHuman(c, auth, {
      action: 'webhook.create',
      resourceType: 'webhook',
      resourceId: created.webhook.id,
      statusCode: 201,
    });

    return c.json(created, 201);
  });

  api.patch('/webhooks/:id', async (c) => {
    const auth = requireRoles(c, ['admin']);
    assertUnrestrictedOrgScope(
      c,
      auth,
      'Org-scoped operator tokens cannot manage global webhooks',
      'webhook',
    );
    const id = c.req.param('id');
    const body = await parseJsonBody<Partial<CreateWebhookInput>>(c);
    const webhook = store.updateWebhook(id, body);
    if (!webhook) {
      throw new KeyveilError(`Webhook "${id}" not found`, 'WEBHOOK_NOT_FOUND', 404);
    }

    auditHuman(c, auth, {
      action: 'webhook.update',
      resourceType: 'webhook',
      resourceId: webhook.id,
    });

    return c.json({ webhook });
  });

  api.delete('/webhooks/:id', (c) => {
    const auth = requireRoles(c, ['admin']);
    assertUnrestrictedOrgScope(
      c,
      auth,
      'Org-scoped operator tokens cannot manage global webhooks',
      'webhook',
    );
    const id = c.req.param('id');
    const deleted = store.deleteWebhook(id);
    if (!deleted) {
      throw new KeyveilError(`Webhook "${id}" not found`, 'WEBHOOK_NOT_FOUND', 404);
    }

    auditHuman(c, auth, {
      action: 'webhook.delete',
      resourceType: 'webhook',
      resourceId: id,
    });

    return c.json({ ok: true });
  });

  api.post('/webhooks/:id/test', async (c) => {
    const auth = requireRoles(c, ['admin']);
    assertUnrestrictedOrgScope(
      c,
      auth,
      'Org-scoped operator tokens cannot test global webhooks',
      'webhook',
    );
    const id = c.req.param('id');
    const result = await webhookDispatcher.testWebhook(id);
    if (!result) {
      throw new KeyveilError(`Webhook "${id}" not found`, 'WEBHOOK_NOT_FOUND', 404);
    }

    auditHuman(c, auth, {
      action: 'webhook.test',
      resourceType: 'webhook',
      resourceId: id,
      decision: result.ok ? 'allow' : 'error',
      reason: result.error ?? `HTTP ${result.statusCode}`,
    });

    return c.json(result);
  });

  // =========================================================================
  // Migration Planner
  // =========================================================================

  api.get('/migrations', (c) => {
    const auth = requireAuth(c);
    const organizationId = resolveQueryOrgId(c, auth);
    const projectId = c.req.query('projectId') || undefined;
    if (projectId) assertProjectAllowed(c, auth, projectId);
    return c.json({
      apps: store.listMigrationApps({
        projectId,
        organizationId,
        allowedOrgIds: auth.allowedOrgIds,
      }),
    });
  });

  api.post('/migrations', async (c) => {
    const auth = requireRoles(c, ['admin', 'secret_writer']);
    const body = await parseJsonBody<CreateMigrationAppInput>(c);
    if (!body.projectId || !body.name) {
      throw new KeyveilError('projectId and name are required', 'INVALID_MIGRATION_INPUT', 400);
    }
    assertProjectAllowed(c, auth, body.projectId);

    const appItem = store.createMigrationApp(body);

    auditHuman(c, auth, {
      action: 'migration.create',
      resourceType: 'migration_app',
      resourceId: appItem.id,
      statusCode: 201,
    });

    return c.json({ app: appItem }, 201);
  });

  api.patch('/migrations/:id', async (c) => {
    const auth = requireRoles(c, ['admin', 'secret_writer']);
    const id = c.req.param('id');
    assertMigrationAppAllowed(c, auth, id);
    const body = await parseJsonBody<Partial<Omit<CreateMigrationAppInput, 'projectId'>>>(c);
    const appItem = store.updateMigrationApp(id, body);
    if (!appItem) {
      throw new KeyveilError(`Migration app "${id}" not found`, 'MIGRATION_NOT_FOUND', 404);
    }

    auditHuman(c, auth, {
      action: 'migration.update',
      resourceType: 'migration_app',
      resourceId: appItem.id,
    });

    return c.json({ app: appItem });
  });

  api.delete('/migrations/:id', (c) => {
    const auth = requireRoles(c, ['admin']);
    const id = c.req.param('id');
    assertMigrationAppAllowed(c, auth, id);
    const deleted = store.deleteMigrationApp(id);
    if (!deleted) {
      throw new KeyveilError(`Migration app "${id}" not found`, 'MIGRATION_NOT_FOUND', 404);
    }

    auditHuman(c, auth, {
      action: 'migration.delete',
      resourceType: 'migration_app',
      resourceId: id,
    });

    return c.json({ ok: true });
  });

  return api;
}
