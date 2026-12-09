import type {
  AgentGrant,
  AgentIdentity,
  ApprovalRequest,
  ApprovalStatus,
  AuditChainVerification,
  AuditDecision,
  AuditLogEntry,
  AuthStatusResponse,
  CreateAgentInput,
  CreateGrantInput,
  CreateGrantResponse,
  CreateMigrationAppInput,
  CreateOperatorTokenInput,
  CreateOperatorTokenResponse,
  CreateOrganizationInput,
  CreateRouteInput,
  CreateSecretInput,
  CreateWebhookInput,
  CurlParseResult,
  DashboardOverview,
  EnvImportCandidate,
  MigrationApp,
  OperatorToken,
  Organization,
  Project,
  ProviderTemplate,
  ProxyRoute,
  RotateSecretInput,
  SecretAuthType,
  SecretMetadata,
  SecretVersionSummary,
  SystemState,
  UpdateAgentInput,
  UpdateOrganizationInput,
  UpdateRouteInput,
  UpdateSecretInput,
  UserRole,
  UserSummary,
  WebhookConfig,
} from '@keyveil/shared';
import { desktop, isTauriDesktop } from './desktop';

export type { AuthStatusResponse };

let activeDesktopServerUrl: string | null = null;

export function setActiveServerBaseUrl(url: string | null): void {
  activeDesktopServerUrl = url ? url.replace(/\/+$/, '') : null;
}

export function getActiveServerBaseUrl(): string {
  if (isTauriDesktop() && activeDesktopServerUrl) {
    return activeDesktopServerUrl;
  }
  if (typeof window !== 'undefined' && window.location?.origin) {
    return window.location.origin.replace(/\/+$/, '');
  }
  return 'http://127.0.0.1:4040';
}

export interface HealthResponse {
  ok: boolean;
  version: string;
  initialized: boolean;
  globalKillSwitch: boolean;
}

export interface AuthSessionResponse {
  user: UserSummary;
  csrfToken: string;
  organization?: Organization;
  project?: Project;
}

export interface EnvImportItemPayload {
  envKey: string;
  name: string;
  alias?: string;
  provider: string;
  authType: SecretAuthType;
  value: string;
  allowedHosts: string[];
  upstreamBaseUrl?: string;
  headerName?: string;
}

export interface EnvImportResponse {
  imported: SecretMetadata[];
  routes: ProxyRoute[];
  sanitizedEnv: string;
}

export interface WebhookTestResult {
  ok: boolean;
  statusCode: number | null;
  error?: string;
}

export interface RewrapKeysResult {
  ok?: boolean;
  rewrappedCount?: number;
  rewrappedProjects?: number;
  rewrappedWebhooks?: number;
  targetKeyVersion?: string;
  activeKeyVersion?: string;
}

export class ApiError extends Error {
  status: number;
  code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

type UnauthorizedHandler = () => void;

class KeyveilApiClient {
  private csrfToken: string | null = null;
  private onUnauthorized: UnauthorizedHandler | null = null;

  setCsrfToken(token: string | null): void {
    this.csrfToken = token;
  }

  getCsrfToken(): string | null {
    return this.csrfToken;
  }

  setUnauthorizedHandler(handler: UnauthorizedHandler | null): void {
    this.onUnauthorized = handler;
  }

  private buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
    const search = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null && v !== '') {
        search.set(k, String(v));
      }
    }
    const qs = search.toString();
    return qs ? `?${qs}` : '';
  }

  private async request<T>(
    path: string,
    options: {
      method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
      body?: unknown;
      skipUnauthorizedHook?: boolean;
      responseType?: 'json' | 'text';
    } = {},
  ): Promise<T> {
    const method = options.method ?? 'GET';

    // Desktop Mode: transparent Rust IPC bridge (attaches Keychain kvo_... token with zero CORS)
    if (isTauriDesktop()) {
      let res;
      try {
        res = await desktop.keyveilRequest({
          method,
          path,
          body: options.body !== undefined ? JSON.stringify(options.body) : null,
          contentType: options.body !== undefined ? 'application/json' : null,
        });
      } catch (err) {
        const msg =
          typeof err === 'string'
            ? err
            : err instanceof Error
              ? err.message
              : 'Unable to reach Keyveil server via Desktop bridge';
        throw new ApiError(msg, 0, 'DESKTOP_IPC_ERROR');
      }

      if (res.status === 401 && !options.skipUnauthorizedHook) {
        this.csrfToken = null;
        this.onUnauthorized?.();
      }

      if (!res.ok) {
        let msg = `Request failed (${res.status})`;
        let code: string | undefined;
        try {
          const text = res.bodyText?.trim() ?? '';
          if (text && (res.contentType.includes('json') || text.startsWith('{'))) {
            const payload = JSON.parse(text) as Record<string, unknown>;
            msg =
              (typeof payload.detail === 'string' && payload.detail) ||
              (typeof payload.error === 'string' && payload.error) ||
              (typeof payload.message === 'string' && payload.message) ||
              (typeof payload.title === 'string' && payload.title) ||
              msg;
            if (typeof payload.code === 'string') {
              code = payload.code;
            }
          } else if (text) {
            msg = text.slice(0, 280);
          }
        } catch {
          if (res.bodyText?.trim()) {
            msg = res.bodyText.trim().slice(0, 280);
          }
        }
        throw new ApiError(msg, res.status, code);
      }

      if (options.responseType === 'text') {
        return res.bodyText as unknown as T;
      }

      if (res.status === 204 || !res.bodyText?.trim()) {
        return undefined as T;
      }

      return JSON.parse(res.bodyText) as T;
    }

    // Browser Mode: HttpOnly cookie session + CSRF header
    const headers: Record<string, string> = {
      Accept: options.responseType === 'text' ? 'text/plain, text/csv, */*' : 'application/json',
    };

    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    if (method !== 'GET' && this.csrfToken) {
      headers['X-Keyveil-CSRF'] = this.csrfToken;
    }

    let res: Response;
    try {
      res = await fetch(path, {
        method,
        credentials: 'include',
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      });
    } catch (err) {
      throw new ApiError(
        err instanceof Error ? `Network error: ${err.message}` : 'Unable to reach Keyveil server',
        0,
        'NETWORK_ERROR',
      );
    }

    if (res.status === 401 && !options.skipUnauthorizedHook) {
      this.csrfToken = null;
      this.onUnauthorized?.();
    }

    if (!res.ok) {
      let msg = `Request failed (${res.status})`;
      let code: string | undefined;
      try {
        const contentType = res.headers.get('content-type') ?? '';
        if (contentType.includes('json')) {
          const payload = (await res.json()) as Record<string, unknown>;
          msg =
            (typeof payload.detail === 'string' && payload.detail) ||
            (typeof payload.error === 'string' && payload.error) ||
            (typeof payload.message === 'string' && payload.message) ||
            (typeof payload.title === 'string' && payload.title) ||
            msg;
          if (typeof payload.code === 'string') {
            code = payload.code;
          }
        } else {
          const txt = await res.text();
          if (txt.trim()) msg = txt.trim().slice(0, 280);
        }
      } catch {
        // Keep fallback status message
      }
      throw new ApiError(msg, res.status, code);
    }

    if (options.responseType === 'text') {
      return (await res.text()) as unknown as T;
    }

    if (res.status === 204) {
      return undefined as T;
    }

    return (await res.json()) as T;
  }

  // Health & Auth
  health = (): Promise<HealthResponse> =>
    this.request<HealthResponse>('/health', { skipUnauthorizedHook: true });

  auth = {
    status: async (): Promise<AuthStatusResponse> => {
      const data = await this.request<AuthStatusResponse>('/api/v1/auth/status', {
        skipUnauthorizedHook: true,
      });
      this.setCsrfToken(data.csrfToken ?? null);
      return data;
    },
    setup: async (input: {
      email: string;
      name: string;
      password: string;
      organizationName?: string;
    }): Promise<AuthSessionResponse> => {
      const data = await this.request<AuthSessionResponse>('/api/v1/auth/setup', {
        method: 'POST',
        body: input,
        skipUnauthorizedHook: true,
      });
      if (data.csrfToken) this.setCsrfToken(data.csrfToken);
      return data;
    },
    login: async (input: { email: string; password: string }): Promise<AuthSessionResponse> => {
      const data = await this.request<AuthSessionResponse>('/api/v1/auth/login', {
        method: 'POST',
        body: input,
        skipUnauthorizedHook: true,
      });
      if (data.csrfToken) this.setCsrfToken(data.csrfToken);
      return data;
    },
    logout: async (): Promise<{ ok: boolean }> => {
      const data = await this.request<{ ok: boolean }>('/api/v1/auth/logout', {
        method: 'POST',
        skipUnauthorizedHook: true,
      });
      this.setCsrfToken(null);
      return data;
    },
  };

  // Users (RBAC)
  users = {
    list: async (): Promise<UserSummary[]> => {
      const res = await this.request<{ users: UserSummary[] } | UserSummary[]>('/api/v1/users');
      return Array.isArray(res) ? res : res.users;
    },
    create: async (input: {
      email: string;
      name: string;
      password: string;
      role: UserRole;
    }): Promise<UserSummary> => {
      const res = await this.request<{ user: UserSummary } | UserSummary>('/api/v1/users', {
        method: 'POST',
        body: input,
      });
      return 'user' in res ? res.user : res;
    },
    remove: (id: string): Promise<{ ok: boolean }> =>
      this.request<{ ok: boolean }>(`/api/v1/users/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
  };

  // System & Overview
  system = {
    get: async (): Promise<SystemState> => {
      const res = await this.request<SystemState | { system: SystemState }>('/api/v1/system');
      return 'system' in res ? res.system : res;
    },
    update: async (input: {
      globalKillSwitch?: boolean;
      maxBodyBytes?: number;
      defaultRateLimitRpm?: number;
    }): Promise<SystemState> => {
      const res = await this.request<SystemState | { system: SystemState }>('/api/v1/system', {
        method: 'PATCH',
        body: input,
      });
      return 'system' in res ? res.system : res;
    },
    rewrapKeys: (targetKeyVersion?: string): Promise<RewrapKeysResult> =>
      this.request<RewrapKeysResult>('/api/v1/system/rewrap-keys', {
        method: 'POST',
        body: targetKeyVersion ? { targetKeyVersion } : {},
      }),
  };

  overview = {
    get: (
      filter?: string | { organizationId?: string; projectId?: string },
    ): Promise<DashboardOverview> => {
      const params =
        typeof filter === 'string'
          ? { organizationId: filter }
          : (filter ?? {});
      const qs = this.buildQuery(params);
      return this.request<DashboardOverview>(`/api/v1/overview${qs}`);
    },
  };

  providers = {
    list: async (): Promise<ProviderTemplate[]> => {
      const res = await this.request<ProviderTemplate[] | { providers: ProviderTemplate[] }>(
        '/api/v1/providers',
      );
      return Array.isArray(res) ? res : res.providers;
    },
  };

  // Organizations
  organizations = {
    list: async (): Promise<Organization[]> => {
      const res = await this.request<{ organizations: Organization[] }>('/api/v1/organizations');
      return res.organizations;
    },
    create: async (input: CreateOrganizationInput): Promise<Organization> => {
      const res = await this.request<{ organization: Organization }>('/api/v1/organizations', {
        method: 'POST',
        body: input,
      });
      return res.organization;
    },
    update: async (id: string, input: UpdateOrganizationInput): Promise<Organization> => {
      const res = await this.request<{ organization: Organization }>(
        `/api/v1/organizations/${encodeURIComponent(id)}`,
        {
          method: 'PATCH',
          body: input,
        },
      );
      return res.organization;
    },
    delete: (id: string): Promise<{ ok: boolean }> =>
      this.request<{ ok: boolean }>(`/api/v1/organizations/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
  };

  // Operator Access Tokens (kvo_... for native macOS App & Admin CLI)
  operatorTokens = {
    list: async (): Promise<OperatorToken[]> => {
      const res = await this.request<{ operatorTokens: OperatorToken[] }>('/api/v1/operator-tokens');
      return res.operatorTokens;
    },
    create: (input: CreateOperatorTokenInput): Promise<CreateOperatorTokenResponse> =>
      this.request<CreateOperatorTokenResponse>('/api/v1/operator-tokens', {
        method: 'POST',
        body: input,
      }),
    revoke: async (id: string): Promise<OperatorToken> => {
      const res = await this.request<{ operatorToken: OperatorToken }>(
        `/api/v1/operator-tokens/${encodeURIComponent(id)}/revoke`,
        {
          method: 'POST',
        },
      );
      return res.operatorToken;
    },
  };

  // Projects
  projects = {
    list: async (organizationId?: string): Promise<Project[]> => {
      const qs = this.buildQuery({ organizationId });
      const res = await this.request<{ projects: Project[] }>(`/api/v1/projects${qs}`);
      return res.projects;
    },
    create: async (input: {
      organizationId?: string;
      name: string;
      slug?: string;
      description?: string;
      environments?: string[];
    }): Promise<Project> => {
      const res = await this.request<{ project: Project }>('/api/v1/projects', {
        method: 'POST',
        body: input,
      });
      return res.project;
    },
    update: async (
      id: string,
      input: { name?: string; description?: string; environments?: string[] },
    ): Promise<Project> => {
      const res = await this.request<{ project: Project }>(
        `/api/v1/projects/${encodeURIComponent(id)}`,
        {
          method: 'PATCH',
          body: input,
        },
      );
      return res.project;
    },
    remove: (id: string): Promise<{ ok: boolean }> =>
      this.request<{ ok: boolean }>(`/api/v1/projects/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
  };

  // Secrets (Write-Only Vault)
  secrets = {
    list: async (filter?: {
      projectId?: string;
      environment?: string;
      folder?: string;
      tag?: string;
      q?: string;
    }): Promise<SecretMetadata[]> => {
      const qs = this.buildQuery(filter ?? {});
      const res = await this.request<{ secrets: SecretMetadata[] }>(`/api/v1/secrets${qs}`);
      return res.secrets;
    },
    get: (id: string): Promise<{ secret: SecretMetadata; versions: SecretVersionSummary[] }> =>
      this.request<{ secret: SecretMetadata; versions: SecretVersionSummary[] }>(
        `/api/v1/secrets/${encodeURIComponent(id)}`,
      ),
    create: (
      input: CreateSecretInput,
    ): Promise<{ secret: SecretMetadata; route?: ProxyRoute }> =>
      this.request<{ secret: SecretMetadata; route?: ProxyRoute }>('/api/v1/secrets', {
        method: 'POST',
        body: input,
      }),
    update: async (id: string, input: UpdateSecretInput): Promise<SecretMetadata> => {
      const res = await this.request<{ secret: SecretMetadata }>(
        `/api/v1/secrets/${encodeURIComponent(id)}`,
        {
          method: 'PATCH',
          body: input,
        },
      );
      return res.secret;
    },
    rotate: async (id: string, input: RotateSecretInput): Promise<SecretMetadata> => {
      const res = await this.request<{ secret: SecretMetadata }>(
        `/api/v1/secrets/${encodeURIComponent(id)}/rotate`,
        {
          method: 'POST',
          body: input,
        },
      );
      return res.secret;
    },
    rollback: async (
      id: string,
      input: { version: number; note?: string },
    ): Promise<SecretMetadata> => {
      const res = await this.request<{ secret: SecretMetadata }>(
        `/api/v1/secrets/${encodeURIComponent(id)}/rollback`,
        {
          method: 'POST',
          body: input,
        },
      );
      return res.secret;
    },
    remove: (id: string): Promise<{ ok: boolean }> =>
      this.request<{ ok: boolean }>(`/api/v1/secrets/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    parseEnv: async (content: string): Promise<EnvImportCandidate[]> => {
      const res = await this.request<{ candidates: EnvImportCandidate[] }>(
        '/api/v1/secrets/parse-env',
        {
          method: 'POST',
          body: { content },
        },
      );
      return res.candidates;
    },
    importEnv: (input: {
      projectId: string;
      environment: string;
      folder?: string;
      createDefaultRoutes?: boolean;
      items: EnvImportItemPayload[];
    }): Promise<EnvImportResponse> =>
      this.request<EnvImportResponse>('/api/v1/secrets/import-env', {
        method: 'POST',
        body: input,
      }),
    parseCookies: async (
      rawCookieHeader: string,
    ): Promise<Array<{ name: string; value: string }>> => {
      const res = await this.request<{ cookies: Array<{ name: string; value: string }> }>(
        '/api/v1/secrets/parse-cookies',
        {
          method: 'POST',
          body: { rawCookieHeader },
        },
      );
      return res.cookies;
    },
  };

  // Routes & Policies
  routes = {
    list: async (filter?: { projectId?: string; environment?: string }): Promise<ProxyRoute[]> => {
      const qs = this.buildQuery(filter ?? {});
      const res = await this.request<{ routes: ProxyRoute[] }>(`/api/v1/routes${qs}`);
      return res.routes;
    },
    create: async (input: CreateRouteInput): Promise<ProxyRoute> => {
      const res = await this.request<{ route: ProxyRoute }>('/api/v1/routes', {
        method: 'POST',
        body: input,
      });
      return res.route;
    },
    update: async (id: string, input: UpdateRouteInput): Promise<ProxyRoute> => {
      const res = await this.request<{ route: ProxyRoute }>(
        `/api/v1/routes/${encodeURIComponent(id)}`,
        {
          method: 'PATCH',
          body: input,
        },
      );
      return res.route;
    },
    remove: (id: string): Promise<{ ok: boolean }> =>
      this.request<{ ok: boolean }>(`/api/v1/routes/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    parseCurl: async (command: string): Promise<CurlParseResult> => {
      const res = await this.request<{ parsed: CurlParseResult }>('/api/v1/routes/parse-curl', {
        method: 'POST',
        body: { command },
      });
      return res.parsed;
    },
  };

  // Agents & Grants
  agents = {
    list: async (projectId?: string): Promise<AgentIdentity[]> => {
      const qs = this.buildQuery({ projectId });
      const res = await this.request<{ agents: AgentIdentity[] }>(`/api/v1/agents${qs}`);
      return res.agents;
    },
    create: async (input: CreateAgentInput): Promise<AgentIdentity> => {
      const res = await this.request<{ agent: AgentIdentity }>('/api/v1/agents', {
        method: 'POST',
        body: input,
      });
      return res.agent;
    },
    update: async (id: string, input: UpdateAgentInput): Promise<AgentIdentity> => {
      const res = await this.request<{ agent: AgentIdentity }>(
        `/api/v1/agents/${encodeURIComponent(id)}`,
        {
          method: 'PATCH',
          body: input,
        },
      );
      return res.agent;
    },
    remove: (id: string): Promise<{ ok: boolean }> =>
      this.request<{ ok: boolean }>(`/api/v1/agents/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
  };

  grants = {
    list: async (filter?: {
      projectId?: string;
      agentId?: string;
      routeId?: string;
      secretId?: string;
    }): Promise<AgentGrant[]> => {
      const qs = this.buildQuery(filter ?? {});
      const res = await this.request<{ grants: AgentGrant[] }>(`/api/v1/grants${qs}`);
      return res.grants;
    },
    create: (input: CreateGrantInput): Promise<CreateGrantResponse> =>
      this.request<CreateGrantResponse>('/api/v1/grants', {
        method: 'POST',
        body: input,
      }),
    revoke: async (id: string): Promise<AgentGrant> => {
      const res = await this.request<{ grant: AgentGrant }>(
        `/api/v1/grants/${encodeURIComponent(id)}/revoke`,
        {
          method: 'POST',
        },
      );
      return res.grant;
    },
  };

  // HITL Approvals
  approvals = {
    list: async (status?: ApprovalStatus | ''): Promise<ApprovalRequest[]> => {
      const qs = this.buildQuery({ status });
      const res = await this.request<{ approvals: ApprovalRequest[] }>(`/api/v1/approvals${qs}`);
      return res.approvals;
    },
    approve: async (
      id: string,
      input?: { grantDurationMinutes?: number; note?: string },
    ): Promise<ApprovalRequest> => {
      const res = await this.request<{ approval: ApprovalRequest }>(
        `/api/v1/approvals/${encodeURIComponent(id)}/approve`,
        {
          method: 'POST',
          body: input ?? {},
        },
      );
      return res.approval;
    },
    deny: async (id: string, input?: { note?: string }): Promise<ApprovalRequest> => {
      const res = await this.request<{ approval: ApprovalRequest }>(
        `/api/v1/approvals/${encodeURIComponent(id)}/deny`,
        {
          method: 'POST',
          body: input ?? {},
        },
      );
      return res.approval;
    },
  };

  // Audit & Webhooks
  audit = {
    list: (filter?: {
      limit?: number;
      offset?: number;
      decision?: AuditDecision | '';
      actorType?: 'human' | 'agent' | 'system' | '';
      q?: string;
    }): Promise<{ entries: AuditLogEntry[]; total: number }> => {
      const qs = this.buildQuery(filter ?? {});
      return this.request<{ entries: AuditLogEntry[]; total: number }>(`/api/v1/audit${qs}`);
    },
    verify: (): Promise<AuditChainVerification> =>
      this.request<AuditChainVerification>('/api/v1/audit/verify'),
    export: (format: 'jsonl' | 'csv'): Promise<string> =>
      this.request<string>(`/api/v1/audit/export?format=${format}`, {
        responseType: 'text',
      }),
    exportText: (format: 'jsonl' | 'csv'): Promise<string> =>
      this.request<string>(`/api/v1/audit/export?format=${format}`, {
        responseType: 'text',
      }),
  };

  webhooks = {
    list: async (): Promise<WebhookConfig[]> => {
      const res = await this.request<{ webhooks: WebhookConfig[] }>('/api/v1/webhooks');
      return res.webhooks;
    },
    create: (
      input: CreateWebhookInput,
    ): Promise<{ webhook: WebhookConfig; signingSecret: string }> =>
      this.request<{ webhook: WebhookConfig; signingSecret: string }>('/api/v1/webhooks', {
        method: 'POST',
        body: input,
      }),
    update: async (id: string, input: Partial<CreateWebhookInput>): Promise<WebhookConfig> => {
      const res = await this.request<{ webhook: WebhookConfig }>(
        `/api/v1/webhooks/${encodeURIComponent(id)}`,
        {
          method: 'PATCH',
          body: input,
        },
      );
      return res.webhook;
    },
    remove: (id: string): Promise<{ ok: boolean }> =>
      this.request<{ ok: boolean }>(`/api/v1/webhooks/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    test: (id: string): Promise<WebhookTestResult> =>
      this.request<WebhookTestResult>(`/api/v1/webhooks/${encodeURIComponent(id)}/test`, {
        method: 'POST',
      }),
  };

  // Migration Planner
  migrations = {
    list: async (projectId?: string): Promise<MigrationApp[]> => {
      const qs = this.buildQuery({ projectId });
      const res = await this.request<{ apps: MigrationApp[] }>(`/api/v1/migrations${qs}`);
      return res.apps;
    },
    create: async (input: CreateMigrationAppInput): Promise<MigrationApp> => {
      const res = await this.request<{ app: MigrationApp }>('/api/v1/migrations', {
        method: 'POST',
        body: input,
      });
      return res.app;
    },
    update: async (id: string, input: Partial<CreateMigrationAppInput>): Promise<MigrationApp> => {
      const res = await this.request<{ app: MigrationApp }>(
        `/api/v1/migrations/${encodeURIComponent(id)}`,
        {
          method: 'PATCH',
          body: input,
        },
      );
      return res.app;
    },
    remove: (id: string): Promise<{ ok: boolean }> =>
      this.request<{ ok: boolean }>(`/api/v1/migrations/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
  };
}

export const api = new KeyveilApiClient();
