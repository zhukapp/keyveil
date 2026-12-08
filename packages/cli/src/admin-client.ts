import type {
  AgentGrant,
  AgentIdentity,
  ApprovalRequest,
  AuthStatusResponse,
  CreateAgentInput,
  CreateGrantInput,
  CreateGrantResponse,
  CreateOrganizationInput,
  CreateSecretInput,
  Organization,
  Project,
  ProxyRoute,
  RotateSecretInput,
  SecretAuthType,
  SecretMetadata,
  SecretVersionSummary,
  SystemState,
} from '@keyveil/shared';
import { assertOperatorToken, normalizeServerUrl } from './config.js';

export class KeyveilAdminError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly detail: string;

  constructor(status: number, detail: string, code?: string) {
    super(detail);
    this.name = 'KeyveilAdminError';
    this.status = status;
    this.code = code;
    this.detail = detail;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface KeyveilAdminClientOptions {
  serverUrl: string;
  operatorToken: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

export interface ImportEnvPushItem {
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

export interface ImportEnvPushResponse {
  imported: SecretMetadata[];
  routes: ProxyRoute[];
  sanitizedEnv: string;
}

export class KeyveilAdminClient {
  readonly serverUrl: string;
  private readonly operatorToken: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;

  constructor(options: KeyveilAdminClientOptions) {
    this.serverUrl = normalizeServerUrl(options.serverUrl);
    this.operatorToken = assertOperatorToken(options.operatorToken);
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.timeoutMs = options.timeoutMs ?? 15_000;
  }

  private async request<T>(
    method: string,
    pathname: string,
    options: {
      query?: Record<string, string | undefined>;
      body?: unknown;
    } = {},
  ): Promise<T> {
    const url = new URL(`${this.serverUrl}${pathname}`);
    if (options.query) {
      for (const [key, value] of Object.entries(options.query)) {
        if (value !== undefined && value !== '') {
          url.searchParams.set(key, value);
        }
      }
    }

    const headers = new Headers({
      Authorization: `Bearer ${this.operatorToken}`,
      Accept: 'application/json',
    });

    let serializedBody: string | undefined;
    if (options.body !== undefined) {
      headers.set('Content-Type', 'application/json');
      serializedBody = JSON.stringify(options.body);
    }

    const controller = new AbortController();
    const timer =
      this.timeoutMs > 0
        ? setTimeout(() => {
            controller.abort(
              new Error(`Keyveil Control Plane request timed out after ${this.timeoutMs}ms`),
            );
          }, this.timeoutMs)
        : null;
    if (timer && typeof timer.unref === 'function') {
      timer.unref();
    }

    let response: Response;
    try {
      response = await this.fetchImpl(url.toString(), {
        method,
        headers,
        body: serializedBody,
        signal: controller.signal,
      });
    } finally {
      if (timer) clearTimeout(timer);
    }

    const rawText = await response.text();
    let parsed: Record<string, unknown> | null = null;
    if (rawText.trim()) {
      try {
        const json = JSON.parse(rawText);
        if (json && typeof json === 'object') {
          parsed = json as Record<string, unknown>;
        }
      } catch {
        // Non-JSON response body
      }
    }

    if (!response.ok) {
      const detail =
        (typeof parsed?.detail === 'string' && parsed.detail) ||
        (typeof parsed?.error === 'string' && parsed.error) ||
        (typeof parsed?.message === 'string' && parsed.message) ||
        rawText.trim() ||
        `HTTP ${response.status} ${response.statusText}`;
      const code =
        typeof parsed?.code === 'string' ? parsed.code : undefined;
      throw new KeyveilAdminError(response.status, detail, code);
    }

    return (parsed ?? {}) as T;
  }

  authStatus(): Promise<AuthStatusResponse> {
    return this.request<AuthStatusResponse>('GET', '/api/v1/auth/status');
  }

  async listOrganizations(): Promise<Organization[]> {
    const res = await this.request<{ organizations: Organization[] }>(
      'GET',
      '/api/v1/organizations',
    );
    return res.organizations ?? [];
  }

  async createOrganization(input: CreateOrganizationInput): Promise<Organization> {
    const res = await this.request<{ organization: Organization }>(
      'POST',
      '/api/v1/organizations',
      { body: input },
    );
    return res.organization;
  }

  async resolveOrganizationId(idOrSlug: string): Promise<string> {
    const ref = idOrSlug.trim();
    const orgs = await this.listOrganizations();
    const exact = orgs.find(
      (o) => o.id === ref || o.slug.toLowerCase() === ref.toLowerCase(),
    );
    if (!exact) {
      throw new KeyveilAdminError(
        404,
        `Organization "${ref}" not found. Run \`keyveil orgs ls\` to list available organizations.`,
        'ORG_NOT_FOUND',
      );
    }
    return exact.id;
  }

  async listProjects(organizationId?: string): Promise<Project[]> {
    const res = await this.request<{ projects: Project[] }>(
      'GET',
      '/api/v1/projects',
      { query: { organizationId } },
    );
    return res.projects ?? [];
  }

  async createProject(input: {
    organizationId?: string;
    name: string;
    slug?: string;
    description?: string;
    environments?: string[];
  }): Promise<Project> {
    const res = await this.request<{ project: Project }>(
      'POST',
      '/api/v1/projects',
      { body: input },
    );
    return res.project;
  }

  async listSecrets(filter: {
    projectId?: string;
    environment?: string;
    folder?: string;
    tag?: string;
    q?: string;
  }): Promise<SecretMetadata[]> {
    const res = await this.request<{ secrets: SecretMetadata[] }>(
      'GET',
      '/api/v1/secrets',
      { query: filter },
    );
    return res.secrets ?? [];
  }

  async getSecret(
    secretId: string,
  ): Promise<{ secret: SecretMetadata; versions: SecretVersionSummary[] }> {
    return this.request<{ secret: SecretMetadata; versions: SecretVersionSummary[] }>(
      'GET',
      `/api/v1/secrets/${encodeURIComponent(secretId)}`,
    );
  }

  async createSecret(
    input: CreateSecretInput,
  ): Promise<{ secret: SecretMetadata; route?: ProxyRoute }> {
    return this.request<{ secret: SecretMetadata; route?: ProxyRoute }>(
      'POST',
      '/api/v1/secrets',
      { body: input },
    );
  }

  async rotateSecret(
    secretId: string,
    input: RotateSecretInput,
  ): Promise<SecretMetadata> {
    const res = await this.request<{ secret: SecretMetadata }>(
      'POST',
      `/api/v1/secrets/${encodeURIComponent(secretId)}/rotate`,
      { body: input },
    );
    return res.secret;
  }

  async importEnvSecrets(input: {
    projectId: string;
    environment: string;
    folder?: string;
    createDefaultRoutes?: boolean;
    items: ImportEnvPushItem[];
  }): Promise<ImportEnvPushResponse> {
    return this.request<ImportEnvPushResponse>(
      'POST',
      '/api/v1/secrets/import-env',
      { body: input },
    );
  }

  async listRoutes(filter: {
    projectId?: string;
    environment?: string;
  } = {}): Promise<ProxyRoute[]> {
    const res = await this.request<{ routes: ProxyRoute[] }>(
      'GET',
      '/api/v1/routes',
      { query: filter },
    );
    return res.routes ?? [];
  }

  async listAgents(projectId?: string): Promise<AgentIdentity[]> {
    const res = await this.request<{ agents: AgentIdentity[] }>(
      'GET',
      '/api/v1/agents',
      { query: { projectId } },
    );
    return res.agents ?? [];
  }

  async createAgent(input: CreateAgentInput): Promise<AgentIdentity> {
    const res = await this.request<{ agent: AgentIdentity }>(
      'POST',
      '/api/v1/agents',
      { body: input },
    );
    return res.agent;
  }

  async listGrants(filter: {
    agentId?: string;
    routeId?: string;
    secretId?: string;
  } = {}): Promise<AgentGrant[]> {
    const res = await this.request<{ grants: AgentGrant[] }>(
      'GET',
      '/api/v1/grants',
      { query: filter },
    );
    return res.grants ?? [];
  }

  async createGrant(input: CreateGrantInput): Promise<CreateGrantResponse> {
    return this.request<CreateGrantResponse>('POST', '/api/v1/grants', {
      body: input,
    });
  }

  async revokeGrant(grantId: string): Promise<AgentGrant> {
    const res = await this.request<{ grant: AgentGrant }>(
      'POST',
      `/api/v1/grants/${encodeURIComponent(grantId)}/revoke`,
    );
    return res.grant;
  }

  async listApprovals(status?: string): Promise<ApprovalRequest[]> {
    const res = await this.request<{ approvals: ApprovalRequest[] }>(
      'GET',
      '/api/v1/approvals',
      { query: { status } },
    );
    return res.approvals ?? [];
  }

  async approveRequest(
    approvalId: string,
    input: { grantDurationMinutes?: number; note?: string } = {},
  ): Promise<ApprovalRequest> {
    const res = await this.request<{ approval: ApprovalRequest }>(
      'POST',
      `/api/v1/approvals/${encodeURIComponent(approvalId)}/approve`,
      { body: input },
    );
    return res.approval;
  }

  async denyRequest(
    approvalId: string,
    input: { note?: string } = {},
  ): Promise<ApprovalRequest> {
    const res = await this.request<{ approval: ApprovalRequest }>(
      'POST',
      `/api/v1/approvals/${encodeURIComponent(approvalId)}/deny`,
      { body: input },
    );
    return res.approval;
  }

  getSystemState(): Promise<SystemState> {
    return this.request<SystemState>('GET', '/api/v1/system');
  }

  updateSystemState(input: {
    globalKillSwitch?: boolean;
    maxBodyBytes?: number;
    defaultRateLimitRpm?: number;
  }): Promise<SystemState> {
    return this.request<SystemState>('PATCH', '/api/v1/system', {
      body: input,
    });
  }
}
