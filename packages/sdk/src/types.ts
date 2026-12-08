import type { AllowedLocations } from '@keyveil/shared';

export interface KeyveilClientOptions {
  /** Base URL of the Keyveil server, e.g. http://localhost:4040 */
  baseUrl: string;
  /** Agent data-plane proxy token (kvp_...) */
  token: string;
  /** Default request timeout in milliseconds (default: 30000; set 0 to disable) */
  defaultTimeoutMs?: number;
  /** Custom fetch implementation for testing or alternative runtimes */
  fetchImpl?: typeof fetch;
}

export interface KeyveilWhoamiResponse {
  agentId?: string;
  agentName: string;
  grantId?: string;
  routeId?: string | null;
  routeSlug: string | null;
  secretId?: string;
  secretName?: string;
  secretAlias: string;
  allowedHosts: string[];
  allowedMethods: string[];
  allowedPathGlobs: string[];
  allowedLocations?: AllowedLocations;
  maxUses: number | null;
  useCount: number;
  expiresAt: string | null;
  requireApproval: boolean;
  rateLimitRpm?: number | null;
}

export type KeyveilHeadersInit = NonNullable<RequestInit['headers']>;
export type KeyveilBodyInit = RequestInit['body'];

export interface KeyveilRequestInit extends Omit<RequestInit, 'headers' | 'body'> {
  headers?: KeyveilHeadersInit;
  body?: KeyveilBodyInit;
  /** Convenience JSON payload; auto-serialized and sets Content-Type: application/json if unset */
  json?: unknown;
  /** Optional query parameters appended to the target URL or route path */
  query?: Record<string, string | number | boolean | null | undefined>;
  /** Human-readable justification sent as X-Keyveil-Justification (for audit & HITL approvals) */
  justification?: string;
  /** Per-request timeout override in milliseconds */
  timeoutMs?: number;
}

export interface DropInSdkConfig {
  baseURL: string;
  apiKey: string;
}

export interface ChildEnvRouteMapping {
  /** Provider template id (e.g. 'openai', 'anthropic', 'github', 'stripe', 'resend', 'gemini', 'custom') */
  provider?: string;
  /** Keyveil reverse proxy route slug (defaults to provider template routeSlug) */
  routeSlug?: string;
  /** Override token for this route (defaults to client's token) */
  token?: string;
  /** Custom env variable name for the kvp_ token */
  tokenEnvKey?: string;
  /** Custom env variable name for the proxy base URL */
  baseUrlEnvKey?: string;
  /** Optional path suffix appended after /r/<routeSlug> (e.g. '/v1') */
  pathSuffix?: string;
}

export type ChildEnvMappingsInput =
  | ChildEnvRouteMapping
  | ChildEnvRouteMapping[]
  | Record<string, string | ChildEnvRouteMapping>;

export interface BuildChildEnvOptions {
  /**
   * Optional base environment (e.g. process.env) to merge into.
   * KEYVEIL_MASTER_KEY and any env vars matching common secret names or known
   * credential/master-key formats are stripped automatically before injecting
   * safe proxy URLs and `kvp_...` tokens.
   */
  baseEnv?: Record<string, string | undefined>;
  /** Additional env var names to strip from baseEnv so raw secrets cannot leak */
  stripKeys?: string[];
  /**
   * Optional opt-in list of non-secret env var names from baseEnv to keep even if
   * their name loosely matches a secret pattern. KEYVEIL_MASTER_KEY is ALWAYS
   * stripped and can never be preserved.
   */
  preserveEnvKeys?: string[];
  /** Include KEYVEIL_URL and KEYVEIL_TOKEN in the output map (default: true) */
  includeKeyveilVars?: boolean;
}
