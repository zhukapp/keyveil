import {
  KEYVEIL_HEADERS,
  PROVIDER_TEMPLATES,
  getProviderTemplate,
} from '@keyveil/shared';
import { KeyveilProxyError } from './errors.js';
import {
  KeyveilResponse,
  isProxyErrorResponse,
  parseProxyError,
} from './response.js';
import type {
  BuildChildEnvOptions,
  ChildEnvMappingsInput,
  ChildEnvRouteMapping,
  DropInSdkConfig,
  KeyveilClientOptions,
  KeyveilRequestInit,
  KeyveilWhoamiResponse,
} from './types.js';

const DEFAULT_TIMEOUT_MS = 30_000;

const PROVIDER_DEFAULT_PATH_SUFFIX: Record<string, string> = {
  openai: '/v1',
  openrouter: '/api/v1',
  cloudflare: '/client/v4',
};

const SENSITIVE_ENV_KEY_RE =
  /(?:_API_KEY|_SECRET|_TOKEN|_TOKENS|_PASSWORD|_PASSWD|_MASTER_KEY|_PRIVATE_KEY|_ACCESS_KEY|_PAT|_CREDENTIALS|^DATABASE_URL$|_DATABASE_URL$)/i;

const MASTER_KEY_RING_ENTRY_RE = /^v[a-zA-Z0-9._-]+:[0-9a-fA-F]{64}$/;

const EXTRA_SENSITIVE_VALUE_PREFIXES = [
  'AKIA',
  'ASIA',
  'SG.',
  'hf_',
  'gsk_',
  'r8_',
  'xai-',
  'whsec_',
  'glpat-',
  'npm_',
  'pypi-',
  'dop_v1_',
];

function looksLikeMasterKeyRing(value: string): boolean {
  const parts = value
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0) return false;
  return parts.some((part) => MASTER_KEY_RING_ENTRY_RE.test(part));
}

function looksLikeRawSecretValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  if (trimmed.startsWith('kvp_') || /\{\{vault:[a-zA-Z0-9._-]+\}\}/.test(trimmed)) {
    return false;
  }
  if (looksLikeMasterKeyRing(trimmed)) {
    return true;
  }
  for (const tpl of PROVIDER_TEMPLATES) {
    if (tpl.id === 'custom') continue;
    for (const prefix of tpl.keyPrefixes) {
      if (!prefix) continue;
      if (trimmed.startsWith(prefix)) {
        if (prefix.length <= 3 && trimmed.length < 16) continue;
        return true;
      }
    }
  }
  for (const prefix of EXTRA_SENSITIVE_VALUE_PREFIXES) {
    if (trimmed.startsWith(prefix) && trimmed.length >= 16) {
      return true;
    }
  }
  return false;
}

function shouldStripInheritedEnvVar(
  key: string,
  value: string,
  explicitStripKeys: Set<string>,
  preserveKeys: Set<string>,
): boolean {
  // KEYVEIL_MASTER_KEY is unconditionally stripped and can NEVER be preserved.
  if (key.toUpperCase() === 'KEYVEIL_MASTER_KEY') {
    return true;
  }
  if (explicitStripKeys.has(key)) {
    return true;
  }
  if (preserveKeys.has(key)) {
    return false;
  }
  if (SENSITIVE_ENV_KEY_RE.test(key)) {
    return true;
  }
  if (looksLikeRawSecretValue(value)) {
    return true;
  }
  return false;
}

function normalizeBaseUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('KeyveilClient requires a non-empty baseUrl');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid Keyveil baseUrl: "${raw}"`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Keyveil baseUrl must use http:// or https:// (got "${parsed.protocol}")`);
  }
  return trimmed.replace(/\/+$/, '');
}

function appendQueryParams(
  urlStr: string,
  query?: Record<string, string | number | boolean | null | undefined>,
): string {
  if (!query) return urlStr;
  const entries = Object.entries(query).filter(([, v]) => v !== undefined && v !== null);
  if (entries.length === 0) return urlStr;

  const parsed = new URL(urlStr);
  for (const [k, v] of entries) {
    parsed.searchParams.append(k, String(v));
  }
  return parsed.toString();
}

function joinRouteUrl(routeBaseUrl: string, path: string): string {
  if (!path || path === '/') {
    return routeBaseUrl;
  }
  if (path.startsWith('?')) {
    return `${routeBaseUrl}${path}`;
  }
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return `${routeBaseUrl}${normalizedPath}`;
}

function isSingleMappingObject(
  input: ChildEnvMappingsInput,
): input is ChildEnvRouteMapping {
  if (Array.isArray(input) || typeof input !== 'object' || input === null) {
    return false;
  }
  const keys = Object.keys(input);
  if (keys.length === 0) return false;
  const mappingKeys = new Set([
    'provider',
    'routeSlug',
    'token',
    'tokenEnvKey',
    'baseUrlEnvKey',
    'pathSuffix',
  ]);
  return keys.every((k) => mappingKeys.has(k));
}

function normalizeChildEnvMappings(input: ChildEnvMappingsInput): ChildEnvRouteMapping[] {
  if (Array.isArray(input)) {
    return input;
  }
  if (isSingleMappingObject(input)) {
    return [input];
  }
  const list: ChildEnvRouteMapping[] = [];
  for (const [key, value] of Object.entries(input)) {
    if (typeof value === 'string') {
      const tpl = getProviderTemplate(key.toLowerCase());
      if (tpl) {
        list.push({ provider: tpl.id, routeSlug: value });
      } else {
        list.push({ tokenEnvKey: key, routeSlug: value });
      }
    } else if (value && typeof value === 'object') {
      const tpl = value.provider
        ? getProviderTemplate(value.provider.toLowerCase())
        : getProviderTemplate(key.toLowerCase());
      list.push({
        ...value,
        ...(tpl && !value.provider ? { provider: tpl.id } : {}),
        ...(!tpl && !value.tokenEnvKey ? { tokenEnvKey: key } : {}),
      });
    }
  }
  return list;
}

export class ScopedRouteClient {
  readonly routeSlug: string;
  readonly baseUrl: string;
  private readonly client: KeyveilClient;

  constructor(client: KeyveilClient, routeSlug: string) {
    const cleanSlug = routeSlug.trim().replace(/^\/+|\/+$/g, '');
    if (!cleanSlug) {
      throw new Error('Route slug must be a non-empty string');
    }
    this.client = client;
    this.routeSlug = cleanSlug;
    this.baseUrl = `${client.baseUrl}/r/${encodeURIComponent(cleanSlug)}`;
  }

  async fetch(path: string, init: KeyveilRequestInit = {}): Promise<KeyveilResponse> {
    const target = appendQueryParams(joinRouteUrl(this.baseUrl, path), init.query);
    return this.client._executeRouteFetch(target, init);
  }

  get(
    path: string,
    init?: Omit<KeyveilRequestInit, 'method'>,
  ): Promise<KeyveilResponse> {
    return this.fetch(path, { ...init, method: 'GET' });
  }

  post(
    path: string,
    init?: Omit<KeyveilRequestInit, 'method'>,
  ): Promise<KeyveilResponse> {
    return this.fetch(path, { ...init, method: 'POST' });
  }

  put(
    path: string,
    init?: Omit<KeyveilRequestInit, 'method'>,
  ): Promise<KeyveilResponse> {
    return this.fetch(path, { ...init, method: 'PUT' });
  }

  patch(
    path: string,
    init?: Omit<KeyveilRequestInit, 'method'>,
  ): Promise<KeyveilResponse> {
    return this.fetch(path, { ...init, method: 'PATCH' });
  }

  delete(
    path: string,
    init?: Omit<KeyveilRequestInit, 'method'>,
  ): Promise<KeyveilResponse> {
    return this.fetch(path, { ...init, method: 'DELETE' });
  }
}

export class KeyveilClient {
  readonly baseUrl: string;
  private readonly token: string;
  private readonly defaultTimeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(options: KeyveilClientOptions) {
    this.baseUrl = normalizeBaseUrl(options.baseUrl);
    const token = options.token?.trim();
    if (!token) {
      throw new Error('KeyveilClient requires a non-empty token');
    }
    this.token = token;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  /** Inspect the calling agent identity and active grant scope (never returns secrets). */
  async whoami(options?: {
    timeoutMs?: number;
    signal?: AbortSignal;
  }): Promise<KeyveilWhoamiResponse> {
    const headers = new Headers({
      Authorization: `Bearer ${this.token}`,
      Accept: 'application/json',
    });
    const response = await this._fetchWithTimeout(
      `${this.baseUrl}/v1/agent/whoami`,
      {
        method: 'GET',
        headers,
        signal: options?.signal,
      },
      options?.timeoutMs,
    );

    if (!response.ok || isProxyErrorResponse(response)) {
      throw await parseProxyError(response);
    }

    return (await response.json()) as KeyveilWhoamiResponse;
  }

  /**
   * Execute an upstream HTTP call through the Hardened Explicit Gateway (`ALL /v1/proxy`).
   * Keyveil validates host/method/path allowlists, SSRF rules, and HITL approvals before injecting credentials.
   */
  async proxy(
    targetUrl: string,
    init: KeyveilRequestInit = {},
  ): Promise<KeyveilResponse> {
    let parsedTarget: URL;
    try {
      parsedTarget = new URL(targetUrl);
    } catch {
      throw new Error(`Invalid targetUrl: "${targetUrl}"`);
    }
    if (parsedTarget.protocol !== 'http:' && parsedTarget.protocol !== 'https:') {
      throw new Error(`targetUrl must use http:// or https:// (got "${parsedTarget.protocol}")`);
    }

    const finalTargetUrl = appendQueryParams(parsedTarget.toString(), init.query);
    const method = (init.method ?? 'GET').toUpperCase();
    const { headers, body } = this._prepareRequestPayload(init);

    headers.set(KEYVEIL_HEADERS.TARGET_URL, finalTargetUrl);
    headers.set(KEYVEIL_HEADERS.TARGET_METHOD, method);
    if (headers.has('authorization')) {
      // Preserve caller-supplied Authorization header (e.g. {{vault:<alias>}})
      // and authenticate to Keyveil via X-Keyveil-Token instead.
      headers.set(KEYVEIL_HEADERS.TOKEN, this.token);
    } else {
      headers.set('Authorization', `Bearer ${this.token}`);
    }

    const response = await this._fetchWithTimeout(
      `${this.baseUrl}/v1/proxy`,
      {
        ...this._stripCustomInit(init),
        method,
        headers,
        body,
      },
      init.timeoutMs,
    );

    if (isProxyErrorResponse(response)) {
      throw await parseProxyError(response);
    }

    return new KeyveilResponse(response);
  }

  /** Return a scoped client bound to a Keyveil Reverse Proxy route (`/r/:routeSlug`). */
  route(routeSlug: string): ScopedRouteClient {
    return new ScopedRouteClient(this, routeSlug);
  }

  /** Alias for `route(routeSlug)`. */
  for(routeSlug: string): ScopedRouteClient {
    return this.route(routeSlug);
  }

  /** Drop-in config for the official OpenAI SDK (`new OpenAI(kv.openAIConfig())`). */
  openAIConfig(routeSlug = 'openai'): DropInSdkConfig {
    const clean = routeSlug.trim().replace(/^\/+|\/+$/g, '');
    return {
      baseURL: `${this.baseUrl}/r/${encodeURIComponent(clean)}/v1`,
      apiKey: this.token,
    };
  }

  /** Drop-in config for the official Anthropic SDK (`new Anthropic(kv.anthropicConfig())`). */
  anthropicConfig(routeSlug = 'anthropic'): DropInSdkConfig {
    const clean = routeSlug.trim().replace(/^\/+|\/+$/g, '');
    return {
      baseURL: `${this.baseUrl}/r/${encodeURIComponent(clean)}`,
      apiKey: this.token,
    };
  }

  /** Drop-in config for Google Gemini REST/SDK clients. */
  geminiConfig(routeSlug = 'gemini'): DropInSdkConfig {
    const clean = routeSlug.trim().replace(/^\/+|\/+$/g, '');
    return {
      baseURL: `${this.baseUrl}/r/${encodeURIComponent(clean)}`,
      apiKey: this.token,
    };
  }

  /** Drop-in config for Resend SDK (`RESEND_BASE_URL` + `RESEND_API_KEY`). */
  resendConfig(routeSlug = 'resend'): DropInSdkConfig {
    const clean = routeSlug.trim().replace(/^\/+|\/+$/g, '');
    return {
      baseURL: `${this.baseUrl}/r/${encodeURIComponent(clean)}`,
      apiKey: this.token,
    };
  }

  /** Drop-in config for GitHub Octokit (`new Octokit(kv.githubConfig())`). */
  githubConfig(routeSlug = 'github'): { baseUrl: string; auth: string } {
    const clean = routeSlug.trim().replace(/^\/+|\/+$/g, '');
    return {
      baseUrl: `${this.baseUrl}/r/${encodeURIComponent(clean)}`,
      auth: this.token,
    };
  }

  /**
   * Build a safe environment variable map for spawning child processes without raw secrets.
   * When `options.baseEnv` is supplied, any raw secret variables associated with mapped providers
   * (or listed in `options.stripKeys`) are stripped before injecting safe proxy URLs and `kvp_...` tokens.
   */
  buildChildEnv(
    mappings: ChildEnvMappingsInput,
    options: BuildChildEnvOptions = {},
  ): Record<string, string> {
    const normalized = normalizeChildEnvMappings(mappings);
    const keysToStrip = new Set<string>(options.stripKeys ?? []);
    const injected: Record<string, string> = {};

    if (options.includeKeyveilVars !== false) {
      injected.KEYVEIL_URL = this.baseUrl;
      injected.KEYVEIL_TOKEN = this.token;
    }

    for (const mapping of normalized) {
      const tpl = mapping.provider
        ? getProviderTemplate(mapping.provider.toLowerCase())
        : undefined;

      const slug = (mapping.routeSlug ?? tpl?.routeSlug ?? 'custom-api')
        .trim()
        .replace(/^\/+|\/+$/g, '');
      const token = mapping.token?.trim() || this.token;
      const suffix =
        mapping.pathSuffix !== undefined
          ? mapping.pathSuffix
          : tpl
            ? (PROVIDER_DEFAULT_PATH_SUFFIX[tpl.id] ?? '')
            : '';
      const cleanSuffix = suffix
        ? suffix.startsWith('/')
          ? suffix
          : `/${suffix}`
        : '';
      const routeBaseUrl = `${this.baseUrl}/r/${encodeURIComponent(slug)}${cleanSuffix}`;

      if (tpl) {
        for (const hint of tpl.envKeyHints) {
          keysToStrip.add(hint);
        }
        keysToStrip.add(tpl.sdkEnvKey);
      }

      const tokenEnvKey = mapping.tokenEnvKey ?? tpl?.sdkEnvKey ?? 'API_KEY';
      const baseUrlEnvKey =
        mapping.baseUrlEnvKey ??
        tpl?.sdkBaseUrlEnvKey ??
        (tokenEnvKey.endsWith('_API_KEY')
          ? `${tokenEnvKey.slice(0, -'_API_KEY'.length)}_BASE_URL`
          : tokenEnvKey.endsWith('_TOKEN')
            ? `${tokenEnvKey.slice(0, -'_TOKEN'.length)}_BASE_URL`
            : `${tokenEnvKey}_BASE_URL`);

      keysToStrip.add(tokenEnvKey);
      injected[baseUrlEnvKey] = routeBaseUrl;
      injected[tokenEnvKey] = token;
    }

    const preserveKeys = new Set<string>(options.preserveEnvKeys ?? []);
    const result: Record<string, string> = {};
    if (options.baseEnv) {
      for (const [k, v] of Object.entries(options.baseEnv)) {
        if (v === undefined) continue;
        if (shouldStripInheritedEnvVar(k, v, keysToStrip, preserveKeys)) continue;
        result[k] = v;
      }
    }

    return {
      ...result,
      ...injected,
    };
  }

  /** @internal */
  async _executeRouteFetch(
    url: string,
    init: KeyveilRequestInit,
  ): Promise<KeyveilResponse> {
    const method = (init.method ?? 'GET').toUpperCase();
    const { headers, body } = this._prepareRequestPayload(init);

    if (headers.has('authorization')) {
      // Caller supplied a custom Authorization header (e.g. {{vault:alias}});
      // authenticate to Keyveil via X-Keyveil-Token so the custom header passes through.
      headers.set(KEYVEIL_HEADERS.TOKEN, this.token);
    } else {
      headers.set('Authorization', `Bearer ${this.token}`);
    }

    const response = await this._fetchWithTimeout(
      url,
      {
        ...this._stripCustomInit(init),
        method,
        headers,
        body,
      },
      init.timeoutMs,
    );

    if (isProxyErrorResponse(response)) {
      throw await parseProxyError(response);
    }

    return new KeyveilResponse(response);
  }

  private _prepareRequestPayload(init: KeyveilRequestInit): {
    headers: Headers;
    body: RequestInit['body'];
  } {
    const headers = new Headers(init.headers);
    let body = init.body;

    if (init.json !== undefined) {
      body = JSON.stringify(init.json);
      if (!headers.has('content-type')) {
        headers.set('content-type', 'application/json');
      }
    }

    if (init.justification) {
      headers.set(KEYVEIL_HEADERS.JUSTIFICATION, init.justification);
    }

    return { headers, body };
  }

  private _stripCustomInit(init: KeyveilRequestInit): RequestInit {
    const {
      json: _json,
      query: _query,
      justification: _justification,
      timeoutMs: _timeoutMs,
      ...rest
    } = init;
    return rest;
  }

  private async _fetchWithTimeout(
    url: string,
    init: RequestInit,
    timeoutMsOverride?: number,
  ): Promise<Response> {
    const timeoutMs = timeoutMsOverride ?? this.defaultTimeoutMs;
    if (!timeoutMs || timeoutMs <= 0) {
      return this.fetchImpl(url, init);
    }

    const controller = new AbortController();
    const callerSignal = init.signal;
    const onCallerAbort = () => controller.abort(callerSignal?.reason);

    if (callerSignal) {
      if (callerSignal.aborted) {
        controller.abort(callerSignal.reason);
      } else {
        callerSignal.addEventListener('abort', onCallerAbort, { once: true });
      }
    }

    const timer = setTimeout(() => {
      controller.abort(new Error(`Keyveil request timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }

    try {
      return await this.fetchImpl(url, {
        ...init,
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
      if (callerSignal) {
        callerSignal.removeEventListener('abort', onCallerAbort);
      }
    }
  }
}

export function createKeyveilClient(options: KeyveilClientOptions): KeyveilClient {
  return new KeyveilClient(options);
}
