import type { SecretPayload } from '@keyveil/shared';
import {
  assertSafeUpstreamUrl,
  buildScrubVariants,
  extractSecretValues,
  KeyveilError,
  scrubString,
  type DnsLookupFn,
  type KeyveilStore,
} from '@keyveil/core';
import { createPinnedFetch } from './pinned-fetch.js';

export type OAuth2SecretPayload = Extract<SecretPayload, { type: 'oauth2' }>;

export interface OAuth2ManagerOptions {
  store: KeyveilStore;
  fetchImpl?: typeof fetch;
  lookupFn?: DnsLookupFn;
  expirySkewSeconds?: number;
  timeoutMs?: number;
}

const DEFAULT_EXPIRY_SKEW_SECONDS = 60;
const DEFAULT_OAUTH_TIMEOUT_MS = 15_000;

interface OAuthTokenEndpointResponse {
  access_token?: unknown;
  refresh_token?: unknown;
  expires_in?: unknown;
  error?: unknown;
  error_description?: unknown;
}

/**
 * OAuth2 token auto-refresher with per-secret in-flight deduplication lock,
 * post-DNS IP-pinned TCP connections (zero DNS-rebinding TOCTOU), and error scrubbing.
 */
export class OAuth2Manager {
  private readonly store: KeyveilStore;
  private readonly customFetchImpl?: typeof fetch;
  private readonly lookupFn?: DnsLookupFn;
  private readonly expirySkewMs: number;
  private readonly timeoutMs: number;
  private readonly inFlight = new Map<string, Promise<OAuth2SecretPayload>>();

  constructor(options: OAuth2ManagerOptions) {
    this.store = options.store;
    this.customFetchImpl = options.fetchImpl;
    this.lookupFn = options.lookupFn;
    this.expirySkewMs = (options.expirySkewSeconds ?? DEFAULT_EXPIRY_SKEW_SECONDS) * 1000;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_OAUTH_TIMEOUT_MS;
  }

  /** Determine whether an OAuth2 access token is expired or within the pre-expiry skew window. */
  needsRefresh(payload: OAuth2SecretPayload, nowMs = Date.now()): boolean {
    if (!payload.refreshToken || !payload.tokenUrl) {
      return false;
    }
    if (!payload.expiresAt) {
      return false;
    }
    const expiresMs = new Date(payload.expiresAt).getTime();
    if (!Number.isFinite(expiresMs)) {
      return false;
    }
    return expiresMs <= nowMs + this.expirySkewMs;
  }

  /**
   * Ensure an OAuth2 secret payload has a fresh access token.
   * Deduplicates concurrent refreshes per `secretId` and persists rotated tokens back to SQLite.
   */
  async ensureFreshToken(
    secretId: string,
    payload: OAuth2SecretPayload,
    options: { allowPrivateUpstream?: boolean } = {},
  ): Promise<OAuth2SecretPayload> {
    if (!this.needsRefresh(payload)) {
      return payload;
    }

    const existing = this.inFlight.get(secretId);
    if (existing) {
      return existing;
    }

    const refreshPromise = this.performRefresh(secretId, payload, options).finally(() => {
      this.inFlight.delete(secretId);
    });
    this.inFlight.set(secretId, refreshPromise);

    return refreshPromise;
  }

  private async performRefresh(
    secretId: string,
    payload: OAuth2SecretPayload,
    options: { allowPrivateUpstream?: boolean },
  ): Promise<OAuth2SecretPayload> {
    const scrubVariants = buildScrubVariants(extractSecretValues(payload));
    const scrub = (msg: string) => scrubString(msg, scrubVariants).text;

    // SSRF-check and pin resolved IPs BEFORE sending client_secret or refresh_token!
    const safeTarget = await assertSafeUpstreamUrl(payload.tokenUrl, {
      allowPrivateUpstream: options.allowPrivateUpstream ?? false,
      lookupFn: this.lookupFn,
    });

    const effectiveFetch = this.customFetchImpl ?? createPinnedFetch(safeTarget.resolvedIps);

    const form = new URLSearchParams();
    form.set('grant_type', 'refresh_token');
    form.set('refresh_token', payload.refreshToken!);
    if (payload.clientId) {
      form.set('client_id', payload.clientId);
    }
    if (payload.clientSecret) {
      form.set('client_secret', payload.clientSecret);
    }
    if (payload.scope) {
      form.set('scope', payload.scope);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort(new Error(`OAuth2 token refresh timed out after ${this.timeoutMs}ms`));
    }, this.timeoutMs);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }

    let res: Response;
    try {
      res = await effectiveFetch(payload.tokenUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          accept: 'application/json',
          'accept-encoding': 'identity',
        },
        body: form.toString(),
        redirect: 'manual',
        signal: controller.signal,
      });
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : String(err);
      throw new KeyveilError(
        scrub(`OAuth2 refresh request failed: ${rawMsg}`),
        'OAUTH2_REFRESH_FAILED',
        502,
      );
    } finally {
      clearTimeout(timer);
    }

    let bodyJson: OAuthTokenEndpointResponse;
    try {
      bodyJson = (await res.json()) as OAuthTokenEndpointResponse;
    } catch {
      throw new KeyveilError(
        `OAuth2 token endpoint returned non-JSON response (HTTP ${res.status})`,
        'OAUTH2_REFRESH_FAILED',
        502,
      );
    }

    if (!res.ok || typeof bodyJson.access_token !== 'string' || !bodyJson.access_token) {
      const rawDetail =
        typeof bodyJson.error_description === 'string'
          ? bodyJson.error_description
          : typeof bodyJson.error === 'string'
            ? bodyJson.error
            : `HTTP ${res.status}`;
      throw new KeyveilError(
        scrub(`OAuth2 token refresh rejected: ${rawDetail}`),
        'OAUTH2_REFRESH_FAILED',
        502,
      );
    }

    const nextAccessToken = bodyJson.access_token;
    const nextRefreshToken =
      typeof bodyJson.refresh_token === 'string' && bodyJson.refresh_token
        ? bodyJson.refresh_token
        : payload.refreshToken;

    let nextExpiresAt = payload.expiresAt;
    if (
      typeof bodyJson.expires_in === 'number' &&
      Number.isFinite(bodyJson.expires_in) &&
      bodyJson.expires_in > 0
    ) {
      nextExpiresAt = new Date(Date.now() + bodyJson.expires_in * 1000).toISOString();
    } else if (typeof bodyJson.expires_in === 'string' && /^\d+$/.test(bodyJson.expires_in)) {
      const seconds = Number.parseInt(bodyJson.expires_in, 10);
      if (seconds > 0) {
        nextExpiresAt = new Date(Date.now() + seconds * 1000).toISOString();
      }
    }

    this.store.updateOAuth2Tokens(secretId, {
      accessToken: nextAccessToken,
      refreshToken: nextRefreshToken,
      expiresAt: nextExpiresAt,
    });

    return {
      ...payload,
      accessToken: nextAccessToken,
      refreshToken: nextRefreshToken,
      expiresAt: nextExpiresAt,
    };
  }
}
