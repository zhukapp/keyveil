import { existsSync, statSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Hono } from 'hono';
import type { ContentfulStatusCode } from 'hono/utils/http-status';
import {
  KeyveilError,
  SlidingWindowRateLimiter,
  type DnsLookupFn,
  type KeyveilStore,
} from '@keyveil/core';
import { createControlPlaneRouter } from './control-plane.js';
import { LiveEventHub } from './live-events.js';
import { OAuth2Manager } from './oauth.js';
import { createProxyEngineRouter } from './proxy-engine.js';
import { WebhookDispatcher } from './webhooks.js';

export interface CreateKeyveilAppOptions {
  store: KeyveilStore;
  publicBaseUrl: string;
  cookieSecure?: boolean;
  trustProxy?: boolean;
  trustedProxyHops?: number;
  fetchImpl?: typeof fetch;
  lookupFn?: DnsLookupFn;
  webDistDir?: string;
  webhookFetchImpl?: typeof fetch;
  allowPrivateWebhooks?: boolean;
  webhookRetryDelaysMs?: number[];
  upstreamTimeoutMs?: number;
  maxLiveSubscribers?: number;
  livePingIntervalMs?: number;
}

export interface KeyveilAppBundle {
  app: Hono;
  rateLimiter: SlidingWindowRateLimiter;
  oauthManager: OAuth2Manager;
  webhookDispatcher: WebhookDispatcher;
  liveEvents: LiveEventHub;
}

const SPA_HTML_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com data:",
  "img-src 'self' data: https:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
].join('; ');

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.txt': 'text/plain; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
};

function getMimeType(filePath: string): string {
  const ext = path.extname(filePath).toLowerCase();
  return MIME_TYPES[ext] ?? 'application/octet-stream';
}

function defaultWebDistDir(): string {
  if (process.env.KEYVEIL_WEB_DIST?.trim()) {
    return path.resolve(process.env.KEYVEIL_WEB_DIST.trim());
  }
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(currentDir, '../../web/dist');
}

function isReservedApiOrProxyPath(pathname: string): boolean {
  return (
    pathname === '/health' ||
    pathname === '/api' ||
    pathname.startsWith('/api/') ||
    pathname === '/r' ||
    pathname.startsWith('/r/') ||
    pathname === '/v1' ||
    pathname.startsWith('/v1/')
  );
}

/**
 * Composable Hono application factory combining:
 * - Global security headers (nosniff, X-Frame-Options: DENY, Referrer-Policy, HSTS when cookieSecure)
 * - Health endpoint (`/health`)
 * - Control Plane REST API (`/api/v1/*`)
 * - Hardened Credential-Injecting Proxy (`/r/:routeSlug/*`, `/v1/proxy`, `/v1/agent/whoami`)
 * - Production Static Web UI serving with CSP + SPA fallback
 */
export function createKeyveilApp(options: CreateKeyveilAppOptions): KeyveilAppBundle {
  const { store } = options;
  const publicBaseUrl = options.publicBaseUrl.trim().replace(/\/+$/, '');
  const cookieSecure = options.cookieSecure ?? publicBaseUrl.startsWith('https://');
  const trustProxy = options.trustProxy ?? false;
  const trustedProxyHops = options.trustedProxyHops ?? 1;

  const rateLimiter = new SlidingWindowRateLimiter();
  const liveEvents = new LiveEventHub({
    maxSubscribers: options.maxLiveSubscribers,
  });
  const oauthManager = new OAuth2Manager({
    store,
    fetchImpl: options.fetchImpl,
    lookupFn: options.lookupFn,
  });
  const webhookDispatcher = new WebhookDispatcher({
    store,
    fetchImpl: options.webhookFetchImpl ?? options.fetchImpl,
    lookupFn: options.lookupFn,
    allowPrivateWebhooks: options.allowPrivateWebhooks,
    retryDelaysMs: options.webhookRetryDelaysMs,
  });

  const app = new Hono();

  // Global security headers middleware
  app.use('*', async (c, next) => {
    await next();

    const applyHeaders = (headers: Headers) => {
      headers.set('X-Content-Type-Options', 'nosniff');
      headers.set('X-Frame-Options', 'DENY');
      headers.set('Referrer-Policy', 'no-referrer');
      if (cookieSecure) {
        headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
      }
      if (
        (c.req.path === '/api' || c.req.path.startsWith('/api/')) &&
        c.req.path !== '/api/v1/events/stream'
      ) {
        headers.set('Cache-Control', 'no-store');
      }
    };

    try {
      applyHeaders(c.res.headers);
    } catch {
      const clonedHeaders = new Headers(c.res.headers);
      applyHeaders(clonedHeaders);
      c.res = new Response(c.res.body, {
        status: c.res.status,
        statusText: c.res.statusText,
        headers: clonedHeaders,
      });
    }
  });

  // Global error handler — maps KeyveilError cleanly & never leaks secrets/stacks
  app.onError((err, c) => {
    if (err instanceof KeyveilError) {
      const status = (
        err.statusCode >= 400 && err.statusCode <= 599 ? err.statusCode : 400
      ) as ContentfulStatusCode;
      return c.json(
        {
          error: err.message,
          detail: err.message,
          code: err.code,
        },
        status,
      );
    }

    return c.json(
      {
        error: 'Internal server error',
        detail: 'Internal server error',
        code: 'INTERNAL_ERROR',
      },
      500,
    );
  });

  // Public health check
  app.get('/health', (c) => {
    const sys = store.getSystemState();
    c.header('Cache-Control', 'no-store');
    return c.json({
      ok: true,
      version: sys.version,
      initialized: sys.initialized,
      globalKillSwitch: sys.globalKillSwitch,
    });
  });

  // Mount Control Plane REST API at /api/v1
  const controlPlane = createControlPlaneRouter({
    store,
    publicBaseUrl,
    cookieSecure,
    trustProxy,
    trustedProxyHops,
    webhookDispatcher,
    liveEvents,
    livePingIntervalMs: options.livePingIntervalMs,
  });
  app.route('/api/v1', controlPlane);

  // Mount Data Plane Proxy Engine (/r/:routeSlug/*, /v1/proxy, /v1/agent/whoami)
  const proxyEngine = createProxyEngineRouter({
    store,
    rateLimiter,
    oauthManager,
    webhookDispatcher,
    liveEvents,
    trustProxy,
    trustedProxyHops,
    fetchImpl: options.fetchImpl,
    lookupFn: options.lookupFn,
    upstreamTimeoutMs: options.upstreamTimeoutMs,
  });
  app.route('/', proxyEngine);

  // Production Static Web UI serving with CSP + SPA fallback
  const webRoot = path.resolve(options.webDistDir ?? defaultWebDistDir());
  const indexHtmlPath = path.join(webRoot, 'index.html');

  const serveStaticSpa = async (pathname: string, headOnly: boolean): Promise<Response | null> => {
    if (isReservedApiOrProxyPath(pathname)) {
      return null;
    }
    if (!existsSync(indexHtmlPath)) {
      return null;
    }

    let decodedPath: string;
    try {
      decodedPath = decodeURIComponent(pathname);
    } catch {
      return new Response('Bad Request', { status: 400 });
    }

    if (decodedPath.includes('\0')) {
      return new Response('Bad Request', { status: 400 });
    }

    const relPath = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
    const candidatePath = path.resolve(webRoot, relPath);

    // Prevent directory traversal outside webRoot
    if (candidatePath !== webRoot && !candidatePath.startsWith(`${webRoot}${path.sep}`)) {
      return new Response('Forbidden', { status: 403 });
    }

    let fileToServe = indexHtmlPath;
    let isImmutableAsset = false;

    if (existsSync(candidatePath)) {
      try {
        const st = statSync(candidatePath);
        if (st.isFile()) {
          fileToServe = candidatePath;
          isImmutableAsset = relPath.startsWith('assets/');
        }
      } catch {
        fileToServe = indexHtmlPath;
      }
    }

    const mimeType = getMimeType(fileToServe);
    const cacheControl = isImmutableAsset
      ? 'public, max-age=31536000, immutable'
      : 'no-cache';

    const headers = new Headers({
      'content-type': mimeType,
      'cache-control': cacheControl,
    });
    if (mimeType.startsWith('text/html')) {
      headers.set('content-security-policy', SPA_HTML_CSP);
    }

    if (headOnly) {
      return new Response(null, { status: 200, headers });
    }

    const content = await readFile(fileToServe);
    return new Response(content, { status: 200, headers });
  };

  app.get('*', async (c) => {
    const staticRes = await serveStaticSpa(c.req.path, false);
    if (staticRes) return staticRes;
    return c.json({ error: 'Not found', detail: 'Route not found', code: 'NOT_FOUND' }, 404);
  });

  app.on('HEAD', '*', async (c) => {
    const staticRes = await serveStaticSpa(c.req.path, true);
    if (staticRes) return staticRes;
    return new Response(null, { status: 404 });
  });

  app.notFound((c) => {
    return c.json({ error: 'Not found', detail: 'Route not found', code: 'NOT_FOUND' }, 404);
  });

  return {
    app,
    rateLimiter,
    oauthManager,
    webhookDispatcher,
    liveEvents,
  };
}
