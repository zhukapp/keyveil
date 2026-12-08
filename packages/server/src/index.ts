import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { serve } from '@hono/node-server';
import { KeyveilStore, generateMasterKey, parseMasterKeyRing } from '@keyveil/core';
import { createKeyveilApp } from './app.js';

export { createKeyveilApp, type CreateKeyveilAppOptions, type KeyveilAppBundle } from './app.js';
export {
  createControlPlaneRouter,
  type ControlPlaneAuthContext,
  type ControlPlaneOptions,
} from './control-plane.js';
export {
  createProxyEngineRouter,
  intersectAllowedLocations,
  type ProxyEngineOptions,
} from './proxy-engine.js';
export { createPinnedFetch } from './pinned-fetch.js';
export {
  LiveEventHub,
  formatSseFrame,
  SSE_PING_FRAME,
  DEFAULT_MAX_LIVE_SUBSCRIBERS,
  DEFAULT_LIVE_PING_INTERVAL_MS,
  type LiveEventHubOptions,
  type LiveEventSubscriberOptions,
} from './live-events.js';
export { OAuth2Manager, type OAuth2ManagerOptions, type OAuth2SecretPayload } from './oauth.js';
export {
  WebhookDispatcher,
  type WebhookDeliveryResult,
  type WebhookDispatcherOptions,
} from './webhooks.js';
export {
  SESSION_COOKIE_NAME,
  BodyTooLargeError,
  buildProblemResponse,
  extractClientIp,
  extractDataPlaneToken,
  extractOperatorToken,
  detectDataPlaneTokenOnControlPlane,
  detectOperatorTokenOnDataPlane,
} from './http-utils.js';

export interface StartServerOptions {
  port?: number;
  host?: string;
  dbPath?: string;
  masterKey?: string;
  publicBaseUrl?: string;
  cookieSecure?: boolean;
  trustProxy?: boolean;
  webDistDir?: string;
}

function parseBooleanEnv(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw.trim() === '') return fallback;
  const lower = raw.trim().toLowerCase();
  if (lower === 'true' || lower === '1' || lower === 'yes') return true;
  if (lower === 'false' || lower === '0' || lower === 'no') return false;
  return fallback;
}

function resolveMasterKey(explicitKey?: string): string {
  const configured = (explicitKey ?? process.env.KEYVEIL_MASTER_KEY ?? '').trim();
  if (configured) {
    // Validate eagerly so startup fails fast with an actionable message
    parseMasterKeyRing(configured);
    return configured;
  }

  const isProduction = process.env.NODE_ENV === 'production';
  const allowEphemeral = parseBooleanEnv(process.env.KEYVEIL_ALLOW_EPHEMERAL_KEY, false);

  if (isProduction && !allowEphemeral) {
    console.error(
      [
        '',
        '==========================================================================',
        '[KEYVEIL FATAL] KEYVEIL_MASTER_KEY is required in production (NODE_ENV=production).',
        'Generate a 256-bit key with:  keyveil keygen',
        'Then set:                     export KEYVEIL_MASTER_KEY="v1:<64-hex-chars>"',
        '==========================================================================',
        '',
      ].join('\n'),
    );
    process.exit(1);
  }

  const ephemeral = generateMasterKey('v1');
  console.warn(
    [
      '',
      '==========================================================================',
      '[KEYVEIL WARNING] KEYVEIL_MASTER_KEY is not set.',
      'Generated an EPHEMERAL in-memory master key for local development.',
      'Secrets encrypted during this session WILL NOT BE READABLE after restart!',
      'To persist secrets across restarts, run `keyveil keygen` and set KEYVEIL_MASTER_KEY.',
      '==========================================================================',
      '',
    ].join('\n'),
  );
  return ephemeral;
}

export function startKeyveilServer(options: StartServerOptions = {}) {
  const portRaw = options.port ?? Number.parseInt(process.env.KEYVEIL_PORT ?? '4040', 10);
  const port = Number.isFinite(portRaw) && portRaw > 0 ? portRaw : 4040;
  const host = options.host ?? process.env.KEYVEIL_HOST ?? '0.0.0.0';
  const dbPath = options.dbPath ?? process.env.KEYVEIL_DB_PATH ?? './data/keyveil.db';
  const publicBaseUrl = (
    options.publicBaseUrl ??
    process.env.KEYVEIL_PUBLIC_URL ??
    `http://localhost:${port}`
  )
    .trim()
    .replace(/\/+$/, '');
  const cookieSecure =
    options.cookieSecure ??
    parseBooleanEnv(process.env.KEYVEIL_COOKIE_SECURE, publicBaseUrl.startsWith('https://'));
  const trustProxy =
    options.trustProxy ?? parseBooleanEnv(process.env.KEYVEIL_TRUST_PROXY, false);
  const webDistDir = options.webDistDir ?? process.env.KEYVEIL_WEB_DIST ?? undefined;

  const masterKey = resolveMasterKey(options.masterKey);
  const store = new KeyveilStore({
    dbPath,
    masterKey,
    version: '1.0.0',
  });

  const bundle = createKeyveilApp({
    store,
    publicBaseUrl,
    cookieSecure,
    trustProxy,
    webDistDir,
  });

  const server = serve(
    {
      fetch: bundle.app.fetch,
      hostname: host,
      port,
    },
    (info) => {
      console.log(
        `[keyveil] Server listening on http://${info.address}:${info.port} (public: ${publicBaseUrl}, db: ${dbPath})`,
      );
    },
  );

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[keyveil] Received ${signal}; shutting down gracefully...`);
    bundle.liveEvents.closeAll();
    server.close(() => {
      bundle.webhookDispatcher
        .flush()
        .catch(() => undefined)
        .finally(() => {
          try {
            store.close();
          } catch {
            // Ignore close errors
          }
          process.exit(0);
        });
    });

    // Force-exit safety net after 10s
    const forceTimer = setTimeout(() => {
      try {
        store.close();
      } catch {
        // Ignore
      }
      process.exit(1);
    }, 10_000);
    if (typeof forceTimer.unref === 'function') {
      forceTimer.unref();
    }
  };

  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));

  return { server, store, ...bundle };
}

const isDirectExecution =
  Boolean(process.argv[1]) &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isDirectExecution) {
  startKeyveilServer();
}
