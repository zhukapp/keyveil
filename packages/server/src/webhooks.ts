import { randomUUID } from 'node:crypto';
import {
  KEYVEIL_HEADERS,
  type WebhookConfig,
  type WebhookEventType,
} from '@keyveil/shared';
import {
  assertSafeUpstreamUrl,
  signWebhookPayload,
  type DnsLookupFn,
  type KeyveilStore,
} from '@keyveil/core';
import { createPinnedFetch } from './pinned-fetch.js';

export interface WebhookDispatcherOptions {
  store: KeyveilStore;
  fetchImpl?: typeof fetch;
  lookupFn?: DnsLookupFn;
  allowPrivateWebhooks?: boolean;
  retryDelaysMs?: number[];
  timeoutMs?: number;
}

export interface WebhookDeliveryResult {
  ok: boolean;
  statusCode: number | null;
  error?: string;
}

const DEFAULT_RETRY_DELAYS_MS = [250, 1000];
const DEFAULT_WEBHOOK_TIMEOUT_MS = 10_000;

function sleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }
  });
}

export class WebhookDispatcher {
  private readonly store: KeyveilStore;
  private readonly customFetchImpl?: typeof fetch;
  private readonly lookupFn?: DnsLookupFn;
  private readonly allowPrivateWebhooks: boolean;
  private readonly retryDelaysMs: number[];
  private readonly timeoutMs: number;
  private readonly pendingDeliveries = new Set<Promise<void>>();

  constructor(options: WebhookDispatcherOptions) {
    this.store = options.store;
    this.customFetchImpl = options.fetchImpl;
    this.lookupFn = options.lookupFn;
    this.allowPrivateWebhooks =
      options.allowPrivateWebhooks ??
      process.env.KEYVEIL_ALLOW_PRIVATE_WEBHOOKS === 'true';
    this.retryDelaysMs = options.retryDelaysMs ?? DEFAULT_RETRY_DELAYS_MS;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_WEBHOOK_TIMEOUT_MS;
  }

  /**
   * Fire-and-forget asynchronous dispatch to all enabled webhooks subscribed to `event`.
   * Never throws into the caller's request path.
   */
  dispatchEvent(event: WebhookEventType, data: Record<string, unknown>): void {
    let targets: Array<{ webhook: WebhookConfig; signingSecret: string }>;
    try {
      targets = this.store.getWebhooksWithSecretsForEvent(event);
    } catch {
      return;
    }

    if (targets.length === 0) {
      return;
    }

    for (const target of targets) {
      const task = this.deliverWithRetries(
        target.webhook,
        target.signingSecret,
        event,
        data,
        3,
      )
        .then(() => undefined)
        .catch(() => undefined)
        .finally(() => {
          this.pendingDeliveries.delete(task);
        });

      this.pendingDeliveries.add(task);
    }
  }

  /**
   * Send a synchronous single-attempt test webhook event (`webhook.test`) and record delivery result.
   */
  async testWebhook(id: string): Promise<WebhookDeliveryResult | null> {
    const record = this.store.getWebhookWithSecret(id);
    if (!record) {
      return null;
    }

    return this.deliverWithRetries(
      record.webhook,
      record.signingSecret,
      'webhook.test',
      {
        message: 'Keyveil webhook connectivity test',
        webhookId: record.webhook.id,
        webhookName: record.webhook.name,
      },
      1,
    );
  }

  /** Await all currently in-flight background webhook deliveries (primarily for tests & graceful shutdown). */
  async flush(): Promise<void> {
    if (this.pendingDeliveries.size === 0) return;
    await Promise.allSettled(Array.from(this.pendingDeliveries));
  }

  private async deliverWithRetries(
    webhook: WebhookConfig,
    signingSecret: string,
    event: string,
    data: Record<string, unknown>,
    maxAttempts: number,
  ): Promise<WebhookDeliveryResult> {
    const deliveryId = randomUUID();
    const timestampIso = new Date().toISOString();
    const timestampSec = Math.floor(Date.now() / 1000);
    const body = JSON.stringify({
      id: deliveryId,
      event,
      timestamp: timestampIso,
      data,
    });
    const signature = signWebhookPayload(signingSecret, timestampSec, body);

    let lastStatusCode: number | null = null;
    let lastError: string | undefined;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      // Re-run SSRF validation & IP pinning before EVERY attempt (including retries!)
      let resolvedIps: string[];
      try {
        const safeTarget = await assertSafeUpstreamUrl(webhook.url, {
          allowPrivateUpstream: this.allowPrivateWebhooks,
          lookupFn: this.lookupFn,
        });
        resolvedIps = safeTarget.resolvedIps;
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Webhook URL blocked by SSRF guard';
        try {
          this.store.recordWebhookDelivery(webhook.id, null);
        } catch {
          // Ignore DB close races during shutdown
        }
        return { ok: false, statusCode: null, error: message };
      }

      const effectiveFetch = this.customFetchImpl ?? createPinnedFetch(resolvedIps);
      const controller = new AbortController();
      const timer = setTimeout(() => {
        controller.abort(new Error(`Webhook request timed out after ${this.timeoutMs}ms`));
      }, this.timeoutMs);
      if (typeof timer.unref === 'function') {
        timer.unref();
      }

      try {
        const res = await effectiveFetch(webhook.url, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'user-agent': 'Keyveil-Webhook/1.0',
            'accept-encoding': 'identity',
            [KEYVEIL_HEADERS.WEBHOOK_SIGNATURE]: signature,
            [KEYVEIL_HEADERS.WEBHOOK_EVENT]: event,
            [KEYVEIL_HEADERS.WEBHOOK_DELIVERY_ID]: deliveryId,
          },
          body,
          redirect: 'manual',
          signal: controller.signal,
        });

        lastStatusCode = res.status;
        // Cancel response body immediately to avoid unbounded memory consumption from webhook targets
        try {
          await res.body?.cancel();
        } catch {
          // Ignore cancel errors
        }

        if (res.status >= 200 && res.status < 300) {
          try {
            this.store.recordWebhookDelivery(webhook.id, res.status);
          } catch {
            // Ignore DB close races
          }
          return { ok: true, statusCode: res.status };
        }

        lastError = `Webhook endpoint responded with HTTP ${res.status}`;
        const retryable = res.status === 429 || res.status >= 500;
        if (!retryable || attempt >= maxAttempts) {
          break;
        }
      } catch (err) {
        lastStatusCode = null;
        lastError = err instanceof Error ? err.message : String(err);
        if (attempt >= maxAttempts) {
          break;
        }
      } finally {
        clearTimeout(timer);
      }

      const delay = this.retryDelaysMs[attempt - 1] ?? 500;
      await sleep(delay);
    }

    try {
      this.store.recordWebhookDelivery(webhook.id, lastStatusCode);
    } catch {
      // Ignore DB close races
    }

    return {
      ok: false,
      statusCode: lastStatusCode,
      error: lastError ?? 'Webhook delivery failed',
    };
  }
}
