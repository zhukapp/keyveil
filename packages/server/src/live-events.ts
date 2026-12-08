import type { LiveEvent } from '@keyveil/shared';
import { KeyveilError } from '@keyveil/core';

export const DEFAULT_MAX_LIVE_SUBSCRIBERS = 100;
export const DEFAULT_LIVE_PING_INTERVAL_MS = 20_000;
export const SSE_PING_FRAME = ': ping\n\n';

export interface LiveEventHubOptions {
  maxSubscribers?: number;
}

export interface LiveEventSubscriberOptions {
  /** `null` = unrestricted (browser session or all-org kvo_); `string[]` = strictly scoped org IDs. */
  allowedOrgIds: string[] | null;
  onEvent: (event: LiveEvent) => void;
  onClose?: () => void;
}

interface InternalSubscriber {
  allowedOrgIds: ReadonlySet<string> | null;
  onEvent: (event: LiveEvent) => void;
  onClose?: () => void;
}

/**
 * Format a `LiveEvent` as a standard unnamed SSE data frame (`data: <json>\n\n`).
 * Unnamed frames ensure both native browser `EventSource.onmessage` and custom Rust/CLI SSE parsers
 * receive every event uniformly with `event.type` carried inside the JSON payload.
 */
export function formatSseFrame(event: LiveEvent): string {
  return `data: ${JSON.stringify(event)}\n\n`;
}

/**
 * In-memory real-time fan-out hub for Keyveil Control Plane SSE streams (`GET /api/v1/events/stream`).
 * Enforces subscriber cap (`503`) and strict per-subscriber `allowedOrgIds` isolation.
 */
export class LiveEventHub {
  private readonly maxSubscribers: number;
  private readonly subscribers = new Set<InternalSubscriber>();

  constructor(options: LiveEventHubOptions = {}) {
    this.maxSubscribers = Math.max(1, options.maxSubscribers ?? DEFAULT_MAX_LIVE_SUBSCRIBERS);
  }

  get subscriberCount(): number {
    return this.subscribers.size;
  }

  hasCapacity(): boolean {
    return this.subscribers.size < this.maxSubscribers;
  }

  subscribe(options: LiveEventSubscriberOptions): () => void {
    if (!this.hasCapacity()) {
      throw new KeyveilError(
        `Maximum active live stream subscribers (${this.maxSubscribers}) reached`,
        'TOO_MANY_SUBSCRIBERS',
        503,
      );
    }

    const subscriber: InternalSubscriber = {
      allowedOrgIds:
        options.allowedOrgIds !== null ? new Set(options.allowedOrgIds) : null,
      onEvent: options.onEvent,
      onClose: options.onClose,
    };
    this.subscribers.add(subscriber);

    let unsubscribed = false;
    return () => {
      if (unsubscribed) return;
      unsubscribed = true;
      this.subscribers.delete(subscriber);
    };
  }

  publish(event: LiveEvent): void {
    if (this.subscribers.size === 0) return;

    for (const sub of Array.from(this.subscribers)) {
      // Strict Org Isolation: org-scoped subscribers ONLY receive events whose organizationId
      // is explicitly inside their allowedOrgIds set (never cross-org or unscoped events!).
      if (sub.allowedOrgIds !== null) {
        if (!event.organizationId || !sub.allowedOrgIds.has(event.organizationId)) {
          continue;
        }
      }

      try {
        sub.onEvent(event);
      } catch {
        // Auto-evict broken or closed subscribers cleanly
        this.subscribers.delete(sub);
      }
    }
  }

  closeAll(): void {
    const active = Array.from(this.subscribers);
    this.subscribers.clear();
    for (const sub of active) {
      try {
        sub.onClose?.();
      } catch {
        // Ignore cleanup errors during shutdown
      }
    }
  }
}
