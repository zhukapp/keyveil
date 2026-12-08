import type { LiveConnectionStatus, LiveEvent } from '@keyveil/shared';
import { desktop, isTauriDesktop } from './desktop';

export interface LiveSubscriptionOptions {
  onEvent: (event: LiveEvent) => void;
  onStatus: (status: LiveConnectionStatus) => void;
}

/**
 * Opens a unified real-time Keyveil event subscription:
 * - Browser mode: native EventSource('/api/v1/events/stream', { withCredentials: true })
 * - Tauri 2 Desktop mode: Rust SSE bridge streaming with Keychain kvo_... token
 */
export function subscribeLiveEvents({
  onEvent,
  onStatus,
}: LiveSubscriptionOptions): () => void {
  if (isTauriDesktop()) {
    let disposed = false;
    let unlistenEvent: (() => void) | null = null;
    let unlistenStatus: (() => void) | null = null;

    onStatus('reconnecting');

    void (async () => {
      try {
        const [offEvent, offStatus] = await Promise.all([
          desktop.onLiveEvent((ev) => {
            if (disposed) return;
            if (ev.type === 'connected') {
              onStatus('live');
            }
            onEvent(ev);
          }),
          desktop.onLiveStatus((status) => {
            if (!disposed) onStatus(status);
          }),
        ]);

        if (disposed) {
          offEvent();
          offStatus();
          return;
        }

        unlistenEvent = offEvent;
        unlistenStatus = offStatus;
        await desktop.startLiveStream();
      } catch {
        if (!disposed) {
          onStatus('disconnected');
        }
      }
    })();

    return () => {
      disposed = true;
      unlistenEvent?.();
      unlistenStatus?.();
      unlistenEvent = null;
      unlistenStatus = null;
      void desktop.stopLiveStream();
      onStatus('disconnected');
    };
  }

  if (typeof window === 'undefined' || typeof EventSource === 'undefined') {
    onStatus('disconnected');
    return () => {};
  }

  let disposed = false;
  onStatus('reconnecting');

  const es = new EventSource('/api/v1/events/stream', { withCredentials: true });

  es.onopen = () => {
    if (!disposed) {
      onStatus('live');
    }
  };

  es.onmessage = (msg) => {
    if (disposed) return;
    try {
      const parsed = JSON.parse(msg.data) as LiveEvent;
      if (!parsed || typeof parsed.type !== 'string') return;
      if (parsed.type === 'connected') {
        onStatus('live');
      }
      onEvent(parsed);
    } catch {
      // Ignore malformed SSE payloads gracefully
    }
  };

  es.onerror = () => {
    if (disposed) return;
    if (es.readyState === EventSource.CLOSED) {
      onStatus('disconnected');
    } else {
      onStatus('reconnecting');
    }
  };

  return () => {
    disposed = true;
    es.close();
    onStatus('disconnected');
  };
}
