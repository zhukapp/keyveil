import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type { LiveConnectionStatus, LiveEvent } from '@keyveil/shared';

export interface DesktopServerProfile {
  id: string;
  name: string;
  serverUrl: string;
  lastConnectedAt: string | null;
}

export interface ListProfilesResponse {
  profiles: DesktopServerProfile[];
  activeProfileId: string | null;
}

export interface SaveProfileInput {
  id?: string | null;
  name: string;
  serverUrl: string;
  token?: string | null;
}

export interface TestConnectionInput {
  serverUrl: string;
  token?: string | null;
  profileId?: string | null;
}

export interface TestConnectionResponse {
  ok: boolean;
  status: number;
  bodyText: string;
}

export interface KeyveilRequestInput {
  profileId?: string | null;
  method: string;
  path: string;
  body?: string | null;
  contentType?: string | null;
}

export interface KeyveilRequestResponse {
  status: number;
  ok: boolean;
  contentType: string;
  bodyText: string;
}

export interface UpdateTrayStatusInput {
  connected: boolean;
  serverName?: string | null;
  killSwitch: boolean;
  pendingApprovals: number;
}

export function isTauriDesktop(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

function assertDesktop(): void {
  if (!isTauriDesktop()) {
    throw new Error('This operation is only available inside Keyveil Desktop.');
  }
}

export const desktop = {
  listProfiles: async (): Promise<ListProfilesResponse> => {
    assertDesktop();
    return invoke<ListProfilesResponse>('list_profiles');
  },

  saveProfile: async (input: SaveProfileInput): Promise<DesktopServerProfile> => {
    assertDesktop();
    return invoke<DesktopServerProfile>('save_profile', { input });
  },

  deleteProfile: async (id: string): Promise<{ ok: boolean }> => {
    assertDesktop();
    return invoke<{ ok: boolean }>('delete_profile', { id });
  },

  setActiveProfile: async (id: string): Promise<{ ok: boolean }> => {
    assertDesktop();
    return invoke<{ ok: boolean }>('set_active_profile', { id });
  },

  testConnection: async (input: TestConnectionInput): Promise<TestConnectionResponse> => {
    assertDesktop();
    return invoke<TestConnectionResponse>('test_connection', { input });
  },

  keyveilRequest: async (input: KeyveilRequestInput): Promise<KeyveilRequestResponse> => {
    assertDesktop();
    return invoke<KeyveilRequestResponse>('keyveil_request', { input });
  },

  updateTrayStatus: async (input: UpdateTrayStatusInput): Promise<{ ok: boolean }> => {
    if (!isTauriDesktop()) {
      return { ok: false };
    }
    try {
      return await invoke<{ ok: boolean }>('update_tray_status', { input });
    } catch {
      return { ok: false };
    }
  },

  startLiveStream: async (): Promise<{ ok: boolean }> => {
    if (!isTauriDesktop()) {
      return { ok: false };
    }
    return invoke<{ ok: boolean }>('start_live_stream');
  },

  stopLiveStream: async (): Promise<{ ok: boolean }> => {
    if (!isTauriDesktop()) {
      return { ok: false };
    }
    try {
      return await invoke<{ ok: boolean }>('stop_live_stream');
    } catch {
      return { ok: false };
    }
  },

  onLiveEvent: async (handler: (event: LiveEvent) => void): Promise<() => void> => {
    if (!isTauriDesktop()) {
      return () => {};
    }
    const unlisten = await listen<LiveEvent>('keyveil://live-event', (e) => {
      if (e.payload && typeof e.payload === 'object' && typeof e.payload.type === 'string') {
        handler(e.payload);
      }
    });
    return () => {
      unlisten();
    };
  },

  onLiveStatus: async (
    handler: (status: LiveConnectionStatus) => void,
  ): Promise<() => void> => {
    if (!isTauriDesktop()) {
      return () => {};
    }
    const unlisten = await listen<{ status?: string }>('keyveil://live-status', (e) => {
      const s = e.payload?.status;
      if (s === 'live' || s === 'reconnecting' || s === 'disconnected') {
        handler(s);
      }
    });
    return () => {
      unlisten();
    };
  },
};

export const startLiveStream = desktop.startLiveStream;
export const stopLiveStream = desktop.stopLiveStream;
export const onLiveEvent = desktop.onLiveEvent;
export const onLiveStatus = desktop.onLiveStatus;

export function onTrayToggleKillSwitch(handler: () => void): () => void {
  if (!isTauriDesktop()) {
    return () => {};
  }

  let disposed = false;
  let unlisten: UnlistenFn | null = null;

  void listen('keyveil://toggle-kill-switch', () => {
    if (!disposed) {
      handler();
    }
  })
    .then((fn) => {
      if (disposed) {
        fn();
      } else {
        unlisten = fn;
      }
    })
    .catch(() => {
      // Ignore listener setup errors if event bridge unavailable
    });

  return () => {
    disposed = true;
    if (unlisten) {
      unlisten();
      unlisten = null;
    }
  };
}
