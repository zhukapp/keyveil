import { useCallback, useEffect, useState } from 'react';

export type OrgSwitchModifier = 'meta' | 'ctrl' | 'alt' | 'off';

export interface KeybindingPrefs {
  orgSwitchModifier: OrgSwitchModifier;
  enableOrgSwitch: boolean;
  enableDragReorder: boolean;
  enableOpenSettings: boolean;
  enableManualRefresh: boolean;
  enableKillShortcut: boolean;
}

export interface KeybindingLegendItem {
  id: string;
  group: 'workspaces' | 'console' | 'safety';
  label: string;
  description: string;
  keys: string[];
  enabled: boolean;
  note?: string;
}

const STORAGE_KEY = 'keyveil_keybindings_v1';
const CHANGE_EVENT = 'keyveil:keybindings-changed';

export function isMacPlatform(): boolean {
  if (typeof navigator === 'undefined') return true;
  const platform =
    (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData?.platform ??
    navigator.platform ??
    navigator.userAgent ??
    '';
  return /mac|iphone|ipad|ipod/i.test(platform);
}

export function getDefaultKeybindings(): KeybindingPrefs {
  return {
    orgSwitchModifier: isMacPlatform() ? 'meta' : 'ctrl',
    enableOrgSwitch: true,
    enableDragReorder: true,
    enableOpenSettings: true,
    enableManualRefresh: true,
    enableKillShortcut: true,
  };
}

export function readKeybindings(): KeybindingPrefs {
  const defaults = getDefaultKeybindings();
  if (typeof localStorage === 'undefined') return defaults;
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return defaults;
    const parsed = JSON.parse(raw) as Partial<KeybindingPrefs>;
    const mod = parsed.orgSwitchModifier;
    const validMod: OrgSwitchModifier =
      mod === 'meta' || mod === 'ctrl' || mod === 'alt' || mod === 'off'
        ? mod
        : defaults.orgSwitchModifier;
    return {
      orgSwitchModifier: validMod,
      enableOrgSwitch:
        typeof parsed.enableOrgSwitch === 'boolean'
          ? parsed.enableOrgSwitch
          : defaults.enableOrgSwitch,
      enableDragReorder:
        typeof parsed.enableDragReorder === 'boolean'
          ? parsed.enableDragReorder
          : defaults.enableDragReorder,
      enableOpenSettings:
        typeof parsed.enableOpenSettings === 'boolean'
          ? parsed.enableOpenSettings
          : defaults.enableOpenSettings,
      enableManualRefresh:
        typeof parsed.enableManualRefresh === 'boolean'
          ? parsed.enableManualRefresh
          : defaults.enableManualRefresh,
      enableKillShortcut:
        typeof parsed.enableKillShortcut === 'boolean'
          ? parsed.enableKillShortcut
          : defaults.enableKillShortcut,
    };
  } catch {
    return defaults;
  }
}

export function writeKeybindings(next: KeybindingPrefs): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // ignore storage errors
  }
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new Event(CHANGE_EVENT));
  }
}

export function getModifierSymbol(mod: OrgSwitchModifier, mac = isMacPlatform()): string {
  switch (mod) {
    case 'meta':
      return mac ? '⌘' : 'Win';
    case 'ctrl':
      return mac ? '⌃' : 'Ctrl';
    case 'alt':
      return mac ? '⌥' : 'Alt';
    case 'off':
      return '';
  }
}

export function getModifierDisplayName(mod: OrgSwitchModifier, mac = isMacPlatform()): string {
  switch (mod) {
    case 'meta':
      return mac ? 'Command' : 'Meta';
    case 'ctrl':
      return 'Control';
    case 'alt':
      return mac ? 'Option' : 'Alt';
    case 'off':
      return 'Disabled';
  }
}

export function formatOrgShortcut(
  prefs: KeybindingPrefs,
  indexZeroBased: number,
  mac = isMacPlatform(),
): string | null {
  if (!prefs.enableOrgSwitch || prefs.orgSwitchModifier === 'off') return null;
  if (indexZeroBased < 0 || indexZeroBased > 8) return null;
  const sym = getModifierSymbol(prefs.orgSwitchModifier, mac);
  return mac ? `${sym}${indexZeroBased + 1}` : `${sym}+${indexZeroBased + 1}`;
}

export function matchesModifierExact(
  e: Pick<KeyboardEvent, 'metaKey' | 'ctrlKey' | 'altKey' | 'shiftKey'>,
  mod: OrgSwitchModifier,
  options?: { shift?: boolean },
): boolean {
  if (mod === 'off') return false;
  const wantShift = Boolean(options?.shift);
  if (e.shiftKey !== wantShift) return false;
  if (mod === 'meta') return e.metaKey && !e.ctrlKey && !e.altKey;
  if (mod === 'ctrl') return e.ctrlKey && !e.metaKey && !e.altKey;
  if (mod === 'alt') return e.altKey && !e.metaKey && !e.ctrlKey;
  return false;
}

export function matchesPrimaryModifier(
  e: Pick<KeyboardEvent, 'metaKey' | 'ctrlKey' | 'altKey' | 'shiftKey'>,
  options?: { shift?: boolean; mac?: boolean },
): boolean {
  const mac = options?.mac ?? isMacPlatform();
  return matchesModifierExact(e, mac ? 'meta' : 'ctrl', { shift: options?.shift });
}

export function isEditableEventTarget(target: EventTarget | null): boolean {
  const el = target as HTMLElement | null;
  if (!el) return false;
  return (
    el.tagName === 'INPUT' ||
    el.tagName === 'TEXTAREA' ||
    el.tagName === 'SELECT' ||
    el.isContentEditable
  );
}

export function getKeybindingLegend(
  prefs: KeybindingPrefs,
  options?: { isDesktop?: boolean; mac?: boolean },
): KeybindingLegendItem[] {
  const mac = options?.mac ?? isMacPlatform();
  const isDesktop = Boolean(options?.isDesktop);
  const primary = mac ? '⌘' : 'Ctrl';
  const shift = mac ? '⇧' : 'Shift';
  const orgModSym =
    prefs.orgSwitchModifier === 'off'
      ? primary
      : getModifierSymbol(prefs.orgSwitchModifier, mac);
  const orgSwitchActive = prefs.enableOrgSwitch && prefs.orgSwitchModifier !== 'off';
  const reorderModSym =
    prefs.orgSwitchModifier === 'off'
      ? primary
      : getModifierSymbol(prefs.orgSwitchModifier, mac);

  return [
    {
      id: 'org-switch',
      group: 'workspaces',
      label: 'Switch Organization',
      description: 'Jump directly to organizations 1–9 in your custom rail order.',
      keys: [orgModSym, '1–9'],
      enabled: orgSwitchActive,
      note:
        !isDesktop && prefs.orgSwitchModifier === 'meta' && mac
          ? 'Native in Keyveil macOS app (browsers reserve ⌘1–⌘9 for tabs; pick ⌃ Control for browser use).'
          : undefined,
    },
    {
      id: 'org-reorder',
      group: 'workspaces',
      label: 'Reorder Focused Organization',
      description: 'Move the focused organization tile up or down in the left rail (or drag with mouse).',
      keys: [reorderModSym, shift, '↑ / ↓'],
      enabled: prefs.enableDragReorder,
    },
    {
      id: 'open-settings',
      group: 'workspaces',
      label: 'Open Settings & RBAC',
      description: 'Jump straight to Settings & RBAC from any view (press again to return).',
      keys: [primary, ','],
      enabled: prefs.enableOpenSettings,
    },
    {
      id: 'filter-settings',
      group: 'workspaces',
      label: 'Filter Settings Sidebar',
      description: 'Focus the contextual Settings search input while in Settings.',
      keys: ['/'],
      enabled: true,
    },
    {
      id: 'manual-refresh',
      group: 'console',
      label: 'Refresh Workspace Telemetry',
      description: isDesktop
        ? 'Force-sync overview, secrets, routes, and live counts from the server.'
        : 'Force-sync overview, secrets, routes, and live counts without reloading the page.',
      keys: isDesktop ? [primary, 'R'] : [shift, 'R'],
      enabled: prefs.enableManualRefresh,
    },
    {
      id: 'kill-switch',
      group: 'safety',
      label: 'Emergency Kill Switch Dialog',
      description: 'Open the confirmation modal to engage or disengage the global kill switch (Admin).',
      keys: [primary, shift, 'K'],
      enabled: prefs.enableKillShortcut,
    },
    {
      id: 'escape',
      group: 'safety',
      label: 'Dismiss Active Overlay',
      description: 'Close any open modal, popover, mobile drawer, or cancel an active org drag.',
      keys: ['Esc'],
      enabled: true,
    },
  ];
}

export function useKeybindings(): [
  KeybindingPrefs,
  (patch: Partial<KeybindingPrefs>) => void,
  () => void,
] {
  const [prefs, setPrefs] = useState<KeybindingPrefs>(() => readKeybindings());

  useEffect(() => {
    const sync = () => setPrefs(readKeybindings());
    window.addEventListener(CHANGE_EVENT, sync);
    return () => window.removeEventListener(CHANGE_EVENT, sync);
  }, []);

  const update = useCallback((patch: Partial<KeybindingPrefs>) => {
    const next: KeybindingPrefs = { ...readKeybindings(), ...patch };
    writeKeybindings(next);
    setPrefs(next);
  }, []);

  const reset = useCallback(() => {
    const defaults = getDefaultKeybindings();
    writeKeybindings(defaults);
    setPrefs(defaults);
  }, []);

  return [prefs, update, reset];
}
