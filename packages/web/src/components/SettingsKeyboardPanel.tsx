import { useEffect, useMemo, useState } from 'react';
import type { Organization } from '@keyveil/shared';
import {
  Command,
  GripVertical,
  Keyboard,
  RotateCcw,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import {
  formatOrgShortcut,
  getDefaultKeybindings,
  getKeybindingLegend,
  getModifierDisplayName,
  getModifierSymbol,
  isMacPlatform,
  matchesModifierExact,
  matchesPrimaryModifier,
  useKeybindings,
  type OrgSwitchModifier,
} from '../lib/keybindings';
import { isTauriDesktop } from '../lib/desktop';
import { useToast } from './Toast';

interface SettingsKeyboardPanelProps {
  organizations: Organization[];
}

const MODIFIER_OPTIONS: Array<{
  id: OrgSwitchModifier;
  title: string;
  symbol: string;
  hint: string;
  recommended?: boolean;
}> = [
  {
    id: 'meta',
    title: 'Command',
    symbol: '⌘',
    hint: 'Native macOS app default (avoids Option accent keys)',
    recommended: true,
  },
  {
    id: 'ctrl',
    title: 'Control',
    symbol: '⌃',
    hint: 'Ideal in browsers where ⌘1–⌘9 switches browser tabs',
  },
  {
    id: 'alt',
    title: 'Option',
    symbol: '⌥',
    hint: 'Classic alt-key chord for non-macOS layouts',
  },
  {
    id: 'off',
    title: 'Disabled',
    symbol: 'Off',
    hint: 'Disable numeric organization quick-switch chords',
  },
];

function KbdCap({ children, muted = false }: { children: string; muted?: boolean }) {
  return (
    <kbd
      className="inline-flex items-center justify-center min-w-[24px] h-[24px] px-1.5 rounded-md font-mono text-[11px] font-semibold leading-none border select-none"
      style={{
        backgroundColor: muted ? 'var(--kv-inset)' : 'var(--kv-surface-raised)',
        borderColor: muted ? 'var(--kv-border)' : 'var(--kv-border-strong)',
        color: muted ? 'var(--kv-text-muted)' : 'var(--kv-text)',
        boxShadow: muted ? 'none' : '0 1.5px 0 var(--kv-border-strong)',
      }}
    >
      <span className="kv-pill-text">{children}</span>
    </kbd>
  );
}

function ToggleSwitch({
  checked,
  onChange,
  disabled = false,
  label,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  label: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className="relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors disabled:opacity-45 disabled:cursor-not-allowed"
      style={{
        backgroundColor: checked ? 'var(--kv-emerald-soft)' : 'var(--kv-inset)',
        borderColor: checked ? 'var(--kv-emerald)' : 'var(--kv-border-strong)',
      }}
    >
      <span
        className="inline-block h-3.5 w-3.5 rounded-full transition-transform duration-150"
        style={{
          transform: checked ? 'translateX(17px)' : 'translateX(2px)',
          backgroundColor: checked ? 'var(--kv-emerald)' : 'var(--kv-text-muted)',
          boxShadow: checked ? '0 0 8px rgba(16, 185, 129, 0.5)' : undefined,
        }}
      />
    </button>
  );
}

export function SettingsKeyboardPanel({ organizations }: SettingsKeyboardPanelProps) {
  const { pushToast } = useToast();
  const [prefs, updatePrefs, resetPrefs] = useKeybindings();
  const mac = isMacPlatform();
  const isDesktop = isTauriDesktop();

  // Live interactive shortcut tester state
  const [testing, setTesting] = useState(false);
  const [captured, setCaptured] = useState<{
    keys: string[];
    matchedAction: string | null;
  } | null>(null);

  const legend = useMemo(
    () => getKeybindingLegend(prefs, { isDesktop, mac }),
    [prefs, isDesktop, mac],
  );

  const defaults = useMemo(() => getDefaultKeybindings(), []);
  const isDirtyFromDefaults =
    prefs.orgSwitchModifier !== defaults.orgSwitchModifier ||
    prefs.enableOrgSwitch !== defaults.enableOrgSwitch ||
    prefs.enableDragReorder !== defaults.enableDragReorder ||
    prefs.enableOpenSettings !== defaults.enableOpenSettings ||
    prefs.enableManualRefresh !== defaults.enableManualRefresh ||
    prefs.enableKillShortcut !== defaults.enableKillShortcut;

  useEffect(() => {
    if (!testing) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (['Meta', 'Control', 'Alt', 'Shift'].includes(e.key)) return;
      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();

      if (e.key === 'Escape') {
        setCaptured({ keys: ['Esc'], matchedAction: 'Dismiss Active Overlay (exited tester)' });
        setTesting(false);
        return;
      }

      const keys: string[] = [];
      if (e.metaKey) keys.push(mac ? '⌘' : 'Win');
      if (e.ctrlKey) keys.push(mac ? '⌃' : 'Ctrl');
      if (e.altKey) keys.push(mac ? '⌥' : 'Alt');
      if (e.shiftKey) keys.push(mac ? '⇧' : 'Shift');
      const keyLabel =
        e.key === 'ArrowUp'
          ? '↑'
          : e.key === 'ArrowDown'
            ? '↓'
            : e.key === ' '
              ? 'Space'
              : e.key.length === 1
                ? e.key.toUpperCase()
                : e.key;
      keys.push(keyLabel);

      let matchedAction: string | null = null;
      const digit = Number(e.key);
      if (
        prefs.enableOrgSwitch &&
        digit >= 1 &&
        digit <= 9 &&
        matchesModifierExact(e, prefs.orgSwitchModifier)
      ) {
        const org = organizations[digit - 1];
        matchedAction = org
          ? `Switch Organization → ${org.name}`
          : `Switch Organization slot #${digit}`;
      } else if (
        prefs.enableDragReorder &&
        (e.key === 'ArrowUp' || e.key === 'ArrowDown') &&
        matchesModifierExact(
          e,
          prefs.orgSwitchModifier === 'off' ? (mac ? 'meta' : 'ctrl') : prefs.orgSwitchModifier,
          { shift: true },
        )
      ) {
        matchedAction = `Reorder Focused Organization (${e.key === 'ArrowUp' ? 'Up' : 'Down'})`;
      } else if (prefs.enableOpenSettings && e.key === ',' && matchesPrimaryModifier(e, { mac })) {
        matchedAction = 'Open Settings & RBAC';
      } else if (
        prefs.enableKillShortcut &&
        e.key.toLowerCase() === 'k' &&
        matchesPrimaryModifier(e, { mac, shift: true })
      ) {
        matchedAction = 'Open Emergency Kill Switch Dialog';
      } else if (
        prefs.enableManualRefresh &&
        ((isDesktop && e.key.toLowerCase() === 'r' && matchesPrimaryModifier(e, { mac })) ||
          (!isDesktop && e.key === 'R' && e.shiftKey && !e.metaKey && !e.ctrlKey && !e.altKey))
      ) {
        matchedAction = 'Refresh Workspace Telemetry';
      } else if (e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey) {
        matchedAction = 'Filter Settings Sidebar';
      }

      setCaptured({ keys, matchedAction });
    };

    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [testing, prefs, organizations, mac, isDesktop]);

  const groupedLegend: Array<{
    id: 'workspaces' | 'console' | 'safety';
    title: string;
  }> = [
    { id: 'workspaces', title: 'Workspaces & Navigation' },
    { id: 'console', title: 'Console & Telemetry' },
    { id: 'safety', title: 'Safety & Overlays' },
  ];

  return (
    <div className="space-y-5 kv-animate-in">
      {/* Section Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div>
          <div
            className="text-[11px] font-mono uppercase tracking-[0.14em]"
            style={{ color: 'var(--kv-emerald)' }}
          >
            System &amp; App Preferences
          </div>
          <h1 className="text-2xl font-bold tracking-tight mt-0.5" style={{ color: 'var(--kv-text)' }}>
            Keyboard Shortcuts
          </h1>
          <p className="text-xs mt-1 leading-relaxed" style={{ color: 'var(--kv-text-secondary)' }}>
            Configure organization quick-switch modifiers and inspect every active shortcut across
            Keyveil Web and the native macOS Desktop app.
          </p>
        </div>

        {isDirtyFromDefaults && (
          <button
            type="button"
            onClick={() => {
              resetPrefs();
              pushToast('Restored default keyboard shortcuts', 'info');
            }}
            className="kv-btn-secondary text-xs self-start sm:self-auto"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset Defaults
          </button>
        )}
      </div>

      {/* 1. Organization Quick-Switch Modifier Selector */}
      <div className="kv-card p-5 space-y-4">
        <div className="flex items-start justify-between gap-3 flex-wrap">
          <div className="flex items-start gap-2.5">
            <Command className="h-5 w-5 mt-0.5 shrink-0" style={{ color: 'var(--kv-emerald)' }} />
            <div>
              <h2 className="text-sm font-semibold" style={{ color: 'var(--kv-text)' }}>
                Organization Quick-Switch Modifier
              </h2>
              <p className="text-xs mt-0.5" style={{ color: 'var(--kv-text-muted)' }}>
                Press your modifier + <code className="font-mono">1</code>–
                <code className="font-mono">9</code> to jump between organizations in your left rail
                order. Changes take effect immediately.
              </p>
            </div>
          </div>
          <span
            className="px-2.5 py-1 rounded-full border font-mono text-[11px] font-semibold"
            style={{
              backgroundColor:
                prefs.orgSwitchModifier === 'off' || !prefs.enableOrgSwitch
                  ? 'var(--kv-inset)'
                  : 'var(--kv-emerald-soft)',
              borderColor:
                prefs.orgSwitchModifier === 'off' || !prefs.enableOrgSwitch
                  ? 'var(--kv-border)'
                  : 'var(--kv-emerald-border)',
              color:
                prefs.orgSwitchModifier === 'off' || !prefs.enableOrgSwitch
                  ? 'var(--kv-text-muted)'
                  : 'var(--kv-emerald)',
            }}
          >
            <span className="kv-pill-text">
              {prefs.orgSwitchModifier === 'off' || !prefs.enableOrgSwitch
                ? 'Disabled'
                : `${getModifierDisplayName(prefs.orgSwitchModifier, mac)} · ${getModifierSymbol(
                    prefs.orgSwitchModifier,
                    mac,
                  )}1–9`}
            </span>
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
          {MODIFIER_OPTIONS.map((opt) => {
            const active = prefs.orgSwitchModifier === opt.id;
            const displaySym = opt.id === 'off' ? 'Off' : getModifierSymbol(opt.id, mac);
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => {
                  updatePrefs({
                    orgSwitchModifier: opt.id,
                    enableOrgSwitch: opt.id !== 'off',
                  });
                  pushToast(
                    opt.id === 'off'
                      ? 'Organization quick-switch shortcuts disabled'
                      : `Org switch modifier set to ${opt.title} (${displaySym}1–9)`,
                    'success',
                  );
                }}
                className="p-3 rounded-xl border text-left transition-all flex flex-col justify-between gap-2"
                style={{
                  backgroundColor: active ? 'var(--kv-emerald-soft)' : 'var(--kv-inset)',
                  borderColor: active ? 'var(--kv-emerald)' : 'var(--kv-border)',
                  boxShadow: active ? '0 0 0 1px var(--kv-emerald-soft)' : undefined,
                }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className="text-xs font-semibold flex items-center gap-1.5"
                    style={{ color: active ? 'var(--kv-emerald)' : 'var(--kv-text)' }}
                  >
                    {opt.title}
                    {opt.recommended && mac && (
                      <span
                        className="text-[9px] font-mono uppercase px-1.5 py-0.5 rounded"
                        style={{
                          backgroundColor: 'var(--kv-surface)',
                          border: '1px solid var(--kv-emerald-border)',
                          color: 'var(--kv-emerald)',
                        }}
                      >
                        macOS
                      </span>
                    )}
                  </span>
                  <KbdCap muted={!active}>{opt.id === 'off' ? 'Off' : `${displaySym}1`}</KbdCap>
                </div>
                <p className="text-[11px] leading-snug" style={{ color: 'var(--kv-text-muted)' }}>
                  {opt.hint}
                </p>
              </button>
            );
          })}
        </div>

        {/* Live Org Slot Preview */}
        {organizations.length > 0 && (
          <div
            className="rounded-xl p-3 border flex items-center gap-2 flex-wrap"
            style={{ backgroundColor: 'var(--kv-canvas-subtle)', borderColor: 'var(--kv-border)' }}
          >
            <span
              className="text-[10px] font-mono uppercase tracking-wider mr-1"
              style={{ color: 'var(--kv-text-muted)' }}
            >
              Active Rail Map:
            </span>
            {organizations.slice(0, 9).map((org, idx) => {
              const chord = formatOrgShortcut(prefs, idx, mac);
              return (
                <span
                  key={org.id}
                  className="inline-flex items-center gap-1.5 px-2 py-1 rounded-lg border text-xs"
                  style={{
                    backgroundColor: 'var(--kv-surface)',
                    borderColor: 'var(--kv-border)',
                    color: 'var(--kv-text-secondary)',
                  }}
                >
                  <span className="font-medium" style={{ color: 'var(--kv-text)' }}>
                    {org.name}
                  </span>
                  <span
                    className="font-mono text-[10px] px-1 py-0.5 rounded"
                    style={{
                      backgroundColor: chord ? 'var(--kv-emerald-soft)' : 'var(--kv-inset)',
                      color: chord ? 'var(--kv-emerald)' : 'var(--kv-text-muted)',
                    }}
                  >
                    {chord ?? '—'}
                  </span>
                </span>
              );
            })}
          </div>
        )}
      </div>

      {/* 2. Individual Shortcut Switches */}
      <div className="kv-card overflow-hidden">
        <div
          className="px-5 py-3.5 border-b flex items-center gap-2"
          style={{ borderColor: 'var(--kv-border)' }}
        >
          <GripVertical className="h-4 w-4" style={{ color: 'var(--kv-cyan)' }} />
          <h2 className="text-sm font-semibold" style={{ color: 'var(--kv-text)' }}>
            Shortcut &amp; Rail Controls
          </h2>
        </div>

        <div className="divide-y" style={{ borderColor: 'var(--kv-border)' }}>
          <div className="px-5 py-3.5 flex items-center justify-between gap-4">
            <div>
              <div className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
                Numeric Organization Switching
              </div>
              <div className="text-[11.5px] mt-0.5" style={{ color: 'var(--kv-text-muted)' }}>
                Switch organizations with{' '}
                <code className="font-mono">
                  {prefs.orgSwitchModifier === 'off'
                    ? 'modifier'
                    : `${getModifierSymbol(prefs.orgSwitchModifier, mac)}1–9`}
                </code>
                .
              </div>
            </div>
            <ToggleSwitch
              checked={prefs.enableOrgSwitch && prefs.orgSwitchModifier !== 'off'}
              disabled={prefs.orgSwitchModifier === 'off'}
              label="Toggle numeric organization switching"
              onChange={(checked) => updatePrefs({ enableOrgSwitch: checked })}
            />
          </div>

          <div className="px-5 py-3.5 flex items-center justify-between gap-4">
            <div>
              <div className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
                Drag-to-Reorder Organization Rail
              </div>
              <div className="text-[11.5px] mt-0.5" style={{ color: 'var(--kv-text-muted)' }}>
                Drag organization tiles vertically in the left rail or use keyboard arrows while focused.
              </div>
            </div>
            <ToggleSwitch
              checked={prefs.enableDragReorder}
              label="Toggle organization drag-to-reorder"
              onChange={(checked) => updatePrefs({ enableDragReorder: checked })}
            />
          </div>

          <div className="px-5 py-3.5 flex items-center justify-between gap-4">
            <div>
              <div className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
                Open Settings Shortcut ({mac ? '⌘,' : 'Ctrl+,'})
              </div>
              <div className="text-[11.5px] mt-0.5" style={{ color: 'var(--kv-text-muted)' }}>
                Toggle Settings &amp; RBAC from anywhere in the console.
              </div>
            </div>
            <ToggleSwitch
              checked={prefs.enableOpenSettings}
              label="Toggle Open Settings shortcut"
              onChange={(checked) => updatePrefs({ enableOpenSettings: checked })}
            />
          </div>

          <div className="px-5 py-3.5 flex items-center justify-between gap-4">
            <div>
              <div className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
                Telemetry Refresh Shortcut ({isDesktop ? (mac ? '⌘R' : 'Ctrl+R') : 'Shift+R'})
              </div>
              <div className="text-[11.5px] mt-0.5" style={{ color: 'var(--kv-text-muted)' }}>
                Force-refresh overview and active view telemetry without a full page reload.
              </div>
            </div>
            <ToggleSwitch
              checked={prefs.enableManualRefresh}
              label="Toggle telemetry refresh shortcut"
              onChange={(checked) => updatePrefs({ enableManualRefresh: checked })}
            />
          </div>

          <div className="px-5 py-3.5 flex items-center justify-between gap-4">
            <div>
              <div className="text-xs font-semibold flex items-center gap-1.5" style={{ color: 'var(--kv-text)' }}>
                <ShieldAlert className="h-3.5 w-3.5" style={{ color: 'var(--kv-crimson)' }} />
                Emergency Kill Switch Shortcut ({mac ? '⌘⇧K' : 'Ctrl+Shift+K'})
              </div>
              <div className="text-[11.5px] mt-0.5" style={{ color: 'var(--kv-text-muted)' }}>
                Opens the confirmation dialog first (never trips without confirmation; Admin only).
              </div>
            </div>
            <ToggleSwitch
              checked={prefs.enableKillShortcut}
              label="Toggle emergency kill switch shortcut"
              onChange={(checked) => updatePrefs({ enableKillShortcut: checked })}
            />
          </div>
        </div>
      </div>

      {/* 3. Interactive Keybinding Tester */}
      <div
        className="kv-card p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        style={{
          borderColor: testing ? 'var(--kv-emerald)' : 'var(--kv-border)',
          backgroundColor: testing ? 'var(--kv-emerald-soft)' : 'var(--kv-surface)',
        }}
      >
        <div className="flex items-start gap-2.5 min-w-0">
          <Sparkles
            className="h-4 w-4 mt-0.5 shrink-0"
            style={{ color: testing ? 'var(--kv-emerald)' : 'var(--kv-cyan)' }}
          />
          <div className="min-w-0">
            <div className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
              {testing ? 'Listening for any key combo… (press Esc to stop)' : 'Interactive Shortcut Tester'}
            </div>
            <div className="text-[11.5px] mt-0.5 flex items-center gap-2 flex-wrap" style={{ color: 'var(--kv-text-secondary)' }}>
              {captured ? (
                <>
                  <span className="inline-flex items-center gap-1">
                    {captured.keys.map((k, idx) => (
                      <KbdCap key={`${k}-${idx}`}>{k}</KbdCap>
                    ))}
                  </span>
                  <span
                    className="font-mono text-[11px]"
                    style={{
                      color: captured.matchedAction ? 'var(--kv-emerald)' : 'var(--kv-text-muted)',
                    }}
                  >
                    {captured.matchedAction ?? 'Not bound to a Keyveil action'}
                  </span>
                </>
              ) : (
                <span>Click Test Shortcut, then press a chord to see which Keyveil action it triggers.</span>
              )}
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={() => {
            setTesting((prev) => !prev);
            if (!testing) setCaptured(null);
          }}
          className={testing ? 'kv-btn-primary text-xs shrink-0' : 'kv-btn-secondary text-xs shrink-0'}
        >
          <Keyboard className="h-3.5 w-3.5" />
          {testing ? 'Stop Testing' : 'Test Shortcut'}
        </button>
      </div>

      {/* 4. Complete Keybinding Legend */}
      <div className="kv-card overflow-hidden">
        <div
          className="px-5 py-3.5 border-b flex items-center justify-between gap-2"
          style={{ borderColor: 'var(--kv-border)' }}
        >
          <div className="flex items-center gap-2">
            <Keyboard className="h-4 w-4" style={{ color: 'var(--kv-emerald)' }} />
            <h2 className="text-sm font-semibold" style={{ color: 'var(--kv-text)' }}>
              Complete Keybinding Legend
            </h2>
          </div>
          <span className="text-[10.5px] font-mono" style={{ color: 'var(--kv-text-muted)' }}>
            {legend.filter((l) => l.enabled).length} of {legend.length} active
          </span>
        </div>

        <div className="divide-y" style={{ borderColor: 'var(--kv-border)' }}>
          {groupedLegend.map((group) => {
            const items = legend.filter((item) => item.group === group.id);
            return (
              <div key={group.id} className="p-4 space-y-2.5">
                <div
                  className="text-[10px] font-mono font-semibold uppercase tracking-[0.14em]"
                  style={{ color: 'var(--kv-text-muted)' }}
                >
                  {group.title}
                </div>
                <div className="space-y-2">
                  {items.map((item) => (
                    <div
                      key={item.id}
                      className="rounded-xl px-3.5 py-2.5 border flex items-center justify-between gap-3"
                      style={{
                        backgroundColor: 'var(--kv-inset)',
                        borderColor: 'var(--kv-border)',
                        opacity: item.enabled ? 1 : 0.55,
                      }}
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-semibold flex items-center gap-2" style={{ color: 'var(--kv-text)' }}>
                          <span>{item.label}</span>
                          {!item.enabled && (
                            <span
                              className="text-[9.5px] font-mono uppercase px-1.5 py-0.5 rounded"
                              style={{
                                backgroundColor: 'var(--kv-surface)',
                                color: 'var(--kv-text-muted)',
                              }}
                            >
                              Off
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] mt-0.5 leading-snug" style={{ color: 'var(--kv-text-muted)' }}>
                          {item.description}
                        </div>
                        {item.note && (
                          <div className="text-[10.5px] mt-1 font-mono" style={{ color: 'var(--kv-cyan)' }}>
                            {item.note}
                          </div>
                        )}
                      </div>
                      <div className="flex items-center gap-1 shrink-0">
                        {item.keys.map((key, idx) => (
                          <KbdCap key={`${item.id}-${idx}`} muted={!item.enabled}>
                            {key}
                          </KbdCap>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
