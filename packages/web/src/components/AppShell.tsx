import { useEffect, useRef, useState, type ReactNode } from 'react';
import type {
  LiveConnectionStatus,
  Organization,
  Project,
  SystemState,
  UserSummary,
} from '@keyveil/shared';
import {
  Activity,
  Bot,
  Building2,
  Check,
  CheckSquare,
  ChevronDown,
  FolderGit2,
  GitBranch,
  KeyRound,
  LogOut,
  Menu,
  Moon,
  Power,
  RefreshCw,
  ScrollText,
  Server,
  Settings,
  ShieldAlert,
  SlidersHorizontal,
  Sun,
  X,
} from 'lucide-react';
import { KeyveilLogo } from './Logo';
import { RoleBadge } from './Badges';
import { ConfirmDialog } from './Modal';
import type { DesktopServerProfile } from '../lib/desktop';
import type { ThemeMode } from '../lib/theme';

export type NavSection =
  | 'overview'
  | 'secrets'
  | 'routes'
  | 'agents'
  | 'approvals'
  | 'audit'
  | 'migrations'
  | 'settings';

interface AppShellProps {
  activeNav: NavSection;
  onSelectNav: (nav: NavSection) => void;
  user: UserSummary;
  system: SystemState | null;
  organizations: Organization[];
  selectedOrgId: string;
  onSelectOrg: (orgId: string) => void;
  projects: Project[];
  selectedProjectId: string;
  onSelectProject: (projectId: string) => void;
  selectedEnv: string;
  onSelectEnv: (env: string) => void;
  pendingApprovalsCount: number;
  degradedSecretsCount: number;
  theme: ThemeMode;
  onToggleTheme: () => void;
  onToggleKillSwitch: (nextState: boolean) => Promise<void>;
  onLogout: () => Promise<void>;
  isDesktop?: boolean;
  desktopProfiles?: DesktopServerProfile[];
  activeDesktopProfile?: DesktopServerProfile | null;
  onSwitchDesktopProfile?: (profile: DesktopServerProfile) => void;
  onOpenDesktopConnections?: () => void;
  trayKillSwitchTrigger?: number;
  liveStatus?: LiveConnectionStatus;
  onManualRefresh?: () => void;
  refreshing?: boolean;
  children: ReactNode;
}

const NAV_ITEMS: Array<{
  id: NavSection;
  label: string;
  icon: typeof Activity;
  group: 'core' | 'governance' | 'ops';
}> = [
  { id: 'overview', label: 'Overview', icon: Activity, group: 'core' },
  { id: 'secrets', label: 'Secrets Vault', icon: KeyRound, group: 'core' },
  { id: 'routes', label: 'Routes & Policies', icon: GitBranch, group: 'core' },
  { id: 'agents', label: 'Agents & Tokens', icon: Bot, group: 'core' },
  { id: 'approvals', label: 'Approvals', icon: CheckSquare, group: 'governance' },
  { id: 'audit', label: 'Audit & Webhooks', icon: ScrollText, group: 'governance' },
  { id: 'migrations', label: 'Migration Planner', icon: FolderGit2, group: 'ops' },
  { id: 'settings', label: 'Settings & RBAC', icon: Settings, group: 'ops' },
];

function extractHostLabel(url: string): string {
  try {
    const parsed = new URL(url);
    return parsed.host;
  } catch {
    return url.replace(/^https?:\/\//, '');
  }
}

export function AppShell({
  activeNav,
  onSelectNav,
  user,
  system,
  organizations,
  selectedOrgId,
  onSelectOrg,
  projects,
  selectedProjectId,
  onSelectProject,
  selectedEnv,
  onSelectEnv,
  pendingApprovalsCount,
  degradedSecretsCount,
  theme,
  onToggleTheme,
  onToggleKillSwitch,
  onLogout,
  isDesktop = false,
  desktopProfiles = [],
  activeDesktopProfile = null,
  onSwitchDesktopProfile,
  onOpenDesktopConnections,
  trayKillSwitchTrigger = 0,
  liveStatus = 'disconnected',
  onManualRefresh,
  refreshing = false,
  children,
}: AppShellProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [killConfirmOpen, setKillConfirmOpen] = useState(false);
  const [killBusy, setKillBusy] = useState(false);
  const [serverMenuOpen, setServerMenuOpen] = useState(false);
  const serverMenuRef = useRef<HTMLDivElement | null>(null);

  const isKillOn = Boolean(system?.globalKillSwitch);
  const isAdmin = user.role === 'admin';
  const currentProject = projects.find((p) => p.id === selectedProjectId) ?? projects[0];
  const environments =
    currentProject?.environments?.length ? currentProject.environments : ['dev', 'staging', 'prod'];

  // Open kill switch confirmation dialog when triggered from macOS Menu Bar tray
  useEffect(() => {
    if (trayKillSwitchTrigger > 0 && isAdmin) {
      setKillConfirmOpen(true);
    }
  }, [trayKillSwitchTrigger, isAdmin]);

  // Close server switcher popover on outside click / Escape
  useEffect(() => {
    if (!serverMenuOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (serverMenuRef.current && !serverMenuRef.current.contains(e.target as Node)) {
        setServerMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setServerMenuOpen(false);
    };
    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [serverMenuOpen]);

  const handleConfirmKill = async () => {
    setKillBusy(true);
    try {
      await onToggleKillSwitch(!isKillOn);
      setKillConfirmOpen(false);
    } finally {
      setKillBusy(false);
    }
  };

  const renderNavGroup = (group: 'core' | 'governance' | 'ops', title: string) => {
    const items = NAV_ITEMS.filter((i) => i.group === group);
    return (
      <div className="mb-5">
        <div
          className="px-3 mb-1.5 text-[10px] font-mono font-semibold uppercase tracking-[0.14em]"
          style={{ color: 'var(--kv-text-muted)' }}
        >
          {title}
        </div>
        <div className="space-y-0.5">
          {items.map((item) => {
            const Icon = item.icon;
            const active = activeNav === item.id;
            const badge =
              item.id === 'approvals' && pendingApprovalsCount > 0
                ? { count: pendingApprovalsCount, tone: 'amber' as const }
                : item.id === 'secrets' && degradedSecretsCount > 0
                  ? { count: degradedSecretsCount, tone: 'crimson' as const }
                  : null;

            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelectNav(item.id);
                  setMobileMenuOpen(false);
                }}
                className="w-full flex items-center justify-between gap-2.5 px-3 py-2 rounded-lg text-[13.5px] font-medium transition-all text-left"
                style={{
                  backgroundColor: active ? 'var(--kv-emerald-soft)' : 'transparent',
                  color: active ? 'var(--kv-emerald)' : 'var(--kv-text-secondary)',
                  border: active ? '1px solid var(--kv-emerald-border)' : '1px solid transparent',
                }}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className="h-4 w-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </span>
                {badge && (
                  <span
                    className="px-1.5 py-0.5 rounded-full text-[10px] font-mono font-semibold kv-tabular leading-none"
                    style={{
                      backgroundColor:
                        badge.tone === 'amber' ? 'var(--kv-amber-soft)' : 'var(--kv-crimson-soft)',
                      border: `1px solid ${
                        badge.tone === 'amber'
                          ? 'var(--kv-amber-border)'
                          : 'var(--kv-crimson-border)'
                      }`,
                      color:
                        badge.tone === 'amber' ? 'var(--kv-amber)' : 'var(--kv-crimson)',
                    }}
                  >
                    {badge.count}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>
    );
  };

  const sidebarContent = (
    <div className="flex flex-col h-full min-h-0">
      {/* macOS Overlay titlebar clearance + drag region */}
      {isDesktop && !isKillOn && (
        <div data-tauri-drag-region className="pt-8 shrink-0 select-none" />
      )}

      <div
        data-tauri-drag-region={isDesktop ? '' : undefined}
        className="h-14 px-4 flex items-center justify-between border-b shrink-0"
        style={{ borderColor: 'var(--kv-border)' }}
      >
        <button
          type="button"
          onClick={() => onSelectNav('overview')}
          className="flex items-center gap-2.5 text-left"
        >
          <KeyveilLogo size={28} />
          <div>
            <div
              className="text-sm font-bold tracking-tight leading-none flex items-center gap-1.5"
              style={{ color: 'var(--kv-text)' }}
            >
              KEYVEIL
              <span
                className="text-[9px] font-mono font-semibold px-1.5 py-0.5 rounded"
                style={{
                  backgroundColor: 'var(--kv-surface-raised)',
                  border: '1px solid var(--kv-border-strong)',
                  color: 'var(--kv-cyan)',
                }}
              >
                v{system?.version ?? '1.0'}
              </span>
            </div>
            <div
              className="text-[10px] font-mono tracking-wider uppercase mt-0.5"
              style={{ color: 'var(--kv-text-muted)' }}
            >
              {isDesktop ? 'Desktop Console' : 'Zero-Exposure Vault'}
            </div>
          </div>
        </button>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          className="lg:hidden p-1.5 rounded-lg"
          style={{ color: 'var(--kv-text-muted)' }}
          aria-label="Close navigation"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Desktop Multi-Server Switcher (custom single-chevron popover) */}
      {isDesktop && activeDesktopProfile && (
        <div
          ref={serverMenuRef}
          className="px-3 pt-3 pb-2 border-b relative shrink-0"
          style={{ borderColor: 'var(--kv-border)' }}
        >
          <button
            type="button"
            onClick={() => setServerMenuOpen((open) => !open)}
            className="w-full rounded-xl px-2.5 py-2 border flex items-center justify-between gap-2 text-left transition-colors"
            style={{
              backgroundColor: 'var(--kv-inset)',
              borderColor: serverMenuOpen ? 'var(--kv-emerald)' : 'var(--kv-border-strong)',
            }}
            aria-expanded={serverMenuOpen}
            aria-haspopup="menu"
          >
            <div className="flex items-center gap-2 min-w-0">
              <span
                className="h-2 w-2 rounded-full shrink-0"
                style={{ backgroundColor: 'var(--kv-emerald)' }}
              />
              <div className="min-w-0">
                <div
                  className="text-xs font-semibold truncate leading-tight"
                  style={{ color: 'var(--kv-text)' }}
                >
                  {activeDesktopProfile.name}
                </div>
                <div
                  className="text-[10px] font-mono truncate mt-0.5"
                  style={{ color: 'var(--kv-text-muted)' }}
                >
                  {extractHostLabel(activeDesktopProfile.serverUrl)}
                </div>
              </div>
            </div>
            <ChevronDown
              className={`h-3.5 w-3.5 shrink-0 transition-transform ${
                serverMenuOpen ? 'rotate-180' : ''
              }`}
              style={{ color: 'var(--kv-text-muted)' }}
            />
          </button>

          {serverMenuOpen && (
            <div
              role="menu"
              className="kv-modal-in absolute left-3 right-3 top-full mt-1.5 z-50 rounded-xl border p-1.5 space-y-0.5"
              style={{
                backgroundColor: 'var(--kv-surface)',
                borderColor: 'var(--kv-border-strong)',
                boxShadow: 'var(--kv-shadow)',
              }}
            >
              <div
                className="px-2 py-1 text-[10px] font-mono uppercase tracking-wider"
                style={{ color: 'var(--kv-text-muted)' }}
              >
                Connected Nodes
              </div>
              <div className="max-h-48 overflow-y-auto space-y-0.5">
                {desktopProfiles.map((prof) => {
                  const isCurrent = prof.id === activeDesktopProfile.id;
                  return (
                    <button
                      key={prof.id}
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setServerMenuOpen(false);
                        if (!isCurrent) onSwitchDesktopProfile?.(prof);
                      }}
                      className="w-full px-2 py-1.5 rounded-lg flex items-center justify-between gap-2 text-left transition-colors"
                      style={{
                        backgroundColor: isCurrent ? 'var(--kv-emerald-soft)' : 'transparent',
                        color: isCurrent ? 'var(--kv-emerald)' : 'var(--kv-text)',
                      }}
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-medium truncate">{prof.name}</div>
                        <div
                          className="text-[10px] font-mono truncate"
                          style={{ color: 'var(--kv-text-muted)' }}
                        >
                          {extractHostLabel(prof.serverUrl)}
                        </div>
                      </div>
                      {isCurrent && <Check className="h-3.5 w-3.5 shrink-0" />}
                    </button>
                  );
                })}
              </div>
              <div className="my-1 border-t" style={{ borderColor: 'var(--kv-border)' }} />
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setServerMenuOpen(false);
                  onOpenDesktopConnections?.();
                }}
                className="w-full px-2 py-1.5 rounded-lg flex items-center gap-2 text-xs font-medium transition-colors"
                style={{ color: 'var(--kv-cyan)' }}
              >
                <SlidersHorizontal className="h-3.5 w-3.5 shrink-0" />
                Manage Servers…
              </button>
            </div>
          )}
        </div>
      )}

      <nav className="flex-1 min-h-0 overflow-y-auto px-3 py-4">
        {renderNavGroup('core', 'Vault & Data Plane')}
        {renderNavGroup('governance', 'Governance & Audit')}
        {renderNavGroup('ops', 'Migration & Console')}
      </nav>

      <div
        className="p-3 border-t shrink-0"
        style={{ borderColor: 'var(--kv-border)', backgroundColor: 'var(--kv-canvas-subtle)' }}
      >
        <div
          className="rounded-lg p-2.5 text-xs"
          style={{
            backgroundColor: isKillOn ? 'var(--kv-crimson-soft)' : 'var(--kv-surface)',
            border: `1px solid ${isKillOn ? 'var(--kv-crimson-border)' : 'var(--kv-border)'}`,
          }}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] uppercase tracking-wider" style={{ color: 'var(--kv-text-muted)' }}>
              Proxy Status
            </span>
            <span className="flex items-center gap-1.5 text-[11px] font-mono font-semibold">
              <span
                className={`h-2 w-2 rounded-full ${isKillOn ? '' : 'animate-pulse'}`}
                style={{ backgroundColor: isKillOn ? 'var(--kv-crimson)' : 'var(--kv-emerald)' }}
              />
              <span style={{ color: isKillOn ? 'var(--kv-crimson)' : 'var(--kv-emerald)' }}>
                {isKillOn ? 'HALTED' : 'ARMED'}
              </span>
            </span>
          </div>
          <div
            className="mt-1.5 flex items-center justify-between text-[11px] font-mono"
            style={{ color: 'var(--kv-text-secondary)' }}
          >
            <span>KEK Ring</span>
            <span style={{ color: 'var(--kv-cyan)' }}>
              {system?.activeMasterKeyVersion ?? 'v1'} ({system?.masterKeyVersions?.length ?? 1})
            </span>
          </div>
        </div>
      </div>
    </div>
  );

  return (
    <div className="h-screen overflow-hidden flex flex-col kv-canvas-bg">
      {isKillOn && (
        <div
          data-tauri-drag-region={isDesktop ? '' : undefined}
          className={`kv-killswitch-stripes shrink-0 text-white py-2.5 flex items-center justify-between gap-3 flex-wrap shadow-lg z-40 ${
            isDesktop ? 'pl-20 pr-4 pt-2.5' : 'px-4'
          }`}
        >
          <div className="flex items-center gap-2.5 text-xs sm:text-sm font-semibold tracking-tight">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            <span>
              EMERGENCY KILL SWITCH ENGAGED — All Keyveil data-plane proxy traffic (
              <code className="font-mono bg-black/25 px-1 py-0.5 rounded">/r/*</code> &amp;{' '}
              <code className="font-mono bg-black/25 px-1 py-0.5 rounded">/v1/proxy</code>) is
              blocked with 503.
            </span>
          </div>
          {isAdmin && (
            <button
              type="button"
              onClick={() => setKillConfirmOpen(true)}
              className="px-3 py-1 rounded-md text-xs font-semibold bg-white text-red-700 hover:bg-red-50 transition-colors"
            >
              Disengage Kill Switch
            </button>
          )}
        </div>
      )}

      <div className="flex-1 flex min-h-0 overflow-hidden">
        {/* Desktop Sidebar */}
        <aside
          className="hidden lg:flex lg:flex-col w-64 shrink-0 border-r h-full overflow-hidden"
          style={{
            backgroundColor: 'var(--kv-surface)',
            borderColor: 'var(--kv-border)',
          }}
        >
          {sidebarContent}
        </aside>

        {/* Mobile Drawer Sidebar */}
        {mobileMenuOpen && (
          <div
            className="fixed inset-0 z-50 lg:hidden flex"
            style={{ backgroundColor: 'var(--kv-overlay)' }}
            onMouseDown={(e) => {
              if (e.target === e.currentTarget) setMobileMenuOpen(false);
            }}
          >
            <aside
              className="w-68 max-w-[85vw] h-full border-r overflow-hidden"
              style={{
                backgroundColor: 'var(--kv-surface)',
                borderColor: 'var(--kv-border-strong)',
              }}
            >
              {sidebarContent}
            </aside>
          </div>
        )}

        {/* Main Column */}
        <div className="flex-1 flex flex-col min-w-0 min-h-0 overflow-y-auto">
          {/* Topbar */}
          <header
            data-tauri-drag-region={isDesktop ? '' : undefined}
            className={`px-4 sm:px-6 border-b flex items-center justify-between gap-3 sticky top-0 z-30 shrink-0 backdrop-blur-md ${
              isDesktop && !isKillOn ? 'h-16 pt-2' : 'h-14'
            }`}
            style={{
              backgroundColor: 'color-mix(in srgb, var(--kv-surface) 88%, transparent)',
              borderColor: 'var(--kv-border)',
            }}
          >
            <div className="flex items-center gap-2.5 min-w-0">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                className={`lg:hidden p-1.5 rounded-lg border ${isDesktop && !isKillOn ? 'ml-14' : ''}`}
                style={{
                  borderColor: 'var(--kv-border-strong)',
                  color: 'var(--kv-text-secondary)',
                }}
                aria-label="Open navigation menu"
              >
                <Menu className="h-4 w-4" />
              </button>

              {/* Organization / Project / Environment Hierarchy Switcher */}
              <div className="flex items-center gap-1.5 min-w-0">
                <div
                  className="inline-flex items-center gap-1.5 rounded-lg pl-2 pr-0.5 border max-w-[165px] sm:max-w-[195px]"
                  style={{
                    backgroundColor: 'var(--kv-inset)',
                    borderColor: 'var(--kv-border-strong)',
                  }}
                >
                  <Building2
                    className="h-3.5 w-3.5 shrink-0"
                    style={{ color: 'var(--kv-emerald)' }}
                  />
                  <label htmlFor="kv-org-select" className="sr-only">
                    Active Organization
                  </label>
                  <select
                    id="kv-org-select"
                    value={selectedOrgId}
                    onChange={(e) => onSelectOrg(e.target.value)}
                    className="kv-select-bare text-xs sm:text-[13px] font-medium py-1.5 truncate max-w-full"
                    style={{ color: 'var(--kv-text)' }}
                  >
                    {organizations.map((org) => (
                      <option key={org.id} value={org.id}>
                        {org.name}
                      </option>
                    ))}
                  </select>
                </div>

                <span
                  className="text-xs font-mono select-none hidden sm:inline"
                  style={{ color: 'var(--kv-text-muted)' }}
                >
                  /
                </span>

                <label htmlFor="kv-project-select" className="sr-only">
                  Active Project
                </label>
                <select
                  id="kv-project-select"
                  value={selectedProjectId}
                  disabled={projects.length === 0}
                  onChange={(e) => onSelectProject(e.target.value)}
                  className="kv-input w-auto text-xs sm:text-[13px] font-medium py-1.5 max-w-[155px] sm:max-w-[195px] truncate disabled:opacity-60"
                >
                  {projects.length === 0 ? (
                    <option value="">No projects</option>
                  ) : (
                    projects.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))
                  )}
                </select>

                {/* Environment Selector */}
                <div
                  className="hidden sm:inline-flex items-center rounded-lg p-0.5 border"
                  style={{
                    backgroundColor: 'var(--kv-inset)',
                    borderColor: 'var(--kv-border-strong)',
                  }}
                  role="group"
                  aria-label="Active Environment"
                >
                  {environments.map((env) => {
                    const active = selectedEnv === env;
                    const envColor =
                      env === 'prod'
                        ? 'var(--kv-crimson)'
                        : env === 'staging'
                          ? 'var(--kv-amber)'
                          : 'var(--kv-cyan)';
                    return (
                      <button
                        key={env}
                        type="button"
                        onClick={() => onSelectEnv(env)}
                        className="px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold uppercase tracking-wider transition-all"
                        style={{
                          backgroundColor: active ? 'var(--kv-surface-raised)' : 'transparent',
                          color: active ? envColor : 'var(--kv-text-muted)',
                          border: active
                            ? '1px solid var(--kv-border-strong)'
                            : '1px solid transparent',
                        }}
                      >
                        {env}
                      </button>
                    );
                  })}
                </div>

                <select
                  aria-label="Active Environment"
                  value={selectedEnv}
                  onChange={(e) => onSelectEnv(e.target.value)}
                  className="sm:hidden kv-input w-auto text-xs font-mono uppercase py-1.5"
                  style={{ color: 'var(--kv-cyan)' }}
                >
                  {environments.map((env) => (
                    <option key={env} value={env}>
                      {env}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {/* Live SSE Status Pill + Quick Refresh */}
              <div className="flex items-center gap-1.5">
                <span
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-[11px] font-mono font-semibold tracking-wider border select-none"
                  style={{
                    backgroundColor:
                      liveStatus === 'live'
                        ? 'var(--kv-emerald-soft)'
                        : liveStatus === 'reconnecting'
                          ? 'var(--kv-amber-soft)'
                          : 'var(--kv-surface-raised)',
                    borderColor:
                      liveStatus === 'live'
                        ? 'var(--kv-emerald-border)'
                        : liveStatus === 'reconnecting'
                          ? 'var(--kv-amber-border)'
                          : 'var(--kv-border-strong)',
                    color:
                      liveStatus === 'live'
                        ? 'var(--kv-emerald)'
                        : liveStatus === 'reconnecting'
                          ? 'var(--kv-amber)'
                          : 'var(--kv-text-muted)',
                  }}
                  title={
                    liveStatus === 'live'
                      ? 'Real-time SSE stream connected'
                      : liveStatus === 'reconnecting'
                        ? 'Reconnecting to real-time SSE stream…'
                        : 'Live stream disconnected — polling fallback active'
                  }
                >
                  <span
                    className={`h-2 w-2 rounded-full shrink-0 ${
                      liveStatus === 'disconnected' ? '' : 'animate-pulse'
                    }`}
                    style={{
                      backgroundColor:
                        liveStatus === 'live'
                          ? 'var(--kv-emerald)'
                          : liveStatus === 'reconnecting'
                            ? 'var(--kv-amber)'
                            : 'var(--kv-text-muted)',
                    }}
                  />
                  <span className="hidden sm:inline">
                    {liveStatus === 'live'
                      ? 'LIVE'
                      : liveStatus === 'reconnecting'
                        ? 'RECONNECTING'
                        : 'OFFLINE'}
                  </span>
                </span>

                {onManualRefresh && (
                  <button
                    type="button"
                    onClick={onManualRefresh}
                    disabled={refreshing}
                    className="p-2 rounded-lg border transition-colors disabled:opacity-50"
                    style={{
                      backgroundColor: 'var(--kv-surface-raised)',
                      borderColor: 'var(--kv-border-strong)',
                      color: 'var(--kv-text-secondary)',
                    }}
                    title="Refresh workspace telemetry"
                    aria-label="Refresh workspace telemetry"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
                  </button>
                )}
              </div>

              {/* Emergency Kill Switch */}
              <button
                type="button"
                disabled={!isAdmin}
                onClick={() => setKillConfirmOpen(true)}
                title={
                  isAdmin
                    ? isKillOn
                      ? 'Disengage global emergency kill switch'
                      : 'Engage global emergency kill switch'
                    : 'Admin role required to toggle global kill switch'
                }
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-mono font-semibold transition-all disabled:opacity-45 disabled:cursor-not-allowed"
                style={{
                  backgroundColor: isKillOn ? 'var(--kv-crimson)' : 'var(--kv-crimson-soft)',
                  border: `1px solid ${isKillOn ? 'var(--kv-crimson)' : 'var(--kv-crimson-border)'}`,
                  color: isKillOn ? '#ffffff' : 'var(--kv-crimson)',
                }}
              >
                <Power className="h-3.5 w-3.5" />
                <span className="hidden md:inline">
                  {isKillOn ? 'KILL SWITCH: ON' : 'KILL SWITCH'}
                </span>
              </button>

              {/* Theme Toggle */}
              <button
                type="button"
                onClick={onToggleTheme}
                className="p-2 rounded-lg border transition-colors"
                style={{
                  backgroundColor: 'var(--kv-surface-raised)',
                  borderColor: 'var(--kv-border-strong)',
                  color: 'var(--kv-text-secondary)',
                }}
                title={`Switch to ${theme === 'dark' ? 'Light' : 'Dark'} theme`}
                aria-label="Toggle color theme"
              >
                {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
              </button>

              {/* User Role + Sign Out / Manage Servers */}
              <div
                className="hidden sm:flex items-center gap-2 pl-2.5 ml-1 border-l"
                style={{ borderColor: 'var(--kv-border)' }}
              >
                <div className="text-right leading-tight hidden xl:block">
                  <div className="text-xs font-medium" style={{ color: 'var(--kv-text)' }}>
                    {user.name}
                  </div>
                  <div className="text-[11px] font-mono" style={{ color: 'var(--kv-text-muted)' }}>
                    {user.email}
                  </div>
                </div>
                <RoleBadge role={user.role} />
              </div>

              {isDesktop ? (
                <button
                  type="button"
                  onClick={() => onOpenDesktopConnections?.()}
                  className="p-2 rounded-lg border transition-colors"
                  style={{
                    backgroundColor: 'var(--kv-surface-raised)',
                    borderColor: 'var(--kv-border-strong)',
                    color: 'var(--kv-text-secondary)',
                  }}
                  title="Manage server connections"
                  aria-label="Manage server connections"
                >
                  <Server className="h-4 w-4" />
                </button>
              ) : (
                <button
                  type="button"
                  onClick={onLogout}
                  className="p-2 rounded-lg border transition-colors"
                  style={{
                    backgroundColor: 'var(--kv-surface-raised)',
                    borderColor: 'var(--kv-border-strong)',
                    color: 'var(--kv-text-secondary)',
                  }}
                  title="Sign out"
                  aria-label="Sign out"
                >
                  <LogOut className="h-4 w-4" />
                </button>
              )}
            </div>
          </header>

          {/* Page Content */}
          <main className="flex-1 p-4 sm:p-6 lg:p-7 max-w-[1440px] w-full mx-auto">
            {children}
          </main>
        </div>
      </div>

      <ConfirmDialog
        open={killConfirmOpen}
        onClose={() => setKillConfirmOpen(false)}
        onConfirm={handleConfirmKill}
        busy={killBusy}
        danger={!isKillOn}
        title={isKillOn ? 'Disengage Global Kill Switch?' : 'Engage Global Emergency Kill Switch?'}
        description={
          isKillOn
            ? 'Resumes Keyveil data-plane proxy traffic across all active routes and agent grants immediately.'
            : 'Immediately blocks ALL data-plane proxy calls (/r/:slug/* and /v1/proxy) across every project, route, and AI agent with HTTP 503. Control-plane access remains available for incident response.'
        }
        confirmLabel={isKillOn ? 'Resume Proxy Traffic' : 'Engage Kill Switch Now'}
      />
    </div>
  );
}
