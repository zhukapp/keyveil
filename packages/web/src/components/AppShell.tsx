import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent as ReactKeyboardEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from 'react';
import type {
  LiveConnectionStatus,
  Organization,
  Project,
  SystemState,
  UserSummary,
} from '@keyveil/shared';
import {
  Activity,
  ArrowLeft,
  Bot,
  Building2,
  Check,
  CheckSquare,
  ChevronDown,
  ChevronUp,
  FolderGit2,
  FolderPlus,
  GitBranch,
  Globe,
  Keyboard,
  KeyRound,
  Laptop,
  LogOut,
  Menu,
  Moon,
  Plus,
  Power,
  RefreshCw,
  ScrollText,
  Search,
  Server,
  Settings,
  ShieldAlert,
  SlidersHorizontal,
  Sun,
  Users,
  X,
} from 'lucide-react';
import { KeyveilLogo } from './Logo';
import { RoleBadge } from './Badges';
import { ConfirmDialog } from './Modal';
import type { DesktopServerProfile } from '../lib/desktop';
import {
  formatOrgShortcut,
  getModifierDisplayName,
  getModifierSymbol,
  isEditableEventTarget,
  isMacPlatform,
  matchesModifierExact,
  matchesPrimaryModifier,
  useKeybindings,
} from '../lib/keybindings';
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

export type SettingsSection =
  | 'organizations'
  | 'projects'
  | 'tokens'
  | 'users'
  | 'crypto'
  | 'runtime'
  | 'shortcuts';

export interface SettingsSidebarCounts {
  operatorTokens?: number;
  users?: number;
}

export interface SidebarNavCounts {
  secrets?: number;
  routes?: number;
  agents?: number;
  activeGrants?: number;
  migrationApps?: number;
  globalApprovals?: number;
  globalAuditEntries?: number;
  globalWebhooks?: number;
}

interface AppShellProps {
  activeNav: NavSection;
  onSelectNav: (nav: NavSection) => void;
  user: UserSummary;
  system: SystemState | null;
  organizations: Organization[];
  selectedOrgId: string;
  onSelectOrg: (orgId: string) => void;
  onReorderOrganizations?: (orderedIds: string[]) => void;
  projects: Project[];
  allProjects?: Project[];
  selectedProjectId: string;
  onSelectProject: (projectId: string) => void;
  selectedEnv: string;
  onSelectEnv: (env: string) => void;
  pendingApprovalsCount: number;
  degradedSecretsCount: number;
  navCounts?: SidebarNavCounts;
  activeSettingsSection?: SettingsSection;
  onSelectSettingsSection?: (section: SettingsSection) => void;
  onExitSettings?: () => void;
  settingsCounts?: SettingsSidebarCounts;
  theme: ThemeMode;
  onToggleTheme: () => void;
  onToggleKillSwitch: (nextState: boolean) => Promise<void>;
  onLogout: () => Promise<void>;
  onCreateOrganization?: () => void;
  onCreateProject?: () => void;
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

const PROJECT_NAV_ITEMS: Array<{
  id: NavSection;
  label: string;
  icon: typeof Activity;
}> = [
  { id: 'overview', label: 'Overview', icon: Activity },
  { id: 'secrets', label: 'Secrets Vault', icon: KeyRound },
  { id: 'routes', label: 'Routes & Policies', icon: GitBranch },
  { id: 'agents', label: 'Agents & Tokens', icon: Bot },
  { id: 'migrations', label: 'Migration Planner', icon: FolderGit2 },
];

const GLOBAL_NAV_META: Array<{
  id: NavSection;
  label: string;
  icon: typeof Activity;
}> = [
  { id: 'approvals', label: 'Approvals', icon: CheckSquare },
  { id: 'audit', label: 'Audit & Webhooks', icon: ScrollText },
  { id: 'settings', label: 'Settings & RBAC', icon: Settings },
];

const ALL_NAV_ITEMS = [...PROJECT_NAV_ITEMS, ...GLOBAL_NAV_META];

const SETTINGS_NAV_ITEMS: Array<{
  id: SettingsSection;
  label: string;
  group: 'workspaces' | 'security' | 'app';
  icon: typeof Settings;
  keywords: string;
}> = [
  {
    id: 'organizations',
    label: 'Organizations',
    group: 'workspaces',
    icon: Building2,
    keywords: 'org tenant workspace slug create delete',
  },
  {
    id: 'projects',
    label: 'Vault Projects',
    group: 'workspaces',
    icon: FolderGit2,
    keywords: 'project dek environment dev staging prod',
  },
  {
    id: 'tokens',
    label: 'Operator Tokens',
    group: 'security',
    icon: Laptop,
    keywords: 'kvo desktop macos cli token api access revoke',
  },
  {
    id: 'users',
    label: 'Users & RBAC',
    group: 'security',
    icon: Users,
    keywords: 'operator admin secret_writer approver auditor role password',
  },
  {
    id: 'crypto',
    label: 'Crypto & KEK Ring',
    group: 'security',
    icon: KeyRound,
    keywords: 'encryption master key kek dek rewrap rotation write-only aes hkdf',
  },
  {
    id: 'runtime',
    label: 'Runtime & Tips',
    group: 'app',
    icon: SlidersHorizontal,
    keywords: 'max body size mb rate limit rpm server version dismissed tips restore',
  },
  {
    id: 'shortcuts',
    label: 'Keyboard Shortcuts',
    group: 'app',
    icon: Keyboard,
    keywords: 'hotkey keybinding legend command option ctrl macos drag reorder',
  },
];

const SETTINGS_GROUPS: Array<{ id: 'workspaces' | 'security' | 'app'; label: string }> = [
  { id: 'workspaces', label: 'Workspaces' },
  { id: 'security', label: 'Access & Security' },
  { id: 'app', label: 'System & App' },
];

const GLOBAL_NAV_SET = new Set<NavSection>(['approvals', 'audit', 'settings']);

interface OrgAccent {
  accent: string;
  soft: string;
  border: string;
  glow: string;
}

const ORG_ACCENTS: OrgAccent[] = [
  {
    accent: '#10b981',
    soft: 'rgba(16, 185, 129, 0.16)',
    border: 'rgba(16, 185, 129, 0.44)',
    glow: 'rgba(16, 185, 129, 0.34)',
  },
  {
    accent: '#06b6d4',
    soft: 'rgba(6, 182, 212, 0.16)',
    border: 'rgba(6, 182, 212, 0.44)',
    glow: 'rgba(6, 182, 212, 0.34)',
  },
  {
    accent: '#f59e0b',
    soft: 'rgba(245, 158, 11, 0.16)',
    border: 'rgba(245, 158, 11, 0.44)',
    glow: 'rgba(245, 158, 11, 0.32)',
  },
  {
    accent: '#ec4899',
    soft: 'rgba(236, 72, 153, 0.16)',
    border: 'rgba(236, 72, 153, 0.44)',
    glow: 'rgba(236, 72, 153, 0.32)',
  },
  {
    accent: '#8b5cf6',
    soft: 'rgba(139, 92, 246, 0.16)',
    border: 'rgba(139, 92, 246, 0.44)',
    glow: 'rgba(139, 92, 246, 0.32)',
  },
  {
    accent: '#38bdf8',
    soft: 'rgba(56, 189, 248, 0.16)',
    border: 'rgba(56, 189, 248, 0.44)',
    glow: 'rgba(56, 189, 248, 0.32)',
  },
];

const MONOGRAM_STOP_WORDS = new Set(['of', 'the', 'and', 'for', 'in', 'at', 'by', 'to']);

function getOrgMonogram(name: string): string {
  const words = name
    .trim()
    .split(/[\s\-_/]+/)
    .filter(Boolean);
  if (words.length >= 2) {
    const meaningful = words.filter((w) => !MONOGRAM_STOP_WORDS.has(w.toLowerCase()));
    const pair = meaningful.length >= 2 ? meaningful : words;
    return `${pair[0][0] ?? ''}${pair[1][0] ?? ''}`.toUpperCase();
  }
  const clean = (words[0] ?? 'KV').replace(/[^a-zA-Z0-9]/g, '');
  return (clean.slice(0, 2) || 'KV').toUpperCase();
}

function getUserInitials(name: string, email: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean);
  if (words.length >= 2) {
    return `${words[0][0] ?? ''}${words[words.length - 1][0] ?? ''}`.toUpperCase();
  }
  const source = words[0] || email.split('@')[0] || 'KV';
  return source.slice(0, 2).toUpperCase();
}

function getOrgAccent(index: number): OrgAccent {
  return ORG_ACCENTS[index % ORG_ACCENTS.length];
}

function extractHostLabel(url: string): string {
  try {
    const parsed = new URL(url);
    return parsed.host;
  } catch {
    return url.replace(/^https?:\/\//, '');
  }
}

function formatCompactBadge(count: number, cap = 99): string {
  return count > cap ? `${cap}+` : String(count);
}

function getEnvPalette(env: string): {
  color: string;
  soft: string;
  border: string;
  glow?: string;
  isProd?: boolean;
} {
  const lower = env.toLowerCase();
  if (lower === 'prod' || lower === 'production') {
    return {
      color: 'var(--kv-emerald)',
      soft: 'var(--kv-emerald-soft)',
      border: 'var(--kv-emerald-border)',
      glow: '0 0 12px rgba(16, 185, 129, 0.22)',
      isProd: true,
    };
  }
  if (lower === 'staging' || lower === 'stage') {
    return {
      color: 'var(--kv-amber)',
      soft: 'var(--kv-amber-soft)',
      border: 'var(--kv-amber-border)',
    };
  }
  if (lower === 'dev' || lower === 'development') {
    return {
      color: 'var(--kv-cyan)',
      soft: 'var(--kv-cyan-soft)',
      border: 'var(--kv-cyan-border)',
    };
  }
  return {
    color: 'var(--kv-violet)',
    soft: 'var(--kv-violet-soft)',
    border: 'var(--kv-violet-border)',
  };
}

interface RailTooltipState {
  title: string;
  meta?: string;
  kbd?: string;
  top: number;
}

interface OrgDragState {
  orgId: string;
  fromIndex: number;
  currentIndex: number;
  stepPx: number;
  left: number;
  top: number;
  width: number;
  height: number;
}

export function AppShell({
  activeNav,
  onSelectNav,
  user,
  system,
  organizations,
  selectedOrgId,
  onSelectOrg,
  onReorderOrganizations,
  projects,
  allProjects,
  selectedProjectId,
  onSelectProject,
  selectedEnv,
  onSelectEnv,
  pendingApprovalsCount,
  degradedSecretsCount,
  navCounts,
  activeSettingsSection = 'organizations',
  onSelectSettingsSection,
  onExitSettings,
  settingsCounts,
  theme,
  onToggleTheme,
  onToggleKillSwitch,
  onLogout,
  onCreateOrganization,
  onCreateProject,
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
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [killConfirmOpen, setKillConfirmOpen] = useState(false);
  const [killBusy, setKillBusy] = useState(false);

  // Popover state (mutually exclusive)
  const [openMenu, setOpenMenu] = useState<'none' | 'server' | 'account' | 'project'>('none');
  const [projectSearch, setProjectSearch] = useState('');
  const [settingsSearch, setSettingsSearch] = useState('');
  const [tooltip, setTooltip] = useState<RailTooltipState | null>(null);
  const [orgDrag, setOrgDrag] = useState<OrgDragState | null>(null);
  const [keybindings] = useKeybindings();
  const mac = isMacPlatform();

  const serverWrapRef = useRef<HTMLDivElement | null>(null);
  const accountWrapRef = useRef<HTMLDivElement | null>(null);
  const projectWrapRef = useRef<HTMLDivElement | null>(null);
  const projectSearchRef = useRef<HTMLInputElement | null>(null);
  const settingsSearchRef = useRef<HTMLInputElement | null>(null);
  const orgRailListRef = useRef<HTMLDivElement | null>(null);
  const orgTileWrapRefs = useRef<Map<string, HTMLDivElement>>(new Map());
  const suppressOrgClickRef = useRef<string | null>(null);
  const lastTrayTriggerRef = useRef(trayKillSwitchTrigger);

  const isKillOn = Boolean(system?.globalKillSwitch);
  const isAdmin = user.role === 'admin';
  const isGlobalView = GLOBAL_NAV_SET.has(activeNav);
  const isSettingsView = activeNav === 'settings';
  const activeSettingsMeta =
    SETTINGS_NAV_ITEMS.find((i) => i.id === activeSettingsSection) ?? SETTINGS_NAV_ITEMS[0];

  // Keep each organization's accent color stable even when dragged to a new slot
  const orgAccentById = useMemo(() => {
    const canonical = [...organizations].sort((a, b) => {
      const timeCmp = (a.createdAt ?? '').localeCompare(b.createdAt ?? '');
      return timeCmp !== 0 ? timeCmp : a.id.localeCompare(b.id);
    });
    const map = new Map<string, OrgAccent>();
    canonical.forEach((org, idx) => {
      map.set(org.id, getOrgAccent(idx));
    });
    return map;
  }, [organizations]);

  const activeOrgIndex = Math.max(
    0,
    organizations.findIndex((o) => o.id === selectedOrgId),
  );
  const activeOrg = organizations[activeOrgIndex] ?? organizations[0] ?? null;
  const activeOrgAccent = activeOrg
    ? (orgAccentById.get(activeOrg.id) ?? getOrgAccent(activeOrgIndex))
    : getOrgAccent(0);

  const activeProject = projects.find((p) => p.id === selectedProjectId) ?? projects[0] ?? null;
  const environments = activeProject?.environments?.length
    ? activeProject.environments
    : ['dev', 'staging', 'prod'];

  const activeNavMeta = ALL_NAV_ITEMS.find((i) => i.id === activeNav) ?? ALL_NAV_ITEMS[0];
  const envPalette = getEnvPalette(selectedEnv);
  const userInitials = getUserInitials(user.name, user.email);

  const activeHostLabel = isDesktop
    ? activeDesktopProfile
      ? extractHostLabel(activeDesktopProfile.serverUrl)
      : 'Not connected'
    : typeof window !== 'undefined'
      ? window.location.host
      : 'keyveil';

  const brandServerSubtitle = isDesktop
    ? activeDesktopProfile
      ? `${activeDesktopProfile.name} · ${activeHostLabel}`
      : 'Not connected'
    : activeHostLabel;

  const projectCountByOrg = useMemo(() => {
    const counts = new Map<string, number>();
    const source = allProjects ?? projects;
    for (const p of source) {
      counts.set(p.organizationId, (counts.get(p.organizationId) ?? 0) + 1);
    }
    return counts;
  }, [allProjects, projects]);

  const activeOrgProjCount = activeOrg
    ? (projectCountByOrg.get(activeOrg.id) ?? projects.length)
    : projects.length;

  const globalApprovalsCount = navCounts?.globalApprovals ?? pendingApprovalsCount;
  const globalAuditCount = navCounts?.globalAuditEntries ?? 0;

  const filteredProjects = useMemo(() => {
    const q = projectSearch.trim().toLowerCase();
    if (!q) return projects;
    return projects.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.slug.toLowerCase().includes(q) ||
        (p.description ?? '').toLowerCase().includes(q),
    );
  }, [projects, projectSearch]);

  // Open Kill Switch confirmation modal when triggered from macOS Menu Bar tray
  useEffect(() => {
    if (trayKillSwitchTrigger !== lastTrayTriggerRef.current) {
      lastTrayTriggerRef.current = trayKillSwitchTrigger;
      if (isAdmin) {
        setKillConfirmOpen(true);
      }
    }
  }, [trayKillSwitchTrigger, isAdmin]);

  // Auto-focus project search input when Project Picker opens with > 4 projects
  useEffect(() => {
    if (openMenu === 'project') {
      setProjectSearch('');
      if (projects.length > 4) {
        window.setTimeout(() => projectSearchRef.current?.focus(), 20);
      }
    }
  }, [openMenu, projects.length]);

  // Clear floating rail tooltip whenever drawer closes
  useEffect(() => {
    if (!drawerOpen) {
      setTooltip(null);
    }
  }, [drawerOpen]);

  // Close popovers & drawer on outside click or Escape
  useEffect(() => {
    if (openMenu === 'none' && !drawerOpen) return;

    const onPointerDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        openMenu === 'server' &&
        serverWrapRef.current &&
        !serverWrapRef.current.contains(target)
      ) {
        setOpenMenu('none');
      } else if (
        openMenu === 'account' &&
        accountWrapRef.current &&
        !accountWrapRef.current.contains(target)
      ) {
        setOpenMenu('none');
      } else if (
        openMenu === 'project' &&
        projectWrapRef.current &&
        !projectWrapRef.current.contains(target)
      ) {
        setOpenMenu('none');
      }
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (openMenu !== 'none') {
          setOpenMenu('none');
        } else if (drawerOpen) {
          setDrawerOpen(false);
        }
      }
    };

    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [openMenu, drawerOpen]);

  // Clear contextual settings filter when leaving Settings
  useEffect(() => {
    if (!isSettingsView && settingsSearch) {
      setSettingsSearch('');
    }
  }, [isSettingsView, settingsSearch]);

  // Global keyboard shortcuts (configurable via Settings -> Keyboard Shortcuts)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (isEditableEventTarget(e.target)) return;

      // 1. Focus contextual Settings search on '/' while inside Settings
      if (isSettingsView && e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey) {
        e.preventDefault();
        e.stopPropagation();
        window.requestAnimationFrame(() => {
          settingsSearchRef.current?.focus();
          settingsSearchRef.current?.select();
        });
        return;
      }

      // 2. Open / Toggle Settings (Cmd+, on macOS, Ctrl+, elsewhere)
      if (keybindings.enableOpenSettings && e.key === ',' && matchesPrimaryModifier(e, { mac })) {
        e.preventDefault();
        setOpenMenu('none');
        if (activeNav === 'settings') {
          if (onExitSettings) {
            onExitSettings();
          } else {
            onSelectNav('overview');
          }
        } else {
          onSelectNav('settings');
        }
        return;
      }

      // 3. Emergency Kill Switch confirmation dialog (Cmd+Shift+K / Ctrl+Shift+K, Admin only)
      if (
        isAdmin &&
        keybindings.enableKillShortcut &&
        e.key.toLowerCase() === 'k' &&
        matchesPrimaryModifier(e, { mac, shift: true })
      ) {
        e.preventDefault();
        setOpenMenu('none');
        setKillConfirmOpen(true);
        return;
      }

      // 4. Refresh Telemetry (Cmd+R in Desktop app; Shift+R in browser)
      if (keybindings.enableManualRefresh && onManualRefresh) {
        const isDesktopRefresh =
          isDesktop && e.key.toLowerCase() === 'r' && matchesPrimaryModifier(e, { mac });
        const isBrowserRefresh =
          !isDesktop && e.key === 'R' && e.shiftKey && !e.metaKey && !e.ctrlKey && !e.altKey;
        if (isDesktopRefresh || isBrowserRefresh) {
          e.preventDefault();
          onManualRefresh();
          return;
        }
      }

      // 5. Numeric Organization Quick-Switch (default Cmd+1..Cmd+9 on macOS, configurable in Settings)
      if (
        organizations.length > 1 &&
        keybindings.enableOrgSwitch &&
        matchesModifierExact(e, keybindings.orgSwitchModifier)
      ) {
        const digit = Number(e.key);
        if (digit >= 1 && digit <= 9) {
          const org = organizations[digit - 1];
          if (org) {
            e.preventDefault();
            if (org.id !== selectedOrgId) {
              onSelectOrg(org.id);
            }
          }
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    organizations,
    selectedOrgId,
    onSelectOrg,
    keybindings,
    mac,
    isDesktop,
    isAdmin,
    isSettingsView,
    activeNav,
    onSelectNav,
    onExitSettings,
    onManualRefresh,
  ]);

  const showRailTooltip = (
    el: HTMLElement,
    title: string,
    meta?: string,
    kbd?: string,
  ) => {
    if (openMenu !== 'none' || orgDrag !== null) return;
    const rect = el.getBoundingClientRect();
    setTooltip({
      title,
      meta,
      kbd,
      top: rect.top + rect.height / 2,
    });
  };

  const hideRailTooltip = () => setTooltip(null);

  const moveOrgByOffset = (fromIndex: number, delta: -1 | 1) => {
    if (!onReorderOrganizations || organizations.length <= 1) return;
    const toIndex = Math.max(0, Math.min(organizations.length - 1, fromIndex + delta));
    if (toIndex === fromIndex) return;
    const nextIds = organizations.map((o) => o.id);
    const [moved] = nextIds.splice(fromIndex, 1);
    nextIds.splice(toIndex, 0, moved);
    onReorderOrganizations(nextIds);
  };

  const handleOrgTileKeyDown = (
    e: ReactKeyboardEvent<HTMLButtonElement>,
    idx: number,
  ) => {
    if (!keybindings.enableDragReorder) return;
    const reorderMod =
      keybindings.orgSwitchModifier === 'off'
        ? mac
          ? 'meta'
          : 'ctrl'
        : keybindings.orgSwitchModifier;
    if (!matchesModifierExact(e, reorderMod, { shift: true })) return;
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      moveOrgByOffset(idx, -1);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      moveOrgByOffset(idx, 1);
    }
  };

  const handleOrgTilePointerDown = (
    e: ReactPointerEvent<HTMLButtonElement>,
    orgId: string,
    fromIndex: number,
  ) => {
    if (!keybindings.enableDragReorder || !onReorderOrganizations || organizations.length <= 1) {
      return;
    }
    if (e.pointerType === 'mouse' && e.button !== 0) return;

    const btn = e.currentTarget;
    const rect = btn.getBoundingClientRect();
    const startX = e.clientX;
    const startY = e.clientY;
    const offsetY = e.clientY - rect.top;

    // Capture baseline slot midpoints before any CSS translateY shifts occur
    const centers: number[] = organizations.map((o) => {
      const el = orgTileWrapRefs.current.get(o.id);
      if (!el) return rect.top + rect.height / 2;
      const r = el.getBoundingClientRect();
      return r.top + r.height / 2;
    });
    const stepPx =
      centers.length >= 2 && centers[1] > centers[0]
        ? Math.round(centers[1] - centers[0])
        : Math.round(rect.height + 8);

    const listRect = orgRailListRef.current?.getBoundingClientRect();
    const minTop = (listRect?.top ?? rect.top - 200) - 4;
    const maxTop =
      (centers.length > 0
        ? centers[centers.length - 1] - rect.height / 2
        : rect.top + 200) + 4;

    let dragging = false;
    let currentIndex = fromIndex;
    const prevBodyCursor = document.body.style.cursor;
    const prevBodyUserSelect = document.body.style.userSelect;

    const cleanup = () => {
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('pointerup', onPointerUp);
      window.removeEventListener('pointercancel', onPointerCancel);
      window.removeEventListener('keydown', onKeyDown);
      if (dragging) {
        document.body.style.cursor = prevBodyCursor;
        document.body.style.userSelect = prevBodyUserSelect;
      }
      setOrgDrag(null);
    };

    const onPointerMove = (moveEvent: PointerEvent) => {
      if (!dragging) {
        const dist = Math.hypot(moveEvent.clientX - startX, moveEvent.clientY - startY);
        if (dist < 5) return;
        dragging = true;
        suppressOrgClickRef.current = orgId;
        setTooltip(null);
        setOpenMenu('none');
        document.body.style.cursor = 'grabbing';
        document.body.style.userSelect = 'none';
      }

      moveEvent.preventDefault();
      const clampedTop = Math.max(minTop, Math.min(maxTop, moveEvent.clientY - offsetY));
      const ghostCenterY = clampedTop + rect.height / 2;

      let nextIndex = fromIndex;
      for (let i = 0; i < centers.length; i++) {
        if (i < fromIndex && ghostCenterY < centers[i]) {
          nextIndex = i;
          break;
        }
        if (i > fromIndex && ghostCenterY > centers[i]) {
          nextIndex = i;
        }
      }
      currentIndex = nextIndex;

      setOrgDrag({
        orgId,
        fromIndex,
        currentIndex: nextIndex,
        stepPx,
        left: rect.left,
        top: clampedTop,
        width: rect.width,
        height: rect.height,
      });
    };

    const onPointerUp = () => {
      const didDrag = dragging;
      const finalIndex = currentIndex;
      cleanup();
      if (didDrag) {
        if (finalIndex !== fromIndex) {
          const nextIds = organizations.map((o) => o.id);
          const [moved] = nextIds.splice(fromIndex, 1);
          nextIds.splice(finalIndex, 0, moved);
          onReorderOrganizations(nextIds);
        }
        // Clear suppressed click on next microtask/frame after click fires
        window.setTimeout(() => {
          if (suppressOrgClickRef.current === orgId) {
            suppressOrgClickRef.current = null;
          }
        }, 60);
      }
    };

    const onPointerCancel = () => {
      cleanup();
      suppressOrgClickRef.current = null;
    };

    const onKeyDown = (keyEvent: KeyboardEvent) => {
      if (keyEvent.key === 'Escape') {
        cleanup();
        suppressOrgClickRef.current = null;
      }
    };

    window.addEventListener('pointermove', onPointerMove, { passive: false });
    window.addEventListener('pointerup', onPointerUp);
    window.addEventListener('pointercancel', onPointerCancel);
    window.addEventListener('keydown', onKeyDown);
  };

  const toggleMenu = (menu: 'server' | 'account' | 'project') => {
    setTooltip(null);
    setOpenMenu((prev) => (prev === menu ? 'none' : menu));
  };

  const handleConfirmKill = async () => {
    setKillBusy(true);
    try {
      await onToggleKillSwitch(!isKillOn);
      setKillConfirmOpen(false);
    } finally {
      setKillBusy(false);
    }
  };

  const handleContextPillClick = () => {
    if (typeof window !== 'undefined' && window.innerWidth <= 960) {
      setDrawerOpen(true);
      window.setTimeout(() => setOpenMenu('project'), 60);
    } else {
      toggleMenu('project');
    }
  };

  const navigateTo = (section: NavSection) => {
    hideRailTooltip();
    onSelectNav(section);
    setDrawerOpen(false);
    setOpenMenu('none');
  };

  const getProjectNavBadge = (
    id: NavSection,
  ): { count: number; tone: 'neutral' | 'crimson'; title: string } | null => {
    if (id === 'secrets') {
      const secretsTotal = navCounts?.secrets ?? 0;
      if (degradedSecretsCount > 0) {
        const displayCount = secretsTotal > 0 ? secretsTotal : degradedSecretsCount;
        return {
          count: displayCount,
          tone: 'crimson',
          title:
            secretsTotal > 0
              ? `${secretsTotal} secrets · ${degradedSecretsCount} degraded or expired`
              : `${degradedSecretsCount} degraded or expired secrets`,
        };
      }
      if (secretsTotal > 0) {
        return {
          count: secretsTotal,
          tone: 'neutral',
          title: `${secretsTotal} ${secretsTotal === 1 ? 'secret' : 'secrets'} in project`,
        };
      }
      return null;
    }

    if (id === 'routes') {
      const count = navCounts?.routes ?? 0;
      if (count > 0) {
        return {
          count,
          tone: 'neutral',
          title: `${count} proxy ${count === 1 ? 'route' : 'routes'}`,
        };
      }
      return null;
    }

    if (id === 'agents') {
      const agentsCount = navCounts?.agents ?? 0;
      const grantsCount = navCounts?.activeGrants ?? 0;
      const displayCount = grantsCount || agentsCount;
      if (displayCount > 0) {
        return {
          count: displayCount,
          tone: 'neutral',
          title: `${agentsCount} agents · ${grantsCount} active tokens`,
        };
      }
      return null;
    }

    if (id === 'migrations') {
      const count = navCounts?.migrationApps ?? 0;
      if (count > 0) {
        return {
          count,
          tone: 'neutral',
          title: `${count} migration ${count === 1 ? 'app' : 'apps'}`,
        };
      }
      return null;
    }

    return null;
  };

  return (
    <div
      className={`kv-shell h-screen w-screen overflow-hidden flex flex-col kv-canvas-bg ${
        drawerOpen ? 'kv-drawer-open' : ''
      } ${isDesktop ? 'kv-is-desktop' : ''} ${isKillOn ? 'kv-kill-engaged' : ''}`}
    >
      {/* Unified macOS Overlay Titlebar Drag Strip (keeps sidebar + main 52px headers aligned to 0px!) */}
      {isDesktop && !isKillOn && (
        <div
          data-tauri-drag-region
          className="h-7 w-full shrink-0 select-none border-b flex items-center justify-center"
          style={{
            backgroundColor: 'var(--kv-canvas-subtle)',
            borderColor: 'var(--kv-border)',
          }}
        >
          <span
            data-tauri-drag-region
            className="text-[10.5px] font-mono tracking-wide select-none pointer-events-none"
            style={{ color: 'var(--kv-text-muted)' }}
          >
            Keyveil — {activeHostLabel}
          </span>
        </div>
      )}

      {/* Emergency Global Kill Switch Banner */}
      {isKillOn && (
        <div
          data-tauri-drag-region={isDesktop ? '' : undefined}
          className={`kv-killswitch-stripes text-white py-2.5 flex items-center justify-between gap-3 flex-wrap shadow-lg z-50 shrink-0 ${
            isDesktop ? 'pl-22 pr-4' : 'px-4'
          }`}
        >
          <div className="flex items-center gap-2.5 text-xs sm:text-sm font-semibold tracking-tight">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            <span>
              EMERGENCY KILL SWITCH ENGAGED — All Keyveil proxy traffic (
              <code className="font-mono bg-black/25 px-1.5 py-0.5 rounded">/r/*</code> &amp;{' '}
              <code className="font-mono bg-black/25 px-1.5 py-0.5 rounded">/v1/proxy</code>) is
              blocked with 503.
            </span>
          </div>
          {isAdmin && (
            <button
              type="button"
              onClick={() => setKillConfirmOpen(true)}
              className="px-3 py-1 rounded-md text-xs font-semibold bg-white text-red-700 hover:bg-red-50 transition-colors shrink-0"
            >
              Disengage Kill Switch
            </button>
          )}
        </div>
      )}

      <div className="flex-1 flex min-h-0 overflow-hidden relative">
        {/* Tablet & Mobile Drawer Backdrop */}
        <div
          className="kv-drawer-backdrop"
          onClick={() => {
            setDrawerOpen(false);
            setOpenMenu('none');
          }}
        />

        {/* =================================================================
            Unified 3-Band Dual-Rail Sidebar (280px = 56px | 224px)
           ================================================================= */}
        <aside className="kv-dual-sidebar" aria-label="Keyveil workspace navigation">
          {/* ===============================================================
              BAND 1: Full-Width App Branding & Server Header (280px × 52px)
             =============================================================== */}
          <div ref={serverWrapRef} className="kv-sidebar-top">
            <button
              type="button"
              className="kv-brand-bar"
              onClick={() => toggleMenu('server')}
              aria-expanded={openMenu === 'server'}
              aria-haspopup="menu"
              aria-label={`Keyveil Server (${brandServerSubtitle})`}
            >
              {/* Left: Shield + Live Status Dot */}
              <span className="relative shrink-0 inline-flex items-center justify-center">
                <span className="kv-brand-shield-glow inline-flex items-center justify-center">
                  <KeyveilLogo size={26} />
                </span>
                <span className="absolute -right-0.5 -bottom-0.5 inline-flex">
                  <span
                    className={`h-2.5 w-2.5 rounded-full block ${
                      isKillOn ? '' : 'kv-live-radar'
                    }`}
                    style={{
                      backgroundColor: isKillOn ? 'var(--kv-crimson)' : 'var(--kv-emerald)',
                      border: '2px solid var(--kv-surface)',
                      boxShadow: isKillOn
                        ? '0 0 8px rgba(239, 68, 68, 0.8)'
                        : '0 0 8px rgba(16, 185, 129, 0.7)',
                    }}
                  />
                </span>
              </span>

              {/* Center: KEYVEIL + version badge / Active Server Subtitle */}
              <span className="min-w-0 flex-1">
                <span className="flex items-center gap-1.5 leading-none">
                  <span
                    className="text-[12.5px] font-bold tracking-[0.06em]"
                    style={{ color: 'var(--kv-text)' }}
                  >
                    KEYVEIL
                  </span>
                  <span
                    className="text-[9.5px] font-mono font-semibold px-1.5 py-[2px] rounded leading-none"
                    style={{
                      backgroundColor: 'var(--kv-surface-raised)',
                      border: '1px solid var(--kv-border-strong)',
                      color: 'var(--kv-cyan)',
                    }}
                  >
                    v{system?.version ?? '1.0'}
                  </span>
                </span>
                <span
                  className="block text-[10.5px] font-mono truncate mt-1 leading-tight"
                  style={{ color: 'var(--kv-text-muted)' }}
                  title={brandServerSubtitle}
                >
                  {brandServerSubtitle}
                </span>
              </span>

              {/* Right: Rotating Chevron */}
              <ChevronDown
                className={`h-3.5 w-3.5 shrink-0 transition-transform duration-150 ${
                  openMenu === 'server' ? 'rotate-180' : ''
                }`}
                style={{
                  color:
                    openMenu === 'server' ? 'var(--kv-emerald)' : 'var(--kv-text-muted)',
                }}
              />
            </button>

            {/* Server Switcher / Status Popover (full 260px width downward) */}
            {openMenu === 'server' && (
              <div
                role="menu"
                className="kv-modal-in absolute left-[10px] right-[10px] top-[calc(100%+6px)] z-[95] rounded-xl border overflow-hidden"
                style={{
                  backgroundColor: 'var(--kv-surface)',
                  borderColor: 'var(--kv-border-strong)',
                  boxShadow: 'var(--kv-popover-shadow)',
                }}
              >
                <div
                  className="px-3.5 py-2.5 border-b flex items-center justify-between gap-2"
                  style={{
                    borderColor: 'var(--kv-border)',
                    backgroundColor: 'var(--kv-canvas-subtle)',
                  }}
                >
                  <div className="min-w-0">
                    <div
                      className="text-xs font-bold tracking-tight flex items-center gap-1.5"
                      style={{ color: 'var(--kv-text)' }}
                    >
                      KEYVEIL
                      <span
                        className="text-[9.5px] font-mono font-semibold px-1.5 py-0.5 rounded"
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
                      className="text-[10.5px] font-mono truncate mt-0.5"
                      style={{ color: 'var(--kv-text-muted)' }}
                    >
                      {activeHostLabel}
                    </div>
                  </div>
                  <span
                    className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded-full shrink-0"
                    style={{
                      backgroundColor: isKillOn
                        ? 'var(--kv-crimson-soft)'
                        : 'var(--kv-emerald-soft)',
                      border: `1px solid ${
                        isKillOn ? 'var(--kv-crimson-border)' : 'var(--kv-emerald-border)'
                      }`,
                      color: isKillOn ? 'var(--kv-crimson)' : 'var(--kv-emerald)',
                    }}
                  >
                    {isKillOn ? 'HALTED' : 'ARMED'}
                  </span>
                </div>

                {isDesktop && desktopProfiles.length > 0 ? (
                  <div className="p-1.5 space-y-0.5">
                    <div
                      className="px-2 py-1 text-[9.5px] font-mono font-semibold uppercase tracking-[0.12em]"
                      style={{ color: 'var(--kv-text-muted)' }}
                    >
                      Connected Keyveil Servers
                    </div>
                    {desktopProfiles.map((prof) => {
                      const isActive = prof.id === activeDesktopProfile?.id;
                      return (
                        <button
                          key={prof.id}
                          type="button"
                          role="menuitem"
                          onClick={() => {
                            setOpenMenu('none');
                            if (!isActive) onSwitchDesktopProfile?.(prof);
                          }}
                          className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg text-left ${
                            isActive ? '' : 'kv-menu-item'
                          }`}
                          style={{
                            backgroundColor: isActive
                              ? 'var(--kv-emerald-soft)'
                              : undefined,
                            color: isActive ? 'var(--kv-emerald)' : 'var(--kv-text)',
                          }}
                        >
                          <div className="min-w-0">
                            <div className="text-xs font-semibold truncate">{prof.name}</div>
                            <div
                              className="text-[10px] font-mono truncate"
                              style={{ color: 'var(--kv-text-muted)' }}
                            >
                              {extractHostLabel(prof.serverUrl)}
                            </div>
                          </div>
                          {isActive && <Check className="h-3.5 w-3.5 shrink-0" />}
                        </button>
                      );
                    })}
                    <div
                      className="my-1 border-t"
                      style={{ borderColor: 'var(--kv-border)' }}
                    />
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setOpenMenu('none');
                        setDrawerOpen(false);
                        onOpenDesktopConnections?.();
                      }}
                      className="kv-menu-item w-full flex items-center gap-2 px-2.5 py-2 rounded-lg text-xs font-medium"
                      style={{ color: 'var(--kv-cyan)' }}
                    >
                      <SlidersHorizontal className="h-3.5 w-3.5 shrink-0" />
                      <span>Manage Connections…</span>
                    </button>
                  </div>
                ) : (
                  <div className="p-3 space-y-2 text-[11.5px]">
                    <div className="flex items-center justify-between gap-2">
                      <span style={{ color: 'var(--kv-text-secondary)' }}>Control Plane</span>
                      <span className="font-mono truncate" style={{ color: 'var(--kv-text)' }}>
                        {activeHostLabel}
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span style={{ color: 'var(--kv-text-secondary)' }}>KEK Ring</span>
                      <span className="font-mono" style={{ color: 'var(--kv-cyan)' }}>
                        {system?.activeMasterKeyVersion ?? 'v1'} (
                        {system?.masterKeyVersions.length ?? 1})
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span style={{ color: 'var(--kv-text-secondary)' }}>Live Stream</span>
                      <span
                        className="font-mono uppercase"
                        style={{
                          color:
                            liveStatus === 'live'
                              ? 'var(--kv-emerald)'
                              : liveStatus === 'reconnecting'
                                ? 'var(--kv-amber)'
                                : 'var(--kv-text-muted)',
                        }}
                      >
                        {liveStatus}
                      </span>
                    </div>
                    <div
                      className="pt-2 border-t"
                      style={{ borderColor: 'var(--kv-border)' }}
                    >
                      <button
                        type="button"
                        onClick={() => navigateTo('overview')}
                        className="kv-menu-item w-full flex items-center gap-2 px-2 py-1.5 rounded-lg text-xs font-medium"
                        style={{ color: 'var(--kv-emerald)' }}
                      >
                        <Activity className="h-3.5 w-3.5" />
                        <span>Go to Overview</span>
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* ===============================================================
              BAND 2: Split 56px First Pane (Orgs + Global Menus) | 224px Second Pane
             =============================================================== */}
          <div className="flex-1 min-h-0 flex relative">
            {/* Left First Pane (56px): Orgs (top) + Global Tools (pinned bottom) */}
            <div className="kv-org-rail" aria-label="Organizations and global controls">
              {/* Top (scrollable): 1-Click Drag-to-Reorder Organization Tiles */}
              <div
                ref={orgRailListRef}
                className={`kv-org-rail-list flex-1 min-h-0 w-full overflow-y-auto flex flex-col items-center gap-2 py-2.5 ${
                  orgDrag ? 'is-dragging' : ''
                }`}
              >
                {organizations.map((org, idx) => {
                  const active = org.id === (activeOrg?.id ?? selectedOrgId);
                  const palette = orgAccentById.get(org.id) ?? getOrgAccent(idx);
                  const projCount = projectCountByOrg.get(org.id) ?? 0;
                  const isDragOrigin = orgDrag?.orgId === org.id;

                  let shiftY = 0;
                  if (orgDrag && !isDragOrigin) {
                    if (orgDrag.fromIndex < orgDrag.currentIndex) {
                      if (idx > orgDrag.fromIndex && idx <= orgDrag.currentIndex) {
                        shiftY = -orgDrag.stepPx;
                      }
                    } else if (orgDrag.fromIndex > orgDrag.currentIndex) {
                      if (idx >= orgDrag.currentIndex && idx < orgDrag.fromIndex) {
                        shiftY = orgDrag.stepPx;
                      }
                    }
                  }

                  const tileStyle = {
                    '--org-accent': palette.accent,
                    '--org-accent-soft': palette.soft,
                    '--org-accent-border': palette.border,
                    '--org-accent-glow': palette.glow,
                    transform: shiftY !== 0 ? `translateY(${shiftY}px)` : undefined,
                  } as CSSProperties;

                  return (
                    <div
                      key={org.id}
                      ref={(el) => {
                        if (el) {
                          orgTileWrapRefs.current.set(org.id, el);
                        } else {
                          orgTileWrapRefs.current.delete(org.id);
                        }
                      }}
                      className={`kv-org-tile-wrap ${active ? 'is-active' : ''} ${
                        isDragOrigin ? 'is-drag-origin' : ''
                      }`}
                      style={tileStyle}
                    >
                      <span className="kv-org-pill-bar" aria-hidden="true" />
                      <button
                        type="button"
                        className={`kv-org-tile ${active ? 'kv-org-tile-snake' : ''}`}
                        style={{
                          touchAction:
                            keybindings.enableDragReorder && organizations.length > 1
                              ? 'none'
                              : undefined,
                          cursor:
                            orgDrag !== null
                              ? 'grabbing'
                              : keybindings.enableDragReorder &&
                                  organizations.length > 1 &&
                                  onReorderOrganizations
                                ? 'grab'
                                : 'pointer',
                        }}
                        onPointerDown={(e) => handleOrgTilePointerDown(e, org.id, idx)}
                        onKeyDown={(e) => handleOrgTileKeyDown(e, idx)}
                        onClick={() => {
                          if (suppressOrgClickRef.current === org.id) {
                            suppressOrgClickRef.current = null;
                            return;
                          }
                          hideRailTooltip();
                          setOpenMenu('none');
                          onSelectOrg(org.id);
                        }}
                        onMouseEnter={(e) =>
                          showRailTooltip(
                            e.currentTarget,
                            org.name,
                            `${projCount} ${projCount === 1 ? 'project' : 'projects'} · ${org.slug}`,
                            formatOrgShortcut(keybindings, idx, mac) ?? undefined,
                          )
                        }
                        onMouseLeave={hideRailTooltip}
                        onFocus={(e) =>
                          showRailTooltip(
                            e.currentTarget,
                            org.name,
                            `${projCount} ${projCount === 1 ? 'project' : 'projects'} · ${org.slug}`,
                            formatOrgShortcut(keybindings, idx, mac) ?? undefined,
                          )
                        }
                        onBlur={hideRailTooltip}
                        aria-label={`Switch organization to ${org.name}${
                          organizations.length > 1 ? ' (drag to reorder)' : ''
                        }`}
                        aria-pressed={active}
                      >
                        {getOrgMonogram(org.name)}
                      </button>
                    </div>
                  );
                })}

                {/* Add Organization (+) */}
                {isAdmin && onCreateOrganization && (
                  <button
                    type="button"
                    className="kv-org-add-btn mt-0.5 shrink-0"
                    onClick={() => {
                      hideRailTooltip();
                      setOpenMenu('none');
                      onCreateOrganization();
                    }}
                    onMouseEnter={(e) =>
                      showRailTooltip(
                        e.currentTarget,
                        'New Organization',
                        'Create tenant namespace',
                      )
                    }
                    onMouseLeave={hideRailTooltip}
                    onFocus={(e) =>
                      showRailTooltip(
                        e.currentTarget,
                        'New Organization',
                        'Create tenant namespace',
                      )
                    }
                    onBlur={hideRailTooltip}
                    aria-label="Create new organization"
                  >
                    <Plus className="h-4 w-4" />
                  </button>
                )}
              </div>

              {/* Bottom (pinned): Global Vault Menus + Theme Toggle */}
              <div className="w-full flex flex-col items-center gap-1.5 pt-2 pb-2.5 shrink-0">
                <div
                  className="w-6 h-px mb-1 shrink-0"
                  style={{ backgroundColor: 'var(--kv-border)' }}
                />

                {/* Global: Approvals */}
                <div
                  className={`kv-rail-tool-wrap ${
                    activeNav === 'approvals' ? 'is-active' : ''
                  }`}
                >
                  <span className="kv-rail-tool-bar" aria-hidden="true" />
                  <button
                    type="button"
                    className={`kv-rail-tool-btn ${
                      activeNav === 'approvals' ? 'is-active' : ''
                    }`}
                    onClick={() => navigateTo('approvals')}
                    onMouseEnter={(e) =>
                      showRailTooltip(
                        e.currentTarget,
                        'Approvals',
                        globalApprovalsCount > 0
                          ? `${globalApprovalsCount} pending`
                          : 'HITL approval queue',
                      )
                    }
                    onMouseLeave={hideRailTooltip}
                    onFocus={(e) =>
                      showRailTooltip(
                        e.currentTarget,
                        'Approvals',
                        globalApprovalsCount > 0
                          ? `${globalApprovalsCount} pending`
                          : 'HITL approval queue',
                      )
                    }
                    onBlur={hideRailTooltip}
                    aria-label={
                      globalApprovalsCount > 0
                        ? `Approvals (${globalApprovalsCount} pending)`
                        : 'Approvals'
                    }
                    aria-current={activeNav === 'approvals' ? 'page' : undefined}
                  >
                    <CheckSquare className="h-[17px] w-[17px]" />
                    {globalApprovalsCount > 0 && (
                      <span
                        className="kv-rail-tool-badge kv-badge-pop"
                        style={{
                          backgroundColor: 'var(--kv-amber)',
                          color: '#090b10',
                        }}
                      >
                        {formatCompactBadge(globalApprovalsCount, 99)}
                      </span>
                    )}
                  </button>
                </div>

                {/* Global: Audit & Webhooks */}
                <div
                  className={`kv-rail-tool-wrap ${activeNav === 'audit' ? 'is-active' : ''}`}
                >
                  <span className="kv-rail-tool-bar" aria-hidden="true" />
                  <button
                    type="button"
                    className={`kv-rail-tool-btn ${
                      activeNav === 'audit' ? 'is-active' : ''
                    }`}
                    onClick={() => navigateTo('audit')}
                    onMouseEnter={(e) =>
                      showRailTooltip(
                        e.currentTarget,
                        'Audit & Webhooks',
                        globalAuditCount > 0
                          ? `${globalAuditCount.toLocaleString()} events`
                          : 'Global audit log & webhooks',
                      )
                    }
                    onMouseLeave={hideRailTooltip}
                    onFocus={(e) =>
                      showRailTooltip(
                        e.currentTarget,
                        'Audit & Webhooks',
                        globalAuditCount > 0
                          ? `${globalAuditCount.toLocaleString()} events`
                          : 'Global audit log & webhooks',
                      )
                    }
                    onBlur={hideRailTooltip}
                    aria-label="Audit & Webhooks"
                    aria-current={activeNav === 'audit' ? 'page' : undefined}
                  >
                    <ScrollText className="h-[17px] w-[17px]" />
                    {globalAuditCount > 0 && (
                      <span
                        className="kv-rail-tool-badge kv-badge-pop"
                        style={{
                          backgroundColor:
                            activeNav === 'audit'
                              ? 'var(--kv-emerald)'
                              : 'var(--kv-surface-raised)',
                          border:
                            activeNav === 'audit'
                              ? '1px solid var(--kv-emerald)'
                              : '1px solid var(--kv-border-strong)',
                          color:
                            activeNav === 'audit' ? '#04140d' : 'var(--kv-text-secondary)',
                        }}
                      >
                        {formatCompactBadge(globalAuditCount, 99)}
                      </span>
                    )}
                  </button>
                </div>

                {/* Global: Settings & RBAC */}
                <div
                  className={`kv-rail-tool-wrap ${
                    activeNav === 'settings' ? 'is-active' : ''
                  }`}
                >
                  <span className="kv-rail-tool-bar" aria-hidden="true" />
                  <button
                    type="button"
                    className={`kv-rail-tool-btn ${
                      activeNav === 'settings' ? 'is-active' : ''
                    }`}
                    onClick={() => navigateTo('settings')}
                    onMouseEnter={(e) =>
                      showRailTooltip(
                        e.currentTarget,
                        'Settings & RBAC',
                        'Global users & tokens',
                        keybindings.enableOpenSettings ? `${mac ? '⌘' : 'Ctrl+'},` : undefined,
                      )
                    }
                    onMouseLeave={hideRailTooltip}
                    onFocus={(e) =>
                      showRailTooltip(
                        e.currentTarget,
                        'Settings & RBAC',
                        'Global users & tokens',
                        keybindings.enableOpenSettings ? `${mac ? '⌘' : 'Ctrl+'},` : undefined,
                      )
                    }
                    onBlur={hideRailTooltip}
                    aria-label="Settings & RBAC"
                    aria-current={activeNav === 'settings' ? 'page' : undefined}
                  >
                    <Settings className="h-[17px] w-[17px]" />
                  </button>
                </div>

                {/* Global: Theme Toggle */}
                <div className="kv-rail-tool-wrap">
                  <button
                    type="button"
                    className="kv-rail-tool-btn"
                    onClick={onToggleTheme}
                    onMouseEnter={(e) =>
                      showRailTooltip(
                        e.currentTarget,
                        theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Obsidian Dark',
                        theme === 'dark' ? 'Theme · Obsidian Dark' : 'Theme · Crisp Light',
                      )
                    }
                    onMouseLeave={hideRailTooltip}
                    onFocus={(e) =>
                      showRailTooltip(
                        e.currentTarget,
                        theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Obsidian Dark',
                        theme === 'dark' ? 'Theme · Obsidian Dark' : 'Theme · Crisp Light',
                      )
                    }
                    onBlur={hideRailTooltip}
                    aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
                  >
                    {theme === 'dark' ? (
                      <Sun className="h-[17px] w-[17px]" />
                    ) : (
                      <Moon className="h-[17px] w-[17px]" />
                    )}
                  </button>
                </div>
              </div>
            </div>

            {/* Right Second Pane (224px): Contextual Settings Sidebar OR Project Scope + Nav */}
            <div
              className="kv-project-pane"
              aria-label={isSettingsView ? 'Settings sections' : 'Project scope and navigation'}
            >
              {isSettingsView ? (
                <>
                  {/* Contextual Settings Header: Back to Project + Quick Search */}
                  <div
                    className="px-3 pt-3 pb-2.5 border-b shrink-0 space-y-2.5"
                    style={{
                      borderColor: 'var(--kv-border)',
                      backgroundColor: 'var(--kv-canvas-subtle)',
                    }}
                  >
                    <div className="flex items-center justify-between gap-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          setDrawerOpen(false);
                          if (onExitSettings) {
                            onExitSettings();
                          } else {
                            onSelectNav('overview');
                          }
                        }}
                        className="inline-flex items-center gap-1.5 px-2 py-1 rounded-lg border text-[11.5px] font-medium transition-colors hover:bg-white/5 min-w-0"
                        style={{
                          backgroundColor: 'var(--kv-surface)',
                          borderColor: 'var(--kv-border-strong)',
                          color: 'var(--kv-text-secondary)',
                        }}
                        title={`Return to ${activeProject?.name ?? activeOrg?.name ?? 'Console'}`}
                      >
                        <ArrowLeft className="h-3.5 w-3.5 shrink-0" />
                        <span className="truncate">
                          Back to {activeProject?.name ?? activeOrg?.name ?? 'Console'}
                        </span>
                      </button>

                      <button
                        type="button"
                        className="kv-drawer-close-btn h-6 w-6 rounded-md border items-center justify-center shrink-0"
                        style={{
                          borderColor: 'var(--kv-border)',
                          backgroundColor: 'var(--kv-inset)',
                          color: 'var(--kv-text-muted)',
                        }}
                        onClick={() => setDrawerOpen(false)}
                        aria-label="Close navigation drawer"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>

                    <div className="relative">
                      <Search
                        className="h-3.5 w-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                        style={{ color: 'var(--kv-text-muted)' }}
                      />
                      <input
                        ref={settingsSearchRef}
                        type="text"
                        value={settingsSearch}
                        onChange={(e) => setSettingsSearch(e.target.value)}
                        placeholder="Filter settings…"
                        aria-label="Filter settings sections"
                        className="w-full rounded-lg border pl-7 pr-6 py-1.5 text-xs focus:outline-none"
                        style={{
                          backgroundColor: 'var(--kv-inset)',
                          borderColor: 'var(--kv-border)',
                          color: 'var(--kv-text)',
                        }}
                      />
                      {settingsSearch ? (
                        <button
                          type="button"
                          onClick={() => setSettingsSearch('')}
                          className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 rounded"
                          style={{ color: 'var(--kv-text-muted)' }}
                          aria-label="Clear settings filter"
                        >
                          <X className="h-3 w-3" />
                        </button>
                      ) : (
                        <span
                          className="absolute right-2 top-1/2 -translate-y-1/2 text-[9.5px] font-mono px-1 rounded border pointer-events-none"
                          style={{
                            backgroundColor: 'var(--kv-surface)',
                            borderColor: 'var(--kv-border)',
                            color: 'var(--kv-text-muted)',
                          }}
                        >
                          /
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Contextual Grouped Settings Navigation */}
                  <nav className="flex-1 min-h-0 overflow-y-auto px-2.5 py-3 space-y-4">
                    {(() => {
                      const q = settingsSearch.trim().toLowerCase();
                      const visibleItems = q
                        ? SETTINGS_NAV_ITEMS.filter(
                            (item) =>
                              item.label.toLowerCase().includes(q) ||
                              item.keywords.includes(q),
                          )
                        : SETTINGS_NAV_ITEMS;

                      if (visibleItems.length === 0) {
                        return (
                          <div
                            className="px-2.5 py-6 text-center text-xs"
                            style={{ color: 'var(--kv-text-muted)' }}
                          >
                            No settings matching &ldquo;{settingsSearch}&rdquo;
                          </div>
                        );
                      }

                      const getSettingsBadge = (
                        sectionId: SettingsSection,
                      ): { label: string; tone: 'neutral' | 'emerald' | 'cyan' } | null => {
                        switch (sectionId) {
                          case 'organizations':
                            return { label: String(organizations.length), tone: 'neutral' };
                          case 'projects':
                            return {
                              label: String((allProjects ?? projects).length),
                              tone: 'neutral',
                            };
                          case 'tokens':
                            return settingsCounts?.operatorTokens != null
                              ? { label: String(settingsCounts.operatorTokens), tone: 'neutral' }
                              : null;
                          case 'users':
                            return settingsCounts?.users != null
                              ? { label: String(settingsCounts.users), tone: 'neutral' }
                              : null;
                          case 'crypto':
                            return {
                              label: system?.activeMasterKeyVersion ?? 'v1',
                              tone: 'cyan',
                            };
                          case 'shortcuts': {
                            const activeMod =
                              !keybindings.enableOrgSwitch ||
                              keybindings.orgSwitchModifier === 'off'
                                ? 'Off'
                                : getModifierSymbol(keybindings.orgSwitchModifier, mac);
                            return {
                              label: activeMod,
                              tone: activeMod === 'Off' ? 'neutral' : 'emerald',
                            };
                          }
                          default:
                            return null;
                        }
                      };

                      return SETTINGS_GROUPS.map((group) => {
                        const groupItems = visibleItems.filter((i) => i.group === group.id);
                        if (groupItems.length === 0) return null;
                        return (
                          <div key={group.id}>
                            <div
                              className="px-2.5 pb-1.5 text-[9.5px] font-mono font-semibold uppercase tracking-[0.14em]"
                              style={{ color: 'var(--kv-text-muted)' }}
                            >
                              {group.label}
                            </div>
                            <div className="space-y-0.5">
                              {groupItems.map((item) => {
                                const Icon = item.icon;
                                const active = activeSettingsSection === item.id;
                                const badge = getSettingsBadge(item.id);
                                return (
                                  <button
                                    key={item.id}
                                    type="button"
                                    onClick={() => {
                                      onSelectSettingsSection?.(item.id);
                                      setDrawerOpen(false);
                                    }}
                                    className={`kv-nav-item-motion w-full flex items-center justify-between gap-2 px-2.5 py-[7px] rounded-lg text-[13px] text-left ${
                                      active ? 'is-active' : ''
                                    }`}
                                    style={{
                                      backgroundColor: active
                                        ? 'var(--kv-emerald-soft)'
                                        : 'transparent',
                                      color: active
                                        ? 'var(--kv-emerald)'
                                        : 'var(--kv-text-secondary)',
                                      fontWeight: active ? 600 : 500,
                                      border: active
                                        ? '1px solid var(--kv-emerald-border)'
                                        : '1px solid transparent',
                                    }}
                                  >
                                    <span className="flex items-center gap-2.5 min-w-0">
                                      <Icon className="kv-nav-icon h-[15px] w-[15px] shrink-0" />
                                      <span className="truncate">{item.label}</span>
                                    </span>
                                    {badge && (
                                      <span
                                        className="kv-badge-pop inline-flex items-center justify-center px-1.5 py-0.5 rounded-full text-[10px] font-mono font-bold kv-tabular leading-none shrink-0"
                                        style={{
                                          backgroundColor:
                                            badge.tone === 'emerald'
                                              ? 'var(--kv-emerald-soft)'
                                              : badge.tone === 'cyan'
                                                ? 'var(--kv-cyan-soft)'
                                                : active
                                                  ? 'rgba(16, 185, 129, 0.16)'
                                                  : 'var(--kv-inset)',
                                          border: `1px solid ${
                                            badge.tone === 'emerald'
                                              ? 'var(--kv-emerald-border)'
                                              : badge.tone === 'cyan'
                                                ? 'var(--kv-cyan-border)'
                                                : active
                                                  ? 'var(--kv-emerald-border)'
                                                  : 'var(--kv-border)'
                                          }`,
                                          color:
                                            badge.tone === 'emerald'
                                              ? 'var(--kv-emerald)'
                                              : badge.tone === 'cyan'
                                                ? 'var(--kv-cyan)'
                                                : active
                                                  ? 'var(--kv-emerald)'
                                                  : 'var(--kv-text-secondary)',
                                        }}
                                      >
                                        <span className="kv-pill-text">{badge.label}</span>
                                      </span>
                                    )}
                                  </button>
                                );
                              })}
                            </div>
                          </div>
                        );
                      });
                    })()}
                  </nav>
                </>
              ) : (
                <>
                  {/* Req #7: Rich Organization Heading Card */}
                  <div
                    className="kv-org-heading-card px-3 pt-3 pb-2.5 border-b shrink-0"
                    style={
                      {
                        '--active-org-accent': activeOrgAccent.accent,
                        '--active-org-soft': activeOrgAccent.soft,
                        '--active-org-border': activeOrgAccent.border,
                        '--active-org-glow': activeOrgAccent.glow,
                        borderColor: 'var(--kv-border)',
                      } as CSSProperties
                    }
                  >
                    {/* Row 1: Org accent square + bold name + shortcut chip + mobile close */}
                    <div className="flex items-center justify-between gap-1.5 min-h-[22px]">
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          className="h-2.5 w-2.5 rounded-[3px] shrink-0"
                          style={{
                            backgroundColor: activeOrgAccent.accent,
                            boxShadow: `0 0 8px ${activeOrgAccent.glow}`,
                          }}
                        />
                        <span
                          className="text-[13.5px] font-bold tracking-tight truncate"
                          style={{ color: 'var(--kv-text)' }}
                          title={activeOrg?.name ?? 'Organization'}
                        >
                          {activeOrg?.name ?? 'Organization'}
                        </span>
                      </div>
                      <div className="flex items-center gap-1 shrink-0">
                        {(() => {
                          const orgShortcut = activeOrg
                            ? formatOrgShortcut(keybindings, activeOrgIndex, mac)
                            : null;
                          if (!orgShortcut) return null;
                          return (
                            <span
                              className="text-[9.5px] font-mono font-semibold px-1.5 py-[1px] rounded border select-none"
                              style={{
                                backgroundColor: 'var(--kv-inset)',
                                borderColor: 'var(--kv-border)',
                                color: 'var(--kv-text-muted)',
                              }}
                              title={`Switch shortcut: ${getModifierDisplayName(
                                keybindings.orgSwitchModifier,
                                mac,
                              )}+${activeOrgIndex + 1} (configure in Settings → Keyboard Shortcuts)`}
                            >
                              {orgShortcut}
                            </span>
                          );
                        })()}
                        <button
                          type="button"
                          className="kv-drawer-close-btn h-6 w-6 rounded-md border items-center justify-center shrink-0"
                          style={{
                            borderColor: 'var(--kv-border)',
                        backgroundColor: 'var(--kv-inset)',
                        color: 'var(--kv-text-muted)',
                      }}
                      onClick={() => setDrawerOpen(false)}
                      aria-label="Close navigation drawer"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                {/* Row 2: Crisp monospace metadata line */}
                <div
                  className="text-[10.5px] font-mono truncate mt-1"
                  style={{ color: 'var(--kv-text-muted)' }}
                  title={`${activeOrgProjCount} ${activeOrgProjCount === 1 ? 'project' : 'projects'}${activeOrg?.slug ? ` · ${activeOrg.slug}` : ''}`}
                >
                  {activeOrgProjCount}{' '}
                  {activeOrgProjCount === 1 ? 'project' : 'projects'}
                  {activeOrg?.slug ? ` · ${activeOrg.slug}` : ''}
                </div>

                {/* Optional Row 3: Single-line truncated description (if non-empty) */}
                {activeOrg?.description?.trim() && (
                  <div
                    className="text-[11px] truncate mt-1 leading-snug"
                    style={{ color: 'var(--kv-text-secondary)' }}
                    title={activeOrg.description}
                  >
                    {activeOrg.description}
                  </div>
                )}
              </div>

              {/* Project Picker + Embedded Environment Segmented Control */}
              <div
                className="px-3 py-2.5 border-b flex flex-col gap-2 shrink-0"
                style={{ borderColor: 'var(--kv-border)' }}
              >
                {/* Custom Project Picker */}
                <div ref={projectWrapRef} className="relative">
                  <button
                    type="button"
                    onClick={() => toggleMenu('project')}
                    aria-expanded={openMenu === 'project'}
                    aria-haspopup="listbox"
                    aria-label="Select active project"
                    className="w-full rounded-[9px] px-2.5 py-[7px] border flex items-center justify-between gap-2 text-left transition-all"
                    style={{
                      backgroundColor: 'var(--kv-inset)',
                      borderColor:
                        openMenu === 'project'
                          ? 'var(--kv-emerald)'
                          : 'var(--kv-border-strong)',
                      boxShadow:
                        openMenu === 'project'
                          ? '0 0 0 2px var(--kv-emerald-soft)'
                          : undefined,
                    }}
                  >
                    <div className="flex items-center gap-2 min-w-0 flex-1">
                      <span
                        className="h-2 w-2 rounded-full shrink-0"
                        style={{
                          backgroundColor: activeProject
                            ? 'var(--kv-emerald)'
                            : 'var(--kv-text-muted)',
                          boxShadow: activeProject
                            ? '0 0 6px rgba(16, 185, 129, 0.5)'
                            : undefined,
                        }}
                      />
                      <div className="min-w-0 flex-1">
                        <div
                          className="text-[12.5px] font-semibold truncate leading-tight"
                          style={{ color: 'var(--kv-text)' }}
                        >
                          {activeProject?.name ?? 'No projects yet'}
                        </div>
                        <div
                          className="text-[10px] font-mono truncate mt-0.5"
                          style={{ color: 'var(--kv-text-muted)' }}
                        >
                          {activeProject
                            ? `${activeProject.slug} · ${environments.length} envs`
                            : 'Create a project'}
                        </div>
                      </div>
                    </div>
                    <ChevronDown
                      className={`h-3.5 w-3.5 shrink-0 transition-transform ${
                        openMenu === 'project' ? 'rotate-180' : ''
                      }`}
                      style={{
                        color:
                          openMenu === 'project'
                            ? 'var(--kv-emerald)'
                            : 'var(--kv-text-muted)',
                      }}
                    />
                  </button>

                  {openMenu === 'project' && (
                    <div
                      role="listbox"
                      aria-label={`Projects in ${activeOrg?.name ?? 'Organization'}`}
                      className="kv-modal-in absolute left-0 right-0 sm:-right-4 top-full mt-1.5 z-[80] rounded-xl border overflow-hidden"
                      style={{
                        backgroundColor: 'var(--kv-surface)',
                        borderColor: 'var(--kv-border-strong)',
                        boxShadow: 'var(--kv-popover-shadow)',
                      }}
                    >
                      {projects.length > 4 && (
                        <div
                          className="p-2 border-b relative"
                          style={{
                            borderColor: 'var(--kv-border)',
                            backgroundColor: 'var(--kv-canvas-subtle)',
                          }}
                        >
                          <Search
                            className="h-3.5 w-3.5 absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none"
                            style={{ color: 'var(--kv-text-muted)' }}
                          />
                          <input
                            ref={projectSearchRef}
                            type="text"
                            value={projectSearch}
                            onChange={(e) => setProjectSearch(e.target.value)}
                            placeholder="Filter projects…"
                            className="w-full rounded-lg border pl-7 pr-2.5 py-1 text-xs focus:outline-none"
                            style={{
                              backgroundColor: 'var(--kv-inset)',
                              borderColor: 'var(--kv-border)',
                              color: 'var(--kv-text)',
                            }}
                          />
                        </div>
                      )}

                      <div
                        className="px-2.5 pt-2 pb-1 text-[9.5px] font-mono font-semibold uppercase tracking-[0.12em] flex items-center justify-between"
                        style={{ color: 'var(--kv-text-muted)' }}
                      >
                        <span>Projects</span>
                        <span>{filteredProjects.length}</span>
                      </div>

                      <div className="max-h-[232px] overflow-y-auto px-1.5 pb-1.5 space-y-0.5">
                        {filteredProjects.length === 0 ? (
                          <div
                            className="px-2.5 py-4 text-center text-xs"
                            style={{ color: 'var(--kv-text-muted)' }}
                          >
                            {projects.length === 0
                              ? 'No projects in this org'
                              : 'No matching projects'}
                          </div>
                        ) : (
                          filteredProjects.map((proj) => {
                            const isSelected = proj.id === activeProject?.id;
                            return (
                              <button
                                key={proj.id}
                                type="button"
                                role="option"
                                aria-selected={isSelected}
                                onClick={() => {
                                  onSelectProject(proj.id);
                                  setOpenMenu('none');
                                  setDrawerOpen(false);
                                }}
                                className={`w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg text-left ${
                                  isSelected ? '' : 'kv-menu-item'
                                }`}
                                style={{
                                  backgroundColor: isSelected
                                    ? 'var(--kv-emerald-soft)'
                                    : undefined,
                                  border: isSelected
                                    ? '1px solid var(--kv-emerald-border)'
                                    : '1px solid transparent',
                                }}
                              >
                                <div className="flex items-center gap-2 min-w-0 flex-1">
                                  <span
                                    className="h-1.5 w-1.5 rounded-full shrink-0"
                                    style={{
                                      backgroundColor: isSelected
                                        ? 'var(--kv-emerald)'
                                        : 'var(--kv-text-muted)',
                                    }}
                                  />
                                  <div className="min-w-0 flex-1">
                                    <div
                                      className="text-xs font-semibold truncate"
                                      style={{
                                        color: isSelected
                                          ? 'var(--kv-emerald)'
                                          : 'var(--kv-text)',
                                      }}
                                    >
                                      {proj.name}
                                    </div>
                                    <div
                                      className="text-[10px] font-mono truncate"
                                      style={{ color: 'var(--kv-text-muted)' }}
                                    >
                                      {proj.slug}
                                    </div>
                                  </div>
                                </div>
                                {isSelected && (
                                  <Check
                                    className="h-3.5 w-3.5 shrink-0"
                                    style={{ color: 'var(--kv-emerald)' }}
                                  />
                                )}
                              </button>
                            );
                          })
                        )}
                      </div>

                      {isAdmin && onCreateProject && (
                        <div
                          className="p-1.5 border-t"
                          style={{
                            borderColor: 'var(--kv-border)',
                            backgroundColor: 'var(--kv-canvas-subtle)',
                          }}
                        >
                          <button
                            type="button"
                            onClick={() => {
                              setOpenMenu('none');
                              setDrawerOpen(false);
                              onCreateProject();
                            }}
                            className="kv-menu-item w-full flex items-center gap-1.5 px-2 py-1.5 rounded-lg text-xs font-semibold"
                            style={{ color: 'var(--kv-cyan)' }}
                          >
                            <FolderPlus className="h-3.5 w-3.5 shrink-0" />
                            <span>New Project</span>
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {/* Req #6: Embedded Environment Segmented Control (Emerald Green PROD!) */}
                <div
                  className="flex items-center gap-0.5 p-[3px] rounded-[9px] border"
                  style={{
                    backgroundColor: 'var(--kv-inset)',
                    borderColor: 'var(--kv-border)',
                  }}
                  role="group"
                  aria-label="Active Environment"
                >
                  {environments.map((env) => {
                    const active = selectedEnv === env;
                    const pal = getEnvPalette(env);
                    return (
                      <button
                        key={env}
                        type="button"
                        onClick={() => onSelectEnv(env)}
                        className={`relative overflow-hidden flex-auto px-1.5 py-[5px] rounded-[6px] font-mono text-[9.5px] font-bold uppercase tracking-[0.04em] flex items-center justify-center gap-1 transition-all whitespace-nowrap ${
                          active && pal.isProd ? 'kv-env-prod-sheen' : ''
                        }`}
                        style={{
                          backgroundColor: active ? pal.soft : 'transparent',
                          border: active
                            ? `1px solid ${pal.border}`
                            : '1px solid transparent',
                          color: active ? pal.color : 'var(--kv-text-muted)',
                          boxShadow: active ? pal.glow : undefined,
                        }}
                        title={`Switch to ${env.toUpperCase()} environment`}
                      >
                        <span
                          className="h-[5px] w-[5px] rounded-full shrink-0"
                          style={{
                            backgroundColor: pal.color,
                            opacity: active ? 1 : 0.45,
                          }}
                        />
                        <span className="kv-pill-text">{env}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Req #2: Project-Scoped Navigation with Record Count Badges */}
              <nav className="flex-1 min-h-0 overflow-y-auto px-2.5 py-3">
                <div
                  className="px-2.5 pb-1.5 text-[9.5px] font-mono font-semibold uppercase tracking-[0.14em]"
                  style={{ color: 'var(--kv-text-muted)' }}
                >
                  Project
                </div>
                <div className="space-y-0.5">
                  {PROJECT_NAV_ITEMS.map((item) => {
                    const Icon = item.icon;
                    const active = activeNav === item.id;
                    const badge = getProjectNavBadge(item.id);

                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => navigateTo(item.id)}
                        title={badge?.title}
                        aria-current={active ? 'page' : undefined}
                        className={`kv-nav-item kv-nav-item-motion w-full flex items-center justify-between gap-2 px-2.5 py-[7px] rounded-lg text-[13px] transition-all text-left ${
                          active ? 'is-active' : ''
                        }`}
                      >
                        <span className="flex items-center gap-2.5 min-w-0">
                          <Icon className="h-[15px] w-[15px] shrink-0" />
                          <span className="truncate">{item.label}</span>
                        </span>
                        {badge && (
                          <span
                            className="kv-badge-pop px-1.5 py-[2px] rounded-full text-[10px] font-mono font-semibold kv-tabular leading-none shrink-0"
                            style={
                              badge.tone === 'crimson'
                                ? {
                                    backgroundColor: 'var(--kv-crimson-soft)',
                                    border: '1px solid var(--kv-crimson-border)',
                                    color: 'var(--kv-crimson)',
                                  }
                                : active
                                  ? {
                                      backgroundColor: 'var(--kv-emerald-soft)',
                                      border: '1px solid var(--kv-emerald-border)',
                                      color: 'var(--kv-emerald)',
                                    }
                                  : {
                                      backgroundColor: 'var(--kv-surface-raised)',
                                      border: '1px solid var(--kv-border)',
                                      color: 'var(--kv-text-secondary)',
                                    }
                            }
                          >
                            {formatCompactBadge(badge.count, 999)}
                          </span>
                        )}
                      </button>
                    );
                  })}
                </div>
              </nav>
                </>
              )}
            </div>
          </div>

          {/* ===============================================================
              BAND 3: Full-Width System Status + User Profile Footer (280px)
             =============================================================== */}
          <div ref={accountWrapRef} className="kv-sidebar-footer">
            {/* Slim System Status Sub-Bar */}
            <div
              className="px-3.5 py-1.5 border-t border-b flex items-center justify-between font-mono text-[10.5px]"
              style={{
                borderColor: 'var(--kv-border)',
                backgroundColor: 'var(--kv-canvas-subtle)',
              }}
            >
              <span
                className="inline-flex items-center gap-1.5 font-semibold"
                style={{ color: isKillOn ? 'var(--kv-crimson)' : 'var(--kv-emerald)' }}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${isKillOn ? '' : 'animate-pulse'}`}
                  style={{ backgroundColor: 'currentColor' }}
                />
                {isKillOn ? 'HALTED' : 'ARMED'}
              </span>
              <span className="text-[10px]" style={{ color: 'var(--kv-text-muted)' }}>
                KEK{' '}
                <strong style={{ color: 'var(--kv-cyan)' }}>
                  {system?.activeMasterKeyVersion ?? 'v1'} (
                  {system?.masterKeyVersions.length ?? 1})
                </strong>
              </span>
            </div>

            {/* Full-Width Clickable User Account Row */}
            <button
              type="button"
              className="kv-account-bar"
              onClick={() => toggleMenu('account')}
              aria-expanded={openMenu === 'account'}
              aria-haspopup="menu"
              aria-label={`Account menu for ${user.name}`}
            >
              <span className="kv-user-avatar">
                {userInitials}
                <span
                  className="absolute -right-0.5 -bottom-0.5 h-2.5 w-2.5 rounded-full"
                  style={{
                    backgroundColor: 'var(--kv-emerald)',
                    border: '2px solid var(--kv-surface)',
                  }}
                />
              </span>

              <span className="min-w-0 flex-1">
                <span
                  className="block text-[12.5px] font-semibold truncate leading-tight"
                  style={{ color: 'var(--kv-text)' }}
                  title={user.name}
                >
                  {user.name}
                </span>
                <span
                  className="block text-[10px] font-mono truncate mt-0.5 leading-tight"
                  style={{ color: 'var(--kv-text-muted)' }}
                  title={user.email}
                >
                  {user.email}
                </span>
              </span>

              <span className="flex items-center gap-1 shrink-0">
                <span className="scale-[0.9] origin-right inline-flex">
                  <RoleBadge role={user.role} />
                </span>
                <ChevronUp
                  className={`h-3.5 w-3.5 shrink-0 transition-transform duration-150 ${
                    openMenu === 'account' ? 'rotate-180' : ''
                  }`}
                  style={{
                    color:
                      openMenu === 'account' ? 'var(--kv-emerald)' : 'var(--kv-text-muted)',
                  }}
                />
              </span>
            </button>

            {/* Account Popover (full 260px width upward) */}
            {openMenu === 'account' && (
              <div
                role="menu"
                className="kv-modal-in absolute left-[10px] right-[10px] bottom-[calc(100%+6px)] z-[95] rounded-xl border overflow-hidden"
                style={{
                  backgroundColor: 'var(--kv-surface)',
                  borderColor: 'var(--kv-border-strong)',
                  boxShadow: 'var(--kv-popover-shadow)',
                }}
              >
                <div
                  className="px-3.5 py-3 border-b flex items-center justify-between gap-2"
                  style={{
                    borderColor: 'var(--kv-border)',
                    backgroundColor: 'var(--kv-canvas-subtle)',
                  }}
                >
                  <div className="min-w-0">
                    <div
                      className="text-xs font-semibold truncate"
                      style={{ color: 'var(--kv-text)' }}
                    >
                      {user.name}
                    </div>
                    <div
                      className="text-[10.5px] font-mono truncate mt-0.5"
                      style={{ color: 'var(--kv-text-muted)' }}
                    >
                      {user.email}
                    </div>
                  </div>
                  <RoleBadge role={user.role} />
                </div>

                <div className="p-1.5 space-y-0.5">
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => navigateTo('settings')}
                    className="kv-menu-item w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-xs font-medium text-left"
                    style={{ color: 'var(--kv-text)' }}
                  >
                    <Settings
                      className="h-3.5 w-3.5"
                      style={{ color: 'var(--kv-text-muted)' }}
                    />
                    <span>Settings &amp; RBAC</span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      onToggleTheme();
                      setOpenMenu('none');
                    }}
                    className="kv-menu-item w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg text-xs font-medium text-left"
                    style={{ color: 'var(--kv-text)' }}
                  >
                    <span className="flex items-center gap-2.5">
                      {theme === 'dark' ? (
                        <Sun
                          className="h-3.5 w-3.5"
                          style={{ color: 'var(--kv-text-muted)' }}
                        />
                      ) : (
                        <Moon
                          className="h-3.5 w-3.5"
                          style={{ color: 'var(--kv-text-muted)' }}
                        />
                      )}
                      <span>{theme === 'dark' ? 'Light Theme' : 'Obsidian Dark'}</span>
                    </span>
                    <span
                      className="text-[10px] font-mono uppercase"
                      style={{ color: 'var(--kv-text-muted)' }}
                    >
                      {theme}
                    </span>
                  </button>

                  {isDesktop && onOpenDesktopConnections && (
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setOpenMenu('none');
                        setDrawerOpen(false);
                        onOpenDesktopConnections();
                      }}
                      className="kv-menu-item w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-xs font-medium text-left"
                      style={{ color: 'var(--kv-cyan)' }}
                    >
                      <Server className="h-3.5 w-3.5" />
                      <span>Server Connections</span>
                    </button>
                  )}

                  <div
                    className="my-1 border-t"
                    style={{ borderColor: 'var(--kv-border)' }}
                  />

                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setOpenMenu('none');
                      setDrawerOpen(false);
                      void onLogout();
                    }}
                    className="kv-menu-item-danger w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-xs font-medium text-left"
                    style={{ color: 'var(--kv-crimson)' }}
                  >
                    <LogOut className="h-3.5 w-3.5" />
                    <span>{isDesktop ? 'Disconnect Server' : 'Sign Out'}</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        </aside>

        {/* Floating Drag Ghost for Org Icon Reordering */}
        {orgDrag && (() => {
          const draggedOrg = organizations.find((o) => o.id === orgDrag.orgId);
          if (!draggedOrg) return null;
          const palette = orgAccentById.get(draggedOrg.id) ?? getOrgAccent(orgDrag.fromIndex);
          const isDraggedActive = draggedOrg.id === (activeOrg?.id ?? selectedOrgId);
          return (
            <div
              aria-hidden="true"
              className="kv-org-tile kv-org-drag-ghost fixed"
              style={
                {
                  '--org-accent': palette.accent,
                  '--org-accent-soft': palette.soft,
                  '--org-accent-border': palette.border,
                  '--org-accent-glow': palette.glow,
                  position: 'fixed',
                  left: `${orgDrag.left}px`,
                  top: `${orgDrag.top}px`,
                  width: `${orgDrag.width}px`,
                  height: `${orgDrag.height}px`,
                  background: isDraggedActive
                    ? `linear-gradient(145deg, ${palette.soft} 0%, var(--kv-rail-tile) 100%)`
                    : 'var(--kv-rail-tile-hover)',
                  borderColor: palette.accent,
                  color: isDraggedActive ? palette.accent : 'var(--kv-text)',
                } as CSSProperties
              }
            >
              {getOrgMonogram(draggedOrg.name)}
            </div>
          );
        })()}

        {/* Floating Rail Tooltip (never clipped by overflow) */}
        {tooltip && openMenu === 'none' && !orgDrag && (
          <div
            role="tooltip"
            className="fixed left-[64px] z-[120] pointer-events-none rounded-lg border px-2.5 py-1.5 whitespace-nowrap"
            style={{
              top: `${tooltip.top}px`,
              transform: 'translateY(-50%)',
              backgroundColor: 'var(--kv-surface-raised)',
              borderColor: 'var(--kv-border-strong)',
              boxShadow: 'var(--kv-popover-shadow)',
            }}
          >
            <div
              className="text-xs font-semibold flex items-center gap-1.5"
              style={{ color: 'var(--kv-text)' }}
            >
              <span>{tooltip.title}</span>
              {tooltip.kbd && (
                <span
                  className="text-[9.5px] font-mono px-1 py-0.5 rounded border"
                  style={{
                    backgroundColor: 'var(--kv-inset)',
                    borderColor: 'var(--kv-border)',
                    color: 'var(--kv-text-muted)',
                  }}
                >
                  {tooltip.kbd}
                </span>
              )}
            </div>
            {tooltip.meta && (
              <div
                className="text-[10.5px] font-mono mt-0.5"
                style={{ color: 'var(--kv-text-muted)' }}
              >
                {tooltip.meta}
              </div>
            )}
          </div>
        )}

        {/* =================================================================
            Main Workspace Column + Ultra-Clean 52px Top Header
           ================================================================= */}
        <div className="flex-1 flex flex-col min-w-0 min-h-0 overflow-hidden">
          <header
            data-tauri-drag-region={isDesktop ? '' : undefined}
            className="kv-top-header h-[52px] px-4 sm:px-5 border-b flex items-center justify-between gap-3 shrink-0 backdrop-blur-md z-25"
            style={{
              backgroundColor: 'var(--kv-header-bg)',
              borderColor: 'var(--kv-border)',
            }}
          >
            {/* Left: Drawer Button (<=960px) + Bold Page Title + Scope Pill */}
            <div className="flex items-center gap-2.5 min-w-0 flex-1">
              <button
                type="button"
                onClick={() => setDrawerOpen((prev) => !prev)}
                className="kv-mobile-drawer-btn h-8 w-8 rounded-lg border items-center justify-center shrink-0 transition-colors"
                style={{
                  borderColor: 'var(--kv-border-strong)',
                  backgroundColor: 'var(--kv-surface-raised)',
                  color: 'var(--kv-text-secondary)',
                }}
                aria-label="Toggle navigation drawer"
              >
                <Menu className="h-4 w-4" />
              </button>

              <h1
                className="text-[15px] sm:text-[15.5px] font-bold tracking-tight truncate"
                style={{ color: 'var(--kv-text)' }}
              >
                {activeNavMeta.label}
              </h1>

              {isGlobalView ? (
                <span
                  className="kv-header-context-pill inline-flex items-center justify-center gap-1.5 h-7 px-2.5 rounded-full border font-mono text-[11px] font-semibold leading-none shrink-0 select-none"
                  style={{
                    backgroundColor: 'var(--kv-cyan-soft)',
                    borderColor: 'var(--kv-cyan-border)',
                    color: 'var(--kv-cyan)',
                  }}
                  title="Global console across all organizations"
                >
                  <Globe className="h-3 w-3 shrink-0" />
                  <span className="kv-pill-text">
                    {isSettingsView ? `Settings · ${activeSettingsMeta.label}` : 'Global Vault'}
                  </span>
                </span>
              ) : (
                activeProject && (
                  <button
                    type="button"
                    onClick={handleContextPillClick}
                    className={`kv-header-context-pill relative overflow-hidden inline-flex items-center justify-center gap-1.5 h-7 px-2.5 rounded-full border font-mono text-[11px] font-semibold leading-none transition-colors max-w-[240px] shrink-0 ${
                      envPalette.isProd ? 'kv-env-prod-sheen' : ''
                    }`}
                    style={{
                      backgroundColor: envPalette.isProd
                        ? 'var(--kv-emerald-soft)'
                        : 'var(--kv-inset)',
                      borderColor: envPalette.isProd
                        ? 'var(--kv-emerald-border)'
                        : 'var(--kv-border-strong)',
                      color: 'var(--kv-text-secondary)',
                    }}
                    title={`${activeOrg?.name ?? ''} / ${activeProject.name} (${selectedEnv.toUpperCase()})`}
                  >
                    <span
                      className="h-1.5 w-1.5 rounded-full shrink-0"
                      style={{
                        backgroundColor: envPalette.color,
                        boxShadow: envPalette.isProd
                          ? '0 0 6px rgba(16, 185, 129, 0.7)'
                          : undefined,
                      }}
                    />
                    <span className="kv-pill-text truncate" style={{ color: 'var(--kv-text)' }}>
                      {activeProject.name}
                    </span>
                    <span className="kv-pill-text" style={{ color: 'var(--kv-text-muted)' }}>·</span>
                    <span
                      className="kv-pill-text uppercase tracking-wider shrink-0"
                      style={{ color: envPalette.color }}
                    >
                      {selectedEnv}
                    </span>
                  </button>
                )
              )}
            </div>

            {/* Right: LIVE Status + Refresh + Kill Switch */}
            <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
              <span
                className="inline-flex items-center justify-center gap-1.5 h-8 px-2.5 rounded-lg text-[11px] font-mono font-semibold leading-none tracking-wider border select-none"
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
                    liveStatus === 'live'
                      ? 'kv-live-radar'
                      : liveStatus === 'reconnecting'
                        ? 'animate-pulse'
                        : ''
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
                <span className="kv-pill-text">
                  {liveStatus === 'live'
                    ? 'LIVE'
                    : liveStatus === 'reconnecting'
                      ? 'SYNC'
                      : 'OFFLINE'}
                </span>
              </span>

              {onManualRefresh && (
                <button
                  type="button"
                  onClick={onManualRefresh}
                  disabled={refreshing}
                  className="h-8 w-8 rounded-lg border inline-flex items-center justify-center transition-colors disabled:opacity-50"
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
                className={`inline-flex items-center justify-center gap-1.5 h-8 px-2.5 rounded-lg text-[11px] font-mono font-semibold leading-none tracking-wide transition-all disabled:opacity-45 disabled:cursor-not-allowed ${
                  isKillOn ? 'kv-kill-pulse' : ''
                }`}
                style={{
                  backgroundColor: isKillOn ? 'var(--kv-crimson)' : 'var(--kv-crimson-soft)',
                  border: `1px solid ${isKillOn ? 'var(--kv-crimson)' : 'var(--kv-crimson-border)'}`,
                  color: isKillOn ? '#ffffff' : 'var(--kv-crimson)',
                }}
              >
                <Power className="h-3.5 w-3.5 shrink-0" />
                <span className="kv-kill-label-full kv-pill-text">
                  {isKillOn ? 'KILL ACTIVE' : 'KILL SWITCH'}
                </span>
                <span className="kv-kill-label-short kv-pill-text">{isKillOn ? 'ON' : 'KILL'}</span>
              </button>
            </div>
          </header>

          {/* Slim Mobile Context Strip (<= 540px only) */}
          <button
            type="button"
            onClick={() => setDrawerOpen(true)}
            className="kv-mobile-context-strip w-full px-3 py-1.5 border-b items-center justify-between gap-2 text-left shrink-0"
            style={{
              backgroundColor: 'var(--kv-canvas-subtle)',
              borderColor: 'var(--kv-border)',
            }}
          >
            {isGlobalView ? (
              <>
                <span className="flex items-center gap-1.5 min-w-0 text-xs">
                  <Globe className="h-3 w-3 shrink-0" style={{ color: 'var(--kv-cyan)' }} />
                  <span className="truncate font-semibold" style={{ color: 'var(--kv-text)' }}>
                    Global Vault
                  </span>
                  <span style={{ color: 'var(--kv-text-muted)' }}>·</span>
                  <span
                    className="truncate text-[11px]"
                    style={{ color: 'var(--kv-text-secondary)' }}
                  >
                    All Organizations
                  </span>
                </span>
                <span
                  className="px-2 py-0.5 rounded font-mono text-[10px] font-bold uppercase shrink-0"
                  style={{
                    backgroundColor: 'var(--kv-cyan-soft)',
                    border: '1px solid var(--kv-cyan-border)',
                    color: 'var(--kv-cyan)',
                  }}
                >
                  GLOBAL
                </span>
              </>
            ) : (
              <>
                <span className="flex items-center gap-1.5 min-w-0 text-xs">
                  <span
                    className="h-2 w-2 rounded-[2px] shrink-0"
                    style={{ backgroundColor: activeOrgAccent.accent }}
                  />
                  <span
                    className="truncate font-medium"
                    style={{ color: 'var(--kv-text-secondary)' }}
                  >
                    {activeOrg?.name}
                  </span>
                  <span style={{ color: 'var(--kv-text-muted)' }}>/</span>
                  <span className="truncate font-semibold" style={{ color: 'var(--kv-text)' }}>
                    {activeProject?.name ?? 'No project'}
                  </span>
                </span>
                <span
                  className={`relative overflow-hidden px-2 py-0.5 rounded font-mono text-[10px] font-bold uppercase shrink-0 ${
                    envPalette.isProd ? 'kv-env-prod-sheen' : ''
                  }`}
                  style={{
                    backgroundColor: envPalette.soft,
                    border: `1px solid ${envPalette.border}`,
                    color: envPalette.color,
                  }}
                >
                  {selectedEnv}
                </span>
              </>
            )}
          </button>

          {/* Main Content Area */}
          <main className="flex-1 min-h-0 overflow-y-auto px-4 sm:px-6 py-5 sm:py-6">
            <div className="max-w-[1440px] mx-auto">{children}</div>
          </main>
        </div>
      </div>

      {/* Kill Switch Confirm Dialog */}
      <ConfirmDialog
        open={killConfirmOpen}
        onClose={() => setKillConfirmOpen(false)}
        onConfirm={handleConfirmKill}
        busy={killBusy}
        danger={!isKillOn}
        title={isKillOn ? 'Disengage Global Kill Switch?' : 'Engage Global Emergency Kill Switch?'}
        description={
          isKillOn
            ? 'All enabled routes and valid agent tokens will immediately resume forwarding requests to upstream APIs.'
            : 'Every single proxy request (/r/* and /v1/proxy) across all projects and agents will immediately fail closed with HTTP 503. Existing Control Plane admin sessions remain active.'
        }
        confirmLabel={isKillOn ? 'Resume Proxy Traffic' : 'Engage Kill Switch Now'}
      />
    </div>
  );
}
