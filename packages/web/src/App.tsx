import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import type {
  DashboardOverview,
  LiveConnectionStatus,
  LiveEvent,
  Organization,
  Project,
  SystemState,
  UserSummary,
} from '@keyveil/shared';
import { FolderPlus, Plus, RefreshCw, ShieldAlert } from 'lucide-react';
import { api, ApiError, setActiveServerBaseUrl } from './lib/api';
import {
  desktop,
  isTauriDesktop,
  onTrayToggleKillSwitch,
  type DesktopServerProfile,
} from './lib/desktop';
import { subscribeLiveEvents } from './lib/live';
import { parseCsvList, slugify } from './lib/format';
import { useTheme } from './lib/theme';
import {
  AppShell,
  type NavSection,
  type SettingsSection,
  type SettingsSidebarCounts,
} from './components/AppShell';
import { EmptyState } from './components/EmptyState';
import { KeyveilLogo } from './components/Logo';
import { Modal } from './components/Modal';
import { ToastProvider, useToast } from './components/Toast';
import { AuthGate } from './views/AuthGate';
import { DesktopConnectView } from './views/DesktopConnectView';
import { OverviewView } from './views/OverviewView';
import { SecretsView } from './views/SecretsView';
import { RoutesView } from './views/RoutesView';
import { AgentsView } from './views/AgentsView';
import { ApprovalsView } from './views/ApprovalsView';
import { AuditWebhooksView } from './views/AuditWebhooksView';
import { MigrationView } from './views/MigrationView';
import { SettingsView } from './views/SettingsView';

const STORAGE_ORG_KEY = 'keyveil_org_id';
const STORAGE_PROJECT_KEY = 'keyveil_project_id';
const STORAGE_ENV_KEY = 'keyveil_env';
const STORAGE_ORG_ORDER_PREFIX = 'keyveil_org_order:';

function readSavedOrgOrder(scopeKey: string): string[] {
  try {
    const raw = localStorage.getItem(`${STORAGE_ORG_ORDER_PREFIX}${scopeKey}`);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

function writeSavedOrgOrder(scopeKey: string, ids: string[]): void {
  try {
    localStorage.setItem(`${STORAGE_ORG_ORDER_PREFIX}${scopeKey}`, JSON.stringify(ids));
  } catch {
    // ignore storage quota / privacy errors
  }
}

function applySavedOrgOrder(orgs: Organization[], savedIds: string[]): Organization[] {
  if (savedIds.length === 0 || orgs.length <= 1) return orgs;
  const byId = new Map(orgs.map((o) => [o.id, o]));
  const ordered: Organization[] = [];
  const seen = new Set<string>();
  for (const id of savedIds) {
    const match = byId.get(id);
    if (match && !seen.has(id)) {
      ordered.push(match);
      seen.add(id);
    }
  }
  for (const org of orgs) {
    if (!seen.has(org.id)) {
      ordered.push(org);
    }
  }
  return ordered;
}

function KeyveilConsole() {
  const { theme, toggleTheme } = useTheme();
  const { pushToast } = useToast();
  const desktopMode = isTauriDesktop();

  // Desktop Profile State (only used when running inside Tauri Desktop)
  const [desktopProfiles, setDesktopProfiles] = useState<DesktopServerProfile[]>([]);
  const [activeProfileId, setActiveProfileId] = useState<string | null>(null);
  const [showDesktopManager, setShowDesktopManager] = useState(false);
  const [desktopConnError, setDesktopConnError] = useState<string | null>(null);
  const [trayKillSwitchTrigger, setTrayKillSwitchTrigger] = useState(0);

  // Boot & Auth State
  const [booting, setBooting] = useState(true);
  const [bootError, setBootError] = useState<string | null>(null);
  const [initialized, setInitialized] = useState(false);
  const [user, setUser] = useState<UserSummary | null>(null);

  // Navigation & Global Workspace Context
  const [activeNav, setActiveNav] = useState<NavSection>('overview');
  const [settingsSection, setSettingsSection] = useState<SettingsSection>('organizations');
  const [settingsCounts, setSettingsCounts] = useState<SettingsSidebarCounts>({});
  const lastNonSettingsNavRef = useRef<NavSection>('overview');

  const handleSelectNav = useCallback((nav: NavSection) => {
    if (nav !== 'settings') {
      lastNonSettingsNavRef.current = nav;
    }
    setActiveNav(nav);
  }, []);

  const handleExitSettings = useCallback(() => {
    setActiveNav(lastNonSettingsNavRef.current);
  }, []);
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [orgOrderIds, setOrgOrderIds] = useState<string[]>(() => readSavedOrgOrder('browser'));
  const [allProjects, setAllProjects] = useState<Project[]>([]);
  const [selectedOrgId, setSelectedOrgId] = useState<string>(() => {
    try {
      return localStorage.getItem(STORAGE_ORG_KEY) ?? '';
    } catch {
      return '';
    }
  });
  const [selectedProjectId, setSelectedProjectId] = useState<string>(() => {
    try {
      return localStorage.getItem(STORAGE_PROJECT_KEY) ?? '';
    } catch {
      return '';
    }
  });
  const [selectedEnv, setSelectedEnv] = useState<string>(() => {
    try {
      return localStorage.getItem(STORAGE_ENV_KEY) ?? 'dev';
    } catch {
      return 'dev';
    }
  });

  // Quick Create Project Modal (when switching into an org that has 0 projects or via Project Picker)
  const [quickProjOpen, setQuickProjOpen] = useState(false);
  const [quickProjName, setQuickProjName] = useState('');
  const [quickProjSlug, setQuickProjSlug] = useState('');
  const [quickProjDesc, setQuickProjDesc] = useState('');
  const [quickProjEnvs, setQuickProjEnvs] = useState('dev, staging, prod');
  const [creatingQuickProj, setCreatingQuickProj] = useState(false);

  // Quick Create Organization Modal (triggered from "+" on the far-left Org Rail)
  const [quickOrgOpen, setQuickOrgOpen] = useState(false);
  const [quickOrgName, setQuickOrgName] = useState('');
  const [quickOrgSlug, setQuickOrgSlug] = useState('');
  const [quickOrgDesc, setQuickOrgDesc] = useState('');
  const [creatingQuickOrg, setCreatingQuickOrg] = useState(false);

  // Live Telemetry & Real-Time Stream State
  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [system, setSystem] = useState<SystemState | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [liveStatus, setLiveStatus] = useState<LiveConnectionStatus>('disconnected');
  const [liveTick, setLiveTick] = useState(0);
  const [latestLiveEvent, setLatestLiveEvent] = useState<LiveEvent | null>(null);
  const [recentFlashIds, setRecentFlashIds] = useState<Set<string>>(() => new Set());

  const selectedOrgIdRef = useRef(selectedOrgId);
  selectedOrgIdRef.current = selectedOrgId;
  const selectedProjectIdRef = useRef(selectedProjectId);
  selectedProjectIdRef.current = selectedProjectId;
  const overviewReqIdRef = useRef(0);
  const syncDebounceRef = useRef<number | null>(null);
  const pendingFullSyncRef = useRef(false);

  const activeDesktopProfile = useMemo(
    () => desktopProfiles.find((p) => p.id === activeProfileId) ?? null,
    [desktopProfiles, activeProfileId],
  );

  const orgOrderScopeKey = activeProfileId ?? 'browser';

  useEffect(() => {
    setOrgOrderIds(readSavedOrgOrder(orgOrderScopeKey));
  }, [orgOrderScopeKey]);

  const orderedOrganizations = useMemo(
    () => applySavedOrgOrder(organizations, orgOrderIds),
    [organizations, orgOrderIds],
  );

  const handleReorderOrganizations = useCallback(
    (nextIds: string[]) => {
      setOrgOrderIds(nextIds);
      writeSavedOrgOrder(orgOrderScopeKey, nextIds);
    },
    [orgOrderScopeKey],
  );

  const orgProjects = useMemo(
    () =>
      selectedOrgId
        ? allProjects.filter((p) => p.organizationId === selectedOrgId)
        : allProjects,
    [allProjects, selectedOrgId],
  );

  const selectedOrg = useMemo(
    () => orderedOrganizations.find((o) => o.id === selectedOrgId) ?? orderedOrganizations[0] ?? null,
    [orderedOrganizations, selectedOrgId],
  );

  const activeProject = useMemo(
    () => orgProjects.find((p) => p.id === selectedProjectId) ?? orgProjects[0] ?? null,
    [orgProjects, selectedProjectId],
  );

  const markAuditIdFlashing = useCallback((entryId: string) => {
    setRecentFlashIds((prev) => {
      const next = new Set(prev);
      next.add(entryId);
      return next;
    });
    window.setTimeout(() => {
      setRecentFlashIds((prev) => {
        if (!prev.has(entryId)) return prev;
        const next = new Set(prev);
        next.delete(entryId);
        return next;
      });
    }, 2400);
  }, []);

  const refreshDesktopProfiles = useCallback(async () => {
    if (!desktopMode) return { profiles: [] as DesktopServerProfile[], activeProfileId: null };
    const listed = await desktop.listProfiles();
    setDesktopProfiles(listed.profiles);
    setActiveProfileId(listed.activeProfileId);
    const active = listed.profiles.find((p) => p.id === listed.activeProfileId) ?? null;
    setActiveServerBaseUrl(active?.serverUrl ?? null);
    return listed;
  }, [desktopMode]);

  const connectToDesktopProfile = useCallback(
    async (profile: DesktopServerProfile) => {
      setBooting(true);
      setDesktopConnError(null);
      setBootError(null);
      setActiveProfileId(profile.id);
      setActiveServerBaseUrl(profile.serverUrl);
      setOrganizations([]);
      setAllProjects([]);
      setOverview(null);
      setSystem(null);
      setSettingsCounts({});

      try {
        const status = await api.auth.status();
        setInitialized(status.initialized);
        if (status.authenticated && status.user) {
          setUser(status.user);
          setShowDesktopManager(false);
          await refreshDesktopProfiles();
        } else {
          setUser(null);
          setDesktopConnError(
            status.initialized
              ? `Token for "${profile.name}" was rejected (invalid, expired, or revoked). Update its kvo_... token below.`
              : `"${profile.name}" is not initialized yet. Open ${profile.serverUrl} once in a browser to complete setup.`,
          );
          setShowDesktopManager(true);
        }
      } catch (err) {
        setUser(null);
        setDesktopConnError(
          err instanceof ApiError
            ? `Could not reach "${profile.name}" (${profile.serverUrl}): ${err.message}`
            : `Could not reach "${profile.name}" (${profile.serverUrl}).`,
        );
        setShowDesktopManager(true);
      } finally {
        setBooting(false);
      }
    },
    [refreshDesktopProfiles],
  );

  const loadAuthStatus = useCallback(async () => {
    setBooting(true);
    setBootError(null);
    setDesktopConnError(null);

    if (desktopMode) {
      try {
        const listed = await refreshDesktopProfiles();
        const active =
          listed.profiles.find((p) => p.id === listed.activeProfileId) ??
          listed.profiles[0] ??
          null;

        if (!active) {
          setUser(null);
          setShowDesktopManager(true);
          setBooting(false);
          return;
        }

        if (listed.activeProfileId !== active.id) {
          await desktop.setActiveProfile(active.id);
          setActiveProfileId(active.id);
        }
        setActiveServerBaseUrl(active.serverUrl);

        const status = await api.auth.status();
        setInitialized(status.initialized);
        if (status.authenticated && status.user) {
          setUser(status.user);
          setShowDesktopManager(false);
        } else {
          setUser(null);
          setDesktopConnError(
            status.initialized
              ? `Operator token for "${active.name}" is no longer valid. Update its kvo_... token or choose another server.`
              : `"${active.name}" is not initialized yet. Complete first-run setup in a browser first.`,
          );
          setShowDesktopManager(true);
        }
      } catch (err) {
        setUser(null);
        setDesktopConnError(
          err instanceof ApiError
            ? err.message
            : 'Unable to reach your saved Keyveil server.',
        );
        setShowDesktopManager(true);
      } finally {
        setBooting(false);
      }
      return;
    }

    // Standard Browser Mode
    try {
      const status = await api.auth.status();
      setInitialized(status.initialized);
      setUser(status.authenticated ? status.user : null);
    } catch (err) {
      setBootError(
        err instanceof ApiError
          ? err.message
          : 'Unable to connect to Keyveil Control Plane API.',
      );
    } finally {
      setBooting(false);
    }
  }, [desktopMode, refreshDesktopProfiles]);

  const loadWorkspaceData = useCallback(
    async (
      overrideOrgId?: string,
      opts?: { silent?: boolean },
      overrideProjectId?: string,
    ) => {
      if (!opts?.silent) {
        setRefreshing(true);
      }
      try {
        const [orgList, projList, sys] = await Promise.all([
          api.organizations.list(),
          api.projects.list(),
          api.system.get(),
        ]);

        setOrganizations(orgList);
        setAllProjects(projList);
        setSystem(sys);

        const candidateOrgId = overrideOrgId ?? selectedOrgIdRef.current;
        const resolvedOrg =
          orgList.find((o) => o.id === candidateOrgId) ?? orgList[0] ?? null;
        const activeOrgId = resolvedOrg?.id ?? '';

        if (activeOrgId !== selectedOrgIdRef.current) {
          selectedOrgIdRef.current = activeOrgId;
          setSelectedOrgId(activeOrgId);
          try {
            localStorage.setItem(STORAGE_ORG_KEY, activeOrgId);
          } catch {
            // ignore
          }
        }

        const filteredProjects = activeOrgId
          ? projList.filter((p) => p.organizationId === activeOrgId)
          : projList;

        const candidateProjectId =
          overrideProjectId !== undefined ? overrideProjectId : selectedProjectIdRef.current;
        const resolvedProject =
          filteredProjects.find((p) => p.id === candidateProjectId) ??
          filteredProjects[0] ??
          null;
        const activeProjectId = resolvedProject?.id ?? '';

        if (activeProjectId !== selectedProjectIdRef.current) {
          selectedProjectIdRef.current = activeProjectId;
          setSelectedProjectId(activeProjectId);
          try {
            localStorage.setItem(STORAGE_PROJECT_KEY, activeProjectId);
          } catch {
            // ignore
          }
        }

        const reqId = ++overviewReqIdRef.current;
        const ov = await api.overview.get({
          organizationId: activeOrgId || undefined,
          projectId: activeProjectId || undefined,
        });
        if (reqId === overviewReqIdRef.current) {
          setOverview(ov);
        }
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          return; // Handled cleanly by unauthorized hook
        }
        if (!opts?.silent) {
          pushToast(
            err instanceof ApiError ? err.message : 'Failed to refresh vault telemetry',
            'error',
          );
        }
      } finally {
        if (!opts?.silent) {
          setRefreshing(false);
        }
      }
    },
    [pushToast],
  );

  const loadWorkspaceDataRef = useRef(loadWorkspaceData);
  loadWorkspaceDataRef.current = loadWorkspaceData;

  // Register 401 session/token expired handler
  useEffect(() => {
    api.setUnauthorizedHandler(() => {
      setUser((prev) => {
        if (prev) {
          if (desktopMode) {
            setDesktopConnError(
              'Operator token expired or was revoked. Update your Keychain token or pick another server.',
            );
            setShowDesktopManager(true);
            pushToast('Operator token rejected — check server connection', 'warning');
          } else {
            pushToast('Session expired — please sign in again', 'warning');
          }
        }
        return null;
      });
    });
    return () => api.setUnauthorizedHandler(null);
  }, [desktopMode, pushToast]);

  // Initial bootstrap
  useEffect(() => {
    void loadAuthStatus();
  }, [loadAuthStatus]);

  // Initial workspace load once authenticated
  useEffect(() => {
    if (!user) return;
    void loadWorkspaceData();
  }, [user, loadWorkspaceData]);

  // Gentle fallback polling: 60s when live SSE connected, 30s if not live
  useEffect(() => {
    if (!user) return;
    const intervalMs = liveStatus === 'live' ? 60_000 : 30_000;
    const timer = window.setInterval(() => {
      void loadWorkspaceDataRef.current(undefined, { silent: true });
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [user, liveStatus]);

  // Real-time SSE live event subscription (Browser EventSource or Tauri 2 Rust SSE bridge)
  useEffect(() => {
    if (!user) {
      setLiveStatus('disconnected');
      return;
    }

    const unsubscribe = subscribeLiveEvents({
      onStatus: (status) => {
        setLiveStatus(status);
      },
      onEvent: (event) => {
        if (event.type === 'connected') {
          setLiveStatus('live');
          return;
        }

        setLatestLiveEvent(event);

        // Instant optimistic kill-switch update (<10ms)
        if (
          event.type === 'system.changed' &&
          typeof event.summary?.globalKillSwitch === 'boolean'
        ) {
          const nextKill = event.summary.globalKillSwitch;
          setSystem((prev) => (prev ? { ...prev, globalKillSwitch: nextKill } : prev));
          setOverview((prev) =>
            prev
              ? { ...prev, system: { ...prev.system, globalKillSwitch: nextKill } }
              : prev,
          );
        }

        // Instant optimistic Overview update for proxy hits (<10ms)
        if (event.type === 'proxy.hit') {
          const currentOrgId = selectedOrgIdRef.current;
          const currentProjId = selectedProjectIdRef.current;
          const matchesOrg =
            !currentOrgId || !event.organizationId || event.organizationId === currentOrgId;
          const matchesProject =
            !currentProjId || !event.projectId || event.projectId === currentProjId;

          if (event.auditEntry?.id) {
            markAuditIdFlashing(event.auditEntry.id);
          }

          const decision = event.summary?.decision ?? event.auditEntry?.decision;
          const isApprovalReq = decision === 'approval_required';

          if (matchesOrg && matchesProject) {
            const redactionsDelta =
              event.summary?.redactionsCount ?? event.auditEntry?.redactionsCount ?? 0;
            const tokensDelta =
              event.summary?.tokensUsed ?? event.auditEntry?.tokensUsed ?? 0;

            const isAllowed = decision === 'allow' || decision === 'redacted';
            const isDenied =
              decision === 'deny' ||
              decision === 'approval_required' ||
              decision === 'honey_token' ||
              decision === 'error';
            const isHoney = decision === 'honey_token';

            setOverview((prev) => {
              if (!prev) return prev;
              let nextRecent = prev.recentAudit;
              if (event.auditEntry) {
                const entry = event.auditEntry;
                const deduped = prev.recentAudit.filter((e) => e.id !== entry.id);
                nextRecent = [entry, ...deduped].slice(0, 15);
              }
              return {
                ...prev,
                counts: {
                  ...prev.counts,
                  pendingApprovals: prev.counts.pendingApprovals + (isApprovalReq ? 1 : 0),
                },
                globalCounts: prev.globalCounts
                  ? {
                      ...prev.globalCounts,
                      pendingApprovals:
                        prev.globalCounts.pendingApprovals + (isApprovalReq ? 1 : 0),
                      auditEntries:
                        prev.globalCounts.auditEntries + (event.auditEntry ? 1 : 0),
                    }
                  : prev.globalCounts,
                traffic24h: {
                  ...prev.traffic24h,
                  totalRequests: prev.traffic24h.totalRequests + 1,
                  allowed: prev.traffic24h.allowed + (isAllowed ? 1 : 0),
                  denied: prev.traffic24h.denied + (isDenied ? 1 : 0),
                  redactions: prev.traffic24h.redactions + redactionsDelta,
                  honeyTokenHits: prev.traffic24h.honeyTokenHits + (isHoney ? 1 : 0),
                  tokensUsed: prev.traffic24h.tokensUsed + (tokensDelta || 0),
                },
                recentAudit: nextRecent,
              };
            });
          } else if (isApprovalReq || event.auditEntry) {
            setOverview((prev) =>
              prev?.globalCounts
                ? {
                    ...prev,
                    globalCounts: {
                      ...prev.globalCounts,
                      pendingApprovals:
                        prev.globalCounts.pendingApprovals + (isApprovalReq ? 1 : 0),
                      auditEntries:
                        prev.globalCounts.auditEntries + (event.auditEntry ? 1 : 0),
                    },
                  }
                : prev,
            );
          }
        }

        // Debounced (~350ms) silent background sync + liveTick for active view
        if (
          event.type === 'organization.changed' ||
          event.type === 'project.changed' ||
          event.type === 'system.changed'
        ) {
          pendingFullSyncRef.current = true;
        }

        if (syncDebounceRef.current !== null) {
          window.clearTimeout(syncDebounceRef.current);
        }

        syncDebounceRef.current = window.setTimeout(() => {
          syncDebounceRef.current = null;
          const fullSync = pendingFullSyncRef.current;
          pendingFullSyncRef.current = false;

          setLiveTick((t) => t + 1);

          if (fullSync) {
            void loadWorkspaceDataRef.current(undefined, { silent: true });
          } else {
            const reqId = ++overviewReqIdRef.current;
            void api.overview
              .get({
                organizationId: selectedOrgIdRef.current || undefined,
                projectId: selectedProjectIdRef.current || undefined,
              })
              .then((ov) => {
                if (reqId === overviewReqIdRef.current) {
                  setOverview(ov);
                  if (ov.system) setSystem(ov.system);
                }
              })
              .catch(() => {
                // Silent background refresh ignores transient errors
              });
          }
        }, 350);
      },
    });

    return () => {
      if (syncDebounceRef.current !== null) {
        window.clearTimeout(syncDebounceRef.current);
        syncDebounceRef.current = null;
      }
      pendingFullSyncRef.current = false;
      unsubscribe();
    };
  }, [user, activeProfileId, markAuditIdFlashing]);

  // Sync live connection / Kill Switch / pending approvals status to macOS Menu Bar tray
  useEffect(() => {
    if (!desktopMode) return;
    const activeSystem = system ?? overview?.system ?? null;
    void desktop.updateTrayStatus({
      connected: Boolean(user && activeDesktopProfile),
      serverName: activeDesktopProfile?.name ?? null,
      killSwitch: Boolean(activeSystem?.globalKillSwitch),
      pendingApprovals:
        overview?.globalCounts?.pendingApprovals ?? overview?.counts.pendingApprovals ?? 0,
    });
  }, [desktopMode, user, activeDesktopProfile, system, overview]);

  // Listen for macOS Menu Bar tray "Toggle Emergency Kill Switch" action
  useEffect(() => {
    if (!desktopMode) return;
    return onTrayToggleKillSwitch(() => {
      if (!user) {
        setShowDesktopManager(true);
        pushToast('Connect to a Keyveil server first to toggle the Kill Switch', 'warning');
        return;
      }
      if (user.role !== 'admin') {
        pushToast('Admin role is required to toggle the Global Kill Switch', 'warning');
        return;
      }
      setShowDesktopManager(false);
      setTrayKillSwitchTrigger((n) => n + 1);
    });
  }, [desktopMode, user, pushToast]);

  // Ensure selectedEnv stays valid for selectedProject
  useEffect(() => {
    const proj = orgProjects.find((p) => p.id === selectedProjectId);
    if (proj && proj.environments.length > 0 && !proj.environments.includes(selectedEnv)) {
      const fallback = proj.environments[0];
      setSelectedEnv(fallback);
      try {
        localStorage.setItem(STORAGE_ENV_KEY, fallback);
      } catch {
        // ignore
      }
    }
  }, [orgProjects, selectedProjectId, selectedEnv]);

  const handleSelectOrg = (orgId: string) => {
    selectedOrgIdRef.current = orgId;
    setSelectedOrgId(orgId);
    try {
      localStorage.setItem(STORAGE_ORG_KEY, orgId);
    } catch {
      // ignore
    }
    const matching = allProjects.filter((p) => p.organizationId === orgId);
    const nextProjId = matching[0]?.id ?? '';
    selectedProjectIdRef.current = nextProjId;
    setSelectedProjectId(nextProjId);
    try {
      localStorage.setItem(STORAGE_PROJECT_KEY, nextProjId);
    } catch {
      // ignore
    }
    void loadWorkspaceData(orgId, undefined, nextProjId);
  };

  const handleSelectProject = (id: string) => {
    selectedProjectIdRef.current = id;
    setSelectedProjectId(id);
    try {
      localStorage.setItem(STORAGE_PROJECT_KEY, id);
    } catch {
      // ignore
    }
    const reqId = ++overviewReqIdRef.current;
    setRefreshing(true);
    void api.overview
      .get({
        organizationId: selectedOrgIdRef.current || undefined,
        projectId: id || undefined,
      })
      .then((ov) => {
        if (reqId === overviewReqIdRef.current) {
          setOverview(ov);
          if (ov.system) setSystem(ov.system);
        }
      })
      .catch((err) => {
        if (err instanceof ApiError && err.status === 401) return;
        if (reqId === overviewReqIdRef.current) {
          pushToast(
            err instanceof ApiError ? err.message : 'Failed to load project telemetry',
            'error',
          );
        }
      })
      .finally(() => {
        if (reqId === overviewReqIdRef.current) {
          setRefreshing(false);
        }
      });
  };

  const handleSelectEnv = (env: string) => {
    setSelectedEnv(env);
    try {
      localStorage.setItem(STORAGE_ENV_KEY, env);
    } catch {
      // ignore
    }
  };

  const handleSwitchDesktopProfile = async (profile: DesktopServerProfile) => {
    try {
      await desktop.setActiveProfile(profile.id);
      await connectToDesktopProfile(profile);
      pushToast(`Switched to "${profile.name}"`, 'success');
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : 'Failed to switch server profile',
        'error',
      );
    }
  };

  const handleQuickCreateProject = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedOrgId) return;
    setCreatingQuickProj(true);
    try {
      const envs = parseCsvList(quickProjEnvs);
      const created = await api.projects.create({
        organizationId: selectedOrgId,
        name: quickProjName.trim(),
        slug: quickProjSlug.trim() || slugify(quickProjName),
        description: quickProjDesc.trim(),
        environments: envs.length ? envs : ['dev', 'staging', 'prod'],
      });
      setQuickProjOpen(false);
      setQuickProjName('');
      setQuickProjSlug('');
      setQuickProjDesc('');
      setQuickProjEnvs('dev, staging, prod');
      selectedProjectIdRef.current = created.id;
      setSelectedProjectId(created.id);
      try {
        localStorage.setItem(STORAGE_PROJECT_KEY, created.id);
      } catch {
        // ignore
      }
      pushToast(
        `Created project "${created.name}" in ${selectedOrg?.name ?? 'organization'}`,
        'success',
      );
      await loadWorkspaceData(selectedOrgId, undefined, created.id);
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to create project', 'error');
    } finally {
      setCreatingQuickProj(false);
    }
  };

  const handleQuickCreateOrg = async (e: FormEvent) => {
    e.preventDefault();
    setCreatingQuickOrg(true);
    try {
      const created = await api.organizations.create({
        name: quickOrgName.trim(),
        slug: quickOrgSlug.trim() || slugify(quickOrgName),
        description: quickOrgDesc.trim(),
      });
      setQuickOrgOpen(false);
      setQuickOrgName('');
      setQuickOrgSlug('');
      setQuickOrgDesc('');
      selectedOrgIdRef.current = created.id;
      selectedProjectIdRef.current = '';
      setSelectedOrgId(created.id);
      setSelectedProjectId('');
      try {
        localStorage.setItem(STORAGE_ORG_KEY, created.id);
        localStorage.setItem(STORAGE_PROJECT_KEY, '');
      } catch {
        // ignore
      }
      pushToast(`Created organization "${created.name}"`, 'success');
      await loadWorkspaceData(created.id, undefined, '');
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to create organization', 'error');
    } finally {
      setCreatingQuickOrg(false);
    }
  };

  const handleToggleKillSwitch = async (nextState: boolean) => {
    try {
      const updated = await api.system.update({ globalKillSwitch: nextState });
      setSystem(updated);
      setOverview((prev) => (prev ? { ...prev, system: updated } : prev));
      pushToast(
        nextState
          ? 'EMERGENCY KILL SWITCH ENGAGED — All data-plane proxy traffic is blocked'
          : 'Global kill switch disengaged — Proxy traffic resumed',
        nextState ? 'error' : 'success',
      );
      await loadWorkspaceData();
    } catch (err) {
      pushToast(
        err instanceof ApiError ? err.message : 'Failed to toggle kill switch',
        'error',
      );
    }
  };

  const handleLogout = async () => {
    if (desktopMode) {
      setShowDesktopManager(true);
      return;
    }
    try {
      await api.auth.logout();
    } catch {
      // Clear local session regardless
    }
    setUser(null);
    setOverview(null);
    setOrganizations([]);
    setAllProjects([]);
    setSettingsCounts({});
    pushToast('Signed out cleanly', 'info');
  };

  if (booting) {
    return (
      <div className="min-h-screen kv-canvas-bg flex flex-col items-center justify-center p-6">
        <KeyveilLogo size={46} className="animate-pulse" />
        <div
          className="mt-4 text-xs font-mono uppercase tracking-[0.2em]"
          style={{ color: 'var(--kv-text-secondary)' }}
        >
          {desktopMode ? 'Connecting via macOS Keychain…' : 'Connecting to Keyveil Vault…'}
        </div>
      </div>
    );
  }

  if (desktopMode && (showDesktopManager || !user)) {
    return (
      <DesktopConnectView
        profiles={desktopProfiles}
        activeProfileId={activeProfileId}
        connectionError={desktopConnError}
        canReturnToConsole={Boolean(user && activeDesktopProfile)}
        theme={theme}
        onToggleTheme={toggleTheme}
        onReturnToConsole={() => setShowDesktopManager(false)}
        onProfilesChanged={async () => {
          await refreshDesktopProfiles();
        }}
        onConnectProfile={connectToDesktopProfile}
      />
    );
  }

  if (bootError) {
    return (
      <div className="min-h-screen kv-canvas-bg flex items-center justify-center p-6">
        <div className="kv-card-elevated max-w-md w-full p-6 text-center space-y-4">
          <div
            className="h-12 w-12 rounded-2xl mx-auto flex items-center justify-center"
            style={{
              backgroundColor: 'var(--kv-crimson-soft)',
              border: '1px solid var(--kv-crimson-border)',
              color: 'var(--kv-crimson)',
            }}
          >
            <ShieldAlert className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-lg font-bold" style={{ color: 'var(--kv-text)' }}>
              Control Plane Unreachable
            </h1>
            <p className="text-xs mt-1.5 leading-relaxed" style={{ color: 'var(--kv-text-secondary)' }}>
              {bootError}
            </p>
            <p className="text-[11px] font-mono mt-2" style={{ color: 'var(--kv-text-muted)' }}>
              Verify Keyveil server is running on port 4040 and retry.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void loadAuthStatus()}
            className="kv-btn-primary w-full"
          >
            <RefreshCw className="h-4 w-4" /> Retry Connection
          </button>
        </div>
      </div>
    );
  }

  if (!user) {
    return (
      <AuthGate
        initialized={initialized}
        theme={theme}
        onToggleTheme={toggleTheme}
        onAuthenticated={(loggedInUser) => {
          setInitialized(true);
          setUser(loggedInUser);
          pushToast(`Welcome, ${loggedInUser.name}`, 'success');
        }}
      />
    );
  }

  const navCounts = {
    secrets: overview?.counts.secrets ?? 0,
    routes: overview?.counts.routes ?? 0,
    agents: overview?.counts.agents ?? 0,
    activeGrants: overview?.counts.activeGrants ?? 0,
    migrationApps: overview?.counts.migrationAppsTotal ?? 0,
    globalApprovals:
      overview?.globalCounts?.pendingApprovals ?? overview?.counts.pendingApprovals ?? 0,
    globalAuditEntries: overview?.globalCounts?.auditEntries ?? 0,
    globalWebhooks: overview?.globalCounts?.webhooks ?? 0,
  };
  const pendingApprovalsCount = navCounts.globalApprovals;
  const degradedSecretsCount = overview?.alerts.degradedSecrets.length ?? 0;
  const isAdmin = user.role === 'admin';

  const needsProject =
    !selectedProjectId &&
    (activeNav === 'secrets' ||
      activeNav === 'routes' ||
      activeNav === 'agents' ||
      activeNav === 'migrations');

  return (
    <AppShell
      activeNav={activeNav}
      onSelectNav={handleSelectNav}
      activeSettingsSection={settingsSection}
      onSelectSettingsSection={setSettingsSection}
      onExitSettings={handleExitSettings}
      settingsCounts={settingsCounts}
      user={user}
      system={system ?? overview?.system ?? null}
      organizations={orderedOrganizations}
      selectedOrgId={selectedOrgId}
      onSelectOrg={handleSelectOrg}
      onReorderOrganizations={handleReorderOrganizations}
      projects={orgProjects}
      allProjects={allProjects}
      selectedProjectId={selectedProjectId}
      onSelectProject={handleSelectProject}
      selectedEnv={selectedEnv}
      onSelectEnv={handleSelectEnv}
      pendingApprovalsCount={pendingApprovalsCount}
      degradedSecretsCount={degradedSecretsCount}
      navCounts={navCounts}
      theme={theme}
      onToggleTheme={toggleTheme}
      onToggleKillSwitch={handleToggleKillSwitch}
      onLogout={handleLogout}
      onCreateOrganization={isAdmin ? () => setQuickOrgOpen(true) : undefined}
      onCreateProject={isAdmin && selectedOrgId ? () => setQuickProjOpen(true) : undefined}
      isDesktop={desktopMode}
      desktopProfiles={desktopProfiles}
      activeDesktopProfile={activeDesktopProfile}
      onSwitchDesktopProfile={(prof) => void handleSwitchDesktopProfile(prof)}
      onOpenDesktopConnections={() => {
        setDesktopConnError(null);
        setShowDesktopManager(true);
      }}
      trayKillSwitchTrigger={trayKillSwitchTrigger}
      liveStatus={liveStatus}
      onManualRefresh={() => {
        void loadWorkspaceData();
        setLiveTick((t) => t + 1);
      }}
      refreshing={refreshing}
    >
      {needsProject ? (
        <div className="py-12 kv-animate-in">
          <EmptyState
            icon={FolderPlus}
            title={`No projects in ${selectedOrg?.name ?? 'this organization'} yet`}
            description="Create a project inside this organization to isolate its AES-256 encryption key, environments, secrets, proxy routes, and agent identities."
            action={
              isAdmin ? (
                <button
                  type="button"
                  onClick={() => setQuickProjOpen(true)}
                  className="kv-btn-primary"
                >
                  <Plus className="h-4 w-4" /> Create Project in {selectedOrg?.name ?? 'Organization'}
                </button>
              ) : undefined
            }
            secondaryAction={
              <button
                type="button"
                onClick={() => {
                  setSettingsSection('organizations');
                  handleSelectNav('settings');
                }}
                className="kv-btn-secondary"
              >
                Open Settings &amp; Organizations
              </button>
            }
          />
        </div>
      ) : (
        <div key={activeProfileId ?? 'browser'}>
          {activeNav === 'overview' && (
            <OverviewView
              overview={overview}
              loading={refreshing}
              onRefresh={() => loadWorkspaceData()}
              onNavigate={handleSelectNav}
              recentFlashIds={recentFlashIds}
              organizationName={selectedOrg?.name}
              projectName={activeProject?.name ?? null}
              projectSlug={activeProject?.slug ?? null}
              environment={selectedEnv}
            />
          )}
          {activeNav === 'secrets' && (
            <SecretsView
              projectId={selectedProjectId}
              environment={selectedEnv}
              userRole={user.role}
              onDataChanged={() => void loadWorkspaceData()}
              liveTick={liveTick}
            />
          )}
          {activeNav === 'routes' && (
            <RoutesView
              projectId={selectedProjectId}
              environment={selectedEnv}
              userRole={user.role}
              onDataChanged={() => void loadWorkspaceData()}
              liveTick={liveTick}
            />
          )}
          {activeNav === 'agents' && (
            <AgentsView
              projectId={selectedProjectId}
              environment={selectedEnv}
              userRole={user.role}
              onDataChanged={() => void loadWorkspaceData()}
              liveTick={liveTick}
            />
          )}
          {activeNav === 'approvals' && (
            <ApprovalsView
              userRole={user.role}
              onDataChanged={() => void loadWorkspaceData()}
              liveTick={liveTick}
            />
          )}
          {activeNav === 'audit' && (
            <AuditWebhooksView
              userRole={user.role}
              liveTick={liveTick}
              latestLiveEvent={latestLiveEvent}
              recentFlashIds={recentFlashIds}
            />
          )}
          {activeNav === 'migrations' && (
            <MigrationView
              projectId={selectedProjectId}
              environment={selectedEnv}
              userRole={user.role}
              onDataChanged={() => void loadWorkspaceData()}
            />
          )}
          {activeNav === 'settings' && (
            <SettingsView
              activeSection={settingsSection}
              currentUser={user}
              system={system ?? overview?.system ?? null}
              organizations={orderedOrganizations}
              selectedOrgId={selectedOrgId}
              projects={allProjects}
              onRefreshGlobal={() => loadWorkspaceData()}
              onCountsLoaded={setSettingsCounts}
            />
          )}
        </div>
      )}

      <Modal
        open={quickProjOpen}
        onClose={() => setQuickProjOpen(false)}
        title={`Create Project in ${selectedOrg?.name ?? 'Organization'}`}
        subtitle="Provisions a dedicated 256-bit DEK wrapped via HKDF-SHA256 for this project."
        maxWidthClass="max-w-md"
        footer={
          <>
            <button
              type="button"
              className="kv-btn-secondary"
              onClick={() => setQuickProjOpen(false)}
              disabled={creatingQuickProj}
            >
              Cancel
            </button>
            <button
              type="submit"
              form="kv-quick-project-form"
              className="kv-btn-primary"
              disabled={creatingQuickProj}
            >
              {creatingQuickProj ? 'Creating…' : 'Create Project'}
            </button>
          </>
        }
      >
        <form id="kv-quick-project-form" onSubmit={handleQuickCreateProject} className="space-y-4">
          <div>
            <label className="kv-label">Project Name</label>
            <input
              type="text"
              required
              autoFocus
              className="kv-input"
              placeholder="Core API Vault"
              value={quickProjName}
              onChange={(e) => {
                setQuickProjName(e.target.value);
                if (!quickProjSlug) setQuickProjSlug(slugify(e.target.value));
              }}
            />
          </div>
          <div>
            <label className="kv-label">Slug</label>
            <input
              type="text"
              className="kv-input font-mono"
              placeholder="core-api-vault"
              value={quickProjSlug}
              onChange={(e) => setQuickProjSlug(slugify(e.target.value))}
            />
          </div>
          <div>
            <label className="kv-label">Description</label>
            <input
              type="text"
              className="kv-input"
              placeholder="Production APIs & agent grants"
              value={quickProjDesc}
              onChange={(e) => setQuickProjDesc(e.target.value)}
            />
          </div>
          <div>
            <label className="kv-label">Environments (Comma-separated)</label>
            <input
              type="text"
              className="kv-input font-mono"
              value={quickProjEnvs}
              onChange={(e) => setQuickProjEnvs(e.target.value)}
            />
          </div>
        </form>
      </Modal>

      <Modal
        open={quickOrgOpen}
        onClose={() => setQuickOrgOpen(false)}
        title="Create Organization"
        subtitle="Isolate projects, operator tokens, secrets, and audit streams under a dedicated workspace."
        maxWidthClass="max-w-md"
        footer={
          <>
            <button
              type="button"
              className="kv-btn-secondary"
              onClick={() => setQuickOrgOpen(false)}
              disabled={creatingQuickOrg}
            >
              Cancel
            </button>
            <button
              type="submit"
              form="kv-quick-org-form"
              className="kv-btn-primary"
              disabled={creatingQuickOrg}
            >
              {creatingQuickOrg ? 'Creating…' : 'Create Organization'}
            </button>
          </>
        }
      >
        <form id="kv-quick-org-form" onSubmit={handleQuickCreateOrg} className="space-y-4">
          <div>
            <label className="kv-label">Organization Name</label>
            <input
              type="text"
              required
              autoFocus
              className="kv-input"
              placeholder="Acme Corp"
              value={quickOrgName}
              onChange={(e) => {
                setQuickOrgName(e.target.value);
                if (!quickOrgSlug) setQuickOrgSlug(slugify(e.target.value));
              }}
            />
          </div>
          <div>
            <label className="kv-label">Slug</label>
            <input
              type="text"
              className="kv-input font-mono"
              placeholder="acme-corp"
              value={quickOrgSlug}
              onChange={(e) => setQuickOrgSlug(slugify(e.target.value))}
            />
          </div>
          <div>
            <label className="kv-label">Description</label>
            <input
              type="text"
              className="kv-input"
              placeholder="Production apps & engineering services"
              value={quickOrgDesc}
              onChange={(e) => setQuickOrgDesc(e.target.value)}
            />
          </div>
        </form>
      </Modal>
    </AppShell>
  );
}

export function App() {
  return (
    <ToastProvider>
      <KeyveilConsole />
    </ToastProvider>
  );
}
