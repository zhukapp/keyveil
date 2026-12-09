import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import type {
  CreateOperatorTokenResponse,
  OperatorToken,
  Organization,
  Project,
  SystemState,
  UserRole,
  UserSummary,
} from '@keyveil/shared';
import {
  AlertTriangle,
  Ban,
  Building2,
  Edit3,
  EyeOff,
  FolderPlus,
  KeyRound,
  Laptop,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Settings,
  ShieldCheck,
  Sparkles,
  Trash2,
  UserPlus,
  Users,
} from 'lucide-react';
import { api, ApiError, getActiveServerBaseUrl } from '../lib/api';
import { useDismissedNoticeCount } from '../lib/dismissed';
import { formatOrgShortcut, useKeybindings } from '../lib/keybindings';
import {
  formatBytes,
  formatRelativeTime,
  formatTimestamp,
  parseCsvList,
  slugify,
} from '../lib/format';
import type { SettingsSection, SettingsSidebarCounts } from '../components/AppShell';
import { RoleBadge, StatusPill } from '../components/Badges';
import { CodeBlock } from '../components/CodeBlock';
import { CopyButton } from '../components/CopyButton';
import { ConfirmDialog, Modal } from '../components/Modal';
import { SettingsKeyboardPanel } from '../components/SettingsKeyboardPanel';
import { useToast } from '../components/Toast';

interface SettingsViewProps {
  activeSection: SettingsSection;
  currentUser: UserSummary;
  system: SystemState | null;
  organizations: Organization[];
  selectedOrgId: string;
  projects: Project[];
  onRefreshGlobal: () => Promise<void>;
  onCountsLoaded?: (counts: SettingsSidebarCounts) => void;
}

const ROLE_DESCRIPTIONS: Array<{ role: UserRole; scope: string }> = [
  { role: 'admin', scope: 'Full control: vault, routes, agents/grants, RBAC, kill switch, system config.' },
  { role: 'secret_writer', scope: 'Seal & rotate write-only secrets, import .env, manage proxy routes & migrations.' },
  { role: 'approver', scope: 'Inspect HITL queue and grant 1-time or timed JIT approvals / denials.' },
  { role: 'auditor', scope: 'Read-only access to overview, audit hash chain verification, exports, and webhooks.' },
];

type ExpiryPreset = '30d' | '90d' | '365d' | 'never';

function computeExpiryIso(preset: ExpiryPreset): string | null {
  if (preset === 'never') return null;
  const days = preset === '30d' ? 30 : preset === '90d' ? 90 : 365;
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
}

export function SettingsView({
  activeSection,
  currentUser,
  system,
  organizations,
  selectedOrgId,
  projects,
  onRefreshGlobal,
  onCountsLoaded,
}: SettingsViewProps) {
  const { pushToast } = useToast();
  const [dismissedNoticeCount, resetDismissedNotices] = useDismissedNoticeCount();
  const [keybindings] = useKeybindings();
  const isAdmin = currentUser.role === 'admin';

  // Projects Panel Org Filter
  const [projectOrgFilter, setProjectOrgFilter] = useState<string>('all');

  // System Form
  const [maxBodyMb, setMaxBodyMb] = useState('10');
  const [defaultRpm, setDefaultRpm] = useState('60');
  const [savingSystem, setSavingSystem] = useState(false);
  const [rewrapConfirmOpen, setRewrapConfirmOpen] = useState(false);
  const [rewrapping, setRewrapping] = useState(false);

  // Organizations Modal State
  const [orgModalOpen, setOrgModalOpen] = useState(false);
  const [editingOrg, setEditingOrg] = useState<Organization | null>(null);
  const [orgName, setOrgName] = useState('');
  const [orgSlug, setOrgSlug] = useState('');
  const [orgDesc, setOrgDesc] = useState('');
  const [savingOrg, setSavingOrg] = useState(false);
  const [deleteOrgTarget, setDeleteOrgTarget] = useState<Organization | null>(null);
  const [deletingOrg, setDeletingOrg] = useState(false);

  // Projects Modal State
  const [projModalOpen, setProjModalOpen] = useState(false);
  const [pOrgId, setPOrgId] = useState(selectedOrgId);
  const [pName, setPName] = useState('');
  const [pSlug, setPSlug] = useState('');
  const [pDesc, setPDesc] = useState('');
  const [pEnvs, setPEnvs] = useState('dev, staging, prod');
  const [creatingProj, setCreatingProj] = useState(false);
  const [deleteProjTarget, setDeleteProjTarget] = useState<Project | null>(null);
  const [deletingProj, setDeletingProj] = useState(false);

  // Operator Access Tokens (kvo_...) State
  const [operatorTokens, setOperatorTokens] = useState<OperatorToken[]>([]);
  const [tokensLoading, setTokensLoading] = useState(true);
  const [tokensLoaded, setTokensLoaded] = useState(false);
  const [tokenModalOpen, setTokenModalOpen] = useState(false);
  const [tokName, setTokName] = useState('');
  const [tokAllOrgs, setTokAllOrgs] = useState(true);
  const [tokSelectedOrgs, setTokSelectedOrgs] = useState<string[]>([]);
  const [tokExpiry, setTokExpiry] = useState<ExpiryPreset>('90d');
  const [creatingTok, setCreatingTok] = useState(false);
  const [mintedOperatorToken, setMintedOperatorToken] =
    useState<CreateOperatorTokenResponse | null>(null);
  const [revokingTokId, setRevokingTokId] = useState<string | null>(null);

  // Users
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [usersLoading, setUsersLoading] = useState(false);
  const [usersLoaded, setUsersLoaded] = useState(false);
  const [userModalOpen, setUserModalOpen] = useState(false);
  const [uName, setUName] = useState('');
  const [uEmail, setUEmail] = useState('');
  const [uPassword, setUPassword] = useState('');
  const [uRole, setURole] = useState<UserRole>('secret_writer');
  const [creatingUser, setCreatingUser] = useState(false);
  const [deleteUserTarget, setDeleteUserTarget] = useState<UserSummary | null>(null);
  const [deletingUser, setDeletingUser] = useState(false);

  const orgMap = useMemo(
    () => new Map(organizations.map((o) => [o.id, o])),
    [organizations],
  );

  useEffect(() => {
    if (system) {
      setMaxBodyMb(String(Math.max(1, Math.round(system.maxBodyBytes / (1024 * 1024)))));
      setDefaultRpm(String(system.defaultRateLimitRpm));
    }
  }, [system]);

  const loadOperatorTokens = useCallback(async () => {
    setTokensLoading(true);
    try {
      const list = await api.operatorTokens.list();
      setOperatorTokens(list);
      setTokensLoaded(true);
    } catch (err) {
      pushToast(
        err instanceof ApiError ? err.message : 'Failed to load operator access tokens',
        'error',
      );
    } finally {
      setTokensLoading(false);
    }
  }, [pushToast]);

  const loadUsers = useCallback(async () => {
    if (!isAdmin) return;
    setUsersLoading(true);
    try {
      const list = await api.users.list();
      setUsers(list);
      setUsersLoaded(true);
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to load operator users', 'error');
    } finally {
      setUsersLoading(false);
    }
  }, [isAdmin, pushToast]);

  useEffect(() => {
    void loadOperatorTokens();
    void loadUsers();
  }, [loadOperatorTokens, loadUsers]);

  // Publish live counts to AppShell's contextual Settings sidebar
  useEffect(() => {
    if (!onCountsLoaded) return;
    onCountsLoaded({
      operatorTokens: tokensLoaded
        ? operatorTokens.filter((t) => !t.revokedAt).length
        : undefined,
      users: isAdmin && usersLoaded ? users.length : undefined,
    });
  }, [onCountsLoaded, tokensLoaded, operatorTokens, isAdmin, usersLoaded, users.length]);

  const filteredProjects = useMemo(() => {
    if (projectOrgFilter === 'all') return projects;
    return projects.filter((p) => p.organizationId === projectOrgFilter);
  }, [projects, projectOrgFilter]);

  useEffect(() => {
    if (
      projectOrgFilter !== 'all' &&
      !organizations.some((o) => o.id === projectOrgFilter)
    ) {
      setProjectOrgFilter('all');
    }
  }, [organizations, projectOrgFilter]);

  const handleSaveSystem = async (e: FormEvent) => {
    e.preventDefault();
    if (!isAdmin) return;
    setSavingSystem(true);
    try {
      const mb = Math.max(1, Math.min(100, Number(maxBodyMb) || 10));
      const rpm = Math.max(1, Number(defaultRpm) || 60);
      await api.system.update({
        maxBodyBytes: mb * 1024 * 1024,
        defaultRateLimitRpm: rpm,
      });
      pushToast('System runtime configuration updated', 'success');
      await onRefreshGlobal();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to update system config', 'error');
    } finally {
      setSavingSystem(false);
    }
  };

  const handleRewrapKeys = async () => {
    setRewrapping(true);
    try {
      const res = await api.system.rewrapKeys();
      const projectsCount = res.rewrappedProjects ?? res.rewrappedCount ?? 0;
      const webhooksCount = res.rewrappedWebhooks ?? 0;
      const versionLabel =
        res.activeKeyVersion ?? res.targetKeyVersion ?? system?.activeMasterKeyVersion ?? 'active';
      pushToast(
        `Re-wrapped ${projectsCount} project DEK${projectsCount === 1 ? '' : 's'} & ${webhooksCount} webhook key${webhooksCount === 1 ? '' : 's'} to ${versionLabel}`,
        'success',
      );
      setRewrapConfirmOpen(false);
      await onRefreshGlobal();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to re-wrap project DEKs', 'error');
    } finally {
      setRewrapping(false);
    }
  };

  // Organization handlers
  const openCreateOrg = () => {
    setEditingOrg(null);
    setOrgName('');
    setOrgSlug('');
    setOrgDesc('');
    setOrgModalOpen(true);
  };

  const openEditOrg = (org: Organization) => {
    setEditingOrg(org);
    setOrgName(org.name);
    setOrgSlug(org.slug);
    setOrgDesc(org.description);
    setOrgModalOpen(true);
  };

  const handleSaveOrg = async (e: FormEvent) => {
    e.preventDefault();
    setSavingOrg(true);
    try {
      if (editingOrg) {
        await api.organizations.update(editingOrg.id, {
          name: orgName.trim(),
          description: orgDesc.trim(),
        });
        pushToast(`Updated organization "${orgName.trim()}"`, 'success');
      } else {
        await api.organizations.create({
          name: orgName.trim(),
          slug: orgSlug.trim() || slugify(orgName),
          description: orgDesc.trim(),
        });
        pushToast(`Created organization "${orgName.trim()}"`, 'success');
      }
      setOrgModalOpen(false);
      await onRefreshGlobal();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to save organization', 'error');
    } finally {
      setSavingOrg(false);
    }
  };

  const handleDeleteOrg = async () => {
    if (!deleteOrgTarget) return;
    setDeletingOrg(true);
    try {
      await api.organizations.delete(deleteOrgTarget.id);
      pushToast(`Deleted organization "${deleteOrgTarget.name}"`, 'success');
      setDeleteOrgTarget(null);
      await onRefreshGlobal();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to delete organization', 'error');
    } finally {
      setDeletingOrg(false);
    }
  };

  // Project handlers
  const openCreateProj = () => {
    setPOrgId(selectedOrgId || organizations[0]?.id || '');
    setPName('');
    setPSlug('');
    setPDesc('');
    setPEnvs('dev, staging, prod');
    setProjModalOpen(true);
  };

  const handleCreateProject = async (e: FormEvent) => {
    e.preventDefault();
    setCreatingProj(true);
    try {
      const envs = parseCsvList(pEnvs);
      await api.projects.create({
        organizationId: pOrgId || undefined,
        name: pName.trim(),
        slug: pSlug.trim() || slugify(pName),
        description: pDesc.trim(),
        environments: envs.length ? envs : ['dev', 'staging', 'prod'],
      });
      setProjModalOpen(false);
      setPName('');
      setPSlug('');
      setPDesc('');
      setPEnvs('dev, staging, prod');
      pushToast('Created new isolated project with dedicated AES-256 DEK', 'success');
      await onRefreshGlobal();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to create project', 'error');
    } finally {
      setCreatingProj(false);
    }
  };

  const handleDeleteProject = async () => {
    if (!deleteProjTarget) return;
    setDeletingProj(true);
    try {
      await api.projects.remove(deleteProjTarget.id);
      pushToast(`Deleted project "${deleteProjTarget.name}"`, 'success');
      setDeleteProjTarget(null);
      await onRefreshGlobal();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to delete project', 'error');
    } finally {
      setDeletingProj(false);
    }
  };

  // Operator Token handlers
  const openCreateOperatorToken = () => {
    setTokName('');
    setTokAllOrgs(true);
    setTokSelectedOrgs(selectedOrgId ? [selectedOrgId] : []);
    setTokExpiry('90d');
    setTokenModalOpen(true);
  };

  const toggleTokenOrg = (id: string) => {
    setTokSelectedOrgs((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  };

  const handleCreateOperatorToken = async (e: FormEvent) => {
    e.preventDefault();
    if (!tokAllOrgs && tokSelectedOrgs.length === 0) {
      pushToast('Select at least one organization or choose All Organizations', 'warning');
      return;
    }
    setCreatingTok(true);
    try {
      const res = await api.operatorTokens.create({
        name: tokName.trim(),
        allowedOrgIds: tokAllOrgs ? null : tokSelectedOrgs,
        expiresAt: computeExpiryIso(tokExpiry),
      });
      setTokenModalOpen(false);
      setMintedOperatorToken(res);
      pushToast('Operator access token minted — copy it now (shown once)', 'success');
      await loadOperatorTokens();
    } catch (err) {
      pushToast(
        err instanceof ApiError ? err.message : 'Failed to create operator token',
        'error',
      );
    } finally {
      setCreatingTok(false);
    }
  };

  const handleRevokeOperatorToken = async (tok: OperatorToken) => {
    setRevokingTokId(tok.id);
    try {
      await api.operatorTokens.revoke(tok.id);
      pushToast(`Revoked operator token "${tok.name}"`, 'warning');
      await loadOperatorTokens();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to revoke token', 'error');
    } finally {
      setRevokingTokId(null);
    }
  };

  // User handlers
  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    if (uPassword.length < 10) {
      pushToast('Operator password must be at least 10 characters', 'warning');
      return;
    }
    setCreatingUser(true);
    try {
      await api.users.create({
        name: uName.trim(),
        email: uEmail.trim(),
        password: uPassword,
        role: uRole,
      });
      setUserModalOpen(false);
      setUName('');
      setUEmail('');
      setUPassword('');
      setURole('secret_writer');
      pushToast('Operator user created', 'success');
      await loadUsers();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to create operator', 'error');
    } finally {
      setCreatingUser(false);
    }
  };

  const handleDeleteUser = async () => {
    if (!deleteUserTarget) return;
    setDeletingUser(true);
    try {
      await api.users.remove(deleteUserTarget.id);
      pushToast(`Removed operator "${deleteUserTarget.email}"`, 'success');
      setDeleteUserTarget(null);
      await loadUsers();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to remove operator', 'error');
    } finally {
      setDeletingUser(false);
    }
  };

  const serverUrl = getActiveServerBaseUrl();

  const handleRefreshAll = () => {
    void onRefreshGlobal();
    void loadOperatorTokens();
    void loadUsers();
  };

  return (
    <div className="max-w-5xl space-y-6">
      {/* =================================================================
          PANEL 1: Organizations
         ================================================================= */}
      {activeSection === 'organizations' && (
        <div key="organizations" className="space-y-5 kv-animate-in">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
            <div>
              <div
                className="text-[11px] font-mono uppercase tracking-[0.14em]"
                style={{ color: 'var(--kv-emerald)' }}
              >
                Workspaces
              </div>
              <h1
                className="text-2xl font-bold tracking-tight mt-0.5"
                style={{ color: 'var(--kv-text)' }}
              >
                Organizations
              </h1>
              <p className="text-xs mt-1 leading-relaxed" style={{ color: 'var(--kv-text-secondary)' }}>
                Top-level workspace tenants organizing projects, environments, secrets, and
                operator token scopes. Drag organization tiles on the left rail to reorder them.
              </p>
            </div>
            <div className="flex items-center gap-2 self-start sm:self-auto shrink-0">
              <button type="button" onClick={handleRefreshAll} className="kv-btn-secondary text-xs">
                <RefreshCw className="h-3.5 w-3.5" /> Refresh
              </button>
              {isAdmin && (
                <button type="button" onClick={openCreateOrg} className="kv-btn-primary text-xs">
                  <Plus className="h-3.5 w-3.5" /> New Organization
                </button>
              )}
            </div>
          </div>

          <div className="kv-card overflow-hidden">
            <div
              className="px-5 py-3.5 border-b flex items-center justify-between gap-2"
              style={{ borderColor: 'var(--kv-border)', backgroundColor: 'var(--kv-canvas-subtle)' }}
            >
              <div className="flex items-center gap-2">
                <Building2 className="h-4 w-4" style={{ color: 'var(--kv-emerald)' }} />
                <span className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
                  Configured Tenants ({organizations.length})
                </span>
              </div>
              <span className="text-[11px] font-mono" style={{ color: 'var(--kv-text-muted)' }}>
                Listed in your current rail order
              </span>
            </div>
            <div className="divide-y" style={{ borderColor: 'var(--kv-border)' }}>
              {organizations.map((org, idx) => {
                const count =
                  org.projectsCount ??
                  projects.filter((p) => p.organizationId === org.id).length;
                const isSelected = org.id === selectedOrgId;
                const shortcut = formatOrgShortcut(keybindings, idx);
                return (
                  <div
                    key={org.id}
                    className="px-5 py-3.5 flex items-center justify-between gap-3 flex-wrap"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        {shortcut && (
                          <span
                            className="inline-flex items-center justify-center px-1.5 py-0.5 rounded border text-[10px] font-mono font-semibold leading-none"
                            style={{
                              backgroundColor: 'var(--kv-inset)',
                              borderColor: 'var(--kv-border-strong)',
                              color: 'var(--kv-text-secondary)',
                            }}
                            title={`Quick-switch shortcut ${shortcut}`}
                          >
                            <span className="kv-pill-text">{shortcut}</span>
                          </span>
                        )}
                        <span className="text-sm font-semibold" style={{ color: 'var(--kv-text)' }}>
                          {org.name}
                        </span>
                        <code className="text-xs font-mono" style={{ color: 'var(--kv-cyan)' }}>
                          {org.slug}
                        </code>
                        {isSelected && <StatusPill label="ACTIVE" tone="emerald" mono />}
                      </div>
                      {org.description && (
                        <div className="text-xs mt-1" style={{ color: 'var(--kv-text-secondary)' }}>
                          {org.description}
                        </div>
                      )}
                    </div>

                    <div className="flex items-center gap-2 flex-wrap">
                      <StatusPill
                        label={`${count} ${count === 1 ? 'project' : 'projects'}`}
                        tone="neutral"
                        mono
                      />
                      {isAdmin && (
                        <>
                          <button
                            type="button"
                            onClick={() => openEditOrg(org)}
                            className="kv-btn-secondary py-1 px-2 text-xs"
                            title="Edit organization"
                          >
                            <Edit3 className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            disabled={organizations.length <= 1}
                            onClick={() => setDeleteOrgTarget(org)}
                            className="kv-btn-danger py-1 px-2 text-xs"
                            title={
                              organizations.length <= 1
                                ? 'Cannot delete the last remaining organization'
                                : 'Delete organization'
                            }
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* =================================================================
          PANEL 2: Vault Projects
         ================================================================= */}
      {activeSection === 'projects' && (
        <div key="projects" className="space-y-5 kv-animate-in">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
            <div>
              <div
                className="text-[11px] font-mono uppercase tracking-[0.14em]"
                style={{ color: 'var(--kv-emerald)' }}
              >
                Workspaces
              </div>
              <h1
                className="text-2xl font-bold tracking-tight mt-0.5"
                style={{ color: 'var(--kv-text)' }}
              >
                Vault Projects
              </h1>
              <p className="text-xs mt-1 leading-relaxed" style={{ color: 'var(--kv-text-secondary)' }}>
                Each project provisions its own isolated 256-bit Data Encryption Key (DEK) wrapped
                via HKDF-SHA256.
              </p>
            </div>
            <div className="flex items-center gap-2 self-start sm:self-auto shrink-0">
              <button type="button" onClick={handleRefreshAll} className="kv-btn-secondary text-xs">
                <RefreshCw className="h-3.5 w-3.5" /> Refresh
              </button>
              {isAdmin && (
                <button type="button" onClick={openCreateProj} className="kv-btn-primary text-xs">
                  <Plus className="h-3.5 w-3.5" /> New Project
                </button>
              )}
            </div>
          </div>

          {organizations.length > 1 && (
            <div className="flex items-center gap-1.5 flex-wrap">
              <button
                type="button"
                onClick={() => setProjectOrgFilter('all')}
                className="px-2.5 py-1 rounded-full border text-xs font-medium transition-colors"
                style={{
                  backgroundColor:
                    projectOrgFilter === 'all' ? 'var(--kv-emerald-soft)' : 'var(--kv-surface)',
                  borderColor:
                    projectOrgFilter === 'all' ? 'var(--kv-emerald-border)' : 'var(--kv-border)',
                  color:
                    projectOrgFilter === 'all' ? 'var(--kv-emerald)' : 'var(--kv-text-secondary)',
                }}
              >
                All Organizations ({projects.length})
              </button>
              {organizations.map((org) => {
                const count = projects.filter((p) => p.organizationId === org.id).length;
                const active = projectOrgFilter === org.id;
                return (
                  <button
                    key={org.id}
                    type="button"
                    onClick={() => setProjectOrgFilter(org.id)}
                    className="px-2.5 py-1 rounded-full border text-xs font-medium transition-colors"
                    style={{
                      backgroundColor: active ? 'var(--kv-emerald-soft)' : 'var(--kv-surface)',
                      borderColor: active ? 'var(--kv-emerald-border)' : 'var(--kv-border)',
                      color: active ? 'var(--kv-emerald)' : 'var(--kv-text-secondary)',
                    }}
                  >
                    {org.name} ({count})
                  </button>
                );
              })}
            </div>
          )}

          <div className="kv-card overflow-hidden">
            <div
              className="px-5 py-3.5 border-b flex items-center justify-between gap-2"
              style={{ borderColor: 'var(--kv-border)', backgroundColor: 'var(--kv-canvas-subtle)' }}
            >
              <div className="flex items-center gap-2">
                <FolderPlus className="h-4 w-4" style={{ color: 'var(--kv-cyan)' }} />
                <span className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
                  Projects ({filteredProjects.length})
                </span>
              </div>
            </div>
            <div className="divide-y" style={{ borderColor: 'var(--kv-border)' }}>
              {filteredProjects.length === 0 ? (
                <div className="px-5 py-10 text-center text-xs" style={{ color: 'var(--kv-text-muted)' }}>
                  No projects in this organization yet.
                </div>
              ) : (
                filteredProjects.map((proj) => {
                  const parentOrgName =
                    proj.organizationName ?? orgMap.get(proj.organizationId)?.name ?? 'Organization';
                  return (
                    <div
                      key={proj.id}
                      className="px-5 py-3.5 flex items-center justify-between gap-3 flex-wrap"
                    >
                      <div>
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-sm font-semibold" style={{ color: 'var(--kv-text)' }}>
                            {proj.name}
                          </span>
                          <code className="text-xs font-mono" style={{ color: 'var(--kv-cyan)' }}>
                            {proj.slug}
                          </code>
                          <StatusPill label={parentOrgName} tone="emerald" mono />
                        </div>
                        {proj.description && (
                          <div className="text-xs mt-0.5" style={{ color: 'var(--kv-text-secondary)' }}>
                            {proj.description}
                          </div>
                        )}
                      </div>
                      <div className="flex items-center gap-2 flex-wrap">
                        {proj.environments.map((env) => (
                          <StatusPill key={env} label={env} tone="neutral" mono />
                        ))}
                        {isAdmin && projects.length > 1 && (
                          <button
                            type="button"
                            onClick={() => setDeleteProjTarget(proj)}
                            className="kv-btn-danger py-1 px-2 text-xs"
                            title="Delete project"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {/* =================================================================
          PANEL 3: Operator Access Tokens (kvo_...)
         ================================================================= */}
      {activeSection === 'tokens' && (
        <div key="tokens" className="space-y-5 kv-animate-in">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
            <div>
              <div
                className="text-[11px] font-mono uppercase tracking-[0.14em]"
                style={{ color: 'var(--kv-cyan)' }}
              >
                Access &amp; Security
              </div>
              <div className="flex items-center gap-2.5 flex-wrap mt-0.5">
                <h1 className="text-2xl font-bold tracking-tight" style={{ color: 'var(--kv-text)' }}>
                  Operator Access Tokens
                </h1>
                <StatusPill label="kvo_... · macOS App & CLI" tone="cyan" mono />
              </div>
              <p className="text-xs mt-1 leading-relaxed" style={{ color: 'var(--kv-text-secondary)' }}>
                Authenticate the native macOS Keyveil app and Admin CLI to the Control Plane (
                <code className="font-mono">/api/v1/*</code>). Strictly rejected (
                <code className="font-mono">403</code>) on the proxy Data Plane (
                <code className="font-mono">/r/*</code> &amp;{' '}
                <code className="font-mono">/v1/proxy</code>).
              </p>
            </div>
            <div className="flex items-center gap-2 self-start sm:self-auto shrink-0">
              <button type="button" onClick={handleRefreshAll} className="kv-btn-secondary text-xs">
                <RefreshCw className="h-3.5 w-3.5" /> Refresh
              </button>
              <button
                type="button"
                onClick={openCreateOperatorToken}
                className="kv-btn-primary text-xs"
              >
                <Plus className="h-3.5 w-3.5" /> Create Operator Token
              </button>
            </div>
          </div>

          <div className="kv-card overflow-hidden">
            <div
              className="px-5 py-3.5 border-b flex items-center justify-between gap-2"
              style={{ borderColor: 'var(--kv-border)', backgroundColor: 'var(--kv-canvas-subtle)' }}
            >
              <div className="flex items-center gap-2">
                <Laptop className="h-4 w-4" style={{ color: 'var(--kv-emerald)' }} />
                <span className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
                  Issued Control-Plane Tokens ({operatorTokens.filter((t) => !t.revokedAt).length}{' '}
                  active)
                </span>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr
                    className="border-b font-mono text-[10px] uppercase tracking-wider"
                    style={{
                      borderColor: 'var(--kv-border)',
                      backgroundColor: 'var(--kv-canvas-subtle)',
                      color: 'var(--kv-text-muted)',
                    }}
                  >
                    <th className="py-2.5 px-5">Token Name &amp; Prefix</th>
                    <th className="py-2.5 px-3">Organization Scope</th>
                    <th className="py-2.5 px-3">Last Used</th>
                    <th className="py-2.5 px-3">Expires</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y" style={{ borderColor: 'var(--kv-border)' }}>
                  {tokensLoading && operatorTokens.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-8 text-center" style={{ color: 'var(--kv-text-muted)' }}>
                        Loading operator tokens…
                      </td>
                    </tr>
                  ) : operatorTokens.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-10 text-center text-xs" style={{ color: 'var(--kv-text-muted)' }}>
                        No operator access tokens minted yet. Create one to connect the Keyveil macOS
                        app or run <code className="font-mono">keyveil login</code>.
                      </td>
                    </tr>
                  ) : (
                    operatorTokens.map((tok) => {
                      const isRevoked = Boolean(tok.revokedAt);
                      const isExpired =
                        tok.expiresAt != null && new Date(tok.expiresAt).getTime() < Date.now();
                      return (
                        <tr key={tok.id} className="hover:bg-white/[0.02]">
                          <td className="py-3 px-5">
                            <div
                              className="font-semibold flex items-center gap-2 flex-wrap"
                              style={{ color: 'var(--kv-text)' }}
                            >
                              <span>{tok.name}</span>
                              {tok.userEmail && tok.userId !== currentUser.id && (
                                <span
                                  className="font-mono text-[10px]"
                                  style={{ color: 'var(--kv-text-muted)' }}
                                >
                                  ({tok.userEmail})
                                </span>
                              )}
                            </div>
                            <div className="font-mono text-[11px] mt-0.5" style={{ color: 'var(--kv-cyan)' }}>
                              {tok.tokenPrefix}••••
                            </div>
                          </td>

                          <td className="py-3 px-3">
                            <div className="flex flex-wrap gap-1">
                              {tok.allowedOrgIds === null || tok.allowedOrgIds.length === 0 ? (
                                <StatusPill label="All Organizations" tone="emerald" mono />
                              ) : (
                                tok.allowedOrgIds.map((oid) => (
                                  <StatusPill
                                    key={oid}
                                    label={orgMap.get(oid)?.name ?? oid.slice(0, 8)}
                                    tone="neutral"
                                    mono
                                  />
                                ))
                              )}
                            </div>
                          </td>

                          <td className="py-3 px-3 font-mono" style={{ color: 'var(--kv-text-secondary)' }}>
                            {formatRelativeTime(tok.lastUsedAt)}
                          </td>

                          <td className="py-3 px-3 font-mono" style={{ color: 'var(--kv-text-secondary)' }}>
                            {tok.expiresAt ? formatTimestamp(tok.expiresAt) : 'Never'}
                          </td>

                          <td className="py-3 px-3">
                            {isRevoked ? (
                              <StatusPill label="Revoked" tone="crimson" dot />
                            ) : isExpired ? (
                              <StatusPill label="Expired" tone="neutral" dot />
                            ) : (
                              <StatusPill label="Active" tone="emerald" dot />
                            )}
                          </td>

                          <td className="py-3 px-5 text-right">
                            {!isRevoked && (
                              <button
                                type="button"
                                disabled={revokingTokId === tok.id}
                                onClick={() => void handleRevokeOperatorToken(tok)}
                                className="kv-btn-danger py-1 px-2.5 text-xs"
                              >
                                <Ban className="h-3.5 w-3.5" />
                                {revokingTokId === tok.id ? 'Revoking…' : 'Revoke'}
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* =================================================================
          PANEL 4: Operator Users & RBAC
         ================================================================= */}
      {activeSection === 'users' && (
        <div key="users" className="space-y-5 kv-animate-in">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
            <div>
              <div
                className="text-[11px] font-mono uppercase tracking-[0.14em]"
                style={{ color: 'var(--kv-cyan)' }}
              >
                Access &amp; Security
              </div>
              <h1
                className="text-2xl font-bold tracking-tight mt-0.5"
                style={{ color: 'var(--kv-text)' }}
              >
                Operator Users &amp; RBAC
              </h1>
              <p className="text-xs mt-1 leading-relaxed" style={{ color: 'var(--kv-text-secondary)' }}>
                Separate human vault operators by least-privilege role. No role can read plaintext
                secrets.
              </p>
            </div>
            <div className="flex items-center gap-2 self-start sm:self-auto shrink-0">
              <button type="button" onClick={handleRefreshAll} className="kv-btn-secondary text-xs">
                <RefreshCw className="h-3.5 w-3.5" /> Refresh
              </button>
              {isAdmin && (
                <button
                  type="button"
                  onClick={() => setUserModalOpen(true)}
                  className="kv-btn-primary text-xs"
                >
                  <UserPlus className="h-3.5 w-3.5" /> Add Operator
                </button>
              )}
            </div>
          </div>

          <div className="kv-card overflow-hidden">
            <div
              className="px-5 py-3.5 border-b flex items-center justify-between gap-2"
              style={{ borderColor: 'var(--kv-border)', backgroundColor: 'var(--kv-canvas-subtle)' }}
            >
              <div className="flex items-center gap-2">
                <Users className="h-4 w-4" style={{ color: 'var(--kv-cyan)' }} />
                <span className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
                  Role Matrix &amp; Operator Accounts{isAdmin && usersLoaded ? ` (${users.length})` : ''}
                </span>
              </div>
            </div>

            {/* Role Matrix Reference */}
            <div
              className="px-5 py-4 border-b grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-2.5"
              style={{ borderColor: 'var(--kv-border)', backgroundColor: 'var(--kv-canvas-subtle)' }}
            >
              {ROLE_DESCRIPTIONS.map((item) => (
                <div
                  key={item.role}
                  className="rounded-lg p-2.5 border text-[11px]"
                  style={{ backgroundColor: 'var(--kv-surface)', borderColor: 'var(--kv-border)' }}
                >
                  <RoleBadge role={item.role} />
                  <p className="mt-1.5 leading-relaxed" style={{ color: 'var(--kv-text-secondary)' }}>
                    {item.scope}
                  </p>
                </div>
              ))}
            </div>

            {!isAdmin ? (
              <div className="px-5 py-8 text-center text-xs" style={{ color: 'var(--kv-text-muted)' }}>
                <ShieldCheck className="h-5 w-5 mx-auto mb-1.5" style={{ color: 'var(--kv-emerald)' }} />
                Signed in as <strong>{currentUser.email}</strong> ({currentUser.role}). Admin role is
                required to list or provision operator accounts.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr
                      className="border-b font-mono text-[10px] uppercase tracking-wider"
                      style={{
                        borderColor: 'var(--kv-border)',
                        backgroundColor: 'var(--kv-canvas-subtle)',
                        color: 'var(--kv-text-muted)',
                      }}
                    >
                      <th className="py-2.5 px-5">Operator</th>
                      <th className="py-2.5 px-3">Role</th>
                      <th className="py-2.5 px-3">Last Login</th>
                      <th className="py-2.5 px-3">Created</th>
                      <th className="py-2.5 px-5 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y" style={{ borderColor: 'var(--kv-border)' }}>
                    {usersLoading && users.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="py-8 text-center" style={{ color: 'var(--kv-text-muted)' }}>
                          Loading operator accounts…
                        </td>
                      </tr>
                    ) : (
                      users.map((u) => {
                        const isSelf = u.id === currentUser.id;
                        return (
                          <tr key={u.id}>
                            <td className="py-3 px-5">
                              <div className="font-semibold flex items-center gap-2" style={{ color: 'var(--kv-text)' }}>
                                {u.name}
                                {isSelf && <StatusPill label="YOU" tone="cyan" mono />}
                              </div>
                              <div className="font-mono text-[11px]" style={{ color: 'var(--kv-text-muted)' }}>
                                {u.email}
                              </div>
                            </td>
                            <td className="py-3 px-3">
                              <RoleBadge role={u.role} />
                            </td>
                            <td className="py-3 px-3 font-mono" style={{ color: 'var(--kv-text-secondary)' }}>
                              {formatRelativeTime(u.lastLoginAt)}
                            </td>
                            <td className="py-3 px-3 font-mono" style={{ color: 'var(--kv-text-muted)' }}>
                              {formatRelativeTime(u.createdAt)}
                            </td>
                            <td className="py-3 px-5 text-right">
                              {!isSelf && (
                                <button
                                  type="button"
                                  onClick={() => setDeleteUserTarget(u)}
                                  className="kv-btn-danger py-1 px-2.5 text-xs"
                                >
                                  <Trash2 className="h-3.5 w-3.5" /> Remove
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* =================================================================
          PANEL 5: Cryptographic Envelope & Key Ring
         ================================================================= */}
      {activeSection === 'crypto' && (
        <div key="crypto" className="space-y-5 kv-animate-in">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
            <div>
              <div
                className="text-[11px] font-mono uppercase tracking-[0.14em]"
                style={{ color: 'var(--kv-cyan)' }}
              >
                Access &amp; Security
              </div>
              <h1
                className="text-2xl font-bold tracking-tight mt-0.5"
                style={{ color: 'var(--kv-text)' }}
              >
                Cryptographic Envelope &amp; Key Ring
              </h1>
              <p className="text-xs mt-1 leading-relaxed" style={{ color: 'var(--kv-text-secondary)' }}>
                Write-only vault encryption posture, master KEK ring versions, and zero-downtime
                project DEK re-wrapping.
              </p>
            </div>
            <button
              type="button"
              onClick={handleRefreshAll}
              className="kv-btn-secondary text-xs self-start sm:self-auto shrink-0"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </button>
          </div>

          <div className="kv-card p-5 space-y-4">
            <div className="flex items-center gap-2">
              <KeyRound className="h-5 w-5" style={{ color: 'var(--kv-cyan)' }} />
              <h2 className="text-base font-semibold" style={{ color: 'var(--kv-text)' }}>
                Envelope Status &amp; Master Key Ring
              </h2>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <div
                className="rounded-xl p-4 border flex items-center justify-between gap-3"
                style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-border)' }}
              >
                <div className="flex items-start gap-2.5">
                  <EyeOff className="h-4 w-4 mt-0.5 shrink-0" style={{ color: 'var(--kv-emerald)' }} />
                  <div>
                    <div className="font-semibold" style={{ color: 'var(--kv-text)' }}>
                      Strict Write-Only Vault
                    </div>
                    <p className="text-[11px] mt-0.5" style={{ color: 'var(--kv-text-muted)' }}>
                      Plaintext secrets never leave the data-plane proxy worker.
                    </p>
                  </div>
                </div>
                <StatusPill
                  label={system?.strictWriteOnly !== false ? 'ENFORCED' : 'RELAXED'}
                  tone="emerald"
                  mono
                />
              </div>

              <div
                className="rounded-xl p-4 border space-y-2.5"
                style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-border)' }}
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold" style={{ color: 'var(--kv-text)' }}>
                    Active Master KEK Version
                  </span>
                  <StatusPill
                    label={system?.activeMasterKeyVersion ?? 'v1'}
                    tone="cyan"
                    mono
                  />
                </div>
                <div>
                  <div
                    className="text-[10px] font-mono uppercase mb-1.5"
                    style={{ color: 'var(--kv-text-muted)' }}
                  >
                    Loaded Key Ring Versions (Zero-Downtime Rotation)
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {(system?.masterKeyVersions ?? ['v1']).map((ver) => (
                      <StatusPill
                        key={ver}
                        label={ver === system?.activeMasterKeyVersion ? `${ver} (active)` : ver}
                        tone={ver === system?.activeMasterKeyVersion ? 'emerald' : 'neutral'}
                        mono
                      />
                    ))}
                  </div>
                </div>
              </div>
            </div>

            <div
              className="rounded-xl p-4 border space-y-2"
              style={{ backgroundColor: 'var(--kv-canvas-subtle)', borderColor: 'var(--kv-border)' }}
            >
              <div className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
                Zero-Downtime Master Key Rotation Procedure
              </div>
              <p className="text-[11.5px] leading-relaxed" style={{ color: 'var(--kv-text-muted)' }}>
                Rotate master keys without downtime by prepending a new versioned key in{' '}
                <code className="font-mono">KEYVEIL_MASTER_KEY=v2:&lt;hex&gt;,v1:&lt;hex&gt;</code>,
                restarting the Keyveil server, then re-wrapping all project DEKs and webhook keys
                below before removing older keys from your environment.
              </p>
            </div>

            {isAdmin && (
              <div className="flex items-center justify-between gap-3 flex-wrap pt-1">
                <span className="text-xs font-mono" style={{ color: 'var(--kv-text-muted)' }}>
                  Covers {projects.length} project {projects.length === 1 ? 'DEK' : 'DEKs'} &amp;
                  webhook signing keys
                </span>
                <button
                  type="button"
                  disabled={rewrapping}
                  onClick={() => setRewrapConfirmOpen(true)}
                  className="kv-btn-primary text-xs"
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  {rewrapping
                    ? 'Re-wrapping DEKs…'
                    : `Re-wrap All DEKs to Active Key (${system?.activeMasterKeyVersion ?? 'v1'})`}
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {/* =================================================================
          PANEL 6: Runtime & Console Tips
         ================================================================= */}
      {activeSection === 'runtime' && (
        <div key="runtime" className="space-y-5 kv-animate-in">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
            <div>
              <div
                className="text-[11px] font-mono uppercase tracking-[0.14em]"
                style={{ color: 'var(--kv-emerald)' }}
              >
                System &amp; App
              </div>
              <h1
                className="text-2xl font-bold tracking-tight mt-0.5"
                style={{ color: 'var(--kv-text)' }}
              >
                Runtime &amp; Console Tips
              </h1>
              <p className="text-xs mt-1 leading-relaxed" style={{ color: 'var(--kv-text-secondary)' }}>
                Configure global proxy request limits, default agent rate caps, and manage dismissed
                inline console banners.
              </p>
            </div>
            <button
              type="button"
              onClick={handleRefreshAll}
              className="kv-btn-secondary text-xs self-start sm:self-auto shrink-0"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </button>
          </div>

          <div className="kv-card p-5 space-y-4">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="flex items-center gap-2">
                <Settings className="h-5 w-5" style={{ color: 'var(--kv-emerald)' }} />
                <h2 className="text-base font-semibold" style={{ color: 'var(--kv-text)' }}>
                  System Runtime Configuration
                </h2>
              </div>
              <StatusPill label={`Server v${system?.version ?? '1.0.0'}`} tone="neutral" mono />
            </div>

            <form onSubmit={handleSaveSystem} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="kv-label">Max Proxy Body Size (MB)</label>
                  <input
                    type="number"
                    min={1}
                    max={100}
                    disabled={!isAdmin}
                    className="kv-input font-mono disabled:opacity-60"
                    value={maxBodyMb}
                    onChange={(e) => setMaxBodyMb(e.target.value)}
                  />
                  <p className="text-[11px] mt-1 font-mono" style={{ color: 'var(--kv-text-muted)' }}>
                    Current limit: {system ? formatBytes(system.maxBodyBytes) : '—'}
                  </p>
                </div>
                <div>
                  <label className="kv-label">Default Agent Rate Limit (RPM)</label>
                  <input
                    type="number"
                    min={1}
                    disabled={!isAdmin}
                    className="kv-input font-mono disabled:opacity-60"
                    value={defaultRpm}
                    onChange={(e) => setDefaultRpm(e.target.value)}
                  />
                  <p className="text-[11px] mt-1" style={{ color: 'var(--kv-text-muted)' }}>
                    Applied to new agent identities by default.
                  </p>
                </div>
              </div>

              {isAdmin && (
                <div className="flex items-center justify-end pt-2 border-t" style={{ borderColor: 'var(--kv-border)' }}>
                  <button type="submit" disabled={savingSystem} className="kv-btn-primary text-xs">
                    <Save className="h-3.5 w-3.5" />
                    {savingSystem ? 'Saving…' : 'Save Runtime Limits'}
                  </button>
                </div>
              )}
            </form>
          </div>

          <div className="kv-card p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="flex items-start gap-2.5">
              <Sparkles className="h-5 w-5 mt-0.5 shrink-0" style={{ color: 'var(--kv-cyan)' }} />
              <div>
                <h2 className="text-sm font-semibold" style={{ color: 'var(--kv-text)' }}>
                  Dismissed Console Tips &amp; Banners
                </h2>
                <p className="text-xs mt-0.5 leading-relaxed" style={{ color: 'var(--kv-text-muted)' }}>
                  {dismissedNoticeCount > 0
                    ? `You have hidden ${dismissedNoticeCount} inline console ${dismissedNoticeCount === 1 ? 'tip' : 'tips'} in this browser/app profile.`
                    : 'All inline security invariants and workflow tips are currently visible across console views.'}
                </p>
              </div>
            </div>
            <button
              type="button"
              disabled={dismissedNoticeCount === 0}
              onClick={() => {
                resetDismissedNotices();
                pushToast('Restored dismissed console tips', 'info');
              }}
              className="kv-btn-secondary text-xs shrink-0 self-start sm:self-auto disabled:opacity-45"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              {dismissedNoticeCount > 0
                ? `Restore ${dismissedNoticeCount} Dismissed ${dismissedNoticeCount === 1 ? 'Tip' : 'Tips'}`
                : 'All Tips Visible'}
            </button>
          </div>
        </div>
      )}

      {/* =================================================================
          PANEL 7: Keyboard Shortcuts & Keybinding Legend
         ================================================================= */}
      {activeSection === 'shortcuts' && (
        <SettingsKeyboardPanel key="shortcuts" organizations={organizations} />
      )}

      {/* Create / Edit Organization Modal */}
      <Modal
        open={orgModalOpen}
        onClose={() => setOrgModalOpen(false)}
        title={editingOrg ? `Edit Organization: ${editingOrg.name}` : 'Create Organization'}
        subtitle="Organize projects, vault secrets, and scoped operator tokens by team or company."
        maxWidthClass="max-w-md"
        footer={
          <>
            <button
              type="button"
              className="kv-btn-secondary"
              onClick={() => setOrgModalOpen(false)}
              disabled={savingOrg}
            >
              Cancel
            </button>
            <button
              type="submit"
              form="kv-org-form"
              className="kv-btn-primary"
              disabled={savingOrg}
            >
              {savingOrg ? 'Saving…' : editingOrg ? 'Save Changes' : 'Create Organization'}
            </button>
          </>
        }
      >
        <form id="kv-org-form" onSubmit={handleSaveOrg} className="space-y-4">
          <div>
            <label className="kv-label">Organization Name</label>
            <input
              type="text"
              required
              autoFocus
              className="kv-input"
              placeholder="ZHUK"
              value={orgName}
              onChange={(e) => {
                setOrgName(e.target.value);
                if (!editingOrg && !orgSlug) setOrgSlug(slugify(e.target.value));
              }}
            />
          </div>
          {!editingOrg && (
            <div>
              <label className="kv-label">Slug</label>
              <input
                type="text"
                className="kv-input font-mono"
                placeholder="zhuk"
                value={orgSlug}
                onChange={(e) => setOrgSlug(slugify(e.target.value))}
              />
            </div>
          )}
          <div>
            <label className="kv-label">Description (Optional)</label>
            <input
              type="text"
              className="kv-input"
              placeholder="Core engineering & AI workloads"
              value={orgDesc}
              onChange={(e) => setOrgDesc(e.target.value)}
            />
          </div>
        </form>
      </Modal>

      {/* Create Operator Access Token Modal */}
      <Modal
        open={tokenModalOpen}
        onClose={() => setTokenModalOpen(false)}
        title="Create Operator Access Token (kvo_...)"
        subtitle="Mint a Control-Plane token for the native macOS Keyveil app or Admin CLI."
        maxWidthClass="max-w-lg"
        footer={
          <>
            <button
              type="button"
              className="kv-btn-secondary"
              onClick={() => setTokenModalOpen(false)}
              disabled={creatingTok}
            >
              Cancel
            </button>
            <button
              type="submit"
              form="kv-operator-token-form"
              className="kv-btn-primary"
              disabled={creatingTok}
            >
              <KeyRound className="h-3.5 w-3.5" />
              {creatingTok ? 'Minting Token…' : 'Mint Operator Token'}
            </button>
          </>
        }
      >
        <form id="kv-operator-token-form" onSubmit={handleCreateOperatorToken} className="space-y-4">
          <div>
            <label className="kv-label">Token Name</label>
            <input
              type="text"
              required
              autoFocus
              className="kv-input"
              placeholder="MacBook Pro — Keyveil App"
              value={tokName}
              onChange={(e) => setTokName(e.target.value)}
            />
          </div>

          <div>
            <label className="kv-label">Organization Scope</label>
            <div className="space-y-2">
              <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={tokAllOrgs}
                  onChange={(e) => setTokAllOrgs(e.target.checked)}
                  className="accent-emerald-500"
                />
                <span style={{ color: 'var(--kv-text)' }}>
                  Allow access to All Organizations
                </span>
              </label>

              {!tokAllOrgs && (
                <div
                  className="rounded-xl p-3 border grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-40 overflow-y-auto"
                  style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-border)' }}
                >
                  {organizations.map((org) => (
                    <label
                      key={org.id}
                      className="inline-flex items-center gap-2 text-xs cursor-pointer"
                    >
                      <input
                        type="checkbox"
                        checked={tokSelectedOrgs.includes(org.id)}
                        onChange={() => toggleTokenOrg(org.id)}
                        className="accent-emerald-500"
                      />
                      <span className="truncate font-medium" style={{ color: 'var(--kv-text)' }}>
                        {org.name}
                      </span>
                    </label>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div>
            <label className="kv-label">Token Expiration</label>
            <div className="grid grid-cols-4 gap-2">
              {(
                [
                  { id: '30d', label: '30 Days' },
                  { id: '90d', label: '90 Days' },
                  { id: '365d', label: '1 Year' },
                  { id: 'never', label: 'Never' },
                ] as Array<{ id: ExpiryPreset; label: string }>
              ).map((opt) => {
                const active = tokExpiry === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setTokExpiry(opt.id)}
                    className="py-1.5 rounded-lg text-xs font-mono border transition-colors"
                    style={{
                      backgroundColor: active ? 'var(--kv-emerald-soft)' : 'var(--kv-inset)',
                      borderColor: active ? 'var(--kv-emerald)' : 'var(--kv-border)',
                      color: active ? 'var(--kv-emerald)' : 'var(--kv-text-secondary)',
                    }}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>
        </form>
      </Modal>

      {/* Shown-Once Operator Token Modal */}
      <Modal
        open={Boolean(mintedOperatorToken)}
        onClose={() => setMintedOperatorToken(null)}
        title="Operator Access Token Created — Copy Now (Shown Once)"
        subtitle="Keyveil stores only the SHA-256 hash of this kvo_... token. Once closed, it cannot be recovered."
        maxWidthClass="max-w-2xl"
        footer={
          <button
            type="button"
            className="kv-btn-primary"
            onClick={() => setMintedOperatorToken(null)}
          >
            I Have Saved This Token
          </button>
        }
      >
        {mintedOperatorToken && (
          <div className="space-y-4">
            <div
              className="rounded-xl p-4 border space-y-2.5"
              style={{
                backgroundColor: 'var(--kv-amber-soft)',
                borderColor: 'var(--kv-amber-border)',
              }}
            >
              <div
                className="flex items-center gap-2 text-xs font-semibold"
                style={{ color: 'var(--kv-amber)' }}
              >
                <AlertTriangle className="h-4 w-4 shrink-0" />
                ONE-TIME CONTROL-PLANE OPERATOR TOKEN (STORED IN MACOS KEYCHAIN)
              </div>
              <div
                className="rounded-lg px-3 py-2.5 flex items-center justify-between gap-2 border"
                style={{
                  backgroundColor: 'var(--kv-code-bg)',
                  borderColor: 'var(--kv-border-strong)',
                }}
              >
                <code className="font-mono text-xs sm:text-sm break-all text-emerald-400">
                  {mintedOperatorToken.token}
                </code>
                <CopyButton
                  text={mintedOperatorToken.token}
                  label="Copy Token"
                  toastMessage="Copied kvo_... operator token"
                  size="sm"
                  className="shrink-0"
                />
              </div>
            </div>

            {/* Server URL for Keyveil macOS App */}
            <div
              className="rounded-xl p-3.5 border flex items-center justify-between gap-3"
              style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-border)' }}
            >
              <div className="min-w-0">
                <div
                  className="text-[10px] font-mono uppercase tracking-wider"
                  style={{ color: 'var(--kv-text-muted)' }}
                >
                  Server URL (Paste into Keyveil macOS App → Connections)
                </div>
                <div className="font-mono text-xs font-medium mt-0.5 truncate" style={{ color: 'var(--kv-cyan)' }}>
                  {serverUrl}
                </div>
              </div>
              <CopyButton text={serverUrl} label="Copy URL" toastMessage="Copied Server URL" />
            </div>

            {/* Admin CLI Login Command */}
            <CodeBlock
              code={`keyveil login --url ${serverUrl} --token ${mintedOperatorToken.token}`}
              label="Admin CLI Login Command"
            />
          </div>
        )}
      </Modal>

      {/* Add Operator User Modal */}
      <Modal
        open={userModalOpen}
        onClose={() => setUserModalOpen(false)}
        title="Provision Operator Account"
        subtitle="Create a new console operator with a scoped RBAC role."
        maxWidthClass="max-w-md"
        footer={
          <>
            <button
              type="button"
              className="kv-btn-secondary"
              onClick={() => setUserModalOpen(false)}
              disabled={creatingUser}
            >
              Cancel
            </button>
            <button
              type="submit"
              form="kv-user-form"
              className="kv-btn-primary"
              disabled={creatingUser}
            >
              {creatingUser ? 'Creating…' : 'Create Operator'}
            </button>
          </>
        }
      >
        <form id="kv-user-form" onSubmit={handleCreateUser} className="space-y-4">
          <div>
            <label className="kv-label">Full Name</label>
            <input
              type="text"
              required
              className="kv-input"
              placeholder="Samira Chen"
              value={uName}
              onChange={(e) => setUName(e.target.value)}
            />
          </div>
          <div>
            <label className="kv-label">Email Address</label>
            <input
              type="email"
              required
              className="kv-input"
              placeholder="samira@company.local"
              value={uEmail}
              onChange={(e) => setUEmail(e.target.value)}
            />
          </div>
          <div>
            <label className="kv-label">Initial Password (Min 10 chars)</label>
            <input
              type="password"
              required
              minLength={10}
              className="kv-input font-mono"
              placeholder="••••••••••••"
              value={uPassword}
              onChange={(e) => setUPassword(e.target.value)}
            />
          </div>
          <div>
            <label className="kv-label">RBAC Role</label>
            <select
              value={uRole}
              onChange={(e) => setURole(e.target.value as UserRole)}
              className="kv-input"
            >
              <option value="admin">Admin — Full Control</option>
              <option value="secret_writer">Secret Writer — Write-Only Secrets &amp; Routes</option>
              <option value="approver">Approver — HITL Approvals Queue</option>
              <option value="auditor">Auditor — Audit Chain &amp; Webhooks Read-Only</option>
            </select>
          </div>
        </form>
      </Modal>

      {/* New Project Modal */}
      <Modal
        open={projModalOpen}
        onClose={() => setProjModalOpen(false)}
        title="Create Vault Project"
        subtitle="Generates an isolated 32-byte AES-256 project DEK wrapped with the active master key."
        maxWidthClass="max-w-md"
        footer={
          <>
            <button
              type="button"
              className="kv-btn-secondary"
              onClick={() => setProjModalOpen(false)}
              disabled={creatingProj}
            >
              Cancel
            </button>
            <button
              type="submit"
              form="kv-project-form"
              className="kv-btn-primary"
              disabled={creatingProj}
            >
              {creatingProj ? 'Creating…' : 'Create Project'}
            </button>
          </>
        }
      >
        <form id="kv-project-form" onSubmit={handleCreateProject} className="space-y-4">
          <div>
            <label className="kv-label">Parent Organization</label>
            <select
              required
              value={pOrgId}
              onChange={(e) => setPOrgId(e.target.value)}
              className="kv-input"
            >
              {organizations.map((org) => (
                <option key={org.id} value={org.id}>
                  {org.name} ({org.slug})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="kv-label">Project Name</label>
            <input
              type="text"
              required
              className="kv-input"
              placeholder="AI Agents Core"
              value={pName}
              onChange={(e) => {
                setPName(e.target.value);
                if (!pSlug) setPSlug(slugify(e.target.value));
              }}
            />
          </div>
          <div>
            <label className="kv-label">Slug</label>
            <input
              type="text"
              className="kv-input font-mono"
              placeholder="ai-agents-core"
              value={pSlug}
              onChange={(e) => setPSlug(slugify(e.target.value))}
            />
          </div>
          <div>
            <label className="kv-label">Description</label>
            <input
              type="text"
              className="kv-input"
              placeholder="Production LLM & payment APIs"
              value={pDesc}
              onChange={(e) => setPDesc(e.target.value)}
            />
          </div>
          <div>
            <label className="kv-label">Environments (Comma-separated)</label>
            <input
              type="text"
              className="kv-input font-mono"
              value={pEnvs}
              onChange={(e) => setPEnvs(e.target.value)}
            />
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteUserTarget)}
        onClose={() => setDeleteUserTarget(null)}
        onConfirm={handleDeleteUser}
        busy={deletingUser}
        danger
        title={`Remove operator "${deleteUserTarget?.email ?? ''}"?`}
        description="Immediately revokes this operator's console sessions, operator tokens, and RBAC access."
        confirmLabel="Remove Operator"
      />

      <ConfirmDialog
        open={rewrapConfirmOpen}
        onClose={() => setRewrapConfirmOpen(false)}
        onConfirm={handleRewrapKeys}
        busy={rewrapping}
        title="Re-wrap All Project DEKs to Active Master Key?"
        description={`Re-encrypts every project Data Encryption Key (DEK) and webhook signing secret with the active master KEK version (${system?.activeMasterKeyVersion ?? 'v1'}) inside an atomic transaction. Secret values remain encrypted without downtime.`}
        confirmLabel="Re-wrap All DEKs"
      />

      <ConfirmDialog
        open={Boolean(deleteOrgTarget)}
        onClose={() => setDeleteOrgTarget(null)}
        onConfirm={handleDeleteOrg}
        busy={deletingOrg}
        danger
        title={`Delete organization "${deleteOrgTarget?.name ?? ''}"?`}
        description="Deletes this organization and cascades deletion to all projects, secrets, routes, agents, and grants inside it."
        confirmLabel="Delete Organization"
      />

      <ConfirmDialog
        open={Boolean(deleteProjTarget)}
        onClose={() => setDeleteProjTarget(null)}
        onConfirm={handleDeleteProject}
        busy={deletingProj}
        danger
        title={`Delete project "${deleteProjTarget?.name ?? ''}"?`}
        description="Deletes this project and all secrets, routes, agents, and migration entries inside it."
        confirmLabel="Delete Project"
      />
    </div>
  );
}
