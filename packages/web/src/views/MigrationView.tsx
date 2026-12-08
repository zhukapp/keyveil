import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import type {
  AgentIdentity,
  MigrationApp,
  SecretMetadata,
  UserRole,
} from '@keyveil/shared';
import {
  CheckCircle2,
  Edit3,
  FolderGit2,
  Plus,
  RefreshCw,
  Terminal,
  Trash2,
} from 'lucide-react';
import { api, ApiError, getActiveServerBaseUrl } from '../lib/api';
import { buildMcpConfigSnippet } from '../lib/format';
import { MigrationStatusBadge, StatusPill } from '../components/Badges';
import { CodeBlock } from '../components/CodeBlock';
import { EmptyState } from '../components/EmptyState';
import { ConfirmDialog, Modal } from '../components/Modal';
import { useToast } from '../components/Toast';

interface MigrationViewProps {
  projectId: string;
  environment: string;
  userRole: UserRole;
  onDataChanged: () => void;
}

type PlaybookId = 'openai' | 'anthropic' | 'stripe' | 'github' | 'cli' | 'mcp';

const PROXY_MODES: Array<{ id: MigrationApp['proxyMode']; label: string }> = [
  { id: 'reverse_proxy', label: 'Reverse Proxy (/r/<slug>)' },
  { id: 'explicit_gateway', label: 'Explicit Gateway (/v1/proxy)' },
  { id: 'cli_run', label: 'CLI Wrapper (keyveil run)' },
  { id: 'mcp', label: 'MCP Server (@keyveil/mcp)' },
];

const PLAYBOOKS: Array<{ id: PlaybookId; label: string; badge: string }> = [
  { id: 'openai', label: 'OpenAI SDK', badge: 'Drop-In' },
  { id: 'anthropic', label: 'Anthropic SDK', badge: 'Drop-In' },
  { id: 'stripe', label: 'Stripe API', badge: 'HITL Ready' },
  { id: 'github', label: 'GitHub / Octokit', badge: 'Drop-In' },
  { id: 'cli', label: 'CLI lens & run', badge: 'Zero Disk Keys' },
  { id: 'mcp', label: 'Claude Code / Cursor MCP', badge: 'Data-Plane' },
];

export function MigrationView({
  projectId,
  environment,
  userRole,
  onDataChanged,
}: MigrationViewProps) {
  const { pushToast } = useToast();
  const canWrite = userRole === 'admin' || userRole === 'secret_writer';
  const isAdmin = userRole === 'admin';

  const [apps, setApps] = useState<MigrationApp[]>([]);
  const [secrets, setSecrets] = useState<SecretMetadata[]>([]);
  const [agents, setAgents] = useState<AgentIdentity[]>([]);
  const [loading, setLoading] = useState(true);

  // Add/Edit Modal
  const [modalOpen, setModalOpen] = useState(false);
  const [editingApp, setEditingApp] = useState<MigrationApp | null>(null);
  const [name, setName] = useState('');
  const [repoOrPath, setRepoOrPath] = useState('');
  const [appEnv, setAppEnv] = useState(environment);
  const [status, setStatus] = useState<MigrationApp['status']>('not_started');
  const [proxyMode, setProxyMode] = useState<MigrationApp['proxyMode']>('reverse_proxy');
  const [assignedSecretIds, setAssignedSecretIds] = useState<string[]>([]);
  const [agentId, setAgentId] = useState<string>('');
  const [notes, setNotes] = useState('');
  const [saving, setSaving] = useState(false);

  // Delete Confirm
  const [deleteTarget, setDeleteTarget] = useState<MigrationApp | null>(null);
  const [deleting, setDeleting] = useState(false);

  // Interactive Playbook State
  const [playbook, setPlaybook] = useState<PlaybookId>('openai');
  const [proxyUrl, setProxyUrl] = useState(() => getActiveServerBaseUrl());
  const [routeSlug, setRouteSlug] = useState('openai');
  const [tokenPlaceholder, setTokenPlaceholder] = useState('kvp_your_scoped_agent_token');

  const loadData = useCallback(async () => {
    if (!projectId) return;
    setLoading(true);
    try {
      const [appList, secretList, agentList] = await Promise.all([
        api.migrations.list(projectId),
        api.secrets.list({ projectId }),
        api.agents.list(projectId),
      ]);
      setApps(appList);
      setSecrets(secretList);
      setAgents(agentList);
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to load migration inventory', 'error');
    } finally {
      setLoading(false);
    }
  }, [projectId, pushToast]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const openCreateModal = () => {
    setEditingApp(null);
    setName('');
    setRepoOrPath('');
    setAppEnv(environment);
    setStatus('not_started');
    setProxyMode('reverse_proxy');
    setAssignedSecretIds([]);
    setAgentId(agents[0]?.id ?? '');
    setNotes('');
    setModalOpen(true);
  };

  const openEditModal = (app: MigrationApp) => {
    setEditingApp(app);
    setName(app.name);
    setRepoOrPath(app.repoOrPath);
    setAppEnv(app.environment);
    setStatus(app.status);
    setProxyMode(app.proxyMode);
    setAssignedSecretIds(app.assignedSecretIds);
    setAgentId(app.agentId ?? '');
    setNotes(app.notes);
    setModalOpen(true);
  };

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const payload = {
        projectId,
        name: name.trim(),
        repoOrPath: repoOrPath.trim(),
        environment: appEnv.trim() || environment,
        status,
        proxyMode,
        assignedSecretIds,
        agentId: agentId || null,
        notes: notes.trim(),
      };
      if (editingApp) {
        await api.migrations.update(editingApp.id, payload);
        pushToast(`Updated migration entry "${payload.name}"`, 'success');
      } else {
        await api.migrations.create(payload);
        pushToast(`Added "${payload.name}" to migration inventory`, 'success');
      }
      setModalOpen(false);
      await loadData();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to save migration app', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleQuickStatus = async (app: MigrationApp, next: MigrationApp['status']) => {
    try {
      await api.migrations.update(app.id, { status: next });
      pushToast(`"${app.name}" marked ${next.replace('_', ' ')}`, 'success');
      await loadData();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Status update failed', 'error');
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.migrations.remove(deleteTarget.id);
      pushToast(`Removed "${deleteTarget.name}" from inventory`, 'success');
      setDeleteTarget(null);
      await loadData();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Delete failed', 'error');
    } finally {
      setDeleting(false);
    }
  };

  const toggleSecretAssign = (id: string) => {
    setAssignedSecretIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  };

  const migratedCount = apps.filter((a) => a.status === 'migrated').length;
  const pct = apps.length > 0 ? Math.round((migratedCount / apps.length) * 100) : 0;

  const secretById = useMemo(() => new Map(secrets.map((s) => [s.id, s])), [secrets]);
  const agentById = useMemo(() => new Map(agents.map((a) => [a.id, a])), [agents]);

  const playbookOutput = useMemo(() => {
    const cleanUrl = proxyUrl.replace(/\/+$/, '');
    const slug = routeSlug.trim() || playbook;
    const tok = tokenPlaceholder.trim() || 'kvp_your_token';

    switch (playbook) {
      case 'openai':
        return {
          title: 'OpenAI SDK — Zero-Rewrite Drop-In Migration',
          env: `# Replace real OPENAI_API_KEY in .env with Keyveil proxy route + scoped token:\nOPENAI_BASE_URL=${cleanUrl}/r/${slug}/v1\nOPENAI_API_KEY=${tok}`,
          codeLabel: 'typescript (OpenAI SDK)',
          code: `import OpenAI from 'openai';

// Zero code rewrite if using OPENAI_BASE_URL & OPENAI_API_KEY env vars,
// or pass them explicitly:
const client = new OpenAI({
  baseURL: '${cleanUrl}/r/${slug}/v1',
  apiKey: process.env.OPENAI_API_KEY, // ${tok}
});

const res = await client.chat.completions.create({
  model: 'gpt-4.1-mini',
  messages: [{ role: 'user', content: 'Hello via Keyveil!' }],
});`,
        };
      case 'anthropic':
        return {
          title: 'Anthropic SDK — Drop-In Reverse Proxy',
          env: `ANTHROPIC_BASE_URL=${cleanUrl}/r/${slug}\nANTHROPIC_API_KEY=${tok}`,
          codeLabel: 'typescript (@anthropic-ai/sdk)',
          code: `import Anthropic from '@anthropic-ai/sdk';

const anthropic = new Anthropic({
  baseURL: '${cleanUrl}/r/${slug}',
  apiKey: process.env.ANTHROPIC_API_KEY, // ${tok}
});

const msg = await anthropic.messages.create({
  model: 'claude-sonnet-4-5',
  max_tokens: 512,
  messages: [{ role: 'user', content: 'Zero raw keys in app memory!' }],
});`,
        };
      case 'stripe':
        return {
          title: 'Stripe API — Scoped Reverse Proxy + HITL Refunds',
          env: `KEYVEIL_STRIPE_URL=${cleanUrl}/r/${slug}\nKEYVEIL_STRIPE_TOKEN=${tok}`,
          codeLabel: 'typescript (fetch / @keyveil/sdk)',
          code: `// Point read/write Stripe API calls to /r/${slug}
// Enable HITL approval on POST /v1/refunds or DELETE methods in Routes & Policies
const res = await fetch('${cleanUrl}/r/${slug}/v1/customers?limit=5', {
  headers: {
    'X-Keyveil-Token': '${tok}',
    'X-Keyveil-Justification': 'Fetch recent customers for billing sync',
  },
});
const data = await res.json();`,
        };
      case 'github':
        return {
          title: 'GitHub / Octokit — Scoped Token Proxy',
          env: `GITHUB_API_URL=${cleanUrl}/r/${slug}\nGITHUB_TOKEN=${tok}`,
          codeLabel: 'typescript (@octokit/rest)',
          code: `import { Octokit } from '@octokit/rest';

const octokit = new Octokit({
  baseUrl: '${cleanUrl}/r/${slug}',
  auth: '${tok}',
});

const { data: repos } = await octokit.repos.listForAuthenticatedUser();`,
        };
      case 'cli':
        return {
          title: 'Keyveil CLI — Secret Discovery (lens) & Ephemeral Injection (run)',
          env: `# 1. Scan your repo safely (NEVER prints plaintext keys!)\nnpx @keyveil/cli lens ./my-app\n\n# 2. Generate a sanitized .env.keyveil template\nnpx @keyveil/cli import-env ./my-app/.env --out ./my-app/.env.keyveil --proxy-url ${cleanUrl}`,
          codeLabel: 'bash (keyveil run)',
          code: `# 3. Launch any script or dev server with zero real secrets on disk:
npx @keyveil/cli run \\
  --url ${cleanUrl} \\
  --token ${tok} \\
  --route ${slug} \\
  --provider openai \\
  -- npm run dev`,
        };
      case 'mcp':
        return {
          title: 'Claude Code & Cursor — Data-Plane-Only MCP Server',
          env: `# Add to ~/.claude.json, .mcp.json, or Cursor Settings → MCP Servers.\n# Exposes ONLY keyveil_whoami & keyveil_proxy_request — zero admin/vault mutations.`,
          codeLabel: 'mcp.json',
          code: buildMcpConfigSnippet(cleanUrl, tok),
        };
    }
  }, [playbook, proxyUrl, routeSlug, tokenPlaceholder]);

  return (
    <div className="space-y-6 kv-animate-in">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div
            className="text-[11px] font-mono uppercase tracking-[0.14em]"
            style={{ color: 'var(--kv-emerald)' }}
          >
            Zero-Raw-Keys App Rollout Tracker
          </div>
          <h1 className="text-2xl font-bold tracking-tight mt-0.5" style={{ color: 'var(--kv-text)' }}>
            Migration Planner
          </h1>
        </div>
        <div className="flex items-center gap-2">
          {canWrite && (
            <button type="button" onClick={openCreateModal} className="kv-btn-primary">
              <Plus className="h-4 w-4" /> Track Application
            </button>
          )}
          <button
            type="button"
            onClick={() => void loadData()}
            disabled={loading}
            className="kv-btn-secondary"
            title="Refresh"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Progress Strip */}
      <div className="kv-card p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div
            className="h-11 w-11 rounded-xl flex items-center justify-center shrink-0"
            style={{
              backgroundColor: 'var(--kv-emerald-soft)',
              border: '1px solid var(--kv-emerald-border)',
              color: 'var(--kv-emerald)',
            }}
          >
            <CheckCircle2 className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-semibold" style={{ color: 'var(--kv-text)' }}>
              App Migration Completion: {migratedCount} of {apps.length} ({pct}%)
            </div>
            <div className="text-xs mt-0.5" style={{ color: 'var(--kv-text-secondary)' }}>
              Track every local repo, agent workspace, and service moving off raw{' '}
              <code className="font-mono">.env</code> credentials.
            </div>
          </div>
        </div>
        <div className="w-full sm:w-56">
          <div
            className="h-2 rounded-full overflow-hidden"
            style={{ backgroundColor: 'var(--kv-inset)' }}
          >
            <div
              className="h-full rounded-full transition-all"
              style={{
                width: `${pct}%`,
                background: 'linear-gradient(90deg, #10b981, #06b6d4)',
              }}
            />
          </div>
        </div>
      </div>

      {/* Inventory Table / Empty State */}
      {loading && apps.length === 0 ? (
        <div className="kv-card h-44 animate-pulse" />
      ) : apps.length === 0 ? (
        <EmptyState
          icon={FolderGit2}
          title="No applications tracked yet"
          description="Inventory your apps, AI agent sandboxes, and microservices to track which secrets and proxy modes each uses as you retire plaintext .env files."
          action={
            canWrite ? (
              <button type="button" onClick={openCreateModal} className="kv-btn-primary">
                <Plus className="h-4 w-4" /> Add First Application
              </button>
            ) : undefined
          }
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {apps.map((app) => {
            const linkedAgent = app.agentId ? agentById.get(app.agentId) : null;
            return (
              <div key={app.id} className="kv-card p-5 flex flex-col justify-between gap-4">
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <h3 className="text-base font-semibold truncate" style={{ color: 'var(--kv-text)' }}>
                          {app.name}
                        </h3>
                        <MigrationStatusBadge status={app.status} />
                        <StatusPill label={app.environment} tone="neutral" mono />
                      </div>
                      {app.repoOrPath && (
                        <div className="font-mono text-xs mt-1 truncate" style={{ color: 'var(--kv-cyan)' }}>
                          {app.repoOrPath}
                        </div>
                      )}
                    </div>
                    <StatusPill label={app.proxyMode.replace('_', ' ')} tone="cyan" mono />
                  </div>

                  {app.notes && (
                    <p className="text-xs leading-relaxed" style={{ color: 'var(--kv-text-secondary)' }}>
                      {app.notes}
                    </p>
                  )}

                  <div className="flex flex-wrap items-center gap-1.5 text-xs">
                    {linkedAgent && (
                      <StatusPill label={`agent:${linkedAgent.name}`} tone="emerald" mono />
                    )}
                    {app.assignedSecretIds.map((sid) => {
                      const sec = secretById.get(sid);
                      return (
                        <StatusPill
                          key={sid}
                          label={sec ? sec.alias || sec.name : sid.slice(0, 8)}
                          tone="neutral"
                          mono
                        />
                      );
                    })}
                  </div>
                </div>

                {canWrite && (
                  <div
                    className="pt-3 border-t flex items-center justify-between gap-2 flex-wrap"
                    style={{ borderColor: 'var(--kv-border)' }}
                  >
                    <select
                      aria-label={`Status for ${app.name}`}
                      value={app.status}
                      onChange={(e) =>
                        void handleQuickStatus(app, e.target.value as MigrationApp['status'])
                      }
                      className="kv-input w-auto py-1 text-xs"
                    >
                      <option value="not_started">Not Started</option>
                      <option value="in_progress">In Progress</option>
                      <option value="migrated">Migrated</option>
                    </select>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => openEditModal(app)}
                        className="kv-btn-secondary py-1 px-2.5 text-xs"
                      >
                        <Edit3 className="h-3.5 w-3.5" /> Edit
                      </button>
                      {isAdmin && (
                        <button
                          type="button"
                          onClick={() => setDeleteTarget(app)}
                          className="kv-btn-danger py-1 px-2.5 text-xs"
                          title="Delete application"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Interactive Migration Playbook & Snippet Generator */}
      <div className="kv-card p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="h-5 w-5" style={{ color: 'var(--kv-cyan)' }} />
            <div>
              <h2 className="text-base font-semibold" style={{ color: 'var(--kv-text)' }}>
                Interactive Migration Playbook &amp; Snippet Generator
              </h2>
              <p className="text-xs" style={{ color: 'var(--kv-text-muted)' }}>
                Generate ready-to-paste SDK configs, CLI wrappers, and MCP JSON for your apps &amp;
                AI editors.
              </p>
            </div>
          </div>
        </div>

        {/* Provider / Pattern Selector */}
        <div className="flex flex-wrap gap-2">
          {PLAYBOOKS.map((p) => {
            const active = playbook === p.id;
            return (
              <button
                key={p.id}
                type="button"
                onClick={() => {
                  setPlaybook(p.id);
                  if (['openai', 'anthropic', 'stripe', 'github'].includes(p.id)) {
                    setRouteSlug(p.id);
                  }
                }}
                className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors"
                style={{
                  backgroundColor: active ? 'var(--kv-emerald-soft)' : 'var(--kv-inset)',
                  borderColor: active ? 'var(--kv-emerald)' : 'var(--kv-border)',
                  color: active ? 'var(--kv-emerald)' : 'var(--kv-text-secondary)',
                }}
              >
                <span>{p.label}</span>
                <span
                  className="text-[10px] font-mono px-1.5 py-0.5 rounded"
                  style={{
                    backgroundColor: 'var(--kv-surface)',
                    color: active ? 'var(--kv-emerald)' : 'var(--kv-text-muted)',
                  }}
                >
                  {p.badge}
                </span>
              </button>
            );
          })}
        </div>

        {/* Snippet Parameters */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div>
            <label className="kv-label">Keyveil Proxy URL</label>
            <input
              type="text"
              className="kv-input font-mono text-xs"
              value={proxyUrl}
              onChange={(e) => setProxyUrl(e.target.value)}
            />
          </div>
          <div>
            <label className="kv-label">Route Slug</label>
            <input
              type="text"
              className="kv-input font-mono text-xs"
              value={routeSlug}
              onChange={(e) => setRouteSlug(e.target.value)}
            />
          </div>
          <div>
            <label className="kv-label">
              Scoped Token (<code className="font-mono lowercase">kvp_...</code>)
            </label>
            <input
              type="text"
              className="kv-input font-mono text-xs"
              value={tokenPlaceholder}
              onChange={(e) => setTokenPlaceholder(e.target.value)}
            />
          </div>
        </div>

        <div className="space-y-3">
          <div className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
            {playbookOutput.title}
          </div>
          <CodeBlock code={playbookOutput.env} label="Environment / Commands" />
          <CodeBlock code={playbookOutput.code} label={playbookOutput.codeLabel} />
        </div>
      </div>

      {/* Add / Edit Migration App Modal */}
      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editingApp ? `Edit App: ${editingApp.name}` : 'Add App to Migration Inventory'}
        subtitle="Link secrets, target agent identity, and chosen proxy integration pattern."
        maxWidthClass="max-w-xl"
        footer={
          <>
            <button
              type="button"
              className="kv-btn-secondary"
              onClick={() => setModalOpen(false)}
              disabled={saving}
            >
              Cancel
            </button>
            <button
              type="submit"
              form="kv-migration-form"
              className="kv-btn-primary"
              disabled={saving}
            >
              {saving ? 'Saving…' : editingApp ? 'Save Changes' : 'Add App'}
            </button>
          </>
        }
      >
        <form id="kv-migration-form" onSubmit={handleSave} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="kv-label">Application / Workspace Name</label>
              <input
                type="text"
                required
                className="kv-input"
                placeholder="billing-worker"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Repo URL or Local Path</label>
              <input
                type="text"
                className="kv-input font-mono text-xs"
                placeholder="github.com/org/billing-worker"
                value={repoOrPath}
                onChange={(e) => setRepoOrPath(e.target.value)}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="kv-label">Environment</label>
              <input
                type="text"
                className="kv-input font-mono text-xs"
                value={appEnv}
                onChange={(e) => setAppEnv(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Migration Status</label>
              <select
                value={status}
                onChange={(e) => setStatus(e.target.value as MigrationApp['status'])}
                className="kv-input text-xs"
              >
                <option value="not_started">Not Started</option>
                <option value="in_progress">In Progress</option>
                <option value="migrated">Migrated</option>
              </select>
            </div>
            <div>
              <label className="kv-label">Proxy Mode</label>
              <select
                value={proxyMode}
                onChange={(e) => setProxyMode(e.target.value as MigrationApp['proxyMode'])}
                className="kv-input text-xs"
              >
                {PROXY_MODES.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label className="kv-label">Linked Agent Identity</label>
            <select
              value={agentId}
              onChange={(e) => setAgentId(e.target.value)}
              className="kv-input text-xs"
            >
              <option value="">None assigned</option>
              {agents.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.kind})
                </option>
              ))}
            </select>
          </div>

          {secrets.length > 0 && (
            <div>
              <label className="kv-label">Linked Vault Secrets ({assignedSecretIds.length})</label>
              <div className="max-h-36 overflow-y-auto grid grid-cols-1 sm:grid-cols-2 gap-1.5 p-2 rounded-xl border" style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-border)' }}>
                {secrets.map((sec) => {
                  const checked = assignedSecretIds.includes(sec.id);
                  return (
                    <label key={sec.id} className="inline-flex items-center gap-2 text-xs cursor-pointer px-1.5 py-1">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleSecretAssign(sec.id)}
                        className="accent-emerald-500"
                      />
                      <span className="truncate font-mono">{sec.name}</span>
                    </label>
                  );
                })}
              </div>
            </div>
          )}

          <div>
            <label className="kv-label">Migration Notes</label>
            <textarea
              rows={3}
              className="kv-input text-xs"
              placeholder="Cut over OPENAI_BASE_URL in staging; pending Stripe HITL test before prod..."
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={handleDelete}
        busy={deleting}
        danger
        title={`Remove "${deleteTarget?.name ?? ''}"?`}
        description="Removes this application entry from the migration tracker. Linked secrets and agents are untouched."
        confirmLabel="Remove App"
      />
    </div>
  );
}
