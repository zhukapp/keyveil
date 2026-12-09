import { useCallback, useEffect, useState, type FormEvent } from 'react';
import type {
  AgentGrant,
  AgentIdentity,
  AgentKind,
  CreateGrantResponse,
  ProxyRoute,
  SecretMetadata,
  UserRole,
} from '@keyveil/shared';
import {
  AlertTriangle,
  Ban,
  Bot,
  Edit3,
  Key,
  Network,
  Plus,
  Power,
  RefreshCw,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { api, ApiError, getActiveServerBaseUrl } from '../lib/api';
import {
  buildMcpConfigSnippet,
  formatRelativeTime,
  formatTimestamp,
  parseCsvList,
} from '../lib/format';
import { AgentKindBadge, StatusPill } from '../components/Badges';
import { CodeBlock } from '../components/CodeBlock';
import { CopyButton } from '../components/CopyButton';
import { EmptyState } from '../components/EmptyState';
import { ConfirmDialog, Modal } from '../components/Modal';
import { useToast } from '../components/Toast';

interface AgentsViewProps {
  projectId: string;
  environment: string;
  userRole: UserRole;
  onDataChanged: () => void;
  liveTick?: number;
}

const AGENT_KINDS: Array<{ id: AgentKind; label: string }> = [
  { id: 'ai_agent', label: 'AI Agent' },
  { id: 'service', label: 'Backend Service' },
  { id: 'ci', label: 'CI/CD Pipeline' },
  { id: 'human_cli', label: 'Human CLI' },
];

type SnippetTab = 'env' | 'curl' | 'typescript' | 'python' | 'mcp';

export function AgentsView({
  projectId,
  environment,
  userRole,
  onDataChanged,
  liveTick = 0,
}: AgentsViewProps) {
  const { pushToast } = useToast();
  const isAdmin = userRole === 'admin';

  const [agents, setAgents] = useState<AgentIdentity[]>([]);
  const [grants, setGrants] = useState<AgentGrant[]>([]);
  const [routes, setRoutes] = useState<ProxyRoute[]>([]);
  const [secrets, setSecrets] = useState<SecretMetadata[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedAgentFilter, setSelectedAgentFilter] = useState<string>('');
  const [prevProjectId, setPrevProjectId] = useState(projectId);
  if (prevProjectId !== projectId) {
    setPrevProjectId(projectId);
    if (selectedAgentFilter !== '') {
      setSelectedAgentFilter('');
    }
  }

  // Create/Edit Agent Modal
  const [agentModalOpen, setAgentModalOpen] = useState(false);
  const [editingAgent, setEditingAgent] = useState<AgentIdentity | null>(null);
  const [agentName, setAgentName] = useState('');
  const [agentDesc, setAgentDesc] = useState('');
  const [agentKind, setAgentKind] = useState<AgentKind>('ai_agent');
  const [agentRpm, setAgentRpm] = useState('60');
  const [agentDailyCap, setAgentDailyCap] = useState('');
  const [agentCidrs, setAgentCidrs] = useState('');
  const [savingAgent, setSavingAgent] = useState(false);

  // Mint Grant Modal
  const [grantModalOpen, setGrantModalOpen] = useState(false);
  const [grantAgentId, setGrantAgentId] = useState('');
  const [grantRouteId, setGrantRouteId] = useState('');
  const [grantSecretId, setGrantSecretId] = useState('');
  const [grantMethodsText, setGrantMethodsText] = useState('');
  const [grantGlobsText, setGrantGlobsText] = useState('');
  const [grantRpm, setGrantRpm] = useState('');
  const [grantMaxUses, setGrantMaxUses] = useState('');
  const [grantExpiresAt, setGrantExpiresAt] = useState('');
  const [grantRequireApproval, setGrantRequireApproval] = useState(false);
  const [grantIsHoney, setGrantIsHoney] = useState(false);
  const [minting, setMinting] = useState(false);

  // Shown-Once Token & Snippets Modal
  const [mintedResult, setMintedResult] = useState<CreateGrantResponse | null>(null);
  const [snippetTab, setSnippetTab] = useState<SnippetTab>('env');

  // Confirmations
  const [deleteAgentTarget, setDeleteAgentTarget] = useState<AgentIdentity | null>(null);
  const [deletingAgent, setDeletingAgent] = useState(false);
  const [revokingGrantId, setRevokingGrantId] = useState<string | null>(null);

  const loadData = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!projectId) return;
      if (!opts?.silent) setLoading(true);
      try {
        const effectiveAgentId =
          prevProjectId === projectId && selectedAgentFilter ? selectedAgentFilter : undefined;
        const [agentList, grantList, routeList, secretList] = await Promise.all([
          api.agents.list(projectId),
          api.grants.list({
            projectId,
            ...(effectiveAgentId ? { agentId: effectiveAgentId } : {}),
          }),
          api.routes.list({ projectId }),
          api.secrets.list({ projectId }),
        ]);
        const projectAgentIds = new Set(agentList.map((a) => a.id));
        const projectSecretIds = new Set(secretList.map((s) => s.id));
        const scopedGrants = grantList.filter(
          (g) => projectAgentIds.has(g.agentId) || projectSecretIds.has(g.secretId),
        );
        setAgents(agentList);
        setGrants(scopedGrants);
        setRoutes(routeList);
        setSecrets(secretList);
      } catch (err) {
        if (!opts?.silent) {
          pushToast(err instanceof ApiError ? err.message : 'Failed to load agents & grants', 'error');
        }
      } finally {
        if (!opts?.silent) setLoading(false);
      }
    },
    [projectId, prevProjectId, selectedAgentFilter, pushToast],
  );

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (liveTick === 0) return;
    void loadData({ silent: true });
  }, [liveTick, loadData]);

  const openCreateAgent = () => {
    setEditingAgent(null);
    setAgentName('');
    setAgentDesc('');
    setAgentKind('ai_agent');
    setAgentRpm('60');
    setAgentDailyCap('');
    setAgentCidrs('');
    setAgentModalOpen(true);
  };

  const openEditAgent = (agent: AgentIdentity) => {
    setEditingAgent(agent);
    setAgentName(agent.name);
    setAgentDesc(agent.description);
    setAgentKind(agent.kind);
    setAgentRpm(String(agent.rateLimitRpm));
    setAgentDailyCap(agent.dailyRequestLimit != null ? String(agent.dailyRequestLimit) : '');
    setAgentCidrs(agent.trustedCidrs.join(', '));
    setAgentModalOpen(true);
  };

  const handleSaveAgent = async (e: FormEvent) => {
    e.preventDefault();
    setSavingAgent(true);
    try {
      const payload = {
        name: agentName.trim(),
        description: agentDesc.trim(),
        kind: agentKind,
        rateLimitRpm: Number(agentRpm) || 60,
        dailyRequestLimit: agentDailyCap ? Number(agentDailyCap) : null,
        trustedCidrs: parseCsvList(agentCidrs),
      };
      if (editingAgent) {
        await api.agents.update(editingAgent.id, payload);
        pushToast(`Updated agent "${payload.name}"`, 'success');
      } else {
        await api.agents.create({ projectId, ...payload });
        pushToast(`Registered agent identity "${payload.name}"`, 'success');
      }
      setAgentModalOpen(false);
      await loadData();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to save agent', 'error');
    } finally {
      setSavingAgent(false);
    }
  };

  const handleToggleAgentKill = async (agent: AgentIdentity) => {
    try {
      await api.agents.update(agent.id, { killSwitch: !agent.killSwitch });
      pushToast(
        !agent.killSwitch
          ? `Kill switch ENGAGED for "${agent.name}" — all proxy calls halted`
          : `Kill switch cleared for "${agent.name}"`,
        !agent.killSwitch ? 'warning' : 'success',
      );
      await loadData();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to toggle agent kill switch', 'error');
    }
  };

  const handleDeleteAgent = async () => {
    if (!deleteAgentTarget) return;
    setDeletingAgent(true);
    try {
      await api.agents.remove(deleteAgentTarget.id);
      pushToast(`Deleted agent "${deleteAgentTarget.name}"`, 'success');
      setDeleteAgentTarget(null);
      await loadData();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to delete agent', 'error');
    } finally {
      setDeletingAgent(false);
    }
  };

  const openMintGrant = (preselectedAgentId?: string) => {
    const defaultAgent = preselectedAgentId ?? agents[0]?.id ?? '';
    const envRoute = routes.find((r) => r.environment === environment) ?? routes[0];
    const defaultSecret = envRoute?.secretId ?? secrets[0]?.id ?? '';

    setGrantAgentId(defaultAgent);
    setGrantRouteId(envRoute?.id ?? '');
    setGrantSecretId(defaultSecret);
    setGrantMethodsText('');
    setGrantGlobsText('');
    setGrantRpm('');
    setGrantMaxUses('');
    setGrantExpiresAt('');
    setGrantRequireApproval(false);
    setGrantIsHoney(false);
    setGrantModalOpen(true);
  };

  const handleMintGrant = async (e: FormEvent) => {
    e.preventDefault();
    if (!grantAgentId || !grantSecretId) {
      pushToast('Select both an agent identity and a target secret', 'warning');
      return;
    }
    setMinting(true);
    try {
      const methods = parseCsvList(grantMethodsText).map((m) => m.toUpperCase());
      const globs = parseCsvList(grantGlobsText);
      const res = await api.grants.create({
        agentId: grantAgentId,
        routeId: grantRouteId || null,
        secretId: grantSecretId,
        allowedMethods: methods.length ? methods : null,
        allowedPathGlobs: globs.length ? globs : null,
        rateLimitRpm: grantRpm ? Number(grantRpm) : null,
        maxUses: grantMaxUses ? Number(grantMaxUses) : null,
        expiresAt: grantExpiresAt ? new Date(grantExpiresAt).toISOString() : null,
        requireApproval: grantRequireApproval,
        isHoneyToken: grantIsHoney,
      });
      setGrantModalOpen(false);
      setMintedResult(res);
      setSnippetTab('env');
      pushToast('Scoped proxy token minted — copy it now (shown once)', 'success');
      await loadData();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to mint grant', 'error');
    } finally {
      setMinting(false);
    }
  };

  const handleRevokeGrant = async (grant: AgentGrant) => {
    setRevokingGrantId(grant.id);
    try {
      await api.grants.revoke(grant.id);
      pushToast(`Revoked token ${grant.tokenPrefix}… (0ms instant revocation)`, 'warning');
      await loadData();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Revocation failed', 'error');
    } finally {
      setRevokingGrantId(null);
    }
  };

  const activeSnippetCode = mintedResult
    ? snippetTab === 'env'
      ? mintedResult.snippets.envSnippet
      : snippetTab === 'curl'
        ? mintedResult.snippets.curlSnippet
        : snippetTab === 'typescript'
          ? mintedResult.snippets.typescriptSnippet
          : snippetTab === 'python'
            ? mintedResult.snippets.pythonSnippet
            : buildMcpConfigSnippet(getActiveServerBaseUrl(), mintedResult.token)
    : '';

  return (
    <div className="space-y-6 kv-animate-in">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div
            className="text-[11px] font-mono uppercase tracking-[0.14em]"
            style={{ color: 'var(--kv-cyan)' }}
          >
            Machine Identities &amp; Scoped Data-Plane Tokens (<code className="font-mono lowercase">kvp_*</code>)
          </div>
          <h1 className="text-2xl font-bold tracking-tight mt-0.5" style={{ color: 'var(--kv-text)' }}>
            Agents &amp; Tokens
          </h1>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {isAdmin && (
            <>
              <button
                type="button"
                onClick={() => openMintGrant()}
                disabled={agents.length === 0 || secrets.length === 0}
                className="kv-btn-primary"
              >
                <Key className="h-4 w-4" /> Mint Grant Token
              </button>
              <button type="button" onClick={openCreateAgent} className="kv-btn-secondary">
                <Plus className="h-4 w-4" /> Register Agent
              </button>
            </>
          )}
          <button
            type="button"
            onClick={() => void loadData()}
            disabled={loading}
            className="kv-btn-secondary"
            title="Refresh agents and grants"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Agent Identity Cards */}
      <div>
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-xs font-mono uppercase tracking-wider font-semibold" style={{ color: 'var(--kv-text-muted)' }}>
            Registered Agent Identities ({agents.length})
          </h2>
          {selectedAgentFilter && (
            <button
              type="button"
              onClick={() => setSelectedAgentFilter('')}
              className="text-xs hover:underline"
              style={{ color: 'var(--kv-cyan)' }}
            >
              Show grants for all agents
            </button>
          )}
        </div>

        {loading && agents.length === 0 ? (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {[1, 2, 3].map((i) => (
              <div key={i} className="kv-card h-44 animate-pulse" />
            ))}
          </div>
        ) : agents.length === 0 ? (
          <EmptyState
            icon={Bot}
            title="No agent identities registered yet"
            description="Register an AI coding agent, backend service, CI job, or CLI identity with dedicated RPM limits, CIDR allowlists, and an independent kill switch."
            action={
              isAdmin ? (
                <button type="button" onClick={openCreateAgent} className="kv-btn-primary">
                  <Plus className="h-4 w-4" /> Register First Agent
                </button>
              ) : undefined
            }
          />
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {agents.map((agent) => {
              const isSelected = selectedAgentFilter === agent.id;
              return (
                <div
                  key={agent.id}
                  onClick={() =>
                    setSelectedAgentFilter(isSelected ? '' : agent.id)
                  }
                  className="kv-card p-4 flex flex-col justify-between gap-4 cursor-pointer transition-all"
                  style={{
                    borderColor: agent.killSwitch
                      ? 'var(--kv-crimson-border)'
                      : isSelected
                        ? 'var(--kv-cyan)'
                        : 'var(--kv-border)',
                    backgroundColor: agent.killSwitch
                      ? 'color-mix(in srgb, var(--kv-crimson-soft) 35%, var(--kv-surface))'
                      : 'var(--kv-surface)',
                  }}
                >
                  <div className="space-y-2.5">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <h3 className="text-sm font-semibold truncate" style={{ color: 'var(--kv-text)' }}>
                            {agent.name}
                          </h3>
                          <AgentKindBadge kind={agent.kind} />
                        </div>
                        {agent.description && (
                          <p className="text-xs mt-1 line-clamp-2" style={{ color: 'var(--kv-text-secondary)' }}>
                            {agent.description}
                          </p>
                        )}
                      </div>
                      {isAdmin && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleToggleAgentKill(agent);
                          }}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded-md text-[10px] font-mono font-semibold border shrink-0"
                          style={{
                            backgroundColor: agent.killSwitch
                              ? 'var(--kv-crimson)'
                              : 'var(--kv-crimson-soft)',
                            borderColor: 'var(--kv-crimson-border)',
                            color: agent.killSwitch ? '#ffffff' : 'var(--kv-crimson)',
                          }}
                          title="Toggle per-agent kill switch"
                        >
                          <Power className="h-3 w-3" />
                          {agent.killSwitch ? 'KILLED' : 'KILL'}
                        </button>
                      )}
                    </div>

                    <div
                      className="grid grid-cols-3 gap-2 rounded-lg p-2.5 text-xs font-mono border"
                      style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-border)' }}
                    >
                      <div>
                        <div className="text-[10px]" style={{ color: 'var(--kv-text-muted)' }}>
                          RPM CAP
                        </div>
                        <div className="font-semibold kv-tabular" style={{ color: 'var(--kv-text)' }}>
                          {agent.rateLimitRpm}/m
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px]" style={{ color: 'var(--kv-text-muted)' }}>
                          DAILY CAP
                        </div>
                        <div className="font-semibold kv-tabular" style={{ color: 'var(--kv-text)' }}>
                          {agent.dailyRequestLimit ?? '∞'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px]" style={{ color: 'var(--kv-text-muted)' }}>
                          GRANTS
                        </div>
                        <div className="font-semibold kv-tabular" style={{ color: 'var(--kv-cyan)' }}>
                          {agent.activeGrantsCount ?? grants.filter((g) => g.agentId === agent.id && g.enabled && !g.revokedAt).length}
                        </div>
                      </div>
                    </div>

                    {agent.trustedCidrs.length > 0 && (
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <Network className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--kv-emerald)' }} />
                        {agent.trustedCidrs.map((cidr) => (
                          <StatusPill key={cidr} label={cidr} tone="neutral" mono />
                        ))}
                      </div>
                    )}
                  </div>

                  {isAdmin && (
                    <div
                      className="pt-3 border-t flex items-center justify-between gap-2"
                      style={{ borderColor: 'var(--kv-border)' }}
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        onClick={() => openMintGrant(agent.id)}
                        disabled={secrets.length === 0}
                        className="kv-btn-secondary py-1 px-2.5 text-xs"
                      >
                        <Key className="h-3.5 w-3.5" style={{ color: 'var(--kv-emerald)' }} />
                        Mint Token
                      </button>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => openEditAgent(agent)}
                          className="p-1.5 rounded-md border"
                          style={{
                            backgroundColor: 'var(--kv-surface-raised)',
                            borderColor: 'var(--kv-border-strong)',
                            color: 'var(--kv-text-secondary)',
                          }}
                          title="Edit agent"
                        >
                          <Edit3 className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeleteAgentTarget(agent)}
                          className="p-1.5 rounded-md border"
                          style={{
                            backgroundColor: 'var(--kv-crimson-soft)',
                            borderColor: 'var(--kv-crimson-border)',
                            color: 'var(--kv-crimson)',
                          }}
                          title="Delete agent"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Grants List */}
      <div className="kv-card overflow-hidden">
        <div
          className="px-5 py-4 border-b flex items-center justify-between gap-3 flex-wrap"
          style={{ borderColor: 'var(--kv-border)' }}
        >
          <div>
            <h2 className="text-base font-semibold" style={{ color: 'var(--kv-text)' }}>
              Issued Proxy Grants ({grants.length})
            </h2>
            <p className="text-xs mt-0.5" style={{ color: 'var(--kv-text-muted)' }}>
              Tokens are stored strictly as SHA-256 hashes. Revoking a grant takes effect in 0ms.
            </p>
          </div>
          {agents.length > 0 && (
            <select
              aria-label="Filter grants by agent"
              value={selectedAgentFilter}
              onChange={(e) => setSelectedAgentFilter(e.target.value)}
              className="kv-input w-auto min-w-[180px] text-xs"
            >
              <option value="">All Agents</option>
              {agents.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                </option>
              ))}
            </select>
          )}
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
                <th className="py-2.5 px-4">Token Prefix</th>
                <th className="py-2.5 px-3">Agent</th>
                <th className="py-2.5 px-3">Target Secret / Route</th>
                <th className="py-2.5 px-3">Usage</th>
                <th className="py-2.5 px-3">Expiry &amp; Policy</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y" style={{ borderColor: 'var(--kv-border)' }}>
              {grants.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-xs" style={{ color: 'var(--kv-text-muted)' }}>
                    No grants minted yet. Click &ldquo;Mint Grant Token&rdquo; to issue a scoped{' '}
                    <code className="font-mono">kvp_...</code> token.
                  </td>
                </tr>
              ) : (
                grants.map((grant) => {
                  const isRevoked = Boolean(grant.revokedAt) || !grant.enabled;
                  const isExpired =
                    grant.expiresAt != null && new Date(grant.expiresAt).getTime() < Date.now();
                  return (
                    <tr key={grant.id} className="hover:bg-white/[0.02]">
                      <td className="py-3 px-4 font-mono">
                        <div className="flex items-center gap-1.5">
                          <span className="font-semibold" style={{ color: 'var(--kv-text)' }}>
                            {grant.tokenPrefix}••••
                          </span>
                          {grant.isHoneyToken && <StatusPill label="HONEY" tone="crimson" mono />}
                        </div>
                        <div className="text-[10px] mt-0.5" style={{ color: 'var(--kv-text-muted)' }}>
                          Last used: {formatRelativeTime(grant.lastUsedAt)}
                        </div>
                      </td>

                      <td className="py-3 px-3 font-medium" style={{ color: 'var(--kv-text)' }}>
                        {grant.agentName ?? grant.agentId.slice(0, 8)}
                      </td>

                      <td className="py-3 px-3">
                        <div className="font-medium" style={{ color: 'var(--kv-text)' }}>
                          {grant.secretName ?? grant.secretAlias ?? grant.secretId.slice(0, 8)}
                        </div>
                        {grant.routeSlug ? (
                          <code className="font-mono text-[11px]" style={{ color: 'var(--kv-cyan)' }}>
                            /r/{grant.routeSlug}
                          </code>
                        ) : (
                          <span className="font-mono text-[11px]" style={{ color: 'var(--kv-text-muted)' }}>
                            /v1/proxy (Explicit)
                          </span>
                        )}
                      </td>

                      <td className="py-3 px-3 font-mono kv-tabular">
                        <span style={{ color: 'var(--kv-text)' }}>{grant.useCount}</span>
                        <span style={{ color: 'var(--kv-text-muted)' }}>
                          {' '}
                          / {grant.maxUses ?? '∞'}
                        </span>
                        {grant.rateLimitRpm != null && (
                          <div className="text-[10px]" style={{ color: 'var(--kv-text-muted)' }}>
                            {grant.rateLimitRpm} rpm
                          </div>
                        )}
                      </td>

                      <td className="py-3 px-3">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          {grant.requireApproval && <StatusPill label="HITL" tone="amber" mono />}
                          <span className="font-mono text-[11px]" style={{ color: 'var(--kv-text-secondary)' }}>
                            {grant.expiresAt ? formatTimestamp(grant.expiresAt) : 'No expiry'}
                          </span>
                        </div>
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

                      <td className="py-3 px-4 text-right">
                        {isAdmin && !isRevoked && (
                          <button
                            type="button"
                            disabled={revokingGrantId === grant.id}
                            onClick={() => void handleRevokeGrant(grant)}
                            className="kv-btn-danger py-1 px-2.5 text-xs"
                          >
                            <Ban className="h-3.5 w-3.5" />
                            {revokingGrantId === grant.id ? 'Revoking…' : 'Revoke'}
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

      {/* Create / Edit Agent Modal */}
      <Modal
        open={agentModalOpen}
        onClose={() => setAgentModalOpen(false)}
        title={editingAgent ? `Edit Agent: ${editingAgent.name}` : 'Register Agent Identity'}
        subtitle="Define a machine identity for an AI agent, service, CI runner, or developer CLI."
        maxWidthClass="max-w-lg"
        footer={
          <>
            <button
              type="button"
              className="kv-btn-secondary"
              onClick={() => setAgentModalOpen(false)}
              disabled={savingAgent}
            >
              Cancel
            </button>
            <button
              type="submit"
              form="kv-agent-form"
              className="kv-btn-primary"
              disabled={savingAgent}
            >
              {savingAgent ? 'Saving…' : editingAgent ? 'Update Agent' : 'Register Agent'}
            </button>
          </>
        }
      >
        <form id="kv-agent-form" onSubmit={handleSaveAgent} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="kv-label">Agent Name</label>
              <input
                type="text"
                required
                className="kv-input"
                placeholder="claude-code-dev"
                value={agentName}
                onChange={(e) => setAgentName(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Identity Kind</label>
              <select
                value={agentKind}
                onChange={(e) => setAgentKind(e.target.value as AgentKind)}
                className="kv-input"
              >
                {AGENT_KINDS.map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label className="kv-label">Description</label>
            <input
              type="text"
              className="kv-input"
              placeholder="Autonomous coding agent running inside local Docker sandbox"
              value={agentDesc}
              onChange={(e) => setAgentDesc(e.target.value)}
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="kv-label">Rate Limit (Requests / Min)</label>
              <input
                type="number"
                min={1}
                required
                className="kv-input font-mono"
                value={agentRpm}
                onChange={(e) => setAgentRpm(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Daily Request Cap (Optional)</label>
              <input
                type="number"
                min={1}
                className="kv-input font-mono"
                placeholder="Unlimited"
                value={agentDailyCap}
                onChange={(e) => setAgentDailyCap(e.target.value)}
              />
            </div>
          </div>

          <div>
            <label className="kv-label">Trusted Source CIDRs / IPs (Optional)</label>
            <input
              type="text"
              className="kv-input font-mono"
              placeholder="127.0.0.1/32, 10.0.0.0/8"
              value={agentCidrs}
              onChange={(e) => setAgentCidrs(e.target.value)}
            />
            <p className="text-[11px] mt-1" style={{ color: 'var(--kv-text-muted)' }}>
              Leave empty to allow any caller IP, or pin to container/VPC CIDRs.
            </p>
          </div>
        </form>
      </Modal>

      {/* Mint Grant Modal */}
      <Modal
        open={grantModalOpen}
        onClose={() => setGrantModalOpen(false)}
        title="Mint Scoped Proxy Grant"
        subtitle="Issues a one-time kvp_... data-plane token scoped to a specific secret and optional reverse proxy route."
        maxWidthClass="max-w-2xl"
        footer={
          <>
            <button
              type="button"
              className="kv-btn-secondary"
              onClick={() => setGrantModalOpen(false)}
              disabled={minting}
            >
              Cancel
            </button>
            <button
              type="submit"
              form="kv-mint-grant-form"
              className="kv-btn-primary"
              disabled={minting}
            >
              <Key className="h-4 w-4" />
              {minting ? 'Minting Token…' : 'Mint Scoped Token'}
            </button>
          </>
        }
      >
        <form id="kv-mint-grant-form" onSubmit={handleMintGrant} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="kv-label">Agent Identity</label>
              <select
                required
                value={grantAgentId}
                onChange={(e) => setGrantAgentId(e.target.value)}
                className="kv-input"
              >
                <option value="">Select agent…</option>
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({a.kind})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="kv-label">Reverse Proxy Route (Recommended)</label>
              <select
                value={grantRouteId}
                onChange={(e) => {
                  setGrantRouteId(e.target.value);
                  const r = routes.find((x) => x.id === e.target.value);
                  if (r) setGrantSecretId(r.secretId);
                }}
                className="kv-input"
              >
                <option value="">None (Explicit /v1/proxy gateway only)</option>
                {routes.map((r) => (
                  <option key={r.id} value={r.id}>
                    /r/{r.slug} ({r.environment})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label className="kv-label">Authorized Vault Secret</label>
            <select
              required
              value={grantSecretId}
              onChange={(e) => setGrantSecretId(e.target.value)}
              className="kv-input"
            >
              <option value="">Select secret…</option>
              {secrets.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.environment}) — {s.maskedPreview}
                </option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="kv-label">Method Override (Optional)</label>
              <input
                type="text"
                className="kv-input font-mono text-xs"
                placeholder="GET, POST (blank = inherit route)"
                value={grantMethodsText}
                onChange={(e) => setGrantMethodsText(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Path Globs Override (Optional)</label>
              <input
                type="text"
                className="kv-input font-mono text-xs"
                placeholder="/v1/chat/completions, /v1/models"
                value={grantGlobsText}
                onChange={(e) => setGrantGlobsText(e.target.value)}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="kv-label">RPM Override</label>
              <input
                type="number"
                min={1}
                className="kv-input font-mono text-xs"
                placeholder="Inherit agent"
                value={grantRpm}
                onChange={(e) => setGrantRpm(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Max Uses (Burn After N)</label>
              <input
                type="number"
                min={1}
                className="kv-input font-mono text-xs"
                placeholder="Unlimited"
                value={grantMaxUses}
                onChange={(e) => setGrantMaxUses(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Expires At (Optional)</label>
              <input
                type="datetime-local"
                className="kv-input font-mono text-xs"
                value={grantExpiresAt}
                onChange={(e) => setGrantExpiresAt(e.target.value)}
              />
            </div>
          </div>

          <div
            className="rounded-xl p-3.5 border flex flex-wrap gap-4"
            style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-border)' }}
          >
            <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
              <input
                type="checkbox"
                checked={grantRequireApproval}
                onChange={(e) => setGrantRequireApproval(e.target.checked)}
                className="accent-amber-500"
              />
              <span style={{ color: 'var(--kv-amber)' }}>
                Require HITL approval on every request using this grant
              </span>
            </label>

            <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
              <input
                type="checkbox"
                checked={grantIsHoney}
                onChange={(e) => setGrantIsHoney(e.target.checked)}
                className="accent-red-500"
              />
              <span className="inline-flex items-center gap-1" style={{ color: 'var(--kv-crimson)' }}>
                <Sparkles className="h-3.5 w-3.5" />
                Issue as Honey Token (<code className="font-mono">kvp_honey_...</code>)
              </span>
            </label>
          </div>
        </form>
      </Modal>

      {/* Shown-Once Token & Integration Snippets Modal */}
      <Modal
        open={Boolean(mintedResult)}
        onClose={() => setMintedResult(null)}
        title="Proxy Token Issued — Copy Now (Shown Once)"
        subtitle="Keyveil stores only the SHA-256 hash of this token. Once closed, it cannot be recovered."
        maxWidthClass="max-w-3xl"
        footer={
          <button
            type="button"
            className="kv-btn-primary"
            onClick={() => setMintedResult(null)}
          >
            I Have Saved This Token
          </button>
        }
      >
        {mintedResult && (
          <div className="space-y-4">
            <div
              className="rounded-xl p-4 border space-y-2.5"
              style={{
                backgroundColor: 'var(--kv-amber-soft)',
                borderColor: 'var(--kv-amber-border)',
              }}
            >
              <div className="flex items-center gap-2 text-xs font-semibold" style={{ color: 'var(--kv-amber)' }}>
                <AlertTriangle className="h-4 w-4 shrink-0" />
                ONE-TIME DATA-PLANE PROXY TOKEN (NEVER GRANTS CONTROL-PLANE ACCESS)
              </div>
              <div
                className="rounded-lg px-3 py-2.5 flex items-center justify-between gap-2 border"
                style={{
                  backgroundColor: 'var(--kv-code-bg)',
                  borderColor: 'var(--kv-border-strong)',
                }}
              >
                <code className="font-mono text-xs sm:text-sm break-all text-emerald-400">
                  {mintedResult.token}
                </code>
                <CopyButton
                  text={mintedResult.token}
                  label="Copy Token"
                  toastMessage="Copied kvp_... proxy token"
                  size="sm"
                  className="shrink-0"
                />
              </div>
            </div>

            {/* Snippets Tabs */}
            <div>
              <div className="flex items-center gap-1.5 flex-wrap mb-3">
                {(
                  [
                    { id: 'env', label: 'Drop-in .env' },
                    { id: 'curl', label: 'cURL' },
                    { id: 'typescript', label: 'TypeScript / OpenAI SDK' },
                    { id: 'python', label: 'Python' },
                    { id: 'mcp', label: 'MCP Config' },
                  ] as Array<{ id: SnippetTab; label: string }>
                ).map((tab) => {
                  const active = snippetTab === tab.id;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setSnippetTab(tab.id)}
                      className="px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors"
                      style={{
                        backgroundColor: active ? 'var(--kv-emerald-soft)' : 'var(--kv-inset)',
                        borderColor: active ? 'var(--kv-emerald)' : 'var(--kv-border)',
                        color: active ? 'var(--kv-emerald)' : 'var(--kv-text-secondary)',
                      }}
                    >
                      {tab.label}
                    </button>
                  );
                })}
              </div>

              <CodeBlock
                code={activeSnippetCode}
                label={
                  snippetTab === 'env'
                    ? '.env'
                    : snippetTab === 'curl'
                      ? 'bash / curl'
                      : snippetTab === 'typescript'
                        ? 'typescript'
                        : snippetTab === 'python'
                          ? 'python'
                          : 'mcp.json (Claude Code / Cursor)'
                }
                maxHeightClass="max-h-80"
              />
            </div>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteAgentTarget)}
        onClose={() => setDeleteAgentTarget(null)}
        onConfirm={handleDeleteAgent}
        busy={deletingAgent}
        danger
        title={`Delete agent "${deleteAgentTarget?.name ?? ''}"?`}
        description="Deletes this agent identity and immediately invalidates all proxy grants issued to it."
        confirmLabel="Delete Agent"
      />
    </div>
  );
}
