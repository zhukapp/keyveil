import { useCallback, useEffect, useState, type FormEvent } from 'react';
import type {
  AllowedLocations,
  ProxyRoute,
  SecretMetadata,
  UserRole,
} from '@keyveil/shared';
import {
  Edit3,
  GitBranch,
  Globe,
  Plus,
  RefreshCw,
  ShieldAlert,
  Terminal,
  Trash2,
  Wand2,
} from 'lucide-react';
import { api, ApiError, getActiveServerBaseUrl } from '../lib/api';
import { parseCsvList, slugify } from '../lib/format';
import { HealthBadge, MethodBadge, StatusPill } from '../components/Badges';
import { CopyButton } from '../components/CopyButton';
import { EmptyState } from '../components/EmptyState';
import { ConfirmDialog, Modal } from '../components/Modal';
import { useToast } from '../components/Toast';

interface RoutesViewProps {
  projectId: string;
  environment: string;
  userRole: UserRole;
  onDataChanged: () => void;
  liveTick?: number;
}

const ALL_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];

export function RoutesView({
  projectId,
  environment,
  userRole,
  onDataChanged,
  liveTick = 0,
}: RoutesViewProps) {
  const { pushToast } = useToast();
  const canWrite = userRole === 'admin' || userRole === 'secret_writer';
  const isAdmin = userRole === 'admin';

  const [routes, setRoutes] = useState<ProxyRoute[]>([]);
  const [secrets, setSecrets] = useState<SecretMetadata[]>([]);
  const [loading, setLoading] = useState(true);
  const [allEnvs, setAllEnvs] = useState(false);

  // Create/Edit Modal
  const [modalOpen, setModalOpen] = useState(false);
  const [editingRoute, setEditingRoute] = useState<ProxyRoute | null>(null);
  const [curlInput, setCurlInput] = useState('');
  const [parsingCurl, setParsingCurl] = useState(false);

  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const [secretId, setSecretId] = useState('');
  const [upstreamBaseUrl, setUpstreamBaseUrl] = useState('');
  const [allowedHostsText, setAllowedHostsText] = useState('');
  const [allowedMethods, setAllowedMethods] = useState<string[]>(['GET', 'POST']);
  const [allowedPathGlobsText, setAllowedPathGlobsText] = useState('/**');
  const [allowedHeadersText, setAllowedHeadersText] = useState('authorization');
  const [allowedQueryText, setAllowedQueryText] = useState('');
  const [allowedBodyFieldsText, setAllowedBodyFieldsText] = useState('');
  const [allowBody, setAllowBody] = useState(false);
  const [stripHeadersText, setStripHeadersText] = useState('');
  const [injectHeadersText, setInjectHeadersText] = useState('');
  const [allowPrivateUpstream, setAllowPrivateUpstream] = useState(false);
  const [requireApproval, setRequireApproval] = useState(false);
  const [approvalMethods, setApprovalMethods] = useState<string[]>(['DELETE', 'POST']);
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);

  // Delete Confirm
  const [deleteTarget, setDeleteTarget] = useState<ProxyRoute | null>(null);
  const [deleting, setDeleting] = useState(false);

  const loadData = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!projectId) return;
      if (!opts?.silent) setLoading(true);
      try {
        const [routeList, secretList] = await Promise.all([
          api.routes.list({ projectId, environment: allEnvs ? undefined : environment }),
          api.secrets.list({ projectId, environment: allEnvs ? undefined : environment }),
        ]);
        setRoutes(routeList);
        setSecrets(secretList);
      } catch (err) {
        if (!opts?.silent) {
          pushToast(err instanceof ApiError ? err.message : 'Failed to load proxy routes', 'error');
        }
      } finally {
        if (!opts?.silent) setLoading(false);
      }
    },
    [projectId, environment, allEnvs, pushToast],
  );

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (liveTick === 0) return;
    void loadData({ silent: true });
  }, [liveTick, loadData]);

  const openCreateModal = () => {
    const firstSecret = secrets[0];
    setEditingRoute(null);
    setCurlInput('');
    setName(firstSecret ? `${firstSecret.name} Proxy` : '');
    setSlug(firstSecret ? slugify(firstSecret.alias || firstSecret.name) : '');
    setSecretId(firstSecret?.id ?? '');
    setUpstreamBaseUrl(
      firstSecret?.allowedHosts[0] ? `https://${firstSecret.allowedHosts[0].replace(/^\*\./, '')}` : 'https://api.example.com',
    );
    setAllowedHostsText(firstSecret?.allowedHosts.join(', ') ?? '');
    setAllowedMethods(['GET', 'POST']);
    setAllowedPathGlobsText('/**');
    setAllowedHeadersText((firstSecret?.allowedLocations.headers ?? ['authorization']).join(', '));
    setAllowedQueryText((firstSecret?.allowedLocations.queryParams ?? []).join(', '));
    setAllowedBodyFieldsText((firstSecret?.allowedLocations.bodyFields ?? []).join(', '));
    setAllowBody(Boolean(firstSecret?.allowedLocations.allowBody));
    setStripHeadersText('');
    setInjectHeadersText('');
    setAllowPrivateUpstream(false);
    setRequireApproval(false);
    setApprovalMethods(['DELETE']);
    setEnabled(true);
    setModalOpen(true);
  };

  const openEditModal = (route: ProxyRoute) => {
    setEditingRoute(route);
    setCurlInput('');
    setName(route.name);
    setSlug(route.slug);
    setSecretId(route.secretId);
    setUpstreamBaseUrl(route.upstreamBaseUrl);
    setAllowedHostsText(route.allowedHosts.join(', '));
    setAllowedMethods(route.allowedMethods.includes('*') ? ALL_METHODS : route.allowedMethods);
    setAllowedPathGlobsText(route.allowedPathGlobs.join('\n'));
    setAllowedHeadersText((route.allowedLocations.headers ?? []).join(', '));
    setAllowedQueryText((route.allowedLocations.queryParams ?? []).join(', '));
    setAllowedBodyFieldsText((route.allowedLocations.bodyFields ?? []).join(', '));
    setAllowBody(Boolean(route.allowedLocations.allowBody));
    setStripHeadersText(route.stripRequestHeaders.join(', '));
    setInjectHeadersText(
      Object.entries(route.injectHeaders ?? {})
        .map(([k, v]) => `${k}: ${v}`)
        .join('\n'),
    );
    setAllowPrivateUpstream(route.allowPrivateUpstream);
    setRequireApproval(route.requireApproval);
    setApprovalMethods(route.approvalMethods.length ? route.approvalMethods : ['DELETE']);
    setEnabled(route.enabled);
    setModalOpen(true);
  };

  const handleParseCurl = async () => {
    if (!curlInput.trim()) return;
    setParsingCurl(true);
    try {
      const parsed = await api.routes.parseCurl(curlInput);
      setUpstreamBaseUrl(parsed.origin);
      setAllowedHostsText(parsed.host);
      setAllowedMethods([parsed.method.toUpperCase()]);
      setAllowedPathGlobsText(parsed.suggestedPathGlob || parsed.path || '/**');
      if (parsed.headerName) {
        setAllowedHeadersText(parsed.headerName.toLowerCase());
      }
      if (!editingRoute && !name.trim()) {
        const providerLabel = parsed.detectedProvider !== 'custom' ? parsed.detectedProvider : parsed.host;
        setName(`${providerLabel} route`);
        setSlug(slugify(providerLabel));
      }
      pushToast(
        `Parsed cURL: ${parsed.method} ${parsed.host}${parsed.suggestedPathGlob}`,
        'success',
      );
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to parse cURL command', 'error');
    } finally {
      setParsingCurl(false);
    }
  };

  const parseInjectHeaders = (text: string): Record<string, string> => {
    const out: Record<string, string> = {};
    for (const line of text.split(/\r?\n/)) {
      const idx = line.indexOf(':');
      if (idx > 0) {
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1).trim();
        if (k && v) out[k] = v;
      }
    }
    return out;
  };

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    if (!editingRoute && !secretId) {
      pushToast('Select a bound vault secret first', 'warning');
      return;
    }

    const allowedLocations: AllowedLocations = {
      headers: parseCsvList(allowedHeadersText).map((h) => h.toLowerCase()),
      queryParams: parseCsvList(allowedQueryText),
      bodyFields: parseCsvList(allowedBodyFieldsText),
      allowBody,
    };

    const hosts = parseCsvList(allowedHostsText);
    const globs = parseCsvList(allowedPathGlobsText);
    const stripRequestHeaders = parseCsvList(stripHeadersText);
    const injectHeaders = parseInjectHeaders(injectHeadersText);

    setSaving(true);
    try {
      if (editingRoute) {
        await api.routes.update(editingRoute.id, {
          name: name.trim(),
          upstreamBaseUrl: upstreamBaseUrl.trim(),
          allowedHosts: hosts,
          allowedMethods,
          allowedPathGlobs: globs.length ? globs : ['/**'],
          allowedLocations,
          stripRequestHeaders,
          injectHeaders,
          allowPrivateUpstream: isAdmin ? allowPrivateUpstream : undefined,
          requireApproval,
          approvalMethods: requireApproval ? approvalMethods : [],
          enabled,
        });
        pushToast(`Updated route "/r/${editingRoute.slug}"`, 'success');
      } else {
        const created = await api.routes.create({
          projectId,
          environment,
          slug: slugify(slug || name),
          name: name.trim(),
          secretId,
          upstreamBaseUrl: upstreamBaseUrl.trim(),
          allowedHosts: hosts.length ? hosts : undefined,
          allowedMethods,
          allowedPathGlobs: globs.length ? globs : ['/**'],
          allowedLocations,
          stripRequestHeaders,
          injectHeaders,
          allowPrivateUpstream: isAdmin ? allowPrivateUpstream : false,
          requireApproval,
          approvalMethods: requireApproval ? approvalMethods : [],
          enabled,
        });
        pushToast(`Created reverse proxy route "/r/${created.slug}"`, 'success');
      }
      setModalOpen(false);
      await loadData();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to save route', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async (route: ProxyRoute) => {
    try {
      await api.routes.update(route.id, { enabled: !route.enabled });
      pushToast(`Route /r/${route.slug} ${route.enabled ? 'disabled' : 'enabled'}`, 'info');
      await loadData();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to toggle route', 'error');
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.routes.remove(deleteTarget.id);
      pushToast(`Deleted route /r/${deleteTarget.slug}`, 'success');
      setDeleteTarget(null);
      await loadData();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to delete route', 'error');
    } finally {
      setDeleting(false);
    }
  };

  const toggleMethod = (list: string[], setter: (v: string[]) => void, method: string) => {
    if (list.includes(method)) {
      if (list.length > 1) setter(list.filter((m) => m !== method));
    } else {
      setter([...list, method]);
    }
  };

  const origin = getActiveServerBaseUrl();

  return (
    <div className="space-y-5 kv-animate-in">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div
            className="text-[11px] font-mono uppercase tracking-[0.14em]"
            style={{ color: 'var(--kv-cyan)' }}
          >
            Drop-In Reverse Proxy &amp; Policy Enforcement
          </div>
          <h1 className="text-2xl font-bold tracking-tight mt-0.5" style={{ color: 'var(--kv-text)' }}>
            Routes &amp; Policies
          </h1>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <label
            className="inline-flex items-center gap-1.5 text-xs px-2.5 py-2 rounded-lg border select-none cursor-pointer"
            style={{
              backgroundColor: 'var(--kv-surface)',
              borderColor: 'var(--kv-border-strong)',
              color: 'var(--kv-text-secondary)',
            }}
          >
            <input
              type="checkbox"
              checked={allEnvs}
              onChange={(e) => setAllEnvs(e.target.checked)}
              className="accent-emerald-500"
            />
            All envs
          </label>
          {canWrite && (
            <button type="button" onClick={openCreateModal} className="kv-btn-primary">
              <Plus className="h-4 w-4" /> Create Route
            </button>
          )}
          <button
            type="button"
            onClick={() => void loadData()}
            disabled={loading}
            className="kv-btn-secondary"
            title="Refresh routes"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {loading && routes.length === 0 ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {[1, 2, 3].map((i) => (
            <div key={i} className="kv-card h-48 animate-pulse" />
          ))}
        </div>
      ) : routes.length === 0 ? (
        <EmptyState
          icon={GitBranch}
          title="No proxy routes configured yet"
          description="Create a drop-in reverse proxy route (/r/<slug>) bound to a vault secret, or paste any cURL command to auto-generate host, method, and path glob rules."
          action={
            canWrite ? (
              <button type="button" onClick={openCreateModal} className="kv-btn-primary">
                <Plus className="h-4 w-4" /> Create First Route
              </button>
            ) : undefined
          }
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          {routes.map((route) => {
            const proxyUrl = `${origin}/r/${route.slug}`;
            return (
              <div
                key={route.id}
                className="kv-card p-5 flex flex-col justify-between gap-4 transition-all"
                style={{
                  opacity: route.enabled ? 1 : 0.72,
                  borderColor: route.enabled ? 'var(--kv-border)' : 'var(--kv-border-strong)',
                }}
              >
                <div className="space-y-3">
                  {/* Top Row */}
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <h3 className="text-base font-semibold truncate" style={{ color: 'var(--kv-text)' }}>
                          {route.name}
                        </h3>
                        <StatusPill label={route.environment} tone="neutral" mono />
                        {route.requireApproval && (
                          <StatusPill
                            label={
                              route.approvalMethods.length
                                ? `HITL: ${route.approvalMethods.join(',')}`
                                : 'HITL REQUIRED'
                            }
                            tone="amber"
                            mono
                          />
                        )}
                        {route.allowPrivateUpstream && (
                          <StatusPill label="PRIVATE NET" tone="crimson" mono />
                        )}
                      </div>
                      <div className="mt-1.5 flex items-center gap-2 flex-wrap text-xs">
                        <span style={{ color: 'var(--kv-text-muted)' }}>Secret:</span>
                        <span className="font-medium" style={{ color: 'var(--kv-text)' }}>
                          {route.secretName ?? route.secretAlias ?? route.secretId.slice(0, 8)}
                        </span>
                        <HealthBadge status={route.secretHealth} />
                      </div>
                    </div>

                    {/* Enable Toggle */}
                    <div className="flex items-center gap-1.5 shrink-0">
                      {canWrite && (
                        <button
                          type="button"
                          onClick={() => void handleToggleEnabled(route)}
                          className="px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold border transition-colors"
                          style={{
                            backgroundColor: route.enabled
                              ? 'var(--kv-emerald-soft)'
                              : 'var(--kv-surface-raised)',
                            borderColor: route.enabled
                              ? 'var(--kv-emerald-border)'
                              : 'var(--kv-border-strong)',
                            color: route.enabled
                              ? 'var(--kv-emerald)'
                              : 'var(--kv-text-muted)',
                          }}
                        >
                          {route.enabled ? 'ENABLED' : 'PAUSED'}
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Copyable Reverse Proxy URL */}
                  <div
                    className="rounded-xl px-3 py-2.5 border flex items-center justify-between gap-2"
                    style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-border)' }}
                  >
                    <div className="min-w-0">
                      <div className="text-[10px] font-mono uppercase" style={{ color: 'var(--kv-text-muted)' }}>
                        Reverse Proxy Endpoint → {route.upstreamBaseUrl}
                      </div>
                      <div className="font-mono text-xs font-medium truncate mt-0.5" style={{ color: 'var(--kv-cyan)' }}>
                        {proxyUrl}
                      </div>
                    </div>
                    <CopyButton text={proxyUrl} label="Copy URL" toastMessage="Copied reverse proxy URL" />
                  </div>

                  {/* Policy Pills */}
                  <div className="space-y-2 text-xs">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="text-[10px] font-mono uppercase w-16 shrink-0" style={{ color: 'var(--kv-text-muted)' }}>
                        Methods
                      </span>
                      {route.allowedMethods.map((m) => (
                        <MethodBadge key={m} method={m} />
                      ))}
                    </div>

                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="text-[10px] font-mono uppercase w-16 shrink-0" style={{ color: 'var(--kv-text-muted)' }}>
                        Hosts
                      </span>
                      {route.allowedHosts.map((h) => (
                        <span
                          key={h}
                          className="inline-flex items-center gap-1 font-mono text-[11px] px-2 py-0.5 rounded"
                          style={{
                            backgroundColor: 'var(--kv-surface-raised)',
                            color: 'var(--kv-text-secondary)',
                          }}
                        >
                          <Globe className="h-3 w-3" style={{ color: 'var(--kv-emerald)' }} />
                          {h}
                        </span>
                      ))}
                    </div>

                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="text-[10px] font-mono uppercase w-16 shrink-0" style={{ color: 'var(--kv-text-muted)' }}>
                        Paths
                      </span>
                      {route.allowedPathGlobs.map((g) => (
                        <code
                          key={g}
                          className="font-mono text-[11px] px-2 py-0.5 rounded"
                          style={{
                            backgroundColor: 'var(--kv-inset)',
                            color: 'var(--kv-text)',
                          }}
                        >
                          {g}
                        </code>
                      ))}
                    </div>

                    {(route.allowedLocations.headers?.length ||
                      route.allowedLocations.queryParams?.length ||
                      route.allowedLocations.bodyFields?.length ||
                      route.allowedLocations.allowBody) && (
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className="text-[10px] font-mono uppercase w-16 shrink-0" style={{ color: 'var(--kv-text-muted)' }}>
                          Locations
                        </span>
                        {(route.allowedLocations.headers ?? []).map((h) => (
                          <StatusPill key={`hdr-${h}`} label={`hdr:${h}`} tone="cyan" mono />
                        ))}
                        {(route.allowedLocations.queryParams ?? []).map((q) => (
                          <StatusPill key={`qry-${q}`} label={`qry:${q}`} tone="amber" mono />
                        ))}
                        {(route.allowedLocations.bodyFields ?? []).map((b) => (
                          <StatusPill key={`body-${b}`} label={`body:${b}`} tone="amber" mono />
                        ))}
                        {route.allowedLocations.allowBody && (
                          <StatusPill label="body:allowed" tone="amber" mono />
                        )}
                      </div>
                    )}
                  </div>
                </div>

                {/* Actions Footer */}
                {canWrite && (
                  <div
                    className="pt-3 border-t flex items-center justify-end gap-2"
                    style={{ borderColor: 'var(--kv-border)' }}
                  >
                    <button
                      type="button"
                      onClick={() => openEditModal(route)}
                      className="kv-btn-secondary py-1.5 px-3 text-xs"
                    >
                      <Edit3 className="h-3.5 w-3.5" /> Edit Policy
                    </button>
                    {isAdmin && (
                      <button
                        type="button"
                        onClick={() => setDeleteTarget(route)}
                        className="kv-btn-danger py-1.5 px-3 text-xs"
                      >
                        <Trash2 className="h-3.5 w-3.5" /> Delete
                      </button>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Create / Edit Route Modal */}
      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editingRoute ? `Edit Route: /r/${editingRoute.slug}` : 'Create Proxy Route & Policy'}
        subtitle="Bind a vault secret to strict upstream hosts, HTTP methods, path globs, and optional HITL approvals."
        maxWidthClass="max-w-3xl"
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
              form="kv-route-form"
              className="kv-btn-primary"
              disabled={saving}
            >
              {saving ? 'Saving…' : editingRoute ? 'Update Route Policy' : 'Create Route'}
            </button>
          </>
        }
      >
        <form id="kv-route-form" onSubmit={handleSave} className="space-y-4">
          {/* Paste cURL Auto-Importer */}
          <div
            className="rounded-xl p-3.5 border space-y-2"
            style={{
              backgroundColor: 'var(--kv-cyan-soft)',
              borderColor: 'var(--kv-cyan-border)',
            }}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold" style={{ color: 'var(--kv-cyan)' }}>
                <Terminal className="h-4 w-4" />
                Paste <code className="font-mono">cURL</code> Auto-Importer
              </div>
              <span className="text-[11px] font-mono" style={{ color: 'var(--kv-text-secondary)' }}>
                Auto-populates method, host, path glob &amp; upstream URL
              </span>
            </div>
            <div className="flex gap-2">
              <input
                type="text"
                className="kv-input font-mono text-xs flex-1"
                placeholder={`curl -X POST https://api.stripe.com/v1/charges -H "Authorization: Bearer sk_..."`}
                value={curlInput}
                onChange={(e) => setCurlInput(e.target.value)}
              />
              <button
                type="button"
                disabled={parsingCurl || !curlInput.trim()}
                onClick={handleParseCurl}
                className="kv-btn-primary py-1.5 text-xs shrink-0"
              >
                <Wand2 className="h-3.5 w-3.5" />
                {parsingCurl ? 'Parsing…' : 'Auto-Fill'}
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="kv-label">Route Name</label>
              <input
                type="text"
                required
                className="kv-input"
                placeholder="OpenAI Chat Proxy"
                value={name}
                onChange={(e) => {
                  setName(e.target.value);
                  if (!editingRoute && !slug) setSlug(slugify(e.target.value));
                }}
              />
            </div>
            <div>
              <label className="kv-label">
                Route Slug (<code className="font-mono lowercase">/r/&lt;slug&gt;</code>)
              </label>
              <input
                type="text"
                required
                disabled={Boolean(editingRoute)}
                className="kv-input font-mono disabled:opacity-60"
                placeholder="openai"
                value={slug}
                onChange={(e) => setSlug(slugify(e.target.value))}
              />
            </div>
            <div>
              <label className="kv-label">Bound Vault Secret</label>
              <select
                required
                disabled={Boolean(editingRoute)}
                value={secretId}
                onChange={(e) => {
                  setSecretId(e.target.value);
                  const sec = secrets.find((s) => s.id === e.target.value);
                  if (sec && !allowedHostsText) {
                    setAllowedHostsText(sec.allowedHosts.join(', '));
                  }
                }}
                className="kv-input disabled:opacity-60"
              >
                <option value="">Select secret…</option>
                {secrets.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} ({s.maskedPreview})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="kv-label">Upstream Base URL</label>
              <input
                type="url"
                required
                className="kv-input font-mono"
                placeholder="https://api.openai.com"
                value={upstreamBaseUrl}
                onChange={(e) => setUpstreamBaseUrl(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Allowed Hosts (Comma-separated)</label>
              <input
                type="text"
                className="kv-input font-mono"
                placeholder="api.openai.com"
                value={allowedHostsText}
                onChange={(e) => setAllowedHostsText(e.target.value)}
              />
            </div>
          </div>

          {/* Methods */}
          <div>
            <label className="kv-label">Allowed HTTP Methods</label>
            <div className="flex flex-wrap gap-1.5">
              {ALL_METHODS.map((m) => {
                const active = allowedMethods.includes(m);
                return (
                  <button
                    key={m}
                    type="button"
                    onClick={() => toggleMethod(allowedMethods, setAllowedMethods, m)}
                    className="px-2.5 py-1 rounded-lg text-xs font-mono font-semibold border transition-colors"
                    style={{
                      backgroundColor: active ? 'var(--kv-emerald-soft)' : 'var(--kv-inset)',
                      borderColor: active ? 'var(--kv-emerald)' : 'var(--kv-border)',
                      color: active ? 'var(--kv-emerald)' : 'var(--kv-text-muted)',
                    }}
                  >
                    {m}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="kv-label">Allowed Path Globs (One per line)</label>
              <textarea
                rows={3}
                className="kv-input font-mono text-xs"
                placeholder={'/v1/chat/completions\n/v1/embeddings\n/v1/models/*'}
                value={allowedPathGlobsText}
                onChange={(e) => setAllowedPathGlobsText(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">
                Inject Static Headers (<code className="font-mono normal-case">Key: Value</code> per line)
              </label>
              <textarea
                rows={3}
                className="kv-input font-mono text-xs"
                placeholder={'anthropic-version: 2023-06-01\nX-GitHub-Api-Version: 2022-11-28'}
                value={injectHeadersText}
                onChange={(e) => setInjectHeadersText(e.target.value)}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            <div>
              <label className="kv-label">Allowed Headers Pinning</label>
              <input
                type="text"
                className="kv-input font-mono text-xs"
                placeholder="authorization, x-api-key"
                value={allowedHeadersText}
                onChange={(e) => setAllowedHeadersText(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Allowed Query Params</label>
              <input
                type="text"
                className="kv-input font-mono text-xs"
                placeholder="api_key"
                value={allowedQueryText}
                onChange={(e) => setAllowedQueryText(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Allowed Body Fields</label>
              <input
                type="text"
                className="kv-input font-mono text-xs"
                placeholder="client_secret, api_key"
                value={allowedBodyFieldsText}
                onChange={(e) => setAllowedBodyFieldsText(e.target.value)}
              />
            </div>
            <div>
              <label className="kv-label">Strip Request Headers</label>
              <input
                type="text"
                className="kv-input font-mono text-xs"
                placeholder="x-forwarded-for, cookie"
                value={stripHeadersText}
                onChange={(e) => setStripHeadersText(e.target.value)}
              />
            </div>
          </div>

          {/* HITL Approval & Security Options */}
          <div
            className="rounded-xl p-3.5 border space-y-3"
            style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-border)' }}
          >
            <div className="flex flex-wrap items-center gap-4">
              <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={requireApproval}
                  onChange={(e) => setRequireApproval(e.target.checked)}
                  className="accent-amber-500"
                />
                <span style={{ color: 'var(--kv-amber)' }}>
                  Require Human-in-the-Loop (HITL) Approval
                </span>
              </label>

              <label className="inline-flex items-center gap-2 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={allowBody}
                  onChange={(e) => setAllowBody(e.target.checked)}
                  className="accent-emerald-500"
                />
                <span style={{ color: 'var(--kv-text-secondary)' }}>Allow body injection</span>
              </label>

              {isAdmin && (
                <label className="inline-flex items-center gap-2 text-xs cursor-pointer">
                  <input
                    type="checkbox"
                    checked={allowPrivateUpstream}
                    onChange={(e) => setAllowPrivateUpstream(e.target.checked)}
                    className="accent-red-500"
                  />
                  <span className="inline-flex items-center gap-1" style={{ color: 'var(--kv-crimson)' }}>
                    <ShieldAlert className="h-3.5 w-3.5" />
                    Allow Private/Loopback Upstream (Admin SSRF Override)
                  </span>
                </label>
              )}
            </div>

            {requireApproval && (
              <div>
                <div className="text-[11px] font-mono mb-1.5" style={{ color: 'var(--kv-text-muted)' }}>
                  Require approval only on selected methods (leave all selected for every call):
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {ALL_METHODS.map((m) => {
                    const active = approvalMethods.includes(m);
                    return (
                      <button
                        key={m}
                        type="button"
                        onClick={() => toggleMethod(approvalMethods, setApprovalMethods, m)}
                        className="px-2 py-0.5 rounded text-[11px] font-mono border"
                        style={{
                          backgroundColor: active ? 'var(--kv-amber-soft)' : 'var(--kv-surface)',
                          borderColor: active ? 'var(--kv-amber)' : 'var(--kv-border)',
                          color: active ? 'var(--kv-amber)' : 'var(--kv-text-muted)',
                        }}
                      >
                        {m}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={handleDelete}
        busy={deleting}
        danger
        title={`Delete route "/r/${deleteTarget?.slug ?? ''}"?`}
        description="Agents routing through this slug will immediately receive 404 errors. The underlying vault secret remains intact."
        confirmLabel="Delete Route"
      />
    </div>
  );
}
