import { Fragment, useCallback, useEffect, useState, type FormEvent } from 'react';
import type {
  AuditChainVerification,
  AuditDecision,
  AuditLogEntry,
  LiveEvent,
  UserRole,
  WebhookConfig,
  WebhookEventType,
} from '@keyveil/shared';
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  Plus,
  RefreshCw,
  ScrollText,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import {
  downloadTextFile,
  formatRelativeTime,
  formatTimestamp,
  shortHash,
} from '../lib/format';
import { DecisionBadge, MethodBadge, StatusPill } from '../components/Badges';
import { CopyButton } from '../components/CopyButton';
import { EmptyState } from '../components/EmptyState';
import { ConfirmDialog, Modal } from '../components/Modal';
import { useToast } from '../components/Toast';

interface AuditWebhooksViewProps {
  userRole: UserRole;
  liveTick?: number;
  latestLiveEvent?: LiveEvent | null;
  recentFlashIds?: Set<string>;
}

const ALL_WEBHOOK_EVENTS: Array<{ id: WebhookEventType; label: string }> = [
  { id: 'secret.degraded', label: 'secret.degraded (401/403)' },
  { id: 'secret.expired', label: 'secret.expired' },
  { id: 'secret.rotated', label: 'secret.rotated' },
  { id: 'approval.requested', label: 'approval.requested (HITL)' },
  { id: 'approval.decided', label: 'approval.decided' },
  { id: 'security.honey_token', label: 'security.honey_token' },
  { id: 'security.redaction', label: 'security.redaction' },
  { id: 'security.ssrf_blocked', label: 'security.ssrf_blocked' },
  { id: 'security.exfil_blocked', label: 'security.exfil_blocked' },
  { id: 'system.kill_switch', label: 'system.kill_switch' },
];

export function AuditWebhooksView({
  userRole,
  liveTick = 0,
  latestLiveEvent = null,
  recentFlashIds,
}: AuditWebhooksViewProps) {
  const { pushToast } = useToast();
  const isAdmin = userRole === 'admin';
  const canViewWebhooks = userRole === 'admin' || userRole === 'auditor';

  const [tab, setTab] = useState<'audit' | 'webhooks'>('audit');

  // Audit state
  const [entries, setEntries] = useState<AuditLogEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [auditLoading, setAuditLoading] = useState(true);
  const [decisionFilter, setDecisionFilter] = useState<AuditDecision | ''>('');
  const [actorFilter, setActorFilter] = useState<'human' | 'agent' | 'system' | ''>('');
  const [query, setQuery] = useState('');
  const [offset, setOffset] = useState(0);
  const limit = 30;
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [chainResult, setChainResult] = useState<AuditChainVerification | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [exporting, setExporting] = useState<'jsonl' | 'csv' | null>(null);

  // Webhooks state
  const [webhooks, setWebhooks] = useState<WebhookConfig[]>([]);
  const [webhooksLoading, setWebhooksLoading] = useState(false);
  const [whModalOpen, setWhModalOpen] = useState(false);
  const [whName, setWhName] = useState('');
  const [whUrl, setWhUrl] = useState('');
  const [whEvents, setWhEvents] = useState<WebhookEventType[]>([
    'security.honey_token',
    'security.ssrf_blocked',
    'approval.requested',
    'secret.degraded',
  ]);
  const [whSaving, setWhSaving] = useState(false);
  const [createdSigningSecret, setCreatedSigningSecret] = useState<{
    name: string;
    secret: string;
  } | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [deleteWhTarget, setDeleteWhTarget] = useState<WebhookConfig | null>(null);
  const [deletingWh, setDeletingWh] = useState(false);

  const loadAudit = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!opts?.silent) setAuditLoading(true);
      try {
        const res = await api.audit.list({
          limit,
          offset,
          decision: decisionFilter,
          actorType: actorFilter,
          q: query.trim() || undefined,
        });
        setEntries(res.entries);
        setTotal(res.total);
      } catch (err) {
        if (!opts?.silent) {
          pushToast(err instanceof ApiError ? err.message : 'Failed to load audit log', 'error');
        }
      } finally {
        if (!opts?.silent) setAuditLoading(false);
      }
    },
    [offset, decisionFilter, actorFilter, query, pushToast],
  );

  const loadWebhooks = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!canViewWebhooks) return;
      if (!opts?.silent) setWebhooksLoading(true);
      try {
        const list = await api.webhooks.list();
        setWebhooks(list);
      } catch (err) {
        if (!opts?.silent) {
          pushToast(err instanceof ApiError ? err.message : 'Failed to load webhooks', 'error');
        }
      } finally {
        if (!opts?.silent) setWebhooksLoading(false);
      }
    },
    [canViewWebhooks, pushToast],
  );

  useEffect(() => {
    if (tab === 'audit') {
      void loadAudit();
    } else {
      void loadWebhooks();
    }
  }, [tab, loadAudit, loadWebhooks]);

  // Immediate optimistic prepend of brand-new live audit entry on page 1
  useEffect(() => {
    const entry = latestLiveEvent?.auditEntry;
    if (!entry || tab !== 'audit' || offset !== 0) return;
    if (decisionFilter && entry.decision !== decisionFilter) return;
    if (actorFilter && entry.actorType !== actorFilter) return;
    if (query.trim()) {
      const needle = query.trim().toLowerCase();
      const haystack = [
        entry.actorLabel,
        entry.action,
        entry.targetHost ?? '',
        entry.targetPath ?? '',
        entry.reason ?? '',
      ]
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(needle)) return;
    }

    setEntries((prev) => {
      if (prev.some((e) => e.id === entry.id)) return prev;
      return [entry, ...prev].slice(0, limit);
    });
    setTotal((t) => t + 1);
  }, [latestLiveEvent, tab, offset, decisionFilter, actorFilter, query]);

  // Debounced silent server reconciliation on live SSE events
  useEffect(() => {
    if (liveTick === 0) return;
    if (tab === 'audit') {
      void loadAudit({ silent: true });
    } else {
      void loadWebhooks({ silent: true });
    }
  }, [liveTick, tab, loadAudit, loadWebhooks]);

  const handleVerifyChain = async () => {
    setVerifying(true);
    try {
      const res = await api.audit.verify();
      setChainResult(res);
      pushToast(
        res.valid
          ? `SHA-256 chain verified across ${res.checkedEntries} ${res.checkedEntries === 1 ? 'entry' : 'entries'}`
          : `Hash mismatch detected at seq #${res.brokenAtSeq}`,
        res.valid ? 'success' : 'error',
      );
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Chain verification failed', 'error');
    } finally {
      setVerifying(false);
    }
  };

  const handleExport = async (format: 'jsonl' | 'csv') => {
    setExporting(format);
    try {
      const text = await api.audit.exportText(format);
      const stamp = new Date().toISOString().slice(0, 10);
      downloadTextFile(
        `keyveil-audit-${stamp}.${format}`,
        text,
        format === 'csv' ? 'text/csv;charset=utf-8' : 'application/x-ndjson;charset=utf-8',
      );
      pushToast(`Downloaded audit export (${format.toUpperCase()})`, 'success');
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Export failed', 'error');
    } finally {
      setExporting(null);
    }
  };

  const handleCreateWebhook = async (e: FormEvent) => {
    e.preventDefault();
    if (whEvents.length === 0) {
      pushToast('Select at least one webhook event type', 'warning');
      return;
    }
    setWhSaving(true);
    try {
      const res = await api.webhooks.create({
        name: whName.trim(),
        url: whUrl.trim(),
        events: whEvents,
        enabled: true,
      });
      setWhModalOpen(false);
      setWhName('');
      setWhUrl('');
      setCreatedSigningSecret({ name: res.webhook.name, secret: res.signingSecret });
      pushToast('Webhook endpoint created — save its HMAC signing secret', 'success');
      await loadWebhooks();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Failed to create webhook', 'error');
    } finally {
      setWhSaving(false);
    }
  };

  const handleToggleWebhook = async (wh: WebhookConfig) => {
    try {
      await api.webhooks.update(wh.id, { enabled: !wh.enabled });
      pushToast(`Webhook "${wh.name}" ${wh.enabled ? 'paused' : 'enabled'}`, 'info');
      await loadWebhooks();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Toggle failed', 'error');
    }
  };

  const handleTestWebhook = async (wh: WebhookConfig) => {
    setTestingId(wh.id);
    try {
      const res = await api.webhooks.test(wh.id);
      if (res.ok) {
        pushToast(`Webhook "${wh.name}" test succeeded (HTTP ${res.statusCode})`, 'success');
      } else {
        pushToast(
          `Webhook test failed${res.statusCode ? ` (HTTP ${res.statusCode})` : ''}: ${res.error ?? 'Unknown error'}`,
          'error',
        );
      }
      await loadWebhooks();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Webhook test failed', 'error');
    } finally {
      setTestingId(null);
    }
  };

  const handleDeleteWebhook = async () => {
    if (!deleteWhTarget) return;
    setDeletingWh(true);
    try {
      await api.webhooks.remove(deleteWhTarget.id);
      pushToast(`Deleted webhook "${deleteWhTarget.name}"`, 'success');
      setDeleteWhTarget(null);
      await loadWebhooks();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Delete failed', 'error');
    } finally {
      setDeletingWh(false);
    }
  };

  const toggleWhEvent = (ev: WebhookEventType) => {
    setWhEvents((prev) => (prev.includes(ev) ? prev.filter((x) => x !== ev) : [...prev, ev]));
  };

  return (
    <div className="space-y-5 kv-animate-in">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div
            className="text-[11px] font-mono uppercase tracking-[0.14em]"
            style={{ color: 'var(--kv-emerald)' }}
          >
            Tamper-Evident Telemetry &amp; HMAC Event Delivery
          </div>
          <h1 className="text-2xl font-bold tracking-tight mt-0.5" style={{ color: 'var(--kv-text)' }}>
            Audit Log &amp; Webhooks
          </h1>
        </div>

        {/* Sub-nav Tabs */}
        <div
          className="inline-flex rounded-xl p-1 border self-start sm:self-auto"
          style={{ backgroundColor: 'var(--kv-surface)', borderColor: 'var(--kv-border-strong)' }}
        >
          <button
            type="button"
            onClick={() => setTab('audit')}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors"
            style={{
              backgroundColor: tab === 'audit' ? 'var(--kv-emerald-soft)' : 'transparent',
              color: tab === 'audit' ? 'var(--kv-emerald)' : 'var(--kv-text-secondary)',
            }}
          >
            <ScrollText className="h-3.5 w-3.5" /> Audit Chain
          </button>
          {canViewWebhooks && (
            <button
              type="button"
              onClick={() => setTab('webhooks')}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors"
              style={{
                backgroundColor: tab === 'webhooks' ? 'var(--kv-cyan-soft)' : 'transparent',
                color: tab === 'webhooks' ? 'var(--kv-cyan)' : 'var(--kv-text-secondary)',
              }}
            >
              <Bell className="h-3.5 w-3.5" /> Webhooks
            </button>
          )}
        </div>
      </div>

      {tab === 'audit' ? (
        <div className="space-y-4">
          {/* Controls & Verify / Export Strip */}
          <div className="kv-card p-3.5 flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[240px]">
              <div className="relative flex-1 min-w-[180px] max-w-xs">
                <Search
                  className="h-4 w-4 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                  style={{ color: 'var(--kv-text-muted)' }}
                />
                <input
                  type="text"
                  className="kv-input pl-9 text-xs"
                  placeholder="Search host, path, actor, action…"
                  value={query}
                  onChange={(e) => {
                    setQuery(e.target.value);
                    setOffset(0);
                  }}
                />
              </div>

              <select
                aria-label="Filter by decision"
                value={decisionFilter}
                onChange={(e) => {
                  setDecisionFilter(e.target.value as AuditDecision | '');
                  setOffset(0);
                }}
                className="kv-input w-auto text-xs font-mono"
              >
                <option value="">All Decisions</option>
                <option value="allow">ALLOW</option>
                <option value="deny">DENY</option>
                <option value="approval_required">HITL REQ</option>
                <option value="redacted">REDACTED</option>
                <option value="honey_token">HONEY TOKEN</option>
                <option value="error">ERROR</option>
              </select>

              <select
                aria-label="Filter by actor type"
                value={actorFilter}
                onChange={(e) => {
                  setActorFilter(e.target.value as 'human' | 'agent' | 'system' | '');
                  setOffset(0);
                }}
                className="kv-input w-auto text-xs font-mono"
              >
                <option value="">All Actors</option>
                <option value="agent">Agent</option>
                <option value="human">Human</option>
                <option value="system">System</option>
              </select>
            </div>

            <div className="flex items-center gap-2 flex-wrap">
              <button
                type="button"
                onClick={handleVerifyChain}
                disabled={verifying}
                className="kv-btn-primary py-1.5 text-xs"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                {verifying ? 'Verifying…' : 'Verify Hash Chain'}
              </button>
              <button
                type="button"
                disabled={exporting !== null}
                onClick={() => void handleExport('jsonl')}
                className="kv-btn-secondary py-1.5 text-xs"
              >
                <Download className="h-3.5 w-3.5" /> JSONL
              </button>
              <button
                type="button"
                disabled={exporting !== null}
                onClick={() => void handleExport('csv')}
                className="kv-btn-secondary py-1.5 text-xs"
              >
                <Download className="h-3.5 w-3.5" /> CSV
              </button>
              <button
                type="button"
                onClick={() => void loadAudit()}
                disabled={auditLoading}
                className="kv-btn-secondary py-1.5 text-xs"
                title="Refresh"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${auditLoading ? 'animate-spin' : ''}`} />
              </button>
            </div>
          </div>

          {/* Hash Chain Verification Banner */}
          {chainResult && (
            <div
              className="rounded-xl px-4 py-3 border flex items-center justify-between gap-3 flex-wrap text-xs"
              style={{
                backgroundColor: chainResult.valid
                  ? 'var(--kv-emerald-soft)'
                  : 'var(--kv-crimson-soft)',
                borderColor: chainResult.valid
                  ? 'var(--kv-emerald-border)'
                  : 'var(--kv-crimson-border)',
              }}
            >
              <div className="flex items-center gap-2">
                {chainResult.valid ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0" style={{ color: 'var(--kv-emerald)' }} />
                ) : (
                  <ShieldAlert className="h-4 w-4 shrink-0" style={{ color: 'var(--kv-crimson)' }} />
                )}
                <span
                  className="font-semibold"
                  style={{
                    color: chainResult.valid ? 'var(--kv-emerald)' : 'var(--kv-crimson)',
                  }}
                >
                  {chainResult.valid
                    ? `Cryptographic SHA-256 Audit Chain INTACT across ${chainResult.checkedEntries} ${chainResult.checkedEntries === 1 ? 'entry' : 'entries'}.`
                    : `TAMPER DETECTED: Hash chain broken at sequence #${chainResult.brokenAtSeq}!`}
                </span>
              </div>
              <span className="font-mono text-[11px]" style={{ color: 'var(--kv-text-secondary)' }}>
                Latest Hash: {shortHash(chainResult.latestHash, 18)}
              </span>
            </div>
          )}

          {/* Audit Table */}
          <div className="kv-card overflow-hidden">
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
                    <th className="py-2.5 px-3 w-8" />
                    <th className="py-2.5 px-2">Seq / Time</th>
                    <th className="py-2.5 px-2">Decision</th>
                    <th className="py-2.5 px-2">Actor</th>
                    <th className="py-2.5 px-2">Action / Method / Target</th>
                    <th className="py-2.5 px-2 text-right">Status</th>
                    <th className="py-2.5 px-2 text-right">Redact</th>
                    <th className="py-2.5 px-2 text-right">Duration</th>
                    <th className="py-2.5 px-4 text-right">Entry Hash</th>
                  </tr>
                </thead>
                <tbody className="divide-y" style={{ borderColor: 'var(--kv-border)' }}>
                  {entries.length === 0 ? (
                    <tr>
                      <td colSpan={9} className="py-12 text-center text-xs" style={{ color: 'var(--kv-text-muted)' }}>
                        {auditLoading ? 'Loading audit entries…' : 'No audit log entries match the current filters.'}
                      </td>
                    </tr>
                  ) : (
                    entries.map((entry) => {
                      const expanded = expandedId === entry.id;
                      return (
                        <Fragment key={entry.id}>
                          <tr
                            onClick={() => setExpandedId(expanded ? null : entry.id)}
                            className={`cursor-pointer transition-colors hover:bg-white/[0.025] ${
                              recentFlashIds?.has(entry.id) ? 'kv-live-row' : ''
                            }`}
                          >
                            <td className="py-2.5 px-3" style={{ color: 'var(--kv-text-muted)' }}>
                              {expanded ? (
                                <ChevronDown className="h-3.5 w-3.5" />
                              ) : (
                                <ChevronRight className="h-3.5 w-3.5" />
                              )}
                            </td>
                            <td className="py-2.5 px-2 font-mono kv-tabular whitespace-nowrap">
                              <div style={{ color: 'var(--kv-text)' }}>#{entry.seq}</div>
                              <div className="text-[10px]" style={{ color: 'var(--kv-text-muted)' }}>
                                {formatRelativeTime(entry.timestamp)}
                              </div>
                            </td>
                            <td className="py-2.5 px-2">
                              <DecisionBadge decision={entry.decision} />
                            </td>
                            <td className="py-2.5 px-2">
                              <div className="font-medium" style={{ color: 'var(--kv-text)' }}>
                                {entry.actorLabel}
                              </div>
                              <div className="text-[10px] font-mono uppercase" style={{ color: 'var(--kv-text-muted)' }}>
                                {entry.actorType}
                              </div>
                            </td>
                            <td className="py-2.5 px-2 max-w-md">
                              <div className="flex items-center gap-1.5 flex-wrap">
                                {entry.method && <MethodBadge method={entry.method} />}
                                <span className="font-mono text-[11px]" style={{ color: 'var(--kv-text)' }}>
                                  {entry.targetHost
                                    ? `${entry.targetHost}${entry.targetPath ?? ''}`
                                    : entry.action}
                                </span>
                              </div>
                              {entry.reason && (
                                <div className="text-[11px] truncate mt-0.5" style={{ color: 'var(--kv-text-muted)' }}>
                                  {entry.reason}
                                </div>
                              )}
                            </td>
                            <td className="py-2.5 px-2 text-right font-mono kv-tabular" style={{ color: 'var(--kv-text-secondary)' }}>
                              {entry.statusCode ?? '—'}
                            </td>
                            <td className="py-2.5 px-2 text-right font-mono kv-tabular">
                              <span
                                style={{
                                  color:
                                    entry.redactionsCount > 0
                                      ? 'var(--kv-amber)'
                                      : 'var(--kv-text-muted)',
                                }}
                              >
                                {entry.redactionsCount}
                              </span>
                            </td>
                            <td className="py-2.5 px-2 text-right font-mono kv-tabular" style={{ color: 'var(--kv-text-secondary)' }}>
                              {entry.durationMs != null ? `${entry.durationMs}ms` : '—'}
                            </td>
                            <td className="py-2.5 px-4 text-right font-mono text-[11px]" style={{ color: 'var(--kv-text-muted)' }}>
                              {shortHash(entry.entryHash, 10)}
                            </td>
                          </tr>
                          {expanded && (
                            <tr style={{ backgroundColor: 'var(--kv-inset)' }}>
                              <td colSpan={9} className="px-6 py-3.5">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px] font-mono">
                                  <div>
                                    <span style={{ color: 'var(--kv-text-muted)' }}>Timestamp: </span>
                                    <span style={{ color: 'var(--kv-text)' }}>{formatTimestamp(entry.timestamp)}</span>
                                  </div>
                                  <div>
                                    <span style={{ color: 'var(--kv-text-muted)' }}>Action: </span>
                                    <span style={{ color: 'var(--kv-cyan)' }}>{entry.action}</span>
                                  </div>
                                  <div>
                                    <span style={{ color: 'var(--kv-text-muted)' }}>Request ID: </span>
                                    <span style={{ color: 'var(--kv-text)' }}>{entry.requestId ?? '—'}</span>
                                  </div>
                                  <div>
                                    <span style={{ color: 'var(--kv-text-muted)' }}>Source IP: </span>
                                    <span style={{ color: 'var(--kv-text)' }}>{entry.sourceIp ?? '—'}</span>
                                  </div>
                                  <div className="md:col-span-2 break-all">
                                    <span style={{ color: 'var(--kv-text-muted)' }}>Prev Hash: </span>
                                    <span style={{ color: 'var(--kv-text-secondary)' }}>{entry.prevHash}</span>
                                  </div>
                                  <div className="md:col-span-2 break-all">
                                    <span style={{ color: 'var(--kv-text-muted)' }}>Entry Hash: </span>
                                    <span style={{ color: 'var(--kv-emerald)' }}>{entry.entryHash}</span>
                                  </div>
                                </div>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            <div
              className="px-4 py-3 border-t flex items-center justify-between text-xs"
              style={{ borderColor: 'var(--kv-border)', backgroundColor: 'var(--kv-canvas-subtle)' }}
            >
              <span className="font-mono kv-tabular" style={{ color: 'var(--kv-text-muted)' }}>
                Showing {entries.length === 0 ? 0 : offset + 1}–{Math.min(offset + entries.length, total)} of{' '}
                {total}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={offset === 0}
                  onClick={() => setOffset(Math.max(0, offset - limit))}
                  className="kv-btn-secondary py-1 px-2.5 text-xs"
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={offset + limit >= total}
                  onClick={() => setOffset(offset + limit)}
                  className="kv-btn-secondary py-1 px-2.5 text-xs"
                >
                  Next
                </button>
              </div>
            </div>
          </div>
        </div>
      ) : (
        /* Webhooks Tab */
        <div className="space-y-4">
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs" style={{ color: 'var(--kv-text-secondary)' }}>
              Deliver real-time HMAC-SHA256 signed alerts (
              <code className="font-mono">X-Keyveil-Signature</code>) to Slack, SIEMs, or PagerDuty.
            </p>
            {isAdmin && (
              <button
                type="button"
                onClick={() => setWhModalOpen(true)}
                className="kv-btn-primary text-xs"
              >
                <Plus className="h-4 w-4" /> Add Webhook
              </button>
            )}
          </div>

          {webhooksLoading && webhooks.length === 0 ? (
            <div className="kv-card h-36 animate-pulse" />
          ) : webhooks.length === 0 ? (
            <EmptyState
              icon={Bell}
              title="No webhooks configured"
              description="Subscribe an HTTPS endpoint to receive signed notifications for honey-token triggers, SSRF blocks, secret degradation, and HITL approvals."
              action={
                isAdmin ? (
                  <button
                    type="button"
                    onClick={() => setWhModalOpen(true)}
                    className="kv-btn-primary"
                  >
                    <Plus className="h-4 w-4" /> Add Webhook
                  </button>
                ) : undefined
              }
            />
          ) : (
            <div className="space-y-3">
              {webhooks.map((wh) => (
                <div key={wh.id} className="kv-card p-4 space-y-3">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <h3 className="text-sm font-semibold" style={{ color: 'var(--kv-text)' }}>
                          {wh.name}
                        </h3>
                        <StatusPill
                          label={wh.enabled ? 'ACTIVE' : 'PAUSED'}
                          tone={wh.enabled ? 'emerald' : 'neutral'}
                          mono
                        />
                        {wh.lastStatus != null && (
                          <StatusPill
                            label={`HTTP ${wh.lastStatus}`}
                            tone={wh.lastStatus >= 200 && wh.lastStatus < 300 ? 'emerald' : 'crimson'}
                            mono
                          />
                        )}
                      </div>
                      <div className="font-mono text-xs mt-1 truncate" style={{ color: 'var(--kv-cyan)' }}>
                        {wh.url}
                      </div>
                      <div className="text-[11px] font-mono mt-1" style={{ color: 'var(--kv-text-muted)' }}>
                        Signing key: {wh.signingSecretPreview} · Last delivery:{' '}
                        {formatRelativeTime(wh.lastDeliveredAt)}
                      </div>
                    </div>

                    {isAdmin && (
                      <div className="flex items-center gap-2 shrink-0 flex-wrap">
                        <button
                          type="button"
                          disabled={testingId === wh.id}
                          onClick={() => void handleTestWebhook(wh)}
                          className="kv-btn-secondary py-1.5 text-xs"
                        >
                          <Send className="h-3.5 w-3.5" />
                          {testingId === wh.id ? 'Sending…' : 'Test'}
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleToggleWebhook(wh)}
                          className="kv-btn-secondary py-1.5 text-xs"
                        >
                          {wh.enabled ? 'Pause' : 'Enable'}
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeleteWhTarget(wh)}
                          className="kv-btn-danger py-1.5 text-xs"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    )}
                  </div>

                  <div className="flex flex-wrap gap-1.5">
                    {wh.events.map((ev) => (
                      <StatusPill key={ev} label={ev} tone="neutral" mono />
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Create Webhook Modal */}
      <Modal
        open={whModalOpen}
        onClose={() => setWhModalOpen(false)}
        title="Add Signed Security Webhook"
        subtitle="Keyveil signs every delivery using HMAC-SHA256 in X-Keyveil-Signature."
        maxWidthClass="max-w-xl"
        footer={
          <>
            <button
              type="button"
              className="kv-btn-secondary"
              onClick={() => setWhModalOpen(false)}
              disabled={whSaving}
            >
              Cancel
            </button>
            <button
              type="submit"
              form="kv-webhook-form"
              className="kv-btn-primary"
              disabled={whSaving}
            >
              {whSaving ? 'Creating…' : 'Create Webhook'}
            </button>
          </>
        }
      >
        <form id="kv-webhook-form" onSubmit={handleCreateWebhook} className="space-y-4">
          <div>
            <label className="kv-label">Webhook Name</label>
            <input
              type="text"
              required
              className="kv-input"
              placeholder="Security Slack / SIEM Receiver"
              value={whName}
              onChange={(e) => setWhName(e.target.value)}
            />
          </div>
          <div>
            <label className="kv-label">Destination URL</label>
            <input
              type="url"
              required
              className="kv-input font-mono"
              placeholder="https://hooks.example.com/keyveil"
              value={whUrl}
              onChange={(e) => setWhUrl(e.target.value)}
            />
          </div>
          <div>
            <label className="kv-label">Subscribed Events ({whEvents.length})</label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {ALL_WEBHOOK_EVENTS.map((ev) => {
                const checked = whEvents.includes(ev.id);
                return (
                  <label
                    key={ev.id}
                    className="flex items-center gap-2 rounded-lg px-2.5 py-2 border text-xs font-mono cursor-pointer"
                    style={{
                      backgroundColor: checked ? 'var(--kv-emerald-soft)' : 'var(--kv-inset)',
                      borderColor: checked ? 'var(--kv-emerald-border)' : 'var(--kv-border)',
                      color: checked ? 'var(--kv-emerald)' : 'var(--kv-text-secondary)',
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleWhEvent(ev.id)}
                      className="accent-emerald-500"
                    />
                    <span className="truncate">{ev.label}</span>
                  </label>
                );
              })}
            </div>
          </div>
        </form>
      </Modal>

      {/* Shown-Once HMAC Signing Secret Modal */}
      <Modal
        open={Boolean(createdSigningSecret)}
        onClose={() => setCreatedSigningSecret(null)}
        title="Webhook HMAC Signing Secret — Copy Now"
        subtitle={`Verify incoming deliveries for "${createdSigningSecret?.name ?? ''}" using this secret. Shown once only.`}
        maxWidthClass="max-w-lg"
        footer={
          <button
            type="button"
            className="kv-btn-primary"
            onClick={() => setCreatedSigningSecret(null)}
          >
            Done
          </button>
        }
      >
        {createdSigningSecret && (
          <div className="space-y-3">
            <div
              className="rounded-xl p-3.5 border flex items-start gap-2.5 text-xs"
              style={{
                backgroundColor: 'var(--kv-amber-soft)',
                borderColor: 'var(--kv-amber-border)',
                color: 'var(--kv-amber)',
              }}
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>
                Store this HMAC secret in your receiver. Keyveil sends{' '}
                <code className="font-mono">X-Keyveil-Signature: t=&lt;ts&gt;,v1=&lt;hmac&gt;</code>.
              </span>
            </div>
            <div
              className="rounded-xl p-3 flex items-center justify-between gap-2 border"
              style={{ backgroundColor: 'var(--kv-code-bg)', borderColor: 'var(--kv-border-strong)' }}
            >
              <code className="font-mono text-xs text-emerald-400 break-all">
                {createdSigningSecret.secret}
              </code>
              <CopyButton
                text={createdSigningSecret.secret}
                label="Copy"
                toastMessage="Copied HMAC signing secret"
              />
            </div>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteWhTarget)}
        onClose={() => setDeleteWhTarget(null)}
        onConfirm={handleDeleteWebhook}
        busy={deletingWh}
        danger
        title={`Delete webhook "${deleteWhTarget?.name ?? ''}"?`}
        description="Keyveil will stop delivering security alerts to this URL immediately."
        confirmLabel="Delete Webhook"
      />
    </div>
  );
}
