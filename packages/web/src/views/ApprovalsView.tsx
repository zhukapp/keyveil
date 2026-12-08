import { useCallback, useEffect, useState } from 'react';
import type { ApprovalRequest, ApprovalStatus, UserRole } from '@keyveil/shared';
import {
  Check,
  CheckSquare,
  Clock,
  RefreshCw,
  ShieldCheck,
  X,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { formatRelativeTime, formatTimestamp, shortHash } from '../lib/format';
import { ApprovalStatusBadge, MethodBadge } from '../components/Badges';
import { EmptyState } from '../components/EmptyState';
import { useToast } from '../components/Toast';

interface ApprovalsViewProps {
  userRole: UserRole;
  onDataChanged: () => void;
  liveTick?: number;
}

const STATUS_FILTERS: Array<{ id: ApprovalStatus | ''; label: string }> = [
  { id: '', label: 'All' },
  { id: 'pending', label: 'Pending' },
  { id: 'approved', label: 'Approved' },
  { id: 'consumed', label: 'Consumed' },
  { id: 'denied', label: 'Denied' },
  { id: 'expired', label: 'Expired' },
];

export function ApprovalsView({ userRole, onDataChanged, liveTick = 0 }: ApprovalsViewProps) {
  const { pushToast } = useToast();
  const canDecide = userRole === 'admin' || userRole === 'approver';

  const [statusFilter, setStatusFilter] = useState<ApprovalStatus | ''>('pending');
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [loading, setLoading] = useState(true);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  const loadApprovals = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!opts?.silent) setLoading(true);
      try {
        const list = await api.approvals.list(statusFilter);
        setApprovals(list);
      } catch (err) {
        if (!opts?.silent) {
          pushToast(err instanceof ApiError ? err.message : 'Failed to load approvals', 'error');
        }
      } finally {
        if (!opts?.silent) setLoading(false);
      }
    },
    [statusFilter, pushToast],
  );

  useEffect(() => {
    void loadApprovals();
  }, [loadApprovals]);

  useEffect(() => {
    if (liveTick === 0) return;
    void loadApprovals({ silent: true });
  }, [liveTick, loadApprovals]);

  const handleApprove = async (req: ApprovalRequest, durationMinutes?: number) => {
    setBusyId(req.id);
    try {
      await api.approvals.approve(req.id, {
        grantDurationMinutes: durationMinutes,
        note: notes[req.id]?.trim() || undefined,
      });
      pushToast(
        durationMinutes
          ? `Approved "${req.agentName}" for ${durationMinutes >= 60 ? `${durationMinutes / 60}h` : `${durationMinutes}m`} JIT window`
          : `Approved 1-time request for "${req.agentName}"`,
        'success',
      );
      await loadApprovals();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Approval action failed', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleDeny = async (req: ApprovalRequest) => {
    setBusyId(req.id);
    try {
      await api.approvals.deny(req.id, {
        note: notes[req.id]?.trim() || undefined,
      });
      pushToast(`Denied request from "${req.agentName}"`, 'warning');
      await loadApprovals();
      onDataChanged();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Deny action failed', 'error');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-5 kv-animate-in">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div
            className="text-[11px] font-mono uppercase tracking-[0.14em]"
            style={{ color: 'var(--kv-amber)' }}
          >
            Step-Up Human-in-the-Loop Governance
          </div>
          <h1 className="text-2xl font-bold tracking-tight mt-0.5" style={{ color: 'var(--kv-text)' }}>
            Approvals Queue
          </h1>
        </div>
        <button
          type="button"
          onClick={() => void loadApprovals()}
          disabled={loading}
          className="kv-btn-secondary self-start sm:self-auto"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          Refresh Queue
        </button>
      </div>

      {/* Filter Bar */}
      <div className="flex items-center gap-1.5 flex-wrap">
        {STATUS_FILTERS.map((f) => {
          const active = statusFilter === f.id;
          return (
            <button
              key={f.id || 'all'}
              type="button"
              onClick={() => setStatusFilter(f.id)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors"
              style={{
                backgroundColor: active ? 'var(--kv-amber-soft)' : 'var(--kv-surface)',
                borderColor: active ? 'var(--kv-amber)' : 'var(--kv-border)',
                color: active ? 'var(--kv-amber)' : 'var(--kv-text-secondary)',
              }}
            >
              {f.label}
            </button>
          );
        })}
      </div>

      {loading && approvals.length === 0 ? (
        <div className="space-y-3">
          {[1, 2].map((i) => (
            <div key={i} className="kv-card h-36 animate-pulse" />
          ))}
        </div>
      ) : approvals.length === 0 ? (
        <EmptyState
          icon={statusFilter === 'pending' ? ShieldCheck : CheckSquare}
          title={
            statusFilter === 'pending'
              ? 'No pending HITL approvals'
              : 'No approval requests matching filter'
          }
          description="When an agent attempts a route or grant protected by HITL approval (such as Stripe refunds or production DELETE calls), it pauses here until an operator approves 1-time or JIT access."
        />
      ) : (
        <div className="space-y-3">
          {approvals.map((req) => {
            const isPending = req.status === 'pending';
            const isBusy = busyId === req.id;

            return (
              <div
                key={req.id}
                className="kv-card p-5 space-y-4"
                style={{
                  borderColor: isPending ? 'var(--kv-amber-border)' : 'var(--kv-border)',
                }}
              >
                <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3">
                  <div className="space-y-2 min-w-0 flex-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <ApprovalStatusBadge status={req.status} />
                      <MethodBadge method={req.method} />
                      <span className="text-sm font-semibold" style={{ color: 'var(--kv-text)' }}>
                        {req.agentName}
                      </span>
                      <span className="text-xs" style={{ color: 'var(--kv-text-muted)' }}>
                        → secret <strong style={{ color: 'var(--kv-text)' }}>{req.secretName}</strong>
                        {req.routeSlug ? (
                          <>
                            {' '}
                            via <code className="font-mono">/r/{req.routeSlug}</code>
                          </>
                        ) : null}
                      </span>
                    </div>

                    <div
                      className="rounded-lg px-3 py-2 border font-mono text-xs break-all"
                      style={{
                        backgroundColor: 'var(--kv-inset)',
                        borderColor: 'var(--kv-border)',
                        color: 'var(--kv-cyan)',
                      }}
                    >
                      {req.targetUrl}
                    </div>

                    {req.justification && (
                      <div className="text-xs leading-relaxed" style={{ color: 'var(--kv-text-secondary)' }}>
                        <span className="font-mono uppercase text-[10px] mr-1.5" style={{ color: 'var(--kv-text-muted)' }}>
                          Justification:
                        </span>
                        &ldquo;{req.justification}&rdquo;
                      </div>
                    )}

                    <div className="flex items-center gap-4 flex-wrap text-[11px] font-mono" style={{ color: 'var(--kv-text-muted)' }}>
                      <span>Requested {formatRelativeTime(req.createdAt)}</span>
                      <span className="inline-flex items-center gap-1">
                        <Clock className="h-3 w-3" />
                        Expires {formatTimestamp(req.expiresAt)}
                      </span>
                      <span>FP: {shortHash(req.requestFingerprint, 12)}</span>
                    </div>
                  </div>

                  {!isPending && (
                    <div
                      className="rounded-xl px-3.5 py-2.5 border text-xs shrink-0 max-w-xs"
                      style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-border)' }}
                    >
                      <div className="font-medium" style={{ color: 'var(--kv-text)' }}>
                        Decided by {req.decidedBy ?? 'system'}
                      </div>
                      <div className="text-[11px] font-mono mt-0.5" style={{ color: 'var(--kv-text-muted)' }}>
                        {formatTimestamp(req.decidedAt)}
                        {req.grantDurationMinutes ? ` · JIT ${req.grantDurationMinutes}m` : ' · 1-Time'}
                      </div>
                      {req.decisionNote && (
                        <div className="text-[11px] mt-1" style={{ color: 'var(--kv-text-secondary)' }}>
                          {req.decisionNote}
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {isPending && canDecide && (
                  <div
                    className="pt-3.5 border-t flex flex-col xl:flex-row xl:items-center justify-between gap-3"
                    style={{ borderColor: 'var(--kv-border)' }}
                  >
                    <input
                      type="text"
                      className="kv-input text-xs xl:max-w-sm"
                      placeholder="Optional approval / denial audit note…"
                      value={notes[req.id] ?? ''}
                      onChange={(e) =>
                        setNotes((prev) => ({ ...prev, [req.id]: e.target.value }))
                      }
                    />
                    <div className="flex items-center gap-2 flex-wrap">
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleApprove(req)}
                        className="kv-btn-primary py-1.5 text-xs"
                      >
                        <Check className="h-3.5 w-3.5" /> Approve (1-Time)
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleApprove(req, 15)}
                        className="kv-btn-secondary py-1.5 text-xs"
                      >
                        15m JIT
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleApprove(req, 60)}
                        className="kv-btn-secondary py-1.5 text-xs"
                      >
                        1h JIT
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleApprove(req, 1440)}
                        className="kv-btn-secondary py-1.5 text-xs"
                      >
                        24h JIT
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleDeny(req)}
                        className="kv-btn-danger py-1.5 text-xs"
                      >
                        <X className="h-3.5 w-3.5" /> Deny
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
  );
}
