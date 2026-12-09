import { useState } from 'react';
import type { AuditChainVerification, DashboardOverview } from '@keyveil/shared';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  CheckSquare,
  Clock,
  EyeOff,
  FolderGit2,
  GitBranch,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { useDismissedNotice } from '../lib/dismissed';
import { formatNumber, formatRelativeTime, shortHash } from '../lib/format';
import { DecisionBadge, HealthBadge, MethodBadge } from '../components/Badges';
import { useToast } from '../components/Toast';
import type { NavSection } from '../components/AppShell';

interface OverviewViewProps {
  overview: DashboardOverview | null;
  loading: boolean;
  onRefresh: () => Promise<void>;
  onNavigate: (nav: NavSection) => void;
  recentFlashIds?: Set<string>;
  organizationName?: string;
  projectName?: string | null;
  projectSlug?: string | null;
  environment?: string;
}

export function OverviewView({
  overview,
  loading,
  onRefresh,
  onNavigate,
  recentFlashIds,
  organizationName,
  projectName,
  projectSlug,
  environment,
}: OverviewViewProps) {
  const { pushToast } = useToast();
  const [quickstartDismissed, dismissQuickstart] = useDismissedNotice('overview_quickstart_cta');
  const [verifying, setVerifying] = useState(false);
  const [liveChain, setLiveChain] = useState<AuditChainVerification | null>(null);

  const chainStatus = liveChain ?? overview?.chainStatus ?? null;

  const handleVerifyChain = async () => {
    setVerifying(true);
    try {
      const result = await api.audit.verify();
      setLiveChain(result);
      pushToast(
        result.valid
          ? `Audit hash chain verified (${result.checkedEntries} ${result.checkedEntries === 1 ? 'entry' : 'entries'} intact)`
          : `Audit chain break detected at seq #${result.brokenAtSeq}`,
        result.valid ? 'success' : 'error',
      );
    } catch (err) {
      pushToast(err instanceof ApiError ? err.message : 'Verification failed', 'error');
    } finally {
      setVerifying(false);
    }
  };

  if (!overview && loading) {
    return (
      <div className="space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((n) => (
            <div key={n} className="kv-card h-28 animate-pulse" />
          ))}
        </div>
        <div className="kv-card h-64 animate-pulse" />
      </div>
    );
  }

  const counts = overview?.counts ?? {
    organizations: 0,
    projects: 0,
    secrets: 0,
    routes: 0,
    agents: 0,
    activeGrants: 0,
    pendingApprovals: 0,
    migrationAppsTotal: 0,
    migrationAppsCompleted: 0,
  };

  const traffic = overview?.traffic24h ?? {
    totalRequests: 0,
    allowed: 0,
    denied: 0,
    redactions: 0,
    honeyTokenHits: 0,
    tokensUsed: 0,
  };

  const alerts = overview?.alerts ?? {
    degradedSecrets: [],
    expiringSecrets: [],
    staleSecrets: [],
  };

  const migrationPct =
    counts.migrationAppsTotal > 0
      ? Math.round((counts.migrationAppsCompleted / counts.migrationAppsTotal) * 100)
      : 0;

  const scopedProjectName =
    projectName !== undefined ? projectName : (overview?.scope?.projectName ?? null);
  const isProjectScoped = Boolean(scopedProjectName);
  const latestFlashAuditId = (overview?.recentAudit ?? []).find((entry) =>
    recentFlashIds?.has(entry.id),
  )?.id;
  const hasTrafficFlash = Boolean(latestFlashAuditId);

  return (
    <div className="space-y-6 kv-animate-in">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div
            className="text-[11px] font-mono uppercase tracking-[0.14em]"
            style={{ color: 'var(--kv-emerald)' }}
          >
            {isProjectScoped ? 'Project Command Telemetry' : 'Organization Telemetry'}
          </div>
          <div className="flex items-center gap-2.5 flex-wrap mt-0.5">
            <h1 className="text-2xl font-bold tracking-tight" style={{ color: 'var(--kv-text)' }}>
              Security Overview
            </h1>
            {isProjectScoped ? (
              <span
                className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs border"
                style={{
                  backgroundColor: 'var(--kv-emerald-soft)',
                  borderColor: 'var(--kv-emerald-border)',
                  color: 'var(--kv-emerald)',
                }}
                title={
                  organizationName
                    ? `${organizationName} / ${scopedProjectName}${projectSlug ? ` (${projectSlug})` : ''}`
                    : (scopedProjectName ?? undefined)
                }
              >
                <span
                  className="h-1.5 w-1.5 rounded-full shrink-0"
                  style={{ backgroundColor: 'var(--kv-emerald)' }}
                />
                <span className="font-semibold" style={{ color: 'var(--kv-text)' }}>
                  {scopedProjectName}
                </span>
                {projectSlug && (
                  <span
                    className="font-mono text-[11px]"
                    style={{ color: 'var(--kv-emerald)' }}
                  >
                    {projectSlug}
                  </span>
                )}
              </span>
            ) : organizationName ? (
              <span
                className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs border"
                style={{
                  backgroundColor: 'var(--kv-surface-raised)',
                  borderColor: 'var(--kv-border-strong)',
                  color: 'var(--kv-text-secondary)',
                }}
              >
                <span className="font-semibold" style={{ color: 'var(--kv-text)' }}>
                  {organizationName}
                </span>
                <span className="font-mono text-[11px]" style={{ color: 'var(--kv-text-muted)' }}>
                  org-wide
                </span>
              </span>
            ) : null}
          </div>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            onClick={() => onNavigate('secrets')}
            className="kv-btn-primary"
            title={
              isProjectScoped && environment
                ? `Manage secrets in ${scopedProjectName} (${environment})`
                : undefined
            }
          >
            <KeyRound className="h-4 w-4" />
            Manage Secrets
          </button>
          <button
            type="button"
            onClick={() => onNavigate('agents')}
            className="kv-btn-secondary"
          >
            <Bot className="h-4 w-4" />
            Mint Grant
          </button>
          <button
            type="button"
            onClick={() => void onRefresh()}
            disabled={loading}
            className="kv-btn-secondary"
            title="Refresh telemetry"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {/* Secrets & Routes */}
        <button
          type="button"
          onClick={() => onNavigate('secrets')}
          className="kv-card kv-kpi-card p-4 text-left"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase tracking-wider" style={{ color: 'var(--kv-text-muted)' }}>
              Vault Secrets
            </span>
            <KeyRound className="h-4 w-4" style={{ color: 'var(--kv-emerald)' }} />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2.5">
            <span className="text-3xl font-bold kv-tabular" style={{ color: 'var(--kv-text)' }}>
              {formatNumber(counts.secrets)}
            </span>
            <span className="text-xs font-mono" style={{ color: 'var(--kv-cyan)' }}>
              {formatNumber(counts.routes)} {counts.routes === 1 ? 'route' : 'routes'}
            </span>
          </div>
          <div
            className="mt-2 text-xs flex items-center gap-1.5 min-w-0"
            style={{ color: 'var(--kv-text-secondary)' }}
            title={
              isProjectScoped && organizationName
                ? `${organizationName} · ${projectSlug ?? scopedProjectName}`
                : undefined
            }
          >
            {isProjectScoped ? (
              <>
                <FolderGit2 className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--kv-emerald)' }} />
                <span className="truncate">
                  Scoped to{' '}
                  <span className="font-medium" style={{ color: 'var(--kv-text)' }}>
                    {scopedProjectName}
                  </span>
                </span>
              </>
            ) : (
              <>
                <GitBranch className="h-3.5 w-3.5 shrink-0" />
                <span className="truncate">
                  {formatNumber(counts.organizations ?? 1)}{' '}
                  {(counts.organizations ?? 1) === 1 ? 'org' : 'orgs'} ·{' '}
                  {formatNumber(counts.projects)}{' '}
                  {counts.projects === 1 ? 'project' : 'projects'}
                </span>
              </>
            )}
          </div>
        </button>

        {/* Agents & Active Grants */}
        <button
          type="button"
          onClick={() => onNavigate('agents')}
          className="kv-card kv-kpi-card p-4 text-left"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase tracking-wider" style={{ color: 'var(--kv-text-muted)' }}>
              Agents &amp; Grants
            </span>
            <Bot className="h-4 w-4" style={{ color: 'var(--kv-cyan)' }} />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2.5">
            <span className="text-3xl font-bold kv-tabular" style={{ color: 'var(--kv-text)' }}>
              {formatNumber(counts.agents)}
            </span>
            <span className="text-xs font-mono" style={{ color: 'var(--kv-emerald)' }}>
              {formatNumber(counts.activeGrants)} live {counts.activeGrants === 1 ? 'token' : 'tokens'}
            </span>
          </div>
          <div className="mt-2 text-xs" style={{ color: 'var(--kv-text-secondary)' }}>
            Data-plane scoped <code className="font-mono">kvp_*</code> grants
          </div>
        </button>

        {/* 24h Proxy Traffic */}
        <button
          type="button"
          onClick={() => onNavigate('audit')}
          className="kv-card kv-kpi-card p-4 text-left"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase tracking-wider" style={{ color: 'var(--kv-text-muted)' }}>
              24h Proxy Traffic
            </span>
            <Activity className="h-4 w-4" style={{ color: 'var(--kv-emerald)' }} />
          </div>
          <div className="mt-2.5 flex items-baseline gap-2.5">
            <span
              key={hasTrafficFlash ? latestFlashAuditId : 'steady'}
              className={`text-3xl font-bold kv-tabular text-[var(--kv-text)] ${hasTrafficFlash ? 'kv-kpi-tick' : ''}`}
            >
              {formatNumber(traffic.totalRequests)}
            </span>
            <span className="text-xs font-mono kv-tabular" style={{ color: 'var(--kv-emerald)' }}>
              {formatNumber(traffic.allowed)} ok
            </span>
            <span className="text-xs font-mono kv-tabular" style={{ color: 'var(--kv-crimson)' }}>
              {formatNumber(traffic.denied)} blocked
            </span>
          </div>
          <div className="mt-2 text-xs flex items-center justify-between" style={{ color: 'var(--kv-text-secondary)' }}>
            <span>
              Redactions caught:{' '}
              <strong
                className="font-mono kv-tabular"
                style={{ color: traffic.redactions > 0 ? 'var(--kv-amber)' : 'var(--kv-text)' }}
              >
                {formatNumber(traffic.redactions)}
              </strong>
            </span>
          </div>
        </button>

        {/* Pending Approvals & Migration */}
        <div className="kv-card kv-kpi-card p-4 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase tracking-wider" style={{ color: 'var(--kv-text-muted)' }}>
              HITL &amp; Migration
            </span>
            <CheckSquare
              className="h-4 w-4"
              style={{
                color: counts.pendingApprovals > 0 ? 'var(--kv-amber)' : 'var(--kv-emerald)',
              }}
            />
          </div>
          <div className="mt-2 flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={() => onNavigate('approvals')}
              className="text-left group"
            >
              <div
                className="text-2xl font-bold kv-tabular"
                style={{
                  color: counts.pendingApprovals > 0 ? 'var(--kv-amber)' : 'var(--kv-text)',
                }}
              >
                {formatNumber(counts.pendingApprovals)}
              </div>
              <div className="text-[11px] group-hover:underline" style={{ color: 'var(--kv-text-secondary)' }}>
                Pending Approvals
              </div>
            </button>
            <div
              className="h-9 w-px"
              style={{ backgroundColor: 'var(--kv-border)' }}
            />
            <button
              type="button"
              onClick={() => onNavigate('migrations')}
              className="text-right group"
            >
              <div className="text-2xl font-bold kv-tabular" style={{ color: 'var(--kv-cyan)' }}>
                {counts.migrationAppsCompleted}/{counts.migrationAppsTotal}
              </div>
              <div className="text-[11px] group-hover:underline" style={{ color: 'var(--kv-text-secondary)' }}>
                Apps Migrated ({migrationPct}%)
              </div>
            </button>
          </div>
          <div
            className="mt-2.5 h-1.5 rounded-full overflow-hidden"
            style={{ backgroundColor: 'var(--kv-inset)' }}
          >
            <div
              className="h-full rounded-full transition-all"
              style={{
                width: `${migrationPct}%`,
                background: 'linear-gradient(90deg, #10b981, #06b6d4)',
              }}
            />
          </div>
        </div>
      </div>

      {/* Security Posture & Secret Health Alerts */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Security Posture Card */}
        <div className="lg:col-span-5 kv-card p-5 flex flex-col justify-between space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-5 w-5" style={{ color: 'var(--kv-emerald)' }} />
              <h2 className="text-base font-semibold" style={{ color: 'var(--kv-text)' }}>
                Security Posture
              </h2>
            </div>
            <span
              className="text-[10px] font-mono uppercase tracking-wider px-2 py-0.5 rounded-full"
              style={{
                backgroundColor: 'var(--kv-emerald-soft)',
                border: '1px solid var(--kv-emerald-border)',
                color: 'var(--kv-emerald)',
              }}
            >
              Enforced
            </span>
          </div>

          <div className="space-y-3">
            {/* Write-Only Vault Status */}
            <div
              className="rounded-xl p-3.5 border flex items-start gap-3"
              style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-border)' }}
            >
              <EyeOff className="h-4 w-4 shrink-0 mt-0.5" style={{ color: 'var(--kv-emerald)' }} />
              <div className="min-w-0 flex-1">
                <div className="text-xs font-semibold flex items-center justify-between gap-2">
                  <span style={{ color: 'var(--kv-text)' }}>Write-Only Vault Invariant</span>
                  <span className="font-mono text-[11px]" style={{ color: 'var(--kv-emerald)' }}>
                    {overview?.system.strictWriteOnly !== false ? 'ACTIVE' : 'CUSTOM'}
                  </span>
                </div>
                <p className="text-[11px] mt-0.5 leading-relaxed" style={{ color: 'var(--kv-text-muted)' }}>
                  Decrypted values never leave the proxy worker. Control plane &amp; UI only read
                  masked fingerprints.
                </p>
              </div>
            </div>

            {/* Hash Chain Verification */}
            <div
              className="rounded-xl p-3.5 border"
              style={{
                backgroundColor:
                  chainStatus && !chainStatus.valid ? 'var(--kv-crimson-soft)' : 'var(--kv-inset)',
                borderColor:
                  chainStatus && !chainStatus.valid
                    ? 'var(--kv-crimson-border)'
                    : 'var(--kv-border)',
              }}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  {chainStatus?.valid !== false ? (
                    <CheckCircle2 className="h-4 w-4" style={{ color: 'var(--kv-emerald)' }} />
                  ) : (
                    <ShieldAlert className="h-4 w-4" style={{ color: 'var(--kv-crimson)' }} />
                  )}
                  <span className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
                    SHA-256 Audit Hash Chain
                  </span>
                </div>
                <button
                  type="button"
                  onClick={handleVerifyChain}
                  disabled={verifying}
                  className="kv-btn-secondary py-1 px-2.5 text-xs"
                >
                  {verifying ? 'Verifying…' : 'Verify Now'}
                </button>
              </div>
              <div
                className="mt-2 grid grid-cols-2 gap-2 text-[11px] font-mono"
                style={{ color: 'var(--kv-text-secondary)' }}
              >
                <div>
                  Status:{' '}
                  <span
                    style={{
                      color:
                        chainStatus?.valid !== false ? 'var(--kv-emerald)' : 'var(--kv-crimson)',
                    }}
                  >
                    {chainStatus
                      ? chainStatus.valid
                        ? `INTACT (${chainStatus.checkedEntries})`
                        : `BROKEN @ #${chainStatus.brokenAtSeq}`
                      : 'PENDING'}
                  </span>
                </div>
                <div className="truncate text-right">
                  Head: {shortHash(chainStatus?.latestHash, 10)}
                </div>
              </div>
            </div>

            {/* Honey Token Tripwires */}
            <div
              className="rounded-xl p-3.5 border flex items-center justify-between gap-3"
              style={{
                backgroundColor:
                  traffic.honeyTokenHits > 0 ? 'var(--kv-crimson-soft)' : 'var(--kv-inset)',
                borderColor:
                  traffic.honeyTokenHits > 0 ? 'var(--kv-crimson-border)' : 'var(--kv-border)',
              }}
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <Sparkles
                  className="h-4 w-4 shrink-0"
                  style={{
                    color: traffic.honeyTokenHits > 0 ? 'var(--kv-crimson)' : 'var(--kv-amber)',
                  }}
                />
                <div className="min-w-0">
                  <div className="text-xs font-semibold" style={{ color: 'var(--kv-text)' }}>
                    Honey Token Tripwires (24h)
                  </div>
                  <div className="text-[11px]" style={{ color: 'var(--kv-text-muted)' }}>
                    {traffic.honeyTokenHits > 0
                      ? 'Decoy credential triggered — inspect Audit Log immediately!'
                      : 'Zero decoy token triggers detected.'}
                  </div>
                </div>
              </div>
              <span
                className="text-lg font-mono font-bold kv-tabular"
                style={{
                  color: traffic.honeyTokenHits > 0 ? 'var(--kv-crimson)' : 'var(--kv-emerald)',
                }}
              >
                {traffic.honeyTokenHits}
              </span>
            </div>
          </div>
        </div>

        {/* Degraded / Expiring / Stale Secrets Watchlist */}
        <div className="lg:col-span-7 kv-card p-5 flex flex-col">
          <div className="flex items-center justify-between gap-2 mb-4">
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-5 w-5" style={{ color: 'var(--kv-amber)' }} />
              <h2 className="text-base font-semibold" style={{ color: 'var(--kv-text)' }}>
                Credential Health Watchlist
              </h2>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('secrets')}
              className="text-xs font-medium inline-flex items-center gap-1 hover:underline"
              style={{ color: 'var(--kv-cyan)' }}
            >
              Open Vault <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          {alerts.degradedSecrets.length === 0 &&
          alerts.expiringSecrets.length === 0 &&
          alerts.staleSecrets.length === 0 ? (
            <div
              className="flex-1 rounded-xl border p-6 flex flex-col items-center justify-center text-center"
              style={{ backgroundColor: 'var(--kv-inset)', borderColor: 'var(--kv-border)' }}
            >
              <CheckCircle2 className="h-8 w-8 mb-2" style={{ color: 'var(--kv-emerald)' }} />
              <div className="text-sm font-semibold" style={{ color: 'var(--kv-text)' }}>
                All Vault Secrets Healthy
              </div>
              <p className="text-xs mt-1 max-w-sm" style={{ color: 'var(--kv-text-muted)' }}>
                No passive 401/403 upstream auth errors, upcoming expirations, or overdue rotations
                detected.
              </p>
            </div>
          ) : (
            <div className="space-y-2.5 overflow-y-auto max-h-72 pr-1">
              {[
                ...alerts.degradedSecrets.map((s) => ({ secret: s, reason: 'Upstream 401/403' })),
                ...alerts.expiringSecrets.map((s) => ({ secret: s, reason: 'Expiring soon' })),
                ...alerts.staleSecrets.map((s) => ({ secret: s, reason: 'Rotation overdue' })),
              ]
                .slice(0, 8)
                .map(({ secret, reason }, idx) => (
                  <button
                    key={`${secret.id}-${reason}-${idx}`}
                    type="button"
                    onClick={() => onNavigate('secrets')}
                    className="w-full rounded-xl p-3 border flex items-center justify-between gap-3 text-left transition-colors"
                    style={{
                      backgroundColor: 'var(--kv-inset)',
                      borderColor: 'var(--kv-border)',
                    }}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-sm font-medium truncate" style={{ color: 'var(--kv-text)' }}>
                          {secret.name}
                        </span>
                        <span
                          className="text-[11px] font-mono px-1.5 py-0.5 rounded"
                          style={{
                            backgroundColor: 'var(--kv-surface-raised)',
                            color: 'var(--kv-text-secondary)',
                          }}
                        >
                          {secret.maskedPreview}
                        </span>
                        <HealthBadge status={secret.healthStatus} />
                      </div>
                      <div className="text-xs mt-1 truncate" style={{ color: 'var(--kv-text-muted)' }}>
                        {secret.lastError ? `${reason}: ${secret.lastError}` : reason} · env:{' '}
                        <span className="font-mono">{secret.environment}</span>
                      </div>
                    </div>
                    <Clock className="h-4 w-4 shrink-0" style={{ color: 'var(--kv-amber)' }} />
                  </button>
                ))}
            </div>
          )}
        </div>
      </div>

      {/* Recent Security & Proxy Events */}
      <div className="kv-card overflow-hidden">
        <div
          className="px-5 py-4 border-b flex items-center justify-between gap-2"
          style={{ borderColor: 'var(--kv-border)' }}
        >
          <div>
            <h2 className="text-base font-semibold" style={{ color: 'var(--kv-text)' }}>
              Recent Security &amp; Proxy Events
            </h2>
            <p className="text-xs mt-0.5" style={{ color: 'var(--kv-text-muted)' }}>
              {isProjectScoped ? (
                <>
                  Recent proxy &amp; vault events for{' '}
                  <span className="font-medium" style={{ color: 'var(--kv-text-secondary)' }}>
                    {scopedProjectName}
                  </span>
                  .{' '}
                </>
              ) : (
                <>Live cryptographic audit trail across Control Plane and Data Plane operations. </>
              )}
              <button
                type="button"
                onClick={() => onNavigate('audit')}
                className="font-medium hover:underline"
                style={{ color: 'var(--kv-cyan)' }}
              >
                View all global audit logs →
              </button>
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('audit')}
            className="kv-btn-secondary text-xs"
          >
            Full Audit Log <ArrowRight className="h-3.5 w-3.5" />
          </button>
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
                <th className="py-2.5 px-4">Time</th>
                <th className="py-2.5 px-3">Decision</th>
                <th className="py-2.5 px-3">Actor</th>
                <th className="py-2.5 px-3">Action / Target</th>
                <th className="py-2.5 px-3 text-right">Status</th>
                <th className="py-2.5 px-3 text-right">Redactions</th>
                <th className="py-2.5 px-4 text-right">Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y" style={{ borderColor: 'var(--kv-border)' }}>
              {(overview?.recentAudit ?? []).length === 0 ? (
                <tr>
                  <td
                    colSpan={7}
                    className="py-10 px-4 text-center text-xs"
                    style={{ color: 'var(--kv-text-muted)' }}
                  >
                    <div className="max-w-md mx-auto space-y-2">
                      <div>
                        {isProjectScoped ? (
                          <>
                            No proxy or vault events recorded for{' '}
                            <span
                              className="font-medium"
                              style={{ color: 'var(--kv-text-secondary)' }}
                            >
                              {scopedProjectName}
                            </span>{' '}
                            yet. Create a secret and test a route to populate this project&apos;s
                            hash-chained audit trail.
                          </>
                        ) : (
                          <>
                            No security or proxy events recorded yet. Create a secret and test a
                            route to populate the hash-chained audit trail.
                          </>
                        )}
                      </div>
                      <div>
                        <button
                          type="button"
                          onClick={() => onNavigate('audit')}
                          className="font-medium hover:underline"
                          style={{ color: 'var(--kv-cyan)' }}
                        >
                          View all global audit logs →
                        </button>
                      </div>
                    </div>
                  </td>
                </tr>
              ) : (
                (overview?.recentAudit ?? []).slice(0, 12).map((entry) => (
                  <tr
                    key={entry.id}
                    className={`transition-colors hover:bg-white/[0.02] ${
                      recentFlashIds?.has(entry.id) ? 'kv-live-row' : ''
                    }`}
                  >
                    <td
                      className="py-2.5 px-4 font-mono kv-tabular whitespace-nowrap"
                      style={{ color: 'var(--kv-text-secondary)' }}
                    >
                      {formatRelativeTime(entry.timestamp)}
                    </td>
                    <td className="py-2.5 px-3">
                      <DecisionBadge decision={entry.decision} />
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="font-medium" style={{ color: 'var(--kv-text)' }}>
                        {entry.actorLabel}
                      </div>
                      <div className="text-[10px] font-mono uppercase" style={{ color: 'var(--kv-text-muted)' }}>
                        {entry.actorType}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 max-w-md">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        {entry.method && <MethodBadge method={entry.method} />}
                        <span className="font-mono truncate" style={{ color: 'var(--kv-text)' }}>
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
                    <td className="py-2.5 px-3 text-right font-mono kv-tabular" style={{ color: 'var(--kv-text-secondary)' }}>
                      {entry.statusCode ?? '—'}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono kv-tabular">
                      {entry.redactionsCount > 0 ? (
                        <span style={{ color: 'var(--kv-amber)' }}>{entry.redactionsCount}</span>
                      ) : (
                        <span style={{ color: 'var(--kv-text-muted)' }}>0</span>
                      )}
                    </td>
                    <td
                      className="py-2.5 px-4 text-right font-mono text-[11px]"
                      style={{ color: 'var(--kv-text-muted)' }}
                    >
                      {shortHash(entry.entryHash, 10)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Quick Start CTA strip when empty (dismissible, persisted via cookie + localStorage) */}
      {counts.secrets === 0 && !quickstartDismissed && (
        <div
          className="kv-card p-5 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 relative"
          style={{
            borderColor: 'var(--kv-emerald-border)',
            background: 'linear-gradient(135deg, var(--kv-emerald-soft) 0%, var(--kv-surface) 60%)',
          }}
        >
          <div className="flex items-start gap-3 flex-1 min-w-0">
            <FolderGit2 className="h-5 w-5 mt-0.5 shrink-0" style={{ color: 'var(--kv-emerald)' }} />
            <div>
              <div className="text-sm font-semibold" style={{ color: 'var(--kv-text)' }}>
                Ready to migrate your first API key off <code className="font-mono">.env</code>?
              </div>
              <p className="text-xs mt-0.5" style={{ color: 'var(--kv-text-secondary)' }}>
                Import your existing <code className="font-mono">.env</code> file in bulk to
                automatically classify providers, seal secrets write-only, and download a sanitized{' '}
                <code className="font-mono">.env.keyveil</code>.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('secrets')}
              className="kv-btn-primary shrink-0"
            >
              Go to Secrets Vault
              <ArrowRight className="h-4 w-4" />
            </button>
            <button
              type="button"
              onClick={dismissQuickstart}
              className="p-1.5 rounded-lg transition-colors hover:bg-white/10"
              style={{ color: 'var(--kv-text-muted)' }}
              title="Dismiss quick-start tip (won't show again)"
              aria-label="Dismiss quick-start tip"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
