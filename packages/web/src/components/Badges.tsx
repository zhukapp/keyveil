import type {
  AgentKind,
  ApprovalStatus,
  AuditDecision,
  MigrationApp,
  SecretAuthType,
  SecretHealthStatus,
  UserRole,
} from '@keyveil/shared';

interface PillProps {
  label: string;
  tone: 'emerald' | 'cyan' | 'amber' | 'crimson' | 'neutral';
  mono?: boolean;
  dot?: boolean;
}

export function StatusPill({ label, tone, mono = false, dot = false }: PillProps) {
  const palette: Record<PillProps['tone'], { bg: string; border: string; text: string }> = {
    emerald: {
      bg: 'var(--kv-emerald-soft)',
      border: 'var(--kv-emerald-border)',
      text: 'var(--kv-emerald)',
    },
    cyan: {
      bg: 'var(--kv-cyan-soft)',
      border: 'var(--kv-cyan-border)',
      text: 'var(--kv-cyan)',
    },
    amber: {
      bg: 'var(--kv-amber-soft)',
      border: 'var(--kv-amber-border)',
      text: 'var(--kv-amber)',
    },
    crimson: {
      bg: 'var(--kv-crimson-soft)',
      border: 'var(--kv-crimson-border)',
      text: 'var(--kv-crimson)',
    },
    neutral: {
      bg: 'var(--kv-surface-raised)',
      border: 'var(--kv-border-strong)',
      text: 'var(--kv-text-secondary)',
    },
  };
  const colors = palette[tone];
  return (
    <span
      className={`inline-flex items-center justify-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium leading-none whitespace-nowrap ${
        mono ? 'font-mono' : ''
      }`}
      style={{
        backgroundColor: colors.bg,
        border: `1px solid ${colors.border}`,
        color: colors.text,
      }}
    >
      {dot && (
        <span
          className="h-1.5 w-1.5 rounded-full shrink-0"
          style={{ backgroundColor: colors.text }}
        />
      )}
      <span className="kv-pill-text">{label}</span>
    </span>
  );
}

export function HealthBadge({ status }: { status?: SecretHealthStatus }) {
  switch (status) {
    case 'healthy':
      return <StatusPill label="Healthy" tone="emerald" dot />;
    case 'degraded':
      return <StatusPill label="Degraded" tone="amber" dot />;
    case 'expired':
      return <StatusPill label="Expired" tone="crimson" dot />;
    default:
      return <StatusPill label="Unknown" tone="neutral" dot />;
  }
}

export function DecisionBadge({ decision }: { decision: AuditDecision }) {
  switch (decision) {
    case 'allow':
      return <StatusPill label="ALLOW" tone="emerald" mono />;
    case 'deny':
      return <StatusPill label="DENY" tone="crimson" mono />;
    case 'approval_required':
      return <StatusPill label="HITL REQ" tone="amber" mono />;
    case 'redacted':
      return <StatusPill label="REDACTED" tone="amber" mono />;
    case 'honey_token':
      return <StatusPill label="HONEY TOKEN" tone="crimson" mono />;
    case 'error':
      return <StatusPill label="ERROR" tone="crimson" mono />;
  }
}

export function ApprovalStatusBadge({ status }: { status: ApprovalStatus }) {
  switch (status) {
    case 'pending':
      return <StatusPill label="Pending" tone="amber" dot />;
    case 'approved':
      return <StatusPill label="Approved" tone="emerald" dot />;
    case 'consumed':
      return <StatusPill label="Consumed" tone="cyan" dot />;
    case 'denied':
      return <StatusPill label="Denied" tone="crimson" dot />;
    case 'expired':
      return <StatusPill label="Expired" tone="neutral" dot />;
  }
}

export function RoleBadge({ role }: { role: UserRole }) {
  const map: Record<UserRole, { label: string; tone: PillProps['tone'] }> = {
    admin: { label: 'ADMIN', tone: 'emerald' },
    secret_writer: { label: 'SECRET WRITER', tone: 'cyan' },
    approver: { label: 'APPROVER', tone: 'amber' },
    auditor: { label: 'AUDITOR', tone: 'neutral' },
  };
  const cfg = map[role];
  return <StatusPill label={cfg.label} tone={cfg.tone} mono />;
}

export function AuthTypeBadge({ authType }: { authType: SecretAuthType }) {
  const labels: Record<SecretAuthType, string> = {
    bearer: 'Bearer',
    basic: 'Basic',
    custom_header: 'Header',
    query_param: 'Query',
    cookie: 'Cookie',
    body_json: 'Body JSON',
    oauth2: 'OAuth2',
  };
  return <StatusPill label={labels[authType] ?? authType} tone="cyan" mono />;
}

export function AgentKindBadge({ kind }: { kind: AgentKind }) {
  const map: Record<AgentKind, { label: string; tone: PillProps['tone'] }> = {
    ai_agent: { label: 'AI Agent', tone: 'cyan' },
    service: { label: 'Service', tone: 'emerald' },
    ci: { label: 'CI/CD', tone: 'amber' },
    human_cli: { label: 'Human CLI', tone: 'neutral' },
  };
  const cfg = map[kind];
  return <StatusPill label={cfg.label} tone={cfg.tone} />;
}

export function MethodBadge({ method }: { method: string }) {
  const upper = method.toUpperCase();
  const tone: PillProps['tone'] =
    upper === 'GET' || upper === 'HEAD'
      ? 'emerald'
      : upper === 'POST'
        ? 'cyan'
        : upper === 'PUT' || upper === 'PATCH'
          ? 'amber'
          : upper === 'DELETE'
            ? 'crimson'
            : 'neutral';
  return <StatusPill label={upper} tone={tone} mono />;
}

export function MigrationStatusBadge({ status }: { status: MigrationApp['status'] }) {
  switch (status) {
    case 'migrated':
      return <StatusPill label="Migrated" tone="emerald" dot />;
    case 'in_progress':
      return <StatusPill label="In Progress" tone="amber" dot />;
    case 'not_started':
      return <StatusPill label="Not Started" tone="neutral" dot />;
  }
}
