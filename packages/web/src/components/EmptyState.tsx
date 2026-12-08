import type { ReactNode } from 'react';
import type { LucideIcon } from 'lucide-react';

interface EmptyStateProps {
  icon: LucideIcon;
  title: string;
  description: string;
  action?: ReactNode;
  secondaryAction?: ReactNode;
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  action,
  secondaryAction,
}: EmptyStateProps) {
  return (
    <div
      className="kv-card px-6 py-12 text-center flex flex-col items-center justify-center max-w-xl mx-auto"
      style={{ borderStyle: 'dashed', borderColor: 'var(--kv-border-strong)' }}
    >
      <div
        className="h-12 w-12 rounded-2xl flex items-center justify-center mb-4"
        style={{
          backgroundColor: 'var(--kv-emerald-soft)',
          border: '1px solid var(--kv-emerald-border)',
          color: 'var(--kv-emerald)',
        }}
      >
        <Icon className="h-5 w-5" />
      </div>
      <h3 className="text-base font-semibold tracking-tight" style={{ color: 'var(--kv-text)' }}>
        {title}
      </h3>
      <p
        className="text-sm mt-1.5 max-w-md leading-relaxed"
        style={{ color: 'var(--kv-text-secondary)' }}
      >
        {description}
      </p>
      {(action || secondaryAction) && (
        <div className="mt-5 flex items-center justify-center gap-2.5 flex-wrap">
          {action}
          {secondaryAction}
        </div>
      )}
    </div>
  );
}
