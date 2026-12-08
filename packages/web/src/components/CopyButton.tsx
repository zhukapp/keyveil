import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { copyToClipboard } from '../lib/format';
import { useToast } from './Toast';

interface CopyButtonProps {
  text: string;
  label?: string;
  toastMessage?: string;
  size?: 'xs' | 'sm';
  className?: string;
}

export function CopyButton({
  text,
  label,
  toastMessage = 'Copied to clipboard',
  size = 'xs',
  className = '',
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false);
  const { pushToast } = useToast();

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopied(true);
      pushToast(toastMessage, 'success');
      window.setTimeout(() => setCopied(false), 1800);
    } else {
      pushToast('Copy failed — please select and copy manually', 'error');
    }
  };

  const pad = size === 'xs' ? 'px-2 py-1 text-xs' : 'px-2.5 py-1.5 text-xs';

  return (
    <button
      type="button"
      onClick={handleCopy}
      className={`inline-flex items-center gap-1.5 rounded-md font-medium transition-colors ${pad} ${className}`}
      style={{
        backgroundColor: copied ? 'var(--kv-emerald-soft)' : 'var(--kv-surface-raised)',
        border: `1px solid ${copied ? 'var(--kv-emerald-border)' : 'var(--kv-border-strong)'}`,
        color: copied ? 'var(--kv-emerald)' : 'var(--kv-text-secondary)',
      }}
      title={label ? `Copy ${label}` : 'Copy'}
    >
      {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
      {label && <span>{copied ? 'Copied' : label}</span>}
    </button>
  );
}
