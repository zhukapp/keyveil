import { getActiveServerBaseUrl } from './api';

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const diffSec = Math.round((Date.now() - date.getTime()) / 1000);
  const absSec = Math.abs(diffSec);
  const future = diffSec < 0;

  const fmt = (n: number, unit: string) =>
    future ? `in ${n}${unit}` : `${n}${unit} ago`;

  if (absSec < 5) return future ? 'in a moment' : 'just now';
  if (absSec < 60) return fmt(absSec, 's');
  const mins = Math.round(absSec / 60);
  if (mins < 60) return fmt(mins, 'm');
  const hrs = Math.round(mins / 60);
  if (hrs < 24) return fmt(hrs, 'h');
  const days = Math.round(hrs / 24);
  if (days < 30) return fmt(days, 'd');
  return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  return `${mb.toFixed(mb >= 10 ? 0 : 1)} MB`;
}

export function formatNumber(n: number): string {
  return new Intl.NumberFormat().format(n);
}

export function shortHash(hash: string | null | undefined, len = 12): string {
  if (!hash) return '—';
  if (hash.length <= len) return hash;
  return `${hash.slice(0, len)}…`;
}

export function slugify(input: string): string {
  return input
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

export function parseCsvList(input: string): string[] {
  return input
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function getOrigin(): string {
  return getActiveServerBaseUrl();
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    const el = document.createElement('textarea');
    el.value = text;
    el.style.position = 'fixed';
    el.style.opacity = '0';
    document.body.appendChild(el);
    el.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(el);
    return ok;
  } catch {
    return false;
  }
}

export function downloadTextFile(filename: string, content: string, mime = 'text/plain;charset=utf-8'): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function buildMcpConfigSnippet(proxyUrl: string, token: string): string {
  const env: Record<string, string> = {
    KEYVEIL_URL: proxyUrl,
    KEYVEIL_TOKEN: token,
  };
  return JSON.stringify(
    {
      mcpServers: {
        keyveil: {
          command: 'npx',
          args: ['-y', '@keyveil/mcp'],
          env,
        },
      },
    },
    null,
    2,
  );
}
