import { Download } from 'lucide-react';
import { CopyButton } from './CopyButton';
import { downloadTextFile } from '../lib/format';

interface CodeBlockProps {
  code: string;
  label?: string;
  downloadFilename?: string;
  maxHeightClass?: string;
}

export function CodeBlock({
  code,
  label,
  downloadFilename,
  maxHeightClass = 'max-h-80',
}: CodeBlockProps) {
  return (
    <div
      className="rounded-xl overflow-hidden border"
      style={{
        backgroundColor: 'var(--kv-code-bg)',
        borderColor: 'var(--kv-border-strong)',
      }}
    >
      <div
        className="flex items-center justify-between gap-2 px-3.5 py-2 border-b"
        style={{
          borderColor: 'rgba(148, 163, 184, 0.14)',
          backgroundColor: 'rgba(255, 255, 255, 0.025)',
        }}
      >
        <span className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
          {label ?? 'snippet'}
        </span>
        <div className="flex items-center gap-1.5">
          {downloadFilename && (
            <button
              type="button"
              onClick={() => downloadTextFile(downloadFilename, code)}
              className="inline-flex items-center gap-1 px-2 py-1 rounded-md text-xs font-medium text-slate-300 hover:text-white border border-slate-700 bg-slate-800/70"
            >
              <Download className="h-3.5 w-3.5" />
              Download
            </button>
          )}
          <CopyButton text={code} label="Copy" />
        </div>
      </div>
      <pre
        className={`p-3.5 text-xs font-mono leading-relaxed overflow-auto ${maxHeightClass}`}
        style={{ color: 'var(--kv-code-fg)' }}
      >
        <code>{code}</code>
      </pre>
    </div>
  );
}
