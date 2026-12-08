import { createContext, useCallback, useContext, useState, type ReactNode } from 'react';
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';

export type ToastVariant = 'success' | 'error' | 'warning' | 'info';

interface ToastItem {
  id: string;
  title: string;
  description?: string;
  variant: ToastVariant;
}

interface ToastContextValue {
  pushToast: (title: string, variant?: ToastVariant, description?: string) => void;
}

const ToastContext = createContext<ToastContextValue>({
  pushToast: () => {},
});

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);

  const dismiss = useCallback((id: string) => {
    setItems((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const pushToast = useCallback(
    (title: string, variant: ToastVariant = 'info', description?: string) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setItems((prev) => [...prev.slice(-4), { id, title, description, variant }]);
      window.setTimeout(() => {
        setItems((prev) => prev.filter((item) => item.id !== id));
      }, 4600);
    },
    [],
  );

  return (
    <ToastContext.Provider value={{ pushToast }}>
      {children}
      <div
        className="fixed bottom-5 right-5 z-50 flex flex-col gap-2.5 max-w-sm w-full pointer-events-none px-3 sm:px-0"
        role="status"
        aria-live="polite"
      >
        {items.map((item) => {
          const styles: Record<ToastVariant, { border: string; iconColor: string; Icon: typeof Info }> = {
            success: { border: 'var(--kv-emerald-border)', iconColor: 'var(--kv-emerald)', Icon: CheckCircle2 },
            error: { border: 'var(--kv-crimson-border)', iconColor: 'var(--kv-crimson)', Icon: XCircle },
            warning: { border: 'var(--kv-amber-border)', iconColor: 'var(--kv-amber)', Icon: AlertTriangle },
            info: { border: 'var(--kv-cyan-border)', iconColor: 'var(--kv-cyan)', Icon: Info },
          };
          const { border, iconColor, Icon } = styles[item.variant];
          return (
            <div
              key={item.id}
              className="pointer-events-auto kv-modal-in flex items-start gap-3 rounded-xl px-3.5 py-3 text-sm"
              style={{
                backgroundColor: 'var(--kv-surface)',
                border: `1px solid ${border}`,
                boxShadow: 'var(--kv-shadow)',
              }}
            >
              <Icon className="h-4 w-4 shrink-0 mt-0.5" style={{ color: iconColor }} />
              <div className="min-w-0 flex-1">
                <div className="font-medium leading-snug" style={{ color: 'var(--kv-text)' }}>
                  {item.title}
                </div>
                {item.description && (
                  <div className="text-xs mt-0.5 leading-relaxed" style={{ color: 'var(--kv-text-secondary)' }}>
                    {item.description}
                  </div>
                )}
              </div>
              <button
                type="button"
                onClick={() => dismiss(item.id)}
                className="p-0.5 rounded hover:opacity-80 shrink-0"
                style={{ color: 'var(--kv-text-muted)' }}
                aria-label="Dismiss notification"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  return useContext(ToastContext);
}
