import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';
import { RATE_LIMIT_EVENT } from '../lib/api';

export type ToastVariant = 'success' | 'error' | 'warning' | 'info';

interface ToastItem {
  id: number;
  variant: ToastVariant;
  title?: string;
  message: string;
  durationMs: number;
}

interface ToastContextValue {
  push: (variant: ToastVariant, message: string, title?: string, durationMs?: number) => void;
  success: (message: string, title?: string) => void;
  error: (message: string, title?: string) => void;
  warning: (message: string, title?: string) => void;
  info: (message: string, title?: string) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export const ToastProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const idCounter = useRef(1);
  const [rateLimitSec, setRateLimitSec] = useState(0);

  const dismiss = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const push = useCallback(
    (variant: ToastVariant, message: string, title?: string, durationMs = 4500) => {
      const id = idCounter.current++;
      setToasts((prev) => [...prev.slice(-4), { id, variant, message, title, durationMs }]);
      if (durationMs > 0) {
        window.setTimeout(() => dismiss(id), durationMs);
      }
    },
    [dismiss]
  );

  const success = useCallback((m: string, t?: string) => push('success', m, t, 3800), [push]);
  const error = useCallback((m: string, t?: string) => push('error', m, t, 6000), [push]);
  const warning = useCallback((m: string, t?: string) => push('warning', m, t, 5500), [push]);
  const info = useCallback((m: string, t?: string) => push('info', m, t, 4200), [push]);

  useEffect(() => {
    const handler = (ev: Event) => {
      const detail = (ev as CustomEvent<{ retryAfter: number; message: string }>).detail;
      if (detail?.retryAfter) {
        setRateLimitSec(detail.retryAfter);
      }
      warning(
        detail?.message || 'Đã đạt giới hạn tốc độ yêu cầu (429).',
        'Giới hạn tần suất (Rate Limit)'
      );
    };
    window.addEventListener(RATE_LIMIT_EVENT, handler);
    return () => window.removeEventListener(RATE_LIMIT_EVENT, handler);
  }, [warning]);

  useEffect(() => {
    if (rateLimitSec <= 0) return;
    const timer = window.setInterval(() => {
      setRateLimitSec((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [rateLimitSec]);

  const iconMap = {
    success: <CheckCircle2 className="h-5 w-5 text-emerald-400 shrink-0" />,
    error: <XCircle className="h-5 w-5 text-rose-400 shrink-0" />,
    warning: <AlertTriangle className="h-5 w-5 text-amber-400 shrink-0" />,
    info: <Info className="h-5 w-5 text-cyan-400 shrink-0" />,
  };

  const borderMap = {
    success: 'border-emerald-500/40',
    error: 'border-rose-500/40',
    warning: 'border-amber-500/40',
    info: 'border-cyan-500/40',
  };

  return (
    <ToastContext.Provider value={{ push, success, error, warning, info }}>
      {children}

      {rateLimitSec > 0 && (
        <div
          role="status"
          className="fixed bottom-4 left-1/2 -translate-x-1/2 z-[70] flex items-center gap-3 rounded-xl border border-amber-500/50 bg-slate-900/95 px-4 py-2.5 text-sm text-amber-200 shadow-2xl backdrop-blur"
        >
          <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0" />
          <span>
            Bạn đã gửi quá nhiều yêu cầu. Vui lòng chờ{' '}
            <strong className="font-mono text-amber-300">{rateLimitSec}s</strong> trước khi thử lại.
          </span>
        </div>
      )}

      <div
        aria-live="polite"
        className="fixed top-4 right-4 z-[80] flex flex-col gap-2.5 w-[calc(100vw-2rem)] max-w-sm pointer-events-none"
      >
        {toasts.map((toast) => (
          <div
            key={toast.id}
            className={`pointer-events-auto flex items-start gap-3 rounded-xl border ${borderMap[toast.variant]} bg-slate-900/95 p-3.5 shadow-2xl backdrop-blur animate-slide-up`}
          >
            {iconMap[toast.variant]}
            <div className="min-w-0 flex-1">
              {toast.title && (
                <div className="text-xs font-semibold uppercase tracking-wide text-slate-200 mb-0.5">
                  {toast.title}
                </div>
              )}
              <div className="text-sm text-slate-200 break-words leading-snug">{toast.message}</div>
            </div>
            <button
              type="button"
              onClick={() => dismiss(toast.id)}
              aria-label="Đóng thông báo"
              className="rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-white transition"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
};

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used within ToastProvider');
  return ctx;
}
