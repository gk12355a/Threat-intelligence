import React, { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ArrowRight, Loader2, Search, Shield, X } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import type { IocSummary, PageResponse } from '../lib/types';
import { detectIocType, refangValue } from '../lib/iocUtils';
import { VerdictBadge } from './VerdictBadge';
import { IocTypeBadge } from './IocTypeBadge';
import { useToast } from './Toast';

interface CommandSearchModalProps {
  open: boolean;
  onClose: () => void;
}

export const CommandSearchModal: React.FC<CommandSearchModalProps> = ({ open, onClose }) => {
  const navigate = useNavigate();
  const toast = useToast();
  const inputRef = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<IocSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [lookingUp, setLookingUp] = useState(false);

  useEffect(() => {
    if (open) {
      setTimeout(() => inputRef.current?.focus(), 40);
    } else {
      setQuery('');
      setResults([]);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  useEffect(() => {
    if (!open) return;
    const trimmed = query.trim();
    if (!trimmed) {
      setResults([]);
      return;
    }
    const timer = window.setTimeout(async () => {
      setLoading(true);
      try {
        const { data } = await api.get<PageResponse<IocSummary>>('/iocs', {
          params: { q: refangValue(trimmed), size: 6, page: 1 },
        });
        setResults(data.items || []);
      } catch {
        setResults([]);
      } finally {
        setLoading(false);
      }
    }, 220);
    return () => window.clearTimeout(timer);
  }, [open, query]);

  if (!open) return null;

  const detected = query.trim() ? detectIocType(query) : null;

  const handleInstantLookup = async () => {
    const val = query.trim();
    if (!val) return;
    setLookingUp(true);
    try {
      const { data } = await api.post<{ id: number }>('/iocs/lookup', { value: val });
      onClose();
      navigate(`/iocs/${data.id}`);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLookingUp(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Tìm kiếm nhanh IOC"
      className="fixed inset-0 z-[70] flex items-start justify-center pt-[12vh] px-4 bg-slate-950/75 backdrop-blur-sm animate-fade-in"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-xl soc-card bg-panel border-border-strong overflow-hidden shadow-2xl animate-slide-up">
        <div className="flex items-center gap-3 px-4 py-3 border-b border-border">
          <Search className="h-4 w-4 text-cyan-400 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && query.trim()) {
                if (results.length > 0 && detected === 'UNKNOWN') {
                  onClose();
                  navigate(`/iocs/${results[0].id}`);
                } else {
                  void handleInstantLookup();
                }
              }
            }}
            placeholder="Nhập IP, domain, URL (có thể defang), SHA-256 hoặc từ khóa..."
            className="flex-1 bg-transparent text-sm text-white placeholder:text-slate-500 focus:outline-none font-mono"
          />
          {detected && detected !== 'UNKNOWN' && <IocTypeBadge type={detected} />}
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-80 overflow-y-auto p-2">
          {query.trim() && (
            <button
              type="button"
              onClick={handleInstantLookup}
              disabled={lookingUp}
              className="w-full flex items-center justify-between gap-3 rounded-lg px-3 py-2.5 text-left hover:bg-cyan-500/10 border border-transparent hover:border-cyan-500/30 transition mb-1"
            >
              <div className="flex items-center gap-2.5 min-w-0">
                {lookingUp ? (
                  <Loader2 className="h-4 w-4 text-cyan-400 animate-spin shrink-0" />
                ) : (
                  <Shield className="h-4 w-4 text-cyan-400 shrink-0" />
                )}
                <div className="min-w-0">
                  <div className="text-sm text-cyan-200 font-medium truncate">
                    Tra cứu trực tiếp IOC: <span className="font-mono">{query.trim()}</span>
                  </div>
                  <div className="text-[11px] text-slate-400">Nhấn Enter để gọi API đa nguồn CTI</div>
                </div>
              </div>
              <ArrowRight className="h-4 w-4 text-cyan-400 shrink-0" />
            </button>
          )}

          {loading && (
            <div className="flex items-center gap-2 px-3 py-4 text-xs text-slate-400">
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
              Đang tìm trong cơ sở dữ liệu nội bộ...
            </div>
          )}

          {!loading && results.length > 0 && (
            <div className="mt-1">
              <div className="px-3 py-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                IOC đã lưu trong hệ thống
              </div>
              {results.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    onClose();
                    navigate(`/iocs/${item.id}`);
                  }}
                  className="w-full flex items-center justify-between gap-3 rounded-lg px-3 py-2 text-left hover:bg-slate-800/70 transition"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <IocTypeBadge type={item.type} />
                    <span className="font-mono text-xs text-slate-200 truncate">
                      {item.defangedValue || item.value}
                    </span>
                  </div>
                  <VerdictBadge verdict={item.verdict} />
                </button>
              ))}
            </div>
          )}

          {!loading && query.trim() && results.length === 0 && (
            <div className="px-3 py-4 text-xs text-slate-500 text-center">
              Chưa có IOC trùng khớp trong DB nội bộ — chọn tra cứu trực tiếp ở trên.
            </div>
          )}

          {!query.trim() && (
            <div className="px-3 py-4 space-y-2 text-xs text-slate-400">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Điều hướng nhanh
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                {[
                  { label: 'Tra cứu IOC', path: '/lookup' },
                  { label: 'Trích xuất Log', path: '/extractor' },
                  { label: 'Tra cứu hàng loạt CSV', path: '/bulk' },
                  { label: 'Thực thể CTI', path: '/entities' },
                ].map((link) => (
                  <button
                    key={link.path}
                    type="button"
                    onClick={() => {
                      onClose();
                      navigate(link.path);
                    }}
                    className="rounded-lg border border-border bg-surface/60 px-3 py-2 text-left hover:border-cyan-500/40 hover:text-cyan-200 transition"
                  >
                    {link.label}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="flex items-center justify-between px-4 py-2 border-t border-border bg-surface/40 text-[10px] text-slate-500">
          <span>Gợi ý: nhấn <kbd className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-slate-300">Ctrl+K</kbd> bất cứ lúc nào</span>
          <span><kbd className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-slate-300">Esc</kbd> để đóng</span>
        </div>
      </div>
    </div>
  );
};
