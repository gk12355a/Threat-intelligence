import React, { useEffect, useState } from 'react';
import { Database, KeyRound, Loader2, Save } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import type { SourceConfig } from '../lib/types';
import { GlossaryTooltip } from '../components/GlossaryTooltip';
import { useToast } from '../components/Toast';

export const AdminSourcesPage: React.FC = () => {
  const toast = useToast();
  const [sources, setSources] = useState<SourceConfig[]>([]);
  const [loading, setLoading] = useState(true);
  const [savingId, setSavingId] = useState<number | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<{ items: SourceConfig[] }>('/admin/sources');
      setSources(data.items || []);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const updateLocal = (id: number, patch: Partial<SourceConfig>) => {
    setSources((prev) => prev.map((s) => (s.id === id ? { ...s, ...patch } : s)));
  };

  const handleSave = async (src: SourceConfig) => {
    setSavingId(src.id);
    try {
      const { data } = await api.put<SourceConfig>(`/admin/sources/${src.id}`, {
        enabled: src.enabled,
        mode: src.mode,
        timeoutMs: Number(src.timeoutMs),
        cacheTtlSec: Number(src.cacheTtlSec),
      });
      updateLocal(src.id, data);
      toast.success(`Đã lưu cấu hình nguồn ${src.displayName || src.source || src.name}.`);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setSavingId(null);
    }
  };

  return (
    <div className="space-y-5 animate-fade-in">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white flex items-center">
          Cấu hình Nguồn CTI
          <GlossaryTooltip termKey="MOCK_VS_LIVE" />
        </h1>
        <p className="text-sm text-slate-400 mt-0.5">
          Bật/tắt connector, chuyển chế độ MOCK/LIVE, điều chỉnh timeout & cache TTL. API key chỉ đọc từ biến môi trường (không bao giờ trả ra giao diện).
        </p>
      </div>

      {loading ? (
        <div className="soc-card py-14 text-center text-slate-400 text-sm">
          <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
          Đang tải cấu hình nguồn...
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {sources.map((src) => (
            <div key={src.id} className="soc-card p-5 space-y-4">
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-300">
                    <Database className="h-4 w-4" />
                  </div>
                  <div>
                    <h2 className="font-mono text-sm font-bold text-white">
                      {src.displayName || src.source || src.name}
                    </h2>
                    <div className="flex items-center gap-1.5 mt-0.5 text-[11px]">
                      <KeyRound className="h-3 w-3 text-slate-400" />
                      {src.hasApiKey ? (
                        <span className="text-emerald-300">Đã cấu hình biến môi trường</span>
                      ) : (
                        <span className="text-amber-300">Chưa có key — dùng Mock</span>
                      )}
                    </div>
                  </div>
                </div>

                <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={src.enabled}
                    onChange={(e) => updateLocal(src.id, { enabled: e.target.checked })}
                    className="rounded border-border bg-surface text-cyan-500 h-4 w-4"
                  />
                  {src.enabled ? 'Bật' : 'Tắt'}
                </label>
              </div>

              {src.description && <p className="text-xs text-slate-400">{src.description}</p>}

              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="soc-label">Chế độ</label>
                  <select
                    value={src.mode}
                    onChange={(e) => updateLocal(src.id, { mode: e.target.value })}
                    className="soc-select w-full text-xs font-mono"
                  >
                    <option value="MOCK">MOCK</option>
                    <option value="LIVE">LIVE</option>
                  </select>
                </div>
                <div>
                  <label className="soc-label">Timeout (ms)</label>
                  <input
                    type="number"
                    min={500}
                    max={30000}
                    step={500}
                    value={src.timeoutMs}
                    onChange={(e) => updateLocal(src.id, { timeoutMs: Number(e.target.value) })}
                    className="soc-input text-xs font-mono"
                  />
                </div>
                <div>
                  <label className="soc-label flex items-center">
                    TTL (s)
                    <GlossaryTooltip termKey="TTL" />
                  </label>
                  <input
                    type="number"
                    min={0}
                    max={86400}
                    step={60}
                    value={src.cacheTtlSec}
                    onChange={(e) => updateLocal(src.id, { cacheTtlSec: Number(e.target.value) })}
                    className="soc-input text-xs font-mono"
                  />
                </div>
              </div>

              <div className="flex justify-end pt-1 border-t border-border/50">
                <button
                  type="button"
                  disabled={savingId === src.id}
                  onClick={() => void handleSave(src)}
                  className="soc-btn-primary text-xs py-1.5"
                >
                  {savingId === src.id ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Save className="h-3.5 w-3.5" />
                  )}
                  Lưu cấu hình
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
