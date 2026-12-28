import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ArrowDownRight,
  ArrowUpRight,
  Loader2,
  Play,
  Settings2,
  Trash2,
} from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import type { PageResponse, WatchlistItem } from '../lib/types';
import { formatRelativeTime } from '../lib/iocUtils';
import { IocTypeBadge } from '../components/IocTypeBadge';
import { VerdictBadge } from '../components/VerdictBadge';
import { Pagination } from '../components/Pagination';
import { Modal } from '../components/Modal';
import { useToast } from '../components/Toast';

export const WatchlistPage: React.FC = () => {
  const navigate = useNavigate();
  const toast = useToast();

  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [data, setData] = useState<PageResponse<WatchlistItem>>({
    items: [],
    page: 1,
    size: 20,
    total: 0,
    totalPages: 1,
  });
  const [loading, setLoading] = useState(true);
  const [checking, setChecking] = useState(false);

  const [editItem, setEditItem] = useState<WatchlistItem | null>(null);
  const [threshold, setThreshold] = useState(10);
  const [notifyVerdict, setNotifyVerdict] = useState(true);
  const [saving, setSaving] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.get<PageResponse<WatchlistItem>>('/watchlist', {
        params: { page, size },
      });
      setData(res.data);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, [page, size]);

  const handleCheckNow = async () => {
    setChecking(true);
    try {
      const { data: res } = await api.post<{ checked: number; alertsCreated: number }>(
        '/watchlist/check-now'
      );
      toast.success(`Đã kiểm tra ${res.checked} IOC — tạo ${res.alertsCreated} cảnh báo mới.`);
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setChecking(false);
    }
  };

  const openEdit = (item: WatchlistItem) => {
    setEditItem(item);
    setThreshold(item.scoreDeltaThreshold ?? 10);
    setNotifyVerdict(Boolean(item.notifyOnVerdictChange));
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editItem) return;
    setSaving(true);
    try {
      await api.put(`/watchlist/${editItem.iocId}`, {
        scoreDeltaThreshold: Math.max(1, Math.min(100, Number(threshold))),
        notifyOnVerdictChange: notifyVerdict,
      });
      toast.success('Đã cập nhật ngưỡng cảnh báo.');
      setEditItem(null);
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleUnwatch = async (iocId: number) => {
    try {
      await api.delete(`/watchlist/${iocId}`);
      toast.info('Đã bỏ theo dõi IOC.');
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  return (
    <div className="space-y-5 animate-fade-in">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Watchlist theo dõi IOC</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Tự động phát cảnh báo khi điểm rủi ro biến động vượt ngưỡng hoặc đổi phán quyết
          </p>
        </div>
        <button
          type="button"
          onClick={() => void handleCheckNow()}
          disabled={checking}
          className="soc-btn-primary text-xs"
        >
          {checking ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
          Kiểm tra ngay
        </button>
      </div>

      <div className="soc-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr>
                <th className="soc-th">IOC (Defanged)</th>
                <th className="soc-th">Loại</th>
                <th className="soc-th">Phán quyết</th>
                <th className="soc-th">Điểm hiện tại</th>
                <th className="soc-th">Điểm trước / Delta</th>
                <th className="soc-th">Ngưỡng</th>
                <th className="soc-th">Kiểm tra cuối</th>
                <th className="soc-th text-right">Thao tác</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={8} className="soc-td text-center py-10 text-slate-400">
                    <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
                    Đang tải Watchlist...
                  </td>
                </tr>
              ) : data.items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="soc-td text-center py-10 text-slate-500">
                    Watchlist trống. Mở chi tiết một IOC và nhấn Watch để theo dõi.
                  </td>
                </tr>
              ) : (
                data.items.map((w) => {
                  const raw = w as WatchlistItem & {
                    iocType?: WatchlistItem['type'];
                    currentVerdict?: WatchlistItem['verdict'];
                    iocValue?: string;
                  };
                  const val = raw.defangedValue || raw.ioc?.defangedValue || raw.iocValue || raw.value || raw.ioc?.value || `#${raw.iocId}`;
                  const type = raw.iocType || raw.type || raw.ioc?.type;
                  const verdict = raw.currentVerdict || raw.verdict || raw.ioc?.verdict;
                  const current = raw.currentScore ?? raw.riskScore ?? raw.ioc?.riskScore ?? null;
                  const prev = w.lastScore ?? null;
                  const delta = current !== null && prev !== null ? current - prev : null;

                  return (
                    <tr
                      key={w.iocId}
                      onClick={() => navigate(`/iocs/${w.iocId}`)}
                      className="hover:bg-slate-800/45 cursor-pointer"
                    >
                      <td className="soc-td font-mono text-xs text-cyan-200 max-w-xs truncate">{val}</td>
                      <td className="soc-td">{type ? <IocTypeBadge type={type} /> : '—'}</td>
                      <td className="soc-td">{verdict ? <VerdictBadge verdict={verdict} /> : '—'}</td>
                      <td className="soc-td font-mono font-semibold text-white">
                        {current !== null ? current : 'N/A'}
                      </td>
                      <td className="soc-td font-mono text-xs">
                        <span className="text-slate-400">{prev !== null ? prev : '—'}</span>
                        {delta !== null && delta !== 0 && (
                          <span
                            className={`ml-2 inline-flex items-center gap-0.5 rounded px-1.5 py-0.5 text-[11px] font-semibold ${
                              delta > 0
                                ? 'bg-rose-500/15 text-rose-300'
                                : 'bg-emerald-500/15 text-emerald-300'
                            }`}
                          >
                            {delta > 0 ? (
                              <ArrowUpRight className="h-3 w-3" />
                            ) : (
                              <ArrowDownRight className="h-3 w-3" />
                            )}
                            {delta > 0 ? `+${delta}` : delta}
                          </span>
                        )}
                      </td>
                      <td className="soc-td text-xs text-slate-300">
                        <span className="font-mono">Δ≥{w.scoreDeltaThreshold}</span>
                        {w.notifyOnVerdictChange && (
                          <span className="ml-1.5 text-[10px] text-cyan-400">+verdict</span>
                        )}
                      </td>
                      <td className="soc-td text-xs text-slate-400 whitespace-nowrap">
                        {formatRelativeTime(w.lastCheckedAt)}
                      </td>
                      <td className="soc-td text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                        <button
                          type="button"
                          onClick={() => openEdit(w)}
                          className="soc-btn-ghost p-1.5 text-slate-400 hover:text-cyan-300"
                          title="Cấu hình ngưỡng"
                        >
                          <Settings2 className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleUnwatch(w.iocId)}
                          className="soc-btn-ghost p-1.5 text-slate-400 hover:text-rose-400"
                          title="Bỏ theo dõi"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        <Pagination
          page={data.page}
          size={data.size}
          total={data.total}
          totalPages={data.totalPages}
          onPageChange={setPage}
          onSizeChange={(s) => { setSize(s); setPage(1); }}
        />
      </div>

      <Modal
        open={Boolean(editItem)}
        onClose={() => setEditItem(null)}
        title="Cấu hình ngưỡng Watchlist"
        size="sm"
        footer={
          <>
            <button type="button" onClick={() => setEditItem(null)} className="soc-btn-secondary">Hủy</button>
            <button type="submit" form="watchlist-form" disabled={saving} className="soc-btn-primary">
              {saving ? 'Đang lưu...' : 'Lưu'}
            </button>
          </>
        }
      >
        <form id="watchlist-form" onSubmit={handleSaveEdit} className="space-y-4">
          <div>
            <label className="soc-label">Ngưỡng biến động điểm (1–100)</label>
            <input
              type="number"
              min={1}
              max={100}
              value={threshold}
              onChange={(e) => setThreshold(Number(e.target.value))}
              className="soc-input font-mono"
            />
          </div>
          <label className="flex items-center gap-2 text-sm text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={notifyVerdict}
              onChange={(e) => setNotifyVerdict(e.target.checked)}
              className="rounded border-border bg-surface text-cyan-500"
            />
            Thông báo khi đổi phán quyết (vd: UNKNOWN → MALICIOUS)
          </label>
        </form>
      </Modal>
    </div>
  );
};
