import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Loader2, Search, Trash2 } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import type { HistoryItem, PageResponse } from '../lib/types';
import { formatDateTime } from '../lib/iocUtils';
import { IocTypeBadge } from '../components/IocTypeBadge';
import { VerdictBadge } from '../components/VerdictBadge';
import { StatusBadge } from '../components/StatusBadge';
import { Pagination } from '../components/Pagination';
import { ConfirmModal } from '../components/ConfirmModal';
import { useToast } from '../components/Toast';

export const HistoryPage: React.FC = () => {
  const navigate = useNavigate();
  const toast = useToast();

  const [q, setQ] = useState('');
  const [type, setType] = useState('');
  const [verdict, setVerdict] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);

  const [data, setData] = useState<PageResponse<HistoryItem>>({
    items: [],
    page: 1,
    size: 20,
    total: 0,
    totalPages: 1,
  });
  const [loading, setLoading] = useState(true);
  const [deleteTarget, setDeleteTarget] = useState<HistoryItem | null>(null);
  const [clearAllOpen, setClearAllOpen] = useState(false);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.get<PageResponse<HistoryItem>>('/history', {
        params: {
          page,
          size,
          q: q.trim() || undefined,
          type: type || undefined,
          verdict: verdict || undefined,
          from: from || undefined,
          to: to || undefined,
        },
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
  }, [page, size, type, verdict, from, to]);

  const handleDeleteOne = async () => {
    if (!deleteTarget) return;
    setBusy(true);
    try {
      await api.delete(`/history/${deleteTarget.id}`);
      toast.success('Đã xóa mục lịch sử.');
      setDeleteTarget(null);
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleClearAll = async () => {
    setBusy(true);
    try {
      const { data: res } = await api.delete<{ deleted: number }>('/history');
      toast.success(`Đã xóa toàn bộ ${res.deleted ?? ''} mục lịch sử.`);
      setClearAllOpen(false);
      setPage(1);
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5 animate-fade-in">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Lịch sử tra cứu cá nhân</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Chỉ hiển thị các lượt tra cứu của tài khoản hiện tại
          </p>
        </div>
        <button
          type="button"
          disabled={data.total === 0}
          onClick={() => setClearAllOpen(true)}
          className="soc-btn-danger text-xs"
        >
          <Trash2 className="h-3.5 w-3.5" />
          Xóa toàn bộ
        </button>
      </div>

      <form
        onSubmit={(e) => { e.preventDefault(); setPage(1); void load(); }}
        className="soc-card p-3.5 flex flex-wrap items-center gap-2.5"
      >
        <div className="relative flex-1 min-w-[200px]">
          <Search className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Tìm IOC trong lịch sử..."
            className="soc-input pl-9 text-xs font-mono"
          />
        </div>
        <select value={type} onChange={(e) => { setType(e.target.value); setPage(1); }} className="soc-select text-xs">
          <option value="">Tất cả loại</option>
          {['IPV4', 'IPV6', 'DOMAIN', 'URL', 'MD5', 'SHA1', 'SHA256', 'EMAIL'].map((t) => (
            <option key={t} value={t}>{t}</option>
          ))}
        </select>
        <select value={verdict} onChange={(e) => { setVerdict(e.target.value); setPage(1); }} className="soc-select text-xs">
          <option value="">Tất cả phán quyết</option>
          <option value="MALICIOUS">MALICIOUS</option>
          <option value="SUSPICIOUS">SUSPICIOUS</option>
          <option value="BENIGN">BENIGN</option>
          <option value="UNKNOWN">UNKNOWN</option>
        </select>
        <input type="date" value={from} onChange={(e) => { setFrom(e.target.value); setPage(1); }} className="soc-input text-xs w-auto" />
        <input type="date" value={to} onChange={(e) => { setTo(e.target.value); setPage(1); }} className="soc-input text-xs w-auto" />
        <button type="submit" className="soc-btn-secondary text-xs">Lọc</button>
      </form>

      <div className="soc-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr>
                <th className="soc-th">Giá trị IOC (Defanged)</th>
                <th className="soc-th">Loại</th>
                <th className="soc-th">Phán quyết</th>
                <th className="soc-th">Điểm</th>
                <th className="soc-th">Cache</th>
                <th className="soc-th">Thời gian</th>
                <th className="soc-th text-right">Xóa</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={7} className="soc-td text-center py-10 text-slate-400">
                    <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
                    Đang tải lịch sử...
                  </td>
                </tr>
              ) : data.items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="soc-td text-center py-10 text-slate-500">
                    Chưa có lịch sử tra cứu.
                  </td>
                </tr>
              ) : (
                data.items.map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => { if (item.iocId) navigate(`/iocs/${item.iocId}`); }}
                    className={item.iocId ? 'hover:bg-slate-800/45 cursor-pointer' : ''}
                  >
                    <td className="soc-td font-mono text-xs text-cyan-200 max-w-xs truncate">
                      {item.defangedValue || item.value}
                    </td>
                    <td className="soc-td">{item.type ? <IocTypeBadge type={item.type} /> : '—'}</td>
                    <td className="soc-td">{item.verdict ? <VerdictBadge verdict={item.verdict} /> : '—'}</td>
                    <td className="soc-td font-mono text-xs font-semibold">
                      {item.riskScore !== null && item.riskScore !== undefined ? item.riskScore : 'N/A'}
                    </td>
                    <td className="soc-td">
                      {item.cacheHit ? <StatusBadge status="CACHED" mono /> : <span className="text-xs text-slate-500">Fresh</span>}
                    </td>
                    <td className="soc-td text-xs text-slate-400 whitespace-nowrap">
                      {formatDateTime(item.lookedUpAt || item.createdAt)}
                    </td>
                    <td className="soc-td text-right" onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        onClick={() => setDeleteTarget(item)}
                        className="soc-btn-ghost p-1.5 text-slate-400 hover:text-rose-400"
                        title="Xóa mục này"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))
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

      <ConfirmModal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => void handleDeleteOne()}
        title="Xóa mục lịch sử"
        message={
          <span>
            Bạn muốn xóa lượt tra cứu{' '}
            <code className="font-mono text-cyan-300">{deleteTarget?.defangedValue || deleteTarget?.value}</code>?
          </span>
        }
        loading={busy}
      />

      <ConfirmModal
        open={clearAllOpen}
        onClose={() => setClearAllOpen(false)}
        onConfirm={() => void handleClearAll()}
        title="Xóa toàn bộ lịch sử"
        message="Toàn bộ lịch sử tra cứu cá nhân của bạn sẽ bị xóa vĩnh viễn. Tiếp tục?"
        confirmText="Xóa tất cả"
        loading={busy}
      />
    </div>
  );
};
