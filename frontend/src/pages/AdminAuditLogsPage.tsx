import React, { useEffect, useState } from 'react';
import { Loader2, Search } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import type { AuditLog, PageResponse } from '../lib/types';
import { formatDateTime } from '../lib/iocUtils';
import { StatusBadge } from '../components/StatusBadge';
import { Pagination } from '../components/Pagination';
import { useToast } from '../components/Toast';

export const AdminAuditLogsPage: React.FC = () => {
  const toast = useToast();
  const [action, setAction] = useState('');
  const [status, setStatus] = useState('');
  const [actor, setActor] = useState('');
  const [q, setQ] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);

  const [data, setData] = useState<PageResponse<AuditLog>>({
    items: [],
    page: 1,
    size: 20,
    total: 0,
    totalPages: 1,
  });
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.get<PageResponse<AuditLog>>('/admin/audit-logs', {
        params: {
          page,
          size,
          action: action.trim() || undefined,
          status: status || undefined,
          actor: actor.trim() || undefined,
          q: q.trim() || undefined,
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
  }, [page, size, status, from, to]);

  const formatDetails = (details: AuditLog['details']): string => {
    if (!details) return '—';
    if (typeof details === 'string') return details;
    try {
      return JSON.stringify(details);
    } catch {
      return String(details);
    }
  };

  return (
    <div className="space-y-5 animate-fade-in">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">Nhật ký Kiểm toán (Audit Logs)</h1>
        <p className="text-sm text-slate-400 mt-0.5">
          Truy vết toàn bộ hành động bảo mật, quản trị và thay đổi dữ liệu kèm Correlation ID
        </p>
      </div>

      <form
        onSubmit={(e) => { e.preventDefault(); setPage(1); void load(); }}
        className="soc-card p-3.5 grid grid-cols-1 md:grid-cols-3 lg:grid-cols-6 gap-2.5"
      >
        <div className="relative lg:col-span-2">
          <Search className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Từ khóa, correlation ID, chi tiết..."
            className="soc-input pl-9 text-xs"
          />
        </div>
        <input value={action} onChange={(e) => setAction(e.target.value)} placeholder="Action (vd: LOGIN)" className="soc-input text-xs font-mono" />
        <input value={actor} onChange={(e) => setActor(e.target.value)} placeholder="Actor (username/email)" className="soc-input text-xs" />
        <select value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} className="soc-select text-xs">
          <option value="">Tất cả trạng thái</option>
          <option value="SUCCESS">SUCCESS</option>
          <option value="FAILED">FAILED</option>
        </select>
        <button type="submit" className="soc-btn-primary text-xs">Lọc</button>
        <div className="flex items-center gap-2 lg:col-span-2">
          <input type="date" value={from} onChange={(e) => { setFrom(e.target.value); setPage(1); }} className="soc-input text-xs" />
          <input type="date" value={to} onChange={(e) => { setTo(e.target.value); setPage(1); }} className="soc-input text-xs" />
        </div>
      </form>

      <div className="soc-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr>
                <th className="soc-th">Thời gian</th>
                <th className="soc-th">Actor</th>
                <th className="soc-th">Action</th>
                <th className="soc-th">Target</th>
                <th className="soc-th">Trạng thái</th>
                <th className="soc-th">IP</th>
                <th className="soc-th">Correlation ID</th>
                <th className="soc-th">Chi tiết</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={8} className="soc-td text-center py-10 text-slate-400">
                    <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
                    Đang tải nhật ký...
                  </td>
                </tr>
              ) : data.items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="soc-td text-center py-10 text-slate-500">Không có bản ghi phù hợp.</td>
                </tr>
              ) : (
                data.items.map((log) => (
                  <tr key={log.id} className="text-xs">
                    <td className="soc-td whitespace-nowrap text-slate-400">{formatDateTime(log.createdAt)}</td>
                    <td className="soc-td font-mono text-slate-200 whitespace-nowrap">
                      {log.actorUsername || log.actorEmail || (log.actorId ? `#${log.actorId}` : 'system')}
                    </td>
                    <td className="soc-td font-mono text-cyan-300 whitespace-nowrap">{log.action}</td>
                    <td className="soc-td font-mono text-slate-300 whitespace-nowrap">
                      {log.targetType ? `${log.targetType}${log.targetId ? `#${log.targetId}` : ''}` : '—'}
                    </td>
                    <td className="soc-td"><StatusBadge status={log.status} mono /></td>
                    <td className="soc-td font-mono text-slate-400 whitespace-nowrap">{log.ipAddress || '—'}</td>
                    <td className="soc-td font-mono text-[10px] text-slate-500 max-w-[140px] truncate" title={log.correlationId || ''}>
                      {log.correlationId || '—'}
                    </td>
                    <td className="soc-td font-mono text-[11px] text-slate-300 max-w-xs truncate" title={formatDetails(log.details)}>
                      {formatDetails(log.details)}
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
    </div>
  );
};
