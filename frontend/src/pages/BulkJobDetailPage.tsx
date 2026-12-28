import React, { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { ArrowLeft, Download, Loader2, RefreshCw, RotateCcw, Search } from 'lucide-react';
import { api, downloadApiFile, extractErrorMessage } from '../lib/api';
import type { BulkJob, BulkJobItem, PageResponse } from '../lib/types';
import { formatDateTime } from '../lib/iocUtils';
import { StatusBadge } from '../components/StatusBadge';
import { VerdictBadge } from '../components/VerdictBadge';
import { IocTypeBadge } from '../components/IocTypeBadge';
import { Pagination } from '../components/Pagination';
import { GlossaryTooltip } from '../components/GlossaryTooltip';
import { useToast } from '../components/Toast';

export const BulkJobDetailPage: React.FC = () => {
  const { id } = useParams();
  const navigate = useNavigate();
  const toast = useToast();

  const [job, setJob] = useState<BulkJob | null>(null);
  const [itemsPage, setItemsPage] = useState<PageResponse<BulkJobItem>>({
    items: [],
    page: 1,
    size: 20,
    total: 0,
    totalPages: 1,
  });
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [statusFilter, setStatusFilter] = useState('');
  const [verdictFilter, setVerdictFilter] = useState('');
  const [q, setQ] = useState('');
  const [loading, setLoading] = useState(true);
  const [retrying, setRetrying] = useState(false);

  const loadJobAndItems = async (silent = false) => {
    if (!id) return;
    if (!silent) setLoading(true);
    try {
      const [jobRes, itemsRes] = await Promise.all([
        api.get<BulkJob>(`/bulk-jobs/${id}`),
        api.get<PageResponse<BulkJobItem>>(`/bulk-jobs/${id}/items`, {
          params: {
            page,
            size,
            status: statusFilter || undefined,
            verdict: verdictFilter || undefined,
            q: q.trim() || undefined,
          },
        }),
      ]);
      setJob(jobRes.data);
      setItemsPage(itemsRes.data);
    } catch (err) {
      if (!silent) toast.error(extractErrorMessage(err));
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    void loadJobAndItems();
  }, [id, page, size, statusFilter, verdictFilter]);

  useEffect(() => {
    if (!job || !['PENDING', 'PROCESSING'].includes(job.status)) return;
    const t = window.setInterval(() => void loadJobAndItems(true), 3000);
    return () => window.clearInterval(t);
  }, [job?.status, page, size, statusFilter, verdictFilter, q]);

  const handleRetryFailed = async () => {
    if (!id) return;
    setRetrying(true);
    try {
      const { data } = await api.post<{ retriedCount: number; job: BulkJob }>(
        `/bulk-jobs/${id}/retry-failed`
      );
      setJob(data.job);
      toast.success(`Đã xếp lại ${data.retriedCount} dòng lỗi để thử lại.`);
      void loadJobAndItems(true);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setRetrying(false);
    }
  };

  const handleExport = async () => {
    if (!id) return;
    try {
      const name = await downloadApiFile(`/bulk-jobs/${id}/export`, `bulk-job-${id}-results.csv`);
      toast.success(`Đã tải xuống ${name}`);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const totalCount =
    (job as (BulkJob & { validRows?: number; totalRows?: number }) | null)?.validRows ??
    (job as (BulkJob & { totalRows?: number }) | null)?.totalRows ??
    job?.totalItems ??
    0;
  const processedCount =
    (job as (BulkJob & { processedCount?: number }) | null)?.processedCount ??
    job?.processedItems ??
    0;
  const failedCount =
    (job as (BulkJob & { failedCount?: number }) | null)?.failedCount ??
    job?.failedItems ??
    0;
  const pct =
    job && totalCount > 0
      ? Math.min(100, Math.round((processedCount / totalCount) * 100))
      : job?.status === 'COMPLETED'
        ? 100
        : 0;

  return (
    <div className="space-y-5 animate-fade-in">
      <Link to="/bulk" className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-cyan-300">
        <ArrowLeft className="h-3.5 w-3.5" />
        Quay lại Tra cứu hàng loạt
      </Link>

      <div className="soc-card p-5 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2.5 flex-wrap">
              <h1 className="text-xl font-bold text-white font-mono">
                Bulk Job #{id}
              </h1>
              {job && <StatusBadge status={job.status} />}
            </div>
            <p className="text-xs text-slate-400">
              Tệp: <span className="font-mono text-slate-200">{job?.filename || '—'}</span> • Tạo lúc:{' '}
              {formatDateTime(job?.createdAt)}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleRetryFailed()}
              disabled={retrying || !job || failedCount === 0}
              className="soc-btn-secondary text-xs"
            >
              <RotateCcw className={`h-3.5 w-3.5 ${retrying ? 'animate-spin' : ''}`} />
              Thử lại dòng lỗi
            </button>
            <div className="inline-flex items-center gap-1.5">
              <button type="button" onClick={() => void handleExport()} className="soc-btn-primary text-xs">
                <Download className="h-3.5 w-3.5" />
                Tải CSV kết quả
              </button>
              <GlossaryTooltip termKey="CSV_INJECTION" />
            </div>
          </div>
        </div>

        {job && (
          <div className="space-y-2">
            <div className="flex justify-between text-xs font-mono text-slate-300">
              <span>
                Đã xử lý: {processedCount} / {totalCount}
              </span>
              <span>{pct}%</span>
            </div>
            <div className="h-2.5 rounded-full bg-surface overflow-hidden">
              <div
                className={`h-full rounded-full transition-all ${
                  job.status === 'FAILED'
                    ? 'bg-rose-500'
                    : job.status === 'COMPLETED'
                      ? 'bg-emerald-500'
                      : 'bg-cyan-500'
                }`}
                style={{ width: `${pct}%` }}
              />
            </div>
          </div>
        )}
      </div>

      {/* Filters */}
      <div className="soc-card p-3 flex flex-wrap items-center gap-2.5">
        <form
          onSubmit={(e) => { e.preventDefault(); setPage(1); void loadJobAndItems(); }}
          className="relative flex-1 min-w-[200px]"
        >
          <Search className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Tìm IOC trong job..."
            className="soc-input pl-9 text-xs font-mono"
          />
        </form>
        <select value={statusFilter} onChange={(e) => { setStatusFilter(e.target.value); setPage(1); }} className="soc-select text-xs">
          <option value="">Tất cả trạng thái</option>
          <option value="OK">OK</option>
          <option value="ERROR">ERROR</option>
          <option value="TIMEOUT">TIMEOUT</option>
          <option value="PENDING">PENDING</option>
          <option value="SKIPPED">SKIPPED</option>
        </select>
        <select value={verdictFilter} onChange={(e) => { setVerdictFilter(e.target.value); setPage(1); }} className="soc-select text-xs">
          <option value="">Tất cả phán quyết</option>
          <option value="MALICIOUS">MALICIOUS</option>
          <option value="SUSPICIOUS">SUSPICIOUS</option>
          <option value="BENIGN">BENIGN</option>
          <option value="UNKNOWN">UNKNOWN</option>
        </select>
        <button type="button" onClick={() => void loadJobAndItems()} className="soc-btn-ghost text-xs">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      {/* Items Table */}
      <div className="soc-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr>
                <th className="soc-th">#</th>
                <th className="soc-th">Giá trị IOC (Defanged)</th>
                <th className="soc-th">Loại</th>
                <th className="soc-th">Trạng thái</th>
                <th className="soc-th">Phán quyết</th>
                <th className="soc-th">Điểm</th>
                <th className="soc-th">Ghi chú / Lỗi</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={7} className="soc-td text-center py-10 text-slate-400">
                    <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
                    Đang tải kết quả...
                  </td>
                </tr>
              ) : itemsPage.items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="soc-td text-center py-10 text-slate-500">
                    Không có dòng nào phù hợp.
                  </td>
                </tr>
              ) : (
                itemsPage.items.map((item, idx) => (
                  <tr
                    key={item.id}
                    onClick={() => { if (item.iocId) navigate(`/iocs/${item.iocId}`); }}
                    className={item.iocId ? 'hover:bg-slate-800/45 cursor-pointer' : ''}
                  >
                    <td className="soc-td font-mono text-xs text-slate-500">
                      {item.rowNumber ?? (page - 1) * size + idx + 1}
                    </td>
                    <td className="soc-td font-mono text-xs text-cyan-200 max-w-xs truncate">
                      {item.defangedValue || item.normalizedValue || item.rawValue}
                    </td>
                    <td className="soc-td">
                      {((item as BulkJobItem & { iocType?: BulkJobItem['type'] }).iocType || item.type) ? (
                        <IocTypeBadge type={((item as BulkJobItem & { iocType?: BulkJobItem['type'] }).iocType || item.type)!} />
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="soc-td">
                      <StatusBadge status={item.status} mono />
                    </td>
                    <td className="soc-td">
                      {item.verdict ? <VerdictBadge verdict={item.verdict} /> : <span className="text-slate-500">—</span>}
                    </td>
                    <td className="soc-td font-mono text-xs font-semibold">
                      {item.riskScore !== null && item.riskScore !== undefined ? item.riskScore : '—'}
                    </td>
                    <td className="soc-td text-xs text-rose-300 max-w-xs truncate">
                      {item.errorMessage || <span className="text-slate-500">—</span>}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        <Pagination
          page={itemsPage.page}
          size={itemsPage.size}
          total={itemsPage.total}
          totalPages={itemsPage.totalPages}
          onPageChange={setPage}
          onSizeChange={(s) => { setSize(s); setPage(1); }}
        />
      </div>
    </div>
  );
};
