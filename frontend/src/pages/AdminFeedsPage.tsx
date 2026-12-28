import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  History,
  Loader2,
  Play,
  RefreshCw,
  RotateCcw,
  Settings2,
  Zap,
} from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import type { FeedConfig, FeedRun, PageResponse, QueueStatus } from '../lib/types';
import { formatDateTime } from '../lib/iocUtils';
import { StatusBadge } from '../components/StatusBadge';
import { Modal } from '../components/Modal';
import { Pagination } from '../components/Pagination';
import { GlossaryTooltip } from '../components/GlossaryTooltip';
import { useToast } from '../components/Toast';

export const AdminFeedsPage: React.FC = () => {
  const toast = useToast();
  const [feeds, setFeeds] = useState<FeedConfig[]>([]);
  const [queueStatus, setQueueStatus] = useState<QueueStatus | null>(null);
  const [loading, setLoading] = useState(true);

  const [editFeed, setEditFeed] = useState<FeedConfig | null>(null);
  const [editEnabled, setEditEnabled] = useState(true);
  const [editCron, setEditCron] = useState('');
  const [editError, setEditError] = useState<string | null>(null);
  const [savingFeed, setSavingFeed] = useState(false);

  const [runsFeed, setRunsFeed] = useState<FeedConfig | null>(null);
  const [runsPage, setRunsPage] = useState<PageResponse<FeedRun>>({
    items: [],
    page: 1,
    size: 10,
    total: 0,
    totalPages: 1,
  });
  const [loadingRuns, setLoadingRuns] = useState(false);
  const [dlqBusy, setDlqBusy] = useState(false);

  const loadAll = async () => {
    setLoading(true);
    try {
      const [feedsRes, queueRes] = await Promise.all([
        api.get<{ items: FeedConfig[] }>('/admin/feeds'),
        api.get<QueueStatus>('/admin/queues/status'),
      ]);
      setFeeds(feedsRes.data.items || []);
      setQueueStatus(queueRes.data);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const loadRuns = async (feed: FeedConfig, pageNum: number) => {
    setRunsFeed(feed);
    setLoadingRuns(true);
    try {
      const { data } = await api.get<PageResponse<FeedRun>>(`/admin/feeds/${feed.id}/runs`, {
        params: { page: pageNum, size: 10 },
      });
      setRunsPage(data);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoadingRuns(false);
    }
  };

  const handleSaveFeed = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editFeed) return;
    setEditError(null);
    setSavingFeed(true);
    try {
      await api.put(`/admin/feeds/${editFeed.id}`, {
        enabled: editEnabled,
        cronExpression: editCron.trim(),
      });
      toast.success(`Đã cập nhật feed ${editFeed.name}.`);
      setEditFeed(null);
      void loadAll();
    } catch (err) {
      setEditError(extractErrorMessage(err));
    } finally {
      setSavingFeed(false);
    }
  };

  const handleTrigger = async (feed: FeedConfig) => {
    try {
      const { data } = await api.post<{ queued: boolean; runId: number }>(
        `/admin/feeds/${feed.id}/trigger`
      );
      toast.success(`Đã xếp hàng chạy feed ${feed.name} (Run #${data.runId}).`);
      setTimeout(() => void loadAll(), 600);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleSimulateDlq = async () => {
    setDlqBusy(true);
    try {
      const { data } = await api.post<{ messageId: string }>('/admin/queues/dlq/simulate');
      toast.warning(`Đã giả lập lỗi đẩy vào DLQ (ID: ${data.messageId}).`);
      void loadAll();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setDlqBusy(false);
    }
  };

  const handleRequeue = async (messageId?: string) => {
    setDlqBusy(true);
    try {
      const { data } = await api.post<{ requeuedCount: number }>(
        '/admin/queues/dlq/requeue',
        messageId ? { messageId } : {}
      );
      toast.success(`Đã Requeue ${data.requeuedCount} thông điệp từ DLQ.`);
      void loadAll();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setDlqBusy(false);
    }
  };

  const queueEntries = queueStatus?.queues
    ? Array.isArray(queueStatus.queues)
      ? queueStatus.queues.map((q) => ({
          name: q.name,
          pending: q.depth ?? 0,
          processed: 0,
          retried: 0,
          deduplicated: 0,
        }))
      : Object.entries(queueStatus.queues).map(([name, val]) => {
          if (typeof val === 'number') {
            return { name, pending: val, processed: 0, retried: 0, deduplicated: 0 };
          }
          const stats = val as unknown as {
            pending?: number;
            processed?: number;
            retried?: number;
            deduplicated?: number;
          };
          return {
            name,
            pending: stats.pending ?? 0,
            processed: stats.processed ?? 0,
            retried: stats.retried ?? 0,
            deduplicated: stats.deduplicated ?? 0,
          };
        })
    : [];

  return (
    <div className="space-y-6 animate-fade-in">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white flex items-center">
            Feeds định kỳ & Hàng đợi / DLQ
            <GlossaryTooltip termKey="DLQ" />
          </h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Quản lý lịch cron thu thập IOC, chạy thủ công, theo dõi lịch sử và xử lý thông điệp lỗi (DLQ)
          </p>
        </div>
        <button type="button" onClick={() => void loadAll()} className="soc-btn-secondary text-xs">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Làm mới
        </button>
      </div>

      {/* Feeds Table */}
      <div className="soc-card overflow-hidden">
        <div className="px-5 py-3.5 border-b border-border bg-surface/60">
          <h2 className="text-sm font-semibold text-white">Cấu hình Threat Feeds</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr>
                <th className="soc-th">Feed</th>
                <th className="soc-th">Cron Schedule</th>
                <th className="soc-th">Trạng thái</th>
                <th className="soc-th">Lần chạy cuối</th>
                <th className="soc-th text-right">Thao tác</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={5} className="soc-td text-center py-8 text-slate-400">
                    <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
                    Đang tải...
                  </td>
                </tr>
              ) : feeds.length === 0 ? (
                <tr>
                  <td colSpan={5} className="soc-td text-center py-8 text-slate-500">Chưa có feed nào.</td>
                </tr>
              ) : (
                feeds.map((f) => (
                  <tr key={f.id}>
                    <td className="soc-td">
                      <div className="font-semibold text-white">{f.name}</div>
                      {f.description && <div className="text-[11px] text-slate-400">{f.description}</div>}
                    </td>
                    <td className="soc-td font-mono text-xs text-cyan-300">{f.cronExpression}</td>
                    <td className="soc-td">
                      <span
                        className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-medium ${
                          f.enabled
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                            : 'bg-slate-600/20 text-slate-400 border-slate-500/35'
                        }`}
                      >
                        {f.enabled ? 'Đang bật' : 'Đã tắt'}
                      </span>
                    </td>
                    <td className="soc-td text-xs text-slate-400">
                      <div>{formatDateTime(f.lastRunAt)}</div>
                      {f.lastStatus && (
                        <div className="mt-1">
                          <StatusBadge status={f.lastStatus} mono />
                        </div>
                      )}
                    </td>
                    <td className="soc-td text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => void handleTrigger(f)}
                          className="soc-btn-primary text-xs py-1 px-2.5"
                        >
                          <Play className="h-3 w-3" />
                          Chạy ngay
                        </button>
                        <button
                          type="button"
                          onClick={() => void loadRuns(f, 1)}
                          className="soc-btn-secondary text-xs py-1 px-2.5"
                          title="Lịch sử chạy"
                        >
                          <History className="h-3 w-3" />
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setEditFeed(f);
                            setEditEnabled(f.enabled);
                            setEditCron(f.cronExpression);
                            setEditError(null);
                          }}
                          className="soc-btn-secondary text-xs py-1 px-2.5"
                          title="Cấu hình cron"
                        >
                          <Settings2 className="h-3 w-3" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Queue / DLQ Monitor */}
      <div className="soc-card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 border-b border-border bg-surface/60">
          <div className="space-y-0.5">
            <h2 className="text-sm font-semibold text-white">Giám sát Hàng đợi & Dead-Letter Queue (DLQ)</h2>
            <p className="text-xs text-slate-400 font-mono">
              Active driver: <span className="text-cyan-300">{queueStatus?.driver || 'In-Memory Queue+DLQ'}</span>{' '}
              (RabbitMQ-ready / Kafka-ready)
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleSimulateDlq()}
              disabled={dlqBusy}
              className="soc-btn-secondary text-xs border-amber-500/40 text-amber-300 hover:bg-amber-500/15"
            >
              <Zap className="h-3.5 w-3.5" />
              Giả lập lỗi DLQ
            </button>
            <button
              type="button"
              onClick={() => void handleRequeue()}
              disabled={dlqBusy || !(queueStatus?.dlqCount)}
              className="soc-btn-primary text-xs"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Requeue tất cả ({queueStatus?.dlqCount ?? 0})
            </button>
          </div>
        </div>

        <div className="p-5 space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {queueEntries.map((q) => (
              <div key={q.name} className="rounded-xl border border-border bg-surface/70 p-3.5">
                <div className="text-[11px] font-mono text-cyan-300 truncate">{q.name}</div>
                <div className="grid grid-cols-4 gap-2 mt-2 text-center">
                  <div>
                    <div className="font-mono text-lg font-bold text-white">{q.pending}</div>
                    <div className="text-[10px] text-slate-400">Chờ</div>
                  </div>
                  <div>
                    <div className="font-mono text-lg font-bold text-emerald-300">{q.processed}</div>
                    <div className="text-[10px] text-slate-400">Xong</div>
                  </div>
                  <div>
                    <div className="font-mono text-lg font-bold text-amber-300">{q.retried}</div>
                    <div className="text-[10px] text-slate-400">Retry</div>
                  </div>
                  <div>
                    <div className="font-mono text-lg font-bold text-indigo-300">{q.deduplicated}</div>
                    <div className="text-[10px] text-slate-400">Khử trùng</div>
                  </div>
                </div>
              </div>
            ))}
            <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-3.5 flex flex-col justify-center">
              <div className="text-[11px] font-mono text-rose-300">DLQ Messages</div>
              <div className="font-mono text-2xl font-bold text-rose-200 mt-1">
                {queueStatus?.dlqCount ?? 0}
              </div>
            </div>
          </div>

          <div className="overflow-x-auto border border-border rounded-lg">
            <table className="w-full">
              <thead>
                <tr>
                  <th className="soc-th">Message ID</th>
                  <th className="soc-th">Queue / Topic</th>
                  <th className="soc-th">Lý do lỗi</th>
                  <th className="soc-th">Thử lại</th>
                  <th className="soc-th">Thời gian</th>
                  <th className="soc-th text-right">Hành động</th>
                </tr>
              </thead>
              <tbody>
                {(queueStatus?.dlqMessages || []).length === 0 ? (
                  <tr>
                    <td colSpan={6} className="soc-td text-center py-8 text-xs text-slate-500">
                      DLQ sạch — không có thông điệp lỗi nào. Nhấn &quot;Giả lập lỗi DLQ&quot; để kiểm thử kịch bản TC-FEED-02.
                    </td>
                  </tr>
                ) : (
                  queueStatus!.dlqMessages.map((msg) => (
                    <tr key={msg.id}>
                      <td className="soc-td font-mono text-xs text-cyan-300">{msg.id}</td>
                      <td className="soc-td font-mono text-xs text-slate-300">{msg.queue || msg.topic || 'default'}</td>
                      <td className="soc-td text-xs text-rose-300 max-w-xs truncate">{msg.reason || msg.error || '—'}</td>
                      <td className="soc-td font-mono text-xs">{msg.attempts ?? 3}</td>
                      <td className="soc-td text-xs text-slate-400 whitespace-nowrap">
                        {formatDateTime(msg.failedAt || msg.createdAt)}
                      </td>
                      <td className="soc-td text-right">
                        <button
                          type="button"
                          onClick={() => void handleRequeue(msg.id)}
                          disabled={dlqBusy}
                          className="soc-btn-secondary text-[11px] py-1 px-2.5"
                        >
                          <RotateCcw className="h-3 w-3" />
                          Requeue
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Edit Feed Modal */}
      <Modal
        open={Boolean(editFeed)}
        onClose={() => setEditFeed(null)}
        title={`Cấu hình Feed: ${editFeed?.name}`}
        size="sm"
        footer={
          <>
            <button type="button" onClick={() => setEditFeed(null)} className="soc-btn-secondary">Hủy</button>
            <button type="submit" form="edit-feed-form" disabled={savingFeed} className="soc-btn-primary">
              Lưu
            </button>
          </>
        }
      >
        <form id="edit-feed-form" onSubmit={handleSaveFeed} className="space-y-4">
          {editError && (
            <div className="flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-200">
              <AlertTriangle className="h-4 w-4 text-rose-400 shrink-0 mt-0.5" />
              <span>{editError}</span>
            </div>
          )}
          <label className="flex items-center gap-2 text-sm text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={editEnabled}
              onChange={(e) => setEditEnabled(e.target.checked)}
              className="rounded border-border bg-surface text-cyan-500"
            />
            Bật lịch chạy tự động
          </label>
          <div>
            <label className="soc-label">Biểu thức Cron (5 trường)</label>
            <input
              value={editCron}
              onChange={(e) => setEditCron(e.target.value)}
              placeholder="0 */6 * * *"
              className="soc-input font-mono"
            />
            <p className="text-[11px] text-slate-500 mt-1">Ví dụ: <code className="font-mono">0 */6 * * *</code> (mỗi 6 giờ). Backend sẽ từ chối cron sai định dạng với HTTP 400.</p>
          </div>
        </form>
      </Modal>

      {/* Feed Run History Modal */}
      <Modal
        open={Boolean(runsFeed)}
        onClose={() => setRunsFeed(null)}
        title={`Lịch sử chạy: ${runsFeed?.name}`}
        size="lg"
      >
        <div className="soc-card overflow-hidden border-border">
          <table className="w-full">
            <thead>
              <tr>
                <th className="soc-th">Run ID</th>
                <th className="soc-th">Trạng thái</th>
                <th className="soc-th">Mới</th>
                <th className="soc-th">Trùng (Idempotent)</th>
                <th className="soc-th">Lỗi</th>
                <th className="soc-th">Thời lượng</th>
                <th className="soc-th">Bắt đầu</th>
              </tr>
            </thead>
            <tbody>
              {loadingRuns ? (
                <tr>
                  <td colSpan={7} className="soc-td text-center py-8 text-slate-400">
                    <Loader2 className="h-4 w-4 animate-spin inline mr-2" /> Đang tải...
                  </td>
                </tr>
              ) : runsPage.items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="soc-td text-center py-8 text-slate-500">Chưa có lịch sử chạy.</td>
                </tr>
              ) : (
                runsPage.items.map((r) => {
                  const row = r as FeedRun & {
                    newCount?: number;
                    duplicateCount?: number;
                    errorCount?: number;
                    durationMs?: number;
                  };
                  return (
                    <tr key={row.id}>
                      <td className="soc-td font-mono text-xs">#{row.id}</td>
                      <td className="soc-td"><StatusBadge status={row.status} mono /></td>
                      <td className="soc-td font-mono text-xs text-emerald-300">
                        {row.newCount ?? row.ingestedCount ?? 0}
                      </td>
                      <td className="soc-td font-mono text-xs text-cyan-300">
                        {row.duplicateCount ?? 0}
                      </td>
                      <td className="soc-td font-mono text-xs text-rose-300">
                        {row.errorCount ?? 0}
                      </td>
                      <td className="soc-td font-mono text-xs text-slate-300">
                        {row.durationMs !== undefined ? `${row.durationMs}ms` : '—'}
                      </td>
                      <td className="soc-td text-xs text-slate-400">
                        {formatDateTime(row.startedAt || row.createdAt)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
          {runsFeed && (
            <Pagination
              page={runsPage.page}
              size={runsPage.size}
              total={runsPage.total}
              totalPages={runsPage.totalPages}
              onPageChange={(p) => void loadRuns(runsFeed, p)}
            />
          )}
        </div>
      </Modal>
    </div>
  );
};
