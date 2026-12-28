import React, { useEffect, useState } from 'react';
import { Bell, Check, CheckCheck, Loader2, Trash2 } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import type { NotificationItem, NotificationsPage as NotificationsPageResponse } from '../lib/types';
import { formatDateTime } from '../lib/iocUtils';
import { Pagination } from '../components/Pagination';
import { useToast } from '../components/Toast';

export const NotificationsPage: React.FC = () => {
  const toast = useToast();
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [data, setData] = useState<NotificationsPageResponse>({
    items: [],
    unreadCount: 0,
    page: 1,
    size: 20,
    total: 0,
    totalPages: 1,
  });
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.get<NotificationsPageResponse>('/notifications', {
        params: { unreadOnly, page, size },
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
  }, [unreadOnly, page, size]);

  const handleMarkRead = async (n: NotificationItem) => {
    try {
      await api.put(`/notifications/${n.id}/read`);
      toast.success('Đã đánh dấu đã đọc.');
      void load();
    } catch (err) {
      const status = (err as { response?: { status?: number } })?.response?.status;
      if (status === 403) {
        toast.warning(
          extractErrorMessage(err, 'Thông báo toàn hệ thống (broadcast) chỉ quản trị viên mới có thể chỉnh sửa.')
        );
      } else {
        toast.error(extractErrorMessage(err));
      }
    }
  };

  const handleMarkAll = async () => {
    try {
      const { data: res } = await api.put<{ updated: number }>('/notifications/read-all');
      toast.success(`Đã đánh dấu ${res.updated ?? 0} thông báo là đã đọc.`);
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleDelete = async (n: NotificationItem) => {
    try {
      await api.delete(`/notifications/${n.id}`);
      toast.info('Đã xóa thông báo.');
      void load();
    } catch (err) {
      const status = (err as { response?: { status?: number } })?.response?.status;
      if (status === 403) {
        toast.warning(
          extractErrorMessage(err, 'Bạn không có quyền xóa thông báo broadcast hoặc của người dùng khác (403).')
        );
      } else {
        toast.error(extractErrorMessage(err));
      }
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-5 animate-fade-in">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Thông báo & Cảnh báo</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Còn <strong className="font-mono text-cyan-300">{data.unreadCount}</strong> thông báo chưa đọc
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-lg border border-border bg-panel p-0.5 text-xs">
            <button
              type="button"
              onClick={() => { setUnreadOnly(false); setPage(1); }}
              className={`px-3 py-1.5 rounded-md font-medium ${!unreadOnly ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400'}`}
            >
              Tất cả
            </button>
            <button
              type="button"
              onClick={() => { setUnreadOnly(true); setPage(1); }}
              className={`px-3 py-1.5 rounded-md font-medium ${unreadOnly ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400'}`}
            >
              Chưa đọc
            </button>
          </div>
          <button type="button" onClick={() => void handleMarkAll()} className="soc-btn-secondary text-xs">
            <CheckCheck className="h-3.5 w-3.5" />
            Đọc tất cả
          </button>
        </div>
      </div>

      <div className="soc-card overflow-hidden">
        {loading ? (
          <div className="py-12 text-center text-slate-400 text-sm">
            <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
            Đang tải thông báo...
          </div>
        ) : data.items.length === 0 ? (
          <div className="py-14 text-center text-slate-500 space-y-2">
            <Bell className="h-8 w-8 mx-auto opacity-40" />
            <p className="text-sm">Không có thông báo nào.</p>
          </div>
        ) : (
          <div className="divide-y divide-border/70">
            {data.items.map((n) => (
              <div
                key={n.id}
                className={`p-4 flex items-start justify-between gap-4 transition ${
                  n.isRead ? 'opacity-75' : 'bg-cyan-500/5'
                }`}
              >
                <div className="space-y-1 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    {!n.isRead && <span className="h-2 w-2 rounded-full bg-cyan-400 shrink-0" />}
                    <span className="text-sm font-semibold text-white">{n.title}</span>
                    {n.isBroadcast && (
                      <span className="rounded border border-indigo-500/35 bg-indigo-500/15 px-1.5 py-0.5 text-[10px] font-mono text-indigo-300">
                        BROADCAST
                      </span>
                    )}
                    <span className="text-[11px] text-slate-500">{formatDateTime(n.createdAt)}</span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed whitespace-pre-wrap break-words">
                    {n.message}
                  </p>
                </div>

                <div className="flex items-center gap-1 shrink-0">
                  {!n.isRead && (
                    <button
                      type="button"
                      onClick={() => void handleMarkRead(n)}
                      className="soc-btn-ghost p-1.5 text-cyan-400"
                      title="Đánh dấu đã đọc"
                    >
                      <Check className="h-4 w-4" />
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void handleDelete(n)}
                    className="soc-btn-ghost p-1.5 text-slate-400 hover:text-rose-400"
                    title="Xóa thông báo"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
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
