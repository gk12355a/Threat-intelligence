import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Loader2, Plus, Search } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import type { CaseItem, CasePriority, PageResponse } from '../lib/types';
import { formatRelativeTime } from '../lib/iocUtils';
import { StatusBadge } from '../components/StatusBadge';
import { Pagination } from '../components/Pagination';
import { Modal } from '../components/Modal';
import { useToast } from '../components/Toast';

export const CasesPage: React.FC = () => {
  const navigate = useNavigate();
  const toast = useToast();

  const [q, setQ] = useState('');
  const [status, setStatus] = useState('');
  const [priority, setPriority] = useState('');
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(15);

  const [data, setData] = useState<PageResponse<CaseItem>>({
    items: [],
    page: 1,
    size: 15,
    total: 0,
    totalPages: 1,
  });
  const [loading, setLoading] = useState(true);

  const [createOpen, setCreateOpen] = useState(false);
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [newPriority, setNewPriority] = useState<CasePriority>('MEDIUM');
  const [creating, setCreating] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.get<PageResponse<CaseItem>>('/cases', {
        params: {
          page,
          size,
          q: q.trim() || undefined,
          status: status || undefined,
          priority: priority || undefined,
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
  }, [page, size, status, priority]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) {
      toast.warning('Vui lòng nhập tiêu đề Case.');
      return;
    }
    setCreating(true);
    try {
      const { data: created } = await api.post<CaseItem>('/cases', {
        title: title.trim(),
        description: description.trim(),
        priority: newPriority,
      });
      toast.success(`Đã tạo Case #${created.id}.`);
      setCreateOpen(false);
      setTitle('');
      setDescription('');
      navigate(`/cases/${created.id}`);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="space-y-5 animate-fade-in">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Case điều tra</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Gom nhóm IOC liên quan, ghi chú dòng thời gian, sinh rule và xuất gói STIX 2.1
          </p>
        </div>
        <button type="button" onClick={() => setCreateOpen(true)} className="soc-btn-primary text-xs">
          <Plus className="h-3.5 w-3.5" />
          Tạo Case mới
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
            placeholder="Tìm tiêu đề hoặc mô tả Case..."
            className="soc-input pl-9 text-xs"
          />
        </div>
        <select value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} className="soc-select text-xs">
          <option value="">Tất cả trạng thái</option>
          <option value="OPEN">Đang mở (OPEN)</option>
          <option value="INVESTIGATING">Đang điều tra</option>
          <option value="CLOSED">Đã đóng (CLOSED)</option>
        </select>
        <select value={priority} onChange={(e) => { setPriority(e.target.value); setPage(1); }} className="soc-select text-xs">
          <option value="">Tất cả mức độ</option>
          <option value="CRITICAL">Nghiêm trọng</option>
          <option value="HIGH">Cao</option>
          <option value="MEDIUM">Trung bình</option>
          <option value="LOW">Thấp</option>
        </select>
        <button type="submit" className="soc-btn-secondary text-xs">Tìm</button>
      </form>

      <div className="soc-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr>
                <th className="soc-th">ID</th>
                <th className="soc-th">Tiêu đề</th>
                <th className="soc-th">Trạng thái</th>
                <th className="soc-th">Ưu tiên</th>
                <th className="soc-th">IOC / Ghi chú</th>
                <th className="soc-th">Phụ trách</th>
                <th className="soc-th">Cập nhật</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={7} className="soc-td text-center py-10 text-slate-400">
                    <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
                    Đang tải danh sách Case...
                  </td>
                </tr>
              ) : data.items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="soc-td text-center py-10 text-slate-500">
                    Chưa có Case điều tra nào.
                  </td>
                </tr>
              ) : (
                data.items.map((c) => (
                  <tr
                    key={c.id}
                    onClick={() => navigate(`/cases/${c.id}`)}
                    className="hover:bg-slate-800/45 cursor-pointer transition"
                  >
                    <td className="soc-td font-mono text-cyan-300">#{c.id}</td>
                    <td className="soc-td font-medium text-white max-w-sm truncate">{c.title}</td>
                    <td className="soc-td"><StatusBadge status={c.status} /></td>
                    <td className="soc-td"><StatusBadge status={c.priority} /></td>
                    <td className="soc-td font-mono text-xs text-slate-300">
                      {c.iocCount ?? 0} IOC • {c.noteCount ?? 0} note
                    </td>
                    <td className="soc-td text-xs text-slate-300">
                      {c.ownerName || c.ownerUsername || '—'}
                    </td>
                    <td className="soc-td text-xs text-slate-400 whitespace-nowrap">
                      {formatRelativeTime(c.updatedAt || c.createdAt)}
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
          sizeOptions={[10, 15, 30]}
        />
      </div>

      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Tạo Case điều tra mới"
        footer={
          <>
            <button type="button" onClick={() => setCreateOpen(false)} className="soc-btn-secondary">Hủy</button>
            <button type="submit" form="create-case-form" disabled={creating} className="soc-btn-primary">
              {creating ? 'Đang tạo...' : 'Tạo Case'}
            </button>
          </>
        }
      >
        <form id="create-case-form" onSubmit={handleCreate} className="space-y-4">
          <div>
            <label className="soc-label">Tiêu đề Case</label>
            <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Ví dụ: Điều tra chiến dịch Phishing Q4" className="soc-input" required />
          </div>
          <div>
            <label className="soc-label">Mức độ ưu tiên</label>
            <select value={newPriority} onChange={(e) => setNewPriority(e.target.value as CasePriority)} className="soc-select w-full">
              <option value="LOW">Thấp (LOW)</option>
              <option value="MEDIUM">Trung bình (MEDIUM)</option>
              <option value="HIGH">Cao (HIGH)</option>
              <option value="CRITICAL">Nghiêm trọng (CRITICAL)</option>
            </select>
          </div>
          <div>
            <label className="soc-label">Mô tả</label>
            <textarea rows={4} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Bối cảnh phát hiện, phạm vi ảnh hưởng..." className="soc-input" />
          </div>
        </form>
      </Modal>
    </div>
  );
};
