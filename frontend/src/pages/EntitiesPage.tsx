import React, { useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { Bug, Flag, Loader2, Pencil, Plus, Search, Trash2, Users, X } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import type { Entity, EntityDetail, EntityType, PageResponse } from '../lib/types';
import { Pagination } from '../components/Pagination';
import { Modal } from '../components/Modal';
import { ConfirmModal } from '../components/ConfirmModal';
import { VerdictBadge } from '../components/VerdictBadge';
import { IocTypeBadge } from '../components/IocTypeBadge';
import { useToast } from '../components/Toast';

const TYPE_META: Record<EntityType, { label: string; badge: string; icon: React.FC<{ className?: string }> }> = {
  MALWARE: { label: 'Malware', badge: 'bg-rose-500/15 text-rose-300 border-rose-500/35', icon: Bug },
  CAMPAIGN: { label: 'Campaign', badge: 'bg-amber-500/15 text-amber-300 border-amber-500/35', icon: Flag },
  ACTOR: { label: 'Actor', badge: 'bg-purple-500/15 text-purple-300 border-purple-500/35', icon: Users },
};

export const EntitiesPage: React.FC = () => {
  const { hasRole } = useAuth();
  const canEdit = hasRole('ANALYST', 'ADMIN');
  const navigate = useNavigate();
  const toast = useToast();
  const [searchParams] = useSearchParams();

  const [typeFilter, setTypeFilter] = useState<string>('');
  const [q, setQ] = useState('');
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(12);
  const [data, setData] = useState<PageResponse<Entity>>({
    items: [],
    page: 1,
    size: 12,
    total: 0,
    totalPages: 1,
  });
  const [loading, setLoading] = useState(true);

  const [selectedDetail, setSelectedDetail] = useState<EntityDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<Entity | null>(null);
  const [formType, setFormType] = useState<EntityType>('MALWARE');
  const [formName, setFormName] = useState('');
  const [formDesc, setFormDesc] = useState('');
  const [formAliases, setFormAliases] = useState('');
  const [saving, setSaving] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<Entity | null>(null);
  const [deleting, setDeleting] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.get<PageResponse<Entity>>('/entities', {
        params: { page, size, type: typeFilter || undefined, q: q.trim() || undefined },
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
  }, [page, size, typeFilter]);

  const openDetail = async (entityId: number) => {
    setDetailLoading(true);
    try {
      const res = await api.get<EntityDetail>(`/entities/${entityId}`);
      setSelectedDetail(res.data);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setDetailLoading(false);
    }
  };

  useEffect(() => {
    const focus = searchParams.get('focus');
    if (focus && /^\d+$/.test(focus)) {
      void openDetail(Number(focus));
    }
  }, [searchParams]);

  const openCreate = () => {
    setEditing(null);
    setFormType('MALWARE');
    setFormName('');
    setFormDesc('');
    setFormAliases('');
    setFormOpen(true);
  };

  const openEdit = (ent: Entity) => {
    setEditing(ent);
    setFormType(ent.type);
    setFormName(ent.name);
    setFormDesc(ent.description || '');
    setFormAliases(
      Array.isArray(ent.aliases) ? ent.aliases.join(', ') : ent.aliases || ''
    );
    setFormOpen(true);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!formName.trim()) {
      toast.warning('Vui lòng nhập tên thực thể.');
      return;
    }
    setSaving(true);
    const aliases = formAliases
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const payload = {
      type: formType,
      name: formName.trim(),
      description: formDesc.trim(),
      aliases,
    };
    try {
      if (editing) {
        await api.put(`/entities/${editing.id}`, payload);
        toast.success('Đã cập nhật thực thể.');
        if (selectedDetail?.id === editing.id) void openDetail(editing.id);
      } else {
        await api.post('/entities', payload);
        toast.success('Đã tạo thực thể mới.');
      }
      setFormOpen(false);
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.delete(`/entities/${deleteTarget.id}`);
      toast.success('Đã xóa thực thể (và dọn sạch liên kết FK an toàn).');
      if (selectedDetail?.id === deleteTarget.id) setSelectedDetail(null);
      setDeleteTarget(null);
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-5 animate-fade-in">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Thực thể Tình báo (CTI Entities)</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Quản lý danh mục Malware, Campaign và Threat Actor liên kết với IOC
          </p>
        </div>
        {canEdit && (
          <button type="button" onClick={openCreate} className="soc-btn-primary text-xs">
            <Plus className="h-3.5 w-3.5" />
            Thêm thực thể
          </button>
        )}
      </div>

      {/* Tabs + Search */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="inline-flex rounded-lg border border-border bg-panel p-0.5 text-xs">
          {[
            { key: '', label: 'Tất cả' },
            { key: 'MALWARE', label: 'Malware' },
            { key: 'CAMPAIGN', label: 'Campaign' },
            { key: 'ACTOR', label: 'Actor' },
          ].map((t) => (
            <button
              key={t.key}
              type="button"
              onClick={() => { setTypeFilter(t.key); setPage(1); }}
              className={`px-3.5 py-1.5 rounded-md font-medium transition ${
                typeFilter === t.key ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-white'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        <form onSubmit={(e) => { e.preventDefault(); setPage(1); void load(); }} className="flex gap-2">
          <div className="relative">
            <Search className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Tìm tên thực thể..."
              className="soc-input pl-9 text-xs w-60"
            />
          </div>
          <button type="submit" className="soc-btn-secondary text-xs">Tìm</button>
        </form>
      </div>

      {/* Content + Drawer */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5 items-start">
        <div className={selectedDetail || detailLoading ? 'xl:col-span-2 soc-card overflow-hidden' : 'xl:col-span-3 soc-card overflow-hidden'}>
          {loading ? (
            <div className="py-16 text-center text-slate-400 text-sm">
              <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
              Đang tải thực thể...
            </div>
          ) : data.items.length === 0 ? (
            <div className="py-16 text-center text-slate-500 text-sm">Chưa có thực thể nào.</div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 p-4">
              {data.items.map((ent) => {
                const meta = TYPE_META[ent.type] || TYPE_META.MALWARE;
                const Icon = meta.icon;
                const aliases = Array.isArray(ent.aliases)
                  ? ent.aliases
                  : typeof ent.aliases === 'string' && ent.aliases
                    ? ent.aliases.split(',').map((s) => s.trim())
                    : [];
                return (
                  <div
                    key={ent.id}
                    onClick={() => void openDetail(ent.id)}
                    className={`rounded-xl border p-4 cursor-pointer transition space-y-2.5 ${
                      selectedDetail?.id === ent.id
                        ? 'border-cyan-500/50 bg-cyan-500/5'
                        : 'border-border bg-surface/60 hover:border-border-strong'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <span className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase ${meta.badge}`}>
                          <Icon className="h-3 w-3" /> {meta.label}
                        </span>
                        <h3 className="text-base font-semibold text-white mt-1.5 truncate">{ent.name}</h3>
                      </div>
                      {canEdit && (
                        <div className="flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            onClick={() => openEdit(ent)}
                            className="soc-btn-ghost p-1.5 text-slate-400 hover:text-cyan-300"
                            title="Sửa"
                          >
                            <Pencil className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => setDeleteTarget(ent)}
                            className="soc-btn-ghost p-1.5 text-slate-400 hover:text-rose-400"
                            title="Xóa"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      )}
                    </div>
                    <p className="text-xs text-slate-400 line-clamp-2 min-h-[2rem]">
                      {ent.description || 'Chưa có mô tả chi tiết.'}
                    </p>
                    <div className="flex items-center justify-between text-[11px] pt-1 border-t border-border/50">
                      <span className="text-slate-500 truncate max-w-[70%]">
                        {aliases.length > 0 ? `Aliases: ${aliases.join(', ')}` : 'Không có bí danh'}
                      </span>
                      <span className="font-mono text-cyan-300">
                        {(ent as typeof ent & { linkedIocCount?: number }).linkedIocCount ?? ent.iocCount ?? 0} IOC
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          <Pagination
            page={data.page}
            size={data.size}
            total={data.total}
            totalPages={data.totalPages}
            onPageChange={setPage}
            onSizeChange={(s) => { setSize(s); setPage(1); }}
            sizeOptions={[12, 24, 48]}
          />
        </div>

        {/* Detail Drawer */}
        {(selectedDetail || detailLoading) && (
          <div className="soc-card p-5 space-y-4 sticky top-20">
            {detailLoading ? (
              <div className="py-12 text-center text-slate-400 text-sm">
                <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
                Đang tải chi tiết...
              </div>
            ) : selectedDetail ? (
              <>
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase ${(TYPE_META[selectedDetail.type] || TYPE_META.MALWARE).badge}`}>
                      {selectedDetail.type}
                    </span>
                    <h2 className="text-lg font-bold text-white mt-1.5">{selectedDetail.name}</h2>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedDetail(null)}
                    className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>

                <p className="text-xs text-slate-300 leading-relaxed">
                  {selectedDetail.description || 'Chưa có mô tả.'}
                </p>

                <div className="space-y-2 border-t border-border pt-3">
                  <div className="text-xs font-semibold text-white">
                    IOC liên kết ({selectedDetail.linkedIocs?.length || 0})
                  </div>
                  {(selectedDetail.linkedIocs || []).length === 0 ? (
                    <div className="text-xs text-slate-500">Chưa có IOC nào liên kết với thực thể này.</div>
                  ) : (
                    <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
                      {selectedDetail.linkedIocs.map((ioc) => (
                        <button
                          key={ioc.id}
                          type="button"
                          onClick={() => navigate(`/iocs/${ioc.id}`)}
                          className="w-full text-left rounded-lg border border-border bg-surface/70 hover:border-cyan-500/40 p-2.5 space-y-1.5 transition"
                        >
                          <div className="font-mono text-xs text-cyan-200 truncate">
                            {ioc.defangedValue || ioc.value}
                          </div>
                          <div className="flex items-center justify-between gap-2">
                            <IocTypeBadge type={ioc.type} />
                            <VerdictBadge verdict={ioc.verdict} />
                          </div>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </>
            ) : null}
          </div>
        )}
      </div>

      {/* Create/Edit Modal */}
      <Modal
        open={formOpen}
        onClose={() => setFormOpen(false)}
        title={editing ? `Chỉnh sửa thực thể: ${editing.name}` : 'Thêm thực thể CTI mới'}
        footer={
          <>
            <button type="button" onClick={() => setFormOpen(false)} className="soc-btn-secondary">Hủy</button>
            <button type="submit" form="entity-form" disabled={saving} className="soc-btn-primary">
              {saving ? 'Đang lưu...' : 'Lưu'}
            </button>
          </>
        }
      >
        <form id="entity-form" onSubmit={handleSave} className="space-y-4">
          <div>
            <label className="soc-label">Loại thực thể</label>
            <select value={formType} onChange={(e) => setFormType(e.target.value as EntityType)} className="soc-select w-full">
              <option value="MALWARE">MALWARE</option>
              <option value="CAMPAIGN">CAMPAIGN</option>
              <option value="ACTOR">ACTOR</option>
            </select>
          </div>
          <div>
            <label className="soc-label">Tên</label>
            <input value={formName} onChange={(e) => setFormName(e.target.value)} placeholder="Ví dụ: Emotet, APT29..." className="soc-input" required />
          </div>
          <div>
            <label className="soc-label">Mô tả</label>
            <textarea rows={3} value={formDesc} onChange={(e) => setFormDesc(e.target.value)} className="soc-input" placeholder="Tóm tắt hành vi, mục tiêu, TTP..." />
          </div>
          <div>
            <label className="soc-label">Bí danh / Aliases (phân cách bằng dấu phẩy)</label>
            <input value={formAliases} onChange={(e) => setFormAliases(e.target.value)} placeholder="Cozy Bear, Nobelium" className="soc-input" />
          </div>
        </form>
      </Modal>

      <ConfirmModal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => void handleDelete()}
        title="Xóa thực thể CTI (FK-safe)"
        message={
          <span>
            Xóa <strong className="text-white">{deleteTarget?.name}</strong> sẽ tự động gỡ bỏ các liên kết quan hệ với IOC (không xóa IOC gốc). Bạn chắc chắn?
          </span>
        }
        loading={deleting}
      />
    </div>
  );
};
