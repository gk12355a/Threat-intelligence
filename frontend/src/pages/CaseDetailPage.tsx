import React, { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  Code2,
  Copy,
  Download,
  Loader2,
  MessageSquare,
  Pencil,
  Plus,
  Save,
  Trash2,
  X,
} from 'lucide-react';
import { api, downloadApiFile, extractErrorMessage } from '../lib/api';
import type {
  CaseDetail,
  CaseNote,
  CasePriority,
  CaseStatus,
  GeneratedRuleResponse,
  IocSummary,
  PageResponse,
  RuleType,
} from '../lib/types';
import { copyToClipboard, formatDateTime, safeDownloadText } from '../lib/iocUtils';
import { StatusBadge } from '../components/StatusBadge';
import { IocTypeBadge } from '../components/IocTypeBadge';
import { VerdictBadge } from '../components/VerdictBadge';
import { ConfirmModal } from '../components/ConfirmModal';
import { useToast } from '../components/Toast';

export const CaseDetailPage: React.FC = () => {
  const { id } = useParams();
  const navigate = useNavigate();
  const toast = useToast();

  const [detail, setDetail] = useState<CaseDetail | null>(null);
  const [loading, setLoading] = useState(true);

  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [status, setStatus] = useState<CaseStatus>('OPEN');
  const [priority, setPriority] = useState<CasePriority>('MEDIUM');
  const [saving, setSaving] = useState(false);

  const [iocSearch, setIocSearch] = useState('');
  const [iocSuggestions, setIocSuggestions] = useState<IocSummary[]>([]);
  const [addingIocId, setAddingIocId] = useState('');

  const [noteText, setNoteText] = useState('');
  const [addingNote, setAddingNote] = useState(false);
  const [editingNoteId, setEditingNoteId] = useState<number | null>(null);
  const [editingNoteContent, setEditingNoteContent] = useState('');

  const [ruleType, setRuleType] = useState<RuleType>('sigma');
  const [ruleData, setRuleData] = useState<GeneratedRuleResponse | null>(null);
  const [loadingRule, setLoadingRule] = useState(false);
  const [copiedRule, setCopiedRule] = useState(false);

  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const load = async () => {
    if (!id) return;
    setLoading(true);
    try {
      const { data } = await api.get<CaseDetail>(`/cases/${id}`);
      setDetail(data);
      setTitle(data.title);
      setDescription(data.description || '');
      setStatus(data.status);
      setPriority(data.priority);
    } catch (err) {
      toast.error(extractErrorMessage(err));
      setDetail(null);
    } finally {
      setLoading(false);
    }
  };

  const loadRule = async (rt: RuleType) => {
    if (!id) return;
    setLoadingRule(true);
    try {
      const { data } = await api.get<GeneratedRuleResponse>(`/cases/${id}/rules`, {
        params: { type: rt },
      });
      setRuleData(data);
    } catch {
      setRuleData(null);
    } finally {
      setLoadingRule(false);
    }
  };

  useEffect(() => {
    void load();
  }, [id]);

  useEffect(() => {
    void loadRule(ruleType);
  }, [id, ruleType]);

  useEffect(() => {
    const t = window.setTimeout(async () => {
      if (!iocSearch.trim()) {
        setIocSuggestions([]);
        return;
      }
      try {
        const { data } = await api.get<PageResponse<IocSummary>>('/iocs', {
          params: { q: iocSearch.trim(), size: 6, page: 1 },
        });
        setIocSuggestions(data.items || []);
      } catch {
        setIocSuggestions([]);
      }
    }, 220);
    return () => window.clearTimeout(t);
  }, [iocSearch]);

  const handleSaveMeta = async () => {
    if (!id) return;
    setSaving(true);
    try {
      await api.put(`/cases/${id}`, { title: title.trim(), description, status, priority });
      toast.success('Đã lưu cập nhật Case.');
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteCase = async () => {
    if (!id) return;
    setDeleting(true);
    try {
      await api.delete(`/cases/${id}`);
      toast.success('Đã xóa mềm Case.');
      navigate('/cases');
    } catch (err) {
      toast.error(extractErrorMessage(err));
      setDeleting(false);
    }
  };

  const handleAttachIoc = async (iocId: number) => {
    if (!id) return;
    try {
      await api.post(`/cases/${id}/iocs`, { iocId });
      toast.success('Đã gắn IOC vào Case.');
      setIocSearch('');
      setAddingIocId('');
      setIocSuggestions([]);
      void load();
      void loadRule(ruleType);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleRemoveIoc = async (iocId: number) => {
    if (!id) return;
    try {
      await api.delete(`/cases/${id}/iocs/${iocId}`);
      toast.info('Đã gỡ IOC khỏi Case.');
      void load();
      void loadRule(ruleType);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!id || !noteText.trim()) return;
    setAddingNote(true);
    try {
      await api.post(`/cases/${id}/notes`, { content: noteText.trim() });
      setNoteText('');
      toast.success('Đã thêm ghi chú timeline.');
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setAddingNote(false);
    }
  };

  const handleUpdateNote = async (note: CaseNote) => {
    if (!id || !editingNoteContent.trim()) return;
    try {
      await api.put(`/cases/${id}/notes/${note.id}`, { content: editingNoteContent.trim() });
      setEditingNoteId(null);
      toast.success('Đã cập nhật ghi chú.');
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleDeleteNote = async (noteId: number) => {
    if (!id) return;
    try {
      await api.delete(`/cases/${id}/notes/${noteId}`);
      toast.info('Đã xóa ghi chú.');
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleExport = async (format: 'csv' | 'json' | 'stix') => {
    if (!id) return;
    try {
      const name = await downloadApiFile(
        `/reports/export?format=${format}&caseId=${id}`,
        `case-${id}.${format === 'stix' ? 'stix.json' : format}`
      );
      toast.success(`Đã xuất ${name}`);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  if (loading) {
    return (
      <div className="py-20 text-center text-slate-400">
        <Loader2 className="h-6 w-6 animate-spin inline mr-2 text-cyan-400" />
        Đang tải chi tiết Case...
      </div>
    );
  }

  if (!detail) {
    return (
      <div className="soc-card max-w-md mx-auto mt-12 p-8 text-center space-y-3">
        <p className="text-slate-300">Không tìm thấy Case hoặc bạn không có quyền xem.</p>
        <Link to="/cases" className="soc-btn-secondary">Quay lại Danh sách Case</Link>
      </div>
    );
  }

  return (
    <div className="space-y-5 animate-fade-in">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link to="/cases" className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-cyan-300">
          <ArrowLeft className="h-3.5 w-3.5" />
          Quay lại Case điều tra
        </Link>
        <div className="flex flex-wrap items-center gap-2">
          {(['csv', 'json', 'stix'] as const).map((fmt) => (
            <button key={fmt} type="button" onClick={() => void handleExport(fmt)} className="soc-btn-secondary text-xs py-1.5">
              <Download className="h-3.5 w-3.5" />
              Xuất {fmt.toUpperCase()}
            </button>
          ))}
          <button type="button" onClick={() => setDeleteOpen(true)} className="soc-btn-danger text-xs py-1.5">
            <Trash2 className="h-3.5 w-3.5" />
            Xóa Case
          </button>
        </div>
      </div>

      {/* Metadata editor */}
      <div className="soc-card p-5 space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-sm text-cyan-400">#{detail.id}</span>
          <StatusBadge status={detail.status} />
          <StatusBadge status={detail.priority} />
          <span className="text-xs text-slate-500 ml-auto">
            Phụ trách: {detail.ownerName || detail.ownerUsername || '—'} • {formatDateTime(detail.updatedAt || detail.createdAt)}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <div className="md:col-span-2">
            <label className="soc-label">Tiêu đề</label>
            <input value={title} onChange={(e) => setTitle(e.target.value)} className="soc-input" />
          </div>
          <div>
            <label className="soc-label">Trạng thái</label>
            <select value={status} onChange={(e) => setStatus(e.target.value as CaseStatus)} className="soc-select w-full">
              <option value="OPEN">OPEN</option>
              <option value="INVESTIGATING">INVESTIGATING</option>
              <option value="CLOSED">CLOSED</option>
            </select>
          </div>
          <div>
            <label className="soc-label">Ưu tiên</label>
            <select value={priority} onChange={(e) => setPriority(e.target.value as CasePriority)} className="soc-select w-full">
              <option value="LOW">LOW</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="HIGH">HIGH</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>
          </div>
        </div>

        <div>
          <label className="soc-label">Mô tả</label>
          <textarea rows={2} value={description} onChange={(e) => setDescription(e.target.value)} className="soc-input" />
        </div>

        <div className="flex justify-end">
          <button type="button" onClick={() => void handleSaveMeta()} disabled={saving} className="soc-btn-primary text-xs">
            <Save className="h-3.5 w-3.5" />
            {saving ? 'Đang lưu...' : 'Lưu thay đổi'}
          </button>
        </div>
      </div>

      {/* Attached IOCs + Timeline Notes */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        {/* IOCs */}
        <div className="soc-card p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white">IOC trong Case ({detail.iocs?.length || 0})</h2>

          <div className="space-y-2">
            <div className="flex gap-2">
              <input
                value={iocSearch}
                onChange={(e) => setIocSearch(e.target.value)}
                placeholder="Tìm IOC để thêm vào Case..."
                className="soc-input text-xs font-mono flex-1"
              />
              <input
                value={addingIocId}
                onChange={(e) => setAddingIocId(e.target.value)}
                placeholder="Hoặc ID"
                className="soc-input text-xs font-mono w-20"
              />
              <button
                type="button"
                disabled={!/^\d+$/.test(addingIocId)}
                onClick={() => void handleAttachIoc(Number(addingIocId))}
                className="soc-btn-secondary text-xs px-3"
              >
                <Plus className="h-3.5 w-3.5" />
              </button>
            </div>
            {iocSuggestions.length > 0 && (
              <div className="rounded-lg border border-border bg-surface divide-y divide-border/60 max-h-48 overflow-y-auto">
                {iocSuggestions.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => void handleAttachIoc(s.id)}
                    className="w-full flex items-center justify-between gap-2 px-3 py-2 text-left hover:bg-slate-800/60 text-xs"
                  >
                    <span className="font-mono text-cyan-200 truncate">#{s.id} {s.defangedValue || s.value}</span>
                    <VerdictBadge verdict={s.verdict} />
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="overflow-x-auto border border-border rounded-lg">
            <table className="w-full">
              <thead>
                <tr>
                  <th className="soc-th">IOC (Defanged)</th>
                  <th className="soc-th">Loại</th>
                  <th className="soc-th">Phán quyết</th>
                  <th className="soc-th text-right">Gỡ</th>
                </tr>
              </thead>
              <tbody>
                {(detail.iocs || []).length === 0 ? (
                  <tr>
                    <td colSpan={4} className="soc-td text-center text-xs text-slate-500 py-6">
                      Chưa gắn IOC nào.
                    </td>
                  </tr>
                ) : (
                  detail.iocs.map((ioc) => (
                    <tr key={ioc.id} className="hover:bg-slate-800/40">
                      <td
                        onClick={() => navigate(`/iocs/${ioc.id}`)}
                        className="soc-td font-mono text-xs text-cyan-200 cursor-pointer max-w-[180px] truncate"
                      >
                        {ioc.defangedValue || ioc.value}
                      </td>
                      <td className="soc-td"><IocTypeBadge type={ioc.type} /></td>
                      <td className="soc-td"><VerdictBadge verdict={ioc.verdict} /></td>
                      <td className="soc-td text-right">
                        <button
                          type="button"
                          onClick={() => void handleRemoveIoc(ioc.id)}
                          className="soc-btn-ghost p-1 text-slate-400 hover:text-rose-400"
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Timeline Notes (XSS safely rendered as plain text!) */}
        <div className="soc-card p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <MessageSquare className="h-4 w-4 text-cyan-400" />
            Ghi chú điều tra (Timeline)
          </h2>

          <form onSubmit={handleAddNote} className="space-y-2">
            <textarea
              rows={3}
              value={noteText}
              onChange={(e) => setNoteText(e.target.value)}
              placeholder="Ghi lại phát hiện, hành động xử lý (nội dung luôn được escape chống XSS)..."
              className="soc-input text-xs"
            />
            <div className="flex justify-end">
              <button type="submit" disabled={addingNote || !noteText.trim()} className="soc-btn-primary text-xs">
                <Plus className="h-3.5 w-3.5" />
                Thêm ghi chú
              </button>
            </div>
          </form>

          <div className="space-y-3 max-h-80 overflow-y-auto pr-1">
            {(detail.notes || []).length === 0 ? (
              <div className="text-xs text-slate-500 text-center py-6">Chưa có ghi chú nào.</div>
            ) : (
              detail.notes.map((n) => (
                <div key={n.id} className="rounded-lg border border-border bg-surface/70 p-3 space-y-1.5">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-semibold text-slate-200">
                      {n.authorName || n.authorUsername || 'Analyst'}
                    </span>
                    <div className="flex items-center gap-2 text-slate-500">
                      <span>{formatDateTime(n.createdAt)}</span>
                      <button
                        type="button"
                        onClick={() => { setEditingNoteId(n.id); setEditingNoteContent(n.content); }}
                        className="hover:text-cyan-300"
                      >
                        <Pencil className="h-3 w-3" />
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDeleteNote(n.id)}
                        className="hover:text-rose-400"
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    </div>
                  </div>
                  {editingNoteId === n.id ? (
                    <div className="space-y-2 pt-1">
                      <textarea
                        rows={2}
                        value={editingNoteContent}
                        onChange={(e) => setEditingNoteContent(e.target.value)}
                        className="soc-input text-xs"
                      />
                      <div className="flex justify-end gap-1.5">
                        <button type="button" onClick={() => setEditingNoteId(null)} className="soc-btn-ghost text-xs py-1">Hủy</button>
                        <button type="button" onClick={() => void handleUpdateNote(n)} className="soc-btn-primary text-xs py-1">Lưu</button>
                      </div>
                    </div>
                  ) : (
                    <p className="text-xs text-slate-300 whitespace-pre-wrap break-words leading-relaxed">
                      {n.content}
                    </p>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Case Rule Generator */}
      <div className="soc-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Code2 className="h-4 w-4 text-cyan-400" />
            Sinh Rule tổng hợp cho Case
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-lg border border-border bg-surface p-0.5 text-xs">
              {(['sigma', 'yara', 'snort'] as RuleType[]).map((rt) => (
                <button
                  key={rt}
                  type="button"
                  onClick={() => setRuleType(rt)}
                  className={`px-3 py-1 rounded-md font-mono uppercase font-semibold transition ${
                    ruleType === rt ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {rt}
                </button>
              ))}
            </div>
            {ruleData && (
              <>
                <button
                  type="button"
                  onClick={async () => {
                    const ok = await copyToClipboard(ruleData.content);
                    if (ok) {
                      setCopiedRule(true);
                      toast.success('Đã sao chép rule.');
                      setTimeout(() => setCopiedRule(false), 2000);
                    }
                  }}
                  className="soc-btn-secondary text-xs py-1.5"
                >
                  {copiedRule ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  Sao chép
                </button>
                <button
                  type="button"
                  onClick={() => safeDownloadText(ruleData.filename, ruleData.content)}
                  className="soc-btn-primary text-xs py-1.5"
                >
                  <Download className="h-3.5 w-3.5" />
                  Tải về
                </button>
              </>
            )}
          </div>
        </div>

        <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-200">
          <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
          <span>{ruleData?.warning || 'Rule mẫu — cần kiểm thử trước khi áp dụng trên hệ thống production.'}</span>
        </div>

        {loadingRule ? (
          <div className="py-8 text-center text-slate-400 text-xs">Đang sinh rule...</div>
        ) : (
          <pre className="rounded-xl border border-border bg-canvas p-4 font-mono text-xs text-cyan-100 overflow-x-auto max-h-96">
            {ruleData?.content || 'Hãy gắn IOC vào Case để sinh rule mẫu.'}
          </pre>
        )}
      </div>

      <ConfirmModal
        open={deleteOpen}
        onClose={() => setDeleteOpen(false)}
        onConfirm={() => void handleDeleteCase()}
        title="Xóa mềm Case điều tra"
        message={<span>Bạn muốn xóa Case <strong className="text-white">#{detail.id} — {detail.title}</strong>?</span>}
        loading={deleting}
      />
    </div>
  );
};
