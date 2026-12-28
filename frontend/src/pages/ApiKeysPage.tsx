import React, { useEffect, useState } from 'react';
import { AlertTriangle, Check, Copy, KeyRound, Loader2, Plus, Trash2 } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import type { ApiKey } from '../lib/types';
import { copyToClipboard, formatDateTime } from '../lib/iocUtils';
import { Modal } from '../components/Modal';
import { ConfirmModal } from '../components/ConfirmModal';
import { useToast } from '../components/Toast';

export const ApiKeysPage: React.FC = () => {
  const toast = useToast();
  const [keys, setKeys] = useState<ApiKey[]>([]);
  const [loading, setLoading] = useState(true);

  const [createOpen, setCreateOpen] = useState(false);
  const [keyName, setKeyName] = useState('');
  const [creating, setCreating] = useState(false);
  const [plaintextKey, setPlaintextKey] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const [revokeTarget, setRevokeTarget] = useState<ApiKey | null>(null);
  const [revoking, setRevoking] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<{ items: ApiKey[] }>('/api-keys');
      setKeys(data.items || []);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!keyName.trim()) {
      toast.warning('Vui lòng đặt tên API Key.');
      return;
    }
    setCreating(true);
    try {
      const { data } = await api.post<{ key: ApiKey; plaintextKey: string }>('/api-keys', {
        name: keyName.trim(),
      });
      setPlaintextKey(data.plaintextKey);
      setKeyName('');
      toast.success('Đã tạo API Key mới. Hãy sao chép ngay!');
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const handleRevoke = async () => {
    if (!revokeTarget) return;
    setRevoking(true);
    try {
      await api.delete(`/api-keys/${revokeTarget.id}`);
      toast.success('Đã thu hồi API Key.');
      setRevokeTarget(null);
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setRevoking(false);
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-5 animate-fade-in">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Quản lý API Keys</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Dùng header <code className="font-mono text-cyan-300">X-API-Key: &lt;key&gt;</code> cho tích hợp SIEM/SOAR
          </p>
        </div>
        <button
          type="button"
          onClick={() => { setPlaintextKey(null); setCreateOpen(true); }}
          className="soc-btn-primary text-xs"
        >
          <Plus className="h-3.5 w-3.5" />
          Tạo API Key mới
        </button>
      </div>

      <div className="soc-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr>
                <th className="soc-th">Tên khóa</th>
                <th className="soc-th">Prefix</th>
                <th className="soc-th">Trạng thái</th>
                <th className="soc-th">Dùng lần cuối</th>
                <th className="soc-th">Ngày tạo</th>
                <th className="soc-th text-right">Thu hồi</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={6} className="soc-td text-center py-10 text-slate-400">
                    <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
                    Đang tải API Keys...
                  </td>
                </tr>
              ) : keys.length === 0 ? (
                <tr>
                  <td colSpan={6} className="soc-td text-center py-10 text-slate-500">
                    Chưa có API Key nào.
                  </td>
                </tr>
              ) : (
                keys.map((k) => {
                  const row = k as ApiKey & { keyPrefix?: string; isRevoked?: boolean };
                  const active = row.isRevoked !== undefined ? !row.isRevoked : row.isActive !== false && !row.revokedAt;
                  const prefix = row.keyPrefix || row.prefix || 'cti_';
                  return (
                    <tr key={row.id}>
                      <td className="soc-td font-medium text-white">
                        <div className="flex items-center gap-2">
                          <KeyRound className="h-3.5 w-3.5 text-cyan-400 shrink-0" />
                          <span>{row.name}</span>
                        </div>
                      </td>
                      <td className="soc-td font-mono text-xs text-slate-300">{prefix}••••••</td>
                      <td className="soc-td">
                        <span
                          className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-medium ${
                            active
                              ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                              : 'bg-slate-600/20 text-slate-400 border-slate-500/35'
                          }`}
                        >
                          {active ? 'Đang hoạt động' : 'Đã thu hồi'}
                        </span>
                      </td>
                      <td className="soc-td text-xs text-slate-400">{formatDateTime(k.lastUsedAt)}</td>
                      <td className="soc-td text-xs text-slate-400">{formatDateTime(k.createdAt)}</td>
                      <td className="soc-td text-right">
                        {active && (
                          <button
                            type="button"
                            onClick={() => setRevokeTarget(k)}
                            className="soc-btn-ghost p-1.5 text-slate-400 hover:text-rose-400"
                            title="Thu hồi khóa"
                          >
                            <Trash2 className="h-4 w-4" />
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      <Modal
        open={createOpen}
        onClose={() => { setCreateOpen(false); setPlaintextKey(null); setCopied(false); }}
        title={plaintextKey ? 'API Key đã được tạo' : 'Tạo API Key mới'}
        footer={
          plaintextKey ? (
            <button
              type="button"
              onClick={() => { setCreateOpen(false); setPlaintextKey(null); setCopied(false); }}
              className="soc-btn-primary"
            >
              Tôi đã lưu khóa này
            </button>
          ) : (
            <>
              <button type="button" onClick={() => setCreateOpen(false)} className="soc-btn-secondary">Hủy</button>
              <button type="submit" form="apikey-form" disabled={creating} className="soc-btn-primary">
                {creating ? 'Đang tạo...' : 'Tạo khóa'}
              </button>
            </>
          )
        }
      >
        {plaintextKey ? (
          <div className="space-y-3">
            <div className="flex items-start gap-2 rounded-lg border border-amber-500/45 bg-amber-500/10 p-3 text-xs text-amber-200">
              <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
              <span>
                Đây là <strong>lần duy nhất</strong> khóa đầy đủ được hiển thị. Hệ thống chỉ lưu bản băm (hash) để bảo mật.
              </span>
            </div>
            <div className="flex items-center gap-2">
              <code className="flex-1 rounded-lg border border-cyan-500/40 bg-canvas px-3 py-2.5 font-mono text-xs text-cyan-200 break-all">
                {plaintextKey}
              </code>
              <button
                type="button"
                onClick={async () => {
                  const ok = await copyToClipboard(plaintextKey);
                  if (ok) {
                    setCopied(true);
                    toast.success('Đã sao chép API Key.');
                  }
                }}
                className="soc-btn-secondary shrink-0"
              >
                {copied ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
              </button>
            </div>
          </div>
        ) : (
          <form id="apikey-form" onSubmit={handleCreate} className="space-y-3">
            <div>
              <label className="soc-label">Tên định danh khóa</label>
              <input
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
                placeholder="Ví dụ: Splunk Integration"
                className="soc-input"
                required
              />
            </div>
          </form>
        )}
      </Modal>

      <ConfirmModal
        open={Boolean(revokeTarget)}
        onClose={() => setRevokeTarget(null)}
        onConfirm={() => void handleRevoke()}
        title="Thu hồi API Key"
        message={<span>Khóa <strong className="text-white">{revokeTarget?.name}</strong> sẽ ngừng hoạt động ngay lập tức. Tiếp tục?</span>}
        confirmText="Thu hồi"
        loading={revoking}
      />
    </div>
  );
};
