import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  KeyRound,
  Loader2,
  Lock,
  Plus,
  Search,
  Shield,
  Trash2,
  Unlock,
} from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import type { PageResponse, User, UserRole } from '../lib/types';
import { copyToClipboard, formatDateTime } from '../lib/iocUtils';
import { StatusBadge } from '../components/StatusBadge';
import { Pagination } from '../components/Pagination';
import { Modal } from '../components/Modal';
import { ConfirmModal } from '../components/ConfirmModal';
import { GlossaryTooltip } from '../components/GlossaryTooltip';
import { useToast } from '../components/Toast';

export const AdminUsersPage: React.FC = () => {
  const toast = useToast();
  const [q, setQ] = useState('');
  const [role, setRole] = useState('');
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [data, setData] = useState<PageResponse<User>>({
    items: [],
    page: 1,
    size: 20,
    total: 0,
    totalPages: 1,
  });
  const [loading, setLoading] = useState(true);

  // Create modal
  const [createOpen, setCreateOpen] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newDisplay, setNewDisplay] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('USER');
  const [busy, setBusy] = useState(false);

  // Role modal
  const [roleTarget, setRoleTarget] = useState<User | null>(null);
  const [targetRole, setTargetRole] = useState<UserRole>('USER');

  // Lock/Unlock modal
  const [lockTarget, setLockTarget] = useState<User | null>(null);
  const [lockReason, setLockReason] = useState('');

  // Reset password modal
  const [resetTarget, setResetTarget] = useState<User | null>(null);
  const [tempPassword, setTempPassword] = useState<string | null>(null);
  const [copiedPwd, setCopiedPwd] = useState(false);

  // Soft delete
  const [deleteTarget, setDeleteTarget] = useState<User | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.get<PageResponse<User>>('/admin/users', {
        params: {
          page,
          size,
          q: q.trim() || undefined,
          role: role || undefined,
          status: status || undefined,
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
  }, [page, size, role, status]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api.post('/admin/users', {
        username: newUsername.trim(),
        email: newEmail.trim(),
        displayName: newDisplay.trim() || undefined,
        password: newPassword,
        role: newRole,
      });
      toast.success('Đã tạo người dùng mới.');
      setCreateOpen(false);
      setNewUsername('');
      setNewEmail('');
      setNewDisplay('');
      setNewPassword('');
      setNewRole('USER');
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleChangeRole = async () => {
    if (!roleTarget) return;
    setBusy(true);
    try {
      await api.put(`/admin/users/${roleTarget.id}/role`, { role: targetRole });
      toast.success(`Đã đổi vai trò ${roleTarget.username} → ${targetRole} (JWT cũ đã bị thu hồi).`);
      setRoleTarget(null);
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleLock = async () => {
    if (!lockTarget) return;
    setBusy(true);
    const nextActive = !lockTarget.isActive;
    try {
      await api.put(`/admin/users/${lockTarget.id}/status`, {
        isActive: nextActive,
        reason: nextActive ? undefined : lockReason.trim() || 'Khóa bởi quản trị viên',
      });
      toast.success(
        nextActive
          ? `Đã mở khóa tài khoản ${lockTarget.username}.`
          : `Đã khóa tài khoản ${lockTarget.username} và thu hồi mọi JWT.`
      );
      setLockTarget(null);
      setLockReason('');
      void load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleResetPassword = async () => {
    if (!resetTarget) return;
    setBusy(true);
    try {
      const { data: res } = await api.post<{ user: User; temporaryPassword: string }>(
        `/admin/users/${resetTarget.id}/reset-password`,
        {}
      );
      setTempPassword(res.temporaryPassword);
      toast.success('Đã đặt lại mật khẩu tạm thời.');
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setBusy(true);
    try {
      await api.delete(`/admin/users/${deleteTarget.id}`);
      toast.success(`Đã xóa mềm tài khoản ${deleteTarget.username}.`);
      setDeleteTarget(null);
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
          <h1 className="text-2xl font-bold tracking-tight text-white flex items-center">
            Quản lý người dùng (RBAC)
            <GlossaryTooltip termKey="TOKEN_VERSION" />
          </h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Tạo tài khoản, phân quyền, khóa/mở khóa và đặt lại mật khẩu (bảo vệ tự thao tác & admin cuối cùng)
          </p>
        </div>
        <button type="button" onClick={() => setCreateOpen(true)} className="soc-btn-primary text-xs">
          <Plus className="h-3.5 w-3.5" />
          Tạo người dùng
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
            placeholder="Tìm username, email, tên hiển thị..."
            className="soc-input pl-9 text-xs"
          />
        </div>
        <select value={role} onChange={(e) => { setRole(e.target.value); setPage(1); }} className="soc-select text-xs">
          <option value="">Tất cả vai trò</option>
          <option value="ADMIN">ADMIN</option>
          <option value="ANALYST">ANALYST</option>
          <option value="USER">USER</option>
        </select>
        <select value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} className="soc-select text-xs">
          <option value="">Tất cả trạng thái</option>
          <option value="active">Đang hoạt động</option>
          <option value="locked">Đang bị khóa</option>
        </select>
        <button type="submit" className="soc-btn-secondary text-xs">Lọc</button>
      </form>

      <div className="soc-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr>
                <th className="soc-th">Người dùng</th>
                <th className="soc-th">Vai trò</th>
                <th className="soc-th">Trạng thái</th>
                <th className="soc-th">Đăng nhập cuối</th>
                <th className="soc-th text-right">Thao tác</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={5} className="soc-td text-center py-10 text-slate-400">
                    <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
                    Đang tải người dùng...
                  </td>
                </tr>
              ) : data.items.length === 0 ? (
                <tr>
                  <td colSpan={5} className="soc-td text-center py-10 text-slate-500">Không có tài khoản phù hợp.</td>
                </tr>
              ) : (
                data.items.map((u) => (
                  <tr key={u.id}>
                    <td className="soc-td">
                      <div className="font-medium text-white">{u.displayName || u.username}</div>
                      <div className="text-[11px] font-mono text-slate-400">@{u.username} • {u.email}</div>
                    </td>
                    <td className="soc-td"><StatusBadge status={u.role} mono /></td>
                    <td className="soc-td">
                      <span
                        className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-medium ${
                          u.isActive
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                            : 'bg-rose-500/15 text-rose-300 border-rose-500/35'
                        }`}
                      >
                        {u.isActive ? 'Hoạt động' : 'Đã khóa'}
                      </span>
                    </td>
                    <td className="soc-td text-xs text-slate-400 whitespace-nowrap">
                      {formatDateTime(u.lastLoginAt)}
                    </td>
                    <td className="soc-td text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => { setRoleTarget(u); setTargetRole(u.role); }}
                          className="soc-btn-ghost p-1.5 text-slate-300 hover:text-indigo-300"
                          title="Đổi vai trò"
                        >
                          <Shield className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => { setLockTarget(u); setLockReason(''); }}
                          className="soc-btn-ghost p-1.5 text-slate-300 hover:text-amber-300"
                          title={u.isActive ? 'Khóa tài khoản' : 'Mở khóa tài khoản'}
                        >
                          {u.isActive ? <Lock className="h-3.5 w-3.5" /> : <Unlock className="h-3.5 w-3.5" />}
                        </button>
                        <button
                          type="button"
                          onClick={() => { setResetTarget(u); setTempPassword(null); setCopiedPwd(false); }}
                          className="soc-btn-ghost p-1.5 text-slate-300 hover:text-cyan-300"
                          title="Đặt lại mật khẩu"
                        >
                          <KeyRound className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeleteTarget(u)}
                          className="soc-btn-ghost p-1.5 text-slate-400 hover:text-rose-400"
                          title="Xóa mềm"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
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

      {/* Create User */}
      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Tạo người dùng mới"
        footer={
          <>
            <button type="button" onClick={() => setCreateOpen(false)} className="soc-btn-secondary">Hủy</button>
            <button type="submit" form="admin-create-user" disabled={busy} className="soc-btn-primary">
              {busy ? 'Đang tạo...' : 'Tạo tài khoản'}
            </button>
          </>
        }
      >
        <form id="admin-create-user" onSubmit={handleCreate} className="space-y-3.5">
          <div>
            <label className="soc-label">Username</label>
            <input value={newUsername} onChange={(e) => setNewUsername(e.target.value)} className="soc-input font-mono" required />
          </div>
          <div>
            <label className="soc-label">Email</label>
            <input type="email" value={newEmail} onChange={(e) => setNewEmail(e.target.value)} className="soc-input" required />
          </div>
          <div>
            <label className="soc-label">Tên hiển thị</label>
            <input value={newDisplay} onChange={(e) => setNewDisplay(e.target.value)} className="soc-input" />
          </div>
          <div>
            <label className="soc-label">Mật khẩu ban đầu</label>
            <input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} className="soc-input" required minLength={8} />
          </div>
          <div>
            <label className="soc-label">Vai trò</label>
            <select value={newRole} onChange={(e) => setNewRole(e.target.value as UserRole)} className="soc-select w-full">
              <option value="USER">USER</option>
              <option value="ANALYST">ANALYST</option>
              <option value="ADMIN">ADMIN</option>
            </select>
          </div>
        </form>
      </Modal>

      {/* Change Role */}
      <Modal
        open={Boolean(roleTarget)}
        onClose={() => setRoleTarget(null)}
        title={`Đổi vai trò: ${roleTarget?.username}`}
        size="sm"
        footer={
          <>
            <button type="button" onClick={() => setRoleTarget(null)} className="soc-btn-secondary">Hủy</button>
            <button type="button" onClick={() => void handleChangeRole()} disabled={busy} className="soc-btn-primary">
              Lưu vai trò
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <p className="text-xs text-slate-400">
            Hệ thống sẽ chặn tự hạ quyền chính mình hoặc hạ quyền ADMIN cuối cùng.
          </p>
          <select value={targetRole} onChange={(e) => setTargetRole(e.target.value as UserRole)} className="soc-select w-full">
            <option value="USER">USER</option>
            <option value="ANALYST">ANALYST</option>
            <option value="ADMIN">ADMIN</option>
          </select>
        </div>
      </Modal>

      {/* Lock / Unlock */}
      <Modal
        open={Boolean(lockTarget)}
        onClose={() => setLockTarget(null)}
        title={lockTarget?.isActive ? `Khóa tài khoản: ${lockTarget?.username}` : `Mở khóa: ${lockTarget?.username}`}
        size="sm"
        footer={
          <>
            <button type="button" onClick={() => setLockTarget(null)} className="soc-btn-secondary">Hủy</button>
            <button
              type="button"
              onClick={() => void handleToggleLock()}
              disabled={busy}
              className={lockTarget?.isActive ? 'soc-btn-danger' : 'soc-btn-primary'}
            >
              {lockTarget?.isActive ? 'Khóa ngay' : 'Mở khóa'}
            </button>
          </>
        }
      >
        {lockTarget?.isActive ? (
          <div className="space-y-3">
            <p className="text-xs text-slate-300">
              Khi khóa, toàn bộ phiên đăng nhập (JWT) của tài khoản này sẽ bị thu hồi tức thì.
            </p>
            <div>
              <label className="soc-label">Lý do khóa</label>
              <input value={lockReason} onChange={(e) => setLockReason(e.target.value)} placeholder="Nghi ngờ lộ thông tin..." className="soc-input" />
            </div>
          </div>
        ) : (
          <p className="text-sm text-slate-300">
            Cho phép <strong className="text-white">{lockTarget?.username}</strong> đăng nhập lại bình thường?
          </p>
        )}
      </Modal>

      {/* Reset Password */}
      <Modal
        open={Boolean(resetTarget)}
        onClose={() => { setResetTarget(null); setTempPassword(null); }}
        title={`Đặt lại mật khẩu: ${resetTarget?.username}`}
        size="sm"
        footer={
          tempPassword ? (
            <button type="button" onClick={() => { setResetTarget(null); setTempPassword(null); }} className="soc-btn-primary">
              Đã sao chép
            </button>
          ) : (
            <>
              <button type="button" onClick={() => setResetTarget(null)} className="soc-btn-secondary">Hủy</button>
              <button type="button" onClick={() => void handleResetPassword()} disabled={busy} className="soc-btn-danger">
                Đặt lại ngay
              </button>
            </>
          )
        }
      >
        {tempPassword ? (
          <div className="space-y-3">
            <div className="flex items-start gap-2 rounded-lg border border-amber-500/45 bg-amber-500/10 p-3 text-xs text-amber-200">
              <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
              <span>Mật khẩu tạm chỉ hiển thị <strong>MỘT LẦN</strong>. Hãy gửi an toàn cho người dùng!</span>
            </div>
            <div className="flex items-center gap-2">
              <code className="flex-1 rounded-lg border border-cyan-500/40 bg-canvas px-3 py-2 font-mono text-sm text-cyan-200 break-all">
                {tempPassword}
              </code>
              <button
                type="button"
                onClick={async () => {
                  const ok = await copyToClipboard(tempPassword);
                  if (ok) { setCopiedPwd(true); toast.success('Đã sao chép mật khẩu tạm.'); }
                }}
                className="soc-btn-secondary"
              >
                {copiedPwd ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
              </button>
            </div>
          </div>
        ) : (
          <p className="text-sm text-slate-300">
            Sinh mật khẩu tạm mới và thu hồi mọi JWT hiện tại của{' '}
            <strong className="text-white">{resetTarget?.username}</strong>?
          </p>
        )}
      </Modal>

      <ConfirmModal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => void handleDelete()}
        title="Xóa mềm tài khoản"
        message={<span>Xóa mềm <strong className="text-white">{deleteTarget?.username}</strong> và thu hồi mọi phiên đăng nhập?</span>}
        confirmText="Xóa mềm"
        loading={busy}
      />
    </div>
  );
};
