import React, { useState } from 'react';
import { KeyRound, Loader2, Save, ShieldCheck, User as UserIcon } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import type { User } from '../lib/types';
import { formatDateTime, getInitials } from '../lib/iocUtils';
import { StatusBadge } from '../components/StatusBadge';
import { GlossaryTooltip } from '../components/GlossaryTooltip';
import { useToast } from '../components/Toast';

export const ProfilePage: React.FC = () => {
  const { user, refreshMe, applySession } = useAuth();
  const toast = useToast();
  const [tab, setTab] = useState<'profile' | 'password'>('profile');

  const [displayName, setDisplayName] = useState(user?.displayName || '');
  const [bio, setBio] = useState(user?.bio || '');
  const [savingProfile, setSavingProfile] = useState(false);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [savingPwd, setSavingPwd] = useState(false);

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingProfile(true);
    try {
      const { data } = await api.put<User>('/auth/profile', {
        displayName: displayName.trim(),
        bio: bio.trim(),
      });
      await refreshMe();
      setDisplayName(data.displayName || '');
      setBio(data.bio || '');
      toast.success('Đã cập nhật hồ sơ cá nhân.');
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setSavingProfile(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newPassword.length < 8) {
      toast.warning('Mật khẩu mới tối thiểu 8 ký tự.');
      return;
    }
    if (newPassword !== confirmPassword) {
      toast.warning('Mật khẩu xác nhận không khớp.');
      return;
    }
    setSavingPwd(true);
    try {
      const { data } = await api.post<{ ok: boolean; token?: string }>('/auth/change-password', {
        currentPassword,
        newPassword,
      });
      if (data.token) {
        applySession(data.token, user || undefined);
      }
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      toast.success('Đã đổi mật khẩu! Toàn bộ phiên JWT cũ trên thiết bị khác đã bị thu hồi.');
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setSavingPwd(false);
    }
  };

  return (
    <div className="max-w-2xl mx-auto space-y-5 animate-fade-in">
      <h1 className="text-2xl font-bold tracking-tight text-white">Hồ sơ cá nhân</h1>

      <div className="soc-card p-5 flex items-center gap-4">
        <div className="flex h-16 w-16 shrink-0 items-center justify-center rounded-2xl bg-gradient-to-br from-cyan-500/30 to-indigo-500/30 border border-cyan-500/40 text-xl font-bold text-cyan-200">
          {getInitials(user?.displayName || user?.username)}
        </div>
        <div className="min-w-0 space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <h2 className="text-lg font-semibold text-white truncate">
              {user?.displayName || user?.username}
            </h2>
            <StatusBadge status={user?.role} mono />
          </div>
          <div className="text-xs text-slate-400 font-mono truncate">
            @{user?.username} • {user?.email}
          </div>
          <div className="text-[11px] text-slate-500">
            Đăng nhập gần nhất: {formatDateTime(user?.lastLoginAt)}
          </div>
        </div>
      </div>

      <div className="flex gap-1 border-b border-border">
        <button
          type="button"
          onClick={() => setTab('profile')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition ${
            tab === 'profile' ? 'border-cyan-400 text-cyan-300' : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <UserIcon className="h-4 w-4" />
          Thông tin cá nhân
        </button>
        <button
          type="button"
          onClick={() => setTab('password')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition ${
            tab === 'password' ? 'border-cyan-400 text-cyan-300' : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <KeyRound className="h-4 w-4" />
          Đổi mật khẩu
        </button>
      </div>

      {tab === 'profile' ? (
        <form onSubmit={handleSaveProfile} className="soc-card p-6 space-y-4">
          <div>
            <label className="soc-label">Tên hiển thị</label>
            <input
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              placeholder="Tên chuyên viên SOC"
              className="soc-input"
            />
          </div>
          <div>
            <label className="soc-label">Giới thiệu (Bio — được sanitize chống XSS)</label>
            <textarea
              rows={4}
              value={bio}
              onChange={(e) => setBio(e.target.value)}
              placeholder="Vai trò, kinh nghiệm SOC/DFIR..."
              className="soc-input"
            />
          </div>
          <div className="flex justify-end">
            <button type="submit" disabled={savingProfile} className="soc-btn-primary text-xs">
              {savingProfile ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
              Lưu hồ sơ
            </button>
          </div>
        </form>
      ) : (
        <form onSubmit={handleChangePassword} className="soc-card p-6 space-y-4">
          <div className="flex items-start gap-2.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 p-3 text-xs text-cyan-200">
            <ShieldCheck className="h-4 w-4 text-cyan-400 shrink-0 mt-0.5" />
            <span>
              Đổi mật khẩu sẽ tự động tăng <code className="font-mono">token_version</code> để thu hồi ngay mọi JWT cũ trên các thiết bị khác.
              <GlossaryTooltip termKey="TOKEN_VERSION" />
            </span>
          </div>

          <div>
            <label className="soc-label">Mật khẩu hiện tại</label>
            <input
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              required
              className="soc-input"
            />
          </div>
          <div>
            <label className="soc-label">Mật khẩu mới</label>
            <input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              required
              placeholder="Tối thiểu 8 ký tự"
              className="soc-input"
            />
          </div>
          <div>
            <label className="soc-label">Xác nhận mật khẩu mới</label>
            <input
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              required
              className="soc-input"
            />
          </div>
          <div className="flex justify-end">
            <button type="submit" disabled={savingPwd} className="soc-btn-primary text-xs">
              {savingPwd ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}
              Cập nhật mật khẩu
            </button>
          </div>
        </form>
      )}
    </div>
  );
};
