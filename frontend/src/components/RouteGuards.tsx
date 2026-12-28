import React from 'react';
import { Link, Navigate, useLocation } from 'react-router-dom';
import { Lock, ArrowLeft, Loader2 } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import type { UserRole } from '../lib/types';

export const RequireAuth: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, isLoading } = useAuth();
  const location = useLocation();

  if (isLoading) {
    return (
      <div className="min-h-screen bg-canvas flex flex-col items-center justify-center gap-3 text-slate-400">
        <Loader2 className="h-7 w-7 animate-spin text-cyan-400" />
        <span className="text-sm">Đang xác thực phiên làm việc...</span>
      </div>
    );
  }

  if (!user) {
    return <Navigate to="/login" state={{ from: location.pathname }} replace />;
  }

  return <>{children}</>;
};

export const RequireRole: React.FC<{
  roles: UserRole[];
  children: React.ReactNode;
}> = ({ roles, children }) => {
  const { user, hasRole } = useAuth();

  if (!user) {
    return <Navigate to="/login" replace />;
  }

  if (!hasRole(...roles)) {
    return (
      <div className="max-w-lg mx-auto mt-16 soc-card p-8 text-center space-y-4">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-rose-500/15 border border-rose-500/35 text-rose-400">
          <Lock className="h-6 w-6" />
        </div>
        <div>
          <p className="font-mono text-xs uppercase tracking-widest text-rose-400 mb-1">
            403 — FORBIDDEN
          </p>
          <h1 className="text-xl font-semibold text-white">Không có quyền truy cập</h1>
        </div>
        <p className="text-sm text-slate-400 leading-relaxed">
          Tài khoản hiện tại có vai trò <strong className="text-slate-200">{user.role}</strong>.
          Trang này yêu cầu quyền:{' '}
          <span className="font-mono text-cyan-300">{roles.join(' / ')}</span>.
        </p>
        <Link to="/" className="soc-btn-secondary">
          <ArrowLeft className="h-4 w-4" />
          Quay về Tổng quan
        </Link>
      </div>
    );
  }

  return <>{children}</>;
};
