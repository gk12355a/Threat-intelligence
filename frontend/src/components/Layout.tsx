import React, { useEffect, useState } from 'react';
import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bell,
  Briefcase,
  CheckCheck,
  ChevronLeft,
  ChevronRight,
  Database,
  Eye,
  FileSearch,
  FileSpreadsheet,
  GraduationCap,
  History,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  ScrollText,
  Search,
  Shield,
  ShieldAlert,
  User as UserIcon,
  Users,
  Webhook,
  Workflow,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { api, extractErrorMessage } from '../lib/api';
import type { HealthResponse, NotificationItem, NotificationsPage, UserRole } from '../lib/types';
import { formatRelativeTime, getInitials } from '../lib/iocUtils';
import { CommandSearchModal } from './CommandSearchModal';
import { DevFeedbackButton } from './DevFeedbackButton';
import { useToast } from './Toast';

interface NavItem {
  to: string;
  label: string;
  icon: React.FC<{ className?: string }>;
  roles?: UserRole[];
  end?: boolean;
}

interface NavGroup {
  title: string;
  items: NavItem[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    title: 'Tổng quan',
    items: [{ to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true }],
  },
  {
    title: 'Phân tích IOC',
    items: [
      { to: '/lookup', label: 'Tra cứu IOC', icon: Search },
      { to: '/iocs', label: 'Danh sách IOC', icon: Shield },
      { to: '/extractor', label: 'Trích xuất Log', icon: FileSearch },
      { to: '/bulk', label: 'Tra cứu hàng loạt', icon: FileSpreadsheet },
      { to: '/history', label: 'Lịch sử', icon: History },
    ],
  },
  {
    title: 'Tình báo & SOC',
    items: [
      { to: '/entities', label: 'Thực thể CTI', icon: Network },
      { to: '/cases', label: 'Case điều tra', icon: Briefcase, roles: ['ANALYST', 'ADMIN'] },
      { to: '/watchlist', label: 'Watchlist', icon: Eye },
    ],
  },
  {
    title: 'Quản trị',
    items: [
      { to: '/admin/users', label: 'Người dùng', icon: Users, roles: ['ADMIN'] },
      { to: '/admin/sources', label: 'Nguồn CTI', icon: Database, roles: ['ADMIN'] },
      { to: '/admin/feeds', label: 'Feeds & DLQ', icon: Workflow, roles: ['ADMIN'] },
      { to: '/admin/alerts', label: 'Cảnh báo ngoài', icon: Webhook, roles: ['ADMIN'] },
      { to: '/admin/audit-logs', label: 'Nhật ký Audit', icon: ScrollText, roles: ['ADMIN'] },
    ],
  },
];

export const Layout: React.FC = () => {
  const { user, logout, learnerMode, toggleLearnerMode, hasRole } = useAuth();
  const navigate = useNavigate();
  const toast = useToast();

  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);

  const [unreadCount, setUnreadCount] = useState(0);
  const [recentNotifs, setRecentNotifs] = useState<NotificationItem[]>([]);
  const [health, setHealth] = useState<HealthResponse | null>(null);

  // Global Ctrl+K shortcut
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const fetchNotifications = async () => {
    try {
      const { data } = await api.get<NotificationsPage>('/notifications', {
        params: { page: 1, size: 6 },
      });
      setUnreadCount(data.unreadCount || 0);
      setRecentNotifs(data.items || []);
    } catch {
      // Silent background poll
    }
  };

  const fetchHealth = async () => {
    try {
      const { data } = await api.get<HealthResponse>('/health');
      setHealth(data);
    } catch {
      setHealth(null);
    }
  };

  useEffect(() => {
    void fetchNotifications();
    void fetchHealth();
    const timer = window.setInterval(() => {
      void fetchNotifications();
    }, 30000);
    return () => window.clearInterval(timer);
  }, []);

  const handleMarkRead = async (n: NotificationItem) => {
    if (n.isRead) return;
    try {
      await api.put(`/notifications/${n.id}/read`);
      setRecentNotifs((prev) => prev.map((x) => (x.id === n.id ? { ...x, isRead: true } : x)));
      setUnreadCount((c) => Math.max(0, c - 1));
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleMarkAllRead = async () => {
    try {
      await api.put('/notifications/read-all');
      setRecentNotifs((prev) => prev.map((x) => ({ ...x, isRead: true })));
      setUnreadCount(0);
      toast.success('Đã đánh dấu tất cả thông báo là đã đọc.');
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleLogout = async () => {
    setUserMenuOpen(false);
    await logout();
    navigate('/login');
  };

  const renderNavContent = (onItemClick?: () => void) => (
    <div className="flex flex-col h-full">
      {/* Brand */}
      <div className="flex items-center justify-between h-16 px-4 border-b border-border shrink-0">
        <Link
          to="/"
          onClick={onItemClick}
          className="flex items-center gap-2.5 min-w-0 group"
        >
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500/25 to-indigo-500/25 border border-cyan-500/40 shadow-glow">
            <ShieldAlert className="h-5 w-5 text-cyan-300" />
          </div>
          {(!collapsed || mobileOpen) && (
            <div className="min-w-0">
              <div className="text-sm font-bold tracking-tight text-white flex items-center gap-1">
                Sentinel<span className="text-cyan-400">CTI</span>
              </div>
              <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500 truncate">
                SOC Command
              </div>
            </div>
          )}
        </Link>

        {mobileOpen ? (
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="lg:hidden rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        ) : (
          <button
            type="button"
            onClick={() => setCollapsed((v) => !v)}
            className="hidden lg:flex rounded-lg p-1 text-slate-500 hover:bg-slate-800 hover:text-slate-200 transition"
            title={collapsed ? 'Mở rộng menu' : 'Thu gọn menu'}
          >
            {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
          </button>
        )}
      </div>

      {/* Groups */}
      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
        {NAV_GROUPS.map((group) => {
          const allowedItems = group.items.filter(
            (item) => !item.roles || hasRole(...item.roles)
          );
          if (allowedItems.length === 0) return null;
          return (
            <div key={group.title}>
              {(!collapsed || mobileOpen) && (
                <div className="px-2.5 mb-1.5 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                  {group.title}
                </div>
              )}
              <div className="space-y-0.5">
                {allowedItems.map((item) => {
                  const Icon = item.icon;
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.end}
                      onClick={onItemClick}
                      title={collapsed && !mobileOpen ? item.label : undefined}
                      className={({ isActive }) =>
                        `flex items-center gap-3 rounded-lg px-2.5 py-2 text-sm font-medium transition ${
                          isActive
                            ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/25 shadow-sm'
                            : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
                        } ${collapsed && !mobileOpen ? 'justify-center px-0' : ''}`
                      }
                    >
                      <Icon className="h-4 w-4 shrink-0" />
                      {(!collapsed || mobileOpen) && <span className="truncate">{item.label}</span>}
                    </NavLink>
                  );
                })}
              </div>
            </div>
          );
        })}
      </nav>

      {/* Footer Runtime Health Pill */}
      <div className="p-3 border-t border-border shrink-0">
        {!collapsed || mobileOpen ? (
          <div className="rounded-xl border border-border bg-surface/70 p-2.5 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-slate-300">
                <span
                  className={`h-2 w-2 rounded-full ${
                    health?.status === 'UP' ? 'bg-emerald-400 animate-pulse' : 'bg-rose-400'
                  }`}
                />
                {health?.status === 'UP' ? 'API Sẵn sàng' : 'Mất kết nối API'}
              </span>
              {health?.uptimeSec !== undefined && (
                <span className="font-mono text-[10px] text-slate-500">
                  {Math.floor(health.uptimeSec / 60)}m
                </span>
              )}
            </div>
            <div className="text-[10px] font-mono text-slate-400 leading-relaxed">
              <div>
                DB: <span className="text-slate-200">{health?.adapters?.database?.driver || 'SQLite'}</span> / PG-ready
              </div>
              <div>
                Cache: <span className="text-slate-200">{health?.adapters?.cache?.driver || 'Memory'}</span> / Redis-ready
              </div>
              <div>
                Queue: <span className="text-slate-200">{health?.adapters?.broker?.driver || 'Queue+DLQ'}</span>
              </div>
            </div>
          </div>
        ) : (
          <div
            title={
              health?.status === 'UP'
                ? 'API UP — SQLite / Memory / Queue+DLQ'
                : 'Không kết nối được API'
            }
            className="flex justify-center py-1"
          >
            <Activity
              className={`h-4 w-4 ${health?.status === 'UP' ? 'text-emerald-400' : 'text-rose-400'}`}
            />
          </div>
        )}
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-canvas text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside
        className={`hidden lg:flex flex-col shrink-0 border-r border-border bg-panel/95 transition-all duration-200 sticky top-0 h-screen ${
          collapsed ? 'w-[72px]' : 'w-64'
        }`}
      >
        {renderNavContent()}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-50 lg:hidden flex bg-slate-950/75 backdrop-blur-sm"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) setMobileOpen(false);
          }}
        >
          <aside className="w-72 max-w-[85vw] h-full border-r border-border bg-panel shadow-2xl">
            {renderNavContent(() => setMobileOpen(false))}
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Topbar */}
        <header className="sticky top-0 z-30 h-16 border-b border-border bg-canvas/85 backdrop-blur-md px-4 lg:px-6 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0 flex-1">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Mở menu điều hướng"
              className="lg:hidden rounded-lg border border-border bg-panel p-2 text-slate-300 hover:text-white"
            >
              <Menu className="h-4 w-4" />
            </button>

            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              className="flex items-center justify-between gap-3 w-full max-w-md rounded-lg border border-border bg-panel/90 hover:border-cyan-500/40 px-3 py-1.5 text-sm text-slate-400 hover:text-slate-200 transition"
            >
              <span className="flex items-center gap-2 truncate">
                <Search className="h-4 w-4 text-slate-500 shrink-0" />
                <span className="truncate">Tìm nhanh IOC / tra cứu IP, domain, hash...</span>
              </span>
              <kbd className="hidden sm:inline-flex items-center rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[10px] text-slate-400 shrink-0">
                Ctrl K
              </kbd>
            </button>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {/* Learner Mode Toggle */}
            <button
              type="button"
              onClick={toggleLearnerMode}
              title="Bật/tắt gợi ý thuật ngữ bảo mật (?) cho người mới học SOC"
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                learnerMode
                  ? 'border-indigo-500/45 bg-indigo-500/15 text-indigo-200 hover:bg-indigo-500/25'
                  : 'border-border bg-panel text-slate-400 hover:text-slate-200'
              }`}
            >
              <GraduationCap className="h-4 w-4" />
              <span className="hidden md:inline">Learner Mode</span>
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  learnerMode ? 'bg-indigo-300' : 'bg-slate-600'
                }`}
              />
            </button>

            {/* Notifications Dropdown */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setNotifOpen((v) => !v);
                  setUserMenuOpen(false);
                  if (!notifOpen) void fetchNotifications();
                }}
                aria-label="Thông báo cảnh báo"
                className="relative rounded-lg border border-border bg-panel p-2 text-slate-300 hover:border-border-strong hover:text-white transition"
              >
                <Bell className="h-4 w-4" />
                {unreadCount > 0 && (
                  <span className="absolute -top-1 -right-1 min-w-[18px] h-[18px] px-1 flex items-center justify-center rounded-full bg-rose-500 text-[10px] font-bold text-white shadow">
                    {unreadCount > 99 ? '99+' : unreadCount}
                  </span>
                )}
              </button>

              {notifOpen && (
                <>
                  <div className="fixed inset-0 z-20" onClick={() => setNotifOpen(false)} />
                  <div className="absolute right-0 mt-2 z-30 w-80 sm:w-96 soc-card bg-panel border-border-strong overflow-hidden shadow-2xl animate-slide-up">
                    <div className="flex items-center justify-between px-4 py-3 border-b border-border bg-surface/60">
                      <span className="text-xs font-semibold text-white">
                        Thông báo ({unreadCount} chưa đọc)
                      </span>
                      <button
                        type="button"
                        onClick={handleMarkAllRead}
                        className="inline-flex items-center gap-1 text-[11px] text-cyan-300 hover:text-cyan-200"
                      >
                        <CheckCheck className="h-3.5 w-3.5" />
                        Đọc tất cả
                      </button>
                    </div>
                    <div className="max-h-80 overflow-y-auto divide-y divide-border/60">
                      {recentNotifs.length === 0 ? (
                        <div className="p-6 text-center text-xs text-slate-500">
                          Chưa có thông báo nào.
                        </div>
                      ) : (
                        recentNotifs.map((n) => (
                          <button
                            key={n.id}
                            type="button"
                            onClick={() => void handleMarkRead(n)}
                            className={`w-full text-left px-4 py-3 hover:bg-slate-800/50 transition ${
                              n.isRead ? 'opacity-70' : 'bg-cyan-500/5'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="text-xs font-semibold text-slate-100 truncate">
                                {!n.isRead && (
                                  <span className="inline-block h-1.5 w-1.5 rounded-full bg-cyan-400 mr-1.5 align-middle" />
                                )}
                                {n.title}
                              </span>
                              <span className="text-[10px] text-slate-500 shrink-0">
                                {formatRelativeTime(n.createdAt)}
                              </span>
                            </div>
                            <p className="mt-1 text-xs text-slate-400 line-clamp-2">{n.message}</p>
                          </button>
                        ))
                      )}
                    </div>
                    <Link
                      to="/notifications"
                      onClick={() => setNotifOpen(false)}
                      className="block text-center py-2.5 border-t border-border bg-surface/40 text-xs font-medium text-cyan-300 hover:bg-slate-800/60 transition"
                    >
                      Xem tất cả thông báo
                    </Link>
                  </div>
                </>
              )}
            </div>

            {/* User Menu */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setUserMenuOpen((v) => !v);
                  setNotifOpen(false);
                }}
                className="flex items-center gap-2 rounded-lg border border-border bg-panel pl-1.5 pr-2.5 py-1 hover:border-border-strong transition"
              >
                <span className="flex h-7 w-7 items-center justify-center rounded-md bg-gradient-to-br from-cyan-500/30 to-indigo-500/30 text-xs font-semibold text-cyan-200 border border-cyan-500/30">
                  {getInitials(user?.displayName || user?.username)}
                </span>
                <span className="hidden sm:flex flex-col items-start leading-tight">
                  <span className="text-xs font-medium text-slate-100 max-w-[120px] truncate">
                    {user?.displayName || user?.username}
                  </span>
                  <span className="text-[10px] font-mono text-cyan-400">{user?.role}</span>
                </span>
              </button>

              {userMenuOpen && (
                <>
                  <div className="fixed inset-0 z-20" onClick={() => setUserMenuOpen(false)} />
                  <div className="absolute right-0 mt-2 z-30 w-56 soc-card bg-panel border-border-strong overflow-hidden shadow-2xl animate-slide-up py-1">
                    <div className="px-3.5 py-2.5 border-b border-border">
                      <div className="text-xs font-semibold text-white truncate">
                        {user?.displayName || user?.username}
                      </div>
                      <div className="text-[11px] text-slate-400 truncate">{user?.email}</div>
                    </div>
                    <Link
                      to="/profile"
                      onClick={() => setUserMenuOpen(false)}
                      className="flex items-center gap-2.5 px-3.5 py-2 text-xs text-slate-300 hover:bg-slate-800 hover:text-white"
                    >
                      <UserIcon className="h-3.5 w-3.5" />
                      Hồ sơ & Đổi mật khẩu
                    </Link>
                    {hasRole('ANALYST', 'ADMIN') && (
                      <Link
                        to="/api-keys"
                        onClick={() => setUserMenuOpen(false)}
                        className="flex items-center gap-2.5 px-3.5 py-2 text-xs text-slate-300 hover:bg-slate-800 hover:text-white"
                      >
                        <KeyRound className="h-3.5 w-3.5" />
                        API Keys
                      </Link>
                    )}
                    <button
                      type="button"
                      onClick={() => void handleLogout()}
                      className="w-full flex items-center gap-2.5 px-3.5 py-2 text-xs text-rose-300 hover:bg-rose-500/10 border-t border-border mt-1"
                    >
                      <LogOut className="h-3.5 w-3.5" />
                      Đăng xuất
                    </button>
                  </div>
                </>
              )}
            </div>
          </div>
        </header>

        {/* Page Content */}
        <main className="flex-1 p-4 lg:p-6 max-w-[1600px] w-full mx-auto">
          <Outlet />
        </main>
      </div>

      <CommandSearchModal open={cmdOpen} onClose={() => setCmdOpen(false)} />
      <DevFeedbackButton />
    </div>
  );
};
