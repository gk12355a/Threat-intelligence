import React, { useEffect, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { AlertTriangle, Eye, EyeOff, Loader2, Lock, ShieldAlert } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractErrorMessage, getApiErrorPayload } from '../lib/api';
import { useToast } from '../components/Toast';

const DEMO_ACCOUNTS = [
  { role: 'ADMIN', email: 'admin@cti.local', pass: 'Admin@123!', cls: 'border-rose-500/35 text-rose-300 hover:bg-rose-500/15' },
  { role: 'ANALYST', email: 'analyst@cti.local', pass: 'Analyst@123!', cls: 'border-indigo-500/35 text-indigo-300 hover:bg-indigo-500/15' },
  { role: 'USER', email: 'learner@cti.local', pass: 'Learner@123!', cls: 'border-cyan-500/35 text-cyan-300 hover:bg-cyan-500/15' },
];

export const LoginPage: React.FC = () => {
  const { login, user } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const toast = useToast();

  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [fieldErrors, setFieldErrors] = useState<{ identifier?: string; password?: string }>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [lockSeconds, setLockSeconds] = useState(0);
  const [submitting, setSubmitting] = useState(false);

  const from = (location.state as { from?: string } | null)?.from || '/';

  useEffect(() => {
    if (user) {
      navigate(from, { replace: true });
    }
  }, [user, from, navigate]);

  useEffect(() => {
    if (lockSeconds <= 0) return;
    const t = window.setInterval(() => {
      setLockSeconds((s) => (s <= 1 ? 0 : s - 1));
    }, 1000);
    return () => window.clearInterval(t);
  }, [lockSeconds]);

  const validate = () => {
    const errs: { identifier?: string; password?: string } = {};
    if (!identifier.trim()) errs.identifier = 'Vui lòng nhập email hoặc tên đăng nhập.';
    if (!password) errs.password = 'Vui lòng nhập mật khẩu.';
    else if (password.length < 6) errs.password = 'Mật khẩu tối thiểu 6 ký tự.';
    setFieldErrors(errs);
    return Object.keys(errs).length === 0;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!validate()) return;
    setSubmitting(true);
    try {
      await login(identifier, password);
      toast.success('Đăng nhập thành công vào SentinelCTI');
      navigate(from, { replace: true });
    } catch (err: unknown) {
      const payload = getApiErrorPayload(err);
      const status = (err as { response?: { status?: number } })?.response?.status;
      if (status === 423) {
        const mins = payload?.remainingMinutes ?? 15;
        setLockSeconds(Math.max(60, Math.round(mins * 60)));
        setFormError(
          payload?.message ||
            `Tài khoản tạm khóa do đăng nhập sai nhiều lần. Vui lòng thử lại sau ${mins} phút.`
        );
      } else {
        setFormError(
          extractErrorMessage(err, 'Thông tin đăng nhập không chính xác.')
        );
      }
    } finally {
      setSubmitting(false);
    }
  };

  const formatCountdown = (sec: number) => {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  };

  return (
    <div className="min-h-screen bg-canvas bg-grid-pattern flex items-center justify-center p-4">
      <div className="w-full max-w-md space-y-6">
        <div className="text-center space-y-2">
          <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-gradient-to-br from-cyan-500/25 to-indigo-500/25 border border-cyan-500/40 shadow-glow">
            <ShieldAlert className="h-7 w-7 text-cyan-300" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Sentinel<span className="text-cyan-400">CTI</span>
          </h1>
          <p className="text-sm text-slate-400">
            Nền tảng Tình báo Mối đe dọa An ninh mạng (SOC Command Center)
          </p>
        </div>

        <div className="soc-card p-6 space-y-5">
          {lockSeconds > 0 && (
            <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
              <Lock className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
              <div>
                <div className="font-semibold">Tài khoản đang tạm khóa (HTTP 423)</div>
                <p className="mt-0.5 text-amber-300/90">
                  Còn lại: <span className="font-mono font-bold">{formatCountdown(lockSeconds)}</span>
                </p>
              </div>
            </div>
          )}

          {formError && lockSeconds === 0 && (
            <div className="flex items-start gap-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
              <AlertTriangle className="h-4 w-4 text-rose-400 shrink-0 mt-0.5" />
              <span>{formError}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} noValidate className="space-y-4">
            <div>
              <label htmlFor="identifier" className="soc-label">
                Email hoặc Tên đăng nhập
              </label>
              <input
                id="identifier"
                type="text"
                autoComplete="username"
                value={identifier}
                onChange={(e) => {
                  setIdentifier(e.target.value);
                  if (fieldErrors.identifier) setFieldErrors((p) => ({ ...p, identifier: undefined }));
                }}
                placeholder="analyst@cti.local"
                className={`soc-input ${fieldErrors.identifier ? 'border-rose-500/60' : ''}`}
              />
              {fieldErrors.identifier && (
                <p role="alert" className="mt-1 text-xs text-rose-400">{fieldErrors.identifier}</p>
              )}
            </div>

            <div>
              <label htmlFor="password" className="soc-label">
                Mật khẩu
              </label>
              <div className="relative">
                <input
                  id="password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (fieldErrors.password) setFieldErrors((p) => ({ ...p, password: undefined }));
                  }}
                  placeholder="••••••••"
                  className={`soc-input pr-10 ${fieldErrors.password ? 'border-rose-500/60' : ''}`}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? 'Ẩn mật khẩu' : 'Hiện mật khẩu'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              {fieldErrors.password && (
                <p role="alert" className="mt-1 text-xs text-rose-400">{fieldErrors.password}</p>
              )}
            </div>

            <button
              type="submit"
              disabled={submitting || lockSeconds > 0}
              className="soc-btn-primary w-full py-2.5"
            >
              {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
              {submitting ? 'Đang xác thực...' : 'Đăng nhập'}
            </button>
          </form>

          {/* Lab demo quick-fill hints */}
          <div className="pt-4 border-t border-border space-y-2.5">
            <div className="text-[11px] font-medium text-slate-400 text-center">
              Tài khoản Lab Demo (nhấn để điền nhanh)
            </div>
            <div className="grid grid-cols-3 gap-2">
              {DEMO_ACCOUNTS.map((acc) => (
                <button
                  key={acc.role}
                  type="button"
                  onClick={() => {
                    setIdentifier(acc.email);
                    setPassword(acc.pass);
                    setFieldErrors({});
                    setFormError(null);
                  }}
                  className={`rounded-lg border px-2 py-1.5 font-mono text-[11px] font-semibold transition ${acc.cls}`}
                >
                  {acc.role}
                </button>
              ))}
            </div>
          </div>

          <p className="text-center text-xs text-slate-400">
            Chưa có tài khoản?{' '}
            <Link to="/register" className="text-cyan-400 hover:text-cyan-300 font-medium">
              Đăng ký ngay
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
};
