import React, { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertTriangle, Check, Eye, EyeOff, Loader2, ShieldAlert } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractErrorMessage, extractFieldErrors } from '../lib/api';
import { useToast } from '../components/Toast';

export const RegisterPage: React.FC = () => {
  const { register } = useAuth();
  const navigate = useNavigate();
  const toast = useToast();

  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const strength = useMemo(() => {
    const checks = {
      len: password.length >= 8,
      upper: /[A-Z]/.test(password),
      lower: /[a-z]/.test(password),
      num: /\d/.test(password),
      sym: /[^A-Za-z0-9]/.test(password),
    };
    const score = Object.values(checks).filter(Boolean).length;
    return { checks, score };
  }, [password]);

  const validate = () => {
    const errs: Record<string, string> = {};
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username.trim())) {
      errs.username = 'Username 3–32 ký tự (chữ, số, _, ., -).';
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      errs.email = 'Địa chỉ email không hợp lệ.';
    }
    if (password.length < 8) {
      errs.password = 'Mật khẩu tối thiểu 8 ký tự.';
    } else if (strength.score < 3) {
      errs.password = 'Nên kết hợp chữ hoa, chữ thường, số và ký tự đặc biệt.';
    }
    if (confirm !== password) {
      errs.confirm = 'Mật khẩu xác nhận không khớp.';
    }
    setErrors(errs);
    return Object.keys(errs).length === 0;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!validate()) return;
    setSubmitting(true);
    try {
      await register({
        username: username.trim(),
        email: email.trim(),
        password,
        displayName: displayName.trim() || undefined,
      });
      toast.success('Đăng ký tài khoản thành công!');
      navigate('/', { replace: true });
    } catch (err) {
      const fe = extractFieldErrors(err);
      if (Object.keys(fe).length > 0) setErrors(fe);
      setFormError(extractErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const barColors = ['bg-rose-500', 'bg-rose-500', 'bg-amber-500', 'bg-cyan-400', 'bg-emerald-400'];
  const strengthLabels = ['Rất yếu', 'Yếu', 'Trung bình', 'Khá mạnh', 'Rất mạnh'];

  return (
    <div className="min-h-screen bg-canvas bg-grid-pattern flex items-center justify-center p-4">
      <div className="w-full max-w-md space-y-5">
        <div className="text-center space-y-2">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-gradient-to-br from-cyan-500/25 to-indigo-500/25 border border-cyan-500/40 shadow-glow">
            <ShieldAlert className="h-6 w-6 text-cyan-300" />
          </div>
          <h1 className="text-2xl font-bold text-white">Tạo tài khoản SentinelCTI</h1>
          <p className="text-xs text-slate-400">
            Tài khoản mới mặc định nhận vai trò USER (học viên / tra cứu)
          </p>
        </div>

        <div className="soc-card p-6 space-y-4">
          {formError && (
            <div className="flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
              <AlertTriangle className="h-4 w-4 text-rose-400 shrink-0 mt-0.5" />
              <span>{formError}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} noValidate className="space-y-3.5">
            <div>
              <label htmlFor="username" className="soc-label">Username</label>
              <input
                id="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="soc_learner"
                className={`soc-input font-mono ${errors.username ? 'border-rose-500/60' : ''}`}
              />
              {errors.username && <p className="mt-1 text-xs text-rose-400">{errors.username}</p>}
            </div>

            <div>
              <label htmlFor="email" className="soc-label">Email</label>
              <input
                id="email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="ban@example.com"
                className={`soc-input ${errors.email ? 'border-rose-500/60' : ''}`}
              />
              {errors.email && <p className="mt-1 text-xs text-rose-400">{errors.email}</p>}
            </div>

            <div>
              <label htmlFor="displayName" className="soc-label">Tên hiển thị (tùy chọn)</label>
              <input
                id="displayName"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Nguyễn Văn A"
                className="soc-input"
              />
            </div>

            <div>
              <label htmlFor="reg-password" className="soc-label">Mật khẩu</label>
              <div className="relative">
                <input
                  id="reg-password"
                  type={showPwd ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Tối thiểu 8 ký tự"
                  className={`soc-input pr-10 ${errors.password ? 'border-rose-500/60' : ''}`}
                />
                <button
                  type="button"
                  onClick={() => setShowPwd((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white"
                >
                  {showPwd ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              {password && (
                <div className="mt-2 space-y-1.5">
                  <div className="flex gap-1">
                    {[0, 1, 2, 3, 4].map((i) => (
                      <div
                        key={i}
                        className={`h-1.5 flex-1 rounded-full transition-colors ${
                          i < strength.score ? barColors[strength.score - 1] : 'bg-slate-800'
                        }`}
                      />
                    ))}
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-slate-400">
                    <span>Độ mạnh: {strengthLabels[Math.max(0, strength.score - 1)]}</span>
                    <div className="flex items-center gap-2">
                      {[
                        { ok: strength.checks.len, label: '8+' },
                        { ok: strength.checks.upper, label: 'A-Z' },
                        { ok: strength.checks.num, label: '0-9' },
                        { ok: strength.checks.sym, label: '#!' },
                      ].map((c) => (
                        <span
                          key={c.label}
                          className={`inline-flex items-center gap-0.5 font-mono ${
                            c.ok ? 'text-emerald-400' : 'text-slate-600'
                          }`}
                        >
                          {c.ok && <Check className="h-2.5 w-2.5" />}
                          {c.label}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              )}
              {errors.password && <p className="mt-1 text-xs text-rose-400">{errors.password}</p>}
            </div>

            <div>
              <label htmlFor="confirm" className="soc-label">Xác nhận mật khẩu</label>
              <input
                id="confirm"
                type={showPwd ? 'text' : 'password'}
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder="Nhập lại mật khẩu"
                className={`soc-input ${errors.confirm ? 'border-rose-500/60' : ''}`}
              />
              {errors.confirm && <p className="mt-1 text-xs text-rose-400">{errors.confirm}</p>}
            </div>

            <button type="submit" disabled={submitting} className="soc-btn-primary w-full py-2.5">
              {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
              Đăng ký
            </button>
          </form>

          <p className="text-center text-xs text-slate-400">
            Đã có tài khoản?{' '}
            <Link to="/login" className="text-cyan-400 hover:text-cyan-300 font-medium">
              Đăng nhập
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
};
