import React, { useEffect, useState } from 'react';
import { Bug, Copy, Check } from 'lucide-react';
import { useLocation } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { getRecentActions } from '../lib/api';
import { copyToClipboard } from '../lib/iocUtils';
import { Modal } from './Modal';

interface ConsoleEntry {
  level: 'error' | 'warn';
  time: string;
  message: string;
}

const capturedLogs: ConsoleEntry[] = [];
let consoleHooked = false;

function redact(text: string): string {
  return text
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED]')
    .replace(/cti_[A-Za-z0-9_-]{8,}/gi, 'cti_[REDACTED]')
    .replace(/[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}/g, '[JWT_REDACTED]');
}

function hookConsoleOnce() {
  if (consoleHooked || !import.meta.env.DEV) return;
  consoleHooked = true;
  const origErr = console.error;
  const origWarn = console.warn;

  console.error = (...args: unknown[]) => {
    capturedLogs.push({
      level: 'error',
      time: new Date().toISOString(),
      message: redact(args.map((a) => (typeof a === 'string' ? a : String(a))).join(' ').slice(0, 300)),
    });
    if (capturedLogs.length > 20) capturedLogs.shift();
    origErr.apply(console, args);
  };
  console.warn = (...args: unknown[]) => {
    capturedLogs.push({
      level: 'warn',
      time: new Date().toISOString(),
      message: redact(args.map((a) => (typeof a === 'string' ? a : String(a))).join(' ').slice(0, 300)),
    });
    if (capturedLogs.length > 20) capturedLogs.shift();
    origWarn.apply(console, args);
  };
}

export const DevFeedbackButton: React.FC = () => {
  const location = useLocation();
  const { user, learnerMode } = useAuth();
  const [open, setOpen] = useState(false);
  const [format, setFormat] = useState<'markdown' | 'json'>('markdown');
  const [copied, setCopied] = useState(false);
  const [note, setNote] = useState('');

  useEffect(() => {
    hookConsoleOnce();
  }, []);

  if (!import.meta.env.DEV) return null;

  const redactedState = {
    url: window.location.href,
    route: location.pathname + location.search,
    user: user
      ? {
          id: user.id,
          role: user.role,
          isActive: user.isActive,
          email: '[REDACTED]',
          token: '[REDACTED]',
        }
      : null,
    learnerMode,
    viewport: `${window.innerWidth}x${window.innerHeight}`,
    timestamp: new Date().toISOString(),
  };

  const actions = getRecentActions();
  const logs = [...capturedLogs];

  const reportText =
    format === 'json'
      ? JSON.stringify(
          {
            note: note || undefined,
            state: redactedState,
            recentActions: actions,
            consoleLogs: logs,
          },
          null,
          2
        )
      : [
          `## SentinelCTI — Dev Bug Report`,
          `- **Route**: \`${redactedState.route}\``,
          `- **Role**: \`${user?.role || 'GUEST'}\` | **Learner Mode**: ${learnerMode ? 'ON' : 'OFF'}`,
          `- **Viewport**: ${redactedState.viewport}`,
          `- **Time**: ${redactedState.timestamp}`,
          note ? `\n### Mô tả / Bước tái hiện\n${note}` : `\n### Bước tái hiện\n1. Mở \`${redactedState.route}\`\n2. ...`,
          `\n### Thao tác gần đây (${actions.length})`,
          actions.length
            ? actions
                .slice(-10)
                .map((a) => `- [${a.type}] ${a.method ? `${a.method} ${a.path} (${a.status ?? 'ERR'})` : a.note}`)
                .join('\n')
            : '- Không có',
          `\n### Console Errors/Warnings (${logs.length})`,
          logs.length
            ? logs.slice(-8).map((l) => `- [${l.level.toUpperCase()}] ${l.message}`).join('\n')
            : '- Không có lỗi console',
          '\n> *Ghi chú bảo mật: JWT, mật khẩu, API key và email đã được tự động ẩn (redacted).*',
        ].join('\n');

  const handleCopy = async () => {
    const ok = await copyToClipboard(reportText);
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        title="Dev Feedback Report (chỉ hiện ở môi trường DEV)"
        className="fixed bottom-4 right-4 z-40 inline-flex items-center gap-1.5 rounded-full border border-indigo-500/40 bg-slate-900/90 px-3 py-2 text-xs font-medium text-indigo-300 shadow-xl hover:bg-indigo-500/20 hover:text-white transition backdrop-blur"
      >
        <Bug className="h-3.5 w-3.5" />
        <span className="hidden sm:inline">Dev Report</span>
      </button>

      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="Báo lỗi nhanh (DEV ONLY)"
        subtitle="Tự động thu thập route, trạng thái đã ẩn bí mật, API gần đây và console log"
        size="lg"
        footer={
          <>
            <button type="button" onClick={() => setOpen(false)} className="soc-btn-secondary">
              Đóng
            </button>
            <button type="button" onClick={handleCopy} className="soc-btn-primary">
              {copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
              {copied ? 'Đã sao chép' : 'Sao chép báo cáo'}
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs text-slate-400">Định dạng xuất</span>
            <div className="inline-flex rounded-lg border border-border bg-surface p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setFormat('markdown')}
                className={`px-3 py-1 rounded-md transition ${
                  format === 'markdown' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-white'
                }`}
              >
                Markdown
              </button>
              <button
                type="button"
                onClick={() => setFormat('json')}
                className={`px-3 py-1 rounded-md transition ${
                  format === 'json' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-white'
                }`}
              >
                JSON
              </button>
            </div>
          </div>

          <div>
            <label className="soc-label">Ghi chú tái hiện (tùy chọn)</label>
            <input
              type="text"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Ví dụ: Bấm nút Làm mới ở trang /iocs/1 nhưng gauge không đổi..."
              className="soc-input"
            />
          </div>

          <pre className="rounded-lg border border-border bg-canvas p-3 text-xs font-mono text-slate-300 overflow-x-auto max-h-80 whitespace-pre-wrap break-words">
            {reportText}
          </pre>
        </div>
      </Modal>
    </>
  );
};
