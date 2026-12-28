import React from 'react';

const STATUS_MAP: Record<string, { label: string; cls: string }> = {
  // CTI source statuses
  OK: { label: 'OK', cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' },
  NO_DATA: { label: 'NO_DATA', cls: 'bg-slate-500/15 text-slate-300 border-slate-500/35' },
  RATE_LIMITED: { label: 'RATE_LIMITED', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35' },
  TIMEOUT: { label: 'TIMEOUT', cls: 'bg-orange-500/15 text-orange-300 border-orange-500/35' },
  ERROR: { label: 'ERROR', cls: 'bg-rose-500/15 text-rose-300 border-rose-500/35' },
  NOT_APPLICABLE: { label: 'N/A', cls: 'bg-slate-700/30 text-slate-400 border-slate-600/40' },
  // Job / Feed / Bulk statuses
  PENDING: { label: 'Chờ xử lý', cls: 'bg-slate-500/15 text-slate-300 border-slate-500/35' },
  QUEUED: { label: 'Đang xếp hàng', cls: 'bg-sky-500/15 text-sky-300 border-sky-500/35' },
  PROCESSING: { label: 'Đang chạy', cls: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35' },
  RUNNING: { label: 'Đang chạy', cls: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35' },
  COMPLETED: { label: 'Hoàn tất', cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' },
  SUCCESS: { label: 'Thành công', cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' },
  PARTIAL: { label: 'Một phần', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35' },
  FAILED: { label: 'Thất bại', cls: 'bg-rose-500/15 text-rose-300 border-rose-500/35' },
  SKIPPED: { label: 'Bỏ qua', cls: 'bg-slate-500/15 text-slate-400 border-slate-600/35' },
  // Case status
  OPEN: { label: 'Đang mở', cls: 'bg-sky-500/15 text-sky-300 border-sky-500/35' },
  INVESTIGATING: { label: 'Đang điều tra', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35' },
  CLOSED: { label: 'Đã đóng', cls: 'bg-slate-500/15 text-slate-300 border-slate-500/35' },
  // Priorities
  LOW: { label: 'Thấp', cls: 'bg-slate-500/15 text-slate-300 border-slate-500/35' },
  MEDIUM: { label: 'Trung bình', cls: 'bg-sky-500/15 text-sky-300 border-sky-500/35' },
  HIGH: { label: 'Cao', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35' },
  CRITICAL: { label: 'Nghiêm trọng', cls: 'bg-rose-500/15 text-rose-300 border-rose-500/35' },
  // Roles
  ADMIN: { label: 'ADMIN', cls: 'bg-rose-500/15 text-rose-300 border-rose-500/35' },
  ANALYST: { label: 'ANALYST', cls: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/35' },
  USER: { label: 'USER', cls: 'bg-slate-500/15 text-slate-300 border-slate-500/35' },
  // Modes
  LIVE: { label: 'LIVE', cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35' },
  MOCK: { label: 'MOCK', cls: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/35' },
  CACHED: { label: 'CACHED', cls: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35' },
  MIXED: { label: 'MIXED', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35' },
};

export const StatusBadge: React.FC<{ status?: string | null; labelOverride?: string; mono?: boolean }> = ({
  status,
  labelOverride,
  mono = false,
}) => {
  const key = String(status || 'UNKNOWN').toUpperCase();
  const entry = STATUS_MAP[key] || {
    label: key,
    cls: 'bg-slate-600/20 text-slate-300 border-slate-500/35',
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${
        mono ? 'font-mono text-[10px]' : ''
      } ${entry.cls}`}
    >
      {labelOverride || entry.label}
    </span>
  );
};
