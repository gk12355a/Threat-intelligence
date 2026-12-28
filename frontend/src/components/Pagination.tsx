import React from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';

interface PaginationProps {
  page: number;
  size: number;
  total: number;
  totalPages: number;
  onPageChange: (page: number) => void;
  onSizeChange?: (size: number) => void;
  sizeOptions?: number[];
}

export const Pagination: React.FC<PaginationProps> = ({
  page,
  size,
  total,
  totalPages,
  onPageChange,
  onSizeChange,
  sizeOptions = [10, 20, 50],
}) => {
  const safeTotalPages = Math.max(1, totalPages || 1);
  const start = total === 0 ? 0 : (page - 1) * size + 1;
  const end = Math.min(total, page * size);

  return (
    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3 border-t border-border bg-surface/40 text-xs text-slate-400">
      <div className="flex items-center gap-3 flex-wrap">
        <span>
          Hiển thị <span className="font-mono text-slate-200">{start}–{end}</span> trên{' '}
          <span className="font-mono text-slate-200">{total}</span> bản ghi
        </span>
        {onSizeChange && (
          <label className="inline-flex items-center gap-1.5">
            <span>Mỗi trang:</span>
            <select
              value={size}
              onChange={(e) => onSizeChange(Number(e.target.value))}
              className="rounded-md bg-panel border border-border px-2 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              {sizeOptions.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>

      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={() => onPageChange(Math.max(1, page - 1))}
          disabled={page <= 1}
          className="inline-flex items-center gap-1 rounded-lg border border-border bg-panel px-2.5 py-1.5 text-slate-200 hover:bg-slate-800 disabled:opacity-40 disabled:cursor-not-allowed transition"
        >
          <ChevronLeft className="h-3.5 w-3.5" />
          Trước
        </button>
        <span className="px-2 font-mono text-slate-300">
          {page} / {safeTotalPages}
        </span>
        <button
          type="button"
          onClick={() => onPageChange(Math.min(safeTotalPages, page + 1))}
          disabled={page >= safeTotalPages}
          className="inline-flex items-center gap-1 rounded-lg border border-border bg-panel px-2.5 py-1.5 text-slate-200 hover:bg-slate-800 disabled:opacity-40 disabled:cursor-not-allowed transition"
        >
          Sau
          <ChevronRight className="h-3.5 w-3.5" />
        </button>
      </div>
    </div>
  );
};
