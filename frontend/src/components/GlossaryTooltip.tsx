import React, { useEffect, useRef, useState } from 'react';
import { HelpCircle, BookOpen } from 'lucide-react';
import { GLOSSARY } from '../lib/glossary';
import { useAuth } from '../context/AuthContext';

interface GlossaryTooltipProps {
  termKey: keyof typeof GLOSSARY | string;
  forceShow?: boolean;
  className?: string;
}

export const GlossaryTooltip: React.FC<GlossaryTooltipProps> = ({
  termKey,
  forceShow = false,
  className = '',
}) => {
  const { learnerMode } = useAuth();
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLSpanElement>(null);

  const entry = GLOSSARY[termKey];

  useEffect(() => {
    if (!open) return;
    const onOutside = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onOutside);
    document.addEventListener('keydown', onEsc);
    return () => {
      document.removeEventListener('mousedown', onOutside);
      document.removeEventListener('keydown', onEsc);
    };
  }, [open]);

  if (!entry || (!learnerMode && !forceShow)) return null;

  return (
    <span ref={wrapRef} className={`relative inline-flex items-center align-middle ${className}`}>
      <button
        type="button"
        onClick={(e) => {
          e.stopPropagation();
          e.preventDefault();
          setOpen((v) => !v);
        }}
        title={entry.term}
        aria-label={`Giải thích: ${entry.term}`}
        className="ml-1 inline-flex h-4 w-4 items-center justify-center rounded-full text-indigo-300/90 hover:text-cyan-300 hover:bg-indigo-500/20 transition focus:outline-none focus:ring-1 focus:ring-cyan-400"
      >
        <HelpCircle className="h-3.5 w-3.5" />
      </button>

      {open && (
        <div
          role="tooltip"
          onClick={(e) => e.stopPropagation()}
          className="absolute bottom-full left-1/2 -translate-x-1/2 mb-2 z-[75] w-72 rounded-xl border border-indigo-500/40 bg-slate-900/95 p-3.5 text-left shadow-2xl backdrop-blur animate-fade-in"
        >
          <div className="flex items-center gap-1.5 text-xs font-semibold text-indigo-300 mb-1">
            <BookOpen className="h-3.5 w-3.5 shrink-0" />
            <span>{entry.term}</span>
          </div>
          <p className="text-xs font-medium text-slate-100 mb-1">{entry.short}</p>
          <p className="text-[11px] leading-relaxed text-slate-400">{entry.detail}</p>
          <div className="mt-2 pt-1.5 border-t border-slate-800 text-[10px] text-slate-500">
            Chế độ Học tập (Learner Mode) — tắt trên thanh đầu trang
          </div>
        </div>
      )}
    </span>
  );
};
