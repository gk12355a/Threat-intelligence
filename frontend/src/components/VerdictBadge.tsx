import React from 'react';
import { AlertTriangle, HelpCircle, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { Verdict } from '../lib/types';

export const VERDICT_META: Record<
  Verdict,
  { label: string; badgeClass: string; colorHex: string; dotClass: string }
> = {
  MALICIOUS: {
    label: 'Độc hại',
    badgeClass: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
    colorHex: '#ef4444',
    dotClass: 'bg-rose-400',
  },
  SUSPICIOUS: {
    label: 'Nghi ngờ',
    badgeClass: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
    colorHex: '#f59e0b',
    dotClass: 'bg-amber-400',
  },
  BENIGN: {
    label: 'An toàn',
    badgeClass: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
    colorHex: '#10b981',
    dotClass: 'bg-emerald-400',
  },
  // STRICT SOC RULE: UNKNOWN is ALWAYS neutral slate gray, NEVER green!
  UNKNOWN: {
    label: 'Chưa có dữ liệu',
    badgeClass: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
    colorHex: '#64748b',
    dotClass: 'bg-slate-400',
  },
};

export function normalizeVerdict(verdict?: string | null): Verdict {
  const up = String(verdict || 'UNKNOWN').toUpperCase();
  if (up === 'MALICIOUS' || up === 'SUSPICIOUS' || up === 'BENIGN') return up;
  return 'UNKNOWN';
}

interface VerdictBadgeProps {
  verdict?: Verdict | string | null;
  showCode?: boolean;
  size?: 'sm' | 'md';
}

export const VerdictBadge: React.FC<VerdictBadgeProps> = ({
  verdict,
  showCode = false,
  size = 'sm',
}) => {
  const v = normalizeVerdict(verdict);
  const meta = VERDICT_META[v];
  const Icon =
    v === 'MALICIOUS'
      ? ShieldAlert
      : v === 'SUSPICIOUS'
        ? AlertTriangle
        : v === 'BENIGN'
          ? ShieldCheck
          : HelpCircle;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-medium whitespace-nowrap ${
        size === 'md' ? 'px-3 py-1 text-xs' : 'px-2.5 py-0.5 text-[11px]'
      } ${meta.badgeClass}`}
    >
      <Icon className={size === 'md' ? 'h-3.5 w-3.5' : 'h-3 w-3'} />
      <span>{meta.label}</span>
      {showCode && <span className="font-mono opacity-75 text-[10px]">({v})</span>}
    </span>
  );
};
