import React from 'react';
import type { Verdict } from '../lib/types';
import { normalizeVerdict, VERDICT_META } from './VerdictBadge';

interface RiskGaugeProps {
  score: number | null | undefined;
  verdict?: Verdict | string | null;
  hasAnyVerdict?: boolean;
  size?: number;
}

export const RiskGauge: React.FC<RiskGaugeProps> = ({
  score,
  verdict,
  hasAnyVerdict = true,
  size = 112,
}) => {
  const normalizedVerdict = normalizeVerdict(verdict);
  const isUnknown =
    !hasAnyVerdict || normalizedVerdict === 'UNKNOWN' || score === null || score === undefined;

  const clamped = isUnknown ? 0 : Math.max(0, Math.min(100, Math.round(score)));
  const stroke = 9;
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  const color = isUnknown ? '#64748b' : VERDICT_META[normalizedVerdict].colorHex;

  return (
    <div
      className="relative inline-flex items-center justify-center shrink-0"
      style={{ width: size, height: size }}
      aria-label={isUnknown ? 'Điểm rủi ro chưa có dữ liệu' : `Điểm rủi ro ${clamped} trên 100`}
    >
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="transparent"
          stroke="#1e293b"
          strokeWidth={stroke}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="transparent"
          stroke={color}
          strokeWidth={stroke}
          strokeDasharray={circumference}
          strokeDashoffset={isUnknown ? circumference * 0.72 : offset}
          strokeLinecap="round"
          opacity={isUnknown ? 0.45 : 1}
          style={{ transition: 'stroke-dashoffset 0.5s ease' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        {isUnknown ? (
          <>
            <span className="font-mono text-2xl font-bold text-slate-400 leading-none">?</span>
            <span className="mt-1 text-[10px] font-medium uppercase tracking-wider text-slate-500">
              N/A
            </span>
          </>
        ) : (
          <>
            <span className="font-mono text-2xl font-bold leading-none" style={{ color }}>
              {clamped}
            </span>
            <span className="mt-1 text-[10px] font-medium uppercase tracking-wider text-slate-400">
              / 100
            </span>
          </>
        )}
      </div>
    </div>
  );
};
