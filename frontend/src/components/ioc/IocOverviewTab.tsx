import React from 'react';
import type { ScoreBreakdownItem, SourceResult } from '../../lib/types';
import { formatDateTime } from '../../lib/iocUtils';
import { VerdictBadge } from '../VerdictBadge';
import { StatusBadge } from '../StatusBadge';
import { GlossaryTooltip } from '../GlossaryTooltip';

export interface IocOverviewTabProps {
  sourceResults: SourceResult[];
  scoreBreakdown: ScoreBreakdownItem[];
}

function parseVtRatio(signal?: string | null): number | null {
  if (!signal) return null;
  const match = signal.match(/(\d+)\s*\/\s*(\d+)/);
  if (!match) return null;
  const denom = Number(match[2]);
  if (!denom) return null;
  return Math.min(100, Math.round((Number(match[1]) / denom) * 100));
}

function getVtBarColor(vtPct: number): string {
  if (vtPct >= 30) return 'bg-rose-500';
  if (vtPct > 0) return 'bg-amber-500';
  return 'bg-emerald-500';
}

interface SourceConnectorCardProps {
  source: SourceResult;
}

const SourceConnectorCard: React.FC<SourceConnectorCardProps> = ({ source }) => {
  const vtPct = source.source === 'VIRUSTOTAL' ? parseVtRatio(source.signal) : null;

  return (
    <div className="soc-card p-4 space-y-3">
      <div className="flex items-start justify-between gap-2">
        <div>
          <div className="font-mono text-sm font-semibold text-white">{source.source}</div>
          <div className="flex items-center gap-1.5 mt-1">
            <StatusBadge status={source.mode} mono />
            {source.cached && <StatusBadge status="CACHED" mono />}
          </div>
        </div>
        <StatusBadge status={source.status} mono />
      </div>

      <div className="flex items-center justify-between text-xs border-t border-border/60 pt-2.5">
        <span className="text-slate-400">Phán quyết</span>
        {source.verdict ? (
          <VerdictBadge verdict={source.verdict} />
        ) : (
          <span className="text-slate-500 font-mono">—</span>
        )}
      </div>

      <div className="text-xs text-slate-300 min-h-[2.25rem] break-words">
        {source.signal || source.errorMessage || 'Không có tín hiệu bổ sung'}
      </div>

      {vtPct !== null && (
        <div className="space-y-1">
          <div className="flex justify-between text-[10px] font-mono text-slate-400">
            <span>Tỷ lệ phát hiện VT</span>
            <span>{vtPct}%</span>
          </div>
          <div className="h-2 rounded-full bg-surface overflow-hidden">
            <div
              className={`h-full rounded-full ${getVtBarColor(vtPct)}`}
              style={{ width: `${vtPct}%` }}
            />
          </div>
        </div>
      )}

      <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 pt-1 border-t border-border/50">
        <span>Conf: {source.confidence ?? '—'}</span>
        <span>{source.latencyMs != null ? `${source.latencyMs}ms` : '—'}</span>
      </div>
    </div>
  );
};

export const IocOverviewTab: React.FC<IocOverviewTabProps> = ({
  sourceResults,
  scoreBreakdown,
}) => (
  <div className="space-y-5">
    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
      {sourceResults.map((source) => (
        <SourceConnectorCard key={source.source} source={source} />
      ))}
    </div>

    <div className="soc-card overflow-hidden">
      <div className="px-5 py-3.5 border-b border-border bg-surface/50 flex items-center justify-between">
        <h3 className="text-sm font-semibold text-white flex items-center">
          Bảng giải thích điểm rủi ro (Score Breakdown)
          <GlossaryTooltip termKey="FRESHNESS_DECAY" />
        </h3>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr>
              <th className="soc-th">Nguồn</th>
              <th className="soc-th">Tín hiệu</th>
              <th className="soc-th">Trọng số</th>
              <th className="soc-th">Freshness</th>
              <th className="soc-th">Đóng góp</th>
              <th className="soc-th">Độ tin cậy</th>
              <th className="soc-th">Thời gian</th>
            </tr>
          </thead>
          <tbody>
            {scoreBreakdown.length === 0 ? (
              <tr>
                <td colSpan={7} className="soc-td text-center text-slate-500 py-8">
                  Chưa có đóng góp điểm nào (các nguồn không trả về tín hiệu đánh giá).
                </td>
              </tr>
            ) : (
              scoreBreakdown.map((row, idx) => (
                <tr key={`${row.source}-${idx}`}>
                  <td className="soc-td font-mono text-xs text-cyan-300">{row.source}</td>
                  <td className="soc-td text-xs text-slate-300 max-w-xs">{row.signal || '—'}</td>
                  <td className="soc-td font-mono text-xs">{Number(row.weight).toFixed(2)}</td>
                  <td className="soc-td font-mono text-xs">{Number(row.freshnessFactor).toFixed(2)}</td>
                  <td className="soc-td font-mono text-xs font-semibold text-white">
                    +{Number(row.contribution).toFixed(1)}
                  </td>
                  <td className="soc-td font-mono text-xs text-slate-300">{row.confidence}</td>
                  <td className="soc-td text-xs text-slate-400 whitespace-nowrap">
                    {formatDateTime(row.checkedAt)}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  </div>
);
