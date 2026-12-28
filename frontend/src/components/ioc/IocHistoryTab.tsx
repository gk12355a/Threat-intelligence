import React, { useMemo } from 'react';
import { Loader2 } from 'lucide-react';
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { ScoreSnapshot } from '../../lib/types';
import { formatDateTime } from '../../lib/iocUtils';

export interface IocHistoryTabProps {
  snapshots: ScoreSnapshot[];
  loading: boolean;
}

export const IocHistoryTab: React.FC<IocHistoryTabProps> = ({ snapshots, loading }) => {
  const chartData = useMemo(
    () =>
      snapshots.map((snapshot) => ({
        time: formatDateTime(snapshot.recordedAt || snapshot.checkedAt || snapshot.createdAt),
        score: snapshot.riskScore ?? 0,
        verdict: snapshot.verdict,
      })),
    [snapshots]
  );

  return (
    <div className="soc-card p-5 space-y-4">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-white">Biến động điểm rủi ro theo thời gian</h3>
        <span className="text-xs text-slate-500 font-mono">{snapshots.length} snapshot</span>
      </div>

      {loading ? (
        <div className="py-16 text-center text-slate-400 text-sm">
          <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
          Đang tải lịch sử...
        </div>
      ) : chartData.length === 0 ? (
        <div className="py-16 text-center text-slate-500 text-sm">
          Chưa có lịch sử biến động điểm cho IOC này.
        </div>
      ) : (
        <div className="h-72 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={chartData} margin={{ top: 10, right: 16, left: -12, bottom: 4 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
              <YAxis domain={[0, 100]} stroke="#64748b" fontSize={11} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#0f172a',
                  border: '1px solid #334155',
                  borderRadius: '0.5rem',
                  fontSize: '12px',
                }}
              />
              <Line
                type="monotone"
                dataKey="score"
                name="Risk Score"
                stroke="#06b6d4"
                strokeWidth={2.5}
                dot={{ r: 4, fill: '#06b6d4' }}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
};
