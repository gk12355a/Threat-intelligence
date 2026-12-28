import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  BellRing,
  Briefcase,
  HelpCircle,
  Loader2,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api, extractErrorMessage } from '../lib/api';
import type { DashboardBucket, DashboardSummary } from '../lib/types';
import { formatRelativeTime, formatShortDate } from '../lib/iocUtils';
import { IocTypeBadge } from '../components/IocTypeBadge';
import { normalizeVerdict, VERDICT_META, VerdictBadge } from '../components/VerdictBadge';
import { GlossaryTooltip } from '../components/GlossaryTooltip';
import { useToast } from '../components/Toast';

const TYPE_COLORS = ['#06b6d4', '#6366f1', '#8b5cf6', '#14b8a6', '#38bdf8', '#f472b6', '#94a3b8'];

function bucketLabel(b: DashboardBucket): string {
  return b.label || b.name || b.key || b.type || b.verdict || b.source || 'Khác';
}

export const DashboardPage: React.FC = () => {
  const navigate = useNavigate();
  const toast = useToast();
  const [days, setDays] = useState<7 | 30>(7);
  const [data, setData] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [quickIoc, setQuickIoc] = useState('');
  const [quickLoading, setQuickLoading] = useState(false);

  const load = async (targetDays: 7 | 30) => {
    setLoading(true);
    try {
      const res = await api.get<DashboardSummary>('/dashboard/summary', {
        params: { days: targetDays },
      });
      setData(res.data);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load(days);
  }, [days]);

  const handleQuickLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    const val = quickIoc.trim();
    if (!val) return;
    setQuickLoading(true);
    try {
      const res = await api.post<{ id: number }>('/iocs/lookup', { value: val });
      navigate(`/iocs/${res.data.id}`);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setQuickLoading(false);
    }
  };

  const k = data?.kpis;
  const totalIocs = k?.totalIocs ?? data?.totalIocs ?? 0;
  const malicious = k?.maliciousCount ?? data?.maliciousCount ?? 0;
  const suspicious = k?.suspiciousCount ?? data?.suspiciousCount ?? 0;
  const unknown = k?.unknownCount ?? data?.unknownCount ?? 0;
  const openCases = k?.openCases ?? data?.openCases ?? 0;
  const unreadAlerts = k?.unreadAlerts ?? data?.unreadAlerts ?? 0;

  const trend = (data?.lookupsTrend || data?.lookupsByDay || []).map((pt) => ({
    date: formatShortDate(pt.date),
    count: pt.count ?? pt.lookups ?? 0,
    malicious: pt.malicious ?? 0,
  }));

  const typeDist = (data?.typeDistribution || []).map((b) => ({
    name: bucketLabel(b),
    count: b.count || 0,
  }));

  const verdictDist = (data?.verdictDistribution || []).map((b) => {
    const v = normalizeVerdict(b.verdict || b.name || b.key || b.label);
    return {
      verdict: v,
      name: VERDICT_META[v].label,
      count: b.count || 0,
      color: VERDICT_META[v].colorHex,
    };
  });

  const topSources = (data?.topSources || []).map((b) => ({
    name: bucketLabel(b),
    count: b.count || 0,
  }));

  const topTagsOrMalware = (data?.topMalware?.length ? data.topMalware : data?.topTags || []).map(
    (b) => ({ name: bucketLabel(b), count: b.count || 0 })
  );

  const recentHighRisk = data?.recentHighRisk || [];

  const kpiCards = [
    {
      label: 'Tổng IOC',
      value: totalIocs,
      icon: Shield,
      accent: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/30',
      glossary: 'IOC',
    },
    {
      label: 'Độc hại (Malicious)',
      value: malicious,
      icon: ShieldAlert,
      accent: 'text-rose-400 bg-rose-500/10 border-rose-500/30',
    },
    {
      label: 'Nghi ngờ (Suspicious)',
      value: suspicious,
      icon: AlertTriangle,
      accent: 'text-amber-400 bg-amber-500/10 border-amber-500/30',
    },
    {
      label: 'Chưa có dữ liệu',
      value: unknown,
      icon: HelpCircle,
      accent: 'text-slate-300 bg-slate-500/15 border-slate-500/35',
      glossary: 'UNKNOWN_VS_BENIGN',
    },
    {
      label: 'Case đang mở',
      value: openCases,
      icon: Briefcase,
      accent: 'text-indigo-400 bg-indigo-500/10 border-indigo-500/30',
    },
    {
      label: 'Alert chưa đọc',
      value: unreadAlerts,
      icon: BellRing,
      accent: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30',
    },
  ];

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Tổng quan SOC</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Theo dõi nhanh mức độ đe dọa, phân bố IOC và cảnh báo thời gian thực
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="inline-flex rounded-lg border border-border bg-panel p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setDays(7)}
              className={`px-3 py-1.5 rounded-md font-medium transition ${
                days === 7 ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-white'
              }`}
            >
              7 ngày
            </button>
            <button
              type="button"
              onClick={() => setDays(30)}
              className={`px-3 py-1.5 rounded-md font-medium transition ${
                days === 30 ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-white'
              }`}
            >
              30 ngày
            </button>
          </div>
          <button
            type="button"
            onClick={() => void load(days)}
            disabled={loading}
            className="soc-btn-secondary text-xs py-2"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Làm mới
          </button>
        </div>
      </div>

      {/* Quick Lookup Bar */}
      <form onSubmit={handleQuickLookup} className="soc-card p-3 flex flex-col sm:flex-row gap-2.5">
        <div className="relative flex-1">
          <Search className="h-4 w-4 text-cyan-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={quickIoc}
            onChange={(e) => setQuickIoc(e.target.value)}
            placeholder="Tra cứu nhanh IPv4/IPv6, domain, URL (hỗ trợ defang), MD5/SHA1/SHA256..."
            className="soc-input pl-10 font-mono text-sm"
          />
        </div>
        <button type="submit" disabled={quickLoading || !quickIoc.trim()} className="soc-btn-primary shrink-0">
          {quickLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : <ArrowRight className="h-4 w-4" />}
          Tra cứu ngay
        </button>
      </form>

      {/* KPI Grid */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
        {kpiCards.map((card) => {
          const Icon = card.icon;
          return (
            <div key={card.label} className="soc-card p-4 flex flex-col gap-3">
              <div className="flex items-center justify-between">
                <div className={`flex h-9 w-9 items-center justify-center rounded-lg border ${card.accent}`}>
                  <Icon className="h-4 w-4" />
                </div>
                {card.glossary && <GlossaryTooltip termKey={card.glossary} />}
              </div>
              <div>
                <div className="font-mono text-2xl font-bold text-white">
                  {loading ? '—' : card.value.toLocaleString('vi-VN')}
                </div>
                <div className="text-xs text-slate-400 mt-0.5">{card.label}</div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Charts Row 1 */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="soc-card p-5 xl:col-span-2 flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">
              Lượt tra cứu theo thời gian ({days} ngày qua)
            </h2>
            <span className="text-[11px] font-mono text-slate-500">Time-series</span>
          </div>
          <div className="h-64 w-full">
            {trend.length === 0 ? (
              <div className="h-full flex items-center justify-center text-sm text-slate-500">
                Chưa có dữ liệu biểu đồ.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trend} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <defs>
                    <linearGradient id="lookupGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      border: '1px solid #334155',
                      borderRadius: '0.5rem',
                      fontSize: '12px',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="count"
                    name="Lượt tra cứu"
                    stroke="#06b6d4"
                    strokeWidth={2}
                    fill="url(#lookupGrad)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* Donut Verdict */}
        <div className="soc-card p-5 flex flex-col">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-white">
              Phân bố Phán quyết
              <GlossaryTooltip termKey="UNKNOWN_VS_BENIGN" />
            </h2>
          </div>
          <div className="h-48 w-full">
            {verdictDist.length === 0 ? (
              <div className="h-full flex items-center justify-center text-sm text-slate-500">
                Chưa có dữ liệu.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={verdictDist}
                    dataKey="count"
                    nameKey="name"
                    innerRadius={52}
                    outerRadius={78}
                    paddingAngle={2}
                  >
                    {verdictDist.map((entry) => (
                      <Cell key={entry.verdict} fill={entry.color} stroke="#070b14" strokeWidth={2} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      border: '1px solid #334155',
                      borderRadius: '0.5rem',
                      fontSize: '12px',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
          <div className="grid grid-cols-2 gap-2 mt-3 text-xs">
            {verdictDist.map((v) => (
              <div key={v.verdict} className="flex items-center justify-between rounded-lg bg-surface/60 px-2.5 py-1.5 border border-border/60">
                <span className="flex items-center gap-1.5 text-slate-300 truncate">
                  <span className="h-2.5 w-2.5 rounded-full shrink-0" style={{ backgroundColor: v.color }} />
                  <span className="truncate">{v.name}</span>
                </span>
                <span className="font-mono font-semibold text-white ml-1">{v.count}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Charts Row 2 */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="soc-card p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Phân bố loại IOC</h2>
          <div className="h-52">
            {typeDist.length === 0 ? (
              <div className="h-full flex items-center justify-center text-sm text-slate-500">Chưa có dữ liệu.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={typeDist} margin={{ top: 4, right: 8, left: -20, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      border: '1px solid #334155',
                      borderRadius: '0.5rem',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" name="Số lượng" radius={[4, 4, 0, 0]}>
                    {typeDist.map((entry, idx) => (
                      <Cell key={entry.name} fill={TYPE_COLORS[idx % TYPE_COLORS.length]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="soc-card p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Top nguồn phát hiện</h2>
          <div className="space-y-3">
            {topSources.length === 0 ? (
              <div className="text-sm text-slate-500 py-8 text-center">Chưa có dữ liệu nguồn.</div>
            ) : (
              topSources.slice(0, 5).map((src) => {
                const max = Math.max(1, ...topSources.map((s) => s.count));
                const pct = Math.round((src.count / max) * 100);
                return (
                  <div key={src.name} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-mono text-slate-200">{src.name}</span>
                      <span className="font-mono text-cyan-300">{src.count}</span>
                    </div>
                    <div className="h-2 rounded-full bg-surface overflow-hidden">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-indigo-500"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        <div className="soc-card p-5">
          <h2 className="text-sm font-semibold text-white mb-4">
            {data?.topMalware?.length ? 'Top Malware' : 'Top Tags'}
          </h2>
          <div className="flex flex-wrap gap-2">
            {topTagsOrMalware.length === 0 ? (
              <div className="w-full text-sm text-slate-500 py-8 text-center">Chưa có dữ liệu.</div>
            ) : (
              topTagsOrMalware.slice(0, 12).map((item) => (
                <Link
                  key={item.name}
                  to={`/iocs?${data?.topMalware?.length ? 'q' : 'tag'}=${encodeURIComponent(item.name)}`}
                  className="inline-flex items-center gap-1.5 rounded-full border border-border bg-surface/80 hover:border-cyan-500/40 px-3 py-1.5 text-xs text-slate-200 transition"
                >
                  <span className="font-mono">{item.name}</span>
                  <span className="rounded-full bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                    {item.count}
                  </span>
                </Link>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Recent High-Risk IOCs */}
      <div className="soc-card overflow-hidden">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-border bg-surface/50">
          <h2 className="text-sm font-semibold text-white">IOC rủi ro cao gần đây</h2>
          <Link to="/iocs?sort=score_desc" className="text-xs text-cyan-400 hover:text-cyan-300 font-medium">
            Xem tất cả →
          </Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full table-fixed min-w-[680px]">
            <thead>
              <tr>
                <th className="soc-th w-[38%]">Giá trị (Defanged)</th>
                <th className="soc-th w-[12%]">Loại</th>
                <th className="soc-th w-[20%]">Phán quyết</th>
                <th className="soc-th w-[14%]">Điểm rủi ro</th>
                <th className="soc-th w-[16%]">Cập nhật</th>
              </tr>
            </thead>
            <tbody>
              {recentHighRisk.length === 0 ? (
                <tr>
                  <td colSpan={5} className="soc-td text-center text-slate-500 py-8">
                    Chưa có IOC rủi ro cao nào. Hãy thử tra cứu tại trang Tra cứu IOC!
                  </td>
                </tr>
              ) : (
                recentHighRisk.map((ioc) => (
                  <tr
                    key={ioc.id}
                    onClick={() => navigate(`/iocs/${ioc.id}`)}
                    className="hover:bg-slate-800/40 cursor-pointer transition"
                  >
                    <td className="soc-td font-mono text-xs text-cyan-200 truncate" title={ioc.defangedValue || ioc.value}>
                      {ioc.defangedValue || ioc.value}
                    </td>
                    <td className="soc-td">
                      <IocTypeBadge type={ioc.type} />
                    </td>
                    <td className="soc-td">
                      <VerdictBadge verdict={ioc.verdict} />
                    </td>
                    <td className="soc-td font-mono font-semibold text-white whitespace-nowrap">
                      {ioc.riskScore !== null && ioc.riskScore !== undefined ? `${ioc.riskScore}/100` : 'N/A'}
                    </td>
                    <td className="soc-td text-xs text-slate-400 whitespace-nowrap">
                      {formatRelativeTime(ioc.updatedAt || ioc.lastSeen)}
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
};
