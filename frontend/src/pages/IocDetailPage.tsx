import React, { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowLeft,
  Briefcase,
  Check,
  Code2,
  Copy,
  Download,
  Eye,
  EyeOff,
  HelpCircle,
  Loader2,
  Network,
  Plus,
  RefreshCw,
  Shield,
  Tag as TagIcon,
  TrendingUp,
  X,
} from 'lucide-react';
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api, extractErrorMessage } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import type {
  CaseItem,
  Entity,
  GeneratedRuleResponse,
  GraphResponse,
  IocDetail,
  MitreTechnique,
  PageResponse,
  RuleType,
  ScoreSnapshot,
} from '../lib/types';
import {
  buildSafeIocSummaryMarkdown,
  copyToClipboard,
  defangValue,
  formatDateTime,
  safeDownloadText,
} from '../lib/iocUtils';
import { VerdictBadge } from '../components/VerdictBadge';
import { IocTypeBadge } from '../components/IocTypeBadge';
import { StatusBadge } from '../components/StatusBadge';
import { RiskGauge } from '../components/RiskGauge';
import { ThreatGraph } from '../components/ThreatGraph';
import { GlossaryTooltip } from '../components/GlossaryTooltip';
import { Modal } from '../components/Modal';
import { useToast } from '../components/Toast';

type DetailTab = 'sources' | 'history' | 'context' | 'rules';

const RELATION_TYPES = ['delivers', 'belongs-to', 'uses', 'attributed-to', 'communicates-with', 'hosts'];

export const IocDetailPage: React.FC = () => {
  const { id } = useParams();
  const { hasRole } = useAuth();
  const toast = useToast();

  const [ioc, setIoc] = useState<IocDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [showDefanged, setShowDefanged] = useState(true);
  const [tab, setTab] = useState<DetailTab>('sources');
  const [copiedSummary, setCopiedSummary] = useState(false);

  // History
  const [snapshots, setSnapshots] = useState<ScoreSnapshot[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(false);

  // Context & Graph
  const [graph, setGraph] = useState<GraphResponse | null>(null);
  const [graphDepth, setGraphDepth] = useState<1 | 2>(1);
  const [loadingGraph, setLoadingGraph] = useState(false);
  const [newTag, setNewTag] = useState('');
  const [mitreCatalog, setMitreCatalog] = useState<MitreTechnique[]>([]);
  const [selectedMitre, setSelectedMitre] = useState('');
  const [entities, setEntities] = useState<Entity[]>([]);
  const [relEntityId, setRelEntityId] = useState('');
  const [relType, setRelType] = useState('delivers');
  const [relConf, setRelConf] = useState('MEDIUM');

  // Rules
  const [ruleType, setRuleType] = useState<RuleType>('sigma');
  const [ruleData, setRuleData] = useState<GeneratedRuleResponse | null>(null);
  const [loadingRule, setLoadingRule] = useState(false);
  const [copiedRule, setCopiedRule] = useState(false);

  // Watch & Case Modal
  const [watchBusy, setWatchBusy] = useState(false);
  const [caseModalOpen, setCaseModalOpen] = useState(false);
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState('');
  const [addingToCase, setAddingToCase] = useState(false);

  const loadIoc = async () => {
    if (!id) return;
    setLoading(true);
    try {
      const { data } = await api.get<IocDetail>(`/iocs/${id}`);
      setIoc(data);
    } catch (err) {
      toast.error(extractErrorMessage(err));
      setIoc(null);
    } finally {
      setLoading(false);
    }
  };

  const loadHistory = async () => {
    if (!id) return;
    setLoadingHistory(true);
    try {
      const { data } = await api.get<{ items: ScoreSnapshot[] }>(`/iocs/${id}/score-history`);
      setSnapshots(data.items || []);
    } catch {
      setSnapshots([]);
    } finally {
      setLoadingHistory(false);
    }
  };

  const loadGraph = async (depth: 1 | 2) => {
    if (!id) return;
    setLoadingGraph(true);
    try {
      const { data } = await api.get<GraphResponse>(`/iocs/${id}/graph`, {
        params: { depth, maxNodes: 50 },
      });
      setGraph(data);
    } catch {
      setGraph(null);
    } finally {
      setLoadingGraph(false);
    }
  };

  const loadRule = async (rt: RuleType) => {
    if (!id) return;
    setLoadingRule(true);
    try {
      const { data } = await api.get<GeneratedRuleResponse>(`/iocs/${id}/rules`, {
        params: { type: rt },
      });
      setRuleData(data);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoadingRule(false);
    }
  };

  useEffect(() => {
    void loadIoc();
  }, [id]);

  useEffect(() => {
    if (tab === 'history') void loadHistory();
    if (tab === 'context') {
      void loadGraph(graphDepth);
      if (mitreCatalog.length === 0) {
        api.get<{ items: MitreTechnique[] }>('/mitre').then((r) => setMitreCatalog(r.data.items || [])).catch(() => {});
      }
      if (entities.length === 0) {
        api.get<PageResponse<Entity>>('/entities', { params: { page: 1, size: 100 } }).then((r) => setEntities(r.data.items || [])).catch(() => {});
      }
    }
    if (tab === 'rules') void loadRule(ruleType);
  }, [tab, id]);

  useEffect(() => {
    if (tab === 'context') void loadGraph(graphDepth);
  }, [graphDepth]);

  useEffect(() => {
    if (tab === 'rules') void loadRule(ruleType);
  }, [ruleType]);

  const handleRefresh = async () => {
    if (!ioc) return;
    setRefreshing(true);
    try {
      const { data } = await api.post<IocDetail>('/iocs/lookup', {
        value: ioc.value,
        refresh: true,
      });
      setIoc(data);
      toast.success('Đã làm mới dữ liệu từ các nguồn CTI.');
      if (tab === 'history') void loadHistory();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setRefreshing(false);
    }
  };

  const handleToggleWatch = async () => {
    if (!ioc) return;
    setWatchBusy(true);
    try {
      if (ioc.isWatched) {
        await api.delete(`/watchlist/${ioc.id}`);
        setIoc({ ...ioc, isWatched: false });
        toast.info('Đã bỏ theo dõi IOC khỏi Watchlist.');
      } else {
        await api.post('/watchlist', {
          iocId: ioc.id,
          scoreDeltaThreshold: 10,
          notifyOnVerdictChange: true,
        });
        setIoc({ ...ioc, isWatched: true });
        toast.success('Đã thêm IOC vào Watchlist!');
      }
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setWatchBusy(false);
    }
  };

  const openCaseModal = async () => {
    setCaseModalOpen(true);
    try {
      const { data } = await api.get<PageResponse<CaseItem>>('/cases', { params: { page: 1, size: 50 } });
      setCases(data.items || []);
      if (data.items?.length && !selectedCaseId) setSelectedCaseId(String(data.items[0].id));
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleAttachToCase = async () => {
    if (!ioc || !selectedCaseId) return;
    setAddingToCase(true);
    try {
      await api.post(`/cases/${selectedCaseId}/iocs`, { iocId: ioc.id });
      toast.success('Đã gắn IOC vào Case điều tra.');
      setCaseModalOpen(false);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setAddingToCase(false);
    }
  };

  const handleAddTag = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ioc || !newTag.trim()) return;
    try {
      const { data } = await api.post<{ tags: IocDetail['tags'] }>(`/iocs/${ioc.id}/tags`, {
        name: newTag.trim(),
      });
      setIoc({ ...ioc, tags: data.tags });
      setNewTag('');
      toast.success('Đã thêm tag.');
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleRemoveTag = async (tagId: number) => {
    if (!ioc) return;
    try {
      const { data } = await api.delete<{ tags: IocDetail['tags'] }>(`/iocs/${ioc.id}/tags/${tagId}`);
      setIoc({ ...ioc, tags: data.tags });
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleAddMitre = async () => {
    if (!ioc || !selectedMitre) return;
    try {
      const { data } = await api.post<{ mitreTechniques: MitreTechnique[] }>(`/iocs/${ioc.id}/mitre`, {
        techniqueId: selectedMitre,
      });
      setIoc({ ...ioc, mitreTechniques: data.mitreTechniques });
      setSelectedMitre('');
      toast.success('Đã gắn kỹ thuật MITRE ATT&CK.');
      void loadGraph(graphDepth);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleRemoveMitre = async (techId: string) => {
    if (!ioc) return;
    try {
      const { data } = await api.delete<{ mitreTechniques: MitreTechnique[] }>(
        `/iocs/${ioc.id}/mitre/${encodeURIComponent(techId)}`
      );
      setIoc({ ...ioc, mitreTechniques: data.mitreTechniques });
      void loadGraph(graphDepth);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleAddRelation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ioc || !relEntityId) return;
    try {
      const { data } = await api.post<{ relations: IocDetail['relations'] }>(
        `/iocs/${ioc.id}/relations`,
        {
          entityId: Number(relEntityId),
          relationType: relType,
          confidence: relConf,
        }
      );
      setIoc({ ...ioc, relations: data.relations });
      setRelEntityId('');
      toast.success('Đã liên kết thực thể CTI.');
      void loadGraph(graphDepth);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleRemoveRelation = async (relId: number) => {
    if (!ioc) return;
    try {
      const { data } = await api.delete<{ relations: IocDetail['relations'] }>(
        `/iocs/${ioc.id}/relations/${relId}`
      );
      setIoc({ ...ioc, relations: data.relations });
      void loadGraph(graphDepth);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-24 text-slate-400 gap-3">
        <Loader2 className="h-7 w-7 animate-spin text-cyan-400" />
        <span className="text-sm">Đang tải thông tin chi tiết IOC...</span>
      </div>
    );
  }

  if (!ioc) {
    return (
      <div className="soc-card max-w-lg mx-auto mt-12 p-8 text-center space-y-4">
        <Shield className="h-10 w-10 text-slate-500 mx-auto" />
        <h2 className="text-lg font-semibold text-white">Không tìm thấy IOC</h2>
        <Link to="/iocs" className="soc-btn-secondary">
          <ArrowLeft className="h-4 w-4" />
          Quay lại Danh sách IOC
        </Link>
      </div>
    );
  }

  const displayValue = showDefanged
    ? ioc.defangedValue || defangValue(ioc.value)
    : ioc.value;

  const isPartial =
    (ioc.sourceResults || []).some((s) => ['TIMEOUT', 'ERROR', 'RATE_LIMITED'].includes(s.status)) ||
    ((ioc.sourcesResponded ?? 0) < (ioc.sourcesTotal ?? 5) && (ioc.sourcesTotal ?? 5) > 0);

  const historyChartData = snapshots.map((s) => ({
    time: formatDateTime(s.recordedAt || s.checkedAt || s.createdAt),
    score: s.riskScore ?? 0,
    verdict: s.verdict,
  }));

  const parseVtRatio = (signal?: string | null): number | null => {
    if (!signal) return null;
    const m = signal.match(/(\d+)\s*\/\s*(\d+)/);
    if (!m) return null;
    const denom = Number(m[2]);
    if (!denom) return null;
    return Math.min(100, Math.round((Number(m[1]) / denom) * 100));
  };

  return (
    <div className="space-y-5 animate-fade-in">
      {/* Breadcrumb */}
      <Link
        to="/iocs"
        className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-cyan-300 transition"
      >
        <ArrowLeft className="h-3.5 w-3.5" />
        Quay lại Danh sách IOC
      </Link>

      {/* Hero Header Card */}
      <div className="soc-card p-5 lg:p-6">
        <div className="flex flex-col lg:flex-row lg:items-center gap-6">
          <RiskGauge
            score={ioc.riskScore}
            verdict={ioc.verdict}
            hasAnyVerdict={ioc.hasAnyVerdict}
            size={116}
          />

          <div className="flex-1 min-w-0 space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <IocTypeBadge type={ioc.type} />
              <VerdictBadge verdict={ioc.verdict} showCode size="md" />
              {ioc.dataMode && <StatusBadge status={ioc.dataMode} mono />}
              {ioc.cacheHit && <StatusBadge status="CACHED" mono />}
              <GlossaryTooltip termKey="MOCK_VS_LIVE" />
            </div>

            {/* NEVER render IOC as <a href>! Strict XSS / click-safety */}
            <div className="flex flex-wrap items-center gap-2">
              <code className="font-mono text-lg sm:text-xl font-semibold text-white break-all bg-surface/80 border border-border rounded-lg px-3 py-1.5">
                {displayValue}
              </code>
              <button
                type="button"
                onClick={() => setShowDefanged((v) => !v)}
                className="soc-btn-ghost text-xs border border-border rounded-lg"
                title={showDefanged ? 'Hiện chuỗi gốc (chỉ text, không tạo liên kết)' : 'Defang an toàn'}
              >
                {showDefanged ? <Eye className="h-3.5 w-3.5" /> : <EyeOff className="h-3.5 w-3.5" />}
                {showDefanged ? 'Xem gốc' : 'Defang'}
              </button>
              <button
                type="button"
                onClick={async () => {
                  const ok = await copyToClipboard(ioc.defangedValue || defangValue(ioc.value));
                  if (ok) toast.success('Đã sao chép bản defang an toàn.');
                }}
                className="soc-btn-ghost text-xs border border-border rounded-lg"
                title="Sao chép bản defang"
              >
                <Copy className="h-3.5 w-3.5" />
              </button>
            </div>

            {ioc.summary && <p className="text-sm text-slate-300 leading-relaxed">{ioc.summary}</p>}

            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
              <span>
                Nguồn phản hồi:{' '}
                <strong className="font-mono text-slate-200">
                  {ioc.sourcesResponded ?? 0}/{ioc.sourcesTotal ?? 5}
                </strong>
              </span>
              <span>
                Độ tin cậy:{' '}
                <strong className="font-mono text-slate-200">{ioc.confidence || 'NONE'}</strong>
                <GlossaryTooltip termKey="CONFIDENCE" />
              </span>
              <span>
                Cập nhật:{' '}
                <strong className="text-slate-200">{formatDateTime(ioc.updatedAt || ioc.lastSeen)}</strong>
              </span>
            </div>
          </div>

          {/* Actions */}
          <div className="flex flex-wrap lg:flex-col gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void handleRefresh()}
              disabled={refreshing}
              className="soc-btn-primary text-xs"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
              Làm mới
            </button>
            <button
              type="button"
              onClick={() => void handleToggleWatch()}
              disabled={watchBusy}
              className={`soc-btn-secondary text-xs ${
                ioc.isWatched ? 'border-amber-500/45 text-amber-300 bg-amber-500/10' : ''
              }`}
            >
              <Eye className="h-3.5 w-3.5" />
              {ioc.isWatched ? 'Đang theo dõi' : 'Watch'}
            </button>
            {hasRole('ANALYST', 'ADMIN') && (
              <button type="button" onClick={() => void openCaseModal()} className="soc-btn-secondary text-xs">
                <Briefcase className="h-3.5 w-3.5" />
                Thêm vào Case
              </button>
            )}
            <button
              type="button"
              onClick={async () => {
                const ok = await copyToClipboard(buildSafeIocSummaryMarkdown(ioc));
                if (ok) {
                  setCopiedSummary(true);
                  toast.success('Đã sao chép tóm tắt Markdown (đã defang).');
                  setTimeout(() => setCopiedSummary(false), 2000);
                }
              }}
              className="soc-btn-secondary text-xs"
            >
              {copiedSummary ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              Copy Tóm tắt
            </button>
          </div>
        </div>
      </div>

      {/* UNKNOWN warning banner */}
      {(!ioc.hasAnyVerdict || ioc.verdict === 'UNKNOWN') && (
        <div className="flex items-start gap-3 rounded-xl border border-slate-500/45 bg-slate-800/60 p-4 text-sm text-slate-200">
          <HelpCircle className="h-5 w-5 text-slate-400 shrink-0 mt-0.5" />
          <div>
            <div className="font-semibold flex items-center">
              Không tìm thấy dữ liệu không đồng nghĩa với an toàn
              <GlossaryTooltip termKey="UNKNOWN_VS_BENIGN" forceShow />
            </div>
            <p className="text-xs text-slate-400 mt-1">
              Hiện chưa có nguồn CTI nào trả về phán quyết xác định cho IOC này. Trạng thái{' '}
              <span className="font-mono text-slate-200">UNKNOWN</span> được giữ màu xám trung lập để tránh chủ quan trong vận hành SOC.
            </p>
          </div>
        </div>
      )}

      {/* Partial failure banner */}
      {isPartial && (
        <div className="flex items-start gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-sm text-amber-200">
          <AlertTriangle className="h-5 w-5 text-amber-400 shrink-0 mt-0.5" />
          <div>
            <div className="font-semibold">
              Kết quả một phần ({ioc.sourcesResponded ?? 0}/{ioc.sourcesTotal ?? 5} nguồn phản hồi thành công)
            </div>
            <p className="text-xs text-amber-300/85 mt-0.5">
              Một số connector gặp Timeout, Rate Limit hoặc Error — điểm số hiện tại được tổng hợp từ các nguồn khả dụng.
            </p>
          </div>
        </div>
      )}

      {/* Tabs */}
      <div className="flex flex-wrap gap-1 border-b border-border">
        {[
          { key: 'sources' as const, label: 'Nguồn & Chấm điểm', icon: Shield },
          { key: 'history' as const, label: 'Lịch sử điểm', icon: TrendingUp },
          { key: 'context' as const, label: 'Ngữ cảnh & Threat Graph', icon: Network },
          { key: 'rules' as const, label: 'Sinh Rule mẫu', icon: Code2 },
        ].map((t) => {
          const Icon = t.icon;
          return (
            <button
              key={t.key}
              type="button"
              onClick={() => setTab(t.key)}
              className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition ${
                tab === t.key
                  ? 'border-cyan-400 text-cyan-300'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="h-4 w-4" />
              {t.label}
            </button>
          );
        })}
      </div>

      {/* TAB 1: Sources & Score Breakdown */}
      {tab === 'sources' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {(ioc.sourceResults || []).map((src) => {
              const vtPct = src.source === 'VIRUSTOTAL' ? parseVtRatio(src.signal) : null;
              return (
                <div key={src.source} className="soc-card p-4 space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="font-mono text-sm font-semibold text-white">{src.source}</div>
                      <div className="flex items-center gap-1.5 mt-1">
                        <StatusBadge status={src.mode} mono />
                        {src.cached && <StatusBadge status="CACHED" mono />}
                      </div>
                    </div>
                    <StatusBadge status={src.status} mono />
                  </div>

                  <div className="flex items-center justify-between text-xs border-t border-border/60 pt-2.5">
                    <span className="text-slate-400">Phán quyết</span>
                    {src.verdict ? (
                      <VerdictBadge verdict={src.verdict} />
                    ) : (
                      <span className="text-slate-500 font-mono">—</span>
                    )}
                  </div>

                  <div className="text-xs text-slate-300 min-h-[2.25rem] break-words">
                    {src.signal || src.errorMessage || 'Không có tín hiệu bổ sung'}
                  </div>

                  {vtPct !== null && (
                    <div className="space-y-1">
                      <div className="flex justify-between text-[10px] font-mono text-slate-400">
                        <span>Tỷ lệ phát hiện VT</span>
                        <span>{vtPct}%</span>
                      </div>
                      <div className="h-2 rounded-full bg-surface overflow-hidden">
                        <div
                          className={`h-full rounded-full ${
                            vtPct >= 30 ? 'bg-rose-500' : vtPct > 0 ? 'bg-amber-500' : 'bg-emerald-500'
                          }`}
                          style={{ width: `${vtPct}%` }}
                        />
                      </div>
                    </div>
                  )}

                  <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 pt-1 border-t border-border/50">
                    <span>Conf: {src.confidence ?? '—'}</span>
                    <span>{src.latencyMs != null ? `${src.latencyMs}ms` : '—'}</span>
                  </div>
                </div>
              );
            })}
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
                  {(ioc.scoreBreakdown || []).length === 0 ? (
                    <tr>
                      <td colSpan={7} className="soc-td text-center text-slate-500 py-8">
                        Chưa có đóng góp điểm nào (các nguồn không trả về tín hiệu đánh giá).
                      </td>
                    </tr>
                  ) : (
                    ioc.scoreBreakdown.map((row, idx) => (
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
      )}

      {/* TAB 2: Score History */}
      {tab === 'history' && (
        <div className="soc-card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Biến động điểm rủi ro theo thời gian</h3>
            <span className="text-xs text-slate-500 font-mono">{snapshots.length} snapshot</span>
          </div>
          {loadingHistory ? (
            <div className="py-16 text-center text-slate-400 text-sm">
              <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
              Đang tải lịch sử...
            </div>
          ) : historyChartData.length === 0 ? (
            <div className="py-16 text-center text-slate-500 text-sm">
              Chưa có lịch sử biến động điểm cho IOC này.
            </div>
          ) : (
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={historyChartData} margin={{ top: 10, right: 16, left: -12, bottom: 4 }}>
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
      )}

      {/* TAB 3: Context & Threat Graph */}
      {tab === 'context' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {/* Tags */}
            <div className="soc-card p-4 space-y-3">
              <h3 className="text-sm font-semibold text-white flex items-center gap-1.5">
                <TagIcon className="h-4 w-4 text-cyan-400" /> Tags
              </h3>
              <div className="flex flex-wrap gap-1.5 min-h-[32px]">
                {(ioc.tags || []).length === 0 ? (
                  <span className="text-xs text-slate-500">Chưa có tag nào.</span>
                ) : (
                  ioc.tags.map((t) => (
                    <span
                      key={t.id}
                      className="inline-flex items-center gap-1 rounded-full bg-surface border border-border px-2.5 py-1 text-xs font-mono text-slate-200"
                    >
                      #{t.name}
                      <button
                        type="button"
                        onClick={() => void handleRemoveTag(t.id)}
                        className="text-slate-500 hover:text-rose-400"
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </span>
                  ))
                )}
              </div>
              <form onSubmit={handleAddTag} className="flex gap-2">
                <input
                  value={newTag}
                  onChange={(e) => setNewTag(e.target.value)}
                  placeholder="Thêm tag mới..."
                  className="soc-input text-xs py-1.5"
                />
                <button type="submit" disabled={!newTag.trim()} className="soc-btn-secondary text-xs py-1.5 px-3">
                  <Plus className="h-3.5 w-3.5" />
                </button>
              </form>
            </div>

            {/* MITRE */}
            <div className="soc-card p-4 space-y-3">
              <h3 className="text-sm font-semibold text-white flex items-center">
                MITRE ATT&CK
                <GlossaryTooltip termKey="MITRE" />
              </h3>
              <div className="space-y-1.5 min-h-[32px]">
                {(ioc.mitreTechniques || []).length === 0 ? (
                  <span className="text-xs text-slate-500">Chưa gắn kỹ thuật nào.</span>
                ) : (
                  ioc.mitreTechniques.map((m) => (
                    <div
                      key={m.id}
                      className="flex items-start justify-between gap-2 rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-1.5 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="font-mono font-semibold text-emerald-300">{m.id} — {m.name}</div>
                        <div className="text-[10px] text-emerald-200/70">{m.tactic}</div>
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleRemoveMitre(m.id)}
                        className="text-slate-400 hover:text-rose-400 shrink-0"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))
                )}
              </div>
              <div className="flex gap-2">
                <select
                  value={selectedMitre}
                  onChange={(e) => setSelectedMitre(e.target.value)}
                  className="soc-select text-xs py-1.5 flex-1 min-w-0"
                >
                  <option value="">Chọn kỹ thuật MITRE...</option>
                  {mitreCatalog.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.id} — {m.name} ({m.tactic})
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  disabled={!selectedMitre}
                  onClick={() => void handleAddMitre()}
                  className="soc-btn-secondary text-xs py-1.5 px-3"
                >
                  <Plus className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            {/* Entities Relations */}
            <div className="soc-card p-4 space-y-3">
              <h3 className="text-sm font-semibold text-white">Liên kết Thực thể CTI</h3>
              <div className="space-y-1.5 max-h-36 overflow-y-auto min-h-[32px]">
                {(ioc.relations || []).length === 0 ? (
                  <span className="text-xs text-slate-500">Chưa có liên kết nào.</span>
                ) : (
                  ioc.relations.map((r) => (
                    <div
                      key={r.id}
                      className="flex items-center justify-between gap-2 rounded-lg border border-border bg-surface/60 px-2.5 py-1.5 text-xs"
                    >
                      <div className="min-w-0 truncate">
                        <span className="font-mono text-[10px] text-amber-300 mr-1.5">{r.relationType}</span>
                        <span className="font-semibold text-slate-100">{r.entityName}</span>
                        <span className="text-[10px] text-slate-500 ml-1">({r.entityType})</span>
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleRemoveRelation(r.id)}
                        className="text-slate-500 hover:text-rose-400 shrink-0"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))
                )}
              </div>
              <form onSubmit={handleAddRelation} className="space-y-2">
                <select
                  value={relEntityId}
                  onChange={(e) => setRelEntityId(e.target.value)}
                  className="soc-select text-xs py-1.5 w-full"
                >
                  <option value="">Chọn Malware / Campaign / Actor...</option>
                  {entities.map((ent) => (
                    <option key={ent.id} value={ent.id}>
                      [{ent.type}] {ent.name}
                    </option>
                  ))}
                </select>
                <div className="flex gap-2">
                  <select value={relType} onChange={(e) => setRelType(e.target.value)} className="soc-select text-xs py-1.5 flex-1">
                    {RELATION_TYPES.map((rt) => (
                      <option key={rt} value={rt}>{rt}</option>
                    ))}
                  </select>
                  <select value={relConf} onChange={(e) => setRelConf(e.target.value)} className="soc-select text-xs py-1.5 w-24">
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                  <button type="submit" disabled={!relEntityId} className="soc-btn-secondary text-xs py-1.5 px-3">
                    <Plus className="h-3.5 w-3.5" />
                  </button>
                </div>
              </form>
            </div>
          </div>

          <div className="space-y-2">
            <h3 className="text-sm font-semibold text-white">Threat Graph (Đồ thị mối đe dọa)</h3>
            <ThreatGraph
              nodes={graph?.nodes || []}
              edges={graph?.edges || []}
              truncated={graph?.truncated}
              depth={graphDepth}
              onDepthChange={setGraphDepth}
              loading={loadingGraph}
              rootNodeId={`ioc:${ioc.id}`}
            />
          </div>
        </div>
      )}

      {/* TAB 4: Rule Generator */}
      {tab === 'rules' && (
        <div className="soc-card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="inline-flex rounded-lg border border-border bg-surface p-0.5 text-xs">
              {(['sigma', 'yara', 'snort'] as RuleType[]).map((rt) => (
                <button
                  key={rt}
                  type="button"
                  onClick={() => setRuleType(rt)}
                  className={`px-3.5 py-1.5 rounded-md font-mono uppercase font-semibold transition ${
                    ruleType === rt ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {rt}
                </button>
              ))}
              <GlossaryTooltip termKey={ruleType.toUpperCase()} />
            </div>

            {ruleData && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={async () => {
                    const ok = await copyToClipboard(ruleData.content);
                    if (ok) {
                      setCopiedRule(true);
                      toast.success('Đã sao chép rule.');
                      setTimeout(() => setCopiedRule(false), 2000);
                    }
                  }}
                  className="soc-btn-secondary text-xs"
                >
                  {copiedRule ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  Sao chép
                </button>
                <button
                  type="button"
                  onClick={() => safeDownloadText(ruleData.filename, ruleData.content)}
                  className="soc-btn-primary text-xs"
                >
                  <Download className="h-3.5 w-3.5" />
                  Tải {ruleData.filename}
                </button>
              </div>
            )}
          </div>

          <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
            <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
            <span>
              {ruleData?.warning || 'Rule mẫu — cần kiểm thử kỹ (false positive / syntax) trước khi triển khai production.'}
            </span>
          </div>

          {loadingRule ? (
            <div className="py-12 text-center text-slate-400 text-sm">
              <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
              Đang sinh rule mẫu...
            </div>
          ) : (
            <pre className="rounded-xl border border-border bg-canvas p-4 font-mono text-xs text-cyan-100 overflow-x-auto leading-relaxed max-h-[460px]">
              {ruleData?.content || 'Không có dữ liệu rule.'}
            </pre>
          )}
        </div>
      )}

      {/* Attach to Case Modal */}
      <Modal
        open={caseModalOpen}
        onClose={() => setCaseModalOpen(false)}
        title="Thêm IOC vào Case điều tra"
        size="sm"
        footer={
          <>
            <button type="button" onClick={() => setCaseModalOpen(false)} className="soc-btn-secondary">
              Hủy
            </button>
            <button
              type="button"
              onClick={() => void handleAttachToCase()}
              disabled={addingToCase || !selectedCaseId}
              className="soc-btn-primary"
            >
              {addingToCase ? 'Đang thêm...' : 'Thêm vào Case'}
            </button>
          </>
        }
      >
        {cases.length === 0 ? (
          <div className="text-sm text-slate-400 space-y-2">
            <p>Chưa có Case điều tra nào.</p>
            <Link to="/cases" className="text-cyan-400 hover:underline">
              Tạo Case mới →
            </Link>
          </div>
        ) : (
          <div>
            <label className="soc-label">Chọn Case</label>
            <select
              value={selectedCaseId}
              onChange={(e) => setSelectedCaseId(e.target.value)}
              className="soc-select w-full"
            >
              {cases.map((c) => (
                <option key={c.id} value={c.id}>
                  #{c.id} — {c.title} ({c.status})
                </option>
              ))}
            </select>
          </div>
        )}
      </Modal>
    </div>
  );
};
