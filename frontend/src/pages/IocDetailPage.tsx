import React, { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, Code2, Loader2, Network, Shield, TrendingUp } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import type {
  Entity,
  GeneratedRuleResponse,
  GraphResponse,
  IocDetail,
  MitreTechnique,
  PageResponse,
  RuleType,
  ScoreSnapshot,
} from '../lib/types';
import { useToast } from '../components/Toast';
import { IocHeroHeader } from '../components/ioc/IocHeroHeader';
import { IocStatusBanners } from '../components/ioc/IocStatusBanners';
import { IocAttachCaseModal } from '../components/ioc/IocAttachCaseModal';
import { IocOverviewTab } from '../components/ioc/IocOverviewTab';
import { IocHistoryTab } from '../components/ioc/IocHistoryTab';
import { IocContextTab, type AddRelationPayload } from '../components/ioc/IocContextTab';
import { IocRulesTab } from '../components/ioc/IocRulesTab';

type DetailTab = 'sources' | 'history' | 'context' | 'rules';

interface DetailTabDefinition {
  key: DetailTab;
  label: string;
  icon: LucideIcon;
}

const DETAIL_TABS: readonly DetailTabDefinition[] = [
  { key: 'sources', label: 'Nguồn & Chấm điểm', icon: Shield },
  { key: 'history', label: 'Lịch sử điểm', icon: TrendingUp },
  { key: 'context', label: 'Ngữ cảnh & Threat Graph', icon: Network },
  { key: 'rules', label: 'Sinh Rule mẫu', icon: Code2 },
];

export const IocDetailPage: React.FC = () => {
  const { id } = useParams();
  const { hasRole } = useAuth();
  const toast = useToast();

  const [ioc, setIoc] = useState<IocDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [tab, setTab] = useState<DetailTab>('sources');

  const [snapshots, setSnapshots] = useState<ScoreSnapshot[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(false);

  const [graph, setGraph] = useState<GraphResponse | null>(null);
  const [graphDepth, setGraphDepth] = useState<1 | 2>(1);
  const [loadingGraph, setLoadingGraph] = useState(false);
  const [mitreCatalog, setMitreCatalog] = useState<MitreTechnique[]>([]);
  const [entities, setEntities] = useState<Entity[]>([]);

  const [ruleType, setRuleType] = useState<RuleType>('sigma');
  const [ruleData, setRuleData] = useState<GeneratedRuleResponse | null>(null);
  const [loadingRule, setLoadingRule] = useState(false);

  const [watchBusy, setWatchBusy] = useState(false);
  const [caseModalOpen, setCaseModalOpen] = useState(false);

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
        api
          .get<{ items: MitreTechnique[] }>('/mitre')
          .then((r) => setMitreCatalog(r.data.items || []))
          .catch(() => {});
      }
      if (entities.length === 0) {
        api
          .get<PageResponse<Entity>>('/entities', { params: { page: 1, size: 100 } })
          .then((r) => setEntities(r.data.items || []))
          .catch(() => {});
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
      const { data } = await api.post<IocDetail>('/iocs/lookup', { value: ioc.value, refresh: true });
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

  const mutateIoc = async (
    request: (iocId: number) => Promise<{ data: Partial<IocDetail> }>,
    options?: { successMessage?: string; refreshGraph?: boolean }
  ): Promise<boolean> => {
    if (!ioc) return false;
    try {
      const { data } = await request(ioc.id);
      setIoc((prev) => (prev ? { ...prev, ...data } : prev));
      if (options?.successMessage) toast.success(options.successMessage);
      if (options?.refreshGraph) void loadGraph(graphDepth);
      return true;
    } catch (err) {
      toast.error(extractErrorMessage(err));
      return false;
    }
  };

  const handleAddTag = (name: string) =>
    mutateIoc((iocId) => api.post(`/iocs/${iocId}/tags`, { name }), { successMessage: 'Đã thêm tag.' });

  const handleRemoveTag = async (tagId: number) => {
    await mutateIoc((iocId) => api.delete(`/iocs/${iocId}/tags/${tagId}`));
  };

  const handleAddMitre = (techniqueId: string) =>
    mutateIoc((iocId) => api.post(`/iocs/${iocId}/mitre`, { techniqueId }), {
      successMessage: 'Đã gắn kỹ thuật MITRE ATT&CK.',
      refreshGraph: true,
    });

  const handleRemoveMitre = async (techId: string) => {
    await mutateIoc((iocId) => api.delete(`/iocs/${iocId}/mitre/${encodeURIComponent(techId)}`), {
      refreshGraph: true,
    });
  };

  const handleAddRelation = (payload: AddRelationPayload) =>
    mutateIoc((iocId) => api.post(`/iocs/${iocId}/relations`, payload), {
      successMessage: 'Đã liên kết thực thể CTI.',
      refreshGraph: true,
    });

  const handleRemoveRelation = async (relId: number) => {
    await mutateIoc((iocId) => api.delete(`/iocs/${iocId}/relations/${relId}`), {
      refreshGraph: true,
    });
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

  const tabRenderers: Record<DetailTab, () => React.ReactNode> = {
    sources: () => (
      <IocOverviewTab
        sourceResults={ioc.sourceResults || []}
        scoreBreakdown={ioc.scoreBreakdown || []}
      />
    ),
    history: () => <IocHistoryTab snapshots={snapshots} loading={loadingHistory} />,
    context: () => (
      <IocContextTab
        iocId={ioc.id}
        tags={ioc.tags || []}
        mitreTechniques={ioc.mitreTechniques || []}
        relations={ioc.relations || []}
        mitreCatalog={mitreCatalog}
        entities={entities}
        graph={graph}
        graphDepth={graphDepth}
        loadingGraph={loadingGraph}
        onGraphDepthChange={setGraphDepth}
        onAddTag={handleAddTag}
        onRemoveTag={handleRemoveTag}
        onAddMitre={handleAddMitre}
        onRemoveMitre={handleRemoveMitre}
        onAddRelation={handleAddRelation}
        onRemoveRelation={handleRemoveRelation}
      />
    ),
    rules: () => (
      <IocRulesTab
        ruleType={ruleType}
        onRuleTypeChange={setRuleType}
        ruleData={ruleData}
        loading={loadingRule}
        onCopied={(msg) => toast.success(msg)}
      />
    ),
  };

  return (
    <div className="space-y-5 animate-fade-in">
      <Link
        to="/iocs"
        className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-cyan-300 transition"
      >
        <ArrowLeft className="h-3.5 w-3.5" />
        Quay lại Danh sách IOC
      </Link>

      <IocHeroHeader
        ioc={ioc}
        refreshing={refreshing}
        watchBusy={watchBusy}
        canAttachCase={hasRole('ANALYST', 'ADMIN')}
        onRefresh={handleRefresh}
        onToggleWatch={handleToggleWatch}
        onOpenCaseModal={() => setCaseModalOpen(true)}
        onCopied={(msg) => toast.success(msg)}
      />

      <IocStatusBanners ioc={ioc} />

      <div className="flex flex-wrap gap-1 border-b border-border">
        {DETAIL_TABS.map(({ key, label, icon: Icon }) => (
          <button
            key={key}
            type="button"
            onClick={() => setTab(key)}
            className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition ${
              tab === key
                ? 'border-cyan-400 text-cyan-300'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <Icon className="h-4 w-4" />
            {label}
          </button>
        ))}
      </div>

      {tabRenderers[tab]()}

      <IocAttachCaseModal
        open={caseModalOpen}
        iocId={ioc.id}
        onClose={() => setCaseModalOpen(false)}
        onSuccess={(msg) => toast.success(msg)}
        onError={(msg) => toast.error(msg)}
      />
    </div>
  );
};
