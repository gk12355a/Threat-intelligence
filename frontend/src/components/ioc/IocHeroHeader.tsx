import React, { useState } from 'react';
import { Briefcase, Check, Copy, Eye, EyeOff, RefreshCw } from 'lucide-react';
import type { IocDetail } from '../../lib/types';
import {
  buildSafeIocSummaryMarkdown,
  copyToClipboard,
  defangValue,
  formatDateTime,
} from '../../lib/iocUtils';
import { VerdictBadge } from '../VerdictBadge';
import { IocTypeBadge } from '../IocTypeBadge';
import { StatusBadge } from '../StatusBadge';
import { RiskGauge } from '../RiskGauge';
import { GlossaryTooltip } from '../GlossaryTooltip';

export interface IocHeroHeaderProps {
  ioc: IocDetail;
  refreshing: boolean;
  watchBusy: boolean;
  canAttachCase: boolean;
  onRefresh: () => Promise<void>;
  onToggleWatch: () => Promise<void>;
  onOpenCaseModal: () => void;
  onCopied: (message: string) => void;
}

export const IocHeroHeader: React.FC<IocHeroHeaderProps> = ({
  ioc,
  refreshing,
  watchBusy,
  canAttachCase,
  onRefresh,
  onToggleWatch,
  onOpenCaseModal,
  onCopied,
}) => {
  const [showDefanged, setShowDefanged] = useState(true);
  const [copiedSummary, setCopiedSummary] = useState(false);

  const safeDefanged = ioc.defangedValue || defangValue(ioc.value);
  const displayValue = showDefanged ? safeDefanged : ioc.value;

  const handleCopyDefanged = async () => {
    const ok = await copyToClipboard(safeDefanged);
    if (ok) onCopied('Đã sao chép bản defang an toàn.');
  };

  const handleCopySummary = async () => {
    const ok = await copyToClipboard(buildSafeIocSummaryMarkdown(ioc));
    if (ok) {
      setCopiedSummary(true);
      onCopied('Đã sao chép tóm tắt Markdown (đã defang).');
      window.setTimeout(() => setCopiedSummary(false), 2000);
    }
  };

  return (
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
              title={
                showDefanged ? 'Hiện chuỗi gốc (chỉ text, không tạo liên kết)' : 'Defang an toàn'
              }
            >
              {showDefanged ? <Eye className="h-3.5 w-3.5" /> : <EyeOff className="h-3.5 w-3.5" />}
              {showDefanged ? 'Xem gốc' : 'Defang'}
            </button>
            <button
              type="button"
              onClick={() => void handleCopyDefanged()}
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
              <strong className="text-slate-200">
                {formatDateTime(ioc.updatedAt || ioc.lastSeen)}
              </strong>
            </span>
          </div>
        </div>

        {/* Actions */}
        <div className="flex flex-wrap lg:flex-col gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void onRefresh()}
            disabled={refreshing}
            className="soc-btn-primary text-xs"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            Làm mới
          </button>
          <button
            type="button"
            onClick={() => void onToggleWatch()}
            disabled={watchBusy}
            className={`soc-btn-secondary text-xs ${
              ioc.isWatched ? 'border-amber-500/45 text-amber-300 bg-amber-500/10' : ''
            }`}
          >
            <Eye className="h-3.5 w-3.5" />
            {ioc.isWatched ? 'Đang theo dõi' : 'Watch'}
          </button>
          {canAttachCase && (
            <button
              type="button"
              onClick={onOpenCaseModal}
              className="soc-btn-secondary text-xs"
            >
              <Briefcase className="h-3.5 w-3.5" />
              Thêm vào Case
            </button>
          )}
          <button
            type="button"
            onClick={() => void handleCopySummary()}
            className="soc-btn-secondary text-xs"
          >
            {copiedSummary ? (
              <Check className="h-3.5 w-3.5 text-emerald-400" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
            Copy Tóm tắt
          </button>
        </div>
      </div>
    </div>
  );
};
