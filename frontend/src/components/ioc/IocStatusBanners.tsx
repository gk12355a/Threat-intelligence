import React from 'react';
import { AlertTriangle, HelpCircle } from 'lucide-react';
import type { IocDetail } from '../../lib/types';
import { GlossaryTooltip } from '../GlossaryTooltip';

const PARTIAL_FAILURE_STATUSES = ['TIMEOUT', 'ERROR', 'RATE_LIMITED'];

export interface IocStatusBannersProps {
  ioc: Pick<IocDetail, 'hasAnyVerdict' | 'verdict' | 'sourceResults' | 'sourcesResponded' | 'sourcesTotal'>;
}

export const IocStatusBanners: React.FC<IocStatusBannersProps> = ({ ioc }) => {
  const isUnknown = !ioc.hasAnyVerdict || ioc.verdict === 'UNKNOWN';
  const isPartial = (ioc.sourceResults || []).some((source) =>
    PARTIAL_FAILURE_STATUSES.includes(source.status)
  );

  if (!isUnknown && !isPartial) return null;

  return (
    <>
      {isUnknown && (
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
    </>
  );
};
