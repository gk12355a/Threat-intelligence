import React, { useEffect, useState } from 'react';
import { AlertTriangle, Check, Copy, Download, Loader2 } from 'lucide-react';
import type { GeneratedRuleResponse, RuleType } from '../../lib/types';
import { copyToClipboard, safeDownloadText } from '../../lib/iocUtils';
import { GlossaryTooltip } from '../GlossaryTooltip';

interface RuleFormatConfig {
  type: RuleType;
  label: string;
  extension: string;
  glossaryKey: string;
}

const RULE_FORMATS: readonly RuleFormatConfig[] = [
  { type: 'sigma', label: 'sigma', extension: '.yml', glossaryKey: 'SIGMA' },
  { type: 'yara', label: 'yara', extension: '.yar', glossaryKey: 'YARA' },
  { type: 'snort', label: 'snort', extension: '.rules', glossaryKey: 'SNORT' },
];

const DEFAULT_RULE_WARNING =
  'Rule mẫu — cần kiểm thử kỹ (false positive / syntax) trước khi triển khai production.';

export interface IocRulesTabProps {
  ruleType: RuleType;
  onRuleTypeChange: (ruleType: RuleType) => void;
  ruleData: GeneratedRuleResponse | null;
  loading: boolean;
  onCopied: (message: string) => void;
}

export const IocRulesTab: React.FC<IocRulesTabProps> = ({
  ruleType,
  onRuleTypeChange,
  ruleData,
  loading,
  onCopied,
}) => {
  const [copiedRule, setCopiedRule] = useState(false);

  const activeFormat = RULE_FORMATS.find((f) => f.type === ruleType) || RULE_FORMATS[0];

  useEffect(() => {
    setCopiedRule(false);
  }, [ruleType, ruleData?.filename]);

  const handleCopy = async () => {
    if (!ruleData) return;
    const ok = await copyToClipboard(ruleData.content);
    if (ok) {
      setCopiedRule(true);
      onCopied('Đã sao chép rule.');
      window.setTimeout(() => setCopiedRule(false), 2000);
    }
  };

  const downloadFilename = ruleData?.filename || `rule${activeFormat.extension}`;

  return (
    <div className="soc-card p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex items-center rounded-lg border border-border bg-surface p-0.5 text-xs">
          {RULE_FORMATS.map((format) => (
            <button
              key={format.type}
              type="button"
              onClick={() => onRuleTypeChange(format.type)}
              className={`px-3.5 py-1.5 rounded-md font-mono uppercase font-semibold transition ${
                ruleType === format.type
                  ? 'bg-cyan-500/20 text-cyan-300'
                  : 'text-slate-400 hover:text-white'
              }`}
              title={`${format.label.toUpperCase()} (${format.extension})`}
            >
              {format.label}
            </button>
          ))}
          <GlossaryTooltip termKey={activeFormat.glossaryKey} />
        </div>

        {ruleData && (
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="soc-btn-secondary text-xs"
            >
              {copiedRule ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              Sao chép
            </button>
            <button
              type="button"
              onClick={() => safeDownloadText(downloadFilename, ruleData.content)}
              className="soc-btn-primary text-xs"
            >
              <Download className="h-3.5 w-3.5" />
              Tải {downloadFilename}
            </button>
          </div>
        )}
      </div>

      <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
        <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
        <span>{ruleData?.warning || DEFAULT_RULE_WARNING}</span>
      </div>

      {loading ? (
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
  );
};
