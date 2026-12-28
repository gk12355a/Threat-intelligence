import React, { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  FileWarning,
  Loader2,
  Search,
  ShieldBan,
  Terminal,
} from 'lucide-react';
import { api, extractErrorCode, extractErrorMessage } from '../lib/api';
import {
  defangValue,
  detectIocType,
  hasDangerousScheme,
  isPrivateOrReservedIp,
  refangValue,
} from '../lib/iocUtils';
import { IocTypeBadge } from '../components/IocTypeBadge';
import { GlossaryTooltip } from '../components/GlossaryTooltip';
import { useToast } from '../components/Toast';

const SAMPLE_IOCS = [
  {
    value: '185.220.101.42',
    label: 'Malicious C2 IP',
    desc: 'Phát hiện độc hại cao',
    cls: 'border-rose-500/35 bg-rose-500/10 text-rose-200 hover:bg-rose-500/20',
  },
  {
    value: '198.51.100.77',
    label: 'Partial Failure',
    desc: 'Một số nguồn lỗi/timeout',
    cls: 'border-amber-500/35 bg-amber-500/10 text-amber-200 hover:bg-amber-500/20',
  },
  {
    value: '8.8.8.8',
    label: 'Benign DNS',
    desc: 'Đáng tin cậy (xanh lá)',
    cls: 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20',
  },
  {
    value: 'no-data-example-999.test',
    label: 'Unknown (No Data)',
    desc: 'Không có dữ liệu (xám)',
    cls: 'border-slate-500/40 bg-slate-500/15 text-slate-200 hover:bg-slate-500/25',
  },
  {
    value: '127.0.0.1',
    label: 'SSRF Blocked',
    desc: 'IP nội bộ bị chặn',
    cls: 'border-violet-500/35 bg-violet-500/10 text-violet-200 hover:bg-violet-500/20',
  },
  {
    value: 'hXXps://bad[.]example[.]com/login',
    label: 'Defanged URL',
    desc: 'Tự động refang khi tra',
    cls: 'border-cyan-500/35 bg-cyan-500/10 text-cyan-200 hover:bg-cyan-500/20',
  },
];

export const LookupPage: React.FC = () => {
  const navigate = useNavigate();
  const toast = useToast();
  const [value, setValue] = useState('');
  const [forceRefresh, setForceRefresh] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [serverError, setServerError] = useState<{ code?: string; message: string } | null>(null);

  const preview = useMemo(() => {
    const trimmed = value.trim();
    if (!trimmed) return null;
    const refanged = refangValue(trimmed);
    const type = detectIocType(trimmed);
    const isPrivate = isPrivateOrReservedIp(trimmed);
    const badScheme = hasDangerousScheme(trimmed);
    const defanged = defangValue(refanged);
    return { trimmed, refanged, defanged, type, isPrivate, badScheme };
  }, [value]);

  const executeLookup = async (rawValue: string) => {
    const cleaned = rawValue.trim();
    if (!cleaned) {
      toast.warning('Vui lòng nhập giá trị IOC cần tra cứu.');
      return;
    }
    setServerError(null);
    setSubmitting(true);
    try {
      const { data } = await api.post<{ id: number }>('/iocs/lookup', {
        value: cleaned,
        refresh: forceRefresh || undefined,
      });
      navigate(`/iocs/${data.id}`);
    } catch (err) {
      setServerError({
        code: extractErrorCode(err),
        message: extractErrorMessage(err),
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void executeLookup(value);
  };

  return (
    <div className="max-w-4xl mx-auto space-y-6 animate-fade-in">
      <div className="space-y-1.5">
        <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-1.5">
          Tra cứu IOC đa nguồn
          <GlossaryTooltip termKey="IOC" />
        </h1>
        <p className="text-sm text-slate-400">
          Chuẩn hóa, refang/defang an toàn và tổng hợp phán quyết từ VirusTotal, AbuseIPDB, URLhaus, ThreatFox & MalwareBazaar.
        </p>
      </div>

      {/* Main Search Box */}
      <form onSubmit={handleSubmit} className="soc-card p-6 space-y-4">
        <label htmlFor="ioc-input" className="soc-label flex items-center">
          Nhập IPv4 / IPv6 / Domain / URL / MD5 / SHA-1 / SHA-256
          <GlossaryTooltip termKey="DEFANG" />
          <GlossaryTooltip termKey="REFANG" />
        </label>

        <div className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="h-4 w-4 text-cyan-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              id="ioc-input"
              type="text"
              autoFocus
              value={value}
              onChange={(e) => {
                setValue(e.target.value);
                if (serverError) setServerError(null);
              }}
              placeholder="Ví dụ: 185.220.101.42 hoặc hXXps://bad[.]example[.]com/login"
              className="soc-input pl-10 py-3 font-mono text-sm"
            />
          </div>
          <button
            type="submit"
            disabled={submitting || !value.trim()}
            className="soc-btn-primary px-6 py-3 shrink-0"
          >
            {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <ArrowRight className="h-4 w-4" />}
            Tra cứu
          </button>
        </div>

        <label className="inline-flex items-center gap-2 text-xs text-slate-400 cursor-pointer select-none">
          <input
            type="checkbox"
            checked={forceRefresh}
            onChange={(e) => setForceRefresh(e.target.checked)}
            className="rounded border-border bg-surface text-cyan-500 focus:ring-cyan-500"
          />
          Bỏ qua cache TTL và buộc truy vấn lại (refresh=true)
          <GlossaryTooltip termKey="TTL" />
        </label>

        {/* Live detection preview */}
        {preview && (
          <div className="rounded-lg border border-border bg-surface/70 p-3.5 space-y-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-slate-400">Nhận diện client-side:</span>
              <IocTypeBadge type={preview.type} />
              <span className="text-slate-500">•</span>
              <span className="text-slate-400">Bản defang an toàn:</span>
              <code className="rounded bg-canvas px-2 py-0.5 font-mono text-cyan-300 border border-border break-all">
                {preview.defanged}
              </code>
            </div>

            {preview.badScheme && (
              <div className="flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5 text-rose-200">
                <ShieldBan className="h-4 w-4 text-rose-400 shrink-0 mt-0.5" />
                <span>
                  Giao thức không an toàn (<code className="font-mono">javascript:</code> /{' '}
                  <code className="font-mono">file:</code> / <code className="font-mono">data:</code>) sẽ bị backend từ chối với HTTP 400.
                </span>
              </div>
            )}

            {preview.isPrivate && (
              <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 text-amber-200">
                <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
                <div className="space-y-0.5">
                  <div className="font-semibold flex items-center">
                    Cảnh báo SSRF / IP nội bộ
                    <GlossaryTooltip termKey="SSRF" forceShow />
                  </div>
                  <p className="text-amber-300/90 leading-relaxed">
                    Giá trị này thuộc dải IP private/loopback/link-local (<code className="font-mono">127.0.0.1</code>,{' '}
                    <code className="font-mono">10.x</code>, <code className="font-mono">192.168.x</code>,{' '}
                    <code className="font-mono">169.254.169.254</code>, ...). Bộ bảo vệ{' '}
                    <code className="font-mono">PrivateIpGuard</code> sẽ chặn truy vấn ra ngoài để ngăn tấn công SSRF.
                  </p>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Server error */}
        {serverError && (
          <div className="flex items-start gap-2.5 rounded-lg border border-rose-500/45 bg-rose-500/10 p-3.5 text-sm text-rose-200">
            <ShieldBan className="h-5 w-5 text-rose-400 shrink-0 mt-0.5" />
            <div>
              {serverError.code && (
                <div className="font-mono text-[11px] font-semibold uppercase text-rose-300 mb-0.5">
                  {serverError.code}
                </div>
              )}
              <div>{serverError.message}</div>
            </div>
          </div>
        )}
      </form>

      {/* Sample IOC quick chips */}
      <div className="soc-card p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">Dữ liệu mẫu thử nhanh các kịch bản SOC</h2>
          <span className="text-[11px] text-slate-500">Nhấn để điền vào ô tra cứu</span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {SAMPLE_IOCS.map((sample) => (
            <button
              key={sample.value}
              type="button"
              onClick={() => {
                setValue(sample.value);
                setServerError(null);
              }}
              className={`rounded-xl border p-3 text-left transition ${sample.cls}`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold">{sample.label}</span>
              </div>
              <div className="font-mono text-[11px] mt-1 truncate opacity-95">{sample.value}</div>
              <div className="text-[10px] mt-1 opacity-75">{sample.desc}</div>
            </button>
          ))}
        </div>
      </div>

      {/* Hash calculation & binary upload rejection guide (US-17) */}
      <div className="soc-card p-5 space-y-3 border-indigo-500/25">
        <div className="flex items-start gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-amber-500/15 border border-amber-500/35 text-amber-300">
            <FileWarning className="h-5 w-5" />
          </div>
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-white">
              Không tải lên tập tin nghi nhiễm (.exe, .dll, .zip, .bin, .js)
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Vì lý do an toàn phòng lab (US-17), SentinelCTI <strong className="text-slate-200">từ chối tuyệt đối</strong> tải lên file thực thi hoặc archive.
              Thay vào đó, hãy tính mã băm <strong className="font-mono text-cyan-300">SHA-256</strong> trên máy bạn rồi dán mã hash vào ô tra cứu phía trên:
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
          <div className="rounded-lg border border-border bg-canvas p-3 space-y-1">
            <div className="flex items-center gap-1.5 text-[10px] uppercase tracking-wider text-slate-500">
              <Terminal className="h-3 w-3" /> Windows (PowerShell / CMD)
            </div>
            <div className="text-cyan-300 break-all">certutil -hashfile suspicious.exe SHA256</div>
          </div>
          <div className="rounded-lg border border-border bg-canvas p-3 space-y-1">
            <div className="flex items-center gap-1.5 text-[10px] uppercase tracking-wider text-slate-500">
              <Terminal className="h-3 w-3" /> Linux / macOS
            </div>
            <div className="text-emerald-300 break-all">sha256sum suspicious.exe</div>
          </div>
        </div>
      </div>
    </div>
  );
};
