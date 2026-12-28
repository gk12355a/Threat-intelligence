import React, { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  FileSearch,
  Loader2,
  ShieldBan,
  Sparkles,
} from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import type { ExtractItem, ExtractResponse } from '../lib/types';
import { formatBytes } from '../lib/iocUtils';
import { IocTypeBadge } from '../components/IocTypeBadge';
import { useToast } from '../components/Toast';

const MAX_BYTES = 100 * 1024; // 100 KB

const SAMPLE_LOG = `2026-12-28T01:14:22Z firewall DENY src=192.168.1.45 dst=185.220.101.42 proto=TCP dport=443
From: security-alert@phish-bank[.]example[.]com
Subject: Urgent account verify - hXXps://bad[.]example[.]com/login
DNS query: c2-beacon.evil.example.org -> 198.51.100.77 (duplicate 185.220.101.42)
File SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Internal health check: http://127.0.0.1:8080/health and 10.0.0.5`;

export const ExtractorPage: React.FC = () => {
  const navigate = useNavigate();
  const toast = useToast();
  const [text, setText] = useState('');
  const [loading, setLoading] = useState(false);
  const [items, setItems] = useState<ExtractItem[]>([]);
  const [typeFilter, setTypeFilter] = useState('');
  const [selected, setSelected] = useState<Set<string>>(new Set());

  const byteSize = useMemo(() => new Blob([text]).size, [text]);
  const isOverLimit = byteSize > MAX_BYTES;

  const handleExtract = async () => {
    if (!text.trim()) {
      toast.warning('Vui lòng dán nội dung log hoặc email header.');
      return;
    }
    if (isOverLimit) {
      toast.error('Nội dung vượt quá giới hạn 100KB. Vui lòng cắt nhỏ dữ liệu.');
      return;
    }
    setLoading(true);
    try {
      const { data } = await api.post<ExtractResponse>('/iocs/extract', { text });
      const extracted = data.items || [];
      setItems(extracted);
      const validSet = new Set(extracted.filter((i) => !i.isPrivate).map((i) => i.value));
      setSelected(validSet);
      toast.success(`Đã trích xuất ${data.count ?? extracted.length} IOC duy nhất.`);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  const filtered = useMemo(
    () => items.filter((i) => !typeFilter || i.type === typeFilter),
    [items, typeFilter]
  );

  const toggleItem = (val: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(val)) next.delete(val);
      else next.add(val);
      return next;
    });
  };

  const availableTypes = Array.from(new Set(items.map((i) => i.type)));
  const totalDuplicates = items.reduce((acc, i) => acc + Math.max(0, (i.duplicateCount || 1) - 1), 0);
  const privateCount = items.filter((i) => i.isPrivate).length;

  const forwardToBulk = () => {
    const selectedValues = Array.from(selected);
    if (selectedValues.length === 0) {
      toast.warning('Hãy chọn ít nhất 1 IOC hợp lệ (không phải IP nội bộ).');
      return;
    }
    navigate('/bulk', {
      state: { prefilledIocs: selectedValues, source: 'extractor' },
    });
  };

  return (
    <div className="space-y-5 animate-fade-in">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Trích xuất IOC từ Log / Email</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Tự động tách IP, domain, URL (cả bản defang) và hash từ log thô, loại trùng và chặn IP nội bộ
          </p>
        </div>
        <button
          type="button"
          onClick={() => setText(SAMPLE_LOG)}
          className="soc-btn-secondary text-xs shrink-0"
        >
          <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
          Dán log mẫu
        </button>
      </div>

      {/* Textarea */}
      <div className="soc-card p-5 space-y-3">
        <div className="flex items-center justify-between text-xs">
          <label htmlFor="raw-log" className="soc-label mb-0">
            Nội dung log thô / Email Header
          </label>
          <span className={`font-mono ${isOverLimit ? 'text-rose-400 font-semibold' : 'text-slate-400'}`}>
            {formatBytes(byteSize)} / {formatBytes(MAX_BYTES)}
          </span>
        </div>

        <textarea
          id="raw-log"
          rows={8}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Dán syslog, firewall log, proxy log hoặc email header vào đây..."
          className={`soc-input font-mono text-xs leading-relaxed resize-y ${
            isOverLimit ? 'border-rose-500/70' : ''
          }`}
        />

        {isOverLimit && (
          <div className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-200">
            <AlertTriangle className="h-4 w-4 text-rose-400 shrink-0" />
            Vượt quá giới hạn 100KB (US-18). Vui lòng rút gọn nội dung trước khi trích xuất.
          </div>
        )}

        <div className="flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={() => { setText(''); setItems([]); setSelected(new Set()); }}
            className="soc-btn-ghost text-xs"
          >
            Xóa
          </button>
          <button
            type="button"
            onClick={() => void handleExtract()}
            disabled={loading || isOverLimit || !text.trim()}
            className="soc-btn-primary text-xs"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileSearch className="h-4 w-4" />}
            Trích xuất IOC
          </button>
        </div>
      </div>

      {/* Results */}
      {items.length > 0 && (
        <div className="soc-card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-border bg-surface/60">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="font-semibold text-white">
                Kết quả: <span className="font-mono text-cyan-300">{items.length}</span> IOC duy nhất
              </span>
              {totalDuplicates > 0 && (
                <span className="text-slate-400">
                  Đã gộp <span className="font-mono text-slate-200">{totalDuplicates}</span> bản trùng
                </span>
              )}
              {privateCount > 0 && (
                <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/15 border border-amber-500/35 px-2 py-0.5 text-amber-300">
                  <ShieldBan className="h-3 w-3" />
                  {privateCount} IP nội bộ bị vô hiệu hóa
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <select
                value={typeFilter}
                onChange={(e) => setTypeFilter(e.target.value)}
                className="soc-select text-xs py-1.5"
              >
                <option value="">Tất cả loại</option>
                {availableTypes.map((t) => (
                  <option key={t} value={t}>{t}</option>
                ))}
              </select>

              <button
                type="button"
                onClick={forwardToBulk}
                disabled={selected.size === 0}
                className="soc-btn-primary text-xs py-1.5"
              >
                Tra cứu hàng loạt ({selected.size})
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr>
                  <th className="soc-th w-10">
                    <input
                      type="checkbox"
                      aria-label="Chọn tất cả"
                      checked={
                        filtered.filter((i) => !i.isPrivate).length > 0 &&
                        filtered.filter((i) => !i.isPrivate).every((i) => selected.has(i.value))
                      }
                      onChange={(e) => {
                        const valid = filtered.filter((i) => !i.isPrivate).map((i) => i.value);
                        setSelected((prev) => {
                          const next = new Set(prev);
                          if (e.target.checked) valid.forEach((v) => next.add(v));
                          else valid.forEach((v) => next.delete(v));
                          return next;
                        });
                      }}
                      className="rounded border-border bg-surface text-cyan-500"
                    />
                  </th>
                  <th className="soc-th">Giá trị Defanged</th>
                  <th className="soc-th">Loại</th>
                  <th className="soc-th">Trùng lặp</th>
                  <th className="soc-th">Ghi chú bảo mật</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((item) => (
                  <tr
                    key={item.value}
                    className={item.isPrivate ? 'bg-amber-500/5 opacity-75' : 'hover:bg-slate-800/40'}
                  >
                    <td className="soc-td">
                      <input
                        type="checkbox"
                        disabled={item.isPrivate}
                        checked={!item.isPrivate && selected.has(item.value)}
                        onChange={() => toggleItem(item.value)}
                        className="rounded border-border bg-surface text-cyan-500 disabled:opacity-40"
                      />
                    </td>
                    <td className="soc-td font-mono text-xs text-cyan-200 break-all">
                      {item.defanged || item.value}
                    </td>
                    <td className="soc-td">
                      <IocTypeBadge type={item.type} />
                    </td>
                    <td className="soc-td font-mono text-xs text-slate-300">
                      ×{item.duplicateCount || 1}
                    </td>
                    <td className="soc-td text-xs">
                      {item.isPrivate ? (
                        <span className="inline-flex items-center gap-1 text-amber-300">
                          <ShieldBan className="h-3.5 w-3.5" />
                          IP nội bộ / reserved (SSRF Guard)
                        </span>
                      ) : (
                        <span className="text-emerald-400">Hợp lệ để tra cứu</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
