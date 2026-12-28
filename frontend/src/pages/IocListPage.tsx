import React, { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  ChevronDown,
  Download,
  Filter,
  Loader2,
  Plus,
  RotateCcw,
  Search,
  X,
} from 'lucide-react';
import { api, downloadApiFile, extractErrorMessage } from '../lib/api';
import type { Entity, IocSummary, PageResponse } from '../lib/types';
import { formatRelativeTime } from '../lib/iocUtils';
import { IocTypeBadge } from '../components/IocTypeBadge';
import { VerdictBadge } from '../components/VerdictBadge';
import { StatusBadge } from '../components/StatusBadge';
import { Pagination } from '../components/Pagination';
import { GlossaryTooltip } from '../components/GlossaryTooltip';
import { useToast } from '../components/Toast';

export const IocListPage: React.FC = () => {
  const navigate = useNavigate();
  const toast = useToast();
  const [searchParams, setSearchParams] = useSearchParams();

  const [q, setQ] = useState(searchParams.get('q') || '');
  const [debouncedQ, setDebouncedQ] = useState(q);
  const [type, setType] = useState(searchParams.get('type') || '');
  const [verdict, setVerdict] = useState(searchParams.get('verdict') || '');
  const [tag, setTag] = useState(searchParams.get('tag') || '');
  const [entityId, setEntityId] = useState(searchParams.get('entityId') || '');
  const [mitre, setMitre] = useState(searchParams.get('mitre') || '');
  const [source, setSource] = useState(searchParams.get('source') || '');
  const [fromDate, setFromDate] = useState(searchParams.get('from') || '');
  const [toDate, setToDate] = useState(searchParams.get('to') || '');
  const [sort, setSort] = useState(searchParams.get('sort') || 'updated_desc');
  const [page, setPage] = useState(Number(searchParams.get('page') || '1') || 1);
  const [size, setSize] = useState(Number(searchParams.get('size') || '20') || 20);

  const [showFilters, setShowFilters] = useState(true);
  const [exportOpen, setExportOpen] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [entities, setEntities] = useState<Entity[]>([]);

  const [data, setData] = useState<PageResponse<IocSummary>>({
    items: [],
    page: 1,
    size: 20,
    total: 0,
    totalPages: 1,
  });
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const t = window.setTimeout(() => {
      setDebouncedQ(q);
      setPage(1);
    }, 300);
    return () => window.clearTimeout(t);
  }, [q]);

  useEffect(() => {
    api
      .get<PageResponse<Entity>>('/entities', { params: { page: 1, size: 100 } })
      .then((res) => setEntities(res.data.items || []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    const nextParams = new URLSearchParams();
    if (debouncedQ) nextParams.set('q', debouncedQ);
    if (type) nextParams.set('type', type);
    if (verdict) nextParams.set('verdict', verdict);
    if (tag) nextParams.set('tag', tag);
    if (entityId) nextParams.set('entityId', entityId);
    if (mitre) nextParams.set('mitre', mitre);
    if (source) nextParams.set('source', source);
    if (fromDate) nextParams.set('from', fromDate);
    if (toDate) nextParams.set('to', toDate);
    if (sort && sort !== 'updated_desc') nextParams.set('sort', sort);
    if (page > 1) nextParams.set('page', String(page));
    if (size !== 20) nextParams.set('size', String(size));
    setSearchParams(nextParams, { replace: true });

    const fetchIocs = async () => {
      setLoading(true);
      try {
        const res = await api.get<PageResponse<IocSummary>>('/iocs', {
          params: {
            page,
            size,
            sort,
            q: debouncedQ || undefined,
            type: type || undefined,
            verdict: verdict || undefined,
            tag: tag || undefined,
            entityId: entityId || undefined,
            mitre: mitre || undefined,
            source: source || undefined,
            from: fromDate || undefined,
            to: toDate || undefined,
          },
        });
        setData(res.data);
      } catch (err) {
        toast.error(extractErrorMessage(err));
      } finally {
        setLoading(false);
      }
    };
    void fetchIocs();
  }, [debouncedQ, type, verdict, tag, entityId, mitre, source, fromDate, toDate, sort, page, size]);

  const resetFilters = () => {
    setQ('');
    setDebouncedQ('');
    setType('');
    setVerdict('');
    setTag('');
    setEntityId('');
    setMitre('');
    setSource('');
    setFromDate('');
    setToDate('');
    setSort('updated_desc');
    setPage(1);
  };

  const handleExport = async (format: 'csv' | 'json' | 'stix') => {
    setExportOpen(false);
    setExporting(true);
    try {
      const qs = new URLSearchParams({ format });
      if (type) qs.set('type', type);
      if (verdict) qs.set('verdict', verdict);
      if (debouncedQ) qs.set('q', debouncedQ);
      const filename = await downloadApiFile(
        `/reports/export?${qs.toString()}`,
        `sentinelcti-iocs.${format === 'stix' ? 'stix.json' : format}`
      );
      toast.success(`Đã tải xuống ${filename}`);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setExporting(false);
    }
  };

  const activeChips: { label: string; clear: () => void }[] = [];
  if (type) activeChips.push({ label: `Loại: ${type}`, clear: () => setType('') });
  if (verdict) activeChips.push({ label: `Phán quyết: ${verdict}`, clear: () => setVerdict('') });
  if (tag) activeChips.push({ label: `Tag: #${tag}`, clear: () => setTag('') });
  if (entityId) {
    const ent = entities.find((e) => String(e.id) === entityId);
    activeChips.push({ label: `Thực thể: ${ent?.name || entityId}`, clear: () => setEntityId('') });
  }
  if (mitre) activeChips.push({ label: `MITRE: ${mitre}`, clear: () => setMitre('') });
  if (source) activeChips.push({ label: `Nguồn: ${source}`, clear: () => setSource('') });
  if (fromDate) activeChips.push({ label: `Từ: ${fromDate}`, clear: () => setFromDate('') });
  if (toDate) activeChips.push({ label: `Đến: ${toDate}`, clear: () => setToDate('') });

  return (
    <div className="space-y-5 animate-fade-in">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Danh sách IOC</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Tìm kiếm, lọc đa tiêu chí và xuất báo cáo an toàn (CSV / JSON / STIX 2.1)
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setShowFilters((v) => !v)}
            className="soc-btn-secondary text-xs"
          >
            <Filter className="h-3.5 w-3.5" />
            Bộ lọc
          </button>

          <div className="relative">
            <button
              type="button"
              onClick={() => setExportOpen((v) => !v)}
              disabled={exporting}
              className="soc-btn-secondary text-xs"
            >
              {exporting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
              Xuất dữ liệu
              <ChevronDown className="h-3.5 w-3.5" />
            </button>
            {exportOpen && (
              <>
                <div className="fixed inset-0 z-10" onClick={() => setExportOpen(false)} />
                <div className="absolute right-0 mt-1.5 z-20 w-56 soc-card bg-panel border-border-strong py-1 shadow-xl">
                  <div className="flex items-center justify-between pr-2 hover:bg-slate-800">
                    <button
                      type="button"
                      onClick={() => void handleExport('csv')}
                      className="flex-1 text-left px-3.5 py-2 text-xs text-slate-200"
                    >
                      CSV an toàn (Defanged)
                    </button>
                    <GlossaryTooltip termKey="CSV_INJECTION" />
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleExport('json')}
                    className="w-full text-left px-3.5 py-2 text-xs text-slate-200 hover:bg-slate-800"
                  >
                    JSON chuẩn
                  </button>
                  <div className="flex items-center justify-between pr-2 hover:bg-slate-800">
                    <button
                      type="button"
                      onClick={() => void handleExport('stix')}
                      className="flex-1 text-left px-3.5 py-2 text-xs text-slate-200"
                    >
                      STIX 2.1 Bundle
                    </button>
                    <GlossaryTooltip termKey="STIX" />
                  </div>
                </div>
              </>
            )}
          </div>

          <Link to="/lookup" className="soc-btn-primary text-xs">
            <Plus className="h-3.5 w-3.5" />
            Tra cứu mới
          </Link>
        </div>
      </div>

      {/* Filter Panel */}
      {showFilters && (
        <div className="soc-card p-4 space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="relative lg:col-span-2">
              <Search className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder="Tìm theo giá trị IP, domain, hash, URL..."
                className="soc-input pl-9 font-mono text-xs"
              />
            </div>

            <select value={type} onChange={(e) => { setType(e.target.value); setPage(1); }} className="soc-select text-xs">
              <option value="">Tất cả loại IOC</option>
              {['IPV4', 'IPV6', 'DOMAIN', 'URL', 'MD5', 'SHA1', 'SHA256', 'EMAIL'].map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>

            <select value={verdict} onChange={(e) => { setVerdict(e.target.value); setPage(1); }} className="soc-select text-xs">
              <option value="">Tất cả phán quyết</option>
              <option value="MALICIOUS">Độc hại (MALICIOUS)</option>
              <option value="SUSPICIOUS">Nghi ngờ (SUSPICIOUS)</option>
              <option value="BENIGN">An toàn (BENIGN)</option>
              <option value="UNKNOWN">Chưa có dữ liệu (UNKNOWN)</option>
            </select>

            <input
              value={tag}
              onChange={(e) => { setTag(e.target.value); setPage(1); }}
              placeholder="Lọc theo Tag (vd: phishing)"
              className="soc-input text-xs"
            />

            <select value={entityId} onChange={(e) => { setEntityId(e.target.value); setPage(1); }} className="soc-select text-xs">
              <option value="">Tất cả thực thể CTI</option>
              {entities.map((ent) => (
                <option key={ent.id} value={ent.id}>
                  [{ent.type}] {ent.name}
                </option>
              ))}
            </select>

            <input
              value={mitre}
              onChange={(e) => { setMitre(e.target.value); setPage(1); }}
              placeholder="MITRE ID (vd: T1566)"
              className="soc-input text-xs font-mono"
            />

            <select value={source} onChange={(e) => { setSource(e.target.value); setPage(1); }} className="soc-select text-xs">
              <option value="">Tất cả nguồn</option>
              {['VIRUSTOTAL', 'ABUSEIPDB', 'URLHAUS', 'THREATFOX', 'MALWAREBAZAAR'].map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>

            <div className="flex items-center gap-2">
              <input
                type="date"
                value={fromDate}
                onChange={(e) => { setFromDate(e.target.value); setPage(1); }}
                className="soc-input text-xs"
                title="Từ ngày"
              />
              <input
                type="date"
                value={toDate}
                onChange={(e) => { setToDate(e.target.value); setPage(1); }}
                className="soc-input text-xs"
                title="Đến ngày"
              />
            </div>

            <select value={sort} onChange={(e) => { setSort(e.target.value); setPage(1); }} className="soc-select text-xs">
              <option value="updated_desc">Sắp xếp: Cập nhật mới nhất</option>
              <option value="score_desc">Sắp xếp: Điểm cao → thấp</option>
              <option value="score_asc">Sắp xếp: Điểm thấp → cao</option>
              <option value="created_desc">Sắp xếp: Mới tạo nhất</option>
            </select>

            <div className="flex items-center lg:col-span-2 justify-end">
              <button type="button" onClick={resetFilters} className="soc-btn-ghost text-xs text-slate-300">
                <RotateCcw className="h-3.5 w-3.5" />
                Đặt lại bộ lọc
              </button>
            </div>
          </div>

          {activeChips.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-border/60">
              {activeChips.map((chip) => (
                <span
                  key={chip.label}
                  className="inline-flex items-center gap-1 rounded-full bg-cyan-500/15 border border-cyan-500/30 px-2.5 py-0.5 text-[11px] text-cyan-200"
                >
                  {chip.label}
                  <button
                    type="button"
                    onClick={() => { chip.clear(); setPage(1); }}
                    className="hover:text-white"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Table */}
      <div className="soc-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr>
                <th className="soc-th">Giá trị IOC (Defanged)</th>
                <th className="soc-th">Loại</th>
                <th className="soc-th">Phán quyết</th>
                <th className="soc-th">Điểm</th>
                <th className="soc-th">Nguồn / Chế độ</th>
                <th className="soc-th">Tags</th>
                <th className="soc-th">Cập nhật</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={7} className="soc-td text-center py-12 text-slate-400">
                    <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
                    Đang tải danh sách IOC...
                  </td>
                </tr>
              ) : data.items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="soc-td text-center py-12 text-slate-500">
                    Không tìm thấy IOC nào khớp bộ lọc.
                  </td>
                </tr>
              ) : (
                data.items.map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => navigate(`/iocs/${item.id}`)}
                    className="hover:bg-slate-800/45 cursor-pointer transition"
                  >
                    <td className="soc-td font-mono text-xs text-cyan-200 max-w-xs truncate" title={item.defangedValue || item.value}>
                      {item.defangedValue || item.value}
                    </td>
                    <td className="soc-td">
                      <IocTypeBadge type={item.type} />
                    </td>
                    <td className="soc-td">
                      <VerdictBadge verdict={item.verdict} />
                    </td>
                    <td className="soc-td font-mono font-semibold text-white">
                      {item.riskScore !== null && item.riskScore !== undefined ? item.riskScore : 'N/A'}
                    </td>
                    <td className="soc-td">
                      <div className="flex items-center gap-1.5">
                        {item.sourcesResponded !== undefined && (
                          <span className="font-mono text-[11px] text-slate-300">
                            {item.sourcesResponded}/{item.sourcesTotal ?? 5}
                          </span>
                        )}
                        {item.dataMode && <StatusBadge status={item.dataMode} mono />}
                      </div>
                    </td>
                    <td className="soc-td">
                      <div className="flex flex-wrap gap-1 max-w-[200px]">
                        {(item.tags || []).slice(0, 3).map((t) => (
                          <span
                            key={t.id}
                            className="rounded bg-surface border border-border px-1.5 py-0.5 text-[10px] font-mono text-slate-300"
                          >
                            #{t.name}
                          </span>
                        ))}
                        {(item.tags?.length || 0) > 3 && (
                          <span className="text-[10px] text-slate-500">+{item.tags!.length - 3}</span>
                        )}
                      </div>
                    </td>
                    <td className="soc-td text-xs text-slate-400 whitespace-nowrap">
                      {formatRelativeTime(item.updatedAt || item.lastSeen)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <Pagination
          page={data.page}
          size={data.size}
          total={data.total}
          totalPages={data.totalPages}
          onPageChange={setPage}
          onSizeChange={(s) => {
            setSize(s);
            setPage(1);
          }}
        />
      </div>
    </div>
  );
};
