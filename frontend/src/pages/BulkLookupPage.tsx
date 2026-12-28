import React, { useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileSpreadsheet,
  FileWarning,
  Loader2,
  RefreshCw,
  Send,
  UploadCloud,
  X,
} from 'lucide-react';
import { api, downloadApiFile, extractErrorMessage } from '../lib/api';
import type { BulkJob, BulkValidationSummary, PageResponse } from '../lib/types';
import { formatBytes, formatDateTime, isDangerousUploadExtension } from '../lib/iocUtils';
import { StatusBadge } from '../components/StatusBadge';
import { Pagination } from '../components/Pagination';
import { useToast } from '../components/Toast';

const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MB

export const BulkLookupPage: React.FC = () => {
  const location = useLocation();
  const navigate = useNavigate();
  const toast = useToast();
  const fileRef = useRef<HTMLInputElement>(null);

  const navState = location.state as { prefilledIocs?: string[]; source?: string } | null;

  const [dragOver, setDragOver] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [manualText, setManualText] = useState(() =>
    navState?.prefilledIocs?.length ? navState.prefilledIocs.join('\n') : ''
  );
  const [submitting, setSubmitting] = useState(false);
  const [lastSummary, setLastSummary] = useState<BulkValidationSummary | null>(null);

  const [jobsPage, setJobsPage] = useState<PageResponse<BulkJob>>({
    items: [],
    page: 1,
    size: 10,
    total: 0,
    totalPages: 1,
  });
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(10);
  const [loadingJobs, setLoadingJobs] = useState(true);

  const loadJobs = async (silent = false) => {
    if (!silent) setLoadingJobs(true);
    try {
      const { data } = await api.get<PageResponse<BulkJob>>('/bulk-jobs', {
        params: { page, size },
      });
      setJobsPage(data);
    } catch (err) {
      if (!silent) toast.error(extractErrorMessage(err));
    } finally {
      if (!silent) setLoadingJobs(false);
    }
  };

  useEffect(() => {
    void loadJobs();
  }, [page, size]);

  // Auto-poll every 3s while any job is PENDING or PROCESSING
  useEffect(() => {
    const hasActive = jobsPage.items.some((j) => ['PENDING', 'PROCESSING'].includes(j.status));
    if (!hasActive) return;
    const t = window.setInterval(() => {
      void loadJobs(true);
    }, 3000);
    return () => window.clearInterval(t);
  }, [jobsPage.items, page, size]);

  const validateFile = (file: File): string | null => {
    if (isDangerousUploadExtension(file.name)) {
      return `Tệp "${file.name}" bị từ chối! Không cho phép upload file thực thi/nén (.exe, .dll, .bin, .zip, .js...). Hãy tính mã băm SHA-256 (certutil -hashfile / sha256sum) rồi đưa hash vào CSV.`;
    }
    if (!file.name.toLowerCase().endsWith('.csv') && !file.name.toLowerCase().endsWith('.txt')) {
      return 'Chỉ chấp nhận định dạng tệp .csv hoặc .txt chứa danh sách IOC.';
    }
    if (file.size > MAX_FILE_BYTES) {
      return `Kích thước tệp (${formatBytes(file.size)}) vượt quá giới hạn tối đa 5 MB.`;
    }
    return null;
  };

  const handleFilePick = (file: File | undefined) => {
    if (!file) return;
    const err = validateFile(file);
    if (err) {
      setSelectedFile(null);
      setUploadError(err);
      return;
    }
    setUploadError(null);
    setSelectedFile(file);
  };

  const handleDownloadTemplate = async () => {
    try {
      const name = await downloadApiFile('/bulk-jobs/template', 'sentinelcti-bulk-template.csv');
      toast.success(`Đã tải mẫu ${name}`);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleSubmitFile = async () => {
    if (!selectedFile) return;
    setSubmitting(true);
    setUploadError(null);
    try {
      const form = new FormData();
      form.append('file', selectedFile);
      const { data } = await api.post<{ job: BulkJob; validationSummary: BulkValidationSummary }>(
        '/bulk-jobs',
        form,
        { headers: { 'Content-Type': 'multipart/form-data' } }
      );
      setLastSummary(data.validationSummary);
      setSelectedFile(null);
      if (fileRef.current) fileRef.current.value = '';
      toast.success(`Đã tạo Bulk Job #${data.job.id} (${data.validationSummary.valid} IOC hợp lệ).`);
      setPage(1);
      void loadJobs();
    } catch (err) {
      setUploadError(extractErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmitList = async () => {
    const items = manualText
      .split(/\r?\n|,/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (items.length === 0) {
      toast.warning('Vui lòng nhập ít nhất 1 IOC.');
      return;
    }
    setSubmitting(true);
    setUploadError(null);
    try {
      const { data } = await api.post<{ job: BulkJob; validationSummary: BulkValidationSummary }>(
        '/bulk-jobs',
        {
          filename: navState?.source === 'extractor' ? 'from-extractor.csv' : 'manual-list.csv',
          items,
        }
      );
      setLastSummary(data.validationSummary);
      setManualText('');
      toast.success(`Đã tạo Bulk Job #${data.job.id}!`);
      setPage(1);
      void loadJobs();
    } catch (err) {
      setUploadError(extractErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6 animate-fade-in">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Tra cứu hàng loạt (Bulk CSV)</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Tải tệp CSV (tối đa 5MB / 500 dòng) hoặc dán danh sách IOC đã trích xuất từ log
          </p>
        </div>
        <button type="button" onClick={() => void handleDownloadTemplate()} className="soc-btn-secondary text-xs">
          <Download className="h-3.5 w-3.5" />
          Tải CSV mẫu
        </button>
      </div>

      {/* Upload & Manual Input Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Dropzone */}
        <div className="soc-card p-5 space-y-4 flex flex-col">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <FileSpreadsheet className="h-4 w-4 text-cyan-400" />
            Tải lên tệp CSV
          </h2>

          <div
            onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              handleFilePick(e.dataTransfer.files?.[0]);
            }}
            onClick={() => fileRef.current?.click()}
            className={`flex-1 min-h-[160px] rounded-xl border-2 border-dashed flex flex-col items-center justify-center p-6 text-center cursor-pointer transition ${
              dragOver
                ? 'border-cyan-400 bg-cyan-500/10'
                : 'border-border hover:border-cyan-500/50 bg-surface/50'
            }`}
          >
            <UploadCloud className="h-8 w-8 text-cyan-400 mb-2" />
            <p className="text-sm font-medium text-slate-200">
              Kéo thả tệp CSV vào đây hoặc nhấn để chọn
            </p>
            <p className="text-xs text-slate-500 mt-1">
              Tối đa 5 MB • 500 dòng • Từ chối .exe, .dll, .bin, .zip, .js
            </p>
            <input
              ref={fileRef}
              type="file"
              accept=".csv,.txt"
              className="hidden"
              onChange={(e) => handleFilePick(e.target.files?.[0])}
            />
          </div>

          {selectedFile && (
            <div className="flex items-center justify-between gap-2 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-3 py-2 text-xs">
              <span className="font-mono text-cyan-200 truncate">
                {selectedFile.name} ({formatBytes(selectedFile.size)})
              </span>
              <button
                type="button"
                onClick={() => { setSelectedFile(null); if (fileRef.current) fileRef.current.value = ''; }}
                className="text-slate-400 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          )}

          <button
            type="button"
            disabled={!selectedFile || submitting}
            onClick={() => void handleSubmitFile()}
            className="soc-btn-primary text-xs w-full"
          >
            {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <UploadCloud className="h-4 w-4" />}
            Gửi tệp CSV xử lý nền
          </button>
        </div>

        {/* Manual / Prefilled list */}
        <div className="soc-card p-5 space-y-3 flex flex-col">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Danh sách IOC trực tiếp</h2>
            {navState?.source === 'extractor' && (
              <span className="rounded-full bg-indigo-500/15 border border-indigo-500/35 px-2 py-0.5 text-[10px] text-indigo-300">
                Đã nạp từ Trích xuất Log
              </span>
            )}
          </div>
          <textarea
            rows={7}
            value={manualText}
            onChange={(e) => setManualText(e.target.value)}
            placeholder={'Mỗi dòng 1 IOC:\n185.220.101.42\n8.8.8.8\nhXXps://bad[.]example[.]com/login'}
            className="soc-input font-mono text-xs flex-1 resize-none"
          />
          <button
            type="button"
            disabled={submitting || !manualText.trim()}
            onClick={() => void handleSubmitList()}
            className="soc-btn-primary text-xs w-full"
          >
            {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}
            Tạo Job tra cứu ({manualText.split(/\r?\n|,/).filter((s) => s.trim()).length} IOC)
          </button>
        </div>
      </div>

      {/* Validation Error */}
      {uploadError && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/45 bg-rose-500/10 p-4 text-xs text-rose-200">
          <FileWarning className="h-5 w-5 text-rose-400 shrink-0 mt-0.5" />
          <span className="leading-relaxed">{uploadError}</span>
        </div>
      )}

      {/* Last validation summary */}
      {lastSummary && (
        <div className="soc-card p-4 border-emerald-500/30 bg-emerald-500/5">
          <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300 mb-3">
            <CheckCircle2 className="h-4 w-4" />
            Tóm tắt kiểm tra đầu vào Job vừa tạo
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-center">
            {[
              { label: 'Tổng dòng', val: lastSummary.total, cls: 'text-white' },
              { label: 'Hợp lệ', val: lastSummary.valid, cls: 'text-emerald-400' },
              { label: 'Trùng lặp', val: lastSummary.duplicate, cls: 'text-slate-300' },
              { label: 'Sai định dạng', val: lastSummary.invalid, cls: 'text-rose-400' },
              { label: 'IP nội bộ (bỏ qua)', val: lastSummary.privateSkipped, cls: 'text-amber-400' },
            ].map((stat) => (
              <div key={stat.label} className="rounded-lg border border-border bg-panel p-2.5">
                <div className={`font-mono text-xl font-bold ${stat.cls}`}>{stat.val}</div>
                <div className="text-[11px] text-slate-400 mt-0.5">{stat.label}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Jobs Table */}
      <div className="soc-card overflow-hidden">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-border bg-surface/60">
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-semibold text-white">Danh sách Bulk Jobs</h2>
            {jobsPage.items.some((j) => ['PENDING', 'PROCESSING'].includes(j.status)) && (
              <span className="inline-flex items-center gap-1 rounded-full bg-cyan-500/15 px-2 py-0.5 text-[10px] text-cyan-300">
                <AlertTriangle className="h-3 w-3 animate-pulse" /> Tự động cập nhật mỗi 3s
              </span>
            )}
          </div>
          <button type="button" onClick={() => void loadJobs()} className="soc-btn-ghost text-xs">
            <RefreshCw className={`h-3.5 w-3.5 ${loadingJobs ? 'animate-spin' : ''}`} />
            Tải lại
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr>
                <th className="soc-th">ID</th>
                <th className="soc-th">Tệp / Nguồn</th>
                <th className="soc-th">Trạng thái</th>
                <th className="soc-th">Tiến độ</th>
                <th className="soc-th">Kết quả</th>
                <th className="soc-th">Thời gian tạo</th>
              </tr>
            </thead>
            <tbody>
              {loadingJobs ? (
                <tr>
                  <td colSpan={6} className="soc-td text-center py-10 text-slate-400">
                    <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
                    Đang tải danh sách job...
                  </td>
                </tr>
              ) : jobsPage.items.length === 0 ? (
                <tr>
                  <td colSpan={6} className="soc-td text-center py-10 text-slate-500">
                    Chưa có Bulk Job nào.
                  </td>
                </tr>
              ) : (
                jobsPage.items.map((job) => {
                  const raw = job as BulkJob & {
                    validRows?: number;
                    totalRows?: number;
                    processedCount?: number;
                    failedCount?: number;
                  };
                  const totalRaw = raw.validRows ?? raw.totalRows ?? raw.totalItems ?? 0;
                  const processedRaw = raw.processedCount ?? raw.processedItems ?? 0;
                  const failedRaw = raw.failedCount ?? raw.failedItems ?? 0;
                  const total = Math.max(1, totalRaw);
                  const pct = totalRaw === 0 ? (raw.status === 'COMPLETED' ? 100 : 0) : Math.min(100, Math.round((processedRaw / total) * 100));
                  return (
                    <tr
                      key={job.id}
                      onClick={() => navigate(`/bulk/${job.id}`)}
                      className="hover:bg-slate-800/45 cursor-pointer transition"
                    >
                      <td className="soc-td font-mono text-cyan-300">#{job.id}</td>
                      <td className="soc-td font-mono text-xs text-slate-200 max-w-[200px] truncate">
                        {job.filename || `bulk-job-${job.id}.csv`}
                      </td>
                      <td className="soc-td">
                        <StatusBadge status={job.status} />
                      </td>
                      <td className="soc-td min-w-[180px]">
                        <div className="flex items-center gap-2">
                          <div className="flex-1 h-2 rounded-full bg-surface overflow-hidden">
                            <div
                              className={`h-full rounded-full transition-all ${
                                job.status === 'FAILED'
                                  ? 'bg-rose-500'
                                  : job.status === 'COMPLETED'
                                    ? 'bg-emerald-500'
                                    : 'bg-cyan-500'
                              }`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                          <span className="font-mono text-[11px] text-slate-300 w-9 text-right">{pct}%</span>
                        </div>
                      </td>
                      <td className="soc-td font-mono text-xs text-slate-300 whitespace-nowrap">
                        {processedRaw}/{totalRaw}
                        {failedRaw > 0 && (
                          <span className="text-rose-400 ml-1.5">({failedRaw} lỗi)</span>
                        )}
                      </td>
                      <td className="soc-td text-xs text-slate-400 whitespace-nowrap">
                        {formatDateTime(job.createdAt)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        <Pagination
          page={jobsPage.page}
          size={jobsPage.size}
          total={jobsPage.total}
          totalPages={jobsPage.totalPages}
          onPageChange={setPage}
          onSizeChange={(s) => { setSize(s); setPage(1); }}
        />
      </div>
    </div>
  );
};
