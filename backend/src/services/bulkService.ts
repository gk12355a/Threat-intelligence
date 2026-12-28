import { MessageBroker } from '../adapters/broker';
import { AsyncDbClient, toIsoString } from '../adapters/db/types';
import { buildCsvDocument, parseCsvLine } from '../security/csvSafeWriter';
import { normalizeIoc } from '../security/iocNormalizer';
import { sanitizePlainText } from '../security/sanitizer';
import { AppError, buildPageResponse } from '../utils/errors';
import { IocService } from './iocService';

export const MAX_BULK_ROWS = 500;
export const BULK_QUEUE_NAME = 'bulk-lookup';

export interface BulkJobRow {
  id: number;
  user_id: number;
  filename: string;
  status: 'PENDING' | 'PROCESSING' | 'PARTIAL' | 'COMPLETED' | 'FAILED';
  total_rows: number;
  valid_rows: number;
  duplicate_rows: number;
  invalid_rows: number;
  private_skipped_rows: number;
  processed_count: number;
  failed_count: number;
  created_at: string | Date;
  updated_at: string | Date;
}

export interface BulkJobItemRow {
  id: number;
  job_id: number;
  raw_value: string;
  normalized_value: string | null;
  defanged_value: string | null;
  ioc_type: string | null;
  note: string;
  status: 'PENDING' | 'OK' | 'ERROR' | 'TIMEOUT' | 'SKIPPED';
  ioc_id: number | null;
  risk_score: number | null;
  verdict: string | null;
  sources_summary: string | null;
  error_message: string | null;
  updated_at: string | Date;
}

function toJobDto(row: BulkJobRow) {
  return {
    id: Number(row.id),
    userId: Number(row.user_id),
    filename: row.filename,
    status: row.status,
    totalRows: Number(row.total_rows),
    validRows: Number(row.valid_rows),
    duplicateRows: Number(row.duplicate_rows),
    invalidRows: Number(row.invalid_rows),
    privateSkippedRows: Number(row.private_skipped_rows),
    processedCount: Number(row.processed_count),
    failedCount: Number(row.failed_count),
    createdAt: toIsoString(row.created_at),
    updatedAt: toIsoString(row.updated_at),
  };
}

function toItemDto(row: BulkJobItemRow) {
  return {
    id: Number(row.id),
    jobId: Number(row.job_id),
    rawValue: row.raw_value,
    normalizedValue: row.normalized_value,
    defangedValue: row.defanged_value,
    iocType: row.ioc_type,
    note: row.note,
    status: row.status,
    iocId: row.ioc_id === null || row.ioc_id === undefined ? null : Number(row.ioc_id),
    riskScore: row.risk_score === null || row.risk_score === undefined ? null : Number(row.risk_score),
    verdict: row.verdict,
    sourcesSummary: row.sources_summary,
    errorMessage: row.error_message,
    updatedAt: toIsoString(row.updated_at),
  };
}

export class BulkService {
  constructor(
    private readonly db: AsyncDbClient,
    private readonly iocService: IocService,
    private readonly broker: MessageBroker
  ) {
    this.broker.registerHandler<{ jobId: number; retryOnly?: boolean }>(
      BULK_QUEUE_NAME,
      async (payload) => {
        await this.processJob(payload.jobId);
      }
    );
  }

  getTemplateCsv(): string {
    return buildCsvDocument(
      ['ioc', 'note'],
      [
        ['185.220.101.42', 'Suspected C2 server'],
        ['evil-c2.example.test', 'Phishing/Emotet domain'],
        ['hxxps://phish-bank[.]example[.]test/login', 'Defanged phishing URL'],
        ['44d88612fea8a8f36de82e1278abb02f', 'EICAR test hash (MD5)'],
        ['8.8.8.8', 'Benign DNS baseline'],
        ['127.0.0.1', 'Private IP (will be skipped safely)'],
      ]
    );
  }

  async createJobFromEntries(
    userId: number,
    filename: string,
    entries: { raw: string; note?: string }[]
  ) {
    const cleanedEntries = entries.filter((e) => e.raw !== undefined && String(e.raw).trim() !== '');
    if (cleanedEntries.length === 0) {
      throw new AppError(400, 'EMPTY_BULK_INPUT', 'Không tìm thấy dòng IOC hợp lệ nào để xử lý.');
    }
    if (cleanedEntries.length > MAX_BULK_ROWS) {
      throw new AppError(
        400,
        'TOO_MANY_ROWS',
        `Vượt quá giới hạn tối đa ${MAX_BULK_ROWS} dòng IOC mỗi lần tải lên (nhận được ${cleanedEntries.length}).`
      );
    }

    const now = new Date().toISOString();
    const safeFilename = sanitizePlainText(filename || 'bulk-upload.csv', 200) || 'bulk-upload.csv';

    let valid = 0;
    let duplicate = 0;
    let invalid = 0;
    let privateSkipped = 0;

    const seen = new Set<string>();
    const preparedItems: {
      rawValue: string;
      normalizedValue: string | null;
      defangedValue: string | null;
      iocType: string | null;
      note: string;
      status: 'PENDING' | 'SKIPPED';
      errorMessage: string | null;
    }[] = [];

    for (const entry of cleanedEntries) {
      const rawValue = String(entry.raw).trim();
      const note = String(entry.note ?? '').trim().slice(0, 500);
      try {
        const norm = normalizeIoc(rawValue, { allowPrivate: false });
        const key = `${norm.type}:${norm.normalized}`;
        if (seen.has(key)) {
          duplicate += 1;
          preparedItems.push({
            rawValue,
            normalizedValue: norm.normalized,
            defangedValue: norm.defanged,
            iocType: norm.type,
            note,
            status: 'SKIPPED',
            errorMessage: 'Duplicate IOC in batch',
          });
        } else {
          seen.add(key);
          valid += 1;
          preparedItems.push({
            rawValue,
            normalizedValue: norm.normalized,
            defangedValue: norm.defanged,
            iocType: norm.type,
            note,
            status: 'PENDING',
            errorMessage: null,
          });
        }
      } catch (err) {
        if (err instanceof AppError && err.code === 'PRIVATE_IP_BLOCKED') {
          privateSkipped += 1;
          preparedItems.push({
            rawValue,
            normalizedValue: null,
            defangedValue: null,
            iocType: null,
            note,
            status: 'SKIPPED',
            errorMessage: 'PRIVATE_IP_BLOCKED: skipped for SSRF protection',
          });
        } else {
          invalid += 1;
          preparedItems.push({
            rawValue,
            normalizedValue: null,
            defangedValue: null,
            iocType: null,
            note,
            status: 'SKIPPED',
            errorMessage: err instanceof Error ? err.message : 'Invalid IOC format',
          });
        }
      }
    }

    const total = cleanedEntries.length;
    const jobId = await this.db.transaction(async (tx) => {
      const res = await tx.run(
        `INSERT INTO bulk_jobs
         (user_id, filename, status, total_rows, valid_rows, duplicate_rows, invalid_rows, private_skipped_rows, processed_count, failed_count, created_at, updated_at)
         VALUES (?, ?, 'PENDING', ?, ?, ?, ?, ?, 0, 0, ?, ?)`,
        [userId, safeFilename, total, valid, duplicate, invalid, privateSkipped, now, now]
      );
      const id = res.lastInsertRowid;
      for (const item of preparedItems) {
        await tx.run(
          `INSERT INTO bulk_job_items
           (job_id, raw_value, normalized_value, defanged_value, ioc_type, note, status, error_message, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            id,
            item.rawValue,
            item.normalizedValue,
            item.defangedValue,
            item.iocType,
            item.note,
            item.status,
            item.errorMessage,
            now,
          ]
        );
      }
      return id;
    });

    this.broker.enqueue(BULK_QUEUE_NAME, { jobId }, { idempotencyKey: `bulk-job:${jobId}` });

    const jobRow = (await this.db.get<BulkJobRow>('SELECT * FROM bulk_jobs WHERE id = ?', [jobId]))!;
    return {
      job: toJobDto(jobRow),
      validationSummary: {
        total,
        valid,
        duplicate,
        invalid,
        privateSkipped,
      },
    };
  }

  parseCsvText(csvText: string): { raw: string; note: string }[] {
    const cleanText = csvText.replace(/^\uFEFF/, '');
    const lines = cleanText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const entries: { raw: string; note: string }[] = [];

    for (let i = 0; i < lines.length; i++) {
      const cols = parseCsvLine(lines[i]);
      if (cols.length === 0) continue;
      const first = cols[0].trim();
      if (i === 0 && /^(ioc|value|indicator|observable|artifact)$/i.test(first)) {
        continue;
      }
      entries.push({
        raw: first,
        note: cols[1] ?? '',
      });
    }
    return entries;
  }

  async processJob(jobId: number): Promise<void> {
    const job = await this.db.get<BulkJobRow>('SELECT * FROM bulk_jobs WHERE id = ?', [jobId]);
    if (!job) return;

    await this.db.run(`UPDATE bulk_jobs SET status = 'PROCESSING', updated_at = ? WHERE id = ?`, [
      new Date().toISOString(),
      jobId,
    ]);

    const pendingItems = await this.db.all<BulkJobItemRow>(
      `SELECT * FROM bulk_job_items WHERE job_id = ? AND status = 'PENDING' ORDER BY id ASC`,
      [jobId]
    );

    for (const item of pendingItems) {
      const now = new Date().toISOString();
      try {
        const detail = await this.iocService.lookup(item.normalized_value ?? item.raw_value, {
          userId: Number(job.user_id),
          recordHistory: false,
        });
        const sourcesSummary = `${detail.sourcesResponded}/${detail.sourcesTotal}`;
        await this.db.run(
          `UPDATE bulk_job_items
           SET status = 'OK', ioc_id = ?, risk_score = ?, verdict = ?, defanged_value = ?,
               sources_summary = ?, error_message = NULL, updated_at = ?
           WHERE id = ?`,
          [detail.id, detail.riskScore, detail.verdict, detail.defangedValue, sourcesSummary, now, Number(item.id)]
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const isTimeout = /timeout|abort/i.test(msg);
        await this.db.run(
          `UPDATE bulk_job_items
           SET status = ?, error_message = ?, updated_at = ?
           WHERE id = ?`,
          [isTimeout ? 'TIMEOUT' : 'ERROR', msg.slice(0, 500), now, Number(item.id)]
        );
      }
    }

    const stats = await this.db.get<{ okCnt: number | string; failCnt: number | string }>(
      `SELECT
         SUM(CASE WHEN status = 'OK' THEN 1 ELSE 0 END) AS "okCnt",
         SUM(CASE WHEN status IN ('ERROR', 'TIMEOUT') THEN 1 ELSE 0 END) AS "failCnt"
       FROM bulk_job_items WHERE job_id = ?`,
      [jobId]
    );
    const okCount = Number(stats?.okCnt ?? 0);
    const failCount = Number(stats?.failCnt ?? 0);

    let finalStatus: BulkJobRow['status'] = 'COMPLETED';
    if (failCount > 0 && okCount > 0) finalStatus = 'PARTIAL';
    else if (failCount > 0 && okCount === 0) finalStatus = 'FAILED';

    await this.db.run(
      `UPDATE bulk_jobs
       SET status = ?, processed_count = ?, failed_count = ?, updated_at = ?
       WHERE id = ?`,
      [finalStatus, okCount, failCount, new Date().toISOString(), jobId]
    );
  }

  async getJob(jobId: number, requesterId: number, requesterRole: string) {
    const row = await this.db.get<BulkJobRow>('SELECT * FROM bulk_jobs WHERE id = ?', [jobId]);
    if (!row) {
      throw new AppError(404, 'JOB_NOT_FOUND', `Không tìm thấy bulk job #${jobId}.`);
    }
    if (Number(row.user_id) !== requesterId && requesterRole !== 'ADMIN') {
      throw new AppError(403, 'FORBIDDEN', 'Bạn không có quyền truy cập bulk job của người dùng khác.');
    }
    return toJobDto(row);
  }

  async listJobs(requesterId: number, requesterRole: string, page: number, size: number) {
    const isAdmin = requesterRole === 'ADMIN';
    const where = isAdmin ? '1=1' : 'user_id = ?';
    const args = isAdmin ? [] : [requesterId];
    const countRow = await this.db.get<{ cnt: number | string }>(
      `SELECT COUNT(*) AS cnt FROM bulk_jobs WHERE ${where}`,
      args
    );
    const total = Number(countRow?.cnt ?? 0);
    const rows = await this.db.all<BulkJobRow>(
      `SELECT * FROM bulk_jobs WHERE ${where} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
      [...args, size, (page - 1) * size]
    );
    return buildPageResponse(rows.map(toJobDto), page, size, total);
  }

  async listJobItems(
    jobId: number,
    requesterId: number,
    requesterRole: string,
    params: { page: number; size: number; status?: string; verdict?: string; q?: string }
  ) {
    await this.getJob(jobId, requesterId, requesterRole);
    const where: string[] = ['job_id = ?'];
    const args: unknown[] = [jobId];

    if (params.status) {
      where.push('status = ?');
      args.push(params.status.toUpperCase());
    }
    if (params.verdict) {
      where.push('verdict = ?');
      args.push(params.verdict.toUpperCase());
    }
    if (params.q && params.q.trim()) {
      const p = `%${params.q.trim().toLowerCase()}%`;
      where.push('(LOWER(raw_value) LIKE ? OR LOWER(COALESCE(defanged_value, \'\')) LIKE ? OR LOWER(note) LIKE ?)');
      args.push(p, p, p);
    }

    const whereSql = where.join(' AND ');
    const countRow = await this.db.get<{ cnt: number | string }>(
      `SELECT COUNT(*) AS cnt FROM bulk_job_items WHERE ${whereSql}`,
      args
    );
    const total = Number(countRow?.cnt ?? 0);
    const rows = await this.db.all<BulkJobItemRow>(
      `SELECT * FROM bulk_job_items WHERE ${whereSql} ORDER BY id ASC LIMIT ? OFFSET ?`,
      [...args, params.size, (params.page - 1) * params.size]
    );
    return buildPageResponse(rows.map(toItemDto), params.page, params.size, total);
  }

  async retryFailed(jobId: number, requesterId: number, requesterRole: string) {
    await this.getJob(jobId, requesterId, requesterRole);
    const res = await this.db.run(
      `UPDATE bulk_job_items
       SET status = 'PENDING', error_message = NULL, updated_at = ?
       WHERE job_id = ? AND status IN ('ERROR', 'TIMEOUT')`,
      [new Date().toISOString(), jobId]
    );

    if (res.changes > 0) {
      await this.db.run(`UPDATE bulk_jobs SET status = 'PENDING', updated_at = ? WHERE id = ?`, [
        new Date().toISOString(),
        jobId,
      ]);
      this.broker.enqueue(BULK_QUEUE_NAME, { jobId, retryOnly: true });
    }

    return {
      retriedCount: res.changes,
      job: await this.getJob(jobId, requesterId, requesterRole),
    };
  }

  async exportJobCsv(
    jobId: number,
    requesterId: number,
    requesterRole: string
  ): Promise<{ filename: string; content: string }> {
    const job = await this.getJob(jobId, requesterId, requesterRole);
    const items = await this.db.all<BulkJobItemRow>(
      'SELECT * FROM bulk_job_items WHERE job_id = ? ORDER BY id ASC',
      [jobId]
    );

    const content = buildCsvDocument(
      ['raw_value', 'defanged_value', 'ioc_type', 'status', 'risk_score', 'verdict', 'sources', 'note', 'error'],
      items.map((it) => [
        it.raw_value,
        it.defanged_value ?? '',
        it.ioc_type ?? '',
        it.status,
        it.risk_score ?? '',
        it.verdict ?? '',
        it.sources_summary ?? '',
        it.note,
        it.error_message ?? '',
      ])
    );

    return {
      filename: `sentinelcti-bulk-${job.id}.csv`,
      content,
    };
  }
}
