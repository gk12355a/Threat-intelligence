import { MessageBroker } from '../adapters/broker';
import { AsyncDbClient, toBool, toIsoString, toIsoStringOrNull } from '../adapters/db/types';
import { computeNextRunAt, validateCronExpression } from '../security/cronValidator';
import { normalizeIoc } from '../security/iocNormalizer';
import { AppError, buildPageResponse } from '../utils/errors';
import { IocService } from './iocService';

export const FEED_QUEUE_NAME = 'feed-ingestion';

interface FeedConfigRow {
  id: string;
  name: string;
  source_type: string;
  enabled: number | boolean;
  cron_expression: string;
  last_run_at: string | Date | null;
  last_status: string | null;
  last_new_count: number;
  next_run_at: string | Date | null;
  updated_at: string | Date;
}

interface FeedRunRow {
  id: number;
  feed_id: string;
  status: string;
  new_count: number;
  duplicate_count: number;
  error_count: number;
  duration_ms: number;
  error_summary: string | null;
  started_at: string | Date;
  finished_at: string | Date | null;
}

const FEED_DATASETS: Record<string, string[]> = {
  'mock-urlhaus-feed': [
    'https://phish-bank.example.test/login',
    'https://update-secure.example.test/payload.exe',
    'https://urlhaus-feed-dropper.example.test/bin/loader.exe',
  ],
  'mock-threatfox-feed': [
    '185.220.101.42',
    'evil-c2.example.test',
    'threatfox-beacon-node.example.test',
  ],
  'mock-malwarebazaar-feed': [
    '44d88612fea8a8f36de82e1278abb02f',
    'b7f1e89a2c4d6e0f1a2b3c4d5e6f7081',
    'c9e8d7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8',
  ],
  'mock-lab-feed': [
    '198.51.100.77',
    'lab-feed-malware-01.example.test',
    'lab-feed-malware-02.example.test',
  ],
};

function toFeedDto(r: FeedConfigRow) {
  return {
    id: r.id,
    name: r.name,
    sourceType: r.source_type,
    enabled: toBool(r.enabled),
    cronExpression: r.cron_expression,
    lastRunAt: toIsoStringOrNull(r.last_run_at),
    lastStatus: r.last_status,
    lastNewCount: Number(r.last_new_count ?? 0),
    nextRunAt: toIsoStringOrNull(r.next_run_at),
    updatedAt: toIsoString(r.updated_at),
  };
}

function toRunDto(r: FeedRunRow) {
  return {
    id: Number(r.id),
    feedId: r.feed_id,
    status: r.status,
    newCount: Number(r.new_count ?? 0),
    duplicateCount: Number(r.duplicate_count ?? 0),
    errorCount: Number(r.error_count ?? 0),
    durationMs: Number(r.duration_ms ?? 0),
    errorSummary: r.error_summary,
    startedAt: toIsoString(r.started_at),
    finishedAt: toIsoStringOrNull(r.finished_at),
  };
}

export class FeedService {
  constructor(
    private readonly db: AsyncDbClient,
    private readonly iocService: IocService,
    private readonly broker: MessageBroker
  ) {
    this.broker.registerHandler<{
      feedId: string;
      runId?: number;
      simulatedPoison?: boolean;
      requeued?: boolean;
    }>(FEED_QUEUE_NAME, async (payload) => {
      if (payload.simulatedPoison && !payload.requeued) {
        throw new Error('Malformed upstream JSON payload (simulated poison)');
      }
      if (payload.simulatedPoison && payload.requeued) {
        return;
      }
      await this.executeFeedRun(payload.feedId, payload.runId);
    });
  }

  async listFeeds() {
    const rows = await this.db.all<FeedConfigRow>('SELECT * FROM feed_configs ORDER BY id ASC');
    return rows.map(toFeedDto);
  }

  async updateFeed(feedId: string, enabled: boolean, cronExpression: string) {
    const existing = await this.db.get<FeedConfigRow>('SELECT * FROM feed_configs WHERE id = ?', [
      feedId,
    ]);
    if (!existing) {
      throw new AppError(404, 'FEED_NOT_FOUND', `Không tìm thấy feed "${feedId}".`);
    }
    const cronCheck = validateCronExpression(cronExpression);
    if (!cronCheck.valid) {
      throw new AppError(
        400,
        'INVALID_CRON',
        `Biểu thức cron không hợp lệ: ${cronCheck.error}`,
        { cronExpression: cronCheck.error ?? 'Invalid cron expression' }
      );
    }

    const now = new Date().toISOString();
    const nextRun = computeNextRunAt(cronExpression);
    await this.db.run(
      `UPDATE feed_configs
       SET enabled = ?, cron_expression = ?, next_run_at = ?, updated_at = ?
       WHERE id = ?`,
      [enabled, cronExpression.trim(), nextRun, now, feedId]
    );
    return toFeedDto(
      (await this.db.get<FeedConfigRow>('SELECT * FROM feed_configs WHERE id = ?', [feedId]))!
    );
  }

  async triggerFeed(feedId: string): Promise<{ queued: boolean; runId: number }> {
    const existing = await this.db.get<FeedConfigRow>('SELECT * FROM feed_configs WHERE id = ?', [
      feedId,
    ]);
    if (!existing) {
      throw new AppError(404, 'FEED_NOT_FOUND', `Không tìm thấy feed "${feedId}".`);
    }
    const startedAt = new Date().toISOString();
    const res = await this.db.run(
      `INSERT INTO feed_runs (feed_id, status, new_count, duplicate_count, error_count, duration_ms, started_at)
       VALUES (?, 'QUEUED', 0, 0, 0, 0, ?)`,
      [feedId, startedAt]
    );
    const runId = res.lastInsertRowid;
    this.broker.enqueue(FEED_QUEUE_NAME, { feedId, runId });
    return { queued: true, runId };
  }

  async executeFeedRun(feedId: string, existingRunId?: number): Promise<void> {
    const startMs = Date.now();
    const startedAt = new Date().toISOString();
    const runId =
      existingRunId ??
      (
        await this.db.run(
          `INSERT INTO feed_runs (feed_id, status, started_at) VALUES (?, 'RUNNING', ?)`,
          [feedId, startedAt]
        )
      ).lastInsertRowid;

    await this.db.run(`UPDATE feed_runs SET status = 'RUNNING' WHERE id = ?`, [runId]);

    const dataset = FEED_DATASETS[feedId] ?? [];
    let newCount = 0;
    let duplicateCount = 0;
    let errorCount = 0;
    const errors: string[] = [];

    for (const raw of dataset) {
      try {
        const norm = normalizeIoc(raw, { allowPrivate: false });
        const exists = await this.db.get<{ id: number | string }>(
          'SELECT id FROM iocs WHERE value = ? AND type = ?',
          [norm.normalized, norm.type]
        );
        if (exists) {
          duplicateCount += 1;
          await this.db.run('UPDATE iocs SET last_seen = ? WHERE id = ?', [
            new Date().toISOString(),
            Number(exists.id),
          ]);
        } else {
          await this.iocService.lookup(norm.normalized, { recordHistory: false, refresh: true });
          newCount += 1;
        }
      } catch (err) {
        errorCount += 1;
        errors.push(err instanceof Error ? err.message : String(err));
      }
    }

    const durationMs = Math.max(1, Date.now() - startMs);
    const finishedAt = new Date().toISOString();
    const status =
      errorCount > 0 && newCount + duplicateCount > 0
        ? 'PARTIAL'
        : errorCount > 0
          ? 'FAILED'
          : 'SUCCESS';

    await this.db.run(
      `UPDATE feed_runs
       SET status = ?, new_count = ?, duplicate_count = ?, error_count = ?, duration_ms = ?,
           error_summary = ?, finished_at = ?
       WHERE id = ?`,
      [status, newCount, duplicateCount, errorCount, durationMs, errors.join('; ') || null, finishedAt, runId]
    );

    const feed = await this.db.get<FeedConfigRow>(
      'SELECT cron_expression FROM feed_configs WHERE id = ?',
      [feedId]
    );
    await this.db.run(
      `UPDATE feed_configs
       SET last_run_at = ?, last_status = ?, last_new_count = ?, next_run_at = ?, updated_at = ?
       WHERE id = ?`,
      [finishedAt, status, newCount, computeNextRunAt(feed?.cron_expression ?? '0 */6 * * *'), finishedAt, feedId]
    );
  }

  async listRuns(feedId: string, page: number, size: number) {
    const existing = await this.db.get('SELECT id FROM feed_configs WHERE id = ?', [feedId]);
    if (!existing) {
      throw new AppError(404, 'FEED_NOT_FOUND', `Không tìm thấy feed "${feedId}".`);
    }
    const countRow = await this.db.get<{ cnt: number | string }>(
      'SELECT COUNT(*) AS cnt FROM feed_runs WHERE feed_id = ?',
      [feedId]
    );
    const total = Number(countRow?.cnt ?? 0);
    const rows = await this.db.all<FeedRunRow>(
      'SELECT * FROM feed_runs WHERE feed_id = ? ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?',
      [feedId, size, (page - 1) * size]
    );
    return buildPageResponse(rows.map(toRunDto), page, size, total);
  }
}
