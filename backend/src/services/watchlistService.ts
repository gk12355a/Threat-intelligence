import { AsyncDbClient, toBool, toIsoString, toIsoStringOrNull } from '../adapters/db/types';
import { AppError, buildPageResponse } from '../utils/errors';

interface WatchlistJoinRow {
  id: number;
  user_id: number;
  ioc_id: number;
  score_delta_threshold: number;
  notify_on_verdict_change: number | boolean;
  last_score: number | null;
  last_verdict: string | null;
  last_checked_at: string | Date | null;
  created_at: string | Date;
  ioc_value: string;
  ioc_defanged: string;
  ioc_type: string;
  current_score: number | null;
  current_verdict: string;
}

function toDto(r: WatchlistJoinRow) {
  return {
    id: Number(r.id),
    userId: Number(r.user_id),
    iocId: Number(r.ioc_id),
    iocValue: r.ioc_value,
    defangedValue: r.ioc_defanged,
    iocType: r.ioc_type,
    currentScore: r.current_score === null || r.current_score === undefined ? null : Number(r.current_score),
    currentVerdict: r.current_verdict,
    scoreDeltaThreshold: Number(r.score_delta_threshold),
    notifyOnVerdictChange: toBool(r.notify_on_verdict_change),
    lastScore: r.last_score === null || r.last_score === undefined ? null : Number(r.last_score),
    lastVerdict: r.last_verdict,
    lastCheckedAt: toIsoStringOrNull(r.last_checked_at),
    createdAt: toIsoString(r.created_at),
  };
}

export class WatchlistService {
  constructor(private readonly db: AsyncDbClient) {}

  async list(userId: number, page: number, size: number) {
    const countRow = await this.db.get<{ cnt: number | string }>(
      'SELECT COUNT(*) AS cnt FROM watchlist WHERE user_id = ?',
      [userId]
    );
    const total = Number(countRow?.cnt ?? 0);
    const rows = await this.db.all<WatchlistJoinRow>(
      `SELECT w.*, i.value AS ioc_value, i.defanged_value AS ioc_defanged, i.type AS ioc_type,
              i.risk_score AS current_score, i.verdict AS current_verdict
       FROM watchlist w
       INNER JOIN iocs i ON i.id = w.ioc_id
       WHERE w.user_id = ?
       ORDER BY w.created_at DESC, w.id DESC
       LIMIT ? OFFSET ?`,
      [userId, size, (page - 1) * size]
    );
    return buildPageResponse(rows.map(toDto), page, size, total);
  }

  async add(
    userId: number,
    iocId: number,
    scoreDeltaThreshold = 20,
    notifyOnVerdictChange = true
  ) {
    if (!Number.isFinite(scoreDeltaThreshold) || scoreDeltaThreshold < 1 || scoreDeltaThreshold > 100) {
      throw new AppError(400, 'INVALID_THRESHOLD', 'Ngưỡng thay đổi điểm phải từ 1 đến 100.');
    }
    const ioc = await this.db.get<{ id: number | string; risk_score: number | null; verdict: string }>(
      'SELECT id, risk_score, verdict FROM iocs WHERE id = ?',
      [iocId]
    );
    if (!ioc) {
      throw new AppError(404, 'IOC_NOT_FOUND', `Không tìm thấy IOC #${iocId}.`);
    }
    const now = new Date().toISOString();
    await this.db.run(
      `INSERT INTO watchlist (user_id, ioc_id, score_delta_threshold, notify_on_verdict_change, last_score, last_verdict, last_checked_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(user_id, ioc_id) DO UPDATE SET
         score_delta_threshold = excluded.score_delta_threshold,
         notify_on_verdict_change = excluded.notify_on_verdict_change`,
      [
        userId,
        iocId,
        Math.round(scoreDeltaThreshold),
        notifyOnVerdictChange,
        ioc.risk_score === null || ioc.risk_score === undefined ? null : Number(ioc.risk_score),
        ioc.verdict,
        now,
        now,
      ]
    );
    const row = (await this.db.get<WatchlistJoinRow>(
      `SELECT w.*, i.value AS ioc_value, i.defanged_value AS ioc_defanged, i.type AS ioc_type,
              i.risk_score AS current_score, i.verdict AS current_verdict
       FROM watchlist w
       INNER JOIN iocs i ON i.id = w.ioc_id
       WHERE w.user_id = ? AND w.ioc_id = ?`,
      [userId, iocId]
    ))!;
    return toDto(row);
  }

  async update(
    userId: number,
    iocId: number,
    scoreDeltaThreshold: number,
    notifyOnVerdictChange: boolean
  ) {
    if (!Number.isFinite(scoreDeltaThreshold) || scoreDeltaThreshold < 1 || scoreDeltaThreshold > 100) {
      throw new AppError(400, 'INVALID_THRESHOLD', 'Ngưỡng thay đổi điểm phải từ 1 đến 100.');
    }
    const res = await this.db.run(
      `UPDATE watchlist SET score_delta_threshold = ?, notify_on_verdict_change = ?
       WHERE user_id = ? AND ioc_id = ?`,
      [Math.round(scoreDeltaThreshold), notifyOnVerdictChange, userId, iocId]
    );
    if (res.changes === 0) {
      throw new AppError(404, 'WATCHLIST_NOT_FOUND', `IOC #${iocId} không nằm trong danh sách theo dõi.`);
    }
    const row = (await this.db.get<WatchlistJoinRow>(
      `SELECT w.*, i.value AS ioc_value, i.defanged_value AS ioc_defanged, i.type AS ioc_type,
              i.risk_score AS current_score, i.verdict AS current_verdict
       FROM watchlist w
       INNER JOIN iocs i ON i.id = w.ioc_id
       WHERE w.user_id = ? AND w.ioc_id = ?`,
      [userId, iocId]
    ))!;
    return toDto(row);
  }

  async remove(userId: number, iocId: number): Promise<void> {
    await this.db.run('DELETE FROM watchlist WHERE user_id = ? AND ioc_id = ?', [userId, iocId]);
  }

  async checkNow(userId?: number): Promise<{ checked: number; alertsCreated: number }> {
    const where = userId ? 'WHERE w.user_id = ?' : '';
    const args = userId ? [userId] : [];
    const rows = await this.db.all<WatchlistJoinRow>(
      `SELECT w.*, i.value AS ioc_value, i.defanged_value AS ioc_defanged, i.type AS ioc_type,
              i.risk_score AS current_score, i.verdict AS current_verdict
       FROM watchlist w
       INNER JOIN iocs i ON i.id = w.ioc_id
       ${where}`,
      args
    );

    const now = new Date().toISOString();
    let alertsCreated = 0;

    for (const r of rows) {
      const prevScore = r.last_score === null || r.last_score === undefined ? null : Number(r.last_score);
      const currScore = r.current_score === null || r.current_score === undefined ? null : Number(r.current_score);
      const prevVerdict = r.last_verdict;
      const currVerdict = r.current_verdict;

      const delta =
        prevScore !== null && currScore !== null ? Math.abs(currScore - prevScore) : 0;
      const scoreTriggered = delta >= Number(r.score_delta_threshold);
      const verdictTriggered =
        toBool(r.notify_on_verdict_change) && prevVerdict !== null && prevVerdict !== currVerdict;

      if (scoreTriggered || verdictTriggered) {
        const reasons: string[] = [];
        if (scoreTriggered) {
          reasons.push(
            `Risk score thay đổi từ ${prevScore} → ${currScore} (Δ${delta} >= ${Number(r.score_delta_threshold)})`
          );
        }
        if (verdictTriggered) {
          reasons.push(`Verdict đổi từ ${prevVerdict} → ${currVerdict}`);
        }
        const severity = currVerdict === 'MALICIOUS' ? 'CRITICAL' : 'WARNING';
        await this.db.run(
          `INSERT INTO notifications (user_id, title, message, severity, ioc_id, is_read, created_at)
           VALUES (?, ?, ?, ?, ?, FALSE, ?)`,
          [
            Number(r.user_id),
            `Cảnh báo theo dõi: ${r.ioc_defanged}`,
            reasons.join('; '),
            severity,
            Number(r.ioc_id),
            now,
          ]
        );
        alertsCreated += 1;
      }

      await this.db.run(
        `UPDATE watchlist SET last_score = ?, last_verdict = ?, last_checked_at = ? WHERE id = ?`,
        [currScore, currVerdict, now, Number(r.id)]
      );
    }

    return { checked: rows.length, alertsCreated };
  }
}
