import { DbClient } from '../db/types';
import { AppError, buildPageResponse } from '../utils/errors';

interface WatchlistJoinRow {
  id: number;
  user_id: number;
  ioc_id: number;
  score_delta_threshold: number;
  notify_on_verdict_change: number;
  last_score: number | null;
  last_verdict: string | null;
  last_checked_at: string | null;
  created_at: string;
  ioc_value: string;
  ioc_defanged: string;
  ioc_type: string;
  current_score: number | null;
  current_verdict: string;
}

function toDto(r: WatchlistJoinRow) {
  return {
    id: r.id,
    userId: r.user_id,
    iocId: r.ioc_id,
    iocValue: r.ioc_value,
    defangedValue: r.ioc_defanged,
    iocType: r.ioc_type,
    currentScore: r.current_score === null ? null : Number(r.current_score),
    currentVerdict: r.current_verdict,
    scoreDeltaThreshold: r.score_delta_threshold,
    notifyOnVerdictChange: r.notify_on_verdict_change === 1,
    lastScore: r.last_score === null ? null : Number(r.last_score),
    lastVerdict: r.last_verdict,
    lastCheckedAt: r.last_checked_at,
    createdAt: r.created_at,
  };
}

export class WatchlistService {
  constructor(private readonly db: DbClient) {}

  list(userId: number, page: number, size: number) {
    const total =
      this.db.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM watchlist WHERE user_id = ?', [userId])?.cnt ?? 0;
    const rows = this.db.all<WatchlistJoinRow>(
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

  add(
    userId: number,
    iocId: number,
    scoreDeltaThreshold = 20,
    notifyOnVerdictChange = true
  ) {
    if (!Number.isFinite(scoreDeltaThreshold) || scoreDeltaThreshold < 1 || scoreDeltaThreshold > 100) {
      throw new AppError(400, 'INVALID_THRESHOLD', 'Ngưỡng thay đổi điểm phải từ 1 đến 100.');
    }
    const ioc = this.db.get<{ id: number; risk_score: number | null; verdict: string }>(
      'SELECT id, risk_score, verdict FROM iocs WHERE id = ?',
      [iocId]
    );
    if (!ioc) {
      throw new AppError(404, 'IOC_NOT_FOUND', `Không tìm thấy IOC #${iocId}.`);
    }
    const now = new Date().toISOString();
    this.db.run(
      `INSERT INTO watchlist (user_id, ioc_id, score_delta_threshold, notify_on_verdict_change, last_score, last_verdict, last_checked_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(user_id, ioc_id) DO UPDATE SET
         score_delta_threshold = excluded.score_delta_threshold,
         notify_on_verdict_change = excluded.notify_on_verdict_change`,
      [userId, iocId, Math.round(scoreDeltaThreshold), notifyOnVerdictChange ? 1 : 0, ioc.risk_score, ioc.verdict, now, now]
    );
    const row = this.db.get<WatchlistJoinRow>(
      `SELECT w.*, i.value AS ioc_value, i.defanged_value AS ioc_defanged, i.type AS ioc_type,
              i.risk_score AS current_score, i.verdict AS current_verdict
       FROM watchlist w
       INNER JOIN iocs i ON i.id = w.ioc_id
       WHERE w.user_id = ? AND w.ioc_id = ?`,
      [userId, iocId]
    )!;
    return toDto(row);
  }

  update(userId: number, iocId: number, scoreDeltaThreshold: number, notifyOnVerdictChange: boolean) {
    if (!Number.isFinite(scoreDeltaThreshold) || scoreDeltaThreshold < 1 || scoreDeltaThreshold > 100) {
      throw new AppError(400, 'INVALID_THRESHOLD', 'Ngưỡng thay đổi điểm phải từ 1 đến 100.');
    }
    const res = this.db.run(
      `UPDATE watchlist SET score_delta_threshold = ?, notify_on_verdict_change = ?
       WHERE user_id = ? AND ioc_id = ?`,
      [Math.round(scoreDeltaThreshold), notifyOnVerdictChange ? 1 : 0, userId, iocId]
    );
    if (res.changes === 0) {
      throw new AppError(404, 'WATCHLIST_NOT_FOUND', `IOC #${iocId} không nằm trong danh sách theo dõi.`);
    }
    const row = this.db.get<WatchlistJoinRow>(
      `SELECT w.*, i.value AS ioc_value, i.defanged_value AS ioc_defanged, i.type AS ioc_type,
              i.risk_score AS current_score, i.verdict AS current_verdict
       FROM watchlist w
       INNER JOIN iocs i ON i.id = w.ioc_id
       WHERE w.user_id = ? AND w.ioc_id = ?`,
      [userId, iocId]
    )!;
    return toDto(row);
  }

  remove(userId: number, iocId: number): void {
    this.db.run('DELETE FROM watchlist WHERE user_id = ? AND ioc_id = ?', [userId, iocId]);
  }

  checkNow(userId?: number): { checked: number; alertsCreated: number } {
    const where = userId ? 'WHERE w.user_id = ?' : '';
    const args = userId ? [userId] : [];
    const rows = this.db.all<WatchlistJoinRow>(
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
      const prevScore = r.last_score;
      const currScore = r.current_score;
      const prevVerdict = r.last_verdict;
      const currVerdict = r.current_verdict;

      const delta =
        prevScore !== null && currScore !== null ? Math.abs(currScore - prevScore) : 0;
      const scoreTriggered = delta >= r.score_delta_threshold;
      const verdictTriggered =
        r.notify_on_verdict_change === 1 && prevVerdict !== null && prevVerdict !== currVerdict;

      if (scoreTriggered || verdictTriggered) {
        const reasons: string[] = [];
        if (scoreTriggered) {
          reasons.push(`Risk score thay đổi từ ${prevScore} → ${currScore} (Δ${delta} >= ${r.score_delta_threshold})`);
        }
        if (verdictTriggered) {
          reasons.push(`Verdict đổi từ ${prevVerdict} → ${currVerdict}`);
        }
        const severity = currVerdict === 'MALICIOUS' ? 'CRITICAL' : 'WARNING';
        this.db.run(
          `INSERT INTO notifications (user_id, title, message, severity, ioc_id, is_read, created_at)
           VALUES (?, ?, ?, ?, ?, 0, ?)`,
          [
            r.user_id,
            `Cảnh báo theo dõi: ${r.ioc_defanged}`,
            reasons.join('; '),
            severity,
            r.ioc_id,
            now,
          ]
        );
        alertsCreated += 1;
      }

      this.db.run(
        `UPDATE watchlist SET last_score = ?, last_verdict = ?, last_checked_at = ? WHERE id = ?`,
        [currScore, currVerdict, now, r.id]
      );
    }

    return { checked: rows.length, alertsCreated };
  }
}
