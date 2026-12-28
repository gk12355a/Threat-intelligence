import { Router, RequestHandler } from 'express';
import { DbClient } from '../db/types';
import { logAudit } from '../security/audit';
import { buildCsvDocument } from '../security/csvSafeWriter';
import { IocRow, IocService } from '../services/iocService';
import { buildStix21Bundle, StixIocInput } from '../services/stixExporter';
import { AppError, buildPageResponse, parsePositiveInt } from '../utils/errors';

export function createDashboardRouter(
  db: DbClient,
  iocService: IocService,
  requireAuth: RequestHandler
): Router {
  const router = Router();

  router.get('/dashboard/summary', requireAuth, (req, res, next) => {
    try {
      const daysParam = Number(req.query.days);
      const days = daysParam === 30 ? 30 : 7;
      const sinceIso = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();

      const totalIocs = db.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM iocs')?.cnt ?? 0;
      const verdictRows = db.all<{ verdict: string; cnt: number }>(
        'SELECT verdict, COUNT(*) AS cnt FROM iocs GROUP BY verdict'
      );
      const verdictMap: Record<string, number> = {
        MALICIOUS: 0,
        SUSPICIOUS: 0,
        BENIGN: 0,
        UNKNOWN: 0,
      };
      for (const v of verdictRows) verdictMap[v.verdict] = v.cnt;

      const typeRows = db.all<{ type: string; cnt: number }>(
        'SELECT type, COUNT(*) AS cnt FROM iocs GROUP BY type ORDER BY cnt DESC'
      );

      const openCases =
        db.get<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM cases WHERE is_deleted = 0 AND status != 'CLOSED'"
        )?.cnt ?? 0;
      const activeWatchlist =
        db.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM watchlist WHERE user_id = ?', [
          req.user!.id,
        ])?.cnt ?? 0;
      const unreadNotifications =
        db.get<{ cnt: number }>(
          'SELECT COUNT(*) AS cnt FROM notifications WHERE (user_id = ? OR user_id IS NULL) AND is_read = 0',
          [req.user!.id]
        )?.cnt ?? 0;
      const totalLookups =
        db.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM lookup_history WHERE created_at >= ?', [
          sinceIso,
        ])?.cnt ?? 0;
      const activeFeeds =
        db.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM feed_configs WHERE enabled = 1')?.cnt ?? 0;

      // Daily trend series
      const trendRows = db.all<{ day: string; total: number; malicious: number; suspicious: number; benign: number }>(
        `SELECT
           SUBSTR(created_at, 1, 10) AS day,
           COUNT(*) AS total,
           SUM(CASE WHEN verdict = 'MALICIOUS' THEN 1 ELSE 0 END) AS malicious,
           SUM(CASE WHEN verdict = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious,
           SUM(CASE WHEN verdict = 'BENIGN' THEN 1 ELSE 0 END) AS benign
         FROM lookup_history
         WHERE created_at >= ?
         GROUP BY SUBSTR(created_at, 1, 10)
         ORDER BY day ASC`,
        [sinceIso]
      );

      const topTags = db.all<{ name: string; count: number }>(
        `SELECT t.name, COUNT(it.ioc_id) AS count
         FROM tags t
         INNER JOIN ioc_tags it ON it.tag_id = t.id
         GROUP BY t.id, t.name
         ORDER BY count DESC, t.name ASC
         LIMIT 8`
      );

      const topMalware = db.all<{ name: string; count: number }>(
        `SELECT e.name, COUNT(DISTINCT r.ioc_id) AS count
         FROM entities e
         INNER JOIN ioc_relations r ON r.entity_id = e.id
         WHERE e.type = 'MALWARE'
         GROUP BY e.id, e.name
         ORDER BY count DESC, e.name ASC
         LIMIT 6`
      );

      const allIocResults = db.all<{ source_results_json: string }>(
        'SELECT source_results_json FROM iocs'
      );
      const sourceCounts: Record<string, number> = {};
      for (const row of allIocResults) {
        try {
          const parsed = JSON.parse(row.source_results_json) as { source?: string; status?: string }[];
          for (const sr of parsed) {
            if (sr.source && sr.status === 'OK') {
              sourceCounts[sr.source] = (sourceCounts[sr.source] ?? 0) + 1;
            }
          }
        } catch {
          // ignore malformed historical json
        }
      }
      const topSources = Object.entries(sourceCounts)
        .map(([source, count]) => ({ source, name: source, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 5);

      const recentIocRows = db.all<IocRow>(
        'SELECT * FROM iocs ORDER BY COALESCE(risk_score, -1) DESC, updated_at DESC, id DESC LIMIT 6'
      );

      const recentLookups = db.all(
        `SELECT h.id, h.ioc_id AS iocId, h.query_value AS queryValue, i.defanged_value AS defangedValue,
                h.ioc_type AS iocType, h.verdict, h.risk_score AS riskScore, h.cache_hit AS cacheHit,
                h.created_at AS createdAt
         FROM lookup_history h
         INNER JOIN iocs i ON i.id = h.ioc_id
         WHERE h.user_id = ?
         ORDER BY h.created_at DESC
         LIMIT 6`,
        [req.user!.id]
      );

      const sourceHealth = db.all(
        `SELECT id, display_name AS displayName, enabled, mode, timeout_ms AS timeoutMs, cache_ttl_sec AS cacheTtlSec
         FROM source_configs ORDER BY id ASC`
      ).map((s: any) => ({ ...s, enabled: s.enabled === 1 }));

      res.status(200).json({
        days,
        kpis: {
          totalIocs,
          maliciousCount: verdictMap.MALICIOUS,
          suspiciousCount: verdictMap.SUSPICIOUS,
          benignCount: verdictMap.BENIGN,
          unknownCount: verdictMap.UNKNOWN,
          openCases,
          activeWatchlist,
          unreadNotifications,
          unreadAlerts: unreadNotifications,
          totalLookups,
          activeFeeds,
        },
        verdictDistribution: Object.entries(verdictMap).map(([verdict, count]) => ({ verdict, count })),
        typeDistribution: typeRows.map((r) => ({ type: r.type, name: r.type, count: Number(r.cnt) })),
        trendSeries: trendRows.map((r) => ({
          day: r.day,
          date: r.day,
          total: Number(r.total),
          count: Number(r.total),
          malicious: Number(r.malicious),
          suspicious: Number(r.suspicious),
          benign: Number(r.benign),
        })),
        lookupsTrend: trendRows.map((r) => ({
          date: r.day,
          count: Number(r.total),
          malicious: Number(r.malicious),
        })),
        topSources,
        topMalware,
        topTags,
        recentIocs: recentIocRows.map((r) => iocService.toSummary(r)),
        recentHighRisk: recentIocRows.map((r) => iocService.toSummary(r)),
        recentLookups: recentLookups.map((l: any) => ({ ...l, cacheHit: l.cacheHit === 1 })),
        sourceHealth,
      });
    } catch (err) {
      next(err);
    }
  });

  // Personal Lookup History
  router.get('/history', requireAuth, (req, res, next) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 10000);
      const size = parsePositiveInt(req.query.size, 20, 1, 100);
      const where: string[] = ['h.user_id = ?'];
      const args: unknown[] = [req.user!.id];

      const type = typeof req.query.type === 'string' ? req.query.type.toUpperCase() : '';
      if (['IPV4', 'IPV6', 'DOMAIN', 'URL', 'MD5', 'SHA1', 'SHA256'].includes(type)) {
        where.push('h.ioc_type = ?');
        args.push(type);
      }
      const verdict = typeof req.query.verdict === 'string' ? req.query.verdict.toUpperCase() : '';
      if (['MALICIOUS', 'SUSPICIOUS', 'BENIGN', 'UNKNOWN'].includes(verdict)) {
        where.push('h.verdict = ?');
        args.push(verdict);
      }
      const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
      if (q) {
        where.push('(LOWER(h.query_value) LIKE ? OR LOWER(i.defanged_value) LIKE ?)');
        args.push(`%${q}%`, `%${q}%`);
      }
      if (typeof req.query.from === 'string' && req.query.from.trim()) {
        where.push('h.created_at >= ?');
        args.push(req.query.from.trim());
      }
      if (typeof req.query.to === 'string' && req.query.to.trim()) {
        where.push('h.created_at <= ?');
        args.push(req.query.to.trim());
      }

      const whereSql = where.join(' AND ');
      const total =
        db.get<{ cnt: number }>(
          `SELECT COUNT(*) AS cnt FROM lookup_history h INNER JOIN iocs i ON i.id = h.ioc_id WHERE ${whereSql}`,
          args
        )?.cnt ?? 0;

      const rows = db.all(
        `SELECT h.id, h.ioc_id AS iocId, h.query_value AS queryValue, i.defanged_value AS defangedValue,
                h.ioc_type AS iocType, h.verdict, h.risk_score AS riskScore, h.cache_hit AS cacheHit,
                h.created_at AS createdAt
         FROM lookup_history h
         INNER JOIN iocs i ON i.id = h.ioc_id
         WHERE ${whereSql}
         ORDER BY h.created_at DESC, h.id DESC
         LIMIT ? OFFSET ?`,
        [...args, size, (page - 1) * size]
      );

      res.status(200).json(
        buildPageResponse(
          rows.map((r: any) => ({ ...r, cacheHit: r.cacheHit === 1 })),
          page,
          size,
          total
        )
      );
    } catch (err) {
      next(err);
    }
  });

  router.delete('/history/:id', requireAuth, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const row = db.get<{ id: number; user_id: number }>(
        'SELECT id, user_id FROM lookup_history WHERE id = ?',
        [id]
      );
      if (!row) {
        throw new AppError(404, 'HISTORY_NOT_FOUND', 'Không tìm thấy bản ghi lịch sử.');
      }
      if (row.user_id !== req.user!.id) {
        throw new AppError(403, 'FORBIDDEN', 'Bạn không có quyền xóa lịch sử của người khác.');
      }
      db.run('DELETE FROM lookup_history WHERE id = ?', [id]);
      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.delete('/history', requireAuth, (req, res) => {
    const result = db.run('DELETE FROM lookup_history WHERE user_id = ?', [req.user!.id]);
    res.status(200).json({ deleted: result.changes });
  });

  // Reports Export (CSV / JSON / STIX 2.1)
  router.get('/reports/export', requireAuth, (req, res, next) => {
    try {
      const format = String(req.query.format ?? 'csv').toLowerCase();
      if (!['csv', 'json', 'stix'].includes(format)) {
        throw new AppError(400, 'INVALID_FORMAT', 'Chỉ hỗ trợ format=csv|json|stix.');
      }

      const where: string[] = ['1=1'];
      const args: unknown[] = [];

      const caseIdRaw = req.query.caseId ? Number(req.query.caseId) : NaN;
      if (Number.isFinite(caseIdRaw) && caseIdRaw > 0) {
        where.push('EXISTS (SELECT 1 FROM case_iocs ci WHERE ci.ioc_id = i.id AND ci.case_id = ?)');
        args.push(caseIdRaw);
      }
      const type = typeof req.query.type === 'string' ? req.query.type.toUpperCase() : '';
      if (['IPV4', 'IPV6', 'DOMAIN', 'URL', 'MD5', 'SHA1', 'SHA256'].includes(type)) {
        where.push('i.type = ?');
        args.push(type);
      }
      const verdict = typeof req.query.verdict === 'string' ? req.query.verdict.toUpperCase() : '';
      if (['MALICIOUS', 'SUSPICIOUS', 'BENIGN', 'UNKNOWN'].includes(verdict)) {
        where.push('i.verdict = ?');
        args.push(verdict);
      }
      const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
      if (q) {
        where.push('(LOWER(i.value) LIKE ? OR LOWER(i.defanged_value) LIKE ?)');
        args.push(`%${q}%`, `%${q}%`);
      }

      const rows = db.all<IocRow>(
        `SELECT i.* FROM iocs i WHERE ${where.join(' AND ')} ORDER BY COALESCE(i.risk_score, -1) DESC, i.updated_at DESC LIMIT 500`,
        args
      );

      logAudit(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'REPORT_EXPORT',
        targetType: 'REPORT',
        targetId: format,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { format, rowCount: rows.length, caseId: Number.isFinite(caseIdRaw) ? caseIdRaw : undefined },
      });

      const stamp = new Date().toISOString().slice(0, 10);

      if (format === 'csv') {
        const csv = buildCsvDocument(
          ['id', 'defanged_value', 'type', 'verdict', 'risk_score', 'confidence', 'sources', 'tags', 'mitre', 'first_seen', 'last_seen', 'summary'],
          rows.map((r) => [
            r.id,
            r.defanged_value,
            r.type,
            r.verdict,
            r.risk_score ?? '',
            r.confidence,
            `${r.sources_responded}/${r.sources_total}`,
            iocService.getTags(r.id).map((t) => t.name).join('; '),
            iocService.getMitre(r.id).map((m) => m.id).join('; '),
            r.first_seen,
            r.last_seen,
            r.summary,
          ])
        );
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename="sentinelcti-report-${stamp}.csv"`);
        res.status(200).send(csv);
        return;
      }

      if (format === 'json') {
        const payload = {
          generatedAt: new Date().toISOString(),
          service: 'SentinelCTI',
          count: rows.length,
          items: rows.map((r) => ({
            ...iocService.toSummary(r),
            mitreTechniques: iocService.getMitre(r.id),
            relations: iocService.getRelations(r.id),
          })),
        };
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename="sentinelcti-report-${stamp}.json"`);
        res.status(200).send(JSON.stringify(payload, null, 2));
        return;
      }

      // STIX 2.1 bundle
      const stixInputs: StixIocInput[] = rows.map((r) => ({
        id: r.id,
        value: r.value,
        defangedValue: r.defanged_value,
        type: r.type,
        riskScore: r.risk_score,
        verdict: r.verdict,
        confidence: r.confidence,
        firstSeen: r.first_seen,
        lastSeen: r.last_seen,
        tags: iocService.getTags(r.id).map((t) => t.name),
        mitre: iocService.getMitre(r.id),
        relations: iocService.getRelations(r.id),
      }));
      const bundle = buildStix21Bundle(stixInputs);
      res.setHeader('Content-Type', 'application/stix+json; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="sentinelcti-stix21-${stamp}.json"`);
      res.status(200).send(JSON.stringify(bundle, null, 2));
    } catch (err) {
      next(err);
    }
  });

  return router;
}
