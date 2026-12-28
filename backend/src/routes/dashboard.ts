import { Router, RequestHandler } from 'express';
import { QueryExecutor } from '../db/types';
import { logAudit } from '../security/audit';
import { IocRow, IocService } from '../services/iocService';
import { ReportExportItem, ReportExportRegistry } from '../services/reportExportService';
import { AppError, buildPageResponse, parsePositiveInt } from '../utils/errors';

export function createDashboardRouter(
  db: QueryExecutor,
  iocService: IocService,
  exportRegistry: ReportExportRegistry,
  requireAuth: RequestHandler
): Router {
  const router = Router();

  router.get('/dashboard/summary', requireAuth, (req, res, next) => {
    try {
      const daysParam = Number(req.query.days);
      const days = daysParam === 30 ? 30 : 7;
      const sinceIso = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();

      const kpiRow = db.get<{
        totalIocs: number;
        openCases: number;
        activeWatchlist: number;
        unreadNotifications: number;
        totalLookups: number;
        activeFeeds: number;
      }>(
        `SELECT
           (SELECT COUNT(*) FROM iocs) AS totalIocs,
           (SELECT COUNT(*) FROM cases WHERE is_deleted = 0 AND status != 'CLOSED') AS openCases,
           (SELECT COUNT(*) FROM watchlist WHERE user_id = ?) AS activeWatchlist,
           (SELECT COUNT(*) FROM notifications WHERE (user_id = ? OR user_id IS NULL) AND is_read = 0) AS unreadNotifications,
           (SELECT COUNT(*) FROM lookup_history WHERE created_at >= ?) AS totalLookups,
           (SELECT COUNT(*) FROM feed_configs WHERE enabled = 1) AS activeFeeds`,
        [req.user!.id, req.user!.id, sinceIso]
      );

      const totalIocs = Number(kpiRow?.totalIocs ?? 0);
      const openCases = Number(kpiRow?.openCases ?? 0);
      const activeWatchlist = Number(kpiRow?.activeWatchlist ?? 0);
      const unreadNotifications = Number(kpiRow?.unreadNotifications ?? 0);
      const totalLookups = Number(kpiRow?.totalLookups ?? 0);
      const activeFeeds = Number(kpiRow?.activeFeeds ?? 0);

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

      // Daily trend series
      const trendRows = db.all<{
        day: string;
        total: number;
        malicious: number;
        suspicious: number;
        benign: number;
      }>(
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

      // Aggregate successful source hits inside SQLite (PostgreSQL equivalent: jsonb_array_elements)
      const topSources = db
        .all<{ source: string; name: string; count: number }>(
          `SELECT
             json_extract(j.value, '$.source') AS source,
             json_extract(j.value, '$.source') AS name,
             COUNT(*) AS count
           FROM iocs i,
                json_each(CASE WHEN json_valid(i.source_results_json) THEN i.source_results_json ELSE '[]' END) j
           WHERE json_extract(j.value, '$.status') = 'OK'
             AND json_extract(j.value, '$.source') IS NOT NULL
           GROUP BY source
           ORDER BY count DESC, source ASC
           LIMIT 5`
        )
        .map((r) => ({ source: r.source, name: r.name, count: Number(r.count) }));

      const recentIocRows = db.all<IocRow>(
        'SELECT * FROM iocs ORDER BY COALESCE(risk_score, -1) DESC, updated_at DESC, id DESC LIMIT 6'
      );
      const recentSummaries = iocService.toSummaries(recentIocRows);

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

      const sourceHealth = db
        .all(
          `SELECT id, display_name AS displayName, enabled, mode, timeout_ms AS timeoutMs, cache_ttl_sec AS cacheTtlSec
           FROM source_configs ORDER BY id ASC`
        )
        .map((s: any) => ({ ...s, enabled: s.enabled === 1 }));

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
        verdictDistribution: Object.entries(verdictMap).map(([verdict, count]) => ({
          verdict,
          count,
        })),
        typeDistribution: typeRows.map((r) => ({
          type: r.type,
          name: r.type,
          count: Number(r.cnt),
        })),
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
        recentIocs: recentSummaries,
        recentHighRisk: recentSummaries,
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

  // Reports Export (OCP Strategy Registry + batched O(1) loaders)
  router.get('/reports/export', requireAuth, (req, res, next) => {
    try {
      const format = String(req.query.format ?? 'csv').toLowerCase();
      const strategy = exportRegistry.get(format);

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

      const iocIds = rows.map((r) => r.id);
      const tagsMap = iocService.loadTagsByIocIds(iocIds);
      const mitreMap = iocService.loadMitreByIocIds(iocIds);
      const relationsMap = iocService.loadRelationsByIocIds(iocIds);

      const items: ReportExportItem[] = rows.map((row) => ({
        row,
        summary: {
          id: row.id,
          value: row.value,
          defangedValue: row.defanged_value,
          type: row.type,
          riskScore:
            row.risk_score === null || row.risk_score === undefined
              ? null
              : Number(row.risk_score),
          verdict: row.verdict,
          confidence: row.confidence,
          hasAnyVerdict: row.has_any_verdict === 1,
          summary: row.summary,
          dataMode: row.data_mode,
          sourcesResponded: row.sources_responded,
          sourcesTotal: row.sources_total,
          firstSeen: row.first_seen,
          lastSeen: row.last_seen,
          updatedAt: row.updated_at,
          tags: tagsMap.get(row.id) ?? [],
        },
        mitre: mitreMap.get(row.id) ?? [],
        relations: relationsMap.get(row.id) ?? [],
      }));

      logAudit(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'REPORT_EXPORT',
        targetType: 'REPORT',
        targetId: strategy.format,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: {
          format: strategy.format,
          rowCount: rows.length,
          caseId: Number.isFinite(caseIdRaw) ? caseIdRaw : undefined,
        },
      });

      const generatedAt = new Date().toISOString();
      const exported = strategy.export(items, {
        generatedAt,
        dateStamp: generatedAt.slice(0, 10),
        caseId: Number.isFinite(caseIdRaw) ? caseIdRaw : undefined,
      });

      res.setHeader('Content-Type', exported.contentType);
      res.setHeader('Content-Disposition', `attachment; filename="${exported.filename}"`);
      res.status(200).send(exported.body);
    } catch (err) {
      next(err);
    }
  });

  return router;
}
