import { Router, RequestHandler } from 'express';
import { AsyncQueryExecutor, toBool, toIsoString } from '../adapters/db/types';
import { logAuditAsync } from '../security/audit';
import { IocRow, IocService } from '../services/iocService';
import { ReportExportItem, ReportExportRegistry } from '../services/reportExportService';
import { AppError, buildPageResponse, parsePositiveInt } from '../utils/errors';

export function createDashboardRouter(
  db: AsyncQueryExecutor,
  iocService: IocService,
  exportRegistry: ReportExportRegistry,
  requireAuth: RequestHandler
): Router {
  const router = Router();

  const dayExpr =
    db.dialect === 'postgres'
      ? "TO_CHAR(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')"
      : 'SUBSTR(created_at, 1, 10)';

  const topSourcesSql =
    db.dialect === 'postgres'
      ? `SELECT
           elem->>'source' AS source,
           elem->>'source' AS name,
           COUNT(*) AS count
         FROM iocs i,
              jsonb_array_elements(CASE WHEN jsonb_typeof(i.source_results_json) = 'array' THEN i.source_results_json ELSE '[]'::jsonb END) elem
         WHERE elem->>'status' = 'OK'
           AND elem->>'source' IS NOT NULL
         GROUP BY elem->>'source'
         ORDER BY count DESC, source ASC
         LIMIT 5`
      : `SELECT
           json_extract(j.value, '$.source') AS source,
           json_extract(j.value, '$.source') AS name,
           COUNT(*) AS count
         FROM iocs i,
              json_each(CASE WHEN json_valid(i.source_results_json) THEN i.source_results_json ELSE '[]' END) j
         WHERE json_extract(j.value, '$.status') = 'OK'
           AND json_extract(j.value, '$.source') IS NOT NULL
         GROUP BY source
         ORDER BY count DESC, source ASC
         LIMIT 5`;

  router.get('/dashboard/summary', requireAuth, async (req, res, next) => {
    try {
      const daysParam = Number(req.query.days);
      const days = daysParam === 30 ? 30 : 7;
      const sinceIso = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();

      const kpiRow = await db.get<{
        totalIocs: number | string;
        openCases: number | string;
        activeWatchlist: number | string;
        unreadNotifications: number | string;
        totalLookups: number | string;
        activeFeeds: number | string;
      }>(
        `SELECT
           (SELECT COUNT(*) FROM iocs) AS "totalIocs",
           (SELECT COUNT(*) FROM cases WHERE is_deleted = FALSE AND status != 'CLOSED') AS "openCases",
           (SELECT COUNT(*) FROM watchlist WHERE user_id = ?) AS "activeWatchlist",
           (SELECT COUNT(*) FROM notifications WHERE (user_id = ? OR user_id IS NULL) AND is_read = FALSE) AS "unreadNotifications",
           (SELECT COUNT(*) FROM lookup_history WHERE created_at >= ?) AS "totalLookups",
           (SELECT COUNT(*) FROM feed_configs WHERE enabled = TRUE) AS "activeFeeds"`,
        [req.user!.id, req.user!.id, sinceIso]
      );

      const totalIocs = Number(kpiRow?.totalIocs ?? 0);
      const openCases = Number(kpiRow?.openCases ?? 0);
      const activeWatchlist = Number(kpiRow?.activeWatchlist ?? 0);
      const unreadNotifications = Number(kpiRow?.unreadNotifications ?? 0);
      const totalLookups = Number(kpiRow?.totalLookups ?? 0);
      const activeFeeds = Number(kpiRow?.activeFeeds ?? 0);

      const verdictRows = await db.all<{ verdict: string; cnt: number | string }>(
        'SELECT verdict, COUNT(*) AS cnt FROM iocs GROUP BY verdict'
      );
      const verdictMap: Record<string, number> = {
        MALICIOUS: 0,
        SUSPICIOUS: 0,
        BENIGN: 0,
        UNKNOWN: 0,
      };
      for (const v of verdictRows) verdictMap[v.verdict] = Number(v.cnt);

      const typeRows = await db.all<{ type: string; cnt: number | string }>(
        'SELECT type, COUNT(*) AS cnt FROM iocs GROUP BY type ORDER BY cnt DESC'
      );

      const trendRows = await db.all<{
        day: string;
        total: number | string;
        malicious: number | string;
        suspicious: number | string;
        benign: number | string;
      }>(
        `SELECT
           ${dayExpr} AS day,
           COUNT(*) AS total,
           SUM(CASE WHEN verdict = 'MALICIOUS' THEN 1 ELSE 0 END) AS malicious,
           SUM(CASE WHEN verdict = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious,
           SUM(CASE WHEN verdict = 'BENIGN' THEN 1 ELSE 0 END) AS benign
         FROM lookup_history
         WHERE created_at >= ?
         GROUP BY ${dayExpr}
         ORDER BY day ASC`,
        [sinceIso]
      );

      const topTags = (
        await db.all<{ name: string; count: number | string }>(
          `SELECT t.name, COUNT(it.ioc_id) AS count
           FROM tags t
           INNER JOIN ioc_tags it ON it.tag_id = t.id
           GROUP BY t.id, t.name
           ORDER BY count DESC, t.name ASC
           LIMIT 8`
        )
      ).map((r) => ({ name: r.name, count: Number(r.count) }));

      const topMalware = (
        await db.all<{ name: string; count: number | string }>(
          `SELECT e.name, COUNT(DISTINCT r.ioc_id) AS count
           FROM entities e
           INNER JOIN ioc_relations r ON r.entity_id = e.id
           WHERE e.type = 'MALWARE'
           GROUP BY e.id, e.name
           ORDER BY count DESC, e.name ASC
           LIMIT 6`
        )
      ).map((r) => ({ name: r.name, count: Number(r.count) }));

      const topSources = (
        await db.all<{ source: string; name: string; count: number | string }>(topSourcesSql)
      ).map((r) => ({ source: r.source, name: r.name, count: Number(r.count) }));

      const recentIocRows = await db.all<IocRow>(
        'SELECT * FROM iocs ORDER BY COALESCE(risk_score, -1) DESC, updated_at DESC, id DESC LIMIT 6'
      );
      const recentSummaries = await iocService.toSummaries(recentIocRows);

      const recentLookups = await db.all<any>(
        `SELECT h.id, h.ioc_id AS "iocId", h.query_value AS "queryValue", i.defanged_value AS "defangedValue",
                h.ioc_type AS "iocType", h.verdict, h.risk_score AS "riskScore", h.cache_hit AS "cacheHit",
                h.created_at AS "createdAt"
         FROM lookup_history h
         INNER JOIN iocs i ON i.id = h.ioc_id
         WHERE h.user_id = ?
         ORDER BY h.created_at DESC
         LIMIT 6`,
        [req.user!.id]
      );

      const sourceHealth = (
        await db.all<any>(
          `SELECT id, display_name AS "displayName", enabled, mode, timeout_ms AS "timeoutMs", cache_ttl_sec AS "cacheTtlSec"
           FROM source_configs ORDER BY id ASC`
        )
      ).map((s) => ({
        ...s,
        enabled: toBool(s.enabled),
        timeoutMs: Number(s.timeoutMs),
        cacheTtlSec: Number(s.cacheTtlSec),
      }));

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
        recentLookups: recentLookups.map((l) => ({
          ...l,
          id: Number(l.id),
          iocId: Number(l.iocId),
          riskScore: l.riskScore === null || l.riskScore === undefined ? null : Number(l.riskScore),
          cacheHit: toBool(l.cacheHit),
          createdAt: toIsoString(l.createdAt),
        })),
        sourceHealth,
      });
    } catch (err) {
      next(err);
    }
  });

  router.get('/history', requireAuth, async (req, res, next) => {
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
      const countRow = await db.get<{ cnt: number | string }>(
        `SELECT COUNT(*) AS cnt FROM lookup_history h INNER JOIN iocs i ON i.id = h.ioc_id WHERE ${whereSql}`,
        args
      );
      const total = Number(countRow?.cnt ?? 0);

      const rows = await db.all<any>(
        `SELECT h.id, h.ioc_id AS "iocId", h.query_value AS "queryValue", i.defanged_value AS "defangedValue",
                h.ioc_type AS "iocType", h.verdict, h.risk_score AS "riskScore", h.cache_hit AS "cacheHit",
                h.created_at AS "createdAt"
         FROM lookup_history h
         INNER JOIN iocs i ON i.id = h.ioc_id
         WHERE ${whereSql}
         ORDER BY h.created_at DESC, h.id DESC
         LIMIT ? OFFSET ?`,
        [...args, size, (page - 1) * size]
      );

      res.status(200).json(
        buildPageResponse(
          rows.map((r) => ({
            ...r,
            id: Number(r.id),
            iocId: Number(r.iocId),
            riskScore: r.riskScore === null || r.riskScore === undefined ? null : Number(r.riskScore),
            cacheHit: toBool(r.cacheHit),
            createdAt: toIsoString(r.createdAt),
          })),
          page,
          size,
          total
        )
      );
    } catch (err) {
      next(err);
    }
  });

  router.delete('/history/:id', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const row = await db.get<{ id: number; user_id: number }>(
        'SELECT id, user_id FROM lookup_history WHERE id = ?',
        [id]
      );
      if (!row) {
        throw new AppError(404, 'HISTORY_NOT_FOUND', 'Không tìm thấy bản ghi lịch sử.');
      }
      if (Number(row.user_id) !== req.user!.id) {
        throw new AppError(403, 'FORBIDDEN', 'Bạn không có quyền xóa lịch sử của người khác.');
      }
      await db.run('DELETE FROM lookup_history WHERE id = ?', [id]);
      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.delete('/history', requireAuth, async (req, res, next) => {
    try {
      const result = await db.run('DELETE FROM lookup_history WHERE user_id = ?', [req.user!.id]);
      res.status(200).json({ deleted: result.changes });
    } catch (err) {
      next(err);
    }
  });

  router.get('/reports/export', requireAuth, async (req, res, next) => {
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

      const rawRows = await db.all<any>(
        `SELECT i.* FROM iocs i WHERE ${where.join(' AND ')} ORDER BY COALESCE(i.risk_score, -1) DESC, i.updated_at DESC LIMIT 500`,
        args
      );
      const rows: IocRow[] = rawRows.map((r) => ({
        ...r,
        id: Number(r.id),
        risk_score: r.risk_score === null || r.risk_score === undefined ? null : Number(r.risk_score),
        has_any_verdict: toBool(r.has_any_verdict) ? 1 : 0,
        sources_responded: Number(r.sources_responded ?? 0),
        sources_total: Number(r.sources_total ?? 5),
        first_seen: toIsoString(r.first_seen),
        last_seen: toIsoString(r.last_seen),
        created_at: toIsoString(r.created_at),
        updated_at: toIsoString(r.updated_at),
      }));

      const iocIds = rows.map((r) => r.id);
      const tagsMap = await iocService.loadTagsByIocIds(iocIds);
      const mitreMap = await iocService.loadMitreByIocIds(iocIds);
      const relationsMap = await iocService.loadRelationsByIocIds(iocIds);

      const items: ReportExportItem[] = rows.map((row) => ({
        row,
        summary: {
          id: row.id,
          value: row.value,
          defangedValue: row.defanged_value,
          type: row.type,
          riskScore: row.risk_score,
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

      await logAuditAsync(db, {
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
