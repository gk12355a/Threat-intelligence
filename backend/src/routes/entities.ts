import { Router, RequestHandler } from 'express';
import { z } from 'zod';
import { AsyncDbClient, toIsoString } from '../adapters/db/types';
import { requireRole } from '../middleware/auth';
import { logAuditAsync } from '../security/audit';
import { sanitizePlainText } from '../security/sanitizer';
import { IocRow, IocService } from '../services/iocService';
import { AppError, buildPageResponse, parsePositiveInt } from '../utils/errors';

const entitySchema = z.object({
  type: z.enum(['MALWARE', 'CAMPAIGN', 'ACTOR']),
  name: z.string().trim().min(2, 'Tên thực thể tối thiểu 2 ký tự.').max(120),
  description: z.string().max(2000).optional().default(''),
  aliases: z.string().max(500).optional().default(''),
});

interface EntityRow {
  id: number;
  type: 'MALWARE' | 'CAMPAIGN' | 'ACTOR';
  name: string;
  description: string;
  aliases: string;
  created_at: string | Date;
  updated_at: string | Date;
  ioc_count?: number | string;
}

function toEntityDto(r: EntityRow) {
  return {
    id: Number(r.id),
    type: r.type,
    name: r.name,
    description: r.description,
    aliases: r.aliases,
    linkedIocCount: Number(r.ioc_count ?? 0),
    createdAt: toIsoString(r.created_at),
    updatedAt: toIsoString(r.updated_at),
  };
}

export function createEntitiesRouter(
  db: AsyncDbClient,
  iocService: IocService,
  requireAuth: RequestHandler
): Router {
  const router = Router();

  router.get('/entities', requireAuth, async (req, res, next) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 1000);
      const size = parsePositiveInt(req.query.size, 20, 1, 100);
      const where: string[] = ['1=1'];
      const args: unknown[] = [];

      const typeFilter = typeof req.query.type === 'string' ? req.query.type.toUpperCase() : '';
      if (['MALWARE', 'CAMPAIGN', 'ACTOR'].includes(typeFilter)) {
        where.push('e.type = ?');
        args.push(typeFilter);
      }
      const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
      if (q) {
        where.push('(LOWER(e.name) LIKE ? OR LOWER(e.description) LIKE ? OR LOWER(e.aliases) LIKE ?)');
        const p = `%${q}%`;
        args.push(p, p, p);
      }

      const whereSql = where.join(' AND ');
      const countRow = await db.get<{ cnt: number | string }>(
        `SELECT COUNT(*) AS cnt FROM entities e WHERE ${whereSql}`,
        args
      );
      const total = Number(countRow?.cnt ?? 0);
      const rows = await db.all<EntityRow>(
        `SELECT e.*, COALESCE(rc.ioc_count, 0) AS ioc_count
         FROM entities e
         LEFT JOIN (
           SELECT entity_id, COUNT(*) AS ioc_count
           FROM ioc_relations
           GROUP BY entity_id
         ) rc ON rc.entity_id = e.id
         WHERE ${whereSql}
         ORDER BY e.type ASC, e.name ASC
         LIMIT ? OFFSET ?`,
        [...args, size, (page - 1) * size]
      );
      res.status(200).json(buildPageResponse(rows.map(toEntityDto), page, size, total));
    } catch (err) {
      next(err);
    }
  });

  router.get('/entities/:id', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const row = await db.get<EntityRow>(
        `SELECT e.*, COALESCE(rc.ioc_count, 0) AS ioc_count
         FROM entities e
         LEFT JOIN (
           SELECT entity_id, COUNT(*) AS ioc_count
           FROM ioc_relations
           WHERE entity_id = ?
           GROUP BY entity_id
         ) rc ON rc.entity_id = e.id
         WHERE e.id = ?`,
        [id, id]
      );
      if (!row) {
        throw new AppError(404, 'ENTITY_NOT_FOUND', `Không tìm thấy thực thể #${id}.`);
      }
      const linkedRows = await db.all<IocRow>(
        `SELECT DISTINCT i.* FROM iocs i
         INNER JOIN ioc_relations r ON r.ioc_id = i.id
         WHERE r.entity_id = ?
         ORDER BY i.risk_score DESC, i.updated_at DESC`,
        [id]
      );
      res.status(200).json({
        ...toEntityDto(row),
        linkedIocs: await iocService.toSummaries(linkedRows),
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/entities', requireAuth, requireRole('ANALYST', 'ADMIN'), async (req, res, next) => {
    try {
      const body = entitySchema.parse(req.body);
      const name = sanitizePlainText(body.name, 120);
      const description = sanitizePlainText(body.description ?? '', 2000);
      const aliases = sanitizePlainText(body.aliases ?? '', 500);
      const now = new Date().toISOString();

      const dup = await db.get('SELECT id FROM entities WHERE type = ? AND LOWER(name) = LOWER(?)', [
        body.type,
        name,
      ]);
      if (dup) {
        throw new AppError(409, 'DUPLICATE_ENTITY', `Thực thể "${name}" (${body.type}) đã tồn tại.`);
      }

      const inserted = await db.run(
        `INSERT INTO entities (type, name, description, aliases, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
        [body.type, name, description, aliases, now, now]
      );
      const row = (await db.get<EntityRow>('SELECT * FROM entities WHERE id = ?', [
        inserted.lastInsertRowid,
      ]))!;

      await logAuditAsync(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'ENTITY_CREATE',
        targetType: 'ENTITY',
        targetId: Number(row.id),
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { type: row.type, name: row.name },
      });

      res.status(201).json(toEntityDto(row));
    } catch (err) {
      next(err);
    }
  });

  router.put('/entities/:id', requireAuth, requireRole('ANALYST', 'ADMIN'), async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const body = entitySchema.parse(req.body);
      const existing = await db.get<EntityRow>('SELECT * FROM entities WHERE id = ?', [id]);
      if (!existing) {
        throw new AppError(404, 'ENTITY_NOT_FOUND', `Không tìm thấy thực thể #${id}.`);
      }

      const name = sanitizePlainText(body.name, 120);
      const description = sanitizePlainText(body.description ?? '', 2000);
      const aliases = sanitizePlainText(body.aliases ?? '', 500);
      const now = new Date().toISOString();

      const dup = await db.get(
        'SELECT id FROM entities WHERE type = ? AND LOWER(name) = LOWER(?) AND id != ?',
        [body.type, name, id]
      );
      if (dup) {
        throw new AppError(409, 'DUPLICATE_ENTITY', `Thực thể "${name}" (${body.type}) đã tồn tại.`);
      }

      await db.run(
        'UPDATE entities SET type = ?, name = ?, description = ?, aliases = ?, updated_at = ? WHERE id = ?',
        [body.type, name, description, aliases, now, id]
      );
      const row = (await db.get<EntityRow>(
        `SELECT e.*, COALESCE(rc.ioc_count, 0) AS ioc_count
         FROM entities e
         LEFT JOIN (
           SELECT entity_id, COUNT(*) AS ioc_count
           FROM ioc_relations
           WHERE entity_id = ?
           GROUP BY entity_id
         ) rc ON rc.entity_id = e.id
         WHERE e.id = ?`,
        [id, id]
      ))!;
      res.status(200).json(toEntityDto(row));
    } catch (err) {
      next(err);
    }
  });

  router.delete('/entities/:id', requireAuth, requireRole('ANALYST', 'ADMIN'), async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const existing = await db.get<EntityRow>('SELECT * FROM entities WHERE id = ?', [id]);
      if (!existing) {
        throw new AppError(404, 'ENTITY_NOT_FOUND', `Không tìm thấy thực thể #${id}.`);
      }
      await db.transaction(async (tx) => {
        await tx.run('DELETE FROM ioc_relations WHERE entity_id = ?', [id]);
        await tx.run('DELETE FROM entities WHERE id = ?', [id]);
      });

      await logAuditAsync(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'ENTITY_DELETE',
        targetType: 'ENTITY',
        targetId: id,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { type: existing.type, name: existing.name },
      });

      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.get('/mitre', requireAuth, async (req, res, next) => {
    try {
      const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
      const rows = q
        ? await db.all(
            `SELECT id, name, tactic, description FROM mitre_techniques
             WHERE LOWER(id) LIKE ? OR LOWER(name) LIKE ? OR LOWER(tactic) LIKE ?
             ORDER BY id ASC`,
            [`%${q}%`, `%${q}%`, `%${q}%`]
          )
        : await db.all('SELECT id, name, tactic, description FROM mitre_techniques ORDER BY id ASC');
      res.status(200).json({ items: rows });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
