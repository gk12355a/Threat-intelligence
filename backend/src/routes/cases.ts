import { Router, RequestHandler } from 'express';
import { z } from 'zod';
import { DbClient } from '../db/types';
import { requireRole } from '../middleware/auth';
import { logAudit } from '../security/audit';
import { sanitizePlainText } from '../security/sanitizer';
import { IocRow, IocService } from '../services/iocService';
import {
  defaultRuleGeneratorRegistry,
  RuleGeneratorRegistry,
} from '../services/ruleGenerator';
import { AppError, buildPageResponse, parsePositiveInt } from '../utils/errors';

const createCaseSchema = z.object({
  title: z.string().trim().min(3, 'Tiêu đề case tối thiểu 3 ký tự.').max(200),
  description: z.string().max(4000).optional().default(''),
  priority: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).optional().default('MEDIUM'),
});

const updateCaseSchema = z.object({
  title: z.string().trim().min(3).max(200).optional(),
  description: z.string().max(4000).optional(),
  priority: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).optional(),
  status: z.enum(['OPEN', 'INVESTIGATING', 'CLOSED']).optional(),
});

const noteSchema = z.object({
  content: z.string().trim().min(1, 'Nội dung ghi chú không được trống.').max(4000),
});

const addIocSchema = z.object({
  iocId: z.number().int().positive(),
});

interface CaseRow {
  id: number;
  owner_id: number;
  owner_username?: string;
  owner_display_name?: string;
  title: string;
  description: string;
  priority: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  status: 'OPEN' | 'INVESTIGATING' | 'CLOSED';
  is_deleted: number;
  closed_at: string | null;
  created_at: string;
  updated_at: string;
  ioc_count?: number;
  note_count?: number;
}

interface CaseNoteRow {
  id: number;
  case_id: number;
  author_id: number;
  author_username: string;
  author_display_name: string;
  content: string;
  created_at: string;
  updated_at: string;
}

function toCaseDto(r: CaseRow) {
  return {
    id: r.id,
    ownerId: r.owner_id,
    ownerUsername: r.owner_username ?? '',
    ownerDisplayName: r.owner_display_name ?? '',
    title: r.title,
    description: r.description,
    priority: r.priority,
    status: r.status,
    closedAt: r.closed_at,
    iocCount: r.ioc_count ?? 0,
    noteCount: r.note_count ?? 0,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

function toNoteDto(n: CaseNoteRow) {
  return {
    id: n.id,
    caseId: n.case_id,
    authorId: n.author_id,
    authorUsername: n.author_username,
    authorDisplayName: n.author_display_name,
    content: n.content,
    createdAt: n.created_at,
    updatedAt: n.updated_at,
  };
}

export function createCasesRouter(
  db: DbClient,
  iocService: IocService,
  requireAuth: RequestHandler,
  ruleRegistry: RuleGeneratorRegistry = defaultRuleGeneratorRegistry
): Router {
  const router = Router();
  const guard = [requireAuth, requireRole('ANALYST', 'ADMIN')];

  const getCaseOrThrow = (caseId: number): CaseRow => {
    const row = db.get<CaseRow>(
      `SELECT c.*, u.username AS owner_username, u.display_name AS owner_display_name,
              COALESCE(ci.ioc_count, 0) AS ioc_count,
              COALESCE(cn.note_count, 0) AS note_count
       FROM cases c
       INNER JOIN users u ON u.id = c.owner_id
       LEFT JOIN (
         SELECT case_id, COUNT(*) AS ioc_count
         FROM case_iocs
         WHERE case_id = ?
         GROUP BY case_id
       ) ci ON ci.case_id = c.id
       LEFT JOIN (
         SELECT case_id, COUNT(*) AS note_count
         FROM case_notes
         WHERE case_id = ?
         GROUP BY case_id
       ) cn ON cn.case_id = c.id
       WHERE c.id = ? AND c.is_deleted = 0`,
      [caseId, caseId, caseId]
    );
    if (!row) {
      throw new AppError(404, 'CASE_NOT_FOUND', `Không tìm thấy case #${caseId}.`);
    }
    return row;
  };

  const assertCaseOwnerOrAdmin = (caseRow: CaseRow, userId: number, role: string) => {
    if (caseRow.owner_id !== userId && role !== 'ADMIN') {
      throw new AppError(
        403,
        'FORBIDDEN',
        'Chỉ chủ sở hữu case hoặc ADMIN mới được chỉnh sửa/xóa case này.'
      );
    }
  };

  router.get('/cases', ...guard, (req, res, next) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 10000);
      const size = parsePositiveInt(req.query.size, 20, 1, 100);
      const where: string[] = ['c.is_deleted = 0'];
      const args: unknown[] = [];

      const status = typeof req.query.status === 'string' ? req.query.status.toUpperCase() : '';
      if (['OPEN', 'INVESTIGATING', 'CLOSED'].includes(status)) {
        where.push('c.status = ?');
        args.push(status);
      }
      const priority = typeof req.query.priority === 'string' ? req.query.priority.toUpperCase() : '';
      if (['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(priority)) {
        where.push('c.priority = ?');
        args.push(priority);
      }
      const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
      if (q) {
        where.push('(LOWER(c.title) LIKE ? OR LOWER(c.description) LIKE ?)');
        args.push(`%${q}%`, `%${q}%`);
      }

      const whereSql = where.join(' AND ');
      const total = db.get<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM cases c WHERE ${whereSql}`, args)?.cnt ?? 0;
      const rows = db.all<CaseRow>(
        `SELECT c.*, u.username AS owner_username, u.display_name AS owner_display_name,
                COALESCE(ci.ioc_count, 0) AS ioc_count,
                COALESCE(cn.note_count, 0) AS note_count
         FROM cases c
         INNER JOIN users u ON u.id = c.owner_id
         LEFT JOIN (
           SELECT case_id, COUNT(*) AS ioc_count
           FROM case_iocs
           GROUP BY case_id
         ) ci ON ci.case_id = c.id
         LEFT JOIN (
           SELECT case_id, COUNT(*) AS note_count
           FROM case_notes
           GROUP BY case_id
         ) cn ON cn.case_id = c.id
         WHERE ${whereSql}
         ORDER BY c.updated_at DESC, c.id DESC
         LIMIT ? OFFSET ?`,
        [...args, size, (page - 1) * size]
      );
      res.status(200).json(buildPageResponse(rows.map(toCaseDto), page, size, total));
    } catch (err) {
      next(err);
    }
  });

  router.post('/cases', ...guard, (req, res, next) => {
    try {
      const body = createCaseSchema.parse(req.body);
      const now = new Date().toISOString();
      const inserted = db.run(
        `INSERT INTO cases (owner_id, title, description, priority, status, is_deleted, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'OPEN', 0, ?, ?)`,
        [
          req.user!.id,
          sanitizePlainText(body.title, 200),
          sanitizePlainText(body.description ?? '', 4000),
          body.priority,
          now,
          now,
        ]
      );
      const created = getCaseOrThrow(inserted.lastInsertRowid);
      logAudit(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'CASE_CREATE',
        targetType: 'CASE',
        targetId: created.id,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
      });
      res.status(201).json(toCaseDto(created));
    } catch (err) {
      next(err);
    }
  });

  router.get('/cases/:id', ...guard, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const row = getCaseOrThrow(id);
      const iocRows = db.all<IocRow>(
        `SELECT i.* FROM iocs i
         INNER JOIN case_iocs ci ON ci.ioc_id = i.id
         WHERE ci.case_id = ?
         ORDER BY ci.added_at DESC`,
        [id]
      );
      const noteRows = db.all<CaseNoteRow>(
        `SELECT n.*, u.username AS author_username, u.display_name AS author_display_name
         FROM case_notes n
         INNER JOIN users u ON u.id = n.author_id
         WHERE n.case_id = ?
         ORDER BY n.created_at ASC, n.id ASC`,
        [id]
      );
      res.status(200).json({
        ...toCaseDto(row),
        iocs: iocService.toSummaries(iocRows),
        notes: noteRows.map(toNoteDto),
      });
    } catch (err) {
      next(err);
    }
  });

  router.put('/cases/:id', ...guard, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const existing = getCaseOrThrow(id);
      assertCaseOwnerOrAdmin(existing, req.user!.id, req.user!.role);

      const body = updateCaseSchema.parse(req.body);
      const title = body.title !== undefined ? sanitizePlainText(body.title, 200) : existing.title;
      const description =
        body.description !== undefined ? sanitizePlainText(body.description, 4000) : existing.description;
      const priority = body.priority ?? existing.priority;
      const status = body.status ?? existing.status;
      const now = new Date().toISOString();
      const closedAt = status === 'CLOSED' ? existing.closed_at ?? now : null;

      db.run(
        `UPDATE cases SET title = ?, description = ?, priority = ?, status = ?, closed_at = ?, updated_at = ?
         WHERE id = ?`,
        [title, description, priority, status, closedAt, now, id]
      );
      const updated = getCaseOrThrow(id);
      logAudit(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'CASE_UPDATE',
        targetType: 'CASE',
        targetId: id,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { status, priority },
      });
      res.status(200).json(toCaseDto(updated));
    } catch (err) {
      next(err);
    }
  });

  router.delete('/cases/:id', ...guard, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const existing = getCaseOrThrow(id);
      assertCaseOwnerOrAdmin(existing, req.user!.id, req.user!.role);

      const now = new Date().toISOString();
      db.run('UPDATE cases SET is_deleted = 1, deleted_at = ?, updated_at = ? WHERE id = ?', [
        now,
        now,
        id,
      ]);
      logAudit(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'CASE_DELETE',
        targetType: 'CASE',
        targetId: id,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
      });
      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.post('/cases/:id/iocs', ...guard, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const existing = getCaseOrThrow(id);
      assertCaseOwnerOrAdmin(existing, req.user!.id, req.user!.role);
      const body = addIocSchema.parse(req.body);
      iocService.ensureExists(body.iocId);
      const now = new Date().toISOString();
      db.run('INSERT OR IGNORE INTO case_iocs (case_id, ioc_id, added_at) VALUES (?, ?, ?)', [
        id,
        body.iocId,
        now,
      ]);
      db.run('UPDATE cases SET updated_at = ? WHERE id = ?', [now, id]);
      res.status(201).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.delete('/cases/:id/iocs/:iocId', ...guard, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const iocId = parsePositiveInt(req.params.iocId, 0, 1, 1_000_000_000);
      const existing = getCaseOrThrow(id);
      assertCaseOwnerOrAdmin(existing, req.user!.id, req.user!.role);
      db.run('DELETE FROM case_iocs WHERE case_id = ? AND ioc_id = ?', [id, iocId]);
      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.post('/cases/:id/notes', ...guard, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      getCaseOrThrow(id);
      const body = noteSchema.parse(req.body);
      const content = sanitizePlainText(body.content, 4000);
      if (!content) {
        throw new AppError(400, 'INVALID_NOTE', 'Nội dung ghi chú không hợp lệ.');
      }
      const now = new Date().toISOString();
      const inserted = db.run(
        'INSERT INTO case_notes (case_id, author_id, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?)',
        [id, req.user!.id, content, now, now]
      );
      db.run('UPDATE cases SET updated_at = ? WHERE id = ?', [now, id]);
      const note = db.get<CaseNoteRow>(
        `SELECT n.*, u.username AS author_username, u.display_name AS author_display_name
         FROM case_notes n INNER JOIN users u ON u.id = n.author_id
         WHERE n.id = ?`,
        [inserted.lastInsertRowid]
      )!;
      res.status(201).json(toNoteDto(note));
    } catch (err) {
      next(err);
    }
  });

  router.put('/cases/:id/notes/:noteId', ...guard, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const noteId = parsePositiveInt(req.params.noteId, 0, 1, 1_000_000_000);
      const caseRow = getCaseOrThrow(id);
      const existing = db.get<{ id: number; author_id: number }>(
        'SELECT id, author_id FROM case_notes WHERE id = ? AND case_id = ?',
        [noteId, id]
      );
      if (!existing) {
        throw new AppError(404, 'NOTE_NOT_FOUND', 'Không tìm thấy ghi chú.');
      }
      if (existing.author_id !== req.user!.id && caseRow.owner_id !== req.user!.id && req.user!.role !== 'ADMIN') {
        throw new AppError(403, 'FORBIDDEN', 'Bạn không có quyền sửa ghi chú này.');
      }
      const body = noteSchema.parse(req.body);
      const content = sanitizePlainText(body.content, 4000);
      const now = new Date().toISOString();
      db.run('UPDATE case_notes SET content = ?, updated_at = ? WHERE id = ?', [content, now, noteId]);
      const note = db.get<CaseNoteRow>(
        `SELECT n.*, u.username AS author_username, u.display_name AS author_display_name
         FROM case_notes n INNER JOIN users u ON u.id = n.author_id
         WHERE n.id = ?`,
        [noteId]
      )!;
      res.status(200).json(toNoteDto(note));
    } catch (err) {
      next(err);
    }
  });

  router.delete('/cases/:id/notes/:noteId', ...guard, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const noteId = parsePositiveInt(req.params.noteId, 0, 1, 1_000_000_000);
      const caseRow = getCaseOrThrow(id);
      const existing = db.get<{ id: number; author_id: number }>(
        'SELECT id, author_id FROM case_notes WHERE id = ? AND case_id = ?',
        [noteId, id]
      );
      if (!existing) {
        throw new AppError(404, 'NOTE_NOT_FOUND', 'Không tìm thấy ghi chú.');
      }
      if (existing.author_id !== req.user!.id && caseRow.owner_id !== req.user!.id && req.user!.role !== 'ADMIN') {
        throw new AppError(403, 'FORBIDDEN', 'Bạn không có quyền xóa ghi chú này.');
      }
      db.run('DELETE FROM case_notes WHERE id = ?', [noteId]);
      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.get('/cases/:id/rules', ...guard, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const caseRow = getCaseOrThrow(id);
      const fmt = String(req.query.type ?? 'sigma').toLowerCase();
      ruleRegistry.get(fmt);
      const iocRows = db.all<IocRow>(
        `SELECT i.* FROM iocs i
         INNER JOIN case_iocs ci ON ci.ioc_id = i.id
         WHERE ci.case_id = ?`,
        [id]
      );
      const mitreRows = db.all<{ technique_id: string }>(
        `SELECT DISTINCT im.technique_id
         FROM ioc_mitre im
         INNER JOIN case_iocs ci ON ci.ioc_id = im.ioc_id
         WHERE ci.case_id = ?`,
        [id]
      );
      const generated = ruleRegistry.generate(
        fmt,
        caseRow.title,
        iocRows.map((r) => ({
          value: r.value,
          defangedValue: r.defanged_value,
          type: r.type,
          verdict: r.verdict,
          riskScore: r.risk_score,
        })),
        mitreRows.map((m) => m.technique_id)
      );
      res.status(200).json(generated);
    } catch (err) {
      next(err);
    }
  });

  return router;
}
