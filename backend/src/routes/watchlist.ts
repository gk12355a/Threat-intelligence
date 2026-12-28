import { Router, RequestHandler } from 'express';
import { z } from 'zod';
import { AsyncDbClient, toBool, toIsoString } from '../adapters/db/types';
import { WatchlistService } from '../services/watchlistService';
import { AppError, buildPageResponse, parsePositiveInt } from '../utils/errors';

const addWatchSchema = z.object({
  iocId: z.number().int().positive(),
  scoreDeltaThreshold: z.number().int().min(1).max(100).optional().default(20),
  notifyOnVerdictChange: z.boolean().optional().default(true),
});

const updateWatchSchema = z.object({
  scoreDeltaThreshold: z.number().int().min(1).max(100),
  notifyOnVerdictChange: z.boolean(),
});

interface NotificationRow {
  id: number;
  user_id: number | null;
  title: string;
  message: string;
  severity: string;
  ioc_id: number | null;
  is_read: number | boolean;
  created_at: string | Date;
}

function toNotificationDto(r: NotificationRow) {
  return {
    id: Number(r.id),
    userId: r.user_id === null || r.user_id === undefined ? null : Number(r.user_id),
    isBroadcast: r.user_id === null || r.user_id === undefined,
    title: r.title,
    message: r.message,
    severity: r.severity,
    iocId: r.ioc_id === null || r.ioc_id === undefined ? null : Number(r.ioc_id),
    isRead: toBool(r.is_read),
    createdAt: toIsoString(r.created_at),
  };
}

export function createWatchlistRouter(
  db: AsyncDbClient,
  watchlistService: WatchlistService,
  requireAuth: RequestHandler
): Router {
  const router = Router();

  router.get('/watchlist', requireAuth, async (req, res, next) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 1000);
      const size = parsePositiveInt(req.query.size, 20, 1, 100);
      res.status(200).json(await watchlistService.list(req.user!.id, page, size));
    } catch (err) {
      next(err);
    }
  });

  router.post('/watchlist', requireAuth, async (req, res, next) => {
    try {
      const body = addWatchSchema.parse(req.body);
      const item = await watchlistService.add(
        req.user!.id,
        body.iocId,
        body.scoreDeltaThreshold,
        body.notifyOnVerdictChange
      );
      res.status(201).json(item);
    } catch (err) {
      next(err);
    }
  });

  router.put('/watchlist/:iocId', requireAuth, async (req, res, next) => {
    try {
      const iocId = parsePositiveInt(req.params.iocId, 0, 1, 1_000_000_000);
      const body = updateWatchSchema.parse(req.body);
      const item = await watchlistService.update(
        req.user!.id,
        iocId,
        body.scoreDeltaThreshold,
        body.notifyOnVerdictChange
      );
      res.status(200).json(item);
    } catch (err) {
      next(err);
    }
  });

  router.delete('/watchlist/:iocId', requireAuth, async (req, res, next) => {
    try {
      const iocId = parsePositiveInt(req.params.iocId, 0, 1, 1_000_000_000);
      await watchlistService.remove(req.user!.id, iocId);
      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.post('/watchlist/check-now', requireAuth, async (req, res, next) => {
    try {
      const result = await watchlistService.checkNow(
        req.user!.role === 'ADMIN' ? undefined : req.user!.id
      );
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  router.get('/notifications', requireAuth, async (req, res, next) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 1000);
      const size = parsePositiveInt(req.query.size, 20, 1, 100);
      const unreadOnly = String(req.query.unreadOnly ?? 'false').toLowerCase() === 'true';

      const baseWhere = '(user_id = ? OR user_id IS NULL)';
      const whereSql = unreadOnly ? `${baseWhere} AND is_read = FALSE` : baseWhere;

      const totalRow = await db.get<{ cnt: number | string }>(
        `SELECT COUNT(*) AS cnt FROM notifications WHERE ${whereSql}`,
        [req.user!.id]
      );
      const unreadRow = await db.get<{ cnt: number | string }>(
        `SELECT COUNT(*) AS cnt FROM notifications WHERE ${baseWhere} AND is_read = FALSE`,
        [req.user!.id]
      );
      const total = Number(totalRow?.cnt ?? 0);
      const unreadCount = Number(unreadRow?.cnt ?? 0);

      const rows = await db.all<NotificationRow>(
        `SELECT * FROM notifications WHERE ${whereSql} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
        [req.user!.id, size, (page - 1) * size]
      );

      res.status(200).json({
        ...buildPageResponse(rows.map(toNotificationDto), page, size, total),
        unreadCount,
      });
    } catch (err) {
      next(err);
    }
  });

  router.put('/notifications/read-all', requireAuth, async (req, res, next) => {
    try {
      const result = await db.run(
        'UPDATE notifications SET is_read = TRUE WHERE user_id = ? AND is_read = FALSE',
        [req.user!.id]
      );
      res.status(200).json({ updated: result.changes });
    } catch (err) {
      next(err);
    }
  });

  router.put('/notifications/:id/read', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const notif = await db.get<NotificationRow>('SELECT * FROM notifications WHERE id = ?', [id]);
      if (!notif) {
        throw new AppError(404, 'NOTIFICATION_NOT_FOUND', 'Không tìm thấy thông báo.');
      }
      if (
        (notif.user_id === null || Number(notif.user_id) !== req.user!.id) &&
        req.user!.role !== 'ADMIN'
      ) {
        throw new AppError(
          403,
          'FORBIDDEN',
          'Bạn không có quyền đánh dấu đã đọc thông báo của người khác hoặc thông báo hệ thống.'
        );
      }
      await db.run('UPDATE notifications SET is_read = TRUE WHERE id = ?', [id]);
      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.delete('/notifications/:id', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const notif = await db.get<NotificationRow>('SELECT * FROM notifications WHERE id = ?', [id]);
      if (!notif) {
        throw new AppError(404, 'NOTIFICATION_NOT_FOUND', 'Không tìm thấy thông báo.');
      }
      if (
        (notif.user_id === null || Number(notif.user_id) !== req.user!.id) &&
        req.user!.role !== 'ADMIN'
      ) {
        throw new AppError(
          403,
          'FORBIDDEN',
          'Bạn không có quyền xóa thông báo của người khác hoặc thông báo hệ thống.'
        );
      }
      await db.run('DELETE FROM notifications WHERE id = ?', [id]);
      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
