import { Router, RequestHandler } from 'express';
import { z } from 'zod';
import { DbClient } from '../db/types';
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
  is_read: number;
  created_at: string;
}

function toNotificationDto(r: NotificationRow) {
  return {
    id: r.id,
    userId: r.user_id,
    isBroadcast: r.user_id === null,
    title: r.title,
    message: r.message,
    severity: r.severity,
    iocId: r.ioc_id,
    isRead: r.is_read === 1,
    createdAt: r.created_at,
  };
}

export function createWatchlistRouter(
  db: DbClient,
  watchlistService: WatchlistService,
  requireAuth: RequestHandler
): Router {
  const router = Router();

  router.get('/watchlist', requireAuth, (req, res, next) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 1000);
      const size = parsePositiveInt(req.query.size, 20, 1, 100);
      res.status(200).json(watchlistService.list(req.user!.id, page, size));
    } catch (err) {
      next(err);
    }
  });

  router.post('/watchlist', requireAuth, (req, res, next) => {
    try {
      const body = addWatchSchema.parse(req.body);
      const item = watchlistService.add(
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

  router.put('/watchlist/:iocId', requireAuth, (req, res, next) => {
    try {
      const iocId = parsePositiveInt(req.params.iocId, 0, 1, 1_000_000_000);
      const body = updateWatchSchema.parse(req.body);
      const item = watchlistService.update(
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

  router.delete('/watchlist/:iocId', requireAuth, (req, res, next) => {
    try {
      const iocId = parsePositiveInt(req.params.iocId, 0, 1, 1_000_000_000);
      watchlistService.remove(req.user!.id, iocId);
      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.post('/watchlist/check-now', requireAuth, (req, res, next) => {
    try {
      const result = watchlistService.checkNow(req.user!.role === 'ADMIN' ? undefined : req.user!.id);
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // Notifications
  router.get('/notifications', requireAuth, (req, res, next) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 1000);
      const size = parsePositiveInt(req.query.size, 20, 1, 100);
      const unreadOnly = String(req.query.unreadOnly ?? 'false').toLowerCase() === 'true';

      const baseWhere = '(user_id = ? OR user_id IS NULL)';
      const whereSql = unreadOnly ? `${baseWhere} AND is_read = 0` : baseWhere;

      const total =
        db.get<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM notifications WHERE ${whereSql}`, [
          req.user!.id,
        ])?.cnt ?? 0;

      const unreadCount =
        db.get<{ cnt: number }>(
          `SELECT COUNT(*) AS cnt FROM notifications WHERE ${baseWhere} AND is_read = 0`,
          [req.user!.id]
        )?.cnt ?? 0;

      const rows = db.all<NotificationRow>(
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

  // Must come before /:id/read
  router.put('/notifications/read-all', requireAuth, (req, res) => {
    const result = db.run('UPDATE notifications SET is_read = 1 WHERE user_id = ? AND is_read = 0', [
      req.user!.id,
    ]);
    res.status(200).json({ updated: result.changes });
  });

  router.put('/notifications/:id/read', requireAuth, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const notif = db.get<NotificationRow>('SELECT * FROM notifications WHERE id = ?', [id]);
      if (!notif) {
        throw new AppError(404, 'NOTIFICATION_NOT_FOUND', 'Không tìm thấy thông báo.');
      }
      // TC-WCH-02: non-admin cannot mutate another user's or broadcast (user_id IS NULL) notifications
      if (notif.user_id !== req.user!.id && req.user!.role !== 'ADMIN') {
        throw new AppError(
          403,
          'FORBIDDEN',
          'Bạn không có quyền đánh dấu đã đọc thông báo của người khác hoặc thông báo hệ thống.'
        );
      }
      db.run('UPDATE notifications SET is_read = 1 WHERE id = ?', [id]);
      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.delete('/notifications/:id', requireAuth, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const notif = db.get<NotificationRow>('SELECT * FROM notifications WHERE id = ?', [id]);
      if (!notif) {
        throw new AppError(404, 'NOTIFICATION_NOT_FOUND', 'Không tìm thấy thông báo.');
      }
      // TC-WCH-02: non-admin cannot delete another user's or broadcast (user_id IS NULL) notifications
      if (notif.user_id !== req.user!.id && req.user!.role !== 'ADMIN') {
        throw new AppError(
          403,
          'FORBIDDEN',
          'Bạn không có quyền xóa thông báo của người khác hoặc thông báo hệ thống.'
        );
      }
      db.run('DELETE FROM notifications WHERE id = ?', [id]);
      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
