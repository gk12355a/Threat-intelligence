import { Request, Router, RequestHandler } from 'express';
import { z } from 'zod';
import { MessageBroker } from '../adapters/broker';
import { AsyncQueryExecutor } from '../adapters/db/types';
import { requireRole } from '../middleware/auth';
import { logAuditAsync } from '../security/audit';
import { AdminActor, AdminService } from '../services/adminService';
import { FeedService } from '../services/feedService';
import { parsePositiveInt } from '../utils/errors';

const createUserSchema = z.object({
  username: z.string().trim().min(3).max(50).regex(/^[a-zA-Z0-9._-]+$/),
  email: z.string().trim().email().max(160),
  password: z.string().min(8).max(128),
  displayName: z.string().trim().min(1).max(120),
  role: z.enum(['USER', 'ANALYST', 'ADMIN']),
});
const statusSchema = z.object({ isActive: z.boolean(), reason: z.string().max(500).optional() });
const roleSchema = z.object({ role: z.enum(['USER', 'ANALYST', 'ADMIN']) });
const resetPassSchema = z.object({ newPassword: z.string().min(8).max(128).optional() });
const updateSourceSchema = z.object({
  enabled: z.boolean(),
  mode: z.enum(['LIVE', 'MOCK']),
  timeoutMs: z.number().int().min(500).max(30000),
  cacheTtlSec: z.number().int().min(0).max(86400),
});
const updateFeedSchema = z.object({ enabled: z.boolean(), cronExpression: z.string().trim().min(1).max(64) });
const alertConfigSchema = z.object({
  webhookEnabled: z.boolean(),
  webhookUrl: z.string().max(1000).optional().default(''),
  webhookSecret: z.string().max(500).optional(),
  telegramEnabled: z.boolean(),
  telegramBotToken: z.string().max(500).optional(),
  telegramChatId: z.string().max(120).optional().default(''),
});

const toActor = (req: Request): AdminActor => ({
  id: req.user!.id,
  username: req.user!.username,
  ipAddress: req.ip,
  correlationId: req.correlationId,
});
const qs = (val: unknown): string | undefined => (typeof val === 'string' ? val : undefined);
const parseId = (raw: string) => parsePositiveInt(raw, 0, 1, 1_000_000_000);
const parsePage = (req: Request, maxPage = 1000) => ({
  page: parsePositiveInt(req.query.page, 1, 1, maxPage),
  size: parsePositiveInt(req.query.size, 20, 1, 100),
});

export function createAdminRouter(
  adminService: AdminService,
  db: AsyncQueryExecutor,
  broker: MessageBroker,
  feedService: FeedService,
  requireAuth: RequestHandler
): Router {
  const router = Router();
  const guard = [requireAuth, requireRole('ADMIN')];
  const audit = (
    req: Request,
    action: string,
    targetType: string,
    targetId: string | number,
    details?: Record<string, unknown>
  ) =>
    logAuditAsync(db, {
      actorId: req.user!.id,
      actorUsername: req.user!.username,
      action,
      targetType,
      targetId,
      status: 'SUCCESS',
      ipAddress: req.ip,
      correlationId: req.correlationId,
      details,
    });

  router.get('/admin/users', ...guard, async (req, res, next) => {
    try {
      res.status(200).json(
        await adminService.listUsers({
          ...parsePage(req),
          role: qs(req.query.role),
          status: qs(req.query.status),
          q: qs(req.query.q),
        })
      );
    } catch (err) {
      next(err);
    }
  });

  router.post('/admin/users', ...guard, async (req, res, next) => {
    try {
      res.status(201).json(await adminService.createUser(createUserSchema.parse(req.body), toActor(req)));
    } catch (err) {
      next(err);
    }
  });

  router.put('/admin/users/:id/status', ...guard, async (req, res, next) => {
    try {
      const body = statusSchema.parse(req.body);
      res.status(200).json(
        await adminService.updateUserStatus(parseId(req.params.id), body.isActive, body.reason, toActor(req))
      );
    } catch (err) {
      next(err);
    }
  });

  router.put('/admin/users/:id/role', ...guard, async (req, res, next) => {
    try {
      const body = roleSchema.parse(req.body);
      res.status(200).json(
        await adminService.updateUserRole(parseId(req.params.id), body.role, toActor(req))
      );
    } catch (err) {
      next(err);
    }
  });

  router.post('/admin/users/:id/reset-password', ...guard, async (req, res, next) => {
    try {
      const body = resetPassSchema.parse(req.body ?? {});
      res.status(200).json(
        await adminService.resetUserPassword(parseId(req.params.id), body.newPassword, toActor(req))
      );
    } catch (err) {
      next(err);
    }
  });

  router.delete('/admin/users/:id', ...guard, async (req, res, next) => {
    try {
      await adminService.deleteUser(parseId(req.params.id), toActor(req));
      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.get('/admin/sources', ...guard, async (_req, res, next) => {
    try {
      res.status(200).json({ items: await adminService.listSources() });
    } catch (err) {
      next(err);
    }
  });

  router.put('/admin/sources/:id', ...guard, async (req, res, next) => {
    try {
      res.status(200).json(
        await adminService.updateSource(req.params.id, updateSourceSchema.parse(req.body), toActor(req))
      );
    } catch (err) {
      next(err);
    }
  });

  router.get('/admin/feeds', ...guard, async (_req, res, next) => {
    try {
      res.status(200).json({ items: await feedService.listFeeds() });
    } catch (err) {
      next(err);
    }
  });

  router.put('/admin/feeds/:id', ...guard, async (req, res, next) => {
    try {
      const body = updateFeedSchema.parse(req.body);
      const updated = await feedService.updateFeed(req.params.id, body.enabled, body.cronExpression);
      await audit(req, 'ADMIN_FEED_UPDATE', 'FEED', updated.id, {
        enabled: updated.enabled,
        cronExpression: updated.cronExpression,
      });
      res.status(200).json(updated);
    } catch (err) {
      next(err);
    }
  });

  router.post('/admin/feeds/:id/trigger', ...guard, async (req, res, next) => {
    try {
      const result = await feedService.triggerFeed(req.params.id);
      await audit(req, 'FEED_TRIGGER', 'FEED', req.params.id, { runId: result.runId });
      res.status(202).json(result);
    } catch (err) {
      next(err);
    }
  });

  router.get('/admin/feeds/:id/runs', ...guard, async (req, res, next) => {
    try {
      const { page, size } = parsePage(req);
      res.status(200).json(await feedService.listRuns(req.params.id, page, size));
    } catch (err) {
      next(err);
    }
  });

  router.get('/admin/queues/status', ...guard, (_req, res) => {
    res.status(200).json(broker.getStatus());
  });

  router.post('/admin/queues/dlq/requeue', ...guard, async (req, res, next) => {
    try {
      const messageId =
        typeof req.body?.messageId === 'string' && req.body.messageId.trim()
          ? req.body.messageId.trim()
          : undefined;
      const requeuedCount = broker.requeue(messageId);
      await audit(req, 'DLQ_REQUEUE', 'QUEUE', messageId ?? 'all', { requeuedCount });
      res.status(200).json({ requeuedCount });
    } catch (err) {
      next(err);
    }
  });

  router.post('/admin/queues/dlq/simulate', ...guard, async (req, res, next) => {
    try {
      const dlqMsg = broker.simulatePoisonMessage('feed-ingestion');
      await audit(req, 'DLQ_SIMULATE', 'QUEUE', dlqMsg.id);
      res.status(201).json({ simulated: true, messageId: dlqMsg.id });
    } catch (err) {
      next(err);
    }
  });

  router.get('/admin/audit-logs', ...guard, async (req, res, next) => {
    try {
      res.status(200).json(
        await adminService.listAuditLogs({
          ...parsePage(req, 10000),
          action: qs(req.query.action),
          status: qs(req.query.status),
          actor: qs(req.query.actor),
          q: qs(req.query.q),
          from: qs(req.query.from),
          to: qs(req.query.to),
        })
      );
    } catch (err) {
      next(err);
    }
  });

  router.get('/admin/alerts/config', ...guard, async (_req, res, next) => {
    try {
      res.status(200).json(await adminService.getAlertConfig());
    } catch (err) {
      next(err);
    }
  });

  router.put('/admin/alerts/config', ...guard, async (req, res, next) => {
    try {
      res.status(200).json(
        await adminService.updateAlertConfig(alertConfigSchema.parse(req.body), toActor(req))
      );
    } catch (err) {
      next(err);
    }
  });

  router.post('/admin/alerts/test', ...guard, async (req, res, next) => {
    try {
      res.status(200).json(
        await adminService.testAlertChannel(z.enum(['webhook', 'telegram']).parse(req.body?.channel))
      );
    } catch (err) {
      next(err);
    }
  });

  return router;
}
