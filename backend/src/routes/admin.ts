import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import { Router, RequestHandler } from 'express';
import { z } from 'zod';
import { MessageBroker } from '../adapters/broker';
import { AppConfig } from '../config/env';
import { DbClient } from '../db/types';
import { DbUserRow, requireRole, toPublicUser } from '../middleware/auth';
import { logAudit } from '../security/audit';
import { assertSafeWebhookUrl } from '../security/privateIpGuard';
import { sanitizePlainText } from '../security/sanitizer';
import { SourceConfigRow } from '../services/connectors';
import { FeedService } from '../services/feedService';
import { AppError, buildPageResponse, parsePositiveInt } from '../utils/errors';

const createUserSchema = z.object({
  username: z
    .string()
    .trim()
    .min(3)
    .max(50)
    .regex(/^[a-zA-Z0-9._-]+$/),
  email: z.string().trim().email().max(160),
  password: z.string().min(8).max(128),
  displayName: z.string().trim().min(1).max(120),
  role: z.enum(['USER', 'ANALYST', 'ADMIN']),
});

const statusSchema = z.object({
  isActive: z.boolean(),
  reason: z.string().max(500).optional(),
});

const roleSchema = z.object({
  role: z.enum(['USER', 'ANALYST', 'ADMIN']),
});

const resetPassSchema = z.object({
  newPassword: z.string().min(8).max(128).optional(),
});

const updateSourceSchema = z.object({
  enabled: z.boolean(),
  mode: z.enum(['LIVE', 'MOCK']),
  timeoutMs: z.number().int().min(500).max(30000),
  cacheTtlSec: z.number().int().min(0).max(86400),
});

const updateFeedSchema = z.object({
  enabled: z.boolean(),
  cronExpression: z.string().trim().min(1).max(64),
});

const alertConfigSchema = z.object({
  webhookEnabled: z.boolean(),
  webhookUrl: z.string().max(1000).optional().default(''),
  webhookSecret: z.string().max(500).optional(),
  telegramEnabled: z.boolean(),
  telegramBotToken: z.string().max(500).optional(),
  telegramChatId: z.string().max(120).optional().default(''),
});

interface AlertConfigRow {
  id: number;
  webhook_enabled: number;
  webhook_url: string;
  webhook_secret: string;
  telegram_enabled: number;
  telegram_bot_token: string;
  telegram_chat_id: string;
  updated_at: string;
}

function toAlertConfigDto(row: AlertConfigRow) {
  return {
    webhookEnabled: row.webhook_enabled === 1,
    webhookUrl: row.webhook_url,
    hasWebhookSecret: Boolean(row.webhook_secret),
    telegramEnabled: row.telegram_enabled === 1,
    hasTelegramToken: Boolean(row.telegram_bot_token),
    telegramChatId: row.telegram_chat_id,
    updatedAt: row.updated_at,
  };
}

export function createAdminRouter(
  db: DbClient,
  config: AppConfig,
  broker: MessageBroker,
  feedService: FeedService,
  requireAuth: RequestHandler
): Router {
  const router = Router();
  const adminGuard = [requireAuth, requireRole('ADMIN')];

  const countActiveAdmins = (): number => {
    return (
      db.get<{ cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM users WHERE role = 'ADMIN' AND is_active = 1 AND is_deleted = 0"
      )?.cnt ?? 0
    );
  };

  // --- Users Management ---
  router.get('/admin/users', ...adminGuard, (req, res, next) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 1000);
      const size = parsePositiveInt(req.query.size, 20, 1, 100);
      const where: string[] = ['is_deleted = 0'];
      const args: unknown[] = [];

      const role = typeof req.query.role === 'string' ? req.query.role.toUpperCase() : '';
      if (['USER', 'ANALYST', 'ADMIN'].includes(role)) {
        where.push('role = ?');
        args.push(role);
      }
      const status = typeof req.query.status === 'string' ? req.query.status.toLowerCase() : '';
      if (status === 'active') where.push('is_active = 1');
      if (status === 'locked' || status === 'inactive') where.push('is_active = 0');

      const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
      if (q) {
        where.push('(LOWER(username) LIKE ? OR LOWER(email) LIKE ? OR LOWER(display_name) LIKE ?)');
        const p = `%${q}%`;
        args.push(p, p, p);
      }

      const whereSql = where.join(' AND ');
      const total =
        db.get<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM users WHERE ${whereSql}`, args)?.cnt ?? 0;
      const rows = db.all<DbUserRow>(
        `SELECT * FROM users WHERE ${whereSql} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
        [...args, size, (page - 1) * size]
      );
      res.status(200).json(buildPageResponse(rows.map(toPublicUser), page, size, total));
    } catch (err) {
      next(err);
    }
  });

  router.post('/admin/users', ...adminGuard, (req, res, next) => {
    try {
      const body = createUserSchema.parse(req.body);
      const username = body.username.toLowerCase();
      const email = body.email.toLowerCase();
      const dup = db.get('SELECT id FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?', [
        username,
        email,
      ]);
      if (dup) {
        throw new AppError(409, 'DUPLICATE_ACCOUNT', 'Email hoặc username đã tồn tại.');
      }
      const now = new Date().toISOString();
      const hash = bcrypt.hashSync(body.password, 10);
      const inserted = db.run(
        `INSERT INTO users (username, email, password_hash, display_name, bio, role, is_active, is_deleted, token_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, '', ?, 1, 0, 1, ?, ?)`,
        [username, email, hash, sanitizePlainText(body.displayName, 120), body.role, now, now]
      );
      const user = db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [inserted.lastInsertRowid])!;
      logAudit(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'ADMIN_USER_CREATE',
        targetType: 'USER',
        targetId: user.id,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { username: user.username, role: user.role },
      });
      res.status(201).json(toPublicUser(user));
    } catch (err) {
      next(err);
    }
  });

  router.put('/admin/users/:id/status', ...adminGuard, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const body = statusSchema.parse(req.body);
      const target = db.get<DbUserRow>('SELECT * FROM users WHERE id = ? AND is_deleted = 0', [id]);
      if (!target) {
        throw new AppError(404, 'USER_NOT_FOUND', 'Không tìm thấy người dùng.');
      }
      if (!body.isActive && target.id === req.user!.id) {
        throw new AppError(400, 'SELF_LOCK_FORBIDDEN', 'Không thể tự khóa tài khoản ADMIN đang đăng nhập.');
      }
      if (!body.isActive && target.role === 'ADMIN' && target.is_active === 1 && countActiveAdmins() <= 1) {
        throw new AppError(
          409,
          'LAST_ADMIN_PROTECTED',
          'Không thể khóa ADMIN hoạt động cuối cùng của hệ thống.'
        );
      }

      const now = new Date().toISOString();
      db.run(
        `UPDATE users
         SET is_active = ?, token_version = token_version + 1,
             failed_login_attempts = CASE WHEN ? = 1 THEN 0 ELSE failed_login_attempts END,
             locked_until = CASE WHEN ? = 1 THEN NULL ELSE locked_until END,
             updated_at = ?
         WHERE id = ?`,
        [body.isActive ? 1 : 0, body.isActive ? 1 : 0, body.isActive ? 1 : 0, now, id]
      );
      const updated = db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [id])!;
      logAudit(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: body.isActive ? 'ADMIN_USER_UNLOCK' : 'ADMIN_USER_LOCK',
        targetType: 'USER',
        targetId: id,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { reason: sanitizePlainText(body.reason ?? '', 300) },
      });
      res.status(200).json(toPublicUser(updated));
    } catch (err) {
      next(err);
    }
  });

  router.put('/admin/users/:id/role', ...adminGuard, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const body = roleSchema.parse(req.body);
      const target = db.get<DbUserRow>('SELECT * FROM users WHERE id = ? AND is_deleted = 0', [id]);
      if (!target) {
        throw new AppError(404, 'USER_NOT_FOUND', 'Không tìm thấy người dùng.');
      }
      if (target.id === req.user!.id && body.role !== 'ADMIN') {
        throw new AppError(400, 'SELF_DEMOTE_FORBIDDEN', 'Không thể tự hạ quyền của chính mình.');
      }
      if (
        target.role === 'ADMIN' &&
        target.is_active === 1 &&
        body.role !== 'ADMIN' &&
        countActiveAdmins() <= 1
      ) {
        throw new AppError(
          409,
          'LAST_ADMIN_PROTECTED',
          'Không thể hạ quyền ADMIN hoạt động cuối cùng của hệ thống.'
        );
      }

      const now = new Date().toISOString();
      db.run(
        'UPDATE users SET role = ?, token_version = token_version + 1, updated_at = ? WHERE id = ?',
        [body.role, now, id]
      );
      const updated = db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [id])!;
      logAudit(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'ADMIN_ROLE_UPDATE',
        targetType: 'USER',
        targetId: id,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { previousRole: target.role, newRole: body.role },
      });
      res.status(200).json(toPublicUser(updated));
    } catch (err) {
      next(err);
    }
  });

  router.post('/admin/users/:id/reset-password', ...adminGuard, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const body = resetPassSchema.parse(req.body ?? {});
      const target = db.get<DbUserRow>('SELECT * FROM users WHERE id = ? AND is_deleted = 0', [id]);
      if (!target) {
        throw new AppError(404, 'USER_NOT_FOUND', 'Không tìm thấy người dùng.');
      }
      const temporaryPassword =
        body.newPassword || `Tmp@${crypto.randomBytes(6).toString('base64url')}9!`;
      const hash = bcrypt.hashSync(temporaryPassword, 10);
      const now = new Date().toISOString();
      db.run(
        `UPDATE users
         SET password_hash = ?, token_version = token_version + 1,
             failed_login_attempts = 0, locked_until = NULL, updated_at = ?
         WHERE id = ?`,
        [hash, now, id]
      );
      const updated = db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [id])!;
      logAudit(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'ADMIN_RESET_PASSWORD',
        targetType: 'USER',
        targetId: id,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { targetUsername: target.username },
      });
      res.status(200).json({ user: toPublicUser(updated), temporaryPassword });
    } catch (err) {
      next(err);
    }
  });

  router.delete('/admin/users/:id', ...adminGuard, (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const target = db.get<DbUserRow>('SELECT * FROM users WHERE id = ? AND is_deleted = 0', [id]);
      if (!target) {
        throw new AppError(404, 'USER_NOT_FOUND', 'Không tìm thấy người dùng.');
      }
      if (target.id === req.user!.id) {
        throw new AppError(400, 'SELF_DELETE_FORBIDDEN', 'Không thể tự xóa tài khoản ADMIN đang đăng nhập.');
      }
      if (target.role === 'ADMIN' && target.is_active === 1 && countActiveAdmins() <= 1) {
        throw new AppError(
          409,
          'LAST_ADMIN_PROTECTED',
          'Không thể xóa ADMIN hoạt động cuối cùng của hệ thống.'
        );
      }

      const now = new Date().toISOString();
      db.run(
        'UPDATE users SET is_deleted = 1, is_active = 0, deleted_at = ?, token_version = token_version + 1, updated_at = ? WHERE id = ?',
        [now, now, id]
      );
      logAudit(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'ADMIN_USER_DELETE',
        targetType: 'USER',
        targetId: id,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { targetUsername: target.username },
      });
      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  // --- CTI Sources Config (TC-ADM-02: NEVER leak API keys!) ---
  const toSourceDto = (s: SourceConfigRow) => ({
    id: s.id,
    displayName: s.display_name,
    enabled: s.enabled === 1,
    mode: s.mode,
    timeoutMs: s.timeout_ms,
    cacheTtlSec: s.cache_ttl_sec,
    weight: Number(s.weight),
    envKeyName: s.env_key_name,
    hasApiKey: Boolean((config.providerKeys[s.env_key_name] ?? '').trim()),
    updatedAt: s.updated_at,
  });

  router.get('/admin/sources', ...adminGuard, (_req, res) => {
    const rows = db.all<SourceConfigRow>('SELECT * FROM source_configs ORDER BY id ASC');
    res.status(200).json({ items: rows.map(toSourceDto) });
  });

  router.put('/admin/sources/:id', ...adminGuard, (req, res, next) => {
    try {
      const id = req.params.id.toUpperCase();
      const existing = db.get<SourceConfigRow>('SELECT * FROM source_configs WHERE id = ?', [id]);
      if (!existing) {
        throw new AppError(404, 'SOURCE_NOT_FOUND', `Không tìm thấy nguồn CTI "${id}".`);
      }
      const body = updateSourceSchema.parse(req.body);
      const now = new Date().toISOString();
      db.run(
        `UPDATE source_configs SET enabled = ?, mode = ?, timeout_ms = ?, cache_ttl_sec = ?, updated_at = ?
         WHERE id = ?`,
        [body.enabled ? 1 : 0, body.mode, body.timeoutMs, body.cacheTtlSec, now, id]
      );
      const updated = db.get<SourceConfigRow>('SELECT * FROM source_configs WHERE id = ?', [id])!;
      logAudit(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'ADMIN_SOURCE_UPDATE',
        targetType: 'SOURCE',
        targetId: id,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { enabled: body.enabled, mode: body.mode, timeoutMs: body.timeoutMs, cacheTtlSec: body.cacheTtlSec },
      });
      res.status(200).json(toSourceDto(updated));
    } catch (err) {
      next(err);
    }
  });

  // --- Feeds & Queue / DLQ ---
  router.get('/admin/feeds', ...adminGuard, (_req, res) => {
    res.status(200).json({ items: feedService.listFeeds() });
  });

  router.put('/admin/feeds/:id', ...adminGuard, (req, res, next) => {
    try {
      const body = updateFeedSchema.parse(req.body);
      const updated = feedService.updateFeed(req.params.id, body.enabled, body.cronExpression);
      logAudit(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'ADMIN_FEED_UPDATE',
        targetType: 'FEED',
        targetId: updated.id,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { enabled: updated.enabled, cronExpression: updated.cronExpression },
      });
      res.status(200).json(updated);
    } catch (err) {
      next(err);
    }
  });

  router.post('/admin/feeds/:id/trigger', ...adminGuard, (req, res, next) => {
    try {
      const result = feedService.triggerFeed(req.params.id);
      logAudit(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'FEED_TRIGGER',
        targetType: 'FEED',
        targetId: req.params.id,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { runId: result.runId },
      });
      res.status(202).json(result);
    } catch (err) {
      next(err);
    }
  });

  router.get('/admin/feeds/:id/runs', ...adminGuard, (req, res, next) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 1000);
      const size = parsePositiveInt(req.query.size, 20, 1, 100);
      res.status(200).json(feedService.listRuns(req.params.id, page, size));
    } catch (err) {
      next(err);
    }
  });

  router.get('/admin/queues/status', ...adminGuard, (_req, res) => {
    res.status(200).json(broker.getStatus());
  });

  router.post('/admin/queues/dlq/requeue', ...adminGuard, (req, res) => {
    const messageId = typeof req.body?.messageId === 'string' && req.body.messageId.trim() ? req.body.messageId.trim() : undefined;
    const requeuedCount = broker.requeue(messageId);
    logAudit(db, {
      actorId: req.user!.id,
      actorUsername: req.user!.username,
      action: 'DLQ_REQUEUE',
      targetType: 'QUEUE',
      targetId: messageId ?? 'all',
      status: 'SUCCESS',
      ipAddress: req.ip,
      correlationId: req.correlationId,
      details: { requeuedCount },
    });
    res.status(200).json({ requeuedCount });
  });

  router.post('/admin/queues/dlq/simulate', ...adminGuard, (req, res) => {
    const dlqMsg = broker.simulatePoisonMessage('feed-ingestion');
    logAudit(db, {
      actorId: req.user!.id,
      actorUsername: req.user!.username,
      action: 'DLQ_SIMULATE',
      targetType: 'QUEUE',
      targetId: dlqMsg.id,
      status: 'SUCCESS',
      ipAddress: req.ip,
      correlationId: req.correlationId,
    });
    res.status(201).json({ simulated: true, messageId: dlqMsg.id });
  });

  // --- Audit Logs ---
  router.get('/admin/audit-logs', ...adminGuard, (req, res, next) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 10000);
      const size = parsePositiveInt(req.query.size, 20, 1, 100);
      const where: string[] = ['1=1'];
      const args: unknown[] = [];

      if (typeof req.query.action === 'string' && req.query.action.trim()) {
        where.push('UPPER(action) = ?');
        args.push(req.query.action.trim().toUpperCase());
      }
      if (typeof req.query.status === 'string' && ['SUCCESS', 'FAILED'].includes(req.query.status.toUpperCase())) {
        where.push('status = ?');
        args.push(req.query.status.toUpperCase());
      }
      if (typeof req.query.actor === 'string' && req.query.actor.trim()) {
        where.push('LOWER(actor_username) LIKE ?');
        args.push(`%${req.query.actor.trim().toLowerCase()}%`);
      }
      if (typeof req.query.q === 'string' && req.query.q.trim()) {
        const p = `%${req.query.q.trim().toLowerCase()}%`;
        where.push('(LOWER(action) LIKE ? OR LOWER(actor_username) LIKE ? OR LOWER(details) LIKE ? OR LOWER(target_id) LIKE ?)');
        args.push(p, p, p, p);
      }
      if (typeof req.query.from === 'string' && req.query.from.trim()) {
        where.push('created_at >= ?');
        args.push(req.query.from.trim());
      }
      if (typeof req.query.to === 'string' && req.query.to.trim()) {
        where.push('created_at <= ?');
        args.push(req.query.to.trim());
      }

      const whereSql = where.join(' AND ');
      const total =
        db.get<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM audit_logs WHERE ${whereSql}`, args)?.cnt ?? 0;
      const rows = db.all(
        `SELECT id, actor_id AS actorId, actor_username AS actorUsername, action,
                target_type AS targetType, target_id AS targetId, status,
                ip_address AS ipAddress, correlation_id AS correlationId, details,
                created_at AS createdAt
         FROM audit_logs
         WHERE ${whereSql}
         ORDER BY created_at DESC, id DESC
         LIMIT ? OFFSET ?`,
        [...args, size, (page - 1) * size]
      );
      res.status(200).json(buildPageResponse(rows, page, size, total));
    } catch (err) {
      next(err);
    }
  });

  // --- Alert Channels Config (Webhook / Telegram with SSRF guard!) ---
  const getOrInitAlertConfig = (): AlertConfigRow => {
    let row = db.get<AlertConfigRow>('SELECT * FROM alert_config WHERE id = 1');
    if (!row) {
      const now = new Date().toISOString();
      db.run(
        `INSERT INTO alert_config (id, webhook_enabled, webhook_url, webhook_secret, telegram_enabled, telegram_bot_token, telegram_chat_id, updated_at)
         VALUES (1, 0, '', '', 0, '', '', ?)`,
        [now]
      );
      row = db.get<AlertConfigRow>('SELECT * FROM alert_config WHERE id = 1')!;
    }
    return row;
  };

  router.get('/admin/alerts/config', ...adminGuard, (_req, res) => {
    res.status(200).json(toAlertConfigDto(getOrInitAlertConfig()));
  });

  router.put('/admin/alerts/config', ...adminGuard, (req, res, next) => {
    try {
      const body = alertConfigSchema.parse(req.body);
      const existing = getOrInitAlertConfig();
      const webhookUrl = (body.webhookUrl ?? '').trim();

      // TC-WCH-03: strictly enforce PrivateIpGuard whenever webhookUrl is provided
      if (webhookUrl) {
        assertSafeWebhookUrl(webhookUrl);
      } else if (body.webhookEnabled) {
        throw new AppError(400, 'INVALID_WEBHOOK_URL', 'Phải cung cấp Webhook URL khi bật kênh Webhook.');
      }

      const nextSecret =
        body.webhookSecret !== undefined && body.webhookSecret.trim() !== ''
          ? body.webhookSecret.trim()
          : existing.webhook_secret;
      const nextBotToken =
        body.telegramBotToken !== undefined && body.telegramBotToken.trim() !== ''
          ? body.telegramBotToken.trim()
          : existing.telegram_bot_token;

      const now = new Date().toISOString();
      db.run(
        `UPDATE alert_config
         SET webhook_enabled = ?, webhook_url = ?, webhook_secret = ?,
             telegram_enabled = ?, telegram_bot_token = ?, telegram_chat_id = ?, updated_at = ?
         WHERE id = 1`,
        [
          body.webhookEnabled ? 1 : 0,
          webhookUrl,
          nextSecret,
          body.telegramEnabled ? 1 : 0,
          nextBotToken,
          sanitizePlainText(body.telegramChatId ?? '', 120),
          now,
        ]
      );
      logAudit(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'ADMIN_ALERTS_UPDATE',
        targetType: 'ALERT_CONFIG',
        targetId: 1,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { webhookEnabled: body.webhookEnabled, telegramEnabled: body.telegramEnabled },
      });
      res.status(200).json(toAlertConfigDto(getOrInitAlertConfig()));
    } catch (err) {
      next(err);
    }
  });

  router.post('/admin/alerts/test', ...adminGuard, (req, res, next) => {
    try {
      const channel = z.enum(['webhook', 'telegram']).parse(req.body?.channel);
      const cfg = getOrInitAlertConfig();

      if (channel === 'webhook') {
        if (!cfg.webhook_url) {
          throw new AppError(400, 'WEBHOOK_NOT_CONFIGURED', 'Chưa cấu hình Webhook URL.');
        }
        // Always re-verify SSRF guard before testing (never send outbound HTTP to private hosts!)
        const safeUrl = assertSafeWebhookUrl(cfg.webhook_url);
        res.status(200).json({
          ok: true,
          message: `Đã kiểm thử cấu hình Webhook an toàn tới ${safeUrl.origin} (Lab mock — không gửi gói thật).`,
        });
        return;
      }

      if (!cfg.telegram_bot_token || !cfg.telegram_chat_id) {
        throw new AppError(400, 'TELEGRAM_NOT_CONFIGURED', 'Chưa cấu hình Telegram Bot Token / Chat ID.');
      }
      res.status(200).json({
        ok: true,
        message: `Đã kiểm thử cấu hình Telegram tới chatId ${cfg.telegram_chat_id} (Lab mock).`,
      });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
