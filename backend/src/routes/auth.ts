import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import { Router, RequestHandler } from 'express';
import { z } from 'zod';
import { AsyncDbClient, toBool, toIsoString, toIsoStringOrNull } from '../adapters/db/types';
import { AppConfig } from '../config/env';
import { DbUserRow, hashApiKey, requireRole, signJwt, toPublicUser } from '../middleware/auth';
import { logAuditAsync } from '../security/audit';
import { sanitizePlainText } from '../security/sanitizer';
import { AppError, parsePositiveInt } from '../utils/errors';

const MAX_FAILED_ATTEMPTS = 5;
const LOCK_MINUTES = 15;

const registerSchema = z.object({
  username: z
    .string()
    .trim()
    .min(3, 'Username tối thiểu 3 ký tự.')
    .max(50, 'Username tối đa 50 ký tự.')
    .regex(/^[a-zA-Z0-9._-]+$/, 'Username chỉ được chứa chữ, số, dấu chấm, gạch dưới hoặc gạch ngang.'),
  email: z.string().trim().email('Email không hợp lệ.').max(160),
  password: z
    .string()
    .min(8, 'Mật khẩu tối thiểu 8 ký tự.')
    .max(128)
    .regex(/[A-Z]/, 'Mật khẩu cần ít nhất 1 chữ hoa.')
    .regex(/[a-z]/, 'Mật khẩu cần ít nhất 1 chữ thường.')
    .regex(/[0-9]/, 'Mật khẩu cần ít nhất 1 chữ số.'),
  displayName: z.string().trim().max(120).optional(),
});

const loginSchema = z
  .object({
    identifier: z.string().trim().optional(),
    email: z.string().trim().optional(),
    password: z.string().min(1, 'Mật khẩu không được để trống.'),
  })
  .refine((d) => Boolean(d.identifier || d.email), {
    message: 'Vui lòng nhập email hoặc username.',
    path: ['identifier'],
  });

const profileSchema = z.object({
  displayName: z.string().trim().min(1, 'Tên hiển thị không được để trống.').max(120),
  bio: z.string().max(1000).optional().default(''),
});

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1, 'Vui lòng nhập mật khẩu hiện tại.'),
  newPassword: z
    .string()
    .min(8, 'Mật khẩu mới tối thiểu 8 ký tự.')
    .max(128)
    .regex(/[A-Z]/, 'Mật khẩu mới cần ít nhất 1 chữ hoa.')
    .regex(/[a-z]/, 'Mật khẩu mới cần ít nhất 1 chữ thường.')
    .regex(/[0-9]/, 'Mật khẩu mới cần ít nhất 1 chữ số.'),
});

const createApiKeySchema = z.object({
  name: z.string().trim().min(2, 'Tên API key tối thiểu 2 ký tự.').max(100),
});

interface ApiKeyRow {
  id: number;
  user_id: number;
  name: string;
  key_prefix: string;
  is_revoked: number | boolean;
  last_used_at: string | Date | null;
  created_at: string | Date;
}

function toApiKeyDto(r: ApiKeyRow) {
  return {
    id: Number(r.id),
    name: r.name,
    keyPrefix: r.key_prefix,
    isRevoked: toBool(r.is_revoked),
    lastUsedAt: toIsoStringOrNull(r.last_used_at),
    createdAt: toIsoString(r.created_at),
  };
}

export function createAuthRouter(db: AsyncDbClient, config: AppConfig, requireAuth: RequestHandler): Router {
  const router = Router();

  router.post('/auth/register', async (req, res, next) => {
    try {
      const body = registerSchema.parse(req.body);
      const usernameLower = body.username.toLowerCase();
      const emailLower = body.email.toLowerCase();

      const dup = await db.get<{ id: number }>(
        'SELECT id FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?',
        [usernameLower, emailLower]
      );
      if (dup) {
        throw new AppError(409, 'DUPLICATE_ACCOUNT', 'Email hoặc username đã tồn tại trong hệ thống.');
      }

      const now = new Date().toISOString();
      const passwordHash = bcrypt.hashSync(body.password, 10);
      const displayName = sanitizePlainText(body.displayName || body.username, 120) || body.username;

      const inserted = await db.run(
        `INSERT INTO users (username, email, password_hash, display_name, bio, role, is_active, is_deleted, token_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, '', 'USER', TRUE, FALSE, 1, ?, ?)`,
        [usernameLower, emailLower, passwordHash, displayName, now, now]
      );
      const user = (await db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [
        inserted.lastInsertRowid,
      ]))!;
      const token = signJwt(user, config);

      await logAuditAsync(db, {
        actorId: Number(user.id),
        actorUsername: user.username,
        action: 'AUTH_REGISTER',
        targetType: 'USER',
        targetId: Number(user.id),
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
      });

      res.status(201).json({ token, user: toPublicUser(user) });
    } catch (err) {
      next(err);
    }
  });

  router.post('/auth/login', async (req, res, next) => {
    try {
      const body = loginSchema.parse(req.body);
      const identifier = (body.identifier || body.email || '').trim().toLowerCase();

      const user = await db.get<DbUserRow>(
        'SELECT * FROM users WHERE (LOWER(email) = ? OR LOWER(username) = ?) AND is_deleted = FALSE',
        [identifier, identifier]
      );

      if (!user) {
        await logAuditAsync(db, {
          actorUsername: identifier,
          action: 'AUTH_LOGIN',
          status: 'FAILED',
          ipAddress: req.ip,
          correlationId: req.correlationId,
          details: 'Invalid credentials',
        });
        throw new AppError(401, 'INVALID_CREDENTIALS', 'Thông tin đăng nhập không chính xác.');
      }

      const lockedUntilIso = toIsoStringOrNull(user.locked_until);
      if (lockedUntilIso) {
        const lockMs = Date.parse(lockedUntilIso);
        if (Number.isFinite(lockMs) && lockMs > Date.now()) {
          const remainingMinutes = Math.max(1, Math.ceil((lockMs - Date.now()) / 60000));
          await logAuditAsync(db, {
            actorId: Number(user.id),
            actorUsername: user.username,
            action: 'AUTH_LOGIN_LOCKED',
            targetType: 'USER',
            targetId: Number(user.id),
            status: 'FAILED',
            ipAddress: req.ip,
            correlationId: req.correlationId,
          });
          throw new AppError(
            423,
            'ACCOUNT_LOCKED',
            `Tài khoản đang bị tạm khóa do nhập sai nhiều lần. Vui lòng thử lại sau ${remainingMinutes} phút.`,
            undefined,
            { lockedUntil: lockedUntilIso, remainingMinutes }
          );
        }
      }

      if (!toBool(user.is_active)) {
        throw new AppError(401, 'INVALID_CREDENTIALS', 'Thông tin đăng nhập không chính xác.');
      }

      const validPass = bcrypt.compareSync(body.password, user.password_hash);
      if (!validPass) {
        const attempts = Number(user.failed_login_attempts || 0) + 1;
        if (attempts >= MAX_FAILED_ATTEMPTS) {
          const lockedUntil = new Date(Date.now() + LOCK_MINUTES * 60 * 1000).toISOString();
          await db.run(
            'UPDATE users SET failed_login_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?',
            [attempts, lockedUntil, new Date().toISOString(), Number(user.id)]
          );
          await logAuditAsync(db, {
            actorId: Number(user.id),
            actorUsername: user.username,
            action: 'AUTH_ACCOUNT_LOCKED',
            targetType: 'USER',
            targetId: Number(user.id),
            status: 'FAILED',
            ipAddress: req.ip,
            correlationId: req.correlationId,
            details: { failedAttempts: attempts, lockedUntil },
          });
        } else {
          await db.run('UPDATE users SET failed_login_attempts = ?, updated_at = ? WHERE id = ?', [
            attempts,
            new Date().toISOString(),
            Number(user.id),
          ]);
        }
        await logAuditAsync(db, {
          actorId: Number(user.id),
          actorUsername: user.username,
          action: 'AUTH_LOGIN',
          targetType: 'USER',
          targetId: Number(user.id),
          status: 'FAILED',
          ipAddress: req.ip,
          correlationId: req.correlationId,
          details: 'Invalid credentials',
        });
        throw new AppError(401, 'INVALID_CREDENTIALS', 'Thông tin đăng nhập không chính xác.');
      }

      const now = new Date().toISOString();
      await db.run(
        'UPDATE users SET failed_login_attempts = 0, locked_until = NULL, last_login_at = ?, updated_at = ? WHERE id = ?',
        [now, now, Number(user.id)]
      );
      const updated = (await db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [Number(user.id)]))!;
      const token = signJwt(updated, config);

      await logAuditAsync(db, {
        actorId: Number(updated.id),
        actorUsername: updated.username,
        action: 'AUTH_LOGIN',
        targetType: 'USER',
        targetId: Number(updated.id),
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
      });

      res.status(200).json({ token, user: toPublicUser(updated) });
    } catch (err) {
      next(err);
    }
  });

  router.post('/auth/logout', requireAuth, async (req, res, next) => {
    try {
      await logAuditAsync(db, {
        actorId: req.user?.id,
        actorUsername: req.user?.username,
        action: 'AUTH_LOGOUT',
        targetType: 'USER',
        targetId: req.user?.id,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
      });
      res.status(200).json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.get('/auth/me', requireAuth, async (req, res, next) => {
    try {
      const user = (await db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [req.user!.id]))!;
      res.status(200).json(toPublicUser(user));
    } catch (err) {
      next(err);
    }
  });

  router.put('/auth/profile', requireAuth, async (req, res, next) => {
    try {
      const body = profileSchema.parse(req.body);
      const displayName = sanitizePlainText(body.displayName, 120);
      const bio = sanitizePlainText(body.bio ?? '', 1000);
      const now = new Date().toISOString();
      await db.run('UPDATE users SET display_name = ?, bio = ?, updated_at = ? WHERE id = ?', [
        displayName,
        bio,
        now,
        req.user!.id,
      ]);
      const updated = (await db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [req.user!.id]))!;
      await logAuditAsync(db, {
        actorId: Number(updated.id),
        actorUsername: updated.username,
        action: 'PROFILE_UPDATE',
        targetType: 'USER',
        targetId: Number(updated.id),
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
      });
      res.status(200).json(toPublicUser(updated));
    } catch (err) {
      next(err);
    }
  });

  router.post('/auth/change-password', requireAuth, async (req, res, next) => {
    try {
      const body = changePasswordSchema.parse(req.body);
      const user = (await db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [req.user!.id]))!;
      if (!bcrypt.compareSync(body.currentPassword, user.password_hash)) {
        throw new AppError(400, 'WRONG_PASSWORD', 'Mật khẩu hiện tại không chính xác.');
      }
      const newHash = bcrypt.hashSync(body.newPassword, 10);
      const now = new Date().toISOString();
      await db.run(
        'UPDATE users SET password_hash = ?, token_version = token_version + 1, updated_at = ? WHERE id = ?',
        [newHash, now, Number(user.id)]
      );
      const updated = (await db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [Number(user.id)]))!;
      const token = signJwt(updated, config);

      await logAuditAsync(db, {
        actorId: Number(updated.id),
        actorUsername: updated.username,
        action: 'AUTH_CHANGE_PASSWORD',
        targetType: 'USER',
        targetId: Number(updated.id),
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
      });

      res.status(200).json({ ok: true, token });
    } catch (err) {
      next(err);
    }
  });

  router.get('/api-keys', requireAuth, requireRole('ANALYST', 'ADMIN'), async (req, res, next) => {
    try {
      const rows = await db.all<ApiKeyRow>(
        'SELECT id, user_id, name, key_prefix, is_revoked, last_used_at, created_at FROM api_keys WHERE user_id = ? ORDER BY created_at DESC',
        [req.user!.id]
      );
      res.status(200).json({ items: rows.map(toApiKeyDto) });
    } catch (err) {
      next(err);
    }
  });

  router.post('/api-keys', requireAuth, requireRole('ANALYST', 'ADMIN'), async (req, res, next) => {
    try {
      const body = createApiKeySchema.parse(req.body);
      const name = sanitizePlainText(body.name, 100);
      const randomPart = crypto.randomBytes(24).toString('base64url');
      const plaintextKey = `cti_${randomPart}`;
      const keyPrefix = plaintextKey.slice(0, 12);
      const keyHash = hashApiKey(plaintextKey);
      const now = new Date().toISOString();

      const inserted = await db.run(
        `INSERT INTO api_keys (user_id, name, key_prefix, key_hash, is_revoked, created_at)
         VALUES (?, ?, ?, ?, FALSE, ?)`,
        [req.user!.id, name, keyPrefix, keyHash, now]
      );
      const row = (await db.get<ApiKeyRow>('SELECT * FROM api_keys WHERE id = ?', [
        inserted.lastInsertRowid,
      ]))!;

      await logAuditAsync(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'API_KEY_CREATE',
        targetType: 'API_KEY',
        targetId: Number(row.id),
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { name: row.name, keyPrefix },
      });

      res.status(201).json({ key: toApiKeyDto(row), plaintextKey });
    } catch (err) {
      next(err);
    }
  });

  router.delete('/api-keys/:id', requireAuth, requireRole('ANALYST', 'ADMIN'), async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const row = await db.get<ApiKeyRow>('SELECT * FROM api_keys WHERE id = ?', [id]);
      if (!row) {
        throw new AppError(404, 'API_KEY_NOT_FOUND', 'Không tìm thấy API key.');
      }
      if (Number(row.user_id) !== req.user!.id && req.user!.role !== 'ADMIN') {
        throw new AppError(403, 'FORBIDDEN', 'Bạn không có quyền thu hồi API key của người khác.');
      }
      await db.run('UPDATE api_keys SET is_revoked = TRUE WHERE id = ?', [id]);

      await logAuditAsync(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'API_KEY_REVOKE',
        targetType: 'API_KEY',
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

  return router;
}
