import crypto from 'node:crypto';
import { NextFunction, Request, Response } from 'express';
import jwt from 'jsonwebtoken';
import { AsyncQueryExecutor, toBool, toIsoString, toIsoStringOrNull } from '../adapters/db/types';
import { AppConfig } from '../config/env';
import { AppError } from '../utils/errors';

export type UserRole = 'USER' | 'ANALYST' | 'ADMIN';

export interface AuthenticatedUser {
  id: number;
  username: string;
  email: string;
  displayName: string;
  bio: string;
  role: UserRole;
  isActive: boolean;
  createdAt: string;
  lastLoginAt: string | null;
  authMethod: 'jwt' | 'api_key';
}

declare global {
  namespace Express {
    interface Request {
      user?: AuthenticatedUser;
    }
  }
}

export interface DbUserRow {
  id: number;
  username: string;
  email: string;
  password_hash: string;
  display_name: string;
  bio: string;
  role: UserRole;
  is_active: number | boolean;
  is_deleted: number | boolean;
  token_version: number;
  failed_login_attempts: number;
  locked_until: string | Date | null;
  last_login_at: string | Date | null;
  created_at: string | Date;
  updated_at: string | Date;
  deleted_at: string | Date | null;
}

export function toPublicUser(row: DbUserRow) {
  return {
    id: Number(row.id),
    username: row.username,
    email: row.email,
    displayName: row.display_name,
    bio: row.bio,
    role: row.role,
    isActive: toBool(row.is_active),
    createdAt: toIsoString(row.created_at),
    lastLoginAt: toIsoStringOrNull(row.last_login_at),
  };
}

export function signJwt(user: DbUserRow, config: AppConfig): string {
  return jwt.sign(
    {
      sub: String(user.id),
      role: user.role,
      tv: Number(user.token_version),
    },
    config.jwtSecret,
    { expiresIn: config.jwtExpiresIn as jwt.SignOptions['expiresIn'] }
  );
}

export function hashApiKey(plaintextKey: string): string {
  return crypto.createHash('sha256').update(plaintextKey).digest('hex');
}

export function createAuthMiddleware(db: AsyncQueryExecutor, config: AppConfig) {
  return async function requireAuth(req: Request, _res: Response, next: NextFunction): Promise<void> {
    try {
      const authHeader = req.header('authorization')?.trim();
      const apiKeyHeader = req.header('x-api-key')?.trim();

      if (authHeader && authHeader.toLowerCase().startsWith('bearer ')) {
        const token = authHeader.slice(7).trim();
        if (!token) {
          return next(new AppError(401, 'UNAUTHORIZED', 'Thiếu token xác thực.'));
        }
        let payload: { sub?: string; tv?: number; role?: string };
        try {
          payload = jwt.verify(token, config.jwtSecret) as { sub?: string; tv?: number; role?: string };
        } catch {
          return next(new AppError(401, 'TOKEN_INVALID', 'Phiên đăng nhập không hợp lệ hoặc đã hết hạn.'));
        }
        const userId = Number(payload.sub);
        if (!Number.isFinite(userId)) {
          return next(new AppError(401, 'TOKEN_INVALID', 'Token không hợp lệ.'));
        }
        const user = await db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [userId]);
        if (!user || toBool(user.is_deleted) || !toBool(user.is_active)) {
          return next(new AppError(401, 'ACCOUNT_INACTIVE', 'Tài khoản đã bị khóa hoặc xóa.'));
        }
        if (Number(payload.tv) !== Number(user.token_version)) {
          return next(
            new AppError(401, 'TOKEN_REVOKED', 'Phiên đăng nhập đã bị thu hồi do thay đổi bảo mật.')
          );
        }
        req.user = { ...toPublicUser(user), authMethod: 'jwt' };
        return next();
      }

      if (apiKeyHeader) {
        if (!apiKeyHeader.startsWith('cti_')) {
          return next(new AppError(401, 'INVALID_API_KEY', 'API key không hợp lệ.'));
        }
        const keyHash = hashApiKey(apiKeyHeader);
        const row = await db.get<DbUserRow & { key_id: number | string; is_revoked: number | boolean }>(
          `SELECT u.*, k.id AS key_id, k.is_revoked
           FROM api_keys k
           INNER JOIN users u ON u.id = k.user_id
           WHERE k.key_hash = ?`,
          [keyHash]
        );
        if (!row || toBool(row.is_revoked) || toBool(row.is_deleted) || !toBool(row.is_active)) {
          return next(new AppError(401, 'API_KEY_REVOKED', 'API key không hợp lệ hoặc đã bị thu hồi.'));
        }
        await db.run('UPDATE api_keys SET last_used_at = ? WHERE id = ?', [
          new Date().toISOString(),
          Number(row.key_id),
        ]);
        req.user = { ...toPublicUser(row), authMethod: 'api_key' };
        return next();
      }

      return next(new AppError(401, 'UNAUTHORIZED', 'Vui lòng đăng nhập để tiếp tục.'));
    } catch (err) {
      return next(err);
    }
  };
}

export function requireRole(...allowedRoles: UserRole[]) {
  return function roleGuard(req: Request, _res: Response, next: NextFunction): void {
    if (!req.user) {
      return next(new AppError(401, 'UNAUTHORIZED', 'Vui lòng đăng nhập để tiếp tục.'));
    }
    if (!allowedRoles.includes(req.user.role)) {
      return next(
        new AppError(
          403,
          'FORBIDDEN',
          `Bạn không có quyền thực hiện thao tác này (yêu cầu: ${allowedRoles.join('/')}).`
        )
      );
    }
    return next();
  };
}
