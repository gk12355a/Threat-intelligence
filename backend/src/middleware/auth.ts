import crypto from 'node:crypto';
import { NextFunction, Request, Response } from 'express';
import jwt from 'jsonwebtoken';
import { AppConfig } from '../config/env';
import { DbClient } from '../db/types';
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
  is_active: number;
  is_deleted: number;
  token_version: number;
  failed_login_attempts: number;
  locked_until: string | null;
  last_login_at: string | null;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

export function toPublicUser(row: DbUserRow) {
  return {
    id: row.id,
    username: row.username,
    email: row.email,
    displayName: row.display_name,
    bio: row.bio,
    role: row.role,
    isActive: row.is_active === 1,
    createdAt: row.created_at,
    lastLoginAt: row.last_login_at,
  };
}

export function signJwt(user: DbUserRow, config: AppConfig): string {
  return jwt.sign(
    {
      sub: String(user.id),
      role: user.role,
      tv: user.token_version,
    },
    config.jwtSecret,
    { expiresIn: config.jwtExpiresIn as jwt.SignOptions['expiresIn'] }
  );
}

export function hashApiKey(plaintextKey: string): string {
  return crypto.createHash('sha256').update(plaintextKey).digest('hex');
}

export function createAuthMiddleware(db: DbClient, config: AppConfig) {
  return function requireAuth(req: Request, _res: Response, next: NextFunction): void {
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
      const user = db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [userId]);
      if (!user || user.is_deleted === 1 || user.is_active !== 1) {
        return next(new AppError(401, 'ACCOUNT_INACTIVE', 'Tài khoản đã bị khóa hoặc xóa.'));
      }
      if (payload.tv !== user.token_version) {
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
      const row = db.get<DbUserRow & { key_id: number; is_revoked: number }>(
        `SELECT u.*, k.id AS key_id, k.is_revoked
         FROM api_keys k
         INNER JOIN users u ON u.id = k.user_id
         WHERE k.key_hash = ?`,
        [keyHash]
      );
      if (!row || row.is_revoked === 1 || row.is_deleted === 1 || row.is_active !== 1) {
        return next(new AppError(401, 'API_KEY_REVOKED', 'API key không hợp lệ hoặc đã bị thu hồi.'));
      }
      db.run('UPDATE api_keys SET last_used_at = ? WHERE id = ?', [new Date().toISOString(), row.key_id]);
      req.user = { ...toPublicUser(row), authMethod: 'api_key' };
      return next();
    }

    return next(new AppError(401, 'UNAUTHORIZED', 'Vui lòng đăng nhập để tiếp tục.'));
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
