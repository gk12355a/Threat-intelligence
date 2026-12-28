import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import { AsyncQueryExecutor, toBool, toIsoString } from '../adapters/db/types';
import { AppConfig } from '../config/env';
import { DbUserRow, toPublicUser, UserRole } from '../middleware/auth';
import { logAuditAsync } from '../security/audit';
import { assertSafeWebhookUrl } from '../security/privateIpGuard';
import { sanitizePlainText } from '../security/sanitizer';
import { AppError, buildPageResponse } from '../utils/errors';
import { SourceConfigRow } from './connectors';

export interface AdminActor {
  id: number;
  username: string;
  ipAddress?: string;
  correlationId?: string;
}

export interface ListUsersQuery {
  page: number;
  size: number;
  role?: string;
  status?: string;
  q?: string;
}

export interface CreateUserInput {
  username: string;
  email: string;
  password: string;
  displayName: string;
  role: UserRole;
}

export interface UpdateSourceInput {
  enabled: boolean;
  mode: 'LIVE' | 'MOCK';
  timeoutMs: number;
  cacheTtlSec: number;
}

export interface ListAuditLogsQuery {
  page: number;
  size: number;
  action?: string;
  status?: string;
  actor?: string;
  q?: string;
  from?: string;
  to?: string;
}

export interface AlertConfigInput {
  webhookEnabled: boolean;
  webhookUrl?: string;
  webhookSecret?: string;
  telegramEnabled: boolean;
  telegramBotToken?: string;
  telegramChatId?: string;
}

interface AlertConfigRow {
  id: number;
  webhook_enabled: number | boolean;
  webhook_url: string;
  webhook_secret: string;
  telegram_enabled: number | boolean;
  telegram_bot_token: string;
  telegram_chat_id: string;
  updated_at: string | Date;
}

function toAlertConfigDto(row: AlertConfigRow) {
  return {
    webhookEnabled: toBool(row.webhook_enabled),
    webhookUrl: row.webhook_url,
    hasWebhookSecret: Boolean(row.webhook_secret),
    telegramEnabled: toBool(row.telegram_enabled),
    hasTelegramToken: Boolean(row.telegram_bot_token),
    telegramChatId: row.telegram_chat_id,
    updatedAt: toIsoString(row.updated_at),
  };
}

export class AdminService {
  constructor(
    private readonly db: AsyncQueryExecutor,
    private readonly config: AppConfig
  ) {}

  private async countActiveAdmins(): Promise<number> {
    const row = await this.db.get<{ cnt: number | string }>(
      "SELECT COUNT(*) AS cnt FROM users WHERE role = 'ADMIN' AND is_active = TRUE AND is_deleted = FALSE"
    );
    return Number(row?.cnt ?? 0);
  }

  private async getActiveUserOrThrow(id: number): Promise<DbUserRow> {
    const target = await this.db.get<DbUserRow>(
      'SELECT * FROM users WHERE id = ? AND is_deleted = FALSE',
      [id]
    );
    if (!target) {
      throw new AppError(404, 'USER_NOT_FOUND', 'Không tìm thấy người dùng.');
    }
    return target;
  }

  private toSourceDto(s: SourceConfigRow) {
    return {
      id: s.id,
      displayName: s.display_name,
      enabled: toBool(s.enabled),
      mode: s.mode,
      timeoutMs: Number(s.timeout_ms),
      cacheTtlSec: Number(s.cache_ttl_sec),
      weight: Number(s.weight),
      envKeyName: s.env_key_name,
      hasApiKey: Boolean((this.config.providerKeys[s.env_key_name] ?? '').trim()),
      updatedAt: toIsoString(s.updated_at),
    };
  }

  private async getOrInitAlertConfig(): Promise<AlertConfigRow> {
    let row = await this.db.get<AlertConfigRow>('SELECT * FROM alert_config WHERE id = 1');
    if (!row) {
      const now = new Date().toISOString();
      await this.db.run(
        `INSERT OR IGNORE INTO alert_config (id, webhook_enabled, webhook_url, webhook_secret, telegram_enabled, telegram_bot_token, telegram_chat_id, updated_at)
         VALUES (1, FALSE, '', '', FALSE, '', '', ?)`,
        [now]
      );
      row = (await this.db.get<AlertConfigRow>('SELECT * FROM alert_config WHERE id = 1'))!;
    }
    return row;
  }

  private async audit(
    actor: AdminActor,
    action: string,
    targetType: string,
    targetId: string | number,
    details?: Record<string, unknown>
  ): Promise<void> {
    await logAuditAsync(this.db, {
      actorId: actor.id,
      actorUsername: actor.username,
      action,
      targetType,
      targetId,
      status: 'SUCCESS',
      ipAddress: actor.ipAddress,
      correlationId: actor.correlationId,
      details,
    });
  }

  async listUsers(query: ListUsersQuery) {
    const where: string[] = ['is_deleted = FALSE'];
    const args: unknown[] = [];

    const role = (query.role ?? '').toUpperCase();
    if (['USER', 'ANALYST', 'ADMIN'].includes(role)) {
      where.push('role = ?');
      args.push(role);
    }
    const status = (query.status ?? '').toLowerCase();
    if (status === 'active') where.push('is_active = TRUE');
    if (status === 'locked' || status === 'inactive') where.push('is_active = FALSE');

    const q = (query.q ?? '').trim().toLowerCase();
    if (q) {
      where.push('(LOWER(username) LIKE ? OR LOWER(email) LIKE ? OR LOWER(display_name) LIKE ?)');
      const p = `%${q}%`;
      args.push(p, p, p);
    }

    const whereSql = where.join(' AND ');
    const countRow = await this.db.get<{ cnt: number | string }>(
      `SELECT COUNT(*) AS cnt FROM users WHERE ${whereSql}`,
      args
    );
    const total = Number(countRow?.cnt ?? 0);
    const rows = await this.db.all<DbUserRow>(
      `SELECT * FROM users WHERE ${whereSql} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
      [...args, query.size, (query.page - 1) * query.size]
    );
    return buildPageResponse(rows.map(toPublicUser), query.page, query.size, total);
  }

  async createUser(input: CreateUserInput, actor: AdminActor) {
    const username = input.username.toLowerCase();
    const email = input.email.toLowerCase();
    const dup = await this.db.get(
      'SELECT id FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?',
      [username, email]
    );
    if (dup) {
      throw new AppError(409, 'DUPLICATE_ACCOUNT', 'Email hoặc username đã tồn tại.');
    }
    const now = new Date().toISOString();
    const hash = bcrypt.hashSync(input.password, 10);
    const inserted = await this.db.run(
      `INSERT INTO users (username, email, password_hash, display_name, bio, role, is_active, is_deleted, token_version, created_at, updated_at)
       VALUES (?, ?, ?, ?, '', ?, TRUE, FALSE, 1, ?, ?)`,
      [username, email, hash, sanitizePlainText(input.displayName, 120), input.role, now, now]
    );
    const user = (await this.db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [
      inserted.lastInsertRowid,
    ]))!;
    await this.audit(actor, 'ADMIN_USER_CREATE', 'USER', Number(user.id), {
      username: user.username,
      role: user.role,
    });
    return toPublicUser(user);
  }

  async updateUserStatus(
    id: number,
    isActive: boolean,
    reason: string | undefined,
    actor: AdminActor
  ) {
    const target = await this.getActiveUserOrThrow(id);
    if (!isActive && Number(target.id) === actor.id) {
      throw new AppError(
        400,
        'SELF_LOCK_FORBIDDEN',
        'Không thể tự khóa tài khoản ADMIN đang đăng nhập.'
      );
    }
    if (
      !isActive &&
      target.role === 'ADMIN' &&
      toBool(target.is_active) &&
      (await this.countActiveAdmins()) <= 1
    ) {
      throw new AppError(
        409,
        'LAST_ADMIN_PROTECTED',
        'Không thể khóa ADMIN hoạt động cuối cùng của hệ thống.'
      );
    }

    const now = new Date().toISOString();
    if (isActive) {
      await this.db.run(
        `UPDATE users
         SET is_active = TRUE, token_version = token_version + 1,
             failed_login_attempts = 0, locked_until = NULL, updated_at = ?
         WHERE id = ?`,
        [now, id]
      );
    } else {
      await this.db.run(
        `UPDATE users
         SET is_active = FALSE, token_version = token_version + 1, updated_at = ?
         WHERE id = ?`,
        [now, id]
      );
    }
    const updated = (await this.db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [id]))!;
    await this.audit(actor, isActive ? 'ADMIN_USER_UNLOCK' : 'ADMIN_USER_LOCK', 'USER', id, {
      reason: sanitizePlainText(reason ?? '', 300),
    });
    return toPublicUser(updated);
  }

  async updateUserRole(id: number, role: UserRole, actor: AdminActor) {
    const target = await this.getActiveUserOrThrow(id);
    if (Number(target.id) === actor.id && role !== 'ADMIN') {
      throw new AppError(400, 'SELF_DEMOTE_FORBIDDEN', 'Không thể tự hạ quyền của chính mình.');
    }
    if (
      target.role === 'ADMIN' &&
      toBool(target.is_active) &&
      role !== 'ADMIN' &&
      (await this.countActiveAdmins()) <= 1
    ) {
      throw new AppError(
        409,
        'LAST_ADMIN_PROTECTED',
        'Không thể hạ quyền ADMIN hoạt động cuối cùng của hệ thống.'
      );
    }

    const now = new Date().toISOString();
    await this.db.run(
      'UPDATE users SET role = ?, token_version = token_version + 1, updated_at = ? WHERE id = ?',
      [role, now, id]
    );
    const updated = (await this.db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [id]))!;
    await this.audit(actor, 'ADMIN_ROLE_UPDATE', 'USER', id, {
      previousRole: target.role,
      newRole: role,
    });
    return toPublicUser(updated);
  }

  async resetUserPassword(id: number, newPassword: string | undefined, actor: AdminActor) {
    const target = await this.getActiveUserOrThrow(id);
    const temporaryPassword =
      newPassword || `Tmp@${crypto.randomBytes(6).toString('base64url')}9!`;
    const hash = bcrypt.hashSync(temporaryPassword, 10);
    const now = new Date().toISOString();
    await this.db.run(
      `UPDATE users
       SET password_hash = ?, token_version = token_version + 1,
           failed_login_attempts = 0, locked_until = NULL, updated_at = ?
       WHERE id = ?`,
      [hash, now, id]
    );
    const updated = (await this.db.get<DbUserRow>('SELECT * FROM users WHERE id = ?', [id]))!;
    await this.audit(actor, 'ADMIN_RESET_PASSWORD', 'USER', id, {
      targetUsername: target.username,
    });
    return { user: toPublicUser(updated), temporaryPassword };
  }

  async deleteUser(id: number, actor: AdminActor): Promise<void> {
    const target = await this.getActiveUserOrThrow(id);
    if (Number(target.id) === actor.id) {
      throw new AppError(
        400,
        'SELF_DELETE_FORBIDDEN',
        'Không thể tự xóa tài khoản ADMIN đang đăng nhập.'
      );
    }
    if (
      target.role === 'ADMIN' &&
      toBool(target.is_active) &&
      (await this.countActiveAdmins()) <= 1
    ) {
      throw new AppError(
        409,
        'LAST_ADMIN_PROTECTED',
        'Không thể xóa ADMIN hoạt động cuối cùng của hệ thống.'
      );
    }

    const now = new Date().toISOString();
    await this.db.run(
      'UPDATE users SET is_deleted = TRUE, is_active = FALSE, deleted_at = ?, token_version = token_version + 1, updated_at = ? WHERE id = ?',
      [now, now, id]
    );
    await this.audit(actor, 'ADMIN_USER_DELETE', 'USER', id, {
      targetUsername: target.username,
    });
  }

  async listSources() {
    const rows = await this.db.all<SourceConfigRow>('SELECT * FROM source_configs ORDER BY id ASC');
    return rows.map((s) => this.toSourceDto(s));
  }

  async updateSource(rawId: string, input: UpdateSourceInput, actor: AdminActor) {
    const id = rawId.toUpperCase();
    const existing = await this.db.get<SourceConfigRow>('SELECT * FROM source_configs WHERE id = ?', [
      id,
    ]);
    if (!existing) {
      throw new AppError(404, 'SOURCE_NOT_FOUND', `Không tìm thấy nguồn CTI "${id}".`);
    }
    const now = new Date().toISOString();
    await this.db.run(
      `UPDATE source_configs SET enabled = ?, mode = ?, timeout_ms = ?, cache_ttl_sec = ?, updated_at = ?
       WHERE id = ?`,
      [input.enabled, input.mode, input.timeoutMs, input.cacheTtlSec, now, id]
    );
    const updated = (await this.db.get<SourceConfigRow>('SELECT * FROM source_configs WHERE id = ?', [
      id,
    ]))!;
    await this.audit(actor, 'ADMIN_SOURCE_UPDATE', 'SOURCE', id, {
      enabled: input.enabled,
      mode: input.mode,
      timeoutMs: input.timeoutMs,
      cacheTtlSec: input.cacheTtlSec,
    });
    return this.toSourceDto(updated);
  }

  async listAuditLogs(query: ListAuditLogsQuery) {
    const where: string[] = ['1=1'];
    const args: unknown[] = [];

    if (query.action && query.action.trim()) {
      where.push('UPPER(action) = ?');
      args.push(query.action.trim().toUpperCase());
    }
    if (query.status && ['SUCCESS', 'FAILED'].includes(query.status.toUpperCase())) {
      where.push('status = ?');
      args.push(query.status.toUpperCase());
    }
    if (query.actor && query.actor.trim()) {
      where.push('LOWER(actor_username) LIKE ?');
      args.push(`%${query.actor.trim().toLowerCase()}%`);
    }
    if (query.q && query.q.trim()) {
      const p = `%${query.q.trim().toLowerCase()}%`;
      where.push(
        '(LOWER(action) LIKE ? OR LOWER(actor_username) LIKE ? OR LOWER(details) LIKE ? OR LOWER(target_id) LIKE ?)'
      );
      args.push(p, p, p, p);
    }
    if (query.from && query.from.trim()) {
      where.push('created_at >= ?');
      args.push(query.from.trim());
    }
    if (query.to && query.to.trim()) {
      where.push('created_at <= ?');
      args.push(query.to.trim());
    }

    const whereSql = where.join(' AND ');
    const countRow = await this.db.get<{ cnt: number | string }>(
      `SELECT COUNT(*) AS cnt FROM audit_logs WHERE ${whereSql}`,
      args
    );
    const total = Number(countRow?.cnt ?? 0);
    const rows = await this.db.all<any>(
      `SELECT id, actor_id AS "actorId", actor_username AS "actorUsername", action,
              target_type AS "targetType", target_id AS "targetId", status,
              ip_address AS "ipAddress", correlation_id AS "correlationId", details,
              created_at AS "createdAt"
       FROM audit_logs
       WHERE ${whereSql}
       ORDER BY created_at DESC, id DESC
       LIMIT ? OFFSET ?`,
      [...args, query.size, (query.page - 1) * query.size]
    );
    const normalized = rows.map((r) => ({
      ...r,
      id: Number(r.id),
      actorId: r.actorId === null || r.actorId === undefined ? null : Number(r.actorId),
      createdAt: toIsoString(r.createdAt),
    }));
    return buildPageResponse(normalized, query.page, query.size, total);
  }

  async getAlertConfig() {
    return toAlertConfigDto(await this.getOrInitAlertConfig());
  }

  async updateAlertConfig(input: AlertConfigInput, actor: AdminActor) {
    const existing = await this.getOrInitAlertConfig();
    const webhookUrl = (input.webhookUrl ?? '').trim();

    if (webhookUrl) {
      assertSafeWebhookUrl(webhookUrl);
    } else if (input.webhookEnabled) {
      throw new AppError(
        400,
        'INVALID_WEBHOOK_URL',
        'Phải cung cấp Webhook URL khi bật kênh Webhook.'
      );
    }

    const nextSecret =
      input.webhookSecret !== undefined && input.webhookSecret.trim() !== ''
        ? input.webhookSecret.trim()
        : existing.webhook_secret;
    const nextBotToken =
      input.telegramBotToken !== undefined && input.telegramBotToken.trim() !== ''
        ? input.telegramBotToken.trim()
        : existing.telegram_bot_token;

    const now = new Date().toISOString();
    await this.db.run(
      `UPDATE alert_config
       SET webhook_enabled = ?, webhook_url = ?, webhook_secret = ?,
           telegram_enabled = ?, telegram_bot_token = ?, telegram_chat_id = ?, updated_at = ?
       WHERE id = 1`,
      [
        input.webhookEnabled,
        webhookUrl,
        nextSecret,
        input.telegramEnabled,
        nextBotToken,
        sanitizePlainText(input.telegramChatId ?? '', 120),
        now,
      ]
    );
    await this.audit(actor, 'ADMIN_ALERTS_UPDATE', 'ALERT_CONFIG', 1, {
      webhookEnabled: input.webhookEnabled,
      telegramEnabled: input.telegramEnabled,
    });
    return toAlertConfigDto(await this.getOrInitAlertConfig());
  }

  async testAlertChannel(channel: 'webhook' | 'telegram'): Promise<{ ok: boolean; message: string }> {
    const cfg = await this.getOrInitAlertConfig();

    if (channel === 'webhook') {
      if (!cfg.webhook_url) {
        throw new AppError(400, 'WEBHOOK_NOT_CONFIGURED', 'Chưa cấu hình Webhook URL.');
      }
      const safeUrl = assertSafeWebhookUrl(cfg.webhook_url);
      return {
        ok: true,
        message: `Đã kiểm thử cấu hình Webhook an toàn tới ${safeUrl.origin} (Lab mock — không gửi gói thật).`,
      };
    }

    if (!cfg.telegram_bot_token || !cfg.telegram_chat_id) {
      throw new AppError(
        400,
        'TELEGRAM_NOT_CONFIGURED',
        'Chưa cấu hình Telegram Bot Token / Chat ID.'
      );
    }
    return {
      ok: true,
      message: `Đã kiểm thử cấu hình Telegram tới chatId ${cfg.telegram_chat_id} (Lab mock).`,
    };
  }
}
