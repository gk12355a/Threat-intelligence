import { QueryExecutor } from '../db/types';
import { logger, redactSecrets } from './logger';

export interface AuditEntry {
  actorId?: number | null;
  actorUsername?: string;
  action: string;
  targetType?: string;
  targetId?: string | number;
  status: 'SUCCESS' | 'FAILED';
  ipAddress?: string;
  correlationId?: string;
  details?: string | Record<string, unknown>;
}

export function logAudit(db: QueryExecutor, entry: AuditEntry): void {
  try {
    let serializedDetails = '';
    if (typeof entry.details === 'string') {
      serializedDetails = String(redactSecrets(entry.details));
    } else if (entry.details) {
      serializedDetails = JSON.stringify(redactSecrets(entry.details));
    }
    db.run(
      `INSERT INTO audit_logs
       (actor_id, actor_username, action, target_type, target_id, status, ip_address, correlation_id, details, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        entry.actorId ?? null,
        entry.actorUsername ?? 'anonymous',
        entry.action,
        entry.targetType ?? '',
        entry.targetId !== undefined ? String(entry.targetId) : '',
        entry.status,
        entry.ipAddress ?? '',
        entry.correlationId ?? '',
        serializedDetails.slice(0, 2000),
        new Date().toISOString(),
      ]
    );
  } catch (err) {
    logger.error('Failed to write audit log', {
      action: entry.action,
      error: err instanceof Error ? err.message : String(err),
    });
  }
}
