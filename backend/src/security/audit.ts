import { AsyncQueryExecutor } from '../adapters/db/types';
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

function buildAuditParams(entry: AuditEntry): unknown[] {
  let serializedDetails = '';
  if (typeof entry.details === 'string') {
    serializedDetails = String(redactSecrets(entry.details));
  } else if (entry.details) {
    serializedDetails = JSON.stringify(redactSecrets(entry.details));
  }
  return [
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
  ];
}

const INSERT_AUDIT_SQL = `INSERT INTO audit_logs
       (actor_id, actor_username, action, target_type, target_id, status, ip_address, correlation_id, details, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`;

export function logAudit(db: QueryExecutor, entry: AuditEntry): void {
  try {
    db.run(INSERT_AUDIT_SQL, buildAuditParams(entry));
  } catch (err) {
    logger.error('Failed to write audit log', {
      action: entry.action,
      error: err instanceof Error ? err.message : String(err),
    });
  }
}

export async function logAuditAsync(db: AsyncQueryExecutor, entry: AuditEntry): Promise<void> {
  try {
    await db.run(INSERT_AUDIT_SQL, buildAuditParams(entry));
  } catch (err) {
    logger.error('Failed to write audit log', {
      action: entry.action,
      error: err instanceof Error ? err.message : String(err),
    });
  }
}
