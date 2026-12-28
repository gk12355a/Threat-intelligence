import { AsyncDbClient } from '../adapters/db/types';
import { DbClient } from './types';

/**
 * Mirrors db/postgres/V1__init.sql in SQLite syntax for zero-infra local dev & automated testing.
 */
export const SQLITE_SCHEMA_SQL = `
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      display_name TEXT NOT NULL,
      bio TEXT NOT NULL DEFAULT '',
      role TEXT NOT NULL CHECK (role IN ('USER','ANALYST','ADMIN')) DEFAULT 'USER',
      is_active INTEGER NOT NULL DEFAULT 1,
      is_deleted INTEGER NOT NULL DEFAULT 0,
      token_version INTEGER NOT NULL DEFAULT 1,
      failed_login_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      last_login_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      deleted_at TEXT
    );

    CREATE TABLE IF NOT EXISTS api_keys (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      key_prefix TEXT NOT NULL,
      key_hash TEXT NOT NULL UNIQUE,
      is_revoked INTEGER NOT NULL DEFAULT 0,
      last_used_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS iocs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      value TEXT NOT NULL,
      defanged_value TEXT NOT NULL,
      type TEXT NOT NULL CHECK (type IN ('IPV4','IPV6','DOMAIN','URL','MD5','SHA1','SHA256')),
      risk_score INTEGER,
      verdict TEXT NOT NULL CHECK (verdict IN ('MALICIOUS','SUSPICIOUS','BENIGN','UNKNOWN')) DEFAULT 'UNKNOWN',
      confidence TEXT NOT NULL CHECK (confidence IN ('HIGH','MEDIUM','LOW','NONE')) DEFAULT 'NONE',
      has_any_verdict INTEGER NOT NULL DEFAULT 0,
      summary TEXT NOT NULL DEFAULT '',
      data_mode TEXT NOT NULL DEFAULT 'MOCK',
      sources_responded INTEGER NOT NULL DEFAULT 0,
      sources_total INTEGER NOT NULL DEFAULT 5,
      source_results_json TEXT NOT NULL DEFAULT '[]',
      score_breakdown_json TEXT NOT NULL DEFAULT '[]',
      first_seen TEXT NOT NULL,
      last_seen TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE (value, type)
    );
    CREATE INDEX IF NOT EXISTS idx_iocs_verdict ON iocs(verdict);
    CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type);
    CREATE INDEX IF NOT EXISTS idx_iocs_risk_score ON iocs(risk_score DESC);

    CREATE TABLE IF NOT EXISTS ioc_score_snapshots (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ioc_id INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
      risk_score INTEGER,
      verdict TEXT NOT NULL,
      sources_summary TEXT NOT NULL DEFAULT '',
      breakdown_json TEXT NOT NULL DEFAULT '[]',
      recorded_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS tags (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE
    );

    CREATE TABLE IF NOT EXISTS ioc_tags (
      ioc_id INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
      tag_id INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
      PRIMARY KEY (ioc_id, tag_id)
    );

    CREATE TABLE IF NOT EXISTS entities (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      type TEXT NOT NULL CHECK (type IN ('MALWARE','CAMPAIGN','ACTOR')),
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      aliases TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE (type, name)
    );

    CREATE TABLE IF NOT EXISTS mitre_techniques (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      tactic TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS ioc_mitre (
      ioc_id INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
      technique_id TEXT NOT NULL REFERENCES mitre_techniques(id) ON DELETE CASCADE,
      PRIMARY KEY (ioc_id, technique_id)
    );

    CREATE TABLE IF NOT EXISTS ioc_relations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ioc_id INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
      entity_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
      relation_type TEXT NOT NULL,
      confidence TEXT NOT NULL DEFAULT 'MEDIUM',
      source TEXT NOT NULL DEFAULT 'Analyst',
      created_at TEXT NOT NULL,
      UNIQUE (ioc_id, entity_id, relation_type)
    );

    CREATE TABLE IF NOT EXISTS lookup_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ioc_id INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
      query_value TEXT NOT NULL,
      ioc_type TEXT NOT NULL,
      verdict TEXT NOT NULL,
      risk_score INTEGER,
      cache_hit INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS bulk_jobs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      filename TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('PENDING','PROCESSING','PARTIAL','COMPLETED','FAILED')) DEFAULT 'PENDING',
      total_rows INTEGER NOT NULL DEFAULT 0,
      valid_rows INTEGER NOT NULL DEFAULT 0,
      duplicate_rows INTEGER NOT NULL DEFAULT 0,
      invalid_rows INTEGER NOT NULL DEFAULT 0,
      private_skipped_rows INTEGER NOT NULL DEFAULT 0,
      processed_count INTEGER NOT NULL DEFAULT 0,
      failed_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS bulk_job_items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      job_id INTEGER NOT NULL REFERENCES bulk_jobs(id) ON DELETE CASCADE,
      raw_value TEXT NOT NULL,
      normalized_value TEXT,
      defanged_value TEXT,
      ioc_type TEXT,
      note TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL CHECK (status IN ('PENDING','OK','ERROR','TIMEOUT','SKIPPED')) DEFAULT 'PENDING',
      ioc_id INTEGER REFERENCES iocs(id) ON DELETE SET NULL,
      risk_score INTEGER,
      verdict TEXT,
      sources_summary TEXT,
      error_message TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS cases (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      owner_id INTEGER NOT NULL REFERENCES users(id),
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      priority TEXT NOT NULL CHECK (priority IN ('LOW','MEDIUM','HIGH','CRITICAL')) DEFAULT 'MEDIUM',
      status TEXT NOT NULL CHECK (status IN ('OPEN','INVESTIGATING','CLOSED')) DEFAULT 'OPEN',
      is_deleted INTEGER NOT NULL DEFAULT 0,
      closed_at TEXT,
      deleted_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS case_iocs (
      case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
      ioc_id INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
      added_at TEXT NOT NULL,
      PRIMARY KEY (case_id, ioc_id)
    );

    CREATE TABLE IF NOT EXISTS case_notes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
      author_id INTEGER NOT NULL REFERENCES users(id),
      content TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS watchlist (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ioc_id INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
      score_delta_threshold INTEGER NOT NULL DEFAULT 20,
      notify_on_verdict_change INTEGER NOT NULL DEFAULT 1,
      last_score INTEGER,
      last_verdict TEXT,
      last_checked_at TEXT,
      created_at TEXT NOT NULL,
      UNIQUE (user_id, ioc_id)
    );

    CREATE TABLE IF NOT EXISTS notifications (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'INFO',
      ioc_id INTEGER REFERENCES iocs(id) ON DELETE SET NULL,
      is_read INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS source_configs (
      id TEXT PRIMARY KEY,
      display_name TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      mode TEXT NOT NULL CHECK (mode IN ('LIVE','MOCK')) DEFAULT 'MOCK',
      timeout_ms INTEGER NOT NULL DEFAULT 6000,
      cache_ttl_sec INTEGER NOT NULL DEFAULT 3600,
      weight REAL NOT NULL DEFAULT 0.20,
      env_key_name TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS feed_configs (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      source_type TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      cron_expression TEXT NOT NULL,
      last_run_at TEXT,
      last_status TEXT,
      last_new_count INTEGER NOT NULL DEFAULT 0,
      next_run_at TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS feed_runs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      feed_id TEXT NOT NULL REFERENCES feed_configs(id) ON DELETE CASCADE,
      status TEXT NOT NULL CHECK (status IN ('QUEUED','RUNNING','SUCCESS','PARTIAL','FAILED')),
      new_count INTEGER NOT NULL DEFAULT 0,
      duplicate_count INTEGER NOT NULL DEFAULT 0,
      error_count INTEGER NOT NULL DEFAULT 0,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      error_summary TEXT,
      started_at TEXT NOT NULL,
      finished_at TEXT
    );

    CREATE TABLE IF NOT EXISTS alert_config (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      webhook_enabled INTEGER NOT NULL DEFAULT 0,
      webhook_url TEXT NOT NULL DEFAULT '',
      webhook_secret TEXT NOT NULL DEFAULT '',
      telegram_enabled INTEGER NOT NULL DEFAULT 0,
      telegram_bot_token TEXT NOT NULL DEFAULT '',
      telegram_chat_id TEXT NOT NULL DEFAULT '',
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      actor_username TEXT NOT NULL DEFAULT 'system',
      action TEXT NOT NULL,
      target_type TEXT NOT NULL DEFAULT '',
      target_id TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL CHECK (status IN ('SUCCESS','FAILED')),
      ip_address TEXT NOT NULL DEFAULT '',
      correlation_id TEXT NOT NULL DEFAULT '',
      details TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);

    -- Composite & covering performance indexes (mirrored in db/postgres/V3__indexes_perf.sql)
    CREATE INDEX IF NOT EXISTS idx_iocs_updated_at ON iocs(updated_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_iocs_created_at ON iocs(created_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_iocs_risk_updated ON iocs(risk_score DESC, updated_at DESC);
    CREATE INDEX IF NOT EXISTS idx_ioc_tags_ioc_id ON ioc_tags(ioc_id);
    CREATE INDEX IF NOT EXISTS idx_ioc_tags_tag_id ON ioc_tags(tag_id);
    CREATE INDEX IF NOT EXISTS idx_ioc_mitre_ioc_id ON ioc_mitre(ioc_id);
    CREATE INDEX IF NOT EXISTS idx_ioc_mitre_tech_id ON ioc_mitre(technique_id);
    CREATE INDEX IF NOT EXISTS idx_ioc_relations_ioc_id ON ioc_relations(ioc_id);
    CREATE INDEX IF NOT EXISTS idx_ioc_relations_entity_id ON ioc_relations(entity_id);
    CREATE INDEX IF NOT EXISTS idx_score_snapshots_ioc_recorded ON ioc_score_snapshots(ioc_id, recorded_at ASC, id ASC);
    CREATE INDEX IF NOT EXISTS idx_lookup_history_user_created ON lookup_history(user_id, created_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_lookup_history_created ON lookup_history(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_bulk_jobs_user_created ON bulk_jobs(user_id, created_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_bulk_job_items_job_status ON bulk_job_items(job_id, status);
    CREATE INDEX IF NOT EXISTS idx_cases_active_updated ON cases(is_deleted, status, updated_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_case_iocs_case_id ON case_iocs(case_id);
    CREATE INDEX IF NOT EXISTS idx_case_notes_case_created ON case_notes(case_id, created_at ASC, id ASC);
    CREATE INDEX IF NOT EXISTS idx_watchlist_user_created ON watchlist(user_id, created_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_notifications_user_read_created ON notifications(user_id, is_read, created_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_feed_runs_feed_started ON feed_runs(feed_id, started_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_audit_logs_action_status_created ON audit_logs(action, status, created_at DESC, id DESC);
  `;

export function runMigrations(db: DbClient): void {
  db.exec(SQLITE_SCHEMA_SQL);
}

export async function runMigrationsAsync(db: AsyncDbClient): Promise<void> {
  if (db.dialect === 'postgres' && typeof db.runMigrations === 'function') {
    await db.runMigrations();
    return;
  }
  await db.exec(SQLITE_SCHEMA_SQL);
}
