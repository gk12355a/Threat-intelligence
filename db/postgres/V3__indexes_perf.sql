-- SentinelCTI — Composite & Covering Performance Indexes (Flyway V3__indexes_perf.sql)
-- Mirrored by embedded SQLite migration in backend/src/db/migrations.ts.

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
