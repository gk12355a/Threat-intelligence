-- SentinelCTI — PostgreSQL Seed Note
-- The runtime backend automatically seeds all demo accounts, 18+ MITRE ATT&CK techniques,
-- CTI entities (Malware/Campaign/Actor), realistic IOCs with breakdowns & score history,
-- sample cases, watchlist items, notifications, feeds, sources, and audit logs on startup
-- in backend/src/db/seed.ts (idempotent).
INSERT INTO alert_config (id, webhook_enabled, telegram_enabled)
VALUES (1, FALSE, FALSE)
ON CONFLICT (id) DO NOTHING;
