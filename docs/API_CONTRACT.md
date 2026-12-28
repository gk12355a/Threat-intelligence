# SentinelCTI — Shared REST API Contract (`http://localhost:8080/api`)

All JSON responses use camelCase fields. Errors follow a consistent schema:
```json
{
  "error": "BAD_REQUEST",
  "message": "Mô tả lỗi thân thiện bằng tiếng Việt/Anh",
  "fieldErrors": { "email": "Email không hợp lệ" },
  "correlationId": "uuid",
  "timestamp": "2026-12-28T02:30:00.000Z"
}
```
Paginated endpoints return:
```json
{
  "items": [],
  "page": 1,
  "size": 20,
  "total": 42,
  "totalPages": 3
}
```
Auth header: `Authorization: Bearer <jwt>` OR `X-API-Key: <cti_key>`.
On `401`, FE clears session, shows toast, and redirects to `/login`.
On `429`, response includes `Retry-After` header (seconds).

## Health
- `GET /api/health` (public) -> `{ status: "UP", service: "SentinelCTI", timestamp, adapters: { database: { driver, status }, cache: { driver, status }, broker: { driver, status, dlqCount } }, memoryMb, uptimeSec }`

## Auth & Profile (E1: US-01..US-10)
- `POST /api/auth/register` `{ username, email, password, displayName? }` -> `201 { token, user }` (409 on duplicate)
- `POST /api/auth/login` `{ identifier, password }` (also accepts `email` alias) -> `200 { token, user }` (401 generic invalid credentials; 423 locked with `{ lockedUntil, remainingMinutes }`)
- `POST /api/auth/logout` -> `200 { ok: true }`
- `GET /api/auth/me` -> `200 User`
- `PUT /api/auth/profile` `{ displayName, bio }` -> `200 User` (sanitized)
- `POST /api/auth/change-password` `{ currentPassword, newPassword }` -> `200 { ok: true, token }` (increments `token_version`, revokes old JWTs!)
- `GET /api/api-keys` (ANALYST/ADMIN) -> `200 { items: ApiKey[] }` (no plaintext!)
- `POST /api/api-keys` (ANALYST/ADMIN) `{ name }` -> `201 { key: ApiKey, plaintextKey }` (shown ONCE!)
- `DELETE /api/api-keys/:id` (ANALYST/ADMIN) -> `200 { ok: true }`

User object: `{ id, username, email, displayName, bio, role: "USER"|"ANALYST"|"ADMIN", isActive, createdAt, lastLoginAt }`

## IOCs, Lookup, Normalization, Extraction (E2, E3, E4, E7, E8)
- `POST /api/iocs/lookup` `{ value, refresh?: boolean }` -> `200 IocDetail`
  - Rejects private/reserved IPs & URL hosts with `400` (`error: "PRIVATE_IP_BLOCKED"`).
  - Rejects bad schemes (`javascript:`, `file:`, `data:`), invalid hex lengths, binary file uploads (`400`).
  - Partial source failure still returns `200` with `sourceResults[]` containing statuses: `OK | NO_DATA | RATE_LIMITED | TIMEOUT | ERROR | NOT_APPLICABLE`.
  - When no source has verdict (`hasAnyVerdict === false`): `verdict = "UNKNOWN"`, `riskScore = null`.
- `POST /api/iocs/extract` `{ text }` -> `200 { count, items: [{ value, defanged, type, isPrivate, duplicateCount }] }` (`400` if > 100KB)
- `GET /api/iocs?page=1&size=20&sort=updated_desc|score_desc|score_asc|created_desc&q=&type=&verdict=&tag=&entityId=&mitre=&source=&from=&to=` -> `200 Page<IocSummary>`
- `GET /api/iocs/:id` -> `200 IocDetail`
- `GET /api/iocs/:id/score-history` -> `200 { items: ScoreSnapshot[] }`
- `POST /api/iocs/:id/tags` `{ name }` -> `201 { tags: Tag[] }`
- `DELETE /api/iocs/:id/tags/:tagId` -> `200 { tags: Tag[] }`
- `POST /api/iocs/:id/mitre` `{ techniqueId }` -> `201 { mitreTechniques: MitreTechnique[] }`
- `DELETE /api/iocs/:id/mitre/:techniqueId` -> `200 { mitreTechniques: MitreTechnique[] }`
- `POST /api/iocs/:id/relations` `{ entityId, relationType, confidence?, source? }` -> `201 { relations: IocRelation[] }`
- `DELETE /api/iocs/:id/relations/:relId` -> `200 { relations: IocRelation[] }`
- `GET /api/iocs/:id/graph?depth=1&maxNodes=50` -> `200 { nodes: GraphNode[], edges: GraphEdge[], truncated: boolean, appliedDepth: number, appliedMaxNodes: number }` (BE clamps `depth` to `[1,2]`, `maxNodes` to `[10,50]`)
- `GET /api/iocs/:id/rules?type=sigma|yara|snort` -> `200 { type, filename, content, warning }`

`IocDetail`:
```json
{
  "id": 1,
  "value": "evil.example.com",
  "defangedValue": "evil[.]example[.]com",
  "type": "DOMAIN",
  "riskScore": 86,
  "verdict": "MALICIOUS",
  "confidence": "HIGH",
  "hasAnyVerdict": true,
  "summary": "...",
  "dataMode": "MOCK",
  "cacheHit": false,
  "sourcesResponded": 4,
  "sourcesTotal": 5,
  "firstSeen": "...",
  "lastSeen": "...",
  "updatedAt": "...",
  "sourceResults": [
    {
      "source": "VIRUSTOTAL",
      "status": "OK",
      "mode": "MOCK",
      "cached": false,
      "verdict": "MALICIOUS",
      "confidence": 92,
      "signal": "42/72 engines malicious",
      "rawSummary": {},
      "checkedAt": "...",
      "latencyMs": 38
    }
  ],
  "scoreBreakdown": [
    {
      "source": "VIRUSTOTAL",
      "signal": "42/72 engines malicious",
      "weight": 0.35,
      "freshnessFactor": 0.98,
      "contribution": 31.5,
      "confidence": "HIGH",
      "checkedAt": "..."
    }
  ],
  "tags": [{ "id": 1, "name": "phishing" }],
  "mitreTechniques": [{ "id": "T1566", "name": "Phishing", "tactic": "Initial Access", "description": "..." }],
  "relations": [{ "id": 1, "entityId": 1, "entityName": "Emotet", "entityType": "MALWARE", "relationType": "delivers", "confidence": "HIGH", "source": "ThreatFox" }],
  "isWatched": false
}
```

## Entities & MITRE (E7)
- `GET /api/entities?type=MALWARE|CAMPAIGN|ACTOR&q=&page=1&size=20` -> `200 Page<Entity>`
- `GET /api/entities/:id` -> `200 Entity & { linkedIocs: IocSummary[] }`
- `POST /api/entities` (ANALYST/ADMIN) `{ type, name, description, aliases? }` -> `201 Entity`
- `PUT /api/entities/:id` (ANALYST/ADMIN) `{ type, name, description, aliases? }` -> `200 Entity`
- `DELETE /api/entities/:id` (ANALYST/ADMIN) -> `200 { ok: true }` (FK-safe cascade delete of relations)
- `GET /api/mitre?q=` -> `200 { items: MitreTechnique[] }`

## Bulk CSV Lookup (E5)
- `GET /api/bulk-jobs/template` -> `text/csv` attachment
- `POST /api/bulk-jobs` (multipart `file` OR JSON `{ filename?, items: string[], csvContent? }`) -> `201 { job, validationSummary: { total, valid, duplicate, invalid, privateSkipped } }`
  - Rejects `.exe/.dll/.bin/.zip/.js` or binary magic bytes or >5MB or >500 rows with `400`.
- `GET /api/bulk-jobs?page=1&size=20` -> `200 Page<BulkJob>`
- `GET /api/bulk-jobs/:id` -> `200 BulkJob` (owner or ADMIN)
- `GET /api/bulk-jobs/:id/items?page=1&size=20&status=&verdict=&q=` -> `200 Page<BulkJobItem>`
- `POST /api/bulk-jobs/:id/retry-failed` -> `200 { retriedCount, job }`
- `GET /api/bulk-jobs/:id/export` -> `text/csv` attachment (defanged + `CsvSafeWriter` escaped!)

## Cases & Rules (E9) — ANALYST / ADMIN
- `GET /api/cases?status=&priority=&q=&page=1&size=20` -> `200 Page<CaseItem>`
- `POST /api/cases` `{ title, description, priority }` -> `201 CaseItem`
- `GET /api/cases/:id` -> `200 CaseDetail` (includes `iocs[]` and `notes[]`)
- `PUT /api/cases/:id` `{ title?, description?, priority?, status? }` -> `200 CaseItem` (owner or ADMIN, else 403!)
- `DELETE /api/cases/:id` -> `200 { ok: true }` (soft-delete, owner or ADMIN, else 403!)
- `POST /api/cases/:id/iocs` `{ iocId }` -> `201 { ok: true }`
- `DELETE /api/cases/:id/iocs/:iocId` -> `200 { ok: true }`
- `POST /api/cases/:id/notes` `{ content }` -> `201 CaseNote` (XSS sanitized!)
- `PUT /api/cases/:id/notes/:noteId` `{ content }` -> `200 CaseNote`
- `DELETE /api/cases/:id/notes/:noteId` -> `200 { ok: true }`
- `GET /api/cases/:id/rules?type=sigma|yara|snort` -> `200 { type, filename, content, warning }`

## Watchlist & Notifications (E10)
- `GET /api/watchlist?page=1&size=20` -> `200 Page<WatchlistItem>`
- `POST /api/watchlist` `{ iocId, scoreDeltaThreshold?, notifyOnVerdictChange? }` -> `201 WatchlistItem`
- `PUT /api/watchlist/:iocId` `{ scoreDeltaThreshold, notifyOnVerdictChange }` -> `200 WatchlistItem`
- `DELETE /api/watchlist/:iocId` -> `200 { ok: true }`
- `POST /api/watchlist/check-now` -> `200 { checked, alertsCreated }`
- `GET /api/notifications?unreadOnly=false&page=1&size=20` -> `200 { items, unreadCount, page, size, total, totalPages }`
- `PUT /api/notifications/:id/read` -> `200 { ok: true }` (403 if other user or broadcast for non-admin!)
- `PUT /api/notifications/read-all` -> `200 { updated }`
- `DELETE /api/notifications/:id` -> `200 { ok: true }` (403 if other user or broadcast for non-admin!)

## Dashboard, History & Reports (E11)
- `GET /api/dashboard/summary?days=7|30` -> `200 DashboardSummary`
- `GET /api/history?page=1&size=20&type=&verdict=&q=&from=&to=` -> `200 Page<HistoryItem>` (current user only)
- `DELETE /api/history/:id` -> `200 { ok: true }`
- `DELETE /api/history` -> `200 { deleted }`
- `GET /api/reports/export?format=csv|json|stix&caseId=&type=&verdict=&q=` -> file download (`CsvSafeWriter` / JSON / STIX 2.1 bundle)

## Admin (E6, E10.69, E12) — ADMIN ONLY (403 otherwise)
- `GET /api/admin/users?q=&role=&status=&page=1&size=20` -> `200 Page<User>` (`is_deleted=0`)
- `POST /api/admin/users` `{ username, email, password, displayName, role }` -> `201 User`
- `PUT /api/admin/users/:id/status` `{ isActive, reason? }` -> `200 User` (guards self & last admin; increments `token_version`)
- `PUT /api/admin/users/:id/role` `{ role }` -> `200 User` (guards self & last admin; increments `token_version`)
- `POST /api/admin/users/:id/reset-password` `{ newPassword? }` -> `200 { user, temporaryPassword }` (shown ONCE; increments `token_version`)
- `DELETE /api/admin/users/:id` -> `200 { ok: true }` (soft-delete; guards self & last admin; increments `token_version`)
- `GET /api/admin/sources` -> `200 { items: SourceConfig[] }` (`hasApiKey: boolean`, NEVER returns key!)
- `PUT /api/admin/sources/:id` `{ enabled, mode, timeoutMs, cacheTtlSec }` -> `200 SourceConfig`
- `GET /api/admin/feeds` -> `200 { items: FeedConfig[] }`
- `PUT /api/admin/feeds/:id` `{ enabled, cronExpression }` -> `200 FeedConfig` (`400` on invalid cron!)
- `POST /api/admin/feeds/:id/trigger` -> `202 { queued: true, runId }`
- `GET /api/admin/feeds/:id/runs?page=1&size=20` -> `200 Page<FeedRun>`
- `GET /api/admin/queues/status` -> `200 { driver, queues, dlqCount, dlqMessages }`
- `POST /api/admin/queues/dlq/requeue` `{ messageId? }` -> `200 { requeuedCount }`
- `POST /api/admin/queues/dlq/simulate` -> `201 { simulated: true, messageId }` (for lab testing TC-FEED-02)
- `GET /api/admin/audit-logs?action=&status=&actor=&q=&from=&to=&page=1&size=20` -> `200 Page<AuditLog>`
- `GET /api/admin/alerts/config` -> `200 AlertConfig` (secrets masked, `hasWebhookSecret` / `hasTelegramToken` only)
- `PUT /api/admin/alerts/config` `{ webhookEnabled, webhookUrl?, webhookSecret?, telegramEnabled, telegramBotToken?, telegramChatId? }` -> `200 AlertConfig` (`PrivateIpGuard` on `webhookUrl`!)
- `POST /api/admin/alerts/test` `{ channel: "webhook"|"telegram" }` -> `200 { ok, message }` (`PrivateIpGuard` enforced!)
