# HANDOFF — SentinelCTI (Session Handoff Document)

> Tài liệu bàn giao theo chuẩn **Aibles v2 (Rule 12)** giúp thành viên nhóm hoặc agent tiếp theo tiếp tục phát triển ngay lập tức mà không mất ngữ cảnh.

## 1. Tiến độ hiện tại
- **Hoàn thành 100% phạm vi 12 Epics / 81 User Stories** từ Backend đến Frontend + Automated Tests + GitHub Flow CI + Real-User Browser QA + **SOLID Refactor + Zero N+1 + 21 Composite Indexes** + **nhánh tương lai `feature/infra-postgres-redis-rabbitmq`** sẵn sàng cắm PostgreSQL/Redis/RabbitMQ chỉ bằng `.env`.
- **GitHub Flow (`main` luôn xanh)**:
  - `297ae7f` — `main` initial scaffold (`.gitignore`, `.github/workflows/ci.yml`, `PULL_REQUEST_TEMPLATE.md`, `CONTRIBUTING.md`, `docker-compose.yml`, `db/postgres/V1__init.sql`, `docs/API_CONTRACT.md`).
  - `ed8ea0e` — Merge PR #1 (`feature/backend-platform` → `main`).
  - `96dec91` — Merge PR #2 (`feature/frontend-app` → `main`).
  - `0c49846` — Merge PR #3 (`bugfix/qa-defects` → `main`).
  - `da8470f` — Merge PR #4 (`docs/handoff` → `main`).
  - `77c985c` — Merge PR #5 (`feature/solid-and-db-optimization` → `main`): SOLID architecture + xóa sạch N+1 + 21 composite indexes (`db/postgres/V3__indexes_perf.sql`).
  - **Nhánh sẵn sàng cho tương lai (giữ riêng để dễ checkout)**: `feature/infra-postgres-redis-rabbitmq` (`71b1c49`) — tích hợp driver thật `pg`, `ioredis` (Lua sliding-window), `amqplib` (durable DLX/Retry/DLQ), CLI `npm run infra:verify`, và `docs/INFRA_SWITCH_GUIDE.md`.
- **Automated Verification**:
  - Nhánh `main`: Backend `typecheck` + `build` PASS, **`27/27` tests PASS** (18 security/functional + 9 SOLID & N+1 proof); Frontend `typecheck` + `build` PASS (`2,104 modules`).
  - Nhánh `feature/infra-postgres-redis-rabbitmq`: Backend `typecheck` + `build` PASS, **`35/35` tests PASS** (gồm 8 test adapter `pg`/`ioredis`/`amqplib` mocked), `npm run infra:verify` PASS.

## 1b. Tối ưu N+1 & SOLID đã áp dụng
- **Xóa toàn bộ N+1 SQL queries** (`backend/src/repositories/iocRepository.ts` batched `IN (...)` loaders + `ROW_NUMBER()` + chunking 400 params):
  - `GET /api/reports/export?format=stix`: **66 → `6` queries** (ở 500 IOC: `1,503` → `9` queries, giảm **167×**).
  - `GET /api/iocs?size=50`: **24 → `4` queries**.
  - `GET /api/dashboard/summary?days=30`: **28 → `12` queries**.
  - `GET /api/iocs/2/graph?depth=2`: **7 → `5` queries** (O(1) cố định).
  - `GET /api/entities` & `/api/cases`: thay correlated subquery bằng `LEFT JOIN` aggregate.
- **SOLID**: ISP (`QueryExecutor`, `TransactionRunner`, `SchemaExecutor`, `QueryObservable`), DIP (`container.ts` Composition Root + `IocRepository` injection), OCP (`ReportExportRegistry`, `RuleGeneratorRegistry`, driver factories), SRP (`AdminService` rút `routes/admin.ts` 651→230 dòng; `IocDetailPage.tsx` rút 1,016→356 dòng thành 7 component dưới `frontend/src/components/ioc/`).
- **Tài khoản Lab Demo** (đã seed idempotent):
  - `admin@cti.local` / `Admin@123!` (`ADMIN`)
  - `analyst@cti.local` / `Analyst@123!` (`ANALYST`)
  - `analyst2@cti.local` / `Analyst2@123!` (`ANALYST` — dùng kiểm thử ownership 403)
  - `learner@cti.local` / `Learner@123!` (`USER`)

## 2. Kiến trúc & Quyết định kỹ thuật
Do máy hiện tại chỉ có `Node.js v24.19.0`, `npm 11.17.0`, `Git` (chưa có Java/Maven, Docker, PostgreSQL, Redis, RabbitMQ, Kafka), hệ thống dùng **kiến trúc Modular Monolith + Pluggable Adapters** chạy ngay không cần hạ tầng ngoài:

| Thành phần mục tiêu | Giải pháp chạy ngay hiện tại | File nâng cấp / Adapter sẵn sàng |
|---|---|---|
| Spring Boot (Java) | Node.js 24 + Express + TypeScript | Giữ nguyên REST contract tại `docs/API_CONTRACT.md` |
| PostgreSQL 16 + Flyway | `node:sqlite` (`DatabaseSync`, WAL, FK ON) | `db/postgres/V1__init.sql` & `docker-compose.yml` |
| Redis Cache & Rate Limit | `InMemoryLruCache` + `SlidingWindowRateLimiter` (IP + `user_id`, HTTP `429` + `Retry-After`) | `backend/src/adapters/cache.ts`, `rateLimiter.ts` |
| RabbitMQ / Kafka + DLQ | `InMemoryAsyncBroker` (retry backoff, idempotency guard, DLQ inspect/requeue, simulate poison) | `backend/src/adapters/broker.ts` |
| Frontend | React + Vite + TS + Tailwind v3.4 + Recharts + Lucide | `frontend/Dockerfile` + `frontend/nginx.conf` |

## 3. Các lỗi phát hiện qua QA & đã khắc phục triệt để (PR #3)
1. **Extractor cắt cụt defanged URL**: `URL_RE` trong `backend/src/security/iocExtractor.ts` trước đây ngắt tại dấu `]` của `[.]` → sửa sang linear non-backtracking regex hỗ trợ `[.]`, `[:]`, `[at]`, `(.)`.
2. **Dashboard BarChart `Phân bố loại IOC` rỗng**: `backend/src/routes/dashboard.ts` trả field `cnt` thay vì `count` → chuẩn hóa `{ type, name, count }`.
3. **Truy cập trực tiếp / refresh `/api-keys` trả JSON 404**: `frontend/vite.config.ts` proxy prefix `'/api'` khớp nhầm `/api-keys` → đổi sang `'/api/'`.
4. **React `validateDOMNesting` (`<button>` trong `<button>`)**: tách `<GlossaryTooltip />` ra khỏi `<button>` ở `BulkJobDetailPage.tsx` và `IocListPage.tsx`.
5. **Cột `Cập nhật` bị cắt ở Dashboard (1106px)**, **banner partial-failure hiện nhầm cho IOC `UNKNOWN`**, và bổ sung `role="alert"` cho inline validation trên `LoginPage.tsx`.
6. **Đồng bộ Contract BE↔FE trước merge**: `Dashboard` (`topSources`, `topMalware`, `lookupsTrend`, `recentHighRisk`, `unreadAlerts`), `AdminFeedsPage` (metrics queue object + `newCount`/`duplicateCount`/`errorCount`/`durationMs`), `WatchlistPage` (`iocType`, `currentVerdict`), `BulkLookupPage`/`BulkJobDetailPage` (`validRows`, `processedCount`, `failedCount`, `OK`/`ERROR`/`TIMEOUT`), `ApiKeysPage` (`keyPrefix`, `isRevoked`).

## 4. Vấn đề tồn đọng & Lưu ý
- **1 cảnh báo npm audit transitive mức high** trong `backend/node_modules` (không chạy `npm audit fix --force` để giữ ổn định package đã pin). Nên rà soát định kỳ khi nâng cấp dependencies.
- **Môi trường LIVE provider**: Khi muốn chuyển nguồn CTI từ `MOCK` sang `LIVE`, điền các biến môi trường `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `URLHAUS_AUTH_KEY`, `THREATFOX_AUTH_KEY`, `MALWAREBAZAAR_AUTH_KEY` vào `backend/.env` rồi bật `LIVE` trong `/admin/sources`.
- **PostgreSQL / Redis / RabbitMQ / Kafka thật**: Hiện các adapter đang tự fallback về bộ nhớ/SQLite để demo offline. Khi cài Docker, chạy `docker compose up -d` và đấu driver client (`pg`, `ioredis`, `amqplib`/`kafkajs`) vào interface có sẵn trong `backend/src/adapters/`.

## 5. Bước tiếp theo ưu tiên (Next Steps)
1. Đẩy repository lên GitHub remote, bật Branch Protection cho `main` (bắt buộc PR review + `.github/workflows/ci.yml` xanh).
2. Cài đặt Docker Desktop → thay adapter thực tế (`pg`, `ioredis`, `amqplib` hoặc `kafkajs`) và kiểm thử `docker compose up -d` theo ngưỡng RAM ≤ 2.7 GB.
3. Bổ sung **Playwright E2E tests** tự động hóa toàn bộ 53 Test Cases trong CI.
4. Khi cần deploy production: tách secret vào Vault/Secret Manager, bật HTTPS/TLS reverse proxy và kiểm tra lại rate-limit phân tán trên Redis.
