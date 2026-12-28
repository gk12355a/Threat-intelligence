# SentinelCTI — Cyber Threat Intelligence Platform

Nền tảng **Cyber Threat Intelligence (CTI)** hoàn chỉnh từ Backend đến Frontend, bám sát toàn bộ **12 Epics / 81 User Stories / 53 Test Cases / NFR & OWASP Security** và tuân thủ quy trình **GitHub Flow**.

> **Lưu ý về môi trường hiện tại (Giải pháp thay thế tạm thời không cần cài đặt nặng):**
> Máy hiện tại chỉ có `Node.js v24` + `npm` + `Git` (chưa cài Java/Maven/Docker/PostgreSQL/Redis/RabbitMQ/Kafka). Do đó:
> - **Backend** được xây dựng bằng **Node.js 24 + Express + TypeScript** (kiến trúc Modular Monolith với Interface Adapter sẵn sàng đổi sang PostgreSQL / Redis / RabbitMQ / Kafka).
> - **PostgreSQL → SQLite nhúng (`node:sqlite`)** (kèm sẵn schema chuẩn PostgreSQL tại `db/postgres/V1__init.sql` và `docker-compose.yml`).
> - **Redis Cache & Rate Limit → In-Memory LRU TTL Cache + Sliding Window Rate Limiter** (tự động chuyển sang Redis khi có `REDIS_URL`).
> - **RabbitMQ / Kafka → In-Memory Async Queue + Exponential Retry + Idempotency + Dead-Letter Queue (DLQ)** (sẵn sàng cắm RabbitMQ/Kafka khi có broker).
> - **Frontend** dùng **React + Vite + TypeScript + Tailwind CSS + Lucide + Recharts**.

## Tài khoản Demo (Lab Seed)
| Vai trò | Email | Mật khẩu |
|---|---|---|
| **ADMIN** | `admin@cti.local` | `Admin@123!` |
| **ANALYST** | `analyst@cti.local` | `Analyst@123!` |
| **ANALYST #2** | `analyst2@cti.local` | `Analyst2@123!` |
| **USER (Learner)** | `learner@cti.local` | `Learner@123!` |

## Chạy nhanh (không cần Docker)
```powershell
# 1. Backend (cổng 8080)
cd backend
Copy-Item ..\.env.example .env  # đặt JWT_SECRET >= 32 ký tự
npm install
npm run dev

# 2. Frontend (cổng 5173)
cd frontend
npm install
npm run dev
```
Hoặc khi có Docker: `docker compose up -d` (đúng 5 container theo ngân sách RAM ≤ 2.7 GB).

## Kiểm thử & CI
```powershell
cd backend; npm run typecheck; npm run build; npm test
cd frontend; npm run typecheck; npm run build
```

## Quy trình GitHub Flow
Xem [CONTRIBUTING.md](CONTRIBUTING.md). Nhánh `main` luôn ổn định; mọi tính năng/sửa lỗi đi qua nhánh `feature/*` hoặc `bugfix/*` và merge lại về `main` sau khi review & pass test.
