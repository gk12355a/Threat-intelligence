# Hướng dẫn chuyển đổi hạ tầng SentinelCTI (SQLite/Memory ⇄ PostgreSQL + Redis + RabbitMQ)

SentinelCTI áp dụng kiến trúc **DIP/LSP/OCP Adapter**, cho phép chuyển đổi giữa chế độ local zero-infra và hạ tầng production/cloud chỉ bằng cách đổi biến môi trường trong `.env` (không cần sửa code).

> [!IMPORTANT]
> Ứng dụng áp dụng **fail-fast**:
> - `DB_DRIVER=postgres` yêu cầu `DATABASE_URL` hoặc đầy đủ `POSTGRES_HOST`, `POSTGRES_DB`, `POSTGRES_USER`.
> - `CACHE_DRIVER=redis` yêu cầu `REDIS_URL`.
> - `BROKER_DRIVER=rabbitmq` yêu cầu `RABBITMQ_URL`.
> - `NODE_ENV=production` yêu cầu `JWT_SECRET` dài tối thiểu 32 ký tự.

---

## 1. Chế độ Local Zero-Infra (SQLite + In-Memory)

Dùng cho lập trình nhanh và chạy CI không cần Docker.

```env
NODE_ENV=development
PORT=8080
JWT_SECRET=replace-with-at-least-32-random-characters-secret-key

DB_DRIVER=sqlite
SQLITE_PATH=./data/sentinelcti.db

CACHE_DRIVER=memory
BROKER_DRIVER=memory
```

Chạy kiểm tra & khởi động:
```powershell
cd backend
npm run build
npm run infra:verify
npm start
```

---

## 2. Chế độ Docker Compose 5 Container (PostgreSQL 16 + Redis 7 + RabbitMQ 3)

File `docker-compose.yml` đã đặt mặc định `DB_DRIVER=postgres`, `CACHE_DRIVER=redis`, `BROKER_DRIVER=rabbitmq`, đồng thời tự mount schema `V1__init.sql`, `V2__seed_lab.sql`, `V3__indexes_perf.sql` và thư mục `/app/db/postgres`.

Tạo file `.env` ở thư mục gốc:
```env
JWT_SECRET=replace-with-a-very-strong-random-32plus-char-secret
POSTGRES_DB=sentinelcti
POSTGRES_USER=sentinel
POSTGRES_PASSWORD=sentinel_lab_pass
DB_DRIVER=postgres
CACHE_DRIVER=redis
BROKER_DRIVER=rabbitmq
```

Khởi chạy:
```powershell
docker compose up -d --build
docker compose ps
```

Nếu muốn chạy **backend trên máy host** kết nối vào 3 container DB/Redis/RabbitMQ:
```env
DB_DRIVER=postgres
POSTGRES_HOST=127.0.0.1
POSTGRES_PORT=5432
POSTGRES_DB=sentinelcti
POSTGRES_USER=sentinel
POSTGRES_PASSWORD=sentinel_lab_pass
POSTGRES_SSL=false
DB_POOL_MAX=10

CACHE_DRIVER=redis
REDIS_URL=redis://127.0.0.1:6379
REDIS_KEY_PREFIX=sentinelcti:

BROKER_DRIVER=rabbitmq
RABBITMQ_URL=amqp://sentinel:sentinel_lab_pass@127.0.0.1:5672
RABBITMQ_EXCHANGE=sentinel.direct
RABBITMQ_DLX=sentinel.dlx
RABBITMQ_DLQ=sentinel.dlq
```

Giao diện quản trị RabbitMQ Management UI: `http://localhost:15672` (`sentinel` / `sentinel_lab_pass`).

---

## 3. Chế độ Managed Cloud (Neon/Supabase + Upstash/Redis Cloud + CloudAMQP)

Copy đoạn cấu hình sau vào `backend/.env` (hoặc cấu hình Environment Variables trên Render / Railway / Fly.io):

```env
NODE_ENV=production
PORT=8080
TRUST_PROXY=true
JWT_SECRET=<secret-ngau-nhien-toi-thieu-32-ky-tu>
CORS_ALLOWED_ORIGINS=https://your-frontend.example.com

# PostgreSQL Managed (Neon / Supabase / RDS)
# DATABASE_URL luôn được ưu tiên nếu đặt đồng thời với POSTGRES_HOST.
DB_DRIVER=postgres
DATABASE_URL=postgresql://USER:PASSWORD@ep-your-project.region.aws.neon.tech/sentinelcti?sslmode=require
POSTGRES_SSL=true
DB_POOL_MAX=10

# Redis Managed (Upstash / Redis Cloud — dùng rediss:// cho TLS)
CACHE_DRIVER=redis
REDIS_URL=rediss://default:YOUR_PASSWORD@your-instance.upstash.io:6379
REDIS_KEY_PREFIX=sentinelcti:

# RabbitMQ Managed (CloudAMQP — dùng amqps:// cho TLS)
BROKER_DRIVER=rabbitmq
RABBITMQ_URL=amqps://USER:PASSWORD@hostname.cloudamqp.com/VHOST
RABBITMQ_EXCHANGE=sentinel.direct
RABBITMQ_DLX=sentinel.dlx
RABBITMQ_DLQ=sentinel.dlq

# Ghi chú: KAFKA_BROKERS hiện được giữ làm adapter tương lai (fallback memory).
```

> [!NOTE]
> Khi `DB_DRIVER=postgres`, backend tự động chạy idempotent các file `db/postgres/V1__init.sql`, `V3__indexes_perf.sql`, `V2__seed_lab.sql` và seed tài khoản/IOC mẫu nếu bảng `users` đang trống.

---

## 4. Lệnh kiểm tra kết nối (`infra:verify`)

Chạy CLI kiểm tra trực tiếp trước khi bật server production:

```powershell
cd backend
npm run build
npm run infra:verify
```

CLI sẽ lần lượt kiểm tra:
1. **Database**: `SELECT 1` + đo độ trễ (`latencyMs`).
2. **Cache / RateLimiter**: `PING` + ghi/đọc/xóa khóa probe tạm có TTL (`SET/GET/DEL`).
3. **Message Broker**: `assertExchange(RABBITMQ_EXCHANGE)` + `checkQueue(RABBITMQ_DLQ)`.

Exit code `0` khi mọi thành phần `[PASS]`; exit code `1` kèm gợi ý xử lý cụ thể khi có thành phần `[FAIL]`.

---

## 5. Checklist nghiệm thu khi chuyển hạ tầng

- [ ] `npm run infra:verify` trả về `[PASS]` cho cả Database, Cache/RateLimiter, Message Broker.
- [ ] `GET /api/health` trả về HTTP `200`, `status: "UP"`, đúng driver (`postgres (pg)`, `redis (ioredis)`, `redis-lua-sliding-window`, `rabbitmq (amqplib)`).
- [ ] Đăng nhập thành công với tài khoản seed (`admin@cti.local` / `Admin@123!`) — nhớ đổi mật khẩu trên môi trường cloud.
- [ ] `GET /api/dashboard/summary?days=30` hiển thị đầy đủ `trendSeries` (`TO_CHAR`) và `topSources` (`jsonb_array_elements`).
- [ ] Tra cứu IOC 2 lần liên tiếp: lần 1 `cacheHit: false`, lần 2 `cacheHit: true` (lưu trên Redis).
- [ ] Gửi quá `RATE_LIMIT_MAX_IP` trả về HTTP `429` kèm header `Retry-After` (Redis Lua Sliding Window).
- [ ] Tạo Bulk Job CSV / Trigger Feed chạy async qua RabbitMQ; mô phỏng DLQ (`POST /api/admin/queues/dlq/simulate`) và requeue hoạt động bình thường.
- [ ] Đảm bảo tắt server bằng `SIGTERM`/`SIGINT` để đóng pool `pg`, kết nối `ioredis` và channel `amqplib` sạch sẽ.
