## Tóm tắt thay đổi
- Epic / User Story / Task ID: <!-- VD: E1 / US-01..US-09 -->
- Loại thay đổi: `[ ] Feature` `[ ] Bugfix` `[ ] Security` `[ ] Docs/CI`

## Giải pháp thay thế tạm thời (nếu có)
- <!-- Ghi rõ nếu dùng SQLite / In-Memory Cache / In-Memory Queue thay PostgreSQL / Redis / RabbitMQ / Kafka -->

## Checklist GitHub Flow & Bảo mật
- [ ] Nhánh tạo từ `main` (`feature/*` hoặc `bugfix/*`)
- [ ] Không commit `.env`, secret, API key, JWT secret, file `.db`
- [ ] `npm run build` và `npm test` pass cho cả Backend & Frontend
- [ ] Kiểm tra RBAC, input validation, SSRF, XSS, SQLi, CSV Formula Injection
- [ ] Đã kiểm thử luồng người dùng thực tế liên quan
