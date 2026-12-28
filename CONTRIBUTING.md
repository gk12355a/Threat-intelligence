# GitHub Flow Guide — SentinelCTI

Dự án tuân thủ chặt chẽ **GitHub Flow** (như tài liệu quy trình nhóm):

1. **Nhánh chính `main`**: luôn ở trạng thái ổn định, build pass, test pass, sẵn sàng deploy.
2. **Nhánh hỗ trợ ngắn hạn**:
   - `feature/<ten-tinh-nang>`: phát triển tính năng mới từ `main`.
   - `bugfix/<ten-loi>`: sửa lỗi phát hiện trong QA/production từ `main`.
   - `docs/<ten-tai-lieu>`: cập nhật tài liệu, CI hoặc cấu hình.
3. **Quy trình 6 bước**:
   1. Tạo nhánh từ `main`: `git checkout main && git pull && git checkout -b feature/<scope>`
   2. Commit nhỏ, rõ nghĩa theo chuẩn Conventional Commits (`feat:`, `fix:`, `security:`, `test:`, `docs:`).
   3. Mở Pull Request (theo mẫu `.github/PULL_REQUEST_TEMPLATE.md`) để thảo luận & cross-review (Huy ↔ Huyền).
   4. Chạy review, automated test (`npm test`, `npm run build`) và sửa theo góp ý.
   5. Merge vào `main` bằng merge commit (`--no-ff`) hoặc squash merge sau khi duyệt.
   6. Deploy / smoke-test ngay sau khi merge vào `main`.

## Quy tắc bảo mật trước khi mở PR
- Không commit `.env`, API key, JWT secret hoặc file `.db`.
- Đảm bảo không làm yếu `PrivateIpGuard`, `CsvSafeWriter`, `token_version`, hoặc Last-Admin guard.
- Đảm bảo test case liên quan pass trên CI.
