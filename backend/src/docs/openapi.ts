/**
 * Complete OpenAPI 3.0.3 specification for SentinelCTI REST API.
 * Mirrors docs/API_CONTRACT.md and all mounted route handlers (79 route operations).
 */

const errRef = (description: string) => ({
  description,
  content: {
    'application/json': {
      schema: { $ref: '#/components/schemas/ErrorResponse' },
    },
  },
});

const jsonBody = (schemaRef: string, example?: Record<string, unknown>) => ({
  required: true,
  content: {
    'application/json': {
      schema: { $ref: `#/components/schemas/${schemaRef}` },
      ...(example ? { example } : {}),
    },
  },
});

const idParam = (name = 'id', description = 'Resource ID') => ({
  name,
  in: 'path',
  required: true,
  description,
  schema: { type: 'integer', minimum: 1 },
});

const strParam = (name: string, description: string) => ({
  name,
  in: 'path',
  required: true,
  description,
  schema: { type: 'string' },
});

const qParam = (
  name: string,
  description: string,
  schema: Record<string, unknown> = { type: 'string' }
) => ({
  name,
  in: 'query',
  required: false,
  description,
  schema,
});

const pageParams = [
  qParam('page', 'Trang hiện tại (>=1)', { type: 'integer', default: 1 }),
  qParam('size', 'Số phần tử mỗi trang (1..100)', { type: 'integer', default: 20 }),
];

const authSec = [{ bearerAuth: [] }, { apiKeyAuth: [] }];

export const OPENAPI_SPEC = {
  openapi: '3.0.3',
  info: {
    title: 'SentinelCTI REST API',
    version: '1.0.0',
    description:
      'Nền tảng **Cyber Threat Intelligence (CTI)** — Tra cứu & chấm điểm IOC đa nguồn (Hybrid Live/Mock), ' +
      'chống SSRF (`PrivateIpGuard`), `UNKNOWN ≠ BENIGN`, trích xuất log, tra cứu hàng loạt CSV + `CsvSafeWriter`, ' +
      'Threat Graph, MITRE ATT&CK, Cases + Timeline Notes, sinh rule Sigma/YARA/Snort, Watchlist/Alerts, ' +
      'Feeds/DLQ, xuất báo cáo STIX 2.1, và Quản trị RBAC + Audit Log.\n\n' +
      '**Tài khoản Lab Demo**: `admin@cti.local / Admin@123!` (`ADMIN`), `analyst@cti.local / Analyst@123!` (`ANALYST`), `learner@cti.local / Learner@123!` (`USER`).\n\n' +
      'Hướng dẫn dùng nhanh: gọi `POST /auth/login` → copy `token` → nhấn nút **Authorize** ở góc phải trên → dán vào `bearerAuth`.',
  },
  servers: [
    { url: '/api', description: 'Current host (works on localhost:8080, 127.0.0.1:8080 & proxy)' },
    { url: 'http://localhost:8080/api', description: 'Local Backend (Direct)' },
  ],
  tags: [
    { name: 'Health', description: 'Kiểm tra trạng thái hệ thống và các adapter hạ tầng' },
    { name: 'Auth & Profile', description: 'Đăng ký, đăng nhập, lockout 423, hồ sơ & đổi mật khẩu (token_version)' },
    { name: 'API Keys', description: 'Quản lý Personal API Key (SHA-256 hash, ANALYST/ADMIN)' },
    { name: 'IOC Lookup & Analysis', description: 'Tra cứu đa nguồn, chuẩn hóa/defang, SSRF guard, trích xuất log, Graph & Rule' },
    { name: 'Entities & MITRE', description: 'Thực thể Malware/Campaign/Actor và danh mục MITRE ATT&CK' },
    { name: 'Bulk CSV Jobs', description: 'Tra cứu hàng loạt CSV chạy nền qua queue, retry dòng lỗi & export an toàn' },
    { name: 'Cases & Rules', description: 'Case điều tra, Timeline Notes (chống XSS) & sinh rule mẫu' },
    { name: 'Watchlist & Notifications', description: 'Theo dõi biến động rủi ro IOC & thông báo In-app' },
    { name: 'Dashboard, History & Reports', description: 'Thống kê SOC, lịch sử cá nhân & xuất CSV/JSON/STIX 2.1' },
    { name: 'Admin — Users', description: 'Quản lý người dùng, RBAC & bảo vệ ADMIN hoạt động cuối' },
    { name: 'Admin — Sources & Feeds', description: 'Cấu hình nguồn CTI (che API key) & lịch chạy Feed' },
    { name: 'Admin — Queues/DLQ & Audit', description: 'Giám sát Queue/DLQ, requeue, poison test & Audit Logs' },
    { name: 'Admin — Alert Channels', description: 'Cấu hình Webhook/Telegram ngoài có chống SSRF' },
  ],
  components: {
    securitySchemes: {
      bearerAuth: {
        type: 'http',
        scheme: 'bearer',
        bearerFormat: 'JWT',
        description: 'Nhập JWT token nhận được từ POST /auth/login (không cần gõ tiền tố Bearer).',
      },
      apiKeyAuth: {
        type: 'apiKey',
        in: 'header',
        name: 'X-API-Key',
        description: 'Personal API Key dạng `cti_...` (dành cho ANALYST/ADMIN).',
      },
    },
    schemas: {
      ErrorResponse: {
        type: 'object',
        properties: {
          error: { type: 'string', example: 'BAD_REQUEST' },
          message: { type: 'string', example: 'Dữ liệu đầu vào không hợp lệ.' },
          fieldErrors: { type: 'object', additionalProperties: { type: 'string' } },
          correlationId: { type: 'string', format: 'uuid' },
          timestamp: { type: 'string', format: 'date-time' },
        },
      },
      User: {
        type: 'object',
        properties: {
          id: { type: 'integer', example: 1 },
          username: { type: 'string', example: 'admin' },
          email: { type: 'string', format: 'email', example: 'admin@cti.local' },
          displayName: { type: 'string', example: 'Nguyễn Minh Quân (SOC Admin)' },
          bio: { type: 'string' },
          role: { type: 'string', enum: ['USER', 'ANALYST', 'ADMIN'] },
          isActive: { type: 'boolean' },
          createdAt: { type: 'string', format: 'date-time' },
          lastLoginAt: { type: 'string', format: 'date-time', nullable: true },
        },
      },
      AuthResponse: {
        type: 'object',
        properties: {
          token: { type: 'string' },
          user: { $ref: '#/components/schemas/User' },
        },
      },
      RegisterRequest: {
        type: 'object',
        required: ['username', 'email', 'password'],
        properties: {
          username: { type: 'string', minLength: 3, maxLength: 50, example: 'learner1' },
          email: { type: 'string', format: 'email', example: 'l1@cti.local' },
          password: { type: 'string', minLength: 8, example: 'Safe@2026' },
          displayName: { type: 'string', example: 'Học viên SOC' },
        },
      },
      LoginRequest: {
        type: 'object',
        required: ['password'],
        properties: {
          identifier: { type: 'string', example: 'admin@cti.local', description: 'Email hoặc username' },
          email: { type: 'string', example: 'admin@cti.local', description: 'Alias của identifier' },
          password: { type: 'string', example: 'Admin@123!' },
        },
      },
      ProfileUpdateRequest: {
        type: 'object',
        required: ['displayName'],
        properties: {
          displayName: { type: 'string', example: 'SOC Analyst L2' },
          bio: { type: 'string', example: 'Chuyên phân tích C2 & Malware' },
        },
      },
      ChangePasswordRequest: {
        type: 'object',
        required: ['currentPassword', 'newPassword'],
        properties: {
          currentPassword: { type: 'string', example: 'Admin@123!' },
          newPassword: { type: 'string', minLength: 8, example: 'NewSafe@2026!' },
        },
      },
      IocLookupRequest: {
        type: 'object',
        required: ['value'],
        properties: {
          value: { type: 'string', example: 'evil-c2.example.test' },
          refresh: { type: 'boolean', default: false },
        },
      },
      IocExtractRequest: {
        type: 'object',
        required: ['text'],
        properties: {
          text: {
            type: 'string',
            example: 'Alert beacon 185[.]220[.]101[.]42 -> hxxps://phish-bank[.]example[.]test/login (internal 127.0.0.1)',
          },
        },
      },
      TagRequest: {
        type: 'object',
        required: ['name'],
        properties: { name: { type: 'string', example: 'phishing' } },
      },
      MitreAttachRequest: {
        type: 'object',
        required: ['techniqueId'],
        properties: { techniqueId: { type: 'string', example: 'T1566' } },
      },
      RelationRequest: {
        type: 'object',
        required: ['entityId', 'relationType'],
        properties: {
          entityId: { type: 'integer', example: 1 },
          relationType: { type: 'string', example: 'delivers' },
          confidence: { type: 'string', enum: ['HIGH', 'MEDIUM', 'LOW'] },
          source: { type: 'string', example: 'Analyst' },
        },
      },
      EntityRequest: {
        type: 'object',
        required: ['type', 'name'],
        properties: {
          type: { type: 'string', enum: ['MALWARE', 'CAMPAIGN', 'ACTOR'] },
          name: { type: 'string', example: 'DemoStealer' },
          description: { type: 'string', example: 'Infostealer nhắm vào trình duyệt.' },
          aliases: { type: 'string', example: 'DS, DemoGrab' },
        },
      },
      CaseCreateRequest: {
        type: 'object',
        required: ['title'],
        properties: {
          title: { type: 'string', example: 'Chiến dịch Phishing ngân hàng #4' },
          description: { type: 'string', example: 'Gom bằng chứng IOC liên quan đến email giả mạo.' },
          priority: { type: 'string', enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'], default: 'MEDIUM' },
        },
      },
      CaseUpdateRequest: {
        type: 'object',
        properties: {
          title: { type: 'string' },
          description: { type: 'string' },
          priority: { type: 'string', enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] },
          status: { type: 'string', enum: ['OPEN', 'INVESTIGATING', 'CLOSED'] },
        },
      },
      CaseNoteRequest: {
        type: 'object',
        required: ['content'],
        properties: { content: { type: 'string', example: 'Đã xác nhận C2 beacon trên firewall.' } },
      },
      CaseIocRequest: {
        type: 'object',
        required: ['iocId'],
        properties: { iocId: { type: 'integer', example: 2 } },
      },
      WatchlistAddRequest: {
        type: 'object',
        required: ['iocId'],
        properties: {
          iocId: { type: 'integer', example: 2 },
          scoreDeltaThreshold: { type: 'integer', minimum: 1, maximum: 100, default: 20 },
          notifyOnVerdictChange: { type: 'boolean', default: true },
        },
      },
      WatchlistUpdateRequest: {
        type: 'object',
        required: ['scoreDeltaThreshold', 'notifyOnVerdictChange'],
        properties: {
          scoreDeltaThreshold: { type: 'integer', minimum: 1, maximum: 100, example: 15 },
          notifyOnVerdictChange: { type: 'boolean', example: true },
        },
      },
      ApiKeyCreateRequest: {
        type: 'object',
        required: ['name'],
        properties: { name: { type: 'string', example: 'lab-script-01' } },
      },
      AdminUserCreateRequest: {
        type: 'object',
        required: ['username', 'email', 'password', 'displayName', 'role'],
        properties: {
          username: { type: 'string', example: 'soc_new' },
          email: { type: 'string', format: 'email', example: 'soc_new@cti.local' },
          password: { type: 'string', minLength: 8, example: 'Strong@2026!' },
          displayName: { type: 'string', example: 'SOC New Member' },
          role: { type: 'string', enum: ['USER', 'ANALYST', 'ADMIN'] },
        },
      },
      AdminUserStatusRequest: {
        type: 'object',
        required: ['isActive'],
        properties: {
          isActive: { type: 'boolean', example: false },
          reason: { type: 'string', example: 'Tạm khóa điều tra bảo mật' },
        },
      },
      AdminUserRoleRequest: {
        type: 'object',
        required: ['role'],
        properties: { role: { type: 'string', enum: ['USER', 'ANALYST', 'ADMIN'] } },
      },
      AdminResetPasswordRequest: {
        type: 'object',
        properties: { newPassword: { type: 'string', minLength: 8 } },
      },
      SourceUpdateRequest: {
        type: 'object',
        required: ['enabled', 'mode', 'timeoutMs', 'cacheTtlSec'],
        properties: {
          enabled: { type: 'boolean', example: true },
          mode: { type: 'string', enum: ['LIVE', 'MOCK'], example: 'MOCK' },
          timeoutMs: { type: 'integer', minimum: 500, maximum: 30000, example: 6000 },
          cacheTtlSec: { type: 'integer', minimum: 0, maximum: 86400, example: 3600 },
        },
      },
      FeedUpdateRequest: {
        type: 'object',
        required: ['enabled', 'cronExpression'],
        properties: {
          enabled: { type: 'boolean', example: true },
          cronExpression: { type: 'string', example: '0 */6 * * *' },
        },
      },
      DlqRequeueRequest: {
        type: 'object',
        properties: { messageId: { type: 'string', description: 'Bỏ trống để requeue toàn bộ DLQ' } },
      },
      AlertConfigRequest: {
        type: 'object',
        required: ['webhookEnabled', 'telegramEnabled'],
        properties: {
          webhookEnabled: { type: 'boolean', example: false },
          webhookUrl: { type: 'string', example: 'https://hooks.example.com/cti-alert' },
          webhookSecret: { type: 'string' },
          telegramEnabled: { type: 'boolean', example: false },
          telegramBotToken: { type: 'string' },
          telegramChatId: { type: 'string' },
        },
      },
      AlertTestRequest: {
        type: 'object',
        required: ['channel'],
        properties: { channel: { type: 'string', enum: ['webhook', 'telegram'] } },
      },
      BulkJobJsonRequest: {
        type: 'object',
        properties: {
          filename: { type: 'string', example: 'batch.csv' },
          items: { type: 'array', items: { type: 'string' }, example: ['8.8.8.8', 'evil-c2.example.test'] },
          csvContent: { type: 'string', example: 'ioc,note\n8.8.8.8,DNS\nevil-c2.example.test,C2' },
        },
      },
      IocDetail: {
        type: 'object',
        properties: {
          id: { type: 'integer' },
          value: { type: 'string' },
          defangedValue: { type: 'string' },
          type: { type: 'string', enum: ['IPV4', 'IPV6', 'DOMAIN', 'URL', 'MD5', 'SHA1', 'SHA256'] },
          riskScore: { type: 'integer', nullable: true },
          verdict: { type: 'string', enum: ['MALICIOUS', 'SUSPICIOUS', 'BENIGN', 'UNKNOWN'] },
          confidence: { type: 'string', enum: ['HIGH', 'MEDIUM', 'LOW', 'NONE'] },
          hasAnyVerdict: { type: 'boolean' },
          cacheHit: { type: 'boolean' },
          sourcesResponded: { type: 'integer' },
          sourcesTotal: { type: 'integer' },
          sourceResults: { type: 'array', items: { type: 'object' } },
          scoreBreakdown: { type: 'array', items: { type: 'object' } },
          tags: { type: 'array', items: { type: 'object' } },
          mitreTechniques: { type: 'array', items: { type: 'object' } },
          relations: { type: 'array', items: { type: 'object' } },
          isWatched: { type: 'boolean' },
        },
      },
    },
  },
  paths: {
    // --- Health ---
    '/health': {
      get: {
        tags: ['Health'],
        summary: 'Kiểm tra trạng thái server & các adapter (DB / Cache / Broker)',
        responses: {
          200: { description: 'Hệ thống đang hoạt động (UP)' },
        },
      },
    },
    '/openapi.json': {
      get: {
        tags: ['Health'],
        summary: 'Tải OpenAPI 3.0.3 JSON specification',
        responses: { 200: { description: 'OpenAPI JSON document' } },
      },
    },

    // --- Auth & Profile ---
    '/auth/register': {
      post: {
        tags: ['Auth & Profile'],
        summary: 'Đăng ký tài khoản mới (role USER, băm BCrypt)',
        requestBody: jsonBody('RegisterRequest'),
        responses: {
          201: { description: 'Tạo tài khoản thành công', content: { 'application/json': { schema: { $ref: '#/components/schemas/AuthResponse' } } } },
          400: errRef('Dữ liệu không hợp lệ'),
          409: errRef('Email hoặc username đã tồn tại'),
        },
      },
    },
    '/auth/login': {
      post: {
        tags: ['Auth & Profile'],
        summary: 'Đăng nhập (email/username + password, khóa tạm 15p sau 5 lần sai)',
        requestBody: jsonBody('LoginRequest'),
        responses: {
          200: { description: 'Đăng nhập thành công', content: { 'application/json': { schema: { $ref: '#/components/schemas/AuthResponse' } } } },
          401: errRef('Sai thông tin đăng nhập (thông báo chung)'),
          423: errRef('Tài khoản đang bị tạm khóa do brute-force'),
        },
      },
    },
    '/auth/logout': {
      post: {
        tags: ['Auth & Profile'],
        summary: 'Đăng xuất & ghi Audit Log',
        security: authSec,
        responses: { 200: { description: '{ ok: true }' }, 401: errRef('Chưa đăng nhập') },
      },
    },
    '/auth/me': {
      get: {
        tags: ['Auth & Profile'],
        summary: 'Xem thông tin hồ sơ người dùng hiện tại',
        security: authSec,
        responses: {
          200: { description: 'Thông tin User', content: { 'application/json': { schema: { $ref: '#/components/schemas/User' } } } },
          401: errRef('Token hết hạn hoặc đã bị thu hồi'),
        },
      },
    },
    '/auth/profile': {
      put: {
        tags: ['Auth & Profile'],
        summary: 'Cập nhật displayName & bio (sanitize chống XSS)',
        security: authSec,
        requestBody: jsonBody('ProfileUpdateRequest'),
        responses: { 200: { description: 'Hồ sơ đã cập nhật' }, 400: errRef('Validation lỗi'), 401: errRef('Unauthorized') },
      },
    },
    '/auth/change-password': {
      post: {
        tags: ['Auth & Profile'],
        summary: 'Đổi mật khẩu & tăng token_version (thu hồi toàn bộ JWT cũ)',
        security: authSec,
        requestBody: jsonBody('ChangePasswordRequest'),
        responses: { 200: { description: 'Trả JWT mới & thu hồi phiên cũ' }, 400: errRef('Mật khẩu cũ sai / yếu'), 401: errRef('Unauthorized') },
      },
    },

    // --- API Keys ---
    '/api-keys': {
      get: {
        tags: ['API Keys'],
        summary: 'Danh sách Personal API Key (ANALYST/ADMIN, không trả plaintext)',
        security: authSec,
        responses: { 200: { description: 'Danh sách key' }, 403: errRef('Chỉ ANALYST/ADMIN') },
      },
      post: {
        tags: ['API Keys'],
        summary: 'Tạo Personal API Key (plaintext chỉ hiển thị 1 lần)',
        security: authSec,
        requestBody: jsonBody('ApiKeyCreateRequest'),
        responses: { 201: { description: '{ key, plaintextKey }' }, 403: errRef('Chỉ ANALYST/ADMIN') },
      },
    },
    '/api-keys/{id}': {
      delete: {
        tags: ['API Keys'],
        summary: 'Thu hồi Personal API Key',
        security: authSec,
        parameters: [idParam()],
        responses: { 200: { description: '{ ok: true }' }, 403: errRef('Forbidden'), 404: errRef('Not found') },
      },
    },

    // --- IOCs ---
    '/iocs/lookup': {
      post: {
        tags: ['IOC Lookup & Analysis'],
        summary: 'Chuẩn hóa/defang, chặn SSRF, truy vấn song song 5 nguồn & chấm điểm',
        security: authSec,
        requestBody: jsonBody('IocLookupRequest'),
        responses: {
          200: { description: 'Chi tiết IOC (UNKNOWN ≠ BENIGN, chịu lỗi từng nguồn)', content: { 'application/json': { schema: { $ref: '#/components/schemas/IocDetail' } } } },
          400: errRef('PRIVATE_IP_BLOCKED / bad scheme / invalid hash'),
          429: errRef('Vượt ngưỡng rate limit (có header Retry-After)'),
        },
      },
    },
    '/iocs/extract': {
      post: {
        tags: ['IOC Lookup & Analysis'],
        summary: 'Trích xuất & khử trùng lặp IOC từ log/email thô (<= 100KB, chống ReDoS)',
        security: authSec,
        requestBody: jsonBody('IocExtractRequest'),
        responses: { 200: { description: 'Danh sách IOC đã phân loại & đánh dấu isPrivate' }, 400: errRef('Payload > 100KB') },
      },
    },
    '/iocs': {
      get: {
        tags: ['IOC Lookup & Analysis'],
        summary: 'Tìm kiếm & lọc nâng cao danh sách IOC (O(1) batched tags)',
        security: authSec,
        parameters: [
          ...pageParams,
          qParam('sort', 'Sắp xếp', { type: 'string', enum: ['updated_desc', 'score_desc', 'score_asc', 'created_desc'] }),
          qParam('q', 'Từ khóa tìm kiếm (parameterized, chống SQLi)'),
          qParam('type', 'Loại IOC', { type: 'string', enum: ['IPV4', 'IPV6', 'DOMAIN', 'URL', 'MD5', 'SHA1', 'SHA256'] }),
          qParam('verdict', 'Phán quyết', { type: 'string', enum: ['MALICIOUS', 'SUSPICIOUS', 'BENIGN', 'UNKNOWN'] }),
          qParam('tag', 'Tên tag'),
          qParam('entityId', 'ID thực thể', { type: 'integer' }),
          qParam('mitre', 'Mã kỹ thuật MITRE (vd: T1566)'),
          qParam('source', 'Nguồn CTI (vd: VIRUSTOTAL)'),
          qParam('from', 'Từ ngày ISO'),
          qParam('to', 'Đến ngày ISO'),
        ],
        responses: { 200: { description: 'Trang danh sách IOC' } },
      },
    },
    '/iocs/{id}': {
      get: {
        tags: ['IOC Lookup & Analysis'],
        summary: 'Chi tiết đầy đủ một IOC (nguồn, breakdown, tags, MITRE, relations)',
        security: authSec,
        parameters: [idParam()],
        responses: { 200: { description: 'IocDetail', content: { 'application/json': { schema: { $ref: '#/components/schemas/IocDetail' } } } }, 404: errRef('Không tìm thấy IOC') },
      },
    },
    '/iocs/{id}/score-history': {
      get: {
        tags: ['IOC Lookup & Analysis'],
        summary: 'Lịch sử biến động điểm rủi ro của IOC',
        security: authSec,
        parameters: [idParam()],
        responses: { 200: { description: '{ items: ScoreSnapshot[] }' }, 404: errRef('Không tìm thấy IOC') },
      },
    },
    '/iocs/{id}/tags': {
      post: {
        tags: ['IOC Lookup & Analysis'],
        summary: 'Gắn tag cho IOC (lowercase/trim/dedup)',
        security: authSec,
        parameters: [idParam()],
        requestBody: jsonBody('TagRequest'),
        responses: { 201: { description: '{ tags }' }, 400: errRef('Tag không hợp lệ') },
      },
    },
    '/iocs/{id}/tags/{tagId}': {
      delete: {
        tags: ['IOC Lookup & Analysis'],
        summary: 'Gỡ tag khỏi IOC',
        security: authSec,
        parameters: [idParam('id'), idParam('tagId')],
        responses: { 200: { description: '{ tags }' } },
      },
    },
    '/iocs/{id}/mitre': {
      post: {
        tags: ['IOC Lookup & Analysis'],
        summary: 'Gắn kỹ thuật MITRE ATT&CK vào IOC',
        security: authSec,
        parameters: [idParam()],
        requestBody: jsonBody('MitreAttachRequest'),
        responses: { 201: { description: '{ mitreTechniques }' }, 404: errRef('Mã MITRE không tồn tại') },
      },
    },
    '/iocs/{id}/mitre/{techniqueId}': {
      delete: {
        tags: ['IOC Lookup & Analysis'],
        summary: 'Gỡ kỹ thuật MITRE ATT&CK khỏi IOC',
        security: authSec,
        parameters: [idParam('id'), strParam('techniqueId', 'Mã MITRE (vd: T1566)')],
        responses: { 200: { description: '{ mitreTechniques }' } },
      },
    },
    '/iocs/{id}/relations': {
      post: {
        tags: ['IOC Lookup & Analysis'],
        summary: 'Liên kết IOC với thực thể CTI (Malware/Campaign/Actor)',
        security: authSec,
        parameters: [idParam()],
        requestBody: jsonBody('RelationRequest'),
        responses: { 201: { description: '{ relations }' } },
      },
    },
    '/iocs/{id}/relations/{relId}': {
      delete: {
        tags: ['IOC Lookup & Analysis'],
        summary: 'Gỡ liên kết giữa IOC và thực thể CTI',
        security: authSec,
        parameters: [idParam('id'), idParam('relId')],
        responses: { 200: { description: '{ relations }' } },
      },
    },
    '/iocs/{id}/graph': {
      get: {
        tags: ['IOC Lookup & Analysis'],
        summary: 'Đồ thị liên kết Threat Graph (clamp depth 1..2, maxNodes 10..50)',
        security: authSec,
        parameters: [
          idParam(),
          qParam('depth', 'Độ sâu đồ thị (ép về [1,2])', { type: 'integer', default: 1 }),
          qParam('maxNodes', 'Giới hạn node (ép về [10,50])', { type: 'integer', default: 50 }),
        ],
        responses: { 200: { description: '{ nodes, edges, truncated, appliedDepth, appliedMaxNodes }' } },
      },
    },
    '/iocs/{id}/rules': {
      get: {
        tags: ['IOC Lookup & Analysis'],
        summary: 'Sinh rule phát hiện mẫu (Sigma / YARA / Snort)',
        security: authSec,
        parameters: [idParam(), qParam('type', 'Định dạng rule', { type: 'string', enum: ['sigma', 'yara', 'snort'], default: 'sigma' })],
        responses: { 200: { description: '{ type, filename, content, warning }' }, 400: errRef('Định dạng không hỗ trợ') },
      },
    },

    // --- Entities & MITRE ---
    '/entities': {
      get: {
        tags: ['Entities & MITRE'],
        summary: 'Danh sách thực thể Malware / Campaign / Actor',
        security: authSec,
        parameters: [
          ...pageParams,
          qParam('type', 'Loại thực thể', { type: 'string', enum: ['MALWARE', 'CAMPAIGN', 'ACTOR'] }),
          qParam('q', 'Tìm theo tên/mô tả/alias'),
        ],
        responses: { 200: { description: 'Trang danh sách thực thể' } },
      },
      post: {
        tags: ['Entities & MITRE'],
        summary: 'Tạo thực thể CTI mới (ANALYST/ADMIN)',
        security: authSec,
        requestBody: jsonBody('EntityRequest'),
        responses: { 201: { description: 'Thực thể đã tạo' }, 403: errRef('Chỉ ANALYST/ADMIN'), 409: errRef('Trùng tên + loại') },
      },
    },
    '/entities/{id}': {
      get: {
        tags: ['Entities & MITRE'],
        summary: 'Chi tiết thực thể kèm các IOC liên kết',
        security: authSec,
        parameters: [idParam()],
        responses: { 200: { description: 'Chi tiết thực thể + linkedIocs[]' }, 404: errRef('Không tìm thấy') },
      },
      put: {
        tags: ['Entities & MITRE'],
        summary: 'Cập nhật thực thể CTI (ANALYST/ADMIN)',
        security: authSec,
        parameters: [idParam()],
        requestBody: jsonBody('EntityRequest'),
        responses: { 200: { description: 'Đã cập nhật' }, 403: errRef('Forbidden') },
      },
      delete: {
        tags: ['Entities & MITRE'],
        summary: 'Xóa thực thể CTI (FK-safe transaction, gỡ liên kết)',
        security: authSec,
        parameters: [idParam()],
        responses: { 200: { description: '{ ok: true }' }, 403: errRef('Forbidden') },
      },
    },
    '/mitre': {
      get: {
        tags: ['Entities & MITRE'],
        summary: 'Tra cứu danh mục kỹ thuật MITRE ATT&CK',
        security: authSec,
        parameters: [qParam('q', 'Mã hoặc tên kỹ thuật (vd: T1566, Phishing)')],
        responses: { 200: { description: '{ items: MitreTechnique[] }' } },
      },
    },

    // --- Bulk CSV Jobs ---
    '/bulk-jobs/template': {
      get: {
        tags: ['Bulk CSV Jobs'],
        summary: 'Tải file CSV mẫu cho tra cứu hàng loạt',
        security: authSec,
        responses: { 200: { description: 'text/csv attachment' } },
      },
    },
    '/bulk-jobs': {
      get: {
        tags: ['Bulk CSV Jobs'],
        summary: 'Danh sách các bulk job của người dùng hiện tại (ADMIN xem tất cả)',
        security: authSec,
        parameters: pageParams,
        responses: { 200: { description: 'Trang danh sách BulkJob' } },
      },
      post: {
        tags: ['Bulk CSV Jobs'],
        summary: 'Tạo bulk job từ file CSV (<=5MB, <=500 dòng) hoặc JSON items/csvContent',
        security: authSec,
        requestBody: {
          required: true,
          content: {
            'application/json': { schema: { $ref: '#/components/schemas/BulkJobJsonRequest' } },
            'multipart/form-data': {
              schema: {
                type: 'object',
                properties: { file: { type: 'string', format: 'binary' } },
              },
            },
          },
        },
        responses: { 201: { description: '{ job, validationSummary }' }, 400: errRef('File binary/quá cỡ/vượt 500 dòng') },
      },
    },
    '/bulk-jobs/{id}': {
      get: {
        tags: ['Bulk CSV Jobs'],
        summary: 'Xem trạng thái & tiến độ bulk job',
        security: authSec,
        parameters: [idParam()],
        responses: { 200: { description: 'BulkJob' }, 403: errRef('Không phải owner/ADMIN') },
      },
    },
    '/bulk-jobs/{id}/items': {
      get: {
        tags: ['Bulk CSV Jobs'],
        summary: 'Xem chi tiết từng dòng IOC trong bulk job',
        security: authSec,
        parameters: [
          idParam(),
          ...pageParams,
          qParam('status', 'Lọc trạng thái', { type: 'string', enum: ['PENDING', 'OK', 'ERROR', 'TIMEOUT', 'SKIPPED'] }),
          qParam('verdict', 'Lọc phán quyết', { type: 'string', enum: ['MALICIOUS', 'SUSPICIOUS', 'BENIGN', 'UNKNOWN'] }),
          qParam('q', 'Tìm kiếm'),
        ],
        responses: { 200: { description: 'Trang BulkJobItem' } },
      },
    },
    '/bulk-jobs/{id}/retry-failed': {
      post: {
        tags: ['Bulk CSV Jobs'],
        summary: 'Thử lại riêng các dòng ERROR/TIMEOUT trong job',
        security: authSec,
        parameters: [idParam()],
        responses: { 200: { description: '{ retriedCount, job }' } },
      },
    },
    '/bulk-jobs/{id}/export': {
      get: {
        tags: ['Bulk CSV Jobs'],
        summary: 'Tải CSV kết quả an toàn (defanged + chống CSV Formula Injection)',
        security: authSec,
        parameters: [idParam()],
        responses: { 200: { description: 'text/csv attachment' } },
      },
    },

    // --- Cases & Rules ---
    '/cases': {
      get: {
        tags: ['Cases & Rules'],
        summary: 'Danh sách Case điều tra (ANALYST/ADMIN)',
        security: authSec,
        parameters: [
          ...pageParams,
          qParam('status', 'Trạng thái', { type: 'string', enum: ['OPEN', 'INVESTIGATING', 'CLOSED'] }),
          qParam('priority', 'Ưu tiên', { type: 'string', enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] }),
          qParam('q', 'Tìm tiêu đề/mô tả'),
        ],
        responses: { 200: { description: 'Trang CaseItem' }, 403: errRef('Chỉ ANALYST/ADMIN') },
      },
      post: {
        tags: ['Cases & Rules'],
        summary: 'Tạo Case điều tra mới',
        security: authSec,
        requestBody: jsonBody('CaseCreateRequest'),
        responses: { 201: { description: 'CaseItem mới' } },
      },
    },
    '/cases/{id}': {
      get: {
        tags: ['Cases & Rules'],
        summary: 'Chi tiết Case kèm IOC & Timeline Notes',
        security: authSec,
        parameters: [idParam()],
        responses: { 200: { description: 'CaseDetail' }, 404: errRef('Không tìm thấy Case') },
      },
      put: {
        tags: ['Cases & Rules'],
        summary: 'Cập nhật Case (chỉ owner hoặc ADMIN)',
        security: authSec,
        parameters: [idParam()],
        requestBody: jsonBody('CaseUpdateRequest'),
        responses: { 200: { description: 'CaseItem đã cập nhật' }, 403: errRef('Không phải owner/ADMIN') },
      },
      delete: {
        tags: ['Cases & Rules'],
        summary: 'Xóa mềm Case (is_deleted=1, chỉ owner hoặc ADMIN)',
        security: authSec,
        parameters: [idParam()],
        responses: { 200: { description: '{ ok: true }' }, 403: errRef('Forbidden') },
      },
    },
    '/cases/{id}/iocs': {
      post: {
        tags: ['Cases & Rules'],
        summary: 'Gắn IOC vào Case',
        security: authSec,
        parameters: [idParam()],
        requestBody: jsonBody('CaseIocRequest'),
        responses: { 201: { description: '{ ok: true }' } },
      },
    },
    '/cases/{id}/iocs/{iocId}': {
      delete: {
        tags: ['Cases & Rules'],
        summary: 'Gỡ IOC khỏi Case',
        security: authSec,
        parameters: [idParam('id'), idParam('iocId')],
        responses: { 200: { description: '{ ok: true }' } },
      },
    },
    '/cases/{id}/notes': {
      post: {
        tags: ['Cases & Rules'],
        summary: 'Thêm ghi chú Timeline (sanitize chống XSS)',
        security: authSec,
        parameters: [idParam()],
        requestBody: jsonBody('CaseNoteRequest'),
        responses: { 201: { description: 'CaseNote' } },
      },
    },
    '/cases/{id}/notes/{noteId}': {
      put: {
        tags: ['Cases & Rules'],
        summary: 'Sửa ghi chú Timeline',
        security: authSec,
        parameters: [idParam('id'), idParam('noteId')],
        requestBody: jsonBody('CaseNoteRequest'),
        responses: { 200: { description: 'CaseNote đã cập nhật' } },
      },
      delete: {
        tags: ['Cases & Rules'],
        summary: 'Xóa ghi chú Timeline',
        security: authSec,
        parameters: [idParam('id'), idParam('noteId')],
        responses: { 200: { description: '{ ok: true }' } },
      },
    },
    '/cases/{id}/rules': {
      get: {
        tags: ['Cases & Rules'],
        summary: 'Sinh rule phát hiện tổng hợp cho Case (Sigma / YARA / Snort)',
        security: authSec,
        parameters: [idParam(), qParam('type', 'Định dạng rule', { type: 'string', enum: ['sigma', 'yara', 'snort'], default: 'sigma' })],
        responses: { 200: { description: '{ type, filename, content, warning }' } },
      },
    },

    // --- Watchlist & Notifications ---
    '/watchlist': {
      get: {
        tags: ['Watchlist & Notifications'],
        summary: 'Danh sách IOC đang theo dõi',
        security: authSec,
        parameters: pageParams,
        responses: { 200: { description: 'Trang WatchlistItem' } },
      },
      post: {
        tags: ['Watchlist & Notifications'],
        summary: 'Thêm IOC vào Watchlist',
        security: authSec,
        requestBody: jsonBody('WatchlistAddRequest'),
        responses: { 201: { description: 'WatchlistItem' } },
      },
    },
    '/watchlist/{iocId}': {
      put: {
        tags: ['Watchlist & Notifications'],
        summary: 'Cập nhật ngưỡng cảnh báo Watchlist (1..100)',
        security: authSec,
        parameters: [idParam('iocId')],
        requestBody: jsonBody('WatchlistUpdateRequest'),
        responses: { 200: { description: 'WatchlistItem' } },
      },
      delete: {
        tags: ['Watchlist & Notifications'],
        summary: 'Bỏ theo dõi IOC',
        security: authSec,
        parameters: [idParam('iocId')],
        responses: { 200: { description: '{ ok: true }' } },
      },
    },
    '/watchlist/check-now': {
      post: {
        tags: ['Watchlist & Notifications'],
        summary: 'Kiểm tra biến động điểm Watchlist ngay lập tức & bắn thông báo',
        security: authSec,
        responses: { 200: { description: '{ checked, alertsCreated }' } },
      },
    },
    '/notifications': {
      get: {
        tags: ['Watchlist & Notifications'],
        summary: 'Danh sách thông báo cá nhân & broadcast',
        security: authSec,
        parameters: [...pageParams, qParam('unreadOnly', 'Chỉ lấy chưa đọc', { type: 'boolean', default: false })],
        responses: { 200: { description: '{ items, unreadCount, page, size, total, totalPages }' } },
      },
    },
    '/notifications/read-all': {
      put: {
        tags: ['Watchlist & Notifications'],
        summary: 'Đánh dấu tất cả thông báo cá nhân là đã đọc',
        security: authSec,
        responses: { 200: { description: '{ updated }' } },
      },
    },
    '/notifications/{id}/read': {
      put: {
        tags: ['Watchlist & Notifications'],
        summary: 'Đánh dấu 1 thông báo đã đọc (403 nếu broadcast/user khác)',
        security: authSec,
        parameters: [idParam()],
        responses: { 200: { description: '{ ok: true }' }, 403: errRef('Forbidden') },
      },
    },
    '/notifications/{id}': {
      delete: {
        tags: ['Watchlist & Notifications'],
        summary: 'Xóa thông báo cá nhân (403 nếu broadcast/user khác)',
        security: authSec,
        parameters: [idParam()],
        responses: { 200: { description: '{ ok: true }' }, 403: errRef('Forbidden') },
      },
    },

    // --- Dashboard, History & Reports ---
    '/dashboard/summary': {
      get: {
        tags: ['Dashboard, History & Reports'],
        summary: 'KPI, phân bố verdict/type, xu hướng & top tags/malware/sources',
        security: authSec,
        parameters: [qParam('days', 'Khoảng thời gian thống kê (7 hoặc 30)', { type: 'integer', enum: [7, 30], default: 7 })],
        responses: { 200: { description: 'DashboardSummary' } },
      },
    },
    '/history': {
      get: {
        tags: ['Dashboard, History & Reports'],
        summary: 'Lịch sử tra cứu cá nhân',
        security: authSec,
        parameters: [
          ...pageParams,
          qParam('type', 'Loại IOC'),
          qParam('verdict', 'Phán quyết'),
          qParam('q', 'Tìm kiếm'),
          qParam('from', 'Từ ngày ISO'),
          qParam('to', 'Đến ngày ISO'),
        ],
        responses: { 200: { description: 'Trang HistoryItem' } },
      },
      delete: {
        tags: ['Dashboard, History & Reports'],
        summary: 'Xóa toàn bộ lịch sử cá nhân',
        security: authSec,
        responses: { 200: { description: '{ deleted }' } },
      },
    },
    '/history/{id}': {
      delete: {
        tags: ['Dashboard, History & Reports'],
        summary: 'Xóa 1 dòng lịch sử cá nhân',
        security: authSec,
        parameters: [idParam()],
        responses: { 200: { description: '{ ok: true }' }, 403: errRef('Forbidden') },
      },
    },
    '/reports/export': {
      get: {
        tags: ['Dashboard, History & Reports'],
        summary: 'Xuất báo cáo IOC/Case (CSV chống công thức Excel / JSON / STIX 2.1 Bundle)',
        security: authSec,
        parameters: [
          qParam('format', 'Định dạng xuất', { type: 'string', enum: ['csv', 'json', 'stix'], default: 'csv' }),
          qParam('caseId', 'Lọc theo Case ID', { type: 'integer' }),
          qParam('type', 'Loại IOC'),
          qParam('verdict', 'Phán quyết'),
          qParam('q', 'Từ khóa'),
        ],
        responses: { 200: { description: 'File export (text/csv | application/json | application/stix+json)' } },
      },
    },

    // --- Admin: Users ---
    '/admin/users': {
      get: {
        tags: ['Admin — Users'],
        summary: 'Danh sách người dùng (ADMIN, chỉ is_deleted=0)',
        security: authSec,
        parameters: [...pageParams, qParam('q', 'Tìm kiếm'), qParam('role', 'USER|ANALYST|ADMIN'), qParam('status', 'active|locked')],
        responses: { 200: { description: 'Trang User' }, 403: errRef('ADMIN only') },
      },
      post: {
        tags: ['Admin — Users'],
        summary: 'Tạo tài khoản người dùng mới (ADMIN)',
        security: authSec,
        requestBody: jsonBody('AdminUserCreateRequest'),
        responses: { 201: { description: 'User mới' }, 409: errRef('Trùng username/email') },
      },
    },
    '/admin/users/{id}/status': {
      put: {
        tags: ['Admin — Users'],
        summary: 'Khóa/mở khóa tài khoản (chặn tự khóa & admin cuối, tăng token_version)',
        security: authSec,
        parameters: [idParam()],
        requestBody: jsonBody('AdminUserStatusRequest'),
        responses: { 200: { description: 'User cập nhật' }, 400: errRef('Tự khóa'), 409: errRef('Admin cuối') },
      },
    },
    '/admin/users/{id}/role': {
      put: {
        tags: ['Admin — Users'],
        summary: 'Đổi vai trò (chặn tự hạ quyền & admin cuối, tăng token_version)',
        security: authSec,
        parameters: [idParam()],
        requestBody: jsonBody('AdminUserRoleRequest'),
        responses: { 200: { description: 'User cập nhật' }, 400: errRef('Tự hạ quyền'), 409: errRef('Admin cuối') },
      },
    },
    '/admin/users/{id}/reset-password': {
      post: {
        tags: ['Admin — Users'],
        summary: 'Đặt lại mật khẩu user (trả mật khẩu tạm 1 lần, tăng token_version)',
        security: authSec,
        parameters: [idParam()],
        requestBody: jsonBody('AdminResetPasswordRequest'),
        responses: { 200: { description: '{ user, temporaryPassword }' } },
      },
    },
    '/admin/users/{id}': {
      delete: {
        tags: ['Admin — Users'],
        summary: 'Xóa mềm user (chặn tự xóa & admin cuối)',
        security: authSec,
        parameters: [idParam()],
        responses: { 200: { description: '{ ok: true }' } },
      },
    },

    // --- Admin: Sources & Feeds ---
    '/admin/sources': {
      get: {
        tags: ['Admin — Sources & Feeds'],
        summary: 'Danh sách 5 nguồn CTI (chỉ trả hasApiKey, không bao giờ lộ key)',
        security: authSec,
        responses: { 200: { description: '{ items: SourceConfig[] }' } },
      },
    },
    '/admin/sources/{id}': {
      put: {
        tags: ['Admin — Sources & Feeds'],
        summary: 'Cập nhật chế độ LIVE/MOCK, timeout & cache TTL của nguồn CTI',
        security: authSec,
        parameters: [strParam('id', 'Mã nguồn (VIRUSTOTAL, ABUSEIPDB, URLHAUS, THREATFOX, MALWAREBAZAAR)')],
        requestBody: jsonBody('SourceUpdateRequest'),
        responses: { 200: { description: 'SourceConfig đã cập nhật' } },
      },
    },
    '/admin/feeds': {
      get: {
        tags: ['Admin — Sources & Feeds'],
        summary: 'Danh sách feed thu thập tự động',
        security: authSec,
        responses: { 200: { description: '{ items: FeedConfig[] }' } },
      },
    },
    '/admin/feeds/{id}': {
      put: {
        tags: ['Admin — Sources & Feeds'],
        summary: 'Bật/tắt & cập nhật lịch cron 5 trường của Feed',
        security: authSec,
        parameters: [strParam('id', 'Feed ID (vd: mock-urlhaus-feed)')],
        requestBody: jsonBody('FeedUpdateRequest'),
        responses: { 200: { description: 'FeedConfig cập nhật' }, 400: errRef('Cron sai định dạng') },
      },
    },
    '/admin/feeds/{id}/trigger': {
      post: {
        tags: ['Admin — Sources & Feeds'],
        summary: 'Kích hoạt chạy tay Feed (idempotent qua queue)',
        security: authSec,
        parameters: [strParam('id', 'Feed ID')],
        responses: { 202: { description: '{ queued: true, runId }' } },
      },
    },
    '/admin/feeds/{id}/runs': {
      get: {
        tags: ['Admin — Sources & Feeds'],
        summary: 'Lịch sử các lần chạy Feed (newCount / duplicateCount / errorCount)',
        security: authSec,
        parameters: [strParam('id', 'Feed ID'), ...pageParams],
        responses: { 200: { description: 'Trang FeedRun' } },
      },
    },

    // --- Admin: Queues/DLQ & Audit ---
    '/admin/queues/status': {
      get: {
        tags: ['Admin — Queues/DLQ & Audit'],
        summary: 'Trạng thái hàng đợi & danh sách message lỗi trong DLQ',
        security: authSec,
        responses: { 200: { description: '{ driver, queues, dlqCount, dlqMessages }' } },
      },
    },
    '/admin/queues/dlq/requeue': {
      post: {
        tags: ['Admin — Queues/DLQ & Audit'],
        summary: 'Đẩy lại message từ DLQ về queue chính',
        security: authSec,
        requestBody: { required: false, content: { 'application/json': { schema: { $ref: '#/components/schemas/DlqRequeueRequest' } } } },
        responses: { 200: { description: '{ requeuedCount }' } },
      },
    },
    '/admin/queues/dlq/simulate': {
      post: {
        tags: ['Admin — Queues/DLQ & Audit'],
        summary: 'Giả lập 1 poison message rơi vào DLQ (phục vụ test TC-FEED-02)',
        security: authSec,
        responses: { 201: { description: '{ simulated: true, messageId }' } },
      },
    },
    '/admin/audit-logs': {
      get: {
        tags: ['Admin — Queues/DLQ & Audit'],
        summary: 'Tra cứu Nhật ký kiểm toán bảo mật (không chứa mật khẩu/JWT/API key)',
        security: authSec,
        parameters: [
          ...pageParams,
          qParam('action', 'Mã hành động (vd: AUTH_LOGIN, REPORT_EXPORT)'),
          qParam('status', 'SUCCESS | FAILED', { type: 'string', enum: ['SUCCESS', 'FAILED'] }),
          qParam('actor', 'Tên actor'),
          qParam('q', 'Từ khóa'),
          qParam('from', 'Từ ngày ISO'),
          qParam('to', 'Đến ngày ISO'),
        ],
        responses: { 200: { description: 'Trang AuditLog' } },
      },
    },

    // --- Admin: Alert Channels ---
    '/admin/alerts/config': {
      get: {
        tags: ['Admin — Alert Channels'],
        summary: 'Xem cấu hình Webhook/Telegram (secrets được che)',
        security: authSec,
        responses: { 200: { description: 'AlertConfig' } },
      },
      put: {
        tags: ['Admin — Alert Channels'],
        summary: 'Lưu cấu hình Webhook/Telegram (PrivateIpGuard chặn SSRF URL nội bộ)',
        security: authSec,
        requestBody: jsonBody('AlertConfigRequest'),
        responses: { 200: { description: 'AlertConfig đã lưu' }, 400: errRef('PRIVATE_IP_BLOCKED / URL sai') },
      },
    },
    '/admin/alerts/test': {
      post: {
        tags: ['Admin — Alert Channels'],
        summary: 'Kiểm thử cấu hình kênh cảnh báo (có kiểm tra lại SSRF)',
        security: authSec,
        requestBody: jsonBody('AlertTestRequest'),
        responses: { 200: { description: '{ ok, message }' }, 400: errRef('Chưa cấu hình / SSRF blocked') },
      },
    },
  },
};
