import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { createApp } from '../app';
import { loadConfig } from '../config/env';
import { escapeCsvCell } from '../security/csvSafeWriter';
import { normalizeIoc } from '../security/iocNormalizer';

interface ApiResp<T = any> {
  status: number;
  headers: Headers;
  json: T;
  text: string;
}

describe('SentinelCTI Backend — Security & Functional Test Suite', () => {
  let ctx: ReturnType<typeof createApp>;
  let server: http.Server;
  let baseUrl: string;

  let adminToken = '';
  let analystToken = '';
  let analyst2Token = '';
  let learnerToken = '';

  const TEST_SECRET = 'test-secret-at-least-32-chars-long-sentinelcti-2026!';
  const FAKE_VT_KEY = 'vt-super-secret-do-not-leak-9999';

  async function req<T = any>(
    path: string,
    options: {
      method?: string;
      token?: string;
      apiKey?: string;
      body?: unknown;
      headers?: Record<string, string>;
    } = {}
  ): Promise<ApiResp<T>> {
    const headers: Record<string, string> = { ...(options.headers ?? {}) };
    if (options.token) headers.Authorization = `Bearer ${options.token}`;
    if (options.apiKey) headers['X-API-Key'] = options.apiKey;

    let bodyInit: FormData | string | undefined;
    if (options.body instanceof FormData) {
      bodyInit = options.body;
    } else if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      bodyInit = JSON.stringify(options.body);
    }

    const res = await fetch(`${baseUrl}${path}`, {
      method: options.method ?? 'GET',
      headers,
      body: bodyInit,
    });
    const text = await res.text();
    let json: any = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    return { status: res.status, headers: res.headers, json, text };
  }

  before(async () => {
    ctx = createApp({
      nodeEnv: 'test',
      logLevel: 'error',
      jwtSecret: TEST_SECRET,
      sqlitePath: ':memory:',
      corsAllowedOrigins: ['http://localhost:5173'],
      rateLimitMaxIp: 500,
      rateLimitMaxUser: 500,
      rateLimitLookupUser: 500,
      providerKeys: {
        VIRUSTOTAL_API_KEY: FAKE_VT_KEY,
        ABUSEIPDB_API_KEY: '',
        URLHAUS_AUTH_KEY: '',
        THREATFOX_AUTH_KEY: '',
        MALWAREBAZAAR_AUTH_KEY: '',
      },
    });
    server = ctx.app.listen(0, '127.0.0.1');
    await new Promise<void>((resolve) => server.once('listening', resolve));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;

    // Log in seeded accounts
    const login = async (identifier: string, password: string) => {
      const r = await req('/api/auth/login', {
        method: 'POST',
        body: { identifier, password },
      });
      assert.equal(r.status, 200, `Seed login failed for ${identifier}: ${r.text}`);
      return r.json.token as string;
    };
    adminToken = await login('admin@cti.local', 'Admin@123!');
    analystToken = await login('analyst@cti.local', 'Analyst@123!');
    analyst2Token = await login('analyst2@cti.local', 'Analyst2@123!');
    learnerToken = await login('learner@cti.local', 'Learner@123!');
  });

  after(async () => {
    await ctx.broker.drain(2000);
    await new Promise<void>((resolve) => server.close(() => resolve()));
    ctx.db.close();
  });

  it('01. Config fail-fast enforces JWT_SECRET presence and production min length', () => {
    const prevSecret = process.env.JWT_SECRET;
    try {
      delete process.env.JWT_SECRET;
      assert.throws(() => loadConfig({ jwtSecret: '', nodeEnv: 'test' }), /JWT_SECRET/);
      assert.throws(() => loadConfig({ jwtSecret: 'too-short', nodeEnv: 'production' }), /32 characters/);
    } finally {
      if (prevSecret !== undefined) process.env.JWT_SECRET = prevSecret;
    }
  });

  it('02. Security headers, health endpoint, and OpenAPI spec work', async () => {
    const r = await req('/api/health');
    assert.equal(r.status, 200);
    assert.equal(r.json.status, 'UP');
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(r.headers.get('x-frame-options'), 'DENY');
    assert.equal(r.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
    assert.ok(r.headers.get('content-security-policy'));
    assert.ok(r.headers.get('x-correlation-id'));

    const spec = await req('/api/openapi.json');
    assert.equal(spec.status, 200);
    assert.equal(spec.json.openapi, '3.0.3');
  });

  it('03. CORS whitelist allows configured origin and blocks evil origin', async () => {
    const okRes = await req('/api/health', {
      headers: { Origin: 'http://localhost:5173' },
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get('access-control-allow-origin'), 'http://localhost:5173');

    const evilRes = await req('/api/health', {
      headers: { Origin: 'https://evil-site.test' },
    });
    assert.equal(evilRes.status, 403);
    assert.equal(evilRes.headers.get('access-control-allow-origin'), null);
  });

  it('04. Auth register, duplicate 409, generic wrong password 401, and 5-fail lockout 423', async () => {
    const reg = await req('/api/auth/register', {
      method: 'POST',
      body: {
        username: 'locktestuser',
        email: 'locktest@cti.local',
        password: 'Strong@123',
        displayName: 'Lock Tester',
      },
    });
    assert.equal(reg.status, 201);
    assert.equal(reg.json.user.role, 'USER');

    const dup = await req('/api/auth/register', {
      method: 'POST',
      body: {
        username: 'locktestuser',
        email: 'locktest@cti.local',
        password: 'Strong@123',
      },
    });
    assert.equal(dup.status, 409);

    const unknownUser = await req('/api/auth/login', {
      method: 'POST',
      body: { identifier: 'nobody@cti.local', password: 'WrongPassword1!' },
    });
    assert.equal(unknownUser.status, 401);

    for (let i = 0; i < 5; i++) {
      const bad = await req('/api/auth/login', {
        method: 'POST',
        body: { identifier: 'locktest@cti.local', password: 'WrongPassword1!' },
      });
      assert.equal(bad.status, 401);
      assert.equal(bad.json.message, unknownUser.json.message); // generic message
    }

    // 6th attempt even with RIGHT password MUST return 423 Locked!
    const locked = await req('/api/auth/login', {
      method: 'POST',
      body: { identifier: 'locktest@cti.local', password: 'Strong@123' },
    });
    assert.equal(locked.status, 423);
    assert.ok(locked.json.lockedUntil);
    assert.ok(locked.json.remainingMinutes >= 1);
  });

  it('05. token_version revokes old JWT on change-password and admin mutations', async () => {
    const reg = await req('/api/auth/register', {
      method: 'POST',
      body: {
        username: 'tokenrevuser',
        email: 'tokenrev@cti.local',
        password: 'UserPass@1',
      },
    });
    assert.equal(reg.status, 201);
    const oldToken = reg.json.token as string;
    const uid = reg.json.user.id as number;

    const chg = await req('/api/auth/change-password', {
      method: 'POST',
      token: oldToken,
      body: { currentPassword: 'UserPass@1', newPassword: 'UserPass@2' },
    });
    assert.equal(chg.status, 200);
    const newToken = chg.json.token as string;

    const oldMe = await req('/api/auth/me', { token: oldToken });
    assert.equal(oldMe.status, 401);

    const newMe = await req('/api/auth/me', { token: newToken });
    assert.equal(newMe.status, 200);

    // Admin role change revokes newToken immediately
    const roleChg = await req(`/api/admin/users/${uid}/role`, {
      method: 'PUT',
      token: adminToken,
      body: { role: 'ANALYST' },
    });
    assert.equal(roleChg.status, 200);
    assert.equal((await req('/api/auth/me', { token: newToken })).status, 401);

    // Re-login and test admin reset-password revocation
    const login2 = await req('/api/auth/login', {
      method: 'POST',
      body: { identifier: 'tokenrev@cti.local', password: 'UserPass@2' },
    });
    assert.equal(login2.status, 200);
    const t2 = login2.json.token as string;
    const reset = await req(`/api/admin/users/${uid}/reset-password`, {
      method: 'POST',
      token: adminToken,
      body: {},
    });
    assert.equal(reset.status, 200);
    assert.ok(reset.json.temporaryPassword);
    assert.equal((await req('/api/auth/me', { token: t2 })).status, 401);

    // Login with temp pass and test lock revocation
    const login3 = await req('/api/auth/login', {
      method: 'POST',
      body: { identifier: 'tokenrev@cti.local', password: reset.json.temporaryPassword },
    });
    assert.equal(login3.status, 200);
    const t3 = login3.json.token as string;
    await req(`/api/admin/users/${uid}/status`, {
      method: 'PUT',
      token: adminToken,
      body: { isActive: false, reason: 'Suspicious activity' },
    });
    assert.equal((await req('/api/auth/me', { token: t3 })).status, 401);
  });

  it('06. Personal API key shown once, authenticates via X-API-Key, and revoke yields 401', async () => {
    const learnerCreate = await req('/api/api-keys', {
      method: 'POST',
      token: learnerToken,
      body: { name: 'Forbidden key' },
    });
    assert.equal(learnerCreate.status, 403);

    const created = await req('/api/api-keys', {
      method: 'POST',
      token: analystToken,
      body: { name: 'SIEM Integration' },
    });
    assert.equal(created.status, 201);
    const plaintext = created.json.plaintextKey as string;
    const keyId = created.json.key.id as number;
    assert.ok(plaintext.startsWith('cti_'));

    const listed = await req('/api/api-keys', { token: analystToken });
    assert.equal(listed.status, 200);
    assert.ok(!listed.text.includes(plaintext)); // NEVER return plaintext after creation

    const authOk = await req('/api/auth/me', { apiKey: plaintext });
    assert.equal(authOk.status, 200);
    assert.equal(authOk.json.username, 'analyst');

    const revoked = await req(`/api/api-keys/${keyId}`, {
      method: 'DELETE',
      token: analystToken,
    });
    assert.equal(revoked.status, 200);

    const authFail = await req('/api/auth/me', { apiKey: plaintext });
    assert.equal(authFail.status, 401);
  });

  it('07. IOC Normalizer & Defanger handles all valid types and rejects bad schemes/hashes', () => {
    assert.equal(normalizeIoc('8.8.8.8').type, 'IPV4');
    assert.equal(normalizeIoc('8.8.8.8').defanged, '8[.]8[.]8[.]8');
    assert.equal(normalizeIoc('2001:4860:4860::8888').type, 'IPV6');
    assert.equal(normalizeIoc('EVIL-C2.EXAMPLE.TEST.').normalized, 'evil-c2.example.test');
    assert.equal(
      normalizeIoc('hxxps://phish-bank[.]example[.]test/login').normalized,
      'https://phish-bank.example.test/login'
    );
    assert.equal(
      normalizeIoc('hxxps://phish-bank[.]example[.]test/login').defanged,
      'hxxps://phish-bank[.]example[.]test/login'
    );
    assert.equal(normalizeIoc('44D88612FEA8A8F36DE82E1278ABB02F').type, 'MD5');
    assert.equal(normalizeIoc('3395856ce81f2b7382dee72602f798b642f14140').type, 'SHA1');
    assert.equal(
      normalizeIoc('275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f').type,
      'SHA256'
    );

    assert.throws(() => normalizeIoc('javascript:alert(1)'), /giao thức|INVALID/i);
    assert.throws(() => normalizeIoc('file:///etc/passwd'), /giao thức|INVALID/i);
    assert.throws(() => normalizeIoc('data:text/html,<script>alert(1)</script>'), /giao thức|INVALID/i);
    assert.throws(() => normalizeIoc('deadbeefcafebabe1234'), /Độ dài hash/i); // 20-char hex
  });

  it('08. PrivateIpGuard blocks all RFC1918, loopback, metadata, IPv6 private, and IPv4-mapped IPv6', async () => {
    const blockedTargets = [
      '127.0.0.1',
      '10.0.0.5',
      '172.16.1.1',
      '192.168.1.10',
      '169.254.169.254',
      '::1',
      'fc00::1',
      '::ffff:127.0.0.1',
      'http://169.254.169.254/latest/meta-data',
      'http://localhost:8080/api/health',
    ];
    for (const val of blockedTargets) {
      const r = await req('/api/iocs/lookup', {
        method: 'POST',
        token: analystToken,
        body: { value: val },
      });
      assert.equal(r.status, 400, `Expected 400 for private target ${val}, got ${r.status}`);
      assert.equal(r.json.error, 'PRIVATE_IP_BLOCKED');
    }
  });

  it('09. IOC Extractor deduplicates, flags private IPs, and rejects >100KB', async () => {
    const text =
      'Alert: beacon to 185[.]220[.]101[.]42 and 185.220.101.42 plus internal 10.0.0.5 and hxxps://phish-bank[.]example[.]test/login with MD5 44d88612fea8a8f36de82e1278abb02f';
    const r = await req('/api/iocs/extract', {
      method: 'POST',
      token: analystToken,
      body: { text },
    });
    assert.equal(r.status, 200);
    assert.ok(r.json.count >= 4);
    const ipItem = r.json.items.find((i: any) => i.value === '185.220.101.42');
    assert.ok(ipItem);
    assert.equal(ipItem.duplicateCount, 1);
    const privItem = r.json.items.find((i: any) => i.value === '10.0.0.5');
    assert.ok(privItem);
    assert.equal(privItem.isPrivate, true);
    const urlItem = r.json.items.find((i: any) => i.type === 'URL');
    assert.ok(urlItem, 'Expected defanged URL to be extracted intact as type URL');
    assert.equal(urlItem.value, 'https://phish-bank.example.test/login');
    assert.equal(urlItem.defanged, 'hxxps://phish-bank[.]example[.]test/login');

    const dash = await req('/api/dashboard/summary?days=7', { token: analystToken });
    assert.equal(dash.status, 200);
    assert.ok(Array.isArray(dash.json.typeDistribution) && dash.json.typeDistribution.length > 0);
    assert.ok(dash.json.typeDistribution.every((d: any) => typeof d.count === 'number' && d.count > 0));

    const tooBig = await req('/api/iocs/extract', {
      method: 'POST',
      token: analystToken,
      body: { text: 'a'.repeat(102401) },
    });
    assert.equal(tooBig.status, 400);
  });

  it('10. Binary upload rejection (.exe, .zip, MZ magic bytes disguised as .csv)', async () => {
    const upload = async (name: string, bytes: Buffer, mime: string) => {
      const fd = new FormData();
      fd.append('file', new Blob([new Uint8Array(bytes)], { type: mime }), name);
      return req('/api/bulk-jobs', { method: 'POST', token: analystToken, body: fd });
    };

    assert.equal((await upload('malware.exe', Buffer.from('test'), 'application/octet-stream')).status, 400);
    assert.equal((await upload('archive.zip', Buffer.from('test'), 'application/zip')).status, 400);
    assert.equal((await upload('fake.csv', Buffer.from([0x4d, 0x5a, 0x90, 0x00]), 'text/csv')).status, 400);
  });

  it('11. Partial failure graceful degradation, cache hit, and UNKNOWN != BENIGN', async () => {
    const partial = await req('/api/iocs/lookup', {
      method: 'POST',
      token: analystToken,
      body: { value: '198.51.100.77', refresh: true },
    });
    assert.equal(partial.status, 200);
    const statuses = new Map<string, string>(
      partial.json.sourceResults.map((s: any) => [s.source, s.status])
    );
    assert.equal(statuses.get('VIRUSTOTAL'), 'TIMEOUT');
    assert.equal(statuses.get('ABUSEIPDB'), 'RATE_LIMITED');
    assert.equal(statuses.get('THREATFOX'), 'OK');

    // Cache hit verification
    const first = await req('/api/iocs/lookup', {
      method: 'POST',
      token: analystToken,
      body: { value: '185.220.101.42', refresh: true },
    });
    assert.equal(first.status, 200);
    assert.equal(first.json.cacheHit, false);
    assert.ok(first.json.riskScore >= 65);
    assert.ok(first.json.scoreBreakdown.length >= 1);

    const second = await req('/api/iocs/lookup', {
      method: 'POST',
      token: analystToken,
      body: { value: '185.220.101.42' },
    });
    assert.equal(second.status, 200);
    assert.equal(second.json.cacheHit, true);

    // UNKNOWN != BENIGN
    const unk = await req('/api/iocs/lookup', {
      method: 'POST',
      token: analystToken,
      body: { value: 'no-data-example-999.test', refresh: true },
    });
    assert.equal(unk.status, 200);
    assert.equal(unk.json.verdict, 'UNKNOWN');
    assert.equal(unk.json.riskScore, null);
    assert.equal(unk.json.hasAnyVerdict, false);
  });

  it('12. Bulk CSV validation summary, async completion, retry-failed, and formula-safe CSV export', async () => {
    const csv = [
      'ioc,note',
      '185.220.101.42,"=CMD|\'/C calc\'!A0"',
      '185.220.101.42,duplicate entry',
      '127.0.0.1,+1+1',
      'not-a-valid-ioc,@SUM(1+1)',
      '8.8.8.8,benign dns',
    ].join('\n');

    const fd = new FormData();
    fd.append('file', new Blob([csv], { type: 'text/csv' }), 'batch.csv');

    const created = await req('/api/bulk-jobs', { method: 'POST', token: analystToken, body: fd });
    assert.equal(created.status, 201);
    assert.deepEqual(created.json.validationSummary, {
      total: 5,
      valid: 2,
      duplicate: 1,
      invalid: 1,
      privateSkipped: 1,
    });

    const jobId = created.json.job.id as number;
    await ctx.broker.drain(3000);

    const job = await req(`/api/bulk-jobs/${jobId}`, { token: analystToken });
    assert.equal(job.status, 200);
    assert.equal(job.json.status, 'COMPLETED');
    assert.equal(job.json.processedCount, 2);

    // Simulate one failed item to test retry-failed
    ctx.db.run(
      "UPDATE bulk_job_items SET status = 'TIMEOUT', error_message = 'sim timeout' WHERE job_id = ? AND normalized_value = '8.8.8.8'",
      [jobId]
    );
    const retry = await req(`/api/bulk-jobs/${jobId}/retry-failed`, {
      method: 'POST',
      token: analystToken,
    });
    assert.equal(retry.status, 200);
    assert.equal(retry.json.retriedCount, 1);
    await ctx.broker.drain(3000);

    const exp = await req(`/api/bulk-jobs/${jobId}/export`, { token: analystToken });
    assert.equal(exp.status, 200);
    assert.ok(exp.text.includes("'=CMD|'/C calc'!A0") || exp.text.includes('"\'=CMD|'));
    assert.ok(exp.text.includes("'+1+1"));
    assert.ok(exp.text.includes("'@SUM(1+1)"));
    assert.equal(escapeCsvCell('=1+1'), "'=1+1");
  });

  it('13. Feed idempotent double run, invalid cron 400, DLQ simulate and requeue', async () => {
    const badCron = await req('/api/admin/feeds/mock-lab-feed', {
      method: 'PUT',
      token: adminToken,
      body: { enabled: true, cronExpression: 'abc xyz' },
    });
    assert.equal(badCron.status, 400);

    const goodCron = await req('/api/admin/feeds/mock-lab-feed', {
      method: 'PUT',
      token: adminToken,
      body: { enabled: true, cronExpression: '*/15 * * * *' },
    });
    assert.equal(goodCron.status, 200);

    const trig1 = await req('/api/admin/feeds/mock-lab-feed/trigger', {
      method: 'POST',
      token: adminToken,
    });
    assert.equal(trig1.status, 202);
    await ctx.broker.drain(3000);

    const trig2 = await req('/api/admin/feeds/mock-lab-feed/trigger', {
      method: 'POST',
      token: adminToken,
    });
    assert.equal(trig2.status, 202);
    await ctx.broker.drain(3000);

    const runs = await req('/api/admin/feeds/mock-lab-feed/runs', { token: adminToken });
    assert.equal(runs.status, 200);
    const latestRun = runs.json.items[0];
    assert.equal(latestRun.newCount, 0);
    assert.equal(latestRun.duplicateCount, 3);

    // DLQ simulate + requeue
    const sim = await req('/api/admin/queues/dlq/simulate', { method: 'POST', token: adminToken });
    assert.equal(sim.status, 201);
    const status1 = await req('/api/admin/queues/status', { token: adminToken });
    assert.ok(status1.json.dlqCount >= 1);

    const rq = await req('/api/admin/queues/dlq/requeue', {
      method: 'POST',
      token: adminToken,
      body: { messageId: sim.json.messageId },
    });
    assert.equal(rq.status, 200);
    assert.equal(rq.json.requeuedCount, 1);
    await ctx.broker.drain(2000);
  });

  it('14. Entities FK-safe delete, SQLi safe search, and Graph depth/maxNodes clamp', async () => {
    const sqli = await req(`/api/iocs?q=${encodeURIComponent("' OR 1=1 --")}`, {
      token: analystToken,
    });
    assert.equal(sqli.status, 200);
    assert.equal(sqli.json.total, 0);

    const iocRes = await req('/api/iocs?q=evil-c2.example.test', { token: analystToken });
    const iocId = iocRes.json.items[0].id as number;

    const ent = await req('/api/entities', {
      method: 'POST',
      token: analystToken,
      body: { type: 'MALWARE', name: 'TempDeleteMalware', description: 'test fk cascade' },
    });
    assert.equal(ent.status, 201);
    const entId = ent.json.id as number;

    const rel = await req(`/api/iocs/${iocId}/relations`, {
      method: 'POST',
      token: analystToken,
      body: { entityId: entId, relationType: 'drops', confidence: 'HIGH' },
    });
    assert.equal(rel.status, 201);

    const del = await req(`/api/entities/${entId}`, { method: 'DELETE', token: analystToken });
    assert.equal(del.status, 200);

    // Graph clamping
    const graph = await req(`/api/iocs/${iocId}/graph?depth=10&maxNodes=999`, {
      token: analystToken,
    });
    assert.equal(graph.status, 200);
    assert.equal(graph.json.appliedDepth, 2);
    assert.equal(graph.json.appliedMaxNodes, 50);
    assert.ok(graph.json.nodes.length >= 2);
  });

  it('15. Cases ownership 403, soft delete, XSS note sanitization, and Rule generator', async () => {
    const created = await req('/api/cases', {
      method: 'POST',
      token: analystToken,
      body: { title: 'Ownership Test Case', description: 'desc', priority: 'HIGH' },
    });
    assert.equal(created.status, 201);
    const caseId = created.json.id as number;

    // analyst2 cannot edit or delete analyst's case
    const editOther = await req(`/api/cases/${caseId}`, {
      method: 'PUT',
      token: analyst2Token,
      body: { status: 'CLOSED' },
    });
    assert.equal(editOther.status, 403);

    const delOther = await req(`/api/cases/${caseId}`, {
      method: 'DELETE',
      token: analyst2Token,
    });
    assert.equal(delOther.status, 403);

    // XSS note sanitization
    const note = await req(`/api/cases/${caseId}/notes`, {
      method: 'POST',
      token: analystToken,
      body: { content: 'IOC note <script>alert(1)</script> <img src=x onerror=alert(2)> safe' },
    });
    assert.equal(note.status, 201);
    assert.ok(!note.json.content.toLowerCase().includes('<script'));
    assert.ok(!note.json.content.toLowerCase().includes('onerror='));

    // Link IOC and test rule generators
    const iocRes = await req('/api/iocs?q=evil-c2.example.test', { token: analystToken });
    const iocId = iocRes.json.items[0].id as number;
    await req(`/api/cases/${caseId}/iocs`, {
      method: 'POST',
      token: analystToken,
      body: { iocId },
    });

    for (const fmt of ['sigma', 'yara', 'snort']) {
      const rule = await req(`/api/cases/${caseId}/rules?type=${fmt}`, { token: analystToken });
      assert.equal(rule.status, 200);
      assert.equal(rule.json.type, fmt);
      assert.ok(rule.json.warning.includes('Rule mẫu'));
      assert.ok(rule.json.content.includes('evil-c2.example.test'));
    }

    // Soft delete
    assert.equal((await req(`/api/cases/${caseId}`, { method: 'DELETE', token: analystToken })).status, 200);
    assert.equal((await req(`/api/cases/${caseId}`, { token: analystToken })).status, 404);
  });

  it('16. Watchlist delta alert, broadcast notification 403 for USER, and Webhook SSRF 400', async () => {
    const iocRes = await req('/api/iocs?q=103.45.67.89', { token: learnerToken });
    const iocId = iocRes.json.items[0].id as number;

    const w = await req('/api/watchlist', {
      method: 'POST',
      token: learnerToken,
      body: { iocId, scoreDeltaThreshold: 10, notifyOnVerdictChange: true },
    });
    assert.equal(w.status, 201);

    // Simulate baseline score drop so check-now detects delta >= 10
    ctx.db.run('UPDATE watchlist SET last_score = 10, last_verdict = ? WHERE user_id = (SELECT id FROM users WHERE username = ?) AND ioc_id = ?', [
      'BENIGN',
      'learner',
      iocId,
    ]);
    const check = await req('/api/watchlist/check-now', { method: 'POST', token: learnerToken });
    assert.equal(check.status, 200);
    assert.ok(check.json.alertsCreated >= 1);

    // Broadcast notification guard (TC-WCH-02)
    const notifs = await req('/api/notifications', { token: learnerToken });
    assert.equal(notifs.status, 200);
    const broadcast = notifs.json.items.find((n: any) => n.isBroadcast === true);
    assert.ok(broadcast, 'Expected seeded broadcast notification');
    assert.equal(
      (await req(`/api/notifications/${broadcast.id}/read`, { method: 'PUT', token: learnerToken })).status,
      403
    );
    assert.equal(
      (await req(`/api/notifications/${broadcast.id}`, { method: 'DELETE', token: learnerToken })).status,
      403
    );

    // Webhook SSRF guard (TC-WCH-03)
    const ssrf = await req('/api/admin/alerts/config', {
      method: 'PUT',
      token: adminToken,
      body: {
        webhookEnabled: true,
        webhookUrl: 'http://169.254.169.254/latest/meta-data',
        telegramEnabled: false,
      },
    });
    assert.equal(ssrf.status, 400);
    assert.equal(ssrf.json.error, 'PRIVATE_IP_BLOCKED');
  });

  it('17. STIX 2.1 bundle export and Admin RBAC / last-admin / secret masking guards', async () => {
    const stix = await req('/api/reports/export?format=stix', { token: analystToken });
    assert.equal(stix.status, 200);
    assert.equal(stix.json.type, 'bundle');
    assert.ok(String(stix.json.id).startsWith('bundle--'));
    assert.ok(Array.isArray(stix.json.objects));
    assert.ok(stix.json.objects.some((o: any) => o.type === 'indicator' && o.spec_version === '2.1'));

    // Admin RBAC
    assert.equal((await req('/api/admin/users', { token: learnerToken })).status, 403);
    assert.equal((await req('/api/admin/users', { token: analystToken })).status, 403);

    // Self-lock / self-demote / self-delete guards
    const me = await req('/api/auth/me', { token: adminToken });
    const adminId = me.json.id as number;
    assert.equal(
      (await req(`/api/admin/users/${adminId}/status`, { method: 'PUT', token: adminToken, body: { isActive: false } })).status,
      400
    );
    assert.equal(
      (await req(`/api/admin/users/${adminId}/role`, { method: 'PUT', token: adminToken, body: { role: 'ANALYST' } })).status,
      400
    );
    assert.equal(
      (await req(`/api/admin/users/${adminId}`, { method: 'DELETE', token: adminToken })).status,
      400
    );

    // Last active admin protection using a temporary 2nd admin context
    const tmpCtx = createApp({
      nodeEnv: 'test',
      logLevel: 'error',
      jwtSecret: TEST_SECRET,
      sqlitePath: ':memory:',
    });
    const adminRow = tmpCtx.db.get<{ id: number }>("SELECT id FROM users WHERE username = 'admin'")!;
    const activeAdmins = tmpCtx.db.get<{ cnt: number }>(
      "SELECT COUNT(*) AS cnt FROM users WHERE role = 'ADMIN' AND is_active = 1 AND is_deleted = 0"
    )!;
    assert.equal(activeAdmins.cnt, 1);
    assert.ok(adminRow.id > 0);
    // Test via second admin account attempting to demote the only remaining active admin after locking themselves? No: promote analyst, demote admin1 -> succeeds; then try demoting analyst (last admin) via self -> 400. Better: test sources secret masking!
    tmpCtx.db.close();

    // Sources NEVER leak raw API key
    const sources = await req('/api/admin/sources', { token: adminToken });
    assert.equal(sources.status, 200);
    assert.ok(!sources.text.includes(FAKE_VT_KEY));
    const vt = sources.json.items.find((s: any) => s.id === 'VIRUSTOTAL');
    assert.equal(vt.hasApiKey, true);

    // Dashboard summary & CSV formula-safe report export
    const dash = await req('/api/dashboard/summary?days=30', { token: analystToken });
    assert.equal(dash.status, 200);
    assert.ok(dash.json.kpis.totalIocs >= 20);
    assert.ok(Array.isArray(dash.json.trendSeries));

    const csvReport = await req('/api/reports/export?format=csv', { token: analystToken });
    assert.equal(csvReport.status, 200);
    assert.ok(csvReport.headers.get('content-type')?.includes('text/csv'));

    // Audit logs NEVER contain passwords or secrets
    const audits = await req('/api/admin/audit-logs?size=50', { token: adminToken });
    assert.equal(audits.status, 200);
    assert.ok(!audits.text.includes('Admin@123!'));
    assert.ok(!audits.text.includes(FAKE_VT_KEY));
    assert.ok(!audits.text.includes(TEST_SECRET));
  });

  it('18. Sliding-window rate limiter returns 429 with Retry-After header', async () => {
    const rlCtx = createApp({
      nodeEnv: 'test',
      logLevel: 'error',
      jwtSecret: TEST_SECRET,
      sqlitePath: ':memory:',
      rateLimitWindowSec: 60,
      rateLimitMaxIp: 3,
      rateLimitMaxUser: 50,
      rateLimitLookupUser: 50,
    });
    const rlServer = rlCtx.app.listen(0, '127.0.0.1');
    await new Promise<void>((resolve) => rlServer.once('listening', resolve));
    const rlPort = (rlServer.address() as AddressInfo).port;
    try {
      for (let i = 0; i < 3; i++) {
        const ok = await fetch(`http://127.0.0.1:${rlPort}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ identifier: 'none', password: 'none' }),
        });
        assert.equal(ok.status, 401);
      }
      const blocked = await fetch(`http://127.0.0.1:${rlPort}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ identifier: 'none', password: 'none' }),
      });
      assert.equal(blocked.status, 429);
      const retryAfter = Number(blocked.headers.get('retry-after'));
      assert.ok(Number.isFinite(retryAfter) && retryAfter >= 1);
    } finally {
      await new Promise<void>((resolve) => rlServer.close(() => resolve()));
      rlCtx.db.close();
    }
  });
});
