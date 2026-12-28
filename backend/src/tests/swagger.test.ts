import assert from 'node:assert/strict';
import http from 'node:http';
import { after, before, describe, it } from 'node:test';
import { createApp } from '../app';

describe('SentinelCTI Swagger UI & OpenAPI 3.0.3 Suite', () => {
  let server: http.Server;
  let baseUrl: string;
  let closeDb: () => void;

  before(async () => {
    const instance = createApp({
      jwtSecret: 'swagger-test-secret-key-at-least-32-chars-long',
      sqlitePath: ':memory:',
      nodeEnv: 'test',
      rateLimitMaxIp: 1000,
    });
    closeDb = () => instance.db.close();
    server = http.createServer(instance.app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    closeDb();
  });

  it('01. GET /api/docs/ serves Swagger UI HTML with route-scoped CSP', async () => {
    const res = await fetch(`${baseUrl}/api/docs/`);
    assert.equal(res.status, 200);
    const ct = res.headers.get('content-type') || '';
    assert.match(ct, /text\/html/i);
    const csp = res.headers.get('content-security-policy') || '';
    assert.match(csp, /script-src 'self' 'unsafe-inline'/);
    const html = await res.text();
    assert.match(html, /swagger-ui/i);
    assert.match(html, /SentinelCTI/);
  });

  it('02. GET /api/openapi.json returns full OpenAPI 3.0.3 spec covering all route groups', async () => {
    const res = await fetch(`${baseUrl}/api/openapi.json`);
    assert.equal(res.status, 200);
    const spec = (await res.json()) as {
      openapi: string;
      components: { securitySchemes: Record<string, unknown> };
      paths: Record<string, Record<string, unknown>>;
    };
    assert.equal(spec.openapi, '3.0.3');
    assert.ok(spec.components.securitySchemes.bearerAuth);
    assert.ok(spec.components.securitySchemes.apiKeyAuth);

    let operationCount = 0;
    for (const methods of Object.values(spec.paths)) {
      operationCount += Object.keys(methods).length;
    }
    assert.ok(operationCount >= 70, `Expected >= 70 documented operations, got ${operationCount}`);

    for (const mustHave of [
      '/health',
      '/auth/login',
      '/iocs/lookup',
      '/iocs/extract',
      '/bulk-jobs',
      '/cases/{id}/rules',
      '/watchlist/check-now',
      '/reports/export',
      '/admin/queues/dlq/requeue',
      '/admin/alerts/config',
    ]) {
      assert.ok(spec.paths[mustHave], `Missing path in OpenAPI spec: ${mustHave}`);
    }
  });

  it('03. Strict CSP remains intact on non-docs API endpoints', async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy') || '';
    assert.equal(csp, "default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
  });
});
