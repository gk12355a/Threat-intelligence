import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { createApp } from '../app';
import {
  ReportExportContext,
  ReportExportItem,
  ReportExportRegistry,
  ReportExportResult,
  ReportExportStrategy,
} from '../services/reportExportService';
import {
  RuleFormatStrategy,
  RuleGenerationContext,
  RuleGenerationResult,
  RuleGeneratorRegistry,
} from '../services/ruleGenerator';

describe('SentinelCTI Backend — SOLID Architecture & N+1 Performance Suite', () => {
  let ctx: ReturnType<typeof createApp>;
  let server: http.Server;
  let baseUrl: string;
  let analystToken = '';

  const TEST_SECRET = 'test-secret-at-least-32-chars-long-sentinelcti-2026!';

  async function apiGet(path: string, token = analystToken) {
    ctx.db.resetQueryCount();
    const res = await fetch(`${baseUrl}${path}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const text = await res.text();
    const queries = ctx.db.getQueryCount();
    let json: any = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    return { status: res.status, headers: res.headers, text, json, queries };
  }

  before(async () => {
    ctx = createApp({
      nodeEnv: 'test',
      logLevel: 'error',
      jwtSecret: TEST_SECRET,
      sqlitePath: ':memory:',
      rateLimitMaxIp: 1000,
      rateLimitMaxUser: 1000,
      rateLimitLookupUser: 1000,
    });
    server = ctx.app.listen(0, '127.0.0.1');
    await new Promise<void>((resolve) => server.once('listening', resolve));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;

    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identifier: 'analyst@cti.local', password: 'Analyst@123!' }),
    });
    assert.equal(loginRes.status, 200);
    const loginJson = (await loginRes.json()) as { token: string };
    analystToken = loginJson.token;
  });

  after(async () => {
    await ctx.broker.drain(2000);
    await new Promise<void>((resolve) => server.close(() => resolve()));
    ctx.db.close();
  });

  it('01. QueryObservable counter tracks get/all/run and ignores exec', () => {
    ctx.db.resetQueryCount();
    assert.equal(ctx.db.getQueryCount(), 0);
    ctx.db.exec('SELECT 1;');
    assert.equal(ctx.db.getQueryCount(), 0);
    ctx.db.get('SELECT 1 AS v');
    ctx.db.all('SELECT 1 AS v');
    ctx.db.run('UPDATE tags SET name = name WHERE id = -1');
    assert.equal(ctx.db.getQueryCount(), 3);
  });

  it('02. Batched repository loaders guard empty arrays (0 queries) and chunk >400 IDs', () => {
    ctx.db.resetQueryCount();
    assert.equal(ctx.iocRepository.loadTagsByIocIds([]).size, 0);
    assert.equal(ctx.iocRepository.loadMitreByIocIds([]).size, 0);
    assert.equal(ctx.iocRepository.loadRelationsByIocIds([]).size, 0);
    assert.equal(ctx.iocRepository.loadPeerIocsByEntityIds([], 1).size, 0);
    assert.equal(ctx.db.getQueryCount(), 0);

    // 450 distinct IDs must execute in 2 chunked queries (<= 400 params per batch)
    const manyIds = Array.from({ length: 450 }, (_, idx) => idx + 1);
    ctx.db.resetQueryCount();
    const tagsMap = ctx.iocRepository.loadTagsByIocIds(manyIds);
    assert.equal(ctx.db.getQueryCount(), 2);
    assert.ok(tagsMap.size > 0);
  });

  it('03. GET /api/iocs?size=50 executes <= 5 SQL queries with 21+ seeded IOCs', async () => {
    const r = await apiGet('/api/iocs?size=50');
    assert.equal(r.status, 200);
    assert.ok(r.json.items.length >= 21);
    assert.ok(r.json.items.some((it: any) => it.tags.length > 0));
    console.log(`[perf] GET /api/iocs?size=50 -> ${r.queries} queries (${r.json.items.length} IOCs)`);
    assert.ok(r.queries <= 5, `Expected <= 5 queries, got ${r.queries}`);
  });

  it('04. GET /api/reports/export?format=stix|csv|json executes <= 8 SQL queries (no 1+3N N+1)', async () => {
    const stix = await apiGet('/api/reports/export?format=stix');
    assert.equal(stix.status, 200);
    assert.equal(stix.json.type, 'bundle');
    assert.ok(stix.json.objects.some((o: any) => o.type === 'indicator'));
    console.log(`[perf] GET /api/reports/export?format=stix -> ${stix.queries} queries`);
    assert.ok(stix.queries <= 8, `Expected <= 8 STIX queries, got ${stix.queries}`);

    const csv = await apiGet('/api/reports/export?format=csv');
    assert.equal(csv.status, 200);
    assert.ok(csv.headers.get('content-type')?.includes('text/csv'));
    console.log(`[perf] GET /api/reports/export?format=csv -> ${csv.queries} queries`);
    assert.ok(csv.queries <= 8, `Expected <= 8 CSV queries, got ${csv.queries}`);

    const json = await apiGet('/api/reports/export?format=json');
    assert.equal(json.status, 200);
    assert.ok(json.json.count >= 21);
    console.log(`[perf] GET /api/reports/export?format=json -> ${json.queries} queries`);
    assert.ok(json.queries <= 8, `Expected <= 8 JSON queries, got ${json.queries}`);
  });

  it('05. GET /api/dashboard/summary?days=30 executes <= 14 SQL queries', async () => {
    const r = await apiGet('/api/dashboard/summary?days=30');
    assert.equal(r.status, 200);
    assert.ok(r.json.kpis.totalIocs >= 21);
    assert.ok(Array.isArray(r.json.topSources) && r.json.topSources.length > 0);
    assert.equal(r.json.recentIocs.length, r.json.recentHighRisk.length);
    console.log(`[perf] GET /api/dashboard/summary?days=30 -> ${r.queries} queries`);
    assert.ok(r.queries <= 14, `Expected <= 14 dashboard queries, got ${r.queries}`);
  });

  it('06. GET /api/iocs/2/graph?depth=2 executes <= 8 SQL queries (batched peer loader)', async () => {
    const r = await apiGet('/api/iocs/2/graph?depth=2');
    assert.equal(r.status, 200);
    assert.ok(r.json.nodes.length >= 4);
    assert.ok(r.json.edges.length >= 3);
    console.log(`[perf] GET /api/iocs/2/graph?depth=2 -> ${r.queries} queries (${r.json.nodes.length} nodes)`);
    assert.ok(r.queries <= 8, `Expected <= 8 graph queries, got ${r.queries}`);
  });

  it('07. GET /api/entities, /api/entities/:id, /api/cases, /api/cases/:id stay O(1) constant', async () => {
    const entList = await apiGet('/api/entities');
    assert.equal(entList.status, 200);
    assert.ok(entList.json.items.some((e: any) => e.linkedIocCount > 0));
    console.log(`[perf] GET /api/entities -> ${entList.queries} queries`);
    assert.ok(entList.queries <= 4, `Expected <= 4 queries, got ${entList.queries}`);

    const entDetail = await apiGet('/api/entities/1');
    assert.equal(entDetail.status, 200);
    assert.ok(entDetail.json.linkedIocs.length >= 2);
    console.log(`[perf] GET /api/entities/1 -> ${entDetail.queries} queries`);
    assert.ok(entDetail.queries <= 5, `Expected <= 5 queries, got ${entDetail.queries}`);

    const caseList = await apiGet('/api/cases');
    assert.equal(caseList.status, 200);
    assert.ok(caseList.json.items.some((c: any) => c.iocCount > 0 && c.noteCount > 0));
    console.log(`[perf] GET /api/cases -> ${caseList.queries} queries`);
    assert.ok(caseList.queries <= 4, `Expected <= 4 queries, got ${caseList.queries}`);

    const caseDetail = await apiGet('/api/cases/1');
    assert.equal(caseDetail.status, 200);
    assert.ok(caseDetail.json.iocs.length >= 3);
    console.log(`[perf] GET /api/cases/1 -> ${caseDetail.queries} queries`);
    assert.ok(caseDetail.queries <= 6, `Expected <= 6 queries, got ${caseDetail.queries}`);

    // Verify query count stays strictly constant after linking 5 more IOCs to entity 1 and case 1
    const extraIocs = ctx.db.all<{ id: number }>(
      'SELECT id FROM iocs WHERE id NOT IN (SELECT ioc_id FROM ioc_relations WHERE entity_id = 1) LIMIT 5'
    );
    const now = new Date().toISOString();
    for (const row of extraIocs) {
      ctx.db.run(
        'INSERT OR IGNORE INTO ioc_relations (ioc_id, entity_id, relation_type, confidence, source, created_at) VALUES (?, 1, ?, ?, ?, ?)',
        [row.id, 'linked_test', 'MEDIUM', 'PerfTest', now]
      );
      ctx.db.run('INSERT OR IGNORE INTO case_iocs (case_id, ioc_id, added_at) VALUES (1, ?, ?)', [
        row.id,
        now,
      ]);
    }

    const entDetailAfter = await apiGet('/api/entities/1');
    assert.equal(entDetailAfter.status, 200);
    assert.equal(entDetailAfter.json.linkedIocs.length, entDetail.json.linkedIocs.length + extraIocs.length);
    assert.equal(entDetailAfter.queries, entDetail.queries, 'Entity detail query count must stay O(1)');

    const caseDetailAfter = await apiGet('/api/cases/1');
    assert.equal(caseDetailAfter.status, 200);
    assert.equal(caseDetailAfter.json.iocs.length, caseDetail.json.iocs.length + extraIocs.length);
    assert.equal(caseDetailAfter.queries, caseDetail.queries, 'Case detail query count must stay O(1)');
  });

  it('08. OCP Strategy Registries support custom ReportExportStrategy & RuleFormatStrategy without core changes', async () => {
    class NdjsonExportStrategy implements ReportExportStrategy {
      public readonly format = 'ndjson';
      public readonly contentType = 'application/x-ndjson; charset=utf-8';
      public readonly fileExtension = 'ndjson';
      export(items: ReportExportItem[], context: ReportExportContext): ReportExportResult {
        return {
          contentType: this.contentType,
          filename: `sentinelcti-custom-${context.dateStamp}.${this.fileExtension}`,
          body: items.map((it) => JSON.stringify({ value: it.summary.value, verdict: it.summary.verdict })).join('\n'),
        };
      }
    }

    class KqlRuleStrategy implements RuleFormatStrategy {
      public readonly format = 'kql';
      generate(context: RuleGenerationContext): RuleGenerationResult {
        const list = context.iocs.map((i) => `"${i.value}"`).join(', ');
        return {
          type: this.format,
          filename: `sentinelcti_${context.safeSlug}.kql`,
          content: `DeviceNetworkEvents | where RemoteIP in (${list})`,
          warning: 'Custom KQL template',
        };
      }
    }

    // Standalone registry instances
    const exportReg = new ReportExportRegistry().register(new NdjsonExportStrategy());
    assert.equal(exportReg.get('ndjson').format, 'ndjson');
    assert.throws(() => exportReg.get('xml'), /INVALID_FORMAT|format=ndjson/);

    const ruleReg = new RuleGeneratorRegistry().register(new KqlRuleStrategy());
    const gen = ruleReg.generate('kql', 'Test KQL', [
      { value: '185.220.101.42', defangedValue: '185[.]220[.]101[.]42', type: 'IPV4', verdict: 'MALICIOUS', riskScore: 95 },
    ]);
    assert.equal(gen.type, 'kql');
    assert.ok(gen.content.includes('185.220.101.42'));
    assert.throws(() => ruleReg.get('spl'), /INVALID_RULE_TYPE|type=kql/);

    // End-to-end via live app container registries (zero route edits!)
    ctx.reportExportRegistry.register(new NdjsonExportStrategy());
    ctx.ruleGeneratorRegistry.register(new KqlRuleStrategy());

    const ndjsonRes = await apiGet('/api/reports/export?format=ndjson');
    assert.equal(ndjsonRes.status, 200);
    assert.ok(ndjsonRes.headers.get('content-type')?.includes('application/x-ndjson'));
    const lines = ndjsonRes.text.trim().split('\n');
    assert.ok(lines.length >= 21);

    const kqlRes = await apiGet('/api/iocs/1/rules?type=kql');
    assert.equal(kqlRes.status, 200);
    assert.equal(kqlRes.json.type, 'kql');
    assert.ok(kqlRes.json.content.includes('DeviceNetworkEvents'));

    const unknownFmt = await apiGet('/api/reports/export?format=unknownfmt');
    assert.equal(unknownFmt.status, 400);
  });

  it('09. EXPLAIN QUERY PLAN confirms index usage on filtered iocs and ioc_tags', () => {
    const iocVerdictPlan = ctx.db.all<{ detail: string }>(
      "EXPLAIN QUERY PLAN SELECT * FROM iocs WHERE verdict = 'MALICIOUS'"
    );
    const verdictDetail = iocVerdictPlan.map((r) => r.detail).join(' | ');
    assert.match(verdictDetail, /USING INDEX idx_iocs_verdict/i, `Unexpected plan: ${verdictDetail}`);

    const iocUpdatedSortPlan = ctx.db.all<{ detail: string }>(
      'EXPLAIN QUERY PLAN SELECT * FROM iocs ORDER BY updated_at DESC, id DESC LIMIT 20'
    );
    const sortDetail = iocUpdatedSortPlan.map((r) => r.detail).join(' | ');
    assert.match(sortDetail, /USING INDEX idx_iocs_updated_at/i, `Unexpected plan: ${sortDetail}`);

    const iocTagsPlan = ctx.db.all<{ detail: string }>(
      'EXPLAIN QUERY PLAN SELECT it.ioc_id, t.id, t.name FROM tags t INNER JOIN ioc_tags it ON it.tag_id = t.id WHERE it.ioc_id IN (1, 2, 3)'
    );
    const tagsDetail = iocTagsPlan.map((r) => r.detail).join(' | ');
    assert.match(tagsDetail, /USING (COVERING )?INDEX (idx_ioc_tags_ioc_id|sqlite_autoindex_ioc_tags)/i, `Unexpected plan: ${tagsDetail}`);

    const tagReversePlan = ctx.db.all<{ detail: string }>(
      'EXPLAIN QUERY PLAN SELECT ioc_id FROM ioc_tags WHERE tag_id = 1'
    );
    const reverseDetail = tagReversePlan.map((r) => r.detail).join(' | ');
    assert.match(reverseDetail, /USING (COVERING )?INDEX idx_ioc_tags_tag_id/i, `Unexpected plan: ${reverseDetail}`);

    const indexes = ctx.db.all<{ name: string }>(
      "SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'idx_%'"
    );
    const indexNames = new Set(indexes.map((i) => i.name));
    const expectedIndexes = [
      'idx_iocs_updated_at',
      'idx_iocs_created_at',
      'idx_iocs_risk_updated',
      'idx_ioc_tags_ioc_id',
      'idx_ioc_tags_tag_id',
      'idx_ioc_mitre_ioc_id',
      'idx_ioc_mitre_tech_id',
      'idx_ioc_relations_ioc_id',
      'idx_ioc_relations_entity_id',
      'idx_score_snapshots_ioc_recorded',
      'idx_lookup_history_user_created',
      'idx_lookup_history_created',
      'idx_bulk_jobs_user_created',
      'idx_bulk_job_items_job_status',
      'idx_cases_active_updated',
      'idx_case_iocs_case_id',
      'idx_case_notes_case_created',
      'idx_watchlist_user_created',
      'idx_notifications_user_read_created',
      'idx_feed_runs_feed_started',
      'idx_audit_logs_action_status_created',
    ];
    for (const name of expectedIndexes) {
      assert.ok(indexNames.has(name), `Missing required index: ${name}`);
    }
  });
});
