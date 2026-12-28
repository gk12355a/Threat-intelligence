import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { createAsyncApp } from '../app';
import { loadConfig } from '../config/env';
import {
  BrokerDriverRegistry,
  createBrokerAdapter,
  InMemoryAsyncBroker,
} from '../adapters/broker';
import {
  RabbitMqBrokerAdapter,
  AmqpChannelLike,
  AmqpConnectionLike,
} from '../adapters/broker/rabbitMqBrokerAdapter';
import {
  CacheDriverRegistry,
  createAsyncCacheAdapter,
  InMemoryAsyncCacheAdapter,
  RedisCacheAdapter,
  RedisClientLike,
} from '../adapters/cache/redisCacheAdapter';
import {
  DbDriverRegistry,
  createDbAdapter,
} from '../adapters/db/factory';
import {
  PostgresClientLike,
  PostgresDbAdapter,
  PostgresPoolLike,
} from '../adapters/db/postgresAdapter';
import { translateSqlToPostgres } from '../adapters/db/sqlTranslator';
import {
  createAsyncRateLimiter,
  InMemoryAsyncRateLimiter,
  RateLimiterDriverRegistry,
  RedisEvalClientLike,
  RedisRateLimiterAdapter,
  SLIDING_WINDOW_LUA_SCRIPT,
} from '../adapters/rateLimiter/redisRateLimiterAdapter';
import { ConsumeMessage } from 'amqplib';

const TEST_SECRET = 'test-secret-at-least-32-chars-long-sentinelcti-2026!';

describe('SentinelCTI Infrastructure Adapters — PostgreSQL, Redis, RabbitMQ', () => {
  it('01. Env config fails fast when external drivers miss required connection vars', () => {
    const saved: Record<string, string | undefined> = {
      DB_DRIVER: process.env.DB_DRIVER,
      DATABASE_URL: process.env.DATABASE_URL,
      POSTGRES_HOST: process.env.POSTGRES_HOST,
      POSTGRES_DB: process.env.POSTGRES_DB,
      POSTGRES_USER: process.env.POSTGRES_USER,
      CACHE_DRIVER: process.env.CACHE_DRIVER,
      REDIS_URL: process.env.REDIS_URL,
      BROKER_DRIVER: process.env.BROKER_DRIVER,
      RABBITMQ_URL: process.env.RABBITMQ_URL,
    };
    try {
      for (const k of Object.keys(saved)) delete process.env[k];

      assert.throws(
        () => loadConfig({ jwtSecret: TEST_SECRET, dbDriver: 'postgres', databaseUrl: '' }),
        /DB_DRIVER=postgres/
      );
      assert.throws(
        () =>
          loadConfig({
            jwtSecret: TEST_SECRET,
            dbDriver: 'postgres',
            databaseUrl: '',
            postgresHost: 'localhost',
            postgresDb: 'sentinelcti',
            postgresUser: '',
          }),
        /POSTGRES_USER/
      );
      // Succeeds with DATABASE_URL alone
      const pgUrlCfg = loadConfig({
        jwtSecret: TEST_SECRET,
        dbDriver: 'postgres',
        databaseUrl: 'postgresql://u:p@host:5432/db',
        postgresSsl: true,
        dbPoolMax: 20,
      });
      assert.equal(pgUrlCfg.postgresSsl, true);
      assert.equal(pgUrlCfg.dbPoolMax, 20);

      // Succeeds with host + db + user
      const pgPartsCfg = loadConfig({
        jwtSecret: TEST_SECRET,
        dbDriver: 'postgres',
        databaseUrl: '',
        postgresHost: 'pg.local',
        postgresDb: 'sentinelcti',
        postgresUser: 'sentinel',
      });
      assert.equal(pgPartsCfg.postgresHost, 'pg.local');

      assert.throws(
        () => loadConfig({ jwtSecret: TEST_SECRET, cacheDriver: 'redis', redisUrl: '' }),
        /CACHE_DRIVER=redis/
      );
      assert.throws(
        () => loadConfig({ jwtSecret: TEST_SECRET, brokerDriver: 'rabbitmq', rabbitmqUrl: '' }),
        /BROKER_DRIVER=rabbitmq/
      );
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  it('02. translateSqlToPostgres converts placeholders, skips quotes/comments, rewrites idioms', () => {
    const sql = `
      -- comment with ? placeholder and is_active = 1
      /* block ? /* nested ? */ comment */
      SELECT id, "weird?col" FROM users
      WHERE note = 'what? it''s ok?' AND role = ? AND is_active = 1 AND is_deleted = 0
        AND name != ? AND enabled = 1 AND is_read = 0 AND is_revoked = 0 AND has_any_verdict = 1
    `;
    const translated = translateSqlToPostgres(sql);
    assert.ok(translated.includes("'what? it''s ok?'"), 'Must preserve single-quoted literal with escapes');
    assert.ok(translated.includes('"weird?col"'), 'Must preserve double-quoted identifier');
    assert.ok(translated.includes('-- comment with ? placeholder and is_active = 1'), 'Must skip line comment');
    assert.ok(translated.includes('/* block ? /* nested ? */ comment */'), 'Must skip nested block comment');
    assert.ok(translated.includes('role = $1'));
    assert.ok(translated.includes('name != $2'));
    assert.ok(translated.includes('is_active = TRUE'));
    assert.ok(translated.includes('is_deleted = FALSE'));
    assert.ok(translated.includes('enabled = TRUE'));
    assert.ok(translated.includes('is_read = FALSE'));
    assert.ok(translated.includes('is_revoked = FALSE'));
    assert.ok(translated.includes('has_any_verdict = TRUE'));
    assert.ok(!translated.includes('role = ?'));

    // INSERT OR IGNORE -> ON CONFLICT DO NOTHING
    const ins = translateSqlToPostgres('INSERT OR IGNORE INTO tags (name) VALUES (?);');
    assert.equal(ins, 'INSERT INTO tags (name) VALUES ($1) ON CONFLICT DO NOTHING;');

    const alreadyConflict = translateSqlToPostgres(
      'INSERT OR IGNORE INTO watchlist (user_id, ioc_id) VALUES (?, ?) ON CONFLICT DO NOTHING'
    );
    assert.equal(
      alreadyConflict.match(/ON CONFLICT/g)?.length,
      1,
      'Must not duplicate ON CONFLICT clause'
    );
  });

  it('03. PostgresDbAdapter handles RETURNING id, skip non-id tables, transactions, rollback, ping, close', async () => {
    const queries: { text: string; values?: unknown[] }[] = [];
    let ended = false;
    let released = 0;

    const makeClient = (shouldFailOn?: string): PostgresClientLike => ({
      async query(text, values) {
        queries.push({ text, values });
        if (shouldFailOn && text.includes(shouldFailOn)) {
          throw new Error('simulated db error');
        }
        if (text.includes('RETURNING id')) {
          return { rows: [{ id: '42' }], rowCount: 1 };
        }
        return { rows: [{ ok: 1 }], rowCount: 1 };
      },
      release() {
        released += 1;
      },
    });

    let failInsert = false;
    const pool: PostgresPoolLike = {
      async query(text, values) {
        queries.push({ text, values });
        if (text.includes('RETURNING id')) {
          return { rows: [{ id: '7' }], rowCount: 1 };
        }
        return { rows: [{ ok: 1 }], rowCount: 1 };
      },
      async connect() {
        return makeClient(failInsert ? 'cases' : undefined);
      },
      async end() {
        ended = true;
      },
    };

    const pg = new PostgresDbAdapter({ pool });
    assert.equal(pg.dialect, 'postgres');

    // Table with BIGSERIAL id gets RETURNING id
    const insUser = await pg.run(
      'INSERT INTO users (username, is_active) VALUES (?, ?)',
      ['alice', true]
    );
    assert.equal(insUser.lastInsertRowid, 7);
    assert.equal(insUser.changes, 1);
    assert.match(queries.at(-1)!.text, /RETURNING id$/);

    // Join table without id does NOT get RETURNING id
    await pg.run('INSERT OR IGNORE INTO ioc_tags (ioc_id, tag_id) VALUES (?, ?)', [1, 2]);
    assert.match(queries.at(-1)!.text, /ON CONFLICT DO NOTHING$/);
    assert.ok(!queries.at(-1)!.text.includes('RETURNING id'));

    // Successful transaction uses dedicated client with BEGIN -> query -> COMMIT -> release
    const txRes = await pg.transaction(async (tx) => {
      const r = await tx.run('INSERT INTO tags (name) VALUES (?)', ['botnet']);
      return r.lastInsertRowid;
    });
    assert.equal(txRes, 42);
    assert.equal(queries.at(-3)!.text, 'BEGIN');
    assert.match(queries.at(-2)!.text, /INSERT INTO tags/);
    assert.equal(queries.at(-1)!.text, 'COMMIT');
    assert.equal(released, 1);

    // Failing transaction triggers ROLLBACK and still releases client
    failInsert = true;
    await assert.rejects(
      () =>
        pg.transaction(async (tx) => {
          await tx.run('INSERT INTO cases (title) VALUES (?)', ['boom']);
        }),
      /simulated db error/
    );
    assert.equal(queries.at(-1)!.text, 'ROLLBACK');
    assert.equal(released, 2);

    // Ping & close
    const ping = await pg.ping();
    assert.equal(ping.ok, true);
    assert.equal(pg.getQueryCount(), 4);
    pg.resetQueryCount();
    assert.equal(pg.getQueryCount(), 0);
    await pg.close();
    assert.equal(ended, true);
  });

  it('04. RedisCacheAdapter handles key prefix, EX TTL, JSON round-trip, DEL, SCAN clear, ping, close', async () => {
    const store = new Map<string, { val: string; ttl: number }>();
    let quitCalled = false;
    let scanCalls = 0;

    let scanSnapshot: string[] = [];
    const mockClient: RedisClientLike = {
      status: 'ready',
      async get(key) {
        return store.get(key)?.val ?? null;
      },
      async set(key, value, mode, ttl) {
        assert.equal(mode, 'EX');
        store.set(key, { val: value, ttl });
        return 'OK';
      },
      async del(...keys) {
        let deleted = 0;
        for (const k of keys) {
          if (store.delete(k)) deleted += 1;
        }
        return deleted;
      },
      async scan(cursor) {
        scanCalls += 1;
        if (cursor === '0') {
          scanSnapshot = Array.from(store.keys());
          return ['1', scanSnapshot.slice(0, 1)];
        }
        return ['0', scanSnapshot.slice(1)];
      },
      async ping() {
        return 'PONG';
      },
      async quit() {
        quitCalled = true;
        return 'OK';
      },
    };

    const cache = new RedisCacheAdapter({ client: mockClient, keyPrefix: 'testcti:' });
    await cache.set('ioc:1', { score: 95, verdict: 'MALICIOUS' }, 300);
    assert.ok(store.has('testcti:ioc:1'));
    assert.equal(store.get('testcti:ioc:1')!.ttl, 300);

    const hit = await cache.get<{ score: number; verdict: string }>('ioc:1');
    assert.deepEqual(hit, { score: 95, verdict: 'MALICIOUS' });

    await cache.set('ioc:2', { score: 10 }, 60);
    await cache.del('ioc:1');
    assert.equal(await cache.get('ioc:1'), null);

    await cache.set('ioc:3', { score: 50 }, 60);
    await cache.clear();
    assert.ok(scanCalls >= 1);
    assert.equal(store.size, 0);

    const ping = await cache.ping();
    assert.equal(ping.ok, true);
    await cache.close();
    assert.equal(quitCalled, true);
  });

  it('05. RedisRateLimiterAdapter executes atomic Lua sliding-window script', async () => {
    const windows = new Map<string, number[]>();
    let lastScript = '';
    const mockClient: RedisEvalClientLike = {
      status: 'ready',
      async eval(script, numkeys, ...args) {
        lastScript = script;
        assert.equal(numkeys, 1);
        const key = String(args[0]);
        const now = Number(args[1]);
        const windowMs = Number(args[2]);
        const limit = Number(args[3]);
        const cutoff = now - windowMs;
        const list = (windows.get(key) ?? []).filter((ts) => ts > cutoff);
        if (list.length >= limit) {
          windows.set(key, list);
          return [0, 0, Math.ceil(windowMs / 1000)];
        }
        list.push(now);
        windows.set(key, list);
        return [1, limit - list.length, 0];
      },
      async scan() {
        return ['0', Array.from(windows.keys())];
      },
      async del(...keys) {
        let count = 0;
        for (const k of keys) if (windows.delete(k)) count += 1;
        return count;
      },
      async ping() {
        return 'PONG';
      },
      async quit() {
        return 'OK';
      },
    };

    const limiter = new RedisRateLimiterAdapter({ client: mockClient, keyPrefix: 'rltest:' });
    const r1 = await limiter.check('ip:1.2.3.4', 2, 60);
    assert.equal(r1.allowed, true);
    assert.equal(r1.remaining, 1);
    assert.equal(lastScript, SLIDING_WINDOW_LUA_SCRIPT);

    const r2 = await limiter.check('ip:1.2.3.4', 2, 60);
    assert.equal(r2.allowed, true);
    assert.equal(r2.remaining, 0);

    const r3 = await limiter.check('ip:1.2.3.4', 2, 60);
    assert.equal(r3.allowed, false);
    assert.equal(r3.remaining, 0);
    assert.ok(r3.retryAfterSec >= 1);

    await limiter.reset();
    assert.equal(windows.size, 0);
    assert.equal((await limiter.ping()).ok, true);
    await limiter.close();
  });

  it('06. RabbitMqBrokerAdapter asserts durable DLX/DLQ/retry topology, acks, retries to DLQ, requeues, closes', async () => {
    const exchanges: { name: string; type: string; opts: unknown }[] = [];
    const queues: { name: string; opts: unknown }[] = [];
    const bindings: { queue: string; source: string; key: string }[] = [];
    const published: { exchange: string; routingKey: string; content: Buffer; opts: any }[] = [];
    const consumers = new Map<string, (msg: ConsumeMessage | null) => void>();
    let acked = 0;
    let channelClosed = false;
    let connClosed = false;

    const channel: AmqpChannelLike = {
      async assertExchange(name, type, opts) {
        exchanges.push({ name, type, opts });
      },
      async assertQueue(name, opts) {
        queues.push({ name, opts });
        return { queue: name, messageCount: 0, consumerCount: 0 };
      },
      async bindQueue(queue, source, key) {
        bindings.push({ queue, source, key });
      },
      async checkQueue(name) {
        const dlqPubs = published.filter((p) => p.exchange === 'sentinel.dlx').length;
        return { queue: name, messageCount: dlqPubs, consumerCount: 0 };
      },
      async prefetch() {},
      publish(exchange, routingKey, content, opts) {
        published.push({ exchange, routingKey, content, opts });
        return true;
      },
      async consume(queue, onMessage) {
        consumers.set(queue, onMessage);
        return { consumerTag: `tag-${queue}` };
      },
      ack() {
        acked += 1;
      },
      nack() {},
      async close() {
        channelClosed = true;
      },
    };

    const connection: AmqpConnectionLike = {
      async createChannel() {
        return channel;
      },
      async close() {
        connClosed = true;
      },
    };

    const broker = new RabbitMqBrokerAdapter({
      connection,
      exchange: 'sentinel.direct',
      dlx: 'sentinel.dlx',
      dlq: 'sentinel.dlq',
      retryTtlMs: 3000,
    });

    let attemptsSeen = 0;
    broker.registerHandler('bulk-lookup', async () => {
      attemptsSeen += 1;
      throw new Error('upstream boom');
    });

    await broker.connect();
    assert.ok(exchanges.some((e) => e.name === 'sentinel.direct' && e.type === 'direct'));
    assert.ok(exchanges.some((e) => e.name === 'sentinel.dlx' && e.type === 'direct'));
    assert.ok(queues.some((q) => q.name === 'sentinel.dlq'));
    assert.ok(queues.some((q) => q.name === 'bulk-lookup'));
    assert.ok(queues.some((q) => q.name === 'bulk-lookup.retry'));
    assert.ok(queues.some((q) => q.name === 'feed-ingestion'));
    assert.ok(queues.some((q) => q.name === 'feed-ingestion.retry'));
    assert.ok(bindings.some((b) => b.queue === 'sentinel.dlq' && b.source === 'sentinel.dlx'));

    // Enqueue + idempotency dedup
    const enq1 = broker.enqueue('bulk-lookup', { jobId: 1 }, { idempotencyKey: 'job-1', maxAttempts: 2 });
    assert.equal(enq1.queued, true);
    const enqDup = broker.enqueue('bulk-lookup', { jobId: 1 }, { idempotencyKey: 'job-1', maxAttempts: 2 });
    assert.equal(enqDup.deduplicated, true);

    const deliver = async (pub: { content: Buffer; opts: any }) => {
      const handler = consumers.get('bulk-lookup')!;
      handler({
        content: pub.content,
        properties: {
          headers: pub.opts?.headers ?? {},
          messageId: pub.opts?.messageId,
        },
      } as ConsumeMessage);
      await broker.drain(2000);
    };

    // Attempt 1 fails -> published to bulk-lookup.retry with x-retry-count=1
    await deliver(published[0]);
    assert.equal(attemptsSeen, 1);
    assert.equal(acked, 1);
    const retryPub = published.find((p) => p.routingKey === 'bulk-lookup.retry');
    assert.ok(retryPub, 'Expected retry publish after attempt 1 failure');
    assert.equal(retryPub.opts.headers['x-retry-count'], 1);

    // Attempt 2 fails -> published to DLX with x-error-reason
    await deliver(retryPub);
    assert.equal(attemptsSeen, 2);
    assert.equal(acked, 2);
    const dlqPub = published.find((p) => p.exchange === 'sentinel.dlx');
    assert.ok(dlqPub, 'Expected DLQ publish after exhausting maxAttempts');
    assert.match(String(dlqPub.opts.headers['x-error-reason']), /upstream boom/);

    // Simulate poison + requeue
    const poison = broker.simulatePoisonMessage('feed-ingestion');
    assert.ok(broker.getStatus().dlqCount >= 2);
    const rqCount = broker.requeue(poison.id);
    assert.equal(rqCount, 1);

    const ping = await broker.ping();
    assert.equal(ping.ok, true);
    await broker.close();
    assert.equal(channelClosed, true);
    assert.equal(connClosed, true);
  });

  it('07. OCP driver registries switch cleanly and allow registering custom adapters', async () => {
    const dbReg = new DbDriverRegistry();
    const customSqlite = createDbAdapter({ driver: 'sqlite', sqlitePath: ':memory:' });
    assert.equal(customSqlite.dialect, 'sqlite');
    await customSqlite.close();
    assert.throws(() => dbReg.create({ driver: 'sqlite' }), /Unsupported DB_DRIVER/);

    const cache = createAsyncCacheAdapter({ driver: 'memory' });
    assert.ok(cache instanceof InMemoryAsyncCacheAdapter);
    const cacheReg = new CacheDriverRegistry();
    assert.throws(() => cacheReg.create({ driver: 'memory' }), /Unsupported CACHE_DRIVER/);

    const rl = createAsyncRateLimiter({ driver: 'memory' });
    assert.ok(rl instanceof InMemoryAsyncRateLimiter);
    const rlReg = new RateLimiterDriverRegistry();
    assert.throws(() => rlReg.create({ driver: 'memory' }), /Unsupported rate limiter driver/);

    const broker = createBrokerAdapter({ driver: 'memory' });
    assert.ok(broker instanceof InMemoryAsyncBroker);
    const brokerReg = new BrokerDriverRegistry();
    assert.throws(() => brokerReg.create({ driver: 'memory' }), /Unsupported BROKER_DRIVER/);

    const rbBroker = createBrokerAdapter({
      driver: 'rabbitmq',
      rabbitmqUrl: 'amqp://user:pass@localhost:5672',
    });
    assert.ok(rbBroker instanceof RabbitMqBrokerAdapter);
  });

  it('08. createAsyncApp boots end-to-end on SQLite/Memory with async /api/health', async () => {
    const ctx = await createAsyncApp({
      nodeEnv: 'test',
      logLevel: 'error',
      jwtSecret: TEST_SECRET,
      dbDriver: 'sqlite',
      sqlitePath: ':memory:',
      cacheDriver: 'memory',
      brokerDriver: 'memory',
    });
    const server: http.Server = ctx.app.listen(0, '127.0.0.1');
    await new Promise<void>((resolve) => server.once('listening', resolve));
    const port = (server.address() as AddressInfo).port;
    try {
      const health = await fetch(`http://127.0.0.1:${port}/api/health`);
      assert.equal(health.status, 200);
      const body = (await health.json()) as any;
      assert.equal(body.status, 'UP');
      assert.ok(body.adapters.rateLimiter);
      assert.equal(body.adapters.database.status, 'UP');
      assert.equal(body.adapters.cache.status, 'UP');
      assert.equal(body.adapters.broker.status, 'UP');

      const login = await fetch(`http://127.0.0.1:${port}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ identifier: 'admin@cti.local', password: 'Admin@123!' }),
      });
      assert.equal(login.status, 200);
    } finally {
      await ctx.broker.drain(1000);
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await ctx.broker.close?.();
      await ctx.cache.close();
      await ctx.rateLimiter.close();
      await ctx.db.close();
    }
  });
});
