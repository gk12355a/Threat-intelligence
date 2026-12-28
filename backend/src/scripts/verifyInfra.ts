import { loadConfig } from '../config/env';
import { createDbAdapter, dbOptionsFromConfig } from '../adapters/db/factory';
import { createAsyncCacheAdapter } from '../adapters/cache/redisCacheAdapter';
import { createBrokerAdapter } from '../adapters/broker';

interface CheckResult {
  component: string;
  driver: string;
  ok: boolean;
  latencyMs: number;
  detail: string;
  hint?: string;
}

async function main(): Promise<void> {
  const config = loadConfig();
  const results: CheckResult[] = [];

  console.log('=== SentinelCTI Infrastructure Verification ===');
  console.log(
    `Configured drivers -> DB=${config.dbDriver}, CACHE=${config.cacheDriver}, BROKER=${config.brokerDriver}\n`
  );

  // 1. Database Check
  const db = createDbAdapter(dbOptionsFromConfig(config));
  try {
    const ping = await db.ping();
    results.push({
      component: 'Database',
      driver: db.driver,
      ok: ping.ok,
      latencyMs: ping.latencyMs,
      detail: ping.detail ?? (ping.ok ? 'SELECT 1 OK' : 'Ping failed'),
      hint: ping.ok
        ? undefined
        : config.dbDriver === 'postgres'
          ? 'Kiểm tra DATABASE_URL hoặc POSTGRES_HOST/PORT/DB/USER/PASSWORD, firewall, hoặc bật POSTGRES_SSL=true cho Neon/Supabase.'
          : 'Kiểm tra quyền ghi tại đường dẫn SQLITE_PATH.',
    });
  } finally {
    await db.close().catch(() => undefined);
  }

  // 2. Cache Check (Redis round-trip set/get/del when redis configured)
  const cache = createAsyncCacheAdapter({
    driver: config.cacheDriver,
    redisUrl: config.redisUrl,
    keyPrefix: config.redisKeyPrefix,
  });
  try {
    await cache.connect?.();
    const start = Date.now();
    const ping = await cache.ping();
    let ok = ping.ok;
    let detail = ping.detail ?? '';

    if (ok) {
      const probeKey = `infra-verify:${Date.now()}`;
      const probeVal = { ok: true, ts: Date.now() };
      await cache.set(probeKey, probeVal, 10);
      const readBack = await cache.get<{ ok: boolean; ts: number }>(probeKey);
      await cache.del(probeKey);
      if (!readBack || readBack.ts !== probeVal.ts) {
        ok = false;
        detail = 'SET/GET/DEL round-trip mismatch';
      } else {
        detail = `${detail} | SET/GET/DEL OK`;
      }
    }

    results.push({
      component: 'Cache / RateLimiter',
      driver: cache.driver,
      ok,
      latencyMs: Math.max(0, Date.now() - start),
      detail,
      hint: ok
        ? undefined
        : 'Kiểm tra REDIS_URL (redis:// hoặc rediss:// cho Upstash/Redis Cloud), mật khẩu, và đảm bảo container Redis đang chạy.',
    });
  } catch (err) {
    results.push({
      component: 'Cache / RateLimiter',
      driver: cache.driver,
      ok: false,
      latencyMs: 0,
      detail: err instanceof Error ? err.message : String(err),
      hint: 'Kiểm tra REDIS_URL (redis:// hoặc rediss:// cho TLS), mạng Docker hoặc ACL mật khẩu.',
    });
  } finally {
    await cache.close().catch(() => undefined);
  }

  // 3. Message Broker Check
  const broker = createBrokerAdapter({
    driver: config.brokerDriver,
    rabbitmqUrl: config.rabbitmqUrl,
    rabbitmqExchange: config.rabbitmqExchange,
    rabbitmqDlx: config.rabbitmqDlx,
    rabbitmqDlq: config.rabbitmqDlq,
    kafkaBrokers: config.kafkaBrokers,
  });
  try {
    await broker.connect?.();
    const ping = broker.ping
      ? await broker.ping()
      : { ok: broker.status === 'UP', latencyMs: 0, detail: broker.driver };
    results.push({
      component: 'Message Broker',
      driver: broker.driver,
      ok: ping.ok,
      latencyMs: ping.latencyMs,
      detail: ping.detail ?? (ping.ok ? 'Topology OK' : 'Broker ping failed'),
      hint: ping.ok
        ? undefined
        : 'Kiểm tra RABBITMQ_URL (amqp:// hoặc amqps:// cho CloudAMQP), vhost, user/pass và port 5672/5671.',
    });
  } catch (err) {
    results.push({
      component: 'Message Broker',
      driver: broker.driver,
      ok: false,
      latencyMs: 0,
      detail: err instanceof Error ? err.message : String(err),
      hint: 'Kiểm tra RABBITMQ_URL (amqp:// hoặc amqps:// cho CloudAMQP), trạng thái container rabbitmq hoặc quyền assert exchange/queue.',
    });
  } finally {
    await broker.close?.().catch(() => undefined);
  }

  let hasFailure = false;
  for (const r of results) {
    const tag = r.ok ? 'PASS' : 'FAIL';
    console.log(`[${tag}] ${r.component} (${r.driver}) — ${r.latencyMs}ms — ${r.detail}`);
    if (!r.ok) {
      hasFailure = true;
      if (r.hint) console.log(`       Hint: ${r.hint}`);
    }
  }

  console.log('');
  if (hasFailure) {
    console.error('Result: ONE OR MORE INFRASTRUCTURE CHECKS FAILED.');
    process.exit(1);
  }
  console.log('Result: ALL INFRASTRUCTURE CHECKS PASSED.');
}

main().catch((err) => {
  console.error('infra:verify error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
