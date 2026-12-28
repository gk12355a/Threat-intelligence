import crypto from 'node:crypto';
import Redis, { RedisOptions } from 'ioredis';
import { logger } from '../../security/logger';
import { HealthPingResult } from '../db/types';
import { RateLimitResult, SlidingWindowRateLimiter } from '../rateLimiter';

export const SLIDING_WINDOW_LUA_SCRIPT = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now - window_ms
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local oldest_ts = tonumber(oldest[2]) or now
  local retry_after_ms = math.max(1000, (oldest_ts + window_ms) - now)
  return {0, 0, math.ceil(retry_after_ms / 1000)}
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window_ms)
return {1, math.max(0, limit - count - 1), 0}
`.trim();

export interface AsyncRateLimiter {
  readonly driver: string;
  connect?(): Promise<void>;
  check(key: string, limit: number, windowSec: number): Promise<RateLimitResult>;
  reset(): Promise<void>;
  ping(): Promise<HealthPingResult>;
  close(): Promise<void>;
}

export interface RedisEvalClientLike {
  status?: string;
  connect?(): Promise<unknown>;
  eval(
    script: string,
    numkeys: number,
    ...args: (string | number)[]
  ): Promise<unknown>;
  scan(
    cursor: string | number,
    ...args: (string | number)[]
  ): Promise<[string, string[]]>;
  del(...keys: string[]): Promise<number>;
  ping(): Promise<string>;
  quit(): Promise<unknown>;
  disconnect?(): void;
  on?(event: string, listener: (...args: unknown[]) => void): unknown;
}

export class InMemoryAsyncRateLimiter implements AsyncRateLimiter {
  public readonly driver = 'memory-sliding-window';

  constructor(private readonly inner: SlidingWindowRateLimiter = new SlidingWindowRateLimiter()) {}

  getInner(): SlidingWindowRateLimiter {
    return this.inner;
  }

  async check(key: string, limit: number, windowSec: number): Promise<RateLimitResult> {
    return this.inner.check(key, limit, windowSec);
  }

  async reset(): Promise<void> {
    this.inner.reset();
  }

  async ping(): Promise<HealthPingResult> {
    return { ok: true, latencyMs: 0, detail: this.driver };
  }

  async close(): Promise<void> {
    // Nothing to close for in-memory rate limiter
  }
}

export interface RedisRateLimiterOptions {
  redisUrl?: string;
  keyPrefix?: string;
  client?: RedisEvalClientLike;
}

export class RedisRateLimiterAdapter implements AsyncRateLimiter {
  public readonly driver = 'redis-lua-sliding-window';
  private readonly client: RedisEvalClientLike;
  private readonly keyPrefix: string;

  constructor(options: RedisRateLimiterOptions) {
    this.keyPrefix = `${options.keyPrefix ?? 'sentinelcti:'}rl:`;

    if (options.client) {
      this.client = options.client;
    } else {
      if (!options.redisUrl) {
        throw new Error('RedisRateLimiterAdapter yêu cầu REDIS_URL hoặc injected client.');
      }
      const redisOpts: RedisOptions = {
        lazyConnect: true,
        maxRetriesPerRequest: 2,
        enableReadyCheck: true,
        retryStrategy: (times: number) => Math.min(times * 200, 3000),
      };
      const instance = new Redis(options.redisUrl, redisOpts);
      instance.on('error', (err) => {
        logger.warn('Redis rate limiter client error', {
          error: err instanceof Error ? err.message : String(err),
        });
      });
      this.client = instance as unknown as RedisEvalClientLike;
    }
  }

  async connect(): Promise<void> {
    if (typeof this.client.connect === 'function' && this.client.status !== 'ready' && this.client.status !== 'connecting') {
      await this.client.connect();
    }
  }

  async check(key: string, limit: number, windowSec: number): Promise<RateLimitResult> {
    const now = Date.now();
    const windowMs = Math.max(1, windowSec) * 1000;
    const member = `${now}:${crypto.randomUUID()}`;
    const namespacedKey = `${this.keyPrefix}${key}`;

    const raw = (await this.client.eval(
      SLIDING_WINDOW_LUA_SCRIPT,
      1,
      namespacedKey,
      now,
      windowMs,
      limit,
      member
    )) as [number | string, number | string, number | string];

    const allowed = Number(raw?.[0] ?? 0) === 1;
    const remaining = Math.max(0, Number(raw?.[1] ?? 0));
    const retryAfterSec = Math.max(0, Number(raw?.[2] ?? 0));

    return {
      allowed,
      remaining,
      retryAfterSec,
      limit,
    };
  }

  async reset(): Promise<void> {
    let cursor = '0';
    const pattern = `${this.keyPrefix}*`;
    do {
      const [nextCursor, keys] = await this.client.scan(cursor, 'MATCH', pattern, 'COUNT', 200);
      if (keys.length > 0) {
        await this.client.del(...keys);
      }
      cursor = nextCursor;
    } while (cursor !== '0');
  }

  async ping(): Promise<HealthPingResult> {
    const start = Date.now();
    try {
      const reply = await this.client.ping();
      const ok = String(reply).toUpperCase() === 'PONG';
      return { ok, latencyMs: Math.max(0, Date.now() - start), detail: `${this.driver} (${reply})` };
    } catch (err) {
      return {
        ok: false,
        latencyMs: Math.max(0, Date.now() - start),
        detail: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async close(): Promise<void> {
    try {
      await this.client.quit();
    } catch {
      if (typeof this.client.disconnect === 'function') {
        this.client.disconnect();
      }
    }
  }
}

export interface RateLimiterFactoryOptions {
  driver: 'memory' | 'redis';
  redisUrl?: string;
  keyPrefix?: string;
  client?: RedisEvalClientLike;
}

export type RateLimiterCreator = (options: RateLimiterFactoryOptions) => AsyncRateLimiter;

export class RateLimiterDriverRegistry {
  private readonly creators = new Map<string, RateLimiterCreator>();

  register(driver: string, creator: RateLimiterCreator): this {
    this.creators.set(driver.trim().toLowerCase(), creator);
    return this;
  }

  create(options: RateLimiterFactoryOptions): AsyncRateLimiter {
    const key = options.driver.trim().toLowerCase();
    const creator = this.creators.get(key);
    if (!creator) {
      throw new Error(
        `Unsupported rate limiter driver "${options.driver}". Supported: ${Array.from(this.creators.keys()).join(', ')}`
      );
    }
    return creator(options);
  }
}

export function createDefaultRateLimiterDriverRegistry(): RateLimiterDriverRegistry {
  return new RateLimiterDriverRegistry()
    .register('memory', () => new InMemoryAsyncRateLimiter(new SlidingWindowRateLimiter()))
    .register('redis', (options) => {
      if (!options.client && !options.redisUrl) {
        throw new Error('CACHE_DRIVER=redis yêu cầu REDIS_URL.');
      }
      return new RedisRateLimiterAdapter({
        redisUrl: options.redisUrl,
        keyPrefix: options.keyPrefix,
        client: options.client,
      });
    });
}

const defaultRateLimiterRegistry = createDefaultRateLimiterDriverRegistry();

export function createAsyncRateLimiter(
  options: RateLimiterFactoryOptions,
  registry: RateLimiterDriverRegistry = defaultRateLimiterRegistry
): AsyncRateLimiter {
  return registry.create(options);
}
