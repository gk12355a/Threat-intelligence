import Redis, { RedisOptions } from 'ioredis';
import { logger } from '../../security/logger';
import { InMemoryLruCache } from '../cache';
import { HealthPingResult } from '../db/types';

export interface AsyncCacheAdapter {
  readonly driver: string;
  readonly status: string;
  connect?(): Promise<void>;
  get<T>(key: string): Promise<T | null>;
  set<T>(key: string, value: T, ttlSec: number): Promise<void>;
  del(key: string): Promise<void>;
  clear(): Promise<void>;
  size(): Promise<number>;
  ping(): Promise<HealthPingResult>;
  close(): Promise<void>;
}

export interface RedisClientLike {
  status?: string;
  connect?(): Promise<unknown>;
  get(key: string): Promise<string | null>;
  set(key: string, value: string, expiryMode: 'EX', time: number): Promise<unknown>;
  del(...keys: string[]): Promise<number>;
  scan(
    cursor: string | number,
    ...args: (string | number)[]
  ): Promise<[string, string[]]>;
  ping(): Promise<string>;
  quit(): Promise<unknown>;
  disconnect?(): void;
  on?(event: string, listener: (...args: unknown[]) => void): unknown;
}

export class InMemoryAsyncCacheAdapter implements AsyncCacheAdapter {
  public readonly driver: string;
  public readonly status = 'UP';

  constructor(private readonly inner: InMemoryLruCache = new InMemoryLruCache(2000)) {
    this.driver = inner.driver;
  }

  getInner(): InMemoryLruCache {
    return this.inner;
  }

  async get<T>(key: string): Promise<T | null> {
    return this.inner.get<T>(key);
  }

  async set<T>(key: string, value: T, ttlSec: number): Promise<void> {
    this.inner.set<T>(key, value, ttlSec);
  }

  async del(key: string): Promise<void> {
    this.inner.del(key);
  }

  async clear(): Promise<void> {
    this.inner.clear();
  }

  async size(): Promise<number> {
    return this.inner.size();
  }

  async ping(): Promise<HealthPingResult> {
    return { ok: true, latencyMs: 0, detail: this.driver };
  }

  async close(): Promise<void> {
    // Nothing to close for in-memory cache
  }
}

export interface RedisCacheOptions {
  redisUrl?: string;
  keyPrefix?: string;
  client?: RedisClientLike;
}

export class RedisCacheAdapter implements AsyncCacheAdapter {
  public readonly driver = 'redis (ioredis)';
  private readonly client: RedisClientLike;
  private readonly keyPrefix: string;
  private currentStatus = 'CONNECTING';

  constructor(options: RedisCacheOptions) {
    this.keyPrefix = options.keyPrefix ?? 'sentinelcti:';

    if (options.client) {
      this.client = options.client;
      this.currentStatus = 'UP';
    } else {
      if (!options.redisUrl) {
        throw new Error('RedisCacheAdapter yêu cầu REDIS_URL hoặc injected client.');
      }
      const redisOpts: RedisOptions = {
        lazyConnect: true,
        maxRetriesPerRequest: 2,
        enableReadyCheck: true,
        retryStrategy: (times: number) => Math.min(times * 200, 3000),
      };
      const instance = new Redis(options.redisUrl, redisOpts);
      instance.on('ready', () => {
        this.currentStatus = 'UP';
      });
      instance.on('close', () => {
        this.currentStatus = 'DOWN';
      });
      instance.on('error', (err) => {
        this.currentStatus = 'DEGRADED';
        logger.warn('Redis cache client error', {
          error: err instanceof Error ? err.message : String(err),
        });
      });
      this.client = instance as unknown as RedisClientLike;
    }
  }

  get status(): string {
    if (this.client.status === 'ready') return 'UP';
    return this.currentStatus;
  }

  private fullKey(key: string): string {
    return `${this.keyPrefix}${key}`;
  }

  async connect(): Promise<void> {
    if (typeof this.client.connect === 'function' && this.client.status !== 'ready' && this.client.status !== 'connecting') {
      await this.client.connect();
    }
    this.currentStatus = 'UP';
  }

  async get<T>(key: string): Promise<T | null> {
    const raw = await this.client.get(this.fullKey(key));
    if (raw === null || raw === undefined) return null;
    try {
      return JSON.parse(raw) as T;
    } catch {
      return null;
    }
  }

  async set<T>(key: string, value: T, ttlSec: number): Promise<void> {
    const safeTtl = Math.max(1, Math.floor(ttlSec));
    await this.client.set(this.fullKey(key), JSON.stringify(value), 'EX', safeTtl);
  }

  async del(key: string): Promise<void> {
    await this.client.del(this.fullKey(key));
  }

  async clear(): Promise<void> {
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

  async size(): Promise<number> {
    let cursor = '0';
    let count = 0;
    const pattern = `${this.keyPrefix}*`;
    do {
      const [nextCursor, keys] = await this.client.scan(cursor, 'MATCH', pattern, 'COUNT', 200);
      count += keys.length;
      cursor = nextCursor;
    } while (cursor !== '0');
    return count;
  }

  async ping(): Promise<HealthPingResult> {
    const start = Date.now();
    try {
      const reply = await this.client.ping();
      const ok = String(reply).toUpperCase() === 'PONG';
      this.currentStatus = ok ? 'UP' : 'DEGRADED';
      return {
        ok,
        latencyMs: Math.max(0, Date.now() - start),
        detail: `${this.driver} (${reply})`,
      };
    } catch (err) {
      this.currentStatus = 'DOWN';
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
    } finally {
      this.currentStatus = 'CLOSED';
    }
  }
}

export interface CacheFactoryOptions {
  driver: 'memory' | 'redis';
  redisUrl?: string;
  keyPrefix?: string;
  maxSize?: number;
  client?: RedisClientLike;
}

export type CacheDriverCreator = (options: CacheFactoryOptions) => AsyncCacheAdapter;

export class CacheDriverRegistry {
  private readonly creators = new Map<string, CacheDriverCreator>();

  register(driver: string, creator: CacheDriverCreator): this {
    this.creators.set(driver.trim().toLowerCase(), creator);
    return this;
  }

  create(options: CacheFactoryOptions): AsyncCacheAdapter {
    const key = options.driver.trim().toLowerCase();
    const creator = this.creators.get(key);
    if (!creator) {
      throw new Error(
        `Unsupported CACHE_DRIVER "${options.driver}". Supported: ${Array.from(this.creators.keys()).join(', ')}`
      );
    }
    return creator(options);
  }
}

export function createDefaultCacheDriverRegistry(): CacheDriverRegistry {
  return new CacheDriverRegistry()
    .register('memory', (options) => new InMemoryAsyncCacheAdapter(new InMemoryLruCache(options.maxSize ?? 2000)))
    .register('redis', (options) => {
      if (!options.client && !options.redisUrl) {
        throw new Error('CACHE_DRIVER=redis yêu cầu REDIS_URL.');
      }
      return new RedisCacheAdapter({
        redisUrl: options.redisUrl,
        keyPrefix: options.keyPrefix,
        client: options.client,
      });
    });
}

const defaultCacheRegistry = createDefaultCacheDriverRegistry();

export function createAsyncCacheAdapter(
  options: CacheFactoryOptions,
  registry: CacheDriverRegistry = defaultCacheRegistry
): AsyncCacheAdapter {
  return registry.create(options);
}
