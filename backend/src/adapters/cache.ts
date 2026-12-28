import { logger } from '../security/logger';

export interface CacheAdapter {
  readonly driver: string;
  readonly status: string;
  get<T>(key: string): T | null;
  set<T>(key: string, value: T, ttlSec: number): void;
  del(key: string): void;
  clear(): void;
  size(): number;
}

interface CacheEntry {
  value: unknown;
  expiresAt: number;
}

export class InMemoryLruCache implements CacheAdapter {
  public readonly driver = 'memory-lru';
  public readonly status = 'UP';
  private readonly maxSize: number;
  private readonly store = new Map<string, CacheEntry>();

  constructor(maxSize = 2000) {
    this.maxSize = maxSize;
  }

  get<T>(key: string): T | null {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      this.store.delete(key);
      return null;
    }
    // Refresh LRU order
    this.store.delete(key);
    this.store.set(key, entry);
    return entry.value as T;
  }

  set<T>(key: string, value: T, ttlSec: number): void {
    const ttlMs = Math.max(1, ttlSec) * 1000;
    if (this.store.has(key)) {
      this.store.delete(key);
    } else if (this.store.size >= this.maxSize) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }
    this.store.set(key, {
      value,
      expiresAt: Date.now() + ttlMs,
    });
  }

  del(key: string): void {
    this.store.delete(key);
  }

  clear(): void {
    this.store.clear();
  }

  size(): number {
    return this.store.size;
  }
}

export function createCacheAdapter(options: { driver: 'memory' | 'redis'; redisUrl?: string }): CacheAdapter {
  if (options.driver === 'redis' && options.redisUrl) {
    logger.warn('Redis cache configured but external Redis client not connected; using InMemoryLruCache fallback', {
      configuredDriver: 'redis',
    });
  }
  return new InMemoryLruCache(2000);
}
