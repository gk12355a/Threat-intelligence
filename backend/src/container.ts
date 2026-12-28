import { RequestHandler } from 'express';
import { createBrokerAdapter, MessageBroker } from './adapters/broker';
import { createCacheAdapter, CacheAdapter, InMemoryLruCache } from './adapters/cache';
import {
  AsyncCacheAdapter,
  createAsyncCacheAdapter,
  InMemoryAsyncCacheAdapter,
} from './adapters/cache/redisCacheAdapter';
import { createDbAdapter, dbOptionsFromConfig } from './adapters/db/factory';
import { SqliteAsyncAdapter } from './adapters/db/sqliteAsyncAdapter';
import { AsyncDbClient } from './adapters/db/types';
import { SlidingWindowRateLimiter } from './adapters/rateLimiter';
import {
  AsyncRateLimiter,
  createAsyncRateLimiter,
  InMemoryAsyncRateLimiter,
} from './adapters/rateLimiter/redisRateLimiterAdapter';
import { AppConfig, loadConfig } from './config/env';
import { runMigrations, runMigrationsAsync } from './db/migrations';
import { seedDatabase, seedDatabaseAsync } from './db/seed';
import { SqliteDbClient } from './db/sqlite';
import { DbClient } from './db/types';
import { createAuthMiddleware } from './middleware/auth';
import {
  AsyncIocRepository,
  SqlAsyncIocRepository,
} from './repositories/asyncIocRepository';
import { IocRepository, SqliteIocRepository } from './repositories/iocRepository';
import { setLogLevel } from './security/logger';
import { AdminService } from './services/adminService';
import { BulkService } from './services/bulkService';
import { FeedService } from './services/feedService';
import { IocService } from './services/iocService';
import {
  createDefaultReportExportRegistry,
  ReportExportRegistry,
} from './services/reportExportService';
import {
  createDefaultRuleGeneratorRegistry,
  RuleGeneratorRegistry,
} from './services/ruleGenerator';
import { WatchlistService } from './services/watchlistService';

export interface AsyncAppContainer {
  config: AppConfig;
  db: AsyncDbClient;
  cache: AsyncCacheAdapter;
  broker: MessageBroker;
  rateLimiter: AsyncRateLimiter;
  iocRepository: AsyncIocRepository;
  reportExportRegistry: ReportExportRegistry;
  ruleGeneratorRegistry: RuleGeneratorRegistry;
  iocService: IocService;
  bulkService: BulkService;
  feedService: FeedService;
  watchlistService: WatchlistService;
  adminService: AdminService;
  requireAuth: RequestHandler;
}

export interface AppContainer {
  config: AppConfig;
  db: DbClient;
  asyncDb: AsyncDbClient;
  cache: CacheAdapter;
  asyncCache: AsyncCacheAdapter;
  broker: MessageBroker;
  limiter: SlidingWindowRateLimiter;
  asyncRateLimiter: AsyncRateLimiter;
  iocRepository: IocRepository;
  asyncIocRepository: AsyncIocRepository;
  reportExportRegistry: ReportExportRegistry;
  ruleGeneratorRegistry: RuleGeneratorRegistry;
  iocService: IocService;
  bulkService: BulkService;
  feedService: FeedService;
  watchlistService: WatchlistService;
  adminService: AdminService;
  requireAuth: RequestHandler;
}

function wireServices(
  config: AppConfig,
  db: AsyncDbClient,
  cache: AsyncCacheAdapter,
  broker: MessageBroker,
  rateLimiter: AsyncRateLimiter
): AsyncAppContainer {
  const iocRepository = new SqlAsyncIocRepository(db);
  const reportExportRegistry = createDefaultReportExportRegistry();
  const ruleGeneratorRegistry = createDefaultRuleGeneratorRegistry();

  const iocService = new IocService(iocRepository, cache, config);
  const bulkService = new BulkService(db, iocService, broker);
  const feedService = new FeedService(db, iocService, broker);
  const watchlistService = new WatchlistService(db);
  const adminService = new AdminService(db, config);
  const requireAuth = createAuthMiddleware(db, config);

  return {
    config,
    db,
    cache,
    broker,
    rateLimiter,
    iocRepository,
    reportExportRegistry,
    ruleGeneratorRegistry,
    iocService,
    bulkService,
    feedService,
    watchlistService,
    adminService,
    requireAuth,
  };
}

/**
 * Full async container supporting PostgreSQL (`pg`), Redis (`ioredis`), and RabbitMQ (`amqplib`)
 * as well as zero-infra SQLite + In-Memory fallback depending on `.env` drivers.
 */
export async function buildAsyncContainer(
  configOverrides: Partial<AppConfig> = {}
): Promise<AsyncAppContainer> {
  const config = loadConfig(configOverrides);
  setLogLevel(config.logLevel);

  const db = createDbAdapter(dbOptionsFromConfig(config));
  await runMigrationsAsync(db);
  await seedDatabaseAsync(db);

  const cache = createAsyncCacheAdapter({
    driver: config.cacheDriver,
    redisUrl: config.redisUrl,
    keyPrefix: config.redisKeyPrefix,
  });
  await cache.connect?.();

  const rateLimiter = createAsyncRateLimiter({
    driver: config.cacheDriver,
    redisUrl: config.redisUrl,
    keyPrefix: config.redisKeyPrefix,
  });
  await rateLimiter.connect?.();

  const broker = createBrokerAdapter({
    driver: config.brokerDriver,
    rabbitmqUrl: config.rabbitmqUrl,
    rabbitmqExchange: config.rabbitmqExchange,
    rabbitmqDlx: config.rabbitmqDlx,
    rabbitmqDlq: config.rabbitmqDlq,
    kafkaBrokers: config.kafkaBrokers,
  });

  const container = wireServices(config, db, cache, broker, rateLimiter);
  await broker.connect?.();

  return container;
}

/**
 * Synchronous zero-infra SQLite container preserved for local sync callers & automated tests.
 * Internally shares the exact same SQLite connection & query counter with `AsyncAppContainer`.
 */
export function buildContainer(configOverrides: Partial<AppConfig> = {}): AppContainer {
  const config = loadConfig(configOverrides);
  setLogLevel(config.logLevel);

  const db = new SqliteDbClient(config.sqlitePath);
  runMigrations(db);
  seedDatabase(db);

  const asyncDb = new SqliteAsyncAdapter(db);
  const syncCache = createCacheAdapter({ driver: 'memory' }) as InMemoryLruCache;
  const asyncCache = new InMemoryAsyncCacheAdapter(syncCache);
  const limiter = new SlidingWindowRateLimiter();
  const asyncRateLimiter = new InMemoryAsyncRateLimiter(limiter);
  const broker = createBrokerAdapter({ driver: 'memory' });

  const syncRepo = new SqliteIocRepository(db);
  const wired = wireServices(config, asyncDb, asyncCache, broker, asyncRateLimiter);

  return {
    config,
    db,
    asyncDb,
    cache: syncCache,
    asyncCache,
    broker,
    limiter,
    asyncRateLimiter,
    iocRepository: syncRepo,
    asyncIocRepository: wired.iocRepository,
    reportExportRegistry: wired.reportExportRegistry,
    ruleGeneratorRegistry: wired.ruleGeneratorRegistry,
    iocService: wired.iocService,
    bulkService: wired.bulkService,
    feedService: wired.feedService,
    watchlistService: wired.watchlistService,
    adminService: wired.adminService,
    requireAuth: wired.requireAuth,
  };
}
