import { createBrokerAdapter, MessageBroker } from './adapters/broker';
import { CacheAdapter, createCacheAdapter } from './adapters/cache';
import { SlidingWindowRateLimiter } from './adapters/rateLimiter';
import { AppConfig, loadConfig } from './config/env';
import { runMigrations } from './db/migrations';
import { seedDatabase } from './db/seed';
import { SqliteDbClient } from './db/sqlite';
import { DbClient } from './db/types';
import { createAuthMiddleware } from './middleware/auth';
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
import { RequestHandler } from 'express';

export interface AppContainer {
  config: AppConfig;
  db: DbClient;
  cache: CacheAdapter;
  broker: MessageBroker;
  limiter: SlidingWindowRateLimiter;
  iocRepository: IocRepository;
  reportExportRegistry: ReportExportRegistry;
  ruleGeneratorRegistry: RuleGeneratorRegistry;
  iocService: IocService;
  bulkService: BulkService;
  feedService: FeedService;
  watchlistService: WatchlistService;
  adminService: AdminService;
  requireAuth: RequestHandler;
}

export function buildContainer(configOverrides: Partial<AppConfig> = {}): AppContainer {
  const config = loadConfig(configOverrides);
  setLogLevel(config.logLevel);

  const db = new SqliteDbClient(config.sqlitePath);
  runMigrations(db);
  seedDatabase(db);

  const cache = createCacheAdapter({
    driver: config.cacheDriver,
    redisUrl: config.redisUrl,
  });
  const broker = createBrokerAdapter({
    driver: config.brokerDriver,
    rabbitmqUrl: config.rabbitmqUrl,
    kafkaBrokers: config.kafkaBrokers,
  });
  const limiter = new SlidingWindowRateLimiter();

  const iocRepository = new SqliteIocRepository(db);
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
    limiter,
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
