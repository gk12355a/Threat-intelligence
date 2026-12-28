import express from 'express';
import cors from 'cors';
import { AppConfig, loadConfig } from './config/env';
import { createBrokerAdapter } from './adapters/broker';
import { createCacheAdapter } from './adapters/cache';
import { SlidingWindowRateLimiter } from './adapters/rateLimiter';
import { runMigrations } from './db/migrations';
import { seedDatabase } from './db/seed';
import { SqliteDbClient } from './db/sqlite';
import { createAuthMiddleware } from './middleware/auth';
import { correlationMiddleware } from './middleware/correlation';
import { globalErrorHandler, notFoundHandler } from './middleware/errorHandler';
import { createIpRateLimitMiddleware } from './middleware/rateLimit';
import { securityHeadersMiddleware } from './middleware/securityHeaders';
import { setLogLevel } from './security/logger';
import { createAdminRouter } from './routes/admin';
import { createAuthRouter } from './routes/auth';
import { createBulkJobsRouter } from './routes/bulkJobs';
import { createCasesRouter } from './routes/cases';
import { createDashboardRouter } from './routes/dashboard';
import { createEntitiesRouter } from './routes/entities';
import { createIocsRouter } from './routes/iocs';
import { createWatchlistRouter } from './routes/watchlist';
import { BulkService } from './services/bulkService';
import { FeedService } from './services/feedService';
import { IocService } from './services/iocService';
import { WatchlistService } from './services/watchlistService';

const OPENAPI_SPEC = {
  openapi: '3.0.3',
  info: {
    title: 'SentinelCTI REST API',
    version: '1.0.0',
    description:
      'Cyber Threat Intelligence platform API — IOC Lookup, Extraction, Bulk CSV, Threat Graph, Cases, Watchlist, Feeds/DLQ, STIX 2.1, and Admin RBAC.',
  },
  servers: [{ url: 'http://localhost:8080/api' }],
  components: {
    securitySchemes: {
      bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' },
      apiKeyAuth: { type: 'apiKey', in: 'header', name: 'X-API-Key' },
    },
  },
  paths: {
    '/health': { get: { summary: 'Health & adapter readiness check' } },
    '/auth/register': { post: { summary: 'Register USER account' } },
    '/auth/login': { post: { summary: 'Login with identifier/email and password' } },
    '/auth/me': { get: { summary: 'Get authenticated profile' } },
    '/iocs/lookup': { post: { summary: 'Normalize, guard SSRF, query 5 CTI connectors & score IOC' } },
    '/iocs/extract': { post: { summary: 'Extract & deduplicate IOCs from unstructured text (<=100KB)' } },
    '/iocs': { get: { summary: 'Search & filter paginated IOC repository' } },
    '/iocs/{id}/graph': { get: { summary: 'Build Threat Relationship Graph (depth clamped 1..2)' } },
    '/iocs/{id}/rules': { get: { summary: 'Generate Sigma/YARA/Snort detection rule template' } },
    '/bulk-jobs': { post: { summary: 'Upload CSV or JSON batch IOC lookup (<=5MB, <=500 rows)' } },
    '/cases': { get: { summary: 'List investigation cases (ANALYST/ADMIN)' } },
    '/watchlist': { get: { summary: 'List watched IOCs' } },
    '/notifications': { get: { summary: 'List personal and broadcast notifications' } },
    '/dashboard/summary': { get: { summary: 'KPIs, distributions, and trends' } },
    '/reports/export': { get: { summary: 'Export CSV (formula-safe), JSON, or STIX 2.1 bundle' } },
    '/admin/users': { get: { summary: 'Manage users (ADMIN)' } },
    '/admin/sources': { get: { summary: 'Manage CTI source connectors (keys masked)' } },
    '/admin/feeds': { get: { summary: 'Manage feeds & cron schedules' } },
    '/admin/queues/status': { get: { summary: 'Inspect async queue & DLQ' } },
    '/admin/audit-logs': { get: { summary: 'Query immutable security audit logs' } },
  },
};

export function createApp(configOverrides: Partial<AppConfig> = {}) {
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

  const iocService = new IocService(db, cache, config);
  const bulkService = new BulkService(db, iocService, broker);
  const feedService = new FeedService(db, iocService, broker);
  const watchlistService = new WatchlistService(db);

  const requireAuth = createAuthMiddleware(db, config);

  const app = express();
  app.disable('x-powered-by');
  if (config.trustProxy) {
    app.set('trust proxy', 1);
  }

  // Security headers & correlation ID
  app.use(securityHeadersMiddleware);
  app.use(correlationMiddleware);

  // Strict CORS whitelist
  const allowedOriginSet = new Set(config.corsAllowedOrigins);
  app.use(
    cors({
      origin: (origin, callback) => {
        if (!origin) return callback(null, true);
        if (allowedOriginSet.has(origin)) return callback(null, true);
        return callback(new Error('CORS_NOT_ALLOWED'));
      },
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Authorization', 'X-API-Key', 'X-Correlation-Id'],
      exposedHeaders: ['X-Correlation-Id', 'Retry-After', 'Content-Disposition', 'X-RateLimit-Limit', 'X-RateLimit-Remaining'],
    })
  );

  app.use(express.json({ limit: '2mb' }));
  app.use(express.urlencoded({ extended: false, limit: '2mb' }));

  // Global sliding-window IP rate limiter
  app.use(createIpRateLimitMiddleware(limiter, config));

  // Public Health & OpenAPI Spec
  app.get('/api/health', (_req, res) => {
    const queueStatus = broker.getStatus();
    const mem = process.memoryUsage();
    res.status(200).json({
      status: 'UP',
      service: 'SentinelCTI',
      timestamp: new Date().toISOString(),
      adapters: {
        database: { driver: db.driver, status: 'UP' },
        cache: { driver: cache.driver, status: cache.status },
        broker: { driver: broker.driver, status: broker.status, dlqCount: queueStatus.dlqCount },
      },
      memoryMb: Math.round((mem.rss / (1024 * 1024)) * 10) / 10,
      uptimeSec: Math.round(process.uptime()),
    });
  });

  app.get('/api/openapi.json', (_req, res) => {
    res.status(200).json(OPENAPI_SPEC);
  });

  // Mount REST API routes
  app.use('/api', createAuthRouter(db, config, requireAuth));
  app.use('/api', createIocsRouter(db, iocService, requireAuth, limiter, config));
  app.use('/api', createEntitiesRouter(db, iocService, requireAuth));
  app.use('/api', createBulkJobsRouter(bulkService, requireAuth));
  app.use('/api', createCasesRouter(db, iocService, requireAuth));
  app.use('/api', createWatchlistRouter(db, watchlistService, requireAuth));
  app.use('/api', createDashboardRouter(db, iocService, requireAuth));
  app.use('/api', createAdminRouter(db, config, broker, feedService, requireAuth));

  // 404 & Global Exception Handler (no stack leaks)
  app.use(notFoundHandler);
  app.use(globalErrorHandler);

  return {
    app,
    config,
    db,
    cache,
    broker,
    limiter,
    iocService,
    bulkService,
    feedService,
    watchlistService,
  };
}
