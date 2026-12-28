import express from 'express';
import cors from 'cors';
import { AppConfig } from './config/env';
import {
  AsyncAppContainer,
  buildAsyncContainer,
  buildContainer,
} from './container';
import { correlationMiddleware } from './middleware/correlation';
import { globalErrorHandler, notFoundHandler } from './middleware/errorHandler';
import { createIpRateLimitMiddleware } from './middleware/rateLimit';
import { securityHeadersMiddleware } from './middleware/securityHeaders';
import { createAdminRouter } from './routes/admin';
import { createAuthRouter } from './routes/auth';
import { createBulkJobsRouter } from './routes/bulkJobs';
import { createCasesRouter } from './routes/cases';
import { createDashboardRouter } from './routes/dashboard';
import { createEntitiesRouter } from './routes/entities';
import { createIocsRouter } from './routes/iocs';
import { createWatchlistRouter } from './routes/watchlist';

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

export function createAppFromContainer(container: AsyncAppContainer) {
  const {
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
  } = container;

  const app = express();
  app.disable('x-powered-by');
  if (config.trustProxy) {
    app.set('trust proxy', 1);
  }

  app.use(securityHeadersMiddleware);
  app.use(correlationMiddleware);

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
      exposedHeaders: [
        'X-Correlation-Id',
        'Retry-After',
        'Content-Disposition',
        'X-RateLimit-Limit',
        'X-RateLimit-Remaining',
      ],
    })
  );

  app.use(express.json({ limit: '2mb' }));
  app.use(express.urlencoded({ extended: false, limit: '2mb' }));

  app.use(createIpRateLimitMiddleware(rateLimiter, config));

  app.get('/api/health', async (_req, res) => {
    const [dbPing, cachePing, brokerPing, rlPing] = await Promise.all([
      db.ping(),
      cache.ping(),
      broker.ping ? broker.ping() : Promise.resolve({ ok: broker.status === 'UP', latencyMs: 0 }),
      rateLimiter.ping(),
    ]);
    const queueStatus = broker.getStatus();
    const mem = process.memoryUsage();
    const allOk = dbPing.ok && cachePing.ok && brokerPing.ok && rlPing.ok;

    res.status(allOk ? 200 : 503).json({
      status: allOk ? 'UP' : 'DEGRADED',
      service: 'SentinelCTI',
      timestamp: new Date().toISOString(),
      adapters: {
        database: {
          driver: db.driver,
          status: dbPing.ok ? 'UP' : 'DOWN',
          latencyMs: dbPing.latencyMs,
        },
        cache: {
          driver: cache.driver,
          status: cachePing.ok ? 'UP' : 'DOWN',
          latencyMs: cachePing.latencyMs,
        },
        rateLimiter: {
          driver: rateLimiter.driver,
          status: rlPing.ok ? 'UP' : 'DOWN',
          latencyMs: rlPing.latencyMs,
        },
        broker: {
          driver: broker.driver,
          status: brokerPing.ok ? 'UP' : 'DOWN',
          latencyMs: brokerPing.latencyMs,
          dlqCount: queueStatus.dlqCount,
        },
      },
      memoryMb: Math.round((mem.rss / (1024 * 1024)) * 10) / 10,
      uptimeSec: Math.round(process.uptime()),
    });
  });

  app.get('/api/openapi.json', (_req, res) => {
    res.status(200).json(OPENAPI_SPEC);
  });

  app.use('/api', createAuthRouter(db, config, requireAuth));
  app.use(
    '/api',
    createIocsRouter(db, iocService, requireAuth, rateLimiter, config, ruleGeneratorRegistry)
  );
  app.use('/api', createEntitiesRouter(db, iocService, requireAuth));
  app.use('/api', createBulkJobsRouter(bulkService, requireAuth));
  app.use('/api', createCasesRouter(db, iocService, requireAuth, ruleGeneratorRegistry));
  app.use('/api', createWatchlistRouter(db, watchlistService, requireAuth));
  app.use('/api', createDashboardRouter(db, iocService, reportExportRegistry, requireAuth));
  app.use('/api', createAdminRouter(adminService, db, broker, feedService, requireAuth));

  app.use(notFoundHandler);
  app.use(globalErrorHandler);

  return {
    app,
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
  };
}

/**
 * Full async app factory used by server.ts for both SQLite/Memory and PostgreSQL/Redis/RabbitMQ.
 */
export async function createAsyncApp(configOverrides: Partial<AppConfig> = {}) {
  const container = await buildAsyncContainer(configOverrides);
  return createAppFromContainer(container);
}

/**
 * Sync SQLite app factory preserving 100% backward compatibility with existing test suites.
 */
export function createApp(configOverrides: Partial<AppConfig> = {}) {
  const c = buildContainer(configOverrides);
  const mounted = createAppFromContainer({
    config: c.config,
    db: c.asyncDb,
    cache: c.asyncCache,
    broker: c.broker,
    rateLimiter: c.asyncRateLimiter,
    iocRepository: c.asyncIocRepository,
    reportExportRegistry: c.reportExportRegistry,
    ruleGeneratorRegistry: c.ruleGeneratorRegistry,
    iocService: c.iocService,
    bulkService: c.bulkService,
    feedService: c.feedService,
    watchlistService: c.watchlistService,
    adminService: c.adminService,
    requireAuth: c.requireAuth,
  });

  return {
    ...mounted,
    db: c.db,
    asyncDb: c.asyncDb,
    cache: c.cache,
    asyncCache: c.asyncCache,
    limiter: c.limiter,
    asyncRateLimiter: c.asyncRateLimiter,
    iocRepository: c.iocRepository,
    asyncIocRepository: c.asyncIocRepository,
  };
}
