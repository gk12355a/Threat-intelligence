import express from 'express';
import cors from 'cors';
import swaggerUi from 'swagger-ui-express';
import { AppConfig } from './config/env';
import { AppContainer, buildContainer } from './container';
import { OPENAPI_SPEC } from './docs/openapi';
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

export function createAppFromContainer(container: AppContainer) {
  const {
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
  } = container;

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

  // Route-scoped CSP relaxation ONLY for Swagger UI (/api/docs) — keeps strict CSP on all API routes
  app.use(
    '/api/docs',
    (_req: express.Request, res: express.Response, next: express.NextFunction) => {
      res.setHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' http://localhost:8080 http://127.0.0.1:8080 http://localhost:5173 http://127.0.0.1:5173; frame-ancestors 'none'; base-uri 'self'"
      );
      next();
    },
    swaggerUi.serve,
    swaggerUi.setup(OPENAPI_SPEC, {
      customSiteTitle: 'SentinelCTI — Swagger API Docs',
      swaggerOptions: {
        persistAuthorization: true,
        docExpansion: 'list',
        filter: true,
        displayRequestDuration: true,
      },
    })
  );

  // Mount REST API routes
  app.use('/api', createAuthRouter(db, config, requireAuth));
  app.use(
    '/api',
    createIocsRouter(db, iocService, requireAuth, limiter, config, ruleGeneratorRegistry)
  );
  app.use('/api', createEntitiesRouter(db, iocService, requireAuth));
  app.use('/api', createBulkJobsRouter(bulkService, requireAuth));
  app.use('/api', createCasesRouter(db, iocService, requireAuth, ruleGeneratorRegistry));
  app.use('/api', createWatchlistRouter(db, watchlistService, requireAuth));
  app.use('/api', createDashboardRouter(db, iocService, reportExportRegistry, requireAuth));
  app.use('/api', createAdminRouter(adminService, db, broker, feedService, requireAuth));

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

export function createApp(configOverrides: Partial<AppConfig> = {}) {
  return createAppFromContainer(buildContainer(configOverrides));
}
