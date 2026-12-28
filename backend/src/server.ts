import { createAsyncApp } from './app';
import { logger } from './security/logger';

async function main(): Promise<void> {
  const ctx = await createAsyncApp();
  const { app, config, db, cache, rateLimiter, broker, watchlistService } = ctx;

  // Periodic background watchlist evaluator (every 5 minutes)
  const watchlistTimer = setInterval(() => {
    void (async () => {
      try {
        const result = await watchlistService.checkNow();
        if (result.alertsCreated > 0) {
          logger.info('Watchlist background check created alerts', result);
        }
      } catch (err) {
        logger.error('Watchlist background check failed', {
          error: err instanceof Error ? err.message : String(err),
        });
      }
    })();
  }, 5 * 60 * 1000);
  watchlistTimer.unref();

  const server = app.listen(config.port, '0.0.0.0', () => {
    logger.info('SentinelCTI backend started', {
      port: config.port,
      nodeEnv: config.nodeEnv,
      dbDriver: db.driver,
      cacheDriver: cache.driver,
      rateLimiterDriver: rateLimiter.driver,
      brokerDriver: broker.driver,
      corsOrigins: config.corsAllowedOrigins,
    });
  });

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info('Shutting down SentinelCTI backend', { signal });
    clearInterval(watchlistTimer);

    server.close(() => {
      void (async () => {
        try {
          await broker.close?.();
        } catch {
          // ignore
        }
        try {
          await cache.close();
        } catch {
          // ignore
        }
        try {
          await rateLimiter.close();
        } catch {
          // ignore
        }
        try {
          await db.close();
        } catch {
          // ignore
        }
        process.exit(0);
      })();
    });

    setTimeout(() => process.exit(1), 8000).unref();
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main().catch((err) => {
  logger.error('FATAL: SentinelCTI failed to start', {
    error: err instanceof Error ? err.message : String(err),
  });
  process.exit(1);
});
