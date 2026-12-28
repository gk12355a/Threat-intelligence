import { createApp } from './app';
import { logger } from './security/logger';

function main(): void {
  const ctx = createApp();
  const { app, config, db, watchlistService } = ctx;

  // Periodic background watchlist evaluator (every 5 minutes)
  const watchlistTimer = setInterval(() => {
    try {
      const result = watchlistService.checkNow();
      if (result.alertsCreated > 0) {
        logger.info('Watchlist background check created alerts', result);
      }
    } catch (err) {
      logger.error('Watchlist background check failed', {
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }, 5 * 60 * 1000);
  watchlistTimer.unref();

  const server = app.listen(config.port, '0.0.0.0', () => {
    logger.info('SentinelCTI backend started', {
      port: config.port,
      nodeEnv: config.nodeEnv,
      dbDriver: db.driver,
      cacheDriver: ctx.cache.driver,
      brokerDriver: ctx.broker.driver,
      corsOrigins: config.corsAllowedOrigins,
    });
  });

  const shutdown = (signal: string) => {
    logger.info('Shutting down SentinelCTI backend', { signal });
    clearInterval(watchlistTimer);
    server.close(() => {
      try {
        db.close();
      } catch {
        // ignore close error
      }
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 5000).unref();
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main();
