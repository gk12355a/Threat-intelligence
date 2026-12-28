import { NextFunction, Request, Response } from 'express';
import { AsyncRateLimiter } from '../adapters/rateLimiter/redisRateLimiterAdapter';
import { AppConfig } from '../config/env';
import { AppError } from '../utils/errors';

export function createIpRateLimitMiddleware(limiter: AsyncRateLimiter, config: AppConfig) {
  return async function ipRateLimit(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      if (
        req.path === '/health' ||
        req.path === '/api/health' ||
        req.path === '/openapi.json' ||
        req.path === '/api/openapi.json'
      ) {
        return next();
      }
      const ip = req.ip || req.socket.remoteAddress || 'unknown';
      const result = await limiter.check(`ip:${ip}`, config.rateLimitMaxIp, config.rateLimitWindowSec);
      res.setHeader('X-RateLimit-Limit', String(result.limit));
      res.setHeader('X-RateLimit-Remaining', String(result.remaining));
      if (!result.allowed) {
        res.setHeader('Retry-After', String(result.retryAfterSec));
        return next(
          new AppError(
            429,
            'RATE_LIMIT_EXCEEDED',
            `Quá nhiều yêu cầu từ IP của bạn. Vui lòng thử lại sau ${result.retryAfterSec} giây.`,
            undefined,
            { retryAfterSec: result.retryAfterSec }
          )
        );
      }
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

export function createUserRateLimitMiddleware(
  limiter: AsyncRateLimiter,
  maxRequests: number,
  windowSec: number,
  bucketPrefix = 'user'
) {
  return async function userRateLimit(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.user) return next();
      const result = await limiter.check(`${bucketPrefix}:${req.user.id}`, maxRequests, windowSec);
      res.setHeader('X-RateLimit-Remaining', String(result.remaining));
      if (!result.allowed) {
        res.setHeader('Retry-After', String(result.retryAfterSec));
        return next(
          new AppError(
            429,
            'RATE_LIMIT_EXCEEDED',
            `Đã vượt giới hạn ${bucketPrefix === 'lookup' ? 'tra cứu IOC' : 'yêu cầu'}. Vui lòng thử lại sau ${result.retryAfterSec} giây.`,
            undefined,
            { retryAfterSec: result.retryAfterSec }
          )
        );
      }
      return next();
    } catch (err) {
      return next(err);
    }
  };
}
