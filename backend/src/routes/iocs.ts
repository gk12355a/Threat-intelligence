import { Router, RequestHandler } from 'express';
import { z } from 'zod';
import { AsyncDbClient } from '../adapters/db/types';
import { AsyncRateLimiter } from '../adapters/rateLimiter/redisRateLimiterAdapter';
import { AppConfig } from '../config/env';
import { createUserRateLimitMiddleware } from '../middleware/rateLimit';
import { logAuditAsync } from '../security/audit';
import { extractIocsFromText } from '../security/iocExtractor';
import { IocService } from '../services/iocService';
import {
  defaultRuleGeneratorRegistry,
  RuleGeneratorRegistry,
} from '../services/ruleGenerator';
import { parsePositiveInt } from '../utils/errors';

const lookupSchema = z.object({
  value: z.string().trim().min(1, 'Vui lòng nhập giá trị IOC cần tra cứu.').max(2048),
  refresh: z.boolean().optional(),
});

const extractSchema = z.object({
  text: z.string({ required_error: 'Vui lòng nhập văn bản cần trích xuất.' }),
});

const tagSchema = z.object({
  name: z.string().trim().min(1).max(64),
});

const mitreSchema = z.object({
  techniqueId: z.string().trim().min(2).max(20),
});

const relationSchema = z.object({
  entityId: z.number().int().positive(),
  relationType: z.string().trim().min(1).max(40),
  confidence: z.enum(['HIGH', 'MEDIUM', 'LOW']).optional(),
  source: z.string().trim().max(60).optional(),
});

export function createIocsRouter(
  db: AsyncDbClient,
  iocService: IocService,
  requireAuth: RequestHandler,
  limiter: AsyncRateLimiter,
  config: AppConfig,
  ruleRegistry: RuleGeneratorRegistry = defaultRuleGeneratorRegistry
): Router {
  const router = Router();
  const lookupRateLimit = createUserRateLimitMiddleware(
    limiter,
    config.rateLimitLookupUser,
    config.rateLimitWindowSec,
    'lookup'
  );

  router.post('/iocs/lookup', requireAuth, lookupRateLimit, async (req, res, next) => {
    try {
      const body = lookupSchema.parse(req.body);
      const detail = await iocService.lookup(body.value, {
        refresh: body.refresh,
        userId: req.user!.id,
        recordHistory: true,
      });

      await logAuditAsync(db, {
        actorId: req.user!.id,
        actorUsername: req.user!.username,
        action: 'IOC_LOOKUP',
        targetType: 'IOC',
        targetId: detail.id,
        status: 'SUCCESS',
        ipAddress: req.ip,
        correlationId: req.correlationId,
        details: { type: detail.type, verdict: detail.verdict, cacheHit: detail.cacheHit },
      });

      res.status(200).json(detail);
    } catch (err) {
      next(err);
    }
  });

  router.post('/iocs/extract', requireAuth, (req, res, next) => {
    try {
      const body = extractSchema.parse(req.body);
      const result = extractIocsFromText(body.text);
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  router.get('/iocs', requireAuth, async (req, res, next) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 10000);
      const size = parsePositiveInt(req.query.size, 20, 1, 100);
      const entityId = req.query.entityId ? Number(req.query.entityId) : undefined;
      const result = await iocService.list({
        page,
        size,
        sort: typeof req.query.sort === 'string' ? req.query.sort : undefined,
        q: typeof req.query.q === 'string' ? req.query.q : undefined,
        type: typeof req.query.type === 'string' ? req.query.type : undefined,
        verdict: typeof req.query.verdict === 'string' ? req.query.verdict : undefined,
        tag: typeof req.query.tag === 'string' ? req.query.tag : undefined,
        entityId: Number.isFinite(entityId) ? entityId : undefined,
        mitre: typeof req.query.mitre === 'string' ? req.query.mitre : undefined,
        source: typeof req.query.source === 'string' ? req.query.source : undefined,
        from: typeof req.query.from === 'string' ? req.query.from : undefined,
        to: typeof req.query.to === 'string' ? req.query.to : undefined,
      });
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  router.get('/iocs/:id', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      res.status(200).json(await iocService.getById(id, req.user!.id));
    } catch (err) {
      next(err);
    }
  });

  router.get('/iocs/:id/score-history', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      res.status(200).json({ items: await iocService.getScoreHistory(id) });
    } catch (err) {
      next(err);
    }
  });

  router.post('/iocs/:id/tags', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const body = tagSchema.parse(req.body);
      res.status(201).json({ tags: await iocService.addTag(id, body.name) });
    } catch (err) {
      next(err);
    }
  });

  router.delete('/iocs/:id/tags/:tagId', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const tagId = parsePositiveInt(req.params.tagId, 0, 1, 1_000_000_000);
      res.status(200).json({ tags: await iocService.removeTag(id, tagId) });
    } catch (err) {
      next(err);
    }
  });

  router.post('/iocs/:id/mitre', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const body = mitreSchema.parse(req.body);
      res.status(201).json({ mitreTechniques: await iocService.addMitre(id, body.techniqueId) });
    } catch (err) {
      next(err);
    }
  });

  router.delete('/iocs/:id/mitre/:techniqueId', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      res.status(200).json({
        mitreTechniques: await iocService.removeMitre(id, req.params.techniqueId),
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/iocs/:id/relations', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const body = relationSchema.parse(req.body);
      const relations = await iocService.addRelation(
        id,
        body.entityId,
        body.relationType,
        body.confidence,
        body.source
      );
      res.status(201).json({ relations });
    } catch (err) {
      next(err);
    }
  });

  router.delete('/iocs/:id/relations/:relId', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const relId = parsePositiveInt(req.params.relId, 0, 1, 1_000_000_000);
      res.status(200).json({ relations: await iocService.removeRelation(id, relId) });
    } catch (err) {
      next(err);
    }
  });

  router.get('/iocs/:id/graph', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      res.status(200).json(await iocService.buildGraph(id, req.query.depth, req.query.maxNodes));
    } catch (err) {
      next(err);
    }
  });

  router.get('/iocs/:id/rules', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const fmt = String(req.query.type ?? 'sigma').toLowerCase();
      ruleRegistry.get(fmt);
      const detail = await iocService.getById(id, req.user!.id);
      const generated = ruleRegistry.generate(
        fmt,
        detail.defangedValue,
        [
          {
            value: detail.value,
            defangedValue: detail.defangedValue,
            type: detail.type,
            verdict: detail.verdict,
            riskScore: detail.riskScore,
          },
        ],
        detail.mitreTechniques.map((m) => m.id)
      );
      res.status(200).json(generated);
    } catch (err) {
      next(err);
    }
  });

  return router;
}
