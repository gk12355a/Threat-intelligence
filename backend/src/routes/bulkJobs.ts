import { Router, RequestHandler } from 'express';
import multer from 'multer';
import { MAX_BULK_FILE_BYTES, validateCsvUpload } from '../security/csvSafeWriter';
import { BulkService } from '../services/bulkService';
import { AppError, parsePositiveInt } from '../utils/errors';

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_BULK_FILE_BYTES, files: 1 },
});

export function createBulkJobsRouter(bulkService: BulkService, requireAuth: RequestHandler): Router {
  const router = Router();

  router.get('/bulk-jobs/template', requireAuth, (_req, res) => {
    const csv = bulkService.getTemplateCsv();
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="sentinelcti-bulk-template.csv"');
    res.status(200).send(csv);
  });

  router.post('/bulk-jobs', requireAuth, upload.single('file'), async (req, res, next) => {
    try {
      let filename = 'bulk-upload.csv';
      let entries: { raw: string; note?: string }[] = [];

      if (req.file) {
        validateCsvUpload(req.file.originalname, req.file.mimetype, req.file.buffer);
        filename = req.file.originalname;
        const text = req.file.buffer.toString('utf8');
        entries = bulkService.parseCsvText(text);
      } else if (req.body && typeof req.body === 'object') {
        filename = typeof req.body.filename === 'string' ? req.body.filename : 'bulk-input.csv';
        if (typeof req.body.csvContent === 'string') {
          const buf = Buffer.from(req.body.csvContent, 'utf8');
          validateCsvUpload(filename, 'text/csv', buf);
          entries = bulkService.parseCsvText(req.body.csvContent);
        } else if (Array.isArray(req.body.items)) {
          entries = req.body.items.map((item: unknown) => {
            if (typeof item === 'string') return { raw: item, note: '' };
            if (item && typeof item === 'object') {
              const obj = item as Record<string, unknown>;
              return { raw: String(obj.value ?? obj.ioc ?? ''), note: String(obj.note ?? '') };
            }
            return { raw: '' };
          });
        } else {
          throw new AppError(400, 'INVALID_BULK_INPUT', 'Cần gửi multipart file CSV hoặc JSON items/csvContent.');
        }
      } else {
        throw new AppError(400, 'INVALID_BULK_INPUT', 'Thiếu dữ liệu bulk job.');
      }

      const result = await bulkService.createJobFromEntries(req.user!.id, filename, entries);
      res.status(201).json(result);
    } catch (err) {
      next(err);
    }
  });

  router.get('/bulk-jobs', requireAuth, async (req, res, next) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 10000);
      const size = parsePositiveInt(req.query.size, 20, 1, 100);
      res.status(200).json(await bulkService.listJobs(req.user!.id, req.user!.role, page, size));
    } catch (err) {
      next(err);
    }
  });

  router.get('/bulk-jobs/:id', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      res.status(200).json(await bulkService.getJob(id, req.user!.id, req.user!.role));
    } catch (err) {
      next(err);
    }
  });

  router.get('/bulk-jobs/:id/items', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const page = parsePositiveInt(req.query.page, 1, 1, 10000);
      const size = parsePositiveInt(req.query.size, 20, 1, 200);
      res.status(200).json(
        await bulkService.listJobItems(id, req.user!.id, req.user!.role, {
          page,
          size,
          status: typeof req.query.status === 'string' && req.query.status ? req.query.status : undefined,
          verdict: typeof req.query.verdict === 'string' && req.query.verdict ? req.query.verdict : undefined,
          q: typeof req.query.q === 'string' ? req.query.q : undefined,
        })
      );
    } catch (err) {
      next(err);
    }
  });

  router.post('/bulk-jobs/:id/retry-failed', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      res.status(200).json(await bulkService.retryFailed(id, req.user!.id, req.user!.role));
    } catch (err) {
      next(err);
    }
  });

  router.get('/bulk-jobs/:id/export', requireAuth, async (req, res, next) => {
    try {
      const id = parsePositiveInt(req.params.id, 0, 1, 1_000_000_000);
      const { filename, content } = await bulkService.exportJobCsv(id, req.user!.id, req.user!.role);
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
      res.status(200).send(content);
    } catch (err) {
      next(err);
    }
  });

  return router;
}
