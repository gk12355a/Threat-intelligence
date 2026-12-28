import { NextFunction, Request, Response } from 'express';
import multer from 'multer';
import { ZodError } from 'zod';
import { logger } from '../security/logger';
import { AppError, buildErrorBody } from '../utils/errors';

export function notFoundHandler(req: Request, res: Response): void {
  res
    .status(404)
    .json(
      buildErrorBody(
        'NOT_FOUND',
        `Không tìm thấy đường dẫn ${req.method} ${req.originalUrl}`,
        req.correlationId || 'unknown'
      )
    );
}

export function globalErrorHandler(
  err: unknown,
  req: Request,
  res: Response,
  _next: NextFunction
): void {
  const correlationId = req.correlationId || 'unknown';

  if (err instanceof AppError) {
    res
      .status(err.statusCode)
      .json(buildErrorBody(err.code, err.message, correlationId, err.fieldErrors, err.extra));
    return;
  }

  if (err instanceof ZodError) {
    const fieldErrors: Record<string, string> = {};
    for (const issue of err.issues) {
      const key = issue.path.join('.') || 'body';
      fieldErrors[key] = issue.message;
    }
    res
      .status(400)
      .json(
        buildErrorBody(
          'VALIDATION_ERROR',
          'Dữ liệu đầu vào không hợp lệ.',
          correlationId,
          fieldErrors
        )
      );
    return;
  }

  if (err instanceof multer.MulterError) {
    const msg =
      err.code === 'LIMIT_FILE_SIZE'
        ? 'File vượt quá giới hạn tối đa 5MB.'
        : `Lỗi tải file: ${err.message}`;
    res.status(400).json(buildErrorBody('UPLOAD_ERROR', msg, correlationId));
    return;
  }

  if (err instanceof SyntaxError && 'body' in err) {
    res
      .status(400)
      .json(buildErrorBody('INVALID_JSON', 'Nội dung JSON không hợp lệ.', correlationId));
    return;
  }

  // CORS rejection error
  if (err instanceof Error && err.message === 'CORS_NOT_ALLOWED') {
    res
      .status(403)
      .json(
        buildErrorBody(
          'CORS_BLOCKED',
          'Origin không nằm trong danh sách CORS được phép.',
          correlationId
        )
      );
    return;
  }

  // Never leak stack traces or internal errors to clients
  logger.error('Unhandled server error', {
    correlationId,
    method: req.method,
    path: req.originalUrl,
    error: err instanceof Error ? err.message : String(err),
  });
  res
    .status(500)
    .json(
      buildErrorBody(
        'INTERNAL_SERVER_ERROR',
        'Đã xảy ra lỗi hệ thống. Vui lòng liên hệ quản trị viên kèm mã tra cứu.',
        correlationId
      )
    );
}
