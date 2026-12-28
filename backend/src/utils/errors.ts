export class AppError extends Error {
  public readonly statusCode: number;
  public readonly code: string;
  public readonly fieldErrors?: Record<string, string>;
  public readonly extra?: Record<string, unknown>;

  constructor(
    statusCode: number,
    code: string,
    message: string,
    fieldErrors?: Record<string, string>,
    extra?: Record<string, unknown>
  ) {
    super(message);
    this.name = 'AppError';
    this.statusCode = statusCode;
    this.code = code;
    this.fieldErrors = fieldErrors;
    this.extra = extra;
    Object.setPrototypeOf(this, AppError.prototype);
  }
}

export function buildErrorBody(
  code: string,
  message: string,
  correlationId: string,
  fieldErrors?: Record<string, string>,
  extra?: Record<string, unknown>
): Record<string, unknown> {
  return {
    error: code,
    message,
    ...(fieldErrors ? { fieldErrors } : { fieldErrors: {} }),
    ...(extra ?? {}),
    correlationId,
    timestamp: new Date().toISOString(),
  };
}

export function parsePositiveInt(raw: unknown, fallback: number, min = 1, max = 1000): number {
  const n = typeof raw === 'string' || typeof raw === 'number' ? Number(raw) : NaN;
  if (!Number.isFinite(n)) return fallback;
  const intVal = Math.floor(n);
  if (intVal < min) return min;
  if (intVal > max) return max;
  return intVal;
}

export function buildPageResponse<T>(items: T[], page: number, size: number, total: number) {
  const totalPages = Math.max(1, Math.ceil(total / size));
  return {
    items,
    page,
    size,
    total,
    totalPages: total === 0 ? 0 : totalPages,
  };
}
