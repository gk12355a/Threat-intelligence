/**
 * Strict 5-field cron expression validator:
 * minute (0-59) hour (0-23) day-of-month (1-31) month (1-12) day-of-week (0-7)
 * Supports: wildcard, step intervals, value, range (a-b), range with step (a-b/step), comma lists.
 */
interface FieldSpec {
  name: string;
  min: number;
  max: number;
}

const FIELDS: FieldSpec[] = [
  { name: 'minute', min: 0, max: 59 },
  { name: 'hour', min: 0, max: 23 },
  { name: 'day-of-month', min: 1, max: 31 },
  { name: 'month', min: 1, max: 12 },
  { name: 'day-of-week', min: 0, max: 7 },
];

function validatePart(part: string, spec: FieldSpec): string | null {
  if (!part) return `Empty token in ${spec.name}`;
  const segments = part.split('/');
  if (segments.length > 2) return `Invalid step syntax "${part}" in ${spec.name}`;

  const [rangeStr, stepStr] = segments;
  if (stepStr !== undefined) {
    if (!/^\d+$/.test(stepStr)) return `Invalid step "${stepStr}" in ${spec.name}`;
    const step = parseInt(stepStr, 10);
    if (step < 1 || step > spec.max) {
      return `Step ${step} out of range (1..${spec.max}) in ${spec.name}`;
    }
  }

  if (rangeStr === '*') return null;

  if (rangeStr.includes('-')) {
    const bounds = rangeStr.split('-');
    if (bounds.length !== 2 || !/^\d+$/.test(bounds[0]) || !/^\d+$/.test(bounds[1])) {
      return `Invalid range "${rangeStr}" in ${spec.name}`;
    }
    const start = parseInt(bounds[0], 10);
    const end = parseInt(bounds[1], 10);
    if (start < spec.min || end > spec.max || start > end) {
      return `Range ${start}-${end} out of bounds (${spec.min}..${spec.max}) in ${spec.name}`;
    }
    return null;
  }

  if (!/^\d+$/.test(rangeStr)) {
    return `Invalid value "${rangeStr}" in ${spec.name}`;
  }
  const value = parseInt(rangeStr, 10);
  if (value < spec.min || value > spec.max) {
    return `Value ${value} out of range (${spec.min}..${spec.max}) in ${spec.name}`;
  }
  return null;
}

export function validateCronExpression(expr: string): { valid: boolean; error?: string } {
  if (typeof expr !== 'string') {
    return { valid: false, error: 'Cron expression must be a string' };
  }
  const trimmed = expr.trim();
  if (!trimmed) {
    return { valid: false, error: 'Cron expression cannot be empty' };
  }
  const parts = trimmed.split(/\s+/);
  if (parts.length !== 5) {
    return {
      valid: false,
      error: `Cron expression must have exactly 5 fields (got ${parts.length}). Example: "0 */6 * * *"`,
    };
  }
  for (let i = 0; i < FIELDS.length; i++) {
    const items = parts[i].split(',');
    for (const item of items) {
      const err = validatePart(item, FIELDS[i]);
      if (err) return { valid: false, error: err };
    }
  }
  return { valid: true };
}

export function computeNextRunAt(expr: string, fromDate: Date = new Date()): string {
  // Lightweight approximate next-run timestamp for UI display (does not rely on external cron libs)
  const parts = expr.trim().split(/\s+/);
  const next = new Date(fromDate.getTime());
  next.setSeconds(0, 0);
  if (parts.length !== 5) {
    next.setHours(next.getHours() + 1);
    return next.toISOString();
  }
  const [minPart, hourPart] = parts;
  if (minPart.startsWith('*/')) {
    const step = Math.max(1, parseInt(minPart.slice(2), 10) || 15);
    const add = step - (next.getMinutes() % step);
    next.setMinutes(next.getMinutes() + add);
    return next.toISOString();
  }
  if (hourPart.startsWith('*/')) {
    const step = Math.max(1, parseInt(hourPart.slice(2), 10) || 1);
    const targetMin = /^\d+$/.test(minPart) ? parseInt(minPart, 10) : 0;
    next.setMinutes(targetMin);
    const addHours = step - (next.getHours() % step);
    next.setHours(next.getHours() + (addHours === 0 && next <= fromDate ? step : addHours));
    return next.toISOString();
  }
  next.setHours(next.getHours() + 1);
  return next.toISOString();
}
