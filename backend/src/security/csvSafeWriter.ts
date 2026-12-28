import path from 'node:path';
import { AppError } from '../utils/errors';

const FORMULA_TRIGGER_RE = /^[\s]*[=+\-@]|^[\t\r]/;

/**
 * Escapes a single CSV cell against Formula Injection (CWE-1236) and RFC 4180 quoting.
 */
export function escapeCsvCell(raw: unknown): string {
  let str = raw === null || raw === undefined ? '' : String(raw);
  if (FORMULA_TRIGGER_RE.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    str = `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function buildCsvDocument(headers: string[], rows: unknown[][]): string {
  const headerLine = headers.map((h) => escapeCsvCell(h)).join(',');
  const dataLines = rows.map((row) => row.map((cell) => escapeCsvCell(cell)).join(','));
  // Add UTF-8 BOM for clean Excel Vietnamese rendering
  return `\uFEFF${[headerLine, ...dataLines].join('\r\n')}\r\n`;
}

const BLOCKED_EXTENSIONS = new Set([
  '.exe',
  '.dll',
  '.bin',
  '.zip',
  '.rar',
  '.7z',
  '.tar',
  '.gz',
  '.js',
  '.mjs',
  '.cjs',
  '.bat',
  '.cmd',
  '.sh',
  '.ps1',
  '.vbs',
  '.scr',
  '.msi',
  '.elf',
  '.so',
  '.dylib',
  '.pdf',
  '.doc',
  '.docx',
  '.xls',
  '.xlsx',
]);

const ALLOWED_EXTENSIONS = new Set(['.csv', '.txt']);

export const MAX_BULK_FILE_BYTES = 5 * 1024 * 1024; // 5 MB

export function validateCsvUpload(filename: string, mimetype: string, buffer: Buffer): void {
  if (!buffer || buffer.length === 0) {
    throw new AppError(400, 'EMPTY_FILE', 'File tải lên trống.');
  }
  if (buffer.length > MAX_BULK_FILE_BYTES) {
    throw new AppError(400, 'FILE_TOO_LARGE', 'File vượt quá giới hạn tối đa 5MB.');
  }

  const ext = path.extname(filename || '').toLowerCase();
  if (BLOCKED_EXTENSIONS.has(ext) || (ext && !ALLOWED_EXTENSIONS.has(ext))) {
    throw new AppError(
      400,
      'INVALID_FILE_TYPE',
      `Không chấp nhận định dạng file "${ext || 'unknown'}". Chỉ chấp nhận .csv hoặc .txt.`
    );
  }

  // Check binary MIME types
  const mime = (mimetype || '').toLowerCase();
  if (
    mime.includes('executable') ||
    mime.includes('octet-stream') && ext === '' ||
    mime.includes('zip') ||
    mime.includes('javascript') ||
    mime.includes('x-msdownload') ||
    mime.includes('x-sh') ||
    mime.includes('pdf')
  ) {
    throw new AppError(400, 'INVALID_FILE_MIME', 'Loại MIME file không hợp lệ. Chỉ chấp nhận CSV/text.');
  }

  // Check binary magic signatures
  if (buffer.length >= 2 && buffer[0] === 0x4d && buffer[1] === 0x5a) {
    throw new AppError(400, 'BINARY_FILE_REJECTED', 'Phát hiện tệp thực thi nhị phân (MZ/PE). Đã từ chối.');
  }
  if (buffer.length >= 2 && buffer[0] === 0x50 && buffer[1] === 0x4b) {
    throw new AppError(400, 'BINARY_FILE_REJECTED', 'Phát hiện tệp nén nhị phân (PK/ZIP). Đã từ chối.');
  }
  if (
    buffer.length >= 4 &&
    buffer[0] === 0x7f &&
    buffer[1] === 0x45 &&
    buffer[2] === 0x4c &&
    buffer[3] === 0x46
  ) {
    throw new AppError(400, 'BINARY_FILE_REJECTED', 'Phát hiện tệp thực thi nhị phân (ELF). Đã từ chối.');
  }
  if (
    buffer.length >= 4 &&
    buffer[0] === 0x25 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x44 &&
    buffer[3] === 0x46
  ) {
    throw new AppError(400, 'BINARY_FILE_REJECTED', 'Phát hiện tệp PDF. Chỉ chấp nhận CSV/text.');
  }
  if (buffer.length >= 2 && buffer[0] === 0x1f && buffer[1] === 0x8b) {
    throw new AppError(400, 'BINARY_FILE_REJECTED', 'Phát hiện tệp nén GZIP. Đã từ chối.');
  }

  // Reject null bytes in sample slice
  const sampleLen = Math.min(buffer.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buffer[i] === 0x00) {
      throw new AppError(400, 'BINARY_FILE_REJECTED', 'Phát hiện dữ liệu nhị phân (null byte). Đã từ chối.');
    }
  }
}

export function parseCsvLine(line: string): string[] {
  const result: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        current += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        current += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      result.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}
