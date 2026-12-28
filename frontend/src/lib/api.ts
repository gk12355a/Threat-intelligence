import axios, { AxiosError, InternalAxiosRequestConfig } from 'axios';
import type { ApiErrorPayload } from './types';

export const TOKEN_STORAGE_KEY = 'sentinelcti_token';
export const USER_STORAGE_KEY = 'sentinelcti_user';
export const LEARNER_MODE_KEY = 'sentinelcti_learner_mode';

export interface RecordedAction {
  time: string;
  type: 'API' | 'UI';
  method?: string;
  path?: string;
  status?: number;
  note?: string;
}

const recentActions: RecordedAction[] = [];
const MAX_ACTIONS = 20;

export function recordUiAction(note: string) {
  recentActions.push({
    time: new Date().toISOString(),
    type: 'UI',
    note: redactText(note),
  });
  if (recentActions.length > MAX_ACTIONS) {
    recentActions.shift();
  }
}

export function getRecentActions(): RecordedAction[] {
  return [...recentActions];
}

function redactText(value: string): string {
  return value
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED]')
    .replace(/cti_[A-Za-z0-9_-]{8,}/gi, 'cti_[REDACTED]')
    .replace(/"(password|newPassword|currentPassword|token|plaintextKey|webhookSecret|telegramBotToken|apiKey)"\s*:\s*"[^"]*"/gi, '"$1":"[REDACTED]"');
}

function pushApiAction(method: string, url: string, status?: number, note?: string) {
  recentActions.push({
    time: new Date().toISOString(),
    type: 'API',
    method: method.toUpperCase(),
    path: url.split('?')[0],
    status,
    note: note ? redactText(note) : undefined,
  });
  if (recentActions.length > MAX_ACTIONS) {
    recentActions.shift();
  }
}

export const AUTH_EXPIRED_EVENT = 'sentinelcti:auth-expired';
export const RATE_LIMIT_EVENT = 'sentinelcti:rate-limited';

export const apiBaseUrl = import.meta.env.VITE_API_BASE_URL || '/api';

export const api = axios.create({
  baseURL: apiBaseUrl,
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json',
  },
});

api.interceptors.request.use((config: InternalAxiosRequestConfig) => {
  const token = localStorage.getItem(TOKEN_STORAGE_KEY);
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => {
    pushApiAction(
      response.config.method || 'GET',
      response.config.url || '',
      response.status
    );
    return response;
  },
  (error: AxiosError<ApiErrorPayload>) => {
    const status = error.response?.status;
    const reqUrl = error.config?.url || '';
    const method = error.config?.method || 'GET';

    pushApiAction(
      method,
      reqUrl,
      status,
      error.response?.data?.error || error.message
    );

    const isAuthEntry =
      reqUrl.includes('/auth/login') || reqUrl.includes('/auth/register');

    if (status === 401 && !isAuthEntry) {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
      localStorage.removeItem(USER_STORAGE_KEY);
      window.dispatchEvent(
        new CustomEvent(AUTH_EXPIRED_EVENT, {
          detail: {
            message: 'Phiên đăng nhập đã hết hạn hoặc bị thu hồi',
          },
        })
      );
    }

    if (status === 429) {
      const retryHeader = error.response?.headers?.['retry-after'];
      const retrySeconds = Number.parseInt(String(retryHeader || '60'), 10);
      const validSeconds = Number.isFinite(retrySeconds) && retrySeconds > 0 ? retrySeconds : 60;
      window.dispatchEvent(
        new CustomEvent(RATE_LIMIT_EVENT, {
          detail: {
            retryAfter: validSeconds,
            message:
              error.response?.data?.message ||
              `Quá nhiều yêu cầu. Vui lòng thử lại sau ${validSeconds} giây.`,
          },
        })
      );
    }

    return Promise.reject(error);
  }
);

export function extractErrorMessage(err: unknown, fallback = 'Đã xảy ra lỗi. Vui lòng thử lại.'): string {
  if (axios.isAxiosError(err)) {
    const data = err.response?.data as Partial<ApiErrorPayload> | undefined;
    if (data?.message) return data.message;
    if (err.code === 'ECONNABORTED') return 'Yêu cầu quá thời gian chờ (timeout).';
    if (!err.response) return 'Không thể kết nối đến máy chủ API (kiểm tra Backend cổng 8080).';
  }
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export function extractFieldErrors(err: unknown): Record<string, string> {
  if (axios.isAxiosError(err)) {
    const data = err.response?.data as Partial<ApiErrorPayload> | undefined;
    if (data?.fieldErrors && typeof data.fieldErrors === 'object') {
      return data.fieldErrors;
    }
  }
  return {};
}

export function extractErrorCode(err: unknown): string | undefined {
  if (axios.isAxiosError(err)) {
    const data = err.response?.data as Partial<ApiErrorPayload> | undefined;
    return data?.error;
  }
  return undefined;
}

export function getApiErrorPayload(err: unknown): Partial<ApiErrorPayload> | undefined {
  if (axios.isAxiosError(err)) {
    return err.response?.data as Partial<ApiErrorPayload> | undefined;
  }
  return undefined;
}

export function getFilenameFromDisposition(header?: string | null, fallback = 'export.txt'): string {
  if (!header) return fallback;
  const utf8Match = header.match(/filename\*=UTF-8''([^;]+)/i);
  if (utf8Match?.[1]) {
    try {
      return decodeURIComponent(utf8Match[1].replace(/["']/g, ''));
    } catch {
      return fallback;
    }
  }
  const simpleMatch = header.match(/filename="?([^";]+)"?/i);
  return simpleMatch?.[1] || fallback;
}

export async function downloadApiFile(url: string, fallbackFilename: string): Promise<string> {
  const response = await api.get(url, { responseType: 'blob' });
  const disposition = response.headers['content-disposition'] as string | undefined;
  const filename = getFilenameFromDisposition(disposition, fallbackFilename);
  const blob = response.data instanceof Blob ? response.data : new Blob([response.data]);
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = objectUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(objectUrl);
  return filename;
}
