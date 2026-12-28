import type { IocDetail, IocType } from './types';

export function refangValue(raw: string): string {
  return raw
    .trim()
    .replace(/^hxxps:\/\//i, 'https://')
    .replace(/^hxxp:\/\//i, 'http://')
    .replace(/^fxp:\/\//i, 'ftp://')
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.')
    .replace(/\{.\}/g, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[dot\]/gi, '.')
    .replace(/\[@\]/g, '@');
}

export function defangValue(raw: string): string {
  if (!raw) return '';
  let val = raw.trim();
  if (/^https:\/\//i.test(val)) {
    val = 'hxxps://' + val.slice(8);
  } else if (/^http:\/\//i.test(val)) {
    val = 'hxxp://' + val.slice(7);
  }
  return val.replace(/\./g, '[.]');
}

const IPV4_REGEX = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6_REGEX = /^(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|::1|([0-9a-fA-F]{1,4}:){1,7}:|:([0-9a-fA-F]{1,4}:){1,7}|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|fe80:(:[0-9a-fA-F]{0,4}){0,4}%?[0-9a-zA-Z]*|fc[0-9a-fA-F]{2}:.*|fd[0-9a-fA-F]{2}:.*)$/i;
const MD5_REGEX = /^[a-f0-9]{32}$/i;
const SHA1_REGEX = /^[a-f0-9]{40}$/i;
const SHA256_REGEX = /^[a-f0-9]{64}$/i;
const DOMAIN_REGEX = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function detectIocType(raw: string): IocType {
  const cleaned = refangValue(raw);
  if (!cleaned) return 'UNKNOWN';
  if (MD5_REGEX.test(cleaned)) return 'MD5';
  if (SHA1_REGEX.test(cleaned)) return 'SHA1';
  if (SHA256_REGEX.test(cleaned)) return 'SHA256';
  if (IPV4_REGEX.test(cleaned)) return 'IPV4';
  if (IPV6_REGEX.test(cleaned)) return 'IPV6';
  if (/^https?:\/\//i.test(cleaned)) return 'URL';
  if (DOMAIN_REGEX.test(cleaned)) return 'DOMAIN';
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleaned)) return 'EMAIL';
  return 'UNKNOWN';
}

export function hasDangerousScheme(raw: string): boolean {
  const lower = raw.trim().toLowerCase();
  return (
    lower.startsWith('javascript:') ||
    lower.startsWith('file:') ||
    lower.startsWith('data:') ||
    lower.startsWith('vbscript:')
  );
}

export function extractUrlHost(raw: string): string | null {
  const cleaned = refangValue(raw);
  try {
    const parsed = new URL(cleaned);
    return parsed.hostname.replace(/^\[|\]$/g, '');
  } catch {
    return null;
  }
}

export function isPrivateOrReservedIp(raw: string): boolean {
  const cleaned = refangValue(raw);
  const host = /^https?:\/\//i.test(cleaned) ? extractUrlHost(cleaned) || '' : cleaned;
  const lower = host.toLowerCase();

  if (
    lower === 'localhost' ||
    lower === 'localhost.localdomain' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  ) {
    return true;
  }

  // IPv6 loopback, unspecified, ULA, link-local
  if (
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fe80:') ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('::ffff:127.') ||
    lower.startsWith('::ffff:10.') ||
    lower.startsWith('::ffff:192.168.') ||
    lower.startsWith('::ffff:169.254.')
  ) {
    return IPV6_REGEX.test(lower) || lower.startsWith('::ffff:');
  }

  if (!IPV4_REGEX.test(host)) {
    return false;
  }

  const parts = host.split('.').map(Number);
  const [a, b] = parts;

  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true; // Multicast & reserved

  return false;
}

export const DANGEROUS_UPLOAD_EXTENSIONS = [
  '.exe',
  '.dll',
  '.bin',
  '.zip',
  '.js',
  '.mjs',
  '.bat',
  '.cmd',
  '.ps1',
  '.sh',
  '.msi',
  '.scr',
  '.rar',
  '.7z',
];

export function isDangerousUploadExtension(filename: string): boolean {
  const lower = filename.toLowerCase().trim();
  return DANGEROUS_UPLOAD_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function formatDateTime(value?: string | null): string {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return new Intl.DateTimeFormat('vi-VN', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(d);
}

export function formatShortDate(value?: string | null): string {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return new Intl.DateTimeFormat('vi-VN', {
    day: '2-digit',
    month: '2-digit',
  }).format(d);
}

export function formatRelativeTime(value?: string | null): string {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);
  if (diffSec < 60) return 'Vừa xong';
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin} phút trước`;
  const diffHour = Math.floor(diffMin / 60);
  if (diffHour < 24) return `${diffHour} giờ trước`;
  const diffDay = Math.floor(diffHour / 24);
  if (diffDay < 30) return `${diffDay} ngày trước`;
  return formatDateTime(value);
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    const area = document.createElement('textarea');
    area.value = text;
    area.style.position = 'fixed';
    area.style.left = '-9999px';
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}

export function safeDownloadText(filename: string, content: string, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function buildSafeIocSummaryMarkdown(ioc: IocDetail): string {
  const defanged = ioc.defangedValue || defangValue(ioc.value);
  const scoreText = ioc.hasAnyVerdict && ioc.riskScore !== null ? `${ioc.riskScore}/100` : 'N/A (Chưa có dữ liệu)';
  const sources = (ioc.sourceResults || [])
    .map((s) => `- **${s.source}**: ${s.status}${s.verdict ? ` (${s.verdict})` : ''}${s.signal ? ` — ${s.signal}` : ''}`)
    .join('\n');
  const mitre = (ioc.mitreTechniques || []).map((m) => `${m.id} (${m.name})`).join(', ') || 'Chưa gắn';
  const tags = (ioc.tags || []).map((t) => `#${t.name}`).join(' ') || 'Chưa có';

  return [
    `### SentinelCTI — Tóm tắt IOC (Đã Defang an toàn)`,
    `- **IOC**: \`${defanged}\``,
    `- **Loại**: ${ioc.type}`,
    `- **Phán quyết**: ${ioc.verdict} (${scoreText})`,
    `- **Nguồn phản hồi**: ${ioc.sourcesResponded ?? 0}/${ioc.sourcesTotal ?? 5} | **Chế độ**: ${ioc.dataMode || 'N/A'}`,
    `- **Tags**: ${tags}`,
    `- **MITRE ATT&CK**: ${mitre}`,
    `- **Cập nhật**: ${formatDateTime(ioc.updatedAt || ioc.lastSeen)}`,
    '',
    '#### Kết quả từng nguồn',
    sources || '- Không có dữ liệu nguồn',
  ].join('\n');
}

export function getInitials(name?: string | null, fallback = 'U'): string {
  const trimmed = (name || '').trim();
  if (!trimmed) return fallback;
  const parts = trimmed.split(/\s+/);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }
  return trimmed.slice(0, 2).toUpperCase();
}
