import { AppError } from '../utils/errors';
import { isPrivateHost, isPrivateIpv4, isPrivateIpv6, parseIpv4, parseIpv6 } from './privateIpGuard';

export type IocType = 'IPV4' | 'IPV6' | 'DOMAIN' | 'URL' | 'MD5' | 'SHA1' | 'SHA256';

export interface NormalizedIoc {
  raw: string;
  normalized: string;
  defanged: string;
  type: IocType;
  isPrivate: boolean;
}

const DANGEROUS_SCHEME_RE = /^(javascript|file|data|ftp|ftps|vbscript|gopher|blob|about|chrome|ws|wss|ldap|ldaps):/i;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function refang(input: string): string {
  let out = input.trim();
  // Strip wrapping quotes/brackets/trailing punctuation commonly found in advisories
  out = out.replace(/^[<"'`(\s]+|[>"'`)\s,;]+$/g, '');
  out = out
    .replace(/hxxps/gi, 'https')
    .replace(/hxxp/gi, 'http')
    .replace(/h\*\*ps/gi, 'https')
    .replace(/h\*\*p/gi, 'http')
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.')
    .replace(/\{\.\}/g, '.')
    .replace(/\[dot\]/gi, '.')
    .replace(/\(dot\)/gi, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\(:\)/g, ':')
    .replace(/\[\/\/\]/g, '//')
    .replace(/\[@\]/g, '@')
    .replace(/\[at\]/gi, '@');
  return out.trim();
}

export function defang(normalized: string, type: IocType): string {
  switch (type) {
    case 'IPV4':
      return normalized.replace(/\./g, '[.]');
    case 'IPV6':
      return normalized.replace(/:/g, '[:]');
    case 'DOMAIN':
      return normalized.replace(/\./g, '[.]');
    case 'URL': {
      try {
        const parsed = new URL(normalized);
        const defangedScheme = parsed.protocol === 'https:' ? 'hxxps://' : 'hxxp://';
        const defangedHost = parsed.hostname.replace(/\./g, '[.]');
        const portPart = parsed.port ? `:${parsed.port}` : '';
        return `${defangedScheme}${defangedHost}${portPart}${parsed.pathname}${parsed.search}${parsed.hash}`;
      } catch {
        return normalized
          .replace(/^https:\/\//i, 'hxxps://')
          .replace(/^http:\/\//i, 'hxxp://')
          .replace(/\./g, '[.]');
      }
    }
    case 'MD5':
    case 'SHA1':
    case 'SHA256':
      return normalized.toLowerCase();
  }
}

export function normalizeIoc(
  rawInput: string,
  options: { allowPrivate?: boolean } = {}
): NormalizedIoc {
  const allowPrivate = options.allowPrivate ?? false;
  if (typeof rawInput !== 'string') {
    throw new AppError(400, 'INVALID_IOC', 'Giá trị IOC phải là chuỗi ký tự.');
  }
  const raw = rawInput.trim();
  if (!raw) {
    throw new AppError(400, 'INVALID_IOC', 'Giá trị IOC không được để trống.');
  }
  if (raw.length > 2048) {
    throw new AppError(400, 'INVALID_IOC', 'Giá trị IOC vượt quá độ dài tối đa 2048 ký tự.');
  }
  if (/[\x00-\x1F\x7F]/.test(raw)) {
    throw new AppError(400, 'INVALID_IOC', 'Giá trị IOC chứa ký tự điều khiển không hợp lệ.');
  }

  const refanged = refang(raw);
  if (!refanged) {
    throw new AppError(400, 'INVALID_IOC', 'Giá trị IOC không hợp lệ sau khi chuẩn hóa.');
  }

  // Reject dangerous URI schemes immediately
  if (DANGEROUS_SCHEME_RE.test(refanged)) {
    throw new AppError(
      400,
      'INVALID_SCHEME',
      'Không chấp nhận giao thức nguy hiểm (javascript:, file:, data:, ftp:, ...). Chỉ chấp nhận http:// hoặc https://.'
    );
  }

  // 1) URL
  if (refanged.includes('://')) {
    let parsed: URL;
    try {
      parsed = new URL(refanged);
    } catch {
      throw new AppError(400, 'INVALID_IOC', `URL không hợp lệ: ${raw}`);
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new AppError(
        400,
        'INVALID_SCHEME',
        `Giao thức "${parsed.protocol}" không được hỗ trợ. Chỉ chấp nhận http:// hoặc https://.`
      );
    }
    const cleanHost = parsed.hostname.toLowerCase().replace(/\.+$/, '');
    if (!cleanHost) {
      throw new AppError(400, 'INVALID_IOC', 'URL thiếu tên miền/host.');
    }
    const isPrivate = isPrivateHost(cleanHost);
    if (isPrivate && !allowPrivate) {
      throw new AppError(
        400,
        'PRIVATE_IP_BLOCKED',
        `Đã chặn tra cứu URL trỏ tới địa chỉ nội bộ/reserved (${cleanHost}) để chống SSRF.`
      );
    }
    // Check host is valid IPv4, IPv6, or domain (or localhost when allowPrivate=true)
    const strippedHost = cleanHost.startsWith('[') && cleanHost.endsWith(']') ? cleanHost.slice(1, -1) : cleanHost;
    const isValidHost =
      parseIpv4(strippedHost) !== null ||
      parseIpv6(strippedHost) !== null ||
      DOMAIN_RE.test(strippedHost) ||
      (isPrivate && allowPrivate);
    if (!isValidHost) {
      throw new AppError(400, 'INVALID_IOC', `Host trong URL không hợp lệ: ${strippedHost}`);
    }

    parsed.hostname = cleanHost;
    parsed.hash = '';
    const normalized = parsed.toString();
    return {
      raw,
      normalized,
      defanged: defang(normalized, 'URL'),
      type: 'URL',
      isPrivate,
    };
  }

  // 2) Pure hex string => hash validation
  if (/^[0-9a-f]+$/i.test(refanged)) {
    const lower = refanged.toLowerCase();
    if (lower.length === 32) {
      return { raw, normalized: lower, defanged: lower, type: 'MD5', isPrivate: false };
    }
    if (lower.length === 40) {
      return { raw, normalized: lower, defanged: lower, type: 'SHA1', isPrivate: false };
    }
    if (lower.length === 64) {
      return { raw, normalized: lower, defanged: lower, type: 'SHA256', isPrivate: false };
    }
    throw new AppError(
      400,
      'INVALID_HASH',
      `Độ dài hash không hợp lệ (${lower.length} ký tự hex). Hỗ trợ MD5 (32), SHA1 (40), SHA256 (64).`
    );
  }

  // 3) Check literal localhost / obfuscated private IP hostnames
  const strippedTrailingDot = refanged.toLowerCase().replace(/\.+$/, '');
  const bracketless =
    strippedTrailingDot.startsWith('[') && strippedTrailingDot.endsWith(']')
      ? strippedTrailingDot.slice(1, -1)
      : strippedTrailingDot;

  if (
    bracketless === 'localhost' ||
    bracketless === 'localhost.localdomain' ||
    bracketless === 'ip6-localhost' ||
    bracketless === 'ip6-loopback' ||
    bracketless.endsWith('.localhost') ||
    bracketless.endsWith('.local') ||
    bracketless.endsWith('.internal') ||
    /^0x[0-9a-f]+$/i.test(bracketless) ||
    /^0\d+\.\d+\.\d+\.\d+$/.test(bracketless)
  ) {
    if (!allowPrivate) {
      throw new AppError(
        400,
        'PRIVATE_IP_BLOCKED',
        `Đã chặn tra cứu host nội bộ/reserved (${bracketless}) để chống SSRF.`
      );
    }
    return {
      raw,
      normalized: bracketless,
      defanged: defang(bracketless, 'DOMAIN'),
      type: 'DOMAIN',
      isPrivate: true,
    };
  }

  // 4) IPv4
  if (parseIpv4(bracketless) !== null) {
    const isPrivate = isPrivateIpv4(bracketless);
    if (isPrivate && !allowPrivate) {
      throw new AppError(
        400,
        'PRIVATE_IP_BLOCKED',
        `Đã chặn tra cứu IPv4 nội bộ/reserved (${bracketless}) để chống SSRF.`
      );
    }
    return {
      raw,
      normalized: bracketless,
      defanged: defang(bracketless, 'IPV4'),
      type: 'IPV4',
      isPrivate,
    };
  }

  // 5) IPv6
  if (bracketless.includes(':')) {
    const groups = parseIpv6(bracketless);
    if (!groups) {
      throw new AppError(400, 'INVALID_IOC', `Địa chỉ IPv6 hoặc IOC không hợp lệ: ${raw}`);
    }
    const isPrivate = isPrivateIpv6(bracketless);
    if (isPrivate && !allowPrivate) {
      throw new AppError(
        400,
        'PRIVATE_IP_BLOCKED',
        `Đã chặn tra cứu IPv6 nội bộ/reserved (${bracketless}) để chống SSRF.`
      );
    }
    // Canonical lowercase representation
    const normalized = bracketless.toLowerCase();
    return {
      raw,
      normalized,
      defanged: defang(normalized, 'IPV6'),
      type: 'IPV6',
      isPrivate,
    };
  }

  // 6) Domain
  if (DOMAIN_RE.test(bracketless)) {
    const isPrivate = isPrivateHost(bracketless);
    if (isPrivate && !allowPrivate) {
      throw new AppError(
        400,
        'PRIVATE_IP_BLOCKED',
        `Đã chặn tra cứu tên miền nội bộ/reserved (${bracketless}) để chống SSRF.`
      );
    }
    return {
      raw,
      normalized: bracketless,
      defanged: defang(bracketless, 'DOMAIN'),
      type: 'DOMAIN',
      isPrivate,
    };
  }

  throw new AppError(
    400,
    'INVALID_IOC',
    `Không thể nhận diện IOC "${raw}". Hỗ trợ IPv4, IPv6, Domain, URL (http/https), MD5, SHA1, SHA256.`
  );
}
