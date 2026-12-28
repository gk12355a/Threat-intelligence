import { AppError } from '../utils/errors';

/**
 * Parses a strict dotted-quad IPv4 string into its 4 octets, or null if invalid.
 */
export function parseIpv4(input: string): number[] | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(input);
  if (!match) return null;
  const octets: number[] = [];
  for (let i = 1; i <= 4; i++) {
    const raw = match[i];
    // Disallow leading zeros like 010 (octal ambiguity)
    if (raw.length > 1 && raw.startsWith('0')) return null;
    const n = Number(raw);
    if (n < 0 || n > 255) return null;
    octets.push(n);
  }
  return octets;
}

export function isPrivateIpv4Octets(o: number[]): boolean {
  const [a, b] = o;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (Loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (Link-local / Cloud Metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
  if (a === 192 && b === 0 && o[2] === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (Benchmarking)
  if (a >= 224) return true; // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved/broadcast
  // NOTE: RFC 5737 documentation ranges (192.0.2/24, 198.51.100/24, 203.0.113/24) are intentionally
  // permitted for lab CTI test IOCs (e.g. 198.51.100.77 partial-failure scenario).
  return false;
}

export function isPrivateIpv4(ip: string): boolean {
  const octets = parseIpv4(ip);
  if (!octets) return false;
  return isPrivateIpv4Octets(octets);
}

/**
 * Expands a valid IPv6 address (including IPv4-mapped forms like ::ffff:127.0.0.1)
 * into 8 unsigned 16-bit integer groups. Returns null if invalid.
 */
export function parseIpv6(rawInput: string): number[] | null {
  let input = rawInput.trim().toLowerCase();
  if (input.startsWith('[') && input.endsWith(']')) {
    input = input.slice(1, -1);
  }
  // Strip IPv6 zone ID if present (e.g. fe80::1%eth0)
  const zoneIdx = input.indexOf('%');
  if (zoneIdx !== -1) {
    input = input.slice(0, zoneIdx);
  }
  if (!input.includes(':')) return null;

  // Reject more than one '::'
  const doubleColonParts = input.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseGroups = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (!tok) return null;
      if (tok.includes('.')) {
        // Embedded IPv4 allowed only as final token
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4(tok);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1]);
        out.push((v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  let groups: number[] | null;
  if (doubleColonParts.length === 2) {
    const left = parseGroups(doubleColonParts[0]);
    const right = parseGroups(doubleColonParts[1]);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    groups = parseGroups(input);
    if (!groups || groups.length !== 8) return null;
  }

  return groups;
}

export function isPrivateIpv6Groups(g: number[]): boolean {
  const isAllZeroPrefix5 = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
  // Unspecified ::
  if (isAllZeroPrefix5 && g[5] === 0 && g[6] === 0 && g[7] === 0) return true;
  // Loopback ::1
  if (isAllZeroPrefix5 && g[5] === 0 && g[6] === 0 && g[7] === 1) return true;
  // IPv4-mapped ::ffff:0:0/96
  if (isAllZeroPrefix5 && g[5] === 0xffff) {
    const v4 = [(g[6] >> 8) & 0xff, g[6] & 0xff, (g[7] >> 8) & 0xff, g[7] & 0xff];
    return isPrivateIpv4Octets(v4);
  }
  // IPv4-compatible ::/96 (deprecated)
  if (isAllZeroPrefix5 && g[5] === 0) {
    const v4 = [(g[6] >> 8) & 0xff, g[6] & 0xff, (g[7] >> 8) & 0xff, g[7] & 0xff];
    return isPrivateIpv4Octets(v4);
  }
  // NAT64 well-known prefix 64:ff9b::/96
  if (
    g[0] === 0x0064 &&
    g[1] === 0xff9b &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0
  ) {
    const v4 = [(g[6] >> 8) & 0xff, g[6] & 0xff, (g[7] >> 8) & 0xff, g[7] & 0xff];
    return isPrivateIpv4Octets(v4);
  }
  // ULA fc00::/7
  if ((g[0] & 0xfe00) === 0xfc00) return true;
  // Link-local fe80::/10
  if ((g[0] & 0xffc0) === 0xfe80) return true;
  // Multicast ff00::/8
  if ((g[0] & 0xff00) === 0xff00) return true;

  return false;
}

export function isPrivateIpv6(ip: string): boolean {
  const groups = parseIpv6(ip);
  if (!groups) return false;
  return isPrivateIpv6Groups(groups);
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
]);

export function isPrivateHost(rawHost: string): boolean {
  let host = rawHost.trim().toLowerCase().replace(/\.+$/, '');
  if (!host) return true;
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }

  if (BLOCKED_HOSTNAMES.has(host)) return true;
  if (host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    return true;
  }

  // Block bare decimal/hex/octal obfuscated IPv4 encodings (e.g. 2130706433, 0x7f000001)
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
    return true;
  }
  // Block octal dotted IPv4 like 0177.0.0.1
  if (/^0\d+\.\d+\.\d+\.\d+$/.test(host)) {
    return true;
  }

  const v4 = parseIpv4(host);
  if (v4) return isPrivateIpv4Octets(v4);

  const v6 = parseIpv6(host);
  if (v6) return isPrivateIpv6Groups(v6);

  return false;
}

export function assertSafeWebhookUrl(rawUrl: string): URL {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) {
    throw new AppError(400, 'INVALID_WEBHOOK_URL', 'Webhook URL không được để trống.');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AppError(400, 'INVALID_WEBHOOK_URL', 'Webhook URL không hợp lệ.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new AppError(
      400,
      'INVALID_WEBHOOK_URL',
      'Webhook URL chỉ được phép sử dụng giao thức http:// hoặc https://.'
    );
  }
  if (isPrivateHost(parsed.hostname)) {
    throw new AppError(
      400,
      'PRIVATE_IP_BLOCKED',
      `Đã chặn Webhook URL trỏ tới địa chỉ nội bộ/metadata (${parsed.hostname}) để chống SSRF.`
    );
  }
  return parsed;
}
