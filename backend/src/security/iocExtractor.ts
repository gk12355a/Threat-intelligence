import { AppError } from '../utils/errors';
import { IocType, normalizeIoc } from './iocNormalizer';

export const MAX_EXTRACT_BYTES = 100 * 1024; // 100 KB anti-ReDoS

export interface ExtractedIoc {
  value: string;
  defanged: string;
  type: IocType;
  isPrivate: boolean;
  duplicateCount: number;
}

// Flat, linear regexes without nested quantifiers (safe against catastrophic backtracking)
// Allows defanged tokens ([.], [:], [at], (.)) inside URLs without splitting at ']'.
const URL_RE = /\b(?:hxxps?|https?):\/\/(?:[^\s<>"'`()\[\]]|\[\.\]|\[:\]|\[at\]|\(\.\))+/gi;
const HASH_RE = /\b[a-f0-9]{64}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{32}\b/gi;
const IPV4_RE = /\b\d{1,3}(?:\[\.\]|\(\.\)|\.)\d{1,3}(?:\[\.\]|\(\.\)|\.)\d{1,3}(?:\[\.\]|\(\.\)|\.)\d{1,3}\b/g;
const IPV6_RE = /(?:^|[\s([<"'])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}|(?:^|[\s([<"'])::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*|ffff:\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|1)/gi;
const DOMAIN_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\[\.\]|\(\.\)|\.))+[a-z]{2,24}\b/gi;

export function extractIocsFromText(text: string): { count: number; items: ExtractedIoc[] } {
  if (typeof text !== 'string') {
    throw new AppError(400, 'INVALID_INPUT', 'Trường text phải là chuỗi ký tự.');
  }
  const byteLen = Buffer.byteLength(text, 'utf8');
  if (byteLen > MAX_EXTRACT_BYTES) {
    throw new AppError(
      400,
      'PAYLOAD_TOO_LARGE',
      `Văn bản vượt quá giới hạn tối đa 100KB (${Math.ceil(byteLen / 1024)}KB) để bảo vệ hệ thống.`
    );
  }
  if (!text.trim()) {
    return { count: 0, items: [] };
  }

  const seen = new Map<string, ExtractedIoc>();

  const register = (rawCandidate: string) => {
    const cleaned = rawCandidate.replace(/[.,;:!?)'"]+$/g, '').trim();
    if (!cleaned) return;
    try {
      const norm = normalizeIoc(cleaned, { allowPrivate: true });
      const key = `${norm.type}:${norm.normalized}`;
      const existing = seen.get(key);
      if (existing) {
        existing.duplicateCount += 1;
      } else {
        seen.set(key, {
          value: norm.normalized,
          defanged: norm.defanged,
          type: norm.type,
          isPrivate: norm.isPrivate,
          duplicateCount: 0,
        });
      }
    } catch {
      // Ignore non-IOC matches
    }
  };

  // Pre-normalize defanged dots inside bracketed URLs before masking
  const maskedChars = text.split('');
  const maskMatch = (start: number, length: number) => {
    for (let i = start; i < start + length && i < maskedChars.length; i++) {
      maskedChars[i] = ' ';
    }
  };

  // 1) URLs first so hostnames inside URLs are not double-counted as domains/IPs
  for (const m of text.matchAll(URL_RE)) {
    const rawUrl = m[0];
    register(rawUrl);
    if (m.index !== undefined) maskMatch(m.index, rawUrl.length);
  }

  const afterUrls = maskedChars.join('');

  // 2) Hashes (longest first inside regex)
  for (const m of afterUrls.matchAll(HASH_RE)) {
    register(m[0]);
    if (m.index !== undefined) maskMatch(m.index, m[0].length);
  }

  const afterHashes = maskedChars.join('');

  // 3) IPv6
  for (const m of afterHashes.matchAll(IPV6_RE)) {
    const candidate = m[0].replace(/^[\s([<"']/, '').trim();
    if (candidate && candidate.includes(':')) {
      register(candidate);
      if (m.index !== undefined) maskMatch(m.index, m[0].length);
    }
  }

  const afterIpv6 = maskedChars.join('');

  // 4) IPv4 (including defanged [.] notation)
  for (const m of afterIpv6.matchAll(IPV4_RE)) {
    register(m[0]);
    if (m.index !== undefined) maskMatch(m.index, m[0].length);
  }

  const afterIpv4 = maskedChars.join('');

  // 5) Domains (including defanged [.] notation)
  for (const m of afterIpv4.matchAll(DOMAIN_RE)) {
    register(m[0]);
  }

  const items = Array.from(seen.values());
  return { count: items.length, items };
}
