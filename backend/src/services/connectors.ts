import crypto from 'node:crypto';
import { AppConfig } from '../config/env';
import { IocType } from '../security/iocNormalizer';
import { SourceResult, Verdict } from './riskScoring';

export interface SourceConfigRow {
  id: string;
  display_name: string;
  enabled: number;
  mode: 'LIVE' | 'MOCK';
  timeout_ms: number;
  cache_ttl_sec: number;
  weight: number;
  env_key_name: string;
  updated_at: string;
}

interface CircuitState {
  failures: number;
  openedAt: number;
}

const circuitBreakers = new Map<string, CircuitState>();
const CB_THRESHOLD = 4;
const CB_RESET_MS = 30_000;

function isCircuitOpen(sourceId: string): boolean {
  const st = circuitBreakers.get(sourceId);
  if (!st || st.failures < CB_THRESHOLD) return false;
  if (Date.now() - st.openedAt > CB_RESET_MS) {
    circuitBreakers.delete(sourceId);
    return false;
  }
  return true;
}

function recordSuccess(sourceId: string): void {
  circuitBreakers.delete(sourceId);
}

function recordFailure(sourceId: string): void {
  const st = circuitBreakers.get(sourceId) ?? { failures: 0, openedAt: 0 };
  st.failures += 1;
  if (st.failures >= CB_THRESHOLD) {
    st.openedAt = Date.now();
  }
  circuitBreakers.set(sourceId, st);
}

function deterministicHash(input: string): number {
  const digest = crypto.createHash('sha256').update(input).digest();
  return digest.readUInt32BE(0);
}

function isSourceApplicable(sourceId: string, iocType: IocType): boolean {
  const isIp = iocType === 'IPV4' || iocType === 'IPV6';
  const isHash = iocType === 'MD5' || iocType === 'SHA1' || iocType === 'SHA256';
  if (sourceId === 'ABUSEIPDB') return isIp;
  if (sourceId === 'MALWAREBAZAAR') return isHash;
  if (sourceId === 'URLHAUS') return !isHash;
  return true;
}

const KNOWN_MALICIOUS = new Set([
  '185.220.101.42',
  '91.214.124.88',
  '2606:4700:dead::cafe',
  'evil-c2.example.test',
  'dropper-cdn.example.test',
  'https://phish-bank.example.test/login',
  'https://update-secure.example.test/payload.exe',
  '44d88612fea8a8f36de82e1278abb02f',
  '3395856ce81f2b7382dee72602f798b642f14140',
  '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
  'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
  'b7f1e89a2c4d6e0f1a2b3c4d5e6f7081',
]);

const KNOWN_SUSPICIOUS = new Set([
  '103.45.67.89',
  'login-verify-portal.example.test',
  'https://cdn-assets-mirror.example.test/js/loader.js',
]);

const KNOWN_BENIGN = new Set([
  '8.8.8.8',
  '1.1.1.1',
  '2001:4860:4860::8888',
  'example.com',
]);

function mockQuery(sourceId: string, value: string, iocType: IocType): SourceResult {
  const checkedAt = new Date().toISOString();
  const h = deterministicHash(`${sourceId}:${value}`);
  const latencyMs = 18 + (h % 65);
  const lower = value.toLowerCase();

  // Applicability matrix
  if (!isSourceApplicable(sourceId, iocType)) {
    return {
      source: sourceId,
      status: 'NOT_APPLICABLE',
      mode: 'MOCK',
      cached: false,
      verdict: null,
      confidence: 0,
      signal: `Không áp dụng cho loại ${iocType}`,
      rawSummary: { reason: 'IOC type not supported by provider' },
      checkedAt,
      latencyMs: 2,
    };
  }

  // Dedicated UNKNOWN IOC scenario (never misclassify as BENIGN!)
  if (lower.includes('no-data') || lower.startsWith('unknown-')) {
    return {
      source: sourceId,
      status: 'NO_DATA',
      mode: 'MOCK',
      cached: false,
      verdict: null,
      confidence: 0,
      signal: 'Không có bản ghi trong kho tri thức CTI',
      rawSummary: { found: false },
      checkedAt,
      latencyMs,
    };
  }

  // Dedicated partial-failure scenario (TC-IOC partial degradation)
  if (lower === '198.51.100.77') {
    if (sourceId === 'VIRUSTOTAL') {
      return {
        source: sourceId,
        status: 'TIMEOUT',
        mode: 'MOCK',
        cached: false,
        verdict: null,
        confidence: 0,
        signal: 'Hết thời gian chờ kết nối upstream (timeout)',
        rawSummary: { simulatedFault: 'TIMEOUT' },
        checkedAt,
        latencyMs: 6000,
      };
    }
    if (sourceId === 'ABUSEIPDB') {
      return {
        source: sourceId,
        status: 'RATE_LIMITED',
        mode: 'MOCK',
        cached: false,
        verdict: null,
        confidence: 0,
        signal: 'Vượt quota API (HTTP 429 Rate Limited)',
        rawSummary: { simulatedFault: 'RATE_LIMITED', retryAfterSec: 60 },
        checkedAt,
        latencyMs: 95,
      };
    }
    if (sourceId === 'THREATFOX') {
      return {
        source: sourceId,
        status: 'OK',
        mode: 'MOCK',
        cached: false,
        verdict: 'SUSPICIOUS',
        confidence: 62,
        signal: 'Ghi nhận quét cổng & beacon bất thường (2 báo cáo)',
        rawSummary: { reports: 2, confidenceLevel: 62 },
        checkedAt,
        latencyMs,
      };
    }
    return {
      source: sourceId,
      status: 'NO_DATA',
      mode: 'MOCK',
      cached: false,
      verdict: null,
      confidence: 0,
      signal: 'Chưa có mẫu xác thực',
      rawSummary: { found: false },
      checkedAt,
      latencyMs,
    };
  }

  // Known or keyword-classified verdict
  let profile: 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN' | 'NO_DATA';
  if (
    KNOWN_MALICIOUS.has(lower) ||
    /(evil|malware|phish|c2|ransom|emotet|cobalt|lockbit|dropper|botnet|trojan)/i.test(lower)
  ) {
    profile = 'MALICIOUS';
  } else if (
    KNOWN_SUSPICIOUS.has(lower) ||
    /(suspicious|verify|loader|mirror|temp|panel|proxy)/i.test(lower)
  ) {
    profile = 'SUSPICIOUS';
  } else if (KNOWN_BENIGN.has(lower) || /(google|cloudflare|microsoft|example\.com$)/i.test(lower)) {
    profile = 'BENIGN';
  } else if ((h % 10) < 4) {
    profile = 'NO_DATA';
  } else if ((h % 10) < 7) {
    profile = 'BENIGN';
  } else {
    profile = 'SUSPICIOUS';
  }

  if (profile === 'NO_DATA') {
    return {
      source: sourceId,
      status: 'NO_DATA',
      mode: 'MOCK',
      cached: false,
      verdict: null,
      confidence: 0,
      signal: 'Chưa có báo cáo từ cộng đồng/sandbox',
      rawSummary: { found: false },
      checkedAt,
      latencyMs,
    };
  }

  const conf =
    profile === 'MALICIOUS'
      ? 78 + (h % 20)
      : profile === 'SUSPICIOUS'
        ? 45 + (h % 26)
        : 85 + (h % 14);

  const signalBySource = (v: Verdict): string => {
    switch (sourceId) {
      case 'VIRUSTOTAL':
        if (v === 'MALICIOUS') return `${32 + (h % 28)}/72 engines phát hiện độc hại`;
        if (v === 'SUSPICIOUS') return `${4 + (h % 9)}/72 engines đánh dấu nghi ngờ`;
        return '0/72 engines phát hiện độc hại';
      case 'ABUSEIPDB':
        if (v === 'MALICIOUS') return `Abuse confidence ${conf}% (${45 + (h % 220)} báo cáo)`;
        if (v === 'SUSPICIOUS') return `Abuse confidence ${conf}% (${3 + (h % 18)} báo cáo)`;
        return 'Abuse confidence 0% (0 báo cáo gần đây)';
      case 'URLHAUS':
        if (v === 'MALICIOUS') return 'URL đang hoạt động phát tán malware (status: online)';
        if (v === 'SUSPICIOUS') return 'Từng ghi nhận chuyển hướng đáng ngờ';
        return 'Không nằm trong danh sách phát tán malware';
      case 'THREATFOX':
        if (v === 'MALICIOUS') return 'Khớp IOC chiến dịch botnet / C2 đã xác nhận';
        if (v === 'SUSPICIOUS') return 'Khớp chữ ký hạ tầng chia sẻ độ tin cậy trung bình';
        return 'Không có bản ghi đe dọa liên quan';
      case 'MALWAREBAZAAR':
        if (v === 'MALICIOUS') return 'Mẫu mã độc đã xác nhận (tag: Emotet/Stealer)';
        if (v === 'SUSPICIOUS') return 'File có hành vi packer bất thường';
        return 'Chữ ký tệp an toàn / chưa có cảnh báo';
      default:
        return `Verdict: ${v}`;
    }
  };

  return {
    source: sourceId,
    status: 'OK',
    mode: 'MOCK',
    cached: false,
    verdict: profile,
    confidence: conf,
    signal: signalBySource(profile),
    rawSummary: {
      verdict: profile,
      confidence: conf,
      source: sourceId,
      mockDataset: 'SentinelCTI-Lab-v1',
    },
    checkedAt,
    latencyMs,
  };
}

async function liveQuery(
  source: SourceConfigRow,
  value: string,
  iocType: IocType,
  apiKey: string
): Promise<SourceResult> {
  const checkedAt = new Date().toISOString();
  const start = Date.now();

  if (!isSourceApplicable(source.id, iocType)) {
    return {
      source: source.id,
      status: 'NOT_APPLICABLE',
      mode: 'LIVE',
      cached: false,
      verdict: null,
      confidence: 0,
      signal: `Không áp dụng cho loại ${iocType}`,
      rawSummary: {},
      checkedAt,
      latencyMs: 1,
    };
  }

  if (!apiKey) {
    return {
      source: source.id,
      status: 'ERROR',
      mode: 'LIVE',
      cached: false,
      verdict: null,
      confidence: 0,
      signal: `Chưa cấu hình biến môi trường ${source.env_key_name} trên server`,
      rawSummary: { missingEnvKey: source.env_key_name },
      checkedAt,
      latencyMs: 1,
    };
  }

  if (isCircuitOpen(source.id)) {
    return {
      source: source.id,
      status: 'ERROR',
      mode: 'LIVE',
      cached: false,
      verdict: null,
      confidence: 0,
      signal: 'Circuit breaker đang mở tạm thời do lỗi upstream liên tiếp',
      rawSummary: { circuitOpen: true },
      checkedAt,
      latencyMs: 1,
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(500, source.timeout_ms));

  try {
    let res: Response;
    if (source.id === 'VIRUSTOTAL') {
      const endpoint =
        iocType === 'IPV4' || iocType === 'IPV6'
          ? `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(value)}`
          : iocType === 'DOMAIN'
            ? `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(value)}`
            : iocType === 'URL'
              ? `https://www.virustotal.com/api/v3/urls/${Buffer.from(value).toString('base64url')}`
              : `https://www.virustotal.com/api/v3/files/${encodeURIComponent(value)}`;
      res = await fetch(endpoint, {
        headers: { 'x-apikey': apiKey },
        signal: controller.signal,
      });
    } else if (source.id === 'ABUSEIPDB') {
      res = await fetch(
        `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(value)}&maxAgeInDays=90`,
        {
          headers: { Key: apiKey, Accept: 'application/json' },
          signal: controller.signal,
        }
      );
    } else {
      const body =
        source.id === 'URLHAUS'
          ? new URLSearchParams(iocType === 'URL' ? { url: value } : { host: value })
          : source.id === 'THREATFOX'
            ? JSON.stringify({ query: 'search_ioc', search_term: value })
            : new URLSearchParams({ query: 'get_info', hash: value });
      const url =
        source.id === 'URLHAUS'
          ? iocType === 'URL'
            ? 'https://urlhaus-api.abuse.ch/v1/url/'
            : 'https://urlhaus-api.abuse.ch/v1/host/'
          : source.id === 'THREATFOX'
            ? 'https://threatfox-api.abuse.ch/api/v1/'
            : 'https://mb-api.abuse.ch/api/v1/';
      res = await fetch(url, {
        method: 'POST',
        headers: {
          'Auth-Key': apiKey,
          ...(source.id === 'THREATFOX' ? { 'Content-Type': 'application/json' } : {}),
        },
        body,
        signal: controller.signal,
      });
    }

    const latencyMs = Date.now() - start;
    if (res.status === 429) {
      return {
        source: source.id,
        status: 'RATE_LIMITED',
        mode: 'LIVE',
        cached: false,
        verdict: null,
        confidence: 0,
        signal: 'Upstream trả về HTTP 429 Rate Limited',
        rawSummary: { httpStatus: 429 },
        checkedAt,
        latencyMs,
      };
    }
    if (res.status === 404) {
      recordSuccess(source.id);
      return {
        source: source.id,
        status: 'NO_DATA',
        mode: 'LIVE',
        cached: false,
        verdict: null,
        confidence: 0,
        signal: 'Không tìm thấy IOC trên upstream',
        rawSummary: { httpStatus: 404 },
        checkedAt,
        latencyMs,
      };
    }
    if (!res.ok) {
      recordFailure(source.id);
      return {
        source: source.id,
        status: 'ERROR',
        mode: 'LIVE',
        cached: false,
        verdict: null,
        confidence: 0,
        signal: `Upstream lỗi HTTP ${res.status}`,
        rawSummary: { httpStatus: res.status },
        checkedAt,
        latencyMs,
      };
    }

    const data = (await res.json()) as Record<string, any>;
    recordSuccess(source.id);

    // Lightweight verdict extraction per provider
    if (source.id === 'VIRUSTOTAL') {
      const stats = data?.data?.attributes?.last_analysis_stats ?? {};
      const mal = Number(stats.malicious ?? 0);
      const sus = Number(stats.suspicious ?? 0);
      const total = mal + sus + Number(stats.harmless ?? 0) + Number(stats.undetected ?? 0);
      const verdict: Verdict = mal >= 3 ? 'MALICIOUS' : mal >= 1 || sus >= 2 ? 'SUSPICIOUS' : 'BENIGN';
      return {
        source: source.id,
        status: 'OK',
        mode: 'LIVE',
        cached: false,
        verdict,
        confidence: total > 0 ? Math.min(99, Math.max(50, Math.round(((mal + sus) / total) * 100 + 60))) : 50,
        signal: `${mal}/${total} engines phát hiện độc hại`,
        rawSummary: stats,
        checkedAt,
        latencyMs,
      };
    }

    if (source.id === 'ABUSEIPDB') {
      const score = Number(data?.data?.abuseConfidenceScore ?? 0);
      const reports = Number(data?.data?.totalReports ?? 0);
      const verdict: Verdict = score >= 65 ? 'MALICIOUS' : score >= 25 ? 'SUSPICIOUS' : 'BENIGN';
      return {
        source: source.id,
        status: 'OK',
        mode: 'LIVE',
        cached: false,
        verdict,
        confidence: Math.max(50, Math.min(99, score || 80)),
        signal: `Abuse confidence ${score}% (${reports} báo cáo)`,
        rawSummary: { abuseConfidenceScore: score, totalReports: reports },
        checkedAt,
        latencyMs,
      };
    }

    const queryStatus = String(data?.query_status ?? '');
    if (queryStatus === 'no_results' || queryStatus === 'hash_not_found') {
      return {
        source: source.id,
        status: 'NO_DATA',
        mode: 'LIVE',
        cached: false,
        verdict: null,
        confidence: 0,
        signal: 'Không có kết quả trên abuse.ch',
        rawSummary: { queryStatus },
        checkedAt,
        latencyMs,
      };
    }

    return {
      source: source.id,
      status: 'OK',
      mode: 'LIVE',
      cached: false,
      verdict: 'MALICIOUS',
      confidence: 82,
      signal: `Khớp bản ghi trên ${source.display_name}`,
      rawSummary: { queryStatus },
      checkedAt,
      latencyMs,
    };
  } catch (err) {
    const latencyMs = Date.now() - start;
    const isAbort = err instanceof Error && err.name === 'AbortError';
    recordFailure(source.id);
    return {
      source: source.id,
      status: isAbort ? 'TIMEOUT' : 'ERROR',
      mode: 'LIVE',
      cached: false,
      verdict: null,
      confidence: 0,
      signal: isAbort ? 'Hết thời gian chờ kết nối upstream' : 'Lỗi kết nối upstream',
      rawSummary: { error: isAbort ? 'TIMEOUT' : 'NETWORK_ERROR' },
      checkedAt,
      latencyMs,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function queryAllSources(
  sources: SourceConfigRow[],
  config: AppConfig,
  value: string,
  iocType: IocType
): Promise<SourceResult[]> {
  const enabledSources = sources.filter((s) => s.enabled === 1);
  const settled = await Promise.allSettled(
    enabledSources.map((src) => {
      const apiKey = config.providerKeys[src.env_key_name] ?? '';
      if (src.mode === 'LIVE') {
        return liveQuery(src, value, iocType, apiKey);
      }
      return Promise.resolve(mockQuery(src.id, value, iocType));
    })
  );

  return settled.map((item, idx) => {
    if (item.status === 'fulfilled') return item.value;
    const src = enabledSources[idx];
    return {
      source: src.id,
      status: 'ERROR',
      mode: src.mode,
      cached: false,
      verdict: null,
      confidence: 0,
      signal: 'Lỗi không mong đợi khi truy vấn connector',
      rawSummary: {},
      checkedAt: new Date().toISOString(),
      latencyMs: 0,
    };
  });
}
