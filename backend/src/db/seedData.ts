import { IocType } from '../security/iocNormalizer';
import { SourceResult } from '../services/riskScoring';

export function daysAgo(days: number, hoursOffset = 0): string {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() - days);
  d.setUTCHours(d.getUTCHours() - hoursOffset);
  return d.toISOString();
}

export const SEED_SOURCES = [
  { id: 'VIRUSTOTAL', name: 'VirusTotal v3', weight: 0.35, envKey: 'VIRUSTOTAL_API_KEY', ttl: 3600 },
  { id: 'ABUSEIPDB', name: 'AbuseIPDB v2', weight: 0.20, envKey: 'ABUSEIPDB_API_KEY', ttl: 3600 },
  { id: 'URLHAUS', name: 'URLhaus (abuse.ch)', weight: 0.15, envKey: 'URLHAUS_AUTH_KEY', ttl: 1800 },
  { id: 'THREATFOX', name: 'ThreatFox (abuse.ch)', weight: 0.15, envKey: 'THREATFOX_AUTH_KEY', ttl: 1800 },
  { id: 'MALWAREBAZAAR', name: 'MalwareBazaar (abuse.ch)', weight: 0.15, envKey: 'MALWAREBAZAAR_AUTH_KEY', ttl: 7200 },
] as const;

export const SEED_FEEDS = [
  { id: 'mock-urlhaus-feed', name: 'URLhaus Recent Malware URLs', type: 'URLHAUS', cron: '0 */2 * * *', lastNew: 3 },
  { id: 'mock-threatfox-feed', name: 'ThreatFox Active C2 IOCs', type: 'THREATFOX', cron: '*/30 * * * *', lastNew: 4 },
  { id: 'mock-malwarebazaar-feed', name: 'MalwareBazaar Daily Samples', type: 'MALWAREBAZAAR', cron: '0 3 * * *', lastNew: 2 },
  { id: 'mock-lab-feed', name: 'SentinelCTI Lab Synthetic Feed', type: 'CUSTOM_LAB', cron: '0 */6 * * *', lastNew: 3 },
] as const;

export const SEED_MITRES: [string, string, string, string][] = [
  ['T1566', 'Phishing', 'Initial Access', 'Adversaries send phishing messages to gain access to victim systems.'],
  ['T1566.001', 'Spearphishing Attachment', 'Initial Access', 'Malicious file attachments sent directly to targeted users.'],
  ['T1566.002', 'Spearphishing Link', 'Initial Access', 'Crafted URLs leading to credential harvesting or malware downloads.'],
  ['T1059', 'Command and Scripting Interpreter', 'Execution', 'Abuse of command-line or scripting engines to execute payloads.'],
  ['T1059.001', 'PowerShell', 'Execution', 'Use of PowerShell commands and encoded scripts for execution.'],
  ['T1071', 'Application Layer Protocol', 'Command and Control', 'C2 communications blended inside standard application protocols.'],
  ['T1071.001', 'Web Protocols', 'Command and Control', 'HTTP/HTTPS beaconing to external command and control servers.'],
  ['T1486', 'Data Encrypted for Impact', 'Impact', 'Ransomware encryption of victim files to disrupt operations.'],
  ['T1190', 'Exploit Public-Facing Application', 'Initial Access', 'Exploiting internet-facing vulnerabilities for initial foothold.'],
  ['T1027', 'Obfuscated Files or Information', 'Defense Evasion', 'Packing, encoding, or encrypting payloads to evade detection.'],
  ['T1547', 'Boot or Logon Autostart Execution', 'Persistence', 'Configuring mechanisms that automatically run on boot or logon.'],
  ['T1547.001', 'Registry Run Keys / Startup Folder', 'Persistence', 'Adding Run keys or Startup shortcuts for persistence.'],
  ['T1003', 'OS Credential Dumping', 'Credential Access', 'Extracting password hashes or tokens from OS memory/stores.'],
  ['T1041', 'Exfiltration Over C2 Channel', 'Exfiltration', 'Stealing data over the existing command and control channel.'],
  ['T1055', 'Process Injection', 'Defense Evasion', 'Injecting malicious code into legitimate running processes.'],
  ['T1082', 'System Information Discovery', 'Discovery', 'Gathering host OS, hardware, and domain metadata.'],
  ['T1105', 'Ingress Tool Transfer', 'Command and Control', 'Downloading secondary payloads or tooling from external hosts.'],
  ['T1204', 'User Execution', 'Execution', 'Relying on user interaction to open a malicious file or link.'],
  ['T1562', 'Impair Defenses', 'Defense Evasion', 'Disabling AV/EDR, logging, or firewall controls.'],
  ['T1078', 'Valid Accounts', 'Initial Access', 'Abusing stolen legitimate credentials for stealthy access.'],
];

export const SEED_ENTITIES: [string, string, string, string][] = [
  ['MALWARE', 'Emotet', 'Modular banking trojan and malware loader distributed via malspam.', 'Heodo,Geodo'],
  ['MALWARE', 'Cobalt Strike', 'Commercial adversary simulation tool frequently abused for C2 beacons.', 'Beacon'],
  ['MALWARE', 'LockBit 3.0', 'High-velocity Ransomware-as-a-Service (RaaS) encrypting enterprise assets.', 'LockBit Black'],
  ['MALWARE', 'QakBot', 'Banking trojan and initial-access broker loader.', 'Qbot,Pinkslipbot'],
  ['MALWARE', 'AsyncRAT', 'Open-source remote access trojan commonly delivered via phishing.', ''],
  ['CAMPAIGN', 'Operation Nightfall', 'Targeted credential theft and C2 intrusion targeting APAC banks.', 'Nightfall-2026'],
  ['CAMPAIGN', 'VN-FinPhish 2026', 'Localized Vietnamese financial phishing kit infrastructure.', 'VNP-26'],
  ['CAMPAIGN', 'ShadowLoader Q4', 'Multi-stage maldoc campaign dropping Cobalt Strike beacons.', ''],
  ['ACTOR', 'APT28', 'State-sponsored cyber espionage group attributed to spearphishing operations.', 'Fancy Bear,Sofacy'],
  ['ACTOR', 'FIN7', 'Financially motivated threat group targeting retail and finance.', 'Carbanak'],
  ['ACTOR', 'Lazarus Group', 'Threat actor conducting cyber-enabled financial theft and ransomware.', 'Hidden Cobra'],
];

export const SEED_TAGS = [
  'phishing',
  'c2',
  'botnet',
  'ransomware',
  'loader',
  'emotet',
  'apac-finance',
  'eicar-test',
  'benign-dns',
  'partial-timeout',
] as const;

export type SeedIocProfile = 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN' | 'UNKNOWN' | 'PARTIAL_FAILURE';

export interface SeedIoc {
  value: string;
  type: IocType;
  profile: SeedIocProfile;
  firstDaysAgo: number;
  lastDaysAgo: number;
  tags: string[];
  mitre: string[];
  relations: { entity: string; relType: string; conf: string; source: string }[];
  historyScores?: number[];
}

export const SEED_IOCS: SeedIoc[] = [
  {
    value: '185.220.101.42',
    type: 'IPV4',
    profile: 'MALICIOUS',
    firstDaysAgo: 25,
    lastDaysAgo: 0,
    tags: ['c2', 'botnet', 'apac-finance'],
    mitre: ['T1071.001', 'T1041', 'T1105'],
    relations: [
      { entity: 'Cobalt Strike', relType: 'hosts_c2', conf: 'HIGH', source: 'ThreatFox' },
      { entity: 'Operation Nightfall', relType: 'used_in', conf: 'HIGH', source: 'Analyst' },
      { entity: 'APT28', relType: 'attributed_to', conf: 'MEDIUM', source: 'OSINT' },
    ],
    historyScores: [68, 74, 81, 86, 94],
  },
  {
    value: 'evil-c2.example.test',
    type: 'DOMAIN',
    profile: 'MALICIOUS',
    firstDaysAgo: 20,
    lastDaysAgo: 0,
    tags: ['c2', 'emotet', 'loader'],
    mitre: ['T1071.001', 'T1566.002', 'T1059.001'],
    relations: [
      { entity: 'Emotet', relType: 'communicates_with', conf: 'HIGH', source: 'ThreatFox' },
      { entity: 'Operation Nightfall', relType: 'used_in', conf: 'HIGH', source: 'ThreatFox' },
      { entity: 'APT28', relType: 'attributed_to', conf: 'MEDIUM', source: 'Analyst' },
    ],
    historyScores: [72, 79, 85, 92, 95],
  },
  {
    value: 'https://phish-bank.example.test/login',
    type: 'URL',
    profile: 'MALICIOUS',
    firstDaysAgo: 14,
    lastDaysAgo: 1,
    tags: ['phishing', 'apac-finance'],
    mitre: ['T1566', 'T1566.002', 'T1078'],
    relations: [
      { entity: 'VN-FinPhish 2026', relType: 'used_in', conf: 'HIGH', source: 'URLhaus' },
      { entity: 'FIN7', relType: 'attributed_to', conf: 'MEDIUM', source: 'Analyst' },
    ],
    historyScores: [78, 84, 90, 95],
  },
  {
    value: '91.214.124.88',
    type: 'IPV4',
    profile: 'MALICIOUS',
    firstDaysAgo: 18,
    lastDaysAgo: 2,
    tags: ['c2', 'ransomware'],
    mitre: ['T1486', 'T1041'],
    relations: [
      { entity: 'LockBit 3.0', relType: 'hosts_c2', conf: 'HIGH', source: 'ThreatFox' },
      { entity: 'Lazarus Group', relType: 'attributed_to', conf: 'LOW', source: 'OSINT' },
    ],
    historyScores: [64, 77, 88, 94],
  },
  {
    value: 'dropper-cdn.example.test',
    type: 'DOMAIN',
    profile: 'MALICIOUS',
    firstDaysAgo: 12,
    lastDaysAgo: 1,
    tags: ['loader', 'emotet'],
    mitre: ['T1105', 'T1204'],
    relations: [
      { entity: 'Emotet', relType: 'delivers', conf: 'HIGH', source: 'URLhaus' },
      { entity: 'ShadowLoader Q4', relType: 'used_in', conf: 'HIGH', source: 'Analyst' },
    ],
    historyScores: [70, 82, 91, 95],
  },
  {
    value: 'https://update-secure.example.test/payload.exe',
    type: 'URL',
    profile: 'MALICIOUS',
    firstDaysAgo: 10,
    lastDaysAgo: 0,
    tags: ['loader', 'phishing'],
    mitre: ['T1566.002', 'T1105', 'T1027'],
    relations: [
      { entity: 'QakBot', relType: 'delivers', conf: 'HIGH', source: 'URLhaus' },
      { entity: 'ShadowLoader Q4', relType: 'used_in', conf: 'MEDIUM', source: 'Analyst' },
    ],
  },
  {
    value: '2606:4700:dead::cafe',
    type: 'IPV6',
    profile: 'MALICIOUS',
    firstDaysAgo: 9,
    lastDaysAgo: 1,
    tags: ['c2', 'botnet'],
    mitre: ['T1071.001'],
    relations: [{ entity: 'Cobalt Strike', relType: 'hosts_c2', conf: 'MEDIUM', source: 'ThreatFox' }],
  },
  {
    value: '44d88612fea8a8f36de82e1278abb02f',
    type: 'MD5',
    profile: 'MALICIOUS',
    firstDaysAgo: 28,
    lastDaysAgo: 3,
    tags: ['eicar-test'],
    mitre: ['T1204'],
    relations: [],
  },
  {
    value: '3395856ce81f2b7382dee72602f798b642f14140',
    type: 'SHA1',
    profile: 'MALICIOUS',
    firstDaysAgo: 28,
    lastDaysAgo: 4,
    tags: ['eicar-test'],
    mitre: ['T1204'],
    relations: [],
  },
  {
    value: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
    type: 'SHA256',
    profile: 'MALICIOUS',
    firstDaysAgo: 28,
    lastDaysAgo: 2,
    tags: ['eicar-test'],
    mitre: ['T1204'],
    relations: [],
  },
  {
    value: 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
    type: 'SHA256',
    profile: 'MALICIOUS',
    firstDaysAgo: 15,
    lastDaysAgo: 0,
    tags: ['emotet', 'loader'],
    mitre: ['T1566.001', 'T1055', 'T1547.001'],
    relations: [
      { entity: 'Emotet', relType: 'drops', conf: 'HIGH', source: 'MalwareBazaar' },
      { entity: 'Operation Nightfall', relType: 'used_in', conf: 'HIGH', source: 'Analyst' },
    ],
    historyScores: [76, 83, 91, 95],
  },
  {
    value: 'b7f1e89a2c4d6e0f1a2b3c4d5e6f7081',
    type: 'MD5',
    profile: 'MALICIOUS',
    firstDaysAgo: 11,
    lastDaysAgo: 1,
    tags: ['ransomware'],
    mitre: ['T1486', 'T1562', 'T1003'],
    relations: [{ entity: 'LockBit 3.0', relType: 'drops', conf: 'HIGH', source: 'MalwareBazaar' }],
  },
  {
    value: '103.45.67.89',
    type: 'IPV4',
    profile: 'SUSPICIOUS',
    firstDaysAgo: 8,
    lastDaysAgo: 2,
    tags: ['c2'],
    mitre: ['T1082'],
    relations: [{ entity: 'AsyncRAT', relType: 'associated_with', conf: 'LOW', source: 'OSINT' }],
    historyScores: [30, 42, 48, 53],
  },
  {
    value: 'login-verify-portal.example.test',
    type: 'DOMAIN',
    profile: 'SUSPICIOUS',
    firstDaysAgo: 6,
    lastDaysAgo: 1,
    tags: ['phishing'],
    mitre: ['T1566.002'],
    relations: [{ entity: 'VN-FinPhish 2026', relType: 'associated_with', conf: 'MEDIUM', source: 'Analyst' }],
  },
  {
    value: 'https://cdn-assets-mirror.example.test/js/loader.js',
    type: 'URL',
    profile: 'SUSPICIOUS',
    firstDaysAgo: 5,
    lastDaysAgo: 1,
    tags: ['loader'],
    mitre: ['T1059'],
    relations: [],
  },
  {
    value: '8.8.8.8',
    type: 'IPV4',
    profile: 'BENIGN',
    firstDaysAgo: 30,
    lastDaysAgo: 1,
    tags: ['benign-dns'],
    mitre: [],
    relations: [],
    historyScores: [2, 1, 1, 1],
  },
  {
    value: '1.1.1.1',
    type: 'IPV4',
    profile: 'BENIGN',
    firstDaysAgo: 30,
    lastDaysAgo: 2,
    tags: ['benign-dns'],
    mitre: [],
    relations: [],
  },
  {
    value: '2001:4860:4860::8888',
    type: 'IPV6',
    profile: 'BENIGN',
    firstDaysAgo: 22,
    lastDaysAgo: 3,
    tags: ['benign-dns'],
    mitre: [],
    relations: [],
  },
  {
    value: 'example.com',
    type: 'DOMAIN',
    profile: 'BENIGN',
    firstDaysAgo: 27,
    lastDaysAgo: 5,
    tags: ['benign-dns'],
    mitre: [],
    relations: [],
  },
  {
    value: 'no-data-example-999.test',
    type: 'DOMAIN',
    profile: 'UNKNOWN',
    firstDaysAgo: 4,
    lastDaysAgo: 4,
    tags: [],
    mitre: [],
    relations: [],
  },
  {
    value: '198.51.100.77',
    type: 'IPV4',
    profile: 'PARTIAL_FAILURE',
    firstDaysAgo: 3,
    lastDaysAgo: 0,
    tags: ['partial-timeout'],
    mitre: ['T1071'],
    relations: [],
  },
];

export function buildSeedSources(
  iocType: IocType,
  profile: SeedIocProfile,
  checkedAt: string
): SourceResult[] {
  const isIp = iocType === 'IPV4' || iocType === 'IPV6';
  const isHash = iocType === 'MD5' || iocType === 'SHA1' || iocType === 'SHA256';
  return SEED_SOURCES.map((s) => {
    if (
      (s.id === 'ABUSEIPDB' && !isIp) ||
      (s.id === 'MALWAREBAZAAR' && !isHash) ||
      (s.id === 'URLHAUS' && isHash)
    ) {
      return {
        source: s.id,
        status: 'NOT_APPLICABLE',
        mode: 'MOCK',
        cached: false,
        verdict: null,
        confidence: 0,
        signal: `Không áp dụng cho loại ${iocType}`,
        rawSummary: {},
        checkedAt,
        latencyMs: 2,
      };
    }
    if (profile === 'UNKNOWN') {
      return {
        source: s.id,
        status: 'NO_DATA',
        mode: 'MOCK',
        cached: false,
        verdict: null,
        confidence: 0,
        signal: 'Không có bản ghi trong kho tri thức CTI',
        rawSummary: { found: false },
        checkedAt,
        latencyMs: 32,
      };
    }
    if (profile === 'PARTIAL_FAILURE') {
      if (s.id === 'VIRUSTOTAL') {
        return {
          source: s.id,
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
      if (s.id === 'ABUSEIPDB') {
        return {
          source: s.id,
          status: 'RATE_LIMITED',
          mode: 'MOCK',
          cached: false,
          verdict: null,
          confidence: 0,
          signal: 'Vượt quota API (HTTP 429 Rate Limited)',
          rawSummary: { simulatedFault: 'RATE_LIMITED' },
          checkedAt,
          latencyMs: 88,
        };
      }
      if (s.id === 'THREATFOX') {
        return {
          source: s.id,
          status: 'OK',
          mode: 'MOCK',
          cached: false,
          verdict: 'SUSPICIOUS',
          confidence: 62,
          signal: 'Ghi nhận quét cổng & beacon bất thường (2 báo cáo)',
          rawSummary: { reports: 2 },
          checkedAt,
          latencyMs: 41,
        };
      }
      return {
        source: s.id,
        status: 'NO_DATA',
        mode: 'MOCK',
        cached: false,
        verdict: null,
        confidence: 0,
        signal: 'Chưa có mẫu xác thực',
        rawSummary: { found: false },
        checkedAt,
        latencyMs: 28,
      };
    }
    if (profile === 'MALICIOUS') {
      const conf = s.id === 'VIRUSTOTAL' ? 92 : s.id === 'ABUSEIPDB' ? 88 : 84;
      const sig =
        s.id === 'VIRUSTOTAL'
          ? '46/72 engines phát hiện độc hại'
          : s.id === 'ABUSEIPDB'
            ? 'Abuse confidence 88% (164 báo cáo)'
            : s.id === 'URLHAUS'
              ? 'URL/Host phát tán payload độc hại (online)'
              : s.id === 'THREATFOX'
                ? 'Khớp IOC C2/Botnet đã xác nhận'
                : 'Mẫu mã độc xác nhận (Emotet/Ransomware)';
      return {
        source: s.id,
        status: 'OK',
        mode: 'MOCK',
        cached: false,
        verdict: 'MALICIOUS',
        confidence: conf,
        signal: sig,
        rawSummary: { confidence: conf },
        checkedAt,
        latencyMs: 36,
      };
    }
    if (profile === 'SUSPICIOUS') {
      const conf = 54;
      return {
        source: s.id,
        status: 'OK',
        mode: 'MOCK',
        cached: false,
        verdict: 'SUSPICIOUS',
        confidence: conf,
        signal: s.id === 'VIRUSTOTAL' ? '7/72 engines cảnh báo nghi ngờ' : 'Ghi nhận hoạt động bất thường',
        rawSummary: { confidence: conf },
        checkedAt,
        latencyMs: 44,
      };
    }
    return {
      source: s.id,
      status: 'OK',
      mode: 'MOCK',
      cached: false,
      verdict: 'BENIGN',
      confidence: 95,
      signal: s.id === 'VIRUSTOTAL' ? '0/72 engines phát hiện độc hại' : 'Không ghi nhận hành vi độc hại',
      rawSummary: { confidence: 95 },
      checkedAt,
      latencyMs: 25,
    };
  });
}
