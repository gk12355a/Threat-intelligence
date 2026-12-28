import bcrypt from 'bcryptjs';
import { DbClient } from './types';
import { defang, IocType } from '../security/iocNormalizer';
import { computeNextRunAt } from '../security/cronValidator';
import { SourceResult, computeRiskScore } from '../services/riskScoring';

function daysAgo(days: number, hoursOffset = 0): string {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() - days);
  d.setUTCHours(d.getUTCHours() - hoursOffset);
  return d.toISOString();
}

export function seedDatabase(db: DbClient): void {
  const existingUsers = db.get<{ cnt: number }>('SELECT COUNT(*) as cnt FROM users');
  if (existingUsers && existingUsers.cnt > 0) {
    return; // Idempotent: already seeded
  }

  const now = new Date().toISOString();

  db.transaction(() => {
    // 1. Seed Users (exact Excel test case credentials)
    const users = [
      {
        username: 'admin',
        email: 'admin@cti.local',
        passwordHash: bcrypt.hashSync('Admin@123!', 10),
        displayName: 'Nguyễn Minh Quân (SOC Admin)',
        bio: 'Platform administrator & CTI architecture lead.',
        role: 'ADMIN',
      },
      {
        username: 'analyst',
        email: 'analyst@cti.local',
        passwordHash: bcrypt.hashSync('Analyst@123!', 10),
        displayName: 'Trần Thu Hà (Tier-2 Analyst)',
        bio: 'Threat hunting, phishing investigations, and IOC correlation.',
        role: 'ANALYST',
      },
      {
        username: 'analyst2',
        email: 'analyst2@cti.local',
        passwordHash: bcrypt.hashSync('Analyst2@123!', 10),
        displayName: 'Lê Hoàng Nam (Tier-2 Analyst)',
        bio: 'Malware reverse engineering & YARA/Sigma detection engineering.',
        role: 'ANALYST',
      },
      {
        username: 'learner',
        email: 'learner@cti.local',
        passwordHash: bcrypt.hashSync('Learner@123!', 10),
        displayName: 'Phạm Gia Huy (Learner)',
        bio: 'SOC trainee exploring threat intelligence workflows.',
        role: 'USER',
      },
    ];

    const userIds: Record<string, number> = {};
    for (const u of users) {
      const res = db.run(
        `INSERT INTO users (username, email, password_hash, display_name, bio, role, is_active, is_deleted, token_version, created_at, updated_at, last_login_at)
         VALUES (?, ?, ?, ?, ?, ?, 1, 0, 1, ?, ?, ?)`,
        [u.username, u.email, u.passwordHash, u.displayName, u.bio, u.role, daysAgo(45), now, daysAgo(1)]
      );
      userIds[u.username] = res.lastInsertRowid;
    }

    // 2. Seed Source Configs (weights sum to 1.00; NEVER store raw API keys!)
    const sources = [
      { id: 'VIRUSTOTAL', name: 'VirusTotal v3', weight: 0.35, envKey: 'VIRUSTOTAL_API_KEY', ttl: 3600 },
      { id: 'ABUSEIPDB', name: 'AbuseIPDB v2', weight: 0.20, envKey: 'ABUSEIPDB_API_KEY', ttl: 3600 },
      { id: 'URLHAUS', name: 'URLhaus (abuse.ch)', weight: 0.15, envKey: 'URLHAUS_AUTH_KEY', ttl: 1800 },
      { id: 'THREATFOX', name: 'ThreatFox (abuse.ch)', weight: 0.15, envKey: 'THREATFOX_AUTH_KEY', ttl: 1800 },
      { id: 'MALWAREBAZAAR', name: 'MalwareBazaar (abuse.ch)', weight: 0.15, envKey: 'MALWAREBAZAAR_AUTH_KEY', ttl: 7200 },
    ];
    const weights: Record<string, number> = {};
    for (const s of sources) {
      weights[s.id] = s.weight;
      db.run(
        `INSERT INTO source_configs (id, display_name, enabled, mode, timeout_ms, cache_ttl_sec, weight, env_key_name, updated_at)
         VALUES (?, ?, 1, 'MOCK', 6000, ?, ?, ?, ?)`,
        [s.id, s.name, s.ttl, s.weight, s.envKey, now]
      );
    }

    // 3. Seed Feed Configs & Runs
    const feeds = [
      { id: 'mock-urlhaus-feed', name: 'URLhaus Recent Malware URLs', type: 'URLHAUS', cron: '0 */2 * * *', lastNew: 3 },
      { id: 'mock-threatfox-feed', name: 'ThreatFox Active C2 IOCs', type: 'THREATFOX', cron: '*/30 * * * *', lastNew: 4 },
      { id: 'mock-malwarebazaar-feed', name: 'MalwareBazaar Daily Samples', type: 'MALWAREBAZAAR', cron: '0 3 * * *', lastNew: 2 },
      { id: 'mock-lab-feed', name: 'SentinelCTI Lab Synthetic Feed', type: 'CUSTOM_LAB', cron: '0 */6 * * *', lastNew: 3 },
    ];
    for (const f of feeds) {
      db.run(
        `INSERT INTO feed_configs (id, name, source_type, enabled, cron_expression, last_run_at, last_status, last_new_count, next_run_at, updated_at)
         VALUES (?, ?, ?, 1, ?, ?, 'SUCCESS', ?, ?, ?)`,
        [f.id, f.name, f.type, f.cron, daysAgo(0, 3), f.lastNew, computeNextRunAt(f.cron), now]
      );
      db.run(
        `INSERT INTO feed_runs (feed_id, status, new_count, duplicate_count, error_count, duration_ms, started_at, finished_at)
         VALUES (?, 'SUCCESS', ?, 2, 0, 420, ?, ?)`,
        [f.id, f.lastNew, daysAgo(0, 3), daysAgo(0, 3)]
      );
    }

    // 4. Seed 20 MITRE ATT&CK Techniques
    const mitres: [string, string, string, string][] = [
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
    for (const [id, name, tactic, desc] of mitres) {
      db.run(
        'INSERT INTO mitre_techniques (id, name, tactic, description) VALUES (?, ?, ?, ?)',
        [id, name, tactic, desc]
      );
    }

    // 5. Seed Entities (Malware, Campaign, Actor)
    const entityDefs: [string, string, string, string][] = [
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
    const entityIds: Record<string, number> = {};
    for (const [type, name, desc, aliases] of entityDefs) {
      const r = db.run(
        'INSERT INTO entities (type, name, description, aliases, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
        [type, name, desc, aliases, daysAgo(30), now]
      );
      entityIds[name] = r.lastInsertRowid;
    }

    // 6. Seed Tags
    const tagNames = ['phishing', 'c2', 'botnet', 'ransomware', 'loader', 'emotet', 'apac-finance', 'eicar-test', 'benign-dns', 'partial-timeout'];
    const tagIds: Record<string, number> = {};
    for (const t of tagNames) {
      const r = db.run('INSERT INTO tags (name) VALUES (?)', [t]);
      tagIds[t] = r.lastInsertRowid;
    }

    // Helper to build deterministic source results for seeded IOCs
    const buildSources = (
      iocType: IocType,
      profile: 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN' | 'UNKNOWN' | 'PARTIAL_FAILURE',
      checkedAt: string
    ): SourceResult[] => {
      const isIp = iocType === 'IPV4' || iocType === 'IPV6';
      const isHash = iocType === 'MD5' || iocType === 'SHA1' || iocType === 'SHA256';
      return sources.map((s) => {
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
        // BENIGN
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
    };

    interface SeedIoc {
      value: string;
      type: IocType;
      profile: 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN' | 'UNKNOWN' | 'PARTIAL_FAILURE';
      firstDaysAgo: number;
      lastDaysAgo: number;
      tags: string[];
      mitre: string[];
      relations: { entity: string; relType: string; conf: string; source: string }[];
      historyScores?: number[];
    }

    const iocSeeds: SeedIoc[] = [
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
        relations: [
          { entity: 'LockBit 3.0', relType: 'drops', conf: 'HIGH', source: 'MalwareBazaar' },
        ],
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

    const iocIds: Record<string, number> = {};
    for (const seed of iocSeeds) {
      const lastSeen = daysAgo(seed.lastDaysAgo, 1);
      const firstSeen = daysAgo(seed.firstDaysAgo, 2);
      const srcResults = buildSources(seed.type, seed.profile, lastSeen);
      const scored = computeRiskScore(srcResults, weights, Date.parse(lastSeen));
      const res = db.run(
        `INSERT INTO iocs
         (value, defanged_value, type, risk_score, verdict, confidence, has_any_verdict, summary, data_mode,
          sources_responded, sources_total, source_results_json, score_breakdown_json, first_seen, last_seen, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'MOCK', ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          seed.value,
          defang(seed.value, seed.type),
          seed.type,
          scored.riskScore,
          scored.verdict,
          scored.confidence,
          scored.hasAnyVerdict ? 1 : 0,
          scored.summary,
          scored.sourcesResponded,
          scored.sourcesTotal,
          JSON.stringify(srcResults),
          JSON.stringify(scored.scoreBreakdown),
          firstSeen,
          lastSeen,
          firstSeen,
          lastSeen,
        ]
      );
      const id = res.lastInsertRowid;
      iocIds[seed.value] = id;

      for (const t of seed.tags) {
        if (tagIds[t]) {
          db.run('INSERT OR IGNORE INTO ioc_tags (ioc_id, tag_id) VALUES (?, ?)', [id, tagIds[t]]);
        }
      }
      for (const m of seed.mitre) {
        db.run('INSERT OR IGNORE INTO ioc_mitre (ioc_id, technique_id) VALUES (?, ?)', [id, m]);
      }
      for (const rel of seed.relations) {
        if (entityIds[rel.entity]) {
          db.run(
            'INSERT OR IGNORE INTO ioc_relations (ioc_id, entity_id, relation_type, confidence, source, created_at) VALUES (?, ?, ?, ?, ?, ?)',
            [id, entityIds[rel.entity], rel.relType, rel.conf, rel.source, lastSeen]
          );
        }
      }

      // Score history snapshots
      const points = seed.historyScores ?? [scored.riskScore];
      points.forEach((pt, idx) => {
        const snapDays = Math.max(0, (points.length - 1 - idx) * 4);
        const snapVerdict =
          pt === null ? 'UNKNOWN' : pt >= 65 ? 'MALICIOUS' : pt >= 35 ? 'SUSPICIOUS' : 'BENIGN';
        db.run(
          `INSERT INTO ioc_score_snapshots (ioc_id, risk_score, verdict, sources_summary, breakdown_json, recorded_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
          [
            id,
            pt,
            snapVerdict,
            `${scored.sourcesResponded}/${scored.sourcesTotal} sources`,
            JSON.stringify(scored.scoreBreakdown),
            daysAgo(snapDays, idx),
          ]
        );
      });
    }

    // 7. Seed 3 Cases with linked IOCs and Notes
    const c1 = db.run(
      `INSERT INTO cases (owner_id, title, description, priority, status, is_deleted, created_at, updated_at)
       VALUES (?, ?, ?, 'CRITICAL', 'INVESTIGATING', 0, ?, ?)`,
      [
        userIds.analyst,
        'Điều tra chiến dịch Operation Nightfall — C2 Beacon',
        'Phát hiện nhiều máy trạm kết nối ra evil-c2.example.test và 185.220.101.42 sau khi mở email đính kèm.',
        daysAgo(5),
        daysAgo(0, 2),
      ]
    );
    db.run('INSERT INTO case_iocs (case_id, ioc_id, added_at) VALUES (?, ?, ?)', [c1.lastInsertRowid, iocIds['185.220.101.42'], daysAgo(5)]);
    db.run('INSERT INTO case_iocs (case_id, ioc_id, added_at) VALUES (?, ?, ?)', [c1.lastInsertRowid, iocIds['evil-c2.example.test'], daysAgo(5)]);
    db.run('INSERT INTO case_iocs (case_id, ioc_id, added_at) VALUES (?, ?, ?)', [c1.lastInsertRowid, iocIds['a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90'], daysAgo(4)]);
    db.run(
      'INSERT INTO case_notes (case_id, author_id, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?)',
      [c1.lastInsertRowid, userIds.analyst, 'Đã chặn IP 185[.]220[.]101[.]42 trên firewall biên và cách ly 3 endpoint.', daysAgo(4), daysAgo(4)]
    );
    db.run(
      'INSERT INTO case_notes (case_id, author_id, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?)',
      [c1.lastInsertRowid, userIds.admin, 'Đã xuất rule Sigma mẫu để SOC Tier-1 kiểm thử trên SIEM staging.', daysAgo(1), daysAgo(1)]
    );

    const c2 = db.run(
      `INSERT INTO cases (owner_id, title, description, priority, status, is_deleted, created_at, updated_at)
       VALUES (?, ?, ?, 'HIGH', 'OPEN', 0, ?, ?)`,
      [
        userIds.analyst2,
        'Phishing ngân hàng nội địa — VN-FinPhish 2026',
        'Theo dõi trang giả mạo cổng đăng nhập ngân hàng phát tán qua SMS/Zalo.',
        daysAgo(3),
        daysAgo(1),
      ]
    );
    db.run('INSERT INTO case_iocs (case_id, ioc_id, added_at) VALUES (?, ?, ?)', [c2.lastInsertRowid, iocIds['https://phish-bank.example.test/login'], daysAgo(3)]);
    db.run('INSERT INTO case_iocs (case_id, ioc_id, added_at) VALUES (?, ?, ?)', [c2.lastInsertRowid, iocIds['login-verify-portal.example.test'], daysAgo(2)]);
    db.run(
      'INSERT INTO case_notes (case_id, author_id, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?)',
      [c2.lastInsertRowid, userIds.analyst2, 'Đã gửi yêu cầu takedown domain và cập nhật proxy denylist.', daysAgo(2), daysAgo(2)]
    );

    const c3 = db.run(
      `INSERT INTO cases (owner_id, title, description, priority, status, is_deleted, created_at, updated_at)
       VALUES (?, ?, ?, 'MEDIUM', 'CLOSED', 0, ?, ?)`,
      [
        userIds.admin,
        'Xác minh cảnh báo EICAR trên lab endpoint',
        'Kiểm thử pipeline cảnh báo EDR/SIEM bằng bộ mẫu EICAR chuẩn.',
        daysAgo(14),
        daysAgo(10),
      ]
    );
    db.run('INSERT INTO case_iocs (case_id, ioc_id, added_at) VALUES (?, ?, ?)', [c3.lastInsertRowid, iocIds['44d88612fea8a8f36de82e1278abb02f'], daysAgo(14)]);

    // 8. Seed Lookup History spanning past 30 days (rich Dashboard trends!)
    const historyKeys = Object.keys(iocIds);
    for (let day = 28; day >= 0; day--) {
      const lookupsToday = 1 + (day % 3);
      for (let k = 0; k < lookupsToday; k++) {
        const val = historyKeys[(day * 3 + k) % historyKeys.length];
        const row = db.get<{ id: number; type: string; verdict: string; risk_score: number | null }>(
          'SELECT id, type, verdict, risk_score FROM iocs WHERE id = ?',
          [iocIds[val]]
        );
        if (!row) continue;
        const actor = k === 0 ? userIds.analyst : k === 1 ? userIds.admin : userIds.learner;
        db.run(
          `INSERT INTO lookup_history (user_id, ioc_id, query_value, ioc_type, verdict, risk_score, cache_hit, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          [actor, row.id, val, row.type, row.verdict, row.risk_score, k % 2 === 1 ? 1 : 0, daysAgo(day, k * 2)]
        );
      }
    }

    // 9. Seed Watchlist items
    db.run(
      `INSERT INTO watchlist (user_id, ioc_id, score_delta_threshold, notify_on_verdict_change, last_score, last_verdict, last_checked_at, created_at)
       VALUES (?, ?, 15, 1, 70, 'MALICIOUS', ?, ?)`,
      [userIds.analyst, iocIds['evil-c2.example.test'], daysAgo(1), daysAgo(6)]
    );
    db.run(
      `INSERT INTO watchlist (user_id, ioc_id, score_delta_threshold, notify_on_verdict_change, last_score, last_verdict, last_checked_at, created_at)
       VALUES (?, ?, 10, 1, 30, 'SUSPICIOUS', ?, ?)`,
      [userIds.analyst, iocIds['103.45.67.89'], daysAgo(1), daysAgo(4)]
    );
    db.run(
      `INSERT INTO watchlist (user_id, ioc_id, score_delta_threshold, notify_on_verdict_change, last_score, last_verdict, last_checked_at, created_at)
       VALUES (?, ?, 20, 1, 95, 'MALICIOUS', ?, ?)`,
      [userIds.admin, iocIds['185.220.101.42'], daysAgo(0, 4), daysAgo(8)]
    );

    // 10. Seed Notifications (2 personal + 1 broadcast system alert with user_id = NULL for TC-WCH-02)
    db.run(
      `INSERT INTO notifications (user_id, title, message, severity, ioc_id, is_read, created_at)
       VALUES (?, ?, ?, 'CRITICAL', ?, 0, ?)`,
      [
        userIds.analyst,
        'Điểm rủi ro tăng mạnh: evil-c2[.]example[.]test',
        'Risk score đã tăng từ 70 lên 95 (+25 điểm, vượt ngưỡng cảnh báo +15).',
        iocIds['evil-c2.example.test'],
        daysAgo(0, 3),
      ]
    );
    db.run(
      `INSERT INTO notifications (user_id, title, message, severity, ioc_id, is_read, created_at)
       VALUES (?, ?, ?, 'INFO', ?, 0, ?)`,
      [
        userIds.learner,
        'Chào mừng đến SentinelCTI',
        'Bạn có thể tra cứu IOC, trích xuất từ báo cáo sự cố, và theo dõi lịch sử phân tích.',
        null,
        daysAgo(2),
      ]
    );
    db.run(
      `INSERT INTO notifications (user_id, title, message, severity, ioc_id, is_read, created_at)
       VALUES (NULL, ?, ?, 'WARNING', ?, 0, ?)`,
      [
        'Cảnh báo hệ thống: Bảo trì feed upstream',
        'Hệ thống đang chạy ở chế độ Hybrid Lab (MOCK). Vui lòng không đưa khóa API thật vào môi trường học tập.',
        null,
        daysAgo(0, 6),
      ]
    );

    // 11. Seed Alert Config (id = 1, disabled by default)
    db.run(
      `INSERT INTO alert_config (id, webhook_enabled, webhook_url, webhook_secret, telegram_enabled, telegram_bot_token, telegram_chat_id, updated_at)
       VALUES (1, 0, '', '', 0, '', '', ?)`,
      [now]
    );

    // 12. Seed Sample Audit Logs
    const audits: [number | null, string, string, string, string, 'SUCCESS' | 'FAILED', string, number][] = [
      [userIds.admin, 'admin', 'AUTH_LOGIN', 'USER', String(userIds.admin), 'SUCCESS', 'Seeded admin session', 3],
      [userIds.analyst, 'analyst', 'AUTH_LOGIN', 'USER', String(userIds.analyst), 'SUCCESS', 'Seeded analyst session', 2],
      [userIds.admin, 'admin', 'ADMIN_ROLE_UPDATE', 'USER', String(userIds.analyst2), 'SUCCESS', 'Assigned role ANALYST', 10],
      [userIds.admin, 'admin', 'FEED_RUN', 'FEED', 'mock-threatfox-feed', 'SUCCESS', 'Ingested 4 new IOCs, 2 duplicates', 1],
      [userIds.analyst, 'analyst', 'REPORT_EXPORT', 'REPORT', 'stix', 'SUCCESS', 'Exported STIX 2.1 bundle for Operation Nightfall', 0],
    ];
    for (const [actorId, actorName, action, tType, tId, status, details, ago] of audits) {
      db.run(
        `INSERT INTO audit_logs (actor_id, actor_username, action, target_type, target_id, status, ip_address, correlation_id, details, created_at)
         VALUES (?, ?, ?, ?, ?, ?, '127.0.0.1', ?, ?, ?)`,
        [actorId, actorName, action, tType, tId, status, `seed-${action.toLowerCase()}-${ago}`, details, daysAgo(ago)]
      );
    }
  });
}
