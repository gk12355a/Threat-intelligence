import bcrypt from 'bcryptjs';
import { AsyncDbClient, AsyncQueryExecutor } from '../adapters/db/types';
import { DbClient, QueryExecutor } from './types';
import { defang } from '../security/iocNormalizer';
import { computeNextRunAt } from '../security/cronValidator';
import { computeRiskScore } from '../services/riskScoring';
import {
  buildSeedSources,
  daysAgo,
  SEED_ENTITIES,
  SEED_FEEDS,
  SEED_IOCS,
  SEED_MITRES,
  SEED_SOURCES,
  SEED_TAGS,
} from './seedData';

function buildSeedUsers() {
  return [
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
}

function buildSourceWeights(): Record<string, number> {
  const weights: Record<string, number> = {};
  for (const s of SEED_SOURCES) weights[s.id] = s.weight;
  return weights;
}

function buildAuditSeeds(userIds: Record<string, number>): [number | null, string, string, string, string, 'SUCCESS' | 'FAILED', string, number][] {
  return [
    [userIds.admin, 'admin', 'AUTH_LOGIN', 'USER', String(userIds.admin), 'SUCCESS', 'Seeded admin session', 3],
    [userIds.analyst, 'analyst', 'AUTH_LOGIN', 'USER', String(userIds.analyst), 'SUCCESS', 'Seeded analyst session', 2],
    [userIds.admin, 'admin', 'ADMIN_ROLE_UPDATE', 'USER', String(userIds.analyst2), 'SUCCESS', 'Assigned role ANALYST', 10],
    [userIds.admin, 'admin', 'FEED_RUN', 'FEED', 'mock-threatfox-feed', 'SUCCESS', 'Ingested 4 new IOCs, 2 duplicates', 1],
    [userIds.analyst, 'analyst', 'REPORT_EXPORT', 'REPORT', 'stix', 'SUCCESS', 'Exported STIX 2.1 bundle for Operation Nightfall', 0],
  ];
}

/**
 * Synchronous seed runner for zero-infra SQLite (used by createApp sync factory & existing tests).
 */
export function seedDatabase(db: DbClient): void {
  const existingUsers = db.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM users');
  if (existingUsers && Number(existingUsers.cnt) > 0) {
    return;
  }
  const now = new Date().toISOString();
  db.transaction(() => seedSyncTx(db, now));
}

function seedSyncTx(db: QueryExecutor, now: string): void {
  const users = buildSeedUsers();
  const userIds: Record<string, number> = {};
  for (const u of users) {
    const res = db.run(
      `INSERT INTO users (username, email, password_hash, display_name, bio, role, is_active, is_deleted, token_version, created_at, updated_at, last_login_at)
       VALUES (?, ?, ?, ?, ?, ?, TRUE, FALSE, 1, ?, ?, ?)`,
      [u.username, u.email, u.passwordHash, u.displayName, u.bio, u.role, daysAgo(45), now, daysAgo(1)]
    );
    userIds[u.username] = res.lastInsertRowid;
  }

  const weights = buildSourceWeights();
  for (const s of SEED_SOURCES) {
    db.run(
      `INSERT INTO source_configs (id, display_name, enabled, mode, timeout_ms, cache_ttl_sec, weight, env_key_name, updated_at)
       VALUES (?, ?, TRUE, 'MOCK', 6000, ?, ?, ?, ?)`,
      [s.id, s.name, s.ttl, s.weight, s.envKey, now]
    );
  }

  for (const f of SEED_FEEDS) {
    db.run(
      `INSERT INTO feed_configs (id, name, source_type, enabled, cron_expression, last_run_at, last_status, last_new_count, next_run_at, updated_at)
       VALUES (?, ?, ?, TRUE, ?, ?, 'SUCCESS', ?, ?, ?)`,
      [f.id, f.name, f.type, f.cron, daysAgo(0, 3), f.lastNew, computeNextRunAt(f.cron), now]
    );
    db.run(
      `INSERT INTO feed_runs (feed_id, status, new_count, duplicate_count, error_count, duration_ms, started_at, finished_at)
       VALUES (?, 'SUCCESS', ?, 2, 0, 420, ?, ?)`,
      [f.id, f.lastNew, daysAgo(0, 3), daysAgo(0, 3)]
    );
  }

  for (const [id, name, tactic, desc] of SEED_MITRES) {
    db.run(
      'INSERT INTO mitre_techniques (id, name, tactic, description) VALUES (?, ?, ?, ?)',
      [id, name, tactic, desc]
    );
  }

  const entityIds: Record<string, number> = {};
  for (const [type, name, desc, aliases] of SEED_ENTITIES) {
    const r = db.run(
      'INSERT INTO entities (type, name, description, aliases, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
      [type, name, desc, aliases, daysAgo(30), now]
    );
    entityIds[name] = r.lastInsertRowid;
  }

  const tagIds: Record<string, number> = {};
  for (const t of SEED_TAGS) {
    const r = db.run('INSERT INTO tags (name) VALUES (?)', [t]);
    tagIds[t] = r.lastInsertRowid;
  }

  const iocIds: Record<string, number> = {};
  const iocMeta: Record<string, { id: number; type: string; verdict: string; riskScore: number | null }> = {};
  for (const seed of SEED_IOCS) {
    const lastSeen = daysAgo(seed.lastDaysAgo, 1);
    const firstSeen = daysAgo(seed.firstDaysAgo, 2);
    const srcResults = buildSeedSources(seed.type, seed.profile, lastSeen);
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
        scored.hasAnyVerdict,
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
    iocMeta[seed.value] = { id, type: seed.type, verdict: scored.verdict, riskScore: scored.riskScore };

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

    const points = seed.historyScores ?? [scored.riskScore];
    points.forEach((pt, idx) => {
      const snapDays = Math.max(0, (points.length - 1 - idx) * 4);
      const snapVerdict =
        pt === null ? 'UNKNOWN' : pt >= 65 ? 'MALICIOUS' : pt >= 35 ? 'SUSPICIOUS' : 'BENIGN';
      db.run(
        `INSERT INTO ioc_score_snapshots (ioc_id, risk_score, verdict, sources_summary, breakdown_json, recorded_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
        [id, pt, snapVerdict, `${scored.sourcesResponded}/${scored.sourcesTotal} sources`, JSON.stringify(scored.scoreBreakdown), daysAgo(snapDays, idx)]
      );
    });
  }

  const c1 = db.run(
    `INSERT INTO cases (owner_id, title, description, priority, status, is_deleted, created_at, updated_at)
     VALUES (?, ?, ?, 'CRITICAL', 'INVESTIGATING', FALSE, ?, ?)`,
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
  db.run('INSERT INTO case_notes (case_id, author_id, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', [c1.lastInsertRowid, userIds.analyst, 'Đã chặn IP 185[.]220[.]101[.]42 trên firewall biên và cách ly 3 endpoint.', daysAgo(4), daysAgo(4)]);
  db.run('INSERT INTO case_notes (case_id, author_id, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', [c1.lastInsertRowid, userIds.admin, 'Đã xuất rule Sigma mẫu để SOC Tier-1 kiểm thử trên SIEM staging.', daysAgo(1), daysAgo(1)]);

  const c2 = db.run(
    `INSERT INTO cases (owner_id, title, description, priority, status, is_deleted, created_at, updated_at)
     VALUES (?, ?, ?, 'HIGH', 'OPEN', FALSE, ?, ?)`,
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
  db.run('INSERT INTO case_notes (case_id, author_id, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', [c2.lastInsertRowid, userIds.analyst2, 'Đã gửi yêu cầu takedown domain và cập nhật proxy denylist.', daysAgo(2), daysAgo(2)]);

  const c3 = db.run(
    `INSERT INTO cases (owner_id, title, description, priority, status, is_deleted, created_at, updated_at)
     VALUES (?, ?, ?, 'MEDIUM', 'CLOSED', FALSE, ?, ?)`,
    [
      userIds.admin,
      'Xác minh cảnh báo EICAR trên lab endpoint',
      'Kiểm thử pipeline cảnh báo EDR/SIEM bằng bộ mẫu EICAR chuẩn.',
      daysAgo(14),
      daysAgo(10),
    ]
  );
  db.run('INSERT INTO case_iocs (case_id, ioc_id, added_at) VALUES (?, ?, ?)', [c3.lastInsertRowid, iocIds['44d88612fea8a8f36de82e1278abb02f'], daysAgo(14)]);

  const historyKeys = Object.keys(iocIds);
  for (let day = 28; day >= 0; day--) {
    const lookupsToday = 1 + (day % 3);
    for (let k = 0; k < lookupsToday; k++) {
      const val = historyKeys[(day * 3 + k) % historyKeys.length];
      const meta = iocMeta[val];
      if (!meta) continue;
      const actor = k === 0 ? userIds.analyst : k === 1 ? userIds.admin : userIds.learner;
      db.run(
        `INSERT INTO lookup_history (user_id, ioc_id, query_value, ioc_type, verdict, risk_score, cache_hit, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [actor, meta.id, val, meta.type, meta.verdict, meta.riskScore, k % 2 === 1, daysAgo(day, k * 2)]
      );
    }
  }

  db.run(
    `INSERT INTO watchlist (user_id, ioc_id, score_delta_threshold, notify_on_verdict_change, last_score, last_verdict, last_checked_at, created_at)
     VALUES (?, ?, 15, TRUE, 70, 'MALICIOUS', ?, ?)`,
    [userIds.analyst, iocIds['evil-c2.example.test'], daysAgo(1), daysAgo(6)]
  );
  db.run(
    `INSERT INTO watchlist (user_id, ioc_id, score_delta_threshold, notify_on_verdict_change, last_score, last_verdict, last_checked_at, created_at)
     VALUES (?, ?, 10, TRUE, 30, 'SUSPICIOUS', ?, ?)`,
    [userIds.analyst, iocIds['103.45.67.89'], daysAgo(1), daysAgo(4)]
  );
  db.run(
    `INSERT INTO watchlist (user_id, ioc_id, score_delta_threshold, notify_on_verdict_change, last_score, last_verdict, last_checked_at, created_at)
     VALUES (?, ?, 20, TRUE, 95, 'MALICIOUS', ?, ?)`,
    [userIds.admin, iocIds['185.220.101.42'], daysAgo(0, 4), daysAgo(8)]
  );

  db.run(
    `INSERT INTO notifications (user_id, title, message, severity, ioc_id, is_read, created_at)
     VALUES (?, ?, ?, 'CRITICAL', ?, FALSE, ?)`,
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
     VALUES (?, ?, ?, 'INFO', ?, FALSE, ?)`,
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
     VALUES (NULL, ?, ?, 'WARNING', ?, FALSE, ?)`,
    [
      'Cảnh báo hệ thống: Bảo trì feed upstream',
      'Hệ thống đang chạy ở chế độ Hybrid Lab (MOCK). Vui lòng không đưa khóa API thật vào môi trường học tập.',
      null,
      daysAgo(0, 6),
    ]
  );

  db.run(
    `INSERT OR IGNORE INTO alert_config (id, webhook_enabled, webhook_url, webhook_secret, telegram_enabled, telegram_bot_token, telegram_chat_id, updated_at)
     VALUES (1, FALSE, '', '', FALSE, '', '', ?)`,
    [now]
  );

  for (const [actorId, actorName, action, tType, tId, status, details, ago] of buildAuditSeeds(userIds)) {
    db.run(
      `INSERT INTO audit_logs (actor_id, actor_username, action, target_type, target_id, status, ip_address, correlation_id, details, created_at)
       VALUES (?, ?, ?, ?, ?, ?, '127.0.0.1', ?, ?, ?)`,
      [actorId, actorName, action, tType, tId, status, `seed-${action.toLowerCase()}-${ago}`, details, daysAgo(ago)]
    );
  }
}

/**
 * Async idempotent seed runner compatible with both SQLite and PostgreSQL 16.
 */
export async function seedDatabaseAsync(db: AsyncDbClient): Promise<void> {
  const existingUsers = await db.get<{ cnt: number | string }>('SELECT COUNT(*) AS cnt FROM users');
  if (existingUsers && Number(existingUsers.cnt) > 0) {
    return;
  }
  const now = new Date().toISOString();
  await db.transaction(async (tx) => seedAsyncTx(tx, now));
}

async function seedAsyncTx(db: AsyncQueryExecutor, now: string): Promise<void> {
  const users = buildSeedUsers();
  const userIds: Record<string, number> = {};
  for (const u of users) {
    const res = await db.run(
      `INSERT INTO users (username, email, password_hash, display_name, bio, role, is_active, is_deleted, token_version, created_at, updated_at, last_login_at)
       VALUES (?, ?, ?, ?, ?, ?, TRUE, FALSE, 1, ?, ?, ?)`,
      [u.username, u.email, u.passwordHash, u.displayName, u.bio, u.role, daysAgo(45), now, daysAgo(1)]
    );
    userIds[u.username] = res.lastInsertRowid;
  }

  const weights = buildSourceWeights();
  for (const s of SEED_SOURCES) {
    await db.run(
      `INSERT INTO source_configs (id, display_name, enabled, mode, timeout_ms, cache_ttl_sec, weight, env_key_name, updated_at)
       VALUES (?, ?, TRUE, 'MOCK', 6000, ?, ?, ?, ?)`,
      [s.id, s.name, s.ttl, s.weight, s.envKey, now]
    );
  }

  for (const f of SEED_FEEDS) {
    await db.run(
      `INSERT INTO feed_configs (id, name, source_type, enabled, cron_expression, last_run_at, last_status, last_new_count, next_run_at, updated_at)
       VALUES (?, ?, ?, TRUE, ?, ?, 'SUCCESS', ?, ?, ?)`,
      [f.id, f.name, f.type, f.cron, daysAgo(0, 3), f.lastNew, computeNextRunAt(f.cron), now]
    );
    await db.run(
      `INSERT INTO feed_runs (feed_id, status, new_count, duplicate_count, error_count, duration_ms, started_at, finished_at)
       VALUES (?, 'SUCCESS', ?, 2, 0, 420, ?, ?)`,
      [f.id, f.lastNew, daysAgo(0, 3), daysAgo(0, 3)]
    );
  }

  for (const [id, name, tactic, desc] of SEED_MITRES) {
    await db.run(
      'INSERT INTO mitre_techniques (id, name, tactic, description) VALUES (?, ?, ?, ?)',
      [id, name, tactic, desc]
    );
  }

  const entityIds: Record<string, number> = {};
  for (const [type, name, desc, aliases] of SEED_ENTITIES) {
    const r = await db.run(
      'INSERT INTO entities (type, name, description, aliases, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
      [type, name, desc, aliases, daysAgo(30), now]
    );
    entityIds[name] = r.lastInsertRowid;
  }

  const tagIds: Record<string, number> = {};
  for (const t of SEED_TAGS) {
    const r = await db.run('INSERT INTO tags (name) VALUES (?)', [t]);
    tagIds[t] = r.lastInsertRowid;
  }

  const iocIds: Record<string, number> = {};
  const iocMeta: Record<string, { id: number; type: string; verdict: string; riskScore: number | null }> = {};
  for (const seed of SEED_IOCS) {
    const lastSeen = daysAgo(seed.lastDaysAgo, 1);
    const firstSeen = daysAgo(seed.firstDaysAgo, 2);
    const srcResults = buildSeedSources(seed.type, seed.profile, lastSeen);
    const scored = computeRiskScore(srcResults, weights, Date.parse(lastSeen));
    const res = await db.run(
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
        scored.hasAnyVerdict,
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
    iocMeta[seed.value] = { id, type: seed.type, verdict: scored.verdict, riskScore: scored.riskScore };

    for (const t of seed.tags) {
      if (tagIds[t]) {
        await db.run('INSERT OR IGNORE INTO ioc_tags (ioc_id, tag_id) VALUES (?, ?)', [id, tagIds[t]]);
      }
    }
    for (const m of seed.mitre) {
      await db.run('INSERT OR IGNORE INTO ioc_mitre (ioc_id, technique_id) VALUES (?, ?)', [id, m]);
    }
    for (const rel of seed.relations) {
      if (entityIds[rel.entity]) {
        await db.run(
          'INSERT OR IGNORE INTO ioc_relations (ioc_id, entity_id, relation_type, confidence, source, created_at) VALUES (?, ?, ?, ?, ?, ?)',
          [id, entityIds[rel.entity], rel.relType, rel.conf, rel.source, lastSeen]
        );
      }
    }

    const points = seed.historyScores ?? [scored.riskScore];
    for (let idx = 0; idx < points.length; idx++) {
      const pt = points[idx];
      const snapDays = Math.max(0, (points.length - 1 - idx) * 4);
      const snapVerdict =
        pt === null ? 'UNKNOWN' : pt >= 65 ? 'MALICIOUS' : pt >= 35 ? 'SUSPICIOUS' : 'BENIGN';
      await db.run(
        `INSERT INTO ioc_score_snapshots (ioc_id, risk_score, verdict, sources_summary, breakdown_json, recorded_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
        [id, pt, snapVerdict, `${scored.sourcesResponded}/${scored.sourcesTotal} sources`, JSON.stringify(scored.scoreBreakdown), daysAgo(snapDays, idx)]
      );
    }
  }

  const c1 = await db.run(
    `INSERT INTO cases (owner_id, title, description, priority, status, is_deleted, created_at, updated_at)
     VALUES (?, ?, ?, 'CRITICAL', 'INVESTIGATING', FALSE, ?, ?)`,
    [
      userIds.analyst,
      'Điều tra chiến dịch Operation Nightfall — C2 Beacon',
      'Phát hiện nhiều máy trạm kết nối ra evil-c2.example.test và 185.220.101.42 sau khi mở email đính kèm.',
      daysAgo(5),
      daysAgo(0, 2),
    ]
  );
  await db.run('INSERT INTO case_iocs (case_id, ioc_id, added_at) VALUES (?, ?, ?)', [c1.lastInsertRowid, iocIds['185.220.101.42'], daysAgo(5)]);
  await db.run('INSERT INTO case_iocs (case_id, ioc_id, added_at) VALUES (?, ?, ?)', [c1.lastInsertRowid, iocIds['evil-c2.example.test'], daysAgo(5)]);
  await db.run('INSERT INTO case_iocs (case_id, ioc_id, added_at) VALUES (?, ?, ?)', [c1.lastInsertRowid, iocIds['a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90'], daysAgo(4)]);
  await db.run('INSERT INTO case_notes (case_id, author_id, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', [c1.lastInsertRowid, userIds.analyst, 'Đã chặn IP 185[.]220[.]101[.]42 trên firewall biên và cách ly 3 endpoint.', daysAgo(4), daysAgo(4)]);
  await db.run('INSERT INTO case_notes (case_id, author_id, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', [c1.lastInsertRowid, userIds.admin, 'Đã xuất rule Sigma mẫu để SOC Tier-1 kiểm thử trên SIEM staging.', daysAgo(1), daysAgo(1)]);

  const c2 = await db.run(
    `INSERT INTO cases (owner_id, title, description, priority, status, is_deleted, created_at, updated_at)
     VALUES (?, ?, ?, 'HIGH', 'OPEN', FALSE, ?, ?)`,
    [
      userIds.analyst2,
      'Phishing ngân hàng nội địa — VN-FinPhish 2026',
      'Theo dõi trang giả mạo cổng đăng nhập ngân hàng phát tán qua SMS/Zalo.',
      daysAgo(3),
      daysAgo(1),
    ]
  );
  await db.run('INSERT INTO case_iocs (case_id, ioc_id, added_at) VALUES (?, ?, ?)', [c2.lastInsertRowid, iocIds['https://phish-bank.example.test/login'], daysAgo(3)]);
  await db.run('INSERT INTO case_iocs (case_id, ioc_id, added_at) VALUES (?, ?, ?)', [c2.lastInsertRowid, iocIds['login-verify-portal.example.test'], daysAgo(2)]);
  await db.run('INSERT INTO case_notes (case_id, author_id, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', [c2.lastInsertRowid, userIds.analyst2, 'Đã gửi yêu cầu takedown domain và cập nhật proxy denylist.', daysAgo(2), daysAgo(2)]);

  const c3 = await db.run(
    `INSERT INTO cases (owner_id, title, description, priority, status, is_deleted, created_at, updated_at)
     VALUES (?, ?, ?, 'MEDIUM', 'CLOSED', FALSE, ?, ?)`,
    [
      userIds.admin,
      'Xác minh cảnh báo EICAR trên lab endpoint',
      'Kiểm thử pipeline cảnh báo EDR/SIEM bằng bộ mẫu EICAR chuẩn.',
      daysAgo(14),
      daysAgo(10),
    ]
  );
  await db.run('INSERT INTO case_iocs (case_id, ioc_id, added_at) VALUES (?, ?, ?)', [c3.lastInsertRowid, iocIds['44d88612fea8a8f36de82e1278abb02f'], daysAgo(14)]);

  const historyKeys = Object.keys(iocIds);
  for (let day = 28; day >= 0; day--) {
    const lookupsToday = 1 + (day % 3);
    for (let k = 0; k < lookupsToday; k++) {
      const val = historyKeys[(day * 3 + k) % historyKeys.length];
      const meta = iocMeta[val];
      if (!meta) continue;
      const actor = k === 0 ? userIds.analyst : k === 1 ? userIds.admin : userIds.learner;
      await db.run(
        `INSERT INTO lookup_history (user_id, ioc_id, query_value, ioc_type, verdict, risk_score, cache_hit, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [actor, meta.id, val, meta.type, meta.verdict, meta.riskScore, k % 2 === 1, daysAgo(day, k * 2)]
      );
    }
  }

  await db.run(
    `INSERT INTO watchlist (user_id, ioc_id, score_delta_threshold, notify_on_verdict_change, last_score, last_verdict, last_checked_at, created_at)
     VALUES (?, ?, 15, TRUE, 70, 'MALICIOUS', ?, ?)`,
    [userIds.analyst, iocIds['evil-c2.example.test'], daysAgo(1), daysAgo(6)]
  );
  await db.run(
    `INSERT INTO watchlist (user_id, ioc_id, score_delta_threshold, notify_on_verdict_change, last_score, last_verdict, last_checked_at, created_at)
     VALUES (?, ?, 10, TRUE, 30, 'SUSPICIOUS', ?, ?)`,
    [userIds.analyst, iocIds['103.45.67.89'], daysAgo(1), daysAgo(4)]
  );
  await db.run(
    `INSERT INTO watchlist (user_id, ioc_id, score_delta_threshold, notify_on_verdict_change, last_score, last_verdict, last_checked_at, created_at)
     VALUES (?, ?, 20, TRUE, 95, 'MALICIOUS', ?, ?)`,
    [userIds.admin, iocIds['185.220.101.42'], daysAgo(0, 4), daysAgo(8)]
  );

  await db.run(
    `INSERT INTO notifications (user_id, title, message, severity, ioc_id, is_read, created_at)
     VALUES (?, ?, ?, 'CRITICAL', ?, FALSE, ?)`,
    [
      userIds.analyst,
      'Điểm rủi ro tăng mạnh: evil-c2[.]example[.]test',
      'Risk score đã tăng từ 70 lên 95 (+25 điểm, vượt ngưỡng cảnh báo +15).',
      iocIds['evil-c2.example.test'],
      daysAgo(0, 3),
    ]
  );
  await db.run(
    `INSERT INTO notifications (user_id, title, message, severity, ioc_id, is_read, created_at)
     VALUES (?, ?, ?, 'INFO', ?, FALSE, ?)`,
    [
      userIds.learner,
      'Chào mừng đến SentinelCTI',
      'Bạn có thể tra cứu IOC, trích xuất từ báo cáo sự cố, và theo dõi lịch sử phân tích.',
      null,
      daysAgo(2),
    ]
  );
  await db.run(
    `INSERT INTO notifications (user_id, title, message, severity, ioc_id, is_read, created_at)
     VALUES (NULL, ?, ?, 'WARNING', ?, FALSE, ?)`,
    [
      'Cảnh báo hệ thống: Bảo trì feed upstream',
      'Hệ thống đang chạy ở chế độ Hybrid Lab (MOCK). Vui lòng không đưa khóa API thật vào môi trường học tập.',
      null,
      daysAgo(0, 6),
    ]
  );

  // V2__seed_lab.sql already inserts id=1 on Postgres; OR IGNORE keeps both dialects idempotent!
  await db.run(
    `INSERT OR IGNORE INTO alert_config (id, webhook_enabled, webhook_url, webhook_secret, telegram_enabled, telegram_bot_token, telegram_chat_id, updated_at)
     VALUES (1, FALSE, '', '', FALSE, '', '', ?)`,
    [now]
  );

  for (const [actorId, actorName, action, tType, tId, status, details, ago] of buildAuditSeeds(userIds)) {
    await db.run(
      `INSERT INTO audit_logs (actor_id, actor_username, action, target_type, target_id, status, ip_address, correlation_id, details, created_at)
       VALUES (?, ?, ?, ?, ?, ?, '127.0.0.1', ?, ?, ?)`,
      [actorId, actorName, action, tType, tId, status, `seed-${action.toLowerCase()}-${ago}`, details, daysAgo(ago)]
    );
  }
}
