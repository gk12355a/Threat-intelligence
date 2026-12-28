import { AsyncQueryExecutor, toBool, toIsoString } from '../adapters/db/types';
import {
  IocCreateInput,
  IocQueryParams,
  IocRow,
  IocWriteInput,
  LookupHistoryCreateInput,
  MitreDto,
  PeerIocRow,
  RelationDto,
  ScoreSnapshotCreateInput,
  ScoreSnapshotRow,
  TagDto,
} from './iocRepository';
import { IocType } from '../security/iocNormalizer';
import { SourceConfigRow } from '../services/connectors';

export interface AsyncIocRepository {
  getSources(): Promise<SourceConfigRow[]>;
  findById(iocId: number): Promise<IocRow | undefined>;
  findByValueAndType(value: string, type: IocType): Promise<IocRow | undefined>;
  list(params: IocQueryParams): Promise<{ rows: IocRow[]; total: number }>;
  isWatched(userId: number, iocId: number): Promise<boolean>;
  getScoreHistory(iocId: number): Promise<ScoreSnapshotRow[]>;

  getTags(iocId: number): Promise<TagDto[]>;
  getMitre(iocId: number): Promise<MitreDto[]>;
  getRelations(iocId: number): Promise<RelationDto[]>;

  loadTagsByIocIds(ids: number[]): Promise<Map<number, TagDto[]>>;
  loadMitreByIocIds(ids: number[]): Promise<Map<number, MitreDto[]>>;
  loadRelationsByIocIds(ids: number[]): Promise<Map<number, RelationDto[]>>;
  loadPeerIocsByEntityIds(
    entityIds: number[],
    excludeIocId: number,
    limitPerEntity?: number
  ): Promise<Map<number, PeerIocRow[]>>;

  create(input: IocCreateInput): Promise<number>;
  update(iocId: number, input: IocWriteInput): Promise<void>;
  insertScoreSnapshot(input: ScoreSnapshotCreateInput): Promise<void>;
  recordLookupHistory(input: LookupHistoryCreateInput): Promise<void>;

  ensureTag(name: string): Promise<TagDto | undefined>;
  attachTag(iocId: number, tagId: number): Promise<void>;
  detachTag(iocId: number, tagId: number): Promise<void>;

  mitreExists(techniqueId: string): Promise<boolean>;
  attachMitre(iocId: number, techniqueId: string): Promise<void>;
  detachMitre(iocId: number, techniqueId: string): Promise<void>;

  entityExists(entityId: number): Promise<boolean>;
  attachRelation(
    iocId: number,
    entityId: number,
    relationType: string,
    confidence: string,
    source: string,
    createdAt: string
  ): Promise<void>;
  detachRelation(iocId: number, relId: number): Promise<void>;
}

const MAX_BIND_CHUNK = 400;
const VALID_TYPES = new Set(['IPV4', 'IPV6', 'DOMAIN', 'URL', 'MD5', 'SHA1', 'SHA256']);
const VALID_VERDICTS = new Set(['MALICIOUS', 'SUSPICIOUS', 'BENIGN', 'UNKNOWN']);

const SORT_ALLOWLIST: Record<string, string> = {
  updated_desc: 'i.updated_at DESC, i.id DESC',
  score_desc: 'COALESCE(i.risk_score, -1) DESC, i.updated_at DESC',
  score_asc:
    'CASE WHEN i.risk_score IS NULL THEN 1 ELSE 0 END ASC, i.risk_score ASC, i.updated_at DESC',
  created_desc: 'i.created_at DESC, i.id DESC',
};

function uniquePositiveIds(ids: number[]): number[] {
  return Array.from(new Set(ids.filter((id) => Number.isFinite(id))));
}

function chunkItems<T>(items: T[], chunkSize = MAX_BIND_CHUNK): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += chunkSize) {
    chunks.push(items.slice(i, i + chunkSize));
  }
  return chunks;
}

function appendToMapArray<K, V>(map: Map<K, V[]>, key: K, value: V): void {
  const list = map.get(key);
  if (list) {
    list.push(value);
  } else {
    map.set(key, [value]);
  }
}

function normalizeIocRow(row: any): IocRow {
  return {
    ...row,
    id: Number(row.id),
    risk_score:
      row.risk_score === null || row.risk_score === undefined ? null : Number(row.risk_score),
    has_any_verdict: toBool(row.has_any_verdict) ? 1 : 0,
    sources_responded: Number(row.sources_responded ?? 0),
    sources_total: Number(row.sources_total ?? 5),
    source_results_json:
      typeof row.source_results_json === 'string'
        ? row.source_results_json
        : JSON.stringify(row.source_results_json ?? []),
    score_breakdown_json:
      typeof row.score_breakdown_json === 'string'
        ? row.score_breakdown_json
        : JSON.stringify(row.score_breakdown_json ?? []),
    first_seen: toIsoString(row.first_seen),
    last_seen: toIsoString(row.last_seen),
    created_at: toIsoString(row.created_at),
    updated_at: toIsoString(row.updated_at),
  };
}

function normalizeSourceConfigRow(row: any): SourceConfigRow {
  return {
    ...row,
    enabled: toBool(row.enabled) ? 1 : 0,
    timeout_ms: Number(row.timeout_ms),
    cache_ttl_sec: Number(row.cache_ttl_sec),
    weight: Number(row.weight),
    updated_at: toIsoString(row.updated_at),
  };
}

export class SqlAsyncIocRepository implements AsyncIocRepository {
  constructor(private readonly db: AsyncQueryExecutor) {}

  async getSources(): Promise<SourceConfigRow[]> {
    const rows = await this.db.all<any>('SELECT * FROM source_configs ORDER BY id ASC');
    return rows.map(normalizeSourceConfigRow);
  }

  async findById(iocId: number): Promise<IocRow | undefined> {
    const row = await this.db.get<any>('SELECT * FROM iocs WHERE id = ?', [iocId]);
    return row ? normalizeIocRow(row) : undefined;
  }

  async findByValueAndType(value: string, type: IocType): Promise<IocRow | undefined> {
    const row = await this.db.get<any>('SELECT * FROM iocs WHERE value = ? AND type = ?', [
      value,
      type,
    ]);
    return row ? normalizeIocRow(row) : undefined;
  }

  async list(params: IocQueryParams): Promise<{ rows: IocRow[]; total: number }> {
    const where: string[] = ['1=1'];
    const args: unknown[] = [];

    if (params.q && params.q.trim()) {
      const pattern = `%${params.q.trim().toLowerCase()}%`;
      where.push(
        '(LOWER(i.value) LIKE ? OR LOWER(i.defanged_value) LIKE ? OR LOWER(i.summary) LIKE ?)'
      );
      args.push(pattern, pattern, pattern);
    }
    if (params.type && VALID_TYPES.has(params.type.toUpperCase())) {
      where.push('i.type = ?');
      args.push(params.type.toUpperCase());
    }
    if (params.verdict && VALID_VERDICTS.has(params.verdict.toUpperCase())) {
      where.push('i.verdict = ?');
      args.push(params.verdict.toUpperCase());
    }
    if (params.tag && params.tag.trim()) {
      where.push(
        'EXISTS (SELECT 1 FROM ioc_tags it INNER JOIN tags t ON t.id = it.tag_id WHERE it.ioc_id = i.id AND LOWER(t.name) = ?)'
      );
      args.push(params.tag.trim().toLowerCase());
    }
    if (params.entityId && Number.isFinite(params.entityId)) {
      where.push('EXISTS (SELECT 1 FROM ioc_relations r WHERE r.ioc_id = i.id AND r.entity_id = ?)');
      args.push(params.entityId);
    }
    if (params.mitre && params.mitre.trim()) {
      where.push(
        'EXISTS (SELECT 1 FROM ioc_mitre im WHERE im.ioc_id = i.id AND UPPER(im.technique_id) = ?)'
      );
      args.push(params.mitre.trim().toUpperCase());
    }
    if (params.source && params.source.trim()) {
      const cleanSource = params.source.trim().toUpperCase().replace(/[^A-Z0-9_]/g, '');
      if (this.db.dialect === 'postgres') {
        where.push(
          "EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(i.source_results_json) = 'array' THEN i.source_results_json ELSE '[]'::jsonb END) elem WHERE elem->>'source' = ?)"
        );
        args.push(cleanSource);
      } else {
        where.push('i.source_results_json LIKE ?');
        args.push(`%"source":"${cleanSource}"%`);
      }
    }
    if (params.from && params.from.trim()) {
      where.push('i.updated_at >= ?');
      args.push(params.from.trim());
    }
    if (params.to && params.to.trim()) {
      where.push('i.updated_at <= ?');
      args.push(params.to.trim());
    }

    const whereSql = where.join(' AND ');
    const orderBy = SORT_ALLOWLIST[params.sort ?? 'updated_desc'] ?? SORT_ALLOWLIST.updated_desc;

    const countRow = await this.db.get<{ cnt: number | string }>(
      `SELECT COUNT(*) AS cnt FROM iocs i WHERE ${whereSql}`,
      args
    );
    const total = Number(countRow?.cnt ?? 0);

    const offset = (params.page - 1) * params.size;
    const rows = await this.db.all<any>(
      `SELECT i.* FROM iocs i WHERE ${whereSql} ORDER BY ${orderBy} LIMIT ? OFFSET ?`,
      [...args, params.size, offset]
    );

    return { rows: rows.map(normalizeIocRow), total };
  }

  async isWatched(userId: number, iocId: number): Promise<boolean> {
    return Boolean(
      await this.db.get('SELECT 1 FROM watchlist WHERE user_id = ? AND ioc_id = ?', [userId, iocId])
    );
  }

  async getScoreHistory(iocId: number): Promise<ScoreSnapshotRow[]> {
    const rows = await this.db.all<any>(
      `SELECT id, risk_score, verdict, sources_summary, breakdown_json, recorded_at
       FROM ioc_score_snapshots
       WHERE ioc_id = ?
       ORDER BY recorded_at ASC, id ASC`,
      [iocId]
    );
    return rows.map((r) => ({
      id: Number(r.id),
      risk_score: r.risk_score === null || r.risk_score === undefined ? null : Number(r.risk_score),
      verdict: r.verdict,
      sources_summary: r.sources_summary,
      breakdown_json:
        typeof r.breakdown_json === 'string'
          ? r.breakdown_json
          : JSON.stringify(r.breakdown_json ?? []),
      recorded_at: toIsoString(r.recorded_at),
    }));
  }

  async getTags(iocId: number): Promise<TagDto[]> {
    return (await this.loadTagsByIocIds([iocId])).get(iocId) ?? [];
  }

  async getMitre(iocId: number): Promise<MitreDto[]> {
    return (await this.loadMitreByIocIds([iocId])).get(iocId) ?? [];
  }

  async getRelations(iocId: number): Promise<RelationDto[]> {
    return (await this.loadRelationsByIocIds([iocId])).get(iocId) ?? [];
  }

  async loadTagsByIocIds(ids: number[]): Promise<Map<number, TagDto[]>> {
    const result = new Map<number, TagDto[]>();
    const unique = uniquePositiveIds(ids);
    if (unique.length === 0) return result;

    for (const chunk of chunkItems(unique, MAX_BIND_CHUNK)) {
      const placeholders = chunk.map(() => '?').join(', ');
      const rows = await this.db.all<{ ioc_id: number | string; id: number | string; name: string }>(
        `SELECT it.ioc_id, t.id, t.name
         FROM tags t
         INNER JOIN ioc_tags it ON it.tag_id = t.id
         WHERE it.ioc_id IN (${placeholders})
         ORDER BY t.name ASC`,
        chunk
      );
      for (const row of rows) {
        appendToMapArray(result, Number(row.ioc_id), { id: Number(row.id), name: row.name });
      }
    }
    return result;
  }

  async loadMitreByIocIds(ids: number[]): Promise<Map<number, MitreDto[]>> {
    const result = new Map<number, MitreDto[]>();
    const unique = uniquePositiveIds(ids);
    if (unique.length === 0) return result;

    for (const chunk of chunkItems(unique, MAX_BIND_CHUNK)) {
      const placeholders = chunk.map(() => '?').join(', ');
      const rows = await this.db.all<{
        ioc_id: number | string;
        id: string;
        name: string;
        tactic: string;
        description: string;
      }>(
        `SELECT im.ioc_id, m.id, m.name, m.tactic, m.description
         FROM mitre_techniques m
         INNER JOIN ioc_mitre im ON im.technique_id = m.id
         WHERE im.ioc_id IN (${placeholders})
         ORDER BY m.id ASC`,
        chunk
      );
      for (const row of rows) {
        appendToMapArray(result, Number(row.ioc_id), {
          id: row.id,
          name: row.name,
          tactic: row.tactic,
          description: row.description,
        });
      }
    }
    return result;
  }

  async loadRelationsByIocIds(ids: number[]): Promise<Map<number, RelationDto[]>> {
    const result = new Map<number, RelationDto[]>();
    const unique = uniquePositiveIds(ids);
    if (unique.length === 0) return result;

    for (const chunk of chunkItems(unique, MAX_BIND_CHUNK)) {
      const placeholders = chunk.map(() => '?').join(', ');
      const rows = await this.db.all<any>(
        `SELECT r.ioc_id, r.id, r.entity_id AS "entityId", e.name AS "entityName", e.type AS "entityType",
                r.relation_type AS "relationType", r.confidence, r.source
         FROM ioc_relations r
         INNER JOIN entities e ON e.id = r.entity_id
         WHERE r.ioc_id IN (${placeholders})
         ORDER BY r.id ASC`,
        chunk
      );
      for (const row of rows) {
        appendToMapArray(result, Number(row.ioc_id), {
          id: Number(row.id),
          entityId: Number(row.entityId),
          entityName: row.entityName,
          entityType: row.entityType,
          relationType: row.relationType,
          confidence: row.confidence,
          source: row.source,
        });
      }
    }
    return result;
  }

  async loadPeerIocsByEntityIds(
    entityIds: number[],
    excludeIocId: number,
    limitPerEntity = 12
  ): Promise<Map<number, PeerIocRow[]>> {
    const result = new Map<number, PeerIocRow[]>();
    const unique = uniquePositiveIds(entityIds);
    if (unique.length === 0) return result;

    const entityChunkSize = MAX_BIND_CHUNK - 2;
    for (const chunk of chunkItems(unique, entityChunkSize)) {
      const placeholders = chunk.map(() => '?').join(', ');
      const rows = await this.db.all<any>(
        `SELECT entity_id, id, defanged_value, verdict, risk_score, relation_type
         FROM (
           SELECT r.entity_id, i.id, i.defanged_value, i.verdict, i.risk_score, r.relation_type,
                  ROW_NUMBER() OVER (PARTITION BY r.entity_id ORDER BY r.id ASC) AS rn
           FROM ioc_relations r
           INNER JOIN iocs i ON i.id = r.ioc_id
           WHERE r.entity_id IN (${placeholders}) AND i.id != ?
         ) ranked
         WHERE rn <= ?
         ORDER BY entity_id ASC, rn ASC`,
        [...chunk, excludeIocId, limitPerEntity]
      );
      for (const row of rows) {
        const entityId = Number(row.entity_id);
        appendToMapArray(result, entityId, {
          entity_id: entityId,
          id: Number(row.id),
          defanged_value: row.defanged_value,
          verdict: row.verdict,
          risk_score:
            row.risk_score === null || row.risk_score === undefined ? null : Number(row.risk_score),
          relation_type: row.relation_type,
        });
      }
    }
    return result;
  }

  async create(input: IocCreateInput): Promise<number> {
    const inserted = await this.db.run(
      `INSERT INTO iocs
       (value, defanged_value, type, risk_score, verdict, confidence, has_any_verdict, summary, data_mode,
        sources_responded, sources_total, source_results_json, score_breakdown_json, first_seen, last_seen, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        input.value,
        input.defangedValue,
        input.type,
        input.riskScore,
        input.verdict,
        input.confidence,
        input.hasAnyVerdict,
        input.summary,
        input.dataMode,
        input.sourcesResponded,
        input.sourcesTotal,
        input.sourceResultsJson,
        input.scoreBreakdownJson,
        input.now,
        input.now,
        input.now,
        input.now,
      ]
    );
    return inserted.lastInsertRowid;
  }

  async update(iocId: number, input: IocWriteInput): Promise<void> {
    await this.db.run(
      `UPDATE iocs
       SET defanged_value = ?, risk_score = ?, verdict = ?, confidence = ?, has_any_verdict = ?,
           summary = ?, data_mode = ?, sources_responded = ?, sources_total = ?,
           source_results_json = ?, score_breakdown_json = ?, last_seen = ?, updated_at = ?
       WHERE id = ?`,
      [
        input.defangedValue,
        input.riskScore,
        input.verdict,
        input.confidence,
        input.hasAnyVerdict,
        input.summary,
        input.dataMode,
        input.sourcesResponded,
        input.sourcesTotal,
        input.sourceResultsJson,
        input.scoreBreakdownJson,
        input.now,
        input.now,
        iocId,
      ]
    );
  }

  async insertScoreSnapshot(input: ScoreSnapshotCreateInput): Promise<void> {
    await this.db.run(
      `INSERT INTO ioc_score_snapshots (ioc_id, risk_score, verdict, sources_summary, breakdown_json, recorded_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [
        input.iocId,
        input.riskScore,
        input.verdict,
        input.sourcesSummary,
        input.breakdownJson,
        input.recordedAt,
      ]
    );
  }

  async recordLookupHistory(input: LookupHistoryCreateInput): Promise<void> {
    await this.db.run(
      `INSERT INTO lookup_history (user_id, ioc_id, query_value, ioc_type, verdict, risk_score, cache_hit, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        input.userId,
        input.iocId,
        input.queryValue,
        input.iocType,
        input.verdict,
        input.riskScore,
        input.cacheHit,
        input.createdAt,
      ]
    );
  }

  async ensureTag(name: string): Promise<TagDto | undefined> {
    await this.db.run('INSERT OR IGNORE INTO tags (name) VALUES (?)', [name]);
    const row = await this.db.get<{ id: number | string; name: string }>(
      'SELECT id, name FROM tags WHERE name = ?',
      [name]
    );
    return row ? { id: Number(row.id), name: row.name } : undefined;
  }

  async attachTag(iocId: number, tagId: number): Promise<void> {
    await this.db.run('INSERT OR IGNORE INTO ioc_tags (ioc_id, tag_id) VALUES (?, ?)', [
      iocId,
      tagId,
    ]);
  }

  async detachTag(iocId: number, tagId: number): Promise<void> {
    await this.db.run('DELETE FROM ioc_tags WHERE ioc_id = ? AND tag_id = ?', [iocId, tagId]);
  }

  async mitreExists(techniqueId: string): Promise<boolean> {
    return Boolean(await this.db.get('SELECT id FROM mitre_techniques WHERE id = ?', [techniqueId]));
  }

  async attachMitre(iocId: number, techniqueId: string): Promise<void> {
    await this.db.run('INSERT OR IGNORE INTO ioc_mitre (ioc_id, technique_id) VALUES (?, ?)', [
      iocId,
      techniqueId,
    ]);
  }

  async detachMitre(iocId: number, techniqueId: string): Promise<void> {
    await this.db.run('DELETE FROM ioc_mitre WHERE ioc_id = ? AND technique_id = ?', [
      iocId,
      techniqueId,
    ]);
  }

  async entityExists(entityId: number): Promise<boolean> {
    return Boolean(await this.db.get('SELECT id FROM entities WHERE id = ?', [entityId]));
  }

  async attachRelation(
    iocId: number,
    entityId: number,
    relationType: string,
    confidence: string,
    source: string,
    createdAt: string
  ): Promise<void> {
    await this.db.run(
      `INSERT OR IGNORE INTO ioc_relations (ioc_id, entity_id, relation_type, confidence, source, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [iocId, entityId, relationType, confidence, source, createdAt]
    );
  }

  async detachRelation(iocId: number, relId: number): Promise<void> {
    await this.db.run('DELETE FROM ioc_relations WHERE ioc_id = ? AND id = ?', [iocId, relId]);
  }
}
