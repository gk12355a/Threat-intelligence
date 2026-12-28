import { QueryExecutor } from '../db/types';
import { IocType } from '../security/iocNormalizer';
import { SourceConfigRow } from '../services/connectors';

export interface IocRow {
  id: number;
  value: string;
  defanged_value: string;
  type: IocType;
  risk_score: number | null;
  verdict: string;
  confidence: string;
  has_any_verdict: number;
  summary: string;
  data_mode: string;
  sources_responded: number;
  sources_total: number;
  source_results_json: string;
  score_breakdown_json: string;
  first_seen: string;
  last_seen: string;
  created_at: string;
  updated_at: string;
}

export interface TagDto {
  id: number;
  name: string;
}

export interface MitreDto {
  id: string;
  name: string;
  tactic: string;
  description: string;
}

export interface RelationDto {
  id: number;
  entityId: number;
  entityName: string;
  entityType: 'MALWARE' | 'CAMPAIGN' | 'ACTOR';
  relationType: string;
  confidence: string;
  source: string;
}

export interface PeerIocRow {
  entity_id: number;
  id: number;
  defanged_value: string;
  verdict: string;
  risk_score: number | null;
  relation_type: string;
}

export interface ScoreSnapshotRow {
  id: number;
  risk_score: number | null;
  verdict: string;
  sources_summary: string;
  breakdown_json: string;
  recorded_at: string;
}

export interface IocQueryParams {
  page: number;
  size: number;
  sort?: string;
  q?: string;
  type?: string;
  verdict?: string;
  tag?: string;
  entityId?: number;
  mitre?: string;
  source?: string;
  from?: string;
  to?: string;
}

export interface IocWriteInput {
  defangedValue: string;
  riskScore: number | null;
  verdict: string;
  confidence: string;
  hasAnyVerdict: boolean;
  summary: string;
  dataMode: string;
  sourcesResponded: number;
  sourcesTotal: number;
  sourceResultsJson: string;
  scoreBreakdownJson: string;
  now: string;
}

export interface IocCreateInput extends IocWriteInput {
  value: string;
  type: IocType;
}

export interface ScoreSnapshotCreateInput {
  iocId: number;
  riskScore: number | null;
  verdict: string;
  sourcesSummary: string;
  breakdownJson: string;
  recordedAt: string;
}

export interface LookupHistoryCreateInput {
  userId: number;
  iocId: number;
  queryValue: string;
  iocType: IocType;
  verdict: string;
  riskScore: number | null;
  cacheHit: boolean;
  createdAt: string;
}

export interface IocRepository {
  getSources(): SourceConfigRow[];
  findById(iocId: number): IocRow | undefined;
  findByValueAndType(value: string, type: IocType): IocRow | undefined;
  list(params: IocQueryParams): { rows: IocRow[]; total: number };
  isWatched(userId: number, iocId: number): boolean;
  getScoreHistory(iocId: number): ScoreSnapshotRow[];

  getTags(iocId: number): TagDto[];
  getMitre(iocId: number): MitreDto[];
  getRelations(iocId: number): RelationDto[];

  loadTagsByIocIds(ids: number[]): Map<number, TagDto[]>;
  loadMitreByIocIds(ids: number[]): Map<number, MitreDto[]>;
  loadRelationsByIocIds(ids: number[]): Map<number, RelationDto[]>;
  loadPeerIocsByEntityIds(
    entityIds: number[],
    excludeIocId: number,
    limitPerEntity?: number
  ): Map<number, PeerIocRow[]>;

  create(input: IocCreateInput): number;
  update(iocId: number, input: IocWriteInput): void;
  insertScoreSnapshot(input: ScoreSnapshotCreateInput): void;
  recordLookupHistory(input: LookupHistoryCreateInput): void;

  ensureTag(name: string): TagDto | undefined;
  attachTag(iocId: number, tagId: number): void;
  detachTag(iocId: number, tagId: number): void;

  mitreExists(techniqueId: string): boolean;
  attachMitre(iocId: number, techniqueId: string): void;
  detachMitre(iocId: number, techniqueId: string): void;

  entityExists(entityId: number): boolean;
  attachRelation(
    iocId: number,
    entityId: number,
    relationType: string,
    confidence: string,
    source: string,
    createdAt: string
  ): void;
  detachRelation(iocId: number, relId: number): void;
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

export class SqliteIocRepository implements IocRepository {
  constructor(private readonly db: QueryExecutor) {}

  getSources(): SourceConfigRow[] {
    return this.db.all<SourceConfigRow>('SELECT * FROM source_configs ORDER BY id ASC');
  }

  findById(iocId: number): IocRow | undefined {
    return this.db.get<IocRow>('SELECT * FROM iocs WHERE id = ?', [iocId]);
  }

  findByValueAndType(value: string, type: IocType): IocRow | undefined {
    return this.db.get<IocRow>('SELECT * FROM iocs WHERE value = ? AND type = ?', [value, type]);
  }

  list(params: IocQueryParams): { rows: IocRow[]; total: number } {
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
      const srcPattern = `%"source":"${params.source.trim().toUpperCase().replace(/[^A-Z0-9_]/g, '')}"%`;
      where.push('i.source_results_json LIKE ?');
      args.push(srcPattern);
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

    const total =
      this.db.get<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM iocs i WHERE ${whereSql}`, args)
        ?.cnt ?? 0;

    const offset = (params.page - 1) * params.size;
    const rows = this.db.all<IocRow>(
      `SELECT i.* FROM iocs i WHERE ${whereSql} ORDER BY ${orderBy} LIMIT ? OFFSET ?`,
      [...args, params.size, offset]
    );

    return { rows, total };
  }

  isWatched(userId: number, iocId: number): boolean {
    return Boolean(
      this.db.get('SELECT 1 FROM watchlist WHERE user_id = ? AND ioc_id = ?', [userId, iocId])
    );
  }

  getScoreHistory(iocId: number): ScoreSnapshotRow[] {
    return this.db.all<ScoreSnapshotRow>(
      `SELECT id, risk_score, verdict, sources_summary, breakdown_json, recorded_at
       FROM ioc_score_snapshots
       WHERE ioc_id = ?
       ORDER BY recorded_at ASC, id ASC`,
      [iocId]
    );
  }

  getTags(iocId: number): TagDto[] {
    return this.loadTagsByIocIds([iocId]).get(iocId) ?? [];
  }

  getMitre(iocId: number): MitreDto[] {
    return this.loadMitreByIocIds([iocId]).get(iocId) ?? [];
  }

  getRelations(iocId: number): RelationDto[] {
    return this.loadRelationsByIocIds([iocId]).get(iocId) ?? [];
  }

  loadTagsByIocIds(ids: number[]): Map<number, TagDto[]> {
    const result = new Map<number, TagDto[]>();
    const unique = uniquePositiveIds(ids);
    if (unique.length === 0) return result;

    for (const chunk of chunkItems(unique, MAX_BIND_CHUNK)) {
      const placeholders = chunk.map(() => '?').join(', ');
      const rows = this.db.all<{ ioc_id: number; id: number; name: string }>(
        `SELECT it.ioc_id, t.id, t.name
         FROM tags t
         INNER JOIN ioc_tags it ON it.tag_id = t.id
         WHERE it.ioc_id IN (${placeholders})
         ORDER BY t.name ASC`,
        chunk
      );
      for (const row of rows) {
        appendToMapArray(result, row.ioc_id, { id: row.id, name: row.name });
      }
    }
    return result;
  }

  loadMitreByIocIds(ids: number[]): Map<number, MitreDto[]> {
    const result = new Map<number, MitreDto[]>();
    const unique = uniquePositiveIds(ids);
    if (unique.length === 0) return result;

    for (const chunk of chunkItems(unique, MAX_BIND_CHUNK)) {
      const placeholders = chunk.map(() => '?').join(', ');
      const rows = this.db.all<{
        ioc_id: number;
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
        appendToMapArray(result, row.ioc_id, {
          id: row.id,
          name: row.name,
          tactic: row.tactic,
          description: row.description,
        });
      }
    }
    return result;
  }

  loadRelationsByIocIds(ids: number[]): Map<number, RelationDto[]> {
    const result = new Map<number, RelationDto[]>();
    const unique = uniquePositiveIds(ids);
    if (unique.length === 0) return result;

    for (const chunk of chunkItems(unique, MAX_BIND_CHUNK)) {
      const placeholders = chunk.map(() => '?').join(', ');
      const rows = this.db.all<RelationDto & { ioc_id: number }>(
        `SELECT r.ioc_id, r.id, r.entity_id AS entityId, e.name AS entityName, e.type AS entityType,
                r.relation_type AS relationType, r.confidence, r.source
         FROM ioc_relations r
         INNER JOIN entities e ON e.id = r.entity_id
         WHERE r.ioc_id IN (${placeholders})
         ORDER BY r.id ASC`,
        chunk
      );
      for (const row of rows) {
        appendToMapArray(result, row.ioc_id, {
          id: row.id,
          entityId: row.entityId,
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

  loadPeerIocsByEntityIds(
    entityIds: number[],
    excludeIocId: number,
    limitPerEntity = 12
  ): Map<number, PeerIocRow[]> {
    const result = new Map<number, PeerIocRow[]>();
    const unique = uniquePositiveIds(entityIds);
    if (unique.length === 0) return result;

    // Reserve 2 bind slots for excludeIocId and limitPerEntity
    const entityChunkSize = MAX_BIND_CHUNK - 2;
    for (const chunk of chunkItems(unique, entityChunkSize)) {
      const placeholders = chunk.map(() => '?').join(', ');
      const rows = this.db.all<PeerIocRow>(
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
        appendToMapArray(result, row.entity_id, row);
      }
    }
    return result;
  }

  create(input: IocCreateInput): number {
    const inserted = this.db.run(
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
        input.hasAnyVerdict ? 1 : 0,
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

  update(iocId: number, input: IocWriteInput): void {
    this.db.run(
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
        input.hasAnyVerdict ? 1 : 0,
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

  insertScoreSnapshot(input: ScoreSnapshotCreateInput): void {
    this.db.run(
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

  recordLookupHistory(input: LookupHistoryCreateInput): void {
    this.db.run(
      `INSERT INTO lookup_history (user_id, ioc_id, query_value, ioc_type, verdict, risk_score, cache_hit, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        input.userId,
        input.iocId,
        input.queryValue,
        input.iocType,
        input.verdict,
        input.riskScore,
        input.cacheHit ? 1 : 0,
        input.createdAt,
      ]
    );
  }

  ensureTag(name: string): TagDto | undefined {
    this.db.run('INSERT OR IGNORE INTO tags (name) VALUES (?)', [name]);
    return this.db.get<TagDto>('SELECT id, name FROM tags WHERE name = ?', [name]);
  }

  attachTag(iocId: number, tagId: number): void {
    this.db.run('INSERT OR IGNORE INTO ioc_tags (ioc_id, tag_id) VALUES (?, ?)', [iocId, tagId]);
  }

  detachTag(iocId: number, tagId: number): void {
    this.db.run('DELETE FROM ioc_tags WHERE ioc_id = ? AND tag_id = ?', [iocId, tagId]);
  }

  mitreExists(techniqueId: string): boolean {
    return Boolean(this.db.get('SELECT id FROM mitre_techniques WHERE id = ?', [techniqueId]));
  }

  attachMitre(iocId: number, techniqueId: string): void {
    this.db.run('INSERT OR IGNORE INTO ioc_mitre (ioc_id, technique_id) VALUES (?, ?)', [
      iocId,
      techniqueId,
    ]);
  }

  detachMitre(iocId: number, techniqueId: string): void {
    this.db.run('DELETE FROM ioc_mitre WHERE ioc_id = ? AND technique_id = ?', [iocId, techniqueId]);
  }

  entityExists(entityId: number): boolean {
    return Boolean(this.db.get('SELECT id FROM entities WHERE id = ?', [entityId]));
  }

  attachRelation(
    iocId: number,
    entityId: number,
    relationType: string,
    confidence: string,
    source: string,
    createdAt: string
  ): void {
    this.db.run(
      `INSERT OR IGNORE INTO ioc_relations (ioc_id, entity_id, relation_type, confidence, source, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [iocId, entityId, relationType, confidence, source, createdAt]
    );
  }

  detachRelation(iocId: number, relId: number): void {
    this.db.run('DELETE FROM ioc_relations WHERE ioc_id = ? AND id = ?', [iocId, relId]);
  }
}
