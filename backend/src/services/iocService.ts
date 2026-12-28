import { AppConfig } from '../config/env';
import { CacheAdapter } from '../adapters/cache';
import { DbClient } from '../db/types';
import { IocType, normalizeIoc } from '../security/iocNormalizer';
import { sanitizeTagName } from '../security/sanitizer';
import { AppError, buildPageResponse } from '../utils/errors';
import { queryAllSources, SourceConfigRow } from './connectors';
import { computeRiskScore, ScoreBreakdownItem, SourceResult } from './riskScoring';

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

export interface IocSummaryDto {
  id: number;
  value: string;
  defangedValue: string;
  type: IocType;
  riskScore: number | null;
  verdict: string;
  confidence: string;
  hasAnyVerdict: boolean;
  summary: string;
  dataMode: string;
  sourcesResponded: number;
  sourcesTotal: number;
  firstSeen: string;
  lastSeen: string;
  updatedAt: string;
  tags: TagDto[];
}

export interface IocDetailDto extends IocSummaryDto {
  cacheHit: boolean;
  sourceResults: SourceResult[];
  scoreBreakdown: ScoreBreakdownItem[];
  mitreTechniques: MitreDto[];
  relations: RelationDto[];
  isWatched: boolean;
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

const SORT_ALLOWLIST: Record<string, string> = {
  updated_desc: 'i.updated_at DESC, i.id DESC',
  score_desc: 'COALESCE(i.risk_score, -1) DESC, i.updated_at DESC',
  score_asc: 'CASE WHEN i.risk_score IS NULL THEN 1 ELSE 0 END ASC, i.risk_score ASC, i.updated_at DESC',
  created_desc: 'i.created_at DESC, i.id DESC',
};

function safeParseJson<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export class IocService {
  constructor(
    private readonly db: DbClient,
    private readonly cache: CacheAdapter,
    private readonly config: AppConfig
  ) {}

  getSources(): SourceConfigRow[] {
    return this.db.all<SourceConfigRow>('SELECT * FROM source_configs ORDER BY id ASC');
  }

  getTags(iocId: number): TagDto[] {
    return this.db.all<TagDto>(
      `SELECT t.id, t.name
       FROM tags t
       INNER JOIN ioc_tags it ON it.tag_id = t.id
       WHERE it.ioc_id = ?
       ORDER BY t.name ASC`,
      [iocId]
    );
  }

  getMitre(iocId: number): MitreDto[] {
    return this.db.all<MitreDto>(
      `SELECT m.id, m.name, m.tactic, m.description
       FROM mitre_techniques m
       INNER JOIN ioc_mitre im ON im.technique_id = m.id
       WHERE im.ioc_id = ?
       ORDER BY m.id ASC`,
      [iocId]
    );
  }

  getRelations(iocId: number): RelationDto[] {
    return this.db.all<RelationDto>(
      `SELECT r.id, r.entity_id AS entityId, e.name AS entityName, e.type AS entityType,
              r.relation_type AS relationType, r.confidence, r.source
       FROM ioc_relations r
       INNER JOIN entities e ON e.id = r.entity_id
       WHERE r.ioc_id = ?
       ORDER BY r.id ASC`,
      [iocId]
    );
  }

  toSummary(row: IocRow): IocSummaryDto {
    return {
      id: row.id,
      value: row.value,
      defangedValue: row.defanged_value,
      type: row.type,
      riskScore: row.risk_score === null || row.risk_score === undefined ? null : Number(row.risk_score),
      verdict: row.verdict,
      confidence: row.confidence,
      hasAnyVerdict: row.has_any_verdict === 1,
      summary: row.summary,
      dataMode: row.data_mode,
      sourcesResponded: row.sources_responded,
      sourcesTotal: row.sources_total,
      firstSeen: row.first_seen,
      lastSeen: row.last_seen,
      updatedAt: row.updated_at,
      tags: this.getTags(row.id),
    };
  }

  getById(iocId: number, userId?: number, cacheHit = false): IocDetailDto {
    const row = this.db.get<IocRow>('SELECT * FROM iocs WHERE id = ?', [iocId]);
    if (!row) {
      throw new AppError(404, 'IOC_NOT_FOUND', `Không tìm thấy IOC #${iocId}.`);
    }
    const isWatched = userId
      ? Boolean(
          this.db.get('SELECT 1 FROM watchlist WHERE user_id = ? AND ioc_id = ?', [userId, iocId])
        )
      : false;
    return {
      ...this.toSummary(row),
      cacheHit,
      sourceResults: safeParseJson<SourceResult[]>(row.source_results_json, []),
      scoreBreakdown: safeParseJson<ScoreBreakdownItem[]>(row.score_breakdown_json, []),
      mitreTechniques: this.getMitre(row.id),
      relations: this.getRelations(row.id),
      isWatched,
    };
  }

  async lookup(
    rawValue: string,
    options: { refresh?: boolean; userId?: number; recordHistory?: boolean } = {}
  ): Promise<IocDetailDto> {
    const norm = normalizeIoc(rawValue, { allowPrivate: false });
    const cacheKey = `ioc:${norm.type}:${norm.normalized}`;
    const refresh = options.refresh === true;

    let cacheHit = false;
    let iocId: number | null = null;

    if (!refresh) {
      const cached = this.cache.get<{ iocId: number }>(cacheKey);
      if (cached) {
        const exists = this.db.get<IocRow>('SELECT * FROM iocs WHERE id = ?', [cached.iocId]);
        if (exists) {
          cacheHit = true;
          iocId = exists.id;
        }
      }
    }

    if (!cacheHit) {
      const sources = this.getSources();
      const weights: Record<string, number> = {};
      let minTtl = 3600;
      let anyLive = false;
      for (const s of sources) {
        weights[s.id] = s.weight;
        if (s.enabled === 1) {
          minTtl = Math.min(minTtl, s.cache_ttl_sec || 3600);
          if (s.mode === 'LIVE') anyLive = true;
        }
      }

      const sourceResults = await queryAllSources(sources, this.config, norm.normalized, norm.type);
      const scored = computeRiskScore(sourceResults, weights);
      const now = new Date().toISOString();
      const dataMode = anyLive ? 'LIVE' : 'MOCK';

      const existing = this.db.get<IocRow>(
        'SELECT * FROM iocs WHERE value = ? AND type = ?',
        [norm.normalized, norm.type]
      );

      if (existing) {
        this.db.run(
          `UPDATE iocs
           SET defanged_value = ?, risk_score = ?, verdict = ?, confidence = ?, has_any_verdict = ?,
               summary = ?, data_mode = ?, sources_responded = ?, sources_total = ?,
               source_results_json = ?, score_breakdown_json = ?, last_seen = ?, updated_at = ?
           WHERE id = ?`,
          [
            norm.defanged,
            scored.riskScore,
            scored.verdict,
            scored.confidence,
            scored.hasAnyVerdict ? 1 : 0,
            scored.summary,
            dataMode,
            scored.sourcesResponded,
            scored.sourcesTotal,
            JSON.stringify(sourceResults),
            JSON.stringify(scored.scoreBreakdown),
            now,
            now,
            existing.id,
          ]
        );
        iocId = existing.id;

        if (existing.risk_score !== scored.riskScore || existing.verdict !== scored.verdict) {
          this.db.run(
            `INSERT INTO ioc_score_snapshots (ioc_id, risk_score, verdict, sources_summary, breakdown_json, recorded_at)
             VALUES (?, ?, ?, ?, ?, ?)`,
            [
              iocId,
              scored.riskScore,
              scored.verdict,
              `${scored.sourcesResponded}/${scored.sourcesTotal} sources`,
              JSON.stringify(scored.scoreBreakdown),
              now,
            ]
          );
        }
      } else {
        const inserted = this.db.run(
          `INSERT INTO iocs
           (value, defanged_value, type, risk_score, verdict, confidence, has_any_verdict, summary, data_mode,
            sources_responded, sources_total, source_results_json, score_breakdown_json, first_seen, last_seen, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            norm.normalized,
            norm.defanged,
            norm.type,
            scored.riskScore,
            scored.verdict,
            scored.confidence,
            scored.hasAnyVerdict ? 1 : 0,
            scored.summary,
            dataMode,
            scored.sourcesResponded,
            scored.sourcesTotal,
            JSON.stringify(sourceResults),
            JSON.stringify(scored.scoreBreakdown),
            now,
            now,
            now,
            now,
          ]
        );
        iocId = inserted.lastInsertRowid;

        this.db.run(
          `INSERT INTO ioc_score_snapshots (ioc_id, risk_score, verdict, sources_summary, breakdown_json, recorded_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
          [
            iocId,
            scored.riskScore,
            scored.verdict,
            `${scored.sourcesResponded}/${scored.sourcesTotal} sources`,
            JSON.stringify(scored.scoreBreakdown),
            now,
          ]
        );
      }

      // Only cache when we got healthy responses (avoid caching total outages for long)
      const cacheTtl = scored.hasAnyVerdict ? Math.max(60, minTtl) : 120;
      this.cache.set(cacheKey, { iocId }, cacheTtl);
    }

    const detail = this.getById(iocId!, options.userId, cacheHit);

    if (options.recordHistory !== false && options.userId) {
      this.db.run(
        `INSERT INTO lookup_history (user_id, ioc_id, query_value, ioc_type, verdict, risk_score, cache_hit, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          options.userId,
          detail.id,
          norm.raw,
          detail.type,
          detail.verdict,
          detail.riskScore,
          cacheHit ? 1 : 0,
          new Date().toISOString(),
        ]
      );
    }

    // Mark cached flag on returned source results when serving from cache
    if (cacheHit) {
      detail.sourceResults = detail.sourceResults.map((s) => ({ ...s, cached: true }));
    }

    return detail;
  }

  list(params: IocQueryParams) {
    const where: string[] = ['1=1'];
    const args: unknown[] = [];

    if (params.q && params.q.trim()) {
      const pattern = `%${params.q.trim().toLowerCase()}%`;
      where.push('(LOWER(i.value) LIKE ? OR LOWER(i.defanged_value) LIKE ? OR LOWER(i.summary) LIKE ?)');
      args.push(pattern, pattern, pattern);
    }
    if (params.type && ['IPV4', 'IPV6', 'DOMAIN', 'URL', 'MD5', 'SHA1', 'SHA256'].includes(params.type.toUpperCase())) {
      where.push('i.type = ?');
      args.push(params.type.toUpperCase());
    }
    if (params.verdict && ['MALICIOUS', 'SUSPICIOUS', 'BENIGN', 'UNKNOWN'].includes(params.verdict.toUpperCase())) {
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
      where.push('EXISTS (SELECT 1 FROM ioc_mitre im WHERE im.ioc_id = i.id AND UPPER(im.technique_id) = ?)');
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

    const totalRow = this.db.get<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM iocs i WHERE ${whereSql}`, args);
    const total = totalRow?.cnt ?? 0;

    const offset = (params.page - 1) * params.size;
    const rows = this.db.all<IocRow>(
      `SELECT i.* FROM iocs i WHERE ${whereSql} ORDER BY ${orderBy} LIMIT ? OFFSET ?`,
      [...args, params.size, offset]
    );

    return buildPageResponse(
      rows.map((r) => this.toSummary(r)),
      params.page,
      params.size,
      total
    );
  }

  getScoreHistory(iocId: number) {
    this.ensureExists(iocId);
    const rows = this.db.all<{
      id: number;
      risk_score: number | null;
      verdict: string;
      sources_summary: string;
      breakdown_json: string;
      recorded_at: string;
    }>(
      `SELECT id, risk_score, verdict, sources_summary, breakdown_json, recorded_at
       FROM ioc_score_snapshots
       WHERE ioc_id = ?
       ORDER BY recorded_at ASC, id ASC`,
      [iocId]
    );
    return rows.map((r) => ({
      id: r.id,
      riskScore: r.risk_score === null ? null : Number(r.risk_score),
      verdict: r.verdict,
      sourcesSummary: r.sources_summary,
      breakdown: safeParseJson<ScoreBreakdownItem[]>(r.breakdown_json, []),
      recordedAt: r.recorded_at,
    }));
  }

  addTag(iocId: number, rawName: string): TagDto[] {
    this.ensureExists(iocId);
    const name = sanitizeTagName(rawName);
    if (!name) {
      throw new AppError(400, 'INVALID_TAG', 'Tên tag không hợp lệ.');
    }
    this.db.run('INSERT OR IGNORE INTO tags (name) VALUES (?)', [name]);
    const tag = this.db.get<TagDto>('SELECT id, name FROM tags WHERE name = ?', [name]);
    if (tag) {
      this.db.run('INSERT OR IGNORE INTO ioc_tags (ioc_id, tag_id) VALUES (?, ?)', [iocId, tag.id]);
    }
    return this.getTags(iocId);
  }

  removeTag(iocId: number, tagId: number): TagDto[] {
    this.ensureExists(iocId);
    this.db.run('DELETE FROM ioc_tags WHERE ioc_id = ? AND tag_id = ?', [iocId, tagId]);
    return this.getTags(iocId);
  }

  addMitre(iocId: number, techniqueId: string): MitreDto[] {
    this.ensureExists(iocId);
    const tid = (techniqueId || '').trim().toUpperCase();
    const tech = this.db.get<MitreDto>('SELECT id FROM mitre_techniques WHERE id = ?', [tid]);
    if (!tech) {
      throw new AppError(404, 'MITRE_NOT_FOUND', `Không tìm thấy kỹ thuật MITRE ATT&CK "${tid}".`);
    }
    this.db.run('INSERT OR IGNORE INTO ioc_mitre (ioc_id, technique_id) VALUES (?, ?)', [iocId, tid]);
    return this.getMitre(iocId);
  }

  removeMitre(iocId: number, techniqueId: string): MitreDto[] {
    this.ensureExists(iocId);
    this.db.run('DELETE FROM ioc_mitre WHERE ioc_id = ? AND technique_id = ?', [
      iocId,
      techniqueId.trim().toUpperCase(),
    ]);
    return this.getMitre(iocId);
  }

  addRelation(
    iocId: number,
    entityId: number,
    relationType: string,
    confidence = 'MEDIUM',
    source = 'Analyst'
  ): RelationDto[] {
    this.ensureExists(iocId);
    const entity = this.db.get('SELECT id FROM entities WHERE id = ?', [entityId]);
    if (!entity) {
      throw new AppError(404, 'ENTITY_NOT_FOUND', `Không tìm thấy thực thể #${entityId}.`);
    }
    const cleanType = (relationType || 'associated_with').trim().toLowerCase().slice(0, 40);
    const cleanConf = ['HIGH', 'MEDIUM', 'LOW'].includes(confidence.toUpperCase())
      ? confidence.toUpperCase()
      : 'MEDIUM';
    const cleanSource = (source || 'Analyst').trim().slice(0, 60);
    this.db.run(
      `INSERT OR IGNORE INTO ioc_relations (ioc_id, entity_id, relation_type, confidence, source, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [iocId, entityId, cleanType, cleanConf, cleanSource, new Date().toISOString()]
    );
    return this.getRelations(iocId);
  }

  removeRelation(iocId: number, relId: number): RelationDto[] {
    this.ensureExists(iocId);
    this.db.run('DELETE FROM ioc_relations WHERE ioc_id = ? AND id = ?', [iocId, relId]);
    return this.getRelations(iocId);
  }

  buildGraph(iocId: number, rawDepth: unknown, rawMaxNodes: unknown) {
    const root = this.db.get<IocRow>('SELECT * FROM iocs WHERE id = ?', [iocId]);
    if (!root) {
      throw new AppError(404, 'IOC_NOT_FOUND', `Không tìm thấy IOC #${iocId}.`);
    }

    const parsedDepth = Number(rawDepth);
    const appliedDepth = Math.max(1, Math.min(2, Number.isFinite(parsedDepth) ? Math.floor(parsedDepth) : 1));

    const parsedMax = Number(rawMaxNodes);
    const appliedMaxNodes = Math.max(10, Math.min(50, Number.isFinite(parsedMax) ? Math.floor(parsedMax) : 50));

    interface GraphNode {
      id: string;
      label: string;
      type: 'IOC' | 'MALWARE' | 'CAMPAIGN' | 'ACTOR' | 'MITRE';
      verdict?: string;
      riskScore?: number | null;
      iocId?: number;
      entityId?: number;
      mitreId?: string;
    }
    interface GraphEdge {
      id: string;
      source: string;
      target: string;
      label: string;
    }

    const nodes = new Map<string, GraphNode>();
    const edges = new Map<string, GraphEdge>();
    let truncated = false;

    const addNode = (node: GraphNode): boolean => {
      if (nodes.has(node.id)) return true;
      if (nodes.size >= appliedMaxNodes) {
        truncated = true;
        return false;
      }
      nodes.set(node.id, node);
      return true;
    };

    const addEdge = (source: string, target: string, label: string) => {
      if (!nodes.has(source) || !nodes.has(target)) return;
      const eid = `${source}->${target}:${label}`;
      if (!edges.has(eid)) {
        edges.set(eid, { id: eid, source, target, label });
      }
    };

    const rootNodeId = `ioc:${root.id}`;
    addNode({
      id: rootNodeId,
      label: root.defanged_value,
      type: 'IOC',
      verdict: root.verdict,
      riskScore: root.risk_score,
      iocId: root.id,
    });

    const expandIoc = (currIocId: number, currentDepth: number) => {
      const iocNodeId = `ioc:${currIocId}`;
      const rels = this.getRelations(currIocId);
      for (const r of rels) {
        const entityNodeId = `entity:${r.entityId}`;
        if (!addNode({ id: entityNodeId, label: r.entityName, type: r.entityType, entityId: r.entityId })) {
          continue;
        }
        addEdge(iocNodeId, entityNodeId, r.relationType);

        if (currentDepth < appliedDepth) {
          const peerIocs = this.db.all<{
            id: number;
            defanged_value: string;
            verdict: string;
            risk_score: number | null;
            relation_type: string;
          }>(
            `SELECT i.id, i.defanged_value, i.verdict, i.risk_score, r.relation_type
             FROM ioc_relations r
             INNER JOIN iocs i ON i.id = r.ioc_id
             WHERE r.entity_id = ? AND i.id != ?
             LIMIT 12`,
            [r.entityId, currIocId]
          );
          for (const p of peerIocs) {
            const pNodeId = `ioc:${p.id}`;
            if (!addNode({ id: pNodeId, label: p.defanged_value, type: 'IOC', verdict: p.verdict, riskScore: p.risk_score, iocId: p.id })) {
              break;
            }
            addEdge(entityNodeId, pNodeId, p.relation_type);
          }
        }
      }

      const mitres = this.getMitre(currIocId);
      for (const m of mitres) {
        const mNodeId = `mitre:${m.id}`;
        if (!addNode({ id: mNodeId, label: `${m.id} ${m.name}`, type: 'MITRE', mitreId: m.id })) {
          continue;
        }
        addEdge(iocNodeId, mNodeId, 'uses_technique');
      }
    };

    expandIoc(root.id, 1);

    return {
      nodes: Array.from(nodes.values()),
      edges: Array.from(edges.values()),
      truncated,
      appliedDepth,
      appliedMaxNodes,
    };
  }

  ensureExists(iocId: number): IocRow {
    const row = this.db.get<IocRow>('SELECT * FROM iocs WHERE id = ?', [iocId]);
    if (!row) {
      throw new AppError(404, 'IOC_NOT_FOUND', `Không tìm thấy IOC #${iocId}.`);
    }
    return row;
  }
}
