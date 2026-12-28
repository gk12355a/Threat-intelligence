import { AsyncCacheAdapter } from '../adapters/cache/redisCacheAdapter';
import { safeParseJson } from '../adapters/db/types';
import { AppConfig } from '../config/env';
import { AsyncIocRepository } from '../repositories/asyncIocRepository';
import {
  IocQueryParams,
  IocRow,
  MitreDto,
  RelationDto,
  TagDto,
} from '../repositories/iocRepository';
import { IocType, normalizeIoc } from '../security/iocNormalizer';
import { sanitizeTagName } from '../security/sanitizer';
import { AppError, buildPageResponse } from '../utils/errors';
import { queryAllSources, SourceConfigRow } from './connectors';
import { computeRiskScore, ScoreBreakdownItem, SourceResult } from './riskScoring';

export type { IocQueryParams, IocRow, MitreDto, RelationDto, TagDto };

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

export class IocService {
  constructor(
    private readonly repo: AsyncIocRepository,
    private readonly cache: AsyncCacheAdapter,
    private readonly config: AppConfig
  ) {}

  async getSources(): Promise<SourceConfigRow[]> {
    return this.repo.getSources();
  }

  async getTags(iocId: number): Promise<TagDto[]> {
    return this.repo.getTags(iocId);
  }

  async getMitre(iocId: number): Promise<MitreDto[]> {
    return this.repo.getMitre(iocId);
  }

  async getRelations(iocId: number): Promise<RelationDto[]> {
    return this.repo.getRelations(iocId);
  }

  async loadTagsByIocIds(ids: number[]): Promise<Map<number, TagDto[]>> {
    return this.repo.loadTagsByIocIds(ids);
  }

  async loadMitreByIocIds(ids: number[]): Promise<Map<number, MitreDto[]>> {
    return this.repo.loadMitreByIocIds(ids);
  }

  async loadRelationsByIocIds(ids: number[]): Promise<Map<number, RelationDto[]>> {
    return this.repo.loadRelationsByIocIds(ids);
  }

  private mapSummaryRow(row: IocRow, tags: TagDto[]): IocSummaryDto {
    return {
      id: Number(row.id),
      value: row.value,
      defangedValue: row.defanged_value,
      type: row.type,
      riskScore:
        row.risk_score === null || row.risk_score === undefined ? null : Number(row.risk_score),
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
      tags,
    };
  }

  async toSummary(row: IocRow): Promise<IocSummaryDto> {
    return this.mapSummaryRow(row, await this.repo.getTags(Number(row.id)));
  }

  async toSummaries(rows: IocRow[]): Promise<IocSummaryDto[]> {
    if (rows.length === 0) return [];
    const tagsMap = await this.repo.loadTagsByIocIds(rows.map((r) => Number(r.id)));
    return rows.map((row) => this.mapSummaryRow(row, tagsMap.get(Number(row.id)) ?? []));
  }

  async getById(iocId: number, userId?: number, cacheHit = false): Promise<IocDetailDto> {
    const row = await this.repo.findById(iocId);
    if (!row) {
      throw new AppError(404, 'IOC_NOT_FOUND', `Không tìm thấy IOC #${iocId}.`);
    }
    const isWatched = userId ? await this.repo.isWatched(userId, iocId) : false;
    return {
      ...(await this.toSummary(row)),
      cacheHit,
      sourceResults: safeParseJson<SourceResult[]>(row.source_results_json, []),
      scoreBreakdown: safeParseJson<ScoreBreakdownItem[]>(row.score_breakdown_json, []),
      mitreTechniques: await this.repo.getMitre(row.id),
      relations: await this.repo.getRelations(row.id),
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
      const cached = await this.cache.get<{ iocId: number }>(cacheKey);
      if (cached) {
        const exists = await this.repo.findById(cached.iocId);
        if (exists) {
          cacheHit = true;
          iocId = exists.id;
        }
      }
    }

    if (!cacheHit) {
      const sources = await this.repo.getSources();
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
      const sourceResultsJson = JSON.stringify(sourceResults);
      const scoreBreakdownJson = JSON.stringify(scored.scoreBreakdown);

      const existing = await this.repo.findByValueAndType(norm.normalized, norm.type);

      if (existing) {
        await this.repo.update(existing.id, {
          defangedValue: norm.defanged,
          riskScore: scored.riskScore,
          verdict: scored.verdict,
          confidence: scored.confidence,
          hasAnyVerdict: scored.hasAnyVerdict,
          summary: scored.summary,
          dataMode,
          sourcesResponded: scored.sourcesResponded,
          sourcesTotal: scored.sourcesTotal,
          sourceResultsJson,
          scoreBreakdownJson,
          now,
        });
        iocId = existing.id;

        if (existing.risk_score !== scored.riskScore || existing.verdict !== scored.verdict) {
          await this.repo.insertScoreSnapshot({
            iocId,
            riskScore: scored.riskScore,
            verdict: scored.verdict,
            sourcesSummary: `${scored.sourcesResponded}/${scored.sourcesTotal} sources`,
            breakdownJson: scoreBreakdownJson,
            recordedAt: now,
          });
        }
      } else {
        iocId = await this.repo.create({
          value: norm.normalized,
          defangedValue: norm.defanged,
          type: norm.type,
          riskScore: scored.riskScore,
          verdict: scored.verdict,
          confidence: scored.confidence,
          hasAnyVerdict: scored.hasAnyVerdict,
          summary: scored.summary,
          dataMode,
          sourcesResponded: scored.sourcesResponded,
          sourcesTotal: scored.sourcesTotal,
          sourceResultsJson,
          scoreBreakdownJson,
          now,
        });

        await this.repo.insertScoreSnapshot({
          iocId,
          riskScore: scored.riskScore,
          verdict: scored.verdict,
          sourcesSummary: `${scored.sourcesResponded}/${scored.sourcesTotal} sources`,
          breakdownJson: scoreBreakdownJson,
          recordedAt: now,
        });
      }

      const cacheTtl = scored.hasAnyVerdict ? Math.max(60, minTtl) : 120;
      await this.cache.set(cacheKey, { iocId }, cacheTtl);
    }

    const detail = await this.getById(iocId!, options.userId, cacheHit);

    if (options.recordHistory !== false && options.userId) {
      await this.repo.recordLookupHistory({
        userId: options.userId,
        iocId: detail.id,
        queryValue: norm.raw,
        iocType: detail.type,
        verdict: detail.verdict,
        riskScore: detail.riskScore,
        cacheHit,
        createdAt: new Date().toISOString(),
      });
    }

    if (cacheHit) {
      detail.sourceResults = detail.sourceResults.map((s) => ({ ...s, cached: true }));
    }

    return detail;
  }

  async list(params: IocQueryParams) {
    const { rows, total } = await this.repo.list(params);
    return buildPageResponse(await this.toSummaries(rows), params.page, params.size, total);
  }

  async getScoreHistory(iocId: number) {
    await this.ensureExists(iocId);
    const rows = await this.repo.getScoreHistory(iocId);
    return rows.map((r) => ({
      id: r.id,
      riskScore: r.risk_score === null ? null : Number(r.risk_score),
      verdict: r.verdict,
      sourcesSummary: r.sources_summary,
      breakdown: safeParseJson<ScoreBreakdownItem[]>(r.breakdown_json, []),
      recordedAt: r.recorded_at,
    }));
  }

  async addTag(iocId: number, rawName: string): Promise<TagDto[]> {
    await this.ensureExists(iocId);
    const name = sanitizeTagName(rawName);
    if (!name) {
      throw new AppError(400, 'INVALID_TAG', 'Tên tag không hợp lệ.');
    }
    const tag = await this.repo.ensureTag(name);
    if (tag) {
      await this.repo.attachTag(iocId, tag.id);
    }
    return this.repo.getTags(iocId);
  }

  async removeTag(iocId: number, tagId: number): Promise<TagDto[]> {
    await this.ensureExists(iocId);
    await this.repo.detachTag(iocId, tagId);
    return this.repo.getTags(iocId);
  }

  async addMitre(iocId: number, techniqueId: string): Promise<MitreDto[]> {
    await this.ensureExists(iocId);
    const tid = (techniqueId || '').trim().toUpperCase();
    if (!(await this.repo.mitreExists(tid))) {
      throw new AppError(404, 'MITRE_NOT_FOUND', `Không tìm thấy kỹ thuật MITRE ATT&CK "${tid}".`);
    }
    await this.repo.attachMitre(iocId, tid);
    return this.repo.getMitre(iocId);
  }

  async removeMitre(iocId: number, techniqueId: string): Promise<MitreDto[]> {
    await this.ensureExists(iocId);
    await this.repo.detachMitre(iocId, techniqueId.trim().toUpperCase());
    return this.repo.getMitre(iocId);
  }

  async addRelation(
    iocId: number,
    entityId: number,
    relationType: string,
    confidence = 'MEDIUM',
    source = 'Analyst'
  ): Promise<RelationDto[]> {
    await this.ensureExists(iocId);
    if (!(await this.repo.entityExists(entityId))) {
      throw new AppError(404, 'ENTITY_NOT_FOUND', `Không tìm thấy thực thể #${entityId}.`);
    }
    const cleanType = (relationType || 'associated_with').trim().toLowerCase().slice(0, 40);
    const cleanConf = ['HIGH', 'MEDIUM', 'LOW'].includes(confidence.toUpperCase())
      ? confidence.toUpperCase()
      : 'MEDIUM';
    const cleanSource = (source || 'Analyst').trim().slice(0, 60);
    await this.repo.attachRelation(
      iocId,
      entityId,
      cleanType,
      cleanConf,
      cleanSource,
      new Date().toISOString()
    );
    return this.repo.getRelations(iocId);
  }

  async removeRelation(iocId: number, relId: number): Promise<RelationDto[]> {
    await this.ensureExists(iocId);
    await this.repo.detachRelation(iocId, relId);
    return this.repo.getRelations(iocId);
  }

  async buildGraph(iocId: number, rawDepth: unknown, rawMaxNodes: unknown) {
    const root = await this.repo.findById(iocId);
    if (!root) {
      throw new AppError(404, 'IOC_NOT_FOUND', `Không tìm thấy IOC #${iocId}.`);
    }

    const parsedDepth = Number(rawDepth);
    const appliedDepth = Math.max(
      1,
      Math.min(2, Number.isFinite(parsedDepth) ? Math.floor(parsedDepth) : 1)
    );

    const parsedMax = Number(rawMaxNodes);
    const appliedMaxNodes = Math.max(
      10,
      Math.min(50, Number.isFinite(parsedMax) ? Math.floor(parsedMax) : 50)
    );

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

    const rels = await this.repo.getRelations(root.id);
    const peerMap =
      appliedDepth > 1 && rels.length > 0
        ? await this.repo.loadPeerIocsByEntityIds(
            rels.map((r) => r.entityId),
            root.id,
            12
          )
        : new Map();

    for (const r of rels) {
      const entityNodeId = `entity:${r.entityId}`;
      if (
        !addNode({
          id: entityNodeId,
          label: r.entityName,
          type: r.entityType,
          entityId: r.entityId,
        })
      ) {
        continue;
      }
      addEdge(rootNodeId, entityNodeId, r.relationType);

      if (appliedDepth > 1) {
        const peerIocs = peerMap.get(r.entityId) ?? [];
        for (const p of peerIocs) {
          const pNodeId = `ioc:${p.id}`;
          if (
            !addNode({
              id: pNodeId,
              label: p.defanged_value,
              type: 'IOC',
              verdict: p.verdict,
              riskScore: p.risk_score,
              iocId: p.id,
            })
          ) {
            break;
          }
          addEdge(entityNodeId, pNodeId, p.relation_type);
        }
      }
    }

    const mitres = await this.repo.getMitre(root.id);
    for (const m of mitres) {
      const mNodeId = `mitre:${m.id}`;
      if (!addNode({ id: mNodeId, label: `${m.id} ${m.name}`, type: 'MITRE', mitreId: m.id })) {
        continue;
      }
      addEdge(rootNodeId, mNodeId, 'uses_technique');
    }

    return {
      nodes: Array.from(nodes.values()),
      edges: Array.from(edges.values()),
      truncated,
      appliedDepth,
      appliedMaxNodes,
    };
  }

  async ensureExists(iocId: number): Promise<IocRow> {
    const row = await this.repo.findById(iocId);
    if (!row) {
      throw new AppError(404, 'IOC_NOT_FOUND', `Không tìm thấy IOC #${iocId}.`);
    }
    return row;
  }
}
