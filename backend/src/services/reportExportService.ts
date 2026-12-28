import { IocRow, MitreDto, RelationDto } from '../repositories/iocRepository';
import { buildCsvDocument } from '../security/csvSafeWriter';
import { AppError } from '../utils/errors';
import { IocSummaryDto } from './iocService';
import { buildStix21Bundle, StixIocInput } from './stixExporter';

export interface ReportExportItem {
  row: IocRow;
  summary: IocSummaryDto;
  mitre: MitreDto[];
  relations: RelationDto[];
}

export interface ReportExportContext {
  generatedAt: string;
  dateStamp: string;
  caseId?: number;
}

export interface ReportExportResult {
  contentType: string;
  filename: string;
  body: string;
}

export interface ReportExportStrategy {
  readonly format: string;
  readonly contentType: string;
  readonly fileExtension: string;
  export(items: ReportExportItem[], context: ReportExportContext): ReportExportResult;
}

export class CsvReportExportStrategy implements ReportExportStrategy {
  public readonly format = 'csv';
  public readonly contentType = 'text/csv; charset=utf-8';
  public readonly fileExtension = 'csv';

  export(items: ReportExportItem[], context: ReportExportContext): ReportExportResult {
    const csv = buildCsvDocument(
      [
        'id',
        'defanged_value',
        'type',
        'verdict',
        'risk_score',
        'confidence',
        'sources',
        'tags',
        'mitre',
        'first_seen',
        'last_seen',
        'summary',
      ],
      items.map(({ row, summary, mitre }) => [
        row.id,
        row.defanged_value,
        row.type,
        row.verdict,
        row.risk_score ?? '',
        row.confidence,
        `${row.sources_responded}/${row.sources_total}`,
        summary.tags.map((t) => t.name).join('; '),
        mitre.map((m) => m.id).join('; '),
        row.first_seen,
        row.last_seen,
        row.summary,
      ])
    );
    return {
      contentType: this.contentType,
      filename: `sentinelcti-report-${context.dateStamp}.${this.fileExtension}`,
      body: csv,
    };
  }
}

export class JsonReportExportStrategy implements ReportExportStrategy {
  public readonly format = 'json';
  public readonly contentType = 'application/json; charset=utf-8';
  public readonly fileExtension = 'json';

  export(items: ReportExportItem[], context: ReportExportContext): ReportExportResult {
    const payload = {
      generatedAt: context.generatedAt,
      service: 'SentinelCTI',
      count: items.length,
      items: items.map(({ summary, mitre, relations }) => ({
        ...summary,
        mitreTechniques: mitre,
        relations,
      })),
    };
    return {
      contentType: this.contentType,
      filename: `sentinelcti-report-${context.dateStamp}.${this.fileExtension}`,
      body: JSON.stringify(payload, null, 2),
    };
  }
}

export class Stix21ReportExportStrategy implements ReportExportStrategy {
  public readonly format = 'stix';
  public readonly contentType = 'application/stix+json; charset=utf-8';
  public readonly fileExtension = 'json';

  export(items: ReportExportItem[], context: ReportExportContext): ReportExportResult {
    const stixInputs: StixIocInput[] = items.map(({ row, summary, mitre, relations }) => ({
      id: row.id,
      value: row.value,
      defangedValue: row.defanged_value,
      type: row.type,
      riskScore: row.risk_score,
      verdict: row.verdict,
      confidence: row.confidence,
      firstSeen: row.first_seen,
      lastSeen: row.last_seen,
      tags: summary.tags.map((t) => t.name),
      mitre,
      relations,
    }));
    const bundle = buildStix21Bundle(stixInputs);
    return {
      contentType: this.contentType,
      filename: `sentinelcti-stix21-${context.dateStamp}.${this.fileExtension}`,
      body: JSON.stringify(bundle, null, 2),
    };
  }
}

export class ReportExportRegistry {
  private readonly strategies = new Map<string, ReportExportStrategy>();

  register(strategy: ReportExportStrategy): this {
    this.strategies.set(strategy.format.trim().toLowerCase(), strategy);
    return this;
  }

  get(format: string): ReportExportStrategy {
    const key = format.trim().toLowerCase();
    const strategy = this.strategies.get(key);
    if (!strategy) {
      const supported = this.listFormats().join('|');
      throw new AppError(400, 'INVALID_FORMAT', `Chỉ hỗ trợ format=${supported}.`);
    }
    return strategy;
  }

  listFormats(): string[] {
    return Array.from(this.strategies.keys());
  }
}

export function createDefaultReportExportRegistry(): ReportExportRegistry {
  return new ReportExportRegistry()
    .register(new CsvReportExportStrategy())
    .register(new JsonReportExportStrategy())
    .register(new Stix21ReportExportStrategy());
}
