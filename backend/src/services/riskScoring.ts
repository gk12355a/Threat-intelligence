export type SourceStatus =
  | 'OK'
  | 'NO_DATA'
  | 'RATE_LIMITED'
  | 'TIMEOUT'
  | 'ERROR'
  | 'NOT_APPLICABLE';

export type Verdict = 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN' | 'UNKNOWN';
export type ConfidenceLevel = 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE';

export interface SourceResult {
  source: string;
  status: SourceStatus;
  mode: 'MOCK' | 'LIVE';
  cached: boolean;
  verdict: Verdict | null;
  confidence: number; // 0..100
  signal: string;
  rawSummary: Record<string, unknown>;
  checkedAt: string;
  latencyMs: number;
}

export interface ScoreBreakdownItem {
  source: string;
  signal: string;
  weight: number;
  freshnessFactor: number;
  contribution: number;
  confidence: ConfidenceLevel;
  checkedAt: string;
}

export interface RiskScoringOutput {
  riskScore: number | null;
  verdict: Verdict;
  confidence: ConfidenceLevel;
  hasAnyVerdict: boolean;
  sourcesResponded: number;
  sourcesTotal: number;
  scoreBreakdown: ScoreBreakdownItem[];
  summary: string;
}

export function freshnessFactor(checkedAtIso: string, nowMs: number = Date.now()): number {
  const checkedMs = Date.parse(checkedAtIso);
  if (!Number.isFinite(checkedMs)) return 0.9;
  const ageDays = Math.max(0, (nowMs - checkedMs) / (1000 * 60 * 60 * 24));
  if (ageDays <= 1) return 1.0;
  if (ageDays <= 7) return 0.98;
  if (ageDays <= 30) return 0.92;
  if (ageDays <= 90) return 0.80;
  return 0.65;
}

function confidenceLabel(num: number): ConfidenceLevel {
  if (num >= 80) return 'HIGH';
  if (num >= 50) return 'MEDIUM';
  if (num > 0) return 'LOW';
  return 'NONE';
}

function verdictBaseScore(verdict: Verdict, confidence: number): number {
  const c = Math.max(0, Math.min(100, confidence));
  if (verdict === 'MALICIOUS') {
    return Math.round(70 + c * 0.3);
  }
  if (verdict === 'SUSPICIOUS') {
    return Math.round(38 + c * 0.28);
  }
  if (verdict === 'BENIGN') {
    return Math.round(Math.max(0, (100 - c) * 0.16));
  }
  return 0;
}

/**
 * Computes weighted risk score (0..100) with freshness decay.
 * STRICT INVARIANT: when hasAnyVerdict === false, returns verdict='UNKNOWN', riskScore=null, confidence='NONE'.
 */
export function computeRiskScore(
  sourceResults: SourceResult[],
  weightsBySource: Record<string, number>,
  nowMs: number = Date.now()
): RiskScoringOutput {
  const sourcesTotal = sourceResults.length;
  const sourcesResponded = sourceResults.filter(
    (r) => r.status === 'OK' || r.status === 'NO_DATA'
  ).length;

  const verdictResults = sourceResults.filter(
    (r) =>
      r.status === 'OK' &&
      (r.verdict === 'MALICIOUS' || r.verdict === 'SUSPICIOUS' || r.verdict === 'BENIGN')
  );

  if (verdictResults.length === 0) {
    const failedCount = sourceResults.filter(
      (r) => r.status === 'TIMEOUT' || r.status === 'RATE_LIMITED' || r.status === 'ERROR'
    ).length;
    return {
      riskScore: null,
      verdict: 'UNKNOWN',
      confidence: 'NONE',
      hasAnyVerdict: false,
      sourcesResponded,
      sourcesTotal,
      scoreBreakdown: [],
      summary:
        failedCount > 0
          ? `Không có dữ liệu kết luận từ nguồn nào (${failedCount}/${sourcesTotal} nguồn gặp lỗi/timeout). Đánh dấu UNKNOWN.`
          : 'Không có nguồn CTI nào ghi nhận kết luận cho IOC này (UNKNOWN — khác với BENIGN).',
    };
  }

  let effectiveWeightSum = 0;
  let weightedScoreSum = 0;
  let confSum = 0;
  const rawItems: {
    r: SourceResult;
    weight: number;
    freshness: number;
    base: number;
  }[] = [];

  for (const r of verdictResults) {
    const weight = Math.max(0.05, weightsBySource[r.source] ?? 0.2);
    const freshness = freshnessFactor(r.checkedAt, nowMs);
    const base = verdictBaseScore(r.verdict as Verdict, r.confidence);
    const effective = weight * freshness;
    effectiveWeightSum += effective;
    weightedScoreSum += base * effective;
    confSum += r.confidence;
    rawItems.push({ r, weight, freshness, base });
  }

  const riskScore = Math.max(
    0,
    Math.min(100, Math.round(weightedScoreSum / (effectiveWeightSum || 1)))
  );

  const scoreBreakdown: ScoreBreakdownItem[] = rawItems.map(({ r, weight, freshness, base }) => {
    const normalizedShare = (weight * freshness) / (effectiveWeightSum || 1);
    const contribution = Math.round(base * normalizedShare * 10) / 10;
    return {
      source: r.source,
      signal: r.signal,
      weight: Math.round(weight * 100) / 100,
      freshnessFactor: Math.round(freshness * 100) / 100,
      contribution,
      confidence: confidenceLabel(r.confidence),
      checkedAt: r.checkedAt,
    };
  });

  let verdict: Verdict;
  if (riskScore >= 65) {
    verdict = 'MALICIOUS';
  } else if (riskScore >= 35) {
    verdict = 'SUSPICIOUS';
  } else {
    verdict = 'BENIGN';
  }

  const avgConf = confSum / verdictResults.length;
  let confidence: ConfidenceLevel;
  if (verdictResults.length >= 3 || (verdictResults.length >= 2 && avgConf >= 80)) {
    confidence = 'HIGH';
  } else if (verdictResults.length === 2 || avgConf >= 55) {
    confidence = 'MEDIUM';
  } else {
    confidence = 'LOW';
  }

  const failedSources = sourceResults
    .filter((r) => r.status === 'TIMEOUT' || r.status === 'RATE_LIMITED' || r.status === 'ERROR')
    .map((r) => `${r.source}:${r.status}`);

  const summary =
    `Điểm rủi ro ${riskScore}/100 (${verdict}) tổng hợp từ ${verdictResults.length} nguồn có dữ liệu.` +
    (failedSources.length > 0 ? ` Lưu ý suy giảm nguồn: ${failedSources.join(', ')}.` : '');

  return {
    riskScore,
    verdict,
    confidence,
    hasAnyVerdict: true,
    sourcesResponded,
    sourcesTotal,
    scoreBreakdown,
    summary,
  };
}
