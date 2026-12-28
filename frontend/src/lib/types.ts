export type UserRole = 'USER' | 'ANALYST' | 'ADMIN';

export type IocType = 'IPV4' | 'IPV6' | 'DOMAIN' | 'URL' | 'MD5' | 'SHA1' | 'SHA256' | 'EMAIL' | 'UNKNOWN';

export type Verdict = 'BENIGN' | 'SUSPICIOUS' | 'MALICIOUS' | 'UNKNOWN';

export type ConfidenceLevel = 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE';

export type SourceName = 'VIRUSTOTAL' | 'ABUSEIPDB' | 'URLHAUS' | 'THREATFOX' | 'MALWAREBAZAAR' | string;

export type SourceStatus = 'OK' | 'NO_DATA' | 'RATE_LIMITED' | 'TIMEOUT' | 'ERROR' | 'NOT_APPLICABLE';

export type DataMode = 'LIVE' | 'MOCK' | 'CACHED' | 'MIXED' | string;

export type EntityType = 'MALWARE' | 'CAMPAIGN' | 'ACTOR';

export type CaseStatus = 'OPEN' | 'INVESTIGATING' | 'CLOSED';

export type CasePriority = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type BulkJobStatus = 'PENDING' | 'PROCESSING' | 'COMPLETED' | 'FAILED' | 'PARTIAL';

export type RuleType = 'sigma' | 'yara' | 'snort';

export interface ApiErrorPayload {
  error: string;
  message: string;
  fieldErrors?: Record<string, string>;
  correlationId?: string;
  timestamp?: string;
  lockedUntil?: string;
  remainingMinutes?: number;
}

export interface PageResponse<T> {
  items: T[];
  page: number;
  size: number;
  total: number;
  totalPages: number;
}

export interface HealthResponse {
  status: string;
  service: string;
  timestamp: string;
  adapters?: {
    database?: { driver: string; status: string };
    cache?: { driver: string; status: string };
    broker?: { driver: string; status: string; dlqCount?: number };
  };
  memoryMb?: number;
  uptimeSec?: number;
}

export interface User {
  id: number;
  username: string;
  email: string;
  displayName?: string | null;
  bio?: string | null;
  role: UserRole;
  isActive: boolean;
  isDeleted?: boolean;
  lockReason?: string | null;
  createdAt?: string;
  lastLoginAt?: string | null;
}

export interface AuthResponse {
  token: string;
  user: User;
}

export interface ApiKey {
  id: number;
  name: string;
  prefix: string;
  isActive?: boolean;
  revokedAt?: string | null;
  lastUsedAt?: string | null;
  createdAt: string;
}

export interface Tag {
  id: number;
  name: string;
}

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
  description?: string;
}

export interface SourceResult {
  source: SourceName;
  status: SourceStatus;
  mode: string;
  cached: boolean;
  verdict?: Verdict | null;
  confidence?: number | null;
  signal?: string | null;
  rawSummary?: Record<string, unknown> | null;
  checkedAt?: string;
  latencyMs?: number | null;
  errorMessage?: string | null;
}

export interface ScoreBreakdownItem {
  source: SourceName;
  signal?: string | null;
  weight: number;
  freshnessFactor: number;
  contribution: number;
  confidence: ConfidenceLevel | string;
  checkedAt?: string;
}

export interface IocRelation {
  id: number;
  entityId: number;
  entityName: string;
  entityType: EntityType;
  relationType: string;
  confidence?: ConfidenceLevel | string | null;
  source?: string | null;
}

export interface IocSummary {
  id: number;
  value: string;
  defangedValue: string;
  type: IocType;
  riskScore: number | null;
  verdict: Verdict;
  confidence?: ConfidenceLevel | string;
  hasAnyVerdict?: boolean;
  dataMode?: DataMode;
  sourcesResponded?: number;
  sourcesTotal?: number;
  tags?: Tag[];
  firstSeen?: string;
  lastSeen?: string;
  updatedAt?: string;
  createdAt?: string;
  isWatched?: boolean;
}

export interface IocDetail extends IocSummary {
  hasAnyVerdict: boolean;
  summary?: string | null;
  cacheHit?: boolean;
  sourceResults: SourceResult[];
  scoreBreakdown: ScoreBreakdownItem[];
  tags: Tag[];
  mitreTechniques: MitreTechnique[];
  relations: IocRelation[];
  isWatched: boolean;
}

export interface ScoreSnapshot {
  id?: number;
  riskScore: number | null;
  verdict: Verdict;
  confidence?: string | null;
  recordedAt?: string;
  createdAt?: string;
  checkedAt?: string;
  sourcesResponded?: number;
}

export interface ExtractItem {
  value: string;
  defanged: string;
  type: IocType;
  isPrivate: boolean;
  duplicateCount: number;
}

export interface ExtractResponse {
  count: number;
  items: ExtractItem[];
}

export interface GraphNode {
  id: string;
  type: 'IOC' | 'MALWARE' | 'CAMPAIGN' | 'ACTOR' | 'MITRE' | string;
  label: string;
  entityId?: number;
  iocId?: number;
  verdict?: Verdict | null;
  riskScore?: number | null;
  iocType?: IocType | string;
  tactic?: string;
  summary?: string;
  description?: string;
  meta?: Record<string, unknown>;
}

export interface GraphEdge {
  id?: string;
  source: string;
  target: string;
  label?: string;
  relationType?: string;
  confidence?: string;
}

export interface GraphResponse {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated: boolean;
  appliedDepth: number;
  appliedMaxNodes: number;
}

export interface GeneratedRuleResponse {
  type: RuleType;
  filename: string;
  content: string;
  warning: string;
}

export interface Entity {
  id: number;
  type: EntityType;
  name: string;
  description?: string | null;
  aliases?: string[] | string | null;
  iocCount?: number;
  createdAt?: string;
  updatedAt?: string;
}

export interface EntityDetail extends Entity {
  linkedIocs: IocSummary[];
}

export interface BulkValidationSummary {
  total: number;
  valid: number;
  duplicate: number;
  invalid: number;
  privateSkipped: number;
}

export interface BulkJob {
  id: number;
  filename?: string | null;
  status: BulkJobStatus;
  totalItems: number;
  processedItems: number;
  successItems?: number;
  failedItems?: number;
  duplicateItems?: number;
  invalidItems?: number;
  privateSkipped?: number;
  userId?: number;
  username?: string;
  createdAt: string;
  updatedAt?: string;
  completedAt?: string | null;
}

export interface BulkJobItem {
  id: number;
  jobId?: number;
  rowNumber?: number;
  rawValue: string;
  normalizedValue?: string | null;
  defangedValue?: string | null;
  iocId?: number | null;
  type?: IocType | string | null;
  status: string;
  verdict?: Verdict | null;
  riskScore?: number | null;
  errorMessage?: string | null;
  updatedAt?: string;
}

export interface CaseItem {
  id: number;
  title: string;
  description?: string | null;
  status: CaseStatus;
  priority: CasePriority;
  ownerId?: number;
  ownerName?: string;
  ownerUsername?: string;
  iocCount?: number;
  noteCount?: number;
  createdAt: string;
  updatedAt?: string;
}

export interface CaseNote {
  id: number;
  caseId?: number;
  content: string;
  authorId?: number;
  authorName?: string;
  authorUsername?: string;
  createdAt: string;
  updatedAt?: string;
}

export interface CaseDetail extends CaseItem {
  iocs: IocSummary[];
  notes: CaseNote[];
}

export interface WatchlistItem {
  id?: number;
  iocId: number;
  value?: string;
  defangedValue?: string;
  type?: IocType;
  verdict?: Verdict;
  currentScore?: number | null;
  lastScore?: number | null;
  riskScore?: number | null;
  scoreDeltaThreshold: number;
  notifyOnVerdictChange: boolean;
  lastCheckedAt?: string | null;
  createdAt?: string;
  ioc?: IocSummary;
}

export interface NotificationItem {
  id: number;
  title: string;
  message: string;
  type?: string;
  severity?: 'INFO' | 'WARNING' | 'CRITICAL' | string;
  isRead: boolean;
  isBroadcast?: boolean;
  userId?: number | null;
  iocId?: number | null;
  caseId?: number | null;
  createdAt: string;
}

export interface NotificationsPage extends PageResponse<NotificationItem> {
  unreadCount: number;
}

export interface HistoryItem {
  id: number;
  iocId?: number | null;
  value: string;
  defangedValue?: string;
  type?: IocType;
  verdict?: Verdict;
  riskScore?: number | null;
  cacheHit?: boolean;
  createdAt: string;
  lookedUpAt?: string;
}

export interface DashboardTimePoint {
  date: string;
  count?: number;
  lookups?: number;
  malicious?: number;
}

export interface DashboardBucket {
  name?: string;
  label?: string;
  key?: string;
  type?: string;
  verdict?: string;
  source?: string;
  count: number;
}

export interface DashboardSummary {
  days?: number;
  kpis?: {
    totalIocs?: number;
    maliciousCount?: number;
    suspiciousCount?: number;
    benignCount?: number;
    unknownCount?: number;
    openCases?: number;
    unreadAlerts?: number;
    lookupsCount?: number;
  };
  totalIocs?: number;
  maliciousCount?: number;
  suspiciousCount?: number;
  benignCount?: number;
  unknownCount?: number;
  openCases?: number;
  unreadAlerts?: number;
  lookupsTrend?: DashboardTimePoint[];
  lookupsByDay?: DashboardTimePoint[];
  typeDistribution?: DashboardBucket[];
  verdictDistribution?: DashboardBucket[];
  topSources?: DashboardBucket[];
  topTags?: DashboardBucket[];
  topMalware?: DashboardBucket[];
  recentHighRisk?: IocSummary[];
}

export interface SourceConfig {
  id: number;
  source?: string;
  name?: string;
  displayName?: string;
  enabled: boolean;
  mode: 'MOCK' | 'LIVE' | string;
  timeoutMs: number;
  cacheTtlSec: number;
  hasApiKey: boolean;
  description?: string | null;
  updatedAt?: string;
}

export interface FeedConfig {
  id: number;
  name: string;
  source?: string;
  description?: string | null;
  enabled: boolean;
  cronExpression: string;
  lastRunAt?: string | null;
  lastStatus?: string | null;
  lastIngestedCount?: number | null;
  updatedAt?: string;
}

export interface FeedRun {
  id: number;
  feedId?: number;
  status: string;
  triggerType?: string;
  ingestedCount?: number;
  processedCount?: number;
  failedCount?: number;
  errorMessage?: string | null;
  startedAt?: string;
  finishedAt?: string | null;
  createdAt?: string;
}

export interface DlqMessage {
  id: string;
  queue?: string;
  topic?: string;
  reason?: string;
  error?: string;
  attempts?: number;
  payload?: unknown;
  createdAt?: string;
  failedAt?: string;
}

export interface QueueStatus {
  driver: string;
  queues: Record<string, number> | Array<{ name: string; depth: number; processing?: number }>;
  dlqCount: number;
  dlqMessages: DlqMessage[];
}

export interface AuditLog {
  id: number;
  action: string;
  status: 'SUCCESS' | 'FAILED' | string;
  actorId?: number | null;
  actorUsername?: string | null;
  actorEmail?: string | null;
  targetType?: string | null;
  targetId?: string | number | null;
  ipAddress?: string | null;
  correlationId?: string | null;
  details?: string | Record<string, unknown> | null;
  createdAt: string;
}

export interface AlertConfig {
  webhookEnabled: boolean;
  webhookUrl?: string | null;
  hasWebhookSecret: boolean;
  telegramEnabled: boolean;
  hasTelegramToken: boolean;
  telegramChatId?: string | null;
  updatedAt?: string;
}
