import dotenv from 'dotenv';
import path from 'node:path';

export interface AppConfig {
  port: number;
  nodeEnv: string;
  logLevel: string;
  corsAllowedOrigins: string[];
  jwtSecret: string;
  jwtExpiresIn: string;
  dbDriver: 'sqlite' | 'postgres';
  sqlitePath: string;
  databaseUrl: string;
  postgresHost: string;
  postgresPort: number;
  postgresDb: string;
  postgresUser: string;
  postgresPassword: string;
  postgresSsl: boolean;
  dbPoolMax: number;
  cacheDriver: 'memory' | 'redis';
  redisUrl: string;
  redisKeyPrefix: string;
  rateLimitWindowSec: number;
  rateLimitMaxIp: number;
  rateLimitMaxUser: number;
  rateLimitLookupUser: number;
  brokerDriver: 'memory' | 'rabbitmq' | 'kafka';
  rabbitmqUrl: string;
  rabbitmqExchange: string;
  rabbitmqDlx: string;
  rabbitmqDlq: string;
  kafkaBrokers: string;
  ctiDefaultMode: 'MOCK' | 'LIVE';
  providerKeys: Record<string, string>;
  trustProxy: boolean;
}

function parseBoolEnv(val: string | undefined, fallback = false): boolean {
  if (val === undefined || val === null || val === '') return fallback;
  return val.trim().toLowerCase() === 'true' || val.trim() === '1';
}

function parseIntEnv(val: string | undefined, fallback: number): number {
  const parsed = Number.parseInt(val ?? '', 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export function loadConfig(overrides: Partial<AppConfig> = {}): AppConfig {
  // Load backend/.env without overriding already-set process.env vars (so tests & Docker win)
  const envPath = path.resolve(process.cwd(), '.env');
  dotenv.config({ path: envPath, override: false });

  const nodeEnv = overrides.nodeEnv ?? process.env.NODE_ENV ?? 'development';
  const jwtSecret = (overrides.jwtSecret ?? process.env.JWT_SECRET ?? '').trim();

  if (!jwtSecret) {
    throw new Error(
      'FATAL: JWT_SECRET environment variable is required and cannot be empty. Refusing to start.'
    );
  }
  if (nodeEnv === 'production' && jwtSecret.length < 32) {
    throw new Error(
      'FATAL: JWT_SECRET must be at least 32 characters long in production mode. Refusing to start.'
    );
  }

  const rawOrigins = process.env.CORS_ALLOWED_ORIGINS ?? 'http://localhost:5173,http://127.0.0.1:5173';
  const corsAllowedOrigins =
    overrides.corsAllowedOrigins ??
    rawOrigins
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

  const dbDriverRaw = (overrides.dbDriver ?? process.env.DB_DRIVER ?? 'sqlite').toLowerCase();
  const dbDriver: 'sqlite' | 'postgres' = dbDriverRaw === 'postgres' ? 'postgres' : 'sqlite';

  const databaseUrl = (overrides.databaseUrl ?? process.env.DATABASE_URL ?? '').trim();
  const postgresHost = (overrides.postgresHost ?? process.env.POSTGRES_HOST ?? '').trim();
  const postgresPort = overrides.postgresPort ?? parseIntEnv(process.env.POSTGRES_PORT, 5432);
  const postgresDb = (overrides.postgresDb ?? process.env.POSTGRES_DB ?? '').trim();
  const postgresUser = (overrides.postgresUser ?? process.env.POSTGRES_USER ?? '').trim();
  const postgresPassword = overrides.postgresPassword ?? process.env.POSTGRES_PASSWORD ?? '';
  const postgresSsl = overrides.postgresSsl ?? parseBoolEnv(process.env.POSTGRES_SSL, false);
  const dbPoolMax = overrides.dbPoolMax ?? parseIntEnv(process.env.DB_POOL_MAX, 10);

  if (dbDriver === 'postgres' && !databaseUrl && (!postgresHost || !postgresDb || !postgresUser)) {
    throw new Error(
      'FATAL: DB_DRIVER=postgres yêu cầu DATABASE_URL hoặc đầy đủ POSTGRES_HOST, POSTGRES_DB và POSTGRES_USER. Refusing to start.'
    );
  }

  const cacheDriverRaw = (overrides.cacheDriver ?? process.env.CACHE_DRIVER ?? 'memory').toLowerCase();
  const cacheDriver: 'memory' | 'redis' = cacheDriverRaw === 'redis' ? 'redis' : 'memory';
  const redisUrl = (overrides.redisUrl ?? process.env.REDIS_URL ?? '').trim();
  const redisKeyPrefix = (overrides.redisKeyPrefix ?? process.env.REDIS_KEY_PREFIX ?? 'sentinelcti:').trim() || 'sentinelcti:';

  if (cacheDriver === 'redis' && !redisUrl) {
    throw new Error(
      'FATAL: CACHE_DRIVER=redis yêu cầu biến môi trường REDIS_URL. Refusing to start.'
    );
  }

  const brokerDriverRaw = (overrides.brokerDriver ?? process.env.BROKER_DRIVER ?? 'memory').toLowerCase();
  const brokerDriver: 'memory' | 'rabbitmq' | 'kafka' =
    brokerDriverRaw === 'rabbitmq'
      ? 'rabbitmq'
      : brokerDriverRaw === 'kafka'
        ? 'kafka'
        : 'memory';
  const rabbitmqUrl = (overrides.rabbitmqUrl ?? process.env.RABBITMQ_URL ?? '').trim();
  const rabbitmqExchange = (overrides.rabbitmqExchange ?? process.env.RABBITMQ_EXCHANGE ?? 'sentinel.direct').trim() || 'sentinel.direct';
  const rabbitmqDlx = (overrides.rabbitmqDlx ?? process.env.RABBITMQ_DLX ?? 'sentinel.dlx').trim() || 'sentinel.dlx';
  const rabbitmqDlq = (overrides.rabbitmqDlq ?? process.env.RABBITMQ_DLQ ?? 'sentinel.dlq').trim() || 'sentinel.dlq';

  if (brokerDriver === 'rabbitmq' && !rabbitmqUrl) {
    throw new Error(
      'FATAL: BROKER_DRIVER=rabbitmq yêu cầu biến môi trường RABBITMQ_URL. Refusing to start.'
    );
  }

  const ctiModeRaw = (overrides.ctiDefaultMode ?? process.env.CTI_DEFAULT_MODE ?? 'MOCK').toUpperCase();

  return {
    port: overrides.port ?? parseIntEnv(process.env.PORT, 8080),
    nodeEnv,
    logLevel: overrides.logLevel ?? process.env.LOG_LEVEL ?? 'info',
    corsAllowedOrigins,
    jwtSecret,
    jwtExpiresIn: overrides.jwtExpiresIn ?? process.env.JWT_EXPIRES_IN ?? '8h',
    dbDriver,
    sqlitePath: overrides.sqlitePath ?? process.env.SQLITE_PATH ?? './data/sentinelcti.db',
    databaseUrl,
    postgresHost,
    postgresPort,
    postgresDb,
    postgresUser,
    postgresPassword,
    postgresSsl,
    dbPoolMax,
    cacheDriver,
    redisUrl,
    redisKeyPrefix,
    rateLimitWindowSec: overrides.rateLimitWindowSec ?? parseIntEnv(process.env.RATE_LIMIT_WINDOW_SEC, 60),
    rateLimitMaxIp: overrides.rateLimitMaxIp ?? parseIntEnv(process.env.RATE_LIMIT_MAX_IP, 120),
    rateLimitMaxUser: overrides.rateLimitMaxUser ?? parseIntEnv(process.env.RATE_LIMIT_MAX_USER, 90),
    rateLimitLookupUser: overrides.rateLimitLookupUser ?? parseIntEnv(process.env.RATE_LIMIT_LOOKUP_USER, 40),
    brokerDriver,
    rabbitmqUrl,
    rabbitmqExchange,
    rabbitmqDlx,
    rabbitmqDlq,
    kafkaBrokers: overrides.kafkaBrokers ?? process.env.KAFKA_BROKERS ?? '',
    ctiDefaultMode: ctiModeRaw === 'LIVE' ? 'LIVE' : 'MOCK',
    providerKeys: overrides.providerKeys ?? {
      VIRUSTOTAL_API_KEY: (process.env.VIRUSTOTAL_API_KEY ?? '').trim(),
      ABUSEIPDB_API_KEY: (process.env.ABUSEIPDB_API_KEY ?? '').trim(),
      URLHAUS_AUTH_KEY: (process.env.URLHAUS_AUTH_KEY ?? '').trim(),
      THREATFOX_AUTH_KEY: (process.env.THREATFOX_AUTH_KEY ?? '').trim(),
      MALWAREBAZAAR_AUTH_KEY: (process.env.MALWAREBAZAAR_AUTH_KEY ?? '').trim(),
    },
    trustProxy: overrides.trustProxy ?? process.env.TRUST_PROXY === 'true',
  };
}
