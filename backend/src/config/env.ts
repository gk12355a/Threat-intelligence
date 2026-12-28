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
  cacheDriver: 'memory' | 'redis';
  redisUrl: string;
  rateLimitWindowSec: number;
  rateLimitMaxIp: number;
  rateLimitMaxUser: number;
  rateLimitLookupUser: number;
  brokerDriver: 'memory' | 'rabbitmq' | 'kafka';
  rabbitmqUrl: string;
  kafkaBrokers: string;
  ctiDefaultMode: 'MOCK' | 'LIVE';
  providerKeys: Record<string, string>;
  trustProxy: boolean;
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
  const cacheDriverRaw = (overrides.cacheDriver ?? process.env.CACHE_DRIVER ?? 'memory').toLowerCase();
  const brokerDriverRaw = (overrides.brokerDriver ?? process.env.BROKER_DRIVER ?? 'memory').toLowerCase();
  const ctiModeRaw = (overrides.ctiDefaultMode ?? process.env.CTI_DEFAULT_MODE ?? 'MOCK').toUpperCase();

  return {
    port: overrides.port ?? parseInt(process.env.PORT ?? '8080', 10),
    nodeEnv,
    logLevel: overrides.logLevel ?? process.env.LOG_LEVEL ?? 'info',
    corsAllowedOrigins,
    jwtSecret,
    jwtExpiresIn: overrides.jwtExpiresIn ?? process.env.JWT_EXPIRES_IN ?? '8h',
    dbDriver: dbDriverRaw === 'postgres' ? 'postgres' : 'sqlite',
    sqlitePath: overrides.sqlitePath ?? process.env.SQLITE_PATH ?? './data/sentinelcti.db',
    cacheDriver: cacheDriverRaw === 'redis' ? 'redis' : 'memory',
    redisUrl: overrides.redisUrl ?? process.env.REDIS_URL ?? '',
    rateLimitWindowSec: overrides.rateLimitWindowSec ?? parseInt(process.env.RATE_LIMIT_WINDOW_SEC ?? '60', 10),
    rateLimitMaxIp: overrides.rateLimitMaxIp ?? parseInt(process.env.RATE_LIMIT_MAX_IP ?? '120', 10),
    rateLimitMaxUser: overrides.rateLimitMaxUser ?? parseInt(process.env.RATE_LIMIT_MAX_USER ?? '90', 10),
    rateLimitLookupUser: overrides.rateLimitLookupUser ?? parseInt(process.env.RATE_LIMIT_LOOKUP_USER ?? '40', 10),
    brokerDriver:
      brokerDriverRaw === 'rabbitmq'
        ? 'rabbitmq'
        : brokerDriverRaw === 'kafka'
          ? 'kafka'
          : 'memory',
    rabbitmqUrl: overrides.rabbitmqUrl ?? process.env.RABBITMQ_URL ?? '',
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
