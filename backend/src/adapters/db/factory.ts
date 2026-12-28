import { AppConfig } from '../../config/env';
import { SqliteDbClient } from '../../db/sqlite';
import { PostgresDbAdapter, PostgresPoolLike } from './postgresAdapter';
import { SqliteAsyncAdapter } from './sqliteAsyncAdapter';
import { AsyncDbClient } from './types';

export interface DbAdapterFactoryOptions {
  driver: 'sqlite' | 'postgres';
  sqlitePath?: string;
  databaseUrl?: string;
  postgresHost?: string;
  postgresPort?: number;
  postgresDb?: string;
  postgresUser?: string;
  postgresPassword?: string;
  postgresSsl?: boolean;
  dbPoolMax?: number;
  pgPool?: PostgresPoolLike;
  migrationsDir?: string;
}

export type DbDriverCreator = (options: DbAdapterFactoryOptions) => AsyncDbClient;

export class DbDriverRegistry {
  private readonly creators = new Map<string, DbDriverCreator>();

  register(driver: string, creator: DbDriverCreator): this {
    this.creators.set(driver.trim().toLowerCase(), creator);
    return this;
  }

  create(options: DbAdapterFactoryOptions): AsyncDbClient {
    const key = options.driver.trim().toLowerCase();
    const creator = this.creators.get(key);
    if (!creator) {
      const supported = Array.from(this.creators.keys()).join(', ');
      throw new Error(`Unsupported DB_DRIVER "${options.driver}". Supported: ${supported}`);
    }
    return creator(options);
  }

  listDrivers(): string[] {
    return Array.from(this.creators.keys());
  }
}

export function createDefaultDbDriverRegistry(): DbDriverRegistry {
  return new DbDriverRegistry()
    .register('sqlite', (options) => {
      const syncClient = new SqliteDbClient(options.sqlitePath ?? './data/sentinelcti.db');
      return new SqliteAsyncAdapter(syncClient);
    })
    .register('postgres', (options) => {
      if (
        !options.pgPool &&
        !options.databaseUrl &&
        (!options.postgresHost || !options.postgresDb || !options.postgresUser)
      ) {
        throw new Error(
          'DB_DRIVER=postgres yêu cầu DATABASE_URL hoặc POSTGRES_HOST + POSTGRES_DB + POSTGRES_USER.'
        );
      }
      return new PostgresDbAdapter({
        connectionString: options.databaseUrl || undefined,
        host: options.postgresHost || undefined,
        port: options.postgresPort,
        database: options.postgresDb || undefined,
        user: options.postgresUser || undefined,
        password: options.postgresPassword,
        ssl: options.postgresSsl,
        max: options.dbPoolMax,
        pool: options.pgPool,
        migrationsDir: options.migrationsDir,
      });
    });
}

const defaultRegistry = createDefaultDbDriverRegistry();

export function createDbAdapter(
  options: DbAdapterFactoryOptions,
  registry: DbDriverRegistry = defaultRegistry
): AsyncDbClient {
  return registry.create(options);
}

export function dbOptionsFromConfig(config: AppConfig): DbAdapterFactoryOptions {
  return {
    driver: config.dbDriver,
    sqlitePath: config.sqlitePath,
    databaseUrl: config.databaseUrl,
    postgresHost: config.postgresHost,
    postgresPort: config.postgresPort,
    postgresDb: config.postgresDb,
    postgresUser: config.postgresUser,
    postgresPassword: config.postgresPassword,
    postgresSsl: config.postgresSsl,
    dbPoolMax: config.dbPoolMax,
  };
}
