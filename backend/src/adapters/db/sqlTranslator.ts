export const TABLES_WITH_BIGSERIAL_ID = new Set([
  'users',
  'api_keys',
  'iocs',
  'ioc_score_snapshots',
  'tags',
  'entities',
  'ioc_relations',
  'lookup_history',
  'bulk_jobs',
  'bulk_job_items',
  'cases',
  'case_notes',
  'watchlist',
  'notifications',
  'feed_runs',
  'audit_logs',
]);

const BOOLEAN_COLUMNS_REGEX =
  /\b(is_active|is_deleted|enabled|is_read|is_revoked|has_any_verdict|cache_hit|notify_on_verdict_change|webhook_enabled|telegram_enabled)\s*(=|!=|<>)\s*([01])\b/gi;

const INSERT_OR_IGNORE_REGEX = /^(\s*)INSERT\s+OR\s+IGNORE\s+INTO\b/i;
const INSERT_INTO_TABLE_REGEX = /^\s*INSERT\s+INTO\s+(?:"?[\w]+"?\.)?"?([\w]+)"?/i;
const HAS_ON_CONFLICT_REGEX = /\bON\s+CONFLICT\b/i;
const HAS_RETURNING_REGEX = /\bRETURNING\b/i;

function translateBooleanComparisons(segment: string): string {
  return segment.replace(BOOLEAN_COLUMNS_REGEX, (_match, col: string, op: string, bit: string) => {
    const literal = bit === '1' ? 'TRUE' : 'FALSE';
    return `${col} ${op} ${literal}`;
  });
}

function readDollarTag(sql: string, start: number): string | null {
  if (sql[start] !== '$') return null;
  let i = start + 1;
  if (i < sql.length && sql[i] === '$') {
    return '$$';
  }
  if (i >= sql.length || !/[A-Za-z_]/.test(sql[i])) {
    return null;
  }
  while (i < sql.length && /[A-Za-z0-9_]/.test(sql[i])) {
    i += 1;
  }
  if (i < sql.length && sql[i] === '$') {
    return sql.slice(start, i + 1);
  }
  return null;
}

/**
 * Pure SQL dialect translator converting SQLite-flavored parameterized SQL into PostgreSQL SQL.
 * - Replaces `?` placeholders with `$1, $2, ...` while skipping single-quoted literals (`''` escapes),
 *   double-quoted identifiers (`""` escapes), dollar-quoted strings, `--` line comments, and nested block comments.
 * - Converts `INSERT OR IGNORE INTO` to `INSERT INTO ... ON CONFLICT DO NOTHING`.
 * - Converts integer literal comparisons on known BOOLEAN columns (e.g. `is_active = 1`) to `TRUE`/`FALSE`.
 */
export function translateSqlToPostgres(sql: string): string {
  let out = '';
  let codeBuf = '';
  let paramIndex = 0;
  let i = 0;
  const len = sql.length;

  const flushCode = () => {
    if (codeBuf) {
      out += translateBooleanComparisons(codeBuf);
      codeBuf = '';
    }
  };

  while (i < len) {
    const ch = sql[i];
    const next = i + 1 < len ? sql[i + 1] : '';

    // Line comment: -- ... \n
    if (ch === '-' && next === '-') {
      flushCode();
      const end = sql.indexOf('\n', i + 2);
      if (end === -1) {
        out += sql.slice(i);
        i = len;
      } else {
        out += sql.slice(i, end + 1);
        i = end + 1;
      }
      continue;
    }

    // Block comment (PostgreSQL supports nested /* /* */ */)
    if (ch === '/' && next === '*') {
      flushCode();
      let depth = 1;
      let j = i + 2;
      while (j < len && depth > 0) {
        if (sql[j] === '/' && sql[j + 1] === '*') {
          depth += 1;
          j += 2;
        } else if (sql[j] === '*' && sql[j + 1] === '/') {
          depth -= 1;
          j += 2;
        } else {
          j += 1;
        }
      }
      out += sql.slice(i, j);
      i = j;
      continue;
    }

    // Single-quoted string literal with '' escape handling
    if (ch === "'") {
      flushCode();
      let j = i + 1;
      while (j < len) {
        if (sql[j] === "'") {
          if (sql[j + 1] === "'") {
            j += 2;
            continue;
          }
          j += 1;
          break;
        }
        j += 1;
      }
      out += sql.slice(i, j);
      i = j;
      continue;
    }

    // Double-quoted identifier with "" escape handling
    if (ch === '"') {
      flushCode();
      let j = i + 1;
      while (j < len) {
        if (sql[j] === '"') {
          if (sql[j + 1] === '"') {
            j += 2;
            continue;
          }
          j += 1;
          break;
        }
        j += 1;
      }
      out += sql.slice(i, j);
      i = j;
      continue;
    }

    // Dollar-quoted literal $$...$$ or $tag$...$tag$
    if (ch === '$') {
      const tag = readDollarTag(sql, i);
      if (tag) {
        flushCode();
        const closeIdx = sql.indexOf(tag, i + tag.length);
        if (closeIdx === -1) {
          out += sql.slice(i);
          i = len;
        } else {
          out += sql.slice(i, closeIdx + tag.length);
          i = closeIdx + tag.length;
        }
        continue;
      }
    }

    // Parameter bind placeholder
    if (ch === '?') {
      flushCode();
      paramIndex += 1;
      out += `$${paramIndex}`;
      i += 1;
      continue;
    }

    codeBuf += ch;
    i += 1;
  }
  flushCode();

  // Handle INSERT OR IGNORE INTO -> INSERT INTO ... ON CONFLICT DO NOTHING
  if (INSERT_OR_IGNORE_REGEX.test(out)) {
    const trailingSemi = /;\s*$/.test(out);
    const trimmed = out.replace(/;\s*$/, '');
    const rewritten = trimmed.replace(INSERT_OR_IGNORE_REGEX, '$1INSERT INTO');
    out = HAS_ON_CONFLICT_REGEX.test(rewritten)
      ? rewritten
      : `${rewritten} ON CONFLICT DO NOTHING`;
    if (trailingSemi) {
      out += ';';
    }
  }

  return out;
}

export function extractInsertTable(sql: string): string | null {
  const m = INSERT_INTO_TABLE_REGEX.exec(sql);
  return m ? m[1].toLowerCase() : null;
}

export function shouldAppendReturningId(pgSql: string): boolean {
  if (HAS_RETURNING_REGEX.test(pgSql)) return false;
  const table = extractInsertTable(pgSql);
  if (!table) return false;
  return TABLES_WITH_BIGSERIAL_ID.has(table);
}

export function appendReturningId(pgSql: string): string {
  const trailingSemi = /;\s*$/.test(pgSql);
  const trimmed = pgSql.replace(/;\s*$/, '');
  return trailingSemi ? `${trimmed} RETURNING id;` : `${trimmed} RETURNING id`;
}
