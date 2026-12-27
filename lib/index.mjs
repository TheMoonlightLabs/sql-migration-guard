/**
 * sql-migration-guard: Zero-dependency Postgres/Supabase DDL & Lock-Hazard Analyzer
 * Evaluates DDL statements for exclusive table locks, missing CONCURRENTLY, table rewrites, and missing timeouts.
 */

export const HAZARDS = {
  CREATE_INDEX_BLOCKING: {
    code: 'PG_LOCK_001',
    severity: 'CRITICAL',
    title: 'Non-concurrent index creation',
    description: '`CREATE INDEX` without `CONCURRENTLY` acquires SHARE lock, blocking all writes (INSERT/UPDATE/DELETE) on the target table during build.'
  },
  ADD_COLUMN_VOLATILE_DEFAULT: {
    code: 'PG_LOCK_002',
    severity: 'CRITICAL',
    title: 'Adding column with volatile default',
    description: 'Adding a column with a volatile default expression (e.g. `random()`, `clock_timestamp()`) forces a full table rewrite while holding an ACCESS EXCLUSIVE lock.'
  },
  DROP_TABLE_OR_COLUMN: {
    code: 'PG_LOCK_003',
    severity: 'HIGH',
    title: 'Destructive DROP operation without safe deprecation',
    description: '`DROP TABLE` or `DROP COLUMN` immediately destroys schema elements and requires ACCESS EXCLUSIVE lock, breaking running app queries.'
  },
  ALTER_TYPE_REWRITE: {
    code: 'PG_LOCK_004',
    severity: 'HIGH',
    title: 'Column type conversion forcing table rewrite',
    description: '`ALTER TABLE ... ALTER COLUMN TYPE` forces a full table scan and rewrite under ACCESS EXCLUSIVE lock.'
  },
  MISSING_LOCK_TIMEOUT: {
    code: 'PG_LOCK_005',
    severity: 'MEDIUM',
    title: 'Missing lock_timeout guard',
    description: 'Migration script lacks `SET lock_timeout` or `SET statement_timeout` (or sets it to 0). In production, waiting on lock queues stalls all incoming transactions.'
  },
  VACUUM_FULL: {
    code: 'PG_LOCK_006',
    severity: 'CRITICAL',
    title: 'VACUUM FULL exclusive lock',
    description: '`VACUUM FULL` requires ACCESS EXCLUSIVE lock on the whole table, completely freezing all reads and writes until completion.'
  }
};

/**
 * Tokenize and parse SQL into statements while ignoring comments and string literals
 */
export function splitSqlStatements(sql) {
  const statements = [];
  let current = '';
  let inString = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < sql.length; i++) {
    const char = sql[i];
    const nextChar = sql[i + 1] || '';

    if (inLineComment) {
      if (char === '\n') {
        inLineComment = false;
        current += ' ';
      }
      continue;
    }
    if (inBlockComment) {
      if (char === '*' && nextChar === '/') {
        inBlockComment = false;
        i++;
        current += ' ';
      }
      continue;
    }

    if (!inString) {
      if (char === '-' && nextChar === '-') {
        inLineComment = true;
        i++;
        continue;
      }
      if (char === '/' && nextChar === '*') {
        inBlockComment = true;
        i++;
        continue;
      }
      if (char === "'") {
        inString = true;
        current += char;
        continue;
      }
      if (char === ';') {
        if (current.trim()) statements.push(current.trim());
        current = '';
        continue;
      }
    } else {
      if (char === "'") {
        if (nextChar === "'") { // escaped quote
          current += "''";
          i++;
          continue;
        }
        inString = false;
      }
    }
    current += char;
  }

  if (current.trim()) {
    statements.push(current.trim());
  }

  return statements;
}

/**
 * Analyze a single DDL statement for Postgres lock hazards
 */
export function analyzeStatement(stmt) {
  const normalized = stmt.replace(/\s+/g, ' ').trim();
  const findings = [];

  // Check 1: CREATE INDEX without CONCURRENTLY
  if (/^CREATE\s+(UNIQUE\s+)?INDEX\b/i.test(normalized)) {
    if (!/^CREATE\s+(UNIQUE\s+)?INDEX\s+CONCURRENTLY\b/i.test(normalized)) {
      findings.push({
        ...HAZARDS.CREATE_INDEX_BLOCKING,
        statement: normalized,
        suggestion: normalized.replace(/^CREATE\s+(UNIQUE\s+)?INDEX\b/i, (m, u) => `CREATE ${u || ''}INDEX CONCURRENTLY`)
      });
    }
  }

  // Check 2: VACUUM FULL (including parenthesized: VACUUM (FULL, ANALYZE) ...)
  if (/^VACUUM\s+FULL\b/i.test(normalized) || /^VACUUM\s*\([^)]*\bFULL\b[^)]*\)/i.test(normalized)) {
    findings.push({
      ...HAZARDS.VACUUM_FULL,
      statement: normalized,
      suggestion: 'Use standard VACUUM or pg_repack instead of VACUUM FULL to avoid exclusive locks.'
    });
  }

  // Check 3: DROP TABLE or DROP [COLUMN]
  if (/^DROP\s+TABLE\b/i.test(normalized) || /ALTER\s+TABLE\s+.*?\bDROP\s+(COLUMN\s+)?[a-zA-Z0-9_"]+/i.test(normalized)) {
    findings.push({
      ...HAZARDS.DROP_TABLE_OR_COLUMN,
      statement: normalized,
      suggestion: 'Deprecate columns or tables logically before dropping, and ensure application queries have stopped referencing them.'
    });
  }

  // Check 4: ALTER [COLUMN] TYPE
  if (/ALTER\s+TABLE\s+.*?\bALTER\s+(COLUMN\s+)?[a-zA-Z0-9_"]+\s+(SET\s+DATA\s+)?TYPE\b/i.test(normalized)) {
    findings.push({
      ...HAZARDS.ALTER_TYPE_REWRITE,
      statement: normalized,
      suggestion: 'Create a new column, backfill asynchronously in batches, and swap references to avoid full table rewrite.'
    });
  }

  // Check 5: ADD [COLUMN] with volatile default (e.g. random(), clock_timestamp(), gen_random_uuid())
  if (/ALTER\s+TABLE\s+.*?\bADD\s+(COLUMN\s+)?[a-zA-Z0-9_"]+\b.*?\bDEFAULT\s+(random\(\)|clock_timestamp\(\)|gen_random_uuid\(\))/i.test(normalized)) {
    findings.push({
      ...HAZARDS.ADD_COLUMN_VOLATILE_DEFAULT,
      statement: normalized,
      suggestion: 'Add column as nullable without default, backfill values in batches, then set default and NOT NULL with CHECK constraint.'
    });
  }

  return findings;
}

/**
 * Audit an entire migration script or multi-statement DDL file
 */
export function auditSqlMigration(sql) {
  const statements = splitSqlStatements(sql);
  const findings = [];
  let hasValidLockTimeout = false;

  for (const stmt of statements) {
    const timeoutMatch = stmt.match(/SET\s+(LOCAL\s+)?lock_timeout\s*(=|\s+TO)\s*([^;]+)/i);
    if (timeoutMatch) {
      const val = timeoutMatch[3].trim().replace(/['"]/g, '');
      if (val !== '0' && val !== '0s' && val !== '0ms' && val.toLowerCase() !== 'default') {
        hasValidLockTimeout = true;
      }
    }
    const stmtFindings = analyzeStatement(stmt);
    findings.push(...stmtFindings);
  }

  if (!hasValidLockTimeout && statements.length > 0) {
    // Only flag if there are actual DDL operations
    const hasDdl = statements.some(s => /^(CREATE|ALTER|DROP|TRUNCATE|VACUUM)\b/i.test(s));
    if (hasDdl) {
      findings.push({
        ...HAZARDS.MISSING_LOCK_TIMEOUT,
        statement: 'GLOBAL',
        suggestion: 'Prepend migration with `SET lock_timeout = \'2s\';` to fail fast instead of queueing behind long transactions.'
      });
    }
  }

  let score = 100;
  for (const f of findings) {
    if (f.severity === 'CRITICAL') score -= 35;
    else if (f.severity === 'HIGH') score -= 20;
    else if (f.severity === 'MEDIUM') score -= 10;
  }
  score = Math.max(0, Math.min(100, score));

  return {
    safe: findings.filter(f => f.severity === 'CRITICAL').length === 0,
    score,
    grade: score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 50 ? 'C' : 'F',
    statementsCount: statements.length,
    findings,
    recommendations: findings.map(f => f.suggestion).filter(Boolean)
  };
}

/**
 * MCP Pre-Flight Hook: Intercept a tool call (e.g. execute_sql, apply_migration)
 * and reject or approve based on lock hazard analysis.
 */
export function mcpPreFlightHook(toolName, args) {
  const sqlParam = args?.sql || args?.query || args?.statement || args?.migration;
  if (!sqlParam || typeof sqlParam !== 'string') {
    return { allow: true, bypassed: true };
  }

  const audit = auditSqlMigration(sqlParam);
  if (!audit.safe) {
    return {
      allow: false,
      blocked: true,
      reason: `Blocked by sql-migration-guard: DDL contains ${audit.findings.filter(f => f.severity === 'CRITICAL').length} CRITICAL lock hazard(s) that could freeze production tables.`,
      score: audit.score,
      grade: audit.grade,
      findings: audit.findings,
      remedy: audit.recommendations[0] || 'Use CONCURRENTLY or non-locking alternatives.'
    };
  }

  return {
    allow: true,
    blocked: false,
    score: audit.score,
    grade: audit.grade,
    findings: audit.findings
  };
}
