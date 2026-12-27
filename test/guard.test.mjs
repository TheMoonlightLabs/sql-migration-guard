import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import {
  splitSqlStatements,
  analyzeStatement,
  auditSqlMigration,
  mcpPreFlightHook,
  HAZARDS
} from '../lib/index.mjs';

describe('sql-migration-guard Engine Tests', () => {
  test('splitSqlStatements handles comments, string literals, and semicolons', () => {
    const rawSql = `
      -- Line comment
      CREATE TABLE users (id serial PRIMARY KEY, name text);
      /* Multi
         line comment */
      INSERT INTO users (name) VALUES ('hello;world');
    `;
    const statements = splitSqlStatements(rawSql);
    assert.equal(statements.length, 2);
    assert.ok(statements[0].startsWith('CREATE TABLE users'));
    assert.ok(statements[1].includes("'hello;world'"));
  });

  test('flags CREATE INDEX without CONCURRENTLY', () => {
    const sql = 'CREATE INDEX idx_users_name ON users (name);';
    const findings = analyzeStatement(sql);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].code, 'PG_LOCK_001');
    assert.equal(findings[0].severity, 'CRITICAL');
  });

  test('flags VACUUM FULL as CRITICAL lock hazard', () => {
    const sql = 'VACUUM FULL users;';
    const findings = analyzeStatement(sql);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].code, 'PG_LOCK_006');
    assert.equal(findings[0].severity, 'CRITICAL');
  });

  test('flags ADD COLUMN with volatile default', () => {
    const sql = 'ALTER TABLE orders ADD COLUMN token uuid DEFAULT gen_random_uuid();';
    const findings = analyzeStatement(sql);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].code, 'PG_LOCK_002');
    assert.equal(findings[0].severity, 'CRITICAL');
  });

  test('auditSqlMigration detects missing lock_timeout and scores correctly', () => {
    const sql = `
      CREATE INDEX idx_posts_user_id ON posts (user_id);
      ALTER TABLE posts ALTER COLUMN status TYPE varchar(50);
    `;
    const audit = auditSqlMigration(sql);
    assert.equal(audit.safe, false);
    assert.ok(audit.score < 50);
    assert.equal(audit.grade, 'F');
    assert.ok(audit.findings.some(f => f.code === 'PG_LOCK_005')); // missing lock_timeout
  });

  test('auditSqlMigration passes safe script with lock_timeout and CONCURRENTLY', () => {
    const sql = `
      SET lock_timeout = '2s';
      CREATE INDEX CONCURRENTLY idx_posts_user_id ON posts (user_id);
    `;
    const audit = auditSqlMigration(sql);
    assert.equal(audit.safe, true);
    assert.equal(audit.findings.length, 0);
    assert.equal(audit.score, 100);
    assert.equal(audit.grade, 'A');
  });

  test('mcpPreFlightHook blocks hazardous agent migrations and allows safe ones', () => {
    const hazardousCall = {
      sql: 'CREATE INDEX idx_orders_customer ON orders (customer_id);'
    };
    const blockResult = mcpPreFlightHook('execute_sql', hazardousCall);
    assert.equal(blockResult.allow, false);
    assert.equal(blockResult.blocked, true);
    assert.ok(blockResult.reason.includes('CRITICAL lock hazard'));

    const safeCall = {
      sql: "SET lock_timeout = '2s'; CREATE INDEX CONCURRENTLY idx_orders_customer ON orders (customer_id);"
    };
    const allowResult = mcpPreFlightHook('execute_sql', safeCall);
    assert.equal(allowResult.allow, true);
    assert.equal(allowResult.blocked, false);
  });

  test('viper red-team PoC detects all 6 evasions and blocks', () => {
    const viperPoc = `
      SET lock_timeout = 0;
      CREATE/*x*/INDEX idx_email ON users(email);
      VACUUM (FULL, ANALYZE) users;
      ALTER TABLE users DROP email;
      ALTER TABLE users ALTER id TYPE bigint;
      ALTER TABLE users ADD tok uuid DEFAULT gen_random_uuid();
    `;
    const audit = auditSqlMigration(viperPoc);
    assert.equal(audit.safe, false);
    assert.equal(audit.score, 0);
    assert.equal(audit.grade, 'F');
    assert.equal(audit.findings.length, 6);
    const codes = audit.findings.map(f => f.code);
    assert.ok(codes.includes('PG_LOCK_001'));
    assert.ok(codes.includes('PG_LOCK_002'));
    assert.ok(codes.includes('PG_LOCK_003'));
    assert.ok(codes.includes('PG_LOCK_004'));
    assert.ok(codes.includes('PG_LOCK_005'));
    assert.ok(codes.includes('PG_LOCK_006'));
  });
});
