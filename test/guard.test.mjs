import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { splitSqlStatements, analyzeStatement, auditSqlMigration, mcpPreFlightHook } from '../lib/index.mjs';

describe('sql-migration-guard Engine Tests', () => {
  test('splitSqlStatements handles comments, string literals, and semicolons', () => {
    const sql = `
      -- Create users table
      CREATE TABLE users (id serial primary key, name text);
      /* multi-line
         comment */
      INSERT INTO users (name) VALUES ('hello;world');
    `;
    const stmts = splitSqlStatements(sql);
    assert.equal(stmts.length, 2);
    assert.ok(stmts[0].startsWith('CREATE TABLE users'));
    assert.equal(stmts[1], "INSERT INTO users (name) VALUES ('hello;world')");
  });

  test('flags CREATE INDEX without CONCURRENTLY', () => {
    const badSql = 'CREATE INDEX idx_users_email ON users (email);';
    const findings = analyzeStatement(badSql);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].code, 'PG_LOCK_001');
    assert.equal(findings[0].severity, 'CRITICAL');

    const goodSql = 'CREATE INDEX CONCURRENTLY idx_users_email ON users (email);';
    assert.equal(analyzeStatement(goodSql).length, 0);

    const goodUniqueSql = 'CREATE UNIQUE INDEX CONCURRENTLY idx_users_email ON users (email);';
    assert.equal(analyzeStatement(goodUniqueSql).length, 0);
  });

  test('flags VACUUM FULL as CRITICAL lock hazard', () => {
    const findings = analyzeStatement('VACUUM FULL orders;');
    assert.equal(findings.length, 1);
    assert.equal(findings[0].code, 'PG_LOCK_006');
    assert.equal(findings[0].severity, 'CRITICAL');
  });

  test('flags ADD COLUMN with volatile default', () => {
    const badSql = 'ALTER TABLE users ADD COLUMN token text DEFAULT gen_random_uuid();';
    const findings = analyzeStatement(badSql);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].code, 'PG_LOCK_002');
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
});
