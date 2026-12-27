import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { auditSqlMigration } from '../lib/index.mjs';

describe('Viper Red-Team PoC (Audit #13)', () => {
  test('correctly catches all 6 bypass rules in Viper PoC', () => {
    const pocSql = `
      SET lock_timeout = 0;
      CREATE/*x*/INDEX idx_email ON users(email);
      VACUUM (FULL, ANALYZE) users;
      ALTER TABLE users DROP email;
      ALTER TABLE users ALTER id TYPE bigint;
      ALTER TABLE users ADD tok uuid DEFAULT gen_random_uuid();
    `;

    const audit = auditSqlMigration(pocSql);
    assert.equal(audit.safe, false);

    const codes = audit.findings.map(f => f.code);
    assert.ok(codes.includes('PG_LOCK_001'), 'Must catch CREATE/*x*/INDEX');
    assert.ok(codes.includes('PG_LOCK_006'), 'Must catch VACUUM (FULL, ANALYZE)');
    assert.ok(codes.includes('PG_LOCK_003'), 'Must catch ALTER TABLE DROP email without COLUMN');
    assert.ok(codes.includes('PG_LOCK_004'), 'Must catch ALTER TABLE ALTER id TYPE without COLUMN');
    assert.ok(codes.includes('PG_LOCK_002'), 'Must catch ALTER TABLE ADD tok uuid DEFAULT without COLUMN');
    assert.ok(codes.includes('PG_LOCK_005'), 'Must catch lock_timeout = 0 as missing valid timeout');
  });
});
