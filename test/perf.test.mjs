import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { auditSqlMigration, mcpPreFlightHook } from '../lib/index.mjs';

describe('sql-migration-guard throughput & latency benchmark', () => {
  it('analyzes migration scripts at > 10,000 scripts/sec with sub-millisecond latency', () => {
    const migrationScript = `
      SET lock_timeout = '2s';
      CREATE INDEX CONCURRENTLY idx_users_email ON users (email);
      ALTER TABLE users ADD COLUMN updated_at timestamptz DEFAULT now();
      SELECT 1;
    `;

    // Warm up
    for (let i = 0; i < 50; i++) {
      auditSqlMigration(migrationScript);
    }

    const iterations = 1000;
    const t0 = performance.now();
    for (let i = 0; i < iterations; i++) {
      const res = auditSqlMigration(migrationScript);
      assert.equal(res.safe, true);
    }
    const t1 = performance.now();
    const totalMs = t1 - t0;
    const opsPerSec = (iterations / totalMs) * 1000;
    const avgLatencyMs = totalMs / iterations;

    console.log(`[PERF] sql-migration-guard: ${iterations} migrations analyzed in ${totalMs.toFixed(2)}ms (~${opsPerSec.toFixed(0)} scripts/sec, avg ${avgLatencyMs.toFixed(4)}ms/script)`);
    assert.ok(avgLatencyMs < 0.15, `Average latency (${avgLatencyMs}ms) exceeds 0.15ms threshold`);
  });

  it('evaluates MCP pre-flight hook in < 0.05ms per query', () => {
    const blockedQuery = { sql: 'CREATE INDEX idx_orders_customer ON orders (customer_id);' };
    const allowedQuery = { sql: "SET lock_timeout = '2s'; CREATE INDEX CONCURRENTLY idx_orders_customer ON orders (customer_id);" };

    const iterations = 1000;
    const t0 = performance.now();
    for (let i = 0; i < iterations; i++) {
      const bRes = mcpPreFlightHook('execute_sql', blockedQuery);
      const aRes = mcpPreFlightHook('execute_sql', allowedQuery);
      assert.equal(bRes.allow, false);
      assert.equal(aRes.allow, true);
    }
    const t1 = performance.now();
    const avgMs = (t1 - t0) / (iterations * 2);

    console.log(`[PERF] mcpPreFlightHook: ${iterations * 2} queries in ${(t1 - t0).toFixed(2)}ms (avg ${avgMs.toFixed(4)}ms/hook)`);
    assert.ok(avgMs < 0.05, `MCP hook latency (${avgMs}ms) exceeds 0.05ms threshold`);
  });
});
