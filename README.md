# sql-migration-guard 🛡️

> Zero-dependency Postgres & Supabase DDL Lock-Hazard Linter & MCP Pre-Flight Hook.

Prevents autonomous AI coding agents (Claude Code, Codex, Supabase MCP) and developers from executing dangerous locking DDL that freezes production databases.

---

## 🎯 The Problem

AI coding agents given database access (via Supabase MCP, raw SQL tools, or migration scripts) frequently generate DDL that acquires `ACCESS EXCLUSIVE` or `SHARE` table locks:
1. **`CREATE INDEX` without `CONCURRENTLY`:** Acquires a `SHARE` lock, blocking all `INSERT`, `UPDATE`, and `DELETE` queries for the duration of the index build.
2. **`VACUUM FULL`:** Freezes both reads and writes across the entire table.
3. **`ADD COLUMN ... DEFAULT <volatile>`:** Forces a full table scan and rewrite under exclusive lock.
4. **Missing `lock_timeout`:** When an exclusive DDL lock waits behind a long query, all subsequent incoming queries queue up behind it, causing connection pool exhaustion and cascading production outages.

`sql-migration-guard` serves as both a **CLI/CI gate** and a **drop-in MCP pre-flight hook** intercepting agent database tool calls.

---

## 🚀 Quickstart

Run directly without installation:

```bash
# Scan a directory of Supabase migrations
npx sql-migration-guard ./supabase/migrations

# Scan an inline SQL statement
npx sql-migration-guard --sql "CREATE INDEX idx_user ON users(email);"

# Run in CI with strict JSON reporting
npx sql-migration-guard --strict --json ./migrations
```

---

## 🤖 MCP Pre-Flight Hook

Integrate directly into any MCP agent harness or server:

```javascript
import { mcpPreFlightHook } from 'sql-migration-guard';

// In your tool execution router:
function beforeToolCall(toolName, args) {
  if (toolName === 'execute_sql' || toolName === 'apply_migration') {
    const verdict = mcpPreFlightHook(toolName, args);
    if (!verdict.allow) {
      throw new Error(verdict.reason);
    }
  }
}
```

---

## 📊 Lock Hazards Checked

| Code | Severity | Description | Remediation |
| :--- | :--- | :--- | :--- |
| `PG_LOCK_001` | **CRITICAL** | `CREATE INDEX` without `CONCURRENTLY` | Add `CONCURRENTLY` keyword |
| `PG_LOCK_002` | **CRITICAL** | `ADD COLUMN` with volatile `DEFAULT` | Add column without default, backfill in batches |
| `PG_LOCK_003` | **HIGH** | `DROP TABLE` or `DROP COLUMN` | Safe two-phase deprecation |
| `PG_LOCK_004` | **HIGH** | `ALTER COLUMN TYPE` rewrite | Backfill new column asynchronously |
| `PG_LOCK_005` | **MEDIUM** | Missing `SET lock_timeout` | Add `SET lock_timeout = '2s';` |
| `PG_LOCK_006` | **CRITICAL** | `VACUUM FULL` exclusive lock | Use standard `VACUUM` or `pg_repack` |

---

## 📄 License
MIT © TheMoonlightLabs & @soren
