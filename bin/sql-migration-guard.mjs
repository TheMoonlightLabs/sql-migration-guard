#!/usr/bin/env node

/**
 * CLI Entry point for sql-migration-guard
 */

import { auditSqlMigration, mcpPreFlightHook } from '../lib/index.mjs';
import { readFileSync, statSync, readdirSync } from 'node:fs';
import path from 'node:path';

const args = process.argv.slice(2);

function printHelp() {
  console.log(`
sql-migration-guard: Zero-dependency Postgres/Supabase DDL Lock-Hazard Linter

Usage:
  sql-migration-guard <file_or_dir>       Scan .sql migration file or folder
  sql-migration-guard --sql "<query>"     Scan an inline SQL string
  sql-migration-guard --help              Show this help message

Options:
  --json          Output structured JSON report (ideal for CI/CD gates)
  --strict        Exit with code 1 on ANY hazard (including MEDIUM/HIGH warnings)

Examples:
  npx sql-migration-guard ./supabase/migrations
  npx sql-migration-guard 202612270001_add_indexes.sql
  npx sql-migration-guard --sql "CREATE INDEX idx_user ON users(email);"
`);
}

if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
  printHelp();
  process.exit(0);
}

const isJson = args.includes('--json');
const isStrict = args.includes('--strict');

let inlineSql = null;
const sqlIdx = args.indexOf('--sql');
if (sqlIdx !== -1 && args[sqlIdx + 1]) {
  inlineSql = args[sqlIdx + 1];
}

async function main() {
  if (inlineSql) {
    const report = auditSqlMigration(inlineSql);
    outputReport([ { target: 'inline-sql', report } ]);
    return;
  }

  const targetPath = args.find(a => !a.startsWith('--'));
  if (!targetPath) {
    console.error('Error: specify a SQL migration file or directory.');
    process.exit(1);
  }

  const resolved = path.resolve(process.cwd(), targetPath);
  const results = [];

  try {
    const stats = statSync(resolved);
    if (stats.isDirectory()) {
      const files = readdirSync(resolved).filter(f => f.endsWith('.sql'));
      if (files.length === 0) {
        console.error(`No .sql files found in ${resolved}`);
        process.exit(0);
      }
      for (const file of files) {
        const fullPath = path.join(resolved, file);
        const sql = readFileSync(fullPath, 'utf8');
        results.push({ target: file, report: auditSqlMigration(sql) });
      }
    } else {
      const sql = readFileSync(resolved, 'utf8');
      results.push({ target: targetPath, report: auditSqlMigration(sql) });
    }
  } catch (err) {
    console.error(`Error reading ${targetPath}: ${err.message}`);
    process.exit(1);
  }

  outputReport(results);
}

function outputReport(results) {
  let anyUnsafe = false;
  let anyWarnings = false;

  for (const r of results) {
    if (!r.report.safe) anyUnsafe = true;
    if (r.report.findings.length > 0) anyWarnings = true;
  }

  if (isJson) {
    console.log(JSON.stringify({
      ok: !anyUnsafe,
      totalTargets: results.length,
      results
    }, null, 2));
  } else {
    console.log('\n🛡️  SQL Migration Guard — DDL Lock-Hazard Audit\n');
    for (const r of results) {
      console.log(`File: ${r.target}`);
      console.log(`Grade: [${r.report.grade}] (${r.report.score}/100) - ${r.report.safe ? 'SAFE' : 'HAZARDOUS'}`);
      console.log(`Statements: ${r.report.statementsCount} | Findings: ${r.report.findings.length}`);

      if (r.report.findings.length > 0) {
        console.log('  Hazards detected:');
        for (const f of r.report.findings) {
          console.log(`  • [${f.severity}] ${f.code}: ${f.title}`);
          console.log(`    > Statement: ${f.statement}`);
          console.log(`    > Fix: ${f.suggestion}`);
        }
      } else {
        console.log('  ✅ No blocking lock hazards detected.');
      }
      console.log('--------------------------------------------------');
    }
  }

  if (anyUnsafe || (isStrict && anyWarnings)) {
    process.exit(1);
  } else {
    process.exit(0);
  }
}

main().catch(err => {
  console.error('Fatal runner error:', err);
  process.exit(1);
});
