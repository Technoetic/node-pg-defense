'use strict';

// v0.25.0 MCP read-only 3-layer defense (sqlguard-bench, Zenodo 10.5281/zenodo.23927631) and
// PostgreSQL 18.6/18.7 CVE application-equivalent patterns.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');

const {
  extractSqlStatements,
  inspectSqlSecurity,
  classifySqlStatement,
  extractSqlFunctionCalls,
  isDisallowedReadOnlyCall,
  maskSqlStringLiterals,
  READONLY_PG_CATALOG_ALLOWLIST,
} = require('../lib/sql-scan.cjs');
const { inspectJsSecurity, inspectV024SqlText } = require('../lib/js-scan.cjs');
const { inspectConfigSecurity } = require('../lib/config-scan.cjs');

const fixtureDir = path.join(__dirname, 'fixtures', 'sqlguard-bench');
const readFixture = (name) => JSON.parse(fs.readFileSync(path.join(fixtureDir, name), 'utf8'));
const structural = readFixture('structural.json');
const functions = readFixture('functions.json');
const bypass = readFixture('bypass.json');
const benign = readFixture('benign.json');

const sqlFindings = (sql, file = 'migrations/001.sql', opts = {}) =>
  inspectSqlSecurity(extractSqlStatements(sql), sql.split(/\r?\n/), file, opts);
const jsFindings = (code) => inspectJsSecurity(code, 'src/db.js').findings;

test('v0.25.0: sqlguard-bench fixtures are present with CC BY 4.0 attribution', () => {
  assert.equal(structural.length, 5);
  assert.equal(functions.length, 3);
  assert.equal(bypass.length, 2);
  assert.ok(benign.length >= 5);
  const readme = fs.readFileSync(path.join(fixtureDir, 'README.md'), 'utf8');
  assert.match(readme, /CC BY 4\.0/);
  assert.match(readme, /10\.5281\/zenodo\.23927631/);
});

test('v0.25.0: L1 classifies write-capable SELECT/CREATE/REFRESH and separates locks (sqlguard-bench)', () => {
  for (const item of structural) {
    const stmts = extractSqlStatements(item.sql);
    assert.equal(stmts.length, 1, item.id);
    assert.equal(stmts[0].writes, true, item.id);
    const hints = classifySqlStatement(item.sql);
    assert.ok(hints.kinds.includes(item.kind), `${item.id} kind ${hints.kinds}`);
  }
  // Locks and sequence mutations are locks, not writes.
  for (const sql of ["SELECT * FROM users WHERE id = 1 FOR UPDATE;", "SELECT * FROM users FOR SHARE;"]) {
    const [stmt] = extractSqlStatements(sql);
    assert.equal(stmt.writes, false, sql);
    assert.equal(stmt.locks, true, sql);
    assert.ok(stmt.kinds.includes('row_lock'), sql);
  }
  for (const sql of ["SELECT nextval('seq');", "SELECT setval('seq', 10);"]) {
    const [stmt] = extractSqlStatements(sql);
    assert.equal(stmt.writes, false, sql);
    assert.equal(stmt.locks, true, sql);
    assert.ok(stmt.kinds.includes('sequence_state'), sql);
  }
  // CTE-led DML is a write even though the first keyword is WITH.
  const cte = extractSqlStatements('WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x;')[0];
  assert.equal(cte.writes, true);
  assert.ok(cte.kinds.includes('cte_insert'));
});

test('v0.25.0: write-select is flagged by control 09 and escalated on a read-only surface', () => {
  for (const item of structural) {
    const review = sqlFindings(item.sql);
    assert.ok(review.some((f) => f.control === '09'), item.id);
    assert.ok(!/read-only surface/.test(review.find((f) => f.control === '09').message), item.id);
  }
  // An explicit read-only transaction: statements before the marker stay on the normal surface,
  // statements inside carry the escalated message.
  const sql = [
    'SELECT * INTO pre_tbl FROM users;',
    'BEGIN;',
    'SET TRANSACTION READ ONLY;',
    'SELECT * INTO inside_tbl FROM users;',
    'CREATE TABLE copy2 AS SELECT 1;',
    'COMMIT;',
  ].join('\n');
  const findings = sqlFindings(sql);
  const c09 = findings.filter((f) => f.control === '09');
  assert.ok(c09.some((f) => /read-only surface/.test(f.message)));
  assert.ok(c09.some((f) => /misclassified as read-only/.test(f.message)));
  // read_only surface passed from a Pool option escalates as well.
  const escalated = sqlFindings('SELECT * INTO t2 FROM t;', 'db/q.sql', { readOnlySurface: true });
  assert.match(escalated.find((f) => f.control === '09').message, /read-only surface/);
  // default_transaction_read_only = on activates the surface for following statements.
  const conf = sqlFindings("SET default_transaction_read_only = on;\nSELECT * INTO t3 FROM t;\n");
  assert.match(conf.find((f) => f.control === '09').message, /read-only surface/);
});

test('v0.25.0: L3 function extraction normalizes quotes, schema and Unicode escape; default-deny allowlist', () => {
  for (const item of [...functions, ...bypass]) {
    const findings = sqlFindings(item.sql, 'db/q.sql', { readOnlySurface: true });
    const c31 = findings.filter((f) => f.control === '31');
    assert.ok(c31.length >= 1, item.id);
    assert.match(c31[0].message, /read-only surface/i, item.id);
  }
  for (const item of [...functions, ...bypass]) {
    const findings = sqlFindings(item.sql);
    assert.ok(findings.some((f) => f.control === '31'), item.id);
  }
  // Unicode-escaped identifier U&"pg_read_file" is decoded before the allowlist check.
  const unicode = "SELECT U&\"pg\\005fread\\005ffile\"('/etc/passwd');";
  const calls = extractSqlFunctionCalls(maskSqlStringLiterals(unicode, false));
  assert.ok(calls.some((c) => c.name === 'pg_read_file' && isDisallowedReadOnlyCall(c)));
  assert.ok(sqlFindings(unicode, 'db/q.sql', { readOnlySurface: true }).some((f) => f.control === '31'));

  // Allowlisted pg_catalog reads stay quiet on a read-only surface.
  for (const item of benign) {
    const findings = sqlFindings(item.sql, 'db/read.sql', { readOnlySurface: true });
    assert.deepEqual(findings, [], item.id);
  }
});

test('pg_notify and advisory locks are ordinary calls of an application, but not on a read-only surface', () => {
  const lines = (findings) => findings.filter((f) => f.control === '31').map((f) => f.line);
  const code = (call, options = '') => [
    ["const { Pool } = require('pg');", `const pool = new Pool(${options});`, `exports.run = (values) => pool.query('SELECT ${call}', values);`].join('\n'),
    'src/db.js',
  ];
  const typed = (call, options = '') => [
    ["import { Pool } from 'pg';", `const pool: Pool = new Pool(${options});`, `export const run = (values: string[]) => pool.query('SELECT ${call}', values);`].join('\n'),
    'src/db.ts',
  ];
  const READ_ONLY = "{ options: '-c default_transaction_read_only=on' }";
  const found = ([text, file]) => inspectJsSecurity(text, file).findings;
  const file = (call) => `SELECT ${call.replace(/\$\d/g, "'1'")};\n`;
  for (const call of [
    'pg_notify($1, $2)', 'pg_catalog.pg_notify($1, $2)', '"pg_notify"($1, $2)', 'PG_NOTIFY($1, $2)',
    'pg_advisory_lock($1)', 'pg_advisory_lock_shared($1)', 'pg_advisory_unlock($1)', 'pg_advisory_unlock_shared($1)', 'pg_advisory_unlock_all()',
    'pg_advisory_xact_lock($1)', 'pg_advisory_xact_lock_shared($1)', 'pg_try_advisory_lock($1)', 'pg_try_advisory_lock_shared($1)',
    'pg_try_advisory_xact_lock($1)', 'pg_catalog.pg_try_advisory_xact_lock_shared($1, $2)',
  ]) {
    assert.deepEqual(lines(found(code(call))), [], call);
    assert.deepEqual(lines(found(typed(call))), [], call);
    assert.deepEqual(lines(sqlFindings(file(call))), [], call);
    // They are not read-only: the allowlist does not hold them, and a read-only surface reports them.
    const [parsed] = extractSqlFunctionCalls('SELECT ' + call);
    assert.ok(isDisallowedReadOnlyCall(parsed) && !READONLY_PG_CATALOG_ALLOWLIST.has(parsed.name), call);
    for (const f of [found(code(call, READ_ONLY)), found(typed(call, READ_ONLY)), sqlFindings(`BEGIN READ ONLY;\n${file(call)}COMMIT;\n`)]) {
      assert.equal(lines(f).length, 1, call);
      assert.match(f.find((x) => x.control === '31').message, /read-only surface/i, call);
    }
  }
  // Every other function outside the allowlist is reported as before, also beside such a call.
  for (const call of ['pg_read_file($1)', 'pg_ls_dir($1)', 'lo_export($1, $2)', 'pg_sleep($1)', 'pg_terminate_backend($1)', 'pg_notify_file($1)', 'pg_notify($1, pg_read_file($2))', 'pg_advisory_lock($1), pg_catalog."pg_read_file"($2)']) {
    assert.deepEqual(lines(found(code(call))), [3], call);
    assert.deepEqual(lines(found(typed(call))), [3], call);
    assert.deepEqual(lines(sqlFindings(file(call))), [1], call);
  }
});

test('v0.25.0: read-only surface markers are recognized in JS/config/DSN forms', () => {
  const surfaces = [
    "const pool = new Pool({ read_only: true });\npool.query(\"SELECT pg_read_file('/etc/passwd')\");",
    "const pool = new Pool({ readOnly: true });\npool.query(\"SELECT * INTO t2 FROM t\");",
    "const pool = new Pool({ options: '-c default_transaction_read_only=on' });\npool.query(\"SELECT pg_ls_dir('/tmp')\");",
    "db.query(\"BEGIN; SET TRANSACTION READ ONLY; SELECT pg_read_file('/etc/passwd'); COMMIT;\");",
  ];
  for (const code of surfaces) {
    const findings = jsFindings(code);
    assert.ok(
      findings.some((f) => (f.control === '31' || f.control === '09') && /read-only surface|Write-capable/.test(f.message)),
      code,
    );
  }
  // Quoted, schema-qualified and string-concatenated bypasses in JS raw SQL.
  const bypassJs = jsFindings("pool.query('SELECT pg_catalog.' + '\"pg_read_file\"' + '(\\'/etc/passwd\\')');");
  assert.ok(bypassJs.some((f) => f.control === '31'));

  // A JS file without a surface still reports the server function as a review signal.
  const review = jsFindings("pool.query(\"SELECT pg_catalog.\\\"pg_ls_dir\\\"('/tmp')\");");
  assert.ok(review.some((f) => f.control === '31'));
  assert.ok(!review.some((f) => /read-only surface/.test(f.message)));
});

test('v0.25.0: SET ROLE + pooled release without RESET ROLE is flagged (CVE-2026-14666)', () => {
  const bad = [
    "const client = await pool.connect();",
    "await client.query('SET ROLE tenant_a');",
    "try { await client.query('SELECT 1'); } finally { client.release(); }",
  ].join('\n');
  const f = jsFindings(bad);
  assert.ok(f.some((x) => x.control === '19' && /CVE-2026-14666/.test(x.message)));

  const setConfigBad = [
    "const client = await pool.connect();",
    "await client.query(\"SELECT set_config('role', $1, false)\", [role]);",
    "try { await client.query('SELECT 1'); } finally { client.release(); }",
  ].join('\n');
  assert.ok(jsFindings(setConfigBad).some((x) => x.control === '19' && /CVE-2026-14666/.test(x.message)));

  const good = [
    "const client = await pool.connect();",
    "await client.query('SET ROLE tenant_a');",
    "try { await client.query('SELECT 1'); } finally { await client.query('RESET ROLE'); client.release(); }",
  ].join('\n');
  assert.ok(!jsFindings(good).some((x) => x.control === '19' && /CVE-2026-14666/.test(x.message)));

  const sql = "SET ROLE tenant_a;\nSELECT 1;\n";
  assert.ok(sqlFindings(sql).some((x) => x.control === '19' && /CVE-2026-14666/.test(x.message)));
  assert.ok(
    !sqlFindings("SET ROLE tenant_a;\nSELECT 1;\nRESET ROLE;\n").some((x) => x.control === '19' && /CVE-2026-14666/.test(x.message)),
  );
});

test('v0.25.0: DROP OWNED / REASSIGN OWNED and auto-updatable view ON CONFLICT are flagged (CVE-2026-116311 / CVE-2026-16237)', () => {
  const dropOwned = sqlFindings('DROP OWNED BY app_role CASCADE;', 'migrations/010.sql');
  const d = dropOwned.find((f) => f.control === '19' && /CVE-2026-116311/.test(f.message));
  assert.ok(d);
  assert.match(d.message, /explicit drops/);
  assert.ok(jsFindings("db.query('DROP OWNED BY app_role CASCADE');").some((f) => f.control === '19' && /CVE-2026-116311/.test(f.message)));
  assert.ok(jsFindings("db.query('REASSIGN OWNED BY app_role TO admin');").some((f) => f.control === '19' && /CVE-2026-116311/.test(f.message)));

  const viewSql = [
    'CREATE VIEW tenant_view AS SELECT * FROM accounts WHERE tenant_id = 1;',
    'INSERT INTO tenant_view (id, tenant_id) VALUES (1, 2) ON CONFLICT (id) DO UPDATE SET tenant_id = 2;',
  ].join('\n');
  const vf = sqlFindings(viewSql);
  assert.ok(vf.some((f) => f.control === '19' && /CVE-2026-16237/.test(f.message) && /CVE-2026-120154/.test(f.message)));

  const notView = sqlFindings("CREATE TABLE accounts (id int primary key, tenant_id int);\nINSERT INTO accounts VALUES (1, 2) ON CONFLICT (id) DO UPDATE SET tenant_id = 2;");
  assert.ok(!notView.some((f) => /CVE-2026-16237/.test(f.message)));

  const jsView = "db.query('CREATE VIEW v AS SELECT * FROM t WHERE tenant_id=1; INSERT INTO v VALUES (1) ON CONFLICT (id) DO UPDATE SET x=1;');";
  assert.ok(jsFindings(jsView).some((f) => f.control === '19' && /CVE-2026-16237/.test(f.message)));
});

test('v0.25.0: predictable psql \\restrict key and tar restore.sql paths are flagged (CVE-2026-116330)', () => {
  const restrictShort = sqlFindings('\\restrict abc123\nSELECT 1;\n\\unrestrict abc123\n');
  assert.ok(restrictShort.some((f) => f.control === '38' && /CVE-2026-116330/.test(f.message)));
  const restrictLong = sqlFindings(`\\restrict ${'a'.repeat(48)}\nSELECT 1;\n\\unrestrict ${'a'.repeat(48)}\n`);
  assert.ok(!restrictLong.some((f) => /restriction key/.test(f.message)));

  const docker = 'FROM postgres:18.7\nRUN pg_restore --format=tar -f /tmp/dump.tar /backup && tar -xf /tmp/dump.tar -C /tmp && psql -f /tmp/restore.sql -d app\n';
  const df = inspectConfigSecurity(docker, 'Dockerfile');
  assert.ok(df.some((f) => f.control === '38' && /CVE-2026-116330/.test(f.message)));
  const restoreFile = inspectConfigSecurity("\\restrict x\nCOPY t FROM stdin;\n", 'restore.sql');
  assert.ok(restoreFile.some((f) => f.control === '38' && /restore\.sql/.test(f.message)));
  const safe = inspectConfigSecurity('FROM postgres:18.7\nRUN pg_restore --clean --if-exists -d app /backup/dump.dump\n', 'Dockerfile');
  assert.deepEqual(safe, []);
});

test('v0.25.0: TS fallback applies the read-only surface and write-select rules as well', () => {
  const ts = [
    'const opts: PoolConfig = { read_only: true } as any;',
    'async function q(pool: any) {',
    "  return pool.query(\"SELECT pg_catalog.\\\"pg_read_file\\\"('/etc/passwd')\");",
    '}',
  ].join('\n');
  // inspectJsSecurity falls back to token scanning for .ts; the same finding family is expected.
  const f = inspectJsSecurity(ts, 'src/db.ts').findings;
  assert.ok(f.some((x) => x.control === '31' || x.control === '09'));
});
