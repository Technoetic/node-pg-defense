'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { assessControls } = require('../lib/controls.cjs');
const { stripJsComments, stripJsCommentsLinear, inspectJsSecurity } = require('../lib/js-scan.cjs');
const { extractSqlStatements, inspectSqlSecurity } = require('../lib/sql-scan.cjs');
const { inspectConfigSecurity } = require('../lib/config-scan.cjs');
const { inspectAdvisories } = require('../lib/advisories.cjs');
const { scanProject } = require('../lib/workspace.cjs');
const { assertLinear } = require('./linear-time.test.cjs');

const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');

function runCheck(t, files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v040-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  const r = spawnSync(process.execPath, [cli, 'check', '--project', dir, '--json'], {
    encoding: 'utf8',
  });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
}

test('B1: workspace scans pg_hba.conf/pg_ident.conf and detects TLS + auth weaknesses without echoing values', (t) => {
  const canaryPass = 'CANARY_DB_SECRET_999';
  const report = runCheck(t, {
    'package.json': JSON.stringify({ name: 'tls-fixture', dependencies: { pg: '^8.13.0' } }),
    'pg_hba.conf': [
      '# safe comment: host all all 0.0.0.0/0 trust',
      'host all all 0.0.0.0/0 trust',
      'hostnossl app app_user 10.0.0.0/8 scram-sha-256',
      'host all all 0.0.0.0/0 reject',
      'hostssl app app_user 10.0.0.0/8 scram-sha-256',
    ].join('\n'),
    'pg_ident.conf': '# identity map\n',
    'postgresql.conf': [
      '# ssl = off',
      'ssl = off',
      'password_encryption = md5',
      "listen_addresses = '*'",
    ].join('\n'),
    'pgbouncer.ini': [
      '; auth_type = trust',
      '[pgbouncer]',
      'auth_type = trust',
      'client_tls_sslmode = disable',
      'server_tls_sslmode = prefer',
    ].join('\n'),
    'src/db.js': [
      "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
      "const { Pool } = require('pg');",
      'const pool = new Pool({',
      `  connectionString: 'postgresql://app:${canaryPass}@db.internal:5432/prod?sslmode=disable',`,
      '  ssl: { rejectUnauthorized: false },',
      '});',
      "const pool2 = new Pool({ connectionString: 'postgresql://app@db.internal:5432/prod?sslmode=require' });",
      "const safePool = new Pool({ password: process.env.PGPASSWORD, ssl: { rejectUnauthorized: true } });",
      'module.exports = { pool, pool2, safePool };',
    ].join('\n'),
  });

  // pg_hba.conf and pg_ident.conf must both be scanned
  assert.equal(report.summary.scannedFiles, 6);
  // Zero leakage of synthetic password canary anywhere in report JSON
  assert.ok(!JSON.stringify(report).includes(canaryPass));

  const c35 = report.controls.find((c) => c.id === '35');
  const c36 = report.controls.find((c) => c.id === '36');
  const c37 = report.controls.find((c) => c.id === '37');
  assert.ok(c35.evidence.some((e) => e.file === 'src/db.js' && e.line === 4));
  assert.equal(c36.evidence.length, 5);
  assert.ok(c37.evidence.some((e) => e.file === 'pg_hba.conf' && e.line === 2));
  assert.ok(c37.evidence.some((e) => e.file === 'postgresql.conf' && e.line === 3));
  assert.ok(c37.evidence.some((e) => e.file === 'pgbouncer.ini' && e.line === 3));

  // All high-signal TLS findings appear in report.findings even beyond the 5-item per-control evidence cap
  const f36 = report.findings.filter((f) => f.control === '36');
  assert.ok(f36.some((f) => f.file === 'src/db.js' && f.line === 1));
  assert.ok(f36.some((f) => f.file === 'src/db.js' && f.line === 4));
  assert.ok(f36.some((f) => f.file === 'src/db.js' && f.line === 5));
  assert.ok(f36.some((f) => f.file === 'src/db.js' && f.line === 7 && /verify-full/.test(f.message)));
  assert.ok(f36.some((f) => f.file === 'postgresql.conf' && f.line === 2));
  assert.ok(f36.some((f) => f.file === 'pgbouncer.ini' && f.line === 4));
  assert.ok(f36.some((f) => f.file === 'pg_hba.conf' && f.line === 2));

  // Verify safe pg_hba reject / hostssl lines do NOT produce config-scan findings
  const hbaFindings = inspectConfigSecurity(
    [
      '# host all all 0.0.0.0/0 trust',
      'host all all 0.0.0.0/0 reject',
      'hostssl app app_user 10.0.0.0/8 scram-sha-256',
      'host all all 127.0.0.1/32 scram-sha-256',
    ].join('\n'),
    'pg_hba.conf',
  );
  assert.deepEqual(hbaFindings, []);
});

test('B2: detects hardcoded DSNs and compose passwords while ignoring env placeholders', (t) => {
  const canaryCompose = 'CANARY_COMPOSE_SECRET_777';
  const canaryPool = 'CANARY_POOL_SECRET_888';
  const report = runCheck(t, {
    'package.json': JSON.stringify({ name: 'sec-fixture', dependencies: { pg: '^8.13.0' } }),
    'docker-compose.yml': [
      'services:',
      '  db:',
      '    image: postgres:17.12',
      '    environment:',
      `      POSTGRES_PASSWORD: ${canaryCompose}`,
      '      PGPASSWORD: ${SAFE_ENV_PASSWORD}',
    ].join('\n'),
    'src/pool.js': [
      "const { Pool } = require('pg');",
      `const bad = new Pool({ password: '${canaryPool}' });`,
      'const good = new Pool({ password: process.env.PGPASSWORD, connectionString: `postgresql://u:${pass}@h/db` });',
      'module.exports = { bad, good };',
    ].join('\n'),
  });

  const raw = JSON.stringify(report);
  assert.ok(!raw.includes(canaryCompose), 'compose password leaked');
  assert.ok(!raw.includes(canaryPool), 'pool password leaked');

  const f35 = report.findings.filter((f) => f.control === '35');
  assert.ok(f35.some((f) => f.file === 'docker-compose.yml' && f.line === 5));
  assert.ok(!f35.some((f) => f.file === 'docker-compose.yml' && f.line === 6));
  assert.ok(f35.some((f) => f.file === 'src/pool.js' && f.line === 2));
  assert.ok(!f35.some((f) => f.file === 'src/pool.js' && f.line === 3));
});

test('B3: covers modern Node.js PG drivers, ORM CVE sinks, and offline Control 30 advisories', (t) => {
  const report = runCheck(t, {
    'package.json': JSON.stringify({
      name: 'drivers-fixture',
      dependencies: {
        'pg-promise': '11.5.4',
        'drizzle-orm': '0.45.1',
        sequelize: '6.37.7',
        '@mikro-orm/postgresql': '6.6.15',
        'pg-format': '1.0.4',
      },
    }),
    'package-lock.json': JSON.stringify({
      name: 'drivers-fixture',
      lockfileVersion: 3,
      packages: {
        'node_modules/pg-promise': { version: '11.5.4' },
        'node_modules/drizzle-orm': { version: '0.45.1' },
        'node_modules/sequelize': { version: '6.37.7' },
        'node_modules/@mikro-orm/postgresql': { version: '6.6.15' },
        'node_modules/pg-format': { version: '1.0.4' },
        'node_modules/pg-connection-string': { version: '2.10.0' },
      },
    }),
    'docker-compose.yml': [
      'services:',
      '  db:',
      '    image: postgres:16.14',
      '  pooler:',
      '    image: edoburu/pgbouncer:v1.26.0-p0',
    ].join('\n'),
    'src/queries.js': [
      "const format = require('pg-format');",
      'async function runAll(req, db, sql, slonikSql, kyselySql, drizzleSql, pgClient) {',
      "  const q1 = sql.unsafe('SELECT * FROM users WHERE email = ' + req.query.email);",
      '  const q2 = slonikSql.unsafe`SELECT * FROM users WHERE role = ${req.query.role}`;',
      "  const q3 = kyselySql.raw('SELECT * FROM ' + req.query.tbl);",
      '  const q4 = drizzleSql.identifier(req.query.col);',
      "  const q5 = drizzleSql.raw('SELECT * FROM t WHERE a = ' + req.query.a);",
      "  const q6 = db.any('SELECT * FROM items WHERE price > -$1 AND tag = $2:raw', [req.query.n, req.query.tag]);",
      "  const q7 = format('SELECT * FROM users WHERE name = %s', req.query.name);",
      '  const q8 = pgClient.escapeLiteral(req.query.bio);',
      '  return [q1, q2, q3, q4, q5, q6, q7, q8];',
      '}',
    ].join('\n'),
  });

  // pg-promise alone is now recognized as PostgreSQL evidence
  assert.equal(report.stack, 'pg-promise');

  // The list of SQL places names the value and where it enters. The rules for one call stay where the list has
  // not read the call: the objects of lines 4 and 6 come from a caller, and their library is not known.
  const at = (line) => report.findings.filter((f) => f.file === 'src/queries.js' && f.line === line).map((f) => f.control);
  assert.deepEqual([3, 4, 5, 6, 7, 8].map(at), [['01'], ['06'], ['10'], ['10'], ['01'], ['01']]);
  // q7: the text is composed and the call that runs it was not seen. q8: quoting alone puts nothing into a text.
  assert.deepEqual([9, 10].map(at), [[], []]);
  assert.deepEqual(report.sqlSites.sites.filter((s) => s.line >= 9).map((s) => [s.line, s.level, s.origin]), [[9, 'check', 'request']]);

  // Offline CVE advisories on lockfile + compose images
  const f30 = report.findings.filter((f) => f.control === '30');
  assert.ok(f30.some((f) => /CVE-2025-29744/.test(f.message)));
  assert.ok(f30.some((f) => /CVE-2026-39356/.test(f.message)));
  assert.ok(f30.some((f) => /CVE-2026-30951/.test(f.message)));
  assert.ok(f30.some((f) => /CVE-2026-84993/.test(f.message)));
  assert.ok(f30.some((f) => /pg-format/.test(f.message)));
  // Since v0.32.0 pg-connection-string 2.x gets no standing sslmode warning, because no 2.x release has the weaker meaning.
  assert.ok(f30.some((f) => /pg-connection-string version is below 2\.13\.0/.test(f.message)));
  assert.ok(!f30.some((f) => /verify-full/.test(f.message)));
  assert.ok(f30.some((f) => /CVE-2026-120154/.test(f.message)));
  assert.ok(f30.some((f) => /CVE-2026-107350/.test(f.message)));

  // Patched versions produce zero Control 30 findings
  const cleanLock = JSON.stringify({
    packages: {
      'node_modules/pg-promise': { version: '11.5.5' },
      'node_modules/drizzle-orm': { version: '0.45.2' },
      'node_modules/sequelize': { version: '6.37.8' },
      'node_modules/@mikro-orm/postgresql': { version: '6.6.16' },
      'node_modules/@mikro-orm/sql': { version: '7.1.7' },
    },
  });
  assert.deepEqual(inspectAdvisories(cleanLock, 'package-lock.json'), []);
  assert.deepEqual(
    inspectAdvisories('services:\n  db:\n    image: postgres:17.12\n  p:\n    image: pgbouncer:1.26.2\n', 'docker-compose.yml'),
    [],
  );
});

test('B4 & B5: pgspot/splinter SQL semantics and 2025-2026 PG CVE guards distinguish safe vs unsafe SQL', () => {
  const sql = [
    '-- Safe SECURITY DEFINER with pinned empty search_path',
    'CREATE FUNCTION app.safe_fn(uid int) RETURNS void',
    "LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$",
    "BEGIN PERFORM pg_catalog.set_config('app.uid', uid::text, true); END;",
    '$$;',
    '',
    '-- UNSAFE SECURITY DEFINER missing SET search_path',
    'CREATE FUNCTION public.unsafe_fn(uid int) RETURNS void',
    'LANGUAGE plpgsql SECURITY DEFINER AS $$',
    'BEGIN UPDATE profiles SET active = true WHERE id = uid; END;',
    '$$;',
    '',
    'CREATE POLICY allow_all ON public.invoices FOR ALL USING (true);',
    'CREATE VIEW public.v_unsafe AS SELECT * FROM public.invoices;',
    'CREATE VIEW public.v_safe WITH (security_invoker = true) AS SELECT * FROM public.invoices;',
    'INSERT INTO public.invoices(id) VALUES (1) ON CONFLICT (id) DO UPDATE SET id = EXCLUDED.id;',
    'CREATE EXTENSION IF NOT EXISTS pgcrypto SCHEMA public;',
    "SELECT * FROM pg_create_logical_replication_slot('s1', 'test_decoding');",
    '\\unrestrict abc123',
    '\\! id',
  ].join('\n');

  const stmts = extractSqlStatements(sql);
  const findings = inspectSqlSecurity(stmts, sql.split('\n'), 'migrations/001.sql');

  // Safe SECURITY DEFINER (line 2) must NOT trigger unpinned finding; unsafe (line 8) MUST trigger
  assert.ok(!findings.some((f) => f.control === '16' && f.line === 2));
  assert.ok(findings.some((f) => f.control === '16' && f.line === 8));

  // Always-true RLS (line 13), unsafe view (line 14), safe view (line 15 quiet), ON CONFLICT (line 16)
  assert.ok(findings.some((f) => f.control === '19' && f.line === 13 && /always-true/i.test(f.message)));
  assert.ok(findings.some((f) => f.control === '19' && f.line === 14 && /security_invoker/.test(f.message)));
  assert.ok(!findings.some((f) => f.control === '19' && f.line === 15));
  assert.ok(findings.some((f) => f.control === '19' && f.line === 16 && /CVE-2026-120154/.test(f.message)));

  // Extension in public schema (line 17)
  assert.ok(findings.some((f) => f.control === '32' && f.line === 17));

  // Logical replication slot (line 18) and psql dump meta-commands (lines 19, 20)
  assert.ok(findings.some((f) => f.control === '38' && f.line === 18));
  assert.ok(findings.some((f) => f.control === '38' && f.line === 19));
  assert.ok(findings.some((f) => f.control === '38' && f.line === 20));

  // SQL comment lines (1 and 7) must NOT appear as Control 16 evidence
  const report = assessControls([{ path: 'migrations/001.sql', text: sql }]);
  const c16Lines = report.find((c) => c.id === '16').evidence.map((e) => e.line);
  assert.ok(!c16Lines.includes(1));
  assert.ok(!c16Lines.includes(7));
});

test('B6: Acorn comment stripping eliminates JS/SQL comment false positives without hiding string payloads', () => {
  const jsWithComments = [
    "// Documentation only: COPY users TO PROGRAM 'curl evil'",
    '/* Block comment: ALTER SYSTEM SET archive_command = "x"; */',
    'const ok = 1;',
  ].join('\n');
  const stripped = stripJsComments(jsWithComments);
  assert.equal(stripped.split('\n').length, 3);
  const report = assessControls([{ path: 'src/doc.js', text: jsWithComments }]);
  assert.deepEqual(report.find((c) => c.id === '31').evidence, []);
  assert.deepEqual(report.find((c) => c.id === '34').evidence, []);

  // Embedded SQL inside string literal MUST still be caught even with SQL block comment obfuscation
  const jsWithPayload = 'await client.query("ALTER /* hide */ SYSTEM RESET ALL");';
  const report2 = assessControls([{ path: 'src/run.js', text: jsWithPayload }]);
  assert.deepEqual(
    report2.find((c) => c.id === '34').evidence.map((e) => e.line),
    [1],
  );

  // AST rejects fake comment rejectUnauthorized: false, catches real property
  const safeAst = inspectJsSecurity('// ssl: { rejectUnauthorized: false }\nconst x = { rejectUnauthorized: true };', 'src/tls.js');
  assert.deepEqual(safeAst.findings, []);
  const badAst = inspectJsSecurity('const cfg = { ssl: { rejectUnauthorized: false } };', 'src/tls.js');
  assert.equal(badAst.findings.length, 1);
  assert.equal(badAst.findings[0].control, '36');
});

test('associate rejects forged custom detail strings to preserve zero-leakage invariant', () => {
  const report = assessControls([{ path: 'src/a.js', text: 'const x = 1;\n' }], {
    findings: [{ file: 'src/a.js', line: 1, control: '35', detail: 'FORGED_PRIVATE_CANARY' }],
  });
  assert.ok(!JSON.stringify(report).includes('FORGED_PRIVATE_CANARY'));
  assert.equal(report.find((c) => c.id === '35').evidence[0].detail, '코드 분석기가 검토를 요청한 위치');
});

test('scanProject accepts slonik and pg-promise as PostgreSQL stack evidence', (t) => {
  for (const drv of ['slonik', 'pg-promise']) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-drv-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'x', dependencies: { [drv]: '1.0.0' } }));
    const res = scanProject(dir);
    assert.equal(res.stack, drv);
  }
});

test('TypeScript fallback strips comments cleanly and v0.4.0 analyzers stay linear on large inputs', () => {
  const ts = [
    "// TypeScript comment: COPY t TO PROGRAM 'id'",
    'export const cfg: { ssl: { rejectUnauthorized: boolean } } = { ssl: { rejectUnauthorized: false } };',
  ].join('\n');
  const report = assessControls([{ path: 'src/config.ts', text: ts }]);
  assert.deepEqual(report.find((c) => c.id === '31').evidence, []);
  assert.deepEqual(
    report.find((c) => c.id === '36').evidence.map((e) => e.line),
    [2],
  );

  assertLinear(250000, (size, measure) => {
    const uri = 'postgresql://' + 'a'.repeat(size) + '\n';
    const hba = 'host all all ' + '10.0.0.1 '.repeat(size / 8);
    const compose = 'POSTGRES_PASSWORD: a' + ' '.repeat(size / 6) + '"x';
    const conflict = 'INSERT INTO t ON CONFLICT '.repeat(size / 10) + ';';
    measure('a long URI', () => assessControls([{ path: 'src/big.js', text: uri }]));
    measure('a long pg_hba.conf rule', () => inspectConfigSecurity(hba, 'pg_hba.conf'));
    measure('blanks before a quote', () => inspectConfigSecurity(compose, 'docker-compose.yml'));
    measure('many ON CONFLICT', () => inspectSqlSecurity(extractSqlStatements(conflict), [conflict], 'big.sql'));
    measure('many open brackets', () => stripJsCommentsLinear('/*x*/ =' + '/['.repeat(size / 6)));
  });
});

test('audit regressions: TS RegExp, TemplateLiteral DSNs, uselibpqcompat, pg_hba ::/0 & inline comments, SQL header-only checks, anchored images', () => {
  // 1. TS RegExp literals containing /*, //, and ' do not blind subsequent controls or corrupt quote state
  const tsRegex = [
    'const r1: RegExp = /[\\/*]/;',
    'const r2: RegExp = /https?:\\/\\//; const bad = { rejectUnauthorized: false };',
    "const r3: RegExp = /'/g;",
    "// COPY users TO PROGRAM 'id'",
    "const p: Pool = new Pool({ password: 'HardcodedTsPassword9!' });",
  ].join('\n');
  const tsReport = assessControls([{ path: 'src/re.ts', text: tsRegex }]);
  assert.deepEqual(tsReport.find((c) => c.id === '31').evidence, []);
  assert.deepEqual(tsReport.find((c) => c.id === '36').evidence.map((e) => e.line), [2]);
  assert.deepEqual(tsReport.find((c) => c.id === '35').evidence.map((e) => e.line), [5]);
  const tsFindings = inspectJsSecurity(tsRegex, 'src/re.ts').findings;
  assert.ok(tsFindings.some((f) => f.control === '36' && f.line === 2));
  assert.ok(tsFindings.some((f) => f.control === '35' && f.line === 5));

  // 2. TemplateLiteral DSNs and active uselibpqcompat=true downgrade are detected
  const tplJs = [
    'const u1 = `postgresql://app:SecretPass1!@${host}:5432/prod?sslmode=disable`;',
    "const u2 = 'postgresql://app@db:5432/prod?uselibpqcompat=true&sslmode=require';",
  ].join('\n');
  const tplFindings = inspectJsSecurity(tplJs, 'src/tpl.js').findings;
  assert.ok(tplFindings.some((f) => f.control === '35' && f.line === 1));
  assert.ok(tplFindings.some((f) => f.control === '36' && f.line === 1));
  assert.ok(tplFindings.some((f) => f.control === '36' && f.line === 2 && /uselibpqcompat/.test(f.message)));

  // 3. pg_hba ::/0 matched, reject ignored, inline comments ignored, dedup preserves both auth + CIDR findings
  const hbaMixed = [
    'hostssl app u ::/0 scram-sha-256',
    'host all all 0.0.0.0/0 reject',
    'hostssl app u 10.0.0.0/8 scram-sha-256 # formerly trust md5',
    'host all all 0.0.0.0/0 trust',
  ].join('\n');
  const hbaReport = assessControls([{ path: 'pg_hba.conf', text: hbaMixed }]);
  assert.deepEqual(hbaReport.find((c) => c.id === '37').evidence.map((e) => e.line), [1, 4]);
  const hbaSec = inspectConfigSecurity('host all all 0.0.0.0/0 trust\n', 'db\\pg_hba.conf');
  assert.equal(hbaSec.filter((f) => f.control === '37').length, 2);

  // 4. Control 04 matches pgPromise(), drizzle({...}), createPool('...') and Control 06 ignores currency "-$10"
  for (const snippet of ['pgPromise()', 'drizzle({ client })', "createPool('postgres://h/d')"]) {
    const r = assessControls([{ path: 'src/orm.js', text: snippet }]);
    assert.equal(r.find((c) => c.id === '04').evidence.length, 1, snippet);
  }
  assert.deepEqual(
    assessControls([{ path: 'src/price.js', text: 'const discount = "-$10";' }]).find((c) => c.id === '06').evidence,
    [],
  );

  // 5. SQL semantic bypasses blocked (body SET search_path, pg_temp-first, ALTER FUNCTION, view body literal, boolean shorthand)
  const sqlEdge = [
    'CREATE FUNCTION f_body_bypass() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN SET search_path = app; END $$;',
    'CREATE FUNCTION f_pgtemp_first() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_temp, app AS $$ BEGIN END $$;',
    'ALTER FUNCTION public.f_old() SECURITY DEFINER;',
    "CREATE VIEW v_body_spoof AS SELECT 'security_invoker = true';",
    'CREATE VIEW v_shorthand WITH (security_invoker) AS SELECT 1;',
  ].join('\n');
  const sqlF = inspectSqlSecurity(extractSqlStatements(sqlEdge), sqlEdge.split('\n'), 'edge.sql');
  assert.ok(sqlF.some((f) => f.control === '16' && f.line === 1));
  assert.ok(sqlF.some((f) => f.control === '16' && f.line === 2));
  assert.ok(sqlF.some((f) => f.control === '16' && f.line === 3));
  assert.ok(sqlF.some((f) => f.control === '19' && f.line === 4));
  assert.ok(!sqlF.some((f) => f.control === '19' && f.line === 5));
  assert.ok(sqlF.every((f) => !/SET search_path = ""/.test(f.message)));

  // 6. Compose/Dockerfile edge cases: quoted #secret, "p'w", ENV space-separated, whitespace-only ignored, anchored images + EOL postgres:13 + pg-format range
  const composeEdge = [
    'ENV POSTGRES_PASSWORD mysecret',
    'POSTGRES_PASSWORD: "#hashsecret"',
    'POSTGRES_PASSWORD: "p\'w"',
    'POSTGRES_PASSWORD: "   "',
    'POSTGRES_PASSWORD: "***"',
  ].join('\n');
  const cfgF = inspectConfigSecurity(composeEdge, 'deploy\\Dockerfile.prod');
  assert.deepEqual(cfgF.map((f) => f.line), [1, 2, 3]);
  const c35Edge = assessControls([{ path: 'Dockerfile.prod', text: composeEdge }]).find((c) => c.id === '35');
  assert.deepEqual(c35Edge.evidence.map((e) => e.line), [1, 2, 3]);

  const dockerImg = [
    'RUN echo "migrated from postgres:17.11"',
    'FROM --platform=linux/amd64 ghcr.io/org/postgres:17.11-alpine',
    'FROM postgres:13',
  ].join('\n');
  const imgF = inspectAdvisories(dockerImg, 'deploy\\Dockerfile');
  assert.deepEqual(imgF.map((f) => f.line), [2, 3]);

  // drizzle-orm 1.0.0-alpha.5 and pg-format range "^1.0.4" both flagged
  const pkgAdv = inspectAdvisories(
    JSON.stringify({ dependencies: { 'drizzle-orm': '1.0.0-alpha.5', 'pg-format': '^1.0.4' } }),
    'package.json',
  );
  assert.equal(pkgAdv.length, 2);

  // 7. Re-audit regressions: spaced KEY = "${VAR}" / "", single-quoted SECURITY DEFINER, SET search_path = DEFAULT, TS drizzle/kysely/slonik
  const safeSpacedCfg = [
    'POSTGRES_PASSWORD = "${SAFE_VAR}"',
    'POSTGRES_PASSWORD = ""',
    'POSTGRES_PASSWORD = "   "',
    'POSTGRES_PASSWORD : "${SAFE_VAR}"',
    'ENV POSTGRES_PASSWORD = "${SAFE_VAR}"',
  ].join('\n');
  assert.deepEqual(
    assessControls([{ path: 'Dockerfile.prod', text: safeSpacedCfg }]).find((c) => c.id === '35').evidence,
    [],
  );

  const sqlExtra = [
    "CREATE FUNCTION app.f1() RETURNS int LANGUAGE sql AS 'SELECT 1' SECURITY DEFINER;",
    "CREATE FUNCTION app.f2() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = DEFAULT AS $$ SELECT 1 $$;",
  ].join('\n');
  const sqlExtraF = inspectSqlSecurity(extractSqlStatements(sqlExtra), sqlExtra.split('\n'), 'extra.sql');
  assert.deepEqual(
    sqlExtraF.filter((f) => f.control === '16').map((f) => f.line),
    [1, 2],
  );

  const tsOrm = [
    'const a: string = drizzle.raw("SELECT 1");',
    'const b: string = kysely.raw("SELECT 1");',
    'const c: string = slonik.unsafe`SELECT 1`;',
  ].join('\n');
  assert.deepEqual(
    inspectJsSecurity(tsOrm, 'src/orm.ts').findings.filter((f) => f.control === '06').map((f) => f.line),
    [1, 2, 3],
  );
});
