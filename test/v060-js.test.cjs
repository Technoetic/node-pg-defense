'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { assessControls } = require('../lib/controls.cjs');
const { inspectJsSecurity, PLACEHOLDER_SECRET_RE } = require('../lib/js-scan.cjs');
const { testLinear } = require('./linear-time.test.cjs');

const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');

const DETAIL_TLS = '전송 TLS 비활성화 또는 인증서 검증 우회 표식';
const DETAIL_RAW = 'Raw SQL API 표식';

const WEAK = /^Weak or disabled PostgreSQL sslmode/;
const DOWNGRADE = /^PostgreSQL sslmode=require or verify-ca will weaken/;
const LIBPQ = /^uselibpqcompat=true with sslmode=require/;
const KEY_CASE = /^node-postgres matches connection URI query keys case-sensitively/;
const SSL_ZERO = /^Connection URI ssl=0 /;
const SSL_NO_VERIFY = /^Connection URI ssl=no-verify /;
const ENV_OFF = /^PGSSLMODE set to disable or allow in code/;
const ENV_NO_VERIFY = /^PGSSLMODE=no-verify set in code/;
const ENV_CASE = /^node-postgres matches PGSSLMODE values case-sensitively/;
const ENV_UNKNOWN = /^PGSSLMODE set in code to a value other than disable, allow, prefer, require, verify-ca, verify-full or no-verify/;
const SSL_FALSE = /^ssl: false explicitly disables TLS/;
const RAW_DYNAMIC = /^Raw SQL text is built from template expressions or string concatenation without a bindings argument/;
const RAW_WITH_BINDINGS = /^Raw SQL text is assembled from template expressions or string concatenation next to a bindings argument/;
const RAW_GENERIC = /^Raw or unsafe SQL boundary call detected/;
const PGP_DYNAMIC =
  /^pg-promise query text is built from template expressions or string concatenation without a values argument/;
const PGP_WITH_VALUES =
  /^pg-promise query text is built from template expressions or string concatenation next to a values argument/;

function scan(text, file = 'src/db.js') {
  return inspectJsSecurity(text, file).findings;
}

// [line, message] pairs of one control.
function hits(text, control, file) {
  return scan(text, file)
    .filter((f) => f.control === control)
    .map((f) => [f.line, f.message]);
}

function has(text, control, re, line, file) {
  return hits(text, control, file).some(([l, m]) => re.test(m) && (line === undefined || l === line));
}

// A pool whose connection string ends with the given query.
function uri(query) {
  return "const pool = new Pool({ connectionString: 'postgres://db.example.invalid/app?" + query + "' });";
}

function evidenceLines(id, file, text) {
  return assessControls([{ path: file, text }])
    .find((c) => c.id === id)
    .evidence.map((e) => e.line);
}

// Evidence lines when the analyzer findings also go into assessControls, as in the check command.
function evidenceWithFindings(id, file, text) {
  return assessControls([{ path: file, text }], { findings: scan(text, file) })
    .find((c) => c.id === id)
    .evidence.map((e) => e.line);
}

test('J1: connection URI ssl=0 and ssl=no-verify are flagged; ssl=false, ssl=off and other drivers are not', () => {
  for (const q of ['ssl=0', 'ssl=%30', 'ssl=0#frag', 'ssl=1&ssl=0', 'ssl=0&sslmode=', 'application_name=x&ssl=0']) {
    assert.ok(has(uri(q), '36', SSL_ZERO, 1), q);
  }
  assert.ok(has(uri('ssl=no-verify'), '36', SSL_NO_VERIFY, 1));
  assert.ok(has('const u = `postgres://${user}@db.example.invalid/app?ssl=no-verify`;', '36', SSL_NO_VERIFY, 1));

  // node-postgres keeps ssl=false as the string 'false', which is truthy, so TLS stays on.
  // sslmode, sslcert and sslrootcert replace the ssl value with a TLS object.
  for (const q of [
    'ssl=false',
    'ssl=off',
    'ssl=true',
    'ssl=1',
    'ssl=no',
    'ssl=0&ssl=1',
    'ssl=0&sslmode=verify-full',
    'ssl=no-verify&sslmode=verify-full',
    'ssl=0&sslrootcert=ca.pem',
    'ssl=0&sslcert=client.pem',
  ]) {
    assert.deepEqual(hits(uri(q), '36'), [], q);
  }
  for (const text of [
    "const u = 'mysql://db.example.invalid/app?ssl=0';",
    "const u = 'postgres://db.example.invalid/app mysql://db.example.invalid/app?ssl=0';",
    'const u = `postgres://db.example.invalid/app?ssl=${flag}`;',
    "const u = base + '?ssl=0';",
  ]) {
    assert.deepEqual(hits(text, '36'), [], text);
  }
});

test('J1: percent-encoded sslmode keys and values are decoded before the weak-sslmode check', () => {
  for (const q of [
    'sslmode=%64isable',
    '%73slmode=disable',
    '%73%73%6c%6d%6f%64%65=disable',
    'sslmode=%6E%6F-verify',
    'sslmode=disable',
  ]) {
    assert.ok(has(uri(q), '36', WEAK, 1), q);
  }
  // Malformed escapes keep the raw text and never throw.
  for (const q of ['%73slmode=verify-full', 'sslmode=%76erify-full', 'sslmode=%E0%A4%A', 'sslmode=%', '%zz=disable']) {
    assert.deepEqual(hits(uri(q), '36'), [], q);
  }
});

test('J1: process.env.PGSSLMODE set to disable, allow or no-verify is flagged as an explicit switch', () => {
  assert.ok(has("process.env.PGSSLMODE = 'disable';", '36', ENV_OFF, 1));
  assert.ok(has("process.env.PGSSLMODE = 'allow';", '36', ENV_OFF, 1));
  assert.ok(has('process.env.PGSSLMODE = `disable`;', '36', ENV_OFF, 1));
  assert.ok(has("process.env.PGSSLMODE ??= 'allow';", '36', ENV_OFF, 1));
  assert.ok(has("process.env.PGSSLMODE ||= 'disable';", '36', ENV_OFF, 1));
  assert.ok(has("const x = 1;\nprocess.env['PGSSLMODE'] = 'no-verify';", '36', ENV_NO_VERIFY, 2));
  for (const text of [
    "process.env.PGSSLMODE = 'require';",
    "process.env.PGSSLMODE = 'verify-full';",
    "process.env.PGSSLMODE = 'prefer';",
    'process.env.PGSSLMODE = mode;',
    "if (process.env.PGSSLMODE === 'disable') start();",
    "const mode = process.env.PGSSLMODE || 'disable';",
    "process.env.PGSSLMODE_FALLBACK = 'disable';",
    "env.PGSSLMODE = 'disable';",
  ]) {
    assert.deepEqual(hits(text, '36'), [], text);
  }
});

test('J1: a literal ssl: false in pool constructors or knex connection objects is flagged on its own line', () => {
  assert.ok(has("const pool = new Pool({ host: 'db.example.invalid', ssl: false });", '36', SSL_FALSE, 1));
  assert.ok(has("const pool = new pg.Pool({\n  host: 'db.example.invalid',\n  ssl: false,\n});", '36', SSL_FALSE, 3));
  assert.ok(
    has("const c = new Client({ connectionString: 'postgres://db.example.invalid/app', ssl: false });", '36', SSL_FALSE, 1),
  );
  assert.ok(has("const ds = new DataSource({ type: 'postgres', ssl: false });", '36', SSL_FALSE, 1));
  assert.ok(
    has("const db = knex({ client: 'pg', connection: { host: 'db.example.invalid', ssl: false } });", '36', SSL_FALSE, 1),
  );
  assert.ok(has("const db = require('knex')({\n  client: 'pg',\n  connection: { ssl: false },\n});", '36', SSL_FALSE, 3));
  // require('knex')(...) now gets the same connection-object checks as knex(...), including 35.
  assert.ok(
    hits("const db = require('knex')({ client: 'pg', connection: { password: 'fake-literal-value' } });", '35').length,
  );
  for (const text of [
    'const pool = new Pool({ ssl: isProd ? { rejectUnauthorized: true } : false });',
    'const pool = new Pool({ ssl: { rejectUnauthorized: true } });',
    'const pool = new Pool({ ssl: true });',
    "const c = new Client({ connectionString: 'postgres://db.example.invalid/app?sslmode=verify-full', ssl: false });",
    "const db = knex({ client: 'pg', ssl: false });",
    'const p = createPool({ ssl: false });',
    'const cfg = { ssl: false };',
    // node-postgres ignores an sslmode object key and keyword DSNs.
    "const pool = new Pool({ host: 'db.example.invalid', sslmode: 'disable' });",
    "const pool = new Pool({ connectionString: 'host=db.example.invalid sslmode=disable' });",
  ]) {
    assert.deepEqual(hits(text, '36'), [], text);
  }
});

test('J1: a connection string with sslnegotiation=direct turns TLS on, so ssl: false next to it is not reported', () => {
  // pg-connection-string sets ssl=true for sslnegotiation=direct when the URI sets no other TLS
  // key, and node-postgres merges the parsed URI over the options object.
  for (const text of [
    "const c = new Client({ connectionString: 'postgres://db.example.invalid/app?sslnegotiation=direct', ssl: false });",
    "const c = new Client({ connectionString: 'postgres://db.example.invalid/app?sslnegotiation=%64irect', ssl: false });",
    "const c = new Client({ connectionString: 'postgres://db.example.invalid/app?sslnegotiation=postgres&sslnegotiation=direct', ssl: false });",
    "const pool = new Pool({\n  ssl: false,\n  connectionString: 'postgres://db.example.invalid/app?sslnegotiation=direct',\n});",
    'const pool = new Pool({ connectionString: `${process.env.DATABASE_URL}?sslnegotiation=direct`, ssl: false });',
    "const db = knex({ client: 'pg', connection: { connectionString: 'postgres://db.example.invalid/app?sslnegotiation=direct', ssl: false } });",
  ]) {
    assert.deepEqual(hits(text, '36'), [], text);
  }
  // The last sslnegotiation value wins, and only direct turns TLS on.
  for (const q of ['sslnegotiation=postgres', 'sslnegotiation=direct&sslnegotiation=postgres']) {
    const text = "const c = new Client({ connectionString: 'postgres://db.example.invalid/app?" + q + "', ssl: false });";
    const found = hits(text, '36');
    assert.equal(found.length, 1, q);
    assert.match(found[0][1], SSL_FALSE, q);
  }
  // The key-case rule follows the same last value.
  assert.ok(has(uri('SSLMODE=require&sslnegotiation=direct&sslnegotiation=postgres'), '36', KEY_CASE, 1));
  assert.deepEqual(hits(uri('SSLMODE=require&sslnegotiation=postgres&sslnegotiation=direct'), '36'), []);

  // The TypeScript fallback uses the same summary for its same-line ssl: false check.
  const ts = [
    'const port: number = 5432;',
    "const a: Pool = new Pool({ connectionString: 'postgres://db.example.invalid/app?sslnegotiation=direct', ssl: false });",
    "const b: Pool = new Pool({ connectionString: 'postgres://db.example.invalid/app?sslnegotiation=postgres', ssl: false });",
  ].join('\n');
  const result = inspectJsSecurity(ts, 'src/db.ts');
  assert.equal(result.parsed, false);
  assert.deepEqual(
    result.findings.filter((f) => f.control === '36').map((f) => [f.line, SSL_FALSE.test(f.message)]),
    [[3, true]],
  );
});

test('R1: a non-lowercase sslmode URI key gets the ignored-key message instead of the weak or downgrade message', () => {
  for (const q of ['SSLMODE=verify-full', 'sslMode=verify-full', 'SSLMODE=require', 'SSLMODE=disable', '%53SLMODE=require', 'SslMode=prefer']) {
    const found = hits(uri(q), '36');
    assert.equal(found.length, 1, q);
    assert.match(found[0][1], KEY_CASE, q);
  }
  // The postgres scheme and the key sit in the same token, also in templates and postgresql URIs.
  for (const text of [
    'const u = `postgres://${host}/app?SSLMODE=require`;',
    "const u = 'postgresql://db.example.invalid/app?sslMode=verify-full';",
  ]) {
    const found = hits(text, '36');
    assert.equal(found.length, 1, text);
    assert.match(found[0][1], KEY_CASE, text);
  }
  // A fragment without a postgres scheme may extend another driver's URL, so it stays quiet, the
  // same scope as the ssl=0 rule. It no longer gets the pg v9 downgrade wording either.
  assert.deepEqual(hits("const u = base + '?SSLMODE=require';", '36'), []);

  // A correct lowercase key never matches; other TLS keys in the same URI decide TLS instead.
  for (const q of [
    'sslmode=verify-full',
    'SSLMODE=require&sslmode=verify-full',
    'SSLMODE=require&ssl=true',
    'SSLMODE=require&sslrootcert=ca.pem',
    'SSLMODE=require&sslnegotiation=direct',
  ]) {
    assert.deepEqual(hits(uri(q), '36'), [], q);
  }
  // Lowercase keys keep the v0.5.0 messages.
  assert.ok(has(uri('sslmode=require'), '36', DOWNGRADE, 1));
  assert.ok(has(uri('sslmode=verify-ca'), '36', DOWNGRADE, 1));
  assert.ok(has(uri('uselibpqcompat=true&sslmode=require'), '36', LIBPQ, 1));
  assert.ok(has(uri('sslmode=DISABLE'), '36', WEAK, 1));
  // PGSSLMODE values are compared case-sensitively too.
  assert.ok(has("process.env.PGSSLMODE = 'REQUIRE';", '36', ENV_CASE, 1));
  assert.ok(has("process.env.PGSSLMODE = 'Verify-Full';", '36', ENV_CASE, 1));
});

test('R1: other drivers\' URLs with a camelCase sslMode key stay quiet in the analyzer and in control 36 evidence', () => {
  for (const text of [
    "const flyway = 'jdbc:mysql://db.example.invalid:3306/app?sslMode=VERIFY_IDENTITY';",
    "const u = 'jdbc:mariadb://db.example.invalid:3306/app?sslMode=verify-full';",
    "const u = 'mysql://db.example.invalid:3306/app?sslMode=REQUIRED';",
    "const u = 'mysqlx://db.example.invalid:33060/app?ssl-mode=REQUIRED';",
    // A postgres URI elsewhere in the same string does not pull the MySQL token in.
    "const urls = 'postgres://db.example.invalid/app?sslmode=verify-full mysql://db.example.invalid:3306/app?sslMode=REQUIRED';",
  ]) {
    assert.deepEqual(hits(text, '36'), [], text);
    assert.deepEqual(evidenceWithFindings('36', 'src/db.js', text), [], text);
  }

  // The TypeScript fallback applies the same scope line by line.
  const ts = [
    'const port: number = 5432;',
    "const a: string = 'jdbc:mysql://db.example.invalid:3306/app?sslMode=VERIFY_IDENTITY';",
    "const b: string = 'jdbc:mariadb://db.example.invalid:3306/app?sslMode=verify-full';",
    "const c: string = 'mysql://db.example.invalid:3306/app?sslMode=REQUIRED';",
    "const d: string = 'postgres://db.example.invalid/app?SSLMODE=verify-full';",
  ].join('\n');
  const result = inspectJsSecurity(ts, 'src/db.ts');
  assert.equal(result.parsed, false);
  assert.deepEqual(
    result.findings.filter((f) => f.control === '36').map((f) => [f.line, KEY_CASE.test(f.message)]),
    [[5, true]],
  );
});

test('TypeScript fallback locates the literal TLS option in a direct Pool or Client configuration', () => {
  const source = [
    'function create(): unknown { return new Pool({',
    "  host: 'db.example.invalid', // verified fixture host",
    '  ssl: false',
    '}); }',
    'const client: Client = new Client({',
    '  ssl: false,',
    "  application_name: 'fixture'",
    '});',
  ].join('\r\n');
  const report = inspectJsSecurity(source, 'src/db.ts');
  assert.equal(report.parsed, false);
  assert.deepEqual(report.findings.filter((f) => f.control === '36').map((f) => f.line), [3, 6]);
});

test('TypeScript fallback reports TLS property lines separated by Unicode line and paragraph separators', () => {
  const source = 'const a: Pool = new Pool(\n{\u2028 ssl: false });\n' +
    'const b = new Client(\n{\u2029 ssl: false });';
  const report = inspectJsSecurity(source, 'src/db.ts');
  assert.equal(report.parsed, false);
  assert.deepEqual(report.findings.filter((f) => f.control === '36').map((f) => f.line), [3, 6]);
});

test('TypeScript fallback confines Pool TLS evidence to the object used by that constructor', () => {
  const fixtures = [
    'new Pool({ ssl: true });\nconst other = { ssl: false };',
    'new Pool({ metadata: {\n ssl: false } });',
    'new Pool(makeOptions({\n ssl: false }));',
    'new Reporter({\n ssl: false\n});',
    'new Client({\n ssl: false || secure });',
    'new Client({\n ssl: false, ssl: true });',
    'new Client({\n ssl: false, ...options });',
    "new Client({\n ssl: false,\n connectionString: 'postgres://db.example.invalid/app?sslmode=verify-full' });",
    "new Client({\n ssl: false, connectionString: readUri() });",
    'new Client({\n ssl: false } as PoolConfig);',
    'new Client({\n ssl: false, ' + 'property: 1, '.repeat(1500) + '});',
    'const template = `new Pool({\n ssl: false\n})`;',
    '/* sample: new Pool({\n ssl: false\n}) */',
    'new Pool({\n description: "ssl: false" });',
  ];
  for (const fixture of fixtures) {
    assert.deepEqual(hits('const port: number = 5432;\n' + fixture, '36', 'src/db.ts'), [], fixture);
  }
});

test('TypeScript fallback reads Pool options after a decorator and past long ordinary property values', () => {
  const source = [
    '@tracked class Config {}',
    'const a: Pool = new Pool({ ssl: false });',
    'const b = new Client({',
    "  application_name: '" + 'x'.repeat(8192) + "',",
    '  ssl: false,',
    '});',
  ].join('\n');
  const report = inspectJsSecurity(source, 'src/db.ts');
  assert.equal(report.parsed, false);
  assert.deepEqual(report.findings.filter((f) => f.control === '36').map((f) => f.line), [2, 5]);
});

test('TypeScript fallback keeps existing direct single-line Pool markers when TypeScript syntax or size requires review', () => {
  const source = [
    'const a: Pool = new Pool({ ssl: false, connectionString: readUri() });',
    'const b = new Pool({ ssl: false, ' + 'property: 1, '.repeat(1500) + '});',
    'const c = new Pool({ ssl: false } as PoolConfig);',
    'const d = new Pool({ ssl: false } satisfies PoolConfig);',
    'const e = new Pool({ ssl: false as const });',
    'const f = new Pool({ ...defaults, ssl: false });',
    'const g = new Reporter({ client: new Client({ ssl: false }) });',
    'const partial = new Client({ ssl: false,',
  ].join('\n');
  const report = inspectJsSecurity(source, 'src/db.ts');
  assert.equal(report.parsed, false);
  assert.deepEqual(report.findings.filter((f) => f.control === '36').map((f) => f.line), [1, 2, 3, 4, 5, 6, 7, 8]);
});

test('TypeScript fallback applies the PGSSLMODE, ssl: false and URI rules line by line', () => {
  const ts = [
    "import { Pool } from 'pg';",
    'const port: number = 5432;',
    "process.env.PGSSLMODE = 'no-verify';",
    "process.env['PGSSLMODE'] = 'Disable';",
    "if (process.env.PGSSLMODE === 'disable') port.toString();",
    "const a: Pool = new Pool({ host: 'db.example.invalid', ssl: false });",
    "const b: Pool = new Pool({ connectionString: 'postgres://db.example.invalid/app?sslmode=verify-full', ssl: false });",
    'const c: Pool = new Pool({ ssl: { rejectUnauthorized: true } });',
    "const d: string = 'postgres://db.example.invalid/app?ssl=0';",
    "const e: string = 'postgres://db.example.invalid/app?SSLMODE=verify-full';",
    "const f: string = 'postgres://db.example.invalid/app?ssl=false';",
  ].join('\n');
  const result = inspectJsSecurity(ts, 'src/db.ts');
  assert.equal(result.parsed, false);
  const f36 = result.findings.filter((f) => f.control === '36');
  const at = (line, re) => f36.some((f) => f.line === line && re.test(f.message));
  assert.ok(at(3, ENV_NO_VERIFY));
  assert.ok(at(4, ENV_CASE));
  assert.ok(at(6, SSL_FALSE));
  assert.ok(at(9, SSL_ZERO));
  assert.ok(at(10, KEY_CASE));
  assert.deepEqual(
    f36.map((f) => f.line).sort((x, y) => x - y),
    [3, 4, 6, 9, 10],
  );
});

test('J2: Knex raw-family and receiver-agnostic raw calls that splice dynamic text without bindings are flagged', () => {
  for (const text of [
    "return knex('users')\n  .where('active', true)\n  .whereRaw(`name = '${n}'`);",
    'q.orWhereRaw(`name = ${n}`);',
    'q.andWhereRaw(`name = ${n}`);',
    'q.havingRaw(`count(*) > ${n}`);',
    "q.orHavingRaw('count(*) > ' + n);",
    'q.joinRaw(`join ${t} on true`);',
    'q.groupByRaw(`${col}`);',
    'q.orderByRaw(`${col} desc`);',
    'q.fromRaw(`(${sub}) as t`);',
    'db.raw(`select * from users where name = ${n}`);',
    "trx.raw('select * from users where name = ' + n);",
    "this.db.raw('select ' + col + ' from users');",
    'db?.raw(`select ${x}`);',
    "db['whereRaw'](`a = ${b}`);",
  ]) {
    const found = hits(text, '06');
    assert.equal(found.length, 1, text);
    assert.equal(found[0][0], text.split('\n').length, text);
    assert.match(found[0][1], RAW_DYNAMIC, text);
  }
});

test('J2: bindings make dynamic raw SQL a review marker; static text, String.raw and non-call forms stay quiet', () => {
  // Knex documents this concatenation of generated ? placeholders as safe.
  const idiom = "db.raw('select * from users where id in (' + ids.map(() => '?').join(',') + ')', [...ids]);";
  const bound = hits(idiom, '06');
  assert.equal(bound.length, 1);
  assert.match(bound[0][1], RAW_WITH_BINDINGS);
  const boundTemplate = hits('q.whereRaw(`name = ${n}`, [n]);', '06');
  assert.equal(boundTemplate.length, 1);
  assert.match(boundTemplate[0][1], RAW_WITH_BINDINGS);

  assert.deepEqual(scan("knex('users').whereRaw('name = ?', [n]);"), []);
  for (const text of [
    "db.raw('select 1');",
    "db.raw('select * from ' + 'users');",
    "db.raw('select ' + 1);",
    'db.raw(sqlText);',
    'const s = String.raw`select ${x}`;',
    "const s = String.raw({ raw: ['a', 'b'] }, x);",
    'const r = res.raw; r.end(`chunk ${y}`);',
    'const r = foo.raw`select ${x}`;',
    'q.selectRaw(`${x}`);',
    'q.groupByRaw(col);',
  ]) {
    assert.deepEqual(hits(text, '06'), [], text);
  }
  // Receivers gated since v0.4.0 keep the generic raw boundary message.
  const gated = hits(
    "knex.raw('select * from users where id in (' + ids.map(() => '?').join(',') + ')', [...ids]);",
    '06',
  );
  assert.equal(gated.length, 1);
  assert.match(gated[0][1], RAW_GENERIC);
});

test('J2: pg-promise query methods with dynamic text are flagged with or without a values argument; placeholder strings are not', () => {
  for (const m of ['any', 'one', 'none', 'many', 'oneOrNone', 'manyOrNone', 'multi', 'result']) {
    for (const text of [
      'pdb.' + m + "(`select * from users where name = '${n}'`);",
      'pdb.' + m + "('select * from users where name = ' + n);",
    ]) {
      const found = hits(text, '06');
      assert.equal(found.length, 1, text);
      assert.match(found[0][1], PGP_DYNAMIC, text);
    }
    // JavaScript splices the text before pg-promise formats it, so a values argument does not help.
    for (const text of [
      'pdb.' + m + '(`select * from ${table} where id = $1`, [id]);',
      'pdb.' + m + "('select * from ' + table + ' where id = $1', [id]);",
    ]) {
      const found = hits(text, '06');
      assert.equal(found.length, 1, text);
      assert.match(found[0][1], PGP_WITH_VALUES, text);
    }
  }
  for (const [text, line] of [
    ['pdb.one(`select * from ${table} where id = $1`, [id]);', 1],
    ["pdb.any('select * from ' + table + ' where id = $1', [id]);", 1],
    ['pdb.manyOrNone(`select ${cols} from users where org = ${org}`, {});', 1],
    ['pdb.result(`delete from ${t} where id = $1`, [id], (r) => r.rowCount);', 1],
    ["return db\n  .oneOrNone('select * from ' + table + ' where id = ${id}', { id });", 2],
  ]) {
    const found = hits(text, '06');
    assert.equal(found.length, 1, text);
    assert.equal(found[0][0], line, text);
    assert.match(found[0][1], PGP_WITH_VALUES, text);
  }
  for (const text of [
    "pdb.none('delete from users where name = $1', [n]);",
    "pdb.one('select * from users where id = ${id}', { id });",
    'pdb.one(`select * from users where id = $1`, [id]);',
    "pdb.any('select * from ' + 'users' + ' where id = $1', [id]);",
    "pdb.any('select * from users where id in ($1:csv)', [ids]);",
    'pdb.any(sqlText, [id]);',
    "pdb.any('select 1');",
    'const first = await Promise.any([a, b]);',
    'expect(fn).toHaveBeenCalledWith(expect.any(String));',
    'const v = _.result(obj, `a.${k}`);',
    // TypeORM where/having and select builders are not part of this release.
    "qb.orWhere('u.name = ' + n);",
    'qb.where(`u.id = ${id}`);',
    'qb.andWhere(`u.id = ${id}`);',
    'qb.having(`count(*) > ${n}`);',
    'qb.select(`#id-${x}`);',
  ]) {
    assert.deepEqual(hits(text, '06'), [], text);
  }
  // The method names stay receiver-agnostic, but the static text must look like SQL, so a jQuery
  // .one call with a template event name is no longer flagged (SEM-08, FP-1, CLAIMS-3).
  assert.deepEqual(hits('$el.one(`click.${ns}`, handler);', '06'), []);
});

test('J2: control 06 marks the Knex raw family, control 10 marks addOrderBy, and the 06 action explains Sequelize bind', () => {
  for (const method of [
    'whereRaw',
    'orWhereRaw',
    'andWhereRaw',
    'havingRaw',
    'orHavingRaw',
    'joinRaw',
    'groupByRaw',
    'orderByRaw',
    'fromRaw',
  ]) {
    assert.deepEqual(evidenceLines('06', 'src/q.js', '// fixture\nq.' + method + '(fragment);'), [2], method);
  }
  for (const text of ['q.selectRaw(fragment);', 'q.whereRawish(fragment);', 'q.rawWhere(fragment);']) {
    assert.deepEqual(evidenceLines('06', 'src/q.js', text), [], text);
  }
  assert.deepEqual(evidenceLines('10', 'src/q.js', "// fixture\nqb.addOrderBy(col, 'DESC');"), [2]);
  assert.deepEqual(evidenceLines('10', 'src/q.js', "// fixture\nqb.orderBy('u.name');"), [2]);
  assert.deepEqual(evidenceLines('10', 'src/q.js', '// fixture\nlist.reorderBy(col);'), []);

  const action = assessControls([]).find((c) => c.id === '06').action;
  assert.match(action, /replacements/);
  assert.match(action, /bind/);
  assert.match(action, /CVE-2023-25813/);
});

test('J5: control 27 covers info, debug, trace and fatal sinks and the log receiver, not ORM logging switches', () => {
  for (const text of [
    'logger.info({ db: cfg });',
    'logger.debug(process.env.DATABASE_URL);',
    'console.info(cfg);',
    'console.debug(cfg);',
    'log.trace(cfg);',
    'log.fatal(err);',
    'req.log.info(payload);',
    'this.logger.warn(payload);',
    'console.log(process.env.DATABASE_URL);',
  ]) {
    assert.deepEqual(evidenceLines('27', 'src/log.js', '\n' + text), [2], text);
  }
  for (const text of [
    'catalog.info(item);',
    'dialog.log(item);',
    'Math.log(value);',
    "const ds = new DataSource({ type: 'postgres', logging: true });",
    "const db = knex({ client: 'pg', debug: true });",
    'const s = new Sequelize(url, { logQueryParameters: true });',
    "const prisma = new PrismaClient({ log: ['query'] });",
  ]) {
    assert.deepEqual(evidenceLines('27', 'src/log.js', '\n' + text), [], text);
  }
});

test('v0.6.0 JS findings stay content-free from the analyzer through the check command', (t) => {
  const secret = 'FAKE_V060_PASSWORD_CANARY';
  const host = 'canary-v060-host.example.invalid';
  const column = 'canary_v060_column';
  const db = [
    "const { Pool } = require('pg');",
    "const a = new Pool({ connectionString: 'postgres://app:" + secret + '@' + host + "/app?ssl=0' });",
    "const b = new Pool({ connectionString: 'postgres://" + host + "/app?SSLMODE=verify-full' });",
    "const c = new Pool({ connectionString: 'postgres://" + host + '/app?ssl=no-verify&application_name=' + column + "' });",
    "process.env.PGSSLMODE = 'no-verify';",
    "const d = new Pool({ host: '" + host + "', ssl: false });",
    'module.exports = { a, b, c, d };',
  ].join('\n');
  const queries = [
    'function q(db, pdb, n) {',
    '  db.whereRaw(`' + column + " = '${n}'`);",
    "  return pdb.none('delete from t where " + column + " = ' + n);",
    '}',
    'function r(pdb, table, n) {',
    "  return pdb.any('select * from ' + table + ' where " + column + " = $1', [n]);",
    '}',
    'module.exports = { q, r };',
  ].join('\n');

  const direct = [...scan(db, 'src/db.js'), ...scan(queries, 'src/queries.js')];
  assert.ok(direct.length >= 8);
  for (const f of direct) {
    assert.deepEqual(Object.keys(f).sort(), ['control', 'detail', 'file', 'line', 'message']);
    assert.ok([DETAIL_TLS, DETAIL_RAW, '하드코딩된 DB 연결 문자열 또는 자격증명 리터럴 표식'].includes(f.detail));
  }
  const directJson = JSON.stringify(direct);
  for (const canary of [secret, host, column]) assert.ok(!directJson.includes(canary), canary);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v060-js-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const files = {
    'package.json': JSON.stringify({ name: 'v060-js-fixture', dependencies: { pg: '^8.13.0' } }),
    'src/db.js': db,
    'src/queries.js': queries,
  };
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content, 'utf8');
  }
  const r = spawnSync(process.execPath, [cli, 'check', '--project', dir, '--json'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  for (const canary of [secret, host, column]) assert.ok(!r.stdout.includes(canary), canary);
  const report = JSON.parse(r.stdout);

  const at = (file, line, control, re) =>
    report.findings.some((f) => f.file === file && f.line === line && f.control === control && re.test(f.message));
  assert.ok(at('src/db.js', 2, '36', SSL_ZERO));
  assert.ok(at('src/db.js', 3, '36', KEY_CASE));
  assert.ok(at('src/db.js', 4, '36', SSL_NO_VERIFY));
  assert.ok(at('src/db.js', 5, '36', ENV_NO_VERIFY));
  assert.ok(at('src/db.js', 6, '36', SSL_FALSE));
  // The list of SQL places has read these calls: who calls q() and r() is not known, so they are places to check.
  assert.deepEqual(
    report.sqlSites.sites.map((s) => [s.file, s.line, s.level, s.value, s.place, s.control]),
    [
      ['src/queries.js', 2, 'check', 'n', 'a value between quotes', '01'],
      ['src/queries.js', 3, 'check', 'n', 'a condition', '01'],
      ['src/queries.js', 6, 'check', 'table', 'a table or schema name', '10'],
    ],
  );
  assert.ok(!report.findings.some((f) => f.file === 'src/queries.js'));
  const c36 = report.controls.find((c) => c.id === '36');
  assert.ok(c36.evidence.length > 0 && c36.evidence.every((e) => e.detail === DETAIL_TLS));
  const c01 = report.controls.find((c) => c.id === '01');
  // Line 6 binds its value; the other two lines are there because the list of SQL places names them.
  assert.deepEqual(c01.evidence.filter((e) => e.file === 'src/queries.js').map((e) => [e.line, e.detail]), [
    [2, '코드 분석기가 검토를 요청한 위치'],
    [3, '코드 분석기가 검토를 요청한 위치'],
    [6, '쿼리 또는 위치 매개변수 표식'],
  ]);
});

testLinear('v0.6.0 JS rules stay linear on adversarial inputs of at least 64 KiB', 256 * 1024 + 512, (size, measure) => {
  const fill = (unit) => unit.repeat(Math.ceil(size / unit.length));
  // Linear scans take milliseconds here. A quadratic regression, for example dropping the
  // {0,200} bound of the same-line ssl: false pattern, needs seconds on repeated 'new Pool('.
  const timeIt = (label, input, fn) => {
    assert.ok(input.length >= size, label);
    measure(label, () => fn(input));
  };

  // Control 06, 10 and 27 line patterns.
  for (const [id, text] of [
    ['06', fill('.or')],
    ['06', fill('.andWhere')],
    ['06', fill('.orderBy')],
    ['06', '.whereRaw' + ' '.repeat(size)],
    ['10', fill('add')],
    ['10', fill('addOrderBy ')],
    ['10', 'addOrderBy' + ' '.repeat(size)],
    ['27', fill('logger.')],
    ['27', fill('log.log.')],
    ['27', fill('console.info')],
    ['27', 'log.info' + ' '.repeat(size)],
  ]) {
    timeIt('control ' + id + ' ' + text.slice(0, 12), text, (input) =>
      assessControls([{ path: 'src/big.js', text: input }]),
    );
  }

  // TypeScript fallback: PGSSLMODE assignment and same-line ssl: false patterns.
  for (const line of [
    'process.env.PGSSLMODE' + ' '.repeat(size),
    'process.env[' + ' '.repeat(size),
    "process.env.PGSSLMODE = '" + 'a'.repeat(size),
    fill('process.env.PGSSLMODE='),
    'new Pool(' + 'x'.repeat(size),
    fill('new Pool('),
    'new Pool(' + fill('ssl: '),
    "const u: string = 'postgres://h/db?" + fill('&ssl=0') + "';",
    "const u: string = 'mysql://h/db?" + fill('&sslMode=x') + "';",
    "new Pool({ connectionString: 'postgres://h/db?" + fill('sslnegotiation=direct&') + "', ssl: false });",
  ]) {
    timeIt('ts ' + line.slice(0, 16), line, (input) =>
      inspectJsSecurity('const n: number = 1;\n' + input, 'src/big.ts'),
    );
  }

  // URI query parsing: separators, long keys and values, many tokens and malformed escapes.
  for (const body of [
    'postgres://h/db' + fill('?&'),
    'postgres://h/db?sslmode=' + fill('%'),
    'postgres://h/db?' + 'a'.repeat(size),
    'postgres://h/db' + fill('?ssl='),
    fill('?SSLMODE=require'),
    'postgres://h/db?sslmode=' + fill('%7'),
    fill('postgres://'),
    fill(' ?sslmode=x'),
    fill('postgres://h/db?ssl=0 '),
    'postgres://h/db?' + fill('SSLMODE=x&'),
    'postgres://h/db?' + fill('sslnegotiation=direct&'),
    'mysql://h/db?sslmode=x&' + fill('sslMode=x&'),
    fill(' mysql://h/db?sslMode=REQUIRED'),
    fill(' postgres://h/db?SSLMODE=x&sslnegotiation=direct'),
  ]) {
    timeIt('uri ' + body.slice(0, 16), body, (input) =>
      inspectJsSecurity("const u = '" + input + "';", 'src/u.js'),
    );
  }

  // AST rules: a long concatenation walked to its last operand, many raw and pg-promise calls, env
  // assignments and ssl properties. Long operands keep the chain within acorn's depth. The SQL
  // keyword comes first and the only dynamic operand last, so the whole chain is walked.
  const chain = "db.raw('select a'" + (" + '" + 'a'.repeat(95) + "'").repeat(Math.ceil(size / 100)) + ' + x);';
  const chainResult = inspectJsSecurity(chain, 'src/big.js');
  assert.equal(chainResult.parsed, true);
  assert.ok(chainResult.findings.some((f) => f.control === '06' && RAW_DYNAMIC.test(f.message)));
  // The earlier chain has no SQL keyword in its static text, so on a receiver that does not name
  // a database handle it is no longer a finding; the keyword check stops after 4096 characters of
  // static text. On a database handle the chain is walked to its last operand without a keyword.
  const plainChain = 'res.raw(x' + (" + '" + 'a'.repeat(95) + "'").repeat(Math.ceil(size / 100)) + ');';
  assert.deepEqual(
    inspectJsSecurity(plainChain, 'src/big.js').findings.filter((f) => f.control === '06'),
    [],
  );
  const handleChain = "db.raw('a'" + (" + '" + 'a'.repeat(95) + "'").repeat(Math.ceil(size / 100)) + ' + x);';
  const handleResult = inspectJsSecurity(handleChain, 'src/big.js').findings.filter((f) => f.control === '06');
  assert.equal(handleResult.length, 1);
  assert.match(handleResult[0].message, RAW_DYNAMIC);
  // The first chain on a receiver that needs the keyword: found first, then walked to the end.
  const keywordChain = chain.replace('db.raw(', 'res.raw(');
  const keywordResult = inspectJsSecurity(keywordChain, 'src/big.js').findings.filter((f) => f.control === '06');
  assert.equal(keywordResult.length, 1);
  assert.match(keywordResult[0].message, RAW_DYNAMIC);
  for (const text of [
    chain,
    plainChain,
    handleChain,
    keywordChain,
    fill('db.raw(`select ${a}`);\n'),
    fill("pdb.none('x' + n);\n"),
    fill('pdb.one(`select ${a}`, [a]);\n'),
    fill("new Pool({ connectionString: 'postgres://h/db?sslnegotiation=direct', ssl: false });\n"),
    fill("process.env.PGSSLMODE = 'disable';\n"),
    'new Pool({' + fill(' ssl: false,') + ' });',
  ]) {
    timeIt('ast ' + text.slice(0, 16), text, (input) => inspectJsSecurity(input, 'src/big.js'));
  }
});

// A project directory for the check command; removed after the test.
function writeProject(t, files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v060-js-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content, 'utf8');
  }
  return dir;
}

function checkJson(dir) {
  const r = spawnSync(process.execPath, [cli, 'check', '--project', dir, '--json'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
}

test('SEM-03: Sequelize v6 hands node-postgres only dialectOptions.ssl, so that key is flagged and a top-level ssl is not', () => {
  // The options object is the only argument, the second after a URI or the fourth after
  // database, username and password. The finding sits on the ssl property line.
  for (const [text, line] of [
    ["const s = new Sequelize({ dialect: 'postgres', host: 'db.example.invalid', dialectOptions: { ssl: false } });", 1],
    ["const s = new Sequelize({\n  dialect: 'postgres',\n  ssl: true,\n  dialectOptions: {\n    ssl: false,\n  },\n});", 5],
    [
      "const s = new Sequelize('app', 'app', process.env.PGPASSWORD, { dialect: 'postgres', dialectOptions: { ssl: false } });",
      1,
    ],
    ['const s = new Sequelize(process.env.DATABASE_URL, { dialectOptions: { ssl: false } });', 1],
    ["const s = new Sequelize('postgres://db.example.invalid/app', { dialectOptions: { ssl: false } });", 1],
    ["const s = new db.Sequelize({ dialect: 'postgres', dialectOptions: { ssl: false } });", 1],
    [
      "const { Sequelize } = require('sequelize');\nconst s = new Sequelize({ dialect: 'postgres', dialectOptions: { 'ssl': false } });",
      2,
    ],
  ]) {
    const found = hits(text, '36');
    assert.equal(found.length, 1, text);
    assert.equal(found[0][0], line, text);
    assert.match(found[0][1], SSL_FALSE, text);
  }
  for (const text of [
    // Sequelize v6 never passes a top-level ssl option to node-postgres.
    "const s = new Sequelize({ dialect: 'postgres', host: 'db.example.invalid', ssl: false });",
    "const s = new Sequelize('app', 'app', process.env.PGPASSWORD, { dialect: 'postgres', ssl: false });",
    'const s = new Sequelize(process.env.DATABASE_URL, { ssl: false });',
    "import { Sequelize } from 'sequelize';\nconst s = new Sequelize({ dialect: 'postgres', ssl: false });",
    // A URI argument that sets TLS is merged over dialectOptions, as in node-postgres.
    "const s = new Sequelize('postgres://db.example.invalid/app?sslmode=verify-full', { dialectOptions: { ssl: false } });",
    'const s = new Sequelize(`${base}?sslnegotiation=direct`, { dialectOptions: { ssl: false } });',
    // With three arguments the third is the password, so there is no options object.
    "const s = new Sequelize('app', 'app', { dialectOptions: { ssl: false } });",
    // Only a literal false directly on dialectOptions counts.
    "const s = new Sequelize({ dialect: 'postgres', dialectOptions: { ssl: true } });",
    "const s = new Sequelize({ dialect: 'postgres', dialectOptions: { ssl: { require: true } } });",
    "const s = new Sequelize({ dialect: 'postgres', dialectOptions: { options: { ssl: false } } });",
    'const s = new Sequelize({ dialectOptions: { ssl: isProd } });',
    'const s = new Sequelize(...args);',
    'const cfg = { dialectOptions: { ssl: false } };',
    // node-postgres pools have no dialectOptions key.
    'const pool = new Pool({ dialectOptions: { ssl: false } });',
  ]) {
    assert.deepEqual(hits(text, '36'), [], text);
  }
  // The other checks on the options object stay.
  assert.ok(hits("const s = new Sequelize({ dialect: 'postgres', password: 'fake-literal-value' });", '35').length);
  assert.ok(
    has("const s = new Sequelize({ dialectOptions: { ssl: { rejectUnauthorized: false } } });", '36', /^TLS certificate verification is disabled/, 1),
  );

  // The TypeScript fallback applies the same rule on one line.
  const ts = [
    "import { Sequelize } from 'sequelize';",
    'const port: number = 5432;',
    "const a: Sequelize = new Sequelize({ dialect: 'postgres', ssl: false });",
    "const b: Sequelize = new Sequelize({ dialect: 'postgres', dialectOptions: { ssl: false } });",
    "const c: Sequelize = new Sequelize('postgres://db.example.invalid/app?sslmode=verify-full', { dialectOptions: { ssl: false } });",
    "const d: Sequelize = new Sequelize({ dialectOptions: { options: { ssl: false } } });",
    "const e: Pool = new Pool({ host: 'db.example.invalid', ssl: false });",
  ].join('\n');
  const result = inspectJsSecurity(ts, 'src/db.ts');
  assert.equal(result.parsed, false);
  assert.deepEqual(
    result.findings.filter((f) => f.control === '36').map((f) => [f.line, SSL_FALSE.test(f.message)]),
    [
      [4, true],
      [7, true],
    ],
  );
});

test('SEM-03: a module that imports Sequelize v7 (@sequelize/core) keeps the top-level ssl: false check', () => {
  // Sequelize v7 passes its top-level ssl option to node-postgres and rejects dialectOptions.
  for (const [header, ctor] of [
    ["import { Sequelize } from '@sequelize/core';", 'Sequelize'],
    ["import * as core from '@sequelize/core';", 'core.Sequelize'],
    ["const { Sequelize } = require('@sequelize/core');", 'Sequelize'],
    ["const Sequelize = require('@sequelize/core').Sequelize;", 'Sequelize'],
    ["const { Sequelize } = await import('@sequelize/core');", 'Sequelize'],
  ]) {
    const text = header + '\nconst s = new ' + ctor + "({ dialect: PostgresDialect, host: 'db.example.invalid', ssl: false });";
    const found = hits(text, '36');
    assert.deepEqual(
      found.map(([l, m]) => [l, SSL_FALSE.test(m)]),
      [[2, true]],
      header,
    );
  }
  // A URI option that sets TLS still wins, and other modules or comments do not switch the check.
  for (const text of [
    "import { Sequelize } from '@sequelize/core';\nconst s = new Sequelize({ url: 'postgres://db.example.invalid/app?sslmode=verify-full', ssl: false });",
    "import { Sequelize } from 'sequelize';\nconst s = new Sequelize({ dialect: 'postgres', ssl: false });",
    "// Moving to '@sequelize/core' later.\nconst s = new Sequelize({ dialect: 'postgres', ssl: false });",
    "const core = require('./core');\nconst s = new Sequelize({ dialect: 'postgres', ssl: false });",
  ]) {
    assert.deepEqual(hits(text, '36'), [], text);
  }

  // The TypeScript fallback looks for the same import.
  const ts = [
    "import { Sequelize } from '@sequelize/core';",
    'const port: number = 5432;',
    "const a: Sequelize = new Sequelize({ dialect: PostgresDialect, ssl: false });",
  ].join('\n');
  const result = inspectJsSecurity(ts, 'src/db.ts');
  assert.equal(result.parsed, false);
  assert.deepEqual(
    result.findings.filter((f) => f.control === '36').map((f) => [f.line, SSL_FALSE.test(f.message)]),
    [[3, true]],
  );
});

test('SEM-05: PGSSLMODE values node-postgres does not recognize are flagged, because it falls back to ssl=false', () => {
  for (const value of ['verify_full', 'required', 'true', 'on', '1', 'enable', 'verify-ful', '', ' verify-full', 'verify-full ']) {
    for (const op of ['=', '||=', '??=']) {
      const text = 'process.env.PGSSLMODE ' + op + ' ' + JSON.stringify(value) + ';';
      const found = hits(text, '36');
      assert.equal(found.length, 1, text);
      assert.match(found[0][1], ENV_UNKNOWN, text);
    }
  }
  assert.ok(has("const x = 1;\nprocess.env['PGSSLMODE'] = 'verify_full';", '36', ENV_UNKNOWN, 2));
  assert.ok(has('process.env.PGSSLMODE = `required`;', '36', ENV_UNKNOWN, 1));

  // The non-lowercase rule stays, so a value with capitals gets the case message only.
  for (const value of ['REQUIRE', 'Verify-Full', 'Verify_Full', 'TRUE']) {
    const found = hits('process.env.PGSSLMODE = ' + JSON.stringify(value) + ';', '36');
    assert.equal(found.length, 1, value);
    assert.match(found[0][1], ENV_CASE, value);
  }
  // Recognized modes keep their messages or stay quiet; non-literal values and reads stay quiet.
  assert.ok(has("process.env.PGSSLMODE = 'disable';", '36', ENV_OFF, 1));
  assert.ok(has("process.env.PGSSLMODE = 'allow';", '36', ENV_OFF, 1));
  assert.ok(has("process.env.PGSSLMODE = 'no-verify';", '36', ENV_NO_VERIFY, 1));
  for (const text of [
    "process.env.PGSSLMODE = 'prefer';",
    "process.env.PGSSLMODE = 'require';",
    "process.env.PGSSLMODE = 'verify-ca';",
    "process.env.PGSSLMODE = 'verify-full';",
    'process.env.PGSSLMODE = mode;',
    "process.env.PGSSLMODE = 'verify' + suffix;",
    "if (process.env.PGSSLMODE === 'verify_full') start();",
    "process.env.PGSSLMODE_FALLBACK = 'verify_full';",
    "env.PGSSLMODE = 'verify_full';",
  ]) {
    assert.deepEqual(hits(text, '36'), [], text);
  }
  // The message is fixed text: the value never appears in it.
  const canary = 'canary_v060_sslmode';
  const found = scan("process.env.PGSSLMODE = '" + canary + "';");
  assert.equal(found.length, 1);
  assert.ok(!JSON.stringify(found).includes(canary));

  // The TypeScript fallback applies the same rule.
  const ts = [
    'const port: number = 5432;',
    "process.env.PGSSLMODE = 'verify_full';",
    "process.env['PGSSLMODE'] ??= 'required';",
    "process.env.PGSSLMODE = 'verify-full';",
    "process.env.PGSSLMODE = 'Required';",
  ].join('\n');
  const result = inspectJsSecurity(ts, 'src/env.ts');
  assert.equal(result.parsed, false);
  assert.deepEqual(
    result.findings.filter((f) => f.control === '36').map((f) => [f.line, ENV_UNKNOWN.test(f.message), ENV_CASE.test(f.message)]),
    [
      [2, true, false],
      [3, true, false],
      [5, false, true],
    ],
  );
});

test('SEM-08, FP-1, CLAIMS-3: generic raw and pg-promise method names need SQL-looking static text', () => {
  // The reviewers' non-database calls.
  for (const text of [
    "$(document).one('click.menu-' + id, onClose);",
    "emitter.many('job.' + jobId, 1, onDone);",
    "micromatch.any(dir + '/' + file, patterns);",
    "client.raw('PRIVMSG #' + channel + ' :' + text);",
    '$(window).one(`resize.${id}`, onResize);',
    'emitter.many(`job:${jobId}`, 2, onJob);',
    "$(document).one('click.' + menuId, closeMenu);",
    "this.$el.one('focus.' + this.id, handler);",
    '$el.one(`transitionend.${ns}`, done);',
    'emitter.one(`ready:${id}`, cb);',
    "list.any('item-' + id);",
    'router.result(`/users/${id}`);',
    "picker.many('opt-' + n, 2);",
    "bus.multi('evt.' + n);",
    "res.raw('<p>' + html + '</p>');",
    'tmiClient.raw(`PRIVMSG #${channel} :${text}`);',
  ]) {
    assert.deepEqual(hits(text, '06', 'public/js/ui.js'), [], text);
  }
  // Statement and clause keywords in any case mark SQL text, in literals and template parts.
  for (const [text, re] of [
    ["db.any('SELECT * FROM ' + table);", PGP_DYNAMIC],
    ["db.none('DELETE FROM t WHERE id = ' + id);", PGP_DYNAMIC],
    ['db.one(`WITH x AS (${sub}) SELECT 1`);', PGP_DYNAMIC],
    ["db.none('INSERT INTO t (a) VALUES (' + a + ')');", PGP_DYNAMIC],
    ["db.none('UPDATE t SET a = ' + a);", PGP_DYNAMIC],
    ["db.none('truncate ' + t);", PGP_DYNAMIC],
    ["db.none('GRANT SELECT ON ' + t + ' TO app');", PGP_DYNAMIC],
    ["db.none('call ' + proc + '()');", PGP_DYNAMIC],
    ['db.any(`${cols} ORDER\n  BY ${col}`);', PGP_DYNAMIC],
    ["db.any(col + ' group by ' + col);", PGP_DYNAMIC],
    ["db.any(q + ' LIMIT ' + n, []);", PGP_WITH_VALUES],
    ["db.one(q + ' RETURNING ' + col, [id]);", PGP_WITH_VALUES],
    ["trx.raw('MERGE INTO t USING ' + src);", RAW_DYNAMIC],
    ["conn.raw('EXPLAIN ' + q);", RAW_DYNAMIC],
    ["db.raw('copy t to stdout ' + opts, []);", RAW_WITH_BINDINGS],
    ["db.raw(a + ' JOIN ' + b);", RAW_DYNAMIC],
  ]) {
    const found = hits(text, '06');
    assert.equal(found.length, 1, text);
    assert.match(found[0][1], re, text);
  }
  // Keywords count only at word boundaries. The receivers of these calls do not name a database
  // handle (SEM-09): on db the same texts are reported without a keyword.
  for (const [text, re] of [
    ["bus.any('selected.' + id);", PGP_DYNAMIC],
    ["bus.any('settings-' + id);", PGP_DYNAMIC],
    ["bus.any('offset-' + id);", PGP_DYNAMIC],
    ["bus.any('dataset.' + id);", PGP_DYNAMIC],
    ["bus.raw('withdraw:' + id);", RAW_DYNAMIC],
    ["bus.one('reorder.by-' + id);", PGP_DYNAMIC],
  ]) {
    assert.deepEqual(hits(text, '06'), [], text);
    const onHandle = hits(text.replace('bus.', 'db.'), '06');
    assert.equal(onHandle.length, 1, text);
    assert.match(onHandle[0][1], re, text);
  }
  // Knex *Raw names keep the plain check, and named SQL receivers keep the generic boundary message.
  assert.match(hits('q.groupByRaw(`${col}`);', '06')[0][1], RAW_DYNAMIC);
  assert.match(hits("knex.raw('x' + y);", '06')[0][1], RAW_GENERIC);
  // At most 4096 characters of static text are read, left to right across the operands.
  const pad = 'x'.repeat(4096);
  assert.deepEqual(hits("bus.any('" + pad + " select ' + n);", '06'), []);
  assert.deepEqual(hits("bus.any('" + pad + "' + n + ' select');", '06'), []);
  assert.equal(hits("bus.any('" + 'x'.repeat(4000) + " select ' + n);", '06').length, 1);
  assert.equal(hits("bus.any('" + 'x'.repeat(2000) + "' + n + ' select');", '06').length, 1);
  // The read limit belongs to the keyword check: a database handle needs no keyword.
  assert.equal(hits("db.any('" + pad + " select ' + n);", '06').length, 1);
});

test('CLAIMS-3, FP-1: the check command reports no control 06 item for front-end event code next to real queries', (t) => {
  const ui = [
    "$(document).one('click.menu-' + id, onClose);",
    "emitter.many('job.' + jobId, 1, onDone);",
    "micromatch.any(dir + '/' + file, patterns);",
    "client.raw('PRIVMSG #' + channel + ' :' + text);",
    "$(document).one('click.' + menuId, closeMenu);",
    '$(window).one(`resize.${id}`, onResize);',
  ].join('\n');
  const queries = [
    'function q(pdb, table, n) {',
    "  return pdb.none('delete from ' + table + ' where id = $1', [n]);",
    '}',
    'function r(pdb, col) {',
    '  return pdb.any(`select ${col} from t`);',
    '}',
    'module.exports = { q, r };',
  ].join('\n');
  const dir = writeProject(t, {
    'package.json': JSON.stringify({ name: 'v060-js-claims3', dependencies: { pg: '^8.13.0' } }),
    'public/js/ui.js': ui,
    'src/queries.js': queries,
  });
  const report = checkJson(dir);
  assert.deepEqual(
    report.findings.filter((f) => f.file === 'public/js/ui.js'),
    [],
  );
  // An evidence rule of control 11 still points at a method named any(); no rule about SQL text does.
  for (const c of report.controls.filter(({ id }) => ['01', '06', '10'].includes(id))) assert.ok(c.evidence.every((e) => e.file !== 'public/js/ui.js'), c.id);
  assert.deepEqual(
    report.sqlSites.sites.map((s) => [s.file, s.line, s.level, s.value]),
    [['src/queries.js', 2, 'check', 'table'], ['src/queries.js', 5, 'check', 'col']],
  );
});

const PGP_METHODS = ['any', 'one', 'none', 'many', 'oneOrNone', 'manyOrNone', 'multi', 'result'];

// The reviewers' SEM-09 idioms on receiver r: the statement keyword sits in a constant outside
// the call, or the call hands a fragment to a query builder. No text of these calls holds a
// keyword of the SQL keyword check.
function sem09Idioms(r) {
  return [
    [r + ".any(BASE + \" AND name = '\" + req.query.name + \"'\", [tenant]);", PGP_WITH_VALUES],
    [r + ".any(`${BASE} AND status = '${req.query.status}'`, [tenant]);", PGP_WITH_VALUES],
    [r + ".manyOrNone(BASE + ' OFFSET ' + req.query.offset, [tenant]);", PGP_WITH_VALUES],
    ['q.orderBy(' + r + '.raw(`${req.query.sort} ${req.query.dir}`));', RAW_DYNAMIC],
    ['q.where(' + r + ".raw(`lower(email) = '${req.query.email}'`));", RAW_DYNAMIC],
    [r + '.raw(`"${col}" ILIKE \'%${term}%\'`);', RAW_DYNAMIC],
  ];
}

// The same calls with a statement or clause keyword in their own text.
function keywordCalls(r) {
  return [
    [r + ".any('SELECT * FROM t WHERE id = ' + id);", PGP_DYNAMIC],
    [r + ".one('select * from ' + table + ' where id = $1', [id]);", PGP_WITH_VALUES],
    [r + '.raw(`select ${col} from t`);', RAW_DYNAMIC],
    [r + ".raw('select * from t where id in (' + marks + ')', ids);", RAW_WITH_BINDINGS],
  ];
}

// Receivers that do not name a database handle, with the substring traps of the name check. A
// word that only starts with db is no handle word: dbg is a debugger and dbl a double.
const NOT_HANDLES = [
  'client',
  'pool',
  'store',
  'repo',
  'emitter',
  'bus',
  'socket',
  'ws',
  '$db',
  'this.$el',
  '$(el)',
  'jQuery(el)',
  'feedback',
  'sandbox',
  'cardBody',
  'dblclick',
  'dblClick',
  'dbg',
  'ctx',
  'connector',
  'tasks',
];

test('SEM-09: on a receiver named like a database handle, dynamic text is reported without a SQL keyword', () => {
  const messages = new Set();
  const expectOne = (text, re, line = 1) => {
    const found = hits(text, '06');
    assert.equal(found.length, 1, text);
    assert.equal(found[0][0], line, text);
    assert.match(found[0][1], re, text);
    messages.add(found[0][1]);
  };

  // The six idioms on handles that both rule families accept.
  for (const r of ['db', 'kdb', 'trx', 'conn', 'this.db', 'Model.knex()', 'tx', 'database', 'pg']) {
    for (const [text, re] of sem09Idioms(r)) expectOne(text, re);
  }
  // Every pg-promise query method on the database object and on the task and transaction context.
  for (const m of PGP_METHODS) {
    for (const r of ['db', 't', 'tx', 'task', 'this.db']) {
      expectOne(r + '.' + m + "(base + ' AND id = ' + id);", PGP_DYNAMIC);
      expectOne(r + '.' + m + '(`${base} AND id = ${id}`);', PGP_DYNAMIC);
      expectOne(r + '.' + m + "(base + ' AND id = ' + id, [tenant]);", PGP_WITH_VALUES);
      expectOne(r + '.' + m + '(`${base} AND org = $1 AND id = ${id}`, [org]);', PGP_WITH_VALUES);
    }
  }
  // raw on a Knex instance or transaction; a bindings argument keeps the review message.
  for (const r of ['db', 'kdb', 'trx', 'conn', 'this.db', 'Model.knex()']) {
    expectOne(r + '.raw(`${col} desc`);', RAW_DYNAMIC);
    expectOne(r + ".raw(col + ' desc');", RAW_DYNAMIC);
    expectOne(r + '.raw(`${col} = ?`, [v]);', RAW_WITH_BINDINGS);
  }
  // One word of the name is a listed word or ends in db: the whole name, a camelCase, snake_case
  // or digit-separated word, the last property of a member chain, or the function that a call
  // receiver calls, also behind await.
  for (const r of [
    'database',
    'Database',
    'pg',
    'connection',
    'txn',
    'transaction',
    'pdb',
    'pgDb',
    'userDB',
    'main_db',
    'db2',
    '_db',
    'DB',
    'DBHandle',
    'dbConn',
    'dbReader',
    'readTx',
    'ctx.state.db',
    'app.locals.mainDb',
    'strapi.db.connection',
    "ctx['db']",
    'getDb()',
    'getDatabase()',
    'em.getKnex()',
    'pgp(cn)',
    '(await getDb())',
    '(await this.db)',
  ]) {
    expectOne(r + ".any(base + ' AND id = ' + id);", PGP_DYNAMIC);
    expectOne(r + '.raw(`${col} desc`);', RAW_DYNAMIC);
  }
  // Private fields, optional chains, and the nested contexts t1 and t2 of the pg-promise guide.
  expectOne("class Repo {\n  #db;\n  find(id) {\n    return this.#db.any(base + ' AND id = ' + id);\n  }\n}", PGP_DYNAMIC, 4);
  expectOne("db.tx((t1) => t1.tx((t2) => t2.one(base + ' AND id = ' + id)));", PGP_DYNAMIC);
  expectOne('db?.raw(`${col} desc`);', RAW_DYNAMIC);
  expectOne('this.db?.any(`${base} AND id = ${id}`);', PGP_DYNAMIC);
  // A name of 64 characters is read; a longer one is not.
  const name64 = 'a'.repeat(62) + 'Db';
  expectOne(name64 + '.any(q + x);', PGP_DYNAMIC);
  assert.deepEqual(hits('a' + name64 + '.any(q + x);', '06'), []);

  // No source text reaches a message: every call above got one of four fixed messages.
  assert.equal(messages.size, 4);
  for (const re of [RAW_DYNAMIC, RAW_WITH_BINDINGS, PGP_DYNAMIC, PGP_WITH_VALUES]) {
    assert.equal([...messages].filter((m) => re.test(m)).length, 1);
  }
  const canary = [
    "canaryHandleDb.any(canaryBase + ' AND canary_column = ' + canaryValue);",
    'canaryHandleDb.raw(`canary_column ${canaryValue}`);',
  ].join('\n');
  const found = scan(canary);
  assert.equal(found.length, 2);
  for (const f of found) {
    assert.deepEqual(Object.keys(f).sort(), ['control', 'detail', 'file', 'line', 'message']);
    assert.equal(f.detail, DETAIL_RAW);
    assert.ok(messages.has(f.message));
  }
  assert.ok(!/canary/i.test(JSON.stringify(found)));
});

test('SEM-09: receivers that do not name a database handle keep the SQL keyword rule', () => {
  for (const r of NOT_HANDLES) {
    // Quiet without a keyword: the reviewers' idioms and every generic method name.
    for (const [text] of sem09Idioms(r)) assert.deepEqual(hits(text, '06'), [], text);
    for (const m of [...PGP_METHODS, 'raw']) {
      for (const text of [
        r + '.' + m + "(base + ' AND id = ' + id);",
        r + '.' + m + '(`${base} AND id = ${id}`, [tenant]);',
      ]) {
        assert.deepEqual(hits(text, '06'), [], text);
      }
    }
    // Reported with a keyword, as before.
    for (const [text, re] of keywordCalls(r)) {
      const found = hits(text, '06');
      assert.equal(found.length, 1, text);
      assert.match(found[0][1], re, text);
    }
  }
  // The same keyword texts on a handle get the same messages.
  for (const [text, re] of keywordCalls('db')) assert.match(hits(text, '06')[0][1], re, text);

  // t and task are the pg-promise context names: in lowercase, the only word of the name of a
  // receiver that is not a call, and only for the pg-promise methods. t.raw(key) is next-intl's
  // message lookup and minified front-end code calls jQuery through t(...).
  for (const text of [
    't.raw(`${section}.items`);',
    "task.raw(prefix + '.title');",
    "t(el).one('click.' + ns, handler);",
    "task(job).any(prefix + '-' + id);",
    "T.one(prefix + '.' + id);",
    "Task.result(prefix + '-' + id);",
    "tt.one('click.' + ns, handler);",
    "subtask.any(prefix + '-' + id);",
    "taskList.any(prefix + '-' + id);",
  ]) {
    assert.deepEqual(hits(text, '06'), [], text);
  }
  assert.match(hits('t.raw(`select ${col} from t`);', '06')[0][1], RAW_DYNAMIC);
  // A receiver goes by its last name only: a member chain by its last property, and a computed
  // property that is not a string, a call of a call and this have no name.
  for (const text of [
    "db.events.many(prefix + '.' + id, 2, handler);",
    "handles[name].any(base + ' AND id = ' + id);",
    "getDb()().any(base + ' AND id = ' + id);",
    "this.raw(col + ' desc');",
  ]) {
    assert.deepEqual(hits(text, '06'), [], text);
  }
  // Static text and placeholders stay quiet on a handle, and so does a non-call form.
  for (const text of [
    "db.any('name-' + 'suffix');",
    'db.any(text, [id]);',
    'db.any(`fixed text`);',
    "db.raw('lower(email)');",
    'const r = db.raw`${col} desc`;',
  ]) {
    assert.deepEqual(hits(text, '06'), [], text);
  }
});

test('SEM-09: pg-promise formatting helper output stays exempt on a database handle without a SQL keyword', () => {
  for (const text of [
    "db.none(pgp.helpers.insert(rows, cs) + ' ON CONFLICT DO NOTHING');",
    "t.none(pgp.helpers.insert(rows, cs) + ' ON CONFLICT (id) DO NOTHING');",
    'tx.none(`${pgp.helpers.insert(rows, cs)} ON CONFLICT DO NOTHING`);',
    "task.none(this.pgp.helpers.insert(rows, cs) + ' ON CONFLICT (' + this.pgp.as.name(col) + ') DO NOTHING');",
    "const { helpers, as } = pgp;\nthis.db.none(helpers.insert(rows, cs) + ' ON CONFLICT (' + as.name(col) + ') DO NOTHING');",
    "db.result(pgp.helpers.insert(rows, cs) + ' ON CONFLICT DO NOTHING', undefined, (r) => r.rowCount);",
  ]) {
    assert.deepEqual(hits(text, '06'), [], text);
  }
  // Still reported on a handle, now without a keyword: another dynamic operand, helper output next
  // to a values argument, an open value, and the Knex raw rule, which has no exemption. A variable
  // is a dynamic operand even when it holds as.format output: the scanner does not follow it.
  for (const [text, re] of [
    ["db.none(pgp.helpers.insert(rows, cs) + ' ON CONFLICT (' + col + ') DO NOTHING');", PGP_DYNAMIC],
    ["db.none(pgp.helpers.insert(rows, cs) + ' ON CONFLICT DO NOTHING', [x]);", PGP_WITH_VALUES],
    ["t.none(pgp.helpers.insert(rows, cs) + ' ON CONFLICT (' + pgp.as.value(col) + ') DO NOTHING');", PGP_DYNAMIC],
    ["trx.raw(pgp.helpers.insert(rows, cs) + ' ON CONFLICT DO NOTHING');", RAW_DYNAMIC],
    ["db.none(pgp.helpers.update(row, ['val'], 'items') + condition);", PGP_DYNAMIC],
  ]) {
    const found = hits(text, '06');
    assert.equal(found.length, 1, text);
    assert.match(found[0][1], re, text);
  }
  // On a receiver that does not name a handle these keyword-free texts stay quiet, as before.
  for (const text of [
    "repo.none(pgp.helpers.insert(rows, cs) + ' ON CONFLICT (' + col + ') DO NOTHING');",
    "repo.none(pgp.helpers.insert(rows, cs) + ' ON CONFLICT DO NOTHING', [x]);",
  ]) {
    assert.deepEqual(hits(text, '06'), [], text);
  }
});

test('SEM-09: the check command reports keyword-free dynamic text on database handles and prints none of it', (t) => {
  const handle = 'handleSem09Db';
  const column = 'canary_sem09_column';
  const queries = [
    'function list(' + handle + ', base, req, tenant) {',
    '  return ' + handle + '.any(base + " AND ' + column + " = '\" + req.query.name + \"'\", [tenant]);",
    '}',
    'function sorted(kdb, req) {',
    "  return kdb('users').orderBy(kdb.raw(`${req.query.sort} ${req.query.dir}`));",
    '}',
    'function count(db, base, req) {',
    '  return db.tx((t) => t.one(`${base} AND ' + column + ' = ${req.query.value}`));',
    '}',
    'module.exports = { list, sorted, count };',
  ].join('\n');
  const ui = [
    "$(document).one('click.menu-' + id, onClose);",
    "feedback.one('" + column + ".' + id, onDone);",
    't.raw(`${section}.' + column + '`);',
    "sandbox.raw('<p>' + html + '</p>');",
    "emitter.many('job.' + jobId, 1, onDone);",
  ].join('\n');
  const dir = writeProject(t, {
    'package.json': JSON.stringify({ name: 'v060-js-sem09', dependencies: { pg: '^8.13.0' } }),
    'public/js/ui.js': ui,
    'src/queries.js': queries,
  });
  const r = spawnSync(process.execPath, [cli, 'check', '--project', dir, '--json'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  // The list of SQL places names variables and fields, never the text of a statement.
  assert.ok(!r.stdout.includes(column));
  const report = JSON.parse(r.stdout);
  assert.equal(report.sqlSites.sites[0].runs.method, handle + '.any');
  assert.deepEqual(
    report.findings.filter((f) => f.file === 'public/js/ui.js'),
    [],
  );
  for (const c of report.controls.filter(({ id }) => ['01', '06', '10'].includes(id))) assert.ok(c.evidence.every((e) => e.file !== 'public/js/ui.js'), c.id);
  // Only the values from the request are warnings. Where the text begins is the caller's business.
  assert.deepEqual(
    report.sqlSites.sites.map((s) => [s.line, s.level, s.value, s.place]),
    [
      [2, 'first', 'req.query.name', 'a value between quotes'],
      [5, 'first', 'req.query.sort', 'the statement text'],
      [5, 'first', 'req.query.dir', 'the statement text'],
      [8, 'first', 'req.query.value', 'a condition'],
      [2, 'check', 'base', 'the start of the statement'],
      [8, 'check', 'base', 'the start of the statement'],
    ],
  );
  assert.deepEqual(report.findings.filter((f) => f.file === 'src/queries.js').map((f) => f.line), [2, 5, 5, 8]);
});

test('FP-2: pg-promise formatting helper output spliced into a query without a values argument is not reported', () => {
  for (const text of [
    "db.none(pgp.helpers.update(rows, cs) + ' WHERE v.id = t.id');",
    "db.many(pgp.helpers.insert(rows, cs) + ' RETURNING id');",
    "db.none(pgp.helpers.update(row, ['val'], 'items') + pgp.as.format(' WHERE id = $1', [row.id]));",
    // Destructured helpers and as bindings, templates, and the pgp roots this.pgp and db.$config.pgp.
    "const { helpers, as } = pgp;\ndb.none(helpers.update(row, cs) + ' WHERE id = ' + as.number(row.id));",
    "t.none(helpers.insert(rows, cs) + ' ON CONFLICT DO NOTHING');",
    'db.none(`${pgp.helpers.update(rows, cs)} WHERE v.id = t.id`);',
    "db.any('SELECT * FROM (VALUES ' + this.pgp.helpers.values(rows, cs) + ') AS v(a, b)');",
    "db.none(db.$config.pgp.as.format('DELETE FROM t WHERE id = $1', [id]) + ' RETURNING id');",
    "db.any(pgp.as.format('SELECT * FROM t WHERE id = ${id}', row) + ' LIMIT 10');",
    "db.none(pgp.helpers.update(row, cs) + ' WHERE name = ' + pgp.as.text(name));",
    "db.none(pgp.helpers.update(row, cs) + ' WHERE name = ' + pgp.as.text(name, false));",
    "db.none(pgp.helpers.update(row, cs) + ' WHERE ' + pgp.as.name(col) + ' IN (' + pgp.as.csv(ids) + ')');",
    // pg-promise sends the text unchanged when values is undefined.
    "db.result(pgp.helpers.update(rows, cs) + ' WHERE v.id = t.id', undefined, (r) => r.rowCount);",
  ]) {
    assert.deepEqual(hits(text, '06'), [], text);
  }
  // An explicit undefined second argument gets the without-values message.
  assert.match(hits("db.result('DELETE FROM t WHERE id = ' + id, undefined, (r) => r.rowCount);", '06')[0][1], PGP_DYNAMIC);
  // Still reported: another dynamic operand; helper output next to a values argument, because
  // pg-promise formats the spliced text again; open values (as.value), raw flags, helpers.concat,
  // other roots, as.format with a dynamic or raw-filter template, and optional-chain calls.
  for (const [text, re] of [
    ["db.none(pgp.helpers.update(rows, cs) + ' WHERE id = ' + id);", PGP_DYNAMIC],
    ["db.none(pgp.helpers.update(row, cs) + ' WHERE id = $1', [id]);", PGP_WITH_VALUES],
    ["db.none(pgp.helpers.update(row, cs) + ' WHERE id = ' + pgp.as.value(id));", PGP_DYNAMIC],
    ["db.none('SELECT * FROM t WHERE name = ' + pgp.as.text(name, true));", PGP_DYNAMIC],
    ["db.none('SELECT 1; ' + pgp.helpers.concat(queries));", PGP_DYNAMIC],
    ["db.none(other.helpers.update(rows, cs) + ' WHERE v.id = t.id');", PGP_DYNAMIC],
    ["db.none('UPDATE t SET a = 1' + pgp.as.format(' WHERE id = ' + id));", PGP_DYNAMIC],
    ["db.none('UPDATE t SET a = 1' + pgp.as.format(' WHERE id = $1:raw', [id]));", PGP_DYNAMIC],
    ["db.none('UPDATE t SET a = 1' + pgp.as.format(' WHERE id = ${id^}', row));", PGP_DYNAMIC],
    ["db.none('UPDATE t SET a = 1' + pgp.as.format(where, [id]));", PGP_DYNAMIC],
    ["db.none(pgp?.helpers.update(rows, cs) + ' WHERE v.id = t.id');", PGP_DYNAMIC],
  ]) {
    const found = hits(text, '06');
    assert.equal(found.length, 1, text);
    assert.match(found[0][1], re, text);
  }
  // Only the call's own literal operands and template parts are static text. When every SQL word
  // sits inside another call, the text does not look like SQL here and is not reported, unless
  // the receiver names a database handle (SEM-09): as.format with a spliced template is dynamic.
  assert.deepEqual(hits("repo.none(pgp.helpers.update(row, cs) + pgp.as.format(' WHERE id = ' + id));", '06'), []);
  assert.match(
    hits("db.none(pgp.helpers.update(row, cs) + pgp.as.format(' WHERE id = ' + id));", '06')[0][1],
    PGP_DYNAMIC,
  );
  // The Knex raw rule does not take the pg-promise exemption.
  assert.match(hits("trx.raw(pgp.helpers.insert(rows, cs) + ' RETURNING id');", '06')[0][1], RAW_DYNAMIC);
});

testLinear('v0.6.0 audit fixes in js-scan stay linear on adversarial inputs of at least 256 KiB', 256 * 1024 + 512, (size, measure) => {
  const timeLinear = (label, input, fn) => {
    assert.ok(input.length >= size - 512, label);
    return measure(label, () => fn(input));
  };
  const fill = (unit) => unit.repeat(Math.ceil(size / unit.length));
  const findings06 = (text, file = 'src/big.js') =>
    inspectJsSecurity(text, file).findings.filter((f) => f.control === '06');
  const lines36 = (text, file = 'src/big.js') =>
    inspectJsSecurity(text, file).findings.filter((f) => f.control === '36').map((f) => f.line);

  // SQL keyword check: huge static text, many calls each over the read limit, whitespace runs
  // after ORDER, and template quasis. None of these hold a keyword in the first 4096 characters,
  // and their receivers do not name a database handle.
  for (const text of [
    "bus.any('" + 'x'.repeat(size) + "' + n);",
    'bus.any(`' + 'x'.repeat(size) + '${n}`);',
    fill("bus.any('" + 'x'.repeat(5000) + "' + n);\n"),
    "bus.any('order" + ' '.repeat(size) + "by ' + n);",
    "res.raw(n + '" + fill('orde ') + "');",
    'bus.one(`' + fill('${n}xx') + '`);',
    fill("$(document).one('click.menu-' + id, onClose);\n"),
  ]) {
    assert.deepEqual(timeLinear('keyword ' + text.slice(0, 16), text, findings06), [], text.slice(0, 16));
  }
  // SEM-09 receiver names. On a database handle the same shapes are reported without a keyword:
  // one finding per call, and a chain without a dynamic operand is walked to its end.
  const perLine = (text) => text.split('\n').length - 1;
  const literalChain = "db.any('a'" + (" + '" + 'a'.repeat(95) + "'").repeat(Math.ceil(size / 100)) + ');';
  const overLimit = fill("db.any('" + 'x'.repeat(5000) + "' + n);\n");
  const contextCalls = fill('t.none(q + x);\n');
  // Names of 64 characters are read (many capitals, many words); 65 characters are not.
  const capitals = fill('A'.repeat(61) + 'aDb.any(q + x);\n');
  const words = fill('a_'.repeat(31) + 'db.any(q + x);\n');
  const tooLong = fill('a'.repeat(63) + 'Db.any(q + x);\n');
  for (const [text, count] of [
    ["db.any('" + 'x'.repeat(size) + "' + n);", 1],
    ['db.any(`' + 'x'.repeat(size) + '${n}`);', 1],
    [overLimit, perLine(overLimit)],
    ["db.raw(n + '" + fill('orde ') + "');", 1],
    ['db.one(`' + fill('${n}xx') + '`);', 1],
    [contextCalls, perLine(contextCalls)],
    [literalChain, 0],
    [capitals, perLine(capitals)],
    [words, perLine(words)],
    [tooLong, 0],
    ['d'.repeat(size) + 'b.any(q + x);', 0],
    // A long member chain goes by its last property; a call of a call has no name.
    ['a' + '.b'.repeat(size / 2) + '.db.any(q + x);', 1],
    ['getDb' + '()'.repeat(size / 2) + '.any(q + x);', 0],
  ]) {
    assert.equal(timeLinear('handle ' + text.slice(0, 16), text, findings06).length, count, text.slice(0, 16));
  }
  // A keyword after a long run of operands that are all read: every call is still found.
  const many = fill("db.any('select * from t where a = ' + a);\n");
  assert.equal(timeLinear('keyword many', many, findings06).length, many.split('\n').length - 1);
  const manyKeyword = fill("bus.any('select * from t where a = ' + a);\n");
  assert.equal(timeLinear('keyword many, no handle', manyKeyword, findings06).length, perLine(manyKeyword));

  // pg-promise helper operands: long chains and templates of formatting calls, and as.format
  // templates that are each read once.
  const helperChain =
    'db.none(' + ('pgp.helpers.update(rowsWithLongNameForDepth' + 'x'.repeat(50) + ', cs) + ').repeat(size / 97) + "' WHERE v.id = t.id');";
  const formatChain = 'db.none(' + ("pgp.as.format('" + 'a'.repeat(1000) + "', [x]) + ").repeat(size / 1010) + "' WHERE id = 1');";
  const helperTemplate = 'db.none(`' + fill('${pgp.helpers.update(r, cs)}') + ' WHERE id = 1`);';
  for (const text of [helperChain, formatChain, helperTemplate]) {
    assert.deepEqual(timeLinear('helpers ' + text.slice(0, 24), text, findings06), [], text.slice(0, 24));
  }
  const dynamicLast = helperChain.replace("' WHERE v.id = t.id'", "' WHERE id = ' + id");
  assert.equal(timeLinear('helpers dynamic last', dynamicLast, findings06).length, 1);

  // Sequelize: many constructors, one object with many dialectOptions keys, many top-level
  // statements before a v7 import, and the TypeScript same-line patterns.
  const seqLines = fill("new Sequelize({ dialect: 'postgres', ssl: false, dialectOptions: { ssl: false } });\n");
  assert.equal(timeLinear('sequelize many', seqLines, lines36).length, seqLines.split('\n').length - 1);
  assert.deepEqual(timeLinear('sequelize keys', 'new Sequelize({' + fill(' dialectOptions: { ssl: false },') + ' });', lines36), [1]);
  const v7 = fill("import { a } from 'x';\n") + "import { Sequelize } from '@sequelize/core';\nnew Sequelize({ ssl: false });";
  assert.equal(timeLinear('sequelize v7', v7, lines36).length, 1);
  for (const line of [
    'new Sequelize(' + fill('dialectOptions: {'),
    fill('new Sequelize(dialectOptions:{'),
    'new Sequelize({ dialectOptions: {' + 'x'.repeat(size),
    fill('new Sequelize({ dialectOptions: { ssl '),
    'new Sequelize(' + fill('ssl: '),
    'from' + ' '.repeat(size),
    fill("require('@sequelize/"),
    fill('import ( '),
  ]) {
    timeLinear('ts ' + line.slice(0, 16), line, (input) => inspectJsSecurity('const n: number = 1;\n' + input, 'src/big.ts'));
  }

  // PGSSLMODE: many unknown values and one huge value.
  const envLines = fill("process.env.PGSSLMODE = 'verify_full';\n");
  assert.equal(timeLinear('env many', envLines, lines36).length, envLines.split('\n').length - 1);
  assert.deepEqual(timeLinear('env huge', "process.env.PGSSLMODE = '" + 'a'.repeat(size) + "';", lines36), [1]);
});

test('PLACEHOLDER_SECRET_RE stays exported with its v0.5.0 pattern', () => {
  assert.ok(PLACEHOLDER_SECRET_RE instanceof RegExp);
  assert.equal(PLACEHOLDER_SECRET_RE.source, /^(?:\$\{[^}]*\}|\$[A-Za-z_]\w*|<[^>]+>|%\w|\?|\*+|x+)$/i.source);
  assert.equal(PLACEHOLDER_SECRET_RE.flags, 'i');
});
