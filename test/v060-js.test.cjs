'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { assessControls } = require('../lib/controls.cjs');
const { inspectJsSecurity, PLACEHOLDER_SECRET_RE } = require('../lib/js-scan.cjs');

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
    'ssl=0&sslrootcert=/etc/ssl/ca.pem',
    'ssl=0&sslcert=/etc/ssl/client.pem',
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
    'SSLMODE=require&sslrootcert=/etc/ssl/ca.pem',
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
  // The method names are receiver-agnostic, as in the spec, so a jQuery .one call with a template
  // event name is flagged too. This is a known false-positive class that stays a review item.
  const jquery = hits('$el.one(`click.${ns}`, handler);', '06');
  assert.equal(jquery.length, 1);
  assert.match(jquery[0][1], PGP_WITH_VALUES);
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
  assert.ok(at('src/queries.js', 2, '06', RAW_DYNAMIC));
  assert.ok(at('src/queries.js', 3, '06', PGP_DYNAMIC));
  assert.ok(at('src/queries.js', 6, '06', PGP_WITH_VALUES));
  const c36 = report.controls.find((c) => c.id === '36');
  assert.ok(c36.evidence.length > 0 && c36.evidence.every((e) => e.detail === DETAIL_TLS));
  const c06 = report.controls.find((c) => c.id === '06');
  assert.ok(c06.evidence.some((e) => e.file === 'src/queries.js' && e.line === 3 && e.detail === DETAIL_RAW));
});

test('v0.6.0 JS rules stay linear on adversarial inputs of at least 64 KiB', () => {
  const size = 256 * 1024 + 512;
  const fill = (unit) => unit.repeat(Math.ceil(size / unit.length));
  // Linear scans take milliseconds here. A quadratic regression, for example dropping the
  // {0,200} bound of the same-line ssl: false pattern, needs seconds on repeated 'new Pool('.
  const timeIt = (label, input, fn) => {
    assert.ok(input.length >= 64 * 1024, label);
    const started = process.hrtime.bigint();
    fn(input);
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
    assert.ok(elapsedMs < 2000, label + ' took ' + Math.round(elapsedMs) + ' ms');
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

  // AST rules: a long concatenation walked down to its first operand, many raw and pg-promise
  // calls, env assignments and ssl properties. Long operands keep the chain within acorn's depth.
  const chain = 'db.raw(x' + (" + '" + 'a'.repeat(95) + "'").repeat(Math.ceil(size / 100)) + ');';
  const chainResult = inspectJsSecurity(chain, 'src/big.js');
  assert.equal(chainResult.parsed, true);
  assert.ok(chainResult.findings.some((f) => f.control === '06' && RAW_DYNAMIC.test(f.message)));
  for (const text of [
    chain,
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

test('PLACEHOLDER_SECRET_RE stays exported with its v0.5.0 pattern', () => {
  assert.ok(PLACEHOLDER_SECRET_RE instanceof RegExp);
  assert.equal(PLACEHOLDER_SECRET_RE.source, /^(?:\$\{[^}]*\}|\$[A-Za-z_]\w*|<[^>]+>|%\w|\?|\*+|x+)$/i.source);
  assert.equal(PLACEHOLDER_SECRET_RE.flags, 'i');
});
