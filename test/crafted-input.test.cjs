'use strict';
// A project under review can hold a file whose name or text was made to keep the check busy. With the
// patterns of v0.31.0 the work tested here doubled with every one or two characters or words more.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { testLinear, assertLinear } = require('./linear-time.test.cjs');
const { runDefense } = require('../scripts/pg-defense.cjs');
const { inspectConfigSecurity } = require('../lib/config-scan.cjs');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');
const { inspectPqcSecurity } = require('../lib/pqc-scan.cjs');
const { extractSqlStatements, inspectSqlSecurity, sqlTextDeclaresReadOnlySurface } = require('../lib/sql-scan.cjs');
const { scanProject } = require('../lib/workspace.cjs');

const base = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-crafted-'));
test.after(() => fs.rmSync(base, { recursive: true, force: true }));

function projectWith(name, text = '\n') {
  const dir = fs.mkdtempSync(path.join(base, 'p-'));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'fixture', dependencies: { pg: '8.23.1' } }));
  fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
  fs.writeFileSync(path.join(dir, name), text);
  return dir;
}

const sql = (text) => inspectSqlSecurity(extractSqlStatements(text), text.split('\n'), 'db/q.sql');

// 44 characters are enough to tell: the old pattern took seconds for them, and hours for 70.
testLinear('a file name with many separators does not hold up the check', 44, (size, measure) => {
  const dir = projectWith('nginx' + '-'.repeat(size) + '!.js');
  measure('check', () => runDefense('check', dir));
});

test('proxy configuration is recognised by its file name', () => {
  const proxyState = (name) =>
    runDefense('check', projectWith(name)).surfaceHealthGate.surfaces.find((row) => row.surface === 'proxy').state;
  for (const name of ['nginx.conf', 'nginx-prod.eu-1.conf', 'nginx.prod.conf', 'haproxy-1.cfg', 'envoy.prod.yaml']) {
    assert.notEqual(proxyState(name), 'not_configured', name);
  }
  for (const name of ['nginx-.conf', 'nginxprod.conf', 'my-nginx.conf']) {
    assert.equal(proxyState(name), 'not_configured', name);
  }
});

test('repeated transaction modes in SQL text are read in linear time', () => {
  const body = (size, measure) => {
    const text = 'SET TRANSACTION' + ' deferrable'.repeat(size) + ';\nSELECT 1;\n';
    assert.equal(measure('read-only test', () => sqlTextDeclaresReadOnlySurface(text)), false);
    measure('SQL file', () => sql(text));
    measure('JavaScript file', () => inspectJsSecurity('db.query("' + text.replace(/\n/g, ' ') + '");\n', 'src/db.js'));
  };
  // The small size goes first: work that doubles with every word would never finish the large one.
  assertLinear(16, body);
  assertLinear(16000, body);
});

test('a read-only transaction is recognised with other modes before it', () => {
  const write = '\nSELECT * INTO copy_of_t FROM t;\nCOMMIT;\n';
  const readOnly = (start) => sql('BEGIN;\n' + start + write).some((f) => /runs on a read-only surface/.test(f.message));
  assert.equal(readOnly('SET TRANSACTION READ ONLY;'), true);
  assert.equal(readOnly('SET TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY, DEFERRABLE;'), true);
  assert.equal(readOnly('SET LOCAL TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;'), true);
  assert.equal(readOnly('SET TRANSACTION ISOLATION LEVEL READ COMMITTED;'), false);
  assert.equal(readOnly('SET TRANSACTION NOT DEFERRABLE;\n-- READ ONLY'), false);
});

// [file, how often the middle part is repeated, text before it, the middle part, text after it]. Up to v0.31.0 the whole
// check took at least eight times as long for four times the text.
const REST = 'a\u2028x\n';
const CRAFTED = [
  // A run of blanks that two parts of a pattern could share.
  ['db/q.sql', 40000, 'SET default_transaction_read_only', ' ', ';\n'],
  ['package.json', 40000, '{"name":"a","dependencies":{"pg":"8.23.1"},"description":"default_transaction_read_only', ' ', '"}'],
  ['docker-compose.yml', 40000, 'services:\n  db:\n    command: postgres -c default_transaction_read_only', ' ', '\n'],
  ['src/a.js', 40000, 'Object.assign(a, rows[', ' ', '+1]);\n'],
  ['src/a.js', 40000, 'const a = { ...rows[', ' ', '+1] };\n'],
  ['src/a.js', 40000, 'const ecdhCurve = 1;\nconst a = { groups:', '\n', '1 };\n'],
  ['src/a.ts', 800, 'const a: number = 1;\nconst b = { groups:', '\n', '1 };\n'],

  // The rest of the line did not match at U+2028, and every blank before it was tried again.
  ['postgresql.conf', 40000, 'ssl_groups', ' ', REST],
  ['pg_hba.conf', 80000, 'host all all', ' ', REST],
  ['pgbouncer.ini', 40000, '[pgbouncer]\nauth_query =', ' ', REST],
  ['docker-compose.yml', 80000, '      POSTGRES_PASSWORD:', ' ', REST],
  ['envoy.yaml', 80000, 'ecdh_curves:', ' ', REST],
  ['ipsec.conf', 40000, 'esp =', ' ', REST],

  // An opening that is never closed, many times.
  ['schema.prisma', 120000, '', '/* ', ''],
  ['schema.prisma', 48000, '', 'datasource a { ', ''],
  ['yarn.lock', 40000, '', 'npm:a', '\n'],
  ['pnpm-lock.yaml', 40000, '', 'npm:a', '\n'],

  // Every start of a pattern ran to the end of the line.
  ['src/a.js', 20000, '// ', 'psql<', '\n'],
  ['db/q.sql', 20000, '-- ', 'psql<', '\n'],
  ['src/a.js', 9000, 'x = ', 'serverinfoa', ';\n'],
  ['src/a.ts', 9000, 'const a: string = "', 'serverinfoa', '";\n'],

  // The whole file was searched again for each of these lines.
  ['src/types.ts', 32000, '', 'export type A = { b: number };\n', ''],
  ['src/a.ts', 12000, 'const a: number = 1;\n', 'const ech = ech_grease;\n', ''],
  ['src/a.ts', 12000, 'const a: number = 1;\n', 'const o = { tcpFallback: false };\n', ''],
];
for (const [file, count, before, middle, after] of CRAFTED) {
  const name = file + ': ' + JSON.stringify((before + middle).trim().split('\n').at(-1).slice(-48)) + ' and more ' + JSON.stringify(middle);
  testLinear('the check stays linear for ' + name, count, (size, measure) => {
    const dir = projectWith(file, before + middle.repeat(size) + after);
    measure('check', () => runDefense('check', dir));
  });
}

testLinear('a TypeScript name is looked up without a walk over every open brace', 16000, (size, measure) => {
  const text =
    "import { createDecipheriv } from 'node:crypto';\nconst typed: number = 1;\n" + '{'.repeat(size) + 'a.update(b);\n'.repeat(size);
  measure('PQC rules', () => inspectPqcSecurity(text, 'src/a.ts'));
});

test('a TypeScript name means its innermost declaration, and an outer one again after the block', () => {
  const source = (inner) =>
    "import { createDecipheriv } from 'node:crypto';\n" +
    "const d: any = createDecipheriv('aes-256-gcm', key, iv);\n" +
    '{\n' + inner + '  d.update(x);\n  d.final();\n}\n' +
    'd.setAuthTag(tag);\nd.update(y);\n';
  const lines = (inner) =>
    inspectPqcSecurity(source(inner), 'src/a.ts')
      .filter((f) => f.control === '42' && /final\(\)/.test(f.message))
      .map((f) => f.line);
  // The block uses its own d, so the outer d never reaches final().
  assert.deepEqual(lines('  const d: any = other();\n'), [2]);
  assert.deepEqual(lines(''), []);
});

test('the patterns that were made linear still read the ordinary spellings', () => {
  for (const spelling of ['=on', ' = on', ' TO on', ' to  true', ' = 1']) {
    const text = 'SET default_transaction_read_only' + spelling + ';\nSELECT * INTO copy_of_t FROM t;\n';
    assert.ok(sql(text).some((f) => /runs on a read-only surface/.test(f.message)), text);
  }
  for (const spelling of ['= false', '=false', ' = off', ' false', " = 'false'", '\n= 0']) {
    const text = 'CREATE SUBSCRIPTION s CONNECTION $$host=a$$ PUBLICATION p WITH (password_required' + spelling + ');\n';
    assert.ok(sql(text).some((f) => /password_required/.test(f.message)), text);
  }
  for (const index of ['0', ' 0 ', 'i', ' index ', '$row_1']) {
    for (const code of ['Object.assign(target, rows[' + index + ']);\n', 'out[key] = rows[' + index + '][key];\n']) {
      assert.ok(inspectJsSecurity(code, 'src/a.js').findings.some((f) => /column-name guard/.test(f.message)), code);
    }
  }
  for (const line of ['host all all 0.0.0.0/0 trust', '  hostssl\tall\tall\t10.0.0.0/8\tmd5  ']) {
    assert.ok(inspectConfigSecurity(line + '\n', 'pg_hba.conf').length > 0, line);
  }
  const restores = (command) => inspectConfigSecurity(command + '\n', 'restore.sh').some((f) => /psql -f restore\.sql/.test(f.message));
  for (const command of [
    'psql -d app -f dump/restore.sql',
    'psql -f restore.sql -d app',
    'psql --file=/tmp/x/restore.sql',
    'psql app < /tmp/restore.sql',
    'psql app </tmp/restore.sql',
    'tar -xf d.tar && psql -v ON_ERROR_STOP=1 -h db -f restore.sql app',
  ]) {
    assert.equal(restores(command), true, command);
  }
  for (const command of ['psql -f schema.sql', 'psql app < seed.sql', 'cat restore.sql', 'psql -c "SELECT 1" # restore.sqlx']) {
    assert.equal(restores(command), false, command);
  }
});

test('a PostgreSQL datasource and a package alias are still recognised around comments and other text', () => {
  const stackOf = (schema) => {
    const dir = projectWith('schema.prisma', schema);
    fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"fixture"}');
    return scanProject(dir).stack;
  };
  const datasource = 'datasource db {\n  url = "postgresql://u:{p}@h/d"\n  provider = "postgresql"\n}\n';
  assert.equal(stackOf(datasource), 'prisma:postgresql');
  assert.equal(stackOf('/* one */ // two\n' + datasource.replace('  provider', '  /* } */ // }\n  provider')), 'prisma:postgresql');
  // "/*" in a string opens nothing, so the text after it still counts.
  assert.equal(stackOf('model A {\n  glob String @default("/*")\n}\n' + datasource), 'prisma:postgresql');
  assert.throws(() => stackOf('// ' + datasource.replace(/\n/g, ' ')), { code: 'MISSING_PG_EVIDENCE' });
  assert.throws(() => stackOf('/* ' + datasource + ' */'), { code: 'MISSING_PG_EVIDENCE' });

  const canTransform = (lock) => scanProject(projectWith('yarn.lock', lock)).canTransformPg;
  assert.equal(canTransform('"pg@npm:^8.11.3, pg@npm:^8.23.1":\n  version: 8.23.1\n'), true);
  for (const alias of ['"pg-old@npm:pg@^7.0.0":', '"db@npm:@scope/pg@1.0.0":', "db: 'npm:pg@8.0.0'"]) {
    assert.equal(canTransform(alias + '\n  version: 7.0.0\n'), false, alias);
  }
});
