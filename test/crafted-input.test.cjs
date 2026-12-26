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
const { inspectJsSecurity } = require('../lib/js-scan.cjs');
const { extractSqlStatements, inspectSqlSecurity, sqlTextDeclaresReadOnlySurface } = require('../lib/sql-scan.cjs');

const base = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-crafted-'));
test.after(() => fs.rmSync(base, { recursive: true, force: true }));

function projectWith(name) {
  const dir = fs.mkdtempSync(path.join(base, 'p-'));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'fixture', dependencies: { pg: '8.23.1' } }));
  fs.writeFileSync(path.join(dir, name), '\n');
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
