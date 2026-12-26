'use strict';
// Each test covers a small fault that changes what a user gets and that the suite of v0.31.0 did not
// notice. The faults of apply and restore are in safety-devices.test.cjs. Where a warning is
// expected, the closest input that must stay quiet is checked too.
const test = require('node:test');
const assert = require('node:assert/strict');
const { analyzeSource } = require('../lib/refactor.cjs');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');
const { extractSqlStatements, inspectSqlSecurity } = require('../lib/sql-scan.cjs');
const { inspectConfigSecurity } = require('../lib/config-scan.cjs');
const { inspectAdvisories } = require('../lib/advisories.cjs');
const { computeCoverageFingerprint, coverageForReport } = require('../lib/report-coverage.cjs');
const { scanInvisibleUnicode, stripInvisibleUnicode } = require('../lib/unicode.cjs');

const controls = (findings) => findings.map((f) => f.control);
const js = (source) => controls(inspectJsSecurity(source, 'app.js').findings);
const sql = (source, options = {}) =>
  inspectSqlSecurity(extractSqlStatements(source), source.split('\n'), 'job.sql', options);
const readOnly = { readOnlySurface: true };
const hba = (line) => controls(inspectConfigSecurity(line + '\n', 'pg_hba.conf'));

// --- Automatic edits ---------------------------------------------------------------------------

const pool = "const { Pool } = require('pg');\nconst db = new Pool();\n";
const query = "function find(id) {\n  return db.query(`SELECT a FROM t WHERE id = '${id}'`);\n}\n";
const outcome = (source) => {
  const { edits, findings } = analyzeSource(source, 'app.cjs');
  return { edits: edits.length, review: findings.length };
};
const edited = { edits: 1, review: 0 };
const review = { edits: 0, review: 1 };

test('a query is left for review when the name of the driver has a second meaning in the file', () => {
  assert.deepEqual(outcome(pool + query), edited);
  assert.deepEqual(outcome(pool + 'function resize(Pool) {\n  return 1;\n}\n' + query), review);
});

test('a query inside a with block is left for review, because db can be another object there', () => {
  assert.deepEqual(outcome(pool + 'with (options) {\n' + query + '}\n'), review);
});

test('SQL text with a JavaScript escape in it is left for review', () => {
  assert.deepEqual(outcome(pool + query.replace('a FROM', 'a\\nFROM')), review);
});

test('a pool whose query method is replaced through the result of on() is not edited', () => {
  const on = "db.on('error', report)";
  assert.equal(outcome(pool + on + '.query = audited;\n' + query).edits, 0);
  assert.equal(outcome(pool + 'const same = ' + on + ';\nsame.query = audited;\n' + query).edits, 0);
});

test('a query object with two text keys is reported, because JavaScript uses the last one', () => {
  const call = (config) => outcome(pool + 'function run(text) {\n  return db.query(' + config + ');\n}\n');
  assert.deepEqual(call("{ text: 'SELECT 1', text: text }"), review);
  assert.deepEqual(call("{ text: 'SELECT 1' }"), { edits: 0, review: 0 });
});

// --- JavaScript warnings -----------------------------------------------------------------------

test('switching off certificate checks with the number 0 is reported like the text 0', () => {
  const set = (value) => js('process.env.NODE_TLS_REJECT_UNAUTHORIZED = ' + value + ';\n');
  assert.deepEqual(set('0'), ['36']);
  assert.deepEqual(set("'0'"), ['36']);
  assert.deepEqual(set('1'), []);
});

test('Knex enum() and enu() are both reported when a value can carry a quote into the SQL', () => {
  for (const method of ['enum', 'enu']) {
    assert.deepEqual(js('table.' + method + "('state', values);\n"), ['06'], method);
    assert.deepEqual(js('table.' + method + '(\'state\', ["it\'s"]);\n'), ['06'], method);
    assert.deepEqual(js('table.' + method + "('state', ['open', 'closed']);\n"), [], method);
  }
});

test('SET LOCAL is reported when the transaction in the same call never ends', () => {
  const run = (text) => js('db.query("' + text + '");\n').includes('15');
  assert.equal(run("BEGIN; SET LOCAL app.tenant = '1'; SELECT 1"), true);
  assert.equal(run("BEGIN; SET LOCAL app.tenant = '1'; SELECT 1; COMMIT"), false);
});

test('a TLS server is not warned about destroy() that it does not call', () => {
  const server = (body) => js("server.on('secureConnection', (socket) => {\n  " + body + '\n});\n');
  assert.deepEqual(server('socket.pipe(handler);'), []);
  assert.deepEqual(server('socket.destroy();'), ['36']);
});

// --- SQL warnings ------------------------------------------------------------------------------

test('a read-only job that calls a server administration function is reported', () => {
  for (const call of ['pg_reload_conf()', 'pg_promote()', 'pg_switch_wal()', 'lo_unlink(1)'])
    assert.deepEqual(controls(sql('SELECT ' + call + ';', readOnly)), ['31'], call);
  for (const call of ['pg_typeof(1)', 'lower(name)'])
    assert.deepEqual(controls(sql('SELECT ' + call + ' FROM t;', readOnly)), [], call);
});

test('a read-only job that deletes through WITH and MERGE is reported', () => {
  const rows = 'WITH a AS (VALUES (1)) ';
  const merge = rows + 'MERGE INTO t USING a ON true WHEN MATCHED THEN DELETE;';
  assert.deepEqual(controls(sql(merge, readOnly)), ['09']);
  assert.deepEqual(sql(rows + 'SELECT * FROM a;', readOnly), []);
});

test('a transaction that was switched to READ WRITE is not described as read-only', () => {
  const messages = (lines) => sql(lines.join('\n')).map((f) => f.message).join('\n');
  const write = 'SELECT * INTO copy_of_t FROM t;';
  const text = /runs on a read-only surface/;
  assert.match(messages(['BEGIN READ ONLY;', write, 'COMMIT;']), text);
  assert.doesNotMatch(messages(['BEGIN READ ONLY;', 'SET TRANSACTION READ WRITE;', write, 'COMMIT;']), text);
});

// --- Configuration, versions, hidden characters and report coverage -----------------------------

test('a pg_hba.conf line for connections without TLS is reported', () => {
  assert.deepEqual(hba('hostnossl app web 10.0.0.5/32 scram-sha-256'), ['36']);
  assert.deepEqual(hba('hostssl app web 10.0.0.5/32 scram-sha-256'), []);
});

test('a connection string that raises the SCRAM iteration cap is reported, the default is not', () => {
  const cap = (n) =>
    controls(inspectConfigSecurity('ENV DB=postgres://db/app?scramMaxIterations=' + n + '\n', 'Dockerfile'));
  assert.deepEqual(cap(100001), ['40']);
  assert.deepEqual(cap(500000), ['40']);
  assert.deepEqual(cap(100000), []);
});

test('a pre-release of the version that fixed a vulnerability still counts as affected', () => {
  const found = (version) =>
    inspectAdvisories(JSON.stringify({ dependencies: { 'drizzle-orm': version } }), 'package.json').length;
  assert.equal(found('0.45.2-beta.1'), 1);
  assert.equal(found('0.45.2'), 0);
});

test('every Unicode direction control is reported and removed from output', () => {
  const all = Array.from({ length: 0x3000 }, (_, code) => String.fromCodePoint(code));
  const direction = all.filter((char) => /\p{Bidi_Control}/u.test(char));
  assert.ok(direction.length >= 12);
  for (const char of direction) {
    const code = char.codePointAt(0).toString(16);
    assert.deepEqual(scanInvisibleUnicode('a' + char + 'b'), [{ line: 1, kinds: ['bidi'] }], code);
    assert.equal(stripInvisibleUnicode('a' + char + 'b'), 'ab', code);
  }
});

test('hidden characters are reported for every line that has them, not only for the first one', () => {
  const lines = ['let a;\u200b', 'let b;', 'let c;\u200b', 'let d;\u202e'];
  assert.deepEqual(
    scanInvisibleUnicode(lines.join('\n')).map((hit) => hit.line),
    [1, 3, 4],
  );
});

test('a check report that claims more coverage than its file list is refused', () => {
  const coverage = computeCoverageFingerprint({
    files: [{ path: 'a.js' }],
    skipped: [{ file: 'b.js', reasonCode: 'binary' }],
  });
  const report = (change, proof) => {
    const fingerprint = { ...coverage, ...change };
    return {
      coverageFingerprint: fingerprint,
      absenceProof: { coverageSha256: fingerprint.sha256, absentEverywhereIsProven: false, ...proof },
    };
  };
  assert.equal(coverageForReport(report()).sha256, coverage.sha256);
  const invalid = { code: 'INVALID_REPORT' };
  assert.throws(() => coverageForReport(report({ complete: true }, { absentEverywhereIsProven: true })), invalid);
  assert.throws(() => coverageForReport(report({ sha256: '0'.repeat(64) })), invalid);
});
