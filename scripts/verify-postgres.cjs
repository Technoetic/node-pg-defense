'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const { compileFunction } = require('node:vm');
const { analyzeSource } = require('../lib/refactor.cjs');

const usage = [
  'Usage: node scripts/verify-postgres.cjs --disposable postgres://USER@127.0.0.1:PORT/DATABASE [--pg-module ABSOLUTE_PATH]',
  'Start a disposable PostgreSQL instance first. Use NPD_FIXTURE_PASSWORD for its password.',
  'The test creates only a session-local temporary table and rolls the transaction back.',
].join('\n');

function parseOptions(args) {
  if (args[0] !== '--disposable' || (args.length !== 2 && args.length !== 4)) throw new Error(usage);
  const target = new URL(args[1]);
  if (
    !['postgres:', 'postgresql:'].includes(target.protocol) ||
    !['127.0.0.1', '[::1]'].includes(target.hostname) ||
    !target.port ||
    !target.username ||
    !/^\/[^/]+$/.test(target.pathname) ||
    target.password ||
    target.search ||
    target.hash
  ) {
    throw new Error(
      'Supply a loopback fixture URL with an explicit port, user and database, without a password or query options.',
    );
  }
  if (args.length === 4 && (args[2] !== '--pg-module' || !path.isAbsolute(args[3])))
    throw new Error(usage);
  return {
    driver: args[3] || 'pg',
    connection: {
      host: target.hostname === '[::1]' ? '::1' : target.hostname,
      port: Number(target.port),
      user: decodeURIComponent(target.username),
      database: decodeURIComponent(target.pathname.slice(1)),
      password: () => process.env.NPD_FIXTURE_PASSWORD || '',
      ssl: false,
      connectionTimeoutMillis: 5000,
      statement_timeout: 5000,
      application_name: 'node-pg-defense-disposable-fixture',
    },
  };
}

// Boundary & differential oracle fixtures (EuroSys 2025 SQL Function Bugs, XData, SQLancer).
function buildCases() {
  const seedRows = [
    [1, 'Jane Doe', 'staff'],
    [2, "O'Reilly", 'quoted'],
    [3, '', 'empty'],
    [4, 'a\\b', 'backslash'],
    [5, '   ', 'spaces'],
    [6, '한글 e\u0301', 'unicode'],
    [7, 'null', 'coerced'],
    [8, 'undefined', 'coerced'],
  ];
  const singleProbes = [
    { value: 'Jane Doe', expected: [1] },
    { value: "O'Reilly", expected: [2] },
    { value: '', expected: [3] },
    { value: 'a\\b', expected: [4] },
    { value: '   ', expected: [5] },
    { value: '한글 e\u0301', expected: [6] },
    // Verify template-literal String() coercion semantics stay identical after codemod.
    { value: null, expected: [7] },
    { value: undefined, expected: [8] },
    { value: 'Missing Name', expected: [] },
  ];
  const injectionProbes = [
    "' OR '1'='1",
    "'; DROP TABLE pg_temp.npd_check; --",
    "Jane Doe' UNION SELECT 1 --",
  ];
  const multiProbes = [
    { name: 'Jane Doe', tag: 'staff', expected: [1] },
    { name: "O'Reilly", tag: 'quoted', expected: [2] },
    { name: '', tag: 'empty', expected: [3] },
    { name: 'Jane Doe', tag: "' OR '1'='1", expected: [] },
  ];
  return { seedRows, singleProbes, injectionProbes, multiProbes };
}

// These are fixed, locally authored test lines. The runner never loads application source.
const sample = [
  "const { Client } = require('pg');",
  'const db = new Client({host: connection.host, port: connection.port, user: connection.user,',
  '  database: connection.database, password: connection.password, ssl: false,',
  '  connectionTimeoutMillis: 5000, statement_timeout: 5000, application_name: connection.application_name});',
  'module.exports = async function runFixture() {',
  '  await db.connect();',
  '  try {',
  "    await db.query('BEGIN');",
  "    await db.query('CREATE TEMP TABLE npd_check (id integer, display_name text, tag text) ON COMMIT DROP');",
  '    for (const [id, displayName, tag] of cases.seedRows) {',
  "      await db.query('INSERT INTO pg_temp.npd_check VALUES ($1, $2, $3)', [id, displayName, tag]);",
  '    }',
  '    const singleHits = [];',
  '    for (const probe of cases.singleProbes) {',
  '      const name = probe.value;',
  "      const selected = await db.query(`SELECT id FROM pg_temp.npd_check WHERE display_name = '${name}'`);",
  "      const reference = await db.query('SELECT id FROM pg_temp.npd_check WHERE display_name = $1', [`${name}`]);",
  '      assert.deepEqual(selected.rows, reference.rows);',
  '      const ids = selected.rows.map(row => row.id);',
  '      assert.deepEqual(ids, probe.expected);',
  '      singleHits.push(ids);',
  '    }',
  '    let injectionRejected = 0;',
  '    for (const payload of cases.injectionProbes) {',
  '      const name = payload;',
  "      const selected = await db.query(`SELECT id FROM pg_temp.npd_check WHERE display_name = '${name}'`);",
  '      assert.deepEqual(selected.rows, []);',
  '      injectionRejected++;',
  '    }',
  '    const surviving = (await db.query("SELECT count(*)::int AS n FROM pg_temp.npd_check")).rows[0].n;',
  '    assert.equal(surviving, cases.seedRows.length);',
  '    const multiHits = [];',
  '    for (const probe of cases.multiProbes) {',
  '      const name = probe.name;',
  '      const tag = probe.tag;',
  "      const selected = await db.query(`SELECT id FROM pg_temp.npd_check WHERE display_name = '${name}' AND tag = '${tag}'`);",
  "      const reference = await db.query('SELECT id FROM pg_temp.npd_check WHERE display_name = $1 AND tag = $2', [`${name}`, `${tag}`]);",
  '      assert.deepEqual(selected.rows, reference.rows);',
  '      const ids = selected.rows.map(row => row.id);',
  '      assert.deepEqual(ids, probe.expected);',
  '      multiHits.push(ids);',
  '    }',
  "    const version = (await db.query('SHOW server_version')).rows[0].server_version;",
  "    await db.query('ROLLBACK');",
  '    return { version, singleHits, injectionRejected, multiHits };',
  '  } finally { await db.end(); }',
  '};',
].join('\n');

function applyEdits(source, edits) {
  let out = source;
  for (const edit of [...edits].reverse()) {
    out = out.slice(0, edit.start) + edit.replacement + out.slice(edit.end);
  }
  return out;
}

async function main(args) {
  if (args.length === 1 && args[0] === '--help') {
    console.log(usage);
    return;
  }
  const { driver, connection } = parseOptions(args);
  const pg = require(driver);
  const cases = buildCases();
  const initial = analyzeSource(sample, 'fixture.cjs');
  assert.equal(initial.edits.length, 3, 'all three sample queries should be rewritten exactly once');
  const code = applyEdits(sample, initial.edits);
  assert.equal(analyzeSource(code, 'fixture.cjs').edits.length, 0, 'second run should be stable');

  const fixtureModule = { exports: {} };
  const run = compileFunction(code, ['require', 'module', 'connection', 'cases', 'assert']);
  run(
    (name) => {
      assert.equal(name, 'pg');
      return pg;
    },
    fixtureModule,
    connection,
    cases,
    assert,
  );
  const { version, singleHits, injectionRejected, multiHits } = await fixtureModule.exports();
  assert.equal(injectionRejected, cases.injectionProbes.length);
  console.log(
    JSON.stringify({
      postgres: version,
      applied: initial.edits.length,
      secondRunEdits: 0,
      singleCases: singleHits.length,
      injectionRejected,
      multiPredicateCases: multiHits.length,
    }),
  );
}

if (require.main === module) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = { parseOptions, buildCases, sample, applyEdits };
