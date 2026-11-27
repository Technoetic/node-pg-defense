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
  "    await db.query('CREATE TEMP TABLE npd_check (id integer, display_name text) ON COMMIT DROP');",
  "    await db.query('INSERT INTO pg_temp.npd_check VALUES (1, $1), (2, $2)', names.slice(0, 2));",
  '    const hits = [];',
  '    for (const name of names) {',
  "      const selected = await db.query(`SELECT id FROM pg_temp.npd_check WHERE display_name = '${name}'`);",
  "      const reference = await db.query('SELECT id FROM pg_temp.npd_check WHERE display_name = $1', [name]);",
  '      assert.deepEqual(selected.rows, reference.rows);',
  '      hits.push(selected.rows.map(row => row.id));',
  '    }',
  "    const version = (await db.query('SHOW server_version')).rows[0].server_version;",
  "    await db.query('ROLLBACK');",
  '    return { version, hits };',
  '  } finally { await db.end(); }',
  '};',
].join('\n');

async function main(args) {
  if (args.length === 1 && args[0] === '--help') {
    console.log(usage);
    return;
  }
  const { driver, connection } = parseOptions(args);
  const pg = require(driver);
  const names = ['Jane Doe', "O'Reilly", 'Missing Name'];
  const initial = analyzeSource(sample, 'fixture.cjs');
  assert.equal(initial.edits.length, 1, 'the sample comparison should be rewritten exactly once');
  const { start, end, replacement } = initial.edits[0];
  const code = sample.slice(0, start) + replacement + sample.slice(end);
  assert.equal(analyzeSource(code, 'fixture.cjs').edits.length, 0, 'second run should be stable');

  const fixtureModule = { exports: {} };
  const run = compileFunction(code, ['require', 'module', 'connection', 'names', 'assert']);
  run(
    (name) => {
      assert.equal(name, 'pg');
      return pg;
    },
    fixtureModule,
    connection,
    names,
    assert,
  );
  const { version, hits } = await fixtureModule.exports();
  assert.deepEqual(hits, [[1], [2], []]);
  console.log(
    JSON.stringify({
      postgres: version,
      applied: 1,
      secondRunEdits: 0,
      resultCounts: hits.map((rows) => rows.length),
    }),
  );
}

main(process.argv.slice(2)).catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
