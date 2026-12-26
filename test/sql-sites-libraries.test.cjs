'use strict';

// Compares the list of SQL places with what the released packages of the database libraries do.
// test/fixtures/library-behaviour.cjs ran every handler with the installed package and recorded the SQL text
// that a server received; this file needs no package, no database and no network.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { listSqlSites } = require('../lib/sql-sites.cjs');
const { CASES, LIBRARIES, moduleText, behaviourOf, placesInText } = require('./fixtures/library-behaviour.cjs');
const recorded = require('./fixtures/library-behaviour.json');

// The versions that the statement at the top of lib/sites/library.cjs is about.
const VERSIONS = {
  pg: '8.23.1', 'pg-cursor': '2.22.1', 'pg-query-stream': '4.17.1', 'pg-format': '1.0.4', 'pg-promise': '12.9.0', postgres: '4.3.0', knex: '3.3.0',
  'drizzle-orm': '0.45.4', 'drizzle-orm-old': '0.45.1', kysely: '0.29.10', sequelize: '6.37.8', typeorm: '1.1.4', '@prisma/client': '6.19.3',
};
// Database packages that library.cjs has an entry for and that no case was recorded for.
const NOT_RECORDED = new Set([
  'pg-native', 'pg-pool', 'pg-client', 'cloudflare:sockets', '@vercel/postgres', '@electric-sql/pglite', 'sequelize-typescript', '@sequelize/core',
  '@prisma/client/extension', '@databases/sql', '@mikro-orm/', '@nestjs/typeorm',
]);
// Packages in library.cjs that never see SQL text.
const NO_DATABASE = new Set([
  'express', 'fastify', 'koa', 'koa-router', '@koa/router', 'hono', 'polka', 'restify', 'express-promise-router', '@hono/zod-openapi', 'zod', 'zod/v4', 'zod/v3', 'zod/mini',
  'crypto', 'uuid', 'nanoid', 'ulid', 'cuid', '@paralleldrive/cuid2', 'fs', 'fs/promises', 'util', 'url', 'querystring', 'qs', 'path', 'http', 'https', 'buffer',
  'lodash', 'lodash-es', 'underscore', 'validator', '@nestjs/common',
]);

const LEVELS = [null, 'low', 'check', 'first'];
const libraryOf = (id) => Object.keys(LIBRARIES).find((name) => id.startsWith(name + '/'));

function levelOf(item) {
  const files = [
    { path: 'package.json', text: JSON.stringify({ name: 'app', dependencies: { express: '5.3.0', ...item.dependencies } }) },
    { path: 'src/items.js', text: moduleText(recorded.heads[libraryOf(item.id)], item.handler) },
  ];
  if (item.sqlFile) files.push({ path: 'src/find.sql', text: item.sqlFile });
  const { sites, problems } = listSqlSites(files);
  assert.deepEqual(problems, []);
  return { level: sites.reduce((a, s) => (LEVELS.indexOf(s.level) > LEVELS.indexOf(a) ? s.level : a), null), sites };
}

test('the recorded behaviour belongs to the cases in library-behaviour.cjs', () => {
  assert.deepEqual(recorded.cases.map((c) => c.id), CASES.map((c) => c.id));
  assert.equal(new Set(CASES.map((c) => c.id)).size, CASES.length);
  for (const [i, item] of CASES.entries()) {
    const kept = recorded.cases[i];
    assert.equal(moduleText(recorded.heads[libraryOf(item.id)], kept.handler), item.code, `${item.id} was changed after it was recorded`);
    assert.equal(kept.expected, item.expected, item.id);
    assert.equal(kept.behaviour, item.expected, item.id);
    if (kept.behaviour !== 'refused') assert.equal(behaviourOf([kept.sent]), kept.behaviour, `${item.id}: the recorded text shows something else`);
  }
});

test('the versions are the ones that were checked', () => {
  for (const [name, version] of Object.entries(VERSIONS)) {
    const found = new Set(recorded.cases.filter((c) => libraryOf(c.id) === name).map((c) => c.version));
    assert.deepEqual([...found], [version], name);
  }
});

test('every database library that library.cjs knows has cases, or is listed as not recorded', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'lib', 'sites', 'library.cjs'), 'utf8');
  const start = source.indexOf('  packageValue(');
  const body = source.slice(start, source.indexOf('\n  }\n', start));
  const names = new Set([...body.matchAll(/^\s+case '([^']+)':/gm), ...body.matchAll(/\bname === '([^']+)'/g), ...body.matchAll(/name\.startsWith\('([^']+)'\)/g)].map((m) => m[1].replace(/^drizzle-orm\/$/, 'drizzle-orm')));
  assert.ok(names.size > 30, 'the names in packageValue() were not found');
  const covered = new Set(recorded.cases.map((c) => c.library));
  for (const name of names) assert.ok(covered.has(name) || NOT_RECORDED.has(name) || NO_DATABASE.has(name), `${name} has no case`);
  for (const name of NOT_RECORDED) assert.ok(!covered.has(name), `${name} has cases now`);
});

test('the place of a value is read from the SQL text as PostgreSQL reads it', () => {
  const value = 'zq"a\'b OR 1=1 --';
  const quoted = value.replaceAll("'", "''");
  assert.deepEqual(placesInText(`SELECT '${quoted}'`), ['quoted value']);
  assert.deepEqual(placesInText(`SELECT "${value.replaceAll('"', '""')}"`), ['quoted name']);
  assert.deepEqual(placesInText(`SELECT '${value}'`), ['raw text']);
  assert.deepEqual(placesInText(`SELECT ''${quoted}''`), ['raw text']);
  assert.deepEqual(placesInText(`SELECT ${quoted}`), ['raw text']);
  assert.deepEqual(placesInText("SELECT E'zq\\\\''a OR 1=1 --'"), ['quoted value']);
  assert.deepEqual(placesInText("SELECT E'zq\\'' OR 1=1 --'"), ['raw text']);
  assert.deepEqual(placesInText('SELECT $1'), []);
});

for (const item of recorded.cases) {
  test(`${item.id}: ${item.behaviour}`, () => {
    const { level, sites } = levelOf(item);
    const answer = `${item.library} ${item.version} sends ${JSON.stringify(item.sent)}\nthe list says ${level ?? 'nothing'}: ${JSON.stringify(sites.map(({ line, value, reason, note }) => ({ line, value, reason, note })))}\n${item.handler}`;
    if (item.behaviour === 'raw text') assert.ok(level === 'first' || (item.rare && level === 'check'), answer);
    else if (item.behaviour === 'bound') assert.equal(level, null, answer);
    else assert.ok(level === null || level === 'low', answer);
  });
}
