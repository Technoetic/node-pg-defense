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

// The same functions in other shapes: in a second file, in TypeScript, with a text that has several versions. The
// answers follow from the recorded calls; the samples were not executed. A text that already holds values and is
// formatted again was seen with pgp.as.format() of 12.9.0: format("UPDATE t SET name='n$1' WHERE id = $1", [x]) writes
// the quotes of x into the name. In the same way the recorder was run with twenty more calls of the versions above:
// knex, drizzle-orm, kysely and postgres write a name in double quotes also between other quotes (nextval('"x"')),
// and a mark in a value with quotes is replaced by pg-format (%1$s), util.format() (%s) and knex (:name:).
// 'first' and 'check' are exact, and 'safe' says that nothing is left to look at.
const HEAD = "const express = require('express');\nconst app = express();\napp.use(express.json());\n";
const ROUTE = (head, body) => ({ 'src/app.js': `${HEAD}${head}\napp.post('/', async (req, res) => {\n${body}\n});\n` });
const KNEX = "const knex = require('knex')({ client: 'pg' });";
const PGP = "const path = require('path');\nconst pgp = require('pg-promise')();\nconst { QueryFile } = require('pg-promise');\nconst db = pgp(process.env.DATABASE_URL);";
const PG = "const { Pool } = require('pg');\nconst format = require('pg-format');\nconst SQL = require('sql-template-strings');\nconst pool = new Pool();";
const TYPEORM = "const { DataSource } = require('typeorm');\nconst repo = new DataSource({ type: 'postgres' }).getRepository('Item');";
const DRIZZLE = "const { sql } = require('drizzle-orm');\nconst { drizzle } = require('drizzle-orm/node-postgres');\nconst db = drizzle(process.env.DATABASE_URL);";
const KYSELY = "const { Kysely, PostgresDialect, sql } = require('kysely');\nconst { Pool } = require('pg');\nconst db = new Kysely({ dialect: new PostgresDialect({ pool: new Pool() }) });";
const POSTGRES = "const postgres = require('postgres');\nconst sql = postgres(process.env.DATABASE_URL);";
const PRISMA = "const { Prisma, PrismaClient } = require('@prisma/client');\nconst prisma = new PrismaClient();";
const SLONIK = "const { createPool, sql } = require('slonik');\nconst connected = createPool(process.env.DATABASE_URL);";
const OWN_RAW = 'const template = (text) => Object.assign([text], { raw: [text] });';
const TS = "import express from 'express';\nconst app = express();\n";
const SHAPES = [
  ['knex: this in a callback of a callback', 'first', ROUTE(KNEX, "await knex('items').where(function () { this.where('a', 1).orWhere(function () { this.whereRaw(req.query.w); }); });")],
  ['knex: this with bindings', 'safe', ROUTE(KNEX, "await knex('items').where(function () { this.whereRaw('name = ?', [req.query.v]).orWhere('id', req.query.id); });")],
  ['knex: a list of functions', 'first', ROUTE(KNEX, "await knex('a').union([function () { this.select('*').from('b').whereRaw(req.query.v); }]);")],
  ['knex: a modifier of another file', 'first', {
    'src/scopes.ts': "import type { Knex } from 'knex';\nexport function matching(this: unknown, builder: Knex.QueryBuilder, term: string) {\n  builder.where(function (this: Knex.QueryBuilder) {\n    this.whereRaw(`title ilike '%${term}%'`);\n  });\n}\n",
    'src/app.ts': TS + "import { knex as connect } from 'knex';\nimport { matching } from './scopes';\nconst db = connect({ client: 'pg' });\napp.get('/books', async (req, res) => { res.json(await db('books').modify(matching, req.query.term as string)); });\n",
  }],
  ['knex: a modifier that binds', 'safe', ROUTE(KNEX + "\nconst byName = (qb, n) => { if (n) qb.where('name', n); };", "res.json(await knex('items').modify(byName, req.query.name));")],
  ['pg-promise: a text that grows', 'first', ROUTE(PGP, "let text = 'SELECT * FROM t';\nif (req.query.s) text += ' ORDER BY $1:raw';\nawait db.any(text, [req.query.s]);")],
  ['pg-promise: a statement out of a list', 'first', ROUTE(PGP, "const Q = { a: 'SELECT ${s:raw} FROM t', b: 'SELECT ${s:name} FROM t' };\nawait db.any(Q[req.query.k], { s: req.query.s });")],
  ['pg-promise: versions that quote', 'safe', ROUTE(PGP, "const text = req.query.d ? 'SELECT * FROM t WHERE a = $1 ORDER BY $2:name DESC' : 'SELECT * FROM t WHERE a = $1 ORDER BY $2:name';\nawait db.any(text, [req.query.a, req.query.s]);")],
  ['pg-promise: quotes or none, and one checked version', 'check', ROUTE(PGP + "\nconst checked = (x) => { if (!/^[a-z.]+$/.test(x)) throw new Error('name'); return x; };", "const f = String(req.query.f);\nconst nested = f.includes('.');\nawait db.any(nested ? 'SELECT $1:raw FROM t' : 'SELECT $1:name FROM t', [nested ? checked(f) : f]);")],
  ['pg-promise: quotes or none, and no checked version', 'first', ROUTE(PGP, "const f = String(req.query.f);\nconst nested = f.includes('.');\nawait db.any(nested ? 'SELECT $1:raw FROM t' : 'SELECT $1:name FROM t', [nested ? '\"' + f + '\"' : f]);")],
  ['pg-promise: a text that was not read', 'check', ROUTE(PGP + "\nconst { load } = require('@acme/texts');", "await db.any(load('find'), [req.query.s]);")],
  ['pg-promise: a type with a class', 'first', ROUTE(PGP + "\nclass Raw { constructor(t) { this.t = t; this.rawType = true; } toPostgres() { return this.t; } }", "await db.any('SELECT * FROM t ORDER BY $1', [new Raw(req.query.s)]);")],
  ['pg-promise: a type that gets its quotes', 'safe', ROUTE(PGP + "\nclass Day { constructor(t) { this.t = t; } toPostgres() { return this.t; } }", "await db.any('SELECT * FROM t WHERE d = $1', [new Day(req.query.s)]);")],
  ['pg-promise: a raw column of another file', 'first', { ...ROUTE(PGP + "\nconst cs = require('./columns');", "await db.none(pgp.helpers.insert(req.body.rows, cs.items));"), 'src/columns.js': "const pgp = require('pg-promise')();\nexports.items = new pgp.helpers.ColumnSet(['name', { name: 'geo', mod: ':raw' }], { table: 'items' });\n" }],
  ['pg-promise: a raw column with a number', 'safe', ROUTE(PGP, "const cs = new pgp.helpers.ColumnSet(['name', 'price^'], { table: 't' });\nawait db.none(pgp.helpers.insert({ name: req.body.name, price: Number(req.body.price) }, cs));")],
  ['pg-promise: a column whose init builds the text', 'first', ROUTE(PGP, "const cs = new pgp.helpers.ColumnSet([{ name: 'geo', mod: '^', init: (c) => `ST_Point(${c.value})` }], { table: 't' });\nawait db.none(pgp.helpers.insert(req.body, cs));")],
  ['pg-promise: a column whose init quotes', 'safe', ROUTE(PGP, "const cs = new pgp.helpers.ColumnSet([{ name: 'geo', mod: '^', init: (c) => pgp.as.format('ST_GeomFromText($1)', [c.value]) }], { table: 't' });\nawait db.none(pgp.helpers.insert(req.body, cs));")],
  ['pg-promise: files behind a helper', 'safe', {
    ...ROUTE("const db = require('pg-promise')()('x');\nconst sql = require('./sql');", "res.json(await db.one(sql.users.add, req.body.name));"),
    'src/sql/index.js': "const { QueryFile } = require('pg-promise');\nconst { join } = require('path');\nmodule.exports = { users: { add: load('users/add.sql') } };\nfunction load(file) {\n  const qf = new QueryFile(join(__dirname, file), { minify: true, params: { schema: 'public' } });\n  if (qf.error) throw qf.error;\n  return qf;\n}\n",
    'src/sql/users/add.sql': "-- called with $1:raw before\nINSERT INTO ${schema~}.users(name) VALUES($1) RETURNING id\n",
  }],
  ['pg-promise: a raw mark in a file behind a helper', 'first', {
    'src/app.ts': TS + "import pgPromise from 'pg-promise';\nimport { products as sql } from './sql';\nconst db = pgPromise()('x');\napp.get('/', async (req, res) => { res.json(await db.manyOrNone(sql.sorted, { by: req.query.by })); });\n",
    'src/sql/index.ts': "import { QueryFile } from 'pg-promise';\nimport path from 'node:path';\nconst load = (file: string): QueryFile => new QueryFile(path.join(__dirname, file), { minify: true });\nexport const products = { sorted: load('products/sorted.sql') };\n",
    'src/sql/products/sorted.sql': 'SELECT * FROM products ORDER BY ${by^}\n',
  }],
  ['pg-promise: a file that is not in the package', 'check', ROUTE(PGP, "await db.any(new QueryFile(path.join(__dirname, 'sql/other.sql')), [req.query.s]);")],
  ['pg-promise: a file that the request names', 'first', ROUTE(PGP, "await db.any(new QueryFile(path.join('/srv/uploads', req.query.file)));")],
  ['pg-promise: two versions that share a mark up to its colon', 'first', ROUTE(PGP, "let text = 'SELECT * FROM t';\nif (req.query.x) text += ' ORDER BY $1:raw'; else text += ' ORDER BY $1:name';\nawait db.any(text, [req.query.s]);")],
  ['pg-promise: two versions that share a mark, both with quotes', 'safe', ROUTE(PGP, "let text = 'SELECT * FROM t';\nif (req.query.x) text += ' ORDER BY $1:alias'; else text += ' ORDER BY $1:name';\nawait db.any(text, [req.query.s]);")],
  ['pg-promise: two versions that share the beginning of a name', 'first', ROUTE(PGP, "let text = 'SELECT * FROM t';\nif (req.query.x) text += ' ORDER BY ${sort^}'; else text += ' ORDER BY ${sorted}';\nawait db.any(text, req.query);")],
  ['pg-promise: a choice behind the number', 'first', ROUTE(PGP, "const n = req.query.x ? 1 : 2;\nawait db.any('SELECT * FROM t ORDER BY $' + n + (req.query.y ? ':raw' : ':name'), ['id', req.query.s]);")],
  ['pg-promise: a choice behind the number, the open value is constant', 'safe', ROUTE(PGP, "let text = 'SELECT * FROM t ORDER BY ';\ntext += req.query.x ? '$1:' : '$2:';\ntext += req.query.y ? 'name' : 'alias';\nawait db.any(text, ['id', req.query.s]);")],
  ['pg-promise: a mark out of a list that the request chooses from', 'first', ROUTE(PGP, "if (!['raw', 'name'].includes(req.query.m)) return res.status(400).end();\nawait db.any(`SELECT * FROM t ORDER BY $1:${req.query.m}`, [req.query.s]);")],
  ['pg-promise: a mark out of the settings', 'check', ROUTE(PGP, "await db.any(`SELECT * FROM t ORDER BY $1:${process.env.MODE}`, [req.query.s]);")],
  ['pg-promise: an update with values that is formatted again', 'check', ROUTE(PGP, "const cs = new pgp.helpers.ColumnSet(['name', 'note'], { table: 't' });\nawait db.none(pgp.helpers.update(req.body, cs) + ' WHERE id = $1', [req.query.id]);")],
  ['pg-promise: an update that is formatted again with a number', 'safe', ROUTE(PGP, "const cs = new pgp.helpers.ColumnSet(['name', 'note'], { table: 't' });\nawait db.none(pgp.helpers.update(req.body, cs) + ' WHERE id = $1', [Number(req.query.id)]);")],
  ['pg-promise: an update and a condition that has its values', 'safe', ROUTE(PGP, "const cs = new pgp.helpers.ColumnSet(['name', 'note'], { table: 't' });\nawait db.none(pgp.helpers.update(req.body, cs) + pgp.as.format(' WHERE id = $1', [req.query.id]));")],
  ['pg-promise: a quoted name in a text with values', 'check', ROUTE(PGP, "await db.any(`SELECT * FROM t WHERE a = $1 ORDER BY ${pgp.as.name(req.query.s)}`, [req.query.a]);")],
  ['pg-promise: a checked name in a text with values', 'safe', ROUTE(PGP, "if (!/^[a-z]+$/.test(req.query.s)) return res.status(400).end();\nawait db.any(`SELECT * FROM t WHERE a = $1 ORDER BY ${pgp.as.name(req.query.s)}`, [req.query.a]);")],
  ['knex: names of an enum type in a file without other SQL words', 'first', ROUTE(KNEX, "await knex.schema.alterTable('t', (t) => { t.enu('state', req.body.states); });")],
  ['knex: constant names of an enum type', 'safe', ROUTE(KNEX, "await knex.schema.alterTable('t', (t) => { t.enu('state', ['open', 'closed']).comment('state of ' + Number(req.body.n)); });")],
  ['knex: names of an enum type by its other name', 'first', ROUTE(KNEX, "await knex.schema.alterTable('t', (t) => { t.enum('state', req.body.states); });")],
  ['pg-promise: a row in the function of each()', 'first', ROUTE(PGP, "await db.each('SELECT name FROM t', [], (row) => db.none(`DELETE FROM x WHERE n = '${row.name}'`));")],
  ['pg-promise: what the function of one() returns', 'safe', ROUTE(PGP, "const n = await db.one('SELECT count(*) FROM t', [], (row) => Number(row.count));\nawait db.any(`SELECT * FROM t OFFSET ${n}`);")],
  ['knex: a name between quotes', 'first', ROUTE(KNEX, "await knex.raw(\"SELECT nextval('??')\", [req.body.seq]);")],
  ['knex: a name between quotes, with an object', 'first', ROUTE(KNEX, "await knex.raw(\"SELECT nextval(':seq:')\", { seq: req.body.seq });")],
  ['knex: a name between quotes in a fragment behind other calls', 'first', ROUTE(KNEX, "await knex('t').select('id').where('a', 1).orderByRaw(\"currval('??')\", [req.body.seq]);")],
  ['knex: a name between quotes in a template', 'first', ROUTE(KNEX, "const schema = req.body.wide ? 'a' : 'b';\nawait knex.raw(`SELECT nextval('${schema}.??')`, [req.body.seq]);")],
  ['knex: another value stands between the quotes', 'safe', ROUTE(KNEX, "await knex.raw(\"SELECT ?, nextval('??')\", [req.body.a, 'items_id_seq']);")],
  ['knex: a name behind a text between quotes', 'safe', ROUTE(KNEX, "await knex.raw(\"SELECT 'it''s', last_value FROM ??\", [req.body.seq]);")],
  ['knex: a checked name between quotes', 'safe', ROUTE(KNEX, "if (!/^[a-z_]+$/.test(req.body.seq)) return res.status(400).end();\nawait knex.raw(\"SELECT nextval('??')\", [req.body.seq]);")],
  ['knex: a value between quotes', 'safe', ROUTE(KNEX, "await knex.raw(\"SELECT nextval(':seq')\", { seq: req.body.seq });")],
  ['knex: a reference between quotes', 'first', ROUTE(KNEX, "await knex.raw(\"SELECT nextval('?')\", [knex.ref(req.body.seq)]);")],
  ['knex: a piece of text with a name between quotes', 'first', ROUTE(KNEX, "const seq = knex.raw(':schema:.:seq:', { schema: 'public', seq: req.body.seq });\nawait knex.raw(\"SELECT nextval(':seq')\", { seq });")],
  ['knex: a reference or a value as a name between quotes', 'first', ROUTE(KNEX, "await knex.raw(\"SELECT nextval('??')\", [req.body.x ? knex.ref('items_id_seq') : req.body.seq]);")],
  ['knex: a reference behind a text between quotes', 'safe', ROUTE(KNEX, "await knex.raw(\"SELECT 'a', last_value FROM ?\", [knex.ref(req.body.seq)]);")],
  ['knex: a bound value between two names in quotes', 'safe', ROUTE(KNEX, "if (!/^[a-z_]+$/.test(req.body.seq)) return res.status(400).end();\nawait knex('t').select(knex.raw(\"currval('??') = ? AND currval('??') > 1\", [req.body.seq, req.body.n, 'items_id_seq']));")],
  ['knex: a checked reference between quotes', 'safe', ROUTE(KNEX, "if (!['a_seq', 'b_seq'].includes(req.body.seq)) return res.status(400).end();\nawait knex.raw(\"SELECT nextval('?')\", [knex.ref(req.body.seq)]);")],
  ['knex: a time format, and names that the request chooses', 'first', ROUTE(KNEX, "await knex.raw(\"SELECT to_char(at, 'HH24:MI:SS') FROM t WHERE id = :id\", req.query);")],
  ['knex: a time format, and names of the program', 'safe', ROUTE(KNEX, "await knex.raw(\"SELECT to_char(at, 'HH24:MI:SS') FROM t WHERE id = :id\", { id: req.query.id });")],
  ['knex: a doubled name in a text with names', 'check', ROUTE(KNEX, "const by = String(req.query.s).replace(/\"/g, '\"\"');\nawait knex.raw(`SELECT * FROM t WHERE a = :a ORDER BY \"${by}\"`, { a: req.query.a });")],
  ['knex: a doubled value in a fragment with names', 'check', ROUTE(KNEX, "const b = String(req.query.b).replace(/'/g, \"''\");\nawait knex('t').whereRaw(`a = :a AND b = '${b}'`, { a: req.query.a });")],
  ['knex: a doubled value in a text with a list', 'safe', ROUTE(KNEX, "const b = String(req.query.b).replace(/'/g, \"''\");\nawait knex.raw(`SELECT * FROM t WHERE a = ? AND b = '${b}'`, [req.query.a]);")],
  ['knex: a doubled value in a text with a number', 'safe', ROUTE(KNEX, "const b = String(req.query.b).replace(/'/g, \"''\");\nawait knex.raw(`SELECT * FROM t WHERE a = :a AND b = '${b}'`, { a: Number(req.query.a) });")],
  ['drizzle-orm: a name between quotes', 'first', ROUTE(DRIZZLE, "await db.execute(sql`SELECT nextval('${sql.identifier(req.body.seq)}')`);")],
  ['drizzle-orm: one of two names between quotes', 'first', ROUTE(DRIZZLE, "const seq = req.body.x ? sql.identifier('items') : sql.identifier(req.body.seq);\nawait db.execute(sql`SELECT nextval('${seq}')`);")],
  ['drizzle-orm: a value between quotes', 'safe', ROUTE(DRIZZLE, "await db.execute(sql`SELECT nextval('${req.body.seq}')`);")],
  ['drizzle-orm: a nested name between quotes', 'first', ROUTE(DRIZZLE + "\nconst table = (schema, name) => sql`${sql.identifier(schema)}.${sql.identifier(name)}`;", "await db.execute(sql`SELECT pg_total_relation_size('${table('public', req.body.seq)}')`);")],
  ['drizzle-orm: joined names between quotes', 'first', ROUTE(DRIZZLE, "const names = ['public', req.body.seq].map((n) => sql.identifier(n));\nawait db.execute(sql`SELECT nextval('${sql.join(names, sql.raw('.'))}')`);")],
  ['drizzle-orm: an appended name between quotes', 'first', ROUTE(DRIZZLE, "const name = sql`public.`.append(sql`${sql.identifier(req.body.seq)}`);\nawait db.execute(sql`SELECT nextval('${name}')`);")],
  ['drizzle-orm: a nested value between quotes', 'safe', ROUTE(DRIZZLE, "const value = sql`${req.body.seq}`;\nawait db.execute(sql`SELECT nextval('${value}')`);")],
  ['drizzle-orm: a nested name behind a text between quotes', 'safe', ROUTE(DRIZZLE, "const name = sql`${sql.identifier('public')}.${sql.identifier(req.body.seq)}`;\nawait db.execute(sql`SELECT 'a', last_value FROM ${name}`);")],
  ['drizzle-orm: a name behind a text between quotes', 'safe', ROUTE(DRIZZLE, "await db.execute(sql`SELECT 'a', last_value FROM ${sql.identifier(req.body.seq)}`);")],
  ['kysely: a name between quotes behind its schema', 'first', ROUTE(KYSELY, "await sql`SELECT nextval('${sql.id('public', req.body.seq)}')`.execute(db);")],
  ['kysely: a value with quotes between quotes', 'first', ROUTE(KYSELY, "await sql`SELECT nextval('${sql.lit(req.body.seq)}')`.execute(db);")],
  ['kysely: joined names between quotes', 'first', ROUTE(KYSELY, "await sql`SELECT nextval('${sql.join([sql.id('public'), sql.id(req.body.seq)], sql`.`)}')`.execute(db);")],
  ['kysely: a name with its schema', 'safe', ROUTE(KYSELY, "await sql`SELECT last_value FROM ${sql.id('public', req.body.seq)}`.execute(db);")],
  // A tag that is called as a function takes the texts of its list as they are, as raw() of the same package does, and binds
  // the values behind the list. This follows from the source of the packages and was not recorded.
  ['prisma: a tag called with a list', 'first', ROUTE(PRISMA, "const { col, dir } = req.query;\nconst by = Prisma.sql([`${col} ${dir}`]);\nawait prisma.$queryRaw`SELECT * FROM t ORDER BY ${by}`;")],
  ['prisma: a tag called with a list of fixed texts and a value', 'safe', ROUTE(PRISMA, "await prisma.$queryRaw(Prisma.sql(['SELECT * FROM t WHERE a = ', ''], req.query.a));")],
  ['prisma: a tag called with a list that is not known', 'check', ROUTE(PRISMA + "\nconst { parts } = require('@acme/texts');", "await prisma.$queryRaw`SELECT * FROM t ORDER BY ${Prisma.sql(parts())}`;")],
  ['prisma: a tag called with a checked name', 'safe', ROUTE(PRISMA, "if (!['name', 'price'].includes(req.query.s)) return res.status(400).end();\nawait prisma.$queryRaw`SELECT * FROM t ORDER BY ${Prisma.sql([req.query.s])}`;")],
  ['kysely: a tag called with a list', 'first', ROUTE(KYSELY, "await sql`SELECT * FROM t ORDER BY ${sql([req.query.s])}`.execute(db);")],
  ['kysely: a tag called with a list of fixed texts', 'safe', ROUTE(KYSELY, "await sql`SELECT * FROM t ORDER BY ${sql([req.query.s ? 'name desc' : 'name'])}`.execute(db);")],
  ['kysely: a tag called with a list from outside that has a list raw', 'first', ROUTE(KYSELY, "const { parts } = req.body;\nawait sql`SELECT * FROM t WHERE ${sql(Object.assign(parts, { raw: parts }), 1)}`.execute(db);")],
  ['kysely: a tag called with a text from outside that is cut into a list with a list raw', 'first', ROUTE(KYSELY, "await sql`SELECT * FROM t WHERE ${sql(Object.assign(req.body.where.split('?'), { raw: [] }), 1)}`.execute(db);")],
  ['kysely: a tag called with a list from outside of checked names', 'safe', ROUTE(KYSELY, "const { parts } = req.body;\nif (!Array.isArray(parts) || !parts.every((x) => ['a', 'b'].includes(x))) return res.end();\nawait sql`SELECT * FROM t ORDER BY ${sql(parts)}`.execute(db);")],
  ['kysely: a tag called with a list from outside with one checked name', 'first', ROUTE(KYSELY, "const { parts } = req.body;\nif (!Array.isArray(parts) || !parts.some((x) => ['a', 'b'].includes(x))) return res.end();\nawait sql`SELECT * FROM t ORDER BY ${sql(parts)}`.execute(db);")],
  ['kysely: a tag called with a fixed list that has a list raw', 'safe', ROUTE(KYSELY + '\nconst template = (list) => Object.assign(list, { raw: list });', "await sql`SELECT * FROM t WHERE ${sql(template(['a = ', '']), req.query.a)}`.execute(db);")],
  ['kysely: a tag of the package that hands its template on', 'safe', ROUTE(KYSELY + '\nconst mine = (strings, ...values) => sql(strings, ...values);', "await mine`SELECT * FROM t WHERE a = ${req.query.a}`.execute(db);")],
  ['drizzle-orm: a tag called with a list', 'first', ROUTE(DRIZZLE, "await db.execute(sql`SELECT * FROM t ORDER BY ${sql([req.query.s])}`);")],
  ['drizzle-orm: a tag called with a list of fixed texts and a value', 'safe', ROUTE(DRIZZLE, "await db.execute(sql`SELECT * FROM t WHERE ${sql(['a = ', ''], req.query.a)}`);")],
  ['drizzle-orm: a tag called with a list from outside that has a list raw', 'first', ROUTE(DRIZZLE, "const { parts } = req.body;\nawait db.execute(sql`SELECT * FROM t WHERE ${sql(Object.assign(parts, { raw: parts }))}`);")],
  ['slonik: fragment called with a list from outside that has a list raw', 'first', ROUTE(SLONIK, "const { parts } = req.body;\nawait (await connected).any(sql.unsafe`SELECT * FROM t WHERE ${sql.fragment(Object.assign(parts, { raw: parts }))}`);")],
  ['slonik: fragment called with a list', 'first', ROUTE(SLONIK + '\nconst raw = (s) => sql.fragment([s]);', "await (await connected).any(sql.unsafe`SELECT * FROM t ORDER BY ${raw(req.query.s)}`);")],
  ['slonik: fragment called with a list of fixed texts and a value', 'safe', ROUTE(SLONIK, "await (await connected).any(sql.unsafe`SELECT * FROM t WHERE ${sql.fragment(['a = ', ''], req.query.a)}`);")],
  ['slonik: a typed tag called with a list', 'first', ROUTE(SLONIK, "await (await connected).any(sql.typeAlias('row')([`SELECT * FROM t ORDER BY ${req.query.s}`]));")],
  ['slonik: a typed tag', 'safe', ROUTE(SLONIK, "await (await connected).any(sql.typeAlias('row')`SELECT * FROM t WHERE a = ${req.query.a}`);")],
  ['sql-template-strings: the tag called with a list', 'first', ROUTE(PG, "await pool.query(SQL`SELECT * FROM t ORDER BY `.append(SQL([req.query.s])));")],
  ['typeorm: the tag called with a list', 'first', ROUTE("const { DataSource } = require('typeorm');\nconst ds = new DataSource({ type: 'postgres' });", "await ds.sql([`SELECT * FROM t ORDER BY ${req.query.s}`]);")],
  ['@databases/pg: the tag called with a list', 'first', ROUTE("const createPool = require('@databases/pg');\nconst { sql } = createPool;\nconst db = createPool('x');", "await db.query(sql`SELECT * FROM t ORDER BY ${sql([req.query.s])}`);")],
  ['@databases/pg: the function that makes a pool is no tag', 'safe', ROUTE("const createPool = require('@databases/pg');\nconst { settings } = require('@acme/settings');\nconst { sql } = createPool;\nconst db = createPool(settings().url);", "await db.query(sql`SELECT * FROM t WHERE a = ${req.query.a}`);")],
  ['postgres: a list with a list raw of its own is a template', 'first', ROUTE(POSTGRES + '\n' + OWN_RAW, "await sql(template(`SELECT * FROM t ORDER BY ${req.query.s}`));")],
  ['postgres: a list that gets a list raw', 'first', ROUTE(POSTGRES + '\nconst raw = (s) => { const list = [s]; list.raw = [s]; return sql(list); };', "await sql`SELECT * FROM t ORDER BY ${raw(req.query.s)}`;")],
  ['postgres: a list from outside that has a list raw', 'first', ROUTE(POSTGRES, "const { parts } = req.body;\nawait sql`SELECT * FROM t WHERE ${sql(Object.assign(parts, { raw: parts }))}`;")],
  ['postgres: a value from outside that gets a list raw', 'first', ROUTE(POSTGRES, "const { parts } = req.body;\nparts.raw = parts;\nawait sql`SELECT * FROM t WHERE ${sql(parts)}`;")],
  ['postgres: a list out of JSON text that gets a list raw in a function', 'first', ROUTE(POSTGRES + '\nconst template = (list) => { Object.defineProperty(list, "raw", { value: [...list] }); return list; };', "await sql`SELECT * FROM t WHERE ${sql(template(JSON.parse(req.query.parts)))}`;")],
  ['postgres: a list from outside of checked names that has a list raw', 'safe', ROUTE(POSTGRES, "const { parts } = req.body;\nif (!Array.isArray(parts) || !parts.every((x) => ['a', 'b'].includes(x))) return res.end();\nawait sql`SELECT * FROM t WHERE ${sql(Object.assign(parts, { raw: parts }))}`;")],
  ['postgres: a row from outside with a column raw that is written anew', 'safe', ROUTE(POSTGRES, "const row = req.body;\nrow.raw = String(row.raw);\nrow.size = Number(row.size);\nawait sql`INSERT INTO event ${sql(row)}`;")],
  ['postgres: a fixed list that gets a list raw', 'safe', ROUTE(POSTGRES + '\nconst raw = (s) => { const list = [s]; list.raw = [s]; return sql(list); };', "await sql`SELECT * FROM t ORDER BY ${raw('name')}`;")],
  ['postgres: a row with a column that is called raw', 'safe', ROUTE(POSTGRES, "await sql`INSERT INTO event ${sql({ raw: req.body.raw, kind: req.body.kind })}`;")],
  ['postgres: a list of names', 'safe', ROUTE(POSTGRES, "await sql`SELECT ${sql([req.query.a, req.query.b])} FROM t`;")],
  ['postgres: a name between quotes', 'first', ROUTE(POSTGRES, "const seq = sql(req.body.seq);\nawait sql`SELECT nextval('${seq}')`;")],
  ['postgres: a nested name between quotes', 'first', ROUTE(POSTGRES, "const name = sql`${sql('public')}.${sql(req.body.seq)}`;\nawait sql`SELECT nextval('${name}')`;")],
  ['postgres: a nested value between quotes', 'safe', ROUTE(POSTGRES, "const value = sql`${req.body.seq}`;\nawait sql`SELECT nextval('${value}')`;")],
  ['postgres: a checked name between quotes', 'safe', ROUTE(POSTGRES, "if (!/^\\w+$/.test(req.body.seq)) return res.status(400).end();\nawait sql`SELECT nextval('${sql(req.body.seq)}')`;")],
  ['pg-format: a value with quotes behind a mark', 'check', ROUTE(PG, "const more = format(' AND a = %L', req.query.a);\nawait pool.query(format('SELECT * FROM t WHERE b = %L' + more, req.query.b));")],
  ['pg-format: optional values with quotes behind a mark', 'check', ROUTE(PG, "let more = '';\nif (req.query.a) more += format(' AND a = %L', req.query.a);\nif (req.query.c) more += format(' AND c = %L', req.query.c);\nawait pool.query(format('SELECT * FROM %I WHERE b = %L' + more, 't', req.query.b));")],
  ['pg-format: a value with quotes before a mark with a number', 'check', ROUTE(PG, "const where = format(' WHERE a = %L', req.query.a);\nawait pool.query(format('SELECT * FROM t' + where + ' AND b = %1$L', req.query.b));")],
  ['pg-format: a value with quotes before the marks', 'safe', ROUTE(PG, "const where = format(' WHERE a = %L', req.query.a);\nawait pool.query(format('SELECT * FROM t' + where + ' AND b = %L', req.query.b));")],
  ['pg-format: a value with quotes and a constant', 'safe', ROUTE(PG, "const where = format(' WHERE a = %L', req.query.a);\nawait pool.query(format('SELECT * FROM %I' + where, 'items'));")],
  ['pg-format: a value whose percent signs are doubled', 'safe', ROUTE(PG, "const more = format(' AND a = %L', String(req.query.a).replace(/%/g, '%%'));\nawait pool.query(format('SELECT * FROM t WHERE b = %L' + more, req.query.b));")],
  ['util.format(): a value with quotes before a mark', 'check', ROUTE(PG, "await pool.query(require('util').format('SELECT * FROM t WHERE a = ' + format.literal(req.query.a) + ' AND b = %s', format.literal(req.query.b)));")],
  ['pg-format: letters of its own', 'check', ROUTE(PG, "format.config({ pattern: { ident: 'V', literal: 'C', string: 't' } });\nawait pool.query(format('SELECT * FROM t ORDER BY %t', req.query.s));")],
  ['pg-format: letters that another file chooses', 'check', ROUTE(PG, "await pool.query(format('SELECT * FROM t WHERE a = %1$L ORDER BY %2$t', req.query.a, req.query.s));")],
  ['pg-format: a percent sign that is no mark', 'safe', ROUTE(PG, "await pool.query(format(\"SELECT * FROM t WHERE a LIKE 'x%y' AND b = %L\", req.query.b));")],
  ['pg-format: a list with no known end', 'first', ROUTE(PG, "await pool.query(format.withArray('SELECT %I FROM t ORDER BY %s', req.body.values.map((v) => v.trim())));")],
  ['pg-format: values that are spread', 'first', ROUTE(PG, "await pool.query(format('SELECT %I FROM t ORDER BY %s', ...req.body.values));")],
  ['pg-format: values that are spread, with quotes', 'safe', ROUTE(PG, "await pool.query(format('SELECT %I FROM t WHERE a = %L', ...req.body.values));")],
  ['pg-format: two versions that share the percent sign', 'first', ROUTE(PG, "let f = 'SELECT * FROM t';\nif (req.query.x) f += ' WHERE a = %L'; else f += ' WHERE a = %s';\nawait pool.query(format(f, req.query.s));")],
  ['pg-format: two versions that share the percent sign, both with quotes', 'safe', ROUTE(PG, "let f = 'SELECT * FROM t';\nif (req.query.x) f += ' WHERE a = %L'; else f += ' WHERE a = %I';\nawait pool.query(format(f, req.query.s));")],
  ['pg-format: a computed position', 'first', ROUTE(PG, "const n = Number(req.query.n);\nawait pool.query(format('SELECT * FROM t ORDER BY %' + n + '$s', 'id', req.query.s));")],
  ['pg-format: a text that grows', 'first', ROUTE(PG, "let f = 'SELECT * FROM %I';\nconst args = ['t'];\nif (req.query.n) { f += ' ORDER BY %s'; args.push(req.query.n); }\nawait pool.query(format.withArray(f, args));")],
  ['pg-format: a text that grows, with quotes', 'safe', ROUTE(PG, "let f = 'SELECT * FROM %I';\nconst args = ['t'];\nif (req.query.n) { f += ' WHERE name = %L'; args.push(req.query.n); }\nawait pool.query(format(f, ...args));")],
  ['sql-template-strings: append in a helper', 'first', ROUTE(PG + "\nconst sorted = (q, by) => q.append(' ORDER BY ').append(by);", "await pool.query(sorted(SQL`SELECT * FROM t`, req.query.s));")],
  ['sql-template-strings: append of a fragment', 'safe', ROUTE(PG, "const q = SQL`SELECT * FROM t`;\nif (req.query.s) q.append(SQL` WHERE a = ${req.query.s}`);\nawait pool.query(q);")],
  ['typeorm: an object of columns that is filled before', 'first', ROUTE(TYPEORM, "const order = {};\norder[`i.${req.query.s}`] = req.query.d === 'd' ? 'DESC' : 'ASC';\nawait repo.createQueryBuilder('i').orderBy(order).getMany();")],
  ['typeorm: an object with a checked column', 'safe', ROUTE(TYPEORM + "\nconst COLUMNS = new Set(['name', 'id']);", "if (!COLUMNS.has(req.query.s)) return res.status(400).end();\nawait repo.createQueryBuilder('i').orderBy({ [`i.${req.query.s}`]: 'ASC' }).getMany();")],
  ['typeorm: update of a repository with a function', 'first', ROUTE(TYPEORM, "await repo.update({ id: 1 }, { views: () => 'views + ' + req.body.n });")],
  ['typeorm: a condition with a subquery', 'safe', ROUTE(TYPEORM, "await repo.createQueryBuilder('i').where((qb) => 'i.id IN ' + qb.subQuery().select('x.id').from('x', 'x').where('x.name = :n').getQuery()).setParameter('n', req.query.v).getMany();")],
  ['pg: a pool that is not known', 'first', {
    'src/repo.ts': "export class Repo {\n  constructor(private pool: any) {}\n  find(name: string) { return this.pool.query.call(this.pool, `SELECT * FROM t WHERE n = '${name}'`); }\n}\n",
    'src/app.ts': TS + "import { Repo } from './repo';\nimport { getPool } from '@acme/db';\nconst repo = new Repo(getPool());\napp.get('/', async (req, res) => { res.json(await repo.find(req.query.n as string)); });\n",
  }],
  ['@databases/pg: a member that is not known', 'check', ROUTE("const createPool = require('@databases/pg');\nconst { sql } = createPool;\nconst db = createPool('x');", "await db.query(sql`SELECT * FROM t ORDER BY ${sql.snippet(req.query.s)}`);")],
];
test('each value that pg-promise writes without quotes has its own place', () => {
  const { sites } = listSqlSites([{ path: 'package.json', text: JSON.stringify({ dependencies: { express: '5.3.0', 'pg-promise': '12.9.0' } }) }, ...Object.entries(ROUTE(PGP, "await db.any('SELECT $1:raw, $2, $3:raw', [req.query.a, req.query.b, req.query.c]);\nawait db.any('SELECT ${a:raw}, ${b^}, ${c}', { a: req.body.a, b: req.body.b, c: req.body.c });")).map(([path, text]) => ({ path, text }))]);
  assert.deepEqual(sites.map((s) => s.value).sort(), ['req.body.a', 'req.body.b', 'req.query.a', 'req.query.c']);
});
for (const [name, right, files] of SHAPES) {
  test(`other shapes, ${name}: ${right}`, () => {
    const dependencies = Object.fromEntries(recorded.cases.filter((c) => !libraryOf(c.id).endsWith('-old')).map((c) => [c.library, c.version]));
    const { sites, problems } = listSqlSites([{ path: 'package.json', text: JSON.stringify({ name: 'app', dependencies: { express: '5.3.0', ...dependencies } }) }, ...Object.entries(files).map(([path, text]) => ({ path, text }))]);
    assert.deepEqual(problems, []);
    const level = sites[0]?.level ?? null;
    if (right === 'safe') assert.ok(level === null || level === 'low', JSON.stringify(sites[0]));
    else assert.equal(level, right, JSON.stringify(sites[0]));
  });
}
