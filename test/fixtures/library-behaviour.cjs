'use strict';

// What the released database libraries do with a value from a request.
//
//   node test/fixtures/library-behaviour.cjs --packages <node_modules> [--packages <node_modules> ...]
//
// Every case is a small request handler. This script runs it with the installed package against a PostgreSQL
// server that exists only in this process, and records the SQL text and the bound values that arrive there.
// The behaviour is decided from that text alone. The result is library-behaviour.json, which
// test/sql-sites-libraries.test.cjs compares with the list of SQL places. No database is needed.
//
// `expected` is what is believed about the library. When a package does something else, this script says so and
// writes nothing, so that a new version of a package cannot change a belief unnoticed. For slonik, sql-template-*,
// @databases/pg, pg-copy-streams, @neondatabase/serverless and drizzle-orm-old (npm:drizzle-orm@0.45.1) a second
// folder can be named.

const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { createRequire } = require('node:module');

const BOUND = 'bound';
const NAME = 'quoted name';
const VALUE = 'quoted value';
const RAW = 'raw text';
// The library throws, or replaces the value by a fixed word, whenever the value is not a plain one.
const REFUSED = 'refused';

// Each value starts with zq and ends with 1=1 and a comment, which is how it is found again in the SQL text.
const PROBES = ['zq"a\'b OR 1=1 --', 'zq(1) OR 1=1 --', 'zq\\\'a"b OR 1=1 --', 'zq OR 1=1 --', 'zq"a\'b/**/OR/**/1=1--'];

const POOL = `const { Pool, Client, Query, escapeIdentifier, escapeLiteral } = require('pg');
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
`;

// library -> the packages it needs, the code in front of the handler, and the cases:
// [id, expected, body of the handler, options]
//   rare: true   the function is not one that the tool has to know; 'check' is enough for raw text
//   sql: text    a file find.sql next to the module
//   bodyOf       makes the body of the request from the value; without it the value is the name of a key
const LIBRARIES = {
  pg: {
    head: POOL,
    cases: [
      ['concat', RAW, `await pool.query('SELECT * FROM items WHERE name = ' + v);`],
      ['template', RAW, 'await pool.query(`SELECT * FROM items ORDER BY ${v}`);'],
      ['in-quotes', RAW, `await pool.query("SELECT * FROM items WHERE name = '" + v + "'");`],
      ['whole-text', RAW, 'await pool.query(v);'],
      ['values', BOUND, `await pool.query('SELECT * FROM items WHERE name = $1', [v]);`],
      ['values-list', BOUND, `await pool.query('SELECT * FROM items WHERE name = ANY($1)', [[v]]);`],
      ['config-text', RAW, `await pool.query({ text: 'SELECT * FROM items WHERE name = ' + v });`],
      ['config-values', BOUND, `await pool.query({ text: 'SELECT * FROM items WHERE name = $1', values: [v] });`],
      ['config-prepared', BOUND, `await pool.query({ name: 'find', text: 'SELECT * FROM items WHERE name = $1', values: [v] });`],
      ['config-text-later', RAW, `const query = { text: 'SELECT * FROM items', values: [] };\n  query.text += ' ORDER BY ' + v;\n  await pool.query(query);`],
      ['row-mode', RAW, `await pool.query({ text: 'SELECT ' + v + ' FROM items', rowMode: 'array' });`],
      ['pool-client', RAW, `const client = await pool.connect();\n  await client.query('SELECT * FROM items WHERE name = ' + v);\n  client.release();`],
      ['pool-client-values', BOUND, `const client = await pool.connect();\n  await client.query('SELECT * FROM items WHERE name = $1', [v]);\n  client.release();`],
      ['client', RAW, `const client = new Client(process.env.DATABASE_URL);\n  await client.connect();\n  await client.query('SELECT * FROM items WHERE name = ' + v);`],
      ['query-object', RAW, `const client = new Client(process.env.DATABASE_URL);\n  await client.connect();\n  client.query(new Query('SELECT * FROM items WHERE name = ' + v));`],
      ['query-object-values', BOUND, `const client = new Client(process.env.DATABASE_URL);\n  await client.connect();\n  client.query(new Query('SELECT * FROM items WHERE name = $1', [v]));`],
      ['escape-identifier', NAME, 'await pool.query(`SELECT ${escapeIdentifier(v)} FROM items`);'],
      ['escape-literal', VALUE, 'await pool.query(`SELECT * FROM items WHERE name = ${escapeLiteral(v)}`);'],
      ['client-escape-identifier', NAME, 'const client = await pool.connect();\n  await client.query(`SELECT * FROM ${client.escapeIdentifier(v)}`);\n  client.release();'],
      ['client-escape-literal', VALUE, 'const client = await pool.connect();\n  await client.query(`SET ROLE ${client.escapeLiteral(v)}`);\n  client.release();'],
      ['escape-literal-in-quotes', RAW, "await pool.query(`SELECT * FROM items WHERE name = '${escapeLiteral(v)}'`);"],
      ['escape-identifier-in-quotes', RAW, 'await pool.query(`SELECT "${escapeIdentifier(v)}" FROM items`);'],
    ],
  },
  'pg-cursor': {
    head: POOL + `const Cursor = require('pg-cursor');\n`,
    cases: [
      ['text', RAW, `const client = await pool.connect();\n  await client.query(new Cursor('SELECT * FROM items WHERE name = ' + v)).read(1);`],
      ['values', BOUND, `const client = await pool.connect();\n  await client.query(new Cursor('SELECT * FROM items WHERE name = $1', [v])).read(1);`],
    ],
  },
  'pg-query-stream': {
    head: POOL + `const QueryStream = require('pg-query-stream');\n`,
    cases: [
      ['text', RAW, `const client = await pool.connect();\n  client.query(new QueryStream('SELECT * FROM items WHERE name = ' + v)).resume();`],
      ['values', BOUND, `const client = await pool.connect();\n  client.query(new QueryStream('SELECT * FROM items WHERE name = $1', [v])).resume();`],
    ],
  },
  'pg-format': {
    head: POOL + `const format = require('pg-format');\n`,
    cases: [
      ['I', NAME, `await pool.query(format('SELECT %I FROM items', v));`],
      ['L', VALUE, `await pool.query(format('SELECT * FROM items WHERE name = %L', v));`],
      ['s', RAW, `await pool.query(format('SELECT * FROM items ORDER BY %s', v));`],
      ['I-position', NAME, `await pool.query(format('SELECT %1$I FROM items', v));`],
      ['L-position', VALUE, `await pool.query(format('SELECT * FROM items WHERE name = %2$L OR id = %1$L', 1, v));`],
      ['s-position', RAW, `await pool.query(format('SELECT * FROM items ORDER BY %2$s, %1$I', 'id', v));`],
      ['s-after-position', RAW, `await pool.query(format('SELECT %1$I FROM items ORDER BY %s', 'id', v));`],
      ['percent', RAW, `await pool.query(format('SELECT 5 %% 2 FROM items ORDER BY %s', v));`],
      ['I-list', NAME, `await pool.query(format('SELECT %I FROM items', ['id', v]));`],
      ['L-list', VALUE, `await pool.query(format('SELECT * FROM items WHERE name IN (%L)', ['a', v]));`],
      ['L-rows', VALUE, `await pool.query(format('INSERT INTO items (name, note) VALUES %L', [['a', v], ['b', v]]));`],
      ['L-object', VALUE, `await pool.query(format('INSERT INTO items (data) VALUES (%L)', { name: v }));`],
      ['s-list', RAW, `await pool.query(format('SELECT %s FROM items', ['id', v]));`],
      ['s-object', VALUE, `await pool.query(format("SELECT * FROM items WHERE data @> '%s'", { name: 1 }) + format(' AND name = %L', v));`],
      ['L-in-quotes', RAW, `await pool.query(format("SELECT * FROM items WHERE name = '%L'", v));`],
      ['L-like-in-quotes', RAW, `await pool.query(format("SELECT * FROM items WHERE name LIKE '%%%L%%'", v));`],
      ['I-in-quotes', RAW, `await pool.query(format('SELECT "%I" FROM items', v));`],
      ['format-text', RAW, `await pool.query(format('SELECT * FROM items WHERE id = %L ORDER BY ' + v, 1));`],
      ['s-in-built-text', RAW, 'await pool.query(format(`SELECT * FROM items WHERE id = ${Number(req.query.id)} ORDER BY %s`, v));'],
      ['I-in-built-text', NAME, 'await pool.query(format(`SELECT * FROM items WHERE id = ${Number(req.query.id)} ORDER BY %I`, v));'],
      ['s-in-chosen-text', RAW, `const text = req.query.id ? 'SELECT id FROM items ORDER BY %s' : 'SELECT * FROM items ORDER BY %s';\n  await pool.query(format(text, v));`],
      ['ident', NAME, 'await pool.query(`SELECT * FROM ${format.ident(v)}`);'],
      ['literal', VALUE, 'await pool.query(`SELECT * FROM items WHERE name = ${format.literal(v)}`);'],
      ['string', RAW, 'await pool.query(`SELECT * FROM items ORDER BY ${format.string(v)}`);'],
      ['with-array-I', NAME, `await pool.query(format.withArray('SELECT * FROM %I', [v]));`],
      ['with-array-s', RAW, `await pool.query(format.withArray('SELECT * FROM %I ORDER BY %s', ['items', v]));`],
    ],
  },
  'pg-promise': {
    head: `const pgp = require('pg-promise')({ noWarnings: true });\nconst db = pgp(process.env.DATABASE_URL);\n`,
    cases: [
      ['number', VALUE, `await db.any('SELECT * FROM items WHERE name = $1', [v]);`],
      ['number-single', VALUE, `await db.any('SELECT * FROM items WHERE name = $1', v);`],
      ['name-braces', VALUE, "await db.any('SELECT * FROM items WHERE name = ${v}', { v });"],
      ['name-parentheses', VALUE, "await db.any('SELECT * FROM items WHERE name = $(v)', { v });"],
      ['number-in-quotes', RAW, `await db.any("SELECT * FROM items WHERE name LIKE '%$1%'", [v]);`],
      ['name-in-quotes', RAW, `await db.any("SELECT * FROM items WHERE name = '$(v)'", { v });`],
      ['number-name-filter', NAME, `await db.any('SELECT $1:name FROM items', [v]);`],
      ['number-tilde', NAME, `await db.any('SELECT * FROM $1~', [v]);`],
      ['name-name-filter', NAME, "await db.any('SELECT * FROM ${v:name}', { v });"],
      ['alias-filter', NAME, `await db.any('SELECT * FROM $1:alias', [v]);`],
      ['name-in-quotes-filter', RAW, `await db.any('SELECT "$1:name" FROM items', [v]);`],
      ['keys-name-filter', NAME, `await db.any('SELECT $1:name FROM items', [req.body]);`],
      ['this-name-filter', NAME, "await db.none('INSERT INTO items (${this:name}) VALUES (${this:csv})', req.body);"],
      ['raw-filter', RAW, `await db.any('SELECT * FROM items ORDER BY $1:raw', [v]);`],
      ['raw-caret', RAW, `await db.any('SELECT * FROM items ORDER BY $1^', [v]);`],
      ['raw-name', RAW, "await db.any('SELECT * FROM items ORDER BY ${v:raw}', { v });"],
      ['raw-name-caret', RAW, "await db.any('SELECT * FROM items ORDER BY $<v^>', { v });"],
      ['raw-single', RAW, `await db.any('SELECT * FROM items ORDER BY $1:raw', v);`],
      ['raw-of-request', RAW, "await db.any('SELECT * FROM items ORDER BY ${v:raw}', req.query);"],
      ['raw-property', RAW, "await db.any('SELECT * FROM items ORDER BY ${page.sort:raw}', { page: { sort: v } });"],
      ['value-filter', RAW, `await db.any('SELECT * FROM items WHERE id = $1:value', [v]);`],
      ['value-hash', RAW, `await db.any('SELECT * FROM items WHERE id = $1#', [v]);`],
      ['value-filter-in-quotes', VALUE, `await db.any("SELECT * FROM items WHERE name LIKE '%$1:value%'", [v]);`],
      ['value-filter-in-name-quotes', RAW, `await db.any('SELECT "$1:value" FROM items', [v]);`],
      ['csv-filter', VALUE, `await db.any('SELECT * FROM items WHERE name IN ($1:csv)', [['a', v]]);`],
      ['list-filter', VALUE, `await db.any('SELECT * FROM items WHERE name IN ($1:list)', [['a', v]]);`],
      ['json-filter', VALUE, `await db.none('INSERT INTO items (data) VALUES ($1:json)', [{ name: v }]);`],
      ['list-value', VALUE, `await db.any('SELECT * FROM items WHERE name = ANY($1)', [['a', v]]);`],
      ['concat', RAW, `await db.any('SELECT * FROM items WHERE id = $1 ORDER BY ' + v, [1]);`],
      ['task', RAW, `await db.task((t) => t.any('SELECT * FROM items ORDER BY $1:raw', [v]));`],
      ['tx', RAW, `await db.tx(async (t) => {\n    await t.none('DELETE FROM items WHERE name = ' + v);\n  });`],
      ['multi', RAW, `await db.multi('SELECT 1 FROM items; SELECT * FROM items ORDER BY $1:raw', [v]);`],
      ['map', VALUE, `await db.map('SELECT * FROM items WHERE name = $1', [v], (row) => row.id);`],
      ['func-name', NAME, `await db.func(v, [1]);`],
      ['func-value', VALUE, `await db.func('find_items', [v]);`],
      ['proc-value', VALUE, `await db.proc('add_item', [v]);`],
      ['as-format', VALUE, `await db.any(pgp.as.format('SELECT * FROM items WHERE name = $1', [v]));`],
      ['as-format-raw', RAW, `await db.any(pgp.as.format('SELECT * FROM items ORDER BY $1:raw', [v]));`],
      ['as-format-part', VALUE, "const where = pgp.as.format('WHERE name = $1', [v]);\n  await db.any(`SELECT * FROM items ${where}`);"],
      ['as-name', NAME, 'await db.any(`SELECT ${pgp.as.name(v)} FROM items`);'],
      ['as-alias', NAME, 'await db.any(`SELECT * FROM ${pgp.as.alias(v)}`);'],
      ['as-value', RAW, 'await db.any(`SELECT * FROM items WHERE id = ${pgp.as.value(v)}`);'],
      ['as-value-in-quotes', VALUE, "await db.any(`SELECT * FROM items WHERE name LIKE '%${pgp.as.value(v)}%'`);"],
      ['as-text', VALUE, 'await db.any(`SELECT * FROM items WHERE name = ${pgp.as.text(v)}`);'],
      ['as-text-raw', RAW, 'await db.any(`SELECT * FROM items WHERE id = ${pgp.as.text(v, true)}`);'],
      ['as-csv', VALUE, 'await db.any(`SELECT * FROM items WHERE name IN (${pgp.as.csv([v])})`);'],
      ['as-json', VALUE, 'await db.none(`INSERT INTO items (data) VALUES (${pgp.as.json({ name: v })})`);'],
      ['as-json-raw', RAW, 'await db.none(`INSERT INTO items (data) VALUES (${pgp.as.json({ name: v }, true)})`);'],
      ['as-array', VALUE, 'await db.any(`SELECT * FROM items WHERE name = ANY(${pgp.as.array([v])})`);'],
      ['raw-type', RAW, `await db.any('SELECT * FROM items ORDER BY $1', [{ rawType: true, toPostgres: () => v }]);`, { rare: true }],
      ['as-func-raw', RAW, 'await db.any(`SELECT * FROM items ORDER BY ${pgp.as.func(() => v, true)}`);', { rare: true }],
      ['as-format-text', RAW, `await db.any(pgp.as.format('SELECT * FROM items WHERE id = $1 ORDER BY ' + v, [1]));`],
      ['insert-value', VALUE, `await db.none(pgp.helpers.insert({ name: v }, ['name'], 'items'));`],
      ['insert-keys', REFUSED, `await db.none(pgp.helpers.insert(req.body, null, 'items'));`],
      ['insert-table', NAME, `await db.none(pgp.helpers.insert({ name: 'a' }, null, v));`],
      ['table-name', NAME, `await db.none(pgp.helpers.insert({ name: 'a' }, null, new pgp.helpers.TableName({ table: v, schema: 'public' })));`],
      ['insert-returning', RAW, `await db.any(pgp.helpers.insert({ name: 'a' }, null, 'items') + ' RETURNING ' + v);`],
      ['insert-column-raw', RAW, `await db.none(pgp.helpers.insert({ name: v }, ['name^'], 'items'));`, { rare: true }],
      ['update-value', VALUE, `await db.none(pgp.helpers.update({ name: v }, ['name'], 'items') + ' WHERE id = 1');`],
      ['update-where', RAW, `await db.none(pgp.helpers.update({ name: 'a' }, ['name'], 'items') + ' WHERE id = ' + v);`],
      ['update-where-raw', RAW, `await db.none(pgp.helpers.update({ name: 'a' }, ['name'], 'items') + ' WHERE id = $1:raw', [v]);`],
      ['helpers-values', VALUE, 'await db.none(`INSERT INTO items (name) VALUES ${pgp.helpers.values([{ name: v }], [\'name\'])}`);'],
      ['helpers-sets', VALUE, 'await db.none(`UPDATE items SET ${pgp.helpers.sets({ name: v })} WHERE id = 1`);'],
      // A key is read as a column definition. Most other characters are refused, but { "name^": 1, "name": text }
      // writes the text without quotes.
      ['update-keys-mark', RAW, `await db.none(pgp.helpers.update(req.body, null, 'items') + ' WHERE id = 1');`, { bodyOf: (v) => ({ 'name^': 1, name: v }) }],
      ['helpers-sets-keys', REFUSED, 'await db.none(`UPDATE items SET ${pgp.helpers.sets(req.body)} WHERE id = 1`);'],
      ['helpers-concat', VALUE, `await db.any(pgp.helpers.concat([{ query: 'SELECT * FROM items WHERE name = $1', values: [v] }]));`],
      ['helpers-concat-text', RAW, `await db.any(pgp.helpers.concat(['SELECT * FROM items WHERE name = ' + v]));`],
      ['helpers-concat-raw', RAW, `await db.any(pgp.helpers.concat([{ query: 'SELECT * FROM items ORDER BY $1:raw', values: [v] }]));`],
      ['column-set', VALUE, `const cs = new pgp.helpers.ColumnSet(['name'], { table: 'items' });\n  await db.none(pgp.helpers.insert([{ name: v }], cs));`],
      ['parameterized-values', BOUND, `await db.any(new pgp.ParameterizedQuery({ text: 'SELECT * FROM items WHERE name = $1', values: [v] }));`],
      ['parameterized-text', RAW, `await db.any(new pgp.ParameterizedQuery({ text: 'SELECT * FROM items ORDER BY ' + v }));`],
      ['prepared-values', BOUND, `await db.any(new pgp.PreparedStatement({ name: 'find', text: 'SELECT * FROM items WHERE name = $1', values: [v] }));`],
      ['prepared-text', RAW, `await db.any(new pgp.PreparedStatement({ name: 'sorted' + v.length + v[2], text: 'SELECT * FROM items ORDER BY ' + v }));`],
      ['prepared-later-values', BOUND, `await db.any({ name: 'later', text: 'SELECT * FROM items WHERE name = $1', values: [v] });`],
      ['query-file', VALUE, `const file = new pgp.QueryFile(require('path').join(__dirname, 'find.sql'));\n  await db.any(file, { v });`, { sql: 'SELECT * FROM items WHERE name = ${v}\n' }],
      ['query-file-raw', RAW, `const file = new pgp.QueryFile(require('path').join(__dirname, 'find.sql'));\n  await db.any(file, { v });`, { sql: 'SELECT * FROM items ORDER BY ${v:raw}\n', rare: true }],
    ],
  },
  postgres: {
    head: `const { default: postgres } = require('postgres');\nconst sql = postgres(process.env.DATABASE_URL, { fetch_types: false });\n`,
    cases: [
      ['tag', BOUND, 'await sql`SELECT * FROM items WHERE name = ${v}`;'],
      ['fragment', BOUND, 'const where = sql`WHERE name = ${v}`;\n  await sql`SELECT * FROM items ${where}`;'],
      ['name', NAME, 'await sql`SELECT ${sql(v)} FROM items`;'],
      ['name-list', NAME, "await sql`SELECT ${sql(['id', v])} FROM items`;"],
      ['name-order', NAME, 'await sql`SELECT * FROM items ORDER BY ${sql(v)}`;'],
      ['insert-object', BOUND, 'await sql`INSERT INTO items ${sql({ name: v })}`;'],
      ['insert-object-columns', BOUND, "await sql`INSERT INTO items ${sql({ name: v }, 'name')}`;"],
      ['insert-keys', NAME, 'await sql`INSERT INTO items ${sql(req.body)}`;'],
      ['insert-rows', BOUND, "await sql`INSERT INTO items ${sql([{ name: v }, { name: 'b' }], 'name')}`;"],
      ['update-object', BOUND, "await sql`UPDATE items SET ${sql({ name: v }, 'name')} WHERE id = 1`;"],
      ['in-list', BOUND, "await sql`SELECT * FROM items WHERE name IN ${sql(['a', v])}`;"],
      ['array', BOUND, 'await sql`SELECT * FROM items WHERE name = ANY(${[v]})`;'],
      ['json', BOUND, 'await sql`INSERT INTO items (data) VALUES (${sql.json({ name: v })})`;'],
      ['unsafe', RAW, `await sql.unsafe('SELECT * FROM items WHERE name = ' + v);`],
      ['unsafe-whole', RAW, 'await sql.unsafe(v);'],
      ['unsafe-values', BOUND, `await sql.unsafe('SELECT * FROM items WHERE name = $1', [v]);`],
      ['unsafe-fragment', RAW, 'await sql`SELECT * FROM items ORDER BY ${sql.unsafe(v)}`;'],
      ['begin', RAW, `await sql.begin(async (tx) => {\n    await tx.unsafe('DELETE FROM items WHERE name = ' + v);\n  });`],
      ['begin-tag', BOUND, 'await sql.begin(async (tx) => {\n    await tx`DELETE FROM items WHERE name = ${v}`;\n  });'],
      ['notify', BOUND, `await sql.notify('items', v);`],
      ['fake-tag', RAW, `const text = 'SELECT * FROM items ORDER BY ' + v;\n  await sql(Object.assign([text], { raw: [text] }));`, { rare: true }],
      ['file', BOUND, `await sql.file(require('path').join(__dirname, 'find.sql'), [v]);`, { sql: 'SELECT * FROM items WHERE name = $1\n' }],
    ],
  },
  knex: {
    head: `const knex = require('knex')({ client: 'pg', connection: process.env.DATABASE_URL });\n`,
    cases: [
      ['raw-concat', RAW, `await knex.raw('SELECT * FROM items WHERE name = ' + v);`],
      ['raw-whole', RAW, 'await knex.raw(v);'],
      ['raw-value', BOUND, `await knex.raw('SELECT * FROM items WHERE name = ?', [v]);`],
      ['raw-value-single', BOUND, `await knex.raw('SELECT * FROM items WHERE name = ?', v);`],
      ['raw-name', NAME, `await knex.raw('SELECT ?? FROM items', [v]);`],
      ['raw-object-value', BOUND, `await knex.raw('SELECT * FROM items WHERE name = :v', { v });`],
      ['raw-object-name', NAME, `await knex.raw('SELECT :v: FROM items', { v });`],
      ['raw-value-in-quotes', BOUND, `await knex.raw("SELECT * FROM items WHERE name LIKE '%' || ? || '%'", [v]);`],
      ['raw-binding-raw', RAW, `await knex.raw('SELECT * FROM items ORDER BY ?', [knex.raw(v)]);`],
      ['select-raw', RAW, `await knex('items').select(knex.raw(v));`],
      ['select-raw-value', BOUND, `await knex('items').select(knex.raw('? AS given', [v]));`],
      ['where-raw', RAW, `await knex('items').whereRaw('name = ' + v);`],
      ['where-raw-in-quotes', RAW, "await knex('items').whereRaw(`name ILIKE '%${v}%'`);"],
      ['where-raw-value', BOUND, `await knex('items').whereRaw('name = ?', [v]);`],
      ['where-raw-name', NAME, `await knex('items').whereRaw('?? = 1', [v]);`],
      ['having-raw', RAW, `await knex('items').select('name').groupBy('name').havingRaw('count(*) > ' + v);`],
      ['group-by-raw', RAW, `await knex('items').select('name').groupByRaw(v);`],
      ['join-raw', RAW, `await knex('items').joinRaw('JOIN ' + v + ' ON true');`],
      ['from-raw', RAW, `await knex.select('*').fromRaw(v);`],
      ['order-by-raw', RAW, `await knex('items').orderByRaw(v);`],
      ['order-by-raw-template', RAW, "await knex('items').orderByRaw(`name ${v}`);"],
      ['order-by-raw-name', NAME, `await knex('items').orderByRaw('?? DESC', [v]);`],
      ['order-by-raw-object', RAW, `await knex('items').orderBy(knex.raw(v));`],
      ['where-raw-object', RAW, `await knex('items').where(knex.raw('name = ' + v));`],
      ['raw-mark-in-quotes', BOUND, `await knex('items').whereRaw("name LIKE '%?%'", [v]);`],
      ['limit', REFUSED, `await knex('items').limit(v);`],
      ['offset', REFUSED, `await knex('items').offset(v);`],
      ['where-json-path', BOUND, `await knex('items').whereJsonPath('data', v, '=', 1);`],
      ['where-json-path-operator', REFUSED, `await knex('items').whereJsonPath('data', '$.a', v, 1);`],
      ['json-extract', BOUND, `await knex('items').jsonExtract('data', v, 'a');`],
      ['where-value', BOUND, `await knex('items').where('name', v);`],
      ['where-operator-value', BOUND, "await knex('items').where('name', 'like', `%${v}%`);"],
      ['where-object', BOUND, `await knex('items').where({ name: v });`],
      ['where-column', NAME, `await knex('items').where(v, 1);`],
      ['where-keys', NAME, `await knex('items').where(req.body);`],
      ['where-operator', REFUSED, `await knex('items').where('name', v, 1);`],
      ['where-in', BOUND, `await knex('items').whereIn('name', ['a', v]);`],
      ['where-in-column', NAME, `await knex('items').whereIn(v, [1]);`],
      ['where-ilike', BOUND, `await knex('items').whereILike('name', v);`],
      ['where-between', BOUND, `await knex('items').whereBetween('name', [v, 'z']);`],
      ['where-callback-raw', RAW, `await knex('items').where((q) => {\n    q.whereRaw('name = ' + v);\n  });`],
      ['where-callback-this', RAW, `await knex('items').where(function () {\n    this.whereRaw('name = ' + v);\n  });`],
      ['where-callback-this-value', BOUND, `await knex('items').where(function () {\n    this.where('name', v).orWhereNull('name');\n  });`],
      ['order-by', NAME, `await knex('items').orderBy(v);`],
      ['order-by-direction', REFUSED, `await knex('items').orderBy('name', v);`],
      ['order-by-list', NAME, `await knex('items').orderBy([{ column: v, order: 'desc' }]);`],
      ['order-by-list-direction', REFUSED, `await knex('items').orderBy([{ column: 'name', order: v }]);`],
      ['select', NAME, `await knex('items').select(v);`],
      ['select-list', NAME, `await knex('items').select(['id', v]);`],
      ['select-alias', NAME, `await knex('items').select({ [v]: 'name' });`],
      ['columns', NAME, `await knex('items').columns(v);`],
      ['group-by', NAME, `await knex('items').select('id').groupBy(v);`],
      ['table', NAME, `await knex(v).select('id');`],
      ['from', NAME, `await knex.select('id').from(v);`],
      ['with-schema', NAME, `await knex.withSchema(v).select('id').from('items');`],
      ['join', NAME, `await knex('items').join(v, 'a.id', 'items.id');`],
      ['join-operator', REFUSED, `await knex('items').join('a', 'a.id', v, 'items.id');`],
      ['ref', NAME, `await knex('items').where('id', knex.ref(v));`],
      ['ref-alias', NAME, `await knex('items').select(knex.ref('name').as(v));`],
      ['count', NAME, `await knex('items').count(v);`],
      ['insert', BOUND, `await knex('items').insert({ name: v });`],
      ['insert-keys', NAME, `await knex('items').insert(req.body);`],
      ['insert-returning', NAME, `await knex('items').insert({ name: 'a' }).returning(v);`],
      ['on-conflict', NAME, `await knex('items').insert({ name: 'a' }).onConflict(v).ignore();`],
      ['update', BOUND, `await knex('items').where('id', 1).update({ name: v });`],
      ['update-column', NAME, `await knex('items').where('id', 1).update(v, 1);`],
      ['increment-column', NAME, `await knex('items').where('id', 1).increment(v, 1);`],
      ['with', NAME, `await knex.with(v, knex('items').select('id')).select('id').from('items');`],
      ['with-raw', RAW, `await knex.with('a', knex.raw('SELECT * FROM items WHERE name = ' + v)).select('*').from('a');`],
      ['transaction', RAW, `await knex.transaction(async (trx) => {\n    await trx.raw('DELETE FROM items WHERE name = ' + v);\n  });`],
      ['to-query', VALUE, "const part = knex('items').where('name', v).toQuery();\n  await knex.raw(`SELECT count(*) FROM (${part}) AS a`);"],
      ['schema-raw', RAW, `await knex.schema.raw('CREATE SCHEMA ' + v);`],
      ['schema-table', NAME, `await knex.schema.createTable(v, (t) => {\n    t.increments('id');\n  });`],
      ['schema-default', VALUE, `await knex.schema.createTable('items', (t) => {\n    t.text('name').defaultTo(v);\n  });`],
      ['schema-type', RAW, `await knex.schema.createTable('items', (t) => {\n    t.specificType('name', v);\n  });`, { rare: true }],
      // The list of an enum stands in quotes, and the quotes inside are not doubled.
      ['schema-enum', RAW, `await knex.schema.createTable('items', (t) => {\n    t.enu('name', ['a', v]);\n  });`, { rare: true }],
      ['schema-check', RAW, `await knex.schema.createTable('items', (t) => {\n    t.integer('id');\n    t.check('id > ' + v);\n  });`, { rare: true }],
    ],
  },
  'drizzle-orm': {
    head: `const { drizzle } = require('drizzle-orm/node-postgres');
const { sql, eq, ilike, inArray, asc } = require('drizzle-orm');
const { pgTable, integer, text } = require('drizzle-orm/pg-core');
const { Pool } = require('pg');
const items = pgTable('items', { id: integer('id'), name: text('name') });
const db = drizzle(new Pool({ connectionString: process.env.DATABASE_URL }));
`,
    cases: [
      ['tag', BOUND, 'await db.execute(sql`SELECT * FROM items WHERE name = ${v}`);'],
      ['raw', RAW, 'await db.execute(sql.raw(`SELECT * FROM items WHERE name = ${v}`));'],
      ['raw-whole', RAW, 'await db.execute(sql.raw(v));'],
      ['raw-in-tag', RAW, 'await db.execute(sql`SELECT * FROM items ORDER BY ${sql.raw(v)}`);'],
      ['raw-in-quotes', RAW, "await db.execute(sql`SELECT * FROM items WHERE name = ${sql.raw(`'${v}'`)}`);"],
      ['text', RAW, `await db.execute('SELECT * FROM items WHERE name = ' + v);`],
      ['identifier', NAME, 'await db.execute(sql`SELECT ${sql.identifier(v)} FROM items`);'],
      ['identifier-order', NAME, 'await db.select().from(items).orderBy(sql.identifier(v));'],
      ['placeholder', BOUND, `await db.select().from(items).where(eq(items.name, sql.placeholder('name'))).prepare('find').execute({ name: v });`],
      ['join', BOUND, "await db.execute(sql`SELECT * FROM items WHERE name IN (${sql.join([sql`${v}`, sql`${'b'}`], sql`, `)})`);"],
      ['join-raw', RAW, "await db.execute(sql`SELECT ${sql.join([sql.raw(v), sql.raw('id')], sql`, `)} FROM items`);"],
      ['append-raw', RAW, 'const query = sql`SELECT * FROM items ORDER BY `;\n  query.append(sql.raw(v));\n  await db.execute(query);'],
      ['param', BOUND, 'await db.execute(sql`SELECT * FROM items WHERE name = ${sql.param(v)}`);'],
      ['where-eq', BOUND, `await db.select().from(items).where(eq(items.name, v));`],
      ['where-ilike', BOUND, 'await db.select().from(items).where(ilike(items.name, `%${v}%`));'],
      ['where-in-array', BOUND, `await db.select().from(items).where(inArray(items.name, ['a', v]));`],
      ['where-tag', BOUND, 'await db.select().from(items).where(sql`${items.name} = ${v}`);'],
      ['where-raw', RAW, "await db.select().from(items).where(sql.raw(`name = '${v}'`));"],
      ['order-raw', RAW, `await db.select().from(items).orderBy(asc(items.id), sql.raw(v));`],
      ['insert', BOUND, `await db.insert(items).values({ id: 1, name: v });`],
      ['update', BOUND, `await db.update(items).set({ name: v }).where(eq(items.id, 1));`],
      ['alias', NAME, "await db.select({ given: sql`1`.as(v) }).from(items);"],
      ['transaction', RAW, `await db.transaction(async (tx) => {\n    await tx.execute(sql.raw('DELETE FROM items WHERE name = ' + v));\n  });`],
      ['client', RAW, `await db.$client.query('SELECT * FROM items WHERE name = ' + v);`],
      ['lock-strength', RAW, 'await db.select().from(items).for(v);', { rare: true }],
      ['isolation-level', RAW, `await db.transaction(async (tx) => tx.select().from(items), { isolationLevel: v });`, { rare: true }],
    ],
  },
  'drizzle-orm-old': {
    // sql.identifier() and as() did not double the quote before 0.45.2.
    as: 'drizzle-orm',
    head: `const { drizzle } = require('drizzle-orm/node-postgres');
const { sql } = require('drizzle-orm');
const { pgTable, integer } = require('drizzle-orm/pg-core');
const { Pool } = require('pg');
const items = pgTable('items', { id: integer('id') });
const db = drizzle(new Pool({ connectionString: process.env.DATABASE_URL }));
`,
    cases: [
      ['tag', BOUND, 'await db.execute(sql`SELECT * FROM items WHERE name = ${v}`);'],
      ['identifier', RAW, 'await db.execute(sql`SELECT ${sql.identifier(v)} FROM items`);'],
      ['identifier-order', RAW, 'await db.select().from(items).orderBy(sql.identifier(v));'],
      ['alias', RAW, "await db.select({ given: sql`1`.as(v) }).from(items);", { rare: true }],
    ],
  },
  kysely: {
    head: `const { Kysely, PostgresDialect, CompiledQuery, sql } = require('kysely');
const { Pool } = require('pg');
const db = new Kysely({ dialect: new PostgresDialect({ pool: new Pool({ connectionString: process.env.DATABASE_URL }) }) });
`,
    cases: [
      ['tag', BOUND, 'await sql`SELECT * FROM items WHERE name = ${v}`.execute(db);'],
      ['raw', RAW, 'await sql`SELECT * FROM items ORDER BY ${sql.raw(v)}`.execute(db);'],
      ['raw-text', RAW, `await sql.raw('SELECT * FROM items WHERE name = ' + v).execute(db);`],
      ['lit', VALUE, 'await sql`SELECT * FROM items WHERE name = ${sql.lit(v)}`.execute(db);'],
      ['ref', NAME, 'await sql`SELECT ${sql.ref(v)} FROM items`.execute(db);'],
      ['table', NAME, 'await sql`SELECT * FROM ${sql.table(v)}`.execute(db);'],
      ['id', NAME, "await sql`SELECT * FROM ${sql.id('public', v)}`.execute(db);"],
      ['val', BOUND, 'await sql`SELECT * FROM items WHERE name = ${sql.val(v)}`.execute(db);'],
      ['join', BOUND, "await sql`SELECT * FROM items WHERE name IN (${sql.join(['a', v])})`.execute(db);"],
      ['join-raw', RAW, "await sql`SELECT ${sql.join([sql.raw(v), sql.raw('id')])} FROM items`.execute(db);"],
      ['where-value', BOUND, `await db.selectFrom('items').selectAll().where('name', '=', v).execute();`],
      ['where-column', NAME, `await db.selectFrom('items').selectAll().where(v, '=', 1).execute();`],
      ['where-operator', REFUSED, `await db.selectFrom('items').selectAll().where('name', v, 1).execute();`],
      ['where-raw', RAW, "await db.selectFrom('items').selectAll().where(sql.raw(`name = '${v}'`)).execute();"],
      ['where-tag', BOUND, "await db.selectFrom('items').selectAll().where(sql`name = ${v}`).execute();"],
      ['order-by', NAME, `await db.selectFrom('items').selectAll().orderBy(v).execute();`],
      ['order-by-direction', REFUSED, `await db.selectFrom('items').selectAll().orderBy('name', v).execute();`],
      ['order-by-raw', RAW, `await db.selectFrom('items').selectAll().orderBy(sql.raw(v)).execute();`],
      ['order-by-dynamic', NAME, `await db.selectFrom('items').selectAll().orderBy(db.dynamic.ref(v)).execute();`],
      ['select', NAME, `await db.selectFrom('items').select(v).execute();`],
      ['from', NAME, `await db.selectFrom(v).select('id').execute();`],
      ['group-by', NAME, `await db.selectFrom('items').select('id').groupBy(v).execute();`],
      ['alias', NAME, "await db.selectFrom('items').select(sql`1`.as(v)).execute();"],
      ['insert', BOUND, `await db.insertInto('items').values({ name: v }).execute();`],
      ['insert-keys', NAME, `await db.insertInto('items').values(req.body).execute();`],
      ['update', BOUND, `await db.updateTable('items').set({ name: v }).where('id', '=', 1).execute();`],
      ['with-schema', NAME, `await db.withSchema(v).selectFrom('items').selectAll().execute();`],
      ['compiled-raw', RAW, `await db.executeQuery(CompiledQuery.raw('SELECT * FROM items WHERE name = ' + v));`],
      ['compiled-values', BOUND, `await db.executeQuery(CompiledQuery.raw('SELECT * FROM items WHERE name = $1', [v]));`],
      ['function-value', BOUND, `await db.selectFrom('items').selectAll().where((eb) => eb('name', '=', eb.fn('lower', [eb.val(v)]))).execute();`],
      // The name of a function is written without quotes.
      ['function-name', RAW, `await db.selectFrom('items').select((eb) => eb.fn(v, ['name']).as('a')).execute();`, { rare: true }],
      ['cast-type', REFUSED, `await db.selectFrom('items').select((eb) => eb.cast('id', v).as('a')).execute();`],
      ['index-using', RAW, `await db.schema.createIndex('items_name').on('items').using(v).column('name').execute();`, { rare: true }],
      ['json-key', VALUE, `await db.selectFrom('items').select((eb) => eb.ref('data', '->').key(v).as('a')).execute();`],
      ['transaction', RAW, "await db.transaction().execute(async (trx) => {\n    await sql.raw('DELETE FROM items WHERE name = ' + v).execute(trx);\n  });"],
    ],
  },
  sequelize: {
    needs: ['pg'],
    head: `const { Sequelize, DataTypes, Op, QueryTypes } = require('sequelize');
const sequelize = new Sequelize(process.env.DATABASE_URL, { logging: false });
const Item = sequelize.define('item', { name: DataTypes.TEXT }, { timestamps: false });
`,
    cases: [
      ['query', RAW, `await sequelize.query('SELECT * FROM items WHERE name = ' + v);`],
      ['query-type', RAW, "await sequelize.query(`SELECT * FROM items ORDER BY ${v}`, { type: QueryTypes.SELECT });"],
      ['query-object', RAW, `await sequelize.query({ query: 'SELECT * FROM items WHERE name = ' + v });`],
      ['query-object-values', VALUE, `await sequelize.query({ query: 'SELECT * FROM items WHERE name = ?', values: [v] });`],
      ['replacements-name', VALUE, `await sequelize.query('SELECT * FROM items WHERE name = :v', { replacements: { v } });`],
      ['replacements-list', VALUE, `await sequelize.query('SELECT * FROM items WHERE name = ?', { replacements: [v] });`],
      ['replacements-in', VALUE, `await sequelize.query('SELECT * FROM items WHERE name IN (:v)', { replacements: { v: ['a', v] } });`],
      ['replacements-in-quotes', REFUSED, `await sequelize.query("SELECT * FROM items WHERE name LIKE '%:v%'", { replacements: { v } });`],
      ['bind-number', BOUND, `await sequelize.query('SELECT * FROM items WHERE name = $1', { bind: [v] });`],
      ['bind-name', BOUND, `await sequelize.query('SELECT * FROM items WHERE name = $v', { bind: { v } });`],
      ['literal-where', RAW, `await Item.findAll({ where: sequelize.literal('name = ' + v) });`],
      ['literal-order', RAW, `await Item.findAll({ order: [sequelize.literal(v)] });`],
      ['literal-order-static', RAW, `await Item.findAll({ order: Sequelize.literal(v) });`],
      ['literal-attribute', RAW, `await Item.findAll({ attributes: [[sequelize.literal(v), 'a']] });`],
      ['literal-in-quotes', RAW, "await Item.findAll({ where: Sequelize.literal(`name ILIKE '%${v}%'`) });"],
      ['literal-replacements', VALUE, `await Item.findAll({ where: sequelize.literal('name = :v'), replacements: { v } });`],
      ['fn-name', RAW, `await Item.findAll({ attributes: [[sequelize.fn(v, sequelize.col('name')), 'a']] });`],
      ['fn-argument', VALUE, `await Item.findAll({ attributes: [[sequelize.fn('lower', v), 'a']] });`],
      ['col', NAME, `await Item.findAll({ attributes: [[sequelize.col(v), 'a']] });`],
      ['fn-col', NAME, `await Item.findAll({ attributes: [[sequelize.fn('max', sequelize.col(v)), 'a']] });`],
      ['cast-value', VALUE, `await Item.findAll({ attributes: [[sequelize.cast(v, 'text'), 'a']] });`],
      ['cast-type', RAW, `await Item.findAll({ attributes: [[sequelize.cast(sequelize.col('name'), v), 'a']] });`],
      ['where-function-value', VALUE, `await Item.findAll({ where: sequelize.where(sequelize.fn('lower', sequelize.col('name')), v) });`],
      ['where-function-comparator', RAW, `await Item.findAll({ where: sequelize.where(sequelize.col('id'), v, 1) });`, { rare: true }],
      ['escape', VALUE, 'await sequelize.query(`SELECT * FROM items WHERE name = ${sequelize.escape(v)}`);'],
      ['escape-in-quotes', RAW, "await sequelize.query(`SELECT * FROM items WHERE name = '${sequelize.escape(v)}'`);"],
      ['order-column', NAME, `await Item.findAll({ order: [[v, 'ASC']] });`],
      // What is not a direction is read as the name of a column.
      ['order-direction', NAME, `await Item.findAll({ order: [['name', v]] });`],
      ['order-list-text', NAME, `await Item.findAll({ order: [v] });`],
      ['where-value', VALUE, `await Item.findAll({ where: { name: v } });`],
      ['where-like', VALUE, "await Item.findAll({ where: { name: { [Op.iLike]: `%${v}%` } } });"],
      ['where-in', VALUE, `await Item.findAll({ where: { name: { [Op.in]: ['a', v] } } });`],
      ['where-keys', NAME, `await Item.findAll({ where: req.body });`],
      ['attributes', VALUE, `await Item.findAll({ attributes: ['id', v] });`],
      ['attributes-alias', NAME, `await Item.findAll({ attributes: [['name', v]] });`],
      ['attributes-renamed', NAME, `await Item.findAll({ attributes: [[v, 'a']] });`],
      ['group', NAME, `await Item.findAll({ attributes: ['id'], group: [v] });`],
      ['group-text', NAME, `await Item.findAll({ attributes: ['id'], group: v });`],
      ['order-text', REFUSED, `await Item.findAll({ order: v });`],
      ['sum', NAME, `await Item.sum(v);`],
      ['lock', REFUSED, `await Item.findAll({ lock: v });`],
      ['limit', VALUE, `await Item.findAll({ limit: v });`],
      ['create', BOUND, `await Item.create({ name: v });`],
      ['update', BOUND, `await Item.update({ name: v }, { where: { id: 1 } });`],
      ['json', NAME, `await Item.findAll({ where: sequelize.json(v, 1) });`],
      ['transaction', RAW, `await sequelize.transaction(async (transaction) => {\n    await sequelize.query('DELETE FROM items WHERE name = ' + v, { transaction });\n  });`],
      ['query-interface', NAME, `await sequelize.getQueryInterface().dropTable(v);`],
    ],
  },
  typeorm: {
    needs: ['pg'],
    head: `const { DataSource, EntitySchema, Raw, Like, In, Brackets } = require('typeorm');
const Item = new EntitySchema({ name: 'Item', tableName: 'items', columns: { id: { type: Number, primary: true }, name: { type: String } } });
const dataSource = new DataSource({ type: 'postgres', url: process.env.DATABASE_URL, entities: [Item] });
module.exports.ready = dataSource.initialize();
const items = dataSource.getRepository(Item);
`,
    cases: [
      ['query', RAW, `await dataSource.query('SELECT * FROM items WHERE name = ' + v);`],
      ['query-values', BOUND, `await dataSource.query('SELECT * FROM items WHERE name = $1', [v]);`],
      ['manager-query', RAW, 'await dataSource.manager.query(`SELECT * FROM items ORDER BY ${v}`);'],
      ['repository-query', RAW, `await items.query('SELECT * FROM items WHERE name = ' + v);`],
      ['runner-query', RAW, `const runner = dataSource.createQueryRunner();\n  await runner.query('SELECT * FROM items WHERE name = ' + v);\n  await runner.release();`],
      ['where-concat', RAW, `await items.createQueryBuilder('i').where('i.name = ' + v).getMany();`],
      ['where-in-quotes', RAW, "await items.createQueryBuilder('i').where(`i.name ILIKE '%${v}%'`).getMany();"],
      ['where-parameter', BOUND, `await items.createQueryBuilder('i').where('i.name = :v', { v }).getMany();`],
      ['where-list-parameter', BOUND, `await items.createQueryBuilder('i').where('i.name IN (:...v)', { v: ['a', v] }).getMany();`],
      ['set-parameter', BOUND, `await items.createQueryBuilder('i').where('i.name = :v').setParameter('v', v).getMany();`],
      ['where-object', BOUND, `await items.createQueryBuilder('i').where({ name: v }).getMany();`],
      ['and-where', RAW, `await items.createQueryBuilder('i').where('i.id = 1').andWhere('i.name = ' + v).getMany();`],
      ['where-function', RAW, `await items.createQueryBuilder('i').where(() => 'i.name = ' + v).getMany();`],
      ['brackets', RAW, `await items.createQueryBuilder('i').where(new Brackets((qb) => {\n    qb.where('i.name = ' + v);\n  })).getMany();`],
      ['order-by', RAW, `await items.createQueryBuilder('i').orderBy(v).getMany();`],
      ['order-by-prefix', RAW, 'await items.createQueryBuilder(\'i\').orderBy(`i.${v}`).getRawMany();'],
      ['order-by-direction', REFUSED, `await items.createQueryBuilder('i').orderBy('i.name', v).getMany();`],
      ['order-by-object', RAW, `await items.createQueryBuilder('i').orderBy({ [v]: 'ASC' }).getRawMany();`],
      ['select', RAW, `await items.createQueryBuilder('i').select(v).getRawMany();`],
      ['select-list', RAW, `await items.createQueryBuilder('i').select(['i.id', v]).getRawMany();`],
      ['add-select', RAW, `await items.createQueryBuilder('i').addSelect(v, 'a').getRawMany();`],
      ['add-select-alias', NAME, `await items.createQueryBuilder('i').select('i.id', v).getRawMany();`],
      ['group-by', RAW, `await items.createQueryBuilder('i').select('i.id').groupBy(v).getRawMany();`],
      ['having', RAW, `await items.createQueryBuilder('i').select('i.id').groupBy('i.id').having('count(*) > ' + v).getRawMany();`],
      ['left-join', RAW, `await items.createQueryBuilder('i').leftJoin('items', 'j', 'j.name = ' + v).getMany();`],
      ['from', RAW, "await dataSource.createQueryBuilder().select('a.id').from(`(SELECT * FROM items ORDER BY ${v})`, 'a').getRawMany();"],
      ['set-value', BOUND, `await items.createQueryBuilder().update().set({ name: v }).where('id = 1').execute();`],
      ['set-function', RAW, 'await items.createQueryBuilder().update().set({ name: () => `lower(${v})` }).where(\'id = 1\').execute();'],
      ['insert-value', BOUND, `await items.createQueryBuilder().insert().values({ id: 1, name: v }).execute();`],
      ['insert-function', RAW, `await items.createQueryBuilder().insert().values({ id: 1, name: () => v }).execute();`],
      ['returning', RAW, `await items.createQueryBuilder().delete().where('id = 1').returning(v).execute();`],
      ['limit', REFUSED, `await items.createQueryBuilder('i').limit(v).getMany();`],
      ['escape', NAME, 'const qb = items.createQueryBuilder(\'i\');\n  await qb.orderBy(`i.${qb.escape(v)}`).getRawMany();'],
      ['find-where', BOUND, `await items.find({ where: { name: v } });`],
      ['find-like', BOUND, 'await items.find({ where: { name: Like(`%${v}%`) } });'],
      ['find-in', BOUND, `await items.find({ where: { name: In(['a', v]) } });`],
      ['find-where-keys', REFUSED, `await items.find({ where: req.body });`],
      ['find-raw', RAW, 'await items.find({ where: { name: Raw((alias) => `${alias} = ${v}`) } });'],
      ['find-raw-text', RAW, `await items.find({ where: { name: Raw(v) } });`],
      ['find-raw-parameter', BOUND, 'await items.find({ where: { name: Raw((alias) => `${alias} = :v`, { v }) } });'],
      ['find-order-key', REFUSED, `await items.find({ order: { [v]: 'ASC' } });`],
      ['find-order-direction', REFUSED, `await items.find({ order: { name: v } });`],
      ['sql-tag', BOUND, 'await dataSource.sql`SELECT * FROM items WHERE name = ${v}`;'],
      ['sql-tag-function', RAW, 'await dataSource.sql`SELECT * FROM items ORDER BY ${() => v}`;', { rare: true }],
      ['common-table', RAW, `await dataSource.createQueryBuilder().addCommonTableExpression('SELECT * FROM items WHERE name = ' + v, 'a').select('a.id').from('a', 'a').getRawMany();`, { rare: true }],
      ['distinct-on', RAW, `await items.createQueryBuilder('i').distinctOn([v]).getRawMany();`],
      ['or-ignore', REFUSED, `await items.createQueryBuilder().insert().values({ id: 1 }).orIgnore(v).execute();`],
      ['where-in-ids', BOUND, `await items.createQueryBuilder('i').whereInIds([v]).getMany();`],
      ['increment-column', REFUSED, `await items.increment({ id: 1 }, v, 1);`],
      ['maximum', REFUSED, `await items.maximum(v);`],
      ['has-table', BOUND, `const runner = dataSource.createQueryRunner();\n  await runner.hasTable(v);\n  await runner.release();`],
      ['create-schema', NAME, `const runner = dataSource.createQueryRunner();\n  await runner.createSchema(v, true);\n  await runner.release();`],
      // The name stands in quotes, and the quotes inside are not doubled.
      ['clear-table', RAW, `const runner = dataSource.createQueryRunner();\n  await runner.clearTable(v);\n  await runner.release();`, { rare: true }],
      ['transaction', RAW, `await dataSource.transaction(async (manager) => {\n    await manager.query('DELETE FROM items WHERE name = ' + v);\n  });`],
    ],
  },
  '@prisma/client': {
    head: `const { PrismaClient, Prisma } = require('@prisma/client');\nconst prisma = new PrismaClient();\n`,
    cases: [
      ['query-raw-tag', BOUND, 'await prisma.$queryRaw`SELECT * FROM items WHERE name = ${v}`;'],
      ['execute-raw-tag', BOUND, 'await prisma.$executeRaw`DELETE FROM items WHERE name = ${v}`;'],
      ['query-raw-unsafe', RAW, `await prisma.$queryRawUnsafe('SELECT * FROM items WHERE name = ' + v);`],
      ['query-raw-unsafe-values', BOUND, `await prisma.$queryRawUnsafe('SELECT * FROM items WHERE name = $1', v);`],
      ['execute-raw-unsafe', RAW, 'await prisma.$executeRawUnsafe(`DELETE FROM items WHERE name = ${v}`);'],
      ['sql', BOUND, 'await prisma.$queryRaw(Prisma.sql`SELECT * FROM items WHERE name = ${v}`);'],
      ['sql-nested', BOUND, 'const where = Prisma.sql`WHERE name = ${v}`;\n  await prisma.$queryRaw`SELECT * FROM items ${where}`;'],
      ['raw-in-tag', RAW, 'await prisma.$queryRaw`SELECT * FROM items ORDER BY ${Prisma.raw(v)}`;'],
      ['raw-whole', RAW, `await prisma.$queryRaw(Prisma.raw('SELECT * FROM items WHERE name = ' + v));`],
      ['join', BOUND, "await prisma.$queryRaw`SELECT * FROM items WHERE name IN (${Prisma.join(['a', v])})`;"],
      ['join-raw', RAW, "await prisma.$queryRaw`SELECT ${Prisma.join([Prisma.raw(v), Prisma.raw('id')])} FROM items`;"],
      ['join-separator', RAW, "await prisma.$queryRaw`SELECT * FROM items WHERE ${Prisma.join([Prisma.sql`id = 1`, Prisma.sql`id = 2`], v)}`;", { rare: true }],
      ['plain-call', REFUSED, `await prisma.$queryRaw('SELECT * FROM items WHERE name = ' + v);`],
      ['transaction', RAW, `await prisma.$transaction(async (tx) => {\n    await tx.$executeRawUnsafe('DELETE FROM items WHERE name = ' + v);\n  });`],
    ],
  },
  slonik: {
    head: `const { createPool, sql } = require('slonik');\nconst ready = createPool(process.env.DATABASE_URL, { typeParsers: [] });\n`,
    cases: [
      ['tag', BOUND, 'const pool = await ready;\n  await pool.query(sql.unsafe`SELECT * FROM items WHERE name = ${v}`);'],
      ['fragment', BOUND, 'const pool = await ready;\n  const where = sql.fragment`WHERE name = ${v}`;\n  await pool.query(sql.unsafe`SELECT * FROM items ${where}`);'],
      ['identifier', NAME, 'const pool = await ready;\n  await pool.query(sql.unsafe`SELECT ${sql.identifier([v])} FROM items`);'],
      ['join', BOUND, "const pool = await ready;\n  await pool.query(sql.unsafe`SELECT * FROM items WHERE name IN (${sql.join(['a', v], sql.fragment`, `)})`);"],
      ['literal-value', VALUE, 'const pool = await ready;\n  await pool.query(sql.unsafe`SELECT * FROM items WHERE name = ${sql.literalValue(v)}`);'],
    ],
  },
  'sql-template-strings': {
    head: POOL + `const SQL = require('sql-template-strings');\n`,
    cases: [
      ['tag', BOUND, 'await pool.query(SQL`SELECT * FROM items WHERE name = ${v}`);'],
      ['append', RAW, 'await pool.query(SQL`SELECT * FROM items`.append(` ORDER BY ${v}`));'],
      ['append-tag', BOUND, 'await pool.query(SQL`SELECT * FROM items`.append(SQL` WHERE name = ${v}`));'],
      ['append-later', RAW, "const query = SQL`SELECT * FROM items WHERE id = ${1}`;\n  query.append(' ORDER BY ' + v);\n  await pool.query(query);"],
      ['append-whole', RAW, 'const query = SQL`SELECT * FROM items ORDER BY `;\n  query.append(v);\n  await pool.query(query);'],
    ],
  },
  'sql-template-tag': {
    head: POOL + `const { default: sql, raw, join } = require('sql-template-tag');\n`,
    cases: [
      ['tag', BOUND, 'await pool.query(sql`SELECT * FROM items WHERE name = ${v}`);'],
      ['raw', RAW, 'await pool.query(sql`SELECT * FROM items ORDER BY ${raw(v)}`);'],
      ['join', BOUND, "await pool.query(sql`SELECT * FROM items WHERE name IN (${join(['a', v])})`);"],
    ],
  },
  '@databases/pg': {
    head: `const createConnectionPool = require('@databases/pg');\nconst { sql } = require('@databases/pg');\nconst db = createConnectionPool({ connectionString: process.env.DATABASE_URL, bigIntMode: 'string' });\n`,
    cases: [
      ['tag', BOUND, 'await db.query(sql`SELECT * FROM items WHERE name = ${v}`);'],
      ['ident', NAME, 'await db.query(sql`SELECT ${sql.ident(v)} FROM items`);'],
      ['raw', RAW, 'await db.query(sql`SELECT * FROM items ORDER BY ${sql.__dangerous__rawValue(v)}`);'],
      ['join', BOUND, "await db.query(sql`SELECT * FROM items WHERE name IN (${sql.join([sql`${v}`], ', ')})`);"],
    ],
  },
  'pg-copy-streams': {
    head: POOL + `const { from: copyFrom, to: copyTo } = require('pg-copy-streams');\n`,
    cases: [
      ['from', RAW, 'const client = await pool.connect();\n  client.query(copyFrom(`COPY ${v} FROM STDIN`));'],
      ['to', RAW, 'const client = await pool.connect();\n  client.query(copyTo(`COPY (SELECT * FROM items WHERE name = ${v}) TO STDOUT`));'],
    ],
  },
  '@neondatabase/serverless': {
    // The driver sends its queries as JSON with fetch(). The script stands in for fetch().
    head: `const { neon } = require('@neondatabase/serverless');\nconst sql = neon('postgres://user:x@db.example.test/app');\n`,
    cases: [
      ['tag', BOUND, 'await sql`SELECT * FROM items WHERE name = ${v}`;'],
      ['query', RAW, `await sql.query('SELECT * FROM items WHERE name = ' + v);`],
      ['query-values', BOUND, `await sql.query('SELECT * FROM items WHERE name = $1', [v]);`],
      ['unsafe', RAW, 'await sql`SELECT * FROM items ORDER BY ${sql.unsafe(v)}`;'],
    ],
  },
};

function moduleText(head, body) {
  return `const express = require('express');
${head}
const app = express();
app.get('/items', async (req, res) => {
  const v = req.query.v;
  ${body}
  res.json({ done: true });
});
module.exports.app = app;
`;
}

const CASES = Object.entries(LIBRARIES).flatMap(([library, { as = library, needs = [], head, cases }]) =>
  cases.map(([id, expected, body, options = {}]) => ({ id: `${library}/${id}`, library: as, installedAs: library, needs, expected, body, code: moduleText(head, body), ...options })));

// ----- where the value ended up ------------------------------------------------------------------------------

// Reads the text as PostgreSQL does, and says in which token each copy of the value stands.
function placesInText(text) {
  const places = [];
  const tokens = [];
  let i = 0;
  while (i < text.length) {
    const start = i;
    const c = text[i];
    const escapes = c === "'" && /(?:^|[^\w$])e$/i.test(text.slice(Math.max(0, i - 2), i));
    if (c === "'" || c === '"') {
      i++;
      while (i < text.length) {
        if (escapes && text[i] === '\\') i += 2;
        else if (text[i] === c && text[i + 1] === c) i += 2;
        else if (text[i] === c) break;
        else i++;
      }
      tokens.push([start, Math.min(++i, text.length), c === "'" ? VALUE : NAME]);
    } else if (text.startsWith('--', i)) while (i < text.length && text[i] !== '\n') i++;
    else i++;
  }
  for (const m of text.matchAll(/zq/gi)) {
    const tail = /1=1 ?--/.exec(text.slice(m.index));
    const end = tail ? m.index + tail.index + tail[0].length : Infinity;
    const token = tokens.find(([from, to]) => from < m.index && m.index < to);
    // A quoted token has to hold the whole value and to be closed after it.
    places.push(token && end < token[1] && text[token[1] - 1] === (token[2] === VALUE ? "'" : '"') ? token[2] : RAW);
  }
  return places;
}

const ORDER = [REFUSED, BOUND, NAME, VALUE, RAW];
const worst = (list) => list.reduce((a, b) => (ORDER.indexOf(b) > ORDER.indexOf(a) ? b : a), REFUSED);

function behaviourOf(messages) {
  const found = messages.flatMap((m) => placesInText(m.sql));
  if (found.length) return worst(found);
  return messages.some((m) => /zq/i.test(JSON.stringify(m.values))) ? BOUND : REFUSED;
}

// ----- a PostgreSQL server that only listens -------------------------------------------------------------------

const ANSWERS = [
  [/^\s*select version\(\)/i, 'version', 'PostgreSQL 18.7 on x86_64'],
  [/^\s*show server_version/i, 'server_version', '18.7'],
  [/current_schema\(\)/i, 'current_schema', 'public'],
  [/current_database\(\)/i, 'current_database', 'app'],
];

function startServer(record) {
  const message = (type, body = Buffer.alloc(0)) => {
    const head = Buffer.alloc(5);
    head.write(type, 0, 'latin1');
    head.writeInt32BE(body.length + 4, 1);
    return Buffer.concat([head, body]);
  };
  const int16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeInt16BE(n);
    return b;
  };
  const int32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeInt32BE(n);
    return b;
  };
  const text = (s) => Buffer.from(s + '\0');
  const READY = message('Z', Buffer.from('I'));
  const done = (sql) => message('C', text(/^\s*(?:begin|commit|rollback)/i.test(sql) ? sql.trim().split(/\W/)[0].toUpperCase() : 'SELECT 0'));
  const answer = (sql) => {
    const hit = ANSWERS.find(([re]) => re.test(sql));
    if (!hit) return done(sql);
    const [, name, value] = hit;
    const column = Buffer.concat([int16(1), text(name), int32(0), int16(0), int32(25), int16(-1), int32(-1), int16(0)]);
    return Buffer.concat([message('T', column), message('D', Buffer.concat([int16(1), int32(value.length), Buffer.from(value)])), message('C', text('SELECT 1'))]);
  };
  const server = net.createServer((socket) => {
    let buffer = Buffer.alloc(0);
    let started = false;
    const statements = new Map();
    let current = '';
    socket.on('error', () => {});
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      for (;;) {
        if (!started) {
          if (buffer.length < 8) return;
          const size = buffer.readInt32BE(0);
          if (buffer.length < size) return;
          const code = buffer.readInt32BE(4);
          buffer = buffer.subarray(size);
          if (code === 80877103) {
            socket.write('N');
            continue;
          }
          started = true;
          socket.write(Buffer.concat([message('R', int32(0)), message('S', Buffer.concat([text('server_version'), text('18.7')])), message('K', Buffer.concat([int32(1), int32(1)])), READY]));
          continue;
        }
        if (buffer.length < 5) return;
        const size = buffer.readInt32BE(1) + 1;
        if (buffer.length < size) return;
        const type = String.fromCharCode(buffer[0]);
        const body = buffer.subarray(5, size);
        buffer = buffer.subarray(size);
        const end = body.indexOf(0);
        if (type === 'Q') {
          const sql = body.toString('utf8', 0, end);
          record({ sql, values: [] });
          socket.write(Buffer.concat([answer(sql), READY]));
        } else if (type === 'P') {
          const sql = body.toString('utf8', end + 1, body.indexOf(0, end + 1));
          statements.set(body.toString('utf8', 0, end), sql);
          current = sql;
          record({ sql, values: [] });
          socket.write(message('1'));
        } else if (type === 'B') {
          const second = body.indexOf(0, end + 1);
          current = statements.get(body.toString('utf8', end + 1, second)) ?? current;
          let at = second + 1;
          at += 2 + 2 * body.readInt16BE(at);
          const values = [];
          let count = body.readInt16BE(at);
          at += 2;
          while (count-- > 0) {
            const length = body.readInt32BE(at);
            at += 4;
            values.push(length < 0 ? null : body.toString('utf8', at, at + length));
            at += Math.max(0, length);
          }
          record({ sql: current, values });
          socket.write(message('2'));
        } else if (type === 'D') {
          if (body[0] === 83) {
            const places = new Set((statements.get(body.toString('utf8', 1, body.indexOf(0, 1))) ?? '').match(/\$\d+/g) ?? []).size;
            socket.write(message('t', Buffer.concat([int16(places), ...Array.from({ length: places }, () => int32(25))])));
          }
          socket.write(message('n'));
        } else if (type === 'E') socket.write(done(current));
        else if (type === 'C') socket.write(message('3'));
        else if (type === 'S') socket.write(READY);
        else if (type === 'X') socket.end();
      }
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

// ----- running the cases ----------------------------------------------------------------------------------------

// The part of the Prisma client that turns a call into a statement and its values. A whole client needs a
// generated schema; $queryRaw and its relatives do not.
function prismaPackage(load, record) {
  const runtime = load('@prisma/client/runtime/library.js');
  const Base = runtime.getPrismaClient({ activeProvider: 'postgresql', clientVersion: 'recorded', runtimeDataModel: { models: {}, enums: {}, types: {} } });
  function PrismaClient() {
    const client = Object.create(Base.prototype);
    Object.assign(client, {
      _activeProvider: 'postgresql', _errorFormat: 'minimal',
      _createPrismaPromise: async (run) => run(undefined),
      async _request({ args, argsMapper }) {
        const { query, parameters } = argsMapper(args);
        record({ sql: query, values: JSON.parse(parameters.values) });
        return [];
      },
    });
    Object.defineProperty(client, '$transaction', { value: async (run) => run(client) });
    return client;
  }
  return { PrismaClient, Prisma: { sql: runtime.sqltag, raw: runtime.raw, join: runtime.join, empty: runtime.empty } };
}

async function main() {
  const folders = process.argv.flatMap((a, i, all) => (all[i - 1] === '--packages' ? [path.resolve(a)] : []));
  if (!folders.length) {
    console.error('usage: node library-behaviour.cjs --packages <node_modules folder> [--packages ...]');
    process.exit(2);
  }
  const only = process.argv.flatMap((a, i, all) => (all[i - 1] === '--only' ? [a] : []))[0];
  const folderOf = (name) => folders.find((f) => fs.existsSync(path.join(f, name, 'package.json')) && !JSON.parse(fs.readFileSync(path.join(f, name, 'package.json'), 'utf8')).version.startsWith('0.0.0'));
  const versionOf = (name) => JSON.parse(fs.readFileSync(path.join(folderOf(name), name, 'package.json'), 'utf8')).version;
  let messages = [];
  const record = (m) => messages.push(m);
  const port = await startServer(record);
  process.env.DATABASE_URL = `postgres://user:x@127.0.0.1:${port}/app`;
  globalThis.fetch = async (url, options) => {
    const { query, params } = JSON.parse(options.body);
    record({ sql: query, values: params });
    return new Response(JSON.stringify({ fields: [], rows: [], command: 'SELECT', rowCount: 0 }), { status: 200 });
  };
  // Libraries report refused values as warnings or as errors of a stream nobody listens to.
  process.on('unhandledRejection', () => {});
  process.on('uncaughtException', () => {});
  for (const key of ['warn', 'error', 'log']) console[key] = ((write) => (...args) => (args[0] === 'behaviour:' ? write(...args.slice(1)) : undefined))(console[key].bind(console));
  const say = (...args) => console.log('behaviour:', ...args);
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'library-behaviour-'));
  const results = [];
  const changed = [];
  const missing = new Set();
  for (const item of CASES) {
    if (only && !item.id.startsWith(only)) continue;
    const { installedAs, needs, sql, body, bodyOf, ...kept } = item;
    if (!folderOf(installedAs) || (installedAs === '@prisma/client' && !fs.existsSync(path.join(folderOf(installedAs), installedAs, 'runtime', 'library.js')))) {
      missing.add(installedAs);
      continue;
    }
    let handler = null;
    const loadPackage = (name) => {
      if (name === '@prisma/client') return prismaPackage((file) => require(path.join(folderOf('@prisma/client'), file)), record);
      if (name === 'path') return path;
      if (name === 'express') return () => ({ get: (_, run) => (handler = run) });
      const parts = name.split('/');
      const count = name.startsWith('@') ? 2 : 1;
      const own = parts.slice(0, count).join('/');
      const real = own === item.library ? installedAs : own;
      return createRequire(path.join(folderOf(real), 'main.js'))([real, ...parts.slice(count)].join('/'));
    };
    const folder = fs.mkdtempSync(path.join(scratch, 'case-'));
    if (sql) fs.writeFileSync(path.join(folder, 'find.sql'), sql);
    const module = { exports: {} };
    new Function('require', 'module', 'exports', 'process', '__dirname', item.code)(loadPackage, module, module.exports, process, folder);
    await module.exports.ready;
    const runs = [];
    for (const probe of PROBES) {
      messages = [];
      let error = null;
      const call = handler({ query: { v: probe }, body: item.bodyOf ? item.bodyOf(probe) : { [probe]: 'x' } }, { json() {} }).catch((e) => (error = e));
      const deadline = Date.now() + 3000;
      let settled = false;
      call.then(() => (settled = true));
      while (Date.now() < deadline && !(settled && (error || messages.some((m) => /zq/i.test(JSON.stringify(m)))))) {
        // A call that is over without a trace of the value gets a moment for what it started.
        if (settled) deadline - Date.now() > 300 && (await new Promise((r) => setTimeout(r, 100)));
        await new Promise((r) => setTimeout(r, 5));
        if (settled && !messages.some((m) => /zq/i.test(JSON.stringify(m)))) {
          await new Promise((r) => setTimeout(r, 150));
          break;
        }
      }
      const mine = messages.filter((m) => /zq/i.test(JSON.stringify(m)));
      const last = mine.find((m) => behaviourOf([m]) === behaviourOf(mine)) ?? messages[messages.length - 1] ?? null;
      runs.push({ behaviour: behaviourOf(messages), sent: last, error: error && !mine.length ? String(error.message).split('\n')[0].slice(0, 160) : null });
    }
    const behaviour = worst(runs.map((r) => r.behaviour));
    const shown = runs.find((r) => r.behaviour === behaviour);
    const result = {
      id: kept.id, library: kept.library, version: versionOf(installedAs), expected: kept.expected, behaviour, ...(kept.rare ? { rare: true } : {}),
      sent: shown.sent && { sql: shown.sent.sql.slice(0, 600), values: shown.sent.values }, ...(shown.error ? { error: shown.error } : {}),
      dependencies: Object.fromEntries([kept.library, ...needs].map((n) => [n, versionOf(n === kept.library ? installedAs : n)])), ...(sql ? { sqlFile: sql } : {}), handler: body,
    };
    results.push(result);
    if (only) say(result.id, '|', behaviour, '|', JSON.stringify(result.sent), result.error ?? '');
    if (behaviour !== kept.expected) changed.push(`${kept.id}: expected ${kept.expected}, recorded ${behaviour}: ${JSON.stringify(result.sent)} ${result.error ?? ''}`);
  }
  fs.rmSync(scratch, { recursive: true, force: true });
  const heads = Object.fromEntries(Object.entries(LIBRARIES).map(([name, { head }]) => [name, head]));
  for (const line of changed) say('DIFFERENT', line);
  for (const name of missing) say('not installed:', name);
  if (!only && !changed.length && !missing.size) {
    fs.writeFileSync(path.join(__dirname, 'library-behaviour.json'), `{
"how": "written by library-behaviour.cjs; do not edit",
"probes": ${JSON.stringify(PROBES)},
"heads": ${JSON.stringify(heads, null, 1)},
"cases": [
${results.map((x) => JSON.stringify(x)).join(',\n')}
]
}
`);
    say(`${results.length} cases written`);
  } else say(`${results.length} cases run, nothing written`);
  process.exit(changed.length || missing.size ? 1 : 0);
}

module.exports = { CASES, LIBRARIES, moduleText, placesInText, behaviourOf };
// `node --test` runs every .cjs file below test/, this one too. It has no tests: it measures installed packages.
if (require.main === module && !process.env.NODE_TEST_CONTEXT)
  main().catch((error) => {
    process.stderr.write(`${error.stack}\n`);
    process.exit(2);
  });
