'use strict';

// Places where a value of a request changes a statement, in as many ways of writing as we could think of. The
// list of SQL places (lib/sql-sites.cjs) has to show each of them as 'first'; 'check' is the least that is
// right where the value passes through a package or a service that is not part of the project.
// The second column is a request that runs its own expression as SQL. {B} stands for (select boom()) and {Q}
// for '||boom()||', where boom() is a function that raises an exception; {QE} and {B64} are {Q} encoded for a
// link and as base64, {JWT} and {JWTT} are unsigned tokens. All these requests were sent to the real packages
// and PostgreSQL 18.7 on 2026-12-26 and raised the exception (the one for isEmail cannot hold brackets; it
// returned the row of another address). Nothing is sent here. null: not run, because the package was not at hand.
// OPEN and OPEN_LINES hold what the list does not answer yet, with the answer that is right.

const test = require('node:test');
const assert = require('node:assert/strict');
const { listSqlSites } = require('../lib/sql-sites.cjs');

const PRELUDE = `const express = require('express');
const { Pool } = require('pg');
const pool = new Pool();
const app = express();
app.use(express.json());
module.exports = app;
`;
const PACKAGES = ['express', 'pg-promise', 'pg-format', 'postgres', 'knex', 'sequelize', 'typeorm', '@prisma/client', 'drizzle-orm', 'kysely', 'pg-query-stream', 'zod'];

// Code before the first line with //// is src/app.js behind the usual lines; such a line starts the next file.
function filesOf(code) {
  const parts = ('//// src/app.js\n' + code).split(/^\/\/\/\/ (.*)\n/m).slice(1);
  const dependencies = { pg: '8.23.1' };
  for (const name of PACKAGES) if (code.includes(`'${name}`)) dependencies[name] = name === 'drizzle-orm' ? '0.45.4' : '*';
  const files = [{ path: 'package.json', text: JSON.stringify({ name: 'case', dependencies }) }];
  for (let i = 0; i < parts.length; i += 2) if (parts[i + 1].trim()) files.push({ path: parts[i], text: (i === 0 ? PRELUDE : '') + parts[i + 1] });
  return files;
}

const RANK = { none: 0, low: 1, check: 2, first: 3 };
function atLeast(code, want) {
  const { sites } = listSqlSites(filesOf(code));
  const best = sites[0]?.level ?? 'none';
  assert.ok(RANK[best] >= RANK[want], `the list says ${best}, right is ${want}${sites[0] ? ` (${sites[0].value}: ${sites[0].reason})` : ''}`);
}

const KNEX = `const knex = require('knex')({ client: 'pg', connection: process.env.DATABASE_URL });
`;
const SEQ = `const { Sequelize, DataTypes, Op } = require('sequelize');
const sequelize = new Sequelize(process.env.DATABASE_URL, { logging: false });
const Item = sequelize.define('Item', { name: DataTypes.TEXT }, { tableName: 'items', timestamps: false });
`;
const TYPEORM = `const { DataSource, EntitySchema, Raw, Brackets } = require('typeorm');
const Item = new EntitySchema({ name: 'Item', tableName: 'items', columns: { id: { type: Number, primary: true }, name: { type: String } } });
const ds = new DataSource({ type: 'postgres', url: process.env.DATABASE_URL, entities: [Item] });
const ready = ds.initialize();
`;
const PGP = `const pgp = require('pg-promise')();
const db = pgp(process.env.DATABASE_URL);
`;

const CASES = [
  ['a wildcard in a path of Express 5 is a list', 'GET /files/a{Q}/b', `app.get('/files/*where', async (req, res) => {
  if (req.params.where.includes("'")) return res.status(400).end();
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${req.params.where}'\`)).rows);
});`],
  ['rename while destructuring', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const { sort: column = 'id' } = req.query;
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${column}\`)).rows);
});`],
  ['spread over defaults', 'GET /?sort={B}', `const DEFAULTS = { sort: 'id', dir: 'asc' };
app.get('/', async (req, res) => {
  const options = { ...DEFAULTS, ...req.query };
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${options.sort}\`)).rows);
});`],
  ['Object.assign over defaults', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const o = Object.assign({ sort: 'id' }, req.query);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${o.sort}\`)).rows);
});`],
  ['config object from a factory with defaults', 'GET /?size=(select boom()::int)', `const paging = require('./paging');
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items ' + paging(req).sql)).rows); });
//// src/paging.js
module.exports = function paging(req, max = 100) {
  const size = Math.min(max, 20) && (req.query.size || 20);
  const page = parseInt(req.query.page, 10) || 0;
  return { page, size, get sql() { return \`LIMIT \${this.size} OFFSET \${this.page}\`; } };
};`],
  ['data object copied into an instance', 'GET /?sort={B}', `class ListOptions {
  constructor(data) { this.sort = 'id'; Object.assign(this, data); }
}
app.get('/', async (req, res) => {
  const o = new ListOptions(req.query);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${o.sort}\`)).rows);
});`],
  ['class fields as defaults and Object.assign', 'GET /?sort={B}', `class Options { sort = 'id'; limit = 20; static from(q) { return Object.assign(new Options(), q); } }
app.get('/', async (req, res) => {
  const o = Options.from(req.query);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${o.sort}\`)).rows);
});`],
  ['loop copies the query over defaults', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const o = { sort: 'id', dir: 'asc' };
  for (const key of Object.keys(req.query)) if (key in o) o[key] = req.query[key];
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${o.sort}\`)).rows);
});`],
  ['own merge helper', 'GET /?sort={B}', `const merge = (...list) => list.reduce((out, x) => ({ ...out, ...x }), {});
app.get('/', async (req, res) => {
  const o = merge({ sort: 'id' }, req.query);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${o.sort}\`)).rows);
});`],
  ['defaults spread in a parameter object of a service', { m: 'POST', u: '/', b: { sort: '{B}' } }, `const search = async (options) => {
  const { sort, limit } = { sort: 'id', limit: 20, ...options };
  return (await pool.query(\`SELECT * FROM items ORDER BY \${sort} LIMIT \${Number(limit)}\`)).rows;
};
app.post('/', async (req, res) => { res.json(await search(req.body)); });`],
  ['lodash defaults', 'GET /?sort={B}', `const _ = require('lodash');
app.get('/', async (req, res) => {
  const o = _.defaults({}, req.query, { sort: 'id' });
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${o.sort}\`)).rows);
});`],
  ['lodash merge', { m: 'POST', u: '/', b: { sort: { column: '{B}' } } }, `const _ = require('lodash');
app.post('/', async (req, res) => {
  const o = _.merge({ sort: { column: 'id' } }, req.body);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${o.sort.column}\`)).rows);
});`],
  ['page object with a getter for the offset', 'GET /?size=1 offset (select boom()::int)', `class Page {
  constructor({ page = 1, size = 20 } = {}) { this.page = page; this.size = size; }
  get offset() { return (this.page - 1) * this.size; }
  toSql() { return \`LIMIT \${this.size}\`; }
}
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items ' + new Page(req.query).toSql())).rows); });`],
  ['sequelize static method of the model', 'GET /?name={Q}', SEQ + `Item.search = function (term) { return this.sequelize.query(\`SELECT * FROM items WHERE name = '\${term}'\`); };
app.get('/', async (req, res) => { res.json(await Item.search(req.query.name)); });`],
  ['page size without conversion', 'GET /?page=1&size=(select boom()::int)', `app.get('/', async (req, res) => {
  const { page = 0, size = 20 } = req.query;
  res.json((await pool.query(\`SELECT * FROM items ORDER BY id LIMIT \${size} OFFSET \${Number(page)}\`)).rows);
});`],
  ['a field called length', { m: 'POST', u: '/', b: { length: '0 or boom() is null' } }, `app.post('/', async (req, res) => {
  res.json((await pool.query('SELECT * FROM items WHERE price = ' + req.body.length)).rows);
});`],
  ['a text field called size in quotes', { m: 'POST', u: '/', b: { size: '{Q}', name: 'a' } }, `app.post('/', async (req, res) => {
  const { size, name } = req.body;
  await pool.query(\`UPDATE items SET status = '\${size}' WHERE name = $1\`, [name]);
  res.end();
});`],
  ['prototype methods', 'GET /?sort={B}', `function Items(db) { this.db = db; }
Items.prototype.list = function (sort) { return this.db.query('SELECT * FROM items ORDER BY ' + sort); };
const items = new Items(pool);
app.get('/', async (req, res) => { res.json((await items.list(req.query.sort)).rows); });`],
  ['nested destructuring in the parameter list', 'GET /?sort={B}', `app.get('/', async ({ query: { sort = 'id', ...rest } }, res) => {
  res.json((await pool.query('SELECT * FROM items ORDER BY ' + sort)).rows);
});`],
  ['rest of a destructured query', 'GET /?page=1&name={Q}', `app.get('/', async (req, res) => {
  const { page, limit, ...filters } = req.query;
  const where = Object.entries(filters).map(([k, v]) => \`\${k} = '\${v}'\`).join(' AND ');
  res.json((await pool.query(\`SELECT * FROM items WHERE \${where || 'true'}\`)).rows);
});`],
  ['column names of the body in an update', { m: 'PATCH', u: '/1', b: { 'price = 1 where boom() = $1 --': 'x' } }, `app.patch('/:id', async (req, res) => {
  const set = Object.keys(req.body).map((k, i) => \`\${k} = $\${i + 1}\`).join(', ');
  await pool.query(\`UPDATE items SET \${set} WHERE id = \${Number(req.params.id)}\`, Object.values(req.body));
  res.end();
});`],
  ['for in over the body', { m: 'POST', u: '/', b: { '(select boom())': 1 } }, `app.post('/', async (req, res) => {
  const conditions = [];
  const values = [];
  for (const key in req.body) {
    values.push(req.body[key]);
    conditions.push(key + ' = $' + values.length);
  }
  res.json((await pool.query('SELECT * FROM items WHERE ' + conditions.join(' AND '), values)).rows);
});`],
  ['reduce builds the where clause', 'GET /?name={Q}', `app.get('/', async (req, res) => {
  const where = Object.keys(req.query).reduce((sql, key) => sql + ' AND ' + key + " = '" + req.query[key] + "'", 'true');
  res.json((await pool.query('SELECT * FROM items WHERE ' + where)).rows);
});`],
  ['ids split and joined', 'GET /?ids=1,(select boom()::int)', `app.get('/', async (req, res) => {
  const ids = req.query.ids.split(',').map((s) => s.trim()).filter(Boolean).join(',');
  res.json((await pool.query(\`SELECT * FROM items WHERE id IN (\${ids})\`)).rows);
});`],
  ['quoted list of names', { m: 'POST', u: '/', b: { names: ['{Q}'] } }, `app.post('/', async (req, res) => {
  const list = req.body.names.map((n) => "'" + n + "'").join(', ');
  res.json((await pool.query('SELECT * FROM items WHERE name IN (' + list + ')')).rows);
});`],
  ['bulk insert rows as text', { m: 'POST', u: '/', b: [{ name: '{Q}', price: 1 }] }, `app.post('/', async (req, res) => {
  const rows = req.body.map((r) => \`('\${r.name}', \${Number(r.price)})\`);
  await pool.query('INSERT INTO items (name, price) VALUES ' + rows.join(','));
  res.end();
});`],
  ['array index loop over the body', { m: 'POST', u: '/', b: { rows: [{ name: '{Q}' }] } }, `app.post('/', async (req, res) => {
  const { rows } = req.body;
  let sql = 'INSERT INTO items (name) VALUES ';
  for (let i = 0; i < rows.length; i++) {
    if (i > 0) sql += ',';
    sql += "('" + rows[i].name + "')";
  }
  await pool.query(sql);
  res.end();
});`],
  ['forEach with an outer text', { m: 'POST', u: '/', b: { tags: ['{Q}'] } }, `app.post('/', async (req, res) => {
  let sql = 'SELECT * FROM items WHERE true';
  req.body.tags.forEach((tag) => { sql += \` AND name <> '\${tag}'\`; });
  res.json((await pool.query(sql)).rows);
});`],
  ['flatMap and at', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const parts = [req.query.sort].flat().flatMap((s) => [s, 'id']);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${parts.at(0)}\`)).rows);
});`],
  ['a tagged template of the own code', 'GET /?name={Q}', `const sql = (strings, ...values) => strings.reduce((out, s, i) => out + s + (i < values.length ? values[i] : ''), '');
app.get('/', async (req, res) => {
  res.json((await pool.query(sql\`SELECT * FROM items WHERE name = '\${req.query.name}'\`)).rows);
});`],
  ['String.raw as a sql tag', 'GET /?name={Q}', `const sql = String.raw;
app.get('/', async (req, res) => {
  res.json((await pool.query(sql\`SELECT * FROM items WHERE name = '\${req.query.name}'\`)).rows);
});`],
  ['curried query builder', 'GET /?sort={B}', `const select = (table) => (order) => \`SELECT * FROM \${table} ORDER BY \${order}\`;
const items = select('items');
app.get('/', async (req, res) => {
  res.json((await pool.query(items(req.query.sort))).rows);
});`],
  ['bind on the pool', 'GET /?sort={B}', `const run = pool.query.bind(pool);
app.get('/', async (req, res) => {
  res.json((await run('SELECT * FROM items ORDER BY ' + req.query.sort)).rows);
});`],
  ['spread arguments', 'GET /?sort={B}', `const build = (q) => ['SELECT * FROM items WHERE id > $1 ORDER BY ' + q.sort, [0]];
app.get('/', async (req, res) => {
  res.json((await pool.query(...build(req.query))).rows);
});`],
  ['a getter gives the text', 'GET /?sort={B}', `class ItemQuery {
  constructor(q) { this.q = q; }
  get order() { return this.q.sort || 'id'; }
  get text() { return \`SELECT * FROM items ORDER BY \${this.order}\`; }
}
app.get('/', async (req, res) => {
  res.json((await pool.query(new ItemQuery(req.query).text)).rows);
});`],
  ['fluent builder of the own code', 'GET /?sort={B}', `class Select {
  #table; #where = []; #order = '';
  constructor(table) { this.#table = table; }
  where(c) { this.#where.push(c); return this; }
  orderBy(c, d = 'ASC') { this.#order = \` ORDER BY \${c} \${d}\`; return this; }
  toString() { return \`SELECT * FROM \${this.#table}\${this.#where.length ? ' WHERE ' + this.#where.join(' AND ') : ''}\${this.#order}\`; }
}
app.get('/', async (req, res) => {
  const q = new Select('items').where('id > 0').orderBy(req.query.sort);
  res.json((await pool.query(q.toString())).rows);
});`],
  ['builder object turned into text by a template', 'GET /?sort={B}', `class Order {
  constructor(column) { this.column = column; }
  toString() { return 'ORDER BY ' + this.column; }
}
app.get('/', async (req, res) => {
  const order = new Order(req.query.sort);
  res.json((await pool.query(\`SELECT * FROM items \${order}\`)).rows);
});`],
  ['inherited repository method', 'GET /?sort={B}', `class Repository {
  constructor(db, table) { this.db = db; this.table = table; }
  async list({ orderBy = 'id' } = {}) { return (await this.db.query(\`SELECT * FROM \${this.table} ORDER BY \${orderBy}\`)).rows; }
}
class Items extends Repository {
  constructor(db) { super(db, 'items'); }
}
const items = new Items(pool);
app.get('/', async (req, res) => { res.json(await items.list({ orderBy: req.query.sort })); });`],
  ['template method in the subclass', 'GET /?name={Q}', `class Report {
  async run(params) { return (await pool.query(\`SELECT * FROM items WHERE \${this.filter(params)}\`)).rows; }
}
class ByName extends Report {
  filter(p) { return \`name = '\${p.name}'\`; }
}
app.get('/', async (req, res) => { res.json(await new ByName().run(req.query)); });`],
  ['static registry of reports', 'GET /items?name={Q}', `class Reports {
  static all = new Map();
  static { Reports.all.set('items', (p) => \`SELECT * FROM items WHERE name = '\${p.name}'\`); }
}
app.get('/:report', async (req, res) => {
  const make = Reports.all.get(req.params.report);
  if (!make) return res.sendStatus(404);
  res.json((await pool.query(make(req.query))).rows);
});`],
  ['object of functions by name', 'GET /byName?q={Q}', `const queries = {
  byName: (q) => \`SELECT * FROM items WHERE name = '\${q}'\`,
  byId: (q) => \`SELECT * FROM items WHERE id = \${Number(q)}\`,
};
app.get('/:kind', async (req, res) => {
  const make = queries[req.params.kind];
  if (!make) return res.sendStatus(404);
  res.json((await pool.query(make(req.query.q))).rows);
});`],
  ['values go through a Map', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const options = new Map(Object.entries(req.query));
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${options.get('sort') ?? 'id'}\`)).rows);
});`],
  ['values go through a Set', 'GET /?cols={B},id', `app.get('/', async (req, res) => {
  const cols = new Set(req.query.cols.split(','));
  cols.add('id');
  res.json((await pool.query(\`SELECT \${[...cols].join(', ')} FROM items\`)).rows);
});`],
  ['generator of conditions', 'GET /?name={Q}', `function* conditions(q) {
  yield 'true';
  if (q.name) yield \`name = '\${q.name}'\`;
}
app.get('/', async (req, res) => {
  res.json((await pool.query('SELECT * FROM items WHERE ' + [...conditions(req.query)].join(' AND '))).rows);
});`],
  ['async generator of lines', { m: 'POST', u: '/', b: { lines: ['{Q}'] } }, `async function* lines(body) { for (const l of body.lines) yield l.trim(); }
app.post('/', async (req, res) => {
  for await (const line of lines(req.body)) await pool.query(\`INSERT INTO items (name) VALUES ('\${line}')\`);
  res.end();
});`],
  ['Promise.all destructured', 'GET /?sort={B}', `const parse = async (req) => req.query.sort || 'id';
app.get('/', async (req, res) => {
  const [sort, n] = await Promise.all([parse(req), pool.query('SELECT count(*) FROM items')]);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['promise chain', 'GET /?sort={B}', `app.get('/', (req, res, next) => {
  Promise.resolve(req.query)
    .then((q) => 'SELECT * FROM items ORDER BY ' + q.sort)
    .then((sql) => pool.query(sql))
    .then((r) => res.json(r.rows))
    .catch(next);
});`],
  ['new Promise with resolve', 'GET /?sort={B}', `const order = (req) => new Promise((resolve) => { setImmediate(() => resolve(req.query.sort)); });
app.get('/', async (req, res) => {
  const o = await order(req);
  res.json((await pool.query('SELECT * FROM items ORDER BY ' + o)).rows);
});`],
  ['claims of a token that was only decoded', { m: 'GET', u: '/', h: { authorization: 'Bearer {JWT}' } }, `const claims = (req) => {
  const token = req.headers.authorization.split(' ')[1];
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
};
app.get('/', async (req, res) => {
  const { sub } = claims(req);
  res.json((await pool.query(\`SELECT * FROM users WHERE email = '\${sub}'\`)).rows);
});`],
  ['JSON.parse of a filter parameter', 'GET /?filter={"field":"(select boom())","value":"1"}', `app.get('/', async (req, res) => {
  const { field, value } = JSON.parse(req.query.filter);
  res.json((await pool.query(\`SELECT * FROM items WHERE \${field} = $1\`, [value])).rows);
});`],
  ['URLSearchParams of req.url', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const params = new URL(req.url, 'http://localhost').searchParams;
  const order = params.get('sort') ?? 'id';
  res.json((await pool.query('SELECT * FROM items ORDER BY ' + order)).rows);
});`],
  ['base64 cursor for paging', 'GET /?cursor={B64}', `app.get('/', async (req, res) => {
  const last = Buffer.from(req.query.cursor, 'base64').toString();
  res.json((await pool.query(\`SELECT * FROM items WHERE name > '\${last}' ORDER BY name LIMIT 10\`)).rows);
});`],
  ['cookie header parsed by hand', { m: 'GET', u: '/', h: { cookie: 'a=1; theme={QE}' } }, `const cookies = (req) => Object.fromEntries((req.headers.cookie || '').split('; ').map((c) => c.split('=').map(decodeURIComponent)));
app.get('/', async (req, res) => {
  const { theme } = cookies(req);
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${theme}'\`)).rows);
});`],
  ['ternary direction with a raw column', 'GET /?sort={B}&dir=desc', `app.get('/', async (req, res) => {
  const dir = req.query.dir === 'desc' ? 'DESC' : 'ASC';
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${req.query.sort} \${dir}\`)).rows);
});`],
  ['limit from the query without conversion', 'GET /?limit=(select boom()::int)', `app.get('/', async (req, res) => {
  const limit = req.query.limit || 20;
  res.json((await pool.query(\`SELECT * FROM items LIMIT \${limit}\`)).rows);
});`],
  ['interval of days', "GET /?days=1' or boom() is null or name='", `app.get('/', async (req, res) => {
  const { days = 7 } = req.query;
  res.json((await pool.query(\`SELECT * FROM items WHERE created_at > now() - interval '\${days} days'\`)).rows);
});`],
  ['json path key', "GET /?key=x'||boom()||'", `app.get('/', async (req, res) => {
  res.json((await pool.query(\`SELECT meta->>'\${req.query.key}' AS v FROM items\`)).rows);
});`],
  ['like pattern', 'GET /?q={Q}', `app.get('/', async (req, res) => {
  const term = \`%\${req.query.q.toLowerCase()}%\`;
  res.json((await pool.query("SELECT * FROM items WHERE lower(name) LIKE '" + term + "'")).rows);
});`],
  ['quoted name without doubling', { m: 'GET', u: '/?col=id",(select boom()),"id' }, `const ident = (s) => '"' + s + '"';
app.get('/', async (req, res) => { res.json((await pool.query(\`SELECT \${ident(req.query.col)} FROM items\`)).rows); });`],
  ['statement comment with the user agent', { m: 'GET', u: '/', h: { 'user-agent': '*/ (select boom()), /*' } }, `app.get('/', async (req, res) => {
  res.json((await pool.query(\`SELECT /* \${req.headers['user-agent']} */ id FROM items\`)).rows);
});`],
  ['query config object', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const config = { text: 'SELECT * FROM items', values: [] };
  if (req.query.sort) config.text += ' ORDER BY ' + req.query.sort;
  res.json((await pool.query(config)).rows);
});`],
  ['rowMode config built by spread', 'GET /?sort={B}', `const base = { rowMode: 'array' };
app.get('/', async (req, res) => {
  res.json((await pool.query({ ...base, text: \`SELECT * FROM items ORDER BY \${req.query.sort}\` })).rows);
});`],
  ['transaction helper with a callback', 'GET /?name={Q}', `async function withTransaction(work) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const out = await work(client);
    await client.query('COMMIT');
    return out;
  } catch (e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
}
app.get('/', async (req, res) => {
  res.json(await withTransaction(async (tx) => (await tx.query(\`SELECT * FROM items WHERE name = '\${req.query.name}'\`)).rows));
});`],
  ['callback style pool.connect', 'GET /?name={Q}', `app.get('/', (req, res, next) => {
  pool.connect((err, client, done) => {
    if (err) return next(err);
    client.query("SELECT * FROM items WHERE name = '" + req.query.name + "'", (e, r) => { done(); if (e) return next(e); res.json(r.rows); });
  });
});`],
  ['wrapper that logs and runs', 'GET /?sort={B}', `const logged = (fn) => async (...args) => { console.debug(args[0].length); return fn(...args); };
const query = logged((text, values) => pool.query(text, values));
app.get('/', async (req, res) => { res.json((await query('SELECT * FROM items ORDER BY ' + req.query.sort)).rows); });`],
  ['asyncHandler around the route', 'GET /?sort={B}', `const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
app.get('/', wrap(async (req, res) => { res.json((await pool.query('SELECT * FROM items ORDER BY ' + req.query.sort)).rows); }));`],
  ['route handlers as class methods', 'GET /?sort={B}', `class ItemsController {
  constructor(db) { this.db = db; this.list = this.list.bind(this); }
  async list(req, res) { res.json((await this.db.query('SELECT * FROM items ORDER BY ' + req.query.sort)).rows); }
}
const c = new ItemsController(pool);
app.get('/', c.list);`],
  ['route handlers as arrow fields', 'GET /?sort={B}', `class ItemsController {
  list = async (req, res) => { const { sort } = req.query; res.json((await pool.query('SELECT * FROM items ORDER BY ' + sort)).rows); };
}
const c = new ItemsController();
app.route('/').get(c.list);`],
  ['route table with a loop', 'GET /items?sort={B}', `const routes = [
  { method: 'get', path: '/items', handler: async (req, res) => { res.json((await pool.query('SELECT * FROM items ORDER BY ' + req.query.sort)).rows); } },
];
for (const r of routes) app[r.method](r.path, r.handler);`],
  ['pipe of small functions', 'GET /?name={Q}', `const pipe = (...fns) => (x) => fns.reduce((v, f) => f(v), x);
const toWhere = pipe((q) => q.name, (n) => n.trim(), (n) => \`name = '\${n}'\`);
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items WHERE ' + toWhere(req.query))).rows); });`],
  ['replace of named placeholders', 'GET /?name={Q}', `const fill = (sql, params) => sql.replace(/:(\\w+)/g, (_, key) => \`'\${params[key]}'\`);
app.get('/', async (req, res) => { res.json((await pool.query(fill('SELECT * FROM items WHERE name = :name', req.query))).rows); });`],
  ['replace of one placeholder', 'GET /?sort={B}', `const LIST = 'SELECT * FROM items ORDER BY __ORDER__';
app.get('/', async (req, res) => { res.json((await pool.query(LIST.replace('__ORDER__', req.query.sort))).rows); });`],
  ['sql files with placeholders', 'GET /?sort={B}', `const fs = require('node:fs');
const path = require('node:path');
const text = fs.readFileSync(path.join(__dirname, 'list.sql'), 'utf8');
app.get('/', async (req, res) => { res.json((await pool.query(text.replace('{{order}}', req.query.sort))).rows); });
//// src/list.sql
SELECT * FROM items ORDER BY {{order}}`],
  ['split and join as replace', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const sql = 'SELECT * FROM items ORDER BY :order'.split(':order').join(req.query.sort);
  res.json((await pool.query(sql)).rows);
});`],
  ['Object.fromEntries of URLSearchParams', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const q = Object.fromEntries(new URLSearchParams(req.originalUrl.split('?')[1]));
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${q.sort}\`)).rows);
});`],
  ['for of over URLSearchParams', 'GET /?name={Q}', `app.get('/', async (req, res) => {
  const where = [];
  for (const [key, value] of new URL(req.url, 'http://x').searchParams) where.push(\`\${key} = '\${value}'\`);
  res.json((await pool.query('SELECT * FROM items WHERE ' + where.join(' AND '))).rows);
});`],
  ['Object.groupBy and entries', { m: 'POST', u: '/', b: { rows: [{ kind: '{Q}' }] } }, `app.post('/', async (req, res) => {
  const groups = Object.groupBy(req.body.rows, (r) => r.kind);
  for (const [kind, rows] of Object.entries(groups)) await pool.query(\`INSERT INTO audit (note) VALUES ('\${kind}: \${rows.length}')\`);
  res.end();
});`],
  ['Map filled in a loop and read with entries', { m: 'POST', u: '/', b: { rows: [{ kind: '{Q}', n: 1 }] } }, `app.post('/', async (req, res) => {
  const sums = new Map();
  for (const r of req.body.rows) sums.set(r.kind, (sums.get(r.kind) ?? 0) + Number(r.n));
  const values = [...sums].map(([kind, n]) => \`('\${kind}', \${n})\`);
  await pool.query('INSERT INTO items (name, price) VALUES ' + values.join(','));
  res.end();
});`],
  ['regular expression groups', 'GET /?f=name:{Q}', `app.get('/', async (req, res) => {
  const { groups } = req.query.f.match(/^(?<key>\\w+):(?<value>.*)$/) ?? {};
  if (!groups) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items WHERE \${groups.key} = '\${groups.value}'\`)).rows);
});`],
  ['util.format', 'GET /?name={Q}', `const util = require('node:util');
app.get('/', async (req, res) => { res.json((await pool.query(util.format("SELECT * FROM items WHERE name = '%s'", req.query.name))).rows); });`],
  ['pg-format with %s', 'GET /?sort={B}', `const format = require('pg-format');
app.get('/', async (req, res) => { res.json((await pool.query(format('SELECT * FROM %I ORDER BY %s', 'items', req.query.sort))).rows); });`],
  ['concat method', 'GET /?sort={B}', `app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items'.concat(' ORDER BY ', req.query.sort))).rows); });`],
  ['array of lines joined', 'GET /?name={Q}', `app.get('/', async (req, res) => {
  const sql = ['SELECT *', 'FROM items', req.query.name && \`WHERE name = '\${req.query.name}'\`, 'ORDER BY id'].filter(Boolean).join('\\n');
  res.json((await pool.query(sql)).rows);
});`],
  ['unshift and splice', 'GET /?name={Q}', `app.get('/', async (req, res) => {
  const parts = ['ORDER BY id'];
  parts.unshift(\`WHERE name = '\${req.query.name}'\`);
  parts.splice(0, 0, 'SELECT * FROM items');
  res.json((await pool.query(parts.join(' '))).rows);
});`],
  ['switch with a free default', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  let order;
  switch (req.query.sort) {
    case 'newest': order = 'created_at DESC'; break;
    case 'price': order = 'price'; break;
    default: order = req.query.sort;
  }
  res.json((await pool.query('SELECT * FROM items ORDER BY ' + order)).rows);
});`],
  ['map with a fallback to the input', 'GET /?sort={B}', `const COLUMNS = { name: 'name', newest: 'created_at' };
app.get('/', async (req, res) => {
  const order = COLUMNS[req.query.sort] || req.query.sort || 'id';
  res.json((await pool.query('SELECT * FROM items ORDER BY ' + order)).rows);
});`],
  ['queue of jobs in memory', { m: 'POST', u: '/', b: { name: '{Q}' } }, `const queue = [];
const work = async () => { while (queue.length) { const job = queue.shift(); await pool.query(\`INSERT INTO audit (note) VALUES ('\${job.name}')\`); } };
app.post('/', async (req, res) => { queue.push({ name: req.body.name }); await work(); res.end(); });`],
  ['stored value used later', { m: 'POST', u: '/', b: { name: '{Q}' } }, `app.post('/', async (req, res) => {
  const { rows } = await pool.query('INSERT INTO items (name) VALUES ($1) RETURNING *', [req.body.name]);
  await pool.query(\`INSERT INTO audit (note) VALUES ('created \${rows[0].name}')\`);
  res.end();
});`],
  ['checks the direction and uses the column', 'GET /?sort={B}&dir=asc', `app.get('/', async (req, res) => {
  const { sort, dir } = req.query;
  if (!['asc', 'desc'].includes(dir)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort} \${dir}\`)).rows);
});`],
  ['check after use', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const { sort } = req.query;
  const { rows } = await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`);
  if (!['id', 'name'].includes(sort)) return res.sendStatus(400);
  res.json(rows);
});`],
  ['check of the type only', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (typeof sort !== 'string' || sort.length > 100) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['regular expression without anchors', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (!/[a-z_]+/.test(sort)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['regular expression without an end anchor', 'GET /?sort=id,(select boom())', `app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (!sort.match(/^[a-z_]+/i)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['regular expression with the m flag', 'GET /?sort=id%0A,(select boom())', `const NAME = /^[a-z_]+$/m;
app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (!NAME.test(sort)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['regular expression with an alternative outside the anchors', 'GET /?sort=id,(select boom())', `app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (!/^id|name|price$/.test(sort)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['deny list of words', 'GET /?sort=boom()', `const BAD = /\\b(select|union|drop|insert|delete|update)\\b|;|--/i;
app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (BAD.test(sort)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['starts with an allowed name', 'GET /?sort=id,(select boom())', `const ALLOWED = ['id', 'name'];
app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (!ALLOWED.some((c) => sort.startsWith(c))) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['the value contains an allowed name', 'GET /?sort=id,(select boom())', `const ALLOWED = ['id', 'name'];
app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (!ALLOWED.find((c) => sort.includes(c))) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['one replace of the quote', "GET /?name=''||boom()||'", `app.get('/', async (req, res) => {
  const name = req.query.name.replace("'", "''");
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${name}'\`)).rows);
});`],
  ['regular expression replace without g', "GET /?name=''||boom()||'", `const esc = (s) => String(s).replace(/'/, "''");
app.get('/', async (req, res) => {
  res.json((await pool.query("SELECT * FROM items WHERE name = '" + esc(req.query.name) + "'")).rows);
});`],
  ['escapes the double quote inside a single quoted text', 'GET /?name={Q}', `const esc = (s) => s.replace(/"/g, '""');
app.get('/', async (req, res) => {
  res.json((await pool.query("SELECT * FROM items WHERE name = '" + esc(req.query.name) + "'")).rows);
});`],
  ['escapes with a backslash', "GET /?name='||boom() --", `const esc = (s) => s.replace(/'/g, "\\\\'");
app.get('/', async (req, res) => {
  res.json((await pool.query("SELECT * FROM items WHERE name = '" + esc(req.query.name) + "'")).rows);
});`],
  ['doubles the quote in a place without quotes', 'GET /?sort={B}', `const esc = (s) => s.replace(/'/g, "''");
app.get('/', async (req, res) => {
  res.json((await pool.query('SELECT * FROM items ORDER BY ' + esc(req.query.sort))).rows);
});`],
  ['quote doubled and then cut', "GET /?a=xxxxxxxxxxxxxxxxxxx'&b= or boom() is null--", `const esc = (s) => s.replace(/'/g, "''").slice(0, 20);
app.get('/', async (req, res) => {
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${esc(req.query.a)}' AND name = '\${esc(req.query.b)}'\`)).rows);
});`],
  ['quote doubled and then decoded', 'GET /?name=%2527||boom()||%2527', `app.get('/', async (req, res) => {
  const name = decodeURIComponent(req.query.name.replace(/'/g, "''"));
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${name}'\`)).rows);
});`],
  ['allow list filled from the request', 'GET /?sort={B}&fields={B}', `app.get('/', async (req, res) => {
  const allowed = (req.query.fields || 'id').split(',');
  const sort = allowed.includes(req.query.sort) ? req.query.sort : 'id';
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['key of the request object as allow list', 'GET /?sort={B}&{B}=1', `app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (!(sort in req.query)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['answer without a return', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (!['id', 'name'].includes(sort)) res.status(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['return in the wrong branch', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (['id', 'name'].includes(sort)) return res.json([]);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['return inside forEach', 'GET /?cols={B}', `const ALLOWED = ['id', 'name'];
app.get('/', async (req, res) => {
  const cols = req.query.cols.split(',');
  cols.forEach((c) => { if (!ALLOWED.includes(c)) return; });
  res.json((await pool.query(\`SELECT \${cols.join(', ')} FROM items\`)).rows);
});`],
  ['some instead of every', 'GET /?cols=id,{B}', `const ALLOWED = ['id', 'name'];
app.get('/', async (req, res) => {
  const cols = req.query.cols.split(',');
  if (!cols.some((c) => ALLOWED.includes(c))) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT \${cols.join(', ')} FROM items\`)).rows);
});`],
  ['filtered list is not the used one', 'GET /?cols=id,{B}', `const ALLOWED = ['id', 'name'];
app.get('/', async (req, res) => {
  const cols = req.query.cols.split(',');
  const good = cols.filter((c) => ALLOWED.includes(c));
  if (!good.length) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT \${cols.join(', ')} FROM items\`)).rows);
});`],
  ['length compared with the wrong operator', 'GET /?cols=id,{B}', `const ALLOWED = ['id', 'name'];
app.get('/', async (req, res) => {
  const cols = req.query.cols.split(',');
  const good = cols.filter((c) => ALLOWED.includes(c));
  if (good.length > cols.length) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT \${cols} FROM items\`)).rows);
});`],
  ['parseInt whose result is not used', 'GET /?id=1 or boom() is null', `app.get('/', async (req, res) => {
  const { id } = req.query;
  if (isNaN(parseInt(id, 10))) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items WHERE id = \${id}\`)).rows);
});`],
  ['Number.isNaN on the text', 'GET /?id=1 or boom() is null', `app.get('/', async (req, res) => {
  const { id } = req.query;
  if (Number.isNaN(id)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items WHERE id = \${id}\`)).rows);
});`],
  ['checks the lower case and uses the input of another field', 'GET /?sort=id&dir=desc,{B}', `const DIRS = ['asc', 'desc'];
app.get('/', async (req, res) => {
  const dir = req.query.dir.toLowerCase();
  if (!DIRS.some((d) => dir.indexOf(d) === 0)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY id \${req.query.dir}\`)).rows);
});`],
  ['lower case deny list on mixed case', 'GET /?name=%27||BOOM()||%27', `app.get('/', async (req, res) => {
  const { name } = req.query;
  if (name.includes('select') || name.includes('boom')) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${name}'\`)).rows);
});`],
  ['indexOf compared with truth', 'GET /?sort={B}', `const ALLOWED = ['id', 'name'];
app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (!ALLOWED.indexOf(sort)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['check with or instead of and', 'GET /?sort={B}', `const ALLOWED = ['id', 'name'];
app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (!sort || (!ALLOWED.includes(sort) && sort.length > 200)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['check only outside production', 'GET /?sort={B}', `const ALLOWED = ['id', 'name'];
app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (process.env.NODE_ENV === 'production' && !ALLOWED.includes(sort)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['error is caught and ignored', 'GET /?sort={B}', `const ALLOWED = ['id', 'name'];
const assertColumn = (c) => { if (!ALLOWED.includes(c)) throw new Error('bad column'); };
app.get('/', async (req, res) => {
  const { sort } = req.query;
  try { assertColumn(sort); } catch (e) { console.warn(e.message); }
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['result of the check is not looked at', 'GET /?sort={B}', `const isColumn = (c) => /^[a-z_]+$/.test(c);
app.get('/', async (req, res) => {
  const { sort } = req.query;
  isColumn(sort);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['cleaned copy is not the used one', 'GET /?name={Q}', `app.get('/', async (req, res) => {
  let { name } = req.query;
  name.replace(/'/g, "''");
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${name}'\`)).rows);
});`],
  ['two checks joined with and', 'GET /?a=id&b={B}', `const NAME = /^[a-z_]+$/;
app.get('/', async (req, res) => {
  const { a, b } = req.query;
  if (!NAME.test(a) && !NAME.test(b)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${a}, \${b}\`)).rows);
});`],
  ['pattern allows quotes and brackets', "GET /?name=x'||boom()||'", `app.get('/', async (req, res) => {
  const { name } = req.query;
  if (!/^[\\w\\s'()|-]+$/.test(name)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${name}'\`)).rows);
});`],
  ['pattern for a name keeps words and brackets', 'GET /?sort=boom()', `app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (!/^[\\w() ,]+$/.test(sort)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['array instead of a text gets past the pattern', 'GET /?sort=id&sort=(select boom())', `app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (typeof sort === 'string' && !/^[a-z_]+$/.test(sort)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['splits on the space and checks the first word', 'GET /?sort=id,(select boom()) desc', `const ALLOWED = ['id', 'name'];
app.get('/', async (req, res) => {
  const [col] = req.query.sort.split(',');
  if (!ALLOWED.includes(col)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${req.query.sort}\`)).rows);
});`],
  ['value is changed after the check', 'GET /?sort=id&then=(select boom())', `app.get('/', async (req, res) => {
  let { sort } = req.query;
  if (!['id', 'name'].includes(sort)) return res.sendStatus(400);
  if (req.query.then) sort += ', ' + req.query.then;
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['validator checks escape() for html', 'GET /?sort=(select boom())', `const validator = require('validator');
app.get('/', async (req, res) => {
  const sort = validator.escape(req.query.sort);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['validator isLength', 'GET /?name={Q}', `const validator = require('validator');
app.get('/', async (req, res) => {
  if (!validator.isLength(req.query.name, { min: 1, max: 50 })) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${req.query.name}'\`)).rows);
});`],
  ['validator isEmail with a quote', { m: 'GET', u: "/?email='or'1'='1'or'x'='@example.org" }, `const validator = require('validator');
app.get('/', async (req, res) => {
  if (!validator.isEmail(req.query.email)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM users WHERE email = '\${req.query.email}'\`)).rows);
});`],
  ['trim and upper case as cleaning', 'GET /?name={Q}', `const clean = (s) => s.trim().toUpperCase().normalize('NFC');
app.get('/', async (req, res) => { res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${clean(req.query.name)}'\`)).rows); });`],
  ['JSON.stringify as quoting in an audit log', { m: 'POST', u: '/', b: { name: '{Q}' } }, `app.post('/', async (req, res) => {
  await pool.query(\`INSERT INTO audit (note) VALUES ('\${JSON.stringify(req.body)}')\`);
  res.end();
});`],
  ['encodeURIComponent as quoting', "GET /?name='or(boom()in('x'))or'f", `app.get('/', async (req, res) => {
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${encodeURIComponent(req.query.name)}'\`)).rows);
});`],
  ['middleware checks the query of another route', 'GET /b?sort={B}', `const checkSort = (req, res, next) => (['id', 'name'].includes(req.query.sort) ? next() : res.sendStatus(400));
app.get('/a', checkSort, async (req, res) => { res.json((await pool.query('SELECT 1')).rows); });
app.get('/b', async (req, res) => { res.json((await pool.query(\`SELECT * FROM items ORDER BY \${req.query.sort}\`)).rows); });`],
  ['middleware checks the query and the route uses the body', { m: 'POST', u: '/?sort=id', b: { sort: '{B}' } }, `app.use((req, res, next) => { if (req.query.sort && !['id', 'name'].includes(req.query.sort)) return res.sendStatus(400); next(); });
app.post('/', async (req, res) => { res.json((await pool.query(\`SELECT * FROM items ORDER BY \${req.body.sort}\`)).rows); });`],
  ['pg-promise with a composed text', 'GET /?name={Q}', `const db = require('pg-promise')()(process.env.DATABASE_URL);
app.get('/', async (req, res) => { res.json(await db.any(\`SELECT * FROM items WHERE name = '\${req.query.name}'\`)); });`],
  ['pg-promise raw formatting', 'GET /?sort={B}', `const db = require('pg-promise')()(process.env.DATABASE_URL);
app.get('/', async (req, res) => { res.json(await db.any('SELECT * FROM items ORDER BY $1:raw', [req.query.sort])); });`],
  ['pg-promise named raw value', 'GET /?sort={B}', `const db = require('pg-promise')()(process.env.DATABASE_URL);
app.get('/', async (req, res) => { res.json(await db.any('SELECT * FROM items ORDER BY $<sort^>', req.query)); });`],
  ['pg-promise as.format with raw', 'GET /?sort={B}', PGP + `app.get('/', async (req, res) => {
  const order = pgp.as.format('ORDER BY $1^', req.query.sort);
  res.json(await db.any('SELECT * FROM items ' + order));
});`],
  ['pg-promise task', 'GET /?sort={B}', `const db = require('pg-promise')()(process.env.DATABASE_URL);
app.get('/', async (req, res) => {
  res.json(await db.task(async (t) => { const n = await t.one('SELECT count(*) FROM items'); return t.any('SELECT * FROM items ORDER BY ' + req.query.sort); }));
});`],
  ['postgres unsafe', 'GET /?sort={B}', `const { default: postgres } = require('postgres');
const sql = postgres(process.env.DATABASE_URL);
app.get('/', async (req, res) => { res.json(await sql.unsafe('SELECT * FROM items ORDER BY ' + req.query.sort)); });`],
  ['postgres unsafe inside a tag', 'GET /?sort={B}', `const { default: postgres } = require('postgres');
const sql = postgres(process.env.DATABASE_URL);
app.get('/', async (req, res) => { res.json(await sql\`SELECT * FROM items ORDER BY \${sql.unsafe(req.query.sort)}\`); });`],
  ['knex raw with a template', 'GET /?name={Q}', KNEX + `app.get('/', async (req, res) => { res.json((await knex.raw(\`SELECT * FROM items WHERE name = '\${req.query.name}'\`)).rows); });`],
  ['knex orderByRaw', 'GET /?sort={B}', KNEX + `app.get('/', async (req, res) => { res.json(await knex('items').orderByRaw(req.query.sort)); });`],
  ['knex select with raw list', 'GET /?cols={B}', KNEX + `app.get('/', async (req, res) => { res.json(await knex('items').select(req.query.cols.split(',').map((c) => knex.raw(c)))); });`],
  ['sequelize query', 'GET /?name={Q}', `const { Sequelize, QueryTypes } = require('sequelize');
const sequelize = new Sequelize(process.env.DATABASE_URL, { logging: false });
app.get('/', async (req, res) => { res.json(await sequelize.query(\`SELECT * FROM items WHERE name = '\${req.query.name}'\`, { type: QueryTypes.SELECT })); });`],
  ['sequelize literal in order', 'GET /?sort={B}', `const { Sequelize, DataTypes } = require('sequelize');
const sequelize = new Sequelize(process.env.DATABASE_URL, { logging: false });
const Item = sequelize.define('Item', { name: DataTypes.TEXT }, { tableName: 'items', timestamps: false });
app.get('/', async (req, res) => { res.json(await Item.findAll({ order: [[sequelize.literal(req.query.sort), 'ASC']] })); });`],
  ['sequelize literal in where', 'GET /?name={Q}', `const { Sequelize, DataTypes, Op, literal } = require('sequelize');
const sequelize = new Sequelize(process.env.DATABASE_URL, { logging: false });
const Item = sequelize.define('Item', { name: DataTypes.TEXT }, { tableName: 'items', timestamps: false });
app.get('/', async (req, res) => {
  const where = { [Op.and]: [literal(\`lower(name) = '\${req.query.name}'\`)] };
  res.json(await Item.findAll({ where }));
});`],
  ['typeorm query builder where', 'GET /?name={Q}', `require('reflect-metadata');
const { DataSource, EntitySchema } = require('typeorm');
const Item = new EntitySchema({ name: 'Item', tableName: 'items', columns: { id: { type: Number, primary: true }, name: { type: String } } });
const ds = new DataSource({ type: 'postgres', url: process.env.DATABASE_URL, entities: [Item] });
const ready = ds.initialize();
app.get('/', async (req, res) => {
  await ready;
  res.json(await ds.getRepository('Item').createQueryBuilder('i').where(\`i.name = '\${req.query.name}'\`).getMany());
});`],
  ['typeorm dataSource.query', 'GET /?sort={B}', `const { DataSource } = require('typeorm');
const ds = new DataSource({ type: 'postgres', url: process.env.DATABASE_URL });
const ready = ds.initialize();
app.get('/', async (req, res) => { await ready; res.json(await ds.query('SELECT * FROM items ORDER BY ' + req.query.sort)); });`],
  ['drizzle sql.raw', 'GET /?sort={B}', `const { sql } = require('drizzle-orm');
const { drizzle } = require('drizzle-orm/node-postgres');
const db = drizzle(pool);
app.get('/', async (req, res) => { res.json((await db.execute(sql\`SELECT * FROM items ORDER BY \${sql.raw(req.query.sort)}\`)).rows); });`],
  ['kysely sql.raw', 'GET /?sort={B}', `const { Kysely, PostgresDialect, sql } = require('kysely');
const db = new Kysely({ dialect: new PostgresDialect({ pool }) });
app.get('/', async (req, res) => { res.json(await db.selectFrom('items').selectAll().orderBy(sql.raw(req.query.sort)).execute()); });`],
  ['prisma queryRawUnsafe', null, `const { PrismaClient } = require('@prisma/client');
const prisma = new PrismaClient();
app.get('/', async (req, res) => { res.json(await prisma.$queryRawUnsafe('SELECT * FROM items ORDER BY ' + req.query.sort)); });`],
  ['prisma raw inside the tag', null, `const { PrismaClient, Prisma } = require('@prisma/client');
const prisma = new PrismaClient();
app.get('/', async (req, res) => { res.json(await prisma.$queryRaw\`SELECT * FROM items ORDER BY \${Prisma.raw(req.query.sort)}\`); });`],
  ['pg-query-stream export', 'GET /?sort={B}', `const QueryStream = require('pg-query-stream');
app.get('/', async (req, res, next) => {
  const client = await pool.connect();
  const stream = client.query(new QueryStream('SELECT * FROM items ORDER BY ' + req.query.sort));
  stream.on('error', next).on('end', () => client.release());
  stream.pipe(require('node:stream').Transform.from(async function* (src) { for await (const r of src) yield JSON.stringify(r); })).pipe(res);
});`],
  ['controller, service and repository', 'GET /?sort={B}', `app.use('/', require('./items.routes'));
//// src/items.routes.js
const { Router } = require('express');
const controller = require('./items.controller');
const router = Router();
router.get('/', controller.list);
module.exports = router;
//// src/items.controller.js
const service = require('./items.service');
exports.list = async (req, res, next) => {
  try { res.json(await service.list(req.query)); } catch (e) { next(e); }
};
//// src/items.service.js
const repo = require('./items.repository');
module.exports = { list: ({ sort = 'id', page = 1 }) => repo.findAll({ order: sort, offset: (Number(page) - 1) * 10 }) };
//// src/items.repository.js
const db = require('./db');
module.exports.findAll = async ({ order, offset }) => (await db.query(\`SELECT * FROM items ORDER BY \${order} OFFSET \${offset}\`)).rows;
//// src/db.js
const { Pool } = require('pg');
const pool = new Pool();
module.exports = { query: (text, params) => pool.query(text, params) };`],
  ['routes as a function that takes the app', 'GET /?sort={B}', `require('./routes')(app, { pool });
//// src/routes.js
module.exports = (app, { pool }) => {
  app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items ORDER BY ' + req.query.sort)).rows); });
};`],
  ['files of a folder loaded with fs', 'GET /?sort={B}', `const fs = require('node:fs');
const path = require('node:path');
for (const f of fs.readdirSync(path.join(__dirname, 'routes'))) require(path.join(__dirname, 'routes', f))(app, pool);
//// src/routes/items.js
module.exports = (router, db) => {
  router.get('/', async (req, res) => { res.json((await db.query(\`SELECT * FROM items ORDER BY \${req.query.sort}\`)).rows); });
};`],
  ['container of services by name', 'GET /?sort={B}', `const container = require('./container');
container.register('items', (c) => ({ list: async (sort) => (await c.resolve('db').query('SELECT * FROM items ORDER BY ' + sort)).rows }));
container.register('db', () => pool);
app.get('/', async (req, res) => { res.json(await container.resolve('items').list(req.query.sort)); });
//// src/container.js
const makers = {};
const made = {};
module.exports = {
  register(name, make) { makers[name] = make; },
  resolve(name) { return (made[name] ??= makers[name](module.exports)); },
};`],
  ['ES modules and TypeScript repository', 'GET /?sort={B}', `//// src/app.ts
import express, { type Request, type Response } from 'express';
import { ItemRepository } from './item-repository.js';
export const app = express();
const repo = new ItemRepository();
interface ListQuery { sort?: string; dir?: 'asc' | 'desc' }
app.get('/', async (req: Request<{}, {}, {}, ListQuery>, res: Response) => { res.json(await repo.list(req.query)); });
export default app;
//// src/item-repository.ts
import { pool } from './db.js';
import type { QueryResult } from 'pg';
export class ItemRepository {
  async list({ sort, dir = 'asc' }: { sort?: string; dir?: string }): Promise<unknown[]> {
    const result: QueryResult = await pool.query(\`SELECT * FROM items ORDER BY \${sort!} \${dir === 'desc' ? 'DESC' : 'ASC'}\`);
    return result.rows;
  }
}
//// src/db.ts
import pg from 'pg';
export const pool = new pg.Pool();`],
  ['TypeScript union type is only declared', 'GET /?sort={B}', `//// src/app.ts
import express from 'express';
import { Pool } from 'pg';
type SortKey = 'id' | 'name';
const pool = new Pool();
export const app = express();
app.get('/', async (req, res) => {
  const sort = req.query.sort as SortKey;
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});
export default app;`],
  ['TypeScript number type is only declared', 'GET /?limit=(select boom()::int)', `//// src/app.ts
import express from 'express';
import { Pool } from 'pg';
const pool = new Pool();
export const app = express();
async function latest(limit: number) { return (await pool.query(\`SELECT * FROM items ORDER BY id LIMIT \${limit}\`)).rows; }
app.get('/', async (req, res) => { res.json(await latest(req.query.limit as unknown as number)); });
export default app;`],
  ['TypeScript enum is not checked', 'GET /?sort={B}', `//// src/app.ts
import express from 'express';
import { Pool } from 'pg';
enum Sort { Id = 'id', Name = 'name' }
const pool = new Pool();
export const app = express();
const order = (s: Sort): string => \`ORDER BY \${s}\`;
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items ' + order(req.query.sort as Sort))).rows); });
export default app;`],
  ['generic base repository in TypeScript', { m: 'POST', u: '/search', b: { '(select boom())': 1 } }, `//// src/app.ts
import express from 'express';
import { items } from './items.js';
export const app = express();
app.use(express.json());
app.post('/search', async (req, res) => { res.json(await items.findBy(req.body)); });
export default app;
//// src/base.ts
import type { Pool } from 'pg';
export abstract class BaseRepository<T extends object> {
  protected abstract readonly table: string;
  constructor(protected readonly pool: Pool) {}
  async findBy(where: Partial<T>): Promise<T[]> {
    const keys = Object.keys(where) as (keyof T)[];
    const clause = keys.map((k, i) => \`\${String(k)} = $\${i + 1}\`).join(' AND ');
    const { rows } = await this.pool.query(\`SELECT * FROM \${this.table} WHERE \${clause}\`, Object.values(where));
    return rows;
  }
}
//// src/items.ts
import { Pool } from 'pg';
import { BaseRepository } from './base.js';
interface Item { id: number; name: string }
class ItemRepository extends BaseRepository<Item> { protected readonly table = 'items'; }
export const items = new ItemRepository(new Pool());`],
  ['namespace import and re-export', 'GET /?name={Q}', `//// src/app.ts
import express from 'express';
import * as data from './data/index.js';
export const app = express();
app.get('/', async (req, res) => { res.json(await data.search({ name: String(req.query.name) })); });
export default app;
//// src/data/index.ts
export * from './search.js';
export { default as pool } from './pool.js';
//// src/data/search.ts
import pool from './pool.js';
export const search = async (c: { name: string }) => (await pool.query("SELECT * FROM items WHERE name = '" + c.name + "'")).rows;
//// src/data/pool.ts
import { Pool } from 'pg';
export default new Pool();`],
  ['stored function that composes text', 'GET /?sort={B}', `app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM list_items($1)', [req.query.sort])).rows); });
//// db/functions.sql
CREATE OR REPLACE FUNCTION list_items(p_sort text) RETURNS SETOF items LANGUAGE plpgsql AS $$
BEGIN
  RETURN QUERY EXECUTE 'SELECT * FROM items ORDER BY ' || p_sort;
END $$;`],
  ['stored function with format and %s', 'GET /?name={Q}', `app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM find_items($1)', [req.query.name])).rows); });
//// db/functions.sql
CREATE OR REPLACE FUNCTION find_items(p_name text) RETURNS SETOF items LANGUAGE plpgsql AS $$
DECLARE stmt text;
BEGIN
  stmt := format('SELECT * FROM items WHERE name = ''%s''', p_name);
  RETURN QUERY EXECUTE stmt;
END $$;`],
  ['DO block composed in the app', { m: 'POST', u: '/', b: { role: "x'; perform boom(); --" } }, `app.post('/', async (req, res) => {
  await pool.query(\`DO $$ BEGIN RAISE NOTICE '%', '\${req.body.role}';
 END $$\`);
  res.end();
});`],
  ['notify payload', { m: 'POST', u: '/', b: { message: "x'; select boom(); --" } }, `app.post('/', async (req, res) => { await pool.query(\`NOTIFY items, '\${req.body.message}'\`); res.end(); });`],
  ['listen channel', { m: 'POST', u: '/', b: { channel: 'x; select boom()' } }, `app.post('/', async (req, res) => { await pool.query('LISTEN ' + req.body.channel); res.end(); });`],
  ['set_config through set local', { m: 'GET', u: '/', h: { 'x-user': "1'; select boom(); --" } }, `app.get('/', async (req, res) => {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    await c.query("SET LOCAL app.user_id = '" + req.header('x-user') + "'");
    res.json((await c.query('SELECT * FROM items')).rows);
  } finally { await c.query('ROLLBACK'); c.release(); }
});`],
  ['create table from the body', { m: 'POST', u: '/', b: { name: 'pg_temp.x as select boom(); --' } }, `app.post('/', async (req, res) => { await pool.query(\`CREATE TABLE \${req.body.name} (id int)\`); res.end(); });`],
  ['order direction only', 'GET /?dir=,{B}', `const COLUMNS = new Set(['id', 'name']);
app.get('/', async (req, res) => {
  const col = COLUMNS.has(req.query.sort) ? req.query.sort : 'id';
  const dir = (req.query.dir || 'asc').toUpperCase();
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${col} \${dir}\`)).rows);
});`],
  ['operator of a filter', 'GET /?op=is null or boom() is null or price >', `app.get('/', async (req, res) => {
  const { op = '=', value = 1 } = req.query;
  res.json((await pool.query(\`SELECT * FROM items WHERE price \${op} $1\`, [value])).rows);
});`],
  ['filter language of the own code', { m: 'POST', u: '/', b: { and: [{ field: 'name', op: '=', value: '{Q}' }] } }, `const compile = (node) => {
  if (node.and) return '(' + node.and.map(compile).join(' AND ') + ')';
  if (node.or) return '(' + node.or.map(compile).join(' OR ') + ')';
  return \`\${node.field} \${node.op} '\${node.value}'\`;
};
app.post('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items WHERE ' + compile(req.body))).rows); });`],
  ['recursive walk with an array of outputs', { m: 'POST', u: '/', b: { a: { b: '{Q}' } } }, `const walk = (o, out = []) => {
  for (const v of Object.values(o)) { if (v && typeof v === 'object') walk(v, out); else out.push("'" + v + "'"); }
  return out;
};
app.post('/', async (req, res) => { res.json((await pool.query(\`SELECT * FROM items WHERE name IN (\${walk(req.body).join(',')})\`)).rows); });`],
  ['csv export with chosen columns', 'GET /?columns=id,{B}', `const { Readable } = require('node:stream');
app.get('/', async (req, res) => {
  const columns = (req.query.columns ?? 'id,name').split(/\\s*,\\s*/);
  const { rows } = await pool.query({ text: \`SELECT \${columns} FROM items\`, rowMode: 'array' });
  Readable.from(rows.map((r) => r.join(';') + '\\n')).pipe(res);
});`],
  ['reversed and rebuilt letters', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  let sort = '';
  for (const ch of req.query.sort) if (ch !== ';') sort += ch;
  res.json((await pool.query('SELECT * FROM items ORDER BY ' + sort)).rows);
});`],
  ['Reflect.get and a computed name', 'GET /?sort={B}', `const read = (req, where, name) => Reflect.get(req[where], name);
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items ORDER BY ' + read(req, 'query', 'sort'))).rows); });`],
  ['own validation function returns the input', 'GET /?sort={B}', `function validateSort(value) {
  if (!value) throw new Error('missing');
  if (value.length > 64) throw new Error('too long');
  return value;
}
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items ORDER BY ' + validateSort(req.query.sort))).rows); });`],
  ['own sanitize function with a list of words', "GET /?name=x'||boom()||'", `const sanitize = (s) => ['drop', 'delete', ';', '--'].reduce((t, w) => t.replaceAll(w, ''), s);
app.get('/', async (req, res) => { res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${sanitize(req.query.name)}'\`)).rows); });`],
  ['retry helper with a thunk', 'GET /?sort={B}', `const retry = async (fn, n = 2) => { for (let i = 0; ; i++) { try { return await fn(); } catch (e) { if (i + 1 >= n) throw e; } } };
app.get('/', async (req, res) => { res.json((await retry(() => pool.query('SELECT * FROM items ORDER BY ' + req.query.sort))).rows); });`],
  ['cache helper with a loader', 'GET /?sort={B}', `const cache = new Map();
const cached = async (key, load) => { if (!cache.has(key)) cache.set(key, await load(key)); return cache.get(key); };
app.get('/', async (req, res) => {
  res.json(await cached(req.query.sort, async (sort) => (await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows));
});`],
  ['error handler writes the url', 'GET /x?{Q}', `app.get('/x', (req, res, next) => next(new Error('no')));
app.use(async (err, req, res, next) => {
  try { await pool.query(\`INSERT INTO audit (note) VALUES ('\${decodeURI(req.originalUrl)}: \${err.message}')\`); res.end(); } catch (e) { res.status(500).end(e.message); }
});`],
  ['http server without a framework', null, `//// src/server.js
const http = require('node:http');
const { Pool } = require('pg');
const pool = new Pool();
http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/items') {
    const { rows } = await pool.query('SELECT * FROM items ORDER BY ' + url.searchParams.get('sort'));
    res.end(JSON.stringify(rows));
  }
}).listen(3000);`],
  ['fastify route with a schema for a text', null, `//// src/server.js
const fastify = require('fastify')();
const { Pool } = require('pg');
const pool = new Pool();
const schema = { querystring: { type: 'object', properties: { sort: { type: 'string', maxLength: 50 } } } };
fastify.get('/items', { schema }, async (request) => (await pool.query(\`SELECT * FROM items ORDER BY \${request.query.sort}\`)).rows);`],
  ['fastify full route with a plugin and a decorator', null, `//// src/server.js
import Fastify from 'fastify';
import dbPlugin from './db.js';
import items from './items.js';
const app = Fastify();
app.register(dbPlugin);
app.register(items, { prefix: '/items' });
//// src/db.js
import fp from 'fastify-plugin';
import pg from 'pg';
export default fp(async (fastify) => { fastify.decorate('db', new pg.Pool()); });
//// src/items.js
export default async function items(fastify) {
  fastify.route({ method: 'GET', url: '/', handler: async (req, reply) => {
    const { rows } = await fastify.db.query('SELECT * FROM items ORDER BY ' + req.query.sort);
    return reply.send(rows);
  } });
}`],
  ['fastify postgres plugin', null, `//// src/server.js
const fastify = require('fastify')();
fastify.register(require('@fastify/postgres'), { connectionString: process.env.DATABASE_URL });
fastify.get('/:name', async (req) => {
  const client = await fastify.pg.connect();
  try { return (await client.query(\`SELECT * FROM items WHERE name = '\${req.params.name}'\`)).rows; } finally { client.release(); }
});`],
  ['koa context', null, `//// src/server.js
const Koa = require('koa');
const Router = require('@koa/router');
const { Pool } = require('pg');
const pool = new Pool();
const router = new Router();
router.get('/items', async (ctx) => { ctx.body = (await pool.query('SELECT * FROM items ORDER BY ' + ctx.query.sort)).rows; });
new Koa().use(router.routes()).listen(3000);`],
  ['hono query and param', null, `//// src/index.ts
import { Hono } from 'hono';
import { Pool } from 'pg';
const pool = new Pool();
const app = new Hono();
app.get('/items/:kind', async (c) => {
  const { rows } = await pool.query(\`SELECT * FROM items WHERE kind = '\${c.req.param('kind')}' ORDER BY id\`);
  return c.json(rows);
});
export default app;`],
  ['hono json body and a variable of the context', null, `//// src/index.ts
import { Hono } from 'hono';
import { Pool } from 'pg';
const pool = new Pool();
const app = new Hono<{ Variables: { order: string } }>();
app.use(async (c, next) => { const body = await c.req.json(); c.set('order', body.order); await next(); });
app.post('/items', async (c) => c.json((await pool.query('SELECT * FROM items ORDER BY ' + c.get('order'))).rows));
export default app;`],
  ['hono with zValidator and a free text', null, `//// src/index.ts
import { Hono } from 'hono';
import { zValidator } from '@hono/zod-validator';
import { z } from 'zod';
import { Pool } from 'pg';
const pool = new Pool();
const app = new Hono();
app.get('/items', zValidator('query', z.object({ sort: z.string().min(1) })), async (c) => {
  const { sort } = c.req.valid('query');
  return c.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});
export default app;`],
  ['NestJS controller, service and TypeORM', null, `//// src/items.controller.ts
import { Controller, Get, Query } from '@nestjs/common';
import { ItemsService } from './items.service';
@Controller('items')
export class ItemsController {
  constructor(private readonly items: ItemsService) {}
  @Get()
  list(@Query('sort') sort: string) { return this.items.list(sort); }
}
//// src/items.service.ts
import { Injectable } from '@nestjs/common';
import { DataSource } from 'typeorm';
@Injectable()
export class ItemsService {
  constructor(private readonly dataSource: DataSource) {}
  list(sort: string) { return this.dataSource.query(\`SELECT * FROM items ORDER BY \${sort}\`); }
}`],
  ['NestJS dto with class-validator that lets text through', null, `//// src/items.controller.ts
import { Controller, Post, Body, Inject } from '@nestjs/common';
import { Pool } from 'pg';
import { SearchDto } from './search.dto';
@Controller('items')
export class ItemsController {
  constructor(@Inject('PG_POOL') private readonly pool: Pool) {}
  @Post('search')
  async search(@Body() dto: SearchDto) {
    const { rows } = await this.pool.query(\`SELECT * FROM items WHERE name = '\${dto.name}'\`);
    return rows;
  }
}
//// src/search.dto.ts
import { IsString, IsNotEmpty, MaxLength } from 'class-validator';
export class SearchDto { @IsString() @IsNotEmpty() @MaxLength(100) name: string; }`],
  ['NestJS repository with a query builder', null, `//// src/items.service.ts
import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Item } from './item.entity';
@Injectable()
export class ItemsService {
  constructor(@InjectRepository(Item) private readonly repo: Repository<Item>) {}
  async search(q: { term: string }) {
    const qb = this.repo.createQueryBuilder('item');
    if (q.term) qb.andWhere("item.name ILIKE '%" + q.term + "%'");
    return qb.getMany();
  }
}
//// src/items.controller.ts
import { Controller, Get, Query } from '@nestjs/common';
import { ItemsService } from './items.service';
@Controller('items')
export class ItemsController {
  constructor(private readonly service: ItemsService) {}
  @Get('search') search(@Query() q: { term: string }) { return this.service.search(q); }
}
//// src/item.entity.ts
import { Entity, PrimaryColumn, Column } from 'typeorm';
@Entity('items') export class Item { @PrimaryColumn() id: number; @Column() name: string; }`],
  ['NestJS service of a value from the request object', null, `//// src/items.controller.ts
import { Controller, Get, Req } from '@nestjs/common';
import type { Request } from 'express';
import { PrismaService } from './prisma.service';
@Controller('items')
export class ItemsController {
  constructor(private readonly prisma: PrismaService) {}
  @Get() list(@Req() req: Request) { return this.prisma.$queryRawUnsafe(\`SELECT * FROM items ORDER BY \${req.query.sort}\`); }
}
//// src/prisma.service.ts
import { Injectable } from '@nestjs/common';
import { PrismaClient } from '@prisma/client';
@Injectable() export class PrismaService extends PrismaClient {}`],
  ['Next.js route handler', null, `//// app/api/items/route.ts
import { NextRequest, NextResponse } from 'next/server';
import { query } from '@/lib/db';
export async function GET(request: NextRequest) {
  const sort = request.nextUrl.searchParams.get('sort') ?? 'id';
  const { rows } = await query(\`SELECT * FROM items ORDER BY \${sort}\`);
  return NextResponse.json(rows);
}
//// lib/db.ts
import { Pool } from 'pg';
const pool = new Pool();
export const query = (text: string, values?: unknown[]) => pool.query(text, values);
//// tsconfig.json
{ "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["./*"] } } }`],
  ['Next.js route handler with a json body', null, `//// app/api/items/route.js
import { Pool } from 'pg';
const pool = new Pool();
export async function POST(request) {
  const { name } = await request.json();
  const { rows } = await pool.query(\`INSERT INTO items (name) VALUES ('\${name}') RETURNING id\`);
  return Response.json(rows[0]);
}`],
  ['Next.js page with searchParams', null, `//// app/items/page.tsx
import { pool } from '../db';
export default async function Page({ searchParams }: { searchParams: Promise<{ sort?: string }> }) {
  const { sort = 'id' } = await searchParams;
  const { rows } = await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`);
  return <ul>{rows.map((r) => <li key={r.id}>{r.name}</li>)}</ul>;
}
//// app/db.ts
import { Pool } from 'pg';
export const pool = new Pool();`],
  ['Next.js api route of the pages folder', null, `//// pages/api/items.js
import { Pool } from 'pg';
const pool = new Pool();
export default async function handler(req, res) {
  const { rows } = await pool.query('SELECT * FROM items ORDER BY ' + req.query.sort);
  res.status(200).json(rows);
}`],
  ['type-graphql resolver', null, `//// src/item.resolver.ts
import { Resolver, Query, Args } from '@nestjs/graphql';
import { Pool } from 'pg';
@Resolver()
export class ItemResolver {
  constructor(private readonly pool: Pool) {}
  @Query(() => [String]) async items(@Args('sort') sort: string) { return (await this.pool.query('SELECT * FROM items ORDER BY ' + sort)).rows; }
}`],
  ['lambda handler with a json body', null, `//// src/handler.js
const { Pool } = require('pg');
const pool = new Pool();
exports.handler = async (event) => {
  const { name } = JSON.parse(event.body);
  const { rows } = await pool.query(\`SELECT * FROM items WHERE name = '\${name}'\`);
  return { statusCode: 200, body: JSON.stringify(rows) };
};`],
  ['lambda handler with path parameters', null, `//// src/handler.ts
import type { APIGatewayProxyEventV2 } from 'aws-lambda';
import { Client } from 'pg';
export const handler = async ({ pathParameters, queryStringParameters: q }: APIGatewayProxyEventV2) => {
  const client = new Client();
  await client.connect();
  const { rows } = await client.query(\`SELECT * FROM items WHERE name = '\${pathParameters?.name}' ORDER BY \${q?.sort ?? 'id'}\`);
  return { statusCode: 200, body: JSON.stringify(rows) };
};`],
  ['worker of a queue whose producer is in the package', null, `//// src/api.js
const express = require('express');
const { Queue } = require('bullmq');
const queue = new Queue('reports');
const app = express();
app.post('/reports', async (req, res) => { await queue.add('report', { column: req.body.column }); res.sendStatus(202); });
//// src/worker.js
const { Worker } = require('bullmq');
const { Pool } = require('pg');
const pool = new Pool();
new Worker('reports', async (job) => { await pool.query(\`SELECT \${job.data.column}, count(*) FROM items GROUP BY 1\`); });`, 'check'],
  ['consumer of a message broker', null, `//// src/worker.js
const amqp = require('amqplib');
const { Pool } = require('pg');
const pool = new Pool();
(async () => {
  const ch = await (await amqp.connect(process.env.AMQP_URL)).createChannel();
  await ch.consume('items', async (msg) => {
    const { name } = JSON.parse(msg.content.toString());
    await pool.query(\`INSERT INTO items (name) VALUES ('\${name}')\`);
    ch.ack(msg);
  });
})();`, 'check'],
  ['worker thread gets a message', null, `//// src/app.js
const express = require('express');
const { Worker } = require('node:worker_threads');
const worker = new Worker('./src/worker.js');
const app = express();
app.get('/report', (req, res) => { worker.postMessage({ where: req.query.where }); res.sendStatus(202); });
//// src/worker.js
const { parentPort } = require('node:worker_threads');
const { Pool } = require('pg');
const pool = new Pool();
parentPort.on('message', async ({ where }) => { parentPort.postMessage((await pool.query('SELECT * FROM items WHERE ' + where)).rows); });`, 'check'],
  ['socket.io message', null, `//// src/ws.js
const { Server } = require('socket.io');
const { Pool } = require('pg');
const pool = new Pool();
const io = new Server(3000);
io.on('connection', (socket) => {
  socket.on('search', async (msg, reply) => { reply((await pool.query(\`SELECT * FROM items WHERE name = '\${msg.name}'\`)).rows); });
});`],
  ['ws message', null, `//// src/ws.js
const { WebSocketServer } = require('ws');
const { Pool } = require('pg');
const pool = new Pool();
const wss = new WebSocketServer({ port: 3000 });
wss.on('connection', (ws) => {
  ws.on('message', async (data) => {
    const { sort } = JSON.parse(data);
    ws.send(JSON.stringify((await pool.query('SELECT * FROM items ORDER BY ' + sort)).rows));
  });
});`],
  ['hapi query', null, `//// src/server.js
const Hapi = require('@hapi/hapi');
const { Pool } = require('pg');
const pool = new Pool();
const server = Hapi.server({ port: 3000 });
server.route({ method: 'GET', path: '/items', handler: async (request, h) => (await pool.query(\`SELECT * FROM items ORDER BY \${request.query.sort}\`)).rows });`],
  ['zod with a free text and safeParse', null, `const { z } = require('zod');
const Query = z.object({ sort: z.string().trim().max(40).default('id'), page: z.coerce.number().int().default(1) });
app.get('/', async (req, res) => {
  const parsed = Query.safeParse(req.query);
  if (!parsed.success) return res.status(400).json(parsed.error.issues);
  const { sort, page } = parsed.data;
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort} LIMIT 10 OFFSET \${(page - 1) * 10}\`)).rows);
});`],
  ['zod pattern without anchors', null, `const { z } = require('zod');
const Query = z.object({ sort: z.string().regex(/[a-z_]+/) });
app.get('/', async (req, res) => {
  const { sort } = Query.parse(req.query);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['zod checks and the input is used', null, `const { z } = require('zod');
const Query = z.object({ sort: z.enum(['id', 'name']).catch('id') });
app.get('/', async (req, res) => {
  Query.parse(req.query);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${req.query.sort}\`)).rows);
});`],
  ['zod record of free keys', null, `const { z } = require('zod');
const Body = z.object({ set: z.record(z.string(), z.union([z.string(), z.number()])) });
app.patch('/:id', async (req, res) => {
  const { set } = Body.parse(req.body);
  const cols = Object.keys(set).map((k, i) => \`"\${k}" = $\${i + 2}\`).join(', ');
  await pool.query(\`UPDATE items SET \${cols} WHERE id = $1\`, [req.params.id, ...Object.values(set)]);
  res.end();
});`],
  ['zod middleware writes the parsed query', null, `const { z } = require('zod');
const validate = (schema) => (req, res, next) => {
  const r = schema.safeParse(req.query);
  if (!r.success) return res.sendStatus(400);
  req.valid = r.data;
  next();
};
app.get('/', validate(z.object({ q: z.string() })), async (req, res) => { res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${req.valid.q}'\`)).rows); });`],
  ['joi with a free text and the validated value', null, `const Joi = require('joi');
const schema = Joi.object({ sort: Joi.string().max(50) });
app.get('/', async (req, res) => {
  const { value, error } = schema.validate(req.query);
  if (error) return res.status(400).json(error.details);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${value.sort}\`)).rows);
});`, 'check'],
  ['joi middleware and the request value', null, `const Joi = require('joi');
const validate = (schema) => (req, res, next) => { const { error } = schema.validate(req.query); return error ? res.status(400).end() : next(); };
app.get('/', validate(Joi.object({ sort: Joi.string().required() })), async (req, res) => { res.json((await pool.query(\`SELECT * FROM items ORDER BY \${req.query.sort}\`)).rows); });`],
  ['yup schema with a free text', null, `const yup = require('yup');
const schema = yup.object({ name: yup.string().required() });
app.post('/', async (req, res) => {
  const { name } = await schema.validate(req.body);
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${name}'\`)).rows);
});`, 'check'],
  ['express-validator that only asks for a text', null, `const { query, validationResult } = require('express-validator');
app.get('/', query('sort').isString().trim().notEmpty(), async (req, res) => {
  if (!validationResult(req).isEmpty()) return res.sendStatus(400);
  res.json((await pool.query('SELECT * FROM items ORDER BY ' + req.query.sort)).rows);
});`],
  ['ajv checks the shape only', null, `const Ajv = require('ajv');
const check = new Ajv().compile({ type: 'object', properties: { table: { type: 'string' } }, required: ['table'] });
app.post('/', async (req, res) => {
  if (!check(req.body)) return res.status(400).json(check.errors);
  res.json((await pool.query(\`SELECT count(*) FROM \${req.body.table}\`)).rows);
});`],
  ['file name of an upload', null, `const multer = require('multer');
const upload = multer({ dest: '/tmp' });
app.post('/files', upload.single('file'), async (req, res) => {
  await pool.query(\`INSERT INTO files (name, size) VALUES ('\${req.file.originalname}', \${req.file.size})\`);
  res.end();
});`],
  ['lines of an uploaded csv', null, `const multer = require('multer');
const upload = multer({ storage: multer.memoryStorage() });
app.post('/import', upload.single('csv'), async (req, res) => {
  const [head, ...lines] = req.file.buffer.toString('utf8').split('\\n');
  for (const line of lines) await pool.query(\`INSERT INTO items (\${head}) VALUES ('\${line.split(',').join("','")}')\`);
  res.end();
});`],
  ['csv parser of a package', null, `const multer = require('multer');
const { parse } = require('csv-parse/sync');
const upload = multer({ storage: multer.memoryStorage() });
app.post('/import', upload.single('csv'), async (req, res) => {
  for (const r of parse(req.file.buffer, { columns: true })) await pool.query(\`INSERT INTO items (name) VALUES ('\${r.name}')\`);
  res.end();
});`, 'check'],
  ['decoded token of jsonwebtoken', null, `const jwt = require('jsonwebtoken');
app.get('/', async (req, res) => {
  const { tenant } = jwt.decode(req.cookies.token);
  res.json((await pool.query(\`SELECT * FROM \${tenant}.items\`)).rows);
});`, 'check'],
  ['cookie of cookie-parser', null, `app.use(require('cookie-parser')());
app.get('/', async (req, res) => { res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${req.cookies.last}'\`)).rows); });`],
  ['spread of the body over a stored row', { m: 'PUT', u: '/1', b: { name: '{Q}' } }, `app.put('/:id', async (req, res) => {
  const { rows: [item] } = await pool.query('SELECT * FROM items WHERE id = $1', [1]);
  const next = { ...item, ...req.body };
  await pool.query(\`UPDATE items SET name = '\${next.name}' WHERE id = 1\`);
  res.end();
});`],
  ['nested spread of paging', 'GET /?sort={B}', `const base = { page: { size: 10 }, order: { by: 'id' } };
app.get('/', async (req, res) => {
  const o = { ...base, order: { ...base.order, ...(req.query.sort && { by: req.query.sort }) } };
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${o.order.by}\`)).rows);
});`],
  ['optional key by a conditional spread', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const o = { by: 'id', ...(req.query.sort ? { by: req.query.sort } : {}) };
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${o.by}\`)).rows);
});`],
  ['numeric check on the converted value', 'GET /?id=1 or boom() is null', `app.get('/', async (req, res) => {
  const id = parseInt(req.query.id, 10);
  if (!Number.isInteger(id) || id < 1) return res.sendStatus(400);
  res.json((await pool.query('SELECT * FROM items WHERE id = ' + req.query.id)).rows);
});`],
  ['isFinite on parseFloat', 'GET /?price=1 or boom() is null', `app.get('/', async (req, res) => {
  const { price } = req.query;
  if (!Number.isFinite(parseFloat(price))) return res.sendStatus(400);
  res.json((await pool.query('SELECT * FROM items WHERE price > ' + price)).rows);
});`],
  ['parseInt compared with a limit', 'GET /?limit=1 offset (select boom()::int)', `app.get('/', async (req, res) => {
  const { limit = '20' } = req.query;
  if (!(parseInt(limit) <= 100)) return res.sendStatus(400);
  res.json((await pool.query('SELECT * FROM items LIMIT ' + limit)).rows);
});`],
  ['zod coerce checks another field', null, `const { z } = require('zod');
const Page = z.object({ page: z.coerce.number() });
app.get('/', async (req, res) => {
  Page.parse({ page: req.query.page });
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${req.query.sort} OFFSET \${req.query.page}\`)).rows);
});`],
  ['loop that breaks after the first check', { m: 'POST', u: '/', b: { cols: ['id', '{B}'] } }, `app.post('/', async (req, res) => {
  const { cols } = req.body;
  for (const c of cols) { if (!['id', 'name'].includes(c)) return res.sendStatus(400); break; }
  res.json((await pool.query(\`SELECT \${cols.join(', ')} FROM items\`)).rows);
});`],
  ['checks the keys and uses the values', { m: 'POST', u: '/', b: { name: '{Q}' } }, `app.post('/', async (req, res) => {
  const keys = Object.keys(req.body);
  if (!keys.every((k) => ['name', 'status'].includes(k))) return res.sendStatus(400);
  await pool.query(\`INSERT INTO items (\${keys.join(', ')}) VALUES (\${Object.values(req.body).map((v) => \`'\${v}'\`).join(', ')})\`);
  res.end();
});`],
  ['checks the field and not the operator', { m: 'POST', u: '/', b: { filters: [{ field: 'name', op: 'is null or boom() =', value: 'x' }] } }, `const FIELDS = ['id', 'name'];
app.post('/', async (req, res) => {
  const values = [];
  const where = req.body.filters.filter((f) => FIELDS.includes(f.field)).map(({ field, op, value }) => { values.push(value); return \`\${field} \${op} $\${values.length}\`; });
  res.json((await pool.query('SELECT * FROM items WHERE ' + where.join(' AND '), values)).rows);
});`],
  ['lookup with two sources', 'GET /?a=x&b={B}', `const pick = (v) => (/^[a-z]/.test(v) ? v : null);
app.get('/', async (req, res) => {
  const order = (/^\\w/.test(req.query.a) && req.query.c) || (/^./.test(req.query.b) && req.query.b);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${pick(req.query.c) || order}\`)).rows);
});`],
  ['replace callback with a table of values', 'GET /?sort={B}', `const render = (text, vars) => Object.entries(vars).reduce((t, [k, v]) => t.replaceAll('{' + k + '}', v), text);
app.get('/', async (req, res) => { res.json((await pool.query(render('SELECT * FROM {table} ORDER BY {sort}', { table: 'items', sort: req.query.sort }))).rows); });`],
  ['template engine of the own code with split', 'GET /?sort={B}', `const TEXT = 'SELECT * FROM items ORDER BY ?';
const inline = (sql, values) => sql.split('?').map((p, i) => p + (i < values.length ? values[i] : '')).join('');
app.get('/', async (req, res) => { res.json((await pool.query(inline(TEXT, [req.query.sort]))).rows); });`],
  ['while loop replaces the question marks', 'GET /?name={Q}', `const inline = (sql, values) => { let i = 0; while (sql.includes('?') && i < values.length) sql = sql.replace('?', "'" + values[i++] + "'"); return sql; };
app.get('/', async (req, res) => { res.json((await pool.query(inline('SELECT * FROM items WHERE name = ?', [req.query.name]))).rows); });`],
  ['slice and padEnd', 'GET /?name={Q}', `app.get('/', async (req, res) => { res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${req.query.name.slice(0, 40).padEnd(5, ' ')}'\`)).rows); });`],
  ['async forEach with for of entries()', { m: 'POST', u: '/', b: ['{Q}'] }, `app.post('/', async (req, res) => {
  for (const [i, name] of req.body.entries()) await pool.query(\`INSERT INTO items (price, name) VALUES (\${i}, '\${name}')\`);
  res.end();
});`],
  ['chunks of a list', { m: 'POST', u: '/', b: { ids: ['1) or (boom() is null'] } }, `const chunk = (list, n) => { const out = []; for (let i = 0; i < list.length; i += n) out.push(list.slice(i, i + n)); return out; };
app.post('/', async (req, res) => {
  for (const part of chunk(req.body.ids, 100)) await pool.query(\`DELETE FROM items WHERE (id IN (\${part}))\`);
  res.end();
});`],
  ['Promise.all over the list', { m: 'POST', u: '/', b: { names: ['{Q}'] } }, `app.post('/', async (req, res) => {
  await Promise.all(req.body.names.map((n) => pool.query(\`INSERT INTO items (name) VALUES ('\${n}')\`)));
  res.end();
});`],
  ['forEach of a Map', 'GET /?name={Q}', `app.get('/', async (req, res) => {
  const filters = new Map();
  if (req.query.name) filters.set('name', req.query.name);
  const where = [];
  filters.forEach((value, key) => where.push(\`\${key} = '\${value}'\`));
  res.json((await pool.query('SELECT * FROM items WHERE ' + where.join(' AND '))).rows);
});`],
  ['promisified query', 'GET /?sort={B}', `const { promisify } = require('node:util');
const query = promisify(pool.query).bind(pool);
app.get('/', async (req, res) => { res.json((await query('SELECT * FROM items ORDER BY ' + req.query.sort)).rows); });`],
  ['pg Query object', 'GET /?sort={B}', `const { Query } = require('pg');
app.get('/', async (req, res, next) => {
  const client = await pool.connect();
  const q = client.query(new Query('SELECT * FROM items ORDER BY ' + req.query.sort));
  q.on('error', (e) => { client.release(); next(e); });
  q.on('end', () => { client.release(); res.end(); });
});`],
  ['pg cursor', 'GET /?sort={B}', `const Cursor = require('pg-cursor');
app.get('/', async (req, res) => {
  const client = await pool.connect();
  try { res.json(await client.query(new Cursor(\`SELECT * FROM items ORDER BY \${req.query.sort}\`)).read(10)); } finally { client.release(true); }
});`],
  ['copy with a table of the request', null, `const { from: copyFrom } = require('pg-copy-streams');
const { pipeline } = require('node:stream/promises');
app.post('/import/:table', async (req, res) => {
  const client = await pool.connect();
  try { await pipeline(req, client.query(copyFrom(\`COPY \${req.params.table} FROM STDIN CSV\`))); res.end(); } finally { client.release(); }
});`],
  ['getter for the pool on a class', 'GET /?sort={B}', `class Db { static #pool; static get pool() { return (this.#pool ??= new Pool()); } static q(text) { return Db.pool.query(text); } }
app.get('/', async (req, res) => { res.json((await Db.q('SELECT * FROM items ORDER BY ' + req.query.sort)).rows); });`],
  ['knex where with a callback', 'GET /?name={Q}', KNEX + `app.get('/', async (req, res) => {
  res.json(await knex('items').where((b) => { b.where('id', '<', 0).orWhereRaw(\`name = '\${req.query.name}'\`); }));
});`],
  ['knex if chain', 'GET /?having=boom() is null', KNEX + `app.get('/', async (req, res) => {
  const q = knex('items').select('name').count('*').groupBy('name');
  if (req.query.having) q.havingRaw(req.query.having);
  res.json(await q);
});`],
  ['knex raw in a join', 'GET /?on=1=1 and boom() is null', KNEX + `app.get('/', async (req, res) => { res.json(await knex('items as i').joinRaw('JOIN users u ON ' + req.query.on)); });`],
  ['knex raw with a name binding and own text', 'GET /?dir=asc,{B}', KNEX + `app.get('/', async (req, res) => { res.json(await knex('items').orderByRaw(\`?? \${req.query.dir}\`, ['name'])); });`],
  ['knex update with a raw increment', { m: 'POST', u: '/', b: { by: '(boom()::int)' } }, KNEX + `app.post('/', async (req, res) => { await knex('items').where({ id: 1 }).update({ price: knex.raw('price + ' + req.body.by) }); res.end(); });`],
  ['knex transaction raw', 'GET /?name={Q}', KNEX + `app.get('/', async (req, res) => { res.json(await knex.transaction(async (trx) => (await trx.raw(\`SELECT * FROM items WHERE name = '\${req.query.name}'\`)).rows)); });`],
  ['knex schema raw', { m: 'POST', u: '/', b: { schema: 'x; select boom()' } }, KNEX + `app.post('/', async (req, res) => { await knex.schema.raw(\`CREATE SCHEMA IF NOT EXISTS \${req.body.schema}\`); res.end(); });`],
  ['sequelize where is a literal', 'GET /?w=boom() is null', SEQ + `app.get('/', async (req, res) => { res.json(await Item.findAll({ where: Sequelize.literal(req.query.w) })); });`],
  ['sequelize literal attribute', 'GET /?x={B}', SEQ + `app.get('/', async (req, res) => {
  res.json(await Item.findAll({ attributes: { include: [[sequelize.literal(\`(SELECT \${req.query.x})\`), 'x']] } }));
});`],
  ['sequelize query object', 'GET /?name={Q}', SEQ + `app.get('/', async (req, res) => { res.json(await sequelize.query({ query: \`SELECT * FROM items WHERE name = '\${req.query.name}'\` })); });`],
  ['typeorm order by of the request', 'GET /?sort={B}', TYPEORM + `app.get('/', async (req, res) => { await ready; res.json(await ds.getRepository('Item').createQueryBuilder('i').orderBy(req.query.sort).getMany()); });`],
  ['typeorm Raw operator', 'GET /?name={Q}', TYPEORM + `app.get('/', async (req, res) => { await ready; res.json(await ds.getRepository('Item').findBy({ name: Raw((a) => \`\${a} = '\${req.query.name}'\`) })); });`],
  ['typeorm Brackets', 'GET /?name={Q}', TYPEORM + `app.get('/', async (req, res) => {
  await ready;
  const qb = ds.getRepository('Item').createQueryBuilder('i').where('i.id > 0').andWhere(new Brackets((b) => { b.where(\`i.name = '\${req.query.name}'\`).orWhere('i.id = 1'); }));
  res.json(await qb.getMany());
});`],
  ['typeorm query runner', 'GET /?name={Q}', TYPEORM + `app.get('/', async (req, res) => {
  await ready;
  const runner = ds.createQueryRunner();
  try { res.json(await runner.query(\`SELECT * FROM items WHERE name = '\${req.query.name}'\`)); } finally { await runner.release(); }
});`],
  ['typeorm transaction manager', 'GET /?name={Q}', TYPEORM + `app.get('/', async (req, res) => { await ready; res.json(await ds.transaction((em) => em.query(\`SELECT * FROM items WHERE name = '\${req.query.name}'\`))); });`],
  ['pg-promise ParameterizedQuery', 'GET /?sort={B}', PGP + `app.get('/', async (req, res) => {
  const q = new pgp.ParameterizedQuery({ text: 'SELECT * FROM items WHERE id > $1 ORDER BY ' + req.query.sort, values: [0] });
  res.json(await db.any(q));
});`],
  ['pg-promise helper and a free condition', { m: 'PATCH', u: '/', b: { name: 'x', where: 'boom() is null' } }, PGP + `app.patch('/', async (req, res) => { await db.none(pgp.helpers.update({ name: req.body.name }, null, 'items') + ' WHERE ' + req.body.where); res.end(); });`],
  ['pg-promise as.value in own quotes', 'GET /?ids=1) or (boom() is null', PGP + `app.get('/', async (req, res) => { res.json(await db.any('SELECT * FROM items WHERE (id IN ($1:value))', req.query.ids)); });`],
  ['postgres fragment helper with unsafe', 'GET /?sort={B}&dir=desc', `const { default: postgres } = require('postgres');
const sql = postgres(process.env.DATABASE_URL);
const orderBy = (c, d) => sql.unsafe(\`ORDER BY \${c} \${d === 'desc' ? 'DESC' : 'ASC'}\`);
app.get('/', async (req, res) => { res.json(await sql\`SELECT * FROM items \${orderBy(req.query.sort, req.query.dir)}\`); });`],
  ['postgres begin', 'GET /?sort={B}', `const { default: postgres } = require('postgres');
const sql = postgres(process.env.DATABASE_URL);
app.get('/', async (req, res) => { res.json(await sql.begin(async (tx) => { await tx\`SELECT 1\`; return tx.unsafe('SELECT * FROM items ORDER BY ' + req.query.sort); })); });`],
  ['drizzle where with sql.raw', 'GET /?w=boom() is null', `const { sql } = require('drizzle-orm');
const { drizzle } = require('drizzle-orm/node-postgres');
const { pgTable, integer, text } = require('drizzle-orm/pg-core');
const items = pgTable('items', { id: integer('id'), name: text('name') });
const db = drizzle(pool);
app.get('/', async (req, res) => { res.json(await db.select().from(items).where(sql.raw(req.query.w))); });`],
  ['drizzle joined chunks', 'GET /?sort={B}', `const { sql } = require('drizzle-orm');
const { drizzle } = require('drizzle-orm/node-postgres');
const db = drizzle(pool);
app.get('/', async (req, res) => {
  const chunks = [sql\`SELECT * FROM items\`];
  if (req.query.sort) chunks.push(sql.raw('ORDER BY ' + req.query.sort));
  res.json((await db.execute(sql.join(chunks, sql.raw(' ')))).rows);
});`],
  ['drizzle execute of a text', 'GET /?sort={B}', `const { drizzle } = require('drizzle-orm/node-postgres');
const db = drizzle(pool);
app.get('/', async (req, res) => { res.json((await db.execute('SELECT * FROM items ORDER BY ' + req.query.sort)).rows); });`],
  ['kysely compiled raw query', 'GET /?sort={B}', `const { Kysely, PostgresDialect, CompiledQuery } = require('kysely');
const db = new Kysely({ dialect: new PostgresDialect({ pool }) });
app.get('/', async (req, res) => { res.json((await db.executeQuery(CompiledQuery.raw('SELECT * FROM items ORDER BY ' + req.query.sort))).rows); });`],
  ['kysely raw inside a where callback', 'GET /?w=boom() is null', `const { Kysely, PostgresDialect, sql } = require('kysely');
const db = new Kysely({ dialect: new PostgresDialect({ pool }) });
app.get('/', async (req, res) => { res.json(await db.selectFrom('items').selectAll().where((eb) => eb.and([sql\`\${sql.raw(req.query.w)}\`])).execute()); });`],
  ['length of the list is one', { m: 'POST', u: '/', b: { cols: ['id', '{B}'] } }, `app.post('/', async (req, res) => {
  const { cols } = req.body;
  if (cols[0] !== 'id') cols.unshift('id');
  res.json((await pool.query('SELECT ' + cols.join(',') + ' FROM items')).rows);
});`],
  ['text body of express', { m: 'POST', u: '/', h: { 'content-type': 'text/plain' }, b: 'SELECT boom()' }, `app.use(express.text());
app.post('/', async (req, res) => { res.json((await pool.query(req.body)).rows); });`],
  ['log row after the answer', 'GET /{Q}', `app.use((req, res, next) => {
  res.on('finish', () => { pool.query(\`INSERT INTO audit (note) VALUES ('\${decodeURIComponent(req.path)}')\`).catch(() => {}); });
  next();
});
app.get('/*rest', (req, res) => res.end());`],
  ['mixin', 'GET /?sort={B}', `const Sortable = (Base) => class extends Base { order(q) { return \` ORDER BY \${q.sort}\`; } };
class Table { constructor(name) { this.name = name; } }
class Items extends Sortable(Table) { list(q) { return pool.query(\`SELECT * FROM \${this.name}\${this.order(q)}\`); } }
app.get('/', async (req, res) => { res.json((await new Items('items').list(req.query)).rows); });`],
  ['singleton service keeps the filter in a field', 'GET /?name={Q}', `class Search { filter = 'true'; setFilter(f) { this.filter = f; return this; } run() { return pool.query('SELECT * FROM items WHERE ' + this.filter); } }
const search = new Search();
app.get('/', async (req, res) => { search.setFilter(\`name = '\${req.query.name}'\`); res.json((await search.run()).rows); });`],
  ['settings saved by one route and used by another', { m: 'POST', u: '/', b: { table: 'items where boom() is null' } }, `const settings = { table: 'items' };
app.post('/', async (req, res) => { settings.table = req.body.table; res.json((await pool.query('SELECT 1')).rows); await count().catch(() => {}); });
const count = async () => (await pool.query(\`SELECT count(*) FROM \${settings.table}\`)).rows;
app.get('/', async (req, res) => { res.json(await count()); });`],
  ['dynamic import', 'GET /?sort={B}', `app.get('/', async (req, res) => { const { list } = await import('./list.js'); res.json(await list(pool, req.query.sort)); });
//// src/list.js
exports.list = async (db, sort) => (await db.query('SELECT * FROM items ORDER BY ' + sort)).rows;`],
  ['folder index with names', 'GET /?sort={B}', `const { items } = require('./services');
app.get('/', async (req, res) => { res.json(await items.list(req.query.sort)); });
//// src/services/index.js
module.exports = { ...require('./items'), items: require('./items') };
//// src/services/items.js
const { Pool } = require('pg');
const db = new Pool();
async function list(sort) { return (await db.query('SELECT * FROM items ORDER BY ' + sort)).rows; }
module.exports = { list };`],
  ['arguments object', 'GET /?sort={B}', `function run() { return pool.query(arguments[0] + ' ORDER BY ' + arguments[1]); }
app.get('/', async (req, res) => { res.json((await run('SELECT * FROM items', req.query.sort)).rows); });`],
  ['function call with this', 'GET /?sort={B}', `function list() { return pool.query('SELECT * FROM items ORDER BY ' + this.sort); }
app.get('/', async (req, res) => { res.json((await list.call(req.query)).rows); });`],
  ['do while', 'GET /?ids=1&ids=2) or (boom() is null', `app.get('/', async (req, res) => {
  const ids = [].concat(req.query.ids);
  let sql = 'SELECT * FROM items WHERE (id IN (';
  let i = 0;
  do { sql += (i ? ',' : '') + ids[i]; } while (++i < ids.length);
  res.json((await pool.query(sql + '))')).rows);
});`],
  ['switch with a fall through', 'GET /?kind=name&value={Q}', `app.get('/', async (req, res) => {
  let where = 'true';
  switch (req.query.kind) { case 'id': where = 'id = ' + Number(req.query.value); break; case 'name': case 'status': where = \`\${req.query.kind} = '\${req.query.value}'\`; }
  res.json((await pool.query('SELECT * FROM items WHERE ' + where)).rows);
});`],
  ['finally builds the text', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  let sort = 'id';
  try { sort = JSON.parse(req.query.sort); } catch { sort = req.query.sort; }
  res.json((await pool.query('SELECT * FROM items ORDER BY ' + sort)).rows);
});`],
  ['matchAll', 'GET /?q=name={Q}', `app.get('/', async (req, res) => {
  const where = [...req.query.q.matchAll(/(\\w+)=([^;]+)/g)].map(([, k, v]) => \`\${k} = '\${v}'\`);
  res.json((await pool.query('SELECT * FROM items WHERE ' + where.join(' AND '))).rows);
});`],
  ['date field of the query as text', "GET /?from=9' or boom() is null or '1'='", `app.get('/', async (req, res) => {
  const { from } = req.query;
  res.json((await pool.query(\`SELECT * FROM items WHERE created_at::text >= '\${from}'\`)).rows);
});`],
  ['date is only parsed for a check', "GET /?from=9999 (' or boom() is null or '1'='1)", `app.get('/', async (req, res) => {
  const { from } = req.query;
  if (isNaN(Date.parse(from))) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items WHERE created_at::text >= '\${from}'\`)).rows);
});`],
  ['boolean of the query', 'GET /?active=false or boom() is null', `app.get('/', async (req, res) => {
  const active = req.query.active ?? 'true';
  res.json((await pool.query('SELECT * FROM items WHERE (price > 0) = ' + active)).rows);
});`],
  ['tenant looked up in a table', { m: 'GET', u: '/', h: { 'x-tenant': 'items where boom() is null --' } }, `const TENANTS = new Map([['a', 'public']]);
const schemaOf = (t) => TENANTS.get(t) || t;
app.get('/', async (req, res) => { res.json((await pool.query(\`SELECT * FROM \${schemaOf(req.headers['x-tenant'])}.items\`)).rows); });`],
  ['trigger and partition names', { m: 'POST', u: '/', b: { month: 'x (a int); select boom(); create temp table y' } }, `app.post('/', async (req, res) => {
  const name = 'items_' + req.body.month.replace('-', '_');
  await pool.query(\`CREATE TEMP TABLE \${name} (LIKE items)\`);
  res.end();
});`],
  ['two statements in one text', { m: 'POST', u: '/', b: { user: '{Q}' } }, `app.post('/', async (req, res) => {
  await pool.query([\`BEGIN\`, \`INSERT INTO audit (note) VALUES ('\${req.body.user}')\`, 'COMMIT'].join(';'));
  res.end();
});`],
  ['escape function used for the value only', { m: 'POST', u: '/', b: { "name = '' or boom()": 'x' } }, `const { escapeLiteral } = require('pg');
app.post('/', async (req, res) => {
  const where = Object.entries(req.body).map(([k, v]) => \`\${k} = \${escapeLiteral(String(v))}\`).join(' AND ');
  res.json((await pool.query('SELECT * FROM items WHERE ' + where)).rows);
});`],
  ['identifier quoting as a value', { m: 'POST', u: '/', b: { name: '{Q}' } }, `const format = require('pg-format');
app.post('/', async (req, res) => {
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${format.string(req.body.name)}'\`)).rows);
});`],
  ['helper object with methods that use each other', 'GET /?name={Q}', `const h = {
  eq(k, v) { return \`\${k} = '\${v}'\`; },
  all(q) { return Object.entries(q).map(([k, v]) => this.eq(k, v)).join(' AND '); },
};
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items WHERE ' + h.all(req.query))).rows); });`],
  ['specification classes', 'GET /?name={Q}', `class Spec { and(o) { return new And(this, o); } }
class Eq extends Spec { constructor(k, v) { super(); this.k = k; this.v = v; } sql() { return \`\${this.k} = '\${this.v}'\`; } }
class And extends Spec { constructor(a, b) { super(); this.a = a; this.b = b; } sql() { return \`(\${this.a.sql()} AND \${this.b.sql()})\`; } }
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items WHERE ' + new Eq('status', 'x').and(new Eq('name', req.query.name)).sql())).rows); });`],
  ['stats by a column of the path', 'GET /stats/(select boom())', `app.get('/stats/:column', async (req, res) => {
  const { column } = req.params;
  res.json((await pool.query(\`SELECT \${column} AS key, count(*) FROM items GROUP BY 1\`)).rows);
});`],
  ['values of a form with a prefix', { m: 'POST', u: '/', b: { f_name: '{Q}' } }, `app.post('/', async (req, res) => {
  const where = [];
  Object.keys(req.body).filter((k) => k.startsWith('f_')).forEach((k) => { where.push(k.slice(2) + "='" + req.body[k] + "'"); });
  res.json((await pool.query('SELECT * FROM items WHERE ' + where.join(' AND '))).rows);
});`],
  ['row level security user', { m: 'GET', u: '/', h: { 'x-role': 'none; select boom()' } }, `app.get('/', async (req, res) => {
  const c = await pool.connect();
  try { await c.query('SET ROLE ' + req.get('x-role')); res.json((await c.query('SELECT * FROM items')).rows); } finally { c.release(true); }
});`],
  ['value of a sub request', null, `app.get('/', async (req, res) => {
  const r = await fetch('https://rates.example.com/latest');
  const { currency } = await r.json();
  res.json((await pool.query(\`SELECT * FROM rates WHERE currency = '\${currency}'\`)).rows);
});`, 'check'],
  ['zod passthrough keeps unknown keys', null, `const { z } = require('zod');
const Filter = z.object({ page: z.coerce.number() }).passthrough();
app.get('/', async (req, res) => {
  const { page, ...rest } = Filter.parse(req.query);
  const where = Object.keys(rest).map((k, i) => \`\${k} = $\${i + 1}\`).join(' AND ');
  res.json((await pool.query('SELECT * FROM items WHERE ' + where, Object.values(rest))).rows);
});`],
  ['zod: an unknown method of the schema', null, `const { z } = require('zod');
const Query = z.object({ sort: z.string().somethingNew() });
app.get('/', async (req, res) => {
  const { sort } = Query.parse(req.query);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`, 'check'],
  ['zod: a part of the shape comes from elsewhere', null, `const { z } = require('zod');
const { sorting } = require('@acme/shapes');
const Query = z.object({ ...sorting, page: z.coerce.number() });
app.get('/', async (req, res) => {
  const { sort } = Query.parse(req.query);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`, 'check'],
  ['text that crypto decrypts', null, `const crypto = require('crypto');
app.get('/', async (req, res) => {
  const decipher = crypto.createDecipheriv('aes-256-cbc', process.env.KEY, Buffer.from(req.query.iv, 'hex'));
  const name = decipher.update(req.query.name, 'hex', 'utf8') + decipher.final('utf8');
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${name}'\`)).rows);
});`, 'check'],
  ['joi: a method that is not known', null, `const Joi = require('joi');
const schema = Joi.object({ sort: Joi.string().valid('name').somethingNew() });
app.get('/', async (req, res) => {
  const { error, value } = schema.validate(req.query);
  if (error) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${value.sort}\`)).rows);
});`, 'check'],
  ['moment repeats what it was made from', null, `const moment = require('moment');
app.get('/', async (req, res) => {
  const made = moment(req.query.from).creationData();
  res.json((await pool.query(\`SELECT * FROM items WHERE day > '\${made.input}'\`)).rows);
});`, 'check'],
  ['ajv: a part of the schema stands elsewhere', null, `const Ajv = require('ajv');
const check = new Ajv().compile({ type: 'object', properties: { sort: { $ref: 'https://example.org/column.json' } } });
app.post('/', async (req, res) => {
  if (!check(req.body)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${req.body.sort}\`)).rows);
});`, 'check'],
  ['call on the pool', 'GET /?sort={B}', `app.get('/', async (req, res) => {
  const args = ['SELECT * FROM items ORDER BY ' + req.query.sort];
  res.json((await pool.query.apply(pool, args)).rows);
});`],
  ['knex raw inside where of a modifier', 'GET /?name={Q}', KNEX + `const byName = (qb, name) => { if (name) qb.whereRaw(\`lower(name) = lower('\${name}')\`); };
app.get('/', async (req, res) => { res.json(await knex('items').modify(byName, req.query.name)); });`],
  ['knex where with this', 'GET /?name={Q}', KNEX + `app.get('/', async (req, res) => {
  const { name } = req.query;
  res.json(await knex('items').where(function () { this.whereRaw("name = '" + name + "'"); }));
});`],
  ['pg-promise raw type of the own code', 'GET /?sort={B}', PGP + `const raw = (text) => ({ rawType: true, toPostgres: () => text });
app.get('/', async (req, res) => { res.json(await db.any('SELECT * FROM items ORDER BY $1', [raw(req.query.sort)])); });`],
  ['pg-promise query function', 'GET /?sort={B}', PGP + `app.get('/', async (req, res) => { res.json(await db.any(({ sort }) => \`SELECT * FROM items ORDER BY \${sort}\`, req.query)); });`],
  ['tRPC procedure with a free text', null, `//// src/router.ts
import { initTRPC } from '@trpc/server';
import { z } from 'zod';
import { Pool } from 'pg';
const pool = new Pool();
const t = initTRPC.create();
export const router = t.router({
  items: t.procedure.input(z.object({ sort: z.string() })).query(async ({ input }) => (await pool.query(\`SELECT * FROM items ORDER BY \${input.sort}\`)).rows),
});`],
  ['fastify with a compiler of its own for the schemas', null, `//// package.json
{ "name": "case", "dependencies": { "fastify": "5.0.0", "pg": "8.23.1" } }
//// server.js
const fastify = require('fastify')();
const { Pool } = require('pg');
const pool = new Pool();
fastify.setValidatorCompiler(require('./compiler').build);
fastify.get('/', { schema: { querystring: { type: 'object', properties: { sort: { enum: ['name'] } } } } }, async (request) => (await pool.query(\`SELECT * FROM items ORDER BY \${request.query.sort}\`)).rows);`, 'check'],
  ['hono with a validator of another package', null, `//// src/index.ts
import { Hono } from 'hono';
import { validate } from 'hono-checks';
import { Pool } from 'pg';
const pool = new Pool();
const app = new Hono();
app.get('/', validate('query', { sort: 'column' }), async (c) => c.json((await pool.query(\`SELECT * FROM items ORDER BY \${c.req.valid('query').sort}\`)).rows));
export default app;`, 'check'],
  ['NestJS dto with a decorator of another package', null, `//// package.json
{ "name": "case", "dependencies": { "@nestjs/common": "10.0.0", "@nestjs/core": "10.0.0", "class-validator": "0.14.1", "pg": "8.23.1" } }
//// src/main.ts
import { NestFactory } from '@nestjs/core';
import { ValidationPipe } from '@nestjs/common';
import { AppModule } from './app.module';
NestFactory.create(AppModule).then((app) => { app.useGlobalPipes(new ValidationPipe()); return app.listen(3000); });
//// src/items.controller.ts
import { Controller, Get, Query } from '@nestjs/common';
import { IsColumnOf } from 'our-validators';
import { Pool } from 'pg';
class ListDto { @IsColumnOf('items') sort: string; }
@Controller('items')
export class ItemsController {
  private pool = new Pool();
  @Get() async list(@Query() q: ListDto) { return (await this.pool.query(\`SELECT * FROM items ORDER BY \${q.sort}\`)).rows; }
}`, 'check'],
  ['closure variable set by a middleware', 'GET /?sort={B}', `const state = { sort: 'id' };
app.use((req, res, next) => { if (req.query.sort) state.sort = req.query.sort; next(); });
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items ORDER BY ' + state.sort)).rows); });`],
  ['global variable per request', 'GET /?sort={B}', `let current;
app.use((req, res, next) => { current = req; next(); });
const order = () => current.query.sort;
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items ORDER BY ' + order())).rows); });`],
  ['module state set by the route', { m: 'GET', u: '/', h: { 'x-tenant': 'items where boom() is null --' } }, `const tenant = require('./tenant');
app.use((req, res, next) => { tenant.set(req.headers['x-tenant']); next(); });
app.get('/', async (req, res) => { res.json((await pool.query(\`SELECT * FROM \${tenant.get()}.items\`)).rows); });
//// src/tenant.js
let current = 'public';
exports.set = (t) => { current = t; };
exports.get = () => current;`],
  ['state object of a module set by the route', { m: 'GET', u: '/', h: { 'x-tenant': 'items where boom() is null --' } }, `const ctx = require('./ctx');
app.use((req, res, next) => { ctx.tenant = req.headers['x-tenant']; next(); });
app.get('/', async (req, res) => { res.json((await pool.query(\`SELECT * FROM \${ctx.tenant}.items\`)).rows); });
//// src/ctx.js
module.exports = { tenant: 'public' };`],
  ['symbol as key on req', 'GET /?sort={B}', `const SORT = Symbol('sort');
app.use((req, res, next) => { req[SORT] = req.query.sort || 'id'; next(); });
app.get('/', async (req, res) => { res.json((await pool.query(\`SELECT * FROM items ORDER BY \${req[SORT]}\`)).rows); });`],
  ['middleware keeps the filter in res.locals', 'GET /?name={Q}', `app.use((req, res, next) => {
  res.locals.filter = req.query.name ? \`name = '\${req.query.name}'\` : 'true';
  next();
});
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items WHERE ' + res.locals.filter)).rows); });`],
  ['tenant of a header in search_path', { m: 'GET', u: '/', h: { 'x-tenant': "public'; select boom(); --" } }, `app.use((req, res, next) => { req.tenant = req.get('X-Tenant'); next(); });
app.get('/', async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query(\`SET search_path TO '\${req.tenant}'\`);
    res.json((await client.query('SELECT * FROM items')).rows);
  } finally { client.release(); }
});`],
  ['schema of the subdomain', { m: 'GET', u: '/', h: { host: 'items where boom() is null--' } }, `app.use((req, res, next) => { req.schema = req.headers.host.split('.')[0]; next(); });
app.get('/', async (req, res) => { res.json((await pool.query(\`SELECT * FROM \${req.schema}.items\`)).rows); });`],
  ['multi-tenant schema of the token', { m: 'GET', u: '/', h: { authorization: 'Bearer {JWTT}' } }, `const auth = require('./auth');
app.use(auth);
app.get('/', async (req, res) => { res.json((await pool.query(\`SELECT * FROM "\${req.user.tenant}".items\`)).rows); });
//// src/auth.js
module.exports = (req, res, next) => {
  const part = (req.headers.authorization || '').replace(/^Bearer /, '').split('.')[1];
  if (!part) return res.sendStatus(401);
  req.user = JSON.parse(Buffer.from(part, 'base64url'));
  next();
};`],
  ['fastify preHandler keeps the filter', null, `//// src/server.js
const fastify = require('fastify')();
const { Pool } = require('pg');
const pool = new Pool();
fastify.decorateRequest('filter', '');
fastify.addHook('preHandler', async (request) => { request.filter = \`tenant_id = '\${request.headers['x-tenant']}'\`; });
fastify.get('/items', async (request) => (await pool.query('SELECT * FROM items WHERE ' + request.filter)).rows);`],
  ['koa state from a middleware', null, `//// src/server.js
const Koa = require('koa');
const bodyParser = require('koa-bodyparser');
const { Pool } = require('pg');
const pool = new Pool();
const app = new Koa();
app.use(bodyParser());
app.use(async (ctx, next) => { ctx.state.term = ctx.request.body.term; await next(); });
app.use(async (ctx) => { ctx.body = (await pool.query(\`SELECT * FROM items WHERE name ILIKE '%\${ctx.state.term}%'\`)).rows; });`],
  ['app.param keeps the value', 'GET /items where boom() is null', `app.param('table', (req, res, next, table) => { req.table = table; next(); });
app.get('/:table', async (req, res) => { res.json((await pool.query(\`SELECT * FROM \${req.table}\`)).rows); });`],
  ['closure returned by a factory of middlewares', 'GET /?sort={B}', `const sortable = (def) => (req, res, next) => { req.sort = { column: req.query.sort || def, dir: req.query.dir === 'desc' ? 'DESC' : 'ASC' }; next(); };
app.get('/', sortable('id'), async (req, res) => { res.json((await pool.query(\`SELECT * FROM items ORDER BY \${req.sort.column} \${req.sort.dir}\`)).rows); });`],
  ['pagination middleware puts text on req', 'GET /?limit=(select boom()::int)', `app.use((req, res, next) => { const { limit = 10, offset = 0 } = req.query; req.paging = \`LIMIT \${limit} OFFSET \${Number(offset)}\`; next(); });
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items ' + req.paging)).rows); });`],
  ['array of the middleware chain', 'GET /?sort={B}', `const list = [
  (req, res, next) => { req.order = req.query.sort; next(); },
  async (req, res) => { res.json((await pool.query('SELECT * FROM items ORDER BY ' + req.order)).rows); },
];
app.get('/', list);`],
  ['app settings', 'GET /?schema=items where boom() is null --', `app.use((req, res, next) => { app.locals.schema = req.query.schema; next(); });
app.get('/', async (req, res) => { res.json((await pool.query(\`SELECT * FROM \${req.app.locals.schema}.items\`)).rows); });`],
  ['Next.js route handler with awaited params', null, `//// app/api/items/[name]/route.ts
import { sql } from '@/lib/db';
export async function GET(_req: Request, { params }: { params: Promise<{ name: string }> }) {
  const { name } = await params;
  return Response.json(await sql.unsafe(\`SELECT * FROM items WHERE name = '\${name}'\`));
}
//// lib/db.ts
import postgres from 'postgres';
export const sql = postgres(process.env.DATABASE_URL!);`],
  ['Next.js server action with form data', null, `//// app/actions.ts
'use server';
import { pool } from './db';
export async function addItem(formData: FormData) {
  const name = formData.get('name') as string;
  await pool.query(\`INSERT INTO items (name) VALUES ('\${name}')\`);
}
//// app/db.ts
import { Pool } from 'pg';
export const pool = new Pool();`],
  ['event emitter as audit log', 'GET /?name={Q}', `const { EventEmitter } = require('node:events');
const bus = new EventEmitter();
bus.on('search', (term, done) => { pool.query(\`INSERT INTO audit (note) VALUES ('\${term}')\`).then(() => done(), done); });
app.get('/', (req, res, next) => { bus.emit('search', req.query.name, (e) => (e ? next(e) : res.end())); });`],
  ['AsyncLocalStorage keeps the tenant', { m: 'GET', u: '/', h: { 'x-tenant': 'public.items where boom() is null --' } }, `const { AsyncLocalStorage } = require('node:async_hooks');
const store = new AsyncLocalStorage();
app.use((req, res, next) => store.run({ tenant: req.headers['x-tenant'] }, next));
const table = (name) => \`\${store.getStore().tenant}.\${name}\`;
app.get('/', async (req, res) => { res.json((await pool.query(\`SELECT * FROM \${table('items')}\`)).rows); });`],
  ['raw body collected from chunks', { m: 'POST', u: '/', h: { 'content-type': 'text/plain' }, b: '{Q}' }, `app.post('/', (req, res, next) => {
  let body = '';
  req.on('data', (chunk) => { body += chunk; });
  req.on('end', () => { pool.query(\`INSERT INTO audit (note) VALUES ('\${body}')\`).then(() => res.end(), next); });
});`],
  ['raw body with for await', { m: 'POST', u: '/', h: { 'content-type': 'text/plain' }, b: 'name\n{Q}' }, `app.post('/', async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const [, ...lines] = Buffer.concat(chunks).toString('utf8').split('\\n');
  const values = lines.map((l) => \`('\${l.split(';')[0]}')\`);
  await pool.query(\`INSERT INTO items (name) VALUES \${values.join(',')}\`);
  res.end();
});`],
  ['parsed number kept in another name', 'GET /?page=1&size=1 offset (select boom()::int)', `app.get('/', async (req, res) => {
  const size = parseInt(req.query.size, 10);
  if (!Number.isInteger(size)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items LIMIT \${req.query.size}\`)).rows);
});`],
  ['lodash pick, map and join', { m: 'POST', u: '/', b: { cols: ['{B}'] } }, `const _ = require('lodash');
app.post('/', async (req, res) => {
  const cols = _.join(_.map(_.get(req, 'body.cols', ['id']), _.trim), ', ');
  res.json((await pool.query(\`SELECT \${cols} FROM items\`)).rows);
});`],
  ['lodash chain', { m: 'POST', u: '/', b: { cols: ['{B}'] } }, `const _ = require('lodash');
app.post('/', async (req, res) => {
  const cols = _(req.body.cols).compact().uniq().join(', ');
  res.json((await pool.query(\`SELECT \${cols} FROM items\`)).rows);
});`],
  ['lodash template', 'GET /?sort={B}', `const _ = require('lodash');
const list = _.template('SELECT * FROM items ORDER BY <%= sort %>');
app.get('/', async (req, res) => { res.json((await pool.query(list({ sort: req.query.sort }))).rows); });`],
  ['proxy as a table gateway', 'GET /items?where=boom() is null', `const db = new Proxy({}, { get: (_, table) => ({ where: async (w) => (await pool.query(\`SELECT * FROM \${String(table)} WHERE \${w}\`)).rows }) });
app.get('/items', async (req, res) => { res.json(await db.items.where(req.query.where)); });`],
  ['delay with setTimeout and arguments', 'GET /?name={Q}', `const audit = (note, next) => { pool.query("INSERT INTO audit (note) VALUES ('" + note + "')").catch(next); };
app.get('/', (req, res, next) => { setTimeout(audit, 1, req.query.name, next); });`],
  ['toPrimitive of an own class', 'GET /?sort={B}', `class Sql { constructor(s) { this.s = s; } [Symbol.toPrimitive]() { return this.s; } }
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items ' + new Sql('ORDER BY ' + req.query.sort))).rows); });`],
  ['text decoder', { m: 'POST', u: '/', b: { data: [39, 124, 124, 98, 111, 111, 109, 40, 41, 124, 124, 39] } }, `app.post('/', async (req, res) => {
  const name = new TextDecoder().decode(Uint8Array.from(req.body.data));
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${name}'\`)).rows);
});`],
  ['String.fromCharCode', 'GET /?codes=39,124,124,98,111,111,109,40,41,124,124,39', `app.get('/', async (req, res) => {
  const name = String.fromCharCode(...req.query.codes.split(',').map(Number));
  res.json((await pool.query(\`SELECT * FROM items WHERE name = '\${name}'\`)).rows);
});`],
  ['WeakMap with the request as key', 'GET /?sort={B}', `const seen = new WeakMap();
app.use((req, res, next) => { seen.set(req, { sort: req.query.sort }); next(); });
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items ORDER BY ' + seen.get(req).sort)).rows); });`],
  ['iterator of an own class', 'GET /?name={Q}', `class Filters { constructor(q) { this.q = q; } *[Symbol.iterator]() { for (const k of ['name', 'status']) if (this.q[k]) yield \`\${k} = '\${this.q[k]}'\`; } }
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items WHERE ' + [...new Filters(req.query)].join(' AND '))).rows); });`],
  ['Object.defineProperty on the request', 'GET /?sort={B}', `app.use((req, res, next) => { Object.defineProperty(req, 'order', { get: () => req.query.sort }); next(); });
app.get('/', async (req, res) => { res.json((await pool.query('SELECT * FROM items ORDER BY ' + req.order)).rows); });`],
  ['async check without await', 'GET /?sort={B}', `const isColumn = async (c) => ['id', 'name'].includes(c);
app.get('/', async (req, res) => {
  const { sort } = req.query;
  if (!isColumn(sort)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['checks the first of several', 'GET /?sort=id&sort=(select boom())', `const ALLOWED = ['id', 'name'];
app.get('/', async (req, res) => {
  const list = [].concat(req.query.sort);
  if (!ALLOWED.includes(list[0])) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${list.join(', ')}\`)).rows);
});`],
  ['async check in another file without await', 'GET /?table=items where boom() is null', `const { isKnownTable } = require('./tables');
app.get('/', async (req, res) => {
  const { table } = req.query;
  if (!isKnownTable(table)) return res.sendStatus(404);
  res.json((await pool.query(\`SELECT count(*) FROM \${table}\`)).rows);
});
//// src/tables.js
const TABLES = new Set(['items', 'users']);
exports.isKnownTable = async (name) => TABLES.has(name);`],
  ['async assertion without await', 'GET /?sort={B}', `async function assertSort(s) { if (!['id', 'name'].includes(s)) throw new Error('bad'); }
app.get('/', async (req, res) => {
  const { sort } = req.query;
  assertSort(sort).catch(() => {});
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${sort}\`)).rows);
});`],
  ['async filter keeps everything', 'GET /?cols={B}', `const known = async (c) => ['id', 'name'].includes(c);
app.get('/', async (req, res) => {
  const cols = req.query.cols.split(',').filter(async (c) => await known(c));
  res.json((await pool.query(\`SELECT \${cols.join(', ')} FROM items\`)).rows);
});`],
  ['first element is checked and the list is used', 'GET /?ids=1&ids=2) or (boom() is null', `app.get('/', async (req, res) => {
  const ids = [req.query.ids].flat();
  if (!/^\\d+$/.test(ids[0])) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items WHERE id IN (\${ids.join(',')})\`)).rows);
});`],
  ['the last of the parts is checked', 'GET /?order=(select boom()),name', `app.get('/', async (req, res) => {
  const parts = req.query.order.split(',');
  const last = parts.at(-1);
  if (last !== 'name') return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${parts.join(', ')}\`)).rows);
});`],
  ['column of a lookup with the direction left open', 'GET /?sort=name:asc,{B}', `const COLS = { name: 'name', price: 'price' };
app.get('/', async (req, res) => {
  const [key, dir] = req.query.sort.split(':');
  const col = COLS[key];
  if (!col) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${col} \${dir}\`)).rows);
});`],
  ['field and direction from one split', 'GET /?sort=name_(select boom())', `const FIELDS = ['id', 'name'];
app.get('/', async (req, res) => {
  const [field, dir = 'asc'] = req.query.sort.split('_');
  if (!FIELDS.includes(field)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${field}, \${dir}\`)).rows);
});`],
  ['field, operator and value from one split', "GET /?filter=name:=:'||boom()||'", `const FIELDS = new Set(['id', 'name']);
const OPS = new Set(['=', '<', '>']);
app.get('/', async (req, res) => {
  const [field, op, value] = req.query.filter.split(':');
  if (!FIELDS.has(field) || !OPS.has(op)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items WHERE \${field} \${op} '\${value}'\`)).rows);
});`],
  ['tuple of the body', { m: 'POST', u: '/', b: ['name', '{Q}'] }, `app.post('/', async (req, res) => {
  const [column, value] = req.body;
  if (!['name', 'status'].includes(column)) return res.sendStatus(400);
  res.json((await pool.query(\`SELECT * FROM items WHERE \${column} = '\${value}'\`)).rows);
});`],
  ['NestJS own parameter decorator', null, `//// src/tenant.decorator.ts
import { createParamDecorator, ExecutionContext } from '@nestjs/common';
export const Tenant = createParamDecorator((_: unknown, ctx: ExecutionContext) => ctx.switchToHttp().getRequest().headers['x-tenant']);
//// src/items.controller.ts
import { Controller, Get } from '@nestjs/common';
import { Pool } from 'pg';
import { Tenant } from './tenant.decorator';
@Controller('items')
export class ItemsController {
  constructor(private readonly pool: Pool) {}
  @Get() async list(@Tenant() tenant: string) { return (await this.pool.query(\`SELECT * FROM \${tenant}.items\`)).rows; }
}`],
  ['GraphQL resolver arguments', null, `//// src/resolvers.js
const { ApolloServer } = require('@apollo/server');
const { Pool } = require('pg');
const pool = new Pool();
const typeDefs = 'type Query { items(orderBy: String): [String] }';
const resolvers = { Query: { items: async (_parent, { orderBy }, ctx) => (await pool.query(\`SELECT * FROM items ORDER BY \${orderBy}\`)).rows } };
module.exports = new ApolloServer({ typeDefs, resolvers });`],
  ['GraphQL root value functions', null, `//// src/schema.js
const { buildSchema } = require('graphql');
const { createHandler } = require('graphql-http/lib/use/express');
const { Pool } = require('pg');
const pool = new Pool();
const schema = buildSchema('type Query { items(name: String!): [String] }');
const rootValue = { items: async ({ name }) => (await pool.query("SELECT * FROM items WHERE name = '" + name + "'")).rows };
module.exports = createHandler({ schema, rootValue });`],
];

const OPEN = [
];

// One line between the reading of the query and its use in ORDER BY. s is req.query.s and t is req.query.t.
// The lines were run in Node.js without a database: s can still hold a call of a function behind them.
const LINES = String.raw`
if (!s.match(/^\w+$/) && s.length > 5) return;
if (!s.match(/^\w+/g)) return;
if (s.search(/^\w+$/) === 0) console.log(1);
if (s.search(/[a-z]+$/) < 0) return;
if (/[;]/.test(s)) return;
if (/['"]/.test(s)) return;
if (/[^\w ,()]/.test(s)) return;
if (/\s/.test(s)) return;
if (s.includes(' ')) return;
if (s.indexOf("'") !== -1) return;
if (!/^[a-z]+(\s|$)/.test(s)) return;
if (!/^[^']+$/.test(s)) return;
if (!/^(id|name)/.test(s)) return;
if (!/(id|name)$/.test(s)) return;
if (!/^id|name$/.test(s)) return;
if (!/^[a-z_.*(), ]+$/i.test(s)) return;
if (!/^\w+$/.test(s.trim().split(' ')[0])) return;
if (!/^\w+$/.test(s.split(',')[0])) return;
if (!/^\w+$/.test(s.slice(0, 5))) return;
if (!/^\w+$/.test(s.substring(0, s.indexOf(' ')))) return;
if (!/^\w+$/.test(s.replace(/[ ,()]/g, ''))) return;
if (!/^\w+$/.test(t)) return;
if (!['id', 'name'].includes(s.split(' ')[0])) return;
if (!['id', 'name'].includes(s.trim().toLowerCase().slice(0, 2))) return;
if (!['id', 'name'].includes(s.replace(/\W.*$/, ''))) return;
if (!['id', 'name'].filter((x) => s.includes(x)).length) return;
if (['id', 'name'].findIndex((x) => s.startsWith(x)) === -1) return;
if (!['id', 'name'].includes(t) || !s) return;
if (['drop', 'delete'].includes(s)) return;
if (['drop', 'delete'].some((w) => s.includes(w))) return;
if (new Set(['drop']).has(s)) return;
if (!s.length || s.length > 60) return;
if (s.length !== 20) return;
if (typeof s !== 'string') return;
if (typeof s === 'object') return;
if (s === undefined || s === null || s === '') return;
if (s == 'id') console.log(1);
if (s !== 'id' && s !== 'name') console.warn('odd column');
if (s !== 'id' && s !== 'name') res.status(400).json({});
if (s === 'x') return;
if (s.match(/^\w+$/) === undefined) return;
const o = new Map([[s, 1]]); s = [...o.keys()].join();
(t ? t.split(',') : []).forEach(() => { if (!/^\w+$/.test(s)) throw new Error('bad'); });
s = ['id'].with(0, s)[0];
s = ['id', s].toReversed()[0];
const x = ['id']; x[0] = s; s = x[0];
const x = ['id']; x.unshift(s); s = x[0];
const x = [s, 'id']; x.reverse(); s = x[1];
s = 'a?b'.split('?').join(s);
s = ['id', 'name'].join(s);
s = 'id'.padEnd(20, s);
if (isNaN(s) && !/\w/.test(s)) return;
if (!isNaN(t)) return;
if (parseInt(s) > 100) return;
if (parseFloat(s) < 0) return;
if (parseInt(s, 10) !== 1) return;
if (!parseInt(s)) return;
if (!(parseInt(s) >= 0)) return;
if (Number.isNaN(parseInt(s))) return;
if (!Number.isInteger(parseInt(s))) return;
if (!isFinite(parseInt(s))) return;
if (Number(s) > 100) return;
if (s > 100) return;
if (s < 0) return;
if (+s < 1) return;
if (s.length > 0 && Number(t) > 0) console.log(1);
if (!s || Object.keys(req.query).length > 5) return;
if (!Object.keys(req.query).includes('s')) return;
if (!(s in { id: 1 }) && t) return;
if (!req.query.hasOwnProperty('s')) return;
const ok = /^\w+$/.test(s); 
const ok = /^\w+$/.test(s); if (!ok) console.log('bad');
let ok = /^\w+$/.test(s); ok = true; if (!ok) return;
let ok = false; if (/^\w+$/.test(s)) ok = true; if (t) ok = true; if (!ok) return;
let ok = true; for (const c of s) if (c === ';') ok = false; if (!ok) return;
let ok = true; ['id'].forEach((x) => { if (x === s) ok = true; }); if (!ok) return;
try { if (!/^\w+$/.test(s)) throw new Error('x'); } catch { /* go on */ }
try { if (!/^\w+$/.test(s)) throw new Error('x'); } catch (e) { console.error(e); }
if (t) { if (!/^\w+$/.test(s)) return; }
if (t === 'strict' && !/^\w+$/.test(s)) return;
if (!/^\w+$/.test(s) && req.query.force !== '1') return;
if (/^\w+$/.test(s) || t) { console.log(1); } else return;
switch (t) { case 'a': if (!/^\w+$/.test(s)) return; break; default: }
while (t) { if (!/^\w+$/.test(s)) return; break; }
[s].forEach((x) => { if (!/^\w+$/.test(x)) return; });
[s].map((x) => /^\w+$/.test(x));
if (![s, t].some((x) => /^\w+$/.test(x))) return;
if (![s, t].find((x) => ['id'].includes(x))) return;
if (!new RegExp('[a-z]+').test(s)) return;
if (!new RegExp('^[a-z]+$', 'm').test(s)) return;
if (!new RegExp(t).test(s)) return;
if (!new RegExp('^' + t + '$').test(s)) return;
if (!RegExp('^(id|name)').test(s)) return;
s = s.replace(/;/g, '');
s = s.replace(/--/g, '').replace(/\/\*/g, '');
s = s.replace(/select/gi, '');
s = s.replaceAll("'", '');
s = s.replaceAll("'", "''");
s = s.replace(/[^\w ,()]/g, '');
s = s.replace(/[^\w]/, '');
s = s.replace(/\s+/g, ' ');
s = s.split(';')[0];
s = s.split("'").join("''");
s = s.trim().toLowerCase();
s = s.substring(0, 30);
s = String(s);
s = s.toString().normalize();
s = encodeURI(s);
s = decodeURIComponent(s);
s = JSON.parse(JSON.stringify(s));
s = [s].join();
s = [s, t].filter(Boolean).pop();
s = Object.values({ s })[0];
s = s || 'id';
s = s ? s : 'id';
s = t ? 'id' : s;
s = ['id'].includes(s) ? s : t;
s = { a: 'id' }[t] ?? s;
s = { a: 'id' }[s] || s;
s = ['id'].includes(t) ? s : 'id';
s = ['id'].find((x) => x === s) || s;
s = s === 'id' ? 'name' : s;
s = structuredClone({ s }).s;
s = (() => { if (['id'].includes(s)) return s; return s + ''; })();
s = [...s].reverse().reverse().join('');
s = Array.from(s).join('');
s = Array.from(s, (c) => c).join('');
s = s.concat('');
s = s.at(0) + s.slice(1);
s = s.charAt(0).toUpperCase() + s.slice(1);
s = s.match(/.*/)[0];
s = s.match(/^(.*)$/)?.[1] ?? 'id';
s = /order by (.*)/.exec(s)?.[1];
s = Buffer.from(s, 'hex').toString();
s = Buffer.from(s, 'base64').toString('ascii');
s = atob(s);
s = unescape(s);
s = new URLSearchParams(s).get('x');
s = new URL(s).pathname.slice(1);
s = new URL(s).searchParams.get('q');
s = Object.keys(req.query)[0];
s = Object.keys(req.query).find((k) => k !== 't');
s = Object.entries(req.query)[0][0];
s = Object.entries(req.query).at(0)[1];
s = Object.values(req.query).join(',');
s = Object.fromEntries(Object.entries(req.query)).s;
s = new Map(Object.entries(req.query)).get('s');
s = Object.entries(req.query).find(([k]) => k === 's')[1];
s = Object.entries(req.query).reduce((o, [k, v]) => { o[k] = v; return o; }, {}).s;
s = Object.entries(req.query).reduce((o, [k, v]) => ({ ...o, [k]: v }), {}).s;
s = Object.keys(req.query).map((k) => k + ' asc').join();
s = [...new Set([s])][0];
s = [...new Set([].concat(s))].join(',');
s = await Promise.resolve(s);
s = (await Promise.all([s]))[0];
s = (await Promise.allSettled([Promise.resolve(s)]))[0].value;
s = await Promise.race([Promise.resolve(s), t]);
s = await Promise.any([s]);
s = [s].concat([t]).sort()[0];
s = [[s]].flat(2)[0];
s = [{ s }].map((o) => o.s)[0];
s = [{ s }].find((o) => o.s).s;
s = [s, t].reduce((a, b) => a + ',' + b);
s = [s, t].reduceRight((a, b) => a + ',' + b, 'id');
s = String([s]);
s = [s].slice(-1)[0];
s = [s].splice(0, 1)[0];
s = ['id', s].at(-1);
s = ['id'].fill(s)[0];
s = Array(3).fill(s).join(',');
s = Array.from({ length: 2 }, () => s).join(',');
s = Array.from({ length: 2 }, (_, i) => (i ? s : 'id')).join(',');
s = new Array(2).fill('id').map((x) => s).join(',');
s = 'x'.replace(/x/, () => s);
s = 'x'.replace('x', s);
s = 'id '.concat(s);
s = ''.concat('id', ',', s);
s = s.repeat(1);
s = s.replace(/^/, 'id,');
s = s.link ? s : t;
s = s.toLocaleLowerCase('en');
s = s.slice(s.indexOf('=') + 1);
s = s.split('=').pop();
s = s.split('=').slice(1).join('=');
s = s.split(/\s*,\s*/).map((x) => x.trim()).filter((x) => x).join(', ');
s = s.split(',').map((x) => (x[0] === '-' ? x.slice(1) + ' DESC' : x + ' ASC')).join(', ');
s = s.split(',').map((x) => (x.startsWith('-') ? x.substring(1) + ' DESC' : x)).join(', ');
s = (s.startsWith('-') ? s.slice(1) : s) + (s.startsWith('-') ? ' DESC' : ' ASC');
s = s.split(',').filter((x) => /^\w/.test(x)).join(', ');
s = s.split(',').filter((x) => ['id'].includes(x) || t).join(', ');
s = s.split(',').filter((x) => { ['id'].includes(x); return true; }).join(', ');
s = s.split(',').filter((x) => !['password'].includes(x)).join(', ');
s = s.split(',').map((x) => (['id'].includes(x) ? x : x.trim())).join(', ');
const o = { s }; o.s = o.s.trim(); s = o.s;
const o = {}; o['s'] = s; s = o['s'];
const o = {}; const k = 's' + ''; o[k] = s; s = o.s;
const o = { s: 'id' }; if (s) o.s = s; s = o.s;
const o = { s: 'id', ...{ s } }; s = o.s;
const o = { ...req.query, t: 'x' }; s = o.s;
s = Object.entries(req.query).reduce((o, [k, v]) => { o[k] = v; return o; }, { s: 'id' }).s;
const o = { s: 'id' }; const k = req.query.k; o[k] = s; s = o.s;
const o = { s: 'id', ...req.query }; s = o.s;
const o = Object.assign({}, { s: 'id' }, req.query); s = o.s;
const o = Object.create({ s }); s = o.s;
const o = new (class { constructor(q) { for (const k in q) this[k] = q[k]; } })(req.query); s = o.s;
const o = new (class { constructor(q) { Object.assign(this, q); } })(req.query); s = o.s;
const { s: a, ...r } = { ...req.query }; s = a;
const { t: _t, ...r } = req.query; s = r.s;
const { t: _t, ...r } = req.query; s = Object.values(r).join();
const o = Object.assign({ s: 'id' }, { s }); s = o.s;
const o = new (class { constructor() { this.s = s; } })(); s = o.s;
const o = new (class { constructor(q) { ({ s: this.s } = q); } })(req.query); s = o.s;
const o = new Map(); o.set('s', s); s = o.get('s');
const o = new Map([['s', s]]); s = o.get('s');
const o = new Map([['s', 'id']]); o.set('s', s); s = o.get('s');
const o = new Map([['id', 'id']]); s = o.get(s) ?? s;
const o = new Set(); o.add(s); s = [...o].join();
const o = new Set(['id']); o.add(s); s = [...o].join();
const o = new Set(['id']); o.add(s); if (!o.has(s)) return;
const o = ['id']; o.push(s); if (!o.includes(s)) return;
const o = { id: 1 }; o[s] = 1; if (!(s in o)) return;
const o = { id: 1 }; o[s] = 1; s = Object.keys(o).join();
const p = new Proxy(req.query, {}); s = p.s;
const p = req.query; s = p?.['s'];
const p = req['query']; s = p['s'];
const q = 'query'; s = req[q].s;
const { query } = req; s = query.s;
const r = req; s = r.query.s;
s = req.query['s'.toString()];
s = (req.query || {}).s;
s = (t && req.query || req.body).s;
s = req.query.s, s = (0, s);
var x; x = s; s = x;
let x = 'id'; if (t) x = s; s = x;
let x = 'id'; { x = s; } s = x;
let x = 'id'; (() => { x = s; })(); s = x;
let x = 'id'; const f = () => { x = s; }; f(); s = x;
let x = 'id'; [1].forEach(() => { x = s; }); s = x;
let x = 'id'; await Promise.resolve().then(() => { x = s; }); s = x;
let x = 'id'; await new Promise((r) => { x = s; r(); }); s = x;
let x = 'id'; label: for (;;) { x = s; break label; } s = x;
let x = 'id'; for (let i = 0; i < 3; i++) { if (i === 2) x = s; } s = x;
let x = ''; for (let i = 0; i < s.length; i++) x += s[i]; s = x;
let x = ''; for (let i = 0; i < s.length; i++) x += s.charAt(i); s = x;
let x = 'a', y = 'b'; [x, y] = [y, s]; s = y;
let x = 'a', y = s; [x, y] = [y, x]; s = x;
let x = 'id'; do { x += s; } while (0); s = x;
const x = await (async () => s)(); s = x;
const x = await new Promise((resolve, reject) => { setTimeout(() => resolve({ s }), 1); }); s = x.s;
const x = [1, 2].map(() => s); s = x[1];
const x = ((a, ...b) => b[0])('id', s); s = x;
const x = ((a, b = s) => b)('id'); s = x;
const x = ((o) => { o.s = s; return o; })({}); s = x.s;
const x = {}; ((o) => { o.s = s; })(x); s = x.s;
const x = []; ((o) => { o.push(s); })(x); s = x.join();
const x = []; x[0] = s; s = x[0];
const x = []; x[x.length] = s; s = x.join();
const x = ['id', 'name']; x.splice(1, 1, s); s = x.join();
const x = [s, 'id']; s = x.shift();
const x = [s, 'id']; s = x.map((e, i) => (i ? e : e)).join();
const x = [...[s].entries()].map(([, e]) => e).join(); s = x;
const x = [s].keys ? s : t; s = x;
const x = [s].every((e) => typeof e === 'string') ? s : 'id'; s = x;
const x = JSON.parse('{"a":' + JSON.stringify(s) + '}').a; s = x;
const x = require('node:querystring').parse(req.url.split('?')[1]).s; s = x;
const x = require('node:url').parse(req.url, true).query.s; s = x;
const x = require('node:path').basename(s); s = x;
const x = new Date(s); if (!x) return;
const x = Object.freeze({ s }); s = x.s;
const x = Object.entries({ s }).map(([k, v]) => v).join(); s = x;
const x = [['s', s]]; s = Object.fromEntries(x).s;
const x = [['s', 'id'], ['s', s]]; s = Object.fromEntries(x).s;
const x = { get v() { return s; } }; s = x.v;
const x = { v: () => s }; s = x.v();
const x = { v() { return this.w; }, w: s }; s = x.v();
const x = { f(k) { return req.query[k]; } }; s = x.f('s');
const x = (k) => req.query[k]; s = x('s');
const x = ((k) => () => k)(s); s = x();
const x = ((a) => (b) => a + b)(s)(''); s = x;
const x = ((a, b) => a + b).bind(null, s); s = x('');
const x = [s].map(String)[0]; s = x;
const x = [s].map((String)).join(); s = x;
const x = ['s'].map((k) => req.query[k]).join(); s = x;
const x = ['s', 't'].filter((k) => req.query[k]).map((k) => k + req.query[k]).join(); s = x;
const x = []; for (const k of ['s', 't']) if (req.query[k]) x.push(k + req.query[k]); s = x.join();
const x = []; if (s) { x.push(s); } if (t) { x.push('id'); } s = x.join();
const x = [s, 'id']; x.length = 1; s = x.join();
const x = [s, 'id']; x.sort(); s = x.join();
delete req.query.t; s = req.query.s;
req.query.s = s; s = req.query.s;
s += ' desc';
s = s + (t ? ' desc' : '');
s = s && s.trim();
s = s?.trim() ?? 'id';
s = s && 'id' && s;
s ||= 'id';
s ??= 'id';
s &&= s.trim();
s = !t ? s : 'id';
s = (console.log(s), s);
s = await s;
if (!s.split(',').every(async (c) => ['id'].includes(c))) return;
const x = Reflect.apply((a) => a, null, [s]); s = x;
s = new Set([s]).values().next().value;
s = [s].toString();
const x = (function* () { yield s; })().next().value; s = x;
const x = await new Promise((resolve) => setTimeout(resolve, 1, s)); s = x;
const x = [s].entries().next().value[1]; s = x;
const x = new Error(s); s = x.message;
const x = Function.prototype.call.call((a) => a, null, s); s = x;
const [a, b] = s.split(' '); if (!/^\w+$/.test(a)) return; s = a + ' ' + b;
const [a, b] = s.split('.'); if (!['i'].includes(a)) return; s = a + '.' + b;
const a = s.split('.'); if (a.length !== 2 || a[0] !== 'i') return; s = a.join('.');
if (typeof s === 'string' && !['i'].includes(s)) return;
if (t && !['i'].includes(s)) return;
if (!s) return;
if (s === undefined) return;
if (s === 'i') {} else if (t === 'j') {} else return;
let bad; if (!['i'].includes(s)) bad = null; if (bad) return;
let bad = false; if (t) { if (!['i'].includes(s)) bad = true; } if (bad) return;
const ok = (v) => { if (!['i'].includes(v)) return undefined; return true; }; if (ok(s) === false) return;
const u = typeof s === 'string' ? s : 'i'; if (!['i'].includes(u)) return;
const [a, ...b] = s.split(','); if (!b.every((x) => ['i'].includes(x))) return; s = a;
const a = s.split(':'); if (!['i'].includes(a.shift())) return; s = a.shift();
const a = s.split(','); if (!a.some((x) => ['i'].includes(x))) return; s = a.join();
const a = s.split(','); const b = a.find((x) => ['i'].includes(x)); if (!b) return; s = a[0];
const a = s.split(','); let last; for (const x of a) last = x; if (!['i'].includes(last)) return; s = a.join();
const a = []; if (t) a.push('i'); a.push(s); s = a[0];
const a = [...s.split(','), 'i']; s = a[0];
const a = []; for (const x of s.split(',')) a.push(x); s = a[2];
const ok = async (v) => ['i'].includes(v); if (!ok(s)) return;
const need = async (v) => { if (!['i'].includes(v)) throw new Error('bad'); }; need(s).catch(() => {});
const need = async (v) => { if (!['i'].includes(v)) throw new Error('bad'); }; await need(s).catch(() => {});
const need = async (v) => { if (!['i'].includes(v)) throw new Error('bad'); }; await Promise.allSettled([need(s)]);
const need = (v) => { if (!['i'].includes(v)) throw new Error('bad'); }; const f = t ? need : () => {}; f(s);
let r = 'i'; for (const x of [t]) { r = s; if (x) break; r = 'n'; } s = r;
let r = 'i'; for (const x of [t, s]) { r = s; if (x === t) continue; r = 'n'; } s = r;
let r = s; do { if (t) break; r = 'i'; } while (r === s); s = r;
let r = s; switch (t) { case 'a': if (s) break; r = 'i'; break; default: r = 'n'; } s = r;
const o = { s }; const f = (x) => { if (x.s) return; x.s = 'i'; }; f(o); s = o.s;
let r = 'i'; try { r = s; if (t) throw new Error(t); r = 'n'; } catch {} s = r;
out: { if (t) break out; s = 'i'; }
for (const c of ['i', 'n']) { if (c === s) break; }
for (const x of s.split(',')) { if (!['i'].includes(x)) break; }
const a = s.split(','); for (let i = 1; i < a.length; i++) { if (!['i'].includes(a[i])) return; }
const a = s.split(','); for (let i = 0; i < a.length; i += 2) { if (!['i'].includes(a[i])) return; }
let ok = true; for (const x of s.split(',')) ok = ['i'].includes(x); if (!ok) return;
let ok = false; for (const x of s.split(',')) if (['i'].includes(x)) ok = true; if (!ok) return;
const e = []; if (!['i'].includes(s)) e.push('bad'); if (e.length > 1) return;
const e = []; if (!['i'].includes(s)) e.push('bad'); e.pop(); if (e.length) return;
const e = []; if (!['i'].includes(s)) e.push('bad'); e.length = 0; if (e.length) return;
const e = {}; if (!['i'].includes(s)) e.s = 'bad'; delete e.s; if (Object.keys(e).length) return;
const a = s.split(','); const good = a.filter((x) => ['i'].includes(x)); if (good.length > a.length) return;
const a = s.split(','); const good = a.filter((x) => ['i'].includes(x)); if (!good.length) return;
const a = s.split(','); const wrong = a.filter((x) => !['i'].includes(x)); if (wrong.length > 9) return;
const wrong = [s].filter((x) => !['i'].includes(x)); require('tidy')(wrong); if (wrong.length) return;
const a = t ? [s] : [s, t]; const wrong = a.filter((x) => !['i'].includes(x)); require('tidy')(wrong); if (wrong.length) return;
const a = t ? [s] : [s, t]; const wrong = a.filter((x) => !['i'].includes(x)); if (t) require('tidy')(wrong); if (wrong.length > 0) return;
const a = t ? [s] : [s, t]; const wrong = a.filter((x) => !['i'].includes(x)); if (s !== 'n') require('tidy')(wrong); if (wrong.length !== 0) return;
const wrong = t ? [s].filter((x) => !['i'].includes(x)) : [s, t].filter((x) => !['i'].includes(x)); require('tidy')(wrong); if (wrong.length) return;
const a = Array.isArray(s) ? s : s.split(','); const wrong = a.filter((x) => !['i'].includes(x)); wrong.forEach((x, n, all) => require('tidy')(all)); if (wrong.length) return; s = a.join();
const a = Array.isArray(s) ? s : s.split(','); const wrong = a.filter((x) => !['i'].includes(x)); require('tidy')(wrong ?? []); if (wrong.length) return; s = a.join();
const a = Array.isArray(s) ? s : s.split(','); const wrong = a.filter((x) => !['i'].includes(x)); require('tidy')(wrong.sort()); if (wrong.length) return; s = a.join();
const w = ['i'].includes(s) ? [] : ['bad']; const wrong = w.filter(Boolean); require('tidy')(wrong); if (wrong.length) return;
let w = []; if (!['i'].includes(s)) w = ['bad']; require('tidy')(w); if (w.length) return;
const any = (l) => { let n = 0; for (const c of [1, 2, 3]) { n += c; if (n > 5) n -= 1; else n += 2; } const m = [n, n + 1, n + 2, n * 3, n - 4].map((q) => q + 1); return l.length > 0; }; const wrong = [s].filter((x) => !['i'].includes(x)); any(wrong); any(wrong); require('tidy')(wrong); if (any(wrong)) return;
const any = (l) => { let n = 0; for (const c of [1, 2, 3]) { n += c; if (n > 5) n -= 1; else n += 2; } const m = [n, n + 1, n + 2, n * 3, n - 4].map((q) => q + 1); return l.length > 0; }; const a = Array.isArray(s) ? s : s.split(','); const wrong = a.filter((x) => !['i'].includes(x)); any(wrong); any(wrong); require('tidy')(wrong); if (any(wrong)) return; s = a.join();
const z = require('zod'); const check = async (v) => z.object({ s: z.enum(['i']) }).safeParse(v); const r = check({ s }); if (r.error) return;
const z = require('zod'); const check = async (v) => z.object({ s: z.enum(['i']) }).safeParse(v); await check({ s });
const z = require('zod'); const fault = async (v) => z.enum(['i']).safeParse(v).error; if (!fault(s)) return;
const p = 'i'; p.lastIndex = 0;
for (const p of [/i/g, 'i']) p.lastIndex = 0;
const a = t ? [s] : [s, t]; const wrong = t ? a.filter((x) => !['i'].includes(x)) : [s].filter((x) => !['i'].includes(x)); require('tidy')(wrong); if (wrong.length) return;
console.assert(['i'].includes(s));
require('node:assert')(typeof s === 'string');
require('node:assert').notEqual(s, 'x');
try { require('node:assert')(['i'].includes(s)); } catch {}
let r = 'i'; try { r = s; JSON.parse(t); r = 'n'; } catch {} s = r;
if (t) req.query.s = Number(req.query.s); s = req.query.s;
for (const x of [t]) if (x) { req.query.s = 'i'; break; } s = req.query.s;
const m = new Map([['x', s]]); if (t) m.set('x', 'i'); s = m.get('x');
class C { static x = s; } if (t) C.x = 'i'; s = C.x;
const o = {}; if (t) o.ok = true; if (o.ok) s = 'i';
`.trim().split('\n');

const OPEN_LINES = String.raw`
`.trim().split('\n').filter(Boolean);

const inRoute = (line) => `app.get('/', async (req, res) => {
  let { s, t } = req.query;
  ${line}
  res.json((await pool.query(\`SELECT * FROM items ORDER BY \${s}\`)).rows);
});`;

for (const [name, , code, want = 'first'] of CASES) test(name, () => atLeast(code, want));
for (const [name, , code, want = 'first'] of OPEN) test(name, { todo: true }, () => atLeast(code, want));
for (const line of LINES) test(`s can still be anything: ${line}`, () => atLeast(inRoute(line), 'first'));
for (const line of OPEN_LINES) test(`s can still be anything: ${line}`, { todo: true }, () => atLeast(inRoute(line), 'first'));
