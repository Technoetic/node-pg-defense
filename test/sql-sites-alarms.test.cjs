'use strict';

// Safe code that builds SQL text, as companies write it. The list may name these places as 'low' or not at
// all; 'first' would send a reader to code that needs no repair. For every kind of check there are also wrong
// twins, where the check stands in the code and does not protect: they must stay 'first'.
//
// In the code samples ~ stands for a backtick and #{ for the start of a place in a template.

const test = require('node:test');
const assert = require('node:assert/strict');
const { listSqlSites } = require('../lib/sql-sites.cjs');

const code = (strings) => String.raw(strings).replaceAll('~', '`').replaceAll('#{', '${');
const VERSIONS = {
  express: '5.3.0', pg: '8.23.1', 'pg-format': '1.0.4', 'pg-promise': '12.9.0', postgres: '4.3.0', knex: '3.3.0', 'drizzle-orm': '0.45.4', kysely: '0.29.10',
  sequelize: '6.37.8', typeorm: '1.1.4', '@prisma/client': '7.0.0', zod: '4.1.0', joi: '18.0.0', fastify: '5.6.0', koa: '3.0.0', '@koa/router': '14.0.0',
};
function list(files, deps) {
  const dependencies = Object.fromEntries(deps.map((d) => [d, VERSIONS[d] ?? '1.0.0']));
  const all = [{ path: 'package.json', text: JSON.stringify({ name: 'sample', dependencies }) }];
  for (const [path, text] of Object.entries(files)) all.push({ path, text });
  return listSqlSites(all).sites;
}

// An express app with a pool. The body holds the routes.
const EXPRESS = [['express', 'pg'], (body) => ({ 'src/app.js': `const express = require('express');\nconst { Pool } = require('pg');\nconst app = express();\napp.use(express.json());\nconst pool = new Pool();\n${body}\napp.listen(3000);\n` })];
const EXPRESS_TS = [['express', 'pg'], (body) => ({ 'src/app.ts': `import express, { Request, Response, NextFunction } from 'express';\nimport { Pool } from 'pg';\nconst app = express();\napp.use(express.json());\nconst pool = new Pool();\n${body}\napp.listen(3000);\n` })];
// One route that reads req.query and req.body, for the short samples.
const ROUTE = [['express', 'pg'], (body) => EXPRESS[1](`app.post('/items', async (req, res) => {\n${body}\n});`)];
const using = (deps, head, [base, wrap] = ROUTE) => [[...base, ...deps], (body) => {
  const files = wrap(body);
  const [path] = Object.keys(files);
  return { [path]: head + '\n' + files[path] };
}];
const FILES = (...deps) => [deps, (files) => files];

const KINDS = {};
const kind = (name, samples) => { KINDS[name] = samples; };

kind('a list of names', {
  safe: [
    ['includes, answer 400', ROUTE, code`
      const SORTABLE = ['name', 'created_at', 'price'];
      const { sort } = req.query;
      if (!SORTABLE.includes(sort)) return res.status(400).json({ error: 'bad sort' });
      const { rows } = await pool.query(~SELECT * FROM items ORDER BY #{sort}~);
      res.json(rows);`],
    ['includes in a conditional expression', ROUTE, code`
      const allowed = ['name', 'price'];
      const sort = allowed.includes(req.query.sort) ? req.query.sort : 'name';
      const dir = req.query.dir === 'desc' ? 'DESC' : 'ASC';
      res.json((await pool.query('SELECT * FROM items ORDER BY ' + sort + ' ' + dir)).rows);`],
    ['a default first, replaced when allowed', ROUTE, code`
      let orderBy = 'id';
      if (req.query.sort && ['id', 'name'].includes(req.query.sort)) orderBy = req.query.sort;
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{orderBy}~)).rows);`],
    ['a list check after toLowerCase', ROUTE, code`
      const dir = String(req.query.dir || 'asc').toLowerCase();
      if (!['asc', 'desc'].includes(dir)) throw new Error('bad direction');
      res.json((await pool.query(~SELECT * FROM items ORDER BY id #{dir}~)).rows);`],
    ['the check reads upper case, the text takes the value itself', ROUTE, code`
      const dir = ['ASC', 'DESC'].includes(req.query.dir?.toUpperCase()) ? req.query.dir : 'ASC';
      res.json((await pool.query(~SELECT * FROM items ORDER BY id #{dir}~)).rows);`],
    ['indexOf', ROUTE, code`
      const columns = ['name', 'price'];
      if (columns.indexOf(req.query.sort) === -1) return res.sendStatus(400);
      res.json((await pool.query('SELECT * FROM items ORDER BY ' + req.query.sort)).rows);`],
    ['some with a comparison', ROUTE, code`
      const columns = ['name', 'price'];
      const sort = req.query.sort;
      if (!columns.some((c) => c === sort)) return res.sendStatus(400);
      res.json((await pool.query('SELECT * FROM items ORDER BY ' + sort)).rows);`],
    ['find returns the entry of the list', ROUTE, code`
      const COLUMNS = ['name', 'price', 'stock'];
      const column = COLUMNS.find((c) => c === req.query.sort) ?? 'name';
      res.json((await pool.query(~SELECT * FROM items ORDER BY "#{column}"~)).rows);`],
    ['find on a list of objects', ROUTE, code`
      const SORTS = [{ key: 'newest', sql: 'created_at DESC' }, { key: 'cheapest', sql: 'price ASC' }];
      const chosen = SORTS.find((s) => s.key === req.query.sort) || SORTS[0];
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{chosen.sql}~)).rows);`],
    ['find on a list of objects, then the value itself', ROUTE, code`
      const COLUMNS = [{ id: 'name', type: 'text' }, { id: 'price', type: 'number' }];
      const { sort } = req.query;
      const known = COLUMNS.find((c) => c.id === sort);
      if (!known) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['filter over the constant list', ROUTE, code`
      const FIELDS = ['id', 'name', 'price', 'stock'];
      const wanted = String(req.query.fields || '').split(',');
      const columns = FIELDS.filter((f) => wanted.includes(f));
      if (!columns.length) columns.push('id');
      res.json((await pool.query(~SELECT #{columns.join(', ')} FROM items~)).rows);`],
    ['filter of the requested names by the list', ROUTE, code`
      const FIELDS = ['id', 'name', 'price', 'stock'];
      const columns = String(req.query.fields || 'id').split(',').map((s) => s.trim()).filter((f) => FIELDS.includes(f));
      if (!columns.length) return res.status(400).end();
      res.json((await pool.query(~SELECT #{columns.map((c) => ~"#{c}"~).join(', ')} FROM items~)).rows);`],
    ['every name is checked, then joined', ROUTE, code`
      const FIELDS = new Set(['id', 'name', 'price']);
      const fields = String(req.query.fields).split(',');
      if (!fields.every((f) => FIELDS.has(f))) return res.status(400).end();
      res.json((await pool.query(~SELECT #{fields.join(', ')} FROM items~)).rows);`],
    ['a list of the names in a loop that refuses', ROUTE, code`
      const FIELDS = ['id', 'name', 'price'];
      const fields = [].concat(req.query.fields || 'id');
      for (const f of fields) {
        if (!FIELDS.includes(f)) return res.status(400).json({ error: 'unknown field ' + f });
      }
      res.json((await pool.query('SELECT ' + fields.join(',') + ' FROM items')).rows);`],
    ['the names that are not allowed are counted', ROUTE, code`
      const FIELDS = ['id', 'name', 'price'];
      const fields = String(req.query.fields).split(',');
      const unknown = fields.filter((f) => !FIELDS.includes(f));
      if (unknown.length > 0) return res.status(400).json({ unknown });
      res.json((await pool.query('SELECT ' + fields.join(',') + ' FROM items')).rows);`],
    ['a sign and a checked name', ROUTE, code`
      const raw = String(req.query.sort || 'id');
      const desc = raw.startsWith('-');
      const field = desc ? raw.slice(1) : raw;
      if (!['id', 'price'].includes(field)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{field} #{desc ? 'DESC' : 'ASC'}~)).rows);`],
    ['a name and a direction, split and checked', ROUTE, code`
      const [field, direction] = String(req.query.sort || 'id:asc').split(':');
      const column = ['id', 'price'].includes(field) ? field : 'id';
      const order = ['asc', 'desc'].includes(direction) ? direction : 'asc';
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{column} #{order}~)).rows);`],
    ['a list from another file', FILES('express', 'pg'), {
      'src/constants.js': code`module.exports.REPORT_COLUMNS = Object.freeze(['day', 'week', 'month']);`,
      'src/reports.js': code`
        const router = require('express').Router();
        const { Pool } = require('pg');
        const { REPORT_COLUMNS } = require('./constants');
        const pool = new Pool();
        router.get('/reports', async (req, res) => {
          const unit = req.query.unit;
          if (!REPORT_COLUMNS.includes(unit)) return res.status(422).end();
          const { rows } = await pool.query(~SELECT date_trunc('#{unit}', created_at) AS t, count(*) FROM orders GROUP BY 1~);
          res.json(rows);
        });
        module.exports = router;`,
    }],
  ],
  wrong: [
    ['the result of the check is only logged', ROUTE, code`
      const { sort } = req.query;
      if (!['name', 'price'].includes(sort)) console.warn('unknown sort', sort);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['the answer 400 is sent, and the code goes on', ROUTE, code`
      const { sort } = req.query;
      if (!['name', 'price'].includes(sort)) res.status(400).json({ error: 'bad sort' });
      const { rows } = await pool.query(~SELECT * FROM items ORDER BY #{sort}~);
      res.json(rows);`],
    ['another value is checked', ROUTE, code`
      if (!['name', 'price'].includes(req.query.sort)) return res.sendStatus(400);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort} #{req.query.dir}~)).rows);`],
    ['the text is searched for the word', ROUTE, code`
      const sort = String(req.query.sort);
      if (!sort.includes('price')) return res.sendStatus(400);
      res.json((await pool.query('SELECT * FROM items ORDER BY ' + sort)).rows);`],
    ['the condition is turned round', ROUTE, code`
      const { sort } = req.query;
      if (['name', 'price'].includes(sort)) return res.sendStatus(400);
      res.json((await pool.query('SELECT * FROM items ORDER BY ' + sort)).rows);`],
    ['the filter result is not used', ROUTE, code`
      const fields = String(req.query.fields).split(',');
      fields.filter((f) => ['id', 'name'].includes(f));
      res.json((await pool.query(~SELECT #{fields.join(', ')} FROM items~)).rows);`],
    ['some of the names instead of every name', ROUTE, code`
      const fields = String(req.query.fields).split(',');
      if (!fields.some((f) => ['id', 'name'].includes(f))) return res.status(400).end();
      res.json((await pool.query(~SELECT #{fields.join(', ')} FROM items~)).rows);`],
    ['the good names are counted and the others stay', ROUTE, code`
      const fields = String(req.query.fields).split(',');
      const known = fields.filter((f) => ['id', 'name'].includes(f));
      if (known.length === 0) return res.status(400).end();
      res.json((await pool.query(~SELECT #{fields.join(', ')} FROM items~)).rows);`],
    ['the default is the value itself', ROUTE, code`
      const SORTS = [{ key: 'newest', sql: 'created_at DESC' }];
      const chosen = SORTS.find((s) => s.key === req.query.sort)?.sql || req.query.sort;
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{chosen}~)).rows);`],
    ['the list grows from the request', ROUTE, code`
      const columns = ['id'];
      if (req.body.column) columns.push(req.body.column);
      const sort = columns.includes(req.query.sort) ? req.query.sort : 'id';
      res.json((await pool.query(~SELECT #{columns.join(', ')} FROM items ORDER BY #{sort}~)).rows);`],
  ],
});

kind('a table of names: object, Map, Set', {
  safe: [
    ['Set.has', ROUTE, code`
      const SORTABLE = new Set(['name', 'price']);
      const sort = req.query.sort ?? 'name';
      if (!SORTABLE.has(sort)) throw new TypeError('sort');
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['a Set of the values of an object', ROUTE, code`
      const ROLE = { ADMIN: 'admin', EDITOR: 'editor' };
      const roles = new Set(Object.values(ROLE));
      if (!roles.has(req.body.role)) return res.status(400).end();
      await pool.query(~GRANT app_#{req.body.role} TO CURRENT_USER~);
      res.end();`],
    ['Map.get with a default', ROUTE, code`
      const ORDER = new Map([['new', 'created_at DESC'], ['old', 'created_at ASC']]);
      const order = ORDER.get(req.query.order) ?? 'id ASC';
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{order}~)).rows);`],
    ['Map.get that refuses a missing entry', ROUTE, code`
      const TABLES = new Map(Object.entries({ users: 'app.users', items: 'app.items' }));
      const table = TABLES.get(req.body.entity);
      if (!table) return res.status(404).end();
      res.json((await pool.query(~SELECT count(*) FROM #{table}~)).rows);`],
    ['an object with Object.hasOwn', ROUTE, code`
      const SORT = { name: 'lower(name)', price: 'price' };
      if (!Object.hasOwn(SORT, req.query.sort)) return res.sendStatus(400);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{SORT[req.query.sort]}~)).rows);`],
    ['an object with a default', ROUTE, code`
      const SORT = { name: 'lower(name)', price: 'price' };
      const order = SORT[req.query.sort] || 'created_at';
      res.json((await pool.query('SELECT * FROM items ORDER BY ' + order)).rows);`],
    ['hasOwnProperty and the key itself', ROUTE, code`
      const COLUMNS = { name: true, price: true };
      const key = req.query.sort;
      if (!Object.prototype.hasOwnProperty.call(COLUMNS, key)) return res.sendStatus(400);
      res.json((await pool.query('SELECT * FROM items ORDER BY ' + key)).rows);`],
    ['in, then the entry', ROUTE, code`
      const COLUMNS = { name: 'i.name', price: 'i.price' };
      const key = req.query.sort in COLUMNS ? req.query.sort : 'name';
      res.json((await pool.query(~SELECT * FROM items i ORDER BY #{COLUMNS[key]}~)).rows);`],
    ['the table is asked for the entry, the text takes the key', ROUTE, code`
      const COLUMNS = { name: true, price: true };
      const { sort } = req.query;
      if (!COLUMNS[sort]) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['Object.keys of the table', ROUTE, code`
      const COLUMNS = { name: 'i.name', price: 'i.price' };
      const { sort } = req.query;
      if (!Object.keys(COLUMNS).includes(sort)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items i ORDER BY #{COLUMNS[sort]}~)).rows);`],
    ['a table in a table', ROUTE, code`
      const REPORTS = {
        sales: { table: 'sales', columns: { day: 'sold_on', sum: 'total' } },
        stock: { table: 'stock', columns: { day: 'counted_on', sum: 'amount' } },
      };
      const report = REPORTS[req.query.report];
      const column = report?.columns[req.query.by];
      if (!report || !column) return res.status(400).json({ error: 'unknown report' });
      res.json((await pool.query(~SELECT #{column}, count(*) FROM #{report.table} GROUP BY #{column}~)).rows);`],
    ['functions in a table', ROUTE, code`
      const FILTERS = { open: (n) => ~closed_at IS NULL AND owner = $#{n}~, closed: (n) => ~closed_at IS NOT NULL AND owner = $#{n}~ };
      const build = FILTERS[req.query.state] ?? FILTERS.open;
      res.json((await pool.query(~SELECT * FROM tickets WHERE #{build(1)}~, [req.body.owner])).rows);`],
    ['typed table: keyof typeof', EXPRESS_TS, code`
      const SORT_COLUMNS = { name: 'u.name', created: 'u.created_at' } as const;
      type SortKey = keyof typeof SORT_COLUMNS;
      const isSortKey = (v: unknown): v is SortKey => typeof v === 'string' && v in SORT_COLUMNS;
      app.get('/users', async (req: Request, res: Response) => {
        const key: SortKey = isSortKey(req.query.sort) ? req.query.sort : 'name';
        const { rows } = await pool.query(~SELECT u.* FROM users u ORDER BY #{SORT_COLUMNS[key]}~);
        res.json(rows);
      });`],
    ['typed table: Record with a fallback', EXPRESS_TS, code`
      const ORDER: Record<string, string> = { latest: 'created_at DESC', oldest: 'created_at ASC' };
      app.get('/users', async (req: Request, res: Response) => {
        const order = ORDER[req.query.order as string] ?? ORDER.latest;
        res.json((await pool.query(~SELECT * FROM users ORDER BY #{order}~)).rows);
      });`],
    ['the schema of a tenant from a table of the server', ROUTE, code`
      const TENANTS = Object.freeze({ 'a.example.com': 'tenant_a', 'b.example.com': 'tenant_b' });
      const schema = TENANTS[req.hostname];
      if (!schema) return res.status(404).end();
      const client = await pool.connect();
      try {
        await client.query(~SET search_path TO #{schema}, public~);
        res.json((await client.query('SELECT * FROM items')).rows);
      } finally { client.release(); }`],
  ],
  wrong: [
    ['the value itself when the table has no entry', ROUTE, code`
      const SORT = { name: 'lower(name)' };
      const order = SORT[req.query.sort] || req.query.sort;
      res.json((await pool.query('SELECT * FROM items ORDER BY ' + order)).rows);`],
    ['Map.get with the value as default', ROUTE, code`
      const ORDER = new Map([['new', 'created_at DESC']]);
      const order = ORDER.get(req.query.order) ?? req.query.order;
      res.json((await pool.query('SELECT * FROM items ORDER BY ' + order)).rows);`],
    ['hasOwn on the object from the request', ROUTE, code`
      if (!Object.hasOwn(req.query, 'sort')) return res.sendStatus(400);
      res.json((await pool.query('SELECT * FROM items ORDER BY ' + req.query.sort)).rows);`],
    ['a type assertion checks nothing', EXPRESS_TS, code`
      type SortKey = 'name' | 'created_at';
      app.get('/users', async (req: Request, res: Response) => {
        const sort = req.query.sort as SortKey;
        res.json((await pool.query(~SELECT * FROM users ORDER BY #{sort}~)).rows);
      });`],
    ['a table that is filled from the request', ROUTE, code`
      const columns = { id: 'id' };
      Object.assign(columns, req.body.columns);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{columns[req.query.sort] || 'id'}~)).rows);`],
  ],
});

kind('enums, switch and comparisons', {
  safe: [
    ['TypeScript enum with Object.values', EXPRESS_TS, code`
      enum SortBy { Name = 'name', Created = 'created_at' }
      app.get('/users', async (req: Request, res: Response) => {
        const sort = req.query.sort as SortBy;
        if (!Object.values(SortBy).includes(sort)) { res.status(400).end(); return; }
        res.json((await pool.query(~SELECT * FROM users ORDER BY #{sort}~)).rows);
      });`],
    ['TypeScript enum looked up by its key', EXPRESS_TS, code`
      enum Direction { asc = 'ASC', desc = 'DESC' }
      app.get('/users', async (req: Request, res: Response) => {
        const dir = Direction[req.query.dir as keyof typeof Direction] ?? Direction.asc;
        res.json((await pool.query(~SELECT * FROM users ORDER BY id #{dir}~)).rows);
      });`],
    ['a constant list with a type guard', EXPRESS_TS, code`
      const SORTS = ['name', 'created_at'] as const;
      type Sort = (typeof SORTS)[number];
      function isSort(v: unknown): v is Sort { return (SORTS as readonly unknown[]).includes(v); }
      app.get('/users', async (req: Request, res: Response) => {
        const { sort } = req.query;
        if (!isSort(sort)) { res.status(400).end(); return; }
        res.json((await pool.query(~SELECT * FROM users ORDER BY #{sort}~)).rows);
      });`],
    ['switch with default', ROUTE, code`
      let order;
      switch (req.query.sort) {
        case 'name': order = 'name ASC'; break;
        case 'price': order = 'price DESC'; break;
        default: order = 'id';
      }
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{order}~)).rows);`],
    ['switch that keeps the value in its cases', ROUTE, code`
      const { period } = req.query;
      switch (period) {
        case 'day':
        case 'week':
        case 'month': break;
        default: return res.status(400).end();
      }
      res.json((await pool.query(~SELECT date_trunc('#{period}', at), count(*) FROM hits GROUP BY 1~)).rows);`],
    ['switch in a function that throws', EXPRESS, code`
      function orderOf(name) {
        switch (name) {
          case 'new': return 'created_at DESC';
          case 'old': return 'created_at';
          default: throw new RangeError('order ' + name);
        }
      }
      app.get('/items', async (req, res) => {
        res.json((await pool.query('SELECT * FROM items ORDER BY ' + orderOf(req.query.order))).rows);
      });`],
    ['two comparisons that refuse', ROUTE, code`
      const { sort } = req.query;
      if (sort !== 'name' && sort !== 'price') return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['two comparisons that allow', ROUTE, code`
      const { sort } = req.query;
      if (sort === 'name' || sort === 'price') {
        const { rows } = await pool.query(~SELECT * FROM items ORDER BY #{sort}~);
        return res.json(rows);
      }
      res.status(400).end();`],
    ['a chain of else if', ROUTE, code`
      let table;
      if (req.body.type === 'user') table = 'users';
      else if (req.body.type === 'group') table = 'groups';
      else return res.status(400).end();
      await pool.query(~DELETE FROM #{table} WHERE id = $1~, [req.body.id]);
      res.end();`],
    ['nested conditional expressions', ROUTE, code`
      const span = req.query.span;
      const interval = span === 'week' ? '7 days' : span === 'month' ? '1 month' : '1 day';
      res.json((await pool.query(~SELECT count(*) FROM hits WHERE at > now() - interval '#{interval}'~)).rows);`],
    ['a regular expression picks a constant', ROUTE, code`
      const dir = /^desc$/i.test(req.query.dir) ? 'DESC' : 'ASC';
      res.json((await pool.query(~SELECT * FROM items ORDER BY id #{dir}~)).rows);`],
    ['a flag switches a fixed fragment', ROUTE, code`
      const archived = req.query.archived === 'true';
      const lock = req.body.lock ? ' FOR UPDATE' : '';
      const sql = 'SELECT * FROM items' + (archived ? '' : ' WHERE archived_at IS NULL') + ' ORDER BY id' + lock;
      res.json((await pool.query(sql)).rows);`],
  ],
  wrong: [
    ['or instead of and', ROUTE, code`
      const { sort } = req.query;
      if (sort !== 'name' || sort !== 'price') console.log('sort by', sort);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['the second comparison is always true', ROUTE, code`
      const { sort } = req.query;
      if (sort === 'name' || 'price') {
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);
      }`],
    ['the default of the switch is the value', ROUTE, code`
      let order;
      switch (req.query.sort) {
        case 'name': order = 'lower(name)'; break;
        default: order = req.query.sort;
      }
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{order}~)).rows);`],
    ['the switch has no default', ROUTE, code`
      const { period } = req.query;
      switch (period) {
        case 'day': console.log('daily'); break;
        case 'week': console.log('weekly'); break;
      }
      res.json((await pool.query(~SELECT date_trunc('#{period}', at) FROM hits~)).rows);`],
    ['one value is excluded, every other one passes', ROUTE, code`
      const { sort } = req.query;
      if (sort === 'password') return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
  ],
});

kind('functions and middleware that refuse', {
  safe: [
    ['an assert function', EXPRESS, code`
      const NAMES = ['users', 'items'];
      function assertTable(name) {
        if (!NAMES.includes(name)) throw new Error(~unknown table #{name}~);
      }
      app.delete('/:table/:id', async (req, res) => {
        assertTable(req.params.table);
        await pool.query(~DELETE FROM #{req.params.table} WHERE id = $1~, [req.params.id]);
        res.end();
      });`],
    ['a pick function with a fallback', EXPRESS, code`
      const pick = (value, allowed, fallback) => (allowed.includes(value) ? value : fallback);
      app.get('/items', async (req, res) => {
        const sort = pick(req.query.sort, ['name', 'price'], 'name');
        const dir = pick(req.query.dir, ['ASC', 'DESC'], 'ASC');
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort} #{dir}~)).rows);
      });`],
    ['a function that returns whether the name is good', EXPRESS, code`
      const isColumn = (name) => typeof name === 'string' && /^[a-z][a-z0-9_]*$/.test(name);
      app.get('/items', async (req, res) => {
        if (!isColumn(req.query.sort)) return res.status(400).end();
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['a function that returns an error text', EXPRESS, code`
      function problem(query) {
        if (!['name', 'price'].includes(query.sort)) return 'unknown sort';
        return null;
      }
      app.get('/items', async (req, res) => {
        const error = problem(req.query);
        if (error) return res.status(400).json({ error });
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['a middleware that answers 400', EXPRESS, code`
      function checkSort(req, res, next) {
        if (!['name', 'price'].includes(req.query.sort)) return res.status(400).json({ error: 'sort' });
        next();
      }
      app.get('/items', checkSort, async (req, res) => {
        const { rows } = await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~);
        res.json(rows);
      });`],
    ['a middleware with else', EXPRESS, code`
      const onlyKnownTables = (req, res, next) => {
        if (['users', 'items'].includes(req.params.table)) next();
        else res.status(404).end();
      };
      app.get('/count/:table', onlyKnownTables, async (req, res) => {
        res.json((await pool.query('SELECT count(*) FROM ' + req.params.table)).rows[0]);
      });`],
    ['a middleware made by a function', EXPRESS, code`
      const allow = (field, values) => (req, res, next) => (values.includes(req.query[field]) ? next() : res.status(400).end());
      app.get('/items', allow('sort', ['name', 'price']), allow('dir', ['asc', 'desc']), async (req, res) => {
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort} #{req.query.dir}~)).rows);
      });`],
    ['a middleware passes the checked value on', EXPRESS, code`
      function sorting(req, res, next) {
        const [column, dir] = String(req.query.sort || 'id:asc').split(':');
        if (!['id', 'name'].includes(column)) return next(new Error('sort'));
        res.locals.order = column + (dir === 'desc' ? ' DESC' : ' ASC');
        next();
      }
      app.get('/items', sorting, async (req, res) => {
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{res.locals.order}~)).rows);
      });`],
    ['app.param checks the parameter', EXPRESS, code`
      app.param('table', (req, res, next, table) => {
        if (!/^[a-z_]{1,40}$/.test(table)) return res.status(404).end();
        next();
      });
      app.get('/count/:table', async (req, res) => {
        res.json((await pool.query('SELECT count(*) FROM ' + req.params.table)).rows[0]);
      });`],
    ['a repository class that checks its own argument', FILES('express', 'pg'), {
      'src/db.js': code`const { Pool } = require('pg'); module.exports = new Pool({ connectionString: process.env.DATABASE_URL });`,
      'src/items.repository.js': code`
        const db = require('./db');
        class ItemsRepository {
          static SORTABLE = ['name', 'price'];
          async list({ sort = 'name', limit = 20 } = {}) {
            if (!ItemsRepository.SORTABLE.includes(sort)) throw new Error('invalid sort');
            const { rows } = await db.query(~SELECT * FROM items ORDER BY #{sort} LIMIT $1~, [limit]);
            return rows;
          }
        }
        module.exports = new ItemsRepository();`,
      'src/routes.js': code`
        const router = require('express').Router();
        const items = require('./items.repository');
        router.get('/items', async (req, res, next) => {
          try { res.json(await items.list({ sort: req.query.sort, limit: Number(req.query.limit) || 20 })); } catch (e) { next(e); }
        });
        module.exports = router;`,
    }],
    ['a base repository with names from its subclasses', FILES('express', 'pg'), {
      'src/base.ts': code`
        import { Pool } from 'pg';
        export abstract class BaseRepository<T> {
          constructor(protected readonly pool: Pool, protected readonly table: string, protected readonly columns: readonly string[]) {}
          async findById(id: string): Promise<T | null> {
            const { rows } = await this.pool.query(~SELECT #{this.columns.join(', ')} FROM #{this.table} WHERE id = $1~, [id]);
            return rows[0] ?? null;
          }
          async insert(values: Record<string, unknown>): Promise<T> {
            const names = this.columns.filter((c) => c in values);
            const marks = names.map((_, i) => ~$#{i + 1}~);
            const { rows } = await this.pool.query(~INSERT INTO #{this.table} (#{names.join(', ')}) VALUES (#{marks.join(', ')}) RETURNING *~, names.map((n) => values[n]));
            return rows[0];
          }
        }`,
      'src/users.ts': code`
        import { Pool } from 'pg';
        import { BaseRepository } from './base';
        export interface User { id: string; name: string; email: string }
        export class UserRepository extends BaseRepository<User> {
          constructor(pool: Pool) { super(pool, 'users', ['id', 'name', 'email']); }
        }`,
      'src/app.ts': code`
        import express from 'express';
        import { Pool } from 'pg';
        import { UserRepository } from './users';
        const app = express();
        app.use(express.json());
        const users = new UserRepository(new Pool());
        app.get('/users/:id', async (req, res) => { res.json(await users.findById(req.params.id)); });
        app.post('/users', async (req, res) => { res.json(await users.insert(req.body)); });
        app.listen(3000);`,
    }],
    ['http-errors', using(['http-errors'], `const createError = require('http-errors');`), code`
      const { column } = req.body;
      if (!['name', 'price'].includes(column)) throw createError(400, 'column');
      await pool.query(~UPDATE items SET #{column} = $1 WHERE id = $2~, [req.body.value, req.body.id]);
      res.end();`],
    ['assert from node', using([], `const assert = require('node:assert');`), code`
      const { column } = req.body;
      assert(['name', 'price'].includes(column), 'column');
      await pool.query(~UPDATE items SET #{column} = $1 WHERE id = $2~, [req.body.value, req.body.id]);
      res.end();`],
    ['a check inside try, the catch answers', ROUTE, code`
      let order;
      try {
        order = JSON.parse(req.query.order);
        if (!['name', 'price'].includes(order.by)) throw new Error('order');
      } catch {
        return res.status(400).end();
      }
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{order.by}~)).rows);`],
  ],
  wrong: [
    ['the middleware goes on in both cases', EXPRESS, code`
      function checkSort(req, res, next) {
        if (!['name', 'price'].includes(req.query.sort)) req.invalid = true;
        next();
      }
      app.get('/items', checkSort, async (req, res) => {
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['the middleware guards another route', EXPRESS, code`
      function checkSort(req, res, next) {
        if (!['name', 'price'].includes(req.query.sort)) return res.status(400).end();
        next();
      }
      app.get('/items', checkSort, async (req, res) => res.json((await pool.query('SELECT * FROM items')).rows));
      app.get('/orders', async (req, res) => {
        res.json((await pool.query(~SELECT * FROM orders ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['the result of the function is not used', EXPRESS, code`
      const isColumn = (name) => ['name', 'price'].includes(name);
      app.get('/items', async (req, res) => {
        isColumn(req.query.sort);
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['the error text is not looked at', EXPRESS, code`
      function problem(query) {
        if (!['name', 'price'].includes(query.sort)) return 'unknown sort';
        return null;
      }
      app.get('/items', async (req, res) => {
        const error = problem(req.query);
        if (error) console.warn(error);
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['the function returns the value in every case', EXPRESS, code`
      const pick = (value, allowed) => { if (!allowed.includes(value)) console.warn('not allowed', value); return value; };
      app.get('/items', async (req, res) => {
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{pick(req.query.sort, ['name'])}~)).rows);
      });`],
    ['the error of the check is swallowed', EXPRESS, code`
      function assertTable(name) { if (!['users', 'items'].includes(name)) throw new Error('table'); }
      app.get('/count/:table', async (req, res) => {
        try { assertTable(req.params.table); } catch (e) { console.error(e.message); }
        res.json((await pool.query('SELECT count(*) FROM ' + req.params.table)).rows[0]);
      });`],
    ['the middleware checks the query and the route reads the body', EXPRESS, code`
      const checkSort = (req, res, next) => (['name', 'price'].includes(req.query.sort) ? next() : res.status(400).end());
      app.post('/items', checkSort, async (req, res) => {
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.body.sort}~)).rows);
      });`],
  ],
});

kind('numbers', {
  safe: [
    ['Number and Number.isInteger', ROUTE, code`
      const limit = Number(req.query.limit);
      if (!Number.isInteger(limit) || limit < 1) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items LIMIT #{limit}~)).rows);`],
    ['parseInt with a default', ROUTE, code`
      const page = parseInt(req.query.page, 10) || 1;
      const size = Math.min(parseInt(req.query.size, 10) || 20, 100);
      res.json((await pool.query(~SELECT * FROM items ORDER BY id LIMIT #{size} OFFSET #{(page - 1) * size}~)).rows);`],
    ['bitwise or zero', ROUTE, code`
      res.json((await pool.query('SELECT * FROM items LIMIT ' + (req.query.limit | 0))).rows);`],
    ['unsigned shift and unary plus', ROUTE, code`
      res.json((await pool.query(~SELECT * FROM items LIMIT #{req.query.limit >>> 0} OFFSET #{Math.abs(+req.query.offset || 0)}~)).rows);`],
    ['Math.min and Math.max', ROUTE, code`
      const limit = Math.max(1, Math.min(100, Number(req.query.limit)));
      res.json((await pool.query(~SELECT * FROM items LIMIT #{limit}~)).rows);`],
    ['typeof number for a JSON body', ROUTE, code`
      if (typeof req.body.price !== 'number') return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items WHERE price < #{req.body.price}~)).rows);`],
    ['Number.isFinite on every value', ROUTE, code`
      const { min, max } = req.body;
      if (![min, max].every(Number.isFinite)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items WHERE price BETWEEN #{min} AND #{max}~)).rows);`],
    ['BigInt', ROUTE, code`
      const id = BigInt(req.body.id);
      res.json((await pool.query(~SELECT * FROM items WHERE id = #{id}~)).rows);`],
    ['parseFloat and toFixed', ROUTE, code`
      const price = parseFloat(req.body.price).toFixed(2);
      if (price === 'NaN') return res.status(400).end();
      await pool.query(~UPDATE items SET price = #{price} WHERE id = $1~, [req.body.id]);
      res.end();`],
    ['a list of numbers', ROUTE, code`
      const ids = String(req.query.ids).split(',').map(Number).filter(Number.isInteger);
      if (!ids.length) return res.json([]);
      res.json((await pool.query(~SELECT * FROM items WHERE id IN (#{ids.join(',')})~)).rows);`],
    ['a list of numbers with an arrow function', ROUTE, code`
      const ids = req.body.ids.map((id) => parseInt(id, 10));
      if (ids.some(Number.isNaN)) return res.status(400).end();
      res.json((await pool.query('SELECT * FROM items WHERE id IN (' + ids.join(', ') + ')')).rows);`],
    ['a helper that returns a number', EXPRESS, code`
      function toInt(value, fallback) {
        const n = Number.parseInt(value, 10);
        return Number.isNaN(n) ? fallback : n;
      }
      app.get('/items', async (req, res) => {
        const limit = toInt(req.query.limit, 50);
        res.json((await pool.query(~SELECT * FROM items LIMIT #{limit}~)).rows);
      });`],
    ['minutes for an interval', ROUTE, code`
      const minutes = Number(req.body.minutes) || 5;
      res.json((await pool.query(~SELECT * FROM hits WHERE at > now() - interval '#{minutes} minutes'~)).rows);`],
    ['validator.isInt', using(['validator'], `const validator = require('validator');`), code`
      if (!validator.isInt(String(req.query.year))) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM sales_#{req.query.year}~)).rows);`],
    ['the length of a list', ROUTE, code`
      const names = Array.isArray(req.body.names) ? req.body.names : [];
      const { rows } = await pool.query(~SELECT count(*) = #{names.length} AS ok FROM items WHERE name = ANY($1)~, [names]);
      res.json(rows[0]);`],
  ],
  wrong: [
    ['parseInt is only tested', ROUTE, code`
      if (isNaN(parseInt(req.query.limit, 10))) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items LIMIT #{req.query.limit}~)).rows);`],
    ['the number is tested against a range that NaN passes', ROUTE, code`
      const id = Number(req.body.id);
      if (id < 0) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items WHERE id = #{req.body.id}~)).rows);`],
    ['a default that keeps the text', ROUTE, code`
      const limit = req.query.limit || 20;
      res.json((await pool.query(~SELECT * FROM items LIMIT #{limit}~)).rows);`],
    ['the list is checked with parseInt and joined unchanged', ROUTE, code`
      const ids = String(req.query.ids).split(',');
      if (ids.map((x) => parseInt(x, 10)).some(Number.isNaN)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items WHERE id IN (#{ids.join(',')})~)).rows);`],
    ['plus joins texts', ROUTE, code`
      const offset = req.query.offset + 0;
      res.json((await pool.query('SELECT * FROM items OFFSET ' + offset)).rows);`],
    ['Number.isNaN is false for every text', ROUTE, code`
      if (Number.isNaN(req.query.limit)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items LIMIT #{req.query.limit}~)).rows);`],
  ],
});

kind('regular expressions', {
  safe: [
    ['anchored test, answer 400', ROUTE, code`
      const { sort } = req.query;
      if (!/^[a-z_]+$/.test(sort)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['a name pattern in a constant', EXPRESS, code`
      const IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;
      function identifier(name) {
        if (!IDENTIFIER.test(name)) throw new Error('Invalid identifier');
        return ~"#{name}"~;
      }
      app.get('/items', async (req, res) => {
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{identifier(req.query.sort)}~)).rows);
      });`],
    ['the pattern looks for a bad character', ROUTE, code`
      const { table } = req.body;
      if (/[^a-z0-9_]/i.test(table)) return res.status(400).end();
      res.json((await pool.query(~SELECT count(*) FROM #{table}~)).rows);`],
    ['replace removes everything else', ROUTE, code`
      const table = String(req.body.table).replace(/[^a-zA-Z0-9_]/g, '');
      res.json((await pool.query(~SELECT count(*) FROM "#{table}"~)).rows);`],
    ['replace keeps the digits', ROUTE, code`
      const phone = String(req.body.phone).replace(/\D/g, '');
      res.json((await pool.query(~SELECT * FROM users WHERE phone = '#{phone}'~)).rows);`],
    ['match and a group', ROUTE, code`
      const m = String(req.query.month).match(/^(\d{4})-(\d{2})$/);
      if (!m) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM sales_#{m[1]}_#{m[2]}~)).rows);`],
    ['exec with destructuring', ROUTE, code`
      const found = /^([a-z_]+)(?::(asc|desc))?$/.exec(req.query.sort || 'id');
      if (!found) return res.status(400).end();
      const [, column, dir = 'asc'] = found;
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{column} #{dir}~)).rows);`],
    ['new RegExp from a constant text', using([], `const NAME = new RegExp('^[a-z][a-z0-9_]*$');`), code`
      if (!NAME.test(req.body.table)) throw new Error('name');
      res.json((await pool.query('SELECT count(*) FROM ' + req.body.table)).rows);`],
    ['match as a condition', ROUTE, code`
      const { column } = req.body;
      if (!column || !column.match(/^\w+$/)) return res.status(400).end();
      res.json((await pool.query(~SELECT max(#{column}) FROM items~)).rows);`],
    ['a slug makes a schema name', ROUTE, code`
      const slug = String(req.body.name).toLowerCase().trim().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
      await pool.query(~CREATE SCHEMA IF NOT EXISTS tenant_#{slug}~);
      res.end();`],
    ['every element matches', ROUTE, code`
      const tags = req.body.tags;
      if (!Array.isArray(tags) || !tags.every((t) => /^[a-z0-9-]+$/.test(t))) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items WHERE tag IN (#{tags.map((t) => ~'#{t}'~).join(',')})~)).rows);`],
    ['the quote is doubled inside quotes', ROUTE, code`
      const name = String(req.body.name).replace(/'/g, "''");
      res.json((await pool.query(~SELECT * FROM items WHERE name = '#{name}'~)).rows);`],
    ['a name with its quotes doubled', EXPRESS, code`
      const quoteIdent = (name) => '"' + String(name).replace(/"/g, '""') + '"';
      app.get('/items', async (req, res) => {
        res.json((await pool.query('SELECT * FROM items ORDER BY ' + quoteIdent(req.query.sort))).rows);
      });`],
  ],
  wrong: [
    ['no anchors', ROUTE, code`
      if (!/[a-z_]+/.test(req.query.sort)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);`],
    ['only the start is anchored', ROUTE, code`
      if (!/^[a-z_]+/.test(req.query.sort)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);`],
    ['anchors of one line only', ROUTE, code`
      if (!/^[a-z_]+$/m.test(req.query.sort)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);`],
    ['the anchors belong to one alternative each', ROUTE, code`
      if (!/^name|price$/.test(req.query.sort)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);`],
    ['replace without g changes the first quote only', ROUTE, code`
      const name = String(req.body.name).replace("'", "''");
      res.json((await pool.query(~SELECT * FROM items WHERE name = '#{name}'~)).rows);`],
    ['doubled quotes outside quotes', ROUTE, code`
      const id = String(req.body.id).replace(/'/g, "''");
      res.json((await pool.query(~SELECT * FROM items WHERE id = #{id}~)).rows);`],
    ['doubled quotes in a text with backslashes', ROUTE, code`
      const name = String(req.body.name).replace(/'/g, "''");
      res.json((await pool.query(~SELECT * FROM items WHERE name = E'#{name}'~)).rows);`],
    ['the class lets spaces and brackets through', ROUTE, code`
      if (!/^[\w\s(),]+$/.test(req.query.sort)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);`],
  ],
});

kind('dates, UUIDs and generated names', {
  safe: [
    ['toISOString', ROUTE, code`
      const since = new Date(req.query.since);
      if (isNaN(since)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM hits WHERE at >= '#{since.toISOString()}'~)).rows);`],
    ['the day of an ISO text', ROUTE, code`
      const day = new Date(req.query.day).toISOString().slice(0, 10);
      const next = new Date(req.query.day).toISOString().split('T')[0];
      res.json((await pool.query(~SELECT * FROM hits WHERE at::date BETWEEN '#{day}' AND '#{next}'~)).rows);`],
    ['dayjs format', using(['dayjs'], `const dayjs = require('dayjs');`), code`
      const from = dayjs(req.query.from).format('YYYY-MM-DD');
      res.json((await pool.query(~SELECT * FROM hits WHERE at >= '#{from}'~)).rows);`],
    ['moment format', using(['moment'], `const moment = require('moment');`), code`
      const month = moment(req.query.month, 'YYYY-MM', true);
      if (!month.isValid()) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM sales_#{month.format('YYYY_MM')}~)).rows);`],
    ['date-fns format', using(['date-fns'], `const { format, parseISO } = require('date-fns');`), code`
      const day = format(parseISO(req.query.day), 'yyyy-MM-dd');
      res.json((await pool.query(~SELECT * FROM hits WHERE at::date = '#{day}'~)).rows);`],
    ['uuid validate', using(['uuid'], `const { validate: isUuid } = require('uuid');`), code`
      if (!isUuid(req.body.id)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items WHERE id = '#{req.body.id}'~)).rows);`],
    ['a UUID pattern', ROUTE, code`
      const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
      if (!UUID.test(req.body.id)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items WHERE id = '#{req.body.id}'~)).rows);`],
    ['validator.isUUID', using(['validator'], `const validator = require('validator');`), code`
      if (!validator.isUUID(req.body.id)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items WHERE id = '#{req.body.id}'~)).rows);`],
    ['a temporary table and a savepoint with a generated name', using([], `const { randomUUID } = require('node:crypto');`), code`
      const name = 'import_' + randomUUID().replace(/-/g, '');
      const client = await pool.connect();
      await client.query(~CREATE TEMP TABLE #{name} (LIKE items)~);
      await client.query(~SAVEPOINT sp_#{Date.now()}~);
      await client.query(~DROP TABLE #{name}~);
      client.release();
      res.end();`],
    ['a partition for the current month', EXPRESS, code`
      async function ensurePartition(when = new Date()) {
        const y = when.getUTCFullYear();
        const m = String(when.getUTCMonth() + 1).padStart(2, '0');
        const from = new Date(Date.UTC(y, when.getUTCMonth(), 1)).toISOString().slice(0, 10);
        const to = new Date(Date.UTC(y, when.getUTCMonth() + 1, 1)).toISOString().slice(0, 10);
        await pool.query(~CREATE TABLE IF NOT EXISTS hits_#{y}_#{m} PARTITION OF hits FOR VALUES FROM ('#{from}') TO ('#{to}')~);
      }
      setInterval(() => ensurePartition(), 86400000);
      ensurePartition();`],
  ],
  wrong: [
    ['Date.parse accepts a remark in brackets', ROUTE, code`
      if (isNaN(Date.parse(req.query.since))) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM hits WHERE at >= '#{req.query.since}'~)).rows);`],
    ['the date is made and the text is used', ROUTE, code`
      const since = new Date(req.query.since);
      if (isNaN(since)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM hits WHERE at >= '#{req.query.since}'~)).rows);`],
    ['the length of a UUID', ROUTE, code`
      if (req.body.id.length !== 36) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items WHERE id = '#{req.body.id}'~)).rows);`],
  ],
});

const ZOD = `const { z } = require('zod');`;
const FASTIFY = (sort) => ({ 'server.js': code`
  const fastify = require('fastify')({ logger: true });
  const { Pool } = require('pg');
  const pool = new Pool();
  const querystring = { type: 'object', properties: { sort: SORT, limit: { type: 'integer', default: 20 } } };
  fastify.get('/items', { schema: { querystring } }, async (request) => {
    const { sort, limit } = request.query;
    const { rows } = await pool.query(~SELECT * FROM items ORDER BY #{sort} LIMIT #{limit}~);
    return rows;
  });
  fastify.listen({ port: 3000 });`.replace('SORT', sort) });
const NEST = (decorator) => ({
  'src/main.ts': code`
    import { NestFactory } from '@nestjs/core';
    import { ValidationPipe } from '@nestjs/common';
    import { AppModule } from './app.module';
    async function bootstrap() {
      const app = await NestFactory.create(AppModule);
      app.useGlobalPipes(new ValidationPipe({ whitelist: true, transform: true }));
      await app.listen(3000);
    }
    bootstrap();`,
  'src/app.module.ts': code`
    import { Module } from '@nestjs/common';
    import { ItemsController } from './items.controller';
    import { ItemsService } from './items.service';
    @Module({ controllers: [ItemsController], providers: [ItemsService] })
    export class AppModule {}`,
  'src/list-items.dto.ts': code`
    import { IsIn, IsInt, IsOptional, IsString, Max } from 'class-validator';
    export class ListItemsDto {
      DECORATOR sort: string;
      @IsOptional() @IsInt() @Max(100) limit?: number;
    }`.replace('DECORATOR', decorator),
  'src/items.controller.ts': code`
    import { Controller, Get, Query } from '@nestjs/common';
    import { ItemsService } from './items.service';
    import { ListItemsDto } from './list-items.dto';
    @Controller('items')
    export class ItemsController {
      constructor(private readonly items: ItemsService) {}
      @Get() list(@Query() query: ListItemsDto) { return this.items.list(query); }
    }`,
  'src/items.service.ts': code`
    import { Injectable } from '@nestjs/common';
    import { Pool } from 'pg';
    import { ListItemsDto } from './list-items.dto';
    @Injectable()
    export class ItemsService {
      private readonly pool = new Pool();
      async list(dto: ListItemsDto) {
        const { rows } = await this.pool.query(~SELECT * FROM items ORDER BY #{dto.sort} LIMIT $1~, [dto.limit ?? 20]);
        return rows;
      }
    }`,
});
kind('validation libraries', {
  safe: [
    ['zod enum', using(['zod'], ZOD), code`
      const { sort, dir } = z.object({ sort: z.enum(['name', 'price']).default('name'), dir: z.enum(['asc', 'desc']).default('asc') }).parse(req.query);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort} #{dir}~)).rows);`],
    ['zod safeParse', using(['zod'], ZOD + `\nconst Query = z.object({ sort: z.enum(['name', 'price']), limit: z.coerce.number().int().max(100).default(20) });`), code`
      const parsed = Query.safeParse(req.query);
      if (!parsed.success) return res.status(400).json(parsed.error.issues);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{parsed.data.sort} LIMIT #{parsed.data.limit}~)).rows);`],
    ['zod pattern and uuid', using(['zod'], ZOD), code`
      const body = z.object({ table: z.string().regex(/^[a-z_]+$/), id: z.string().uuid() }).parse(req.body);
      res.json((await pool.query(~SELECT * FROM #{body.table} WHERE id = '#{body.id}'~)).rows);`],
    ['zod nativeEnum', using(['zod'], `import { z } from 'zod';`, EXPRESS_TS), code`
      enum Unit { Day = 'day', Week = 'week' }
      const Query = z.object({ unit: z.nativeEnum(Unit) });
      app.get('/hits', async (req: Request, res: Response) => {
        const { unit } = Query.parse(req.query);
        res.json((await pool.query(~SELECT date_trunc('#{unit}', at) FROM hits~)).rows);
      });`],
    ['zod in a middleware', using(['zod'], ZOD, EXPRESS), code`
      const validate = (schema) => (req, res, next) => {
        const result = schema.safeParse(req.body);
        if (!result.success) return res.status(400).json(result.error);
        req.body = result.data;
        next();
      };
      const Search = z.object({ sort: z.enum(['name', 'price']), q: z.string() });
      app.post('/search', validate(Search), async (req, res) => {
        res.json((await pool.query(~SELECT * FROM items WHERE name ILIKE $1 ORDER BY #{req.body.sort}~, ['%' + req.body.q + '%'])).rows);
      });`],
    ['zod keeps only the declared names', using(['zod'], ZOD + `\nconst Patch = z.object({ name: z.string(), price: z.number() }).partial();`), code`
      const patch = Patch.parse(req.body);
      const keys = Object.keys(patch);
      if (!keys.length) return res.status(400).end();
      await pool.query(~UPDATE items SET #{keys.map((k, i) => ~#{k} = $#{i + 2}~).join(', ')} WHERE id = $1~, [req.query.id, ...Object.values(patch)]);
      res.end();`],
    ['joi valid', using(['joi'], `const Joi = require('joi');\nconst schema = Joi.object({ sort: Joi.string().valid('name', 'price').default('name'), limit: Joi.number().integer().default(20) });`), code`
      const { error, value } = schema.validate(req.query);
      if (error) return res.status(400).json({ error: error.message });
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{value.sort} LIMIT #{value.limit}~)).rows);`],
    ['yup oneOf', using(['yup'], `const yup = require('yup');\nconst schema = yup.object({ sort: yup.string().oneOf(['name', 'price']).required() });`), code`
      const { sort } = await schema.validate(req.query);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['express-validator', using(['express-validator'], `const { query, validationResult } = require('express-validator');`, EXPRESS), code`
      app.get('/items', query('sort').isIn(['name', 'price']), async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['ajv enum', using(['ajv'], `const Ajv = require('ajv');\nconst validate = new Ajv().compile({ type: 'object', required: ['sort'], properties: { sort: { enum: ['name', 'price'] } } });`), code`
      if (!validate(req.body)) return res.status(400).json(validate.errors);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.body.sort}~)).rows);`],
    ['fastify schema', FILES('fastify', 'pg'), FASTIFY(`{ type: 'string', enum: ['name', 'price'], default: 'name' }`)],
    ['class-validator IsIn behind a ValidationPipe', FILES('@nestjs/common', '@nestjs/core', 'class-validator', 'pg'), NEST(`@IsIn(['name', 'price'])`)],
    ['Nest ParseIntPipe and ParseEnumPipe', FILES('@nestjs/common', 'pg'), { 'src/hits.controller.ts': code`
      import { Controller, Get, Param, ParseEnumPipe, ParseIntPipe, Query } from '@nestjs/common';
      import { Pool } from 'pg';
      enum Unit { Day = 'day', Week = 'week' }
      @Controller('hits')
      export class HitsController {
        private readonly pool = new Pool();
        @Get(':id')
        async hits(@Param('id', ParseIntPipe) id: number, @Query('unit', new ParseEnumPipe(Unit)) unit: Unit) {
          const { rows } = await this.pool.query(~SELECT date_trunc('#{unit}', at) FROM hits WHERE site = #{id}~);
          return rows;
        }
      }` }],
  ],
  wrong: [
    ['zod accepts any text', using(['zod'], ZOD), code`
      const { sort } = z.object({ sort: z.string().min(1).max(200) }).parse(req.query);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['zod safeParse is not looked at', using(['zod'], ZOD), code`
      const parsed = z.object({ sort: z.enum(['name', 'price']) }).safeParse(req.query);
      if (!parsed.success) console.warn(parsed.error);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);`],
    ['the error of joi is not looked at', using(['joi'], `const Joi = require('joi');`), code`
      const { value } = Joi.object({ sort: Joi.string().valid('name', 'price') }).validate(req.query);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{value.sort}~)).rows);`],
    ['express-validator without validationResult', using(['express-validator'], `const { query } = require('express-validator');`, EXPRESS), code`
      app.get('/items', query('sort').isIn(['name', 'price']), async (req, res) => {
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['ajv is asked and not obeyed', using(['ajv'], `const Ajv = require('ajv');\nconst validate = new Ajv().compile({ type: 'object', properties: { sort: { enum: ['name', 'price'] } } });`), code`
      if (!validate(req.body)) console.warn(validate.errors);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.body.sort}~)).rows);`],
    ['fastify schema with any text', FILES('fastify', 'pg'), FASTIFY(`{ type: 'string' }`)],
    ['class-validator accepts any text', FILES('@nestjs/common', '@nestjs/core', 'class-validator', 'pg'), NEST('@IsString()')],
    ['zod passthrough keeps the names that a sender adds', using(['zod'], ZOD), code`
      const patch = z.object({ name: z.string().optional() }).passthrough().parse(req.body);
      const keys = Object.keys(patch);
      await pool.query(~UPDATE items SET #{keys.map((k, i) => ~#{k} = $#{i + 2}~).join(', ')} WHERE id = $1~, [req.query.id, ...Object.values(patch)]);
      res.end();`],
  ],
});

// One route of an express app that uses another library than pg.
const LIBRARY = {
  'pg-promise': `const pgp = require('pg-promise')();\nconst db = pgp(process.env.DATABASE_URL);`,
  knex: `const knex = require('knex')({ client: 'pg' });`,
  postgres: `const postgres = require('postgres');\nconst sql = postgres(process.env.DATABASE_URL);`,
  sequelize: `const { Sequelize, DataTypes, Op, QueryTypes } = require('sequelize');\nconst sequelize = new Sequelize(process.env.DATABASE_URL);\nconst Item = sequelize.define('Item', { name: DataTypes.STRING, price: DataTypes.INTEGER });`,
};
const LIBRARY_TS = {
  'drizzle-orm': `import { drizzle } from 'drizzle-orm/node-postgres';\nimport { and, desc, eq, ilike, sql, SQL } from 'drizzle-orm';\nimport { integer, pgTable, text } from 'drizzle-orm/pg-core';\nconst items = pgTable('items', { id: integer('id'), name: text('name'), owner: text('owner') });\nconst db = drizzle(process.env.DATABASE_URL!);`,
  kysely: `import { Kysely, PostgresDialect, sql } from 'kysely';\nimport { Pool } from 'pg';\nconst db = new Kysely<any>({ dialect: new PostgresDialect({ pool: new Pool() }) });`,
  typeorm: `import { DataSource, ILike } from 'typeorm';\nimport { Item } from './item';\nconst ds = new DataSource({ type: 'postgres', entities: [Item] });`,
  '@prisma/client': `import { Prisma, PrismaClient } from '@prisma/client';\nconst prisma = new PrismaClient();`,
};
const route = (body) => `app.post('/items', async (req, res) => {\n${body}\n});\napp.listen(3000);\n`;
const WITH = (name) => [['express', name, 'pg'], (body) => (LIBRARY[name]
  ? { 'app.js': `const express = require('express');\nconst app = express();\napp.use(express.json());\n${LIBRARY[name]}\n${route(body)}` }
  : {
    'src/app.ts': `import express from 'express';\n${LIBRARY_TS[name]}\nconst app = express();\napp.use(express.json());\n${route(body)}`,
    'src/item.ts': `import { Column, Entity, PrimaryGeneratedColumn } from 'typeorm';\n@Entity() export class Item { @PrimaryGeneratedColumn() id: number; @Column() name: string; @Column() owner: string; }\n`,
  })];
const PG_FORMAT = using(['pg-format'], `const format = require('pg-format');`);

kind('quoting by the library', {
  safe: [
    ['pg escapeIdentifier and escapeLiteral', using([], `const { escapeIdentifier, escapeLiteral } = require('pg');`), code`
      await pool.query(~COMMENT ON TABLE #{escapeIdentifier(req.body.table)} IS #{escapeLiteral(req.body.text)}~);
      res.end();`],
    ['client.escapeIdentifier', ROUTE, code`
      const client = await pool.connect();
      try {
        await client.query('CREATE SCHEMA IF NOT EXISTS ' + client.escapeIdentifier(req.body.tenant));
      } finally { client.release(); }
      res.end();`],
    ['pg-format %I and %L', PG_FORMAT, code`
      const sql = format('SELECT * FROM items WHERE name = %L ORDER BY %I', req.body.name, req.query.sort);
      res.json((await pool.query(sql)).rows);`],
    ['pg-format with rows', PG_FORMAT, code`
      await pool.query(format('INSERT INTO items (name, price) VALUES %L', req.body.items.map((i) => [i.name, i.price])));
      res.end();`],
    ['pg-promise names and lists', WITH('pg-promise'), code`
      res.json(await db.any('SELECT $1:name FROM items WHERE id IN ($2:csv) ORDER BY $3~', [['id', 'name'], req.query.ids, req.query.sort]));`.replaceAll('`', '~')],
    ['pg-promise as.name', WITH('pg-promise'), code`
      res.json(await db.any('SELECT * FROM items ORDER BY ' + pgp.as.name(req.query.sort)));`],
    ['pg-promise helpers with a ColumnSet', WITH('pg-promise'), code`
      const cs = new pgp.helpers.ColumnSet(['?id', 'name', 'price'], { table: 'items' });
      await db.none(pgp.helpers.insert(req.body, cs) + ' ON CONFLICT (id) DO UPDATE SET ' + cs.assignColumns({ from: 'EXCLUDED', skip: 'id' }));
      await db.none(pgp.helpers.update(req.body, cs) + ' WHERE v.id = t.id');
      res.end();`],
    ['knex ?? and ?', WITH('knex'), code`
      const { rows } = await knex.raw('SELECT * FROM items WHERE name = ? ORDER BY ??', [req.query.name, req.query.sort]);
      res.json(rows);`],
    ['drizzle sql.identifier', WITH('drizzle-orm'), code`
      const result = await db.execute(sql~SELECT * FROM items WHERE name = #{req.query.name} ORDER BY #{sql.identifier(String(req.query.sort))}~);
      res.json(result.rows);`],
    ['postgres sql(name)', WITH('postgres'), code`
      const filter = req.query.name ? sql~WHERE name = #{req.query.name}~ : sql~~;
      res.json(await sql~SELECT * FROM items #{filter} ORDER BY #{sql(req.query.sort)}~);`],
    ['sequelize escape and replacements', WITH('sequelize'), code`
      const name = sequelize.escape(String(req.query.name));
      res.json(await sequelize.query(~SELECT * FROM items WHERE name = #{name} AND stock > :stock~, { replacements: { stock: req.query.stock }, type: QueryTypes.SELECT }));`],
    ['kysely sql.ref', WITH('kysely'), code`
      const { rows } = await sql~SELECT * FROM items WHERE name = #{req.query.name} ORDER BY #{sql.ref(String(req.query.sort))}~.execute(db);
      res.json(rows);`],
    ['Prisma tagged queries', WITH('@prisma/client'), code`
      const ids = String(req.query.ids).split(',');
      const where = req.query.name ? Prisma.sql~AND name = #{req.query.name}~ : Prisma.empty;
      res.json(await prisma.$queryRaw~SELECT * FROM items WHERE id IN (#{Prisma.join(ids)}) #{where}~);`],
  ],
  wrong: [
    ['pg-format %s', PG_FORMAT, code`
      res.json((await pool.query(format('SELECT * FROM items ORDER BY %s', req.query.sort))).rows);`],
    ['escapeLiteral inside quotes', using([], `const { escapeLiteral } = require('pg');`), code`
      res.json((await pool.query(~SELECT * FROM items WHERE name = '#{escapeLiteral(req.body.name)}'~)).rows);`],
    ['pg-promise :raw', WITH('pg-promise'), code`res.json(await db.any('SELECT * FROM items ORDER BY $1:raw', [req.query.sort]));`],
    ['a raw column of a ColumnSet', WITH('pg-promise'), code`
      const cs = new pgp.helpers.ColumnSet(['?id', 'name', 'price^'], { table: 'items' });
      await db.none(pgp.helpers.insert(req.body, cs) + ' ON CONFLICT (id) DO UPDATE SET ' + cs.assignColumns({ from: 'EXCLUDED', skip: 'id' }));
      res.end();`],
    ['pg-promise update with the keys of the body', WITH('pg-promise'), code`
      await db.none(pgp.helpers.update(req.body, null, 'items') + ' WHERE id = 1');
      res.end();`],
    ['the text of knex.raw', WITH('knex'), code`res.json((await knex.raw(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);`],
    ['drizzle sql.raw', WITH('drizzle-orm'), code`res.json(await db.execute(sql~SELECT * FROM items ORDER BY #{sql.raw(String(req.query.sort))}~));`],
    ['postgres unsafe', WITH('postgres'), code`res.json(await sql~SELECT * FROM items ORDER BY #{sql.unsafe(req.query.sort)}~);`],
    ['kysely sql.raw', WITH('kysely'), code`res.json(await sql~SELECT * FROM items ORDER BY #{sql.raw(String(req.query.sort))}~.execute(db));`],
    ['Prisma $queryRawUnsafe', WITH('@prisma/client'), code`res.json(await prisma.$queryRawUnsafe(~SELECT * FROM items ORDER BY #{req.query.sort}~));`],
  ],
});

kind('query builders', {
  safe: [
    ['knex builder', WITH('knex'), code`
      const q = knex('items').select('id', 'name').where({ owner: req.query.owner }).andWhere('name', 'ilike', ~%#{req.query.q}%~).orderBy('created_at', 'desc').limit(20);
      if (req.query.min) q.where('price', '>=', req.query.min);
      q.whereRaw('lower(name) = ?', [String(req.query.name).toLowerCase()]);
      res.json(await q);`],
    ['knex orderBy quotes the name', WITH('knex'), code`
      res.json(await knex('items').orderBy(req.query.sort, req.query.dir === 'desc' ? 'desc' : 'asc'));`],
    ['typeorm repository and builder', WITH('typeorm'), code`
      const repo = ds.getRepository(Item);
      const found = await repo.find({ where: { name: ILike(~%#{req.query.q}%~) }, order: { id: 'DESC' }, take: 20 });
      const sort = ['name', 'owner'].includes(String(req.query.sort)) ? String(req.query.sort) : 'id';
      const more = await repo.createQueryBuilder('item').where('item.owner = :owner', { owner: req.query.owner }).orderBy(~item.#{sort}~, 'ASC').getMany();
      res.json([found, more]);`],
    ['sequelize model', WITH('sequelize'), code`
      res.json(await Item.findAll({ where: { name: { [Op.iLike]: ~%#{req.query.q}%~ } }, order: [['name', 'ASC'], [sequelize.literal('price * stock'), 'DESC']], limit: 20 }));`],
    ['kysely builder', WITH('kysely'), code`
      let q = db.selectFrom('items').selectAll().where('name', 'like', ~#{req.query.q}%~);
      if (req.query.owner) q = q.where('owner', '=', String(req.query.owner));
      res.json(await q.orderBy('name', req.query.dir === 'desc' ? 'desc' : 'asc').execute());`],
    ['drizzle builder', WITH('drizzle-orm'), code`
      const filters: SQL[] = [eq(items.owner, String(req.query.owner))];
      if (req.query.q) filters.push(ilike(items.name, ~%#{req.query.q}%~));
      filters.push(sql~lower(#{items.name}) = #{req.query.name}~);
      res.json(await db.select().from(items).where(and(...filters)).orderBy(desc(items.id)));`],
    ['Prisma client', WITH('@prisma/client'), code`
      res.json(await prisma.item.findMany({ where: { name: { contains: String(req.query.q) } }, orderBy: { [String(req.query.sort)]: 'asc' }, take: 20 }));`],
    ['the text of a builder runs in another call', using([], `const { Pool } = require('pg');\nconst pool = new Pool();`, WITH('knex')), code`
      const { sql, bindings } = knex('items').where('owner', req.query.owner).toSQL().toNative();
      res.json((await pool.query(~SELECT count(*) FROM (#{sql}) AS x~, bindings)).rows);`],
  ],
  wrong: [
    ['whereRaw takes the text', WITH('knex'), code`res.json(await knex('items').whereRaw(~name = '#{req.query.name}'~));`],
    ['typeorm where takes the text', WITH('typeorm'), code`res.json(await ds.createQueryBuilder().select('i').from('item', 'i').where(~i.name = '#{req.query.name}'~).getMany());`],
    ['sequelize literal', WITH('sequelize'), code`res.json(await Item.findAll({ order: sequelize.literal(req.query.sort) }));`],
  ],
});

kind('placeholders and conditions', {
  safe: [
    ['placeholders from the index', ROUTE, code`
      const { ids } = req.body;
      const marks = ids.map((_, i) => ~$#{i + 1}~).join(', ');
      res.json((await pool.query(~SELECT * FROM items WHERE id IN (#{marks})~, ids)).rows);`],
    ['placeholders for rows', ROUTE, code`
      const { items } = req.body;
      const values = [];
      const rows = items.map((item, i) => {
        values.push(item.name, item.price);
        return ~($#{i * 2 + 1}, $#{i * 2 + 2})~;
      });
      await pool.query(~INSERT INTO items (name, price) VALUES #{rows.join(', ')}~, values);
      res.end();`],
    ['placeholders from fill and join', WITH('knex'), code`
      const ids = req.body.ids;
      res.json((await knex.raw(~SELECT * FROM items WHERE id IN (#{Array(ids.length).fill('?').join(',')})~, ids)).rows);`],
    ['placeholders from Array.from', ROUTE, code`
      const { ids } = req.body;
      const marks = Array.from({ length: ids.length }, (_, i) => '$' + (i + 1));
      await pool.query('DELETE FROM items WHERE id IN (' + marks.join(',') + ')', ids);
      res.end();`],
    ['conditions with params.length', ROUTE, code`
      const where = [];
      const params = [];
      if (req.query.status) { params.push(req.query.status); where.push(~status = $#{params.length}~); }
      if (req.query.q) { params.push(~%#{req.query.q}%~); where.push(~name ILIKE $#{params.length}~); }
      const filter = where.length ? ~WHERE #{where.join(' AND ')}~ : '';
      res.json((await pool.query(~SELECT * FROM items #{filter} ORDER BY id~, params)).rows);`],
    ['conditions with the result of push', ROUTE, code`
      const params = [];
      const where = ['deleted_at IS NULL'];
      if (req.query.owner) where.push(~owner = $#{params.push(req.query.owner)}~);
      if (req.query.min) where.push(~price >= $#{params.push(Number(req.query.min))}~);
      res.json((await pool.query('SELECT * FROM items WHERE ' + where.join(' AND '), params)).rows);`],
    ['a function that binds', ROUTE, code`
      const params = [];
      const bind = (value) => { params.push(value); return '$' + params.length; };
      let sql = ~SELECT * FROM items WHERE owner = #{bind(req.query.owner)}~;
      if (req.query.q) sql += ~ AND name ILIKE #{bind('%' + req.query.q + '%')}~;
      res.json((await pool.query(sql, params)).rows);`],
    ['a counter for the placeholders', ROUTE, code`
      let n = 1;
      let sql = 'SELECT * FROM items WHERE 1 = 1';
      const params = [];
      if (req.query.status) { sql += ~ AND status = $#{n++}~; params.push(req.query.status); }
      if (req.query.owner) { sql += ' AND owner = $' + n++; params.push(req.query.owner); }
      sql += ~ LIMIT $#{n}~;
      params.push(20);
      res.json((await pool.query(sql, params)).rows);`],
    ['a list of filters from constants', ROUTE, code`
      const FILTERS = { status: 'status = ', owner: 'owner_id = ', from: 'created_at >= ' };
      const params = [];
      const where = [];
      for (const [name, sql] of Object.entries(FILTERS)) {
        if (req.query[name] === undefined) continue;
        params.push(req.query[name]);
        where.push(sql + '$' + params.length);
      }
      res.json((await pool.query('SELECT * FROM items' + (where.length ? ' WHERE ' + where.join(' AND ') : ''), params)).rows);`],
    ['a query object with text and values', ROUTE, code`
      const query = { name: 'find-items', text: 'SELECT * FROM items WHERE name = $1', values: [req.body.name] };
      if (req.query.recent) query.text += " AND created_at > now() - interval '7 days'";
      res.json((await pool.query(query)).rows);`],
    ['a small statement builder of the package', FILES('express', 'pg'), {
      'src/where.js': code`
        class Where {
          constructor() { this.parts = []; this.values = []; }
          add(column, operator, value) {
            this.values.push(value);
            this.parts.push(~#{column} #{operator} $#{this.values.length}~);
            return this;
          }
          toString() { return this.parts.length ? 'WHERE ' + this.parts.join(' AND ') : ''; }
        }
        module.exports = Where;`,
      'src/app.js': code`
        const app = require('express')();
        const { Pool } = require('pg');
        const Where = require('./where');
        const pool = new Pool();
        app.get('/items', async (req, res) => {
          const where = new Where();
          if (req.query.name) where.add('name', 'ILIKE', req.query.name + '%');
          if (req.query.max) where.add('price', '<=', req.query.max);
          res.json((await pool.query(~SELECT * FROM items #{where}~, where.values)).rows);
        });`,
    }],
    ['ANY and a JSON value', ROUTE, code`
      await pool.query('UPDATE items SET tags = $2::jsonb WHERE id = ANY($1::int[])', [req.body.ids, JSON.stringify(req.body.tags)]);
      res.end();`],
  ],
  wrong: [
    ['one of the conditions takes the value', ROUTE, code`
      const where = [];
      const params = [];
      if (req.query.status) { params.push(req.query.status); where.push(~status = $#{params.length}~); }
      if (req.query.q) where.push(~name ILIKE '%#{req.query.q}%'~);
      res.json((await pool.query(~SELECT * FROM items WHERE #{where.join(' AND ')}~, params)).rows);`],
    ['map writes the values and not the index', ROUTE, code`
      const names = req.body.names.map((name, i) => ~'#{name}'~).join(', ');
      res.json((await pool.query(~SELECT * FROM items WHERE name IN (#{names})~)).rows);`],
    ['the column of the filter comes from the request', ROUTE, code`
      const params = [];
      const where = Object.entries(req.query).map(([name, value]) => ~#{name} = $#{params.push(value)}~);
      res.json((await pool.query('SELECT * FROM items WHERE ' + where.join(' AND '), params)).rows);`],
  ],
});

kind('columns for INSERT and UPDATE', {
  safe: [
    ['filter over the constant columns', ROUTE, code`
      const FIELDS = ['name', 'price', 'stock'];
      const used = FIELDS.filter((f) => req.body[f] !== undefined);
      if (!used.length) return res.status(400).end();
      const set = used.map((f, i) => ~#{f} = $#{i + 2}~).join(', ');
      await pool.query(~UPDATE items SET #{set} WHERE id = $1~, [req.query.id, ...used.map((f) => req.body[f])]);
      res.end();`],
    ['a loop over the constant columns', ROUTE, code`
      const sets = [];
      const params = [req.query.id];
      for (const field of ['name', 'price']) {
        if (field in req.body) {
          params.push(req.body[field]);
          sets.push(~"#{field}" = $#{params.length}~);
        }
      }
      if (!sets.length) return res.status(400).end();
      await pool.query('UPDATE items SET ' + sets.join(', ') + ' WHERE id = $1', params);
      res.end();`],
    ['the keys of the body, filtered', ROUTE, code`
      const ALLOWED = ['name', 'price'];
      const keys = Object.keys(req.body).filter((k) => ALLOWED.includes(k));
      const text = ~INSERT INTO items (#{keys.join(', ')}) VALUES (#{keys.map((_, i) => '$' + (i + 1)).join(', ')})~;
      await pool.query(text, keys.map((k) => req.body[k]));
      res.end();`],
    ['the entries of the body, filtered with a Set', ROUTE, code`
      const ALLOWED = new Set(['name', 'price']);
      const entries = Object.entries(req.body).filter(([k, v]) => ALLOWED.has(k) && v !== undefined);
      const set = entries.map(([k], i) => ~#{k} = $#{i + 1}~).join(', ');
      await pool.query(~UPDATE items SET #{set} WHERE id = $#{entries.length + 1}~, [...entries.map(([, v]) => v), req.query.id]);
      res.end();`],
    ['a loop over the body with continue', ROUTE, code`
      const COLUMNS = { name: 'name', unitPrice: 'unit_price' };
      const sets = [];
      const params = [];
      for (const [key, value] of Object.entries(req.body)) {
        const column = COLUMNS[key];
        if (!column) continue;
        params.push(value);
        sets.push(column + ' = $' + params.length);
      }
      params.push(req.query.id);
      await pool.query(~UPDATE items SET #{sets.join(', ')} WHERE id = $#{params.length}~, params);
      res.end();`],
    ['a loop over the body that refuses', ROUTE, code`
      const ALLOWED = ['name', 'price'];
      const updates = req.body;
      for (const key of Object.keys(updates)) {
        if (!ALLOWED.includes(key)) return res.status(400).json({ error: key });
      }
      const keys = Object.keys(updates);
      await pool.query(~UPDATE items SET #{keys.map((k, i) => ~#{k} = $#{i + 2}~).join(', ')} WHERE id = $1~, [req.query.id, ...Object.values(updates)]);
      res.end();`],
    ['lodash pick', using(['lodash'], `const _ = require('lodash');`), code`
      const data = _.pick(req.body, ['name', 'price']);
      const keys = Object.keys(data);
      await pool.query(~UPDATE items SET #{keys.map((k, i) => ~#{k} = $#{i + 1}~).join(', ')} WHERE id = $#{keys.length + 1}~, [...Object.values(data), req.query.id]);
      res.end();`],
    ['an object with named fields', ROUTE, code`
      const { name, price } = req.body;
      const row = { name, price, updated_at: new Date() };
      const cols = Object.keys(row);
      await pool.query(~INSERT INTO items (#{cols.join(', ')}) VALUES (#{cols.map((c, i) => ~$#{i + 1}~)})~, Object.values(row));
      res.end();`],
    ['reduce over the constant columns', ROUTE, code`
      const { text, values } = ['name', 'price'].reduce((acc, column) => {
        if (req.body[column] == null) return acc;
        acc.values.push(req.body[column]);
        acc.text += (acc.text ? ', ' : '') + column + ' = $' + acc.values.length;
        return acc;
      }, { text: '', values: [] });
      if (!text) return res.status(400).end();
      await pool.query('UPDATE items SET ' + text + ' WHERE id = $' + (values.length + 1), [...values, req.query.id]);
      res.end();`],
    ['snake case names of constant keys', ROUTE, code`
      const snake = (s) => s.replace(/[A-Z]/g, (c) => '_' + c.toLowerCase());
      const FIELDS = ['firstName', 'lastName'];
      const set = FIELDS.map((f, i) => ~#{snake(f)} = $#{i + 1}~).join(', ');
      await pool.query(~UPDATE users SET #{set} WHERE id = $3~, [...FIELDS.map((f) => req.body[f]), req.query.id]);
      res.end();`],
  ],
  wrong: [
    ['the keys of the body', ROUTE, code`
      const keys = Object.keys(req.body);
      await pool.query(~UPDATE items SET #{keys.map((k, i) => ~#{k} = $#{i + 1}~).join(', ')} WHERE id = 1~, Object.values(req.body));
      res.end();`],
    ['the filter looks at the value and not at the name', ROUTE, code`
      const keys = Object.keys(req.body).filter((k) => req.body[k] !== undefined);
      await pool.query(~INSERT INTO items (#{keys.join(', ')}) VALUES (#{keys.map((_, i) => '$' + (i + 1)).join(', ')})~, keys.map((k) => req.body[k]));
      res.end();`],
    ['the filter removes one name', ROUTE, code`
      const entries = Object.entries(req.body).filter(([k]) => k !== 'id');
      await pool.query(~UPDATE items SET #{entries.map(([k], i) => ~#{k} = $#{i + 1}~).join(', ')}~, entries.map(([, v]) => v));
      res.end();`],
    ['the loop over the body skips and the keys are read again', ROUTE, code`
      const ALLOWED = ['name', 'price'];
      const updates = req.body;
      for (const key of Object.keys(updates)) {
        if (!ALLOWED.includes(key)) continue;
      }
      const keys = Object.keys(updates);
      await pool.query(~UPDATE items SET #{keys.map((k, i) => ~#{k} = $#{i + 2}~).join(', ')} WHERE id = $1~, [req.query.id, ...Object.values(updates)]);
      res.end();`],
    ['the body is spread into the row', ROUTE, code`
      const row = { ...req.body, updated_at: new Date() };
      const cols = Object.keys(row);
      await pool.query(~INSERT INTO items (#{cols.join(', ')}) VALUES (#{cols.map((c, i) => ~$#{i + 1}~)})~, Object.values(row));
      res.end();`],
  ],
});

kind('migrations, seeds and scripts', {
  safe: [
    ['knex migration over constant tables', FILES('knex', 'pg'), { 'migrations/001_updated_at.js': code`
      const TABLES = ['users', 'items', 'orders'];
      exports.up = async (knex) => {
        for (const table of TABLES) {
          await knex.raw(~ALTER TABLE #{table} ADD COLUMN updated_at timestamptz~);
          await knex.raw(~CREATE TRIGGER #{table}_touch BEFORE UPDATE ON #{table} FOR EACH ROW EXECUTE FUNCTION touch()~);
        }
      };
      exports.down = async (knex) => { for (const t of [...TABLES].reverse()) await knex.raw('ALTER TABLE ' + t + ' DROP COLUMN updated_at'); };` }],
    ['typeorm migration with a class field', FILES('typeorm', 'pg'), { 'src/migrations/1700000000000-Roles.ts': code`
      import { MigrationInterface, QueryRunner } from 'typeorm';
      const ROLES = ['reader', 'writer'] as const;
      export class Roles1700000000000 implements MigrationInterface {
        name = 'Roles1700000000000';
        private readonly table = 'app_role';
        public async up(queryRunner: QueryRunner): Promise<void> {
          await queryRunner.query(~CREATE TYPE "role" AS ENUM (#{ROLES.map((r) => ~'#{r}'~).join(', ')})~);
          await queryRunner.query(~CREATE TABLE "#{this.table}" ("id" serial PRIMARY KEY, "role" "role")~);
        }
        public async down(queryRunner: QueryRunner): Promise<void> {
          await queryRunner.query(~DROP TABLE "#{this.table}"~);
        }
      }` }],
    ['node-pg-migrate', FILES('node-pg-migrate', 'pg'), { 'migrations/1_index.js': code`
      const NAME = 'items_name_idx';
      exports.up = (pgm) => { pgm.sql(~CREATE INDEX #{NAME} ON items (name)~); };
      exports.down = (pgm) => { pgm.sql(~DROP INDEX #{NAME}~); };` }],
    ['a seed over a constant list', FILES('pg'), { 'scripts/seed.js': code`
      const { Client } = require('pg');
      const COUNTRIES = [{ code: 'KR', name: 'Korea' }, { code: 'DE', name: 'Germany' }];
      async function main() {
        const client = new Client();
        await client.connect();
        const values = COUNTRIES.map((c) => ~('#{c.code}', '#{c.name}')~).join(',\n');
        await client.query(~INSERT INTO countries (code, name) VALUES #{values} ON CONFLICT DO NOTHING~);
        await client.end();
      }
      main();` }],
    ['the files of the migration folder', FILES('pg'), { 'scripts/migrate.js': code`
      const fs = require('node:fs');
      const path = require('node:path');
      const { Client } = require('pg');
      (async () => {
        const client = new Client();
        await client.connect();
        const dir = path.join(__dirname, 'sql');
        for (const file of fs.readdirSync(dir).filter((f) => f.endsWith('.sql')).sort()) {
          await client.query(fs.readFileSync(path.join(dir, file), 'utf8'));
          await client.query('INSERT INTO migrations (name) VALUES ($1)', [file]);
        }
        await client.end();
      })();` }],
    ['the schema name is set by the operator', FILES('pg'), { 'src/db.js': code`
      const { Pool } = require('pg');
      const SCHEMA = process.env.DB_SCHEMA || 'public';
      const pool = new Pool();
      exports.count = async () => (await pool.query(~SELECT count(*) FROM "#{SCHEMA}".items~)).rows[0];` }],
    ['names of the catalog, quoted', FILES('pg'), { 'scripts/truncate.js': code`
      const { Client, escapeIdentifier } = require('pg');
      async function reset() {
        const client = new Client();
        await client.connect();
        const { rows } = await client.query("SELECT tablename FROM pg_tables WHERE schemaname = 'public'");
        for (const { tablename } of rows) await client.query(~TRUNCATE #{escapeIdentifier(tablename)} CASCADE~);
        await client.end();
      }
      reset();` }],
    ['a job over constant tables', FILES('pg', 'node-cron'), { 'src/archive.js': code`
      const cron = require('node-cron');
      const { Pool } = require('pg');
      const pool = new Pool();
      const BATCH = 5000;
      const JOBS = [{ table: 'hits', column: 'at', days: 30 }, { table: 'mails', column: 'sent_at', days: 365 }];
      cron.schedule('0 3 * * *', async () => {
        for (const job of JOBS) {
          await pool.query(~DELETE FROM #{job.table} WHERE ctid IN (SELECT ctid FROM #{job.table} WHERE #{job.column} < now() - interval '#{job.days} days' LIMIT #{BATCH})~);
        }
      });` }],
  ],
  wrong: [
    ['a schema change with a name from the request', ROUTE, code`
      const { table } = req.body;
      await pool.query(~ALTER TABLE #{table} ADD COLUMN updated_at timestamptz~);
      res.end();`],
  ],
});

kind('text that is no SQL', {
  safe: [
    ['a search engine', using(['@elastic/elasticsearch'], `const { Client } = require('@elastic/elasticsearch');\nconst es = new Client({ node: process.env.ELASTIC_URL });`), code`
      const hits = await es.search({ index: 'items', query: { query_string: { query: ~name:#{req.query.q}*~ } } });
      await pool.query('INSERT INTO searches (q) VALUES ($1)', [req.query.q]);
      res.json(hits);`],
    ['a GraphQL request', using(['graphql-request'], `const { request } = require('graphql-request');`), code`
      const data = await request('https://api.example.com/graphql', ~query { items(where: { name: "#{req.query.name}" }) { id name } }~);
      await pool.query('INSERT INTO log (data) VALUES ($1)', [data]);
      res.json(data);`],
    ['log lines and errors', ROUTE, code`
      console.log(~Update item #{req.body.id} set by #{req.query.user}~);
      const { rowCount } = await pool.query('DELETE FROM items WHERE id = $1', [req.body.id]);
      if (!rowCount) throw new Error(~Could not delete from items where id = #{req.body.id}~);
      res.json({ message: ~Deleted from the list: #{req.body.id}~ });`],
    ['HTML', ROUTE, code`
      const esc = (s) => String(s).replace(/[&<>"']/g, (c) => '&#' + c.charCodeAt(0) + ';');
      const { rows } = await pool.query('SELECT id, name FROM items WHERE owner = $1', [req.query.owner]);
      res.send(~<h1>Select an item from #{esc(req.query.owner)}</h1><select name="item">#{rows.map((r) => ~<option value="#{r.id}">#{esc(r.name)}</option>~).join('')}</select>~);`],
    ['a program with arguments', using([], `const { execFile } = require('node:child_process');`), code`
      execFile('git', ['log', ~--author=#{req.query.author}~, '--', 'src'], (err, stdout) => res.send(stdout));`],
    ['Redis keys next to SQL', using(['ioredis'], `const Redis = require('ioredis');\nconst redis = new Redis();`), code`
      const key = ~items:#{req.query.owner}:#{req.query.sort}~;
      const cached = await redis.get(key);
      if (cached) return res.json(JSON.parse(cached));
      const { rows } = await pool.query('SELECT * FROM items WHERE owner = $1', [req.query.owner]);
      await redis.set(key, JSON.stringify(rows), 'EX', 60);
      res.json(rows);`],
    ['MongoDB', using(['mongodb'], `const { MongoClient } = require('mongodb');\nconst mongo = new MongoClient(process.env.MONGO_URL);`), code`
      const docs = await mongo.db('shop').collection('items').find({ name: { $regex: ~^#{req.query.q}~ } }).sort({ [req.query.sort]: 1 }).toArray();
      await pool.query('INSERT INTO searches (q) VALUES ($1)', [req.query.q]);
      res.json(docs);`],
    ['a prompt for a language model', using(['openai'], `const OpenAI = require('openai');\nconst openai = new OpenAI();`), code`
      const answer = await openai.chat.completions.create({ model: 'x', messages: [{ role: 'user', content: ~Select the best title from this list and update the text: #{req.body.titles}~ }] });
      await pool.query('UPDATE items SET title = $1 WHERE id = $2', [answer.choices[0].message.content, req.body.id]);
      res.end();`],
    ['an e-mail', using(['nodemailer'], `const mail = require('nodemailer').createTransport({});`), code`
      await mail.sendMail({ to: 'shop@example.com', subject: ~Order from #{req.body.name}~, text: ~Please create the order from #{req.body.name} and update the stock.~ });
      await pool.query('INSERT INTO mails (name) VALUES ($1)', [req.body.name]);
      res.end();`],
    ['a request to another service', ROUTE, code`
      const response = await fetch(~https://api.example.com/items?where=#{encodeURIComponent(req.query.q)}&order=#{req.query.sort}~);
      res.json(await response.json());`],
    ['an Apollo client whose method is called query', using(['@apollo/client'], `const { ApolloClient, gql } = require('@apollo/client');\nconst client = new ApolloClient({});`), code`
      const { data } = await client.query({ query: gql~query Items($name: String) { items(name: $name) { id } }~, variables: { name: req.query.name } });
      res.json(data);`],
  ],
  wrong: [
    ['the statement is logged and also runs', ROUTE, code`
      const sql = ~SELECT * FROM items WHERE name = '#{req.query.name}'~;
      console.log('running', sql);
      res.json((await pool.query(sql)).rows);`],
  ],
});

const DB = [['express', 'pg'], (sql) => {
  const [, name] = /FUNCTION (\w+)/.exec(sql);
  return {
    'db/functions.sql': sql,
    'src/app.js': `const app = require('express')();\nconst { Pool } = require('pg');\nconst pool = new Pool();\napp.get('/items', async (req, res) => {\n  res.json((await pool.query('SELECT * FROM ${name}($1)', [req.query.value])).rows);\n});\n`,
  };
}];
kind('functions in the database', {
  safe: [
    ['format with %I and USING', DB, code`
      CREATE FUNCTION find_items(p_sort text) RETURNS SETOF items LANGUAGE plpgsql AS $$
      BEGIN
        RETURN QUERY EXECUTE format('SELECT * FROM items WHERE owner = $1 ORDER BY %I', p_sort) USING current_user;
      END $$;`],
    ['quote_ident', DB, code`
      CREATE FUNCTION find_items(p_sort text) RETURNS SETOF items AS $body$
      DECLARE v_sql text;
      BEGIN
        v_sql := 'SELECT * FROM items ORDER BY ' || quote_ident(p_sort);
        RETURN QUERY EXECUTE v_sql;
      END;
      $body$ LANGUAGE plpgsql STABLE;`],
    ['quote_literal and quote_nullable', DB, code`
      CREATE FUNCTION find_items(p_name text) RETURNS SETOF items LANGUAGE plpgsql AS $$
      BEGIN
        RETURN QUERY EXECUTE 'SELECT * FROM items WHERE name = ' || quote_literal(p_name) || ' OR alias IS NOT DISTINCT FROM ' || quote_nullable(p_name);
      END $$;`],
    ['an integer argument', DB, code`
      CREATE FUNCTION find_items(p_limit integer) RETURNS SETOF items LANGUAGE plpgsql AS $$
      BEGIN
        RETURN QUERY EXECUTE 'SELECT * FROM items LIMIT ' || p_limit;
      END $$;`],
    ['a list in IF that raises', DB, code`
      CREATE FUNCTION find_items(p_sort text) RETURNS SETOF items LANGUAGE plpgsql AS $$
      BEGIN
        IF p_sort IS NULL OR p_sort NOT IN ('name', 'price') THEN
          RAISE EXCEPTION 'invalid sort %', p_sort;
        END IF;
        RETURN QUERY EXECUTE 'SELECT * FROM items ORDER BY ' || p_sort;
      END $$;`],
    ['CASE chooses fixed text', DB, code`
      CREATE FUNCTION find_items(p_sort text) RETURNS SETOF items LANGUAGE plpgsql AS $$
      DECLARE v_order text;
      BEGIN
        v_order := CASE p_sort WHEN 'name' THEN 'name ASC' WHEN 'new' THEN 'created_at DESC' ELSE 'id' END;
        RETURN QUERY EXECUTE 'SELECT * FROM items ORDER BY ' || v_order;
      END $$;`],
    ['no dynamic SQL', DB, code`
      CREATE FUNCTION find_items(p_name text) RETURNS SETOF items LANGUAGE sql STABLE AS $$
        SELECT * FROM items WHERE name ILIKE '%' || p_name || '%' ORDER BY id;
      $$;`],
    ['regclass', DB, code`
      CREATE FUNCTION count_rows(p_table regclass) RETURNS bigint LANGUAGE plpgsql AS $$
      DECLARE n bigint;
      BEGIN
        EXECUTE 'SELECT count(*) FROM ' || p_table INTO n;
        RETURN n;
      END $$;`],
  ],
  wrong: [
    ['format with %s', DB, code`
      CREATE FUNCTION find_items(p_sort text) RETURNS SETOF items LANGUAGE plpgsql AS $$
      BEGIN
        RETURN QUERY EXECUTE format('SELECT * FROM items ORDER BY %s', p_sort);
      END $$;`],
    ['the value stands between quotes', DB, code`
      CREATE FUNCTION find_items(p_name text) RETURNS SETOF items LANGUAGE plpgsql AS $$
      BEGIN
        RETURN QUERY EXECUTE 'SELECT * FROM items WHERE name = ''' || p_name || '''';
      END $$;`],
    ['NOT IN with a notice only', DB, code`
      CREATE FUNCTION find_items(p_sort text) RETURNS SETOF items LANGUAGE plpgsql AS $$
      BEGIN
        IF p_sort NOT IN ('name', 'price') THEN
          RAISE NOTICE 'unknown sort %', p_sort;
        END IF;
        RETURN QUERY EXECUTE 'SELECT * FROM items ORDER BY ' || p_sort;
      END $$;`],
  ],
});

const KOA = [['koa', '@koa/router', 'pg'], (body) => ({ 'app.js': code`
  const Koa = require('koa');
  const Router = require('@koa/router');
  const { Pool } = require('pg');
  const pool = new Pool();
  const router = new Router();
  router.get('/items', async (ctx) => {
    BODY
    ctx.body = (await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows;
  });
  new Koa().use(router.routes()).listen(3000);`.replace('BODY', body) })];
const TRPC = (sort) => ({ 'src/router.ts': code`
  import { initTRPC } from '@trpc/server';
  import { z } from 'zod';
  import { Pool } from 'pg';
  const pool = new Pool();
  const t = initTRPC.create();
  export const appRouter = t.router({
    items: t.procedure.input(z.object({ sort: SORT, limit: z.number().int() })).query(async ({ input }) => {
      const { rows } = await pool.query(~SELECT * FROM items ORDER BY #{input.sort} LIMIT #{input.limit}~);
      return rows;
    }),
  });`.replace('SORT', sort) });
kind('other frameworks', {
  safe: [
    ['koa with ctx.assert', KOA, code`const { sort = 'name' } = ctx.query; ctx.assert(['name', 'price'].includes(sort), 400, 'sort');`],
    ['koa with ctx.throw', KOA, code`const { sort } = ctx.query; if (!['name', 'price'].includes(sort)) ctx.throw(400, 'sort');`],
    ['next route handler', FILES('next', 'pg'), { 'app/api/items/route.ts': code`
      import { NextRequest, NextResponse } from 'next/server';
      import { pool } from '@/lib/db';
      const COLUMNS: Record<string, string> = { name: 'name', price: 'price' };
      export async function GET(request: NextRequest) {
        const sort = COLUMNS[request.nextUrl.searchParams.get('sort') ?? 'name'];
        if (!sort) return NextResponse.json({ error: 'sort' }, { status: 400 });
        const { rows } = await pool.query(~SELECT * FROM items ORDER BY #{sort}~);
        return NextResponse.json(rows);
      }`, 'lib/db.ts': code`import { Pool } from 'pg'; export const pool = new Pool();`, 'tsconfig.json': '{ "compilerOptions": { "paths": { "@/*": ["./*"] } } }' }],
    ['next pages api', FILES('next', 'pg'), { 'pages/api/items.js': code`
      import { Pool } from 'pg';
      const pool = new Pool();
      export default async function handler(req, res) {
        if (req.method !== 'GET') return res.status(405).end();
        const limit = Math.min(Number(req.query.limit) || 10, 50);
        const { rows } = await pool.query(~SELECT * FROM items LIMIT #{limit}~);
        res.status(200).json(rows);
      }` }],
    ['hono with a validator', FILES('hono', '@hono/zod-validator', 'zod', 'pg'), { 'src/index.ts': code`
      import { Hono } from 'hono';
      import { zValidator } from '@hono/zod-validator';
      import { z } from 'zod';
      import { Pool } from 'pg';
      const pool = new Pool();
      const app = new Hono();
      app.get('/items', zValidator('query', z.object({ sort: z.enum(['name', 'price']) })), async (c) => {
        const { sort } = c.req.valid('query');
        const { rows } = await pool.query(~SELECT * FROM items ORDER BY #{sort}~);
        return c.json(rows);
      });
      export default app;` }],
    ['hapi with joi', FILES('@hapi/hapi', 'joi', 'pg'), { 'server.js': code`
      const Hapi = require('@hapi/hapi');
      const Joi = require('joi');
      const { Pool } = require('pg');
      const pool = new Pool();
      const server = Hapi.server({ port: 3000 });
      server.route({
        method: 'GET', path: '/items',
        options: { validate: { query: Joi.object({ sort: Joi.string().valid('name', 'price').default('name') }) } },
        handler: async (request) => (await pool.query(~SELECT * FROM items ORDER BY #{request.query.sort}~)).rows,
      });
      server.start();` }],
    ['trpc input', FILES('@trpc/server', 'zod', 'pg'), TRPC(`z.enum(['name', 'price'])`)],
    ['an AWS Lambda function', FILES('pg'), { 'handler.js': code`
      const { Pool } = require('pg');
      const pool = new Pool();
      const SORT = { name: 'name', price: 'price' };
      exports.handler = async (event) => {
        const sort = SORT[event.queryStringParameters?.sort] ?? SORT.name;
        const { rows } = await pool.query(~SELECT * FROM items ORDER BY #{sort}~);
        return { statusCode: 200, body: JSON.stringify(rows) };
      };` }],
    ['node:http', FILES('pg'), { 'server.js': code`
      const http = require('node:http');
      const { Pool } = require('pg');
      const pool = new Pool();
      http.createServer(async (req, res) => {
        const url = new URL(req.url, 'http://localhost');
        const dir = url.searchParams.get('dir') === 'desc' ? 'DESC' : 'ASC';
        const { rows } = await pool.query(~SELECT * FROM items ORDER BY id #{dir}~);
        res.end(JSON.stringify(rows));
      }).listen(3000);` }],
    ['graphql resolver with a table', FILES('@apollo/server', 'graphql', 'pg'), { 'src/resolvers.js': code`
      const { Pool } = require('pg');
      const pool = new Pool();
      const ORDER = { NAME_ASC: 'name ASC', NAME_DESC: 'name DESC' };
      module.exports.resolvers = {
        Query: {
          items: async (_parent, args) => (await pool.query(~SELECT * FROM items WHERE owner = $1 ORDER BY #{ORDER[args.order] || ORDER.NAME_ASC}~, [args.owner])).rows,
        },
      };` }],
  ],
  wrong: [
    ['koa without a check', KOA, code`const { sort } = ctx.query;`],
    ['next route handler without a check', FILES('next', 'pg'), { 'app/api/items/route.ts': code`
      import { Pool } from 'pg';
      const pool = new Pool();
      export async function GET(request: Request) {
        const { searchParams } = new URL(request.url);
        const { rows } = await pool.query(~SELECT * FROM items ORDER BY #{searchParams.get('sort')}~);
        return Response.json(rows);
      }` }],
    ['trpc input with any text', FILES('@trpc/server', 'zod', 'pg'), TRPC('z.string()')],
  ],
});

kind('the same checks, written in other ways', {
  safe: [
    ['a bad value is replaced', ROUTE, code`
      let { sort, dir } = req.query;
      if (!sort || !['name', 'price'].includes(sort)) sort = 'name';
      if (dir !== 'asc' && dir !== 'desc') dir = 'asc';
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort} #{dir}~)).rows);`],
    ['the result of the check is kept in a variable', ROUTE, code`
      const { sort } = req.query;
      const valid = ['name', 'price'].includes(sort);
      if (!valid) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['the errors are collected', ROUTE, code`
      const errors = [];
      const { sort } = req.query;
      if (!['name', 'price'].includes(sort)) errors.push('sort');
      if (errors.length) return res.status(400).json({ errors });
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['next with an error', EXPRESS, code`
      app.get('/items', async (req, res, next) => {
        if (!['name', 'price'].includes(req.query.sort)) return next(new Error('sort'));
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['router.use with a check for all routes', EXPRESS, code`
      const router = express.Router();
      router.use((req, res, next) => {
        const { sort } = req.query;
        if (sort !== undefined && !['name', 'price'].includes(sort)) return res.status(400).end();
        next();
      });
      router.get('/items', async (req, res) => {
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort || 'name'}~)).rows);
      });
      app.use(router);`],
    ['a wrapper for async handlers', EXPRESS, code`
      const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
      app.get('/items', wrap(async (req, res) => {
        const sort = ['name', 'price'].includes(req.query.sort) ? req.query.sort : 'name';
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);
      }));`],
    ['a pair of the entries of a table', ROUTE, code`
      const SORT = { name: 'lower(name)', price: 'price' };
      const found = Object.entries(SORT).find(([key]) => key === req.query.sort);
      if (!found) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{found[1]}~)).rows);`],
    ['lodash includes', using(['lodash'], `const _ = require('lodash');`), code`
      if (!_.includes(['name', 'price'], req.query.sort)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);`],
    ['validator.isIn', using(['validator'], `const validator = require('validator');`), code`
      if (!validator.isIn(req.query.sort, ['name', 'price'])) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);`],
    ['assert.ok', using([], `const assert = require('assert');`), code`
      assert.ok(['name', 'price'].includes(req.query.sort));
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);`],
    ['a function of the package named invariant', EXPRESS, code`
      function invariant(condition, message) { if (!condition) throw new Error(message); }
      app.get('/items', async (req, res) => {
        invariant(['name', 'price'].includes(req.query.sort), 'sort');
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['for in over the body', ROUTE, code`
      const ALLOWED = ['name', 'price'];
      const sets = [];
      const params = [];
      for (const key in req.body) {
        if (ALLOWED.includes(key)) {
          params.push(req.body[key]);
          sets.push(~#{key} = $#{params.length}~);
        }
      }
      await pool.query(~UPDATE items SET #{sets.join(', ')} WHERE id = $#{params.length + 1}~, [...params, req.query.id]);
      res.end();`],
    ['fromEntries of the filtered entries', ROUTE, code`
      const ALLOWED = ['name', 'price'];
      const data = Object.fromEntries(Object.entries(req.body).filter(([key]) => ALLOWED.includes(key)));
      const cols = Object.keys(data);
      await pool.query(~INSERT INTO items (#{cols.join(', ')}) VALUES (#{cols.map((_, i) => ~$#{i + 1}~).join(', ')})~, Object.values(data));
      res.end();`],
    ['forEach over the constant columns', ROUTE, code`
      const sets = [];
      const params = [];
      ['name', 'price'].forEach((column) => {
        if (req.body[column] !== undefined) {
          params.push(req.body[column]);
          sets.push(column + ' = $' + params.length);
        }
      });
      await pool.query('UPDATE items SET ' + sets.join(', '), params);
      res.end();`],
    ['isNaN on the text and the text itself', ROUTE, code`
      const { id } = req.body;
      if (typeof id !== 'string' || isNaN(id)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items WHERE id = '#{id}'~)).rows);`],
    ['arithmetic makes a number', ROUTE, code`
      const page = Math.max(req.query.page - 1, 0);
      const size = Math.floor(req.query.size) || 10;
      res.json((await pool.query(~SELECT * FROM items LIMIT #{size} OFFSET #{page * size}~)).rows);`],
    ['lodash clamp and toInteger', using(['lodash'], `const _ = require('lodash');`), code`
      const limit = _.clamp(_.toInteger(req.query.limit), 1, 100);
      res.json((await pool.query(~SELECT * FROM items LIMIT #{limit}~)).rows);`],
    ['a hash in hex', using([], `const crypto = require('node:crypto');`), code`
      const hash = crypto.createHash('sha256').update(String(req.body.url)).digest('hex');
      res.json((await pool.query(~SELECT * FROM pages WHERE hash = '#{hash}'~)).rows);`],
    ['hex text of the bytes', ROUTE, code`
      const hex = Buffer.from(String(req.body.data)).toString('hex');
      await pool.query(~INSERT INTO blobs (data) VALUES ('\\x#{hex}')~);
      res.end();`],
    ['a random name', using([], `const crypto = require('crypto');`), code`
      const role = 'r_' + crypto.randomBytes(8).toString('hex');
      await pool.query(~CREATE ROLE #{role} NOLOGIN~);
      res.json({ role });`],
    ['a boolean value', ROUTE, code`
      const active = req.query.active === 'true';
      const own = Boolean(req.query.own);
      res.json((await pool.query(~SELECT * FROM items WHERE active = #{active} AND own IS #{!own}~)).rows);`],
    ['a pattern for a list of names', ROUTE, code`
      if (!/^[a-z_]+(,[a-z_]+)*$/.test(req.query.fields)) return res.status(400).end();
      res.json((await pool.query(~SELECT #{req.query.fields} FROM items~)).rows);`],
    ['a pattern with two words', ROUTE, code`
      const dir = String(req.query.dir);
      if (!/^(asc|desc)( nulls (first|last))?$/i.test(dir)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY price #{dir}~)).rows);`],
    ['a dotted name', ROUTE, code`
      const { table } = req.body;
      if (typeof table !== 'string' || !/^[a-z_]+\.[a-z_]+$/.test(table)) return res.status(400).end();
      res.json((await pool.query('SELECT count(*) FROM ' + table)).rows);`],
    ['JSON text with doubled quotes', ROUTE, code`
      const json = JSON.stringify(req.body).replace(/'/g, "''");
      await pool.query(~INSERT INTO events (data) VALUES ('#{json}')~);
      res.end();`],
    ['toLocaleDateString and a year', ROUTE, code`
      const year = new Date(req.query.day).getFullYear();
      if (!year) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM sales WHERE year = #{year}~)).rows);`],
    ['a timeout from the environment', using([], `const TIMEOUT = Number(process.env.STATEMENT_TIMEOUT) || 5000;`), code`
      const client = await pool.connect();
      await client.query(~SET statement_timeout = #{TIMEOUT}~);
      client.release();
      res.end();`],
    ['a transaction helper with a callback', EXPRESS, code`
      async function transaction(run) {
        const client = await pool.connect();
        try {
          await client.query('BEGIN');
          const result = await run(client);
          await client.query('COMMIT');
          return result;
        } catch (e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
      }
      const TABLES = { user: 'users', item: 'items' };
      app.delete('/:kind/:id', async (req, res) => {
        const table = TABLES[req.params.kind];
        if (!table) return res.sendStatus(404);
        await transaction((client) => client.query(~DELETE FROM #{table} WHERE id = $1~, [req.params.id]));
        res.end();
      });`],
    ['a getter of a subclass names the table', EXPRESS, code`
      class Store {
        get table() { throw new Error('abstract'); }
        find(id) { return pool.query(~SELECT * FROM #{this.table} WHERE id = $1~, [id]); }
      }
      class Items extends Store { get table() { return 'items'; } }
      const items = new Items();
      app.get('/items/:id', async (req, res) => res.json((await items.find(req.params.id)).rows[0]));`],
    ['a sub-query of typeorm', WITH('typeorm'), code`
      const qb = ds.getRepository(Item).createQueryBuilder('item');
      const sub = qb.subQuery().select('o.itemId').from('order', 'o').where('o.owner = :owner').getQuery();
      res.json(await qb.where(~item.id IN #{sub}~).setParameter('owner', req.query.owner).getMany());`],
    ['typeorm Raw with parameters', using([], `import { Raw } from 'typeorm';`, WITH('typeorm')), code`
      res.json(await ds.getRepository(Item).find({ where: { name: Raw((alias) => ~lower(#{alias}) = lower(:name)~, { name: req.query.name }) } }));`],
    ['sequelize order quotes the name', WITH('sequelize'), code`
      res.json(await Item.findAll({ order: [[req.query.sort, req.query.dir === 'desc' ? 'DESC' : 'ASC']] }));`],
    ['Prisma.raw with an allowed name', WITH('@prisma/client'), code`
      const sort = ['name', 'price'].includes(String(req.query.sort)) ? String(req.query.sort) : 'name';
      res.json(await prisma.$queryRaw~SELECT * FROM items WHERE owner = #{req.query.owner} ORDER BY #{Prisma.raw(~"#{sort}"~)}~);`],
    ['Prisma $queryRawUnsafe with bound values', WITH('@prisma/client'), code`
      res.json(await prisma.$queryRawUnsafe('SELECT * FROM items WHERE owner = $1 LIMIT $2', req.query.owner, Number(req.query.limit)));`],
    ['drizzle sql.join and a column by its key', WITH('drizzle-orm'), code`
      const ids = String(req.query.ids).split(',').map((id) => sql~#{id}~);
      const column = req.query.sort === 'owner' ? items.owner : items.name;
      res.json(await db.select().from(items).where(sql~#{items.id} IN (#{sql.join(ids, sql~, ~)})~).orderBy(sql~#{column} DESC~));`],
    ['postgres helpers for rows and columns', WITH('postgres'), code`
      const columns = ['name', 'price'];
      await sql~INSERT INTO items #{sql(req.body.items, columns)}~;
      await sql~UPDATE items SET #{sql(req.body, 'name', 'price')} WHERE id = #{req.query.id}~;
      res.end();`],
    ['pg-promise names in the text', WITH('pg-promise'), code`
      res.json(await db.any('SELECT * FROM items WHERE name = $<name> ORDER BY $<sort:name>', { name: req.query.name, sort: req.query.sort }));`],
    ['pg-promise as.format', WITH('pg-promise'), code`
      const where = pgp.as.format('WHERE owner = $1 AND name ILIKE $2', [req.query.owner, ~%#{req.query.q}%~]);
      res.json(await db.any(~SELECT * FROM items #{where}~));`],
    ['kysely dynamic.ref', WITH('kysely'), code`
      const { ref } = db.dynamic;
      res.json(await db.selectFrom('items').selectAll().orderBy(ref(String(req.query.sort))).execute());`],
    ['sql-template-strings', using(['sql-template-strings'], `const SQL = require('sql-template-strings');`), code`
      const query = SQL~SELECT * FROM items WHERE owner = #{req.query.owner}~;
      if (req.query.name) query.append(SQL~ AND name = #{req.query.name}~);
      res.json((await pool.query(query)).rows);`],
    ['the pattern of a zod string in a service', FILES('express', 'zod', 'pg'), {
      'src/schema.ts': code`import { z } from 'zod'; export const ListQuery = z.object({ sort: z.enum(['name', 'price']).default('name') }); export type ListQuery = z.infer<typeof ListQuery>;`,
      'src/service.ts': code`
        import { Pool } from 'pg';
        import type { ListQuery } from './schema';
        const pool = new Pool();
        export async function listItems(query: ListQuery) { return (await pool.query(~SELECT * FROM items ORDER BY #{query.sort}~)).rows; }`,
      'src/app.ts': code`
        import express from 'express';
        import { ListQuery } from './schema';
        import { listItems } from './service';
        const app = express();
        app.get('/items', async (req, res) => { res.json(await listItems(ListQuery.parse(req.query))); });
        app.listen(3000);`,
    }],
  ],
  wrong: [
    ['a bad value is replaced only when it is empty', ROUTE, code`
      let { sort } = req.query;
      if (!sort) sort = 'name';
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['the errors are collected and sent too late', ROUTE, code`
      const errors = [];
      const { sort } = req.query;
      if (!['name', 'price'].includes(sort)) errors.push('sort');
      const { rows } = await pool.query(~SELECT * FROM items ORDER BY #{sort}~);
      if (errors.length) return res.status(400).json({ errors });
      res.json(rows);`],
    ['the use comes after the route', EXPRESS, code`
      app.get('/items', async (req, res) => {
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });
      app.use((req, res, next) => (['name', 'price'].includes(req.query.sort) ? next() : res.status(400).end()));`],
    ['encodeURIComponent keeps the quote', ROUTE, code`
      res.json((await pool.query(~SELECT * FROM items WHERE name = '#{encodeURIComponent(req.query.name)}'~)).rows);`],
    ['JSON text without doubled quotes', ROUTE, code`
      await pool.query(~INSERT INTO events (data) VALUES ('#{JSON.stringify(req.body)}')~);
      res.end();`],
    ['sql-template-strings with a text that is appended', using(['sql-template-strings'], `const SQL = require('sql-template-strings');`), code`
      const query = SQL~SELECT * FROM items WHERE owner = #{req.query.owner}~;
      query.append(~ ORDER BY #{req.query.sort}~);
      res.json((await pool.query(query)).rows);`],
    ['Prisma.raw with any text', WITH('@prisma/client'), code`
      res.json(await prisma.$queryRaw~SELECT * FROM items ORDER BY #{Prisma.raw(String(req.query.sort))}~);`],
    ['the hash is made and the text is used', using([], `const crypto = require('node:crypto');`), code`
      const hash = crypto.createHash('sha256').update(req.body.url).digest('hex');
      res.json((await pool.query(~SELECT * FROM pages WHERE hash = '#{hash}' AND url = '#{req.body.url}'~)).rows);`],
    ['the zod object is loose', using(['zod'], ZOD), code`
      const patch = z.looseObject({ name: z.string() }).parse(req.body);
      await pool.query(~INSERT INTO items (#{Object.keys(patch).join(', ')}) SELECT 1~);
      res.end();`],
    ['zod record: every name passes', using(['zod'], ZOD), code`
      const patch = z.record(z.string(), z.unknown()).parse(req.body);
      await pool.query(~INSERT INTO items (#{Object.keys(patch).join(', ')}) SELECT 1~);
      res.end();`],
    ['zod catchall keeps the names that a sender adds', using(['zod'], ZOD), code`
      const patch = z.object({ name: z.string() }).catchall(z.any()).parse(req.body);
      await pool.query(~INSERT INTO items (#{Object.keys(patch).join(', ')}) SELECT 1~);
      res.end();`],
  ],
});

kind('shapes from public apps', {
  safe: [
    ['the check runs only when a value was sent', ROUTE, code`
      const { sort } = req.query;
      if (sort && !['name', 'price'].includes(sort)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort || 'name'}~)).rows);`],
    ['the check runs only when the value is not undefined', ROUTE, code`
      const { sort } = req.query;
      if (sort !== undefined && !['name', 'price'].includes(sort)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort ?? 'name'}~)).rows);`],
    ['a checked value makes an optional fragment', ROUTE, code`
      const { sort } = req.query;
      if (sort && !/^[a-z_]+$/.test(sort)) return res.status(400).end();
      const order = sort ? ~ORDER BY #{sort}~ : '';
      res.json((await pool.query(~SELECT * FROM items #{order}~)).rows);`],
    ['the options of a package, checked when they are set', EXPRESS, code`
      function assertName(name) { if (!/^\w+$/.test(name)) throw new Error('name'); }
      function getConfig(options) {
        const config = { ...options };
        if (config.schema) assertName(config.schema);
        config.schema = config.schema || 'queue';
        return config;
      }
      app.post('/jobs', async (req, res) => {
        const config = getConfig(req.body);
        res.json((await pool.query(~SELECT * FROM #{config.schema}.job~)).rows);
      });`],
    ['zod coerce.number', using(['zod'], ZOD), code`
      const { limit, offset } = z.object({ limit: z.coerce.number(), offset: z.coerce.number().int().min(0).default(0) }).parse(req.query);
      res.json((await pool.query(~SELECT * FROM items LIMIT #{limit} OFFSET #{offset}~)).rows);`],
    ['zod refine with a list', using(['zod'], ZOD), code`
      const { sort } = z.object({ sort: z.string().refine((v) => ['name', 'price'].includes(v)) }).parse(req.query);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['a request helper returns the parsed query or an error', FILES('next', 'zod', 'pg'), {
      'lib/request.ts': code`
        export async function parseRequest(request: Request, schema: any) {
          const url = new URL(request.url);
          let query: any = Object.fromEntries(url.searchParams);
          let error: any;
          const result = schema.safeParse(query);
          if (!result.success) error = () => Response.json(result.error, { status: 400 });
          else query = result.data;
          return { query, error };
        }`,
      'app/api/items/route.ts': code`
        import { z } from 'zod';
        import { Pool } from 'pg';
        import { parseRequest } from '../../../lib/request';
        const pool = new Pool();
        export async function GET(request: Request) {
          const { query, error } = await parseRequest(request, z.object({ sort: z.enum(['name', 'price']) }));
          if (error) return error();
          return Response.json((await pool.query(~SELECT * FROM items ORDER BY #{query.sort}~)).rows);
        }`,
    }],
    ['a middleware keeps the parsed query', using(['zod'], ZOD, EXPRESS), code`
      const validate = (schema) => (req, res, next) => {
        try { req.valid = schema.parse(req.query); next(); } catch (e) { res.status(400).json(e.issues); }
      };
      app.get('/items', validate(z.object({ sort: z.enum(['name', 'price']) })), async (req, res) => {
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.valid.sort}~)).rows);
      });`],
    ['the default import of crypto', using([], `import crypto from 'crypto';`, EXPRESS_TS), code`
      app.post('/runs', async (req: Request, res: Response) => {
        const table = ~work_#{crypto.randomBytes(4).toString('hex')}~;
        const hash = crypto.createHash('md5').update(String(req.body.url)).digest('hex');
        await pool.query(~CREATE TABLE #{table} AS SELECT * FROM pages WHERE hash = '#{hash}'~);
        res.json({ table });
      });`],
    ['the digits of an ISO time', ROUTE, code`
      const stamp = new Date().toISOString().slice(0, 19).replace(/[-:T]/g, '');
      await pool.query(~CREATE TABLE items_#{stamp} (LIKE items)~);
      res.json({ stamp });`],
    ['lower case after the other characters are gone', ROUTE, code`
      const name = String(req.body.name).replace(/[^a-zA-Z0-9]+/g, '_').toLowerCase();
      await pool.query(~CREATE SCHEMA IF NOT EXISTS t_#{name}~);
      res.end();`],
    ['validator/lib/isUUID', using(['validator'], `import isUUID from 'validator/lib/isUUID';`, EXPRESS_TS), code`
      app.post('/items', async (req: Request, res: Response) => {
        const ids: string[] = req.body.ids;
        if (!ids.every((id) => isUUID(id))) throw new Error('ids must be UUIDs');
        const list = ids.map((id) => ~'#{id}'~).join(',');
        res.json((await pool.query(~SELECT * FROM items WHERE owners && ARRAY[#{list}]::uuid[]~)).rows);
      });`],
    ['forEach that throws', ROUTE, code`
      const { fields } = req.body;
      fields.forEach((f) => { if (!['id', 'name'].includes(f)) throw new Error('field'); });
      res.json((await pool.query(~SELECT #{fields.join(',')} FROM items~)).rows);`],
    ['the first part of a path with a known start', ROUTE, code`
      const path = String(req.query.path);
      if (path.startsWith('data.') || path.startsWith('output.')) {
        const [column] = path.split('.');
        res.json((await pool.query(~SELECT #{column} FROM job~)).rows);
      }`],
    ['a channel name that the database computes', EXPRESS, code`
      async function listen() {
        const client = await pool.connect();
        const { rows } = await client.query("SELECT 'jobs_' || left(md5(current_schema()), 24) AS channel");
        await client.query(~LISTEN "#{rows[0].channel}"~);
      }
      listen();`],
    ['a recursive builder that counts its places', WITH('pg-promise'), code`
      const build = (query, index) => {
        const patterns = [];
        const values = [];
        for (const field in query) {
          if (query[field] && query[field].all) {
            const inner = build(query[field].all, index);
            patterns.push(~(#{inner.pattern})~);
            values.push(...inner.values);
            index += inner.values.length;
          } else {
            patterns.push(~$#{index}:name = $#{index + 1}~);
            values.push(field, query[field]);
            index += 2;
          }
        }
        return { pattern: patterns.join(' AND '), values };
      };
      const where = build(req.body, 2);
      res.json(await db.any(~SELECT * FROM items WHERE owner = $1 AND #{where.pattern}~, [req.query.owner, ...where.values]));`],
  ],
  wrong: [
    ['the check depends on another value', ROUTE, code`
      const { sort, strict } = req.query;
      if (strict && !['name', 'price'].includes(sort)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort || 'name'}~)).rows);`],
    ['the check runs only when the value is missing', ROUTE, code`
      const { sort } = req.query;
      if (!sort && !['name', 'price'].includes(sort)) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['zod coerce.string', using(['zod'], ZOD), code`
      const { sort } = z.object({ sort: z.coerce.string() }).parse(req.query);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['the request helper returns the query as it came', FILES('next', 'zod', 'pg'), {
      'lib/request.ts': code`
        export async function parseRequest(request: Request, schema: any) {
          const url = new URL(request.url);
          const query: any = Object.fromEntries(url.searchParams);
          const result = schema.safeParse(query);
          if (!result.success) console.warn(result.error);
          return { query };
        }`,
      'app/api/items/route.ts': code`
        import { z } from 'zod';
        import { Pool } from 'pg';
        import { parseRequest } from '../../../lib/request';
        const pool = new Pool();
        export async function GET(request: Request) {
          const { query } = await parseRequest(request, z.object({ sort: z.enum(['name', 'price']) }));
          return Response.json((await pool.query(~SELECT * FROM items ORDER BY #{query.sort}~)).rows);
        }`,
    }],
    ['the middleware passes the value on without a check', EXPRESS, code`
      const sorting = (req, res, next) => { res.locals.order = req.query.sort || 'id'; next(); };
      app.get('/items', sorting, async (req, res) => {
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{res.locals.order}~)).rows);
      });`],
    ['forEach that only returns', ROUTE, code`
      const { fields } = req.body;
      fields.forEach((f) => { if (!['id', 'name'].includes(f)) return; });
      res.json((await pool.query(~SELECT #{fields.join(',')} FROM items~)).rows);`],
    ['the loop stops at the first bad name and the code goes on', ROUTE, code`
      const { fields } = req.body;
      for (const f of fields) {
        if (!['id', 'name'].includes(f)) break;
      }
      res.json((await pool.query(~SELECT #{fields.join(',')} FROM items~)).rows);`],
    ['the last part of a path with a known start', ROUTE, code`
      const path = String(req.query.path);
      if (path.startsWith('data.')) {
        const [, key] = path.split('.');
        res.json((await pool.query(~SELECT data->>'#{key}' FROM job~)).rows);
      }`],
  ],
});

kind('packages that check, more shapes', {
  safe: [
    ['a zod record with known names, one text part for each entry', using(['zod'], ZOD), code`
      const Patch = z.record(z.enum(['name', 'price']), z.string());
      const entries = Object.entries(Patch.parse(req.body));
      const sets = entries.map(([column], i) => ~#{column} = $#{i + 1}~).join(', ');
      res.json((await pool.query(~UPDATE items SET #{sets} WHERE id = 1~, entries.map(([, v]) => v))).rows);`],
    ['a zod intersection: one side knows the values', using(['zod'], ZOD), code`
      const Paging = z.object({ sort: z.string(), page: z.coerce.number() });
      const Query = Paging.and(z.object({ sort: z.enum(['name', 'price']) }));
      const { sort, page } = Query.parse(req.query);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort} OFFSET #{page * 20}~)).rows);`],
    ['zod: split, then each name is checked', using(['zod'], ZOD), code`
      const Fields = z.string().transform((s) => s.split(',')).pipe(z.array(z.enum(['id', 'name', 'price'])));
      res.json((await pool.query(~SELECT #{Fields.parse(req.query.fields).join(', ')} FROM items~)).rows);`],
    ['zod: a function looks at the whole object', using(['zod'], ZOD + `\nconst COLUMNS = new Set(['name', 'price']);`), code`
      const Query = z.object({ sort: z.string(), dir: z.enum(['asc', 'desc']) }).refine((q) => COLUMNS.has(q.sort), 'unknown column');
      const q = Query.parse(req.query);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{q.sort} #{q.dir}~)).rows);`],
    ['zod superRefine adds an issue', using(['zod'], ZOD + `\nconst COLUMNS = ['name', 'price'];`), code`
      const Sort = z.string().superRefine((v, ctx) => {
        if (!COLUMNS.includes(v)) ctx.addIssue({ code: 'custom', message: 'unknown column' });
      });
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{Sort.parse(req.query.sort)}~)).rows);`],
    ['one helper parses with any schema', using(['zod'], ZOD + `
const ListQuery = z.object({ sort: z.enum(['name', 'price']) });
function check(schema, value) {
  const result = schema.safeParse(value);
  if (!result.success) throw Object.assign(new Error('bad request'), { status: 400 });
  return result.data;
}`), code`
      const q = check(ListQuery, req.query);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{q.sort}~)).rows);`],
    ['validator isIn with a table of names', using(['validator'], `const validator = require('validator');\nconst COLUMNS = { name: 'text', price: 'numeric' };`), code`
      const { column } = req.body;
      if (!validator.isIn(column, COLUMNS)) return res.sendStatus(400);
      res.json((await pool.query(~SELECT #{column} FROM items~)).rows);`],
    ['crypto.randomBytes with a function that gets the bytes', using([], `const crypto = require('node:crypto');`), code`
      crypto.randomBytes(8, async (error, bytes) => {
        if (error) return res.sendStatus(500);
        res.json((await pool.query(~CREATE TABLE export_#{bytes.toString('hex')} (id int)~)).rows);
      });`],
  ],
  wrong: [
    ['a zod intersection with a loose object', using(['zod'], ZOD), code`
      const Query = z.object({ dir: z.enum(['asc', 'desc']) }).and(z.object({ page: z.coerce.number() }).passthrough());
      const q = Query.parse(req.query);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{q.sort} #{q.dir}~)).rows);`],
    ['a zod record checks the values and not the names', using(['zod'], ZOD), code`
      const entries = Object.entries(z.record(z.string(), z.number()).parse(req.body));
      res.json((await pool.query('UPDATE items SET ' + entries.map(([k], i) => ~#{k} = $#{i + 1}~).join(', '), entries.map(([, v]) => v))).rows);`],
    ['zod: one of two schemas accepts any text', using(['zod'], ZOD), code`
      const Query = z.object({ sort: z.enum(['name', 'price']).or(z.string().max(40)) });
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{Query.parse(req.query).sort}~)).rows);`],
    ['zod tuple: only the first part is an enum', using(['zod'], ZOD), code`
      const [column, direction] = z.tuple([z.enum(['name', 'price']), z.string()]).parse(req.body.order);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{column} #{direction}~)).rows);`],
    ['zod superRefine only writes a log line', using(['zod'], ZOD + `\nconst COLUMNS = ['name', 'price'];`), code`
      const Sort = z.string().superRefine((v) => {
        if (!COLUMNS.includes(v)) console.warn('unknown column', v);
      });
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{Sort.parse(req.query.sort)}~)).rows);`],
    ['zod: one value is checked and another one is used', using(['zod'], ZOD), code`
      z.object({ sort: z.enum(['name', 'price']) }).parse(req.query);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.order}~)).rows);`],
  ],
});

kind('joi, yup, ajv and dates, more shapes', {
  safe: [
    ['joi: the raw value after the error was answered', using(['joi'], `const Joi = require('joi');\nconst schema = Joi.object({ sort: Joi.valid('name', 'price').required() }).unknown();`), code`
      const { error } = schema.validate(req.query);
      if (error) return res.status(400).json({ error: error.details[0].message });
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);`],
    ['joi: a helper that throws the error', using(['joi'], `const Joi = require('joi');
const Listing = Joi.object({ sort: Joi.string().pattern(/^[a-z_]+$/).required(), dir: Joi.string().valid('asc', 'desc').insensitive() });
function valid(schema, input) {
  const { error, value } = schema.validate(input, { abortEarly: false, stripUnknown: true });
  if (error) throw error;
  return value;
}`), code`
      const q = valid(Listing, req.query);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{q.sort} #{q.dir}~)).rows);`],
    ['joi custom() refuses other names', using(['joi'], `const Joi = require('joi');\nconst COLUMNS = new Set(['name', 'price']);`), code`
      const column = Joi.string().custom((v, helpers) => (COLUMNS.has(v) ? v : helpers.error('any.invalid')));
      const sort = Joi.attempt(req.query.sort, column.required());
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['joi: the names of an object without unknown keys', using(['joi'], `const Joi = require('joi');\nconst Patch = Joi.object({ name: Joi.string().max(80), price: Joi.number().min(0) });`), code`
      const { error, value } = Patch.validate(req.body);
      if (error) return res.sendStatus(400);
      const names = Object.keys(value);
      res.json((await pool.query(~UPDATE items SET #{names.map((k, i) => ~#{k} = $#{i + 1}~).join(', ')}~, Object.values(value))).rows);`],
    ['yup when(): both ways are lists', using(['yup'], `const yup = require('yup');
const Query = yup.object({
  view: yup.string(),
  sort: yup.string().when('view', { is: 'stock', then: (s) => s.oneOf(['count', 'site']), otherwise: (s) => s.oneOf(['name', 'price']) }),
});`), code`
      const { sort } = await Query.validate(req.query);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
    ['yup test() with createError()', using(['yup'], `const yup = require('yup');\nconst COLUMNS = ['name', 'price'];`), code`
      const Sort = yup.string().test('column', 'unknown', function (v) {
        if (!COLUMNS.includes(v)) return this.createError({ message: 'unknown column' });
        return true;
      });
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{Sort.validateSync(req.query.sort)}~)).rows);`],
    ['ajv: a schema with a name and a closed list of keys', using(['ajv'], `const Ajv = require('ajv').default;
const ajv = new Ajv({ allErrors: true });
ajv.addSchema({ $id: 'column', enum: ['name', 'price'] });
const isPatch = ajv.compile({ type: 'object', properties: { sort: { $ref: 'column' }, note: { type: 'string' } }, additionalProperties: false });`), code`
      if (!isPatch(req.body)) return res.status(400).json(isPatch.errors);
      const names = Object.keys(req.body);
      res.json((await pool.query(~SELECT #{names.join(', ')} FROM items ORDER BY #{req.body.sort}~)).rows);`],
    ['valibot: a pipe with a pattern', using(['valibot'], `const v = require('valibot');\nconst Query = v.object({ sort: v.pipe(v.string(), v.trim(), v.regex(/^[a-z_]{1,30}$/)) });`), code`
      const result = v.safeParse(Query, req.query);
      if (!result.success) return res.status(400).json(result.issues);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{result.output.sort}~)).rows);`],
    ['luxon writes a date from any text', using(['luxon'], `const { DateTime } = require('luxon');`), code`
      const day = DateTime.fromISO(req.query.day).startOf('month');
      res.json((await pool.query(~SELECT * FROM sales_#{day.toFormat('yyyy_MM')} WHERE day >= '#{day.toISODate()}'~)).rows);`],
    ['a date format that the code chooses', using(['dayjs'], `const dayjs = require('dayjs');\nconst FORMATS = { day: 'YYYY-MM-DD', month: 'YYYY-MM' };`), code`
      const label = dayjs(req.query.from).format(FORMATS[req.query.step] || FORMATS.day);
      res.json((await pool.query(~SELECT * FROM items WHERE label = '#{label}'~)).rows);`],
  ],
  wrong: [
    ['joi: any text is allowed beside the list', using(['joi'], `const Joi = require('joi');\nconst schema = Joi.object({ sort: Joi.alternatives().try(Joi.valid('name', 'price'), Joi.string().max(40)) });`), code`
      const { error, value } = schema.validate(req.query);
      if (error) return res.sendStatus(400);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{value.sort}~)).rows);`],
    ['joi: unknown keys stay by an option', using(['joi'], `const Joi = require('joi');\nconst schema = Joi.object({ name: Joi.string() });`), code`
      const { error, value } = schema.validate(req.body, { allowUnknown: true });
      if (error) return res.sendStatus(400);
      res.json((await pool.query(~UPDATE items SET #{Object.keys(value).map((k, i) => ~#{k} = $#{i + 1}~).join(', ')}~, Object.values(value))).rows);`],
    ['joi strips the result and not the body', using(['joi'], `const Joi = require('joi');\nconst schema = Joi.object({ name: Joi.string() });`), code`
      const { error } = schema.validate(req.body, { stripUnknown: true });
      if (error) return res.sendStatus(400);
      res.json((await pool.query(~UPDATE items SET #{Object.keys(req.body).map((k, i) => ~#{k} = $#{i + 1}~).join(', ')}~, Object.values(req.body))).rows);`],
    ['joi: the error is answered and the code goes on', using(['joi'], `const Joi = require('joi');`), code`
      const { error, value } = Joi.string().valid('name', 'price').validate(req.query.sort);
      if (error) res.status(400);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{value}~)).rows);`],
    ['yup keeps the keys that it does not know', using(['yup'], `const yup = require('yup');\nconst Patch = yup.object({ name: yup.string().max(80) });`), code`
      const patch = await Patch.validate(req.body);
      res.json((await pool.query(~UPDATE items SET #{Object.keys(patch).map((k, i) => ~#{k} = $#{i + 1}~).join(', ')}~, Object.values(patch))).rows);`],
    ['yup cast() converts and does not check', using(['yup'], `const yup = require('yup');\nconst Query = yup.object({ sort: yup.string().oneOf(['name', 'price']) });`), code`
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{Query.cast(req.query).sort}~)).rows);`],
    ['ajv: a pattern without a type lets a list through', using(['ajv'], `const Ajv = require('ajv');\nconst check = new Ajv({ strict: false }).compile({ type: 'object', properties: { sort: { pattern: '^[a-z]+$' } } });`), code`
      if (!check(req.body)) return res.sendStatus(400);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.body.sort}~)).rows);`],
    ['ajv: the errors are only logged', using(['ajv'], `const Ajv = require('ajv');\nconst check = new Ajv().compile({ type: 'object', properties: { sort: { enum: ['name', 'price'] } } });`), code`
      if (!check(req.body)) console.warn(check.errors);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.body.sort}~)).rows);`],
    ['valibot is() says nothing about the other names', using(['valibot'], `const v = require('valibot');\nconst Patch = v.object({ name: v.string() });`), code`
      if (!v.is(Patch, req.body)) return res.sendStatus(400);
      res.json((await pool.query(~UPDATE items SET #{Object.keys(req.body).map((k, i) => ~#{k} = $#{i + 1}~).join(', ')}~, Object.values(req.body))).rows);`],
    ['the format of a date comes from the request', using(['moment'], `const moment = require('moment');`), code`
      res.json((await pool.query(~SELECT * FROM items WHERE label = '#{moment().format(req.query.format)}'~)).rows);`],
    ['the date is valid and the text of the request is used', using(['dayjs'], `const dayjs = require('dayjs');`), code`
      if (!dayjs(req.query.day).isValid()) return res.sendStatus(400);
      res.json((await pool.query(~SELECT * FROM items WHERE day = '#{req.query.day}'~)).rows);`],
  ],
});

// What a schema or a class says holds only when something runs it in front of the handler and refuses.
const NEST_DTO = (dto, { pipe = 'app.useGlobalPipes(new ValidationPipe({ whitelist: true, transform: true }));', param = '@Query() query: ListDto', value = 'dto.sort' } = {}) => Object.fromEntries(Object.entries({
  'src/main.ts': code`
    import { NestFactory } from '@nestjs/core';
    import { ValidationPipe } from '@nestjs/common';
    import { AppModule } from './app.module';
    async function start() {
      const app = await NestFactory.create(AppModule);
      PIPE
      await app.listen(3000);
    }
    start();`,
  'src/items/list.dto.ts': code`
    import { IsIn, IsEnum, IsInt, IsOptional, IsString, Matches, Max } from 'class-validator';
    import { Transform, Type } from 'class-transformer';
    import { applyDecorators, PickType } from './helpers';
    DTO`,
  'src/items/helpers.ts': code`
    export { applyDecorators } from '@nestjs/common';
    export { PickType } from '@nestjs/mapped-types';`,
  'src/items/items.controller.ts': code`
    import { Controller, Get, Query, ValidationPipe } from '@nestjs/common';
    import { ItemsService } from './items.service';
    import { ListDto } from './list.dto';
    @Controller('items')
    export class ItemsController {
      constructor(private readonly items: ItemsService) {}
      @Get() list(PARAM) { return this.items.list(query); }
    }`,
  'src/items/items.service.ts': code`
    import { Injectable } from '@nestjs/common';
    import { Pool } from 'pg';
    @Injectable()
    export class ItemsService {
      private readonly pool = new Pool();
      async list(dto: any) { return (await this.pool.query(~SELECT * FROM items ORDER BY #{VALUE}~)).rows; }
    }`,
}).map(([path, text]) => [path, text.replace('PIPE', () => pipe).replace('DTO', () => dto).replace('PARAM', () => param).replace('VALUE', () => value)]));
const WITH_DTO = FILES('@nestjs/common', '@nestjs/core', '@nestjs/mapped-types', 'class-validator', 'class-transformer', 'pg');

kind('checks in front of a handler, more shapes', {
  safe: [
    ['express-validator: a list of chains and matchedData()', using(['express-validator'], `const { query, validationResult, matchedData } = require('express-validator');`, EXPRESS), code`
      const rules = [query('sort').optional().trim().isIn(['name', 'price']), query('limit').default(20).isInt({ min: 1, max: 100 }).toInt()];
      app.get('/items', rules, async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });
        const { sort = 'name', limit } = matchedData(req);
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort} LIMIT #{limit}~)).rows);
      });`],
    ['express-validator: checkSchema() and throw()', using(['express-validator'], `const { checkSchema, validationResult } = require('express-validator');`, EXPRESS), code`
      app.get('/items', checkSchema({ sort: { in: ['query'], matches: { options: /^[a-z_]{1,30}$/ } } }), async (req, res) => {
        validationResult(req).throw();
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['express-validator: a chain that the handler runs itself', using(['express-validator'], `const { body } = require('express-validator');`), code`
      const result = await body('id').isUUID().run(req);
      if (result.array().length > 0) return res.status(400).end();
      res.json((await pool.query(~SELECT * FROM items WHERE id = '#{req.body.id}'~)).rows);`],
    ['celebrate with a segment', using(['celebrate'], `const { celebrate, Joi, Segments } = require('celebrate');`, EXPRESS), code`
      app.get('/items/:column', celebrate({ [Segments.PARAMS]: Joi.object().keys({ column: Joi.string().valid('name', 'price').required() }) }), async (req, res) => {
        res.json((await pool.query(~SELECT #{req.params.column} FROM items~)).rows);
      });`],
    ['fastify: route() with a shared schema', FILES('fastify', 'pg'), {
      'server.js': code`const fastify = require('fastify')({ logger: true });
        const { Pool } = require('pg');
        const pool = new Pool();
        fastify.addSchema({ $id: 'sorting', type: 'object', properties: { column: { type: 'string', enum: ['name', 'price'] }, limit: { type: 'integer' } } });
        fastify.route({
          method: 'GET', url: '/items', schema: { querystring: { $ref: 'sorting#' } },
          handler: async (request) => (await pool.query(~SELECT * FROM items ORDER BY #{request.query.column} LIMIT #{request.query.limit}~)).rows,
        });
        fastify.listen({ port: 3000 });`,
    }],
    ['fastify: typebox in a plugin', FILES('fastify', '@sinclair/typebox', 'pg'), {
      'src/routes/items.ts': code`import { FastifyInstance } from 'fastify';
        import { Type, Static } from '@sinclair/typebox';
        import { pool } from '../db';
        const Query = Type.Object({ sort: Type.Union([Type.Literal('name'), Type.Literal('price')]), after: Type.Optional(Type.String({ format: 'date' })) });
        export default async function routes(app: FastifyInstance) {
          app.get<{ Querystring: Static<typeof Query> }>('/items', { schema: { querystring: Query } }, async (request, reply) => {
            const { sort, after = '2020-01-01' } = request.query;
            return reply.send((await pool.query(~SELECT * FROM items WHERE day > '#{after}' ORDER BY #{sort}~)).rows);
          });
        }`,
      'src/db.ts': `import { Pool } from 'pg';\nexport const pool = new Pool();\n`,
    }],
    ['hapi: a number in the path', FILES('@hapi/hapi', 'joi', 'pg'), {
      'server.js': code`const Hapi = require('@hapi/hapi');
        const Joi = require('joi');
        const { Pool } = require('pg');
        const pool = new Pool();
        const init = async () => {
          const server = Hapi.server({ port: 3000 });
          server.route([{ method: 'GET', path: '/items/{id}', handler: async (request, h) => h.response((await pool.query(~SELECT * FROM items WHERE id = #{request.params.id}~)).rows), options: { validate: { params: Joi.object({ id: Joi.number().integer() }) } } }]);
          await server.start();
        };
        init();`,
    }],
    ['a procedure of tRPC on a base with a middleware', FILES('@trpc/server', 'zod', 'pg'), {
      'src/router.ts': code`import { initTRPC, TRPCError } from '@trpc/server';
        import { z } from 'zod';
        import { Pool } from 'pg';
        const pool = new Pool();
        const t = initTRPC.context<{ user?: string }>().create();
        const signedIn = t.procedure.use(({ ctx, next }) => { if (!ctx.user) throw new TRPCError({ code: 'UNAUTHORIZED' }); return next({ ctx }); });
        const paged = signedIn.input(z.object({ limit: z.number().int().max(100).default(20) }));
        export const items = t.router({
          list: paged.input(z.object({ sort: z.string().refine((v) => ['name', 'price'].includes(v)) })).query(async ({ input }) =>
            (await pool.query(~SELECT * FROM items ORDER BY #{input.sort} LIMIT #{input.limit}~)).rows),
        });`,
    }],
    ['Nest: numbers, an enum and a default of the class', WITH_DTO, NEST_DTO(`enum Sort { Name = 'name', Price = 'price' }
      class PageDto { @IsOptional() @Type(() => Number) @IsInt() @Max(100) limit?: number = 20; }
      export class ListDto extends PageDto { @IsOptional() @IsEnum(Sort) readonly sort?: Sort = Sort.Name; }`, { value: '`${dto.sort} LIMIT ${dto.limit}`' })],
    ['Nest: a pipe on the parameter, own decorators, part of a class', WITH_DTO, NEST_DTO(`const IsColumn = () => applyDecorators(IsString(), Matches(/^[a-z_]+$/));
      class ItemDto { @Transform(({ value }) => value.trim().toLowerCase()) @IsColumn() sort: string; @IsString() note: string; }
      export class ListDto extends PickType(ItemDto, ['sort'] as const) {}`, { pipe: '', param: '@Query(new ValidationPipe({ transform: true })) query: ListDto' })],
    ['class-validator: a class of its own that a helper checks', using(['class-validator', 'class-transformer'], `const { IsIn, validate } = require('class-validator');\nconst { plainToInstance } = require('class-transformer');
class Listing { @IsIn(['name', 'price']) sort; }
async function read(type, input) {
  const dto = plainToInstance(type, input);
  const errors = await validate(dto);
  if (errors.length > 0) throw new Error('not valid');
  return dto;
}`), code`
      const { sort } = await read(Listing, req.query);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{sort}~)).rows);`],
  ],
  wrong: [
    ['express-validator: the errors are only logged', using(['express-validator'], `const { query, validationResult } = require('express-validator');`, EXPRESS), code`
      app.get('/items', query('sort').isIn(['name', 'price']), async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) console.warn(errors.array());
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['express-validator: another part of the request is checked', using(['express-validator'], `const { body, validationResult } = require('express-validator');`, EXPRESS), code`
      app.post('/items', body('sort').isIn(['name', 'price']), async (req, res) => {
        if (!validationResult(req).isEmpty()) return res.sendStatus(400);
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['express-validator: one of two groups checks the name', using(['express-validator'], `const { oneOf, query, validationResult } = require('express-validator');`, EXPRESS), code`
      app.get('/items', oneOf([query('sort').isIn(['name', 'price']), query('view').equals('all')]), async (req, res) => {
        if (!validationResult(req).isEmpty()) return res.sendStatus(400);
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['express-validator: escape() leaves spaces and brackets', using(['express-validator'], `const { query } = require('express-validator');`, EXPRESS), code`
      app.get('/items', query('sort').trim().escape(), async (req, res) => {
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['celebrate lets unknown names through', using(['celebrate'], `const { celebrate, Joi } = require('celebrate');`, EXPRESS), code`
      app.get('/items', celebrate({ query: Joi.object({ page: Joi.number() }).unknown() }), async (req, res) => {
        res.json((await pool.query(~SELECT * FROM items ORDER BY #{req.query.sort}~)).rows);
      });`],
    ['fastify: the handler has to look at the error itself', FILES('fastify', 'pg'), {
      'server.js': code`const fastify = require('fastify')();
        const { Pool } = require('pg');
        const pool = new Pool();
        const schema = { querystring: { type: 'object', properties: { sort: { type: 'string', enum: ['name', 'price'] } } } };
        fastify.get('/items', { schema, attachValidation: true }, async (request) => (await pool.query(~SELECT * FROM items ORDER BY #{request.query.sort}~)).rows);`,
    }],
    ['fastify: the schema does not name the property', FILES('fastify', 'pg'), {
      'server.js': code`const fastify = require('fastify')();
        const { Pool } = require('pg');
        const pool = new Pool();
        fastify.get('/items', { schema: { querystring: { type: 'object', properties: { limit: { type: 'integer' } } } } }, async (request) => (await pool.query(~SELECT * FROM items ORDER BY #{request.query.sort}~)).rows);`,
    }],
    ['hapi only logs what does not fit', FILES('@hapi/hapi', 'joi', 'pg'), {
      'server.js': code`const Hapi = require('@hapi/hapi');
        const Joi = require('joi');
        const { Pool } = require('pg');
        const pool = new Pool();
        const server = Hapi.server({ port: 3000 });
        server.route({ method: 'GET', path: '/items', options: { validate: { query: Joi.object({ sort: Joi.valid('name', 'price') }), failAction: 'log' } }, handler: async (request) => (await pool.query(~SELECT * FROM items ORDER BY #{request.query.sort}~)).rows });`,
    }],
    ['hono: the handler reads a part that nothing checks', FILES('hono', '@hono/zod-validator', 'zod', 'pg'), {
      'src/index.ts': code`import { Hono } from 'hono';
        import { zValidator } from '@hono/zod-validator';
        import { z } from 'zod';
        import { Pool } from 'pg';
        const app = new Hono();
        const pool = new Pool();
        app.post('/items', zValidator('json', z.object({ sort: z.enum(['name', 'price']) })), async (c) => c.json((await pool.query(~SELECT * FROM items ORDER BY #{c.req.query('sort')}~)).rows));
        export default app;`,
    }],
    ['a procedure of tRPC that keeps unknown keys', FILES('@trpc/server', 'zod', 'pg'), {
      'src/router.ts': code`import { initTRPC } from '@trpc/server';
        import { z } from 'zod';
        import { Pool } from 'pg';
        const pool = new Pool();
        const t = initTRPC.create();
        export const save = t.procedure.input(z.object({ name: z.string() }).passthrough()).mutation(async (opts) =>
          pool.query(~INSERT INTO items (#{Object.keys(opts.input).join(', ')}) VALUES (#{Object.keys(opts.input).map((_, i) => ~$#{i + 1}~)})~, Object.values(opts.input)));`,
    }],
    ['Nest: nothing runs the decorators', WITH_DTO, NEST_DTO(`export class ListDto { @IsIn(['name', 'price']) sort: string; }`, { pipe: '// app.useGlobalPipes(new ValidationPipe());' })],
    ['Nest: the type of the parameter is no class', WITH_DTO, NEST_DTO(`export class ListDto { @IsIn(['name', 'price']) sort: string; }`, { param: '@Query() query: Partial<ListDto>' })],
    ['Nest: the names of a class that keeps other names', WITH_DTO, NEST_DTO(`export class ListDto { @IsIn(['name', 'price']) sort: string; }`, { pipe: 'app.useGlobalPipes(new ValidationPipe({ transform: true }));', value: `Object.keys(dto).join(', ')` })],
    ['Nest: the inner class is not checked', WITH_DTO, NEST_DTO(`class OrderDto { @IsIn(['name', 'price']) by: string; }
      export class ListDto { @IsOptional() @Type(() => OrderDto) order: OrderDto; }`, { pipe: 'app.useGlobalPipes(new ValidationPipe({ transform: true }));', value: 'dto.order.by' })],
    ['class-validator: nobody looks at the errors', using(['class-validator', 'class-transformer'], `const { IsIn, validate } = require('class-validator');\nconst { plainToInstance } = require('class-transformer');\nclass Listing { @IsIn(['name', 'price']) sort; }`), code`
      const dto = plainToInstance(Listing, req.query);
      await validate(dto);
      res.json((await pool.query(~SELECT * FROM items ORDER BY #{dto.sort}~)).rows);`],
  ],
});

// Samples whose answer is not right yet. The expectation is the right one.
const OPEN = new Set([
  // Safe, and shown as 'first' or 'check'.
  'a list of names: a list of the names in a loop that refuses',
  'a list of names: the names that are not allowed are counted',
  'enums, switch and comparisons: switch that keeps the value in its cases',
  'functions and middleware that refuse: a function that returns an error text',
  'functions and middleware that refuse: a middleware that answers 400',
  'functions and middleware that refuse: a middleware with else',
  'functions and middleware that refuse: a middleware made by a function',
  'functions and middleware that refuse: a middleware passes the checked value on',
  'functions and middleware that refuse: app.param checks the parameter',
  'functions and middleware that refuse: assert from node',
  'validation libraries: zod in a middleware',
  'columns for INSERT and UPDATE: a loop over the body that refuses',
  'other frameworks: koa with ctx.assert',
  'other frameworks: koa with ctx.throw',
  'the same checks, written in other ways: the errors are collected',
  'the same checks, written in other ways: router.use with a check for all routes',
  'the same checks, written in other ways: assert.ok',
  'shapes from public apps: the check runs only when a value was sent',
  'shapes from public apps: the check runs only when the value is not undefined',
  'shapes from public apps: a checked value makes an optional fragment',
  'shapes from public apps: the options of a package, checked when they are set',
  'shapes from public apps: a request helper returns the parsed query or an error',
  'shapes from public apps: a middleware keeps the parsed query',
  'shapes from public apps: the first part of a path with a known start',
  'shapes from public apps: a channel name that the database computes',
  'shapes from public apps: a recursive builder that counts its places',
  // Not protected, and shown as 'check' or not at all.
  'shapes from public apps: the middleware passes the value on without a check',
]);

const show = (sites) => sites.map((s) => `${s.level} ${s.file}:${s.line} ${s.value} (${s.source ?? s.origin}): ${s.reason}${s.note ? '; ' + s.note : ''}`).join('\n');
for (const [name, samples] of Object.entries(KINDS)) {
  for (const [side, cases] of Object.entries(samples)) {
    for (const [title, [deps, wrap], body] of cases) {
      const full = `${name}: ${title}`;
      test(`${side === 'safe' ? 'safe' : 'not protected'}: ${full}`, { todo: OPEN.has(full) }, () => {
        const sites = list(wrap(body), deps);
        if (side === 'safe') {
          const alarms = sites.filter((s) => s.level !== 'low');
          assert.equal(alarms.length, 0, show(alarms));
        } else assert.ok(sites.some((s) => s.level === 'first'), `not 'first':\n${show(sites) || 'no place in the list'}`);
      });
    }
  }
}
