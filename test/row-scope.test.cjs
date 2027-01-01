'use strict';

// Statements that pick a row by an id from the request and leave out the column of the organisation: each case that
// has to be named stands beside similar ones that must stay quiet.

const test = require('node:test');
const assert = require('node:assert/strict');

const { listSqlSites } = require('../lib/sql-sites.cjs');
const { readStatement } = require('../lib/sites/row-scope.cjs');
const { testLinear } = require('./linear-time.test.cjs');

const SCHEMA = `
CREATE TABLE users (id bigint PRIMARY KEY, org_id bigint NOT NULL, name text);
CREATE TABLE invoices (id bigint PRIMARY KEY, org_id bigint NOT NULL, note text, is_public boolean, share_token text);
CREATE TABLE "public"."tasks" (id bigint PRIMARY KEY, "org_id" bigint NOT NULL, project_id bigint, title text);
CREATE TABLE countries (id bigint PRIMARY KEY, name text);
`;
const HEAD = `const express = require('express');
const { Pool } = require('pg');
const pool = new Pool();
const app = express();
`;
const list = (files) => {
  const all = { 'package.json': '{"dependencies":{"express":"5.1.0","pg":"8.21.0"}}', 'db/schema.sql': SCHEMA, ...files };
  const out = listSqlSites(Object.entries(all).filter(([, text]) => text !== null).map(([path, text]) => ({ path, text })));
  assert.deepEqual(out.problems, []);
  return out.rows;
};
const app = (code, more = {}) => list({ 'src/app.js': HEAD + code, ...more });
const named = (rows) => rows.map((r) => `${r.verb} ${r.table} ${r.column}`);
const get = (body, path = '/invoices/:id', front = '') => `app.get('${path}', ${front} async (req, res) => {\n${body}\n});\n`;
const PICK = "const { rows } = await pool.query('SELECT * FROM invoices WHERE id = $1', [req.params.id]);";

test('a row picked by an id from the request without the organisation is named', () => {
  assert.deepEqual(app(get(`${PICK} res.json(rows[0]);`)), [
    { file: 'src/app.js', line: 6, verb: 'select', table: 'invoices', column: 'org_id', through: null, value: 'req.params.id', example: null },
  ]);
  assert.deepEqual(app(get("res.json(await pool.query('SELECT * FROM invoices WHERE id = $1 AND org_id = $2', [req.params.id, req.user.orgId]));")), []);
});

test('UPDATE, DELETE, lists of ids, casts and other names of the id count as well', () => {
  const run = (sql, values) => named(app(`app.post('/x/:id', async (req, res) => { await pool.query(${JSON.stringify(sql)}, ${values}); res.end(); });`));
  assert.deepEqual(run('UPDATE invoices SET note = $1 WHERE id = $2', '[req.body.note, req.params.id]'), ['update invoices org_id']);
  assert.deepEqual(run('DELETE FROM invoices WHERE id = $1::bigint RETURNING id', '[Number(req.params.id)]'), ['delete invoices org_id']);
  assert.deepEqual(run('DELETE FROM public.invoices WHERE id = ANY($1::bigint[])', '[req.body.ids]'), ['delete invoices org_id']);
  assert.deepEqual(run('SELECT t.title FROM tasks AS t WHERE t.id = $1 AND t.title IS NOT NULL', '[req.params.id]'), ['select tasks org_id']);
  // Both ids come from the address, so that both can be changed.
  assert.deepEqual(run('SELECT title FROM tasks WHERE id = $1 AND project_id = $2', '[req.params.id, req.body.projectId]'), ['select tasks org_id']);
  assert.deepEqual(run('UPDATE invoices SET note = $1 WHERE id = $2 AND org_id = $3', '[req.body.note, req.params.id, req.user.orgId]'), []);
  assert.deepEqual(run('DELETE FROM invoices i USING users u WHERE i.id = $1 AND u.org_id = i.org_id AND u.id = $2', '[req.params.id, req.user.id]'), []);
});

test('a table without such a column, or an id that the client does not choose, stays quiet', () => {
  assert.deepEqual(app(get("res.json(await pool.query('SELECT * FROM countries WHERE id = $1', [req.params.id]));")), []);
  assert.deepEqual(app(get("res.json(await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id]));")), []);
  assert.deepEqual(app(get("res.json(await pool.query('SELECT * FROM users WHERE id = $1', [req.session.userId]));")), []);
  assert.deepEqual(app(get("res.json(await pool.query('SELECT * FROM users WHERE id = $1', [req.headers['x-user']]));")), []);
  assert.deepEqual(app("setInterval(async () => { for (const { id } of (await pool.query('SELECT id FROM invoices')).rows) await pool.query('UPDATE invoices SET note = NULL WHERE id = $1', [id]); }, 1000);"), []);
});

test('another condition that a stranger cannot meet stays quiet', () => {
  const run = (rest, values) => app(get(`res.json(await pool.query('SELECT * FROM invoices WHERE id = $1 AND ${rest}', [req.params.id, ${values}]));`));
  assert.deepEqual(run('user_id = $2', 'req.user.id'), []);
  assert.deepEqual(run('share_token = $2', 'req.query.token'), []);
  assert.deepEqual(run('is_public = true', ''), []);
  assert.deepEqual(run('EXISTS (SELECT 1 FROM users u WHERE u.id = $2 AND u.org_id = invoices.org_id)', 'req.user.id'), []);
  assert.equal(run('note = $2', 'req.query.note').length, 1);
});

test('a comparison of the row with the organisation of the user stays quiet, a comparison with a constant does not', () => {
  assert.deepEqual(app(get(`${PICK} if (rows[0].org_id !== req.user.orgId) return res.sendStatus(404); res.json(rows[0]);`)), []);
  assert.deepEqual(app(get(`${PICK} if (String(rows[0].org_id) !== String(req.user.org_id)) return res.sendStatus(404); res.json(rows[0]);`)), []);
  assert.deepEqual(app(get(`${PICK} assertSameOrg(rows[0], req.user); res.json(rows[0]);`)), []);
  assert.equal(app(get(`if (req.user.orgId === undefined) return res.sendStatus(401); ${PICK} res.json(rows[0]);`)).length, 1);
});

test('a check in front of the statement stays quiet for the routes behind it only', () => {
  const load = `async function loadInvoice(req, res, next) {
  const { rows } = await pool.query('SELECT * FROM invoices WHERE id = $1 AND org_id = $2', [req.params.id, req.user.orgId]);
  if (!rows.length) return res.sendStatus(404);
  next();
}
`;
  const remove = "app.delete('/invoices/:id', loadInvoice, async (req, res) => { await pool.query('DELETE FROM invoices WHERE id = $1', [req.params.id]); res.end(); });\n";
  assert.deepEqual(app(load + remove), []);
  assert.deepEqual(named(app(load + remove + get(`${PICK} res.json(rows[0]);`))), ['select invoices org_id']);
  // The middleware picks the row and the comparison stands behind it.
  assert.deepEqual(app(`async function row(req, res, next) { req.invoice = (await pool.query('SELECT * FROM invoices WHERE id = $1', [req.params.id])).rows[0]; next(); }
${get('if (req.invoice.org_id !== req.user.orgId) return res.sendStatus(404); res.json(req.invoice);', '/invoices/:id', 'row,')}`), []);
});

test('a check of a membership with what the row says stays quiet, one with something else does not', () => {
  const check = (value) => get(`${PICK} const m = await pool.query('SELECT 1 FROM members WHERE user_id = $1 AND org_id = $2', [req.user.id, ${value}]); if (!m.rows.length) return res.sendStatus(404); res.json(rows[0]);`, '/orgs/:org/invoices/:id');
  assert.deepEqual(app(check('rows[0].org_id')), []);
  assert.equal(app(check('req.params.org')).length, 1);
});

test('row-level security and a setting for the organisation stay quiet', () => {
  const code = get(`${PICK} res.json(rows[0]);`);
  assert.deepEqual(app(code, { 'db/rls.sql': 'ALTER TABLE ONLY public.invoices ENABLE ROW LEVEL SECURITY;' }), []);
  assert.deepEqual(app(code, { 'db/rls.sql': "DO $$ BEGIN EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', 'invoices'); END $$;" }), []);
  assert.equal(app(code, { 'db/rls.sql': 'ALTER TABLE tasks ENABLE ROW LEVEL SECURITY;' }).length, 1);
  assert.deepEqual(app(get(`await pool.query("SELECT set_config('app.org_id', $1, false)", [req.user.orgId]); ${PICK} res.json(rows[0]);`)), []);
});

test('work for the staff of the provider stays quiet', () => {
  assert.deepEqual(app(get(`${PICK} res.json(rows[0]);`, '/internal/invoices/:id')), []);
  assert.deepEqual(app(get(`if (req.user.role !== 'superadmin') return res.sendStatus(403); ${PICK} res.json(rows[0]);`)), []);
  assert.equal(app(get(`if (req.user.role !== 'admin') return res.sendStatus(403); ${PICK} res.json(rows[0]);`)).length, 1);
});

test('without a schema the other statements of the app show the column', () => {
  const both = get(`${PICK} res.json(rows[0]);`) + get("res.json(await pool.query('SELECT * FROM invoices WHERE org_id = $1', [req.user.orgId]));", '/invoices');
  assert.deepEqual(list({ 'src/app.js': HEAD + both, 'db/schema.sql': null }).map((r) => [r.line, r.example]), [[6, { file: 'src/app.js', line: 9 }]]);
  assert.deepEqual(list({ 'src/app.js': HEAD + get(`${PICK} res.json(rows[0]);`), 'db/schema.sql': null }), []);
});

test('a column that can also name a thing of the app counts when the app compares it with the signed-in user', () => {
  const schema = 'CREATE TABLE contacts (id bigint, company_id bigint); CREATE TABLE notes (id bigint, company_id bigint);';
  const one = get("res.json(await pool.query('SELECT * FROM contacts WHERE id = $1', [req.params.id]));");
  const files = (code) => list({ 'src/app.js': HEAD + code, 'db/schema.sql': schema });
  assert.deepEqual(files(one), []);
  assert.deepEqual(named(files(one + get("res.json(await pool.query('SELECT * FROM notes WHERE company_id = $1', [req.user.companyId]));", '/notes'))), ['select contacts company_id']);
});

test('statements in repositories, in other files and in the tags of drivers are read', () => {
  const repo = `import { pool } from './db.ts';
export class Invoices {
  async byId(id: string) { return (await pool.query<{ id: string }>('SELECT * FROM invoices WHERE id = $1', [id])).rows[0]; }
  async byIdFor(org: string, id: string) { return (await pool.query('SELECT * FROM invoices WHERE org_id = $1 AND id = $2', [org, id])).rows[0]; }
}`;
  const route = (call) => `import express from 'express';\nimport { Invoices } from './repo.ts';\nconst repo = new Invoices();\nconst app = express();\napp.get('/i/:id', async (req, res) => { res.json(await repo.${call}); });`;
  const files = (call) => list({ 'src/db.ts': "import { Pool } from 'pg';\nexport const pool = new Pool();", 'src/repo.ts': repo, 'src/app.ts': route(call) });
  assert.deepEqual(files('byId(req.params.id)').map((r) => `${r.file}:${r.line}`), ['src/repo.ts:3']);
  assert.deepEqual(files('byIdFor(req.user.orgId, req.params.id)'), []);
  const tag = (sql) => list({ 'package.json': '{"dependencies":{"express":"5.1.0","postgres":"3.4.11"}}', 'src/app.js': `const express = require('express');\nconst sql = require('postgres')();\nconst app = express();\n${get(`res.json(await sql\`${sql}\`);`)}` });
  assert.deepEqual(named(tag('SELECT * FROM invoices WHERE id = ${req.params.id}')), ['select invoices org_id']);
  assert.deepEqual(tag('SELECT * FROM invoices WHERE id = ${req.params.id} AND org_id = ${req.user.orgId}'), []);
  const pgp = (sql) => list({ 'package.json': '{"dependencies":{"express":"5.1.0","pg-promise":"12.3.0"}}', 'src/app.js': `const express = require('express');\nconst db = require('pg-promise')()('x');\nconst app = express();\n${get(`res.json(await db.one(${JSON.stringify(sql)}, { id: req.params.id, org: req.user.orgId }));`)}` });
  assert.deepEqual(named(pgp('SELECT * FROM invoices WHERE id = $<id>')), ['select invoices org_id']);
  assert.deepEqual(pgp('SELECT * FROM invoices WHERE id = $(id) AND org_id = ${org}'), []);
});

test('a condition that the code puts together is not guessed', () => {
  assert.deepEqual(app(get("const more = filters(req); res.json(await pool.query(`SELECT * FROM invoices WHERE id = $1 ${more}`, [req.params.id]));")), []);
  assert.deepEqual(app(get("res.json(await pool.query('SELECT * FROM invoices WHERE id = $1 OR note = $2', [req.params.id, 'x']));")), []);
  assert.deepEqual(named(app(get("const sets = Object.keys(LIST).map((k, i) => `${k} = $${i + 2}`); res.json(await pool.query(`UPDATE invoices SET ${sets.join(', ')} WHERE id = $1`, [req.params.id]));"))), ['update invoices org_id']);
});

test('a row of a table that hangs on one with the column counts too', () => {
  const schema = 'CREATE TABLE boards (id bigint, org_id bigint); CREATE TABLE cards (id bigint, board_id bigint REFERENCES boards, title text);';
  const files = (code) => list({ 'src/app.js': HEAD + code, 'db/schema.sql': schema });
  assert.deepEqual(files(get("res.json(await pool.query('SELECT * FROM cards WHERE id = $1', [req.params.id]));")).map((r) => [r.table, r.column, r.through]), [['cards', 'org_id', 'boards']]);
  assert.deepEqual(files(get("res.json(await pool.query('SELECT c.* FROM cards c JOIN boards b ON b.id = c.board_id WHERE c.id = $1 AND b.org_id = $2', [req.params.id, req.user.orgId]));")), []);
  // The card is read by its id, and then its board is asked for with the organisation.
  assert.deepEqual(files(get("const { rows: [card] } = await pool.query('SELECT * FROM cards WHERE id = $1', [req.params.id]); const b = await pool.query('SELECT 1 FROM boards WHERE id = $1 AND org_id = $2', [card.board_id, req.user.orgId]); if (!b.rows.length) return res.sendStatus(404); res.json(card);")), []);
});

test('a copy of a row counts, a new row does not', () => {
  const run = (sql, values) => named(app(`app.post('/x/:id', async (req, res) => { await pool.query(${JSON.stringify(sql)}, ${values}); res.end(); });`));
  assert.deepEqual(run('INSERT INTO invoices (org_id, note) SELECT $2, note FROM invoices WHERE id = $1', '[req.params.id, req.user.orgId]'), ['insert invoices org_id']);
  assert.deepEqual(run('INSERT INTO invoices (org_id, note) SELECT org_id, note FROM invoices WHERE id = $1 AND org_id = $2', '[req.params.id, req.user.orgId]'), []);
  assert.deepEqual(run('INSERT INTO invoices (org_id, note) VALUES ($1, $2)', '[req.user.orgId, req.body.note]'), []);
});

test('a signed link stays quiet when the signature covers the id', () => {
  const route = (check) => get(`if (!${check}) return res.sendStatus(403); ${PICK} res.json(rows[0]);`, '/files/:id');
  assert.deepEqual(app(route('verifyLink(req.params.id, req.query.expires, req.query.sig)')), []);
  assert.equal(app(route('verifyLink(req.query.expires, req.query.sig)')).length, 1);
});

test('the same id looked up with the signed-in user stays quiet, another id does not', () => {
  const route = (id) => get(`const seat = await pool.query('SELECT 1 FROM invoice_viewers WHERE invoice_id = $1 AND user_id = $2', [${id}, req.user.id]); if (!seat.rows.length) return res.sendStatus(404); ${PICK} res.json(rows[0]);`);
  assert.deepEqual(app(route('req.params.id')), []);
  assert.equal(app(route('req.body.other')).length, 1);
});

test('a public page that asks for no user stays quiet, one that does is named', () => {
  assert.deepEqual(app(get(`${PICK} res.json(rows[0].note);`, '/public/invoices/:id')), []);
  assert.equal(app(get(`if (!req.user) return res.sendStatus(401); ${PICK} res.json(rows[0]);`, '/public/invoices/:id')).length, 1);
  assert.equal(app(get(`${PICK} res.json(rows[0]);`, '/republic/invoices/:id')).length, 1);
});

test('a function whose name says that it compares the customers stays quiet, one that logs them does not', () => {
  assert.deepEqual(app(get(`${PICK} if (!sameTenant(req.user, rows[0])) return res.sendStatus(404); res.json(rows[0]);`)), []);
  assert.equal(app(get(`${PICK} logTenant(req.user, rows[0]); res.json(rows[0]);`)).length, 1);
});

test('a listener of a socket and a function without a route are not judged: what stands in front of them is not seen', () => {
  assert.deepEqual(app("const io = require('socket.io')(3000); io.on('connection', (socket) => { socket.on('open', async (id) => { socket.emit('row', await pool.query('SELECT * FROM invoices WHERE id = $1', [id])); }); });"), []);
  assert.deepEqual(app("module.exports.load = async (id) => pool.query('SELECT * FROM invoices WHERE id = $1', [id]);"), []);
});

testLinear('the reader of statements takes time in proportion to the text', 18_000, (size, measure) => {
  const parts = ['(', "'", '$', '-', '/*', 'a.', 'and ', '${ '].map((part) => part.repeat(size / part.length));
  for (const part of [...parts, '('.repeat(size / 2) + 'id = $1' + ')'.repeat(size / 2)]) {
    // Longer statements are not read at all, so this one is read often enough to be compared.
    measure(part.slice(0, 9), () => {
      for (let i = 0; i < 20; i++) readStatement('select * from t where ' + part);
    });
  }
});
