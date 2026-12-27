'use strict';

// Whole packages on disk through the command's own code: which files reach the list of SQL places, and what the
// reports say about places that an edit, another call on the line or an older report also names.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { runDefense, runDiff, format } = require('../scripts/pg-defense.cjs');
const { listSqlSites } = require('../lib/sql-sites.cjs');
const { Project } = require('../lib/sites/project.cjs');
const { toSarif } = require('../lib/sarif.cjs');

function pack(t, files, dependencies = { express: '5.1.0', pg: '8.23.1' }) {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'npd-project-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [name, text] of Object.entries({ 'package.json': JSON.stringify({ name: 'app', private: true, dependencies }), ...files })) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
  return dir;
}

test('a module of Node.js is never taken for an import that got lost', () => {
  const project = new Project([{ path: 'package.json', text: '{}' }]);
  const names = require('node:module').builtinModules.filter((name) => !name.startsWith('_'));
  assert.ok(names.length > 40);
  assert.deepEqual(names.filter((name) => project.isLost(name)), []);
  assert.deepEqual(['express', '@db/items', 'fsx'].filter((name) => project.isLost(name)), ['express', '@db/items', 'fsx']);
});

test('which files an import can mean that was not found', () => {
  // The answer is the file with the import, or null.
  const meant = (line, manifest = {}, more = [], by = 'src/a.js') => {
    const project = new Project([
      { path: 'package.json', text: JSON.stringify(manifest) },
      ...['src/db/items.js', 'src/db/parts/index.js', 'src/home.js', ...more].map((path) => ({ path, text: '' })),
      { path: by, text: `// first line\n${line}\n` },
    ]);
    return ['src/db/items.js', 'src/db/parts/index.js', 'src/home.js', ...more, by].filter((file) => project.mayBeLost(file) === by);
  };
  const every = ['src/db/items.js', 'src/db/parts/index.js', 'src/home.js'];
  for (const line of ["import x from '@data';", "import '#data';", "const x = require('@');", "await import('~');", "import { type A, b } from '@data/index.js';", "import type from '#data';", "import { type as b } from '#data';"]) assert.deepEqual(meant(line), every, line);
  assert.deepEqual(meant("import { items } from '@data/items';"), ['src/db/items.js']);
  assert.deepEqual(meant("export * from '@data/parts/index.js';"), ['src/db/parts/index.js']);
  // A file that a build makes is its source when there is only one with this name.
  const built = { imports: { '#x/*': './dist/*/items.js' } };
  assert.deepEqual(meant("import { items } from '#x/list';", built), []);
  assert.deepEqual(meant("import { items } from '#x/list';", built, ['src/cloud/items.js']), ['src/db/items.js', 'src/cloud/items.js']);
  const either = { imports: { '#x': { browser: './src/home.js', default: './src/db/items.js' } } };
  assert.deepEqual(meant("import { items } from '#x';", either), ['src/home.js']);
  for (const line of [
    "import x from 'express';", "import x from '@scope/package';", "import x from './items.js';", "import x from 'node:fs';", "import 'punycode/';",
    "import type { A } from '#data';", "import type * as A from '@data';", "import { type A, type B as C } from '#data';", "import {} from '@data';", "export type { A } from '@data';",
    "// import x from '@data';", "  /* import x from '@data'; */", "/**\n * import x from '@data';\n */", "const code = `import x from '${name}';`;",
  ]) assert.deepEqual(meant(line), [], line);
  assert.deepEqual(meant("import x from '#data';", { dependencies: { pg: '8' }, imports: { '#data': { default: 'pg' } } }), []);
});

test('the parser says whether the words of an import in a file are one', () => {
  const lost = (text, file = 'src/a.ts') => new Project([{ path: 'src/items.js', text: '' }, { path: file, text }]).mayBeLost('src/items.js') !== null;
  for (const text of [
    "import { a } from '@db';", "export { a } from '@db';", "export * from '@db';", "import '@db';", "if (b) import('@db').then(c);", "const { a } = require('@db');", "import a = require('@db');",
    "export type Id = string\nimport { items } from '@db'\n", "import type { Row } from './row'\nimport { items } from '@db'\n",
    "const a = \"select substring(b from '@db')\";\nconst { c } = require('@db');",
    "import { a } from '@db';\nthis is no code ((;", // cannot be read
  ]) assert.equal(lost(text), true, text);
  for (const text of [
    "const a = \"select substring(b from '@(.*)$') from c\";", "const a = `select substring(b from '#(\\\\w+)') from c`;", "throw new Error('cut the text from \"@\" to the end');",
    "/*\nimport { a } from '@db';\n*/", "const a = 1; // was: import { a } from '@db';", "const a = 1; /* const { a } = require('@db'); */", "/** @type {import('@db').Handler} */\nconst a = 1;",
    "type Row = import('@db').Row;", "let a: typeof import('@db');", "import type { Row } from '@db';", "export type * from '@db';", "import type a = require('@db');",
  ]) assert.equal(lost(text), false, text);
  assert.equal(lost('const a = <p>text from "@" to the end</p>;', 'src/a.jsx'), false);
  // Without an end to what it may cost: a file that is not parsed counts as one with the import.
  const text = "const a = 'the text from \"@\" to the end';\n";
  assert.equal(lost(text + `// ${'x'.repeat(1024 * 1024)}`), true);
  const slow = new Project([{ path: 'src/items.js', text: '' }, { path: 'src/a.js', text }]);
  slow.within = () => { throw Object.assign(new Error('late'), { code: 'ERR_SCRIPT_EXECUTION_TIMEOUT' }); };
  assert.equal(slow.mayBeLost('src/items.js'), 'src/a.js');
});

test('targets of "imports" in package.json that name no file, or not one', () => {
  const read = (imports, text = JSON.stringify({ imports })) => new Project([{ path: 'package.json', text }, { path: 'src/db.js', text: '' }, { path: 'src/other.js', text: '' }]).resolve('src/a.js', '#data');
  for (const imports of [null, 'text', 5, [], ['./src/db.js'], { '#data': null }, { '#data': 5 }, { '#data': {} }, { '#data': '../src/db.js' }, { data: './src/db.js' }]) assert.equal(read(imports), null);
  assert.equal(read(null, `{"imports":{"#data":${'{"default":'.repeat(50_000)}"./src/db.js"${'}'.repeat(50_000)}}}`), null);
  assert.equal(read({ '#data': { browser: './src/other.js', types: './src/db.d.ts', default: './src/db.js' } }), 'src/db.js');
  assert.equal(read({ '#data': { browser: './src/other.js' } }), 'src/other.js');
  assert.equal(read({ '#*': './src/$&/*.js', '#data': './src/db.js' }), 'src/db.js');
});

test('targets of "imports" in package.json that count where the program runs', () => {
  const files = ['src/db.js', 'src/other.js', 'src/third.js', 'src/fake/db.js', 'src/a.js'].map((path) => ({ path, text: '' }));
  const read = (entry) => new Project([{ path: 'package.json', text: JSON.stringify({ dependencies: { pg: '8' }, imports: { '#data': entry } }) }, ...files]).meanings('src/a.js', '#data').map((x) => x.file ?? x.source);
  // Node.js takes the first condition that holds.
  assert.deepEqual(read({ node: 'pg', default: './src/db.js' }), ['pg']);
  assert.deepEqual(read({ default: './src/db.js', node: './src/other.js' }), ['src/db.js']);
  assert.deepEqual(read({ import: './src/db.js', require: './src/other.js', default: './src/third.js' }), ['src/db.js', 'src/other.js']);
  assert.deepEqual(read({ import: './src/db.js', default: './src/third.js' }), ['src/db.js', 'src/third.js']);
  assert.deepEqual(read([null, '../db.js', './src/other.js', './src/db.js']), ['src/other.js']);
  assert.deepEqual(read({ node: { production: './src/db.js' }, default: './src/other.js' }), ['src/db.js', 'src/other.js']);
  // Somebody has to ask for the others. One for tests, a browser or types counts only when there is nothing else.
  assert.deepEqual(read({ production: './src/db.js', staging: 'pg', default: './src/other.js' }), ['src/db.js', 'pg', 'src/other.js']);
  for (const name of ['test', 'unit-test', 'jest', 'mock', 'browser', 'types', 'types@>=5']) assert.deepEqual(read({ [name]: './src/fake/db.js', default: 'pg' }), ['pg'], name);
  assert.deepEqual(read({ test: './src/fake/db.js' }), ['src/fake/db.js']);
  assert.deepEqual(read({ test: 'pg' }), ['pg']);
  // A file that a build makes: its source, or a file that nobody knows.
  assert.deepEqual(read({ development: './src/other.js', default: './dist/other.js' }), ['src/other.js']);
  assert.deepEqual(read('./dist/src/db.js'), ['src/db.js']);
  assert.deepEqual(read({ production: './dist/real.js', default: './src/db.js' }), ['#data', 'src/db.js']);
  assert.deepEqual(read(Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`c${i}`, `pg/${i}`]))).length, 6);
});

const brief = (report) => report.sqlSites.sites.map((s) => `${s.level} ${s.file}:${s.line} ${s.value} -> ${s.place}`);
const APP = "const express = require('express');\nconst { Pool } = require('pg');\nconst app = express();\nconst pool = new Pool();\n";

const ITEMS = "import { pool } from './pool';\nexport const items = (sort: string) => pool.query(`SELECT * FROM items ORDER BY ${sort}`);\n";
const POOL = "import { Pool } from 'pg';\nexport const pool = new Pool();\n";
const FIXED = "import { items } from './items';\nexport const newest = () => items('created_at');\n";
const ROUTE = "import express from 'express';\nimport { items } from '@db/items';\nconst app = express();\napp.get('/', async (req, res) => res.json(await items(req.query.sort as string)));\n";

test('a path alias of tsconfig.json leads the request value to the place', (t) => {
  const report = runDefense('check', pack(t, {
    'tsconfig.json': '{ // comment\n "compilerOptions": { "baseUrl": ".", "paths": { "@db/*": ["src/database/*"] }, }, }',
    'src/database/pool.ts': POOL, 'src/database/items.ts': ITEMS, 'src/database/newest.ts': FIXED, 'src/app.ts': ROUTE,
  }));
  assert.deepEqual(brief(report), ['first src/database/items.ts:2 sort -> ORDER BY']);
});

test('a caller behind an alias that nobody declares keeps the place open', (t) => {
  // Without the setting the only caller that was found passes fixed text. That must not make the place harmless.
  const report = runDefense('check', pack(t, {
    'src/database/pool.ts': POOL, 'src/database/items.ts': ITEMS, 'src/database/newest.ts': FIXED, 'src/app.ts': ROUTE,
  }));
  assert.deepEqual(brief(report), ['check src/database/items.ts:2 sort -> ORDER BY']);
  // When every import is found, the callers in the package are all there are.
  const closed = runDefense('check', pack(t, { 'src/database/pool.ts': POOL, 'src/database/items.ts': ITEMS, 'src/database/newest.ts': FIXED }));
  assert.deepEqual(brief(closed), ['low src/database/items.ts:2 sort -> ORDER BY']);
});

test('a route that passes fixed text does not hide a route behind an import', (t) => {
  // The route runs the function, so that nothing ran it with an unknown argument afterwards.
  const files = {
    'src/database/items.js': "import { Pool } from 'pg';\nconst pool = new Pool();\nexport const items = (sort) => pool.query(`SELECT * FROM items ORDER BY ${sort}`);\n",
    'src/home.js': "import express from 'express';\nimport { items } from './database/items.js';\nexport const home = express.Router();\nhome.get('/', async (req, res) => { res.json(await items('name')); });\n",
    'src/search.js': "import express from 'express';\nimport { items } from '#db/items.js';\nexport const search = express.Router();\nsearch.get('/', async (req, res) => { res.json(await items(req.query.sort)); });\n",
  };
  const manifest = (more) => JSON.stringify({ name: 'app', private: true, type: 'module', dependencies: { express: '5.1.0', pg: '8.23.1' }, ...more });
  const declared = runDefense('check', pack(t, { ...files, 'package.json': manifest({ imports: { '#db/*': './src/database/*' } }) }));
  assert.deepEqual(brief(declared), ['first src/database/items.js:3 sort -> ORDER BY']);
  assert.match(format(declared), /src\/database\/items\.js:3 {2}sort \(req\.query\.sort\) -> ORDER BY/);
  // Without the setting nobody knows where the request value goes. The report says which import it is about.
  const lost = runDefense('check', pack(t, { ...files, 'package.json': manifest() }));
  assert.deepEqual(brief(lost), ['check src/database/items.js:3 sort -> ORDER BY']);
  assert.match(format(lost), /items\.js:3 {2}sort -> ORDER BY; is a parameter, and not every caller was found; an import in src\/search\.js that was not followed can lead here/);
  // With every import found there is nothing to say.
  const { 'src/search.js': _, ...closed } = files;
  assert.deepEqual(brief(runDefense('check', pack(t, { ...closed, 'package.json': manifest() }))), []);
});

// Ways in which src/items gives a function to whoever imports it as db: the text of the file, with $ for the call of the
// database, and what a caller writes, with v for the value.
const OWN = 'class Items { list(sort) { return $; } }\n';
const HANDED = {
  'an object of a class': [`${OWN}export const make = () => new Items();`, 'db.make().list(v)'],
  'an object of a class behind a promise': [`${OWN}export const make = async () => new Items();`, '(await db.make()).list(v)'],
  'an object in an object': [`${OWN}export const make = () => ({ items: new Items() });`, 'db.make().items.list(v)'],
  'a field': ['export class Items { list = async (sort) => $; }', 'new db.Items().list(v)'],
  'a field with an object of functions': ['export class Db { items = { list: (sort) => $ }; }', 'new db.Db().items.list(v)'],
  'a field of a parent': ['class Base { list = (sort) => $; }\nexport class Items extends Base {}', 'new db.Items().list(v)'],
  'a static method of a parent': ['class Base { static list(sort) { return $; } }\nexport class Items extends Base {}', 'db.Items.list(v)'],
  'a constructor': ['export class Items { constructor(sort) { $; } }', 'new db.Items(v)'],
  'what a constructor sets': ['export class Items { constructor() { this.list = (sort) => $; } }', 'new db.Items().list(v)'],
  'what the constructor of a parent sets': ['class Base { constructor(pool) { this.list = (sort) => $; } }\nexport class Items extends Base {}', "new db.Items(new (require('pg').Pool)()).list(v)"],
  'an object that a constructor makes': [`${OWN}export class Db { constructor() { this.items = new Items(); } }`, 'new db.Db().items.list(v)'],
  'what a method sets': ['export class Items { open() { this.list = (sort) => $; } }', '(() => { const items = new db.Items(); items.open(); return items.list(v); })()'],
  'a getter': [`${OWN}export class Db { get items() { return new Items(); } }`, 'new db.Db().items.list(v)'],
  'a setter': ['export class Items { set order(sort) { $; } }', '(new db.Items().order = v)'],
  'a static setter': ['export class Items { static set order(sort) { $; } }', '(db.Items.order = v)'],
  'a method that looks into a private table': ["export class Db { #all = new Map([['list', (sort) => $]]); get(name) { return this.#all.get(name); } }", "new db.Db().get('list')(v)"],
  'a protected method': ['export class Items { protected list(sort) { return $; } }', 'new (class extends db.Items { all() { return this.list(v); } })().all()'],
  'a pool of its own': ['export class Items { constructor(private readonly pool: Pool) {}\n  list = (sort: string) => this.$; }', "new db.Items(new (require('pg').Pool)()).list(v)"],
  'an object that a function fills': ['export const plug = (app) => { app.items = (sort) => $; };', '(() => { const app = {}; db.plug(app); return app.items(v); })()'],
  'the argument of a callback': [`${OWN}export const open = (run) => run(null, new Items());`, 'db.open((error, items) => items.list(v))'],
  'a generator': ['export function* all() { yield { list: (sort) => $ }; }', '[...db.all()][0].list(v)'],
  'an event': ["import { EventEmitter } from 'node:events';\nexport const bus = new EventEmitter();\nbus.on('list', (sort) => $);", "db.bus.emit('list', v)"],
  'a constructor function': ['function Items() { this.list = (sort) => $; }\nmodule.exports = { Items };', 'new db.Items().list(v)'],
};

test('whatever a file hands out can be called with a value of a request behind an import that was not found', () => {
  const caller = (from, call, value) => `const db = require('${from}');\nconst home = require('express').Router();\nhome.get('/', async (req, res) => { res.json(await ${call.replace(/\bv\b/, value)}); });\n`;
  for (const [name, [text, call]] of Object.entries(HANDED)) {
    const places = (...more) => {
      const { sites, problems } = listSqlSites([
        { path: 'package.json', text: JSON.stringify({ dependencies: { express: '5.1.0', pg: '8.23.1' } }) },
        { path: 'src/items.ts', text: `import { Pool } from 'pg';\nconst pool = new Pool();\n${text.replace('$', 'pool.query(`SELECT * FROM items ORDER BY ${sort}`)')}\n` },
        ...more,
      ]);
      assert.deepEqual(problems, [], name);
      return sites.filter((s) => s.file === 'src/items.ts').map((s) => `${s.level} ${s.value}`);
    };
    const unseen = { path: 'src/search.js', text: caller('@app/items', call, 'req.query.sort') };
    for (const known of [{ path: 'src/home.js', text: caller('./items', call, "'name'") }, { path: 'src/job.js', text: `const db = require('./items');\nexports.job = async () => ${call.replace(/\bv\b/, "'name'")};\n` }]) {
      assert.deepEqual(places(known, unseen), ['check sort'], `${name}, ${known.path}`);
      assert.deepEqual(places(known).filter((place) => !place.startsWith('low')), [], `${name}, ${known.path} alone`);
    }
    assert.deepEqual(places({ path: 'src/home.js', text: caller('./items', call, 'req.query.sort') }), ['first sort'], name);
  }
});

test('a file for tests behind a condition of "imports" stays a test', (t) => {
  const files = {
    'package.json': JSON.stringify({ name: 'app', type: 'module', dependencies: { pg: '8.23.1' }, imports: { '#pg': { test: './test/pg.js', default: 'pg' } } }),
    'test/pg.js': "import { Pool as Own } from 'pg';\nexport class Pool { query(text) { return new Own().query(`EXPLAIN ${text}`); } }\n",
    'src/run.js': "import { Pool } from '#pg';\nconst pool = new Pool();\nexport const run = (req) => pool.query(req.body.sql);\n",
  };
  const report = runDefense('check', pack(t, files));
  assert.deepEqual(brief(report), ['first src/run.js:3 req.body.sql -> the whole statement']);
  // When the program itself can load it, it is code like any other.
  files['package.json'] = files['package.json'].replace('"test"', '"local"');
  assert.deepEqual(brief(runDefense('check', pack(t, files))), ['first src/run.js:3 req.body.sql -> the whole statement', 'first test/pg.js:2 text -> the statement text']);
});

test('files that hand a name on in a circle do not stop the check', (t) => {
  const query = "import { Pool } from 'pg';\nconst pool = new Pool();\nexport const one = (req: any) => pool.query(`SELECT * FROM t WHERE a = '${req.query.a}'`);\n";
  for (const files of [
    { 'src/a.ts': "export { x } from './b';\n" + query, 'src/b.ts': "export { x } from './a';\n" },
    { 'src/@prisma/client.ts': "import { PrismaClient } from '@prisma/client';\nexport { PrismaClient };\n" + query },
    { 'src/a.ts': "export * from './b';\n" + query, 'src/b.ts': "export * from './a';\nimport { y } from './a';\nexport { y };\n" },
  ]) {
    const { sites } = runDefense('check', pack(t, files)).sqlSites;
    assert.deepEqual(sites.map((s) => [s.level, s.value]), [['first', 'req.query.a']]);
  }
});

test('syntax that one set of parser options refuses is read with another', () => {
  const read = (file, text) => {
    const out = listSqlSites([{ path: file, text }]);
    assert.deepEqual(out.problems, []);
    return out.sites.map((s) => [s.level, s.line]);
  };
  const query = "  find(req: any) { return this.pool.query(`SELECT * FROM t WHERE a = '${req.query.a}'`); }\n";
  const head = "import { Pool } from 'pg';\n";
  assert.deepEqual(read('a.ts', `${head}export @Injectable() class A {\n  pool = new Pool();\n${query}}\n`), [['first', 4]]);
  assert.deepEqual(read('b.ts', `${head}export class A {\n  accessor pool = new Pool();\n${query}}\n`), [['first', 4]]);
  assert.deepEqual(read('c.ts', `${head}@Injectable()\nexport class A {\n  constructor(@Inject(DB) private readonly pool: Pool) {}\n${query}}\n`), [['first', 5]]);
  assert.deepEqual(read('d.js', "\ufeff#!/usr/bin/env node\nconst { Pool } = require('pg');\nexports.f = (req) => new Pool().query(`SELECT ${req.query.a}`);\n"), [['first', 3]]);
});

test('an edit speaks only for the values that it binds', (t) => {
  // Two statements on one line: the first can be edited, the second holds a name.
  const line = "app.get('/', async (req, res) => {\n  const { q, sort } = req.query;\n  const rows = q ? await pool.query(`SELECT * FROM t WHERE a = '${q}' AND b = '${q}'`) : await pool.query(`SELECT * FROM t ORDER BY ${sort}`);\n  res.json(rows);\n});\n";
  const dir = pack(t, { 'app.js': APP + line });
  const report = runDefense('check', dir);
  const sort = report.sqlSites.sites.find((s) => s.value === 'sort');
  assert.deepEqual([sort.level, sort.control, sort.automaticEdit], ['first', '10', false]);
  assert.ok(report.findings.some((f) => f.control === '10' && f.line === 7));
  assert.match(format(report), /app\.js:7 {2}sort \(req\.query\.sort\) -> ORDER BY/);
  assert.equal(report.candidates.some((c) => 'alone' in c), false);
  if (report.candidates.length) assert.match(format(runDefense('apply', dir)), /sort \(req\.query\.sort\) -> ORDER BY/);
});

test('a place that an edit can bind stands in the reports once', (t) => {
  const handler = "app.get('/:d', async (req, res) => {\n  if (!/^\\d{4}-\\d{2}-\\d{2}$/.test(req.params.d)) return res.sendStatus(400);\n  res.json(await pool.query(`SELECT * FROM t WHERE day = '${req.params.d}'`));\n});\n";
  const report = runDefense('check', pack(t, { 'app.js': APP + handler }));
  assert.equal(report.candidates.length, 1);
  assert.deepEqual(report.sqlSites.sites.map((s) => [s.level, s.automaticEdit]), [['low', true]]);
  assert.match(format(report), /SQL text built from other values: 1 to look at first\n/);
  assert.equal(format(report, { all: true }).split('\n').filter((l) => /app\.js:7/.test(l) && !/^ {2}\d\d {2}/.test(l)).length, 1);
  assert.equal(toSarif(report, { all: true }).runs[0].results.filter((r) => r.ruleId.endsWith('01')).length, 1);
});

test('a package that cannot be edited has one warning for one place', (t) => {
  const handler = "app.get('/', async (req, res) => res.json(await pool.query(`SELECT * FROM t WHERE a = '${req.query.a}'`)));\n";
  for (const dependencies of [{ express: '5', pg: 'catalog:' }, { express: '5' }]) {
    const report = runDefense('check', pack(t, { 'app.js': APP + handler }, dependencies));
    assert.deepEqual(report.findings.filter((f) => f.kind !== 'notice' && f.file === 'app.js').map((f) => [f.control, f.line]), [['01', 5]]);
  }
});

test('a JSX file whose SQL was followed is not called unread', (t) => {
  const page = "import { Pool } from 'pg';\nconst pool = new Pool();\nexport async function getServerSideProps({ query }) {\n  const { rows } = await pool.query(`SELECT * FROM t ORDER BY ${query.sort}`);\n  return { props: { rows } };\n}\nexport default ({ rows }) => <p>{rows.length}</p>;\n";
  const text = format(runDefense('check', pack(t, { 'pages/list.jsx': page }, { next: '15', pg: '8.23.1' })));
  assert.match(text, /pages\/list\.jsx:4 {2}query\.sort/);
  assert.match(text, /In 1 JSX file the rules outside the SQL list could not read the code\./);
  assert.doesNotMatch(text, /Not parsed/);
  const broken = format(runDefense('check', pack(t, { 'pages/list.jsx': 'const a = <p>;\n' })));
  assert.match(broken, /Not parsed: 1 JavaScript file \(pages\/list\.jsx\)/);
});

test('the report says why SQL text in a file was not followed to its end', (t) => {
  const report = runDefense('check', pack(t, { 'app.js': `${APP}app.get('/', (req) => pool.query('SELECT ' + req.query.a));\n// ${'x'.repeat(1024 * 1024)}\n` }));
  assert.match(format(report), /SQL text not followed to the end in: 1 file larger than 1 MiB \(app\.js\)\. Read them by hand\./);
  // A file below 1 MiB can be left out as well, when the files of the package are too large together.
  const left = (...files) => {
    report.sqlSites.files.notAnalysed = files.map(([file, reason]) => ({ file, reason }));
    return format(report);
  };
  assert.match(left(['a.js', 'beyond_total_size']), /in: 1 file beyond the 24 MiB of source that the SQL analysis reads \(a\.js\)\. Read them by hand\./);
  assert.match(left(['a.js', 'beyond_total_size'], ['b.js', 'too_large'], ['c.js', 'beyond_total_size']), /in: 2 files beyond the 24 MiB of source that the SQL analysis reads \(a\.js, c\.js\); 1 file larger than 1 MiB \(b\.js\)\./);
});

test('diff does not call a warning gone when the later list did not read the file, and says when the place is still listed', (t) => {
  const write = (name, report) => {
    const file = path.join(t.dir, name);
    fs.writeFileSync(file, JSON.stringify(report));
    return file;
  };
  const handler = (value, more = '') => `${APP}const clean = require('some-package');\napp.get('/', async (req, res) => {\n  const sort = ${value};\n  res.json(await pool.query(\`SELECT * FROM t ORDER BY \${sort}\`));\n});\n${more}`;
  t.dir = pack(t, {});
  const check = (text) => runDefense('check', pack(t, { 'app.js': text }));
  const before = write('before.json', check(handler('req.query.sort')));
  const unread = runDiff(before, write('unread.json', check(handler("'id'", `// ${'x'.repeat(1024 * 1024)}\n`))));
  assert.deepEqual(unread.diff.disappeared, []);
  assert.deepEqual(unread.diff.unassessed.map((u) => [u.side, u.reason]), [['after', 'sql_list:not_analysed']]);
  const lower = runDiff(before, write('lower.json', check(handler('clean(req.query.sort)'))));
  assert.deepEqual(lower.diff.disappeared.map((d) => d.stillListed), ['check']);
  assert.match(format(lower), /still listed as a place to check/);
  const fixed = runDiff(before, write('fixed.json', check(handler("'id'"))));
  assert.deepEqual(fixed.diff.disappeared.map((d) => 'stillListed' in d), [false]);
});
