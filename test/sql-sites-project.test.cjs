'use strict';

// Whole packages on disk through the command's own code: which files reach the list of SQL places, and what the
// reports say about places that an edit, another call on the line or an older report also names.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { runDefense, runDiff, format, exitCodeFor } = require('../scripts/pg-defense.cjs');
const { diffDefenseReports } = require('../lib/contracts.cjs');
const { listSqlSites } = require('../lib/sql-sites.cjs');
const { Project } = require('../lib/sites/project.cjs');
const { toSarif } = require('../lib/sarif.cjs');
const { testLinear } = require('./linear-time.test.cjs');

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

// The places in src/items, with $ in its text for the call of the database, next to these files.
function placesInItems(name, text, ...more) {
  const { sites, problems } = listSqlSites([
    { path: 'package.json', text: JSON.stringify({ dependencies: Object.fromEntries(['express', 'fastify', 'koa', 'pg', 'react', 'sequelize', 'some-logger', 'some-server', 'typedi'].map((name) => [name, '*'])) }) },
    { path: 'src/items.ts', text: `import { Pool } from 'pg';\nconst pool = new Pool();\n${text.replace('$', 'pool.query(`SELECT * FROM items ORDER BY ${sort}`)')}\n` },
    ...more,
  ]);
  assert.deepEqual(problems, [], name);
  return sites.filter((s) => s.file === 'src/items.ts').map((s) => `${s.level} ${s.value}`);
}
const loud = (places) => places.filter((place) => !place.startsWith('low'));

test('whatever a file hands out can be called with a value of a request behind an import that was not found', () => {
  const caller = (from, call, value) => `const db = require('${from}');\nconst home = require('express').Router();\nhome.get('/', async (req, res) => { res.json(await ${call.replace(/\bv\b/, value)}); });\n`;
  for (const [name, [text, call]] of Object.entries(HANDED)) {
    const places = (...more) => placesInItems(name, text, ...more);
    const unseen = { path: 'src/search.js', text: caller('@app/items', call, 'req.query.sort') };
    for (const known of [{ path: 'src/home.js', text: caller('./items', call, "'name'") }, { path: 'src/job.js', text: `const db = require('./items');\nexports.job = async () => ${call.replace(/\bv\b/, "'name'")};\n` }]) {
      assert.deepEqual(places(known, unseen), ['check sort'], `${name}, ${known.path}`);
      assert.deepEqual(loud(places(known)), [], `${name}, ${known.path} alone`);
    }
    assert.deepEqual(places({ path: 'src/home.js', text: caller('./items', call, 'req.query.sort') }), ['first sort'], name);
  }
});

test('whatever a file hands out can be called with anything when the file goes to code of a package', () => {
  const places = (use) => Object.entries(HANDED).map(([name, [text, call]]) => [name, ...placesInItems(name, text, { path: 'src/job.js', text: `const db = require('./items');\nexports.job = async () => ${call.replace(/\bv\b/, "'name'")};\n${use}\n` })]);
  assert.deepEqual(places("require('some-server').start({ db });"), Object.keys(HANDED).map((name) => [name, 'check sort']));
  assert.deepEqual(places('console.log({ db }); module.exports.db = db;').filter(([, ...list]) => loud(list).length), []);
});

// What a file does with db, the functions of src/items, or with its class Items. Another file calls list() with fixed text.
const KOA = "const app = new (require('koa'))();\n";
const EXPRESS = "const app = require('express')();\n";
const FASTIFY = "const app = require('fastify')();\n";
const SERVER = "const start = require('some-server');\n";
const GIVEN = {
  // other code gets it
  'the context of Koa': `${KOA}app.context.db = db;`,
  'the context of Koa in a variable': `${KOA}const { context } = app;\ncontext.db = db;`,
  'the context of Koa with a computed name': `${KOA}for (const [name, value] of Object.entries({ db })) app.context[name] = value;`,
  'a property of the context of Koa': `${KOA}Object.defineProperty(app.context, 'db', { value: db });`,
  'a getter of the context of Koa': `${KOA}Object.defineProperty(app.context, 'db', { get: () => db });`,
  'the global object': 'global.db = db;',
  'its other name': 'globalThis.db = db;',
  'Object.assign on the global object': 'Object.assign(global, db);',
  'a property of an application': `${EXPRESS}app.db = db;`,
  'a function on an application': `${EXPRESS}app.list = db.list;`,
  'a function in app.locals': `${EXPRESS}app.locals.list = db.list;`,
  'a function in res.locals': `${EXPRESS}app.use((req, res, next) => { res.locals.list = db.list; next(); });\napp.get('/', (req, res) => res.locals.list(req.query.sort));`,
  'a function on the request': `${EXPRESS}app.use((req, res, next) => { req.list = db.list; next(); });\napp.get('/', (req, res) => req.list(req.query.sort));`,
  'a middleware that is mounted elsewhere': 'exports.attach = (req, res, next) => { req.db = db; next(); };',
  'a middleware in front of files that are not known': `${EXPRESS}app.use((req, res, next) => { req.db = db; next(); });\nfor (const file of require('node:fs').readdirSync('./routes')) app.use(require('./routes/' + file));`,
  'the values of a template': `${EXPRESS}app.get('/', (req, res) => { res.render('x', { list: db.list }); });`,
  'fastify.decorate': `${FASTIFY}app.decorate('db', db);`,
  'the settings of a plugin': `${FASTIFY}app.register(require('some-server'), { db });`,
  'a function in an object': `${SERVER}start({ list: db.list });`,
  'an object in an object': `${SERVER}start({ a: { b: { c: { d: { e: { db } } } } } });`,
  'a list of objects': `${SERVER}start([{ name: 'db', value: db }]);`,
  'a list that is spread': `${SERVER}start(...[{ db }]);`,
  'a Map': `${SERVER}start({ all: new Map([['db', db]]) });`,
  'a Set': `${SERVER}start({ all: new Set([db.list]) });`,
  'a promise': `${SERVER}start(Promise.resolve({ db }));`,
  'a getter': `${SERVER}start({ get db() { return db; } });`,
  'a function that returns it': `${SERVER}start(() => ({ db }));`,
  'a function in an object that returns it': `${SERVER}start({ context: () => ({ db }) });`,
  'an async function further down that returns it': `${SERVER}start({ a: { context: async () => { const all = { db }; return all; } } });`,
  'an object that is filled later': `${SERVER}const all = {};\nstart({ all });\nall.list = db.list;`,
  'a wrapper around the call': `${SERVER}const open = (options) => start({ ...options, port: 1 });\nopen({ db });`,
  'a dear function that two others lead to': `${SERVER}const begin = () => start({ ports: [${'80, '.repeat(40)}], a: { list: db.list } });\nexports.boot = () => begin();\nexports.main = () => exports.boot();`,
  'start.apply': `${SERVER}start.apply(null, [{ db }]);`,
  'start.call': `${SERVER}start.call(null, { db });`,
  'a property of what it returns': `${SERVER}const server = start();\nserver.db = db;`,
  'a method of what it returns': `${SERVER}start().use({ db });`,
  'the constructor of a class of a package': "class Mine extends require('some-server').Server { constructor() { super({ db }); } }\nnew Mine();",
  'more functions than are run on the spot': `${SERVER}start(${'() => 1, '.repeat(13)}db.list);`,
  'more functions in an object': `${SERVER}start({ ${Array.from({ length: 13 }, (_, i) => `f${i}: () => ${i}, `).join('')}list: db.list });`,
  'a function on a model': `${KOA}const Item = new (require('sequelize').Sequelize)('postgres://x').define('item', {});\nItem.list = db.list;\napp.context.Item = Item;`,
  'a function on a model in an object': `${KOA}const Item = new (require('sequelize').Sequelize)('postgres://x').define('item', {});\nItem.list = db.list;\napp.context.models = { Item };`,
  'a registry': `${KOA}const all = { db, name: 'x' };\nconst get = (name) => all[name];\nget('name');\napp.context.get = get;`,
  'a class': `${SERVER}start(db.Items);`,
  'a class in an object': `${SERVER}start({ Items: db.Items });`,
  'an object of a class': `${SERVER}start(new db.Items());`,
  'a container for classes': "exports.find = (req, res) => require('typedi').Container.get(db.Items).list(req.query.sort);",
  'the values of an element': "const { createElement } = require('react');\nfunction Rows() { return null; }\nexports.Page = () => createElement(Rows, { load: db.list });",
};
const KEPT = {
  // it stays in the package, or it is only written as text
  'an export': 'module.exports = { db };',
  'an export that is frozen': 'module.exports = Object.freeze({ db, keys: Object.keys(db) });',
  'a class of the package': "class Mine { constructor() { this.db = db; } all() { return this.db.list('id'); } }\nmodule.exports = new Mine();",
  'an event of the package': "const bus = new (require('node:events').EventEmitter)();\nbus.on('ready', ({ db }) => db.list('id'));\nbus.emit('ready', { db });",
  'the object of a constructor function': "function Store() { require('some-server').Server.call(this); this.list = db.list; }\nexports.store = new Store();",
  'a method on the pool': "const pool = new (require('pg').Pool)();\npool.list = db.list;\nexports.pool = pool;",
  'a method on a model': "const Item = new (require('sequelize').Sequelize)('postgres://x').define('item', {});\nItem.list = db.list;\nexports.Item = Item;",
  'a model that another one gets': "const orm = new (require('sequelize').Sequelize)('postgres://x');\nconst Item = orm.define('item', {});\nItem.list = db.list;\nconst Order = orm.define('order', {});\nOrder.belongsTo(Item, { as: 'item' });\nItem.belongsToMany(Order, { through: Item });\nexports.Item = Item;",
  'a list of tasks': "const tasks = [db.list];\nexports.run = () => Promise.all(tasks.map((task) => task('id')));",
  'a registry of the package': "const all = { db, name: 'x' };\nconst get = (name) => all[name];\nget('name');\nexports.now = () => get('db').list('id');",
  'a callback that passes fixed text': `${SERVER}start(() => db.list('id'));\nstart({ run: () => db.list('id'), a: { run: () => db.list('id') } });`,
  'a log': `console.log(db);\nconst log = require('some-logger')();\nlog.info({ db }, 'started');\nlog.error('failed', { db });`,
  'a text': "const util = require('node:util');\nexports.text = [JSON.stringify(db), util.inspect({ db }), util.format('%o', db), String(db)];",
  'an answer': `${EXPRESS}app.get('/', (req, res) => { if (req.query.a) return res.status(200).send(new db.Items()); res.json({ items: new db.Items() }); });`,
  'the body of Koa': `${KOA}app.use(async (ctx) => { ctx.body = new db.Items(); });`,
  'the request in front of a function that passes fixed text': `${EXPRESS}app.use((req, res, next) => { req.db = db; next(); });\napp.get('/', (req, res) => req.db.list('id'));`,
  'a request that goes to a package': `${EXPRESS}${SERVER}const last = {};\nstart({ last });\napp.use((req, res, next) => { req.db = db; last.req = req; next(); });\napp.get('/', (req, res) => { start({ req }); req.db.list('id'); });`,
  'the parent of a class': "require('node:util').inherits(db.Items, require('node:events').EventEmitter);\nnew db.Items().list('id');",
};

test('a function that the package gives to other code can be called with anything', () => {
  const shapes = { list: 'export const list = (sort) => $;', Items: 'export class Items { list(sort) { return $; } }' };
  const warm = { path: 'src/warm.js', text: "const db = require('./items');\nexports.warm = () => [db.list?.('id'), db.Items && new db.Items().list('id')];\n" };
  const places = (name, use) => placesInItems(name, use.includes('db.Items') ? shapes.Items : shapes.list, warm, { path: 'src/app.js', text: `const db = require('./items');\n${use}\n` });
  assert.deepEqual(Object.entries(GIVEN).map(([name, use]) => [name, ...places(name, use)]), Object.keys(GIVEN).map((name) => [name, 'check sort']));
  assert.deepEqual(Object.entries(KEPT).map(([name, use]) => [name, ...loud(places(name, use))]), Object.keys(KEPT).map((name) => [name]));
});

test('the report says that a function which the package gives away can have other callers', (t) => {
  const report = runDefense('check', pack(t, {
    'src/items.js': `const pool = new (require('pg').Pool)();\nexports.list = (sort) => pool.query(\`SELECT * FROM items ORDER BY \${sort}\`);\n`,
    'src/app.js': "const db = require('./items');\nconst { Server } = require('some-server');\nnew Server({ db }).listen(3000);\ndb.list('id');\n",
  }));
  assert.deepEqual(brief(report), ['check src/items.js:2 sort -> ORDER BY']);
  assert.match(format(report), /items\.js:2 {2}sort -> ORDER BY; is a parameter, and not every caller was found$/m);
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

// What stands in the list beside the edits, and where its text runs.
const beside = (report) => report.sqlSites.sites.filter((s) => !s.automaticEdit).map((s) => `${s.level} ${s.file}:${s.line} ${s.value} -> ${s.place} (${s.runs?.file}:${s.runs?.line})`);
const route = (...lines) => `${APP}app.get('/', async (req, res) => {\n${lines.map((l) => `  ${l}\n`).join('')}});\n`;
const ONE = "pool.query(`SELECT id FROM t WHERE k = '${req.query.k}'`)";
const ID = "pool.query(`SELECT id FROM t WHERE k = '${id}'`)";

// check, apply, and check again. After apply the list has to be what the next check finds.
function editAndCheck(t, files, edits, left) {
  const dir = pack(t, files);
  const before = runDefense('check', dir);
  assert.equal(before.candidates.length, edits);
  assert.deepEqual(beside(before), left);
  const open = left.filter((line) => line.startsWith('first ')).length;
  assert.deepEqual([before.overview.warnings.total, before.overview.warnings.withAutomaticEdit], [edits + open, edits]);
  assert.match(format(before), new RegExp(`^SQL text built from other values: ${edits + open} to look at first`, 'm'));
  assert.equal(toSarif(before).runs[0].results.length, edits + open);
  assert.deepEqual(before.sqlSites.counts, Object.fromEntries(['first', 'check', 'low'].map((level) => [level, before.sqlSites.sites.filter((s) => s.level === level).length])));
  const applied = runDefense('apply', dir);
  for (const line of [`Edited ${edits} places?: `, `Warnings left: ${open}\\.`]) assert.match(format(applied), new RegExp('^' + line, 'm'));
  const after = runDefense('check', dir);
  assert.deepEqual([beside(after), after.candidates, after.overview.warnings.total], [left, [], open]);
  assert.deepEqual([beside(applied), applied.overview.warnings.total], [left, open]);
  return before;
}

test('an edit and the places that it binds are one warning, whatever else stands on the line', (t) => {
  for (const [edits, ...lines] of [
    // Other calls that say nothing about the statement.
    [1, `const r = await ${ONE}; res.json(r.rows);`],
    [1, `${ONE}.then((r) => res.json(r.rows));`],
    [1, `if (req.get('x')) res.json(await ${ONE});`],
    // Two edits: each one binds its own value, and both bind the same one.
    [2, `res.json(await Promise.all([${ONE}, ${ONE.replace('query.k', 'query.m')}]));`],
    [2, 'const { id } = req.query;', `res.json(await Promise.all([${ID}, ${ID}]));`],
    // One edit for the two values of a text that was put together before.
    [1, 'const id = `${req.query.a} ${req.query.b}`;', `res.json(await ${ID});`],
  ]) {
    editAndCheck(t, { 'app.js': route(...lines) }, edits, []);
  }
});

test('an edit speaks only for the call that it changes', (t) => {
  const both = (other) => `res.json(await Promise.all([${ID}, ${other}]));`;
  // The same value enters another statement in the same line: as a name, and in a form that apply cannot edit.
  editAndCheck(t, { 'app.js': route('const { id } = req.query;', both('pool.query(`SELECT id FROM u ORDER BY ${id}`)')) }, 1, ['first app.js:7 id -> ORDER BY (app.js:7)']);
  editAndCheck(t, { 'app.js': route('const { id } = req.query;', both("pool.query(`SELECT id FROM u WHERE k = '${id}' ORDER BY k`)")) }, 1, ['first app.js:7 id -> a value between quotes (app.js:7)']);
  // What is left can be less than what was bound.
  editAndCheck(t, { 'app.js': route('const { id } = req.query;', both('/^[0-9]+$/.test(id) ? pool.query(`SELECT id FROM u LIMIT ${id}`) : null')) }, 1, ['low app.js:7 id -> LIMIT (app.js:7)']);
  editAndCheck(t, { 'app.js': route('const id = `${req.query.a} x`;', `await ${ID};`, 'res.json(await pool.query(`SELECT id FROM t ORDER BY ${id}`));') }, 1, ['first app.js:6 req.query.a -> ORDER BY (app.js:8)']);
  // Two statements with different values in one line.
  const report = editAndCheck(t, { 'app.js': route('const { q, sort } = req.query;', "const rows = q ? await pool.query(`SELECT * FROM t WHERE a = '${q}' AND b = '${q}'`) : await pool.query(`SELECT * FROM t ORDER BY ${sort}`);", 'res.json(rows);') }, 1, ['first app.js:7 sort -> ORDER BY (app.js:7)']);
  assert.ok(report.findings.some((f) => f.control === '10' && f.line === 7));
  assert.match(format(report), /app\.js:7 {2}sort \(req\.query\.sort\) -> ORDER BY/);
  // The same code in a file that apply does not edit, and a text from another file.
  editAndCheck(t, { 'a.js': route(`res.json(await ${ONE});`), 'a.ts': route(`res.json(await ${ONE});`) }, 1, ['first a.ts:6 req.query.k -> a value between quotes (a.ts:6)']);
  editAndCheck(t, { 'name.js': 'exports.nameOf = (req) => `${req.query.a} x`;\n', 'app.js': `const { nameOf } = require('./name');\n${route('const id = nameOf(req);', `res.json(await ${ID});`)}` }, 1, []);
});

test('the place of an edit is found behind a byte order mark, wide characters and other line ends', (t) => {
  const code = route("const mark = '\u{1f418}\u00e9';", `const r = await ${ONE}; res.json([mark, r.rows]);`);
  for (const text of [code, '\ufeff' + code, code.replaceAll('\n', '\r\n'), '\ufeff' + code.replaceAll('\n', '\r\n')]) editAndCheck(t, { 'app.js': text }, 1, []);
});

test('the report names no position of a call', (t) => {
  const report = runDefense('check', pack(t, { 'app.js': route('const { id } = req.query;', `res.json(await Promise.all([${ID}, pool.query(\`SELECT id FROM u ORDER BY \${id}\`)]));`) }));
  const fields = ['automaticEdit', 'control', 'endLine', 'file', 'kind', 'level', 'line', 'note', 'origin', 'place', 'reason', 'runs', 'source', 'through', 'value', 'via'];
  assert.deepEqual(report.sqlSites.sites.map((s) => [s.place, s.automaticEdit, Object.keys(s).sort(), Object.keys(s.runs).sort()]), [
    ['a value between quotes', true, fields, ['file', 'line', 'method']],
    ['ORDER BY', false, fields, ['file', 'line', 'method']],
  ]);
  assert.deepEqual(report.candidates, [{ file: 'app.js', control: '01', line: 7, values: 1, check: 'value_not_already_quote_doubled' }]);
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

// The lines about the calls that apply can edit: in the short report, with --all and in SARIF.
const NOTHING = 'no value from outside was seen here';
function editLines(report) {
  const remark = (text) => text.replace(/^The value is written .* after the edit\.(?: \((.*)\))?$/, (m, says) => (says ? `  ${says}` : ''));
  const sarif = toSarif(report).runs[0].results.filter((r) => r.message.text.startsWith('The value is written '));
  return [
    format(report).split('\n').filter((l) => /^ {4}\S+:\d+/.test(l) && !l.includes(' -> ')).map((l) => l.trim()),
    format(report, { all: true }).split('\n').map((l) => /^warning (\S+:\d+) \[01\] (The value is written .*)$/.exec(l)).filter(Boolean).map(([, at, message]) => at + remark(message)),
    sarif.map(({ message, locations: [{ physicalLocation: at }] }) => `${at.artifactLocation.uri}:${at.region.startLine}${remark(message.text)}`),
  ];
}

test('an editable place is a warning at every level, and the line says when nothing from outside needs a look', (t) => {
  const select = (...values) => `await pool.query(\`SELECT id FROM t WHERE ${values.map((v, i) => `c${i} = '\${${v}}'`).join(' AND ')}\`);`;
  const cases = [
    // Fixed or computed: that is what was seen, and no level.
    ['STATUS', NOTHING],
    ['now', NOTHING],
    // Set by whoever runs the app, converted and checked: the line gives the reason.
    ['REGION', 'REGION (process.env.REGION); low: is set by whoever runs the app'],
    ['n', 'n (req.query.n); low: is converted with Number()'],
    ['kind', "kind (req.query.kind); low: must be in [...]"],
    ['kind, n, m, STATUS', "kind (req.query.kind), n (req.query.n), m (req.query.m); low: must be in [...]; is converted with Number()"],
    // One value that nobody checked, or whose origin was not followed, is enough: then the line only names the values.
    ['kind, id', 'id (req.query.id), kind (req.query.kind)'],
    ['user', 'user (req.session.user)'],
    ['id', 'id (req.query.id)'],
  ];
  const code = APP + [
    "const STATUS = 'active';", 'const { REGION } = process.env;', "app.get('/', async (req, res) => {", 'const [n, m] = [Number(req.query.n), Number(req.query.m)];', 'const { kind, id } = req.query;', 'const { user } = req.session;',
    'const now = Date.now();', "if (!['a', 'b'].includes(kind)) return res.sendStatus(400);", ...cases.map(([values]) => select(...values.split(', '))), 'return res.end();', select('STATUS'), '});', '',
  ].join('\n');
  const report = runDefense('check', pack(t, { 'app.js': code }));
  const n = cases.length + 1;
  assert.deepEqual([report.candidates.length, report.overview.warnings.total, exitCodeFor(report, { '--fail-on-warning': true })], [n, n, 4]);
  assert.deepEqual(report.sqlSites.sites.filter((s) => !s.automaticEdit), []);
  // The last call stands behind a return. Nothing is known about it, and the line says nothing.
  const expected = [...cases.map(([, says], i) => `app.js:${i + 13}  ${says}`), `app.js:${cases.length + 14}`];
  for (const lines of editLines(report)) assert.deepEqual(lines, expected);
});

test('nothing is said about an editable call that the list did not read, or when a file is missing in it', (t) => {
  const code = (more = '') => `${APP}const STATUS = 'active';\nexports.f = () => pool.query(\`SELECT id FROM t WHERE s = '\${STATUS}'\`);\nexports.g = (x) => {\n  const n = Number(x);\n  return pool.query(\`SELECT id FROM t WHERE n = '\${n}'\`);\n};\n${more}`;
  const files = { 'src/a.js': code(), 'test/a.test.js': code() };
  const whole = runDefense('check', pack(t, files));
  assert.equal(whole.sqlSites.complete, true);
  for (const lines of editLines(whole)) assert.deepEqual(lines, [`src/a.js:6  ${NOTHING}`, 'src/a.js:9  n (x); low: is converted with Number()', 'test/a.test.js:6', 'test/a.test.js:9']);
  // The file that was not read can call these functions with anything. The other line still names its value.
  const report = runDefense('check', pack(t, { ...files, 'src/large.js': code(`// ${'x'.repeat(1024 * 1024)}\n`) }));
  assert.deepEqual([report.sqlSites.complete, report.sqlSites.files.notAnalysed], [false, [{ file: 'src/large.js', reason: 'too_large' }]]);
  for (const lines of editLines(report)) assert.deepEqual(lines, ['src/a.js:6', 'src/a.js:9  n (x)', 'src/large.js:6', 'src/large.js:9', 'test/a.test.js:6', 'test/a.test.js:9']);
});

test('an editable call that a request value reaches unseen is not called low', (t) => {
  const head = "const { Pool } = require('pg');\nconst pool = new Pool();\n";
  const app = "const app = require('express')();\n";
  const find = `${head}exports.find = (v) => pool.query(\`SELECT id FROM t WHERE k = '\${v}'\`);\n`;
  const fixed = "require('./find').find('A-1');\n";
  const route = (call) => `${app}app.get('/', async (req, res) => res.json(await ${call}(req.query.v)));\n`;
  const cases = {
    'a file with a computed name': { 'find.js': find, 'fixed.js': fixed, 'app.js': route("require('./' + process.env.STORE).find") },
    'the same, and the other caller waits in a function': { 'find.js': find, 'fixed.js': "const { find } = require('./find');\nexports.first = () => find('A-1');\n", 'app.js': route("require('./' + process.env.STORE).find") },
    'another way to load a file': { 'find.js': find, 'fixed.js': fixed, 'app.js': "const load = require('node:module').createRequire(__filename);\n" + route("load('./find').find") },
    'a file with the name of a test': { 'find.js': find, 'fixed.js': fixed, 'src/tests/app.test.js': route("require('../../find').find") },
    'one of the values of an object': { 'find.js': `${find}exports.find('A-1');\n`, 'app.js': "const { find } = require('./find');\n" + route('Object.values({ find })[0]') },
    'a function that calls itself': { 'find.js': `${head}${app}const walk = (list, v, w) => (list.length ? walk(list.slice(1), w, list[0]) : pool.query(\`SELECT id FROM t WHERE k = '\${v}'\`));\napp.post('/', async (req, res) => res.json(await walk(req.body.list, 'a', 'b')));\n` },
  };
  // A list that learns to follow one of these names the value instead.
  const honest = new RegExp(`^find\\.js:\\d+ {2}(?:${NOTHING}|v \\(req\\.(?:query\\.v|body\\.list)\\))$`);
  for (const [name, files] of Object.entries(cases)) {
    const report = runDefense('check', pack(t, files));
    assert.equal(report.candidates.length, 1, name);
    for (const lines of editLines(report)) {
      assert.equal(lines.length, 1, name);
      assert.match(lines[0], honest, name);
    }
  }
  // When the caller that was not found stands in a file that could not be read, the report names that file, and the line says nothing.
  const broken = runDefense('check', pack(t, { 'find.js': find, 'fixed.js': fixed, 'app.js': "const { find } = require('./find');\n" + route('find') + 'const = 3;\n' }));
  assert.equal(broken.sqlSites.complete, false);
  for (const lines of editLines(broken)) assert.deepEqual(lines, ['find.js:3']);
  // Found, it names the value.
  const found = runDefense('check', pack(t, { 'find.js': find, 'fixed.js': fixed, 'app.js': "const { find } = require('./find');\n" + route('find') }));
  for (const lines of editLines(found)) assert.deepEqual(lines, ['find.js:3  v (req.query.v)']);
});

test('the call that most places share is named once, above the first places that need it', (t) => {
  const db = `const { Pool } = require('pg');\nconst pool = new Pool();\nexports.many = (text, values) => pool.query(text, values);\nexports.pool = pool;\n`;
  const lines = (values) => values.map((v, i) => `exports.f${i} = (x) => many(\`SELECT id FROM t WHERE ${v} = '\${x}'\`);\n`).join('');
  const shown = (files) => format(runDefense('check', pack(t, { 'db.js': db, ...files }))).split('\n').filter((l) => /db\.js|repo\.js|app\.js|To check|\[\d\d\]/.test(l) && !/^SQL text/.test(l)).map((l) => l.replace(/(bind it\.|warnings:) .*$/, '$1'));
  const head = "const { many } = require('./db');\n";
  const checks = [2, 3, 4].map((n) => `    repo.js:${n}  x -> a value between quotes; is a parameter, and no caller was found`);
  const usual = 'The text runs in db.js:3 unless a line names another call.';
  // Only places to check: the sentence stands above them.
  assert.deepEqual(shown({ 'repo.js': head + lines(['a', 'b', 'c']) }), [`  ${usual}`, '  To check, not counted as warnings:', ...checks]);
  // An editable place in front of them runs its text itself and does not need the sentence.
  const own = `${APP}app.get('/', async (req, res) => res.json(await pool.query(\`SELECT id FROM t WHERE a = '\${req.query.a}'\`)));\n`;
  assert.deepEqual(shown({ 'repo.js': head + lines(['a', 'b', 'c']), 'app.js': own }), ['  [01] The value is written into the SQL text. The apply command can bind it.', '    app.js:5  req.query.a', `  ${usual}`, '  To check, not counted as warnings:', ...checks]);
  // Places to look at first: the sentence stands there, and once is enough.
  const app = "const app = require('express')();\nconst { pool } = require('./db');\napp.get('/', (req) => pool.query(`SELECT id FROM t WHERE a = '${req.query.a}'`));\n";
  assert.deepEqual(shown({ 'repo.js': head + lines(['a', 'b', 'c']), 'app.js': app }), [
    `  A value from a request, or one read back from the database, enters the SQL text here, and no check was seen that keeps it from changing the statement. ${usual}`,
    '  [01] Bind these values: write $1 in the text and pass the value beside it', '    app.js:3  req.query.a -> a value between quotes; runs here', '  To check, not counted as warnings:', ...checks,
  ]);
  // Without a call that most of them share, every line names its own.
  assert.deepEqual(shown({ 'repo.js': head + lines(['a', 'b']) }), ['  To check, not counted as warnings:', ...checks.slice(0, 2).map((l) => l + '; runs in db.js:3')]);
});

test('below the name of the shared call, a line says when no call was found for its text', (t) => {
  const db = `const { Pool } = require('pg');\nconst pool = new Pool();\nexports.many = (text, values) => pool.query(text, values);\nexports.pool = pool;\n`;
  const repo = "const { many } = require('./db');\n" + ['a', 'b', 'c'].map((v) => `exports.${v} = (x) => many(\`SELECT id FROM t WHERE ${v} = '\${x}'\`);\n`).join('');
  const text = '`SELECT id FROM t ORDER BY ${x}`';
  const forms = {
    'a check that does not help, and the text goes to a program': [`const { execFileSync } = require('node:child_process');\nexports.dump = (x) => {\n  if (!/^[a-z]+/.test(x)) return;\n  execFileSync('psql', ['-c', ${text}]);\n};\n`, /no end anchor/],
    'quotes that are doubled outside of quotes': [`exports.order = (y) => {\n  const x = y.replace(/'/g, "''");\n  return ${text};\n};\n`, /doubling the quote does not help/],
    'code behind a return': [`exports.order = (x) => {\n  return null;\n  return ${text};\n};\n`, /did not reach/],
    'no check at all': [`exports.order = (x) => ${text};\n`, /./],
  };
  const app = "const app = require('express')();\nconst { pool } = require('./db');\napp.get('/', (req) => pool.query(`SELECT id FROM t WHERE a = '${req.query.a}'`));\n";
  for (const [name, [code, because]] of Object.entries(forms)) {
    // Below places to check only, and below places to look at first.
    for (const more of [{}, { 'app.js': app }]) {
      const lines = format(runDefense('check', pack(t, { 'db.js': db, 'repo.js': repo, 'text.js': code, ...more }))).split('\n');
      assert.equal(lines.filter((l) => l.endsWith(' The text runs in db.js:3 unless a line names another call.')).length, 1, name);
      const said = lines.filter((l) => /^ {4}\S+:\d+ {2}/.test(l)).map((l) => [l.trim().split(':')[0], l.split('; the call that runs this text was not found').length - 1]);
      assert.deepEqual(said.sort(), [...(more['app.js'] ? [['app.js', 0]] : []), ['repo.js', 0], ['repo.js', 0], ['repo.js', 0], ['text.js', 1]], name);
      assert.match(lines.find((l) => l.startsWith('    text.js:')), because, name);
    }
  }
});

test('editable places in tests come last', (t) => {
  const code = `${APP}exports.f = (req) => pool.query(\`SELECT id FROM t WHERE a = '\${req.query.a}'\`);\n`;
  const text = format(runDefense('check', pack(t, Object.fromEntries(['__tests__/a.js', '__tests__/b.js', 'src/a.js', 'src/a.test.js', 'src/b.js'].map((file) => [file, code])))));
  assert.deepEqual(text.match(/^ {4}\S+\.js:5/gm).map((l) => l.trim()), ['src/a.js:5', 'src/b.js:5', '__tests__/a.js:5', '__tests__/b.js:5', 'src/a.test.js:5']);
});

test('neither the list nor diff says that a setting was checked', (t) => {
  const app = (text) => `const { Pool } = require('pg');\nconst pool = new Pool();\nconst { REGION } = process.env;\npool.query(\`${text}\`);\n`;
  const first = 'nothing to look at first, 1 not from outside, or checked, converted or quoted on the way (--all lists them)';
  assert.ok(format(runDefense('check', pack(t, { 'app.js': app('SELECT * FROM ${REGION}.t') }))).split('\n').includes('SQL text built from other values: ' + first));
  // A call that apply can edit is a warning. Behind it follows ORDER BY now, and only that took the warning away.
  const text = format(compared(t, app("SELECT id FROM t WHERE r = '${REGION}'"), app("SELECT id FROM t WHERE r = '${REGION}' ORDER BY id")));
  assert.match(text, /^disappeared app\.js:4 \[01\] .* \(a place with this value is now listed as low: not from outside, or checked, converted or quoted on the way\)$/m);
});

test('places to check stand in SARIF as notes, and only with --all', (t) => {
  const code = route(`await ${ONE};`, 'await pool.query(`SELECT id FROM t ORDER BY ${req.query.s}`);', 'res.json(await pool.query(`SELECT id FROM t LIMIT ${Number(req.query.n)}`));') + 'exports.f = (y) => pool.query(`SELECT id FROM t ORDER BY ${y}`);\n';
  const report = runDefense('check', pack(t, { 'app.js': code }));
  assert.deepEqual(report.sqlSites.counts, { first: 2, check: 1, low: 1 });
  const results = (options) => toSarif(report, options).runs[0].results.map((r) => `${r.level} ${r.ruleId} ${r.locations[0].physicalLocation.region.startLine}${r.message.text.startsWith('To check: ') ? ' to check' : ''}`);
  assert.deepEqual(results(), ['warning NPD01 6', 'warning NPD10 7']);
  assert.deepEqual(results({ all: true }), ['warning NPD01 6', 'warning NPD10 7', 'note NPD10 10 to check']);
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

// check before and after a change, and diff between the two reports.
function compared(t, before, after) {
  const dir = pack(t, {});
  return runDiff(...[before, after].map((files, i) => {
    const file = path.join(dir, `${i}.json`);
    fs.writeFileSync(file, JSON.stringify(runDefense('check', pack(t, typeof files === 'string' ? { 'app.js': files } : files))));
    return file;
  }));
}

// What diff says about the warnings that are gone: line, control and remark.
function gone(t, before, after) {
  const { diff } = compared(t, before, after);
  for (const d of diff.disappeared) assert.deepEqual(Object.keys(d).filter((k) => !['file', 'control', 'line', 'message', 'source', 'stillListed'].includes(k)), []);
  return diff.disappeared.map((d) => `${d.line} [${d.control}] ${'stillListed' in d ? d.stillListed : '-'}`);
}
const CLEAN = "const clean = require('some-package');\n";
const sorted = (value, ...lines) => CLEAN + route(...lines, `res.json(await pool.query(\`SELECT id FROM t ORDER BY \${${value}}\`));`);
const twice = (a, b, ...more) => `${CLEAN}${APP}${[a, b].map((lines, i) => `app.get('/${i}', async (req, res) => {\n${lines.map((l) => `  ${l}\n`).join('')}});\n`).join('')}${more.join('')}`;

test('diff says of a warning that is gone when its value is still listed, also inside a call', (t) => {
  const inline = sorted('req.query.sort');
  for (const [value, remark] of [['clean(req.query.sort)', 'check'], ['Number(req.query.sort)', 'low'], ['pool.escapeIdentifier(req.query.sort)', 'low']]) assert.deepEqual(gone(t, inline, sorted(value)), [`7 [10] ${remark}`], value);
  const named = sorted('sort', 'const { sort } = req.query;');
  for (const [after, remark] of [
    [sorted('clean(sort)', 'const { sort } = req.query;'), 'check'],
    [sorted('Number(sort)', 'const { sort } = req.query;'), 'low'],
    [sorted('sort', 'const sort = clean(req.query.sort);'), 'check'],
    [sorted('sort', 'const { sort } = req.query;', "if (!['id', 'name'].includes(sort)) return res.sendStatus(400);"), 'low'],
  ]) {
    assert.deepEqual(gone(t, named, after), [`8 [10] ${remark}`]);
  }
  // A call that apply could edit is a warning as well. Wrapped, or with its text in a variable, it is none any more.
  const edit = CLEAN + route(`res.json(await ${ONE});`);
  for (const [value, remark] of [['clean(req.query.k)', 'check'], ['Number(req.query.k)', 'low'], ["req.query.k.replace(/'/g, \"''\")", 'low']]) assert.deepEqual(gone(t, edit, edit.replace('req.query.k', () => value)), [`7 [01] ${remark}`], value);
  // Of two values in one call the one that needs a look decides.
  const pair = (a, b) => CLEAN + route(`res.json(await pool.query(\`SELECT id FROM t WHERE k = '\${${a}}' AND m = '\${${b}}'\`));`);
  for (const values of [['clean(req.query.k)', 'Number(req.query.m)'], ['Number(req.query.k)', 'clean(req.query.m)']]) assert.deepEqual(gone(t, pair('req.query.k', 'req.query.m'), pair(...values)), ['7 [01] check'], values.join());
  const user = (...lines) => route('const { user } = req.session;', ...lines);
  assert.deepEqual(gone(t, user("res.json(await pool.query(`SELECT id FROM t WHERE k = '${user}'`));"), user("const text = `SELECT id FROM t WHERE k = '${user}'`;", 'res.json(await pool.query(text));')), ['7 [01] check']);
});

test('diff says nothing of the kind about a warning whose place was repaired', (t) => {
  const byId = (id, table) => [`const id = ${id};`, `res.json(await pool.query(\`SELECT id FROM ${table} WHERE id = \${id}\`));`];
  const bound = ['const { id } = req.query;', "res.json(await pool.query('SELECT id FROM a WHERE id = $1', [id]));"];
  const [open, checked] = [byId('req.query.id', 'a'), byId('Number(req.query.id)', 'b')];
  // The same name in another handler was fine before, and it still is, also when its line moves.
  assert.deepEqual(gone(t, twice(open, checked), twice(bound, checked)), ['8 [01] -']);
  assert.deepEqual(gone(t, twice(open, checked), twice(["res.json(await pool.query('SELECT id FROM a'));"], checked)), ['8 [01] -']);
  assert.deepEqual(gone(t, twice(open, checked), twice(bound, ['// a line more', ...checked])), ['8 [01] -']);
  assert.deepEqual(gone(t, twice(open, checked), twice(open, ["res.json(await pool.query('SELECT id FROM b'));"])), []);
  const edit = [`res.json(await ${ONE});`];
  assert.deepEqual(gone(t, twice(edit, ['const k = Number(req.query.k);', "const text = `SELECT id FROM b WHERE k = '${k}'`;", 'res.json(await pool.query(text));']), twice(["res.json(await pool.query('SELECT id FROM t WHERE k = $1', [req.query.k]));"], ['const k = Number(req.query.k);', "const text = `SELECT id FROM b WHERE k = '${k}'`;", 'res.json(await pool.query(text));'])), ['7 [01] -']);
  // Another value with that name, another file and another kind of place.
  const other = 'exports.f = (sort) => pool.query(`SELECT id FROM u ORDER BY ${sort}`);\n';
  assert.deepEqual(gone(t, sorted('sort', 'const { sort } = req.query;'), sorted("'id'", 'const { sort } = req.query;') + other), ['8 [10] -']);
  assert.deepEqual(gone(t, { 'app.js': sorted('req.query.sort') }, { 'app.js': sorted("'id'"), 'b.js': sorted('Number(req.query.sort)') }), ['7 [10] -']);
  assert.deepEqual(gone(t, sorted('req.query.sort'), sorted("'id'", 'await pool.query(`SELECT id FROM t LIMIT ${Number(req.query.sort)}`);')), ['7 [10] -']);
});

test('diff speaks of a place with the value, because the one with the warning can be bound or gone', (t) => {
  const limit = (value) => [`res.json(await pool.query(\`SELECT id FROM t LIMIT \${${value}}\`));`];
  const [open, converted, unknown] = ['req.query.n', 'Number(req.query.n)', 'clean(req.query.n)'].map(limit);
  const bound = ["res.json(await pool.query('SELECT id FROM t LIMIT $1', [req.query.n]));"];
  const other = ["res.json(await pool.query('SELECT id FROM t'));"];
  const remarks = (before, after) => format(compared(t, before, after)).split('\n').filter((l) => l.startsWith('disappeared ')).map((l) => l.replace(/^disappeared app\.js:(\d+) .*?(?: \((a place with this value .*)\))?$/, '$1 $2').trim());
  const low = 'a place with this value is now listed as low: not from outside, or checked, converted or quoted on the way';
  // The place itself was changed.
  assert.deepEqual(remarks(twice(open, []), twice(converted, [])), ['7 ' + low]);
  assert.deepEqual(remarks(twice(open, []), twice(unknown, [])), ['7 a place with this value is now listed as one to check']);
  // It was bound or removed, and a new handler converts the same value. Going by both reports, that is the same change.
  for (const fixed of [bound, other]) assert.deepEqual(remarks(twice(open, []), twice(fixed, converted)), ['7 ' + low]);
  // It was bound or removed, and nothing else is new.
  for (const fixed of [bound, other]) assert.deepEqual(remarks(twice(open, converted), twice(fixed, converted)), ['7']);
});

test('of several warnings about one value diff names the ones that are still listed', (t) => {
  const order = (value, table = 't') => [`res.json(await pool.query(\`SELECT id FROM ${table} ORDER BY \${${value}}\`));`];
  const list = ["if (!['id', 'name'].includes(req.query.sort)) return res.sendStatus(400);", ...order('req.query.sort')];
  const [open, fixed, wrapped] = [order('req.query.sort'), order("'id'"), order('clean(req.query.sort)')];
  assert.deepEqual(gone(t, twice(open, open), twice(fixed, list)), ['7 [10] -', '10 [10] low']);
  assert.deepEqual(gone(t, twice(open, open), twice(list, fixed)), ['7 [10] low', '10 [10] -']);
  assert.deepEqual(gone(t, twice(open, open), twice(wrapped, list)), ['7 [10] check', '10 [10] low']);
  assert.deepEqual(gone(t, twice(open, open), twice(list, wrapped)), ['7 [10] low', '10 [10] check']);
  assert.deepEqual(gone(t, twice(open, open), twice(wrapped, wrapped)), ['7 [10] check', '10 [10] check']);
  assert.deepEqual(gone(t, twice(open, open), twice(fixed, fixed)), ['7 [10] -', '10 [10] -']);
  // A place that was fine before stands between the two, and every line below the first handler moves.
  const between = `app.get('/x', async (req, res) => {\n  ${list.join('\n  ')}\n});\n`;
  const [before, after] = [[open, open], [['// more', '// lines', ...fixed], list]].map(([a, b]) => twice(a, b).replace("app.get('/1'", () => between + "app.get('/1'"));
  assert.deepEqual(gone(t, before, after), ['7 [10] -', '14 [10] low']);
  // New lines above both of them: the first one now stands where the second one stood.
  assert.deepEqual(gone(t, twice(open, open), '// a\n// b\n// c\n' + twice(wrapped, list)), ['7 [10] check', '10 [10] low']);
  // Two warnings in one line.
  const both = (value) => [`res.json(await pool.query(\`SELECT id, \${${value}} FROM t ORDER BY \${String(${value})}\`));`];
  assert.deepEqual(gone(t, twice(both('req.query.sort'), both('req.query.sort')), twice(fixed, ['// more', ...both('Number(req.query.sort)')])).sort(), ['10 [10] low', '10 [10] low', '7 [10] -', '7 [10] -']);
  // A new handler with that value is farther away than the place of the warning.
  assert.deepEqual(gone(t, twice(open, []), twice(list, wrapped)), ['7 [10] low']);
  // The editable call is the one that is still listed, not the other warning about the same value.
  const edit = [`res.json(await ${ONE});`];
  const first = ["const text = `SELECT id FROM t WHERE k = '${req.query.k}'`;", 'res.json(await pool.query(text));'];
  const safe = ["res.json(await pool.query('SELECT id FROM t WHERE k = $1', [req.query.k]));"];
  assert.deepEqual(gone(t, twice(edit, first), twice([edit[0].replace('req.query.k', 'Number(req.query.k)')], safe)).sort(), ['10 [01] -', '7 [01] low']);
  assert.deepEqual(gone(t, twice(edit, first), twice(safe, [first[0].replace('req.query.k', 'Number(req.query.k)'), first[1]])).sort(), ['10 [01] low', '7 [01] -']);
  // One call has the value at two places far below its first line, and both are still listed. The other call was repaired.
  const long = (value) => ['res.json(await pool.query(`SELECT id,', '  name,', '  age', '  FROM t', `  WHERE k = '\${${value}}'`, `  AND m = '\${${value}}'\`));`];
  assert.deepEqual(gone(t, twice(long('req.query.k'), edit), twice(long('clean(req.query.k)'), safe)), ['7 [01] check', '15 [01] -']);
  assert.deepEqual(gone(t, twice(edit, long('req.query.k')), twice(safe, long('clean(req.query.k)'))), ['7 [01] -', '10 [01] check']);
  // Two calls in one line: as many of the two warnings have the remark as values are still listed.
  const line = (a, b) => [`res.json(await Promise.all([pool.query(${a}), pool.query(${b})]));`];
  const [k, n] = [(value) => `\`SELECT id FROM t WHERE k = '\${${value}}'\``, (value) => `\`SELECT id FROM u WHERE n = '\${${value}}'\``];
  const [boundK, boundN] = [`'SELECT id FROM t WHERE k = $1', [req.query.k]`, `'SELECT id FROM u WHERE n = $1', [req.query.n]`];
  for (const [after, remarks] of [
    [line(k('clean(req.query.k)'), n('Number(req.query.n)')), ['7 [01] check', '7 [01] low']],
    [line(boundK, n('Number(req.query.n)')), ['7 [01] -', '7 [01] low']],
    [line(k('clean(req.query.k)'), boundN), ['7 [01] -', '7 [01] check']],
    [line(boundK, boundN), ['7 [01] -', '7 [01] -']],
    // One of the warnings is still there.
    [line(k('req.query.k'), n('Number(req.query.n)')), ['7 [01] low']],
    [line(k('clean(req.query.k)'), n('req.query.n')), ['7 [01] check']],
    [line(k('req.query.k'), boundN), ['7 [01] -']],
  ]) {
    assert.deepEqual(gone(t, twice(line(k('req.query.k'), n('req.query.n')), []), twice(after, [])).sort(), remarks, after[0]);
  }
  // A place that apply can edit is a warning, at every level.
  const m = 'const m = Number(req.query.k);';
  const moved = gone(t, twice(first, ['// more', ONE.replace('.k}', '.m}') + ';']), twice([m, ONE.replace('req.query.k', 'm') + ';'], ["pool.query('SELECT 1');"]));
  assert.deepEqual(moved, ['7 [01] -']);
});

// A program in one line: only the line tells which values a warning about an editable call was about.
testLinear('diff reads many warnings of one line in step with their number', 6000, (size, measure) => {
  const sites = Array.from({ length: size }, (_, i) => ({ file: 'a.js', line: 1, endLine: 1, level: 'low', value: `v${i}`, source: null, control: '01', automaticEdit: true, runs: { file: 'a.js', line: 1 } }));
  const report = (candidates, list) => ({ controls: [], findings: [], candidates, sqlSites: { finished: true, files: { notAnalysed: [], leftOutAsTests: [] }, sites: list } });
  const before = report(sites.map(() => ({ file: 'a.js', line: 1, control: '01', values: 1 })), sites);
  const after = report([], sites.map((site) => ({ ...site, automaticEdit: false })));
  const { disappeared } = measure('diff', () => diffDefenseReports(before, after));
  assert.deepEqual([disappeared.length, disappeared.filter((d) => d.stillListed === 'low').length], [size, size]);
});

test('diff reads a list of places that somebody changed by hand', (t) => {
  const dir = pack(t, {});
  const write = (name, report) => {
    fs.writeFileSync(path.join(dir, name), JSON.stringify(report));
    return path.join(dir, name);
  };
  const [before, after] = [sorted('req.query.sort'), sorted('clean(req.query.sort)')].map((text) => runDefense('check', pack(t, { 'app.js': text })));
  const [site] = before.sqlSites.sites;
  const remarks = (sites, index = 0, list = after.sqlSites) =>
    runDiff(write('before.json', { ...before, sqlSites: { ...before.sqlSites, sites }, findings: before.findings.map((f) => (f.site === undefined ? f : { ...f, site: index })) }), write('after.json', { ...after, sqlSites: list })).diff.disappeared.map((d) => d.stillListed ?? '-');
  assert.deepEqual(remarks([site]), ['check']);
  for (const sites of [[], {}, null, 'x', [null], ['x'], [[]], [{}], [{ ...site, value: {}, source: [] }], [{ automaticEdit: true, runs: 3 }]]) assert.deepEqual(remarks(sites), ['-'], JSON.stringify(sites));
  for (const index of [1, -1, 0.5, 'length', '__proto__', null, {}]) assert.deepEqual(remarks([site], index), ['-'], String(index));
  const { sites } = after.sqlSites;
  for (const list of [null, 3, {}, { ...after.sqlSites, sites: null }, { ...after.sqlSites, sites: [null, 'x', 3, {}, []] }]) assert.deepEqual(remarks([site], 0, list).filter((r) => r !== '-'), [], JSON.stringify(list));
  assert.deepEqual(remarks([site], 0, { ...after.sqlSites, sites: [null, 'x', {}, ...sites] }), ['check']);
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
  assert.match(format(lower), /^disappeared app\.js:8 \[10\] .* \(a place with this value is now listed as one to check\)$/m);
  const fixed = runDiff(before, write('fixed.json', check(handler("'id'"))));
  assert.deepEqual(fixed.diff.disappeared.map((d) => 'stillListed' in d), [false]);
});
