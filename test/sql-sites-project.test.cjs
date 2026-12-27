'use strict';

// Whole packages on disk through the command's own code: which files reach the list of SQL places, and what the
// reports say about places that an edit, another call on the line or an older report also names.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { runDefense, runDiff, format, exitCodeFor } = require('../scripts/pg-defense.cjs');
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

test('an editable place is a warning at every level, and the line says when nothing from outside needs a look', (t) => {
  const select = (...values) => `await pool.query(\`SELECT id FROM t WHERE ${values.map((v, i) => `c${i} = '\${${v}}'`).join(' AND ')}\`);`;
  const cases = [
    // Fixed, computed, set by whoever runs the app, converted and checked: the line gives the reason.
    ['STATUS', 'low: no value from outside enters the text'],
    ['now', 'low: no value from outside enters the text'],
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
  const shown = format(report).split('\n').filter((l) => /^ {4}app\.js:/.test(l)).map((l) => l.trim());
  assert.deepEqual(shown, expected);
  const all = format(report, { all: true }).split('\n').filter((l) => l.startsWith('warning '));
  assert.deepEqual(all.map((l) => l.replace(/^warning (app\.js:\d+) \[01\] The value is written .* after the edit\.(?: \((.*)\))?$/, (m, at, says) => (says ? `${at}  ${says}` : at))), expected);
  assert.deepEqual(toSarif(report).runs[0].results.map((r) => `${r.locations[0].physicalLocation.artifactLocation.uri}:${r.locations[0].physicalLocation.region.startLine}${r.message.text.replace(/^The value is written .* after the edit\.(?: \((.*)\))?$/, (m, says) => (says ? `  ${says}` : ''))}`), expected);
});

test('nothing is said about an editable call that the list did not read', (t) => {
  const code = (more = '') => `${APP}const STATUS = 'active';\nexports.f = () => pool.query(\`SELECT id FROM t WHERE s = '\${STATUS}'\`);\n${more}`;
  const report = runDefense('check', pack(t, { 'src/a.js': code(), 'src/large.js': code(`// ${'x'.repeat(1024 * 1024)}\n`), 'test/a.test.js': code() }));
  assert.deepEqual(report.sqlSites.files.notAnalysed, [{ file: 'src/large.js', reason: 'too_large' }]);
  const says = (text) => ['src/a.js', 'src/large.js', 'test/a.test.js'].map((file) => text.split('\n').filter((l) => l.includes(`${file}:6`) && !/^ {2}\d\d {2}/.test(l)).map((l) => l.includes('no value from outside')));
  assert.deepEqual(says(format(report)), [[true], [false], [false]]);
  assert.deepEqual(says(format(report, { all: true })), [[true], [false], [false]]);
});

test('the call that most places share is named once, above the first places that need it', (t) => {
  const db = `const { Pool } = require('pg');\nconst pool = new Pool();\nexports.many = (text, values) => pool.query(text, values);\nexports.pool = pool;\n`;
  const lines = (values) => values.map((v, i) => `exports.f${i} = (x) => many(\`SELECT id FROM t WHERE ${v} = '\${x}'\`);\n`).join('');
  const shown = (files) => format(runDefense('check', pack(t, { 'db.js': db, ...files }))).split('\n').filter((l) => /db\.js|repo\.js|app\.js|To check|\[\d\d\]/.test(l) && !/^SQL text/.test(l)).map((l) => l.replace(/(bind it\.|warnings:) .*$/, '$1'));
  const head = "const { many } = require('./db');\n";
  const checks = [2, 3, 4].map((n) => `    repo.js:${n}  x -> a value between quotes; is a parameter whose callers are not in this package`);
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

test('editable places in tests come last', (t) => {
  const code = `${APP}exports.f = (req) => pool.query(\`SELECT id FROM t WHERE a = '\${req.query.a}'\`);\n`;
  const text = format(runDefense('check', pack(t, Object.fromEntries(['__tests__/a.js', '__tests__/b.js', 'src/a.js', 'src/a.test.js', 'src/b.js'].map((file) => [file, code])))));
  assert.deepEqual(text.match(/^ {4}\S+\.js:5/gm).map((l) => l.trim()), ['src/a.js:5', 'src/b.js:5', '__tests__/a.js:5', '__tests__/b.js:5', 'src/a.test.js:5']);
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
