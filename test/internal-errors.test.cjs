'use strict';

// An error that nobody expected costs the step that met it and not the whole report. The report names the file, says
// that something can be missing, and calls nothing harmless that the missing part could change.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { spawnSync } = require('node:child_process');

const { InternalErrors, describe, isStackFull } = require('../lib/internal-errors.cjs');
const { buildSqlSites } = require('../lib/site-findings.cjs');
const { listSqlSites } = require('../lib/sql-sites.cjs');
const { Analysis } = require('../lib/sites/interp.cjs');
const { Graph } = require('../lib/sites/graphql.cjs');
const { Library } = require('../lib/sites/library.cjs');
const { Sites } = require('../lib/sites/judge.cjs');
const { Project } = require('../lib/sites/project.cjs');
const { RowScope } = require('../lib/sites/row-scope.cjs');

const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');
const fault = path.join(__dirname, 'fixtures/internal-errors/fault.cjs');

const DB = "const { Pool } = require('pg');\nconst pool = new Pool();\nexports.run = (text, values) => pool.query(text, values);\nexports.list = (sort) => pool.query('SELECT id FROM parts ORDER BY ' + sort);\n";
const ROUTES = "const app = require('express')();\nconst { run, list } = require('./db');\n";
const GOOD =
  ROUTES +
  'app.get("/a", (req) => run(`SELECT id FROM t ORDER BY ${req.query.sort}`));\n' +
  'app.get("/b", (req) => run(`SELECT id FROM t WHERE id = ${Number(req.query.id)}`));\n' +
  'app.get("/c", () => list("name"));\n';
// The first handler sets off the fault before it passes the request on. Nothing else sends one to list().
const BAD = ROUTES + 'app.get("/x", (req) => { req.query.boom.explode("SET_OFF"); list(req.query.sort); });\n' + "app.get('/y', (req) => run(`SELECT id FROM t WHERE n = '${req.query.n}'`));\n";
const APP = { 'src/db.js': DB, 'src/good.js': GOOD, 'src/bad.js': BAD };
const EDITABLE = "const { Pool } = require('pg');\nconst db = new Pool();\nconst find = (id) => db.query(`SELECT id FROM t WHERE name = '${id}'`);\nmodule.exports = { find };\n";

function project(t, files) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'npd-internal-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const all = { 'package.json': JSON.stringify({ name: 'sample', private: true, dependencies: { pg: '8.23.0', express: '5.2.1' } }), ...files };
  for (const [name, text] of Object.entries(all)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), text);
  }
  return root;
}

// faulty: "module#function" of lib/, or null for the tool as it is.
function run(faulty, ...args) {
  const more = typeof args.at(-1) === 'object' ? args.pop() : {};
  const env = { ...more, ...process.env, GIT_CEILING_DIRECTORIES: os.tmpdir(), ...(faulty ? { NPD_FAULT: faulty } : {}) };
  const { status, stdout, stderr } = spawnSync(process.execPath, [...(faulty ? ['-r', fault] : []), cli, ...args], { encoding: 'utf8', env, windowsHide: true });
  return { status, stdout, stderr };
}
const json = (faulty, dir) => {
  const out = run(faulty, 'check', '--project', dir, '--json');
  return { ...out, report: JSON.parse(out.stdout) };
};

const files = (app) => [{ path: 'package.json', text: '{"dependencies":{"pg":"8.23.0","express":"5.2.1"}}' }, ...Object.entries(app).map(([name, text]) => ({ path: name, text }))];

// A kind of error that is a limit as well, when the stack is full.
const tooLong = () => new RangeError('Invalid string length');

// Runs with one method that fails whenever when() says so.
function broken(owner, name, when, body, fail = () => new TypeError('the code of the app')) {
  const real = owner[name];
  const isGenerator = /^\*/.test(Object.getOwnPropertyDescriptor(owner, name).value.toString());
  const check = (self, args) => {
    if (when.apply(self, args)) throw fail();
  };
  owner[name] = isGenerator
    ? function* (...args) {
        check(this, args);
        return yield* real.apply(this, args);
      }
    : function (...args) {
        check(this, args);
        return real.apply(this, args);
      };
  try {
    return body();
  } finally {
    owner[name] = real;
  }
}
const explodes = (a, target, key) => key === 'explode';

const LIST_FAULT = 'sites/library.cjs#Library.method';
const STEPS = [
  ['unicode.cjs#scanInvisibleUnicode', 'rules'],
  ['advisories.cjs#inspectAdvisories', 'rules'],
  ['config-scan.cjs#inspectConfigSecurity', 'rules'],
  ['pqc-scan.cjs#inspectPqcSecurity', 'rules'],
  ['js-scan.cjs#inspectJsSecurity', 'rules'],
  ['refactor.cjs#analyzeSource', 'rules'],
  ['controls.cjs#assessControls', 'checklist'],
  ['pqc-scan.cjs#buildCbom', 'inventory'],
  ['tls-groups.cjs#hybridGroupSettings', 'inventory'],
];

test('a fault in one rule costs that rule in that file', (t) => {
  const dir = project(t, APP);
  const clean = json(null, dir).report;
  for (const [faulty, step] of STEPS) {
    const { status, report, stderr } = json(faulty, dir);
    assert.equal(status, 0, faulty + stderr);
    assert.deepEqual(report.internalErrors.map((e) => [e.file, e.step, e.error]), [['src/bad.js', step, 'SyntaxError']], faulty);
    // The list of SQL places does not depend on these rules.
    assert.deepEqual(report.sqlSites, clean.sqlSites, faulty);
    assert.deepEqual(report.findings.filter((f) => f.file !== 'src/bad.js'), clean.findings.filter((f) => f.file !== 'src/bad.js'), faulty);
    assert.equal(report.coverageFingerprint.complete, false);
    assert.deepEqual(report.absenceProof.incompleteReasons, ['internal_error']);
    assert.ok(report.overview.doesNotFollow.includes('code_behind_an_internal_error'));
    assert.match(stderr, /^INTERNAL ERROR: this tool failed in 1 file \(src\/bad\.js\)/);
    for (const option of ['incomplete', 'warning', 'candidate']) assert.equal(run(faulty, 'check', '--project', dir, `--fail-on-${option}`).status, 3, `${faulty} ${option}`);
  }
});

test('the same for a SQL file and for a settings file', (t) => {
  const dir = project(t, { ...APP, 'db/one.sql': '-- SET_OFF\nCREATE EXTENSION dblink;\n', 'db/two.sql': 'CREATE EXTENSION dblink;\n' });
  const found = (report) => report.findings.filter((f) => f.file === 'db/two.sql');
  const clean = json(null, dir).report;
  assert.ok(found(clean).length);
  for (const faulty of ['sql-scan.cjs#extractSqlStatements', 'config-scan.cjs#detectConfigReadOnlySurface']) {
    const { status, report } = json(faulty, dir);
    assert.equal(status, 0);
    assert.deepEqual([...new Set(report.internalErrors.map((e) => e.file))], ['db/one.sql'], faulty);
    assert.deepEqual(found(report), found(clean), faulty);
  }
});

test('neither the report nor the line for a bug report repeats the code of the app', (t) => {
  const dir = project(t, { ...APP, 'src/bad.js': BAD + "const secret = 'SET_OFF hunter2';\n" });
  for (const faulty of [...STEPS.map(([name]) => name), LIST_FAULT])
    for (const flags of [[], ['--json'], ['--sarif'], ['--all']]) {
      const { stdout, stderr } = run(faulty, 'check', '--project', dir, ...flags);
      assert.doesNotMatch(stdout + stderr, /hunter2|Unexpected token/, faulty + flags);
      assert.match(stdout + stderr, /INTERNAL ERROR/);
    }
});

test('what is kept of an error is its kind and the places in this tool', () => {
  const error = new SyntaxError('lib/secret.cjs:1:1 of the app');
  const own = path.resolve(__dirname, '..') + path.sep;
  error.stack = [`SyntaxError: a\n    at ${own}lib${path.sep}fake.cjs of the app`, `    at run (${own}lib${path.sep}a.cjs:12:3)`, '    at /home/me/app/lib/b.cjs:1:1', `    at ${own}scripts${path.sep}c.cjs:4:5`, `    at ${own}node_modules${path.sep}d.cjs:4:5`].join('\n');
  assert.deepEqual(describe(error), { error: 'SyntaxError', at: ['lib/a.cjs:12:3', 'scripts/c.cjs:4:5'] });
  const named = new Error('x');
  named.name = 'the code of the app';
  named.stack = '';
  assert.deepEqual(describe(named), { error: 'Error', at: [] });
  for (const thrown of [null, undefined, 'text', 4]) assert.deepEqual(describe(thrown), { error: 'Error', at: [] });
});

test('anything can be thrown', () => {
  const fail = () => {
    throw new Error('from a getter');
  };
  const odd = Object.defineProperties(new RangeError('x'), { stack: { get: fail }, message: { get: fail }, name: { get: fail } });
  for (const thrown of [odd, null, undefined, 'text', Symbol('s')]) {
    assert.deepEqual(describe(thrown), { error: 'Error', at: [] });
    assert.equal(isStackFull(thrown), false);
    const { problems } = broken(Library.prototype, 'method', explodes, () => listSqlSites(files(APP)), () => thrown);
    assert.deepEqual(problems, [{ file: 'src/bad.js', reason: 'internal_error' }]);
  }
});

test('a step for all files goes on without the one that fails, and gives nothing when no single file is the cause', () => {
  const errors = new InternalErrors();
  const texts = (list) => list.map((f) => JSON.parse(f.text));
  const list = [{ path: 'a', text: '1' }, { path: 'b', text: '{' }, { path: 'c', text: '3' }];
  assert.deepEqual(errors.withoutFailing(list, 'inventory', 'part', texts), [1, 3]);
  assert.deepEqual(errors.files, ['b']);
  assert.equal(errors.list[0].part, undefined);
  const together = (most) => (x) => {
    if (x.length > most || x[0]?.path === 'b') throw new Error('not about one file');
    return x.length;
  };
  for (const most of [1, 2]) {
    const all = new InternalErrors();
    const out = all.withoutFailing(list, 'inventory', 'part', together(most), 'nothing');
    assert.equal(out, most === 1 ? 'nothing' : 2);
    assert.deepEqual(all.list.map(({ file, part }) => [file, part]), [['b', undefined], ...(most === 1 ? [[null, 'part']] : [])]);
  }
});

test('the SQL list goes on behind a handler that sets off a fault', () => {
  const list = () => buildSqlSites(files(APP)).sqlSites;
  const clean = list();
  assert.deepEqual([clean.finished, clean.complete, clean.counts], [true, true, { first: 3, check: 0, low: 1 }]);
  const out = broken(Library.prototype, 'method', explodes, list);
  assert.deepEqual([out.finished, out.complete], [false, false]);
  assert.deepEqual(out.files.notAnalysed, [{ file: 'src/bad.js', reason: 'internal_error' }]);
  const shown = out.sites.map((s) => [s.level, `${s.file}:${s.line}`, s.value, s.raisedFrom]);
  assert.deepEqual(shown, [
    ['first', 'src/bad.js:4', 'req.query.n', undefined],
    ['first', 'src/good.js:3', 'req.query.sort', undefined],
    // list() runs with fixed text as far as the other file shows. The request that bad.js sends was not seen.
    ['check', 'src/db.js:3', 'text', undefined],
    ['check', 'src/db.js:4', 'sort', undefined],
    ['check', 'src/good.js:4', 'Number(req.query.id)', 'low'],
  ]);
  assert.match(out.sites[4].note, /^looked harmless, but code that could not be analysed/);
});

const ALL = ['src/bad.js', 'src/db.js', 'src/good.js'];
// Every step of the list, with the files that are named when it fails once. Without the whole list no file was analysed.
const ANYWHERE = [
  [Analysis, 'indexFunctions', (m) => m.file === 'src/bad.js', ['src/bad.js']],
  [Analysis, 'hoist', (body) => body.length === 4 && body[0].type === 'VariableDeclaration' && body[1].start === 2, ['src/bad.js', 'src/db.js']],
  [Project, 'readImports', (file) => file === 'src/bad.js', ['src/bad.js']],
  [Analysis, 'rankFunctions', () => true, []],
  [Analysis, 'forget', () => true, []],
  [Analysis, 'again', () => true, []],
  [Analysis, 'openFunctions', () => true, []],
  [Analysis, 'callsFromUnseen', () => true, []],
  [Analysis, 'inOrder', () => true, [], ALL],
  [Sites, 'entry', (site) => site.file === 'src/good.js', ['src/good.js']],
  [Sites, 'finish', () => true, [], ALL],
  [Sites, 'unplaced', () => true, []],
  [RowScope, 'finish', () => true, []],
  [RowScope, 'finishRoot', () => true, ['src/bad.js', 'src/db.js', 'src/good.js']],
  [RowScope, 'add', () => true, null],
];

for (const [owner, name, when, named, lost] of ANYWHERE)
  test(`a fault in ${owner.name}.${name}() leaves a list that says it is not complete`, () => {
    const errors = new InternalErrors();
    const out = broken(owner.prototype, name, when, () => listSqlSites(files({ ...APP, 'src/bad.js': BAD.replace('req.query.boom.explode("SET_OFF"); ', '') }), { errors }));
    assert.ok(errors.list.length);
    assert.ok(errors.list.every((e) => e.step === 'sql_list' && e.error === 'TypeError' && e.at.length));
    if (named) assert.deepEqual(errors.files, named);
    assert.deepEqual([out.stats.finished, out.stats.complete], [false, false]);
    assert.deepEqual(out.problems, (lost ?? errors.files).map((file) => ({ file, reason: 'internal_error' })));
    assert.deepEqual(out.sites.filter((s) => s.level === 'low'), []);
  });

test('a file of which nothing is read can send anything to what it imports', () => {
  const read = () => buildSqlSites(files({ 'src/db.js': DB, 'src/good.js': ROUTES + 'app.get("/c", () => list("name"));\n', 'src/bad.js': BAD })).sqlSites;
  const out = broken(Analysis.prototype, 'indexFunctions', (m) => m.file === 'src/bad.js', read);
  const site = out.sites.find((s) => s.file === 'src/db.js' && s.line === 4);
  assert.equal(site.level, 'check');
  assert.equal(site.note, 'an import in src/bad.js that was not followed can lead here');
});

// The second handler reads a variable that the first one sets to fixed text. Nobody knows what it held before.
const shares = (first) => ({
  'src/a.js':
    "const { Pool } = require('pg');\nconst pool = new Pool();\nconst app = require('express')();\nlet order = require('./settings').order();\nlet other = '';\n" +
    `app.get('/x', (req) => { ${first} });\napp.get('/y', () => pool.query('SELECT id FROM t ORDER BY ' + order));\n`,
});

test('a fault while branches are being left puts the variables of the program back', () => {
  // keep() runs when a branch is left. The inner one stops there, and the outer one cannot end either.
  const isSet = (cell) => cell.v?.v === 'explode';
  const app = shares("pool.query('SELECT 1'); if (req.query.a) { order = 'id'; if (req.query.b) { other = 'explode'; } }");
  const { sqlSites } = broken(Analysis.prototype, 'keep', isSet, () => buildSqlSites(files(app)));
  assert.deepEqual(sqlSites.files.notAnalysed, [{ file: 'src/a.js', reason: 'internal_error' }]);
  assert.deepEqual(sqlSites.sites.map((s) => [s.level, s.line, s.value]), [['check', 7, 'order']]);
});

test('a fault at the end of a handler does the same', () => {
  const app = shares("order = 'id'; pool.query('SELECT 1');");
  let times = 0;
  const { sqlSites } = broken(RowScope.prototype, 'finishRoot', () => !times++, () => buildSqlSites(files(app)));
  assert.deepEqual(sqlSites.files.notAnalysed, [{ file: 'src/a.js', reason: 'internal_error' }]);
  assert.deepEqual(sqlSites.sites.map((s) => [s.level, s.line, s.value]), [['check', 7, 'order']]);
});

test('the rest of a handler that sets off a fault can call the functions of its own file with anything', () => {
  const app = {
    'src/a.js':
      "const { Pool } = require('pg');\nconst pool = new Pool();\nconst app = require('express')();\nconst list = (sort) => pool.query('SELECT id FROM t ORDER BY ' + sort);\n" +
      "app.get('/a', () => list('name'));\napp.get('/b', (req) => { const go = () => { req.query.x.explode(); list(req.query.sort); }; go(); });\n",
  };
  for (const fail of [undefined, tooLong]) {
    const { sqlSites } = broken(Library.prototype, 'method', explodes, () => buildSqlSites(files(app)), fail);
    assert.deepEqual(sqlSites.files.notAnalysed, [{ file: 'src/a.js', reason: 'internal_error' }]);
    assert.deepEqual(sqlSites.sites.map((s) => [s.level, s.line, s.value, s.raisedFrom]), [['check', 4, 'sort', undefined]]);
  }
});

test('a helper that got fixed text only stays in the list when an error kept something from being read', () => {
  const app = {
    'src/db.js': "const { Pool } = require('pg');\nconst pool = new Pool();\nexports.run = (text) => pool.query(text);\n",
    'src/job.js': "const { run } = require('./db');\nexports.job = () => run('SELECT 1');\n",
    'src/last.js': "const { Pool } = require('pg');\nconst own = new Pool();\nexports.find = (x) => { own.query('SELECT id FROM t WHERE a = ' + x); x.explode(); };\n",
  };
  const places = () => buildSqlSites(files(app)).sqlSites.sites.map((s) => `${s.level} ${s.file}:${s.line}`);
  assert.deepEqual(places(), ['check src/last.js:3']);
  const both = ['check src/last.js:3', 'check src/db.js:3'];
  assert.deepEqual(broken(Library.prototype, 'method', explodes, places), both);
  // Also when the error comes after the place had been left out already.
  let times = 0;
  assert.deepEqual(broken(Sites.prototype, 'entry', (site) => site.file === 'src/last.js' && !times++, places), both);
});

test('a database function that cannot be read is left out, and its file is named', () => {
  const sql = (name) => `CREATE FUNCTION ${name}(p text) RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE 'SELECT ' || p; END $$;\n`;
  const real = String.prototype.matchAll;
  const list = [...files({}), { path: 'db/a.sql', text: sql('one') }, { path: 'db/b.sql', text: '-- SET_OFF\n' + sql('two') }];
  String.prototype.matchAll = function (...args) {
    if (String(this).includes('SET_OFF')) throw new TypeError('fault');
    return real.apply(this, args);
  };
  let out;
  try {
    out = listSqlSites(list);
  } finally {
    String.prototype.matchAll = real;
  }
  assert.deepEqual(out.problems, [{ file: 'db/b.sql', reason: 'internal_error' }]);
  assert.deepEqual(out.sites.map((s) => s.file), ['db/a.sql']);
});

test('a fault that one SQL function sets off when all are put together costs that one only', () => {
  const sql = (name, body) => `CREATE FUNCTION ${name}(p text, q odd_${name}) RETURNS void LANGUAGE plpgsql AS $$ BEGIN ${body} END $$;\n`;
  const list = [...files({ 'src/db.js': DB }), { path: 'db/a.sql', text: sql('one', "EXECUTE 'SELECT ' || p;") }, { path: 'db/b.sql', text: sql('two', 'PERFORM one(p, q);') }];
  const from = (name) => new Error().stack.includes(` ${name} (`);
  const both = [
    [String.prototype, 'replace', function () { return String(this) === 'odd_two' && from('signature'); }, { 'db/a.sql': 'check', 'src/db.js': 'check' }],
    // What two() passes on to one() is not known then.
    [Map.prototype, 'get', function (key) { return this.size === 0 && key === 'p' && from('passOn'); }, { 'db/a.sql': 'check', 'src/db.js': 'check' }],
  ];
  for (const [owner, name, when, levels] of both) {
    const { sites, problems } = broken(owner, name, when, () => listSqlSites(list));
    assert.deepEqual(problems, [{ file: 'db/b.sql', reason: 'internal_error' }], name);
    assert.deepEqual(Object.fromEntries(sites.map((s) => [s.file, s.level])), levels, name);
  }
});

test('an error names the file that was being read, and not only the one that asked for it', () => {
  const app = {
    'src/schema.js': 'const typeDefs = `enum Sort { NAME ID } type Query { items(sort: Sort!): [String] }`;\nmodule.exports = { typeDefs };\n',
    'src/db.js': DB,
    'src/api.js': "const { ApolloServer } = require('graphql-tools');\nconst { run } = require('./db');\nconst { typeDefs } = require('./schema');\nconst resolvers = { Query: { items: (_, { sort }) => run(`SELECT id FROM t ORDER BY ${sort}`) } };\nmodule.exports = new ApolloServer({ typeDefs, resolvers });\n",
  };
  const errors = new InternalErrors();
  const { sites } = broken(Graph.prototype, 'readFile', () => true, () => listSqlSites(files(app), { errors }));
  assert.ok(errors.files.includes('src/schema.js'), errors.files.join());
  assert.ok(sites.every((s) => s.level !== 'low'));
});

test('the report also says it when the steps were used up', () => {
  const limits = { steps: 20 };
  const list = files(APP);
  assert.equal('usedUpSteps' in buildSqlSites(list, { limits }).sqlSites, false);
  const made = broken(Analysis.prototype, 'indexFunctions', (m) => m.file === 'src/bad.js', () => buildSqlSites(list, { limits }));
  assert.equal(made.sqlSites.usedUpSteps, true);
  assert.equal(made.reads('src/good.js'), false);
});

const LIST_LOST = 'sites/plpgsql.cjs#scanSqlFunctions'; // is called once, with all files

test('without the list the older rules look at every file, and the report does not say that nothing was found', (t) => {
  const dir = project(t, { 'src/db.js': DB, 'src/other.ts': '// SET_OFF\nexport const a: number = 1;\n' });
  const { status, report } = json(LIST_LOST, dir);
  assert.equal(status, 0);
  assert.deepEqual(report.internalErrors.map((e) => [e.file, e.step]), [[null, 'sql_list']]);
  assert.deepEqual(report.sqlSites.sites, []);
  assert.deepEqual(report.findings.map((f) => `${f.kind ?? 'warning'} ${f.file}:${f.line}`), ['warning src/db.js:3', 'warning src/db.js:4', 'notice src/other.ts:1']);
  // No file was analysed, and nothing in the report claims another thing.
  assert.deepEqual(report.sqlSites.files.notAnalysed.map((p) => p.file), ['src/db.js', 'src/other.ts']);
  assert.equal(report.absenceProof.noKnownGapInSelectedFiles, false);
  const { stdout } = run(LIST_LOST, 'check', '--project', dir);
  assert.match(stdout, /^INTERNAL ERROR: this tool failed in a step that covers all files\./m);
  assert.match(stdout, /^SQL text was not followed\.$/m);
  assert.match(stdout, /^SQL text built from other values: none found before the internal error, so read the code that runs SQL yourself\.$/m);
});

test('a settings file that the list cannot read costs what it says and no more', (t) => {
  const dir = project(t, { ...APP, 'tsconfig.json': '{"compilerOptions":{"paths":{"SET_OFF":["./src"]}}}' });
  const { report } = json('sites/project.cjs#Project.addAlias', dir);
  assert.deepEqual(report.internalErrors.map((e) => [e.file, e.step]), [['tsconfig.json', 'sql_list']]);
  assert.deepEqual([report.sqlSites.finished, report.sqlSites.counts.first], [false, 3]);
});

test('a fault of a parser is no syntax error of the app', (t) => {
  const dir = project(t, { ...APP, 'src/edit.js': EDITABLE, 'src/wrong.js': 'const = ; // SELECT id FROM t\n' });
  for (const [faulty, step] of [['../vendor/babel-parser.cjs#parse', 'sql_list'], ['js-parse.cjs#parse', 'rules']]) {
    const env = { NPD_FAULT_KIND: 'TypeError' };
    const out = run(faulty, 'check', '--project', dir, '--json', env);
    const report = JSON.parse(out.stdout);
    assert.ok(report.internalErrors.length, faulty);
    assert.ok(report.internalErrors.every((e) => e.file === 'src/bad.js' && e.error === 'TypeError'), faulty);
    assert.ok(report.internalErrors.some((e) => e.step === step), faulty);
    assert.equal(report.overview.filesNotParsed, 1, faulty);
    assert.ok(report.sqlSites.files.notAnalysed.some((p) => p.file === 'src/wrong.js' && p.reason === 'not_parsed'));
    if (step === 'sql_list') assert.equal(report.sqlSites.counts.low, 0);
    assert.equal(run(faulty, 'apply', '--project', dir, env).status, 1, faulty);
    assert.equal(fs.readFileSync(path.join(dir, 'src/edit.js'), 'utf8'), EDITABLE);
  }
});

test('a fault of a parser counts as well when it cannot read the file in another way either', (t) => {
  // Two sets of plugins see a syntax error in the types of Flow, and the parser fails with the third one.
  const typed = ROUTES + 'app.get("/x", (req: any) => list(req.query.sort)); // SET_OFF\n';
  const dir = project(t, { 'src/db.js': DB, 'src/good.js': GOOD, 'src/typed.js': typed });
  const faulty = '../vendor/babel-parser.cjs#parse';
  const report = JSON.parse(run(faulty, 'check', '--project', dir, '--json', { NPD_FAULT_KIND: 'TypeError', NPD_FAULT_WITH: 'flow' }).stdout);
  assert.ok(report.internalErrors.some((e) => e.file === 'src/typed.js' && e.step === 'sql_list'));
  assert.ok(report.sqlSites.files.notAnalysed.some((p) => p.file === 'src/typed.js' && p.reason === 'internal_error'));
  assert.equal(report.sqlSites.counts.low, 0);
});

test('only a full stack is a limit, and any other RangeError is a fault', (t) => {
  const dir = project(t, APP);
  const report = JSON.parse(run(LIST_FAULT, 'check', '--project', dir, '--json', { NPD_FAULT_KIND: 'RangeError' }).stdout);
  assert.deepEqual([...new Set(report.internalErrors.map((e) => `${e.file} ${e.error}`))], ['src/bad.js RangeError']);
  assert.equal(report.sqlSites.counts.low, 0);
  const full = () => full() + 1;
  const errorOf = (body) => {
    try {
      return body();
    } catch (error) {
      return error;
    }
  };
  assert.equal(isStackFull(errorOf(full)), true);
  for (const body of [() => 'x'.repeat(2 ** 30), () => new Array(-1), () => (1).toFixed(101)]) {
    assert.ok(errorOf(body) instanceof RangeError);
    assert.equal(isStackFull(errorOf(body)), false);
  }
});

test('a RangeError of the older parser is a fault too, and apply does not go on', (t) => {
  const dir = project(t, { 'src/edit.js': EDITABLE, 'src/other.js': "require('pg'); // SET_OFF\n" });
  const env = { NPD_FAULT_KIND: 'RangeError' };
  const faulty = '../vendor/acorn.cjs#Parser.parseTopLevel';
  const out = run(faulty, 'check', '--project', dir, '--json', env);
  assert.deepEqual([...new Set(JSON.parse(out.stdout).internalErrors.map((e) => e.file))], ['src/other.js']);
  assert.equal(run(faulty, 'apply', '--project', dir, env).status, 1);
  assert.equal(fs.readFileSync(path.join(dir, 'src/edit.js'), 'utf8'), EDITABLE);
});

test('a text that code repeats again and again does not hide what stands behind it', () => {
  const long = ROUTES + 'app.get("/", (req) => { const line = "-"' + '.repeat(99)'.repeat(6) + '; list(req.query.sort); });\n';
  const { sites, problems } = listSqlSites(files({ 'src/db.js': DB, 'src/long.js': long }));
  assert.deepEqual(problems, []);
  assert.equal(sites.find((s) => s.source === 'req.query.sort')?.level, 'first');
});

test('a file with a syntax error that also sets off a fault is counted once', (t) => {
  const dir = project(t, { 'src/bad.js': 'const = ; // SET_OFF\n', 'src/db.js': DB });
  const { report } = json('pqc-scan.cjs#inspectPqcSecurity', dir);
  assert.equal(report.overview.filesNotParsed, 0);
  assert.deepEqual(report.absenceProof.incompleteReasons, ['internal_error']);
  assert.equal(report.absenceProof.layers.jsAst, 'internal_error');
});

test('without a driver the error is reported, and not that the package has none', (t) => {
  const dir = project(t, { 'package.json': '{"name":"x"}', 'src/a.js': '// SET_OFF\nexports.a = 1;\n' });
  assert.equal(run(null, 'check', '--project', dir).status, 1);
  const { status, report } = json(LIST_LOST, dir);
  assert.deepEqual([status, report.stack], [0, 'unconfirmed']);
});

test('the value of an edit is not called harmless either', (t) => {
  const dir = project(t, { 'src/edit.js': EDITABLE + 'find(Number(process.argv[2]));\n', 'src/bad.js': BAD, 'src/db.js': DB });
  const levels = (report) => report.sqlSites.sites.filter((s) => s.automaticEdit).map((s) => s.level);
  assert.deepEqual(levels(json(null, dir).report), ['low']);
  const { report } = json(LIST_FAULT, dir);
  assert.deepEqual(levels(report), ['check']);
  assert.deepEqual(report.sqlSites.counts.low, 0);
  assert.doesNotMatch(run(LIST_FAULT, 'check', '--project', dir).stdout, /low:|no value from outside was seen/);
});

test('a place that cannot be divided between the edits stays, and nothing is called harmless for it', (t) => {
  const dir = project(t, { 'src/edit.js': EDITABLE.replace("'${id}'`", "'${id}' AND b = '${explode}'`").replace('(id)', '(id, explode)') });
  const split = (site) => site.value === 'explode';
  const { runDefense, format } = require(cli);
  const clean = runDefense('check', dir);
  const report = broken(Sites.prototype, 'withinEach', split, () => runDefense('check', dir));
  assert.deepEqual(report.internalErrors.map((e) => [e.file, e.step]), [['src/edit.js', 'automatic_edit']]);
  assert.equal(report.candidates.length, clean.candidates.length);
  assert.deepEqual(clean.sqlSites.sites.map((s) => s.automaticEdit), [true, true]);
  assert.deepEqual(report.sqlSites.sites.map((s) => [s.value, s.automaticEdit]).sort(), [['explode', false], ['id', true]]);
  assert.doesNotMatch(format(report, { project: dir }), /no value from outside was seen|low:/);
});

test('a fault while a file is loaded or an object is made puts the variables of the program back', () => {
  const head = "const { Pool } = require('pg');\nconst pool = new Pool();\nlet order = require('./settings').order();\nlet other = '';\n";
  // At the top level nothing else runs when a branch is left: known() is called from its finally block.
  const isLeft = (v) => v?.v === 'explode' && /Analysis\.branch /.test(new Error().stack.split('\n')[4]);
  const branches = "if (pool.a) { order = 'id'; if (pool.b) { other = 'explode'; } }";
  const query = "exports.find = () => pool.query('SELECT id FROM t ORDER BY ' + order);\n";
  const atLoad = head + branches + '\n' + query;
  const inClass = head + `exports.Item = class { constructor(x) { ${branches} } get(y) { return pool.query('SELECT 1'); } };\n` + query;
  for (const [text, fail] of [[atLoad], [atLoad, tooLong], [inClass], [inClass, tooLong]]) {
    const { sqlSites } = broken(Analysis.prototype, 'known', isLeft, () => buildSqlSites(files({ 'src/a.js': text })), fail);
    assert.deepEqual(sqlSites.files.notAnalysed, [{ file: 'src/a.js', reason: 'internal_error' }]);
    assert.ok(sqlSites.sites.some((s) => s.level === 'check' && s.value === 'order'), text);
  }
});

test('the text report begins with the error, and SARIF has it as an error of the tool', (t) => {
  const dir = project(t, { ...APP, 'src/app.ts': 'export const a: number = 1;\n' });
  const whole = run(LIST_FAULT, 'check', '--project', dir);
  assert.deepEqual([whole.status, whole.stderr], [0, '']);
  assert.match(whole.stdout, /^.*\nINTERNAL ERROR: this tool failed in 1 file \(src\/bad\.js\).*\nValues are followed from file to file, so places .* A place that looked harmless is listed as one to check\.\n/);
  assert.match(whole.stdout, /^SQL text not followed to the end in: 1 file with an internal error \(src\/bad\.js\)/m);
  assert.doesNotMatch(whole.stdout, /used up its steps/);
  // The list was made from this file, whatever it could not see in the other one.
  assert.doesNotMatch(run(LIST_FAULT, 'check', '--project', dir, '--all').stdout, /SQL text was not analysed/);
  const faulty = 'js-scan.cjs#inspectJsSecurity';
  const lines = run(faulty, 'check', '--project', dir).stdout.split('\n');
  assert.match(lines[1], /^INTERNAL ERROR: this tool failed in 1 file \(src\/bad\.js\), which was not analysed to the end\. This report is not complete: .* --fail-on- the exit code is 3\.$/);
  assert.match(lines[2], /^Please report this line, which holds no code of the app, at https:\S+: \d+\.\d+\.\d+, Node\.js v[\d.]+\S*, SyntaxError at \S+\.cjs:\d+:\d+/);
  const { runs } = JSON.parse(run(faulty, 'check', '--project', dir, '--sarif').stdout);
  const [first, ...others] = runs[0].invocations[0].toolExecutionNotifications;
  assert.equal(first.level, 'error');
  assert.match(first.message.text, /^INTERNAL ERROR: this tool failed in 1 file \(src\/bad\.js\)/);
  assert.deepEqual(first.locations.map((l) => l.physicalLocation.artifactLocation.uri), ['src/bad.js']);
  assert.ok(others.every((n) => n.level === 'note'));
});

test('apply changes nothing when a file could not be analysed', (t) => {
  const dir = project(t, { 'src/edit.js': EDITABLE, 'src/bad.js': '// SET_OFF\n' });
  const faulty = 'js-scan.cjs#inspectJsSecurity';
  const out = run(faulty, 'apply', '--project', dir, '--json');
  assert.deepEqual([out.status, out.stdout], [1, '']);
  const error = JSON.parse(out.stderr);
  assert.deepEqual([error.errorCode, error.files], ['FILE_NOT_ANALYSED', ['src/bad.js']]);
  assert.match(error.error, /Nothing was changed/);
  assert.equal(fs.readFileSync(path.join(dir, 'src/edit.js'), 'utf8'), EDITABLE);
  assert.equal(fs.existsSync(path.join(dir, '.node-pg-defense')), false);
  // check does not send its reader to an apply that will not run.
  const text = run(faulty, 'check', '--project', dir).stdout;
  assert.match(text, /^Automatic edits: 1 possible, but apply changes nothing while a file cannot be analysed\. Edit by hand\.$/m);
  assert.doesNotMatch(text, /Commit your work/);
  assert.equal(run(null, 'apply', '--project', dir).status, 0);
  assert.match(fs.readFileSync(path.join(dir, 'src/edit.js'), 'utf8'), /name = \$1/);
});

test('the installer changes nothing when apply could not go on', (t) => {
  const dir = project(t, { 'src/edit.js': EDITABLE, 'src/bad.js': '// SET_OFF\n' });
  const code = `const { installAndApply } = require(${JSON.stringify(path.resolve(__dirname, '../scripts/install.cjs'))});
    const register = async () => console.log('registered');
    installAndApply({ host: 'claude', project: process.argv[1], apply: process.argv[2] === 'apply' }, register).then(() => console.log('done'), (e) => console.log(e.code));`;
  const install = (mode) => spawnSync(process.execPath, ['-r', fault, '-e', code, dir, mode], { encoding: 'utf8', env: { ...process.env, GIT_CEILING_DIRECTORIES: os.tmpdir(), NPD_FAULT: 'js-scan.cjs#inspectJsSecurity' } }).stdout;
  assert.equal(install('apply'), 'FILE_NOT_ANALYSED\n');
  assert.equal(install('no-apply'), 'registered\ndone\n');
  assert.equal(fs.readFileSync(path.join(dir, 'src/edit.js'), 'utf8'), EDITABLE);
});

test('diff calls no warning fixed because a file could not be analysed', (t) => {
  const dir = project(t, { ...APP, 'src/app.ts': 'export const a: number = 1;\n', 'src/tls.js': "// SET_OFF\nconst { Pool } = require('pg');\nmodule.exports = new Pool({ ssl: { rejectUnauthorized: false } });\n" });
  const out = project(t, {});
  const save = (name, text) => {
    fs.writeFileSync(path.join(out, name), text);
    return path.join(out, name);
  };
  const clean = save('clean.json', run(null, 'check', '--project', dir, '--json').stdout);
  const rules = save('rules.json', run('js-scan.cjs#inspectJsSecurity', 'check', '--project', dir, '--json').stdout);
  const whole = save('whole.json', run(LIST_FAULT, 'check', '--project', dir, '--json').stdout);
  const nothing = save('nothing.json', run(LIST_LOST, 'check', '--project', dir, '--json').stdout);
  const compare = (before, after) => JSON.parse(run(null, 'diff', '--before', before, '--after', after, '--json').stdout).diff;

  const lost = compare(clean, rules);
  assert.deepEqual(lost.disappeared, []);
  assert.ok(lost.unassessed.some((u) => u.file === 'src/tls.js' && u.control === '36' && u.side === 'after' && u.reason === 'internal_error'));
  assert.deepEqual(lost.internalErrors, { before: 0, after: 2 });

  const listLost = compare(clean, whole);
  assert.deepEqual([listLost.disappeared, listLost.appeared], [[], []]);
  // Its request went through bad.js.
  assert.ok(listLost.unassessed.some((u) => u.file === 'src/db.js' && u.control === '10' && u.reason === 'sql_list:not_finished'));
  for (const [a, b] of [[clean, nothing], [nothing, clean]]) assert.deepEqual([compare(a, b).disappeared, compare(a, b).appeared], [[], []]);
  const back = compare(whole, clean);
  assert.deepEqual([back.disappeared, back.appeared], [[], []]);
  assert.match(run(null, 'diff', '--before', clean, '--after', whole).stdout, /^This tool failed in a part of the later report, so that one is not complete\./m);
  assert.equal(compare(clean, clean).internalErrors, undefined);
  // A warning that is new can be missing in the later report only.
  const fails = (before, after) => run(null, 'diff', '--before', before, '--after', after, '--fail-on-new-warning').status;
  assert.deepEqual([fails(clean, rules), fails(clean, whole), fails(rules, rules), fails(clean, clean)], [3, 3, 3, 0]);
  assert.equal(fails(rules, clean), 4); // the warning that the error hid
  assert.equal(run(null, 'diff', '--before', clean, '--after', rules).status, 0);
});

test('diff calls no warning new or fixed because an error hid the check of its value', (t) => {
  const code =
    "const { Pool } = require('pg');\nconst pool = new Pool();\nconst app = require('express')();\n" +
    'require("./x").explode();\nconst COLUMNS = new Set(["a", "b"]);\n' +
    'app.get("/", (req) => { if (!COLUMNS.has(req.query.sort)) return; pool.query(`SELECT id FROM t ORDER BY ${req.query.sort}`); });\n';
  const dir = project(t, { 'src/app.js': code });
  const out = project(t, {});
  const [clean, faulty] = [null, LIST_FAULT].map((name, i) => {
    fs.writeFileSync(path.join(out, `${i}.json`), run(name, 'check', '--project', dir, '--json').stdout);
    return path.join(out, `${i}.json`);
  });
  const levels = (file) => JSON.parse(fs.readFileSync(file, 'utf8')).sqlSites.sites.map((s) => s.level);
  assert.deepEqual([levels(clean), levels(faulty)], [['low'], ['first']]);
  for (const [a, b, side] of [[clean, faulty, 'after'], [faulty, clean, 'before']]) {
    const { diff } = JSON.parse(run(null, 'diff', '--before', a, '--after', b, '--json').stdout);
    assert.deepEqual([diff.appeared, diff.disappeared], [[], []]);
    assert.ok(diff.unassessed.length && diff.unassessed.every((u) => u.side === side));
  }
});

test('warnings that hang on a setting of another file stay when that file cannot be read', (t) => {
  const sql = { 'db/a.sql': "SELECT pg_notify('a', 'b');\nSELECT pg_advisory_lock(1);\n" };
  const dir = project(t, { ...sql, 'postgresql.conf': '# SET_OFF\ndefault_transaction_read_only = on\n' });
  const key = (report) => report.findings.map((f) => `${f.file}:${f.line} ${f.control}`);
  const clean = key(json(null, dir).report);
  const without = key(json(null, project(t, sql)).report);
  assert.ok(clean.length > without.length, 'the setting adds a warning');
  const { report } = json('config-scan.cjs#detectConfigReadOnlySurface', dir);
  assert.deepEqual(report.internalErrors.map((e) => e.file), ['postgresql.conf']);
  for (const warning of clean) assert.ok(key(report).includes(warning), warning);
});

test('diff calls no warning new or fixed because a setting of another file could not be read', (t) => {
  const dir = project(t, { 'db/a.sql': "SELECT pg_notify('a', 'b');\nSELECT pg_advisory_lock(1);\n", 'postgresql.conf': '# SET_OFF\nport = 5432\n' });
  const out = project(t, {});
  const [clean, faulty] = [null, 'config-scan.cjs#detectConfigReadOnlySurface'].map((name, i) => {
    fs.writeFileSync(path.join(out, `${i}.json`), run(name, 'check', '--project', dir, '--json').stdout);
    return path.join(out, `${i}.json`);
  });
  for (const [a, b, side] of [[clean, faulty, 'after'], [faulty, clean, 'before']]) {
    const { diff } = JSON.parse(run(null, 'diff', '--before', a, '--after', b, '--json').stdout);
    assert.deepEqual([diff.appeared, diff.disappeared, diff.revealed], [[], [], []]);
    assert.ok(diff.unassessed.length);
    for (const u of diff.unassessed) assert.deepEqual([u.file, u.control, u.side, u.reason], ['db/a.sql', '31', side, 'read_only_setting:not_known']);
  }
});

test('something that was found in a file can set off an error in the checklist', (t) => {
  const dir = project(t, { 'src/db.js': DB, 'src/SET_OFF.js': "require('pg');\nconst a = require('express')();\nconst { list } = require('./db');\na.get('/', (req) => list(req.query.sort));\nexports.find = (pool, id) => pool.query(`SELECT 1 FROM t WHERE id = ${id}`);\n" });
  const { status, report } = json('controls.cjs#assessControls', dir);
  assert.equal(status, 0);
  assert.deepEqual(report.internalErrors.map(({ file, step }) => [file, step]), [['src/SET_OFF.js', 'checklist']]);
  const clean = json(null, dir).report;
  assert.equal(report.controls.length, clean.controls.length);
  assert.deepEqual(report.findings, clean.findings);
});

test('a report without such an error has nothing new, and other errors still end the run', (t) => {
  const dir = project(t, APP);
  const { report, stderr } = json(null, dir);
  assert.equal('internalErrors' in report, false);
  assert.equal(stderr, '');
  assert.doesNotMatch(JSON.stringify(report), /internal_error|raisedFrom/);
  const ends = (...args) => {
    const out = run('js-scan.cjs#inspectJsSecurity', ...args, '--json');
    return [out.status, JSON.parse(out.stderr).errorCode];
  };
  assert.deepEqual(ends('check', '--project', path.join(dir, 'nowhere')), [1, 'INVALID_PROJECT']);
  assert.deepEqual(ends('check', '--project', dir, '--wrong'), [1, 'INVALID_OPTIONS']);
  const other = project(t, { 'package.json': '{"name":"x"}', 'src/a.js': 'exports.a = 1;\n' });
  assert.deepEqual(ends('check', '--project', other), [1, 'MISSING_PG_EVIDENCE']);
});
