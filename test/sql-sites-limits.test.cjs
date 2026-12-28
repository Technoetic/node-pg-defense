'use strict';
// Inputs that grow past the limits of the analysis. A limit may cost the exact answer, but it never makes a
// place disappear: the place stays 'first' or 'check', or problems names the file.
const assert = require('node:assert/strict');
const test = require('node:test');
const vm = require('node:vm');
const { listSqlSites } = require('../lib/sql-sites.cjs');
const { Analysis } = require('../lib/sites/interp.cjs');
const { Library } = require('../lib/sites/library.cjs');
const { Project } = require('../lib/sites/project.cjs');
const { APP, MANIFEST } = require('./fixtures/sql-sites/read.cjs');

const rep = (n, f) => Array.from({ length: n }, (_, i) => f(i)).join('');
const js = (text, path = 'src/a.js') => ({ path, text });
const run = (files, options) => listSqlSites([MANIFEST, ...[files].flat()], options);
const route = (body) => js(`${APP}\napp.get('/x', async (req, res) => {\n${body}\n});\n`);
const levels = (out) => out.sites.map((s) => s.level);
// The value of the request is in the list as something to look at, or the report says that the file was not read.
const kept = (out, file = 'src/a.js') => levels(out).some((level) => level !== 'low') || out.problems.some((p) => p.file === file);

// So many steps that a function is not run each time.
const LONG = (a) => rep(20, (i) => `if (${a} === 'k${i}') ${a} += '${i}';\n`);

// Each input holds one value of a request that reaches the text, behind n of something.
const GROWING = {
  'conditions with else': (n) => route("let q = '';\n" + rep(n, (i) => `if (req.query.a${i}) q += 'x'; else q += 'y';\n`) + 'q += req.query.z; await pool.query(q);'),
  'open conditions': (n) => route("let q = '';\n" + rep(n, (i) => `if (req.query.a${i}) q += req.query.a${i};\n`) + 'await pool.query(q);'),
  'nested conditions': (n) => route("let q = 'SELECT 1';\n" + rep(n, () => 'if (req.query.a) { q += req.query.b;\n') + '}'.repeat(n) + 'await pool.query(q);'),
  'nested loops': (n) => route("let q = '';\n" + rep(n, (i) => `for (const k${i} of req.body) {\n`) + 'q += req.query.b;' + '}'.repeat(n) + 'await pool.query(q);'),
  'try blocks': (n) => route("let q = '';\n" + rep(n, () => "try { q += 'a'; } catch (e) { q = e.message; } finally { q += 'z'; }\n") + 'q += req.query.z; await pool.query(q);'),
  'cases of a switch': (n) => route("let q = '';\nswitch (req.query.a) {\n" + rep(n, (i) => `case 'k${i}': q += 'v${i}'; break;\n`) + "default: q = req.query.a;\n}\nawait pool.query('SELECT ' + q);"),
  'alternatives of ?:': (n) => route('const q = ' + rep(n, (i) => `req.query.a${i} ? 'x${i}' : `) + "req.query.z; await pool.query('SELECT ' + q);"),
  'alternatives of ||': (n) => route('const q = ' + rep(n, (i) => `req.query.a${i} || `) + "'x'; await pool.query('SELECT ' + q);"),
  'calls behind each other': (n) => route('const q = req.query.a' + '.trim()'.repeat(n) + "; await pool.query('SELECT ' + q);"),
  'replacements': (n) => route('let q = req.query.a;\n' + rep(n, (i) => `q = q.replace(/${String.fromCharCode(97 + (i % 26))}/g, '');\n`) + "await pool.query('SELECT ' + q);"),
  'parts of a sum': (n) => route("const q = 'SELECT 1'" + rep(n, (i) => ` + ' AND a${i}'`) + ' + req.query.a; await pool.query(q);'),
  'parts with a number': (n) => route("let q = 'SELECT 1';\n" + rep(n, (i) => `q += ' AND a = ' + Number(req.query.b${i});\n`) + 'q += req.query.a; await pool.query(q);'),
  'brackets around the text': (n) => route('let q = req.query.a;\n' + rep(n, () => "q = '(' + q + ')';\n") + "await pool.query('SELECT ' + q);"),
  'keys of an object': (n) => route('const o = {' + rep(n, (i) => `k${i}: 1,`) + "z: req.query.a }; await pool.query('SELECT ' + o.z);"),
  'keys under a spread': (n) => route('const o = { ' + rep(n, (i) => `k${i}: 1, `) + "z: 'id', ...req.query }; await pool.query('SELECT ' + o.z);"),
  'spreads of the request': (n) => route("const o = { z: 'id'" + rep(n, (i) => `, k${i}: 1, ...req.query.a${i}`) + " }; await pool.query('SELECT ' + o.z);"),
  'copies with one more key': (n) => route("let o = { z: 'id', ...req.query };\n" + rep(n, (i) => `o = { ...o, k${i}: ${i} };\n`) + "await pool.query('SELECT ' + o.z);"),
  'writes with a key of the request': (n) => route("const o = { z: 'id' };\n" + rep(n, (i) => `o[req.query.a${i}] = req.query.b${i};\n`) + "await pool.query('SELECT ' + o.z);"),
  'deleted keys': (n) => route('const o = { ...req.query };\n' + rep(n, (i) => `delete o.a${i};\n`) + "await pool.query('SELECT ' + o.z);"),
  'setters': (n) => route("const o = { z: 'id'" + rep(n, (i) => `, set k${i}(v) { this.z = v; }`) + " }; Object.assign(o, req.query); await pool.query('SELECT ' + o.z);"),
  'getters that read twice': (n) => route('const o = { ' + rep(n, (i) => `get k${i}() { return this.k${i + 1} || this.k${i + 1}; }, `) + `k${n}: req.query.z }; await pool.query('SELECT ' + o.k0);`),
  'prototypes behind each other': (n) => route('let o = { z: req.query.z };\n' + rep(n, () => 'o = Object.create(o);\n') + "await pool.query('SELECT ' + o.z);"),
  'methods on a prototype': (n) => js(`${APP}\nfunction M() {}\n` + rep(n, (i) => `M.prototype.f${i} = function (a) { return this.f${i + 1}(a); };\n`) + `M.prototype.f${n} = function (a) { return pool.query('SELECT ' + a); };\napp.get('/x', (req) => new M().f0(req.query.a));\n`),
  'methods on a prototype that call each other': (n) => js(`${APP}\nfunction M() {}\n` + rep(n, (i) => `M.prototype.f${i} = function (a) { return this.f${(i * 7 + 1) % n}(a + ${i}) || new M().f${(i * 11 + 3) % n}('b' + a) || pool.query('SELECT ' + a); };\n`) + "app.get('/x', (req) => new M().f0(req.query.a));\n"),
  'instances that hold each other': (n) => route('class S { constructor(p, v) { this.p = p; this.v = v; } }\nlet s = new S(null, req.query.z);\n' + rep(n, (i) => `s = new S(s, ${i});\n`) + "await pool.query('SELECT ' + JSON.stringify(s));"),
  'items of a list': (n) => route('const o = [' + rep(n, (i) => `'k${i}',`) + "req.query.a]; await pool.query('SELECT ' + o.join(','));"),
  'objects in a list': (n) => route('const o = [' + rep(n, (i) => `{ a: 'k${i}' },`) + "{ a: req.query.a }]; await pool.query('SELECT ' + o.map((x) => x.a).join(','));"),
  'fixed keys in front of the names in a request': (n) => route('const w = [];\nfor (const [k, v] of Object.entries({ ' + rep(n, (i) => `k${i}: ${i}, `) + "...req.body })) w.push(k); await pool.query('SELECT ' + w.join(','));"),
  'pairs in front of the pairs of a request': (n) => route('const m = new Map([' + rep(n, (i) => `['k${i}', ${i}], `) + "...Object.entries(req.query)]); await pool.query('SELECT ' + m.get('k0'));"),
  'checked values in front of one without a check': (n) => route('const okay = (v) => (/^\\w+$/.test(v) ? v : null);\nconst o = { ' + rep(n, (i) => `k${i}: okay(req.body.k${i}), `) + "z: req.body.z }; for (const v of Object.values(o)) await pool.query('SELECT ' + v);"),
  'rows with a fixed name in front of one of the request': (n) => route('const t = { ' + rep(n, (i) => `k${i}: { name: 'k${i}', value: req.body.k${i} }, `) + "z: { name: req.body.z, value: 1 } }; for (const c of Object.values(t)) await pool.query('SELECT ' + c.name);"),
  'loops of lodash inside each other': (n) => js(`const _ = require('lodash');\n${route(rep(n, (i) => `_.forEach(${i ? `v${i - 1}` : 'req.body'}, (v${i}, k${i}) => {\n`) + `pool.query('SELECT ' + k${n - 1});` + '});'.repeat(n)).text}`),
  'names in a path of lodash': (n) => js(`const _ = require('lodash');\n${route(`const o = {}; _.set(o, 'a${'.a'.repeat(n)}', req.query.z); await pool.query('SELECT ' + o${'.a'.repeat(n + 1)});`).text}`),
  'objects inside each other': (n) => route('const o = ' + '{ a: '.repeat(n) + 'req.query.a' + ' }'.repeat(n) + "; await pool.query('SELECT ' + JSON.stringify(o));"),
  'pushes': (n) => route('const w = [];\n' + rep(n, (i) => `w.push('a${i} = 1');\n`) + "w.push(req.query.a); await pool.query('SELECT ' + w.join(' AND '));"),
  'doubled text': (n) => route('let q = req.query.a;\n' + rep(n, () => 'q = q + q;\n') + "await pool.query('SELECT ' + q);"),
  'doubled list': (n) => route('let a = [req.query.a];\n' + rep(n, () => 'a = [...a, ...a];\n') + "await pool.query('SELECT ' + a.join(','));"),
  'functions behind each other': (n) => js(`${APP}\n` + rep(n, (i) => `function f${i}(a) { return f${i + 1}(a); }\n`) + `function f${n}(a) { return a; }\napp.get('/x', (req) => pool.query('SELECT ' + f0(req.query.a)));\n`),
  'functions down to the call': (n) => js(`${APP}\n` + rep(n, (i) => `function f${i}(a) { return f${i + 1}(a); }\n`) + `function f${n}(a) { return pool.query('SELECT ' + a); }\napp.get('/x', (req) => f0(req.query.a));\n`),
  'functions down to a call that another handler reaches': (n) => js(`${APP}\n` + rep(n, (i) => `function f${i}(a) { return f${i + 1}(a); }\n`) + `function f${n}(a) { return pool.query('SELECT ' + a); }\napp.get('/y', () => f${n}('1'));\napp.get('/x', (req) => f0(req.query.a));\n`),
  'calls of one function': (n) => js(`${APP}\nfunction g(a) {\n${LONG('a')}return pool.query('SELECT ' + a);\n}\napp.get('/x', (req) => {\n${rep(n, (i) => `g('c${i}');\n`)}g(req.query.a);\n});\n`),
  'calls of one function that sets a field': (n) => js(`${APP}\nfunction g(o, a) {\n${LONG('a')}o.sort = a;\n}\napp.get('/x', (req) => {\nconst o = { sort: 'id' };\n${rep(n, (i) => `g(o, 'c${i}');\n`)}g(o, req.query.a);\nreturn pool.query('SELECT ' + o.sort);\n});\n`),
  'calls of one method that fills its list': (n) => js(`${APP}\nclass W { constructor() { this.list = []; }\nadd(a) {\n${LONG('a')}this.list.push(a);\nreturn this;\n} }\napp.get('/x', (req) => {\nconst w = new W();\n${rep(n, (i) => `w.add('c${i}');\n`)}w.add(req.query.a);\nreturn pool.query('SELECT ' + w.list.join(','));\n});\n`),
  'classes behind each other': (n) => js(`${APP}\nclass C0 { run(a) { return pool.query('SELECT ' + a); } }\n` + rep(n, (i) => `class C${i + 1} extends C${i} {}\n`) + `app.get('/x', (req) => new C${n}().run(req.query.a));\n`),
  'closures around closures': (n) => route('let f = (x) => x;\n' + rep(n, () => 'f = ((g) => (x) => g(x))(f);\n') + "await pool.query('SELECT ' + f(req.query.a));"),
  'callers of one helper': (n) => js(`${APP}\nfunction g(a) { return pool.query('SELECT ' + a); }\n` + rep(n, (i) => `app.get('/x${i}', () => g('a${i}'));\n`) + "app.get('/x', (req) => g(req.query.a));\n"),
  'checks in front': (n) => route(rep(n, (i) => `if (!/^\\w+$/.test(req.query.a${i})) return;\n`) + "await pool.query('SELECT ' + req.query.a);"),
  'text in front': (n) => route(`await pool.query('SELECT ${'x '.repeat(n)}' + req.query.a);`),
  'comments in front': (n) => js(`/* ${'comment '.repeat(n)} */\n` + route("await pool.query('SELECT ' + req.query.a);").text),
  'handlers in one file': (n) => js(`${APP}\n` + rep(n, (i) => `app.get('/x${i}', async (req, res) => { await pool.query('SELECT $1', [req.query.a]); });\n`) + "app.get('/x', (req) => pool.query('SELECT ' + req.query.a));\n"),
  'optional parts of a pg-promise text': (n) => js(`${APP}\nconst db = require('pg-promise')()('x');\napp.get('/x', async (req) => {\nlet q = 'SELECT 1';\n` + rep(n, (i) => `if (req.query.a${i}) q += ' AND a = $1 AND \${b${i}:raw}';\n`) + "q += ' ORDER BY ${z:raw}'; await db.any(q, req.query);\n});\n"),
  'marks in two versions': (n) => js(`${APP}\nconst db = require('pg-promise')()('x');\napp.get('/x', async (req) => {\nlet q = 'SELECT 1';\n` + rep(n, (i) => `if (req.query.a${i}) q += ', $1:name'; else q += ', $1:alias';\n`) + "q += ', $2:' + (req.query.y ? 'raw' : 'name'); await db.any(q, [1, req.query.z]);\n});\n"),
  'optional marks of a format text': (n) => js(`${APP}\nconst format = require('pg-format');\napp.get('/x', async (req) => {\nlet q = 'SELECT 1';\n` + rep(n, (i) => `if (req.query.a${i}) q += ' AND %I = %L';\n`) + "q += ' ORDER BY %1$s'; await pool.query(format(q, req.query.z" + rep(2 * n, (i) => `, req.query.b${i}`) + "));\n});\n"),
  'columns of a ColumnSet': (n) => js(`${APP}\nconst pgp = require('pg-promise')();\nconst db = pgp('x');\nconst cs = new pgp.helpers.ColumnSet([` + rep(n, (i) => `'c${i}', `) + "'z^'], { table: 't' });\napp.get('/x', (req) => db.none(pgp.helpers.insert(req.body, cs)));\n"),
  'values of a text that is formatted again': (n) => js(`${APP}\nconst format = require('pg-format');\napp.get('/x', async (req) => {\nlet more = '';\n` + rep(n, (i) => `if (req.query.a${i}) more += format(' AND a = %L', req.query.a${i});\n`) + "await pool.query(format('SELECT 1 WHERE b = %L' + more + ' ORDER BY %1$s', req.query.z));\n});\n"),
  'marks before a name between quotes': (n) => js(`${APP}\nconst knex = require('knex')({ client: 'pg' });\napp.get('/x', async (req) => {\nlet q = 'SELECT 1';\nconst values = [];\n` + rep(n, (i) => `if (req.query.a${i}) { q += ', ?'; values.push(${i}); }\n`) + "values.push(req.query.z); await knex.raw(q + \", nextval('??')\", values);\n});\n"),
  'names of nested pieces between quotes': (n) => js(`${APP}\nconst knex = require('knex')({ client: 'pg' });\napp.get('/x', async (req) => {\nlet f = knex.raw('??', ['a']);\n` + rep(n, (i) => `f = knex.raw('? ? ??', [f, f, Number(req.query.a${i})]);\n`) + "await knex.raw(\"SELECT '?'\", [knex.raw('? ??', [f, req.query.z])]);\n});\n"),
  'files between the request and the call': (n) => {
    const files = [js("const pool = new (require('pg').Pool)();\nexports.f = (a) => pool.query('SELECT ' + a);\n", 'src/m0.js')];
    for (let i = 1; i <= Math.min(n, 60); i++) files.push(js(`const { f } = require('./m${i - 1}');\nexports.f = (a) => f(a);\n`, `src/m${i}.js`));
    files.push(js(`const app = require('express')();\nconst { f } = require('./m${Math.min(n, 60)}');\napp.get('/x', (req) => f(req.query.a));\n`));
    return files;
  },
  'middlewares of the application': (n) => js(`${APP}\n${rep(n, (i) => `app.use((req, res, next) => { req.a${i} = req.query.a${i}; next(); });\n`)}app.get('/x', (req) => pool.query('SELECT ' + req.query.a));\n`),
  'middlewares with two ways on': (n) => js(`${APP}\n${rep(n, (i) => `app.use((req, res, next) => { if (req.query.a${i}) return next(); next(); });\n`)}app.get('/x', (req) => pool.query('SELECT ' + req.query.a));\n`),
  'routers inside each other': (n) => js(`${APP}\nconst { Router } = require('express');\nconst r0 = Router();\nr0.get('/x', (req) => pool.query('SELECT ' + req.query.a));\n${rep(n, (i) => `const r${i + 1} = Router();\nr${i + 1}.use((req, res, next) => next());\nr${i + 1}.use('/r', r${i});\n`)}app.use(r${n});\n`),
  'mounts of one router': (n) => js(`${APP}\nconst r = require('express').Router();\nr.get('/x', (req) => pool.query('SELECT ' + req.query.a));\n${rep(n, (i) => `app.use('/r${i}', (req, res, next) => next(), r);\n`)}`),
  'routes that write one list': (n) => js(`${APP}\nconst all = [];\n${rep(n, (i) => `app.post('/x${i}', (req) => { all.push(req.body.a${i}); });\n`)}app.get('/x', () => pool.query('SELECT ' + all.join(',')));\n`),
  'input types of GraphQL': (n) => js(`const { ApolloServer } = require('@apollo/server');\n${APP}\nconst typeDefs = \`${rep(n, (i) => `input I${i} { a: String, b: I${i + 1}, c: I${i + 1} }\n`)}input I${n} { a: String }\ntype Query { x(i: I0, a: String): String }\`;\nnew ApolloServer({ typeDefs, resolvers: { Query: { x: (_, args) => pool.query('SELECT ' + args.a) } } });\n`),
};
// These two cost seconds for each size: every loop is run again, and every part has two versions.
// Functions that are more than 12 calls away from SQL are not looked for.
const SIZES = { 'nested loops': [1, 8, 65], 'open conditions': [1, 26, 130, 420], 'loops of lodash inside each other': [1, 8, 26, 65], 'optional parts of a pg-promise text': [1, 26, 130, 420], 'optional marks of a format text': [1, 26, 130, 420], 'values of a text that is formatted again': [1, 26, 130, 420], 'functions down to a call that another handler reaches': [1, 12, 26, 34] };
for (const [name, make] of Object.entries(GROWING)) {
  test(`a place does not disappear behind many ${name}`, () => {
    for (const n of SIZES[name] ?? [1, 12, 26, 65, 130, 420, 1100]) {
      const out = run(make(n));
      assert.ok(kept(out), `${n}: ${JSON.stringify([out.sites, out.problems])}`);
      if (n === 1) assert.ok(levels(out).includes('first') && !out.problems.length, 'the small input is read completely');
    }
  });
}

test('a function that seems to have nothing to do with SQL is run again when more than its result matters', () => {
  const work = (o) => rep(20, (i) => `${o}.f${i} = q.f${i} || ${i};\n`);
  const shapes = {
    'constructor of a parent': `class Base { constructor(q) {\n${work('this')}this.sort = q.sort;\n} }\nclass List extends Base { constructor(q) { super(q); this.kind = 'x'; } }\nconst f0 = (q) => new List(q);\n`,
    'constructor function': `function Base(q) {\n${work('this')}this.sort = q.sort;\n}\nfunction List(q) { Base.call(this, q); }\nconst f0 = (q) => new List(q);\n`,
    'method that sets a field': `class List { constructor() { this.sort = 'id'; }\ntake(q) {\n${work('this')}this.sort = q.sort;\n} }\nconst f0 = (q) => { const l = new List(); l.take(q); return l; };\n`,
    'function that fills an object': `function fill(o, q) {\n${work('o')}o.sort = q.sort;\n}\nconst f0 = (q) => { const o = { sort: 'id' }; fill(o, q); return o; };\n`,
    'function that fills a list': `function fill(list, q) {\n${work('q')}list.push(q.sort);\n}\nconst f0 = (q) => { const list = ['id']; fill(list, q); return { sort: list.join(',') }; };\n`,
    'variable of the module': `let sort = 'id';\nfunction take(q) {\nconst o = {};\n${work('o')}sort = q.sort;\n}\nconst f0 = (q) => { take(q); return { sort }; };\n`,
    'function with a common name in front of the query': `function send(by) { return pool.query('SELECT * FROM t ORDER BY ' + by); }\nfunction get(q) {\nconst o = {};\n${work('o')}return send(q.sort);\n}\nconst f0 = (q) => { get(q); return { sort: 'id' }; };\n`,
  };
  for (const [name, code] of Object.entries(shapes)) for (const n of [0, 1, 2, 3, 4, 5]) {
    const chain = rep(n, (i) => `function f${i + 1}(q) { return f${i}(q); }\n`);
    const handlers = `app.get('/a', async () => { f${n}({ sort: 'id' }); await pool.query('SELECT 1'); });\napp.get('/b', async (req) => { const l = f${n}(req.query); await pool.query('SELECT * FROM t ORDER BY ' + l.sort); });\n`;
    const out = run(js(`${APP}\n${code}${chain}${handlers}`));
    assert.ok(kept(out) && !out.problems.length, `${name}, ${n} calls away: ${JSON.stringify([out.sites, out.problems])}`);
  }
});

test('the steps grow no faster than the input', () => {
  for (const name of ['conditions with else', 'parts with a number', 'pushes', 'cases of a switch', 'callers of one helper', 'checks in front', 'handlers in one file', 'keys of an object', 'replacements', 'keys under a spread', 'fixed keys in front of the names in a request', 'pairs in front of the pairs of a request', 'rows with a fixed name in front of one of the request', 'writes with a key of the request', 'deleted keys', 'setters', 'methods on a prototype']) {
    const [small, large] = [200, 800].map((n) => run(GROWING[name](n)));
    assert.deepEqual(small.problems, [], name);
    assert.deepEqual(large.problems, [], name);
    assert.ok(large.stats.steps <= small.stats.steps * 4.4, `${name}: ${small.stats.steps} and ${large.stats.steps} steps`);
  }
});

test('functions that call each other end within the budget, and the file is named', () => {
  const n = 600;
  const file = js(`${APP}\n` + rep(n, (i) => `function h${i}(a) { return h${(i * 7 + 1) % n}(a + ${i}) || h${(i * 11 + 3) % n}('b' + a) || pool.query('SELECT ' + a); }\n`) + "app.get('/x', (req) => h0(req.query.a));\n");
  const steps = 100_000;
  const out = run(file, { limits: { steps } });
  assert.ok(out.stats.steps <= steps + 1, `${out.stats.steps} steps`);
  assert.ok(kept(out));
  assert.deepEqual(out.problems, [{ file: 'src/a.js', reason: 'stopped_at_limit' }]);
  assert.equal(out.stats.finished, false);
  assert.equal(out.stats.complete, false);
});

test('a budget for each start ends one handler and not the others', () => {
  const file = js(`${APP}\napp.get('/long', async (req, res) => {\nlet q = '';\n${rep(400, (i) => `q += req.query.a${i};\n`)}await pool.query(q);\n});\napp.get('/short', (req) => pool.query('SELECT ' + req.query.z));\n`);
  const out = run(file, { limits: { rootSteps: 300 } });
  assert.deepEqual(out.problems, [{ file: 'src/a.js', reason: 'stopped_at_limit' }]);
  assert.equal(out.stats.finished, true);
  assert.equal(out.stats.complete, false);
  assert.ok(out.sites.some((s) => s.value === 'req.query.z' && s.level === 'first'));
});

test('a caller that was stopped at a limit does not count as a known one', () => {
  const long = rep(400, (i) => `n += req.query.a${i};\n`);
  const callers = (name) => `const app = require('express')();\nconst { ${name} } = require('./db');\napp.get('/a', () => ${name}('id'));\napp.get('/b', async (req) => {\nlet n = 0;\n${long}await ${name}(req.query.sort);\n});\n`;
  const db = "const pool = new (require('pg').Pool)();\n";
  const files = {
    'next to SQL': [js(`${db}exports.list = (column) => pool.query('SELECT * FROM t ORDER BY ' + column);\n`, 'src/db.js'), js(callers('list'))],
    'one call away from SQL': [js(`${db}const run = (text) => pool.query(text);\nexports.list = (column) => run('SELECT * FROM t ORDER BY ' + column);\n`, 'src/db.js'), js(callers('list'))],
    'the whole text': [js(`${db}exports.run = (text) => pool.query(text);\n`, 'src/db.js'), js(callers('run'))],
  };
  for (const [name, list] of Object.entries(files)) {
    assert.deepEqual(levels(run(list)), ['first'], name);
    const out = run(list, { limits: { rootSteps: 300 } });
    assert.deepEqual(out.problems, [{ file: 'src/a.js', reason: 'stopped_at_limit' }], name);
    // One caller passes fixed text. What the other one passes was not seen, so the place is not settled.
    assert.deepEqual(out.sites.map((s) => [s.file, s.level]), [['src/db.js', 'check']], name);
  }
});

test('a function whose first run is dearer than the share of one function runs a second time', () => {
  // connect() costs more than FUNCTION_STEPS. What the second call returns leads to the database.
  const file = js(`${APP}\nclass Client {\ncreate(args) { return pool.query('CREATE TABLE ' + args.name + ' (id int)'); }\n}\nfunction connect(base) {\nconst c = {};\n${rep(4000, (i) => `c.k${i} = base.k${i} + ${i};\n`)}return new Client(c);\n}\napp.post('/x', async (req) => {\nawait connect(req.body.base).ping();\nawait connect(req.body.base, true).create(req.body);\n});\n`);
  const out = run(file);
  assert.deepEqual(out.problems, []);
  assert.deepEqual(out.sites.map((s) => [s.level, s.value, s.source]), [['first', 'args.name', 'req.body.name']]);
});

test('a loop that only waits for each of its names does not cost more with more names', () => {
  const [few, many] = [3, 12].map((n) => {
    const names = Array.from({ length: n }, (_, i) => `'n${i}'`).join(', ');
    const out = run(js(`${APP}\nasync function count(by, q) {\n${LONG('by')}return pool.query('SELECT ' + by + ' FROM t WHERE a = ' + q.id);\n}\napp.get('/x', async (req, res) => {\nconst out = {};\nfor (const name of [${names}]) out[name] = await count(name, req.query);\nres.json(out);\n});\n`));
    assert.ok(levels(out).includes('first'));
    assert.deepEqual(out.problems, []);
    return out.stats.steps;
  });
  assert.ok(many < few * 1.3, `${few} and ${many} steps`);
});

test('loops in each other that only fill another list are read once each', () => {
  const [one, eight] = [1, 8].map((n) => {
    const loops = rep(n, (i) => `for (const v${i} of req.body.list${i}) `);
    const out = run(route(`const all = req.body.all;\n${loops}all.push(v0);\nres.json(await pool.query('SELECT ' + req.query.by + ' FROM t WHERE a = ANY($1)', [all]));`));
    assert.deepEqual(levels(out), ['first']);
    assert.deepEqual(out.problems, []);
    return out.stats.steps;
  });
  assert.ok(eight < one * 3, `${one} and ${eight} steps`);
});

// What a program does with db, whose n functions compose a statement. Every caller that is seen passes fixed text.
const GIVEN = {
  'functions of one file': (n) => ['start({ db });', n],
  'functions in one object': (n) => [`start({ ${rep(n, (i) => `f${i}: db.f${i}, `)}});`, n],
  'calls that get the same object': (n) => [rep(n, (i) => `start({ db }, ${i});\n`)],
  'objects inside each other': (n) => [`start(${'{ a: '.repeat(n)}db${' }'.repeat(n)});`],
  'objects that stand twice in the next one': (n) => [`exports.open = () => {\nlet o = { db };\n${rep(n, () => 'o = { a: o, b: o };\n')}start(o);\n};`],
  'objects that hold each other': (n) => [`exports.open = () => {\nconst o = { db };\n${rep(n, (i) => `o.k${i} = { o, list: [o, o] };\n`)}start(o);\n};`],
  'more objects than are looked through at once': (n) => [`exports.open = () => { start({ ${rep(20 * n, (i) => `k${i}: { i: ${i} }, `)}z: { db } }); };`],
  'functions that give the next one away': (n) => [rep(n, (i) => `const g${i} = (x) => { start({ next: g${i + 1} }); return x; };\n`) + `const g${n} = (x) => { start({ db }); return x; };\nstart({ first: g0 });`],
};

test('functions that go to a package are looked at once each, however they get there', () => {
  for (const [name, make] of Object.entries(GIVEN)) {
    const [small, large] = [50, 200].map((n) => {
      const [use, count = 1] = make(n);
      const out = run([
        js(`const pool = new (require('pg').Pool)();\n${rep(count, (i) => `exports.f${i} = (a) => pool.query('SELECT ' + a);\n`)}`, 'src/db.js'),
        js(`const db = require('./db');\nconst start = require('some-server');\n${rep(count, (i) => `db.f${i}('1');\n`)}${use}\n`),
      ]);
      assert.deepEqual(out.problems, [], `${name}, ${n}`);
      assert.deepEqual(levels(out), Array(count).fill('check'), `${name}, ${n}`);
      return out.stats.steps;
    });
    assert.ok(large <= small * 4.4, `${name}: ${small} and ${large} steps`);
  }
});

test('the functions that go to a package do not use up the steps, and what is left out is listed as not reached', () => {
  const LAST = 12;
  // Every caller passes fixed text. The last function costs the least.
  const given = (times, end, more = '') => {
    const db = Array.from({ length: LAST + 1 }, (_, i) => js(`const pool = new (require('pg').Pool)();\nexports.run = (a) => {\nlet n = 0;\n${rep(i < LAST ? 30 : 1, (j) => `if (a.k${j}) n += ${j};\n`)}return ${end};\n};\n${more}`, `src/db${i}.js`));
    const use = (last) => js(`const all = { ${db.map((_, i) => `db${i}: require('./db${i}'), `).join('')}};\n${db.map((_, i) => `all.db${i}.run({ by: '1' });\n`).join('')}${last}\n`);
    const alone = run([...db, use('')]);
    assert.deepEqual(alone.problems, []);
    // Each function would run once more. Half of the steps that are left are enough for a part of them.
    const steps = times * alone.stats.steps;
    const out = run([...db, use("require('some-server')({ all });")], { limits: { steps } });
    assert.ok(out.stats.finished && out.stats.steps < 0.9 * steps, `${alone.stats.steps} and ${out.stats.steps} steps`);
    assert.ok(out.problems.length > 2 && out.problems.length < 10 && out.problems.every((p) => p.reason === 'stopped_at_limit'), JSON.stringify(out.problems));
    assert.ok(out.problems.every((p) => p.file !== db[LAST].path), 'what costs the least comes first');
    // One entry for each file, whether its function was left out or not.
    assert.deepEqual(out.sites.map((s) => `${s.file} ${s.level}`).sort(), db.map((f) => `${f.path} check`).sort());
    return { alone, out, isLeft: (s) => out.problems.some((p) => p.file === s.file) };
  };
  const { alone, out, isLeft } = given(2, "pool.query('SELECT * FROM t ORDER BY ' + a.by)");
  assert.deepEqual(alone.sites, []);
  for (const s of out.sites) assert.equal(s.reason, isLeft(s) ? 'stands in code that the analysis did not reach' : 'is a parameter, and not every caller was found', s.file);
  // These texts are on the list already, because another function passes an argument on.
  const composed = given(1.5, "'SELECT * FROM t ORDER BY ' + a.by", 'exports.other = (x) => exports.run(x);\n');
  assert.deepEqual(levels(composed.alone), Array(LAST + 1).fill('check'));
});

test('small budgets end in problems, never in an exception', () => {
  const file = GROWING['handlers in one file'](300);
  for (const limits of [{ steps: 0 }, { steps: 1 }, { steps: 50 }, { rootSteps: 0 }, { rootSteps: 1 }, { rootSteps: 5 }, { steps: 200, rootSteps: 10 }]) {
    const out = run(file, { limits });
    assert.deepEqual(out.problems, [{ file: 'src/a.js', reason: 'stopped_at_limit' }], JSON.stringify(limits));
    assert.equal(out.stats.complete, false);
  }
});

test('a file that is too large, cannot be parsed or nests too deep is named', () => {
  const place = `${APP}\napp.get('/x', (req) => pool.query('SELECT ' + req.query.a));\n`;
  const other = js(place, 'src/b.js');
  const reasons = (text) => {
    const out = run([js(text), other]);
    // The other file is read as usual.
    assert.deepEqual(out.sites.filter((s) => s.file === 'src/b.js').map((s) => [s.line, s.level]), [[2, 'first']]);
    return out.problems;
  };
  assert.deepEqual(reasons(place + `const big = '${'x'.repeat(1024 * 1024)}';\n`), [{ file: 'src/a.js', reason: 'too_large' }]);
  assert.deepEqual(reasons(place + 'const = ;\n'), [{ file: 'src/a.js', reason: 'not_parsed' }]);
  assert.deepEqual(reasons(place + `const deep = ${'['.repeat(6000)}${']'.repeat(6000)};\n`), [{ file: 'src/a.js', reason: 'not_parsed' }]);
});

test('a file that no longer fits into the size of all files together is named with that reason', () => {
  const place = "const pool = new (require('pg').Pool)();\nexports.f = (a) => pool.query('SELECT ' + a);\n";
  const sized = (path, size) => js(`${place}//${'x'.repeat(size)}\n`, path);
  // 25 of these fit into 24 MiB, and the small file behind them does too.
  const large = Array.from({ length: 27 }, (_, i) => sized(`src/f${10 + i}.js`, 1_000_000));
  const out = run([...large, sized('src/g.js', 1024 * 1024), sized('src/h.js', 10)]);
  assert.deepEqual(out.problems.map((p) => [p.file, p.reason]), [['src/f35.js', 'beyond_total_size'], ['src/f36.js', 'beyond_total_size'], ['src/g.js', 'too_large']]);
  assert.equal(out.stats.complete, false);
  assert.deepEqual(out.sites.map((s) => s.file), [...large.slice(0, 25).map((f) => f.path), 'src/h.js']);
  // Without the two files nothing is said about the total.
  assert.deepEqual(run([...large.slice(0, 25), sized('src/h.js', 10)]).problems, []);
});

test('a file over the limits is followed when a file within them loads it, and it is named all the same', () => {
  const big = js(`const pool = new (require('pg').Pool)();\nexports.items = (sort) => pool.query('SELECT * FROM t ORDER BY ' + sort);\nexports.other = (a) => pool.query('SELECT ' + a);\n//${'x'.repeat(1024 * 1024)}\n`, 'src/big.js');
  const app = js("const { items } = require('./big');\nrequire('express')().get('/', (req) => items(req.query.sort));\n", 'src/app.js');
  const sites = (...files) => {
    const out = run(files);
    assert.deepEqual(out.problems, [{ file: 'src/big.js', reason: 'too_large' }]);
    return out.sites.map((s) => [s.file, s.line, s.level]);
  };
  assert.deepEqual(sites(big), []);
  assert.deepEqual(sites(big, app), [['src/big.js', 2, 'first'], ['src/big.js', 3, 'check']]);
});

test('SQL behind the first 400,000 characters of a file is found', () => {
  const out = run(js(`const data = [\n${rep(40_000, (i) => `  'item ${i}',\n`)}];\n${APP}\napp.get('/x', (req) => pool.query('SELECT ' + req.query.a));\n`));
  assert.ok(kept(out));
});

test('a file is read when it holds the words of a statement near each other, wherever they stand', () => {
  const seeds = (text) => run(js(text)).stats.seedFiles;
  const far = `/* ${'long '.repeat(100_000)} */\n`;
  for (const text of ["q = 'select a from b';", "q = 'INSERT  INTO t VALUES (1)';", "q = `with x\nas (y)`;", "q = 'update t'; // insert into", 'db.query(q);', 'Prisma.raw(q);']) {
    assert.equal(seeds(text), 1, text);
    assert.equal(seeds(far + text), 1, `far behind: ${text}`);
  }
  assert.equal(seeds(`q = 'select${' '.repeat(400)}from';`), 1);
  assert.equal(seeds(`q = 'select${' '.repeat(401)}from';`), 0);
  for (const text of ["q = 'insert into t';", "q = 'from a'; r = 'select';", 'const selected = fromList;', far]) assert.equal(seeds(text), 0, text.slice(0, 40));
});

test('a file whose parsing takes longer than the time for one file is named', () => {
  // How far the parser comes in this time depends on the machine, so several times are tried.
  const file = js(rep(8000, (i) => `const a${i} = { b: [${i}, 'x'] };\n`) + GROWING['handlers in one file'](1).text);
  for (const fileMilliseconds of [1, 2, 3, 5, 8]) {
    const out = run(file, { fileMilliseconds });
    assert.ok(kept(out), `${fileMilliseconds} ms`);
  }
});

test('a time limit inside files that load each other names every file that was not read to its end', () => {
  const project = new Project([
    js("const b = require('./b');\nexports.x = b.x;\n"),
    js("exports.x = 1;\nif (process.env.LONG) {\n  exports.x = 2;\n  exports.x = require('./c').x;\n}\n", 'src/b.js'),
    js('exports.x = 3;\n', 'src/c.js'),
    js('exports.x = 4;\n', 'src/d.js'),
  ]);
  const analysis = new Analysis(project, { library: new Library(project), onSink() {}, onText() {} });
  for (const file of ['src/a.js', 'src/b.js']) analysis.module(file);
  const get = project.files.get.bind(project.files);
  project.files.get = (file) => {
    while (file === 'src/c.js'); // a parser that does not come to its end
    return get(file);
  };
  const key = Symbol.for('node-pg-defense.limits-test');
  globalThis[key] = () => analysis.load('src/a.js');
  try {
    assert.throws(() => new vm.Script("globalThis[Symbol.for('node-pg-defense.limits-test')]()").runInThisContext({ timeout: 100 }), { code: 'ERR_SCRIPT_EXECUTION_TIMEOUT' });
  } finally {
    delete globalThis[key];
  }
  analysis.recover();
  assert.deepEqual([...analysis.problems].sort(), ['src/a.js', 'src/b.js', 'src/c.js'].map((file) => [file, 'stopped_at_limit']));
  assert.deepEqual([analysis.frame, analysis.journal, analysis.facts, analysis.depth, analysis.open], [null, null, null, 0, null]);
  // The next file is read as usual.
  analysis.load('src/d.js');
  assert.equal(analysis.modules.get('src/d.js').state, 'done');
  assert.ok(!analysis.problems.has('src/d.js'));
});
