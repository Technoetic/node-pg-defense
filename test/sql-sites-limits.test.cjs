'use strict';
// Inputs that grow past the limits of the analysis. A limit may cost the exact answer, but it never makes a
// place disappear: the place stays 'first' or 'check', or problems names the file.
const assert = require('node:assert/strict');
const test = require('node:test');
const { listSqlSites } = require('../lib/sql-sites.cjs');
const { APP, MANIFEST } = require('./fixtures/sql-sites/read.cjs');

const rep = (n, f) => Array.from({ length: n }, (_, i) => f(i)).join('');
const js = (text, path = 'src/a.js') => ({ path, text });
const run = (files, options) => listSqlSites([MANIFEST, ...[files].flat()], options);
const route = (body) => js(`${APP}\napp.get('/x', async (req, res) => {\n${body}\n});\n`);
const levels = (out) => out.sites.map((s) => s.level);
// The value of the request is in the list as something to look at, or the report says that the file was not read.
const kept = (out, file = 'src/a.js') => levels(out).some((level) => level !== 'low') || out.problems.some((p) => p.file === file);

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
  'items of a list': (n) => route('const o = [' + rep(n, (i) => `'k${i}',`) + "req.query.a]; await pool.query('SELECT ' + o.join(','));"),
  'objects in a list': (n) => route('const o = [' + rep(n, (i) => `{ a: 'k${i}' },`) + "{ a: req.query.a }]; await pool.query('SELECT ' + o.map((x) => x.a).join(','));"),
  'objects inside each other': (n) => route('const o = ' + '{ a: '.repeat(n) + 'req.query.a' + ' }'.repeat(n) + "; await pool.query('SELECT ' + JSON.stringify(o));"),
  'pushes': (n) => route('const w = [];\n' + rep(n, (i) => `w.push('a${i} = 1');\n`) + "w.push(req.query.a); await pool.query('SELECT ' + w.join(' AND '));"),
  'doubled text': (n) => route('let q = req.query.a;\n' + rep(n, () => 'q = q + q;\n') + "await pool.query('SELECT ' + q);"),
  'doubled list': (n) => route('let a = [req.query.a];\n' + rep(n, () => 'a = [...a, ...a];\n') + "await pool.query('SELECT ' + a.join(','));"),
  'functions behind each other': (n) => js(`${APP}\n` + rep(n, (i) => `function f${i}(a) { return f${i + 1}(a); }\n`) + `function f${n}(a) { return a; }\napp.get('/x', (req) => pool.query('SELECT ' + f0(req.query.a)));\n`),
  'functions down to the call': (n) => js(`${APP}\n` + rep(n, (i) => `function f${i}(a) { return f${i + 1}(a); }\n`) + `function f${n}(a) { return pool.query('SELECT ' + a); }\napp.get('/x', (req) => f0(req.query.a));\n`),
  'classes behind each other': (n) => js(`${APP}\nclass C0 { run(a) { return pool.query('SELECT ' + a); } }\n` + rep(n, (i) => `class C${i + 1} extends C${i} {}\n`) + `app.get('/x', (req) => new C${n}().run(req.query.a));\n`),
  'closures around closures': (n) => route('let f = (x) => x;\n' + rep(n, () => 'f = ((g) => (x) => g(x))(f);\n') + "await pool.query('SELECT ' + f(req.query.a));"),
  'callers of one helper': (n) => js(`${APP}\nfunction g(a) { return pool.query('SELECT ' + a); }\n` + rep(n, (i) => `app.get('/x${i}', () => g('a${i}'));\n`) + "app.get('/x', (req) => g(req.query.a));\n"),
  'checks in front': (n) => route(rep(n, (i) => `if (!/^\\w+$/.test(req.query.a${i})) return;\n`) + "await pool.query('SELECT ' + req.query.a);"),
  'text in front': (n) => route(`await pool.query('SELECT ${'x '.repeat(n)}' + req.query.a);`),
  'comments in front': (n) => js(`/* ${'comment '.repeat(n)} */\n` + route("await pool.query('SELECT ' + req.query.a);").text),
  'handlers in one file': (n) => js(`${APP}\n` + rep(n, (i) => `app.get('/x${i}', async (req, res) => { await pool.query('SELECT $1', [req.query.a]); });\n`) + "app.get('/x', (req) => pool.query('SELECT ' + req.query.a));\n"),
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
const SIZES = { 'nested loops': [1, 8, 65], 'open conditions': [1, 26, 130, 420] };
for (const [name, make] of Object.entries(GROWING)) {
  test(`a place does not disappear behind many ${name}`, () => {
    for (const n of SIZES[name] ?? [1, 12, 26, 65, 130, 420, 1100]) {
      const out = run(make(n));
      assert.ok(kept(out), `${n}: ${JSON.stringify([out.sites, out.problems])}`);
      if (n === 1) assert.ok(levels(out).includes('first') && !out.problems.length, 'the small input is read completely');
    }
  });
}

test('the steps grow no faster than the input', () => {
  for (const name of ['conditions with else', 'parts with a number', 'pushes', 'cases of a switch', 'callers of one helper', 'checks in front', 'handlers in one file', 'keys of an object', 'replacements']) {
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

// What is wrong today, with what is right.
test('not right yet: SQL behind the first 400,000 characters of a file', { todo: true }, () => {
  const out = run(js(`const data = [\n${rep(40_000, (i) => `  'item ${i}',\n`)}];\n${APP}\napp.get('/x', (req) => pool.query('SELECT ' + req.query.a));\n`));
  assert.ok(kept(out));
});
test('not right yet: a file whose parsing takes longer than the time for one file', { todo: true }, () => {
  // How far the parser comes in this time depends on the machine, so several times are tried.
  const file = js(rep(8000, (i) => `const a${i} = { b: [${i}, 'x'] };\n`) + GROWING['handlers in one file'](1).text);
  for (const fileMilliseconds of [1, 2, 3, 5, 8]) {
    const out = run(file, { fileMilliseconds });
    assert.ok(kept(out), `${fileMilliseconds} ms`);
  }
});
