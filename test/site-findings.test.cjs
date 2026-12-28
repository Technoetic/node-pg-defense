'use strict';
// The entries of the report that are made from the list of SQL places: the control of a place, the text of a
// warning, and which older findings the list makes unnecessary.
const assert = require('node:assert/strict');
const test = require('node:test');
const { CALL_SHAPE_MESSAGES, MSG_ESCAPING: ESCAPING } = require('../lib/js-scan.cjs');
const { UNFIXED_TEXT, analyzeSource } = require('../lib/refactor.cjs');
const { REPLACED, buildSqlSites, editLine, placeNote, siteGroups, siteLine, siteWarnings } = require('../lib/site-findings.cjs');
const { APP, MANIFEST } = require('./fixtures/sql-sites/read.cjs');
const { testLinear } = require('./linear-time.test.cjs');

const plain = (text) => String(text);
const js = (file, ...lines) => ({ path: file, text: lines.join('\n') + '\n' });
const handler = (...lines) => js('a.js', APP, "app.get('/', async (req, res) => {", ...lines, '});');
const build = (...files) => buildSqlSites([MANIFEST, ...files]);
const [RAW] = [...REPLACED];

test('the texts that the list replaces are the ones of the scanners', () => {
  // A copy of a text would miss the next change of the scanner, and the finding would stand beside the list.
  assert.deepEqual([...REPLACED].sort(), [...Object.values(UNFIXED_TEXT), ...CALL_SHAPE_MESSAGES].sort());
  assert.ok([...REPLACED, ESCAPING].every((message) => typeof message === 'string' && message.length > 20));
  assert.equal(REPLACED.has(ESCAPING), false);
});

test('the control of each kind of place', () => {
  const places = [
    // Values can be bound.
    ['`SELECT * FROM t WHERE a = ${v}`', '01', 'a condition'],
    ["`SELECT * FROM t WHERE a = '${v}'`", '01', 'a value between quotes'],
    ["`SELECT * FROM t WHERE a LIKE '%${v}%'`", '01', 'a LIKE pattern between quotes'],
    ["`SELECT * FROM t WHERE a > now() - INTERVAL '${v} days'`", '01', 'an interval between quotes'],
    ['`INSERT INTO t (a) VALUES (${v})`', '01', 'a VALUES list'],
    ['`UPDATE t SET a = ${v}`', '01', 'a SET list'],
    ['`SELECT * FROM t LIMIT ${v}`', '01', 'LIMIT'],
    ['`SELECT * FROM t OFFSET ${v}`', '01', 'OFFSET'],
    // A list can be bound as one array.
    ['`SELECT * FROM t WHERE a IN (${v})`', '11', 'an IN list'],
    // Names cannot be bound.
    ['`SELECT * FROM t ORDER BY ${v}`', '10', 'ORDER BY'],
    ['`SELECT count(*) FROM t GROUP BY ${v}`', '10', 'GROUP BY'],
    ['`SELECT ${v} FROM t`', '10', 'a select list'],
    ['`SELECT * FROM ${v}`', '10', 'a table or schema name'],
    ['`SELECT * FROM "${v}"`', '10', 'a quoted name'],
    ['`SELECT * FROM t WHERE ${v} = 1`', '10', 'a column name in a condition'],
    ['`UPDATE t SET ${v} = 1`', '10', 'a column name in a SET list'],
    ['`INSERT INTO t (a) VALUES (1) ON CONFLICT (${v}) DO NOTHING`', '10', 'a column name'],
    // An operator cannot be bound either.
    ['`SELECT * FROM t WHERE a ${v} 1`', '10', 'an operator in a condition'],
    // Everything else is a part of the statement itself.
    ['v', '06', 'the whole statement'],
    ['`SELECT * FROM t WHERE ${v}`', '06', 'a whole condition'],
    ['`${v} FROM t`', '06', 'the start of the statement'],
    ['`/* ${v} */ SELECT 1`', '06', 'a comment'],
  ];
  const { sqlSites } = build(handler('  const v = req.query.v;', ...places.map(([text]) => `  await pool.query(${text});`)));
  assert.equal(sqlSites.schema, 'node-pg-defense/sql-sites/v1');
  assert.deepEqual(sqlSites.sites.map((s) => [s.line, s.control, s.place]), places.map(([, control, place], i) => [i + 4, control, place]));
  assert.deepEqual(sqlSites.counts, { first: places.length, check: 0, low: 0 });
  assert.deepEqual(sqlSites.calls, { found: places.length, withFixedText: 0 });
  assert.ok(sqlSites.sites.every((s) => s.automaticEdit === false && !('certain' in s)));
});

test('an argument of a database function belongs to the control of stored functions', () => {
  const sql = { path: 'f.sql', text: "CREATE FUNCTION find(p text) RETURNS SETOF t LANGUAGE plpgsql AS $$ BEGIN RETURN QUERY EXECUTE 'SELECT * FROM t ORDER BY ' || p; END $$;" };
  const { sqlSites } = build(sql, handler("  await pool.query('SELECT * FROM find($1)', [req.query.sort]);"));
  assert.deepEqual(sqlSites.sites.map((s) => [s.file, s.control]), [['a.js', '16']]);
  const [warning] = siteWarnings(sqlSites);
  assert.equal(warning.control, '16');
  assert.equal(warning.message, "req.query.sort comes from the request and is an argument of find(), which puts it into SQL text. Change the database function: quote names with format('%I') and pass values with EXECUTE ... USING.");
});

const mixed = () => build(handler(
  '  const { sort } = req.query;',
  '  await pool.query(`SELECT * FROM t LIMIT ${Number(req.query.n)}`);',
  '  await pool.query(`SELECT * FROM t WHERE a = ${req.session.a}`);',
  '  await pool.query(`SELECT * FROM t ORDER BY ${sort}`);',
  '  await pool.query(`SELECT * FROM t WHERE a = ${req.query.a}`);',
));

test('a warning is made for places to look at first only, and it carries the index of its place', () => {
  const { sqlSites } = mixed();
  assert.deepEqual(sqlSites.counts, { first: 2, check: 1, low: 1 });
  const warnings = siteWarnings(sqlSites);
  assert.deepEqual(warnings, [
    { file: 'a.js', control: '10', line: 6, message: 'sort (req.query.sort) comes from the request and enters the SQL text (ORDER BY). A name or a sort direction cannot be bound: take it from a fixed list in the code.', site: 0 },
    { file: 'a.js', control: '01', line: 7, message: 'req.query.a comes from the request and enters the SQL text (a condition). Bind the value: write $1 in the text and pass the value beside it.', site: 1 },
  ]);
  for (const w of warnings) assert.deepEqual([sqlSites.sites[w.site].file, sqlSites.sites[w.site].line], [w.file, w.line]);
});

test('the index stays right when an earlier place is edited automatically', () => {
  const { sqlSites } = mixed();
  sqlSites.sites[0].automaticEdit = true;
  assert.deepEqual(siteWarnings(sqlSites).map((w) => [w.site, w.line]), [[1, 7]]);
});

test('one line of the report for each level', () => {
  const { sqlSites } = mixed();
  assert.deepEqual(sqlSites.sites.map((s) => siteLine(s, plain)), [
    'a.js:6  sort (req.query.sort) -> ORDER BY',
    'a.js:7  req.query.a -> a condition',
    'a.js:5  req.session.a -> a condition; comes from the session or the request context',
    'a.js:4  Number(req.query.n) (req.query.n) -> LIMIT; is converted with Number()',
  ]);
});

test('the groups of the text report: what to do first, then the places to check, and nothing about the rest', () => {
  const { sqlSites } = mixed();
  const groups = siteGroups(sqlSites, plain);
  assert.deepEqual(groups.first.map((g) => [g.title.slice(0, 4), g.lines.length]), [['[01]', 1], ['[10]', 1]]);
  assert.deepEqual(groups.check, ['a.js:5  req.session.a -> a condition; comes from the session or the request context']);
  assert.equal(groups.usualCall, null);
});

test('a helper that runs most statements is named once, and a place that runs its own text says so', () => {
  const { sqlSites } = build(
    js('db.js', "const pool = new (require('pg').Pool)();", 'exports.run = (text) => pool.query(text);', 'exports.pool = pool;'),
    js('a.js', "const app = require('express')();", "const { run, pool } = require('./db');", ...['a', 'b', 'c'].map((k) => `app.get('/${k}', (req) => run('SELECT * FROM t WHERE a = ' + req.query.${k}));`), "app.get('/d', (req) => pool.query('SELECT * FROM t WHERE a = ' + req.query.d));"),
  );
  const groups = siteGroups(sqlSites, plain);
  assert.equal(groups.usualCall, 'db.js:2');
  assert.deepEqual(groups.first[0].lines, [...['a', 'b', 'c'].map((k, i) => `a.js:${i + 3}  req.query.${k} -> a condition`), 'a.js:6  req.query.d -> a condition; runs here']);
  assert.equal(siteLine(sqlSites.sites[3], plain), 'a.js:6  req.query.d -> a condition');
  assert.equal(siteLine(sqlSites.sites[0], plain), 'a.js:3  req.query.a -> a condition; runs in db.js:2');
  assert.equal(placeNote(sqlSites.sites[0]), ' (runs in db.js:2)');
});

test('a check that does not help is explained at the place', () => {
  const { sqlSites } = build(handler("  if (!/^\\d+/.test(req.query.a)) return res.end();", '  await pool.query(`SELECT * FROM t WHERE a = ${req.query.a}`);'));
  assert.equal(sqlSites.sites[0].level, 'first');
  assert.match(sqlSites.sites[0].note, /has no end anchor/);
  assert.ok(siteLine(sqlSites.sites[0], plain).endsWith(sqlSites.sites[0].note));
});

test('an older finding goes only where the list has read the call', () => {
  const { sqlSites, covers, replaces } = build(
    handler("  await pool.query('SELECT 1 FROM t WHERE a = ' + req.query.a);", "  await pool.query('SELECT 1');", '  await other(req.query.a);'),
    js('b.js', "const q = 'SELECT 1 FROM t' +;"),
    js('test/a.test.js', 'pool.query(text);'),
    js('c.js', "exports.quoted = (s) => s.replace(/'/g, `''`);"),
  );
  assert.equal(sqlSites.complete, false);
  assert.equal(sqlSites.finished, true);
  assert.deepEqual(sqlSites.files.notAnalysed, [{ file: 'b.js', reason: 'not_parsed' }]);
  assert.deepEqual(sqlSites.files.leftOutAsTests, ['test/a.test.js']);
  for (const message of REPLACED) {
    assert.deepEqual([1, 2, 3, 4, 5, 6].filter((line) => replaces(message, 'a.js', line)), [3, 4], 'the two calls that were read, one with a place and one without');
    assert.equal(replaces(message, 'b.js', 1), false, 'a file that was not read keeps its findings');
    assert.equal(replaces(message, 'test/a.test.js', 1), true, 'a test is left out, and the report says so');
  }
  assert.deepEqual(['a.js', 'b.js', 'test/a.test.js'].map((file) => replaces(ESCAPING, file, 5)), [true, false, true]);
  assert.equal(replaces(ESCAPING, 'c.js', 1), false, 'a file without SQL text was not analysed');
  assert.deepEqual(['a.js', 'b.js'].map(covers), [true, false]);
  assert.equal(replaces('Another finding.', 'a.js', 3), false);
});

test('nothing is replaced when the analysis used up its steps', () => {
  const file = handler("  await pool.query('SELECT 1 FROM t WHERE a = ' + req.query.a);");
  const { sqlSites, covers, replaces } = buildSqlSites([MANIFEST, file], { limits: { steps: 5 } });
  assert.equal(sqlSites.finished, false);
  assert.equal(covers('a.js'), false);
  assert.equal(replaces(RAW, 'a.js', 3), false);
  assert.equal(replaces(ESCAPING, 'a.js', 3), false);
});

const POOL = ["const { Pool } = require('pg');", 'const pool = new Pool();', "const app = require('express')();"];
// The list after the edits that the codemod plans for these files, or for the ones that are chosen.
function marked(files, chosen = () => true) {
  const { sqlSites, markAutomaticEdits } = build(...files);
  const edits = files.filter((f) => chosen(f.path)).flatMap(({ path, text }) => analyzeSource(text, path).edits.map((e) => [{ file: path, line: e.line }, e.call]));
  markAutomaticEdits(new Map(edits));
  assert.deepEqual(sqlSites.sites.map((s) => s.level), sqlSites.sites.map((s) => s.level).sort((a, b) => 'first check low'.indexOf(a) - 'first check low'.indexOf(b)));
  return [edits.length, ...sqlSites.sites.map((s) => `${s.automaticEdit ? 'edit' : 'open'} ${s.level} ${s.file}:${s.line} ${s.value} -> ${s.place}`)];
}

test('an automatic edit covers the places of its own call and nothing else', () => {
  const at = (...lines) => js('a.js', ...POOL, "app.get('/', async (req, res) => {", ...lines, '});');
  const NAME = "await pool.query(`SELECT a FROM t WHERE a = '${name}'`);";
  assert.deepEqual(marked([at("await pool.query(`SELECT a FROM t WHERE a = '${req.query.a}' AND b = '${req.query.b}'`);")]), [1, 'edit first a.js:5 req.query.a -> a value between quotes', 'edit first a.js:5 req.query.b -> a value between quotes']);
  assert.deepEqual(marked([at('const name = req.query.a;', NAME, "await pool.query(`SELECT a FROM t WHERE a = '${name}' LIMIT 1`);")]), [1, 'edit first a.js:6 name -> a value between quotes', 'open first a.js:7 name -> a value between quotes']);
  // The text of the value closes the quotes itself: this is a name, and binding it changes what the statement does.
  assert.deepEqual(marked([at("const name = `x' ORDER BY ${req.query.a}`;", NAME)]), [1, 'open first a.js:5 req.query.a -> ORDER BY']);
  // No call was found that runs this text.
  assert.deepEqual(marked([at('const name = req.query.a;', NAME, "res.locals.text = `SELECT a FROM t WHERE a = '${name}'`;")]), [1, 'edit first a.js:6 name -> a value between quotes', 'open check a.js:7 name -> a value between quotes']);
  // The same text in another file ends its call at the same position there.
  const [a, b] = ['a.js', 'b.js'].map((file) => ({ ...at('const name = req.query.a;', NAME), path: file }));
  assert.deepEqual(marked([a, b], (file) => file === 'b.js'), [1, 'open first a.js:6 name -> a value between quotes', 'edit first b.js:6 name -> a value between quotes']);
  assert.deepEqual(marked([a], () => false), [0, 'open first a.js:6 name -> a value between quotes']);
});

test('a value that enters two statements is judged for each of them', () => {
  const both = (other, ...callers) => js('a.js', ...POOL, `const f = (v) => Promise.all([pool.query(\`SELECT a FROM t WHERE a = '\${v}'\`), ${other}]);`, ...callers);
  const ORDER = 'pool.query(`SELECT a FROM t ORDER BY ${v}`)';
  assert.deepEqual(marked([both(ORDER, "app.get('/', (req) => f(req.query.a));")]), [1, 'edit first a.js:4 v -> a value between quotes', 'open first a.js:4 v -> ORDER BY']);
  assert.deepEqual(marked([both('/^[a-z]+$/.test(v) && ' + ORDER, "app.get('/', (req) => f(req.query.a));")]), [1, 'edit first a.js:4 v -> a value between quotes', 'open low a.js:4 v -> ORDER BY']);
  assert.deepEqual(marked([both(ORDER, "app.get('/', (req) => f(Number(req.query.a)));")]), [1, 'edit low a.js:4 v -> a value between quotes', 'open low a.js:4 v -> ORDER BY']);
  assert.deepEqual(marked([both(ORDER, 'exports.f = f;')]), [1, 'edit check a.js:4 v -> a value between quotes', 'open check a.js:4 v -> ORDER BY']);
  // What is left stands behind the other places to look at first.
  const more = "app.get('/b', (req) => pool.query(`SELECT a FROM t LIMIT ${req.query.n}`));";
  assert.deepEqual(marked([both('/^[a-z]+$/.test(v) && ' + ORDER, "app.get('/', (req) => f(req.query.a));", more)]), [1, 'edit first a.js:4 v -> a value between quotes', 'open first a.js:6 req.query.n -> LIMIT', 'open low a.js:4 v -> ORDER BY']);
  // The first statement has so many callers that not every finding is kept. The second one still has its entry.
  const callers = ['one', 'two'].flatMap((name) => Array.from({ length: 450 }, (_, i) => `app.get('/${name}/${i}', (req) => ${name}(req.session.k${i}));`));
  const crowded = js('a.js', ...POOL, 'const word = (v) => `${v} x`;', "const one = (v) => { const k = word(v); return pool.query(`SELECT a FROM t WHERE a = '${k}'`); };", 'const two = (v) => { const k = word(v); return pool.query(`SELECT a FROM t ORDER BY ${k}`); };', ...callers);
  assert.deepEqual(marked([crowded]), [1, 'edit check a.js:4 v -> a value between quotes', 'open check a.js:4 v -> ORDER BY']);
});

test('a statement keeps its own findings behind hundreds of callers of another one', () => {
  const [WORD, ONE, TWO] = ['const word = (v) => `${v} x`;', "const one = (v) => { const k = word(v); return pool.query(`SELECT a FROM t WHERE a = '${k}'`); };", 'const two = (v) => { const k = word(v); return pool.query(`SELECT a FROM t ORDER BY ${k}`); };'];
  // The levels of the two entries, and what stands at the call that apply can edit.
  const told = (one, ...callers) => {
    const { path, text } = js('a.js', ...POOL, WORD, one, TWO, ...callers);
    const { sqlSites, markAutomaticEdits } = build({ path, text });
    const [{ line, call }] = analyzeSource(text, path).edits;
    const candidate = { file: path, line };
    markAutomaticEdits(new Map([[candidate, call]]));
    const level = (edit) => sqlSites.sites.filter((s) => s.automaticEdit === edit).map((s) => s.level).join();
    return [level(true), level(false), / low: /.test(` ${editLine(candidate, plain)}`)];
  };
  const crowd = (call, name) => Array.from({ length: 450 }, (_, i) => call(name, i));
  // Handlers, and functions that nothing calls: their helpers run with unknown arguments before.
  for (const [call, open, converted] of [
    [(name, i, value) => `app.get('/${name}${i}', (req) => ${name}(${value ?? `req.session.k${i}`}));`, 'req.session.z', 'Number(req.query.n)'],
    [(name, i, value) => `exports.${name}${i} = () => ${name}(${value ?? `process.argv[${i}]`});`, 'process.argv[999]', 'Number(process.argv[2])'],
    [(name, i, value) => `exports.${name}${i} = (x) => ${name}(${value ?? 'x'});`, 'x', 'Number(x)'],
  ]) {
    assert.deepEqual(told(ONE, call('one', 'a', converted), ...crowd(call, 'two'), call('one', 'z', open)), ['check', 'check', false], open);
    assert.deepEqual(told(ONE, call('two', 'a', converted), ...crowd(call, 'one'), call('two', 'z', open)), ['check', 'check', false], open);
    // Every caller of the one converts its value: the many callers of the other one do not change that.
    assert.deepEqual(told(ONE, call('one', 'a', converted), ...crowd(call, 'two'), call('one', 'z', converted)), ['low', 'check', true], converted);
    assert.deepEqual(told(ONE, call('two', 'a', converted), ...crowd(call, 'one'), call('two', 'z', converted)), ['check', 'low', false], converted);
    if (open !== 'req.session.z') continue;
    // One call has the value at two kinds of place. A text without a quote is harmless at the first one only.
    const both = "const one = (v) => { const k = word(v); const m = `x' ORDER BY ${k}`; return pool.query(`SELECT a FROM t WHERE a = '${k}' AND b = '${m}'`); };";
    const checked = "/^[^']*$/.test(req.session.a) ? req.session.a : ''";
    assert.deepEqual(told(both, call('one', 'a', checked), ...crowd(call, 'two')), ['low', 'check', false]);
    assert.deepEqual(told(both, call('one', 'a', checked), ...crowd(call, 'two'), call('one', 'z', open)), ['check', 'check', false]);
  }
});

test('the two entries of a divided place name their own calls and the way there', () => {
  const [ONE, TWO] = ["await pool.query(`SELECT a FROM t WHERE a = '${k}'`);", "await many(`SELECT a FROM u WHERE a = '${k}'`);"];
  const entries = (...calls) => {
    const { path, text } = js('a.js', ...POOL, 'const word = (v) => `${v} x`;', 'const many = (text) => pool.query(text);', "app.get('/', async (req) => {", 'const k = word(req.query.k);', ...calls, '});');
    const { sqlSites, markAutomaticEdits } = build({ path, text });
    markAutomaticEdits(new Map(analyzeSource(text, path).edits.map((e) => [{ file: path, line: e.line }, e.call])));
    return sqlSites.sites.filter((s) => s.line === 4).map((s) => [s.automaticEdit, s.runs.line, s.via]);
  };
  const [bound, other] = [[true, 8, ['a.js:6']], [false, 5, ['a.js:9', 'a.js:6']]];
  assert.deepEqual(entries(ONE, TWO), [bound, other]);
  // They are the entries that each call has when the other one is not there.
  assert.deepEqual(entries(ONE, ''), [bound]);
  assert.deepEqual(entries('', TWO), [other]);
});

testLinear('many calls that share their values are marked in step with their number', 4000, (size, measure) => {
  const values = Array.from({ length: 60 }, (_, i) => `if (process.argv[${i}]) k = word(process.env.A${i});`);
  const { path, text } = js('a.js', ...POOL, 'const word = (v) => `${v} x`;', 'let k = 1;', ...values, ...Array(size).fill("pool.query(`SELECT a FROM t WHERE a = '${k}'`);"));
  const { sqlSites, markAutomaticEdits } = build({ path, text });
  const edits = new Map(analyzeSource(text, path).edits.map((e) => [{ file: path, line: e.line }, e.call]));
  measure('marking the calls', () => markAutomaticEdits(edits));
  assert.equal(edits.size, size);
  assert.deepEqual(sqlSites.sites.map((s) => [s.line, s.value, s.automaticEdit]), [[4, 'v', true]]);
});

test('a place at the call of a helper takes the place of the older warning about that call', () => {
  const db = js('db.js', "const { Pool } = require('pg');", 'const pool = new Pool();', 'exports.query = (text, values) => pool.query(text, values);');
  const list = js('list.js', "const db = require('./db');", 'exports.list = (sort) => db.query(`SELECT a FROM t ORDER BY ${sort}`);', 'exports.one = (id) => db.query(`SELECT 1`);');
  const { sqlSites, replaces } = build(db, list);
  assert.deepEqual(sqlSites.sites.map((s) => [s.file, s.line, s.level]), [['list.js', 2, 'check']]);
  assert.equal(replaces(RAW, 'list.js', 2), true);
  assert.equal(replaces(ESCAPING, 'list.js', 2), true);
  // Nothing in the list speaks for a line without a place or a call that it has read.
  assert.equal(replaces(RAW, 'list.js', 1), false);
  assert.equal(replaces('another warning', 'list.js', 2), false);
});
