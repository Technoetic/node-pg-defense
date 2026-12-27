'use strict';
// The entries of the report that are made from the list of SQL places: the control of a place, the text of a
// warning, and which older findings the list makes unnecessary.
const assert = require('node:assert/strict');
const test = require('node:test');
const { CALL_SHAPE_MESSAGES, MSG_ESCAPING: ESCAPING } = require('../lib/js-scan.cjs');
const { UNFIXED_TEXT } = require('../lib/refactor.cjs');
const { REPLACED, buildSqlSites, markAutomaticEdits, placeNote, siteGroups, siteLine, siteWarnings } = require('../lib/site-findings.cjs');
const { APP, MANIFEST } = require('./fixtures/sql-sites/read.cjs');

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

test('a helper that runs most statements is named once', () => {
  const { sqlSites } = build(
    js('db.js', "const pool = new (require('pg').Pool)();", 'exports.run = (text) => pool.query(text);'),
    js('a.js', "const app = require('express')();", "const { run } = require('./db');", ...['a', 'b', 'c'].map((k) => `app.get('/${k}', (req) => run('SELECT * FROM t WHERE a = ' + req.query.${k}));`)),
  );
  const groups = siteGroups(sqlSites, plain);
  assert.equal(groups.usualCall, 'db.js:2');
  assert.deepEqual(groups.first[0].lines, ['a', 'b', 'c'].map((k, i) => `a.js:${i + 3}  req.query.${k} -> a condition`));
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

test('an automatic edit covers a place when it binds every value of the call', () => {
  const site = (line, runs) => ({ file: 'a.js', line, endLine: line, level: 'first', value: 'v', source: null, place: 'a condition', reason: 'comes from the request', note: null, runs, automaticEdit: false });
  const marks = (sites, candidates) => {
    const sqlSites = { sites };
    markAutomaticEdits(sqlSites, candidates);
    return sites.map((s) => s.automaticEdit);
  };
  const at = (line, file = 'a.js') => ({ file, line });
  const edit = (line, values, alone = true) => ({ file: 'a.js', line, values, alone });
  assert.deepEqual(marks([site(3, at(3)), site(4, at(3)), site(9, at(9))], [edit(3, 2)]), [true, true, false]);
  assert.deepEqual(marks([site(3, at(3)), site(4, at(3))], [edit(3, 1)]), [false, false], 'more places than values');
  assert.deepEqual(marks([site(3, at(3))], [edit(3, 1, false)]), [false], 'another call stands on the same line');
  assert.deepEqual(marks([{ ...site(3, at(3)), place: 'ORDER BY' }], [edit(3, 1)]), [false], 'a name cannot be bound');
  assert.deepEqual(marks([site(3, at(3)), { ...site(4, at(3)), file: 'b.js' }], [edit(3, 2)]), [false, false], 'a part comes from another file');
  assert.deepEqual(marks([site(3, null)], [edit(3, 1)]), [false], 'the call was not found');
  assert.deepEqual(marks([site(3, at(3, 'b.js'))], [edit(3, 1)]), [false], 'the text runs in another file');
  assert.deepEqual(marks([site(3, at(3))], []), [false]);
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
