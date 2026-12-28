'use strict';
// The list of the places where SQL text is built: which places of small packages are in it, and with which
// level. The packages stand in test/fixtures/sql-sites, each with what is right for it.
const assert = require('node:assert/strict');
const test = require('node:test');
const { listSqlSites } = require('../lib/sql-sites.cjs');
const T = require('../lib/sites/text-safety.cjs');
const { EMPTY } = require('../lib/sites/values.cjs');
const { APP, MANIFEST, readPackages, placesIn } = require('./fixtures/sql-sites/read.cjs');

const js = (path, ...lines) => ({ path, text: lines.join('\n') + '\n' });
const run = (...files) => listSqlSites([MANIFEST, ...files]);

function hasPlaces({ files, expected }) {
  const out = listSqlSites(files);
  assert.deepEqual(placesIn(out), expected);
  assert.deepEqual(out.problems, []);
  assert.equal(out.stats.complete, true);
}

for (const group of ['modules', 'checks', 'places', 'flow', 'shapes', 'state', 'middlewares', 'entries', 'graphql', 'validators', 'ways']) {
  test(`places of the packages in ${group}.txt`, async (t) => {
    for (const one of readPackages(group)) await t.test(one.name, () => hasPlaces(one));
  });
}

// The list is wrong for these packages today. They hold what is right.
const OPEN = readPackages('open');
test('packages whose places are not right yet', async (t) => {
  for (const one of OPEN) await t.test(one.name, { todo: true }, () => hasPlaces(one));
});

// § is the name of a table that was read back from a table of the app. Where a table or a schema is named it is to be
// checked, everywhere else to be looked at first.
const NAMED_TABLE = [
  'SELECT * FROM § WHERE a = 1',
  'SELECT * FROM a, § b',
  'SELECT * FROM a x JOIN b y ON x.id = y.id, § z',
  'SELECT * FROM a AS x (id), §',
  'SELECT * FROM (§ a CROSS JOIN b)',
  'SELECT * FROM (SELECT * FROM a ORDER BY b) x JOIN § y ON true',
  'DELETE FROM a t USING § s WHERE t.id = s.id',
  'DELETE FROM ONLY a USING b, § c WHERE a.id = c.id',
  'MERGE INTO a t USING § s ON t.id = s.id WHEN MATCHED THEN DELETE',
  'CREATE TABLE p (LIKE § INCLUDING ALL)',
  'CREATE TABLE p (id int, LIKE §)',
  'CREATE TABLE p (id int) INHERITS (a, §)',
  'ALTER TABLE p ATTACH PARTITION § DEFAULT',
  'ALTER TABLE p DETACH PARTITION § CONCURRENTLY',
  'ALTER TABLE p NO INHERIT §',
  'ALTER TABLE p RENAME TO §',
  'ALTER TABLE p RENAME TO old_§',
  'ALTER TABLE p SET SCHEMA §',
  'VACUUM FULL §',
  'VACUUM (FULL, ANALYZE) a, §',
  'ANALYZE VERBOSE §',
  'LOCK § IN EXCLUSIVE MODE',
  'CLUSTER VERBOSE §',
  'REINDEX TABLE CONCURRENTLY §',
  'REFRESH MATERIALIZED VIEW CONCURRENTLY §',
  'CREATE OR REPLACE TRIGGER t BEFORE INSERT OR UPDATE OF a, b ON § FOR EACH ROW EXECUTE FUNCTION f()',
  'CREATE CONSTRAINT TRIGGER t AFTER INSERT ON § FOR EACH ROW EXECUTE FUNCTION f()',
  'DROP POLICY p ON §',
  'GRANT SELECT ON a, § TO reader',
  'DROP TABLE IF EXISTS a, § CASCADE',
  'DROP SCHEMA IF EXISTS a, § CASCADE',
  'TRUNCATE ONLY a, §',
  'COPY § (a, b) FROM STDIN',
  'SET LOCAL search_path = a, §',
  'ALTER ROLE r SET search_path TO §',
  'ALTER DATABASE d SET search_path = §, public',
  'CREATE TABLE a AS SELECT * FROM b ORDER BY c; ANALYZE §',
  'SELECT * FROM a ORDER BY b LIMIT 1; SET search_path TO §',
  'SELECT f(§.a)',
  'CREATE INDEX ON § (a)',
  'ALTER SEQUENCE §_id_seq RESTART WITH 1',
  'ALTER TABLE a ADD CONSTRAINT §_key UNIQUE (b)',
  'CREATE TRIGGER §_audit AFTER INSERT ON a FOR EACH ROW EXECUTE FUNCTION f()',
  'DROP POLICY IF EXISTS §_own ON a',
];
const NAMED_OTHERWISE = [
  'SELECT a, § FROM t',
  'SELECT DISTINCT ON (a) b, § FROM t',
  'SELECT * FROM f(a, §)',
  'SELECT * FROM t WHERE a LIKE §',
  'SELECT * FROM t WHERE a = \'§\'',
  'SELECT * FROM t WHERE a IS NOT DISTINCT FROM §',
  'SELECT * FROM a JOIN b USING (§)',
  'SELECT * FROM a, b GROUP BY a, §',
  'SELECT * FROM a ORDER BY b, §',
  'SELECT * FROM a ORDER BY b; SELECT * FROM a ORDER BY §',
  'DELETE FROM a USING b JOIN c USING (§) WHERE true',
  'DELETE FROM a USING b WHERE a.id = §',
  'INSERT INTO t (a, §) VALUES (1, 2)',
  'INSERT INTO t SELECT a FROM b ON CONFLICT (a) DO UPDATE SET c = 1, d = §',
  'UPDATE tenant SET search_path = §',
  'UPDATE tenant SET a = 1, search_path = §',
  'CREATE TABLE t (a int, § text)',
  'CREATE INDEX i ON t USING § (a)',
  'CREATE INDEX i ON t (a, §)',
  'CREATE POLICY p ON t TO §',
  'ALTER TABLE t RENAME COLUMN a TO §',
  'ALTER TABLE t ALTER COLUMN a TYPE int USING §',
  'ALTER ROLE r SET role TO §',
  'GRANT SELECT (a, §) ON t TO reader',
  'GRANT SELECT ON t TO §',
  'COPY t (a, §) FROM STDIN',
  'VACUUM t (a, §)',
  'CLUSTER t USING §',
  'LOCK TABLE a IN § MODE',
];

test('the name of a table that was read back is known where a table or a schema is named', () => {
  const levels = (list) => {
    const { sites } = run(js('a.js', APP, "app.get('/', async (req) => {", "  const { rows: [r] } = await pool.query('SELECT table_name FROM source WHERE id = $1', [req.query.id]);", ...list.map((sql) => `  await pool.query(\`${sql.replace('§', '${r.table_name}')}\`);`), '});'));
    return list.map((sql, i) => `${sites.filter((s) => s.line === i + 4).map((s) => s.level)} ${sql}`);
  };
  assert.deepEqual(levels(NAMED_TABLE), NAMED_TABLE.map((sql) => `check ${sql}`));
  assert.deepEqual(levels(NAMED_OTHERWISE), NAMED_OTHERWISE.map((sql) => `first ${sql}`));
});

test('the name of a table that a database function gets stays to be checked when the function names a table with it everywhere', () => {
  const make = (name, ...lines) => `CREATE FUNCTION ${name}(n text) RETURNS void LANGUAGE plpgsql AS $$ BEGIN ${lines.join('; ')}; END $$;`;
  const functions = {
    path: 'functions.sql',
    text: [
      make('clear_it', "EXECUTE 'TRUNCATE ' || n"),
      make('clear_later', 'PERFORM clear_it(n)'),
      make('sort_by', "EXECUTE 'SELECT * FROM t ORDER BY ' || n"),
      make('do_both', "EXECUTE 'TRUNCATE ' || n", "EXECUTE 'SELECT * FROM t ORDER BY ' || n"),
      make('do_both_later', 'PERFORM clear_it(n)', 'PERFORM sort_by(n)'),
      make('clear_and_sort', "EXECUTE 'TRUNCATE ' || n", 'PERFORM sort_by(n)'),
      make('last', 'PERFORM clear_and_sort(n)'),
    ].join('\n'),
  };
  const names = [...functions.text.matchAll(/FUNCTION (\w+)/g)].map((m) => m[1]);
  const call = (value) => {
    const { sites } = run(functions, js('a.js', APP, "app.get('/', async (req) => {", "  const { rows: [r] } = await pool.query('SELECT table_name FROM source WHERE id = $1', [req.query.id]);", ...names.map((name) => `  await pool.query('SELECT ${name}($1)', [${value}]);`), '});'));
    return names.map((name, i) => `${sites.filter((s) => s.file === 'a.js' && s.line === i + 4).map((s) => s.level)} ${name}`);
  };
  assert.deepEqual(call('r.table_name'), ['check clear_it', 'check clear_later', 'first sort_by', 'first do_both', 'first do_both_later', 'first clear_and_sort', 'first last']);
  assert.deepEqual(call('req.query.n'), names.map((name) => `first ${name}`));
});

// § is the place, ¤ another value that the text was put together with.
const PLACES = {
  'a condition': [
    'SELECT * FROM t WHERE a = §',
    'SELECT * FROM t WHERE a = $§ AND b = 1',
    'SELECT * FROM t WHERE a BETWEEN § AND 5',
    'SELECT * FROM t WHERE a BETWEEN 1 AND §',
    'SELECT * FROM t WHERE a LIKE §',
    'SELECT * FROM t WHERE a IS NOT DISTINCT FROM §',
    'SELECT * FROM t WHERE lower(name) = lower(§)',
    'SELECT * FROM t WHERE similarity(name, §) > 0.3',
    'SELECT * FROM t WHERE st_contains(§, geom)',
    'SELECT * FROM t WHERE a = b + §',
    'SELECT * FROM t WHERE a + § > 5',
    'SELECT * FROM t WHERE a ->> § = $1',
    'SELECT * FROM t WHERE a IN (SELECT id FROM u WHERE b = §)',
    'SELECT * FROM t WHERE a = CASE WHEN b = 1 THEN § ELSE 2 END',
    ' AND a = §',
    'SELECT a FROM t GROUP BY a HAVING count(*) > §',
    'DELETE FROM t WHERE id = §;',
    'SELECT 1 WHERE a = ? AND b = §',
    "SELECT 1 WHERE a > now() - interval '1 day' AND b = §",
    "SELECT 1 WHERE a > now() - §",
  ],
  'a column name in a condition': [
    'SELECT * FROM t WHERE § = $1',
    'SELECT * FROM t WHERE § ¤ ¤',
    'SELECT * FROM t WHERE § ¤ $1',
    'SELECT * FROM t WHERE a BETWEEN 1 AND 2 AND § = 3',
    'SELECT * FROM t WHERE § LIKE $1',
    'SELECT * FROM t WHERE § IS NULL',
    'SELECT * FROM t WHERE NOT § = 1',
    'SELECT * FROM t WHERE lower(§) = $1',
    'SELECT * FROM t WHERE t.§ = 1',
    'SELECT * FROM t WHERE §.id = u.id',
    'SELECT * FROM t JOIN u ON u.id = §.id',
    'SELECT * FROM t WHERE a::§ = 1',
    'SELECT * FROM t WHERE a = 1 OR § = 2',
    'SELECT * FROM t WHERE prefix_§ = 1',
    'SELECT * FROM t WHERE §_id = 1',
    'SELECT * FROM t WHERE (a, §) = (1, 2)',
    ' AND § = $1',
    'SELECT a FROM t GROUP BY a HAVING § > 1',
    'SELECT 1 WHERE a =? AND § = 1',
  ],
  'an operator in a condition': [
    'SELECT * FROM t WHERE a § $1',
    'SELECT * FROM t WHERE a§$1',
    'SELECT * FROM t WHERE a = 1 § b = 2',
    "SELECT * FROM t WHERE a = 'x' § b = 'y'",
    "SELECT * FROM t WHERE a = 'x'§b = 'y'",
    'SELECT * FROM t WHERE ¤ § ¤',
    'SELECT * FROM t WHERE a IS §',
    'SELECT 1 WHERE a = :a AND b §  :b',
    'SELECT 1 WHERE a = @a AND b § @b',
    'SELECT 1 WHERE a NOT § $1',
  ],
  'a whole condition': [
    'SELECT * FROM t WHERE §',
    'SELECT * FROM t WHERE § ORDER BY a',
    'SELECT * FROM t WHERE (§) AND a = 1',
    'SELECT * FROM t WHERE a = 1 §',
    'SELECT * FROM t WHERE a = 1§ ORDER BY a',
    'SELECT * FROM t WHERE a = $1§',
    'SELECT * FROM t WHERE § ¤',
    'SELECT * FROM t JOIN u ON §',
    'SELECT * FROM t WHERE a = 1 AND §',
    'SELECT * FROM t WHERE EXISTS (§)',
    'SELECT * FROM t WHERE a = CASE WHEN § THEN 1 ELSE 2 END',
  ],
  'a select list': [
    'SELECT * FROM t WHERE a = (SELECT § FROM u)',
    'SELECT * FROM t WHERE a IN (SELECT § FROM u)',
    'INSERT INTO t (a) VALUES (1) RETURNING §',
  ],
  'an IN list': [
    'SELECT * FROM t WHERE a IN (§)',
    'SELECT * FROM t WHERE a = ANY(§)',
  ],
  'a column name in a SET list': [
    'UPDATE t SET § = $1 WHERE id = $2',
    'UPDATE t SET a = 1, § = 2',
    'INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET § = 1',
  ],
  'a SET list': [
    'UPDATE t SET a = §',
    'UPDATE t SET a = f(1, §)',
    'UPDATE t SET § WHERE id = 1',
    'UPDATE t SET n = n + § WHERE id = 1',
  ],
  'a column name': [
    'INSERT INTO t SELECT 1 ON CONFLICT (§) DO NOTHING',
    'CREATE INDEX i ON t (§)',
    'INSERT INTO t (a) VALUES (1) ON CONFLICT (§) DO NOTHING',
  ],
  'a VALUES list': [
    'INSERT INTO t (a, b) VALUES (1, §)',
  ],
  'a table or schema name': [
    'SELECT * FROM §',
    'DROP TABLE IF EXISTS §',
    'CREATE SCHEMA IF NOT EXISTS §',
    'CREATE TABLE IF NOT EXISTS §.t (id int)',
  ],
};
test('the text on both sides of a place says whether a value, a name, an operator or a condition stands there', () => {
  for (const [name, texts] of Object.entries(PLACES)) {
    for (const text of texts) {
      const [before, behind] = text.split('§');
      const next = T.following([behind.replaceAll('¤', '\0')], 0);
      assert.equal(T.placeName({ ...T.advance(T.startState(), before.replaceAll('¤', 'x')), next }), name, text);
    }
  }
});

// Every text of these characters that has at most six of them.
const SIGNS = [''];
for (let i = 0; SIGNS[i].length < 6; i++) for (const c of '5-a') SIGNS.push(SIGNS[i] + c);
const signsIn = (texts) => ({ dash: texts.some((t) => t.includes('--')), lastDash: texts.some((t) => t.endsWith('-')), single: !texts.some((t) => /-.*-/.test(t)) });

test('two minus signs side by side: what is said about a pattern is what its matches show', () => {
  const patterns = [
    '^[\\d-]+$', '^[a-z\\d-]*$', '^-*\\d+$', '^(\\d|-)+$', '^\\d*-?-?\\d*$', '^(-\\d?)+$', '^\\d+-{2}\\d$', '^(5-|-5)+$', '^(?:(5-)|(-5)){2}$', '^-(5|-)$', '^5(-a?)*$',
    '^-?\\d+$', '^[-+]?\\d*$', '^\\d-\\d-\\d$', '^\\d+(-\\d+)*$', '^(-?\\d+a?)+$', '^(\\d-?)+$', '^5(-[5a]+)*$', '^(-|5)$', '^[^-]+$', '^(5|a)-?$', '^(?:-5|a)-?5$', '^5(?:5|-(?=5))*$', '^5(?:5|-(?!-))*$',
    '^(?:5|-(?!5))+$', '^(?:5|-(?=[5-]))*5$', '^(?:5|-(?!--))+$', '^(?:5|-(?!$|-))+$', '^(?:5|-(?!-)(?!$))+$', '^(?:5|-a?(?=5))+$', '^5-(?!-)5$',
    '^(?:5|(?<!-)-)+$', '^(?:5|(?<=5)-)+$', '^-(?:5|(?<=-)-)+$', '^(?:5|(?<!5)-)+$',
    // The whole text is searched for two signs, or only a part of it.
    '^(?!.*--)[5-]+$', '^(?!.*-{2})[5-]+$', '^(?!.*--.*)[5-]*$', '^(?!.*(?:--|55))[5-]+$', '^(?!a|.*--)[5-]+$', '^(?!.*--)[5-]+$|^-5$',
    '^(?!--)[5-]+$', '^(?!5*--)[5-]+$', '^(?!.+--)[5-]+$', '^(?!.*---)[5-]+$', '^(?![^a]*--)[5a-]+$', '^(?=.*--)[5-]+$', '^(?!.*--)[5-]+$|^[5-]+a$',
    // A look-ahead that refuses less than the characters in it say.
    '^-*(?!\\b)$', '^[^5]-(?!^5?)$', '^[5-]{2,}(?!(?!\\B|$))$', '^(?:5|-(?!\\b-))+5$', '^(?:5|-(?!-(?=a)))+$',
  ];
  for (const source of patterns) {
    const { dash, lastDash, single } = T.describePattern(source).match;
    assert.deepEqual({ dash, lastDash, single }, signsIn(SIGNS.filter((t) => new RegExp(source).test(t))), source);
  }
  // Look-aheads in look-aheads are read once each.
  const started = Date.now();
  assert.equal(T.describePattern(`^${'-(?='.repeat(50)}5${')'.repeat(50)}$`).match.dash, false);
  assert.ok(Date.now() - started < 1_000);
});

test('two minus signs side by side: a part that a pattern finds, and a text in which it finds nothing', () => {
  // More of the text can stand behind the part, and a look-ahead reads it.
  for (const source of ['-?5+', '-(?=[5a])|5', '-(?=5)', '-5?(?=a)', '-+(?=5)', '5(?=-)', '5-(?!-)', '-(?!5)a?', '(?<!-)-', '(?:5|(?<!-)-)+', '(?:5-)+', '(?:-5)+', '[5-]+', '--', '-?', '5*']) {
    const { dash, lastDash, single } = T.matchedPart(source, 'g');
    const found = SIGNS.flatMap((t) => t.match(new RegExp(source, 'g')) ?? []);
    assert.deepEqual({ dash, lastDash, single }, signsIn(found), source);
  }
  for (const [source, flags = ''] of [['--'], ['--', 'g'], ['-{2,}'], ['-'], ['-+'], ['-[-]'], ['--?-?'], ['5|--'], ['--|5-'], ['.*--.*'],
    ['--', 'y'], ['---'], ['-{3}'], ['--5'], ['^--'], ['--$'], ['--(?=5)'], ['(?<!5)--'], ['\\b--'], ['a|5']]) {
    const left = SIGNS.filter((t) => !new RegExp(source, flags).test(t));
    assert.equal(T.describePattern(source, flags).none?.dash ?? true, signsIn(left).dash, `${source} ${flags}`);
  }
});

test('a character is gone when a pattern finds it wherever it stands, not when it looks at what stands around it', () => {
  const chars = "'\\x5A#";
  const texts = [''];
  for (let i = 0; texts[i].length < 4; i++) for (const c of chars) texts.push(texts[i] + c);
  const inNone = (list) => [...chars].filter((c) => !list.some((t) => t.includes(c)));
  const saidOf = (mask) => [...chars].filter((c) => !T.has(mask, c));
  // What is said about a text without a match, and about a text from which all matches were taken.
  for (const [source, flags] of [["'", ''], ["['\\\\]", ''], ["'|\\\\", ''], ["(')", ''], ["(?:'|\\\\)", ''], ["'+", ''], ['[^x5]', ''], ['\\W', ''],
    ['\\p{P}', 'u'], ["[\\p{P}x]", 'u'], ['\\P{L}', 'u'], ['[^\\p{L}]', 'u'], ['[^\\p{L}\\p{N}]', 'u'], ['\\p{Lu}', 'u'], ['\\p{Emoji}', 'u'], ['[^\\p{Emoji}]', 'u'], ['\\p{Script=Hangul}', 'u'], ['\\p{P}', '']]) {
    const said = T.describePattern(source, flags).none;
    assert.deepEqual(said ? saidOf(said.mask) : [], inNone(texts.filter((t) => !new RegExp(source, flags).test(t))), `${source} ${flags}`);
    assert.deepEqual(saidOf(T.ALL & ~(T.removedByReplace(source, `${flags}g`) ?? 0n)), inNone(texts.map((t) => t.replace(new RegExp(source, `${flags}g`), ''))), `${source} ${flags}g`);
  }
  // \' is not found here, and it ends a text between quotes.
  for (const source of ["(?<!\\\\)'", "(?:(?<!\\\\)')", "(?<!\\\\)(?:')", "'(?=5)", "(?:')(?=5)", "'(?!5)", "(?=')'(?=x)", "\\b'", "'\\B", "'{2}", "'x", "^'", "'$"]) {
    assert.ok(texts.some((t) => t.includes("'") && !new RegExp(source).test(t)), source);
    assert.deepEqual([T.describePattern(source).none, T.removedByReplace(source, 'g')], [null, null], source);
  }
  // Names that Node.js does not know say nothing, inside [^...] as well.
  assert.deepEqual([T.describePattern('\\p{Nothing}', 'u').none, T.removedByReplace('[^\\p{Nothing}]', 'gu'), T.describePattern('^[^\\p{Nothing}]+$', 'u').match.mask], [null, null, T.ALL]);
});

test('the name of a place is found fast in a crafted text', () => {
  const tail = 'SELECT 1 WHERE a = (b ON INDEX ('.repeat(40).slice(-400);
  const started = Date.now();
  for (let i = 0; i < 20_000; i++) T.placeName({ quote: null, tail, next: '((('.repeat(26) });
  // Versions of a text that hold nothing but versions of a text.
  let parts = ['a'];
  for (let i = 0; i < 40; i++) parts = [{ alt: [[], parts, parts] }, { alt: [[], []] }];
  for (let i = 0; i < 2_000; i++) assert.ok(T.following(parts, 0).length <= 80);
  assert.ok(Date.now() - started < 5_000);
});

test('a place says where the value comes from and which call runs the text', () => {
  const { sites } = run(
    js('src/db.js', "const pool = new (require('pg').Pool)();", 'exports.run = (text) =>', '  pool.query(text);'),
    js('src/a.js', "const app = require('express')();", "const { run } = require('./db');", "app.get('/', (req) => {", '  const { sort } = req.query;', '  return run(`SELECT *', '    FROM t ORDER BY ${sort}`);', '});'),
  );
  assert.equal(sites.length, 1);
  const { via, runs, ...site } = sites[0];
  assert.deepEqual(site, {
    file: 'src/a.js', line: 6, endLine: 6, level: 'first', value: 'sort', source: 'req.query.sort', origin: 'request', place: 'ORDER BY',
    reason: 'comes from the request', note: null, through: null, kind: 'statement', certain: true,
  });
  assert.deepEqual([runs.file, runs.line], ['src/db.js', 3]);
  // The calls on the way, the nearest first.
  assert.equal(via[0], 'src/a.js:5');
});

test('a place to check names the function that was not read', () => {
  const { sites } = run(js('a.js', APP, "const { clean } = require('some-cleaner');", "app.get('/', (req) => pool.query('SELECT * FROM t WHERE a = ' + clean(req.query.a)));"));
  assert.deepEqual(sites.map((s) => [s.level, s.origin, s.through]), [['check', 'request', 'clean()']]);
});

test('the reason of a declared type names the type and says that nothing checks it', () => {
  const { sites } = run(js('a.ts', "import { Pool } from 'pg';", 'const pool = new Pool();',
    "export const f = (n: number, k: 'a' | 'b', b: boolean, d: Date, s = 10) => pool.query(`SELECT * FROM t WHERE a = ${n} AND b = ${k} AND c = ${b} AND d = ${d} AND e = ${s}`);"));
  const declared = (what) => `is declared as ${what}, but a declaration is not checked at run time`;
  assert.deepEqual(sites.map((s) => [s.value, s.level, s.reason]), [
    ['n', 'check', declared('a number')],
    ['k', 'check', declared('a fixed list of values')],
    ['b', 'check', declared('a boolean')],
    ['d', 'check', declared('a Date')],
    ['s', 'check', 'is a parameter, and no caller was found'], // a default value is no declaration
  ]);
});

test('the reason of a parameter does not say where its callers are', () => {
  // The caller stands in this package, but an object that Apollo Server hands on hides it.
  const books = js('books.js', 'exports.Books = class {', '  constructor(pool) { this.pool = pool; }',
    '  byGenre(genre) { return this.pool.query(`SELECT * FROM books ORDER BY ${genre}`); }', '};');
  const app = (resolver, context) => js('app.js', "const { ApolloServer } = require('@apollo/server');", "const { startStandaloneServer } = require('@apollo/server/standalone');",
    "const { Books } = require('./books');", "const pool = new (require('pg').Pool)();", 'const books = new Books(pool);',
    `const server = new ApolloServer({ typeDefs: 'type Query { books(genre: String): [String] }', resolvers: { Query: { books: ${resolver} } } });`, `startStandaloneServer(server, { context: async () => (${context}) });`);
  const list = (...given) => run(books, app(...given)).sites.map((s) => [s.level, s.file, s.reason]);
  assert.deepEqual(list('(_, { genre }, context) => context.books.byGenre(genre)', '{ books }'), [['check', 'books.js', 'is a parameter, and no caller was found']]);
  assert.deepEqual(list('(_, { genre }) => books.byGenre(genre)', '{}'), [['first', 'books.js', 'comes from the request']]);
});

test('the note of a value that can hold a comment sign says whether it cuts something off', () => {
  const notes = (check, behind) => run(js('a.js', APP, "app.get('/:id', async (req, res) => {", `  const { id } = req.params;`, `  ${check}`, '  await pool.query(`SELECT * FROM t WHERE a = ${id}' + behind + '`);', '});')).sites.map((s) => [s.level, s.note]);
  const test = 'if (!/^[0-9-]+$/.test(id)) return res.end();';
  assert.deepEqual(notes(test, ' AND b = 1'), [['first', 'must match /^[0-9-]+$/, but the value can hold a comment sign (--)']]);
  assert.deepEqual(notes(test, ''), [['check', 'must match /^[0-9-]+$/, but the value can hold a comment sign (--), though nothing stands behind it on this line']]);
});

test('the note of a value that a chain of express-validator has not checked says why', () => {
  const notes = (...lines) => run(js('a.js', "const { query, body, validationResult } = require('express-validator');", APP, "const sort = query('sort').isIn(['name', 'price']);",
    "app.post('/', async (req, res) => {", ...lines, '});')).sites.map((s) => [s.level, s.note]);
  const behind = ['if (!validationResult(req).isEmpty()) return res.status(400).end();', 'await pool.query(`SELECT * FROM t ORDER BY ${req.query.sort}`);'];
  const waits = 'the promise of run() is not awaited, so its check has not looked at the value yet';
  const partly = 'run() stands under a condition, and the analysis does not know whether this value can get here without the check';
  assert.deepEqual(notes('sort.run(req);', ...behind), [['first', waits]]);
  assert.deepEqual(notes('if (req.query.view) sort.run(req);', ...behind), [['first', waits]]);
  for (const line of ['if (req.query.view) await sort.run(req);', 'req.query.view && await sort.run(req);', "await (req.query.view ? sort : query('id').isInt()).run(req);",
    'const list = []; if (req.query.view) list.push(sort); await Promise.all(list.map((c) => c.run(req)));']) assert.deepEqual(notes(line, ...behind), [['check', partly]], line);
  assert.deepEqual(notes("if (req.query.view) await body('id').toInt().run(req);", 'await pool.query(`SELECT * FROM t WHERE id = ${req.body.id}`);'),
    [['check', 'run() stands under a condition, and the analysis does not know whether this value can get here without the conversion']]);
  // Another check decides as before, and its reason is the one that is shown.
  assert.deepEqual(notes('if (req.query.view) await sort.run(req);', "if (!/^[a-z]+$/.test(req.query.sort)) return res.end();", ...behind).map(([level]) => level), ['low']);
});

test('a comment sign in a part of a statement that a library completes, and in an argument of a database function', () => {
  const clean = "req.query.a.replace(/[^\\d.-]/g, '')";
  const list = (...files) => run(...files).sites.map((s) => [s.level, s.file, s.value]);
  assert.deepEqual(list(js('a.js', "const app = require('express')();", "const knex = require('knex')({ client: 'pg' });", `app.get('/', async (req, res) => res.json(await knex('t').whereRaw('a = ' + ${clean}).where({ owner: 7 })));`)), [['first', 'a.js', 'req.query.a.replace(...)']]);
  const body = (behind) => ({ path: 'f.sql', text: `CREATE FUNCTION f(p text) RETURNS SETOF t LANGUAGE plpgsql AS $$\nBEGIN\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ' || regexp_replace(p, '[^0-9.-]', '', 'g')${behind};\nEND $$;` });
  const call = (value) => js('a.js', APP, `app.get('/', async (req, res) => res.json(await pool.query('SELECT * FROM f($1)', [${value}])));`);
  assert.deepEqual(list(body(" || ' AND b = 1'"), call('req.query.a')), [['first', 'a.js', 'req.query.a']]);
  assert.deepEqual(list(body(''), call('req.query.a')), [['check', 'f.sql', 'p']]);
  const open = { path: 'f.sql', text: "CREATE FUNCTION f(p text) RETURNS SETOF t LANGUAGE plpgsql AS $$\nBEGIN\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ' || p || ' AND b = 1';\nEND $$;" };
  assert.deepEqual(list(open, call(clean)), [['first', 'a.js', 'req.query.a.replace(...)']]);
  assert.deepEqual(list(open, call('Number(req.query.a)')).map(([level]) => level), ['low', 'low']);
  // Characters that are joined again.
  const joined = (chars) => `[...req.query.a].filter((c) => '${chars}'.includes(c)).join('')`;
  assert.deepEqual(list(open, call(joined('0123456789-'))), [['first', 'a.js', '[...].filter(function).join("")']]);
  assert.deepEqual(list(open, call(joined('0123456789'))).map(([level]) => level), ['low', 'low']);
});

test('the note of a call says why an argument that the database function cleans or checks is in the list', () => {
  const notes = (body, value = 'req.query.a') => run({ path: 'f.sql', text: `CREATE FUNCTION f(p text) RETURNS SETOF t LANGUAGE plpgsql AS $$\nBEGIN\n${body.join('\n')}\nEND $$;` },
    js('a.js', APP, `app.get('/', async (req, res) => res.json(await pool.query('SELECT * FROM f($1)', [${value}])));`)).sites.map((s) => [s.level, s.file, s.note]);
  const query = (value) => ` RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ' || ${value} || ' AND b = 1';`;
  const clean = "regexp_replace(p, '[^0-9.-]', '', 'g')";
  const puts = 'the database function f puts this argument into SQL text';
  const holds = 'the value can hold a comment sign (--)';
  assert.deepEqual(notes([query(clean)]), [['first', 'a.js', `${puts} (f.sql:3); there it has the dangerous characters removed, but ${holds}`]]);
  assert.deepEqual(notes([" IF p !~ '^[0-9-]+$' THEN RETURN; END IF;", query('p')]), [['first', 'a.js', `${puts} (f.sql:4); there it is checked with a pattern, but ${holds}`]]);
  // One reason for two places is said once. Where one of them takes the value as it comes, no check is named.
  assert.deepEqual(notes([query(clean), query(clean)]), [['first', 'a.js', `${puts} (f.sql:3, 4); there it has the dangerous characters removed, but ${holds}`]]);
  for (const two of [[query(clean), query('p')], [query('p'), query(clean)], [query('p'), query('p')]]) assert.deepEqual(notes(two), [['first', 'a.js', `${puts} (f.sql:3, 4)`]]);
  assert.deepEqual(notes([query("regexp_replace(p, '[^0-9]', '', 'g')")]), [['low', 'f.sql', null]]);
  // What JavaScript did to the value stands in front of it.
  assert.deepEqual(notes([query('p')], "req.query.a.replace(/[^\\d.-]/g, '')"), [['first', 'a.js', `after replace() ${holds}; ${puts} (f.sql:3)`]]);
  assert.deepEqual(notes([query(clean)], 'Number(req.query.a)'), [['low', 'a.js', `${puts} (f.sql:3)`], ['low', 'f.sql', null]]);
});

test('a tag that is used often keeps the place of every template', () => {
  // Enough work in the tag for its result to be kept, and templates that differ in nothing but their place.
  const tag = js('sql.js', 'const tidy = (s) => s.split("\\n").map((l) => l.trim()).filter(Boolean).join(" ");',
    'exports.sql = (strings, ...values) => {', '  const kept = [];', '  for (const v of values) if (v !== undefined && v !== null) kept.push(v);',
    '  for (const s of strings) if (tidy(s).includes(";")) throw new Error("one statement");', '  return String.raw(strings, ...values);', '};');
  const routes = Array.from({ length: 6 }, (_, i) => `app.get('/${i}', (req) => pool.query(sql\`SELECT * FROM t ORDER BY \${req.query.sort}\`));`);
  const { sites } = run(tag, js('a.js', APP, "const { sql } = require('./sql');", ...routes));
  assert.deepEqual(sites.map((s) => [s.file, s.line, s.level, s.value]), routes.map((_, i) => ['a.js', i + 3, 'first', 'req.query.sort']));
});

test('a schema that is given to a package that was not read', () => {
  const list = (route) => run(js('a.js', APP, "const { z } = require('zod');", "const Joi = require('joi');", "const tools = require('some-tools');", route)).sites.map((s) => s.level);
  const behind = (check) => list("app.get('/', " + check + ', async (req) => pool.query(`SELECT * FROM t ORDER BY ${req.query.sort}`));');
  const names = "z.object({ sort: z.enum(['name', 'price']) })";
  // The package may refuse the request or only write a line about it.
  for (const check of [`tools.validateRequest({ query: ${names} })`, `tools(${names}, 'query')`, `tools.guard(z.object({ query: ${names}.partial(), body: z.object({}) }))`,
    "tools.create().query(Joi.object({ sort: Joi.valid('name', 'price') }))", "tools.validate({ query: { sort: Joi.string().valid('name', 'price') } })"]) assert.deepEqual(behind(check), ['check'], check);
  // It says nothing about the value, or it is about another part of the request.
  for (const check of ['tools.validateRequest({ query: z.object({ sort: z.string().min(1) }) })', `tools.validateRequest({ body: ${names} })`, `tools(${names}, 'body')`,
    'tools.guard(z.object({ query: z.object({ page: z.coerce.number() }) }))', 'tools.limit({ max: 100 })']) assert.deepEqual(behind(check), ['first'], check);
  // The schema of the rows of a database call.
  assert.deepEqual(list("app.get('/', async (req) => tools.query(`SELECT * FROM t ORDER BY ${req.query.sort}`, z.object({ id: z.number() })));"), ['first']);
});

// The pipe that the documentation of Nest shows. For some types it lets every value through.
test('a pipe that a package of Nest wrote itself', () => {
  const pipe = (end, start = 'if (!metatype || !this.toValidate(metatype)) return value;') => js('src/dto.pipe.ts', "import { PipeTransform, Injectable, ArgumentMetadata, BadRequestException } from '@nestjs/common';",
    "import { validate } from 'class-validator';", "import { plainToInstance } from 'class-transformer';", '@Injectable()', 'export class DtoPipe implements PipeTransform<any> {', '  async transform(value: any, { metatype }: ArgumentMetadata) {', '    ' + start,
    '    const object = plainToInstance(metatype, value);', '    const errors = await validate(object);', `    if (errors.length > 0) ${end}`, '    return value;', '  }', '  private toValidate(metatype: Function): boolean { return ![String, Boolean, Number, Array, Object].includes(metatype as any); }', '}');
  const levels = (check, ...pipeParts) => run(pipe(...pipeParts), js('src/items.controller.ts', "import { Controller, Get, Query } from '@nestjs/common';", "import { IsIn, IsString } from 'class-validator';", "import { Pool } from 'pg';", "import { DtoPipe } from './dto.pipe';",
    `class ListDto { ${check} sort: string; }`, "@Controller('items')", 'export class ItemsController {', '  private pool = new Pool();', '  @Get()', '  async list(@Query(new DtoPipe()) query: ListDto) { return (await this.pool.query(`SELECT * FROM t ORDER BY ${query.sort}`)).rows; }', '}')).sites.map((s) => s.level);
  const refuses = "throw new BadRequestException('Validation failed');";
  assert.deepEqual(levels("@IsIn(['name', 'price'])", refuses), ['check']);
  assert.deepEqual(levels("@IsIn(['name', 'price'])", refuses, ''), ['low']);
  assert.deepEqual(levels('@IsString()', refuses), ['first']);
  assert.deepEqual(levels("@IsIn(['name', 'price'])", 'console.warn(errors);'), ['first']);
  // This list is shared by all values.
  assert.equal(EMPTY.length, 0);
});

test('a check that the package adds to express-validator', () => {
  const list = (check) => run(js('a.js', APP, "const { ExpressValidator } = require('express-validator');", "const own = new ExpressValidator({ isKnownColumn: (v) => ['name'].includes(v) });", `app.get('/', ${check}, async (req) => {`,
    '  if (!own.validationResult(req).isEmpty()) return;', '  pool.query(`SELECT * FROM t ORDER BY ${req.query.sort}`);', '});')).sites.map((s) => s.level);
  assert.deepEqual(list("own.query('sort').isKnownColumn()"), ['check']);
  assert.deepEqual(list("own.query('sort').isIn(['name'])"), ['low']);
  assert.deepEqual(list("own.query('sort').notEmpty()"), ['first']);
});

test('text that is composed and not seen in a call stays in the list', () => {
  const { sites } = run(js('a.js', "exports.text = (name) => `SELECT * FROM t WHERE name = '${name}'`;"));
  assert.deepEqual(placesIn({ sites }), [['a.js', 1, 'check', 'name', 'a value between quotes']]);
  assert.equal(sites[0].runs, null);
  assert.match(sites[0].note, /was not found/);
});

// The data model of a Cube server: there CUBE is an alias that the server fills in.
test('the names of cubes are no values when the package runs a Cube server', () => {
  const model = (...lines) => js('schema/orders.js', "cube('Orders', {", ...lines, '});');
  const alias = model("  joins: { Users: { relationship: 'belongsTo', sql: `SELECT 1 FROM t WHERE ${CUBE}.user_id = ${Users}.id AND ${CUBE.a} = ${Users.b}` } },", '  dimensions: { a: { sql: (CUBE) => `(SELECT a FROM t WHERE ${CUBE}.a = t.a)` } },');
  const users = js('schema/users.js', "cube(`Users`, { sql: 'SELECT * FROM users' });");
  const context = model("  sql: `SELECT * FROM t WHERE org = '${COMPILE_CONTEXT.securityContext.org}'`,");
  const server = { path: 'package.json', text: JSON.stringify({ name: 'x', dependencies: { '@cubejs-backend/server': '1.8.45', pg: '8.23.1' } }) };
  assert.deepEqual(listSqlSites([server, alias, users]).sites, []);
  assert.deepEqual(placesIn(listSqlSites([server, context])), [['schema/orders.js', 2, 'check', 'COMPILE_CONTEXT.securityContext.org', 'a value between quotes']]);
  // Without the server these are unknown names like all others, and a variable of the app is never an alias.
  assert.ok(run(alias, users).sites.some((s) => s.level === 'check'));
  const route = js('a.js', APP, "app.get('/', (req) => { const CUBE = req.query.cube; return pool.query('SELECT * FROM ' + CUBE); });");
  assert.deepEqual(placesIn(listSqlSites([server, route])), [['a.js', 2, 'first', 'CUBE', 'a table or schema name']]);
});

const RUNS = "CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE p; END $$;\n";
// name, SQL, the text of the calls and their values, places: [level, line, value]
const CALLS = [
  ['fixed text', RUNS, ["'SELECT f($1)', ['a']"], [['low', 1, 'p']]],
  ['a value of the request', RUNS, ["'SELECT f($1)', [req.query.a]"], [['first', 2, 'req.query.a']]],
  ['a value inside of other functions', RUNS, ['"SELECT * FROM f(lower(coalesce($2, \'x\')))", [1, req.query.a]'], [['first', 2, 'req.query.a']]],
  ['a value with a cast', RUNS, ["'SELECT f($1::int::text)', [req.query.a]", "'SELECT f($1::text)', [req.query.b]"], [['first', 3, 'req.query.b']]],
  ['a name with a schema, quotes and capital letters', RUNS, ["'SELECT public.F(p => $1)', [req.query.a]", `'SELECT "f"($1)', [req.query.b]`], [['first', 2, 'req.query.a'], ['first', 3, 'req.query.b']]],
  ['a line of a file with data', RUNS, ["'SELECT f($1)', [require('fs').readFileSync('list.csv', 'utf8')]"], [['check', 2, 'require("fs").readFileSync(...)']]],
  // What the call passes is not known: fixed text at another call says nothing about it.
  ['a column', RUNS, ["'SELECT f(u.name) FROM users u'", "'SELECT f($1)', ['a']"], [['check', 1, 'p']]],
  ['a call that does not end in the text that was read', RUNS, ["'SELECT f(' + inner(1), []"], [['check', 2, 'inner(1)'], ['check', 1, 'p']]],
  // These name the function and do not call it.
  ['definitions, grants and text', RUNS, ["'DROP FUNCTION IF EXISTS f(text)'", "'GRANT EXECUTE ON FUNCTION f(text) TO app'", `"SELECT 'f(1)' AS a -- f(2)"`], [['check', 1, 'p']]],
  ['the version for another type', RUNS + 'CREATE FUNCTION f(p int, q int) RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1; END $$;', ["'SELECT f($1, $2)', [req.query.a, req.query.b]"], [['check', 1, 'p']]],
  ['another function that passes a stored value on', RUNS + 'CREATE FUNCTION g() RETURNS void LANGUAGE sql AS $$ SELECT f(name) FROM users $$;', ["'SELECT f($1)', ['a']"], [['check', 1, 'p']]],
  ['a function around it, and a call with fixed text beside it', RUNS + 'CREATE FUNCTION g(q text) RETURNS void LANGUAGE sql AS $$ SELECT f(q) $$;', ["'SELECT f($1)', ['a']", "'SELECT g($1)', [req.query.a]"], [['first', 3, 'req.query.a'], ['check', 1, 'p']]],
  ['a function that calls itself', "CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE p; PERFORM f(p); END $$;\n", ["'SELECT f($1)', ['a']"], [['low', 1, 'p']]],
  ['a function around it', RUNS + 'CREATE FUNCTION g(n int, q text) RETURNS void LANGUAGE sql AS $$ SELECT f(q) $$;', ["'SELECT g(1, $1)', [req.query.a]"], [['first', 2, 'req.query.a'], ['check', 1, 'p']]],
];
test('the calls of a database function decide what its argument means', async (t) => {
  for (const [name, text, calls, expected] of CALLS) {
    await t.test(name, () => {
      const { sites } = run({ path: 'f.sql', text }, js('a.js', "const app = require('express')(); const pool = new (require('pg').Pool)(); app.get('/', async (req, res) => {", ...calls.map((c) => `  await pool.query(${c});`), '});'));
      assert.deepEqual(sites.map((s) => [s.level, s.line, s.value]), expected);
    });
  }
});

test('the note of a call names every line of the function that runs the argument', () => {
  const text = "CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$\nBEGIN\n  EXECUTE p;\n  EXECUTE 'SELECT ' || p;\nEND $$;\n";
  const { sites } = run({ path: 'f.sql', text }, js('a.js', APP, "app.get('/', (req) => pool.query('SELECT f($1)', [req.query.a]));"));
  assert.deepEqual(sites.map((s) => [s.file, s.line, s.level]), [['a.js', 2, 'first']]);
  assert.match(sites[0].note, /\(f\.sql:3, 4\)/);
});

// What stands behind a limit is not known, and never taken for fixed text.
test('calls of a database function in a very long text', () => {
  const places = (text, values) => run({ path: 'f.sql', text: RUNS }, js('a.js', APP, "app.get('/', (req) => {", `  pool.query('SELECT ${text}', ${values});`, "  pool.query('SELECT f($1)', ['a']);", '});')).sites.map((s) => [s.level, s.file, s.value]);
  assert.deepEqual(places(`${'1,'.repeat(100_001)} f($1)`, '[req.query.a]'), [['check', 'f.sql', 'p']]);
  assert.deepEqual(places('f('.repeat(100_000), '[]'), [['check', 'f.sql', 'p']]);
  assert.deepEqual(places(`f($2), ${'f($1), '.repeat(600)}1`, "['a', req.query.a]"), [['first', 'a.js', 'req.query.a']]);
  const started = Date.now();
  for (const text of ['a'.repeat(300_000), `f${' '.repeat(300_000)}`, 'f ( '.repeat(75_000)]) places(text, '[]');
  assert.ok(Date.now() - started < 4_000);
});

test('an argument that a database function puts into SQL text', () => {
  const sql = { path: 'db/find.sql', text: "CREATE FUNCTION find_items(p_id int, p_sort text) RETURNS SETOF items LANGUAGE plpgsql AS $$\nBEGIN\n  RETURN QUERY EXECUTE 'SELECT * FROM items ORDER BY ' || p_sort;\nEND $$;\n" };
  const call = (second) => run(sql, js('a.js', APP, "app.get('/', (req) => pool.query('SELECT * FROM find_items($1, $2)', [req.query.id, " + second + ']));'));
  const open = call('req.query.sort').sites;
  assert.deepEqual(placesIn({ sites: open }), [['a.js', 2, 'first', 'req.query.sort', 'an argument of find_items()']]);
  assert.match(open[0].note, /db\/find\.sql:3/);
  // Fixed text in every call: the place in the function is not open any more.
  assert.deepEqual(placesIn(call("'name'")), [['db/find.sql', 3, 'low', 'p_sort', 'ORDER BY']]);
  // Without a call nobody knows what the function gets.
  assert.deepEqual(placesIn(run(sql)), [['db/find.sql', 3, 'check', 'p_sort', 'ORDER BY']]);
});

test('a file that cannot be parsed is named, and the others are read', () => {
  const good = js('b.js', APP, "app.get('/', (req) => pool.query('SELECT ' + req.query.a));");
  const out = run(js('a.js', "const q = 'SELECT 1 FROM t' +;"), good);
  assert.deepEqual(out.problems, [{ file: 'a.js', reason: 'not_parsed' }]);
  assert.equal(out.stats.complete, false);
  assert.equal(out.stats.finished, true);
  assert.deepEqual(placesIn(out), [['b.js', 2, 'first', 'req.query.a', 'a select list']]);
});

test('files of tests are left out unless other code loads them', () => {
  const query = (path) => js(path, APP, "app.get('/', (req) => pool.query('SELECT ' + req.query.a));");
  const main = js('src/app.js', "require('./tests/routes');");
  const out = run(main, query('src/tests/routes.js'), query('test/db.test.js'), { path: 'test/setup.sql', text: 'SELECT 1;\n' });
  assert.deepEqual(out.stats.testFiles, ['test/db.test.js', 'test/setup.sql']);
  assert.deepEqual(out.sites.map((s) => s.file), ['src/tests/routes.js']);
  // What a loaded file loads belongs to the app as well.
  const chain = run(main, js('src/tests/routes.js', "require('./more');"), query('src/tests/more.js'));
  assert.deepEqual(chain.stats.testFiles, []);
  assert.deepEqual(chain.sites.map((s) => s.file), ['src/tests/more.js']);
  // A package that holds nothing but tests is read.
  assert.deepEqual(run(query('test/only.test.js')).sites.map((s) => s.file), ['test/only.test.js']);
});

test('calls with fixed text are counted and their lines are known as read', () => {
  const out = run(js('a.js', APP, "app.get('/', async (req) => {", "  await pool.query('SELECT * FROM t WHERE a = $1', [req.query.a]);", '  await pool.query(', '    `SELECT * FROM t ORDER BY ${req.query.b}`', '  );', '});'));
  assert.deepEqual([out.stats.calls, out.stats.fixedCalls], [2, 1]);
  // Of the texts in the list of a tag that is called as a function none may come from somewhere else.
  const tags = run(js('a.js', APP, "const { sql } = require('kysely');", "app.post('/', async (req) => {", '  const { parts, a } = req.body;', '  await sql(Object.assign(parts, { raw: parts }), 1).execute(pool);', "  await sql(['SELECT * FROM t ORDER BY ', a]).execute(pool);", "  await sql(['SELECT * FROM t WHERE a = ', ''], a).execute(pool);", '});'));
  assert.deepEqual([tags.stats.calls, tags.stats.fixedCalls], [3, 1]);
  assert.deepEqual([1, 2, 3, 4, 5, 6, 7].filter((line) => out.wasRead('a.js', line)), [3, 4, 5, 6]);
  assert.equal(out.wasRead('b.js', 3), false);
});

test('places to look at first stand in front, and then file and line decide', () => {
  const text = (path) => js(path, APP, "app.get('/', async (req) => {", '  await pool.query(`SELECT * FROM t LIMIT ${Number(req.query.n)}`);', '  await pool.query(`SELECT * FROM t WHERE a = ${req.session.a}`);', '  await pool.query(`SELECT * FROM t WHERE a = ${req.query.a}`);', '});');
  const { sites } = run(text('b.js'), text('a.js'));
  assert.deepEqual(sites.map((s) => `${s.level} ${s.file}:${s.line}`), ['first a.js:5', 'first b.js:5', 'check a.js:4', 'check b.js:4', 'low a.js:3', 'low b.js:3']);
});

test('input without a source file gives an empty list', () => {
  for (const files of [[], [MANIFEST], [{ path: 'README.md', text: 'SELECT * FROM t' }]]) {
    const out = listSqlSites(files);
    assert.deepEqual([out.sites, out.problems, out.stats.complete], [[], [], true]);
  }
});
