'use strict';

// What README.md, README.en.md, SECURITY.md and docs/scope.md say about the tool, held against runs of the tool.

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { runDefense, format } = require('../scripts/pg-defense.cjs');
const root = path.resolve(__dirname, '..');
const cli = path.join(root, 'scripts', 'pg-defense.cjs');
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');

// The text of a page from one line on, up to the next heading of that level.
function part(file, heading) {
  const text = read(file);
  const from = text.indexOf(`\n${heading}\n`);
  assert.ok(from >= 0, `${file} has no "${heading}"`);
  const below = text.slice(from + heading.length + 1);
  const level = heading.match(/^#+/)[0];
  const end = below.search(new RegExp(`\n${level} `));
  return end < 0 ? below : below.slice(0, end);
}

const manifest = (more = {}) => JSON.stringify({ name: 'app', dependencies: { pg: '8.23.1', express: '5.1.0' }, ...more });
function app(t, files) {
  const top = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'npd-documents-')));
  t.after(() => fs.rmSync(top, { recursive: true, force: true }));
  for (const [name, text] of Object.entries({ 'package.json': manifest(), ...files })) {
    const file = path.join(top, 'app', name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text);
  }
  return path.join(top, 'app');
}

const POOL = "const { Pool } = require('pg');\nconst pool = new Pool();\n";
const QUERY = "exports.find = (email) => pool.query(`SELECT id FROM people WHERE email = '${email}'`);\n";
const select = (rest) => `${POOL}exports.find = (email, req, a) => pool.query(\`${rest}\`);\n`;

test('the pages name the conditions of the automatic edit that the tool applies to a file', (t) => {
  const edited = {
    'plain.js': POOL + QUERY,
    'module.mjs': "import { Pool } from 'pg';\nconst pool = new Pool();\nexport const find = (email) => pool.query(`SELECT id FROM people WHERE email = '${email}'`);\n",
    'used.js': `${POOL}${QUERY}exports.take = () => pool.connect();\nexports.stop = () => pool.end();\n`,
    'options.js': POOL.replace('Pool()', "Pool({ connectionString: process.env.DATABASE_URL, max: 5, ssl: true, host: 'db' })") + QUERY,
    'client.js': (POOL + QUERY).replaceAll('Pool', 'Client'),
    'and.js': select("SELECT id FROM people AS p WHERE p.email = '${email}' AND p.city = '${req.params.id}'"),
  };
  const left = {
    'exported.js': `${POOL}${QUERY}module.exports.pool = pool;\n`,
    'on.js': `${POOL}${QUERY}pool.on('error', console.error);\n`,
    'passed.js': `${POOL}${QUERY}watch(pool);\n`,
    'other-file.js': "const { pool } = require('./exported');\n" + QUERY,
    'in-function.js': "const { Pool } = require('pg');\nexports.find = (email) => {\n  const pool = new Pool();\n  return pool.query(`SELECT id FROM people WHERE email = '${email}'`);\n};\n",
    'taken.js': `${POOL}exports.find = async (email) => {\n  const client = await pool.connect();\n  return client.query(\`SELECT id FROM people WHERE email = '\${email}'\`);\n};\n`,
    'ssl.js': POOL.replace('Pool()', 'Pool({ ssl: { rejectUnauthorized: true } })') + QUERY,
    'max-uses.js': POOL.replace('Pool()', 'Pool({ maxUses: 7500 })') + QUERY,
    'options-variable.js': POOL.replace('Pool()', 'Pool(options)') + QUERY,
    'replace.js': `${POOL}${QUERY}exports.word = (text) => text.replace('a', 'b');\n`,
    'escape.js': `${POOL}${QUERY}exports.escapeHtml = 1;\n`,
    'eval.js': `${POOL}${QUERY}eval('1');\n`,
    'again.js': `${POOL}${QUERY}exports.types = () => require('pg').types;\n`,
    'main.js': `${POOL}${QUERY}if (require.main === module) console.log(1);\n`,
    'types.js': "const pg = require('pg');\npg.types.setTypeParser(20, Number);\nconst pool = new pg.Pool();\n" + QUERY,
    'name.js': `${POOL}${QUERY}exports.take = (pool) => pool;\n`,
    'typed.ts': "import { Pool } from 'pg';\nconst pool = new Pool();\nexport const find = (email) => pool.query(`SELECT id FROM people WHERE email = '${email}'`);\n",
    'values.js': `${POOL}exports.find = (email) => pool.query(\`SELECT id FROM people WHERE email = '\${email}'\`, []);\n`,
    'object.js': `${POOL}exports.find = (email) => pool.query({ text: \`SELECT id FROM people WHERE email = '\${email}'\` });\n`,
    'joined.js': `${POOL}exports.find = (email) => pool.query("SELECT id FROM people WHERE email = '" + email + "'");\n`,
    'variable.js': `${POOL}exports.find = (email) => {\n  const text = \`SELECT id FROM people WHERE email = '\${email}'\`;\n  return pool.query(text);\n};\n`,
    'or.js': select("SELECT id FROM people WHERE email = '${email}' OR city = '${a}'"),
    'order.js': select("SELECT id FROM people WHERE email = '${email}' ORDER BY id"),
    'limit.js': select("SELECT id FROM people WHERE email = '${email}' LIMIT 1"),
    'join.js': select("SELECT p.id FROM people AS p JOIN towns AS t ON t.id = p.town WHERE p.email = '${email}'"),
    'like.js': select("SELECT id FROM people WHERE email LIKE '${email}'"),
    'greater.js': select("SELECT id FROM people WHERE email >= '${email}'"),
    'count.js': select("SELECT count(*) FROM people WHERE email = '${email}'"),
    'constant.js': select("SELECT id FROM people WHERE email = '${email}' AND active = true"),
    'update.js': select("UPDATE people SET seen = '${a}' WHERE email = '${email}'"),
    'delete.js': select("DELETE FROM people WHERE email = '${email}'"),
    'call.js': select("SELECT id FROM people WHERE email = '${email.trim()}'"),
    'index.js': select("SELECT id FROM people WHERE email = '${a[0]}'"),
    'optional.js': select("SELECT id FROM people WHERE email = '${a?.b}'"),
    'default.js': select("SELECT id FROM people WHERE email = '${email || a}'"),
    'inside.js': select("SELECT id FROM people WHERE email = 'x${email}'"),
  };
  const { candidates } = runDefense('check', app(t, { ...edited, ...left }));
  assert.deepEqual([...new Set(candidates.map((c) => c.file))].sort(), Object.keys(edited).sort());

  for (const [file, heading] of [['README.md', '## 자동으로 고치는 코드'], ['README.en.md', '## The automatic edit'], ['docs/scope.md', '## 자동으로 고치는 조건']]) {
    const text = part(file, heading);
    for (const word of ['`query`', '`connect`', '`end`', '`module.exports = pool`', '`pool.on(…)`', '`ssl: { … }`', '`maxUses`', '`escape`', '`AND`'])
      assert.ok(text.includes(word), `${file} does not name ${word}`);
  }
});

test('docs/scope.md names the conditions of the automatic edit that the tool applies to a package', (t) => {
  const lock = (entry) => JSON.stringify({ name: 'app', lockfileVersion: 3, packages: { 'node_modules/pg': entry } });
  const only = (field) => manifest({ dependencies: {}, [field]: { pg: '^8.0.0' } });
  const as = (pg) => manifest({ dependencies: { pg } });
  const cases = [
    [1, 'a range', { 'package.json': as('^8.0.0') }],
    [1, 'optionalDependencies', { 'package.json': only('optionalDependencies') }],
    [1, 'peerDependencies', { 'package.json': only('peerDependencies') }],
    [0, 'devDependencies', { 'package.json': only('devDependencies') }],
    [0, 'workspace:', { 'package.json': as('workspace:*') }],
    [0, 'catalog:', { 'package.json': as('catalog:') }],
    [0, 'a Git address', { 'package.json': as('github:brianc/node-postgres') }],
    [0, 'another package', { 'package.json': as('npm:other@1.0.0') }],
    [0, 'overrides', { 'package.json': manifest({ overrides: { pg: '8.0.0' } }) }],
    [0, 'resolutions', { 'package.json': manifest({ resolutions: { pg: '8.0.0' } }) }],
    [0, 'a lock file with a link', { 'package-lock.json': lock({ link: true, resolved: '../pg' }) }],
    [0, 'a lock file with a patch', { 'pnpm-lock.yaml': 'patchedDependencies:\n  pg@8.23.1: x\n' }],
    [0, 'package.json above', { '../package.json': '{}' }],
    [0, 'pnpm-workspace.yaml above', { '../pnpm-workspace.yaml': '' }],
    [0, 'an invisible character', { 'db.js': `${POOL}${QUERY}// a\u200bb\n` }],
  ];
  for (const [count, name, files] of cases)
    assert.equal(runDefense('check', app(t, { 'db.js': POOL + QUERY, ...files })).candidates.length, count, name);

  const text = part('docs/scope.md', '## 자동으로 고치는 조건');
  for (const word of ['optionalDependencies', 'peerDependencies', 'workspace:', 'catalog:', 'overrides', 'resolutions', 'pnpm-workspace.yaml'])
    assert.ok(text.includes(`\`${word}\``), word);
});

// "app.get" with a value of the request in ORDER BY: a warning wherever the file is read.
const ROUTE = "const { Pool } = require('pg');\nconst pool = new Pool();\nconst app = require('express')();\napp.get('/', (req) => pool.query(`SELECT id FROM t ORDER BY ${req.query.sort}`));\n";

test('a folder that is not read because of its name does not change the exit code, also when Git tracks it', (t) => {
  const names = ['build', 'out', 'target', 'vendor'];
  const check = (dir, ...options) => {
    for (const args of [['init', '--quiet'], ['add', '--all']]) assert.equal(spawnSync('git', ['-C', dir, ...args]).status, 0);
    return spawnSync(process.execPath, [cli, 'check', '--project', dir, ...options], { encoding: 'utf8' });
  };
  const left = app(t, { 'index.js': '', ...Object.fromEntries(names.map((name) => [`${name}/route.js`, ROUTE])) });
  const run = check(left, '--fail-on-incomplete', '--fail-on-warning', '--all');
  assert.equal(run.status, 0, run.stdout + run.stderr);
  for (const name of names) assert.match(run.stdout, new RegExp(`^not read ${name} \\[build_folder\\]`, 'm'));
  const short = format(runDefense('check', left));
  assert.match(short, /^Not read: 4 build or vendor folders \(build, out, target, \.\.\.\)/m);
  assert.equal(check(app(t, { 'lib/route.js': ROUTE }), '--fail-on-incomplete', '--fail-on-warning').status, 4);

  const row = (file) => read(file).split('\n').find((line) => line.startsWith('| `--fail-on-incomplete` |'));
  for (const text of [row('README.md'), row('README.en.md'), part('docs/scope.md', '## 읽지 않는 파일')])
    for (const word of [...names, 'Not read'].map((name) => `\`${name}\``)) assert.ok(text.includes(word), word);
});

test('SECURITY.md says how much of a text in an SQL expression a report prints', (t) => {
  const whole = 'w'.repeat(24);
  const long = 'l'.repeat(25);
  const password = 'not-in-any-report';
  const route = (value) => `app.post('/', (req) => pool.query(\`ALTER ROLE app PASSWORD '\${req.body.password || '${value}'}'\`));\n`;
  const report = runDefense('check', app(t, {
    'roles.js': `${ROUTE}${route(whole)}${route(long)}`,
    'db.js': `const { Pool } = require('pg');\nmodule.exports = new Pool({ connectionString: 'postgres://app:${password}@db.example.invalid/app' });\n`,
    'f.sql': `CREATE FUNCTION f(z text[]) RETURNS void LANGUAGE plpgsql AS $$\nBEGIN\n  EXECUTE 'SET ROLE ' || (ARRAY['${'s'.repeat(80)}'])[1];\nEND $$;\n`,
  }));
  const text = JSON.stringify(report) + format(report, { all: true });
  assert.ok(text.includes(whole), 'a text of 24 characters');
  assert.ok(text.includes(`${long.slice(0, 21)}...`) && !text.includes(long.slice(0, 22)), 'a longer text');
  const name = report.sqlSites.sites.find((site) => site.file === 'f.sql').value;
  assert.ok(name.includes('ssss') && name.length === 60, 'an expression of a stored function');
  assert.ok(report.findings.some((finding) => finding.file === 'db.js' && finding.control === '35'), 'the password in db.js is found');
  assert.ok(!text.includes(password));

  const shown = part('SECURITY.md', '### What a report shows');
  for (const words of ['up to 24 characters in full', 'first 21 characters', 'up to 60 characters']) assert.ok(shown.includes(words), words);
});

test('every page that promises no connection names the way that stays open on Windows right after it', () => {
  const pages = [
    ['SECURITY.md', 'opens no connection to a database or to another computer', '](#known-limits)'],
    ['SECURITY.md', 'opens no database or network connection', '](#known-limits)'],
    ['README.en.md', 'opens no network or database connection', '](SECURITY.md#known-limits)'],
    ['README.md', '네트워크·DB 연결 없이', '](docs/scope.md)'],
    ['docs/scope.md', '데이터베이스나 네트워크에 연결하지 않습니다', '](../SECURITY.md#known-limits)'],
  ];
  for (const [file, promise, link] of pages) {
    const [, after] = read(file).split(promise);
    assert.ok(after, `${file} does not say: ${promise}`);
    const near = after.slice(0, 600);
    assert.ok(near.includes('Windows') && near.includes(link), `${file}: ${promise}`);
  }
  // What happens there, and what the reader can do.
  const limits = part('SECURITY.md', '### Known limits');
  assert.match(limits, /on Windows\.\*\* .+ Windows then connects to that computer and may sign you in there\. Check a copy from which every `\.git`, also in subfolders, was deleted\./);
});

test('SECURITY.md begins with what the reader of a policy looks for', () => {
  const headings = [...read('SECURITY.md').matchAll(/^## (.+)$/gm)].map(([, name]) => name);
  assert.deepEqual(headings.slice(0, 6), [
    'What is protected',
    'Which version gets fixes',
    'Reporting a vulnerability', // CONTRIBUTING.md links to it.
    'When a release has a fault',
    'When the maintainer is away',
    'How the boundaries are built',
  ]);
});

test('both READMEs show the installation that edits nothing first, and README.md begins with a line in English', () => {
  const hosts = ['claude', 'codex', 'agy'];
  const commands = [...hosts.map((h) => `--host ${h} --no-apply`), ...hosts.map((h) => `--host ${h} --project "../my-service"`)];
  for (const [file, heading] of [['README.md', '## 플러그인 설치'], ['README.en.md', '## Install the plugin']])
    assert.deepEqual([...part(file, heading).matchAll(/^node scripts\/install\.cjs (.+)$/gm)].map(([, options]) => options), commands, file);
  const [title, empty, line] = read('README.md').split('\n');
  assert.deepEqual([title, empty], ['# Node PG Defense', '']);
  assert.match(line, /^\*\*English:\*\* .+\]\(README\.en\.md\)/);
});

test('each page with the comparison says in one place what is not published', () => {
  for (const [file, words] of [['README.md', '공개하지 않았습니다'], ['docs/measurements.md', '공개하지 않았습니다'], ['README.en.md', 'are not published']])
    assert.equal(read(file).split(words).length, 2, file);
});
