'use strict';

// The report that a person reads: it stays short for any project, it states facts, and it never turns
// "nothing found" into "safe". The exit codes, SARIF and the comparison follow the same rule.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');
const { runDefense, runDiff, format, toJson, exitCodeFor } = require(cli);
const { DEFAULT_REPORT_BYTES, SECTIONS, STATEMENT, quotedPath } = require('../lib/report-text.cjs');
const { toSarif, repositoryPrefix } = require('../lib/sarif.cjs');
const { hybridGroupSettings } = require('../lib/tls-groups.cjs');
const { assessControls, controlTitle, isPostQuantum } = require('../lib/controls.cjs');
const { assessPqcFeasibility, diffDefenseReports: diff } = require('../lib/contracts.cjs');

const POOL = "const { Pool } = require('pg');\nconst db = new Pool();\n";
const DYNAMIC = POOL + 'exports.a = (req) => db.query(`SELECT id FROM t ORDER BY ${req.query.order}`);\n';
const EDITABLE = POOL + "exports.b = (id) => db.query(`SELECT id FROM t WHERE name = '${id}'`);\n";
const size = (text) => Buffer.byteLength(text, 'utf8');

function project(t, files, { git = false, under = '' } = {}) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v032-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  if (git) fs.mkdirSync(path.join(root, '.git'));
  const dir = path.join(root, under);
  const all = { 'package.json': JSON.stringify({ name: 'sample', private: true, dependencies: { pg: '8.23.0' } }), ...files };
  for (const [name, text] of Object.entries(all)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
  return dir;
}

const many = (n, make) => Object.fromEntries(Array.from({ length: n }, (_, i) => make(i)));
const shownPlaces = (text) => (text.match(/[\w./-]+\.(?:js|json|sql|ts):\d+/g) || []).length;

test('the default report stays below 10 KB and says how much it leaves out', (t) => {
  const dir = project(t, {
    ...many(260, (i) => [`src/module-with-a-long-name-${i}/handler-with-a-long-name-${i}.js`, DYNAMIC + `// ${i}\n`]),
    ...many(40, (i) => [`src/edit-${i}.js`, EDITABLE]),
    ...many(30, (i) => [`src/broken-${i}.js`, 'const a = \n']),
    ...many(20, (i) => [`.hidden-${i}/a.js`, 'module.exports = 1;\n']),
  });
  const report = runDefense('check', dir);
  const text = format(report, { project: dir });
  assert.ok(size(text) <= DEFAULT_REPORT_BYTES, String(size(text)));
  // A place that apply can edit is a warning like the others, and the first one to look at.
  assert.equal(report.overview.warnings.total, 300);
  assert.equal(report.overview.warnings.withAutomaticEdit, 40);
  assert.match(text, /^Warnings: 300 \(40 can be edited automatically\)\. A warning asks for a review; it is not proof of a hole\./m);
  assert.match(text, /^Automatic edits: 40 possible\. Commit your work, then: node "[^"]+\/scripts\/pg-defense\.cjs" apply --project "[^"]+"$/m);
  assert.match(text, /^Not parsed: 30 JavaScript files \(src\/broken-0\.js, src\/broken-1\.js, src\/broken-10\.js, \.\.\.\)\. Review them by hand\.$/m);
  assert.match(text, /^Not read: 20 dot folders \(\.hidden-0, \.hidden-1, \.hidden-10, \.\.\.\)\.$/m);
  const hidden = Number(/^Not shown: (\d+) more warnings \(SQL text built from other values \1\)\. Show all: .* --all$/m.exec(text)[1]);
  const listed = text.slice(text.indexOf('SQL text built from other values: 300 to look at first'), text.indexOf('Not shown:'));
  assert.equal(shownPlaces(listed) + hidden, 300);
  // Everything is there on request.
  const all = format(report, { all: true, project: dir });
  assert.equal((all.match(/^warning /gm) || []).length, 300);
  assert.equal((all.match(/^warning src\/edit-\d+\.js:3 \[01\] The value is written into the SQL text\. .* quote-doubled/gm) || []).length, 40);
  assert.equal((all.match(/^notice src\/broken-/gm) || []).length, 30);
  assert.doesNotMatch(all, /Not shown/);
});

test('long and hostile names cannot push the default report over its limit or rewrite the screen', (t) => {
  const report = runDefense('check', project(t, { 'src/a.js': DYNAMIC }));
  const long = '가'.repeat(400) + '/' + 'x'.repeat(400) + '.js';
  const finding = { file: 'src/a.js', control: '36', line: 1, message: 'Text' };
  const [site] = report.sqlSites.sites;
  const reasons = ['dot_folder', 'dot_file', 'build_folder', 'nested_package', 'linked', 'minified', 'type_declaration', 'unsafe_name'];
  const notRead = reasons.flatMap((reason) => Array.from({ length: 9 }, (_, i) => ({ path: i + long, reason })));
  const grown = {
    ...report,
    notRead,
    overview: {
      ...report.overview,
      notRead: { total: notRead.length, byReason: Object.fromEntries(reasons.map((r) => [r, 9])) },
    },
    candidates: Array.from({ length: 500 }, (_, i) => ({ file: i + long, control: '01', line: 1 })),
    findings: Array.from({ length: 500 }, (_, i) => ({ ...finding, file: i + long, message: 'Text ' + i + ' ' + 'y'.repeat(900) })),
    sqlSites: { ...report.sqlSites, sites: Array.from({ length: 500 }, (_, i) => ({ ...site, file: i + long, value: 'v'.repeat(900), source: 's'.repeat(900), note: 'n'.repeat(900), level: i % 2 ? 'first' : 'check' })) },
    crossLayerConvergence: { ...report.crossLayerConvergence, divergences: [{ detail: 'z'.repeat(3000) }, { detail: long }] },
  };
  const text = format(grown, { project: 'D:/' + '나'.repeat(3000) });
  assert.ok(size(text) <= DEFAULT_REPORT_BYTES, String(size(text)));
  assert.match(text, /--project <package-directory> --all/);

  const bell = String.fromCharCode(7);
  const override = String.fromCharCode(0x202e);
  const hostile = `${bell}a${override}sj`;
  const named = {
    ...report,
    findings: [{ ...finding, file: `src/${hostile}.js` }],
    sqlSites: { ...report.sqlSites, sites: ['first', 'check'].map((level) => ({ ...site, level, file: `lib/${hostile}.js`, value: hostile, source: hostile, note: hostile, through: hostile, runs: { ...site.runs, file: `db/${hostile}.js` } })) },
  };
  for (const all of [false, true]) {
    const shown = format(named, { all });
    assert.ok(!shown.includes(bell) && !shown.includes(override));
    assert.ok(shown.includes('src/\\u0007a\\u202esj.js'));
    assert.ok(shown.includes('lib/\\u0007a\\u202esj.js:3  \\u0007a\\u202esj (\\u0007a\\u202esj) -> ORDER BY'));
    assert.ok(shown.includes('runs in db/\\u0007a\\u202esj.js:3'));
  }
  const json = toJson(named);
  assert.ok(!json.includes(override));
  assert.equal(JSON.parse(json).findings[0].file, named.findings[0].file);
});

test('SQL places come from the code and not from its tests, and other warnings in tests come last', (t) => {
  const insecure = 'exports.c = new Pool({ ssl: { rejectUnauthorized: false } });\n';
  const dir = project(t, {
    'package.json': JSON.stringify({ name: 'sample', private: true, dependencies: { pg: '8.10.0' } }),
    'test/helper.js': DYNAMIC,
    'src/a.test.js': DYNAMIC + insecure,
    'src/zoo.js': DYNAMIC + insecure,
    'Dockerfile': 'FROM postgres:12\n',
  });
  const report = runDefense('check', dir);
  assert.equal(report.overview.warnings.inTestFiles, 1);
  assert.deepEqual(report.sqlSites.files.leftOutAsTests, ['src/a.test.js', 'test/helper.js']);
  assert.ok(report.overview.doesNotFollow.includes('sql_text_in_test_files'));
  const text = format(report, { project: dir });
  assert.match(text, / 2 test files left out \(src\/a\.test\.js, test\/helper\.js\)\.$/m);
  assert.deepEqual(text.match(/^ {4}\S+:3 {2}req\.query\.order -> ORDER BY$/gm), ['    src/zoo.js:3  req.query.order -> ORDER BY']);
  assert.match(text, /^ {6}src\/zoo\.js:4, src\/a\.test\.js:4$/m);
  const at = ['SQL text built from other values: 1 to look at first', 'Credentials and connection (2)', 'Versions (2)'].map((s) => text.indexOf(s));
  assert.ok(at[0] > 0 && at[0] < at[1] && at[1] < at[2]);
  assert.match(text, /^Warnings: \d+ \(1 in test files\)\./m);
});

test('every control has an English title and one place in the report', () => {
  const ids = assessControls([]).map((c) => c.id);
  assert.equal(ids.length, 73);
  const titles = ids.map(controlTitle);
  assert.equal(new Set(titles).size, 73);
  for (const title of titles) assert.match(title, /^[\x20-\x7e]{8,80}$/);
  const placed = SECTIONS.flatMap((s) => s.ids);
  assert.equal(new Set(placed).size, placed.length);
  assert.deepEqual([...placed].sort(), ids.filter((id) => !isPostQuantum(id)));
  assert.equal(ids.filter(isPostQuantum).length, 33);
  assert.equal(isPostQuantum('38'), false);
  assert.equal(isPostQuantum(39), true);
  assert.equal(isPostQuantum('70'), false);
  assert.equal(isPostQuantum('72'), true);
});

test('post-quantum warnings are folded into one line and shown with --pqc', (t) => {
  const dir = project(t, { 'postgresql.conf': "ssl = on\nssl_groups = 'X25519:prime256v1'\n", 'src/a.js': DYNAMIC });
  const report = runDefense('check', dir);
  const { postQuantum, total } = report.overview.warnings;
  assert.ok(postQuantum > 0);
  const text = format(report, { project: dir });
  assert.match(text, new RegExp(`^Post-quantum cryptography: ${postQuantum} warnings? folded\\. Show: .* --pqc$`, 'm'));
  assert.doesNotMatch(text, /\[39\]/);
  assert.match(text, new RegExp(`^Warnings: ${total}\\.`, 'm'));
  assert.match(format(report, { postQuantum: true }), /^Post-quantum cryptography \(\d+\)\n {2}\[39\]/m);
  assert.doesNotMatch(format(report, { all: true }), /\[39\]|^ {2}39 /m);
  assert.match(format(report, { all: true, postQuantum: true }), /^ {2}39 {2}/m);
});

test('limitations are notices: they are no warnings and take no evidence place', (t) => {
  const dir = project(t, {
    ...many(8, (i) => [`src/a${i}.ts`, 'export const n: number = 1;\n']),
    'src/broken.js': 'const a = \n',
    'src/z.js': DYNAMIC,
  });
  const report = runDefense('check', dir);
  const notices = report.findings.filter((f) => f.kind === 'notice');
  assert.deepEqual(notices.map((f) => f.file), ['src/broken.js']);
  assert.equal(report.overview.notices, 1);
  assert.equal(report.overview.warnings.total, 1);
  assert.deepEqual(report.overview.filesReadByKind, { javascript: 2, typescript: 8, sql: 0, other: 1 });
  const first = report.controls.find((c) => c.id === '10');
  assert.equal(first.status, 'needs-review');
  assert.deepEqual([...new Set(first.evidence.map((e) => e.file))], ['src/z.js']);
  for (const c of report.controls) assert.ok(c.evidence.every((e) => ['src/z.js', 'package.json'].includes(e.file)), c.id);
  assert.equal(report.evidenceTruncation.truncated, false);
  const text = format(report);
  assert.match(text, /^SQL text was followed through the functions and files of this package, but not into installed packages or other packages of the repository\.$/m);
  assert.match(text, /^In 8 TypeScript files the rules outside the SQL list compare words only\.$/m);
  assert.doesNotMatch(text, /project-aware/);

  // The SQL of a TypeScript file is read like that of a JavaScript file.
  const typed = runDefense('check', project(t, { 'src/a.ts': "import { Pool } from 'pg';\nconst db = new Pool();\nexport const a = (req: Request) => db.query(`DELETE FROM t WHERE id = ${req.query.id}`);\n" }));
  assert.deepEqual(typed.findings.map((f) => [f.file, f.control, f.line]), [['src/a.ts', '01', 3]]);
  // A place that the analysis cannot judge is shown and is no warning, and the report says what that is worth.
  const open = runDefense('check', project(t, { 'src/a.ts': 'db.query(`DELETE FROM t WHERE id = ${id}`);\n' }));
  assert.equal(open.overview.warnings.total, 0);
  assert.match(format(open), /^SQL text built from other values: nothing to look at first, 1 to check$/m);
  assert.match(format(open), /^ {4}src\/a\.ts:1 {2}id -> a condition; comes from code that was not followed$/m);
  assert.ok(format(open).includes('Warnings: 0. ' + STATEMENT));
  assert.match(STATEMENT, /does not show that the app is safe/);
  assert.doesNotMatch(STATEMENT, /no rule matched/);
});

test('the report names what it did not open and never prints a value from there', (t) => {
  const secret = 'SYNTHETIC_ENV_VALUE';
  const dir = project(t, {
    '.env.production': `DATABASE_URL=${secret}\n`,
    '.config/db.js': `module.exports = '${secret}';\n`,
    'dist/out.js': `module.exports = '${secret}';\n`,
    'packages/api/package.json': '{}',
    'packages/api/index.js': `module.exports = '${secret}';\n`,
    'node_modules/lib/index.js': 'module.exports = 1;\n',
    'public/app.min.js': 'x=1;\n',
    'types/a.d.ts': 'export {};\n',
  });
  const report = runDefense('check', dir);
  assert.deepEqual(report.notRead, [
    { path: '.config', reason: 'dot_folder' },
    { path: '.env.production', reason: 'dot_file' },
    { path: 'dist', reason: 'build_folder' },
    { path: 'packages/api', reason: 'nested_package' },
    { path: 'public/app.min.js', reason: 'minified' },
    { path: 'types/a.d.ts', reason: 'type_declaration' },
  ]);
  const text = format(report);
  assert.match(text, /1 dot file \(\.env\.production\)/);
  assert.match(text, /1 nested package \(packages\/api\)/);
  assert.doesNotMatch(text + toJson(report) + format(report, { all: true }), new RegExp(secret));
});

test('each automatic edit asks whether the value was already quote-doubled', (t) => {
  const dir = project(t, { 'src/a.js': EDITABLE });
  const report = runDefense('check', dir);
  assert.deepEqual(report.candidates, [
    { file: 'src/a.js', control: '01', line: 3, values: 1, check: 'value_not_already_quote_doubled' },
  ]);
  assert.match(format(report), /The apply command can bind it\. Check first that the value was not already quote-doubled .*\n +src\/a\.js:3 {2}id$/m);
  const applied = runDefense('apply', dir);
  assert.match(format(applied), /^Edited 1 place: .* Check at each place that the value was not already quote-doubled .*\n {2}src\/a\.js:3$/m);
  assert.deepEqual(applied.overview.automaticEdits, { proposed: 1, applied: 1 });
  assert.equal(applied.overview.warnings.total, 0);
  // "none found" would deny the place that stands above; the next check finds none.
  assert.match(format(applied), /^SQL text built from other values: no other place found besides the edited ones\. 1 database call read\.$/m);
  assert.match(format(runDefense('check', dir)), /^SQL text built from other values: none found\. 1 database call read\.$/m);
  // Nothing to edit is said, with the reason.
  assert.match(format(runDefense('apply', project(t, { 'src/a.js': DYNAMIC }))), /^Edited nothing\. apply edits one form only: /m);
});

test('apply names every place that it edited and how to undo it, before the warnings that are left', (t) => {
  const dir = project(t, {
    ...many(60, (i) => [`src/orders/list-${i}.js`, EDITABLE + EDITABLE.split('\n')[2].replace('exports.b', 'exports.c') + '\n']),
    'src/z.js': DYNAMIC,
  }, { under: "주문 앱" });
  const text = format(runDefense('apply', dir), { project: dir });
  assert.match(text, /^Edited 120 places: /m);
  assert.equal((text.match(/^ {2}src\/orders\/list-\d+\.js:3, 4$/gm) || []).length, 60);
  assert.ok(text.indexOf('Undo all of it') < text.indexOf('Warnings left: 1.'));
  assert.ok(size(text) <= DEFAULT_REPORT_BYTES);
  // The printed command works as it stands, from another folder.
  const [, undo] = /^Change set \S+\. Undo all of it: (.+)$/m.exec(text);
  const p = spawnSync(undo, { shell: true, encoding: 'utf8', windowsHide: true, cwd: os.tmpdir() });
  assert.equal(p.status, 0, p.stderr);
  assert.equal(fs.readFileSync(path.join(dir, 'src/orders/list-7.js'), 'utf8').includes('${id}'), true);

  // Far more edits than fit on a page: the rest is counted, and the text says where it is.
  const report = runDefense('check', project(t, { 'src/a.js': EDITABLE }));
  const long = { ...report, command: 'apply', transaction: 'tx', candidates: Array.from({ length: 900 }, (_, i) => ({ file: `src/file-${i}.js`, control: '01', line: 3 })) };
  const cut = format(long, { project: dir });
  assert.ok(size(cut) <= DEFAULT_REPORT_BYTES);
  const listed = (cut.match(/^ {2}src\/file-\d+\.js:3$/gm) || []).length;
  assert.ok(listed > 200);
  assert.ok(cut.includes(`  and ${900 - listed} more. git diff shows every edit.`));
  assert.equal((format(long, { all: true }).match(/^ {2}src\/file-\d+\.js:3$/gm) || []).length, 900);

  // The other lines can need much of the page. Then the list gets what they leave, and never nothing.
  const names = (key, reasons) => reasons.flatMap((reason) => Array.from({ length: 9 }, (_, i) => ({ [key]: `src/${i}-${'가'.repeat(60)}.js`, reason, reasonCode: reason })));
  const crowded = {
    ...long,
    skipped: names('file', ['symlink', 'missing', 'not_regular_file', 'oversized', 'binary', 'invalid_utf8', 'unreadable']),
    notRead: names('path', ['nested_package', 'submodule', 'nested_repository', 'dot_folder', 'build_folder', 'dot_file', 'linked', 'unsafe_name']),
  };
  crowded.overview = { ...long.overview, filesSkipped: crowded.skipped.length, notRead: { total: crowded.notRead.length } };
  const full = format(crowded, { project: dir });
  const named = (full.match(/^ {2}src\/file-\d+\.js:3$/gm) || []).length;
  assert.ok(size(full) <= DEFAULT_REPORT_BYTES, String(size(full)));
  assert.ok(named >= 20 && named < listed, String(named));
  assert.ok(full.includes(`  and ${900 - named} more. git diff shows every edit.`));
  assert.match(full, /^Change set tx\. Undo all of it: /m);
});

test('printed paths are safe to paste: quotes that keep $ and backticks inactive, or a placeholder', () => {
  assert.equal(quotedPath('D:\\work\\주문 앱', 'win32'), '"D:/work/주문 앱"');
  // PowerShell ends a quoted text at the typographic quotes of a word processor too.
  for (const name of ['a$b', 'a`b', 'a%PATH%', 'a!b', '\u201c신규\u201d 앱', 'x\u201d;exit', 'a\u201eb'])
    assert.equal(quotedPath('D:\\' + name, 'win32'), null);
  assert.equal(quotedPath('/srv/\u201cx\u201d', 'linux'), "'/srv/\u201cx\u201d'");
  assert.equal(quotedPath('/srv/my app', 'linux'), '"/srv/my app"');
  assert.equal(quotedPath("/srv/$(touch x)/it's", 'linux'), "'/srv/$(touch x)/it'\\''s'");
  assert.equal(quotedPath('/srv/a\\b', 'linux'), "'/srv/a\\b'");
  assert.equal(quotedPath('/srv/' + String.fromCharCode(27), 'linux'), null);
  assert.equal(quotedPath('/srv/' + 'x'.repeat(400), 'linux'), null);
});

test('every kind of warning appears, also when the page is full', (t) => {
  const functions = ['pg_ls_dir', 'pg_read_file', 'pg_read_binary_file', 'pg_stat_file', 'pg_ls_logdir', 'pg_ls_waldir', 'pg_ls_archive_statusdir', 'pg_ls_tmpdir', 'pg_reload_conf', 'pg_rotate_logfile', 'pg_terminate_backend', 'pg_cancel_backend', 'pg_switch_wal', 'pg_create_restore_point', 'pg_backup_start', 'pg_backup_stop', 'pg_promote', 'pg_wal_replay_pause', 'pg_wal_replay_resume', 'pg_create_physical_replication_slot', 'pg_drop_replication_slot', 'pg_logical_emit_message', 'pg_replication_origin_create', 'pg_replication_origin_drop', 'pg_import_system_collations', 'pg_ls_logicalsnapdir', 'pg_ls_logicalmapdir', 'pg_ls_replslotdir', 'pg_create_logical_replication_slot', 'pg_copy_physical_replication_slot', 'pg_log_backend_memory_contexts', 'lo_import', 'lo_export', 'lo_get', 'lo_put', 'lo_create', 'lo_unlink', 'lo_from_bytea'];
  const dir = project(t, {
    'db/ops.sql': functions.map((name) => `SELECT ${name}('x');\n`).join(''),
    'docker-compose.yml': 'services:\n  db:\n    image: postgres:12.1\n',
    'src/box.js': "const crypto = require('crypto');\nexports.seal = (key) => crypto.createCipheriv('aes-256-gcm', key, '000000000000');\n",
    'postgresql.conf': "ssl = on\nssl_groups = 'X25519:prime256v1'\n",
  });
  const report = runDefense('check', dir);
  for (const postQuantum of [false, true]) {
    const text = format(report, { project: dir, postQuantum });
    assert.ok(size(text) <= DEFAULT_REPORT_BYTES);
    const [, n, kinds] = /^Not shown: (\d+) more warnings \((.+)\)\. Show all: /m.exec(text);
    assert.equal(kinds.split(', ').reduce((sum, kind) => sum + Number(/ (\d+)$/.exec(kind)[1]), 0), Number(n));
    for (const name of ['Encryption and transport', 'Roles and server functions', 'Versions', ...(postQuantum ? ['Post-quantum cryptography'] : [])])
      assert.match(text, new RegExp(`^${name} \\(\\d+\\)\\n {2}\\[\\d\\d\\] `, 'm'), name);
  }
});

test('mistakes in ordinary encryption are warnings, whatever number their control has', (t) => {
  const files = {
    'src/a.js': 'exports.a = 1;\n',
    'src/box.js': "const crypto = require('crypto');\nexports.seal = (key) => crypto.createCipheriv('aes-256-gcm', key, '000000000000');\n",
    'src/server.js': "require('https').createServer({ minVersion: 'TLSv1' });\n",
    'postgresql.conf': "ssl = on\nssl_groups = 'X25519:prime256v1'\n",
  };
  const report = runDefense('check', project(t, files));
  const { total, postQuantum, byControl } = report.overview.warnings;
  assert.ok(byControl['42'] >= 1 && byControl['56'] === 1);
  assert.equal(total, byControl['42'] + byControl['56']);
  assert.equal(postQuantum, report.findings.filter((f) => f.kind === 'post_quantum').length);
  assert.ok(postQuantum > 0);
  assert.equal(exitCodeFor(report, { '--fail-on-warning': true }), 4);
  const text = format(report);
  assert.match(text, /^Encryption and transport \(\d\)\n {2}\[42\] Authenticated encryption of stored data$/m);
  assert.match(text, /static or all-zero IV\/nonce literal/);
  assert.match(format(report, { all: true }), /^warning src\/server\.js:1 \[56\] TLSv1/m);
  const ids = (options) => toSarif(report, options).runs[0].tool.driver.rules.map((r) => [r.id, r.properties.tags.includes('post-quantum')]);
  assert.deepEqual(ids(), [['NPD42/encryption', false], ['NPD56/encryption', false]]);
  assert.deepEqual(ids({ postQuantum: true }), [['NPD39', true], ['NPD42/encryption', false], ['NPD56/encryption', false]]);
  // The gate for pull requests sees them as well.
  const before = runDefense('check', project(t, { 'src/a.js': files['src/a.js'], 'src/box.js': 'exports.b = 1;\n' }));
  const after = runDefense('check', project(t, { 'src/a.js': files['src/a.js'], 'src/box.js': files['src/box.js'], 'postgresql.conf': files['postgresql.conf'] }));
  const compared = { command: 'diff', diff: diff(before, after) };
  assert.equal(compared.diff.newWarnings.total, byControl['42']);
  assert.equal(exitCodeFor(compared, { '--fail-on-new-warning': true }), 4);
  // Post-quantum warnings alone stop a build only on request.
  const only = { command: 'diff', diff: diff(before, runDefense('check', project(t, { 'src/a.js': files['src/a.js'], 'src/box.js': 'exports.b = 1;\n', 'postgresql.conf': files['postgresql.conf'] }))) };
  assert.equal(only.diff.newWarnings.total, 0);
  assert.equal(exitCodeFor(only, { '--fail-on-new-warning': true }), 0);
  assert.equal(exitCodeFor(only, { '--fail-on-new-warning': true, '--pqc': true }), 4);
});

test('exit codes: a warning or a possible edit fails the check, post-quantum only on request', (t) => {
  const code = (files, ...flags) => exitCodeFor(runDefense('check', project(t, files)), Object.fromEntries(flags.map((f) => [f, true])));
  const clean = { 'src/a.js': "exports.a = 1;\n" };
  assert.equal(code(clean, '--fail-on-warning', '--fail-on-incomplete', '--fail-on-candidate'), 0);
  assert.equal(code({ 'src/a.js': DYNAMIC }), 0);
  assert.equal(code({ 'src/a.js': DYNAMIC }, '--fail-on-warning'), 4);
  assert.equal(code({ 'src/a.js': DYNAMIC }, '--fail-on-candidate'), 0);
  assert.equal(code({ 'src/a.js': EDITABLE }, '--fail-on-warning'), 4);
  assert.equal(code({ 'src/a.js': EDITABLE }, '--fail-on-warning', '--fail-on-candidate'), 4);
  assert.equal(code({ 'src/a.js': EDITABLE }, '--fail-on-candidate'), 2);
  // A limitation is no warning, but the run is incomplete, and that comes first.
  const typed = { 'src/a.ts': 'export const n: number = 1;\n' };
  assert.equal(code(typed, '--fail-on-warning'), 0);
  assert.equal(code({ ...typed, 'src/b.js': DYNAMIC }, '--fail-on-warning', '--fail-on-incomplete'), 3);
  // The versions in these lock files are not checked, so that a package with one is never complete.
  for (const lock of ['pnpm-lock.yaml', 'yarn.lock']) assert.equal(code({ ...clean, [lock]: '# lock\n' }, '--fail-on-incomplete'), 3, lock);
  const pq = { 'postgresql.conf': "ssl = on\nssl_groups = 'X25519:prime256v1'\n" };
  assert.equal(code(pq, '--fail-on-warning'), 0);
  assert.equal(code(pq, '--fail-on-warning', '--pqc'), 4);
});

test('the CLI refuses options that a command would ignore', (t) => {
  const dir = project(t, { 'src/a.js': DYNAMIC });
  const run = (...args) => {
    const p = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', windowsHide: true });
    return { exit: p.status, out: p.stdout, err: p.stderr };
  };
  const refused = run('apply', '--project', dir, '--fail-on-warning');
  assert.equal(refused.exit, 1);
  assert.match(refused.err, /--fail-on-warning is for check only/);
  assert.equal(fs.existsSync(path.join(dir, '.node-pg-defense')), false);
  const both = run('check', '--project', dir, '--json', '--sarif');
  assert.equal(both.exit, 1);
  assert.match(JSON.parse(both.err).error, /Choose one of --json and --sarif/);
  const sarif = run('check', '--project', dir, '--sarif', '--fail-on-warning');
  assert.equal(sarif.exit, 4);
  assert.equal(JSON.parse(sarif.out).version, '2.1.0');
  const help = run('--help');
  assert.equal(help.exit, 0);
  for (const flag of ['--all', '--pqc', '--sarif', '--fail-on-warning', '--fail-on-new-warning']) assert.ok(help.out.includes(flag), flag);
  assert.match(help.out, /^ {2}--sarif .*--all .*notes/m);
});

test('SARIF carries the same warnings with paths from the repository root and no machine path', (t) => {
  const dir = project(t, {
    'src/주문 목록.js': DYNAMIC,
    'src/b.js': EDITABLE,
    'src/c.ts': 'export const n: number = 1;\n',
    'postgresql.conf': "ssl = on\nssl_groups = 'X25519:prime256v1'\n",
  }, { git: true, under: 'packages/api' });
  assert.equal(repositoryPrefix(dir), 'packages/api/');
  assert.equal(repositoryPrefix(path.join(dir, '../..')), '');
  // The fixture's .git folder is empty, so the files are listed without Git.
  const report = { ...runDefense('check', project(t, { 'src/주문 목록.js': DYNAMIC, 'src/b.js': EDITABLE, 'src/c.ts': 'export const n: number = 1;\n', 'postgresql.conf': "ssl = on\nssl_groups = 'X25519:prime256v1'\n" })) };
  const sarif = toSarif(report, { prefix: 'packages/api/' });
  assert.equal(sarif.version, '2.1.0');
  const [run] = sarif.runs;
  assert.equal(run.tool.driver.name, 'node-pg-defense');
  assert.equal(run.tool.driver.semanticVersion, report.scanFingerprint.rulesetVersion);
  assert.equal(run.results.length, report.overview.warnings.total);
  for (const result of run.results) {
    assert.equal(run.tool.driver.rules[result.ruleIndex].id, result.ruleId);
    const { artifactLocation, region } = result.locations[0].physicalLocation;
    assert.equal(artifactLocation.uriBaseId, '%SRCROOT%');
    assert.match(artifactLocation.uri, /^packages\/api\/[\w%./-]+$/);
    assert.ok(region.startLine >= 1);
  }
  const uris = run.results.map((r) => decodeURIComponent(r.locations[0].physicalLocation.artifactLocation.uri));
  assert.ok(uris.includes('packages/api/src/주문 목록.js'));
  assert.doesNotMatch(JSON.stringify(sarif), /npd-v032-/);
  const notes = run.invocations[0].toolExecutionNotifications.map((n) => n.message.text).join(' ');
  assert.match(notes, /In 1 TypeScript file\(s\) the rules outside the SQL list compare words only/);
  assert.match(notes, /not into installed packages/);
  assert.ok(!run.results.some((r) => r.ruleId === 'NPD39'));
  assert.ok(toSarif(report, { postQuantum: true }).runs[0].results.some((r) => r.ruleId === 'NPD39'));
});

test('no SARIF result stands on line 0, because a reader then refuses the whole file', (t) => {
  const report = runDefense('check', project(t, {
    'src/db.js': "const tls = require('node:tls');\nconst ssl = {\n  ca,\n  checkServerIdentity: () => undefined,\n  ecdhCurve: 'X25519MLKEM768',\n};\n",
    'src/kem.js': "const pair = generateKeyPairSync('ml-kem-768');\nconst sig = 'XMSS';\n",
  }));
  const starts = (r) => toSarif(r, { postQuantum: true }).runs[0].results.map((x) => x.locations[0].physicalLocation.region.startLine);
  assert.ok(starts(report).length > 1);
  assert.ok(report.findings.every((f) => f.line >= 1), JSON.stringify(report.findings.filter((f) => !(f.line >= 1))));
  const identity = report.findings.find((f) => /host name is not verified/.test(f.message));
  assert.equal(identity.line, 4);
  // A rule that forgets the line still does not make the file unreadable.
  const forgotten = { ...report, findings: [{ ...identity, line: 0 }] };
  assert.deepEqual(starts(forgotten), [1]);
});

test('nothing in the full data calls a project proven, passed or ready without a reason', (t) => {
  const clean = runDefense('check', project(t, { 'src/a.js': 'exports.a = 1;\n', 'Dockerfile': 'FROM node:26\nFROM postgres:18\n' }));
  assert.equal(clean.absenceProof.absentEverywhereIsProven, false);
  assert.equal(clean.absenceProof.noKnownGapInSelectedFiles, true);
  assert.equal(clean.surfaceHealthGate.gate.passed, false);
  assert.notEqual(clean.surfaceHealthGate.gate.state, 'passed');
  assert.equal(clean.pqcFeasibility.verdict, 'versions_support_it_but_tls_setting_not_confirmed');
  assert.deepEqual(clean.pqcFeasibility.reasons, ['no_tls_setting_with_a_hybrid_group_was_seen']);
  assert.notEqual(clean.neighbourDensityAnomaly.verdict, 'anomaly');

  const cbom = { containerReadiness: { postgresql18PlusReady: true, node24PlusReady: true }, tlsHybridGroupSettings: [{ scope: 'postgresql' }] };
  assert.equal(assessPqcFeasibility({ cbom }).verdict, 'ready_now');
  const off = assessPqcFeasibility({ cbom, findings: [{ control: '36' }] });
  assert.equal(off.verdict, 'versions_support_it_but_tls_setting_not_confirmed');
  assert.deepEqual(off.reasons, ['tls_warning_open']);
});

test('a hybrid TLS group counts only where a setting names it', () => {
  const at = (file, text) => hybridGroupSettings([{ path: file, text }]).map((s) => [s.line, s.scope]);
  assert.deepEqual(at('postgresql.conf', "ssl = on\nssl_groups = 'X25519MLKEM768:X25519'\n"), [[2, 'postgresql']]);
  assert.deepEqual(at('postgresql.conf', "ssl_ecdh_curve = 'X25519MLKEM768'\n"), [[1, 'postgresql']]);
  assert.deepEqual(at('docker-compose.yml', 'services:\n  db:\n    command: postgres -c ssl_groups=X25519MLKEM768\n'), [[3, 'postgresql']]);
  assert.deepEqual(at('db/tls.sql', "ALTER SYSTEM SET ssl_groups TO 'X25519MLKEM768';\n"), [[1, 'postgresql']]);
  assert.deepEqual(at('nginx.conf', 'ssl_ecdh_curve X25519MLKEM768:X25519;\n'), [[1, 'other']]);
  assert.deepEqual(at('envoy.yaml', 'tls_params:\n  ecdh_curves:\n    - X25519\n    - X25519MLKEM768\n  other: 1\n'), [[4, 'other']]);
  assert.deepEqual(at('src/db.js', "tls.connect({ ecdhCurve: 'X25519MLKEM768:X25519' });\n"), [[1, 'other']]);
  for (const [file, text] of [
    ['postgresql.conf', "# ssl_groups = 'X25519MLKEM768'\nssl_groups = 'X25519'\n"],
    ['db/tls.sql', "-- ALTER SYSTEM SET ssl_groups TO 'X25519MLKEM768';\n"],
    ['src/db.js', "// ecdhCurve: 'X25519MLKEM768'\nconst name = 'X25519MLKEM768';\n"],
    ['postgresql.conf', "ssl_groups = 'X25519Kyber768Draft00'\n"],
  ]) assert.deepEqual(at(file, text), [], file + ' ' + text);
});

test('a hybrid group for PostgreSQL next to an older image is reported in the text', (t) => {
  const files = { 'postgresql.conf': "ssl = on\nssl_groups = 'X25519MLKEM768'\n", 'Dockerfile': 'FROM postgres:17\n' };
  const report = runDefense('check', project(t, files));
  assert.deepEqual(report.crossLayerConvergence.divergences.map((d) => d.reason), ['config_claims_pqc_but_postgresql_image_below_18']);
  assert.match(format(report), /^Settings and server version disagree: postgresql\.conf:2 names a hybrid group/m);
  const current = runDefense('check', project(t, { ...files, 'Dockerfile': 'FROM postgres:18\n' }));
  assert.deepEqual(current.crossLayerConvergence.divergences, []);
  // The same group at the edge says nothing about the database server.
  const edge = runDefense('check', project(t, { 'nginx.conf': 'ssl_ecdh_curve X25519MLKEM768;\n', 'Dockerfile': 'FROM postgres:17\n' }));
  assert.deepEqual(edge.crossLayerConvergence.divergences, []);
});

test('the comparison counts warnings that the earlier report does not have', (t) => {
  const folder = project(t, {});
  const scan = (files) => runDefense('check', project(t, files));
  const base = scan({ 'src/a.js': DYNAMIC });
  const compared = (before, after) => diff(before, after).newWarnings;
  assert.deepEqual(compared(base, base), { total: 0, postQuantum: 0 });
  assert.deepEqual(compared(base, scan({ 'src/a.js': '\n\n\n' + DYNAMIC })), { total: 0, postQuantum: 0 });
  assert.deepEqual(compared(base, scan({ 'src/a.js': DYNAMIC + DYNAMIC.split('\n')[2] + '\n' })), { total: 1, postQuantum: 0 });
  // A place with an automatic edit is listed under candidates, not under findings. It counts as well.
  const edited = scan({ 'src/a.js': DYNAMIC, 'src/b.js': EDITABLE });
  assert.deepEqual(compared(base, edited), { total: 1, postQuantum: 0 });
  assert.deepEqual(diff(base, edited).unassessed.map((u) => [u.file, u.side, u.reason]), [['src/b.js', 'before', 'not_in_scan']]);
  // A limitation is no warning. A warning that shows up because more could be read is one.
  assert.deepEqual(compared(base, scan({ 'src/a.js': DYNAMIC, 'src/c.ts': 'export {};\n' })), { total: 0, postQuantum: 0 });
  const unread = scan({ 'src/a.js': DYNAMIC + 'const a = \n' });
  assert.equal(unread.overview.warnings.total, 0);
  assert.deepEqual(diff(unread, base).unassessed.map((u) => [u.side, u.reason]), [['before', 'js_parse_incomplete']]);
  assert.deepEqual(compared(unread, base), { total: 1, postQuantum: 0 });
  const pq = scan({ 'src/a.js': DYNAMIC, 'postgresql.conf': "ssl = on\nssl_groups = 'X25519:prime256v1'\n" });
  const added = compared(base, pq);
  assert.equal(added.total, 0);
  assert.ok(added.postQuantum > 0);

  const save = (name, report) => {
    const file = path.join(folder, name + '.json');
    fs.writeFileSync(file, toJson(report));
    return file;
  };
  const files = [save('before', base), save('after', edited)];
  const report = runDiff(...files);
  assert.equal(exitCodeFor(report, {}), 0);
  assert.equal(exitCodeFor(report, { '--fail-on-new-warning': true }), 4);
  assert.equal(exitCodeFor(runDiff(files[1], files[1]), { '--fail-on-new-warning': true }), 0);
  assert.match(format(report), /^warnings that the earlier report does not have: 1$/m);

  // Windows PowerShell 5.1 stores redirected output as UTF-16; other programs add a mark to UTF-8.
  const text = toJson(edited);
  const utf16 = path.join(folder, 'utf16.json');
  fs.writeFileSync(utf16, Buffer.from('\ufeff' + text.replace(/\n/g, '\r\n'), 'utf16le'));
  const marked = path.join(folder, 'marked.json');
  fs.writeFileSync(marked, '\ufeff' + text);
  assert.deepEqual(runDiff(files[0], utf16).diff, report.diff);
  assert.deepEqual(runDiff(files[0], marked).diff, report.diff);
});

test('JSON output is ASCII and keeps every value', (t) => {
  const report = runDefense('check', project(t, { 'src/주문 😀.js': DYNAMIC }));
  const json = toJson(report);
  assert.match(json, /^[\n\x20-\x7e]+$/);
  assert.deepEqual(JSON.parse(json), JSON.parse(JSON.stringify(report)));
  assert.match(toJson(toSarif(report)), /^[\n\x20-\x7e]+$/);
});

test('reports of v0.31 stay comparable, and a report of this version cannot claim a proof', (t) => {
  const report = runDefense('check', project(t, { 'src/a.js': DYNAMIC, 'src/b.ts': 'export {};\n' }));
  const old = JSON.parse(JSON.stringify(report));
  old.scanFingerprint.rulesetVersion = '0.31.0';
  delete old.absenceProof.noKnownGapInSelectedFiles;
  delete old.overview;
  for (const f of old.findings) delete f.kind;
  assert.equal(diff(old, report).summary.unchanged, report.findings.length);
  // The text of a warning was reworded. In the same line under the same control that is no new warning ...
  const warning = old.findings.find((f) => f.file === 'src/a.js');
  warning.message = 'Dynamic query text on an unverified receiver; inspect the driver and data flow.';
  const result = diff(old, report);
  assert.deepEqual(result.newWarnings, { total: 0, postQuantum: 0 });
  assert.match(format({ command: 'diff', diff: result }), /different versions of this tool \(0\.31\.0 and .+ in the same line is not counted\. /);
  // ... but it is one in another line or under another control, and between two reports of one version.
  const changed = (edit) => {
    const copy = JSON.parse(JSON.stringify(old));
    edit(copy, copy.findings.find((f) => f.file === 'src/a.js'));
    return diff(copy, report).newWarnings.total;
  };
  assert.equal(changed((_, f) => (f.line += 1)), 1);
  assert.equal(changed((_, f) => (f.control = '30')), 1);
  // The controls about SQL text are one topic: the list can put a line under another one than the older rules.
  assert.equal(changed((_, f) => (f.control = '10')), 0);
  assert.equal(changed((copy) => (copy.scanFingerprint.rulesetVersion = report.scanFingerprint.rulesetVersion)), 1);
  // One old warning covers one new one.
  const twice = JSON.parse(JSON.stringify(report));
  twice.findings.push({ ...twice.findings.find((f) => f.file === 'src/a.js'), message: 'Another rule for this line.' });
  assert.equal(diff(old, twice).newWarnings.total, 1);

  const whole = runDefense('check', project(t, { 'src/a.js': DYNAMIC }));
  const claimed = { ...whole, absenceProof: { ...whole.absenceProof, absentEverywhereIsProven: true } };
  assert.throws(() => diff(claimed, whole), { code: 'INVALID_REPORT' });
  // Version 0.31 wrote true for a scan without a known gap.
  const legacy = { ...claimed, scanFingerprint: { ...whole.scanFingerprint, rulesetVersion: '0.31.0' } };
  delete legacy.absenceProof.noKnownGapInSelectedFiles;
  assert.equal(diff(legacy, whole).summary.unchanged, whole.findings.length);
});

test('the comparison text has a limit too', () => {
  const findings = Array.from({ length: 900 }, (_, i) => ({ file: `src/file-${i}.js`, control: '01', line: 1, message: 'A new warning' }));
  const report = { command: 'diff', diff: diff({ controls: [{ id: '01' }], findings: [] }, { controls: [{ id: '01' }], findings }) };
  const text = format(report);
  assert.ok(size(text) <= DEFAULT_REPORT_BYTES, String(size(text)));
  const listed = (text.match(/^appeared /gm) || []).length;
  assert.equal(Number(/^Not shown: (\d+) more lines\. Show them with --all\.$/m.exec(text)[1]) + listed, 900);
  assert.equal((format(report, { all: true }).match(/^appeared /gm) || []).length, 900);
});
