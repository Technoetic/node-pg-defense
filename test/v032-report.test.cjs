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
const { DEFAULT_REPORT_BYTES, SECTIONS, STATEMENT } = require('../lib/report-text.cjs');
const { toSarif, repositoryPrefix } = require('../lib/sarif.cjs');
const { hybridGroupSettings } = require('../lib/tls-groups.cjs');
const { assessControls, controlTitle, isPostQuantum } = require('../lib/controls.cjs');
const { assessPqcFeasibility, diffDefenseReports: diff } = require('../lib/contracts.cjs');

const POOL = "const { Pool } = require('pg');\nconst db = new Pool();\n";
const DYNAMIC = POOL + 'exports.a = (order) => db.query(`SELECT id FROM t ORDER BY ${order}`);\n';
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
  assert.equal(report.overview.warnings.total, 260);
  assert.match(text, /^Warnings: 260\. A warning asks for a review; it is not proof of a hole\./m);
  assert.match(text, /^Automatic edits: 40 possible \(apply\)\./m);
  assert.match(text, /^Not parsed: 30 JavaScript files\. Review them by hand\.$/m);
  assert.match(text, /^Not read: 20 dot folders \(\.hidden-0, \.hidden-1, \.hidden-10, \.\.\.\)\.$/m);
  const hidden = Number(/^Not shown: (\d+) more warnings\. Show all: .* --all$/m.exec(text)[1]);
  const listed = text.slice(text.indexOf('SQL text and input'), text.indexOf('Not shown:'));
  assert.equal(shownPlaces(listed) + hidden, 260);
  // Everything is there on request.
  const all = format(report, { all: true, project: dir });
  assert.equal((all.match(/^warning /gm) || []).length, 260);
  assert.equal((all.match(/^notice src\/broken-/gm) || []).length, 30);
  assert.doesNotMatch(all, /Not shown/);
});

test('long and hostile names cannot push the default report over its limit or rewrite the screen', (t) => {
  const report = runDefense('check', project(t, { 'src/a.js': DYNAMIC }));
  const long = '가'.repeat(400) + '/' + 'x'.repeat(400) + '.js';
  const finding = { ...report.findings[0] };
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
    crossLayerConvergence: { ...report.crossLayerConvergence, divergences: [{ detail: 'z'.repeat(3000) }, { detail: long }] },
  };
  const text = format(grown, { project: 'D:/' + '나'.repeat(3000) });
  assert.ok(size(text) <= DEFAULT_REPORT_BYTES, String(size(text)));
  assert.match(text, /--project <package-directory> --all/);

  const bell = String.fromCharCode(7);
  const override = String.fromCharCode(0x202e);
  const named = { ...report, findings: [{ ...finding, file: `src/${bell}a${override}sj.js` }] };
  for (const all of [false, true]) {
    const shown = format(named, { all });
    assert.ok(!shown.includes(bell) && !shown.includes(override));
    assert.ok(shown.includes('src/\\u0007a\\u202esj.js'));
  }
  const json = toJson(named);
  assert.ok(!json.includes(override));
  assert.equal(JSON.parse(json).findings[0].file, named.findings[0].file);
});

test('real code comes before test files and SQL comes before versions', (t) => {
  const dir = project(t, {
    'package.json': JSON.stringify({ name: 'sample', private: true, dependencies: { pg: '8.10.0' } }),
    'test/helper.js': DYNAMIC,
    'src/a.test.js': DYNAMIC,
    'src/zoo.js': DYNAMIC,
    'Dockerfile': 'FROM postgres:12\n',
  });
  const report = runDefense('check', dir);
  assert.equal(report.overview.warnings.inTestFiles, 2);
  const text = format(report, { project: dir });
  assert.match(text, /src\/zoo\.js:3, src\/a\.test\.js:3, test\/helper\.js:3/);
  assert.ok(text.indexOf('SQL text and input (3)') > 0);
  assert.ok(text.indexOf('SQL text and input (3)') < text.indexOf('Versions with known holes'));
  assert.match(text, /^Warnings: \d+ \(2 in test files\)\./m);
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
  assert.equal(notices.length, 9);
  assert.equal(report.overview.notices, 9);
  assert.equal(report.overview.warnings.total, 1);
  assert.deepEqual(report.overview.filesReadByKind, { javascript: 2, typescript: 8, sql: 0, other: 1 });
  const first = report.controls.find((c) => c.id === '01');
  assert.equal(first.status, 'needs-review');
  assert.deepEqual([...new Set(first.evidence.map((e) => e.file))], ['src/z.js']);
  assert.equal(report.evidenceTruncation.truncated, false);
  const text = format(report);
  assert.match(text, /^Not followed: .*SQL text in TypeScript \(8 files\)\. Read the callers of your query helpers yourself\.$/m);
  assert.doesNotMatch(text, /project-aware/);

  // A project with TypeScript only: no warning, and the report says what that is worth.
  const typed = runDefense('check', project(t, { 'src/a.ts': 'db.query(`DELETE FROM t WHERE id = ${id}`);\n' }));
  assert.equal(typed.overview.warnings.total, 0);
  assert.ok(format(typed).includes('Warnings: 0. ' + STATEMENT));
  assert.match(STATEMENT, /it does not show that the app is safe/);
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
    { file: 'src/a.js', control: '01', line: 3, check: 'value_not_already_quote_doubled' },
  ]);
  assert.match(format(report), /^Automatic edits: 1 possible \(apply\)\. Check that the value was not already quote-doubled/m);
  const applied = runDefense('apply', dir);
  const text = format(applied);
  assert.match(text, /^Automatic edits: 1 applied\. Check that the value was not already quote-doubled/m);
  assert.match(text, /^Change set \S+\. Undo all of it: /m);
  assert.deepEqual(applied.overview.automaticEdits, { proposed: 1, applied: 1 });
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
  assert.equal(run.results.length, report.overview.warnings.total + report.candidates.length);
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
  assert.match(notes, /SQL text in 1 TypeScript file\(s\) was not analysed/);
  assert.ok(!run.results.some((r) => r.ruleId === 'NPD39'));
  assert.ok(toSarif(report, { postQuantum: true }).runs[0].results.some((r) => r.ruleId === 'NPD39'));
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
  const unread = scan({ 'src/a.js': 'const a = \n' });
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
});

test('reports of v0.31 stay comparable, and a report of this version cannot claim a proof', (t) => {
  const report = runDefense('check', project(t, { 'src/a.js': DYNAMIC, 'src/b.ts': 'export {};\n' }));
  const old = JSON.parse(JSON.stringify(report));
  old.scanFingerprint.rulesetVersion = '0.31.0';
  delete old.absenceProof.noKnownGapInSelectedFiles;
  delete old.overview;
  for (const f of old.findings) delete f.kind;
  const result = diff(old, report);
  assert.deepEqual(result.newWarnings, { total: 0, postQuantum: 0 });
  assert.equal(result.summary.unchanged, report.findings.length);
  assert.match(format({ command: 'diff', diff: result }), /different versions of this tool \(0\.31\.0 and /);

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
