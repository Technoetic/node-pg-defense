'use strict';

// What test/internal-errors.test.cjs checks for the files of a package, for the steps around them: the list of files, the
// packages that package.json and the lock files name, and the report that is made from the results.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { spawnSync } = require('node:child_process');

const { InternalErrors } = require('../lib/internal-errors.cjs');
const { someText } = require('../lib/json-texts.cjs');
const { scanProject } = require('../lib/workspace.cjs');
const { exitCodeFor, format, runDefense } = require('../scripts/pg-defense.cjs');

const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');
const fault = path.join(__dirname, 'fixtures/internal-errors/fault.cjs');

const DB = "const { Pool } = require('pg');\nconst pool = new Pool({ ssl: { rejectUnauthorized: false } });\nexports.run = (text, values) => pool.query(text, values);\n";
const ROUTES =
  "const app = require('express')();\nconst { run } = require('./db');\n" +
  'app.get("/a", (req) => run(`SELECT id FROM t ORDER BY ${req.query.sort}`));\n' +
  'app.get("/b", (req) => run(`SELECT id FROM t WHERE id = ${Number(req.query.id)}`));\n';
const EDITABLE = "const { Pool } = require('pg');\nconst db = new Pool();\nconst find = (id) => db.query(`SELECT id FROM t WHERE name = '${id}'`);\nmodule.exports = { find };\n";
const APP = { 'src/db.js': DB, 'src/routes.js': ROUTES, 'src/edit.js': EDITABLE, 'postgresql.conf': "ssl_groups = 'X25519Kyber768Draft00'\n" };

function project(t, files, manifest = { dependencies: { pg: '8.23.0', express: '5.2.1' } }) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'npd-report-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const [name, text] of Object.entries({ 'package.json': typeof manifest === 'string' ? manifest : JSON.stringify(manifest), ...files })) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), text);
  }
  return root;
}

// faulty: "module#function" of lib/ that fails on every call, or null for the tool as it is.
function run(faulty, ...args) {
  const env = { ...process.env, GIT_CEILING_DIRECTORIES: os.tmpdir(), ...(faulty ? { NPD_FAULT: faulty, NPD_FAULT_ALWAYS: '1' } : {}) };
  const { status, stdout, stderr } = spawnSync(process.execPath, [...(faulty ? ['-r', fault] : []), cli, ...args], { encoding: 'utf8', env, windowsHide: true });
  return { status, stdout, stderr };
}
const json = (faulty, dir) => {
  const out = run(faulty, 'check', '--project', dir, '--json');
  return { ...out, report: JSON.parse(out.stdout) };
};
const levels = (report) => report.sqlSites.sites.map((s) => s.level);

// Runs while the file system fails for the paths that isMeant() picks, with an error that is none of the file system.
function withBroken(isMeant, body) {
  const real = fs.lstatSync;
  fs.lstatSync = (p, ...rest) => {
    if (isMeant(String(p).replaceAll('\\', '/'))) throw new TypeError('the code of the app');
    return real(p, ...rest);
  };
  try {
    return body();
  } finally {
    fs.lstatSync = real;
  }
}

function compare(t, before, after) {
  const out = project(t, {});
  const paths = [before, after].map((report, i) => {
    fs.writeFileSync(path.join(out, `${i}.json`), JSON.stringify(report));
    return path.join(out, `${i}.json`);
  });
  const { status, stdout, stderr } = run(null, 'diff', '--before', paths[0], '--after', paths[1], '--json', '--fail-on-new-warning');
  assert.ok(stdout, stderr);
  return { status, diff: JSON.parse(stdout).diff };
}

const nested = (depth, inner) => '{"a":'.repeat(depth) + inner + '}'.repeat(depth);

test('a package.json of any depth is read, and what stands deep in it counts', (t) => {
  for (const field of ['"overrides"', '"resolutions"', '"pnpm":{"overrides"'])
    for (const [inner, isEditable] of [['"1.0.0"', true], ['{"pg":"npm:other@1.0.0"}', false]]) {
      const text = `{"dependencies":{"pg":"8.23.0"},${field}:${nested(20_000, inner)}${field.includes('pnpm') ? '}' : ''}}`;
      const { status, report, stderr } = json(null, project(t, APP, text));
      assert.deepEqual([status, stderr, report.internalErrors], [0, '', undefined], field);
      assert.equal(report.driverEligibleForAutomaticEdit, isEditable, field + inner);
      assert.equal(report.stack, isEditable ? 'pg' : 'unconfirmed');
    }
});

test('a dependency that is no text ends no run', (t) => {
  for (const value of ['{"toString":1}', '{"toString":1,"valueOf":1}', '[[]]', 'null', '7'])
    for (const field of ['dependencies', 'peerDependencies', 'optionalDependencies']) {
      const { report, status } = json(null, project(t, APP, `{"${field}":{"pg":${value}}}`));
      assert.deepEqual([status, report.stack, report.internalErrors], [0, 'unconfirmed', undefined], field + value);
    }
});

test('names and texts are told apart, and the place in a list is no name', () => {
  const value = { a: [{ 'x/pg': '1' }, 'pg'], b: null, c: 4 };
  const seen = [];
  assert.equal(someText(value, (text, isName) => void seen.push([text, isName])), false);
  assert.deepEqual(seen.sort(), [['1', false], ['a', true], ['b', true], ['c', true], ['pg', false], ['x/pg', true]]);
  assert.equal(someText(value, (text) => text === 'pg'), true);
  for (const nothing of [null, undefined, 1, [], {}]) assert.equal(someText(nothing, () => true), false);
});

const PACKAGE_FAULT = 'json-texts.cjs#someText';

test('without the packages the report has everything else, and says what it does not know', (t) => {
  const dir = project(t, APP);
  const clean = json(null, dir).report;
  const { status, report, stderr } = json(PACKAGE_FAULT, dir);
  assert.equal(status, 0);
  assert.match(stderr, /^INTERNAL ERROR: this tool failed in 1 file \(package\.json\), which was not analysed to the end\./);
  assert.ok(report.internalErrors.some((e) => e.file === 'package.json' && e.step === 'packages'));
  assert.deepEqual([report.stack, report.driverEligibleForAutomaticEdit, report.overview.postgresqlConfirmed], ['unconfirmed', false, false]);
  // None of the places hangs on it.
  for (const key of ['sqlSites', 'findings', 'candidates', 'rowScope']) assert.deepEqual(report[key], clean[key], key);
  assert.deepEqual([report.coverageFingerprint.complete, report.absenceProof.noKnownGapInSelectedFiles], [false, false]);
  const text = run(PACKAGE_FAULT, 'check', '--project', dir).stdout;
  assert.match(text, /^An internal error kept this tool from telling which packages this one uses/m);
  assert.doesNotMatch(text, /names no PostgreSQL driver|Resolve the driver identity/);
  assert.match(text, /^Automatic edits: 1 possible, but apply changes nothing/m);
  for (const option of ['incomplete', 'warning', 'candidate']) assert.equal(run(PACKAGE_FAULT, 'check', '--project', dir, `--fail-on-${option}`).status, 3);
  assert.equal(run(PACKAGE_FAULT, 'check', '--project', dir, '--sarif').status, 0);
});

test('nobody says that the driver is missing when the packages could not be recognised', (t) => {
  const plain = { 'src/a.js': 'exports.a = 1;\n' };
  const ends = (faulty, dir, command = 'check') => {
    const { status, stderr } = run(faulty, command, '--project', dir, '--json');
    return [status, stderr && /^\{/.test(stderr) ? JSON.parse(stderr).errorCode : null];
  };
  for (const dependencies of [{ pg: '8.23.0' }, { pg: '8.23.0', mysql2: '3.0.0' }]) {
    const dir = project(t, plain, { dependencies });
    assert.deepEqual(ends(null, dir), [0, null]);
    assert.deepEqual(ends(PACKAGE_FAULT, dir), [0, null]);
    assert.deepEqual(ends(PACKAGE_FAULT, dir, 'apply'), [1, 'FILE_NOT_ANALYSED']);
  }
  // Without an error a package for another database is refused as before.
  assert.deepEqual(ends(null, project(t, plain, { dependencies: { mysql2: '3.0.0' } })), [1, 'MISSING_PG_EVIDENCE']);
});

test('apply and the installer change nothing when the packages could not be recognised', (t) => {
  const dir = project(t, APP);
  const out = run(PACKAGE_FAULT, 'apply', '--project', dir);
  assert.deepEqual([out.status, out.stdout], [1, '']);
  assert.match(out.stderr, /^INTERNAL ERROR: .* Nothing was changed/);
  const code = `const { installAndApply } = require(${JSON.stringify(path.resolve(__dirname, '../scripts/install.cjs'))});
    installAndApply({ host: 'claude', project: process.argv[1] }, async () => console.log('registered')).then(() => console.log('done'), (e) => console.log(e.code));`;
  const env = { ...process.env, GIT_CEILING_DIRECTORIES: os.tmpdir(), NPD_FAULT: PACKAGE_FAULT, NPD_FAULT_ALWAYS: '1' };
  assert.equal(spawnSync(process.execPath, ['-r', fault, '-e', code, dir], { encoding: 'utf8', env }).stdout, 'FILE_NOT_ANALYSED\n');
  assert.equal(fs.readFileSync(path.join(dir, 'src/edit.js'), 'utf8'), EDITABLE);
});

test('diff calls no place new or fixed because one report does not know whether apply can edit it', (t) => {
  // With the override apply edits nothing, and the place stands under another text.
  for (const overrides of [{}, { pg: 'npm:other@1.0.0' }]) {
    const dir = project(t, APP, { dependencies: { pg: '8.23.0', express: '5.2.1' }, overrides });
    const [clean, faulty] = [null, PACKAGE_FAULT].map((name) => json(name, dir).report);
    for (const [a, b, side] of [[clean, faulty, 'after'], [faulty, clean, 'before']]) {
      const { diff, status } = compare(t, a, b);
      assert.deepEqual([diff.appeared, diff.disappeared, diff.revealed], [[], [], []], side);
      for (const u of diff.unassessed) assert.deepEqual([u.file, u.side, u.reason], ['src/edit.js', side, 'packages:not_recognised']);
      if (side === 'after') assert.equal(status, 3);
    }
  }
});

test('an error that hides whether another package stands above this one holds apply back', (t) => {
  const dir = project(t, APP);
  const errors = new InternalErrors();
  const above = path.dirname(dir).replaceAll('\\', '/') + '/pnpm-workspace.yaml';
  const scanned = withBroken((p) => p === above, () => scanProject(dir, errors));
  assert.deepEqual([scanned.stack, scanned.canTransformPg], ['pg', null]);
  assert.deepEqual(errors.list.map(({ file, step }) => [file, step]), [[null, 'packages']]);
  // What is known to speak against an edit still does.
  const other = project(t, APP, { dependencies: { express: '5.2.1' } });
  assert.equal(withBroken((p) => p.endsWith('/pnpm-workspace.yaml'), () => scanProject(other, new InternalErrors())).canTransformPg, false);
  // Without a list for the errors they are thrown.
  assert.throws(() => withBroken((p) => p === above, () => scanProject(dir)), TypeError);
});

test('package information that the SQL list lacks makes no place harmless', (t) => {
  const dir = project(t, { ...APP, 'tsconfig.json': '{"compilerOptions":{"baseUrl":"."}}' });
  assert.ok(levels(json(null, dir).report).includes('low'));
  const { report } = json('sites/project.cjs#Project.addAlias', dir);
  assert.deepEqual(report.internalErrors.map(({ file, step }) => [file, step]), [['tsconfig.json', 'sql_list']]);
  assert.ok(!levels(report).includes('low'));
  assert.equal(report.sqlSites.finished, false);
});

test('a file that an error kept from being read is named, and nothing counts as harmless then', (t) => {
  const dir = project(t, { ...APP, 'src/other.js': 'exports.a = 1;\n', 'db/a.sql': "SELECT pg_notify('a', 'b');\n" });
  const clean = runDefense('check', dir);
  assert.ok(levels(clean).includes('low'));
  const report = withBroken((p) => p.endsWith('/src/other.js'), () => runDefense('check', dir));
  assert.deepEqual(report.internalErrors.map(({ file, step }) => [file, step]), [['src/other.js', 'file_list']]);
  assert.deepEqual(report.skipped.map(({ file, reasonCode }) => [file, reasonCode]), [['src/other.js', 'internal_error']]);
  assert.deepEqual([report.coverageFingerprint.complete, report.sqlSites.finished], [false, false]);
  assert.ok(!levels(report).includes('low'));
  // It could hold the setting that makes the database read-only.
  const of31 = ({ findings }) => findings.filter((f) => f.file === 'db/a.sql' && f.control === '31').length;
  assert.ok(of31(report) > of31(clean));
  const text = format(report, { project: dir });
  assert.match(text, /^Skipped: 1 file with an internal error \(src\/other\.js\)\.$/m);
  assert.match(text, /^Values are followed from file to file/m);
  assert.doesNotMatch(text, /the code of the app/);
  for (const [a, b] of [[clean, report], [report, clean]]) {
    const { diff } = compare(t, a, b);
    assert.deepEqual([diff.appeared, diff.disappeared], [[], []]);
  }
  assert.throws(() => withBroken((p) => p.endsWith('/src/other.js'), () => runDefense('apply', dir)), { code: 'FILE_NOT_ANALYSED' });
  // A folder that could not be looked at.
  const folder = withBroken((p) => p.endsWith('/db/package.json'), () => runDefense('check', dir));
  assert.deepEqual(folder.internalErrors.map(({ file, step }) => [file, step]), [['db', 'file_list']]);
  // An answer of the file system is no fault of this tool.
  const denied = Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES', syscall: 'lstat' });
  const real = fs.lstatSync;
  fs.lstatSync = (p, ...rest) => {
    if (String(p).endsWith('other.js')) throw denied;
    return real(p, ...rest);
  };
  try {
    const { internalErrors, skipped } = runDefense('check', dir);
    assert.deepEqual([internalErrors, skipped.map((s) => s.reasonCode)], [undefined, ['unreadable']]);
  } finally {
    fs.lstatSync = real;
  }
});

test('without a file to read there is no report, and the error says why', (t) => {
  const dir = project(t, APP);
  const inside = dir.replaceAll('\\', '/') + '/';
  assert.throws(() => withBroken((p) => p.startsWith(inside), () => runDefense('check', dir)), { code: 'NOTHING_TO_READ', message: /internal error/ });
  // package.json alone costs what it says.
  const report = withBroken((p) => p === inside + 'package.json', () => runDefense('check', dir));
  assert.deepEqual([report.stack, report.driverEligibleForAutomaticEdit], ['unconfirmed', false]);
  assert.ok(report.findings.length);
  for (const text of ['{', '[]', 'null', '"x"']) assert.throws(() => scanProject(project(t, APP, text), new InternalErrors()), { code: 'INVALID_MANIFEST' });
});

test('an error while Git is asked costs its ignore rules and not the report', (t) => {
  const dir = project(t, { ...APP, 'broken-git.cjs': '' });
  const preload = path.join(project(t, { 'preload.cjs': "require('node:child_process').spawnSync = () => { throw new TypeError('x'); };\n" }), 'preload.cjs');
  const { status, stdout } = spawnSync(process.execPath, ['-r', preload, cli, 'check', '--project', dir], { encoding: 'utf8', env: { ...process.env, GIT_CEILING_DIRECTORIES: os.tmpdir() } });
  assert.equal(status, 0);
  assert.match(stdout, /^INTERNAL ERROR: /m);
  assert.match(stdout, /^Git's ignore rules were not used, .* kept it from asking Git\.$/m);
});

// The parts of the report that are made from the results, and the function that makes each.
const PARTS = {
  positiveControl: 'contracts.cjs#runPositiveControlCanary',
  advisoryVintage: 'advisories.cjs#assessAdvisoryVintage',
  coverageFingerprint: 'contracts.cjs#computeCoverageFingerprint',
  pqcFeasibility: 'contracts.cjs#assessPqcFeasibility',
  evidenceTruncation: 'contracts.cjs#computeEvidenceTruncation',
  replacementChain: 'contracts.cjs#buildReplacementChain',
  crossLayerConvergence: 'contracts.cjs#assessCrossLayerConvergence',
  measuredVsPredicted: 'contracts.cjs#compareMeasuredAndPredicted',
  neighbourDensityAnomaly: 'contracts.cjs#scoreNeighbourDensity',
  specificFirstPathway: 'contracts.cjs#buildSpecificFirstPathway',
  unitConsensusEnvelope: 'contracts.cjs#buildUnitConsensusEnvelope',
  driverCoverageCluster: 'contracts.cjs#buildDriverCoverageCluster',
  freshnessRevisitLadder: 'contracts.cjs#buildFreshnessRevisitLadder',
  evidenceTriangulation: 'contracts.cjs#buildEvidenceTriangulation',
  cohortBiasSlice: 'contracts.cjs#buildCohortBiasSlice',
  periodicTimingSignal: 'contracts.cjs#buildPeriodicTimingSignal',
  surfaceHealthGate: 'contracts.cjs#buildSurfaceHealthGate',
  overview: 'report-text.cjs#buildOverview',
};

test('a part of the report that cannot be made is null and named, and the results stay', async (t) => {
  const dir = project(t, APP);
  const clean = json(null, dir).report;
  const names = Object.keys(PARTS);
  // Every part of the report is either in the table, or one of the results, or made with a value of its own in its place.
  const own = ['absenceProof', 'scanFingerprint', 'hndlInventory', 'controls'];
  const results = ['schemaVersion', 'command', 'stack', 'driverEligibleForAutomaticEdit', 'assessment', 'sqlSites', 'rowScope', 'transaction', 'summary', 'changedFiles', 'candidates', 'findings', 'skipped', 'notRead'];
  assert.deepEqual(Object.keys(clean).sort(), [...names, ...own, ...results].sort());
  for (const name of names) {
    const { status, report, stderr } = json(PARTS[name], dir);
    assert.equal(status, 0, name + stderr);
    assert.equal(report[name], null, name);
    assert.ok(report.internalErrors.some((e) => e.part === name && e.file === null), name);
    assert.match(stderr, /: the warnings are all listed, but something else is missing\.|covers all files|not analysed to the end/);
    assert.match(stderr, new RegExp(`^Parts of --json that are missing or not complete: .*\\b${name}\\b`, 'm'));
    for (const key of ['sqlSites', 'findings', 'candidates', 'controls', 'summary']) assert.deepEqual(report[key], clean[key], `${name} ${key}`);
    if (report.surfaceHealthGate) assert.notEqual(report.surfaceHealthGate.gate.state, 'no_tool_problem', name);
    for (const [a, b] of [[clean, report], [report, clean]]) {
      const { diff } = compare(t, a, b);
      assert.deepEqual([diff.appeared, diff.disappeared], [[], []], name);
    }
  }
});

test('without the checklist or a list of files behind it no file counts as looked at to the end', (t) => {
  const dir = project(t, APP);
  const clean = json(null, dir).report;
  for (const [faulty, part] of [['controls.cjs#assessControls', 'controls'], ['pqc-scan.cjs#buildCbom', 'pqcFeasibility'], ['tls-groups.cjs#hybridGroupSettings', 'pqcFeasibility'], [PARTS.driverCoverageCluster, 'driverCoverageCluster']]) {
    const { report } = json(faulty, dir);
    assert.ok(report.internalErrors.some((e) => e.part === part), faulty);
    assert.ok(Object.values(report.coverageFingerprint.paths).every((status) => status === 'internal_error'), faulty);
    assert.deepEqual(report.findings, clean.findings);
    assert.notEqual(report.pqcFeasibility.verdict, 'ready_now');
  }
  for (const faulty of ['contracts.cjs#computeScanFingerprint', 'contracts.cjs#assessAbsenceProof']) {
    const { report } = json(faulty, dir);
    assert.deepEqual([report.findings, report.scanFingerprint.rulesetVersion], [clean.findings, clean.scanFingerprint.rulesetVersion]);
    for (const [a, b] of [[clean, report], [report, clean]]) assert.deepEqual([compare(t, a, b).diff.appeared, compare(t, a, b).diff.disappeared], [[], []], faulty);
  }
});

test('the text and SARIF come in a plain form when the usual one fails', (t) => {
  const dir = project(t, { ...APP, 'src/app.ts': 'export const a: number = 1;\n', 'src/\u202ehidden.js': ROUTES });
  const clean = json(null, dir).report;
  const places = [...clean.findings.filter((f) => f.kind !== 'notice'), ...clean.candidates];
  assert.ok(places.length > 4);
  for (const faulty of ['report-text.cjs#formatReport', 'report-text.cjs#buildOverview', 'warning-kind.cjs#titleOf']) {
    const { status, stdout } = run(faulty, 'check', '--project', dir);
    assert.equal(status, 0, faulty);
    assert.match(stdout, /^INTERNAL ERROR: this tool failed /m);
    assert.match(stdout, /^This is a plain list, because the usual report could not be written\./m);
    for (const { file, line, control } of places) assert.ok(stdout.includes(`${file.replace('\u202e', '\\u202e')}:${line} [${control}]`), `${faulty} ${file}:${line}`);
    for (const { file, line, level, automaticEdit } of clean.sqlSites.sites) if (level !== 'first' && !automaticEdit) assert.ok(stdout.includes(`${level === 'check' ? 'to check' : 'low'} ${file.replace('\u202e', '\\u202e')}:${line} `));
    assert.doesNotMatch(stdout, /\u202e|Unexpected token/);
    assert.equal(run(faulty, 'check', '--project', dir, '--fail-on-warning').status, 3, faulty);
  }
  const count = (stdout) => JSON.parse(stdout).runs[0].results.length;
  const usual = run(null, 'check', '--project', dir, '--sarif', '--pqc');
  for (const faulty of ['sarif.cjs#toSarif', 'sarif.cjs#repositoryPrefix', 'report-text.cjs#buildOverview']) {
    const { status, stdout, stderr } = run(faulty, 'check', '--project', dir, '--sarif', '--pqc');
    assert.equal(status, 0, faulty);
    assert.match(stderr, /^INTERNAL ERROR/);
    assert.equal(count(stdout), count(usual.stdout), faulty);
    const [{ invocations, results }] = JSON.parse(stdout).runs;
    assert.equal(invocations[0].toolExecutionNotifications[0].level, 'error');
    assert.ok(results.every((r) => /^NPD\d\d$/.test(r.ruleId) && r.message.text && r.locations[0].physicalLocation.region.startLine > 0));
    assert.equal(run(faulty, 'check', '--project', dir, '--sarif', '--fail-on-candidate').status, 3);
  }
});

test('the plain form needs nothing that can fail with the usual one', (t) => {
  const report = runDefense('check', project(t, APP));
  report.overview = null;
  report.internalErrors = [{ file: null, step: 'no such step', error: 'TypeError', at: null }];
  const text = format(report, {});
  assert.match(text, /^INTERNAL ERROR: this tool failed, and this report is not complete\./m);
  assert.match(text, /^warning src\/routes\.js:3 \[10\]/m);
  assert.equal(exitCodeFor(report, { '--fail-on-warning': true }), 3);
});

test('apply says what it edited when the report about it fails', (t) => {
  const dir = project(t, APP);
  const { status, stdout } = run('report-text.cjs#formatReport', 'apply', '--project', dir);
  assert.equal(status, 0);
  const [folder] = fs.readdirSync(path.join(dir, '.node-pg-defense')).filter((name) => /^\d{13}-/.test(name));
  assert.match(stdout, /^INTERNAL ERROR: this tool failed while it wrote the report\. The edits below were made before that\.$/m);
  assert.doesNotMatch(stdout, /Nothing was changed/);
  assert.ok(stdout.includes(`Edited 1 place(s). Change set ${folder}. Undo all of it: node `));
  assert.match(stdout, /^edited src\/edit\.js:3 /m);
  assert.match(fs.readFileSync(path.join(dir, 'src/edit.js'), 'utf8'), /name = \$1/);
  // An error before that stops apply while nothing is changed.
  const second = project(t, APP);
  assert.equal(run('report-text.cjs#buildOverview', 'apply', '--project', second).status, 1);
  assert.equal(fs.readFileSync(path.join(second, 'src/edit.js'), 'utf8'), EDITABLE);
});

test('what goes to standard error beside JSON and SARIF cannot end the run', (t) => {
  const dir = project(t, { ...APP, 'src/hunter2.js': ROUTES });
  for (const flag of ['--json', '--sarif']) {
    const { status, stdout, stderr } = run('unicode.cjs#showHidden', 'check', '--project', dir, flag);
    // JSON needs nothing of it but the text of a warning.
    assert.equal(status, 0, stderr);
    assert.ok(JSON.parse(stdout));
    assert.match(stderr, /^INTERNAL ERROR/);
    assert.doesNotMatch(stderr, /Unexpected token|ENGINE_ERROR/);
    assert.equal(run('unicode.cjs#showHidden', 'check', '--project', dir, flag, '--fail-on-warning').status, 3);
  }
});

test('apply names its edits also when the JSON cannot be written', (t) => {
  const dir = project(t, APP);
  const preload = path.join(project(t, { 'preload.cjs': "const real = JSON.stringify;\nJSON.stringify = (value, ...rest) => {\n  if (value?.command === 'apply' && value.transaction) throw new RangeError('Invalid string length');\n  return real(value, ...rest);\n};\n" }), 'preload.cjs');
  const env = { ...process.env, GIT_CEILING_DIRECTORIES: os.tmpdir() };
  const { status, stderr } = spawnSync(process.execPath, ['-r', preload, cli, 'apply', '--project', dir, '--json'], { encoding: 'utf8', env });
  assert.equal(status, 1);
  const error = JSON.parse(stderr);
  assert.deepEqual(error.changedFiles, ['src/edit.js']);
  assert.ok(fs.existsSync(path.join(dir, '.node-pg-defense', error.transaction)));
  assert.match(error.error, /The files were edited before that: src\/edit\.js\./);
  assert.match(fs.readFileSync(path.join(dir, 'src/edit.js'), 'utf8'), /name = \$1/);
});

test('a schema or a lock file that an error kept from being read leaves the driver and the edit open', (t) => {
  const schema = { 'schema.prisma': 'datasource db {\n  provider = "postgresql"\n}\n', 'src/a.js': 'exports.a = 1;\n' };
  const isSchema = (p) => p.endsWith('/schema.prisma');
  for (const dependencies of [{ mysql2: '3.0.0' }, {}]) {
    const dir = project(t, schema, { dependencies });
    const report = withBroken(isSchema, () => runDefense('check', dir));
    assert.deepEqual([report.stack, report.internalErrors[0].file], ['unconfirmed', 'schema.prisma']);
    assert.match(format(report, {}), /^An internal error kept this tool from telling which packages/m);
    assert.throws(() => withBroken(isSchema, () => runDefense('apply', dir)), { code: 'FILE_NOT_ANALYSED' });
  }
  const dir = project(t, { ...APP, 'package-lock.json': '{"lockfileVersion":3,"packages":{}}' });
  const clean = runDefense('check', dir);
  const report = withBroken((p) => p.endsWith('/package-lock.json') && p.startsWith(dir.replaceAll('\\', '/')), () => runDefense('check', dir));
  assert.deepEqual([report.driverEligibleForAutomaticEdit, report.candidates], [false, clean.candidates]);
  assert.doesNotMatch(format(report, {}), /Resolve the driver identity/);
});

test('an answer of the file system or of the permissions of Node.js is no fault of this tool', (t) => {
  const dir = project(t, APP);
  const real = fs.lstatSync;
  for (const extra of [{ code: 'EACCES', syscall: 'lstat' }, { code: 'ERR_ACCESS_DENIED' }]) {
    fs.lstatSync = (p, ...rest) => {
      if (String(p).endsWith('pnpm-workspace.yaml')) throw Object.assign(new Error('denied'), extra);
      return real(p, ...rest);
    };
    try {
      assert.throws(() => runDefense('check', dir), { code: extra.code });
    } finally {
      fs.lstatSync = real;
    }
  }
});

test('diff takes no control for a new one when the earlier report lost its checklist', (t) => {
  const dir = project(t, APP);
  const before = json('controls.cjs#assessControls', dir).report;
  assert.deepEqual(before.controls, []);
  fs.writeFileSync(path.join(dir, 'src/more.js'), ROUTES);
  const { diff } = compare(t, before, json(null, dir).report);
  assert.deepEqual([diff.addedControlIds, diff.revealed], [[], []]);
  assert.ok(diff.newWarnings.total > 0);
});
