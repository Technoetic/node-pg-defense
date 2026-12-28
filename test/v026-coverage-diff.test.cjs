'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawnSync } = require('node:child_process');
const { computeCoverageFingerprint } = require('../lib/report-coverage.cjs');
const { computeScanFingerprint, diffDefenseReports: diff } = require('../lib/contracts.cjs');
const { runDefense, format } = require('../scripts/pg-defense.cjs');
const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-coverage-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, 'app');
  fs.mkdirSync(dir);
  const write = (name, data) => fs.writeFileSync(path.join(dir, name), data);
  write('package.json', JSON.stringify({ name: 'sample', private: true, dependencies: { pg: '8.21.0' } }));
  write('app.js', 'module.exports = 17;\n');
  const run = (command, ...args) => {
    const p = spawnSync(process.execPath, [cli, command, ...args, '--json'], {
      cwd: root,
      encoding: 'utf8',
      env: { ...process.env, GIT_CEILING_DIRECTORIES: root },
    });
    assert.ifError(p.error);
    return { exit: p.status, report: JSON.parse(p.stdout || p.stderr) };
  };
  const check = (...flags) => run('check', '--project', dir, ...flags);
  const compare = (before, after) => {
    for (const [file, report] of [['a.json', before], ['b.json', after]]) {
      fs.writeFileSync(path.join(root, file), JSON.stringify(report));
    }
    return run('diff', '--before', 'a.json', '--after', 'b.json');
  };
  return { dir, write, check, compare, run, scan: () => runDefense('check', dir) };
}

const row = (line, message, file = 'app.js', control = '01') => ({ file, control, line, message });
const legacy = (...findings) => ({ controls: [{ id: '01' }], findings });
const binary = Buffer.from([65, 0, 66]);

test('coverage fingerprint tracks scope, parse outcome and omission reason independently of content', () => {
  const files = [{ path: 'private\\clean.js', text: 'PRIVATE_SOURCE' }, { path: 'b.js', text: '1' }];
  const skipped = [{ file: 'other.js', reasonCode: 'binary' }, { file: 'a.js', reasonCode: 'invalid_utf8' }];
  const fp = computeCoverageFingerprint({ files, skipped });
  assert.match(fp.sha256, /^[a-f0-9]{64}$/);
  assert.equal(fp.complete, false);
  assert.equal(Object.keys(fp.paths).length, 4);
  assert.doesNotMatch(JSON.stringify(fp), /private|\.js|PRIVATE_SOURCE/);
  const reordered = [files[1], { path: 'private/clean.js', text: 'CHANGED' }];
  assert.deepEqual(fp, computeCoverageFingerprint({ files: reordered, skipped: [...skipped].reverse() }));
  assert.notEqual(computeScanFingerprint({ files }).sha256, computeScanFingerprint({ files: reordered }).sha256);
  assert.deepEqual(computeScanFingerprint({ files }), computeScanFingerprint({ files, skipped }));
  for (const sample of [
    { files },
    { files, skipped: [skipped[0]] },
    { files, skipped: [{ ...skipped[0], reasonCode: 'oversized' }, skipped[1]] },
    { files, skipped, parseFailedPaths: ['private/clean.js'] },
    { files: [{ path: 'renamed.js' }, files[1]], skipped },
  ]) assert.notEqual(fp.sha256, computeCoverageFingerprint(sample).sha256);
});

test('the real CLI separates corrected, unreadable and absent files without hiding other valid comparisons', (t) => {
  const { dir, write, check, compare } = fixture(t);
  const clean = check();
  assert.equal(clean.exit, 0);
  assert.equal(clean.report.coverageFingerprint.complete, true);
  write('note.js', 'const a = \n');
  const before = check('--fail-on-incomplete');
  assert.equal(before.exit, 3);
  assert.equal(before.report.findings.length, 1);
  assert.deepEqual(before.report.absenceProof.incompleteReasons, ['js_parse_incomplete']);
  write('note.js', 'const a = 123;\n');
  write('unrelated.js', binary);
  const fixed = check();
  assert.equal(fixed.exit, 0);
  const corrected = compare(before.report, fixed.report);
  assert.equal(corrected.exit, 0);
  assert.equal(corrected.report.diff.summary.disappeared, 1);
  assert.equal(corrected.report.diff.summary.unassessed, 0);
  fs.unlinkSync(path.join(dir, 'unrelated.js'));
  write('note.js', binary);
  const skipped = check('--fail-on-candidate');
  assert.equal(skipped.exit, 0);
  assert.equal(skipped.report.scanFingerprint.sha256, clean.report.scanFingerprint.sha256);
  assert.notEqual(skipped.report.coverageFingerprint.sha256, clean.report.coverageFingerprint.sha256);
  const missing = compare(before.report, skipped.report);
  assert.equal(missing.exit, 0);
  assert.equal(missing.report.diff.summary.disappeared, 0);
  assert.equal(missing.report.diff.summary.unassessed, 1);
  assert.equal(missing.report.diff.coverage.changed, true);
  assert.deepEqual(missing.report.diff.unassessed, [{ ...before.report.findings[0], side: 'after', reason: 'skipped:binary' }]);
  assert.match(format(missing.report), /unassessed note\.js:.*after=skipped:binary/);
  assert.equal(diff(skipped.report, before.report).unassessed[0].side, 'before');
  assert.equal(diff(before.report, clean.report).unassessed[0].reason, 'not_in_scan');
  assert.equal(diff(clean.report, clean.report).coverage.changed, false);
  assert.equal(fs.existsSync(path.join(dir, '.node-pg-defense')), false);
});

test('only affected paths lose absence evidence, including TypeScript, parsing and unchecked locks', (t) => {
  const { write, scan } = fixture(t);
  write('another.js', 'const x = \n');
  write('typed.ts', 'export const n: number = 42;\n');
  write('yarn.lock', '# lock\n');
  const partial = scan();
  assert.equal(partial.controls.length, 73);
  assert.equal(partial.coverageFingerprint.complete, false);
  assert.deepEqual(partial.absenceProof.incompleteReasons, [
    'js_parse_incomplete', 'unchecked_pnpm_or_yarn_lockfile', 'typescript_token_fallback_only',
  ]);
  const text = format(partial);
  assert.match(text, /^Not parsed: 1 JavaScript file \(another\.js\)\. Review them by hand\.$/m);
  assert.match(text, /^In 1 TypeScript file the rules outside the SQL list compare words only\.$/m);
  assert.match(text, /^Versions inside pnpm-lock\.yaml or yarn\.lock were not checked\.$/m);
  const names = ['app.js', 'another.js', 'typed.ts', 'yarn.lock'];
  const previous = { ...partial, findings: names.map((name) => row(7, 'Previous', name, '23')) };
  const d = diff(previous, { ...partial, findings: [] });
  assert.deepEqual(d.disappeared.map((f) => f.file), ['app.js']);
  assert.deepEqual(d.unassessed.map((f) => f.reason), [
    'js_parse_incomplete', 'typescript_token_fallback_only', 'unchecked_pnpm_or_yarn_lockfile',
  ]);
  assert.equal(diff(partial, partial).summary.unchanged, partial.findings.length);
  const { coverageFingerprint, ...old } = partial;
  old.scanFingerprint = { ...old.scanFingerprint, rulesetVersion: '0.25.0' };
  old.absenceProof = { ...old.absenceProof };
  delete old.absenceProof.coverageSha256;
  assert.equal(diff(previous, { ...old, findings: [] }).unassessed.length, 4);
});

test('strict CI exits 3 only when requested, wins over candidates, and never enables writes', (t) => {
  const { dir, write, run, check } = fixture(t);
  const both = ['--fail-on-candidate', '--fail-on-incomplete'];
  assert.equal(check(...both).exit, 0);
  const candidate = "const { Pool } = require('pg');\nconst db = new Pool();\n" +
    "exports.lookup = id => db.query(`SELECT id FROM people WHERE id = '${id}'`);\n";
  write('app.js', candidate);
  assert.equal(check(...both).exit, 2);
  write('typed.ts', 'export const n: number = 42;\n');
  const partial = check(...both);
  assert.equal(partial.exit, 3);
  assert.equal(partial.report.summary.plannedEdits, 1);
  assert.deepEqual(partial.report.absenceProof.incompleteReasons, ['typescript_token_fallback_only']);
  assert.equal(check('--fail-on-candidate').exit, 2);
  assert.equal(check().exit, 0);
  for (const cmd of ['apply', 'restore', 'diff']) {
    const result = run(cmd, '--fail-on-incomplete', ...(cmd === 'diff' ? [] : ['--project', dir]));
    assert.equal(result.exit, 1);
    assert.equal(result.report.errorCode, 'INVALID_OPTIONS');
  }
  assert.equal(fs.readFileSync(path.join(dir, 'app.js'), 'utf8'), candidate);
  assert.equal(fs.existsSync(path.join(dir, '.node-pg-defense')), false);
  const applied = run('apply', '--project', dir);
  assert.equal(applied.exit, 0);
  assert.equal(applied.report.assessment, 'source-before-edit');
  assert.deepEqual(applied.report.coverageFingerprint, partial.report.coverageFingerprint);
  assert.equal(run('restore', '--project', dir).exit, 0);
  assert.equal(fs.readFileSync(path.join(dir, 'app.js'), 'utf8'), candidate);
});

function permutations(rows) {
  if (rows.length < 2) return [rows];
  return rows.flatMap((row, i) =>
    permutations(rows.filter((_, j) => j !== i)).map((rest) => [row, ...rest]));
}

test('all 36 input orders agree on three distinct messages including normalized slashes and IDs', () => {
  const old = [row(10, 'One'), row(55, 'Two'), row(80, 'Three')];
  const next = [row(12, 'One'), row(57, 'Two'), row(82, 'Three')];
  const result = diff(legacy(...old), legacy(...next));
  assert.equal(result.summary.moved, 3);
  assert.deepEqual(result.moved.map((f) => [f.beforeLine, f.afterLine]).sort((a, b) => a[0] - b[0]),
    [[10, 12], [55, 57], [80, 82]]);
  for (const a of permutations(old)) {
    for (const b of permutations(next)) {
      assert.equal(JSON.stringify(diff(legacy(...a), legacy(...b))), JSON.stringify(result));
    }
  }
  assert.equal(diff(legacy(row(1, 'A', 'd\\f.js', 1)), legacy(row(1, 'A', 'd/f.js'))).summary.unchanged, 1);
  assert.equal(result.coverage.changed, null);
});

test('exact matches consume duplicates once, repeated messages remain grouped and changed text is reviewed', () => {
  const old = [row(7, 'Old'), row(3, 'Same'), row(3, 'Same'), row(15, 'Same')];
  const next = [row(7, 'Other'), row(3, 'Same'), row(6, 'Same')];
  const result = diff(legacy(...old), legacy(...next));
  assert.deepEqual(result.summary, {
    revealed: 0, appeared: 0, disappeared: 0, moved: 0, unchanged: 1, unassessed: 0, ambiguous: 2,
  });
  assert.deepEqual(result.ambiguous.map((g) => g.reason), ['multiple_candidates', 'message_changed']);
  assert.deepEqual(result.ambiguous[0].before.map((f) => f.line), [3, 15]);
  assert.deepEqual(result.ambiguous[0].after.map((f) => f.line), [6]);
  assert.equal(result.ambiguous[1].before[0].message, 'Old');
  assert.equal(result.ambiguous[1].after[0].message, 'Other');
  assert.match(format({ command: 'diff', diff: result }), /ambiguous app\.js .*multiple_candidates before=3,15 after=6/);
  assert.deepEqual(diff(legacy(...old.reverse()), legacy(...next.reverse())), result);
  const split = diff(legacy(row(1, 'A')), legacy(row(2, 'A'), row(3, 'A')));
  assert.equal(split.summary.ambiguous, 1);
  assert.equal(split.summary.appeared, 0);
  const changed = diff(legacy(row(7, 'One')), legacy(row(7, 'Other')));
  assert.equal(changed.summary.unchanged, 0);
  assert.equal(changed.summary.ambiguous, 1);
});

test('legacy skips, incomplete layers and retired controls carry uncertainty in either direction', () => {
  const old = legacy(row(10, 'old', 'src/a.js'), row(5, 'app'));
  const partial = { ...legacy(), skipped: [{ file: 'src\\a.js', reasonCode: 'oversized' }] };
  const d = diff(old, partial);
  assert.equal(d.coverage.changed, null);
  assert.equal(d.unassessed[0].reason, 'skipped:oversized');
  assert.equal(d.disappeared[0].file, 'app.js');
  assert.equal(diff(partial, old).unassessed[0].side, 'before');
  const unknown = { ...legacy(), absenceProof: { absentEverywhereIsProven: false } };
  assert.equal(diff(old, unknown).unassessed[0].reason, 'legacy_partial');
  unknown.absenceProof.incompleteReasons = ['future_unknown_layer'];
  assert.equal(diff(old, unknown).unassessed[0].reason, 'legacy_partial');
  assert.equal(diff(unknown, old).appeared.length, 0);
  const retired = { controls: [], findings: [] };
  assert.equal(diff(old, retired).unassessed[0].reason, 'control_not_evaluated');
  assert.equal(diff(retired, old).summary.revealed, 2);
});

test('damaged or contradictory coverage data fails closed, including via diff CLI', (t) => {
  const { write, scan, compare } = fixture(t);
  write('bad.js', binary);
  const report = scan();
  const fp = report.coverageFingerprint;
  const [id] = Object.keys(fp.paths);
  const reversed = { ...fp, paths: Object.fromEntries(Object.entries(fp.paths).reverse()) };
  assert.equal(diff(report, { ...report, coverageFingerprint: reversed }).coverage.changed, false);
  for (const coverageFingerprint of [
    null, {}, { ...fp, schema: 'unknown' }, { ...fp, sha256: '0'.repeat(64) }, { ...fp, complete: true },
    { ...fp, paths: { ...fp.paths, [id]: 'unknown' } }, { ...fp, paths: { [id]: 'read' } },
  ]) assert.throws(() => diff(report, { ...report, coverageFingerprint }), { code: 'INVALID_REPORT' });
  for (const overrides of [
    { skipped: [] }, { skipped: [{ file: 'other.js', reasonCode: 'binary' }] },
    { summary: { scannedFiles: 100 } }, { scanFingerprint: { fileCount: 0 } },
    { absenceProof: { absentEverywhereIsProven: true } },
    { absenceProof: { incompleteReasons: ['js_parse_incomplete'] } },
    { absenceProof: { layers: { jsAst: 'partial' } } },
    { summary: { skippedByReason: { oversized: 1 } } },
    { findings: [row(1, 'skipped', 'bad.js')] }, { findings: [row(3, 'not present', 'not-seen.js')] },
  ]) assert.throws(() => diff({ ...report, ...overrides }, report), { code: 'INVALID_REPORT' });
  const { coverageFingerprint, ...withoutCoverage } = report;
  assert.throws(() => diff(withoutCoverage, report), { code: 'INVALID_REPORT' });
  assert.equal(compare(legacy({}), report).report.errorCode, 'INVALID_REPORT');
  const rejected = compare(report, { ...report, coverageFingerprint: { ...fp, sha256: 'SYNTHETIC_PRIVATE' } });
  assert.equal(rejected.exit, 1);
  assert.equal(rejected.report.errorCode, 'INVALID_REPORT');
  assert.doesNotMatch(JSON.stringify(rejected.report), /SYNTHETIC_PRIVATE/);
});

test('a coverage inventory from another scan cannot override the recorded limitations', (t) => {
  const { write, scan, compare } = fixture(t);
  const clean = scan();
  write('note.js', 'const broken = \n');
  const parse = scan();
  assert.equal(parse.absenceProof.coverageSha256, parse.coverageFingerprint.sha256);
  write('note.js', 'const good = 1;\n');
  write('app.js', 'const broken = \n');
  const other = scan();
  assert.deepEqual(parse.absenceProof.incompleteReasons, other.absenceProof.incompleteReasons);
  assert.equal(compare(clean, { ...parse, coverageFingerprint: other.coverageFingerprint }).report.errorCode, 'INVALID_REPORT');
  const wrong = computeCoverageFingerprint({ files: [
    { path: 'package.json' }, { path: 'app.js' }, { path: 'note.ts' },
  ] });
  assert.equal(wrong.complete, parse.coverageFingerprint.complete);
  assert.equal(Object.keys(wrong.paths).length, Object.keys(parse.coverageFingerprint.paths).length);
  const mixed = { ...parse, findings: [], coverageFingerprint: wrong };
  assert.equal(compare(clean, mixed).report.errorCode, 'INVALID_REPORT');
  assert.equal(compare(clean, { ...clean, findings: parse.findings }).report.errorCode, 'INVALID_REPORT');
  assert.throws(() => diff(clean, {
    ...clean, absenceProof: { ...clean.absenceProof, incompleteReasons: ['js_parse_incomplete'] },
  }), { code: 'INVALID_REPORT' });
  // A v0.25.0 report has direct skips but no inventory.
  write('note.js', binary);
  const { coverageFingerprint, ...old } = scan();
  old.scanFingerprint.rulesetVersion = '0.25.0';
  delete old.absenceProof.coverageSha256;
  const legacyResult = compare(parse, old);
  assert.equal(legacyResult.exit, 0);
  assert.equal(legacyResult.report.diff.coverage.changed, null);
  assert.equal(legacyResult.report.diff.unassessed[0].reason, 'skipped:binary');
});

test('the comparison preserves all rows across reorderings, including repeated and new controls', () => {
  const a = legacy(row(2, 'A'), row(2, 'A'), row(2, 'B'), row(7, 'B'), row(8, 'C'), row(1, 'D', 'gone.js'));
  const b = legacy(row(4, 'A'), row(6, 'A'), row(2, 'B'), row(3, 'B'), row(99, 'D'), row(1, 'E', 'new.js'),
    row(8, 'F', 'next.js', '02'));
  b.controls.push({ id: 2 });
  const d = diff(a, b);
  const shares = d.summary.unchanged + d.moved.length;
  const pending = (side) => d.ambiguous.reduce((n, group) => n + group[side].length, 0);
  assert.equal(shares + pending('before') + d.disappeared.length, a.findings.length);
  assert.equal(shares + pending('after') + d.appeared.length + d.revealed.length, b.findings.length);
  assert.deepEqual(d.summary, {
    revealed: 1, appeared: 1, disappeared: 1, moved: 1, unchanged: 1, unassessed: 0, ambiguous: 2,
  });
  assert.deepEqual(diff({ ...a, findings: a.findings.reverse() },
    { ...b, findings: b.findings.reverse(), controls: b.controls.reverse() }), d);
});
