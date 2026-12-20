'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildEvidenceTriangulation, diffDefenseReports } = require('../lib/contracts.cjs');
const implementation = require('../lib/evidence-triangulation.cjs');
const { runDefense } = require('../scripts/pg-defense.cjs');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const subject = { scanSha256: 'a'.repeat(64), coverageSha256: 'b'.repeat(64), contextSha256: 'c'.repeat(64) };
const claimId = 'control:72:directory-test';
const make = (x, overrides = {}) => ({
  control: '72', subject, claimId, conclusion: 'pass', artifactSha256: x.repeat(64), originSha256: x.repeat(64), ...overrides,
});
const build = (measured = [], externalEvidence = [], advisoryEvidence = []) =>
  buildEvidenceTriangulation({ subject, controls: [{ id: '72' }], measured, externalEvidence, advisoryEvidence });
const one = (...lists) => build(...lists).claims[0];

test('matching subject, claim and distinct declared origins support a single agreement', () => {
  assert.equal(buildEvidenceTriangulation, implementation.buildEvidenceTriangulation);
  const a = make('d', { source: 'runtime-probe', passed: true }), b = make('e');
  assert.equal(one([a], [b]).agreement, 'agree_pass');
  const af = make('d', { source: 'runtime-probe', passed: false, conclusion: 'fail' });
  assert.equal(one([af], [make('e', { conclusion: 'fail' })]).agreement, 'agree_fail');
  assert.equal(one([af], [b]).agreement, 'conflict');
  assert.equal(one([b], [af]).triangulated, false);
});

test('unknown, unrun and contradictory fields never count as pass or fail', () => {
  const a = make('d', { source: 'runtime-probe', conclusion: undefined, status: 'not_run' });
  assert.equal(one([a]).sources[0].conclusion, 'not_run');
  const u = make('d', { conclusion: 'unknown' });
  const v = make('e', { conclusion: 'unknown' });
  assert.equal(one([], [u], [v]).agreement, 'unconfirmed');
  assert.equal(one([a], [make('e')]).agreement, 'single_source');
  const contradictory = one([make('d', { passed: false })]);
  assert.equal(contradictory.sources[0].eligibility, 'contradictory');
  assert.equal(one([{ control: '72', source: 'dudect', grade: 'inconclusive', passed: true }]).agreement, 'unconfirmed');
});

test('wrong source, coverage, context, or missing receipt identity stays separate', () => {
  const a = make('d', { source: 'runtime-probe' });
  for (const k of Object.keys(subject)) {
    const b = make('e', { subject: { ...subject, [k]: 'f'.repeat(64) } });
    const c = one([a], [b]);
    assert.equal(c.agreement, 'single_source');
    assert.equal(c.sources[1].eligibility, 'subject_mismatch');
  }
  for (const b of [make('e', { subject: null }), make('e', { artifactSha256: null }), make('e', { claimId: 'control:01:other' })]) {
    assert.equal(one([a], [b]).triangulated, false);
  }
  assert.equal(one([a], [make('e', { claimId: 'control:72:other' })]).agreement, 'mixed_scope');
});

test('duplicate origin or content cannot create a second independent confirmation', () => {
  const a = make('d', { source: 'runtime-probe' });
  assert.equal(one([a], [make('e', { originSha256: a.originSha256 })]).agreement, 'single_source');
  assert.equal(one([a], [make('e', { artifactSha256: a.artifactSha256 })]).agreement, 'single_source');
  assert.equal(one([a], [make('d')]).agreement, 'single_source');
  assert.equal(one([], [make('d'), make('e')]).agreement, 'single_source');
});

test('real check binds both fingerprints and leaves runtime evidence unexecuted; old diff readable', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-evidence-v028-'));
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'fixture', dependencies: { pg: '8.21.0' } }));
    fs.writeFileSync(path.join(dir, 'index.js'), 'const n = 1;\n');
    const report = runDefense('check', dir);
    assert.deepEqual(report.evidenceTriangulation.subject, { scanSha256: report.scanFingerprint.sha256,
      coverageSha256: report.coverageFingerprint.sha256, contextSha256: null });
    assert.ok(report.evidenceTriangulation.claims.every(c => !c.sources.some(s => s.sourceKind === 'runtime_probe')));
    const old = structuredClone(report);
    old.evidenceTriangulation.schema = 'node-pg-defense/evidence-triangulation/v1';
    delete old.evidenceTriangulation.summary.unconfirmed;
    const diff = diffDefenseReports(old, report);
    assert.equal(diff.contracts.evidenceTriangulationComparable, false);
    assert.equal(diff.contracts.before.evidenceTriangulation.unconfirmed, null);
    assert.equal(diffDefenseReports(report, report).contracts.evidenceTriangulationComparable, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
