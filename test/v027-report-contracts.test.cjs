'use strict';

// v0.27.0 report contracts: evidenceTriangulation (BioQ /ot_evidence), cohortBiasSlice
// (BioQ /gtex_demography), periodicTimingSignal (AstroQ /periodogram) and surfaceHealthGate
// (BioQ /codon/health + AstroQ /health), plus report/diff linkage and docs.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const contracts = require('../lib/contracts.cjs');
const { runDefense, loadTimingSeriesFile } = require('../scripts/pg-defense.cjs');

function sineSeries(n, dtSec, periodSec, id = 's1') {
  return {
    id,
    timestampsMs: Array.from({ length: n }, (_, i) => i * dtSec * 1000),
    durationsMs: Array.from({ length: n }, (_, i) => 50 + 10 * Math.sin((2 * Math.PI * i * dtSec) / periodSec)),
  };
}

test('v0.27.0: evidenceTriangulation keeps sources apart, reports conflicts and never treats absence as pass', () => {
  const out = contracts.buildEvidenceTriangulation({
    findings: [
      { file: 'src/sign.js', control: '73', line: 3, message: 'timing finding' },
      { file: 'src/tls.js', control: '39', line: 7, message: 'group finding' },
    ],
    measured: [
      { control: '72', source: 'runtime-probe', passed: true, evidenceId: 'probe-1' },
      // control 72 also gets an assignment only from one source kind -> single_source below
      { control: '39', source: 'acvp', passed: true, evidenceId: 'acvp-1' },
      { control: '73', source: 'dudect', grade: 'robust', passed: true, evidenceId: 'ct-1' },
    ],
    cbom: {
      tlsHybridGroupsObserved: ['X25519MLKEM768'],
      algorithmsObserved: [],
      countermeasures: {},
    },
    controls: [
      { id: '39', title: 'TLS hybrid' },
      { id: '73', title: 'ML-DSA side channel' },
      { id: '72', title: 'ML-KEM directory' },
      { id: '01', title: 'SQL binding' },
    ],
  });
  assert.equal(out.schema, 'node-pg-defense/evidence-triangulation/v1');
  const byControl = new Map(out.claims.map((c) => [c.control, c]));

  // 73: static finding says fail, measured dudect robust says pass -> conflict, never lowered to pass.
  const c73 = byControl.get('73');
  assert.equal(c73.agreement, 'conflict');
  assert.equal(c73.triangulated, false);
  assert.ok(c73.conflicts.length >= 1);
  assert.equal(c73.sources.length, 2);

  // 39: static finding fail + runtime acvp pass + cbom pass -> conflict (two different kinds).
  assert.equal(byControl.get('39').agreement, 'conflict');

  // 72: only a runtime probe source -> single_source.
  const c72 = byControl.get('72');
  assert.equal(c72.agreement, 'single_source');
  assert.equal(c72.triangulated, false);

  // 01: no source at all -> absent, not a pass basis.
  const c01 = byControl.get('01');
  assert.equal(c01.agreement, 'absent');
  assert.equal(c01.sources.length, 0);
  assert.equal(c01.triangulated, false);

  assert.equal(out.summary.conflicted, 2);
  assert.equal(out.summary.singleSource, 1);
  assert.ok(out.summary.absent >= 1);

  // Two different kinds agreeing -> triangulated.
  const agree = contracts.buildEvidenceTriangulation({
    measured: [{ control: '72', source: 'runtime-probe', passed: true }],
    cbom: { algorithmsObserved: [], tlsHybridGroupsObserved: [] },
    externalEvidence: [{ control: '72', source: 'external-audit', conclusion: 'pass', confidence: 'stated' }],
    controls: [{ id: '72', title: 'directory' }],
  });
  const a72 = agree.claims.find((c) => c.control === '72');
  assert.equal(a72.agreement, 'agree_pass');
  assert.equal(a72.triangulated, true);
  assert.equal(agree.summary.triangulated, 1);
});

test('v0.27.0: cohortBiasSlice marks small cohorts untested, lists blind spots, and uses descriptive lift only', () => {
  const files = [];
  // 10 files in src/a with control 01 findings in 4 of them; 30 clean files in src/clean; 3 in src/b.
  for (let i = 0; i < 10; i++) {
    files.push({
      path: `src/a/file${i}.js`,
      text: i < 4 ? "const { Pool } = require('pg'); pool.query('SELECT ' + id);" : 'const x = 1;',
    });
  }
  for (let i = 0; i < 30; i++) files.push({ path: `src/clean/file${i}.js`, text: 'const z = 3;' });
  for (let i = 0; i < 3; i++) files.push({ path: `src/b/file${i}.js`, text: 'const y = 2;' });
  const findings = [];
  for (let i = 0; i < 4; i++) findings.push({ file: `src/a/file${i}.js`, control: '01', line: 1, message: 'concat' });

  const out = contracts.buildCohortBiasSlice({
    files,
    findings,
    controls: [],
    skipped: [{ file: 'src/b/file2.js', reasonCode: 'OVERSIZED_FILE' }],
    parseFailed: ['src/b/file1.js'],
    minCohortSize: 10,
  });
  assert.equal(out.schema, 'node-pg-defense/cohort-bias-slice/v1');
  assert.equal(out.caveat, 'descriptive_only_no_significance_claim');
  assert.equal(out.minCohortSize, 10);

  const dirA = out.cohorts.find((c) => c.cohortKind === 'directory' && c.cohort === 'src/a');
  const dirB = out.cohorts.find((c) => c.cohortKind === 'directory' && c.cohort === 'src/b');
  assert.equal(dirA.sampleCount, 10);
  assert.equal(dirA.tested, true);
  assert.equal(dirA.untestedReason, null);
  assert.equal(dirA.findings, 4);
  assert.equal(dirA.findingDensity, 0.4);
  assert.ok(dirA.biasedControls.includes('01'));

  assert.equal(dirB.sampleCount, 3);
  assert.equal(dirB.tested, false);
  assert.equal(dirB.untestedReason, 'below_min_cohort_size');
  assert.equal(dirB.skipped, 1);
  assert.equal(dirB.parseFailed, 1);
  assert.deepEqual(dirB.biasedControls, []);

  // Representative bias row carries descriptive observed/baseline/lift and no significance claim.
  const row = out.bias.find((b) => b.cohortKind === 'directory' && b.cohort === 'src/a' && b.control === '01');
  assert.equal(row.tested, true);
  assert.equal(row.observedRate, 0.4);
  assert.equal(row.baselineRate, Number((4 / 43).toFixed(4)));
  assert.ok(row.lift >= 2);
  assert.ok(out.blindSpotCohorts.some((b) => b.cohortKind === 'directory' && b.cohort === 'src/b' && b.skipped === 1 && b.parseFailed === 1));
  assert.equal(out.summary.testedCohorts, out.cohorts.filter((c) => c.tested).length);
  assert.equal(out.summary.untestedCohorts, out.cohorts.filter((c) => !c.tested).length);
  assert.ok(out.summary.biasedCount >= 1);
});

test('v0.27.0: periodicTimingSignal is always non-confident, bounded, deterministic and disclaimed', () => {
  const empty = contracts.buildPeriodicTimingSignal({ series: [] });
  assert.equal(empty.schema, 'node-pg-defense/periodic-timing-signal/v1');
  assert.equal(empty.confident, false);
  assert.equal(empty.confidenceBasis, 'white_noise_fap_only');
  assert.equal(empty.noiseModel, 'white_noise_assumed');
  assert.equal(empty.verdict, 'insufficient_signal');
  assert.equal(
    empty.disclaimer,
    'statistical timing signal; not a physical side-channel proof or a compliance/suitability judgment',
  );

  const series = [sineSeries(64, 1, 10)];
  const out = contracts.buildPeriodicTimingSignal({ series });
  assert.equal(out.confident, false);
  assert.ok(['periodic_signal', 'candidate_signal'].includes(out.verdict), out.verdict);
  assert.ok(out.best);
  assert.ok(Math.abs(out.best.periodMs - 10000) / 10000 < 0.05, String(out.best.periodMs));
  assert.ok(out.best.power > 0.3);
  assert.ok(out.best.fapApprox <= 0.1);
  assert.equal(out.disclaimer, contracts.TIMING_DISCLAIMER);

  // Deterministic: identical input gives byte-identical output.
  assert.deepEqual(contracts.buildPeriodicTimingSignal({ series }), out);

  // Truncation is explicit, never silent.
  const many = [sineSeries(100, 1, 10)];
  const truncated = contracts.buildPeriodicTimingSignal({ series: many, maxPoints: 32 });
  assert.equal(truncated.series[0].points, 32);
  assert.equal(truncated.series[0].truncated, true);
  assert.ok(truncated.flags.includes('truncated'));
  assert.equal(truncated.confident, false);

  // Few points -> insufficient_points flag, insufficient_signal verdict, still not confident.
  const few = contracts.buildPeriodicTimingSignal({ series: [sineSeries(4, 1, 10)] });
  assert.ok(few.flags.includes('insufficient_points'));
  assert.equal(few.verdict, 'insufficient_signal');
  assert.equal(few.confident, false);

  // Daily period is flagged as an alias, even when the statistical signal is strong.
  const daily = contracts.buildPeriodicTimingSignal({ series: [sineSeries(25, 3600, 86400)] });
  assert.equal(daily.confident, false);
  assert.ok(daily.flags.includes('alias_1d'));
  assert.equal(daily.best.aliasOf, 'alias_1d');
});

test('v0.27.0: surfaceHealthGate separates liveness/readiness/gate and fails closed on failed positive control', () => {
  const sha = 'a'.repeat(64);
  const ready = contracts.buildSurfaceHealthGate({
    positiveControl: { passed: true },
    coverageFingerprint: { complete: true },
    scanFingerprint: { sha256: sha },
    advisoryVintage: { status: 'fresh' },
    operationalWarnings: [],
    evidenceTruncation: { truncated: false },
    pqcFeasibility: { verdict: 'ready_now' },
    surfaceMarkers: { proxy: true, auth: true },
  });
  assert.equal(ready.schema, 'node-pg-defense/surface-health-gate/v1');
  assert.equal(ready.liveness, 'serving');
  assert.equal(ready.readiness.state, 'ready');
  assert.equal(ready.readiness.ok, true);
  assert.equal(ready.gate.state, 'passed');
  assert.equal(ready.gate.passed, true);
  assert.equal(ready.confidence, 'normal');
  assert.equal(ready.surfaces.find((s) => s.surface === 'scanner').state, 'ready');
  assert.equal(ready.surfaces.find((s) => s.surface === 'proxy').state, 'ready');

  // Liveness serving + readiness.ok true, yet gate degraded (ok=true with degraded gate is allowed).
  const degraded = contracts.buildSurfaceHealthGate({
    positiveControl: { passed: true },
    coverageFingerprint: { complete: true },
    scanFingerprint: { sha256: sha },
    advisoryVintage: { status: 'stale' },
    operationalWarnings: ['advisory_baseline_stale'],
    evidenceTruncation: { truncated: true },
    pqcFeasibility: { verdict: 'partial_upgrade_needed' },
  });
  assert.equal(degraded.liveness, 'serving');
  assert.equal(degraded.readiness.ok, true);
  assert.equal(degraded.readiness.state, 'degraded');
  assert.equal(degraded.gate.state, 'degraded');
  assert.equal(degraded.gate.passed, false);
  assert.ok(degraded.warnings.includes('advisory_baseline_stale'));
  assert.ok(degraded.warnings.includes('evidence_truncated'));
  assert.equal(degraded.confidence, 'degraded');
  assert.equal(degraded.surfaces.find((s) => s.surface === 'proxy').state, 'not_configured');

  const failed = contracts.buildSurfaceHealthGate({
    positiveControl: { passed: false },
    coverageFingerprint: { complete: true },
    scanFingerprint: { sha256: sha },
    advisoryVintage: { status: 'fresh' },
  });
  assert.equal(failed.readiness.state, 'fail_closed');
  assert.equal(failed.readiness.ok, false);
  assert.equal(failed.gate.state, 'failed');
  assert.ok(failed.gate.failed.includes('positive_control_failed'));
  assert.equal(failed.confidence, 'degraded');

  const badScan = contracts.buildSurfaceHealthGate({
    positiveControl: { passed: true },
    scanFingerprint: { sha256: 'not-a-digest' },
    advisoryVintage: { status: 'fresh' },
  });
  assert.equal(badScan.readiness.state, 'fail_closed');
  assert.ok(badScan.gate.failed.includes('scan_integrity_failed'));
});

test('v0.27.0: check report carries the four new contracts, diff carries their changes, docs describe them', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-contracts-v027-'));
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'svc', dependencies: { pg: '8.20.0' } }));
    fs.writeFileSync(path.join(dir, 'index.js'), "const { Pool } = require('pg');\nconst pool = new Pool();\npool.query('SELECT 1');\n");
    fs.writeFileSync(path.join(dir, 'postgresql.conf'), "ssl = on\nssl_groups = 'MLKEM768'\n");
    const report = runDefense('check', dir);
    for (const key of ['evidenceTriangulation', 'cohortBiasSlice', 'periodicTimingSignal', 'surfaceHealthGate']) {
      assert.ok(report[key], key);
      assert.match(report[key].schema, /^node-pg-defense\//);
    }
    assert.equal(report.periodicTimingSignal.confident, false);
    assert.equal(report.periodicTimingSignal.verdict, 'insufficient_signal');
    assert.ok(report.surfaceHealthGate.readiness.state === 'ready' || report.surfaceHealthGate.readiness.state === 'degraded');
    assert.ok(Array.isArray(report.evidenceTriangulation.claims));
    assert.ok(report.cohortBiasSlice.cohorts.length > 0);

    const withSeries = runDefense('check', dir, { timingSeries: [sineSeries(64, 1, 10)] });
    assert.equal(withSeries.periodicTimingSignal.confident, false);
    assert.ok(['periodic_signal', 'candidate_signal'].includes(withSeries.periodicTimingSignal.verdict));
    assert.notEqual(withSeries.periodicTimingSignal.verdict, 'insufficient_signal');

    const before = JSON.parse(JSON.stringify(report));
    const after = JSON.parse(JSON.stringify(report));
    after.evidenceTriangulation.summary.conflicted += 1;
    after.cohortBiasSlice.summary.biasedCount += 1;
    after.periodicTimingSignal.verdict = 'periodic_signal';
    after.surfaceHealthGate.gate.state = 'degraded';
    const diff = contracts.diffDefenseReports(before, after);
    for (const key of ['evidenceTriangulation', 'cohortBiasSlice', 'periodicTimingSignal', 'surfaceHealthGate']) {
      assert.ok(diff.contracts.changed.includes(key), key);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // Offline timing-series loader accepts JSON array/object and rejects invalid input with a known code.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-timing-'));
  try {
    const okFile = path.join(tmp, 'series.json');
    fs.writeFileSync(okFile, JSON.stringify({ series: [sineSeries(10, 1, 5)] }));
    assert.equal(loadTimingSeriesFile(okFile).length, 1);
    const badFile = path.join(tmp, 'bad.json');
    fs.writeFileSync(badFile, JSON.stringify({ nope: true }));
    assert.throws(() => loadTimingSeriesFile(badFile), (e) => e.code === 'INVALID_REPORT');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  const root = path.resolve(__dirname, '..');
  const controlsMd = fs.readFileSync(path.join(root, 'docs', 'controls.md'), 'utf8');
  const references = fs.readFileSync(path.join(root, 'docs', 'references.md'), 'utf8');
  const pqcMd = fs.readFileSync(path.join(root, 'docs', 'pqc-verification.md'), 'utf8');
  for (const name of ['evidenceTriangulation', 'cohortBiasSlice', 'periodicTimingSignal', 'surfaceHealthGate']) {
    assert.match(controlsMd, new RegExp(name));
  }
  assert.match(controlsMd, /--timing-series/);
  assert.match(controlsMd, /confident`?는 항상 `false`/);
  assert.match(controlsMd, /descriptive_only_no_significance_claim/);
  assert.match(controlsMd, /fail_closed/);
  for (const endpoint of ['/ot_evidence', '/gtex_demography', '/codon/health', '/periodogram', '/health']) {
    assert.ok(references.includes(endpoint), endpoint);
  }
  assert.match(pqcMd, /--timing-series/);
  assert.match(pqcMd, /ePrint 2026\/1147/);
  assert.match(pqcMd, /ePrint 2025\/1956/);
  assert.match(pqcMd, /ePrint 2024\/1522/);
  assert.match(pqcMd, /ePrint 2025\/2025/);
});
