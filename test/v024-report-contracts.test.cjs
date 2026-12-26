'use strict';

// v0.24.0 report contracts: replacementChain, crossLayerConvergence, measuredVsPredicted and
// neighbourDensityAnomaly (BioQ /pubchem_preferred·/overlay·/tox/predict, AstroQ /anomaly/lightcurve
// shapes), their schemas, thresholds, and the diff linkage.

const { test } = require('node:test');
const assert = require('node:assert/strict');

const contracts = require('../lib/contracts.cjs');
const { diffDefenseReports } = contracts;

const findings = [
  { file: 'src/db.js', control: '15', line: 4, message: 'set_config outside a transaction block' },
  { file: 'src/db.js', control: '15', line: 9, message: 'set_config outside a transaction block' },
  { file: 'src/db.js', control: '06', line: 2, message: 'raw SQL boundary' },
  { file: 'postgresql.conf', control: '39', line: 1, message: 'ssl_groups X25519MLKEM768' },
  { file: 'package.json', control: '30', line: 3, message: 'pg below 8.21.0 (Kyber768 legacy)' },
];

const cbom = {
  algorithmsObserved: ['Kyber768', 'X25519Kyber768Draft00', 'Dilithium3', 'SPHINCS+-sha2-128s', 'X25519MLKEM768', 'AES-256-GCM'],
  tlsHybridGroupsObserved: ['X25519MLKEM768'],
  containerReadiness: { postgresql18PlusReady: false, node24PlusReady: true },
};

test('v0.24.0: replacementChain resolves retired identifiers to the current standard', () => {
  const chain = contracts.buildReplacementChain({ cbom, findings });
  assert.equal(chain.schema, 'node-pg-defense/replacement-chain/v1');
  const byObserved = new Map(chain.chains.map((c) => [c.observed, c]));
  assert.equal(byObserved.get('Kyber768').current, 'ML-KEM-768');
  assert.equal(byObserved.get('Dilithium3').current, 'ML-DSA-65');
  assert.equal(byObserved.get('SPHINCS+-sha2-128s').current, 'SLH-DSA-SHA2-128s');
  assert.equal(byObserved.get('X25519Kyber768Draft00').current, 'X25519MLKEM768');
  assert.equal(byObserved.get('X25519Kyber768Draft00').status, 'retired');
  for (const c of chain.chains) {
    assert.ok(c.hops.length >= 1);
    assert.ok(typeof c.hops[0].basis === 'string' && c.hops[0].basis.length > 0);
  }
  // Current standards are not presented as retired, and are listed as unmapped.
  assert.deepEqual(chain.unmapped.map((u) => u.observed).sort(), ['AES-256-GCM', 'X25519MLKEM768']);
  assert.equal(chain.summary.mapped, 4);

  const classical = contracts.buildReplacementChain({ cbom: { algorithmsObserved: ['x25519', 'RSA-2048'] } });
  assert.deepEqual(classical.chains.map((c) => c.status), ['classical_only', 'classical_only']);
  const classicalByObserved = new Map(classical.chains.map((c) => [c.observed, c]));
  assert.equal(classicalByObserved.get('x25519').current, 'X25519MLKEM768');
  assert.match(classicalByObserved.get('RSA-2048').current, /ML-DSA-65/);
  assert.deepEqual(contracts.buildReplacementChain({}), {
    schema: 'node-pg-defense/replacement-chain/v1',
    chains: [],
    unmapped: [],
    summary: { observed: 0, mapped: 0, unmapped: 0 },
  });
});

test('v0.24.0: crossLayerConvergence scores independent layers and reports divergence', () => {
  const convergence = contracts.assessCrossLayerConvergence({ findings });
  assert.equal(convergence.schema, 'node-pg-defense/cross-layer-convergence/v1');
  assert.deepEqual(convergence.layers, ['jsAst', 'config', 'advisories', 'runtimeProbe']);
  const byControl = new Map(convergence.boundaries.map((b) => [b.control, b]));
  assert.deepEqual(byControl.get('15').layers, ['jsAst']);
  assert.equal(byControl.get('15').agreement, 0.25);
  assert.equal(byControl.get('15').verdict, 'single_layer');
  assert.deepEqual(byControl.get('39').layers, ['config']);

  // The same boundary named by source, configuration and a runtime probe is converged.
  const converged = contracts.assessCrossLayerConvergence({
    findings: [
      { file: 'src/tls.js', control: '39', line: 1 },
      { file: 'postgresql.conf', control: '39', line: 1 },
      { file: 'package-lock.json', control: '39', line: 1 },
    ],
    runtimeProbe: { controls: ['39'] },
  });
  assert.equal(converged.boundaries[0].verdict, 'converged');
  assert.equal(converged.boundaries[0].agreement, 1);
  assert.equal(converged.summary.converged, 1);

  // Configuration claims PQ TLS while the PostgreSQL image cannot carry it. The claim is a setting of
  // the server: a group name that is only observed somewhere, or set at the edge, is none (v0.32.0).
  for (const tlsHybridGroupSettings of [undefined, [], [{ file: 'nginx.conf', line: 1, scope: 'other' }]]) {
    assert.deepEqual(contracts.assessCrossLayerConvergence({ findings, cbom: { ...cbom, tlsHybridGroupSettings } }).divergences, []);
  }
  const divergent = contracts.assessCrossLayerConvergence({
    findings, cbom: { ...cbom, tlsHybridGroupSettings: [{ file: 'postgresql.conf', line: 1, scope: 'postgresql' }] },
  });
  assert.ok(divergent.divergences.some((d) => d.reason === 'config_claims_pqc_but_postgresql_image_below_18'));
  assert.equal(divergent.summary.divergent, 1);
  const nativeMissing = contracts.assessCrossLayerConvergence({
    findings: [{ file: 'src/kem.js', control: '41', line: 1 }],
    cbom: { containerReadiness: { postgresql18PlusReady: true, node24PlusReady: false } },
  });
  assert.ok(nativeMissing.divergences.some((d) => d.reason === 'native_pqc_code_on_node_image_below_24'));
});

test('v0.24.0: measuredVsPredicted never lets a static heuristic claim measurement', () => {
  const compared = contracts.compareMeasuredAndPredicted({
    findings,
    measured: [
      { control: '06', source: 'acvp', passed: true, evidenceId: 'acvp-mldsa-65' },
      { control: '39', source: 'fingerprint', passed: true },
      { control: '30', source: 'loopback-tls', passed: false },
    ],
  });
  assert.equal(compared.schema, 'node-pg-defense/measured-vs-predicted/v1');
  assert.equal(compared.rule, 'static_heuristics_never_claim_measured');
  const byControl = new Map(compared.controls.map((c) => [c.control, c]));
  assert.equal(byControl.get('06').claimAllowed, true);
  assert.equal(byControl.get('06').evidenceGrade, 'measured');
  assert.equal(byControl.get('15').claimAllowed, false);
  assert.equal(byControl.get('15').evidenceGrade, 'static_only');
  assert.equal(byControl.get('30').claimAllowed, false);
  assert.equal(byControl.get('30').evidenceGrade, 'measured_failed');
  assert.deepEqual(compared.rejectedMeasured, [{ control: '39', source: 'fingerprint', reason: 'unsupported_source' }]);
  assert.equal(compared.summary.claimAllowedCount, 1);

  const staticOnly = contracts.compareMeasuredAndPredicted({ findings });
  assert.equal(staticOnly.summary.claimAllowedCount, 0);
  assert.equal(staticOnly.summary.staticOnlyControls, staticOnly.summary.predictedControls);
});

test('v0.24.0: neighbourDensityAnomaly is deterministic and states k, threshold and neighbours', () => {
  const scored = contracts.scoreNeighbourDensity({ findings, cbom });
  assert.equal(scored.schema, 'node-pg-defense/neighbour-density-anomaly/v1');
  assert.equal(scored.k, 3);
  assert.equal(scored.threshold, 0.35);
  assert.equal(scored.metric, 'euclidean_l1_normalized');
  assert.equal(scored.neighbours.length, 3);
  const baselineNames = new Set(contracts.ANOMALY_BASELINE.map((b) => b.name));
  assert.ok(scored.neighbours.every((n) => baselineNames.has(n.name)));
  for (let i = 1; i < scored.neighbours.length; i++) {
    assert.ok(scored.neighbours[i - 1].distance <= scored.neighbours[i].distance);
  }
  assert.equal(
    scored.score,
    Number((scored.neighbours.reduce((acc, n) => acc + n.distance, 0) / scored.neighbours.length).toFixed(4)),
  );
  // The profiles were never measured on real projects, so the distance gives no verdict.
  assert.equal(scored.verdict, 'baseline_not_validated');
  assert.equal(scored.aboveThreshold, scored.score > scored.threshold);
  assert.deepEqual(contracts.scoreNeighbourDensity({ findings, cbom }), scored);

  // A clear pooled-tenant profile lands on its registered baseline.
  const pooled = contracts.scoreNeighbourDensity({
    findings: [
      { control: '15', file: 'a.js', line: 1 },
      { control: '15', file: 'a.js', line: 2 },
      { control: '15', file: 'a.js', line: 3 },
      { control: '06', file: 'a.js', line: 4 },
      { control: '30', file: 'a.js', line: 5 },
      { control: '36', file: 'a.js', line: 6 },
      { control: '08', file: 'a.js', line: 7 },
      { control: '39', file: 'a.js', line: 8 },
      { control: '41', file: 'a.js', line: 9 },
      { control: '70', file: 'a.js', line: 10 },
    ],
  });
  assert.equal(pooled.neighbours[0].name, 'pooled-tenant-rls');

  const empty = contracts.scoreNeighbourDensity({ findings: [] });
  assert.equal(empty.verdict, 'insufficient_signal');
  assert.equal(empty.score, null);
});

test('v0.24.0: diffDefenseReports carries contract verdict changes only when both sides have them', () => {
  const before = {
    controls: [],
    findings: [],
    replacementChain: { summary: { mapped: 1 } },
    crossLayerConvergence: { summary: { converged: 1, divergent: 0 } },
    measuredVsPredicted: { summary: { claimAllowedCount: 0 } },
    neighbourDensityAnomaly: { verdict: 'registered_variant' },
  };
  const after = {
    controls: [],
    findings: [],
    replacementChain: { summary: { mapped: 1 } },
    crossLayerConvergence: { summary: { converged: 2, divergent: 1 } },
    measuredVsPredicted: { summary: { claimAllowedCount: 3 } },
    neighbourDensityAnomaly: { verdict: 'registered_variant' },
  };
  const diff = diffDefenseReports(before, after);
  assert.equal(diff.contracts.schema, 'node-pg-defense/contract-diff/v1');
  assert.deepEqual(diff.contracts.changed, ['crossLayerConvergence', 'measuredVsPredicted']);

  const missing = diffDefenseReports({ controls: [], findings: [] }, after);
  assert.deepEqual(missing.contracts.changed, []);
});

test('v0.24.0: check report always carries all four contracts and the docs describe them', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const { runDefense } = require('../scripts/pg-defense.cjs');
  const os = require('node:os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-contracts-'));
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'svc', dependencies: { pg: '8.21.0' } }));
    fs.writeFileSync(path.join(dir, 'index.js'), "const { Pool } = require('pg');\nconst pool = new Pool();\nmodule.exports = pool;\n");
    const report = runDefense('check', dir);
    for (const key of ['replacementChain', 'crossLayerConvergence', 'measuredVsPredicted', 'neighbourDensityAnomaly']) {
      assert.ok(report[key], key);
      assert.match(report[key].schema, /^node-pg-defense\//);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const root = path.resolve(__dirname, '..');
  const controlsMd = fs.readFileSync(path.join(root, 'docs', 'controls.md'), 'utf8');
  const references = fs.readFileSync(path.join(root, 'docs', 'references.md'), 'utf8');
  for (const name of ['replacementChain', 'crossLayerConvergence', 'measuredVsPredicted', 'neighbourDensityAnomaly']) {
    assert.match(controlsMd, new RegExp(name));
  }
  assert.match(controlsMd, /보고서 설계 계약/);
  assert.match(controlsMd, /neighbourDensityAnomaly[\s\S]{0,400}0\.35/);
  assert.match(references, /pubchem_preferred/);
  assert.match(references, /anomaly\/lightcurve/);
  assert.match(references, /tox\/predict/);
});
