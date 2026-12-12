'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const cli = path.resolve(__dirname, '../scripts/verify-pqc.cjs');

test('the offline PQC gate verifies all eight bundled corpora from outside the checkout', () => {
  const result = spawnSync(process.execPath, [cli, '--kat', '--json'], {
    cwd: os.tmpdir(),
    encoding: 'utf8',
  });
  const report = JSON.parse(result.stdout);
  const { externalVectors, selfConsistency } = report.kat.bySource;
  assert.equal(externalVectors.total, 36);
  assert.equal(selfConsistency.total, 2);
  for (const key of ['total', 'checked', 'passed']) {
    assert.equal(selfConsistency[key], report.kat.selfConsistencyHpkeMlKem1024[key]);
    assert.equal(externalVectors[key] + selfConsistency[key], report.kat[key]);
  }
  if (typeof crypto.decapsulate !== 'function') {
    assert.equal(result.status, 2);
    assert.equal(report.kat.status, 'unsupported-runtime');
    assert.equal(report.status, 'fail');
    return;
  }
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.equal(report.status, 'pass');
  assert.equal(report.kat.status, 'pass');
  assert.equal(report.kat.total, 38);
  assert.equal(report.kat.passed, 38);
  assert.equal(report.kat.checked, 38);
  assert.equal(externalVectors.passed, 36);
  assert.equal(selfConsistency.passed, 2);
  assert.equal(report.kat.nist.passed, 6);
  assert.equal(report.kat.cctvAndWycheproof.passed, 6);
  assert.equal(report.kat.xwing.passed, 3);
  assert.equal(report.kat.nistMlDsa.passed, 6);
  assert.equal(report.kat.wycheproofMlDsa.passed, 6);
  assert.equal(report.kat.wycheproofMlDsa.validPassed, 3);
  assert.equal(report.kat.wycheproofMlDsa.negativeRejected, 3);
  assert.equal(report.kat.nistSlhDsa.passed, 4);
  assert.equal(report.kat.wycheproofHpkeMlKem.passed, 5);
  assert.equal(report.kat.wycheproofHpkeMlKem.validPassed, 2);
  assert.equal(report.kat.wycheproofHpkeMlKem.negativeRejected, 3);
  // Control 52: HPKE-ML-KEM-1024 + AES-256-GCM self-consistency suite (no published vectors).
  assert.equal(report.kat.selfConsistencyHpkeMlKem1024.algorithm, 'HPKE-ML-KEM-1024');
  assert.equal(report.kat.selfConsistencyHpkeMlKem1024.passed, 2);
  assert.equal(report.kat.selfConsistencyHpkeMlKem1024.validPassed, 1);
  assert.equal(report.kat.selfConsistencyHpkeMlKem1024.negativeRejected, 1);
  assert.equal(report.runtime, undefined);
  assert.doesNotMatch(result.stdout, /[0-9a-f]{64}/i);
});
