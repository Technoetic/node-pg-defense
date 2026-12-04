'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const cli = path.resolve(__dirname, '../scripts/verify-pqc.cjs');

test('the offline PQC gate finds all four corpora from outside the checkout', () => {
  const result = spawnSync(process.execPath, [cli, '--kat', '--json'], {
    cwd: os.tmpdir(),
    encoding: 'utf8',
  });
  const report = JSON.parse(result.stdout);
  if (typeof crypto.decapsulate !== 'function') {
    assert.equal(result.status, 2);
    assert.equal(report.kat.status, 'unsupported-runtime');
    assert.equal(report.status, 'fail');
    return;
  }
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.equal(report.status, 'pass');
  assert.equal(report.kat.status, 'pass');
  assert.equal(report.kat.total, 15);
  assert.equal(report.kat.passed, 15);
  assert.equal(report.kat.checked, 15);
  assert.equal(report.kat.nist.passed, 6);
  assert.equal(report.kat.cctvAndWycheproof.passed, 6);
  assert.equal(report.kat.xwing.passed, 3);
  assert.equal(report.runtime, undefined);
  assert.doesNotMatch(result.stdout, /[0-9a-f]{64}/i);
});
