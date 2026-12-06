'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { spawnSync } = require('node:child_process');
const { findOpensslBinary, runPqcCertificateLoopback } = require('../scripts/verify-pqc.cjs');

const CLI = path.join(__dirname, '..', 'scripts', 'verify-pqc.cjs');
const openssl = findOpensslBinary();

function runCli(args) {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8', windowsHide: true, timeout: 60000,
    env: { ...process.env, PATH: `${path.dirname(openssl || '')}${path.delimiter}${process.env.PATH}` },
  });
  return { status: res.status, stdout: res.stdout || '', stderr: res.stderr || '' };
}

function runCliJson(args) {
  const res = runCli([...args, '--json']);
  let json = null;
  try { json = JSON.parse(res.stdout || res.stderr); } catch { json = null; }
  return { ...res, json };
}

test('a PQC certificate loopback needs the openssl CLI', { skip: openssl ? false : 'openssl CLI unavailable' }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-pqc-cert-test-'));
  try {
    const report = await runPqcCertificateLoopback(openssl, dir);
    assert.equal(report.passed, true, JSON.stringify(report));
    assert.equal(report.certificateSignature, 'ml-dsa-65');
    assert.equal(report.signatureBytes, 3309);
    assert.equal(report.keyExchange, 'X25519MLKEM768');
    assert.equal(report.peerPublicKeyType, 'ML-DSA');
    assert.equal(report.cipher, 'TLS_AES_256_GCM_SHA384');
    assert.equal(report.fitsPathMtu, true);
    assert.equal(report.reason, null);
    // only bounded strings leave the loopback: no key or certificate bytes
    assert.doesNotMatch(JSON.stringify(report), /[A-Za-z0-9+/]{120,}/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('an openssl binary that cannot sign ML-DSA fails the check without throwing', { skip: openssl ? false : 'openssl CLI unavailable' }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-pqc-cert-test-'));
  try {
    const report = await runPqcCertificateLoopback(process.execPath, dir);
    assert.equal(report.passed, false);
    assert.match(report.reason, /^openssl_mldsa_/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('the CLI reports an explicit date as its own baseline, with zero age', () => {
  const res = runCliJson(['--runtime', '--baseline-as-of', '2026-10-01']);
  assert.ok(res.json, res.stderr);
  assert.deepEqual(res.json.evidence.advisoryBaseline, {
    asOf: '2026-10-01', maxAgeDays: 45, ageDays: 0, stale: false, status: 'fresh', reason: null,
  });
});

test('a malformed or impossible baseline date is refused before any check runs', () => {
  for (const bad of ['20261205', '2026-02-30', '2026-13-01', 'yesterday']) {
    const res = runCliJson(['--runtime', '--baseline-as-of', bad]);
    assert.equal(res.status, 1, bad);
    assert.equal(res.json.status, 'error');
    assert.match(res.json.error, /calendar date/);
  }
  assert.equal(runCliJson(['--runtime', '--baseline-as-of']).json.status, 'error');
});

test('the report makes its unconfirmed defect classes explicit instead of silent', () => {
  const res = runCliJson(['--runtime']);
  assert.ok(res.json, res.stderr);
  assert.equal(res.json.coverage.complete, false);
  const uncovered = res.json.coverage.uncovered.map((c) => c.defect);
  assert.ok(uncovered.includes('tls-key-exchange'));
  assert.ok(uncovered.includes('stored-signature'));
  assert.ok(uncovered.includes('service-certificate'));
  assert.ok(res.json.unresolved.some((u) => u.evidence === 'external-evidence' && u.status === 'not-observed'));

  const text = runCli(['--runtime']);
  assert.match(text.stdout, /unconfirmed=tls-key-exchange/);
  assert.match(text.stdout, /coverage=partial/);
});

test('every measured pass is recorded in the transition posture', () => {
  const res = runCliJson(['--runtime', '--kat']);
  assert.ok(res.json, res.stderr);
  const posture = res.json.transition.cryptoAgilityPosture;
  assert.equal(posture.storedSignature, 'pqc-verified-kat');
  assert.equal(posture.keyExchange, 'unconfirmed');
  assert.equal(posture.certificateSignature, 'unconfirmed');
  assert.ok(res.json.transition.closedByMeasurement.includes('stored-signature'));
  assert.deepEqual(res.json.transition.statedNotObserved, ['advisory-baseline']);
});
