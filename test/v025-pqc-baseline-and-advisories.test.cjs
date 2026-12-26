'use strict';

// v0.25.0 PQC baseline: CT-KAT 9-class taxonomy + default-deny (ePrint 2026/1418),
// NTT/CRT blinding and fault detection axes (ePrint 2025/181), noble-post-quantum 0.8.0,
// and PostgreSQL 18.6/18.7 advisory mapping.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const pqcScan = require('../lib/pqc-scan.cjs');
const pqcKit = require('../lib/pqc-kit.cjs');
const nativePqc = pqcKit.isNativePqcSupported();
const { inspectAdvisories } = require('../lib/advisories.cjs');
const { compareMeasuredAndPredicted } = require('../lib/contracts.cjs');
const { verifyPqcKitRuntime } = require('../scripts/verify-pqc.cjs');

const pqcFindings = (code, file = 'src/sign.js') => pqcScan.inspectPqcSecurity(code, file);

test('v0.25.0: CT-KAT 9-class taxonomy is default-deny and PASS is not proof', () => {
  const verification = fs.readFileSync(path.join(__dirname, '..', 'docs', 'pqc-verification.md'), 'utf8');
  for (const value of [...pqcScan.CT_KAT_TAXONOMY, ...pqcScan.CT_KAT_TOOLS]) {
    assert.ok(verification.includes('`' + value + '`'), 'the warning sends the reader to this document for ' + value);
  }
  assert.deepEqual(pqcScan.CT_KAT_TAXONOMY, [
    'robust',
    'accepted-variable-time',
    'varlat-secret-risk',
    'build-sensitive',
    'needs-analysis',
    'unavailable',
    'inconclusive',
    'tool-error',
    'static-only',
  ]);
  const empty = pqcScan.assessConstantTimeEvidence([]);
  assert.equal(empty.schema, 'node-pg-defense/ct-kat-verdict/v1');
  assert.equal(empty.defaultDeny, true);
  assert.equal(empty.passIsProof, false);
  assert.equal(empty.verdict, 'needs-analysis');
  assert.equal(empty.claimAllowed, false);

  const barePass = pqcScan.assessConstantTimeEvidence([{ tool: 'dudect', result: 'pass' }]);
  assert.equal(barePass.verdict, 'needs-analysis');
  assert.equal(barePass.claimAllowed, false);

  const leak = pqcScan.assessConstantTimeEvidence([
    { tool: 'dudect', grade: 'robust' },
    { tool: 'asm-scan', grade: 'varlat-secret-risk' },
  ]);
  assert.equal(leak.verdict, 'varlat-secret-risk');
  assert.equal(leak.buildSensitive, true);
  assert.equal(leak.claimAllowed, false);

  const robust = pqcScan.assessConstantTimeEvidence([
    { tool: 'dudect', grade: 'robust', engine: 'node-24', buildFlags: '--jitless', evidencePath: 'ct/dudect.json' },
    { tool: 'ct-verif', grade: 'robust', evidencePath: 'ct/ctverif.txt' },
  ]);
  assert.equal(robust.verdict, 'robust');
  assert.equal(robust.claimAllowed, true);

  const accepted = pqcScan.assessConstantTimeEvidence([{ tool: 'dudect', grade: 'accepted-variable-time' }]);
  assert.equal(accepted.verdict, 'accepted-variable-time');
  assert.equal(accepted.claimAllowed, false);
});

test('v0.25.0: JS ct-matrix marks build-sensitive when --jitless/--no-opt changes the grade', () => {
  const matrix = pqcScan.assessJsCtMatrix({
    sourceId: 'src/sign.js',
    entries: [
      { nodeVersion: '24.24.0', flags: '', grade: 'varlat-secret-risk' },
      { nodeVersion: '24.24.0', flags: '--jitless', grade: 'robust' },
      { nodeVersion: '24.24.0', flags: '--no-opt', grade: 'robust' },
    ],
  });
  assert.equal(matrix.schema, 'node-pg-defense/js-ct-matrix/v1');
  assert.equal(matrix.buildSensitive, true);
  assert.equal(matrix.verdict, 'build-sensitive');
  assert.equal(matrix.claimAllowed, false);

  const stable = pqcScan.assessJsCtMatrix({
    sourceId: 'src/sign.js',
    entries: [
      { nodeVersion: '24.24.0', flags: '', grade: 'robust' },
      { nodeVersion: '24.24.0', flags: '--jitless', grade: 'robust' },
    ],
  });
  assert.equal(stable.buildSensitive, false);
  assert.equal(stable.verdict, 'robust');
  assert.equal(stable.claimAllowed, true);

  assert.equal(pqcScan.assessJsCtMatrix({ sourceId: 'none', entries: [] }).verdict, 'needs-analysis');
});

test('v0.25.0: control 73 flags a bare dudect/ct-verif claim without structured evidence', () => {
  const bare = "const timing = 'dudect';\nconst sig = await signPqAsync(priv, msg);";
  const f = pqcFindings(bare);
  assert.ok(f.some((x) => x.control === '73' && /CT-KAT/.test(x.message) && /needs-analysis/.test(x.message)));

  const structured = bare + "\nconst ctEvidence = [{ tool: 'dudect', grade: 'robust', evidencePath: 'ct/dudect.json' }];";
  assert.ok(!pqcFindings(structured).some((x) => /Constant-time evidence is claimed/.test(x.message)));

  // Pure JS ML-DSA package also gets the default-deny needs-analysis finding.
  const noble = "const { ml_dsa65 } = require('@noble/post-quantum/ml-dsa');\nconst timing = 'dudect';";
  assert.ok(pqcFindings(noble).some((x) => x.control === '73' && /CT-KAT/.test(x.message) && /needs-analysis/.test(x.message)));
});

test('v0.25.0: ePrint 2025/181 blinding axes drive control 67 and CBOM countermeasures', () => {
  const missing = "const { ml_kem768 } = require('@noble/post-quantum/ml-kem');\nconst out = ml_kem768.encapsulate(pub);";
  const fMissing = pqcFindings(missing, 'src/kem.js');
  assert.ok(fMissing.some((x) => x.control === '67' && /needs-analysis/.test(x.message) && /ntt-blinding/.test(x.message)));

  const withAxes =
    "const cm = { nttBlinding: true, crtBlinding: true, faultDetection: true };\nconst { ml_kem768 } = require('@noble/post-quantum/ml-kem');\nconst out = ml_kem768.encapsulate(pub);";
  assert.ok(!pqcFindings(withAxes, 'src/kem.js').some((x) => /ntt-blinding/.test(x.message)));

  const native = pqcScan.assessBlindingCountermeasures({ native: true });
  assert.equal(native.verdict, 'provided');
  assert.equal(native.source, 'openssl');
  const nonNative = pqcScan.assessBlindingCountermeasures({ evidence: { 'ntt-blinding': true } });
  assert.equal(nonNative.verdict, 'needs-analysis');
  assert.equal(nonNative.source, 'impl');

  const cbomImpl = pqcScan.buildCbom([
    { path: 'src/kem.js', text: 'const cm = { nttBlinding: true, crtBlinding: true, faultDetection: true };\nconst x = ml_kem768.encapsulate(pub);' },
  ]);
  assert.equal(cbomImpl.countermeasures.source, 'impl');
  assert.equal(cbomImpl.countermeasures.nttBlinding, 'impl');
  assert.equal(cbomImpl.countermeasures.crtBlinding, 'impl');
  assert.equal(cbomImpl.countermeasures.faultDetection, 'impl');

  const cbomNative = pqcScan.buildCbom([
    { path: 'src/kem.js', text: "const { encapsulate } = require('node:crypto');\nconst out = encapsulate('ml-kem-768', pub);" },
  ]);
  assert.equal(cbomNative.countermeasures.source, 'openssl');
  assert.equal(cbomNative.countermeasures.nttBlinding, 'openssl');
  assert.equal(cbomNative.countermeasures.faultDetection, 'openssl');
});

test('v0.25.0: measuredVsPredicted accepts only robust CT evidence for control 73 and rejects ACVP as CT evidence', () => {
  const findings = [{ file: 'src/sign.js', control: '73', line: 1, message: 'CT claim' }];
  const compared = compareMeasuredAndPredicted({
    findings,
    measured: [
      { control: '73', source: 'dudect', grade: 'robust', passed: true, evidenceId: 'ct-1' },
      { control: '73', source: 'acvp', passed: true, evidenceId: 'acvp-1' },
      { control: '73', source: 'ct-verif', grade: 'accepted-variable-time', passed: true },
    ],
  });
  const c73 = compared.controls.find((c) => c.control === '73');
  assert.equal(c73.claimAllowed, false);
  assert.equal(c73.evidenceGrade, 'measured_failed');
  assert.ok(compared.rejectedMeasured.some((r) => r.control === '73' && r.reason === 'not_constant_time_evidence'));

  const good = compareMeasuredAndPredicted({
    findings,
    measured: [{ control: '73', source: 'dudect', grade: 'robust', passed: true }],
  });
  assert.equal(good.controls.find((c) => c.control === '73').claimAllowed, true);
  assert.equal(good.controls.find((c) => c.control === '73').evidenceGrade, 'measured');
});

test('v0.25.0: @noble/post-quantum < 0.8.0 is a review rule and never constant-time evidence', () => {
  const rule = (version) =>
    inspectAdvisories(JSON.stringify({ dependencies: { '@noble/post-quantum': version } }, null, 2), 'package.json').filter(
      (f) => f.control === '30' && /0\.8\.0/.test(f.message),
    );
  assert.equal(rule('0.7.9').length, 1);
  assert.equal(rule('0.8.0').length, 0);
  assert.equal(rule('0.9.0').length, 0);
  const msg = rule('0.7.9')[0].message;
  assert.match(msg, /arXiv:2608\.13784/);
  assert.match(msg, /0\.6\.1/);
  assert.match(msg, /constant-time/);
  assert.match(msg, /never as constant-time evidence/);
});

test('v0.25.0: PostgreSQL 18.6/18.7 CVE mapping is in the container message with fixed versions', () => {
  const f = inspectAdvisories('FROM postgres:18.6.0\n', 'Dockerfile');
  assert.equal(f.length, 1);
  const m = f[0].message;
  for (const token of ['CVE-2026-14666', 'CVE-2026-116311', 'CVE-2026-16237', 'CVE-2026-116330', '18.7 / 17.12']) {
    assert.ok(m.includes(token), token);
  }
  assert.equal(inspectAdvisories('FROM postgres:18.7.0\n', 'Dockerfile').length, 0);
});

test('v0.25.0: verify-pqc functional regression keeps the fault-detection path without claiming side-channel verdicts', { skip: !nativePqc && 'native PQC runtime required' }, async () => {
  const result = await verifyPqcKitRuntime();
  assert.equal(result.ok, true);
  assert.equal(result.blindingAndFaultRegression, true);
});
