'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const tls = require('node:tls');
const { classifyOpenSsl35190Version, collectPqcRuntimeEvidence } = require('../lib/pqc-runtime-evidence.cjs');

test('CVE-2026-35190 uses the three exact upstream release ranges', () => {
  for (const [first, last, fixed] of [
    ['3.5.0', '3.5.9+quic', '3.5.10'],
    ['4.0.0', '4.0.3', '4.0.4'],
    ['4.1.0', '4.1.0', '4.1.1'],
  ]) {
    assert.equal(classifyOpenSsl35190Version(first), 'within-listed-range');
    assert.equal(classifyOpenSsl35190Version(last), 'within-listed-range');
    assert.equal(classifyOpenSsl35190Version(fixed), 'outside-listed-ranges');
  }
  for (const version of ['3.4.10', '3.5.100', '3.6.0', '4.2.0']) {
    assert.equal(classifyOpenSsl35190Version(version), 'outside-listed-ranges');
  }
});

test('unrecognized and prerelease version formats have unknown range status', () => {
  for (const version of [null, undefined, '3.5', '3.5.10-beta1', 'OpenSSL 3.5.9', 'not-a-version']) {
    assert.equal(classifyOpenSsl35190Version(version), 'unknown');
  }
});

test('evidence distinguishes process defaults from unknown deployment details', () => {
  const report = collectPqcRuntimeEvidence();
  assert.equal(report.node, process.versions.node);
  assert.equal(report.openssl, process.versions.openssl);
  assert.equal(report.tls.defaultMinVersion, tls.DEFAULT_MIN_VERSION);
  assert.equal(report.tls.defaultMaxVersion, tls.DEFAULT_MAX_VERSION);
  assert.equal(report.advisory.id, 'CVE-2026-35190');
  assert.equal(report.advisory.upstreamVersionRange, classifyOpenSsl35190Version(process.versions.openssl));
  assert.equal(report.advisory.suiteBCertificateFlag, 'unknown');
  assert.equal(report.advisory.vendorBackport, 'unknown');
});

test('configured group lists and unrecognized TLS defaults are never copied into the report', (t) => {
  const curve = tls.DEFAULT_ECDH_CURVE;
  const min = tls.DEFAULT_MIN_VERSION;
  t.after(() => { tls.DEFAULT_ECDH_CURVE = curve; tls.DEFAULT_MIN_VERSION = min; });
  tls.DEFAULT_ECDH_CURVE = 'example-group-private-value';
  tls.DEFAULT_MIN_VERSION = 'example-version-private-value';
  const report = collectPqcRuntimeEvidence();
  assert.equal(report.tls.defaultGroupSelection, 'explicit');
  assert.equal(report.tls.defaultMinVersion, 'unknown');
  assert.doesNotMatch(JSON.stringify(report), /private-value/);
});
