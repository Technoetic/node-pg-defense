'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const a = require('../lib/pqc-attestation.cjs');
const { buildCbom } = require('../lib/pqc-scan.cjs');


// The inventory facts are this process's runtime; the fit tests pin them so a host's own Node or
// OpenSSL version cannot decide the test.
function withRuntime(source, facts) {
  return { ...source, inventory: { runtime: { source: 'pinned', items: Object.entries(facts).map(([k, v]) => a.item(v, k === 'node' ? 'nodeString' : 'openssl')) } } };
}

const PLAIN_REPORT = { transition: { cryptoAgilityPosture: {} }, coverage: { uncovered: [] } };

const REPORT = {
  runtime: { status: 'pass' },
  transition: { cryptoAgilityPosture: { keyExchange: 'pqc-hybrid-verified-loopback', certificateSignature: 'unconfirmed', storedSignature: 'pqc-verified-kat', advisoryBaseline: 'fresh' } },
  coverage: { complete: false, uncovered: [{ defect: 'service-certificate', status: 'not-observed', reason: 'requires_live_service_evidence' }] },
  cbom: buildCbom([]),
};

const tls = require('node:tls');

const havePqc = (() => {
  try {
    crypto.generateKeyPairSync('ml-kem-768');
    crypto.generateKeyPairSync('ml-dsa-65');
    return true;
  } catch (err) {
    process.emitWarning(`native PQC unavailable here: ${err.code || err.message}`);
    return false;
  }
})();
if (!havePqc) console.log('SKIP-DIAG native PQC unavailable');
const pqcKey = havePqc ? crypto.generateKeyPairSync('ml-dsa-65') : null;
const pqcPem = pqcKey ? pqcKey.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString() : null;
const pqcPub = pqcKey ? pqcKey.publicKey.export({ format: 'pem', type: 'spki' }).toString() : null;

test('an attestation separates inventory from evidence and names unconfirmed classes', () => {
  const cbom = { schema: 'node-pg-defense/pqc-cbom/v1', scannedFiles: 3, pqcFindingsCount: 1, scannedNode: process.versions.node, containerReadiness: { node24PlusReady: true, postgresql18PlusReady: true }, algorithmsObserved: ['ML-KEM-768'] };
  const posture = { cryptoAgilityPosture: { keyExchange: 'pqc-hybrid-verified-loopback', certificateSignature: 'unconfirmed', storedSignature: 'pqc-verified-kat', advisoryBaseline: 'fresh' } };
  const report = { runtime: { status: 'pass', node: '24.22.1' }, transition: posture, coverage: { complete: false, uncovered: [{ defect: 'service-certificate', status: 'not-observed', reason: 'requires_live_service_evidence' }] } };
  const sources = withRuntime(a.buildSources(report, cbom, { keepInventory: true }), { node: '24.22.1', openssl: '3.5.9' });
  const text = a.buildAttestation(sources, report, null);
  assert.match(text, /^# node-pg-defense PQC attestation/);
  assert.match(text, /posture\.key-exchange: pqc-hybrid-verified-loopback/);
  assert.match(text, /## inventory: inventory[\s\S]*inventory\.runtime\.nodeString: /);
  assert.match(text, /## evidence: cbom[\s\S]*cbom\.meta\.schema: node-pg-defense\/pqc-cbom\/v1/);
  assert.match(text, /## unconfirmed defect classes[\s\S]*- service-certificate: deployed service certificate chain/);
  const parts = a.splitFacts(text);
  assert.ok(parts.inventory.runtime.items.some((i) => i.field === 'nodeString'));
  assert.ok(parts.cbom.meta.items.some((i) => i.text === 'node-pg-defense/pqc-cbom/v1'));
  assert.doesNotMatch(text, /private-value/);
});

test('facts are bounded single-line strings so a pasted value cannot carry a newline', () => {
  assert.equal(a.normalizeText('a\n b\tc', 80), 'a b c');
  assert.equal(a.normalizeText('x'.repeat(200), 10), 'x'.repeat(10));
  assert.equal(a.item('v\nfield: injected', 'node').text, 'v field: injected');
});

test('consistency needs shared keys and reports a mismatch as a mismatch', () => {
  const cbom = { schema: 'node-pg-defense/pqc-cbom/v1', scannedFiles: 3, pqcFindingsCount: 1, scannedNode: '24.22.1', containerReadiness: { node24PlusReady: true } };
  const report = { ...JSON.parse(JSON.stringify(REPORT)), runtime: { status: 'pass', node: '24.22.1' } };
  const pinned = withRuntime(a.buildSources(report, cbom, { keepInventory: true }), { node: '24.22.1', openssl: '3.5.9' });
  const ok = a.buildAttestation(pinned, report, null);
  const good = a.checkConsistency(ok);
  assert.equal(good.ok, true);
  assert.ok(good.shared > 0);

  // A value changed on one side of a shared fact is a mismatch.
  const tampered = ok.replace(/^cbom\.runtime\.nodeString: .*$/m, 'cbom.runtime.nodeString: 0.0.0');
  const bad = a.checkConsistency(tampered);
  assert.equal(bad.mismatched.length, 1, JSON.stringify(bad));
  assert.equal(bad.mismatched[0].key, 'runtime.nodeString');
  assert.equal(bad.shared, bad.matched + 1);

  // A key removed from one side is reported apart, never counted as agreement.
  const missing = ok.replace(/^cbom\.meta\.scannedFiles: .*\n/, '');
  const partial = a.checkConsistency(missing);
  assert.equal(partial.ok, true);
  assert.ok(partial.onlyInEvidence.includes('meta.scannedFiles'));
  assert.equal(partial.ok, true);
});

test('a claim number that is not in either inventory is a problem', () => {
  const scanning = { schema: 'node-pg-defense/pqc-cbom/v1', scannedFiles: 3, scannedNode: '24.22.1' };
  const scanningReport = { ...JSON.parse(JSON.stringify(REPORT)), runtime: { status: 'pass', node: '24.22.1' } };
  const text = a.buildAttestation(withRuntime(a.buildSources(scanningReport, scanning, { keepInventory: true }), { node: '24.22.1', openssl: '3.5.9' }), scanningReport, null);
  const clean = a.lintClaim('cbom.meta.schema: node-pg-defense/pqc-cbom/v1', text);
  assert.deepEqual(clean, []);
  const grounded = a.lintClaim('node-pg-defense/pqc-cbom/v1, OpenSSL 3.5.9', text);
  assert.deepEqual(grounded, []);
  const invented = a.lintClaim('the service uses OpenSSL 3.5.10', text);
  assert.ok(invented.some((p) => p.kind === 'number-not-in-inventory' && p.value === '3.5.10'));
  const bare = a.lintClaim('verified', text);
  assert.ok(bare.some((p) => p.kind === 'claim-without-key'));
});

test('signing requires a PQC key and verification rejects anything else', { skip: havePqc ? false : 'no native ML-DSA' }, () => {
  const text = a.buildAttestation(a.buildSources(REPORT, REPORT.cbom), REPORT, null);
  const ecKey = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const classical = a.signAttestation(text, ecKey.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString());
  assert.equal(classical.ok, false);
  assert.equal(classical.reason, 'sign_key_not_pqc');

  const signed = a.signAttestation(text, pqcPem);
  assert.equal(signed.ok, true);
  assert.equal(signed.family, 'ML-DSA');
  assert.equal(signed.context, a.SIGN_CONTEXT.toString('utf8'));
  assert.ok(signed.signatureBytes > 0);
  assert.doesNotMatch(JSON.stringify(signed), /BEGIN PRIVATE KEY/);

  const good = a.verifyAttestation(text, pqcPub, signed.signatureB64);
  assert.equal(good.ok, true);
  const forged = a.verifyAttestation(`${text}\nposture.key-exchange: forged`, pqcPub, signed.signatureB64);
  assert.equal(forged.ok, false);
  const ecVerify = a.verifyAttestation(text, ecKey.publicKey.export({ format: 'pem', type: 'spki' }).toString(), signed.signatureB64);
  assert.equal(ecVerify.ok, false);
  assert.equal(ecVerify.reason, 'verify_key_not_pqc');
});

test('a missing or unreadable signing key never falls back to a classical key', () => {
  assert.equal(a.signAttestation('x', null).reason, 'sign_key_missing');
  assert.equal(a.signAttestation('x', 'not a pem').reason, 'sign_key_unreadable');
});
