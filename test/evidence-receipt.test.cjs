'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { requirePqSignatureApi, verifyPqAsync } = require('../lib/pqc-kit.cjs');
const { signEvidenceReceipt, parseDocument } = require('../lib/evidence-receipt.cjs');
const { verifyEvidence } = require('../scripts/verify-evidence.cjs');
const { HANG_STOP_MS } = require('./linear-time.test.cjs');

const supports = (() => {
  try { requirePqSignatureApi(); return true; }
  catch (e) { if (e.code === 'PQC_UNSUPPORTED_RUNTIME') return false; throw e; }
})();
const native = supports ? test : test.skip;
const sha = b => crypto.createHash('sha256').update(b).digest('hex');
const json = obj => Buffer.from(JSON.stringify(obj));
const spki = key => key.export({ format: 'der', type: 'spki' });
const expectedType = 'application/vnd.node-pg-defense.evidence-receipt.v1+json';
const bytes = Buffer.from('offline synthetic artifact\n');
const claim = { claimId: 'control:01:parameter-contract', artifactSha256: sha(bytes) };
const subject = { scanSha256: sha('scan'), coverageSha256: sha('coverage'), contextSha256: sha('build-42') };
const receipt = { schema: 'node-pg-defense/evidence-receipt/v1', subject, claims: [claim] };
const pair = () => crypto.generateKeyPairSync('ml-dsa-65');
const script = path.join(__dirname, '../scripts/verify-evidence.cjs');

function fixture(t, publicBytes) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-signed-'));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const artifactDir = path.join(base, 'evidence');
  const artifact = path.join(artifactDir, claim.artifactSha256 + '.bin');
  const policyFile = path.join(base, 'policy.json');
  const receiptFile = path.join(base, 'submission.json');
  const issuerSpkiFile = path.join(base, 'issuer.der');
  const policy = {
    ...receipt, schema: 'node-pg-defense/evidence-policy/v2',
    issuer: { algorithm: 'ML-DSA-65', spkiSha256: sha(publicBytes) },
  };
  fs.mkdirSync(artifactDir);
  fs.writeFileSync(artifact, bytes);
  fs.writeFileSync(issuerSpkiFile, publicBytes);
  fs.writeFileSync(policyFile, json(policy));
  const options = { policyFile, receiptFile, artifactDir, issuerSpkiFile };
  const args = ['--policy', policyFile, '--receipt', receiptFile, '--artifacts', artifactDir];
  const issuer = ['--issuer-spki', issuerSpkiFile];
  function run(extra = issuer) {
    const result = spawnSync(process.execPath, [script, ...args, ...extra], { encoding: 'utf8', timeout: HANG_STOP_MS });
    assert.ifError(result.error);
    return result;
  }
  function check(doc) {
    fs.writeFileSync(receiptFile, json(doc));
    return verifyEvidence(options);
  }
  return { ...options, options, artifact, policy, run, check, issuer };
}

test('help advertises the signed policy and never validates or opens a file', () => {
  const result = spawnSync(process.execPath, [script, '--help'], { encoding: 'utf8', timeout: HANG_STOP_MS });
  assert.equal(result.status, 0);
  assert.match(result.stdout, /--issuer-spki.*\n.*ML-DSA-65/);
  assert.equal(result.stderr, '');
});

test('JSON decoding rejects duplicates including escaped keys; ignores punctuation inside text', () => {
  assert.throws(() => parseDocument(Buffer.from('{"a":{"k":0,"\\u006b":1}}')), /duplicate/);
  assert.throws(() => parseDocument(Buffer.from('{"a":1,"a":2}')), /duplicate/);
  assert.throws(() => parseDocument(Buffer.from([0xff])), /UTF-8/);
  const data = [{ message: '}" : {"' }, { message: 'test' }];
  assert.deepEqual(parseDocument(json(data)), data);
});

test('a v2 policy requires the issuer, a v1 policy cannot consume a signed-mode flag', t => {
  const f = fixture(t, Buffer.alloc(1974));
  fs.writeFileSync(f.receiptFile, json(receipt));
  assert.equal(f.run([]).status, 1);
  const unsigned = f.run();
  assert.equal(unsigned.status, 1);
  if (!supports) assert.match(unsigned.stderr, /^PQC_UNSUPPORTED_RUNTIME:/);
  assert.equal(f.run([...f.issuer, ...f.issuer]).status, 1);
  const old = { ...f.policy, schema: 'node-pg-defense/evidence-policy/v1' };
  fs.writeFileSync(f.policyFile, json(old));
  assert.equal(f.run([]).status, 1);
  delete old.issuer;
  fs.writeFileSync(f.policyFile, json(old));
  assert.equal(f.run().status, 1);
  assert.equal(f.run([]).status, 0);
});

test('no downgrade to another signature algorithm or embedded key material', async () => {
  const wrong = crypto.generateKeyPairSync('ed25519');
  await assert.rejects(signEvidenceReceipt(json(receipt), wrong.privateKey), /ML-DSA-65/);
  await assert.rejects(signEvidenceReceipt(json(receipt), wrong.publicKey), /ML-DSA-65/);
  await assert.rejects(signEvidenceReceipt(json(receipt), Buffer.from('key')), /ML-DSA-65/);
});

native('native ML-DSA-65 signs DSSE PAE exactly; mutating the caller buffer cannot change the result', async t => {
  const { privateKey, publicKey } = pair();
  const f = fixture(t, spki(publicKey));
  const original = Buffer.from(JSON.stringify(receipt, null, 2) + '\r\n');
  const source = Buffer.from(original);
  const pending = signEvidenceReceipt(source, privateKey);
  source.fill(0);
  const doc = await pending;
  assert.equal(doc.payloadType, expectedType);
  assert.deepEqual(Buffer.from(doc.payload, 'base64'), original);
  const msg = Buffer.concat([Buffer.from('DSSEv1 ' + Buffer.byteLength(expectedType) + ' ' +
    expectedType + ' ' + original.length + ' '), original]);
  const sig = Buffer.from(doc.signatures[0].sig, 'base64');
  assert.equal(sig.length, 3309);
  assert.ok(crypto.verify(null, msg, publicKey, sig));
  assert.equal(crypto.verify(null, original, publicKey, sig), false);
  const report = f.check(doc);
  assert.equal(report.accepted, true);
  assert.equal(report.schema, 'node-pg-defense/evidence-file-check/v2');
  assert.deepEqual(report.signature, { algorithm: 'ML-DSA-65', verified: true,
    spkiSha256: sha(spki(publicKey)), receiptSha256: sha(original) });
  assert.equal(report.checks[0].status, 'bytes_match');
  const r = f.run();
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), report);
});

native('verification fails before the artifact directory is accessed for any untrusted signature', async t => {
  const { privateKey, publicKey } = pair();
  const f = fixture(t, spki(publicKey));
  const doc = await signEvidenceReceipt(json(receipt), privateKey);
  fs.rmSync(f.artifactDir, { recursive: true });
  for (const change of [
    d => { d.payload = Buffer.concat([json(receipt), Buffer.from('\n')]).toString('base64'); },
    d => { d.payload = Buffer.from('unverified bytes').toString('base64'); },
    d => { d.signatures[0].keyid = 'sha256:' + sha('different'); },
    d => { d.signatures[0].sig = Buffer.alloc(3309).toString('base64'); },
  ]) {
    const copy = structuredClone(doc);
    change(copy);
    assert.throws(() => f.check(copy), { code: 'EVIDENCE_AUTH_FAILED' });
  }
  const r = f.run();
  assert.equal(r.status, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /^EVIDENCE_AUTH_FAILED:/);
  assert.ok(!r.stderr.includes(f.artifactDir));
  const other = pair();
  const impostor = await signEvidenceReceipt(json(receipt), other.privateKey);
  impostor.signatures[0].keyid = doc.signatures[0].keyid;
  assert.throws(() => f.check(impostor), { code: 'EVIDENCE_AUTH_FAILED' });
  fs.writeFileSync(f.issuerSpkiFile, spki(other.publicKey));
  assert.throws(() => f.check(doc), { code: 'EVIDENCE_AUTH_FAILED' });
});

native('signed evidence rejects unexpected fields, multiple signers, wrong types and noncanonical encodings', async t => {
  const { privateKey, publicKey } = pair();
  const f = fixture(t, spki(publicKey));
  const doc = await signEvidenceReceipt(json(receipt), privateKey);
  for (const change of [
    d => { d.publicKey = 'untrusted'; }, d => { d.payloadType += '.other'; },
    d => { d.signatures.push(d.signatures[0]); }, d => { d.signatures = []; },
    d => { d.signatures[0].algorithm = 'other'; }, d => { d.signatures[0].sig += '\n'; },
    d => { d.signatures[0].keyid = null; }, d => { d.payload = 'AB=='; },
    d => { d.payload = ' ' + d.payload; }, d => { d.signatures[0].sig = 'AQ=='; },
    d => { d.payload = Buffer.alloc(65537).toString('base64'); },
  ]) {
    const copy = structuredClone(doc);
    change(copy);
    assert.throws(() => f.check(copy));
  }
  fs.writeFileSync(f.policyFile, json({ ...f.policy, issuer: { ...f.policy.issuer, algorithm: 'Ed25519' } }));
  assert.throws(() => f.check(doc), /ML-DSA-65/);
  fs.writeFileSync(f.policyFile, json(f.policy));
  fs.writeFileSync(f.issuerSpkiFile, Buffer.concat([spki(publicKey), Buffer.from([0])]));
  assert.throws(() => f.check(doc), /size limit/);
  fs.writeFileSync(f.issuerSpkiFile, publicKey.export({ type: 'spki', format: 'pem' }));
  assert.throws(() => f.check(doc), /size limit/);
});

native('DSSE accepts a URL-safe signature without keyid and still pins the actual DER key', async t => {
  const { privateKey, publicKey } = pair();
  const f = fixture(t, spki(publicKey));
  const doc = await signEvidenceReceipt(json(receipt), privateKey);
  delete doc.signatures[0].keyid;
  doc.signatures[0].sig = Buffer.from(doc.signatures[0].sig, 'base64').toString('base64url');
  doc.payload = Buffer.from(doc.payload, 'base64').toString('base64url');
  assert.equal(f.check(doc).accepted, true);
  fs.writeFileSync(f.issuerSpkiFile, spki(pair().publicKey));
  assert.throws(() => f.check(doc), { code: 'EVIDENCE_AUTH_FAILED' });
});

native('a receipt that another key signed is refused together with the public key file of that key', async t => {
  const f = fixture(t, spki(pair().publicKey));
  const other = pair();
  const doc = await signEvidenceReceipt(json(receipt), other.privateKey);
  delete doc.signatures[0].keyid;
  fs.writeFileSync(f.issuerSpkiFile, spki(other.publicKey));
  assert.throws(() => f.check(doc), { code: 'EVIDENCE_AUTH_FAILED' });
});

native('ML-DSA signing and verification work with the KEM API disabled', async t => {
  const { privateKey, publicKey } = pair();
  const f = fixture(t, spki(publicKey));
  const { encapsulate, decapsulate } = crypto;
  try {
    crypto.encapsulate = undefined;
    crypto.decapsulate = undefined;
    assert.equal(f.check(await signEvidenceReceipt(json(receipt), privateKey)).accepted, true);
    assert.equal(await verifyPqAsync(publicKey, bytes, crypto.sign(null, bytes, privateKey)), true);
  } finally {
    crypto.encapsulate = encapsulate;
    crypto.decapsulate = decapsulate;
  }
});

native('signer rejects unchecked receipt attributes and duplicate or oversized contents', async () => {
  const { privateKey } = pair();
  await assert.rejects(signEvidenceReceipt(json({ ...receipt, verdict: 'pass' }), privateKey), /fields/);
  await assert.rejects(signEvidenceReceipt(json({ ...receipt, claims: [claim, claim] }), privateKey), /duplicate/);
  await assert.rejects(signEvidenceReceipt(Buffer.alloc(65537), privateKey), /size/);
  await assert.rejects(signEvidenceReceipt(json(receipt), pair().publicKey), /private KeyObject/);
});

native('64 KiB receipt is accepted, an oversized envelope and duplicate JSON member fail closed', async t => {
  const { privateKey, publicKey } = pair();
  const f = fixture(t, spki(publicKey));
  const buf = Buffer.alloc(65536, 0x20);
  json(receipt).copy(buf);
  const envelope = await signEvidenceReceipt(buf, privateKey);
  assert.equal(f.check(envelope).accepted, true);
  fs.writeFileSync(f.receiptFile, Buffer.alloc(96 * 1024 + 1));
  assert.throws(() => verifyEvidence(f.options), /size limit/);
  fs.writeFileSync(f.receiptFile, '{"payload":"ignored",' + JSON.stringify(envelope).slice(1));
  assert.throws(() => verifyEvidence(f.options), /duplicate/);
});

native('independently signed malformed JSON cannot add a second meaning to a receipt', t => {
  const { privateKey, publicKey } = pair();
  const der = spki(publicKey);
  const f = fixture(t, der);
  for (const payload of [
    Buffer.from('{"\\u0073chema":"ignored",' + JSON.stringify(receipt).slice(1)),
    json({ ...receipt, claims: [{ ...claim, path: 'unchecked.bin' }] }),
    Buffer.from([0xc0, 0x80]),
  ]) {
    const pae = Buffer.concat([Buffer.from('DSSEv1 ' + Buffer.byteLength(expectedType) + ' ' +
      expectedType + ' ' + payload.length + ' '), payload]);
    const sig = crypto.sign(null, pae, privateKey).toString('base64');
    const doc = { payloadType: expectedType, payload: payload.toString('base64'),
      signatures: [{ keyid: 'sha256:' + sha(der), sig }] };
    assert.throws(() => f.check(doc), /duplicate|fields|UTF-8/);
  }
});

native('artifact paths and key paths remain regular files, even on hosts without symlink privileges', async t => {
  const { privateKey, publicKey } = pair();
  const f = fixture(t, spki(publicKey));
  const doc = await signEvidenceReceipt(json(receipt), privateKey);
  f.check(doc);
  assert.throws(() => verifyEvidence({ ...f.options, issuerSpkiFile: f.artifactDir }), /regular file/);
  fs.unlinkSync(f.artifact);
  fs.mkdirSync(f.artifact);
  const report = f.check(doc);
  assert.equal(report.accepted, false);
  assert.equal(report.checks[0].status, 'artifact_unreadable');
});

native('a valid signature does not authorize unreviewed claims, a different build or changed bytes', async t => {
  const { privateKey, publicKey } = pair();
  const f = fixture(t, spki(publicKey));
  const signed = v => signEvidenceReceipt(json(v), privateKey);
  const extra = await signed({ ...receipt, claims: [claim, { ...claim, claimId: 'control:02:extra' }] });
  const unreviewed = f.check(extra);
  assert.equal(unreviewed.signature.verified, true);
  assert.equal(unreviewed.allExpectedBytesMatch, true);
  assert.equal(unreviewed.accepted, false);
  assert.equal(f.run().status, 2);
  for (const [values, status] of [
    [{ claims: [] }, 'claim_missing'],
    [{ subject: { ...subject, contextSha256: sha('build-43') } }, 'subject_mismatch'],
    [{ claims: [{ ...claim, artifactSha256: sha('replacement') }] }, 'receipt_digest_mismatch'],
  ]) {
    const report = f.check(await signed({ ...receipt, ...values }));
    assert.equal(report.signature.verified, true);
    assert.equal(report.checks[0].status, status);
    assert.equal(report.accepted, false);
  }
  const original = await signed(receipt);
  fs.writeFileSync(f.artifact, 'changed');
  const mismatch = f.check(original);
  assert.equal(mismatch.signature.verified, true);
  assert.equal(mismatch.accepted, false);
  assert.equal(mismatch.checks[0].status, 'artifact_digest_mismatch');
  assert.equal(f.run().status, 2);
});
