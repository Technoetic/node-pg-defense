'use strict';

// v0.33.0 tests: RFC 9162 anti-rollback Merkle transparency log & C2SP checkpoints,
// hybrid composite signatures (MLDSA65-Ed25519 / MLDSA87-Ed25519), RFC 9864 algorithm guard,
// sender-authenticated HPKE, STREAM online authenticated PQ backup, and t-of-n ML-DSA-65 quorum receipts.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const tlog = require('../lib/pqc-transparency.cjs');
const kit = require('../lib/pqc-kit.cjs');
const receipt = require('../lib/evidence-receipt.cjs');

const HAS_NATIVE_PQC = kit.isNativePqcSupported();

// ---------------------------------------------------------------------------
// 1. RFC 9162 Merkle Transparency Log & AntiRollbackLog (runs on Node 22 & 24)
// ---------------------------------------------------------------------------

test('RFC 9162 Merkle inclusion and consistency proofs hold for every (m, n) in 0..16', () => {
  const entries = Array.from({ length: 16 }, (_, i) => Buffer.from(`log-entry-${i}`, 'utf8'));
  const roots = [tlog.EMPTY_TREE_ROOT];

  for (let n = 1; n <= entries.length; n++) {
    const slice = entries.slice(0, n);
    const root = tlog.computeMerkleRoot(slice, { alreadyHashed: false });
    roots.push(root);

    for (let idx = 0; idx < n; idx++) {
      const proof = tlog.generateInclusionProof(slice, idx, { alreadyHashed: false });
      assert.equal(
        tlog.verifyInclusionProof(slice[idx], idx, n, proof, root, { alreadyHashed: false }),
        true,
        `inclusion failed for index=${idx}, size=${n}`,
      );
      // Tampered leaf must fail.
      assert.equal(
        tlog.verifyInclusionProof(Buffer.from(`tampered-${idx}`), idx, n, proof, root, { alreadyHashed: false }),
        false,
      );
      // Wrong index must fail when n > 1.
      if (n > 1) {
        const otherIdx = (idx + 1) % n;
        assert.equal(
          tlog.verifyInclusionProof(slice[idx], otherIdx, n, proof, root, { alreadyHashed: false }),
          false,
        );
      }
      // Tampered sibling hash must fail.
      if (proof.length > 0) {
        const badProof = proof.map((p) => Buffer.from(p));
        badProof[0][0] ^= 0xff;
        assert.equal(
          tlog.verifyInclusionProof(slice[idx], idx, n, badProof, root, { alreadyHashed: false }),
          false,
        );
      }
    }

    for (let m = 0; m <= n; m++) {
      const cProof = tlog.generateConsistencyProof(slice, m, { alreadyHashed: false });
      assert.equal(
        tlog.verifyConsistencyProof(m, n, roots[m], root, cProof),
        true,
        `consistency failed for m=${m}, n=${n}`,
      );
      // Rollback (oldSize > newSize) must fail.
      if (m < n) {
        assert.equal(tlog.verifyConsistencyProof(n, m, root, roots[m], cProof), false);
      }
      // Tampered oldRoot must fail.
      if (m > 0) {
        const badOld = Buffer.from(roots[m]);
        badOld[0] ^= 0x01;
        assert.equal(tlog.verifyConsistencyProof(m, n, badOld, root, cProof), false);
      }
    }
  }

  // Split-view attack: same prefix length 4 with mutated entry 1 cannot prove consistency with original root.
  const forked = entries.slice(0, 8).map((b) => Buffer.from(b));
  forked[1] = Buffer.from('equivocated-entry-1', 'utf8');
  const forkedRoot = tlog.computeMerkleRoot(forked, { alreadyHashed: false });
  const forkedProof = tlog.generateConsistencyProof(forked, 4, { alreadyHashed: false });
  assert.equal(tlog.verifyConsistencyProof(4, 8, roots[4], forkedRoot, forkedProof), false);

  // Audit B-1: size-0 consistency must reject a forged newRoot when newSize === 0.
  assert.equal(tlog.verifyConsistencyProof(0, 0, tlog.EMPTY_TREE_ROOT, tlog.EMPTY_TREE_ROOT, []), true);
  assert.equal(tlog.verifyConsistencyProof(0, 0, tlog.EMPTY_TREE_ROOT, Buffer.alloc(32, 0xaa), []), false);
  assert.throws(
    () => tlog.formatCheckpointBody({ origin: 'ex.org/log', treeSize: 0, rootHash: Buffer.alloc(32, 0xaa) }),
    { code: 'PQC_INVALID_INPUT' },
  );

  // Audit B-3: safe integers >= 2^49 that are NOT powers of two must not confuse isPowerOfTwo.
  const fakeRootA = Buffer.alloc(32, 0x11);
  const fakeRootB = Buffer.alloc(32, 0x22);
  assert.equal(tlog.verifyConsistencyProof(2 ** 49 + 1, 2 ** 49 + 2, fakeRootA, fakeRootB, [fakeRootA]), false);
  assert.equal(tlog.verifyConsistencyProof(2 ** 53 - 1, 2 ** 53 - 1, fakeRootA, fakeRootB, []), false);
});

test('AntiRollbackLog appends hash-chained entries in O(N), round-trips JSON, and rejects tampering or null/smuggled JSON', () => {
  const log = new tlog.AntiRollbackLog('ns.example/pqc-audit/v1');
  assert.equal(log.size, 0);
  const r0 = log.append({ event: 'key_activate', keyId: 'kek-1' });
  const r1 = log.append({ event: 'backup_seal', backupId: 'bk-1' });
  const r2 = log.append({ event: 'key_retire', keyId: 'kek-1' });
  assert.equal(r0.index, 0);
  assert.equal(r2.treeSize, 3);

  const inc = log.proveInclusion(1);
  assert.equal(tlog.verifyInclusionProof(log.entryFramedBytes(1), 1, 3, inc, log.root(), { alreadyHashed: false }), true);

  const json = log.toJSON();
  const restored = tlog.AntiRollbackLog.fromJSON(json);
  assert.equal(restored.size, 3);
  assert.equal(restored.root().toString('hex'), log.root().toString('hex'));

  // Reject undefined record.
  assert.throws(() => log.append(undefined), { code: 'PQC_INVALID_INPUT' });

  // Reject tampered payloadSha256 or broken chain.
  const broken = JSON.parse(JSON.stringify(json));
  broken.entries[1].payloadSha256 = '0'.repeat(64);
  assert.throws(() => tlog.AntiRollbackLog.fromJSON(broken), { code: 'PQC_LOG_INCONSISTENT' });

  // Reject non-canonical base64 in framedB64.
  const badB64 = JSON.parse(JSON.stringify(json));
  badB64.entries[0].framedB64 = '***not-base64***';
  assert.throws(() => tlog.AntiRollbackLog.fromJSON(badB64), { code: 'PQC_INVALID_INPUT' });

  // Audit Minor-1: JSON "null" and smuggled extra fields inside framedB64 must fail with coded error.
  const nullFramed = JSON.parse(JSON.stringify(json));
  nullFramed.entries[0].framedB64 = Buffer.from('null', 'utf8').toString('base64');
  assert.throws(() => tlog.AntiRollbackLog.fromJSON(nullFramed), { code: 'PQC_INVALID_INPUT' });

  const smuggled = JSON.parse(JSON.stringify(json));
  const origObj = JSON.parse(Buffer.from(smuggled.entries[0].framedB64, 'base64').toString('utf8'));
  smuggled.entries[0].framedB64 = Buffer.from(JSON.stringify({ ...origObj, extra: 'injected' }), 'utf8').toString('base64');
  assert.throws(() => tlog.AntiRollbackLog.fromJSON(smuggled), { code: 'PQC_LOG_INCONSISTENT' });

  // Audit M-2: bounded maxEntries rejection + 2,000-entry incremental O(N) performance and Merkle parity.
  assert.throws(() => tlog.AntiRollbackLog.fromJSON(json, { maxEntries: 2 }), { code: 'PQC_INPUT_TOO_LARGE' });
  const bigLog = new tlog.AntiRollbackLog('ns.example/pqc-perf/v1');
  const startMs = performance.now();
  for (let i = 0; i < 2000; i++) bigLog.append({ seq: i });
  const bigRestored = tlog.AntiRollbackLog.fromJSON(bigLog.toJSON());
  const elapsedMs = performance.now() - startMs;
  assert.equal(bigRestored.size, 2000);
  assert.equal(
    bigRestored.root().toString('hex'),
    tlog.computeMerkleRoot(bigRestored._leafHashes, { alreadyHashed: true }).toString('hex'),
  );
  assert.ok(elapsedMs < 5000, `Expected O(N) AntiRollbackLog for 2000 entries (< 5000 ms), took ${Math.round(elapsedMs)} ms`);
});

test('assertFullySpecifiedPqAlg accepts FIPS 204 PQ-JWT algs and rejects RFC 9864 polymorphic algs', () => {
  assert.equal(kit.assertFullySpecifiedPqAlg('ML-DSA-44').keyType, 'ml-dsa-44');
  assert.equal(kit.assertFullySpecifiedPqAlg('ML-DSA-65').keyType, 'ml-dsa-65');
  assert.equal(kit.assertFullySpecifiedPqAlg('ML-DSA-87').keyType, 'ml-dsa-87');
  for (const bad of ['EdDSA', 'ES256', 'RS256', 'PS256', 'HS256', 'none']) {
    assert.throws(() => kit.assertFullySpecifiedPqAlg(bad), { code: 'PQC_NON_FULLY_SPECIFIED_ALG' });
  }
  assert.throws(() => kit.assertFullySpecifiedPqAlg(''), { code: 'PQC_INVALID_INPUT' });
  assert.throws(() => kit.assertFullySpecifiedPqAlg('UNKNOWN-ALG'), { code: 'PQC_UNSUPPORTED_VARIANT' });
});

// ---------------------------------------------------------------------------
// 2. Native Node 24+ PQC Tests (Composite Sigs, Auth HPKE, STREAM, Checkpoints, Quorum)
// ---------------------------------------------------------------------------

test('composite signatures (MLDSA65-Ed25519 & MLDSA87-Ed25519) enforce strict AND verification and private-key non-serialization', async (t) => {
  if (!HAS_NATIVE_PQC) {
    t.skip('requires Node.js 24.15+ native PQC');
    return;
  }
  for (const variant of ['MLDSA65-Ed25519', 'MLDSA87-Ed25519']) {
    const kp = await kit.generateCompositeSignKeyPair(variant);
    assert.throws(() => JSON.stringify(kp.privateBundle), { code: 'PQC_KEY_NOT_SERIALIZABLE' });

    const msg = Buffer.from(`composite-message-${variant}`, 'utf8');
    const ctx = Buffer.from('npd-composite-test-v1', 'ascii');
    const sig = await kit.signCompositePqAsync(kp.privateBundle, msg, { context: ctx });
    assert.equal(await kit.verifyCompositePqAsync(kp.publicBundle, msg, sig, { context: ctx }), true);

    // Flip 1 bit in PQ component -> must fail (strict AND).
    const badPq = { ...sig, pqSignature: Buffer.from(sig.pqSignature) };
    badPq.pqSignature[0] ^= 0x01;
    assert.equal(await kit.verifyCompositePqAsync(kp.publicBundle, msg, badPq, { context: ctx }), false);

    // Flip 1 bit in Ed25519 component -> must fail (strict AND).
    const badCl = { ...sig, classicalSignature: Buffer.from(sig.classicalSignature) };
    badCl.classicalSignature[0] ^= 0x01;
    assert.equal(await kit.verifyCompositePqAsync(kp.publicBundle, msg, badCl, { context: ctx }), false);

    // Context mismatch -> must fail.
    assert.equal(await kit.verifyCompositePqAsync(kp.publicBundle, msg, sig, { context: Buffer.from('other-ctx') }), false);

    // Missing or tampered publicKeyFingerprint -> must fail.
    const noFp = { ...sig, publicKeyFingerprint: undefined };
    assert.equal(await kit.verifyCompositePqAsync(kp.publicBundle, msg, noFp, { context: ctx }), false);
    const badFp = { ...sig, publicKeyFingerprint: '0'.repeat(64) };
    assert.equal(await kit.verifyCompositePqAsync(kp.publicBundle, msg, badFp, { context: ctx }), false);

    // Cross-key verification -> must fail.
    const other = await kit.generateCompositeSignKeyPair(variant);
    assert.equal(await kit.verifyCompositePqAsync(other.publicBundle, msg, sig, { context: ctx }), false);

    // Deterministic mode must be refused on composite signing just like signPqAsync.
    await assert.rejects(
      kit.signCompositePqAsync(kp.privateBundle, msg, { deterministic: true }),
      { code: 'PQC_DETERMINISTIC_FORBIDDEN' },
    );
  }
});

test('C2SP-style signed checkpoints verify append-only extension and reject rollback or tampering', async (t) => {
  if (!HAS_NATIVE_PQC) {
    t.skip('requires Node.js 24.15+ native PQC');
    return;
  }
  const mldsa = crypto.generateKeyPairSync('ml-dsa-65');
  const composite = await kit.generateCompositeSignKeyPair('MLDSA65-Ed25519');
  const origin = 'ns.example/pqc-lifecycle/v1';

  for (const [label, priv, pub] of [
    ['pqc', mldsa.privateKey, mldsa.publicKey],
    ['composite', composite.privateBundle, composite.publicBundle],
  ]) {
    const log = new tlog.AntiRollbackLog(origin);
    log.append({ step: 1 });
    log.append({ step: 2 });
    const cp1 = await log.signCheckpoint(priv);
    assert.deepEqual(await tlog.verifyCheckpoint(cp1, pub, { expectedOrigin: origin }), { ok: true, reason: null }, label);

    log.append({ step: 3 });
    log.append({ step: 4 });
    log.append({ step: 5 });
    const cp2 = await log.signCheckpoint(priv);
    const cProof = log.proveConsistency(cp1.treeSize);

    const ext = await tlog.verifyCheckpointExtension({
      origin,
      previousCheckpoint: cp1,
      newCheckpoint: cp2,
      consistencyProof: cProof,
      witnessPublicKey: pub,
    });
    assert.deepEqual(ext, { ok: true, reason: null, appendedEntries: 3 }, label);

    // Rollback (cp2 -> cp1) must be rejected.
    const rollback = await tlog.verifyCheckpointExtension({
      origin,
      previousCheckpoint: cp2,
      newCheckpoint: cp1,
      consistencyProof: [],
      witnessPublicKey: pub,
    });
    assert.equal(rollback.ok, false);
    assert.equal(rollback.reason, 'rollback_detected');

    // Origin mismatch must be rejected.
    assert.equal((await tlog.verifyCheckpoint(cp1, pub, { expectedOrigin: 'other.example/log' })).reason, 'origin_mismatch');
  }

  // Witness key rotation across checkpoints works when previousWitnessPublicKey is supplied.
  const log2 = new tlog.AntiRollbackLog(origin);
  log2.append({ step: 'a' });
  const cpOld = await log2.signCheckpoint(mldsa.privateKey);
  log2.append({ step: 'b' });
  const cpNew = await log2.signCheckpoint(composite.privateBundle);
  const rotated = await tlog.verifyCheckpointExtension({
    origin,
    previousCheckpoint: cpOld,
    newCheckpoint: cpNew,
    consistencyProof: log2.proveConsistency(1),
    previousWitnessPublicKey: mldsa.publicKey,
    witnessPublicKey: composite.publicBundle,
  });
  assert.equal(rotated.ok, true);
  assert.equal(rotated.appendedEntries, 1);

  // Audit B-2: getter-based TOCTOU checkpoint cannot bypass rollback detection in verifyCheckpointExtension.
  let sizeReads = 0;
  let rootReads = 0;
  const toctouCp = { ...cpOld };
  Object.defineProperty(toctouCp, 'treeSize', {
    enumerable: true,
    get() {
      sizeReads++;
      return sizeReads === 1 ? cpOld.treeSize : cpNew.treeSize;
    },
  });
  Object.defineProperty(toctouCp, 'rootHashHex', {
    enumerable: true,
    get() {
      rootReads++;
      return rootReads === 1 ? cpOld.rootHashHex : cpNew.rootHashHex;
    },
  });
  const toctouRes = await tlog.verifyCheckpointExtension({
    origin,
    previousCheckpoint: cpNew,
    newCheckpoint: toctouCp,
    consistencyProof: [],
    previousWitnessPublicKey: composite.publicBundle,
    witnessPublicKey: mldsa.publicKey,
  });
  assert.equal(toctouRes.ok, false);
  assert.equal(toctouRes.reason, 'rollback_detected');
  assert.equal(sizeReads, 1, 'treeSize must be snapshotted once');
  assert.equal(rootReads, 1, 'rootHashHex must be snapshotted once');

  // Audit R2-B-1: mutable Buffer in rootHashHex must be rejected so split-view TOCTOU cannot occur across awaits.
  const bufRootCp = { ...cpOld, rootHashHex: Buffer.from(cpOld.rootHashHex, 'hex') };
  const bufCheck = await tlog.verifyCheckpoint(bufRootCp, mldsa.publicKey, { expectedOrigin: origin });
  assert.equal(bufCheck.ok, false);
  assert.equal(bufCheck.reason, 'malformed_checkpoint');
  const bufExt = await tlog.verifyCheckpointExtension({
    origin,
    previousCheckpoint: bufRootCp,
    newCheckpoint: cpNew,
    consistencyProof: log2.proveConsistency(1),
    previousWitnessPublicKey: mldsa.publicKey,
    witnessPublicKey: composite.publicBundle,
  });
  assert.equal(bufExt.ok, false);
  assert.equal(bufExt.reason, 'previous_malformed_checkpoint');
});

test('hpkeSealAuthenticated and hpkeOpenAuthenticated bind sender, recipient, AAD, and info for PQC and composite signers', async (t) => {
  if (!HAS_NATIVE_PQC) {
    t.skip('requires Node.js 24.15+ native PQC');
    return;
  }
  const recipient = crypto.generateKeyPairSync('ml-kem-768');
  const wrongRecipient = crypto.generateKeyPairSync('ml-kem-768');
  const pqcSigner = crypto.generateKeyPairSync('ml-dsa-65');
  const compSigner = await kit.generateCompositeSignKeyPair('MLDSA65-Ed25519');
  const plaintext = Buffer.from('tenant-secret-payload-v033', 'utf8');
  const aad = Buffer.from('tenant=acme|epoch=7', 'utf8');
  const info = Buffer.from('npd-hpke-auth-info', 'utf8');

  for (const [kind, priv, pub] of [
    ['pqc', pqcSigner.privateKey, pqcSigner.publicKey],
    ['composite', compSigner.privateBundle, compSigner.publicBundle],
  ]) {
    const sealed = await kit.hpkeSealAuthenticated({
      recipientPublicKey: recipient.publicKey,
      signerPrivateKey: priv,
      plaintext,
      aad,
      info,
    });
    assert.equal(sealed.signatureKind, kind);

    const opened = await kit.hpkeOpenAuthenticated({
      recipientPrivateKey: recipient.privateKey,
      signerPublicKey: pub,
      enc: sealed.enc,
      ciphertext: sealed.ciphertext,
      signature: sealed.signature,
      signatureKind: sealed.signatureKind,
      aad,
      info,
    });
    assert.ok(opened.equals(plaintext));

    // Tampered ciphertext rejected BEFORE decryption with PQC_INVALID_SIGNATURE.
    const badCt = Buffer.from(sealed.ciphertext);
    badCt[0] ^= 0x80;
    await assert.rejects(
      kit.hpkeOpenAuthenticated({
        recipientPrivateKey: recipient.privateKey,
        signerPublicKey: pub,
        enc: sealed.enc,
        ciphertext: badCt,
        signature: sealed.signature,
        signatureKind: sealed.signatureKind,
        aad,
        info,
      }),
      { code: 'PQC_INVALID_SIGNATURE' },
    );

    // Wrong recipient rejected BEFORE decryption with PQC_INVALID_SIGNATURE (recipientFingerprint bound).
    await assert.rejects(
      kit.hpkeOpenAuthenticated({
        recipientPrivateKey: wrongRecipient.privateKey,
        signerPublicKey: pub,
        enc: sealed.enc,
        ciphertext: sealed.ciphertext,
        signature: sealed.signature,
        signatureKind: sealed.signatureKind,
        aad,
        info,
      }),
      { code: 'PQC_INVALID_SIGNATURE' },
    );

    // Wrong AAD rejected BEFORE decryption.
    await assert.rejects(
      kit.hpkeOpenAuthenticated({
        recipientPrivateKey: recipient.privateKey,
        signerPublicKey: pub,
        enc: sealed.enc,
        ciphertext: sealed.ciphertext,
        signature: sealed.signature,
        signatureKind: sealed.signatureKind,
        aad: Buffer.from('tenant=other|epoch=7'),
        info,
      }),
      { code: 'PQC_INVALID_SIGNATURE' },
    );

    // Audit R2 Minor-1: non-string toString()-spoofed aead rejected cleanly with PQC_UNSUPPORTED_VARIANT.
    await assert.rejects(
      kit.hpkeOpenAuthenticated({
        recipientPrivateKey: recipient.privateKey,
        signerPublicKey: pub,
        enc: sealed.enc,
        ciphertext: sealed.ciphertext,
        signature: sealed.signature,
        signatureKind: sealed.signatureKind,
        aead: { toString() { return 'aes-256-gcm'; } },
        aad,
        info,
      }),
      { code: 'PQC_UNSUPPORTED_VARIANT' },
    );
  }
});

test('STREAM online authenticated PQ backup handles multi-chunk, 0-byte, callbacks, and rejects reorder/drop/truncate/TOCTOU', async (t) => {
  if (!HAS_NATIVE_PQC) {
    t.skip('requires Node.js 24.15+ native PQC');
    return;
  }
  const recipient = await kit.generateHybridKemKeyPair('X25519MLKEM768');
  const pqcSigner = crypto.generateKeyPairSync('ml-dsa-65');
  const compSigner = await kit.generateCompositeSignKeyPair('MLDSA65-Ed25519');
  const chunkSize = 4096;

  // Multi-chunk input (3 full chunks + partial 4th chunk) fed as irregular async chunks.
  const fullData = crypto.randomBytes(chunkSize * 3 + 777);
  async function* irregularSource() {
    let off = 0;
    const steps = [1000, 5000, 300, 6000, 10000];
    let s = 0;
    while (off < fullData.length) {
      const len = steps[s % steps.length];
      s++;
      yield fullData.subarray(off, Math.min(off + len, fullData.length));
      off += len;
    }
  }

  // Test streaming callbacks (onFrame / onPlaintextChunk) with composite signer.
  const streamedFrames = [];
  const sealed = await kit.sealBackupStream({
    recipientPublicBundle: recipient.publicBundle,
    signerPrivateKey: compSigner.privateBundle,
    source: irregularSource(),
    onFrame: (frame) => { streamedFrames.push(frame); },
    backupId: 'pg-bk-2026-12-27-stream-1',
    walStartLsn: '0/4000060',
    chunkSize,
  });
  assert.equal(sealed.signatureKind, 'composite');
  assert.equal(sealed.manifest.chunkCount, 4);
  assert.equal(streamedFrames.length, 4);
  assert.equal(sealed.manifest.totalCiphertextBytes, fullData.length);

  const outChunks = [];
  const res = await kit.openVerifiedBackupStream({
    signerPublicKey: compSigner.publicBundle,
    signature: sealed.signature,
    signatureKind: 'composite',
    recipientPrivateBundle: recipient.privateBundle,
    manifest: sealed.manifest,
    frames: streamedFrames,
    onPlaintextChunk: (chunk) => { outChunks.push(chunk); },
    backupId: 'pg-bk-2026-12-27-stream-1',
  });
  assert.deepEqual(res, { verified: true, chunkCount: 4, totalCiphertextBytes: fullData.length });
  assert.ok(Buffer.concat(outChunks).equals(fullData));

  // Negative 1: dropped chunk.
  await assert.rejects(
    kit.openVerifiedBackupStream({
      signerPublicKey: compSigner.publicBundle,
      signature: sealed.signature,
      signatureKind: 'composite',
      recipientPrivateBundle: recipient.privateBundle,
      manifest: sealed.manifest,
      frames: [streamedFrames[0], streamedFrames[2], streamedFrames[3]],
      backupId: 'pg-bk-2026-12-27-stream-1',
    }),
    { code: 'PQC_STREAM_INTEGRITY_FAILED' },
  );

  // Negative 2: reordered chunks.
  await assert.rejects(
    kit.openVerifiedBackupStream({
      signerPublicKey: compSigner.publicBundle,
      signature: sealed.signature,
      signatureKind: 'composite',
      recipientPrivateBundle: recipient.privateBundle,
      manifest: sealed.manifest,
      frames: [streamedFrames[1], streamedFrames[0], streamedFrames[2], streamedFrames[3]],
      backupId: 'pg-bk-2026-12-27-stream-1',
    }),
    { code: 'PQC_STREAM_INTEGRITY_FAILED' },
  );

  // Negative 3: truncated stream (missing final chunk).
  await assert.rejects(
    kit.openVerifiedBackupStream({
      signerPublicKey: compSigner.publicBundle,
      signature: sealed.signature,
      signatureKind: 'composite',
      recipientPrivateBundle: recipient.privateBundle,
      manifest: sealed.manifest,
      frames: streamedFrames.slice(0, 3),
      backupId: 'pg-bk-2026-12-27-stream-1',
    }),
    { code: 'PQC_STREAM_INTEGRITY_FAILED' },
  );

  // Negative 4: trailing frame appended after final chunk.
  await assert.rejects(
    kit.openVerifiedBackupStream({
      signerPublicKey: compSigner.publicBundle,
      signature: sealed.signature,
      signatureKind: 'composite',
      recipientPrivateBundle: recipient.privateBundle,
      manifest: sealed.manifest,
      frames: [...streamedFrames, streamedFrames[3]],
      backupId: 'pg-bk-2026-12-27-stream-1',
    }),
    { code: 'PQC_STREAM_INTEGRITY_FAILED' },
  );

  // Negative 5: bit-flipped ciphertext inside chunk 2.
  const tamperedFrame = Buffer.from(streamedFrames[2]);
  tamperedFrame[12] ^= 0x01;
  await assert.rejects(
    kit.openVerifiedBackupStream({
      signerPublicKey: compSigner.publicBundle,
      signature: sealed.signature,
      signatureKind: 'composite',
      recipientPrivateBundle: recipient.privateBundle,
      manifest: sealed.manifest,
      frames: [streamedFrames[0], streamedFrames[1], tamperedFrame, streamedFrames[3]],
      backupId: 'pg-bk-2026-12-27-stream-1',
    }),
    { code: 'PQC_AUTHENTICATION_FAILED' },
  );

  // Negative 6: wrong backupId rejected even with valid manifest signature.
  await assert.rejects(
    kit.openVerifiedBackupStream({
      signerPublicKey: compSigner.publicBundle,
      signature: sealed.signature,
      signatureKind: 'composite',
      recipientPrivateBundle: recipient.privateBundle,
      manifest: sealed.manifest,
      frames: streamedFrames,
      backupId: 'pg-bk-wrong-id',
    }),
    { code: 'PQC_BACKUP_ID_MISMATCH' },
  );

  // Negative 7: getter-based TOCTOU manifest cannot bypass backupId binding.
  let reads = 0;
  const evilManifest = { ...sealed.manifest };
  Object.defineProperty(evilManifest, 'backupId', {
    enumerable: true,
    get() {
      reads++;
      return reads === 1 ? 'pg-bk-2026-12-27-stream-1' : 'pg-bk-evil';
    },
  });
  const okAfterSnapshot = await kit.openVerifiedBackupStream({
    signerPublicKey: compSigner.publicBundle,
    signature: sealed.signature,
    signatureKind: 'composite',
    recipientPrivateBundle: recipient.privateBundle,
    manifest: evilManifest,
    frames: streamedFrames,
    backupId: 'pg-bk-2026-12-27-stream-1',
  });
  assert.equal(reads, 1, 'manifest.backupId must only be read once by ownStreamManifest');
  assert.ok(okAfterSnapshot.equals(fullData));

  // Edge case: 0-byte empty backup produces 1 final frame and opens cleanly with pure ML-DSA signer.
  const emptySealed = await kit.sealBackupStream({
    recipientPublicBundle: recipient.publicBundle,
    signerPrivateKey: pqcSigner.privateKey,
    source: Buffer.alloc(0),
    backupId: 'pg-bk-empty',
    chunkSize,
  });
  assert.equal(emptySealed.manifest.chunkCount, 1);
  assert.equal(emptySealed.frames.length, 1);
  const openedEmpty = await kit.openVerifiedBackupStream({
    signerPublicKey: pqcSigner.publicKey,
    signature: emptySealed.signature,
    signatureKind: 'pqc',
    recipientPrivateBundle: recipient.privateBundle,
    manifest: emptySealed.manifest,
    frames: emptySealed.frames,
    backupId: 'pg-bk-empty',
  });
  assert.equal(openedEmpty.length, 0);

  // Audit M-3: numeric createdAt (including 0) works cleanly and binds identically on open.
  for (const createdAt of [0, 1735257600]) {
    const numSealed = await kit.sealBackupStream({
      recipientPublicBundle: recipient.publicBundle,
      signerPrivateKey: pqcSigner.privateKey,
      source: Buffer.from('numeric-createdAt-check'),
      backupId: `pg-bk-ts-${createdAt}`,
      createdAt,
      chunkSize,
    });
    assert.equal(numSealed.manifest.createdAt, String(createdAt));
    const numOut = await kit.openVerifiedBackupStream({
      signerPublicKey: pqcSigner.publicKey,
      signature: numSealed.signature,
      signatureKind: 'pqc',
      recipientPrivateBundle: recipient.privateBundle,
      manifest: numSealed.manifest,
      frames: numSealed.frames,
      backupId: `pg-bk-ts-${createdAt}`,
    });
    assert.equal(numOut.toString('utf8'), 'numeric-createdAt-check');
  }

  // Audit Minor-3: wrong signerPublicKey type fails with PQC_INVALID_KEY (not PQC_INVALID_SIGNATURE).
  await assert.rejects(
    kit.openVerifiedBackupStream({
      signerPublicKey: recipient.publicBundle.mlkemPublicKey,
      signature: emptySealed.signature,
      signatureKind: 'pqc',
      recipientPrivateBundle: recipient.privateBundle,
      manifest: emptySealed.manifest,
      frames: emptySealed.frames,
      backupId: 'pg-bk-empty',
    }),
    { code: 'PQC_INVALID_KEY' },
  );

  // Audit M-1: single 16 MiB Buffer with 64 KiB chunks runs in linear O(N) time and matches RFC 9162 Merkle root.
  const bigBuf = crypto.randomBytes(16 * 1024 * 1024);
  const t0 = performance.now();
  const bigFrames = [];
  const bigSealed = await kit.sealBackupStream({
    recipientPublicBundle: recipient.publicBundle,
    signerPrivateKey: pqcSigner.privateKey,
    source: bigBuf,
    onFrame: (f) => { bigFrames.push(f); },
    backupId: 'pg-bk-16m-linear',
    chunkSize: 64 * 1024,
  });
  const sealMs = performance.now() - t0;
  assert.equal(bigSealed.manifest.chunkCount, 256);
  assert.equal(
    bigSealed.manifest.merkleRootHex,
    tlog.computeMerkleRoot(bigFrames, { alreadyHashed: false }).toString('hex'),
  );
  assert.ok(sealMs < 5000, `Expected linear O(N) STREAM seal for 16 MiB (< 5000 ms), took ${Math.round(sealMs)} ms`);
});

test('t-of-n ML-DSA-65 quorum evidence receipts verify distinct signers and reject duplicates or insufficient quorum', async (t) => {
  if (!HAS_NATIVE_PQC) {
    t.skip('requires Node.js 24.15+ native PQC');
    return;
  }
  const issuer = crypto.generateKeyPairSync('ml-dsa-65');
  const reproducer = crypto.generateKeyPairSync('ml-dsa-65');
  const auditor = crypto.generateKeyPairSync('ml-dsa-65');
  const outsider = crypto.generateKeyPairSync('ml-dsa-65');

  const toPin = (kp, role) => {
    const spki = kp.publicKey.export({ format: 'der', type: 'spki' });
    return { algorithm: 'ML-DSA-65', spki, spkiSha256: receipt.sha256(spki), role };
  };
  const trusted3 = [toPin(issuer, 'issuer'), toPin(reproducer, 'reproducer'), toPin(auditor, 'auditor')];

  const baseReceiptBytes = Buffer.from(JSON.stringify({
    schema: 'node-pg-defense/evidence-receipt/v1',
    subject: {
      scanSha256: 'a'.repeat(64),
      coverageSha256: 'b'.repeat(64),
      contextSha256: 'c'.repeat(64),
    },
    claims: [{ claimId: 'control:39:pqc-tls', artifactSha256: 'd'.repeat(64) }],
  }), 'utf8');

  // 2-of-3 standalone quorum receipt.
  const qEnv = await receipt.signQuorumEvidenceReceipt(baseReceiptBytes, [issuer.privateKey, reproducer.privateKey]);
  assert.equal(qEnv.payloadType, receipt.QUORUM_PAYLOAD_TYPE);
  const auth = receipt.authenticateQuorumReceipt(qEnv, trusted3, 2);
  assert.equal(auth.quorum.verified, true);
  assert.equal(auth.quorum.threshold, 2);
  assert.equal(auth.quorum.validSigners.length, 2);
  assert.deepEqual(auth.quorum.validSigners.map((s) => s.role), ['issuer', 'reproducer']);

  // Rejects threshold=3 when only 2 signatures exist.
  assert.throws(() => receipt.authenticateQuorumReceipt(qEnv, trusted3, 3), { code: 'EVIDENCE_AUTH_FAILED' });

  // Rejects duplicate signer at signing time.
  await assert.rejects(
    receipt.signQuorumEvidenceReceipt(baseReceiptBytes, [issuer.privateKey, issuer.privateKey]),
    { code: 'EVIDENCE_DUPLICATE_SIGNER' },
  );

  // Rejects duplicate signature entry injected into envelope at verification time.
  const dupEnv = { ...qEnv, signatures: [qEnv.signatures[0], qEnv.signatures[0]] };
  assert.throws(() => receipt.authenticateQuorumReceipt(dupEnv, trusted3, 2), { code: 'EVIDENCE_DUPLICATE_SIGNER' });

  // Rejects outsider signer not in trustedSigners.
  const outsiderEnv = await receipt.signQuorumEvidenceReceipt(baseReceiptBytes, [issuer.privateKey, outsider.privateKey]);
  assert.throws(() => receipt.authenticateQuorumReceipt(outsiderEnv, trusted3, 2), { code: 'EVIDENCE_AUTH_FAILED' });

  // Admission-bound 2-of-3 quorum receipt binds challenge and policySha256.
  const req = { challenge: 'e'.repeat(64), policySha256: 'f'.repeat(64) };
  const admEnv = await receipt.signQuorumEvidenceReceipt(baseReceiptBytes, [reproducer.privateKey, auditor.privateKey], req);
  assert.equal(admEnv.payloadType, receipt.QUORUM_ADMISSION_TYPE);
  const admAuth = receipt.authenticateQuorumReceipt(admEnv, trusted3, 2, req);
  assert.equal(admAuth.quorum.verified, true);
  assert.deepEqual(admAuth.quorum.validSigners.map((s) => s.role), ['reproducer', 'auditor']);

  // Wrong challenge rejected.
  assert.throws(
    () => receipt.authenticateQuorumReceipt(admEnv, trusted3, 2, { ...req, challenge: '1'.repeat(64) }),
    { code: 'EVIDENCE_AUTH_FAILED' },
  );

  // Audit Minor-5: malformed 1974-byte DER SPKI surfaces clean normalized error (not raw OpenSSL ASN.1).
  const badSpki = Buffer.alloc(receipt.SPKI_BYTES, 0xaa);
  const badTrusted = [
    { algorithm: 'ML-DSA-65', spki: badSpki, spkiSha256: receipt.sha256(badSpki), role: 'bad' },
    trusted3[1],
  ];
  assert.throws(
    () => receipt.authenticateQuorumReceipt(qEnv, badTrusted, 2),
    /ML-DSA-65 unavailable or invalid DER SPKI/,
  );
});
