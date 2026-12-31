'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');
const kit = require('../lib/pqc-kit.cjs');
const { extractSqlStatements, inspectSqlSecurity } = require('../lib/sql-scan.cjs');
const {
  ADVISORY_BASELINE_AS_OF,
  OPENSSL_ADVISORIES,
  USG_PQC_STATEMENT_2026_12_30,
  classifyOpenSslAdvisoryVersion,
  collectPqcRuntimeEvidence,
} = require('../lib/pqc-runtime-evidence.cjs');
const {
  COSE_RECEIPT_SCHEMA,
  coseReceiptLeafHash,
  canonicalCheckpointMessage,
  verifyInclusionProofRfc9162,
  buildCoseReceiptMetadata,
  verifyCoseReceiptBinding,
} = require('../lib/evidence-receipt.cjs');
const {
  parseOptions,
  classify,
  HYBRID,
  ALLOWED_HYBRID_GROUPS,
  CIPHER,
} = require('../scripts/verify-postgres-pqc.cjs');

const nativeTest = kit.isNativePqcSupported() ? test : test.skip;
const flip = (buf) => {
  const out = Buffer.from(buf);
  out[out.length - 1] ^= 0x01;
  return out;
};

nativeTest('v0.35.0: SecP256r1MLKEM768 (FIPS 140-3) and SecP384r1MLKEM1024 (CNSA 2.0) hybrid KEM round-trip, DEK wrap, backup, and STREAM', async () => {
  for (const variant of ['SecP256r1MLKEM768', 'SecP384r1MLKEM1024']) {
    const spec = kit.HYBRID_VARIANTS[variant];
    assert.equal(spec.fips140_3Compatible, true);
    assert.equal(spec.cnsa2Compatible, variant === 'SecP384r1MLKEM1024');

    const kp = await kit.generateHybridKemKeyPair(variant);
    assert.equal(kp.variant, variant);
    assert.ok(kp.publicBundle.classicalPublicKey);
    assert.equal(kp.publicBundle.publicKeyFingerprint, kit.keyFingerprintSha256(kp.publicBundle));
    assert.throws(() => JSON.stringify(kp.privateBundle), { code: 'PQC_KEY_NOT_SERIALIZABLE' });

    const { sharedKey, encapsulation } = await kit.hybridEncapsulate(kp.publicBundle, { info: 'pg-tenant' });
    assert.equal(encapsulation.variant, variant);
    assert.equal(encapsulation.classicalEphemeralPublic.length, spec.classicalRawBytes);
    assert.equal(encapsulation.classicalEphemeralPublic[0], 0x04);
    const dec = kit.hybridDecapsulate(kp.privateBundle, encapsulation, { info: 'pg-tenant' });
    assert.ok(dec.equals(sharedKey));

    // Tampered ephemeral point off-curve is rejected by assertValidEcPoint.
    const badEph = flip(encapsulation.classicalEphemeralPublic);
    assert.throws(
      () => kit.hybridDecapsulate(kp.privateBundle, { ...encapsulation, classicalEphemeralPublic: badEph }, { info: 'pg-tenant' }),
      { code: 'PQC_INVALID_KEY' },
    );

    // Directory-verified tenant DEK wrap & unwrap.
    const dirSigner = crypto.generateKeyPairSync('ml-dsa-65');
    const signedEntry = await kit.signKeyDirectoryEntry(dirSigner.privateKey, {
      tenantId: 'gov-tenant',
      keyId: 'kek-cnsa2',
      variant,
      publicKeyFingerprint: kp.publicBundle.publicKeyFingerprint,
    });
    const dek = crypto.randomBytes(32);
    const wrapped = await kit.wrapTenantDekForDirectoryEntry({
      directoryVerifyPublicKey: dirSigner.publicKey,
      signedEntry,
      recipientPublicBundle: kp.publicBundle,
      dek,
      tenantId: 'gov-tenant',
      epoch: '2026-Q4',
      keyId: 'kek-cnsa2',
    });
    const unwrapped = kit.unwrapTenantDek(kp.privateBundle, wrapped, {
      tenantId: 'gov-tenant',
      epoch: '2026-Q4',
      keyId: 'kek-cnsa2',
    });
    assert.ok(unwrapped.equals(dek));

    // Backup artifact & STREAM backup with EC hybrid KEM.
    const bundle = await kit.wrapBackupArtifact(kp.publicBundle, Buffer.from('pg-wal-ec-hybrid'), {
      backupId: `bk-${variant}`,
      walStartLsn: '0/5000010',
    });
    const sig = await kit.signBackupArtifact(dirSigner.privateKey, bundle);
    const opened = await kit.openVerifiedBackupArtifact({
      signerPublicKey: dirSigner.publicKey,
      signature: sig,
      recipientPrivateBundle: kp.privateBundle,
      bundle,
      backupId: `bk-${variant}`,
    });
    assert.equal(opened.toString('utf8'), 'pg-wal-ec-hybrid');

    const stream = await kit.sealBackupStream({
      recipientPublicBundle: kp.publicBundle,
      signerPrivateKey: dirSigner.privateKey,
      source: Buffer.from('stream-ec-hybrid-payload'),
      backupId: `st-${variant}`,
      chunkSize: 1024,
    });
    const streamPlain = await kit.openVerifiedBackupStream({
      signerPublicKey: dirSigner.publicKey,
      signature: stream.signature,
      recipientPrivateBundle: kp.privateBundle,
      manifest: stream.manifest,
      frames: stream.frames,
      backupId: `st-${variant}`,
    });
    assert.equal(streamPlain.toString('utf8'), 'stream-ec-hybrid-payload');
    dek.fill(0);
    unwrapped.fill(0);
    sharedKey.fill(0);
    dec.fill(0);
  }
});

test('v0.35.0: assertValidEcPoint accepts valid P-256/P-384 points and rejects off-curve, infinity, and wrong-prefix points', () => {
  for (const [curve, namedCurve, rawLen] of [['P-256', 'prime256v1', 65], ['P-384', 'secp384r1', 97]]) {
    const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve });
    const spki = publicKey.export({ format: 'der', type: 'spki' });
    const raw = Buffer.from(spki.subarray(spki.length - rawLen));
    assert.doesNotThrow(() => kit.assertValidEcPoint(raw, curve));
    // Off-curve: flip last bit of y coordinate
    assert.throws(() => kit.assertValidEcPoint(flip(raw), curve), { code: 'PQC_INVALID_KEY' });
    // Point at infinity / all-zero coordinates
    const zeros = Buffer.alloc(rawLen);
    zeros[0] = 0x04;
    assert.throws(() => kit.assertValidEcPoint(zeros, curve), { code: 'PQC_INVALID_KEY' });
    // Compressed prefix 0x02 rejected
    const compressed = Buffer.from(raw);
    compressed[0] = 0x02;
    assert.throws(() => kit.assertValidEcPoint(compressed, curve), { code: 'PQC_INVALID_KEY' });
    // Out-of-range coordinates (all 0xff)
    const maxBuf = Buffer.alloc(rawLen, 0xff);
    maxBuf[0] = 0x04;
    assert.throws(() => kit.assertValidEcPoint(maxBuf, curve), { code: 'PQC_INVALID_KEY' });
  }
  assert.throws(() => kit.assertValidEcPoint(Buffer.alloc(65), 'P-521'), { code: 'PQC_UNSUPPORTED_VARIANT' });
});

nativeTest('v0.35.0: RFC 10073 MLDSA65-ECDSA-P384 and MLDSA87-ECDSA-P384 composite signatures enforce strict AND + IEEE-P1363 96B', async () => {
  for (const variant of ['MLDSA65-ECDSA-P384', 'MLDSA87-ECDSA-P384']) {
    const kp = await kit.generateCompositeSignKeyPair(variant);
    assert.throws(() => JSON.stringify(kp.privateBundle), { code: 'PQC_KEY_NOT_SERIALIZABLE' });
    const sig = await kit.signCompositePqAsync(kp.privateBundle, 'pg-checkpoint-v1', { context: 'audit-log' });
    assert.equal(sig.variant, variant);
    assert.equal(sig.classicalSignature.length, 96);
    assert.equal(sig.pqSignature.length, kit.COMPOSITE_SIG_VARIANTS[variant].pqSigBytes);
    assert.equal(await kit.verifyCompositePqAsync(kp.publicBundle, 'pg-checkpoint-v1', sig, { context: 'audit-log' }), true);

    // Strict AND: tampering either component fails verification.
    assert.equal(
      await kit.verifyCompositePqAsync(kp.publicBundle, 'pg-checkpoint-v1', { ...sig, pqSignature: flip(sig.pqSignature) }, { context: 'audit-log' }),
      false,
    );
    assert.equal(
      await kit.verifyCompositePqAsync(kp.publicBundle, 'pg-checkpoint-v1', { ...sig, classicalSignature: flip(sig.classicalSignature) }, { context: 'audit-log' }),
      false,
    );
    assert.equal(await kit.verifyCompositePqAsync(kp.publicBundle, 'pg-checkpoint-v1', sig, { context: 'other-ctx' }), false);
  }
});

test('v0.35.0: PQ-Safe Blind Index (HMAC-SHA384, scrypt-sha384, normalization, domain separation, rotation)', () => {
  const master = crypto.randomBytes(32);
  const k1 = kit.deriveBlindIndexKey(master, { tenantId: 'acme', table: 'users', column: 'email', keyVersion: 'v1' });
  const k2 = kit.deriveBlindIndexKey(master, { tenantId: 'acme', table: 'users', column: 'email', keyVersion: 'v2' });
  const kOtherTenant = kit.deriveBlindIndexKey(master, { tenantId: 'beta', table: 'users', column: 'email', keyVersion: 'v1' });
  assert.equal(k1.length, 48);
  assert.notDeepEqual(k1, k2);
  assert.notDeepEqual(k1, kOtherTenant);

  const idxA = kit.computeBlindIndex(k1, ' Alice@Example.COM ', { normalize: 'nfc-lowercase-trim', outputBytes: 32 });
  const idxB = kit.computeBlindIndex(k1, 'alice@example.com', { normalize: 'nfc-lowercase-trim', outputBytes: 32 });
  assert.equal(idxA.length, 32);
  assert.ok(idxA.equals(idxB));

  const idxOtherTenant = kit.computeBlindIndex(kOtherTenant, 'alice@example.com', { normalize: 'nfc-lowercase-trim' });
  assert.equal(idxA.equals(idxOtherTenant), false);

  // Slow scrypt-sha384 mode for low-entropy identifiers (e.g. SSN/phone)
  const scryptIdx = kit.computeBlindIndex(k1, '123-45-6789', { mode: 'scrypt-sha384', scryptCost: 1024, outputBytes: 24 });
  assert.equal(scryptIdx.length, 24);
  assert.ok(scryptIdx.equals(kit.computeBlindIndex(k1, '123-45-6789', { mode: 'scrypt-sha384', scryptCost: 1024, outputBytes: 24 })));

  // Multi-epoch rotation helper
  const rot = kit.computeRotationBlindIndexes([{ epoch: 'v1', indexKey: k1 }, { epoch: 'v2', indexKey: k2 }], 'alice@example.com');
  assert.equal(rot.length, 2);
  assert.equal(rot[0].epoch, 'v1');
  assert.ok(rot[0].blindIndex.equals(kit.computeBlindIndex(k1, 'alice@example.com')));
  assert.ok(rot[1].blindIndex.equals(kit.computeBlindIndex(k2, 'alice@example.com')));

  // Reject weak/invalid inputs
  assert.throws(() => kit.deriveBlindIndexKey(Buffer.alloc(32), { tenantId: 'a', table: 't', column: 'c', keyVersion: '1' }), { code: 'PQC_DEGENERATE_SECRET' });
  assert.throws(() => kit.computeBlindIndex(k1, 'x', { outputBytes: 8 }), { code: 'PQC_INVALID_INPUT' });
  assert.throws(() => kit.computeBlindIndex(k1, Buffer.from('bin'), { normalize: 'lowercase-trim' }), { code: 'PQC_INVALID_INPUT' });
  master.fill(0);
  k1.fill(0);
  k2.fill(0);
  kOtherTenant.fill(0);
});

test('v0.35.0: Constant-time GF(2^8) Shamir t-of-n seed escrow splits/combines 32B/64B seeds and rejects tampering', () => {
  for (const seedBytes of [32, 64]) {
    const seed = crypto.randomBytes(seedBytes);
    const split = kit.splitPqcSeed(seed, { threshold: 3, shares: 5, keyPurpose: 'ml-dsa-65-root' });
    assert.equal(split.schema, kit.SHAMIR_SHARE_SCHEMA);
    assert.equal(split.shares.length, 5);

    // Any 3-of-5 combination reconstructs the exact seed
    for (const picks of [[0, 1, 2], [0, 2, 4], [1, 3, 4], [4, 2, 0]]) {
      const recovered = kit.combinePqcSeed(picks.map((i) => split.shares[i]), { expectedKeyPurpose: 'ml-dsa-65-root' });
      assert.ok(recovered.equals(seed));
      recovered.fill(0);
    }

    // All 5 shares pass surplus-share consistency verification
    const allRecovered = kit.combinePqcSeed(split.shares);
    assert.ok(allRecovered.equals(seed));
    allRecovered.fill(0);

    // Insufficient shares rejected
    assert.throws(() => kit.combinePqcSeed(split.shares.slice(0, 2)), { code: 'PQC_INSUFFICIENT_SHARES' });
    // Duplicate share rejected
    assert.throws(() => kit.combinePqcSeed([split.shares[0], split.shares[0], split.shares[1]]), { code: 'PQC_DUPLICATE_SHARE' });
    // Wrong keyPurpose rejected
    assert.throws(() => kit.combinePqcSeed(split.shares.slice(0, 3), { expectedKeyPurpose: 'other' }), { code: 'PQC_SHARE_PURPOSE_MISMATCH' });

    // Tampering a share in the base threshold fails commitment
    const tampered = { ...split.shares[1], yHex: flip(Buffer.from(split.shares[1].yHex, 'hex')).toString('hex') };
    assert.throws(() => kit.combinePqcSeed([split.shares[0], tampered, split.shares[2]]), { code: 'PQC_SHARE_COMMITMENT_MISMATCH' });

    // Tampering a surplus (4th) share ALSO fails consistency verification
    const badSurplus = { ...split.shares[3], yHex: flip(Buffer.from(split.shares[3].yHex, 'hex')).toString('hex') };
    assert.throws(() => kit.combinePqcSeed([split.shares[0], split.shares[1], split.shares[2], badSurplus]), { code: 'PQC_SHARE_COMMITMENT_MISMATCH' });

    seed.fill(0);
  }
  // Low-entropy / all-zero seed rejected
  assert.throws(() => kit.splitPqcSeed(Buffer.alloc(32), { threshold: 2, shares: 3 }), { code: 'PQC_DEGENERATE_SEED' });
});

nativeTest('v0.35.0: Shamir-escrowed 32-byte FIPS 204 seed round-trips through native importSeededKeyPair', async () => {
  const seed = crypto.randomBytes(32);
  const original = kit.importSeededKeyPair('ml-dsa-65', seed);
  const split = kit.splitPqcSeed(seed, { threshold: 2, shares: 3, keyPurpose: 'backup-signer' });
  const recoveredSeed = kit.combinePqcSeed([split.shares[0], split.shares[2]], { expectedKeyPurpose: 'backup-signer' });
  const restored = kit.importSeededKeyPair('ml-dsa-65', recoveredSeed);
  assert.equal(kit.keyFingerprintSha256(original.publicKey), kit.keyFingerprintSha256(restored.publicKey));
  seed.fill(0);
  recoveredSeed.fill(0);
});

nativeTest('v0.35.0: Experimental PQ-JWE (draft-ietf-jose-hpke-pq-pqt-02) enforces allowlist, AAD, and integrated 5-part format', () => {
  for (const [alg, spec] of Object.entries(kit.PQ_JWE_ALGS)) {
    const kp = crypto.generateKeyPairSync(spec.kem);
    const sealed = kit.sealPqJwe('confidential-row-payload', kp.publicKey, { alg, kid: 'k-1', aad: 'tenant:acme' });
    assert.equal(sealed.experimental, true);
    assert.equal(sealed.draft, kit.PQ_JWE_DRAFT);
    const parts = sealed.jwe.split('.');
    assert.equal(parts.length, 5);
    assert.equal(parts[2], ''); // integrated HPKE has empty JWE IV

    const opened = kit.openPqJwe(sealed.jwe, kp.privateKey, { algorithms: [alg], aad: 'tenant:acme' });
    assert.equal(opened.plaintext.toString('utf8'), 'confidential-row-payload');
    assert.equal(opened.header.kid, 'k-1');
    assert.equal(opened.experimental, true);

    // Wrong AAD fails authentication
    assert.throws(() => kit.openPqJwe(sealed.jwe, kp.privateKey, { algorithms: [alg], aad: 'tenant:other' }), {
      code: 'PQC_AUTHENTICATION_FAILED',
    });
    // Missing allowlist fails
    assert.throws(() => kit.openPqJwe(sealed.jwe, kp.privateKey, {}), { code: 'PQC_ALLOWLIST_REQUIRED' });
    // Disallowed algorithm fails
    const otherAlg = Object.keys(kit.PQ_JWE_ALGS).find((a) => a !== alg);
    assert.throws(() => kit.openPqJwe(sealed.jwe, kp.privateKey, { algorithms: [otherAlg], aad: 'tenant:acme' }), {
      code: 'PQC_DISALLOWED_ALG',
    });
    // Non-empty IV segment fails
    const badIv = [parts[0], parts[1], 'AAAA', parts[3], parts[4]].join('.');
    assert.throws(() => kit.openPqJwe(badIv, kp.privateKey, { algorithms: [alg] }), { code: 'PQC_INVALID_JWE' });
  }
});

nativeTest('v0.35.0: RFC 9449 ML-DSA-65 AKP DPoP verifies htm/htu/ath/nonce/jkt and blocks replay without cache poisoning', async () => {
  const client = crypto.generateKeyPairSync('ml-dsa-65');
  const now = 1_800_000_000;
  const accessToken = 'eyJhbGciOiJSTCIsInR5cCI6IkpXVCJ9.sample.token';
  const signed = await kit.signPqDpopProof({
    privateKey: client.privateKey,
    alg: 'ML-DSA-65',
    htm: 'post',
    htu: 'https://api.example.com/v1/query?cursor=abc#frag',
    accessToken,
    nonce: 'srv-nonce-99',
    nowSeconds: now,
  });
  assert.equal(signed.htu, 'https://api.example.com/v1/query');
  assert.equal(signed.jkt, kit.computeAkpJwkThumbprint(kit.exportAkpJwk(client.publicKey, 'ML-DSA-65')));

  const replayStore = new Set();
  const verified = await kit.verifyPqDpopProof(signed.proof, {
    algorithms: ['ML-DSA-65'],
    htm: 'POST',
    htu: 'https://api.example.com/v1/query?different=1',
    expectedJkt: signed.jkt,
    accessToken,
    expectedNonce: 'srv-nonce-99',
    nowSeconds: now + 5,
    replayStore,
  });
  assert.equal(verified.jkt, signed.jkt);
  assert.equal(replayStore.size, 1);

  // Replay of exact same proof is rejected
  await assert.rejects(
    kit.verifyPqDpopProof(signed.proof, {
      algorithms: ['ML-DSA-65'],
      htm: 'POST',
      htu: 'https://api.example.com/v1/query',
      expectedJkt: signed.jkt,
      accessToken,
      expectedNonce: 'srv-nonce-99',
      nowSeconds: now + 5,
      replayStore,
    }),
    { code: 'PQC_DPOP_REPLAY' },
  );

  // Forged proof with tampered signature must NOT poison replayStore
  const parts = signed.proof.split('.');
  const forgedSig = flip(Buffer.from(parts[2], 'base64url')).toString('base64url');
  const forgedProof = `${parts[0]}.${parts[1]}.${forgedSig}`;
  const cleanStore = new Set();
  await assert.rejects(
    kit.verifyPqDpopProof(forgedProof, {
      algorithms: ['ML-DSA-65'],
      htm: 'POST',
      htu: 'https://api.example.com/v1/query',
      nowSeconds: now + 5,
      replayStore: cleanStore,
    }),
    { code: 'PQC_INVALID_SIGNATURE' },
  );
  assert.equal(cleanStore.size, 0);

  // Private field inside header JWK is rejected
  const badHeader = Buffer.from(JSON.stringify({
    typ: 'dpop+jwt',
    alg: 'ML-DSA-65',
    jwk: { ...kit.exportAkpJwk(client.publicKey, 'ML-DSA-65'), priv: 'leaked' },
  })).toString('base64url');
  await assert.rejects(
    kit.verifyPqDpopProof(`${badHeader}.${parts[1]}.${parts[2]}`, {
      algorithms: ['ML-DSA-65'],
      htm: 'POST',
      htu: 'https://api.example.com/v1/query',
      nowSeconds: now + 5,
    }),
    { code: 'PQC_PRIVATE_KEY_IN_HEADER' },
  );
});

test('v0.35.0: evaluateSigningKeyAtTime separates routine superseding from compromise revocation', () => {
  const superseded = kit.evaluateSigningKeyAtTime(
    { state: 'superseded', activatedAt: '2026-01-01T00:00:00Z', supersededAt: '2026-12-01T00:00:00Z' },
    { signedAt: '2026-06-15T00:00:00Z', hasTrustedTimestamp: true },
  );
  assert.equal(superseded.canSignNow, false);
  assert.equal(superseded.canVerifyHistorical, true);
  assert.equal(superseded.historicalVerificationNote, null);

  const afterSuperseded = kit.evaluateSigningKeyAtTime(
    { state: 'superseded', activatedAt: '2026-01-01T00:00:00Z', supersededAt: '2026-12-01T00:00:00Z' },
    { signedAt: '2026-12-15T00:00:00Z', hasTrustedTimestamp: true },
  );
  assert.equal(afterSuperseded.canVerifyHistorical, false);

  const revokedUnknown = kit.evaluateSigningKeyAtTime(
    { state: 'revoked', revokedAt: '2026-12-10T00:00:00Z' },
    { signedAt: '2026-06-01T00:00:00Z', hasTrustedTimestamp: true },
  );
  assert.equal(revokedUnknown.canSignNow, false);
  assert.equal(revokedUnknown.canVerifyHistorical, false);
  assert.equal(revokedUnknown.reason, 'revoked-compromise-time-unknown');

  const revokedPreCompromise = kit.evaluateSigningKeyAtTime(
    { state: 'revoked', activatedAt: '2026-01-01T00:00:00Z', compromiseTime: '2026-12-05T00:00:00Z', revokedAt: '2026-12-10T00:00:00Z' },
    { signedAt: '2026-11-01T00:00:00Z', hasTrustedTimestamp: true },
  );
  assert.equal(revokedPreCompromise.canVerifyHistorical, true);

  const revokedWithoutTimestamp = kit.evaluateSigningKeyAtTime(
    { state: 'revoked', compromiseTime: '2026-12-05T00:00:00Z' },
    { signedAt: '2026-11-01T00:00:00Z', hasTrustedTimestamp: false },
  );
  assert.equal(revokedWithoutTimestamp.canVerifyHistorical, false);
});

test('v0.35.0: assertSafePgStartupConfig blocks NUL/CR/LF startup injection (CVE-2026-142201) without leaking credentials', () => {
  assert.equal(
    kit.assertSafePgStartupConfig({
      user: 'app_ro',
      database: 'orders',
      application_name: 'billing-worker',
      connectionString: 'postgresql://app_ro@db.example:5432/orders?sslmode=verify-full',
    }),
    true,
  );
  const canary = 'TOP_SECRET_CANARY_999';
  for (const bad of [
    { user: `alice\x00options=-c search_path=${canary}` },
    { database: 'orders%00replication=database' },
    { application_name: 'svc\noptions=-c' },
    { options: '-c role=admin\x00' },
    { replication: 'database\r' },
    { connectionString: `postgresql://u:${canary}@db.example:5432/orders?application_name=ok%00bad` },
  ]) {
    assert.throws(
      () => kit.assertSafePgStartupConfig(bad),
      (err) => err.code === 'PQC_UNSAFE_PG_STARTUP' && !err.message.includes(canary),
    );
  }
});

test('v0.35.0: buildPg18PqcDdl opt-in v2 options generate clean SQL (0 sql-scan findings) with RLS, blind index, EC hybrids, and monotonic transparency log', () => {
  const ddl = kit.buildPg18PqcDdl({
    includeEcHybrids: true,
    withBlindIndex: true,
    withRls: true,
    withTransparencyLog: true,
    appRole: 'orders_app',
    rotatorRole: 'orders_rotator',
  });
  assert.match(ddl, /SecP256r1MLKEM768/);
  assert.match(ddl, /SecP384r1MLKEM1024/);
  assert.match(ddl, /pqc_blind_indexes/);
  assert.match(ddl, /pqc_transparency_checkpoints/);
  assert.match(ddl, /FORCE ROW LEVEL SECURITY/);
  assert.match(ddl, /SET search_path = ''/);
  assert.deepEqual(inspectSqlSecurity(extractSqlStatements(ddl), ddl.split('\n'), 'pqc-v2.sql'), []);
});

test('v0.35.0: pqc-runtime-evidence includes OpenSSL Dec 22 CVEs, Node CVE-2026-143937, and 2026-12-30 USG statement', () => {
  assert.equal(ADVISORY_BASELINE_AS_OF, '2026-12-30');
  const byId = new Map(OPENSSL_ADVISORIES.map((a) => [a.id, a]));
  assert.equal(classifyOpenSslAdvisoryVersion('3.5.10', byId.get('CVE-2026-120664').fixedByBranch), 'within-listed-range');
  assert.equal(classifyOpenSslAdvisoryVersion('3.5.11', byId.get('CVE-2026-120664').fixedByBranch), 'outside-listed-ranges');
  assert.equal(classifyOpenSslAdvisoryVersion('3.5.9', byId.get('CVE-2026-120666').fixedByBranch), 'within-listed-range');
  assert.equal(classifyOpenSslAdvisoryVersion('3.5.10', byId.get('CVE-2026-120666').fixedByBranch), 'outside-listed-ranges');
  assert.equal(classifyOpenSslAdvisoryVersion('3.5.8', byId.get('CVE-2026-54872').fixedByBranch), 'within-listed-range');
  assert.equal(classifyOpenSslAdvisoryVersion('3.5.9', byId.get('CVE-2026-54872').fixedByBranch), 'outside-listed-ranges');
  assert.ok(USG_PQC_STATEMENT_2026_12_30.immediateMitigation.includes('DSA'));
  const ev = collectPqcRuntimeEvidence();
  assert.equal(ev.usgStatement20261230.publishedDate, '2026-12-30');
  assert.ok(ev.nodeAdvisories.cves.includes('CVE-2026-143937'));
});

nativeTest('v0.35.0: RFC 9942 COSE Receipt / SCITT binding verifies RFC 9162 inclusion proof and ML-DSA-65 checkpoint', async () => {
  const receipt0 = crypto.createHash('sha256').update('receipt-0').digest('hex');
  const receipt1 = crypto.createHash('sha256').update('receipt-1').digest('hex');
  const leaf0 = coseReceiptLeafHash(receipt0);
  const leaf1 = coseReceiptLeafHash(receipt1);
  const rootHashHex = crypto.createHash('sha256')
    .update(Buffer.from([0x01]))
    .update(Buffer.from(leaf0, 'hex'))
    .update(Buffer.from(leaf1, 'hex'))
    .digest('hex');

  assert.equal(verifyInclusionProofRfc9162(leaf1, 1, 2, [leaf0], rootHashHex), true);
  assert.equal(verifyInclusionProofRfc9162(leaf1, 1, 2, [leaf1], rootHashHex), false);

  const logKey = crypto.generateKeyPairSync('ml-dsa-65');
  const spki = logKey.publicKey.export({ format: 'der', type: 'spki' });
  const pin = crypto.createHash('sha256').update(spki).digest('hex');
  const origin = 'node-pg-defense.example/scitt-log/v1';
  const checkpointMsg = canonicalCheckpointMessage(origin, 2, rootHashHex);
  const checkpointSig = await kit.signPqAsync(logKey.privateKey, checkpointMsg, { publicKey: logKey.publicKey });

  const meta = buildCoseReceiptMetadata({
    receiptSha256: receipt1,
    origin,
    treeSize: 2,
    leafIndex: 1,
    auditPathHex: [leaf0],
    rootHashHex,
    issuerSpkiSha256: pin,
    checkpointSignatureB64: checkpointSig.toString('base64'),
  });
  assert.equal(meta.schema, COSE_RECEIPT_SCHEMA);
  assert.equal(meta.coseAlg, -49);

  const verified = verifyCoseReceiptBinding(meta, receipt1, { trustedOrigin: origin, trustedSpkiDer: spki });
  assert.equal(verified.verified, true);
  assert.equal(verified.checkpointSigned, true);

  assert.throws(() => verifyCoseReceiptBinding(meta, receipt0, { trustedOrigin: origin, trustedSpkiDer: spki }), { code: 'EVIDENCE_AUTH_FAILED' });
  assert.throws(() => verifyCoseReceiptBinding(meta, receipt1, { trustedOrigin: 'other-origin', trustedSpkiDer: spki }), { code: 'EVIDENCE_AUTH_FAILED' });
});

test('v0.35.0: verify-postgres-pqc accepts PostgreSQL 19 and explicit --group hybrid KEM while preserving X25519MLKEM768 default', () => {
  const ca = path.resolve('fixture-ca.crt');
  const pg = path.resolve('fixture-driver');
  const baseArgs = ['--disposable', 'postgres://fixture@127.0.0.1:5432/fixture', '--ca', ca, '--pg-module', pg];
  assert.deepEqual(ALLOWED_HYBRID_GROUPS, ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024']);
  assert.equal(parseOptions(baseArgs).group, HYBRID);
  assert.equal(parseOptions([...baseArgs, '--group', 'SecP384r1MLKEM1024']).group, 'SecP384r1MLKEM1024');
  assert.throws(() => parseOptions([...baseArgs, '--group', 'X25519']), /invalid-arguments/);
  assert.throws(() => parseOptions([...baseArgs, '--group', 'SecP256r1MLKEM768', '--probe-classical']), /invalid-arguments/);

  const pg19Cnsa2 = {
    socket: {
      authorized: true, encrypted: true, protocol: 'TLSv1.3', cipher: CIPHER,
      group: 'SecP384r1MLKEM1024', groupObserved: true, sessionReused: false,
      certificate: { hostnameVerified: true, chainAnchored: true, authentication: 'pqc-certificate-chain' },
    },
    postgres: {
      serverVersionNum: 190000, sameBackend: true, sqlMarkerMatched: true,
      ssl: true, protocol: 'TLSv1.3', cipher: CIPHER, bits: 256,
    },
    sameSocket: true,
  };
  // Default expectedGroup is X25519MLKEM768 so SecP384r1MLKEM1024 fails unless explicitly requested
  assert.deepEqual(classify(pg19Cnsa2), { status: 'fail', reason: 'hybrid-group-required' });
  // Explicitly requested SecP384r1MLKEM1024 on PostgreSQL 19 passes
  assert.deepEqual(classify({ ...pg19Cnsa2, expectedGroup: 'SecP384r1MLKEM1024' }), { status: 'pass', reason: null });
  // PostgreSQL 17 still fails
  const pg17 = structuredClone(pg19Cnsa2);
  pg17.postgres.serverVersionNum = 170012;
  assert.deepEqual(classify({ ...pg17, expectedGroup: 'SecP384r1MLKEM1024' }), { status: 'fail', reason: 'postgres18-required' });
});

test('v0.35.0 audit regressions: Uint8Array seed preservation (B3), host/password startup guard (B2), DDL reserved roles & immutability (M6), COSE origin check (M5)', () => {
  // B3: splitPqcSeed must NOT zero a caller's Uint8Array in place
  const orig = crypto.randomBytes(32);
  const callerU8 = new Uint8Array(orig);
  const split = kit.splitPqcSeed(callerU8, { threshold: 2, shares: 3, keyPurpose: 'u8-preserve' });
  assert.ok(Buffer.from(callerU8).equals(orig));
  assert.throws(() => kit.combinePqcSeed(split.shares.slice(0, 2), null), { code: 'PQC_INVALID_INPUT' });

  // B2: assertSafePgStartupConfig rejects host/password NUL/CR/LF and Array, allows password function and %00 in password
  assert.throws(() => kit.assertSafePgStartupConfig([]), { code: 'PQC_INVALID_INPUT' });
  assert.throws(() => kit.assertSafePgStartupConfig({ host: 'db.internal\x00evil' }), { code: 'PQC_UNSAFE_PG_STARTUP' });
  assert.throws(() => kit.assertSafePgStartupConfig({ password: 'pw\x00evil' }), { code: 'PQC_UNSAFE_PG_STARTUP' });
  assert.equal(kit.assertSafePgStartupConfig({ host: 'db.internal', password: 'strong%00password' }), true);
  assert.equal(kit.assertSafePgStartupConfig({ host: 'db.internal', password: async () => 'iam-tok' }), true);

  // M6: buildPg18PqcDdl rejects reserved roles like public, emits UPDATE (state) & append-only immutability trigger
  assert.throws(() => kit.buildPg18PqcDdl({ withRls: true, appRole: 'public' }), { code: 'PQC_INVALID_IDENTIFIER' });
  assert.throws(() => kit.buildPg18PqcDdl({ withRls: true, rotatorRole: 'PUBLIC' }), { code: 'PQC_INVALID_IDENTIFIER' });
  assert.throws(() => kit.buildPg18PqcDdl({ withRls: true, tablePrefix: 'a'.repeat(32) }), { code: 'PQC_INVALID_IDENTIFIER' });
  const v2Ddl = kit.buildPg18PqcDdl({ withRls: true, withTransparencyLog: true });
  assert.match(v2Ddl, /GRANT SELECT, INSERT, UPDATE \(state\) ON pqc_vault\.pqc_key_lifecycle TO pqc_key_rotator/);
  assert.match(v2Ddl, /BEFORE UPDATE OR DELETE ON pqc_vault\.pqc_transparency_checkpoints/);
  assert.match(v2Ddl, /pg_advisory_xact_lock/);
  assert.match(v2Ddl, /DROP POLICY IF EXISTS/);

  // M5: verifyCoseReceiptBinding validates origin even when trustedSpkiDer is omitted
  const rHash = crypto.createHash('sha256').update('r').digest('hex');
  const lHash = coseReceiptLeafHash(rHash);
  const badOriginReceipt = {
    schema: COSE_RECEIPT_SCHEMA,
    vds: 'RFC9162_SHA256',
    vdsId: 1,
    coseAlg: -49,
    algorithm: 'ML-DSA-65',
    origin: 'evil\ninjected',
    treeSize: 1,
    leafIndex: 0,
    leafHashHex: lHash,
    rootHashHex: lHash,
    auditPathHex: [],
    receiptSha256: rHash,
    issuerSpkiSha256: null,
    checkpointSignatureB64: null,
  };
  assert.throws(() => verifyCoseReceiptBinding(badOriginReceipt, rHash), { code: 'EVIDENCE_AUTH_FAILED' });

  // Minor #1: evaluateSigningKeyAtTime null verifyAt & strict boolean hasTrustedTimestamp & >= supersededAt
  const exactSup = kit.evaluateSigningKeyAtTime(
    { state: 'superseded', supersededAt: '2026-12-01T00:00:00Z' },
    { signedAt: '2026-12-01T00:00:00Z', verifyAt: null, hasTrustedTimestamp: 'false' },
  );
  assert.equal(exactSup.canVerifyHistorical, false);
  const strFalseSup = kit.evaluateSigningKeyAtTime(
    { state: 'superseded', supersededAt: '2026-12-01T00:00:00Z' },
    { signedAt: '2026-11-01T00:00:00Z', hasTrustedTimestamp: 'false' },
  );
  assert.equal(strFalseSup.historicalVerificationNote, 'trusted-timestamp-recommended');

  // Minor #2: blind index scrypt 256 MiB cap
  const bKey = crypto.randomBytes(48);
  assert.throws(
    () => kit.computeBlindIndex(bKey, 'secret', { mode: 'scrypt-sha384', scryptCost: 1 << 20, scryptBlockSize: 16 }),
    { code: 'PQC_INVALID_INPUT' },
  );
  bKey.fill(0);
});

nativeTest('v0.35.0 audit regressions (native): DPoP NaN/misspelled/undefined options (B1) and JOSE __proto__ rejection (M10)', async () => {
  const kp = crypto.generateKeyPairSync('ml-dsa-65');
  const now = 1798675200;
  const dpop = await kit.signPqDpopProof({
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    htm: 'POST',
    htu: 'https://api.example.com/v1/query',
    accessToken: 'tok-123',
    nonce: 'n-1',
    nowSeconds: now,
  });

  // B1: NaN nowSeconds must fail closed, never silently accept expired proof
  await assert.rejects(
    kit.verifyPqDpopProof(dpop.proof, {
      algorithms: ['ML-DSA-65'],
      htm: 'POST',
      htu: 'https://api.example.com/v1/query',
      nowSeconds: NaN,
    }),
    { code: 'PQC_INVALID_INPUT' },
  );
  // B1: misspelled option (`jkt` instead of `expectedJkt`) must throw
  await assert.rejects(
    kit.verifyPqDpopProof(dpop.proof, {
      algorithms: ['ML-DSA-65'],
      htm: 'POST',
      htu: 'https://api.example.com/v1/query',
      jkt: dpop.jkt,
    }),
    { code: 'PQC_INVALID_INPUT' },
  );
  // B1: explicit undefined `expectedJkt` / `expectedNonce` / `accessToken` must fail closed
  await assert.rejects(
    kit.verifyPqDpopProof(dpop.proof, {
      algorithms: ['ML-DSA-65'],
      htm: 'POST',
      htu: 'https://api.example.com/v1/query',
      expectedJkt: undefined,
      nowSeconds: now + 5,
    }),
    { code: 'PQC_INVALID_INPUT' },
  );
  await assert.rejects(
    kit.verifyPqDpopProof(dpop.proof, {
      algorithms: ['ML-DSA-65'],
      htm: 'POST',
      htu: 'https://api.example.com/v1/query',
      expectedNonce: '',
      nowSeconds: now + 5,
    }),
    { code: 'PQC_INVALID_INPUT' },
  );

  // M10: JOSE header with own __proto__ key rejected in openPqJwe and verifyPqDpopProof
  const kemKp = crypto.generateKeyPairSync('ml-kem-768');
  const protoHdr = Buffer.from('{"alg":"HPKE-ML-KEM-768-A256GCM","__proto__":{"polluted":true}}').toString('base64url');
  assert.throws(
    () => kit.openPqJwe(`${protoHdr}.AA..AA.AAAAAAAAAAAAAAAAAAAAAA`, kemKp.privateKey, { algorithms: ['HPKE-ML-KEM-768-A256GCM'] }),
    { code: 'PQC_INVALID_JWE' },
  );
  const protoDpopHdr = Buffer.from('{"typ":"dpop+jwt","alg":"ML-DSA-65","__proto__":{"x":1}}').toString('base64url');
  const dummyPay = Buffer.from('{"jti":"1","htm":"POST","htu":"https://api.example.com/v1/query","iat":1798675200}').toString('base64url');
  await assert.rejects(
    kit.verifyPqDpopProof(`${protoDpopHdr}.${dummyPay}.AA`, {
      algorithms: ['ML-DSA-65'],
      htm: 'POST',
      htu: 'https://api.example.com/v1/query',
      nowSeconds: now + 5,
    }),
    { code: 'PQC_INVALID_DPOP' },
  );
});

