'use strict';

const crypto = require('node:crypto');
const corpus = require('../vendor/wycheproof-pqc/hpke-mlkem768-decrypt.json');

// RFC 9180 + draft-ietf-hpke-pq: ML-KEM-768 (0x0041), HKDF-SHA256 (0x0001), ChaCha20Poly1305 (0x0003).
const KEM_ID_MLKEM768 = 0x0041;
const KDF_ID_HKDF_SHA256 = 0x0001;
const AEAD_ID_CHACHA20_POLY1305 = 0x0003;
// v0.16.0 self-consistency suite: ML-KEM-1024 (0x0042) + HKDF-SHA256 + AES-256-GCM (0x0002).
// Wycheproof publishes no 1024/AES-256-GCM vectors, so this suite checks the key schedule
// against itself (fixed seed, encapsulate/decapsulate, seal/open, tampered-tag rejection).
const KEM_ID_MLKEM1024 = 0x0042;
const AEAD_ID_AES_256_GCM = 0x0002;
const HPKE_VERSION = Buffer.from('HPKE-v1', 'ascii');
const MODE_BASE = Buffer.from([0x00]);
const EMPTY = Buffer.alloc(0);
const ZERO_SALT_32 = Buffer.alloc(32);

function i2osp2(n) {
  return Buffer.from([(n >>> 8) & 0xff, n & 0xff]);
}

const SUITE_ID = Buffer.concat([
  Buffer.from('HPKE', 'ascii'),
  i2osp2(KEM_ID_MLKEM768),
  i2osp2(KDF_ID_HKDF_SHA256),
  i2osp2(AEAD_ID_CHACHA20_POLY1305),
]);

const SUITE_ID_1024_AES256GCM = Buffer.concat([
  Buffer.from('HPKE', 'ascii'),
  i2osp2(KEM_ID_MLKEM1024),
  i2osp2(KDF_ID_HKDF_SHA256),
  i2osp2(AEAD_ID_AES_256_GCM),
]);

function isValidHex(value, bytes) {
  return (
    typeof value === 'string' &&
    value.length % 2 === 0 &&
    (bytes === undefined || value.length === 2 * bytes) &&
    !/[^0-9a-f]/i.test(value)
  );
}

function supportsNativeHpkePrimitives() {
  if (typeof crypto.decapsulate !== 'function') return false;
  try {
    const sk = crypto.createPrivateKey({
      key: Buffer.alloc(64),
      format: 'raw-seed',
      asymmetricKeyType: 'ml-kem-768',
    });
    const rawPub = crypto.createPublicKey(sk).export({ format: 'raw-public' });
    if (rawPub.length !== 1184) return false;
    return crypto.getCiphers().includes('chacha20-poly1305');
  } catch {
    return false;
  }
}

function labeledExtract(salt, label, ikm, suiteId = SUITE_ID) {
  const key = salt.length ? salt : ZERO_SALT_32;
  return crypto
    .createHmac('sha256', key)
    .update(HPKE_VERSION)
    .update(suiteId)
    .update(Buffer.from(label, 'ascii'))
    .update(ikm)
    .digest();
}

function labeledExpand(prk, label, info, length, suiteId = SUITE_ID) {
  if (length < 1 || length > 32) throw new RangeError('Unsupported HKDF-SHA256 output length');
  const full = crypto
    .createHmac('sha256', prk)
    .update(i2osp2(length))
    .update(HPKE_VERSION)
    .update(suiteId)
    .update(Buffer.from(label, 'ascii'))
    .update(info)
    .update(Buffer.from([0x01]))
    .digest();
  try {
    return Buffer.from(full.subarray(0, length));
  } finally {
    full.fill(0);
  }
}

function verifyHpkeCase(tc) {
  if (
    !tc ||
    (tc.result !== 'valid' && tc.result !== 'invalid') ||
    !isValidHex(tc.skRm, 64) ||
    !isValidHex(tc.pkRm, 1184) ||
    !isValidHex(tc.enc, 1088) ||
    !isValidHex(tc.info) ||
    !isValidHex(tc.aad) ||
    !isValidHex(tc.ct) ||
    tc.ct.length < 32 ||
    !isValidHex(tc.pt)
  ) {
    return false;
  }

  let seed;
  let sharedSecret;
  let secret;
  let key;
  let baseNonce;
  try {
    seed = Buffer.from(tc.skRm, 'hex');
    const privateKey = crypto.createPrivateKey({
      key: seed,
      format: 'raw-seed',
      asymmetricKeyType: 'ml-kem-768',
    });
    const derivedPub = crypto.createPublicKey(privateKey).export({ format: 'raw-public' });
    if (!derivedPub.equals(Buffer.from(tc.pkRm, 'hex'))) {
      return false;
    }

    sharedSecret = crypto.decapsulate(privateKey, Buffer.from(tc.enc, 'hex'));
    const pskIdHash = labeledExtract(EMPTY, 'psk_id_hash', EMPTY);
    const infoHash = labeledExtract(EMPTY, 'info_hash', Buffer.from(tc.info, 'hex'));
    const keyScheduleContext = Buffer.concat([MODE_BASE, pskIdHash, infoHash]);
    secret = labeledExtract(sharedSecret, 'secret', EMPTY);
    key = labeledExpand(secret, 'key', keyScheduleContext, 32);
    baseNonce = labeledExpand(secret, 'base_nonce', keyScheduleContext, 12);

    const ctBuf = Buffer.from(tc.ct, 'hex');
    const body = ctBuf.subarray(0, ctBuf.length - 16);
    const tag = ctBuf.subarray(ctBuf.length - 16);
    const decipher = crypto.createDecipheriv('chacha20-poly1305', key, baseNonce, { authTagLength: 16 });
    decipher.setAAD(Buffer.from(tc.aad, 'hex'));
    decipher.setAuthTag(tag);
    try {
      const plaintext = Buffer.concat([decipher.update(body), decipher.final()]);
      return tc.result === 'valid' && plaintext.equals(Buffer.from(tc.pt, 'hex'));
    } catch {
      // Only an AEAD authentication failure after valid key import & decapsulation satisfies an invalid vector.
      return tc.result === 'invalid';
    }
  } catch {
    return false;
  } finally {
    for (const buf of [seed, sharedSecret, secret, key, baseNonce]) {
      if (buf) buf.fill(0);
    }
  }
}

function runHpkeMlKemKat() {
  const cases = corpus && Array.isArray(corpus.cases) ? corpus.cases : [];
  const total = cases.length;
  if (
    total !== 5 ||
    corpus.kemId !== KEM_ID_MLKEM768 ||
    corpus.kdfId !== KDF_ID_HKDF_SHA256 ||
    corpus.aeadId !== AEAD_ID_CHACHA20_POLY1305
  ) {
    return {
      status: 'fail',
      algorithm: 'HPKE-ML-KEM-768',
      total,
      checked: 0,
      passed: 0,
      mismatches: 0,
      skipped: total,
      validPassed: 0,
      negativeRejected: 0,
    };
  }
  if (!supportsNativeHpkePrimitives()) {
    return {
      status: 'unsupported-runtime',
      algorithm: 'HPKE-ML-KEM-768',
      total,
      checked: 0,
      passed: 0,
      mismatches: 0,
      skipped: total,
      validPassed: 0,
      negativeRejected: 0,
    };
  }

  let checked = 0;
  let passed = 0;
  let validPassed = 0;
  let negativeRejected = 0;
  for (const tc of cases) {
    checked++;
    if (verifyHpkeCase(tc)) {
      passed++;
      if (tc.result === 'valid') validPassed++;
      else negativeRejected++;
    }
  }
  const status = checked === total && passed === total ? 'pass' : 'fail';
  return {
    status,
    algorithm: 'HPKE-ML-KEM-768',
    total,
    checked,
    passed,
    mismatches: checked - passed,
    skipped: total - checked,
    validPassed,
    negativeRejected,
  };
}

function supportsMlKem1024Aes256Gcm() {
  if (typeof crypto.encapsulate !== 'function' || typeof crypto.decapsulate !== 'function') {
    return false;
  }
  try {
    const sk = crypto.createPrivateKey({
      key: Buffer.alloc(64, 0x42),
      format: 'raw-seed',
      asymmetricKeyType: 'ml-kem-1024',
    });
    const rawPub = crypto.createPublicKey(sk).export({ format: 'raw-public' });
    if (rawPub.length !== 1568) return false;
    return crypto.getCiphers().includes('aes-256-gcm');
  } catch {
    return false;
  }
}

// Self-consistency suite for HPKE-ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM (control 52).
// There are no published Wycheproof vectors for this combination, so the suite verifies the
// RFC 9180 key schedule against itself: a fixed-seed keypair, encapsulate/decapsulate agreement,
// AES-256-GCM seal/open round-trip, and tampered-tag rejection.
function runHpkeMlKem1024Aes256Gcm() {
  const total = 2;
  const empty = {
    status: 'fail',
    algorithm: 'HPKE-ML-KEM-1024',
    total,
    checked: 0,
    passed: 0,
    mismatches: 0,
    skipped: total,
    validPassed: 0,
    negativeRejected: 0,
  };
  if (!supportsMlKem1024Aes256Gcm()) {
    return { ...empty, status: 'unsupported-runtime' };
  }

  let seed;
  let sharedKey;
  let sharedSecret;
  let secret;
  let key;
  let baseNonce;
  let checked = 0;
  let passed = 0;
  let validPassed = 0;
  let negativeRejected = 0;
  try {
    seed = Buffer.alloc(64, 0x42);
    const privateKey = crypto.createPrivateKey({
      key: seed,
      format: 'raw-seed',
      asymmetricKeyType: 'ml-kem-1024',
    });
    const publicKey = crypto.createPublicKey(privateKey);
    const encapsulated = crypto.encapsulate(publicKey);
    sharedKey = encapsulated.sharedKey;
    if (encapsulated.ciphertext.length !== 1568 || sharedKey.length !== 32) return { ...empty };
    sharedSecret = crypto.decapsulate(privateKey, encapsulated.ciphertext);
    if (!sharedSecret.equals(sharedKey)) return { ...empty };

    const info = Buffer.from('v0.16.0 self-consistency', 'ascii');
    const aad = Buffer.from('hpke-ml-kem-1024-aes-256-gcm', 'ascii');
    const plaintext = Buffer.from('post-quantum hpke self-consistency', 'ascii');
    const pskIdHash = labeledExtract(EMPTY, 'psk_id_hash', EMPTY, SUITE_ID_1024_AES256GCM);
    const infoHash = labeledExtract(EMPTY, 'info_hash', info, SUITE_ID_1024_AES256GCM);
    const keyScheduleContext = Buffer.concat([MODE_BASE, pskIdHash, infoHash]);
    secret = labeledExtract(sharedSecret, 'secret', EMPTY, SUITE_ID_1024_AES256GCM);
    key = labeledExpand(secret, 'key', keyScheduleContext, 32, SUITE_ID_1024_AES256GCM);
    baseNonce = labeledExpand(secret, 'base_nonce', keyScheduleContext, 12, SUITE_ID_1024_AES256GCM);
    pskIdHash.fill(0);
    infoHash.fill(0);

    const cipher = crypto.createCipheriv('aes-256-gcm', key, baseNonce, { authTagLength: 16 });
    cipher.setAAD(aad);
    const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();

    // Case 1: seal/open round-trip.
    checked++;
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, baseNonce, { authTagLength: 16 });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const opened = Buffer.concat([decipher.update(body), decipher.final()]);
    if (opened.equals(plaintext)) {
      passed++;
      validPassed++;
    }

    // Case 2: tampered tag must be rejected.
    checked++;
    const badTag = Buffer.from(tag);
    badTag[0] ^= 0x01;
    const tampered = crypto.createDecipheriv('aes-256-gcm', key, baseNonce, { authTagLength: 16 });
    tampered.setAAD(aad);
    tampered.setAuthTag(badTag);
    try {
      Buffer.concat([tampered.update(body), tampered.final()]);
    } catch {
      passed++;
      negativeRejected++;
    }
  } catch {
    // Any exception leaves checked/passed as accumulated; status below reports the failure.
  } finally {
    for (const buf of [seed, sharedKey, sharedSecret, secret, key, baseNonce]) {
      if (buf) buf.fill(0);
    }
  }
  const status = checked === total && passed === total ? 'pass' : 'fail';
  return {
    status,
    algorithm: 'HPKE-ML-KEM-1024',
    total,
    checked,
    passed,
    mismatches: checked - passed,
    skipped: total - checked,
    validPassed,
    negativeRejected,
  };
}

module.exports = { runHpkeMlKemKat, runHpkeMlKem1024Aes256Gcm };
