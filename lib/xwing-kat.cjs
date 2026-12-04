'use strict';

const crypto = require('node:crypto');

// draft-connolly-cfrg-xwing-kem-11, §5.3. This label is appended after pk_X.
const LABEL = Buffer.from('5c2e2f2f5e5c', 'hex');

function supportsNativePrimitives() {
  if (typeof crypto.decapsulate !== 'function') return false;
  try {
    // Probe the import/export formats as well as the algorithms. Some Node
    // versions expose decapsulate() before they support raw PQC key import.
    for (const [algorithm, format, length] of [['ml-kem-768', 'raw-seed', 64], ['x25519', 'raw-private', 32]]) {
      const privateKey = crypto.createPrivateKey({ key: Buffer.alloc(length), format, asymmetricKeyType: algorithm });
      const rawPublic = crypto.createPublicKey(privateKey).export({ format: 'raw-public' });
      crypto.createPublicKey({ key: rawPublic, format: 'raw-public', asymmetricKeyType: algorithm });
    }
    const hashes = crypto.getHashes();
    return hashes.includes('shake256') && hashes.includes('sha3-256');
  } catch {
    return false;
  }
}

function vectorBytes(hex, length) {
  if (typeof hex !== 'string' || hex.length !== 2 * length || /[^0-9a-f]/i.test(hex)) {
    throw new Error('Invalid published X-Wing vector');
  }
  return Buffer.from(hex, 'hex');
}

function checkPublishedVector(vector) {
  let seed, expanded, mlSecret, xSecret, combined;
  let publicKeyMatched = false;
  try {
    if (vector.seed !== vector.sk) throw new Error('Invalid X-Wing deterministic key generation vector');
    seed = vectorBytes(vector.sk, 32);
    const ciphertext = vectorBytes(vector.ct, 1120);
    const expectedPublic = vectorBytes(vector.pk, 1216);
    const expectedSecret = vectorBytes(vector.ss, 32);

    // §5.2. SHAKE256 expands the private seed to (d || z) for ML-KEM-768
    // and the X25519 scalar. Both public keys must match Appendix C.
    expanded = crypto.createHash('shake256', { outputLength: 96 }).update(seed).digest();
    const mlPrivate = crypto.createPrivateKey({
      key: expanded.subarray(0, 64), format: 'raw-seed', asymmetricKeyType: 'ml-kem-768',
    });
    const xPrivate = crypto.createPrivateKey({
      key: expanded.subarray(64), format: 'raw-private', asymmetricKeyType: 'x25519',
    });
    const mlPublic = crypto.createPublicKey(mlPrivate).export({ format: 'raw-public' });
    const xPublic = crypto.createPublicKey(xPrivate).export({ format: 'raw-public' });
    publicKeyMatched = mlPublic.equals(expectedPublic.subarray(0, 1184)) &&
      xPublic.equals(expectedPublic.subarray(1184));

    // §5.5. Split the published ciphertext, perform the two native operations,
    // then apply the §5.3 combiner in the specified byte order.
    const xCiphertext = ciphertext.subarray(1088);
    mlSecret = crypto.decapsulate(mlPrivate, ciphertext.subarray(0, 1088));
    const xPeer = crypto.createPublicKey({ key: xCiphertext, format: 'raw-public', asymmetricKeyType: 'x25519' });
    xSecret = crypto.diffieHellman({ privateKey: xPrivate, publicKey: xPeer });
    combined = crypto.createHash('sha3-256')
      .update(mlSecret)
      .update(xSecret)
      .update(xCiphertext)
      .update(xPublic)
      .update(LABEL)
      .digest();
    return { publicKeyMatched, sharedSecretMatched: combined.equals(expectedSecret) };
  } catch {
    return { publicKeyMatched, sharedSecretMatched: false };
  } finally {
    for (const value of [seed, expanded, mlSecret, xSecret, combined]) {
      if (value) value.fill(0);
    }
  }
}

function runXwingKat() {
  const vectors = require('../vendor/xwing-vectors/test-vectors.json');
  const report = { status: 'fail', total: 3, checked: 0, passed: 0, publicKeysMatched: 0, sharedSecretsMatched: 0 };
  if (!Array.isArray(vectors) || vectors.length !== report.total) return report;
  if (!supportsNativePrimitives()) {
    report.status = 'unsupported-runtime';
    return report;
  }
  for (const vector of vectors) {
    const { publicKeyMatched, sharedSecretMatched } = checkPublishedVector(vector);
    report.checked++;
    if (publicKeyMatched) report.publicKeysMatched++;
    if (sharedSecretMatched) report.sharedSecretsMatched++;
    if (publicKeyMatched && sharedSecretMatched) report.passed++;
  }
  if (report.passed === report.total) report.status = 'pass';
  return report;
}

module.exports = { runXwingKat };
