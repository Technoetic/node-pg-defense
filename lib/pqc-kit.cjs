'use strict';

// This kit has not been audited by an outside cryptographer.
//
// Usage, rules, limits and migration from v0.31.0: docs/pqc-kit.md. When a maintained library such as
// jose or a KMS covers the case, use that instead.
//
// Zero-dependency Post-Quantum Cryptography (PQC) runtime kit for Node.js + PostgreSQL. Node.js and
// OpenSSL compute the algorithms (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA). This file
// decides how the inputs are bound together and what has to be checked. The hybrid KEM combiner, the
// envelopes, the directory entries and the backup bundles are formats of this project that no other
// tool reads.
//
// A backup needs both encryption and a signature: wrapBackupArtifact hides the content, only
// signBackupArtifact shows who made it, and openVerifiedBackupArtifact checks that before it opens.
//
// Runtime: the key pair, directory, wrapping, HPKE, JWT and backup encryption functions need the raw
// key formats of Node.js 24.15+ (or 26+) with OpenSSL 3.5+. signPqAsync, verifyPqAsync and the backup
// signature functions need 24.8+. The rest (CTX AEAD, ZeroizingDekCache, BFF opaque sessions, PG 18
// DDL generator, lifecycle checks) also works on Node.js 22.16+.
//
// Standards & security references:
// - NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), SP 800-227
// - IETF RFC 9180 + draft-ietf-hpke-pq (HPKE-ML-KEM), RFC 9964 (ML-DSA JOSE/JWT)
// - Cremers et al., ePrint 2023/1933 (MAL-BIND / LEAK-BIND hybrid KEM combiner)
// - Chan & Rogaway, ePrint 2022/268 (CTX key-committing AEAD)
// - Kosuge & Xagawa, ePrint 2025/904 (ML-DSA hedged signing & fault-injection defense)
// - ePrint 2025/2009 ("When Randomness Isn't Random": biased/low-entropy seeds in lattice
//   key generation and encapsulation; seed integrity must be checked, not assumed)
// - ePrint 2025/214 (rejected ML-DSA signature challenges leak the secret key through timing;
//   rejection-sampling loops need constant-time evidence or native delegation)
// - CVE-2026-102824 (X25519 zero/low-order point validation)
// - CVE-2026-75525 / CVE-2026-115408 (recipient ML-KEM public-key directory & key-pair binding)

const crypto = require('node:crypto');
const { performance } = require('node:perf_hooks');
const { promisify } = require('node:util');

// Inline RFC 9162 §2.1.2 streaming Merkle frontier so lib/pqc-kit.cjs stays a standalone single file
// with O(log chunkCount) RAM (at most 33 hashes) for STREAM backups.
const RFC9162_LEAF_PREFIX = Buffer.from([0x00]);
const RFC9162_NODE_PREFIX = Buffer.from([0x01]);
const RFC9162_EMPTY_ROOT = crypto.createHash('sha256').update(Buffer.alloc(0)).digest();

function merkleLeafHash(bytes) {
  return crypto.createHash('sha256').update(RFC9162_LEAF_PREFIX).update(bytes).digest();
}

function createStreamingMerkleFrontier() {
  const stack = [];
  return {
    push(leafHash) {
      let cur = leafHash;
      let level = 0;
      while (stack.length > 0 && stack[stack.length - 1].level === level) {
        const left = stack.pop().hash;
        cur = crypto.createHash('sha256').update(RFC9162_NODE_PREFIX).update(left).update(cur).digest();
        level++;
      }
      stack.push({ level, hash: cur });
    },
    root() {
      if (stack.length === 0) return Buffer.from(RFC9162_EMPTY_ROOT);
      let acc = stack[stack.length - 1].hash;
      for (let i = stack.length - 2; i >= 0; i--) {
        acc = crypto.createHash('sha256').update(RFC9162_NODE_PREFIX).update(stack[i].hash).update(acc).digest();
      }
      return Buffer.from(acc);
    },
  };
}

const generateKeyPairAsync = promisify(crypto.generateKeyPair);
const signAsync = promisify(crypto.sign);
const verifyAsync = promisify(crypto.verify);

const DEFAULT_COMBINER_DOMAIN = 'node-pg-defense/hybrid-kem/sp800-227/v1';
const DIRECTORY_SIGN_CONTEXT = Buffer.from('node-pg-defense/key-directory/v1', 'ascii');
const BACKUP_SCHEMA = 'node-pg-defense/pq-backup-envelope/v1';
const BACKUP_SIGN_CONTEXT = Buffer.from('node-pg-defense/backup-artifact/v1', 'ascii');
const BACKUP_STREAM_SCHEMA = 'node-pg-defense/pq-backup-stream/v1';
const BACKUP_STREAM_SIGN_CONTEXT = Buffer.from('node-pg-defense/backup-stream/v1', 'ascii');
const HPKE_AUTH_SIGN_CONTEXT = Buffer.from('node-pg-defense/hpke-auth/v1', 'ascii');
const MIN_STREAM_CHUNK_BYTES = 1024;
const DEFAULT_STREAM_CHUNK_BYTES = 64 * 1024;
const MAX_STREAM_CHUNK_BYTES = 16 * 1024 * 1024;
const MAX_STREAM_CHUNKS = 0xfffffffe;
// Clocks of the directory signer and the verifier may differ by this much.
const DIRECTORY_MAX_CLOCK_SKEW_MS = 5 * 60_000;
// RFC 9964 / panva/jose interop default: empty FIPS 204 context unless caller opts into domain separation.
const DEFAULT_JWT_CONTEXT = Buffer.alloc(0);
const SAFE_SQL_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;
// node:crypto takes at most this many bytes in one call (just under 2 GiB) and stops with an internal
// error that does not say what to do when there is more.
const MAX_ONE_SHOT_BYTES = 2 ** 31 - 2;

const HYBRID_VARIANTS = Object.freeze({
  X25519MLKEM768: Object.freeze({
    mlkemAlg: 'ml-kem-768',
    mlkemPubBytes: 1184,
    mlkemCtBytes: 1088,
    x25519RawBytes: 32,
  }),
  X25519MLKEM1024: Object.freeze({
    mlkemAlg: 'ml-kem-1024',
    mlkemPubBytes: 1568,
    mlkemCtBytes: 1568,
    x25519RawBytes: 32,
  }),
});

const HPKE_KEMS = Object.freeze({
  'ml-kem-768': Object.freeze({ kemId: 0x0041, encBytes: 1088, pubBytes: 1184 }),
  'ml-kem-1024': Object.freeze({ kemId: 0x0042, encBytes: 1568, pubBytes: 1568 }),
});

const HPKE_AEADS = Object.freeze({
  'aes-256-gcm': Object.freeze({ aeadId: 0x0002, keyBytes: 32, nonceBytes: 12, tagBytes: 16 }),
  'chacha20-poly1305': Object.freeze({ aeadId: 0x0003, keyBytes: 32, nonceBytes: 12, tagBytes: 16 }),
});

const PQ_JWT_ALGS = Object.freeze({
  'ML-DSA-44': Object.freeze({ keyType: 'ml-dsa-44', sigBytes: 2420 }),
  'ML-DSA-65': Object.freeze({ keyType: 'ml-dsa-65', sigBytes: 3309 }),
  'ML-DSA-87': Object.freeze({ keyType: 'ml-dsa-87', sigBytes: 4627 }),
});

// RFC 9864 (Fully-Specified Algorithms for JOSE and COSE): polymorphic/legacy identifiers are refused.
const POLYMORPHIC_JOSE_ALGS = new Set([
  'EdDSA', 'ES256K', 'RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512',
  'PS256', 'PS384', 'PS512', 'HS256', 'HS384', 'HS512', 'none',
]);

// IETF LAMPS draft-ietf-lamps-pq-composite-sigs runtime composite signatures (strict AND verification).
const COMPOSITE_SIG_VARIANTS = Object.freeze({
  'MLDSA65-Ed25519': Object.freeze({
    pqAlg: 'ml-dsa-65',
    classicalAlg: 'ed25519',
    pqSigBytes: 3309,
    classicalSigBytes: 64,
    domain: 'node-pg-defense/composite-sig/MLDSA65-Ed25519/v1',
  }),
  'MLDSA87-Ed25519': Object.freeze({
    pqAlg: 'ml-dsa-87',
    classicalAlg: 'ed25519',
    pqSigBytes: 4627,
    classicalSigBytes: 64,
    domain: 'node-pg-defense/composite-sig/MLDSA87-Ed25519/v1',
  }),
});

const PQC_SIGNER_TYPES = new Set([
  'ml-dsa-44',
  'ml-dsa-65',
  'ml-dsa-87',
  'slh-dsa-sha2-128s',
  'slh-dsa-sha2-128f',
  'slh-dsa-sha2-192s',
  'slh-dsa-sha2-192f',
  'slh-dsa-sha2-256s',
  'slh-dsa-sha2-256f',
  'slh-dsa-shake-128s',
  'slh-dsa-shake-128f',
  'slh-dsa-shake-192s',
  'slh-dsa-shake-192f',
  'slh-dsa-shake-256s',
  'slh-dsa-shake-256f',
]);

// Known Curve25519 low-order points (RFC 7748 / CVE-2026-102824). Masked on bit 255 before check.
const X25519_LOW_ORDER_HEX = new Set([
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
  '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
]);

// X25519 SPKI DER header (12 bytes) + 32-byte raw public key.
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

// FIPS 203 raw-seed is d || z (64 B); FIPS 204 raw-seed is xi (32 B). Only these key types
// accept a caller-supplied seed in node:crypto, so only these are seeded here.
const PQC_SEED_BYTES = Object.freeze({
  'ml-kem-512': 64,
  'ml-kem-768': 64,
  'ml-kem-1024': 64,
  'ml-dsa-44': 32,
  'ml-dsa-65': 32,
  'ml-dsa-87': 32,
});
// A seed with fewer distinct byte values than this did not come from a working random generator.
const MIN_SEED_DISTINCT_BYTES = 8;

const KEY_LIFECYCLE_STATES = Object.freeze(['PENDING', 'ACTIVE', 'DECRYPT_ONLY', 'RETIRED']);
const KEY_LIFECYCLE_TRANSITIONS = Object.freeze({
  PENDING: Object.freeze(['ACTIVE', 'RETIRED']),
  ACTIVE: Object.freeze(['DECRYPT_ONLY', 'RETIRED']),
  DECRYPT_ONLY: Object.freeze(['RETIRED']),
  RETIRED: Object.freeze([]),
});

function kitError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

// A KeyObject is {} in JSON. A key file written with JSON.stringify would look complete, every backup for
// that key would succeed, and none of them could ever be opened. So the objects that hold private keys
// refuse. toJSON is not enumerable: { ...bundle } and structuredClone work as they did.
function refuseJson() {
  throw kitError(
    'PQC_KEY_NOT_SERIALIZABLE',
    'JSON cannot hold a private key: it would be written as {}. Export it as an encrypted PKCS#8 PEM, as docs/pqc-kit.md shows',
  );
}

function holdsPrivateKeys(holder) {
  return Object.defineProperty(holder, 'toJSON', { value: refuseJson });
}

let cachedNativeProbe = null;

function isNativePqcSupported() {
  const encFn = crypto.encapsulate;
  const decFn = crypto.decapsulate;
  if (typeof encFn !== 'function' || typeof decFn !== 'function') {
    return false;
  }
  if (cachedNativeProbe && cachedNativeProbe.encFn === encFn && cachedNativeProbe.decFn === decFn) {
    return cachedNativeProbe.supported;
  }
  let supported = false;
  try {
    // One-time startup capability check (cached per crypto.encapsulate/decapsulate binding).
    const probeKey = crypto.createPrivateKey({
      key: Buffer.alloc(64, 0x11),
      format: 'raw-seed',
      asymmetricKeyType: 'ml-kem-768',
    });
    supported = Boolean(probeKey && probeKey.asymmetricKeyType === 'ml-kem-768');
  } catch {
    supported = false;
  }
  cachedNativeProbe = { encFn, decFn, supported };
  return supported;
}

function requireNativePqc() {
  if (!isNativePqcSupported()) {
    throw kitError(
      'PQC_UNSUPPORTED_RUNTIME',
      'This function requires Node.js 24.15+ or 26+ with OpenSSL 3.5+ (native ML-KEM and raw key formats).',
    );
  }
}

function wipeBuffers(...bufs) {
  for (const b of bufs) {
    if (Buffer.isBuffer(b) || b instanceof Uint8Array) b.fill(0);
  }
}

function lenPrefix(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(b.length, 0);
  return Buffer.concat([len, b]);
}

function toBuffer(value, label) {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  if (typeof value === 'string') return Buffer.from(value, 'utf8');
  throw kitError('PQC_INVALID_INPUT', `${label} must be a Buffer, Uint8Array, or string`);
}

function assertOneShotSize(byteLength, label) {
  if (byteLength > MAX_ONE_SHOT_BYTES) {
    throw kitError(
      'PQC_INPUT_TOO_LARGE',
      `${label} is ${byteLength} bytes, but one call takes at most ${MAX_ONE_SHOT_BYTES}. Split the file and process each part separately.`,
    );
  }
}

// Decrypts and checks in one step. node:crypto reports data that does not match its tag with an error
// that has no code, so it gets a name here. The plaintext comes from update(): in both ciphers of this
// kit final() only checks the tag. Until it has, the plaintext is not to be trusted and is wiped.
function openAead(decipher, ciphertext) {
  const plaintext = decipher.update(ciphertext);
  try {
    decipher.final();
  } catch {
    wipeBuffers(plaintext);
    throw kitError(
      'PQC_AUTHENTICATION_FAILED',
      'The data does not open: it was changed or cut off, or it belongs to another key or other bound values',
    );
  }
  return plaintext;
}

// A Date is written as ISO text, because that is what JSON storage and a TIMESTAMPTZ column give
// back. A date string is kept letter for letter: it is what gets bound or signed.
function timeText(value, label) {
  const ms = value instanceof Date ? value.getTime() : Date.parse(value);
  if (!Number.isFinite(ms)) throw kitError('PQC_INVALID_INPUT', `${label} is not a valid date`);
  return value instanceof Date ? value.toISOString() : String(value);
}

function extractX25519RawPublic(keyObj) {
  const spki = keyObj.export({ format: 'der', type: 'spki' });
  if (spki.length !== 44 || !spki.subarray(0, 12).equals(X25519_SPKI_PREFIX)) {
    throw kitError('PQC_INVALID_KEY', 'Expected an X25519 SPKI public key');
  }
  return Buffer.from(spki.subarray(12));
}

function importX25519RawPublic(raw32) {
  if (!Buffer.isBuffer(raw32) || raw32.length !== 32) {
    throw kitError('PQC_INVALID_KEY', 'Expected a 32-byte raw X25519 public key');
  }
  assertValidX25519Point(raw32);
  return crypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, raw32]),
    format: 'der',
    type: 'spki',
  });
}

function assertValidX25519Point(raw32) {
  if (!Buffer.isBuffer(raw32) || raw32.length !== 32) {
    throw kitError('PQC_INVALID_KEY', 'X25519 public key must be exactly 32 bytes');
  }
  const masked = Buffer.from(raw32);
  masked[31] &= 0x7f;
  if (X25519_LOW_ORDER_HEX.has(masked.toString('hex'))) {
    throw kitError('PQC_LOW_ORDER_POINT', 'Rejected all-zero or low-order X25519 public key (CVE-2026-102824)');
  }
}

function isAllZero(bytes) {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) acc |= bytes[i];
  return acc === 0;
}

function assertNonZeroSecret(secret, label) {
  if (isAllZero(secret)) {
    throw kitError('PQC_DEGENERATE_SECRET', `${label} evaluated to all-zero bytes`);
  }
}

// Everybody can open what an all-zero key encrypts. It is what a DEK looks like after fill(0).
function assertUsableDek(dek) {
  if (isAllZero(dek)) {
    throw kitError('PQC_DEGENERATE_SECRET', 'The DEK is all zero. It was probably wiped with fill(0) before this call');
  }
}

// What is visibly wrong with a seed of the right length, or null.
function describeBrokenSeed(seed) {
  if (seed.every((byte) => byte === 0)) return 'is all-zero';
  for (const step of [1, 255]) {
    if (seed.every((byte, i) => i === 0 || byte === ((seed[i - 1] + step) & 0xff))) {
      return `only counts ${step === 1 ? 'up' : 'down'} by one`;
    }
  }
  return null;
}

// Length of the shortest pattern that fills the seed when it is repeated, or 0. The last repetition
// may be cut off. Only patterns that appear at least twice count.
function repeatedPatternLength(seed) {
  for (let period = 1; period * 2 <= seed.length; period++) {
    if (seed.every((byte, i) => i < period || byte === seed[i - period])) return period;
  }
  return 0;
}

// Catches seeds that are visibly broken: wrong length, all zero, very few different bytes, a short
// pattern repeated, bytes that count up or down. It does not measure entropy, whatever its name
// says: a seed made from a password, a clock or a weak generator passes. Use crypto.randomBytes().
// The check exists because lattice keys made from a biased seed are predictable (ePrint 2025/2009).
function assertSeedEntropy(seed, { asymmetricKeyType, label = 'seed' } = {}) {
  const expected = asymmetricKeyType ? PQC_SEED_BYTES[asymmetricKeyType] : undefined;
  if (asymmetricKeyType && !expected) {
    throw kitError('PQC_UNSUPPORTED_VARIANT', `Seed-based key generation is not defined for ${asymmetricKeyType}`);
  }
  const copy = toBuffer(seed, label);
  // Only this function's own copy is wiped: `copy` may be the caller's buffer or a view of it.
  const owned = Buffer.from(copy);
  try {
    if (expected && owned.length !== expected) {
      throw kitError('PQC_INVALID_SEED_LENGTH', `${label} for ${asymmetricKeyType} must be exactly ${expected} bytes`);
    }
    if (!expected && owned.length < 32) {
      throw kitError('PQC_INVALID_SEED_LENGTH', `${label} must be at least 32 bytes`);
    }
    const broken = describeBrokenSeed(owned);
    if (broken) {
      throw kitError('PQC_DEGENERATE_SEED', `${label} ${broken}; re-seed from a CSPRNG (ePrint 2025/2009)`);
    }
    // A table without order: a Set would keep the seed bytes in order in memory that cannot be wiped.
    const seen = new Uint8Array(256);
    for (const byte of owned) seen[byte] = 1;
    const distinct = seen.reduce((sum, flag) => sum + flag, 0);
    if (distinct < MIN_SEED_DISTINCT_BYTES) {
      throw kitError(
        'PQC_LOW_ENTROPY_SEED',
        `${label} uses only ${distinct} distinct byte value(s); re-seed from a CSPRNG before lattice sampling (ePrint 2025/2009)`,
      );
    }
    const pattern = repeatedPatternLength(owned);
    if (pattern) {
      throw kitError('PQC_DEGENERATE_SEED', `${label} repeats a ${pattern}-byte pattern; re-seed from a CSPRNG (ePrint 2025/2009)`);
    }
    return { length: owned.length, distinctBytes: distinct, asymmetricKeyType: asymmetricKeyType || null };
  } finally {
    wipeBuffers(owned);
  }
}

// Deterministic key generation from an explicit seed, with the broken-seed check and a
// public/private consistency proof applied before the key pair is handed to any caller.
// The seed copy inside this function is wiped in finally; the caller's buffer is untouched.
function importSeededKeyPair(asymmetricKeyType, seed, { label = 'seed' } = {}) {
  requireNativePqc();
  const expected = PQC_SEED_BYTES[asymmetricKeyType];
  if (!expected) {
    throw kitError('PQC_UNSUPPORTED_VARIANT', `Seed-based key generation is not defined for ${asymmetricKeyType}`);
  }
  assertSeedEntropy(seed, { asymmetricKeyType, label });
  const seedCopy = Buffer.from(toBuffer(seed, label));
  let privateKey;
  try {
    privateKey = crypto.createPrivateKey({ key: seedCopy, format: 'raw-seed', asymmetricKeyType });
  } finally {
    wipeBuffers(seedCopy);
  }
  if (!privateKey || privateKey.type !== 'private' || privateKey.asymmetricKeyType !== asymmetricKeyType) {
    throw kitError('PQC_INVALID_KEY', `Seeded import did not produce an ${asymmetricKeyType} private key`);
  }
  const publicKey = crypto.createPublicKey(privateKey);
  if (!verifyKeyPairConsistency(privateKey, publicKey)) {
    throw kitError('PQC_KEYPAIR_INCONSISTENT', `Seeded ${asymmetricKeyType} key pair failed the consistency proof`);
  }
  return holdsPrivateKeys({ privateKey, publicKey, publicKeyFingerprint: keyFingerprintSha256(publicKey) });
}

function rawPublicBytes(keyObj) {
  if (keyObj.asymmetricKeyType === 'x25519') return extractX25519RawPublic(keyObj);
  return Buffer.from(keyObj.export({ format: 'raw-public' }));
}

// Checks the two public keys of a hybrid bundle and returns their raw bytes.
function readHybridPublicBundle(bundle) {
  const variant = bundle && bundle.variant;
  const spec = Object.hasOwn(HYBRID_VARIANTS, String(variant)) ? HYBRID_VARIANTS[variant] : undefined;
  if (!spec) throw kitError('PQC_UNSUPPORTED_VARIANT', `Unsupported hybrid KEM variant: ${String(variant)}`);
  const { mlkemPublicKey, x25519PublicKey } = bundle;
  if (!mlkemPublicKey || mlkemPublicKey.type !== 'public' || mlkemPublicKey.asymmetricKeyType !== spec.mlkemAlg) {
    throw kitError('PQC_INVALID_KEY', `Expected ${spec.mlkemAlg} public key`);
  }
  if (!x25519PublicKey || x25519PublicKey.type !== 'public' || x25519PublicKey.asymmetricKeyType !== 'x25519') {
    throw kitError('PQC_INVALID_KEY', 'Expected x25519 public key');
  }
  const ekMlkem = rawPublicBytes(mlkemPublicKey);
  const ekX25519 = extractX25519RawPublic(x25519PublicKey);
  assertValidX25519Point(ekX25519);
  assertNonZeroSecret(ekMlkem, 'ML-KEM public key');
  return { variant, mlkemPublicKey, x25519PublicKey, ekMlkem, ekX25519 };
}

function hybridFingerprint(variant, ekMlkem, ekX25519) {
  return crypto
    .createHash('sha256')
    .update(lenPrefix(variant))
    .update(lenPrefix(ekMlkem))
    .update(lenPrefix(ekX25519))
    .digest('hex');
}

// Takes one public KeyObject (SHA-256 of its raw bytes) or a hybrid public bundle (SHA-256 over
// variant and both raw keys). It always hashes the keys and ignores a fingerprint field in the bundle.
function keyFingerprintSha256(publicKey) {
  if (publicKey && publicKey.mlkemPublicKey) {
    const { variant, ekMlkem, ekX25519 } = readHybridPublicBundle(publicKey);
    return hybridFingerprint(variant, ekMlkem, ekX25519);
  }
  if (!publicKey || publicKey.type !== 'public') throw kitError('PQC_INVALID_KEY', 'Expected a public key or a hybrid public bundle');
  const raw = rawPublicBytes(publicKey);
  return crypto.createHash('sha256').update(raw).digest('hex');
}

// ---------------------------------------------------------------------------
// 1. SP 800-227 + CFRG Generic Hybrid KEM (X25519 + ML-KEM-768/1024)
// ---------------------------------------------------------------------------

function combineHybridSecrets({ kMlkem, kX25519, cMlkem, cX25519, ekMlkem, ekX25519, domain, info }) {
  const domainBuf = toBuffer(domain || DEFAULT_COMBINER_DOMAIN, 'domain');
  const infoBuf = info ? toBuffer(info, 'info') : Buffer.alloc(0);
  const parts = [
    lenPrefix(kMlkem),
    lenPrefix(kX25519),
    lenPrefix(cMlkem),
    lenPrefix(cX25519),
    lenPrefix(ekMlkem),
    lenPrefix(ekX25519),
  ];
  const ikm = Buffer.concat(parts);
  try {
    const derived = crypto.hkdfSync('sha384', ikm, domainBuf, infoBuf, 32);
    return Buffer.from(derived);
  } finally {
    wipeBuffers(ikm, parts[0], parts[1]);
  }
}

async function generateHybridKemKeyPair(variant = 'X25519MLKEM768', options = {}) {
  requireNativePqc();
  const spec = HYBRID_VARIANTS[variant];
  if (!spec) throw kitError('PQC_UNSUPPORTED_VARIANT', `Unsupported hybrid KEM variant: ${variant}`);
  // A caller-supplied ML-KEM seed is checked for visible defects and key-pair consistency before use;
  // without one, node:crypto draws the seed from its CSPRNG (ePrint 2025/2009).
  const [mlkem, x25519] = await Promise.all([
    options.mlkemSeed ? importSeededKeyPair(spec.mlkemAlg, options.mlkemSeed, { label: 'mlkemSeed' }) : generateKeyPairAsync(spec.mlkemAlg),
    generateKeyPairAsync('x25519'),
  ]);
  // Seed/private-key skew is the failure ePrint 2025/2009 describes: the published key must be the
  // one the private key derives. Both components are proved before the bundles are returned.
  if (!verifyKeyPairConsistency(mlkem.privateKey, mlkem.publicKey)) {
    throw kitError('PQC_KEYPAIR_INCONSISTENT', `Generated ${spec.mlkemAlg} key pair failed the consistency proof`);
  }
  if (!verifyKeyPairConsistency(x25519.privateKey, x25519.publicKey)) {
    throw kitError('PQC_KEYPAIR_INCONSISTENT', 'Generated X25519 key pair failed the consistency proof');
  }
  const ekMlkem = rawPublicBytes(mlkem.publicKey);
  const ekX25519 = extractX25519RawPublic(x25519.publicKey);
  assertValidX25519Point(ekX25519);
  assertNonZeroSecret(ekMlkem, 'ML-KEM public key');
  const publicKeyFingerprint = hybridFingerprint(variant, ekMlkem, ekX25519);
  return {
    variant,
    mlkem: holdsPrivateKeys(mlkem),
    x25519: holdsPrivateKeys(x25519),
    publicBundle: {
      variant,
      mlkemPublicKey: mlkem.publicKey,
      x25519PublicKey: x25519.publicKey,
      publicKeyFingerprint,
    },
    privateBundle: holdsPrivateKeys({
      variant,
      mlkemPrivateKey: mlkem.privateKey,
      mlkemPublicKey: mlkem.publicKey,
      x25519PrivateKey: x25519.privateKey,
      x25519PublicKey: x25519.publicKey,
      publicKeyFingerprint,
    }),
  };
}

async function hybridEncapsulate(recipientPublicBundle, options = {}) {
  requireNativePqc();
  const { variant, mlkemPublicKey, x25519PublicKey, ekMlkem, ekX25519 } = readHybridPublicBundle(recipientPublicBundle);
  // Own copies: the caller may reuse its buffers while the key pair below is being made.
  const domain = options.domain && Buffer.from(toBuffer(options.domain, 'domain'));
  const info = options.info && Buffer.from(toBuffer(options.info, 'info'));
  // Recipient-key integrity: when the bundle carries a fingerprint, the keys actually used must
  // hash to it (CVE-2026-115408 class) and the comparison is constant time.
  if (typeof recipientPublicBundle.publicKeyFingerprint === 'string' && recipientPublicBundle.publicKeyFingerprint) {
    const expected = Buffer.from(recipientPublicBundle.publicKeyFingerprint, 'utf8');
    const actual = Buffer.from(hybridFingerprint(variant, ekMlkem, ekX25519), 'utf8');
    const match = expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
    wipeBuffers(actual);
    if (!match) {
      throw kitError('PQC_FINGERPRINT_MISMATCH', 'Recipient public keys do not match the bundled fingerprint');
    }
  }

  const eph = await generateKeyPairAsync('x25519');
  const cX25519 = extractX25519RawPublic(eph.publicKey);
  let kMlkem;
  let kX25519;
  try {
    const enc = crypto.encapsulate(mlkemPublicKey);
    kMlkem = enc.sharedKey;
    assertNonZeroSecret(kMlkem, 'ML-KEM shared secret');
    const cMlkem = enc.ciphertext;
    kX25519 = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: x25519PublicKey });
    assertNonZeroSecret(kX25519, 'X25519 shared secret');
    const sharedKey = combineHybridSecrets({
      kMlkem,
      kX25519,
      cMlkem,
      cX25519,
      ekMlkem,
      ekX25519,
      domain,
      info,
    });
    return {
      variant,
      sharedKey,
      encapsulation: {
        variant,
        mlkemCiphertext: Buffer.from(cMlkem),
        x25519EphemeralPublic: cX25519,
      },
    };
  } finally {
    wipeBuffers(kMlkem, kX25519);
  }
}

function hybridDecapsulate(recipientPrivateBundle, encapsulation, options = {}) {
  requireNativePqc();
  const variant = recipientPrivateBundle && recipientPrivateBundle.variant;
  const spec = HYBRID_VARIANTS[variant];
  if (!spec || !encapsulation || encapsulation.variant !== variant) {
    throw kitError('PQC_UNSUPPORTED_VARIANT', 'Mismatched or unsupported hybrid KEM variant');
  }
  const { mlkemPrivateKey, x25519PrivateKey } = recipientPrivateBundle;
  if (!mlkemPrivateKey || mlkemPrivateKey.type !== 'private' || mlkemPrivateKey.asymmetricKeyType !== spec.mlkemAlg) {
    throw kitError('PQC_INVALID_KEY', `Expected ${spec.mlkemAlg} private key`);
  }
  if (!x25519PrivateKey || x25519PrivateKey.type !== 'private' || x25519PrivateKey.asymmetricKeyType !== 'x25519') {
    throw kitError('PQC_INVALID_KEY', 'Expected x25519 private key');
  }
  const cMlkem = encapsulation.mlkemCiphertext;
  const cX25519 = encapsulation.x25519EphemeralPublic;
  if (!Buffer.isBuffer(cMlkem) || cMlkem.length !== spec.mlkemCtBytes) {
    throw kitError('PQC_INVALID_CIPHERTEXT', `Expected ${spec.mlkemCtBytes}-byte ML-KEM ciphertext`);
  }
  const ephPub = importX25519RawPublic(cX25519);
  const derivedMlkemPub = crypto.createPublicKey(mlkemPrivateKey);
  const derivedX25519Pub = crypto.createPublicKey(x25519PrivateKey);
  const ekMlkem = rawPublicBytes(derivedMlkemPub);
  const ekX25519 = extractX25519RawPublic(derivedX25519Pub);
  assertValidX25519Point(ekX25519);

  let kMlkem;
  let kX25519;
  try {
    kMlkem = crypto.decapsulate(mlkemPrivateKey, cMlkem);
    assertNonZeroSecret(kMlkem, 'ML-KEM shared secret');
    kX25519 = crypto.diffieHellman({ privateKey: x25519PrivateKey, publicKey: ephPub });
    assertNonZeroSecret(kX25519, 'X25519 shared secret');
    return combineHybridSecrets({
      kMlkem,
      kX25519,
      cMlkem,
      cX25519,
      ekMlkem,
      ekX25519,
      domain: options.domain,
      info: options.info,
    });
  } finally {
    wipeBuffers(kMlkem, kX25519);
  }
}

// Control 72: Key-pair consistency proof (CVE-2026-115408) & authenticated recipient key directory (CVE-2026-75525).
function verifyKeyPairConsistency(privateKey, publicKey) {
  if (!privateKey || !publicKey || privateKey.type !== 'private' || publicKey.type !== 'public') {
    return false;
  }
  if (privateKey.asymmetricKeyType !== publicKey.asymmetricKeyType) return false;
  try {
    const derived = crypto.createPublicKey(privateKey);
    const a = derived.export({ format: 'der', type: 'spki' });
    const b = publicKey.export({ format: 'der', type: 'spki' });
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function canonicalKeyDirectoryPayload(record) {
  return Buffer.from(
    JSON.stringify({
      schema: 'node-pg-defense/recipient-key-dir/v1',
      tenantId: String(record.tenantId),
      keyId: String(record.keyId),
      variant: String(record.variant),
      publicKeyFingerprint: String(record.publicKeyFingerprint),
      issuedAt: String(record.issuedAt),
      expiresAt: String(record.expiresAt),
    }),
    'utf8',
  );
}

async function signKeyDirectoryEntry(directorySigningPrivateKey, entry) {
  requireNativePqc();
  if (!entry || !isBindingValue(entry.tenantId) || !isBindingValue(entry.keyId) || !entry.variant || !entry.publicKeyFingerprint) {
    throw kitError('PQC_INVALID_INPUT', 'Key directory entry requires tenantId, keyId, variant, publicKeyFingerprint');
  }
  const record = {
    tenantId: String(entry.tenantId),
    keyId: String(entry.keyId),
    variant: String(entry.variant),
    publicKeyFingerprint: String(entry.publicKeyFingerprint),
    issuedAt: timeText(entry.issuedAt || new Date(), 'issuedAt'),
    expiresAt: timeText(entry.expiresAt || new Date(Date.now() + 90 * 86_400_000), 'expiresAt'),
  };
  const payload = canonicalKeyDirectoryPayload(record);
  const signature = await signPqAsync(directorySigningPrivateKey, payload, {
    context: DIRECTORY_SIGN_CONTEXT,
    verifyAfterSign: true,
  });
  return { ...record, signatureB64: signature.toString('base64') };
}

// Variant and fingerprint taken from the key itself, or null when this is not a usable public key.
function describeRecipientKey(publicKey) {
  try {
    const hybrid = Boolean(publicKey.mlkemPublicKey);
    if (!hybrid && publicKey.type !== 'public') return null;
    return {
      variant: hybrid ? publicKey.variant : publicKey.asymmetricKeyType,
      fingerprint: keyFingerprintSha256(publicKey),
    };
  } catch {
    return null;
  }
}

// 'ML-KEM-768' in an entry and 'ml-kem-768' in node:crypto are the same key type.
function sameVariant(a, b) {
  const plain = (name) => String(name).toLowerCase().replace(/[^a-z0-9]/g, '');
  return plain(a) === plain(b);
}

// expected: { tenantId, keyId, publicKey } are required. publicKey is the key that will be encrypted
// to: a public KeyObject or a hybrid public bundle. Its fingerprint is computed here. A fingerprint
// that travels with the key says nothing, because whoever swaps the key swaps that text as well.
async function verifyKeyDirectoryEntry(directoryVerifyPublicKey, signedEntry, expected) {
  requireNativePqc();
  const rejected = (reason) => ({ ok: false, reason });
  const { tenantId, keyId, publicKey, variant, publicKeyFingerprint, nowMs = Date.now() } = expected ?? {};
  if (!signedEntry || typeof signedEntry.signatureB64 !== 'string') return rejected('missing_signature');
  if (!isBindingValue(tenantId)) return rejected('expected_tenant_required');
  if (!isBindingValue(keyId)) return rejected('expected_key_id_required');
  const recipient = describeRecipientKey(publicKey);
  if (!recipient) return rejected('public_key_required');
  const entry = { ...signedEntry };
  if (String(entry.tenantId) !== String(tenantId)) return rejected('tenant_mismatch');
  if (String(entry.keyId) !== String(keyId)) return rejected('key_id_mismatch');
  if (!sameVariant(entry.variant, recipient.variant) || (variant && entry.variant !== variant)) {
    return rejected('variant_mismatch');
  }
  if (entry.publicKeyFingerprint !== recipient.fingerprint ||
      (publicKeyFingerprint && entry.publicKeyFingerprint !== publicKeyFingerprint)) {
    return rejected('fingerprint_mismatch');
  }
  const now = Number(nowMs);
  const issuedMs = Date.parse(entry.issuedAt);
  const expMs = Date.parse(entry.expiresAt);
  if (!Number.isFinite(now) || !Number.isFinite(issuedMs) || !Number.isFinite(expMs) || now > expMs) {
    return rejected('expired_entry');
  }
  if (issuedMs > now + DIRECTORY_MAX_CLOCK_SKEW_MS) return rejected('issued_in_future');
  const payload = canonicalKeyDirectoryPayload(entry);
  const sig = Buffer.from(entry.signatureB64, 'base64');
  const valid = await verifyPqAsync(directoryVerifyPublicKey, payload, sig, { context: DIRECTORY_SIGN_CONTEXT });
  return valid ? { ok: true, reason: null } : rejected('invalid_signature');
}

// ---------------------------------------------------------------------------
// 2. RFC 9180 + draft-ietf-hpke-pq HPKE-ML-KEM-768 / ML-KEM-1024 Seal & Open
// ---------------------------------------------------------------------------

function i2osp2(n) {
  return Buffer.from([(n >>> 8) & 0xff, n & 0xff]);
}

function hpkeSuiteId(kemId, aeadId) {
  return Buffer.concat([
    Buffer.from('HPKE', 'ascii'),
    i2osp2(kemId),
    i2osp2(0x0001), // HKDF-SHA256
    i2osp2(aeadId),
  ]);
}

const HPKE_V1 = Buffer.from('HPKE-v1', 'ascii');
const HPKE_MODE_BASE = Buffer.from([0x00]);
const HPKE_EMPTY = Buffer.alloc(0);
const HPKE_ZERO_SALT = Buffer.alloc(32);

function hpkeLabeledExtract(salt, label, ikm, suiteId) {
  return crypto
    .createHmac('sha256', salt.length ? salt : HPKE_ZERO_SALT)
    .update(HPKE_V1)
    .update(suiteId)
    .update(Buffer.from(label, 'ascii'))
    .update(ikm)
    .digest();
}

function hpkeLabeledExpand(prk, label, info, length, suiteId) {
  const full = crypto
    .createHmac('sha256', prk)
    .update(i2osp2(length))
    .update(HPKE_V1)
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

function hpkeKeyScheduleBase(sharedSecret, infoBuf, suiteId) {
  const pskIdHash = hpkeLabeledExtract(HPKE_EMPTY, 'psk_id_hash', HPKE_EMPTY, suiteId);
  const infoHash = hpkeLabeledExtract(HPKE_EMPTY, 'info_hash', infoBuf, suiteId);
  const ctx = Buffer.concat([HPKE_MODE_BASE, pskIdHash, infoHash]);
  const secret = hpkeLabeledExtract(sharedSecret, 'secret', HPKE_EMPTY, suiteId);
  try {
    const key = hpkeLabeledExpand(secret, 'key', ctx, 32, suiteId);
    const baseNonce = hpkeLabeledExpand(secret, 'base_nonce', ctx, 12, suiteId);
    return { key, baseNonce };
  } finally {
    wipeBuffers(secret);
  }
}

function hpkeSeal({ recipientPublicKey, plaintext, aad = HPKE_EMPTY, info = HPKE_EMPTY, kem = 'ml-kem-768', aead = 'aes-256-gcm' }) {
  requireNativePqc();
  const kemSpec = HPKE_KEMS[kem];
  const aeadSpec = HPKE_AEADS[aead];
  if (!kemSpec) throw kitError('PQC_UNSUPPORTED_VARIANT', `Unsupported HPKE KEM: ${kem}`);
  if (!aeadSpec) throw kitError('PQC_UNSUPPORTED_VARIANT', `Unsupported HPKE AEAD: ${aead}`);
  if (!recipientPublicKey || recipientPublicKey.type !== 'public' || recipientPublicKey.asymmetricKeyType !== kem) {
    throw kitError('PQC_INVALID_KEY', `Expected ${kem} public key`);
  }
  const ptBuf = toBuffer(plaintext, 'plaintext');
  const aadBuf = toBuffer(aad, 'aad');
  const infoBuf = toBuffer(info, 'info');
  assertOneShotSize(ptBuf.length, 'plaintext');
  assertOneShotSize(aadBuf.length, 'aad');
  assertOneShotSize(infoBuf.length, 'info');
  const suiteId = hpkeSuiteId(kemSpec.kemId, aeadSpec.aeadId);

  let sharedSecret;
  let key;
  let baseNonce;
  try {
    const encRes = crypto.encapsulate(recipientPublicKey);
    sharedSecret = encRes.sharedKey;
    const sched = hpkeKeyScheduleBase(sharedSecret, infoBuf, suiteId);
    key = sched.key;
    baseNonce = sched.baseNonce;
    const cipher = crypto.createCipheriv(aead, key, baseNonce, { authTagLength: aeadSpec.tagBytes });
    cipher.setAAD(aadBuf);
    const body = Buffer.concat([cipher.update(ptBuf), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      kem,
      aead,
      enc: Buffer.from(encRes.ciphertext),
      ciphertext: Buffer.concat([body, tag]),
    };
  } finally {
    wipeBuffers(sharedSecret, key, baseNonce);
  }
}

function hpkeOpen({ recipientPrivateKey, enc, ciphertext, aad = HPKE_EMPTY, info = HPKE_EMPTY, kem = 'ml-kem-768', aead = 'aes-256-gcm' }) {
  requireNativePqc();
  const kemSpec = HPKE_KEMS[kem];
  const aeadSpec = HPKE_AEADS[aead];
  if (!kemSpec) throw kitError('PQC_UNSUPPORTED_VARIANT', `Unsupported HPKE KEM: ${kem}`);
  if (!aeadSpec) throw kitError('PQC_UNSUPPORTED_VARIANT', `Unsupported HPKE AEAD: ${aead}`);
  if (!recipientPrivateKey || recipientPrivateKey.type !== 'private' || recipientPrivateKey.asymmetricKeyType !== kem) {
    throw kitError('PQC_INVALID_KEY', `Expected ${kem} private key`);
  }
  if (!Buffer.isBuffer(enc) || enc.length !== kemSpec.encBytes) {
    throw kitError('PQC_INVALID_CIPHERTEXT', `Expected ${kemSpec.encBytes}-byte HPKE enc`);
  }
  if (!Buffer.isBuffer(ciphertext) || ciphertext.length < aeadSpec.tagBytes) {
    throw kitError('PQC_INVALID_CIPHERTEXT', 'Truncated HPKE ciphertext');
  }
  const aadBuf = toBuffer(aad, 'aad');
  const infoBuf = toBuffer(info, 'info');
  assertOneShotSize(ciphertext.length - aeadSpec.tagBytes, 'ciphertext');
  assertOneShotSize(aadBuf.length, 'aad');
  assertOneShotSize(infoBuf.length, 'info');
  const suiteId = hpkeSuiteId(kemSpec.kemId, aeadSpec.aeadId);

  let sharedSecret;
  let key;
  let baseNonce;
  try {
    sharedSecret = crypto.decapsulate(recipientPrivateKey, enc);
    const sched = hpkeKeyScheduleBase(sharedSecret, infoBuf, suiteId);
    key = sched.key;
    baseNonce = sched.baseNonce;
    const body = ciphertext.subarray(0, ciphertext.length - aeadSpec.tagBytes);
    const tag = ciphertext.subarray(ciphertext.length - aeadSpec.tagBytes);
    const decipher = crypto.createDecipheriv(aead, key, baseNonce, { authTagLength: aeadSpec.tagBytes });
    decipher.setAAD(aadBuf);
    decipher.setAuthTag(tag);
    return openAead(decipher, body);
  } finally {
    wipeBuffers(sharedSecret, key, baseNonce);
  }
}

// ---------------------------------------------------------------------------
// 3. CTX Key-Committing AEAD, Envelope Encryption, ZeroizingDekCache, PG18 DDL
// ---------------------------------------------------------------------------

function hashLenPrefixed(hash, buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(b.length, 0);
  hash.update(len);
  hash.update(b);
}

function ctxCommitTag(key, iv, aad, tag) {
  const h = crypto.createHash('sha384');
  hashLenPrefixed(h, 'node-pg-defense/ctx-aead/v1');
  hashLenPrefixed(h, key);
  hashLenPrefixed(h, iv);
  hashLenPrefixed(h, aad);
  hashLenPrefixed(h, tag);
  return h.digest();
}

function buildEnvelopeAad({ table, rowId, column, keyVersion }) {
  for (const [k, v] of [['table', table], ['rowId', rowId], ['column', column], ['keyVersion', keyVersion]]) {
    if (v === undefined || v === null || String(v).trim() === '') {
      throw kitError('PQC_INVALID_INPUT', `Envelope AAD requires non-empty ${k}`);
    }
  }
  return Buffer.concat([
    lenPrefix('npd-env-v1'),
    lenPrefix(String(table)),
    lenPrefix(String(rowId)),
    lenPrefix(String(column)),
    lenPrefix(String(keyVersion)),
  ]);
}

function encryptEnvelope({ dek, plaintext, table, rowId, column, keyVersion }) {
  if (!Buffer.isBuffer(dek) || dek.length !== 32) {
    throw kitError('PQC_INVALID_KEY', 'DEK must be a 32-byte Buffer for AES-256-GCM');
  }
  assertUsableDek(dek);
  // As text every object is "[object Object]", and a value could then be moved to another row unnoticed.
  // decryptEnvelope does not check this, so that values stored by older versions can still be read.
  assertBindingValue('table', table);
  assertBindingValue('rowId', rowId);
  assertBindingValue('column', column);
  assertBindingValue('keyVersion', keyVersion);
  const ptBuf = toBuffer(plaintext, 'plaintext');
  assertOneShotSize(ptBuf.length, 'plaintext');
  const aad = buildEnvelopeAad({ table, rowId, column, keyVersion });
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(ptBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const commitTag = ctxCommitTag(dek, iv, aad, authTag);
  return {
    version: 1,
    alg: 'AES-256-GCM-CTX',
    keyVersion: String(keyVersion),
    iv,
    ciphertext,
    authTag,
    commitTag,
  };
}

function isEnvelope(envelope) {
  return Boolean(envelope) && envelope.version === 1 && envelope.alg === 'AES-256-GCM-CTX' &&
    typeof envelope.keyVersion === 'string' && envelope.keyVersion.trim() !== '' &&
    Buffer.isBuffer(envelope.iv) && envelope.iv.length === 12 &&
    Buffer.isBuffer(envelope.authTag) && envelope.authTag.length === 16 &&
    Buffer.isBuffer(envelope.commitTag) && envelope.commitTag.length === 48 &&
    Buffer.isBuffer(envelope.ciphertext);
}

function decryptEnvelope({ dek, envelope, table, rowId, column, keyVersion }) {
  if (!Buffer.isBuffer(dek) || dek.length !== 32) {
    throw kitError('PQC_INVALID_KEY', 'DEK must be a 32-byte Buffer for AES-256-GCM');
  }
  if (!isEnvelope(envelope)) {
    throw kitError('PQC_INVALID_CIPHERTEXT', 'Malformed envelope structure');
  }
  assertOneShotSize(envelope.ciphertext.length, 'envelope.ciphertext');
  const aad = buildEnvelopeAad({ table, rowId, column, keyVersion });
  const expectedCommit = ctxCommitTag(dek, envelope.iv, aad, envelope.authTag);
  if (envelope.keyVersion !== String(keyVersion) || !crypto.timingSafeEqual(expectedCommit, envelope.commitTag)) {
    throw kitError('PQC_COMMITMENT_MISMATCH', 'CTX key-committing tag verification failed');
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', dek, envelope.iv, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(envelope.authTag);
  return openAead(decipher, envelope.ciphertext);
}

function isBindingValue(value) {
  return (typeof value === 'string' && value.trim() !== '') ||
    (typeof value === 'number' && Number.isFinite(value)) ||
    typeof value === 'bigint';
}

function assertBindingValue(name, value) {
  if (!isBindingValue(value)) {
    throw kitError('PQC_INVALID_INPUT', `${name} is required: a non-empty string, a finite number or a bigint`);
  }
}

// What a missing or wrong value turns into when code builds an id as text, for example with `${row.tenant}`.
const TEXTS_OF_MISSING_VALUES = new Set(['undefined', 'null', 'NaN', '[object Object]']);

// Who a wrapped DEK belongs to. A missing value must fail here: as text it would become "undefined",
// the same misspelled option on both sides would then unwrap, and nothing would tie the DEK to a tenant.
// The strings are part of the stored format since v0.31.0. Changing them makes stored DEKs unreadable.
// With wrapping: true a blank text and the text "undefined" fail as well. Unwrapping takes both, because
// that is how a DEK that v0.31.0 wrapped without a tenant is opened and moved.
function tenantDekBinding(options, { wrapping = false } = {}) {
  const { tenantId, epoch, keyId } = options ?? {};
  const check = (name, value) => {
    if (wrapping || typeof value !== 'string') assertBindingValue(name, value);
  };
  check('tenantId', tenantId);
  if (wrapping && TEXTS_OF_MISSING_VALUES.has(tenantId)) {
    throw kitError('PQC_INVALID_INPUT', `tenantId is the text "${tenantId}", which is what a missing value becomes as text`);
  }
  check('epoch', epoch);
  check('keyId', keyId);
  return {
    domain: 'node-pg-defense/tenant-dek-wrap/v1',
    info: `${tenantId}|${epoch}|${keyId}`,
    table: 'tenant_deks',
    rowId: `${tenantId}:${epoch}`,
    column: 'wrapped_dek',
    keyVersion: String(keyId),
  };
}

// A copy taken at the time of the call. A caller that forgets await wipes its own DEK while the key
// exchange is still running, and without the copy those zeros would be wrapped.
function copyTenantDek(dek) {
  if (!Buffer.isBuffer(dek) || dek.length !== 32) {
    throw kitError('PQC_INVALID_KEY', 'Tenant DEK must be a 32-byte Buffer');
  }
  assertUsableDek(dek);
  return Buffer.from(dek);
}

// options: { tenantId, epoch, keyId }, all three required.
async function wrapTenantDek(recipientPublicBundle, dek, options) {
  const { domain, info, ...cell } = tenantDekBinding(options, { wrapping: true });
  const ownDek = copyTenantDek(dek);
  let kek;
  try {
    const enc = await hybridEncapsulate(recipientPublicBundle, { domain, info });
    kek = enc.sharedKey;
    const wrapped = encryptEnvelope({ dek: kek, plaintext: ownDek, ...cell });
    return { encapsulation: enc.encapsulation, wrapped };
  } finally {
    wipeBuffers(kek, ownDek);
  }
}

// Checks the directory entry and wraps to that same key in one call, so that a caller cannot check
// one key and encrypt to another.
async function wrapTenantDekForDirectoryEntry({
  directoryVerifyPublicKey, signedEntry, recipientPublicBundle, dek, tenantId, epoch, keyId, nowMs,
} = {}) {
  tenantDekBinding({ tenantId, epoch, keyId }, { wrapping: true }); // name a missing field before anything else is checked
  // Own copy of the key references and of the DEK: the caller may change both while the signature is checked.
  const { variant, mlkemPublicKey, x25519PublicKey } = recipientPublicBundle ?? {};
  const recipient = { variant, mlkemPublicKey, x25519PublicKey };
  const ownDek = copyTenantDek(dek);
  try {
    const verdict = await verifyKeyDirectoryEntry(directoryVerifyPublicKey, signedEntry, {
      tenantId, keyId, publicKey: recipient, nowMs,
    });
    if (!verdict.ok) {
      const err = kitError('PQC_DIRECTORY_REJECTED', `Recipient key directory entry rejected: ${verdict.reason}`);
      err.reason = verdict.reason;
      throw err;
    }
    return await wrapTenantDek(recipient, ownDek, { tenantId, epoch, keyId });
  } finally {
    wipeBuffers(ownDek);
  }
}

// options: the same { tenantId, epoch, keyId } the DEK was wrapped with.
function unwrapTenantDek(recipientPrivateBundle, wrappedBundle, options) {
  const { domain, info, ...cell } = tenantDekBinding(options);
  if (!wrappedBundle || typeof wrappedBundle !== 'object') {
    throw kitError('PQC_INVALID_CIPHERTEXT', 'Expected the object returned by wrapTenantDek');
  }
  let kek;
  try {
    kek = hybridDecapsulate(recipientPrivateBundle, wrappedBundle.encapsulation, { domain, info });
    return decryptEnvelope({ dek: kek, envelope: wrappedBundle.wrapped, ...cell });
  } finally {
    wipeBuffers(kek);
  }
}

// setTimeout fires at once when it is given a longer delay than this.
const MAX_TIMER_MS = 2 ** 31 - 1;

// Keeps plaintext DEKs for a limited time and overwrites them with zeros when they leave the cache.
// Expired keys are wiped by every set, get and size, and by a timer when nobody asks any more. The
// timer never keeps the process alive. Time is taken from performance.now(), which does not go back when
// the system clock is set back. With an injected clock there is no timer: that clock, not real time,
// decides when a key expires.
class ZeroizingDekCache {
  constructor({ maxEntries = 128, ttlMs = 300_000, now } = {}) {
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw kitError('PQC_INVALID_INPUT', 'maxEntries must be a positive integer');
    }
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw kitError('PQC_INVALID_INPUT', 'ttlMs must be a positive number');
    }
    if (now !== undefined && typeof now !== 'function') {
      throw kitError('PQC_INVALID_INPUT', 'now must be a function that returns milliseconds');
    }
    this._maxEntries = maxEntries;
    this._ttlMs = ttlMs;
    this._usesTimer = now === undefined;
    this._now = now || (() => performance.now());
    this._map = new Map();
    this._nextExpiry = Infinity;
    this._timer = null;
    this._disposed = false;
    this.wipedCount = 0;
  }

  set(keyId, dekBuf) {
    if (typeof keyId !== 'string' || !keyId) throw kitError('PQC_INVALID_INPUT', 'keyId must be a non-empty string');
    if (!Buffer.isBuffer(dekBuf) || dekBuf.length !== 32) {
      throw kitError('PQC_INVALID_KEY', 'Cached DEK must be a 32-byte Buffer');
    }
    if (this._disposed) throw kitError('PQC_CACHE_DISPOSED', 'This DEK cache was disposed; create a new one');
    this._wipeExpired();
    this.delete(keyId);
    while (this._map.size >= this._maxEntries) {
      const oldestKey = this._map.keys().next().value;
      this.delete(oldestKey);
    }
    const expiresAt = this._now() + this._ttlMs;
    this._map.set(keyId, { dek: Buffer.from(dekBuf), expiresAt });
    this._nextExpiry = Math.min(this._nextExpiry, expiresAt);
    this._startTimer();
  }

  // The returned copy belongs to the caller: overwrite it with fill(0) after use.
  get(keyId) {
    this._wipeExpired();
    const entry = this._map.get(keyId);
    if (!entry) return null;
    // Refresh LRU order.
    this._map.delete(keyId);
    this._map.set(keyId, entry);
    return Buffer.from(entry.dek);
  }

  delete(keyId) {
    const entry = this._map.get(keyId);
    if (!entry) return false;
    entry.dek.fill(0);
    this.wipedCount++;
    this._map.delete(keyId);
    return true;
  }

  clear() {
    for (const keyId of [...this._map.keys()]) this.delete(keyId);
    this._nextExpiry = Infinity;
    if (this._timer) clearTimeout(this._timer);
    this._timer = null;
  }

  // clear() for good, for example at shutdown: a later set() is an error instead of a forgotten key.
  dispose() {
    this.clear();
    this._disposed = true;
  }

  get size() {
    this._wipeExpired();
    return this._map.size;
  }

  _wipeExpired() {
    const now = this._now();
    // Written as "not before" so that a broken clock (NaN) wipes keys instead of keeping them.
    if (now < this._nextExpiry) return;
    this._nextExpiry = Infinity;
    for (const [keyId, entry] of [...this._map]) {
      if (now < entry.expiresAt) this._nextExpiry = Math.min(this._nextExpiry, entry.expiresAt);
      else this.delete(keyId);
    }
  }

  _startTimer() {
    if (!this._usesTimer || this._timer || this._map.size === 0) return;
    const delay = Math.min(Math.max(this._nextExpiry - this._now(), 1), MAX_TIMER_MS);
    this._timer = setTimeout(() => {
      this._timer = null;
      this._wipeExpired();
      this._startTimer();
    }, delay);
    this._timer.unref();
  }
}

function canTransitionKeyState(fromState, toState) {
  const allowed = KEY_LIFECYCLE_TRANSITIONS[fromState];
  return Array.isArray(allowed) && allowed.includes(toState);
}

function assertSqlIdent(name, label) {
  if (typeof name !== 'string' || !SAFE_SQL_IDENT_RE.test(name)) {
    throw kitError('PQC_INVALID_IDENTIFIER', `Unsafe SQL identifier for ${label}`);
  }
  return name;
}

// Tables that hold everything the kit returns, so that a DEK or an envelope can be opened again from
// its row alone, and a trigger that refuses the state changes canTransitionKeyState refuses.
// Run the text in one transaction: one query() call, or psql -1 -v ON_ERROR_STOP=1. IF NOT EXISTS
// leaves the smaller tables of v0.31.0 as they are, the ALTER TABLE lines then fail on a missing
// column, and plain psql -f would go on and leave half of it. Use a new schema or tablePrefix there.
function buildPg18PqcDdl({ schema = 'pqc_vault', tablePrefix = 'pqc' } = {}) {
  const s = assertSqlIdent(schema, 'schema');
  const p = assertSqlIdent(tablePrefix, 'tablePrefix');
  const quoted = (values) => values.map((value) => `'${value}'`).join(', ');
  const byVariant = (sizes) =>
    `CASE kem_variant ${Object.entries(sizes).map(([variant, bytes]) => `WHEN '${variant}' THEN ${bytes}`).join(' ')} END`;
  const ciphertextBytes = {};
  const publicKeyBytes = {};
  for (const [variant, spec] of Object.entries(HYBRID_VARIANTS)) {
    ciphertextBytes[variant] = spec.mlkemCtBytes;
    publicKeyBytes[variant] = spec.mlkemPubBytes + spec.x25519RawBytes;
    publicKeyBytes[spec.mlkemAlg.toUpperCase()] = spec.mlkemPubBytes;
  }
  const allowedChanges = Object.entries(KEY_LIFECYCLE_TRANSITIONS)
    .filter(([, next]) => next.length > 0)
    .map(([from, next]) => `(OLD.state = '${from}' AND NEW.state IN (${quoted(next)}))`);
  return [
    `CREATE SCHEMA IF NOT EXISTS ${s};`,
    '',
    '-- One row per wrapped tenant DEK. key_id is the recipient key it was wrapped to, epoch the',
    '-- generation of the DEK. Both are bound into the encryption together with tenant_id.',
    `CREATE TABLE IF NOT EXISTS ${s}.${p}_key_lifecycle (`,
    `  tenant_id TEXT NOT NULL,`,
    `  key_id TEXT NOT NULL,`,
    `  epoch TEXT NOT NULL,`,
    `  kem_variant TEXT NOT NULL CHECK (kem_variant IN (${quoted(Object.keys(HYBRID_VARIANTS))})),`,
    `  state TEXT NOT NULL CHECK (state IN (${quoted(KEY_LIFECYCLE_STATES)})),`,
    `  mlkem_ciphertext BYTEA NOT NULL,`,
    `  x25519_ephemeral_public BYTEA NOT NULL CHECK (octet_length(x25519_ephemeral_public) = 32),`,
    `  wrap_version SMALLINT NOT NULL DEFAULT 1 CHECK (wrap_version = 1),`,
    `  wrap_alg TEXT NOT NULL DEFAULT 'AES-256-GCM-CTX' CHECK (wrap_alg = 'AES-256-GCM-CTX'),`,
    `  wrap_iv BYTEA NOT NULL CHECK (octet_length(wrap_iv) = 12),`,
    `  wrapped_dek BYTEA NOT NULL CHECK (octet_length(wrapped_dek) = 32),`,
    `  wrap_auth_tag BYTEA NOT NULL CHECK (octet_length(wrap_auth_tag) = 16),`,
    `  wrap_commit_tag BYTEA NOT NULL CHECK (octet_length(wrap_commit_tag) = 48),`,
    `  public_key_fingerprint BYTEA NOT NULL CHECK (octet_length(public_key_fingerprint) = 32),`,
    `  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),`,
    `  retire_after TIMESTAMPTZ NOT NULL,`,
    `  PRIMARY KEY (tenant_id, key_id, epoch),`,
    `  CHECK (octet_length(mlkem_ciphertext) = ${byVariant(ciphertextBytes)})`,
    `);`,
    `ALTER TABLE ${s}.${p}_key_lifecycle ALTER COLUMN mlkem_ciphertext SET STORAGE EXTERNAL;`,
    '',
    `CREATE OR REPLACE FUNCTION ${s}.${p}_key_state_guard() RETURNS trigger`,
    `LANGUAGE plpgsql`,
    `SET search_path = ''`,
    `AS $guard$`,
    `BEGIN`,
    `  IF NOT (`,
    `    ${allowedChanges.join(' OR\n    ')}`,
    `  ) THEN`,
    `    RAISE EXCEPTION 'key state cannot change from % to %', OLD.state, NEW.state`,
    `      USING ERRCODE = 'check_violation';`,
    `  END IF;`,
    `  RETURN NEW;`,
    `END`,
    `$guard$;`,
    `CREATE OR REPLACE TRIGGER ${p}_key_state_guard`,
    `  BEFORE UPDATE ON ${s}.${p}_key_lifecycle`,
    `  FOR EACH ROW WHEN (OLD.state IS DISTINCT FROM NEW.state)`,
    `  EXECUTE FUNCTION ${s}.${p}_key_state_guard();`,
    '',
    '-- public_key is the raw ML-KEM key, followed by the raw X25519 key in the hybrid variants.',
    '-- public_key_fingerprint is what keyFingerprintSha256 returns and the directory signature covers.',
    `CREATE TABLE IF NOT EXISTS ${s}.${p}_recipient_keys (`,
    `  tenant_id TEXT NOT NULL,`,
    `  key_id TEXT NOT NULL,`,
    `  kem_variant TEXT NOT NULL CHECK (kem_variant IN (${quoted(Object.keys(publicKeyBytes))})),`,
    `  public_key BYTEA NOT NULL,`,
    `  public_key_sha256 BYTEA GENERATED ALWAYS AS (sha256(public_key)) STORED,`,
    `  public_key_fingerprint BYTEA NOT NULL CHECK (octet_length(public_key_fingerprint) = 32),`,
    `  directory_sig BYTEA NOT NULL,`,
    `  directory_sig_sha256 BYTEA GENERATED ALWAYS AS (sha256(directory_sig)) STORED,`,
    `  issued_at TIMESTAMPTZ NOT NULL,`,
    `  expires_at TIMESTAMPTZ NOT NULL,`,
    `  PRIMARY KEY (tenant_id, key_id),`,
    `  CHECK (octet_length(public_key) = ${byVariant(publicKeyBytes)})`,
    `);`,
    `ALTER TABLE ${s}.${p}_recipient_keys ALTER COLUMN public_key SET STORAGE EXTERNAL;`,
    `ALTER TABLE ${s}.${p}_recipient_keys ALTER COLUMN directory_sig SET STORAGE EXTERNAL;`,
    `CREATE INDEX IF NOT EXISTS ${p}_recipient_keys_pk_hash_idx ON ${s}.${p}_recipient_keys (public_key_sha256);`,
    `CREATE INDEX IF NOT EXISTS ${p}_recipient_keys_sig_hash_idx ON ${s}.${p}_recipient_keys (directory_sig_sha256);`,
    '',
    '-- One row per encrypted value. table_name, row_id, column_name and key_version are the values given',
    '-- to encryptEnvelope. The unique index makes a second save of the same cell replace the first',
    '-- (INSERT ... ON CONFLICT DO UPDATE) instead of adding a row that a read may or may not pick.',
    '-- The foreign key keeps a row of one tenant from pointing at a key of another.',
    `CREATE TABLE IF NOT EXISTS ${s}.${p}_envelopes (`,
    `  id UUID PRIMARY KEY,`,
    `  tenant_id TEXT NOT NULL,`,
    `  key_id TEXT NOT NULL,`,
    `  epoch TEXT NOT NULL,`,
    `  table_name TEXT NOT NULL,`,
    `  row_id TEXT NOT NULL,`,
    `  column_name TEXT NOT NULL,`,
    `  key_version TEXT NOT NULL,`,
    `  envelope_version SMALLINT NOT NULL DEFAULT 1 CHECK (envelope_version = 1),`,
    `  alg TEXT NOT NULL DEFAULT 'AES-256-GCM-CTX' CHECK (alg = 'AES-256-GCM-CTX'),`,
    `  iv BYTEA NOT NULL CHECK (octet_length(iv) = 12),`,
    `  ciphertext BYTEA NOT NULL,`,
    `  auth_tag BYTEA NOT NULL CHECK (octet_length(auth_tag) = 16),`,
    `  commit_tag BYTEA NOT NULL CHECK (octet_length(commit_tag) = 48),`,
    `  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),`,
    `  FOREIGN KEY (tenant_id, key_id, epoch) REFERENCES ${s}.${p}_key_lifecycle (tenant_id, key_id, epoch)`,
    `);`,
    `ALTER TABLE ${s}.${p}_envelopes ALTER COLUMN ciphertext SET STORAGE EXTERNAL;`,
    `CREATE UNIQUE INDEX IF NOT EXISTS ${p}_envelopes_cell_idx ON ${s}.${p}_envelopes (tenant_id, table_name, row_id, column_name);`,
  ].join('\n');
}

// ---------------------------------------------------------------------------
// 4. Async Hedged ML-DSA / SLH-DSA Signer, RFC 9964 PQ-JWT, BFF Session, Backup Wrapper
// ---------------------------------------------------------------------------

// Context support starts in Node 24.8. Signature-only providers do not need
// ML-KEM, raw seeds or encapsulation. Operations still validate the native key.
function requirePqSignatureApi() {
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 24 || (major === 24 && minor < 8) ||
      typeof crypto.sign !== 'function' || typeof crypto.verify !== 'function') {
    throw kitError('PQC_UNSUPPORTED_RUNTIME', 'Native PQ signature APIs require Node.js 24.8+ with a compatible provider.');
  }
}

async function signPqAsync(privateKey, payload, options = {}) {
  requirePqSignatureApi();
  if (!privateKey || privateKey.type !== 'private' || !PQC_SIGNER_TYPES.has(privateKey.asymmetricKeyType)) {
    throw kitError('PQC_INVALID_KEY', 'signPqAsync requires a native FIPS 204/205 PQC private key');
  }
  if (options.deterministic === true || options.hedged === false) {
    throw kitError(
      'PQC_DETERMINISTIC_FORBIDDEN',
      'Deterministic ML-DSA signing is forbidden by default against fault-injection attacks (ePrint 2025/904); use hedged mode.',
    );
  }
  const msg = toBuffer(payload, 'payload');
  assertOneShotSize(msg.length, 'payload');
  const ctx = options.context !== undefined ? toBuffer(options.context, 'context') : Buffer.alloc(0);
  if (ctx.length > 255) {
    throw kitError('PQC_CONTEXT_TOO_LONG', 'FIPS 204/205 context must be at most 255 bytes');
  }
  const signOpts = ctx.length ? { key: privateKey, context: ctx } : { key: privateKey };
  // Key-pair binding before signing: a caller that supplies the verification key gets an explicit
  // mismatch error instead of a signature under a key nobody can verify (CVE-2026-115408 class).
  if (options.publicKey !== undefined) {
    if (!verifyKeyPairConsistency(privateKey, options.publicKey)) {
      throw kitError('PQC_SIGN_KEY_MISMATCH', 'Signing private key does not belong to the supplied public key');
    }
  }
  let sig = await signAsync(null, msg, signOpts);
  // Functional regression hook for the fault-detection path (ePrint 2025/181 combined fault
  // countermeasures): flipping one signature bit must be caught by the sign-then-verify guard.
  // This only forces the guard to throw; production callers never set simulateFault.
  if (options.simulateFault === true) {
    sig = Buffer.from(sig);
    sig[sig.length - 1] ^= 0x01;
  }
  // Fault-injection countermeasure (sign-then-verify, ePrint 2025/904).
  if (options.verifyAfterSign !== false) {
    const pub = options.publicKey || crypto.createPublicKey(privateKey);
    const verifyOpts = ctx.length ? { key: pub, context: ctx } : { key: pub };
    const ok = await verifyAsync(null, msg, verifyOpts, sig);
    if (!ok) {
      throw kitError('PQC_SIGN_FAULT_DETECTED', 'Post-sign self-verification failed; possible signing fault');
    }
  }
  return sig;
}

async function verifyPqAsync(publicKey, payload, signature, options = {}) {
  requirePqSignatureApi();
  if (!publicKey || publicKey.type !== 'public' || !PQC_SIGNER_TYPES.has(publicKey.asymmetricKeyType)) {
    return false;
  }
  const msg = toBuffer(payload, 'payload');
  // false means "the signature is wrong". Data that could not be checked at all is an error instead.
  assertOneShotSize(msg.length, 'payload');
  const sig = toBuffer(signature, 'signature');
  const ctx = options.context !== undefined ? toBuffer(options.context, 'context') : Buffer.alloc(0);
  if (ctx.length > 255) return false;
  const verifyOpts = ctx.length ? { key: publicKey, context: ctx } : { key: publicKey };
  try {
    return await verifyAsync(null, msg, verifyOpts, sig);
  } catch {
    return false;
  }
}

function b64urlEncode(buf) {
  return Buffer.from(buf).toString('base64url');
}

function b64urlDecode(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw kitError('PQC_INVALID_JWT', 'Invalid base64url segment');
  }
  return Buffer.from(str, 'base64url');
}

function exportAkpJwk(publicKey, alg) {
  requireNativePqc();
  const spec = PQ_JWT_ALGS[alg];
  if (!spec) throw kitError('PQC_UNSUPPORTED_VARIANT', `Unsupported RFC 9964 PQ-JWT alg: ${alg}`);
  if (!publicKey || publicKey.asymmetricKeyType !== spec.keyType) {
    throw kitError('PQC_INVALID_KEY', `Expected ${spec.keyType} public key for ${alg}`);
  }
  const pubRaw = rawPublicBytes(publicKey);
  return {
    kty: 'AKP',
    alg,
    pub: b64urlEncode(pubRaw),
    use: 'sig',
  };
}

// RFC 7519 4.1.3: "aud" is one string or an array of strings, compared letter for letter.
// Returns the list of values, or null for any other shape.
function stringList(value) {
  const list = Array.isArray(value) ? Array.from(value) : [value];
  return list.every((item) => typeof item === 'string') ? list : null;
}

function isLeftOut(value) {
  return value === undefined || value === null || (Array.isArray(value) && value.length === 0) ||
    (typeof value === 'string' && !value.trim());
}

// The names a caller asks for, or null when the value names nothing usable.
function expectedNames(value) {
  const list = isLeftOut(value) ? null : stringList(value);
  return list && list.every((item) => item.trim()) ? list : null;
}

const JWT_SIGN_OPTIONS = new Set(['alg', 'kid', 'context', 'expiresInSeconds', 'nowSeconds', 'audience']);
const JWT_VERIFY_OPTIONS = new Set(['algorithms', 'audience', 'issuer', 'context', 'nowSeconds', 'maxClockSkewSeconds']);

// An option the function does not know would be ignored, and the caller would believe it was checked.
function assertKnownOptions(name, options, known) {
  for (const key of Object.keys(options)) {
    if (!known.has(key)) throw kitError('PQC_INVALID_INPUT', `${name} does not know the option ${JSON.stringify(key)}`);
  }
}

// The audience to sign: claims.aud or the audience option. A token without one is refused here, where
// the mistake is made, because verifyPqJwt would refuse it later anyway.
function signedAudience(claimed, option) {
  const given = [claimed, option].filter((value) => !isLeftOut(value));
  if (given.length === 0) {
    throw kitError('PQC_AUDIENCE_REQUIRED', 'signPqJwt requires an audience: claims.aud or the audience option');
  }
  const [first, second = first] = given.map(expectedNames);
  if (!first || !second) {
    throw kitError('PQC_INVALID_INPUT', 'aud must be a non-empty string or an array of non-empty strings');
  }
  if (first.some((item) => !second.includes(item)) || second.some((item) => !first.includes(item))) {
    throw kitError('PQC_INVALID_INPUT', 'claims.aud and the audience option name different audiences');
  }
  return given[0];
}

// claims.iat and claims.exp are always replaced by the signing time and expiresInSeconds.
async function signPqJwt(claims, privateKey, options = {}) {
  const { alg = 'ML-DSA-65', kid, context = DEFAULT_JWT_CONTEXT, expiresInSeconds = 900, nowSeconds, audience } = options;
  requireNativePqc();
  assertKnownOptions('signPqJwt', options, JWT_SIGN_OPTIONS);
  if (!claims || typeof claims !== 'object' || Array.isArray(claims)) {
    throw kitError('PQC_INVALID_INPUT', 'PQ-JWT claims must be a plain object');
  }
  if (!Number.isFinite(expiresInSeconds) || expiresInSeconds <= 0) {
    throw kitError('PQC_INVALID_INPUT', 'expiresInSeconds must be a positive finite number');
  }
  if (nowSeconds !== undefined && !Number.isInteger(nowSeconds)) {
    throw kitError('PQC_INVALID_INPUT', 'nowSeconds must be an integer Unix timestamp');
  }
  const spec = PQ_JWT_ALGS[alg];
  if (!spec) throw kitError('PQC_UNSUPPORTED_VARIANT', `Unsupported RFC 9964 PQ-JWT alg: ${alg}`);
  if (!privateKey || privateKey.type !== 'private' || privateKey.asymmetricKeyType !== spec.keyType) {
    throw kitError('PQC_INVALID_KEY', `Expected ${spec.keyType} private key for ${alg}`);
  }
  const now = nowSeconds !== undefined ? nowSeconds : Math.floor(Date.now() / 1000);
  const header = kid ? { alg, typ: 'JWT', kid: String(kid) } : { alg, typ: 'JWT' };
  const payload = { ...claims, iat: now, exp: Math.floor(now + expiresInSeconds) };
  payload.aud = signedAudience(payload.aud, audience);
  const signingInput = `${b64urlEncode(JSON.stringify(header))}.${b64urlEncode(JSON.stringify(payload))}`;
  const sig = await signPqAsync(privateKey, Buffer.from(signingInput, 'ascii'), { context, verifyAfterSign: true });
  const token = `${signingInput}.${b64urlEncode(sig)}`;
  return {
    token,
    alg,
    tokenBytes: Buffer.byteLength(token, 'ascii'),
    exceedsCookieLimit: Buffer.byteLength(token, 'ascii') > 4096,
  };
}

// audience is this service's own name, or a list of names it answers to. It is required: a token that
// another service was meant to receive has a valid signature too. issuer works the same way and is
// checked when it is given.
async function verifyPqJwt(token, publicKey, options = {}) {
  const { algorithms, audience, context = DEFAULT_JWT_CONTEXT, nowSeconds, maxClockSkewSeconds = 30 } = options;
  requireNativePqc();
  if (!Array.isArray(algorithms) || algorithms.length === 0) {
    throw kitError('PQC_ALLOWLIST_REQUIRED', 'verifyPqJwt requires a non-empty algorithms allowlist');
  }
  const accepted = expectedNames(audience);
  if (!accepted) {
    throw kitError('PQC_AUDIENCE_REQUIRED', 'verifyPqJwt requires the audience option: a non-empty string or an array of them');
  }
  assertKnownOptions('verifyPqJwt', options, JWT_VERIFY_OPTIONS);
  // issuer: undefined, for example from an unset environment variable, must not switch the check off.
  const issuers = Object.hasOwn(options, 'issuer') ? expectedNames(options.issuer) : undefined;
  if (issuers === null) {
    throw kitError('PQC_INVALID_INPUT', 'issuer was given but is not a non-empty string or an array of them');
  }
  if (!Number.isFinite(maxClockSkewSeconds) || maxClockSkewSeconds < 0) {
    throw kitError('PQC_INVALID_INPUT', 'maxClockSkewSeconds must be a non-negative finite number');
  }
  if (nowSeconds !== undefined && !Number.isFinite(nowSeconds)) {
    throw kitError('PQC_INVALID_INPUT', 'nowSeconds must be a finite Unix timestamp');
  }
  for (const a of algorithms) {
    if (!Object.hasOwn(PQ_JWT_ALGS, a)) {
      throw kitError('PQC_UNSUPPORTED_VARIANT', `Algorithm not permitted in PQ-JWT allowlist: ${a}`);
    }
  }
  if (typeof token !== 'string') throw kitError('PQC_INVALID_JWT', 'Token must be a string');
  const parts = token.split('.');
  if (parts.length !== 3) throw kitError('PQC_INVALID_JWT', 'Malformed JWT compact serialization');
  let header;
  let payload;
  let sig;
  try {
    header = JSON.parse(b64urlDecode(parts[0]).toString('utf8'));
    payload = JSON.parse(b64urlDecode(parts[1]).toString('utf8'));
    sig = b64urlDecode(parts[2]);
  } catch {
    throw kitError('PQC_INVALID_JWT', 'Unable to decode JWT segments');
  }
  if (!header || typeof header !== 'object' || Array.isArray(header)) {
    throw kitError('PQC_INVALID_JWT', 'JWT header must be a JSON object');
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw kitError('PQC_INVALID_JWT', 'JWT payload must be a JSON object');
  }
  if (typeof header.alg !== 'string' || !algorithms.includes(header.alg)) {
    throw kitError('PQC_DISALLOWED_ALG', 'JWT header alg is not in the pinned PQ allowlist');
  }
  // RFC 7515 4.1.11: a token that names an extension the verifier does not know must be refused.
  // This kit knows no extension.
  if (Object.hasOwn(header, 'crit')) {
    throw kitError('PQC_INVALID_JWT', 'PQ-JWT names a critical header extension, which this kit does not support');
  }
  const spec = PQ_JWT_ALGS[header.alg];
  if (!publicKey || publicKey.type !== 'public' || publicKey.asymmetricKeyType !== spec.keyType || sig.length !== spec.sigBytes) {
    throw kitError('PQC_INVALID_SIGNATURE', 'JWT key type or signature length mismatch');
  }
  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'ascii');
  const ok = await verifyPqAsync(publicKey, signingInput, sig, { context });
  if (!ok) throw kitError('PQC_INVALID_SIGNATURE', 'PQ-JWT ML-DSA signature verification failed');
  const now = nowSeconds !== undefined ? Number(nowSeconds) : Math.floor(Date.now() / 1000);
  // A token without exp would be valid forever.
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    throw kitError('PQC_INVALID_JWT', 'PQ-JWT must carry a numeric exp claim');
  }
  // RFC 7519 4.1.4: not accepted on or after this time.
  if (now >= payload.exp + maxClockSkewSeconds) {
    throw kitError('PQC_TOKEN_EXPIRED', 'PQ-JWT has expired');
  }
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf)) {
      throw kitError('PQC_INVALID_JWT', 'PQ-JWT nbf claim must be a finite number');
    }
    if (now + maxClockSkewSeconds < payload.nbf) {
      throw kitError('PQC_TOKEN_NOT_YET_VALID', 'PQ-JWT is not yet valid');
    }
  }
  const audiences = payload.aud === undefined ? [] : stringList(payload.aud);
  if (!audiences) throw kitError('PQC_INVALID_JWT', 'PQ-JWT aud claim must be a string or an array of strings');
  if (!audiences.some((item) => accepted.includes(item))) {
    throw kitError('PQC_AUDIENCE_MISMATCH', 'PQ-JWT was not issued for this audience');
  }
  if (issuers && !issuers.includes(payload.iss)) {
    throw kitError('PQC_ISSUER_MISMATCH', 'PQ-JWT was not issued by an expected issuer');
  }
  return { header, payload };
}

// BFF 32-byte opaque session cookie helper (Control 43: avoids 4,096 B browser cookie limit).
function generateOpaqueSessionToken(bytes = 32) {
  if (!Number.isInteger(bytes) || bytes < 32 || bytes > 64) {
    throw kitError('PQC_INVALID_INPUT', 'Opaque session token must be 32..64 random bytes');
  }
  return crypto.randomBytes(bytes).toString('base64url');
}

function hashOpaqueSessionToken(token) {
  if (typeof token !== 'string' || token.length < 32) {
    throw kitError('PQC_INVALID_INPUT', 'Opaque session token is too short');
  }
  return crypto.createHash('sha256').update(token, 'utf8').digest();
}

function verifyOpaqueSessionToken(token, expectedHashBuf) {
  if (!Buffer.isBuffer(expectedHashBuf) || expectedHashBuf.length !== 32) return false;
  try {
    const actual = hashOpaqueSessionToken(token);
    return crypto.timingSafeEqual(actual, expectedHashBuf);
  } catch {
    return false;
  }
}

// Control 57: Backup / WAL ML-KEM hybrid envelope wrapper.
// This gives secrecy, not origin: everyone who has the public key can make a backup that opens.
// A backup also needs signBackupArtifact, and openVerifiedBackupArtifact to open it.
async function wrapBackupArtifact(recipientPublicBundle, data, { backupId, walStartLsn = '0/0', createdAt } = {}) {
  if (typeof backupId !== 'string' || !backupId.trim()) {
    throw kitError('PQC_INVALID_INPUT', 'backupId is required for backup/WAL PQ wrapping');
  }
  // createdAt is bound into the encryption as text. A Date becomes an ISO string first, because that
  // is what JSON storage turns it into and the stored value has to open the bundle again.
  const ts = createdAt instanceof Date ? timeText(createdAt, 'createdAt') : createdAt || new Date().toISOString();
  assertBindingValue('createdAt', ts);
  const plaintext = toBuffer(data, 'data');
  assertOneShotSize(plaintext.length, 'backup data');
  const dek = crypto.randomBytes(32);
  try {
    // The data first, before anything is awaited: a caller may reuse its buffer for the next part.
    const payload = encryptEnvelope({
      dek,
      plaintext,
      table: 'pg_backup_wal',
      rowId: backupId,
      column: String(walStartLsn),
      keyVersion: ts,
    });
    const wrappedDek = await wrapTenantDek(recipientPublicBundle, dek, {
      tenantId: 'pg-backup-wal',
      epoch: ts,
      keyId: backupId,
    });
    return {
      schema: BACKUP_SCHEMA,
      backupId,
      walStartLsn: String(walStartLsn),
      createdAt: ts,
      wrappedDek,
      payload,
    };
  } finally {
    wipeBuffers(dek);
  }
}

// Every field that wrapBackupArtifact writes, in a fixed order and each with its length in front, so
// that bytes cannot move from one field to the next without changing the result.
function canonicalBackupBytes(bundle) {
  const { schema, backupId, walStartLsn, createdAt, wrappedDek, payload } = bundle ?? {};
  const { encapsulation, wrapped } = wrappedDek ?? {};
  const { variant, mlkemCiphertext, x25519EphemeralPublic } = encapsulation ?? {};
  if (schema !== BACKUP_SCHEMA || typeof backupId !== 'string' || typeof walStartLsn !== 'string' ||
      !isBindingValue(createdAt) || typeof variant !== 'string' || !Buffer.isBuffer(mlkemCiphertext) ||
      !Buffer.isBuffer(x25519EphemeralPublic) || !isEnvelope(wrapped) || !isEnvelope(payload)) {
    throw kitError('PQC_INVALID_CIPHERTEXT', 'Expected the complete bundle returned by wrapBackupArtifact');
  }
  const envelopeFields = (e) => [String(e.version), e.alg, e.keyVersion, e.iv, e.ciphertext, e.authTag, e.commitTag];
  const fields = [
    schema, backupId, walStartLsn, String(createdAt),
    variant, mlkemCiphertext, x25519EphemeralPublic, ...envelopeFields(wrapped), ...envelopeFields(payload),
  ].map((field) => (Buffer.isBuffer(field) ? field : Buffer.from(field, 'utf8')));
  const total = fields.reduce((sum, bytes) => sum + 4 + bytes.length, 0);
  // Before the lengths are written: a field of 4 GiB does not fit into its four length bytes.
  assertOneShotSize(total, 'The backup bundle');
  const chunks = fields.flatMap((bytes) => {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length, 0);
    return [length, bytes];
  });
  return Buffer.concat(chunks, total);
}

// Returns the signature as a Buffer. Keep the signing key away from the place that stores backups.
async function signBackupArtifact(privateKey, bundle) {
  requirePqSignatureApi();
  return signPqAsync(privateKey, canonicalBackupBytes(bundle), { context: BACKUP_SIGN_CONTEXT });
}

// true only when this key signed every field of this bundle. An incomplete bundle or a missing
// signature gives false as well. Without await the answer is a Promise, which every if takes for true:
// openVerifiedBackupArtifact checks and opens in one call and cannot be misread that way.
async function verifyBackupArtifact(publicKey, bundle, signature) {
  requirePqSignatureApi();
  if (!(signature instanceof Uint8Array)) return false;
  let bytes;
  try {
    bytes = canonicalBackupBytes(bundle);
  } catch (err) {
    if (err.code === 'PQC_INPUT_TOO_LARGE') throw err;
    return false;
  }
  return verifyPqAsync(publicKey, bytes, signature, { context: BACKUP_SIGN_CONTEXT });
}

// Opens without looking at a signature. Use openVerifiedBackupArtifact for a signed backup.
function unwrapBackupArtifact(recipientPrivateBundle, bundle) {
  if (!bundle || bundle.schema !== BACKUP_SCHEMA) {
    throw kitError('PQC_INVALID_CIPHERTEXT', 'Unsupported backup PQ envelope schema');
  }
  // v0.31.0 also took a Date here and bound its String() text. Such a bundle must stay readable.
  const createdAt = bundle.createdAt instanceof Date ? String(bundle.createdAt) : bundle.createdAt;
  let dek;
  try {
    dek = unwrapTenantDek(recipientPrivateBundle, bundle.wrappedDek, {
      tenantId: 'pg-backup-wal',
      epoch: createdAt,
      keyId: bundle.backupId,
    });
    return decryptEnvelope({
      dek,
      envelope: bundle.payload,
      table: 'pg_backup_wal',
      rowId: bundle.backupId,
      column: bundle.walStartLsn,
      keyVersion: createdAt,
    });
  } finally {
    wipeBuffers(dek);
  }
}

// Reads every field of a bundle once, so that the signature check and the opening see the same bundle
// whatever the caller does to its object in between. The encrypted data can be very large and stays the
// caller's Buffer: when its bytes change, they no longer match the tags copied here.
function ownBackupBundle(bundle) {
  const { schema, backupId, walStartLsn, createdAt, wrappedDek, payload } = bundle ?? {};
  const { encapsulation, wrapped } = wrappedDek ?? {};
  const { variant, mlkemCiphertext, x25519EphemeralPublic } = encapsulation ?? {};
  const copy = (value) => (Buffer.isBuffer(value) ? Buffer.from(value) : value);
  const ownEnvelope = (envelope) => {
    const { version, alg, keyVersion, iv, ciphertext, authTag, commitTag } = envelope ?? {};
    return { version, alg, keyVersion, iv: copy(iv), ciphertext, authTag: copy(authTag), commitTag: copy(commitTag) };
  };
  return {
    schema, backupId, walStartLsn, createdAt,
    wrappedDek: {
      encapsulation: { variant, mlkemCiphertext: copy(mlkemCiphertext), x25519EphemeralPublic: copy(x25519EphemeralPublic) },
      wrapped: ownEnvelope(wrapped),
    },
    payload: ownEnvelope(payload),
  };
}

// Checks the signature and only then opens the backup. All five fields are required. backupId is the
// backup the caller wants: any other backup by the same signer has a valid signature as well.
async function openVerifiedBackupArtifact({ signerPublicKey, signature, recipientPrivateBundle, bundle, backupId } = {}) {
  if (typeof backupId !== 'string' || !backupId.trim()) {
    throw kitError('PQC_INVALID_INPUT', 'backupId is required: the id of the backup you want to open');
  }
  // Otherwise a wrong argument would be reported as a wrong signature, and the backup would be suspected.
  if (signerPublicKey?.type !== 'public' || !PQC_SIGNER_TYPES.has(signerPublicKey.asymmetricKeyType)) {
    throw kitError('PQC_INVALID_KEY', 'signerPublicKey must be the public KeyObject (ML-DSA or SLH-DSA) of the backup signer');
  }
  const own = ownBackupBundle(bundle);
  const recipient = { ...recipientPrivateBundle };
  const bytes = canonicalBackupBytes(own);
  requireNativePqc();
  const signed = signature instanceof Uint8Array &&
    await verifyPqAsync(signerPublicKey, bytes, signature, { context: BACKUP_SIGN_CONTEXT });
  if (!signed) {
    throw kitError('PQC_INVALID_SIGNATURE', 'The backup was not opened: its signature is missing, wrong or made with another key');
  }
  if (own.backupId !== backupId) {
    throw kitError('PQC_BACKUP_ID_MISMATCH', 'The backup was not opened: it is signed, but it is not the one that backupId names');
  }
  return unwrapBackupArtifact(recipient, own);
}

// ---------------------------------------------------------------------------
// 5. v0.33.0: Composite Hybrid Signatures (ML-DSA + Ed25519), RFC 9864 Guard,
//    Sender-Authenticated HPKE, and STREAM Online Authenticated PQ Backup
// ---------------------------------------------------------------------------

// Ed25519 SPKI DER header (12 bytes) + 32-byte raw public key.
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function extractEd25519RawPublic(keyObj) {
  const spki = keyObj.export({ format: 'der', type: 'spki' });
  if (spki.length !== 44 || !spki.subarray(0, 12).equals(ED25519_SPKI_PREFIX)) {
    throw kitError('PQC_INVALID_KEY', 'Expected an Ed25519 SPKI public key');
  }
  return Buffer.from(spki.subarray(12));
}

function compositeSignFingerprint(variant, pqPublicKey, classicalPublicKey) {
  const pqRaw = rawPublicBytes(pqPublicKey);
  const clRaw = extractEd25519RawPublic(classicalPublicKey);
  return crypto
    .createHash('sha256')
    .update(lenPrefix(variant))
    .update(lenPrefix(pqRaw))
    .update(lenPrefix(clRaw))
    .digest('hex');
}

function readCompositePublicBundle(bundle) {
  const variant = bundle && bundle.variant;
  const spec = Object.hasOwn(COMPOSITE_SIG_VARIANTS, String(variant)) ? COMPOSITE_SIG_VARIANTS[variant] : undefined;
  if (!spec) throw kitError('PQC_UNSUPPORTED_VARIANT', `Unsupported composite signature variant: ${String(variant)}`);
  const { pqPublicKey, classicalPublicKey } = bundle;
  if (!pqPublicKey || pqPublicKey.type !== 'public' || pqPublicKey.asymmetricKeyType !== spec.pqAlg) {
    throw kitError('PQC_INVALID_KEY', `Expected ${spec.pqAlg} public key`);
  }
  if (!classicalPublicKey || classicalPublicKey.type !== 'public' || classicalPublicKey.asymmetricKeyType !== spec.classicalAlg) {
    throw kitError('PQC_INVALID_KEY', `Expected ${spec.classicalAlg} public key`);
  }
  const fingerprint = compositeSignFingerprint(variant, pqPublicKey, classicalPublicKey);
  return { variant, spec, pqPublicKey, classicalPublicKey, fingerprint };
}

// BUFF + LAMPS domain-separated pre-message binding variant, public-key fingerprint, context, and SHA-512(msg).
function compositePreMessage(spec, fingerprint, ctxBuf, payloadBuf) {
  const digest = crypto.createHash('sha512').update(payloadBuf).digest();
  return Buffer.concat([
    lenPrefix(spec.domain),
    lenPrefix(Buffer.from(fingerprint, 'ascii')),
    lenPrefix(ctxBuf),
    lenPrefix(digest),
  ]);
}

async function generateCompositeSignKeyPair(variant = 'MLDSA65-Ed25519') {
  requireNativePqc();
  const spec = Object.hasOwn(COMPOSITE_SIG_VARIANTS, variant) ? COMPOSITE_SIG_VARIANTS[variant] : undefined;
  if (!spec) throw kitError('PQC_UNSUPPORTED_VARIANT', `Unsupported composite signature variant: ${variant}`);
  const [pq, classical] = await Promise.all([
    generateKeyPairAsync(spec.pqAlg),
    generateKeyPairAsync(spec.classicalAlg),
  ]);
  if (!verifyKeyPairConsistency(pq.privateKey, pq.publicKey)) {
    throw kitError('PQC_KEYPAIR_INCONSISTENT', `Generated ${spec.pqAlg} key pair failed consistency proof`);
  }
  if (!verifyKeyPairConsistency(classical.privateKey, classical.publicKey)) {
    throw kitError('PQC_KEYPAIR_INCONSISTENT', `Generated ${spec.classicalAlg} key pair failed consistency proof`);
  }
  const publicKeyFingerprint = compositeSignFingerprint(variant, pq.publicKey, classical.publicKey);
  return {
    variant,
    publicBundle: {
      variant,
      pqPublicKey: pq.publicKey,
      classicalPublicKey: classical.publicKey,
      publicKeyFingerprint,
    },
    privateBundle: holdsPrivateKeys({
      variant,
      pqPrivateKey: pq.privateKey,
      pqPublicKey: pq.publicKey,
      classicalPrivateKey: classical.privateKey,
      classicalPublicKey: classical.publicKey,
      publicKeyFingerprint,
    }),
  };
}

async function signCompositePqAsync(privateBundle, payload, options = {}) {
  requireNativePqc();
  if (options.deterministic === true || options.hedged === false) {
    throw kitError(
      'PQC_DETERMINISTIC_FORBIDDEN',
      'Deterministic ML-DSA signing is forbidden (ePrint 2025/904); composite ML-DSA signing enforces hedged mode.',
    );
  }
  const variant = privateBundle && privateBundle.variant;
  const spec = Object.hasOwn(COMPOSITE_SIG_VARIANTS, String(variant)) ? COMPOSITE_SIG_VARIANTS[variant] : undefined;
  if (!spec) throw kitError('PQC_UNSUPPORTED_VARIANT', `Unsupported composite signature variant: ${String(variant)}`);
  const { pqPrivateKey, classicalPrivateKey } = privateBundle;
  if (!pqPrivateKey || pqPrivateKey.type !== 'private' || pqPrivateKey.asymmetricKeyType !== spec.pqAlg) {
    throw kitError('PQC_INVALID_KEY', `Expected ${spec.pqAlg} private key`);
  }
  if (!classicalPrivateKey || classicalPrivateKey.type !== 'private' || classicalPrivateKey.asymmetricKeyType !== spec.classicalAlg) {
    throw kitError('PQC_INVALID_KEY', `Expected ${spec.classicalAlg} private key`);
  }
  const pqPub = crypto.createPublicKey(pqPrivateKey);
  const clPub = crypto.createPublicKey(classicalPrivateKey);
  if (privateBundle.pqPublicKey && !verifyKeyPairConsistency(pqPrivateKey, privateBundle.pqPublicKey)) {
    throw kitError('PQC_SIGN_KEY_MISMATCH', 'Composite ML-DSA private key does not match bundled public key');
  }
  if (privateBundle.classicalPublicKey && !verifyKeyPairConsistency(classicalPrivateKey, privateBundle.classicalPublicKey)) {
    throw kitError('PQC_SIGN_KEY_MISMATCH', 'Composite Ed25519 private key does not match bundled public key');
  }
  const msg = toBuffer(payload, 'payload');
  assertOneShotSize(msg.length, 'payload');
  const ctx = options.context !== undefined ? toBuffer(options.context, 'context') : Buffer.alloc(0);
  if (ctx.length > 255) throw kitError('PQC_CONTEXT_TOO_LONG', 'Composite signature context must be at most 255 bytes');
  const fingerprint = compositeSignFingerprint(variant, pqPub, clPub);
  const preMsg = compositePreMessage(spec, fingerprint, ctx, msg);
  const domainCtx = Buffer.from(spec.domain, 'ascii');
  const [pqSignature, classicalSignature] = await Promise.all([
    signPqAsync(pqPrivateKey, preMsg, {
      context: domainCtx,
      publicKey: pqPub,
      verifyAfterSign: options.verifyAfterSign !== false,
    }),
    signAsync(null, preMsg, classicalPrivateKey),
  ]);
  if (options.verifyAfterSign !== false) {
    const clOk = await verifyAsync(null, preMsg, clPub, classicalSignature);
    if (!clOk) throw kitError('PQC_SIGN_FAULT_DETECTED', 'Post-sign Ed25519 verification failed');
  }
  return {
    variant,
    publicKeyFingerprint: fingerprint,
    pqSignature,
    classicalSignature,
  };
}

// Strict AND verification: both the ML-DSA and Ed25519 signatures must pass over the BUFF pre-message.
async function verifyCompositePqAsync(publicBundle, payload, compositeSignature, options = {}) {
  requireNativePqc();
  if (!compositeSignature || typeof compositeSignature !== 'object') return false;
  let info;
  try {
    info = readCompositePublicBundle(publicBundle);
  } catch {
    return false;
  }
  const { variant, spec, pqPublicKey, classicalPublicKey, fingerprint } = info;
  if (compositeSignature.variant !== variant) return false;
  if (typeof publicBundle.publicKeyFingerprint === 'string' && publicBundle.publicKeyFingerprint) {
    const a = Buffer.from(publicBundle.publicKeyFingerprint, 'utf8');
    const b = Buffer.from(fingerprint, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  }
  if (typeof compositeSignature.publicKeyFingerprint !== 'string') return false;
  {
    const a = Buffer.from(compositeSignature.publicKeyFingerprint, 'utf8');
    const b = Buffer.from(fingerprint, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  }
  const rawPqSig = compositeSignature.pqSignature;
  const rawClSig = compositeSignature.classicalSignature;
  const pqSig = Buffer.isBuffer(rawPqSig)
    ? Buffer.from(rawPqSig)
    : rawPqSig instanceof Uint8Array
      ? Buffer.from(rawPqSig)
      : null;
  const clSig = Buffer.isBuffer(rawClSig)
    ? Buffer.from(rawClSig)
    : rawClSig instanceof Uint8Array
      ? Buffer.from(rawClSig)
      : null;
  if (!pqSig || pqSig.length !== spec.pqSigBytes) return false;
  if (!clSig || clSig.length !== spec.classicalSigBytes) return false;
  const msg = toBuffer(payload, 'payload');
  assertOneShotSize(msg.length, 'payload');
  const ctx = options.context !== undefined ? toBuffer(options.context, 'context') : Buffer.alloc(0);
  if (ctx.length > 255) return false;
  const preMsg = compositePreMessage(spec, fingerprint, ctx, msg);
  const domainCtx = Buffer.from(spec.domain, 'ascii');
  try {
    const [pqOk, clOk] = await Promise.all([
      verifyPqAsync(pqPublicKey, preMsg, pqSig, { context: domainCtx }),
      verifyAsync(null, preMsg, classicalPublicKey, clSig),
    ]);
    return Boolean(pqOk && clOk);
  } catch {
    return false;
  }
}

// RFC 9864: rejects polymorphic/ambiguous legacy JOSE/COSE alg identifiers in PQ verification paths.
function assertFullySpecifiedPqAlg(alg) {
  if (typeof alg !== 'string' || !alg.trim()) {
    throw kitError('PQC_INVALID_INPUT', 'Algorithm identifier must be a non-empty string');
  }
  if (POLYMORPHIC_JOSE_ALGS.has(alg)) {
    throw kitError(
      'PQC_NON_FULLY_SPECIFIED_ALG',
      `Algorithm "${alg}" is polymorphic or classical and prohibited on RFC 9864 PQ-JWT/COSE paths; use ML-DSA-44/65/87.`,
    );
  }
  if (!Object.hasOwn(PQ_JWT_ALGS, alg)) {
    throw kitError('PQC_UNSUPPORTED_VARIANT', `Unsupported RFC 9864 PQ-JWT alg: ${alg}`);
  }
  return PQ_JWT_ALGS[alg];
}

// Sender-authenticated HPKE: Encrypt-then-Sign over the ciphertext, enc, recipient fingerprint, AAD, and info.
function canonicalHpkeAuthBytes({ kem, aead, recipientFingerprint, enc, ciphertext, aad, info }) {
  return Buffer.concat([
    lenPrefix('node-pg-defense/hpke-auth/v1'),
    lenPrefix(kem),
    lenPrefix(aead),
    lenPrefix(recipientFingerprint),
    lenPrefix(enc),
    lenPrefix(ciphertext),
    lenPrefix(aad),
    lenPrefix(info),
  ]);
}

async function hpkeSealAuthenticated({
  recipientPublicKey,
  signerPrivateKey,
  plaintext,
  aad = HPKE_EMPTY,
  info = HPKE_EMPTY,
  kem = 'ml-kem-768',
  aead = 'aes-256-gcm',
} = {}) {
  requireNativePqc();
  if (!signerPrivateKey) throw kitError('PQC_INVALID_KEY', 'signerPrivateKey is required for hpkeSealAuthenticated');
  const sealed = hpkeSeal({ recipientPublicKey, plaintext, aad, info, kem, aead });
  const aadBuf = toBuffer(aad, 'aad');
  const infoBuf = toBuffer(info, 'info');
  const recipientFingerprint = keyFingerprintSha256(recipientPublicKey);
  const authBytes = canonicalHpkeAuthBytes({
    kem: sealed.kem,
    aead: sealed.aead,
    recipientFingerprint,
    enc: sealed.enc,
    ciphertext: sealed.ciphertext,
    aad: aadBuf,
    info: infoBuf,
  });
  const isComposite = Boolean(signerPrivateKey.pqPrivateKey && signerPrivateKey.classicalPrivateKey);
  const signature = isComposite
    ? await signCompositePqAsync(signerPrivateKey, authBytes, { context: HPKE_AUTH_SIGN_CONTEXT })
    : await signPqAsync(signerPrivateKey, authBytes, { context: HPKE_AUTH_SIGN_CONTEXT, verifyAfterSign: true });
  return {
    ...sealed,
    recipientFingerprint,
    signatureKind: isComposite ? 'composite' : 'pqc',
    signature,
  };
}

async function hpkeOpenAuthenticated({
  recipientPrivateKey,
  signerPublicKey,
  enc,
  ciphertext,
  signature,
  signatureKind = 'pqc',
  aad = HPKE_EMPTY,
  info = HPKE_EMPTY,
  kem = 'ml-kem-768',
  aead = 'aes-256-gcm',
} = {}) {
  requireNativePqc();
  if (typeof kem !== 'string' || !Object.hasOwn(HPKE_KEMS, kem)) {
    throw kitError('PQC_UNSUPPORTED_VARIANT', `Unsupported HPKE KEM: ${String(kem)}`);
  }
  if (typeof aead !== 'string' || !Object.hasOwn(HPKE_AEADS, aead)) {
    throw kitError('PQC_UNSUPPORTED_VARIANT', `Unsupported HPKE AEAD: ${String(aead)}`);
  }
  if (!recipientPrivateKey || recipientPrivateKey.type !== 'private' || recipientPrivateKey.asymmetricKeyType !== kem) {
    throw kitError('PQC_INVALID_KEY', `Expected ${kem} private key`);
  }
  if (signatureKind === 'composite') {
    readCompositePublicBundle(signerPublicKey);
  } else if (signatureKind === 'pqc') {
    if (signerPublicKey?.type !== 'public' || !PQC_SIGNER_TYPES.has(signerPublicKey.asymmetricKeyType)) {
      throw kitError('PQC_INVALID_KEY', 'signerPublicKey must be a public ML-DSA or SLH-DSA KeyObject');
    }
  } else {
    throw kitError('PQC_INVALID_INPUT', `Unsupported signatureKind: ${String(signatureKind)}`);
  }
  if (!Buffer.isBuffer(enc) || !Buffer.isBuffer(ciphertext)) {
    throw kitError('PQC_INVALID_CIPHERTEXT', 'enc and ciphertext must be Buffers');
  }
  // Snapshot mutable caller buffers before signature verification to eliminate TOCTOU.
  const encBuf = Buffer.from(enc);
  const ctBuf = Buffer.from(ciphertext);
  const aadBuf = Buffer.from(toBuffer(aad, 'aad'));
  const infoBuf = Buffer.from(toBuffer(info, 'info'));
  const derivedRecipientPub = crypto.createPublicKey(recipientPrivateKey);
  const recipientFingerprint = keyFingerprintSha256(derivedRecipientPub);
  const authBytes = canonicalHpkeAuthBytes({
    kem,
    aead,
    recipientFingerprint,
    enc: encBuf,
    ciphertext: ctBuf,
    aad: aadBuf,
    info: infoBuf,
  });
  let valid = false;
  if (signatureKind === 'composite') {
    valid = await verifyCompositePqAsync(signerPublicKey, authBytes, signature, { context: HPKE_AUTH_SIGN_CONTEXT });
  } else {
    valid = signature instanceof Uint8Array &&
      await verifyPqAsync(signerPublicKey, authBytes, signature, { context: HPKE_AUTH_SIGN_CONTEXT });
  }
  if (!valid) {
    throw kitError('PQC_INVALID_SIGNATURE', 'Authenticated HPKE sender signature verification failed');
  }
  return hpkeOpen({ recipientPrivateKey, enc: encBuf, ciphertext: ctBuf, aad: aadBuf, info: infoBuf, kem, aead });
}

const STREAM_NONCE_PREFIX_B64_RE = /^[A-Za-z0-9+/]{10}==$/;

function decodeStreamNoncePrefix(b64) {
  if (typeof b64 !== 'string' || !STREAM_NONCE_PREFIX_B64_RE.test(b64)) {
    throw kitError('PQC_INVALID_CIPHERTEXT', 'STREAM noncePrefixB64 must be canonical base64 for 7 bytes');
  }
  const buf = Buffer.from(b64, 'base64');
  if (buf.length !== 7 || buf.toString('base64') !== b64) {
    throw kitError('PQC_INVALID_CIPHERTEXT', 'STREAM noncePrefixB64 must be canonical base64 for 7 bytes');
  }
  return buf;
}

// Clones every field and buffer of a STREAM manifest once before signature verification so getter-based TOCTOU fails.
function ownStreamManifest(manifest) {
  const {
    schema, backupId, walStartLsn, createdAt, chunkSize, noncePrefixB64,
    wrappedDek, chunkCount, totalCiphertextBytes, merkleRootHex,
  } = manifest ?? {};
  const { encapsulation, wrapped } = wrappedDek ?? {};
  const { variant, mlkemCiphertext, x25519EphemeralPublic } = encapsulation ?? {};
  const { version, alg, keyVersion, iv, ciphertext, authTag, commitTag } = wrapped ?? {};
  const snapWrapped = { version, alg, keyVersion, iv, ciphertext, authTag, commitTag };
  if (schema !== BACKUP_STREAM_SCHEMA || typeof backupId !== 'string' || !backupId.trim() ||
      typeof walStartLsn !== 'string' || !isBindingValue(createdAt) ||
      !Number.isInteger(chunkSize) || chunkSize < MIN_STREAM_CHUNK_BYTES || chunkSize > MAX_STREAM_CHUNK_BYTES ||
      typeof noncePrefixB64 !== 'string' ||
      !Number.isInteger(chunkCount) || chunkCount < 1 || chunkCount > MAX_STREAM_CHUNKS + 1 ||
      !Number.isSafeInteger(totalCiphertextBytes) || totalCiphertextBytes < 0 ||
      typeof merkleRootHex !== 'string' || !/^[0-9a-f]{64}$/.test(merkleRootHex) ||
      typeof variant !== 'string' || !Buffer.isBuffer(mlkemCiphertext) ||
      !Buffer.isBuffer(x25519EphemeralPublic) || !isEnvelope(snapWrapped)) {
    throw kitError('PQC_INVALID_CIPHERTEXT', 'Expected a complete STREAM backup manifest');
  }
  decodeStreamNoncePrefix(noncePrefixB64);
  return {
    schema,
    backupId,
    walStartLsn,
    createdAt: String(createdAt),
    chunkSize,
    noncePrefixB64,
    wrappedDek: {
      encapsulation: {
        variant,
        mlkemCiphertext: Buffer.from(mlkemCiphertext),
        x25519EphemeralPublic: Buffer.from(x25519EphemeralPublic),
      },
      wrapped: {
        version,
        alg,
        keyVersion,
        iv: Buffer.from(iv),
        ciphertext: Buffer.from(ciphertext),
        authTag: Buffer.from(authTag),
        commitTag: Buffer.from(commitTag),
      },
    },
    chunkCount,
    totalCiphertextBytes,
    merkleRootHex,
  };
}

// CRYPTO 2015 STREAM (Hoang, Reyhanitabar, Rogaway, Vizar, ePrint 2015/189):
// 12-byte chunk nonce = 7-byte random prefix || 4-byte uint32BE chunkIndex || 1-byte finalFlag (0 or 1).
function buildStreamNonce(noncePrefix, chunkIndex, isFinal) {
  const nonce = Buffer.allocUnsafe(12);
  noncePrefix.copy(nonce, 0, 0, 7);
  nonce.writeUInt32BE(chunkIndex, 7);
  nonce[11] = isFinal ? 1 : 0;
  return nonce;
}

function buildStreamChunkAad({ backupId, walStartLsn, createdAt, chunkIndex, isFinal }) {
  const idx = Buffer.allocUnsafe(4);
  idx.writeUInt32BE(chunkIndex, 0);
  return Buffer.concat([
    lenPrefix('npd-stream-v1'),
    lenPrefix(backupId),
    lenPrefix(walStartLsn),
    lenPrefix(String(createdAt)),
    idx,
    Buffer.from([isFinal ? 1 : 0]),
  ]);
}

function canonicalStreamManifestBytes(manifest) {
  const {
    schema, backupId, walStartLsn, createdAt, chunkSize, noncePrefixB64,
    wrappedDek, chunkCount, totalCiphertextBytes, merkleRootHex,
  } = manifest ?? {};
  const { encapsulation, wrapped } = wrappedDek ?? {};
  const { variant, mlkemCiphertext, x25519EphemeralPublic } = encapsulation ?? {};
  if (schema !== BACKUP_STREAM_SCHEMA || typeof backupId !== 'string' || !backupId.trim() ||
      typeof walStartLsn !== 'string' || !isBindingValue(createdAt) ||
      !Number.isInteger(chunkSize) || chunkSize < MIN_STREAM_CHUNK_BYTES || chunkSize > MAX_STREAM_CHUNK_BYTES ||
      typeof noncePrefixB64 !== 'string' ||
      !Number.isInteger(chunkCount) || chunkCount < 1 || chunkCount > MAX_STREAM_CHUNKS + 1 ||
      !Number.isSafeInteger(totalCiphertextBytes) || totalCiphertextBytes < 0 ||
      typeof merkleRootHex !== 'string' || !/^[0-9a-f]{64}$/.test(merkleRootHex) ||
      typeof variant !== 'string' || !Buffer.isBuffer(mlkemCiphertext) ||
      !Buffer.isBuffer(x25519EphemeralPublic) || !isEnvelope(wrapped)) {
    throw kitError('PQC_INVALID_CIPHERTEXT', 'Expected a complete STREAM backup manifest');
  }
  const noncePrefix = decodeStreamNoncePrefix(noncePrefixB64);
  const envelopeFields = (e) => [String(e.version), e.alg, e.keyVersion, e.iv, e.ciphertext, e.authTag, e.commitTag];
  const fields = [
    schema, backupId, walStartLsn, String(createdAt), String(chunkSize), noncePrefix,
    String(chunkCount), String(totalCiphertextBytes), Buffer.from(merkleRootHex, 'hex'),
    variant, mlkemCiphertext, x25519EphemeralPublic, ...envelopeFields(wrapped),
  ].map((f) => (Buffer.isBuffer(f) ? f : Buffer.from(f, 'utf8')));
  return Buffer.concat(fields.map((b) => lenPrefix(b)));
}

function encodeStreamFrame({ chunkIndex, isFinal, ciphertext, authTag, commitTag }) {
  const head = Buffer.allocUnsafe(9);
  head.writeUInt32BE(chunkIndex, 0);
  head[4] = isFinal ? 1 : 0;
  head.writeUInt32BE(ciphertext.length, 5);
  return Buffer.concat([head, ciphertext, authTag, commitTag]);
}

function decodeStreamFrame(frame, maxChunkBytes) {
  if (!Buffer.isBuffer(frame) || frame.length < 9 + 16 + 48) {
    throw kitError('PQC_INVALID_CIPHERTEXT', 'Truncated STREAM backup frame');
  }
  const chunkIndex = frame.readUInt32BE(0);
  const flag = frame[4];
  if (flag !== 0 && flag !== 1) throw kitError('PQC_INVALID_CIPHERTEXT', 'Invalid STREAM final flag');
  const ctLen = frame.readUInt32BE(5);
  if (ctLen > maxChunkBytes || frame.length !== 9 + ctLen + 16 + 48) {
    throw kitError('PQC_INVALID_CIPHERTEXT', 'Malformed STREAM frame length');
  }
  return {
    chunkIndex,
    isFinal: flag === 1,
    ciphertext: frame.subarray(9, 9 + ctLen),
    authTag: frame.subarray(9 + ctLen, 9 + ctLen + 16),
    commitTag: frame.subarray(9 + ctLen + 16, 9 + ctLen + 64),
  };
}

async function* iterateByteChunks(source) {
  if (Buffer.isBuffer(source)) {
    yield source;
    return;
  }
  if (source instanceof Uint8Array) {
    yield Buffer.from(source.buffer, source.byteOffset, source.byteLength);
    return;
  }
  if (typeof source === 'string') {
    yield Buffer.from(source, 'utf8');
    return;
  }
  if (source && typeof source[Symbol.asyncIterator] === 'function') {
    for await (const part of source) {
      yield toBuffer(part, 'stream chunk');
    }
    return;
  }
  if (source && typeof source[Symbol.iterator] === 'function') {
    for (const part of source) {
      yield toBuffer(part, 'stream chunk');
    }
    return;
  }
  throw kitError('PQC_INVALID_INPUT', 'source must be a Buffer, Uint8Array, string, Iterable, or AsyncIterable');
}

// Online authenticated STREAM PQ backup: encrypts arbitrarily large backups in fixed chunks with O(chunkSize) RAM,
// binds each chunk with STREAM nonces + CTX key commitment, computes an RFC 9162 Merkle root, and signs the manifest.
async function sealBackupStream({
  recipientPublicBundle,
  signerPrivateKey,
  source,
  onFrame,
  backupId,
  walStartLsn = '0/0',
  createdAt,
  chunkSize = DEFAULT_STREAM_CHUNK_BYTES,
} = {}) {
  requireNativePqc();
  if (typeof backupId !== 'string' || !backupId.trim()) {
    throw kitError('PQC_INVALID_INPUT', 'backupId is required for STREAM backup sealing');
  }
  if (!Number.isInteger(chunkSize) || chunkSize < MIN_STREAM_CHUNK_BYTES || chunkSize > MAX_STREAM_CHUNK_BYTES) {
    throw kitError('PQC_INVALID_INPUT', `chunkSize must be an integer between ${MIN_STREAM_CHUNK_BYTES} and ${MAX_STREAM_CHUNK_BYTES}`);
  }
  if (!signerPrivateKey) {
    throw kitError('PQC_INVALID_KEY', 'signerPrivateKey (ML-DSA/SLH-DSA or composite bundle) is required');
  }
  const rawTs = createdAt === undefined
    ? new Date().toISOString()
    : createdAt instanceof Date
      ? timeText(createdAt, 'createdAt')
      : createdAt;
  assertBindingValue('createdAt', rawTs);
  const ts = String(rawTs);
  const noncePrefix = crypto.randomBytes(7);
  const dek = crypto.randomBytes(32);
  const collectedFrames = typeof onFrame === 'function' ? null : [];
  const merkleFrontier = createStreamingMerkleFrontier();
  let chunkIndex = 0;
  let totalCiphertextBytes = 0;

  async function emitChunk(plainChunk, isFinal) {
    if (chunkIndex > MAX_STREAM_CHUNKS) {
      throw kitError('PQC_INPUT_TOO_LARGE', 'STREAM backup exceeded maximum chunk count');
    }
    const nonce = buildStreamNonce(noncePrefix, chunkIndex, isFinal);
    const aad = buildStreamChunkAad({ backupId, walStartLsn: String(walStartLsn), createdAt: ts, chunkIndex, isFinal });
    const cipher = crypto.createCipheriv('aes-256-gcm', dek, nonce, { authTagLength: 16 });
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plainChunk), cipher.final()]);
    const authTag = cipher.getAuthTag();
    const commitTag = ctxCommitTag(dek, nonce, aad, authTag);
    const frame = encodeStreamFrame({ chunkIndex, isFinal, ciphertext, authTag, commitTag });
    merkleFrontier.push(merkleLeafHash(frame));
    totalCiphertextBytes += ciphertext.length;
    chunkIndex++;
    if (collectedFrames) collectedFrames.push(frame);
    else await onFrame(frame);
  }

  try {
    const wrappedDek = await wrapTenantDek(recipientPublicBundle, dek, {
      tenantId: 'pg-backup-stream',
      epoch: ts,
      keyId: backupId,
    });
    let pending = Buffer.alloc(0);
    for await (const raw of iterateByteChunks(source)) {
      if (raw.length === 0) continue;
      const combined = pending.length === 0 ? raw : Buffer.concat([pending, raw]);
      let offset = 0;
      // Keep at least 1 byte buffered until EOF so we always know which chunk carries isFinal = 1,
      // advancing an offset in O(1) per chunk rather than copying the remaining tail.
      while (combined.length - offset > chunkSize) {
        await emitChunk(combined.subarray(offset, offset + chunkSize), false);
        offset += chunkSize;
      }
      pending = Buffer.from(combined.subarray(offset));
    }
    // Always emit a final chunk (even for a 0-byte backup) so truncation to 0 frames cannot succeed.
    await emitChunk(pending, true);
    const merkleRootHex = merkleFrontier.root().toString('hex');
    const manifest = {
      schema: BACKUP_STREAM_SCHEMA,
      backupId,
      walStartLsn: String(walStartLsn),
      createdAt: ts,
      chunkSize,
      noncePrefixB64: noncePrefix.toString('base64'),
      wrappedDek,
      chunkCount: chunkIndex,
      totalCiphertextBytes,
      merkleRootHex,
    };
    const manifestBytes = canonicalStreamManifestBytes(manifest);
    const isComposite = Boolean(signerPrivateKey.pqPrivateKey && signerPrivateKey.classicalPrivateKey);
    const signature = isComposite
      ? await signCompositePqAsync(signerPrivateKey, manifestBytes, { context: BACKUP_STREAM_SIGN_CONTEXT })
      : await signPqAsync(signerPrivateKey, manifestBytes, { context: BACKUP_STREAM_SIGN_CONTEXT, verifyAfterSign: true });
    return {
      manifest,
      signatureKind: isComposite ? 'composite' : 'pqc',
      signature,
      ...(collectedFrames ? { frames: collectedFrames } : {}),
    };
  } finally {
    wipeBuffers(dek);
  }
}

async function openVerifiedBackupStream({
  signerPublicKey,
  signature,
  signatureKind = 'pqc',
  recipientPrivateBundle,
  manifest,
  frames,
  onPlaintextChunk,
  backupId,
} = {}) {
  requireNativePqc();
  if (typeof backupId !== 'string' || !backupId.trim()) {
    throw kitError('PQC_INVALID_INPUT', 'backupId is required to open a verified STREAM backup');
  }
  if (signatureKind === 'composite') {
    readCompositePublicBundle(signerPublicKey);
  } else if (signatureKind === 'pqc') {
    if (signerPublicKey?.type !== 'public' || !PQC_SIGNER_TYPES.has(signerPublicKey.asymmetricKeyType)) {
      throw kitError('PQC_INVALID_KEY', 'signerPublicKey must be a public ML-DSA or SLH-DSA KeyObject');
    }
  } else {
    throw kitError('PQC_INVALID_INPUT', `Unsupported signatureKind: ${String(signatureKind)}`);
  }
  const own = ownStreamManifest(manifest);
  const recipient = { ...recipientPrivateBundle };
  const manifestBytes = canonicalStreamManifestBytes(own);
  let valid = false;
  if (signatureKind === 'composite') {
    valid = await verifyCompositePqAsync(signerPublicKey, manifestBytes, signature, { context: BACKUP_STREAM_SIGN_CONTEXT });
  } else {
    valid = signature instanceof Uint8Array &&
      await verifyPqAsync(signerPublicKey, manifestBytes, signature, { context: BACKUP_STREAM_SIGN_CONTEXT });
  }
  if (!valid) {
    throw kitError('PQC_INVALID_SIGNATURE', 'STREAM backup manifest signature verification failed');
  }
  if (own.backupId !== backupId) {
    throw kitError('PQC_BACKUP_ID_MISMATCH', 'STREAM backup manifest backupId does not match expected backupId');
  }
  const noncePrefix = decodeStreamNoncePrefix(own.noncePrefixB64);
  let dek;
  const collected = typeof onPlaintextChunk === 'function' ? null : [];
  const merkleFrontier = createStreamingMerkleFrontier();
  let expectedIndex = 0;
  let sawFinal = false;
  let totalCiphertextBytes = 0;
  try {
    dek = unwrapTenantDek(recipient, own.wrappedDek, {
      tenantId: 'pg-backup-stream',
      epoch: own.createdAt,
      keyId: own.backupId,
    });
    for await (const rawFrame of iterateByteChunks(frames)) {
      const frame = Buffer.from(rawFrame);
      if (sawFinal) {
        throw kitError('PQC_STREAM_INTEGRITY_FAILED', 'Unexpected trailing frame after final STREAM chunk');
      }
      const parsed = decodeStreamFrame(frame, own.chunkSize);
      if (parsed.chunkIndex !== expectedIndex) {
        throw kitError('PQC_STREAM_INTEGRITY_FAILED', `STREAM chunk order violation: expected ${expectedIndex}, got ${parsed.chunkIndex}`);
      }
      const shouldBeFinal = expectedIndex === own.chunkCount - 1;
      if (parsed.isFinal !== shouldBeFinal) {
        throw kitError('PQC_STREAM_INTEGRITY_FAILED', 'STREAM final-chunk boundary mismatch (possible truncation or extension)');
      }
      const nonce = buildStreamNonce(noncePrefix, parsed.chunkIndex, parsed.isFinal);
      const aad = buildStreamChunkAad({
        backupId: own.backupId,
        walStartLsn: own.walStartLsn,
        createdAt: own.createdAt,
        chunkIndex: parsed.chunkIndex,
        isFinal: parsed.isFinal,
      });
      const expectedCommit = ctxCommitTag(dek, nonce, aad, parsed.authTag);
      if (!crypto.timingSafeEqual(expectedCommit, parsed.commitTag)) {
        throw kitError('PQC_COMMITMENT_MISMATCH', `STREAM chunk ${parsed.chunkIndex} CTX commitment mismatch`);
      }
      const decipher = crypto.createDecipheriv('aes-256-gcm', dek, nonce, { authTagLength: 16 });
      decipher.setAAD(aad);
      decipher.setAuthTag(parsed.authTag);
      const plainChunk = openAead(decipher, parsed.ciphertext);
      merkleFrontier.push(merkleLeafHash(frame));
      totalCiphertextBytes += parsed.ciphertext.length;
      expectedIndex++;
      if (parsed.isFinal) sawFinal = true;
      if (collected) collected.push(plainChunk);
      else await onPlaintextChunk(plainChunk);
    }
    if (!sawFinal || expectedIndex !== own.chunkCount || totalCiphertextBytes !== own.totalCiphertextBytes) {
      throw kitError('PQC_STREAM_INTEGRITY_FAILED', 'STREAM backup is truncated or incomplete');
    }
    const actualRoot = merkleFrontier.root();
    const expectedRoot = Buffer.from(own.merkleRootHex, 'hex');
    if (!crypto.timingSafeEqual(actualRoot, expectedRoot)) {
      throw kitError('PQC_STREAM_INTEGRITY_FAILED', 'STREAM backup Merkle root mismatch');
    }
    return collected ? Buffer.concat(collected) : { verified: true, chunkCount: expectedIndex, totalCiphertextBytes };
  } catch (err) {
    if (collected) wipeBuffers(...collected);
    throw err;
  } finally {
    wipeBuffers(dek);
  }
}

module.exports = {
  HYBRID_VARIANTS,
  HPKE_KEMS,
  HPKE_AEADS,
  PQ_JWT_ALGS,
  COMPOSITE_SIG_VARIANTS,
  BACKUP_STREAM_SCHEMA,
  KEY_LIFECYCLE_STATES,
  isNativePqcSupported,
  requirePqSignatureApi,
  assertSeedEntropy,
  importSeededKeyPair,
  assertValidX25519Point,
  keyFingerprintSha256,
  generateHybridKemKeyPair,
  hybridEncapsulate,
  hybridDecapsulate,
  verifyKeyPairConsistency,
  signKeyDirectoryEntry,
  verifyKeyDirectoryEntry,
  hpkeSeal,
  hpkeOpen,
  hpkeSealAuthenticated,
  hpkeOpenAuthenticated,
  ctxCommitTag,
  encryptEnvelope,
  decryptEnvelope,
  wrapTenantDek,
  wrapTenantDekForDirectoryEntry,
  unwrapTenantDek,
  ZeroizingDekCache,
  canTransitionKeyState,
  buildPg18PqcDdl,
  signPqAsync,
  verifyPqAsync,
  generateCompositeSignKeyPair,
  signCompositePqAsync,
  verifyCompositePqAsync,
  assertFullySpecifiedPqAlg,
  exportAkpJwk,
  signPqJwt,
  verifyPqJwt,
  generateOpaqueSessionToken,
  hashOpaqueSessionToken,
  verifyOpaqueSessionToken,
  wrapBackupArtifact,
  signBackupArtifact,
  verifyBackupArtifact,
  openVerifiedBackupArtifact,
  unwrapBackupArtifact,
  sealBackupStream,
  openVerifiedBackupStream,
};
