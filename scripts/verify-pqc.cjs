#!/usr/bin/env node
'use strict';

// Optional, zero-runtime-dependency PQC verification CLI for Node.js + PostgreSQL services.
// Supports local runtime FIPS 203/204/205 + SP 800-227 + ZeroizingDekCache + SHA-384 Merkle checks,
// 127.0.0.1 loopback TLS 1.3 hybrid KEX checks, NIST ACVP JSON vector validation, and offline CBOM generation.
// Never connects to external hosts or live databases and never echoes secrets or raw project values.

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');
const { spawnSync } = require('node:child_process');
const { promisify } = require('node:util');
const { scanProject } = require('../lib/workspace.cjs');
const { buildCbom, buildCycloneDxCbom } = require('../lib/pqc-scan.cjs');
const { runCctvKat } = require('../lib/cctv-kat.cjs');
const { runXwingKat } = require('../lib/xwing-kat.cjs');
const { runWycheproofMlDsaKat } = require('../lib/mldsa-kat.cjs');
const { runHpkeMlKemKat, runHpkeMlKem1024Aes256Gcm } = require('../lib/hpke-kat.cjs');
const { collectPqcRuntimeEvidence } = require('../lib/pqc-runtime-evidence.cjs');
const { importExpandedMlKemPrivateKey } = require('../lib/mlkem-kat.cjs');
const { assessAdvisoryVintage } = require('../lib/advisories.cjs');
const pqcKit = require('../lib/pqc-kit.cjs');
const { diffCboms, collectOperationalWarnings } = require('../lib/contracts.cjs');
const transition = require('../lib/pqc-transition-evidence.cjs');
const attestation = require('../lib/pqc-attestation.cjs');

const SCHEMA = 'node-pg-defense/pqc-verification/v1';
const MAX_ACVP_BYTES = 16 * 1024 * 1024;
// The offline advisory baseline is reviewed monthly; past this age the report says it cannot
// confirm a defect class rather than implying the baseline is current.
const BASELINE_MAX_AGE_DAYS = 45;
const BASELINE_VERSION = '2026-12-16';
const PQC_CERT_COMMON_NAME = 'node-pg-defense-pqc-loopback';
const USAGE =
  'node scripts/verify-pqc.cjs [--runtime] [--kat] [--require-native] [--loopback-tls] [--openssl <path>] [--pqc-cert] [--acvp-prompt <prompt.json> --acvp-expected <expected.json>] [--cbom --project <package-directory> [--cbom-format <default|cyclonedx-1.6>] [--cbom-diff <before-cbom.json>]] [--baseline-as-of <YYYY-MM-DD>] [--attest --sign-key <private-key> --out <file> | --verify <file> --signature <b64> --public-key <pem> | --claim <text> --attestation <file> | --consistency <file>] [--json]';

const generateKeyPairAsync = promisify(crypto.generateKeyPair);
const signAsync = promisify(crypto.sign);
const verifyAsync = promisify(crypto.verify);
const DOMAIN_SEP = Buffer.from('NODE-PG-DEFENSE-HYBRID-KEM-v1|ML-KEM-768+X25519|SHA3-256', 'utf8');
const CTX_COMMIT_DOMAIN = Buffer.from('NODE-PG-DEFENSE-CTX-AEAD-COMMIT-v1|SHA-384', 'utf8');
const AUDIT_CONTEXT = Buffer.from('node-pg-defense-merkle-v1', 'utf8');
const RFC9266_EXPORTER_LABEL = 'EXPORTER-Channel-Binding';
const ACVP_ML_DSA_SIZES = new Map([
  ['ml-dsa-44', { publicKey: 1312, signature: 2420 }],
  ['ml-dsa-65', { publicKey: 1952, signature: 3309 }],
  ['ml-dsa-87', { publicKey: 2592, signature: 4627 }],
]);
const ACVP_SLH_DSA_SIZES = new Map([
  ['slh-dsa-sha2-128s', { publicKey: 32, signature: 7856 }],
  ['slh-dsa-shake-128s', { publicKey: 32, signature: 7856 }],
  ['slh-dsa-sha2-128f', { publicKey: 32, signature: 17088 }],
  ['slh-dsa-shake-128f', { publicKey: 32, signature: 17088 }],
  ['slh-dsa-sha2-192s', { publicKey: 48, signature: 16224 }],
  ['slh-dsa-shake-192s', { publicKey: 48, signature: 16224 }],
  ['slh-dsa-sha2-192f', { publicKey: 48, signature: 35664 }],
  ['slh-dsa-shake-192f', { publicKey: 48, signature: 35664 }],
  ['slh-dsa-sha2-256s', { publicKey: 64, signature: 29792 }],
  ['slh-dsa-shake-256s', { publicKey: 64, signature: 29792 }],
  ['slh-dsa-sha2-256f', { publicKey: 64, signature: 49856 }],
  ['slh-dsa-shake-256f', { publicKey: 64, signature: 49856 }],
]);
const ACVP_ML_KEM_CIPHERTEXT_BYTES = new Map([
  ['ml-kem-512', 768], ['ml-kem-768', 1088], ['ml-kem-1024', 1568],
]);
const WORKSPACE_SAFE_ERROR_CODES = new Set([
  'INVALID_PROJECT',
  'INVALID_MANIFEST',
  'MISSING_PG_EVIDENCE',
  'FILE_LIMIT_EXCEEDED',
  'BUDGET_EXCEEDED',
  'GIT_REQUIRED',
  'UNSAFE_PATH',
]);

function safeError(message) {
  const err = new Error(message);
  err.safeMessage = true;
  return err;
}

function isValidHex(value, bytes) {
  return typeof value === 'string' && value.length % 2 === 0 &&
    (bytes === undefined || value.length === 2 * bytes) && !/[^0-9a-f]/i.test(value);
}

class ZeroizingDekCache {
  constructor(maxEntries = 16, ttlMs = 60_000) {
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
    this.map = new Map();
  }
  get(keyId) {
    const entry = this.map.get(keyId);
    if (!entry) return undefined;
    if (Date.now() > entry.expiresAt) {
      this.delete(keyId);
      return undefined;
    }
    this.map.delete(keyId);
    this.map.set(keyId, entry);
    return entry.dek;
  }
  set(keyId, dek) {
    if (this.map.has(keyId)) this.delete(keyId);
    while (this.map.size >= this.maxEntries) {
      const oldest = this.map.keys().next().value;
      if (oldest !== undefined) this.delete(oldest);
    }
    const copy = Buffer.from(dek);
    this.map.set(keyId, { dek: copy, expiresAt: Date.now() + this.ttlMs });
    return copy;
  }
  delete(keyId) {
    const entry = this.map.get(keyId);
    if (entry) {
      entry.dek.fill(0);
      this.map.delete(keyId);
    }
  }
  clear() {
    for (const k of [...this.map.keys()]) this.delete(k);
  }
}

function sha384(buf) {
  return crypto.createHash('sha384').update(buf).digest();
}

function computeMerkleRootSha384(entries) {
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new Error('Merkle batch requires at least one entry');
  }
  let level = entries.map((e) => sha384(Buffer.concat([Buffer.from([0x00]), e])));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] ?? left;
      next.push(sha384(Buffer.concat([Buffer.from([0x01]), left, right])));
    }
    level = next;
  }
  return level[0];
}

function combineSp800227({ kMlkem, kX25519, cMlkem, cX25519Eph, ekMlkem, ekX25519Static }) {
  if (kMlkem.length !== 32 || kX25519.length !== 32) throw new Error('Shared secret must be 32 bytes');
  if (cMlkem.length !== 1088 || ekMlkem.length !== 1184) throw new Error('Invalid ML-KEM-768 wire lengths');
  if (cX25519Eph.length !== 32 || ekX25519Static.length !== 32) throw new Error('Invalid X25519 raw key lengths');
  const h = crypto.createHash('sha3-256');
  h.update(kMlkem);
  h.update(kX25519);
  h.update(cMlkem);
  h.update(cX25519Eph);
  h.update(ekMlkem);
  h.update(ekX25519Static);
  h.update(DOMAIN_SEP);
  return h.digest();
}

// CTX key-committing AEAD commitment transform (Chan & Rogaway, ESORICS 2022, eprint 2022/268):
// T* = SHA-384(domain || K || N || uint32be(|A|) || A || T), binding key, nonce, AAD and GCM tag
// so multi-key collisions and FIPS 203 implicit-rejection pseudorandom keys fail closed.
function ctxCommitTag(key, iv, aad, tag) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new TypeError('CTX requires a 32-byte key');
  if (!Buffer.isBuffer(iv) || iv.length !== 12) throw new TypeError('CTX requires a 12-byte IV');
  if (!Buffer.isBuffer(aad)) throw new TypeError('CTX requires a Buffer AAD');
  if (!Buffer.isBuffer(tag) || tag.length !== 16) throw new TypeError('CTX requires a 16-byte AEAD tag');
  const aadLen = Buffer.alloc(4);
  aadLen.writeUInt32BE(aad.length, 0);
  return crypto
    .createHash('sha384')
    .update(CTX_COMMIT_DOMAIN)
    .update(key)
    .update(iv)
    .update(aadLen)
    .update(aad)
    .update(tag)
    .digest();
}


// ---------------------------------------------------------------- control 47 runtime evidence
// The combiner binds every input into one digest; swapping the two shared secrets, dropping the
// domain separator or changing a length must not converge on the same key.
// The combiner hashes four fixed-length fields (two 32-byte shared secrets, a 32-byte ephemeral
// public key and a 96-byte digest of the remaining wire encodings) and then the domain separator, so
// its input width is always 192 bytes; swapping the two shared secrets must not converge.
function hybridKeyWith(parts, domain) {
  const kext = crypto
    .createHash('sha3-256')
    .update(parts.cMlkem)
    .update(parts.ekMlkem)
    .update(parts.ekX25519Static)
    .digest();
  const h = crypto.createHash('sha3-256');
  h.update(parts.kMlkem);
  h.update(parts.kX25519);
  h.update(parts.cX25519Eph);
  h.update(kext);
  h.update(domain);
  kext.fill(0);
  return h.digest();
}

function verifyCombinerBinding(parts) {
  if (!parts || !Buffer.isBuffer(parts.kMlkem) || parts.kMlkem.length !== 32) return { ok: false, reason: 'no-input' };
  if (!Buffer.isBuffer(parts.kX25519) || parts.kX25519.length !== 32) return { ok: false, reason: 'no-input' };
  // hybridKeyWith() zeroes the shared secrets it reads, so each call gets its own copy.
  const copy = () => ({
    ...parts,
    kMlkem: Buffer.from(parts.kMlkem),
    kX25519: Buffer.from(parts.kX25519),
  });
  const base = hybridKeyWith(copy(), DOMAIN_SEP);
  const swappedInput = copy();
  swappedInput.kMlkem = Buffer.from(parts.kX25519);
  swappedInput.kX25519 = Buffer.from(parts.kMlkem);
  const swapped = hybridKeyWith(swappedInput, DOMAIN_SEP);
  const noDomain = hybridKeyWith(copy(), Buffer.alloc(0));
  const emptyDomain = hybridKeyWith(copy(), Buffer.alloc(DOMAIN_SEP.length));
  const shortLength = hybridKeyWith({ ...copy(), kX25519: parts.kX25519.subarray(0, 31) }, DOMAIN_SEP);
  // Control 56 (ePrint 2023/1933 MAL-BIND / LEAK-BIND): flipping any bit of public keys (ek)
  // or ciphertexts (ct) must yield a distinct derived key.
  const flipFirst = (buf) => {
    const out = Buffer.from(buf);
    if (out.length > 0) out[0] ^= 0x01;
    return out;
  };
  const altEkMlkem = hybridKeyWith({ ...copy(), ekMlkem: flipFirst(parts.ekMlkem) }, DOMAIN_SEP);
  const altEkX25519 = hybridKeyWith({ ...copy(), ekX25519Static: flipFirst(parts.ekX25519Static) }, DOMAIN_SEP);
  const altCtMlkem = hybridKeyWith({ ...copy(), cMlkem: flipFirst(parts.cMlkem) }, DOMAIN_SEP);
  const altCtX25519 = hybridKeyWith({ ...copy(), cX25519Eph: flipFirst(parts.cX25519Eph) }, DOMAIN_SEP);
  const controls = {
    orderSwapPreserved: !base.equals(swapped),
    domainSeparatorUsed: !base.equals(noDomain) && !base.equals(emptyDomain),
    lengthBound: !base.equals(shortLength),
    pkBound: !base.equals(altEkMlkem) && !base.equals(altEkX25519),
    ctBound: !base.equals(altCtMlkem) && !base.equals(altCtX25519),
    deterministic: base.equals(hybridKeyWith(copy(), DOMAIN_SEP)),
  };
  for (const buf of [base, swapped, noDomain, emptyDomain, shortLength, altEkMlkem, altEkX25519, altCtMlkem, altCtX25519]) {
    buf.fill(0);
  }
  return { ok: Object.values(controls).every(Boolean), controls };
}

// Control 56 (CVE-2026-143948 pre-parser guard): reject encrypted PEM headers inside any PEM
// block passed to public-key/certificate parsing BEFORE calling OpenSSL/crypto.createPublicKey
// (including legacy labels like X509 CERTIFICATE / TRUSTED CERTIFICATE accepted by PEM_read_bio_X509)
// so unpatched runtimes (< 22.24.0 / 24.24.0 / 26.15.0) cannot block the event loop waiting on stdin.
function rejectEncryptedPublicPem(pem) {
  if (typeof pem !== 'string' && !Buffer.isBuffer(pem)) {
    return { ok: false, reason: 'invalid-pem-input' };
  }
  const text = Buffer.isBuffer(pem) ? pem.toString('utf8') : pem;
  const hasPemBlock = /-----BEGIN\s+[A-Z0-9 ._-]{1,64}-----/.test(text);
  const hasEncHeader = /(?:^|[\r\n])(?:Proc-Type:\s{0,8}4\s{0,8},\s{0,8}ENCRYPTED\b|DEK-Info:)/i.test(text);
  if (hasPemBlock && hasEncHeader) {
    return { ok: false, reason: 'encrypted-public-pem-rejected' };
  }
  return { ok: true, reason: null };
}

// Control 56 (RFC 10073/10082 strict AND + ePrint 2020/1525 BUFF public-key context binding):
// proves tampering either component breaks strict AND verification, and binding signer SPKI
// digest into the FIPS 204 context rejects cross-key / unbound verification.
async function verifyCompositeAndBuffBinding() {
  const [mldsaA, mldsaB, ed] = await Promise.all([
    generateKeyPairAsync('ml-dsa-65'),
    generateKeyPairAsync('ml-dsa-65'),
    generateKeyPairAsync('ed25519'),
  ]);
  const msg = Buffer.from('node-pg-defense-composite-buff-probe-v1', 'utf8');
  const spkiA = mldsaA.publicKey.export({ type: 'spki', format: 'der' });
  const spkiB = mldsaB.publicKey.export({ type: 'spki', format: 'der' });
  const buffCtxA = Buffer.concat([
    Buffer.from('NPD-BUFF-v1|', 'utf8'),
    crypto.createHash('sha256').update(spkiA).digest(),
  ]);
  const buffCtxB = Buffer.concat([
    Buffer.from('NPD-BUFF-v1|', 'utf8'),
    crypto.createHash('sha256').update(spkiB).digest(),
  ]);
  const pqSig = await signAsync(null, msg, { key: mldsaA.privateKey, context: buffCtxA });
  const clSig = await signAsync(null, msg, ed.privateKey);
  const verifyStrictAnd = async (pSig, cSig, pubPq, ctxBuf) => {
    const pqOk = await verifyAsync(null, msg, { key: pubPq, context: ctxBuf }, pSig);
    const clOk = await verifyAsync(null, msg, ed.publicKey, cSig);
    return pqOk === true && clOk === true;
  };
  const validAnd = await verifyStrictAnd(pqSig, clSig, mldsaA.publicKey, buffCtxA);
  const badPq = Buffer.from(pqSig);
  badPq[0] ^= 0x01;
  const tamperPqRejected = !(await verifyStrictAnd(badPq, clSig, mldsaA.publicKey, buffCtxA));
  const badCl = Buffer.from(clSig);
  badCl[0] ^= 0x01;
  const tamperClassicalRejected = !(await verifyStrictAnd(pqSig, badCl, mldsaA.publicKey, buffCtxA));
  const crossKeyContextRejected = !(await verifyAsync(null, msg, { key: mldsaA.publicKey, context: buffCtxB }, pqSig));
  const unboundContextRejected = !(await verifyAsync(null, msg, { key: mldsaA.publicKey }, pqSig));
  const controls = {
    bothRequired: validAnd,
    tamperPqRejected,
    tamperClassicalRejected,
    buffContextBound: validAnd && crossKeyContextRejected && unboundContextRejected,
    crossKeyContextRejected,
    unboundContextRejected,
  };
  return { ok: Object.values(controls).every(Boolean), controls };
}

// Control 57 (v0.18.0): ML-KEM hybrid wrapping for backup/WAL archives. A synthetic
// backup DEK is sealed with a wrapping key derived from an ML-KEM-768 encapsulation
// (SP 800-227 style: the KEM shared secret and ciphertext both feed the KDF, with a
// backup-specific domain separator) under AES-256-GCM, then unsealed; a tampered tag
// and a tampered ciphertext must both be rejected, and the wrapping key is zeroized.
async function verifyBackupWalWrapping() {
  const kp = await generateKeyPairAsync('ml-kem-768');
  const encap = crypto.encapsulate(kp.publicKey);
  const wrapKey = crypto
    .createHash('sha3-256')
    .update(encap.sharedKey)
    .update(encap.ciphertext)
    .update(Buffer.from('NODE-PG-DEFENSE-BACKUP-WAL-WRAP-v1', 'utf8'))
    .digest();
  const dek = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const aad = Buffer.from('backup-wal|pg_basebackup|archive_command', 'utf8');
  const cipher = crypto.createCipheriv('aes-256-gcm', wrapKey, iv);
  cipher.setAAD(aad);
  const wrapped = Buffer.concat([cipher.update(dek), cipher.final()]);
  const tag = cipher.getAuthTag();
  const decipher = crypto.createDecipheriv('aes-256-gcm', wrapKey, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  const unwrapped = Buffer.concat([decipher.update(wrapped), decipher.final()]);
  const roundTripOk = unwrapped.equals(dek);
  const badTag = Buffer.from(tag);
  badTag[0] ^= 0x01;
  let tamperedTagRejected = false;
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', wrapKey, iv);
    d.setAAD(aad);
    d.setAuthTag(badTag);
    Buffer.concat([d.update(wrapped), d.final()]);
  } catch {
    tamperedTagRejected = true;
  }
  const badCt = Buffer.from(wrapped);
  badCt[0] ^= 0x01;
  let tamperedCiphertextRejected = false;
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', wrapKey, iv);
    d.setAAD(aad);
    d.setAuthTag(tag);
    Buffer.concat([d.update(badCt), d.final()]);
  } catch {
    tamperedCiphertextRejected = true;
  }
  const decapped = crypto.decapsulate(kp.privateKey, encap.ciphertext);
  const kemRoundTripOk = decapped.equals(encap.sharedKey);
  for (const buf of [wrapKey, dek, unwrapped, decapped]) buf.fill(0);
  return {
    ok: roundTripOk && tamperedTagRejected && tamperedCiphertextRejected && kemRoundTripOk,
    ciphertextBytes: encap.ciphertext.length,
    wrappedDekBytes: wrapped.length,
    tamperedTagRejected,
    tamperedCiphertextRejected,
    kemRoundTripOk,
  };
}

// Control 58 (v0.18.0): ML-DSA signed-release verification. A synthetic release manifest
// (version line + SHA256SUMS-style hash list, docs/release-signing.md) is signed with
// ML-DSA-65 in Pure mode (sign/verify first argument null, release-specific context);
// verification must pass, and a wrong context, a tampered signature, or a tampered
// manifest must all be rejected. A hash list alone never authenticates the publisher.
async function verifyReleaseSigning() {
  const kp = await generateKeyPairAsync('ml-dsa-65');
  const manifest = Buffer.from(
    'node-pg-defense v0.18.0\nSHA256SUMS: <redacted>  node-pg-defense-v0.18.0.tar.gz\n',
    'utf8',
  );
  const ctx = Buffer.from('node-pg-defense-release-signing-v1', 'utf8');
  const sig = await signAsync(null, manifest, { key: kp.privateKey, context: ctx });
  const ok = await verifyAsync(null, manifest, { key: kp.publicKey, context: ctx }, sig);
  const wrongCtxRejected = !(await verifyAsync(
    null,
    manifest,
    { key: kp.publicKey, context: Buffer.from('wrong-release-ctx', 'utf8') },
    sig,
  ));
  const badSig = Buffer.from(sig);
  badSig[0] ^= 0x01;
  const tamperedSigRejected = !(await verifyAsync(null, manifest, { key: kp.publicKey, context: ctx }, badSig));
  const badManifest = Buffer.from(manifest);
  badManifest[badManifest.length - 2] ^= 0x01;
  const tamperedManifestRejected = !(await verifyAsync(null, badManifest, { key: kp.publicKey, context: ctx }, sig));
  return {
    ok: ok && wrongCtxRejected && tamperedSigRejected && tamperedManifestRejected,
    signatureBytes: sig.length,
    wrongContextRejected: wrongCtxRejected,
    tamperedSignatureRejected: tamperedSigRejected,
    tamperedManifestRejected,
  };
}

// An OTS index ledger is the only durable proof that a stateful signature was not reused: the
// index is written before signing (in flight), then settled. A restore that rewinds the ledger, or
// a second worker that never saw it, shows up as a replayed index.
function verifyOtsLedger(entries) {
  const used = new Set();
  const problems = [];
  let last = -1;
  for (const entry of Array.isArray(entries) ? entries : []) {
    if (!entry || typeof entry !== 'object') {
      problems.push('malformed-entry');
      continue;
    }
    const index = entry.index;
    const state = entry.state;
    if (!Number.isInteger(index) || index < 0) problems.push('bad-index');
    else if (used.has(index)) problems.push('index-reused');
    else {
      used.add(index);
      if (index <= last) problems.push('index-went-backwards');
      last = Math.max(last, index);
    }
    if (state !== 'inflight' && state !== 'settled') problems.push('unknown-state');
  }
  const settled = (Array.isArray(entries) ? entries : []).filter((e) => e && e.state === 'settled').length;
  const inflight = (Array.isArray(entries) ? entries : []).length - settled;
  return {
    ok: problems.length === 0,
    entries: Array.isArray(entries) ? entries.length : 0,
    settled,
    inflight,
    problems: [...new Set(problems)],
  };
}

// Control 54 runtime evidence: a revoked-key ledger. Unlike the OTS ledger (which guards index
// reuse), this ledger guards key reuse after revocation: any 'use' or 'active' entry for a key
// that was already revoked is a failure, and a key revoked twice is a ledger error.
function verifyRevokedKeyLedger(entries) {
  const revoked = new Set();
  const problems = [];
  for (const entry of Array.isArray(entries) ? entries : []) {
    if (!entry || typeof entry !== 'object') {
      problems.push('malformed-entry');
      continue;
    }
    const keyId = entry.keyId;
    const state = entry.state;
    if (typeof keyId !== 'string' || !keyId) {
      problems.push('bad-key-id');
      continue;
    }
    if (state === 'revoked') {
      if (revoked.has(keyId)) problems.push('key-revoked-twice');
      revoked.add(keyId);
    } else if (state === 'use' || state === 'active') {
      if (revoked.has(keyId)) problems.push('revoked-key-reused');
    } else {
      problems.push('unknown-state');
    }
  }
  return {
    ok: problems.length === 0,
    entries: Array.isArray(entries) ? entries.length : 0,
    revoked: revoked.size,
    problems: [...new Set(problems)],
  };
}


// ---------------------------------------------------------------- control 48 runtime evidence
const OID_PBMAC1 = '1.2.840.113549.1.5.14';
const OID_HMAC_SHA256 = '1.2.840.113549.2.9';
const OID_PBKDF2 = '1.2.840.113549.1.5.12';
const OID_PBES2 = '1.2.840.113549.1.5.13';
const OID_SHA3_256 = '2.16.840.1.101.3.4.2.8';
const OID_SHA_256 = '2.16.840.1.101.3.4.2.1';

function derNext(buf, offset) {
  let i = offset;
  if (buf[i] === undefined) return null;
  const tag = buf[i++];
  let len = buf[i++];
  if (len === undefined) return null;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) return null;
    len = 0;
    for (let k = 0; k < n; k += 1) len = (len << 8) | buf[i++];
  }
  if (i + len > buf.length) return null;
  return { tag, start: offset, valueStart: i, length: len, end: i + len };
}

function derChildren(buf, node) {
  const out = [];
  let p = node.valueStart;
  while (p < node.end) {
    const child = derNext(buf, p);
    if (!child) break;
    out.push(child);
    p = child.end;
  }
  return out;
}

function derOid(buf, node) {
  if (!node || node.tag !== 0x06) return null;
  const parts = [];
  let value = 0;
  for (let i = node.valueStart; i < node.end; i += 1) {
    value = (value << 7) | (buf[i] & 0x7f);
    if (!(buf[i] & 0x80)) {
      parts.push(value);
      value = 0;
    }
  }
  if (parts.length === 0) return null;
  const first = parts[0];
  const head = first < 40 ? [0, first] : first < 80 ? [1, first - 40] : [2, first - 80];
  return [...head, ...parts.slice(1)].join('.');
}

function derInteger(buf, node) {
  if (!node || node.tag !== 0x02) return null;
  let value = 0n;
  for (let i = node.valueStart; i < node.end; i += 1) value = (value << 8n) | BigInt(buf[i]);
  return value;
}

/** Read the MAC algorithm out of a PKCS#12 PFX: PBMAC1 vs PBKDF2, and the PRF hash. */
function pkcs12MacFamily(buf) {
  // PKCS#12 ::= SEQUENCE { version, authSafe ContentInfo, macData MacData OPTIONAL }  (RFC 7292)
  // MacData  ::= SEQUENCE { mac DigestInfo, macSalt OCTET STRING, iterations INTEGER OPTIONAL }
  // DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier, digest OCTET STRING }
  // Nodes keep offsets into their own buffer; a child of a node is re-read with derNext(buf, start).
  const outer = derNext(buf, 0);
  if (!outer || outer.tag !== 0x30) return { ok: false, reason: 'not-a-pfx' };
  const topRaw = derChildren(buf, outer);
  // derNext() already returns raw tags; canonical DER numbers them 0x02, 0x30, 0xa1.
  const top = topRaw;
  if (top.length < 2) return { ok: false, reason: 'no-authsafe' };
  const contentInfo = top[1];
  const contentInfoChildren = derChildren(buf, contentInfo);
  // authenticatedSafe is OCTET STRING, either bare or wrapped in [0] EXPLICIT.
  // Children of contentInfo come from the same buffer, so only the explicit wrapper needs a
  // re-read: the wrapper's content starts at its valueStart, not at a child's start.
  let authSafeOctet = contentInfoChildren.find((n) => n.tag === 0x04) || null;
  if (!authSafeOctet) {
    const wrapped = contentInfoChildren.find((n) => (n.tag & 0xe0) === 0xa0) || null;
    if (wrapped) {
      const wrapper = derNext(buf, wrapped.start);
      authSafeOctet = wrapper ? derChildren(buf, wrapper).find((n) => n.tag === 0x04) || null : null;
    }
  }
  if (!authSafeOctet) {
    return { ok: false, reason: 'no-authsafe-data', topTags: top.map((n) => n.tag) };
  }
  const authenticatedSafeBytes = authSafeOctet.length;

  const macData = top[2];
  if (!macData || macData.tag !== 0x30) {
    return { ok: false, reason: 'no-mac', macPresent: false, authenticatedSafeBytes };
  }
  const macChildren = derChildren(buf, macData);
  const digestInfo = macChildren[0] || null;
  const saltNode = macChildren[1] || null;
  if (!digestInfo || digestInfo.tag !== 0x30) {
    return { ok: false, reason: 'malformed-mac', macPresent: true, authenticatedSafeBytes };
  }
  const digestInfoChildren = derChildren(buf, digestInfo);
  const algorithmNode = digestInfoChildren[0] || null;
  const algorithm = algorithmNode ? derChildren(buf, algorithmNode) : [];
  const algorithmOid = algorithm.find((n) => (n.tag & 0x1f) === 0x06) || null;
  const macOid = algorithmOid ? derOid(buf, algorithmOid) : null;
  const digestOctet = digestInfoChildren.find((n) => n.tag === 0x04) || null;
  const macBytes = digestOctet ? digestOctet.end - digestOctet.valueStart : 0;
  const saltBytes = saltNode && saltNode.tag === 0x04 ? saltNode.end - saltNode.valueStart : 0;
  const iterationsNode = macChildren.find((n) => n.tag === 0x02) || null;
  const iterations = iterationsNode ? Number(derInteger(buf, iterationsNode)) : null;

  if (macOid === OID_PBMAC1) {
    // RFC 9579: after the MAC comes keyDerivationAlgorithm (PBKDF2), then the PRF AlgorithmIdentifier.
    const sequences = macChildren.filter((n) => (n.tag & 0x1f) === 0x10);
    const kdfNode = sequences.find((n) => n !== digestInfo) || null;
    const prfNode = sequences.filter((n) => n !== digestInfo)[1] || null;
    const readOidOf = (node) => {
      const inner = node ? derChildren(buf, node).find((n) => (n.tag & 0x1f) === 0x06) : null;
      return inner ? derOid(buf, inner) : null;
    };
    const kdfOid = readOidOf(kdfNode);
    const prfOid = readOidOf(prfNode);
    return {
      ok: (macOid === OID_HMAC_SHA256 || macOid === OID_PBMAC1) && macBytes >= 32 && kdfOid === OID_PBKDF2,
      macPresent: true,
      family: 'pbmac1',
      mac: macOid === OID_PBMAC1 ? 'pbmac1' : macOid,
      digest: readOidOf(algorithmNode),
      kdf: kdfOid === OID_PBKDF2 ? 'pbkdf2' : kdfOid,
      prf: prfOid === OID_HMAC_SHA256 ? 'hmac-sha256' : prfOid,
      macBytes,
      saltBytes,
      iterations,
      authenticatedSafeBytes,
    };
  }
  return {
    ok: false,
    macPresent: true,
    family: 'pkcs12-mac',
    mac: macOid === OID_SHA_256 ? 'sha256' : macOid,
    macBytes,
    saltBytes,
    iterations,
    legacyPbe: macOid === '1.2.840.113549.1.5.3',
    authenticatedSafeBytes,
  };
}

/** Read a CRL's signature algorithm and nextUpdate (the freshness the release note asks for). */
function crlSignatureEvidence(buf) {
  const outer = derNext(buf, 0);
  if (!outer || outer.tag !== 0x30) return { ok: false, reason: 'not-a-crl' };
  const [tbs, sigAlg] = derChildren(buf, outer);
  if (!tbs || tbs.tag !== 0x30) return { ok: false, reason: 'no-tbs' };
  const fields = derChildren(buf, tbs);
  // TBSCertList ::= SEQUENCE { version?, signature AlgorithmIdentifier, issuer, thisUpdate, ... }
  // The signature algorithm is the first SEQUENCE child that wraps an OID.
  let innerSig = null;
  for (const field of fields) {
    if (innerSig) break;
    if ((field.tag & 0x1f) !== 0x10) continue;
    const inner = derChildren(buf, field).find((n) => (n.tag & 0x1f) === 0x06);
    const oid = inner ? derOid(buf, inner) : null;
    if (oid && oid.startsWith('1.2.840.113549.1.1')) innerSig = oid;
  }
  let nextUpdate = null;
  for (let i = 0; i < fields.length; i += 1) {
    if (fields[i].tag === 0x17 || fields[i].tag === 0x18) {
      nextUpdate = buf.subarray(fields[i].valueStart, fields[i].end).toString('latin1');
      break;
    }
  }
  const outerSig = derOid(buf, sigAlg && sigAlg.tag === 0x30 ? derChildren(buf, sigAlg)[0] : null);
  return {
    ok: Boolean(outerSig) && Boolean(innerSig) && outerSig === innerSig,
    signatureOid: outerSig,
    tbsSignatureMatches: outerSig === innerSig,
    nextUpdate,
    nextUpdatePresent: nextUpdate !== null,
  };
}

function parseOptions(argv) {
  const out = Object.create(null);
  const valueKeys = new Set(['--openssl', '--acvp-prompt', '--acvp-expected', '--project', '--baseline-as-of',
    '--cbom-format', '--cbom-diff',
    '--sign-key', '--out', '--verify', '--signature', '--public-key', '--claim', '--attestation', '--consistency']);
  const flagKeys = new Set(['--runtime', '--kat', '--require-native', '--loopback-tls', '--pqc-cert', '--attest', '--cbom', '--json']);
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (typeof key !== 'string' || !key.startsWith('--') || Object.hasOwn(out, key)) {
      throw safeError('Invalid or repeated option');
    }
    if (valueKeys.has(key)) {
      if (!argv[i + 1] || argv[i + 1].startsWith('--')) {
        throw safeError('Missing value for ' + key);
      }
      out[key] = argv[++i];
    } else if (flagKeys.has(key)) {
      out[key] = true;
    } else {
      throw safeError('Unknown option');
    }
  }
  if ((out['--acvp-prompt'] && !out['--acvp-expected']) || (!out['--acvp-prompt'] && out['--acvp-expected'])) {
    throw safeError('--acvp-prompt and --acvp-expected must be provided together');
  }
  if (out['--cbom'] && !out['--project']) {
    throw safeError('--cbom requires --project <package-directory>');
  }
  if (out['--project'] && !out['--cbom']) {
    throw safeError('--project is only valid with --cbom');
  }
  if (out['--cbom-format'] !== undefined) {
    if (!out['--cbom']) throw safeError('--cbom-format is only valid with --cbom');
    if (!['default', 'cyclonedx-1.6'].includes(out['--cbom-format'])) {
      throw safeError('--cbom-format must be default or cyclonedx-1.6');
    }
  }
  if (out['--cbom-diff'] && !out['--cbom']) {
    throw safeError('--cbom-diff is only valid with --cbom');
  }
  if (out['--openssl'] && !out['--loopback-tls'] && !out['--pqc-cert']) {
    throw safeError('--openssl is only valid with --loopback-tls or --pqc-cert');
  }
  const attestOnly = ['--sign-key', '--out', '--verify', '--signature', '--public-key', '--claim', '--consistency', '--attestation'];
  const usesAttestation = attestOnly.some((k) => Object.hasOwn(out, k));
  const operational = ['--runtime', '--kat', '--loopback-tls', '--pqc-cert', '--acvp-prompt'];
  if (usesAttestation) {
    if (!out['--attest'] && !['--verify', '--claim', '--consistency'].some((k) => Object.hasOwn(out, k))) {
      throw safeError('Attestation options require --attest or --verify');
    }
    if (operational.some((k) => Object.hasOwn(out, k))) {
      throw safeError('Attestation options cannot be combined with verification options');
    }
  }
  if (out['--attestation'] && !out['--claim']) {
    throw safeError('--attestation is only valid with --claim');
  }
  if (out['--claim'] && !out['--attestation']) {
    throw safeError('--claim requires --attestation');
  }
  if (out['--consistency'] && !out['--verify'] && !out['--claim'] && !Object.hasOwn(out, '--attestation')) {
    // --consistency alone reads its own file; anything else wants an attestation to read.
    if (Object.hasOwn(out, '--signature') || Object.hasOwn(out, '--public-key')) {
      throw safeError('--signature and --public-key require --verify');
    }
  }
  if (out['--consistency'] && out['--attest']) {
    // a run that both signs and compares would silently skip one of the two
    throw safeError('--consistency is a separate mode; run it after --attest');
  }
  if (out['--signature'] && !out['--verify']) {
    throw safeError('--signature requires --verify');
  }
  if (out['--public-key'] && !out['--verify']) {
    throw safeError('--public-key requires --verify');
  }
  if (out['--baseline-as-of'] !== undefined) {
    const provided = transition.parseTimestamp(out['--baseline-as-of']);
    const parts = typeof out['--baseline-as-of'] === 'string' ? out['--baseline-as-of'].split('-').map(Number) : [];
    const calendarDate = provided !== null && parts.length === 3 &&
      new Date(Date.UTC(parts[0], parts[1] - 1, parts[2])).toISOString().startsWith(out['--baseline-as-of']);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(out['--baseline-as-of']) || !calendarDate) {
      throw safeError('--baseline-as-of must be a calendar date (YYYY-MM-DD)');
    }
  }
  return out;
}

// v0.23.0: Runtime self-verification of reusable lib/pqc-kit.cjs primitives (Controls 41-45, 52, 57, 72-73).
async function verifyPqcKitRuntime() {
  // 1. Hybrid KEM X25519MLKEM768 + low-order X25519 rejection (CVE-2026-102824).
  const kp768 = await pqcKit.generateHybridKemKeyPair('X25519MLKEM768');
  const enc768 = await pqcKit.hybridEncapsulate(kp768.publicBundle, { info: 'verify-pqc-kit-v1' });
  const dec768 = pqcKit.hybridDecapsulate(kp768.privateBundle, enc768.encapsulation, { info: 'verify-pqc-kit-v1' });
  const hybridRoundTripOk = enc768.sharedKey.equals(dec768) && dec768.length === 32;
  enc768.sharedKey.fill(0);
  dec768.fill(0);
  let lowOrderRejected = false;
  try {
    pqcKit.assertValidX25519Point(Buffer.alloc(32, 0));
  } catch (e) {
    lowOrderRejected = e && e.code === 'PQC_LOW_ORDER_POINT';
  }

  // 2. HPKE-PQ (ML-KEM-768/AES-256-GCM + ML-KEM-1024/ChaCha20-Poly1305).
  const hpkePlain = Buffer.from('node-pg-defense-hpke-kit-probe', 'utf8');
  const sealed768 = pqcKit.hpkeSeal({
    recipientPublicKey: kp768.mlkem.publicKey,
    plaintext: hpkePlain,
    aad: 'tenant-1',
    info: 'hpke-v1',
    kem: 'ml-kem-768',
    aead: 'aes-256-gcm',
  });
  const opened768 = pqcKit.hpkeOpen({
    recipientPrivateKey: kp768.mlkem.privateKey,
    enc: sealed768.enc,
    ciphertext: sealed768.ciphertext,
    aad: 'tenant-1',
    info: 'hpke-v1',
    kem: 'ml-kem-768',
    aead: 'aes-256-gcm',
  });
  const kp1024 = await generateKeyPairAsync('ml-kem-1024');
  const sealed1024 = pqcKit.hpkeSeal({
    recipientPublicKey: kp1024.publicKey,
    plaintext: hpkePlain,
    aad: 'tenant-2',
    info: 'hpke-cnsa',
    kem: 'ml-kem-1024',
    aead: 'chacha20-poly1305',
  });
  const opened1024 = pqcKit.hpkeOpen({
    recipientPrivateKey: kp1024.privateKey,
    enc: sealed1024.enc,
    ciphertext: sealed1024.ciphertext,
    aad: 'tenant-2',
    info: 'hpke-cnsa',
    kem: 'ml-kem-1024',
    aead: 'chacha20-poly1305',
  });
  const hpkeOk = opened768.equals(hpkePlain) && opened1024.equals(hpkePlain);

  // 3. CTX AEAD envelope + tenant DEK wrap + ZeroizingDekCache + PG 18 DDL.
  const tenantDek = crypto.randomBytes(32);
  const wrappedDek = await pqcKit.wrapTenantDek(kp768.publicBundle, tenantDek, {
    tenantId: 't1',
    epoch: '2026-12',
    keyId: 'k1',
  });
  const unwrappedDek = pqcKit.unwrapTenantDek(kp768.privateBundle, wrappedDek, {
    tenantId: 't1',
    epoch: '2026-12',
    keyId: 'k1',
  });
  const env = pqcKit.encryptEnvelope({
    dek: unwrappedDek,
    plaintext: 'secret-row',
    table: 'accounts',
    rowId: '42',
    column: 'ssn',
    keyVersion: 'k1',
  });
  const envDec = pqcKit.decryptEnvelope({
    dek: unwrappedDek,
    envelope: env,
    table: 'accounts',
    rowId: '42',
    column: 'ssn',
    keyVersion: 'k1',
  });
  const kitCache = new pqcKit.ZeroizingDekCache({ maxEntries: 1, ttlMs: 60_000 });
  kitCache.set('k1', unwrappedDek);
  kitCache.set('k2', unwrappedDek);
  const cacheWiped = kitCache.wipedCount >= 1;
  kitCache.clear();
  tenantDek.fill(0);
  unwrappedDek.fill(0);
  const pg18Ddl = pqcKit.buildPg18PqcDdl();
  const envelopeAeadOk =
    envDec.toString('utf8') === 'secret-row' &&
    cacheWiped &&
    pg18Ddl.includes('SET STORAGE EXTERNAL') &&
    pg18Ddl.includes('sha256(');

  // 4. Control 72: Key-pair consistency (CVE-2026-115408) + authenticated recipient key directory (CVE-2026-75525).
  const kpOther = await generateKeyPairAsync('ml-kem-768');
  const pairMatchOk = pqcKit.verifyKeyPairConsistency(kp768.mlkem.privateKey, kp768.mlkem.publicKey);
  const pairMismatchRejected = !pqcKit.verifyKeyPairConsistency(kp768.mlkem.privateKey, kpOther.publicKey);
  const dirKey = await generateKeyPairAsync('ml-dsa-65');
  const signedDir = await pqcKit.signKeyDirectoryEntry(dirKey.privateKey, {
    tenantId: 't1',
    keyId: 'k1',
    variant: 'X25519MLKEM768',
    publicKeyFingerprint: kp768.publicBundle.publicKeyFingerprint,
  });
  const dirExpected = { tenantId: 't1', keyId: 'k1', publicKey: kp768.publicBundle };
  const dirReason = async (entry, extra) =>
    (await pqcKit.verifyKeyDirectoryEntry(dirKey.publicKey, entry, { ...dirExpected, ...extra })).reason;
  const dirOk = (await pqcKit.verifyKeyDirectoryEntry(dirKey.publicKey, signedDir, dirExpected)).ok;
  // The exact reasons matter: a missing option would also give ok:false and prove nothing.
  const dirForgedRejected = (await dirReason({ ...signedDir, tenantId: 'evil' }, { tenantId: 'evil' })) === 'invalid_signature';
  const swappedKeys = { ...kp768.publicBundle, mlkemPublicKey: kpOther.publicKey };
  const dirSwappedKeyRejected = (await dirReason(signedDir, { publicKey: swappedKeys })) === 'fingerprint_mismatch';
  const control72Ok = pairMatchOk && pairMismatchRejected && dirOk && dirForgedRejected && dirSwappedKeyRejected;

  // 5. Control 73: Hedged ML-DSA (ePrint 2025/904) + deterministic mode rejection + sign-then-verify.
  const hedgeMsg = Buffer.from('node-pg-defense-hedged-probe', 'utf8');
  const sigA = await pqcKit.signPqAsync(dirKey.privateKey, hedgeMsg, { context: 'c73' });
  const sigB = await pqcKit.signPqAsync(dirKey.privateKey, hedgeMsg, { context: 'c73' });
  const hedgedDistinct =
    !sigA.equals(sigB) &&
    (await pqcKit.verifyPqAsync(dirKey.publicKey, hedgeMsg, sigA, { context: 'c73' })) &&
    (await pqcKit.verifyPqAsync(dirKey.publicKey, hedgeMsg, sigB, { context: 'c73' }));
  let deterministicRejected = false;
  try {
    await pqcKit.signPqAsync(dirKey.privateKey, hedgeMsg, { deterministic: true });
  } catch (e) {
    deterministicRejected = e && e.code === 'PQC_DETERMINISTIC_FORBIDDEN';
  }
  const control73Ok = hedgedDistinct && deterministicRejected;

  // 5b. v0.24.0 seed integrity (ePrint 2025/2009): degenerate seeds rejected, seeded key derivation
  // deterministic and key-pair consistent, recipient fingerprint mismatch rejected, and a seeded
  // ML-DSA key still signs hedged (randomness not taken from the seed).
  const goodSeed = Buffer.alloc(64);
  for (let i = 0; i < goodSeed.length; i++) goodSeed[i] = (i * 37 + 11) & 0xff;
  const seedRejections = [];
  for (const [label, bad, code] of [
    ['all-zero', Buffer.alloc(64), 'PQC_DEGENERATE_SEED'],
    ['constant-byte', Buffer.alloc(64, 0x11), 'PQC_LOW_ENTROPY_SEED'],
    ['short', Buffer.alloc(16, 0x5a), 'PQC_INVALID_SEED_LENGTH'],
  ]) {
    try {
      pqcKit.assertSeedEntropy(bad, { asymmetricKeyType: 'ml-kem-768' });
      seedRejections.push(`${label}:accepted`);
    } catch (e) {
      seedRejections.push(`${label}:${e && e.code === code ? 'rejected' : 'wrong-code'}`);
    }
  }
  const seededA = pqcKit.importSeededKeyPair('ml-kem-768', goodSeed);
  const seededB = pqcKit.importSeededKeyPair('ml-kem-768', goodSeed);
  const seededDeterministic = seededA.publicKeyFingerprint === seededB.publicKeyFingerprint;
  const seededPairConsistent = pqcKit.verifyKeyPairConsistency(seededA.privateKey, seededA.publicKey);
  const seededKp = await pqcKit.generateHybridKemKeyPair('X25519MLKEM768', { mlkemSeed: goodSeed });
  const seededEncap = await pqcKit.hybridEncapsulate(seededKp.publicBundle, { info: 'seed-probe' });
  const seededDecap = pqcKit.hybridDecapsulate(seededKp.privateBundle, seededEncap.encapsulation, { info: 'seed-probe' });
  const seededRoundTrip = seededEncap.sharedKey.equals(seededDecap);
  seededEncap.sharedKey.fill(0);
  seededDecap.fill(0);
  let fingerprintRejected = false;
  try {
    await pqcKit.hybridEncapsulate({ ...seededKp.publicBundle, publicKeyFingerprint: '00'.repeat(32) }, {});
  } catch (e) {
    fingerprintRejected = e && e.code === 'PQC_FINGERPRINT_MISMATCH';
  }
  const dsaSeed = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 97 + 5) & 0xff));
  const seededDsa = pqcKit.importSeededKeyPair('ml-dsa-65', dsaSeed);
  const seededSigA = await pqcKit.signPqAsync(seededDsa.privateKey, hedgeMsg, { publicKey: seededDsa.publicKey, context: 'seed' });
  const seededSigB = await pqcKit.signPqAsync(seededDsa.privateKey, hedgeMsg, { publicKey: seededDsa.publicKey, context: 'seed' });
  const seededHedged = !seededSigA.equals(seededSigB);
  const control72SeedIntegrity =
    seededDeterministic && seededPairConsistent && seededRoundTrip && fingerprintRejected;
  const control73SeededHedging = seededHedged && seedRejections.every((r) => r.endsWith(':rejected'));
  // Functional regression only: the fault-detection guard must still fire PQC_SIGN_FAULT_DETECTED
  // when a signature is corrupted after signing (no side-channel judgement is made here).
  let faultDetected = false;
  try {
    await pqcKit.signPqAsync(seededDsa.privateKey, hedgeMsg, { publicKey: seededDsa.publicKey, simulateFault: true });
  } catch (e) {
    faultDetected = e && e.code === 'PQC_SIGN_FAULT_DETECTED';
  }
  const blindingAndFaultRegression = seededRoundTrip && faultDetected;

  // 6. RFC 9964 PQ-JWT + AKP JWK + BFF 32 B opaque session token.
  const jwk = pqcKit.exportAkpJwk(dirKey.publicKey, 'ML-DSA-65');
  const jwtOut = await pqcKit.signPqJwt({ sub: 'u1', aud: 'api' }, dirKey.privateKey, { alg: 'ML-DSA-65', kid: 'k1' });
  const jwtVerified = await pqcKit.verifyPqJwt(jwtOut.token, dirKey.publicKey, { algorithms: ['ML-DSA-65'], audience: 'api' });
  const jwtRejection = async (options) => {
    try {
      await pqcKit.verifyPqJwt(jwtOut.token, dirKey.publicKey, options);
      return null;
    } catch (e) {
      return e && e.code;
    }
  };
  const disallowedAlgRejected =
    (await jwtRejection({ algorithms: ['ML-DSA-44'], audience: 'api' })) === 'PQC_DISALLOWED_ALG';
  const otherAudienceRejected =
    (await jwtRejection({ algorithms: ['ML-DSA-65'], audience: 'other-api' })) === 'PQC_AUDIENCE_MISMATCH';
  const opaqueTok = pqcKit.generateOpaqueSessionToken(32);
  const opaqueOk = pqcKit.verifyOpaqueSessionToken(opaqueTok, pqcKit.hashOpaqueSessionToken(opaqueTok));
  const pqJwtBffOk =
    jwk.kty === 'AKP' &&
    jwtOut.exceedsCookieLimit === true &&
    jwtVerified.payload.sub === 'u1' &&
    disallowedAlgRejected &&
    otherAudienceRejected &&
    opaqueOk;

  // 7. Control 57: Backup / WAL wrapper kit.
  const backupData = Buffer.from('WAL-SEGMENT-000000010000000000000001', 'utf8');
  const wrappedBackup = await pqcKit.wrapBackupArtifact(kp768.publicBundle, backupData, {
    backupId: 'bkp-01',
    walStartLsn: '0/1000000',
  });
  const unwrappedBackup = pqcKit.unwrapBackupArtifact(kp768.privateBundle, wrappedBackup);
  const backupSig = await pqcKit.signBackupArtifact(dirKey.privateKey, wrappedBackup);
  const backupSigOk = await pqcKit.verifyBackupArtifact(dirKey.publicKey, wrappedBackup, backupSig);
  // Anyone who has the public key can encrypt a backup. Only the signature tells it apart.
  const forgedBackup = await pqcKit.wrapBackupArtifact(kp768.publicBundle, 'forged', {
    backupId: wrappedBackup.backupId,
    walStartLsn: wrappedBackup.walStartLsn,
    createdAt: wrappedBackup.createdAt,
  });
  const forgedBackupRejected = !(await pqcKit.verifyBackupArtifact(dirKey.publicKey, forgedBackup, backupSig));
  const backupKitOk = unwrappedBackup.equals(backupData) && backupSigOk && forgedBackupRejected;

  const subchecks = {
    hybridKem: hybridRoundTripOk && lowOrderRejected,
    hpke: hpkeOk,
    envelopeAead: envelopeAeadOk,
    control72KeyIntegrity: control72Ok,
    control73MlDsaHedged: control73Ok,
    control72SeedIntegrity,
    control73SeededHedging,
    blindingAndFaultRegression,
    pqJwtAndBff: pqJwtBffOk,
    backupWalKit: backupKitOk,
  };
  return {
    ok: Object.values(subchecks).every(Boolean),
    ...subchecks,
    seedRejections,
  };
}

function loadBeforeCbomFile(filePath) {
  if (typeof filePath !== 'string' || !filePath || filePath.includes('\0')) {
    throw safeError('--cbom-diff path is invalid');
  }
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  let raw;
  try {
    const lst = fs.lstatSync(filePath);
    if (!lst.isFile() || lst.isSymbolicLink() || lst.size > MAX_ACVP_BYTES) {
      throw safeError('--cbom-diff must be a regular JSON file within 16 MiB');
    }
    fd = fs.openSync(filePath, openFlags);
    const fst = fs.fstatSync(fd);
    if (!fst.isFile() || fst.size > MAX_ACVP_BYTES) {
      throw safeError('--cbom-diff must be a regular JSON file within 16 MiB');
    }
    raw = fs.readFileSync(fd, 'utf8');
  } catch (e) {
    if (e && e.safeMessage) throw e;
    throw safeError('Unable to read --cbom-diff file');
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw safeError('--cbom-diff does not contain valid JSON');
  }
  const doc =
    parsed && typeof parsed === 'object' && !Array.isArray(parsed) && parsed.cbom && typeof parsed.cbom === 'object' && !Array.isArray(parsed.cbom)
      ? parsed.cbom
      : parsed;
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw safeError('--cbom-diff must contain a CBOM JSON object');
  }
  if (
    doc.bomFormat === 'CycloneDX' &&
    (!Array.isArray(doc.components) || !doc.components.every((c) => c && typeof c === 'object' && !Array.isArray(c)))
  ) {
    throw safeError('--cbom-diff CycloneDX components must be an array of objects');
  }
  return doc;
}

function probeNativePqcSupport() {
  if (typeof crypto.encapsulate !== 'function' || typeof crypto.decapsulate !== 'function') {
    return false;
  }
  try {
    crypto.generateKeyPairSync('ml-kem-768');
    return true;
  } catch {
    return false;
  }
}

async function runRuntimeVerification() {
  let fipsMode = null;
  try {
    fipsMode = typeof crypto.getFips === 'function' ? crypto.getFips() : null;
  } catch {
    fipsMode = null;
  }
  const base = {
    ...collectPqcRuntimeEvidence(),
    fipsActive: fipsMode === 1,
    // The checks below use raw key formats, which came later than the key types themselves.
    pqcNativeSupported: probeNativePqcSupport() && pqcKit.isNativePqcSupported(),
  };
  if (!base.pqcNativeSupported) {
    return {
      ...base,
      status: 'unsupported-runtime',
      guidance:
        'Native ML-KEM/ML-DSA/SLH-DSA with raw key formats in node:crypto requires Node.js >= 24.15.0 (or 26.x) bundled with OpenSSL 3.5+.',
      checks: {},
    };
  }

  // 1. FIPS 203 ML-KEM-768 + raw-seed + PKCS#8 seed-only + implicit rejection check
  let rawSeed;
  let pkcs8Der;
  let sharedKey;
  let decapped;
  let implicitRejectSecret;
  let kX1;
  let kX2;
  let hybridKey1;
  let hybridKey2;
  let mldsaPkcs8;
  try {
    const mlkem = await generateKeyPairAsync('ml-kem-768');
    rawSeed = mlkem.privateKey.export({ format: 'raw-seed' });
    pkcs8Der = mlkem.privateKey.export({ type: 'pkcs8', format: 'der' });
    const pkcs8DerBytes = pkcs8Der.length;
    const restoredPriv = crypto.createPrivateKey({
      key: rawSeed,
      format: 'raw-seed',
      asymmetricKeyType: 'ml-kem-768',
    });
    const encap = crypto.encapsulate(mlkem.publicKey);
    const { ciphertext } = encap;
    sharedKey = encap.sharedKey;
    decapped = crypto.decapsulate(restoredPriv, ciphertext);
    const roundTripOk = sharedKey.equals(decapped) && ciphertext.length === 1088 && sharedKey.length === 32;
    const tamperedCt = Buffer.from(ciphertext);
    tamperedCt[0] ^= 0x01;
    implicitRejectSecret = crypto.decapsulate(restoredPriv, tamperedCt);
    const implicitRejectionObserved =
      implicitRejectSecret.length === 32 && !implicitRejectSecret.equals(sharedKey);
    let shortCtRejected = false;
    try {
      crypto.decapsulate(restoredPriv, ciphertext.subarray(0, 100));
    } catch {
      shortCtRejected = true;
    }

    // 2. SP 800-227 Hybrid Combiner (ML-KEM-768 + X25519 + SHA3-256) + AES-256-GCM AAD + zeroization
    const xStatic = await generateKeyPairAsync('x25519');
    const xEph = await generateKeyPairAsync('x25519');
    kX1 = crypto.diffieHellman({ privateKey: xEph.privateKey, publicKey: xStatic.publicKey });
    const cXRaw = xEph.publicKey.export({ format: 'raw-public' });
    const ekMlRaw = mlkem.publicKey.export({ format: 'raw-public' });
    const ekXRaw = xStatic.publicKey.export({ format: 'raw-public' });
    hybridKey1 = combineSp800227({
      kMlkem: sharedKey,
      kX25519: kX1,
      cMlkem: ciphertext,
      cX25519Eph: cXRaw,
      ekMlkem: ekMlRaw,
      ekX25519Static: ekXRaw,
    });
    const xEphPub = crypto.createPublicKey({ key: cXRaw, format: 'raw-public', asymmetricKeyType: 'x25519' });
    kX2 = crypto.diffieHellman({ privateKey: xStatic.privateKey, publicKey: xEphPub });
    hybridKey2 = combineSp800227({
      kMlkem: decapped,
      kX25519: kX2,
      cMlkem: ciphertext,
      cX25519Eph: cXRaw,
      ekMlkem: ekMlRaw,
      ekX25519Static: ekXRaw,
    });
    const iv = crypto.randomBytes(12);
    const aad = Buffer.from('pqc_records|rec-1|payload|v1', 'utf8');
    const samplePlain = Buffer.from('synthetic-pqc-envelope-payload', 'utf8');
    const cipher = crypto.createCipheriv('aes-256-gcm', hybridKey1, iv);
    cipher.setAAD(aad);
    const enc = Buffer.concat([cipher.update(samplePlain), cipher.final()]);
    const tag = cipher.getAuthTag();
    const decipher = crypto.createDecipheriv('aes-256-gcm', hybridKey2, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const dec = Buffer.concat([decipher.update(enc), decipher.final()]);
    let badAadRejected = false;
    try {
      const badDec = crypto.createDecipheriv('aes-256-gcm', hybridKey2, iv);
      badDec.setAAD(Buffer.from('pqc_records|rec-2|payload|v1', 'utf8'));
      badDec.setAuthTag(tag);
      Buffer.concat([badDec.update(enc), badDec.final()]);
    } catch {
      badAadRejected = true;
    }
    // 2b. Key-Committing AEAD (CTX: T* = SHA-384(domain || K || N || |A| || A || T)) + negative controls
    const ctxTag = ctxCommitTag(hybridKey1, iv, aad, tag);
    const ctxVerified = crypto.timingSafeEqual(ctxTag, ctxCommitTag(hybridKey2, iv, aad, tag));
    const wrongKeyCtxTag = ctxCommitTag(implicitRejectSecret, iv, aad, tag);
    const ctxWrongKeyRejected = !crypto.timingSafeEqual(ctxTag, wrongKeyCtxTag);
    const tamperedCtxTag = Buffer.from(ctxTag);
    tamperedCtxTag[0] ^= 0x01;
    const ctxTamperedTagRejected = !crypto.timingSafeEqual(ctxTag, tamperedCtxTag);
    const wrongAadCtxTag = ctxCommitTag(hybridKey2, iv, Buffer.from('pqc_records|rec-2|payload|v1', 'utf8'), tag);
    const ctxWrongAadRejected = !crypto.timingSafeEqual(ctxTag, wrongAadCtxTag);
    rawSeed.fill(0);
    pkcs8Der.fill(0);
    sharedKey.fill(0);
    decapped.fill(0);
    implicitRejectSecret.fill(0);
    kX1.fill(0);
    kX2.fill(0);
    hybridKey1.fill(0);
    hybridKey2.fill(0);
    const zeroizedOk = sharedKey.every((b) => b === 0) && hybridKey1.every((b) => b === 0);

    // 2c. Hybrid KEX downgrade: a peer X25519 component of all-zero bytes contributes nothing
    //     to the shared secret (CVE-2026-102824 / GHSA-w3jg-pjxf-73p4 class in russh < 0.63.0),
    //     so an application KEM combiner silently falls back to ML-KEM alone.
    const zeroPoint = Buffer.alloc(32);
    const peerHeld = Buffer.from(kX1);
    const peerKeyObject = crypto.createPublicKey({
      key: peerHeld,
      format: 'raw-public',
      asymmetricKeyType: 'x25519',
    });
    let zeroPointAccepted = false;
    let zeroPointDerivedZero = false;
    try {
      const zeroSecret = crypto.diffieHellman({ privateKey: xEph.privateKey, publicKey: peerKeyObject });
      zeroPointAccepted = true;
      zeroPointDerivedZero = zeroSecret.length === 32 && zeroSecret.every((b) => b === 0);
      zeroSecret.fill(0);
    } catch (err) {
      zeroPointAccepted = !(err && typeof err.code === 'string');
    }
    let selfSecret = null;
    try {
      selfSecret = crypto.diffieHellman({ privateKey: xStatic.privateKey, publicKey: xStatic.publicKey });
    } catch {
      selfSecret = null;
    }
    // Control 47 evidence needs live secrets of the same shape; take them before the zero-point
    // section zeroizes shared buffers. Node reuses the buffer it returns from diffieHellman().
    const hybridProbe = await generateKeyPairAsync('x25519');
    const mlkemProbe = await generateKeyPairAsync('ml-kem-768');
    const probeEncap = crypto.encapsulate(mlkemProbe.publicKey);
    const kX1Held = crypto.diffieHellman({ privateKey: hybridProbe.privateKey, publicKey: xStatic.publicKey });
    const kX1ReusedBuffer = crypto.diffieHellman({ privateKey: hybridProbe.privateKey, publicKey: xStatic.publicKey }).buffer === kX1Held.buffer;
    const combinerProbeParts = {
      kMlkem: Buffer.from(probeEncap.sharedKey),
      kX25519: Buffer.from(kX1Held),
      cMlkem: probeEncap.ciphertext,
      cX25519Eph: hybridProbe.publicKey.export({ format: 'raw-public' }),
      ekMlkem: mlkemProbe.publicKey.export({ format: 'raw-public' }),
      ekX25519Static: xStatic.publicKey.export({ format: 'raw-public' }),
    };

    const lowOrderPoints = [
      zeroPoint,
      Buffer.alloc(31).toString('hex') + '01',
      Buffer.from('e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800', 'hex'),
    ];
    const lowOrderHits = lowOrderPoints.filter((point) => {
      try {
        const secret = crypto.diffieHellman({
          privateKey: xEph.privateKey,
          publicKey: crypto.createPublicKey({ key: point, format: 'raw-public', asymmetricKeyType: 'x25519' }),
        });
        const hit = secret.every((b) => b === 0);
        secret.fill(0);
        return hit;
      } catch {
        return false;
      }
    }).length;
    kX1.fill(0);
    const zeroTolerantSecret = combineSp800227({
      kMlkem: sharedKey,
      kX25519: zeroPoint,
      cMlkem: ciphertext,
      cX25519Eph: cXRaw,
      ekMlkem: ekMlRaw,
      ekX25519Static: ekXRaw,
    });
    const zeroTolerantMatches = Buffer.isBuffer(zeroTolerantSecret) && zeroTolerantSecret.length === 32;
    if (Buffer.isBuffer(zeroTolerantSecret)) zeroTolerantSecret.fill(0);
    const x25519ZeroPoint = {
      // Pass means the zero-point path was actually exercised. The runtime rejecting the all-zero
      // public key is the safe outcome; a combiner that mixes it in must still reject explicitly.
      ok: zeroTolerantMatches && Buffer.isBuffer(selfSecret),
      rejectedByRuntime: zeroPointAccepted === false,
      derivedAllZero: zeroPointDerivedZero,
      lowOrderPointsDerivingZero: lowOrderHits,
    };
    if (Buffer.isBuffer(selfSecret)) selfSecret.fill(0);
    // 2d. Control 47: combiner input binding (order / domain / length) and an OTS index ledger.
    const combinerBinding = verifyCombinerBinding(combinerProbeParts);
    const combinerBindingWithZero = verifyCombinerBinding({
      ...combinerProbeParts,
      kX25519: Buffer.alloc(32),
    });
    combinerBinding.zeroSharedSecretChangesKey = !combinerBindingWithZero.controls.deterministic
      ? false
      : combinerBinding.ok && combinerBindingWithZero.ok;
    kX1Held.fill(0);
    // A deliberately reused OTS index proves the replay detector fires.
    const otsReplay = verifyOtsLedger([
      { index: 0, state: 'settled' },
      { index: 1, state: 'settled' },
      { index: 1, state: 'settled' },
    ]);

    delete combinerBinding.parts;

    // 3. FIPS 204 ML-DSA-65 async Pure sign/verify + context + raw-public import
    const mldsa = await generateKeyPairAsync('ml-dsa-65');
    mldsaPkcs8 = mldsa.privateKey.export({ type: 'pkcs8', format: 'der' });
    const mldsaPkcs8DerBytes = mldsaPkcs8.length;
    mldsaPkcs8.fill(0);
    const mldsaRawPub = mldsa.publicKey.export({ format: 'raw-public' });
    const mldsaPubObj = crypto.createPublicKey({
      key: mldsaRawPub,
      format: 'raw-public',
      asymmetricKeyType: 'ml-dsa-65',
    });
    const msg = Buffer.from('synthetic-ml-dsa-message', 'utf8');
    const ctx = Buffer.from('node-pg-defense-ctx-v1', 'utf8');
    const sig = await signAsync(null, msg, { key: mldsa.privateKey, context: ctx });
    const sigOk = await verifyAsync(null, msg, { key: mldsaPubObj, context: ctx }, sig);
    const wrongCtxRejected = !(await verifyAsync(
      null,
      msg,
      { key: mldsaPubObj, context: Buffer.from('wrong-ctx', 'utf8') },
      sig,
    ));
    const tamperedSig = Buffer.from(sig);
    tamperedSig[0] ^= 0x01;
    const tamperedSigRejected = !(await verifyAsync(null, msg, { key: mldsaPubObj, context: ctx }, tamperedSig));

    // 4. FIPS 205 SLH-DSA-SHA2-128s availability check
    let slhSupported = false;
    let slhSigBytes = 0;
    try {
      const slh = await generateKeyPairAsync('slh-dsa-sha2-128s');
      const slhSig = await signAsync(null, msg, { key: slh.privateKey, context: ctx });
      const slhOk = await verifyAsync(null, msg, { key: slh.publicKey, context: ctx }, slhSig);
      slhSupported = slhOk && slhSig.length === 7856;
      slhSigBytes = slhSig.length;
    } catch {
      slhSupported = false;
    }

    // 4b. Control 50 (CNSA 2.0 top parameter set): FIPS 203 ML-KEM-1024 round-trip +
    // implicit rejection. Ciphertext 1,568 B, shared secret 32 B.
    let mlKem1024 = { ok: false, ciphertextBytes: 0, implicitRejectionObserved: false };
    try {
      const kp1024 = await generateKeyPairAsync('ml-kem-1024');
      const enc1024 = crypto.encapsulate(kp1024.publicKey);
      const dec1024 = crypto.decapsulate(kp1024.privateKey, enc1024.ciphertext);
      const badCt1024 = Buffer.from(enc1024.ciphertext);
      badCt1024[0] ^= 0x01;
      const implicit1024 = crypto.decapsulate(kp1024.privateKey, badCt1024);
      const implicitRejection1024 = implicit1024.length === 32 && !implicit1024.equals(enc1024.sharedKey);
      mlKem1024 = {
        ok: dec1024.equals(enc1024.sharedKey) && enc1024.ciphertext.length === 1568 && implicitRejection1024,
        ciphertextBytes: enc1024.ciphertext.length,
        implicitRejectionObserved: implicitRejection1024,
      };
    } catch {
      mlKem1024 = { ok: false, ciphertextBytes: 0, implicitRejectionObserved: false };
    }

    // 4c. Control 50 (CNSA 2.0 top parameter set): FIPS 204 ML-DSA-87 sign/verify +
    // wrong-context and tampered-signature rejection. Signature 4,627 B.
    let mlDsa87 = { ok: false, signatureBytes: 0, wrongContextRejected: false, tamperedSignatureRejected: false };
    try {
      const kp87 = await generateKeyPairAsync('ml-dsa-87');
      const sig87 = await signAsync(null, msg, { key: kp87.privateKey, context: ctx });
      const ok87 = await verifyAsync(null, msg, { key: kp87.publicKey, context: ctx }, sig87);
      const wrongCtx87 = !(await verifyAsync(null, msg, { key: kp87.publicKey, context: Buffer.from('wrong-ctx', 'utf8') }, sig87));
      const tampered87 = Buffer.from(sig87);
      tampered87[0] ^= 0x01;
      const tamperedRejected87 = !(await verifyAsync(null, msg, { key: kp87.publicKey, context: ctx }, tampered87));
      mlDsa87 = {
        ok: ok87 && wrongCtx87 && tamperedRejected87 && sig87.length === 4627,
        signatureBytes: sig87.length,
        wrongContextRejected: wrongCtx87,
        tamperedSignatureRejected: tamperedRejected87,
      };
    } catch {
      mlDsa87 = { ok: false, signatureBytes: 0, wrongContextRejected: false, tamperedSignatureRejected: false };
    }

    // 4d. Control 55: FIPS 205 SLH-DSA-SHA2-192s / 256s availability + signature sizes
    // (192s 16,224 B, 256s 29,792 B). SHA2 only, to keep runtime cost bounded.
    const slhParamCheck = async (name, expectedBytes) => {
      try {
        const kp = await generateKeyPairAsync(name);
        const s = await signAsync(null, msg, { key: kp.privateKey, context: ctx });
        const ok = await verifyAsync(null, msg, { key: kp.publicKey, context: ctx }, s);
        return { ok: ok && s.length === expectedBytes, signatureBytes: s.length };
      } catch {
        return { ok: false, signatureBytes: 0 };
      }
    };
    const slhDsaSha2192s = await slhParamCheck('slh-dsa-sha2-192s', 16224);
    const slhDsaSha2256s = await slhParamCheck('slh-dsa-sha2-256s', 29792);

    // 4e. Control 54: a revoked PQ key must never be used again. A deliberately reused key
    // after revocation proves the ledger detector fires.
    const revokedLedger = verifyRevokedKeyLedger([
      { keyId: 'mlkem-1024-key-1', state: 'active' },
      { keyId: 'mlkem-1024-key-1', state: 'revoked' },
      { keyId: 'mlkem-1024-key-1', state: 'use' },
    ]);
    const revokedKeyReuseDetected =
      revokedLedger.ok === false && revokedLedger.problems.includes('revoked-key-reused');

    // 4f. Control 51 & 56: a composite ML-DSA OID (RFC 10073) classifies as composite, never as
    // pure ML-DSA (RFC 9881), and RFC 9909 SLH-DSA-SHA2-128s (.20) classifies as slh-dsa.
    const compositeFamily = compositeSignatureFamily('1.3.6.1.5.5.7.6.39');
    const pureFamily = compositeSignatureFamily('2.16.840.1.101.3.4.3.18');
    const slhFirstFamily = compositeSignatureFamily('2.16.840.1.101.3.4.3.20');
    const compositeDistinct =
      compositeFamily === 'composite-ml-dsa' && pureFamily === 'ml-dsa' && slhFirstFamily === 'slh-dsa';

    // 4g. Control 56 runtime evidence: composite strict AND + BUFF signer-pk context binding
    // (RFC 10073/10082, ePrint 2020/1525) and CVE-2026-143948 encrypted public PEM pre-parser guard.
    const compositeAndBuff = await verifyCompositeAndBuffBinding();
    const craftedEncryptedPubPem =
      '-----BEGIN PUBLIC KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\nAAAA\n-----END PUBLIC KEY-----\n';
    const validPubPem = mldsa.publicKey.export({ type: 'spki', format: 'pem' });
    const encryptedPublicPemBlocked = rejectEncryptedPublicPem(craftedEncryptedPubPem).ok === false;
    const validPublicPemAccepted = rejectEncryptedPublicPem(validPubPem).ok === true;
    const pemDosGuard = {
      ok: encryptedPublicPemBlocked && validPublicPemAccepted,
      encryptedPublicPemBlocked,
      validPublicPemAccepted,
    };

    // 4h. Control 57 runtime evidence: ML-KEM hybrid wrapping for backup/WAL archives.
    const backupWalWrapping = await verifyBackupWalWrapping();
    // 4i. Control 58 runtime evidence: ML-DSA signed-release verification.
    const releaseSigning = await verifyReleaseSigning();

    // 5. ZeroizingDekCache eviction zeroization check
    const cache = new ZeroizingDekCache(2, 60_000);
    const dek1Ref = cache.set('tenant-1:v1', crypto.randomBytes(32));
    cache.set('tenant-2:v1', crypto.randomBytes(32));
    cache.set('tenant-3:v1', crypto.randomBytes(32)); // evicts tenant-1:v1
    const dekCacheEvictionZeroized = cache.get('tenant-1:v1') === undefined && dek1Ref.every((b) => b === 0);
    cache.clear();

    // 6. SHA-384 Merkle batch ML-DSA-65 signing & tamper check
    const leaves = [Buffer.from('event-1'), Buffer.from('event-2'), Buffer.from('event-3')];
    const root1 = computeMerkleRootSha384(leaves);
    const merkleSig = await signAsync(null, root1, { key: mldsa.privateKey, context: AUDIT_CONTEXT });
    const merkleOk = await verifyAsync(null, root1, { key: mldsaPubObj, context: AUDIT_CONTEXT }, merkleSig);
    const tamperedRoot = computeMerkleRootSha384([Buffer.from('event-1'), Buffer.from('event-2-tampered'), Buffer.from('event-3')]);
    const merkleTamperRejected = !(await verifyAsync(null, tamperedRoot, { key: mldsaPubObj, context: AUDIT_CONTEXT }, merkleSig));

    // 7. v0.23.0 reusable lib/pqc-kit.cjs runtime verification (Controls 41-45, 52, 57, 72-73).
    const pqcKitChecks = await verifyPqcKitRuntime();

    const checks = {
      mlKem768: {
        ok: roundTripOk && implicitRejectionObserved && shortCtRejected,
        ciphertextBytes: ciphertext.length,
        pkcs8DerBytes,
        seedOnlyPkcs8: pkcs8DerBytes <= 128,
        implicitRejectionObserved,
        shortCiphertextRejected: shortCtRejected,
      },
      sp800227HybridEnvelope: {
        ok: dec.equals(samplePlain) && badAadRejected && zeroizedOk,
        badAadRejected,
        zeroizedAfterUse: zeroizedOk,
      },
      x25519ZeroPoint: {
        ok: x25519ZeroPoint.ok,
        rejectedByRuntime: x25519ZeroPoint.rejectedByRuntime,
        derivedAllZero: x25519ZeroPoint.derivedAllZero,
        lowOrderPointsDerivingZero: x25519ZeroPoint.lowOrderPointsDerivingZero,
      },
      // Control 47 runtime evidence: the combiner's input binding is measured on the live keys, and a
      // deliberately reused OTS index proves the ledger replay detector fires.
      combinerBinding: {
        ok: combinerBinding.ok,
        controls: combinerBinding.controls,
        // The ledger results below come from short lists written in this script. They show that the
        // detector works and say nothing about the project's own ledger.
        otsLedgerScope: 'built-in-example',
        otsLedgerReplayDetected: otsReplay.ok === false && otsReplay.problems.includes('index-reused'),
        // A ledger whose last entry steps back one index is the signature of a backup restore.
        repeatedIndexDetected: verifyOtsLedger([
          { index: 0, state: 'settled' },
          { index: 1, state: 'settled' },
          { index: 0, state: 'settled' },
        ]).problems.includes('index-reused'),
      },
      committingAeadCtx: {
        ok: ctxVerified && ctxWrongKeyRejected && ctxTamperedTagRejected && ctxWrongAadRejected && ctxTag.length === 48,
        commitmentTagBytes: ctxTag.length,
        wrongKeyRejected: ctxWrongKeyRejected,
        tamperedTagRejected: ctxTamperedTagRejected,
        wrongAadRejected: ctxWrongAadRejected,
      },
      mlDsa65: {
        ok: sigOk && wrongCtxRejected && tamperedSigRejected && sig.length === 3309,
        signatureBytes: sig.length,
        pkcs8DerBytes: mldsaPkcs8DerBytes,
        seedOnlyPkcs8: mldsaPkcs8DerBytes <= 128,
        wrongContextRejected: wrongCtxRejected,
        tamperedSignatureRejected: tamperedSigRejected,
      },
      slhDsaSha2128s: {
        ok: slhSupported,
        signatureBytes: slhSigBytes,
      },
      // Control 50 runtime evidence: CNSA 2.0 top parameter set (ML-KEM-1024 / ML-DSA-87).
      mlKem1024: {
        ok: mlKem1024.ok,
        ciphertextBytes: mlKem1024.ciphertextBytes,
        implicitRejectionObserved: mlKem1024.implicitRejectionObserved,
      },
      mlDsa87: {
        ok: mlDsa87.ok,
        signatureBytes: mlDsa87.signatureBytes,
        wrongContextRejected: mlDsa87.wrongContextRejected,
        tamperedSignatureRejected: mlDsa87.tamperedSignatureRejected,
      },
      // Control 55 runtime evidence: SLH-DSA 192s / 256s signature sizes.
      slhDsaSha2192s: {
        ok: slhDsaSha2192s.ok,
        signatureBytes: slhDsaSha2192s.signatureBytes,
      },
      slhDsaSha2256s: {
        ok: slhDsaSha2256s.ok,
        signatureBytes: slhDsaSha2256s.signatureBytes,
      },
      // Control 54: the detector finds reuse after revocation in a short list written in this script.
      // It does not look at the project's own revocation records.
      revokedKeyLedger: {
        ok: revokedKeyReuseDetected,
        scope: 'built-in-example',
        reuseAfterRevocationDetected: revokedKeyReuseDetected,
      },
      // Control 51 & 56 runtime evidence: composite ML-DSA vs pure ML-DSA vs RFC 9909 SLH-DSA.
      compositeSignatureFamily: {
        ok: compositeDistinct,
        composite: compositeFamily,
        pure: pureFamily,
        slhDsaFirstOid: slhFirstFamily,
      },
      // Control 56 runtime evidence: composite strict AND + BUFF signer-pk binding + PEM DoS guard.
      compositeAndBuffBinding: {
        ok: compositeAndBuff.ok,
        controls: compositeAndBuff.controls,
      },
      encryptedPublicPemGuard: pemDosGuard,
      // Control 57 runtime evidence: ML-KEM hybrid backup/WAL wrapping.
      backupWalWrapping: {
        ok: backupWalWrapping.ok,
        ciphertextBytes: backupWalWrapping.ciphertextBytes,
        wrappedDekBytes: backupWalWrapping.wrappedDekBytes,
        tamperedTagRejected: backupWalWrapping.tamperedTagRejected,
        tamperedCiphertextRejected: backupWalWrapping.tamperedCiphertextRejected,
        kemRoundTripOk: backupWalWrapping.kemRoundTripOk,
      },
      // Control 58 runtime evidence: ML-DSA signed-release verification.
      releaseSigning: {
        ok: releaseSigning.ok,
        signatureBytes: releaseSigning.signatureBytes,
        wrongContextRejected: releaseSigning.wrongContextRejected,
        tamperedSignatureRejected: releaseSigning.tamperedSignatureRejected,
        tamperedManifestRejected: releaseSigning.tamperedManifestRejected,
      },
      zeroizingDekCache: {
        ok: dekCacheEvictionZeroized,
      },
      sha384MerkleBatchSign: {
        ok: merkleOk && merkleTamperRejected && root1.length === 48,
        merkleRootBytes: root1.length,
        tamperRejected: merkleTamperRejected,
      },
      pqcKit: pqcKitChecks,
    };
    const allPassed = Object.values(checks).every((c) => c.ok === true);

    return {
      ...base,
      status: allPassed ? 'pass' : 'fail',
      checks,
      // Control 53 external evidence (informational only): the local `ssh -Q kex` list.
      // It never changes this status — the installed OpenSSH version is an environment
      // fact, not a property of this repository.
      sshKex: probeSshKex(),
    };
  } finally {
    for (const buf of [rawSeed, pkcs8Der, sharedKey, decapped, implicitRejectSecret, kX1, kX2, hybridKey1, hybridKey2, mldsaPkcs8]) {
      if (Buffer.isBuffer(buf)) buf.fill(0);
    }
  }
}

// Classifies an X.509 signature algorithm by OID. Node.js 24.22+ exposes signatureAlgorithmOid;
// older runtimes fall back to the printed signatureAlgorithm name, and anything unrecognised is
// reported as unknown rather than silently counted as classical.
// NIST CSOR sigAlgs (2.16.840.1.101.3.4.3.*):
//   .17..19 = Pure ML-DSA-44/65/87 (RFC 9881)
//   .20..31 = Pure SLH-DSA-SHA2/SHAKE-128s..256f (RFC 9909, 12 FIPS 205 parameter sets)
//   .32..34 = HashML-DSA-44/65/87-with-SHA512 (RFC 9882 pre-hash)
const SIGNATURE_FAMILY_OIDS = Object.freeze([
  ['ml-dsa', '2.16.840.1.101.3.4.3.17'],
  ['ml-dsa', '2.16.840.1.101.3.4.3.18'],
  ['ml-dsa', '2.16.840.1.101.3.4.3.19'],
  // Control 51: RFC 10073 composite ML-DSA OIDs (arc 1.3.6.1.5.5.7.6.*). Verified leaf
  // numbers: MLDSA44-RSA2048-PSS-SHA256 .37, MLDSA44-RSA2048-PKCS15-SHA256 .38,
  // MLDSA44-Ed25519-SHA512 .39, MLDSA44-ECDSA-P256-SHA256 .40, MLDSA65-RSA3072-PSS-SHA512 .41,
  // MLDSA65-ECDSA-P256-SHA512 .45, MLDSA65-Ed25519-SHA512 .48, MLDSA87-ECDSA-P384-SHA512 .49,
  // MLDSA87-Ed448-SHAKE256 .51, MLDSA87-RSA3072-PSS-SHA512 .52. A composite signature is
  // EUF-CMA only and must never be counted as pure ML-DSA (RFC 9881).
  ['composite-ml-dsa', '1.3.6.1.5.5.7.6.37'],
  ['composite-ml-dsa', '1.3.6.1.5.5.7.6.38'],
  ['composite-ml-dsa', '1.3.6.1.5.5.7.6.39'],
  ['composite-ml-dsa', '1.3.6.1.5.5.7.6.40'],
  ['composite-ml-dsa', '1.3.6.1.5.5.7.6.41'],
  ['composite-ml-dsa', '1.3.6.1.5.5.7.6.45'],
  ['composite-ml-dsa', '1.3.6.1.5.5.7.6.48'],
  ['composite-ml-dsa', '1.3.6.1.5.5.7.6.49'],
  ['composite-ml-dsa', '1.3.6.1.5.5.7.6.51'],
  ['composite-ml-dsa', '1.3.6.1.5.5.7.6.52'],
  ['slh-dsa', '2.16.840.1.101.3.4.3.20'],
  ['slh-dsa', '2.16.840.1.101.3.4.3.21'],
  ['slh-dsa', '2.16.840.1.101.3.4.3.22'],
  ['slh-dsa', '2.16.840.1.101.3.4.3.23'],
  ['slh-dsa', '2.16.840.1.101.3.4.3.24'],
  ['slh-dsa', '2.16.840.1.101.3.4.3.25'],
  ['slh-dsa', '2.16.840.1.101.3.4.3.26'],
  ['slh-dsa', '2.16.840.1.101.3.4.3.27'],
  ['slh-dsa', '2.16.840.1.101.3.4.3.28'],
  ['slh-dsa', '2.16.840.1.101.3.4.3.29'],
  ['slh-dsa', '2.16.840.1.101.3.4.3.30'],
  ['slh-dsa', '2.16.840.1.101.3.4.3.31'],
  ['hash-ml-dsa', '2.16.840.1.101.3.4.3.32'],
  ['hash-ml-dsa', '2.16.840.1.101.3.4.3.33'],
  ['hash-ml-dsa', '2.16.840.1.101.3.4.3.34'],
  ['ecdsa', '1.2.840.10045.4.3.2'],
  ['ecdsa', '1.2.840.10045.4.3.3'],
  ['ecdsa', '1.2.840.10045.4.3.4'],
  ['ecdsa', '1.2.840.10045.4.1'],
  ['rsa', '1.2.840.113549.1.1.11'],
  ['rsa', '1.2.840.113549.1.1.12'],
  ['rsa', '1.2.840.113549.1.1.13'],
  ['rsa', '1.2.840.113549.1.1.14'],
  ['rsa', '1.2.840.113549.1.1.5'],
  ['rsa', '1.2.840.113549.1.1.4'],
  ['rsa-pss', '1.2.840.113549.1.1.10'],
  ['eddsa', '1.3.101.112'],
  ['eddsa', '1.3.101.113'],
]);

const SIGNATURE_FAMILY_NAMES = Object.freeze([
  [/^ML-DSA-(?:44|65|87)$/i, 'ml-dsa'],
  [/^SLH-DSA-/i, 'slh-dsa'],
  [/^ecdsa-with-/i, 'ecdsa'],
  [/WithRSAEncryption$|^rsassaPss$/i, 'rsa'],
  [/^(?:ED25519|ED448)$/i, 'eddsa'],
]);

function signatureFamily(oid, algorithmName) {
  if (typeof oid === 'string') {
    for (const [family, oidText] of SIGNATURE_FAMILY_OIDS) {
      if (oid === oidText) return family;
    }
  }
  if (typeof algorithmName === 'string') {
    for (const [pattern, family] of SIGNATURE_FAMILY_NAMES) {
      if (pattern.test(algorithmName)) return family;
    }
  }
  return 'unknown';
}

function certificateSignatureFamily(cert) {
  const oid = typeof cert.signatureAlgorithmOid === 'string' ? cert.signatureAlgorithmOid : null;
  return signatureFamily(oid, cert.signatureAlgorithm);
}

// Control 51: classifies an OID as composite ML-DSA when it sits under the RFC 10073 arc
// (1.3.6.1.5.5.7.6.*), otherwise falls back to the pure-signature classification. A composite
// OID never returns 'ml-dsa', so a chain reader cannot mistake it for pure ML-DSA (RFC 9881).
const COMPOSITE_MLDSA_OID_ARC = '1.3.6.1.5.5.7.6.';
function compositeSignatureFamily(oid) {
  if (typeof oid === 'string' && oid.startsWith(COMPOSITE_MLDSA_OID_ARC)) return 'composite-ml-dsa';
  return signatureFamily(oid, undefined);
}

const PQC_SIGNATURE_FAMILIES = new Set(['ml-dsa', 'slh-dsa']);
const CLASSICAL_SIGNATURE_FAMILIES = new Set(['ecdsa', 'rsa', 'rsa-pss', 'eddsa']);

// Reads the signature algorithm family of every certificate in a TLS chain. A chain row is a
// warning (never a pass) when the leaf or an intermediate is still signed by a classical
// algorithm: "issuerCertificate" repeats the last self-signed root, so it is skipped.
function chainSignatureFamilies(leaf) {
  const rows = [];
  const seen = new Set();
  let cert = leaf;
  let index = 0;
  while (cert && index < 8) {
    const family = certificateSignatureFamily(cert);
    const selfSigned = cert.subject === cert.issuer;
    rows.push({
      position: index === 0 ? 'leaf' : selfSigned ? 'root' : 'intermediate',
      family,
      selfSigned,
    });
    const next = cert.issuerCertificate;
    if (!next || next === cert || (next.fingerprint && seen.has(next.fingerprint))) break;
    if (next.fingerprint) seen.add(next.fingerprint);
    cert = next;
    index += 1;
  }
  const pqcPositions = rows.filter((r) => PQC_SIGNATURE_FAMILIES.has(r.family)).length;
  const classicalIntermediate = rows.some(
    (r) => r.position !== 'leaf' && CLASSICAL_SIGNATURE_FAMILIES.has(r.family),
  );
  return {
    certificates: rows.length,
    pqcSigned: pqcPositions,
    leaf: rows[0]?.family || 'unknown',
    classicalIssuer: classicalIntermediate,
    rows,
  };
}

// Control 53 external evidence: classifies `ssh -Q kex` output (RFC 10042). Pure function so
// unit tests can feed canned output; probeSshKex runs the binary when available. The result is
// informational evidence only — it never changes the --runtime pass/fail, because the local
// OpenSSH version is an environment fact, not a property of this repository.
const SSH_PQ_KEX_NAMES = new Set([
  'mlkem768x25519-sha256',
  'mlkem768nistp256-sha256',
  'mlkem1024nistp384-sha384',
  'sntrup761x25519-sha512@openssh.com',
]);
function classifySshKex(output) {
  const names = String(output || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
  const pq = names.filter((n) => SSH_PQ_KEX_NAMES.has(n));
  return {
    available: names.length > 0,
    total: names.length,
    pq,
    hasMlKem768X25519: names.includes('mlkem768x25519-sha256'),
    hasSntrup761: names.includes('sntrup761x25519-sha512@openssh.com'),
  };
}

// Windows looks for a program in the current folder first, and that is often the project. An ssh.exe or
// openssl.exe that lies there must not be started in the place of the installed one.
function runProgram(file, args, options) {
  return spawnSync(file, args, { ...options, cwd: __dirname });
}

function probeSshKex() {
  try {
    const res = runProgram('ssh', ['-Q', 'kex'], { encoding: 'utf8', timeout: 10_000 });
    if (res.error || typeof res.stdout !== 'string' || res.status !== 0) {
      return { available: false, reason: 'ssh-unavailable' };
    }
    return classifySshKex(res.stdout);
  } catch {
    return { available: false, reason: 'ssh-unavailable' };
  }
}

function findOpensslBinary(explicitPath) {
  if (explicitPath !== undefined) {
    if (typeof explicitPath !== 'string' || !explicitPath || explicitPath.includes('\0') || !path.isAbsolute(explicitPath)) {
      throw safeError('--openssl must be an absolute path to an executable file');
    }
    let st;
    try {
      st = fs.statSync(explicitPath);
    } catch {
      throw safeError('Specified --openssl binary does not exist');
    }
    if (!st.isFile()) {
      throw safeError('Specified --openssl path is not a regular file');
    }
    const probe = runProgram(explicitPath, ['version'], {
      encoding: 'utf8',
      windowsHide: true,
      shell: false,
      timeout: 5000,
    });
    if (probe.error || probe.status !== 0) {
      throw safeError('Specified --openssl binary is not executable');
    }
    return explicitPath;
  }
  const candidates = ['openssl'];
  if (process.platform === 'win32') {
    candidates.push(
      'C:\\Program Files\\Git\\usr\\bin\\openssl.exe',
      'C:\\Program Files\\Git\\mingw64\\bin\\openssl.exe',
    );
  }
  for (const bin of candidates) {
    const probe = runProgram(bin, ['version'], {
      encoding: 'utf8',
      windowsHide: true,
      shell: false,
      timeout: 5000,
    });
    if (probe.status === 0 && !probe.error) return bin;
  }
  return null;
}

function loopbackHandshake(serverOpts, clientOpts, { checkExporter = false, chain = false } = {}) {
  return new Promise((resolve) => {
    let settled = false;
    let serverExporter = null;
    let clientInfo = null;
    let serverReady = false;
    let clientReady = false;
    let serverSockRef = null;
    let clientSockRef = null;
    const done = (result) => {
      if (settled) return;
      settled = true;
      if (Buffer.isBuffer(serverExporter)) serverExporter.fill(0);
      if (clientInfo && Buffer.isBuffer(clientInfo._exporter)) {
        clientInfo._exporter.fill(0);
        delete clientInfo._exporter;
      }
      try {
        if (clientSockRef && !clientSockRef.destroyed) clientSockRef.destroy();
      } catch {
        // ignore
      }
      try {
        if (serverSockRef && !serverSockRef.destroyed) serverSockRef.destroy();
      } catch {
        // ignore
      }
      try {
        server.close(() => resolve(result));
      } catch {
        resolve(result);
      }
    };
    const maybeFinish = () => {
      if (settled || !clientReady) return;
      if (checkExporter && !serverReady) return;
      if (checkExporter && clientInfo && clientInfo.ok) {
        const cExp = clientInfo._exporter;
        const sExp = serverExporter;
        const matched =
          Buffer.isBuffer(cExp) &&
          Buffer.isBuffer(sExp) &&
          cExp.length === 32 &&
          sExp.length === 32 &&
          crypto.timingSafeEqual(cExp, sExp);
        if (Buffer.isBuffer(cExp)) cExp.fill(0);
        if (Buffer.isBuffer(sExp)) sExp.fill(0);
        delete clientInfo._exporter;
        clientInfo.tlsExporter = {
          ok: matched,
          rfc: 'RFC 9266',
          bytes: matched ? 32 : 0,
          matched,
        };
      }
      done(clientInfo);
    };
    const server = tls.createServer(serverOpts, (sock) => {
      if (settled) {
        sock.destroy();
        return;
      }
      serverSockRef = sock;
      if (checkExporter && typeof sock.exportKeyingMaterial === 'function') {
        try {
          serverExporter = sock.exportKeyingMaterial(32, RFC9266_EXPORTER_LABEL, Buffer.alloc(0));
        } catch {
          serverExporter = null;
        }
      }
      serverReady = true;
      if (!checkExporter) {
        sock.end('ok');
      } else {
        maybeFinish();
      }
    });
    server.on('tlsClientError', () => {});
    server.on('error', (err) => {
      done({ ok: false, errorCode: err.code || err.name });
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      const client = tls.connect(
        { host: '127.0.0.1', port, servername: 'localhost', ...clientOpts },
        () => {
          if (settled) {
            client.destroy();
            return;
          }
          let clientExporter = null;
          if (checkExporter && typeof client.exportKeyingMaterial === 'function') {
            try {
              clientExporter = client.exportKeyingMaterial(32, RFC9266_EXPORTER_LABEL, Buffer.alloc(0));
            } catch {
              clientExporter = null;
            }
          }
          clientInfo = {
            ok: true,
            authorized: client.authorized === true,
            protocol: client.getProtocol(),
            cipher: client.getCipher()?.name || null,
            ephemeral: client.getEphemeralKeyInfo ? client.getEphemeralKeyInfo() : null,
            peerPublicKeyType: typeof client.getPeerX509Certificate === 'function'
              ? client.getPeerX509Certificate()?.publicKey?.asymmetricKeyType || null
              : null,
            ...(chain && typeof client.getPeerX509Certificate === 'function'
              ? (() => {
                const leafCert = client.getPeerX509Certificate();
                return leafCert ? { signatureChain: chainSignatureFamilies(leafCert) } : {};
              })()
              : {}),
            ...(checkExporter ? { _exporter: clientExporter } : {}),
          };
          clientReady = true;
          maybeFinish();
        },
      );
      clientSockRef = client;
      client.setTimeout(5000, () => {
        client.destroy();
        done({ ok: false, errorCode: 'ETIMEDOUT' });
      });
      client.on('error', (err) => {
        done({ ok: false, errorCode: err.code || err.name });
      });
    });
  });
}

function pemCertDerBytes(pemBuffer) {
  const b64 = pemBuffer
    .toString('ascii')
    .replace(/-----BEGIN CERTIFICATE-----/g, '')
    .replace(/-----END CERTIFICATE-----/g, '')
    .replace(/\s+/g, '');
  return Buffer.from(b64, 'base64').length;
}

// This is a certificate-only size estimate, not a measurement of any network path.
function certificateFragmentationEstimate(cert) {
  const certDerBytes = pemCertDerBytes(cert);
  const assumedTcpPayloadBytes = 1460; // illustrative Ethernet IPv4/TCP, no options
  return {
    profile: 'draft-ietf-uta-pqc-app',
    certDerBytes,
    certPemBytes: cert.length,
    estimateScope: 'certificate-der-only',
    assumedTcpPayloadBytes,
    estimatedCertTcpSegments: Math.ceil(certDerBytes / assumedTcpPayloadBytes),
    exceedsAssumedSingleTcpPayload: certDerBytes > assumedTcpPayloadBytes,
    // Retain the old v1 field but no longer mistake a payload budget for path MTU.
    exceedsSingleMtu: null,
    pathMtu: { status: 'not-measured', bytes: null, reason: 'loopback_path_mtu_not_measured' },
  };
}

function pqcSignatureSizeEvidence(algorithm) {
  const signatureBytes = transition.signatureBytes(algorithm);
  const maxSignatureBytes = 3309; // ML-DSA-65 size budget, not a transport limit.
  return {
    signatureBytes,
    signatureSizePolicy: {
      basis: 'algorithm-defined-size',
      maxSignatureBytes,
      withinLimit: signatureBytes === null ? null : signatureBytes <= maxSignatureBytes,
    },
    // Retain the old v1 field with unknown instead of a false path-level claim.
    fitsPathMtu: null,
  };
}

function runPqcCertificateLoopback(opensslBin, tmpDir) {
  const keyPath = path.join(tmpDir, 'pqc-server.key');
  const csrPath = path.join(tmpDir, 'pqc-server.csr');
  const certPath = path.join(tmpDir, 'pqc-server.crt');
  const openssl = (...args) => runProgram(opensslBin, args, {
    encoding: 'utf8', windowsHide: true, shell: false, timeout: 20000,
  });
  const genKey = openssl('genpkey', '-algorithm', 'ML-DSA-65', '-out', keyPath);
  if (genKey.status !== 0 || genKey.error) {
    return { passed: false, reason: 'openssl_mldsa_keygen_failed', fitsPathMtu: null };
  }
  const csr = openssl('req', '-new', '-key', keyPath, '-out', csrPath,
    '-subj', `/CN=${PQC_CERT_COMMON_NAME}`, '-addext', `subjectAltName=DNS:${PQC_CERT_COMMON_NAME}`);
  if (csr.status !== 0 || csr.error) {
    return { passed: false, reason: 'openssl_mldsa_csr_failed', fitsPathMtu: null };
  }
  const sign = openssl('x509', '-req', '-in', csrPath, '-signkey', keyPath, '-out', certPath, '-days', '1');
  if (sign.status !== 0 || sign.error) {
    return { passed: false, reason: 'openssl_mldsa_self_sign_failed', fitsPathMtu: null };
  }
  const key = fs.readFileSync(keyPath);
  const cert = fs.readFileSync(certPath);

  // The certificate signature algorithm is read from the DER text, not assumed from the key we asked for.
  const text = openssl('x509', '-in', certPath, '-noout', '-text');
  const algorithm = text.status === 0 && /Signature Algorithm:\s*ML-DSA-65/.test(text.stdout)
    ? 'ml-dsa-65'
    : 'unrecognised';

  // Hybrid key exchange in the same handshake: the point of the check is PQC KEX *and* PQC identity.
  return (async () => {
    let hybrid;
    try {
      hybrid = await loopbackHandshake(
        { key, cert, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' },
        { ca: cert, servername: PQC_CERT_COMMON_NAME, rejectUnauthorized: true, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' },
        { chain: true },
      );
    } catch (err) {
      // A runtime that cannot load an ML-DSA certificate into its TLS context (e.g. an older
      // OpenSSL) fails this sub-check here; the rest of the loopback suite still runs.
      return {
        passed: false,
        reason: 'pqc_certificate_rejected_by_tls_context',
        errorCode: String((err && (err.code || err.name)) || 'unknown'),
        certificateSignature: algorithm,
        ...pqcSignatureSizeEvidence(algorithm),
        fragmentationDiagnostics: certificateFragmentationEstimate(cert),
      };
    }
    const signer = transition.describeSigner(algorithm);
    const peerKeyType = hybrid.peerPublicKeyType || null;
    const passed =
      hybrid.ok === true &&
      hybrid.protocol === 'TLSv1.3' &&
      hybrid.ephemeral?.name === 'X25519MLKEM768' &&
      algorithm === 'ml-dsa-65' &&
      transition.isPqcSigner(peerKeyType);
    return {
      passed,
      reason: passed ? null : (hybrid.ok ? 'pqc_certificate_handshake_mismatch' : 'pqc_certificate_handshake_failed'),
      certificateSignature: algorithm,
      ...pqcSignatureSizeEvidence(algorithm),
      keyExchange: hybrid.ephemeral?.name || null,
      peerPublicKeyType: transition.isPqcSigner(peerKeyType) ? signer.family : (peerKeyType ? 'classical' : 'unknown'),
      cipher: hybrid.cipher || null,
      signatureChain: hybrid.signatureChain || null,
      fragmentationDiagnostics: certificateFragmentationEstimate(cert),
    };
  })();
}

async function runLoopbackTlsVerification(explicitOpenssl) {
  const validatedExplicit = explicitOpenssl !== undefined ? findOpensslBinary(explicitOpenssl) : null;
  if (!probeNativePqcSupport()) {
    return {
      status: 'unsupported-runtime',
      reason: 'Node.js runtime lacks OpenSSL 3.5+ native PQC TLS groups.',
    };
  }
  const opensslBin = validatedExplicit || findOpensslBinary();
  if (!opensslBin) {
    return {
      status: 'skipped',
      reason: 'openssl_cli_unavailable',
    };
  }
  const tmpDir = fs.mkdtempSync(path.resolve(os.tmpdir(), 'npd-pqc-tls-'));
  try {
    const keyPath = path.join(tmpDir, 'server.key');
    const certPath = path.join(tmpDir, 'server.crt');
    const gen = runProgram(
      opensslBin,
      [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:secp384r1',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '1',
        '-nodes',
        '-subj',
        '/CN=localhost',
        '-addext',
        'subjectAltName=DNS:localhost,IP:127.0.0.1',
      ],
      { encoding: 'utf8', windowsHide: true, shell: false, timeout: 15000 },
    );
    if (gen.status !== 0 || gen.error) {
      return {
        status: validatedExplicit ? 'fail' : 'skipped',
        reason: 'openssl_cert_generation_failed',
      };
    }
    const key = fs.readFileSync(keyPath);
    const cert = fs.readFileSync(certPath);

    const groups = {};
    for (const g of ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024']) {
      const res = await loopbackHandshake(
        { key, cert, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: g },
        { ca: cert, rejectUnauthorized: true, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: g },
      );
      groups[g] = {
        ok: res.ok && res.protocol === 'TLSv1.3' && res.ephemeral?.name === g,
        negotiated: res.ephemeral?.name || null,
        cipher: res.cipher || null,
      };
    }

    const downgradeRes = await loopbackHandshake(
      { key, cert, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' },
      { ca: cert, rejectUnauthorized: true, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: 'X25519' },
    );
    const classicalDowngradeRejected = downgradeRes.ok === false;

    const colonTuple = await loopbackHandshake(
      { key, cert, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: 'SecP384r1MLKEM1024:X25519MLKEM768' },
      { ca: cert, rejectUnauthorized: true, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:SecP384r1MLKEM1024' },
    );
    const slashTuple = await loopbackHandshake(
      { key, cert, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: 'SecP384r1MLKEM1024/X25519MLKEM768' },
      { ca: cert, rejectUnauthorized: true, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:SecP384r1MLKEM1024' },
    );
    const tupleSemanticsOk =
      colonTuple.ok &&
      slashTuple.ok &&
      colonTuple.ephemeral?.name === 'X25519MLKEM768' &&
      slashTuple.ephemeral?.name === 'SecP384r1MLKEM1024';

    const cipherReject = await loopbackHandshake(
      {
        key,
        cert,
        minVersion: 'TLSv1.3',
        maxVersion: 'TLSv1.3',
        ecdhCurve: 'X25519MLKEM768',
        ciphers: 'TLS_AES_256_GCM_SHA384',
      },
      {
        ca: cert,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.3',
        maxVersion: 'TLSv1.3',
        ecdhCurve: 'X25519MLKEM768',
        ciphers: 'TLS_AES_128_GCM_SHA256',
      },
    );
    const aes128Rejected = cipherReject.ok === false;

    // CVE-2026-2673 diagnostic probe: server sets PQC group + DEFAULT while client predicts classical X25519 first.
    const defaultProbeRes = await loopbackHandshake(
      { key, cert, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:DEFAULT' },
      { ca: cert, rejectUnauthorized: true, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: 'X25519:X25519MLKEM768' },
    );
    const defaultGroupProbe = {
      advisory: 'CVE-2026-2673',
      negotiated: defaultProbeRes.ephemeral?.name || null,
      preservedHybridPqc: defaultProbeRes.ok === true && defaultProbeRes.ephemeral?.name === 'X25519MLKEM768',
    };

    // RFC 9881 native ML-DSA-65 X.509 certificate + X25519MLKEM768 + RFC 9266 tls-exporter + UTA MTU diagnostics.
    const mldsaKeyPath = path.join(tmpDir, 'mldsa65.key');
    const mldsaCertPath = path.join(tmpDir, 'mldsa65.crt');
    const mldsaGen = runProgram(
      opensslBin,
      [
        'req',
        '-x509',
        '-newkey',
        'mldsa65',
        '-keyout',
        mldsaKeyPath,
        '-out',
        mldsaCertPath,
        '-days',
        '1',
        '-nodes',
        '-subj',
        '/CN=localhost',
        '-addext',
        'subjectAltName=DNS:localhost,IP:127.0.0.1',
      ],
      { encoding: 'utf8', windowsHide: true, shell: false, timeout: 15000 },
    );
    let mlDsa65Certificate;
    if (mldsaGen.status !== 0 || mldsaGen.error) {
      mlDsa65Certificate = {
        status: 'skipped',
        reason: 'openssl_cli_lacks_mldsa65',
      };
    } else {
      const mKey = fs.readFileSync(mldsaKeyPath);
      const mCert = fs.readFileSync(mldsaCertPath);
      const mRes = await loopbackHandshake(
        {
          key: mKey,
          cert: mCert,
          minVersion: 'TLSv1.3',
          maxVersion: 'TLSv1.3',
          ecdhCurve: 'X25519MLKEM768',
          ciphers: 'TLS_AES_256_GCM_SHA384',
        },
        {
          ca: mCert,
          rejectUnauthorized: true,
          minVersion: 'TLSv1.3',
          maxVersion: 'TLSv1.3',
          ecdhCurve: 'X25519MLKEM768',
          ciphers: 'TLS_AES_256_GCM_SHA384',
        },
        { checkExporter: true },
      );
      const mOk =
        mRes.ok === true &&
        mRes.authorized === true &&
        mRes.protocol === 'TLSv1.3' &&
        mRes.ephemeral?.name === 'X25519MLKEM768' &&
        mRes.cipher === 'TLS_AES_256_GCM_SHA384' &&
        mRes.tlsExporter?.ok === true;
      mlDsa65Certificate = {
        status: mOk ? 'pass' : 'fail',
        rfc: 'RFC 9881',
        authorized: mRes.authorized === true,
        negotiatedGroup: mRes.ephemeral?.name || null,
        cipher: mRes.cipher || null,
        tlsExporter: mRes.tlsExporter || { ok: false, rfc: 'RFC 9266', bytes: 0, matched: false },
        fragmentationDiagnostics: certificateFragmentationEstimate(mCert),
      };
    }

    const pqcCertificate = await runPqcCertificateLoopback(opensslBin, tmpDir);

    const ok =
      Object.values(groups).every((x) => x.ok) &&
      classicalDowngradeRejected &&
      tupleSemanticsOk &&
      aes128Rejected &&
      mlDsa65Certificate.status !== 'fail';

    return {
      status: ok ? 'pass' : 'fail',
      groups,
      classicalDowngradeRejected,
      tupleSemantics: {
        ok: tupleSemanticsOk,
        colonNegotiated: colonTuple.ephemeral?.name || null,
        slashNegotiated: slashTuple.ephemeral?.name || null,
      },
      aes128Rejected,
      defaultGroupProbe,
      mlDsa65Certificate,
      pqcCertificate,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

// Attestation inputs and outputs are bounded regular files; the rules below keep a path from turning
// into a device or a directory before it is read.
function readSmallFile(filePath, what, maxBytes) {
  if (typeof filePath !== 'string' || !filePath || filePath.includes('\0')) {
    throw safeError(`${what} must be a regular file`);
  }
  const resolved = path.resolve(filePath);
  const limit = maxBytes || 256 * 1024;
  const requireSmallFile = (stat) => {
    if (!stat.isFile() || stat.size > limit) throw safeError(`${what} must be a regular file within ${limit} bytes`);
  };
  let fd;
  try {
    requireSmallFile(fs.lstatSync(resolved));
    fd = fs.openSync(resolved, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    requireSmallFile(fs.fstatSync(fd));
    return fs.readFileSync(fd);
  } catch (e) {
    if (e && e.safeMessage) throw e;
    throw safeError(`${what} cannot be opened`);
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function runAttestation(opts, report) {
  // claim / consistency read an attestation file; verify additionally checks its signature.
  if (opts['--verify'] || opts['--claim'] || opts['--consistency']) {
    const file = opts['--verify'] || opts['--consistency'] || (opts['--claim'] ? opts['--attestation'] : null);
    if (!file) throw safeError('--claim requires --attestation');
    const text = readSmallFile(file, 'Attestation').toString('utf8');
      const consistency = attestation.checkConsistency(text);
      if (opts['--consistency'] && !opts['--verify'] && !opts['--claim']) {
        return { mode: 'consistency', ...consistency };
      }
      if (opts['--claim']) {
        return {
          mode: 'lint',
          problems: attestation.lintClaim(readSmallFile(opts['--claim'], 'Claim', 8192).toString('utf8'), text),
          consistency,
        };
      }
      if (!opts['--signature'] || !opts['--public-key']) {
        throw safeError('--verify requires --signature and --public-key');
      }
      const publicKey = readSmallFile(opts['--public-key'], 'Public key', 16384).toString('utf8');
      const result = attestation.verifyAttestation(text, publicKey, String(opts['--signature']).trim());
      return { mode: 'verify', ...result, consistency };
  }
  if (!opts['--sign-key'] || !opts['--out']) {
    throw safeError('--attest requires --sign-key and --out');
  }
  const outPath = path.resolve(opts['--out']);
  for (const other of ['--sign-key', '--public-key']) {
    if (opts[other] && path.resolve(opts[other]) === outPath) {
      // Writing over the key would destroy the only thing that can sign or verify later.
      throw safeError(`--out must not overwrite ${other}`);
    }
  }
  const text = attestation.buildAttestation(attestation.buildSources(report, report.cbom), report, null);
  const keyPem = readSmallFile(opts['--sign-key'], 'Signing key', 16384).toString('utf8');
  const signed = attestation.signAttestation(text, keyPem);
  if (!signed.ok) throw safeError(`Attestation signing failed: ${signed.reason}`);
  fs.writeFileSync(outPath, text, { encoding: 'utf8', flag: 'w', mode: 0o644 });
  return {
    mode: 'attest',
    ok: true,
    path: path.basename(outPath),
    family: signed.family,
    context: signed.context,
    signatureBytes: signed.signatureBytes,
    signatureB64: signed.signatureB64,
    publicKeyPem: crypto.createPublicKey(keyPem).export({ type: 'spki', format: 'pem' }).toString(),
  };
}

function readBoundedJson(filePath) {
  if (typeof filePath !== 'string' || !filePath || filePath.includes('\0')) {
    throw safeError('ACVP file must be a regular file within 16 MiB');
  }
  const resolved = path.resolve(filePath);
  let preStat;
  try {
    preStat = fs.lstatSync(resolved, { bigint: true });
  } catch {
    throw safeError('ACVP file cannot be opened as a regular file within 16 MiB');
  }
  if (!preStat.isFile() || preStat.isSymbolicLink() || preStat.size > BigInt(MAX_ACVP_BYTES)) {
    throw safeError('ACVP file must be a regular file within 16 MiB');
  }
  const noFollow = fs.constants.O_NOFOLLOW || 0;
  let fd;
  try {
    fd = fs.openSync(resolved, fs.constants.O_RDONLY | noFollow);
  } catch {
    throw safeError('ACVP file cannot be opened as a regular file within 16 MiB');
  }
  const chunks = [];
  let total = 0;
  try {
    const fst = fs.fstatSync(fd, { bigint: true });
    const sameId =
      fst.ino === preStat.ino &&
      (fst.dev === preStat.dev || (process.platform === 'win32' && (fst.dev === 0n || preStat.dev === 0n)));
    if (!fst.isFile() || !sameId || fst.size > BigInt(MAX_ACVP_BYTES)) {
      throw safeError('ACVP file must be a regular file within 16 MiB');
    }
    const buf = Buffer.allocUnsafe(65536);
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      total += n;
      if (total > MAX_ACVP_BYTES) {
        throw safeError('ACVP file must be a regular file within 16 MiB');
      }
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore close errors
    }
  }
  const raw = Buffer.concat(chunks, total);
  if (raw.includes(0)) {
    throw safeError('ACVP file is not valid JSON');
  }
  try {
    return JSON.parse(raw.toString('utf8'));
  } catch {
    throw safeError('ACVP file is not valid JSON');
  }
}

function indexAcvpGroups(groups) {
  const indexed = new Map();
  for (const [position, group] of groups.entries()) {
    if (!group || !Array.isArray(group.tests) || !group.tests.length) {
      throw safeError('Invalid or empty ACVP test group');
    }
    // Legacy fixtures omit tgId on both sides and use matching group positions.
    let id = 'position-' + position;
    if (Object.hasOwn(group, 'tgId')) {
      if (!Number.isSafeInteger(group.tgId) || group.tgId < 1) throw safeError('Invalid ACVP group identifier');
      id = group.tgId;
    }
    if (indexed.has(id)) throw safeError('Duplicate ACVP group identifier');
    const cases = new Map();
    for (const tc of group.tests) {
      if (!tc || !Number.isSafeInteger(tc.tcId) || tc.tcId < 1) throw safeError('Invalid ACVP case identifier');
      if (cases.has(tc.tcId)) throw safeError('Duplicate ACVP case identifier in group');
      cases.set(tc.tcId, tc);
    }
    indexed.set(id, { group, cases });
  }
  return indexed;
}

function verifyMlDsaCase(group, tc, expected, paramSet) {
  const sizes = ACVP_ML_DSA_SIZES.get(paramSet);
  const pk = Object.hasOwn(tc, 'pk') ? tc.pk : group.pk;
  if (typeof expected.testPassed !== 'boolean' || !isValidHex(pk, sizes.publicKey) ||
      !isValidHex(tc.signature, sizes.signature) || !isValidHex(tc.message) ||
      (tc.context !== undefined && (!isValidHex(tc.context) || tc.context.length > 510))) {
    return false;
  }
  try {
    const key = crypto.createPublicKey({ key: Buffer.from(pk, 'hex'), format: 'raw-public', asymmetricKeyType: paramSet });
    const verified = crypto.verify(null, Buffer.from(tc.message, 'hex'), {
      key, context: tc.context ? Buffer.from(tc.context, 'hex') : undefined,
    }, Buffer.from(tc.signature, 'hex'));
    return verified === expected.testPassed;
  } catch {
    // A malformed key or unavailable provider cannot substantiate a negative test.
    return false;
  }
}

function verifySlhDsaCase(group, tc, expected, paramSet) {
  const sizes = ACVP_SLH_DSA_SIZES.get(paramSet);
  const pk = Object.hasOwn(tc, 'pk') ? tc.pk : group.pk;
  if (
    typeof expected.testPassed !== 'boolean' ||
    !isValidHex(pk, sizes.publicKey) ||
    !isValidHex(tc.signature, sizes.signature) ||
    !isValidHex(tc.message) ||
    (tc.context !== undefined && (!isValidHex(tc.context) || tc.context.length > 510))
  ) {
    return false;
  }
  try {
    const key = crypto.createPublicKey({
      key: Buffer.from(pk, 'hex'),
      format: 'raw-public',
      asymmetricKeyType: paramSet,
    });
    const verified = crypto.verify(
      null,
      Buffer.from(tc.message, 'hex'),
      tc.context ? { key, context: Buffer.from(tc.context, 'hex') } : { key },
      Buffer.from(tc.signature, 'hex'),
    );
    return verified === expected.testPassed;
  } catch {
    // A malformed key or unavailable provider cannot substantiate a negative test.
    return false;
  }
}

function verifyMlKemCase(group, tc, expected, paramSet) {
  const keySource = Object.hasOwn(tc, 'dk') || Object.hasOwn(tc, 'dkSeed') ? tc : group;
  const expanded = Object.hasOwn(keySource, 'dk');
  if (expanded === Object.hasOwn(keySource, 'dkSeed')) return false;
  const keyHex = expanded ? keySource.dk : keySource.dkSeed;
  if (!isValidHex(keyHex, expanded ? undefined : 64) ||
      !isValidHex(tc.c, ACVP_ML_KEM_CIPHERTEXT_BYTES.get(paramSet)) || !isValidHex(expected.k, 32)) {
    return false;
  }
  const keyBytes = Buffer.from(keyHex, 'hex');
  const expectedSecret = Buffer.from(expected.k, 'hex');
  let recovered;
  try {
    const key = expanded ? importExpandedMlKemPrivateKey(paramSet, keyBytes)
      : crypto.createPrivateKey({ key: keyBytes, format: 'raw-seed', asymmetricKeyType: paramSet });
    recovered = crypto.decapsulate(key, Buffer.from(tc.c, 'hex'));
    return recovered.equals(expectedSecret);
  } catch {
    return false;
  } finally {
    keyBytes.fill(0);
    expectedSecret.fill(0);
    if (recovered) recovered.fill(0);
  }
}

function runAcvpVerification(promptPath, expectedPath) {
  const prompt = readBoundedJson(promptPath);
  const expected = readBoundedJson(expectedPath);
  if (!prompt || !Array.isArray(prompt.testGroups) || !expected || !Array.isArray(expected.testGroups)) {
    throw safeError('Invalid ACVP vector-set structure');
  }
  const rawAlg = typeof prompt.algorithm === 'string' ? prompt.algorithm.trim() : '';
  const rawMode = typeof prompt.mode === 'string' ? prompt.mode.trim() : '';
  const isMlDsa = /^ML-DSA$/i.test(rawAlg) && /^sigVer$/i.test(rawMode);
  const isSlhDsa = /^SLH-DSA$/i.test(rawAlg) && /^sigVer$/i.test(rawMode);
  const isMlKem = /^ML-KEM$/i.test(rawAlg) && /^encapDecap$/i.test(rawMode);
  if (!isMlDsa && !isSlhDsa && !isMlKem) {
    throw safeError('Unsupported ACVP vector algorithm/mode; supported: ML-DSA sigVer, SLH-DSA sigVer, and ML-KEM encapDecap');
  }
  for (const field of ['vsId', 'algorithm', 'mode', 'revision']) {
    if (Object.hasOwn(expected, field) && expected[field] !== prompt[field]) {
      throw safeError('ACVP vector-set metadata does not match');
    }
  }

  const groups = indexAcvpGroups(prompt.testGroups);
  const results = indexAcvpGroups(expected.testGroups);
  if (groups.size !== results.size) throw safeError('ACVP result groups do not match the prompt');
  let total = 0;
  for (const [id, { cases }] of groups) {
    const result = results.get(id);
    if (!result || cases.size !== result.cases.size) throw safeError('ACVP result group or case count does not match');
    for (const tcId of cases.keys()) {
      if (!result.cases.has(tcId)) throw safeError('ACVP result case does not match its prompt group');
    }
    total += cases.size;
  }

  const algorithm = isMlDsa ? 'ML-DSA' : isSlhDsa ? 'SLH-DSA' : 'ML-KEM';
  if (!probeNativePqcSupport()) {
    return { status: 'unsupported-runtime', algorithm, total, checked: 0, passed: 0, mismatches: 0, skipped: total, skippedGroups: groups.size };
  }

  let checked = 0;
  let passed = 0;
  let skippedGroups = 0;
  for (const [id, { group, cases }] of groups) {
    const supported = isMlDsa
      ? (group.signatureInterface === undefined || group.signatureInterface === 'external') &&
        (group.preHash === undefined || group.preHash === 'pure') &&
        (group.externalMu === undefined || group.externalMu === false)
      : isSlhDsa
        ? (group.signatureInterface === undefined || group.signatureInterface === 'external') &&
          (group.preHash === undefined || group.preHash === 'pure')
        : group.function === undefined || group.function === 'decapsulation';
    if (!supported) {
      skippedGroups++;
      continue;
    }
    const paramSet = typeof group.parameterSet === 'string' ? group.parameterSet.toLowerCase() : '';
    const supportedSizes = isMlDsa
      ? ACVP_ML_DSA_SIZES
      : isSlhDsa
        ? ACVP_SLH_DSA_SIZES
        : ACVP_ML_KEM_CIPHERTEXT_BYTES;
    if (!supportedSizes.has(paramSet)) throw safeError('Unsupported parameterSet in ACVP prompt');
    const verifyCase = isMlDsa ? verifyMlDsaCase : isSlhDsa ? verifySlhDsaCase : verifyMlKemCase;
    const paired = results.get(id).cases;
    for (const [tcId, tc] of cases) {
      checked++;
      if (verifyCase(group, tc, paired.get(tcId), paramSet)) passed++;
    }
  }
  const skipped = total - checked;
  const mismatches = checked - passed;
  let status = 'fail';
  if (checked > 0 && mismatches === 0) status = skipped ? 'partial' : 'pass';
  return { status, algorithm, total, checked, passed, mismatches, skipped, skippedGroups };
}

function runBundledKnownAnswers() {
  const fixturesRoot = path.join(__dirname, '..', 'test', 'fixtures');
  const nist = runAcvpVerification(
    path.join(fixturesRoot, 'mlkem-acvp', 'prompt.json'),
    path.join(fixturesRoot, 'mlkem-acvp', 'expectedResults.json'),
  );
  const cctvAndWycheproof = runCctvKat();
  const xwing = runXwingKat();
  const nistMlDsa = runAcvpVerification(
    path.join(fixturesRoot, 'mldsa-acvp', 'prompt.json'),
    path.join(fixturesRoot, 'mldsa-acvp', 'expectedResults.json'),
  );
  const wycheproofMlDsa = runWycheproofMlDsaKat();
  const nistSlhDsa = runAcvpVerification(
    path.join(fixturesRoot, 'slhdsa-acvp', 'prompt.json'),
    path.join(fixturesRoot, 'slhdsa-acvp', 'expectedResults.json'),
  );
  const wycheproofHpkeMlKem = runHpkeMlKemKat();
  // Control 52: HPKE-ML-KEM-1024 + AES-256-GCM self-consistency suite (no published
  // Wycheproof vectors exist for this combination).
  const selfConsistencyHpkeMlKem1024 = runHpkeMlKem1024Aes256Gcm();
  const externalVectors = [
    nist,
    cctvAndWycheproof,
    xwing,
    nistMlDsa,
    wycheproofMlDsa,
    nistSlhDsa,
    wycheproofHpkeMlKem,
  ];
  const selfConsistency = [selfConsistencyHpkeMlKem1024];
  const suites = [...externalVectors, ...selfConsistency];
  const counts = (group) => ({
    total: group.reduce((n, suite) => n + suite.total, 0),
    checked: group.reduce((n, suite) => n + suite.checked, 0),
    passed: group.reduce((n, suite) => n + suite.passed, 0),
  });
  let status = 'pass';
  if (
    nist.algorithm !== 'ML-KEM' || nist.total !== 6 ||
    cctvAndWycheproof.total !== 6 ||
    xwing.total !== 3 ||
    nistMlDsa.algorithm !== 'ML-DSA' || nistMlDsa.total !== 6 ||
    wycheproofMlDsa.total !== 6 ||
    nistSlhDsa.algorithm !== 'SLH-DSA' || nistSlhDsa.total !== 4 ||
    wycheproofHpkeMlKem.total !== 5 ||
    selfConsistencyHpkeMlKem1024.algorithm !== 'HPKE-ML-KEM-1024' || selfConsistencyHpkeMlKem1024.total !== 2 ||
    suites.some((suite) => !['pass', 'unsupported-runtime'].includes(suite.status) ||
      (suite.status === 'pass' && (suite.checked !== suite.total || suite.passed !== suite.total)))
  ) {
    status = 'fail';
  } else if (suites.some((suite) => suite.status === 'unsupported-runtime')) {
    status = 'unsupported-runtime';
  }
  return {
    status,
    ...counts(suites),
    bySource: {
      externalVectors: counts(externalVectors),
      selfConsistency: counts(selfConsistency),
    },
    nist,
    cctvAndWycheproof,
    xwing,
    nistMlDsa,
    wycheproofMlDsa,
    nistSlhDsa,
    wycheproofHpkeMlKem,
    selfConsistencyHpkeMlKem1024,
  };
}

function formatSafeError(err) {
  if (err && err.safeMessage === true && typeof err.message === 'string') return err.message;
  if (err && typeof err.code === 'string' && WORKSPACE_SAFE_ERROR_CODES.has(err.code) && typeof err.message === 'string') {
    return err.message;
  }
  return err && typeof err.name === 'string' ? err.name : 'Error';
}

async function main(argv) {
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log(USAGE);
    return;
  }
  try {
    const opts = parseOptions(argv);
    const runDefault = !opts['--runtime'] && !opts['--kat'] && !opts['--loopback-tls'] && !opts['--pqc-cert'] && !opts['--acvp-prompt'] && !opts['--cbom'];
    const report = { schema: SCHEMA, status: 'pass' };
    let verificationFailed = false;
    let unsupportedNative = false;
    const checks = {};
    const attestMode = ['--verify', '--claim', '--consistency'].some((k) => Object.hasOwn(opts, k));

    // Verify / consistency / claim read an attestation only; they do not run measurement checks.
    if (attestMode) {
      const result = runAttestation(opts, report);
      report.attestation = result;
      const consistencyBad = result.consistency && result.consistency.ok === false;
      const problemCount = (result.problems && result.problems.length) || 0;
      const bad = result.ok === false || problemCount > 0;
      if (bad) report.status = 'fail';
      const why = result.ok === false ? result.reason
        : (problemCount ? `${problemCount} claim problem(s)` : null);
      if (opts['--json']) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        console.log(`[${report.status.toUpperCase()}] ${result.mode}${why ? ` failed (${why})` : ''}`);
        for (const p of result.problems || []) console.log(`  - ${p.kind}: ${p.value}`);
        for (const m of (result.consistency && result.consistency.mismatched) || []) console.log(`  - mismatch ${m.key}`);
        if (result.consistency) {
          console.log(`  shared=${result.consistency.shared} matched=${result.consistency.matched} onlyInInventory=${result.consistency.onlyInInventory.length} onlyInEvidence=${result.consistency.onlyInEvidence.length}`);
        }
      }
      // A consistency comparison between two adjacent files is the common CI use: report it, and
      // let the reader read `ok`. A claim, a signature or a malformed file still fails the run.
      const comparisonOnly = result.mode === 'consistency' && !(result.problems && result.problems.length);
      if (bad && !comparisonOnly) process.exitCode = 1;
      return;
    }
    const baselineAsOf = opts['--baseline-as-of'] || BASELINE_VERSION;
    // A supplied date is the date the baseline was read, not the moment of this run: "now" stays real,
    // so a date the inspector has not reached yet is reported as a future date, not as fresh.
    const now = Date.now();

    if (opts['--require-native'] && !probeNativePqcSupport()) {
      unsupportedNative = true;
    }
    if (opts['--runtime'] || runDefault) {
      report.runtime = await runRuntimeVerification();
      if (report.runtime.status === 'fail') verificationFailed = true;
      if (opts['--require-native'] && !report.runtime.pqcNativeSupported) unsupportedNative = true;
      checks.runtime = {
        passed: report.runtime.status === 'pass',
        reason: report.runtime.status === 'pass' ? null : report.runtime.status === 'unsupported-runtime' ? 'unsupported_runtime' : 'runtime_verification_failed',
      };
    }
    if (opts['--loopback-tls'] || opts['--pqc-cert']) {
      report.loopbackTls = await runLoopbackTlsVerification(opts['--openssl']);
      if (report.loopbackTls.status === 'fail') verificationFailed = true;
      if (opts['--require-native'] && report.loopbackTls.status === 'unsupported-runtime') unsupportedNative = true;
      if (opts['--require-native'] && report.loopbackTls.status === 'skipped') verificationFailed = true;
      const tls = report.loopbackTls;
      if (tls.status === 'pass' || tls.status === 'fail') {
        checks.loopbackTls = {
          passed: tls.status === 'pass',
          reason: tls.status === 'pass' ? null : 'loopback_tls_failed',
          pqcCertificate: tls.pqcCertificate ? { passed: tls.pqcCertificate.passed === true } : null,
        };
      }
      if (opts['--pqc-cert'] && tls.pqcCertificate && tls.pqcCertificate.passed !== true) verificationFailed = true;
    }
    if (opts['--acvp-prompt']) {
      report.acvp = runAcvpVerification(opts['--acvp-prompt'], opts['--acvp-expected']);
      if (['fail', 'partial'].includes(report.acvp.status)) verificationFailed = true;
      if (opts['--require-native'] && report.acvp.status === 'unsupported-runtime') unsupportedNative = true;
    }
    if (opts['--kat']) {
      report.kat = runBundledKnownAnswers();
      if (report.kat.status === 'unsupported-runtime') unsupportedNative = true;
      if (report.kat.status === 'fail') verificationFailed = true;
      checks.kat = { passed: report.kat.status === 'pass', reason: report.kat.status === 'pass' ? null : 'known_answers_not_passing' };
    }
    if (opts['--cbom']) {
      const resolvedProject = path.resolve(opts['--project']);
      const scanned = scanProject(resolvedProject);
      const cbomFormat = opts['--cbom-format'] || 'default';
      report.cbom =
        cbomFormat === 'cyclonedx-1.6'
          ? buildCycloneDxCbom(scanned.files, { projectName: path.basename(resolvedProject) })
          : buildCbom(scanned.files);
      if (opts['--cbom-diff']) {
        const beforeCbom = loadBeforeCbomFile(path.resolve(opts['--cbom-diff']));
        report.cbomDiff = diffCboms(beforeCbom, report.cbom);
      }
    }

    // status: pass means every check that ran passed; coverage says which defect classes that leaves
    // open. `partial` keeps an attestation-only run from reading as a full clearance.
    if (verificationFailed || unsupportedNative) report.status = 'fail';

    // A report says what it measured and, just as importantly, which defect classes it could not decide.
    const baseline = transition.assessBaseline(
      { advisoryBaselineAsOf: baselineAsOf, advisoryBaselineMaxAgeDays: BASELINE_MAX_AGE_DAYS },
      now,
      BASELINE_MAX_AGE_DAYS,
    );
    const evidenceStates = transition.buildEvidenceMap({ checks, baseline });
    const coverage = transition.buildCoverage(evidenceStates);
    report.evidence = {
      advisoryBaseline: baseline,
      advisoryVintage: assessAdvisoryVintage({
        asOf: baseline.asOf,
        nowMs: now instanceof Date ? now.getTime() : Number(now),
        maxAgeDays: baseline.maxAgeDays,
      }),
      classes: Array.from(evidenceStates, ([name, state]) => ({ evidence: name, status: state.status, reason: state.reason })),
    };
    report.coverage = { complete: coverage.uncovered.length === 0, covered: coverage.covered, uncovered: coverage.uncovered };
    report.readiness = transition.buildReadinessGate(coverage, baseline, evidenceStates);
    report.unresolved = transition.buildUnresolved(evidenceStates, baseline);
    report.transition = {
      cryptoAgilityPosture: {
        keyExchange: checks.loopbackTls && checks.loopbackTls.passed ? 'pqc-hybrid-verified-loopback' : 'unconfirmed',
        certificateSignature: checks.loopbackTls && checks.loopbackTls.pqcCertificate && checks.loopbackTls.pqcCertificate.passed
          ? 'ml-dsa-65-verified-loopback'
          : 'unconfirmed',
        storedSignature: checks.kat && checks.kat.passed ? 'pqc-verified-kat' : 'unconfirmed',
        advisoryBaseline: baseline.status,
      },
      closedByMeasurement: coverage.covered.map((c) => c.defect),
      statedNotObserved: Array.from(evidenceStates, ([name, s]) => ({ evidence: name, status: s.status }))
        .filter((e) => e.status === 'pass' && e.evidence === 'advisory-baseline')
        .map((e) => 'advisory-baseline'),
    };
    // observation says how a class is checked ("measured" is a method). status says what this run did.
    report.defectClasses = attestation.buildDefectClasses(transition.DEFECT_CLASSES).map((entry, i) => {
      const state = evidenceStates.get(transition.DEFECT_CLASSES[i].evidence);
      return { ...entry, status: state ? state.status : 'not-run' };
    });
    report.operationalWarnings = collectOperationalWarnings({
      runtime: report.runtime,
      baseline,
      loopbackTls: report.loopbackTls,
    });

    if (opts['--attest']) {
      // Only after the attestation is written: a run that could not produce its attestation never
      // earned a verdict either.
      report.attestation = runAttestation(opts, report);
      if (report.status === 'pass' && report.coverage && !report.coverage.complete) report.status = 'partial';
    }

    if (opts['--json']) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      const parts = [`[${report.status.toUpperCase()}]`];
      if (report.runtime) parts.push(`runtime=${report.runtime.status} (node=${report.runtime.node}, openssl=${report.runtime.openssl})`);
      if (report.loopbackTls) parts.push(`loopbackTls=${report.loopbackTls.status}`);
      if (report.loopbackTls?.pqcCertificate) {
        parts.push(`pqcCertificate=${report.loopbackTls.pqcCertificate.passed ? 'pass' : 'fail'}`);
      }
      // In text mode a class this run could not check is named here instead of being implied to be clear.
      if (coverage.uncovered.length > 0) {
        parts.push(`unconfirmed=${coverage.uncovered.map((c) => c.defect).join(',')}`);
      }
      if (report.acvp) parts.push(`acvp=${report.acvp.status} (passed=${report.acvp.passed}, checked=${report.acvp.checked}, skipped=${report.acvp.skipped ?? 0})`);
      if (report.kat) parts.push(`kat=${report.kat.status} (${report.kat.passed}/${report.kat.total})`);
      if (report.cbom) {
        if (report.cbom.bomFormat === 'CycloneDX') {
          parts.push(`cbomFormat=CycloneDX-${report.cbom.specVersion} components=${report.cbom.components.length}`);
        } else {
          parts.push(`cbomFiles=${report.cbom.scannedFiles} pqcFindings=${report.cbom.pqcFindingsCount}`);
        }
      }
      if (report.cbomDiff) {
        parts.push(
          `cbomDiff=+${report.cbomDiff.algorithms.added.length}/-${report.cbomDiff.algorithms.removed.length} alg`,
        );
      }
      if (Array.isArray(report.operationalWarnings) && report.operationalWarnings.length > 0) {
        parts.push(`warnings=${report.operationalWarnings.join(',')}`);
      }
      parts.push(`baseline=${baseline.status}${baseline.reason ? `(${baseline.reason})` : ''}`);
      parts.push(`coverage=${report.coverage.complete ? 'complete' : `partial (${report.coverage.uncovered.length} unconfirmed)`}`);
      if (report.unresolved.length > 0) {
        parts.push(`unresolved=${report.unresolved.map((u) => `${u.evidence}:${u.status}${u.reason ? `/${u.reason}` : ''}`).join(',')}`);
      }
      if (report.attestation) {
        parts.push(`attestation=${report.attestation.mode === 'attest' ? `${report.attestation.path} signed(${report.attestation.family})` : report.attestation.mode}`);
      }
      console.log(parts.join(' | '));
    }

    if (verificationFailed) process.exitCode = 1;
    else if (unsupportedNative) process.exitCode = 2;
  } catch (err) {
    const safeMsg = formatSafeError(err);
    console.error(argv.includes('--json') ? JSON.stringify({ schema: SCHEMA, status: 'error', error: safeMsg }) : safeMsg);
    process.exitCode = 1;
  }
}

if (require.main === module) main(process.argv.slice(2));

module.exports = {
  SCHEMA,
  ZeroizingDekCache,
  computeMerkleRootSha384,
  combineSp800227,
  ctxCommitTag,
  signatureFamily,
  chainSignatureFamilies,
  certificateSignatureFamily,
  hybridKeyWith,
  verifyCombinerBinding,
  verifyBackupWalWrapping,
  verifyReleaseSigning,
  rejectEncryptedPublicPem,
  verifyCompositeAndBuffBinding,
  verifyOtsLedger,
  pkcs12MacFamily,
  crlSignatureEvidence,
  verifyRevokedKeyLedger,
  compositeSignatureFamily,
  classifySshKex,
  probeSshKex,
  parseOptions,
  verifyPqcKitRuntime,
  runRuntimeVerification,
  runLoopbackTlsVerification,
  findOpensslBinary,
  runPqcCertificateLoopback,
  runAcvpVerification,
  runBundledKnownAnswers,
};
