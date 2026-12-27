'use strict';

// Zero-dependency RFC 9162 Merkle Transparency Log, C2SP-style signed checkpoints,
// and anti-rollback verification for PQC key-lifecycle transitions, STREAM backups,
// and evidence admission ledgers.
//
// References:
// - IETF RFC 9162 (Certificate Transparency Version 2.0: §2.1.2 MTH, §2.1.3 inclusion, §2.1.4 consistency)
// - Casas & Fidler (2024), arXiv:2411.00072 ("TOPO: Time-Ordered Provable Outputs")
// - C2SP tlog-checkpoint specification & IETF draft-ietf-scitt-architecture / draft-ietf-cose-merkle-tree-proofs
//
// Runtime: Merkle hashing and proof verification work on Node.js 22.16+.
// ML-DSA / Composite checkpoint signing and verification require Node.js 24.8+ / 24.15+.

const crypto = require('node:crypto');

const CHECKPOINT_SCHEMA = 'node-pg-defense/tlog-checkpoint/v1';
const CHECKPOINT_CONTEXT = Buffer.from('node-pg-defense/tlog-checkpoint/v1', 'ascii');
const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);
const EMPTY_TREE_ROOT = crypto.createHash('sha256').update(Buffer.alloc(0)).digest();
const SAFE_ORIGIN_RE = /^[A-Za-z0-9._:/-]{1,128}$/;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const MAX_PROOF_STEPS = 64;
const MAX_CHECKPOINT_SIG_BYTES = 65536;
const MAX_FRAMED_ENTRY_BYTES = 16384;
const MAX_LOG_ENTRIES = 100000;

function logError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function decodeStrictBase64(value, maxBytes, label) {
  if (typeof value !== 'string' || !value.length || value.length > 4 * Math.ceil(maxBytes / 3)) {
    throw logError('PQC_INVALID_INPUT', `${label} must be a non-empty canonical base64 string`);
  }
  if (!STRICT_BASE64_RE.test(value)) {
    throw logError('PQC_INVALID_INPUT', `${label} contains non-canonical base64 characters`);
  }
  const buf = Buffer.from(value, 'base64');
  if (buf.length > maxBytes || buf.toString('base64') !== value) {
    throw logError('PQC_INVALID_INPUT', `${label} is not canonical base64`);
  }
  return buf;
}

function asBytes(input, label) {
  if (Buffer.isBuffer(input)) return input;
  if (input instanceof Uint8Array) return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  if (typeof input === 'string') return Buffer.from(input, 'utf8');
  throw logError('PQC_INVALID_INPUT', `${label} must be a Buffer, Uint8Array, or string`);
}

function asDigest32(input, label) {
  if (Buffer.isBuffer(input)) {
    if (input.length !== 32) throw logError('PQC_INVALID_INPUT', `${label} must be 32 bytes`);
    return input;
  }
  if (input instanceof Uint8Array) {
    if (input.byteLength !== 32) throw logError('PQC_INVALID_INPUT', `${label} must be 32 bytes`);
    return Buffer.from(input.buffer, input.byteOffset, 32);
  }
  if (typeof input === 'string' && /^[0-9a-f]{64}$/i.test(input)) {
    return Buffer.from(input, 'hex');
  }
  throw logError('PQC_INVALID_INPUT', `${label} must be a 32-byte Buffer or 64-hex SHA-256 string`);
}

// Exact power-of-two test using BigInt to avoid IEEE-754 log2 rounding for safe integers >= 2^49.
function isPowerOfTwo(n) {
  return Number.isSafeInteger(n) && n > 0 && (BigInt(n) & (BigInt(n) - 1n)) === 0n;
}

// Incremental RFC 9162 binary-tree frontier: O(1) amortized append, O(log N) root hash and RAM.
function pushMerkleFrontier(frontier, leafHash) {
  let cur = Buffer.from(leafHash);
  let level = 0;
  while (frontier.length > 0 && frontier[frontier.length - 1].level === level) {
    const left = frontier.pop().hash;
    cur = merkleNodeHash(left, cur);
    level++;
  }
  frontier.push({ level, hash: cur });
}

function rootFromMerkleFrontier(frontier) {
  if (frontier.length === 0) return Buffer.from(EMPTY_TREE_ROOT);
  let acc = frontier[frontier.length - 1].hash;
  for (let i = frontier.length - 2; i >= 0; i--) {
    acc = merkleNodeHash(frontier[i].hash, acc);
  }
  return Buffer.from(acc);
}

// Largest power of two strictly less than n (for n >= 2). Uses safe arithmetic rather than 32-bit bit shifts.
function largestPowerOfTwoLessThan(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function merkleLeafHash(entryBytes) {
  return crypto.createHash('sha256').update(LEAF_PREFIX).update(asBytes(entryBytes, 'entryBytes')).digest();
}

function merkleNodeHash(left, right) {
  const l = asDigest32(left, 'left');
  const r = asDigest32(right, 'right');
  return crypto.createHash('sha256').update(NODE_PREFIX).update(l).update(r).digest();
}

function normalizeLeafHashes(leaves, { alreadyHashed = true } = {}) {
  if (!Array.isArray(leaves)) throw logError('PQC_INVALID_INPUT', 'leaves must be an Array');
  return leaves.map((item, i) =>
    alreadyHashed ? asDigest32(item, `leaves[${i}]`) : merkleLeafHash(item),
  );
}

function mthRange(hashes, start, end) {
  const n = end - start;
  if (n === 0) return Buffer.from(EMPTY_TREE_ROOT);
  if (n === 1) return Buffer.from(hashes[start]);
  const k = largestPowerOfTwoLessThan(n);
  return merkleNodeHash(mthRange(hashes, start, start + k), mthRange(hashes, start + k, end));
}

function computeMerkleRoot(leaves, { alreadyHashed = true } = {}) {
  const hashes = normalizeLeafHashes(leaves, { alreadyHashed });
  return mthRange(hashes, 0, hashes.length);
}

function pathRange(hashes, index, start, end) {
  const n = end - start;
  if (n === 1) return [];
  const k = largestPowerOfTwoLessThan(n);
  if (index < k) {
    return [...pathRange(hashes, index, start, start + k), mthRange(hashes, start + k, end)];
  }
  return [...pathRange(hashes, index - k, start + k, end), mthRange(hashes, start, start + k)];
}

function generateInclusionProof(leaves, index, { alreadyHashed = true } = {}) {
  const hashes = normalizeLeafHashes(leaves, { alreadyHashed });
  if (!Number.isSafeInteger(index) || index < 0 || index >= hashes.length) {
    throw logError('PQC_INVALID_INPUT', 'index must satisfy 0 <= index < leaves.length');
  }
  return pathRange(hashes, index, 0, hashes.length);
}

// RFC 9162 §2.1.3.2 inclusion proof verification.
function verifyInclusionProof(leafInput, index, treeSize, proof, expectedRoot, { alreadyHashed = false } = {}) {
  if (!Number.isSafeInteger(treeSize) || treeSize < 1 || !Number.isSafeInteger(index) || index < 0 || index >= treeSize) {
    return false;
  }
  if (!Array.isArray(proof) || proof.length > MAX_PROOF_STEPS) return false;
  let r;
  let rootBuf;
  let proofBufs;
  try {
    r = alreadyHashed ? asDigest32(leafInput, 'leafHash') : merkleLeafHash(leafInput);
    rootBuf = asDigest32(expectedRoot, 'expectedRoot');
    proofBufs = proof.map((step, i) => asDigest32(step, `proof[${i}]`));
  } catch {
    return false;
  }
  let fn = index;
  let sn = treeSize - 1;
  for (const p of proofBufs) {
    if (sn === 0) return false;
    if ((fn % 2) === 1 || fn === sn) {
      r = merkleNodeHash(p, r);
      while (fn > 0 && (fn % 2) === 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      r = merkleNodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  if (sn !== 0) return false;
  return crypto.timingSafeEqual(r, rootBuf);
}

function subproofRange(hashes, m, start, end, b) {
  const n = end - start;
  if (m === n) {
    return b ? [] : [mthRange(hashes, start, end)];
  }
  const k = largestPowerOfTwoLessThan(n);
  if (m <= k) {
    return [...subproofRange(hashes, m, start, start + k, b), mthRange(hashes, start + k, end)];
  }
  return [...subproofRange(hashes, m - k, start + k, end, false), mthRange(hashes, start, start + k)];
}

function generateConsistencyProof(leaves, oldSize, { alreadyHashed = true } = {}) {
  const hashes = normalizeLeafHashes(leaves, { alreadyHashed });
  const newSize = hashes.length;
  if (!Number.isSafeInteger(oldSize) || oldSize < 0 || oldSize > newSize) {
    throw logError('PQC_INVALID_INPUT', 'oldSize must satisfy 0 <= oldSize <= leaves.length');
  }
  if (oldSize === 0 || oldSize === newSize) return [];
  return subproofRange(hashes, oldSize, 0, newSize, true);
}

// RFC 9162 §2.1.4.2 consistency proof verification. Rejects rollback (oldSize > newSize) and split views.
function verifyConsistencyProof(oldSize, newSize, oldRoot, newRoot, proof) {
  if (!Number.isSafeInteger(oldSize) || !Number.isSafeInteger(newSize) || oldSize < 0 || newSize < 0 || oldSize > newSize) {
    return false;
  }
  if (!Array.isArray(proof) || proof.length > MAX_PROOF_STEPS) return false;
  let oldBuf;
  let newBuf;
  let proofBufs;
  try {
    oldBuf = asDigest32(oldRoot, 'oldRoot');
    newBuf = asDigest32(newRoot, 'newRoot');
    proofBufs = proof.map((step, i) => asDigest32(step, `proof[${i}]`));
  } catch {
    return false;
  }
  if (oldSize === 0) {
    if (proofBufs.length !== 0 || !crypto.timingSafeEqual(oldBuf, EMPTY_TREE_ROOT)) return false;
    return newSize === 0 ? crypto.timingSafeEqual(newBuf, EMPTY_TREE_ROOT) : true;
  }
  if (oldSize === newSize) {
    return proofBufs.length === 0 && crypto.timingSafeEqual(oldBuf, newBuf);
  }
  if (proofBufs.length === 0) return false;
  const list = isPowerOfTwo(oldSize) ? [oldBuf, ...proofBufs] : proofBufs;
  let fn = oldSize - 1;
  let sn = newSize - 1;
  while ((fn % 2) === 1) {
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  let fr = list[0];
  let sr = list[0];
  for (let i = 1; i < list.length; i++) {
    const c = list[i];
    if (sn === 0) return false;
    if ((fn % 2) === 1 || fn === sn) {
      fr = merkleNodeHash(c, fr);
      sr = merkleNodeHash(c, sr);
      while (fn > 0 && (fn % 2) === 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      sr = merkleNodeHash(sr, c);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && crypto.timingSafeEqual(fr, oldBuf) && crypto.timingSafeEqual(sr, newBuf);
}

function assertValidOrigin(origin) {
  if (typeof origin !== 'string' || !SAFE_ORIGIN_RE.test(origin)) {
    throw logError('PQC_INVALID_INPUT', 'origin must match /^[A-Za-z0-9._:/-]{1,128}$/');
  }
  return origin;
}

// C2SP tlog-checkpoint canonical body: origin\ntreeSize\nbase64(rootHash)\n
function formatCheckpointBody({ origin, treeSize, rootHash }) {
  assertValidOrigin(origin);
  if (!Number.isSafeInteger(treeSize) || treeSize < 0) {
    throw logError('PQC_INVALID_INPUT', 'treeSize must be a non-negative safe integer');
  }
  const root = asDigest32(rootHash, 'rootHash');
  if (treeSize === 0 && !crypto.timingSafeEqual(root, EMPTY_TREE_ROOT)) {
    throw logError('PQC_INVALID_INPUT', 'Empty checkpoint (treeSize === 0) must use EMPTY_TREE_ROOT');
  }
  return `${origin}\n${treeSize}\n${root.toString('base64')}\n`;
}

// Reads every checkpoint property once into a plain object so getter/async TOCTOU cannot bypass checks.
function ownCheckpoint(checkpoint) {
  if (!checkpoint || typeof checkpoint !== 'object' || Array.isArray(checkpoint)) return null;
  const schema = checkpoint.schema;
  const origin = checkpoint.origin;
  const treeSize = checkpoint.treeSize;
  const rootHashHex = checkpoint.rootHashHex;
  const body = checkpoint.body;
  const signatureKind = checkpoint.signatureKind;
  const algorithm = checkpoint.algorithm;
  const signatureB64 = checkpoint.signatureB64;
  const rawCs = checkpoint.compositeSignature;
  const compositeSignature = rawCs && typeof rawCs === 'object' && !Array.isArray(rawCs)
    ? {
        variant: rawCs.variant,
        publicKeyFingerprint: rawCs.publicKeyFingerprint,
        pqSignatureB64: rawCs.pqSignatureB64,
        classicalSignatureB64: rawCs.classicalSignatureB64,
      }
    : null;
  return {
    schema,
    origin,
    treeSize,
    rootHashHex,
    body,
    signatureKind,
    algorithm,
    signatureB64,
    compositeSignature,
  };
}

function isCompositePrivateBundle(key) {
  return Boolean(key && typeof key === 'object' && key.pqPrivateKey && key.classicalPrivateKey && key.variant);
}

function isCompositePublicBundle(key) {
  return Boolean(key && typeof key === 'object' && key.pqPublicKey && key.classicalPublicKey && key.variant);
}

async function signCheckpoint({ origin, treeSize, rootHash, signerPrivateKey }) {
  // Lazy require avoids circular top-level coupling when pqc-kit uses Merkle helpers.
  const { signPqAsync, signCompositePqAsync } = require('./pqc-kit.cjs');
  const root = asDigest32(rootHash, 'rootHash');
  const body = formatCheckpointBody({ origin, treeSize, rootHash: root });
  const bodyBytes = Buffer.from(body, 'utf8');
  if (isCompositePrivateBundle(signerPrivateKey)) {
    const compositeSignature = await signCompositePqAsync(signerPrivateKey, bodyBytes, {
      context: CHECKPOINT_CONTEXT,
    });
    return {
      schema: CHECKPOINT_SCHEMA,
      origin,
      treeSize,
      rootHashHex: root.toString('hex'),
      body,
      signatureKind: 'composite',
      compositeSignature: {
        variant: compositeSignature.variant,
        publicKeyFingerprint: compositeSignature.publicKeyFingerprint,
        pqSignatureB64: compositeSignature.pqSignature.toString('base64'),
        classicalSignatureB64: compositeSignature.classicalSignature.toString('base64'),
      },
    };
  }
  const sig = await signPqAsync(signerPrivateKey, bodyBytes, {
    context: CHECKPOINT_CONTEXT,
    verifyAfterSign: true,
  });
  return {
    schema: CHECKPOINT_SCHEMA,
    origin,
    treeSize,
    rootHashHex: root.toString('hex'),
    body,
    signatureKind: 'pqc',
    algorithm: signerPrivateKey.asymmetricKeyType,
    signatureB64: sig.toString('base64'),
  };
}

async function verifyCheckpointSnapshot(snap, witnessPublicKey, { expectedOrigin } = {}) {
  const { verifyPqAsync, verifyCompositePqAsync } = require('./pqc-kit.cjs');
  if (!snap || snap.schema !== CHECKPOINT_SCHEMA) {
    return { ok: false, reason: 'invalid_checkpoint_schema' };
  }
  if (expectedOrigin !== undefined && snap.origin !== expectedOrigin) {
    return { ok: false, reason: 'origin_mismatch' };
  }
  // Require canonical immutable lowercase 64-hex string so a mutable Buffer cannot TOCTOU across awaits.
  if (typeof snap.rootHashHex !== 'string' || !/^[0-9a-f]{64}$/.test(snap.rootHashHex)) {
    return { ok: false, reason: 'malformed_checkpoint' };
  }
  let expectedBody;
  let rootBuf;
  try {
    rootBuf = Buffer.from(snap.rootHashHex, 'hex');
    expectedBody = formatCheckpointBody({
      origin: snap.origin,
      treeSize: snap.treeSize,
      rootHash: rootBuf,
    });
  } catch {
    return { ok: false, reason: 'malformed_checkpoint' };
  }
  if (snap.body !== expectedBody) {
    return { ok: false, reason: 'body_mismatch' };
  }
  const bodyBytes = Buffer.from(expectedBody, 'utf8');
  if (snap.signatureKind === 'composite') {
    if (!isCompositePublicBundle(witnessPublicKey)) {
      return { ok: false, reason: 'key_kind_mismatch' };
    }
    const cs = snap.compositeSignature;
    if (!cs || typeof cs.pqSignatureB64 !== 'string' || typeof cs.classicalSignatureB64 !== 'string') {
      return { ok: false, reason: 'missing_signature' };
    }
    let pqSig;
    let classicalSig;
    try {
      pqSig = decodeStrictBase64(cs.pqSignatureB64, MAX_CHECKPOINT_SIG_BYTES, 'pqSignatureB64');
      classicalSig = decodeStrictBase64(cs.classicalSignatureB64, 128, 'classicalSignatureB64');
    } catch {
      return { ok: false, reason: 'malformed_signature' };
    }
    const ok = await verifyCompositePqAsync(
      witnessPublicKey,
      bodyBytes,
      {
        variant: cs.variant,
        publicKeyFingerprint: cs.publicKeyFingerprint,
        pqSignature: pqSig,
        classicalSignature: classicalSig,
      },
      { context: CHECKPOINT_CONTEXT },
    );
    return ok ? { ok: true, reason: null } : { ok: false, reason: 'invalid_signature' };
  }
  if (snap.signatureKind === 'pqc') {
    if (isCompositePublicBundle(witnessPublicKey) || typeof snap.signatureB64 !== 'string') {
      return { ok: false, reason: 'key_kind_mismatch' };
    }
    let sig;
    try {
      sig = decodeStrictBase64(snap.signatureB64, MAX_CHECKPOINT_SIG_BYTES, 'signatureB64');
    } catch {
      return { ok: false, reason: 'malformed_signature' };
    }
    const ok = await verifyPqAsync(
      witnessPublicKey,
      bodyBytes,
      sig,
      { context: CHECKPOINT_CONTEXT },
    );
    return ok ? { ok: true, reason: null } : { ok: false, reason: 'invalid_signature' };
  }
  return { ok: false, reason: 'unknown_signature_kind' };
}

async function verifyCheckpoint(checkpoint, witnessPublicKey, { expectedOrigin } = {}) {
  return verifyCheckpointSnapshot(ownCheckpoint(checkpoint), witnessPublicKey, { expectedOrigin });
}

// Verifies that newCheckpoint is a strict, signed, append-only extension of previousCheckpoint.
async function verifyCheckpointExtension({
  origin,
  previousCheckpoint,
  newCheckpoint,
  consistencyProof,
  witnessPublicKey,
  previousWitnessPublicKey,
} = {}) {
  assertValidOrigin(origin);
  // Snapshot both checkpoints and proof steps before any await so getters/buffers cannot mutate mid-check.
  const prevSnap = ownCheckpoint(previousCheckpoint);
  const nextSnap = ownCheckpoint(newCheckpoint);
  const proofSnap = Array.isArray(consistencyProof)
    ? consistencyProof.map((step) => (step instanceof Uint8Array ? Buffer.from(step) : step))
    : consistencyProof;
  const prevKey = previousWitnessPublicKey !== undefined ? previousWitnessPublicKey : witnessPublicKey;
  const prev = await verifyCheckpointSnapshot(prevSnap, prevKey, { expectedOrigin: origin });
  if (!prev.ok) return { ok: false, reason: `previous_${prev.reason}` };
  const next = await verifyCheckpointSnapshot(nextSnap, witnessPublicKey, { expectedOrigin: origin });
  if (!next.ok) return { ok: false, reason: `new_${next.reason}` };
  if (nextSnap.treeSize < prevSnap.treeSize) {
    return { ok: false, reason: 'rollback_detected' };
  }
  const consistent = verifyConsistencyProof(
    prevSnap.treeSize,
    nextSnap.treeSize,
    prevSnap.rootHashHex,
    nextSnap.rootHashHex,
    proofSnap,
  );
  if (!consistent) return { ok: false, reason: 'consistency_proof_failed' };
  return {
    ok: true,
    reason: null,
    appendedEntries: nextSnap.treeSize - prevSnap.treeSize,
  };
}

// Time-ordered append-only log for key lifecycle transitions, STREAM backups, and evidence receipts.
class AntiRollbackLog {
  constructor(origin) {
    this.origin = assertValidOrigin(origin);
    this._entries = [];
    this._leafHashes = [];
    this._frontier = [];
  }

  get size() {
    return this._leafHashes.length;
  }

  append(record) {
    if (record === undefined) {
      throw logError('PQC_INVALID_INPUT', 'record must be defined');
    }
    let bytes;
    if (Buffer.isBuffer(record) || record instanceof Uint8Array) {
      bytes = Buffer.from(record);
    } else {
      const serialized = JSON.stringify(record);
      if (typeof serialized !== 'string') {
        throw logError('PQC_INVALID_INPUT', 'record must be JSON-serializable or bytes');
      }
      bytes = Buffer.from(serialized, 'utf8');
    }
    const index = this._leafHashes.length;
    const prevRoot = rootFromMerkleFrontier(this._frontier).toString('hex');
    const payloadSha256 = crypto.createHash('sha256').update(bytes).digest('hex');
    const framed = Buffer.from(JSON.stringify({
      index,
      prevRoot,
      payloadSha256,
    }), 'utf8');
    const leafHash = merkleLeafHash(framed);
    this._entries.push({ index, framed, payloadSha256 });
    this._leafHashes.push(leafHash);
    pushMerkleFrontier(this._frontier, leafHash);
    return {
      index,
      treeSize: this._leafHashes.length,
      leafHashHex: leafHash.toString('hex'),
      rootHashHex: rootFromMerkleFrontier(this._frontier).toString('hex'),
      framed,
    };
  }

  root() {
    return rootFromMerkleFrontier(this._frontier);
  }

  proveInclusion(index) {
    return generateInclusionProof(this._leafHashes, index, { alreadyHashed: true });
  }

  proveConsistency(oldSize) {
    return generateConsistencyProof(this._leafHashes, oldSize, { alreadyHashed: true });
  }

  entryFramedBytes(index) {
    if (!Number.isSafeInteger(index) || index < 0 || index >= this._entries.length) {
      throw logError('PQC_INVALID_INPUT', 'Entry index out of range');
    }
    return Buffer.from(this._entries[index].framed);
  }

  async signCheckpoint(signerPrivateKey) {
    return signCheckpoint({
      origin: this.origin,
      treeSize: this.size,
      rootHash: this.root(),
      signerPrivateKey,
    });
  }

  toJSON() {
    return {
      schema: 'node-pg-defense/anti-rollback-log/v1',
      origin: this.origin,
      treeSize: this.size,
      rootHashHex: this.root().toString('hex'),
      entries: this._entries.map((e) => ({
        index: e.index,
        payloadSha256: e.payloadSha256,
        framedB64: e.framed.toString('base64'),
      })),
    };
  }

  static fromJSON(obj, { maxEntries = MAX_LOG_ENTRIES } = {}) {
    if (!obj || obj.schema !== 'node-pg-defense/anti-rollback-log/v1' || !Array.isArray(obj.entries)) {
      throw logError('PQC_INVALID_INPUT', 'Malformed AntiRollbackLog JSON');
    }
    const cap = Number.isSafeInteger(maxEntries) && maxEntries > 0 ? maxEntries : MAX_LOG_ENTRIES;
    if (obj.entries.length > cap) {
      throw logError('PQC_INPUT_TOO_LARGE', `AntiRollbackLog entry count exceeds bound (${cap})`);
    }
    const log = new AntiRollbackLog(obj.origin);
    for (let i = 0; i < obj.entries.length; i++) {
      const item = obj.entries[i];
      if (!item || item.index !== i || typeof item.framedB64 !== 'string' ||
          typeof item.payloadSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(item.payloadSha256)) {
        throw logError('PQC_INVALID_INPUT', `Malformed entry at index ${i}`);
      }
      const framed = decodeStrictBase64(item.framedB64, MAX_FRAMED_ENTRY_BYTES, `entries[${i}].framedB64`);
      let parsed;
      try {
        parsed = JSON.parse(framed.toString('utf8'));
      } catch {
        throw logError('PQC_INVALID_INPUT', `Unparseable framed entry at index ${i}`);
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw logError('PQC_INVALID_INPUT', `Framed entry at index ${i} must be a JSON object`);
      }
      const expectedPrev = rootFromMerkleFrontier(log._frontier).toString('hex');
      const expectedFramed = Buffer.from(JSON.stringify({
        index: i,
        prevRoot: expectedPrev,
        payloadSha256: item.payloadSha256,
      }), 'utf8');
      if (!expectedFramed.equals(framed)) {
        throw logError('PQC_LOG_INCONSISTENT', `Hash chain or canonical framing broken at entry ${i}`);
      }
      const leafHash = merkleLeafHash(framed);
      log._entries.push({ index: i, framed, payloadSha256: item.payloadSha256 });
      log._leafHashes.push(leafHash);
      pushMerkleFrontier(log._frontier, leafHash);
    }
    if (obj.treeSize !== log.size || typeof obj.rootHashHex !== 'string' ||
        obj.rootHashHex !== rootFromMerkleFrontier(log._frontier).toString('hex')) {
      throw logError('PQC_LOG_INCONSISTENT', 'Log root or size does not match stored entries');
    }
    return log;
  }
}

module.exports = {
  CHECKPOINT_SCHEMA,
  CHECKPOINT_CONTEXT,
  EMPTY_TREE_ROOT,
  merkleLeafHash,
  merkleNodeHash,
  computeMerkleRoot,
  generateInclusionProof,
  verifyInclusionProof,
  generateConsistencyProof,
  verifyConsistencyProof,
  formatCheckpointBody,
  signCheckpoint,
  verifyCheckpoint,
  verifyCheckpointExtension,
  AntiRollbackLog,
};
