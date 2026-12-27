'use strict';

// A single-signer DSSE profile. Only the separately trusted v2 policy can
// authorize a key. The submitted envelope never chooses an algorithm or key.
const crypto = require('node:crypto');
const { requirePqSignatureApi, signPqAsync } = require('./pqc-kit.cjs');

const SUBJECT_KEYS = Object.freeze(['scanSha256', 'coverageSha256', 'contextSha256']);
const JSON_LIMIT = 64 * 1024;
const ENVELOPE_LIMIT = 96 * 1024;
const PAYLOAD_TYPE = 'application/vnd.node-pg-defense.evidence-receipt.v1+json';
const ADMISSION_TYPE = 'application/vnd.node-pg-defense.evidence-receipt.v2+json';
const QUORUM_PAYLOAD_TYPE = 'application/vnd.node-pg-defense.evidence-receipt.quorum-v1+json';
const QUORUM_ADMISSION_TYPE = 'application/vnd.node-pg-defense.evidence-receipt.quorum-v2+json';
const ADMISSION_SCHEMA = 'node-pg-defense/evidence-receipt/v2';
const SIGNED_POLICY = 'node-pg-defense/evidence-policy/v2';
const MAX_QUORUM_SIGNERS = 16;
const SPKI_BYTES = 1974; // RFC 9881, id-ml-dsa-65, no parameters
const SIGNATURE_BYTES = 3309; // FIPS 204, ML-DSA-65
const isDigest = value => typeof value === 'string' && value.length === 64 && /^[0-9a-f]{64}$/.test(value);
const isClaim = value => typeof value === 'string' && /^control:[0-9]{2}:[a-z0-9][a-z0-9-]{0,63}(?![\s\S])/.test(value);
const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');

function exactFields(obj, names) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj) ||
      Object.keys(obj).length !== names.length || !names.every(key => Object.hasOwn(obj, key))) {
    throw new Error('unexpected or missing evidence fields');
  }
}

// JSON.parse checks grammar but discards duplicate members. Walk only strings
// and object delimiters in the valid text, including escaped spellings of keys.
function parseDocument(bytes) {
  let text, doc;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    doc = JSON.parse(text);
  } catch {
    throw new Error('expected UTF-8 evidence JSON');
  }
  const stack = [];
  for (const [token] of text.matchAll(/[{}]|"(?:[^"\\]|\\.)*"(?:[ \t\r\n]*:)?/g)) {
    if (token === '{') stack.push(new Set());
    else if (token === '}') stack.pop();
    else if (token.endsWith(':')) {
      const key = JSON.parse(token.slice(0, -1));
      const seen = stack.at(-1);
      if (seen.has(key)) throw new Error('duplicate evidence JSON member');
      seen.add(key);
    }
  }
  return doc;
}

function input(value, kind, signed = false) {
  const policy = kind === 'policy';
  const schema = signed && policy ? SIGNED_POLICY : 'node-pg-defense/evidence-' + kind + '/v1';
  if (value?.schema !== schema ||
      !SUBJECT_KEYS.every(key => isDigest(value?.subject?.[key])) ||
      !Array.isArray(value.claims) || value.claims.length > 16 ||
      (policy && value.claims.length === 0)) {
    throw new Error('invalid ' + kind + ' schema, subject, or claim count');
  }
  if (signed) {
    exactFields(value, policy ? ['schema', 'subject', 'claims', 'issuer'] : ['schema', 'subject', 'claims']);
    exactFields(value.subject, SUBJECT_KEYS);
    if (policy) {
      exactFields(value.issuer, ['algorithm', 'spkiSha256']);
      if (value.issuer.algorithm !== 'ML-DSA-65' || !isDigest(value.issuer.spkiSha256)) {
        throw new Error('expected ML-DSA-65 and a pinned SPKI SHA-256');
      }
    }
  }
  const claims = new Map();
  for (const claim of value.claims) {
    if (signed) exactFields(claim, ['claimId', 'artifactSha256']);
    if (!isClaim(claim?.claimId) || !isDigest(claim.artifactSha256) || claims.has(claim.claimId)) {
      throw new Error('invalid or duplicate ' + kind + ' claim');
    }
    claims.set(claim.claimId, claim.artifactSha256);
  }
  return { subject: value.subject, claims };
}

function receiptBytes(bytes) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > JSON_LIMIT) {
    throw new Error('expected a nonempty receipt buffer up to 64 KiB');
  }
  return input(parseDocument(bytes), 'receipt', true);
}

function preAuthEncoding(payload, payloadType) {
  const type = Buffer.from(payloadType, 'utf8');
  return Buffer.concat([Buffer.from('DSSEv1 ' + type.length + ' '), type,
    Buffer.from(' ' + payload.length + ' '), payload]);
}

function decodeBase64(value, maxBytes) {
  if (typeof value !== 'string' || !value.length || value.length > 4 * Math.ceil(maxBytes / 3)) {
    throw new Error('invalid DSSE field size');
  }
  const data = Buffer.from(value, 'base64');
  // Buffer.from is permissive. Re-encode to reject junk, mixed alphabets,
  // excess padding and nonzero pad bits while accepting either DSSE alphabet.
  const standard = data.toString('base64');
  const urlSafe = standard.replaceAll('+', '-').replaceAll('/', '_');
  if (data.length > maxBytes ||
      (value !== standard && value !== urlSafe && value !== data.toString('base64url'))) {
    throw new Error('expected canonical base64 or base64url');
  }
  return data;
}

// KeyObject only. Neither this helper nor the verifier reads a private key file.
async function signEvidenceReceipt(bytes, privateKey) {
  if (!Buffer.isBuffer(bytes) || bytes.length > JSON_LIMIT) throw new Error('invalid receipt size or type');
  const payload = Buffer.from(bytes);
  receiptBytes(payload);
  return signPayload(payload, PAYLOAD_TYPE, privateKey);
}

// Bind the issuer's own receipt to the reviewer's one-time request. Never
// infer this profile from an untrusted envelope or reuse a v1 signature.
async function signAdmissionReceipt(bytes, privateKey, request) {
  const { subject, claims } = receiptBytes(bytes);
  const { challenge, policySha256 } = request ?? {};
  if (!isDigest(challenge) || !isDigest(policySha256)) throw new Error('invalid admission request');
  const payload = Buffer.from(JSON.stringify({
    schema: ADMISSION_SCHEMA, challenge, policySha256, subject,
    claims: Array.from(claims, ([claimId, artifactSha256]) => ({ claimId, artifactSha256 })),
  }));
  return signPayload(payload, ADMISSION_TYPE, privateKey);
}

async function signPayload(payload, payloadType, privateKey) {
  if (!(privateKey instanceof crypto.KeyObject) || privateKey.type !== 'private' ||
      privateKey.asymmetricKeyType !== 'ml-dsa-65') {
    throw new Error('expected an ML-DSA-65 private KeyObject');
  }
  const publicKey = crypto.createPublicKey(privateKey);
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const signature = await signPqAsync(privateKey, preAuthEncoding(payload, payloadType), { publicKey });
  return {
    payloadType, payload: payload.toString('base64'),
    signatures: [{ keyid: 'sha256:' + sha256(spki), sig: signature.toString('base64') }],
  };
}

function rejectSignature() {
  const error = new Error('receipt signature or trusted issuer did not match');
  error.code = 'EVIDENCE_AUTH_FAILED';
  throw error;
}

function boundReceipt(payload, request) {
  const value = parseDocument(payload);
  exactFields(value, ['schema', 'subject', 'claims', 'challenge', 'policySha256']);
  if (value.schema !== ADMISSION_SCHEMA ||
      !isDigest(request?.challenge) || value.challenge !== request.challenge ||
      !isDigest(request?.policySha256) || value.policySha256 !== request.policySha256) rejectSignature();
  return input({
    schema: 'node-pg-defense/evidence-receipt/v1', subject: value.subject, claims: value.claims,
  }, 'receipt', true);
}

function authenticateReceipt(envelope, spki, issuer, request) {
  requirePqSignatureApi();
  const payloadType = request === undefined ? PAYLOAD_TYPE : ADMISSION_TYPE;
  exactFields(envelope, ['payloadType', 'payload', 'signatures']);
  if (envelope.payloadType !== payloadType ||
      !Array.isArray(envelope.signatures) || envelope.signatures.length !== 1) {
    throw new Error('expected the single-signature evidence DSSE profile');
  }
  const [entry] = envelope.signatures;
  const hasHint = entry != null && Object.hasOwn(entry, 'keyid');
  exactFields(entry, hasHint ? ['keyid', 'sig'] : ['sig']);
  if (issuer.algorithm !== 'ML-DSA-65' || !Buffer.isBuffer(spki) || spki.length !== SPKI_BYTES ||
      sha256(spki) !== issuer.spkiSha256 || (hasHint && entry.keyid !== 'sha256:' + issuer.spkiSha256)) {
    rejectSignature();
  }
  const payload = decodeBase64(envelope.payload, JSON_LIMIT);
  const signature = decodeBase64(entry.sig, SIGNATURE_BYTES);
  if (signature.length !== SIGNATURE_BYTES) rejectSignature();
  let verified;
  try {
    const key = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
    if (!key.asymmetricKeyType) {
      const error = new Error('native ML-DSA-65 provider unavailable');
      error.code = 'PQC_UNSUPPORTED_RUNTIME';
      throw error;
    }
    if (key.asymmetricKeyType !== 'ml-dsa-65' ||
        !spki.equals(key.export({ format: 'der', type: 'spki' }))) rejectSignature();
    verified = crypto.verify(null, preAuthEncoding(payload, payloadType), key, signature);
  } catch (error) {
    if (error.code === 'EVIDENCE_AUTH_FAILED' || error.code === 'PQC_UNSUPPORTED_RUNTIME') throw error;
    throw new Error('ML-DSA-65 unavailable or invalid DER SPKI');
  }
  if (!verified) rejectSignature();
  // The exact authenticated buffer is consumed once. Never reopen a receipt path.
  return {
    receipt: request === undefined ? receiptBytes(payload) : boundReceipt(payload, request),
    signature: { algorithm: 'ML-DSA-65', verified: true, spkiSha256: issuer.spkiSha256, receiptSha256: sha256(payload) },
  };
}

// Multi-signer t-of-n ML-DSA-65 quorum receipts (v0.33.0): separates issuer and independent
// reproducer keys and refuses duplicate signatures from the same key.
async function signQuorumEvidenceReceipt(bytes, privateKeys, request) {
  requirePqSignatureApi();
  if (!Array.isArray(privateKeys) || privateKeys.length < 2 || privateKeys.length > MAX_QUORUM_SIGNERS) {
    throw new Error('expected between 2 and 16 distinct ML-DSA-65 private keys');
  }
  let payload;
  let payloadType;
  if (request === undefined) {
    if (!Buffer.isBuffer(bytes) || bytes.length > JSON_LIMIT) throw new Error('invalid receipt size or type');
    payload = Buffer.from(bytes);
    receiptBytes(payload);
    payloadType = QUORUM_PAYLOAD_TYPE;
  } else {
    const { subject, claims } = receiptBytes(bytes);
    const { challenge, policySha256 } = request ?? {};
    if (!isDigest(challenge) || !isDigest(policySha256)) throw new Error('invalid admission request');
    payload = Buffer.from(JSON.stringify({
      schema: ADMISSION_SCHEMA, challenge, policySha256, subject,
      claims: Array.from(claims, ([claimId, artifactSha256]) => ({ claimId, artifactSha256 })),
    }));
    payloadType = QUORUM_ADMISSION_TYPE;
  }
  const pae = preAuthEncoding(payload, payloadType);
  const seenPins = new Set();
  const signatures = [];
  for (const privateKey of privateKeys) {
    if (!(privateKey instanceof crypto.KeyObject) || privateKey.type !== 'private' ||
        privateKey.asymmetricKeyType !== 'ml-dsa-65') {
      throw new Error('expected ML-DSA-65 private KeyObjects');
    }
    const publicKey = crypto.createPublicKey(privateKey);
    const spki = publicKey.export({ format: 'der', type: 'spki' });
    const pin = sha256(spki);
    if (seenPins.has(pin)) {
      const err = new Error('duplicate signer in quorum receipt');
      err.code = 'EVIDENCE_DUPLICATE_SIGNER';
      throw err;
    }
    seenPins.add(pin);
    const signature = await signPqAsync(privateKey, pae, { publicKey });
    signatures.push({ keyid: 'sha256:' + pin, sig: signature.toString('base64') });
  }
  return { payloadType, payload: payload.toString('base64'), signatures };
}

function authenticateQuorumReceipt(envelope, trustedSigners, threshold, request) {
  requirePqSignatureApi();
  if (!Array.isArray(trustedSigners) || trustedSigners.length < 2 || trustedSigners.length > MAX_QUORUM_SIGNERS) {
    throw new Error('trustedSigners must list between 2 and 16 pinned ML-DSA-65 keys');
  }
  if (!Number.isInteger(threshold) || threshold < 2 || threshold > trustedSigners.length) {
    throw new Error('threshold must be an integer between 2 and trustedSigners.length');
  }
  const trustedMap = new Map();
  for (const signer of trustedSigners) {
    if (!signer || typeof signer !== 'object') rejectSignature();
    const algorithm = signer.algorithm;
    const rawSpki = signer.spki;
    const spkiPin = signer.spkiSha256;
    const role = signer.role;
    if (algorithm !== 'ML-DSA-65' || !Buffer.isBuffer(rawSpki) ||
        rawSpki.length !== SPKI_BYTES || !isDigest(spkiPin)) {
      rejectSignature();
    }
    const spki = Buffer.from(rawSpki);
    if (sha256(spki) !== spkiPin || trustedMap.has(spkiPin)) {
      rejectSignature();
    }
    let key;
    try {
      key = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
      if (!key.asymmetricKeyType) {
        const error = new Error('native ML-DSA-65 provider unavailable');
        error.code = 'PQC_UNSUPPORTED_RUNTIME';
        throw error;
      }
      if (key.asymmetricKeyType !== 'ml-dsa-65' || !spki.equals(key.export({ format: 'der', type: 'spki' }))) {
        rejectSignature();
      }
    } catch (error) {
      if (error.code === 'EVIDENCE_AUTH_FAILED' || error.code === 'PQC_UNSUPPORTED_RUNTIME') throw error;
      throw new Error('ML-DSA-65 unavailable or invalid DER SPKI');
    }
    trustedMap.set(spkiPin, { key, role: typeof role === 'string' ? role : null });
  }
  const payloadType = request === undefined ? QUORUM_PAYLOAD_TYPE : QUORUM_ADMISSION_TYPE;
  exactFields(envelope, ['payloadType', 'payload', 'signatures']);
  const envPayloadType = envelope.payloadType;
  const envPayload = envelope.payload;
  const envSignatures = envelope.signatures;
  if (envPayloadType !== payloadType || !Array.isArray(envSignatures) ||
      envSignatures.length < threshold || envSignatures.length > MAX_QUORUM_SIGNERS) {
    rejectSignature();
  }
  const payload = decodeBase64(envPayload, JSON_LIMIT);
  const pae = preAuthEncoding(payload, payloadType);
  const matchedPins = new Set();
  const validSigners = [];
  for (const entry of envSignatures) {
    exactFields(entry, ['keyid', 'sig']);
    const keyid = entry.keyid;
    const sigB64 = entry.sig;
    if (typeof keyid !== 'string' || !keyid.startsWith('sha256:')) rejectSignature();
    const pin = keyid.slice('sha256:'.length);
    if (!isDigest(pin)) rejectSignature();
    if (matchedPins.has(pin)) {
      const err = new Error('duplicate signer signature in quorum envelope');
      err.code = 'EVIDENCE_DUPLICATE_SIGNER';
      throw err;
    }
    const trusted = trustedMap.get(pin);
    if (!trusted) rejectSignature();
    const sig = decodeBase64(sigB64, SIGNATURE_BYTES);
    if (sig.length !== SIGNATURE_BYTES) rejectSignature();
    const ok = crypto.verify(null, pae, trusted.key, sig);
    if (!ok) rejectSignature();
    matchedPins.add(pin);
    validSigners.push({ spkiSha256: pin, role: trusted.role });
  }
  if (validSigners.length < threshold) rejectSignature();
  return {
    receipt: request === undefined ? receiptBytes(payload) : boundReceipt(payload, request),
    quorum: {
      algorithm: 'ML-DSA-65',
      threshold,
      totalTrusted: trustedMap.size,
      validSigners,
      verified: true,
      receiptSha256: sha256(payload),
    },
  };
}

module.exports = {
  SUBJECT_KEYS, JSON_LIMIT, ENVELOPE_LIMIT, SIGNED_POLICY, SPKI_BYTES,
  QUORUM_PAYLOAD_TYPE, QUORUM_ADMISSION_TYPE,
  parseDocument, input, signEvidenceReceipt, signAdmissionReceipt, authenticateReceipt,
  signQuorumEvidenceReceipt, authenticateQuorumReceipt, isDigest, sha256,
};
