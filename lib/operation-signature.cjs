'use strict';

// An offline, detached DSSE statement for a reviewer-issued operations request.
// The verifier uses its OWN copy of the request, including the issuer's public
// key. The submitter supplies only the evidence bytes and a signature envelope.
const crypto = require('node:crypto');
const { requirePqSignatureApi } = require('./pqc-kit.cjs');
const { SPKI_BYTES, isDigest, sha256, decodeBase64, signPayload, verifySignedPayload } = require('./evidence-receipt.cjs');
const { LIMIT, record, parseEvidence, readEvidence, readEvidenceBytes } = require('./operation-input.cjs');

const REQUEST = 'node-pg-defense/operation-request/v1';
const TYPE = 'application/vnd.node-pg-defense.operation-statement.v1+json';
const REQUEST_FIELDS = ['schema', 'command', 'audience', 'issuerSpki', 'challenge', 'issuedAt', 'ttlSeconds', 'maxAgeSeconds'];
const AUX_LIMIT = 16 * 1024;
const now = () => Math.floor(Date.now() / 1000);
const positive = (n, max) => Number.isSafeInteger(n) && n > 0 && n <= max;

function reject() {
  const err = new Error('Operation authentication failed. Check the trusted request, signature, evidence and time window.');
  err.code = 'EVIDENCE_AUTH_FAILED';
  throw err;
}

// Strict fields and a fixed order, independent of JSON indentation/key order.
// The evidence itself is never canonicalised: every input byte is authenticated.
function trusted(request, command) {
  record(request, REQUEST_FIELDS);
  if (request.schema !== REQUEST || request.command !== command ||
      !['readiness', 'shield-replay'].includes(command) ||
      typeof request.audience !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(request.audience) ||
      !isDigest(request.challenge) || !positive(request.issuedAt, Number.MAX_SAFE_INTEGER) ||
      !positive(request.ttlSeconds, 86400) ||
      (command === 'readiness' ? !positive(request.maxAgeSeconds, 604800) : request.maxAgeSeconds !== null)) reject();
  const spki = decodeBase64(request.issuerSpki, SPKI_BYTES);
  if (spki.length !== SPKI_BYTES || request.issuerSpki !== spki.toString('base64')) reject();
  const encoded = Buffer.from(JSON.stringify(REQUEST_FIELDS.map(k => request[k])));
  return { spki, requestSha256: sha256(encoded) };
}

function createOperationRequest(command, publicKey, options) {
  requirePqSignatureApi();
  record(options, ['audience'], command === 'readiness' ? ['ttlSeconds', 'maxAgeSeconds'] : ['ttlSeconds']);
  if (!(publicKey instanceof crypto.KeyObject) || publicKey.type !== 'public' ||
      publicKey.asymmetricKeyType !== 'ml-dsa-65') reject();
  const request = {
    schema: REQUEST, command, audience: options.audience,
    issuerSpki: publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
    challenge: crypto.randomBytes(32).toString('hex'), issuedAt: now(),
    ttlSeconds: options.ttlSeconds === undefined ? 900 : options.ttlSeconds,
    maxAgeSeconds: command === 'readiness' ? (options.maxAgeSeconds === undefined ? 86400 : options.maxAgeSeconds) : null,
  };
  trusted(request, command);
  return request;
}

function snapshot(bytes) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > LIMIT) reject();
  return Buffer.from(bytes);
}

function statement(command, requestSha256, bytes) {
  return Buffer.from(JSON.stringify({ command, requestSha256, evidenceSha256: sha256(bytes) }));
}

// Use the reviewer's clock. A new signature over an old observation cannot
// refresh its asOf. Replay events have relative offsets only.
function assess(bytes, request) {
  const doc = parseEvidence(bytes);
  const review = request.command === 'readiness';
  const result = review
    ? require('./readiness.cjs').assessReadiness(doc)
    : require('./request-shield.cjs').replayTraffic(doc);
  const current = now();
  const elapsed = current - request.issuedAt;
  if (elapsed < 0 || elapsed >= request.ttlSeconds) reject();
  if (review) {
    const age = current - Date.parse(result.asOf) / 1000;
    if (!Number.isSafeInteger(age) || age < 0 || age > request.maxAgeSeconds) reject();
  }
  return result;
}

// KeyObject only. No private keys in CLI flags, requests, disk output or logs.
async function signOperationEvidence(bytes, privateKey, request) {
  requirePqSignatureApi();
  const data = snapshot(bytes);
  const { spki, requestSha256 } = trusted(request, request.command);
  if (!(privateKey instanceof crypto.KeyObject) || privateKey.type !== 'private' ||
      privateKey.asymmetricKeyType !== 'ml-dsa-65' ||
      !crypto.createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).equals(spki)) reject();
  assess(data, request);
  return signPayload(statement(request.command, requestSha256, data), TYPE, privateKey);
}

function verifyOperationEvidence(command, bytes, envelope, request) {
  requirePqSignatureApi();
  try {
    const data = snapshot(bytes);
    const { spki, requestSha256 } = trusted(request, command);
    const payload = verifySignedPayload(envelope, spki, { algorithm: 'ML-DSA-65', spkiSha256: sha256(spki) }, TYPE);
    if (!payload.equals(statement(command, requestSha256, data))) reject();
    const result = assess(data, request);
    return { ...result, authentication: {
      algorithm: 'ML-DSA-65', verified: true, freshness: command === 'readiness' ? 'request-and-as-of' : 'request-only',
    } };
  } catch (err) {
    if (err?.code === 'PQC_UNSUPPORTED_RUNTIME') throw err;
    reject();
  }
}

function readSignedOperation(command, evidencePath, signaturePath, trustPath) {
  requirePqSignatureApi();
  const request = readEvidence(trustPath, AUX_LIMIT);
  const envelope = readEvidence(signaturePath, AUX_LIMIT);
  return verifyOperationEvidence(command, readEvidenceBytes(evidencePath), envelope, request);
}

module.exports = { createOperationRequest, signOperationEvidence, verifyOperationEvidence, readSignedOperation };
