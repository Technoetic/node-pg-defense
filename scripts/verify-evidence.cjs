'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { sameFileIdentity } = require('../lib/workspace.cjs');

const {
  SUBJECT_KEYS, JSON_LIMIT, ENVELOPE_LIMIT, SIGNED_POLICY, SPKI_BYTES,
  parseDocument, input, authenticateReceipt,
} = require('../lib/evidence-receipt.cjs');
const ARTIFACT_LIMIT = 8 * 1024 * 1024;
const USAGE = 'usage: verify-evidence.cjs --policy POLICY.json --receipt RECEIPT.json --artifacts DIR [--issuer-spki PUBLIC.der]';

function consumeRegular(file, limit, consume) {
  const named = fs.lstatSync(file, { bigint: true });
  if (!named.isFile()) throw new Error('expected a regular file, not a link or special file');
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) |
    (fs.constants.O_NONBLOCK ?? 0));
  try {
    const initial = fs.fstatSync(fd, { bigint: true });
    if (!initial.isFile() || !sameFileIdentity(initial, named)) {
      throw new Error('file replaced before reading');
    }
    if (initial.size > BigInt(limit)) throw new Error('file exceeds size limit');
    const buffer = Buffer.allocUnsafe(64 * 1024);
    let total = 0;
    for (;;) {
      const n = fs.readSync(fd, buffer, 0, Math.min(buffer.length, limit - total + 1), null);
      if (!n) break;
      total += n;
      if (total > limit) throw new Error('file exceeds size limit');
      consume(buffer.subarray(0, n));
    }
    const final = fs.fstatSync(fd, { bigint: true });
    const current = fs.lstatSync(file, { bigint: true });
    if (BigInt(total) !== initial.size || final.size !== initial.size ||
        final.mtimeNs !== initial.mtimeNs || final.ctimeNs !== initial.ctimeNs ||
        !current.isFile() || current.dev !== named.dev || !sameFileIdentity(final, current) ||
        current.size !== final.size || current.ctimeNs !== final.ctimeNs || current.mtimeNs !== final.mtimeNs) {
      throw new Error('file changed while reading');
    }
  } finally {
    fs.closeSync(fd);
  }
}

function readBytes(file, limit) {
  const chunks = [];
  consumeRegular(file, limit, bytes => chunks.push(Buffer.from(bytes)));
  return Buffer.concat(chunks);
}

function verifyEvidence({ policyFile, ...files }) {
  return checkEvidence(parseDocument(readBytes(policyFile, JSON_LIMIT)), files);
}

function checkEvidence(document, { receiptFile, artifactDir, issuerSpkiFile }, request) {
  const signed = document?.schema === SIGNED_POLICY;
  if (request !== undefined && !signed) throw new Error('admission requires a signed policy');
  if (signed !== (issuerSpkiFile !== undefined) || (!signed && document?.issuer !== undefined)) {
    throw new Error('signed evidence requires both an evidence-policy/v2 and --issuer-spki');
  }
  const policy = input(document, 'policy', signed);
  const submitted = parseDocument(readBytes(receiptFile, signed ? ENVELOPE_LIMIT : JSON_LIMIT));
  const { receipt, signature } = signed
    ? authenticateReceipt(submitted, readBytes(issuerSpkiFile, SPKI_BYTES), document.issuer, request)
    : { receipt: input(submitted, 'receipt') };
  const root = fs.lstatSync(artifactDir);
  if (!root.isDirectory()) throw new Error('artifact root must be an explicit directory, not a link');
  const dir = fs.realpathSync(artifactDir);
  const mismatch = SUBJECT_KEYS.filter(key => policy.subject[key] !== receipt.subject[key]);
  const cache = new Map();
  function status(claimId, digest) {
    if (mismatch.length) return 'subject_mismatch';
    if (!receipt.claims.has(claimId)) return 'claim_missing';
    if (receipt.claims.get(claimId) !== digest) return 'receipt_digest_mismatch';
    if (!cache.has(digest)) {
      let state;
      try {
        const hash = createHash('sha256');
        // Only the digest from the independently supplied policy determines the basename.
        consumeRegular(path.join(dir, digest + '.bin'), ARTIFACT_LIMIT, bytes => hash.update(bytes));
        state = hash.digest('hex') === digest ? 'bytes_match' : 'artifact_digest_mismatch';
      } catch (error) {
        state = error.code === 'ENOENT' ? 'artifact_missing' : 'artifact_unreadable';
      }
      cache.set(digest, state);
    }
    return cache.get(digest);
  }
  const checks = [...policy.claims].sort().map(([claimId, artifactSha256]) => ({
    claimId, artifactSha256, status: status(claimId, artifactSha256),
  }));
  const allExpectedBytesMatch = checks.every(check => check.status === 'bytes_match');
  const uncheckedReceiptClaims = [...receipt.claims.keys()].filter(key => !policy.claims.has(key)).sort();
  return {
    schema: signed ? 'node-pg-defense/evidence-file-check/v2' : 'node-pg-defense/evidence-file-check/v1',
    scope: signed ? 'signed_receipt_subject_claim_and_bytes_only' : 'subject_claim_and_bytes_only',
    ...(signed ? { signature, accepted: allExpectedBytesMatch && uncheckedReceiptClaims.length === 0 } : {}),
    allExpectedBytesMatch,
    subjectMismatchFields: mismatch,
    uncheckedReceiptClaims,
    checks,
  };
}

function main(args) {
  if (args.length === 1 && args[0] === '--help') {
    process.stdout.write(USAGE + '\n' +
      'v1 checks expected files. v2 requires a signed DSSE receipt and a pinned ML-DSA-65 DER public key.\n' +
      'Require exit 0 and accepted=true for v2. Exit 1 means invalid input or unsupported runtime. Exit 2 means a mismatch.\n');
    return 0;
  }
  const options = new Map();
  for (let i = 0; i < args.length; i += 2) {
    const key = args[i], value = args[i + 1];
    if (!['--policy', '--receipt', '--artifacts', '--issuer-spki'].includes(key) || !value ||
        value.startsWith('--') || options.has(key)) throw new Error('invalid CLI arguments');
    options.set(key, value);
  }
  if (!['--policy', '--receipt', '--artifacts'].every(key => options.has(key))) {
    throw new Error(USAGE);
  }
  const output = verifyEvidence({
    policyFile: options.get('--policy'), receiptFile: options.get('--receipt'), artifactDir: options.get('--artifacts'),
    issuerSpkiFile: options.get('--issuer-spki'),
  });
  process.stdout.write(JSON.stringify(output, null, 2) + '\n');
  return (output.accepted ?? output.allExpectedBytesMatch) ? 0 : 2;
}

if (require.main === module) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (error) {
    const known = ['EVIDENCE_AUTH_FAILED', 'PQC_UNSUPPORTED_RUNTIME'].includes(error.code);
    const code = known ? error.code : 'INVALID_EVIDENCE_INPUT';
    const message = error.code && !known ? 'cannot read evidence input' : error.message;
    process.stderr.write(code + ': ' + message + '\n');
    process.exitCode = code === 'EVIDENCE_AUTH_FAILED' ? 2 : 1;
  }
}

module.exports = { verifyEvidence, checkEvidence, readBytes };
