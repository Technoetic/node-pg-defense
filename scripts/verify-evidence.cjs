'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { sameFileIdentity } = require('../lib/workspace.cjs');

const SUBJECT_KEYS = ['scanSha256', 'coverageSha256', 'contextSha256'];
const isDigest = value => typeof value === 'string' && value.length === 64 && /^[0-9a-f]{64}$/.test(value);
const isClaim = value => typeof value === 'string' && /^control:[0-9]{2}:[a-z0-9][a-z0-9-]{0,63}(?![\s\S])/.test(value);
const JSON_LIMIT = 64 * 1024;
const ARTIFACT_LIMIT = 8 * 1024 * 1024;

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

function readJson(file) {
  const chunks = [];
  consumeRegular(file, JSON_LIMIT, bytes => chunks.push(Buffer.from(bytes)));
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
}

function input(value, kind) {
  if (value?.schema !== 'node-pg-defense/evidence-' + kind + '/v1' ||
      !SUBJECT_KEYS.every(key => isDigest(value?.subject?.[key])) ||
      !Array.isArray(value.claims) || value.claims.length > 16 ||
      (kind === 'policy' && value.claims.length === 0)) {
    throw new Error('invalid ' + kind + ' schema, subject, or claim count');
  }
  const claims = new Map();
  for (const claim of value.claims) {
    if (!isClaim(claim?.claimId) || !isDigest(claim.artifactSha256) || claims.has(claim.claimId)) {
      throw new Error('invalid or duplicate ' + kind + ' claim');
    }
    claims.set(claim.claimId, claim.artifactSha256);
  }
  return { subject: value.subject, claims };
}

function verifyEvidence({ policyFile, receiptFile, artifactDir }) {
  const policy = input(readJson(policyFile), 'policy');
  const receipt = input(readJson(receiptFile), 'receipt');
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
  return {
    schema: 'node-pg-defense/evidence-file-check/v1',
    scope: 'subject_claim_and_bytes_only',
    allExpectedBytesMatch: checks.every(check => check.status === 'bytes_match'),
    subjectMismatchFields: mismatch,
    uncheckedReceiptClaims: [...receipt.claims.keys()].filter(key => !policy.claims.has(key)).sort(),
    checks,
  };
}

function main(args) {
  const options = new Map();
  for (let i = 0; i < args.length; i += 2) {
    const key = args[i], value = args[i + 1];
    if (!['--policy', '--receipt', '--artifacts'].includes(key) || !value ||
        value.startsWith('--') || options.has(key)) throw new Error('invalid CLI arguments');
    options.set(key, value);
  }
  if (options.size !== 3) {
    throw new Error('usage: verify-evidence.cjs --policy POLICY.json --receipt RECEIPT.json --artifacts DIR');
  }
  const output = verifyEvidence({
    policyFile: options.get('--policy'), receiptFile: options.get('--receipt'), artifactDir: options.get('--artifacts'),
  });
  process.stdout.write(JSON.stringify(output, null, 2) + '\n');
  return output.allExpectedBytesMatch ? 0 : 2;
}

if (require.main === module) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (error) {
    process.stderr.write('INVALID_EVIDENCE_INPUT: ' + error.message + '\n');
    process.exitCode = 1;
  }
}

module.exports = { verifyEvidence };
