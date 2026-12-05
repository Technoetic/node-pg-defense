'use strict';

const crypto = require('node:crypto');
const corpus = require('../vendor/wycheproof-pqc/mldsa-verify.json');

const PARAMETER_SETS = new Map([
  ['ML-DSA-44', { alg: 'ml-dsa-44', publicKey: 1312, signature: 2420 }],
  ['ML-DSA-65', { alg: 'ml-dsa-65', publicKey: 1952, signature: 3309 }],
  ['ML-DSA-87', { alg: 'ml-dsa-87', publicKey: 2592, signature: 4627 }],
]);

function isValidHex(value, bytes) {
  return (
    typeof value === 'string' &&
    value.length % 2 === 0 &&
    (bytes === undefined || value.length === 2 * bytes) &&
    !/[^0-9a-f]/i.test(value)
  );
}

function supportsNativeMlDsa() {
  if (typeof crypto.verify !== 'function' || typeof crypto.createPublicKey !== 'function') {
    return false;
  }
  try {
    const { publicKey } = crypto.generateKeyPairSync('ml-dsa-44');
    const raw = publicKey.export({ format: 'raw-public' });
    crypto.createPublicKey({ key: raw, format: 'raw-public', asymmetricKeyType: 'ml-dsa-44' });
    return true;
  } catch {
    return false;
  }
}

function verifyCase(params, publicKeyHex, tc) {
  if (
    !tc ||
    (tc.result !== 'valid' && tc.result !== 'invalid') ||
    !isValidHex(publicKeyHex, params.publicKey) ||
    !isValidHex(tc.sig, params.signature) ||
    !isValidHex(tc.msg) ||
    (tc.ctx !== undefined && (!isValidHex(tc.ctx) || tc.ctx.length > 510))
  ) {
    return false;
  }
  try {
    const key = crypto.createPublicKey({
      key: Buffer.from(publicKeyHex, 'hex'),
      format: 'raw-public',
      asymmetricKeyType: params.alg,
    });
    const ctx = tc.ctx ? Buffer.from(tc.ctx, 'hex') : undefined;
    const verified = crypto.verify(
      null,
      Buffer.from(tc.msg, 'hex'),
      ctx !== undefined ? { key, context: ctx } : { key },
      Buffer.from(tc.sig, 'hex'),
    );
    return verified === (tc.result === 'valid');
  } catch {
    // Malformed key material or provider errors must fail closed, never pass a negative case.
    return false;
  }
}

function runWycheproofMlDsaKat() {
  let total = 0;
  for (const name of PARAMETER_SETS.keys()) {
    const group = corpus[name];
    if (group && Array.isArray(group.cases)) total += group.cases.length;
  }
  if (total !== 6) {
    return {
      status: 'fail',
      algorithm: 'ML-DSA',
      total,
      checked: 0,
      passed: 0,
      mismatches: 0,
      skipped: total,
      validPassed: 0,
      negativeRejected: 0,
    };
  }
  if (!supportsNativeMlDsa()) {
    return {
      status: 'unsupported-runtime',
      algorithm: 'ML-DSA',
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
  for (const [name, params] of PARAMETER_SETS) {
    const group = corpus[name];
    for (const tc of group.cases) {
      checked++;
      if (verifyCase(params, group.publicKey, tc)) {
        passed++;
        if (tc.result === 'valid') validPassed++;
        else negativeRejected++;
      }
    }
  }
  const status = checked === total && passed === total ? 'pass' : 'fail';
  return {
    status,
    algorithm: 'ML-DSA',
    total,
    checked,
    passed,
    mismatches: checked - passed,
    skipped: total - checked,
    validPassed,
    negativeRejected,
  };
}

module.exports = { runWycheproofMlDsaKat };
