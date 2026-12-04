'use strict';

const crypto = require('node:crypto');
const { importExpandedMlKemPrivateKey } = require('./mlkem-kat.cjs');
const intermediate = require('../vendor/cctv-mlkem/intermediate.json');
const keygen = require('../vendor/cctv-mlkem/wycheproof-keygen.json');

const PARAMETER_SETS = ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'];

function rawPublicKey(privateKey) {
  return crypto.createPublicKey(privateKey).export({ format: 'raw-public' });
}

function verifyCctvDecapsulation(parameterSet) {
  const vector = intermediate[parameterSet];
  const privateKey = importExpandedMlKemPrivateKey(parameterSet, Buffer.from(vector.dk, 'hex'));
  const publicKeyHash = crypto.createHash('sha3-256').update(rawPublicKey(privateKey)).digest('hex');
  const sharedSecret = crypto.decapsulate(privateKey, Buffer.from(vector.c, 'hex'));
  return publicKeyHash === vector['H(ek)'] && sharedSecret.toString('hex') === vector.K;
}

function verifyWycheproofKeygen(parameterSet) {
  const vector = keygen[parameterSet];
  const privateKey = crypto.createPrivateKey({
    key: Buffer.from(vector.seed, 'hex'),
    asymmetricKeyType: parameterSet.toLowerCase(),
    format: 'raw-seed',
  });
  return rawPublicKey(privateKey).toString('hex') === vector.ek;
}

function checkCorpus(verify, supported) {
  const result = { total: PARAMETER_SETS.length, checked: 0, passed: 0 };
  if (!supported) return result;
  for (const parameterSet of PARAMETER_SETS) {
    result.checked++;
    try {
      if (verify(parameterSet)) result.passed++;
    } catch {
      // Missing fields, unusable public test inputs and provider errors all fail this case.
    }
  }
  return result;
}

function runCctvKat() {
  const supported = typeof crypto.decapsulate === 'function';
  const cctvDecapsulation = checkCorpus(verifyCctvDecapsulation, supported);
  const wycheproofKeygen = checkCorpus(verifyWycheproofKeygen, supported);
  const total = cctvDecapsulation.total + wycheproofKeygen.total;
  const checked = cctvDecapsulation.checked + wycheproofKeygen.checked;
  const passed = cctvDecapsulation.passed + wycheproofKeygen.passed;
  let status = 'unsupported-runtime';
  if (supported) status = passed === total ? 'pass' : 'fail';
  return {
    status, algorithm: 'ML-KEM', total, checked, passed, mismatches: checked - passed, skipped: total - checked,
    corpora: { cctvDecapsulation, wycheproofKeygen },
  };
}

module.exports = { runCctvKat };
