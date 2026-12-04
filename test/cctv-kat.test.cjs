'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const test = require('node:test');
const { runCctvKat } = require('../lib/cctv-kat.cjs');

const needsKem = { skip: typeof crypto.decapsulate !== 'function' && 'Native KEM API unavailable' };

test('CCTV expanded decapsulation and Wycheproof seed keygen each verify all three sets', needsKem, () => {
  const result = runCctvKat();
  assert.deepEqual(result, {
    status: 'pass', algorithm: 'ML-KEM', total: 6, checked: 6, passed: 6, mismatches: 0, skipped: 0,
    corpora: {
      cctvDecapsulation: { total: 3, checked: 3, passed: 3 },
      wycheproofKeygen: { total: 3, checked: 3, passed: 3 },
    },
  });
});

test('an incorrect shared secret fails the CCTV cases independently of seed key generation', needsKem, (t) => {
  t.mock.method(crypto, 'decapsulate', () => Buffer.alloc(32));
  const result = runCctvKat();
  assert.equal(result.status, 'fail');
  assert.equal(result.checked, 6);
  assert.equal(result.mismatches, 3);
  assert.equal(result.corpora.cctvDecapsulation.passed, 0);
  assert.equal(result.corpora.wycheproofKeygen.passed, 3);
});

test('each corpus checks its published public-key expectation', needsKem, () => {
  const intermediate = require('../vendor/cctv-mlkem/intermediate.json')['ML-KEM-768'];
  const keygen = require('../vendor/cctv-mlkem/wycheproof-keygen.json')['ML-KEM-512'];
  const hash = intermediate['H(ek)'];
  const key = keygen.ek;
  try {
    intermediate['H(ek)'] = '00'.repeat(32);
    keygen.ek = '00'.repeat(key.length / 2);
    const result = runCctvKat();
    assert.equal(result.status, 'fail');
    assert.equal(result.mismatches, 2);
    assert.equal(result.corpora.cctvDecapsulation.passed, 2);
    assert.equal(result.corpora.wycheproofKeygen.passed, 2);
  } finally {
    intermediate['H(ek)'] = hash;
    keygen.ek = key;
  }
});

test('unavailable native KEM leaves all cases unverified', () => {
  const original = crypto.decapsulate;
  try {
    crypto.decapsulate = undefined;
    const result = runCctvKat();
    assert.equal(result.status, 'unsupported-runtime');
    assert.equal(result.passed, 0);
    assert.equal(result.checked, 0);
    assert.equal(result.skipped, 6);
  } finally {
    if (original === undefined) delete crypto.decapsulate;
    else crypto.decapsulate = original;
  }
});
