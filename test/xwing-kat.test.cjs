'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const test = require('node:test');
const { runXwingKat } = require('../lib/xwing-kat.cjs');

test('X-Wing fixture matches the exact Appendix C JSON at draft-11', () => {
  const bytes = fs.readFileSync(require.resolve('../vendor/xwing-vectors/test-vectors.json'));
  assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'),
    '409efe197550b22985b4a0419418a0c5f2c2b193426c55bd998399ec8d3e614d');
});

test('X-Wing derives the three published public keys and decapsulates the published ciphertexts', () => {
  const report = runXwingKat();
  assert.equal(report.total, 3);
  if (typeof crypto.decapsulate !== 'function') {
    assert.equal(report.status, 'unsupported-runtime');
    assert.equal(report.checked, 0);
    return;
  }
  assert.deepEqual(report, {
    status: 'pass', total: 3, checked: 3, passed: 3, publicKeysMatched: 3, sharedSecretsMatched: 3,
  });
});

test('X-Wing reports unsupported without claiming vector coverage when raw key import is unavailable', (t) => {
  t.mock.method(crypto, 'createPrivateKey', () => { throw new Error('raw key import unavailable'); });
  assert.deepEqual(runXwingKat(), {
    status: 'unsupported-runtime', total: 3, checked: 0, passed: 0, publicKeysMatched: 0, sharedSecretsMatched: 0,
  });
});

test('X-Wing catches a wrong decapsulation output and erases temporary shared buffers', {
  skip: typeof crypto.decapsulate !== 'function',
}, (t) => {
  const secrets = [];
  t.mock.method(crypto, 'decapsulate', () => {
    const key = Buffer.alloc(32, 0xb2);
    secrets.push(key);
    return key;
  });
  assert.deepEqual(runXwingKat(), {
    status: 'fail', total: 3, checked: 3, passed: 0, publicKeysMatched: 3, sharedSecretsMatched: 0,
  });
  assert.ok(secrets.every((secret) => secret.every((byte) => byte === 0)));
});
