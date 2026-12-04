'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { importExpandedMlKemPrivateKey } = require('../lib/mlkem-kat.cjs');
const prompt = require('./fixtures/mlkem-acvp/prompt.json');
const expected = require('./fixtures/mlkem-acvp/expectedResults.json');

test('the offline vectors match the reviewed six-case NIST extract', () => {
  const digests = {
    'prompt.json': 'ebea4ee53099e9c7a640172344574de78b3b60d7fa457546c273a4d67115350e',
    'expectedResults.json': '2acef642c682608708246d5b4b4ec4badcf6fa9420b4268346047465a1e6fbbc',
  };
  for (const [name, digest] of Object.entries(digests)) {
    const file = readFileSync(path.join(__dirname, 'fixtures', 'mlkem-acvp', name));
    assert.equal(crypto.hash('sha256', file), digest, name);
  }
});

for (const group of prompt.testGroups) {
  const expectedGroup = expected.testGroups.find((item) => item.tgId === group.tgId);
  for (const tc of group.tests) {
    test(`NIST ACVP ${group.parameterSet} expanded dk, tcId ${tc.tcId}`, {
      skip: typeof crypto.decapsulate !== 'function' && 'Node native KEM API unavailable',
    }, () => {
      const dk = Buffer.from(tc.dk, 'hex');
      const key = importExpandedMlKemPrivateKey(group.parameterSet, dk);
      assert.equal(key.asymmetricKeyType, group.parameterSet.toLowerCase());
      assert.equal(dk.toString('hex'), tc.dk.toLowerCase());
      const sharedSecret = crypto.decapsulate(key, Buffer.from(tc.c, 'hex'));
      const result = expectedGroup.tests.find((item) => item.tcId === tc.tcId);
      assert.deepEqual(sharedSecret, Buffer.from(result.k, 'hex'));
    });
  }
}

test('rejects an unknown parameter set, mismatched key length and non-buffer input', () => {
  const dk = Buffer.from(prompt.testGroups[0].tests[0].dk, 'hex');
  for (const type of ['unknown', null, '__proto__']) {
    assert.throws(() => importExpandedMlKemPrivateKey(type, dk));
  }
  assert.throws(() => importExpandedMlKemPrivateKey('ml-kem-1024', dk));
  assert.throws(() => importExpandedMlKemPrivateKey('ml-kem-512', dk.toString('hex')));
});
