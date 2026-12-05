#!/usr/bin/env node
'use strict';

// CI helper. The upstream ACVP drivers receive only the bundled public NIST examples.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const path = require('node:path');
const prompt = require('../test/fixtures/mldsa-acvp/prompt.json');
const expected = require('../test/fixtures/mldsa-acvp/expectedResults.json');

function crosscheck(buildDirectory) {
  let checked = 0;
  for (const group of prompt.testGroups) {
    const level = { 'ML-DSA-44': 44, 'ML-DSA-65': 65, 'ML-DSA-87': 87 }[group.parameterSet];
    assert.ok(level, 'Unknown ML-DSA parameter set in bundled vectors');
    const exe = path.resolve(buildDirectory, 'mldsa' + level, 'bin', 'acvp_mldsa' + level);
    const answers = expected.testGroups.find((entry) => entry.tgId === group.tgId).tests;
    const alg = group.parameterSet.toLowerCase();
    for (const tc of group.tests) {
      const name = group.parameterSet + ' tcId ' + tc.tcId;
      const known = answers.find((entry) => entry.tcId === tc.tcId).testPassed;
      assert.equal(typeof known, 'boolean', name + ': missing boolean expected result');
      const result = spawnSync(
        exe,
        [
          'sigVer',
          'message=' + tc.message,
          'context=' + (tc.context || ''),
          'signature=' + tc.signature,
          'pk=' + tc.pk,
        ],
        { encoding: 'utf8', timeout: 10000, maxBuffer: 4096 },
      );
      assert.equal(result.status, 0, name + ': ACVP driver failed: ' + (result.stderr || ''));
      const match = /(?:^|\r?\n)valid=([01])(?:\r?\n|$)/.exec(result.stdout.trim());
      assert.ok(match, name + ': unexpected acvp_mldsa stdout');
      const refValid = match[1] === '1';
      assert.equal(refValid, known, name + ': mldsa-native disagrees with NIST');
      const key = crypto.createPublicKey({
        key: Buffer.from(tc.pk, 'hex'),
        format: 'raw-public',
        asymmetricKeyType: alg,
      });
      const nodeValid = crypto.verify(
        null,
        Buffer.from(tc.message, 'hex'),
        tc.context ? { key, context: Buffer.from(tc.context, 'hex') } : { key },
        Buffer.from(tc.signature, 'hex'),
      );
      assert.equal(nodeValid, refValid, name + ': Node disagrees with mldsa-native');
      checked++;
    }
  }
  assert.equal(checked, 6, 'Expected all six bundled ML-DSA vectors');
  console.log('Node, mldsa-native and NIST agree on all 6 ML-DSA verification vectors.');
}

if (process.argv.length !== 3) {
  console.error('Usage: node scripts/crosscheck-mldsa.cjs <mldsa-native-build-directory>');
  process.exitCode = 1;
} else {
  crosscheck(process.argv[2]);
}
