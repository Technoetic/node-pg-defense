#!/usr/bin/env node
'use strict';

// CI helper. The upstream ACVP drivers receive only the bundled public NIST examples.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const path = require('node:path');
const { importExpandedMlKemPrivateKey } = require('../lib/mlkem-kat.cjs');
const prompt = require('../test/fixtures/mlkem-acvp/prompt.json');
const expected = require('../test/fixtures/mlkem-acvp/expectedResults.json');

function crosscheck(buildDirectory) {
  let checked = 0;
  for (const group of prompt.testGroups) {
    const level = { 'ML-KEM-512': 512, 'ML-KEM-768': 768, 'ML-KEM-1024': 1024 }[group.parameterSet];
    assert.ok(level, 'Unknown parameter set in bundled vectors');
    const exe = path.resolve(buildDirectory, 'mlkem' + level, 'bin', 'acvp_mlkem' + level);
    const answers = expected.testGroups.find((entry) => entry.tgId === group.tgId).tests;
    for (const tc of group.tests) {
      const name = group.parameterSet + ' tcId ' + tc.tcId;
      const known = answers.find((entry) => entry.tcId === tc.tcId).k.toLowerCase();
      const result = spawnSync(exe, ['encapDecap', 'VAL', 'decapsulation', 'dk=' + tc.dk, 'c=' + tc.c], {
        encoding: 'utf8', timeout: 10000, maxBuffer: 4096,
      });
      assert.equal(result.status, 0, name + ': ACVP driver failed');
      const match = /^k=([0-9a-f]{64})$/i.exec(result.stdout.trim());
      assert.ok(match && match[1].toLowerCase() === known, name + ': mlkem-native disagrees with NIST');
      const key = importExpandedMlKemPrivateKey(group.parameterSet, Buffer.from(tc.dk, 'hex'));
      const actual = crypto.decapsulate(key, Buffer.from(tc.c, 'hex'));
      assert.ok(actual.equals(Buffer.from(match[1], 'hex')), name + ': Node disagrees with mlkem-native');
      checked++;
    }
  }
  assert.equal(checked, 6, 'Expected all six bundled vectors');
  console.log('Node, mlkem-native and NIST agree on all 6 decapsulation vectors.');
}

if (process.argv.length !== 3) {
  console.error('Usage: node scripts/crosscheck-mlkem.cjs <mlkem-native-build-directory>');
  process.exitCode = 1;
} else {
  crosscheck(process.argv[2]);
}
