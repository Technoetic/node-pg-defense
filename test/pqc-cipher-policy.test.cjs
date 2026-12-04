'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { inspectPqcSecurity } = require('../lib/pqc-scan.cjs');

for (const [file, declaration] of [['file.js', 'const value'], ['file.ts', 'const value: unknown']]) {
  test(`control 42 distinguishes AES-128 AEAD policy findings from non-AEAD ciphers in ${file}`, () => {
    const source = [
      `${declaration} = crypto.createCipheriv('aes-128-gcm', key, iv);`,
      "crypto.createDecipheriv('AES-128-CCM', key, iv);",
      "crypto.createCipheriv('aes-256-cbc', key, iv);",
      "crypto.createDecipheriv('des-ede3', key, iv);",
      "crypto.createCipheriv('aes-256-gcm', key, iv).setAAD(aad);",
    ].join('\n');
    const findings = inspectPqcSecurity(source, file).filter((f) => f.control === '42');
    assert.deepEqual(findings.map((f) => f.line), [1, 2, 3, 4]);
    for (const { message } of findings.slice(0, 2)) {
      assert.match(message, /AEAD/);
      assert.match(message, /project policy/i);
      assert.match(message, /aes-256-gcm/i);
      assert.doesNotMatch(message, /non-AEAD|weak/i);
    }
    for (const { message } of findings.slice(2)) {
      assert.match(message, /non-AEAD/i);
    }
  });
}
