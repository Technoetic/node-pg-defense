'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { runAcvpVerification } = require('../scripts/verify-pqc.cjs');

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-acvp-identity-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const promptFile = path.join(dir, 'prompt.json');
  const expectedFile = path.join(dir, 'expected.json');
  return (groups, results, promptMetadata = {}, expectedMetadata = {}) => {
    fs.writeFileSync(promptFile, JSON.stringify({
      algorithm: 'ML-DSA', mode: 'sigVer', ...promptMetadata, testGroups: groups,
    }));
    fs.writeFileSync(expectedFile, JSON.stringify({ ...expectedMetadata, testGroups: results }));
    return runAcvpVerification(promptFile, expectedFile);
  };
}

const native = typeof crypto.decapsulate === 'function';
function signatureData() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-44');
  const message = Buffer.from('ACVP result pairing');
  return {
    message: message.toString('hex'),
    pk: publicKey.export({ format: 'raw-public' }).toString('hex'),
    signature: crypto.sign(null, message, privateKey).toString('hex'),
  };
}

test('ACVP pairs group and case identities, including reordered result groups', (t) => {
  const run = fixture(t);
  const data = native ? signatureData() : {};
  const group = (tgId, tcId) => ({ tgId, parameterSet: 'ML-DSA-44', tests: [{ ...data, tcId }] });
  const result = (tgId, tcId) => ({ tgId, tests: [{ tcId, testPassed: true }] });
  const groups = [group(1, 1), group(2, 2)];
  const results = [result(2, 2), result(1, 1)];
  assert.equal(run(groups, results).status, native ? 'pass' : 'unsupported-runtime');
  for (const [p, e] of [
    [groups, [result(1, 2), result(2, 1)]],
    [groups, [result(1, 1)]],
    [[{ ...group(1, 1), tests: [{ ...data, tcId: 1 }, { ...data, tcId: 2 }] }], [result(1, 1)]],
    [groups, [result(1, 1), result(1, 2)]],
    [groups, [...results, result(3, 3)]],
    [[group(1, 1), group(1, 2)], results],
    [[{ ...group(1, 1), tests: [data] }], [result(1, 1)]],
    [[{ ...group(1, 1), tests: [{ ...data, tcId: 1 }, { ...data, tcId: 1 }] }], [result(1, 1)]],
    [[group(1, 1)], [{ tgId: 1, tests: [{ tcId: 1, testPassed: false }, { tcId: 1, testPassed: true }] }]],
    [[group(1, 1)], [{ tgId: 1, tests: [{ tcId: 1, testPassed: true }, { tcId: 2, testPassed: true }] }]],
  ]) {
    assert.throws(() => run(p, e), /ACVP/);
  }
  assert.throws(() => run(groups, results, { vsId: 17 }, { vsId: 18 }), /ACVP/);
  assert.throws(() => run(groups, results, {}, { mode: 'sigGen' }), /ACVP/);
});

test('ML-KEM accepts a group-level expanded key and rejects absent or ambiguous key material', { skip: !native }, (t) => {
  const run = fixture(t);
  const upstream = require('./fixtures/mlkem-acvp/prompt.json');
  const upstreamResults = require('./fixtures/mlkem-acvp/expectedResults.json');
  const group = upstream.testGroups[0];
  const { dk, ...tc } = group.tests[0];
  const expected = [{ tgId: group.tgId, tests: [upstreamResults.testGroups[0].tests[0]] }];
  const metadata = { algorithm: upstream.algorithm, mode: upstream.mode };
  const verify = (key) => run([{ ...group, ...key, tests: [tc] }], expected, metadata);
  assert.equal(verify({ dk }).status, 'pass');
  for (const key of [{}, { dk: '' }, { dk, dkSeed: '00'.repeat(64) }]) {
    const result = verify(key);
    assert.equal(result.status, 'fail');
    assert.equal(result.mismatches, 1);
  }
});

test('ACVP counts a verified negative only after processing well-formed inputs', { skip: !native }, (t) => {
  const run = fixture(t);
  const data = signatureData();
  const cases = [
    { ...data, message: 'FF' },
    { ...data, signature: 'nonhex' },
    { ...data, signature: '' },
    { ...data, pk: '00' },
    { ...data, context: 'FF'.repeat(256) },
    { ...data, message: null },
    { ...data, message: '00\n' },
  ].map((tc, i) => ({ tcId: i + 1, ...tc }));
  const result = run(
    [{ parameterSet: 'ML-DSA-44', tests: cases }],
    [{ tests: cases.map(({ tcId }) => ({ tcId, testPassed: false })) }],
  );
  assert.equal(result.status, 'fail');
  assert.equal(result.checked, cases.length);
  assert.equal(result.passed, 1);
  assert.equal(result.mismatches, cases.length - 1);
  const missingVerdict = run([{ parameterSet: 'ML-DSA-44', tests: cases.slice(0, 1) }], [{ tests: [{ tcId: 1 }] }]);
  assert.equal(missingVerdict.status, 'fail');
  assert.equal(missingVerdict.mismatches, 1);
});

test('ACVP reports unsupported groups as partial coverage and counts their cases', { skip: !native }, (t) => {
  const run = fixture(t);
  const supported = { tgId: 1, parameterSet: 'ML-DSA-44', tests: [{ ...signatureData(), tcId: 1 }] };
  const unsupported = { tgId: 2, parameterSet: 'ML-DSA-44', preHash: 'preHash', tests: [{ tcId: 2 }, { tcId: 3 }] };
  const result = run([supported, unsupported], [
    { tgId: 1, tests: [{ tcId: 1, testPassed: true }] },
    { tgId: 2, tests: [{ tcId: 2, testPassed: true }, { tcId: 3, testPassed: false }] },
  ]);
  assert.equal(result.status, 'partial');
  assert.deepEqual(
    [result.total, result.checked, result.passed, result.mismatches, result.skipped, result.skippedGroups],
    [3, 1, 1, 0, 2, 1],
  );
});
