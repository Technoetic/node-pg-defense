'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { HANG_STOP_MS } = require('./linear-time.test.cjs');

const script = path.join(__dirname, '../scripts/verify-evidence.cjs');
const claimId = 'control:01:parameter-contract';
const subject = { scanSha256: 'a'.repeat(64), coverageSha256: 'b'.repeat(64), contextSha256: 'c'.repeat(64) };
const bytes = Buffer.from('synthetic test receipt\n');
const digest = createHash('sha256').update(bytes).digest('hex');

function fixture(t) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-evidence-'));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const dir = path.join(base, 'artifacts');
  fs.mkdirSync(dir);
  const file = path.join(dir, digest + '.bin');
  fs.writeFileSync(file, bytes);
  const claim = { claimId, artifactSha256: digest };
  const policy = { schema: 'node-pg-defense/evidence-policy/v1', subject, claims: [claim] };
  const receipt = { schema: 'node-pg-defense/evidence-receipt/v1', subject: { ...subject }, claims: [{ ...claim }] };
  const policyFile = path.join(base, 'policy.json'), receiptFile = path.join(base, 'receipt.json');
  function run() {
    fs.writeFileSync(policyFile, JSON.stringify(policy));
    fs.writeFileSync(receiptFile, JSON.stringify(receipt));
    const r = spawnSync(process.execPath, [script, '--policy', policyFile, '--receipt', receiptFile,
      '--artifacts', dir], { encoding: 'utf8', timeout: HANG_STOP_MS });
    assert.ifError(r.error);
    return { code: r.status, error: r.stderr, report: r.stdout ? JSON.parse(r.stdout) : null };
  }
  return { base, file, policy, receipt, run };
}

for (const [name, code, status, prepare] of [
  ['known bytes', 0, 'bytes_match', () => {}],
  ['modified bytes', 2, 'artifact_digest_mismatch', f => fs.writeFileSync(f.file, 'changed')],
  ['same scan, different build', 2, 'subject_mismatch', f => { f.receipt.subject.contextSha256 = 'd'.repeat(64); }],
  ['LF versus CRLF is a byte mismatch', 2, 'artifact_digest_mismatch', f => fs.writeFileSync(f.file, 'synthetic test receipt\r\n')],
  ['missing artifact', 2, 'artifact_missing', f => fs.unlinkSync(f.file)],
  ['missing claim', 2, 'claim_missing', f => { f.receipt.claims = []; }],
  ['receipt changes its own digest', 2, 'receipt_digest_mismatch', f => { f.receipt.claims[0].artifactSha256 = 'd'.repeat(64); }],
  ['oversize artifact', 2, 'artifact_unreadable', f => fs.truncateSync(f.file, 8 * 1024 * 1024 + 1)],
]) {
  test('evidence file CLI: ' + name, t => {
    const f = fixture(t);
    prepare(f);
    const r = f.run();
    assert.equal(r.code, code);
    assert.equal(r.report.checks[0].status, status);
    assert.equal(r.report.allExpectedBytesMatch, code === 0);
    assert.equal(r.report.scope, 'subject_claim_and_bytes_only');
  });
}

test('evidence file CLI: duplicate and malformed claims are rejected', t => {
  const f = fixture(t);
  f.receipt.claims.push(f.receipt.claims[0]);
  assert.match(f.run().error, /^INVALID_EVIDENCE_INPUT:/);
  f.receipt.claims.pop();
  f.receipt.claims[0].claimId += '\n';
  assert.equal(f.run().code, 1);
  f.receipt.claims[0].claimId = claimId;
  f.receipt.claims[0].artifactSha256 = '../artifact';
  assert.equal(f.run().code, 1);
});

test('evidence file CLI: receipt paths and verdict are ignored', t => {
  const f = fixture(t);
  f.receipt.claims[0].path = '/not-used';
  f.receipt.claims[0].verdict = 'pass';
  f.receipt.claims.push({ claimId: 'control:01:unchecked', artifactSha256: digest });
  const r = f.run();
  assert.equal(r.code, 0);
  assert.deepEqual(r.report.uncheckedReceiptClaims, ['control:01:unchecked']);
  assert.equal(r.report.checks[0].verdict, undefined);
  assert.deepEqual(fs.readFileSync(f.file), bytes);
});

test('evidence file CLI: artifact links are not followed', t => {
  const f = fixture(t);
  const target = path.join(f.base, 'outside.bin');
  fs.writeFileSync(target, bytes);
  fs.unlinkSync(f.file);
  try {
    fs.symlinkSync(target, f.file, 'file');
  } catch (error) {
    if (process.platform === 'win32' && error.code === 'EPERM') return t.skip('symlink privilege unavailable');
    throw error;
  }
  const r = f.run();
  assert.equal(r.code, 2);
  assert.equal(r.report.checks[0].status, 'artifact_unreadable');
});
