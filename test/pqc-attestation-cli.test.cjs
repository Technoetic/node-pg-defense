'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { spawnSync } = require('node:child_process');
const a = require('../lib/pqc-attestation.cjs');
const { HANG_STOP_MS } = require('./linear-time.test.cjs');

const CLI = path.join(__dirname, '..', 'scripts', 'verify-pqc.cjs');
const havePqc = (() => {
  try { crypto.generateKeyPairSync('ml-dsa-65'); return true; } catch { return false; }
})();

function cli(args) {
  const res = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', windowsHide: true, timeout: HANG_STOP_MS });
  let json = null;
  try { json = JSON.parse(res.stdout || res.stderr); } catch { json = null; }
  return { status: res.status, stdout: res.stdout || '', stderr: res.stderr || '', json };
}

test('attest writes an attestation and signs it with a PQ key', { skip: havePqc ? false : 'no native ML-DSA' }, (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-attest-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ml-dsa-65');
  const keyPath = path.join(dir, 'sign.pem');
  const pubPath = path.join(dir, 'verify.pem');
  const outPath = path.join(dir, 'attestation.md');
  fs.writeFileSync(keyPath, privateKey.export({ format: 'pem', type: 'pkcs8' }).toString());
  fs.writeFileSync(pubPath, publicKey.export({ format: 'pem', type: 'spki' }).toString());

  const made = cli(['--attest', '--sign-key', keyPath, '--out', outPath, '--json']);
  assert.ok(made.json, made.stderr);
  assert.equal(made.status, 0);
  assert.equal(made.json.attestation.family, 'ML-DSA');
  assert.ok(fs.existsSync(outPath));
  const text = fs.readFileSync(outPath, 'utf8');
  assert.match(text, /inventory\.runtime\.nodeString: /);
  assert.doesNotMatch(text, /BEGIN PRIVATE KEY|PRIVATE/);

  const verified = cli(['--verify', outPath, '--signature', made.json.attestation.signatureB64, '--public-key', pubPath, '--json']);
  assert.equal(verified.json.attestation.ok, true);

  // The CBOM of a scan that found no container file reports the runtime Node as "unknown", so a fact
  // the runtime does know is a mismatch -- the fit says so instead of agreeing by silence.
  const consistency = a.checkConsistency(text);
  assert.equal(consistency.shared, consistency.mismatched.length + consistency.matched);

  const viaCli = cli(['--consistency', outPath, '--json']);
  assert.equal(viaCli.json.attestation.mode, 'consistency');

  fs.appendFileSync(outPath, '\nposture.key-exchange: forged\n');
  const forged = cli(['--verify', outPath, '--signature', made.json.attestation.signatureB64, '--public-key', pubPath, '--json']);
  assert.equal(forged.status, 1);
  assert.equal(forged.json.attestation.ok, false);
});

test('a classical signing key is refused instead of producing a forgeable attestation', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-attest-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const keyPath = path.join(dir, 'ec.pem');
  fs.writeFileSync(keyPath, ec.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString());
  const res = cli(['--attest', '--sign-key', keyPath, '--out', path.join(dir, 'a.md'), '--json']);
  assert.equal(res.status, 1);
  assert.match(res.json.error, /sign_key_not_pqc/);
  assert.equal(fs.existsSync(path.join(dir, 'a.md')), false);
});

test('attestation options and measurement options cannot be mixed silently', () => {
  const res = cli(['--runtime', '--attest', '--sign-key', 'k', '--out', 'o', '--json']);
  assert.equal(res.json.status, 'error');
  assert.match(res.json.error, /cannot be combined/);
  assert.match(cli(['--sign-key', 'k', '--json']).json.error, /require --attest or --verify/);
  assert.match(cli(['--attest', '--json']).json.error, /requires --sign-key and --out/);
  assert.match(cli(['--consistency', 'a.md', '--json']).json.error, /cannot be opened/);
});

test('--out never overwrites the key it signs with', { skip: havePqc ? false : 'no native ML-DSA' }, (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-attest-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const keyPath = path.join(dir, 'k.pem');
  fs.writeFileSync(keyPath, crypto.generateKeyPairSync('ml-dsa-65').privateKey.export({ format: 'pem', type: 'pkcs8' }).toString());
  const before = fs.readFileSync(keyPath, 'utf8');
  const res = cli(['--attest', '--sign-key', keyPath, '--out', keyPath, '--json']);
  assert.equal(res.status, 1);
  assert.match(res.json.error, /must not overwrite --sign-key/);
  assert.equal(fs.readFileSync(keyPath, 'utf8'), before);
});

test('an attestation-only run reports its unconfirmed classes as partial, not pass', { skip: havePqc ? false : 'no native ML-DSA' }, (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-attest-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const keyPath = path.join(dir, 'k.pem');
  fs.writeFileSync(keyPath, crypto.generateKeyPairSync('ml-dsa-65').privateKey.export({ format: 'pem', type: 'pkcs8' }).toString());
  const res = cli(['--attest', '--sign-key', keyPath, '--out', path.join(dir, 'a.md'), '--json']);
  assert.equal(res.json.status, 'partial');
  assert.equal(res.json.coverage.complete, false);
});
