'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { build, verify, digest, archive, version } = require('../scripts/release.cjs');

const commit = 'a'.repeat(40);
const opts = { skip: typeof crypto.decapsulate !== 'function' && 'Needs a native ML-DSA provider' };
function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-release-'));
  t.after(() => fs.rmSync(dir, { force: true, recursive: true }));
  fs.writeFileSync(path.join(dir, archive), 'fixture zip bytes');
  fs.writeFileSync(path.join(dir, 'release.tag'),
    'object ' + commit + '\ntype commit\ntag v' + version + '\ntagger example\n\nfixture');
  fs.writeFileSync(path.join(dir, 'tag-signing.pub'), 'test public key');
  const pin = build(dir, commit);
  return { dir, pin };
}

test('ML-DSA release verifies the exact file set, version and commit with an independent key pin', opts, t => {
  const {dir, pin} = fixture(t);
  assert.equal(verify(dir, commit, pin).archive, archive);
  assert.match(pin, /^[a-f0-9]{64}$/);
  assert.throws(() => verify(dir, '0'.repeat(40), pin));
  assert.throws(() => verify(dir, commit, '0'.repeat(64)));
  assert.throws(() => verify(dir, commit, undefined));
  assert.throws(() => build(dir, commit), /exist/i);
  assert.equal(fs.statSync(path.join(dir, 'SHA256SUMS.txt.sig')).size, 3309);
  const manifest = fs.readFileSync(path.join(dir, 'SHA256SUMS.txt'));
  const sig = fs.readFileSync(path.join(dir, 'SHA256SUMS.txt.sig'));
  const pub = fs.readFileSync(path.join(dir, 'release-key.pem'));
  assert.equal(crypto.verify(null, manifest, {key:pub,context:Buffer.from('wrong')}, sig), false);
  assert.ok(crypto.verify(null, manifest, {key:pub,context:Buffer.from('node-pg-defense-release-signing-v1')}, sig));
  assert.equal(digest(pub), pin);
});

test('missing or changed release files are rejected', opts, t => {
  const {dir, pin} = fixture(t);
  for (const filename of [archive, 'release.tag', 'tag-signing.pub', 'RELEASE.json',
                          'SHA256SUMS.txt', 'SHA256SUMS.txt.sig', 'release-key.pem']) {
    const file = path.join(dir, filename);
    const bytes = fs.readFileSync(file);
    fs.unlinkSync(file);
    assert.throws(() => verify(dir, commit, pin), undefined, filename);
    const bad = Buffer.from(bytes);
    bad[0] ^= 1;
    fs.writeFileSync(file, bad);
    assert.throws(() => verify(dir, commit, pin), undefined, filename);
    fs.writeFileSync(file, bytes);
  }
  assert.equal(verify(dir, commit, pin).commit, commit);
});

test('a complete second signing run cannot replace the trusted key', opts, t => {
  const first = fixture(t);
  const second = fixture(t);
  assert.notEqual(first.pin, second.pin);
  assert.throws(() => verify(second.dir, commit, first.pin), /public key/);
});

test('a read is tried five times, and only the answer of the try that worked is used', () => {
  const script = fs.readFileSync(path.join(__dirname, '../scripts/release-workflow.sh'), 'utf8').replaceAll('\r', '');
  const [read] = /^try_read\(\) \{\n[^]*?\n\}\n/m.exec(script);
  const shell = process.platform === 'win32' ? 'C:\\Program Files\\Git\\bin\\bash.exe' : 'bash';
  const run = (ready) => spawnSync(shell, ['-c', `set -euo pipefail
${read}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tries=0
ask() { tries=$((tries + 1)); if [ "$tries" -lt ${ready} ]; then echo refused; return 22; fi; printf '%s at %s' "$1" "$tries"; }
sleep() { printf 'wait %s\\n' "$1" >&2; }
try_read ask 'two words'`], { encoding: 'utf8' });
  const waits = result => result.stderr.split('\n').filter(line => line.startsWith('wait')).join();
  const late = run(3);
  assert.equal(late.status, 0, late.stderr);
  assert.equal(late.stdout, 'two words at 3');
  assert.equal(waits(late), 'wait 5,wait 15');
  const never = run(1000);
  assert.equal(never.status, 1);
  assert.equal(never.stdout, '');
  assert.equal(waits(never), 'wait 5,wait 15,wait 60,wait 120');
});
