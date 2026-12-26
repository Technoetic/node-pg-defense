#!/usr/bin/env node
'use strict';

// Distribution tooling, independent of the local PQC runtime demonstration.
// Verification never chooses a trust anchor from the downloaded files.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { version } = require('../package.json');
const repo = 'Technoetic/node-pg-defense';
const workflow = repo + '/.github/workflows/release.yml';
const archive = 'node-pg-defense-v' + version + '.zip';
const context = Buffer.from('node-pg-defense-release-signing-v1');
const keyFile = 'release-key.pem';
const sumsFile = 'SHA256SUMS.txt';
const signatureFile = sumsFile + '.sig';
const digest = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const files = [archive, 'RELEASE.json', 'release.tag', 'tag-signing.pub', keyFile];

function read(dir, name, limit = 16384) {
  const filename = path.join(dir, name);
  const check = stat => {
    if (!stat.isFile() || !stat.size || stat.size > limit) throw Error('Invalid release file: ' + name);
  };
  check(fs.lstatSync(filename));
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    check(fs.fstatSync(fd));
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function metadata(commit) {
  if (!/^[a-f0-9]{40}$/.test(commit) || !/^\d+\.\d+\.\d+$/.test(version)) {
    throw Error('Expected a full Git commit and a stable package version');
  }
  return Buffer.from(JSON.stringify({
    repository: repo, version, commit, archive, algorithm: 'ML-DSA-65', context: context.toString(),
  }, null, 2) + '\n');
}

function manifest(dir) {
  // Never use filenames supplied by an unverified digest list.
  return Buffer.from(files.map(name =>
    digest(read(dir, name, name === archive ? 128 * 1024 * 1024 : 16384)) + '  ' + name + '\n'
  ).join(''));
}

function build(dir, commit) {
  const put = (name, data) => fs.writeFileSync(path.join(dir, name), data, {flag:'wx'});
  const meta = metadata(commit);
  const tag = read(dir, 'release.tag').toString();
  if (!tag.startsWith('object ' + commit + '\ntype commit\ntag v' + version + '\n')) {
    throw Error('Tag does not match package version and commit');
  }
  put('RELEASE.json', meta);
  // No private key import, export or persistence. A new pair belongs to one build.
  const {privateKey, publicKey} = crypto.generateKeyPairSync('ml-dsa-65');
  const pem = publicKey.export({format:'pem',type:'spki'});
  put(keyFile, pem);
  const sums = manifest(dir);
  put(sumsFile, sums);
  put(signatureFile, crypto.sign(null, sums, {key:privateKey, context}));
  return digest(pem);
}

function verify(dir, commit, pin) {
  const expected = metadata(commit);
  const pub = read(dir, keyFile);
  if (!/^[0-9a-f]{64}$/.test(pin) || digest(pub) !== pin) throw Error('Untrusted release public key');
  const key = crypto.createPublicKey(pub);
  const sig = read(dir, signatureFile);
  const sums = read(dir, sumsFile);
  if (key.asymmetricKeyType !== 'ml-dsa-65' || sig.length !== 3309 ||
      !crypto.verify(null, sums, {key, context}, sig)) throw Error('Invalid ML-DSA-65 signature');
  if (!manifest(dir).equals(sums)) throw Error('Release checksum mismatch');
  if (!read(dir, 'RELEASE.json').equals(expected)) throw Error('Release metadata mismatch');
  return { verified: true, archive, version, commit, keySha256: pin };
}

function attestKey(dir, commit) {
  const filename = path.join(dir, keyFile);
  const pin = digest(read(dir, keyFile));
  const result = spawnSync('gh', [
    'attestation', 'verify', filename, '--repo', repo, '--signer-workflow', workflow,
    '--source-ref', 'refs/heads/main', '--source-digest', commit, '--deny-self-hosted-runners',
  ], {stdio:'inherit', shell:false});
  if (result.status !== 0) throw Error('GitHub key provenance was not verified');
  return pin;
}

function main(args) {
  const [mode, folder, commit, providedPin] = args;
  if (!folder || !commit || !['build','verify'].includes(mode) ||
      args.length > (mode === 'build' ? 3 : 4)) {
    throw Error('Usage: node scripts/release.cjs verify DIRECTORY COMMIT [TRUSTED_KEY_SHA256]');
  }
  metadata(commit);
  const dir = path.resolve(folder);
  const pin = mode === 'build' ? build(dir, commit) : (providedPin ?? attestKey(dir, commit));
  console.log(JSON.stringify(verify(dir, commit, pin)));
}

if (require.main === module) {
  try { main(process.argv.slice(2)); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
module.exports = { archive, version, digest, build, verify };
