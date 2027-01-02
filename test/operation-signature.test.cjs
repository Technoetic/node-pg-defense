'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');
const replay = fs.readFileSync(path.resolve(__dirname, '../docs/examples/shield-replay.json'));
const asOf = now => new Date(now).toISOString().replace(/\.\d{3}Z$/, 'Z');
const observations = now => Buffer.from(JSON.stringify({ schema: 'node-pg-defense/operations/v1', asOf: asOf(now) }));
const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 30000, windowsHide: true });
const [major, minor] = process.versions.node.split('.').map(Number);
const supported = major > 24 || (major === 24 && minor >= 8);
const pq = (name, fn) => test(name, { skip: !supported }, fn);
const lib = () => require('../lib/operation-signature.cjs');
const audience = 'demo-ci-never-echo';
const keys = () => crypto.generateKeyPairSync('ml-dsa-65');
const authFailed = { code: 'EVIDENCE_AUTH_FAILED' };

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-private-operation-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const [evidence, trust, signature] = ['evidence', 'trust', 'signature'].map(f => path.join(dir, f + '.json'));
  const signed = ['--trust', trust, '--signature', signature];
  fs.writeFileSync(evidence, replay);
  fs.writeFileSync(trust, '{}');
  fs.writeFileSync(signature, '{}');
  return { dir, evidence, trust, signature, signed };
}

test('signed operations never fall back to unsigned review with absent or malformed inputs', t => {
  const { evidence, trust, signature, signed } = fixture(t);
  for (const args of [['--trust', trust], ['--signature', signature], [...signed, '--trust', trust], signed]) {
    const r = run('shield-replay', '--evidence', evidence, '--json', ...args);
    assert.equal(r.status, 1);
    assert.equal(r.stdout, '');
    const code = JSON.parse(r.stderr).errorCode;
    assert.equal(code, args !== signed ? 'INVALID_OPTIONS' : supported ? 'EVIDENCE_AUTH_FAILED' : 'PQC_UNSUPPORTED_RUNTIME');
    assert.doesNotMatch(r.stderr, /npd-private-operation-/);
  }
  assert.equal(run('check', '--project', os.tmpdir(), ...signed).status, 1);
});

pq('the CLI checks a detached signature before reporting, retaining strict decisions and no identifiers', async t => {
  const { createOperationRequest, signOperationEvidence } = lib();
  const { publicKey, privateKey } = keys();
  const { evidence, trust, signature, signed } = fixture(t);
  const withMiss = JSON.parse(replay);
  withMiss.events.at(-1).label = 'unwanted';
  for (const [cmd, bytes, status] of [
    ['readiness', observations(Date.now()), 3],
    ['shield-replay', replay, 0],
    ['shield-replay', Buffer.from(JSON.stringify(withMiss)), 4],
  ]) {
    const request = createOperationRequest(cmd, publicKey, { audience });
    const envelope = await signOperationEvidence(bytes, privateKey, request);
    fs.writeFileSync(evidence, bytes);
    fs.writeFileSync(trust, JSON.stringify(request));
    fs.writeFileSync(signature, JSON.stringify(envelope));
    const args = [cmd, '--evidence', evidence, '--strict'];
    const r = run(...args, '--json', ...signed);
    assert.equal(r.status, status, r.stderr);
    const { authentication, ...report } = JSON.parse(r.stdout);
    assert.deepEqual(authentication, { algorithm: 'ML-DSA-65', verified: true,
      freshness: cmd === 'readiness' ? 'request-and-as-of' : 'request-only' });
    assert.deepEqual(report, JSON.parse(run(...args, '--json').stdout));
    assert.match(run(...args, ...signed).stdout, /ML-DSA-65/);
    for (const item of [audience, request.challenge, request.issuerSpki, envelope.payload, 'npd-private-operation-']) {
      assert.equal((r.stdout + r.stderr).includes(item), false);
    }
    assert.deepEqual(fs.readFileSync(evidence), bytes);
    fs.appendFileSync(evidence, '\n');
    const changed = run(...args, ...signed, '--json');
    assert.equal(changed.status, 1);
    assert.equal(changed.stdout, '');
    assert.equal(JSON.parse(changed.stderr).errorCode, 'EVIDENCE_AUTH_FAILED');
  }
});

pq('a fresh request binds issuer, audience, command, age policy and a random challenge', async () => {
  const { createOperationRequest, signOperationEvidence, verifyOperationEvidence } = lib();
  const { publicKey, privateKey } = keys();
  const other = keys();
  const req = createOperationRequest('shield-replay', publicKey, { audience });
  const next = createOperationRequest('shield-replay', publicKey, { audience });
  const sig = await signOperationEvidence(replay, privateKey, req);
  assert.match(req.challenge, /^[0-9a-f]{64}$/);
  assert.notEqual(req.challenge, next.challenge);
  const verify = (r, env = sig) => verifyOperationEvidence('shield-replay', replay, env, r);
  assert.equal(verify(JSON.parse(JSON.stringify(req))).authentication.verified, true);
  // This is a repeatable verifier. Issuing a new request invalidates a previous submission.
  assert.equal(verify(Object.fromEntries(Object.entries(req).reverse())).authentication.verified, true);
  for (const change of [
    { challenge: next.challenge }, { audience: 'another-context' }, { command: 'readiness' },
    { ttlSeconds: req.ttlSeconds + 1 }, { issuedAt: req.issuedAt - 1 }, { maxAgeSeconds: 300 },
    { issuerSpki: createOperationRequest('shield-replay', other.publicKey, { audience }).issuerSpki },
    { extra: 'invalid' }, { schema: 'untrusted/v1' },
  ]) assert.throws(() => verify({ ...req, ...change }), authFailed);
  assert.throws(() => verifyOperationEvidence('readiness', replay, sig, req), authFailed);
  await assert.rejects(signOperationEvidence(replay, other.privateKey, req), authFailed);
  await assert.rejects(signOperationEvidence(replay, publicKey, req), authFailed);
  await assert.rejects(signOperationEvidence(observations(Date.now()), privateKey, req));
  for (const alg of ['ed25519', 'ml-dsa-44']) {
    const unrelated = crypto.generateKeyPairSync(alg);
    assert.throws(() => createOperationRequest('shield-replay', unrelated.publicKey, { audience }), authFailed);
    await assert.rejects(signOperationEvidence(replay, unrelated.privateKey, req), authFailed);
  }
  const outsider = createOperationRequest('shield-replay', other.publicKey, { audience });
  const outsiderSig = await signOperationEvidence(replay, other.privateKey, outsider);
  assert.throws(() => verify(req, outsiderSig), authFailed);
});

pq('signed replay accepts only the intended DSSE profile and strict inputs', async () => {
  const { createOperationRequest, signOperationEvidence, verifyOperationEvidence } = lib();
  const { privateKey, publicKey } = keys();
  const r = createOperationRequest('shield-replay', publicKey, { audience });
  const copy = Buffer.from(replay);
  const promise = signOperationEvidence(copy, privateKey, r);
  copy.fill(0);
  const env = await promise;
  const [entry] = env.signatures;
  const verify = obj => verifyOperationEvidence('shield-replay', replay, obj, r);
  assert.equal(verify(env).authentication.verified, true);
  const bad = Buffer.from(entry.sig, 'base64');
  bad[0] ^= 1;
  for (const diff of [
    { payloadType: 'application/vnd.node-pg-defense.evidence-receipt.v1+json' },
    { payload: env.payload + ' ' }, { payload: 'YWJj' }, { publicKey: r.issuerSpki },
    { signatures: [] }, { signatures: [entry, entry] }, { signatures: [{ ...entry, alg: 'none' }] },
    { signatures: [{ ...entry, sig: bad.toString('base64') }] },
    { signatures: [{ ...entry, sig: entry.sig.slice(0, -4) }] },
    { signatures: [{ ...entry, keyid: 'sha256:' + '0'.repeat(64) }] },
  ]) assert.throws(() => verify({ ...env, ...diff }), authFailed);
  const duplicate = Buffer.from(replay.toString().replace('"ttlMs"', '"ttlMs":1,"\\u0074tlMs"'));
  for (const input of [Buffer.alloc(0), Buffer.alloc(2097153), Buffer.from([0xc0,0xaf]), duplicate]) {
    await assert.rejects(signOperationEvidence(input, privateKey, r));
    assert.throws(() => verifyOperationEvidence('shield-replay', input, env, r), authFailed);
  }
});

pq('the verified bytes match an independently constructed DSSE pre-authentication encoding', async () => {
  const { createOperationRequest, signOperationEvidence, verifyOperationEvidence } = lib();
  const { privateKey, publicKey } = keys();
  const r = createOperationRequest('shield-replay', publicKey, { audience });
  const env = await signOperationEvidence(replay, privateKey, r);
  const type = 'application/vnd.node-pg-defense.operation-statement.v1+json';
  const digest = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
  const requestSha256 = digest(JSON.stringify([r.schema, 'shield-replay', audience, r.issuerSpki,
    r.challenge, r.issuedAt, r.ttlSeconds, null]));
  const body = JSON.stringify({ command: 'shield-replay', requestSha256, evidenceSha256: digest(replay) });
  assert.equal(env.payloadType, type);
  assert.equal(Buffer.from(env.payload, 'base64').toString(), body);
  const pae = Buffer.from(['DSSEv1', Buffer.byteLength(type), type, Buffer.byteLength(body), body].join(' '));
  assert.equal(crypto.verify(null, pae, publicKey, Buffer.from(env.signatures[0].sig, 'base64')), true);
  const signature = crypto.sign(null, pae, privateKey);
  const fromOtherSigner = { ...env, signatures: [{ sig: signature.toString('base64') }] };
  assert.equal(verifyOperationEvidence('shield-replay', replay, fromOtherSigner, r).authentication.verified, true);
});

pq('reviewer time is checked at verification and a new signature cannot refresh an old observation', async t => {
  const { createOperationRequest, signOperationEvidence, verifyOperationEvidence } = lib();
  const { publicKey, privateKey } = keys();
  const base = Date.parse('2026-12-31T18:00:00Z');
  let time = base;
  t.mock.method(Date, 'now', () => time);
  const req = createOperationRequest('readiness', publicKey, { audience, ttlSeconds: 60, maxAgeSeconds: 120 });
  const data = observations(base - 90000);
  const env = await signOperationEvidence(data, privateKey, req);
  const verify = () => verifyOperationEvidence('readiness', data, env, req);
  time = base - 1000;
  assert.throws(verify, authFailed);
  time = base + 30000;
  assert.equal(verify().authentication.freshness, 'request-and-as-of');
  time += 1000;
  assert.throws(verify, authFailed);
  const renewed = createOperationRequest('readiness', publicKey, { audience, maxAgeSeconds: 120 });
  await assert.rejects(signOperationEvidence(data, privateKey, renewed), authFailed);
  await assert.rejects(signOperationEvidence(observations(time + 1000), privateKey, renewed), authFailed);
  const fresh = observations(time);
  const signed = await signOperationEvidence(fresh, privateKey, req);
  time = base + 59000;
  assert.equal(verifyOperationEvidence('readiness', fresh, signed, req).authentication.verified, true);
  time += 1000;
  assert.throws(() => verifyOperationEvidence('readiness', fresh, signed, req), authFailed);
  await assert.rejects(signOperationEvidence(fresh, privateKey, req), authFailed);
});

pq('review request options are bounded and replay cannot imply a measurement time', () => {
  const { publicKey } = keys();
  const { createOperationRequest } = lib();
  for (const v of ['', 'a b', 'x'.repeat(65), {}, null]) {
    assert.throws(() => createOperationRequest('readiness', publicKey, { audience: v }));
  }
  for (const v of [-1, 0, 1.5, null, 604801, '3600']) {
    assert.throws(() => createOperationRequest('readiness', publicKey, { audience, ttlSeconds: v }));
    assert.throws(() => createOperationRequest('readiness', publicKey, { audience, maxAgeSeconds: v }));
  }
  assert.throws(() => createOperationRequest('apply', publicKey, { audience }));
  assert.throws(() => createOperationRequest('readiness', publicKey, { audience, ttlSeconds: 86401 }));
  assert.throws(() => createOperationRequest('shield-replay', publicKey, { audience, maxAgeSeconds: 1 }));
  assert.throws(() => createOperationRequest('shield-replay', publicKey, { audience, ttl: 100 }));
});

pq('CLI requires bounded, distinct JSON fields and does not leak invalid request data', async t => {
  const { publicKey, privateKey } = keys();
  const { createOperationRequest, signOperationEvidence } = lib();
  const { evidence, signature, trust, signed } = fixture(t);
  const r = createOperationRequest('shield-replay', publicKey, { audience });
  const envelope = await signOperationEvidence(replay, privateKey, r);
  const cmd = (...extra) => run('shield-replay', '--evidence', evidence, '--json', ...signed, ...extra);
  fs.writeFileSync(signature, JSON.stringify(envelope));
  fs.writeFileSync(trust, JSON.stringify(r));
  assert.equal(cmd('--help').status, 1);
  for (const [file, bytes] of [
    [trust, JSON.stringify(r).replace('{', '{"\\u0061udience":"never-log-me",')],
    [signature, JSON.stringify(envelope).replace('{', '{"payload":"never-log-me",')],
    [signature, Buffer.alloc(16385, 32)], [trust, Buffer.alloc(16385, 32)],
    [evidence, Buffer.alloc(2097153, 32)],
  ]) {
    const saved = fs.readFileSync(file);
    fs.writeFileSync(file, bytes);
    const result = cmd();
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.equal(JSON.parse(result.stderr).errorCode, 'INVALID_REPORT');
    assert.doesNotMatch(result.stderr, /never-log-me|npd-private-operation-|demo-ci-never-echo/);
    fs.writeFileSync(file, saved);
  }
});

pq('signed verification checks the same bytes it assesses without opening the evidence twice', async t => {
  const { publicKey, privateKey } = keys();
  const { createOperationRequest, signOperationEvidence, readSignedOperation } = lib();
  const { evidence, signature, trust } = fixture(t);
  const r = createOperationRequest('shield-replay', publicKey, { audience });
  const env = await signOperationEvidence(replay, privateKey, r);
  fs.writeFileSync(trust, JSON.stringify(r));
  fs.writeFileSync(signature, JSON.stringify(env));
  const open = fs.openSync;
  let reads = 0;
  t.mock.method(fs, 'openSync', (name, ...args) => {
    if (name === evidence) reads++;
    return open(name, ...args);
  });
  const result = readSignedOperation('shield-replay', evidence, signature, trust);
  assert.equal(result.authentication.verified, true);
  assert.equal(reads, 1);
});
