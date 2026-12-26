'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile, spawnSync } = require('node:child_process');
const { requirePqSignatureApi } = require('../lib/pqc-kit.cjs');
const { signAdmissionReceipt, signEvidenceReceipt } = require('../lib/evidence-receipt.cjs');
const { verifyEvidence } = require('../scripts/verify-evidence.cjs');
const { HANG_STOP_MS } = require('./linear-time.test.cjs');

const supported = (() => {
  try { requirePqSignatureApi(); return true; }
  catch (error) { if (error.code !== 'PQC_UNSUPPORTED_RUNTIME') throw error; return false; }
})();
const native = supported ? test : test.skip;
const script = path.join(__dirname, '../scripts/accept-evidence.cjs');
const json = obj => Buffer.from(JSON.stringify(obj));
const hash = input => crypto.createHash('sha256').update(input).digest('hex');
const artifact = Buffer.from('independent test artifact\n');
const claim = { claimId: 'control:01:fixture', artifactSha256: hash(artifact) };
const receipt = {
  schema: 'node-pg-defense/evidence-receipt/v1',
  subject: { scanSha256: hash('scan'), coverageSha256: hash('scope'), contextSha256: hash('context') },
  claims: [claim],
};
const expiry = () => new Date(Date.now() + 3600000).toISOString();

function directory(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-admission-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function invoke(args, preload = []) {
  const result = spawnSync(process.execPath, [...preload, script, ...args], { encoding: 'utf8', timeout: HANG_STOP_MS });
  assert.ifError(result.error);
  if (result.status !== 0) assert.equal(result.stdout, '');
  return result;
}

function success(result) {
  assert.equal(result.status, 0, result.stderr);
  const record = JSON.parse(result.stdout);
  assert.equal(record.schema, 'node-pg-defense/evidence-admission/v1');
  if (record.command !== 'accept') assert.equal(Object.hasOwn(record, 'admitted'), false);
  return record;
}

function fixture(t) {
  const dir = directory(t);
  const state = path.join(dir, 'review.db');
  const artifactDir = path.join(dir, 'artifacts');
  fs.mkdirSync(artifactDir);
  const artifactFile = path.join(artifactDir, claim.artifactSha256 + '.bin');
  fs.writeFileSync(artifactFile, artifact);
  const policyFile = path.join(dir, 'reviewer.json');
  const receiptFile = path.join(dir, 'submitted.json');
  const issuerSpkiFile = path.join(dir, 'key.der');
  const files = { policyFile, receiptFile, artifactDir, issuerSpkiFile };
  const args = (cmd, ...rest) => [cmd, '--state', state, ...rest];
  const run = (...params) => invoke(args(...params));
  const ok = (...params) => success(run(...params));
  const trust = (pin, ...more) => ['trust', '--spki-sha256', pin, '--valid-until', expiry(), ...more];
  const issue = (ttl = '600') => ['issue', '--policy', policyFile, '--ttl-seconds', ttl];
  const accept = req => ['accept', '--challenge', req.challenge, '--receipt', receiptFile,
    '--issuer-spki', issuerSpkiFile, '--artifacts', artifactDir];
  const status = req => ok('status', '--challenge', req.challenge);
  function issuer() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-65');
    const der = publicKey.export({ format: 'der', type: 'spki' });
    const pin = hash(der);
    const policy = { ...receipt, schema: 'node-pg-defense/evidence-policy/v2',
      issuer: { algorithm: 'ML-DSA-65', spkiSha256: pin } };
    fs.writeFileSync(issuerSpkiFile, der);
    fs.writeFileSync(policyFile, json(policy));
    return { privateKey, pin, policy, der };
  }
  const key = issuer();
  function submit(envelope) { fs.writeFileSync(receiptFile, json(envelope)); }
  async function sign(req, body = receipt, signer = key.privateKey) {
    const envelope = await signAdmissionReceipt(json(body), signer, req);
    submit(envelope);
    return envelope;
  }
  ok('init');
  function start() {
    ok(...trust(key.pin));
    return ok(...issue());
  }
  return { dir, state, args, ok, run, trust, issue, accept, status, files, artifactFile,
    issuer, ...key, submit, sign, start };
}

test('help is side-effect free, invalid arguments fail before creating state and old runtimes stop', t => {
  const state = path.join(directory(t), 'never.db');
  assert.match(invoke(['--help']).stdout, /admitted=true/);
  for (const args of [
    ['bogus'], ['init', '--state', state], ['init', '--extra', 'x'], ['issue', '--ttl-seconds', '1'],
    ['accept', '--challenge', 'x'], ['revoke', '--spki-sha256', 'A'.repeat(64)],
  ]) {
    const r = invoke([...args, '--state', state]);
    assert.equal(r.status, 1);
    assert.ok(!r.stderr.includes(state));
  }
  if (!supported) {
    const r = invoke(['init', '--state', state]);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /ML-DSA-65 unavailable/);
  }
  assert.ok(!fs.existsSync(state));
});

native('init is exclusive and does not adopt missing, corrupt, shared or unrelated state', t => {
  const f = fixture(t);
  assert.equal(f.run('init').status, 1);
  const missing = path.join(f.dir, 'missing');
  assert.equal(invoke(['status', '--state', missing]).status, 1);
  assert.equal(fs.existsSync(missing), false);
  for (const name of [':memory:', 'file:database', f.dir]) {
    assert.equal(invoke(['status', '--state', name]).status, 1);
  }
  const link = path.join(f.dir, 'other.db');
  fs.linkSync(f.state, link);
  assert.equal(f.run('status').status, 1);
  fs.unlinkSync(link);
  if (process.platform !== 'win32') {
    fs.chmodSync(f.state, 0o644);
    assert.equal(f.run('status').status, 1);
    fs.chmodSync(f.state, 0o600);
    fs.chmodSync(f.dir, 0o755);
    assert.equal(f.run('status').status, 1);
    fs.chmodSync(f.dir, 0o700);
  }
  assert.deepEqual(f.ok('status').history, []);
  const { DatabaseSync } = require('node:sqlite');
  const unrelated = new DatabaseSync(missing);
  unrelated.exec('CREATE TABLE unrelated(x)');
  unrelated.close();
  fs.chmodSync(missing, 0o600);
  assert.equal(invoke(['status', '--state', missing]).status, 1);
  fs.writeFileSync(f.state, 'invalid');
  assert.equal(f.run('status').status, 1);
  assert.equal(f.run('init').status, 1);
});

native('only the enrolled issuer, future UTC expiry and bounded lifetime can issue for an exact v2 policy', t => {
  const f = fixture(t);
  assert.equal(f.run(...f.issue()).status, 2);
  for (const until of ['2001-01-01T00:00:00Z', '2100-02-29T00:00:00Z', '2100-12-01', 'bad']) {
    assert.equal(f.run('trust', '--spki-sha256', f.pin, '--valid-until', until).status, 2);
  }
  f.ok(...f.trust(f.pin));
  for (const ttl of ['0', '-1', '01', '0.5', '1e2', '86401', '86400']) {
    assert.equal(f.run(...f.issue(ttl)).status, 2);
  }
  const request = f.ok(...f.issue());
  assert.match(request.challenge, /^[0-9a-f]{64}$/);
  assert.equal(request.policySha256, hash(json(f.policy)));
  assert.equal(request.spkiSha256, f.pin);
  assert.equal(f.status(request).status, 'pending');
  fs.writeFileSync(f.files.policyFile, json({ ...f.policy, issuer: { ...f.policy.issuer, spkiSha256: hash('other') } }));
  assert.equal(f.run(...f.issue()).status, 2);
  fs.writeFileSync(f.files.policyFile, json({ ...receipt, schema: 'node-pg-defense/evidence-policy/v1' }));
  assert.equal(f.run(...f.issue()).status, 1);
});

native('one use survives restarts, policy path changes and re-signing; the signature is standard DSSE PAE', async t => {
  const f = fixture(t);
  const req = f.start();
  const envelope = await f.sign(req);
  const type = 'application/vnd.node-pg-defense.evidence-receipt.v2+json';
  assert.equal(envelope.payloadType, type);
  const payload = Buffer.from(envelope.payload, 'base64');
  assert.deepEqual(JSON.parse(payload), { ...receipt, schema: 'node-pg-defense/evidence-receipt/v2',
    challenge: req.challenge, policySha256: req.policySha256 });
  const pae = Buffer.concat([Buffer.from(`DSSEv1 ${type.length} ${type} ${payload.length} `), payload]);
  assert.ok(crypto.verify(null, pae, crypto.createPublicKey(f.privateKey), Buffer.from(envelope.signatures[0].sig, 'base64')));
  assert.throws(() => verifyEvidence(f.files), /profile/);
  fs.writeFileSync(f.files.policyFile, 'changed since issue');
  const result = f.ok(...f.accept(req));
  assert.equal(result.admitted, true);
  assert.equal(result.checkedClaims, 1);
  assert.equal(result.receiptSha256, hash(payload));
  assert.equal(result.policySha256, hash(json(f.policy)));
  assert.equal(f.run(...f.accept(req)).status, 2);
  await f.sign(req);
  assert.equal(f.run(...f.accept(req)).status, 2);
  const old = f.status(req);
  assert.equal(old.status, 'consumed');
  assert.equal(old.consumedAt, result.admittedAt);
  assert.equal(old.receiptSha256, result.receiptSha256);
  f.ok('revoke', '--spki-sha256', f.pin);
  assert.equal(f.status(req).status, 'consumed');
});

native('a valid signature for another challenge, policy, signer, or receipt profile cannot cross over', async t => {
  const f = fixture(t);
  const req = f.start();
  const another = f.ok(...f.issue());
  assert.notEqual(req.challenge, another.challenge);
  await assert.rejects(f.sign({ ...req, challenge: 'bad' }), /invalid admission/);
  await assert.rejects(f.sign({ challenge: req.challenge }), /invalid admission/);
  f.submit(await signEvidenceReceipt(json(receipt), f.privateKey));
  assert.equal(f.run(...f.accept(req)).status, 1);
  await f.sign(another);
  assert.equal(f.run(...f.accept(req)).status, 2);
  await f.sign({ ...req, policySha256: hash('alternate policy') });
  assert.equal(f.run(...f.accept(req)).status, 2);
  await f.sign(req, receipt, crypto.generateKeyPairSync('ml-dsa-65').privateKey);
  assert.equal(f.run(...f.accept(req)).status, 2);
  const envelope = await f.sign(req);
  const valid = envelope.signatures[0].sig;
  envelope.signatures[0].sig = (valid[0] === 'A' ? 'B' : 'A') + valid.slice(1);
  f.submit(envelope);
  assert.equal(f.run(...f.accept(req)).status, 2);
  assert.equal(f.run(...f.accept({ challenge: hash('unknown') })).status, 2);
  assert.equal(f.status(req).status, 'pending');
  await f.sign(req);
  assert.equal(f.ok(...f.accept(req)).admitted, true);
});

native('missing claims, extras, wrong subjects and changed artifacts do not consume a request', async t => {
  const f = fixture(t);
  const req = f.start();
  for (const body of [
    { ...receipt, claims: [] }, { ...receipt, claims: [claim, { ...claim, claimId: 'control:02:extra' }] },
    { ...receipt, subject: { ...receipt.subject, contextSha256: hash('different') } },
    { ...receipt, claims: [{ ...claim, artifactSha256: hash('wrong') }] },
  ]) {
    await f.sign(req, body);
    assert.equal(f.run(...f.accept(req)).status, 2);
  }
  await f.sign(req);
  fs.writeFileSync(f.artifactFile, 'changed');
  assert.equal(f.run(...f.accept(req)).status, 2);
  assert.equal(f.status(req).status, 'pending');
  fs.writeFileSync(f.artifactFile, artifact);
  assert.equal(f.ok(...f.accept(req)).admitted, true);
});

native('rotation requires the exact predecessor; retirement and revocation survive new enrollment', async t => {
  const f = fixture(t);
  const first = f.start();
  await f.sign(first);
  const next = f.issuer();
  assert.equal(f.run(...f.trust(next.pin)).status, 2);
  assert.equal(f.run(...f.trust(next.pin, '--replaces', hash('wrong'))).status, 2);
  assert.equal(f.run('revoke', '--spki-sha256', next.pin).status, 2);
  const before = f.ok('status');
  assert.equal(before.currentIssuer.spkiSha256, f.pin);
  assert.deepEqual(before.history.filter(key => key.state === 'current').map(key => key.spkiSha256), [f.pin]);
  assert.equal(f.ok(...f.trust(next.pin, '--replaces', f.pin)).retired, f.pin);
  const after = f.ok('status');
  assert.equal(after.currentIssuer.spkiSha256, next.pin);
  assert.deepEqual(after.history.filter(key => key.state === 'current').map(key => key.spkiSha256), [next.pin]);
  fs.writeFileSync(f.files.issuerSpkiFile, f.der);
  assert.equal(f.run(...f.accept(first)).status, 2);
  assert.equal(f.status(first).status, 'retired');
  assert.equal(f.run(...f.trust(f.pin, '--replaces', next.pin)).status, 2);
  fs.writeFileSync(f.files.issuerSpkiFile, next.der);
  const second = f.ok(...f.issue());
  await f.sign(second, receipt, next.privateKey);
  f.ok('revoke', '--spki-sha256', next.pin);
  assert.equal(f.status(second).status, 'revoked');
  assert.equal(f.run(...f.accept(second)).status, 2);
  assert.equal(f.run(...f.trust(next.pin)).status, 2);
  assert.equal(f.run(...f.trust(f.pin)).status, 2);
  assert.deepEqual(f.ok('status').history.map(row => row.state), ['retired', 'revoked']);
  assert.equal(f.ok('status').currentIssuer, null);
  assert.equal(f.ok(...f.trust(hash('third'))).trusted, hash('third'));
});

native('two separate accept processes produce exactly one durable success', async t => {
  const f = fixture(t);
  const req = f.start();
  await f.sign(req);
  const args = [script, ...f.args(...f.accept(req))];
  const contender = () => new Promise(resolve => {
    execFile(process.execPath, args, { timeout: HANG_STOP_MS }, (error, stdout, stderr) =>
      resolve({ status: error?.code ?? 0, stdout, stderr }));
  });
  const results = await Promise.all([contender(), contender()]);
  assert.deepEqual(results.map(r => r.status).sort(), [0, 2], JSON.stringify(results));
  assert.equal(success(results.find(r => r.status === 0)).admitted, true);
  assert.equal(results.find(r => r.status === 2).stdout, '');
  assert.equal(f.status(req).status, 'consumed');
});

// A test-only child preload exercises the interval between successful native
// verification and the write lock. There is no clock or trust override flag.
function afterVerify(f, req, operation) {
  const file = path.join(f.dir, 'during-check.cjs');
  fs.writeFileSync(file, `
    const crypto = require('node:crypto');
    const verify = crypto.verify;
    crypto.verify = function (...args) {
      const verified = verify.apply(this, args);
      if (verified) { ${operation} }
      return verified;
    };
  `);
  return invoke(f.args(...f.accept(req)), ['--require', file]);
}

native('expiry is exclusive at commit, and a clock behind the last write blocks admission', async t => {
  const f = fixture(t);
  const req = f.start();
  await f.sign(req);
  const end = Date.parse(req.expiresAt);
  const r = afterVerify(f, req, `Date.now = () => ${end};`);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /no longer pending/);
  const clock = path.join(f.dir, 'clock.cjs');
  fs.writeFileSync(clock, `Date.now = () => ${end};`);
  const atExpiry = invoke(f.args('status', '--challenge', req.challenge), ['--require', clock]);
  assert.equal(success(atExpiry).status, 'expired');
  fs.writeFileSync(clock, 'Date.now = () => 1;');
  const rollback = invoke(f.args(...f.accept(req)), ['--require', clock]);
  assert.equal(rollback.status, 2);
  assert.match(rollback.stderr, /clock/);
  assert.equal(f.status(req).consumedAt, null);
});

native('revocation committed during file checks wins before admission', async t => {
  const f = fixture(t);
  const req = f.start();
  await f.sign(req);
  const revoke = [script, ...f.args('revoke', '--spki-sha256', f.pin)];
  const r = afterVerify(f, req,
    `require('node:child_process').execFileSync(process.execPath, ${JSON.stringify(revoke)}, { timeout: ${HANG_STOP_MS} });`);
  assert.equal(r.status, 2);
  assert.equal(f.status(req).status, 'revoked');
  assert.equal(f.status(req).consumedAt, null);
});

native('a changed stored policy cannot substitute for the request', async t => {
  const f = fixture(t);
  const req = f.start();
  await f.sign(req);
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(f.state);
  db.prepare('UPDATE requests SET policy=? WHERE challenge=?').run(Buffer.from('changed'), req.challenge);
  db.close();
  const r = f.run(...f.accept(req));
  assert.equal(r.status, 2);
  assert.match(r.stderr, /policy mismatch/);
  assert.equal(f.status(req).consumedAt, null);
});
