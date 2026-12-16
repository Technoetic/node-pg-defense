'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { assessControls } = require('../lib/controls.cjs');
const { inspectPqcSecurity, buildCbom } = require('../lib/pqc-scan.cjs');
const { scanProject } = require('../lib/workspace.cjs');
const { runHpkeMlKem1024Aes256Gcm } = require('../lib/hpke-kat.cjs');
const {
  verifyRevokedKeyLedger,
  compositeSignatureFamily,
  classifySshKex,
  probeSshKex,
} = require('../scripts/verify-pqc.cjs');

function controlIds(report, id) {
  return report.filter((c) => c.id === id);
}

function pqcControlsFor(text, file) {
  return inspectPqcSecurity(text, file).map((f) => f.control);
}

test('v0.16.0/v0.17.0/v0.18.0/v0.20.0: category 10 grows through controls 50–69', () => {
  const report = assessControls([]);
  assert.equal(report.length, 73);
  const cat10 = report.filter((c) => c.categoryId === 10);
  assert.equal(cat10.length, 31);
  assert.deepEqual(
    cat10.map((c) => c.id),
    ['39', '40', '41', '42', '43', '44', '45', '46', '47', '48', '49', '50', '51', '52', '53', '54', '55', '56', '57', '58', '59', '60', '61', '62', '63', '64', '65', '66', '67', '68', '69'],
  );
  for (const id of ['50', '51', '52', '53', '54', '55']) {
    const item = report.find((c) => c.id === id);
    assert.ok(item.action.length > 20 && item.verification.length > 20, id);
  }
  // Control 54 is external-evidence mode; the rest are review mode.
  assert.equal(report.find((c) => c.id === '54').mode, 'external');
  for (const id of ['50', '51', '52', '53', '55']) {
    assert.equal(report.find((c) => c.id === id).mode, 'review', id);
  }
});

test('control 50: CNSA 2.0 high-value boundary with a mid-tier algorithm is flagged', () => {
  const firing = assessControls([
    { path: 'policy.ts', text: "\nconst policy = { profile: 'cnsa2', sig: 'ml-dsa-65' };\n" },
  ]);
  assert.equal(controlIds(firing, '50')[0].evidence[0].line, 2);
  assert.equal(controlIds(firing, '50')[0].status, 'observed');
  // A top-tier marker on its own is compliant evidence, not a static finding in pqc-scan,
  // but the catalogue pattern records it so reviewers can confirm the boundary.
  const topTier = assessControls([
    { path: 'tls.ts', text: "\nconst groups = 'SecP384r1MLKEM1024';\n" },
  ]);
  assert.equal(controlIds(topTier, '50')[0].evidence.length, 1);
  // No high-value marker and no top-tier algorithm: no control 50 evidence.
  const plain = assessControls([{ path: 'tls.ts', text: "\nconst kem = 'ml-kem-768';\n" }]);
  assert.equal(controlIds(plain, '50')[0].evidence.length, 0);
  // pqc-scan: mid-tier + high-value on one line fires; top-tier alone stays quiet.
  assert.ok(pqcControlsFor("const policy = { profile: 'cnsa2', kem: 'ml-kem-768' };", 'policy.ts').includes('50'));
  assert.ok(!pqcControlsFor("const groups = 'SecP384r1MLKEM1024';", 'tls.ts').includes('50'));
});

test('control 51: composite ML-DSA OIDs classify as composite, never as pure ML-DSA', () => {
  for (const oid of [
    '1.3.6.1.5.5.7.6.37',
    '1.3.6.1.5.5.7.6.38',
    '1.3.6.1.5.5.7.6.39',
    '1.3.6.1.5.5.7.6.40',
    '1.3.6.1.5.5.7.6.41',
    '1.3.6.1.5.5.7.6.45',
    '1.3.6.1.5.5.7.6.48',
    '1.3.6.1.5.5.7.6.49',
    '1.3.6.1.5.5.7.6.51',
    '1.3.6.1.5.5.7.6.52',
  ]) {
    assert.equal(compositeSignatureFamily(oid), 'composite-ml-dsa', oid);
    assert.ok(pqcControlsFor(`const oid = '${oid}';`, 'cert.ts').includes('51'));
  }
  // Pure ML-DSA OIDs (.17–.19) stay pure; .20 is RFC 9909 SLH-DSA-SHA2-128s.
  assert.equal(compositeSignatureFamily('2.16.840.1.101.3.4.3.17'), 'ml-dsa');
  assert.equal(compositeSignatureFamily('2.16.840.1.101.3.4.3.18'), 'ml-dsa');
  assert.equal(compositeSignatureFamily('2.16.840.1.101.3.4.3.19'), 'ml-dsa');
  assert.equal(compositeSignatureFamily('2.16.840.1.101.3.4.3.20'), 'slh-dsa');
  assert.ok(!pqcControlsFor("const oid = '2.16.840.1.101.3.4.3.18';", 'cert.ts').includes('51'));
  // A COMPSIG-MLDSA label also fires control 51.
  assert.ok(pqcControlsFor("const alg = 'COMPSIG-MLDSA65-Ed25519';", 'cert.ts').includes('51'));
});

test('control 52: HPKE with DHKEM(X25519) only is flagged; ML-KEM KEMs stay quiet', () => {
  assert.ok(pqcControlsFor('const hpke = { kemId: 0x0020, aeadId: 0x0001 };', 'hpke.ts').includes('52'));
  assert.ok(pqcControlsFor('const hpke = { kemId: DHKEM(X25519) };', 'hpke.ts').includes('52'));
  assert.ok(!pqcControlsFor('const hpke = { kemId: 0x0041, aeadId: 0x0003, kdfId: 0x0001 };', 'hpke.ts').includes('52'));
  assert.ok(!pqcControlsFor('const hpke = { kemId: 0x0042, aeadId: 0x0002, kdfId: 0x0001 };', 'hpke.ts').includes('52'));
  // The catalogue pattern records HPKE identifier evidence for review.
  const report = assessControls([
    { path: 'hpke.ts', text: '\nconst hpke = { kemId: 0x0041, aeadId: 0x0003, kdfId: 0x0001 };\n' },
  ]);
  assert.equal(controlIds(report, '52')[0].evidence[0].line, 2);
});

test('control 53: classical-only SSH KEX is flagged in sshd_config and in JS', () => {
  assert.ok(
    pqcControlsFor('KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256', 'sshd_config').includes('53'),
  );
  assert.ok(
    pqcControlsFor('KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com', 'sshd_config').length === 0,
  );
  assert.ok(pqcControlsFor('WarnWeakCrypto no', 'sshd_config').includes('53'));
  assert.ok(!pqcControlsFor('WarnWeakCrypto yes', 'sshd_config').includes('53'));
  assert.ok(
    pqcControlsFor('KexAlgorithms diffie-hellman-group1-sha1,curve25519-sha256', 'sshd_config').includes('53'),
  );
  // A removal-only entry ("-diffie-hellman-group1-sha1") does not count as configured.
  assert.ok(
    !pqcControlsFor('KexAlgorithms -diffie-hellman-group1-sha1', 'sshd_config').includes('53'),
  );
  // ssh2-style kex lists inside JS/TS are checked too.
  assert.ok(
    pqcControlsFor("const ssh = { algorithms: { kex: ['curve25519-sha256'] } };", 'ssh.ts').includes('53'),
  );
  assert.ok(
    !pqcControlsFor("const ssh = { algorithms: { kex: ['mlkem768x25519-sha256'] } };", 'ssh.ts').includes('53'),
  );
  // ssh-mldsa44-ed25519 host-key markers are recorded by the catalogue pattern.
  const report = assessControls([
    { path: 'host.ts', text: "\nconst hostKey = 'ssh-mldsa44-ed25519';\n" },
  ]);
  assert.equal(controlIds(report, '53')[0].evidence.length, 1);
});

test('control 53: ssh -Q kex output is classified without touching the runtime verdict', () => {
  const modern = classifySshKex(
    'curve25519-sha256\ncurve25519-sha256@libssh.org\nmlkem768x25519-sha256\nsntrup761x25519-sha512@openssh.com\n',
  );
  assert.equal(modern.available, true);
  assert.equal(modern.hasMlKem768X25519, true);
  assert.equal(modern.hasSntrup761, true);
  assert.deepEqual(modern.pq, ['mlkem768x25519-sha256', 'sntrup761x25519-sha512@openssh.com']);
  const legacy = classifySshKex('curve25519-sha256\ndiffie-hellman-group14-sha256\n');
  assert.equal(legacy.hasMlKem768X25519, false);
  assert.deepEqual(legacy.pq, []);
  assert.deepEqual(classifySshKex('').pq, []);
  // The live probe only reports the environment; it never throws.
  const live = probeSshKex();
  assert.equal(typeof live.available, 'boolean');
  if (live.available) assert.ok(live.total > 0);
});

test('control 54: classical fallback is flagged only when actually permitted', () => {
  assert.ok(pqcControlsFor('const policy = { allowClassical: true };', 'kms.ts').includes('54'));
  assert.ok(pqcControlsFor('const policy = { classicalFallback: true };', 'kms.ts').includes('54'));
  assert.ok(pqcControlsFor('fallbackToClassical();', 'kms.ts').includes('54'));
  assert.ok(!pqcControlsFor('const policy = { allowClassical: false };', 'kms.ts').includes('54'));
  // A fallback marker that only appears inside a comment is not evidence.
  assert.ok(!pqcControlsFor('// const policy = { allowClassical: true };', 'kms.ts').includes('54'));
  const report = assessControls([
    { path: 'kms.ts', text: '\nconst policy = { allowClassical: true };\n' },
  ]);
  assert.equal(controlIds(report, '54')[0].status, 'external-evidence-required');
});

test('control 54: revoked-key ledger detects reuse after revocation', () => {
  const clean = verifyRevokedKeyLedger([
    { keyId: 'mlkem-1024-key-1', state: 'active' },
    { keyId: 'mlkem-1024-key-1', state: 'revoked' },
    { keyId: 'mlkem-1024-key-2', state: 'active' },
  ]);
  assert.equal(clean.ok, true);
  assert.equal(clean.revoked, 1);
  const reused = verifyRevokedKeyLedger([
    { keyId: 'mlkem-1024-key-1', state: 'active' },
    { keyId: 'mlkem-1024-key-1', state: 'revoked' },
    { keyId: 'mlkem-1024-key-1', state: 'use' },
  ]);
  assert.equal(reused.ok, false);
  assert.ok(reused.problems.includes('revoked-key-reused'));
  const twice = verifyRevokedKeyLedger([
    { keyId: 'mlkem-1024-key-1', state: 'revoked' },
    { keyId: 'mlkem-1024-key-1', state: 'revoked' },
  ]);
  assert.ok(twice.problems.includes('key-revoked-twice'));
  assert.deepEqual(verifyRevokedKeyLedger([{ keyId: 'mlkem-1024-key-1', state: 'bogus' }]).problems, [
    'unknown-state',
  ]);
});

test('control 55: SLH-DSA 192/256 parameter sets warn about signature size; 128s stays quiet', () => {
  const findings192 = inspectPqcSecurity("const alg = 'slh-dsa-sha2-192s';", 'sign.ts');
  assert.equal(findings192.filter((f) => f.control === '55').length, 1);
  assert.match(findings192.find((f) => f.control === '55').message, /16,?224 B/);
  const findings256 = inspectPqcSecurity("const alg = 'slh-dsa-sha2-256s';", 'sign.ts');
  assert.match(findings256.find((f) => f.control === '55').message, /29,?792 B/);
  assert.ok(!pqcControlsFor("const alg = 'slh-dsa-sha2-128s';", 'sign.ts').includes('55'));
  assert.ok(pqcControlsFor("const alg = 'slh-dsa-shake-256f';", 'sign.ts').includes('55'));
});

test('control 52: HPKE-ML-KEM-1024 + AES-256-GCM self-consistency suite passes', () => {
  const suite = runHpkeMlKem1024Aes256Gcm();
  assert.equal(suite.algorithm, 'HPKE-ML-KEM-1024');
  assert.equal(suite.total, 2);
  if (typeof crypto.encapsulate !== 'function') {
    assert.equal(suite.status, 'unsupported-runtime');
    assert.equal(suite.checked, 0);
    return;
  }
  assert.equal(suite.status, 'pass');
  assert.equal(suite.checked, 2);
  assert.equal(suite.passed, 2);
  assert.equal(suite.validPassed, 1);
  assert.equal(suite.negativeRejected, 1);
});

test('v0.16.0: CBOM standards baseline lists RFC 10042 alongside the earlier IETF finals', () => {
  const cbom = buildCbom([]);
  assert.ok(cbom.standardsBaseline.ietfFinal.includes('RFC 10042'));
  assert.ok(cbom.standardsBaseline.ietfFinal.includes('RFC 10024'));
  assert.ok(cbom.standardsBaseline.ietfFinal.includes('RFC 10073'));
});

test('v0.16.0: sshd_config is scanned and a classical-only KEX reaches the report', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v016-sshd-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'sshd-fixture', dependencies: { pg: '8' } }));
  fs.writeFileSync(path.join(dir, 'sshd_config'), 'KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n');
  const scanned = scanProject(dir);
  assert.ok(scanned.files.some((f) => f.path === 'sshd_config'), 'sshd_config admitted to scan');
  const findings = inspectPqcSecurity(
    scanned.files.find((f) => f.path === 'sshd_config').text,
    'sshd_config',
  );
  assert.ok(findings.some((f) => f.control === '53'));
});
