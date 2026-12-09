'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const { inspectPqcSecurity } = require('../lib/pqc-scan.cjs');
const {
  certificateSignatureFamily,
  chainSignatureFamilies,
  runRuntimeVerification,
  runPqcCertificateLoopback,
  findOpensslBinary,
} = require('../scripts/verify-pqc.cjs');

const nativePqc = typeof crypto.decapsulate === 'function';

test('A2: node-postgres sslmode=prefer/allow retry window is flagged, sslnegotiation=direct and verify-full are clean', () => {
  for (const [ext, code] of [
    ['js', "const pool = new Pool({ host: 'db', sslmode: 'prefer' });"],
    ['js', "const client = new Client({ host: 'db', sslmode: 'allow' });"],
    ['ts', "const opts: PoolConfig = { host: 'db', sslmode: 'prefer' };"],
    ['js', "const pool = new Pool({\n  host: 'db',\n  sslmode: 'allow',\n});"],
  ]) {
    const found = inspectPqcSecurity(code, `src/db.${ext}`);
    assert.ok(
      found.some((f) => f.control === '39' && /sslmode=prefer or allow/.test(f.message)),
      `expected a retry-window finding for ${jsonLine(code)}`,
    );
  }

  for (const code of [
    "const pool = new Pool({ host: 'db', sslmode: 'verify-full' });",
    "const pool = new Pool({ host: 'db', sslmode: 'prefer', sslnegotiation: 'direct' });",
    "const opts: PoolConfig = { sslmode: 'prefer', sslnegotiation: 'direct' };",
  ]) {
    assert.deepEqual(
      inspectPqcSecurity(code, 'src/db.js').filter((f) => f.control === '39'),
      [],
      `unexpected retry-window finding for ${jsonLine(code)}`,
    );
  }

  // A comment is not evidence.
  assert.deepEqual(
    inspectPqcSecurity("// keep sslmode: 'prefer' until the PQC rollout", 'src/notes.js'),
    [],
  );
});

test('A2: pgbouncer client/server sslmode=prefer or allow is surfaced on both hops', () => {
  const prefer = inspectPqcSecurity('client_tls_sslmode = prefer', 'pgbouncer.ini');
  assert.ok(prefer.some((f) => f.control === '40' && /prefer/.test(f.message)));
  const allow = inspectPqcSecurity('server_tls_sslmode = allow', 'pgbouncer.ini');
  assert.ok(allow.some((f) => f.control === '40' && /allow/.test(f.message)));
  assert.deepEqual(inspectPqcSecurity('client_tls_sslmode = verify-full', 'pgbouncer.ini'), []);
});

test('A2: CA alias keys next to ssl options are flagged so system trust cannot silently replace the pinned chain', () => {
  for (const [ext, code] of [
    ['js', "const pool = new Pool({ host: 'db', ssl: { caFile: fs.readFileSync('ca.pem') } });"],
    ['ts', "const pool = new Pool({ host: 'db', ssl: { rootCa: pem } });"],
    ['js', "const pool = new Pool({ host: 'db', caFile: 'ca.pem' });"],
  ]) {
    assert.ok(
      inspectPqcSecurity(code, `src/db.${ext}`).some((f) => f.control === '40' && /alias key/.test(f.message)),
      `expected a CA alias finding for ${jsonLine(code)}`,
    );
  }
  const aliasClean = inspectPqcSecurity("const pool = new Pool({ host: 'db', ssl: { ca: fs.readFileSync('ca.pem'), ecdhCurve: 'X25519MLKEM768' } });", 'src/db.js');
  assert.deepEqual(aliasClean.filter((f) => f.control !== '49'), []);
  assert.ok(aliasClean.every((f) => /out-of-band group proof/.test(f.message)));
});

test('A3: certificate signature families are read from the OID, with a name fallback and an unknown default', () => {
  assert.equal(certificateSignatureFamily({ signatureAlgorithmOid: '2.16.840.1.101.3.4.3.18', signatureAlgorithm: 'ML-DSA-65' }), 'ml-dsa');
  assert.equal(certificateSignatureFamily({ signatureAlgorithmOid: '2.16.840.1.101.3.4.3.19', signatureAlgorithm: 'ML-DSA-87' }), 'ml-dsa');
  assert.equal(certificateSignatureFamily({ signatureAlgorithmOid: '1.2.840.10045.4.3.2', signatureAlgorithm: 'ecdsa-with-SHA256' }), 'ecdsa');
  assert.equal(certificateSignatureFamily({ signatureAlgorithmOid: '1.2.840.113549.1.1.11', signatureAlgorithm: 'sha256WithRSAEncryption' }), 'rsa');
  assert.equal(certificateSignatureFamily({ signatureAlgorithmOid: '1.3.101.112', signatureAlgorithm: 'ED25519' }), 'eddsa');
  assert.equal(certificateSignatureFamily({ signatureAlgorithmOid: null, signatureAlgorithm: 'ML-DSA-65' }), 'ml-dsa');
  assert.equal(certificateSignatureFamily({ signatureAlgorithmOid: null, signatureAlgorithm: 'sha384WithRSAEncryption' }), 'rsa');
  assert.equal(certificateSignatureFamily({ signatureAlgorithmOid: '1.2.3.4', signatureAlgorithm: 'something-new' }), 'unknown');
});

test('A3: a classical intermediate in a PQC leaf chain is reported as a warning row', () => {
  const root = { subject: 'CN=root', issuer: 'CN=root', fingerprint: 'ROOT', signatureAlgorithmOid: '2.16.840.1.101.3.4.3.18' };
  const intermediate = {
    subject: 'CN=intermediate',
    issuer: 'CN=root',
    fingerprint: 'INT',
    signatureAlgorithmOid: '1.2.840.10045.4.3.2',
    issuerCertificate: root,
  };
  const leaf = {
    subject: 'CN=leaf',
    issuer: 'CN=intermediate',
    fingerprint: 'LEAF',
    signatureAlgorithmOid: '2.16.840.1.101.3.4.3.18',
    issuerCertificate: intermediate,
  };
  const chain = chainSignatureFamilies(leaf);
  assert.equal(chain.certificates, 3);
  assert.equal(chain.leaf, 'ml-dsa');
  assert.equal(chain.classicalIssuer, true);
  assert.equal(chain.pqcSigned, 2);
  assert.deepEqual(chain.rows.map((r) => r.position), ['leaf', 'intermediate', 'root']);

  const selfSigned = chainSignatureFamilies({
    subject: 'CN=self',
    issuer: 'CN=self',
    fingerprint: 'S',
    signatureAlgorithmOid: '2.16.840.1.101.3.4.3.18',
  });
  assert.equal(selfSigned.certificates, 1);
  assert.equal(selfSigned.classicalIssuer, false);
});

test('A1: runtime verification exercises the X25519 zero-point path', async () => {
  if (!nativePqc) return;
  const rt = await runRuntimeVerification();
  assert.equal(rt.status, 'pass', JSON.stringify(rt.checks, null, 2));
  assert.equal(rt.checks.x25519ZeroPoint.ok, true);
  assert.equal(typeof rt.checks.x25519ZeroPoint.rejectedByRuntime, 'boolean');
  assert.equal(typeof rt.checks.x25519ZeroPoint.derivedAllZero, 'boolean');
  assert.equal(typeof rt.checks.x25519ZeroPoint.lowOrderPointsDerivingZero, 'number');
});

test('A3: the ML-DSA-65 loopback reports the certificate chain signature families', { skip: !nativePqc }, async () => {
  const openssl = findOpensslBinary();
  if (!openssl) return;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-chain-'));
  try {
    const res = await runPqcCertificateLoopback(openssl, tmpDir);
    if (res.reason === 'pqc_certificate_rejected_by_tls_context') return;
    assert.equal(res.passed, true, JSON.stringify(res, null, 2));
    assert.ok(res.signatureChain, 'signatureChain missing');
    assert.equal(res.signatureChain.leaf, 'ml-dsa');
    assert.equal(res.signatureChain.pqcSigned >= 1, true);
    assert.equal(res.signatureChain.classicalIssuer, false);
  } finally {
    const version = spawnSync(process.execPath, ['-e', 'process.exit(0)']);
    assert.equal(version.status, 0);
  }
});

function jsonLine(value) {
  return JSON.stringify(value).slice(0, 90);
}
