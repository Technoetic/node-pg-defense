'use strict';

// Control 49 (PQC trust anchor / hybrid-chain / group pinning) plus the v0.15.0 scanner
// additions on 40, 41, 42 and 47. Each case is a single JS module fed to inspectPqcSecurity.

const assert = require('node:assert/strict');
const test = require('node:test');

const { inspectPqcSecurity, buildCbom } = require('../lib/pqc-scan.cjs');

const controlsOf = (source) => inspectPqcSecurity(source, 'app/db.cjs').map((f) => f.control);

test('v0.15.0 · control 49 flags an explicit classical-only group list', () => {
  const src = "const ssl = { ecdhCurve: 'X25519:prime256v1', minVersion: 'TLSv1.3' };\nnew Pool({ ssl });";
  const findings = inspectPqcSecurity(src, 'app/db.cjs');
  const hit = findings.filter((f) => f.control === '49');
  assert.ok(hit.length >= 1, 'control 49 must fire');
  assert.ok(hit.some((f) => /explicit group list/.test(f.message)));
});

test('v0.15.0 · control 49 accepts a hybrid group list', () => {
  const src =
    "const ssl = { ecdhCurve: 'X25519MLKEM768:SecP256r1MLKEM768', minVersion: 'TLSv1.3' };\nnew Pool({ ssl });";
  const f49 = inspectPqcSecurity(src, 'app/db.cjs').filter((f) => f.control === '49');
  assert.equal(f49.length, 1, 'only the out-of-band proof finding may remain');
  assert.match(f49[0].message, /out-of-band group proof/);
});

test('v0.15.0 · control 49 flags ssl_groups defaults on PostgreSQL config', () => {
  const src = "const ssl_groups = 'X25519:prime256v1'; // postgresql.conf mirror";
  assert.ok(controlsOf(src).includes('49'));
});

test('v0.15.0 · control 49 catches a group assignment split across lines', () => {
  const src = "const ecdhCurve =\n  'X25519:prime256v1';\nnew Pool({ ssl: { ecdhCurve } });";
  assert.ok(inspectPqcSecurity(src, 'app/db.cjs').some((f) => f.control === '49' && /explicit group list/.test(f.message)));
});

test('v0.15.0 · control 49 flags a PQC group mention with no pinned group list', () => {
  const src = "// deploy notes: enable X25519MLKEM768 on the DB hop\nconst label = 'X25519MLKEM768';";
  assert.ok(controlsOf(src).includes('49'));
});

test('v0.15.0 · control 49 flags a group option without out-of-band proof', () => {
  const src = "const ssl = { ecdhCurve: 'X25519MLKEM768', minVersion: 'TLSv1.3' };\nnew Pool({ ssl });";
  const findings = inspectPqcSecurity(src, 'app/db.cjs').filter((f) => f.control === '49');
  assert.ok(findings.some((f) => /out-of-band group proof/.test(f.message)));
});

test('v0.15.0 · control 49 stays quiet when getEphemeralKeyInfo proves the group', () => {
  const src =
    "const ssl = { ecdhCurve: 'X25519MLKEM768', minVersion: 'TLSv1.3' };\nnew Pool({ ssl });\nconst info = socket.getEphemeralKeyInfo();\nassert.equal(info.name, 'X25519MLKEM768');";
  assert.ok(!controlsOf(src).includes('49'));
});

test('v0.15.0 · control 40 flags a custom checkServerIdentity override', () => {
  const src = "tls.connect({ checkServerIdentity(host, cert) { return undefined; } });";
  assert.ok(controlsOf(src).includes('40'));
});

test('v0.15.0 · control 41 flags raw-public export of an ML-KEM key', () => {
  const src = "const pub = key.publicKey.export({ format: 'raw-public', asymmetricKeyType: 'ml-kem-768' });";
  assert.ok(controlsOf(src).includes('41'));
});

test('v0.15.0 · control 41 flags WebCrypto encapsulate without supports()/HKDF', () => {
  const src = "const ss = await subtle.decapsulate({ name: 'ML-KEM', ciphertext: ek }, priv);";
  const findings = inspectPqcSecurity(src, 'app/wc.cjs').filter((f) => f.control === '41');
  assert.ok(findings.some((f) => /crypto\.subtle\.supports/.test(f.message)));
});

test('v0.15.0 · control 41 flags a PQC algorithm used as a digest', () => {
  const src = "const h = crypto.createHash('ml-kem-768');";
  assert.ok(controlsOf(src).includes('41'));
});

test('v0.15.0 · control 41 flags a second WebCrypto decapsulate call site', () => {
  const src = "const ss = await subtle.decapsulate({ name: 'ML-KEM', ciphertext: ek }, priv);";
  const multi =
    "const a = await subtle.decapsulate({ name: 'ML-KEM', ciphertext: ek }, privA);\nconst b = await subtle.decapsulate({ name: 'ML-KEM', ciphertext: ek }, privB);";
  const findings = inspectPqcSecurity(multi, 'app/wc.cjs').filter((f) => f.control === '41');
  assert.ok(findings.some((f) => /decapsulated more than once/.test(f.message)));
});

test('v0.15.0 · control 42 flags an 8-byte literal GCM nonce as short (16-byte literal stays "static only")', () => {
  const short = inspectPqcSecurity(
    "const c = crypto.createCipheriv('aes-256-gcm', key, 'abcdefgh');",
    'app/a.cjs',
  ).filter((f) => f.control === '42');
  assert.ok(short.some((f) => /96 bits/.test(f.message)));
  const sixteen = inspectPqcSecurity(
    "const c = crypto.createCipheriv('aes-256-gcm', key, Buffer.from('0123456789abcdef', 'utf8'));",
    'app/a.cjs',
  );
  const sixteen42 = sixteen.filter((f) => f.control === '42');
  assert.ok(sixteen42.some((f) => /static or all-zero/.test(f.message)));
  assert.ok(!sixteen.some((f) => /96 bits/.test(f.message)), '16-byte literal is not "short", it is the static-literal finding');
});

test('v0.15.0 · control 42 accepts randomBytes(12)', () => {
  const src = "const c = crypto.createCipheriv('aes-256-gcm', key, randomBytes(12));";
  const findings = inspectPqcSecurity(src, 'app/a.cjs').filter((f) => f.control === '42');
  assert.ok(!findings.some((f) => /96 bits/.test(f.message)));
});

test('v0.15.0 · control 47 flags ssh-agent signing on a PQ signature path', () => {
  const src = "const sig = await ssh.agent('default').sign(data, 'mldsa65');";
  assert.ok(controlsOf(src).includes('47'));
});

test('v0.15.0 · control 49 requires a PQC signature-family allowlist next to HSS', () => {
  const withAllowlist = [
    "export const STATE_SIGNER = 'xmss';",
    'const oid = remark.signatureAlgorithmOid;',
  ].join('\n');
  const denied = inspectPqcSecurity(withAllowlist, 'app/ca.cjs');
  assert.ok(!denied.some((f) => f.control === '49' && /chain signature-family/.test(f.message)), 'allowlist present must suppress 49');
  assert.ok(!denied.some((f) => f.control === '47' && /ledger/.test(f.message)), 'allowlist present must suppress the 47 ledger finding');
  const without = inspectPqcSecurity('export const STORAGE = "hss";', 'app/ca.mjs');
  assert.ok(without.some((f) => f.control === '49' && /chain signature-family/.test(f.message)));
  assert.ok(without.some((f) => f.control === '47' && /ledger/.test(f.message)));
});

test('v0.15.0 · control 49 is quiet for HSS when the chain allowlist is present', () => {
  const src = "const oid = x509.signatureAlgorithmOid;\nconst ok = pqcSignatureFamilies.has(oid);\nconst idx = signer.nextIndex();";
  assert.ok(!controlsOf(src).includes('49'));
});

test('v0.15.0 · CBOM keeps the 49-control findings and the published baseline', () => {
  const cbom = buildCbom([
    { path: 'app/db.cjs', text: "const ssl = { ecdhCurve: 'X25519:prime256v1' };" },
    { path: 'app/a.cjs', text: "crypto.createCipheriv('aes-256-gcm', key, randomBytes(12));" },
  ]);
  assert.equal(cbom.schema, 'node-pg-defense/pqc-cbom/v1');
  assert.ok(cbom.findingsByControl['49'] >= 1);
  assert.ok(cbom.standardsBaseline.ietfFinal.includes('RFC 10024'));
});
