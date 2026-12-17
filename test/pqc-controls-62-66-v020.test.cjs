'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { assessControls } = require('../lib/controls.cjs');
const { inspectPqcSecurity } = require('../lib/pqc-scan.cjs');

function has(src, file, control) {
  return inspectPqcSecurity(src, file).some((f) => f.control === control);
}

test('v0.20.0: catalogue grows to 73 controls with category 10 at 39-69', () => {
  const report = assessControls([]);
  assert.equal(report.length, 73);
  const cat10 = report.filter((c) => c.categoryId === 10);
  assert.equal(cat10.length, 31);
  assert.deepEqual(
    cat10.map((c) => c.id),
    [
      '39', '40', '41', '42', '43', '44', '45', '46', '47', '48', '49', '50', '51', '52',
      '53', '54', '55', '56', '57', '58', '59', '60', '61', '62', '63', '64', '65', '66', '67', '68', '69',
    ],
  );
  for (const id of ['62', '63', '64', '65', '66', '67', '68', '69']) {
    const item = report.find((c) => c.id === id);
    assert.ok(item.action.length > 20 && item.verification.length > 20, id);
  }
  assert.equal(report.find((c) => c.id === '65').mode, 'external');
  // Control 65 cites the q-stability work as methodology only, never as crypto basis.
  assert.match(report.find((c) => c.id === '65').action, /암호 논문이 아니다/);
  // Control 30 names KNVD as the domestic cross-check source.
  assert.match(report.find((c) => c.id === '30').action, /KNVD/);
});

test('v0.20.0: Control 62 session-resumption binding has JS AST and TS fallback parity', () => {
  for (const [ext, typeAnn] of [
    ['.js', ''],
    ['.ts', ': string'],
  ]) {
    const unbound = [
      `const tenant${typeAnn} = 'a.example';`,
      "server.addContext('a.example', { requestCert: true });",
      "server.on('resumeSession', (id, cb) => cb(null, cache.get(id)));",
    ].join('\n');
    assert.ok(has(unbound, 'src/tls' + ext, '62'), 'unbound resumption ' + ext);
    const bound = [
      "server.addContext('a.example', { requestCert: true });",
      "server.on('resumeSession', (id, cb) => { const s = cache.get(id);",
      "  if (!s || s.servername !== expectedHost) return cb(new Error('binding'));",
      '  cb(null, s); });',
    ].join('\n');
    assert.ok(!has(bound, 'src/tls-bound' + ext, '62'), 'bound resumption clean ' + ext);
    assert.ok(
      has('const opts = { sessionTickets: true };', 'src/psk' + ext, '62'),
      'classical-only PSK resumption ' + ext,
    );
    assert.ok(
      !has(
        "const opts = { sessionTickets: true, ecdhCurve: 'X25519MLKEM768' };",
        'src/psk-pq' + ext,
        '62',
      ),
      'PSK with hybrid group clean ' + ext,
    );
    assert.ok(
      has('const opts = { earlyData: true };', 'src/early' + ext, '62'),
      'TLS 0-RTT without replay bound ' + ext,
    );
    assert.ok(
      !has('const opts = { earlyData: true, antiReplay: true };', 'src/early-ok' + ext, '62'),
      'TLS 0-RTT with replay guard clean ' + ext,
    );
  }
});

test('v0.20.0: Control 63 handshake ML-DSA negotiation', () => {
  for (const ext of ['.js', '.ts']) {
    assert.ok(
      has(
        "const opts = { sigalgs: 'ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256' };",
        'src/sigalgs' + ext,
        '63',
      ),
      'classical-only sigalgs ' + ext,
    );
    assert.ok(
      !has(
        "const opts = { sigalgs: 'mldsa65:ecdsa_secp384r1_sha384' };",
        'src/sigalgs-pq' + ext,
        '63',
      ),
      'ML-DSA sigalg clean ' + ext,
    );
  }
});

test('v0.20.0: Control 64 ECH + PQ', () => {
  for (const ext of ['.js', '.ts']) {
    assert.ok(
      has('const ech = { echConfigList: list, kemId: 0x0020 };', 'src/ech' + ext, '64'),
      'ECH classical HPKE KEM ' + ext,
    );
    assert.ok(
      has("const opts = { echFallback: 'plaintext' };", 'src/ech-fallback' + ext, '64'),
      'ECH plaintext fallback ' + ext,
    );
    assert.ok(
      has('const echPrivateKey = loadKey();', 'src/ech-key' + ext, '64'),
      'static ECH key without rotation ' + ext,
    );
    assert.ok(
      !has(
        "const ech = { echConfigList: list, kem: 'ml-kem-768' };\nconst echKeyRotation = 'daily';",
        'src/ech-pq' + ext,
        '64',
      ),
      'ECH hybrid KEM with rotation clean ' + ext,
    );
  }
});

test('v0.20.0: Control 65 formal-verification evidence', () => {
  for (const ext of ['.js', '.ts']) {
    assert.ok(
      has('const meta = { formallyVerified: true };', 'src/fv' + ext, '65'),
      'claim without evidence ' + ext,
    );
    assert.ok(
      has("const proof = 'lean theorem foo := by sorry';", 'src/fv-sorry' + ext, '65'),
      'unfinished proof marker ' + ext,
    );
    assert.ok(
      !has(
        "const meta = { formallyVerified: true, specFile: 'Spec.lean', trustBase: ['propext', 'choice'] };",
        'src/fv-ok' + ext,
        '65',
      ),
      'claim with spec and trust base clean ' + ext,
    );
  }
});

test('v0.20.0: Control 66 HQC/FN-DSA watchlist', () => {
  for (const ext of ['.js', '.ts']) {
    assert.ok(
      has('const opts = { enableHqc: true };', 'src/hqc' + ext, '66'),
      'HQC activation ' + ext,
    );
    assert.ok(
      has("const opts = { groups: 'X25519MLKEM768:HQC-192' };", 'src/hqc-group' + ext, '66'),
      'HQC in negotiated groups ' + ext,
    );
    assert.ok(
      has("const alg = 'FN-DSA-512';", 'src/fndsa' + ext, '66'),
      'unregistered FN-DSA identifier ' + ext,
    );
    assert.ok(
      !has(
        "const watchlist = [{ alg_id: 'HQC-192', status: 'draft' }, { alg_id: 'FN-DSA-512', status: 'draft' }];",
        'src/watchlist' + ext,
        '66',
      ),
      'identifier-only watchlist clean ' + ext,
    );
  }
});

test('v0.24.0: docs and manifests carry 73 controls and version 0.24.0', () => {
  const root = path.join(__dirname, '..');
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(pkg.version, '0.25.0');
  const controlsMd = fs.readFileSync(path.join(root, 'docs', 'controls.md'), 'utf8');
  assert.match(controlsMd, /방어 통제 73개/);
  for (const id of ['62', '63', '64', '65', '66', '67', '68', '69']) {
    assert.match(controlsMd, new RegExp('^\\| ' + id + ' \\|', 'm'), id);
  }
  const references = fs.readFileSync(path.join(root, 'docs', 'references.md'), 'utf8');
  assert.match(references, /CVE-2026-143947/);
  assert.match(references, /arXiv:2612\.11578/);
  assert.match(references, /암호 논문이 아니다/);
  assert.match(references, /knvd\.krcert\.or\.kr\/info\/cve/);
  const notes = fs.readFileSync(path.join(root, 'docs', 'releases', 'v0.21.0.md'), 'utf8');
  assert.match(notes, /68개 통제/);
});
