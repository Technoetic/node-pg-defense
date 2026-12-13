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

test('v0.21.0: catalogue grows to 68 controls with category 10 at 39-68', () => {
  const report = assessControls([]);
  assert.equal(report.length, 68);
  const cat10 = report.filter((c) => c.categoryId === 10);
  assert.equal(cat10.length, 30);
  assert.equal(cat10[cat10.length - 1].id, '68');
  for (const id of ['67', '68']) {
    const item = report.find((c) => c.id === id);
    assert.ok(item.action.length > 20 && item.verification.length > 20, id);
  }
  assert.equal(report.find((c) => c.id === '67').mode, 'external');
  assert.match(report.find((c) => c.id === '67').action, /CVE-2026-10097/);
  assert.match(report.find((c) => c.id === '68').action, /알고리즘 번호 18/);
  // Strengthened controls carry the new criteria.
  assert.match(report.find((c) => c.id === '39').action, /ssl_groups 기본값/);
  assert.match(report.find((c) => c.id === '41').action, /draft-irtf-cfrg-hybrid-kems/);
  assert.match(report.find((c) => c.id === '46').action, /cdxgen/);
  assert.match(report.find((c) => c.id === '65').action, /libcrux-ml-kem/);
  assert.match(report.find((c) => c.id === '36').action, /CVE-2026-143942/);
  assert.match(report.find((c) => c.id === '30').verification, /22\.24\.0/);
});

test('v0.21.0: Control 67 decapsulation side-channel auxiliaries have JS AST and TS fallback parity', () => {
  for (const ext of ['.js', '.ts']) {
    assert.ok(
      has("import { ml_kem768 } from '@noble/post-quantum/ml-kem';", 'src/kem' + ext, '67'),
      'pure-JS ML-KEM ' + ext,
    );
    assert.ok(
      has('const opts = { implicitRejection: false };', 'src/kem-flag' + ext, '67'),
      'unsafe flag ' + ext,
    );
    assert.ok(
      has('function check(ct, ct2) { return ct2 === ct; }', 'src/kem-eq' + ext, '67'),
      'early-exit re-encryption compare ' + ext,
    );
    assert.ok(
      !has(
        'const { timingSafeEqual } = require("node:crypto");\nfunction check(ct, ct2) { return timingSafeEqual(ct2, ct); }',
        'src/kem-ct' + ext,
        '67',
      ),
      'constant-time compare clean ' + ext,
    );
    assert.ok(
      !has('const out = crypto.decapsulate(privateKey, ciphertext);', 'src/kem-native' + ext, '67'),
      'native decapsulate clean ' + ext,
    );
  }
  const pkg = JSON.stringify({ dependencies: { '@noble/post-quantum': '1.0.0' } });
  assert.ok(has(pkg, 'package.json', '67'), 'package pure-JS ML-KEM');
  assert.ok(has(pkg, 'package.json', '41'), 'package pure-JS ML-KEM keeps control 41');
});

test('v0.21.0: Control 68 PQ DNSSEC policy', () => {
  for (const ext of ['.js', '.ts']) {
    assert.ok(
      has('const policy = { dnssecAlgorithms: [13, 15] };', 'src/dns' + ext, '68'),
      'classical-only allowlist ' + ext,
    );
    assert.ok(
      !has('const policy = { dnssecAlgorithms: [13, 18] };', 'src/dns-pq' + ext, '68'),
      'ML-DSA-44 allowlist clean ' + ext,
    );
    assert.ok(
      has('const resolver = { dnssec: false };', 'src/dns-off' + ext, '68'),
      'validation disabled ' + ext,
    );
    assert.ok(
      has('const dns = { tcpFallback: false };', 'src/dns-tcp' + ext, '68'),
      'TCP fallback off ' + ext,
    );
  }
  assert.ok(has('options { dnssec-validation no; };', 'named.conf', '68'), 'named.conf disabled');
  assert.ok(!has('# dnssec-validation no', 'named.conf', '68'), 'named.conf comment clean');
  assert.ok(
    has('server:\n  val-permissive-mode: yes', 'unbound.conf', '68'),
    'unbound permissive mode',
  );
  assert.ok(
    !has('options { dnssec-validation auto; };', 'named.conf', '68'),
    'named.conf validation on clean',
  );
});

test('v0.21.0: Control 39 ssl_groups default trap and Control 36 Dec CVE patterns', () => {
  assert.ok(
    has("ssl = on\nssl_min_protocol_version = 'TLSv1.3'\n", 'postgresql.conf', '39'),
    'ssl on without ssl_groups',
  );
  assert.ok(
    !has("ssl = on\nssl_groups = 'X25519MLKEM768:SecP256r1MLKEM768'\n", 'postgresql.conf', '39'),
    'explicit hybrid ssl_groups clean',
  );
  assert.ok(
    !has("archive_command = 'cp %p /arc/%f'\n", 'postgresql.conf', '39'),
    'no TLS settings, no ssl_groups finding',
  );
  for (const ext of ['.js', '.ts']) {
    const stale = [
      'const server = createServer({ requestCert: true, rejectUnauthorized: false }, (sock) => {',
      '  if (sock.authorized) serve(sock);',
      '});',
    ].join('\n');
    assert.ok(has(stale, 'src/mtls' + ext, '36'), 'stale authorized ' + ext);
    const pinned = stale.replace(
      'requestCert: true,',
      "requestCert: true, minVersion: 'TLSv1.3',",
    );
    assert.ok(!has(pinned, 'src/mtls13' + ext, '36'), 'TLSv1.3 pinned clean ' + ext);
    assert.ok(
      has("const opts = { servername: '[::1]' };", 'src/sni' + ext, '36'),
      'bracketed IPv6 servername ' + ext,
    );
    assert.ok(
      !has("const opts = { servername: 'db.example' };", 'src/sni-ok' + ext, '36'),
      'DNS servername clean ' + ext,
    );
  }
});

test('v0.21.0: docs and manifests carry 68 controls and version 0.21.0', () => {
  const root = path.join(__dirname, '..');
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(pkg.version, '0.21.0');
  const controlsMd = fs.readFileSync(path.join(root, 'docs', 'controls.md'), 'utf8');
  assert.match(controlsMd, /방어 통제 68개/);
  for (const id of ['67', '68']) {
    assert.match(controlsMd, new RegExp('^\\| ' + id + ' \\|', 'm'), id);
  }
  const references = fs.readFileSync(path.join(root, 'docs', 'references.md'), 'utf8');
  assert.match(references, /CVE-2026-10097/);
  assert.match(references, /draft-westerbaan-dnssec-mldsa/);
  assert.match(references, /libcrux-ml-kem/);
  const notes = fs.readFileSync(path.join(root, 'docs', 'releases', 'v0.21.0.md'), 'utf8');
  assert.match(notes, /68개 통제/);
});
