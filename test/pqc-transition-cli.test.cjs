'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { spawnSync } = require('node:child_process');
const { findOpensslBinary, runPqcCertificateLoopback } = require('../scripts/verify-pqc.cjs');
const { HANG_STOP_MS } = require('./linear-time.test.cjs');

const CLI = path.join(__dirname, '..', 'scripts', 'verify-pqc.cjs');
const openssl = findOpensslBinary();

function runCli(args) {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8', windowsHide: true, timeout: HANG_STOP_MS,
    env: { ...process.env, PATH: `${path.dirname(openssl || '')}${path.delimiter}${process.env.PATH}` },
  });
  return { status: res.status, stdout: res.stdout || '', stderr: res.stderr || '' };
}

function runCliJson(args) {
  const res = runCli([...args, '--json']);
  let json = null;
  try { json = JSON.parse(res.stdout || res.stderr); } catch { json = null; }
  return { ...res, json };
}

const nativePqc = (() => { try { require('node:crypto').generateKeyPairSync('ml-kem-768'); return true; } catch { return false; } })();

// The certificate is made by the openssl CLI; whether that CLI can sign ML-DSA is its own question,
// and the hybrid handshake additionally needs a native PQC TLS stack.
function opensslSignsMlDsa() {
  if (!openssl) return false;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-openssl-'));
  try {
    const res = spawnSync(openssl, ['genpkey', '-algorithm', 'ML-DSA-65', '-out', path.join(dir, 'k.pem')], {
      encoding: 'utf8', windowsHide: true, timeout: HANG_STOP_MS,
    });
    const opensslVersion = spawnSync(openssl, ['version'], { encoding: 'utf8', windowsHide: true });
    console.log(`probe: openssl=${(opensslVersion.stdout || '').trim()} ml-dsa-keygen=${res.status === 0} nativePqc=${nativePqc}`);
    return res.status === 0;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const pqcLoopbackAvailable = Boolean(openssl) && nativePqc && opensslSignsMlDsa();

test('a PQC certificate loopback needs the openssl CLI', { skip: pqcLoopbackAvailable ? false : 'openssl ML-DSA or native PQC TLS unavailable' }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-pqc-cert-test-'));
  try {
    const report = await runPqcCertificateLoopback(openssl, dir);
    // A runtime without native PQC TLS still shows the certificate, but cannot run the handshake.
    if (report.reason === 'pqc_certificate_rejected_by_tls_context') {
      console.log(`certificate rejected by this TLS context: ${report.errorCode}`);
      return;
    }
    if (report.reason === 'pqc_certificate_handshake_failed' && !nativePqc) {
      assert.equal(report.certificateSignature, 'ml-dsa-65');
      return;
    }
    assert.equal(report.passed, true, JSON.stringify(report));
    assert.equal(report.certificateSignature, 'ml-dsa-65');
    assert.equal(report.signatureBytes, 3309);
    assert.equal(report.keyExchange, 'X25519MLKEM768');
    assert.equal(report.peerPublicKeyType, 'ML-DSA');
    assert.equal(report.cipher, 'TLS_AES_256_GCM_SHA384');
    assert.equal(report.fitsPathMtu, null);
    assert.deepEqual(report.signatureSizePolicy, {
      basis: 'algorithm-defined-size', maxSignatureBytes: 3309, withinLimit: true,
    });
    const cert = new (require('node:crypto').X509Certificate)(fs.readFileSync(path.join(dir, 'pqc-server.crt')));
    const diagnostics = report.fragmentationDiagnostics;
    assert.equal(diagnostics.certDerBytes, cert.raw.length);
    assert.equal(diagnostics.assumedTcpPayloadBytes, 1460);
    assert.equal(diagnostics.estimateScope, 'certificate-der-only');
    assert.equal(diagnostics.estimatedCertTcpSegments, Math.ceil(cert.raw.length / 1460));
    assert.equal(diagnostics.exceedsAssumedSingleTcpPayload, true);
    assert.equal(diagnostics.exceedsSingleMtu, null);
    assert.deepEqual(diagnostics.pathMtu, {
      status: 'not-measured', bytes: null, reason: 'loopback_path_mtu_not_measured',
    });
    assert.equal(report.reason, null);
    // only bounded strings leave the loopback: no key or certificate bytes
    assert.doesNotMatch(JSON.stringify(report), /[A-Za-z0-9+/]{120,}/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('an openssl binary that cannot sign ML-DSA fails the check without throwing', { skip: openssl ? false : 'openssl CLI unavailable' }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-pqc-cert-test-'));
  try {
    const report = await runPqcCertificateLoopback(process.execPath, dir);
    assert.equal(report.passed, false);
    assert.match(report.reason, /^openssl_mldsa_/);
    assert.equal(report.fitsPathMtu, null);
    assert.equal(report.fragmentationDiagnostics, undefined);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI keeps algorithm size, certificate size estimate and unknown path MTU separate', {
  skip: pqcLoopbackAvailable ? false : 'openssl ML-DSA or native PQC TLS unavailable',
}, () => {
  const args = path.isAbsolute(openssl) ? ['--pqc-cert', '--openssl', openssl] : ['--pqc-cert'];
  const res = runCliJson(args);
  assert.ok(res.json, res.stderr);
  const tls = res.json.loopbackTls;
  assert.ok(tls, JSON.stringify(res.json));
  if (tls.pqcCertificate.reason === 'pqc_certificate_rejected_by_tls_context') {
    assert.equal(tls.pqcCertificate.fitsPathMtu, null);
    return;
  }
  assert.equal(res.status, 0, res.stderr || JSON.stringify(tls));
  assert.equal(tls.pqcCertificate.passed, true);
  assert.equal(tls.pqcCertificate.signatureSizePolicy.withinLimit, true);
  assert.equal(tls.pqcCertificate.fitsPathMtu, null);
  const diagnostics = tls.pqcCertificate.fragmentationDiagnostics;
  assert.ok(diagnostics.certDerBytes > tls.pqcCertificate.signatureBytes);
  assert.equal(diagnostics.exceedsAssumedSingleTcpPayload, true);
  assert.equal(diagnostics.estimatedCertTcpSegments, Math.ceil(diagnostics.certDerBytes / diagnostics.assumedTcpPayloadBytes));
  assert.equal(diagnostics.pathMtu.status, 'not-measured');
  assert.equal(diagnostics.pathMtu.bytes, null);
  assert.equal(diagnostics.exceedsSingleMtu, null);
});

test('the CLI reports an explicit date as its own baseline, with zero age', () => {
  const res = runCliJson(['--runtime', '--baseline-as-of', '2026-12-05']);
  assert.ok(res.json, res.stderr);
  const b = res.json.evidence.advisoryBaseline;
  assert.equal(b.asOf, '2026-12-05');
  assert.equal(b.status, 'fresh');
  assert.ok(Number.isInteger(b.ageDays) && b.ageDays >= 0, JSON.stringify(b));
  assert.equal(typeof b.evaluatedAt, 'string');
});

test('a date the clock has not reached is not fresh, and a stale one is unconfirmed', () => {
  const future = new Date(Date.now() + 3 * 86400000).toISOString().slice(0, 10);
  const t = runCliJson(['--runtime', '--baseline-as-of', future]);
  assert.equal(t.json.evidence.advisoryBaseline.status, 'unconfirmed');
  assert.equal(t.json.evidence.advisoryBaseline.reason, 'baseline_date_in_future');
  assert.ok(t.json.unresolved.some((u) => u.evidence === 'advisory-baseline'));

  const old = runCliJson(['--runtime', '--baseline-as-of', '2026-01-01']);
  assert.equal(old.json.evidence.advisoryBaseline.reason, 'baseline_stale');
});

test('a malformed or impossible baseline date is refused before any check runs', () => {
  for (const bad of ['20261205', '2026-02-30', '2026-13-01', 'yesterday']) {
    const res = runCliJson(['--runtime', '--baseline-as-of', bad]);
    assert.equal(res.status, 1, bad);
    assert.equal(res.json.status, 'error');
    assert.match(res.json.error, /calendar date/);
  }
  assert.equal(runCliJson(['--runtime', '--baseline-as-of']).json.status, 'error');
});

test('the report makes its unconfirmed defect classes explicit instead of silent', () => {
  const res = runCliJson(['--runtime']);
  assert.ok(res.json, res.stderr);
  assert.equal(res.json.coverage.complete, false);
  const uncovered = res.json.coverage.uncovered.map((c) => c.defect);
  assert.ok(uncovered.includes('tls-key-exchange'));
  assert.ok(uncovered.includes('stored-signature'));
  assert.ok(uncovered.includes('service-certificate'));
  assert.ok(res.json.unresolved.some((u) => u.evidence === 'external-evidence' && u.status === 'not-observed'));

  const text = runCli(['--runtime']);
  assert.match(text.stdout, /unconfirmed=tls-key-exchange/);
  assert.match(text.stdout, /coverage=partial/);
});

test('every measured pass is recorded in the transition posture', () => {
  const res = runCliJson(['--runtime', '--kat']);
  assert.ok(res.json, res.stderr);
  // --kat closes stored-signature only when the runtime can run the known answers; the posture must
  // follow the check, not the flag.
  const katRan = res.json.kat && res.json.kat.status !== 'unsupported-runtime';
  const posture = res.json.transition.cryptoAgilityPosture;
  assert.equal(posture.storedSignature, katRan ? 'pqc-verified-kat' : 'unconfirmed');
  assert.equal(posture.keyExchange, 'unconfirmed');
  assert.equal(posture.certificateSignature, 'unconfirmed');
  assert.equal(res.json.transition.closedByMeasurement.includes('stored-signature'), Boolean(katRan));
  assert.deepEqual(res.json.transition.statedNotObserved, ['advisory-baseline']);
});
