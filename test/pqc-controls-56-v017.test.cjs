'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { assessControls } = require('../lib/controls.cjs');
const { inspectPqcSecurity, buildCbom } = require('../lib/pqc-scan.cjs');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');
const {
  ADVISORY_BASELINE_AS_OF,
  ADVISORY_NOT_ANSWERED,
  NODE_MIN_VERSION_BY_MAJOR,
  assessAdvisoryVintage,
  inspectAdvisories,
} = require('../lib/advisories.cjs');
const { buildReadinessGate } = require('../lib/pqc-transition-evidence.cjs');
const { runDefense } = require('../scripts/pg-defense.cjs');
const {
  compositeSignatureFamily,
  rejectEncryptedPublicPem,
  verifyCombinerBinding,
  verifyCompositeAndBuffBinding,
  runRuntimeVerification,
} = require('../scripts/verify-pqc.cjs');

const nativePqc = typeof crypto.decapsulate === 'function';

test('v0.17.0: Control 56 static checks have JS AST and TS fallback parity without false positives', () => {
  for (const [ext, typeAnn] of [
    ['.js', ''],
    ['.ts', ': Record<string, unknown>'],
  ]) {
    const rsaSrc = `const opts${typeAnn} = { padding: crypto.constants.RSA_PKCS1_PADDING };`;
    assert.ok(
      inspectPqcSecurity(rsaSrc, 'src/rsa' + ext).some(
        (f) => f.control === '56' && /Reverse-Bleichenbacher|2026\/2414/.test(f.message),
      ),
      'RSA_PKCS1_PADDING ' + ext,
    );

    const encPemSrc = [
      'const pem = "-----BEGIN PUBLIC KEY-----\\nProc-Type: 4,ENCRYPTED\\nDEK-Info: AES-128-CBC,00\\n-----END PUBLIC KEY-----";',
      `const key${typeAnn} = crypto.createPublicKey(pem);`,
    ].join('\n');
    const pemF = inspectPqcSecurity(encPemSrc, 'src/pem' + ext);
    assert.ok(pemF.some((f) => f.control === '56' && /CVE-2026-143948/.test(f.message)), 'encPem 56 ' + ext);
    assert.ok(pemF.some((f) => f.control === '45' && /CVE-2026-143948/.test(f.message)), 'encPem 45 ' + ext);

    const renegSrc = [
      `const srv${typeAnn} = tls.createServer({`,
      '  requestCert: true,',
      '  rejectUnauthorized: false,',
      "  minVersion: 'TLSv1.2',",
      '});',
    ].join('\n');
    assert.ok(
      inspectPqcSecurity(renegSrc, 'src/mtls' + ext).some(
        (f) => f.control === '56' && /CVE-2026-143942/.test(f.message),
      ),
      'mTLS reneg ' + ext,
    );

    const safeTls13Mtls = [
      `const srv${typeAnn} = tls.createServer({`,
      '  requestCert: true,',
      '  rejectUnauthorized: false,',
      "  minVersion: 'TLSv1.3',",
      '});',
    ].join('\n');
    assert.ok(
      !inspectPqcSecurity(safeTls13Mtls, 'src/mtls-safe' + ext).some(
        (f) => f.control === '56' && /CVE-2026-143942/.test(f.message),
      ),
      'TLS 1.3 mTLS safe ' + ext,
    );

    const legacyTlsSrc = `const cfg${typeAnn} = { minVersion: 'TLSv1.1' };`;
    assert.ok(
      inspectPqcSecurity(legacyTlsSrc, 'src/legacy' + ext).some(
        (f) => f.control === '56' && /RFC 9846/.test(f.message),
      ),
      'RFC 9846 ' + ext,
    );

    const orVerifySrc = [
      "const oid = '1.3.6.1.5.5.7.6.39';",
      `const ok${typeAnn ? ': boolean' : ''} = verifyMlDsa(msg, sig1) || ed25519.verify(msg, sig2);`,
    ].join('\n');
    assert.ok(
      inspectPqcSecurity(orVerifySrc, 'src/comp' + ext).some(
        (f) => f.control === '56' && /RFC 10073|RFC 10082|BUFF/.test(f.message),
      ),
      'Composite OR ' + ext,
    );

    const andVerifySrc = [
      "const oid = '1.3.6.1.5.5.7.6.39';",
      `const ok${typeAnn ? ': boolean' : ''} = verifyMlDsa(msg, sig1) && ed25519.verify(msg, sig2);`,
    ].join('\n');
    assert.ok(
      !inspectPqcSecurity(andVerifySrc, 'src/comp-ok' + ext).some((f) => f.control === '56'),
      'Composite AND clean ' + ext,
    );
  }
});

test('v0.17.0: CVE-2026-143943 catches bracketed IPv6 host options without false-positiving RFC 3986 URIs', () => {
  for (const [file, code] of [
    ['src/db.js', "new Pool({ host: '[::1]' });"],
    ['src/db.ts', "const p: Pool = new Pool({ host: '[2001:db8::1]' });"],
  ]) {
    assert.ok(
      inspectJsSecurity(code, file).findings.some(
        (f) => f.control === '36' && /CVE-2026-143943/.test(f.message),
      ),
      file,
    );
  }
  const validUri = "new Pool({ connectionString: 'postgresql://app@[::1]:5432/db?sslmode=verify-full' });";
  assert.ok(
    !inspectJsSecurity(validUri, 'src/uri-v6.js').findings.some(
      (f) => f.control === '36' && /CVE-2026-143943/.test(f.message),
    ),
  );
  const unbracketed = "new Pool({ host: '::1' });";
  assert.deepEqual(inspectJsSecurity(unbracketed, 'src/v6-clean.js').findings, []);
});

test('v0.17.0: NIST CSOR / RFC 9909 / RFC 9882 OID classification fixes .20..31 SLH-DSA and .32..34 hash-ml-dsa', () => {
  for (const oid of [
    '2.16.840.1.101.3.4.3.17',
    '2.16.840.1.101.3.4.3.18',
    '2.16.840.1.101.3.4.3.19',
  ]) {
    assert.equal(compositeSignatureFamily(oid), 'ml-dsa', oid);
  }
  for (let arc = 20; arc <= 31; arc++) {
    assert.equal(compositeSignatureFamily('2.16.840.1.101.3.4.3.' + arc), 'slh-dsa', String(arc));
  }
  for (let arc = 32; arc <= 34; arc++) {
    assert.equal(compositeSignatureFamily('2.16.840.1.101.3.4.3.' + arc), 'hash-ml-dsa', String(arc));
  }
});

test('v0.17.0: runtime KEM MAL-BIND pk/ct binding, encrypted public PEM guard, and BUFF/strict-AND checks', async () => {
  const parts = {
    kMlkem: crypto.randomBytes(32),
    kX25519: crypto.randomBytes(32),
    cMlkem: crypto.randomBytes(1088),
    cX25519Eph: crypto.randomBytes(32),
    ekMlkem: crypto.randomBytes(1184),
    ekX25519Static: crypto.randomBytes(32),
  };
  const binding = verifyCombinerBinding(parts);
  assert.equal(binding.ok, true);
  assert.equal(binding.controls.pkBound, true);
  assert.equal(binding.controls.ctBound, true);

  const encPem = '-----BEGIN PUBLIC KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\nAAAA\n-----END PUBLIC KEY-----\n';
  assert.deepEqual(rejectEncryptedPublicPem(encPem), {
    ok: false,
    reason: 'encrypted-public-pem-rejected',
  });
  const plainPem = '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA\n-----END PUBLIC KEY-----\n';
  assert.equal(rejectEncryptedPublicPem(plainPem).ok, true);

  if (nativePqc) {
    const buff = await verifyCompositeAndBuffBinding();
    assert.equal(buff.ok, true);
    assert.equal(buff.controls.bothRequired, true);
    assert.equal(buff.controls.tamperPqRejected, true);
    assert.equal(buff.controls.tamperClassicalRejected, true);
    assert.equal(buff.controls.crossKeyContextRejected, true);
    assert.equal(buff.controls.unboundContextRejected, true);
    const rt = await runRuntimeVerification();
    assert.equal(rt.status, 'pass');
    assert.equal(rt.checks.combinerBinding.controls.pkBound, true);
    assert.equal(rt.checks.combinerBinding.controls.ctBound, true);
    assert.equal(rt.checks.compositeAndBuffBinding.ok, true);
    assert.equal(rt.checks.encryptedPublicPemGuard.ok, true);
    assert.equal(rt.checks.compositeSignatureFamily.slhDsaFirstOid, 'slh-dsa');
    assert.equal(rt.checks.compositeSignatureFamily.ok, true);
  }
});

test('v0.17.0: advisoryVintage, ADVISORY_NOT_ANSWERED, buildReadinessGate, and CBOM RFC baseline', (t) => {
  assert.equal(ADVISORY_BASELINE_AS_OF, '2026-12-11');
  assert.ok(Array.isArray(ADVISORY_NOT_ANSWERED) && ADVISORY_NOT_ANSWERED.length >= 3);
  assert.deepEqual(NODE_MIN_VERSION_BY_MAJOR[22], { major: 22, minor: 24, patch: 0 });
  assert.deepEqual(NODE_MIN_VERSION_BY_MAJOR[24], { major: 24, minor: 24, patch: 0 });
  assert.deepEqual(NODE_MIN_VERSION_BY_MAJOR[26], { major: 26, minor: 15, patch: 0 });

  const fresh = assessAdvisoryVintage(Date.parse('2026-12-15T00:00:00Z'));
  assert.equal(fresh.status, 'fresh');
  assert.equal(fresh.asOf, '2026-12-11');
  assert.equal(fresh.notAnswered.length, ADVISORY_NOT_ANSWERED.length);

  const stale = assessAdvisoryVintage(Date.parse('2027-04-01T00:00:00Z'));
  assert.equal(stale.status, 'stale');

  const future = assessAdvisoryVintage(Date.parse('2026-12-01T00:00:00Z'));
  assert.equal(future.status, 'future');

  // Readiness separation: descriptiveClaimAllowed can be true while claimAllowed stays false if any defect is open.
  const partialGate = buildReadinessGate(
    {
      covered: [{ defect: 'runtime-state', evidence: 'runtime' }],
      uncovered: [{ defect: 'service-certificate', evidence: 'external-evidence' }],
    },
    { status: 'fresh' },
    new Map([
      ['runtime', { status: 'pass', reason: null }],
      ['external-evidence', { status: 'not-observed', reason: 'requires_live_service_evidence' }],
    ]),
  );
  assert.equal(partialGate.claimAllowed, false);
  assert.equal(partialGate.descriptiveClaimAllowed, true);
  assert.equal(partialGate.verdict, 'descriptive_only');
  assert.equal(partialGate.basisCounts.measured_passed, 1);
  assert.equal(partialGate.basisCounts.not_observed, 3);

  const incompleteDirectGate = buildReadinessGate(
    {
      covered: [
        { defect: 'tls-key-exchange', evidence: 'loopback-tls' },
        { defect: 'certificate-signature', evidence: 'loopback-cert' },
        { defect: 'stored-signature', evidence: 'kat' },
        { defect: 'runtime-state', evidence: 'runtime' },
        { defect: 'advisory-baseline', evidence: 'advisory-baseline' },
      ],
      uncovered: [],
    },
    { status: 'fresh' },
    new Map([['runtime', { status: 'pass', reason: null }]]),
  );
  // F-07: direct caller cannot forge claimAllowed: true while external/not-observed classes remain uncovered.
  assert.equal(incompleteDirectGate.claimAllowed, false);
  assert.equal(incompleteDirectGate.basisCounts.not_observed, 3);

  const fullGate = buildReadinessGate(
    {
      covered: [
        { defect: 'tls-key-exchange', evidence: 'loopback-tls' },
        { defect: 'certificate-signature', evidence: 'loopback-cert' },
        { defect: 'stored-signature', evidence: 'kat' },
        { defect: 'runtime-state', evidence: 'runtime' },
        { defect: 'advisory-baseline', evidence: 'advisory-baseline' },
        { defect: 'service-certificate', evidence: 'external-evidence' },
        { defect: 'peer-policy', evidence: 'external-evidence' },
        { defect: 'version-pin-freshness', evidence: 'external-evidence' },
      ],
      uncovered: [],
    },
    { status: 'fresh' },
    new Map([['runtime', { status: 'pass', reason: null }]]),
  );
  assert.equal(fullGate.claimAllowed, true);
  assert.equal(fullGate.verdict, 'claim_ready');
  assert.equal(fullGate.basisCounts.not_observed, 0);
  assert.equal(fullGate.descriptiveClaimAllowed, true);

  // CBOM includes 2026 IETF finals
  const cbom = buildCbom([]);
  for (const rfc of ['RFC 9814', 'RFC 9846', 'RFC 9882', 'RFC 9909', 'RFC 10082']) {
    assert.ok(cbom.standardsBaseline.ietfFinal.includes(rfc), rfc);
  }

  // End-to-end check includes advisoryVintage and leaks zero canary tokens
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v017-e2e-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const canary = 'CANARY_V017_SECRET_TOKEN';
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'v017', dependencies: { pg: '8.20.0' } }));
  fs.writeFileSync(path.join(dir, 'Dockerfile'), `FROM node:24.23.0-alpine # ${canary}\n`);
  fs.writeFileSync(path.join(dir, 'tls.js'), `const o = { padding: crypto.constants.RSA_PKCS1_PADDING }; // ${canary}\n`);
  const report = runDefense('check', dir);
  assert.equal(report.controls.length, 61);
  assert.equal(report.advisoryVintage.asOf, '2026-12-11');
  assert.ok(report.findings.some((f) => f.control === '30' && /CVE-2026-143942/.test(f.message)));
  assert.ok(report.findings.some((f) => f.control === '56'));
  assert.ok(!JSON.stringify(report).includes(canary));
  assert.ok(assessControls([]).find((c) => c.id === '56'));
  assert.ok(inspectAdvisories('FROM node:24.23.0\n', 'Dockerfile').length === 1);
});

test('v0.17.0 audit regressions (F-01..F-07): X509 PEM guard, object-scoped mTLS, async/multiline OR-verify, private PEM/guard no-FP, vintage sync, zoned IPv6', () => {
  // F-01: OpenSSL legacy PEM labels (X509 CERTIFICATE / TRUSTED CERTIFICATE / X.509 CERTIFICATE) rejected.
  for (const label of ['X509 CERTIFICATE', 'TRUSTED CERTIFICATE', 'X.509 CERTIFICATE', 'RSA PUBLIC KEY']) {
    const pem = `-----BEGIN ${label}-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\nAAAA\n-----END ${label}-----\n`;
    assert.deepEqual(rejectEncryptedPublicPem(pem), { ok: false, reason: 'encrypted-public-pem-rejected' }, label);
    const staticFixture = `export const CERT = \`${pem}\`;\n`;
    assert.ok(
      inspectPqcSecurity(staticFixture, 'src/cert.js').some((f) => f.control === '56' && /CVE-2026-143948/.test(f.message)),
      'static ' + label,
    );
  }

  for (const [ext, typeAnn] of [
    ['.js', ''],
    ['.ts', ': unknown'],
  ]) {
    // F-02 (1): neighboring TLS 1.3 server must NOT suppress vulnerable TLS 1.2 mTLS server
    const crossServer = [
      `const vuln${typeAnn} = tls.createServer({ requestCert: true, rejectUnauthorized: false, minVersion: 'TLSv1.2' });`,
      `const other${typeAnn} = tls.createServer({ minVersion: 'TLSv1.3' });`,
    ].join('\n');
    assert.ok(
      inspectPqcSecurity(crossServer, 'src/cross' + ext).some((f) => f.control === '56' && /CVE-2026-143942/.test(f.message)),
      'F-02 crossServer ' + ext,
    );

    // F-02 (2): >10 lines between requestCert and rejectUnauthorized inside one object still caught
    const wideObj = [
      `const wide${typeAnn} = tls.createServer({`,
      '  requestCert: true,',
      ...Array.from({ length: 12 }, (_, idx) => `  prop${idx}: ${idx},`),
      '  rejectUnauthorized: false,',
      '});',
    ].join('\n');
    assert.ok(
      inspectPqcSecurity(wideObj, 'src/wide' + ext).some((f) => f.control === '56' && /CVE-2026-143942/.test(f.message)),
      'F-02 wideObj ' + ext,
    );

    // F-02 (3): hardened server (rejectUnauthorized: true) + separate client (rejectUnauthorized: false) must NOT FP
    const separateClient = [
      `const s1${typeAnn} = tls.createServer({ requestCert: true, rejectUnauthorized: true });`,
      `const c1${typeAnn} = tls.connect({ rejectUnauthorized: false });`,
    ].join('\n');
    assert.ok(
      !inspectPqcSecurity(separateClient, 'src/sep' + ext).some((f) => f.control === '56' && /CVE-2026-143942/.test(f.message)),
      'F-02 separateClient no-FP ' + ext,
    );

    // F-03: await, parenthesized await, multiline ||, and chained receiver on composite path
    const orCases = [
      `const oid = '1.3.6.1.5.5.7.6.39';\nasync function f(m${typeAnn}, s1${typeAnn}, s2${typeAnn}) { return await verifyMlDsa(m, s1) || await verifyEd(m, s2); }`,
      `const oid = '1.3.6.1.5.5.7.6.39';\nasync function f(m${typeAnn}, s1${typeAnn}, s2${typeAnn}) { return (await verifyMlDsa(m, s1)) || (await verifyEd(m, s2)); }`,
      `const oid = '1.3.6.1.5.5.7.6.39';\nconst ok${typeAnn} = verifyMlDsa(m, s1)\n  || ed25519.verify(m, s2);`,
      `const oid = '1.3.6.1.5.5.7.6.39';\nconst ok${typeAnn} = a.verify(m, s1) || this.crypto.verify(m, s2);`,
    ];
    for (const [idx, code] of orCases.entries()) {
      assert.ok(
        inspectPqcSecurity(code, `src/or-${idx}${ext}`).some((f) => f.control === '56' && /RFC 10073|RFC 10082|BUFF/.test(f.message)),
        `F-03 case ${idx} ${ext}`,
      );
    }

    // F-04: encrypted private key + verify() and defensive guard regex must NOT FP
    const encPrivKey = [
      'const privPem = "-----BEGIN RSA PRIVATE KEY-----\\nProc-Type: 4,ENCRYPTED\\nDEK-Info: AES-128-CBC,00\\n-----END RSA PRIVATE KEY-----";',
      `const ok${typeAnn} = crypto.verify(null, msg, pubKey, sig);`,
    ].join('\n');
    assert.ok(
      !inspectPqcSecurity(encPrivKey, 'src/priv' + ext).some((f) => f.control === '56' && /CVE-2026-143948/.test(f.message)),
      'F-04 privKey no-FP ' + ext,
    );

    const guardRegex = [
      `function safeLoad(pem${typeAnn ? ': string' : ''}) {`,
      '  if (/Proc-Type:\\s*4,\\s*ENCRYPTED|DEK-Info:/i.test(pem)) throw new Error("blocked");',
      '  return crypto.createPublicKey(pem);',
      '}',
    ].join('\n');
    assert.ok(
      !inspectPqcSecurity(guardRegex, 'src/guard' + ext).some((f) => f.control === '56' && /CVE-2026-143948/.test(f.message)),
      'F-04 guardRegex no-FP ' + ext,
    );

    // F-07: backtick template literal minVersion: `TLSv1.1` caught
    const tplLegacy = `const cfg${typeAnn} = { minVersion: \`TLSv1.1\` };`;
    assert.ok(
      inspectPqcSecurity(tplLegacy, 'src/tpl-tls' + ext).some((f) => f.control === '56' && /RFC 9846/.test(f.message)),
      'F-07 backtick TLSv1.1 ' + ext,
    );
  }

  // F-05: advisoryVintage respects custom asOf and exact day-45+1h boundary matching assessBaseline
  const day45Plus1h = assessAdvisoryVintage({
    asOf: '2026-12-11',
    nowMs: Date.parse('2027-01-25T01:00:00Z'),
    maxAgeDays: 45,
  });
  assert.equal(day45Plus1h.status, 'stale');
  const cliOld = require('node:child_process').spawnSync(
    process.execPath,
    [path.resolve(__dirname, '../scripts/verify-pqc.cjs'), '--runtime', '--baseline-as-of', '2026-01-01', '--json'],
    { encoding: 'utf8' },
  );
  const parsedOld = JSON.parse(cliOld.stdout);
  assert.equal(parsedOld.evidence.advisoryVintage.asOf, '2026-01-01');
  assert.equal(parsedOld.evidence.advisoryVintage.status, 'stale');

  // F-06: zoned bracketed IPv6 host literals caught in JS & TS
  for (const [file, code] of [
    ['src/zone.js', "new Pool({ host: '[fe80::1%eth0]' });"],
    ['src/zone.ts', "const p: Pool = new Pool({ host: '[fe80::1%25eth0]' });"],
  ]) {
    assert.ok(
      inspectJsSecurity(code, file).findings.some((f) => f.control === '36' && /CVE-2026-143943/.test(f.message)),
      'F-06 ' + file,
    );
  }

  // F-08: repeated composite OR-verify calls on 2 lines must scale linearly O(N)
  const heavyOrTs = "const oid: string = '1.3.6.1.5.5.7.6.39';\n" + 'verify(a)||verify(b);'.repeat(8000);
  const t0 = process.hrtime.bigint();
  const heavyFindings = inspectPqcSecurity(heavyOrTs, 'src/heavy-or.ts');
  const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
  assert.ok(heavyFindings.some((f) => f.control === '56' && f.line === 2));
  assert.ok(elapsedMs < 500, `F-08 expected linear <500ms, got ${elapsedMs.toFixed(1)}ms`);

  // F-09: TS nested multiline object preserves exact 1-based line and regex literal /'/ does not desync quotes
  const nestedTs = [
    'const re: RegExp = /\'/;',
    'const srv: unknown = tls.createServer({',
    '  extra: {',
    '    a: 1,',
    '    b: 2,',
    '  },',
    '  requestCert: true,',
    '  rejectUnauthorized: false,',
    '});',
  ].join('\n');
  const nestedFindings = inspectPqcSecurity(nestedTs, 'src/nested-mtls.ts').filter(
    (f) => f.control === '56' && /CVE-2026-143942/.test(f.message),
  );
  assert.equal(nestedFindings.length, 1);
  assert.equal(nestedFindings[0].line, 7);
});
