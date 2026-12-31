'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const { runWycheproofMlDsaKat } = require('../lib/mldsa-kat.cjs');
const { runHpkeMlKemKat } = require('../lib/hpke-kat.cjs');
const {
  ADVISORY_BASELINE_AS_OF,
  OPENSSL_ADVISORIES,
  classifyOpenSslAdvisoryVersion,
  classifyNodeAdvisoryVersion,
  collectPqcRuntimeEvidence,
} = require('../lib/pqc-runtime-evidence.cjs');
const {
  ADVISORY_BASELINE_AS_OF: ADV_BASELINE,
  NODE_MIN_VERSION_BY_MAJOR,
  inspectAdvisories,
} = require('../lib/advisories.cjs');
const { inspectPqcSecurity } = require('../lib/pqc-scan.cjs');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');
const {
  ctxCommitTag,
  runRuntimeVerification,
  runLoopbackTlsVerification,
  runAcvpVerification,
} = require('../scripts/verify-pqc.cjs');
const { assertLinear } = require('./linear-time.test.cjs');

const nativePqc = typeof crypto.decapsulate === 'function';

test('C1: Wycheproof ML-DSA-44/65/87 and HPKE-ML-KEM-768 KAT modules verify valid and negative-control vectors', () => {
  const mldsa = runWycheproofMlDsaKat();
  const hpke = runHpkeMlKemKat();
  if (!nativePqc) {
    assert.equal(mldsa.status, 'unsupported-runtime');
    assert.equal(mldsa.total, 6);
    assert.equal(hpke.status, 'unsupported-runtime');
    assert.equal(hpke.total, 5);
    return;
  }
  assert.equal(mldsa.status, 'pass');
  assert.equal(mldsa.total, 6);
  assert.equal(mldsa.passed, 6);
  assert.equal(mldsa.validPassed, 3);
  assert.equal(mldsa.negativeRejected, 3);
  assert.equal(mldsa.mismatches, 0);

  assert.equal(hpke.status, 'pass');
  assert.equal(hpke.total, 5);
  assert.equal(hpke.passed, 5);
  assert.equal(hpke.validPassed, 2);
  assert.equal(hpke.negativeRejected, 3);
  assert.equal(hpke.mismatches, 0);
});

test('C1: SLH-DSA ACVP verifier covers valid, negative-control, malformed fail-closed, and partial preHash groups', { skip: !nativePqc }, (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-slhdsa-acvp-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const kp = crypto.generateKeyPairSync('slh-dsa-sha2-128s');
  const pk = kp.publicKey.export({ format: 'raw-public' }).toString('hex');
  const msg = Buffer.from('slh-dsa-acvp-msg');
  const ctx = Buffer.from('slh-ctx');
  const sig = crypto.sign(null, msg, { key: kp.privateKey, context: ctx });
  const badSig = Buffer.from(sig);
  badSig[0] ^= 0x01;

  const pFile = path.join(dir, 'prompt.json');
  const eFile = path.join(dir, 'expected.json');
  fs.writeFileSync(
    pFile,
    JSON.stringify({
      algorithm: 'SLH-DSA',
      mode: 'sigVer',
      testGroups: [
        {
          tgId: 1,
          parameterSet: 'SLH-DSA-SHA2-128s',
          signatureInterface: 'external',
          preHash: 'pure',
          tests: [
            { tcId: 1, pk, message: msg.toString('hex'), context: ctx.toString('hex'), signature: sig.toString('hex') },
            { tcId: 2, pk, message: msg.toString('hex'), context: ctx.toString('hex'), signature: badSig.toString('hex') },
          ],
        },
      ],
    }),
  );
  fs.writeFileSync(
    eFile,
    JSON.stringify({
      testGroups: [{ tgId: 1, tests: [{ tcId: 1, testPassed: true }, { tcId: 2, testPassed: false }] }],
    }),
  );
  const okRes = runAcvpVerification(pFile, eFile);
  assert.equal(okRes.status, 'pass');
  assert.equal(okRes.algorithm, 'SLH-DSA');
  assert.equal(okRes.passed, 2);

  // Malformed public key must NOT substantiate testPassed: false
  const pBad = path.join(dir, 'bad-prompt.json');
  const eBad = path.join(dir, 'bad-expected.json');
  fs.writeFileSync(
    pBad,
    JSON.stringify({
      algorithm: 'SLH-DSA',
      mode: 'sigVer',
      testGroups: [
        {
          tgId: 1,
          parameterSet: 'SLH-DSA-SHA2-128s',
          signatureInterface: 'external',
          preHash: 'pure',
          tests: [{ tcId: 1, pk: '0011', message: msg.toString('hex'), signature: sig.toString('hex') }],
        },
      ],
    }),
  );
  fs.writeFileSync(eBad, JSON.stringify({ testGroups: [{ tgId: 1, tests: [{ tcId: 1, testPassed: false }] }] }));
  const badRes = runAcvpVerification(pBad, eBad);
  assert.equal(badRes.status, 'fail');
  assert.equal(badRes.mismatches, 1);

  // Unsupported preHash group yields partial status
  const pPart = path.join(dir, 'part-prompt.json');
  const ePart = path.join(dir, 'part-expected.json');
  fs.writeFileSync(
    pPart,
    JSON.stringify({
      algorithm: 'SLH-DSA',
      mode: 'sigVer',
      testGroups: [
        {
          tgId: 1,
          parameterSet: 'SLH-DSA-SHA2-128s',
          signatureInterface: 'external',
          preHash: 'pure',
          tests: [{ tcId: 1, pk, message: msg.toString('hex'), context: ctx.toString('hex'), signature: sig.toString('hex') }],
        },
        {
          tgId: 2,
          parameterSet: 'SLH-DSA-SHA2-128s',
          signatureInterface: 'external',
          preHash: 'preHash',
          tests: [{ tcId: 2 }],
        },
      ],
    }),
  );
  fs.writeFileSync(
    ePart,
    JSON.stringify({
      testGroups: [
        { tgId: 1, tests: [{ tcId: 1, testPassed: true }] },
        { tgId: 2, tests: [{ tcId: 2, testPassed: true }] },
      ],
    }),
  );
  const partRes = runAcvpVerification(pPart, ePart);
  assert.equal(partRes.status, 'partial');
  assert.equal(partRes.skippedGroups, 1);
  assert.equal(partRes.passed, 1);
});

test('C1: bundled NIST ML-DSA & SLH-DSA fixtures pass ACVP verification and crosscheck-mldsa enforces argv usage', () => {
  const fixturesRoot = path.resolve(__dirname, 'fixtures');
  const mldsaRes = runAcvpVerification(
    path.join(fixturesRoot, 'mldsa-acvp', 'prompt.json'),
    path.join(fixturesRoot, 'mldsa-acvp', 'expectedResults.json'),
  );
  const slhdsaRes = runAcvpVerification(
    path.join(fixturesRoot, 'slhdsa-acvp', 'prompt.json'),
    path.join(fixturesRoot, 'slhdsa-acvp', 'expectedResults.json'),
  );
  if (nativePqc) {
    assert.equal(mldsaRes.status, 'pass');
    assert.equal(mldsaRes.passed, 6);
    assert.equal(slhdsaRes.status, 'pass');
    assert.equal(slhdsaRes.passed, 4);
  } else {
    assert.equal(mldsaRes.status, 'unsupported-runtime');
    assert.equal(slhdsaRes.status, 'unsupported-runtime');
  }
  const cc = spawnSync(process.execPath, [path.resolve(__dirname, '../scripts/crosscheck-mldsa.cjs')], {
    encoding: 'utf8',
  });
  assert.equal(cc.status, 1);
  assert.match(cc.stderr, /Usage:/);
});

test('C2: OpenSSL 19-CVE matrix, Node.js Dec 2026 baseline, and advisoryBaselineAsOf classify exact upstream ranges', () => {
  assert.equal(ADVISORY_BASELINE_AS_OF, '2026-12-30');
  assert.equal(ADV_BASELINE, '2026-12-30');

  const byId = new Map(OPENSSL_ADVISORIES.map((a) => [a.id, a]));
  assert.equal(classifyOpenSslAdvisoryVersion('3.5.5', byId.get('CVE-2026-2673').fixedByBranch), 'within-listed-range');
  assert.equal(classifyOpenSslAdvisoryVersion('3.5.6', byId.get('CVE-2026-2673').fixedByBranch), 'outside-listed-ranges');
  assert.equal(classifyOpenSslAdvisoryVersion('3.6.1', byId.get('CVE-2026-2673').fixedByBranch), 'within-listed-range');
  assert.equal(classifyOpenSslAdvisoryVersion('3.6.2', byId.get('CVE-2026-2673').fixedByBranch), 'outside-listed-ranges');

  assert.equal(classifyOpenSslAdvisoryVersion('3.5.6', byId.get('CVE-2026-34182').fixedByBranch), 'within-listed-range');
  assert.equal(classifyOpenSslAdvisoryVersion('3.5.7', byId.get('CVE-2026-34182').fixedByBranch), 'outside-listed-ranges');
  assert.equal(classifyOpenSslAdvisoryVersion('4.0.0', byId.get('CVE-2026-34182').fixedByBranch), 'within-listed-range');
  assert.equal(classifyOpenSslAdvisoryVersion('4.0.1', byId.get('CVE-2026-34182').fixedByBranch), 'outside-listed-ranges');

  assert.equal(classifyOpenSslAdvisoryVersion('3.5.9', byId.get('CVE-2026-88823').fixedByBranch), 'within-listed-range');
  assert.equal(classifyOpenSslAdvisoryVersion('3.5.10', byId.get('CVE-2026-88823').fixedByBranch), 'outside-listed-ranges');

  assert.equal(classifyOpenSslAdvisoryVersion('3.5.9', byId.get('CVE-2026-120665').fixedByBranch), 'outside-listed-ranges');
  assert.equal(classifyOpenSslAdvisoryVersion('4.0.3', byId.get('CVE-2026-120665').fixedByBranch), 'within-listed-range');
  assert.equal(classifyOpenSslAdvisoryVersion('4.0.4', byId.get('CVE-2026-120665').fixedByBranch), 'outside-listed-ranges');

  assert.equal(classifyOpenSslAdvisoryVersion('3.5.9', byId.get('CVE-2026-84786').fixedByBranch), 'within-listed-range');
  assert.equal(classifyOpenSslAdvisoryVersion('3.5.10', byId.get('CVE-2026-84786').fixedByBranch), 'outside-listed-ranges');
  assert.equal(classifyOpenSslAdvisoryVersion('3.0.23', byId.get('CVE-2026-84786').fixedByBranch), 'within-listed-range');
  assert.equal(classifyOpenSslAdvisoryVersion('3.0.24', byId.get('CVE-2026-84786').fixedByBranch), 'outside-listed-ranges');

  assert.equal(classifyNodeAdvisoryVersion('20.19.0'), 'end-of-life-major');
  assert.equal(classifyNodeAdvisoryVersion('22.23.9'), 'within-listed-range');
  assert.equal(classifyNodeAdvisoryVersion('22.24.0'), 'outside-listed-ranges');
  assert.equal(classifyNodeAdvisoryVersion('23.11.0'), 'within-listed-range');
  assert.equal(classifyNodeAdvisoryVersion('24.23.9'), 'within-listed-range');
  assert.equal(classifyNodeAdvisoryVersion('24.24.0'), 'outside-listed-ranges');
  assert.equal(classifyNodeAdvisoryVersion('25.1.0'), 'within-listed-range');
  assert.equal(classifyNodeAdvisoryVersion('26.14.9'), 'within-listed-range');
  assert.equal(classifyNodeAdvisoryVersion('26.15.0'), 'within-listed-range');
  assert.equal(classifyNodeAdvisoryVersion('26.15.1'), 'outside-listed-ranges');
  assert.equal(classifyNodeAdvisoryVersion('26.15'), 'unknown');
  assert.equal(classifyNodeAdvisoryVersion('invalid'), 'unknown');

  const ev = collectPqcRuntimeEvidence();
  assert.equal(ev.advisoryBaselineAsOf, '2026-12-30');
  assert.equal(ev.advisories.length, 19);
  assert.equal(ev.nodeAdvisories.baselineAsOf, '2026-12-30');
  assert.equal(ev.nodeAdvisories.upstreamVersionRange, classifyNodeAdvisoryVersion(process.versions.node));
  assert.ok(ev.nodeAdvisories.cves.includes('CVE-2026-143937'));
  assert.ok(ev.nodeAdvisories.cves.includes('CVE-2026-123864'));
  assert.ok(ev.nodeAdvisories.cves.includes('CVE-2026-143942'));
  assert.ok(ev.nodeAdvisories.cves.includes('CVE-2026-143943'));
  assert.ok(ev.nodeAdvisories.cves.includes('CVE-2026-143948'));
});

test('C2: inspectAdvisories flags EOL/unpatched Node.js images and keeps supported floating majors clean without leakage', () => {
  assert.deepEqual(NODE_MIN_VERSION_BY_MAJOR[24], { major: 24, minor: 24, patch: 0 });

  for (const img of [
    'node:20',
    'node:20.19.0-alpine',
    'node:18-slim',
    'node:23.11.0',
    'node:25.0.0',
  ]) {
    const f = inspectAdvisories('FROM ' + img + '\n', 'Dockerfile');
    assert.equal(f.length, 1, img);
    assert.equal(f[0].control, '30');
    assert.match(f[0].message, /end-of-life or unsupported/i);
  }

  for (const img of [
    'node:22.23.9-alpine',
    'node:22.23',
    'node:24.22.3-bookworm',
    'node:24.23',
    'node:26.14.0',
    'ghcr.io/canary-org/node:24.23.2-slim',
  ]) {
    const f = inspectAdvisories('services:\n  api:\n    image: "' + img + '"\n', 'docker-compose.yml');
    assert.equal(f.length, 1, img);
    assert.equal(f[0].line, 3);
    assert.match(f[0].message, /CVE-2026-143942/);
    assert.ok(!f[0].message.includes('canary-org'), 'registry leaked');
    assert.ok(!f[0].message.includes('24.23.2'), 'raw version leaked');
  }

  for (const clean of [
    'node:22',
    'node:22-alpine',
    'node:22.24',
    'node:22.24.0-alpine',
    'node:24',
    'node:24-slim',
    'node:24.24',
    'node:24.24.0-bookworm',
    'node:26.15.1',
    'my-node:18',
  ]) {
    assert.deepEqual(inspectAdvisories('FROM ' + clean + '\n', 'Dockerfile'), [], clean);
  }
  // v0.32.0: a tag without a version number is reported as unresolved instead of passing silently.
  const lts = inspectAdvisories('FROM node:lts\n', 'Dockerfile');
  assert.equal(lts.length, 1);
  assert.match(lts[0].message, /the version check did not run/);

  const exact = inspectAdvisories('FROM node:26.15.0\n', 'Dockerfile');
  assert.equal(exact.length, 1);
  assert.match(exact[0].message, /CVE-2026-143945/);
  for (const tag of ['26', '26.15']) {
    const floating = inspectAdvisories('FROM node:' + tag + '\n', 'Dockerfile');
    assert.equal(floating.length, 1);
    assert.match(floating[0].message, /does not establish/);
  }
  assert.ok(!inspectAdvisories('FROM node:24.23.9\n', 'Dockerfile')[0].message.includes('143945'));
  assert.equal(collectPqcRuntimeEvidence().nodeAdvisories.branchAdvisories[0].major, 26);

  // Linear-time stress check for NODE_IMAGE_RE
  assertLinear(65536, (parts, measure) => {
    const longLine = 'FROM ' + 'a/'.repeat(parts) + 'node:24.22.1';
    measure('NODE_IMAGE_RE', () => inspectAdvisories(longLine, 'Dockerfile'));
  });
});

test('C2: PQC DEFAULT group tuple flattening (CVE-2026-2673) and non-canonical IPv4/NUL host checks (CVE-2026-105482/105483/106069)', () => {
  assert.ok(
    inspectPqcSecurity("ssl_groups = 'X25519MLKEM768:DEFAULT'\n", 'postgresql.conf').some(
      (f) => f.control === '39' && /CVE-2026-2673/.test(f.message),
    ),
  );
  assert.ok(
    inspectPqcSecurity('ssl_ecdh_curve X25519MLKEM768:DEFAULT;\n', 'nginx.conf').some(
      (f) => f.control === '39' && /CVE-2026-2673/.test(f.message),
    ),
  );
  assert.ok(
    inspectPqcSecurity('ssl-default-bind-curves DEFAULT:X25519MLKEM768\n', 'haproxy.cfg').some(
      (f) => f.control === '39' && /CVE-2026-2673/.test(f.message),
    ),
  );
  for (const [file, code] of [
    ['src/tls.js', "const tls = { minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:DEFAULT' };"],
    ['src/tls.ts', "const tls: { minVersion: string; ecdhCurve: string } = { minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:DEFAULT' };"],
  ]) {
    assert.ok(
      inspectPqcSecurity(code, file).some((f) => f.control === '39' && /CVE-2026-2673/.test(f.message)),
      file,
    );
  }

  // Non-canonical IPv4 and NUL host literals in JS AST & TS fallback
  const badHosts = [
    ["new Pool({ host: '１２７．０．０．１' });", /CVE-2026-105483/],
    ["new Pool({ host: '0177.0.0.1' });", /CVE-2026-106069/],
    ["new Pool({ host: '0x7f000001' });", /CVE-2026-106069/],
    ["new Pool({ host: 'db.internal\\u0000.evil' });", /CVE-2026-105482/],
    ["const u = 'postgresql://app@0177.0.0.1:5432/db?sslmode=verify-full';", /CVE-2026-106069/],
    ["const u = 'postgresql://app@db.internal%00.evil:5432/db?sslmode=verify-full';", /CVE-2026-105482/],
  ];
  for (const [src, re] of badHosts) {
    const res = inspectJsSecurity(src, 'src/db.js');
    assert.ok(res.findings.some((f) => f.control === '36' && re.test(f.message)), src);
    assert.ok(!JSON.stringify(res.findings).includes('0177.0.0.1'));
    assert.ok(!JSON.stringify(res.findings).includes('0x7f000001'));
  }
  const tsBadHost = "const p: Pool = new Pool({ host: '0177.0.0.1' });";
  assert.ok(inspectJsSecurity(tsBadHost, 'src/db.ts').findings.some((f) => f.control === '36' && /CVE-2026-106069/.test(f.message)));

  const cleanHosts = "new Pool({ host: '127.0.0.1' }); new Pool({ host: '10.0.0.1' }); new Pool({ host: '0.0.0.0' }); new Pool({ host: 'db.internal' });";
  assert.deepEqual(inspectJsSecurity(cleanHosts, 'src/clean-hosts.js').findings, []);
});

test('C3: AEAD static analysis catches short authTagLength, static IV, unauthenticated decipher, and AES-GCM-SIV empty/multi AAD in JS & TS', () => {
  for (const [ext, decl] of [['.js', 'const'], ['.ts', 'const val: unknown = 1; const']]) {
    const shortTag = `${decl} c = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 4 }); c.setAAD(aad);`;
    assert.ok(
      inspectPqcSecurity(shortTag, 'a' + ext).some((f) => f.control === '42' && /authTagLength below 16/.test(f.message)),
      'shortTag ' + ext,
    );

    const staticIv = `${decl} c = crypto.createCipheriv('aes-256-gcm', key, Buffer.alloc(12)); c.setAAD(aad);`;
    assert.ok(
      inspectPqcSecurity(staticIv, 'b' + ext).some((f) => f.control === '42' && /static or all-zero IV/.test(f.message)),
      'staticIv ' + ext,
    );

    const noFinal = `${decl} d = crypto.createDecipheriv('aes-256-gcm', key, iv); d.setAAD(aad); d.setAuthTag(tag); const pt = d.update(ct);`;
    assert.ok(
      inspectPqcSecurity(noFinal, 'c' + ext).some((f) => f.control === '42' && /without final\(\)/.test(f.message)),
      'noFinal ' + ext,
    );

    const noTag = `${decl} d = crypto.createDecipheriv('aes-256-gcm', key, iv); d.setAAD(aad); d.update(ct); d.final();`;
    assert.ok(
      inspectPqcSecurity(noTag, 'd' + ext).some((f) => f.control === '42' && /without setAuthTag\(\)/.test(f.message)),
      'noTag ' + ext,
    );

    const gcmSivEmpty = `${decl} c = crypto.createCipheriv('aes-256-gcm-siv', key, iv); c.setAAD(aad); c.setAAD(Buffer.alloc(0));`;
    const sivF = inspectPqcSecurity(gcmSivEmpty, 'e' + ext);
    assert.ok(sivF.some((f) => f.control === '42' && /zero-length AAD/.test(f.message)), 'gcmSivEmpty ' + ext);
    assert.ok(sivF.some((f) => f.control === '42' && /Multiple AES-GCM-SIV/.test(f.message)), 'gcmSivMulti ' + ext);

    const cleanFlow = [
      `${decl} c = crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12), { authTagLength: 16 });`,
      'c.setAAD(aad);',
      'const ct = Buffer.concat([c.update(pt), c.final()]);',
      'const tag = c.getAuthTag();',
      "const d = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });",
      'd.setAAD(aad);',
      'd.setAuthTag(tag);',
      'const out = Buffer.concat([d.update(ct), d.final()]);',
    ].join('\n');
    assert.deepEqual(inspectPqcSecurity(cleanFlow, 'clean' + ext), [], 'cleanFlow ' + ext);
  }
});

test('C3: ctxCommitTag binds key, nonce, AAD, and GCM tag and runtime verification checks CTX negative controls', async () => {
  const k1 = crypto.randomBytes(32);
  const k2 = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const aad = Buffer.from('table|1|col|v1');
  const tag = crypto.randomBytes(16);
  const t1 = ctxCommitTag(k1, iv, aad, tag);
  assert.equal(t1.length, 48);
  assert.ok(t1.equals(ctxCommitTag(k1, iv, aad, tag)));
  assert.equal(t1.equals(ctxCommitTag(k2, iv, aad, tag)), false);
  assert.equal(t1.equals(ctxCommitTag(k1, iv, Buffer.from('table|2|col|v1'), tag)), false);
  assert.throws(() => ctxCommitTag(Buffer.alloc(16), iv, aad, tag), TypeError);
  assert.throws(() => ctxCommitTag(k1, Buffer.alloc(12), aad, Buffer.alloc(4)), TypeError);

  const rt = await runRuntimeVerification();
  if (rt.pqcNativeSupported) {
    assert.equal(rt.status, 'pass');
    assert.equal(rt.checks.committingAeadCtx.ok, true);
    assert.equal(rt.checks.committingAeadCtx.wrongKeyRejected, true);
    assert.equal(rt.checks.committingAeadCtx.tamperedTagRejected, true);
    assert.equal(rt.checks.committingAeadCtx.wrongAadRejected, true);
  }
});

test('C4: loopback TLS verifies ML-DSA-65 X.509 cert + RFC 9266 tls-exporter + UTA diagnostics, and Control 40 flags RFC 5929 on ML-DSA', async () => {
  for (const [file, code] of [
    ['src/cb.js', "const certType = 'ml-dsa-65'; const binding = 'tls-server-end-point';"],
    ['src/cb.ts', "const certType: string = 'ml-dsa-65'; const binding: string = 'tls-server-end-point';"],
  ]) {
    assert.ok(
      inspectPqcSecurity(code, file).some((f) => f.control === '40' && /RFC 9266/.test(f.message)),
      file,
    );
  }
  const cleanExporter = "const certType = 'ml-dsa-65'; const binding = 'tls-server-end-point'; const exp = sock.exportKeyingMaterial(32, 'EXPORTER-Channel-Binding');";
  assert.deepEqual(inspectPqcSecurity(cleanExporter, 'src/cb-ok.js'), []);

  if (!nativePqc) return;
  const tlsRes = await runLoopbackTlsVerification();
  if (tlsRes.status === 'skipped') return;
  assert.equal(tlsRes.status, 'pass', JSON.stringify(tlsRes, null, 2));
  assert.equal(tlsRes.defaultGroupProbe.advisory, 'CVE-2026-2673');
  if (tlsRes.mlDsa65Certificate.status === 'pass') {
    assert.equal(tlsRes.mlDsa65Certificate.rfc, 'RFC 9881');
    assert.equal(tlsRes.mlDsa65Certificate.authorized, true);
    assert.equal(tlsRes.mlDsa65Certificate.negotiatedGroup, 'X25519MLKEM768');
    assert.equal(tlsRes.mlDsa65Certificate.tlsExporter.ok, true);
    assert.equal(tlsRes.mlDsa65Certificate.tlsExporter.bytes, 32);
    assert.equal(tlsRes.mlDsa65Certificate.fragmentationDiagnostics.exceedsSingleMtu, null);
    assert.equal(tlsRes.mlDsa65Certificate.fragmentationDiagnostics.exceedsAssumedSingleTcpPayload, true);
    assert.equal(tlsRes.mlDsa65Certificate.fragmentationDiagnostics.pathMtu.status, 'not-measured');
    assert.doesNotMatch(JSON.stringify(tlsRes), /[0-9a-f]{64}/i);
  } else {
    assert.equal(tlsRes.mlDsa65Certificate.status, 'skipped');
  }
});

test('Audit regressions: TS nested commas/multiline AEAD, per-binding GCM-SIV/decipher, decimal-first IPv4, TS NUL/multiline hosts, lowercase default & openssl.cnf Groups', () => {
  // F1: TS nested comma in key arg does NOT FP static IV; deriveKey(a, b) + Buffer.alloc(12) and multiline TS ARE caught.
  const tsCleanComma = "const keyHex: string = k;\nconst c = crypto.createCipheriv('aes-256-gcm', Buffer.from(keyHex, 'hex'), crypto.randomBytes(12));\nc.setAAD(aad);";
  assert.deepEqual(inspectPqcSecurity(tsCleanComma, 'src/clean-comma.ts'), []);

  const tsBadComma = "const a: string = 'x';\nconst c = crypto.createCipheriv('aes-256-gcm', deriveKey(a, b), Buffer.alloc(12));\nc.setAAD(aad);";
  assert.ok(inspectPqcSecurity(tsBadComma, 'src/bad-comma.ts').some((f) => f.control === '42' && /static or all-zero IV/.test(f.message)));

  const tsMultiline = [
    'const key: Buffer = getKey();',
    'const c = crypto.createCipheriv(',
    "  'aes-256-gcm',",
    '  key,',
    '  Buffer.alloc(12),',
    '  { authTagLength: 4 },',
    ');',
    'c.setAAD(aad);',
  ].join('\n');
  const mlF = inspectPqcSecurity(tsMultiline, 'src/multiline.ts');
  assert.ok(mlF.some((f) => f.control === '42' && /static or all-zero IV/.test(f.message)));
  assert.ok(mlF.some((f) => f.control === '42' && /authTagLength below 16/.test(f.message)));

  // F2: template-literal algorithm, unrelated .final() cannot mask missing AEAD final(), clean encrypt+decrypt GCM-SIV produces 0 FPs,
  // clean decrypt + piped cipher + hash.update produces 0 FPs, and setAAD("'") is clean while allocUnsafe(0)/Buffer.from('', 'utf8')/Uint8Array.of() are caught.
  for (const [ext, decl] of [['.js', 'const'], ['.ts', 'const tagLen: number = 16; const']]) {
    const tplNoFinal = `${decl} d = crypto.createDecipheriv(\`aes-256-gcm\`, key, iv);\nd.setAAD(aad); d.setAuthTag(tag);\nconst pt = d.update(ct);\nconst legacy = crypto.createDecipheriv('aes-256-cbc', k2, iv2); legacy.final();`;
    assert.ok(
      inspectPqcSecurity(tplNoFinal, 'tpl' + ext).some((f) => f.control === '42' && /without final\(\)/.test(f.message)),
      'tplNoFinal ' + ext,
    );

    const cleanGcmSivPair = [
      `${decl} c = crypto.createCipheriv('aes-256-gcm-siv', key, iv);`,
      'c.setAAD(aad);',
      'const ct = Buffer.concat([c.update(pt), c.final()]);',
      'const tag = c.getAuthTag();',
      "const d = crypto.createDecipheriv('aes-256-gcm-siv', key, iv);",
      'd.setAAD(aad);',
      'd.setAuthTag(tag);',
      'const out = Buffer.concat([d.update(ct), d.final()]);',
    ].join('\n');
    assert.deepEqual(inspectPqcSecurity(cleanGcmSivPair, 'siv-clean' + ext), [], 'cleanGcmSivPair ' + ext);

    const cleanPipeAndHash = [
      `${decl} c = crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12));`,
      'c.setAAD(aad); src.pipe(c).pipe(dst);',
      "const h = crypto.createHash('sha384').update(aad).digest();",
      "const d = crypto.createDecipheriv('aes-256-gcm', key, iv);",
      'd.setAAD(aad); d.setAuthTag(tag);',
      'const out = Buffer.concat([d.update(ct), d.final()]);',
    ].join('\n');
    assert.deepEqual(inspectPqcSecurity(cleanPipeAndHash, 'pipe-clean' + ext), [], 'cleanPipeAndHash ' + ext);

    const quoteAadClean = `${decl} c = crypto.createCipheriv('aes-256-gcm-siv', key, iv); c.setAAD("'");`;
    assert.deepEqual(inspectPqcSecurity(quoteAadClean, 'quote-aad' + ext), [], 'quoteAadClean ' + ext);

    for (const emptyExpr of ["Buffer.from('', 'utf8')", 'Buffer.allocUnsafe(0)', 'Uint8Array.of()', 'Uint8Array.from([])']) {
      const emptySrc = `${decl} c = crypto.createCipheriv('aes-256-gcm-siv', key, iv); c.setAAD(${emptyExpr});`;
      assert.ok(
        inspectPqcSecurity(emptySrc, 'empty-siv' + ext).some((f) => f.control === '42' && /zero-length AAD/.test(f.message)),
        `${emptyExpr} ${ext}`,
      );
    }
  }

  // F3: decimal-first non-canonical IPv4 and shorthand/integer IPv4 in JS & TS
  for (const badIp of ['127.0.0.0x1', '127.0x000001', '127.0.01', '127.0.0.0177', '127.1', '2130706433']) {
    assert.ok(
      inspectJsSecurity(`new Pool({ host: '${badIp}' });`, 'src/ip.js').findings.some((f) => f.control === '36' && /CVE-2026-106069/.test(f.message)),
      'js ' + badIp,
    );
    assert.ok(
      inspectJsSecurity(`const p: Pool = new Pool({ host: '${badIp}' });`, 'src/ip.ts').findings.some((f) => f.control === '36' && /CVE-2026-106069/.test(f.message)),
      'ts ' + badIp,
    );
  }

  // F4: TS NUL escapes (\u0000/\x00/\0), portless/pathless octal/hex URIs, multiline Pool, new pg.Pool, second URI on one line
  const tsHostCases = [
    ["const p: Pool = new Pool({ host: 'db.internal\\u0000.evil' });", /CVE-2026-105482/],
    ["const p: Pool = new Pool({ host: 'db.internal\\x00.evil' });", /CVE-2026-105482/],
    ["const u: string = 'postgresql://db.internal\\u0000.evil/db';", /CVE-2026-105482/],
    ["const u: string = 'postgresql://0177.0.0.1';", /CVE-2026-106069/],
    ["const u: string = 'postgresql://0x7f000001';", /CVE-2026-106069/],
    ["const p: Pool = new Pool({\n  host: '0177.0.0.1',\n});", /CVE-2026-106069/],
    ["const p: Pool = new pg.Pool({ host: '0177.0.0.1' });", /CVE-2026-106069/],
    ["const a: string = 'postgresql://127.0.0.1/a'; const b: string = 'postgresql://0177.0.0.1/b';", /CVE-2026-106069/],
  ];
  for (const [src, re] of tsHostCases) {
    assert.ok(
      inspectJsSecurity(src, 'src/ts-host.ts').findings.some((f) => f.control === '36' && re.test(f.message)),
      src,
    );
  }

  // F5: lowercase/mixed-case default and openssl.cnf Groups = ...DEFAULT
  assert.ok(
    inspectPqcSecurity("ssl_groups = 'X25519MLKEM768:default'\n", 'postgresql.conf').some((f) => f.control === '39' && /CVE-2026-2673/.test(f.message)),
  );
  assert.ok(
    inspectPqcSecurity("const t = { ecdhCurve: 'X25519MLKEM768:Default' };", 'src/t.js').some((f) => f.control === '39' && /CVE-2026-2673/.test(f.message)),
  );
  assert.ok(
    inspectPqcSecurity("[ssl_sect]\nGroups = X25519MLKEM768:DEFAULT\n", 'openssl.cnf').some((f) => f.control === '39' && /CVE-2026-2673/.test(f.message)),
  );
});

test('Round 2 audit regressions: lexical AEAD scopes, Identifier chains, nested TS calls, TS inline object type, multiline TS template host, trailing-dot & padded IPv4', () => {
  // R2-F01 (1): Identifier-rooted chain in function a() missing final() must NOT be masked by function b() reusing local `d`
  for (const [ext, typeAnn] of [['.js', ''], ['.ts', ': Buffer']]) {
    const chainedFn = [
      `function a(k${typeAnn}, iv${typeAnn}, aad${typeAnn}, tag${typeAnn}, ct${typeAnn}) {`,
      "  const d = crypto.createDecipheriv('aes-256-gcm', k, iv);",
      '  return d.setAAD(aad).setAuthTag(tag).update(ct);',
      '}',
      `function b(k${typeAnn}, iv${typeAnn}, aad${typeAnn}, tag${typeAnn}, ct${typeAnn}) {`,
      "  const d = crypto.createDecipheriv('aes-256-gcm', k, iv);",
      '  d.setAAD(aad); d.setAuthTag(tag);',
      '  return Buffer.concat([d.update(ct), d.final()]);',
      '}',
    ].join('\n');
    const res = inspectPqcSecurity(chainedFn, 'r2-chain-fn' + ext);
    assert.ok(res.some((f) => f.control === '42' && f.line === 2 && /without final\(\)/.test(f.message)), 'chainedFn ' + ext);

    // R2-F01 (2): Two clean aes-256-gcm-siv functions both chaining d.setAuthTag(tag).setAAD(aad) must NOT FP MSG_GCMSIV_MULTI_AAD
    const twoCleanSiv = [
      `function a(k${typeAnn}, iv${typeAnn}, aad${typeAnn}, tag${typeAnn}, ct${typeAnn}) {`,
      "  const d = crypto.createDecipheriv('aes-256-gcm-siv', k, iv);",
      '  d.setAuthTag(tag).setAAD(aad);',
      '  return Buffer.concat([d.update(ct), d.final()]);',
      '}',
      `function b(k${typeAnn}, iv${typeAnn}, aad${typeAnn}, tag${typeAnn}, ct${typeAnn}) {`,
      "  const d = crypto.createDecipheriv('aes-256-gcm-siv', k, iv);",
      '  d.setAuthTag(tag).setAAD(aad);',
      '  return Buffer.concat([d.update(ct), d.final()]);',
      '}',
    ].join('\n');
    assert.deepEqual(inspectPqcSecurity(twoCleanSiv, 'r2-siv-pair' + ext), [], 'twoCleanSiv ' + ext);

    // R2-F01 (3): Clean streaming decipher in a() + createHash('sha384') bound to `d` in b() must NOT FP MSG_AEAD_NO_FINAL
    const streamPlusHash = [
      `function a(k${typeAnn}, iv${typeAnn}, aad${typeAnn}, tag${typeAnn}) {`,
      "  const d = crypto.createDecipheriv('aes-256-gcm', k, iv);",
      '  d.setAAD(aad); d.setAuthTag(tag);',
      '  rs.pipe(d).pipe(ws);',
      '}',
      `function b(x${typeAnn}) {`,
      "  const d = crypto.createHash('sha384');",
      '  return d.update(x).digest();',
      '}',
    ].join('\n');
    assert.deepEqual(inspectPqcSecurity(streamPlusHash, 'r2-stream-hash' + ext), [], 'streamPlusHash ' + ext);

    // R2-F01 (4): Unauthenticated d.update(ct) in a() followed by unrelated function other(d) { return d.final(); } or d = getStream(); d.final() MUST still be caught
    const paramShadowFn = [
      `function a(k${typeAnn}, iv${typeAnn}, aad${typeAnn}, tag${typeAnn}, ct${typeAnn}) {`,
      "  const d = crypto.createDecipheriv('aes-256-gcm', k, iv);",
      '  d.setAAD(aad); d.setAuthTag(tag);',
      '  return d.update(ct);',
      '}',
      `function other(d${typeAnn ? ': any' : ''}) { return d.final(); }`,
    ].join('\n');
    assert.ok(
      inspectPqcSecurity(paramShadowFn, 'r2-param-shadow' + ext).some((f) => f.control === '42' && /without final\(\)/.test(f.message)),
      'paramShadowFn ' + ext,
    );

    const rebindStreamFn = [
      `let d${typeAnn ? ': any' : ''} = crypto.createDecipheriv('aes-256-gcm', k, iv);`,
      'd.setAAD(aad); d.setAuthTag(tag);',
      'const pt = d.update(ct);',
      'd = getStream();',
      'd.final();',
    ].join('\n');
    assert.ok(
      inspectPqcSecurity(rebindStreamFn, 'r2-rebind' + ext).some((f) => f.control === '42' && /without final\(\)/.test(f.message)),
      'rebindStreamFn ' + ext,
    );

    // R2-F01 (5): Nested call c.update(d.update(ct)) missing d.final() MUST be caught in BOTH .js and .ts
    const nestedUpdate = [
      `function reencrypt(k1${typeAnn}, k2${typeAnn}, iv1${typeAnn}, iv2${typeAnn}, aad${typeAnn}, tag${typeAnn}, ct${typeAnn}) {`,
      "  const c = crypto.createCipheriv('aes-256-gcm', k1, iv1); c.setAAD(aad);",
      "  const d = crypto.createDecipheriv('aes-256-gcm', k2, iv2); d.setAAD(aad); d.setAuthTag(tag);",
      '  const out = Buffer.concat([c.update(d.update(ct)), c.final()]);',
      '  return out;',
      '}',
    ].join('\n');
    assert.ok(
      inspectPqcSecurity(nestedUpdate, 'r2-nested' + ext).some((f) => f.control === '42' && /without final\(\)/.test(f.message)),
      'nestedUpdate ' + ext,
    );
  }

  // R2-F01 (6): TS inline object type annotation on decipher declaration
  const tsInlineObjType = [
    'const d: { setAAD(b: Buffer): void; setAuthTag(b: Buffer): void; update(b: Buffer): Buffer } = crypto.createDecipheriv(\'aes-256-gcm\', k, iv);',
    'd.setAAD(aad); d.setAuthTag(tag);',
    'const pt = d.update(ct);',
  ].join('\n');
  assert.ok(
    inspectPqcSecurity(tsInlineObjType, 'r2-inline-type.ts').some((f) => f.control === '42' && /without final\(\)/.test(f.message)),
  );

  // R2-F02: multiline TS backtick template-literal hosts
  const tsTplOctal = "const p: Pool = new Pool({\n  host: `0177.0.0.1`,\n});";
  assert.ok(inspectJsSecurity(tsTplOctal, 'src/tpl-octal.ts').findings.some((f) => f.control === '36' && /CVE-2026-106069/.test(f.message)));
  const tsTplNul = "const p: Pool = new Pool({\n  host: `db.internal\\u0000.evil`,\n});";
  assert.ok(inspectJsSecurity(tsTplNul, 'src/tpl-nul.ts').findings.some((f) => f.control === '36' && /CVE-2026-105482/.test(f.message)));

  // R2-F03: trailing-dot and leading-zero padded numeric IPv4
  for (const ip of [
    '0177.0.0.1.',
    '0x7f000001.',
    '127.0.0.1.',
    '0x7f.0.0.1.',
    '2130706433.',
    '0177.1.',
    '0x000000007f000001',
    '00000000000177.0.0.1',
  ]) {
    assert.ok(
      inspectJsSecurity(`new Pool({ host: '${ip}' });`, 'src/trail.js').findings.some((f) => f.control === '36' && /CVE-2026-106069/.test(f.message)),
      'host ' + ip,
    );
    assert.ok(
      inspectJsSecurity(`const u = 'postgresql://${ip}/db?sslmode=verify-full';`, 'src/trail-uri.js').findings.some((f) => f.control === '36' && /CVE-2026-106069/.test(f.message)),
      'uri ' + ip,
    );
  }
  // Double trailing dot is not canonicalized by WHATWG URL
  assert.deepEqual(inspectJsSecurity("new Pool({ host: '127.0.0.1..' });", 'src/double-dot.js').findings, []);
});

test('Round 3 audit regressions: semicolonless TS inTypeAnnot ASI, generic/typed-return helper shadowing, and interpolated TS template host no-FP', () => {
  // R3-F01 (1): semicolonless TS (semi: false) with uninitialized `let cachedKey: Buffer` must NOT blind subsequent AEAD checks
  const semiFalseTs = [
    'let cachedKey: Buffer',
    'export function encryptWeak(k: Buffer, aad: Buffer, pt: Buffer) {',
    "  return crypto.createCipheriv('aes-128-gcm', k, Buffer.alloc(12), { authTagLength: 4 }).setAAD(aad).update(pt)",
    '}',
    'export function decryptUnauth(k: Buffer, iv: Buffer, aad: Buffer, tag: Buffer, ct: Buffer) {',
    "  return crypto.createDecipheriv('aes-256-gcm', k, iv).setAAD(aad).setAuthTag(tag).update(ct)",
    '}',
    'export function gcmSivZero(k: Buffer, iv: Buffer) {',
    "  return crypto.createCipheriv('aes-256-gcm-siv', k, iv).setAAD(Buffer.alloc(0))",
    '}',
  ].join('\n');
  const sfF = inspectPqcSecurity(semiFalseTs, 'src/semi-false.ts');
  assert.ok(sfF.some((f) => f.control === '42' && /static or all-zero IV/.test(f.message)), 'semi-false static IV');
  assert.ok(sfF.some((f) => f.control === '42' && /authTagLength below 16/.test(f.message)), 'semi-false short tag');
  assert.ok(sfF.some((f) => f.control === '42' && /without final\(\)/.test(f.message)), 'semi-false no final');
  assert.ok(sfF.some((f) => f.control === '42' && /zero-length AAD/.test(f.message)), 'semi-false empty AAD');

  // R3-F01 (2): semicolonless `let cachedKey: Buffer` followed by `const d = createDecipheriv(...)` must bind `d`, not `cachedKey`
  const semiFalseRebind = [
    'let cachedKey: Buffer',
    "const d = crypto.createDecipheriv('aes-256-gcm', k, iv)",
    'd.setAAD(aad)',
    'd.setAuthTag(tag)',
    'const pt = d.update(ct)',
  ].join('\n');
  assert.ok(
    inspectPqcSecurity(semiFalseRebind, 'src/semi-false-rebind.ts').some((f) => f.control === '42' && /without final\(\)/.test(f.message)),
  );

  // R3-F01 (3): nested TS typed arrow, inline-object-return function, and generic function shadowing parameter `d`
  for (const helper of [
    'const h = (d: any): Buffer => { return d.final(); };',
    'function h(d: any): { ok: Buffer } { return { ok: d.final() }; }',
    'function h<T>(d: any): T { return d.final(); }',
  ]) {
    const src = [
      'export function run(k: Buffer, iv: Buffer, aad: Buffer, tag: Buffer, ct: Buffer) {',
      "  const d = crypto.createDecipheriv('aes-256-gcm', k, iv);",
      '  d.setAAD(aad); d.setAuthTag(tag);',
      '  const pt = d.update(ct);',
      '  ' + helper,
      '  return pt;',
      '}',
    ].join('\n');
    assert.ok(
      inspectPqcSecurity(src, 'src/shadow-helper.ts').some((f) => f.control === '42' && /without final\(\)/.test(f.message)),
      helper,
    );
  }

  // R3-F02: interpolated TS template-literal hosts must NOT false-positive as non-canonical IPv4
  for (const tpl of [
    'const p: Pool = new Pool({ host: `10.0.1.${shard}` });',
    'const p: Pool = new Pool({\n  host: `127.0.0.${n}`,\n});',
    'const p: Pool = new Pool({\n  host: `192.168.${subnet}.${host}`,\n});',
    'const p: Pool = new Pool({\n  host: `0.${region}.db.internal`,\n});',
  ]) {
    assert.deepEqual(inspectJsSecurity(tpl, 'src/interp-host.ts').findings, [], tpl);
  }

  // R4-F01: closing `>` in generic return types (`Promise<Buffer>`) and uninitialized generic declarations must NOT act as type continuation
  const genericReturnShadow = [
    'export function run(k: Buffer, iv: Buffer, aad: Buffer, tag: Buffer, ct: Buffer) {',
    "  const d = crypto.createDecipheriv('aes-256-gcm', k, iv);",
    '  d.setAAD(aad); d.setAuthTag(tag);',
    '  const pt = d.update(ct);',
    '  async function h(d: any): Promise<Buffer> { return d.final(); }',
    '  return pt;',
    '}',
  ].join('\n');
  assert.ok(
    inspectPqcSecurity(genericReturnShadow, 'src/generic-ret-shadow.ts').some((f) => f.control === '42' && /without final\(\)/.test(f.message)),
    'R4-F01 generic return shadow',
  );

  const genericDeclSemiFalse = [
    "const c = crypto.createCipheriv('aes-256-gcm-siv', k, iv)",
    'let cached: Promise<Buffer>',
    'c.setAAD(Buffer.alloc(0))',
  ].join('\n');
  assert.ok(
    inspectPqcSecurity(genericDeclSemiFalse, 'src/generic-decl-semi-false.ts').some((f) => f.control === '42' && /zero-length AAD/.test(f.message)),
    'R4-F01 generic decl semi-false',
  );
});
