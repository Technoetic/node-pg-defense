'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { assessControls } = require('../lib/controls.cjs');
const { inspectPqcSecurity } = require('../lib/pqc-scan.cjs');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');
const { collectKpqcEvidence, collectPqcRuntimeEvidence } = require('../lib/pqc-runtime-evidence.cjs');
const { runDefense, format, buildHndlInventory } = require('../scripts/pg-defense.cjs');
const {
  verifyBackupWalWrapping,
  verifyReleaseSigning,
  runRuntimeVerification,
} = require('../scripts/verify-pqc.cjs');

const nativePqc = typeof crypto.decapsulate === 'function';

test('v0.18.0/v0.20.0: catalogue grows to 73 controls with category 10 at 39-69', () => {
  const report = assessControls([]);
  assert.equal(report.length, 73);
  const cat10 = report.filter((c) => c.categoryId === 10);
  assert.equal(cat10.length, 31);
  assert.deepEqual(
    cat10.map((c) => c.id),
    ['39', '40', '41', '42', '43', '44', '45', '46', '47', '48', '49', '50', '51', '52', '53', '54', '55', '56', '57', '58', '59', '60', '61', '62', '63', '64', '65', '66', '67', '68', '69'],
  );
  for (const id of ['57', '58', '59', '60', '61']) {
    const item = report.find((c) => c.id === id);
    assert.ok(item.action.length > 20 && item.verification.length > 20, id);
  }
  assert.equal(report.find((c) => c.id === '61').mode, 'external');
});

test('v0.18.0: Control 57 backup/WAL wrapping has JS AST and TS fallback parity', () => {
  for (const [ext, typeAnn] of [
    ['.js', ''],
    ['.ts', ': string'],
  ]) {
    const toolSrc = `const cmd${typeAnn} = 'pg_basebackup -D /backup --wal-method=stream';`;
    assert.ok(
      inspectPqcSecurity(toolSrc, 'src/backup' + ext).some((f) => f.control === '57'),
      'pg_basebackup ' + ext,
    );
    const pqSrc = [
      `const cmd${typeAnn} = 'pg_basebackup -D /backup';`,
      "const wrap = 'ml-kem-768';",
    ].join('\n');
    assert.ok(
      !inspectPqcSecurity(pqSrc, 'src/backup-pq' + ext).some((f) => f.control === '57'),
      'ML-KEM wrapped backup clean ' + ext,
    );
    const classicalSrc = [
      `const cmd${typeAnn} = 'pg_basebackup -D /backup';`,
      "const wrap = 'openssl enc -aes-256-cbc -in backup.tar -out backup.tar.enc';",
    ].join('\n');
    assert.ok(
      inspectPqcSecurity(classicalSrc, 'src/backup-classical' + ext).some(
        (f) => f.control === '57' && /openssl enc \(CBC or 3DES\)/.test(f.message),
      ),
      'classical wrap ' + ext,
    );
  }
  // postgresql.conf archive_command: no wrapping marker -> 57; ML-KEM marker -> clean.
  assert.ok(
    inspectPqcSecurity("archive_command = 'test ! -f /arc/%f && cp %p /arc/%f'\n", 'postgresql.conf').some(
      (f) => f.control === '57',
    ),
    'archive_command without wrapping',
  );
  assert.ok(
    !inspectPqcSecurity("archive_command = 'wal-g wal-push %p # ml-kem-768 wrapped'\n", 'postgresql.conf').some(
      (f) => f.control === '57',
    ),
    'archive_command with ML-KEM marker clean',
  );
  assert.ok(
    inspectPqcSecurity("archive_command = 'openssl enc -aes-256-cbc -in %p -out /arc/%f.enc'\n", 'postgresql.conf').some(
      (f) => f.control === '57' && /openssl enc \(CBC or 3DES\)/.test(f.message),
    ),
    'archive_command classical wrap',
  );
});

test('v0.18.0: Control 58 unsigned release artifacts are flagged, signed ones are clean', () => {
  const unsignedSrc = "execSync('curl -O https://example.com/app-v0.18.0.tar.gz');";
  assert.ok(
    inspectPqcSecurity(unsignedSrc, 'scripts/fetch.js').some(
      (f) => f.control === '58' && /ML-DSA/.test(f.message),
    ),
    'unsigned download',
  );
  const signedSrc = [
    "execSync('curl -O https://example.com/app-v0.18.0.tar.gz');",
    'const ok = await verifyReleaseSignature(artifact, sig);',
  ].join('\n');
  assert.ok(
    !inspectPqcSecurity(signedSrc, 'scripts/fetch-ok.js').some((f) => f.control === '58'),
    'signed download clean',
  );
  const hashOnlySrc = "execSync('sha256sum -c SHA256SUMS.txt');";
  assert.ok(
    inspectPqcSecurity(hashOnlySrc, 'scripts/verify-hash.js').some(
      (f) => f.control === '58' && /hash list alone/.test(f.message),
    ),
    'hash-only verification',
  );
});

test('v0.18.0: Control 59 QUIC/DoH/DoT/DoQ has JS AST, TS fallback and js-scan parity', () => {
  for (const [ext, typeAnn] of [
    ['.js', ''],
    ['.ts', ': Record<string, unknown>'],
  ]) {
    const classicalSrc = [
      `const transport${typeAnn} = {`,
      "  quic: true,",
      "  alpn: 'h3',",
      "  ecdhCurve: 'X25519:prime256v1',",
      '};',
    ].join('\n');
    assert.ok(
      inspectPqcSecurity(classicalSrc, 'src/quic' + ext).some((f) => f.control === '59'),
      'pqc-scan quic classical ' + ext,
    );
    assert.ok(
      inspectJsSecurity(classicalSrc, 'src/quic' + ext).findings.some((f) => f.control === '59'),
      'js-scan quic classical ' + ext,
    );
    const pqSrc = `const transport${typeAnn} = { quic: true, ecdhCurve: 'X25519MLKEM768' };`;
    assert.ok(
      !inspectPqcSecurity(pqSrc, 'src/quic-pq' + ext).some((f) => f.control === '59'),
      'pqc-scan quic PQ clean ' + ext,
    );
    assert.ok(
      !inspectJsSecurity(pqSrc, 'src/quic-pq' + ext).findings.some((f) => f.control === '59'),
      'js-scan quic PQ clean ' + ext,
    );
    const dohSrc = `const resolver${typeAnn} = { doh: 'https://dns.example/dns-query', ecdhCurve: 'X25519' };`;
    assert.ok(
      inspectPqcSecurity(dohSrc, 'src/doh' + ext).some((f) => f.control === '59'),
      'DoH classical ' + ext,
    );
  }
  // An OpenSSL version suffix (+quic) is not a transport configuration.
  const versionSrc = "const v = '3.5.9+quic';";
  assert.ok(
    !inspectPqcSecurity(versionSrc, 'src/version.js').some((f) => f.control === '59'),
    'version suffix no false positive',
  );
  assert.ok(
    !inspectJsSecurity(versionSrc, 'src/version.js').findings.some((f) => f.control === '59'),
    'js-scan version suffix no false positive',
  );
});

test('v0.18.0: Control 60 PQ VPN/IPsec flags classical-only proposals in JS and config files', () => {
  const jsSrc = "const ipsec = { ike: 'aes256-sha256-modp2048', esp: 'aes256gcm16-modp2048' };";
  assert.ok(
    inspectPqcSecurity(jsSrc, 'src/vpn.js').some((f) => f.control === '60' && /modp/.test(f.message)),
    'JS classical IPsec',
  );
  const jsPqSrc = "const ipsec = { ike: 'aes256-sha256-x25519mlkem768', esp: 'aes256gcm16' };";
  assert.ok(
    !inspectPqcSecurity(jsPqSrc, 'src/vpn-pq.js').some((f) => f.control === '60'),
    'JS PQ IPsec clean',
  );
  for (const file of ['ipsec.conf', 'strongswan.conf', 'swanctl.conf']) {
    const classical = 'conn vpn\n  ike=aes256-sha256-modp2048\n  esp=aes256gcm16-modp2048\n';
    assert.ok(
      inspectPqcSecurity(classical, file).some((f) => f.control === '60'),
      'classical ' + file,
    );
    const pq = 'conn vpn\n  ike=aes256-sha256-x25519mlkem768\n  esp=aes256gcm16\n';
    assert.ok(!inspectPqcSecurity(pq, file).some((f) => f.control === '60'), 'PQ ' + file);
  }
});

test('v0.18.0: Control 61 KpqC mapping covers all four algorithms with NIST counterparts', () => {
  const kpqc = collectKpqcEvidence();
  assert.equal(kpqc.schema, 'node-pg-defense/kpqc-mapping/v1');
  assert.equal(kpqc.nativeSupport, 'unknown');
  assert.deepEqual(
    kpqc.algorithms.map((a) => a.id),
    ['SMAUG-T', 'NTRU+', 'HAETAE', 'AIMer'],
  );
  assert.deepEqual(
    kpqc.algorithms.map((a) => [a.id, a.kind, a.nistCounterpart]),
    [
      ['SMAUG-T', 'kem', 'ML-KEM'],
      ['NTRU+', 'kem', 'ML-KEM'],
      ['HAETAE', 'signature', 'ML-DSA'],
      ['AIMer', 'signature', 'ML-DSA'],
    ],
  );
  const runtime = collectPqcRuntimeEvidence();
  assert.deepEqual(runtime.kpqc, kpqc);
  assert.ok(
    inspectPqcSecurity('const hndl = listLongTermRetentionData();', 'src/inventory.js').some(
      (f) => f.control === '61',
    ),
    'HNDL marker',
  );
});

test('v0.18.0: Control 57 runtime ML-KEM hybrid wrapping and Control 58 ML-DSA release signing', async () => {
  if (!nativePqc) return;
  const wrapping = await verifyBackupWalWrapping();
  assert.equal(wrapping.ok, true);
  assert.equal(wrapping.ciphertextBytes, 1088);
  assert.equal(wrapping.wrappedDekBytes, 32);
  assert.equal(wrapping.tamperedTagRejected, true);
  assert.equal(wrapping.tamperedCiphertextRejected, true);
  assert.equal(wrapping.kemRoundTripOk, true);

  const release = await verifyReleaseSigning();
  assert.equal(release.ok, true);
  assert.equal(release.signatureBytes, 3309);
  assert.equal(release.wrongContextRejected, true);
  assert.equal(release.tamperedSignatureRejected, true);
  assert.equal(release.tamperedManifestRejected, true);

  const rt = await runRuntimeVerification();
  assert.equal(rt.status, 'pass');
  assert.equal(rt.checks.backupWalWrapping.ok, true);
  assert.equal(rt.checks.releaseSigning.ok, true);
  assert.equal(rt.checks.releaseSigning.signatureBytes, 3309);
  assert.equal(rt.kpqc.algorithms.length, 4);
});

test('v0.18.0: pg-defense check reports the HNDL inventory with PQ protection status', (t) => {
  const files = [
    { path: 'scripts/backup.js', text: "const cmd = 'pg_basebackup -D /backup';" },
    { path: 'postgresql.conf', text: "archive_command = 'cp %p /arc/%f'" },
    { path: 'scripts/backup-pq.js', text: "const cmd = 'pg_basebackup'; const wrap = 'ml-kem-768';" },
    { path: 'src/app.js', text: 'const x = 1;' },
  ];
  const inv = buildHndlInventory(files);
  assert.equal(inv.schema, 'node-pg-defense/hndl-inventory/v1');
  assert.deepEqual(inv.summary, { total: 3, pqProtected: 1, unprotected: 2 });
  assert.deepEqual(
    inv.items.map((i) => [i.file, i.category, i.pqProtected]),
    [
      ['postgresql.conf', 'wal-archive', false],
      ['scripts/backup-pq.js', 'backup', true],
      ['scripts/backup.js', 'backup', false],
    ],
  );
  assert.deepEqual(buildHndlInventory([]), {
    schema: 'node-pg-defense/hndl-inventory/v1',
    items: [],
    summary: { total: 0, pqProtected: 0, unprotected: 0 },
  });

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v018-e2e-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'v018', dependencies: { pg: '8.20.0' } }));
  fs.writeFileSync(path.join(dir, 'backup.js'), "const cmd = 'pg_basebackup -D /backup';\n");
  fs.writeFileSync(path.join(dir, 'postgresql.conf'), "archive_command = 'cp %p /arc/%f'\n");
  fs.writeFileSync(path.join(dir, 'ipsec.conf'), 'conn vpn\n  ike=aes256-sha256-modp2048\n  esp=aes256gcm16-modp2048\n');
  fs.writeFileSync(
    path.join(dir, 'quic.js'),
    "const transport = { quic: true, alpn: 'h3', ecdhCurve: 'X25519:prime256v1' };\n",
  );
  const report = runDefense('check', dir);
  assert.equal(report.controls.length, 73);
  assert.equal(report.hndlInventory.summary.total, 2);
  assert.equal(report.hndlInventory.summary.unprotected, 2);
  assert.ok(report.hndlInventory.items.some((i) => i.file === 'backup.js' && i.category === 'backup'));
  assert.ok(report.hndlInventory.items.some((i) => i.file === 'postgresql.conf' && i.category === 'wal-archive'));
  assert.ok(report.findings.some((f) => f.control === '57'));
  assert.ok(report.findings.some((f) => f.control === '59'));
  assert.ok(report.findings.some((f) => f.control === '60'));
  // The default report folds the post-quantum part into one line; --all --pqc lists it.
  assert.match(format(report), /^Post-quantum cryptography: \d+ warnings? folded\. Show: /m);
  assert.doesNotMatch(format(report), /backup\.js|ipsec\.conf/);
  const text = format(report, { all: true, postQuantum: true });
  assert.ok(text.includes('long-term data backup.js [backup] no post-quantum wrapping seen'));
  assert.ok(text.includes('long-term data postgresql.conf [wal-archive] no post-quantum wrapping seen'));
  assert.equal((text.match(/^  \d\d  /gm) || []).length, 73);
});
