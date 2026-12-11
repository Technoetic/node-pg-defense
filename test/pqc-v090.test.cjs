'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { inspectPqcSecurity, buildCbom } = require('../lib/pqc-scan.cjs');
const { assessControls } = require('../lib/controls.cjs');
const { runDefense } = require('../scripts/pg-defense.cjs');
const {
  ZeroizingDekCache,
  computeMerkleRootSha384,
  runRuntimeVerification,
  runLoopbackTlsVerification,
  runAcvpVerification,
  parseOptions,
} = require('../scripts/verify-pqc.cjs');

const repoRoot = path.resolve(__dirname, '..');

test('control 39 detects draft Kyber groups, ssl_ecdh_curve, classical-only ssl_groups, 128-bit TLS 1.3 ciphers, and pre-TLS 1.3 downgrade', () => {
  const pgConf = [
    "ssl = on",
    "ssl_ecdh_curve = 'prime256v1'",
    "ssl_groups = 'X25519:prime256v1'",
    "ssl_tls13_ciphers = 'TLS_AES_128_GCM_SHA256'",
  ].join('\n');
  const pgFindings = inspectPqcSecurity(pgConf, 'postgresql.conf');
  assert.ok(pgFindings.some((f) => f.control === '39' && f.line === 2 && /ssl_ecdh_curve/.test(f.message)));
  assert.ok(pgFindings.some((f) => f.control === '39' && f.line === 3 && /classical-only/.test(f.message)));
  assert.ok(pgFindings.some((f) => f.control === '39' && f.line === 4 && /128-bit/.test(f.message)));

  const goodPgConf = [
    "ssl = on",
    "ssl_min_protocol_version = 'TLSv1.3'",
    "ssl_groups = 'X25519MLKEM768:SecP256r1MLKEM768'",
    "ssl_tls13_ciphers = 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256'",
  ].join('\n');
  assert.deepEqual(inspectPqcSecurity(goodPgConf, 'postgresql.conf'), []);

  const draftPg = "ssl_groups = 'X25519Kyber768Draft00'\nssl_min_protocol_version = 'TLSv1.2'\n";
  const draftF = inspectPqcSecurity(draftPg, 'postgresql.auto.conf');
  assert.ok(draftF.some((f) => f.control === '39' && f.line === 1 && /Kyber draft/.test(f.message)));

  const nginxBad = [
    'ssl_protocols TLSv1.2 TLSv1.3;',
    'ssl_ecdh_curve X25519MLKEM768:X25519;',
    'ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;',
    'large_client_header_buffers 4 8k;',
  ].join('\n');
  const ngF = inspectPqcSecurity(nginxBad, 'nginx.conf');
  assert.ok(ngF.some((f) => f.control === '39' && f.line === 1 && /TLSv1\.3/.test(f.message)));
  assert.ok(ngF.some((f) => f.control === '39' && f.line === 3 && /128-bit/.test(f.message)));
  assert.ok(ngF.some((f) => f.control === '43' && f.line === 4 && /large_client_header_buffers/.test(f.message)));

  const haproxyBad = [
    'ssl-default-bind-curves X25519:P-256',
    'ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256',
  ].join('\n');
  const haF = inspectPqcSecurity(haproxyBad, 'haproxy.cfg');
  assert.equal(haF.filter((f) => f.control === '39').length, 2);

  const envoyBad = [
    'tls_params:',
    '  tls_minimum_protocol_version: TLSv1_2',
    '  ecdh_curves:',
    '    - X25519',
    '    - P-256',
  ].join('\n');
  const envF = inspectPqcSecurity(envoyBad, 'envoy.yaml');
  assert.ok(envF.some((f) => f.control === '39' && f.line === 3 && /Envoy ecdh_curves/.test(f.message)));
});

test('control 39 catches node-postgres connectionString SSL overwrite trap in both JS AST and multiline TS', () => {
  const jsCode = `
    const { Pool } = require('pg');
    const pool = new Pool({
      connectionString: 'postgres://app@db.internal:5432/app?sslmode=require',
      ssl: {
        minVersion: 'TLSv1.3',
        ecdhCurve: 'X25519MLKEM768',
      },
    });
  `;
  const jsF = inspectPqcSecurity(jsCode, 'src/db.js');
  assert.ok(jsF.some((f) => f.control === '39' && /silently overwrites/.test(f.message)));

  const tsCode = `
    import { Pool, type PoolConfig } from 'pg';
    function makePool(): Pool {
      return new Pool({
        connectionString: 'postgres://app@db.internal:5432/app?sslmode=verify-full',
        ssl: {
          minVersion: 'TLSv1.3',
          ecdhCurve: 'X25519MLKEM768',
        },
      });
    }
  `;
  const tsF = inspectPqcSecurity(tsCode, 'src/db.ts');
  assert.ok(tsF.some((f) => f.control === '39' && /silently overwrites/.test(f.message)));

  const cleanJs = `
    const pool = new Pool({
      host: 'db.internal',
      ssl: { minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:SecP256r1MLKEM768' },
    });
  `;
  const cleanFindings = inspectPqcSecurity(cleanJs, 'src/db.js');
  assert.deepEqual(cleanFindings.filter((f) => f.control !== '49'), []);
  assert.ok(cleanFindings.every((f) => /out-of-band group proof/.test(f.message)));
});

test('control 40 flags enableChannelBinding, SCRAM + ML-DSA cert mismatch, non-TLSv1.3 pgbouncer, and old cloud-sql-proxy images', () => {
  const jsF = inspectPqcSecurity("new Pool({ enableChannelBinding: true });", 'src/db.js');
  assert.ok(jsF.some((f) => f.control === '40' && /enableChannelBinding/.test(f.message)));

  const pgConf = "ssl_cert_file = '/etc/pg/server-mldsa65.crt'\npassword_encryption = 'scram-sha-256'\n";
  assert.ok(inspectPqcSecurity(pgConf, 'postgresql.conf').some((f) => f.control === '40' && /CVE-2026-54291/.test(f.message)));

  const pgb = "[pgbouncer]\nserver_tls_protocols = secure\nclient_tls_protocols = tlsv1.3\n";
  const pgbF = inspectPqcSecurity(pgb, 'pgbouncer.ini');
  assert.equal(pgbF.length, 1);
  assert.equal(pgbF[0].control, '40');
  assert.equal(pgbF[0].line, 2);

  const composeOld = "services:\n  proxy:\n    image: gcr.io/cloud-sql-connectors/cloud-sql-proxy:2.14.0\n";
  assert.ok(inspectPqcSecurity(composeOld, 'docker-compose.yml').some((f) => f.control === '40' && /v2\.15\.2/.test(f.message)));

  const composeNew = "services:\n  proxy:\n    image: gcr.io/cloud-sql-connectors/cloud-sql-proxy:2.15.2\n";
  assert.deepEqual(inspectPqcSecurity(composeNew, 'docker-compose.yml'), []);
});

test('control 41 catches missing KDF/zeroization on KEM, wrong raw-seed type prop, draft algorithms, and third-party PQC libs', () => {
  const badKem = `
    import crypto from 'node:crypto';
    import { ml_kem768 } from '@noble/post-quantum/ml-kem';
    const alg = 'FN-DSA-512';
    const k = crypto.createPrivateKey({ key: seed, format: 'raw-seed', type: 'ml-kem-768' });
    const { sharedKey } = crypto.encapsulate(pub);
  `;
  const f = inspectPqcSecurity(badKem, 'src/kem.js');
  assert.ok(f.some((x) => x.control === '41' && /@noble\/post-quantum/.test(x.message)));
  assert.ok(f.some((x) => x.control === '41' && /FN-DSA/.test(x.message)));
  assert.ok(f.some((x) => x.control === '41' && /asymmetricKeyType/.test(x.message)));
  assert.ok(f.some((x) => x.control === '41' && /fill\(0\)/.test(x.message)));
  assert.ok(f.some((x) => x.control === '41' && /KDF/.test(x.message)));

  const cleanKem = `
    import crypto from 'node:crypto';
    export function wrap(pub, seed) {
      const priv = crypto.createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: 'ml-kem-768' });
      const { sharedKey } = crypto.encapsulate(pub);
      try {
        return crypto.hkdfSync('sha384', sharedKey, Buffer.from('salt'), Buffer.from('info'), 32);
      } finally {
        sharedKey.fill(0);
      }
    }
  `;
  const kemFindings = inspectPqcSecurity(cleanKem, 'src/kem.js');
  assert.deepEqual(kemFindings.filter((f) => f.control !== '49'), []);
  assert.ok(kemFindings.every((f) => /no ecdhCurve\/ssl_groups option/.test(f.message)));
});

test('control 42 flags pgcrypto, missing STORAGE EXTERNAL, Base64 TEXT PQC columns, B-tree 2704 B index, and missing AES-GCM AAD', () => {
  const badSql = `
    CREATE EXTENSION IF NOT EXISTS pgcrypto;
    CREATE TABLE records (
      id UUID PRIMARY KEY,
      kem_ciphertext BYTEA NOT NULL,
      ml_dsa_sig TEXT NOT NULL,
      signature_bytes BYTEA NOT NULL
    );
    CREATE INDEX idx_bad_sig ON records (signature_bytes);
  `;
  const sqlF = inspectPqcSecurity(badSql, 'migrations/001.sql');
  assert.ok(sqlF.some((f) => f.control === '42' && /CVE-2026-2005/.test(f.message)));
  assert.ok(sqlF.some((f) => f.control === '42' && /STORAGE EXTERNAL/.test(f.message)));
  assert.ok(sqlF.some((f) => f.control === '42' && /TEXT\/VARCHAR/.test(f.message)));
  assert.ok(sqlF.some((f) => f.control === '42' && /2,704/.test(f.message)));

  const goodSql = `
    CREATE TABLE audit_merkle_checkpoints (
      batch_id BIGINT PRIMARY KEY,
      signature_bytes BYTEA STORAGE EXTERNAL NOT NULL,
      signature_sha256 BYTEA GENERATED ALWAYS AS (sha256(signature_bytes)) STORED
    );
    CREATE UNIQUE INDEX idx_audit_sig ON audit_merkle_checkpoints (signature_sha256);
  `;
  assert.deepEqual(inspectPqcSecurity(goodSql, 'migrations/002.sql'), []);

  const badAes = `
    const c1 = crypto.createCipheriv('aes-256-cbc', key, iv);
    const c2 = crypto.createCipheriv('aes-256-gcm', key, iv);
  `;
  const aesF = inspectPqcSecurity(badAes, 'src/enc.js');
  assert.ok(aesF.some((f) => f.control === '42' && /non-AEAD/.test(f.message)));
  assert.ok(aesF.some((f) => f.control === '42' && /setAAD/.test(f.message)));
});

test('control 43 catches pre-hashed ML-DSA, missing/oversized context, PQ-JWT in cookies, and jwtVerify without algorithms', () => {
  const badSig = `
    import crypto from 'node:crypto';
    import * as jose from 'jose';
    const alg = 'ml-dsa-65';
    crypto.sign('sha256', data, priv);
    crypto.sign(null, data, { key: priv });
    crypto.sign(null, data, { key: priv, context: '${'a'.repeat(260)}' });
    const jwt = await new jose.SignJWT({ sub: '1' }).setProtectedHeader({ alg: 'ML-DSA-65' }).sign(priv);
    res.cookie('session', jwt);
    await jose.jwtVerify(jwt, pub, { issuer: 'https://auth.example' });
  `;
  const f = inspectPqcSecurity(badSig, 'src/auth.js');
  assert.ok(f.some((x) => x.control === '43' && /Pure FIPS 204\/205 requires null/.test(x.message)));
  assert.ok(f.some((x) => x.control === '43' && /domain-separation context/.test(x.message)));
  assert.ok(f.some((x) => x.control === '43' && /255-byte/.test(x.message)));
  assert.ok(f.some((x) => x.control === '43' && /4,096 B/.test(x.message)));
  assert.ok(f.some((x) => x.control === '43' && /algorithms allowlist/.test(x.message)));
});

test('control 44 catches broken AWS KMS ML-KEM fields, implicit rejection without AEAD, and KEK deletion guard', () => {
  const badKms = `
    const enc = await kms.send(new EncapsulateCommand({ KeyId: k, KeyEncapsulationAlgorithm: 'ML_KEM' }));
    const ct = enc.CiphertextBlob;
    await kms.send(new DecapsulateCommand({ KeyId: k, CiphertextBlob: ct, KeyEncapsulationAlgorithm: 'ML_KEM' }));
    await kms.send(new ScheduleKeyDeletionCommand({ KeyId: k }));
  `;
  const f = inspectPqcSecurity(badKms, 'src/kms.js');
  assert.ok(f.some((x) => x.control === '44' && /EncapsulationAlgorithm: "ML_KEM"/.test(x.message)));
  assert.ok(f.some((x) => x.control === '44' && /SharedSecretCiphertextBlob/.test(x.message)));
  assert.ok(f.some((x) => x.control === '44' && /implicit rejection/.test(x.message)));
  assert.ok(f.some((x) => x.control === '44' && /backup and WAL\/PITR/.test(x.message)));

  const goodKms = `
    const enc = await kms.send(new EncapsulateCommand({ KeyId: k, EncapsulationAlgorithm: 'ML_KEM' }));
    const ct = enc.SharedSecretCiphertextBlob;
    await kms.send(new DecapsulateCommand({ KeyId: k, SharedSecretCiphertextBlob: ct, EncapsulationAlgorithm: 'ML_KEM' }));
    const dec = crypto.createDecipheriv('aes-256-gcm', kek, iv);
    dec.setAAD(aad);
  `;
  assert.deepEqual(inspectPqcSecurity(goodKms, 'src/kms.js'), []);
});

test('control 45 flags synchronous PQC keygen and main-thread SLH-DSA signing; control 46 flags FIPS config gaps', () => {
  const syncPqc = `
    const kp = crypto.generateKeyPairSync('slh-dsa-sha2-128s');
    const sig = crypto.sign(null, msg, { key: kp.privateKey, context: Buffer.from('ctx') });
  `;
  const f45 = inspectPqcSecurity(syncPqc, 'src/sign.js');
  assert.ok(f45.some((x) => x.control === '45' && /generateKeyPairSync/.test(x.message)));
  assert.ok(f45.some((x) => x.control === '45' && /Synchronous SLH-DSA/.test(x.message)));

  const badOpenssl = "[algorithm_sect]\ndefault_properties = fips=yes\n";
  const f46 = inspectPqcSecurity(badOpenssl, 'openssl.cnf');
  assert.ok(f46.some((x) => x.control === '46' && /fipsmodule\.cnf/.test(x.message)));

  const fipsPg = "ssl_ciphers = 'FIPS'\nssl_groups = 'X25519:SecP256r1MLKEM768'\n";
  assert.ok(inspectPqcSecurity(fipsPg, 'postgresql.conf').some((x) => x.control === '46' && /standalone X25519/.test(x.message)));
});

test('PQC static analyzers stay strictly linear-time O(N) on 256 KiB adversarial inputs', () => {
  const size = 256 * 1024;
  const cases = [
    ['adv.sql', 'CREATE TABLE t (\n' + '  kem_ciphertext BYTEA,\n'.repeat(1000) + ');\n' + ' '.repeat(size)],
    ['adv.js', 'const x = "' + 'Kyber768 '.repeat(20000) + '";\n'],
    ['postgresql.conf', 'ssl_groups = ' + "'X25519:".repeat(10000) + "'\n"],
    ['openssl.cnf', '.include ' + 'a'.repeat(size) + '\n'],
  ];
  for (const [file, text] of cases) {
    const start = process.hrtime.bigint();
    inspectPqcSecurity(text, file);
    const ms = Number(process.hrtime.bigint() - start) / 1e6;
    assert.ok(ms < 2000, `${file} took ${Math.round(ms)} ms`);
  }
});

test('end-to-end check + CBOM scans edge/crypto configs and never leaks raw values', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-pqc-e2e-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const canary = 'PRIVATE_PQC_CANARY_TOKEN_090';
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'pqc-fixture', dependencies: { pg: '8.20.0' } }),
  );
  fs.writeFileSync(path.join(dir, 'postgresql.conf'), `ssl_ecdh_curve = 'prime256v1' # ${canary}\n`);
  fs.writeFileSync(path.join(dir, 'nginx.conf'), `ssl_ecdh_curve X25519MLKEM768; # ${canary}\n`);
  fs.writeFileSync(path.join(dir, 'openssl.cnf'), `default_properties = fips=yes # ${canary}\n`);
  fs.writeFileSync(path.join(dir, 'schema.sql'), `CREATE EXTENSION pgcrypto; -- ${canary}\n`);
  fs.writeFileSync(path.join(dir, 'private.yaml'), 'should_not_be_scanned: true\n');

  const report = runDefense('check', dir);
  assert.equal(report.controls.length, 61);
  assert.ok(!JSON.stringify(report).includes(canary), 'canary leaked into report JSON');
  assert.ok(report.findings.some((f) => f.control === '39' && f.file === 'postgresql.conf'));
  assert.ok(report.findings.some((f) => f.control === '42' && f.file === 'schema.sql'));
  assert.ok(report.findings.some((f) => f.control === '46' && f.file === 'openssl.cnf'));

  const cbom = buildCbom([
    { path: 'postgresql.conf', text: "ssl_groups = 'X25519MLKEM768'" },
    { path: 'Dockerfile', text: 'FROM node:24\nFROM postgres:18\n' },
    { path: 'kms.ts', text: "new EncapsulateCommand({ KeyId: k, EncapsulationAlgorithm: 'ML_KEM' }); // SMAUG-T" },
  ]);
  assert.equal(cbom.schema, 'node-pg-defense/pqc-cbom/v1');
  assert.ok(cbom.tlsHybridGroupsObserved.includes('X25519MLKEM768'));
  assert.ok(cbom.kmsHsmProvidersObserved.includes('aws-kms'));
  assert.ok(cbom.kpqcAlgorithmsObserved.includes('SMAUG-T'));
  assert.equal(cbom.containerReadiness.postgresql18PlusReady, true);
  assert.equal(cbom.containerReadiness.node24PlusReady, true);
});

test('ZeroizingDekCache and SHA-384 Merkle root work identically across all supported Node.js versions', () => {
  const cache = new ZeroizingDekCache(2, 60_000);
  const ref1 = cache.set('k1', Buffer.from('a'.repeat(32)));
  cache.set('k2', Buffer.from('b'.repeat(32)));
  cache.set('k3', Buffer.from('c'.repeat(32)));
  assert.equal(cache.get('k1'), undefined);
  assert.equal(ref1.every((b) => b === 0), true);
  cache.clear();

  const r1 = computeMerkleRootSha384([Buffer.from('e1'), Buffer.from('e2')]);
  const r2 = computeMerkleRootSha384([Buffer.from('e1'), Buffer.from('e3')]);
  assert.equal(r1.length, 48);
  assert.equal(r1.equals(r2), false);
});

test('scripts/verify-pqc.cjs handles runtime, ACVP vectors, CBOM, and option validation cleanly', async (t) => {
  assert.throws(() => parseOptions(['--cbom']));
  assert.throws(() => parseOptions(['--acvp-prompt', 'a.json']));
  assert.throws(() => parseOptions(['--unknown-flag']));

  const rt = await runRuntimeVerification();
  if (rt.pqcNativeSupported) {
    assert.equal(rt.status, 'pass', JSON.stringify(rt, null, 2));
    assert.equal(rt.checks.mlKem768.ok, true);
    assert.equal(rt.checks.sp800227HybridEnvelope.ok, true);
    assert.equal(rt.checks.mlDsa65.ok, true);
    assert.equal(rt.checks.zeroizingDekCache.ok, true);
    assert.equal(rt.checks.sha384MerkleBatchSign.ok, true);

    // Synthetic ACVP ML-DSA-65 + ML-KEM-768 vector verification
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-acvp-'));
    t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
    const dsa = crypto.generateKeyPairSync('ml-dsa-65');
    const pkHex = dsa.publicKey.export({ format: 'raw-public' }).toString('hex');
    const msg = Buffer.from('acvp-test-message');
    const ctx = Buffer.from('acvp-ctx');
    const sig = crypto.sign(null, msg, { key: dsa.privateKey, context: ctx });
    const badSig = Buffer.from(sig);
    badSig[0] ^= 0x01;
    const pFile = path.join(tmp, 'prompt.json');
    const eFile = path.join(tmp, 'expected.json');
    fs.writeFileSync(
      pFile,
      JSON.stringify({
        algorithm: 'ML-DSA',
        mode: 'sigVer',
        testGroups: [
          {
            parameterSet: 'ML-DSA-65',
            signatureInterface: 'external',
            preHash: 'pure',
            tests: [
              { tcId: 1, pk: pkHex, message: msg.toString('hex'), context: ctx.toString('hex'), signature: sig.toString('hex') },
              { tcId: 2, pk: pkHex, message: msg.toString('hex'), context: ctx.toString('hex'), signature: badSig.toString('hex') },
            ],
          },
        ],
      }),
    );
    fs.writeFileSync(
      eFile,
      JSON.stringify({
        testGroups: [{ tests: [{ tcId: 1, testPassed: true }, { tcId: 2, testPassed: false }] }],
      }),
    );
    const acvp = runAcvpVerification(pFile, eFile);
    assert.equal(acvp.status, 'pass');
    assert.equal(acvp.checked, 2);
    assert.equal(acvp.passed, 2);
    assert.equal(acvp.mismatches, 0);

    const tlsRes = await runLoopbackTlsVerification();
    assert.ok(['pass', 'skipped'].includes(tlsRes.status), JSON.stringify(tlsRes));
  } else {
    assert.equal(rt.status, 'unsupported-runtime');
  }

  // CLI smoke from relocated CWD
  const appDir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-pqc-cli-app-'));
  const cwdDir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-pqc-cli-cwd-'));
  t.after(() => {
    fs.rmSync(appDir, { recursive: true, force: true });
    fs.rmSync(cwdDir, { recursive: true, force: true });
  });
  fs.writeFileSync(path.join(appDir, 'package.json'), JSON.stringify({ name: 'cli-cbom', dependencies: { pg: '8' } }));
  const cli = path.join(repoRoot, 'scripts', 'verify-pqc.cjs');
  const res = spawnSync(process.execPath, [cli, '--cbom', '--project', appDir, '--json'], {
    cwd: cwdDir,
    encoding: 'utf8',
  });
  assert.equal(res.status, 0, res.stderr);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.status, 'pass');
  assert.equal(parsed.cbom.schema, 'node-pg-defense/pqc-cbom/v1');
});

test('F-01/F-02 regression: edge/crypto filename regexes and AES-GCM AST walk stay strictly linear-time O(N)', (t) => {
  // F-01: 120-hyphen filenames across all 4 prefixes must finish instantly in workspace, controls, and pqc-scan.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-redos-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'redos-test', dependencies: { pg: '8.20.0' } }));
  const prefixes = ['nginx', 'haproxy', 'envoy', 'openssl'];
  const startName = process.hrtime.bigint();
  for (const p of prefixes) {
    const evilTxt = p + '-'.repeat(80) + '.txt';
    const evilJs = p + '-'.repeat(120) + '.js';
    fs.writeFileSync(path.join(dir, evilTxt), 'ignored\n');
    inspectPqcSecurity('', evilTxt);
    inspectPqcSecurity('', evilJs);
    assessControls([{ path: evilJs, text: '' }]);
  }
  runDefense('check', dir);
  const nameMs = Number(process.hrtime.bigint() - startName) / 1e6;
  assert.ok(nameMs < 2000, `filename regex / check took ${Math.round(nameMs)} ms`);

  // F-02: 16,000 repeated createCipheriv('aes-256-gcm') calls without setAAD must stay linear-time.
  const bigGcm = "crypto.createCipheriv('aes-256-gcm', k, iv);\n".repeat(16000);
  const startGcm = process.hrtime.bigint();
  const gcmFindings = inspectPqcSecurity(bigGcm, 'src/bulk-gcm.js');
  const gcmMs = Number(process.hrtime.bigint() - startGcm) / 1e6;
  assert.ok(gcmFindings.length === 16000 && gcmFindings[0].control === '42');
  assert.ok(gcmMs < 2500, `16k createCipheriv AST scan took ${Math.round(gcmMs)} ms`);
});

test('F-03/F-05/F-06/F-12 regression: verify-pqc.cjs zero-leakage errors, fail-closed --openssl, ACVP hardening, and exit codes', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-vpqc-sec-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const cli = path.join(repoRoot, 'scripts', 'verify-pqc.cjs');

  // F-03: non-JSON file never leaks raw file bytes
  const nonJson = path.join(tmp, 'not-json.txt');
  const rawCanary = 'RAW_SECRET_CONTENT_CANARY_090';
  fs.writeFileSync(nonJson, `# ${rawCanary}\n`);
  const rNonJson = spawnSync(process.execPath, [cli, '--acvp-prompt', nonJson, '--acvp-expected', nonJson, '--json'], {
    encoding: 'utf8',
  });
  assert.equal(rNonJson.status, 1);
  assert.ok(!rNonJson.stderr.includes(rawCanary), 'raw file bytes leaked in error');
  assert.equal(JSON.parse(rNonJson.stderr).status, 'error');

  // F-03: missing path never leaks host path
  const missingCanary = path.join(tmp, 'HOST_PATH_CANARY_DIR_090', 'p.json');
  const rMissing = spawnSync(process.execPath, [cli, '--acvp-prompt', missingCanary, '--acvp-expected', missingCanary, '--json'], {
    encoding: 'utf8',
  });
  assert.equal(rMissing.status, 1);
  assert.ok(!rMissing.stderr.includes('HOST_PATH_CANARY_DIR_090'), 'host path leaked in error');

  // F-03: crafted algorithm / parameterSet / unknown option never echoed
  const craftedP = path.join(tmp, 'crafted-prompt.json');
  const craftedE = path.join(tmp, 'crafted-expected.json');
  fs.writeFileSync(craftedP, JSON.stringify({ algorithm: 'UNTRUSTED_ALG_CANARY', mode: 'sigVer', testGroups: [] }));
  fs.writeFileSync(craftedE, JSON.stringify({ testGroups: [] }));
  const rCraftAlg = spawnSync(process.execPath, [cli, '--acvp-prompt', craftedP, '--acvp-expected', craftedE, '--json'], {
    encoding: 'utf8',
  });
  assert.equal(rCraftAlg.status, 1);
  assert.ok(!rCraftAlg.stderr.includes('UNTRUSTED_ALG_CANARY'));

  const rUnknownFlag = spawnSync(process.execPath, [cli, '--FLAG_CANARY_090', '--json'], { encoding: 'utf8' });
  assert.equal(rUnknownFlag.status, 1);
  assert.ok(!rUnknownFlag.stderr.includes('FLAG_CANARY_090'));

  // F-05: invalid --openssl (directory or relative path) fails closed with exit 1 (never silent pass)
  const rDirSsl = spawnSync(process.execPath, [cli, '--loopback-tls', '--openssl', tmp, '--json'], { encoding: 'utf8' });
  assert.equal(rDirSsl.status, 1);
  assert.equal(JSON.parse(rDirSsl.stderr).status, 'error');
  const rRelSsl = spawnSync(process.execPath, [cli, '--loopback-tls', '--openssl', 'openssl', '--json'], { encoding: 'utf8' });
  assert.equal(rRelSsl.status, 1);
  assert.equal(JSON.parse(rRelSsl.stderr).status, 'error');
  assert.throws(() => parseOptions(['--openssl', '/usr/bin/openssl']));

  // F-06: unsupported ML-DSA mode (sigGen) fails closed on all Node versions
  const sigGenP = path.join(tmp, 'siggen-prompt.json');
  fs.writeFileSync(sigGenP, JSON.stringify({ algorithm: 'ML-DSA', mode: 'sigGen', testGroups: [] }));
  assert.throws(() => runAcvpVerification(sigGenP, craftedE));

  // Native-PQC tests (Node 24+): externalMu skip, group.pk, malformed pk negative case, ML-KEM seed-form ACVP, exit code 1 on real mismatch
  let nativeSupported = false;
  try {
    crypto.generateKeyPairSync('ml-kem-768');
    nativeSupported = typeof crypto.encapsulate === 'function';
  } catch {
    nativeSupported = false;
  }
  if (nativeSupported) {
    const dsa = crypto.generateKeyPairSync('ml-dsa-65');
    const pkHex = dsa.publicKey.export({ format: 'raw-public' }).toString('hex').toUpperCase();
    const msg = Buffer.from('official-acvp-shape');
    const sig = crypto.sign(null, msg, { key: dsa.privateKey });
    const dsaP = path.join(tmp, 'mldsa-official-prompt.json');
    const dsaE = path.join(tmp, 'mldsa-official-expected.json');
    fs.writeFileSync(
      dsaP,
      JSON.stringify({
        algorithm: 'ML-DSA',
        mode: 'sigVer',
        testGroups: [
          {
            parameterSet: 'ML-DSA-65',
            signatureInterface: 'external',
            externalMu: true,
            tests: [{ tcId: 1, pk: pkHex, mu: '00'.repeat(64), signature: sig.toString('hex') }],
          },
          {
            parameterSet: 'ML-DSA-65',
            signatureInterface: 'external',
            preHash: 'pure',
            pk: pkHex,
            tests: [
              { tcId: 2, message: msg.toString('hex'), signature: sig.toString('hex') },
              { tcId: 3, pk: '001122', message: msg.toString('hex'), signature: sig.toString('hex') },
            ],
          },
        ],
      }),
    );
    fs.writeFileSync(
      dsaE,
      JSON.stringify({
        testGroups: [
          { tests: [{ tcId: 1, testPassed: true }] },
          { tests: [{ tcId: 2, testPassed: true }, { tcId: 3, testPassed: false }] },
        ],
      }),
    );
    const dsaRes = runAcvpVerification(dsaP, dsaE);
    // The malformed public key cannot establish the expected negative signature verdict.
    assert.equal(dsaRes.status, 'fail');
    assert.equal(dsaRes.algorithm, 'ML-DSA');
    assert.equal(dsaRes.checked, 2);
    assert.equal(dsaRes.passed, 1);
    assert.equal(dsaRes.mismatches, 1);
    assert.equal(dsaRes.skippedGroups, 1);

    // Seed-form ML-KEM-768 ACVP vector test
    const kem = crypto.generateKeyPairSync('ml-kem-768');
    const seedHex = kem.privateKey.export({ format: 'raw-seed' }).toString('hex');
    const { ciphertext, sharedKey } = crypto.encapsulate(kem.publicKey);
    const kemP = path.join(tmp, 'mlkem-prompt.json');
    const kemE = path.join(tmp, 'mlkem-expected.json');
    fs.writeFileSync(
      kemP,
      JSON.stringify({
        algorithm: 'ML-KEM',
        mode: 'encapDecap',
        testGroups: [
          {
            parameterSet: 'ML-KEM-768',
            function: 'decapsulation',
            tests: [{ tcId: 10, dkSeed: seedHex, c: ciphertext.toString('hex') }],
          },
        ],
      }),
    );
    fs.writeFileSync(
      kemE,
      JSON.stringify({
        testGroups: [{ tests: [{ tcId: 10, k: sharedKey.toString('hex') }] }],
      }),
    );
    const kemRes = runAcvpVerification(kemP, kemE);
    assert.equal(kemRes.status, 'pass');
    assert.equal(kemRes.algorithm, 'ML-KEM');
    assert.equal(kemRes.checked, 1);
    assert.equal(kemRes.passed, 1);

    // F-12: real ACVP mismatch under --require-native must exit 1 (not exit 2 for unsupported-runtime)
    const badExp = path.join(tmp, 'mlkem-bad-expected.json');
    fs.writeFileSync(badExp, JSON.stringify({ testGroups: [{ tests: [{ tcId: 10, k: '00'.repeat(32) }] }] }));
    const rMismatch = spawnSync(
      process.execPath,
      [cli, '--acvp-prompt', kemP, '--acvp-expected', badExp, '--require-native', '--json'],
      { encoding: 'utf8' },
    );
    assert.equal(rMismatch.status, 1);
    assert.equal(JSON.parse(rMismatch.stdout).status, 'fail');
  } else {
    // Node 22: --require-native must exit 2
    const rReqNative = spawnSync(process.execPath, [cli, '--runtime', '--require-native', '--json'], { encoding: 'utf8' });
    assert.equal(rReqNative.status, 2);
  }
});

test('F-04/F-07/F-08/F-09/F-10/F-11 regression: Nginx TLS 1.3 clean, verifier-only PQ-JWT, SQL comments/quoted DESC, TS comments/pg.Pool, config edges, control markers', () => {
  // F-04: compliant TLS 1.3-only Nginx config must return zero findings
  const cleanNginx = [
    'ssl_protocols TLSv1.3;',
    'ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768;',
    'ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;',
    'large_client_header_buffers 4 16k;',
  ].join('\n');
  assert.deepEqual(inspectPqcSecurity(cleanNginx, 'nginx.conf'), []);

  // F-07: verifier-only PQ-JWT module with lowercase ml-dsa-65 (no SignJWT) + TS fallback parity
  const verifierOnly = `
    import * as jose from 'jose';
    const keyType = 'ml-dsa-65';
    export async function verifyReq(token, pub) {
      return jose.jwtVerify(token, pub, { issuer: 'https://auth.example' });
    }
  `;
  assert.ok(inspectPqcSecurity(verifierOnly, 'src/verify.js').some((x) => x.control === '43' && /algorithms allowlist/.test(x.message)));

  const tsVerifyAndTls = `
    import type { KeyObject } from 'node:crypto';
    const cfg: { ecdhCurve: string; minVersion: string } = { ecdhCurve: 'X25519MLKEM768', minVersion: 'TLSv1.2' };
    const alg: string = 'ml-dsa-65';
    crypto.sign(null, data, { key: priv as KeyObject });
    await jose.jwtVerify(token, pub as KeyObject, { issuer: 'https://auth.example' });
  `;
  const tsF = inspectPqcSecurity(tsVerifyAndTls, 'src/ts-checks.ts');
  assert.ok(tsF.some((x) => x.control === '39' && /minVersion/.test(x.message)));
  assert.ok(tsF.some((x) => x.control === '43' && /domain-separation context/.test(x.message)));
  assert.ok(tsF.some((x) => x.control === '43' && /algorithms allowlist/.test(x.message)));

  // F-08: commented ALTER STORAGE EXTERNAL cannot suppress finding, and quoted "signature_bytes" DESC is caught
  const sqlTricky = `
    -- TODO: ALTER TABLE records ALTER COLUMN kem_ciphertext SET STORAGE EXTERNAL;
    CREATE TABLE records (
      kem_ciphertext BYTEA /* STORAGE EXTERNAL */ NOT NULL,
      "signature_bytes" BYTEA STORAGE EXTERNAL NOT NULL
    );
    CREATE INDEX idx_sig_desc ON records ("signature_bytes" DESC);
  `;
  const sqlF = inspectPqcSecurity(sqlTricky, 'migrations/tricky.sql');
  assert.ok(sqlF.some((x) => x.control === '42' && /STORAGE EXTERNAL/.test(x.message)));
  assert.ok(sqlF.some((x) => x.control === '42' && /2,704/.test(x.message)));

  // F-09: TS new Pool comment does not FP, and new pg.Pool(...) is caught
  const tsCleanComment = `
    import { Pool, type PoolConfig } from 'pg';
    const p: Pool = new Pool({
      connectionString: process.env.DATABASE_URL, // Never append ?sslmode=require here
      ssl: { minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' },
    });
  `;
  const poolClean = inspectPqcSecurity(tsCleanComment, 'src/pool-clean.ts');
  assert.deepEqual(poolClean.filter((f) => f.control !== '49'), []);
  assert.ok(poolClean.every((f) => /out-of-band group proof/.test(f.message)));

  const tsMemberPool = `
    import pg, { type Pool } from 'pg';
    const p: Pool = new pg.Pool({
      connectionString: 'postgres://app@db/app?sslmode=require',
      ssl: { minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' },
    });
  `;
  assert.ok(inspectPqcSecurity(tsMemberPool, 'src/pool-member.ts').some((x) => x.control === '39' && /silently overwrites/.test(x.message)));

  // F-10: last-assignment-wins ssl_groups, same-indent Envoy YAML, deduplicated Kyber literal, openssl.cnf semicolon
  const pgOverride = [
    "ssl_groups = 'X25519MLKEM768'",
    "ssl_groups = 'X25519'",
    "ssl_min_protocol_version = 'TLSv1.2'",
  ].join('\n');
  const pgOverF = inspectPqcSecurity(pgOverride, 'postgresql.conf');
  assert.equal(pgOverF.length, 1);
  assert.ok(/classical-only/.test(pgOverF[0].message));

  const envoySameIndent = ['tls_params:', '  ecdh_curves:', '  - X25519', '  - P-256'].join('\n');
  assert.ok(inspectPqcSecurity(envoySameIndent, 'envoy.yaml').some((x) => x.control === '39' && /Envoy ecdh_curves/.test(x.message)));

  const kyberSingle = "const tls = { ecdhCurve: 'X25519Kyber768Draft00' };";
  assert.equal(inspectPqcSecurity(kyberSingle, 'src/kyber.js').filter((x) => x.control === '39').length, 1);

  const opensslSemi = "[algorithm_sect]\ndefault_properties = prop1;fips=yes\n";
  assert.ok(inspectPqcSecurity(opensslSemi, 'openssl.cnf').some((x) => x.control === '46' && /fipsmodule\.cnf/.test(x.message)));

  // F-11: Control 42 matches sha256("col") and Control 46 does not over-match bare 5586
  const c42 = assessControls([{ path: 'a.sql', text: 'SELECT sha256("col");\n' }]).find((c) => c.id === '42');
  assert.equal(c42.evidence.length, 1);
  const c46No = assessControls([{ path: 'a.js', text: 'const port = 5586;\n' }]).find((c) => c.id === '46');
  assert.equal(c46No.evidence.length, 0);
  const c46Yes = assessControls([{ path: 'a.js', text: 'const cert = "CMVP #5586";\n' }]).find((c) => c.id === '46');
  assert.equal(c46Yes.evidence.length, 1);
});

test('F-13/F-14/F-15 regression: SQL dollar-quotes & COPY blocks, multi-byte TS context, and ML-KEM ACVP malformed-hex fail-closed', (t) => {
  // F-13: dollar-quoted strings containing /* or apostrophe, and COPY ... FROM stdin blocks containing /*
  const sqlDollarSlash = [
    'INSERT INTO routes (glob) VALUES ($$/api/v1/*$$);',
    'CREATE FUNCTION f() RETURNS text AS $body$ SELECT $tag$/var/*$tag$; $body$ LANGUAGE sql;',
    'INSERT INTO notes (body) VALUES ($$Dianne\'s horse$$);',
    'COPY logs (path_glob) FROM stdin;',
    '/var/log/*',
    '\\.',
    'CREATE TABLE records (',
    '  kem_ciphertext BYTEA /* STORAGE EXTERNAL */ NOT NULL,',
    '  ml_dsa_sig TEXT NOT NULL',
    ');',
  ].join('\n');
  const f13 = inspectPqcSecurity(sqlDollarSlash, 'migrations/dollar-copy.sql');
  assert.ok(f13.some((x) => x.control === '42' && x.line === 8 && /STORAGE EXTERNAL/.test(x.message)), JSON.stringify(f13));
  assert.ok(f13.some((x) => x.control === '42' && x.line === 9 && /TEXT\/VARCHAR/.test(x.message)), JSON.stringify(f13));

  // F-13 linear-time adversarial dollar-quote stress check
  const bigDollar = '$' + 'a'.repeat(60) + '$' + ('$' + 'a'.repeat(59) + 'b').repeat(4000) + '\n';
  const startDollar = process.hrtime.bigint();
  inspectPqcSecurity(bigDollar, 'migrations/adv-dollar.sql');
  assert.ok(Number(process.hrtime.bigint() - startDollar) / 1e6 < 1000);

  // F-14: TypeScript fallback multi-byte UTF-8 context (> 255 UTF-8 bytes with < 256 UTF-16 code units)
  const tsMultiByteCtx = `
    import type { KeyObject } from 'node:crypto';
    const alg: string = 'ml-dsa-65';
    crypto.sign(null, data, { key: priv as KeyObject, context: '${'가'.repeat(100)}' });
  `;
  assert.ok(
    inspectPqcSecurity(tsMultiByteCtx, 'src/utf8-ctx.ts').some((x) => x.control === '43' && /255-byte/.test(x.message)),
  );

  // F-15: mixed ML-KEM seed-form ACVP fixture with malformed hex must fail closed (not silently skip)
  let nativeSupported = false;
  try {
    crypto.generateKeyPairSync('ml-kem-768');
    nativeSupported = typeof crypto.encapsulate === 'function';
  } catch {
    nativeSupported = false;
  }
  if (nativeSupported) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-f15-'));
    t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
    const kem = crypto.generateKeyPairSync('ml-kem-768');
    const seedHex = kem.privateKey.export({ format: 'raw-seed' }).toString('hex');
    const { ciphertext, sharedKey } = crypto.encapsulate(kem.publicKey);
    const pFile = path.join(tmp, 'kem-mixed-prompt.json');
    const eFile = path.join(tmp, 'kem-mixed-expected.json');
    fs.writeFileSync(
      pFile,
      JSON.stringify({
        algorithm: 'ML-KEM',
        mode: 'encapDecap',
        testGroups: [
          {
            parameterSet: 'ML-KEM-768',
            function: 'decapsulation',
            tests: [
              { tcId: 1, dkSeed: seedHex, c: ciphertext.toString('hex') },
              { tcId: 2, dkSeed: 'NOT_VALID_HEX', c: ciphertext.toString('hex') },
            ],
          },
        ],
      }),
    );
    fs.writeFileSync(
      eFile,
      JSON.stringify({
        testGroups: [
          {
            tests: [
              { tcId: 1, k: sharedKey.toString('hex') },
              { tcId: 2, k: sharedKey.toString('hex') },
            ],
          },
        ],
      }),
    );
    const res = runAcvpVerification(pFile, eFile);
    assert.equal(res.status, 'fail');
    assert.equal(res.checked, 2);
    assert.equal(res.passed, 1);
    assert.equal(res.mismatches, 1);
  }
});
