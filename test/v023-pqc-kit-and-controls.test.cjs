'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

// Referenced by scripts/check-doc-parity.cjs securityClaimsParity:
// lib/pqc-kit.cjs, lib/contracts.cjs
const pqcKit = require('../lib/pqc-kit.cjs');
const contracts = require('../lib/contracts.cjs');
const { assessControls } = require('../lib/controls.cjs');
const { inspectPqcSecurity, buildCbom, buildCycloneDxCbom } = require('../lib/pqc-scan.cjs');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');
const { inspectSqlSecurity, extractSqlStatements } = require('../lib/sql-scan.cjs');
const { inspectConfigSecurity } = require('../lib/config-scan.cjs');
const { inspectAdvisories } = require('../lib/advisories.cjs');
const { runDefense, runDiff } = require('../scripts/pg-defense.cjs');
const { runRuntimeVerification, parseOptions: parsePqcOptions } = require('../scripts/verify-pqc.cjs');

const root = path.resolve(__dirname, '..');
const pgDefenseCli = path.join(root, 'scripts', 'pg-defense.cjs');
const verifyPqcCli = path.join(root, 'scripts', 'verify-pqc.cjs');
const nativePqc = pqcKit.isNativePqcSupported();

function sqlControls(sql) {
  const stmts = extractSqlStatements(sql);
  const lines = sql.split(/\r\n|\r|\n/);
  return inspectSqlSecurity(stmts, lines, 'migrations/001.sql');
}

test('v0.23.0: catalogue grew to 73 controls with category 12 at 72-73 (manifests now follow the current release)', () => {
  const report = assessControls([]);
  assert.equal(report.length, 73);
  const cat12 = report.filter((c) => c.categoryId === 12);
  assert.deepEqual(
    cat12.map((c) => c.id),
    ['72', '73'],
  );
  assert.equal(cat12[0].category, 'PQC 실구현·키 무결성과 사이드채널 경계');

  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(pkg.dependencies, undefined);

  const controlsMd = fs.readFileSync(path.join(root, 'docs', 'controls.md'), 'utf8');
  assert.match(controlsMd, /방어 통제 73개/);
  assert.match(controlsMd, /^\| 72 \|/m);
  assert.match(controlsMd, /^\| 73 \|/m);

  const notes = fs.readFileSync(path.join(root, 'docs', 'releases', 'v0.23.0.md'), 'utf8');
  assert.match(notes, /73개/);
  assert.match(notes, /lib\/pqc-kit\.cjs/);
  assert.match(notes, /lib\/contracts\.cjs/);
});

test('v0.23.0: lib/pqc-kit.cjs non-native helpers (X25519 low-order, CTX AEAD, DEK cache, lifecycle, DDL, BFF)', () => {
  // Low-order X25519 points rejected (CVE-2026-102824)
  for (const hex of [
    '0000000000000000000000000000000000000000000000000000000000000000',
    '0100000000000000000000000000000000000000000000000000000000000000',
    'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
  ]) {
    assert.throws(
      () => pqcKit.assertValidX25519Point(Buffer.from(hex, 'hex')),
      (e) => e && e.code === 'PQC_LOW_ORDER_POINT',
    );
  }

  // CTX key-committing AEAD envelope roundtrip + tamper rejection
  const dek = crypto.randomBytes(32);
  const wrongDek = crypto.randomBytes(32);
  const env = pqcKit.encryptEnvelope({
    dek,
    plaintext: 'synthetic-pii-record',
    table: 'customers',
    rowId: 'row-1',
    column: 'tax_id',
    keyVersion: 'v1',
  });
  assert.equal(env.commitTag.length, 48);
  const plain = pqcKit.decryptEnvelope({
    dek,
    envelope: env,
    table: 'customers',
    rowId: 'row-1',
    column: 'tax_id',
    keyVersion: 'v1',
  });
  assert.equal(plain.toString('utf8'), 'synthetic-pii-record');
  for (const [field, bad] of [
    ['version', undefined], ['version', '1'], ['version', 2],
    ['alg', undefined], ['alg', 1], ['alg', 'unknown'],
    ['keyVersion', undefined], ['keyVersion', 1], ['keyVersion', ''],
  ]) {
    assert.throws(() => pqcKit.decryptEnvelope({
      dek, envelope: { ...env, [field]: bad }, table: 'customers', rowId: 'row-1',
      column: 'tax_id', keyVersion: 'v1',
    }), (e) => e && e.code === 'PQC_INVALID_CIPHERTEXT');
  }
  assert.throws(() => pqcKit.decryptEnvelope({
    dek, envelope: { ...env, keyVersion: 'v2' }, table: 'customers', rowId: 'row-1',
    column: 'tax_id', keyVersion: 'v1',
  }), (e) => e && e.code === 'PQC_COMMITMENT_MISMATCH');
  assert.throws(
    () =>
      pqcKit.decryptEnvelope({
        dek: wrongDek,
        envelope: env,
        table: 'customers',
        rowId: 'row-1',
        column: 'tax_id',
        keyVersion: 'v1',
      }),
    (e) => e && e.code === 'PQC_COMMITMENT_MISMATCH',
  );
  assert.throws(
    () =>
      pqcKit.decryptEnvelope({
        dek,
        envelope: env,
        table: 'customers',
        rowId: 'row-2',
        column: 'tax_id',
        keyVersion: 'v1',
      }),
    (e) => e && e.code === 'PQC_COMMITMENT_MISMATCH',
  );

  // ZeroizingDekCache LRU eviction & TTL expiry
  let fakeNow = 1_000;
  const cache = new pqcKit.ZeroizingDekCache({ maxEntries: 2, ttlMs: 500, now: () => fakeNow });
  cache.set('k1', dek);
  cache.set('k2', dek);
  assert.equal(cache.size, 2);
  assert.ok(cache.get('k1').equals(dek));
  cache.set('k3', dek); // evicts k2
  assert.equal(cache.get('k2'), null);
  assert.ok(cache.wipedCount >= 1);
  fakeNow = 2_000;
  assert.equal(cache.get('k1'), null);
  cache.clear();
  dek.fill(0);
  wrongDek.fill(0);

  // 4-state key lifecycle
  assert.equal(pqcKit.canTransitionKeyState('PENDING', 'ACTIVE'), true);
  assert.equal(pqcKit.canTransitionKeyState('ACTIVE', 'DECRYPT_ONLY'), true);
  assert.equal(pqcKit.canTransitionKeyState('DECRYPT_ONLY', 'RETIRED'), true);
  assert.equal(pqcKit.canTransitionKeyState('RETIRED', 'ACTIVE'), false);
  assert.equal(pqcKit.canTransitionKeyState('DECRYPT_ONLY', 'ACTIVE'), false);

  // PostgreSQL 18 DDL helper + safe identifier guard
  const ddl = pqcKit.buildPg18PqcDdl({ schema: 'app_pqc', tablePrefix: 'vault' });
  assert.match(ddl, /SET STORAGE EXTERNAL/);
  assert.match(ddl, /GENERATED ALWAYS AS \(sha256\(public_key\)\) STORED/);
  assert.match(ddl, /octet_length\(commit_tag\) = 48/);
  assert.throws(
    () => pqcKit.buildPg18PqcDdl({ schema: 'bad; DROP TABLE users;--' }),
    (e) => e && e.code === 'PQC_INVALID_IDENTIFIER',
  );

  // BFF opaque session tokens
  const tok = pqcKit.generateOpaqueSessionToken(32);
  const hash = pqcKit.hashOpaqueSessionToken(tok);
  assert.equal(hash.length, 32);
  assert.equal(pqcKit.verifyOpaqueSessionToken(tok, hash), true);
  assert.equal(pqcKit.verifyOpaqueSessionToken(tok + 'x', hash), false);
});

test('v0.23.0: lib/pqc-kit.cjs native PQC operations (or graceful unsupported-runtime on Node 22)', async () => {
  if (!nativePqc) {
    await assert.rejects(
      () => pqcKit.generateHybridKemKeyPair('X25519MLKEM768'),
      (e) => e && e.code === 'PQC_UNSUPPORTED_RUNTIME',
    );
    return;
  }

  // Hybrid KEM X25519MLKEM768 & X25519MLKEM1024
  for (const variant of ['X25519MLKEM768', 'X25519MLKEM1024']) {
    const kp = await pqcKit.generateHybridKemKeyPair(variant);
    const enc = await pqcKit.hybridEncapsulate(kp.publicBundle, { info: 'tenant-a' });
    const dec = pqcKit.hybridDecapsulate(kp.privateBundle, enc.encapsulation, { info: 'tenant-a' });
    assert.ok(enc.sharedKey.equals(dec), variant);
    const wrongInfo = pqcKit.hybridDecapsulate(kp.privateBundle, enc.encapsulation, { info: 'tenant-b' });
    assert.ok(!enc.sharedKey.equals(wrongInfo), 'info binding ' + variant);
    enc.sharedKey.fill(0);
    dec.fill(0);
    wrongInfo.fill(0);
  }

  // Control 72: Key-pair consistency & authenticated recipient key directory
  const kpA = await pqcKit.generateHybridKemKeyPair('X25519MLKEM768');
  const kpB = await pqcKit.generateHybridKemKeyPair('X25519MLKEM768');
  assert.equal(pqcKit.verifyKeyPairConsistency(kpA.mlkem.privateKey, kpA.mlkem.publicKey), true);
  assert.equal(pqcKit.verifyKeyPairConsistency(kpA.mlkem.privateKey, kpB.mlkem.publicKey), false);

  const dirSigner = crypto.generateKeyPairSync('ml-dsa-65');
  const signedEntry = await pqcKit.signKeyDirectoryEntry(dirSigner.privateKey, {
    tenantId: 'tenant-42',
    keyId: 'key-2026-12',
    variant: 'X25519MLKEM768',
    publicKeyFingerprint: kpA.publicBundle.publicKeyFingerprint,
    issuedAt: '2026-12-01T00:00:00Z',
    expiresAt: '2027-03-01T00:00:00Z',
  });
  const okDir = await pqcKit.verifyKeyDirectoryEntry(dirSigner.publicKey, signedEntry, {
    tenantId: 'tenant-42',
    keyId: 'key-2026-12',
    publicKey: kpA.publicBundle,
    publicKeyFingerprint: kpA.publicBundle.publicKeyFingerprint,
    nowMs: Date.parse('2026-12-16T00:00:00Z'),
  });
  assert.equal(okDir.ok, true);
  const badTenant = await pqcKit.verifyKeyDirectoryEntry(
    dirSigner.publicKey,
    { ...signedEntry, tenantId: 'attacker' },
    { tenantId: 'attacker', keyId: 'key-2026-12', publicKey: kpA.publicBundle, nowMs: Date.parse('2026-12-16T00:00:00Z') },
  );
  assert.equal(badTenant.ok, false);
  assert.equal(badTenant.reason, 'invalid_signature');
  const expiredDir = await pqcKit.verifyKeyDirectoryEntry(dirSigner.publicKey, signedEntry, {
    tenantId: 'tenant-42',
    keyId: 'key-2026-12',
    publicKey: kpA.publicBundle,
    nowMs: Date.parse('2028-01-01T00:00:00Z'),
  });
  assert.equal(expiredDir.ok, false);
  assert.equal(expiredDir.reason, 'expired_entry');

  // HPKE-PQ seal/open + tamper rejection
  const sealed = pqcKit.hpkeSeal({
    recipientPublicKey: kpA.mlkem.publicKey,
    plaintext: 'hpke-payload',
    aad: 'aad-1',
    info: 'info-1',
    kem: 'ml-kem-768',
    aead: 'aes-256-gcm',
  });
  const opened = pqcKit.hpkeOpen({
    recipientPrivateKey: kpA.mlkem.privateKey,
    enc: sealed.enc,
    ciphertext: sealed.ciphertext,
    aad: 'aad-1',
    info: 'info-1',
    kem: 'ml-kem-768',
    aead: 'aes-256-gcm',
  });
  assert.equal(opened.toString('utf8'), 'hpke-payload');
  assert.throws(() =>
    pqcKit.hpkeOpen({
      recipientPrivateKey: kpA.mlkem.privateKey,
      enc: sealed.enc,
      ciphertext: sealed.ciphertext,
      aad: 'wrong-aad',
      info: 'info-1',
      kem: 'ml-kem-768',
      aead: 'aes-256-gcm',
    }),
  );

  // Control 73: Hedged ML-DSA + deterministic forbidden + context limit
  const msg = Buffer.from('audit-log-merkle-root', 'utf8');
  const s1 = await pqcKit.signPqAsync(dirSigner.privateKey, msg, { context: 'audit-v1' });
  const s2 = await pqcKit.signPqAsync(dirSigner.privateKey, msg, { context: 'audit-v1' });
  assert.ok(!s1.equals(s2), 'hedged ML-DSA must produce distinct signatures');
  assert.equal(await pqcKit.verifyPqAsync(dirSigner.publicKey, msg, s1, { context: 'audit-v1' }), true);
  assert.equal(await pqcKit.verifyPqAsync(dirSigner.publicKey, msg, s2, { context: 'audit-v1' }), true);
  await assert.rejects(
    () => pqcKit.signPqAsync(dirSigner.privateKey, msg, { deterministic: true }),
    (e) => e && e.code === 'PQC_DETERMINISTIC_FORBIDDEN',
  );
  await assert.rejects(
    () => pqcKit.signPqAsync(dirSigner.privateKey, msg, { hedged: false }),
    (e) => e && e.code === 'PQC_DETERMINISTIC_FORBIDDEN',
  );
  await assert.rejects(
    () => pqcKit.signPqAsync(dirSigner.privateKey, msg, { context: Buffer.alloc(256, 0x41) }),
    (e) => e && e.code === 'PQC_CONTEXT_TOO_LONG',
  );

  // RFC 9964 PQ-JWT & AKP JWK
  const jwk = pqcKit.exportAkpJwk(dirSigner.publicKey, 'ML-DSA-65');
  assert.equal(jwk.kty, 'AKP');
  assert.equal(jwk.alg, 'ML-DSA-65');
  const issued = await pqcKit.signPqJwt({ sub: 'svc-a', aud: 'svc-b' }, dirSigner.privateKey, {
    alg: 'ML-DSA-65',
    kid: 'k-65',
    nowSeconds: 1_700_000_000,
    expiresInSeconds: 300,
  });
  assert.equal(issued.exceedsCookieLimit, true);
  const verified = await pqcKit.verifyPqJwt(issued.token, dirSigner.publicKey, {
    algorithms: ['ML-DSA-65'],
    audience: 'svc-b',
    nowSeconds: 1_700_000_100,
  });
  assert.equal(verified.payload.sub, 'svc-a');
  await assert.rejects(
    () => pqcKit.verifyPqJwt(issued.token, dirSigner.publicKey, { algorithms: [] }),
    (e) => e && e.code === 'PQC_ALLOWLIST_REQUIRED',
  );
  await assert.rejects(
    () => pqcKit.verifyPqJwt(issued.token, dirSigner.publicKey, { algorithms: ['ML-DSA-44'], audience: 'svc-b' }),
    (e) => e && e.code === 'PQC_DISALLOWED_ALG',
  );
  await assert.rejects(
    () =>
      pqcKit.verifyPqJwt(issued.token, dirSigner.publicKey, {
        algorithms: ['ML-DSA-65'],
        audience: 'svc-b',
        nowSeconds: 1_700_001_000,
      }),
    (e) => e && e.code === 'PQC_TOKEN_EXPIRED',
  );

  // Control 57: Backup / WAL wrapper
  const walBytes = Buffer.from('PG-WAL-RECORD-SYNTHETIC', 'utf8');
  const wrapped = await pqcKit.wrapBackupArtifact(kpA.publicBundle, walBytes, {
    backupId: 'bkp-20261216',
    walStartLsn: '0/2000000',
  });
  const unwrapped = pqcKit.unwrapBackupArtifact(kpA.privateBundle, wrapped);
  assert.ok(unwrapped.equals(walBytes));
  const tampered = structuredClone(wrapped);
  tampered.payload.ciphertext = Buffer.from(wrapped.payload.ciphertext);
  tampered.payload.ciphertext[0] ^= 0xff;
  assert.throws(() => pqcKit.unwrapBackupArtifact(kpA.privateBundle, tampered));
});

test('v0.23.0: Controls 72 & 73 have JS AST and TS fallback parity', () => {
  for (const [ext, ann] of [
    ['.js', ''],
    ['.ts', ': any'],
  ]) {
    const f72 = inspectPqcSecurity(
      `function wrap(req${ann}) { const pk = req.body.recipientPublicKey; return crypto.encapsulate(pk); }\n`,
      'src/kem' + ext,
    );
    assert.ok(f72.some((f) => f.control === '72'), 'unauthenticated recipient key ' + ext);

    const f72Draft = inspectPqcSecurity(
      `const mode${ann} = 'draft-ietf-lamps-pq-composite-kem';\n`,
      'src/draft' + ext,
    );
    assert.ok(f72Draft.some((f) => f.control === '72'), 'draft composite KEM ' + ext);

    const f73Det = inspectPqcSecurity(
      `const sig${ann} = crypto.sign(null, msg, { key: mldsaPriv, deterministic: true });\n`,
      'src/sign' + ext,
    );
    assert.ok(f73Det.some((f) => f.control === '73' && /2025\/904/.test(f.message)), 'deterministic ML-DSA ' + ext);

    const f73Hint = inspectPqcSecurity(
      `const opts${ann} = { skipHintCheck: true };\n`,
      'src/hints' + ext,
    );
    assert.ok(f73Hint.some((f) => f.control === '73' && /CVE-2026-24850/.test(f.message)), 'hint skip ' + ext);

    const f73Noble = inspectPqcSecurity(
      `const m${ann} = require('@noble/post-quantum/ml-dsa');\n`,
      'src/noble' + ext,
    );
    assert.ok(f73Noble.some((f) => f.control === '73'), '@noble/post-quantum emits 73 ' + ext);

    const f73Clean = inspectPqcSecurity(
      `async function run(priv${ann}, msg${ann}) { return signPqAsync(priv, msg, { verifyAfterSign: true }); }\n`,
      'src/clean' + ext,
    );
    assert.ok(!f73Clean.some((f) => f.control === '73'), 'clean signPqAsync ' + ext);
  }
});

test('v0.23.0: KNVD 2026-12 advisories, PgBouncer auth_query, Knex .enu(), Node TLS/Worker, SQL anon/pg_tde/cast', () => {
  // PgBouncer 1.26.2 + pgbouncer.ini auth_query checks
  assert.ok(inspectAdvisories('FROM edoburu/pgbouncer:1.26.1\n', 'Dockerfile').some((f) => f.control === '30'));
  assert.deepEqual(inspectAdvisories('FROM edoburu/pgbouncer:1.26.2\n', 'Dockerfile'), []);
  const badPgbIni = '[pgbouncer]\nauth_type = plain\nauth_query = SELECT usename, passwd FROM pg_shadow WHERE usename=$1\n';
  const pgbFindings = inspectConfigSecurity(badPgbIni, 'pgbouncer.ini');
  assert.ok(pgbFindings.some((f) => f.control === '03' && /CVE-2026-145678/.test(f.message)));
  assert.ok(pgbFindings.some((f) => f.control === '03' && /CVE-2026-145682/.test(f.message)));
  const safePgbIni =
    '[pgbouncer]\nauth_type = scram-sha-256\nauth_query = SELECT usename, passwd FROM pg_shadow WHERE usename=$1 AND passwd IS NOT NULL AND (valuntil IS NULL OR valuntil > now())\n';
  assert.ok(!inspectConfigSecurity(safePgbIni, 'pgbouncer.ini').some((f) => /CVE-2026-145678|CVE-2026-145682/.test(f.message)));

  // pgvectorscale < 0.9.1 & pgvector CVE-2026-3172 & Knex & OTel Knex
  assert.ok(
    inspectAdvisories('FROM timescale/pgvectorscale:0.9.0-pg17\n', 'Dockerfile').some(
      (f) => f.control === '30' && /CVE-2026-116489/.test(f.message),
    ),
  );
  assert.deepEqual(inspectAdvisories('FROM timescale/pgvectorscale:0.9.1-pg17\n', 'Dockerfile'), []);
  assert.ok(
    inspectAdvisories('FROM pgvector/pgvector:0.8.6-pg17\n', 'Dockerfile').some((f) => /CVE-2026-3172/.test(f.message)),
  );
  const lock = JSON.stringify({
    packages: {
      'node_modules/knex': { version: '3.3.0' },
      'node_modules/@opentelemetry/instrumentation-knex': { version: '0.45.0' },
    },
  });
  const lockFindings = inspectAdvisories(lock, 'package-lock.json');
  assert.ok(lockFindings.some((f) => /CVE-2026-142190/.test(f.message)));
  assert.ok(lockFindings.some((f) => /CVE-2026-104872/.test(f.message)));

  // JS AST + TS fallback parity: Knex .enu(), Node TLS/Worker, OTel Knex, unbounded analytical SQL
  for (const [ext, ann] of [
    ['.js', ''],
    ['.ts', ': any'],
  ]) {
    const enuDyn = inspectJsSecurity(
      `function up(table${ann}, vals${ann}) { table.enu('status', vals); }\n`,
      'm' + ext,
    ).findings;
    assert.ok(enuDyn.some((f) => f.control === '06' && /CVE-2026-142190/.test(f.message)), 'knex enu dynamic ' + ext);

    const enuSafe = inspectJsSecurity(
      `function up(table${ann}) { table.enu('status', ['open', 'closed']); }\n`,
      'm-safe' + ext,
    ).findings;
    assert.ok(!enuSafe.some((f) => /CVE-2026-142190/.test(f.message)), 'knex enu static clean ' + ext);

    const tlsResume = inspectJsSecurity(
      `const s${ann} = tls.connect({ host: 'db', session: cached, checkServerIdentity: customCheck });\n`,
      'tls' + ext,
    ).findings;
    assert.ok(tlsResume.some((f) => f.control === '36' && /CVE-2026-144277/.test(f.message)), 'CVE-2026-144277 ' + ext);

    const secConn = inspectJsSecurity(
      `server.on('secureConnection', (sock${ann}) => { if (!ok) sock.destroy(); });\n`,
      'sec' + ext,
    ).findings;
    assert.ok(secConn.some((f) => f.control === '36' && /CVE-2026-144283/.test(f.message)), 'CVE-2026-144283 ' + ext);

    const blockWorker = inspectJsSecurity(
      `const bl = new net.BlockList(); const w${ann} = new Worker('./job.js');\n`,
      'wk' + ext,
    ).findings;
    assert.ok(blockWorker.some((f) => f.control === '71' && /CVE-2026-143949/.test(f.message)), 'CVE-2026-143949 ' + ext);

    const otel = inspectJsSecurity(
      `const { KnexInstrumentation } = require('@opentelemetry/instrumentation-knex');\n`,
      'otel' + ext,
    ).findings;
    // Since v0.32.0 the installed version decides (lib/advisories.cjs), not the import.
    assert.ok(!otel.some((f) => f.control === '27'), 'OTel Knex ' + ext);

    const adhoc = inspectJsSecurity(
      `async function run(req${ann}) { return db.query(req.body.sql); }\n`,
      'adhoc' + ext,
    ).findings;
    assert.ok(adhoc.some((f) => f.control === '09'), 'unbounded analytical SQL ' + ext);

    const bounded = inspectJsSecurity(
      `async function run(req${ann}) { const maxRows = 100; return db.query(req.body.sql); }\n`,
      'bounded' + ext,
    ).findings;
    assert.ok(!bounded.some((f) => f.control === '09'), 'bounded analytical SQL clean ' + ext);
  }

  // SQL rules: SECURITY DEFINER unqualified custom cast, anon + TABLESAMPLE, @extschema@, pg_tde
  const sqlUnqual = sqlControls(
    "CREATE FUNCTION app.f(x text) RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$ SELECT x::my_custom_type; $$;",
  );
  assert.ok(sqlUnqual.some((f) => f.control === '16' && /CVE-2026-136498/.test(f.message)));
  const sqlBuiltin = sqlControls(
    "CREATE FUNCTION app.f(x int) RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$ SELECT x::text; $$;",
  );
  assert.ok(!sqlBuiltin.some((f) => /CVE-2026-136498/.test(f.message)));

  const sqlAnon = sqlControls(
    "CREATE EXTENSION anon;\nSECURITY LABEL FOR anon ON COLUMN users.name IS 'MASKED WITH VALUE TABLESAMPLE(10)';",
  );
  assert.ok(sqlAnon.some((f) => f.control === '70' && /CVE-2026-136493/.test(f.message)));

  const sqlExtSchema = sqlControls('ALTER TABLE @extschema@.items OWNER TO @extowner@;');
  assert.ok(sqlExtSchema.some((f) => f.control === '70' && /CVE-2026-120153/.test(f.message)));

  const sqlTde = sqlControls('CREATE EXTENSION IF NOT EXISTS pg_tde;');
  assert.ok(sqlTde.some((f) => f.control === '42' && /pg_tde/.test(f.message)));
});

test('v0.23.0: offline contracts, pg-defense diff, CycloneDX 1.6 CBOM, --cbom-diff, and operationalWarnings', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v023-e2e-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const canary = 'SYNTHETIC_V023_CANARY_SECRET';
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'v023-app', dependencies: { pg: '8.20.0' } }));
  fs.writeFileSync(path.join(dir, 'Dockerfile'), `FROM node:24\nFROM postgres:18\n# ${canary}\n`);
  fs.writeFileSync(path.join(dir, 'postgresql.conf'), `ssl = on\nssl_groups = 'X25519MLKEM768'\n`);
  fs.writeFileSync(path.join(dir, 'app.js'), `const { Pool } = require('pg'); const db = new Pool();\n`);

  const report = runDefense('check', dir);
  assert.equal(report.controls.length, 73);
  assert.equal(report.positiveControl.passed, true);
  assert.equal(report.positiveControl.passedCount, report.positiveControl.total);
  assert.equal(report.absenceProof.absentEverywhereIsProven, false);
  assert.equal(report.absenceProof.noKnownGapInSelectedFiles, true);
  assert.match(report.scanFingerprint.sha256, /^[0-9a-f]{64}$/);
  assert.equal(report.pqcFeasibility.verdict, 'ready_now');
  assert.equal(report.evidenceTruncation.truncated, false);
  assert.ok(!JSON.stringify(report).includes(canary));

  // pg-defense diff CLI (revealed / appeared / disappeared / moved / unchanged)
  const beforePath = path.join(dir, 'before.json');
  const afterPath = path.join(dir, 'after.json');
  fs.writeFileSync(
    beforePath,
    JSON.stringify({
      controls: [{ id: '01' }, { id: '36' }],
      findings: [
        { file: 'a.js', control: '36', line: 10, message: 'old' },
        { file: 'b.js', control: '01', line: 5, message: 'fixed' },
        { file: 'c.js', control: '36', line: 2, message: 'moved' },
      ],
    }),
  );
  fs.writeFileSync(
    afterPath,
    JSON.stringify({
      controls: [{ id: '01' }, { id: '36' }, { id: '72' }],
      findings: [
        { file: 'a.js', control: '36', line: 10, message: 'old' },
        { file: 'c.js', control: '36', line: 7, message: 'moved' },
        { file: 'd.js', control: '36', line: 3, message: 'regressed' },
        { file: 'e.js', control: '72', line: 1, message: 'new-control' },
      ],
    }),
  );
  const diffRes = spawnSync(process.execPath, [pgDefenseCli, 'diff', '--before', beforePath, '--after', afterPath, '--json'], {
    encoding: 'utf8',
  });
  assert.equal(diffRes.status, 0, diffRes.stderr);
  const diffOut = JSON.parse(diffRes.stdout);
  assert.deepEqual(diffOut.diff.summary, {
    revealed: 1,
    appeared: 1,
    disappeared: 1,
    moved: 1,
    unchanged: 1,
  });
  assert.deepEqual(diffOut.diff.addedControlIds, ['72']);
  assert.equal(runDiff(beforePath, afterPath).diff.summary.revealed, 1);

  // Invalid report fails closed with INVALID_REPORT
  const badPath = path.join(dir, 'bad.json');
  fs.writeFileSync(badPath, '{"not":"a-report"}');
  const badDiff = spawnSync(process.execPath, [pgDefenseCli, 'diff', '--before', badPath, '--after', afterPath, '--json'], {
    encoding: 'utf8',
  });
  assert.equal(badDiff.status, 1);
  assert.equal(JSON.parse(badDiff.stderr).errorCode, 'INVALID_REPORT');

  // CycloneDX 1.6 CBOM + --cbom-diff CLI
  const cdx = buildCycloneDxCbom(
    [
      { path: 'postgresql.conf', text: "ssl_groups = 'X25519MLKEM768'\n" },
      { path: 'kem.js', text: "crypto.generateKeyPairSync('ml-kem-768');\n" },
    ],
    { projectName: 'v023-app' },
  );
  assert.equal(cdx.bomFormat, 'CycloneDX');
  assert.equal(cdx.specVersion, '1.6');
  assert.ok(cdx.components.some((c) => c.cryptoProperties?.assetType === 'algorithm' && c.name === 'ML-KEM-768'));
  assert.ok(cdx.components.some((c) => c.cryptoProperties?.assetType === 'protocol' && c.name === 'X25519MLKEM768'));

  const beforeCbomPath = path.join(dir, 'before-cbom.json');
  fs.writeFileSync(beforeCbomPath, JSON.stringify(buildCbom([])));
  const cbomCli = spawnSync(
    process.execPath,
    [verifyPqcCli, '--cbom', '--project', dir, '--cbom-format', 'cyclonedx-1.6', '--cbom-diff', beforeCbomPath, '--json'],
    { encoding: 'utf8' },
  );
  assert.equal(cbomCli.status, 0, cbomCli.stderr);
  const cbomJson = JSON.parse(cbomCli.stdout);
  assert.equal(cbomJson.cbom.bomFormat, 'CycloneDX');
  assert.equal(cbomJson.cbom.specVersion, '1.6');
  assert.ok(cbomJson.cbomDiff.tlsHybridGroups.added.includes('X25519MLKEM768'));
  assert.ok(Array.isArray(cbomJson.operationalWarnings));

  // parseOptions rejects invalid --cbom-format
  assert.throws(() => parsePqcOptions(['--cbom', '--project', dir, '--cbom-format', 'xml']));
  assert.throws(() => parsePqcOptions(['--cbom-diff', beforeCbomPath]));

  // verify-pqc runtime includes pqcKit on native Node 24+ and operationalWarnings on Node 22
  const rt = await runRuntimeVerification();
  if (nativePqc) {
    assert.equal(rt.status, 'pass');
    assert.equal(rt.checks.pqcKit.ok, true);
    assert.equal(rt.checks.pqcKit.control72KeyIntegrity, true);
    assert.equal(rt.checks.pqcKit.control73MlDsaHedged, true);
    assert.equal(rt.checks.pqcKit.pqJwtAndBff, true);
    assert.equal(rt.checks.pqcKit.backupWalKit, true);
  } else {
    assert.equal(rt.status, 'unsupported-runtime');
    assert.ok(contracts.collectOperationalWarnings({ runtime: rt }).includes('pqc_native_unavailable'));
  }
});

test('v0.23.0: independent audit regressions (MAJOR-1..4, MINOR-1..6)', async (t) => {
  // MAJOR-1: Knex .enu()/.enum() JS AST & TS fallback exact parity (Zod clean, .concat & multiline caught)
  for (const [ext, ann] of [
    ['.js', ''],
    ['.ts', ': any'],
  ]) {
    const zod1 = inspectJsSecurity(`const s${ann} = z.enum(['open', 'closed']);\n`, 'z1' + ext).findings;
    assert.ok(!zod1.some((f) => /CVE-2026-142190/.test(f.message)), 'z.enum 1-arg clean ' + ext);

    const zod2 = inspectJsSecurity(
      `const s${ann} = z.enum(['open', 'closed'], { required_error: 'req' });\n`,
      'z2' + ext,
    ).findings;
    assert.ok(!zod2.some((f) => /CVE-2026-142190/.test(f.message)), 'z.enum 2-arg clean ' + ext);

    const concatBypass = inspectJsSecurity(
      `function up(table${ann}, req${ann}) { table.enu('status', ['open'].concat(req.body.vals)); }\n`,
      'c1' + ext,
    ).findings;
    assert.ok(concatBypass.some((f) => f.control === '06' && /CVE-2026-142190/.test(f.message)), '.concat caught ' + ext);

    const mlDyn = inspectJsSecurity(
      `function up(table${ann}, req${ann}) {\n  table.enu(\n    'status',\n    req.body.vals\n  );\n}\n`,
      'm1' + ext,
    ).findings;
    assert.ok(mlDyn.some((f) => f.control === '06' && /CVE-2026-142190/.test(f.message)), 'multiline dynamic caught ' + ext);

    const mlSafe = inspectJsSecurity(
      `function up(table${ann}) {\n  table.enu('status', [\n    'open',\n    'a"b',\n  ]);\n}\n`,
      'm2' + ext,
    ).findings;
    assert.ok(!mlSafe.some((f) => /CVE-2026-142190/.test(f.message)), 'multiline static safe ' + ext);
  }

  // MAJOR-2: non-PQC deterministic/hedged clean; canonical export({ type: 'pkcs8', format: 'der' }) caught
  assert.ok(!inspectPqcSecurity('const cfg = { deterministic: true, hedged: false };\n', 'src/app.js').some((f) => f.control === '73'));
  assert.ok(!inspectPqcSecurity('const cfg: any = { deterministic: true, hedged: false };\n', 'src/app.ts').some((f) => f.control === '73'));
  for (const ext of ['.js', '.ts']) {
    const pkcs8Unwiped = inspectPqcSecurity(
      "const k = crypto.generateKeyPairSync('ml-dsa-65'); const der = k.privateKey.export({ type: 'pkcs8', format: 'der' });\n",
      'src/key' + ext,
    );
    assert.ok(pkcs8Unwiped.some((f) => f.control === '73' && /CVE-2026-144703/.test(f.message)), 'pkcs8 order ' + ext);
  }

  // MAJOR-3 + MINOR-2: NaN expiry, NaN JWT TTL, null JWT payload, RFC 9964 empty context interop, public-key guard
  if (nativePqc) {
    const kp = await pqcKit.generateHybridKemKeyPair('X25519MLKEM768');
    const dirSigner = crypto.generateKeyPairSync('ml-dsa-65');
    const expiredEntry = await pqcKit.signKeyDirectoryEntry(dirSigner.privateKey, {
      tenantId: 't1',
      keyId: 'k1',
      variant: 'X25519MLKEM768',
      publicKeyFingerprint: kp.publicBundle.publicKeyFingerprint,
      issuedAt: '2020-01-01T00:00:00Z',
      expiresAt: '2020-06-01T00:00:00Z',
    });
    const nanCheck = await pqcKit.verifyKeyDirectoryEntry(dirSigner.publicKey, expiredEntry, {
      tenantId: 't1',
      keyId: 'k1',
      publicKey: kp.publicBundle,
      nowMs: Number.NaN,
    });
    assert.equal(nanCheck.ok, false);
    assert.equal(nanCheck.reason, 'expired_entry');

    await assert.rejects(
      () => pqcKit.signPqJwt({ sub: 'u1' }, dirSigner.privateKey, { expiresInSeconds: Number.NaN }),
      (e) => e && e.code === 'PQC_INVALID_INPUT',
    );
    // Null JSON payload token must throw PQC_INVALID_JWT, never TypeError
    const hdrB64 = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', typ: 'JWT' })).toString('base64url');
    const nullPayloadB64 = Buffer.from('null').toString('base64url');
    const sigNull = await pqcKit.signPqAsync(dirSigner.privateKey, Buffer.from(`${hdrB64}.${nullPayloadB64}`, 'ascii'));
    const nullTok = `${hdrB64}.${nullPayloadB64}.${sigNull.toString('base64url')}`;
    await assert.rejects(
      () => pqcKit.verifyPqJwt(nullTok, dirSigner.publicKey, { algorithms: ['ML-DSA-65'], audience: 'svc-b' }),
      (e) => e && e.code === 'PQC_INVALID_JWT',
    );
    // Default PQ-JWT verifies with RFC 9964 / panva/jose empty context
    const stdJwt = await pqcKit.signPqJwt({ sub: 'u1', aud: 'svc-b' }, dirSigner.privateKey, { alg: 'ML-DSA-65' });
    const [p0, p1, p2] = stdJwt.token.split('.');
    assert.equal(
      crypto.verify(null, Buffer.from(`${p0}.${p1}`, 'ascii'), dirSigner.publicKey, Buffer.from(p2, 'base64url')),
      true,
    );
    // hpkeSeal rejects a private key passed as recipientPublicKey
    assert.throws(
      () =>
        pqcKit.hpkeSeal({
          recipientPublicKey: kp.mlkem.privateKey,
          plaintext: 'x',
          kem: 'ml-kem-768',
          aead: 'aes-256-gcm',
        }),
      (e) => e && e.code === 'PQC_INVALID_KEY',
    );
  }

  // MAJOR-4: Malformed array elements fail closed with INVALID_REPORT / safeError
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v023-audit-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const nullCtrl = path.join(dir, 'null-ctrl.json');
  const goodRep = path.join(dir, 'good-rep.json');
  fs.writeFileSync(nullCtrl, '{"controls":[null],"findings":[]}');
  fs.writeFileSync(goodRep, '{"controls":[{"id":"01"}],"findings":[]}');
  const badDiff = spawnSync(process.execPath, [pgDefenseCli, 'diff', '--before', nullCtrl, '--after', goodRep, '--json'], {
    encoding: 'utf8',
  });
  assert.equal(badDiff.status, 1);
  assert.equal(JSON.parse(badDiff.stderr).errorCode, 'INVALID_REPORT');

  const nullCompCbom = path.join(dir, 'null-comp.json');
  fs.writeFileSync(nullCompCbom, '{"bomFormat":"CycloneDX","components":[null]}');
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'ts-only', dependencies: { pg: '8.20.0' } }));
  fs.writeFileSync(path.join(dir, 'index.ts'), 'export const x: number = 1;\n');
  const badCbomCli = spawnSync(
    process.execPath,
    [verifyPqcCli, '--cbom', '--project', dir, '--cbom-diff', nullCompCbom, '--json'],
    { encoding: 'utf8' },
  );
  assert.equal(badCbomCli.status, 1);
  assert.match(JSON.parse(badCbomCli.stderr).error, /CycloneDX components/);

  // MINOR-3: CycloneDX 1.6 TLS group omits non-OID string & cross-format KpqC diff is empty
  const kpqcFiles = [
    { path: 'postgresql.conf', text: "ssl_groups = 'X25519MLKEM768'\n" },
    { path: 'k.ts', text: '// SMAUG-T\nconst a = "ml-kem-768";\n' },
  ];
  const cdx = buildCycloneDxCbom(kpqcFiles, { projectName: 'sample-svc' });
  assert.equal(cdx.metadata.component.name, 'sample-svc');
  const tlsComp = cdx.components.find((c) => c.cryptoProperties?.assetType === 'protocol');
  assert.equal(tlsComp.cryptoProperties.oid, undefined);
  const crossDiff = contracts.diffCboms(buildCbom(kpqcFiles), cdx);
  assert.deepEqual(crossDiff.algorithms, { added: [], removed: [] });
  assert.deepEqual(crossDiff.kpqcAlgorithms, { added: [], removed: [] });
  assert.deepEqual(crossDiff.tlsHybridGroups, { added: [], removed: [] });

  // MINOR-5: TS-only project reports layers.jsAst === 'not_applicable'
  const tsOnlyReport = runDefense('check', dir);
  assert.equal(tsOnlyReport.absenceProof.layers.jsAst, 'not_applicable');
  assert.equal(tsOnlyReport.absenceProof.layers.tsFallback, 'fallback_only');
  assert.equal(tsOnlyReport.absenceProof.absentEverywhereIsProven, false);
  assert.equal(tsOnlyReport.absenceProof.noKnownGapInSelectedFiles, false);

  // MINOR-6: SQL SECURITY DEFINER string literal '::ffff:127.0.0.1' and builtin ::tsvector do not FP
  const sqlClean = sqlControls(
    "CREATE FUNCTION app.ok(x text) RETURNS tsvector LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$ SELECT '::ffff:127.0.0.1'::text || to_tsvector(x)::tsvector; $$;",
  );
  assert.ok(!sqlClean.some((f) => /CVE-2026-136498/.test(f.message)));
});
