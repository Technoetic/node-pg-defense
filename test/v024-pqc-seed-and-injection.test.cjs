'use strict';

// v0.24.0: PQC seed integrity (ePrint 2025/2009), ML-DSA rejection-sampling timing (ePrint 2025/214),
// server column-name prototype pollution (brianc/node-postgres#3656), pooled transaction-local
// settings (now-next.nl 2026-10), multi-statement / stacked query escape (Datadog Security Labs)
// and validate-before-canonicalize host checks (CVE-2026-126837).

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const pqcKit = require('../lib/pqc-kit.cjs');
const { inspectPqcSecurity } = require('../lib/pqc-scan.cjs');
const { inspectJsSecurity, splitSqlTopLevelStatements } = require('../lib/js-scan.cjs');
const { inspectSqlSecurity, extractSqlStatements } = require('../lib/sql-scan.cjs');
const { inspectAdvisories } = require('../lib/advisories.cjs');
const { assessControls } = require('../lib/controls.cjs');
const { runDefense } = require('../scripts/pg-defense.cjs');

const root = path.resolve(__dirname, '..');
const native = pqcKit.isNativePqcSupported();

function seedBytes(length, base) {
  return Buffer.from(Array.from({ length }, (_, i) => (i * base + 11) & 0xff));
}

function jsFindings(code, file = 'src/repo.js') {
  return inspectJsSecurity(code, file).findings;
}

function sqlFindings(sql) {
  return inspectSqlSecurity(extractSqlStatements(sql), sql.split(/\r\n|\r|\n/), 'migrations/001.sql');
}

test('v0.24.0: 73 controls, matching release links and current plugin manifests', () => {
  const report = assessControls([]);
  assert.equal(report.length, 73);
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(pkg.version, '0.30.1');
  for (const manifest of ['plugin.json', '.claude-plugin/plugin.json', '.codex-plugin/plugin.json']) {
    const doc = JSON.parse(fs.readFileSync(path.join(root, manifest), 'utf8'));
    assert.equal(doc.version, pkg.version, manifest);
  }
  const marketplace = JSON.parse(fs.readFileSync(path.join(root, '.claude-plugin/marketplace.json'), 'utf8'));
  assert.equal(marketplace.plugins[0].version, pkg.version);
  const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
  assert.ok(readme.includes('releases/tag/v' + pkg.version + '"'));
  assert.ok(readme.includes('git clone --branch v' + pkg.version + ' '));
  assert.ok(fs.readFileSync(path.join(root, 'docs/art/badge-release.svg'), 'utf8').includes('v' + pkg.version + '<'));
  const current = fs.readFileSync(path.join(root, 'docs/releases/v' + pkg.version + '.md'), 'utf8');
  assert.equal(current.split(/\r?\n/, 1)[0], '# Node PG Defense v' + pkg.version);
  const notes = fs.readFileSync(path.join(root, 'docs', 'releases', 'v0.24.0.md'), 'utf8');
  assert.match(notes, /ePrint 2025\/2009/);
  assert.match(notes, /replacementChain/);
});

test('v0.24.0: seed entropy checks reject degenerate, short and constant seeds (ePrint 2025/2009)', () => {
  const cases = [
    ['all-zero', Buffer.alloc(64), 'PQC_DEGENERATE_SEED'],
    ['constant', Buffer.alloc(64, 0x11), 'PQC_LOW_ENTROPY_SEED'],
    ['short', Buffer.alloc(16, 0x5a), 'PQC_INVALID_SEED_LENGTH'],
  ];
  for (const [label, seed, code] of cases) {
    assert.throws(
      () => pqcKit.assertSeedEntropy(seed, { asymmetricKeyType: 'ml-kem-768' }),
      (e) => e.code === code,
      label,
    );
  }
  // A 64-byte seed with two distinct values is still degenerate for lattice sampling.
  const twoValues = Buffer.alloc(64);
  for (let i = 0; i < 32; i++) twoValues[i] = 0x01;
  assert.throws(() => pqcKit.assertSeedEntropy(twoValues, { asymmetricKeyType: 'ml-kem-768' }), (e) => e.code === 'PQC_LOW_ENTROPY_SEED');
  // A healthy seed reports its measured properties and leaves the caller's buffer untouched.
  const good = seedBytes(64, 37);
  const before = Buffer.from(good);
  const info = pqcKit.assertSeedEntropy(good, { asymmetricKeyType: 'ml-kem-768' });
  assert.equal(info.length, 64);
  assert.ok(info.distinctBytes >= 8);
  assert.ok(good.equals(before), 'caller seed buffer must not be wiped or modified');
  // Slh-DSA has no raw-seed form in node:crypto, so seeding it is refused rather than guessed.
  assert.throws(() => pqcKit.assertSeedEntropy(seedBytes(32, 7), { asymmetricKeyType: 'slh-dsa-sha2-128s' }), (e) => e.code === 'PQC_UNSUPPORTED_VARIANT');
});

test('v0.24.0: seeded key derivation is deterministic, key-pair consistent and round-trips', { skip: !native && 'native PQC runtime required' }, async () => {
  const seed = seedBytes(64, 37);
  const a = pqcKit.importSeededKeyPair('ml-kem-768', seed);
  const b = pqcKit.importSeededKeyPair('ml-kem-768', seed);
  assert.equal(a.publicKeyFingerprint, b.publicKeyFingerprint);
  assert.equal(pqcKit.verifyKeyPairConsistency(a.privateKey, a.publicKey), true);

  const kp = await pqcKit.generateHybridKemKeyPair('X25519MLKEM768', { mlkemSeed: seed });
  const enc = await pqcKit.hybridEncapsulate(kp.publicBundle, { info: 'v024' });
  const dec = pqcKit.hybridDecapsulate(kp.privateBundle, enc.encapsulation, { info: 'v024' });
  assert.ok(enc.sharedKey.equals(dec));
  enc.sharedKey.fill(0);
  dec.fill(0);

  await assert.rejects(
    pqcKit.hybridEncapsulate({ ...kp.publicBundle, publicKeyFingerprint: '00'.repeat(32) }, {}),
    (e) => e.code === 'PQC_FINGERPRINT_MISMATCH',
  );

  // A seeded ML-DSA key still signs hedged: two signatures over one message differ.
  const dsa = pqcKit.importSeededKeyPair('ml-dsa-65', seedBytes(32, 97));
  const msg = Buffer.from('v024 seeded hedge', 'utf8');
  const s1 = await pqcKit.signPqAsync(dsa.privateKey, msg, { publicKey: dsa.publicKey });
  const s2 = await pqcKit.signPqAsync(dsa.privateKey, msg, { publicKey: dsa.publicKey });
  assert.ok(!s1.equals(s2));
  const other = crypto.generateKeyPairSync('ml-dsa-65');
  await assert.rejects(
    pqcKit.signPqAsync(dsa.privateKey, msg, { publicKey: other.publicKey }),
    (e) => e.code === 'PQC_SIGN_KEY_MISMATCH',
  );
});

test('v0.24.0: control 73 flags application rejection sampling without constant-time evidence (ePrint 2025/214)', () => {
  const custom = [
    'function sampleChallenge(seed) {',
    '  while (true) { const c = rejectionSampling(seed); if (ok(c)) return c; }',
    '}',
  ].join('\n');
  const customFindings = inspectPqcSecurity(custom, 'src/mldsa-custom.js');
  assert.ok(customFindings.some((f) => f.control === '73' && /ePrint 2025\/214/.test(f.message)));

  const withEvidence = custom + '\nconst timingEvidence = { dudect: true };';
  assert.ok(!inspectPqcSecurity(withEvidence, 'src/mldsa-ct.js').some((f) => f.control === '73' && /2025\/214/.test(f.message)));

  const nativeDelegation = "const { sign } = require('node:crypto');\nfunction signAll(k, m) { return sampleInBall; }";
  assert.ok(!inspectPqcSecurity(nativeDelegation, 'src/native.js').some((f) => /2025\/214/.test(f.message)));

  const controls = assessControls([]);
  assert.match(controls.find((c) => c.id === '73').action, /2025\/214/);
  assert.match(controls.find((c) => c.id === '72').action, /2025\/2009/);
});

test('v0.24.0: pg and pg-connection-string prototype-pollution floors (brianc/node-postgres#3656)', () => {
  const pg = (version) =>
    inspectAdvisories(JSON.stringify({ dependencies: { pg: version } }, null, 2), 'package.json').filter((f) => /8\.21\.0/.test(f.message));
  assert.equal(pg('8.20.0').length, 1);
  assert.equal(pg('8.13.1').length, 1);
  assert.equal(pg('8.21.0').length, 0);
  assert.equal(pg('8.23.1').length, 0);

  const pcs = (version) =>
    inspectAdvisories(JSON.stringify({ dependencies: { 'pg-connection-string': version } }, null, 2), 'package.json').filter((f) =>
      /2\.13\.0/.test(f.message),
    );
  assert.equal(pcs('2.12.0').length, 1);
  assert.equal(pcs('2.13.0').length, 0);
});

test('v0.24.0: server column-name prototype pollution is flagged unless rows are guarded (control 08)', () => {
  const merge = "const rows = await pool.query('SELECT 1 AS id');\nconst out = rows.rows.map((row) => ({ ...row }));";
  assert.ok(jsFindings(merge).some((f) => f.control === '08'));
  assert.ok(jsFindings("Object.assign(user, rows[0]);").some((f) => f.control === '08'));
  assert.ok(jsFindings('for (const col of cols) { target[col] = row[col]; }').some((f) => f.control === '08'));
  assert.ok(jsFindings("const out = Object.fromEntries(rows.map((r) => [r.id, r]));").some((f) => f.control === '08'));

  const guarded = [
    "const out = Object.create(null);",
    'for (const row of rows) {',
    "  if (Object.hasOwn(row, '__proto__')) continue;",
    '  Object.assign(out, row);',
    '}',
  ].join('\n');
  assert.ok(!jsFindings(guarded).some((f) => f.control === '08'));
  // Unrelated object copies stay quiet.
  assert.ok(!jsFindings('const config = { ...defaults };').some((f) => f.control === '08'));
});

test('v0.24.0: set_config(..., true) outside an explicit transaction is flagged in JS and SQL (control 15)', () => {
  const outside = 'await client.query("SELECT set_config(\'app.tenant_id\', $1, true)", [tenantId]);';
  assert.ok(jsFindings(outside).some((f) => f.control === '15'));
  assert.ok(jsFindings("await client.query('SET LOCAL app.tenant_id = $1', [t]);").some((f) => f.control === '15'));

  const inside = "await client.query('BEGIN; SELECT set_config(\\'app.tenant_id\\', $1, true); UPDATE t SET x = 1; COMMIT;', [t]);";
  assert.ok(!jsFindings(inside).some((f) => f.control === '15'));
  assert.ok(!jsFindings("await client.query('BEGIN');\nawait client.query('UPDATE t SET x = 1');\nawait client.query('COMMIT');").some((f) => f.control === '15'));

  assert.ok(sqlFindings("SELECT set_config('app.tenant_id', $1, true);\nSELECT 1;").some((f) => f.control === '15'));
  assert.ok(sqlFindings("SET LOCAL app.tenant_id = 'x';\nSELECT 1;").some((f) => f.control === '15'));
  assert.deepEqual(sqlFindings("BEGIN;\nSELECT set_config('app.tenant_id', $1, true);\nCOMMIT;"), []);
  // A CREATE FUNCTION body's BEGIN is not a transaction block.
  assert.ok(
    sqlFindings("CREATE FUNCTION f() RETURNS void AS $$\nBEGIN\n  PERFORM set_config('app.tenant_id', 'x', true);\nEND;\n$$ LANGUAGE plpgsql;").some(
      (f) => f.control === '15',
    ),
  );
});

test('v0.24.0: multi-statement and stacked read-only escape are flagged (control 09)', () => {
  assert.deepEqual(splitSqlTopLevelStatements('SELECT 1;'), ['SELECT 1']);
  assert.deepEqual(splitSqlTopLevelStatements("SELECT ';' FROM t;"), ["SELECT ';' FROM t"]);
  assert.equal(splitSqlTopLevelStatements('SELECT 1; SELECT 2;').length, 2);

  const stacked = "await client.query('COMMIT; DROP SCHEMA public CASCADE;');";
  const findings = jsFindings(stacked);
  assert.ok(findings.some((f) => f.control === '09' && /COMMIT/.test(f.message)));
  assert.ok(findings.some((f) => f.control === '09' && /more than one top-level/.test(f.message)));

  assert.ok(jsFindings("await client.query('SELECT 1; SELECT 2');").some((f) => f.control === '09' && /more than one top-level/.test(f.message)));
  // A BEGIN .. COMMIT block in one text is the documented safe form and stays unreported.
  assert.ok(!jsFindings("await client.query('BEGIN READ ONLY; SELECT 1; COMMIT');").some((f) => f.control === '09'));
  // Semicolons inside a dollar-quoted body or a literal do not split statements.
  assert.ok(!jsFindings("await client.query('SELECT $$a;b$$');").some((f) => f.control === '09'));
});

test('v0.24.0: TS fallback applies the same 08/09/15 rules as the AST path', () => {
  const ts = [
    'type Row = { id: string };',
    'export async function load(pool: any, tenant: string): Promise<Row[]> {',
    '  const out: any = {};',
    "  const rows = await pool.query('SELECT * FROM t');",
    '  Object.assign(out, rows.rows[0]);',
    '  await pool.query("SELECT set_config(\'app.tenant_id\', $1, true)", [tenant]);',
    "  await pool.query('COMMIT; DROP TABLE t;');",
    '  return out;',
    '}',
  ].join('\n');
  const result = inspectJsSecurity(ts, 'src/load.ts');
  assert.equal(result.parsed, false);
  const controls = new Set(result.findings.map((f) => f.control));
  assert.ok(controls.has('08'));
  assert.ok(controls.has('15'));
  assert.ok(controls.has('09'));
});

test('v0.24.0: validate-before-canonicalize host checks are flagged (CVE-2026-126837, control 36)', () => {
  const unsafe = [
    "const addrs = await dns.promises.resolveSrv('_mongodb._tcp.example.com');",
    'for (const r of addrs) {',
    "  if (!r.name.endsWith('.example.com')) throw new Error('bad');",
    "  const u = new URL('iLoveJS://' + r.name);",
    '}',
  ].join('\n');
  assert.ok(jsFindings(unsafe).some((f) => f.control === '36' && /CVE-2026-126837/.test(f.message)));

  const safe = [
    'const host = normalizeDnsName(r.name);',
    "if (!host.endsWith('.example.com')) throw new Error('bad');",
    "const u = new URL('iLoveJS://' + host);",
  ].join('\n');
  assert.ok(!jsFindings(safe).some((f) => f.control === '36' && /CVE-2026-126837/.test(f.message)));

  // No host context and no suffix check: quiet.
  assert.ok(!jsFindings("const ok = file.endsWith('.js');").some((f) => /CVE-2026-126837/.test(f.message)));
});

test('v0.24.0: Node 2026-12 message names CVE-2026-143941 and keeps its floor', () => {
  const findings = inspectAdvisories('FROM node:22.23.5\n', 'Dockerfile');
  const nodeFinding = findings.find((f) => f.control === '30');
  assert.ok(nodeFinding);
  assert.match(nodeFinding.message, /CVE-2026-143941/);
  assert.match(nodeFinding.message, /22\.24\.0/);
  assert.equal(inspectAdvisories('FROM node:22.24.0\n', 'Dockerfile').filter((f) => f.control === '30').length, 0);
});

test('v0.24.0: pg-defense check wires the new rules into one report', () => {
  const os = require('node:os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v024-'));
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'svc', dependencies: { pg: '8.20.0' } }));
    fs.mkdirSync(path.join(dir, 'src'));
    fs.writeFileSync(
      path.join(dir, 'src', 'repo.js'),
      [
        "const { Pool } = require('pg');",
        'const pool = new Pool();',
        "async function t(tenantId) { const c = await pool.connect(); try { await c.query(\"SELECT set_config('app.tenant_id', $1, true)\", [tenantId]); } finally { c.release(); } }",
        "async function rows() { const r = await pool.query('SELECT 1 AS id'); return r.rows.map((row) => ({ ...row })); }",
        'module.exports = { t, rows };',
      ].join('\n'),
    );
    const report = runDefense('check', dir);
    const controls = new Set(report.findings.map((f) => f.control));
    assert.ok(controls.has('30'));
    assert.ok(controls.has('15'));
    assert.ok(controls.has('08'));
    assert.equal(report.replacementChain.schema, 'node-pg-defense/replacement-chain/v1');
    assert.equal(report.crossLayerConvergence.schema, 'node-pg-defense/cross-layer-convergence/v1');
    assert.equal(report.measuredVsPredicted.summary.claimAllowedCount, 0);
    assert.equal(report.neighbourDensityAnomaly.threshold, 0.35);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
