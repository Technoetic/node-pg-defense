'use strict';

// v0.27.0 PQC implementation-attack defenses and advisory mappings:
// ePrint 2026/1147 standalone ML-KEM SPOF, ePrint 2025/1956 shuffled Kyber CCA,
// ePrint 2024/1522 Mind the Faulty Keccak, ePrint 2025/2025 ECDSA->ML-DSA implementation map,
// node-postgres #3746/#3655/#3677/#3651 option checks, KNVD 2026-12-02 OpenSSL advisories and
// PostgreSQL CVE-2026-19385.

const { test } = require('node:test');
const assert = require('node:assert/strict');

const pqcScan = require('../lib/pqc-scan.cjs');
const { inspectPqcSecurity, buildCbom, assessBlindingCountermeasures } = pqcScan;
const { inspectJsSecurity } = require('../lib/js-scan.cjs');
const { inspectConfigSecurity } = require('../lib/config-scan.cjs');
const { inspectAdvisories, PG_MIN_MINOR_BY_MAJOR } = require('../lib/advisories.cjs');
const {
  OPENSSL_ADVISORIES,
  classifyOpenSslAdvisoryVersion,
  collectPqcRuntimeEvidence,
} = require('../lib/pqc-runtime-evidence.cjs');
const { IMPLEMENTATION_ATTACK_MAP } = require('../lib/pqc-transition-evidence.cjs');
const { assessControls } = require('../lib/controls.cjs');

const pqcFindings = (code, file = 'src/db.js') => inspectPqcSecurity(code, file);
const jsFindings = (code, file = 'src/db.js') => inspectJsSecurity(code, file).findings;

test('v0.27.0: control 39 flags standalone ML-KEM groups and cites ePrint 2026/1147', () => {
  const pgStandalone = pqcFindings("ssl_groups = 'MLKEM768'\n", 'postgresql.conf');
  const hit = pgStandalone.filter((f) => f.control === '39' && /ePrint 2026\/1147/.test(f.message));
  assert.equal(hit.length, 1);
  assert.match(hit[0].message, /single point of failure/i);
  assert.match(hit[0].message, /Finished/);

  // Hybrid present alongside standalone: not a single point of failure, no SPOF finding.
  const mixed = pqcFindings("ssl_groups = 'X25519MLKEM768:MLKEM768'\n", 'postgresql.conf');
  assert.ok(!mixed.some((f) => /ePrint 2026\/1147/.test(f.message)));
  // Pure hybrid: no 39 finding at all.
  const hybrid = pqcFindings("ssl_groups = 'X25519MLKEM768:SecP256r1MLKEM768'\n", 'postgresql.conf');
  assert.ok(!hybrid.some((f) => f.control === '39'));

  const jsStandalone = pqcFindings("const tls = { ecdhCurve: 'MLKEM768', minVersion: 'TLSv1.3' };", 'src/tls.js');
  assert.ok(jsStandalone.some((f) => f.control === '39' && /ePrint 2026\/1147/.test(f.message)));

  const nginx = pqcFindings('ssl_ecdh_curve MLKEM768;\n', 'nginx.conf');
  assert.ok(nginx.some((f) => f.control === '39' && /ePrint 2026\/1147/.test(f.message)));
});

test('v0.27.0: shuffling is a secondary mitigation (shuffle_only), never one of the three axes', () => {
  const shuffleOnly = assessBlindingCountermeasures({ evidence: { shuffling: true } });
  assert.equal(shuffleOnly.verdict, 'needs-analysis');
  assert.equal(shuffleOnly.shuffling, 'impl');
  assert.equal(shuffleOnly.shuffleOnly, true);
  assert.equal(shuffleOnly.reason, 'shuffle_only');
  assert.ok(shuffleOnly.reasons.includes('shuffle_only'));
  assert.ok(Object.values(shuffleOnly.axes).every((v) => v === 'needs-analysis'));

  const withBlinding = assessBlindingCountermeasures({ evidence: { shuffling: true, 'ntt-blinding': true } });
  assert.equal(withBlinding.shuffleOnly, false);
  assert.equal(withBlinding.verdict, 'needs-analysis');

  const absent = assessBlindingCountermeasures({ evidence: {} });
  assert.equal(absent.shuffling, 'absent');
  assert.equal(absent.shuffleOnly, false);

  const code =
    "const { ml_kem768 } = require('@noble/post-quantum/ml-kem');\n" +
    'const shuffledPolynomial = shuffle(poly);\n' +
    'const out = ml_kem768.encapsulate(pub);';
  const f = pqcFindings(code, 'src/kem.js');
  assert.ok(f.some((x) => x.control === '67' && /ePrint 2025\/1956/.test(x.message) && /shuffl/i.test(x.message)));
  assert.ok(f.some((x) => x.control === '41' && /ePrint 2025\/1956/.test(x.message)));

  const withBlindingCode =
    'const nttBlinding = true;\nconst crtBlinding = true;\n' +
    code;
  assert.ok(!pqcFindings(withBlindingCode, 'src/kem.js').some((x) => /ePrint 2025\/1956/.test(x.message)));

  const cbom = buildCbom([{ path: 'src/kem.js', text: code }]);
  assert.equal(cbom.countermeasures.shuffling, 'impl');
  const cbomAbsent = buildCbom([{ path: 'src/kem.js', text: 'const x = ml_kem768.encapsulate(pub);' }]);
  assert.equal(cbomAbsent.countermeasures.shuffling, 'absent');
});

test('v0.27.0: Keccak/SHAKE integrity sub-item and loop-abort static signal (ePrint 2024/1522)', () => {
  const native = assessBlindingCountermeasures({ native: true });
  assert.equal(native.keccakIntegrity, 'openssl');
  assert.equal(native.verdict, 'provided');
  assert.match(native.note, /does not verify/);

  const nonNative = assessBlindingCountermeasures({ evidence: { 'ntt-blinding': true } });
  assert.equal(nonNative.keccakIntegrity, 'unknown');
  assert.ok(nonNative.reasons.includes('keccak_fault_unmitigated'));

  const withKeccak = assessBlindingCountermeasures({
    evidence: { 'ntt-blinding': true, 'crt-blinding': true, 'fault-detection': true, 'keccak-integrity': true },
  });
  assert.equal(withKeccak.keccakIntegrity, 'impl');
  assert.equal(withKeccak.verdict, 'provided');

  const softwareKeccak =
    'function keccakF1600(state) { for (let r = 0; r < 24; r++) { round(state, r); } return state; }\n' +
    "const sig = signPqAsync(priv, msg);";
  const f = pqcFindings(softwareKeccak, 'src/keccak.js');
  assert.ok(f.some((x) => x.control === '67' && /ePrint 2024\/1522/.test(x.message)));
  assert.ok(f.some((x) => x.control === '73' && /ePrint 2024\/1522/.test(x.message)));

  const withGuard = 'const keccakIntegrity = { doubleHashCheck: true, loopCountGuard: true };\n' + softwareKeccak;
  assert.ok(!pqcFindings(withGuard, 'src/keccak.js').some((x) => /ePrint 2024\/1522/.test(x.message)));

  const cbom = buildCbom([{ path: 'src/keccak.js', text: 'const keccakIntegrity = true;' }]);
  assert.equal(cbom.countermeasures.keccakIntegrity, 'impl');
});

test('v0.27.0: IMPLEMENTATION_ATTACK_MAP covers ECDSA->ML-DSA re-evidence and controls 63/73 require it', () => {
  assert.ok(Array.isArray(IMPLEMENTATION_ATTACK_MAP));
  assert.ok(IMPLEMENTATION_ATTACK_MAP.length >= 6);
  const attacks = new Set(IMPLEMENTATION_ATTACK_MAP.map((r) => r.attack));
  for (const a of ['timing', 'fault', 'nonce', 'rejection-sampling', 'keccak-fault', 'zeroization']) {
    assert.ok(attacks.has(a), a);
  }
  for (const row of IMPLEMENTATION_ATTACK_MAP) {
    assert.ok(['ecdsa', 'ml-dsa', 'both'].includes(row.surface));
    assert.ok(['timing', 'fault', 'nonce', 'rejection-sampling', 'keccak-fault', 'zeroization'].includes(row.attack));
    assert.ok(typeof row.countermeasure === 'string' && row.countermeasure.length > 0);
    assert.ok(row.carriedOver === true || row.carriedOver === false || row.carriedOver === 'na');
    assert.ok(Array.isArray(row.evidenceRequired) && row.evidenceRequired.length > 0);
  }
  const ecdsaNonce = IMPLEMENTATION_ATTACK_MAP.find((r) => r.surface === 'ecdsa' && r.attack === 'nonce');
  assert.equal(ecdsaNonce.carriedOver, false);

  const controls = assessControls([]);
  const c63 = controls.find((c) => c.id === '63');
  const c73 = controls.find((c) => c.id === '73');
  assert.match(c63.action, /ePrint 2025\/2025/);
  assert.match(c63.action, /구현 대응책이 이전됐다고 보지 않는다/);
  assert.match(c73.action, /Hedged/);
  assert.match(c73.action, /Keccak/);
  assert.match(c73.verification, /거절 샘플링 타이밍 CT-KAT robust/);
  assert.match(c73.verification, /힌트 인덱스 검증/);
});

test('v0.27.0: control 40 checks channel_binding/require_auth, scramMaxIterations and #3746 open status', () => {
  const good = pqcFindings(
    "const { Pool } = require('pg');\nconst pool = new Pool({ channel_binding: 'require', require_auth: 'scram-sha-256', ssl: { rejectUnauthorized: true } });",
    'src/db.js',
  ).filter((f) => f.control === '40');
  assert.ok(good.some((f) => /#3746/.test(f.message) && /silently ignored/.test(f.message)));
  assert.ok(!good.some((f) => /fails silently/.test(f.message)));
  assert.ok(!good.some((f) => /permits password or md5/.test(f.message)));

  const noSsl = pqcFindings(
    "const { Pool } = require('pg');\nnew Pool({ channel_binding: 'require', ssl: false });",
    'src/db.js',
  );
  assert.ok(noSsl.some((f) => f.control === '40' && /channel_binding=require is combined with ssl disabled/.test(f.message)));

  const weakAuth = pqcFindings(
    "const { Pool } = require('pg');\nnew Pool({ channel_binding: 'require', require_auth: 'password,scram-sha-256', ssl: { rejectUnauthorized: true } });",
    'src/db.js',
  );
  assert.ok(weakAuth.some((f) => f.control === '40' && /permits password or md5/.test(f.message)));

  const missingRequireAuth = pqcFindings(
    "const { Pool } = require('pg');\nnew Pool({ channel_binding: 'require', ssl: { rejectUnauthorized: true } });",
    'src/db.js',
  );
  assert.ok(missingRequireAuth.some((f) => f.control === '40' && /without require_auth=scram-sha-256/.test(f.message)));

  const uriGood = pqcFindings(
    "const u = 'postgres://user@db.example.invalid/app?channel_binding=require&require_auth=scram-sha-256&sslmode=verify-full';",
    'src/db.js',
  );
  assert.ok(!uriGood.some((f) => /channel_binding/.test(f.message) && f.control === '40'));

  const preferOnly = pqcFindings("new Pool({ enableChannelBinding: true });", 'src/db.js');
  assert.ok(preferOnly.some((f) => f.control === '40' && /enableChannelBinding/.test(f.message) && /prefer\/opt-in/.test(f.message)));

  const scramOff = pqcFindings("new Pool({ scramMaxIterations: 0 });", 'src/db.js');
  assert.ok(scramOff.some((f) => f.control === '40' && /scramMaxIterations: 0 disables/.test(f.message) && /#3655/.test(f.message) && /#3677/.test(f.message)));
  const scramHigh = pqcFindings("new Pool({ scramMaxIterations: 200000 });", 'src/db.js');
  assert.ok(scramHigh.some((f) => f.control === '40' && /above the 100000 default cap/.test(f.message)));
  const scramDefault = pqcFindings("new Pool({ scramMaxIterations: 100000 });", 'src/db.js');
  assert.ok(!scramDefault.some((f) => /scramMaxIterations/.test(f.message)));

  const scramUri = pqcFindings("const u = 'postgres://user@db.example.invalid/app?scramMaxIterations=0';", 'src/db.js');
  assert.ok(scramUri.some((f) => f.control === '40' && /scramMaxIterations: 0/.test(f.message)));

  const pkgRule = inspectAdvisories(JSON.stringify({ dependencies: { pg: '8.20.0' } }, null, 2), 'package.json');
  const pgMsg = pkgRule.find((f) => /brianc\/node-postgres#3656/.test(f.message)).message;
  assert.match(pgMsg, /#3655/);
  assert.match(pgMsg, /#3677/);
  assert.match(pgMsg, /scramMaxIterations/);
  assert.match(pgMsg, /100000/);
  assert.equal(inspectAdvisories(JSON.stringify({ dependencies: { pg: '8.21.0' } }, null, 2), 'package.json').length, 0);

  const cfg = inspectConfigSecurity(
    'ENV DATABASE_URL=postgres://user@db.example.invalid/app?scramMaxIterations=0&channel_binding=require&sslmode=disable\n',
    'Dockerfile',
  );
  assert.ok(cfg.some((f) => f.control === '40' && /scramMaxIterations=0/.test(f.message)));
  assert.ok(cfg.some((f) => f.control === '40' && /channel_binding=require/.test(f.message)));
});

test('v0.27.0: dynamic connectionString + sslcert/sslkey/sslrootcert and committed absolute paths are flagged (#3651)', () => {
  const dynamic = jsFindings(
    "const { Pool } = require('pg');\n" +
      'const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { sslrootcert: caPath } });',
    'src/db.js',
  );
  assert.ok(dynamic.some((f) => f.control === '36' && /#3651/.test(f.message) && /fs\.readFileSync/.test(f.message)));
  assert.ok(dynamic.some((f) => f.control === '40' && /#3651/.test(f.message)));

  const staticPath = jsFindings(
    "const { Pool } = require('pg');\nconst pool = new Pool({ connectionString: 'postgres://user@db.example.invalid/app?sslcert=/etc/passwd' });",
    'src/db.js',
  );
  assert.ok(staticPath.some((f) => f.control === '36' && /#3651/.test(f.message)));

  const traversal = jsFindings(
    "const { Pool } = require('pg');\nconst pool = new Pool({ connectionString: 'postgres://user@db.example.invalid/app?sslkey=../secrets/key.pem' });",
    'src/db.js',
  );
  assert.ok(traversal.some((f) => f.control === '40' && /#3651/.test(f.message)));

  const safeRelative = jsFindings(
    "const { Pool } = require('pg');\nconst pool = new Pool({ connectionString: 'postgres://user@db.example.invalid/app?sslrootcert=ca.pem' });",
    'src/db.js',
  );
  assert.ok(!safeRelative.some((f) => /#3651/.test(f.message)));
});

test('v0.27.0: KNVD 2026-12-02 OpenSSL advisories and PostgreSQL CVE-2026-19385 without floor changes', () => {
  const byId = new Map(OPENSSL_ADVISORIES.map((a) => [a.id, a]));
  assert.equal(OPENSSL_ADVISORIES.length, 15);
  for (const id of [
    'CVE-2026-95691',
    'CVE-2026-95692',
    'CVE-2026-107494',
    'CVE-2026-120667',
    'CVE-2026-121482',
    'CVE-2026-124709',
    'CVE-2026-107493',
    'CVE-2026-107496',
    'CVE-2026-123780',
  ]) {
    assert.ok(byId.has(id), id);
  }
  // 3.5.10 / 4.0.4 / 4.1.1 floors are unchanged for the new entries.
  assert.equal(classifyOpenSslAdvisoryVersion('3.5.9', byId.get('CVE-2026-95691').fixedByBranch), 'within-listed-range');
  assert.equal(classifyOpenSslAdvisoryVersion('3.5.10', byId.get('CVE-2026-95691').fixedByBranch), 'outside-listed-ranges');
  assert.equal(classifyOpenSslAdvisoryVersion('4.0.3', byId.get('CVE-2026-95692').fixedByBranch), 'within-listed-range');
  assert.equal(classifyOpenSslAdvisoryVersion('4.1.0', byId.get('CVE-2026-124709').fixedByBranch), 'within-listed-range');
  // 4.0/4.1-only entries must NOT match 3.5.
  for (const id of ['CVE-2026-120667', 'CVE-2026-123780']) {
    assert.equal(classifyOpenSslAdvisoryVersion('3.5.9', byId.get(id).fixedByBranch), 'outside-listed-ranges', id);
    assert.equal(classifyOpenSslAdvisoryVersion('4.0.3', byId.get(id).fixedByBranch), 'within-listed-range', id);
    assert.equal(classifyOpenSslAdvisoryVersion('4.0.4', byId.get(id).fixedByBranch), 'outside-listed-ranges', id);
    assert.equal(classifyOpenSslAdvisoryVersion('4.1.0', byId.get(id).fixedByBranch), 'within-listed-range', id);
    assert.equal(classifyOpenSslAdvisoryVersion('4.1.1', byId.get(id).fixedByBranch), 'outside-listed-ranges', id);
  }
  const ev = collectPqcRuntimeEvidence();
  assert.equal(ev.advisories.length, 15);

  // PostgreSQL 19 joined in v0.32.0 (19.0 is its first release); CVE-2026-19385 appears in the container message (already covered by floor).
  assert.deepEqual({ ...PG_MIN_MINOR_BY_MAJOR }, { 19: 0, 18: 7, 17: 12, 16: 16, 15: 20 });
  const pg = inspectAdvisories('FROM postgres:18.6.0\n', 'Dockerfile');
  assert.equal(pg.length, 1);
  assert.match(pg[0].message, /CVE-2026-19385/);
  assert.match(pg[0].message, /pg_dump/);
  assert.equal(inspectAdvisories('FROM postgres:18.7.0\n', 'Dockerfile').length, 0);

  const c30 = assessControls([]).find((c) => c.id === '30');
  assert.match(c30.action, /CVE-2026-95691/);
  assert.match(c30.action, /CVE-2026-120667/);
  assert.match(c30.action, /CVE-2026-19385/);
  assert.match(c30.verification, /격리된 OS 계정/);
});
