'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  ADVISORY_BASELINE_AS_OF,
  inspectAdvisories,
  inspectPnpmLockYaml,
  inspectYarnLock,
  isVersionNotKnown,
  listAdvisoryMeasurements,
} = require('../lib/advisories.cjs');
const { inspectPqcSecurity } = require('../lib/pqc-scan.cjs');
const { inspectConfigSecurity } = require('../lib/config-scan.cjs');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');
const { fileLimitation } = require('../lib/report-coverage.cjs');
const { runDefense } = require('../scripts/pg-defense.cjs');
const {
  MEASURED_CORPUS_V034,
  assessThreeAxisReliability,
  triageSqlSitesWithElimination,
  sampleMatchedNullControls,
  verifyChunkCompleteness,
  assessCacheReuseHonesty,
} = require('../lib/contracts.cjs');

test('v0.35.0 advisories: @feathersjs/knex, undici, Adminer, Pgpool-II, and KNVD PgBouncer cross-check', () => {
  assert.equal(ADVISORY_BASELINE_AS_OF, '2026-12-30');

  // @feathersjs/knex CVE-2026-162582 (< 5.1.0)
  const fkVuln = inspectAdvisories(JSON.stringify({ dependencies: { '@feathersjs/knex': '5.0.3' } }), 'package.json');
  assert.ok(fkVuln.some((f) => /CVE-2026-162582/.test(f.message)));
  assert.equal(inspectAdvisories(JSON.stringify({ dependencies: { '@feathersjs/knex': '5.1.0' } }), 'package.json').length, 0);

  // undici CVE-2026-137980 / CVE-2026-141997 (< 6.29.2 / 7.30.4 / 8.14.1)
  for (const bad of ['5.28.0', '6.29.1', '7.30.3', '8.14.0']) {
    const res = inspectAdvisories(JSON.stringify({ dependencies: { undici: bad } }), 'package.json');
    assert.ok(res.some((f) => /CVE-2026-137980/.test(f.message)), bad);
  }
  for (const safe of ['6.29.2', '7.30.4', '8.14.1']) {
    assert.equal(inspectAdvisories(JSON.stringify({ dependencies: { undici: safe } }), 'package.json').length, 0, safe);
  }

  // Adminer GHSA-ppcf-545x-q33p (< 6.3.4) + floating/latest handling
  const admOld = inspectAdvisories('FROM adminer:6.3.3\n', 'Dockerfile');
  assert.ok(admOld.some((f) => /GHSA-ppcf-545x-q33p/.test(f.message)));
  assert.equal(inspectAdvisories('FROM adminer:6.3.4\n', 'Dockerfile').length, 0);
  const admLatest = inspectAdvisories('FROM adminer:latest\n', 'Dockerfile');
  assert.equal(admLatest.length, 1);
  assert.equal(isVersionNotKnown(admLatest[0].message), true);
  const admFloat = inspectAdvisories('FROM adminer:6.3\n', 'Dockerfile');
  assert.equal(admFloat.length, 1);
  assert.equal(isVersionNotKnown(admFloat[0].message), true);

  // Pgpool-II CVE-2026-92867..92873
  for (const img of ['bitnami/pgpool:4.7.2', 'pgpool/pgpool:4.6.7', 'pgpool2:4.5.12', 'pgpool-ii:4.4.17', 'pgpool:4.3.20', 'pgpool:4.2.9']) {
    const res = inspectAdvisories(`image: ${img}\n`, 'docker-compose.yml');
    assert.ok(res.some((f) => /CVE-2026-92867/.test(f.message)), img);
  }
  for (const img of ['bitnami/pgpool:4.7.3', 'pgpool/pgpool:4.6.8', 'pgpool:4.8.0']) {
    assert.equal(inspectAdvisories(`image: ${img}\n`, 'docker-compose.yml').length, 0, img);
  }

  // KNVD PgBouncer 2026-12-29 separate measurement entry
  const pgbEntries = listAdvisoryMeasurements().filter((m) => m.quantity === 'pgbouncer_patch_1_26');
  assert.ok(pgbEntries.some((m) => m.source === 'vendor' && m.sourceRelease === '2026-12-15'));
  assert.ok(pgbEntries.some((m) => m.source === 'knvd' && m.sourceRelease === '2026-12-29'));
});

test('v0.35.0 lockfiles: linear-time pnpm-lock.yaml and yarn.lock pinned-version checks preserve partial-coverage honesty', () => {
  assert.equal(fileLimitation('pnpm-lock.yaml'), 'unchecked_pnpm_or_yarn_lockfile');
  assert.equal(fileLimitation('yarn.lock'), 'unchecked_pnpm_or_yarn_lockfile');

  const pnpmLock = [
    "lockfileVersion: '9.0'",
    'packages:',
    '  pg@8.20.0:',
    '    resolution: {integrity: sha512-x}',
    "  '/@feathersjs/knex@5.0.3_pg@8.20.0':",
    '    resolution: {integrity: sha512-y}',
    '  undici@7.30.3(peer@1.0.0):',
    '    resolution: {integrity: sha512-z}',
    '  @opentelemetry/instrumentation-pg@0.72.0:',
    '    resolution: {integrity: sha512-w}',
  ].join('\n');
  const pnpmFindings = inspectAdvisories(pnpmLock, 'pnpm-lock.yaml');
  assert.ok(pnpmFindings.some((f) => /8\.21\.0/.test(f.message)));
  assert.ok(pnpmFindings.some((f) => /CVE-2026-162582/.test(f.message)));
  assert.ok(pnpmFindings.some((f) => /CVE-2026-137980/.test(f.message)));
  assert.ok(pnpmFindings.some((f) => /CVE-2026-104872/.test(f.message)));

  // Yarn Classic v1 + Berry v4 syntax
  const yarnLock = [
    '# yarn lockfile v1',
    '',
    '"@feathersjs/knex@npm:^5.0.0":',
    '  version: 5.0.2',
    '',
    'undici@^7.26.0:',
    '  version "7.30.1"',
    '',
    '"pg@^8.23.0":',
    '  version "8.23.1"',
  ].join('\n');
  const yarnFindings = inspectAdvisories(yarnLock, 'yarn.lock');
  assert.equal(yarnFindings.length, 2);
  assert.ok(yarnFindings.some((f) => /CVE-2026-162582/.test(f.message)));
  assert.ok(yarnFindings.some((f) => /CVE-2026-137980/.test(f.message)));

  // Linear-time stress check on 20,000-line synthetic lockfiles
  const t0 = Date.now();
  const bigPnpm = 'packages:\n' + '  safe-pkg@1.0.0:\n'.repeat(20000);
  const bigYarn = '"safe-pkg@^1.0.0":\n  version "1.0.0"\n\n'.repeat(10000);
  assert.equal(inspectPnpmLockYaml(bigPnpm, 'pnpm-lock.yaml').length, 0);
  assert.equal(inspectYarnLock(bigYarn, 'yarn.lock').length, 0);
  assert.ok(Date.now() - t0 < 1500);
});

test('v0.35.0 pqc-scan: 2026-12-30 USG PQC Joint Statement rules flag DSA, pairing curves, IKE DH 22-24, and standalone classical trust anchors without FPs', () => {
  // DSA immediate mitigation (JS + TS)
  for (const ext of ['js', 'ts']) {
    const f = inspectPqcSecurity("crypto.generateKeyPairSync('dsa', { modulusLength: 2048 });\n", `key.${ext}`);
    assert.ok(f.some((x) => x.control === '54' && /2026-12-30 USG/.test(x.message)), ext);
  }
  // Pairing curves flagged on auth paths, quiet on explicit zkProof context
  const bnHit = inspectPqcSecurity("const curve = 'BLS12-381';\n", 'auth.js');
  assert.ok(bnHit.some((x) => x.control === '54' && /BLS12-381/.test(x.message)));
  const bnZk = inspectPqcSecurity("const zkProofCurve = 'BLS12-381';\n", 'zk.js');
  assert.equal(bnZk.some((x) => /BLS12-381/.test(x.message)), false);

  // IPsec deprecated RFC 5114 DH groups 22/23/24
  const ipsecHit = inspectPqcSecurity('  ike = aes256-sha256-modp2048s256!\n', 'ipsec.conf');
  assert.ok(ipsecHit.some((x) => x.control === '60' && /RFC 5114/.test(x.message)));

  // Standalone P-256 / Ed25519 trust anchor vs ML-DSA composite trust anchor
  const anchorHit = inspectPqcSecurity(
    "const rootCa = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });\n",
    'ca.js',
  );
  assert.ok(anchorHit.some((x) => x.control === '50' && /2026-12-30 USG/.test(x.message)));
  const anchorComposite = inspectPqcSecurity(
    "const rootCa = generateCompositeSignKeyPair('MLDSA65-ECDSA-P384');\nconst leaf = { namedCurve: 'P-256' };\n",
    'ca.js',
  );
  assert.equal(anchorComposite.some((x) => /Standalone classical P-256/.test(x.message)), false);
});

test('v0.35.0 config-scan & workspace: PG 19 md5_password_warnings/pg_hosts.conf and Pgpool-II pgpool.conf', (t) => {
  // PG 19 md5_password_warnings = off
  const pgConf = inspectConfigSecurity('md5_password_warnings = off\n', 'postgresql.conf');
  assert.ok(pgConf.some((f) => f.control === '37' && /md5_password_warnings/.test(f.message)));
  assert.equal(inspectConfigSecurity('md5_password_warnings = on\n', 'postgresql.conf').length, 0);

  // PG 19 pg_hosts.conf
  const badHosts = [
    'app.example.com /tmp/cert.pem /tmp/key.pem',
    'legacy.example.com /etc/ssl/c.pem /etc/ssl/k.pem ssl_min_protocol_version=TLSv1.1',
    'plain.example.com no_ssl',
  ].join('\n');
  const hostFindings = inspectConfigSecurity(badHosts, 'pg_hosts.conf');
  assert.equal(hostFindings.length, 3);
  assert.equal(inspectConfigSecurity('db.example.com /etc/ssl/certs/db.crt /etc/ssl/private/db.key\n', 'pg_hosts.conf').length, 0);

  // Pgpool-II pgpool.conf
  const badPgpool = 'ssl = off\nenable_pool_hba = off\nuse_watchdog = on\nwd_authkey = \'\'\n';
  const ppFindings = inspectConfigSecurity(badPgpool, 'pgpool.conf');
  assert.ok(ppFindings.some((f) => f.control === '36' && /ssl = off/.test(f.message)));
  assert.ok(ppFindings.some((f) => f.control === '37' && /enable_pool_hba/.test(f.message)));
  assert.ok(ppFindings.some((f) => f.control === '03' && /wd_authkey/.test(f.message)));
  assert.equal(
    inspectConfigSecurity("ssl = on\nenable_pool_hba = on\nuse_watchdog = on\nwd_authkey = 'strong-key'\n", 'pgpool.conf').length,
    0,
  );

  // End-to-end workspace discovery of pg_hosts.conf and pgpool.conf
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v035-cfg-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'cfg-test', dependencies: { pg: '8.21.0' } }));
  fs.writeFileSync(path.join(dir, 'pg_hosts.conf'), 'a.example /tmp/a.crt /tmp/a.key\n');
  fs.writeFileSync(path.join(dir, 'pgpool.conf'), 'use_watchdog = on\nwd_authkey = ""\n');
  const report = runDefense('check', dir);
  assert.ok(report.findings.some((f) => f.file === 'pg_hosts.conf' && f.control === '36'));
  assert.ok(report.findings.some((f) => f.file === 'pgpool.conf' && f.control === '03'));
});

test('v0.35.0 js-scan (JS AST & TS fallback parity): Sequelize dialectModulePath, Knex $select, pg options/replication, and MCP DATABASE_URL', () => {
  for (const ext of ['js', 'ts']) {
    const seqBad = inspectJsSecurity(
      `const db = new Sequelize({ dialect: 'postgres', dialectModulePath: req.body.mod as any });\n`.replace(ext === 'js' ? ' as any' : '', ''),
      `orm.${ext}`,
    );
    assert.ok(seqBad.findings.some((f) => f.control === '06' && /dialectModulePath/.test(f.message)), ext);

    const seqStatic = inspectJsSecurity("const db = new Sequelize({ dialect: 'postgres', dialectModulePath: 'pg' });\n", `safe.${ext}`);
    assert.equal(seqStatic.findings.some((f) => /dialectModulePath/.test(f.message)), false, ext);

    const knexBad = inspectJsSecurity('db("users").select(req.query.$select);\n', `q.${ext}`);
    assert.ok(knexBad.findings.some((f) => f.control === '10' && /CVE-2026-162582/.test(f.message)), ext);

    const knexSafe = inspectJsSecurity("db('users').select(['id', 'email']);\n", `qs.${ext}`);
    assert.equal(knexSafe.findings.some((f) => /CVE-2026-162582/.test(f.message)), false, ext);

    const pgOptBad = inspectJsSecurity('new Pool({ options: req.query.opts, replication: req.body.repl });\n', `p.${ext}`);
    assert.ok(pgOptBad.findings.some((f) => f.control === '36' && /CVE-2026-142201/.test(f.message)), ext);

    const mcpBad = inspectJsSecurity(
      "import { McpServer } from '@modelcontextprotocol/sdk';\nconst url = process.env.DATABASE_URL;\n",
      `mcp.${ext}`,
    );
    assert.ok(mcpBad.findings.some((f) => f.control === '37' && /MCP server/.test(f.message)), ext);

    const mcpSafe = inspectJsSecurity(
      "import { McpServer } from '@modelcontextprotocol/sdk';\nconst url = process.env.DATABASE_URL + '?options=-c%20default_transaction_read_only=on';\n",
      `mcps.${ext}`,
    );
    assert.equal(mcpSafe.findings.some((f) => /MCP server/.test(f.message)), false, ext);
  }
});

test('v0.35.0 Track C epistemic contracts: three-axis reliability, elimination triage, seeded null controls, chunk completeness, cache reuse honesty', () => {
  // 1. MEASURED_CORPUS_V034 & assessThreeAxisReliability
  assert.equal(MEASURED_CORPUS_V034.unseen120.vulnerableDetected, 58);
  assert.equal(MEASURED_CORPUS_V034.unseen120.safeWarned, 1);
  assert.equal(MEASURED_CORPUS_V034.largeApp.firstLookDetected, 18);
  assert.equal(MEASURED_CORPUS_V034.publicCves.firstLookDetected, 2);
  assert.equal(MEASURED_CORPUS_V034.publicCves.checkDetected, 7);

  const rel = assessThreeAxisReliability({
    drivers: ['pg', 'prisma'],
    hasTypeScript: true,
    independentRootCauses: 1,
    derivedSubmissions: 5,
  });
  assert.equal(rel.schema, 'node-pg-defense/three-axis-reliability/v1');
  assert.equal(rel.weakestAxis.axis, 'time');
  assert.equal(rel.rootCauseGate.passed, false);
  assert.equal(rel.rootCauseGate.derivedInflationRatio, 5);
  assert.ok(rel.reasons.includes('derived_submission_inflation_detected'));
  assert.equal(rel.verdict, 'descriptive_only');

  // 2. triageSqlSitesWithElimination
  const triage = triageSqlSitesWithElimination({
    sites: [
      { id: 's1', file: 'a.js', line: 10, level: 'first', isLiteralOnly: true },
      { id: 's2', file: 'a.js', line: 20, level: 'first', symbol: 'SORT_COLS' },
      { id: 's3', file: 'a.js', line: 30, level: 'check' },
      { id: 's4', file: 'a.js', line: 40, level: 'low' },
      { id: 's5', file: 'a.js', line: 50, level: 'first' },
    ],
    allowlistedSymbols: ['SORT_COLS'],
    typedCastLines: ['a.js:30'],
  });
  assert.equal(triage.counts.removedByLiteralOnly, 1);
  assert.equal(triage.counts.removedByAllowlist, 1);
  assert.equal(triage.counts.removedByTypedCast, 1);
  assert.equal(triage.counts.removedByLowLevel, 1);
  assert.equal(triage.nUnexplained, 1);
  assert.equal(triage.needsConfirmation, true);
  assert.equal(triage.unexplained[0].id, 's5');

  // 3. sampleMatchedNullControls
  assert.throws(() => sampleMatchedNullControls({ cases: [], pool: [] }), { code: 'INVALID_CONTROL_SEED' });
  const cases = [
    { id: 'v1', language: 'ts', driver: 'prisma', sizeBucket: 'small' },
    { id: 'v2', language: 'js', driver: 'pg', sizeBucket: 'small' },
  ];
  const pool = [
    { id: 'c1', language: 'ts', driver: 'prisma', sizeBucket: 'small' },
    { id: 'c2', language: 'ts', driver: 'prisma', sizeBucket: 'small' },
    { id: 'c3', language: 'js', driver: 'pg', sizeBucket: 'small' },
  ];
  const sA = sampleMatchedNullControls({ cases, pool, ratio: 1, seed: 'bench-2026-12-30' });
  const sB = sampleMatchedNullControls({ cases, pool, ratio: 1, seed: 'bench-2026-12-30' });
  assert.deepEqual(sA, sB);
  assert.equal(sA.fullyMatchedCases, 2);
  assert.equal(sA.calibrationProvenance.standard, 'arXiv:2601.11415');
  const scarce = sampleMatchedNullControls({ cases, pool, ratio: 2, seed: 'bench-2026-12-30' });
  assert.deepEqual(scarce.unmatchedCaseIds, ['v2']);

  // 4. verifyChunkCompleteness (byte tiling + RFC 9162 Merkle root + 0-byte edge case)
  const h0 = crypto.createHash('sha256').update(Buffer.concat([Buffer.from([0x00]), Buffer.from('aaa')])).digest('hex');
  const h1 = crypto.createHash('sha256').update(Buffer.concat([Buffer.from([0x00]), Buffer.from('bb')])).digest('hex');
  const root = crypto.createHash('sha256')
    .update(Buffer.from([0x01]))
    .update(Buffer.from(h0, 'hex'))
    .update(Buffer.from(h1, 'hex'))
    .digest('hex');
  const okChunks = verifyChunkCompleteness({
    expectedTotalBytes: 5,
    expectedChunkCount: 2,
    expectedMerkleRootHex: root,
    chunks: [
      { index: 0, byteStart: 0, byteEnd: 3, byteLength: 3, sha256: h0 },
      { index: 1, byteStart: 3, byteEnd: 5, byteLength: 2, sha256: h1 },
    ],
  });
  assert.equal(okChunks.complete, true);
  assert.equal(okChunks.verificationBasis, 'full_tiling_and_merkle');

  const zeroChunk = verifyChunkCompleteness({
    expectedTotalBytes: 0,
    expectedChunkCount: 1,
    chunks: [{ index: 0, byteStart: 0, byteEnd: 0, byteLength: 0 }],
  });
  assert.equal(zeroChunk.complete, true);

  const gapChunk = verifyChunkCompleteness({
    expectedTotalBytes: 6,
    expectedChunkCount: 2,
    chunks: [
      { index: 0, byteStart: 0, byteEnd: 3, byteLength: 3 },
      { index: 1, byteStart: 4, byteEnd: 6, byteLength: 2 },
    ],
  });
  assert.equal(gapChunk.complete, false);
  assert.ok(gapChunk.gaps.includes('byte_range_gap_or_overlap'));

  // 5. assessCacheReuseHonesty
  const fp = { sha256: 'a'.repeat(64), rulesetVersion: '0.35.0', advisoryBaselineAsOf: '2026-12-30' };
  const hit = assessCacheReuseHonesty({
    cached: true,
    computedInMs: 12500,
    servedInMs: 12,
    cachedFingerprint: fp,
    currentFingerprint: { ...fp },
    maxCacheAgeSeconds: 3600,
    cacheAgeSeconds: 120,
  });
  assert.equal(hit.reuseValid, true);
  assert.equal(hit.computedInSeconds, 12.5);
  assert.equal(hit.servedInSeconds, 0.012);

  const stale = assessCacheReuseHonesty({
    cached: true,
    cachedFingerprint: fp,
    currentFingerprint: { ...fp, advisoryBaselineAsOf: '2026-12-31' },
    maxCacheAgeSeconds: 60,
    cacheAgeSeconds: 120,
  });
  assert.equal(stale.reuseValid, false);
  assert.ok(stale.staleReasons.includes('advisory_baseline_mismatch'));
  assert.ok(stale.staleReasons.includes('cache_ttl_exceeded'));
});

test('v0.35.0 audit regressions: Yarn Berry multi-specifier (M1), TS readonly/undefined FPs (M2/M3), pgpool last-wins (M4), contracts fail-closed (M7/M8), container tags (Minor #9)', () => {
  // M1: Yarn Berry multi-specifier quoted header
  const berryMulti = [
    '__metadata:',
    '  version: 8',
    '',
    '"@feathersjs/knex@npm:^5.0.0, other@npm:^1.0.0":',
    '  version: 5.0.3',
    '',
  ].join('\n');
  assert.ok(inspectYarnLock(berryMulti, 'yarn.lock').some((f) => /CVE-2026-162582/.test(f.message)));

  // M2: TS `readonly` modifier must NOT silence MCP DATABASE_URL finding
  const mcpTsReadonly = [
    "import { McpServer } from '@modelcontextprotocol/sdk';",
    'class Svc { private readonly server = new McpServer(); url = process.env.DATABASE_URL; }',
  ].join('\n');
  assert.ok(inspectJsSecurity(mcpTsReadonly, 'mcp.ts').findings.some((f) => f.control === '37' && /MCP server/.test(f.message)));

  // M3: Sequelize dialectModulePath: undefined / null / TS type annotation must NOT false-positive
  assert.equal(inspectJsSecurity('new Sequelize({ dialectModulePath: undefined });\n', 'a.js').findings.some((f) => /dialectModulePath/.test(f.message)), false);
  assert.equal(inspectJsSecurity('interface Opts { dialectModulePath: string; }\n', 'a.ts').findings.some((f) => /dialectModulePath/.test(f.message)), false);

  // B2-part2: JS string literal must NOT trigger TS fallback CVE-2026-142201 rule
  assert.equal(inspectJsSecurity('const doc = "options: req.query.opts";\n', 'doc.js').findings.some((f) => /CVE-2026-142201/.test(f.message)), false);

  // M4: pgpool.conf last-wins semantics
  assert.ok(inspectConfigSecurity("use_watchdog = on\nwd_authkey = 'old'\nwd_authkey = ''\n", 'pgpool.conf').some((f) => f.control === '03'));
  assert.equal(inspectConfigSecurity('ssl = off\nssl = on\n', 'pgpool.conf').length, 0);
  // Minor #10: pg_hosts.conf trailing /..
  assert.ok(inspectConfigSecurity('a.example /etc/ssl/.. /etc/ssl/k.pem\n', 'pg_hosts.conf').some((f) => f.control === '36'));

  // Minor #8: lowercase pairing curve & dsaWithSHA256
  assert.ok(inspectPqcSecurity("const c = 'bls12-381';\n", 'k.js').some((f) => f.control === '54'));
  assert.ok(inspectPqcSecurity("const sig = 'dsaWithSHA256';\n", 'k.js').some((f) => f.control === '54'));

  // Minor #9: Adminer 6.4/7 clean; Pgpool-II latest & 4.7 floating unresolved
  assert.equal(inspectAdvisories('FROM adminer:6.4\nFROM adminer:7\n', 'Dockerfile').length, 0);
  const ppLatest = inspectAdvisories('FROM pgpool:latest\n', 'Dockerfile');
  assert.equal(ppLatest.length, 1);
  assert.equal(isVersionNotKnown(ppLatest[0].message), true);
  const ppFloat = inspectAdvisories('FROM pgpool:4.7\n', 'Dockerfile');
  assert.equal(ppFloat.length, 1);
  assert.equal(isVersionNotKnown(ppFloat[0].message), true);

  // M7: Infinity/NaN splitMetrics must NOT bypass reliability gate, and empty {} must keep corpus basis
  const infRel = assessThreeAxisReliability({
    drivers: ['pg'],
    splitMetrics: { time: { firstLookRecall: Infinity }, random: {} },
  });
  assert.notEqual(infRel.verdict, 'calibrated_high_confidence');
  assert.equal(infRel.axes.random.basis, 'v0.34.1_unseen_120_corpus');

  // M8: assessCacheReuseHonesty must fail closed when maxCacheAgeSeconds is set without valid cacheAgeSeconds
  const fp = { sha256: 'a'.repeat(64), rulesetVersion: '0.35.0', advisoryBaselineAsOf: '2026-12-30' };
  const missingAge = assessCacheReuseHonesty({
    cached: true,
    cachedFingerprint: fp,
    currentFingerprint: { ...fp },
    maxCacheAgeSeconds: 60,
    cacheAgeSeconds: null,
  });
  assert.equal(missingAge.reuseValid, false);
  assert.ok(missingAge.staleReasons.includes('cache_age_unverified'));
});

