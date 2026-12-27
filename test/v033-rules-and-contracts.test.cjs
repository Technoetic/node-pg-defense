'use strict';

// v0.33.0 tests: KISA KNVD / 2026 advisory & scanner rules (@payloadcms/drizzle CVE-2026-25544,
// Node.js SNICallback empty ca CVE-2026-143938, RFC 9864 polymorphic EdDSA on PQ-JWT, NIST SP 800-232
// Ascon boundary awareness, KEMTLS watchlist), plus opt-in measured detection reliability and
// sequential e-value combination contracts.

const test = require('node:test');
const assert = require('node:assert/strict');

const { inspectAdvisories } = require('../lib/advisories.cjs');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');
const { inspectPqcSecurity } = require('../lib/pqc-scan.cjs');
const {
  assessMeasuredDetectionReliability,
  combineSequentialEValues,
  MEASURED_CORPUS_BASELINE,
} = require('../lib/contracts.cjs');
const { testLinear } = require('./linear-time.test.cjs');

test('advisory rule flags @payloadcms/drizzle < 3.73.0 (CVE-2026-25544) and stays quiet on >= 3.73.0', () => {
  const vuln = inspectAdvisories(
    JSON.stringify({ name: 'cms-app', dependencies: { '@payloadcms/drizzle': '3.72.1' } }, null, 2),
    'package.json',
  );
  assert.equal(vuln.length, 1);
  assert.equal(vuln[0].control, '30');
  assert.match(vuln[0].message, /CVE-2026-25544/);
  assert.ok(vuln[0].message.length <= 300);

  const fixed = inspectAdvisories(
    JSON.stringify({ name: 'cms-app', dependencies: { '@payloadcms/drizzle': '3.73.0' } }, null, 2),
    'package.json',
  );
  assert.deepEqual(fixed, []);
});

test('JS and TS scanner detects Node.js SNICallback createSecureContext empty ca with requestCert: true (CVE-2026-143938)', () => {
  const vulnerable = [
    "const tls = require('node:tls');",
    'const server = tls.createServer({',
    '  requestCert: true,',
    '  SNICallback(servername, cb) {',
    '    cb(null, tls.createSecureContext({ key, cert, ca: [] }));',
    '  },',
    '});',
  ].join('\n');

  for (const file of ['src/tls-server.js', 'src/tls-server.ts']) {
    const code = file.endsWith('.ts') ? 'const key: string = "";\n' + vulnerable : vulnerable;
    const res = inspectJsSecurity(code, file);
    const hits = res.findings.filter((f) => f.control === '36' && /CVE-2026-143938/.test(f.message));
    assert.equal(hits.length, 1, file);
    assert.ok(hits[0].message.length <= 300);
  }

  // Negative 1: non-empty ca bundle stays quiet.
  const safeCa = vulnerable.replace('ca: []', 'ca: [trustedCaPem]');
  assert.equal(
    inspectJsSecurity(safeCa, 'src/safe.js').findings.filter((f) => /CVE-2026-143938/.test(f.message)).length,
    0,
  );

  // Negative 2: without requestCert: true stays quiet.
  const noMtls = vulnerable.replace('requestCert: true,', 'requestCert: false,');
  assert.equal(
    inspectJsSecurity(noMtls, 'src/no-mtls.js').findings.filter((f) => /CVE-2026-143938/.test(f.message)).length,
    0,
  );

  // Audit Minor-6: server.addContext with empty ca and requestCert: true is also flagged.
  const addCtxVuln = [
    "const tls = require('node:tls');",
    'const server = tls.createServer({ requestCert: true });',
    "server.addContext('api.internal', { key, cert, ca: '' });",
  ].join('\n');
  assert.equal(
    inspectJsSecurity(addCtxVuln, 'src/addctx.js').findings.filter((f) => f.control === '36' && /CVE-2026-143938/.test(f.message)).length,
    1,
  );
});

test('PQC scanner flags RFC 9864 polymorphic EdDSA on PQ-JWT/AKP paths in both JS and TS', () => {
  const vulnJs = [
    "const jwk = { kty: 'AKP', alg: 'ML-DSA-65' };",
    "const verifyOpts = { algorithms: ['ML-DSA-65', 'EdDSA'] };",
  ].join('\n');

  for (const file of ['src/jwt.js', 'src/jwt.ts']) {
    const src = file.endsWith('.ts') ? 'const marker: number = 1;\n' + vulnJs : vulnJs;
    const hits = inspectPqcSecurity(src, file).filter((f) => f.control === '43' && /RFC 9864/.test(f.message));
    assert.equal(hits.length, 1, file);
    assert.ok(hits[0].message.length <= 300);
  }

  // Fully-specified Ed25519 alongside ML-DSA-65 does not trigger the polymorphic EdDSA rule.
  const safeJs = [
    "const jwk = { kty: 'AKP', alg: 'ML-DSA-65' };",
    "const verifyOpts = { algorithms: ['ML-DSA-65', 'Ed25519'] };",
  ].join('\n');
  assert.equal(
    inspectPqcSecurity(safeJs, 'src/jwt.js').filter((f) => /RFC 9864/.test(f.message)).length,
    0,
  );
});

test('PQC scanner detects unguarded NIST SP 800-232 Ascon and experimental KEMTLS with zero prose FPs', () => {
  const asconRaw = "const cfg = { aead: 'Ascon-AEAD128' };\n";
  const asconHits = inspectPqcSecurity(asconRaw, 'src/iot.js').filter((f) => f.control === '46' && /SP 800-232/.test(f.message));
  assert.equal(asconHits.length, 1);
  assert.ok(asconHits[0].message.length <= 300);

  // Explicit lightweight boundary note suppresses the warning.
  const asconBounded = "const cfg = { aead: 'Ascon-AEAD128', lightweightBoundary: 'SP 800-232' };\n";
  assert.equal(
    inspectPqcSecurity(asconBounded, 'src/iot.js').filter((f) => /SP 800-232/.test(f.message)).length,
    0,
  );

  // Comment-only prose stays quiet.
  assert.equal(
    inspectPqcSecurity('// Notes on Ascon-AEAD128 and KEMTLS\nconst x = 1;\n', 'src/notes.js').length,
    0,
  );

  // Experimental KEMTLS without watchlist marker triggers control 66.
  const kemtlsRaw = "const tlsProfile = { handshake: 'KEMTLS' };\n";
  const kemtlsHits = inspectPqcSecurity(kemtlsRaw, 'src/tls.ts').filter((f) => f.control === '66' && /KEMTLS/.test(f.message));
  assert.equal(kemtlsHits.length, 1);
  assert.ok(kemtlsHits[0].message.length <= 300);

  // Explicit watchlist marker suppresses it.
  const kemtlsGuarded = "const tlsProfile = { handshake: 'KEMTLS', experimentalDraft: true };\n";
  assert.equal(
    inspectPqcSecurity(kemtlsGuarded, 'src/tls.ts').filter((f) => /KEMTLS/.test(f.message)).length,
    0,
  );
});

testLinear('v0.33.0 JS and PQC scanner patterns stay linear on adversarial long lines', 120000, (size, measure) => {
  const pad = 'a'.repeat(size);
  const sniInput = `const s = '${pad}';\nconst o = { SNICallback() { createSecureContext({ ca: [] }); } };\n`;
  const pqcInput = `const j = { kty: 'AKP', algorithms: ['${pad}'] };\nconst a = { algorithm: '${pad}' };\n`;
  measure('js-scan-v033', () => inspectJsSecurity(sniInput, 'adv.js'));
  measure('pqc-scan-v033', () => inspectPqcSecurity(pqcInput, 'adv.js'));
});

test('assessMeasuredDetectionReliability calibrates verdicts from docs/measurements.md without claiming app safety', () => {
  assert.equal(MEASURED_CORPUS_BASELINE.totalCases, 120);
  assert.equal(MEASURED_CORPUS_BASELINE.vulnerableDetected, 36);

  // High-recall direct JS drivers (drizzle-orm 3/3, kysely 2/2, postgres 3/3 -> 8/8 = 1.0).
  const high = assessMeasuredDetectionReliability({
    drivers: ['drizzle-orm', 'kysely', 'postgres'],
    hasTypeScript: false,
    hasQueryWrappers: false,
  });
  assert.equal(high.schema, 'node-pg-defense/detection-reliability/v1');
  assert.equal(high.verdict, 'high');
  assert.equal(high.measuredCorpusRecall, 1);
  assert.deepEqual(high.filtersApplied, []);

  // Moderate: pg JS (21/32 = 0.6563) or TypeScript present.
  const mod = assessMeasuredDetectionReliability({
    drivers: ['pg'],
    hasTypeScript: false,
    hasQueryWrappers: false,
  });
  assert.equal(mod.verdict, 'moderate');
  assert.equal(mod.measuredCorpusRecall, Number((21 / 32).toFixed(4)));

  // Low: helper-wrapped queries or unmeasured driver or TypeORM (0/3).
  const wrapped = assessMeasuredDetectionReliability({
    drivers: ['drizzle-orm'],
    hasTypeScript: true,
    hasQueryWrappers: true,
  });
  assert.equal(wrapped.verdict, 'low');
  assert.ok(wrapped.filtersApplied.includes('typescript_sql_not_followed'));
  assert.ok(wrapped.filtersApplied.includes('helper_wrapper_untracked'));

  const unmeasured = assessMeasuredDetectionReliability({ drivers: ['custom-pg-wrapper'] });
  assert.equal(unmeasured.verdict, 'low');
  assert.ok(unmeasured.filtersApplied.includes('driver_outside_measured_corpus'));
  assert.equal(unmeasured.measuredCorpusRecall, null);

  // Audit Minor-4: aliases ('drizzle' and 'drizzle-orm') deduplicate cleanly without double counting.
  const dedup = assessMeasuredDetectionReliability({ drivers: ['drizzle', 'drizzle-orm', 'postgres.js', 'postgres'] });
  assert.deepEqual(dedup.driverStats.map((d) => d.driver), ['drizzle-orm', 'postgres']);
});

test('combineSequentialEValues supports average (fixed-horizon arbitrary dependence) and guarded log-space product modes', () => {
  // Average mode (default, safe under arbitrary cross-run dependence for fixed-horizon batches).
  const avgNoReject = combineSequentialEValues([1.5, 4.0, 2.5], { alpha: 0.05 });
  assert.equal(avgNoReject.schema, 'node-pg-defense/sequential-evalue/v1');
  assert.equal(avgNoReject.validUnderArbitraryDependence, true);
  assert.equal(avgNoReject.anytimeValidUnderOptionalStopping, false);
  assert.equal(avgNoReject.rejectNull, false);
  assert.equal(avgNoReject.threshold, 20);

  const avgReject = combineSequentialEValues([25, 30], { alpha: 0.05 });
  assert.equal(avgReject.rejectNull, true);
  assert.equal(avgReject.combinedEValue, 27.5);

  // Weighted average mode.
  const weighted = combineSequentialEValues([10, 40], { alpha: 0.05, weights: [0.25, 0.75] });
  assert.equal(weighted.combinedEValue, 32.5);
  assert.equal(weighted.rejectNull, true);

  // Product mode requires explicit independent: true.
  assert.throws(
    () => combineSequentialEValues([5, 5], { mode: 'product' }),
    { code: 'INVALID_EVALUE_INPUT' },
  );
  const prod = combineSequentialEValues([5, 5], { mode: 'product', independent: true, alpha: 0.05 });
  assert.equal(prod.combinedEValue, 25);
  assert.equal(prod.rejectNull, true);
  assert.equal(prod.validUnderArbitraryDependence, false);
  assert.equal(prod.anytimeValidUnderOptionalStopping, true);

  // Audit M-5: product mode log-space avoids Infinity * 0 = NaN and non-JSON Infinity.
  const zeroProd = combineSequentialEValues([1e200, 1e200, 0], { mode: 'product', independent: true, alpha: 0.05 });
  assert.equal(zeroProd.combinedEValue, 0);
  assert.equal(zeroProd.rejectNull, false);
  assert.equal(zeroProd.conservativeEquivPValue, 1);

  const hugeProd = combineSequentialEValues([1e200, 1e200], { mode: 'product', independent: true, alpha: 0.05 });
  assert.equal(hugeProd.overflowed, true);
  assert.equal(hugeProd.combinedEValue, null);
  assert.equal(hugeProd.rejectNull, true);
  assert.equal(hugeProd.conservativeEquivPValue, 0);
  assert.ok(typeof hugeProd.logCombinedEValue === 'number' && Number.isFinite(hugeProd.logCombinedEValue));
  assert.doesNotThrow(() => JSON.parse(JSON.stringify(hugeProd)));

  // Rejects invalid inputs.
  for (const badCall of [
    () => combineSequentialEValues([]),
    () => combineSequentialEValues([-1, 2]),
    () => combineSequentialEValues([NaN]),
    () => combineSequentialEValues([2], { alpha: 0 }),
    () => combineSequentialEValues([2], { alpha: 1 }),
    () => combineSequentialEValues([2, 3], { weights: [0.5, 0.2] }),
  ]) {
    assert.throws(badCall, { code: 'INVALID_EVALUE_INPUT' });
  }
});
