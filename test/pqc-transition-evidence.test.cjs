'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const {
  describeSigner,
  isPqcSigner,
  signatureBytes,
  parseTimestamp,
  assessBaseline,
  buildEvidenceMap,
  buildCoverage,
  buildUnresolved,
  DEFECT_CLASSES,
} = require('../lib/pqc-transition-evidence.cjs');

const NOW = Date.parse('2026-12-06T00:00:00Z');
const DAY = 86400000;

test('signer classification names the FIPS standard without echoing key material', () => {
  for (const name of ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'mldsa65']) {
    assert.equal(describeSigner(name).family, 'ML-DSA');
    assert.equal(describeSigner(name).fips, '204');
  }
  for (const name of ['slh-dsa-sha2-128s', 'slhdsa-shake-256f', 'slh-dsa-shake-128f']) {
    assert.equal(describeSigner(name).family, 'SLH-DSA');
    assert.equal(describeSigner(name).fips, '205');
  }
  assert.equal(describeSigner('ec').family, 'other');
  assert.equal(describeSigner('rsa').family, 'other');
  assert.equal(describeSigner(null), null);
  assert.equal(describeSigner('  ML-DSA-65  ').name, 'ml-dsa-65');
});

test('PQC signer predicates cover both families and nothing else', () => {
  assert.equal(isPqcSigner('ml-dsa-65'), true);
  assert.equal(isPqcSigner('SLH-DSA-SHA2-128s'), true);
  for (const other of ['ec', 'ed25519', 'rsa', 'rsa-pss', null, undefined, '']) {
    assert.equal(isPqcSigner(other), false);
  }
});

test('signature size lookup is limited to the ML-DSA sizes it knows', () => {
  assert.equal(signatureBytes('ml-dsa-44'), 2420);
  assert.equal(signatureBytes('ml-dsa-65'), 3309);
  assert.equal(signatureBytes('ml-dsa-87'), 4627);
  assert.equal(signatureBytes('slh-dsa-sha2-128s'), null);
  assert.equal(signatureBytes('ec'), null);
});

test('timestamps accept dates and bounded ISO forms only', () => {
  assert.equal(parseTimestamp('2026-12-05'), Date.parse('2026-12-05T00:00:00Z'));
  assert.equal(parseTimestamp('2026-12-05T07:59'), Date.parse('2026-12-05T07:59Z'));
  assert.equal(parseTimestamp('2026-12-05T07:59:43Z'), Date.parse('2026-12-05T07:59:43Z'));
  for (const bad of ['2026-13-01', '2026-12-32', '2026-12-05T25:00Z', 'Dec 5 2026', '', null, 20261205]) {
    assert.equal(parseTimestamp(bad), null, String(bad));
  }
});

test('a baseline is fresh only inside its own freshness limit', () => {
  const fields = (asOf, max) => ({ advisoryBaselineAsOf: asOf, advisoryBaselineMaxAgeDays: max });
  assert.deepEqual(
    { ...assessBaseline(fields('2026-12-01', 45), NOW, 45), ageDays: 5, evaluatedAt: undefined },
    { asOf: '2026-12-01', maxAgeDays: 45, ageDays: 5, stale: false, status: 'fresh', reason: null, evaluatedAt: undefined },
  );
  const stale = assessBaseline(fields('2026-10-01', 45), NOW, 45);
  assert.equal(stale.status, 'unconfirmed');
  assert.equal(stale.stale, true);
  assert.equal(stale.reason, 'baseline_stale');
  assert.equal(stale.ageDays, 66);

  const edge = assessBaseline(fields('2026-10-22', 45), NOW, 45);
  assert.equal(edge.status, 'fresh');
  assert.equal(edge.ageDays, 45);
  assert.equal(assessBaseline(fields('2026-10-21', 45), NOW, 45).status, 'unconfirmed');
});

test('a future-dated baseline is unconfirmed until the clock reaches it', () => {
  const future = (days) => new Date(NOW + days * DAY).toISOString().slice(0, 10);
  const tomorrow = assessBaseline({ advisoryBaselineAsOf: future(1), advisoryBaselineMaxAgeDays: 45 }, NOW, 45);
  assert.equal(tomorrow.status, 'fresh');
  const twoDays = assessBaseline({ advisoryBaselineAsOf: future(2), advisoryBaselineMaxAgeDays: 45 }, NOW, 45);
  assert.equal(twoDays.status, 'unconfirmed');
  assert.equal(twoDays.reason, 'baseline_date_in_future');
});

test('a fresh baseline records when it was evaluated, and that never changes the verdict', () => {
  const r = assessBaseline({ advisoryBaselineAsOf: '2026-12-05', advisoryBaselineMaxAgeDays: 45 }, NOW, 45);
  assert.equal(r.evaluatedAt, new Date(NOW).toISOString());
  assert.equal(r.status, 'fresh');
});

test('a baseline missing a date or a limit is unconfirmed, never fresh by default', () => {
  assert.equal(assessBaseline({ advisoryBaselineMaxAgeDays: 45 }, NOW, 45).reason, 'baseline_date_missing');
  assert.equal(assessBaseline({ advisoryBaselineAsOf: 'not-a-date', advisoryBaselineMaxAgeDays: 45 }, NOW, 45).reason, 'baseline_date_unparseable');
  assert.equal(assessBaseline({ advisoryBaselineAsOf: '2026-12-01' }, NOW, undefined).reason, 'baseline_max_age_missing');
});

test('checks that did not run leave their defect classes uncovered', () => {
  const baseline = assessBaseline({ advisoryBaselineAsOf: '2026-12-05', advisoryBaselineMaxAgeDays: 45 }, NOW, 45);
  const none = buildCoverage(buildEvidenceMap({ checks: {}, baseline }));
  const uncovered = none.uncovered.map((c) => c.defect);
  assert.deepEqual(uncovered, [
    'tls-key-exchange',
    'certificate-signature',
    'stored-signature',
    'runtime-state',
    'service-certificate',
    'peer-policy',
    'version-pin-freshness',
  ]);
  assert.equal(none.complete, false);
  assert.deepEqual(none.covered.map((c) => c.defect), ['advisory-baseline']);
  const state = buildEvidenceMap({ checks: {}, baseline }).get('loopback-tls');
  assert.deepEqual(state, { status: 'not-run', reason: 'loopback_tls_not_run' });
});

test('silence is not evidence: a passing run never hides a class it did not measure', () => {
  const baseline = assessBaseline({ advisoryBaselineAsOf: '2026-12-05', advisoryBaselineMaxAgeDays: 45 }, NOW, 45);
  const partial = buildCoverage(buildEvidenceMap({
    checks: { loopbackTls: { passed: true, pqcCertificate: { passed: true } }, runtime: { passed: true } },
    baseline,
  }));
  assert.deepEqual(partial.covered.map((c) => c.defect), [
    'tls-key-exchange', 'certificate-signature', 'runtime-state', 'advisory-baseline',
  ]);
  assert.deepEqual(partial.uncovered.map((c) => c.defect), ['stored-signature', 'service-certificate', 'peer-policy', 'version-pin-freshness']);
  assert.equal(partial.uncovered[0].status, 'not-run');
  assert.equal(partial.uncovered[1].status, 'not-observed');
});

test('a measured failure is uncovered and keeps its reason', () => {
  const baseline = assessBaseline({ advisoryBaselineAsOf: '2026-12-05', advisoryBaselineMaxAgeDays: 45 }, NOW, 45);
  const coverage = buildCoverage(buildEvidenceMap({
    checks: { loopbackTls: { passed: true, pqcCertificate: { passed: false } }, kat: { passed: false }, runtime: { passed: true } },
    baseline,
  }));
  const cert = coverage.uncovered.find((c) => c.defect === 'certificate-signature');
  assert.equal(cert.status, 'fail');
  assert.equal(cert.reason, 'pqc_certificate_loopback_failed');
  const stored = coverage.uncovered.find((c) => c.defect === 'stored-signature');
  assert.equal(stored.reason, 'known_answers_failed');
});

test('a runtime without PQC certificate support is unavailable, not failed', () => {
  const baseline = assessBaseline({ advisoryBaselineAsOf: '2026-12-05', advisoryBaselineMaxAgeDays: 45 }, NOW, 45);
  const states = buildEvidenceMap({ checks: { loopbackTls: { passed: true, pqcCertificate: null } }, baseline });
  assert.deepEqual(states.get('loopback-cert'), { status: 'unavailable', reason: 'pqc_certificate_capability_absent' });
});

test('unresolved lists every non-passing evidence in a stable order', () => {
  const baseline = assessBaseline({ advisoryBaselineAsOf: '2026-01-01', advisoryBaselineMaxAgeDays: 45 }, NOW, 45);
  const states = buildEvidenceMap({ checks: { runtime: { passed: true } }, baseline });
  const first = buildUnresolved(states, baseline);
  const second = buildUnresolved(states, baseline);
  assert.deepEqual(first, second);
  assert.equal(first.some((u) => u.evidence === 'runtime'), false);
  assert.deepEqual(first.find((u) => u.evidence === 'advisory-baseline'), {
    evidence: 'advisory-baseline', status: 'unconfirmed', reason: 'baseline_stale',
  });
  assert.deepEqual(first.map((u) => u.evidence), [...first.map((u) => u.evidence)].sort());
});

test('every defect class names the evidence that can close it', () => {
  const defects = DEFECT_CLASSES.map((c) => c.defect);
  assert.equal(new Set(defects).size, defects.length);
  for (const cls of DEFECT_CLASSES) {
    assert.ok(['measured', 'stated', 'not-observed'].includes(cls.observation), cls.defect);
    assert.equal(typeof cls.evidence, 'string');
  }
});
