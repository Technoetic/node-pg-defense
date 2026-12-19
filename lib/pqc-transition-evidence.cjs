'use strict';

// Offline transition posture: what each defect class covers, and whether a report can rule out
// that class. A check that did not run leaves a class uncovered; silence is never "no defect".
// Measurements in notes are bounded strings (codes, numbers) and never raw key material.

const SIGNER_KINDS = new Map([
  ['ml-dsa-44', { family: 'ML-DSA', fips: '204' }],
  ['ml-dsa-65', { family: 'ML-DSA', fips: '204' }],
  ['ml-dsa-87', { family: 'ML-DSA', fips: '204' }],
  ['slh-dsa-sha2-128s', { family: 'SLH-DSA', fips: '205' }],
  ['slh-dsa-sha2-128f', { family: 'SLH-DSA', fips: '205' }],
  ['slh-dsa-sha2-192s', { family: 'SLH-DSA', fips: '205' }],
  ['slh-dsa-sha2-192f', { family: 'SLH-DSA', fips: '205' }],
  ['slh-dsa-sha2-256s', { family: 'SLH-DSA', fips: '205' }],
  ['slh-dsa-sha2-256f', { family: 'SLH-DSA', fips: '205' }],
  ['slh-dsa-shake-128s', { family: 'SLH-DSA', fips: '205' }],
  ['slh-dsa-shake-128f', { family: 'SLH-DSA', fips: '205' }],
  ['slh-dsa-shake-192s', { family: 'SLH-DSA', fips: '205' }],
  ['slh-dsa-shake-192f', { family: 'SLH-DSA', fips: '205' }],
  ['slh-dsa-shake-256s', { family: 'SLH-DSA', fips: '205' }],
  ['slh-dsa-shake-256f', { family: 'SLH-DSA', fips: '205' }],
  ['mldsa44', { family: 'ML-DSA', fips: '204' }],
  ['mldsa65', { family: 'ML-DSA', fips: '204' }],
  ['mldsa87', { family: 'ML-DSA', fips: '204' }],
  ['slhdsa-sha2-128s', { family: 'SLH-DSA', fips: '205' }],
  ['slhdsa-sha2-128f', { family: 'SLH-DSA', fips: '205' }],
  ['slhdsa-sha2-192s', { family: 'SLH-DSA', fips: '205' }],
  ['slhdsa-sha2-192f', { family: 'SLH-DSA', fips: '205' }],
  ['slhdsa-sha2-256s', { family: 'SLH-DSA', fips: '205' }],
  ['slhdsa-sha2-256f', { family: 'SLH-DSA', fips: '205' }],
  ['slhdsa-shake-128s', { family: 'SLH-DSA', fips: '205' }],
  ['slhdsa-shake-128f', { family: 'SLH-DSA', fips: '205' }],
  ['slhdsa-shake-192s', { family: 'SLH-DSA', fips: '205' }],
  ['slhdsa-shake-192f', { family: 'SLH-DSA', fips: '205' }],
  ['slhdsa-shake-256s', { family: 'SLH-DSA', fips: '205' }],
  ['slhdsa-shake-256f', { family: 'SLH-DSA', fips: '205' }],
]);

// v0.27.0: ECDSA -> ML-DSA implementation attack surface and countermeasure comparison
// (ePrint 2025/2025, Dinu — Migration to Post-Quantum Cryptography: From ECDSA to ML-DSA).
// `carriedOver` says whether the ECDSA countermeasure transfers unchanged: true (same control),
// false (does NOT transfer and must be re-evidenced for ML-DSA), 'na' (ML-DSA-only item).
// A signature-algorithm negotiation swap alone never transfers implementation countermeasures.
const IMPLEMENTATION_ATTACK_MAP = Object.freeze([
  Object.freeze({
    surface: 'ecdsa',
    attack: 'nonce',
    countermeasure: 'Per-message unique nonce (deterministic RFC 6979 k or fresh CSPRNG nonce); nonce reuse recovers the ECDSA private key.',
    carriedOver: false,
    evidenceRequired: ['ecdsa_nonce_uniqueness_test'],
  }),
  Object.freeze({
    surface: 'ecdsa',
    attack: 'timing',
    countermeasure: 'Scalar blinding and projective formulas for ECDSA scalar multiplication; ECDSA scalar blinding does NOT transfer to ML-DSA.',
    carriedOver: false,
    evidenceRequired: ['ecdsa_scalar_blinding_record'],
  }),
  Object.freeze({
    surface: 'ml-dsa',
    attack: 'timing',
    countermeasure: 'NTT/CRT blinding plus constant-time rejection sampling; record CT-KAT grade robust (ePrint 2025/181, ePrint 2026/1418).',
    carriedOver: 'na',
    evidenceRequired: ['ctEvidence_grade_robust', 'ntt_blinding_or_crt_blinding'],
  }),
  Object.freeze({
    surface: 'ml-dsa',
    attack: 'rejection-sampling',
    countermeasure: 'Hedged signing with constant-time challenge sampling; rejected-signature timing leaks the key (ePrint 2025/214).',
    carriedOver: 'na',
    evidenceRequired: ['ctEvidence_grade_robust', 'hedged_signing_enabled'],
  }),
  Object.freeze({
    surface: 'ml-dsa',
    attack: 'fault',
    countermeasure: 'Hedged (randomized) signing plus verifyAfterSign / fault-detection; deterministic ML-DSA is vulnerable to single-fault DFA (ePrint 2025/904).',
    carriedOver: false,
    evidenceRequired: ['verifyAfterSign_or_faultDetection', 'hedged_signing_test'],
  }),
  Object.freeze({
    surface: 'ml-dsa',
    attack: 'keccak-fault',
    countermeasure: 'Keccak/SHAKE loop-abort integrity (doubleHashCheck, loopCountGuard) across keygen, encapsulation, decapsulation, sign and verify (ePrint 2024/1522).',
    carriedOver: 'na',
    evidenceRequired: ['keccak_integrity_evidence'],
  }),
  Object.freeze({
    surface: 'ml-dsa',
    attack: 'zeroization',
    countermeasure: 'Hint-index validation and immediate secret-buffer zeroization (Buffer.fill(0) / wipeBuffers) in finally; duplicated or malformed hints break verification soundness (CVE-2026-24850, CVE-2026-144703).',
    carriedOver: false,
    evidenceRequired: ['hint_index_validation_test', 'secret_buffer_zeroization_test'],
  }),
  Object.freeze({
    surface: 'both',
    attack: 'fault',
    countermeasure: 'Hardware/HSM fault protection or trusted execution boundary for physical fault injection; software checks alone do not prove physical fault resistance.',
    carriedOver: true,
    evidenceRequired: ['fault_threat_model_record'],
  }),
]);

// FIPS 204/205 signature sizes (bytes) keyed by the lower-case algorithm name Node.js reports.
const SIGNATURE_BYTES = new Map([
  ['ml-dsa-44', 2420], ['ml-dsa-65', 3309], ['ml-dsa-87', 4627],
]);

const TLS_GROUP_DEFECT = 'tls-key-exchange';
const CERT_SIGNATURE_DEFECT = 'certificate-signature';
const STORED_SIGNATURE_DEFECT = 'stored-signature';

// Evidence classes in reporting order. `covers` names the defect class an unconditional pass rules out;
// `conditionalCoverage` is what a pass rules out only when the measured object is of that kind.
const DEFECT_CLASSES = [
  {
    defect: TLS_GROUP_DEFECT,
    label: 'TLS 1.3 key exchange negotiated a hybrid group',
    observation: 'measured',
    evidence: 'loopback-tls',
  },
  {
    defect: CERT_SIGNATURE_DEFECT,
    label: 'loopback TLS certificate signed with a PQC (ML-DSA / SLH-DSA) key',
    observation: 'measured',
    evidence: 'loopback-cert',
  },
  {
    defect: STORED_SIGNATURE_DEFECT,
    label: 'stored signature verified with an ML-DSA / SLH-DSA key',
    observation: 'measured',
    evidence: 'kat',
  },
  {
    defect: 'runtime-state',
    label: 'Node.js / OpenSSL runtime and policy limits probed',
    observation: 'measured',
    evidence: 'runtime',
  },
  {
    defect: 'advisory-baseline',
    label: 'offline advisory baseline read at a recorded inspection date',
    observation: 'stated',
    evidence: 'advisory-baseline',
  },
  {
    defect: 'service-certificate',
    label: 'the deployed TLS certificate chain of the service itself',
    observation: 'not-observed',
    evidence: 'external-evidence',
  },
  {
    defect: 'peer-policy',
    label: 'the remote server / proxy accepts or refuses PQC-only peers',
    observation: 'not-observed',
    evidence: 'external-evidence',
  },
  {
    defect: 'version-pin-freshness',
    label: 'the pinned release set is younger than the freshness limit',
    observation: 'not-observed',
    evidence: 'external-evidence',
  },
];

function describeSigner(kind) {
  if (typeof kind !== 'string') return null;
  const norm = kind.trim().toLowerCase();
  const mapped = SIGNER_KINDS.get(norm);
  if (!mapped) return { family: 'other', fips: null, name: norm ? norm : 'unknown' };
  return { family: mapped.family, fips: mapped.fips, name: norm };
}

function isPqcSigner(kind) {
  const d = describeSigner(kind);
  return Boolean(d && (d.family === 'ML-DSA' || d.family === 'SLH-DSA'));
}

function signatureBytes(kind) {
  const d = describeSigner(kind);
  return d && SIGNATURE_BYTES.has(d.name) ? SIGNATURE_BYTES.get(d.name) : null;
}

function parseTimestamp(value) {
  if (typeof value !== 'string') return null;
  const normalized = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value) ? `${value}Z` : value;
  if (!/^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?Z?)?$/.test(normalized)) {
    return null;
  }
  const ms = Date.parse(normalized);
  return Number.isFinite(ms) ? ms : null;
}

const DAY_MS = 86400000;

// A baseline is "fresh enough" only when its inspection date is a real date no later than `now`
// (up to a day of clock skew) and no older than `maxAgeDays`.
function assessBaseline(fields, now, maxAgeDays) {
  const asOf = parseTimestamp(fields.advisoryBaselineAsOf);
  const max = Number.isInteger(maxAgeDays) ? maxAgeDays : fields.advisoryBaselineMaxAgeDays;
  const result = {
    asOf: typeof fields.advisoryBaselineAsOf === 'string' ? fields.advisoryBaselineAsOf : null,
    maxAgeDays: Number.isInteger(max) && max > 0 ? max : null,
    ageDays: null,
    stale: true,
    status: 'unconfirmed',
    reason: null,
    // Reported for the reader only; a verdict never depends on it.
    evaluatedAt: new Date(now).toISOString(),
  };
  if (result.asOf === null) {
    result.reason = 'baseline_date_missing';
    return result;
  }
  if (asOf === null) {
    result.reason = 'baseline_date_unparseable';
    return result;
  }
  if (result.maxAgeDays === null) {
    result.reason = 'baseline_max_age_missing';
    return result;
  }
  const ageMs = now - asOf;
  result.ageDays = Math.floor(ageMs / DAY_MS);
  // An inspection date more than a day ahead of the clock has not been observed.
  if (asOf - now > DAY_MS) {
    result.reason = 'baseline_date_in_future';
    return result;
  }
  if (ageMs > result.maxAgeDays * DAY_MS) {
    result.reason = 'baseline_stale';
    return result;
  }
  result.stale = false;
  result.status = 'fresh';
  return result;
}

function buildEvidenceMap({ checks, baseline }) {
  const states = new Map();
  const note = (evidence, status, reason) => {
    if (!states.has(evidence)) states.set(evidence, { status, reason: reason || null });
  };
  const check = (name) => checks && checks[name];
  if (check('loopbackTls')) {
    const c = check('loopbackTls');
    note('loopback-tls', c.passed ? 'pass' : 'fail', c.passed ? null : c.reason || 'loopback_tls_failed');
    if (c.pqcCertificate) {
      note('loopback-cert', c.pqcCertificate.passed ? 'pass' : 'fail', c.pqcCertificate.passed ? null : 'pqc_certificate_loopback_failed');
    } else {
      note('loopback-cert', 'unavailable', 'pqc_certificate_capability_absent');
    }
  } else {
    note('loopback-tls', 'not-run', 'loopback_tls_not_run');
    note('loopback-cert', 'not-run', 'loopback_tls_not_run');
  }
  if (check('kat')) {
    const c = check('kat');
    note('kat', c.passed ? 'pass' : 'fail', c.passed ? null : 'known_answers_failed');
  } else {
    note('kat', 'not-run', 'kat_not_run');
  }
  if (check('runtime')) {
    const c = check('runtime');
    note('runtime', c.passed ? 'pass' : 'fail', c.passed ? null : c.reason || 'runtime_verification_failed');
  } else {
    note('runtime', 'not-run', 'runtime_not_run');
  }
  note('advisory-baseline', baseline && baseline.status === 'fresh' ? 'pass' : 'unconfirmed', baseline ? baseline.reason || 'baseline_fresh' : 'baseline_missing');
  note('external-evidence', 'not-observed', 'requires_live_service_evidence');
  return states;
}

function buildCoverage(evidenceStates) {
  const uncovered = [];
  const covered = [];
  for (const cls of DEFECT_CLASSES) {
    const state = evidenceStates.get(cls.evidence) || { status: 'not-run', reason: 'evidence_missing' };    let coveredByClass = false;
    if (cls.observation === 'measured') coveredByClass = state.status === 'pass';
    else if (cls.observation === 'stated') coveredByClass = state.status === 'pass';
    if (coveredByClass) {
      covered.push({ defect: cls.defect, evidence: cls.evidence });
      continue;
    }
    uncovered.push({ defect: cls.defect, evidence: cls.evidence, status: state.status, reason: state.reason });
  }
  return { complete: uncovered.length === 0, covered, uncovered, uncoveredCount: uncovered.length };
}

// Unresolved entries are what the report could not decide, each with the reason code that says why.
function buildUnresolved(evidenceStates, baseline) {
  const entries = [];
  for (const [evidence, state] of evidenceStates) {
    if (state.status === 'pass') continue;
    entries.push({ evidence, status: state.status, reason: state.reason });
  }
  if (baseline && baseline.status !== 'fresh') {
    entries.push({ evidence: 'advisory-baseline', status: baseline.status, reason: baseline.reason });
  }
  // deterministic order so a report diffs cleanly between runs
  return entries.sort((a, b) => (a.evidence === b.evidence ? String(a.reason).localeCompare(String(b.reason)) : a.evidence.localeCompare(b.evidence)));
}

// Readiness gate (informed by BioQ /cooccur discovery_readiness and /ot_stage_basis basis separation):
// keeps runtime-measured closure separate from stated/not-observed classes, and blocks a completion
// claim (`claimAllowed: false`) while keeping descriptive reporting allowed (`descriptiveClaimAllowed: true`)
// whenever any defect class remains uncovered or the offline advisory baseline is not fresh.
function buildReadinessGate(coverage, baseline, evidenceStates) {
  const uncoveredCount = coverage && Array.isArray(coverage.uncovered) ? coverage.uncovered.length : DEFECT_CLASSES.length;
  const baselineFresh = Boolean(baseline && baseline.status === 'fresh');
  const basisCounts = { measured_passed: 0, measured_open: 0, stated_passed: 0, stated_open: 0, not_observed: 0 };
  const coveredSet = new Set((coverage && Array.isArray(coverage.covered) ? coverage.covered : []).map((c) => c.defect));
  for (const cls of DEFECT_CLASSES) {
    if (cls.observation === 'measured') {
      if (coveredSet.has(cls.defect)) basisCounts.measured_passed += 1;
      else basisCounts.measured_open += 1;
    } else if (cls.observation === 'stated') {
      if (coveredSet.has(cls.defect)) basisCounts.stated_passed += 1;
      else basisCounts.stated_open += 1;
    } else if (!coveredSet.has(cls.defect)) {
      basisCounts.not_observed += 1;
    }
  }
  const claimAllowed =
    uncoveredCount === 0 &&
    baselineFresh &&
    basisCounts.measured_open === 0 &&
    basisCounts.stated_open === 0 &&
    basisCounts.not_observed === 0;
  const unresolvedCount = evidenceStates
    ? Array.from(evidenceStates.values()).filter((s) => s.status !== 'pass').length
    : uncoveredCount;
  return {
    schema: 'readiness-v1',
    verdict: claimAllowed ? 'claim_ready' : 'descriptive_only',
    claimAllowed,
    descriptiveClaimAllowed: true,
    uncoveredCount,
    unresolvedCount,
    baselineFresh,
    basisCounts,
    nextStep: claimAllowed
      ? 'All declared defect classes are closed with a fresh advisory baseline.'
      : 'Close remaining measured checks and attach external service-certificate/peer-policy/freshness evidence before claiming full PQC transition readiness.',
  };
}

module.exports = {
  IMPLEMENTATION_ATTACK_MAP,
  SIGNER_KINDS,
  SIGNATURE_BYTES,
  TLS_GROUP_DEFECT,
  CERT_SIGNATURE_DEFECT,
  STORED_SIGNATURE_DEFECT,
  DEFECT_CLASSES,
  describeSigner,
  isPqcSigner,
  signatureBytes,
  parseTimestamp,
  assessBaseline,
  buildEvidenceMap,
  buildCoverage,
  buildUnresolved,
  buildReadinessGate,
};
