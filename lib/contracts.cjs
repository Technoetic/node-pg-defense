'use strict';

// Offline verification contracts informed by BioQ (positive-control guarantee, layer-complete
// absence proof, triple cache fingerprint, pre-flight feasibility) and AstroQ (revisit generation
// diff, explicit truncation caps, health pre-expiry warning taxonomy).
// v0.24.0 adds four report contracts that mirror BioQ/AstroQ endpoint shapes without calling them:
// replacementChain (/pubchem_preferred), crossLayerConvergence (/overlay), measuredVsPredicted
// (/tox/predict) and neighbourDensityAnomaly (/anomaly/lightcurve).
// Zero external runtime dependencies and zero network calls; built solely on node:crypto.

const crypto = require('node:crypto');

function runPositiveControlCanary({ analyzeSource, inspectJsSecurity, inspectPqcSecurity, inspectAdvisories }) {
  const checks = [];
  try {
    const r01 = analyzeSource(
      "const { Pool } = require('pg'); const db = new Pool(); db.query(`SELECT id FROM u WHERE email = '${email}'`);",
      'canary-01.js',
    );
    checks.push({ id: 'sqli-codemod-01', control: '01', fired: Boolean(r01 && r01.edits && r01.edits.length > 0) });
  } catch {
    checks.push({ id: 'sqli-codemod-01', control: '01', fired: false });
  }
  try {
    const r36 = inspectJsSecurity("const opts = { ssl: { rejectUnauthorized: false } };", 'canary-36.js');
    checks.push({
      id: 'tls-bypass-36',
      control: '36',
      fired: Boolean(r36 && Array.isArray(r36.findings) && r36.findings.some((f) => f.control === '36')),
    });
  } catch {
    checks.push({ id: 'tls-bypass-36', control: '36', fired: false });
  }
  try {
    const r39 = inspectPqcSecurity("ssl_groups = 'X25519Kyber768Draft00'\n", 'postgresql.conf');
    checks.push({
      id: 'pqc-draft-group-39',
      control: '39',
      fired: Boolean(Array.isArray(r39) && r39.some((f) => f.control === '39')),
    });
  } catch {
    checks.push({ id: 'pqc-draft-group-39', control: '39', fired: false });
  }
  try {
    const r30 = inspectAdvisories('FROM edoburu/pgbouncer:1.26.1\n', 'Dockerfile');
    checks.push({
      id: 'advisory-pgbouncer-30',
      control: '30',
      fired: Boolean(Array.isArray(r30) && r30.some((f) => f.control === '30')),
    });
  } catch {
    checks.push({ id: 'advisory-pgbouncer-30', control: '30', fired: false });
  }
  const passedCount = checks.filter((c) => c.fired).length;
  return {
    schema: 'node-pg-defense/positive-control/v1',
    passed: passedCount === checks.length,
    total: checks.length,
    passedCount,
    checks,
  };
}

function assessAbsenceProof({ files = [], skipped = [], parseFailedFiles = 0 } = {}) {
  const incompleteReasons = [];
  const hasSkipped = skipped.length > 0;
  const hasParseFailures = parseFailedFiles > 0;
  let hasUncheckedLockfile = false;
  let hasTsFiles = false;
  let jsFiles = 0;
  let sqlFiles = 0;
  let configFiles = 0;
  let lockFilesChecked = 0;

  for (const f of files) {
    if (!f || typeof f.path !== 'string') continue;
    const lower = f.path.toLowerCase();
    const base = lower.split(/[\\/]/).pop();
    if (base === 'pnpm-lock.yaml' || base === 'yarn.lock') hasUncheckedLockfile = true;
    else if (base === 'package.json' || base === 'package-lock.json' || base === 'npm-shrinkwrap.json') lockFilesChecked++;
    if (/\.[cm]?tsx?$/i.test(lower)) hasTsFiles = true;
    else if (/\.[cm]?jsx?$/i.test(lower)) jsFiles++;
    else if (/\.(?:sql|prisma)$/i.test(lower)) sqlFiles++;
    else configFiles++;
  }

  if (hasSkipped) incompleteReasons.push('skipped_files_present');
  if (hasParseFailures) incompleteReasons.push('js_parse_incomplete');
  if (hasUncheckedLockfile) incompleteReasons.push('unchecked_pnpm_or_yarn_lockfile');
  if (hasTsFiles) incompleteReasons.push('typescript_token_fallback_only');

  return {
    schema: 'node-pg-defense/absence-proof/v1',
    absentEverywhereIsProven: incompleteReasons.length === 0,
    incompleteReasons,
    caveats: hasTsFiles ? ['typescript_token_fallback_only'] : [],
    layers: {
      jsAst: jsFiles === 0 ? 'not_applicable' : hasParseFailures ? 'partial' : 'complete',
      tsFallback: hasTsFiles ? 'fallback_only' : 'not_applicable',
      sql: sqlFiles > 0 ? 'complete' : 'not_applicable',
      config: configFiles > 0 ? 'complete' : 'not_applicable',
      advisories: hasUncheckedLockfile ? 'partial' : lockFilesChecked > 0 ? 'complete' : 'not_applicable',
    },
  };
}

function computeScanFingerprint({ files = [], version = 'unknown', advisoryBaselineAsOf = 'unknown' } = {}) {
  const h = crypto.createHash('sha256');
  h.update(`version:${version}\n`);
  h.update(`baseline:${advisoryBaselineAsOf}\n`);
  const sorted = files
    .filter((f) => f && typeof f.path === 'string' && typeof f.text === 'string')
    .map((f) => ({
      path: f.path.replace(/\\/g, '/'),
      digest: crypto.createHash('sha256').update(f.text, 'utf8').digest('hex'),
    }))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  for (const item of sorted) {
    h.update(`${item.path}\0${item.digest}\n`);
  }
  return {
    schema: 'node-pg-defense/scan-fingerprint/v1',
    sha256: h.digest('hex'),
    fileCount: sorted.length,
    rulesetVersion: String(version),
    advisoryBaselineAsOf: String(advisoryBaselineAsOf),
  };
}

function assessPqcFeasibility({ cbom, findings = [] } = {}) {
  const c = cbom || {};
  const readiness = c.containerReadiness || {};
  const reasons = [];
  let verdict = 'unknown';
  let informationValue = 'low';

  const hasPgInfo = readiness.postgresql18PlusReady !== null && readiness.postgresql18PlusReady !== undefined;
  const hasNodeInfo = readiness.node24PlusReady !== null && readiness.node24PlusReady !== undefined;
  const hasPgcrypto = Array.isArray(c.algorithmsObserved) && c.algorithmsObserved.includes('pgcrypto');
  const pqcFindingCount = Number(c.pqcFindingsCount) || 0;
  const highRiskRuntimeFindings = findings.filter((f) => f && (f.control === '39' || f.control === '41' || f.control === '42')).length;

  if (hasPgInfo && readiness.postgresql18PlusReady === false) {
    reasons.push('postgresql_image_below_18_lacks_ssl_groups_hybrid_kex');
  }
  if (hasNodeInfo && readiness.node24PlusReady === false) {
    reasons.push('node_image_below_24_lacks_native_fips_203_204_205');
  }
  if (hasPgcrypto) {
    reasons.push('pgcrypto_usage_requires_app_layer_pqc_envelope_migration');
  }
  if (pqcFindingCount > 0) {
    reasons.push('static_pqc_findings_open');
  }

  if (hasPgInfo || hasNodeInfo) {
    informationValue = hasPgInfo && hasNodeInfo ? 'high' : 'medium';
    if (readiness.postgresql18PlusReady === false || readiness.node24PlusReady === false) {
      verdict = 'blocked_by_runtime';
    } else if (hasPgcrypto || pqcFindingCount > 0 || highRiskRuntimeFindings > 0) {
      verdict = 'partial_upgrade_needed';
    } else {
      verdict = 'ready_now';
    }
  } else if (hasPgcrypto || pqcFindingCount > 0) {
    informationValue = 'medium';
    verdict = 'partial_upgrade_needed';
  }

  return {
    schema: 'node-pg-defense/pqc-feasibility/v1',
    verdict,
    informationValue,
    reasons,
  };
}

function computeEvidenceTruncation(controls = [], rawEvents = [], maxPerControl = 5) {
  const uniqueByControl = new Map();
  for (const ev of rawEvents) {
    if (!ev || !ev.file || !Number.isSafeInteger(ev.line)) continue;
    const cid = String(ev.control).padStart(2, '0');
    if (!uniqueByControl.has(cid)) uniqueByControl.set(cid, new Set());
    uniqueByControl.get(cid).add(`${String(ev.file).replace(/\\/g, '/')}:${ev.line}`);
  }
  const byControl = Object.create(null);
  let totalDropped = 0;
  for (const ctrl of controls) {
    const shown = Array.isArray(ctrl.evidence) ? ctrl.evidence.length : 0;
    const totalSeen = uniqueByControl.has(ctrl.id) ? uniqueByControl.get(ctrl.id).size : shown;
    if (totalSeen > shown && shown >= maxPerControl) {
      const dropped = totalSeen - shown;
      byControl[ctrl.id] = { shown, totalObserved: totalSeen, dropped };
      totalDropped += dropped;
    }
  }
  return {
    schema: 'node-pg-defense/evidence-truncation/v1',
    truncated: totalDropped > 0,
    truncatedBy: totalDropped > 0 ? 'max_evidence_per_control' : null,
    cap: maxPerControl,
    totalDropped,
    byControl,
  };
}

function normalizeFindingKey(f) {
  return {
    file: String(f.file || '').replace(/\\/g, '/'),
    control: String(f.control || '').padStart(2, '0'),
    line: Number(f.line) || 0,
    message: String(f.message || ''),
  };
}

// AstroQ /revisit-inspired generation diff: separates expected new-rule detections (`revealed`)
// from real regressions (`appeared`), resolutions (`disappeared`), and line shifts (`moved`).
function diffDefenseReports(beforeReport, afterReport) {
  if (
    !beforeReport ||
    typeof beforeReport !== 'object' ||
    Array.isArray(beforeReport) ||
    !afterReport ||
    typeof afterReport !== 'object' ||
    Array.isArray(afterReport)
  ) {
    throw new Error('Both before and after defense reports must be JSON objects');
  }
  const safeControls = (list) =>
    (Array.isArray(list) ? list : [])
      .filter((c) => c && typeof c === 'object' && !Array.isArray(c) && (typeof c.id === 'string' || typeof c.id === 'number'))
      .map((c) => String(c.id).padStart(2, '0'));
  const safeFindings = (list) =>
    (Array.isArray(list) ? list : [])
      .filter((f) => f && typeof f === 'object' && !Array.isArray(f))
      .map(normalizeFindingKey);

  const beforeControls = new Set(safeControls(beforeReport.controls));
  const afterControls = new Set(safeControls(afterReport.controls));
  const addedControlIds = [...afterControls].filter((id) => !beforeControls.has(id)).sort();
  const addedSet = new Set(addedControlIds);

  const beforeList = safeFindings(beforeReport.findings);
  const afterList = safeFindings(afterReport.findings);

  const exactKey = (x) => `${x.file}\0${x.control}\0${x.line}`;
  const groupKey = (x) => `${x.file}\0${x.control}`;

  const beforeExactCounts = new Map();
  for (const b of beforeList) {
    const k = exactKey(b);
    beforeExactCounts.set(k, (beforeExactCounts.get(k) || 0) + 1);
  }

  const unchanged = [];
  const afterRemaining = [];
  for (const a of afterList) {
    const k = exactKey(a);
    const cnt = beforeExactCounts.get(k) || 0;
    if (cnt > 0) {
      beforeExactCounts.set(k, cnt - 1);
      unchanged.push(a);
    } else {
      afterRemaining.push(a);
    }
  }

  // Reconstruct unmatched before items.
  const afterExactCounts = new Map();
  for (const a of unchanged) {
    const k = exactKey(a);
    afterExactCounts.set(k, (afterExactCounts.get(k) || 0) + 1);
  }
  const beforeRemaining = [];
  for (const b of beforeList) {
    const k = exactKey(b);
    const cnt = afterExactCounts.get(k) || 0;
    if (cnt > 0) {
      afterExactCounts.set(k, cnt - 1);
    } else {
      beforeRemaining.push(b);
    }
  }

  // Match shifted lines (`moved`) on same (file, control).
  const beforeByGroup = new Map();
  for (const b of beforeRemaining) {
    const gk = groupKey(b);
    if (!beforeByGroup.has(gk)) beforeByGroup.set(gk, []);
    beforeByGroup.get(gk).push(b);
  }

  const moved = [];
  const revealed = [];
  const appeared = [];
  for (const a of afterRemaining) {
    if (addedSet.has(a.control)) {
      revealed.push(a);
      continue;
    }
    const bucket = beforeByGroup.get(groupKey(a));
    if (bucket && bucket.length > 0) {
      const prev = bucket.shift();
      moved.push({ file: a.file, control: a.control, beforeLine: prev.line, afterLine: a.line, message: a.message });
    } else {
      appeared.push(a);
    }
  }
  const disappeared = [];
  for (const bucket of beforeByGroup.values()) {
    for (const b of bucket) disappeared.push(b);
  }

  return {
    schema: 'node-pg-defense/revisit-diff/v1',
    addedControlIds,
    contracts: diffContractVerdicts(beforeReport, afterReport),
    summary: {
      revealed: revealed.length,
      appeared: appeared.length,
      disappeared: disappeared.length,
      moved: moved.length,
      unchanged: unchanged.length,
    },
    revealed,
    appeared,
    disappeared,
    moved,
  };
}

// ---------------------------------------------------------------------------
// v0.24.0 contracts
// ---------------------------------------------------------------------------

// Retired identifier -> current standard. Each entry is a chain of hops so a draft TLS group can
// resolve through the pre-standard primitive to the final standard. `basis` names the standard that
// retires the identifier; nothing here is inferred from a network lookup.
const REPLACEMENT_CHAINS = Object.freeze([
  {
    pattern: /^x25519kyber768draft00$/i,
    status: 'retired',
    hops: [
      { from: 'X25519Kyber768Draft00', to: 'X25519MLKEM768', basis: 'RFC 10024 / draft-ietf-tls-mlkem (code point 0x6399 retired)' },
    ],
  },
  {
    pattern: /^kyber[-_]?(512|768|1024)$/i,
    status: 'retired',
    hops: [{ from: 'Kyber', to: 'ML-KEM', basis: 'NIST FIPS 203 (2024-08-13)' }],
  },
  {
    pattern: /^dilithium[-_]?([235])$/i,
    status: 'retired',
    hops: [{ from: 'Dilithium', to: 'ML-DSA', basis: 'NIST FIPS 204 (2024-08-13)' }],
  },
  {
    pattern: /^sphincs\+?[-_]?(sha2|shake)[-_](128|192|256)(s|f)$/i,
    status: 'retired',
    hops: [{ from: 'SPHINCS+', to: 'SLH-DSA', basis: 'NIST FIPS 205 (2024-08-13)' }],
  },
  {
    pattern: /^(?:rsa[-_]?(?:2048|3072|4096)|ecdsa[-_]?p(?:256|384))$/i,
    status: 'classical_only',
    hops: [
      {
        from: 'RSA / ECDSA certificate authentication',
        to: 'ML-DSA-65 (RFC 9881) or composite ML-DSA-65-ECDSA-P384 (RFC 10073)',
        basis: 'NIST IR 8547 (deprecated after 2030, disallowed after 2035)',
      },
    ],
  },
  {
    pattern: /^(?:x25519|ecdh[-_]?p256|prime256v1|secp256r1)$/i,
    status: 'classical_only',
    hops: [
      { from: 'Classical-only ECDH key agreement', to: 'X25519MLKEM768', basis: 'RFC 10024 + NIST SP 800-227 hybrid KEM' },
    ],
  },
  {
    pattern: /^pgcrypto$/i,
    status: 'retired',
    hops: [
      {
        from: 'pgcrypto (server-side symmetric only)',
        to: 'application-layer ML-KEM-768 HPKE envelope (lib/pqc-kit.cjs)',
        basis: 'control 42: no PQ public-key operations inside PostgreSQL',
      },
    ],
  },
]);

// Resolves a current name for the primitive a retired/draft identifier names.
function currentNameFor(pattern, observed, hops) {
  const m = pattern.exec(observed);
  if (!m) return hops[hops.length - 1].to;
  const tail = m.slice(1).filter((x) => x !== undefined);
  if (/^kyber/i.test(observed)) {
    const size = tail[0] || '768';
    return `ML-KEM-${size}`;
  }
  if (/^dilithium/i.test(observed)) {
    const map = { '2': 'ML-DSA-44', '3': 'ML-DSA-65', '5': 'ML-DSA-87' };
    return map[tail[0]] || 'ML-DSA-65';
  }
  if (/^sphincs/i.test(observed)) {
    return `SLH-DSA-${String(tail[0]).toUpperCase()}-${tail[1]}${String(tail[2]).toLowerCase()}`;
  }
  return hops[hops.length - 1].to;
}

// BioQ /pubchem_preferred-shaped contract: retired algorithm/OID/package identifiers observed in the
// CBOM or in scan findings, resolved to the current standard with the basis of the retirement.
function buildReplacementChain({ cbom = {}, findings = [] } = {}) {
  const observedSet = new Map();
  const addObserved = (value, source) => {
    if (typeof value !== 'string' || !value.trim()) return;
    const key = value.trim();
    if (!observedSet.has(key)) observedSet.set(key, new Set());
    observedSet.get(key).add(source);
  };
  for (const observed of Array.isArray(cbom.algorithmsObserved) ? cbom.algorithmsObserved : []) {
    addObserved(observed, 'cbom.algorithmsObserved');
  }
  for (const group of Array.isArray(cbom.tlsHybridGroupsObserved) ? cbom.tlsHybridGroupsObserved : []) {
    addObserved(group, 'cbom.tlsHybridGroupsObserved');
  }
  for (const f of Array.isArray(findings) ? findings : []) {
    if (!f || typeof f.message !== 'string') continue;
    // Only retired-family identifiers are read from free-text findings; the CBOM carries the rest.
    for (const token of f.message.match(/[A-Za-z][A-Za-z0-9+_-]{2,40}/g) || []) {
      if (/kyber|dilithium|sphincs|pgcrypto/i.test(token)) addObserved(token, 'findings');
    }
  }
  const chains = [];
  const unmapped = [];
  for (const [observed, sources] of [...observedSet.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const entry = REPLACEMENT_CHAINS.find((c) => c.pattern.test(observed));
    if (!entry) {
      unmapped.push({ observed, sources: [...sources].sort() });
      continue;
    }
    const current = currentNameFor(entry.pattern, observed, entry.hops);
    chains.push({
      observed,
      hops: entry.hops.map((h) => ({ ...h })),
      current,
      status: entry.status,
      sources: [...sources].sort(),
    });
  }
  return {
    schema: 'node-pg-defense/replacement-chain/v1',
    chains,
    unmapped,
    summary: { observed: observedSet.size, mapped: chains.length, unmapped: unmapped.length },
  };
}

const CONVERGENCE_LAYERS = Object.freeze(['jsAst', 'config', 'advisories', 'runtimeProbe']);

function layerForFile(file) {
  const p = String(file || '').replace(/\\/g, '/').toLowerCase();
  if (/(?:^|\/)(?:package\.json|package-lock\.json|npm-shrinkwrap\.json)$/.test(p)) return 'advisories';
  if (/\.(?:[cm]?[jt]sx?|sql|prisma)$/.test(p)) return 'jsAst';
  return 'config';
}

// BioQ /overlay-shaped contract: which independent layers (JS/SQL source, configuration, lockfile
// advisories, runtime probe) point at the same control boundary, and where they disagree.
function assessCrossLayerConvergence({ findings = [], cbom = {}, runtimeProbe = null } = {}) {
  const byControl = new Map();
  const note = (control, layer) => {
    const id = String(control).padStart(2, '0');
    if (!byControl.has(id)) byControl.set(id, new Set());
    byControl.get(id).add(layer);
  };
  for (const f of Array.isArray(findings) ? findings : []) {
    if (!f || f.control === undefined || f.control === null) continue;
    note(f.control, layerForFile(f.file));
  }
  if (runtimeProbe && Array.isArray(runtimeProbe.controls)) {
    for (const control of runtimeProbe.controls) note(control, 'runtimeProbe');
  }
  const readiness = (cbom && cbom.containerReadiness) || {};
  if (readiness.postgresql18PlusReady === false || readiness.node24PlusReady === false) {
    note('30', 'advisories');
  }

  const boundaries = [];
  const divergences = [];
  for (const id of [...byControl.keys()].sort()) {
    const layers = CONVERGENCE_LAYERS.filter((l) => byControl.get(id).has(l));
    const agreement = Number((layers.length / CONVERGENCE_LAYERS.length).toFixed(2));
    const verdict = layers.length >= 3 ? 'converged' : layers.length === 2 ? 'partial' : 'single_layer';
    boundaries.push({ control: id, layers, agreement, verdict });
  }
  // Cross-layer disagreement: a configuration that claims PQ TLS while the runtime floor cannot carry it.
  const configClaim = byControl.get('39') || byControl.get('47');
  if (configClaim && configClaim.has('config') && readiness.postgresql18PlusReady === false) {
    divergences.push({
      control: '39',
      reason: 'config_claims_pqc_but_postgresql_image_below_18',
      detail: 'ssl_groups / hybrid KEX is configured, but the PostgreSQL image is below 18 and cannot negotiate it.',
    });
  }
  const nativeClaim = byControl.get('41') || byControl.get('43');
  if (nativeClaim && nativeClaim.has('jsAst') && readiness.node24PlusReady === false) {
    divergences.push({
      control: '41',
      reason: 'native_pqc_code_on_node_image_below_24',
      detail: 'Source calls native ML-KEM/ML-DSA, but the Node.js image is below 24 and the call fails at runtime.',
    });
  }
  return {
    schema: 'node-pg-defense/cross-layer-convergence/v1',
    layers: [...CONVERGENCE_LAYERS],
    boundaries,
    divergences,
    summary: {
      converged: boundaries.filter((b) => b.verdict === 'converged').length,
      partial: boundaries.filter((b) => b.verdict === 'partial').length,
      singleLayer: boundaries.filter((b) => b.verdict === 'single_layer').length,
      divergent: divergences.length,
    },
  };
}

const MEASURED_EVIDENCE_SOURCES = Object.freeze([
  'acvp',
  'wycheproof',
  'runtime-probe',
  'loopback-tls',
  'dudect',
  'ct-verif',
]);

// BioQ /tox/predict-shaped contract: a static AST heuristic is a prediction, never a measurement.
// Measured entries (ACVP, Wycheproof, runtime probe, loopback TLS, dudect/ct-verif) are reported
// apart, and `claimAllowed` needs at least one measured entry for that control that passed.
function compareMeasuredAndPredicted({ findings = [], measured = [] } = {}) {
  const predicted = new Map();
  for (const f of Array.isArray(findings) ? findings : []) {
    if (!f || f.control === undefined || f.control === null) continue;
    const id = String(f.control).padStart(2, '0');
    predicted.set(id, (predicted.get(id) || 0) + 1);
  }
  const measuredByControl = new Map();
  const rejected = [];
  for (const m of Array.isArray(measured) ? measured : []) {
    if (!m || m.control === undefined || m.control === null) continue;
    const id = String(m.control).padStart(2, '0');
    if (!MEASURED_EVIDENCE_SOURCES.includes(m.source)) {
      rejected.push({ control: id, source: String(m.source), reason: 'unsupported_source' });
      continue;
    }
    if (!measuredByControl.has(id)) measuredByControl.set(id, []);
    measuredByControl.get(id).push({
      source: m.source,
      passed: m.passed === true,
      evidenceId: m.evidenceId ? String(m.evidenceId) : null,
    });
  }
  const ids = [...new Set([...predicted.keys(), ...measuredByControl.keys()])].sort();
  const controls = ids.map((id) => {
    const measuredEntries = measuredByControl.get(id) || [];
    const predictedCount = predicted.get(id) || 0;
    const measuredPassed = measuredEntries.length > 0 && measuredEntries.every((m) => m.passed);
    return {
      control: id,
      predictedCount,
      measured: measuredEntries,
      evidenceGrade: measuredEntries.length === 0 ? 'static_only' : measuredPassed ? 'measured' : 'measured_failed',
      claimAllowed: measuredPassed,
    };
  });
  return {
    schema: 'node-pg-defense/measured-vs-predicted/v1',
    rule: 'static_heuristics_never_claim_measured',
    controls,
    rejectedMeasured: rejected,
    summary: {
      predictedControls: predicted.size,
      measuredControls: measuredByControl.size,
      claimAllowedCount: controls.filter((c) => c.claimAllowed).length,
      staticOnlyControls: controls.filter((c) => c.evidenceGrade === 'static_only').length,
    },
  };
}

// Control -> feature bucket. One count per bucket keeps the vector independent of rule wording.
const ANOMALY_BUCKETS = Object.freeze({
  readonlyRawSql: ['06'],
  dynamicIdentifier: ['10'],
  transactionLocal: ['15'],
  multiStatement: ['09'],
  rowPrototype: ['08'],
  tlsWeak: ['36'],
  pqcStatic: ['39', '41', '43', '47', '52'],
  advisoryFloor: ['30', '70'],
});
const ANOMALY_FEATURE_NAMES = Object.freeze(Object.keys(ANOMALY_BUCKETS));
// Built-in baseline profiles of L1-normalized feature vectors; no external model or network call.
const ANOMALY_BASELINE = Object.freeze([
  { name: 'param-bound-minimal', vector: [0.70, 0.10, 0.05, 0.00, 0.05, 0.05, 0.05, 0.00] },
  { name: 'analytical-readonly', vector: [0.10, 0.10, 0.05, 0.20, 0.00, 0.10, 0.10, 0.35] },
  { name: 'pooled-tenant-rls', vector: [0.20, 0.10, 0.30, 0.05, 0.05, 0.10, 0.10, 0.10] },
  { name: 'pqc-hybrid-edge', vector: [0.10, 0.05, 0.05, 0.00, 0.00, 0.10, 0.60, 0.10] },
  { name: 'legacy-raw-sql', vector: [0.50, 0.20, 0.05, 0.05, 0.10, 0.05, 0.00, 0.05] },
]);
const ANOMALY_K = 3;
const ANOMALY_THRESHOLD = 0.35;

// AstroQ /anomaly/lightcurve-shaped contract: k-NN distance from the scanned project's feature
// histogram to the built-in baseline profiles. Output states k, the threshold and the neighbours.
function scoreNeighbourDensity({ findings = [], cbom = {}, k = ANOMALY_K, threshold = ANOMALY_THRESHOLD } = {}) {
  const counts = Object.create(null);
  for (const name of ANOMALY_FEATURE_NAMES) counts[name] = 0;
  let total = 0;
  for (const f of Array.isArray(findings) ? findings : []) {
    if (!f || f.control === undefined || f.control === null) continue;
    const id = String(f.control).padStart(2, '0');
    for (const name of ANOMALY_FEATURE_NAMES) {
      if (ANOMALY_BUCKETS[name].includes(id)) {
        counts[name]++;
        total++;
        break;
      }
    }
  }
  const containerReadiness = (cbom && cbom.containerReadiness) || {};
  if (containerReadiness.postgresql18PlusReady === false) {
    counts.advisoryFloor++;
    total++;
  }
  const vector = ANOMALY_FEATURE_NAMES.map((name) => (total > 0 ? Number((counts[name] / total).toFixed(4)) : 0));
  const kk = Math.max(1, Math.min(Number.isInteger(k) && k > 0 ? k : ANOMALY_K, ANOMALY_BASELINE.length));
  const th = Number.isFinite(threshold) && threshold > 0 ? threshold : ANOMALY_THRESHOLD;
  if (total === 0) {
    return {
      schema: 'node-pg-defense/neighbour-density-anomaly/v1',
      metric: 'euclidean_l1_normalized',
      k: kk,
      threshold: th,
      featureNames: [...ANOMALY_FEATURE_NAMES],
      counts,
      vector,
      neighbours: [],
      score: null,
      verdict: 'insufficient_signal',
    };
  }
  const neighbours = ANOMALY_BASELINE.map((profile) => {
    let sum = 0;
    for (let i = 0; i < vector.length; i++) {
      const d = vector[i] - profile.vector[i];
      sum += d * d;
    }
    return { name: profile.name, distance: Number(Math.sqrt(sum).toFixed(4)) };
  })
    .sort((a, b) => a.distance - b.distance || (a.name < b.name ? -1 : 1))
    .slice(0, kk);
  const score = Number((neighbours.reduce((acc, n) => acc + n.distance, 0) / neighbours.length).toFixed(4));
  return {
    schema: 'node-pg-defense/neighbour-density-anomaly/v1',
    metric: 'euclidean_l1_normalized',
    k: kk,
    threshold: th,
    featureNames: [...ANOMALY_FEATURE_NAMES],
    counts,
    vector,
    neighbours,
    score,
    verdict: score > th ? 'anomaly' : 'registered_variant',
  };
}

function diffContractVerdicts(beforeReport, afterReport) {
  const pick = (report) => {
    if (!report || typeof report !== 'object') return null;
    const rc = report.replacementChain;
    const cc = report.crossLayerConvergence;
    const mp = report.measuredVsPredicted;
    const na = report.neighbourDensityAnomaly;
    return {
      replacementChain: rc && rc.summary ? rc.summary.mapped : null,
      crossLayerConvergence: cc && cc.summary ? { converged: cc.summary.converged, divergent: cc.summary.divergent } : null,
      measuredVsPredicted: mp && mp.summary ? mp.summary.claimAllowedCount : null,
      neighbourDensityAnomaly: na ? na.verdict : null,
    };
  };
  const before = pick(beforeReport);
  const after = pick(afterReport);
  if (!before || !after) return null;
  const keys = Object.keys(before);
  return {
    schema: 'node-pg-defense/contract-diff/v1',
    before,
    after,
    changed: keys.filter(
      (key) => before[key] !== null && after[key] !== null && JSON.stringify(before[key]) !== JSON.stringify(after[key]),
    ),
  };
}

function diffCboms(beforeCbom, afterCbom) {
  if (
    !beforeCbom ||
    typeof beforeCbom !== 'object' ||
    Array.isArray(beforeCbom) ||
    !afterCbom ||
    typeof afterCbom !== 'object' ||
    Array.isArray(afterCbom)
  ) {
    throw new Error('Both before and after CBOM documents must be JSON objects');
  }
  const isKpqcComponent = (c) =>
    (typeof c['bom-ref'] === 'string' && c['bom-ref'].startsWith('kpqc:')) ||
    (Array.isArray(c.properties) &&
      c.properties.some((p) => p && p.name === 'node-pg-defense:family' && p.value === 'kpqc'));
  const listOf = (doc, field) => {
    if (Array.isArray(doc[field])) return new Set(doc[field].filter((x) => typeof x === 'string'));
    // Support CycloneDX 1.6 format too.
    if (doc.bomFormat === 'CycloneDX' && Array.isArray(doc.components)) {
      const comps = doc.components.filter((c) => c && typeof c === 'object' && typeof c.name === 'string');
      if (field === 'algorithmsObserved') {
        return new Set(comps.filter((c) => c.cryptoProperties?.assetType === 'algorithm' && !isKpqcComponent(c)).map((c) => c.name));
      }
      if (field === 'kpqcAlgorithmsObserved') {
        return new Set(comps.filter((c) => c.cryptoProperties?.assetType === 'algorithm' && isKpqcComponent(c)).map((c) => c.name));
      }
      if (field === 'tlsHybridGroupsObserved') {
        return new Set(comps.filter((c) => c.cryptoProperties?.assetType === 'protocol').map((c) => c.name));
      }
      if (field === 'kmsHsmProvidersObserved') {
        return new Set(comps.filter((c) => c.cryptoProperties?.assetType === 'related-crypto-material').map((c) => c.name));
      }
    }
    return new Set();
  };
  const setDiff = (b, a) => ({
    added: [...a].filter((x) => !b.has(x)).sort(),
    removed: [...b].filter((x) => !a.has(x)).sort(),
  });
  return {
    schema: 'node-pg-defense/cbom-diff/v1',
    algorithms: setDiff(listOf(beforeCbom, 'algorithmsObserved'), listOf(afterCbom, 'algorithmsObserved')),
    kpqcAlgorithms: setDiff(listOf(beforeCbom, 'kpqcAlgorithmsObserved'), listOf(afterCbom, 'kpqcAlgorithmsObserved')),
    tlsHybridGroups: setDiff(listOf(beforeCbom, 'tlsHybridGroupsObserved'), listOf(afterCbom, 'tlsHybridGroupsObserved')),
    kmsHsmProviders: setDiff(listOf(beforeCbom, 'kmsHsmProvidersObserved'), listOf(afterCbom, 'kmsHsmProvidersObserved')),
    pqcFindingsDelta:
      typeof afterCbom.pqcFindingsCount === 'number' && typeof beforeCbom.pqcFindingsCount === 'number'
        ? afterCbom.pqcFindingsCount - beforeCbom.pqcFindingsCount
        : null,
  };
}

// AstroQ /health-inspired pre-expiry / degraded-state operational warning codes.
function collectOperationalWarnings({ runtime, baseline, loopbackTls } = {}) {
  const warnings = [];
  if (runtime) {
    if (runtime.status === 'unsupported-runtime') warnings.push('pqc_native_unavailable');
    if (runtime.nodeAdvisories && ['within-listed-range', 'end-of-life-major'].includes(runtime.nodeAdvisories.upstreamVersionRange)) {
      warnings.push('node_below_security_floor');
    }
    if (Array.isArray(runtime.advisories) && runtime.advisories.some((a) => a.upstreamVersionRange === 'within-listed-range')) {
      warnings.push('openssl_below_security_floor');
    }
    if (runtime.crlEvidence && runtime.crlEvidence.nextUpdateStale === true) {
      warnings.push('crl_next_update_stale');
    }
  }
  if (baseline) {
    if (baseline.reason === 'baseline_stale') warnings.push('advisory_baseline_stale');
    if (baseline.reason === 'baseline_date_in_future') warnings.push('advisory_baseline_in_future');
  }
  if (loopbackTls && loopbackTls.pqcCertificate && loopbackTls.pqcCertificate.passed === false) {
    warnings.push('pqc_certificate_loopback_degraded');
  }
  return [...new Set(warnings)];
}

module.exports = {
  runPositiveControlCanary,
  assessAbsenceProof,
  computeScanFingerprint,
  assessPqcFeasibility,
  computeEvidenceTruncation,
  diffDefenseReports,
  diffCboms,
  collectOperationalWarnings,
  buildReplacementChain,
  assessCrossLayerConvergence,
  compareMeasuredAndPredicted,
  scoreNeighbourDensity,
  MEASURED_EVIDENCE_SOURCES,
  REPLACEMENT_CHAINS,
  ANOMALY_BASELINE,
  ANOMALY_THRESHOLD,
};
