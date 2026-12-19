'use strict';

// Offline verification contracts informed by BioQ (positive-control guarantee, layer-complete
// absence proof, triple cache fingerprint, pre-flight feasibility) and AstroQ (revisit generation
// diff, explicit truncation caps, health pre-expiry warning taxonomy).
// v0.24.0 adds four report contracts that mirror BioQ/AstroQ endpoint shapes without calling them:
// replacementChain (/pubchem_preferred), crossLayerConvergence (/overlay), measuredVsPredicted
// (/tox/predict) and neighbourDensityAnomaly (/anomaly/lightcurve).
// Zero external runtime dependencies and zero network calls; built solely on node:crypto.

const crypto = require('node:crypto');
const { computeCoverageFingerprint, coverageForReport, fileLimitation } = require('./report-coverage.cjs');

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
    const limit = fileLimitation(f.path);
    if (limit === 'unchecked_pnpm_or_yarn_lockfile') hasUncheckedLockfile = true;
    else if (base === 'package.json' || base === 'package-lock.json' || base === 'npm-shrinkwrap.json') lockFilesChecked++;
    if (limit === 'typescript_token_fallback_only') hasTsFiles = true;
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
    line: Number.isSafeInteger(Number(f.line)) ? Number(f.line) : 0,
    message: String(f.message || ''),
  };
}

// Compare positive observations first. Only infer a missing observation when
// the opposite report has no known limitation for that path and control.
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

  const beforeCoverage = coverageForReport(beforeReport);
  const afterCoverage = coverageForReport(afterReport);
  const comparable = beforeCoverage.sha256 !== null && afterCoverage.sha256 !== null;
  const coverage = {
    before: beforeCoverage.sha256,
    after: afterCoverage.sha256,
    changed: comparable ? beforeCoverage.sha256 !== afterCoverage.sha256 : null,
  };

  // Group by path + control, then exact diagnostic text. JSON keys avoid
  // delimiter collisions and numeric line sorting gives us multiset subtraction.
  // Never assign identity by arrival order or by a nearest-line heuristic.
  const groups = new Map();
  function index(list, side) {
    for (const row of safeFindings(list)) {
      const { file, control, message } = row;
      const key = JSON.stringify([file, control]);
      if (!groups.has(key)) groups.set(key, { file, control, messages: new Map() });
      const { messages } = groups.get(key);
      if (!messages.has(message)) messages.set(message, { before: [], after: [] });
      messages.get(message)[side].push(row);
    }
  }
  index(beforeReport.findings, 'before');
  index(afterReport.findings, 'after');

  let unchanged = 0;
  const moved = [], revealed = [], appeared = [], disappeared = [], unassessed = [], ambiguous = [];
  const byLine = (a, b) => a.line - b.line;
  const location = ({ line, message }) => ({ line, message });
  for (const key of [...groups.keys()].sort()) {
    const { file, control, messages } = groups.get(key);
    const oldOnly = [], newOnly = [];
    function uncertain(reason, before, after) {
      ambiguous.push({ file, control, reason, before: before.map(location), after: after.map(location) });
    }
    for (const message of [...messages.keys()].sort()) {
      const { before, after } = messages.get(message);
      before.sort(byLine);
      after.sort(byLine);
      const oldRows = [], newRows = [];
      let i = 0, j = 0;
      while (i < before.length || j < after.length) {
        if (j === after.length || (i < before.length && before[i].line < after[j].line)) {
          oldRows.push(before[i++]);
        } else if (i === before.length || after[j].line < before[i].line) {
          newRows.push(after[j++]);
        } else {
          unchanged++;
          i++;
          j++;
        }
      }
      if (oldRows.length === 1 && newRows.length === 1) {
        moved.push({ file, control, beforeLine: oldRows[0].line, afterLine: newRows[0].line, message });
      } else if (oldRows.length && newRows.length) {
        uncertain('multiple_candidates', oldRows, newRows);
      } else {
        for (const row of oldRows) oldOnly.push(row);
        for (const row of newRows) newOnly.push(row);
      }
    }
    // A changed message at the same location is not evidence of an unchanged
    // warning. Preserve both sides for review instead of fabricating a match.
    if (oldOnly.length && newOnly.length) {
      uncertain('message_changed', oldOnly, newOnly);
    } else if (oldOnly.length) {
      const reason = beforeControls.has(control) && !afterControls.has(control)
        ? 'control_not_evaluated' : afterCoverage.limitation(file);
      for (const row of oldOnly) {
        if (reason) unassessed.push({ ...row, side: 'after', reason });
        else disappeared.push(row);
      }
    } else if (newOnly.length) {
      const reason = beforeCoverage.limitation(file);
      for (const row of newOnly) {
        if (addedSet.has(control)) revealed.push(row);
        else if (reason) unassessed.push({ ...row, side: 'before', reason });
        else appeared.push(row);
      }
    }
  }

  const summary = {
    revealed: revealed.length,
    appeared: appeared.length,
    disappeared: disappeared.length,
    moved: moved.length,
    unchanged,
  };
  // Preserve the original five-counter summary for unambiguous legacy pairs.
  if (coverage.before || coverage.after || unassessed.length || ambiguous.length) {
    summary.unassessed = unassessed.length;
    summary.ambiguous = ambiguous.length;
  }
  return {
    schema: 'node-pg-defense/revisit-diff/v1',
    addedControlIds,
    contracts: diffContractVerdicts(beforeReport, afterReport),
    coverage,
    summary,
    revealed,
    appeared,
    disappeared,
    moved,
    unassessed,
    ambiguous,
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
    // v0.25.0: control 73 is a constant-time claim. ACVP/Wycheproof prove functional
    // correctness only and cannot stand in for CT-KAT evidence; only dudect/ct-verif with the
    // `robust` grade is accepted, and any other grade (including PASS) is not a measurement.
    if (id === '73' && m.source !== 'dudect' && m.source !== 'ct-verif') {
      rejected.push({ control: id, source: String(m.source), reason: 'not_constant_time_evidence' });
      continue;
    }
    const isCt = m.source === 'dudect' || m.source === 'ct-verif';
    const passed = isCt ? m.grade === 'robust' : m.passed === true;
    if (!measuredByControl.has(id)) measuredByControl.set(id, []);
    measuredByControl.get(id).push({
      source: m.source,
      passed,
      grade: m.grade ? String(m.grade) : null,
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

// ---------------------------------------------------------------------------
// v0.25.0 contracts
// ---------------------------------------------------------------------------

// Control -> concrete remediation pathway (specificFirstPathway). specificity is one of
// exact_version / exact_key / generic_review; tractability lists only TRUE action kinds.
const SPECIFIC_FIRST_PATHWAYS = Object.freeze({
  '30': { pathway: 'Raise the pinned version or image tag to the advisory floor (exact version in NFRULES/PG_MIN_MINOR_BY_MAJOR).', specificity: 'exact_version', tractability: ['version_bump'], safetyEvents: ['lockfile_skew'], essential: true },
  '01': { pathway: 'Move values into the bound parameter array at the identified query call site.', specificity: 'exact_key', tractability: ['code_change'], safetyEvents: [], essential: true },
  '06': { pathway: 'Replace raw SQL text with a parameter-binding API or approved wrapper.', specificity: 'exact_key', tractability: ['code_change'], safetyEvents: [], essential: false },
  '08': { pathway: 'Guard server column names with Object.hasOwn / Object.create(null) and pin pg >= 8.21.0.', specificity: 'exact_version', tractability: ['code_change', 'version_bump'], safetyEvents: ['lockfile_skew'], essential: true },
  '09': { pathway: 'Reject multi-statement, write-capable SELECT and non-allowlisted function calls; enforce read_only at the connection.', specificity: 'exact_key', tractability: ['code_change', 'config_change'], safetyEvents: ['runtime_only'], essential: true },
  '15': { pathway: 'Wrap set_config/SET LOCAL in BEGIN..COMMIT on one client and enable track_extra_parameters.', specificity: 'exact_key', tractability: ['code_change', 'config_change'], safetyEvents: [], essential: false },
  '19': { pathway: 'Do not use SET ROLE+DROP OWNED on pooled sessions; manage RESTRICTIVE policies with ALTER POLICY only.', specificity: 'generic_review', tractability: ['code_change'], safetyEvents: [], essential: false },
  '31': { pathway: 'Remove server file/LOB/program functions and restrict runtime role file privileges.', specificity: 'exact_key', tractability: ['code_change'], safetyEvents: ['runtime_only'], essential: false },
  '36': { pathway: 'Set sslmode=verify-full, rejectUnauthorized: true and TLSv1.3 (exact config key).', specificity: 'exact_key', tractability: ['config_change', 'code_change'], safetyEvents: [], essential: true },
  '38': { pathway: 'Restore untrusted dumps directly with pg_restore --clean --if-exists and block psql meta-commands.', specificity: 'exact_key', tractability: ['code_change'], safetyEvents: [], essential: false },
  '39': { pathway: 'Pin ssl_groups to an RFC 10024 hybrid group (X25519MLKEM768).', specificity: 'exact_key', tractability: ['config_change'], safetyEvents: [], essential: false },
  '41': { pathway: 'Move KEM to native node:crypto ML-KEM and add ntt/crt blinding + fault-detection evidence.', specificity: 'generic_review', tractability: ['code_change', 'external_evidence'], safetyEvents: [], essential: false },
  '67': { pathway: 'Record CT-KAT/blinding evidence or delegate to OpenSSL 3.5+ (native).', specificity: 'generic_review', tractability: ['external_evidence', 'code_change'], safetyEvents: ['runtime_only'], essential: false },
  '70': { pathway: 'Pin CREATE EXTENSION version and keep extension_control_path read-only.', specificity: 'exact_key', tractability: ['config_change', 'code_change'], safetyEvents: [], essential: false },
  '73': { pathway: 'Keep hedged ML-DSA and record structured ctEvidence with CT-KAT grade robust.', specificity: 'generic_review', tractability: ['code_change', 'external_evidence'], safetyEvents: ['runtime_only'], essential: false },
});
const SPECIFICITY_SCORE = Object.freeze({ exact_version: 1, exact_key: 0.75, generic_review: 0 });

// BioQ /pathway + /ot_target shaped contract: concrete remediation first, no guessed ranking.
function buildSpecificFirstPathway({ findings = [], cbom = {}, controls = [] } = {}) {
  const byControl = new Map();
  for (const f of Array.isArray(findings) ? findings : []) {
    if (!f || f.control === undefined || f.control === null) continue;
    const id = String(f.control).padStart(2, '0');
    if (!byControl.has(id)) byControl.set(id, { control: id, count: 0, files: new Set() });
    const item = byControl.get(id);
    item.count++;
    if (typeof f.file === 'string' && f.file) item.files.add(f.file.replace(/\\/g, '/'));
  }
  const items = [];
  const unmapped = [];
  for (const id of [...byControl.keys()].sort()) {
    const seen = byControl.get(id);
    const entry = SPECIFIC_FIRST_PATHWAYS[id];
    if (!entry || !entry.pathway) {
      unmapped.push({ control: id, count: seen.count, files: [...seen.files].sort(), reason: 'no_pathway' });
      items.push({
        control: id,
        count: seen.count,
        files: [...seen.files].sort(),
        pathway: null,
        specificity: 'generic_review',
        tractability: [],
        safetyEvents: [],
        essential: false,
        score: null,
        rank: null,
        status: 'needs_analysis',
      });
      continue;
    }
    const specScore = SPECIFICITY_SCORE[entry.specificity] ?? 0;
    const tractScore = entry.tractability.length > 0 ? 1 : 0;
    const essentialRisk = entry.essential ? 1 : 0;
    const score = Number((0.5 * specScore + 0.3 * tractScore + 0.2 * (1 - essentialRisk)).toFixed(4));
    items.push({
      control: id,
      count: seen.count,
      files: [...seen.files].sort(),
      pathway: entry.pathway,
      specificity: entry.specificity,
      tractability: [...entry.tractability],
      safetyEvents: [...entry.safetyEvents],
      essential: entry.essential,
      score,
      rank: null,
      status: entry.specificity === 'generic_review' ? 'needs_analysis' : 'ranked',
    });
  }
  const ranked = items
    .filter((i) => i.status !== 'needs_analysis' && i.score !== null)
    .sort((a, b) => b.score - a.score || (a.control < b.control ? -1 : 1));
  ranked.forEach((item, idx) => {
    item.rank = idx + 1;
  });
  return {
    schema: 'node-pg-defense/specific-first-pathway/v1',
    items,
    ranked: ranked.map((i) => i.control),
    unmapped,
    needsAnalysis: items.filter((i) => i.status === 'needs_analysis').map((i) => i.control),
    cbomScannedFiles: cbom && Number.isFinite(cbom.scannedFiles) ? cbom.scannedFiles : null,
    controlsEvaluated: Array.isArray(controls) ? controls.length : 0,
    summary: {
      items: items.length,
      ranked: ranked.length,
      needsAnalysis: items.filter((i) => i.status === 'needs_analysis').length,
      unmapped: unmapped.length,
    },
  };
}

// BioQ /gdsc + /tox_measured shaped contract: every value carries quantity, unit, source and
// release; vendor/NVD/KNVD entries are listed apart and never merged; missing unit/source is unverified.
function buildUnitConsensusEnvelope({ findings = [], measurements = [], advisoryVintage = null, evidenceTruncation = null } = {}) {
  const values = [];
  for (const raw of Array.isArray(measurements) ? measurements : []) {
    if (!raw || typeof raw !== 'object') continue;
    const quantity = typeof raw.quantity === 'string' ? raw.quantity : '';
    const unit = typeof raw.unit === 'string' && raw.unit ? raw.unit : null;
    const source = ['vendor', 'nvd', 'knvd'].includes(raw.source) ? raw.source : null;
    const verifiable = Boolean(quantity && unit && source && raw.value !== undefined && raw.value !== null);
    values.push({
      quantity: quantity || null,
      value: raw.value === undefined ? null : raw.value,
      unit,
      source,
      sourceRelease: typeof raw.sourceRelease === 'string' ? raw.sourceRelease : null,
      supersededBy: typeof raw.supersededBy === 'string' ? raw.supersededBy : null,
      unverified: !verifiable,
      passBasis: verifiable,
      claimedByFindings: Number.isInteger(raw.claimedByFindings) ? raw.claimedByFindings : 0,
    });
  }
  const byQuantity = new Map();
  for (const v of values) {
    const key = v.quantity || '__missing_quantity__';
    if (!byQuantity.has(key)) byQuantity.set(key, []);
    byQuantity.get(key).push(v);
  }
  const groups = [];
  for (const [quantity, list] of [...byQuantity.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const srcs = new Set(list.map((v) => v.source).filter(Boolean));
    const units = new Set(list.map((v) => v.unit));
    const distinct = new Set(list.filter((v) => !v.unverified).map((v) => `${v.value} ${v.unit}`));
    let agreement;
    if (list.some((v) => v.unverified)) agreement = 'unverified';
    else if (units.size > 1) agreement = 'conflict';
    else if (distinct.size > 1) agreement = 'conflict';
    else if (srcs.size === 1 && list.length === 1) agreement = 'single_source';
    else agreement = 'agreed';
    // supersededBy within the same source and unit when a newer release raises the floor.
    const sorted = list.filter((v) => v.unit).slice().sort((a, b) => String(a.sourceRelease || '').localeCompare(String(b.sourceRelease || '')));
    for (let i = 0; i < sorted.length - 1; i++) {
      const older = sorted[i];
      const newer = sorted[i + 1];
      if (older.source === newer.source && older.unit === newer.unit && older.value !== newer.value && !older.supersededBy) {
        older.supersededBy = newer.sourceRelease || 'newer_release';
      }
    }
    groups.push({ quantity, agreement, sources: [...srcs].sort(), values: list });
  }
  const truncated = Boolean(evidenceTruncation && evidenceTruncation.truncated);
  const unverified = values.filter((v) => v.unverified);
  return {
    schema: 'node-pg-defense/unit-consensus-envelope/v1',
    rule: 'merge_sources_forbidden_unverified_cannot_pass',
    values,
    groups,
    unverified,
    advisoryVintage: advisoryVintage
      ? { asOf: advisoryVintage.asOf, status: advisoryVintage.status, ageDays: advisoryVintage.ageDays }
      : null,
    summaryBasis: truncated ? 'truncated' : 'all_matches',
    summary: {
      values: values.length,
      groups: groups.length,
      agreed: groups.filter((g) => g.agreement === 'agreed').length,
      conflict: groups.filter((g) => g.agreement === 'conflict').length,
      singleSource: groups.filter((g) => g.agreement === 'single_source').length,
      unverified: unverified.length,
    },
  };
}

const DRIVER_CLUSTERS = Object.freeze([
  { family: 'node-postgres', members: ['pg', 'pg-connection-string', 'pg-protocol'], rules: ['advisory_floor', 'raw_sql_receiver', 'pool_constructor'], partial: false },
  { family: 'postgres.js', members: ['postgres'], rules: [], partial: false },
  { family: 'prisma', members: ['prisma', '@prisma/client'], rules: [], partial: false },
  { family: 'drizzle', members: ['drizzle-orm'], rules: ['advisory_floor', 'raw_sql_receiver'], partial: false },
  { family: 'knex', members: ['knex'], rules: ['advisory_floor', 'raw_sql_receiver'], partial: false },
  { family: 'sequelize', members: ['sequelize', '@sequelize/core'], rules: ['advisory_floor'], partial: false },
  { family: 'typeorm', members: ['typeorm'], rules: ['advisory_floor'], partial: false },
  { family: 'kysely', members: ['kysely'], rules: ['advisory_floor', 'raw_sql_receiver'], partial: false },
  { family: 'mikro-orm', members: ['@mikro-orm/core', '@mikro-orm/postgresql', '@mikro-orm/knex', '@mikro-orm/sql'], rules: ['advisory_floor'], partial: false },
  { family: 'slonik', members: ['slonik'], rules: ['raw_sql_receiver'], partial: true },
  { family: 'pg-promise', members: ['pg-promise'], rules: ['advisory_floor', 'raw_sql_receiver'], partial: false },
]);

// BioQ /eggnog + /hprc shaped contract: orthogonal driver clusters, always emitted as a census.
// coverage is a call-site ratio and is not a statistical guarantee; absent families are not gaps.
function buildDriverCoverageCluster({ files = [], packages = null, imports = null, callSites = null } = {}) {
  const pkgSet = new Set(Array.isArray(packages) ? packages : []);
  const importSet = new Set(Array.isArray(imports) ? imports : []);
  const jsTexts = [];
  for (const f of Array.isArray(files) ? files : []) {
    if (!f || typeof f.path !== 'string' || typeof f.text !== 'string') continue;
    const base = f.path.split(/[\\/]/).pop().toLowerCase();
    if (base === 'package.json') {
      try {
        const data = JSON.parse(f.text);
        for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
          for (const name of Object.keys(data[field] || {})) pkgSet.add(name);
        }
      } catch {
        // ignore malformed manifest here; control 30 reports nothing for it as well
      }
    } else if (/\.[cm]?[jt]sx?$/i.test(base)) {
      jsTexts.push(f.text);
      for (const m of f.text.matchAll(/require\s*\(\s*['"]([^'"\n]{1,120})['"]\s*\)|\bfrom\s+['"]([^'"\n]{1,120})['"]/g)) {
        const mod = m[1] || m[2] || '';
        if (mod && !mod.startsWith('.')) importSet.add(mod);
      }
    }
  }
  const clusters = DRIVER_CLUSTERS.map((cluster) => {
    const members = [...cluster.members];
    const detectedPkgs = members.filter((m) => pkgSet.has(m));
    const detectedImports = members.filter((m) => [...importSet].some((imp) => imp === m || imp.startsWith(m + '/')));
    const detected = detectedPkgs.length > 0 || detectedImports.length > 0;
    let calls = 0;
    if (detected) {
      if (callSites && Number.isInteger(callSites[cluster.family])) calls = callSites[cluster.family];
      else {
        for (const text of jsTexts) {
          if (!members.some((m) => text.includes(m))) continue;
          calls += (text.match(/\.(?:query|raw|unsafe|execute|sql|one|any|many)\s*\(/g) || []).length;
        }
      }
    }
    const gaps = [];
    if (!detected) gaps.push('not_present');
    else if (cluster.rules.length === 0) gaps.push('no_rule');
    else if (cluster.partial) gaps.push('partial');
    return {
      family: cluster.family,
      members,
      detected,
      detectedPackages: detectedPkgs,
      detectedImports,
      rules: [...cluster.rules],
      callSites: calls,
      coverage: { checked: detected && cluster.rules.length > 0 ? calls : 0, of: calls },
      gaps,
    };
  });
  return {
    schema: 'node-pg-defense/driver-coverage-cluster/v1',
    caveat: 'call_site_ratio_not_statistical_coverage',
    clusters,
    summary: {
      families: clusters.length,
      detected: clusters.filter((c) => c.detected).length,
      noRule: clusters.filter((c) => c.gaps.includes('no_rule')).map((c) => c.family),
      partial: clusters.filter((c) => c.gaps.includes('partial')).map((c) => c.family),
      notPresent: clusters.filter((c) => c.gaps.includes('not_present')).length,
    },
  };
}

const DEFAULT_FRESHNESS_LAYERS = Object.freeze([
  { name: 'nvd', ttlDays: 30 },
  { name: 'knvd', ttlDays: 30 },
  { name: 'vendor', ttlDays: 30 },
  { name: 'pqc_references', asOf: '2026-12-18', ttlDays: 180 },
]);
const DEFAULT_REVISIT_LADDER = Object.freeze([
  { rung: 'kev_24h', intervalDays: 1 },
  { rung: 'cve_7d', intervalDays: 7 },
  { rung: 'vendor_30d', intervalDays: 30 },
  { rung: 'pqc_standard_90d', intervalDays: 90 },
  { rung: 'references_180d', intervalDays: 180 },
]);
const DAY_MS = 86_400_000;

// AstroQ /freshness + /revisit/ladder shaped contract: layer ages, revisit rungs and comparable
// older/newer pairs. Stale/unavailable layers degrade confidence and forbid a clean summary;
// revisit candidates are excluded from the violation count and carry known/caveats per item.
function buildFreshnessRevisitLadder({ advisoryVintage = null, layers = null, ladder = null, nowMs = Date.now(), previousReport = null, revisit = null, ttlDays = {} } = {}) {
  const now = Number.isFinite(Number(nowMs)) ? Number(nowMs) : Date.now();
  const baseAsOf = advisoryVintage && typeof advisoryVintage.asOf === 'string' ? advisoryVintage.asOf : null;
  const baseStatus = advisoryVintage && typeof advisoryVintage.status === 'string' ? advisoryVintage.status : 'unconfirmed';
  const inputs =
    Array.isArray(layers) && layers.length
      ? layers
      : DEFAULT_FRESHNESS_LAYERS.map((l) => ({ ...l, asOf: l.asOf !== undefined ? l.asOf : baseAsOf }));
  const outLayers = inputs.map((raw) => {
    const name = typeof raw.name === 'string' ? raw.name : 'unknown';
    const ttl = Number.isFinite(raw.ttlDays) ? raw.ttlDays : Number.isFinite(ttlDays[name]) ? ttlDays[name] : 30;
    if (!raw.asOf) return { name, asOf: null, ageDays: null, ttlDays: ttl, status: 'unavailable' };
    const asOf = String(raw.asOf);
    const parsed = Date.parse(`${asOf}T00:00:00Z`);
    if (!Number.isFinite(parsed)) return { name, asOf, ageDays: null, ttlDays: ttl, status: 'inconsistent_field' };
    const ageDays = Math.floor((now - parsed) / DAY_MS);
    let status;
    if (parsed - now > DAY_MS) status = 'future';
    else if (ageDays > ttl) status = 'stale';
    else status = 'fresh';
    return { name, asOf, ageDays, ttlDays: ttl, status };
  });
  const ladderInputs = Array.isArray(ladder) && ladder.length ? ladder : DEFAULT_REVISIT_LADDER.map((l) => ({ ...l, lastRun: baseAsOf }));
  const outLadder = ladderInputs.map((raw) => {
    const rung = typeof raw.rung === 'string' ? raw.rung : 'unknown';
    const intervalDays = Number.isFinite(raw.intervalDays) ? raw.intervalDays : 30;
    const lastRun = typeof raw.lastRun === 'string' ? raw.lastRun : null;
    let nextDue = null;
    let overdue = false;
    if (lastRun) {
      const parsed = Date.parse(`${lastRun}T00:00:00Z`);
      if (Number.isFinite(parsed)) {
        const due = new Date(parsed + intervalDays * DAY_MS);
        nextDue = due.toISOString().slice(0, 10);
        overdue = now > parsed + intervalDays * DAY_MS;
      }
    }
    return { rung, intervalDays, lastRun, nextDue, overdue };
  });
  // Comparable pairs against an optional previous report's extent.
  const prevLayers = new Map();
  if (previousReport) {
    if (previousReport.freshnessRevisitLadder && Array.isArray(previousReport.freshnessRevisitLadder.layers)) {
      for (const l of previousReport.freshnessRevisitLadder.layers) prevLayers.set(l.name, l);
    } else if (previousReport.advisoryVintage) {
      prevLayers.set('nvd', { asOf: previousReport.advisoryVintage.asOf });
    }
  }
  const pairs = outLayers.map((layer) => {
    const before = prevLayers.get(layer.name) || null;
    if (!previousReport) return { before: null, after: layer.asOf, bothLoaded: false, status: 'no_coverage' };
    if (!before) return { before: null, after: layer.asOf, bothLoaded: false, status: 'one_side_empty' };
    if (!layer.asOf) return { before: before.asOf || null, after: null, bothLoaded: false, status: 'unavailable' };
    if (before.status === 'inconsistent_field' || layer.status === 'inconsistent_field') {
      return { before: before.asOf || null, after: layer.asOf, bothLoaded: true, status: 'inconsistent_field' };
    }
    return { before: before.asOf || null, after: layer.asOf, bothLoaded: true, status: 'comparable' };
  });
  const revInput = revisit && typeof revisit === 'object' ? revisit : previousReport && previousReport.revisit && typeof previousReport.revisit === 'object' ? previousReport.revisit : null;
  const candidates = [];
  let revealedCount = 0;
  if (revInput) {
    const revealed = Array.isArray(revInput.revealed) ? revInput.revealed : [];
    revealedCount = Number.isFinite(revInput.revealedCount) ? revInput.revealedCount : revealed.length;
    for (const r of revealed.slice(0, 50)) {
      candidates.push({
        known: Boolean(revInput.knownRules && revInput.knownRules.includes(`${r.control}`)),
        caveats: Array.isArray(r.caveats) ? r.caveats : ['excluded_from_violation_count'],
        status: r.status || 'truncated',
      });
    }
  }
  const revisitOut = {
    excluded: true,
    revealedCount,
    candidates,
    status: !revInput ? 'no_coverage' : candidates.length === 0 ? 'no_coverage' : 'truncated',
  };
  const degraded =
    outLayers.some((l) => ['stale', 'unavailable', 'future', 'unconfirmed', 'inconsistent_field'].includes(l.status)) ||
    (previousReport && pairs.some((p) => p.status !== 'comparable')) ||
    (revInput && candidates.length > 0 && revisitOut.status === 'truncated');
  const verdictConfidence = degraded ? 'degraded' : 'full';
  return {
    schema: 'node-pg-defense/freshness-revisit-ladder/v1',
    layers: outLayers,
    ladder: outLadder,
    pairs,
    revisit: revisitOut,
    verdictConfidence,
    cleanSummaryAllowed: !degraded,
    caveats: degraded ? ['layer_freshness_or_revisit_coverage_degraded'] : [],
  };
}

function diffContractVerdicts(beforeReport, afterReport) {
  const pick = (report) => {
    if (!report || typeof report !== 'object') return null;
    const rc = report.replacementChain;
    const cc = report.crossLayerConvergence;
    const mp = report.measuredVsPredicted;
    const na = report.neighbourDensityAnomaly;
    const sp = report.specificFirstPathway;
    const ue = report.unitConsensusEnvelope;
    const dc = report.driverCoverageCluster;
    const fr = report.freshnessRevisitLadder;
    return {
      replacementChain: rc && rc.summary ? rc.summary.mapped : null,
      crossLayerConvergence: cc && cc.summary ? { converged: cc.summary.converged, divergent: cc.summary.divergent } : null,
      measuredVsPredicted: mp && mp.summary ? mp.summary.claimAllowedCount : null,
      neighbourDensityAnomaly: na ? na.verdict : null,
      specificFirstPathway: sp && sp.summary ? sp.summary.ranked : null,
      unitConsensusEnvelope: ue && ue.summary ? { agreed: ue.summary.agreed, conflict: ue.summary.conflict, unverified: ue.summary.unverified } : null,
      driverCoverageCluster: dc && dc.summary ? dc.summary.noRule : null,
      freshnessRevisitLadder: fr ? fr.verdictConfidence : null,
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
  computeCoverageFingerprint,
  assessPqcFeasibility,
  computeEvidenceTruncation,
  diffDefenseReports,
  diffCboms,
  collectOperationalWarnings,
  buildReplacementChain,
  assessCrossLayerConvergence,
  compareMeasuredAndPredicted,
  scoreNeighbourDensity,
  buildSpecificFirstPathway,
  buildUnitConsensusEnvelope,
  buildDriverCoverageCluster,
  buildFreshnessRevisitLadder,
  SPECIFIC_FIRST_PATHWAYS,
  DRIVER_CLUSTERS,
  MEASURED_EVIDENCE_SOURCES,
  REPLACEMENT_CHAINS,
  ANOMALY_BASELINE,
  ANOMALY_THRESHOLD,
};
