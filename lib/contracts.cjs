'use strict';

// Offline verification contracts informed by BioQ (positive-control guarantee, layer-complete
// absence proof, triple cache fingerprint, pre-flight feasibility) and AstroQ (revisit generation
// diff, explicit truncation caps, health pre-expiry warning taxonomy).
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
};
