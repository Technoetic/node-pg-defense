'use strict';

// Structural evidence correlation, not verification of signatures, issuer, or security efficacy.
const SCHEMA = 'node-pg-defense/evidence-triangulation/v2';
const digest = (v) => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const asList = (v) => Array.isArray(v) ? v : [];
const controlId = (v) => {
  const s = typeof v === 'number' || typeof v === 'string' ? String(v) : '';
  return /^\d{1,2}$/.test(s) ? s.padStart(2, '0') : null;
};
function binding(v) {
  if (!v || !digest(v.scanSha256) || !digest(v.coverageSha256)) return null;
  if (v.contextSha256 != null && !digest(v.contextSha256)) return null;
  return { scanSha256: v.scanSha256, coverageSha256: v.coverageSha256, contextSha256: v.contextSha256 ?? null };
}
function sameBinding(a, b) {
  return a && b && a.scanSha256 === b.scanSha256 && a.coverageSha256 === b.coverageSha256 &&
    a.contextSha256 === b.contextSha256;
}
function observation(e, measured) {
  if (e.status === 'not_run' || e.status === 'skipped' || e.status === 'untested') return 'not_run';
  if (['unknown', 'inconclusive', 'unconfirmed', 'missing'].includes(e.status)) return 'unknown';
  const values = [];
  if (e.conclusion !== undefined) values.push(e.conclusion);
  if (e.passed !== undefined) values.push(e.passed === true ? 'pass' : e.passed === false ? 'fail' : 'unknown');
  if (e.value === 'pass' || e.value === 'fail' || e.value === 'unknown') values.push(e.value);
  if (measured && (e.source === 'dudect' || e.source === 'ct-verif')) {
    // Only explicit robust evidence is eligible for a positive CT conclusion. A non-robust
    // grade is not itself proof of a failure; an explicit independent fail can still be recorded.
    if (e.grade === 'robust') values.push('pass');
    else if (!values.includes('fail')) values.push('unknown');
  }
  if (!values.length || values.some(v => v !== 'pass' && v !== 'fail')) return 'unknown';
  return new Set(values).size === 1 ? values[0] : 'contradictory';
}
function summarizeGroup(claimId, sources) {
  const eligible = sources.filter(s => s.eligibility === 'eligible');
  const con = new Set(eligible.map(s => s.conclusion));
  const conflicts = [];
  let independentKinds = false;
  for (let i = 0; i < eligible.length; i++) {
    for (let j = i + 1; j < eligible.length; j++) {
      const a = eligible[i], b = eligible[j];
      if (a.conclusion !== b.conclusion) conflicts.push({ sourceA: a.source, sourceB: b.source,
        conclusionA: a.conclusion, conclusionB: b.conclusion });
      else if (a.sourceKind !== b.sourceKind && a.originSha256 !== b.originSha256 &&
          a.artifactSha256 !== b.artifactSha256) independentKinds = true;
    }
  }
  let agreement = 'unconfirmed';
  if (con.size > 1) agreement = 'conflict';
  else if (con.size === 1 && independentKinds) agreement = con.has('pass') ? 'agree_pass' : 'agree_fail';
  else if (con.size === 1) agreement = 'single_source';
  return { claimId, agreement, triangulated: agreement === 'agree_pass' || agreement === 'agree_fail', conflicts };
}
function buildEvidenceTriangulation({
  findings = [], measured = [], cbom = null, controls = [], externalEvidence = [], advisoryEvidence = [],
  subject = null,
} = {}) {
  const target = binding(subject);
  const titles = new Map();
  const byControl = new Map();
  for (const c of asList(controls)) {
    const id = controlId(c?.id);
    if (id) titles.set(id, typeof c.title === 'string' ? c.title : null);
  }
  function add(id, s) {
    if (!id) return;
    if (!byControl.has(id)) byControl.set(id, []);
    byControl.get(id).push(s);
  }
  // Internal findings and CBOM share the scan's provenance. They are distinct observations,
  // not independent confirmations of a single claim. A scan cannot establish runtime efficacy.
  function internal(id, scope, kind, value, conclusion, evidencePath = null) {
    add(id, { sourceKind: kind, source: kind + ':' + scope, confidence: kind === 'cbom' ? 'inventory' : 'heuristic',
      value, conclusion, evidencePath, claimId: 'control:' + id + ':' + scope,
      originSha256: target?.scanSha256 ?? null, artifactSha256: target?.scanSha256 ?? null,
      eligibility: target ? 'eligible' : 'unbound_subject' });
  }
  const staticCounts = new Map();
  for (const f of asList(findings)) {
    const id = controlId(f?.control);
    if (!id) continue;
    if (!staticCounts.has(id)) staticCounts.set(id, { count: 0, first: f });
    staticCounts.get(id).count++;
  }
  for (const [id, { count, first }] of staticCounts) {
    const line = Number.isSafeInteger(Number(first.line)) ? Number(first.line) : 0;
    internal(id, 'static-observation', 'static_scan', 'finding_observed:' + count, 'fail',
      typeof first.file === 'string' ? first.file.replace(/\\/g, '/') + ':' + line : null);
  }
  if (cbom && typeof cbom === 'object') {
    if (asList(cbom.tlsHybridGroupsObserved).length) {
      internal('39', 'cbom-hybrid-groups', 'cbom', 'hybrid_group_observed', 'pass');
    }
    if (asList(cbom.algorithmsObserved).includes('pgcrypto')) {
      internal('42', 'cbom-pgcrypto-observed', 'cbom', 'pgcrypto', 'fail');
    }
    const cm = cbom.countermeasures;
    if (cm && ['openssl', 'impl'].some(x => ['nttBlinding','crtBlinding','faultDetection'].every(k => cm[k] === x))) {
      internal('41', 'cbom-countermeasure-markers', 'cbom', 'markers_observed', 'pass');
    }
  }
  function fromReceipt(e, kind, measured = false) {
    const id = controlId(e?.control);
    if (!id) return;
    const conclusion = observation(e, measured);
    const claimId = typeof e.claimId === 'string' &&
      new RegExp('^control:' + id + ':[a-z0-9][a-z0-9-]{0,63}$').test(e.claimId) ? e.claimId : null;
    const b = binding(e.subject);
    let eligibility;
    if (conclusion === 'not_run' || conclusion === 'unknown' || conclusion === 'contradictory') eligibility = conclusion;
    else if (!target || !b || !target.contextSha256 || !b.contextSha256) eligibility = 'unbound_subject';
    else if (!sameBinding(target, b)) eligibility = 'subject_mismatch';
    else if (!claimId) eligibility = 'unbound_claim';
    else if (!digest(e.artifactSha256) || !digest(e.originSha256)) eligibility = 'unbound_artifact';
    else eligibility = 'eligible';
    // The caller supplies receipt identity; this builder never fetches or authenticates it.
    add(id, { sourceKind: kind, source: kind, confidence: 'declared', value: conclusion, conclusion,
      evidencePath: null, claimId, originSha256: digest(e.originSha256) ? e.originSha256 : null,
      artifactSha256: digest(e.artifactSha256) ? e.artifactSha256 : null, eligibility });
  }
  for (const e of asList(measured)) {
    const kind = ['acvp','wycheproof','runtime-probe','loopback-tls'].includes(e?.source) ? 'runtime_probe' : 'external_evidence';
    fromReceipt(e, kind, true);
  }
  for (const e of asList(externalEvidence)) fromReceipt(e, 'external_evidence');
  for (const e of asList(advisoryEvidence)) fromReceipt(e, 'advisory');
  const claims = [...new Set([...titles.keys(), ...byControl.keys()])].sort().map(id => {
    const sources = byControl.get(id) || [];
    const byClaim = new Map();
    for (const s of sources) {
      if (s.eligibility !== 'eligible') continue;
      if (!byClaim.has(s.claimId)) byClaim.set(s.claimId, []);
      byClaim.get(s.claimId).push(s);
    }
    const scopes = [...byClaim].sort(([a], [b]) => a.localeCompare(b)).map(([key, list]) => summarizeGroup(key, list));
    const conflicts = scopes.flatMap(s => s.conflicts);
    const agreement = !sources.length ? 'absent' : conflicts.length ? 'conflict'
      : !scopes.length ? 'unconfirmed' : scopes.length > 1 ? 'mixed_scope' : scopes[0].agreement;
    return { control: id, claim: titles.get(id) || 'control ' + id + ' review', sources, scopes,
      agreement, conflicts, triangulated: agreement === 'agree_pass' || agreement === 'agree_fail' };
  });
  return { schema: SCHEMA, subject: target, rule: 'same_subject_same_claim_distinct_declared_origins_not_a_security_verdict',
    claims, summary: {
      triangulated: claims.filter(c => c.triangulated).length,
      conflicted: claims.filter(c => c.agreement === 'conflict').length,
      singleSource: claims.filter(c => c.agreement === 'single_source').length,
      absent: claims.filter(c => c.agreement === 'absent').length,
      unconfirmed: claims.filter(c => c.agreement === 'unconfirmed').length,
      mixedScope: claims.filter(c => c.agreement === 'mixed_scope').length,
      excludedSources: claims.flatMap(c => c.sources).filter(s => s.eligibility !== 'eligible').length,
    } };
}
module.exports = { buildEvidenceTriangulation };
