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
const { FILE_LIST, READ_ONLY_SETTING, arePackagesHidden, isListBroken } = require('./internal-errors.cjs');
const { ACTIONS, standsIn } = require('./site-findings.cjs');
const { CANDIDATE_MESSAGE, HELD_BACK_MESSAGE, candidateWarnings, isNotice, kindOf } = require('./warning-kind.cjs');

// Two files of a small app: the value of a request goes through a helper of another file into ORDER BY.
const SQL_LIST_CANARY = [
  { path: 'package.json', text: '{"dependencies":{"pg":"8.22.0"}}' },
  { path: 'db.js', text: "const { Pool } = require('pg');\nconst pool = new Pool();\nexports.many = (text, values) => pool.query(text, values);\n" },
  { path: 'app.js', text: "const app = require('express')();\nconst { many } = require('./db');\napp.get('/', (req) => many(`SELECT id FROM t ORDER BY ${req.query.sort}`));\n" },
];

function runPositiveControlCanary({ analyzeSource, inspectJsSecurity, inspectPqcSecurity, inspectAdvisories, listSqlSites }) {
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
  if (listSqlSites) {
    let fired = false;
    try {
      fired = listSqlSites(SQL_LIST_CANARY).sites.some((s) => s.level === 'first' && s.file === 'app.js' && s.line === 3 && s.place === 'ORDER BY');
    } catch {
      // The check counts as not fired.
    }
    checks.push({ id: 'sql-list-10', control: '10', fired });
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

function assessAbsenceProof({ files = [], skipped = [], parseFailedFiles = 0, internalErrorPaths = [] } = {}) {
  const incompleteReasons = [];
  const hasSkipped = skipped.length > 0;
  const hasParseFailures = parseFailedFiles > 0;
  let hasUncheckedLockfile = false;
  let hasTsFiles = false;
  let jsFiles = 0;
  let sqlFiles = 0;
  let configFiles = 0;
  let lockFilesChecked = 0;
  const broken = new Set(internalErrorPaths);
  const brokenLayers = new Set();

  for (const f of files) {
    if (!f || typeof f.path !== 'string') continue;
    const lower = f.path.toLowerCase();
    const base = lower.split(/[\\/]/).pop();
    const limit = fileLimitation(f.path);
    if (broken.has(f.path)) {
      if (limit === 'typescript_token_fallback_only') brokenLayers.add('tsFallback');
      else if (/\.[cm]?jsx?$/i.test(lower)) brokenLayers.add('jsAst');
      else if (/\.(?:sql|prisma)$/i.test(lower)) brokenLayers.add('sql');
      else brokenLayers.add('config').add('advisories');
      continue;
    }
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
  if (brokenLayers.size) incompleteReasons.push('internal_error');
  // A known limit is named first, because the comparison of two reports checks it against the files.
  const layer = (name, value) => (brokenLayers.has(name) && !['partial', 'fallback_only'].includes(value) ? 'internal_error' : value);

  return {
    schema: 'node-pg-defense/absence-proof/v1',
    // Kept for readers of older reports. A scan of source text cannot prove that a hole is absent.
    absentEverywhereIsProven: false,
    noKnownGapInSelectedFiles: incompleteReasons.length === 0,
    note: 'noKnownGapInSelectedFiles covers only the files that the scan selected. It does not cover calls through helper functions, and it is no statement about the safety of the app.',
    incompleteReasons,
    caveats: hasTsFiles ? ['typescript_token_fallback_only'] : [],
    layers: {
      jsAst: layer('jsAst', jsFiles === 0 ? 'not_applicable' : hasParseFailures ? 'partial' : 'complete'),
      tsFallback: layer('tsFallback', hasTsFiles ? 'fallback_only' : 'not_applicable'),
      sql: layer('sql', sqlFiles > 0 ? 'complete' : 'not_applicable'),
      config: layer('config', configFiles > 0 ? 'complete' : 'not_applicable'),
      advisories: layer('advisories', hasUncheckedLockfile ? 'partial' : lockFilesChecked > 0 ? 'complete' : 'not_applicable'),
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

// isIncomplete: an internal error kept something from being read that could speak against the change.
function assessPqcFeasibility({ cbom, findings = [], isIncomplete = false } = {}) {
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
  // Versions say what a server could negotiate. Only a TLS setting that names a hybrid group shows that
  // the project asks for it, and a warning about TLS (control 36) says that the setting is not in effect.
  const hybridSetting = Array.isArray(c.tlsHybridGroupSettings) && c.tlsHybridGroupSettings.length > 0;
  const tlsWarning = findings.some((f) => f && f.control === '36');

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
    } else if (hybridSetting && !tlsWarning) {
      verdict = 'ready_now';
    } else {
      verdict = 'versions_support_it_but_tls_setting_not_confirmed';
      if (!hybridSetting) reasons.push('no_tls_setting_with_a_hybrid_group_was_seen');
      if (tlsWarning) reasons.push('tls_warning_open');
    }
  } else if (hasPgcrypto || pqcFindingCount > 0) {
    informationValue = 'medium';
    verdict = 'partial_upgrade_needed';
  }

  // Good news holds only when nothing is missing.
  if (isIncomplete && ['ready_now', 'versions_support_it_but_tls_setting_not_confirmed'].includes(verdict)) {
    verdict = 'unknown';
    reasons.push('an_internal_error_hid_a_part');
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
    if (!ev || !ev.file || !Number.isSafeInteger(ev.line) || ev.evidence === false) continue;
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
    ...(isNotice(f) ? { kind: 'notice' } : {}),
    ...(f.site === undefined ? {} : { source: 'sql_list' }),
  };
}

// The list of SQL-building places parses TypeScript, JSX and code that the other rules cannot read. For a
// warning of the list a file counts as read when the list of that report covers it.
function limitationFor(report, coverage) {
  const list = report.sqlSites;
  const names = (value) => (Array.isArray(value) ? value : []);
  return (file, row) => {
    const reason = coverage.limitation(file);
    if (row.source !== 'sql_list' || (reason && !['typescript_token_fallback_only', 'js_parse_incomplete'].includes(reason))) return reason;
    // A report of an older version has no list. Its other rules looked at the same code.
    if (!list) return reason;
    // The older reason says more where there is one: the file could not be parsed.
    if (list.finished !== true) return reason ?? 'sql_list:not_finished';
    if (names(list.files?.leftOutAsTests).includes(file)) return reason ?? 'sql_list:test_file';
    return names(list.files?.notAnalysed).some((p) => p?.file === file) ? (reason ?? 'sql_list:not_analysed') : null;
  };
}

// Pairs of two lists in the order of their lines. Of the longer list the nearest ones are taken.
function inPairs(a, b) {
  const [x, y] = [a, b].map((list) => [...list].sort((p, q) => p.line - q.line));
  const [short, long] = x.length < y.length ? [x, y] : [y, x];
  const away = (one, other) => Math.abs(one.line - other.line);
  let at = 0;
  let spare = long.length - short.length;
  return short.map((one) => {
    for (; spare > 0 && away(one, long[at + 1]) <= away(one, long[at]); spare--) at++;
    const other = long[at++];
    return short === x ? [one, other] : [other, one];
  });
}

// A warning about SQL text can be gone because its place is now one to check, or because a check was seen on the
// way. Then the later list has a place more at that level for the same value: sort and clean(sort) come from the
// same one. A place that was there before explains nothing, and one that is new explains one warning only. Whether it
// is the place of the warning or a new one in the same file, the two reports do not say.
function stillListed(beforeReport, afterReport, gone) {
  const [earlier, later] = [beforeReport, afterReport].map((report) => (Array.isArray(report.sqlSites?.sites) ? report.sqlSites.sites : []));
  const valueOf = ({ file, control, source, value }) => JSON.stringify([file, control, source ?? value]);
  const about = new Map(); // value -> its places in the earlier list whose warning is gone
  const add = (place, row) => {
    const value = valueOf(place);
    about.set(value, about.get(value) ?? []).get(value).push({ line: place.line, row });
  };
  for (const [row, { site, candidate }] of gone) if (!candidate && earlier[site]) add(earlier[site], row);
  // The places of a call that apply could edit. Where several such calls stand in one line, the report does not say
  // which place belongs to which. The warnings about them read the same, so that they take the places in turn.
  const edited = Map.groupBy(earlier.filter((s) => s?.automaticEdit), ({ runs }) => `${runs?.file}:${runs?.line}`);
  const calls = Map.groupBy(gone.filter(([, { candidate }]) => candidate), ([{ file, line }]) => `${file}:${line}`);
  for (const [line, rows] of calls) edited.get(line)?.forEach((place, i) => add(place, rows[i % rows.length][0]));
  // A place that apply can edit is a warning at every level.
  const quiet = [earlier, later].map((sites) => Map.groupBy(sites.filter((s) => s && !s.automaticEdit), valueOf));
  const levels = new Map();
  for (const [value, places] of about) {
    const fresh = ['check', 'low'].flatMap((level) => {
      const [old, all] = quiet.map((sites) => (sites.get(value) ?? []).filter((s) => s.level === level));
      const known = new Set(all.length > old.length ? inPairs(old, all).map(([, place]) => place) : all);
      return all.filter((place) => !known.has(place));
    });
    for (const [{ row }, { level }] of inPairs(places, fresh)) if (levels.get(row) !== 'check') levels.set(row, level);
  }
  return levels;
}

function reportedPlaces(report) {
  const findings = Array.isArray(report.findings) ? report.findings : [];
  return [...findings, ...candidateWarnings(report.candidates)].filter(
    (f) => f && typeof f === 'object' && !Array.isArray(f),
  );
}

const rulesetOf = (report) =>
  typeof report.scanFingerprint?.rulesetVersion === 'string' ? report.scanFingerprint.rulesetVersion : null;

// Warnings of the later report that the earlier one does not have. Two warnings are the same when file,
// control and text agree, so that a moved line is not new. The count does not depend on what the earlier
// scan could read: a warning that shows up because more was read is new to the reader as well.
// Another version of the tool can word a rule differently. Then a warning is also known when the earlier
// report has one that is left over in the same line under the same control. The controls of the list of
// SQL places count as one here: the list can put a line under another of them than the older rules did.
const LISTED = new Set(Object.values(ACTIONS).map((action) => action.control));

function countNewWarnings(before, after, sameRules) {
  const byText = ({ file, control, message }) => JSON.stringify([file, control, message]);
  const byLine = ({ file, control, line }) => JSON.stringify([file, LISTED.has(control) ? 'sql' : control, line]);
  let known = before.filter((f) => !isNotice(f)).map(normalizeFindingKey);
  let left = after.filter((f) => !isNotice(f)).map(normalizeFindingKey);
  for (const keyOf of sameRules ? [byText] : [byText, byLine]) {
    const rest = Map.groupBy(known, keyOf);
    left = left.filter((f) => !rest.get(keyOf(f))?.pop());
    known = [...rest.values()].flat();
  }
  const postQuantum = left.filter((f) => kindOf(f) === 'post_quantum').length;
  return { total: left.length - postQuantum, postQuantum };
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
  const origin = new Map(); // row of the comparison -> the finding that it was made from
  const safeFindings = (list) =>
    (Array.isArray(list) ? list : [])
      .filter((f) => f && typeof f === 'object' && !Array.isArray(f))
      .map((f) => {
        const row = normalizeFindingKey(f);
        origin.set(row, f);
        return row;
      });

  const beforeControls = new Set(safeControls(beforeReport.controls));
  const afterControls = new Set(safeControls(afterReport.controls));
  const failures = (report) => (Array.isArray(report.internalErrors) ? report.internalErrors : []);
  // An error can take the checklist of the earlier report. Then no control is new.
  const isChecklistLost = failures(beforeReport).some((e) => e?.part === 'controls');
  const addedControlIds = isChecklistLost ? [] : [...afterControls].filter((id) => !beforeControls.has(id)).sort();
  const addedSet = new Set(addedControlIds);

  const beforeCoverage = coverageForReport(beforeReport);
  const afterCoverage = coverageForReport(afterReport);
  const beforeLimit = limitationFor(beforeReport, beforeCoverage);
  const afterLimit = limitationFor(afterReport, afterCoverage);
  const broken = { before: failures(beforeReport).length, after: failures(afterReport).length };
  const has = (report, step) => failures(report).some((e) => e?.step === step);
  // After an internal error the older rules stand in for the list, and the list itself can have missed a check. When the
  // other report has no such error, a warning that only this one has comes and goes with the error.
  // The same goes for the warnings in SQL files that are shown because nobody knows whether the database is read-only.
  const standIn = (report, other) => {
    const noList = isListBroken(failures(report)) && !isListBroken(failures(other));
    const isSettingHidden = (r) => has(r, READ_ONLY_SETTING) || has(r, FILE_LIST);
    const noSetting = isSettingHidden(report) && !isSettingHidden(other);
    return (row) => {
      // An error in the older rules can keep them from seeing that the list has read this call.
      if (standsIn(row.message) && failures(report).some((e) => e?.step === 'rules' && e.file === row.file)) return 'sql_list:not_finished';
      if (noList && (row.source === 'sql_list' || standsIn(row.message))) return 'sql_list:not_finished';
      return noSetting && row.control === '31' && /\.(?:sql|prisma)$/i.test(row.file) ? 'read_only_setting:not_known' : null;
    };
  };
  const comesWithError = { before: standIn(beforeReport, afterReport), after: standIn(afterReport, beforeReport) };
  // Whether apply can edit a package decides under which text its places stand. When only one report knows that, a warning
  // with one of these texts is missing in the other for no other reason.
  const unsure = ['before', 'after'].filter((side) => arePackagesHidden(failures(side === 'before' ? beforeReport : afterReport)));
  const editable = new Set([beforeReport, afterReport].flatMap((report) => candidateWarnings(report.candidates)).map((f) => normalizeFindingKey(f).file));
  const withoutPackages = (row) =>
    unsure.length === 1 && ([CANDIDATE_MESSAGE, HELD_BACK_MESSAGE].includes(row.message) || (row.source === 'sql_list' && editable.has(row.file)));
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
      // A limitation of the scan is never the earlier or later form of a warning.
      const key = JSON.stringify([file, control, row.kind === 'notice']);
      if (!groups.has(key)) groups.set(key, { file, control, messages: new Map() });
      const { messages } = groups.get(key);
      if (!messages.has(message)) messages.set(message, { before: [], after: [] });
      messages.get(message)[side].push(row);
    }
  }
  const beforePlaces = reportedPlaces(beforeReport);
  const afterPlaces = reportedPlaces(afterReport);
  index(beforePlaces, 'before');
  index(afterPlaces, 'after');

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
      const removed = beforeControls.has(control) && !afterControls.has(control);
      for (const row of oldOnly) {
        const reason = removed ? 'control_not_evaluated' : afterLimit(file, row);
        if (reason) unassessed.push({ ...row, side: 'after', reason });
        else if (withoutPackages(row)) unassessed.push({ ...row, side: unsure[0], reason: 'packages:not_recognised' });
        else if (comesWithError.before(row)) unassessed.push({ ...row, side: 'before', reason: comesWithError.before(row) });
        else disappeared.push(row);
      }
    } else if (newOnly.length) {
      for (const row of newOnly) {
        const reason = beforeLimit(file, row);
        if (addedSet.has(control)) revealed.push(row);
        else if (reason) unassessed.push({ ...row, side: 'before', reason });
        else if (withoutPackages(row)) unassessed.push({ ...row, side: unsure[0], reason: 'packages:not_recognised' });
        else if (comesWithError.after(row)) unassessed.push({ ...row, side: 'after', reason: comesWithError.after(row) });
        else appeared.push(row);
      }
    }
  }

  const still = stillListed(beforeReport, afterReport, disappeared.map((row) => [row, origin.get(row)]));
  const rulesets = { before: rulesetOf(beforeReport), after: rulesetOf(afterReport) };
  const newWarnings = countNewWarnings(beforePlaces, afterPlaces, rulesets.before === rulesets.after);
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
    ...(broken.before || broken.after ? { internalErrors: broken } : {}),
    rulesets,
    newWarnings,
    summary,
    revealed,
    appeared,
    disappeared: disappeared.map((row) => (still.has(row) ? { ...row, stillListed: still.get(row) } : row)),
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
  // Cross-layer disagreement: a PostgreSQL setting that names a hybrid group next to an image without it.
  const serverSetting = (Array.isArray(cbom?.tlsHybridGroupSettings) ? cbom.tlsHybridGroupSettings : []).find(
    (s) => s.scope === 'postgresql',
  );
  if (serverSetting && readiness.postgresql18PlusReady === false) {
    divergences.push({
      control: '39',
      reason: 'config_claims_pqc_but_postgresql_image_below_18',
      detail: `${serverSetting.file}:${serverSetting.line} names a hybrid group for PostgreSQL, but a container file uses an image below PostgreSQL 18. The ssl_groups setting exists since version 18.`,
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

// k-NN distance from the scanned project's feature histogram to the built-in baseline profiles. Output
// states k, the threshold and the neighbours. The profiles were written by hand, not measured on real
// projects, so the distance carries no verdict: until v0.31 nearly every project was called an anomaly.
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
    aboveThreshold: score > th,
    verdict: 'baseline_not_validated',
    note: 'The baseline profiles were written by hand and never measured on real projects. The score is no finding.',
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
  { name: 'pqc_references', asOf: '2026-12-30', ttlDays: 180 },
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

// ---------------------------------------------------------------------------
// v0.27.0 contracts
// ---------------------------------------------------------------------------

// v0.28.0: subject- and claim-aware report contract.
const { buildEvidenceTriangulation } = require('./evidence-triangulation.cjs');

// BioQ /gtex_demography-shaped contract: cohort slices (directory, language/extension, driver
// family, source kind) with descriptive finding density and lift. Below minCohortSize a cohort is
// untested, never "clean"; lift is a descriptive ratio (no p-value or significance claim), and
// cohorts that lost files to skips/parse failures are listed separately as blind spots.
const COHORT_BIAS_DEFAULT_MIN_SIZE = 10;
const COHORT_BIAS_LIFT_THRESHOLD = 2;
function cohortLanguageOf(pathValue) {
  const base = String(pathValue).split(/[\\/]/).pop().toLowerCase();
  if (/^(?:dockerfile(?:\.[\w-]+)?|[\w-]+(?:\.[\w-]+)*\.dockerfile|(?:docker-)?compose(?:\.[\w-]+)*\.ya?ml)$/.test(base)) return 'dockerfile';
  const ext = (base.match(/\.([a-z0-9]+)$/) || [])[1] || '';
  if (['js', 'mjs', 'cjs', 'jsx'].includes(ext)) return 'js';
  if (['ts', 'tsx', 'mts', 'cts'].includes(ext)) return 'ts';
  if (ext === 'sql') return 'sql';
  if (ext === 'prisma') return 'prisma';
  if (['json', 'yaml', 'yml', 'toml', 'ini', 'conf', 'env', 'cfg'].includes(ext)) return 'config';
  return 'other';
}
function cohortDirOf(pathValue) {
  const parts = String(pathValue).replace(/\\/g, '/').split('/');
  const dirs = parts.slice(0, -1);
  return dirs.slice(0, 2).join('/') || '(root)';
}
function buildCohortBiasSlice({
  files = [],
  findings = [],
  controls = [],
  skipped = [],
  parseFailed = [],
  minCohortSize = COHORT_BIAS_DEFAULT_MIN_SIZE,
} = {}) {
  const minSize = Number.isInteger(minCohortSize) && minCohortSize > 0 ? minCohortSize : COHORT_BIAS_DEFAULT_MIN_SIZE;
  const fileList = (Array.isArray(files) ? files : []).filter((f) => f && typeof f.path === 'string');
  const totalFiles = fileList.length;
  const normPath = (p) => String(p || '').replace(/\\/g, '/');
  const findingList = (Array.isArray(findings) ? findings : []).filter((f) => f && typeof f.file === 'string');
  const skippedFiles = (Array.isArray(skipped) ? skipped : [])
    .map((s) => (typeof s === 'string' ? s : s && typeof s.file === 'string' ? s.file : null))
    .filter(Boolean)
    .map(normPath);
  const parseFailedFiles = (Array.isArray(parseFailed) ? parseFailed : [])
    .filter((s) => typeof s === 'string')
    .map(normPath);
  const skippedSet = new Set(skippedFiles);
  const parseFailedSet = new Set(parseFailedFiles);

  const fileControls = new Map();
  for (const f of findingList) {
    const key = normPath(f.file);
    if (!fileControls.has(key)) fileControls.set(key, new Set());
    if (f.control !== undefined && f.control !== null) fileControls.get(key).add(String(f.control).padStart(2, '0'));
  }
  const baselineByControl = new Map();
  for (const f of fileList) {
    for (const c of fileControls.get(normPath(f.path)) || []) {
      baselineByControl.set(c, (baselineByControl.get(c) || 0) + 1);
    }
  }
  // Driver families: reuse the embedded member table; a file joins every family whose member
  // module name it mentions.
  const driverFamilies = (DRIVER_CLUSTERS || []).map((c) => c.family);
  const cohortMap = new Map();
  const addToCohort = (kind, cohort, pathValue) => {
    const key = JSON.stringify([kind, cohort]);
    if (!cohortMap.has(key)) {
      cohortMap.set(key, { cohortKind: kind, cohort, files: new Set(), skipped: 0, parseFailed: 0 });
    }
    const entry = cohortMap.get(key);
    const p = normPath(pathValue);
    entry.files.add(p);
    if (skippedSet.has(p)) entry.skipped += 1;
    if (parseFailedSet.has(p)) entry.parseFailed += 1;
  };
  for (const f of fileList) {
    const p = normPath(f.path);
    addToCohort('directory', cohortDirOf(p), p);
    addToCohort('language', cohortLanguageOf(p), p);
    if (typeof f.text === 'string') {
      for (const family of driverFamilies) {
        const cluster = DRIVER_CLUSTERS.find((c) => c.family === family);
        if (!cluster) continue;
        if (cluster.members.some((m) => f.text.includes(m))) addToCohort('driver_family', family, p);
      }
    }
  }
  const cohorts = [];
  const bias = [];
  const blindSpotCohorts = [];
  for (const entry of [...cohortMap.values()].sort((a, b) => (a.cohortKind === b.cohortKind ? (a.cohort < b.cohort ? -1 : 1) : a.cohortKind < b.cohortKind ? -1 : 1))) {
    const paths = [...entry.files];
    const sampleCount = paths.length;
    let findingsCount = 0;
    const controlCounts = new Map();
    for (const p of paths) {
      const cs = fileControls.get(p);
      if (cs) {
        findingsCount += [...cs].length;
        for (const c of cs) controlCounts.set(c, (controlCounts.get(c) || 0) + 1);
      }
    }
    const tested = sampleCount >= minSize;
    const untestedReason = tested ? null : 'below_min_cohort_size';
    const biasedControls = [];
    if (tested) {
      for (const c of [...controlCounts.keys()].sort()) {
        const observedRate = Number((controlCounts.get(c) / sampleCount).toFixed(4));
        const baselineRate = totalFiles > 0 ? Number(((baselineByControl.get(c) || 0) / totalFiles).toFixed(4)) : 0;
        const lift = baselineRate > 0 ? Number((observedRate / baselineRate).toFixed(4)) : null;
        const biased = lift !== null && lift >= COHORT_BIAS_LIFT_THRESHOLD && observedRate > baselineRate;
        bias.push({ cohortKind: entry.cohortKind, cohort: entry.cohort, control: c, observedRate, baselineRate, lift, tested: true, biased });
        if (biased) biasedControls.push(c);
      }
    }
    const cohortRow = {
      cohortKind: entry.cohortKind,
      cohort: entry.cohort,
      sampleCount,
      findings: findingsCount,
      findingDensity: sampleCount > 0 ? Number((findingsCount / sampleCount).toFixed(4)) : 0,
      skipped: entry.skipped,
      parseFailed: entry.parseFailed,
      tested,
      untestedReason,
      biasedControls,
    };
    cohorts.push(cohortRow);
    if (entry.skipped + entry.parseFailed > 0 || (!tested && findingsCount > 0)) {
      blindSpotCohorts.push({
        cohortKind: entry.cohortKind,
        cohort: entry.cohort,
        skipped: entry.skipped,
        parseFailed: entry.parseFailed,
        untestedReason,
        reason: entry.skipped + entry.parseFailed > 0 ? 'files_unexamined' : 'below_min_cohort_size_with_findings',
      });
    }
  }
  const biasCount = bias.filter((b) => b.biased).length;
  return {
    schema: 'node-pg-defense/cohort-bias-slice/v1',
    caveat: 'descriptive_only_no_significance_claim',
    minCohortSize: minSize,
    liftThreshold: COHORT_BIAS_LIFT_THRESHOLD,
    cohorts,
    bias,
    blindSpotCohorts,
    summary: {
      testedCohorts: cohorts.filter((c) => c.tested).length,
      untestedCohorts: cohorts.filter((c) => !c.tested).length,
      biasedCount: biasCount,
      blindSpotCohorts: blindSpotCohorts.length,
    },
  };
}

// AstroQ /periodogram-shaped contract: a small built-in Lomb-Scargle/DFT over an explicitly supplied
// offline timing series. It never measures and NEVER claims a physical side-channel proof:
// confident is always false and the verdict only says a statistical periodic signal was observed
// under a white-noise FAP approximation. It does not change any control status and is not
// measured evidence for measuredVsPredicted.
const TIMING_DISCLAIMER = 'statistical timing signal; not a physical side-channel proof or a compliance/suitability judgment';
const TIMING_MAX_POINTS = 4096;
const TIMING_MAX_FREQUENCIES = 512;
function timingAliasOf(periodSec) {
  const abs = Math.abs(periodSec);
  if (Math.abs(abs - 86400) / 86400 <= 0.02 || Math.abs(abs - 86164.0905) / 86164.0905 <= 0.02) return 'alias_1d';
  if (Math.abs(abs - 31557600) / 31557600 <= 0.02) return 'alias_1yr';
  return null;
}
function buildPeriodicTimingSignal({ series = [], maxPoints = TIMING_MAX_POINTS, maxFrequencies = TIMING_MAX_FREQUENCIES } = {}) {
  const capPoints = Number.isInteger(maxPoints) && maxPoints > 0 ? Math.min(maxPoints, TIMING_MAX_POINTS) : TIMING_MAX_POINTS;
  const capFreq = Number.isInteger(maxFrequencies) && maxFrequencies > 0 ? Math.min(maxFrequencies, TIMING_MAX_FREQUENCIES) : TIMING_MAX_FREQUENCIES;
  const list = Array.isArray(series) ? series : [];
  const flagsSet = new Set();
  const outSeries = [];
  const allPeaks = [];
  for (const raw of list) {
    const id = raw && raw.id !== undefined && raw.id !== null ? String(raw.id) : `series-${outSeries.length}`;
    const timestamps = raw && Array.isArray(raw.timestampsMs) ? raw.timestampsMs : [];
    const durations = raw && Array.isArray(raw.durationsMs) ? raw.durationsMs : [];
    const n0 = Math.min(timestamps.length, durations.length);
    let points = [];
    for (let i = 0; i < n0; i++) {
      const t = Number(timestamps[i]);
      const d = Number(durations[i]);
      if (Number.isFinite(t) && Number.isFinite(d)) points.push([t, d]);
    }
    points.sort((a, b) => a[0] - b[0]);
    const seriesFlags = new Set();
    let truncated = false;
    if (points.length > capPoints) {
      points = points.slice(0, capPoints);
      truncated = true;
      seriesFlags.add('truncated');
      flagsSet.add('truncated');
    }
    if (points.length < 8) {
      seriesFlags.add('insufficient_points');
      flagsSet.add('insufficient_points');
      outSeries.push({ id, points: points.length, truncated, flags: [...seriesFlags].sort(), best: null, peaks: [] });
      continue;
    }
    const t0 = points[0][0];
    const secs = points.map((p) => (p[0] - t0) / 1000);
    const xs = points.map((p) => p[1]);
    const mean = xs.reduce((a, b) => a + b, 0) / xs.length;
    const centered = xs.map((x) => x - mean);
    const varSum = centered.reduce((a, b) => a + b * b, 0);
    const diffs = [];
    for (let i = 1; i < secs.length; i++) {
      const d = secs[i] - secs[i - 1];
      if (d > 0) diffs.push(d);
    }
    diffs.sort((a, b) => a - b);
    const medDt = diffs.length ? diffs[Math.floor(diffs.length / 2)] : 0;
    const span = secs[secs.length - 1] - secs[0];
    if (varSum <= 0 || !(span > 0) || !(medDt > 0)) {
      seriesFlags.add('insufficient_signal');
      outSeries.push({ id, points: points.length, truncated, flags: [...seriesFlags].sort(), best: null, peaks: [] });
      continue;
    }
    const nyquist = 0.5 / medDt;
    const minFreq = 1 / span;
    const freqs = [];
    if (nyquist <= minFreq) freqs.push(nyquist);
    else if (capFreq === 1) freqs.push(minFreq);
    else for (let k = 0; k < capFreq; k++) freqs.push(minFreq + ((nyquist - minFreq) * k) / (capFreq - 1));
    const half = Math.floor(xs.length / 2);
    const m1 = centered.slice(0, half).reduce((a, b) => a + b, 0) / Math.max(1, half);
    const m2 = centered.slice(half).reduce((a, b) => a + b, 0) / Math.max(1, xs.length - half);
    const sd = Math.sqrt(varSum / xs.length);
    if (Math.abs(m2 - m1) > 0.5 * sd) seriesFlags.add('nonstationary');
    const peaks = [];
    for (const f of freqs) {
      let re = 0;
      let im = 0;
      for (let j = 0; j < centered.length; j++) {
        const ang = 2 * Math.PI * f * secs[j];
        re += centered[j] * Math.cos(ang);
        im += centered[j] * Math.sin(ang);
      }
      const power = (re * re + im * im) / (centered.length * varSum);
      const periodSec = f > 0 ? 1 / f : null;
      const periodMs = periodSec !== null ? Number((periodSec * 1000).toFixed(4)) : null;
      const fapApprox = Number(Math.min(1, freqs.length * Math.exp((-centered.length * power) / 2)).toFixed(6));
      const aliasOf = periodSec !== null ? timingAliasOf(periodSec) : null;
      peaks.push({
        seriesId: id,
        periodMs,
        frequencyHz: Number(f.toFixed(8)),
        power: Number(power.toFixed(6)),
        fapApprox,
        aliasOf,
      });
    }
    peaks.sort((a, b) => b.power - a.power || a.frequencyHz - b.frequencyHz);
    const top = peaks.slice(0, 5);
    const best = top[0] || null;
    if (best && best.aliasOf) {
      seriesFlags.add(best.aliasOf);
      flagsSet.add(best.aliasOf);
    }
    for (const f of seriesFlags) flagsSet.add(f);
    outSeries.push({ id, points: points.length, truncated, flags: [...seriesFlags].sort(), best, peaks: top });
    allPeaks.push(...top);
  }
  allPeaks.sort((a, b) => b.power - a.power || a.frequencyHz - b.frequencyHz || (a.seriesId < b.seriesId ? -1 : 1));
  const peaks = allPeaks.slice(0, 5);
  const best = peaks[0] || null;
  const computed = outSeries.some((s) => s.best !== null);
  let verdict;
  if (!computed) verdict = 'insufficient_signal';
  else if (best && best.fapApprox <= 0.01) verdict = 'periodic_signal';
  else if (best && best.fapApprox <= 0.1) verdict = 'candidate_signal';
  else verdict = 'no_signal';
  const flagOrder = ['alias_1d', 'alias_1yr', 'insufficient_points', 'truncated', 'nonstationary'];
  return {
    schema: 'node-pg-defense/periodic-timing-signal/v1',
    series: outSeries,
    best,
    peaks,
    noiseModel: 'white_noise_assumed',
    confident: false,
    confidenceBasis: 'white_noise_fap_only',
    flags: flagOrder.filter((f) => flagsSet.has(f)),
    verdict,
    disclaimer: TIMING_DISCLAIMER,
  };
}

// BioQ /codon/health + AstroQ /health-shaped contract: liveness and readiness are separate.
// readiness.ok only says a status report was produced (not a security pass); a serving process
// can still have gate.state degraded. A failed positive control or scan integrity check closes
// the gate (fail_closed) so no clean summary is printed.
function buildSurfaceHealthGate({
  positiveControl = null,
  coverageFingerprint = null,
  scanFingerprint = null,
  advisoryVintage = null,
  operationalWarnings = [],
  evidenceTruncation = null,
  pqcFeasibility = null,
  runtimeProbe = null,
  surfaceMarkers = {},
  hasInternalError = false,
} = {}) {
  const warnings = [];
  const addWarning = (code) => {
    if (code && !warnings.includes(code)) warnings.push(code);
  };
  for (const w of Array.isArray(operationalWarnings) ? operationalWarnings : []) addWarning(String(w));
  const failed = [];
  const scannerReasons = [];
  const probeReasons = [];
  let failClosed = false;
  let degraded = false;
  if (positiveControl && positiveControl.passed === false) {
    failClosed = true;
    failed.push('positive_control_failed');
    addWarning('positive_control_failed');
    scannerReasons.push('positive_control_failed');
  }
  const scanHasIntegrity =
    scanFingerprint && typeof scanFingerprint.sha256 === 'string' && /^[0-9a-f]{64}$/i.test(scanFingerprint.sha256);
  if (scanFingerprint && !scanHasIntegrity) {
    failClosed = true;
    failed.push('scan_integrity_failed');
    addWarning('scan_integrity_failed');
    scannerReasons.push('scan_integrity_failed');
  }
  if (coverageFingerprint && coverageFingerprint.complete === false) {
    degraded = true;
    addWarning('scan_coverage_incomplete');
    scannerReasons.push('scan_coverage_incomplete');
  }
  if (hasInternalError) {
    degraded = true;
    addWarning('internal_error');
    scannerReasons.push('internal_error');
  }
  if (advisoryVintage && advisoryVintage.status && advisoryVintage.status !== 'fresh') {
    degraded = true;
    const code =
      advisoryVintage.status === 'stale'
        ? 'advisory_baseline_stale'
        : advisoryVintage.status === 'future'
          ? 'advisory_baseline_in_future'
          : 'advisory_baseline_unconfirmed';
    addWarning(code);
    scannerReasons.push(code);
  }
  if (evidenceTruncation && evidenceTruncation.truncated === true) {
    degraded = true;
    addWarning('evidence_truncated');
    scannerReasons.push('evidence_truncated');
  }
  const probeRelevant = runtimeProbe !== null || pqcFeasibility !== null;
  if (pqcFeasibility && typeof pqcFeasibility === 'object' && pqcFeasibility.verdict === 'blocked_by_runtime') {
    degraded = true;
    addWarning('pqc_runtime_blocked');
    probeReasons.push('pqc_runtime_blocked');
  }
  if (runtimeProbe && typeof runtimeProbe === 'object') {
    const st = String(runtimeProbe.status || '');
    if (st === 'unsupported-runtime') {
      degraded = true;
      addWarning('pqc_native_unavailable');
      probeReasons.push('pqc_native_unavailable');
    } else if (st === 'not-run' || st === '') {
      degraded = true;
      addWarning('runtime_probe_not_run');
      probeReasons.push('runtime_probe_not_run');
    } else if (st === 'fail' || st === 'failed') {
      degraded = true;
      addWarning('runtime_probe_failed');
      probeReasons.push('runtime_probe_failed');
    }
  }
  const configured = surfaceMarkers && typeof surfaceMarkers === 'object' ? surfaceMarkers : {};
  const surfaceState = (surface) => {
    if (surface === 'probe' && !probeRelevant) return 'not_configured';
    if (surface === 'proxy' && !configured.proxy) return 'not_configured';
    if (surface === 'auth' && !configured.auth) return 'not_configured';
    if (failClosed) return 'fail_closed';
    if (degraded) return 'degraded';
    return 'ready';
  };
  const surfaces = [
    {
      surface: 'scanner',
      state: surfaceState('scanner'),
      reasons: scannerReasons.length ? scannerReasons : surfaceState('scanner') === 'not_configured' ? ['no_scan_fingerprint'] : [],
    },
    {
      surface: 'probe',
      state: surfaceState('probe'),
      reasons: probeReasons.length ? probeReasons : probeRelevant ? [] : ['no_runtime_probe_input'],
    },
    {
      surface: 'proxy',
      state: surfaceState('proxy'),
      reasons: configured.proxy ? [] : ['no_proxy_config_observed'],
    },
    {
      surface: 'auth',
      state: surfaceState('auth'),
      reasons: configured.auth ? [] : ['no_auth_config_observed'],
    },
  ];
  const pending = !positiveControl && !coverageFingerprint && !scanFingerprint && !advisoryVintage && !evidenceTruncation;
  const readinessState = failClosed ? 'fail_closed' : degraded || pending ? 'degraded' : 'ready';
  const gateState = failClosed ? 'failed' : pending ? 'pending' : degraded ? 'degraded' : 'no_tool_problem';
  return {
    schema: 'node-pg-defense/surface-health-gate/v1',
    liveness: 'serving',
    readiness: { state: readinessState, ok: !failClosed && !pending },
    // The gate is about this tool: did its self-test, its input inventory and its baseline work. Nothing
    // here says that the scanned app passed anything, so `passed` stays false.
    gate: { state: gateState, passed: false, failed },
    surfaces,
    warnings,
    confidence: readinessState === 'ready' ? 'normal' : 'degraded',
    note: 'This block describes the tool, not the scanned app. no_tool_problem means that the self-test, the file inventory and the version baseline had no fault; it is no security result.',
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
    const et = report.evidenceTriangulation;
    const cb = report.cohortBiasSlice;
    const pt = report.periodicTimingSignal;
    const sh = report.surfaceHealthGate;
    return {
      replacementChain: rc && rc.summary ? rc.summary.mapped : null,
      crossLayerConvergence: cc && cc.summary ? { converged: cc.summary.converged, divergent: cc.summary.divergent } : null,
      measuredVsPredicted: mp && mp.summary ? mp.summary.claimAllowedCount : null,
      neighbourDensityAnomaly: na ? na.verdict : null,
      specificFirstPathway: sp && sp.summary ? sp.summary.ranked : null,
      unitConsensusEnvelope: ue && ue.summary ? { agreed: ue.summary.agreed, conflict: ue.summary.conflict, unverified: ue.summary.unverified } : null,
      driverCoverageCluster: dc && dc.summary ? dc.summary.noRule : null,
      freshnessRevisitLadder: fr ? fr.verdictConfidence : null,
      evidenceTriangulation: et && et.summary ? {
        schema: et.schema || null, triangulated: et.summary.triangulated, conflicted: et.summary.conflicted,
        absent: et.summary.absent, unconfirmed: et.summary.unconfirmed ?? null,
        mixedScope: et.summary.mixedScope ?? null, excludedSources: et.summary.excludedSources ?? null,
      } : null,
      cohortBiasSlice: cb && cb.summary ? { biasedCount: cb.summary.biasedCount, untestedCohorts: cb.summary.untestedCohorts } : null,
      periodicTimingSignal: pt ? { verdict: pt.verdict, confident: pt.confident } : null,
      surfaceHealthGate: sh ? { readiness: sh.readiness ? sh.readiness.state : null, gate: sh.gate ? sh.gate.state : null } : null,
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
    // A new evidence contract is a method change, not a security improvement/regression.
    evidenceTriangulationComparable: before.evidenceTriangulation && after.evidenceTriangulation
      ? before.evidenceTriangulation.schema !== null && before.evidenceTriangulation.schema === after.evidenceTriangulation.schema
      : null,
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

// ---------------------------------------------------------------------------
// v0.33.0 opt-in offline reliability & sequential e-value contracts
// ---------------------------------------------------------------------------

// Exact synthetic-corpus SQLi recall/FP counts recorded in docs/measurements.md (2026-12-26, 120 cases).
const MEASURED_CORPUS_BASELINE = Object.freeze({
  corpusDate: '2026-12-26',
  totalCases: 120,
  vulnerableCases: 60,
  vulnerableDetected: 36,
  safeCases: 60,
  safeWarned: 22,
  jsVulnerable: { total: 35, detected: 29 },
  tsVulnerable: { total: 25, detected: 7 },
  helperWrappedApp: { total: 16, directHit: 1 },
  byDriver: Object.freeze({
    pg: Object.freeze({ pairs: 32, detected: 21, falsePositives: 17 }),
    knex: Object.freeze({ pairs: 5, detected: 3, falsePositives: 2 }),
    sequelize: Object.freeze({ pairs: 4, detected: 2, falsePositives: 1 }),
    'pg-promise': Object.freeze({ pairs: 4, detected: 1, falsePositives: 0 }),
    prisma: Object.freeze({ pairs: 4, detected: 1, falsePositives: 1 }),
    typeorm: Object.freeze({ pairs: 3, detected: 0, falsePositives: 0 }),
    postgres: Object.freeze({ pairs: 3, detected: 3, falsePositives: 1 }),
    'drizzle-orm': Object.freeze({ pairs: 3, detected: 3, falsePositives: 0 }),
    kysely: Object.freeze({ pairs: 2, detected: 2, falsePositives: 0 }),
  }),
});

// BioQ /abag_reliability-shaped offline reliability contract grounded in docs/measurements.md.
// Reports expected static SQL-injection coverage quality for a project profile without claiming safety.
function assessMeasuredDetectionReliability({
  drivers = [],
  hasTypeScript = false,
  hasQueryWrappers = false,
} = {}) {
  const canonicalDriver = (raw) => {
    const lower = raw.trim().toLowerCase();
    if (lower === 'drizzle') return 'drizzle-orm';
    if (lower === 'postgres.js') return 'postgres';
    return lower;
  };
  const normalized = Array.isArray(drivers)
    ? [...new Set(drivers.filter((d) => typeof d === 'string' && d.trim()).map(canonicalDriver))].sort()
    : [];
  const filtersApplied = [];
  const reasons = [];
  const driverStats = [];
  let sumPairs = 0;
  let sumDetected = 0;
  let sumFp = 0;
  let unmeasuredCount = 0;

  for (const key of normalized) {
    if (Object.hasOwn(MEASURED_CORPUS_BASELINE.byDriver, key)) {
      const m = MEASURED_CORPUS_BASELINE.byDriver[key];
      sumPairs += m.pairs;
      sumDetected += m.detected;
      sumFp += m.falsePositives;
      driverStats.push({
        driver: key,
        measuredPairs: m.pairs,
        detected: m.detected,
        falsePositives: m.falsePositives,
        recall: Number((m.detected / m.pairs).toFixed(4)),
      });
    } else {
      unmeasuredCount++;
      driverStats.push({ driver: key, measuredPairs: 0, detected: null, falsePositives: null, recall: null });
    }
  }

  if (unmeasuredCount > 0) {
    filtersApplied.push('driver_outside_measured_corpus');
    reasons.push('one_or_more_drivers_absent_from_120_case_corpus');
  }
  if (hasTypeScript) {
    filtersApplied.push('typescript_sql_not_followed');
    reasons.push('typescript_vulnerable_recall_measured_at_7_of_25');
  }
  if (hasQueryWrappers) {
    filtersApplied.push('helper_wrapper_untracked');
    reasons.push('helper_wrapped_app_recall_measured_at_1_of_16');
  }
  if (sumPairs === 0) {
    filtersApplied.push('no_measured_driver_specified');
  }

  const measuredCorpusRecall = sumPairs > 0 ? Number((sumDetected / sumPairs).toFixed(4)) : null;
  const measuredFalsePositiveRate = sumPairs > 0 ? Number((sumFp / sumPairs).toFixed(4)) : null;

  let verdict = 'low';
  if (!hasQueryWrappers && !hasTypeScript && unmeasuredCount === 0 && measuredCorpusRecall !== null) {
    if (measuredCorpusRecall >= 0.75) verdict = 'high';
    else if (measuredCorpusRecall >= 0.5) verdict = 'moderate';
  } else if (!hasQueryWrappers && measuredCorpusRecall !== null && measuredCorpusRecall >= 0.6 && unmeasuredCount === 0) {
    verdict = 'moderate';
  }

  return {
    schema: 'node-pg-defense/detection-reliability/v1',
    corpusDate: MEASURED_CORPUS_BASELINE.corpusDate,
    verdict,
    measuredCorpusRecall,
    measuredFalsePositiveRate,
    filtersApplied,
    reasons,
    driverStats,
    note: 'Calibrated from the 120-case synthetic corpus and 16-injection helper-wrapped app in docs/measurements.md. High reliability reflects static SQL pattern recall on direct calls only and never proves application safety.',
  };
}

// AstroQ arXiv:2607.28918 anytime-valid sequential e-value combination for repeated CI timing / side-channel runs.
// Defaults to weighted average (valid under arbitrary dependence across overlapping CI hardware/releases);
// product mode requires explicit caller declaration `independent: true`.
function combineSequentialEValues(
  eValues,
  { alpha = 0.05, mode = 'average', weights = null, independent = false } = {},
) {
  if (!Array.isArray(eValues) || eValues.length === 0) {
    const err = new Error('eValues must be a non-empty array of non-negative finite numbers');
    err.code = 'INVALID_EVALUE_INPUT';
    throw err;
  }
  if (typeof alpha !== 'number' || !Number.isFinite(alpha) || alpha <= 0 || alpha >= 1) {
    const err = new Error('alpha must be a finite number strictly between 0 and 1');
    err.code = 'INVALID_EVALUE_INPUT';
    throw err;
  }
  if (mode !== 'average' && mode !== 'product') {
    const err = new Error('mode must be "average" or "product"');
    err.code = 'INVALID_EVALUE_INPUT';
    throw err;
  }
  if (mode === 'product' && independent !== true) {
    const err = new Error('product mode requires explicit independent: true declaration');
    err.code = 'INVALID_EVALUE_INPUT';
    throw err;
  }
  const clean = eValues.map((v) => {
    if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) {
      const err = new Error('every e-value must be a non-negative finite number');
      err.code = 'INVALID_EVALUE_INPUT';
      throw err;
    }
    return v;
  });

  const threshold = 1 / alpha;
  let combined;
  let logCombined = null;
  let overflowed = false;
  let rejectNull = false;
  let conservativeEquivPValue = 1;

  if (mode === 'average') {
    let w;
    if (weights === null) {
      w = clean.map(() => 1 / clean.length);
    } else {
      if (!Array.isArray(weights) || weights.length !== clean.length) {
        const err = new Error('weights must match eValues.length');
        err.code = 'INVALID_EVALUE_INPUT';
        throw err;
      }
      let sumW = 0;
      for (const item of weights) {
        if (typeof item !== 'number' || !Number.isFinite(item) || item < 0) {
          const err = new Error('weights must be non-negative finite numbers');
          err.code = 'INVALID_EVALUE_INPUT';
          throw err;
        }
        sumW += item;
      }
      if (Math.abs(sumW - 1) > 1e-6) {
        const err = new Error('weights must sum to 1');
        err.code = 'INVALID_EVALUE_INPUT';
        throw err;
      }
      w = weights;
    }
    combined = clean.reduce((acc, v, i) => acc + v * w[i], 0);
    if (!Number.isFinite(combined)) {
      overflowed = true;
      rejectNull = true;
      conservativeEquivPValue = 0;
      combined = null;
    } else {
      logCombined = combined > 0 ? Number(Math.log(combined).toFixed(6)) : null;
      rejectNull = combined >= threshold;
      conservativeEquivPValue = combined > 0 ? Math.min(1, 1 / combined) : 1;
      combined = Number(combined.toFixed(6));
    }
  } else {
    // Log-space multiplication prevents IEEE-754 Infinity * 0 -> NaN and non-JSON Infinity.
    if (clean.some((v) => v === 0)) {
      combined = 0;
      logCombined = null;
      rejectNull = false;
      conservativeEquivPValue = 1;
    } else {
      const logSum = clean.reduce((acc, v) => acc + Math.log(v), 0);
      logCombined = Number(logSum.toFixed(6));
      rejectNull = logSum >= Math.log(threshold);
      const raw = Math.exp(logSum);
      if (Number.isFinite(raw)) {
        combined = Number(raw.toFixed(6));
        conservativeEquivPValue = Math.min(1, 1 / raw);
      } else {
        overflowed = true;
        combined = null;
        conservativeEquivPValue = 0;
      }
    }
  }

  return {
    schema: 'node-pg-defense/sequential-evalue/v1',
    mode,
    count: clean.length,
    alpha,
    threshold: Number(threshold.toFixed(6)),
    combinedEValue: combined,
    logCombinedEValue: logCombined,
    overflowed,
    rejectNull,
    conservativeEquivPValue: Number(conservativeEquivPValue.toFixed(6)),
    validUnderArbitraryDependence: mode === 'average',
    anytimeValidUnderOptionalStopping: mode === 'product',
    note: 'E-value merger for repeated CI side-channel/timing checks. Average mode is valid for fixed-horizon batches under arbitrary cross-run dependence; product mode provides anytime-valid sequential stopping when runs are independent or conditionally valid.',
  };
}

// ---------------------------------------------------------------------------
// v0.35.0 BioQ / AstroQ epistemic contracts & docs/measurements.md v0.34 sync
// ---------------------------------------------------------------------------

// Exact v0.34.0 / v0.34.1 measurement figures recorded in docs/measurements.md (2026-12-26/27).
// Kept alongside legacy MEASURED_CORPUS_BASELINE (v0.33.0) so existing contracts remain comparable.
const MEASURED_CORPUS_V034 = Object.freeze({
  version: '0.34.1',
  measuredDate: '2026-12-27',
  unseen120: Object.freeze({
    totalCases: 120,
    vulnerableCases: 60,
    vulnerableDetected: 58,
    safeCases: 60,
    safeWarned: 1,
    safeCheckOnly: 6,
    jsVulnerable: Object.freeze({ total: 35, detected: 34 }),
    tsVulnerable: Object.freeze({ total: 25, detected: 24 }),
    publishedInRepo: true,
    byDriver: Object.freeze({
      pg: Object.freeze({ pairs: 32, detected: 31, falsePositives: 1 }),
      knex: Object.freeze({ pairs: 5, detected: 4, falsePositives: 0 }),
      sequelize: Object.freeze({ pairs: 4, detected: 4, falsePositives: 0 }),
      'pg-promise': Object.freeze({ pairs: 4, detected: 4, falsePositives: 0 }),
      prisma: Object.freeze({ pairs: 4, detected: 4, falsePositives: 0 }),
      typeorm: Object.freeze({ pairs: 3, detected: 3, falsePositives: 0 }),
      postgres: Object.freeze({ pairs: 3, detected: 3, falsePositives: 0 }),
      'drizzle-orm': Object.freeze({ pairs: 3, detected: 3, falsePositives: 0 }),
      kysely: Object.freeze({ pairs: 2, detected: 2, falsePositives: 0 }),
    }),
  }),
  largeApp: Object.freeze({
    sourceFiles: 1269,
    stack: 'TypeScript+Prisma',
    injectedVulnerable: 24,
    safeControls: 12,
    firstLookDetected: 18,
    checkDetected: 5,
    missed: 1,
    safeFirstLookWarned: 2,
    safeFiltered: 3,
    safeQuiet: 7,
  }),
  publicCves: Object.freeze({
    total: 10,
    firstLookDetected: 2,
    checkDetected: 7,
    refusedBeforeFix: 1,
  }),
  devTrainingApp: Object.freeze({
    files: 18,
    injected: 16,
    detected: 16,
    syntheticTrainingDetected: 54,
    syntheticTrainingSafeWarned: 0,
  }),
});

// BioQ /potency_model (random / scaffold / time 3-axis generalization) + /discovery_readiness
// (independent root causes vs derived submission count) grounded in MEASURED_CORPUS_V034.
function assessThreeAxisReliability({
  drivers = [],
  hasTypeScript = false,
  hasQueryWrappers = false,
  independentRootCauses = null,
  derivedSubmissions = null,
  splitMetrics = null,
} = {}) {
  const canonicalDriver = (raw) => {
    const lower = raw.trim().toLowerCase();
    if (lower === 'drizzle') return 'drizzle-orm';
    if (lower === 'postgres.js') return 'postgres';
    return lower;
  };
  const normalized = Array.isArray(drivers)
    ? [...new Set(drivers.filter((d) => typeof d === 'string' && d.trim()).map(canonicalDriver))].sort()
    : [];

  let sumPairs = 0;
  let sumDetected = 0;
  let sumFp = 0;
  let unmeasuredDrivers = [];
  for (const key of normalized) {
    if (Object.hasOwn(MEASURED_CORPUS_V034.unseen120.byDriver, key)) {
      const m = MEASURED_CORPUS_V034.unseen120.byDriver[key];
      sumPairs += m.pairs;
      sumDetected += m.detected;
      sumFp += m.falsePositives;
    } else {
      unmeasuredDrivers.push(key);
    }
  }
  const defaultRandomRecall = sumPairs > 0
    ? Number((sumDetected / sumPairs).toFixed(4))
    : Number((MEASURED_CORPUS_V034.unseen120.vulnerableDetected / MEASURED_CORPUS_V034.unseen120.vulnerableCases).toFixed(4));
  const defaultRandomFp = sumPairs > 0
    ? Number((sumFp / sumPairs).toFixed(4))
    : Number((MEASURED_CORPUS_V034.unseen120.safeWarned / MEASURED_CORPUS_V034.unseen120.safeCases).toFixed(4));
  const defaultScaffoldRecall = Number(
    (MEASURED_CORPUS_V034.largeApp.firstLookDetected / MEASURED_CORPUS_V034.largeApp.injectedVulnerable).toFixed(4),
  );
  const defaultScaffoldFp = Number(
    (MEASURED_CORPUS_V034.largeApp.safeFirstLookWarned / MEASURED_CORPUS_V034.largeApp.safeControls).toFixed(4),
  );
  const defaultTimeFirstLook = Number(
    (MEASURED_CORPUS_V034.publicCves.firstLookDetected / MEASURED_CORPUS_V034.publicCves.total).toFixed(4),
  );
  const defaultTimeCheckRate = Number(
    (MEASURED_CORPUS_V034.publicCves.checkDetected / MEASURED_CORPUS_V034.publicCves.total).toFixed(4),
  );

  const sm = splitMetrics && typeof splitMetrics === 'object' ? splitMetrics : {};
  const isUnitRate = (v) => typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1;
  const hasRandomMetric = isUnitRate(sm.random?.recall) || isUnitRate(sm.random?.falsePositiveRate);
  const random = {
    basis: hasRandomMetric ? 'caller_measured' : 'v0.34.1_unseen_120_corpus',
    recall: isUnitRate(sm.random?.recall) ? Number(sm.random.recall.toFixed(4)) : defaultRandomRecall,
    falsePositiveRate: isUnitRate(sm.random?.falsePositiveRate) ? Number(sm.random.falsePositiveRate.toFixed(4)) : defaultRandomFp,
    note: 'v0.34.1 unseen 120-case suite is now published in test/fixtures/detection/, so future releases cannot treat it as unseen.',
  };
  const hasScaffoldMetric = isUnitRate(sm.scaffold?.recall) || isUnitRate(sm.scaffold?.falsePositiveRate);
  const scaffold = {
    basis: hasScaffoldMetric ? 'caller_measured' : 'v0.34.1_large_app_1269_files',
    recall: isUnitRate(sm.scaffold?.recall) ? Number(sm.scaffold.recall.toFixed(4)) : defaultScaffoldRecall,
    falsePositiveRate: isUnitRate(sm.scaffold?.falsePositiveRate) ? Number(sm.scaffold.falsePositiveRate.toFixed(4)) : defaultScaffoldFp,
    crossModuleWrapperPenalty: Boolean(hasQueryWrappers),
  };
  const hasTimeMetric = isUnitRate(sm.time?.firstLookRecall) || isUnitRate(sm.time?.checkLevelRecall);
  const time = {
    basis: hasTimeMetric ? 'caller_measured' : 'v0.34.1_public_10_cves',
    firstLookRecall: isUnitRate(sm.time?.firstLookRecall) ? Number(sm.time.firstLookRecall.toFixed(4)) : defaultTimeFirstLook,
    checkLevelRecall: isUnitRate(sm.time?.checkLevelRecall) ? Number(sm.time.checkLevelRecall.toFixed(4)) : defaultTimeCheckRate,
    checkIsNotWarning: true,
  };

  const axisScores = [
    ['random', random.recall],
    ['scaffold', scaffold.recall],
    ['time', time.firstLookRecall],
  ].sort((a, b) => a[1] - b[1]);
  const weakestAxis = { axis: axisScores[0][0], score: axisScores[0][1] };

  // BioQ /discovery_readiness: never confuse derived submissions from one shared root cause with independent evidence.
  const hasRootCounts = Number.isInteger(independentRootCauses) && independentRootCauses >= 0;
  const hasDerivedCounts = Number.isInteger(derivedSubmissions) && derivedSubmissions >= 0;
  const derivedInflationRatio =
    hasRootCounts && hasDerivedCounts && independentRootCauses > 0
      ? Number((derivedSubmissions / independentRootCauses).toFixed(4))
      : null;
  const reasons = [];
  if (unmeasuredDrivers.length > 0) reasons.push('unmeasured_drivers_present');
  if (hasTypeScript) reasons.push('typescript_project_requires_sql_sites_analysis');
  if (hasQueryWrappers) reasons.push('custom_query_wrappers_can_reduce_first_look_recall');
  if (time.firstLookRecall < 0.5) reasons.push('time_split_public_cve_first_look_below_50pct');
  if (hasRootCounts && independentRootCauses < 2) reasons.push('fewer_than_two_independent_root_causes');
  if (derivedInflationRatio !== null && derivedInflationRatio > 2) reasons.push('derived_submission_inflation_detected');

  const readyForAutonomousClaim =
    unmeasuredDrivers.length === 0 &&
    weakestAxis.score >= 0.5 &&
    (!hasRootCounts || independentRootCauses >= 2);
  const verdict = readyForAutonomousClaim
    ? 'calibrated_high_confidence'
    : weakestAxis.score >= 0.2
      ? 'descriptive_only'
      : 'needs_manual_review';

  return {
    schema: 'node-pg-defense/three-axis-reliability/v1',
    corpusVersion: MEASURED_CORPUS_V034.version,
    corpusDate: MEASURED_CORPUS_V034.measuredDate,
    drivers: normalized,
    unmeasuredDrivers,
    axes: { random, scaffold, time },
    weakestAxis,
    rootCauseGate: {
      independentRootCauses: hasRootCounts ? independentRootCauses : null,
      derivedSubmissions: hasDerivedCounts ? derivedSubmissions : null,
      derivedInflationRatio,
      passed: hasRootCounts ? independentRootCauses >= 2 : null,
    },
    verdict,
    reasons,
    note: 'Separates in-distribution (random), cross-architecture (scaffold), and unseen public CVE (time) recall so strong synthetic scores never obscure real-world first-look gaps.',
  };
}

// AstroQ /object/anomalies-shaped elimination-log triage for SQL sites.
// Records every candidate eliminated by allowlist, typed cast, literal-only, or low-level rules
// alongside the exact rules checked and remaining unexplained sites needing confirmation.
function triageSqlSitesWithElimination({
  sites = [],
  allowlistedSymbols = [],
  typedCastLines = [],
} = {}) {
  const allowSet = new Set(
    (Array.isArray(allowlistedSymbols) ? allowlistedSymbols : [])
      .filter((s) => typeof s === 'string' && s.trim())
      .map((s) => s.trim()),
  );
  const castLineSet = new Set(
    (Array.isArray(typedCastLines) ? typedCastLines : [])
      .filter((entry) => typeof entry === 'string' || (entry && typeof entry === 'object'))
      .map((entry) =>
        typeof entry === 'string'
          ? entry.replace(/\\/g, '/')
          : `${String(entry.file || '').replace(/\\/g, '/')}:${Number(entry.line || 0)}`,
      ),
  );
  const checked = ['static_literal_only', 'explicit_allowlist', 'typed_cast_coercion', 'known_low_level'];
  const removedByLiteralOnly = [];
  const removedByAllowlist = [];
  const removedByTypedCast = [];
  const removedByLowLevel = [];
  const unexplained = [];

  const list = Array.isArray(sites) ? sites.filter((raw) => raw && typeof raw === 'object') : [];
  for (let i = 0; i < list.length; i++) {
    const raw = list[i];
    const file = String(raw.file || '').replace(/\\/g, '/');
    const line = Number.isSafeInteger(Number(raw.line)) ? Number(raw.line) : 0;
    const id = typeof raw.id === 'string' && raw.id ? raw.id : `${file}:${line}#${i}`;
    const symbol = typeof raw.symbol === 'string' ? raw.symbol.trim() : '';
    const lineKey = `${file}:${line}`;
    const summary = {
      id,
      file,
      line,
      level: typeof raw.level === 'string' ? raw.level : 'unknown',
      place: typeof raw.place === 'string' ? raw.place : null,
      symbol: symbol || null,
    };

    if (raw.isLiteralOnly === true || raw.literalOnly === true) {
      removedByLiteralOnly.push(summary);
    } else if (raw.hasAllowlist === true || (symbol && allowSet.has(symbol))) {
      removedByAllowlist.push(summary);
    } else if (raw.hasTypedCast === true || castLineSet.has(lineKey)) {
      removedByTypedCast.push(summary);
    } else if (summary.level === 'low') {
      removedByLowLevel.push(summary);
    } else {
      unexplained.push(summary);
    }
  }

  return {
    schema: 'node-pg-defense/sql-elimination-triage/v1',
    checked,
    totalInputSites: list.length,
    removedByLiteralOnly,
    removedByAllowlist,
    removedByTypedCast,
    removedByLowLevel,
    counts: {
      removedByLiteralOnly: removedByLiteralOnly.length,
      removedByAllowlist: removedByAllowlist.length,
      removedByTypedCast: removedByTypedCast.length,
      removedByLowLevel: removedByLowLevel.length,
      nUnexplained: unexplained.length,
    },
    unexplained,
    nUnexplained: unexplained.length,
    needsConfirmation: unexplained.length > 0,
  };
}

// AstroQ /controls/sample + arXiv:2601.11415 deterministic seeded matched null-control sampler.
// Pairs each vulnerable case with safe controls matching language/driver/size strata without randomness drift.
function sampleMatchedNullControls({
  cases = [],
  pool = [],
  matchKeys = ['language', 'driver', 'sizeBucket'],
  ratio = 1,
  seed,
} = {}) {
  const validSeed =
    (typeof seed === 'string' && seed.trim().length > 0) ||
    (typeof seed === 'number' && Number.isSafeInteger(seed));
  if (!validSeed) {
    const err = new Error('sampleMatchedNullControls requires an explicit deterministic seed (non-empty string or safe integer)');
    err.code = 'INVALID_CONTROL_SEED';
    throw err;
  }
  if (!Number.isInteger(ratio) || ratio < 1 || ratio > 10) {
    const err = new Error('ratio must be an integer between 1 and 10');
    err.code = 'INVALID_CONTROL_RATIO';
    throw err;
  }
  const filteredKeys = Array.isArray(matchKeys)
    ? matchKeys.filter((k) => typeof k === 'string' && k.trim()).map((k) => k.trim())
    : [];
  const keys = filteredKeys.length > 0 ? filteredKeys : ['language', 'driver', 'sizeBucket'];
  const seedText = String(seed);
  const stratumKeyOf = (item) =>
    JSON.stringify(keys.map((k) => (item && item[k] !== undefined && item[k] !== null ? String(item[k]) : null)));
  const rankDigest = (caseId, controlId) =>
    crypto.createHash('sha256').update(`${seedText}\0${caseId}\0${controlId}`).digest('hex');

  const poolByStratum = new Map();
  const seenPoolIds = new Set();
  const cleanPool = Array.isArray(pool) ? pool.filter((c) => c && typeof c === 'object') : [];
  for (let i = 0; i < cleanPool.length; i++) {
    const c = cleanPool[i];
    const id = typeof c.id === 'string' && c.id ? c.id : `pool-${i}`;
    if (seenPoolIds.has(id)) continue;
    seenPoolIds.add(id);
    const sk = stratumKeyOf(c);
    if (!poolByStratum.has(sk)) poolByStratum.set(sk, []);
    poolByStratum.get(sk).push({ id, stratumKey: sk, raw: c });
  }

  const usedControls = new Set();
  const matched = [];
  const unmatchedCaseIds = [];
  const cleanCases = Array.isArray(cases) ? cases.filter((c) => c && typeof c === 'object') : [];
  for (let i = 0; i < cleanCases.length; i++) {
    const item = cleanCases[i];
    const caseId = typeof item.id === 'string' && item.id ? item.id : `case-${i}`;
    const sk = stratumKeyOf(item);
    const candidates = (poolByStratum.get(sk) || [])
      .filter((c) => !usedControls.has(c.id))
      .map((c) => ({ ...c, orderKey: rankDigest(caseId, c.id) }))
      .sort((a, b) => (a.orderKey < b.orderKey ? -1 : a.orderKey > b.orderKey ? 1 : a.id.localeCompare(b.id)));
    const picked = candidates.slice(0, ratio);
    for (const p of picked) usedControls.add(p.id);
    if (picked.length < ratio) unmatchedCaseIds.push(caseId);
    matched.push({
      caseId,
      stratum: Object.fromEntries(keys.map((k) => [k, item[k] ?? null])),
      controlIds: picked.map((p) => p.id),
      completeMatch: picked.length === ratio,
    });
  }

  return {
    schema: 'node-pg-defense/matched-null-controls/v1',
    seed: seedText,
    ratio,
    matchKeys: keys,
    totalCases: cleanCases.length,
    fullyMatchedCases: cleanCases.length - unmatchedCaseIds.length,
    unmatchedCaseIds,
    matched,
    calibrationProvenance: {
      standard: 'arXiv:2601.11415',
      deterministic: true,
      replacementAllowed: false,
      seed: seedText,
    },
  };
}

// AstroQ /catalog-shaped chunk-tiling completeness verifier for STREAM backups & partitioned scans.
function verifyChunkCompleteness({
  expectedTotalBytes,
  expectedChunkCount = null,
  chunks = [],
  expectedMerkleRootHex = null,
} = {}) {
  const gaps = [];
  const validExpectedTotalBytes = Number.isSafeInteger(expectedTotalBytes) && expectedTotalBytes >= 0;
  if (!validExpectedTotalBytes) {
    gaps.push('invalid_expected_total_bytes');
  }
  if (expectedChunkCount !== null && (!Number.isSafeInteger(expectedChunkCount) || expectedChunkCount < 1)) {
    gaps.push('invalid_expected_chunk_count');
  }
  const list = Array.isArray(chunks) ? chunks.filter((c) => c && typeof c === 'object') : [];
  if (list.length === 0) gaps.push('no_chunks_provided');

  const chunkCountsMatch =
    expectedChunkCount === null ? list.length > 0 : list.length === expectedChunkCount;
  if (!chunkCountsMatch) gaps.push('chunk_count_mismatch');

  const sorted = [...list].sort((a, b) => Number(a.index) - Number(b.index));
  let indicesContiguous = sorted.length > 0;
  let rangesContiguous = sorted.length > 0;
  let cursor = 0;

  for (let i = 0; i < sorted.length; i++) {
    const ch = sorted[i];
    if (!Number.isSafeInteger(ch.index) || ch.index !== i) {
      indicesContiguous = false;
    }
    const start = ch.byteStart;
    const end = ch.byteEnd;
    const len = ch.byteLength !== undefined ? ch.byteLength : end - start;
    if (
      !Number.isSafeInteger(start) ||
      !Number.isSafeInteger(end) ||
      !Number.isSafeInteger(len) ||
      start !== cursor ||
      end < start ||
      end - start !== len
    ) {
      rangesContiguous = false;
    } else {
      cursor = end;
    }
  }
  if (!indicesContiguous) gaps.push('index_gap_or_duplicate');
  let byteRangesTileInput = rangesContiguous && validExpectedTotalBytes;
  if (!rangesContiguous && sorted.length > 0) {
    gaps.push('byte_range_gap_or_overlap');
  } else if (byteRangesTileInput && cursor !== expectedTotalBytes) {
    byteRangesTileInput = false;
    gaps.push('total_bytes_mismatch');
  }

  let merkleRootMatches = null;
  if (expectedMerkleRootHex !== null) {
    if (typeof expectedMerkleRootHex !== 'string' || !/^[0-9a-f]{64}$/.test(expectedMerkleRootHex)) {
      merkleRootMatches = false;
      gaps.push('invalid_expected_merkle_root');
    } else if (sorted.length > 0 && sorted.every((ch) => typeof ch.sha256 === 'string' && /^[0-9a-f]{64}$/.test(ch.sha256))) {
      // RFC 9162 §2.1.2 streaming frontier over provided leaf hashes.
      const stack = [];
      for (const ch of sorted) {
        let cur = Buffer.from(ch.sha256, 'hex');
        let level = 0;
        while (stack.length > 0 && stack[stack.length - 1].level === level) {
          const left = stack.pop().hash;
          cur = crypto.createHash('sha256').update(Buffer.from([0x01])).update(left).update(cur).digest();
          level++;
        }
        stack.push({ level, hash: cur });
      }
      let root = stack[stack.length - 1].hash;
      for (let i = stack.length - 2; i >= 0; i--) {
        root = crypto.createHash('sha256').update(Buffer.from([0x01])).update(stack[i].hash).update(root).digest();
      }
      const expectedBuf = Buffer.from(expectedMerkleRootHex, 'hex');
      merkleRootMatches = crypto.timingSafeEqual(root, expectedBuf);
      if (!merkleRootMatches) gaps.push('merkle_root_mismatch');
    } else {
      merkleRootMatches = false;
      gaps.push('chunk_hashes_missing');
    }
  }

  const complete = gaps.length === 0;
  const verificationBasis = !complete
    ? 'incomplete'
    : merkleRootMatches === true
      ? 'full_tiling_and_merkle'
      : 'byte_tiling_only';

  return {
    schema: 'node-pg-defense/chunk-completeness/v1',
    complete,
    chunkCountsMatch,
    indicesContiguous,
    byteRangesTileInput,
    merkleRootMatches,
    observedChunkCount: list.length,
    observedTotalBytes: cursor,
    expectedTotalBytes,
    verificationBasis,
    gaps: [...new Set(gaps)],
  };
}

// BioQ cache_detail + corpus_detail.fingerprint triple-fingerprint cache reuse honesty contract.
function assessCacheReuseHonesty({
  cached = false,
  computedInMs = null,
  servedInMs = null,
  cachedFingerprint = null,
  currentFingerprint = null,
  maxCacheAgeSeconds = null,
  cacheAgeSeconds = null,
} = {}) {
  const isCached = Boolean(cached);
  const toSec = (ms) => (typeof ms === 'number' && Number.isFinite(ms) && ms >= 0 ? Number((ms / 1000).toFixed(4)) : null);
  const isNonEmptyStr = (v) => typeof v === 'string' && v.trim().length > 0;
  const computedInSeconds = toSec(computedInMs);
  const servedInSeconds = toSec(servedInMs);
  const staleReasons = [];

  if (isCached) {
    const cf = cachedFingerprint && typeof cachedFingerprint === 'object' ? cachedFingerprint : null;
    const cur = currentFingerprint && typeof currentFingerprint === 'object' ? currentFingerprint : null;
    if (!cf || !cur) {
      staleReasons.push('missing_fingerprint');
    } else {
      if (!isNonEmptyStr(cf.sha256) || !isNonEmptyStr(cur.sha256) || cf.sha256 !== cur.sha256) {
        staleReasons.push('corpus_sha256_mismatch');
      }
      if (!isNonEmptyStr(cf.rulesetVersion) || !isNonEmptyStr(cur.rulesetVersion) || cf.rulesetVersion !== cur.rulesetVersion) {
        staleReasons.push('ruleset_version_mismatch');
      }
      if (!isNonEmptyStr(cf.advisoryBaselineAsOf) || !isNonEmptyStr(cur.advisoryBaselineAsOf) || cf.advisoryBaselineAsOf !== cur.advisoryBaselineAsOf) {
        staleReasons.push('advisory_baseline_mismatch');
      }
    }
    if (maxCacheAgeSeconds !== null && maxCacheAgeSeconds !== undefined) {
      if (typeof maxCacheAgeSeconds !== 'number' || !Number.isFinite(maxCacheAgeSeconds) || maxCacheAgeSeconds < 0) {
        staleReasons.push('invalid_cache_ttl');
      } else if (typeof cacheAgeSeconds !== 'number' || !Number.isFinite(cacheAgeSeconds) || cacheAgeSeconds < 0) {
        staleReasons.push('cache_age_unverified');
      } else if (cacheAgeSeconds > maxCacheAgeSeconds) {
        staleReasons.push('cache_ttl_exceeded');
      }
    }
  }

  const reuseValid = !isCached || staleReasons.length === 0;
  const disclosure = !isCached
    ? 'Fresh computation executed directly against the current corpus, ruleset, and advisory baseline.'
    : reuseValid
      ? 'Served from cache after verifying exact triple-fingerprint match (corpus sha256, rulesetVersion, advisoryBaselineAsOf).'
      : 'Cached result is stale or unverified against the current triple fingerprint; recompute before relying on this report.';

  return {
    schema: 'node-pg-defense/cache-reuse-honesty/v1',
    cached: isCached,
    computedInSeconds,
    servedInSeconds,
    reuseValid,
    staleReasons,
    disclosure,
  };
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
  buildEvidenceTriangulation,
  buildCohortBiasSlice,
  buildPeriodicTimingSignal,
  buildSurfaceHealthGate,
  assessMeasuredDetectionReliability,
  assessThreeAxisReliability,
  triageSqlSitesWithElimination,
  sampleMatchedNullControls,
  verifyChunkCompleteness,
  assessCacheReuseHonesty,
  combineSequentialEValues,
  MEASURED_CORPUS_BASELINE,
  MEASURED_CORPUS_V034,
  TIMING_DISCLAIMER,
  COHORT_BIAS_LIFT_THRESHOLD,
  SPECIFIC_FIRST_PATHWAYS,
  DRIVER_CLUSTERS,
  MEASURED_EVIDENCE_SOURCES,
  REPLACEMENT_CHAINS,
  ANOMALY_BASELINE,
  ANOMALY_THRESHOLD,
};
