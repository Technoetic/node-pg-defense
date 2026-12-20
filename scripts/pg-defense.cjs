#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { version: PKG_VERSION } = require('../package.json');
const { analyzeSource } = require('../lib/refactor.cjs');
const { assessControls } = require('../lib/controls.cjs');
const { scanInvisibleUnicode, stripInvisibleUnicode } = require('../lib/unicode.cjs');
const { extractSqlStatements, inspectSqlSecurity } = require('../lib/sql-scan.cjs');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');
const { inspectConfigSecurity, detectConfigReadOnlySurface } = require('../lib/config-scan.cjs');
const { inspectAdvisories, assessAdvisoryVintage, listAdvisoryMeasurements } = require('../lib/advisories.cjs');
const { inspectPqcSecurity, buildCbom } = require('../lib/pqc-scan.cjs');
const {
  runPositiveControlCanary,
  assessAbsenceProof,
  computeScanFingerprint,
  computeCoverageFingerprint,
  assessPqcFeasibility,
  computeEvidenceTruncation,
  diffDefenseReports,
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
  collectOperationalWarnings,
} = require('../lib/contracts.cjs');
const { scanProject, atomicApply, restoreLatest, sizeLimit } = require('../lib/workspace.cjs');

const MAX_DIFF_REPORT_BYTES = 16 * 1024 * 1024;
const usage =
  'node scripts/pg-defense.cjs check|apply|restore --project <package-directory> [--timing-series <file>] [--json] [--fail-on-candidate] [--fail-on-incomplete] | diff --before <before.json> --after <after.json> [--json]';
const MAX_TIMING_SERIES_BYTES = 4 * 1024 * 1024;

// v0.27.0: opt-in offline timing series for periodicTimingSignal (check --timing-series <file>).
// Accepts a JSON array of {id, timestampsMs[], durationsMs[]} or {series:[...]}; no network probe.
function loadTimingSeriesFile(filePath) {
  if (typeof filePath !== 'string' || !filePath) {
    const err = new Error('--timing-series requires a JSON file path');
    err.code = 'INVALID_OPTIONS';
    throw err;
  }
  let raw;
  try {
    const lst = fs.lstatSync(filePath);
    if (!lst.isFile() || lst.isSymbolicLink() || lst.size > MAX_TIMING_SERIES_BYTES) {
      const err = new Error('--timing-series must be a regular JSON file within 4 MiB');
      err.code = 'INVALID_REPORT';
      throw err;
    }
    raw = fs.readFileSync(filePath, 'utf8');
  } catch (e) {
    if (e && e.code === 'INVALID_REPORT') throw e;
    const err = new Error('Unable to read --timing-series file');
    err.code = 'INVALID_REPORT';
    throw err;
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    const err = new Error('--timing-series does not contain valid JSON');
    err.code = 'INVALID_REPORT';
    throw err;
  }
  const series = Array.isArray(parsed) ? parsed : parsed && typeof parsed === 'object' && Array.isArray(parsed.series) ? parsed.series : null;
  if (!series || !series.every((s) => s && typeof s === 'object' && Array.isArray(s.timestampsMs) && Array.isArray(s.durationsMs))) {
    const err = new Error('--timing-series must be an array of {id, timestampsMs[], durationsMs[]}');
    err.code = 'INVALID_REPORT';
    throw err;
  }
  return series;
}

// Deterministic, content-free recovery guidance (SkillCFI pattern, arXiv:2611.24185).
const NEXT_LEGAL_STEPS = Object.freeze(
  Object.assign(Object.create(null), {
    INVALID_OPTIONS: [
      'Run with --help to inspect supported subcommands and flags.',
      'Pass --project <package-directory> with check, apply, or restore.',
    ],
    INVALID_PROJECT: [
      'Verify the target directory exists and pass the application package root containing package.json.',
    ],
    INVALID_MANIFEST: [
      'Select a Node.js package directory containing a valid UTF-8 package.json file.',
    ],
    MISSING_PG_EVIDENCE: [
      'Verify package.json declares a supported PostgreSQL driver or a PostgreSQL Prisma datasource.',
      'In a monorepo, pass the specific service package directory instead of the workspace root.',
    ],
    FILE_LIMIT_EXCEEDED: [
      'Pass a narrower Node.js package directory with at most 15,000 eligible files.',
    ],
    BUDGET_EXCEEDED: [
      'Pass a narrower Node.js package directory within the 64 MiB scan budget.',
    ],
    GIT_REQUIRED: [
      'Ensure git is installed and readable for this repository so .gitignore rules are respected.',
    ],
    LOCK_PRESENT: [
      'Inspect .node-pg-defense/writer.lock PID and host to confirm no other pg-defense process is active.',
      'Only after confirming the prior process exited, remove writer.lock and run restore.',
    ],
    UNFINISHED_CHANGESET: [
      'Inspect git status/diff in the target project and resolve any conflicting manual edits.',
      'Run node scripts/pg-defense.cjs restore --project <package-directory> --json to finish rollback.',
    ],
    CONFLICT_CHANGED: [
      'Review recent edits to the conflicting file with git diff.',
      'Re-run check to refresh analysis before re-running apply or restore.',
    ],
    BACKUP_INTEGRITY: [
      'Do not overwrite source files; inspect .node-pg-defense/ backups and recover originals from git.',
    ],
    INVALID_JOURNAL: [
      'Inspect .node-pg-defense/ journal files for corruption or tampering and recover original sources from git.',
    ],
    UNSAFE_STATE_DIR: [
      'Inspect .node-pg-defense/ for unexpected files or symlinks before retrying apply or restore.',
    ],
    UNSAFE_PATH: [
      'Ensure all target paths stay inside the package root without symlinks or special filenames.',
    ],
    DUPLICATE_TARGET: [
      'Ensure each target file path appears at most once in a single apply change set.',
    ],
    OVERSIZED_EDIT: [
      'Keep refactored source files within the 4 MiB recoverable size limit or edit the file manually.',
    ],
    INVALID_APPEND_LINE: [
      'Ensure append-only event log lines are non-empty UTF-8 without embedded newlines, CR, or NUL bytes.',
    ],
    INVALID_REPORT: [
      'Pass valid, readable UTF-8 JSON report files produced by pg-defense check --json to --before and --after.',
    ],
  }),
);

function nextLegalStepsFor(code) {
  return typeof code === 'string' && Object.hasOwn(NEXT_LEGAL_STEPS, code)
    ? NEXT_LEGAL_STEPS[code]
    : ['Review the error message and re-run check --project <package-directory> --json.'];
}

function parseOptions(argv, valueKeys, flagKeys) {
  const out = Object.create(null);
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (!key.startsWith('--') || Object.hasOwn(out, key)) {
      const err = new Error('Invalid or repeated option: ' + key);
      err.code = 'INVALID_OPTIONS';
      throw err;
    }
    if (valueKeys.includes(key)) {
      if (!argv[i + 1] || argv[i + 1].startsWith('--')) {
        const err = new Error('Missing value for ' + key);
        err.code = 'INVALID_OPTIONS';
        throw err;
      }
      out[key] = argv[++i];
    } else if (flagKeys.includes(key)) {
      out[key] = true;
    } else {
      const err = new Error('Unknown option: ' + key);
      err.code = 'INVALID_OPTIONS';
      throw err;
    }
  }
  return out;
}

function countSkippedByReason(skipped) {
  const counts = Object.create(null);
  for (const item of skipped) {
    const key = item.reasonCode || 'unreadable';
    counts[key] = (counts[key] || 0) + 1;
  }
  return counts;
}

// Control 61 (v0.18.0): HNDL (harvest-now-decrypt-later) inventory. Long-term retention
// surfaces — backups, WAL archives and audit logs — are listed with their PQ-protection
// status so a harvested copy cannot be silently decrypted later. A surface counts as
// PQ-protected only when the same file carries an ML-KEM hybrid wrapping marker; the
// inventory is descriptive (it reports what the scanned files show), never a pass/fail
// verdict on data the scanner cannot see.
const HNDL_BACKUP_RE = /\b(?:pg_basebackup|wal-g|pgbackrest|barman)\b/i;
const HNDL_WAL_ARCHIVE_RE = /\b(?:archive_command|archive_timeout|restore_command)\b/i;
const HNDL_AUDIT_LOG_RE = /\b(?:pgaudit(?:\.log)?|audit\.log|log_destination)\b/i;
const HNDL_PQ_PROTECTED_RE =
  /\bml-kem-(?:512|768|1024)\b|ML-KEM|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024/i;

function buildHndlInventory(files) {
  const items = [];
  for (const f of files) {
    if (!f || typeof f.text !== 'string' || typeof f.path !== 'string') continue;
    const pqProtected = HNDL_PQ_PROTECTED_RE.test(f.text);
    const categories = new Set();
    if (HNDL_BACKUP_RE.test(f.text)) categories.add('backup');
    if (HNDL_WAL_ARCHIVE_RE.test(f.text)) categories.add('wal-archive');
    if (HNDL_AUDIT_LOG_RE.test(f.text)) categories.add('audit-log');
    for (const category of [...categories].sort()) {
      items.push({ file: f.path, category, pqProtected });
    }
  }
  items.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.category < b.category ? -1 : 1));
  return {
    schema: 'node-pg-defense/hndl-inventory/v1',
    items,
    summary: {
      total: items.length,
      pqProtected: items.filter((i) => i.pqProtected).length,
      unprotected: items.filter((i) => !i.pqProtected).length,
    },
  };
}

function loadDefenseReportFile(filePath, flagName) {
  if (typeof filePath !== 'string' || !filePath || filePath.includes('\0')) {
    const err = new Error(`${flagName} path is invalid`);
    err.code = 'INVALID_REPORT';
    throw err;
  }
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  let raw;
  try {
    const lst = fs.lstatSync(filePath);
    if (!lst.isFile() || lst.isSymbolicLink() || lst.size > MAX_DIFF_REPORT_BYTES) {
      const err = new Error(`${flagName} must be a regular JSON file within 16 MiB`);
      err.code = 'INVALID_REPORT';
      throw err;
    }
    fd = fs.openSync(filePath, openFlags);
    const fst = fs.fstatSync(fd);
    if (!fst.isFile() || fst.size > MAX_DIFF_REPORT_BYTES) {
      const err = new Error(`${flagName} must be a regular JSON file within 16 MiB`);
      err.code = 'INVALID_REPORT';
      throw err;
    }
    raw = fs.readFileSync(fd, 'utf8');
  } catch (e) {
    if (e && e.code === 'INVALID_REPORT') throw e;
    const err = new Error(`Unable to read ${flagName} report file`);
    err.code = 'INVALID_REPORT';
    throw err;
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    const err = new Error(`${flagName} does not contain valid JSON`);
    err.code = 'INVALID_REPORT';
    throw err;
  }
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    !Array.isArray(parsed.controls) ||
    !Array.isArray(parsed.findings) ||
    !parsed.controls.every((c) => c && typeof c === 'object' && !Array.isArray(c) && (typeof c.id === 'string' || typeof c.id === 'number')) ||
    !parsed.findings.every((f) =>
      f && typeof f === 'object' && !Array.isArray(f) &&
      typeof f.file === 'string' && f.file.length > 0 &&
      ((typeof f.control === 'string' && f.control.length > 0) || Number.isSafeInteger(f.control)) &&
      (f.message === undefined || typeof f.message === 'string') &&
      (f.line === undefined || ((typeof f.line === 'number' || typeof f.line === 'string') && Number.isSafeInteger(Number(f.line))))
    )
  ) {
    const err = new Error(`${flagName} is missing valid controls/findings object arrays`);
    err.code = 'INVALID_REPORT';
    throw err;
  }
  return parsed;
}

function runDiff(beforePath, afterPath) {
  if (!beforePath || !afterPath) {
    const err = new Error('diff requires both --before <before.json> and --after <after.json>');
    err.code = 'INVALID_OPTIONS';
    throw err;
  }
  const beforeReport = loadDefenseReportFile(path.resolve(beforePath), '--before');
  const afterReport = loadDefenseReportFile(path.resolve(afterPath), '--after');
  return {
    schemaVersion: 1,
    command: 'diff',
    diff: diffDefenseReports(beforeReport, afterReport),
  };
}

function runDefense(command, project, opts = {}) {
  if (!project) {
    const err = new Error('Choose an explicit application package with --project');
    err.code = 'INVALID_OPTIONS';
    throw err;
  }
  if (command === 'restore')
    return { schemaVersion: 1, command, ...restoreLatest(path.resolve(project)) };
  if (!['check', 'apply'].includes(command)) {
    const err = new Error(usage);
    err.code = 'INVALID_OPTIONS';
    throw err;
  }
  const { root, files, skipped, stack, canTransformPg } = scanProject(path.resolve(project));
  // Server/session-wide read-only surface declared by configuration files (default_transaction_read_only=on).
  // It applies to SQL files scanned in the same project; per-file JS surfaces are detected in js-scan.cjs.
  const projectReadOnlySurface = files.some((f) => {
    if (!f || typeof f.text !== 'string' || typeof f.path !== 'string') return false;
    if (/\.(?:[cm]?[jt]sx?)$/i.test(f.path)) return false;
    return detectConfigReadOnlySurface(f.text);
  });
  const changes = [],
    locations = [],
    findings = [],
    controlFindings = [];
  let unicodeFindings = 0;
  const parseFailedPaths = new Set();
  function pushFinding(file, control, line, message, detail) {
    findings.push({ file, control, line, message });
    controlFindings.push(detail ? { file, control, line, detail } : { file, control, line });
  }
  for (const f of files) {
    const unicodeHits = scanInvisibleUnicode(f.text);
    const hasUnicodeHazard = unicodeHits.length > 0;
    for (const hit of unicodeHits) {
      unicodeFindings++;
      pushFinding(
        f.path,
        '23',
        hit.line,
        'Hidden bidirectional or invisible Unicode control character detected; inspect raw bytes before approving this file.',
      );
    }
    for (const adv of inspectAdvisories(f.text, f.path)) {
      pushFinding(adv.file, adv.control, adv.line, adv.message, adv.detail);
    }
    for (const cfg of inspectConfigSecurity(f.text, f.path)) {
      pushFinding(cfg.file, cfg.control, cfg.line, cfg.message, cfg.detail);
    }
    for (const pqc of inspectPqcSecurity(f.text, f.path)) {
      pushFinding(pqc.file, pqc.control, pqc.line, pqc.message, pqc.detail);
    }
    if (/\.(?:sql|prisma)$/i.test(f.path)) {
      const cleanSql = stripInvisibleUnicode(f.text);
      const sqlStatements = extractSqlStatements(cleanSql);
      const sqlCleanLines = cleanSql.split(/\r\n|\r|\n/);
      for (const sf of inspectSqlSecurity(sqlStatements, sqlCleanLines, f.path, { readOnlySurface: projectReadOnlySurface })) {
        pushFinding(sf.file, sf.control, sf.line, sf.message, sf.detail);
      }
      continue;
    }
    if (!/\.(?:[cm]?[jt]sx?)$/i.test(f.path)) continue;
    const jsSec = inspectJsSecurity(f.text, f.path);
    for (const jf of jsSec.findings) {
      pushFinding(jf.file, jf.control, jf.line, jf.message, jf.detail);
    }
    const result = analyzeSource(f.text, f.path);
    if (f.text !== '' && !/\.[cm]?tsx?$/i.test(f.path) && (!jsSec.parsed || result.parseFailed)) {
      parseFailedPaths.add(f.path);
    }
    for (const r of result.findings) pushFinding(f.path, r.control, r.line, r.message);
    // The scanner and the codemod analysis parse the file separately, and at the edge of the
    // stack one can fail where the other succeeds. When the scanner could not read the tree of
    // a file that is not empty, its tree rules did not run: unless the analysis already asks
    // for a review of the file (it could not parse it either, or it is TypeScript or JSX), the
    // file gets the manual-review finding whatever the other parse did.
    if (
      !jsSec.parsed &&
      f.text !== '' &&
      !result.findings.some((r) => /could not be parsed|require a project-aware review/.test(r.message))
    ) {
      pushFinding(f.path, '01', 1, 'The JavaScript source could not be parsed; review it manually.');
    }
    if (!result.edits.length) continue;
    if (hasUnicodeHazard) {
      pushFinding(
        f.path,
        '01',
        result.edits[0].line,
        'Automatic edit skipped because the file contains hidden bidirectional or invisible Unicode control characters; inspect raw bytes and edit manually.',
      );
      continue;
    }
    if (!canTransformPg) {
      pushFinding(
        f.path,
        '01',
        result.edits[0].line,
        'Resolve the driver identity, lockfile and enclosing workspace before editing this package.',
      );
      continue;
    }
    let after = '',
      last = 0;
    for (const e of result.edits) {
      if (e.start < last || e.end <= e.start || e.end > f.text.length)
        throw Error('Overlapping or invalid edit in ' + f.path);
      after += f.text.slice(last, e.start) + e.replacement;
      last = e.end;
    }
    after += f.text.slice(last);
    if (Buffer.byteLength(after) > sizeLimit) {
      pushFinding(
        f.path,
        '01',
        result.edits[0].line,
        'The result would exceed the recoverable file size; review manually.',
      );
      continue;
    }
    const replay = analyzeSource(after, f.path);
    // The edited text is parsed again to check the edit. That parse can stop at a limit, at the
    // step budget or at the stack where the parse of the original did not, because the edit
    // adds a few tokens. The edit is then not planned and the file is left for a manual review;
    // any other failure of the check is a fault of the edit and stops the run.
    if (replay.parseLimit) {
      pushFinding(
        f.path,
        '01',
        result.edits[0].line,
        'Automatic edit skipped because the edited source could not be checked within the parser limits; review it manually.',
      );
      continue;
    }
    if (replay.edits.length || replay.findings.some((x) => /could not be parsed/.test(x.message)))
      throw Error('Edit validation failed for ' + f.path);
    changes.push({ path: f.path, before: f.text, after });
    locations.push(...result.edits.map((e) => ({ file: f.path, control: e.control, line: e.line })));
  }
  const controls = assessControls(files, { changes: locations, findings: controlFindings });
  const hndlInventory = buildHndlInventory(files);
  const advisoryVintage = assessAdvisoryVintage();
  const cbom = buildCbom(files);
  const positiveControl = runPositiveControlCanary({
    analyzeSource,
    inspectJsSecurity,
    inspectPqcSecurity,
    inspectAdvisories,
  });
  const coverageFingerprint = computeCoverageFingerprint({ files, skipped, parseFailedPaths });
  const absenceProof = {
    ...assessAbsenceProof({ files, skipped, parseFailedFiles: parseFailedPaths.size }),
    coverageSha256: coverageFingerprint.sha256,
  };
  const scanFingerprint = computeScanFingerprint({
    files,
    version: PKG_VERSION,
    advisoryBaselineAsOf: advisoryVintage.asOf,
  });
  const pqcFeasibility = assessPqcFeasibility({ cbom, findings });
  const evidenceTruncation = computeEvidenceTruncation(controls, [...locations, ...controlFindings]);
  // v0.24.0 offline report contracts: every one is computed from the scan result alone and makes
  // no network or runtime probe. `measured` stays empty here because check has no measurement
  // channel; verify-pqc --kat/--runtime output is the source of measured evidence.
  const replacementChain = buildReplacementChain({ cbom, findings });
  const crossLayerConvergence = assessCrossLayerConvergence({ findings });
  const measuredVsPredicted = compareMeasuredAndPredicted({ findings, measured: [] });
  const neighbourDensityAnomaly = scoreNeighbourDensity({ findings, cbom });
  // v0.25.0 contracts (BioQ /pathway·/ot_target·/gdsc·/tox_measured·/eggnog·/hprc and AstroQ
  // /freshness·/revisit/ladder shapes). All inputs are the scan result; no network or runtime probe.
  const specificFirstPathway = buildSpecificFirstPathway({ findings, cbom, controls });
  const unitConsensusEnvelope = buildUnitConsensusEnvelope({
    findings,
    measurements: listAdvisoryMeasurements(),
    advisoryVintage,
    evidenceTruncation,
  });
  const driverCoverageCluster = buildDriverCoverageCluster({ files });
  const freshnessRevisitLadder = buildFreshnessRevisitLadder({ advisoryVintage });
  // v0.27.0 contracts (BioQ /ot_evidence·/gtex_demography·/codon/health and AstroQ /periodogram·/health
  // shapes). All inputs come from this scan or an explicit offline --timing-series file; no network.
  const evidenceTriangulation = buildEvidenceTriangulation({
    findings, measured: [], cbom, controls,
    subject: { scanSha256: scanFingerprint.sha256, coverageSha256: coverageFingerprint.sha256 },
  });
  const cohortBiasSlice = buildCohortBiasSlice({
    files,
    findings,
    controls,
    skipped,
    parseFailed: [...parseFailedPaths],
    minCohortSize: 10,
  });
  const periodicTimingSignal = buildPeriodicTimingSignal({ series: opts.timingSeries || [] });
  const runtimeProbe = opts.runtimeProbe || null;
  const operationalWarnings = collectOperationalWarnings({
    runtime: runtimeProbe,
    baseline:
      advisoryVintage.status === 'stale'
        ? { reason: 'baseline_stale' }
        : advisoryVintage.status === 'future'
          ? { reason: 'baseline_date_in_future' }
          : null,
    loopbackTls: null,
  });
  const surfaceMarkers = {
    proxy: files.some((f) => /(?:^|\/)(?:pgbouncer\.ini|nginx(?:[.-][\w-]+)*(?:\.[\w-]+)*\.conf|haproxy(?:[.-][\w-]+)*(?:\.[\w-]+)*\.cfg|envoy(?:[.-][\w-]+)*(?:\.[\w-]+)*\.ya?ml)$/i.test(f.path)),
    auth: files.some((f) => /(?:^|\/)(?:pg_hba\.conf|postgresql(?:\.auto)?\.conf)$/i.test(f.path)),
  };
  const surfaceHealthGate = buildSurfaceHealthGate({
    positiveControl,
    coverageFingerprint,
    scanFingerprint,
    advisoryVintage,
    operationalWarnings,
    evidenceTruncation,
    pqcFeasibility,
    runtimeProbe,
    surfaceMarkers,
  });
  const tx = command === 'apply' ? atomicApply(root, changes) : null;
  return {
    schemaVersion: 1,
    command,
    stack,
    driverEligibleForAutomaticEdit: canTransformPg,
    assessment: 'source-before-edit',
    advisoryVintage,
    positiveControl,
    absenceProof,
    scanFingerprint,
    coverageFingerprint,
    pqcFeasibility,
    evidenceTruncation,
    replacementChain,
    crossLayerConvergence,
    measuredVsPredicted,
    neighbourDensityAnomaly,
    specificFirstPathway,
    unitConsensusEnvelope,
    driverCoverageCluster,
    freshnessRevisitLadder,
    evidenceTriangulation,
    cohortBiasSlice,
    periodicTimingSignal,
    surfaceHealthGate,
    hndlInventory,
    transaction: tx,
    summary: {
      scannedFiles: files.length,
      skippedFiles: skipped.length,
      skippedByReason: countSkippedByReason(skipped),
      unicodeFindings,
      plannedEdits: locations.length,
      appliedEdits: tx ? locations.length : 0,
    },
    changedFiles: tx ? changes.map((c) => c.path) : [],
    candidates: locations,
    findings,
    skipped,
    controls,
  };
}
function format(report) {
  if (report.command === 'diff') {
    const s = report.diff.summary;
    const lines = [
      `diff | revealed=${s.revealed} appeared=${s.appeared} disappeared=${s.disappeared} moved=${s.moved} unchanged=${s.unchanged} unassessed=${s.unassessed ?? 0} ambiguous=${s.ambiguous ?? 0}`,
      `coverage changed=${report.diff.coverage.changed ?? 'unknown'}`,
    ];
    if (report.diff.addedControlIds.length) {
      lines.push('added controls: ' + report.diff.addedControlIds.join(', '));
    }
    for (const r of report.diff.revealed) lines.push(`revealed ${r.file}:${r.line} [${r.control}] ${r.message}`);
    for (const a of report.diff.appeared) lines.push(`appeared ${a.file}:${a.line} [${a.control}] ${a.message}`);
    for (const d of report.diff.disappeared) lines.push(`disappeared ${d.file}:${d.line} [${d.control}] ${d.message}`);
    for (const m of report.diff.moved) lines.push(`moved ${m.file}:${m.beforeLine}->${m.afterLine} [${m.control}] ${m.message}`);
    for (const u of report.diff.unassessed) {
      lines.push(`unassessed ${u.file}:${u.line} [${u.control}] ${u.side}=${u.reason} ${u.message}`);
    }
    for (const group of report.diff.ambiguous) {
      const list = (rows) => rows.map((row) => row.line).join(',');
      lines.push(`ambiguous ${group.file} [${group.control}] ${group.reason} before=${list(group.before)} after=${list(group.after)}`);
    }
    return lines.join('\n');
  }
  if (report.command === 'restore')
    return (
      'Restored ' +
      report.count +
      ' file(s).' +
      (report.transaction ? ' Transaction ' + report.transaction : '')
    );
  const s = report.summary;
  const header =
    report.command +
    ' | ' +
    report.stack +
    ' | ' +
    s.scannedFiles +
    ' files | ' +
    s.plannedEdits +
    ' proposed, ' +
    s.appliedEdits +
    ' applied; ' +
    s.skippedFiles +
    ' skipped.';
  const coverage = report.coverageFingerprint.complete
    ? 'coverage complete within scan scope'
    : 'coverage incomplete: ' + report.absenceProof.incompleteReasons.join(', ');
  const lines = [header, coverage, ...report.controls.map((c) => c.id + '  ' + c.status + '  ' + c.title)];
  for (const c of report.candidates) lines.push('candidate ' + c.file + ':' + c.line);
  for (const f of report.findings) lines.push('review ' + f.file + ':' + f.line + ' ' + f.message);
  for (const sk of report.skipped)
    lines.push('skipped ' + sk.file + ' [' + (sk.reasonCode || 'unreadable') + '] — ' + sk.reason);
  if (report.transaction) lines.push('Local change set ' + report.transaction);
  if (report.hndlInventory) {
    const h = report.hndlInventory.summary;
    lines.push(
      'HNDL inventory: ' + h.total + ' long-term item(s), ' + h.pqProtected + ' PQ-protected, ' + h.unprotected + ' unprotected.',
    );
    for (const item of report.hndlInventory.items) {
      lines.push('hndl ' + item.file + ' [' + item.category + '] ' + (item.pqProtected ? 'pq-protected' : 'unprotected'));
    }
  }
  lines.push('Use --json for evidence, next actions and verification for all 73 controls.');
  return lines.join('\n');
}
function main(argv) {
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log(usage);
    return;
  }
  const [command, ...rest] = argv;
  try {
    const opts = parseOptions(
      rest,
      ['--project', '--before', '--after', '--timing-series'],
      ['--json', '--fail-on-candidate', '--fail-on-incomplete'],
    );
    if (opts['--timing-series'] && command !== 'check') {
      const err = new Error('--timing-series is for check only');
      err.code = 'INVALID_OPTIONS';
      throw err;
    }
    if (command === 'diff') {
      if (opts['--project'] || opts['--fail-on-candidate'] || opts['--fail-on-incomplete']) {
        const err = new Error('diff only accepts --before, --after, and --json');
        err.code = 'INVALID_OPTIONS';
        throw err;
      }
      const report = runDiff(opts['--before'], opts['--after']);
      console.log(opts['--json'] ? JSON.stringify(report, null, 2) : format(report));
      return;
    }
    if (opts['--before'] || opts['--after']) {
      const err = new Error('--before and --after are for diff only');
      err.code = 'INVALID_OPTIONS';
      throw err;
    }
    for (const flag of ['--fail-on-candidate', '--fail-on-incomplete']) {
      if (opts[flag] && command !== 'check') {
        const err = new Error(flag + ' is for check only');
        err.code = 'INVALID_OPTIONS';
        throw err;
      }
    }
    const timingSeries = opts['--timing-series'] ? loadTimingSeriesFile(path.resolve(opts['--timing-series'])) : undefined;
    const report = runDefense(command, opts['--project'], timingSeries ? { timingSeries } : {});
    console.log(opts['--json'] ? JSON.stringify(report, null, 2) : format(report));
    if (opts['--fail-on-incomplete'] && !report.coverageFingerprint.complete) process.exitCode = 3;
    else if (opts['--fail-on-candidate'] && report.summary.plannedEdits) process.exitCode = 2;
  } catch (e) {
    const errorCode = typeof e.code === 'string' ? e.code : 'ENGINE_ERROR';
    const nextLegalSteps = nextLegalStepsFor(errorCode);
    console.error(
      argv.includes('--json')
        ? JSON.stringify({ error: e.message, errorCode, nextLegalSteps })
        : e.message + '\nNext legal steps: ' + nextLegalSteps.join(' '),
    );
    process.exitCode = 1;
  }
}
if (require.main === module) main(process.argv.slice(2));
module.exports = { runDefense, runDiff, parseOptions, format, nextLegalStepsFor, NEXT_LEGAL_STEPS, buildHndlInventory, loadTimingSeriesFile };
