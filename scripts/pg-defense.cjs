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
const { hybridGroupSettings } = require('../lib/tls-groups.cjs');
const { buildOverview, commandLine, formatReport, formatDiff, historyNote, internalErrorLines } = require('../lib/report-text.cjs');
const { errorLines, plainSarif, plainText } = require('../lib/report-plain.cjs');
const { HELD_BACK_MESSAGE, kindOf } = require('../lib/warning-kind.cjs');
const { LIST_ONLY, buildSqlSites, siteWarnings } = require('../lib/site-findings.cjs');
const { listSqlSites } = require('../lib/sql-sites.cjs');
const { FILE_LIST, InternalErrors, OUTPUT, READ_ONLY_SETTING, REPORT, arePackagesHidden, readsAllFiles } = require('../lib/internal-errors.cjs');
const { toSarif, repositoryPrefix } = require('../lib/sarif.cjs');
const { scanProject, missingDriver, atomicApply, editBlocker, restoreLatest, historyNotUsed, sizeLimit } = require('../lib/workspace.cjs');

const MAX_DIFF_REPORT_BYTES = 16 * 1024 * 1024;
const usage = `node scripts/pg-defense.cjs <command> [options]

check --project <package-directory>    read the package and report; changes nothing
  --all                   every line and the checklist (the default report stays below 10 KB)
  --pqc                   include the post-quantum checks
  --json                  full data
  --sarif                 warnings in SARIF 2.1.0 for code-scanning pages and editors; --all adds places to check as notes
  --fail-on-warning       exit 4 when there is a warning (post-quantum only with --pqc)
  --fail-on-candidate     exit 2 when a warning can be edited automatically
  --fail-on-incomplete    exit 3 when a selected file was skipped or not analysed
                          each of the three: exit 3 when an internal error of this tool left a gap in the report
  --timing-series <file>  timing data for the periodic-signal block of --json
apply --project <package-directory>    make the automatic edits; commit your work first
  --all, --pqc, --json
restore --project <package-directory>  undo the last apply
  --own-history           also a change set of v0.34.0 or earlier; only when you ran that apply here yourself
  --json
diff --before <before.json> --after <after.json>   compare two check --json reports
  --all, --json
  --fail-on-new-warning   exit 4 when the later report has a warning that the earlier one does not have, and exit 3
                          when an internal error of this tool left a gap in the later report
  --pqc                   count post-quantum warnings for that exit code as well

readiness --evidence <file>           check a dated, redacted operations inventory and drill results
shield-replay --evidence <file>       replay a labelled request timeline locally, without sending requests
  --trust <request> --signature <file> require a fresh ML-DSA-65 signature for this command (Node 24.8+)
  --json                  derived counts only, without identifiers or event times
  --strict                exit 3 for incomplete evidence, 4 for gaps (3 first). See docs/operations.md.

Exit codes: 0 done, 1 error, 2 possible edit, 3 incomplete, 4 warning. Of 2, 3 and 4 the first match of 3, 4, 2 counts.`;
const MAX_TIMING_SERIES_BYTES = 4 * 1024 * 1024;
// Each part of a name can be read in one way only. With a second way the time for a name such as
// nginx-------! doubles with every character.
const PROXY_FILE =
  /(?:^|\/)(?:pgbouncer\.ini|nginx(?:[.-][\w-]+(?:\.[\w-]+)*)?\.conf|haproxy(?:[.-][\w-]+(?:\.[\w-]+)*)?\.cfg|envoy(?:[.-][\w-]+(?:\.[\w-]+)*)?\.ya?ml)$/i;

// v0.27.0: opt-in offline timing series for periodicTimingSignal (check --timing-series <file>).
// Accepts a JSON array of {id, timestampsMs[], durationsMs[]} or {series:[...]}; no network probe.
function loadTimingSeriesFile(filePath) {
  if (typeof filePath !== 'string' || !filePath) {
    const err = new Error('--timing-series requires a JSON file path');
    err.code = 'INVALID_OPTIONS';
    throw err;
  }
  const requireSmallFile = (stat) => {
    if (stat.isFile() && stat.size <= MAX_TIMING_SERIES_BYTES) return;
    const err = new Error('--timing-series must be a regular JSON file within 4 MiB');
    err.code = 'INVALID_REPORT';
    throw err;
  };
  let raw;
  let fd;
  try {
    requireSmallFile(fs.lstatSync(filePath));
    fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    requireSmallFile(fs.fstatSync(fd));
    raw = fs.readFileSync(fd, 'utf8');
  } catch (e) {
    if (e && e.code === 'INVALID_REPORT') throw e;
    const err = new Error('Unable to read --timing-series file');
    err.code = 'INVALID_REPORT';
    throw err;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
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
      'check also reads a package that names no driver when it holds SQL text or database calls; apply needs the driver.',
    ],
    FILE_LIMIT_EXCEEDED: [
      'Pass a narrower Node.js package directory with at most 15,000 eligible files.',
    ],
    BUDGET_EXCEEDED: [
      'Pass a narrower Node.js package directory within the 64 MiB scan budget.',
    ],
    GIT_REQUIRED: [
      'Git has to be installed. If you trust the project, run git status in the package directory once and solve what it reports. In a partial clone that also fetches a missing object; this tool does not let Git fetch it. Then run this command again.',
      'After check or apply: otherwise work in a copy in which every .git was deleted, also in subfolders. Ignored files are read there as well.',
      'After restore: a copy does not help, because a change set is used only in the folder in which it was made. If Git cannot be made to work there, compare the sources with the .bak files in .node-pg-defense/<change set>/, which are the sources before that apply, and take the edits back by hand.',
    ],
    LOCK_PRESENT: [
      'Check whether the named process still runs on the named host, and wait while it does. If writer.lock is gone after that, the named run has finished by itself; if it was a restore, do not run restore again.',
      'Only after it has ended, delete .node-pg-defense/writer.lock and nothing else in that folder. Then run the command that was stopped again.',
      'After apply: run node scripts/pg-defense.cjs apply --project <package-directory> again. Run restore only if apply then stops with "An unfinished change set needs restore"; otherwise restore takes back the last finished apply.',
      'After restore: run node scripts/pg-defense.cjs restore --project <package-directory> again, but not if the error above says that its change set is already restored.',
    ],
    UNFINISHED_CHANGESET: [
      'If a file is named, close the program that holds it open, or keep a copy of a later edit and take it out of the file.',
      'Then run node scripts/pg-defense.cjs restore --project <package-directory>; it takes back only the unfinished change set. If it stops, run it again.',
      'Once it prints Restored, do not run it again: the next restore takes back the finished apply before it. Run apply again if you still want the edits.',
    ],
    FILE_MISSING: [
      'The named file was deleted, moved or renamed after this tool read or wrote it.',
      'After apply: run check again, then apply.',
      'After restore: put the file back under its old path, or copy the .bak file named in the error to that path, and run restore again. Then move or delete it again if you want.',
    ],
    NOTHING_TO_READ: [
      'Run git check-ignore -v package.json in the package directory to see the ignore rule that leaves it out.',
      'If the directory is build output, pass the source package instead. Otherwise change the rule, or check a copy outside the repository.',
      'If no rule is shown, check that you may open the directory and its files.',
    ],
    CONFLICT_CHANGED: [
      'The named files were changed after this tool read or wrote them, so nothing was overwritten.',
      'After apply: run check again, then apply; both read the files as they are now.',
      'After restore: keep a copy of the later edits, take them out of the named files, run restore again, then put them back.',
    ],
    HISTORY_ORIGIN_UNKNOWN: [
      'Use the command in the error only when you ran that apply in this folder yourself. It takes back the named change set.',
      'If .node-pg-defense/ came with the project, in a clone or an archive, do not use it: a change set decides what is written to the sources. apply and check work without it.',
      'An assistant has to ask the user first and must not add --own-history by itself.',
    ],
    BACKUP_INTEGRITY: [
      'Do not overwrite source files; inspect .node-pg-defense/ backups and recover originals from git.',
    ],
    INVALID_JOURNAL: [
      'The journal of the named change set is damaged. Move its folder out of .node-pg-defense/ and keep it. Apply can then be run again.',
      'Some sources can still hold the edits of that change set. To take them back, compare the sources with the .bak files in the folder, which are the sources before that apply, before you take anything from git.',
      'Run restore again only to take back another change set: without the damaged folder it takes back the last finished apply that is left.',
    ],
    UNSAFE_STATE_DIR: [
      'Inspect .node-pg-defense/ for unexpected files or symlinks before retrying apply or restore.',
    ],
    UNSAFE_PATH: [
      'Ensure all target paths stay inside the package root without symlinks or special filenames.',
      'For a hard-linked or read-only file named in the error, remove the second name or the read-only attribute, or edit the file by hand.',
    ],
    DUPLICATE_TARGET: [
      'Ensure each target file path appears at most once in a single apply change set.',
    ],
    OVERSIZED_EDIT: [
      'Keep refactored source files within the 4 MiB recoverable size limit or edit the file manually.',
    ],
    FILE_NOT_ANALYSED: [
      'Run node scripts/pg-defense.cjs check --project <package-directory>. It shows what was found in the other files, and what to put into a bug report.',
      'Until this is fixed, edit the places that check names by hand.',
    ],
    INVALID_APPEND_LINE: [
      'Ensure append-only event log lines are non-empty UTF-8 without embedded newlines, CR, or NUL bytes.',
    ],
    EVIDENCE_AUTH_FAILED: [
      'Check the independent reviewer request, issuer, clock and signed bytes. Do not retry without verification.',
    ],
    PQC_UNSUPPORTED_RUNTIME: [
      'Use a patched Node.js 24.8+ with a native ML-DSA-65 provider. Keep signature verification enabled.',
    ],
    INVALID_REPORT: [
      'For readiness or shield-replay, check the evidence schema and bounds in docs/operations.md.',
      'Pass the files that check --json wrote to --before and --after. UTF-8 and UTF-16 both work.',
      'If a file was changed or cut off, write it again with check --json.',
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

// check --json writes ASCII only, but the redirection of Windows PowerShell 5.1 stores it as UTF-16 with a
// byte order mark, and some editors add a mark to UTF-8.
function decodeJsonFile(raw) {
  if (raw[0] === 0xff && raw[1] === 0xfe) return raw.toString('utf16le', 2);
  return raw.toString('utf8').replace(/^\ufeff/, '');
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
    raw = decodeJsonFile(fs.readFileSync(fd));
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

// The source with its edits, or why it is not edited. An edit that cannot be right is a fault of this tool.
function editedSource(f, edits) {
  let after = '',
    last = 0;
  for (const e of edits) {
    if (e.start < last || e.end <= e.start || e.end > f.text.length)
      throw Error('Overlapping or invalid edit in ' + f.path);
    after += f.text.slice(last, e.start) + e.replacement;
    last = e.end;
  }
  after += f.text.slice(last);
  if (Buffer.byteLength(after) > sizeLimit)
    return { problem: 'The result would exceed the recoverable file size; review manually.' };
  const replay = analyzeSource(after, f.path);
  // The edited text is parsed again to check the edit. That parse can stop at a limit, at the
  // step budget or at the stack where the parse of the original did not, because the edit
  // adds a few tokens. The edit is then not planned and the file is left for a manual review;
  // any other failure of the check is a fault of the edit.
  if (replay.parseLimit)
    return { problem: 'Automatic edit skipped because the edited source could not be checked within the parser limits; review it manually.' };
  if (replay.edits.length || replay.parseFailed || replay.findings.some((x) => x.kind === 'notice'))
    throw Error('Edit validation failed for ' + f.path);
  return { after };
}

// What apply reports is what its reader checks the edits against, and a part of it is missing.
function notAnalysed(errors, files) {
  const err = new Error(internalErrorLines(errors, 'apply').join(' '));
  err.code = 'FILE_NOT_ANALYSED';
  err.files = files;
  return err;
}

function runDefense(command, project, opts = {}) {
  if (!project) {
    const err = new Error('Choose an explicit application package with --project');
    err.code = 'INVALID_OPTIONS';
    throw err;
  }
  if (command === 'restore') {
    try {
      return { schemaVersion: 1, command, ...restoreLatest(path.resolve(project), { ownHistory: Boolean(opts.ownHistory) }) };
    } catch (err) {
      if (err.code === 'HISTORY_ORIGIN_UNKNOWN')
        err.message += ` If you ran that apply here yourself, take it back with: ${commandLine('restore', project, '--own-history')}`;
      throw err;
    }
  }
  if (!['check', 'apply'].includes(command)) {
    const err = new Error(usage);
    err.code = 'INVALID_OPTIONS';
    throw err;
  }
  // An error in one step of one file costs that step, and the report names the file. An error while the report is put
  // together costs that part of it.
  const errors = new InternalErrors();
  // canTransformPg: null when such an error hid whether apply can edit this package.
  const { root, files, skipped, notRead, stack, otherDatabase, canTransformPg, rulesNotUsed } = scanProject(path.resolve(project), errors);
  // Where an error kept the packages from being recognised, nobody knows that the driver is missing.
  const isWithoutDriver = stack === null && !arePackagesHidden(errors.list);
  if (isWithoutDriver && (command === 'apply' || otherDatabase)) throw missingDriver(otherDatabase);
  if (command === 'apply' && rulesNotUsed === 'missing_object') {
    // git diff would not show an edit of a file that Git ignores.
    const err = new Error('Nothing was changed. An object is missing in this Git repository, so its ignore rules cannot be used.');
    err.code = 'GIT_REQUIRED';
    throw err;
  }
  let heldBack = 0; // edits that apply would make if the driver, the lock file and the workspace were clear
  const { sqlSites, rowScope, reads, replaces, followed, markAutomaticEdits } = buildSqlSites(files, { errors });
  // Packages of a monorepo often get the driver from another package. Their SQL is read all the same.
  if (stack === null && !errors.list.length && !sqlSites.sites.length && !sqlSites.calls.found && !files.some((f) => /\.sql$/i.test(f.path)))
    throw missingDriver(null);
  // Server/session-wide read-only surface declared by configuration files (default_transaction_read_only=on).
  // It applies to SQL files scanned in the same project; per-file JS surfaces are detected in js-scan.cjs.
  // A file that an error kept from being read can hold it as well.
  const projectReadOnlySurface = errors.list.some((e) => e.step === FILE_LIST) || files.some((f) => {
    if (!f || typeof f.text !== 'string' || typeof f.path !== 'string') return false;
    if (/\.(?:[cm]?[jt]sx?)$/i.test(f.path)) return false;
    // Such a setting adds warnings to SQL files. When nobody knows whether it is there, they are shown.
    return errors.attempt(f.path, READ_ONLY_SETTING, () => detectConfigReadOnlySurface(f.text), true);
  });
  const changes = [],
    findings = [],
    controlFindings = [];
  const edits = new Map(); // entry of candidates in the report -> where its call ends in the file
  let unicodeFindings = 0;
  const parseFailedPaths = new Set();
  function pushFinding(file, control, line, message, detail) {
    // The list of SQL-building places says more about this call than a rule that sees only the call.
    if (errors.attempt(file, 'rules', () => replaces(message, file, line), false)) return;
    findings.push({ file, control, line, message });
    controlFindings.push(detail ? { file, control, line, detail } : { file, control, line });
  }
  // What the scan did not do in a file. It stays in the list of findings for readers of the JSON report,
  // but it is marked, and neither the warnings nor the evidence of a control count it.
  function pushNotice(file, control, line, message) {
    findings.push({ file, control, line, message, kind: 'notice' });
    controlFindings.push({ file, control, line, evidence: false });
  }
  function inspect(f) {
    const attempt = (run, otherwise) => errors.attempt(f.path, 'rules', run, otherwise);
    const unicodeHits = attempt(() => scanInvisibleUnicode(f.text), null);
    const hasUnicodeHazard = unicodeHits?.length > 0;
    for (const hit of unicodeHits ?? []) {
      unicodeFindings++;
      pushFinding(
        f.path,
        '23',
        hit.line,
        'Hidden bidirectional or invisible Unicode control character detected; inspect raw bytes before approving this file.',
      );
    }
    for (const adv of attempt(() => inspectAdvisories(f.text, f.path), [])) {
      pushFinding(adv.file, adv.control, adv.line, adv.message, adv.detail);
    }
    for (const cfg of attempt(() => inspectConfigSecurity(f.text, f.path), [])) {
      pushFinding(cfg.file, cfg.control, cfg.line, cfg.message, cfg.detail);
    }
    for (const pqc of attempt(() => inspectPqcSecurity(f.text, f.path), [])) {
      pushFinding(pqc.file, pqc.control, pqc.line, pqc.message, pqc.detail);
    }
    if (/\.(?:sql|prisma)$/i.test(f.path)) {
      const sqlFindings = () => {
        const cleanSql = stripInvisibleUnicode(f.text);
        return inspectSqlSecurity(extractSqlStatements(cleanSql), cleanSql.split(/\r\n|\r|\n/), f.path, { readOnlySurface: projectReadOnlySurface });
      };
      for (const sf of attempt(sqlFindings, [])) {
        pushFinding(sf.file, sf.control, sf.line, sf.message, sf.detail);
      }
      return;
    }
    if (!/\.(?:[cm]?[jt]sx?)$/i.test(f.path)) return;
    const jsSec = attempt(() => inspectJsSecurity(f.text, f.path), { findings: [], parsed: true });
    for (const jf of jsSec.findings) {
      pushFinding(jf.file, jf.control, jf.line, jf.message, jf.detail);
    }
    const result = attempt(() => analyzeSource(f.text, f.path), { findings: [], edits: [] });
    if (f.text !== '' && !/\.[cm]?tsx?$/i.test(f.path) && (!jsSec.parsed || result.parseFailed)) {
      parseFailedPaths.add(f.path);
    }
    for (const r of result.findings) {
      if (r.kind === 'notice') {
        if (/\.[cm]?tsx?$/i.test(f.path) && reads(f.path)) continue;
        const listOnly = /\.jsx$/i.test(f.path) && reads(f.path) && followed(f.path);
        pushNotice(f.path, r.control, r.line, listOnly ? LIST_ONLY : r.message);
      }
      else pushFinding(f.path, r.control, r.line, r.message);
    }
    // The scanner and the codemod analysis parse the file separately, and at the edge of the
    // stack one can fail where the other succeeds. When the scanner could not read the tree of
    // a file that is not empty, its tree rules did not run: unless the analysis already asks
    // for a review of the file (it could not parse it either, or it is TypeScript or JSX), the
    // file gets the manual-review finding whatever the other parse did.
    if (!jsSec.parsed && f.text !== '' && !result.findings.some((r) => r.kind === 'notice')) {
      pushNotice(f.path, '01', 1, 'The JavaScript source could not be parsed; review it manually.');
    }
    if (!result.edits.length) return;
    if (unicodeHits === null) return;
    if (hasUnicodeHazard) {
      pushFinding(
        f.path,
        '01',
        result.edits[0].line,
        'Automatic edit skipped because the file contains hidden bidirectional or invisible Unicode control characters; inspect raw bytes and edit manually.',
      );
      return;
    }
    if (canTransformPg === false) {
      heldBack += result.edits.length;
      // A place to look at first is a warning of the list already. One warning for a place is enough.
      const isWarning = (line) => sqlSites.sites.some((s) => s.level === 'first' && s.runs?.file === f.path && s.runs.line === line);
      const open = result.edits.find((e) => !isWarning(e.line));
      if (!open) return;
      pushFinding(f.path, '01', open.line, HELD_BACK_MESSAGE);
      return;
    }
    const edited = errors.attempt(f.path, 'automatic_edit', () => editedSource(f, result.edits), {});
    if (edited.problem) pushFinding(f.path, '01', result.edits[0].line, edited.problem);
    if (edited.after === undefined) return;
    // A hard-linked or protected file is named and left alone; the other files are still edited.
    const blocker = editBlocker(root, f.path);
    if (blocker) {
      pushFinding(
        f.path,
        '01',
        result.edits[0].line,
        'Automatic edit skipped (' + blocker + '); edit this file by hand.',
      );
      return;
    }
    changes.push({ path: f.path, before: f.text, after: edited.after });
    for (const e of result.edits)
      edits.set({ file: f.path, control: e.control, line: e.line, values: e.values, check: 'value_not_already_quote_doubled' }, e.call);
  }
  for (const f of files) errors.attempt(f.path, 'rules', () => inspect(f));
  const locations = [...edits.keys()];
  errors.attempt(null, 'automatic_edit', () => markAutomaticEdits(edits));
  for (const { file, control, line, message, site } of siteWarnings(sqlSites, errors)) {
    findings.push({ file, control, line, message, site });
    controlFindings.push({ file, control, line });
  }
  for (const s of sqlSites.sites) if (s.level === 'check') controlFindings.push({ file: s.file, control: s.control, line: s.line });
  for (const { file, control, line } of rowScope.places) controlFindings.push({ file, control, line });
  // The short report folds these warnings. The mark tells readers of the JSON report which ones they are.
  for (const f of findings) if (errors.attempt(f.file, REPORT, () => kindOf(f)) === 'post_quantum') f.kind = 'post_quantum';
  const warnings = findings.filter((f) => f.kind !== 'notice');
  // A part that cannot be made is null, and the others stay. Without the checklist every control asks for a review.
  const part = errors.part.bind(errors);
  const controls =
    errors.withoutFailing(files, 'checklist', 'controls', (list) => {
      // What was found in a file can set off an error as well as the file itself, so they are left out together.
      const among = new Set(list.map((f) => f.path));
      const [changes, found] = [locations, controlFindings].map((all) => (list.length === files.length ? all : all.filter((f) => among.has(f.file))));
      return assessControls(list, { changes, findings: found });
    }) ?? part('controls', () => assessControls([]), []);
  const inventoryOf = (name, build) => errors.withoutFailing(files, 'inventory', name, build);
  const hndlInventory = inventoryOf('hndlInventory', buildHndlInventory);
  const advisoryVintage = part('advisoryVintage', () => assessAdvisoryVintage());
  const cbom = { ...inventoryOf('pqcFeasibility', buildCbom), tlsHybridGroupSettings: inventoryOf('pqcFeasibility', hybridGroupSettings) ?? [] };
  const positiveControl = part('positiveControl', () =>
    runPositiveControlCanary({ analyzeSource, inspectJsSecurity, inspectPqcSecurity, inspectAdvisories, listSqlSites }),
  );
  const driverCoverageCluster = inventoryOf('driverCoverageCluster', (list) => buildDriverCoverageCluster({ files: list }));
  // All files that an error was named for. From here on the report is put together from what was found.
  const internalErrorPaths = [
    ...new Set([
      ...errors.files,
      ...sqlSites.files.notAnalysed.filter((p) => p.reason === 'internal_error').map((p) => p.file),
      ...(errors.list.some(readsAllFiles) ? files.map((f) => f.path) : []),
    ]),
  ].sort();
  for (const file of internalErrorPaths) parseFailedPaths.delete(file);
  const coverageFingerprint = part('coverageFingerprint', () => computeCoverageFingerprint({ files, skipped, parseFailedPaths, internalErrorPaths }));
  const absenceProof = {
    ...part('absenceProof', () => assessAbsenceProof({ files, skipped, parseFailedFiles: parseFailedPaths.size, internalErrorPaths })),
    coverageSha256: coverageFingerprint?.sha256 ?? null,
  };
  const scanFingerprint = part(
    'scanFingerprint',
    () => computeScanFingerprint({ files, version: PKG_VERSION, advisoryBaselineAsOf: advisoryVintage?.asOf }),
    { sha256: null, fileCount: files.length, rulesetVersion: PKG_VERSION },
  );
  const pqcFeasibility = part('pqcFeasibility', () => assessPqcFeasibility({ cbom, findings: warnings, isIncomplete: errors.list.length > 0 }));
  const evidenceTruncation = part('evidenceTruncation', () => computeEvidenceTruncation(controls, [...locations, ...controlFindings]));
  // v0.24.0 offline report contracts: every one is computed from the scan result alone and makes
  // no network or runtime probe. `measured` stays empty here because check has no measurement
  // channel; verify-pqc --kat/--runtime output is the source of measured evidence.
  const replacementChain = part('replacementChain', () => buildReplacementChain({ cbom, findings: warnings }));
  const crossLayerConvergence = part('crossLayerConvergence', () => assessCrossLayerConvergence({ findings: warnings, cbom }));
  const measuredVsPredicted = part('measuredVsPredicted', () => compareMeasuredAndPredicted({ findings: warnings, measured: [] }));
  const neighbourDensityAnomaly = part('neighbourDensityAnomaly', () => scoreNeighbourDensity({ findings: warnings, cbom }));
  // v0.25.0 contracts (BioQ /pathway·/ot_target·/gdsc·/tox_measured·/eggnog·/hprc and AstroQ
  // /freshness·/revisit/ladder shapes). All inputs are the scan result; no network or runtime probe.
  const specificFirstPathway = part('specificFirstPathway', () => buildSpecificFirstPathway({ findings: warnings, cbom, controls }));
  const unitConsensusEnvelope = part('unitConsensusEnvelope', () =>
    buildUnitConsensusEnvelope({ findings: warnings, measurements: listAdvisoryMeasurements(), advisoryVintage, evidenceTruncation }),
  );
  const freshnessRevisitLadder = part('freshnessRevisitLadder', () => buildFreshnessRevisitLadder({ advisoryVintage }));
  // v0.27.0 contracts (BioQ /ot_evidence·/gtex_demography·/codon/health and AstroQ /periodogram·/health
  // shapes). All inputs come from this scan or an explicit offline --timing-series file; no network.
  const evidenceTriangulation = part('evidenceTriangulation', () =>
    buildEvidenceTriangulation({
      findings: warnings, measured: [], cbom, controls,
      subject: { scanSha256: scanFingerprint.sha256, coverageSha256: coverageFingerprint?.sha256 },
    }),
  );
  const cohortBiasSlice = part('cohortBiasSlice', () =>
    buildCohortBiasSlice({
      files,
      findings: warnings,
      controls,
      skipped,
      parseFailed: [...parseFailedPaths],
      minCohortSize: 10,
    }),
  );
  const periodicTimingSignal = part('periodicTimingSignal', () => buildPeriodicTimingSignal({ series: opts.timingSeries || [] }));
  const runtimeProbe = opts.runtimeProbe || null;
  // Before apply writes anything: an error behind it would hide what was changed.
  const overview = part('overview', () =>
    buildOverview({
      files,
      skipped,
      notRead,
      parseFailedPaths,
      findings,
      candidates: locations,
      applied: command === 'apply',
      heldBack,
      sqlSites,
      postgresqlConfirmed: stack !== null,
      rulesNotUsed,
      historyNotUsed: historyNotUsed(root, command),
      internalErrors: errors.list,
    }),
  );
  // It says whether this tool worked, so it comes last.
  const surfaceHealthGate = part('surfaceHealthGate', () =>
    buildSurfaceHealthGate({
      positiveControl,
      coverageFingerprint,
      scanFingerprint,
      advisoryVintage,
      operationalWarnings: collectOperationalWarnings({
        runtime: runtimeProbe,
        baseline:
          advisoryVintage?.status === 'stale'
            ? { reason: 'baseline_stale' }
            : advisoryVintage?.status === 'future'
              ? { reason: 'baseline_date_in_future' }
              : null,
        loopbackTls: null,
      }),
      evidenceTruncation,
      pqcFeasibility,
      runtimeProbe,
      surfaceMarkers: {
        proxy: files.some((f) => PROXY_FILE.test(f.path)),
        auth: files.some((f) => /(?:^|\/)(?:pg_hba\.conf|postgresql(?:\.auto)?\.conf)$/i.test(f.path)),
      },
      hasInternalError: errors.list.length > 0,
    }),
  );
  if (command === 'apply' && errors.list.length) throw notAnalysed(errors.list, internalErrorPaths);
  const tx = command === 'apply' ? atomicApply(root, changes) : null;
  return {
    schemaVersion: 1,
    command,
    stack: stack ?? 'unconfirmed',
    driverEligibleForAutomaticEdit: canTransformPg === true,
    assessment: 'source-before-edit',
    ...(errors.list.length ? { internalErrors: errors.list } : {}),
    overview,
    sqlSites,
    rowScope,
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
    notRead,
    controls,
  };
}
function formatRestore(report, ownHistory) {
  const lines = ['Restored ' + report.count + ' file(s).' + (report.transaction ? ' Transaction ' + report.transaction : '')];
  if (report.removedTemporaryFiles.length)
    lines.push('Removed temporary files of an interrupted run: ' + report.removedTemporaryFiles.join(', '));
  if (report.historyNotUsed) {
    const { changeSets } = report.historyNotUsed;
    lines.push(historyNote(report));
    if (changeSets.some((c) => c.reason === 'made_elsewhere'))
      lines.push('For one that was made in another folder: .node-pg-defense/<change set>/ holds the files as they were before that apply, 0.bak, 1.bak and so on in the order of journal.json. If the project is yours, compare them with the sources and take the edits back by hand.');
    if (ownHistory && changeSets.length)
      lines.push('--own-history does not help there. It is only for a change set of v0.34.0 or earlier that was made in this folder.');
  }
  return lines.join('\n');
}
// An error while the results are written in their usual form leaves a plain list of them, which names the error as well.
function orPlain(report, write, writePlain) {
  if (report.overview === null) return writePlain();
  try {
    return write();
  } catch (error) {
    const errors = new InternalErrors();
    errors.add(error, null, OUTPUT);
    report.internalErrors = [...(report.internalErrors ?? []), ...errors.list];
    return writePlain();
  }
}

function format(report, options) {
  if (report.command === 'diff') return formatDiff(report, options);
  if (report.command === 'restore') return formatRestore(report, options?.ownHistory);
  return orPlain(report, () => formatReport(report, options), () => plainText(report, options));
}

function sarif(report, { project, ...options }) {
  const write = () => toSarif(report, { ...options, prefix: repositoryPrefix(path.resolve(project)) });
  return orPlain(report, write, () => plainSarif(report, options));
}

// JSON in ASCII. The values stay the same, and neither the code page of a console nor a character that is
// invisible or turns the reading direction can change what a reader or a later diff gets.
function toJson(value, indent = 2) {
  return JSON.stringify(value, null, indent).replace(
    /[\u007f-\uffff]/g,
    (ch) => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'),
  );
}

function invalidOptions(message) {
  const err = new Error(message);
  err.code = 'INVALID_OPTIONS';
  throw err;
}

// Which options a command takes. Everything else is refused, so that a gate which was meant to fail a
// build cannot be written after a command that ignores it.
const COMMAND_OPTIONS = Object.freeze({
  readiness: ['--evidence', '--trust', '--signature', '--json', '--strict'],
  'shield-replay': ['--evidence', '--trust', '--signature', '--json', '--strict'],
  check: ['--project', '--timing-series', '--json', '--sarif', '--all', '--pqc', '--fail-on-warning', '--fail-on-candidate', '--fail-on-incomplete'],
  apply: ['--project', '--json', '--all', '--pqc'],
  restore: ['--project', '--json', '--own-history'],
  diff: ['--before', '--after', '--json', '--all', '--pqc', '--fail-on-new-warning'],
});

function requireAllowed(command, opts) {
  const allowed = Object.hasOwn(COMMAND_OPTIONS, command) ? COMMAND_OPTIONS[command] : null;
  if (!allowed) invalidOptions(usage);
  for (const key of Object.keys(opts)) {
    if (allowed.includes(key)) continue;
    const owners = Object.keys(COMMAND_OPTIONS).filter((name) => COMMAND_OPTIONS[name].includes(key));
    invalidOptions(`${key} is for ${owners.join(', ')} only`);
  }
  if (opts['--json'] && opts['--sarif']) invalidOptions('Choose one of --json and --sarif');
}

function exitCodeFor(report, opts) {
  const count = ({ total, postQuantum }) => total + (opts['--pqc'] ? postQuantum : 0);
  // An error of this tool can hide what the option asks about, so that the run must not pass.
  if (report.command === 'diff') {
    if (!opts['--fail-on-new-warning']) return 0;
    return report.diff.internalErrors?.after ? 3 : count(report.diff.newWarnings) ? 4 : 0;
  }
  if (report.command === 'restore') return 0;
  if (report.internalErrors?.length && Object.keys(opts).some((key) => key.startsWith('--fail-on-'))) return 3;
  if (opts['--fail-on-incomplete'] && !(report.coverageFingerprint.complete && report.sqlSites.complete)) return 3;
  if (opts['--fail-on-warning'] && count(report.overview.warnings)) return 4;
  return opts['--fail-on-candidate'] && report.candidates.length ? 2 : 0;
}

function operationResult(command, opts) {
  if (!opts['--evidence']) invalidOptions(command + ' requires --evidence <file>');
  if (opts['--trust'] || opts['--signature']) {
    if (!opts['--trust'] || !opts['--signature']) invalidOptions('Supply --trust and --signature together.');
    return require('../lib/operation-signature.cjs').readSignedOperation(
      command, opts['--evidence'], opts['--signature'], opts['--trust']);
  }
  const doc = require('../lib/operation-input.cjs').readEvidence(opts['--evidence']);
  return command === 'readiness'
    ? require('../lib/readiness.cjs').assessReadiness(doc)
    : require('../lib/request-shield.cjs').replayTraffic(doc);
}

function runOperations(command, opts) {
  const review = command === 'readiness';
  const result = operationResult(command, opts);
  if (!opts['--json'] && result.authentication) {
    console.log('ML-DSA-65 signature verified | freshness: ' + result.authentication.freshness);
  }
  if (opts['--json']) console.log(toJson(result));
  else if (review) {
    const { met, gap, unknown } = result.summary;
    console.log('Submitted observations only as of ' + result.asOf + ' | ' + met + ' met, ' + gap + ' gap, ' + unknown + ' unknown');
    for (const item of result.checks) {
      const detail = item.status === 'met' ? '' : ' ' + item.gaps + ' gap, ' + item.missing + ' missing' +
        (item.missingClasses ? ', ' + item.missingClasses + ' missing traffic class(es)' : '') + '. ' + item.action;
      console.log(item.id + '. ' + item.name + ' [' + item.status + ']' + detail);
    }
  } else {
    console.log('Offline replay [' + result.status + '] | ' + result.seen + ' events, ' + result.wouldBlock + ' would block, ' +
      result.falsePositives + ' false positives, ' + result.missed + ' missed, ' + result.overflows + ' over capacity');
    const measured = result.measured;
    console.log('Separately measured decisions [' + measured.status + '] | ' + measured.observed + ' recorded, ' +
      measured.falsePositives + ' false positives, ' + measured.missed + ' missed, ' + measured.missing + ' missing.');
  }
  if (!opts['--strict']) return 0;
  if (review) {
    if (result.checks.some(item => item.status === 'unknown' || item.missing || item.missingClasses)) return 3;
    return result.summary.gap ? 4 : 0;
  }
  if (!result.normal || !result.unwanted) return 3;
  return result.status === 'gap' ? 4 : 0;
}

function main(argv) {
  // A misplaced help flag must not produce a successful signed CI check.
  if ((argv.includes('--help') || argv.includes('-h')) && !argv.includes('--trust') && !argv.includes('--signature')) {
    console.log(usage);
    return;
  }
  const [command, ...rest] = argv;
  let report;
  try {
    const opts = parseOptions(
      rest,
      ['--evidence', '--trust', '--signature', '--project', '--before', '--after', '--timing-series'],
      ['--strict', '--json', '--sarif', '--all', '--pqc', '--fail-on-warning', '--fail-on-new-warning', '--fail-on-candidate', '--fail-on-incomplete', '--own-history'],
    );
    requireAllowed(command, opts);
    if (command === 'readiness' || command === 'shield-replay') {
      process.exitCode = runOperations(command, opts);
      return;
    }
    if (command === 'diff') report = runDiff(opts['--before'], opts['--after']);
    else {
      const timingSeries = opts['--timing-series'] ? loadTimingSeriesFile(path.resolve(opts['--timing-series'])) : undefined;
      report = runDefense(command, opts['--project'], { ...(timingSeries ? { timingSeries } : {}), ownHistory: opts['--own-history'] });
    }
    const postQuantum = Boolean(opts['--pqc']);
    if (opts['--json']) console.log(toJson(report));
    else if (opts['--sarif']) console.log(toJson(sarif(report, { postQuantum, project: opts['--project'], all: Boolean(opts['--all']) })));
    else console.log(format(report, { all: Boolean(opts['--all']), postQuantum, project: opts['--project'], ownHistory: opts['--own-history'] }));
    // The text report begins with this. A program that reads the other two can miss it, and the exit code can be 0.
    if (report.internalErrors && (opts['--json'] || opts['--sarif'])) console.error(errorLines(report).join('\n'));
    process.exitCode = exitCodeFor(report, opts);
  } catch (e) {
    const errorCode = typeof e.code === 'string' ? e.code : 'ENGINE_ERROR';
    // When apply has edited files and only what it says about them fails, its reader has to know.
    const edited = report?.transaction && command === 'apply' ? { transaction: report.transaction, changedFiles: report.changedFiles } : null;
    if (edited) e.message += `. The files were edited before that: ${edited.changedFiles.join(', ')}. Change set ${edited.transaction}.`;
    const nextLegalSteps = edited ? ['Look at the edits with git diff. The restore command takes them back.'] : nextLegalStepsFor(errorCode);
    console.error(
      argv.includes('--json')
        ? toJson({ error: e.message, errorCode, ...(Array.isArray(e.files) ? { files: e.files } : {}), ...edited, nextLegalSteps }, 0)
        : e.message + '\nNext legal steps: ' + nextLegalSteps.join(' '),
    );
    process.exitCode = 1;
  }
}
if (require.main === module) main(process.argv.slice(2));
module.exports = { notAnalysed, runDefense, runDiff, parseOptions, format, sarif, toJson, exitCodeFor, nextLegalStepsFor, NEXT_LEGAL_STEPS, buildHndlInventory, loadTimingSeriesFile };
