'use strict';

// Coverage is independent of source content. A digest keeps clean paths out of the
// report, but a guessed path can be checked. This is not anonymisation or a signature.
const { createHash } = require('node:crypto');
const { SKIP_REASONS } = require('./workspace.cjs');

const SCHEMA = 'node-pg-defense/coverage-fingerprint/v1';
const PARSE = 'js_parse_incomplete';
const TYPESCRIPT = 'typescript_token_fallback_only';
const LOCKFILE = 'unchecked_pnpm_or_yarn_lockfile';
const INTERNAL = 'internal_error'; // an error that nobody expected stopped one of the rules in this file, or all of it
const statuses = new Set(['read', PARSE, TYPESCRIPT, LOCKFILE, INTERNAL, ...Object.keys(SKIP_REASONS).map((s) => 'skipped:' + s)]);
const hash = (text) => createHash('sha256').update(text).digest('hex');
const normalize = (file) => file.replace(/\\/g, '/');
const pathId = (file) => hash(normalize(file));

function fileLimitation(file) {
  if (/\.[cm]?tsx?$/i.test(file)) return TYPESCRIPT;
  if (/(?:^|[\\/])(?:pnpm-lock\.yaml|yarn\.lock)$/i.test(file)) return LOCKFILE;
  return null;
}

function skippedStatus(reasonCode) {
  return 'skipped:' + (Object.hasOwn(SKIP_REASONS, reasonCode) ? reasonCode : 'unreadable');
}

function fingerprint(entries) {
  const paths = Object.fromEntries([...entries].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
  const complete = Object.values(paths).every((s) => s === 'read');
  return { schema: SCHEMA, sha256: hash(JSON.stringify([SCHEMA, paths])), complete, paths };
}

function computeCoverageFingerprint({ files = [], skipped = [], parseFailedPaths = [], internalErrorPaths = [] } = {}) {
  const failed = new Set(Array.from(parseFailedPaths, normalize));
  const broken = new Set(Array.from(internalErrorPaths, normalize));
  const entries = new Map();
  for (const { path } of files) {
    entries.set(pathId(path), broken.has(normalize(path)) ? INTERNAL : fileLimitation(path) || (failed.has(normalize(path)) ? PARSE : 'read'));
  }
  for (const { file, reasonCode } of skipped) entries.set(pathId(file), skippedStatus(reasonCode));
  return fingerprint(entries);
}

function invalidCoverage() {
  // Do not echo untrusted report values or file names.
  const err = new Error('Invalid or inconsistent coverage fingerprint. Regenerate the check report.');
  err.code = 'INVALID_REPORT';
  throw err;
}

function rulesetAtLeast(report, minor) {
  const version = /^(\d+)\.(\d+)\./.exec(report.scanFingerprint?.rulesetVersion || '');
  return Boolean(version) && (Number(version[1]) > 0 || Number(version[2]) >= minor);
}

const requiresCoverage = (report) => rulesetAtLeast(report, 26);

// Until v0.31 this field repeated "no known gap in the selected files", which its name does not say.
// Since v0.32 it is always false: a scan cannot prove that something is absent everywhere.
const absenceValue = (report, complete) => (rulesetAtLeast(report, 32) ? false : complete);

function verifiedCoverage(report) {
  const fp = report.coverageFingerprint;
  if (fp?.schema !== SCHEMA || !fp.paths || typeof fp.paths !== 'object' || Array.isArray(fp.paths)) invalidCoverage();
  const entries = Object.entries(fp.paths);
  if (entries.some(([id, s]) => !/^[0-9a-f]{64}$/.test(id) || !statuses.has(s))) invalidCoverage();
  const verified = fingerprint(entries);
  if (fp.sha256 !== verified.sha256 || fp.complete !== verified.complete) invalidCoverage();

  // Cross-check fields present in CLI reports. The digest detects stale/mixed
  // metadata, not intentional replacement of a report by its author.
  const reasonCounts = new Map();
  const limits = new Set();
  let skipped = 0;
  for (const [, status] of entries) {
    if (status.startsWith('skipped:')) {
      const code = status.slice('skipped:'.length);
      reasonCounts.set(code, (reasonCounts.get(code) || 0) + 1);
      limits.add('skipped_files_present');
      skipped++;
    } else if (status !== 'read') {
      limits.add(status);
    }
  }
  const read = entries.length - skipped;
  const sameIfPresent = (value, expected) => value === undefined || value === expected;
  const proof = report.absenceProof;
  // Two scans can have identical counts and limitations on different paths.
  // Bind the absence proof to this inventory before consulting either one.
  if ((requiresCoverage(report) || proof?.coverageSha256 !== undefined) && proof?.coverageSha256 !== fp.sha256) {
    invalidCoverage();
  }
  const counts = report.summary?.skippedByReason;
  if (counts !== undefined && (
    !counts || typeof counts !== 'object' || Array.isArray(counts) ||
    Object.keys(counts).length !== reasonCounts.size ||
    [...reasonCounts].some(([code, count]) => counts[code] !== count)
  )) invalidCoverage();
  const reasons = proof?.incompleteReasons;
  if (reasons !== undefined && (
    !Array.isArray(reasons) || reasons.length !== limits.size ||
    new Set(reasons).size !== limits.size || reasons.some((value) => !limits.has(value))
  )) invalidCoverage();
  const layers = proof?.layers;
  if (
    !sameIfPresent(report.summary?.scannedFiles, read) ||
    !sameIfPresent(report.summary?.skippedFiles, skipped) ||
    !sameIfPresent(report.scanFingerprint?.fileCount, read) ||
    !sameIfPresent(proof?.absentEverywhereIsProven, absenceValue(report, fp.complete)) ||
    !sameIfPresent(proof?.noKnownGapInSelectedFiles, fp.complete) ||
    (layers?.jsAst !== undefined && (layers.jsAst === 'partial') !== limits.has(PARSE)) ||
    (layers?.tsFallback !== undefined && (layers.tsFallback === 'fallback_only') !== limits.has(TYPESCRIPT)) ||
    (layers?.advisories !== undefined && (layers.advisories === 'partial') !== limits.has(LOCKFILE))
  ) invalidCoverage();
  if (report.skipped !== undefined) {
    if (!Array.isArray(report.skipped) || report.skipped.length !== skipped) invalidCoverage();
    const seen = new Set();
    for (const item of report.skipped) {
      if (typeof item?.file !== 'string' || !Object.hasOwn(SKIP_REASONS, item.reasonCode)) invalidCoverage();
      const id = pathId(item.file);
      if (seen.has(id) || verified.paths[id] !== skippedStatus(item.reasonCode)) invalidCoverage();
      seen.add(id);
    }
  }
  // A finding must have come from an input the scanner actually read.
  // Partial parsers can still produce positive observations on that input.
  const observed = new Set();
  if (Array.isArray(report.findings)) {
    for (const finding of report.findings) {
      const file = finding?.file;
      if (!file || typeof file !== 'string') invalidCoverage();
      if (observed.has(file)) continue;
      observed.add(file);
      const status = verified.paths[pathId(file)];
      if (!status || status.startsWith('skipped:')) invalidCoverage();
      if (status === INTERNAL) continue;
      if (status === PARSE ? !/\.[cm]?jsx?$/i.test(file) : status !== (fileLimitation(file) || 'read')) {
        invalidCoverage();
      }
    }
  }
  return {
    sha256: verified.sha256,
    limitation(file) {
      const status = verified.paths[pathId(file)];
      return status === 'read' ? null : status || 'not_in_scan';
    },
  };
}

function coverageForReport(report) {
  // An internal error took the inventory itself, so nothing can be said about a file that the other report knows.
  if (report.coverageFingerprint === null && Array.isArray(report.internalErrors) && report.internalErrors.length)
    return { sha256: null, limitation: () => INTERNAL };
  if (Object.hasOwn(report, 'coverageFingerprint')) return verifiedCoverage(report);
  // A missing inventory on a version that writes one is a broken report.
  if (requiresCoverage(report) || report.absenceProof?.coverageSha256 !== undefined) invalidCoverage();
  // Older reports carry individual skips and, at best, layer-wide limitations.
  // Scope equality cannot be inferred from equality of content fingerprints.
  const skipped = new Map();
  if (Array.isArray(report.skipped)) {
    for (const item of report.skipped) {
      if (typeof item?.file === 'string') skipped.set(normalize(item.file), skippedStatus(item.reasonCode));
    }
  }
  const proof = report.absenceProof;
  const reasons = new Set(Array.isArray(proof?.incompleteReasons) ? proof.incompleteReasons : []);
  if (proof?.layers?.jsAst === 'partial') reasons.add(PARSE);
  if (proof?.layers?.tsFallback === 'fallback_only') reasons.add(TYPESCRIPT);
  if (proof?.layers?.advisories === 'partial') reasons.add(LOCKFILE);
  const known = new Set(['skipped_files_present', PARSE, TYPESCRIPT, LOCKFILE]);
  const unknownPartial =
    (reasons.has('skipped_files_present') && !skipped.size) ||
    report.summary?.skippedFiles > skipped.size ||
    (proof?.absentEverywhereIsProven === false && !reasons.size) ||
    [...reasons].some((reason) => !known.has(reason));
  return {
    sha256: null,
    limitation(file) {
      if (skipped.has(file)) return skipped.get(file);
      if (unknownPartial) return 'legacy_partial';
      if (/\.[cm]?jsx?$/i.test(file) && reasons.has(PARSE)) return PARSE;
      const limit = fileLimitation(file);
      return reasons.has(limit) ? limit : null;
    },
  };
}

module.exports = { computeCoverageFingerprint, coverageForReport, fileLimitation };
