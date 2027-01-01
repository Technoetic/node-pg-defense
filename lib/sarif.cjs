'use strict';

// SARIF 2.1.0, the exchange format that code-scanning pages, editors and CI tools read. It carries the
// same warnings as the text report. File paths are relative to the root of the Git repository, where such
// pages look for them, or to the scanned package when there is none. The document holds no path of the
// machine that made it.

const fs = require('node:fs');
const path = require('node:path');
const { CANDIDATE_ADVICE, STATEMENT, historyNote, ignoreRulesNote, internalErrorLines } = require('./report-text.cjs');
const { showHidden } = require('./unicode.cjs');
const { SQL_LIST, filesOf } = require('./internal-errors.cjs');
const { noteOf, rowLine, siteLine } = require('./site-findings.cjs');
const { CANDIDATE_MESSAGE, candidateWarnings, isOrdinaryCrypto, kindOf, titleOf, versionNotKnown } = require('./warning-kind.cjs');

const INFO = 'https://github.com/Technoetic/node-pg-defense';
// A control on post-quantum cryptography that finds a mistake in ordinary encryption gets a rule of its
// own for it, with its own title: a reader who filters post-quantum rules out still sees the mistake.
// A version that could not be read is kept apart from the known holes in the same way.
function ruleId(finding) {
  if (versionNotKnown(finding)) return 'NPD30/version-not-seen';
  return `NPD${finding.control}${isOrdinaryCrypto(finding) ? '/encryption' : ''}`;
}
const uriOf = (file) => file.split('/').map(encodeURIComponent).join('/');

// 'packages/api/' for a package inside a repository, '' at its root and without one.
function repositoryPrefix(project) {
  const root = fs.realpathSync.native(project);
  for (let dir = root; ; dir = path.dirname(dir)) {
    if (fs.existsSync(path.join(dir, '.git'))) {
      const inside = path.relative(dir, root).replace(/\\/g, '/');
      return inside && inside + '/';
    }
    if (path.dirname(dir) === dir) return '';
  }
}

function place(file, line) {
  return [
    {
      physicalLocation: {
        artifactLocation: { uri: uriOf(file), uriBaseId: '%SRCROOT%' },
        // The format knows no line 0, and a reader refuses the whole file because of one.
        region: { startLine: Math.max(1, line) },
      },
    },
  ];
}

// The places to check of the SQL list and the rows picked without the customer are no warnings. They are written as notes, and only with --all.
function toSarif(report, { postQuantum = false, all = false, prefix = '' } = {}) {
  const { sites, files, complete } = report.sqlSites;
  const wanted = [
    ...candidateWarnings(report.candidates),
    ...report.findings.filter((f) => kindOf(f) === 'warning' || (postQuantum && kindOf(f) === 'post_quantum')),
    ...(all ? sites.filter((s) => s.level === 'check' && !s.automaticEdit).map((s) => ({ file: s.file, line: s.line, control: s.control, message: `To check: ${siteLine(s, showHidden)}`, level: 'note' })) : []),
    ...(all ? report.rowScope.places.map((p) => ({ file: p.file, line: p.line, control: p.control, message: `To check: ${rowLine(p, showHidden)}`, level: 'note' })) : []),
  ];
  const first = new Map(wanted.map((f) => [ruleId(f), f]));
  const rules = [...first].sort(([a], [b]) => (a < b ? -1 : 1)).map(([id, f]) => ({
    id,
    shortDescription: { text: titleOf(f) },
    fullDescription: { text: `${titleOf(f)}. ${STATEMENT}` },
    helpUri: `${INFO}/blob/main/docs/controls.md`,
    defaultConfiguration: { level: 'warning' },
    properties: { tags: kindOf(f) === 'post_quantum' ? ['security', 'post-quantum'] : ['security'] },
  }));
  const indexOf = new Map(rules.map((r, i) => [r.id, i]));
  const o = report.overview;
  const notes = [ignoreRulesNote(o), historyNote(o)].filter(Boolean);
  if (o.filesReadByKind.typescript)
    notes.push(`In ${o.filesReadByKind.typescript} TypeScript file(s) the rules outside the SQL list compare words only.`);
  const { internalErrors = [] } = report;
  if (!complete && !internalErrors.some((e) => e.step === SQL_LIST)) notes.push('The list of places where SQL text is built is not complete: the analysis stopped at a limit or could not parse a file.');
  if (files.leftOutAsTests.length) notes.push(`${files.leftOutAsTests.length} test file(s) were left out of the SQL list.`);
  if (o.filesNotParsed) notes.push(`${o.filesNotParsed} JavaScript file(s) could not be parsed.`);
  if (o.filesSkipped) notes.push(`${o.filesSkipped} file(s) were skipped.`);
  if (o.notRead.total) notes.push(`${o.notRead.total} folder(s) or file(s) were left out by name.`);
  notes.push('SQL text is followed through the functions and files of the package, but not into installed packages.');
  // An error of this tool comes first and names its files as the results do.
  const failures = internalErrors.length ? [{ level: 'error', message: { text: internalErrorLines(internalErrors).join(' ') }, locations: filesOf(internalErrors).flatMap((file) => place(prefix + file, 1)) }] : [];
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'node-pg-defense',
            semanticVersion: report.scanFingerprint.rulesetVersion,
            informationUri: INFO,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            toolExecutionNotifications: [...failures, ...notes.map((text) => ({ level: 'note', message: { text } }))],
          },
        ],
        results: wanted.map((f) => ({
          ruleId: ruleId(f),
          ruleIndex: indexOf.get(ruleId(f)),
          level: f.level ?? 'warning',
          message: { text: (f.message === CANDIDATE_MESSAGE ? CANDIDATE_ADVICE : showHidden(f.message)) + noteOf(f, sites) },
          locations: place(prefix + f.file, f.line),
        })),
      },
    ],
  };
}

module.exports = { toSarif, repositoryPrefix };
