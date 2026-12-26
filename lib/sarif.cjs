'use strict';

// SARIF 2.1.0, the exchange format that code-scanning pages, editors and CI tools read. It carries the
// same warnings as the text report. File paths are relative to the root of the Git repository, where such
// pages look for them, or to the scanned package when there is none. The document holds no path of the
// machine that made it.

const fs = require('node:fs');
const path = require('node:path');
const { isPostQuantum, controlTitle } = require('./controls.cjs');
const { EDIT_CHECK, STATEMENT, kindOf, visible } = require('./report-text.cjs');

const INFO = 'https://github.com/Technoetic/node-pg-defense';
const ruleId = (control) => 'NPD' + control;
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
        region: { startLine: line },
      },
    },
  ];
}

function toSarif(report, { postQuantum = false, prefix = '' } = {}) {
  const wanted = report.findings.filter((f) => kindOf(f) === 'warning' || (postQuantum && kindOf(f) === 'post_quantum'));
  const used = new Set([...wanted.map((f) => f.control), ...report.candidates.map((c) => c.control)]);
  const rules = report.controls
    .filter((c) => used.has(c.id))
    .map((c) => ({
      id: ruleId(c.id),
      shortDescription: { text: controlTitle(c.id) },
      fullDescription: { text: `${controlTitle(c.id)}. ${STATEMENT}` },
      helpUri: `${INFO}/blob/main/docs/controls.md`,
      defaultConfiguration: { level: 'warning' },
      properties: { tags: isPostQuantum(c.id) ? ['security', 'post-quantum'] : ['security'] },
    }));
  const indexOf = new Map(rules.map((r, i) => [r.id, i]));
  const result = (control, text, file, line) => ({
    ruleId: ruleId(control),
    ruleIndex: indexOf.get(ruleId(control)),
    level: 'warning',
    message: { text },
    locations: place(prefix + file, line),
  });
  const o = report.overview;
  const notes = [];
  if (o.filesReadByKind.typescript)
    notes.push(`SQL text in ${o.filesReadByKind.typescript} TypeScript file(s) was not analysed.`);
  if (o.filesNotParsed) notes.push(`${o.filesNotParsed} JavaScript file(s) could not be parsed.`);
  if (o.filesSkipped) notes.push(`${o.filesSkipped} file(s) were skipped.`);
  if (o.notRead.total) notes.push(`${o.notRead.total} folder(s) or file(s) were left out by name.`);
  notes.push('Calls through helper functions and values from other files are not followed.');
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
            toolExecutionNotifications: notes.map((text) => ({ level: 'note', message: { text } })),
          },
        ],
        results: [
          ...wanted.map((f) => result(f.control, visible(f.message), f.file, f.line)),
          ...report.candidates.map((c) =>
            result(
              c.control,
              `The value is written into the SQL text. ${report.command === 'apply' ? 'It was changed to a bound value.' : 'The apply command can bind it.'} ${EDIT_CHECK}`,
              c.file,
              c.line,
            ),
          ),
        ],
      },
    ],
  };
}

module.exports = { toSarif, repositoryPrefix };
