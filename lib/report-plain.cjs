'use strict';

// Stands in for the text report and for SARIF when an error keeps this tool from writing them in their usual form. Every
// result is written with as little code as possible, and nothing is counted, grouped, folded or shortened.

const { showHidden } = require('./unicode.cjs');
const { commandLine, internalErrorLines } = require('./report-text.cjs');

// What the usual form needs can be the very thing that fails.
function attempt(run, otherwise) {
  try {
    return run();
  } catch {
    return otherwise();
  }
}
const inAscii = (text) => String(text).replace(/[^ -~]/g, (ch) => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'));
const visible = (text) => attempt(() => showHidden(text), () => inAscii(text));
const errorLines = (report) =>
  attempt(
    () => internalErrorLines(report.internalErrors, report.command),
    () => [`INTERNAL ERROR: this tool failed, and this report is not complete. Please report: ${inAscii(JSON.stringify(report.internalErrors))}`],
  );

const EDITABLE = 'A value is written into the SQL text here. Check whether the value was already quote-doubled before this line.';
const labelOf = ({ value, place }) => `${value} -> ${place}`;

// Every warning: the places that apply can edit, and the findings that are no notice.
const warningsOf = ({ candidates, findings }) => [
  ...candidates.map((c) => ({ file: c.file, line: c.line, control: c.control, message: EDITABLE })),
  ...findings.filter((f) => f.kind !== 'notice'),
];

function plainText(report, { project = null } = {}) {
  const { candidates, findings, skipped, notRead, sqlSites, rowScope, transaction, summary } = report;
  const line = (label, { file, line: at, control }, text) => `${label} ${visible(file)}:${at} [${control}] ${visible(text)}`;
  const isApply = report.command === 'apply';
  const lines = [
    `node-pg-defense ${report.scanFingerprint.rulesetVersion} ${report.command}`,
    ...errorLines(report),
    '',
    `This is a plain list, because the usual report could not be written. Read ${summary.scannedFiles} file(s), skipped ${skipped.length}.`,
  ];
  if (isApply) {
    const undo = attempt(() => commandLine('restore', project), () => 'the restore command');
    lines.push(transaction ? `Edited ${candidates.length} place(s). Change set ${transaction}. Undo all of it: ${undo}` : 'Edited nothing.');
    for (const c of candidates) lines.push(line('edited', c, EDITABLE));
  }
  const warnings = warningsOf(isApply ? { candidates: [], findings } : report);
  lines.push(`Warnings${isApply ? ' from before the edit' : ''}: ${warnings.length}. A warning asks for a review; it is not proof of a hole. A short or empty list does not show that the app is safe.`);
  for (const f of warnings) lines.push(line(f.kind === 'post_quantum' ? 'post-quantum warning' : 'warning', f, f.message));
  for (const s of sqlSites.sites) if (s.level !== 'first' && !s.automaticEdit) lines.push(line(s.level === 'check' ? 'to check' : 'low', s, labelOf(s)));
  for (const p of rowScope.places) lines.push(line('to check', p, `${p.verb} ${p.table} by ${p.value} without ${p.column}`));
  for (const p of sqlSites.files.notAnalysed) lines.push(`SQL text not followed to the end ${visible(p.file)} [${p.reason}]`);
  for (const f of findings) if (f.kind === 'notice') lines.push(line('notice', f, f.message));
  for (const s of skipped) lines.push(`skipped ${visible(s.file)} [${s.reasonCode}]`);
  for (const n of notRead) lines.push(`not read ${visible(n.path)} [${n.reason}]`);
  return lines.join('\n');
}

function plainSarif(report, { postQuantum = false, all = false } = {}) {
  const check = all ? [...sitesToCheck(report), ...report.rowScope.places.map((p) => ({ ...p, message: 'To check: the customer is not asked for.' }))] : [];
  const results = [
    ...warningsOf(report).filter((f) => postQuantum || f.kind !== 'post_quantum').map((f) => ({ ...f, level: 'warning' })),
    ...check.map((f) => ({ ...f, level: 'note' })),
  ];
  const uri = (file) => file.toWellFormed().split('/').map(encodeURIComponent).join('/');
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'node-pg-defense', semanticVersion: report.scanFingerprint.rulesetVersion } },
        invocations: [
          {
            executionSuccessful: true,
            toolExecutionNotifications: [
              { level: 'error', message: { text: `${errorLines(report).join(' ')} The paths below begin at the checked folder.` } },
            ],
          },
        ],
        results: results.map(({ file, line, control, level, message }) => ({
          ruleId: `NPD${control}`,
          level,
          message: { text: visible(message) },
          locations: [{ physicalLocation: { artifactLocation: { uri: uri(file) }, region: { startLine: Math.max(1, line) } } }],
        })),
      },
    ],
  };
}

const sitesToCheck = ({ sqlSites }) => sqlSites.sites.filter((s) => s.level === 'check' && !s.automaticEdit).map((s) => ({ ...s, message: `To check: ${labelOf(s)}` }));

module.exports = { errorLines, plainSarif, plainText };
