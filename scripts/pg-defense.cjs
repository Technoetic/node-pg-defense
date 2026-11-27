#!/usr/bin/env node
'use strict';
const path = require('node:path');
const { analyzeSource } = require('../lib/refactor.cjs');
const { assessControls } = require('../lib/controls.cjs');
const { scanProject, atomicApply, restoreLatest, sizeLimit } = require('../lib/workspace.cjs');

const usage =
  'node scripts/pg-defense.cjs check|apply|restore --project <package-directory> [--json] [--fail-on-candidate]';
function parseOptions(argv, valueKeys, flagKeys) {
  const out = Object.create(null);
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (!key.startsWith('--') || Object.hasOwn(out, key))
      throw Error('Invalid or repeated option: ' + key);
    if (valueKeys.includes(key)) {
      if (!argv[i + 1] || argv[i + 1].startsWith('--')) throw Error('Missing value for ' + key);
      out[key] = argv[++i];
    } else if (flagKeys.includes(key)) {
      out[key] = true;
    } else throw Error('Unknown option: ' + key);
  }
  return out;
}
function runDefense(command, project) {
  if (!project) throw Error('Choose an explicit application package with --project');
  if (command === 'restore')
    return { schemaVersion: 1, command, ...restoreLatest(path.resolve(project)) };
  if (!['check', 'apply'].includes(command)) throw Error(usage);
  const { root, files, skipped, stack, canTransformPg } = scanProject(path.resolve(project));
  const changes = [],
    locations = [],
    findings = [];
  for (const f of files) {
    if (!/\.(?:[cm]?[jt]sx?)$/i.test(f.path)) continue;
    const result = analyzeSource(f.text, f.path);
    for (const r of result.findings)
      findings.push({ file: f.path, control: r.control, line: r.line, message: r.message });
    if (!result.edits.length) continue;
    if (!canTransformPg) {
      findings.push({
        file: f.path,
        control: '01',
        line: result.edits[0].line,
        message:
          'Resolve the driver identity, lockfile and enclosing workspace before editing this package.',
      });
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
      findings.push({
        file: f.path,
        control: '01',
        line: result.edits[0].line,
        message: 'The result would exceed the recoverable file size; review manually.',
      });
      continue;
    }
    const replay = analyzeSource(after, f.path);
    if (replay.edits.length || replay.findings.some((x) => /could not be parsed/.test(x.message)))
      throw Error('Edit validation failed for ' + f.path);
    changes.push({ path: f.path, before: f.text, after });
    locations.push(...result.edits.map((e) => ({ file: f.path, control: e.control, line: e.line })));
  }
  const controls = assessControls(files, { changes: locations, findings });
  const tx = command === 'apply' ? atomicApply(root, changes) : null;
  return {
    schemaVersion: 1,
    command,
    stack,
    driverEligibleForAutomaticEdit: canTransformPg,
    assessment: 'source-before-edit',
    transaction: tx,
    summary: {
      scannedFiles: files.length,
      skippedFiles: skipped.length,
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
  const lines = [header, ...report.controls.map((c) => c.id + '  ' + c.status + '  ' + c.title)];
  for (const c of report.candidates) lines.push('candidate ' + c.file + ':' + c.line);
  for (const f of report.findings) lines.push('review ' + f.file + ':' + f.line + ' ' + f.message);
  for (const s of report.skipped) lines.push('skipped ' + s.file + ' — ' + s.reason);
  if (report.transaction) lines.push('Local change set ' + report.transaction);
  lines.push('Use --json for evidence, next actions and verification for all 30 controls.');
  return lines.join('\n');
}
function main(argv) {
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log(usage);
    return;
  }
  const [command, ...rest] = argv;
  try {
    const opts = parseOptions(rest, ['--project'], ['--json', '--fail-on-candidate']);
    if (opts['--fail-on-candidate'] && command !== 'check')
      throw Error('--fail-on-candidate is for check only');
    const report = runDefense(command, opts['--project']);
    console.log(opts['--json'] ? JSON.stringify(report, null, 2) : format(report));
    if (opts['--fail-on-candidate'] && report.summary.plannedEdits) process.exitCode = 2;
  } catch (e) {
    console.error(argv.includes('--json') ? JSON.stringify({ error: e.message }) : e.message);
    process.exitCode = 1;
  }
}
if (require.main === module) main(process.argv.slice(2));
module.exports = { runDefense, parseOptions, format };
