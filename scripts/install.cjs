#!/usr/bin/env node
'use strict';
const path = require('node:path');
const { installHost, launchReview } = require('./install-host.cjs');
const { notAnalysed, runDefense, parseOptions, format, nextLegalStepsFor } = require('./pg-defense.cjs');
const { filesOf } = require('../lib/internal-errors.cjs');
const { missingDriver } = require('../lib/workspace.cjs');
const usage = [
  'node scripts/install.cjs --host agy|claude|codex --project <package-directory> [--start-agent]',
  'node scripts/install.cjs --host agy|claude|codex --no-apply [--project <package-directory>]',
].join('\n');

// Runs check or apply and puts the next steps under an error, as the pg-defense command does.
function defend(command, project, before = '', willEdit = false) {
  try {
    const report = runDefense(command, project);
    if (willEdit && report.internalErrors) throw notAnalysed(report.internalErrors, filesOf(report.internalErrors));
    if (willEdit && !report.overview.postgresqlConfirmed) throw missingDriver(null);
    return report;
  } catch (e) {
    const err = Error(before + e.message + '\nNext legal steps: ' + nextLegalStepsFor(e.code).join(' '));
    err.code = e.code;
    throw err;
  }
}

// apply: false registers the plugin only. A project given with it is checked, never edited.
async function installAndApply(
  { host, project, startAgent = false, apply = true },
  register = installHost,
  launch = launchReview,
) {
  if (!['agy', 'claude', 'codex'].includes(host) || (apply && !project)) throw Error(usage);
  // The review prompt tells the agent that the deterministic edits are already in place.
  if (startAgent && !apply) throw Error('--start-agent needs the edits that --no-apply leaves out.\n' + usage);
  const root = path.resolve(__dirname, '..');
  let selected;
  let preview = null;
  if (project) {
    const app = path.resolve(project);
    selected = require('node:fs').realpathSync.native(app);
    const distribution = require('node:fs').realpathSync.native(root);
    function contains(parent, child) {
      const rel = path.relative(parent, child);
      return !rel || (!rel.startsWith('..' + path.sep) && rel !== '..' && !path.isAbsolute(rel));
    }
    if (contains(distribution, selected) || contains(selected, distribution))
      throw Error('Keep the plugin checkout separate from the application package');
    // check also reads a package that names no PostgreSQL driver, and goes on after an internal error, but apply refuses
    // both. Say so before the host is changed.
    preview = defend('check', selected, '', apply);
  }
  await register(host, { root });
  if (!apply) return preview;
  // Scan again after registration: the source may have changed while the host installed.
  const report = defend('apply', selected, 'Plugin registered. Application update did not complete: ');
  if (startAgent) {
    try {
      await launch(host, { project: selected });
    } catch (e) {
      throw Error(
        'Plugin registered; ' +
          report.summary.appliedEdits +
          ' edit(s) recorded before agent exit. Inspect the project; use restore for the deterministic change set if needed. ' +
          e.message,
      );
    }
  }
  return report;
}
async function main(argv) {
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log(usage);
    return;
  }
  const opts = parseOptions(argv, ['--host', '--project'], ['--start-agent', '--no-apply']);
  const apply = !opts['--no-apply'];
  const report = await installAndApply({
    host: opts['--host'],
    project: opts['--project'],
    startAgent: !!opts['--start-agent'],
    apply,
  });
  if (report) console.log(format(report, { project: opts['--project'] }));
  if (!apply)
    console.log('Plugin registered. No application file was changed' + (report ? '; the list above is a preview.' : '.'));
  if (!opts['--start-agent'])
    console.log(
      'Open the application in your agent and invoke node-pg-defense for project-specific refactoring.',
    );
}
if (require.main === module)
  main(process.argv.slice(2)).catch((err) => {
    console.error(err.message);
    process.exitCode = 1;
  });
module.exports = { installAndApply };
