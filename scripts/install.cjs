#!/usr/bin/env node
'use strict';
const path = require('node:path');
const { installHost, launchReview } = require('./install-host.cjs');
const { runDefense, parseOptions, format } = require('./pg-defense.cjs');
const usage =
  'node scripts/install.cjs --host agy|claude|codex --project <package-directory> [--start-agent]';

async function installAndApply(
  { host, project, startAgent = false },
  register = installHost,
  launch = launchReview,
) {
  if (!['agy', 'claude', 'codex'].includes(host) || !project) throw Error(usage);
  const root = path.resolve(__dirname, '..');
  const app = path.resolve(project);
  const selected = require('node:fs').realpathSync.native(app);
  const distribution = require('node:fs').realpathSync.native(root);
  function contains(parent, child) {
    const rel = path.relative(parent, child);
    return !rel || (!rel.startsWith('..' + path.sep) && rel !== '..' && !path.isAbsolute(rel));
  }
  if (contains(distribution, selected) || contains(selected, distribution))
    throw Error('Keep the plugin checkout separate from the application package');
  runDefense('check', selected);
  await register(host, { root });
  // Scan again after registration: the source may have changed while the host installed.
  let report;
  try {
    report = runDefense('apply', selected);
  } catch (e) {
    throw Error('Plugin registered. Application update did not complete: ' + e.message);
  }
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
  const opts = parseOptions(argv, ['--host', '--project'], ['--start-agent']);
  const report = await installAndApply({
    host: opts['--host'],
    project: opts['--project'],
    startAgent: !!opts['--start-agent'],
  });
  console.log(format(report));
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
