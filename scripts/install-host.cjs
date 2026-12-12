'use strict';

const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const controls = require('../lib/controls.cjs');

const selector = 'node-pg-defense@node-pg-defense-local';
const skillNames = {
  agy: 'Use the installed node-pg-defense skill.',
  claude: '/node-pg-defense:node-pg-defense',
  codex: '$node-pg-defense:node-pg-defense',
};

function reviewPrompt(host) {
  if (!Object.hasOwn(skillNames, host)) throw new Error(`Unsupported plugin host: ${host}`);
  const count = controls.assessControls([]).length;
  return [
    skillNames[host],
    `Review all ${count} defense controls for the Node.js and PostgreSQL application in the current directory.`,
    'The installer already applied the deterministic edits. Recheck the project and preserve its existing changes.',
    'Use existing policies and code evidence to refactor applicable paths. Ask before choosing missing business or tenant permissions.',
    'Run relevant local tests and report each control, evidence, changes, and open decisions. Use synthetic fixtures for database tests.',
  ].join(' ');
}

function nativeProgram(host) {
  const windows = process.platform === 'win32';
  const executable = windows ? host + '.exe' : host;
  const directories = (process.env.PATH || '').split(path.delimiter).filter(path.isAbsolute);
  if (host === 'agy') directories.push(path.join(os.homedir(), '.gemini', 'bin'));
  if (host === 'claude') directories.push(path.join(os.homedir(), '.local', 'bin'));

  for (const dir of directories) {
    const binary = path.join(dir, executable);
    if (fs.statSync(binary, { throwIfNoEntry: false })?.isFile()) return [binary];
    if (windows && host === 'codex') {
      // npm's Windows shim invokes this JS file. Avoid passing paths through cmd.exe.
      const entry = path.join(dir, 'node_modules', '@openai', 'codex', 'bin', 'codex.js');
      if (fs.statSync(entry, { throwIfNoEntry: false })?.isFile()) return [process.execPath, entry];
    }
  }
  throw new Error(
    `Host CLI ${host} was not found. Install it and make its executable available on PATH.`,
  );
}

function runNative(host, args, { cwd } = {}) {
  const [binary, ...prefix] = nativeProgram(host);
  const result = spawnSync(binary, [...prefix, ...args], {
    cwd,
    stdio: 'inherit',
    windowsHide: true,
    shell: false,
  });
  if (result.error) throw result.error;
  const operation = cwd ? 'interactive session' : args.slice(0, 2).join(' ');
  if (result.status !== 0)
    throw new Error(`${host} ${operation} failed (${result.signal || result.status}).`);
}

async function installHost(host, { root, run = runNative }) {
  if (!['agy', 'claude', 'codex'].includes(host)) throw new Error(`Unsupported plugin host: ${host}`);
  if (!path.isAbsolute(root)) throw new Error('Plugin distribution root must be an absolute path.');
  const source = fs.realpathSync(root);
  if (host === 'agy') {
    await run(host, ['plugin', 'install', source]);
    return;
  }
  await run(host, ['plugin', 'marketplace', 'add', source]);
  await run(host, ['plugin', host === 'claude' ? 'install' : 'add', selector]);
}

async function launchReview(host, { project, run = runNative }) {
  const prompt = reviewPrompt(host);
  if (typeof project !== 'string' || !path.isAbsolute(project))
    throw new Error('Application directory must be an absolute path.');
  const cwd = fs.realpathSync(project);
  if (!fs.statSync(cwd).isDirectory()) throw new Error('Application path must be a directory.');
  const args = [];
  if (host === 'agy') args.push('--prompt-interactive');
  if (host === 'codex') args.push('--cd', cwd);
  args.push(prompt);
  await run(host, args, { cwd });
}

module.exports = { installHost, launchReview, reviewPrompt };
