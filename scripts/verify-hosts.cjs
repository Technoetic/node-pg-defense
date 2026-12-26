#!/usr/bin/env node
'use strict';

// Exercise installed CLIs only. No prompt, model credentials, application input or database.
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { name, version } = require('../package.json');

const root = path.resolve(__dirname, '..');
const market = name + '-local';
const selector = name + '@' + market;
const skill = 'skills/' + name + '/SKILL.md';
const hosts = ['agy', 'claude', 'codex'];
const earlier = '0.0.1'; // no release has this number
const manifests = ['package.json', 'plugin.json', '.claude-plugin/plugin.json',
  '.claude-plugin/marketplace.json', '.codex-plugin/plugin.json'];
const sample = [
  "const { Pool } = require('pg');",
  'const db = new Pool();',
  "exports.lookup = email => db.query(`SELECT id FROM people WHERE email = '${email}'`);",
  '',
].join('\n');

function ensure(ok, message) {
  if (!ok) throw Error(message);
}

function isolatedEnv(base, bin, inherited = process.env) {
  const home = path.join(base, 'home');
  const env = {};
  for (const key of ['SystemRoot', 'WINDIR', 'SystemDrive', 'ProgramFiles', 'PATHEXT', 'ComSpec']) {
    if (inherited[key]) env[key] = inherited[key];
  }
  const tmp = path.join(base, 'tmp');
  const dirs = {
    HOME: home, USERPROFILE: home, TEMP: tmp, TMP: tmp, TMPDIR: tmp,
    XDG_CONFIG_HOME: path.join(home, '.config'), XDG_CACHE_HOME: path.join(home, '.cache'),
    XDG_STATE_HOME: path.join(home, '.local', 'state'), XDG_DATA_HOME: path.join(home, '.local', 'share'),
    APPDATA: path.join(home, 'roaming'), LOCALAPPDATA: path.join(home, 'local'),
    CLAUDE_CONFIG_DIR: path.join(home, '.claude'), CODEX_HOME: path.join(home, '.codex'),
  };
  for (const dir of Object.values(dirs)) fs.mkdirSync(dir, { recursive: true });
  if (process.platform === 'win32') {
    env.HOMEDRIVE = path.parse(home).root.slice(0, 2);
    env.HOMEPATH = home.slice(2);
  }
  return Object.assign(env, dirs, {
    PATH: [bin, path.dirname(process.execPath), ...(inherited.PATH || '').split(path.delimiter)]
      .filter(path.isAbsolute).join(path.delimiter),
    CI: 'true', NO_COLOR: '1', GIT_CONFIG_NOSYSTEM: '1', GIT_TERMINAL_PROMPT: '0',
    DISABLE_AUTOUPDATER: '1', DISABLE_TELEMETRY: '1', CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
  });
}

function nativeBinary(host) {
  const dirs = (process.env.PATH || '').split(path.delimiter).filter(path.isAbsolute);
  if (host === 'agy') dirs.push(path.join(os.homedir(), '.gemini', 'bin'));
  if (host === 'claude') dirs.push(path.join(os.homedir(), '.local', 'bin'));
  for (const dir of dirs) {
    const file = path.join(dir, process.platform === 'win32' ? host + '.exe' : host);
    if (fs.statSync(file, { throwIfNoEntry: false })?.isFile()) return { dir, file, prefix: [] };
    if (process.platform === 'win32' && host === 'codex') {
      const entry = path.join(dir, 'node_modules', '@openai', 'codex', 'bin', 'codex.js');
      if (fs.statSync(entry, { throwIfNoEntry: false })?.isFile()) {
        return { dir, file: process.execPath, prefix: [entry] };
      }
    }
  }
  throw Error('CLI executable missing from PATH');
}

function run(file, args, cwd, env, stage, expected = 0) {
  const result = spawnSync(file, args, {
    cwd, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true, shell: false, timeout: 180000, maxBuffer: 8 * 1024 * 1024,
  });
  // CLI output can include environment-specific details. Retain only the failure stage.
  ensure(!result.error && result.status === expected, stage + ' failed (exit ' + result.status + ')');
  return result.stdout;
}

// Turn a staged copy into an earlier release: another version number and one different line in the skill,
// so that a copy which survives the upgrade is noticed.
function age(folder) {
  for (const rel of manifests) {
    const file = path.join(folder, rel);
    const text = fs.readFileSync(file, 'utf8');
    const old = text.replaceAll('"version": "' + version + '"', '"version": "' + earlier + '"');
    ensure(old !== text, 'version missing from ' + rel);
    fs.writeFileSync(file, old);
  }
  fs.appendFileSync(path.join(folder, skill), '\nEarlier copy.\n');
}

function installation(host, list, home, expected = version) {
  let rows;
  if (host === 'codex') rows = list.installed.filter((r) => r.pluginId === selector && r.installed);
  else if (host === 'claude') rows = list.filter((r) => r.id === selector);
  else rows = list.filter((r) => r.name === name);
  const [row] = rows;
  ensure(rows.length === 1 && row.enabled === true && row.version === expected, 'registration mismatch');
  if (host === 'agy') ensure(row.skills?.includes(name), 'skill missing from Antigravity list');
  const location = host === 'codex'
    ? path.join(home, '.codex', 'plugins', 'cache', market, name, expected)
    : host === 'agy' ? row.path : row.installPath;
  ensure(path.isAbsolute(location), 'installation path is not absolute');
  const folder = fs.realpathSync(location);
  const rel = path.relative(fs.realpathSync(home), folder);
  ensure(rel && rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel),
    'installation outside disposable profile');
  return folder;
}

function check(host) {
  const binary = nativeBinary(host);
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-'));
  try {
    const env = isolatedEnv(base, binary.dir);
    const project = path.join(base, 'demo app');
    const source = path.join(base, 'plugin source');
    const older = path.join(base, 'earlier plugin');
    const file = path.join(project, 'lookup.cjs');
    fs.mkdirSync(project);
    fs.writeFileSync(path.join(project, 'package.json'), JSON.stringify({ name: 'demo', dependencies: { pg: '8' } }));
    fs.writeFileSync(file, sample);
    // Stage only tracked files, excluding the checkout's .git data and local configuration.
    const files = run('git', ['ls-files', '-z'], root, env, 'source inventory').split('\0').filter(Boolean);
    for (const rel of files) {
      const origin = path.join(root, rel);
      ensure(fs.lstatSync(origin).isFile(), 'expected regular source file');
      for (const folder of [source, older]) {
        const dest = path.join(folder, rel);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.copyFileSync(origin, dest);
      }
    }
    age(older);
    const cli = (args, stage) => run(binary.file, [...binary.prefix, ...args], source, env, stage);
    const cliVersion = cli(['--version'], 'version').match(/\d+\.\d+\.\d+/)?.[0];
    ensure(cliVersion, 'CLI version unavailable');
    function scan(folder, command, expected = 0) {
      const args = ['scripts/pg-defense.cjs', command, '--project', project, '--json'];
      if (command === 'check') args.push('--fail-on-candidate');
      return JSON.parse(run(process.execPath, args, folder, env, command, expected));
    }
    const first = scan(source, 'check', 2);
    ensure(first.summary.plannedEdits === 1 && fs.readFileSync(file, 'utf8') === sample, 'preview mismatch');
    const args = ['plugin', 'list', '--json'];
    if (host === 'codex') args.push('--marketplace', market);
    // An earlier version from another folder comes first, so the next installation is an upgrade.
    run(process.execPath, ['scripts/install.cjs', '--host', host, '--no-apply'], older, env, 'earlier install');
    installation(host, JSON.parse(cli(args, 'earlier plugin list')), env.HOME, earlier);
    ensure(fs.readFileSync(file, 'utf8') === sample, 'registration alone changed the fixture');
    run(process.execPath, ['scripts/install.cjs', '--host', host, '--project', project], source, env, 'install');
    const folder = installation(host, JSON.parse(cli(args, 'plugin list')), env.HOME);
    for (const rel of [skill, 'scripts/pg-defense.cjs', 'vendor/acorn.cjs',
      ...files.filter((f) => f.startsWith('lib/') && f.endsWith('.cjs'))]) {
      ensure(fs.readFileSync(path.join(folder, rel)).equals(fs.readFileSync(path.join(source, rel))),
        'installed skill or runtime file differs');
    }
    const edited = fs.readFileSync(file, 'utf8');
    ensure(edited.includes('db.query("SELECT id FROM people WHERE email = $1", [`${email}`])'),
      'missing parameterized query');
    ensure(scan(folder, 'check').summary.plannedEdits === 0, 'candidate remains');
    ensure(scan(folder, 'apply').summary.appliedEdits === 0 && fs.readFileSync(file, 'utf8') === edited,
      'second application changed the fixture');
    ensure(scan(folder, 'restore').count === 1 && fs.readFileSync(file).equals(Buffer.from(sample)),
      'restore mismatch');
    return { host, cliVersion, upgradedFrom: earlier, version, enabled: true, installedFilesMatch: true,
      previewCandidates: 1, remainingCandidates: 0, secondEdits: 0, restoredBytesMatch: true };
  } finally {
    fs.rmSync(base, { recursive: true, force: true, maxRetries: 3 });
  }
}

if (require.main === module) {
  for (const host of hosts) {
    try {
      console.log(JSON.stringify(check(host)));
    } catch (error) {
      process.exitCode = 1;
      const reason = error.code || (error.constructor === Error ? error.message : error.name);
      console.error(JSON.stringify({ host, reason }));
    }
  }
}

module.exports = { age, isolatedEnv, installation };
