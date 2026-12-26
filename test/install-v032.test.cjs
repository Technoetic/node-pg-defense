'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { installHost } = require('../scripts/install-host.cjs');
const { installAndApply } = require('../scripts/install.cjs');
const { nextLegalStepsFor } = require('../scripts/pg-defense.cjs');
const { version } = require('../package.json');

const root = fs.realpathSync(path.resolve(__dirname, '..'));
const installer = path.join(root, 'scripts', 'install.cjs');
const market = 'node-pg-defense-local';
const plugin = 'node-pg-defense@' + market;
const removal = 'plugin marketplace remove ' + market;

// Codex 0.150.1 as the installer sees it: one source per marketplace name, and one missing folder makes
// the whole listing fail. A repository can be registered with a tag, which the listing does not show, and
// `upgrade` then fetches the same tag again and reports success. `at` is the version that was fetched.
// Self-contained, because one test runs this function as a separate program.
function codexModel(state, args) {
  const fs = require('node:fs');
  const path = require('node:path');
  const read = (folder, file) => {
    try {
      return JSON.parse(fs.readFileSync(path.join(folder, file), 'utf8'));
    } catch {
      return null;
    }
  };
  const nameOf = (folder) => read(folder, '.agents/plugins/marketplace.json')?.name;
  const refuse = (text) => ({ status: 1, stdout: '', stderr: 'Error: ' + text + '\n' });
  const done = (text) => ({ status: 0, stdout: text + '\n', stderr: '' });
  const gone = Object.keys(state.marketplaces).filter(
    (name) => state.marketplaces[name].type === 'local' && !nameOf(state.marketplaces[name].source),
  );
  const [, noun, verb, value] = args;
  if (noun === 'list') {
    if (gone.length) return refuse('failed to load configured marketplace snapshot(s): ' + gone.join(', '));
    const name = args[args.indexOf('--marketplace') + 1];
    const entry = state.marketplaces[name];
    const out = { installed: [], available: [] };
    if (entry) {
      const pluginId = name.replace(/-local$/, '') + '@' + name;
      const installed = Object.hasOwn(state.plugins, pluginId);
      const verbatim = process.platform === 'win32' && entry.type === 'local';
      out[installed ? 'installed' : 'available'].push({
        pluginId,
        marketplaceName: name,
        version: installed ? state.plugins[pluginId] : '0',
        installed,
        enabled: installed,
        marketplaceSource: { sourceType: entry.type, source: (verbatim ? '\\\\?\\' : '') + entry.source },
      });
    }
    return done(JSON.stringify(out));
  }
  const fetched = (ref) => (ref ? ref.slice(1) : '9.9.9');
  if (noun === 'marketplace' && verb === 'add') {
    const repository = /^[\w-]+\/[\w-]+$/.test(value);
    const name = repository ? 'node-pg-defense-local' : nameOf(value);
    if (!name) return refuse('marketplace root does not contain a supported manifest');
    const entry = state.marketplaces[name];
    const source = repository ? `https://github.com/${value}.git` : value;
    const ref = args[4] === '--ref' ? args[5] : undefined;
    if (entry && !gone.includes(name) && (entry.source !== source || entry.ref !== ref))
      return refuse(`marketplace '${name}' is already added from a different source; remove it before adding this source`);
    state.marketplaces[name] = repository ? { type: 'git', source, ref, at: fetched(ref) } : { type: 'local', source };
    return done('Added marketplace ' + name);
  }
  if (noun === 'marketplace' && verb === 'upgrade') {
    const entry = state.marketplaces[value];
    if (entry?.type !== 'git') return refuse(`marketplace '${value}' is not a Git source`);
    entry.at = fetched(entry.ref);
    return done('Upgraded marketplace to the latest configured revision.');
  }
  if (noun === 'marketplace' && verb === 'remove') {
    if (!state.marketplaces[value]) return refuse(`marketplace '${value}' is not configured or installed`);
    delete state.marketplaces[value];
    return done('Removed marketplace ' + value);
  }
  if (noun === 'add') {
    const entry = state.marketplaces[verb.split('@')[1]];
    if (!entry) return refuse('plugin was not found in marketplace');
    state.plugins[verb] = entry.type === 'git' ? entry.at : read(entry.source, '.codex-plugin/plugin.json').version;
    return done('Added plugin ' + verb);
  }
  return refuse('unexpected arguments: ' + args.join(' '));
}

function fakeCodex(marketplaces, plugins = {}) {
  const state = { marketplaces, plugins };
  const calls = [];
  const broken = []; // beginnings of the command lines that fail
  async function run(host, args, options) {
    assert.equal(host, 'codex');
    const line = args.join(' ');
    calls.push(line);
    const result = broken.some((start) => line.startsWith(start))
      ? { status: 1, stderr: 'Error: simulated failure' }
      : codexModel(state, args);
    if (result.status !== 0) throw new Error('codex failed (1). ' + result.stderr.trim());
    return options?.capture ? result.stdout : null;
  }
  return {
    state,
    broken,
    run,
    changes: () => calls.filter((line) => !line.startsWith('plugin list ')),
    // Do what the message says, in the same Codex, once the cause of the failure is gone.
    async follow(commands) {
      broken.length = 0;
      for (const [host, ...args] of commands) await run(host, args);
    },
  };
}

// The commands printed under a heading, split the way a shell would split them.
function commandsUnder(message, heading) {
  const lines = message.split('\n');
  const from = lines.findIndex((line) => line.endsWith(heading));
  assert.notEqual(from, -1, `no "${heading}" in: ${message}`);
  const rest = lines.slice(from + 1);
  const end = rest.findIndex((line) => !line.startsWith('  '));
  return (end < 0 ? rest : rest.slice(0, end)).map((line) =>
    [...line.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map((m) => m[1] ?? m[2] ?? m[3]),
  );
}

function folder(t, files) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'npd 이전 판-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [rel, data] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), typeof data === 'string' ? data : JSON.stringify(data));
  }
  return dir;
}
const release = (t, name, number) =>
  folder(t, {
    '.agents/plugins/marketplace.json': { name },
    '.codex-plugin/plugin.json': { version: number },
  });
const local = (source) => ({ type: 'local', source });
const install = (codex, from = root) => installHost('codex', { root: from, run: codex.run });
async function refusal(promise) {
  let message;
  await assert.rejects(promise, (error) => {
    message = error.message;
    return true;
  });
  return message;
}

test('Codex: the first installation registers the folder and removes nothing', async (t) => {
  const neighbour = release(t, 'neighbour-local', '9.9.9');
  const codex = fakeCodex({ 'neighbour-local': local(neighbour) }, { 'neighbour@neighbour-local': '9.9.9' });
  await install(codex);
  assert.deepEqual(codex.changes(), ['plugin marketplace add ' + root, 'plugin add ' + plugin]);
  assert.equal(codex.state.plugins[plugin], version);
});

test('Codex: the same folder again is installed again without removing the registration', async () => {
  const codex = fakeCodex({ [market]: local(root) }, { [plugin]: '0.30.2' });
  await install(codex);
  assert.deepEqual(codex.changes(), ['plugin marketplace add ' + root, 'plugin add ' + plugin]);
  assert.equal(codex.state.plugins[plugin], version);
});

test('Codex: a new folder replaces only the registration of this plugin', async (t) => {
  const old = release(t, market, '0.30.2');
  const neighbour = release(t, 'neighbour-local', '9.9.9');
  const codex = fakeCodex(
    { [market]: local(old), 'neighbour-local': local(neighbour) },
    { [plugin]: '0.30.2', 'neighbour@neighbour-local': '9.9.9' },
  );
  await install(codex);
  assert.deepEqual(codex.changes(), [removal, 'plugin marketplace add ' + root, 'plugin add ' + plugin]);
  assert.deepEqual(codex.state, {
    marketplaces: { 'neighbour-local': local(neighbour), [market]: local(root) },
    plugins: { [plugin]: version, 'neighbour@neighbour-local': '9.9.9' },
  });
});

test('Codex: an earlier folder that was deleted does not block the new one', async (t) => {
  const old = release(t, market, '0.30.2');
  fs.rmSync(old, { recursive: true });
  const codex = fakeCodex({ [market]: local(old) }, { [plugin]: '0.30.2' });
  await install(codex);
  assert.ok(!codex.changes().includes(removal));
  assert.deepEqual(codex.state, { marketplaces: { [market]: local(root) }, plugins: { [plugin]: version } });
});

test('Codex: a failed removal reports the unchanged registration and commands that finish', async (t) => {
  const old = release(t, market, '0.30.2');
  const codex = fakeCodex({ [market]: local(old) }, { [plugin]: '0.30.2' });
  codex.broken.push(removal);
  const message = await refusal(install(codex));
  assert.ok(message.includes(`registered from ${old}; version 0.30.2 is installed.`), message);
  assert.deepEqual(codex.state, { marketplaces: { [market]: local(old) }, plugins: { [plugin]: '0.30.2' } });
  await codex.follow(commandsUnder(message, 'To finish by hand, run:'));
  assert.deepEqual(codex.state, { marketplaces: { [market]: local(root) }, plugins: { [plugin]: version } });
});

test('Codex: when the new folder is refused after the removal, the earlier one is put back', async (t) => {
  const old = release(t, market, '0.30.2');
  const codex = fakeCodex({ [market]: local(old) }, { [plugin]: '0.30.2' });
  codex.broken.push('plugin marketplace add ' + root);
  const message = await refusal(install(codex));
  assert.match(message, /simulated failure/);
  assert.match(message, /earlier registration was put back/);
  assert.ok(message.includes(`registered from ${old}; version 0.30.2 is installed.`), message);
  assert.deepEqual(codex.state, { marketplaces: { [market]: local(old) }, plugins: { [plugin]: '0.30.2' } });
  assert.ok(!codex.changes().includes('plugin add ' + plugin));
  await codex.follow(commandsUnder(message, 'To finish by hand, run:'));
  assert.deepEqual(codex.state, { marketplaces: { [market]: local(root) }, plugins: { [plugin]: version } });
});

test('Codex: when nothing can be registered after the removal, the message says so and how to finish', async (t) => {
  const old = release(t, market, '0.30.2');
  const codex = fakeCodex({ [market]: local(old) }, { [plugin]: '0.30.2' });
  codex.broken.push('plugin marketplace add ');
  const message = await refusal(install(codex));
  assert.match(message, /earlier registration was not put back/);
  assert.match(message, /Codex has no node-pg-defense-local registration now/);
  assert.deepEqual(codex.state.marketplaces, {});
  const commands = commandsUnder(message, 'To finish by hand, run:');
  assert.deepEqual(commands, [
    ['codex', 'plugin', 'marketplace', 'add', root],
    ['codex', 'plugin', 'add', plugin],
  ]);
  await codex.follow(commands);
  assert.deepEqual(codex.state, { marketplaces: { [market]: local(root) }, plugins: { [plugin]: version } });
});

test('Codex: a failed last step names the new registration, the old copy and the one missing command', async (t) => {
  const old = release(t, market, '0.30.2');
  const codex = fakeCodex({ [market]: local(old) }, { [plugin]: '0.30.2' });
  codex.broken.push('plugin add ');
  const message = await refusal(install(codex));
  assert.ok(message.includes(`registered from ${root}; version 0.30.2 is installed.`), message);
  const commands = commandsUnder(message, 'To finish by hand, run:');
  assert.deepEqual(commands, [['codex', 'plugin', 'add', plugin]]);
  await codex.follow(commands);
  assert.equal(codex.state.plugins[plugin], version);
});

test('Codex: a registration from a Git repository is left alone, and the advice also fits a fixed tag', async () => {
  const source = 'https://github.com/Technoetic/node-pg-defense.git';
  const start = (ref) =>
    fakeCodex({ [market]: { type: 'git', source, ref, at: '0.30.2' } }, { [plugin]: '0.30.2' });
  const codex = start('v0.30.2');
  const message = await refusal(install(codex));
  assert.deepEqual(codex.changes(), []);
  assert.match(message, /^Nothing was changed\./);
  assert.ok(message.includes(source));

  const release = commandsUnder(message, `To get version ${version} from GitHub, run:`);
  assert.deepEqual(release, [
    ['codex', 'plugin', 'marketplace', 'remove', market],
    ['codex', 'plugin', 'marketplace', 'add', 'Technoetic/node-pg-defense', '--ref', 'v' + version],
    ['codex', 'plugin', 'add', plugin],
  ]);
  await codex.follow(release);
  assert.equal(codex.state.plugins[plugin], version);

  // The shorter way leaves a fixed tag where it is, and the line above it says so.
  const heading = 'Only if it was registered without --ref, this also gets the newest version; a fixed tag stays as it is:';
  const upgrade = commandsUnder(message, heading);
  assert.deepEqual(upgrade, [
    ['codex', 'plugin', 'marketplace', 'upgrade', market],
    ['codex', 'plugin', 'add', plugin],
  ]);
  for (const [ref, after] of [['v0.30.2', '0.30.2'], [undefined, '9.9.9']]) {
    const other = start(ref);
    await other.follow(upgrade);
    assert.equal(other.state.plugins[plugin], after);
  }

  const back = start('v0.30.2');
  await back.follow(commandsUnder(message, 'To use this folder instead, run:'));
  assert.deepEqual(back.state, { marketplaces: { [market]: local(root) }, plugins: { [plugin]: version } });
});

test('Codex: a listing that cannot be read never leads to a removal', async (t) => {
  const old = release(t, market, '0.30.2');
  const neighbour = release(t, 'neighbour-local', '9.9.9');
  fs.rmSync(neighbour, { recursive: true });
  const marketplaces = { [market]: local(old), 'neighbour-local': local(neighbour) };
  const codex = fakeCodex({ ...marketplaces }, { [plugin]: '0.30.2' });
  const message = await refusal(install(codex));
  assert.deepEqual(codex.changes(), ['plugin marketplace add ' + root]);
  assert.deepEqual(codex.state, { marketplaces, plugins: { [plugin]: '0.30.2' } });
  // The reason names the marketplace whose folder is missing.
  assert.match(message, /could not say what it has registered: .*neighbour-local/);
  await codex.follow([
    ...commandsUnder(message, 'already added from a different source, run this first:'),
    ...commandsUnder(message, 'To finish by hand, run:'),
  ]);
  assert.deepEqual(codex.state.marketplaces[market], local(root));
  assert.equal(codex.state.plugins[plugin], version);
});

test('Codex: an incomplete new folder is refused before the working registration is removed', async (t) => {
  const old = release(t, market, '0.30.2');
  for (const files of [{}, { '.agents/plugins/marketplace.json': '{' }, { '.agents/plugins/marketplace.json': { name: 'other' } }]) {
    const codex = fakeCodex({ [market]: local(old) }, { [plugin]: '0.30.2' });
    assert.match(await refusal(install(codex, folder(t, files))), /^Nothing was changed\. .*unpack the plugin again/);
    assert.deepEqual(codex.changes(), []);
  }
});

test('a missing host program is reported in one line without repair commands', async (t) => {
  const saved = process.env.PATH;
  t.after(() => {
    process.env.PATH = saved;
  });
  process.env.PATH = '';
  assert.match(await refusal(installHost('codex', { root })), /^Host CLI codex was not found\.[^\n]*$/);
});

// Claude Code 2.1.330 and 2.1.358: `marketplace add` replaces the folder of a known name, `install` leaves
// an installed plugin's recorded version alone, `update` writes it.
function fakeClaude(old) {
  const state = { from: old, recorded: '0.30.2' };
  const broken = [];
  return {
    state,
    broken,
    async run(host, args) {
      assert.equal(host, 'claude');
      const line = args.join(' ');
      if (broken.some((start) => line.startsWith(start))) throw new Error('simulated failure');
      if (line === 'plugin marketplace add ' + root) state.from = root;
      else if (line === 'plugin update ' + plugin) state.recorded = state.from === root ? version : '0.30.2';
      else assert.equal(line, 'plugin install ' + plugin);
    },
  };
}

test('Claude Code: a new folder also updates the recorded version', async (t) => {
  const claude = fakeClaude(release(t, market, '0.30.2'));
  await installHost('claude', { root, run: claude.run });
  assert.deepEqual(claude.state, { from: root, recorded: version });
});

test('Claude Code: a failed step names the state and the commands that are left', async (t) => {
  const steps = [
    ['plugin marketplace add ', 3, /did not register the folder/],
    ['plugin install ', 2, /registered from .*not installed from it/],
    ['plugin update ', 1, /recorded version was not updated/],
  ];
  for (const [line, left, state] of steps) {
    const claude = fakeClaude(release(t, market, '0.30.2'));
    claude.broken.push(line);
    const message = await refusal(installHost('claude', { root, run: claude.run }));
    assert.match(message, state);
    assert.match(message, /simulated failure/);
    const commands = commandsUnder(message, 'To finish by hand, run:');
    assert.equal(commands.length, left);
    claude.broken.length = 0;
    for (const [host, ...args] of commands) await claude.run(host, args);
    assert.deepEqual(claude.state, { from: root, recorded: version });
  }
});

function application(t) {
  const code =
    "const { Pool } = require('pg');\nconst db = new Pool();\n" +
    "exports.lookup = email => db.query(`SELECT id FROM people WHERE email = '${email}'`);\n";
  const dir = folder(t, { 'package.json': { name: 'example', dependencies: { pg: '8' } }, 'lookup.cjs': code });
  const files = () =>
    fs.readdirSync(dir, { recursive: true }).sort().map((rel) => {
      const full = path.join(dir, rel);
      return [rel, fs.statSync(full).isFile() ? fs.readFileSync(full, 'utf8') : 'directory'];
    });
  return { dir, code, files, lookup: () => fs.readFileSync(path.join(dir, 'lookup.cjs'), 'utf8') };
}

test('--no-apply registers the plugin without an application', async () => {
  const hosts = [];
  const report = await installAndApply({ host: 'agy', apply: false }, async (host, options) => {
    assert.equal(fs.realpathSync(options.root), root);
    hosts.push(host);
  });
  assert.deepEqual(hosts, ['agy']);
  assert.equal(report, null);
});

test('--no-apply with a project reports the candidates and changes no file', async (t) => {
  const app = application(t);
  const before = app.files();
  let registered = 0;
  const report = await installAndApply({ host: 'claude', project: app.dir, apply: false }, async () => {
    registered++;
  });
  assert.equal(registered, 1);
  assert.equal(report.command, 'check');
  assert.equal(report.summary.plannedEdits, 1);
  assert.equal(report.summary.appliedEdits, 0);
  assert.deepEqual(app.files(), before);
});

test('without --no-apply a project stays mandatory and is still edited', async (t) => {
  const register = async () => assert.fail('the host was touched');
  await assert.rejects(installAndApply({ host: 'codex' }, register), /--project/);
  await assert.rejects(installAndApply({ host: 'codex', apply: false, startAgent: true }, register), /--start-agent/);
  const app = application(t);
  const report = await installAndApply({ host: 'codex', project: app.dir }, async () => {});
  assert.equal(report.summary.appliedEdits, 1);
  assert.notEqual(app.lookup(), app.code);
});

test('an error in the application comes with the next steps of its code, as after the command itself', async (t) => {
  const app = application(t);
  const options = { host: 'claude', project: app.dir };
  await installAndApply(options, async () => {});
  fs.writeFileSync(path.join(app.dir, '.node-pg-defense', 'writer.lock'), '{"pid":1,"host":"x"}');
  const locked = await refusal(installAndApply(options, async () => {}));
  assert.match(locked, /^Plugin registered\. Application update did not complete: .*writer\.lock names process 1, host x\./);
  assert.ok(locked.endsWith('\nNext legal steps: ' + nextLegalStepsFor('LOCK_PRESENT').join(' ')), locked);

  // The check before the registration can fail as well. Here check alone would do its work, but apply would not.
  fs.writeFileSync(path.join(app.dir, 'package.json'), '{}');
  const refused = await refusal(installAndApply(options, async () => assert.fail('the host was touched')));
  assert.ok(refused.endsWith('\nNext legal steps: ' + nextLegalStepsFor('MISSING_PG_EVIDENCE').join(' ')), refused);
  const preview = await installAndApply({ ...options, apply: false }, async () => {});
  assert.equal(preview.overview.postgresqlConfirmed, false);
});

// Pastes one printed line into a shell in which codex is a stand-in that shows the folder it is given.
function pasted(t, shell, line) {
  const run = (...args) => spawnSync(...args).stdout.trim();
  if (shell === 'sh') return run('sh', ['-c', `codex() { printf '%s' "$4"; }\n${line}`], { encoding: 'utf8' });
  if (shell === 'PowerShell')
    return run('powershell.exe', ['-NoProfile', '-Command', '-'], {
      encoding: 'utf8',
      input: `function codex { $args[3] }\n${line}\n`,
      windowsHide: true,
    });
  const bin = folder(t, {
    'show.cjs': 'process.stdout.write(process.argv[5]);',
    'codex.cmd': `@"${process.execPath}" "%~dp0show.cjs" %*\r\n`,
  });
  const env = { ...process.env };
  const key = Object.keys(env).find((name) => name.toUpperCase() === 'PATH');
  env[key] = bin + path.delimiter + env[key];
  const options = { encoding: 'utf8', env, windowsHide: true, windowsVerbatimArguments: true };
  return run('cmd.exe', ['/d', '/s', '/c', `"${line}"`], options);
}

test('a printed command keeps the name of the folder in the shell that it is meant for', async (t) => {
  for (const name of ["it's here", 'a $HOME `b` 100%PATH% %x']) {
    const dir = path.join(folder(t, {}), name);
    fs.mkdirSync(path.join(dir, '.agents', 'plugins'), { recursive: true });
    fs.writeFileSync(path.join(dir, '.agents', 'plugins', 'marketplace.json'), JSON.stringify({ name: market }));
    const codex = fakeCodex({});
    codex.broken.push('plugin marketplace add ');
    const lines = (await refusal(install(codex, dir))).split('\n');
    const lineAfter = (label) =>
      lines.slice(lines.indexOf(label) + 1).find((line) => /^ +codex plugin marketplace add /.test(line)).trim();
    const oneLine = 'To finish by hand, run:';
    let shells = { sh: oneLine };
    if (process.platform === 'win32')
      // One line is enough unless the name holds a sign that a shell expands.
      shells = name.includes('$')
        ? { 'cmd.exe': '  In cmd.exe:', PowerShell: '  In PowerShell:' }
        : { 'cmd.exe': oneLine, PowerShell: oneLine };
    for (const [shell, label] of Object.entries(shells)) {
      assert.ok(lines.includes(label), lines.join('\n'));
      assert.equal(path.basename(pasted(t, shell, lineAfter(label))), name, shell);
    }
  }
});

// The whole command with child processes: a stand-in Codex on PATH and a disposable home.
function commandLine(t, marketplaces, plugins) {
  const base = folder(t, { 'state.json': { marketplaces, plugins } });
  const stateFile = path.join(base, 'state.json');
  const entry = process.platform === 'win32'
    ? path.join(base, 'node_modules', '@openai', 'codex', 'bin', 'codex.js')
    : path.join(base, 'codex');
  fs.mkdirSync(path.dirname(entry), { recursive: true });
  fs.writeFileSync(entry, [
    '#!/usr/bin/env node',
    `const file = ${JSON.stringify(stateFile)};`,
    "const state = JSON.parse(require('node:fs').readFileSync(file, 'utf8'));",
    codexModel.toString(),
    'const result = codexModel(state, process.argv.slice(2));',
    "require('node:fs').writeFileSync(file, JSON.stringify(state));",
    'process.stdout.write(result.stdout);',
    'process.stderr.write(result.stderr);',
    'process.exitCode = result.status;',
  ].join('\n'), { mode: 0o755 });
  const env = {
    ...process.env,
    HOME: base, USERPROFILE: base, CODEX_HOME: path.join(base, '.codex'),
    PATH: [base, path.dirname(process.execPath)].join(path.delimiter),
  };
  for (const key of Object.keys(env)) if (key !== 'PATH' && key.toUpperCase() === 'PATH') delete env[key];
  return {
    run: (...args) => spawnSync(process.execPath, [installer, '--host', 'codex', ...args], { env, encoding: 'utf8' }),
    state: () => JSON.parse(fs.readFileSync(stateFile, 'utf8')),
  };
}

test('the install command upgrades Codex from a new folder and edits the chosen application', (t) => {
  const old = release(t, market, '0.30.2');
  const codex = commandLine(t, { [market]: local(old) }, { [plugin]: '0.30.2' });
  const app = application(t);
  const result = codex.run('--project', app.dir);
  assert.equal(result.status, 0, result.stderr);
  assert.ok(result.stdout.includes(`registered from ${old}; version 0.30.2 is installed. Replacing`), result.stdout);
  assert.deepEqual(codex.state(), { marketplaces: { [market]: local(root) }, plugins: { [plugin]: version } });
  assert.notEqual(app.lookup(), app.code);
  // The line that takes the edits back can be pasted: it names the application, not a placeholder.
  assert.equal(printedProject(result.stdout, 'restore'), fs.realpathSync.native(app.dir));
  assert.doesNotMatch(result.stdout, /<package-directory>/);
});

function printedProject(text, command) {
  const [, , folder] = text.match(new RegExp(`node (["'])[^"']*pg-defense\\.cjs\\1 ${command} --project (?:"([^"]*)"|'([^']*)')`)) || [];
  assert.ok(folder, `no ${command} command in:\n${text}`);
  return fs.realpathSync.native(folder);
}

test('the install command with --no-apply says that no application file was changed', (t) => {
  const codex = commandLine(t, {}, {});
  const refused = codex.run('--no-apply', '--start-agent');
  assert.equal(refused.status, 1);
  assert.match(refused.stderr, /--start-agent needs the edits/);
  assert.deepEqual(codex.state(), { marketplaces: {}, plugins: {} });
  const result = codex.run('--no-apply');
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Plugin registered\. No application file was changed\./);
  assert.equal(codex.state().plugins[plugin], version);

  const app = application(t);
  const preview = codex.run('--no-apply', '--project', app.dir);
  assert.equal(preview.status, 0, preview.stderr);
  assert.match(preview.stdout, /No application file was changed; the list above is a preview\./);
  assert.equal(printedProject(preview.stdout, 'apply'), fs.realpathSync.native(app.dir));
  assert.equal(app.lookup(), app.code);
});
