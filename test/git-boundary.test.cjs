'use strict';
// check asks Git for the files of a project that can come from somebody else. Whatever the configuration in
// the project says, Git must start no other program and open no connection, and the report stays right.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const childProcess = require('node:child_process');
const { once } = require('node:events');

// The tool gets a Git that is watched. With `older` it is a Git that knows neither safe.bareRepository nor
// GIT_NO_LAZY_FETCH.
const { spawnSync } = childProcess;
const bareOption = 'safe.bareRepository=explicit';
const calls = [];
let older = false;
let ending = null; // how ls-files ends instead of running
childProcess.spawnSync = (file, args, options) => {
  calls.push({ file, args, env: options.env, cwd: options.cwd });
  if (ending && args.includes('ls-files')) return ending;
  if (!older) return spawnSync(file, args, options);
  const at = args.indexOf(bareOption);
  const { GIT_NO_LAZY_FETCH, ...env } = options.env;
  return spawnSync(file, at < 0 ? args : args.toSpliced(at - 1, 2), { ...options, env });
};
const { scanProject } = require('../lib/workspace.cjs');
const { runDefense, format, nextLegalStepsFor } = require('../scripts/pg-defense.cjs');
const { toSarif } = require('../lib/sarif.cjs');
childProcess.spawnSync = spawnSync;

const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');
const skip = spawnSync('git', ['--version']).status === 0 ? false : 'git unavailable';
const SOURCE = "const { Pool } = require('pg');\nconst pool = new Pool();\nexports.find = (name) => pool.query(`SELECT id FROM t WHERE name = '${name}'`);\n";
const NOT_USED = "Git's ignore rules were not used, so ignored files are read as well: ";

function write(root, files) {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  }
}

function git(cwd, ...args) {
  const run = spawnSync('git', args, { cwd, encoding: 'utf8', windowsHide: true });
  assert.equal(run.status, 0, args.join(' ') + ': ' + run.stderr);
  return run.stdout.trim();
}

// A package with one place that check reports, and a program that leaves a file behind when it is started.
function project(t, files = {}) {
  const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pg-defense-git-')));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const root = path.join(base, 'app');
  write(root, { 'package.json': '{"name":"app","dependencies":{"pg":"8"}}', 'src/a.js': SOURCE, ...files });
  const marker = path.join(base, 'started.txt');
  const script = path.join(base, 'program.cjs');
  fs.writeFileSync(script, `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'started');\n`);
  const words = [process.execPath, script].map((p) => p.replaceAll('\\', '/'));
  return { base, root, marker, words, command: words.map((p) => `"${p}"`).join(' ') };
}

// The index names an ignore file that is neither on the disk nor in the object store, so Git wants to fetch
// it from the remote that the configuration names.
function wantsToFetch(root, ...config) {
  git(root, 'init', '-q');
  git(root, 'update-index', '--add', '--cacheinfo', `100644,${'1'.repeat(40)},src/.gitignore`);
  git(root, 'update-index', '--skip-worktree', 'src/.gitignore');
  git(root, 'config', 'remote.origin.promisor', 'true');
  for (const [key, value] of config) git(root, 'config', key, value);
}

const HOSTILE = {
  'core.fsmonitor': ({ root, command }) => {
    git(root, 'init', '-q');
    git(root, 'config', 'core.fsmonitor', command);
  },
  'remote.origin.uploadpack in a partial clone': ({ root, command }) =>
    wantsToFetch(root, ['remote.origin.url', root.replaceAll('\\', '/')], ['remote.origin.uploadpack', command]),
  'an ext:: address in a partial clone': ({ root, words }) =>
    wantsToFetch(root, ['remote.origin.url', 'ext::' + words.map((p) => p.replaceAll(' ', '% ')).join(' ')], ['protocol.ext.allow', 'always']),
  'core.sshCommand in a partial clone': ({ root, command }) =>
    wantsToFetch(root, ['remote.origin.url', 'ssh://example.invalid/app'], ['core.sshCommand', command]),
  'everything else that names a program': ({ root, command }) => {
    write(root, { '.gitattributes': '* filter=own diff=own merge=own\n' });
    git(root, 'init', '-q');
    const keys = [
      'alias.ls-files', 'alias.rev-parse', 'alias.check-ignore', 'core.pager', 'pager.ls-files', 'pager.rev-parse',
      'core.editor', 'core.askPass', 'credential.helper', 'core.gitProxy', 'core.alternateRefsCommand', 'gpg.program',
      'diff.external', 'diff.own.command', 'diff.own.textconv', 'merge.own.driver', 'uploadpack.packObjectsHook',
      'filter.own.clean', 'filter.own.smudge', 'filter.own.process', 'trace2.normalTarget', 'hook.own.command',
    ];
    for (const key of keys) git(root, 'config', key, /^(?:alias|credential)/.test(key) ? '!' + command : command);
    git(root, 'config', 'hook.own.event', 'post-index-change');
    git(root, 'config', 'core.hooksPath', '.hooks');
    for (const name of ['post-index-change', 'fsmonitor-watchman', 'pre-auto-gc', 'reference-transaction', 'query-watchman']) {
      write(root, { ['.hooks/' + name]: `#!/bin/sh\n${command}\n` });
      fs.chmodSync(path.join(root, '.hooks', name), 0o755);
    }
  },
};

for (const [name, configure] of Object.entries(HOSTILE))
  for (const old of [false, true])
    test(`Git starts no program for ${name}${old ? ', also when it is an older Git' : ''}`, { skip }, (t) => {
      const app = project(t);
      configure(app);
      older = old;
      t.after(() => (older = false));
      const report = runDefense('check', app.root);
      assert.equal(fs.existsSync(app.marker), false);
      assert.deepEqual(report.candidates.map((c) => [c.file, c.line]), [['src/a.js', 3]]);
      assert.equal(report.overview.filesRead, 2);
    });

test('Git opens no connection for an http address in a partial clone', { skip }, async (t) => {
  const { root, marker } = project(t);
  // The server is a process of its own, because the tool waits for Git.
  const code = `require('node:http').createServer((request, answer) => {
    require('node:fs').writeFileSync(${JSON.stringify(marker)}, request.url);
    answer.writeHead(404).end();
  }).listen(0, '127.0.0.1', function () { console.log(this.address().port); });`;
  const server = childProcess.spawn(process.execPath, ['-e', code], { stdio: ['ignore', 'pipe', 'inherit'], windowsHide: true });
  t.after(() => server.kill());
  const [port] = await once(server.stdout, 'data');
  wantsToFetch(root, ['remote.origin.url', `http://127.0.0.1:${String(port).trim()}/app`]);
  t.after(() => (older = false));
  for (older of [false, true]) {
    assert.equal(runDefense('check', root).overview.filesRead, 2);
    assert.equal(fs.existsSync(marker), false);
  }
});

test('a program named git that lies in the project is not taken for Git, also when check is started there', { skip }, (t) => {
  const { root, marker } = project(t, { '.gitignore': 'made.js\n', 'src/made.js': SOURCE });
  git(root, 'init', '-q');
  // Windows looks for a program in the current folder first. A text cannot run there, so check would fail.
  write(root, { 'git.exe': 'no program\n', git: `#!/bin/sh\necho started > '${marker}'\n` });
  fs.chmodSync(path.join(root, 'git'), 0o755);
  // Some shells switch that look off with this variable, but a window that a user opens does not.
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^NoDefaultCurrentDirectoryInExePath$/i.test(name)));
  const run = spawnSync(process.execPath, [cli, 'check', '--project', '.', '--json'], { cwd: root, env, encoding: 'utf8', windowsHide: true });
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout).candidates.map((c) => c.file), ['src/a.js']);
  assert.equal(fs.existsSync(marker), false);
});

test('every call of Git carries the options and the environment that close these ways', { skip }, (t) => {
  const { root } = project(t);
  git(root, 'init', '-q');
  write(root, { '.gitignore': 'package.json\nsrc/\n' });
  calls.length = 0;
  assert.throws(() => scanProject(root), { code: 'NOTHING_TO_READ', message: /Git ignores the files/ });
  assert.deepEqual(calls.map(({ args }) => args[args.indexOf('-C') + 2]), ['rev-parse', 'ls-files', 'check-ignore']);
  for (const { file, args, env, cwd } of calls) {
    assert.equal(file, 'git');
    assert.equal(cwd, path.resolve(__dirname, '../lib'));
    // For Git 2.35.1 and older "core.fsmonitor=false" names a program that is called false.
    assert.deepEqual(args.slice(0, args.indexOf('-C') + 2), ['--no-optional-locks', '-c', 'core.fsmonitor=', '-c', bareOption, '-C', root]);
    assert.deepEqual(
      [env.GIT_ALLOW_PROTOCOL, env.GIT_NO_LAZY_FETCH, env.GIT_TERMINAL_PROMPT, env.LC_ALL],
      ['none', '1', '0', 'C'],
    );
  }
});

test('a list that lacks an object is not taken for complete', { skip }, (t) => {
  const { root } = project(t, { '.gitignore': '*.js\n', 'src/b.js': SOURCE });
  // The ignore file of src takes both sources back into the list.
  wantsToFetch(root);
  const report = runDefense('check', root);
  assert.equal(report.overview.gitIgnoreRulesNotUsed, 'missing_object');
  assert.deepEqual(report.candidates.map((c) => c.file), ['src/a.js', 'src/b.js']);
  const line = NOT_USED + 'an object that they need is missing in this repository, and Git is not allowed to fetch it here.';
  for (const all of [false, true]) assert.ok(format(report, { all }).split('\n').includes(line));
  assert.equal(toSarif(report).runs[0].invocations[0].toolExecutionNotifications[0].message.text, line);
  assert.deepEqual(report.notRead, []);

  // git diff does not show an edit of an ignored file, so nothing is edited.
  assert.throws(() => runDefense('apply', root), { code: 'GIT_REQUIRED', message: /^Nothing was changed\. An object is missing/ });
  assert.equal(fs.readFileSync(path.join(root, 'src/a.js'), 'utf8'), SOURCE);
  const steps = nextLegalStepsFor('GIT_REQUIRED').join(' ');
  assert.match(steps, /If you trust the project, run git status .* this tool does not let Git fetch it\. Then run this command again/);
  assert.match(steps, /After check or apply: otherwise work in a copy in which every \.git was deleted, also in subfolders/);
});

test('an older Git that ends over the fetch that it was refused counts as one that lacks an object', { skip }, (t) => {
  const { root } = project(t);
  wantsToFetch(root);
  ending = { status: null, signal: 'SIGPIPE', stdout: '', stderr: "fatal: transport 'http' not allowed\n" };
  t.after(() => (ending = null));
  const report = runDefense('check', root);
  assert.equal(report.overview.gitIgnoreRulesNotUsed, 'missing_object');
  assert.equal(report.overview.filesRead, 2);
  ending = { status: null, signal: 'SIGKILL', stdout: '', stderr: '' };
  assert.throws(() => runDefense('check', root), { code: 'GIT_REQUIRED' });
});

test('git status brings the missing object of a partial clone, as the printed step says', { skip }, (t) => {
  const { base, root } = project(t, { 'other/.gitignore': 'made.js\n', 'other/b.js': SOURCE });
  const person = ['-c', 'user.name=test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false'];
  git(root, 'init', '-q');
  git(root, 'add', '.');
  git(root, ...person, 'commit', '-q', '--no-verify', '-m', 'first');
  git(root, 'config', 'uploadpack.allowFilter', 'true');
  git(root, 'config', 'uploadpack.allowAnySHA1InWant', 'true');
  const clone = path.join(base, 'clone');
  git(base, 'clone', '-q', '--filter=blob:none', '--sparse', 'file://' + (path.sep === '/' ? '' : '/') + root.replaceAll('\\', '/'), clone);
  git(clone, 'sparse-checkout', 'set', '--cone', 'src');
  // The build writes into the folder that was left out, so Git needs the ignore file that is not here.
  write(clone, { 'other/made.js': SOURCE });
  assert.equal(runDefense('check', clone).overview.gitIgnoreRulesNotUsed, 'missing_object');
  assert.throws(() => runDefense('apply', clone), { code: 'GIT_REQUIRED' });
  git(clone, 'status', '--short');
  const report = runDefense('check', clone);
  assert.equal('gitIgnoreRulesNotUsed' in report.overview, false);
  assert.deepEqual(report.candidates.map((c) => c.file), ['src/a.js']);
});

test('an ignore file that a sparse checkout left out is still used when its object is there', { skip }, (t) => {
  const { root } = project(t, { 'src/.gitignore': 'made.js\n', 'src/made.js': SOURCE });
  git(root, 'init', '-q');
  git(root, 'add', 'src/.gitignore');
  git(root, 'update-index', '--skip-worktree', 'src/.gitignore');
  fs.unlinkSync(path.join(root, 'src/.gitignore'));
  const report = runDefense('check', root);
  assert.deepEqual(report.candidates.map((c) => c.file), ['src/a.js']);
  assert.equal('gitIgnoreRulesNotUsed' in report.overview, false);
});

test('an ignore file that is listed behind a link is not looked for, as Git does not go through a link either', { skip }, (t) => {
  const { base, root } = project(t);
  git(root, 'init', '-q');
  for (const rel of ['linked/.gitignore', 'linked/deep/.gitignore']) {
    git(root, 'update-index', '--add', '--cacheinfo', `100644,${'1'.repeat(40)},${rel}`);
    git(root, 'update-index', '--skip-worktree', rel);
  }
  fs.mkdirSync(path.join(base, 'elsewhere/deep'), { recursive: true });
  fs.symlinkSync(path.join(base, 'elsewhere'), path.join(root, 'linked'), 'junction');
  calls.length = 0;
  const report = runDefense('check', root);
  assert.equal('gitIgnoreRulesNotUsed' in report.overview, false);
  assert.deepEqual(calls.map(({ args }) => args[args.indexOf('-C') + 2]), ['rev-parse', 'ls-files']);
});

test('a folder of a sparse index whose tree is missing does not shorten the list without a word', { skip }, (t) => {
  const { root } = project(t, { 'other/b.js': SOURCE });
  const person = ['-c', 'user.name=test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false'];
  git(root, 'init', '-q');
  git(root, 'add', '.');
  git(root, ...person, 'commit', '-q', '--no-verify', '-m', 'first');
  git(root, 'sparse-checkout', 'set', '--cone', '--sparse-index', 'src');
  if (git(root, 'ls-files', '--sparse', 'other') !== 'other/') return t.skip('this Git writes no sparse index');
  const tree = git(root, 'rev-parse', 'HEAD:other');
  assert.equal('gitIgnoreRulesNotUsed' in runDefense('check', root).overview, false);
  const object = path.join(root, '.git/objects', tree.slice(0, 2), tree.slice(2));
  fs.chmodSync(object, 0o644);
  fs.unlinkSync(object);
  write(root, { 'other/c.js': SOURCE });
  const report = runDefense('check', root);
  assert.equal(report.overview.gitIgnoreRulesNotUsed, 'missing_object');
  assert.deepEqual(report.candidates.map((c) => c.file), ['other/c.js', 'src/a.js']);
});

test('in a bare repository Git is not started, whatever its version, and the report says so', { skip }, (t) => {
  const { base, root, marker, command } = project(t, { 'src/app/package.json': '{"name":"inner","dependencies":{"pg":"8"}}', 'src/app/b.js': SOURCE });
  git(base, 'init', '-q', '--bare', root);
  git(root, 'config', 'core.bare', 'false');
  git(root, 'config', 'core.worktree', '.');
  git(root, 'config', 'core.fsmonitor', command);
  write(root, { 'info/exclude': '*.js\n' });
  const line = NOT_USED + 'this folder, or one above it, is itself a bare Git repository, and Git is not started there.';
  const look = (folder, file) => {
    calls.length = 0;
    const report = runDefense('check', folder);
    assert.equal(calls.length, 0);
    assert.deepEqual(report.sqlSites.sites.map((s) => s.file), [file]);
    assert.equal(report.overview.gitIgnoreRulesNotUsed, 'bare_repository');
    assert.equal(format(report, {}).split('\n').filter((l) => l === line).length, 1);
    assert.equal(toSarif(report).runs[0].invocations[0].toolExecutionNotifications[0].message.text, line);
  };
  look(root, 'src/a.js');
  look(path.join(root, 'src/app'), 'b.js');
  // An empty .git beside it is no repository, and Git goes on to the bare one.
  fs.mkdirSync(path.join(root, '.git'));
  look(root, 'src/a.js');
  // Git also takes a folder whose objects and refs lie elsewhere.
  write(root, { commondir: 'store\n' });
  fs.mkdirSync(path.join(root, 'store'));
  for (const name of ['objects', 'refs']) fs.renameSync(path.join(root, name), path.join(root, 'store', name));
  look(root, 'src/a.js');
  assert.equal(fs.existsSync(marker), false);
});

test('a worktree or a repository of its own inside a bare repository is listed by Git as before', { skip }, (t) => {
  const { base, root } = project(t, { '.gitignore': 'made.js\n' });
  const person = ['-c', 'user.name=test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false'];
  git(root, 'init', '-q');
  git(root, 'add', '.');
  git(root, ...person, 'commit', '-q', '--no-verify', '-m', 'first');
  const store = path.join(base, 'store.git');
  git(base, 'clone', '-q', '--bare', root, store);
  git(store, 'worktree', 'add', '-q', '--detach', path.join(store, 'main'));
  fs.cpSync(root, path.join(store, 'own'), { recursive: true });
  for (const folder of [path.join(store, 'main'), path.join(store, 'own')]) {
    write(folder, { 'src/made.js': SOURCE });
    const report = runDefense('check', folder);
    assert.deepEqual(report.candidates.map((c) => c.file), ['src/a.js'], folder);
    assert.equal('gitIgnoreRulesNotUsed' in report.overview, false);
  }
});

test('a folder without Git is read as before, without a word about ignore rules', (t) => {
  const { root } = project(t, { '.gitignore': 'src/\n' });
  const report = runDefense('check', root);
  assert.deepEqual(report.candidates.map((c) => c.file), ['src/a.js']);
  assert.equal('gitIgnoreRulesNotUsed' in report.overview, false);
  assert.doesNotMatch(format(report, {}), /ignore rules/);
});
