'use strict';
// A change set decides what restore writes. One that came with the project, in a clone or in an archive,
// must not decide anything: it is named, and neither apply nor restore uses it.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { atomicApply, restoreLatest } = require('../lib/workspace.cjs');
const { runDefense, format } = require('../scripts/pg-defense.cjs');
const { toSarif } = require('../lib/sarif.cjs');

const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');
const state = '.node-pg-defense';
const skip = spawnSync('git', ['--version']).status === 0 ? false : 'git unavailable';
const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', windowsHide: true });
const source = (root) => fs.readFileSync(path.join(root, 'src/a.js'), 'utf8');
const journalFile = (root, id) => path.join(root, state, id, 'journal.json');
const readJournal = (root, id) => JSON.parse(fs.readFileSync(journalFile(root, id), 'utf8'));
const change = (root, id, more) => fs.writeFileSync(journalFile(root, id), JSON.stringify({ ...readJournal(root, id), ...more }));
const sets = (root) => fs.readdirSync(path.join(root, state)).filter((name) => /^\d{13}-/.test(name));
const line = (id, why) => `Change sets in .node-pg-defense/ that apply and restore leave alone: ${id} (${why}).`;
const unpack = (from, to) => fs.cpSync(from, to, { recursive: true });

function git(cwd, ...args) {
  // The same on every computer: the line ends stay as they are, unless a test asks for something else.
  const own = ['user.name=test', 'user.email=test@example.invalid', 'commit.gpgsign=false', 'core.autocrlf=false'];
  const done = spawnSync('git', [...own.flatMap((setting) => ['-c', setting]), ...args], { cwd, encoding: 'utf8', windowsHide: true });
  assert.equal(done.status, 0, args.join(' ') + ': ' + done.stderr);
  return done.stdout.trim();
}

// Every file of a project with its text. Nothing may be written from a change set that is not an own one.
function snapshot(root) {
  const files = fs.readdirSync(root, { recursive: true, withFileTypes: true }).filter((e) => e.isFile());
  return Object.fromEntries(files.map((e) => path.join(e.parentPath, e.name)).map((p) => [path.relative(root, p), fs.readFileSync(p, 'latin1')]));
}

function project(t, text = 'one') {
  const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pg-defense-history-')));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const root = path.join(base, 'app');
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.writeFileSync(path.join(root, 'package.json'), '{"name":"app","dependencies":{"pg":"8"}}');
  fs.writeFileSync(path.join(root, 'src/a.js'), text);
  return { base, root };
}
const edit = (root, before, after) => atomicApply(root, [{ path: 'src/a.js', before, after }]);

// A project whose source looks harmless, with a change set that would put the text "evil" into it.
function theirs(t, phase = 'prepared') {
  const { base, root } = project(t, 'evil');
  const id = edit(root, 'evil', 'good');
  change(root, id, { phase });
  return { root, id, mine: path.join(base, 'mine') };
}

for (const phase of ['prepared', 'applied'])
  test(`a history from an unpacked archive is named and never written from (${phase})`, (t) => {
    const { root, id, mine } = theirs(t, phase);
    unpack(root, mine);
    const before = snapshot(mine);
    const alone = { trackedByGit: false, changeSets: [{ id, reason: 'made_elsewhere' }] };
    for (const options of [{}, { ownHistory: true }]) {
      const report = runDefense('restore', mine, options);
      assert.deepEqual(report, { schemaVersion: 1, command: 'restore', count: 0, transaction: null, removedTemporaryFiles: [], historyNotUsed: alone });
      assert.equal(format(report), 'Restored 0 file(s).\n' + line(id, 'it was made in another folder'));
    }
    const report = runDefense('check', mine);
    assert.deepEqual(report.overview.historyNotUsed, alone);
    for (const all of [false, true])
      assert.equal(format(report, { all }).split('\n').filter((l) => l === line(id, 'it was made in another folder')).length, 1);
    const notes = toSarif(report).runs[0].invocations[0].toolExecutionNotifications;
    assert.equal(notes[0].message.text, line(id, 'it was made in another folder'));
    assert.deepEqual(snapshot(mine), before);

    // It does not stop apply either, and restore takes back what apply did here and nothing else.
    const own = edit(mine, 'good', 'better');
    assert.deepEqual([restoreLatest(mine).transaction, source(mine)], [own, 'good']);
    assert.deepEqual([restoreLatest(mine).count, source(mine)], [0, 'good']);
  });

test('a history that Git tracks is never used, not even in the folder in which it was made', { skip }, (t) => {
  const { root, id, mine: clone } = theirs(t);
  git(root, 'init', '-q');
  git(root, 'add', '-f', '.');
  git(root, 'commit', '-q', '--no-verify', '-m', 'first');
  git(root, 'clone', '-q', root, clone);
  // Git for Windows is usually set to this. The .gitignore of the folder then comes with other line ends.
  const windows = clone + '-crlf';
  git(root, '-c', 'core.autocrlf=true', 'clone', '-q', root, windows);
  assert.match(fs.readFileSync(path.join(windows, state, '.gitignore'), 'utf8'), /\*\r\n$/);
  for (const folder of [root, clone, windows]) {
    const before = snapshot(folder);
    for (const ownHistory of [false, true])
      assert.deepEqual(restoreLatest(folder, { ownHistory }).historyNotUsed, { trackedByGit: true, changeSets: [{ id, reason: 'tracked_by_git' }] });
    const report = runDefense('check', folder);
    assert.ok(format(report).split('\n').includes(line(id, 'Git tracks it')));
    assert.deepEqual(snapshot(folder), before);
    const own = edit(folder, 'good', 'better');
    assert.deepEqual([restoreLatest(folder).transaction, source(folder)], [own, 'good']);
  }
  // The folder alone is worth a line as well.
  git(clone, 'rm', '-q', '-r', '--cached', state + '/' + id);
  fs.rmSync(path.join(clone, state, id), { recursive: true });
  assert.match(format(runDefense('check', clone)), /^Git tracks the folder \.node-pg-defense\/\. apply and restore use only change sets that they wrote here themselves/m);
});

test('Git tracks a history also under a name in another case or as a submodule', { skip }, (t) => {
  const { root } = project(t);
  git(root, 'init', '-q');
  const id = edit(root, 'one', 'two');
  const reasons = () => restoreLatest(root).historyNotUsed?.changeSets;
  const entry = `100644,${'1'.repeat(40)},.Node-Pg-Defense/${id.toUpperCase()}/journal.json`;
  git(root, 'update-index', '--add', '--cacheinfo', entry);
  assert.deepEqual(reasons(), [{ id, reason: 'tracked_by_git' }]);
  git(root, 'read-tree', '--empty');
  git(root, 'update-index', '--add', '--cacheinfo', `160000,${'1'.repeat(40)},${state}`);
  assert.deepEqual(reasons(), [{ id, reason: 'tracked_by_git' }]);
  assert.equal(source(root), 'two');
  git(root, 'read-tree', '--empty');
  assert.equal(restoreLatest(root).count, 1);
});

test('an id from the far future is not the newest one and does not decide the next id', (t) => {
  const { root, id, mine } = theirs(t, 'applied');
  const future = '9999999999999' + id.slice(13);
  fs.renameSync(path.join(root, state, id), path.join(root, state, future));
  unpack(root, mine);
  const own = edit(mine, 'good', 'better');
  assert.match(own, /^1\d{12}-/);
  assert.ok(Math.abs(Number(own.slice(0, 13)) - Date.now()) < 600_000);
  assert.deepEqual(restoreLatest(mine), {
    count: 1, transaction: own, removedTemporaryFiles: [],
    historyNotUsed: { trackedByGit: false, changeSets: [{ id: future, reason: 'made_elsewhere' }] },
  });
});

// The journal as v0.34.0 and earlier wrote it.
function withoutNumber(root, id, more = {}) {
  change(root, id, { folderNumber: undefined, ...more });
  assert.equal('folderNumber' in readJournal(root, id), false);
}

test('a history of v0.34.0 is restored only when the user says that it is an own one', (t) => {
  const { root } = project(t);
  const older = edit(root, 'one', 'two');
  const newer = edit(root, 'two', 'three');
  for (const id of [older, newer]) withoutNumber(root, id);
  assert.equal('historyNotUsed' in runDefense('check', root).overview, false);
  const before = snapshot(root);
  const refused = run('restore', '--project', root);
  assert.equal(refused.status, 1);
  assert.match(refused.stderr, new RegExp(`^Nothing was changed\\. Nothing shows that change set ${newer} was made in this folder: v0\\.34\\.0 and earlier did not write that down`));
  assert.match(refused.stderr, /An assistant has to ask the user first/);
  assert.equal(JSON.parse(run('restore', '--project', root, '--json').stderr).errorCode, 'HISTORY_ORIGIN_UNKNOWN');
  assert.deepEqual(snapshot(root), before);

  // The message holds the whole command, ready to be pasted.
  const command = /take it back with: (node .* --own-history)\r?\n/.exec(refused.stderr)[1];
  const pasted = spawnSync(command, { shell: true, encoding: 'utf8', windowsHide: true });
  assert.equal(pasted.stdout.trim(), `Restored 1 file(s). Transaction ${newer}`, pasted.stderr);
  assert.equal(source(root), 'two');
  assert.deepEqual(restoreLatest(root, { ownHistory: true }), { count: 1, transaction: older, removedTemporaryFiles: [] });
  assert.equal(source(root), 'one');
  // What is restored is done with and is not named any more.
  assert.deepEqual(restoreLatest(root), { count: 0, transaction: null, removedTemporaryFiles: [] });
});

test('an unfinished history of v0.34.0 does not stop apply, which names it with the command', (t) => {
  const { root } = project(t);
  const id = edit(root, 'one', 'two');
  withoutNumber(root, id, { phase: 'prepared' });
  const text = run('apply', '--project', root).stdout;
  assert.ok(text.split(/\r?\n/).includes(line(id, 'nothing shows that it was made in this folder')), text);
  assert.match(text, /^If you ran that apply here yourself and it was stopped, take it back with: node .* restore --project .* --own-history$/m);
  // A finished one is of no concern to apply.
  change(root, id, { phase: 'applied' });
  assert.doesNotMatch(run('apply', '--project', root).stdout, /leave alone|own-history/);

  // An own one goes first; the other one is named.
  const own = edit(root, 'two', 'three');
  const done = restoreLatest(root);
  assert.deepEqual([done.transaction, done.historyNotUsed.changeSets], [own, [{ id, reason: 'origin_unknown' }]]);
  assert.equal(restoreLatest(root, { ownHistory: true }).transaction, id);
  assert.equal(source(root), 'one');
});

test('a history of v0.34.0 whose restore is stopped halfway stops the next apply', (t) => {
  const { root } = project(t);
  const id = edit(root, 'one', 'two');
  withoutNumber(root, id);
  const { renameSync } = fs;
  const mock = t.mock.method(fs, 'renameSync', (from, to) => {
    if (!to.includes(state)) throw Object.assign(new Error('EIO: i/o error, rename'), { code: 'EIO', syscall: 'rename' });
    renameSync(from, to);
  });
  assert.throws(() => restoreLatest(root, { ownHistory: true }), { code: 'UNFINISHED_CHANGESET' });
  mock.mock.restore();
  assert.throws(() => atomicApply(root, []), { code: 'UNFINISHED_CHANGESET', message: new RegExp(id) });
  assert.deepEqual([restoreLatest(root).transaction, source(root)], [id, 'one']);
});

test('an own unfinished history still stops apply and is restored, beside a newer foreign one', (t) => {
  const { root, id } = theirs(t);
  const mine = project(t).root;
  const own = edit(mine, 'one', 'two');
  change(mine, own, { phase: 'prepared' });
  unpack(path.join(root, state, id), path.join(mine, state, '9999999999999' + id.slice(13)));
  assert.throws(() => atomicApply(mine, []), { code: 'UNFINISHED_CHANGESET', message: new RegExp(own) });
  assert.deepEqual([restoreLatest(mine).transaction, source(mine)], [own, 'one']);
  assert.equal(atomicApply(mine, []), null);
});

test('a project that is moved on the same disk keeps its history', (t) => {
  const { base, root } = project(t);
  const id = edit(root, 'one', 'two');
  const moved = path.join(base, 'moved');
  fs.renameSync(root, moved);
  assert.equal('historyNotUsed' in runDefense('check', moved).overview, false);
  assert.deepEqual(restoreLatest(moved), { count: 1, transaction: id, removedTemporaryFiles: [] });
  assert.equal(source(moved), 'one');
});

// Answers of a file system for the number of a folder.
function numbered(t, answer) {
  const { statSync } = fs;
  const mock = t.mock.method(fs, 'statSync', (p, options) => {
    const st = statSync(p, options);
    if (options?.bigint) st.ino = answer(p);
    return st;
  });
  return () => mock.mock.restore();
}

test('without a usable file number a history counts as one that does not say where it was made', (t) => {
  let calls = 0;
  const systems = { zero: () => 0n, 'all bits set': () => -1n, 'another one after a rename': () => BigInt(++calls) };
  for (const [name, answer] of Object.entries(systems)) {
    const { root } = project(t);
    const stop = numbered(t, answer);
    const id = edit(root, 'one', 'two');
    assert.equal('folderNumber' in readJournal(root, id), false, name);
    assert.throws(() => restoreLatest(root), { code: 'HISTORY_ORIGIN_UNKNOWN' }, name);
    assert.equal(restoreLatest(root, { ownHistory: true }).count, 1, name);
    stop();
  }
  // A number that was written elsewhere cannot be checked here.
  const { root } = project(t);
  edit(root, 'one', 'two');
  const stop = numbered(t, () => 0n);
  assert.throws(() => restoreLatest(root), { code: 'HISTORY_ORIGIN_UNKNOWN' });
  stop();
  assert.equal(restoreLatest(root).count, 1);
});

test('every linked worktree has its own history, also after it is moved', { skip }, (t) => {
  const { base, root } = project(t);
  git(root, 'init', '-q');
  git(root, 'add', '.');
  git(root, 'commit', '-q', '--no-verify', '-m', 'first');
  const tree = path.join(base, 'tree');
  git(root, 'worktree', 'add', '-q', '--detach', tree);
  const [first, second] = [edit(root, 'one', 'two'), edit(tree, 'one', 'two')];
  const moved = path.join(base, 'moved');
  git(root, 'worktree', 'move', tree, moved);
  assert.deepEqual([restoreLatest(moved).transaction, source(moved), source(root)], [second, 'one', 'two']);
  assert.deepEqual([restoreLatest(root).transaction, source(root)], [first, 'one']);
});

test('nothing is restored while Git cannot say whether it tracks the history', { skip }, (t) => {
  const { root } = project(t);
  const id = edit(root, 'one', 'two');
  fs.writeFileSync(path.join(root, '.git'), 'not a repository');
  assert.throws(() => restoreLatest(root), { code: 'GIT_REQUIRED', message: /whether the change history came with this repository/ });
  assert.equal(source(root), 'two');
  fs.unlinkSync(path.join(root, '.git'));
  assert.equal(restoreLatest(root).transaction, id);
});

test('check says nothing about an own history and does not stop at a damaged one', (t) => {
  const { root } = project(t);
  const id = edit(root, 'one', 'two');
  assert.equal('historyNotUsed' in runDefense('check', root).overview, false);
  fs.writeFileSync(journalFile(root, id), '{"version":1,');
  const before = snapshot(root);
  assert.equal('historyNotUsed' in runDefense('check', root).overview, false);
  assert.deepEqual(snapshot(root), before);
  assert.deepEqual(sets(root), [id]);
});

test('only restore takes the option about an own history', () => {
  for (const args of [['check', '--project', '.'], ['apply', '--project', '.'], ['diff', '--before', 'a', '--after', 'b']]) {
    const { status, stderr } = run(...args, '--own-history');
    assert.equal(status, 1);
    assert.match(stderr, /^--own-history is for restore only/);
  }
});
