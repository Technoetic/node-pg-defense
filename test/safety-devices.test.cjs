'use strict';
// Each test guards one device that keeps apply and restore from losing a user's code. Taking the
// device out of lib/workspace.cjs makes its test fail.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const lib = path.resolve(__dirname, '../lib/workspace.cjs');
const { scanProject, atomicApply, editBlocker, restoreLatest, digest, sizeLimit } = require(lib);
const { nextLegalStepsFor } = require('../scripts/pg-defense.cjs');

const state = '.node-pg-defense';
const read = (root, rel) => fs.readFileSync(path.join(root, rel), 'utf8');
const texts = (root, ...paths) => paths.map((p) => read(root, p));
const olds = (...paths) => Object.fromEntries(paths.map((p) => [p, 'old ' + p]));
const edits = (...paths) => paths.map((p) => ({ path: p, before: 'old ' + p, after: 'new ' + p }));

function write(root, files) {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  }
}

function project(t, files = {}) {
  const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pg-defense-safety-')));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const root = path.join(base, 'app');
  write(root, { 'package.json': '{"name":"app","dependencies":{"pg":"8"}}', ...files });
  return root;
}

// Every file below a folder with its bytes, so that "nothing was changed" also covers the change
// history, the lock and temporary files.
function snapshot(dir) {
  const all = {};
  for (const entry of fs.readdirSync(dir, { recursive: true, withFileTypes: true })) {
    const p = path.join(entry.parentPath, entry.name);
    if (entry.isFile()) all[path.relative(dir, p)] = fs.readFileSync(p, 'latin1');
  }
  return all;
}

const stateFiles = (root) => fs.readdirSync(path.join(root, state));
const sets = (root) => stateFiles(root).filter((name) => /^\d{13}-/.test(name));
const leftovers = (root, folder) =>
  fs.readdirSync(path.join(root, folder)).filter((name) => /^\.pg-defense-.*\.tmp$/.test(name));
const journalFile = (root, id) => path.join(root, state, id, 'journal.json');
const readJournal = (root, id) => JSON.parse(fs.readFileSync(journalFile(root, id), 'utf8'));
const writeJournal = (root, id, data) => fs.writeFileSync(journalFile(root, id), JSON.stringify(data));

function refusal(fn) {
  try {
    fn();
  } catch (err) {
    return err;
  }
  return assert.fail('the call was not refused');
}

// Runs apply or restore in a process that dies at the nth source file: the new text is in its
// temporary file, the source is not replaced yet and no finally block runs, as after a kill or a
// power cut. With n = 0 it dies before it writes a journal, with n = -1 when everything is done but the
// lock. The lock that stays is removed by hand, as the next steps of LOCK_PRESENT say. Returns what the
// next run says about it.
function stopByForce(root, n, call, ...args) {
  const script = [
    "const fs = require('node:fs');",
    'const [lib, state, n, call, args] = JSON.parse(process.argv[1]);',
    'const { renameSync, unlinkSync } = fs;',
    'let seen = 0;',
    'fs.renameSync = (from, to) => {',
    '  if (n === 0 || (!to.includes(state) && ++seen === n)) process.exit(77);',
    '  renameSync(from, to);',
    '};',
    'fs.unlinkSync = (p) => {',
    "  if (n === -1 && p.endsWith('writer.lock')) process.exit(77);",
    '  unlinkSync(p);',
    '};',
    'require(lib)[call](...args);',
  ].join('\n');
  const run = spawnSync(
    process.execPath,
    ['-e', script, JSON.stringify([lib, state, n, call, [root, ...args]])],
    { encoding: 'utf8', windowsHide: true, timeout: 120000 },
  );
  assert.equal(run.status, 77, run.stderr);
  const { message } = refusal(() => atomicApply(root, []));
  fs.unlinkSync(path.join(root, state, 'writer.lock'));
  return message;
}

// Calls `action` when apply or restore has just begun to write the text for its nth source file.
function whileWriting(t, n, action) {
  const open = fs.openSync;
  let seen = 0;
  const mock = t.mock.method(fs, 'openSync', (p, ...rest) => {
    const fd = open(p, ...rest);
    if (/\.pg-defense-[^\\/]+\.tmp$/.test(p) && !p.includes(state) && ++seen === n) action();
    return fd;
  });
  return () => mock.mock.restore();
}

// --- The four devices whose loss damaged a project in the outside evaluation -------------------

test('restore takes back an interrupted change set before an older finished one', (t) => {
  const all = ['src/a.js', 'src/b.js', 'src/c.js'];
  const root = project(t, olds(...all));
  const finished = atomicApply(root, edits('src/a.js'));
  stopByForce(root, 2, 'atomicApply', edits('src/b.js', 'src/c.js'));
  assert.deepEqual(texts(root, ...all), ['new src/a.js', 'new src/b.js', 'old src/c.js']);

  assert.notEqual(restoreLatest(root).transaction, finished);
  assert.deepEqual(texts(root, ...all), ['new src/a.js', 'old src/b.js', 'old src/c.js']);
  assert.equal(restoreLatest(root).transaction, finished);
  assert.deepEqual(texts(root, ...all), Object.values(olds(...all)));
});

test('a file that the user saves while apply is running keeps the text of the user', (t) => {
  const all = ['src/a.js', 'src/b.js', 'src/c.js'];
  const root = project(t, olds(...all));
  const done = whileWriting(t, 2, () => write(root, { 'src/b.js': 'text of the user' }));
  const err = refusal(() => atomicApply(root, edits(...all)));
  done();
  assert.equal(err.code, 'UNFINISHED_CHANGESET');
  assert.deepEqual(err.files, ['src/b.js']);
  assert.match(err.message, /src\/b\.js/);
  assert.deepEqual(texts(root, 'src/b.js', 'src/c.js'), ['text of the user', 'old src/c.js']);

  // The part that was written can still be taken back once the text of the user is elsewhere.
  write(root, olds('src/b.js'));
  assert.equal(restoreLatest(root).count, 1);
  assert.deepEqual(texts(root, ...all), Object.values(olds(...all)));
});

test('pg that a lock file takes from a patch or another package is left for review', (t) => {
  const root = project(t);
  const editable = (name, text) => {
    write(root, { [name]: text });
    const { canTransformPg } = scanProject(root);
    fs.unlinkSync(path.join(root, name));
    return canTransformPg;
  };
  const yarn = (key, resolution) =>
    `__metadata:\n  version: 8\n\n"${key}":\n  version: 8.13.1\n  resolution: "${resolution}"\n`;
  const pnpm = "lockfileVersion: '9.0'\n\npackages:\n\n  pg@8.13.1:\n    engines: {node: '>= 8.0.0'}\n";

  assert.equal(editable('yarn.lock', yarn('pg@npm:8', 'pg@npm:8.13.1')), true);
  assert.equal(editable('pnpm-lock.yaml', pnpm), true);

  assert.equal(editable('yarn.lock', yarn('pg@patch:pg@npm%3A8.13.1#~/pg.patch', 'pg@patch:x')), false);
  assert.equal(editable('yarn.lock', yarn('pg@npm:other-driver@^1.0.0', 'other-driver@npm:1.0.0')), false);
  assert.equal(
    editable('pnpm-lock.yaml', pnpm + '\npatchedDependencies:\n  pg@8.13.1:\n    path: patches/pg.patch\n'),
    false,
  );
  // What cannot be read cannot be ruled out.
  assert.equal(editable('yarn.lock', Buffer.from([0x70, 0x67, 0xff, 0xfe])), false);
});

test('a package nested in a Git repository is neither read nor edited', (t) => {
  const root = project(t, {
    'src/a.js': 'a',
    'packages/other/package.json': '{}',
    'packages/other/src/b.js': 'b',
  });
  if (spawnSync('git', ['init', '-q', root]).status !== 0) return t.skip('git unavailable');
  const { files, skipped } = scanProject(root);
  assert.deepEqual(
    files.map((f) => f.path),
    ['package.json', 'src/a.js'],
  );
  assert.deepEqual(skipped, []);
});

// --- Before the first source is written --------------------------------------------------------

test('every backup and the journal are on disk before the first source is written', (t) => {
  const root = project(t, olds('src/a.js', 'src/b.js'));
  let seen;
  const done = whileWriting(t, 1, () => {
    const [id] = sets(root);
    seen = {
      phase: readJournal(root, id).phase,
      backups: ['0.bak', '1.bak'].map((name) => read(root, path.join(state, id, name))),
      sources: texts(root, 'src/a.js', 'src/b.js'),
    };
  });
  atomicApply(root, edits('src/a.js', 'src/b.js'));
  done();
  const before = ['old src/a.js', 'old src/b.js'];
  assert.deepEqual(seen, { phase: 'prepared', backups: before, sources: before });
});

test('apply that cannot save a backup leaves the project as it was', (t) => {
  const root = project(t, olds('src/a.js', 'src/b.js'));
  const writeFile = fs.writeFileSync;
  const mock = t.mock.method(fs, 'writeFileSync', (target, text, ...rest) => {
    if (text === 'old src/b.js') throw Object.assign(new Error('no space left'), { code: 'ENOSPC' });
    return writeFile(target, text, ...rest);
  });
  assert.equal(refusal(() => atomicApply(root, edits('src/a.js', 'src/b.js'))).code, 'ENOSPC');
  mock.mock.restore();
  assert.deepEqual(texts(root, 'src/a.js', 'src/b.js'), ['old src/a.js', 'old src/b.js']);
  assert.deepEqual(stateFiles(root), ['.gitignore']);
  assert.ok(atomicApply(root, edits('src/a.js', 'src/b.js')));
});

test('apply without an edit reports an unfinished change set and otherwise creates nothing', (t) => {
  const root = project(t, olds('src/a.js', 'src/b.js'));
  assert.equal(atomicApply(root, []), null);
  assert.ok(!fs.existsSync(path.join(root, state)));

  // After a stop the next run can find nothing left to edit, but the change set is not finished.
  stopByForce(root, 2, 'atomicApply', edits('src/a.js', 'src/b.js'));
  const [id] = sets(root);
  const err = refusal(() => atomicApply(root, []));
  assert.equal(err.code, 'UNFINISHED_CHANGESET');
  assert.ok(err.message.includes(id), err.message);
  assert.equal(restoreLatest(root).transaction, id);
  assert.equal(atomicApply(root, []), null);
  assert.deepEqual(texts(root, 'src/a.js', 'src/b.js'), ['old src/a.js', 'old src/b.js']);
});

test('files changed since the analysis stop apply, and all of them are named', (t) => {
  const all = ['src/a.js', 'src/b.js', 'src/c.js'];
  const root = project(t, olds(...all));
  write(root, { 'src/b.js': 'newer b', 'src/c.js': 'newer c' });
  const err = refusal(() => atomicApply(root, edits(...all)));
  assert.equal(err.code, 'CONFLICT_CHANGED');
  assert.deepEqual(err.files, ['src/b.js', 'src/c.js']);
  assert.deepEqual(texts(root, ...all), ['old src/a.js', 'newer b', 'newer c']);
  assert.deepEqual(sets(root), []);
});

test('two edits of the same file are refused', (t) => {
  const root = project(t, olds('src/a.js', 'src/b.js'));
  const err = refusal(() => atomicApply(root, edits('src/b.js', 'src/a.js', 'src/a.js')));
  assert.equal(err.code, 'DUPLICATE_TARGET');
  assert.deepEqual(texts(root, 'src/a.js', 'src/b.js'), ['old src/a.js', 'old src/b.js']);
});

test('a second file that cannot be replaced takes the first one back', (t) => {
  const root = project(t, olds('src/a.js', 'src/b.js'));
  const rename = fs.renameSync;
  const mock = t.mock.method(fs, 'renameSync', (from, to) => {
    if (path.basename(to) === 'b.js') throw Object.assign(new Error('in use'), { code: 'EBUSY' });
    return rename(from, to);
  });
  const err = refusal(() => atomicApply(root, edits('src/a.js', 'src/b.js')));
  assert.equal(err.code, 'EBUSY');
  assert.match(err.message, /^Apply stopped at src\/b\.js \(in use\)\. .*taken back, so no file is changed\.$/);
  mock.mock.restore();
  assert.deepEqual(texts(root, 'src/a.js', 'src/b.js'), ['old src/a.js', 'old src/b.js']);
  assert.deepEqual(leftovers(root, 'src'), []);
  assert.equal(restoreLatest(root).count, 0);
});

// A rename that fails as on Windows when another program holds the target open.
function holdOpen(t, ...names) {
  const rename = fs.renameSync;
  const mock = t.mock.method(fs, 'renameSync', (from, to) => {
    if (!names.includes(path.basename(to))) return rename(from, to);
    const text = `EBUSY: resource busy or locked, rename '${from}' -> '${to}'`;
    throw Object.assign(new Error(text), { code: 'EBUSY', syscall: 'rename' });
  });
  return () => mock.mock.restore();
}

test('a stopped apply names the file and the cause, also when its edits cannot be taken back', (t) => {
  const all = ['src/a.js', 'src/b.js'];
  const root = project(t, olds(...all));
  const release = holdOpen(t, 'b.js');
  const { message } = refusal(() => atomicApply(root, edits(...all)));
  release();
  assert.match(message, /^Apply stopped at src\/b\.js \(EBUSY: resource busy or locked[^)]*\)\. /);
  // The full paths and the name of the temporary file tell the user nothing.
  assert.doesNotMatch(message, /\.tmp|->/);

  // The first file is edited, and then the user saves it: it cannot be taken back.
  const done = whileWriting(t, 2, () => write(root, { 'src/a.js': 'text of the user' }));
  const hold = holdOpen(t, 'b.js');
  const err = refusal(() => atomicApply(root, edits(...all)));
  hold();
  done();
  assert.equal(err.code, 'UNFINISHED_CHANGESET');
  assert.deepEqual(err.files, ['src/a.js']);
  assert.match(err.message, /^Apply stopped at src\/b\.js \(EBUSY: .*taken back: src\/a\.js \(edited after apply\)$/);
  assert.deepEqual(texts(root, ...all), ['text of the user', 'old src/b.js']);
});

test('a folder in which no file can be created is not blamed on another program', (t) => {
  const root = project(t, olds('src/a.js'));
  const open = fs.openSync;
  const denied = (code) =>
    t.mock.method(fs, 'openSync', (p, ...rest) => {
      if (!/\.pg-defense-[^\\/]+\.tmp$/.test(p) || p.includes(state)) return open(p, ...rest);
      const err = new Error(`${code}: operation not permitted, open '${p}'`);
      throw Object.assign(err, { code, syscall: 'open', path: p });
    });
  for (const code of ['EPERM', 'EACCES', 'EROFS']) {
    const mock = denied(code);
    const { message } = refusal(() => atomicApply(root, edits('src/a.js')));
    mock.mock.restore();
    const why = `(${code}: operation not permitted, no new file can be created in this folder)`;
    assert.ok(message.startsWith(`Apply stopped at src/a.js ${why}. `), message);
  }
  assert.deepEqual(texts(root, 'src/a.js'), ['old src/a.js']);
});

// --- Files that must not be replaced -----------------------------------------------------------

test('read-only and hard-linked files stop the whole change set, and all of them are named', (t) => {
  const all = ['src/a.js', 'src/b.js', 'src/c.js'];
  const root = project(t, olds(...all));
  fs.chmodSync(path.join(root, 'src/b.js'), 0o444);
  fs.linkSync(path.join(root, 'src/c.js'), path.join(root, 'other-name.txt'));
  const err = refusal(() => atomicApply(root, edits(...all)));
  const { mode } = fs.statSync(path.join(root, 'src/b.js'));
  fs.chmodSync(path.join(root, 'src/b.js'), 0o644);
  assert.equal(err.code, 'UNSAFE_PATH');
  assert.deepEqual(err.files, ['src/b.js', 'src/c.js']);
  assert.match(err.message, /src\/b\.js \(read-only.*src\/c\.js \(hard link/);
  assert.deepEqual(texts(root, ...all), Object.values(olds(...all)));
  assert.equal(mode & 0o222, 0);
  assert.deepEqual(sets(root), []);
});

test('the other files can be edited and restored when the blocked ones are left out', (t) => {
  const all = ['src/a.js', 'src/b.js', 'src/c.js', 'src/d.js'];
  const root = project(t, olds(...all));
  fs.chmodSync(path.join(root, 'src/b.js'), 0o444);
  fs.linkSync(path.join(root, 'src/c.js'), path.join(root, 'other-name.txt'));
  const free = edits(...all).filter((c) => !editBlocker(root, c.path));
  assert.deepEqual(
    free.map((c) => c.path),
    ['src/a.js', 'src/d.js'],
  );
  atomicApply(root, free);
  assert.deepEqual(texts(root, ...all, 'other-name.txt'), [
    'new src/a.js',
    'old src/b.js',
    'old src/c.js',
    'new src/d.js',
    'old src/c.js',
  ]);
  assert.equal(restoreLatest(root).count, 2);
  fs.chmodSync(path.join(root, 'src/b.js'), 0o644);
  assert.deepEqual(texts(root, ...all), Object.values(olds(...all)));
});

test('a file that the user may read but not write is left alone', (t) => {
  if (process.getuid?.() === 0) return t.skip('root may write every file');
  const root = project(t, olds('src/a.js', 'src/b.js'));
  fs.chmodSync(path.join(root, 'src/a.js'), 0o402);
  const err = refusal(() => atomicApply(root, edits('src/a.js', 'src/b.js')));
  fs.chmodSync(path.join(root, 'src/a.js'), 0o644);
  assert.deepEqual(err.files, ['src/a.js']);
  assert.deepEqual(texts(root, 'src/a.js', 'src/b.js'), ['old src/a.js', 'old src/b.js']);
});

test('a file that gets a second name while apply is running is not replaced', (t) => {
  const all = ['src/a.js', 'src/b.js'];
  const root = project(t, olds(...all));
  const second = path.join(root, 'other-name.txt');
  const done = whileWriting(t, 2, () => fs.linkSync(path.join(root, 'src/b.js'), second));
  const err = refusal(() => atomicApply(root, edits(...all)));
  done();
  assert.deepEqual(err.files, ['src/b.js']);
  assert.deepEqual(texts(root, 'src/b.js', 'other-name.txt'), ['old src/b.js', 'old src/b.js']);
  fs.unlinkSync(second);
  assert.equal(restoreLatest(root).count, 1);
  assert.deepEqual(texts(root, ...all), Object.values(olds(...all)));
});

test('a linked folder that leads out of the package is neither read nor edited', (t) => {
  const root = project(t, olds('src/a.js'));
  const outside = path.join(path.dirname(root), 'outside');
  write(outside, { 'x.js': 'old linked/x.js', 'y.js': 'old src/y.js' });
  fs.symlinkSync(outside, path.join(root, 'linked'), 'junction');
  let paths = ['linked/x.js'];
  try {
    fs.symlinkSync(path.join(outside, 'y.js'), path.join(root, 'src/y.js'), 'file');
    paths = ['linked/x.js', 'src/y.js'];
  } catch (err) {
    // Windows allows a file link only with a special right; the folder link above needs none.
    if (err.code !== 'EPERM') throw err;
  }
  const scanned = scanProject(root).files.map((f) => f.path);
  assert.deepEqual(scanned, ['package.json', 'src/a.js']);
  for (const p of paths) assert.equal(refusal(() => atomicApply(root, edits(p))).code, 'UNSAFE_PATH');
  assert.deepEqual(texts(outside, 'x.js', 'y.js'), ['old linked/x.js', 'old src/y.js']);
});

test('apply writes only JavaScript files of the package itself', (t) => {
  const root = project(t);
  const outside = path.join(path.dirname(root), 'outside.js');
  const targets = {
    '../outside.js': outside,
    [outside.replaceAll('\\', '/')]: outside,
    '../app/src/a.js': 'src/a.js',
    'src\\a.js': 'src/a.js',
    './src/a.js': 'src/a.js',
    'src//a.js': 'src/a.js',
    'src/a.js.': 'src/a.js',
    'src/a.js::$DATA': 'src/a.js',
    '.github/workflows/release.js': '.github/workflows/release.js',
    '.husky/pre-commit.js': '.husky/pre-commit.js',
    'node_modules/pg/index.js': 'node_modules/pg/index.js',
    'vendor/a.js': 'vendor/a.js',
    'dist/a.js': 'dist/a.js',
    'package.json': 'package.json',
    'src/schema.sql': 'src/schema.sql',
    'src/a.ts': 'src/a.ts',
  };
  // Each target exists with the expected text, so only the path can be the reason for the refusal.
  for (const file of Object.values(targets)) {
    const p = path.resolve(root, file);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, 'old');
  }
  for (const [name, file] of Object.entries(targets)) {
    const err = refusal(() => atomicApply(root, [{ path: name, before: 'old', after: 'new' }]));
    assert.equal(err.code, 'UNSAFE_PATH', name);
    assert.equal(fs.readFileSync(path.resolve(root, file), 'utf8'), 'old', name);
  }
  assert.ok(atomicApply(root, [{ path: 'src/a.js', before: 'old', after: 'new' }]));
});

// --- Size limits -------------------------------------------------------------------------------

test('a source above 4 MiB is not edited, and an edit cannot grow a file above 4 MiB', (t) => {
  const root = project(t);
  const full = 'a'.repeat(sizeLimit);
  const attempt = (before, after) => {
    write(root, { 'src/a.js': before });
    return atomicApply(root, [{ path: 'src/a.js', before, after }]);
  };
  assert.equal(refusal(() => attempt(full + 'a', 'short')).code, 'UNSAFE_PATH');
  assert.equal(read(root, 'src/a.js').length, sizeLimit + 1);
  // The limit counts bytes: this text has fewer characters than the limit.
  const wide = '\u00e9'.repeat(sizeLimit / 2);
  assert.equal(refusal(() => attempt('short', wide + 'a')).code, 'OVERSIZED_EDIT');
  assert.equal(read(root, 'src/a.js'), 'short');
  assert.ok(attempt(full, 'short'));
  assert.ok(attempt('short', wide));
  assert.equal(restoreLatest(root).count, 1);
  assert.equal(read(root, 'src/a.js'), 'short');
});

test('a scan stops above 15,000 files instead of reporting on a part of them', (t) => {
  const root = project(t, { 'src/a.js': '' });
  const readdir = fs.readdirSync;
  let count;
  t.mock.method(fs, 'readdirSync', (dir, ...rest) => {
    if (dir !== path.join(root, 'src')) return readdir(dir, ...rest);
    return Array.from({ length: count }, (_, i) => ({
      name: 'f' + i + '.js',
      isSymbolicLink: () => false,
      isDirectory: () => false,
      isFile: () => true,
    }));
  });
  count = 14999; // package.json is the 15,000th file.
  assert.equal(scanProject(root).skipped.length, count);
  count = 15000;
  assert.equal(refusal(() => scanProject(root)).code, 'FILE_LIMIT_EXCEEDED');
});

test('a scan stops above 64 MiB instead of reporting on a part of the project', (t) => {
  const root = project(t, { 'src/f0.sql': '-'.repeat(sizeLimit) });
  const link = (i) => fs.linkSync(path.join(root, 'src/f0.sql'), path.join(root, 'src/f' + i + '.sql'));
  for (let i = 1; i < 15; i++) link(i);
  assert.equal(scanProject(root).files.length, 16);
  link(15); // 64 MiB of SQL and a package.json
  assert.equal(refusal(() => scanProject(root)).code, 'BUDGET_EXCEEDED');
});

// --- Lock and state folder ---------------------------------------------------------------------

test('apply and restore change nothing while another run holds the lock', (t) => {
  const root = project(t, olds('src/a.js', 'src/b.js'));
  atomicApply(root, edits('src/a.js'));
  assert.ok(!stateFiles(root).includes('writer.lock'));
  write(root, { [state + '/writer.lock']: '{"pid":1,"host":"other"}' });
  const before = snapshot(root);
  assert.equal(refusal(() => atomicApply(root, edits('src/b.js'))).code, 'LOCK_PRESENT');
  assert.equal(refusal(() => restoreLatest(root)).code, 'LOCK_PRESENT');
  assert.deepEqual(snapshot(root), before);

  fs.unlinkSync(path.join(root, state, 'writer.lock'));
  write(root, { 'src/b.js': 'newer' });
  refusal(() => atomicApply(root, edits('src/b.js')));
  assert.ok(!stateFiles(root).includes('writer.lock'), 'a refused run gives the lock back');
});

test('a run that is refused names the lock file and what stands in it', (t) => {
  const root = project(t, olds('src/a.js', 'src/b.js'));
  const lock = path.join(root, state, 'writer.lock');
  let during;
  const done = whileWriting(t, 1, () => {
    during = refusal(() => restoreLatest(root));
  });
  const id = atomicApply(root, edits('src/a.js'));
  done();
  assert.equal(during.code, 'LOCK_PRESENT');
  const owner = `names apply, change set ${id}, process ${process.pid}, host ${os.hostname()}. This run changed nothing.`;
  assert.ok(during.message.endsWith('.node-pg-defense/writer.lock ' + owner), during.message);
  assert.doesNotMatch(during.message, /README/);

  const long = 'sjc20-cb407-0b0f4c0e-6f0f-4a39-9d6d-3a1c2f4e5d6b-0123456789AB.local';
  assert.ok(long.length > 64);
  const locks = {
    '{"pid":1,"host":"other"}': 'names process 1, host other.', // written by v0.31.0
    [`{"pid":1,"host":"${long}"}`]: `names process 1, host ${long}.`,
    [`{"pid":1,"host":"${'a'.repeat(253)}"}`]: `names process 1, host ${'a'.repeat(253)}.`,
    [`{"pid":1,"host":"${'a'.repeat(254)}"}`]: 'names process 1.', // longer than a host name can be
    '{"pid":12,"host":"other","command":"restore"}': 'names restore, process 12, host other.',
    // Cut short by a stop, or not written by this tool: nothing of it is repeated.
    '': 'does not say which one.',
    '{"pid":12,"ho': 'does not say which one.',
    null: 'does not say which one.',
    '{"pid":"12; rm","host":"a\\u001b[2J b","command":"rm","transaction":"../../x"}': 'does not say which one.',
  };
  for (const [text, expected] of Object.entries(locks)) {
    fs.writeFileSync(lock, text);
    const { message } = refusal(() => restoreLatest(root));
    assert.ok(message.endsWith('writer.lock ' + expected + ' This run changed nothing.'), message);
  }
  fs.unlinkSync(lock);
  fs.mkdirSync(lock);
  assert.match(refusal(() => restoreLatest(root)).message, /does not say which one/);
});

test('the printed steps after a killed apply keep an older, finished change set', (t) => {
  const steps = nextLegalStepsFor('LOCK_PRESENT').join(' ');
  assert.match(steps, /Only after it has ended, delete .*writer\.lock and nothing else.* run the command that was stopped again/);
  assert.match(steps, /After apply: run .* apply .* again\. Run restore only if apply then stops with "An unfinished change set needs restore"/);
  const all = ['src/a.js', 'src/b.js', 'src/c.js'];
  // Stopped before there is a journal, in the middle, and at the last file.
  for (const stop of [0, 1, 2]) {
    const root = project(t, olds(...all));
    const finished = atomicApply(root, edits('src/a.js'));
    const change = edits('src/b.js', 'src/c.js');
    stopByForce(root, stop, 'atomicApply', change); // This also deletes the lock.
    let id;
    try {
      id = atomicApply(root, change);
    } catch (err) {
      assert.equal(err.code, 'UNFINISHED_CHANGESET');
      assert.notEqual(restoreLatest(root).transaction, finished);
      id = atomicApply(root, change);
    }
    assert.deepEqual(texts(root, ...all), all.map((p) => 'new ' + p), 'stop ' + stop);
    assert.equal(restoreLatest(root).transaction, id);
    assert.equal(restoreLatest(root).transaction, finished);
    assert.deepEqual(texts(root, ...all), Object.values(olds(...all)));
  }
});

test('the printed steps after a killed restore finish it and keep an older, finished change set', (t) => {
  const steps = nextLegalStepsFor('LOCK_PRESENT').join(' ');
  assert.match(steps, /After restore: run .* restore .* again, but not if .* is already restored\./);
  assert.match(steps, /If writer\.lock is gone after that, the named run has finished by itself; if it was a restore, do not run restore again\./);
  const all = ['src/a.js', 'src/b.js', 'src/c.js'];
  // Stopped before it writes its journal, at the first and at the last file, and after the last one.
  for (const stop of [0, 1, 2, -1]) {
    const root = project(t, olds(...all));
    const finished = atomicApply(root, edits('src/a.js'));
    const id = atomicApply(root, edits('src/b.js', 'src/c.js'));
    const message = stopByForce(root, stop, 'restoreLatest'); // This also deletes the lock.
    const how = stop === -1 ? 'already restored' : 'not restored yet';
    assert.match(message, new RegExp(`names restore, change set ${id}, process .* That change set is ${how}\\.`));
    if (!message.includes('already restored')) assert.equal(restoreLatest(root).transaction, id);
    assert.deepEqual(texts(root, ...all), ['new src/a.js', 'old src/b.js', 'old src/c.js'], 'stop ' + stop);

    // One more restore takes back the older change set, as the steps of an unfinished one warn.
    assert.equal(restoreLatest(root).transaction, finished);
  }
  assert.match(nextLegalStepsFor('UNFINISHED_CHANGESET').join(' '), /Once it prints Restored, do not run it again/);
});

test('a folder that only has the name of the change history is not used', (t) => {
  const marker = '# node-pg-defense local change history\n*\n';
  const refused = (prepare) => {
    const root = project(t, olds('src/a.js'));
    prepare(path.join(root, state), root);
    const before = snapshot(path.dirname(root));
    assert.equal(refusal(() => atomicApply(root, edits('src/a.js'))).code, 'UNSAFE_STATE_DIR');
    assert.equal(refusal(() => restoreLatest(root)).code, 'UNSAFE_STATE_DIR');
    assert.deepEqual(snapshot(path.dirname(root)), before);
  };
  refused((dir) => write(dir, { 'notes.txt': 'not ours' }));
  refused((dir) => write(dir, { '.gitignore': marker.replace('*', '#') }));
  refused((dir) => write(dir, { '.gitignore': marker + '!keep\n' }));
  refused((dir) => write(dir, { '.gitignore': (marker + '!keep\n').replaceAll('\n', '\r\n') }));
  // A short marker is completed only where it is the beginning of ours and stands alone.
  refused((dir) => write(dir, { '.gitignore': '*\n' }));
  refused((dir) => write(dir, { '.gitignore': '', 'notes.txt': 'not ours' }));
  refused((dir, root) => {
    write(root, { 'empty.txt': '' });
    fs.mkdirSync(dir);
    fs.linkSync(path.join(root, 'empty.txt'), path.join(dir, '.gitignore'));
  });
  refused((dir) => fs.writeFileSync(dir, 'a file'));
  refused((dir, root) => {
    const other = path.join(path.dirname(root), 'other');
    write(other, { '.gitignore': marker });
    fs.symlinkSync(other, dir, 'junction');
  });
});

test('a run that stopped right after it created the state folder does not block the next one', (t) => {
  const root = project(t, olds('src/a.js'));
  fs.mkdirSync(path.join(root, state));
  assert.ok(atomicApply(root, edits('src/a.js')));
  assert.equal(restoreLatest(root).count, 1);
});

test('a marker that was cut short by a stop is completed', (t) => {
  const root = project(t, olds('src/a.js'));
  const marker = path.join(root, state, '.gitignore');
  atomicApply(root, edits('src/a.js'));
  restoreLatest(root);
  const full = fs.readFileSync(marker, 'utf8');
  for (const length of [0, 1, full.length - 1]) {
    for (const run of [() => atomicApply(root, edits('src/a.js')), () => restoreLatest(root)]) {
      fs.rmSync(path.join(root, state), { recursive: true });
      write(root, { [state + '/.gitignore']: full.slice(0, length), 'src/a.js': 'old src/a.js' });
      run();
      assert.equal(fs.readFileSync(marker, 'utf8'), full);
    }
  }
});

test('a marker that another first run is writing at this moment is completed, not refused', (t) => {
  const root = project(t, olds('src/a.js'));
  const marker = path.join(root, state, '.gitignore');
  const open = fs.openSync;
  let raced = false;
  t.mock.method(fs, 'openSync', (p, flags, ...rest) => {
    if (p === marker && flags === 'wx') {
      // The other run was faster: its marker exists, but not all of the text is in it yet.
      fs.closeSync(open(marker, 'wx'));
      fs.appendFileSync(marker, '# node-pg');
      raced = true;
    }
    return open(p, flags, ...rest);
  });
  assert.ok(atomicApply(root, edits('src/a.js')));
  t.mock.restoreAll();
  assert.ok(raced);
  assert.equal(read(root, state + '/.gitignore'), '# node-pg-defense local change history\n*\n');
  assert.equal(restoreLatest(root).count, 1);
});

test('Git does not offer the backup copies for a commit', (t) => {
  const root = project(t, olds('src/a.js'));
  if (spawnSync('git', ['init', '-q', root]).status !== 0) return t.skip('git unavailable');
  atomicApply(root, edits('src/a.js'));
  const listed = spawnSync('git', ['-C', root, 'ls-files', '--others', '--exclude-standard'], {
    encoding: 'utf8',
  });
  assert.deepEqual(listed.stdout.trim().split(/\r?\n/), ['package.json', 'src/a.js']);
});

test('a journal that names another place or has been altered is not followed', (t) => {
  const root = project(t, olds('src/a.js', '.github/workflows/release.js'));
  const outside = path.join(path.dirname(root), 'outside.js');
  fs.writeFileSync(outside, 'new src/a.js');
  const id = atomicApply(root, edits('src/a.js'));
  const good = readJournal(root, id);
  const [file] = good.files;
  write(root, { '.github/workflows/release.js': 'new src/a.js' });
  const altered = [
    { ...good, files: [{ ...file, path: '../outside.js' }] },
    { ...good, files: [{ ...file, path: outside.replaceAll('\\', '/') }] },
    { ...good, files: [{ ...file, path: '.github/workflows/release.js' }] },
    { ...good, files: [{ ...file, path: 'package.json' }] },
    { ...good, files: [file, file] },
    { ...good, files: [] },
    { ...good, files: [{ ...file, before: 'x' }] },
    { ...good, files: [{ ...file, after: undefined }] },
    { ...good, files: [{ ...file, temp: 'a.js' }] },
    { ...good, files: [{ ...file, temp: '../' + file.temp }] },
    { ...good, files: [{ ...file, temp: [file.temp] }] },
    { ...good, phase: 'done' },
    { ...good, version: 2 },
    { ...good, files: [null] },
    null,
  ];
  for (const data of altered) {
    writeJournal(root, id, data);
    const before = snapshot(path.dirname(root));
    assert.equal(refusal(() => restoreLatest(root)).code, 'INVALID_JOURNAL', JSON.stringify(data));
    assert.deepEqual(snapshot(path.dirname(root)), before);
  }
  writeJournal(root, id, good);
  assert.equal(restoreLatest(root).count, 1);
});

test('a damaged journal is named, and the others work once its folder is moved away', (t) => {
  const all = ['src/a.js', 'src/b.js'];
  const root = project(t, olds(...all));
  const older = atomicApply(root, edits('src/a.js'));
  const newer = atomicApply(root, edits('src/b.js'));
  fs.writeFileSync(journalFile(root, older), '{"version":1,');
  for (const run of [() => restoreLatest(root), () => atomicApply(root, [])]) {
    const { code, message } = refusal(run);
    assert.deepEqual([code, message], ['INVALID_JOURNAL', `Invalid recovery journal: ${state}/${older}/journal.json`]);
  }
  assert.match(nextLegalStepsFor('INVALID_JOURNAL')[0], /Move its folder out of \.node-pg-defense\/ and keep it\. Apply can then be run again\./);
  fs.renameSync(path.join(root, state, older), path.join(path.dirname(root), older));
  assert.equal(restoreLatest(root).transaction, newer);
  assert.deepEqual(texts(root, ...all), ['new src/a.js', 'old src/b.js']);
});

test('without the damaged newest change set, restore takes back the one before it, as the steps say', (t) => {
  const all = ['src/a.js', 'src/b.js'];
  const root = project(t, olds(...all));
  const older = atomicApply(root, edits('src/a.js'));
  const newest = atomicApply(root, edits('src/b.js'));
  fs.writeFileSync(journalFile(root, newest), '{"version":1,');
  assert.match(refusal(() => restoreLatest(root)).message, new RegExp(newest));
  const away = path.join(path.dirname(root), newest);
  fs.renameSync(path.join(root, state, newest), away);
  assert.match(nextLegalStepsFor('INVALID_JOURNAL').join(' '), /Run restore again only to take back another change set: without the damaged folder it takes back the last finished apply that is left\./);
  assert.equal(restoreLatest(root).transaction, older);
  assert.deepEqual(texts(root, ...all), ['old src/a.js', 'new src/b.js']);
  // The copies in the folder are the sources before the damaged apply.
  const copies = fs.readdirSync(away).filter((name) => name.endsWith('.bak'));
  assert.deepEqual(copies.map((name) => fs.readFileSync(path.join(away, name), 'utf8')), ['old src/b.js']);
});

// --- Restore -----------------------------------------------------------------------------------

test('restore changes nothing when files were edited later, and names all of them', (t) => {
  const all = ['src/a.js', 'src/b.js', 'src/c.js', 'src/d.js'];
  const root = project(t, olds(...all));
  atomicApply(root, edits(...all));
  write(root, { 'src/b.js': 'new src/b.js and a later edit' });
  fs.renameSync(path.join(root, 'src/c.js'), path.join(root, 'src/renamed.js'));
  const before = snapshot(root);
  const err = refusal(() => restoreLatest(root));
  assert.equal(err.code, 'CONFLICT_CHANGED');
  assert.deepEqual(err.files, ['src/b.js', 'src/c.js']);
  assert.match(err.message, /src\/b\.js.*src\/c\.js/);
  assert.deepEqual(snapshot(root), before);

  write(root, { 'src/b.js': 'new src/b.js' });
  fs.renameSync(path.join(root, 'src/renamed.js'), path.join(root, 'src/c.js'));
  assert.equal(restoreLatest(root).count, 4);
  assert.deepEqual(texts(root, ...all), Object.values(olds(...all)));
});

test('a file that the user saves while restore is running keeps the text of the user', (t) => {
  const all = ['src/a.js', 'src/b.js'];
  const root = project(t, olds(...all));
  atomicApply(root, edits(...all));
  const done = whileWriting(t, 2, () => write(root, { 'src/b.js': 'text of the user' }));
  assert.equal(refusal(() => restoreLatest(root)).code, 'CONFLICT_CHANGED');
  done();
  assert.deepEqual(texts(root, ...all), ['old src/a.js', 'text of the user']);
  write(root, { 'src/b.js': 'new src/b.js' });
  assert.equal(restoreLatest(root).count, 1);
  assert.deepEqual(texts(root, ...all), Object.values(olds(...all)));
});

test('a restore that stops in the middle says where, why and how far it got', (t) => {
  const all = ['src/a.js', 'src/b.js', 'src/c.js'];
  const root = project(t, olds(...all));
  atomicApply(root, edits(...all));
  let release = holdOpen(t, 'b.js');
  const err = refusal(() => restoreLatest(root));
  release();
  assert.equal(err.code, 'UNFINISHED_CHANGESET');
  assert.deepEqual(err.files, ['src/b.js']);
  assert.match(
    err.message,
    /^Restore stopped at src\/b\.js \(EBUSY: resource busy or locked[^)]*\); 1 of 3 file\(s\) have their original text\. Run restore again\.$/,
  );
  assert.deepEqual(texts(root, ...all), ['old src/a.js', 'new src/b.js', 'new src/c.js']);

  // The journal can be held open as well. Its first writing comes before the first source.
  release = holdOpen(t, 'journal.json');
  const { message } = refusal(() => restoreLatest(root));
  release();
  assert.match(message, /^Restore stopped at its journal \(EBUSY: .*; 1 of 3 file\(s\) have/);
  assert.equal(restoreLatest(root).count, 2);
  assert.deepEqual(texts(root, ...all), Object.values(olds(...all)));
});

test('a file that cannot be read stops restore before anything is written, with the cause', (t) => {
  const all = ['src/a.js', 'src/b.js'];
  const root = project(t, olds(...all));
  atomicApply(root, edits(...all));
  const before = snapshot(root);
  const readFile = fs.readFileSync;
  const mock = t.mock.method(fs, 'readFileSync', (p, ...rest) => {
    if (path.basename(String(p)) !== 'b.js') return readFile(p, ...rest);
    throw Object.assign(new Error(`EBUSY: resource busy or locked, open '${p}'`), { code: 'EBUSY', syscall: 'open' });
  });
  const err = refusal(() => restoreLatest(root));
  mock.mock.restore();
  assert.equal(err.code, 'UNFINISHED_CHANGESET');
  assert.match(err.message, /^Restore conflict, nothing was changed: src\/b\.js \(EBUSY: resource busy or locked[^)']*\)$/);
  assert.deepEqual(snapshot(root), before);
  assert.equal(restoreLatest(root).count, 2);
});

test('a file that was deleted after apply can be put back from the backup named in the error', (t) => {
  const all = ['src/a.js', 'src/b.js', 'lib/c.js'];
  const root = project(t, olds(...all));
  atomicApply(root, edits(...all));
  fs.unlinkSync(path.join(root, 'src/b.js'));
  fs.rmSync(path.join(root, 'lib'), { recursive: true });
  const before = snapshot(root);
  const err = refusal(() => restoreLatest(root));
  assert.equal(err.code, 'FILE_MISSING');
  assert.deepEqual(err.files, ['src/b.js', 'lib/c.js']);
  assert.deepEqual(snapshot(root), before);

  // Do what the next steps say, with the paths from the message only.
  assert.match(nextLegalStepsFor(err.code).join(' '), /copy the \.bak file named in the error .* run restore again/);
  const named = [...err.message.matchAll(/([\w/.]+) \(missing or renamed; its text before apply is in ([^)]+)\)/g)];
  assert.deepEqual(named.map((m) => m[1]), err.files);
  for (const [, file, backup] of named) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.copyFileSync(path.join(root, backup), path.join(root, file));
  }
  assert.equal(restoreLatest(root).count, 1);
  assert.deepEqual(texts(root, ...all), Object.values(olds(...all)));
});

test('one damaged backup keeps every file as it is', (t) => {
  const all = ['src/a.js', 'src/b.js'];
  const root = project(t, olds(...all));
  const id = atomicApply(root, edits(...all));
  const backup = path.join(root, state, id, '1.bak');
  const damage = [
    () => fs.writeFileSync(backup, 'OLD src/b.js'),
    () => fs.unlinkSync(backup),
    () => fs.mkdirSync(backup),
  ];
  for (const harm of damage) {
    harm();
    const before = snapshot(root);
    assert.equal(refusal(() => restoreLatest(root)).code, 'BACKUP_INTEGRITY');
    assert.deepEqual(snapshot(root), before);
  }
  fs.rmdirSync(backup);
  fs.writeFileSync(backup, 'old src/b.js');
  assert.equal(restoreLatest(root).count, 2);
});

test('a file that got a second name after apply stops restore before anything is written', (t) => {
  const all = ['src/a.js', 'src/b.js'];
  const root = project(t, olds(...all));
  atomicApply(root, edits(...all));
  fs.linkSync(path.join(root, 'src/b.js'), path.join(root, 'other-name.txt'));
  const before = snapshot(root);
  const err = refusal(() => restoreLatest(root));
  assert.equal(err.code, 'UNSAFE_PATH');
  assert.deepEqual(err.files, ['src/b.js']);
  assert.deepEqual(snapshot(root), before);
  fs.unlinkSync(path.join(root, 'other-name.txt'));
  assert.equal(restoreLatest(root).count, 2);
});

test('a file that was made read-only after apply does not leave the project half restored', (t) => {
  const all = ['src/a.js', 'src/b.js', 'src/c.js'];
  const root = project(t, olds(...all));
  atomicApply(root, edits(...all));
  fs.chmodSync(path.join(root, 'src/b.js'), 0o444);
  if (process.platform === 'win32') {
    // Windows does not replace a read-only file. Other systems do, and restore goes on there.
    const before = snapshot(root);
    const err = refusal(() => restoreLatest(root));
    assert.equal(err.code, 'UNSAFE_PATH');
    assert.deepEqual(err.files, ['src/b.js']);
    assert.deepEqual(snapshot(root), before);
    fs.chmodSync(path.join(root, 'src/b.js'), 0o644);
  }
  assert.equal(restoreLatest(root).count, 3);
  assert.deepEqual(texts(root, ...all), all.map((p) => 'old ' + p));
});

test('restore does not follow a folder that was moved and linked after apply', (t) => {
  const root = project(t, olds('src/a.js'));
  atomicApply(root, edits('src/a.js'));
  const moved = path.join(path.dirname(root), 'moved');
  fs.renameSync(path.join(root, 'src'), moved);
  fs.symlinkSync(moved, path.join(root, 'src'), 'junction');
  const err = refusal(() => restoreLatest(root));
  assert.equal(err.code, 'UNSAFE_PATH');
  assert.deepEqual(err.files, ['src/a.js']);
  assert.equal(read(moved, 'a.js'), 'new src/a.js');
});

// --- Temporary files after a forced stop -------------------------------------------------------

test('restore removes the temporary file of an interrupted apply and no other file', (t) => {
  const root = project(t, olds('src/a.js', 'src/b.js', 'lib/c.js'));
  stopByForce(root, 2, 'atomicApply', edits('src/a.js', 'src/b.js'));
  const [name, ...more] = leftovers(root, 'src');
  assert.deepEqual(more, []);
  assert.equal(read(root, 'src/' + name), 'new src/b.js');
  // A stop in the middle of the write leaves a part of the text; the file is still ours.
  write(root, { ['src/' + name]: 'new sr' });
  const others = [
    'src/.pg-defense-11111111-1111-4111-8111-111111111111.tmp',
    'src/' + name + '.bak',
    'src/copy-of-' + name,
    'lib/' + name,
    name,
  ];
  for (const p of others) write(root, { [p]: 'new src/b.js' });

  assert.deepEqual(restoreLatest(root).removedTemporaryFiles, ['src/' + name]);
  assert.ok(!fs.existsSync(path.join(root, 'src', name)));
  assert.deepEqual(texts(root, 'src/a.js', 'src/b.js'), ['old src/a.js', 'old src/b.js']);
  for (const p of others) assert.equal(read(root, p), 'new src/b.js', p);
});

test('apply after an interrupted one removes its temporary file and changes no source', (t) => {
  const all = ['src/a.js', 'src/b.js', 'src/c.js'];
  const root = project(t, olds(...all));
  stopByForce(root, 2, 'atomicApply', edits('src/a.js', 'src/b.js'));
  assert.equal(leftovers(root, 'src').length, 1);
  assert.equal(refusal(() => atomicApply(root, edits('src/c.js'))).code, 'UNFINISHED_CHANGESET');
  assert.deepEqual(leftovers(root, 'src'), []);
  assert.deepEqual(texts(root, ...all), ['new src/a.js', 'old src/b.js', 'old src/c.js']);
  assert.equal(sets(root).length, 1);

  assert.equal(restoreLatest(root).count, 1);
  assert.ok(atomicApply(root, edits('src/c.js')));
  assert.deepEqual(texts(root, ...all), ['old src/a.js', 'old src/b.js', 'new src/c.js']);
});

test('restore can be repeated after a forced stop in the middle of restore', (t) => {
  const all = ['src/a.js', 'src/b.js'];
  const root = project(t, olds(...all));
  atomicApply(root, edits(...all));
  stopByForce(root, 2, 'restoreLatest');
  assert.deepEqual(texts(root, ...all), ['old src/a.js', 'new src/b.js']);
  const names = leftovers(root, 'src');
  assert.equal(names.length, 1);
  assert.deepEqual(restoreLatest(root).removedTemporaryFiles, ['src/' + names[0]]);
  assert.deepEqual(leftovers(root, 'src'), []);
  assert.deepEqual(texts(root, ...all), Object.values(olds(...all)));
});

test('a leftover name that is a link, a folder or a second name of a file is not touched', (t) => {
  const root = project(t, olds('src/a.js', 'src/b.js', 'src/c.js'));
  const id = atomicApply(root, edits('src/a.js', 'src/b.js', 'src/c.js'));
  const data = readJournal(root, id);
  const [linked, folder, named] = data.files.map((f) => path.join(root, 'src', f.temp));
  const outside = path.join(path.dirname(root), 'outside');
  write(outside, { 'x.txt': 'x' });
  fs.symlinkSync(outside, linked, 'junction');
  fs.mkdirSync(folder);
  write(root, { 'other-name.txt': 'keep' });
  fs.linkSync(path.join(root, 'other-name.txt'), named);
  writeJournal(root, id, { ...data, phase: 'prepared' });

  const result = restoreLatest(root);
  assert.equal(result.count, 3);
  assert.deepEqual(result.removedTemporaryFiles, []);
  assert.equal(read(linked, 'x.txt'), 'x');
  assert.ok(fs.statSync(folder).isDirectory());
  assert.equal(fs.readFileSync(named, 'utf8'), 'keep');
});

test('restore of a finished change set removes no temporary file', (t) => {
  const root = project(t, olds('src/a.js'));
  const id = atomicApply(root, edits('src/a.js'));
  const name = 'src/' + readJournal(root, id).files[0].temp;
  write(root, { [name]: 'keep' });
  assert.deepEqual(restoreLatest(root), { count: 1, transaction: id, removedTemporaryFiles: [] });
  assert.equal(read(root, name), 'keep');
});

test('a change history written by an earlier release is still restored', (t) => {
  const all = ['src/a.js', 'src/b.js'];
  const root = project(t, olds(...all));
  const olderFormat = (id) => {
    const data = readJournal(root, id);
    for (const f of data.files) delete f.temp;
    delete data.folderNumber;
    writeJournal(root, id, data);
  };
  // Such a journal does not say where it was made, so the user has to say that it is an own one.
  const ownHistory = true;
  olderFormat(atomicApply(root, edits(...all)));
  assert.equal(restoreLatest(root, { ownHistory }).count, 2);
  assert.deepEqual(texts(root, ...all), Object.values(olds(...all)));

  stopByForce(root, 2, 'atomicApply', edits(...all));
  olderFormat(sets(root).sort().at(-1));
  const [name] = leftovers(root, 'src');
  // Without a recorded name only a file with exactly the text of this change set is its own.
  const others = {
    'src/.pg-defense-11111111-1111-4111-8111-111111111111.tmp': 'text of something else',
    'src/.pg-defense-copy.tmp': 'new src/b.js',
  };
  write(root, others);
  assert.deepEqual(restoreLatest(root, { ownHistory }).removedTemporaryFiles, ['src/' + name]);
  assert.deepEqual(texts(root, ...all), Object.values(olds(...all)));
  assert.deepEqual(texts(root, ...Object.keys(others)), Object.values(others));
});
