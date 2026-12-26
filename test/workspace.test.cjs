const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { scanProject, atomicApply, restoreLatest, digest } = require('../lib/workspace.cjs');
const { runDefense } = require('../scripts/pg-defense.cjs');

// The package is read without a sign of PostgreSQL, and nothing in it may be edited.
function assertNoDriver(root, otherDatabase) {
  const scan = scanProject(root);
  assert.equal(scan.stack, null);
  assert.equal(scan.otherDatabase, otherDatabase);
  assert.equal(scan.canTransformPg, false);
  for (const command of ['check', 'apply']) assert.throws(() => runDefense(command, root), { code: 'MISSING_PG_EVIDENCE', message: /PostgreSQL/ });
  assert.equal(fs.existsSync(path.join(root, '.node-pg-defense')), false);
}

const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');

function project(t, dependencies = { pg: '8' }) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-defense-workspace-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ name: 'fixture', dependencies }));
  return root;
}

test('a package that names another database is refused, unless its Prisma schema names PostgreSQL', (t) => {
  const root = project(t, { mysql2: '3' });
  assertNoDriver(root, 'mysql2');
  fs.writeFileSync(path.join(root, 'app.js'), "require('mysql2').createPool({}).query(`SELECT ${process.argv[2]} FROM t`);\n");
  assertNoDriver(root, 'mysql2');
  fs.writeFileSync(path.join(root, 'schema.prisma'), 'datasource db {\n provider = "postgresql"\n}\n');
  assert.equal(scanProject(root).stack, 'prisma:postgresql');
  assert.doesNotThrow(() => runDefense('check', root));
});

test('a package without any driver is checked when it holds SQL, marked as unconfirmed, and never edited', (t) => {
  const root = project(t, { express: '5' });
  fs.writeFileSync(path.join(root, 'util.js'), 'exports.sum = (a, b) => a + b;\n');
  assertNoDriver(root, null);
  fs.writeFileSync(path.join(root, 'repo.js'), "exports.find = (db, req) => db.query(`SELECT * FROM t WHERE name = '${req.query.name}'`);\n");
  const report = runDefense('check', root);
  assert.equal(report.overview.postgresqlConfirmed, false);
  assert.deepEqual(report.findings.map((f) => [f.file, f.line, f.control]), [['repo.js', 1, '01']]);
  assert.deepEqual(report.candidates, []);
  assert.throws(() => runDefense('apply', root), { code: 'MISSING_PG_EVIDENCE' });
  assert.equal(fs.existsSync(path.join(root, '.node-pg-defense')), false);
});

test('a driver whose version stands in a pnpm catalog counts, but nothing is edited', (t) => {
  const root = project(t, { mysql2: 'catalog:', pg: 'catalog:', knex: 'catalog:db' });
  fs.writeFileSync(path.join(root, 'app.js'), "const { Pool } = require('pg');\nconst pool = new Pool();\nexports.find = (name) => pool.query(`SELECT id FROM t WHERE name = '${name}'`);\n");
  const found = scanProject(root);
  assert.equal(found.stack, 'pg');
  assert.equal(found.canTransformPg, false);
  assert.deepEqual(runDefense('check', root).candidates, []);
  // The same words for another package are no driver, and neither is a driver that is replaced.
  assertNoDriver(project(t, { mysql2: 'catalog:', 'pg-format': 'catalog:' }), 'mysql2');
  fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ name: 'fixture', dependencies: { mysql2: '3', pg: 'catalog:' }, overrides: { pg: 'npm:other@1' } }));
  assertNoDriver(root, 'mysql2');
});

test('ignores binaries, ignored git files and vendored source', (t) => {
  const root = project(t);
  if (spawnSync('git', ['init', '-q', root]).status !== 0) return t.skip('git unavailable');
  fs.writeFileSync(path.join(root, '.gitignore'), 'ignored.js\n');
  for (const name of ['kept.js', 'ignored.js', '.env', 'vendor/a.js']) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), 'hello');
  }
  assert.deepEqual(
    scanProject(root)
      .files.map((f) => f.path)
      .sort(),
    ['kept.js', 'package.json'],
  );
});

test('a change set can be restored and keeps unrelated files', (t) => {
  const root = project(t);
  fs.writeFileSync(path.join(root, 'service.js'), 'original\r\n');
  fs.writeFileSync(path.join(root, 'later.js'), 'other');
  const p = { path: 'service.js', before: 'original\r\n', after: 'updated\r\n' };
  const tx = atomicApply(root, [p]);
  assert.ok(tx);
  assert.equal(fs.readFileSync(path.join(root, p.path), 'utf8'), p.after);
  assert.equal(restoreLatest(root).count, 1);
  assert.equal(fs.readFileSync(path.join(root, p.path), 'utf8'), p.before);
  assert.equal(fs.readFileSync(path.join(root, 'later.js'), 'utf8'), 'other');
  assert.equal(restoreLatest(root).count, 0);
});

test('a selected application does not inherit another package’s PostgreSQL schema', (t) => {
  const root = project(t, { mysql2: '3' });
  const sub = path.join(root, 'examples', 'other');
  fs.mkdirSync(sub, { recursive: true });
  fs.writeFileSync(path.join(sub, 'package.json'), '{"private":true}');
  fs.writeFileSync(path.join(sub, 'schema.prisma'), 'datasource db { provider = "postgresql" }');
  assertNoDriver(root, 'mysql2');
});

test('selected CI and database configuration is inspectable, never an edit target', (t) => {
  const root = project(t);
  fs.mkdirSync(path.join(root, '.github', 'workflows'), { recursive: true });
  fs.writeFileSync(path.join(root, '.github', 'workflows', 'ci.yml'), 'name: tests');
  fs.writeFileSync(path.join(root, 'compose.yaml'), 'services: {}');
  fs.writeFileSync(path.join(root, 'private.yaml'), 'secret: omitted');
  fs.writeFileSync(path.join(root, '.env'), 'omitted');
  const files = scanProject(root).files.map((f) => f.path);
  assert.ok(files.includes('.github/workflows/ci.yml'));
  assert.ok(files.includes('compose.yaml'));
  assert.ok(!files.includes('private.yaml'));
  assert.throws(() =>
    atomicApply(root, [{ path: '.github/workflows/ci.yml', before: 'name: tests', after: 'new' }]),
  );
});

test('preflight and restore refuse a changed file without partial writes', (t) => {
  const root = project(t);
  for (const n of ['a.js', 'b.js']) fs.writeFileSync(path.join(root, n), 'a');
  const changes = ['a.js', 'b.js'].map((p) => ({ path: p, before: 'a', after: 'b' }));
  fs.writeFileSync(path.join(root, 'b.js'), 'user edit');
  assert.throws(() => atomicApply(root, changes), /changed|conflict/i);
  assert.equal(fs.readFileSync(path.join(root, 'a.js'), 'utf8'), 'a');
  fs.writeFileSync(path.join(root, 'b.js'), 'a');
  atomicApply(root, changes);
  fs.writeFileSync(path.join(root, 'b.js'), 'later edit');
  assert.throws(() => restoreLatest(root), /changed|conflict/i);
  assert.equal(fs.readFileSync(path.join(root, 'a.js'), 'utf8'), 'b');
});

test('rejects attempts to write outside the project or into repository metadata', (t) => {
  const root = project(t);
  for (const p of [
    '../escape.js',
    '.git/hooks/pre-commit.js',
    'node_modules/source.js',
    'bad:stream.js',
  ]) {
    assert.throws(() => atomicApply(root, [{ path: p, before: '', after: 'x' }]));
  }
});

test('pg package aliases and local overrides are never accepted as the official driver', (t) => {
  const root = project(t, { pg: 'npm:other-driver@1' });
  assertNoDriver(root, null);
  const manifest = path.join(root, 'package.json');
  fs.writeFileSync(
    manifest,
    JSON.stringify({ dependencies: { pg: '8', postgres: '3' }, overrides: { pg: 'file:shim' } }),
  );
  assert.equal(scanProject(root).canTransformPg, false);
  fs.writeFileSync(manifest, JSON.stringify({ dependencies: { pg: '8', postgres: '3' } }));
  fs.writeFileSync(
    path.join(root, 'package-lock.json'),
    JSON.stringify({ packages: { 'node_modules/pg': { name: 'other-driver', version: '1.0.0' } } }),
  );
  assert.equal(scanProject(root).canTransformPg, false);
});

test('a transformation cannot create an un-restorable oversized file', (t) => {
  const root = project(t);
  fs.writeFileSync(path.join(root, 'app.js'), 'a');
  assert.throws(
    () => atomicApply(root, [{ path: 'app.js', before: 'a', after: 'b'.repeat(4 * 1024 * 1024 + 1) }]),
    /size|large/i,
  );
  assert.equal(fs.readFileSync(path.join(root, 'app.js'), 'utf8'), 'a');
});

test('a package embedded in another JS workspace requires workspace-aware driver review', (t) => {
  const parent = project(t, {});
  const child = path.join(parent, 'packages', 'service');
  fs.mkdirSync(child, { recursive: true });
  fs.writeFileSync(path.join(child, 'package.json'), '{"dependencies":{"pg":"8"}}');
  const projectState = scanProject(child);
  assert.equal(projectState.stack, 'pg');
  assert.equal(projectState.canTransformPg, false);
});

test('two changes at the same clock tick are restored in reverse apply order', (t) => {
  const root = project(t);
  const f = path.join(root, 'app.js');
  fs.writeFileSync(f, 'first');
  t.mock.method(Date, 'now', () => 1800000000000);
  const first = atomicApply(root, [{ path: 'app.js', before: 'first', after: 'second' }]);
  const second = atomicApply(root, [{ path: 'app.js', before: 'second', after: 'third' }]);
  assert.ok(Number(second.slice(0, 13)) > Number(first.slice(0, 13)));
  assert.equal(restoreLatest(root).transaction, second);
  assert.equal(restoreLatest(root).transaction, first);
  assert.equal(fs.readFileSync(f, 'utf8'), 'first');
});

test('atomicApply fsyncs every backup file and tolerates leftover .preparing staging directories', (t) => {
  const root = project(t);
  fs.writeFileSync(path.join(root, 'a.js'), 'before-a');
  fs.writeFileSync(path.join(root, 'b.js'), 'before-b');

  let fsyncCalls = 0;
  const origFsync = fs.fsyncSync;
  t.mock.method(fs, 'fsyncSync', (...args) => {
    fsyncCalls++;
    return origFsync.apply(fs, args);
  });

  const tx = atomicApply(root, [
    { path: 'a.js', before: 'before-a', after: 'after-a' },
    { path: 'b.js', before: 'before-b', after: 'after-b' },
  ]);
  assert.ok(tx);
  // Minimum durable fsyncs: .gitignore (1) + writer.lock (1) + 2 backups (2) + prepared journal (1) + 2 target files (2) + applied journal (1) = 8 on Windows; POSIX also fsyncs directories.
  const minFsyncs = process.platform === 'win32' ? 8 : 12;
  assert.ok(fsyncCalls >= minFsyncs, 'expected >= ' + minFsyncs + ' fsyncSync calls, saw ' + fsyncCalls);

  // A leftover .preparing-* folder from a pre-rename crash must not block restoreLatest.
  const stale = path.join(root, '.node-pg-defense', '.preparing-9999999999999-00000000-0000-0000-0000-000000000000');
  fs.mkdirSync(stale, { recursive: true });
  assert.equal(restoreLatest(root).count, 2);
  assert.equal(fs.readFileSync(path.join(root, 'a.js'), 'utf8'), 'before-a');
  assert.equal(fs.readFileSync(path.join(root, 'b.js'), 'utf8'), 'before-b');
});

test('restoreLatest refuses a truncated or tampered backup with BACKUP_INTEGRITY', (t) => {
  const root = project(t);
  fs.writeFileSync(path.join(root, 'app.js'), 'original');
  const tx = atomicApply(root, [{ path: 'app.js', before: 'original', after: 'modified' }]);
  fs.writeFileSync(path.join(root, '.node-pg-defense', tx, '0.bak'), '');
  assert.throws(() => restoreLatest(root), (err) => err.code === 'BACKUP_INTEGRITY');
  fs.writeFileSync(path.join(root, '.node-pg-defense', tx, 'journal.json'), '{not-json');
  assert.throws(() => restoreLatest(root), (err) => err.code === 'INVALID_JOURNAL');
  assert.throws(
    () => restoreLatest(path.join(root, 'does-not-exist')),
    (err) => err.code === 'INVALID_PROJECT',
  );
});

test('scanProject reports typed skipped reasonCode entries for oversized, binary and invalid UTF-8 files', (t) => {
  const root = project(t);
  fs.writeFileSync(path.join(root, 'ok.js'), 'const x = 1;\n');
  fs.writeFileSync(path.join(root, 'huge.sql'), 'A'.repeat(4 * 1024 * 1024 + 16));
  fs.writeFileSync(path.join(root, 'bin.js'), Buffer.from([0x61, 0x00, 0x62]));
  fs.writeFileSync(path.join(root, 'badutf8.sql'), Buffer.from([0xff, 0xfe, 0x61]));
  const scanned = scanProject(root);
  const byFile = new Map(scanned.skipped.map((s) => [s.file, s]));
  assert.equal(byFile.get('huge.sql')?.reasonCode, 'oversized');
  assert.equal(byFile.get('bin.js')?.reasonCode, 'binary');
  assert.equal(byFile.get('badutf8.sql')?.reasonCode, 'invalid_utf8');
  for (const s of scanned.skipped) assert.ok(typeof s.reason === 'string' && s.reason.length > 0);
});

// --- What is left out has to be named ----------------------------------------------------------

function put(root, files) {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  }
}

// An application two folders below the top of a Git repository, as in a monorepo; null without Git.
function applicationInGit(t, files = {}) {
  const top = fs.realpathSync.native(project(t));
  const root = path.join(top, 'apps', 'shop');
  put(root, { 'package.json': '{"dependencies":{"pg":"8"}}', 'src/a.js': '', ...files });
  const git = (cwd, ...args) => spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', windowsHide: true });
  if (git(top, 'init', '-q').status !== 0) return null;
  // Puts an entry into the index without the object behind it: 160000 is a submodule, 120000 a link.
  const track = (mode, rel) => {
    const added = git(top, 'update-index', '--add', '--cacheinfo', `${mode},${'1'.repeat(40)},apps/shop/${rel}`);
    assert.equal(added.status, 0, added.stderr);
  };
  return { top, root, git, track };
}

// Links without a special right on Windows: a tracked link is a text file there, as Git writes it.
function trackedLink(app, rel, target) {
  const p = path.join(app.root, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  if (process.platform === 'win32') fs.writeFileSync(p, target);
  else fs.symlinkSync(target, p);
  app.track('120000', rel);
}

const paths = (scanned) => scanned.files.map((f) => f.path);
const failsWhenIncomplete = (root) =>
  spawnSync(process.execPath, [cli, 'check', '--project', root, '--fail-on-incomplete'], {
    encoding: 'utf8',
    windowsHide: true,
  });

test('a submodule, a nested repository and linked folders are named as not read', (t) => {
  const app = applicationInGit(t, {
    'README.md': '',
    'lib/b.js': '',
    'libs/db/package.json': '{}',
    'libs/db/query.js': '',
    'vendor/tool/x.js': '',
    'src/tools/c.js': '',
  });
  if (!app) return t.skip('git unavailable');
  app.track('160000', 'libs/db');
  app.track('160000', 'vendor/tool');
  assert.equal(app.git(path.join(app.root, 'src/tools'), 'init', '-q').status, 0);
  put(app.top, { 'shared/d.js': '' });
  fs.symlinkSync(path.join(app.top, 'shared'), path.join(app.root, 'src/shared'), 'junction');
  trackedLink(app, 'src/lib', '../lib');
  trackedLink(app, 'src/up', '../../../shared');
  // A link to a file that nobody would read, and one to nothing, hide no source.
  trackedLink(app, 'docs/readme', '../README.md');
  trackedLink(app, 'docs/gone', '../nowhere');

  const scanned = scanProject(app.root);
  assert.deepEqual(paths(scanned), ['lib/b.js', 'package.json', 'src/a.js']);
  assert.deepEqual(scanned.notRead, [
    { path: 'libs/db', reason: 'submodule' },
    { path: 'src/lib', reason: 'linked' },
    { path: 'src/shared', reason: 'linked' },
    { path: 'src/tools', reason: 'nested_repository' },
    { path: 'src/up', reason: 'linked' },
    { path: 'vendor', reason: 'build_folder' },
  ]);
  // They are named like a nested package and do not make the coverage incomplete.
  assert.deepEqual(scanned.skipped, []);
  const run = failsWhenIncomplete(app.root);
  assert.equal(run.status, 0, run.stderr);
  for (const name of ['libs/db', 'src/tools']) assert.ok(run.stdout.includes(name), run.stdout);
});

test('a link that leads out of the project is named without a look at its target', (t) => {
  const app = applicationInGit(t);
  if (!app) return t.skip('git unavailable');
  // On Windows even a look at the first two would send the sign-in of the user to that computer.
  const targets = ['//computer/share', '\\\\computer\\share', '../../../../computer', '/computer'];
  targets.forEach((target, i) => trackedLink(app, 'src/link' + i, target));
  const seen = [];
  for (const name of ['lstatSync', 'statSync', 'readFileSync', 'readdirSync', 'openSync']) {
    const real = fs[name];
    t.mock.method(fs, name, (p, ...rest) => {
      seen.push(String(p));
      return real(p, ...rest);
    });
  }
  const { notRead } = scanProject(app.root);
  t.mock.restoreAll();
  assert.deepEqual(notRead, targets.map((_, i) => ({ path: 'src/link' + i, reason: 'linked' })));
  assert.ok(seen.length);
  assert.deepEqual(seen.filter((p) => p.includes('computer')), []);
});

test('a file that this account may not look at is not called a link', (t) => {
  const app = applicationInGit(t, { 'notes/readme.txt': '' });
  if (!app) return t.skip('git unavailable');
  // A folder without the right to search it lists its names, and every look at one of them fails.
  const lstat = fs.lstatSync;
  t.mock.method(fs, 'lstatSync', (p, ...rest) => {
    if (path.dirname(String(p)) !== path.join(app.root, 'notes')) return lstat(p, ...rest);
    throw Object.assign(new Error('EACCES: permission denied, lstat'), { code: 'EACCES', syscall: 'lstat' });
  });
  const { notRead, skipped } = scanProject(app.root);
  assert.deepEqual([notRead, skipped], [[], []]);
  // Once it holds a source, the folder is named.
  put(app.root, { 'notes/b.js': '' });
  assert.deepEqual(
    scanProject(app.root).skipped.map((s) => [s.file, s.reasonCode]),
    [['notes', 'unreadable_folder']],
  );
});

// Runs fn while the folder cannot be listed; false when this account cannot be kept out of a folder.
function whileLocked(folder, fn) {
  const everyone = '*S-1-1-0';
  const icacls = (...args) => spawnSync('icacls', [folder, ...args], { windowsHide: true }).status === 0;
  if (process.platform === 'win32') {
    if (!icacls('/deny', everyone + ':(RD)')) return false;
  } else if (process.getuid() === 0) return false;
  else fs.chmodSync(folder, 0);
  try {
    fn();
  } finally {
    if (process.platform === 'win32') icacls('/remove:d', everyone);
    else fs.chmodSync(folder, 0o755);
  }
  return true;
}

test('a folder that cannot be opened makes the coverage incomplete, and the rest is still checked', (t) => {
  const files = { 'data/b.js': '', 'dist/c.js': '', 'dist/deep/d.js': '' };
  const plain = project(t);
  put(plain, { 'src/a.js': '', ...files });
  const app = applicationInGit(t, files);
  // Git writes its messages in the language of the user.
  const saved = { LC_ALL: process.env.LC_ALL, LANGUAGE: process.env.LANGUAGE };
  Object.assign(process.env, { LC_ALL: 'de_DE.UTF-8', LANGUAGE: 'de' });
  t.after(() => {
    for (const [name, value] of Object.entries(saved))
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
  });
  for (const root of [plain, app?.root].filter(Boolean)) {
    const check = () => {
      const scanned = scanProject(root);
      assert.deepEqual(paths(scanned), ['package.json', 'src/a.js']);
      assert.deepEqual(
        scanned.skipped.map((s) => [s.file, s.reasonCode]),
        [['data', 'unreadable_folder']],
      );
      const run = failsWhenIncomplete(root);
      assert.equal(run.status, 3, run.stderr);
    };
    // A locked build folder would not have been read anyway.
    const locked = whileLocked(path.join(root, 'data'), () => {
      assert.ok(whileLocked(path.join(root, 'dist/deep'), check));
    });
    if (!locked) return t.skip('this account may open every folder');
    assert.deepEqual(scanProject(root).skipped, []);
  }
});

test('a package that Git ignores is refused instead of reported as clean', (t) => {
  const app = applicationInGit(t);
  if (!app) return t.skip('git unavailable');
  put(app.top, { '.gitignore': 'apps/\n' });
  const run = failsWhenIncomplete(app.root);
  assert.equal(run.status, 1, run.stdout);
  assert.match(run.stderr, /^No file of this folder was read\. Git ignores the files in it/);
  assert.match(run.stderr, /git check-ignore -v package\.json/);
  assert.throws(() => scanProject(app.root), { code: 'NOTHING_TO_READ' });
  // A file that was added in spite of the rule is listed by Git and read.
  assert.equal(app.git(app.root, 'add', '-f', 'package.json').status, 0);
  assert.deepEqual(paths(scanProject(app.root)), ['package.json']);
});

test('a hook in a linked worktree reads the same files as a run outside of it', (t) => {
  const app = applicationInGit(t, { 'lib/b.js': '' });
  if (!app) return t.skip('git unavailable');
  put(app.top, { '.gitignore': 'ignored.js\n', 'tools/z.js': '' });
  // A commit without a hook, a signature or the name of a person.
  const ok = (cwd, ...args) => {
    const run = app.git(cwd, ...args);
    assert.equal(run.status, 0, run.stderr);
    return run.stdout.trim();
  };
  ok(app.top, 'add', '.');
  const person = ['-c', 'user.name=test', '-c', 'user.email=test@example.invalid'];
  const commit = ok(app.top, ...person, 'commit-tree', '-m', 'first', ok(app.top, 'write-tree'));
  const tree = path.join(fs.realpathSync.native(project(t)), 'tree');
  ok(app.top, 'worktree', 'add', '-q', '--detach', tree, commit);
  const root = path.join(tree, 'apps', 'shop');
  put(root, { 'src/ignored.js': '' });
  const outside = scanProject(root);
  assert.deepEqual(paths(outside), ['lib/b.js', 'package.json', 'src/a.js']);
  assert.deepEqual([outside.skipped, outside.notRead], [[], []]);

  // Git gives the hook the first one alone. Both together are set by hand.
  const gitDir = ok(tree, 'rev-parse', '--absolute-git-dir');
  for (const place of [{ GIT_DIR: gitDir }, { GIT_DIR: gitDir, GIT_WORK_TREE: tree }]) {
    const saved = { GIT_DIR: process.env.GIT_DIR, GIT_WORK_TREE: process.env.GIT_WORK_TREE };
    Object.assign(process.env, place);
    try {
      assert.deepEqual(scanProject(root), outside, Object.keys(place).join());
    } finally {
      for (const [name, value] of Object.entries(saved))
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
    }
  }
});

test('a file that Git lists but that is gone from the disk is not called a link', (t) => {
  const app = applicationInGit(t);
  if (!app) return t.skip('git unavailable');
  for (const rel of ['src/old.js', 'gone/x.js', 'gone/deep/y.js', 'pkg/package.json', 'pkg/z.js'])
    app.track('100644', rel);
  const { skipped, notRead } = scanProject(app.root);
  const reason = 'listed by Git but not on disk';
  assert.deepEqual(
    skipped,
    ['gone/deep/y.js', 'gone/x.js', 'src/old.js'].map((file) => ({ file, reasonCode: 'missing', reason })),
  );
  assert.deepEqual(notRead, [{ path: 'pkg', reason: 'nested_package' }]);
});

test('one file that Git lists under two names is read and edited once', (t) => {
  const app = applicationInGit(t);
  if (!app) return t.skip('git unavailable');
  const code =
    "const { Pool } = require('pg');\nconst db = new Pool();\n" +
    "exports.find = (name) => db.query(`SELECT id FROM people WHERE name = '${name}'`);\n";
  put(app.root, { 'src/DB.js': code });
  for (const rel of ['src/db.js', 'src/DB.js']) app.track('100644', rel);
  if (!fs.existsSync(path.join(app.root, 'src/db.js'))) {
    // Two names are two files here, and both are read.
    put(app.root, { 'src/db.js': '' });
    assert.deepEqual(paths(scanProject(app.root)), ['package.json', 'src/DB.js', 'src/a.js', 'src/db.js']);
    return;
  }
  const scanned = scanProject(app.root);
  assert.deepEqual(paths(scanned), ['package.json', 'src/DB.js', 'src/a.js']);
  assert.deepEqual(scanned.skipped, []);
  const { runDefense } = require(cli);
  // The outer package.json asks for a review of the driver, so the application stands alone here.
  fs.unlinkSync(path.join(app.top, 'package.json'));
  assert.deepEqual(runDefense('apply', app.root).changedFiles, ['src/DB.js']);
  assert.equal(restoreLatest(app.root).count, 1);
  assert.equal(fs.readFileSync(path.join(app.root, 'src/DB.js'), 'utf8'), code);
});
