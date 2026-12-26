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
