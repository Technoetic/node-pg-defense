'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const {
  atomicApply,
  restoreLatest,
  appendLineDurable,
  recoverTrailingLine,
} = require('../lib/workspace.cjs');
const {
  AUDIT_REPORT_SCHEMA,
  checkCliFlagParity,
  checkErrorCodeParity,
  checkControlCatalogueParity,
  checkSecurityClaimsParity,
  validateAuditReport,
  runParityChecks,
} = require('../scripts/check-doc-parity.cjs');

const root = path.resolve(__dirname, '..');

function makeTempProject(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v050-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'fixture-v050', dependencies: { pg: '8' } }),
  );
  return dir;
}

function validAuditReport() {
  return {
    schema: AUDIT_REPORT_SCHEMA,
    verdict: 'PASS',
    claims_checked: { forward_checked: true, reverse_checked: true },
    coverage: {
      read_clean: ['lib/workspace.cjs', 'scripts/check-doc-parity.cjs'],
      not_read: ['docs/art/hero.svg'],
      out_of_scope: ['upstream-pg-server'],
    },
    findings: [
      {
        severity: 'major',
        status: 'fixed',
        adversary_and_input: 'Crash-truncated partial line in .node-pg-defense/events.jsonl',
        guard: 'lib/workspace.cjs lastLineEnd + appendLineDurable',
        trust_boundary: 'bounded apply/restore durability',
        broken_goal: 'Line-framed crash-safe event log',
        observed_result: 'Partial tail truncated before next durable append',
        refutation_attempted: true,
        refutation_summary: 'Verified raw bytes on disk before and after simulated mid-line crash.',
        variant_hunt_paths: ['lib/workspace.cjs', 'scripts/pg-defense.cjs'],
      },
    ],
  };
}

test('appendLineDurable truncates crash-truncated partial tails and spans multi-chunk backward scan', (t) => {
  const dir = makeTempProject(t);
  const logPath = path.join(dir, 'events.jsonl');

  const r1 = appendLineDurable(logPath, '{"event":"start"}');
  assert.equal(r1.status, 'appended');
  assert.equal(r1.created, true);
  assert.equal(r1.truncatedBytes, 0);

  // Inject a crash-truncated trailing partial line exceeding the 4096-byte scan chunk
  const torn = '{"event":"torn","pad":"' + 'x'.repeat(9000);
  fs.appendFileSync(logPath, torn, 'utf8');

  const dry = recoverTrailingLine(logPath, { apply: false });
  assert.equal(dry.status, 'partial_tail_detected');
  assert.equal(dry.applied, false);
  assert.equal(dry.truncatedBytes, Buffer.byteLength(torn));

  const r2 = appendLineDurable(logPath, '{"event":"next"}');
  assert.equal(r2.hadPartialTail, true);
  assert.equal(r2.truncatedBytes, Buffer.byteLength(torn));
  assert.equal(
    fs.readFileSync(logPath, 'utf8'),
    '{"event":"start"}\n{"event":"next"}\n',
  );

  // Partial first line with zero newlines truncates back to offset 0
  const firstOnly = path.join(dir, 'first-only.jsonl');
  fs.writeFileSync(firstOnly, '{"incomplete":true', 'utf8');
  const rec = recoverTrailingLine(firstOnly, { apply: true });
  assert.equal(rec.status, 'recovered');
  assert.equal(rec.cleanEnd, 0);
  assert.equal(fs.readFileSync(firstOnly, 'utf8'), '');
});

test('appendLineDurable rolls back via ftruncate on simulated write or fsync failure', (t) => {
  const dir = makeTempProject(t);
  const logPath = path.join(dir, 'rollback.jsonl');
  const base = '{"seq":1}\n';
  fs.writeFileSync(logPath, base, 'utf8');

  const origWrite = fs.writeSync;
  t.mock.method(fs, 'writeSync', (fd, buf, offset, length, position) => {
    // Write 4 partial bytes then simulate I/O error
    origWrite.call(fs, fd, buf, offset, Math.min(4, length), position);
    const err = new Error('Simulated EIO');
    err.code = 'EIO';
    throw err;
  });

  assert.throws(() => appendLineDurable(logPath, '{"seq":2}'), /Simulated EIO/);
  assert.equal(fs.readFileSync(logPath, 'utf8'), base);

  t.mock.restoreAll();
  const origFsync = fs.fsyncSync;
  let calls = 0;
  t.mock.method(fs, 'fsyncSync', (fd) => {
    calls++;
    if (calls === 1) {
      const err = new Error('Simulated fsync EIO');
      err.code = 'EIO';
      throw err;
    }
    return origFsync.call(fs, fd);
  });

  assert.throws(() => appendLineDurable(logPath, '{"seq":3}'), /Simulated fsync EIO/);
  assert.equal(fs.readFileSync(logPath, 'utf8'), base);
});

test('appendLineDurable rejects control bytes, oversized lines, invalid UTF-8, and hardlinks/symlinks', (t) => {
  const dir = makeTempProject(t);
  const logPath = path.join(dir, 'strict.jsonl');
  for (const bad of ['a\nb', 'a\rb', 'a\x00b', '', Buffer.from([0xff, 0xfe])]) {
    assert.throws(
      () => appendLineDurable(logPath, bad),
      (err) => err.code === 'INVALID_APPEND_LINE',
    );
  }
  assert.throws(
    () => appendLineDurable(logPath, 'a'.repeat(65), { maxLineBytes: 64 }),
    (err) => err.code === 'INVALID_APPEND_LINE',
  );
  assert.equal(fs.existsSync(logPath), false);

  const real = path.join(dir, 'real.jsonl');
  fs.writeFileSync(real, '{"ok":1}\n');
  const hard = path.join(dir, 'hard.jsonl');
  try {
    fs.linkSync(real, hard);
    assert.throws(
      () => appendLineDurable(hard, '{"ok":2}'),
      (err) => err.code === 'UNSAFE_PATH',
    );
    fs.unlinkSync(hard);
  } catch (e) {
    if (e.code !== 'EPERM' && e.code !== 'EACCES') throw e;
  }

  const sym = path.join(dir, 'sym.jsonl');
  try {
    fs.symlinkSync(real, sym);
    assert.throws(
      () => appendLineDurable(sym, '{"ok":3}'),
      (err) => err.code === 'UNSAFE_PATH',
    );
    fs.unlinkSync(sym);
  } catch (e) {
    if (e.code !== 'EPERM' && e.code !== 'EACCES') throw e;
  }
});

test('atomicApply and restoreLatest preflight-reject unsafe events.jsonl before mutating source files and preserve committed results on post-commit event log I/O failure', (t) => {
  // 1. Directory at .node-pg-defense/events.jsonl must be rejected BEFORE mutating app.js in atomicApply
  const dir1 = makeTempProject(t);
  fs.writeFileSync(path.join(dir1, 'app.js'), 'before');
  const state1 = path.join(dir1, '.node-pg-defense');
  fs.mkdirSync(state1, { recursive: true });
  fs.writeFileSync(path.join(state1, '.gitignore'), '# node-pg-defense local change history\n*\n');
  fs.mkdirSync(path.join(state1, 'events.jsonl'));
  assert.throws(
    () => atomicApply(dir1, [{ path: 'app.js', before: 'before', after: 'after' }]),
    (err) => err.code === 'UNSAFE_STATE_DIR',
  );
  assert.equal(fs.readFileSync(path.join(dir1, 'app.js'), 'utf8'), 'before');

  // 2. Directory at events.jsonl must be rejected BEFORE mutating source files in restoreLatest
  const dir2 = makeTempProject(t);
  fs.writeFileSync(path.join(dir2, 'app.js'), 'v1');
  const tx1 = atomicApply(dir2, [{ path: 'app.js', before: 'v1', after: 'v2' }]);
  const tx2 = atomicApply(dir2, [{ path: 'app.js', before: 'v2', after: 'v3' }]);
  assert.ok(tx1 && tx2);
  fs.unlinkSync(path.join(dir2, '.node-pg-defense', 'events.jsonl'));
  fs.mkdirSync(path.join(dir2, '.node-pg-defense', 'events.jsonl'));
  assert.throws(() => restoreLatest(dir2), (err) => err.code === 'UNSAFE_STATE_DIR');
  assert.equal(fs.readFileSync(path.join(dir2, 'app.js'), 'utf8'), 'v3');
  fs.rmdirSync(path.join(dir2, '.node-pg-defense', 'events.jsonl'));

  // 3. Secondary event-log I/O error after recover() commits must NOT discard { count, transaction }
  const origOpen = fs.openSync;
  t.mock.method(fs, 'openSync', (p, ...rest) => {
    if (typeof p === 'string' && path.basename(p) === 'events.jsonl') {
      const err = new Error('Simulated ENOSPC on events.jsonl');
      err.code = 'ENOSPC';
      throw err;
    }
    return origOpen.call(fs, p, ...rest);
  });
  const res = restoreLatest(dir2);
  assert.equal(res.count, 1);
  assert.equal(res.transaction, tx2);
  assert.equal(fs.readFileSync(path.join(dir2, 'app.js'), 'utf8'), 'v2');
});

test('atomicApply and restoreLatest append content-free crash-safe events.jsonl entries', (t) => {
  const dir = makeTempProject(t);
  const canary = 'CANARY_SOURCE_SECRET_DO_NOT_LOG_42';
  const before = `const x = "${canary}";\n`;
  const after = `const x = "${canary}_v2";\n`;
  fs.writeFileSync(path.join(dir, 'app.js'), before);

  const tx = atomicApply(dir, [{ path: 'app.js', before, after }]);
  assert.ok(tx);
  const restored = restoreLatest(dir);
  assert.equal(restored.count, 1);

  const logFile = path.join(dir, '.node-pg-defense', 'events.jsonl');
  const raw = fs.readFileSync(logFile, 'utf8');
  assert.ok(!raw.includes(canary), 'events.jsonl must remain strictly content-free');
  const lines = raw.trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(lines.length, 2);
  assert.equal(lines[0].event, 'applied');
  assert.equal(lines[0].transaction, tx);
  assert.equal(lines[1].event, 'restored');
  assert.equal(lines[1].transaction, tx);
});

test('check-doc-parity catches phantom doc flags, missing controls, and validates audit reports fail-closed', (t) => {
  const live = runParityChecks(root);
  assert.equal(live.status, 'pass', JSON.stringify(live, null, 2));
  assert.equal(checkControlCatalogueParity(root).controlsChecked, 48);
  assert.equal(checkControlCatalogueParity(root).categoriesChecked, 10);
  assert.equal(checkErrorCodeParity(root).ok, true);
  assert.equal(checkSecurityClaimsParity(root).ok, true);

  // Synthetic repo with phantom CLI flag fails closed
  const fake = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-parity-fake-'));
  t.after(() => fs.rmSync(fake, { recursive: true, force: true }));
  fs.mkdirSync(path.join(fake, 'scripts'), { recursive: true });
  fs.mkdirSync(path.join(fake, 'docs'), { recursive: true });
  fs.writeFileSync(path.join(fake, 'scripts', 'pg-defense.cjs'), "const x = ['--project', '--json'];\n");
  fs.writeFileSync(path.join(fake, 'scripts', 'install.cjs'), "const x = ['--host', '--project', '--start-agent'];\n");
  fs.writeFileSync(path.join(fake, 'scripts', 'verify-postgres.cjs'), "const x = ['--disposable', '--pg-module'];\n");
  fs.writeFileSync(path.join(fake, 'scripts', 'verify-pqc.cjs'), "const x = ['--runtime', '--json'];\n");
  fs.writeFileSync(path.join(fake, 'scripts', 'check-doc-parity.cjs'), "const x = ['--root', '--audit-report', '--json'];\n");
  fs.writeFileSync(
    path.join(fake, 'README.md'),
    '```sh\nnode scripts/pg-defense.cjs check --project . --phantom-option\n```\n',
  );
  const cliRes = checkCliFlagParity(fake);
  assert.equal(cliRes.ok, false);
  assert.equal(cliRes.phantomDocFlags.length, 1);
  assert.equal(cliRes.phantomDocFlags[0].flag, '--phantom-option');

  // Audit report validation: valid passes, missing element/refutation/variant/overlap fails closed
  const good = validAuditReport();
  assert.equal(validateAuditReport(good).ok, true);

  const missingGuard = structuredClone(good);
  missingGuard.findings[0].guard = '';
  assert.ok(validateAuditReport(missingGuard).errors.includes('finding_0_missing_guard'));

  const noRefute = structuredClone(good);
  noRefute.findings[0].refutation_attempted = false;
  assert.ok(validateAuditReport(noRefute).errors.includes('finding_0_missing_self_refutation'));

  const noVariant = structuredClone(good);
  noVariant.findings[0].variant_hunt_paths = [];
  assert.ok(validateAuditReport(noVariant).errors.includes('finding_0_missing_variant_hunt_paths'));

  const overlap = structuredClone(good);
  overlap.coverage.not_read.push('./lib\\workspace.cjs');
  assert.ok(validateAuditReport(overlap).errors.includes('overlapping_coverage:read_clean&not_read'));

  const openMajor = structuredClone(good);
  openMajor.findings[0].status = 'open';
  assert.ok(validateAuditReport(openMajor).errors.includes('pass_with_open_blocking_or_major_finding'));

  // CLI --audit-report integration: PASS exits 0, FAIL exits 1
  const reportFile = path.join(fake, 'audit-pass.json');
  fs.writeFileSync(reportFile, JSON.stringify(good));
  const cli = path.join(root, 'scripts', 'check-doc-parity.cjs');
  const res = spawnSync(process.execPath, [cli, '--audit-report', reportFile, '--json'], {
    encoding: 'utf8',
  });
  assert.equal(res.status, 0, res.stderr + res.stdout);
  assert.equal(JSON.parse(res.stdout).status, 'pass');

  const failReport = structuredClone(good);
  failReport.verdict = 'FAIL';
  failReport.findings[0].status = 'open';
  const failFile = path.join(fake, 'audit-fail.json');
  fs.writeFileSync(failFile, JSON.stringify(failReport));
  const resFail = spawnSync(process.execPath, [cli, '--audit-report', failFile, '--json'], {
    encoding: 'utf8',
  });
  assert.equal(resFail.status, 1, 'schema-valid FAIL audit report must fail the release gate');
  assert.equal(JSON.parse(resFail.stdout).status, 'fail');
});
