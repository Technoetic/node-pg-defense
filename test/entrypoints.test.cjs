const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');
const { installAndApply } = require('../scripts/install.cjs');
function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'node pg e2e-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'example', dependencies: { pg: '8' } }),
  );
  const code =
    "const { Pool } = require('pg');\nconst db = new Pool();\nexports.lookup = email => db.query(`SELECT id FROM people WHERE email = '${email}'`);\n";
  fs.writeFileSync(path.join(dir, 'lookup.cjs'), code);
  return { dir, code, lookup: () => fs.readFileSync(path.join(dir, 'lookup.cjs'), 'utf8') };
}
function run(dir, command, ...options) {
  const p = spawnSync(process.execPath, [cli, command, '--project', dir, '--json', ...options], {
    encoding: 'utf8',
  });
  return { exit: p.status, data: JSON.parse(p.stdout || p.stderr) };
}
test('CLI check/apply/check/restore and CI status', (t) => {
  const { dir, code, lookup } = fixture(t);
  const first = run(dir, 'check', '--fail-on-candidate');
  assert.equal(first.exit, 2);
  assert.equal(first.data.controls.length, 73);
  assert.equal(first.data.summary.plannedEdits, 1);
  assert.equal(lookup(), code);
  assert.equal(fs.existsSync(path.join(dir, '.node-pg-defense')), false);
  const applied = run(dir, 'apply');
  assert.equal(applied.exit, 0);
  assert.equal(applied.data.summary.appliedEdits, 1);
  assert.deepEqual(applied.data.changedFiles, ['lookup.cjs']);
  assert.match(lookup(), /\$1/);
  assert.equal(run(dir, 'check', '--fail-on-candidate').exit, 0);
  assert.equal(run(dir, 'apply').data.summary.appliedEdits, 0);
  assert.equal(run(dir, 'restore').data.count, 1);
  assert.equal(lookup(), code);
});
test('installation-with-refactoring applies once after native registration', async (t) => {
  const { dir, lookup, code } = fixture(t);
  const events = [];
  const report = await installAndApply({ host: 'agy', project: dir }, async (host, opts) => {
    assert.equal(host, 'agy');
    assert.ok(path.isAbsolute(opts.root));
    assert.equal(lookup(), code);
    events.push(host);
  });
  assert.deepEqual(events, ['agy']);
  assert.equal(report.summary.appliedEdits, 1);
  assert.match(lookup(), /\$1/);
});
test('invalid stack or host failure keeps project source intact', async (t) => {
  const { dir, lookup, code } = fixture(t);
  await assert.rejects(
    installAndApply({ host: 'codex', project: dir }, async () => {
      throw Error('registration failed');
    }),
    /registration failed/,
  );
  assert.equal(lookup(), code);
  fs.writeFileSync(path.join(dir, 'package.json'), '{"dependencies":{"mysql2":"3"}}');
  let called = false;
  await assert.rejects(
    installAndApply({ host: 'claude', project: dir }, async () => {
      called = true;
    }),
    /PostgreSQL/,
  );
  assert.equal(called, false);
  assert.equal(lookup(), code);
});

test('explicit full install opens the agent in the selected package after the bounded edits', async (t) => {
  const { dir, lookup } = fixture(t);
  const calls = [];
  await installAndApply(
    { host: 'codex', project: dir, startAgent: true },
    async () => calls.push('install'),
    async (host, { project }) => {
      assert.equal(host, 'codex');
      assert.equal(project, fs.realpathSync.native(dir));
      assert.match(lookup(), /\$1/);
      calls.push('agent');
    },
  );
  assert.deepEqual(calls, ['install', 'agent']);
});
test('unsupported extensions remain reviewable without applying edits to them', (t) => {
  const { dir } = fixture(t);
  fs.writeFileSync(path.join(dir, 'typed.ts'), 'const label: string = "fixture";\n');
  const report = run(dir, 'check').data;
  assert.equal(report.overview.filesReadByKind.typescript, 1);
  assert.ok(report.overview.doesNotFollow.includes('typescript_syntax_outside_the_sql_list'));
  assert.ok(report.absenceProof.incompleteReasons.includes('typescript_token_fallback_only'));
  assert.ok(!JSON.stringify(report).includes('const label:'));
});

test('if interactive startup fails the installer reports the edits already made', async (t) => {
  const { dir, lookup } = fixture(t);
  await assert.rejects(
    installAndApply(
      { host: 'codex', project: dir, startAgent: true },
      async () => {},
      async () => {
        throw Error('unused test CLI');
      },
    ),
    /1 edit.*restore/i,
  );
  assert.match(lookup(), /\$1/);
});

test('files with hidden Bidi or invisible Unicode controls are flagged without echoing and skipped by apply', (t) => {
  const { dir } = fixture(t);
  const secretToken = 'CANARY_HIDDEN_UNICODE_SECRET';
  const hiddenSrc =
    "const { Pool } = require('pg');\nconst db = new Pool();\n" +
    "// \u202E " + secretToken + "\n" +
    "exports.lookup = email => db.query(`SELECT id FROM people WHERE email = '${email}'`);\n";
  fs.writeFileSync(path.join(dir, 'hidden.cjs'), hiddenSrc);
  const checked = run(dir, 'check');
  assert.equal(checked.exit, 0);
  assert.equal(checked.data.summary.unicodeFindings, 1);
  assert.ok(checked.data.findings.some((f) => f.file === 'hidden.cjs' && f.control === '23'));
  assert.ok(checked.data.findings.some((f) => f.file === 'hidden.cjs' && f.control === '01'));
  assert.ok(!JSON.stringify(checked.data).includes(secretToken));

  const applied = run(dir, 'apply');
  assert.equal(applied.exit, 0);
  assert.deepEqual(applied.data.changedFiles, ['lookup.cjs']);
  assert.equal(fs.readFileSync(path.join(dir, 'hidden.cjs'), 'utf8'), hiddenSrc);
});

test('CLI JSON errors include deterministic errorCode and nextLegalSteps and summary tracks skippedByReason', (t) => {
  const { dir } = fixture(t);
  fs.writeFileSync(path.join(dir, 'bin.js'), Buffer.from([0x41, 0x00, 0x42]));
  const ok = run(dir, 'check');
  assert.equal(ok.exit, 0);
  assert.equal(ok.data.summary.skippedByReason.binary, 1);

  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'x', dependencies: { mysql2: '3' } }));
  const badStack = run(dir, 'check');
  assert.equal(badStack.exit, 1);
  assert.equal(badStack.data.errorCode, 'MISSING_PG_EVIDENCE');
  assert.ok(Array.isArray(badStack.data.nextLegalSteps) && badStack.data.nextLegalSteps.length >= 1);

  const badOpt = run(dir, 'apply', '--fail-on-candidate');
  assert.equal(badOpt.exit, 1);
  assert.equal(badOpt.data.errorCode, 'INVALID_OPTIONS');
  assert.ok(Array.isArray(badOpt.data.nextLegalSteps) && badOpt.data.nextLegalSteps.length >= 1);

  const { nextLegalStepsFor } = require('../scripts/pg-defense.cjs');
  assert.ok(Array.isArray(nextLegalStepsFor('toString')));
  assert.ok(Array.isArray(nextLegalStepsFor('INVALID_JOURNAL')));
  assert.match(nextLegalStepsFor('INVALID_JOURNAL')[0], /journal/i);
});

test('a package below another package gets a finding instead of an edit', (t) => {
  const { dir, code } = fixture(t);
  const inner = path.join(dir, 'inner');
  fs.mkdirSync(inner);
  for (const name of ['package.json', 'lookup.cjs']) fs.copyFileSync(path.join(dir, name), path.join(inner, name));
  const { data } = run(inner, 'check');
  assert.equal(data.summary.plannedEdits, 0);
  // The list has the place as one to check, so the held-back edit is the warning.
  assert.deepEqual([data.driverEligibleForAutomaticEdit, data.overview.automaticEdits.heldBack, data.overview.warnings.total], [false, 1, 1]);
  const text = spawnSync(process.execPath, [cli, 'check', '--project', inner], { encoding: 'utf8' }).stdout;
  assert.match(text, /Automatic edits: none in this package\. Resolve the driver identity, lockfile and enclosing workspace first/);
  assert.equal(run(inner, 'apply').data.summary.appliedEdits, 0);
  assert.equal(fs.readFileSync(path.join(inner, 'lookup.cjs'), 'utf8'), code);
  // A value of a request is a warning of the list already: still one warning, and no second one about the edit.
  fs.writeFileSync(path.join(inner, 'lookup.cjs'), code.replace('exports.lookup = email => db', "require('express')().get('/', (req, res) => db").replaceAll('email}', 'req.query.email}').replace('`);', '`));'));
  const second = run(inner, 'check').data;
  assert.deepEqual([second.overview.automaticEdits.heldBack, second.overview.warnings.total, second.sqlSites.counts.first], [1, 1, 1]);
});

test('an edit whose result is too large to restore is left out, and one byte less is edited', (t) => {
  const { dir, code } = fixture(t);
  const limit = 4 * 1024 * 1024;
  const before = run(dir, 'check').data;
  assert.equal(before.summary.plannedEdits, 1);
  run(dir, 'apply');
  const grows = fs.statSync(path.join(dir, 'lookup.cjs')).size - code.length;
  assert.ok(grows > 0);
  const write = (size) => fs.writeFileSync(path.join(dir, 'lookup.cjs'), code + '// ' + 'x'.repeat(size - code.length - 4) + '\n');
  write(limit - grows);
  assert.equal(run(dir, 'check').data.summary.plannedEdits, 1);
  write(limit - grows + 1);
  const { data } = run(dir, 'check');
  assert.equal(data.summary.plannedEdits, 0);
  assert.ok(data.findings.some((f) => f.message === 'The result would exceed the recoverable file size; review manually.'));
});

test('the plugin folder is not taken as the application, and neither is a folder around it or in it', async () => {
  const root = path.resolve(__dirname, '..');
  for (const project of [root, path.dirname(root), path.join(root, 'test')]) {
    let called = false;
    await assert.rejects(
      installAndApply({ host: 'agy', project }, async () => {
        called = true;
      }),
      /Keep the plugin checkout separate from the application package/,
    );
    assert.equal(called, false);
  }
});
