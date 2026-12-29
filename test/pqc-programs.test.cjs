'use strict';
// verify-pqc asks the installed ssh and openssl. Windows looks for a program in the current folder first, and
// that is often a project that can come from somebody else: nothing that lies there may be started.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const childProcess = require('node:child_process');

const script = path.resolve(__dirname, '../scripts/verify-pqc.cjs');
const { spawnSync } = childProcess;
const calls = [];
childProcess.spawnSync = (file, args, options) => {
  calls.push({ file, cwd: options.cwd });
  return spawnSync(file, args, options);
};
const { probeSshKex, findOpensslBinary, runLoopbackTlsVerification } = require(script);
childProcess.spawnSync = spawnSync;

test('a program named ssh or openssl that lies in the current folder is not started', (t) => {
  const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pg-defense-programs-')));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const marker = path.join(base, 'started.txt');
  const [empty, project] = ['empty', 'project'].map((name) => path.join(base, name));
  for (const folder of [empty, project]) fs.mkdirSync(folder);
  for (const name of ['ssh', 'openssl']) {
    // A text cannot run on Windows, so there the answer would be another one than in the empty folder.
    fs.writeFileSync(path.join(project, name + '.exe'), 'no program\n');
    fs.writeFileSync(path.join(project, name), `#!/bin/sh\necho started > '${marker}'\n`, { mode: 0o755 });
  }
  // Some shells switch that look off with this variable, but a window that a user opens does not.
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^NoDefaultCurrentDirectoryInExePath$/i.test(name)));
  const code = `const pqc = require(${JSON.stringify(script)});
    console.log(JSON.stringify([pqc.probeSshKex(), pqc.findOpensslBinary()]));`;
  const answers = [empty, project].map((cwd) => {
    const run = spawnSync(process.execPath, ['-e', code], { cwd, env, encoding: 'utf8', windowsHide: true });
    assert.equal(run.status, 0, run.stderr);
    return JSON.parse(run.stdout);
  });
  assert.deepEqual(answers[1], answers[0]);
  assert.equal(fs.existsSync(marker), false);
});

test('every program of verify-pqc is started outside the current folder', async () => {
  calls.length = 0;
  probeSshKex();
  const found = findOpensslBinary();
  if (found && path.isAbsolute(found)) findOpensslBinary(found);
  await runLoopbackTlsVerification();
  assert.ok(calls.some(({ file }) => file === 'ssh') && calls.some(({ file }) => file === 'openssl'));
  assert.deepEqual(calls.filter(({ cwd }) => cwd !== path.dirname(script)), []);
});
