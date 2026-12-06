'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const CLI = path.join(ROOT, 'scripts', 'fitInventory.cjs');
const SH = path.join(ROOT, 'scripts', 'fitInventory.sh');
const shell = process.platform === 'win32' ? 'C:\\Program Files\\Git\\bin\\bash.exe' : 'sh';

function makeDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'npd-fit-'));
}

function makeAttestation() {
  const dir = makeDir();
  const out = path.join(dir, 'attestation.md');
  const maker = path.join(dir, 'make.cjs');
  fs.writeFileSync(maker, [
    `const a = require(${JSON.stringify(path.join(ROOT, 'lib', 'pqc-attestation.cjs'))});`,
    'const R = { transition: { cryptoAgilityPosture: {} }, coverage: { uncovered: [] } };',
    "const cbom = { schema: 's', scannedFiles: 3, pqcFindingsCount: 1, scannedNode: process.versions.node, algorithmsObserved: ['ML-KEM-768'] };",
    'const t = a.buildAttestation(a.buildSources(R, cbom), R, null);',
    'require("fs").writeFileSync(process.argv[2], t);',
  ].join('\n'));
  spawnSync(process.execPath, [maker, out], { encoding: 'utf8', windowsHide: true });
  return { dir, out };
}

function run(cmd, args) {
  const res = spawnSync(cmd, args, { encoding: 'utf8', windowsHide: true, cwd: ROOT, timeout: 120000 });
  return { status: res.status, out: (res.stdout || '') + (res.stderr || '') };
}

test('the shell entry and the node entry agree on the same attestation', () => {
  const { dir, out } = makeAttestation();
  try {
    const node = run(process.execPath, [CLI, out]);
    assert.equal(node.status, 0, node.out);
    assert.match(node.out, /shared=[1-9]\d* mismatch=0/);

    const sh = run(shell, [SH, out]);
    assert.equal(sh.status, 0, sh.out);
    assert.equal(sh.out.trim(), node.out.trim());

    const text = fs.readFileSync(out, 'utf8');
    const forged = `${out}.forged`;
    fs.writeFileSync(forged, text.replace(/^cbom\.runtime\.nodeString: .*$/m, 'cbom.runtime.nodeString: 0.0.0'));
    const bad = run(shell, [SH, forged]);
    assert.notEqual(bad.status, 0, bad.out);
    assert.match(bad.out, /mismatch runtime\.nodeString/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('a duplicate fact is an error, not a silent "first value wins"', () => {
  const dir = makeDir();
  try {
    const file = path.join(dir, 'dup.md');
    fs.writeFileSync(file, [
      '## inventory: inventory',
      'inventory.runtime.nodeString: 24.0.0',
      'inventory.runtime.nodeString: 99.0.0',
      '## evidence: cbom',
      'cbom.runtime.nodeString: 24.0.0',
    ].join('\n'));
    const res = run(process.execPath, [CLI, file]);
    assert.equal(res.status, 1, res.out);
    assert.match(res.out, /duplicate-fact inventory\.runtime\.nodeString/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('one side only, and a value containing a colon, both behave', () => {
  const dir = makeDir();
  try {
    const colon = path.join(dir, 'colon.md');
    fs.writeFileSync(colon, [
      '## inventory: inventory',
      'inventory.keys.rotation: 24:0',
      '## evidence: cbom',
      'cbom.keys.rotation: 24:0',
      'cbom.meta.schema: s',
    ].join('\n'));
    const res = run(process.execPath, [CLI, colon]);
    assert.equal(res.status, 0, res.out);
    assert.match(res.out, /shared=1 mismatch=0/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
