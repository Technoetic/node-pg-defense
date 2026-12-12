'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { assessControls } = require('../lib/controls.cjs');
const installer = require('../scripts/install-host.cjs');
const { checkHostControlParity, runParityChecks } = require('../scripts/check-doc-parity.cjs');

const root = path.resolve(__dirname, '..');
const expected = assessControls([]).length;

test('CI checks host prompts, public control totals and the shared skill against the catalogue', () => {
  const report = checkHostControlParity(root);
  assert.equal(report.ok, true, JSON.stringify(report.issues));
  assert.equal(report.expectedControls, expected);
});

test('CI rejects a stale launch prompt even when every manifest is accurate', (t) => {
  const original = installer.reviewPrompt;
  t.mock.method(installer, 'reviewPrompt', (host) =>
    host === 'codex' ? 'Review all 49 defense controls.' : original(host),
  );
  const report = runParityChecks(root);
  assert.equal(report.status, 'fail');
  assert.equal(report.hostControlParity.ok, false);
  assert.deepEqual(report.hostControlParity.issues.map((issue) => issue.source), [
    'scripts/install-host.cjs#codex',
  ]);
});

test('one stale count cannot hide behind a correct count in another field or phrase', (t) => {
  const read = fs.readFileSync;
  const changes = {
    'plugin.json': (m) => { m.suggestedPrompts.push('Review all 49 defense controls.'); },
    '.codex-plugin/plugin.json': (m) => {
      m.interface.shortDescription = 'Review all 49 controls.';
      m.interface.defaultPrompt = ['Review 49 Node.js and PostgreSQL defense controls.'];
    },
    '.claude-plugin/plugin.json': (m) => { m.description = 'Review controls.'; },
    '.claude-plugin/marketplace.json': (m) => {
      m.description = 'A 49-control review.';
      m.plugins[0].description = 'Review 49 defense controls.';
    },
  };
  t.mock.method(fs, 'readFileSync', (filename, ...args) => {
    const text = read(filename, ...args);
    const rel = path.relative(root, filename).split(path.sep).join('/');
    if (rel === 'README.md') return text + '\n이 프로젝트의 49개 항목을 검토합니다.\n';
    if (rel === 'skills/node-pg-defense/SKILL.md') return text + '\nReturn the 49 controls.\n';
    if (!Object.hasOwn(changes, rel)) return text;
    const manifest = JSON.parse(text);
    changes[rel](manifest);
    return JSON.stringify(manifest);
  });
  const report = checkHostControlParity(root);
  assert.equal(report.ok, false);
  assert.deepEqual(report.issues.map((issue) => issue.source).sort(), [
    'plugin.json#suggestedPrompts',
    '.codex-plugin/plugin.json#interface.shortDescription',
    '.codex-plugin/plugin.json#interface.defaultPrompt',
    '.claude-plugin/plugin.json#description',
    '.claude-plugin/marketplace.json#description',
    '.claude-plugin/marketplace.json#plugins[0].description',
    'README.md',
    'skills/node-pg-defense/SKILL.md',
  ].sort());
});
