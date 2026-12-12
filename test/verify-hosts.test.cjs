'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isolatedEnv, installation } = require('../scripts/verify-hosts.cjs');
const { name, version } = require('../package.json');

function temporary(t) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'host fixture '));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  return base;
}

test('native smoke isolates profiles, credentials and Node options', (t) => {
  const base = temporary(t);
  const variables = Object.fromEntries([
    'HOME', 'USERPROFILE', 'CODEX_HOME', 'CLAUDE_CONFIG_DIR', 'AGY_CONFIG_DIR',
    'OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GEMINI_API_KEY', 'PGPASSWORD',
    'GITHUB_TOKEN', 'NODE_OPTIONS', 'HTTP_PROXY', 'XDG_CONFIG_HOME',
  ].map((key) => [key, 'do-not-inherit']));
  const env = isolatedEnv(base, path.dirname(process.execPath), variables);
  assert.ok(!Object.values(env).includes('do-not-inherit'));
  for (const key of ['HOME', 'USERPROFILE', 'TEMP', 'TMP', 'TMPDIR', 'APPDATA', 'LOCALAPPDATA',
    'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'XDG_STATE_HOME', 'XDG_DATA_HOME',
    'CLAUDE_CONFIG_DIR', 'CODEX_HOME']) {
    assert.ok(env[key].startsWith(base + path.sep), key);
    assert.ok(fs.statSync(env[key]).isDirectory());
  }
});

test('host registration needs the exact enabled version under the test home', (t) => {
  const base = temporary(t);
  const home = path.join(base, 'home');
  const dir = path.join(home, 'plugin');
  fs.mkdirSync(dir, { recursive: true });
  const row = { name, version, enabled: true, path: dir, skills: [name] };
  assert.equal(installation('agy', [row], home), fs.realpathSync(dir));
  assert.throws(() => installation('agy', [{ ...row, path: base }], home));
  assert.throws(() => installation('agy', [{ ...row, version: '0.0.0' }], home));
  assert.throws(() => installation('agy', [{ ...row, enabled: false }], home));
  assert.throws(() => installation('agy', [row, row], home));
  assert.throws(() => installation('agy', [{ ...row, skills: [] }], home));
});

test('native marketplace checks select only the requested installed plugin', (t) => {
  const home = temporary(t);
  const id = name + '@' + name + '-local';
  const installPath = path.join(home, '.codex', 'plugins', 'cache', name + '-local', name, version);
  fs.mkdirSync(installPath, { recursive: true });
  const row = { pluginId: id, installed: true, enabled: true, version };
  assert.equal(installation('codex', { installed: [row] }, home), fs.realpathSync(installPath));
  assert.throws(() => installation('codex', { installed: [{ ...row, installed: false }] }, home));
  assert.equal(installation('claude', [{ id, installPath, enabled: true, version }], home), fs.realpathSync(installPath));
  assert.throws(() => installation('claude', [{ id: 'other', installPath, enabled: true, version }], home));
});
