'use strict';

// The report and the edit that both READMEs show are what the tool prints for this small application.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { runDefense, format } = require('../scripts/pg-defense.cjs');
const root = path.resolve(__dirname, '..');

const APP = {
  'package.json': JSON.stringify({ name: 'orders', private: true, dependencies: { express: '5.1.0', pg: '8.23.1' } }),
  'src/db.js': [
    "const { Pool } = require('pg');",
    'const pool = new Pool({ ssl: { rejectUnauthorized: false } });',
    'exports.query = (text, values) => pool.query(text, values);',
    '',
  ].join('\n'),
  'src/orders.js': [
    "const db = require('./db');",
    'exports.list = (sort) => db.query(`SELECT id, status FROM orders ORDER BY ${sort}`);',
    "exports.one = (id) => db.query('SELECT id, status FROM orders WHERE id = $1', [id]);",
    '',
  ].join('\n'),
  'src/people.js': [
    "const { Pool } = require('pg');",
    'const pool = new Pool();',
    'exports.find = (email) =>',
    "  pool.query(`SELECT id FROM people WHERE email = '${email}'`);",
    '',
  ].join('\n'),
};

function app(t) {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'npd-readme-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [name, text] of Object.entries(APP)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
  return dir;
}

const blocks = (file, language) =>
  [...fs.readFileSync(path.join(root, file), 'utf8').matchAll(/^```(\w+)\n([\s\S]*?)^```$/gm)]
    .filter(([, name]) => name === language)
    .map(([, , text]) => text);

for (const file of ['README.md', 'README.en.md']) {
  test(`${file}: the shown report is the beginning of a real one`, (t) => {
    const [shown, ...others] = blocks(file, 'text');
    assert.deepEqual(others, []);
    const real = format(runDefense('check', app(t)));
    assert.equal(shown, real.slice(0, shown.length));
    assert.equal(real[shown.length], '\n');
    assert.ok(real.slice(shown.length).trimStart().startsWith('Automatic edits: 1 possible.'), 'every warning is shown');
  });

  test(`${file}: the shown edit is the one that apply makes`, (t) => {
    const dir = app(t);
    runDefense('apply', dir);
    const [, after] = /^\/\/ .+\n(pool\.query\("SELECT .+\);)$/m.exec(blocks(file, 'js').join('\n'));
    assert.ok(fs.readFileSync(path.join(dir, 'src/people.js'), 'utf8').includes(after), after);
  });
}
