'use strict';

// No driver installation, statement execution or database. Only the defensive report is under test.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { listSqlSites } = require('../lib/sql-sites.cjs');
const { inspectAdvisories } = require('../lib/advisories.cjs');

function report(arg, postgres, { locked, express = '5.1.0', prepare = '' } = {}) {
  const source = [
    "const app = require('express')();",
    "const sql = require('postgres')();",
    "app.post('/users/:sort', async (req, res) => {",
    prepare,
    '  await sql`select * from users order by ${sql(' + arg + ')}`;',
    '});',
  ].join('\n');
  const manifest = { path: 'package.json', text: JSON.stringify({ name: 'fixture', dependencies: { postgres, express, zod: '4.4.0' } }) };
  const files = [manifest, { path: 'app.js', text: source }];
  if (locked) files.push({
    path: 'package-lock.json',
    text: JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/postgres': { version: locked } } }),
  });
  const { sites, problems } = listSqlSites(files);
  assert.deepEqual(problems, []);
  const warnings = sites.filter((s) => s.level !== 'low');
  const alerts = files.filter((f) => f.path.endsWith('.json')).flatMap((f) => inspectAdvisories(f.text, f.path))
    .filter((f) => f.control === '30' && /\bpostgres\b/.test(f.message));
  return { warnings, alerts };
}

const schema = "const { z } = require('zod'); const User = z.object({ name: z.string(), age: z.number() });";
for (const [title, value, version, level, patch, options] of [
  ['body', 'req.body', '3.4.7', 'first', true],
  ['body with column list', "req.body, 'name', 'age'", '3.4.7', 'first', true],
  ['body on v4', 'req.body', '4.2.0', 'first', true],
  ['unresolved caret range', 'req.body', '^3.4.0', 'check', false],
  ['application picks keys', '{ name: req.body.name }', '3.4.7', null, true],
  ['object schema', 'User.parse(req.body)', '3.4.7', null, true, { prepare: schema }],
  ['patched 3.x', 'req.body', '3.4.12', null, false],
  ['patched 4.x', 'req.body', '4.4.0', null, false],
  ['locked affected', 'req.body', '^3.4.0', 'first', true, { locked: '3.4.7' }],
  ['nested body', 'req.body.sort', '3.4.7', 'first', true],
  ['explicit string', 'String(req.body.sort)', '3.4.7', null, true],
  ['extended query', 'req.query.sort', '3.4.7', 'first', true, { express: '4.21.2' }],
  ['simple query', 'req.query.sort', '3.4.7', null, true],
  ['route parameter', 'req.params.sort', '3.4.7', null, true],
  ['alias', 'sort', '3.4.10', 'first', true, { prepare: 'const { sort } = req.body;' }],
  ['locked repaired', 'req.body', '^3.4.0', null, false, { locked: '3.4.11' }],
  ['first affected v3', 'req.body', '3.0.0', 'first', true],
  ['first affected v4', 'req.body', '4.0.0', 'first', true],
  ['v3 boundary', 'req.body', '3.4.11', null, false],
  ['v4 boundary', 'req.body', '4.3.0', null, false],
  ['v3 repaired range', 'req.body', '^3.4.11', null, false],
  ['v4 repaired range', 'req.body', '^4.3.0', null, false],
  ['v4 unresolved range', 'req.body', '^4.2.0', 'check', false],
  ['v1 outside both windows', 'req.body', '1.0.2', null, false],
  ['v2 outside both windows', 'req.body', '2.0.0', null, false],
]) {
  test('postgres request objects - ' + title, () => {
    const { warnings, alerts } = report(value, version, options);
    assert.deepEqual(warnings.map((w) => [w.file, w.line, w.level]), level ? [['app.js', 5, level]] : []);
    assert.equal(alerts.length, patch ? 1 : 0);
    if (patch) {
      assert.match(alerts[0].message, /3\.4\.11.*4\.3\.0/);
      assert.match(alerts[0].message, /keys/);
      assert.ok(alerts[0].message.length <= 300);
      if (options?.locked) assert.equal(alerts[0].file, 'package-lock.json');
    }
  });
}
