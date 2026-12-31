'use strict';

// How the reports show the rows that are picked without their customer: as places to check, never as warnings.

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const cli = path.join(__dirname, '../scripts/pg-defense.cjs');
const HEADING = 'Rows picked by an id from the request, without the customer they belong to';
const route = (i, condition = '', values = '') =>
  `app.get('/r${i}/:id', async (req, res) => res.json((await pool.query('SELECT * FROM invoices WHERE id = $1${condition}', [req.params.id${values}])).rows));\n`;
const code = (routes) => `const app = require('express')();\nconst pool = new (require('pg').Pool)();\n${routes}`;

function project(t, routes, more = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-row-scope-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const files = {
    'package.json': '{"dependencies":{"express":"5.1.0","pg":"8.21.0"}}',
    'schema.sql': 'CREATE TABLE invoices (id bigint PRIMARY KEY, org_id bigint NOT NULL);\n',
    'src/app.js': code(routes),
    ...more,
  };
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
  return dir;
}
const check = (dir, ...flags) => spawnSync(process.execPath, [cli, 'check', '--project', dir, ...flags], { encoding: 'utf8', maxBuffer: 1 << 26 });
const json = (dir, ...flags) => JSON.parse(check(dir, '--json', ...flags).stdout);
const SAFE = route(0, ' AND org_id = $2', ', req.user.orgId');

test('the report names the row that is picked without the customer and the statement that names the column', (t) => {
  const { stdout, status } = check(project(t, SAFE + route(1)));
  assert.equal(status, 0);
  assert.match(stdout, new RegExp(`${HEADING}: 1 to check, not counted as warnings\n {2}\\[20\\] .+\n {4}src/app\\.js:4 {2}reads invoices by req\\.params\\.id without org_id; src/app\\.js:3 names it\n`));
  // Nothing is said when nothing was found: that would read like a promise.
  assert.doesNotMatch(check(project(t, SAFE)).stdout, new RegExp(HEADING));
});

test('it is no warning: the count, the exit codes and the other lists stay as they are', (t) => {
  const [open, safe] = [project(t, SAFE + route(1)), project(t, SAFE + SAFE)];
  const [a, b] = [json(open), json(safe)];
  assert.deepEqual([a.overview.warnings, a.findings, a.sqlSites.counts], [b.overview.warnings, b.findings, b.sqlSites.counts]);
  assert.equal(check(open, '--fail-on-warning').status, check(safe, '--fail-on-warning').status);
});

test('--json has every place, and the control for tenants points to it', (t) => {
  const report = json(project(t, SAFE + route(1)));
  assert.equal(report.rowScope.schema, 'node-pg-defense/row-scope/v1');
  assert.equal(report.rowScope.finished, true);
  assert.deepEqual(report.rowScope.places, [
    { file: 'src/app.js', line: 4, verb: 'select', table: 'invoices', column: 'org_id', through: null, value: 'req.params.id', example: { file: 'src/app.js', line: 3 }, control: '20' },
  ]);
  const control = report.controls.find((c) => c.id === '20');
  assert.ok(control.evidence.some((e) => e.file === 'src/app.js' && e.line === 4));
  assert.deepEqual(json(project(t, SAFE)).rowScope.places, []);
});

test('--sarif has notes with --all and nothing without it', (t) => {
  const dir = project(t, SAFE + route(1));
  const results = (...flags) => JSON.parse(check(dir, '--sarif', ...flags).stdout).runs[0].results.filter((r) => r.ruleId === 'NPD20');
  assert.deepEqual(results(), []);
  assert.deepEqual(results('--all').map((r) => [r.level, r.locations[0].physicalLocation.region.startLine]), [['note', 4]]);
  assert.match(check(dir, '--all').stdout, /^to check src\/app\.js:4 {2}reads invoices .+ \[20\]$/m);
});

test('the report stays below its limit with hundreds of places and says how many are left out', (t) => {
  const { stdout } = check(project(t, Array.from({ length: 400 }, (_, i) => route(i)).join('')));
  assert.ok(Buffer.byteLength(stdout) <= 10_000, `${Buffer.byteLength(stdout)} bytes`);
  assert.match(stdout, new RegExp(`${HEADING}: 400 to check`));
  const shown = stdout.match(/reads invoices by/g).length;
  assert.ok(shown >= 5 && shown < 400);
  assert.match(stdout, new RegExp(`Not shown: ${400 - shown} more places to check\\.`));
});

test('names of the app cannot hide characters in the report', (t) => {
  const { stdout } = check(project(t, "app.get('/x/:id', async (req, res) => res.json((await pool.query('SELECT * FROM \"in\u202evoices\" WHERE id = $1', [req.params.id])).rows));\n", { 'schema.sql': 'CREATE TABLE "in\u202evoices" (id bigint, org_id bigint);' }));
  assert.match(stdout, new RegExp(HEADING));
  assert.doesNotMatch(stdout, /\u202e/);
});
