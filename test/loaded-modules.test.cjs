'use strict';

// What `check` really loads.
//
// test/integrity.test.cjs reads package.json for the zero-runtime-dependency claim, and
// scripts/check-doc-parity.cjs checks that SECURITY.md names files that exist. Both read
// text, so a require() added inside lib/ would pass them. This file runs the command and
// records every module the process resolves, then holds that record against what
// SECURITY.md says about `check`. Where the text checks and this record disagree, the
// record is the one to rely on.
//
// The pairing follows google-research/symmetric-q-stability-lean, which runs a text scan
// and a second gate over what a proof really depends on.
//
// Limits. The record covers require(), import and import() inside the `check` process,
// and calls to the global fetch, WebSocket and EventSource. It does not cover child
// processes (`check` asks git to list the files of a project that is a Git work tree),
// and it cannot see a socket opened through an internal binding.

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { fileURLToPath, pathToFileURL } = require('node:url');

const root = fs.realpathSync(path.resolve(__dirname, '..'));
const cli = path.join(root, 'scripts', 'pg-defense.cjs');

// Built-ins the read-only path may ask for. Adding one changes what SECURITY.md promises
// about `check`, so it belongs in the same review as that sentence.
const ALLOWED_BUILTINS = new Set([
  'node:child_process',
  'node:crypto',
  'node:fs',
  'node:os',
  'node:path',
  // lib/sql-sites.cjs runs a constant one-line script of its own with a time limit around the analysis.
  'node:vm',
]);

// The modules that make the list of SQL places.
const SITE_MODULES = [
  'lib/sql-sites.cjs', 'lib/site-findings.cjs', 'lib/test-file.cjs',
  'lib/sites/project.cjs', 'lib/sites/parse.cjs', 'lib/sites/values.cjs', 'lib/sites/interp.cjs',
  'lib/sites/library.cjs', 'lib/sites/validators.cjs', 'lib/sites/guards.cjs', 'lib/sites/entries.cjs', 'lib/sites/events.cjs', 'lib/sites/graphql.cjs', 'lib/sites/lodash.cjs', 'lib/sites/replace.cjs', 'lib/sites/pg-promise.cjs', 'lib/sites/marks.cjs', 'lib/sites/text-safety.cjs', 'lib/sites/judge.cjs', 'lib/sites/plpgsql.cjs', 'lib/sites/row-scope.cjs',
];

// Runs inside the child before the command. The tests write it to a temporary directory,
// because node --test runs every .cjs file under test/ as a test.
const RECORDER = `'use strict';
const fs = require('node:fs');
const nodeModule = require('node:module');
const resolved = [];
const globalCalls = [];
nodeModule.registerHooks({
  resolve(specifier, context, nextResolve) {
    const result = nextResolve(specifier, context);
    resolved.push({ url: result.url, parent: context.parentURL || null });
    return result;
  },
});
for (const name of ['fetch', 'WebSocket', 'EventSource']) {
  if (typeof globalThis[name] !== 'function') continue;
  globalThis[name] = function () {
    globalCalls.push(name);
    throw new Error(name + ' is recorded, not performed');
  };
}
process.on('exit', () => {
  fs.writeFileSync(
    process.env.NPD_LOAD_RECORD,
    JSON.stringify({ resolved, globalCalls, cache: Object.keys(require.cache) }),
  );
});
`;

function isInside(dir, file) {
  const rel = path.relative(dir, file);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

function temporaryDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

// A package that uses pg, with a pg in its own node_modules that `check` must not load.
function inspectedProject(t) {
  const dir = temporaryDir(t, 'npd-loads-app-');
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'loads-fixture', dependencies: { pg: '8' } }),
  );
  fs.writeFileSync(
    path.join(dir, 'query.cjs'),
    "const { Pool } = require('pg');\nconst db = new Pool();\nexports.find = id => db.query(`SELECT id FROM items WHERE id = '${id}'`);\n",
  );
  const pgDir = path.join(dir, 'node_modules', 'pg');
  fs.mkdirSync(pgDir, { recursive: true });
  fs.writeFileSync(
    path.join(pgDir, 'package.json'),
    JSON.stringify({ name: 'pg', version: '8.0.0', main: 'index.js' }),
  );
  fs.writeFileSync(path.join(pgDir, 'index.js'), 'module.exports = { Pool: class Pool {} };\n');
  fs.writeFileSync(path.join(dir, 'side.mjs'), 'export const loaded = true;\n');
  return dir;
}

function runRecorded(t, args) {
  const work = temporaryDir(t, 'npd-loads-run-');
  const recorder = path.join(work, 'recorder.cjs');
  const recordFile = path.join(work, 'record.json');
  fs.writeFileSync(recorder, RECORDER);
  const env = { ...process.env, NPD_LOAD_RECORD: recordFile };
  delete env.NODE_OPTIONS;
  const child = spawnSync(process.execPath, ['--require', recorder, ...args], {
    cwd: work,
    encoding: 'utf8',
    env,
  });
  assert.ok(fs.existsSync(recordFile), 'the recorder wrote no record: ' + child.stderr);
  const record = JSON.parse(fs.readFileSync(recordFile, 'utf8'));

  const files = new Set(record.cache);
  const builtins = new Set();
  const otherSchemes = new Set();
  const parents = new Map();
  for (const { url, parent } of record.resolved) {
    if (url.startsWith('node:')) {
      builtins.add(url);
    } else if (url.startsWith('file:')) {
      const file = fileURLToPath(url);
      files.add(file);
      if (parent && parent.startsWith('file:')) {
        if (!parents.has(file)) parents.set(file, new Set());
        parents.get(file).add(fileURLToPath(parent));
      }
    } else {
      otherSchemes.add(url.split(':')[0]);
    }
  }
  files.delete(recorder);
  return { child, files, builtins, otherSchemes, parents, globalCalls: record.globalCalls };
}

function repoPath(file) {
  return path.relative(root, file).split(path.sep).join('/');
}

// Every way a run steps outside what SECURITY.md says about `check`, each named once.
function violations(run, projectDir) {
  const found = new Set();
  for (const file of run.files) {
    if (isInside(projectDir, file)) {
      const rel = path.relative(projectDir, file).split(path.sep).join('/');
      found.add('file of the inspected project: ' + rel);
    } else if (!isInside(root, file)) {
      found.add('file outside this repository: ' + path.basename(file));
    } else if (repoPath(file).split('/').includes('node_modules')) {
      found.add('file under node_modules: ' + repoPath(file));
    }
  }
  for (const name of run.builtins) {
    if (!ALLOWED_BUILTINS.has(name)) found.add('built-in not on the list: ' + name);
  }
  for (const scheme of run.otherSchemes) found.add('module scheme: ' + scheme);
  for (const name of run.globalCalls) found.add('global network call: ' + name);
  return [...found].sort();
}

test('check loads only this repository and the listed built-ins, and nothing from the inspected project', (t) => {
  const project = inspectedProject(t);
  const run = runRecorded(t, [cli, 'check', '--project', project, '--json']);
  assert.equal(run.child.status, 0, run.child.stderr);
  // The JavaScript file was parsed and analysed, so the record covers the whole read path.
  assert.equal(JSON.parse(run.child.stdout).summary.plannedEdits, 1);

  assert.deepEqual(violations(run, project), []);

  const loaded = [...run.files].map(repoPath);
  for (const expected of ['scripts/pg-defense.cjs', 'lib/controls.cjs', 'lib/workspace.cjs', ...SITE_MODULES]) {
    assert.ok(loaded.includes(expected), 'the record is missing ' + expected);
  }
  // A reader of SECURITY.md has to find every module that reads the inspected files.
  const policy = fs.readFileSync(path.join(root, 'SECURITY.md'), 'utf8');
  assert.deepEqual(loaded.filter((file) => /^(?:lib|vendor)\//.test(file) && !policy.includes('`' + file + '`')), []);
  assert.deepEqual(loaded.filter((file) => file.startsWith('lib/sites/')).sort(), SITE_MODULES.filter((file) => file.startsWith('lib/sites/')).sort());
  for (const name of ['lib/operation-input.cjs', 'lib/readiness.cjs', 'lib/request-shield.cjs', 'lib/operation-signature.cjs']) {
    assert.ok(!loaded.includes(name), 'check should not initialise ' + name);
  }
});

for (const command of ['readiness', 'shield-replay']) {
  test(command + ' stays local and loads no code from the evidence folder', (t) => {
    const project = inspectedProject(t);
    const evidence = path.join(project, 'observations.json');
    fs.copyFileSync(path.join(root, 'docs', 'examples', command + '.json'), evidence);
    const run = runRecorded(t, [cli, command, '--evidence', evidence, '--json']);
    assert.equal(run.child.status, 0, run.child.stderr);
    assert.deepEqual(violations(run, project), []);
    const loaded = [...run.files].map(repoPath);
    assert.ok(loaded.includes('lib/operation-input.cjs'));
    assert.ok(!loaded.includes('lib/operation-signature.cjs'));
    assert.ok(loaded.includes('lib/request-shield.cjs'));
    assert.equal(loaded.includes('lib/readiness.cjs'), command === 'readiness');
  });
}

test('each bundled parser is loaded by one module and by nothing else', (t) => {
  const project = inspectedProject(t);
  const run = runRecorded(t, [cli, 'check', '--project', project, '--json']);
  assert.equal(run.child.status, 0, run.child.stderr);
  // The automatic edit rests on acorn alone, so the parser that repairs errors stays out of its way.
  for (const [parser, loader] of [['acorn.cjs', 'lib/js-parse.cjs'], ['babel-parser.cjs', 'lib/sites/parse.cjs']]) {
    const file = path.join(root, 'vendor', parser);
    assert.ok(run.files.has(file), parser + ' was not loaded, so this run shows nothing about it');
    assert.deepEqual([...run.parents.get(file)].map(repoPath), [loader]);
  }
});

test('the record shows the loads and calls that reading package.json cannot', (t) => {
  const project = inspectedProject(t);
  const script = path.join(temporaryDir(t, 'npd-loads-script-'), 'culprit.cjs');
  fs.writeFileSync(
    script,
    [
      "'use strict';",
      'require(process.argv[2]);',
      "require('node:https');",
      'import(process.argv[3])',
      '  .then(() => fetch())',
      '  .catch(() => {});',
      '',
    ].join('\n'),
  );
  const run = runRecorded(t, [
    script,
    path.join(project, 'node_modules', 'pg'),
    pathToFileURL(path.join(project, 'side.mjs')).href,
  ]);
  assert.equal(run.child.status, 0, run.child.stderr);
  assert.ok(run.files.has(path.join(project, 'node_modules', 'pg', 'index.js')));
  assert.ok(run.files.has(path.join(project, 'side.mjs')));
  assert.deepEqual(violations(run, project), [
    'built-in not on the list: node:https',
    'file of the inspected project: node_modules/pg/index.js',
    'file of the inspected project: side.mjs',
    'file outside this repository: culprit.cjs',
    'global network call: fetch',
  ]);
});
