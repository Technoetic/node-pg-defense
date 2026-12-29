'use strict';

// Labelled cases: does the list of SQL places name the injections, and does it stay quiet about code without
// one? Every case has its result of today in test/fixtures/detection, so a change that makes one case better
// or worse fails here with the id of that case. The README there says how the cases are counted.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { listSqlSites } = require('../lib/sql-sites.cjs');
const { runDefense, format } = require('../scripts/pg-defense.cjs');
const measured = require('./fixtures/detection/measured-table.cjs');

const load = (name) => JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/detection', name), 'utf8'));
const LEVELS = ['none', 'low', 'check', 'first'];
const highest = (sites) => LEVELS[Math.max(0, ...sites.map((s) => LEVELS.indexOf(s.level)))];

function sitesOf(files) {
  const out = listSqlSites(Object.entries(files).map(([name, text]) => ({ path: name, text })));
  // A file that was not read to the end would make a missing place look like a clean one.
  assert.deepEqual(out.problems, []);
  assert.equal(out.stats.finished, true);
  return out.sites;
}

// A place belongs to a case when it lies on the lines of the key, one line around them included, or when its
// text runs on these lines.
const belongs = (site, places) => places.some(({ file, line, endLine = line }) =>
  (site.file === file && site.line >= line - 1 && site.line <= endLine + 1) ||
  (site.runs?.file === file && site.runs.line >= line && site.runs.line <= endLine));

// rows: { id, vulnerable, now: the level in the fixture, got: the level of this run }
function compare(rows) {
  const changed = rows.filter((r) => r.got !== r.now).map((r) => {
    const up = LEVELS.indexOf(r.got) > LEVELS.indexOf(r.now);
    return `${r.id} (${r.vulnerable ? 'injection' : 'no injection'}): ${r.now} in the fixture, ${r.got} now, ${up === r.vulnerable ? 'better' : 'WORSE'}`;
  });
  assert.equal(changed.length, 0, `the result of ${changed.length} cases changed:\n${changed.join('\n')}`);
}

// The floor also holds when somebody edits the results in the fixture.
function totals(rows, { found, raised }) {
  const missed = rows.filter((r) => r.vulnerable && r.got !== 'first').map((r) => r.id);
  const alarms = rows.filter((r) => !r.vulnerable && r.got === 'first').map((r) => r.id);
  const injections = rows.filter((r) => r.vulnerable).length;
  assert.ok(injections - missed.length >= found, `found ${injections - missed.length} of ${injections}, at least ${found} expected; missed: ${missed.join(', ')}`);
  assert.ok(alarms.length <= raised, `${alarms.length} cases without an injection raised, at most ${raised} expected: ${alarms.join(', ')}`);
}

const labelled = load('labelled.json');
const labelledRows = () => {
  const sites = sitesOf(labelled.files);
  return labelled.cases.map((c) => {
    const files = new Set(c.places.map((p) => p.file));
    // Without an injection any place in the file counts, not only one near the lines of the key.
    const mine = sites.filter((s) => (c.vulnerable ? belongs(s, c.places) : files.has(s.file) || files.has(s.runs?.file)));
    return { ...c, got: highest(mine) };
  });
};

test('the 120 labelled cases keep their results', () => {
  const rows = labelledRows();
  assert.equal(rows.filter((r) => r.vulnerable).length, 60);
  assert.equal(rows.filter((r) => !r.vulnerable).length, 60);
  compare(rows);
  totals(rows, { found: 60, raised: 0 });
});

// Counted as in docs/measurements.md: the line of the place itself has to be on the lines of the key.
test('the 120 measured cases keep their results', () => {
  const rows = measured.cases.map((c) => ({
    ...c,
    got: highest(measured.sitesOf(c).filter((s) => !c.vulnerable || measured.near(c, s))),
  }));
  compare(rows);
  totals(rows, { found: 58, raised: 1 });
});

test('the recorded answers of the compared tools give the numbers of the documents', () => {
  const { cases, tools, results, casesSha256, fingerprint, near, recorded, count } = measured;
  assert.equal(fingerprint(), casesSha256, 'a measured case was changed, so the recorded answers do not belong to it any more');
  for (const tool of Object.keys(tools)) {
    for (const c of cases) {
      const { at, ...said } = results[c.id][tool];
      const right = c.vulnerable ? { found: recorded(tool)(c).some((w) => near(c, w)) } : { warned: at.length > 0 };
      assert.deepEqual(said, right, `${c.id} ${tool}`);
    }
  }
  // v0.31.0 has no row of its own: docs/measurements.md says that it gives the same as v0.33.0.
  assert.deepEqual(count(recorded('v0.31.0')), count(recorded('v0.33.0')));
  for (const doc of ['README.md', 'README.en.md', 'docs/measurements.md']) {
    const lines = fs.readFileSync(path.join(__dirname, '..', doc), 'utf8').split('\n');
    for (const [tool, { name }] of Object.entries(tools)) {
      if (tool === 'v0.31.0') continue;
      const rows = lines.filter((l) => l.startsWith(`| ${name}`)).map((l) => l.split('|').slice(2, -1).map(Number));
      assert.equal(rows.length, 1, `${doc}: one row for ${name}`);
      const { found, warned, js, ts } = count(recorded(tool));
      assert.deepEqual(rows[0], [found, warned, js, ts].slice(0, doc.startsWith('README') ? 2 : 4), `${doc}: ${name}`);
    }
  }
});

for (const [name, fixture] of [['JavaScript', 'parts-app-js.json'], ['TypeScript', 'parts-app-ts.json']]) {
  test(`the 16 planted places of the ${name} app are found, and nothing else is a warning`, () => {
    const { files, cases } = load(fixture);
    const sites = sitesOf(files);
    const rows = cases.map((c) => ({ ...c, got: highest(sites.filter((s) => belongs(s, c.places))) }));
    assert.equal(rows.filter((r) => r.vulnerable).length, 16);
    compare(rows);
    totals(rows, { found: 16, raised: 0 });
    const planted = cases.filter((c) => c.vulnerable).flatMap((c) => c.places);
    const others = sites.filter((s) => s.level === 'first' && !belongs(s, planted)).map((s) => `${s.file}:${s.line}`);
    assert.deepEqual(others, []);
  });
}

test('packages with the shape of 12 public advisories keep their results, and the repaired versions raise nothing', () => {
  const { cases } = load('advisories.json');
  assert.equal(new Set(cases.map((c) => c.advisory)).size, 12);
  const rows = cases.flatMap((c) => {
    const vulnerable = sitesOf(c.files).filter((s) => belongs(s, c.places));
    const repaired = sitesOf({ ...c.files, ...c.repairedFiles });
    return [
      { id: `${c.id} ${c.advisory}`, vulnerable: true, now: c.now, got: highest(vulnerable) },
      { id: `${c.id} repaired`, vulnerable: false, now: c.repairedNow, got: highest(repaired) },
    ];
  });
  compare(rows);
  totals(rows, { found: 11, raised: 0 });
});

test('a case that the list gets wrong says in the fixture what is right', () => {
  for (const name of ['labelled.json', 'measured.json', 'parts-app-js.json', 'parts-app-ts.json', 'advisories.json']) {
    for (const c of load(name).cases) {
      const wrong = c.vulnerable === false ? c.now === 'first' : c.now !== 'first' || c.repairedNow === 'first';
      assert.equal(typeof c.right === 'string', wrong, `${name} ${c.id}`);
    }
  }
});

test('the text report of the JavaScript app shows the 16 places and stays short', (t) => {
  const { files, cases } = load('parts-app-js.json');
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'npd-detection-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
  const text = format(runDefense('check', dir), { project: dir });
  assert.ok(Buffer.byteLength(text, 'utf8') < 10_000, `${Buffer.byteLength(text, 'utf8')} bytes`);

  const lines = text.split('\n');
  const start = lines.findIndex((l) => l.startsWith('SQL text built from other values:'));
  assert.notEqual(start, -1, text);
  const end = lines.indexOf('', start);
  const list = lines.slice(start, end === -1 ? undefined : end);
  assert.ok(list.length <= 60, `${list.length} lines`);
  // Only the part with the warnings: a place that is merely to be checked is not found.
  const toCheck = list.findIndex((l) => l.trimStart().startsWith('To check'));
  const shown = list.slice(0, toCheck === -1 ? undefined : toCheck)
    .map((l) => /^\s+([\w./-]+):(\d+) {2}/.exec(l))
    .filter(Boolean)
    .map((m) => ({ file: m[1], line: Number(m[2]) }));
  const missing = cases.filter((c) => c.vulnerable && !shown.some((s) => belongs(s, c.places))).map((c) => c.id);
  assert.deepEqual(missing, [], text);
});
