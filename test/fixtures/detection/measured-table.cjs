'use strict';

// Prints the comparison table of docs/measurements.md again, from the cases it was measured on.
//
//   node test/fixtures/detection/measured-table.cjs                    the table, with a row for this copy of the tool
//   node test/fixtures/detection/measured-table.cjs --write <folder>   the 120 cases as packages, for another tool
//
// measured.json has the cases with their key, measured-results.json what every tool said about them. The README
// says where they come from and how they are counted. test/detection.test.cjs uses the functions of this file.

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { listSqlSites } = require('../../../lib/sql-sites.cjs');
const { files, cases } = require('./measured.json');
const { casesSha256, tools, results } = require('./measured-results.json');

// The package of a case: its own files, and the database functions that the 30 cases of one author share.
const packageOf = ({ id }) => [
  ...Object.entries(files).filter(([name]) => name.startsWith(`${id}/`)).map(([name, text]) => ({ path: name.slice(id.length + 1), text })),
  { path: 'extra.sql', text: files[`${id.slice(0, 2)}/extra.sql`] },
];

// The recorded answers belong to these texts and this key. `now` and `right` are only about the tool of today.
const fingerprint = () => crypto.createHash('sha256').update(JSON.stringify([files, cases.map(({ now, right, ...key }) => key)])).digest('hex');

// Is a warning on the lines of the key? One line around the place where the value enters the text counts as well.
const near = (c, { file, line, endLine = line }) =>
  c.places.some((p) => p.file === file && endLine >= p.line - 1 && line <= (p.endLine ?? p.line) + 1) ||
  c.exec.some((p) => p.file === file && endLine >= p.line && line <= p.line);

// The recorded warnings of a tool, written as "src/db.js:12" or "src/db.js:12-15".
const recorded = (tool) => (c) => results[c.id][tool].at.map((text) => {
  const [, file, line, endLine = line] = /^(.+):(\d+)(?:-(\d+))?$/.exec(text);
  return { file, line: Number(line), endLine: Number(endLine) };
});

// The places that this copy of the tool lists, each with one line. Those in extra.sql say nothing about one case.
function sitesOf(c) {
  const out = listSqlSites(packageOf(c));
  if (out.problems.length || !out.stats.finished) throw new Error(`${c.id} was not read to the end`);
  return out.sites.filter((s) => s.file !== 'extra.sql').map(({ file, line, level }) => ({ file, line, level }));
}

// One row of the table. warnings(c): what the tool said about a case.
function count(warnings, among = cases) {
  const said = among.map((c) => {
    const at = warnings(c);
    return { ...c, any: at.length > 0, near: at.some((w) => near(c, w)) };
  });
  const n = (test) => said.filter(test).length;
  return {
    found: n((c) => c.vulnerable && c.near),
    warned: n((c) => !c.vulnerable && c.any),
    js: n((c) => c.vulnerable && c.near && c.language === 'js'),
    ts: n((c) => c.vulnerable && c.near && c.language === 'ts'),
    elsewhere: n((c) => c.vulnerable && c.any && !c.near),
    warnedNear: n((c) => !c.vulnerable && c.near),
  };
}

function write(folder) {
  fs.mkdirSync(folder, { recursive: true });
  if (fs.readdirSync(folder).length) throw new Error(`the folder is not empty: ${folder}`);
  for (const c of cases) {
    for (const { path: name, text } of packageOf(c)) {
      const file = path.join(folder, c.id, name);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, text);
    }
  }
}

// The cases with a warning in the whole report, which has more rules about SQL injection than the list of places.
function warnedInReport() {
  const { runDefense } = require('../../../scripts/pg-defense.cjs');
  const folder = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'npd-measured-')));
  try {
    write(folder);
    return cases.filter((c) => runDefense('check', path.join(folder, c.id)).findings
      .some((f) => ['01', '06', '10', '11', '16'].includes(f.control) && f.file !== 'extra.sql'));
  } finally {
    fs.rmSync(folder, { recursive: true, force: true });
  }
}

function print() {
  const line = (...cells) => console.log(cells.map((x, i) => (i ? String(x).padStart(11) : x.padEnd(30))).join(''));
  const vulnerable = cases.filter((c) => c.vulnerable);
  const others = cases.filter((c) => !c.vulnerable);
  const written = (language) => vulnerable.filter((c) => c.language === language).length;
  const sites = new Map(cases.map((c) => [c, sitesOf(c)]));
  const today = (c) => sites.get(c).filter((s) => s.level === 'first');

  console.log(`${cases.length} cases: ${vulnerable.length} with an injection (${written('js')} JavaScript, ${written('ts')} TypeScript), ${others.length} without

found      cases with an injection and a warning on the lines of the key; js and ts are its two parts
warned     cases without an injection and with a warning anywhere
elsewhere  cases with an injection and a warning, but on other lines
near       cases without an injection and with a warning on the lines of the key
`);
  line('', 'found', 'warned', 'js', 'ts', 'elsewhere', 'near');
  for (const [tool, { name }] of Object.entries(tools)) line(name, ...Object.values(count(recorded(tool))));
  line('this copy of the tool', ...Object.values(count(today)));

  console.log('\nfound, warned for every library\n');
  line('', 'cases', 'v0.34.0', 'CodeQL', 'this copy');
  const libraries = [...new Set(cases.map((c) => c.library))].map((name) => cases.filter((c) => c.library === name));
  for (const among of libraries.sort((a, b) => b.length - a.length)) {
    const pair = (warnings) => { const { found, warned } = count(warnings, among); return `${found}, ${warned}`; };
    const half = among.filter((c) => c.vulnerable).length;
    line(among[0].library, `${half} + ${among.length - half}`, pair(recorded('v0.34.0')), pair(recorded('codeql')), pair(today));
  }

  const verdict = (c, at) => (c.vulnerable ? at.some((w) => near(c, w)) : at.length > 0);
  const changed = cases.filter((c) => verdict(c, today(c)) !== verdict(c, recorded('v0.34.0')(c)));
  const toCheck = others.filter((c) => !today(c).length && sites.get(c).some((s) => s.level === 'check'));
  const report = warnedInReport();
  console.log(`
This copy, v${require('../../../package.json').version}:
- cases with another verdict than v0.34.0: ${changed.map((c) => c.id).join(', ') || 'none'}
- cases without an injection that have a place to check and no warning: ${toCheck.length}
- cases with a warning in the whole report (controls 01, 06, 10, 11 and 16): ${report.filter((c) => c.vulnerable).length} with an injection, ${report.filter((c) => !c.vulnerable).length} without`);
}

module.exports = { cases, tools, results, casesSha256, fingerprint, near, recorded, sitesOf, count };
// `node --test` runs every .cjs file below test/, this one too. It has no tests of its own.
if (require.main === module && !process.env.NODE_TEST_CONTEXT) {
  const [option, folder, ...rest] = process.argv.slice(2);
  try {
    if (option === undefined) print();
    else if (option === '--write' && folder && !rest.length) write(folder);
    else throw new Error('usage: node test/fixtures/detection/measured-table.cjs [--write <new folder>]');
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
