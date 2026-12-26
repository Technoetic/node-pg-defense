'use strict';

// Turns the list of places where SQL text is built (lib/sql-sites.cjs) into what the reports need: the
// control a place belongs to, what to do there, the warnings, and one line to read for each place.

const { listSqlSites } = require('./sql-sites.cjs');
const { showHidden } = require('./unicode.cjs');

const SCHEMA = 'node-pg-defense/sql-sites/v1';

// What to do depends on where in the statement the value enters. The title stands above a group of places in
// the text report, the advice ends the text of one warning.
const ACTIONS = Object.freeze({
  bind: {
    control: '01',
    title: 'Bind these values: write $1 in the text and pass the value beside it',
    advice: 'Bind the value: write $1 in the text and pass the value beside it.',
  },
  list: {
    control: '11',
    title: 'Bind each of these lists as one array, for example id = ANY($1)',
    advice: 'Bind the list as one array, for example id = ANY($1).',
  },
  name: {
    control: '10',
    title: 'A name or a sort direction cannot be bound: take it from a fixed list in the code',
    advice: 'A name or a sort direction cannot be bound: take it from a fixed list in the code.',
  },
  statement: {
    control: '06',
    title: 'Run fixed statements here, and take parts that cannot be bound from a fixed list in the code',
    advice: 'Run a fixed statement here, and take a part that cannot be bound from a fixed list in the code.',
  },
  function: {
    control: '16',
    title: "Change the database function: quote names with format('%I') and pass values with EXECUTE ... USING",
    advice: "Change the database function: quote names with format('%I') and pass values with EXECUTE ... USING.",
  },
});
const ACTION_OF_PLACE = new Map([
  ['a value between quotes', 'bind'],
  ['a LIKE pattern between quotes', 'bind'],
  ['an interval between quotes', 'bind'],
  ['a condition', 'bind'],
  ['a VALUES list', 'bind'],
  ['a SET list', 'bind'],
  ['LIMIT', 'bind'],
  ['OFFSET', 'bind'],
  ['an IN list', 'list'],
  ['ORDER BY', 'name'],
  ['GROUP BY', 'name'],
  ['a select list', 'name'],
  ['a table or schema name', 'name'],
  ['a quoted name', 'name'],
]);

const actionOf = (site) => (site.place.startsWith('an argument of ') ? 'function' : ACTION_OF_PLACE.get(site.place) ?? 'statement');

// The rules that looked at one call at a time. Where the list has read the text of the call, they would repeat
// its places or warn about text that it has followed to a constant. Everywhere else they stay.
const REPLACED = new Set([
  'The SQL text of this query is not fixed, and the tool cannot tell which database client runs it. Check where every part of the text comes from.',
  'The SQL text of this query is not fixed, and this file also escapes quotes by hand. Find the original value before you bind it.',
  'The SQL text of this query is not fixed, and apply cannot edit this form. Check where every part of the text comes from; bind values and choose names from a fixed list.',
  'Raw or unsafe SQL boundary call detected; verify static structure and separate bound values.',
  'Dynamic SQL identifier builder detected; map user input to an explicit allowlist and confirm patched ORM version (CVE-2026-39356 class).',
  'Raw SQL text is built from template expressions or string concatenation without a bindings argument; pass values through bindings (Knex ? for values, ?? for identifiers) instead of splicing them into the SQL text.',
  'Raw SQL text is assembled from template expressions or string concatenation next to a bindings argument; confirm that only fixed SQL fragments or generated ? placeholders are concatenated.',
  'pg-promise query text is built from template expressions or string concatenation without a values argument; use $1 or named formatting placeholders with a values argument instead.',
  'pg-promise query text is built from template expressions or string concatenation next to a values argument; JavaScript splices that text in before pg-promise formats the query, so the values argument does not escape it; move every dynamic part into $1 or named formatting placeholders, with the :name filter for identifiers.',
]);

// The list says for each place whether a value was escaped on the way, so the escaping itself needs no warning.
const ESCAPING = 'Client-side SQL escaping helper detected; prefer server-side parameter binding and verify UTF-8 encoding safety (CVE-2025-1094 class).';

const LEVELS = ['first', 'check', 'low'];

// The list as a part of the JSON report, and what it speaks for. covers(file): the file was read to the end, or
// left out as a test, which the report says. replaces(message, file, line): a finding of the rules above is not
// needed, because the list has read that call.
function buildSqlSites(files, options) {
  const { sites, stats, problems, wasRead } = listSqlSites(files, options);
  const open = new Set(problems.map((p) => p.file));
  const tests = new Set(stats.testFiles);
  const covers = (file) => stats.finished && !open.has(file);
  const sqlSites = {
    schema: SCHEMA,
    statement: 'A reading aid: a place in the list is no proof of a hole, and a place that is missing is no proof of safety.',
    complete: stats.complete,
    // false: the analysis used up its steps, so that any file can have places that are not in the list.
    finished: stats.finished,
    files: { source: stats.sourceFiles, analysed: stats.analysedFiles, leftOutAsTests: stats.testFiles, notAnalysed: problems },
    calls: { found: stats.calls, withFixedText: stats.fixedCalls },
    counts: Object.fromEntries(LEVELS.map((level) => [level, sites.filter((s) => s.level === level).length])),
    sites: sites.map(({ file, line, endLine, level, certain, ...rest }) => {
      const site = { file, line, endLine, level, ...rest };
      return { ...site, control: ACTIONS[actionOf(site)].control, automaticEdit: false };
    }),
  };
  const replaces = (message, file, line) => covers(file) && (message === ESCAPING || (REPLACED.has(message) && (tests.has(file) || wasRead(file, line))));
  return { sqlSites, covers, replaces };
}

// An edit binds every value of the statement at its line. More places than values on that line belong to
// something else as well: then all of them stay in the list.
function markAutomaticEdits(sqlSites, candidates) {
  const byCall = new Map();
  for (const site of sqlSites.sites) {
    if (!site.runs) continue;
    const key = `${site.runs.file}:${site.runs.line}`;
    byCall.set(key, [...(byCall.get(key) ?? []), site]);
  }
  for (const c of candidates) {
    const at = byCall.get(`${c.file}:${c.line}`) ?? [];
    if (at.length <= c.values && at.every((site) => site.file === c.file)) for (const site of at) site.automaticEdit = true;
  }
}

const labelOf = (site, name) => name(site.value) + (site.source ? ` (${name(site.source)})` : '');

function warningText(site) {
  const label = labelOf(site, showHidden);
  const action = actionOf(site);
  const enters = action === 'function' ? `is ${site.place}, which puts it into SQL text` : `enters the SQL text (${site.place})`;
  return `${label} ${site.reason} and ${enters}. ${ACTIONS[action].advice}`;
}

// Places to look at first are warnings. Places to check are related lines of their control only.
function siteWarnings(sqlSites) {
  const out = [];
  sqlSites.sites.forEach((site, index) => {
    if (site.level === 'first' && !site.automaticEdit)
      out.push({ file: site.file, control: site.control, line: site.line, message: warningText(site), site: index });
  });
  return out;
}

// The call that runs the text, when it is not the place itself.
function callElsewhere({ file, line, endLine, runs }) {
  return runs && !(runs.file === file && runs.line >= line && runs.line <= endLine) ? `${runs.file}:${runs.line}` : null;
}

// What a reader has to know about a place besides the value and the point where it enters.
function siteDetails(site, name) {
  const details = [];
  if (site.level !== 'first' || site.origin !== 'request') details.push(site.reason + (site.through ? ` (through ${name(site.through)})` : ''));
  if (site.note) details.push(name(site.note, 240));
  return details;
}

// What the list knows about a place besides the text of its warning.
function placeNote(site) {
  const facts = [...(site.note ? [showHidden(site.note)] : []), ...(site.runs ? [`runs in ${showHidden(site.runs.file)}:${site.runs.line}`] : [])];
  return facts.length ? ` (${facts.join('; ')})` : '';
}

// One line of the text report. name() shortens a text and shows what a console would hide.
function siteLine(site, name, { usualCall = null } = {}) {
  const details = siteDetails(site, name);
  const call = callElsewhere(site);
  if (call && call !== usualCall) details.push(`runs in ${name(call)}`);
  return `${name(site.file)}:${site.line}  ${labelOf(site, name)} -> ${name(site.place)}${details.length ? '; ' + details.join('; ') : ''}`;
}

const ORDER = ['bind', 'list', 'name', 'statement', 'function'];

// Many packages send every statement through one helper. Its call is named once above the lines.
function usualCallOf(sites) {
  const counts = new Map();
  for (const site of sites) {
    const call = callElsewhere(site);
    if (call) counts.set(call, (counts.get(call) ?? 0) + 1);
  }
  const [call, count] = [...counts].sort((a, b) => b[1] - a[1])[0] ?? [null, 0];
  return count > 2 && count > sites.length / 2 ? call : null;
}

// The lines of the text report: places to look at first, by what to do, and then the places to check.
function siteGroups(sqlSites, name) {
  const open = sqlSites.sites.filter((s) => !s.automaticEdit);
  const usualCall = usualCallOf(open.filter((s) => s.level !== 'low'));
  const lines = (list) => list.map((s) => siteLine(s, name, { usualCall }));
  const first = open.filter((s) => s.level === 'first');
  return {
    usualCall,
    first: ORDER.map((action) => ({
      title: `[${ACTIONS[action].control}] ${ACTIONS[action].title}`,
      lines: lines(first.filter((s) => actionOf(s) === action)),
    })).filter((g) => g.lines.length),
    check: lines(open.filter((s) => s.level === 'check')),
  };
}

module.exports = { ESCAPING, REPLACED, buildSqlSites, labelOf, markAutomaticEdits, placeNote, siteGroups, siteLine, siteWarnings };
