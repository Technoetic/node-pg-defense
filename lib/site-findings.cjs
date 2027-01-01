'use strict';

// Turns the list of places where SQL text is built (lib/sql-sites.cjs) into what the reports need: the
// control a place belongs to, what to do there, the warnings, and one line to read for each place.

const { CALL_SHAPE_MESSAGES, MSG_ESCAPING } = require('./js-scan.cjs');
const { UNFIXED_TEXT } = require('./refactor.cjs');
const { InternalErrors, REPORT, SQL_LIST } = require('./internal-errors.cjs');
const { listSqlSites, withoutList } = require('./sql-sites.cjs');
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
  // Names and operators cannot be bound: WHERE $1 = $2 would compare two values.
  ['a column name', 'name'],
  ['a column name in a condition', 'name'],
  ['a column name in a SET list', 'name'],
  ['an operator in a condition', 'name'],
  ['a whole condition', 'statement'],
]);

const actionOf = ({ place }) => (place.startsWith('an argument of ') ? 'function' : ACTION_OF_PLACE.get(place) ?? 'statement');

// The rules that looked at one call at a time. Where the list has read the text of the call, they would repeat
// its places or warn about text that it has followed to a constant. Everywhere else they stay. The list says for
// each place whether a value was escaped on the way, so a file that it has read needs no warning about escaping.
const REPLACED = new Set([...Object.values(UNFIXED_TEXT), ...CALL_SHAPE_MESSAGES]);

const standsIn = (message) => message === MSG_ESCAPING || REPLACED.has(message);

// The notice about a JSX file whose SQL text was followed.
const LIST_ONLY = 'Only the list of SQL places could read this file. The other rules need a review by hand.';

const LEVELS = ['first', 'check', 'low'];
const countLevels = (sites) => Object.fromEntries(LEVELS.map((level) => [level, sites.filter((s) => s.level === level).length]));
// raisedFrom: a place that an internal error elsewhere put among those to check stands behind the others.
const inOrder = (a, b) => LEVELS.indexOf(a.level) - LEVELS.indexOf(b.level) || Number(Boolean(a.raisedFrom)) - Number(Boolean(b.raisedFrom)) || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line);

// What was seen to enter the text of a call that apply edits: the places, or none, and whether the list is complete.
// Without an entry here nothing is known about the call. The report has no field for it, only a line to read.
const ENTERS = new WeakMap(); // entry of candidates -> { places, complete }

// An entry of the list as the report has it.
function siteOf({ file, line, endLine, level, certain, ...rest }, automaticEdit = false) {
  const site = { file, line, endLine, level, ...rest };
  return { ...site, control: ACTIONS[actionOf(site)].control, automaticEdit };
}

// The statements that pick a row by an id from the request and leave out the column of the customer. They come from the
// same analysis (lib/sites/row-scope.cjs), but the text of the statement is in order, so they have a list of their own.
const ROW_SCOPE_CONTROL = '20';
function rowScopeOf(rows, finished) {
  return {
    schema: 'node-pg-defense/row-scope/v1',
    statement: 'Places to check and no warnings: a check that the analysis did not see can keep strangers out. A statement that is missing is no proof of safety.',
    // false: the analysis used up its steps or met an internal error, so that any file can have places that are not in
    // the list.
    finished,
    places: rows.map((row) => ({ ...row, control: ROW_SCOPE_CONTROL })),
  };
}

const ROW_VERBS = { select: 'reads', update: 'changes', delete: 'deletes', insert: 'copies' };

// One line of the text report. name() shortens a text and shows what a console would hide.
function rowLine({ file, line, verb, table, column, through, value, example }, name) {
  const where = through ? `, and ${name(column)} of ${name(through)} is not asked for` : ` without ${name(column)}`;
  return `${name(file)}:${line}  ${ROW_VERBS[verb]} ${name(table)} by ${name(value)}${where}${example ? `; ${name(example.file)}:${example.line} names it` : ''}`;
}

// The list as a part of the JSON report, and what it speaks for. reads(file): the list was made from this file as well,
// whatever an error kept it from seeing in others. covers(file): the file was read to the end, or
// left out because it is a test, which the report says, or holds no SQL text. replaces(message, file, line): a
// finding of the rules above is not needed, because the list has read that call.
function buildSqlSites(files, options = {}) {
  const errors = options.errors ?? new InternalErrors();
  const listed = listSqlSites(files, { ...options, errors });
  try {
    return partOfReport(listed, errors);
  } catch (error) {
    errors.add(error, null, SQL_LIST);
    return partOfReport(withoutList(files, errors), errors);
  }
}

function partOfReport({ sites, rows, stats, problems, wasRead, wasAnalysed, wasReadAt, within, withinEach }, errors) {
  const open = new Set(problems.map((p) => p.file));
  const tests = new Set(stats.testFiles);
  const covers = (file) => stats.finished && !open.has(file);
  const reads = (file) => !stats.usedUpSteps && !open.has(file);
  const sqlSites = {
    schema: SCHEMA,
    statement: 'A reading aid: a place in the list is no proof of a hole, and a place that is missing is no proof of safety.',
    complete: stats.complete,
    // false: the analysis used up its steps or met an internal error, so that any file can have places that are not in
    // the list.
    finished: stats.finished,
    ...(stats.isBroken && stats.usedUpSteps ? { usedUpSteps: true } : {}), // both happened
    files: { source: stats.sourceFiles, analysed: stats.analysedFiles, leftOutAsTests: stats.testFiles, notAnalysed: problems },
    calls: { found: stats.calls, withFixedText: stats.fixedCalls },
    counts: countLevels(sites),
    sites: sites.map((site) => siteOf(site)),
  };
  // A call of a helper function is no database call for the list, but a place on its line says the same thing.
  const listed = new Set(sites.filter((site) => site.runs).map((site) => `${site.file}:${site.line}`));
  const read = (file, line) => wasRead(file, line) || listed.has(`${file}:${line}`);
  const replaces = (message, file, line) => covers(file) && (message === MSG_ESCAPING ? tests.has(file) || wasAnalysed(file) : REPLACED.has(message) && (tests.has(file) || read(file, line)));

  // edits: an entry of candidates -> where its call ends in the file. An edit binds every value that enters the text
  // of its call. A value that enters the text of another call as well stays in the list for that one, as an entry of
  // its own.
  function markAutomaticEdits(edits) {
    const edited = new Map([...edits].map(([candidate, end]) => [`${candidate.file}:${end}`, candidate]));
    const enters = new Map([...edited.keys()].filter((call) => wasReadAt(call)).map((call) => [call, []]));
    const binds = (call, place) => edited.has(call) && actionOf({ place }) === 'bind';
    const before = errors.list.length;
    const split = (site) => {
      const alone = withinEach(site, edited);
      for (const [call, place] of alone) if (place) enters.set(call, enters.get(call) ?? []).get(call).push(place);
      const bound = alone.length ? within(site, binds) : null;
      const other = bound ? within(site, (call, place) => !binds(call, place)) : site;
      return [...(bound ? [siteOf(bound, true)] : []), ...(other ? [siteOf(other)] : [])];
    };
    // A place that cannot be divided stays in the list as it is, and then nothing is said about the values of an edit.
    sqlSites.sites = sites.flatMap((site) => errors.attempt(site.file, 'automatic_edit', () => split(site), [siteOf(site)])).sort(inOrder);
    const complete = stats.complete && errors.list.length === before;
    for (const [call, places] of enters) ENTERS.set(edited.get(call), { places: places.sort(inOrder), complete });
    sqlSites.counts = countLevels(sqlSites.sites);
  }
  return { sqlSites, rowScope: rowScopeOf(rows, stats.finished), covers, reads, replaces, followed: wasAnalysed, markAutomaticEdits };
}

const labelOf = (site, name) => name(site.value) + (site.source ? ` (${name(site.source)})` : '');

function warningText(site) {
  const label = labelOf(site, showHidden);
  const action = actionOf(site);
  const enters = action === 'function' ? `is ${site.place}, which puts it into SQL text` : `enters the SQL text (${site.place})`;
  return `${label} ${site.reason} and ${enters}. ${ACTIONS[action].advice}`;
}

// Places to look at first are warnings. Places to check are related lines of their control only. An error in the text of
// one costs the text and not the warning.
const WITHOUT_TEXT = 'A value from outside enters the SQL text here. An internal error of this tool kept it from saying more, so read the code.';
function siteWarnings(sqlSites, errors = null) {
  const out = [];
  sqlSites.sites.forEach((site, index) => {
    if (site.level !== 'first' || site.automaticEdit) return;
    const message = errors ? errors.attempt(site.file, REPORT, () => warningText(site), WITHOUT_TEXT) : warningText(site);
    out.push({ file: site.file, control: site.control, line: site.line, message, site: index });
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

// The values that an edit binds. It is offered for harmless ones as well, and then the line says why they are. A
// text without a value from outside has no level: a caller that was not found can pass one. A file that was not read
// can do that as well, so the line only names the values when the list is not complete.
function editLine(candidate, name) {
  const { places, complete } = ENTERS.get(candidate) ?? { places: [] };
  const values = [...new Set(places.map((place) => labelOf(place, name)))].join(', ');
  if (!complete || places.some((place) => place.level !== 'low')) return values;
  if (!places.length) return 'no value from outside was seen here';
  const reasons = new Set(places.flatMap((place) => siteDetails(place, name)));
  return `${values}; low: ${[...reasons].join('; ')}`;
}

// What stands behind the text of a warning.
function noteOf({ site, candidate }, sites) {
  if (site !== undefined) return placeNote(sites[site]);
  const line = candidate ? editLine(candidate, showHidden) : '';
  return line && ` (${line})`;
}

const NO_CALL = 'the call that runs this text was not found'; // the list says it in a note if there is no other one

// One line of the text report. name() shortens a text and shows what a console would hide. usualCall stands above
// the lines, and a line that says nothing about its call means that one.
function siteLine(site, name, { usualCall = null } = {}) {
  const details = siteDetails(site, name);
  const call = callElsewhere(site);
  if (call && call !== usualCall) details.push(`runs in ${name(call)}`);
  if (usualCall && !call && !details.includes(NO_CALL)) details.push(site.runs ? 'runs here' : NO_CALL);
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

module.exports = { ACTIONS, LIST_ONLY, REPLACED, buildSqlSites, editLine, noteOf, placeNote, rowLine, siteGroups, siteLine, siteWarnings, standsIn };
