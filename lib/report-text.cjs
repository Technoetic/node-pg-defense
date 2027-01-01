'use strict';

// The report a person or an agent reads first. It states what the run read and what it did not look at,
// and it never derives safety from an empty list: the scanner cannot know what it missed.
// The JSON report keeps every detail; this file only selects, orders and shortens.

const path = require('node:path');
const { isPostQuantum, controlTitle } = require('./controls.cjs');
const { NOT_READ_REASONS } = require('./workspace.cjs');
const { fileLimitation } = require('./report-coverage.cjs');
const { LIST_ONLY, editLine, noteOf, rowLine, siteGroups, siteLine } = require('./site-findings.cjs');
const { OUTPUT, PACKAGES, REPORT, STEPS, arePackagesHidden, filesOf, isListBroken } = require('./internal-errors.cjs');
const { isTestFile } = require('./test-file.cjs');
const { showHidden: visible } = require('./unicode.cjs');
const { CANDIDATE_MESSAGE, candidateWarnings, kindOf, titleOf, versionNotKnown } = require('./warning-kind.cjs');

const DEFAULT_REPORT_BYTES = 10_000;
// The places that apply edited come before the warnings and are listed in full up to this size, or up to
// the room that the other lines leave. A few places are named in any case.
const EDIT_LIST_BYTES = 6_500;
const LEAST_EDIT_LIST_BYTES = 800;
// The list of SQL-building places leaves this much room for the other warnings.
const SQL_LIST_BYTES = 6_000;
const STATEMENT =
  'A warning asks for a review; it is not proof of a hole. A short or empty list does not show that the app is safe: the rules know only some patterns and saw only the files that were read.';
const CANDIDATE_ADVICE =
  CANDIDATE_MESSAGE +
  " Check first that the value was not already quote-doubled before this line; if it was, a search for O'Brien would find nothing after the edit.";
const EDITED_ADVICE =
  "Check at each place that the value was not already quote-doubled before this line; if it was, a search for O'Brien now finds nothing.";
// Why a place is "low". A setting stands there as well, and nobody checked it.
const LOW = 'not from outside, or checked, converted or quoted on the way';

// Reading order. A control belongs to the first section that lists it. Post-quantum controls are folded,
// except for the mistakes in ordinary encryption that they find (lib/warning-kind.cjs).
const SQL_LIST = 'SQL text built from other values';
const ROW_LIST = 'Rows picked by an id from the request, without the customer they belong to';
const ENCRYPTION = 'Encryption and transport';
const POST_QUANTUM = 'Post-quantum cryptography';
const SECTIONS = [
  { name: 'SQL text and input', ids: ['01', '02', '04', '05', '06', '10', '16', '09', '11', '12', '13', '14', '15', '07', '08'] },
  { name: 'Credentials and connection', ids: ['35', '36', '37', '03', '38'] },
  { name: ENCRYPTION, ids: [] },
  { name: 'Roles and server functions', ids: ['31', '32', '33', '34', '17', '18', '19', '20', '21', '70', '71'] },
  { name: 'Versions', ids: ['30'] },
  { name: 'Source text and operations', ids: ['23', '27', '28', '29', '22', '24', '25', '26'] },
];

// The list of SQL-building places has a section of its own, and so have the places that apply can edit.
const inSqlList = (finding) => finding.site !== undefined || finding.message === CANDIDATE_MESSAGE;

function sectionOf(finding) {
  if (inSqlList(finding)) return SQL_LIST;
  if (isPostQuantum(finding.control)) return kindOf(finding) === 'post_quantum' ? POST_QUANTUM : ENCRYPTION;
  return SECTIONS.find((s) => s.ids.includes(finding.control)).name;
}

const bytes = (text) => Buffer.byteLength(text, 'utf8');
const plural = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;

// Names in the default report. The middle of a very long name is left out, because the report has to stay
// below its limit whatever the project calls its files. --all and --json give all of it.
function shortName(value, maxBytes = 120) {
  const text = visible(value);
  if (bytes(text) <= maxBytes) return text;
  const chars = Array.from(text);
  let head = '';
  let tail = '';
  for (let i = 0, j = chars.length - 1; i < j; i++, j--) {
    if (bytes(head + chars[i] + tail + chars[j]) > maxBytes - 3) break;
    head += chars[i];
    tail = chars[j] + tail;
  }
  return `${head}...${tail}`;
}

// Up to three names, so that the reader knows where to look; ', ...' says that there are more.
function someNames(names) {
  const shown = names.slice(0, 3).map((name) => shortName(name, 80));
  return `(${shown.join(', ')}${names.length > shown.length ? ', ...' : ''})`;
}

// A warning in a test file is real, but it is rarely the one to look at first.
const inTests = (finding) => isTestFile(finding.file);

function countBy(list, key) {
  const out = Object.create(null);
  for (const item of list) {
    const k = key(item);
    out[k] = (out[k] || 0) + 1;
  }
  return out;
}

// The short facts of a run. Every number here is a count of something that happened. A place that apply
// can edit is a warning until apply has edited it.
function buildOverview({ files, skipped, notRead, parseFailedPaths, findings, candidates, applied, heldBack = 0, sqlSites, postgresqlConfirmed, rulesNotUsed, historyNotUsed, internalErrors = [] }) {
  const editable = applied ? [] : candidateWarnings(candidates);
  const all = [...editable, ...findings];
  const warnings = all.filter((f) => kindOf(f) === 'warning');
  let javascript = 0;
  let typescript = 0;
  let sql = 0;
  let other = 0;
  let lockfilesNotChecked = 0;
  for (const { path: file } of files) {
    const limit = fileLimitation(file);
    if (limit === 'typescript_token_fallback_only') typescript++;
    else if (/\.[cm]?jsx?$/i.test(file)) javascript++;
    else if (/\.(?:sql|prisma)$/i.test(file)) sql++;
    else other++;
    if (limit === 'unchecked_pnpm_or_yarn_lockfile') lockfilesNotChecked++;
  }
  const notParsed = parseFailedPaths.size;
  const doesNotFollow = ['code_of_installed_packages', 'other_packages_of_the_repository'];
  if (sqlSites.files.leftOutAsTests.length) doesNotFollow.push('sql_text_in_test_files');
  if (internalErrors.length) doesNotFollow.push('code_behind_an_internal_error');
  if (!sqlSites.complete) doesNotFollow.push('sql_text_beyond_the_limits_of_the_analysis');
  if (typescript) doesNotFollow.push('typescript_syntax_outside_the_sql_list');
  if (notParsed) doesNotFollow.push('javascript_that_could_not_be_parsed');
  if (lockfilesNotChecked) doesNotFollow.push('versions_in_pnpm_or_yarn_lockfiles');
  return {
    schema: 'node-pg-defense/overview/v1',
    statement: STATEMENT,
    postgresqlConfirmed,
    filesRead: files.length,
    filesReadByKind: { javascript, typescript, sql, other },
    filesNotParsed: notParsed,
    filesSkipped: skipped.length,
    notRead: { total: notRead.length, byReason: countBy(notRead, (n) => n.reason) },
    ...(rulesNotUsed ? { gitIgnoreRulesNotUsed: rulesNotUsed } : {}),
    ...(historyNotUsed ? { historyNotUsed } : {}),
    doesNotFollow,
    warnings: {
      total: warnings.length,
      withAutomaticEdit: editable.length,
      inTestFiles: warnings.filter(inTests).length,
      byControl: countBy(warnings, (f) => f.control),
      postQuantum: all.filter((f) => kindOf(f) === 'post_quantum').length,
    },
    notices: all.filter((f) => kindOf(f) === 'notice').length,
    automaticEdits: { proposed: candidates.length, applied: applied ? candidates.length : 0, ...(heldBack ? { heldBack } : {}) },
  };
}

function shorten(message, limit) {
  const text = visible(message);
  if (text.length <= limit) return text;
  // Prefer a whole sentence; a cut in the middle of a version number would mislead.
  const end = text.lastIndexOf('. ', limit);
  return end > limit / 2 ? text.slice(0, end + 1) + ' (...)' : text.slice(0, text.lastIndexOf(' ', limit)) + ' (...)';
}

function groupFindings(findings) {
  const groups = new Map();
  for (const f of findings) {
    const key = JSON.stringify([f.control, f.message]);
    if (!groups.has(key)) groups.set(key, { control: f.control, title: titleOf(f), message: f.message, places: [], tests: [] });
    groups.get(key)[inTests(f) ? 'tests' : 'places'].push(`${shortName(f.file)}:${f.line}`);
  }
  return [...groups.values()].map(({ tests, places, ...group }) => ({
    ...group,
    places: [...places, ...tests],
    firstTest: places.length,
  }));
}

// Places that apply can edit come first: these are the surest warnings. A version that could not be read
// comes after the known holes.
function sortGroups(groups, ids) {
  const order = (g) => (g.message === CANDIDATE_MESSAGE ? -1 : ids.length ? ids.indexOf(g.control) : Number(g.control));
  const unknown = (g) => Number(versionNotKnown(g));
  return groups.sort((a, b) => order(a) - order(b) || unknown(a) - unknown(b) || b.firstTest - a.firstTest || b.places.length - a.places.length);
}

function groupLines(group, places) {
  const shown = group.places.slice(0, places);
  const rest = group.places.length - shown.length;
  const lines = ['    ' + shorten(group.message === CANDIDATE_MESSAGE ? CANDIDATE_ADVICE : group.message, 300)];
  let line = '      ';
  for (const [i, place] of shown.entries()) {
    const piece = (i ? ', ' : '') + place;
    if (line.length + piece.length > 160 && line.trim()) {
      lines.push(line + ',');
      line = '      ' + place;
    } else line += piece;
  }
  if (rest) {
    const restTests = group.places.length - Math.max(places, group.firstTest);
    const where = restTests === rest ? ', all in test files' : ` (${restTests} in test files)`;
    line += ` and ${rest} more${restTests > 0 ? where : ''}`;
  }
  lines.push(line);
  return lines;
}

const SKIPPED_TEXT = {
  symlink: ['link', 'links'],
  missing: ['file that Git lists but is not on disk', 'files that Git lists but are not on disk'],
  not_regular_file: ['special file', 'special files'],
  oversized: ['file larger than 4 MiB', 'files larger than 4 MiB'],
  binary: ['binary file', 'binary files'],
  invalid_utf8: ['file that is not UTF-8', 'files that are not UTF-8'],
  unreadable: ['file that cannot be opened', 'files that cannot be opened'],
  unreadable_folder: ['folder that cannot be opened', 'folders that cannot be opened'],
  internal_error: ['file with an internal error', 'files with an internal error'],
};
const NOT_READ_TEXT = {
  nested_package: ['nested package', 'nested packages'],
  submodule: ['Git submodule', 'Git submodules'],
  nested_repository: ['nested repository', 'nested repositories'],
  dot_folder: ['dot folder', 'dot folders'],
  build_folder: ['build or vendor folder', 'build or vendor folders'],
  dot_file: ['dot file', 'dot files'],
  linked: ['link', 'links'],
  minified: ['minified file', 'minified files'],
  type_declaration: ['type declaration file', 'type declaration files'],
  unsafe_name: ['unsafe name', 'unsafe names'],
};

const NOT_ANALYSED_TEXT = {
  not_parsed: ['file with a syntax error', 'files with syntax errors'],
  too_large: ['file larger than 1 MiB', 'files larger than 1 MiB'],
  beyond_total_size: ['file beyond the 24 MiB of source that the SQL analysis reads', 'files beyond the 24 MiB of source that the SQL analysis reads'],
  too_deep: ['file with very deep nesting', 'files with very deep nesting'],
  internal_error: ['file with an internal error', 'files with an internal error'],
  stopped_at_limit: ['file at the time or step limit', 'files at the time or step limit'],
};

function namedByReason(list, reasonOf, nameOf, texts) {
  const names = new Map();
  for (const item of list) {
    const reason = reasonOf(item);
    if (!names.has(reason)) names.set(reason, []);
    names.get(reason).push(nameOf(item));
  }
  return [...names].map(([reason, of]) => {
    const what = plural(of.length, ...(texts[reason] || [reason.replace(/_/g, ' ')]));
    return reason === 'type_declaration' || reason === 'minified' ? what : `${what} ${someNames(of)}`;
  });
}

// Why the list of files does not follow Git's ignore rules although there is a repository, or null.
function ignoreRulesNote({ gitIgnoreRulesNotUsed: reason }) {
  if (!reason) return null;
  const why =
    reason === 'bare_repository'
      ? 'this folder, or one above it, is itself a bare Git repository, and Git is not started there'
      : reason === 'internal_error'
        ? 'an internal error of this tool kept it from asking Git'
        : 'an object that they need is missing in this repository, and Git is not allowed to fetch it here';
  return `Git's ignore rules were not used, so ignored files are read as well: ${why}.`;
}

const HISTORY_REASONS = {
  tracked_by_git: 'Git tracks it',
  made_elsewhere: 'it was made in another folder',
  origin_unknown: 'nothing shows that it was made in this folder',
};

// One line about a change history that apply and restore leave alone, or null.
function historyNote({ historyNotUsed: history }) {
  if (!history) return null;
  const { changeSets } = history;
  if (!changeSets.length)
    return 'Git tracks the folder .node-pg-defense/. apply and restore use only change sets that they wrote here themselves and that Git does not track.';
  const named = changeSets.slice(0, 3).map(({ id, reason }) => `${id} (${HISTORY_REASONS[reason]})`);
  if (changeSets.length > 3) named.push(`${changeSets.length - 3} more`);
  return `Change sets in .node-pg-defense/ that apply and restore leave alone: ${named.join(', ')}.`;
}

// Where it failed when no file is named.
const WHILE = {
  [PACKAGES]: 'while it looked up the packages and the folders above this one',
  [REPORT]: 'while it put the report together',
  [OUTPUT]: 'while it wrote the report',
};
const ISSUES = 'https://github.com/Technoetic/node-pg-defense/issues';

// What an error of this tool kept from the reader, and what its maintainers need to know about it.
function internalErrorLines(errors, command = 'check') {
  const files = filesOf(errors);
  const parts = [...new Set(errors.map((e) => e.part).filter(Boolean))];
  const where = files.length ? `in ${plural(files.length, 'file')} ${someNames(files)}, which ${files.length === 1 ? 'was' : 'were'} not analysed to the end` : (WHILE[errors[0].step] ?? 'in a step that covers all files');
  // What comes after the rules costs a part of the report, but no warning.
  const missing = errors.every((e) => e.step === REPORT || e.step === OUTPUT) ? 'the warnings are all listed, but something else is missing.' : 'warnings can be missing.';
  let effect = `This report is not complete: ${missing} With any option that starts with --fail-on- the exit code is 3.`;
  if (command === 'apply')
    effect = errors.some((e) => e.step === OUTPUT)
      ? 'The edits below were made before that.'
      : 'Nothing was changed, because apply could not show everything that the edits have to be checked against.';
  const lines = [`INTERNAL ERROR: this tool failed ${where}. ${effect}`];
  if (command === 'check' && parts.length) lines.push(`Parts of --json that are missing or not complete: ${parts.join(', ')}.`);
  if (command === 'check' && isListBroken(errors))
    lines.push('Values are followed from file to file, so places where SQL text is built can be missing in the other files as well. A place that looked harmless is listed as one to check.');
  const { error, at, step } = errors[0];
  lines.push(`Please report this line, which holds no code of the app, at ${ISSUES}: ${require('../package.json').version}, Node.js ${process.version}, ${error} at ${at.join(' < ') || 'an unknown place'} (${STEPS[step]})${errors.length > 1 ? `, and ${errors.length - 1} more under internalErrors in --json` : ''}.`);
  return lines;
}

function coverageLines(report) {
  const o = report.overview;
  const kinds = o.filesReadByKind;
  const parts = [];
  if (kinds.javascript) parts.push(`${kinds.javascript} JavaScript`);
  if (kinds.typescript) parts.push(`${kinds.typescript} TypeScript`);
  if (kinds.sql) parts.push(`${kinds.sql} SQL or Prisma`);
  if (kinds.other) parts.push(`${kinds.other} settings, manifests and lock files`);
  const lines = [`Read ${plural(o.filesRead, 'file')}: ${parts.join(', ')}.`];
  if (!o.postgresqlConfirmed && arePackagesHidden(report.internalErrors))
    lines.push('An internal error kept this tool from telling which packages this one uses, so nobody knows whether it uses PostgreSQL. The list of SQL places holds for any SQL database; the advice is for PostgreSQL.');
  else if (!o.postgresqlConfirmed)
    lines.push('package.json names no PostgreSQL driver, so nothing shows that this package uses PostgreSQL. The list of SQL places holds for any SQL database; the advice is for PostgreSQL.');
  if (ignoreRulesNote(o)) lines.push(ignoreRulesNote(o));
  const { files, finished, usedUpSteps } = report.sqlSites;
  const followed = [
    isListBroken(report.internalErrors) && !files.analysed ? 'SQL text was not followed.' : 'SQL text was followed through the functions and files of this package, but not into installed packages or other packages of the repository.',
  ];
  if (files.leftOutAsTests.length) followed.push(`${plural(files.leftOutAsTests.length, 'test file')} left out ${someNames(files.leftOutAsTests)}.`);
  lines.push(followed.join(' '));
  if (!finished && (usedUpSteps || !isListBroken(report.internalErrors))) lines.push('The SQL analysis used up its steps before it had followed every function, so places can be missing below. Check a smaller package.');
  if (files.notAnalysed.length)
    lines.push(`SQL text not followed to the end in: ${namedByReason(files.notAnalysed, (p) => p.reason, (p) => p.file, NOT_ANALYSED_TEXT).join('; ')}. Read them by hand.`);
  if (kinds.typescript) lines.push(`In ${plural(kinds.typescript, 'TypeScript file')} the rules outside the SQL list compare words only.`);
  if (o.filesNotParsed) {
    const failed = new Set(filesOf(report.internalErrors ?? []));
    const names = report.findings.filter((f) => kindOf(f) === 'notice' && f.message !== LIST_ONLY && fileLimitation(f.file) === null && !failed.has(f.file)).map((f) => f.file);
    const listOnly = report.findings.filter((f) => f.message === LIST_ONLY).length;
    if (listOnly) lines.push(`In ${plural(listOnly, 'JSX file')} the rules outside the SQL list could not read the code.`);
    if (o.filesNotParsed > listOnly) lines.push(`Not parsed: ${plural(o.filesNotParsed - listOnly, 'JavaScript file')} ${someNames([...new Set(names)])}. Review them by hand.`);
  }
  if (o.doesNotFollow.includes('versions_in_pnpm_or_yarn_lockfiles'))
    lines.push('Versions inside pnpm-lock.yaml or yarn.lock were not checked.');
  if (o.filesSkipped)
    lines.push(`Skipped: ${namedByReason(report.skipped, (s) => s.reasonCode || 'unreadable', (s) => s.file, SKIPPED_TEXT).join('; ')}.`);
  if (o.notRead.total)
    lines.push(`Not read: ${namedByReason(report.notRead, (n) => n.reason, (n) => n.path, NOT_READ_TEXT).join('; ')}.`);
  return lines;
}

// A path for a command that can be pasted as it is. Forward slashes work in cmd, PowerShell and Git Bash.
// Where a character would stay active between double quotes, a POSIX shell gets single quotes; cmd has no
// such form, so the reader gets a placeholder instead of a command that does something else. PowerShell
// takes the typographic quotes of a word processor for a double quote.
function quotedPath(target, platform = process.platform) {
  const text = platform === 'win32' ? target.replace(/\\/g, '/') : target;
  if (visible(text) !== text || bytes(text) > 300) return null;
  if (!/["$`%!\\\u201c-\u201e]/.test(text)) return `"${text}"`;
  return platform === 'win32' ? null : `'${text.replace(/'/g, "'\\''")}'`;
}

function commandLine(command, project, flags = '') {
  const script = quotedPath(path.resolve(__dirname, '../scripts/pg-defense.cjs')) ?? 'scripts/pg-defense.cjs';
  const folder = typeof project === 'string' ? quotedPath(path.resolve(project)) : null;
  return `node ${script} ${command} --project ${folder ?? '<package-directory>'} ${flags}`.trimEnd();
}

// The section about SQL text. Places to look at first are warnings, places to check are not.
function sqlList(report, { applied }) {
  const { sqlSites } = report;
  const { calls } = sqlSites;
  const low = sqlSites.sites.filter((s) => s.level === 'low' && !s.automaticEdit).length;
  const { usualCall, first, check } = siteGroups(sqlSites, shortName);
  const groups = [];
  if (!applied && report.candidates.length) {
    const inOrder = [...report.candidates].sort((a, b) => inTests(a) - inTests(b));
    groups.push({
      title: `[01] ${CANDIDATE_ADVICE}`,
      lines: inOrder.map((c) => `${shortName(c.file)}:${c.line}  ${shortName(editLine(c, shortName), 600)}`.trimEnd()),
    });
  }
  groups.push(...first);
  const total = groups.reduce((n, g) => n + g.lines.length, 0);
  const lines = [];
  if (!total && !check.length && !low && isListBroken(report.internalErrors)) {
    lines.push(`${SQL_LIST}: none found before the internal error, so read the code that runs SQL yourself.`);
  } else if (!total && !check.length && !low) {
    const found = applied && report.candidates.length ? 'no other place found besides the edited ones.' : 'none found.';
    lines.push(`${SQL_LIST}: ${found} ${calls.found ? `${plural(calls.found, 'database call')} read.` : 'No database call was recognised either, so read the code that runs SQL yourself.'}`);
  } else {
    const parts = [total ? `${total} to look at first` : 'nothing to look at first'];
    if (check.length) parts.push(`${check.length} to check`);
    if (low) parts.push(`${low} ${LOW} (--all lists them)`);
    lines.push(`${SQL_LIST}: ${parts.join(', ')}`);
  }
  const usual = usualCall ? ` The text runs in ${shortName(usualCall)} unless a line names another call.` : '';
  if (first.length) {
    first[0].before =
      '  A value from a request, or one read back from the database, enters the SQL text here, and no check was seen that keeps it from changing the statement.' + usual;
  }
  return {
    lines,
    total,
    groups: groups.map((g) => ({ ...g, shown: 0 })),
    check: {
      title: 'To check, not counted as warnings: the analysis could not tell where the value comes from, whether its check is enough, or what runs the text.',
      before: usual && !first.length ? ` ${usual}` : '',
      lines: check,
      shown: 0,
    },
  };
}

// Rows that anyone with another id could reach. Nothing is said when there are none: that would sound like a promise.
function rowList({ rowScope: { places } }) {
  return {
    title: '[20] Add the column to the condition, or see that an earlier check ties this id to the customer of the signed-in user',
    before: `\n${ROW_LIST}: ${places.length} to check, not counted as warnings`,
    lines: [...places].sort((a, b) => inTests(a) - inTests(b)).map((place) => rowLine(place, shortName)),
    shown: 0,
  };
}

function formatFull(report, { postQuantum }) {
  const lines = [];
  const findings = [
    ...(report.command === 'apply' ? [] : candidateWarnings(report.candidates)),
    ...report.findings.filter((f) => kindOf(f) === 'warning' || (postQuantum && kindOf(f) === 'post_quantum')),
  ];
  const { sites } = report.sqlSites;
  for (const f of findings) {
    const text = f.message === CANDIDATE_MESSAGE ? CANDIDATE_ADVICE : f.message;
    lines.push(`warning ${visible(f.file)}:${f.line} [${f.control}] ${visible(text)}${noteOf(f, sites)}`);
  }
  for (const s of sites) if (s.level !== 'first' && !s.automaticEdit) lines.push(`${s.level === 'check' ? 'to check' : 'low'} ${siteLine(s, visible)} [${s.control}]`);
  for (const p of report.rowScope.places) lines.push(`to check ${rowLine(p, visible)} [${p.control}]`);
  // One line for the files that the SQL analysis does not read at all; the other notices name their file.
  const unread = report.findings.filter((f) => kindOf(f) === 'notice' && fileLimitation(f.file) !== null);
  if (unread.length) lines.push(`notice ${plural(unread.length, 'TypeScript file')}: SQL text was not analysed`);
  for (const f of report.findings)
    if (kindOf(f) === 'notice' && fileLimitation(f.file) === null) lines.push(`notice ${visible(f.file)}:${f.line} ${visible(f.message)}`);
  for (const s of report.skipped) lines.push(`skipped ${visible(s.file)} [${s.reasonCode || 'unreadable'}] ${s.reason}`);
  for (const n of report.notRead) lines.push(`not read ${visible(n.path)} [${n.reason}] ${NOT_READ_REASONS[n.reason] || ''}`.trimEnd());
  lines.push('', 'Checklist (status and first related line; a line is a place to look, not a warning):');
  const withWarning = new Set(findings.map((f) => f.control));
  for (const c of report.controls) {
    if (!postQuantum && isPostQuantum(c.id) && !withWarning.has(c.id)) continue;
    const first = c.evidence[0];
    lines.push(`  ${c.id}  ${c.status}  ${controlTitle(c.id)}${first ? `  ${visible(first.file)}:${first.line}` : ''}`);
  }
  if (postQuantum && report.hndlInventory) {
    for (const item of report.hndlInventory.items)
      lines.push(`long-term data ${visible(item.file)} [${item.category}] ${item.pqProtected ? 'post-quantum wrapping seen' : 'no post-quantum wrapping seen'}`);
  }
  return lines;
}

// What apply changed. The reader has to look at every place, so the list is only cut when it would fill the
// report, and then the text says where the rest is.
function editedLines(report, { all, project, room }) {
  const edited = report.candidates;
  if (!report.transaction || !edited.length)
    return ['Edited nothing. apply edits one form only: a simple SELECT in JavaScript that runs on a pg Pool or Client made in the same file with plain option values.'];
  const byFile = new Map();
  for (const c of edited) byFile.set(c.file, [...(byFile.get(c.file) || []), c.line]);
  const lines = [`Edited ${plural(edited.length, 'place')}: the value was written into the SQL text and is now bound. ${EDITED_ADVICE}`];
  const rest = (n) => `  and ${n} more. git diff shows every edit.`;
  const undo = `Change set ${report.transaction}. Undo all of it: ${commandLine('restore', project)}`;
  const left = room - bytes([...lines, rest(edited.length), undo].join('\n')) - 1;
  const limit = all ? Infinity : Math.max(LEAST_EDIT_LIST_BYTES, Math.min(EDIT_LIST_BYTES, left));
  let used = 0;
  let listed = 0;
  for (const [file, at] of byFile) {
    const line = `  ${all ? visible(file) : shortName(file)}:${at.join(', ')}`;
    used += bytes(line) + 1;
    if (used > limit) break;
    lines.push(line);
    listed += at.length;
  }
  if (listed < edited.length) lines.push(rest(edited.length - listed));
  lines.push(undo);
  return lines;
}

// check and apply. The default stays below maxBytes for an app of any size; --all has no limit.
function formatReport(report, { all = false, postQuantum = false, project = null, maxBytes = DEFAULT_REPORT_BYTES } = {}) {
  const applied = report.command === 'apply';
  const { total, withAutomaticEdit, inTestFiles } = report.overview.warnings;
  const opening = [
    `node-pg-defense ${report.scanFingerprint.rulesetVersion} ${report.command} | ${report.overview.postgresqlConfirmed ? report.stack : 'PostgreSQL not confirmed'}`,
    ...(report.internalErrors ? [...internalErrorLines(report.internalErrors), ''] : []),
    ...coverageLines(report),
    '',
  ];
  const marks = [];
  if (withAutomaticEdit) marks.push(`${withAutomaticEdit} can be edited automatically`);
  if (inTestFiles) marks.push(`${inTestFiles} in test files`);
  const count = `Warnings${applied ? ' left' : ''}: ${total}${marks.length ? ` (${marks.join(', ')})` : ''}. ${STATEMENT}`;
  const headWith = (room) => [...opening, ...(applied ? [...editedLines(report, { all, project, room }), ''] : []), count];

  const warnings = [
    ...(applied ? [] : candidateWarnings(report.candidates)),
    ...report.findings.filter((f) => kindOf(f) === 'warning'),
  ];
  const pq = report.findings.filter((f) => kindOf(f) === 'post_quantum');
  const tail = [''];
  if (withAutomaticEdit && report.internalErrors) tail.push(`Automatic edits: ${withAutomaticEdit} possible, but apply changes nothing while a file cannot be analysed. Edit by hand.`);
  else if (withAutomaticEdit) tail.push(`Automatic edits: ${withAutomaticEdit} possible. Commit your work, then: ${commandLine('apply', project)}`);
  if (historyNote(report.overview)) tail.push(historyNote(report.overview));
  // The newest one, which is the one that the command takes back.
  const unfinished = report.overview.historyNotUsed?.changeSets.find((c) => c.reason === 'origin_unknown');
  if (unfinished)
    tail.push(
      `Change set ${unfinished.id} was not finished. To keep its edits, do nothing. If you ran that apply here yourself, you can take it back, and with it every edit of this run in the same files; run apply again afterwards if you want those. An assistant has to ask the user first. Command: ${commandLine('restore', project, '--own-history')}`,
    );
  if (report.overview.automaticEdits.heldBack)
    tail.push('Automatic edits: none in this package. Resolve the driver identity, lockfile and enclosing workspace first, or edit by hand.');
  for (const d of report.crossLayerConvergence?.divergences ?? [])
    tail.push(`Settings and server version disagree: ${all ? visible(d.detail) : shortName(d.detail, 400)}`);
  if (!postQuantum) {
    tail.push(
      pq.length
        ? `${POST_QUANTUM}: ${plural(pq.length, 'warning')} folded. Show: ${commandLine('check', project, '--pqc')}`
        : `${POST_QUANTUM}: nothing to report. Its 33 checks are listed with --all --pqc.`,
    );
  }
  if (all) return [...headWith(Infinity), '', ...formatFull(report, { postQuantum }), ...tail].join('\n');

  tail.push(
    applied
      ? 'The warnings are from the check before the edit. Run check for the present state.'
      : 'Other output: --all (every line and the checklist), --json (full data), --sarif (code-scanning format).',
  );
  const sql = sqlList(report, { applied });
  const rows = rowList(report);
  const selected = (postQuantum ? [...warnings, ...pq] : warnings).filter((f) => !inSqlList(f));
  const sections = [...SECTIONS, ...(postQuantum ? [{ name: POST_QUANTUM, ids: [] }] : [])]
    .map(({ name, ids }) => {
      const mine = selected.filter((f) => sectionOf(f) === name);
      return { name, total: mine.length, shown: 0, groups: sortGroups(groupFindings(mine), ids), picked: new Map() };
    })
    .filter((s) => s.total);
  // The kinds of warnings that are left out are named, so that a reader who came for one of them knows.
  const more = (left, toCheck) => {
    const n = left.reduce((sum, [, count]) => sum + count, 0);
    const kinds = left.map(([name, count]) => `${name} ${count}`).join(', ');
    const what = [...(n ? [`${plural(n, 'more warning')} (${kinds})`] : []), ...(toCheck ? [`${plural(toCheck, 'more place')} to check`] : [])];
    return `Not shown: ${what.join(' and ')}. Show all: ${commandLine('check', project, postQuantum ? '--all --pqc' : '--all')}`;
  };
  const everything = [[SQL_LIST, sql.total], ...sections.map((s) => [s.name, s.total])];
  const last = ['', ...sql.lines, ...tail, '', more(everything, sql.check.lines.length + rows.lines.length)];
  const head = headWith(maxBytes - bytes([...opening, '', count, ...last].join('\n')) - 3);
  let used = bytes([...head, ...last].join('\n')) + 2;
  // One more line of a group of the SQL list. The first line brings its title and room for a last line.
  const addPlace = (group, limit) => {
    if (group.shown === group.lines.length) return false;
    const add = bytes(group.lines[group.shown]) + 5 + (group.shown ? 0 : bytes(group.title) + bytes(group.before ?? '') + 31);
    if (used + add > limit) return false;
    used += add;
    group.shown++;
    return true;
  };
  const placeLines = (group) => {
    if (!group.shown) return [];
    const rest = group.lines.length - group.shown;
    return [...(group.before ? [group.before] : []), '  ' + group.title, ...group.lines.slice(0, group.shown).map((line) => '    ' + line), ...(rest ? [`    and ${rest} more`] : [])];
  };
  const heading = (s) => ['', `${s.name} (${s.total})`];
  const titleLine = (g) => `  [${g.control}] ${g.title}`;
  const sameTitle = (a, b) => a.control === b.control && a.title === b.title;
  const pick = (section, index) => {
    const group = section.groups[index];
    const known = [...section.picked.keys()].some((i) => sameTitle(section.groups[i], group));
    const opening = [...(section.picked.size ? [] : heading(section)), ...(known ? [] : [titleLine(group)])];
    for (const places of [8, 3, 1]) {
      const lines = groupLines(group, places);
      const add = bytes([...opening, ...lines].join('\n')) + 1;
      if (used + add > maxBytes) continue;
      section.picked.set(index, lines);
      section.shown += Math.min(places, group.places.length);
      used += add;
      return true;
    }
    return false;
  };
  // First the top entry of every group and section, so that no kind of warning is missing from the page.
  // Then the SQL list up to its share, a few places to check, and the rest in reading order until the page
  // is full.
  for (const group of sql.groups) addPlace(group, maxBytes);
  for (const section of sections) pick(section, 0);
  const share = Math.min(maxBytes, used + SQL_LIST_BYTES);
  for (const group of sql.groups) while (addPlace(group, share));
  for (let i = 0; i < 5; i++) addPlace(sql.check, maxBytes);
  for (let i = 0; i < 5; i++) addPlace(rows, maxBytes);
  fill: for (const section of sections)
    for (let i = section.picked.size ? 1 : 0; i < section.groups.length; i++) if (!pick(section, i)) break fill;

  for (const group of [...sql.groups, rows, sql.check]) while (addPlace(group, maxBytes));

  const lines = [...head, '', ...sql.lines, ...[...sql.groups, sql.check, rows].flatMap(placeLines)];
  for (const section of sections) {
    if (!section.picked.size) continue;
    lines.push(...heading(section));
    let last = null;
    for (const index of [...section.picked.keys()].sort((a, b) => a - b)) {
      const group = section.groups[index];
      if (!last || !sameTitle(last, group)) lines.push(titleLine(group));
      last = group;
      lines.push(...section.picked.get(index));
    }
  }
  const placesLeft = sql.groups.reduce((n, g) => n + g.lines.length - g.shown, 0);
  const left = [[SQL_LIST, placesLeft], ...sections.map((s) => [s.name, s.total - s.shown])].filter(([, n]) => n);
  const toCheck = sql.check.lines.length - sql.check.shown + rows.lines.length - rows.shown;
  if (left.length || toCheck) lines.push('', more(left, toCheck));
  return [...lines, ...tail].join('\n');
}

// diff. New places come first; places that only moved come last. The place with the value can be another one than the
// place of the warning, which was bound or removed then.
const STILL_LISTED = {
  check: ' (a place with this value is now listed as one to check)',
  low: ` (a place with this value is now listed as low: ${LOW})`,
};

function formatDiff(report, { all = false, maxBytes = DEFAULT_REPORT_BYTES } = {}) {
  const { diff } = report;
  const s = diff.summary;
  const { newWarnings, rulesets } = diff;
  const head = [
    `diff | revealed=${s.revealed} appeared=${s.appeared} disappeared=${s.disappeared} moved=${s.moved} unchanged=${s.unchanged} unassessed=${s.unassessed ?? 0} ambiguous=${s.ambiguous ?? 0}`,
    `coverage changed=${diff.coverage.changed ?? 'unknown'}`,
    `warnings that the earlier report does not have: ${newWarnings.total}${newWarnings.postQuantum ? ` (and ${newWarnings.postQuantum} post-quantum)` : ''}`,
  ];
  if (rulesets.before !== rulesets.after) {
    head.push(
      `The reports come from different versions of this tool (${visible(rulesets.before ?? 'unknown')} and ${visible(rulesets.after ?? 'unknown')}). A warning can be new because a rule or its text changed, and one that took the place of another warning of the same control in the same line is not counted. Write the earlier report again with this version to see exactly what the code changed.`,
    );
  }
  if (diff.internalErrors) {
    const sides = ['before', 'after'].filter((side) => diff.internalErrors[side]).map((side) => (side === 'before' ? 'earlier' : 'later'));
    head.push(`This tool failed in a part of the ${sides.join(' and the ')} report, so that one is not complete. A warning that is gone there is listed as unassessed and not as fixed.`);
  }
  if (diff.addedControlIds.length) head.push('added controls: ' + diff.addedControlIds.map(visible).join(', '));
  const row = (label, f, where) => `${label} ${visible(f.file)}:${where} [${visible(f.control)}] ${visible(f.message)}`;
  const lineList = (rows) => rows.map((r) => r.line).join(',');
  const rows = [
    ...diff.revealed.map((r) => row('revealed', r, r.line)),
    ...diff.appeared.map((a) => row('appeared', a, a.line)),
    ...diff.unassessed.map(
      (u) => `unassessed ${visible(u.file)}:${u.line} [${visible(u.control)}] ${u.side}=${u.reason} ${visible(u.message)}`,
    ),
    ...diff.ambiguous.map(
      (g) => `ambiguous ${visible(g.file)} [${visible(g.control)}] ${g.reason} before=${lineList(g.before)} after=${lineList(g.after)}`,
    ),
    ...diff.disappeared.map((d) => row('disappeared', d, d.line) + (STILL_LISTED[d.stillListed] ?? '')),
    ...diff.moved.map((m) => row('moved', m, `${m.beforeLine}->${m.afterLine}`)),
  ];
  if (all) return [...head, ...rows].join('\n');
  const rest = (n) => `Not shown: ${plural(n, 'more line')}. Show them with --all.`;
  let used = bytes([...head, rest(rows.length)].join('\n')) + 1;
  const shown = [];
  for (const text of rows) {
    used += bytes(text) + 1;
    if (used > maxBytes) break;
    shown.push(text);
  }
  const lines = [...head, ...shown];
  if (shown.length < rows.length) lines.push(rest(rows.length - shown.length));
  return lines.join('\n');
}

module.exports = {
  CANDIDATE_ADVICE,
  DEFAULT_REPORT_BYTES,
  POST_QUANTUM,
  SECTIONS,
  STATEMENT,
  buildOverview,
  commandLine,
  formatDiff,
  formatReport,
  historyNote,
  ignoreRulesNote,
  internalErrorLines,
  quotedPath,
};
