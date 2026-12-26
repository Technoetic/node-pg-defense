'use strict';

// The report a person or an agent reads first. It states what the run read and what it did not look at,
// and it never derives safety from an empty list: the scanner cannot know what it missed.
// The JSON report keeps every detail; this file only selects, orders and shortens.

const path = require('node:path');
const { isPostQuantum, controlTitle } = require('./controls.cjs');
const { NOT_READ_REASONS } = require('./workspace.cjs');
const { fileLimitation } = require('./report-coverage.cjs');
const { showHidden: visible } = require('./unicode.cjs');
const { CANDIDATE_MESSAGE, candidateWarnings, kindOf, titleOf, versionNotKnown } = require('./warning-kind.cjs');

const DEFAULT_REPORT_BYTES = 10_000;
// The places that apply edited come before the warnings and are listed in full up to this size, or up to
// the room that the other lines leave. A few places are named in any case.
const EDIT_LIST_BYTES = 6_500;
const LEAST_EDIT_LIST_BYTES = 800;
const STATEMENT =
  'A warning asks for a review; it is not proof of a hole. A short or empty list does not show that the app is safe: the rules know only some patterns and saw only the files that were read.';
const CANDIDATE_ADVICE =
  CANDIDATE_MESSAGE +
  " Check first that the value was not already quote-doubled before this line; if it was, a search for O'Brien would find nothing after the edit.";
const EDITED_ADVICE =
  "Check at each place that the value was not already quote-doubled before this line; if it was, a search for O'Brien now finds nothing.";

// Reading order. A control belongs to the first section that lists it. Post-quantum controls are folded,
// except for the mistakes in ordinary encryption that they find (lib/warning-kind.cjs).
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

function sectionOf(finding) {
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
const TEST_FILE = /(?:(?:^|\/)(?:tests?|specs?|__tests__|__mocks__|fixtures?|e2e)\/|\.(?:test|spec)\.[cm]?[jt]sx?$)/i;
const inTests = (finding) => TEST_FILE.test(finding.file);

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
function buildOverview({ files, skipped, notRead, parseFailedPaths, findings, candidates, applied }) {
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
  const doesNotFollow = ['calls_through_helper_functions', 'values_from_other_files'];
  if (typescript) doesNotFollow.push('sql_text_in_typescript');
  if (notParsed) doesNotFollow.push('javascript_that_could_not_be_parsed');
  if (lockfilesNotChecked) doesNotFollow.push('versions_in_pnpm_or_yarn_lockfiles');
  return {
    schema: 'node-pg-defense/overview/v1',
    statement: STATEMENT,
    filesRead: files.length,
    filesReadByKind: { javascript, typescript, sql, other },
    filesNotParsed: notParsed,
    filesSkipped: skipped.length,
    notRead: { total: notRead.length, byReason: countBy(notRead, (n) => n.reason) },
    doesNotFollow,
    warnings: {
      total: warnings.length,
      withAutomaticEdit: editable.length,
      inTestFiles: warnings.filter(inTests).length,
      byControl: countBy(warnings, (f) => f.control),
      postQuantum: all.filter((f) => kindOf(f) === 'post_quantum').length,
    },
    notices: all.filter((f) => kindOf(f) === 'notice').length,
    automaticEdits: { proposed: candidates.length, applied: applied ? candidates.length : 0 },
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

function coverageLines(report) {
  const o = report.overview;
  const kinds = o.filesReadByKind;
  const parts = [];
  if (kinds.javascript) parts.push(`${kinds.javascript} JavaScript`);
  if (kinds.typescript) parts.push(`${kinds.typescript} TypeScript`);
  if (kinds.sql) parts.push(`${kinds.sql} SQL or Prisma`);
  if (kinds.other) parts.push(`${kinds.other} settings, manifests and lock files`);
  const lines = [`Read ${plural(o.filesRead, 'file')}: ${parts.join(', ')}.`];
  const follow = ['calls through your own helper functions', 'values that come from another file'];
  if (kinds.typescript) follow.push(`SQL text in TypeScript (${plural(kinds.typescript, 'file')})`);
  lines.push(`Not followed: ${follow.join('; ')}. Read the callers of your query helpers yourself.`);
  if (o.filesNotParsed) {
    const names = report.findings.filter((f) => kindOf(f) === 'notice' && fileLimitation(f.file) === null).map((f) => f.file);
    lines.push(`Not parsed: ${plural(o.filesNotParsed, 'JavaScript file')} ${someNames([...new Set(names)])}. Review them by hand.`);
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

function formatFull(report, { postQuantum }) {
  const lines = [];
  const findings = [
    ...(report.command === 'apply' ? [] : candidateWarnings(report.candidates)),
    ...report.findings.filter((f) => kindOf(f) === 'warning' || (postQuantum && kindOf(f) === 'post_quantum')),
  ];
  for (const f of findings) {
    const text = f.message === CANDIDATE_MESSAGE ? CANDIDATE_ADVICE : f.message;
    lines.push(`warning ${visible(f.file)}:${f.line} [${f.control}] ${visible(text)}`);
  }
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
    `node-pg-defense ${report.scanFingerprint.rulesetVersion} ${report.command} | ${report.stack}`,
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
  if (withAutomaticEdit) tail.push(`Automatic edits: ${withAutomaticEdit} possible. Commit your work, then: ${commandLine('apply', project)}`);
  for (const d of report.crossLayerConvergence.divergences)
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
  const selected = postQuantum ? [...warnings, ...pq] : warnings;
  const sections = [...SECTIONS, ...(postQuantum ? [{ name: POST_QUANTUM, ids: [] }] : [])]
    .map(({ name, ids }) => {
      const mine = selected.filter((f) => sectionOf(f) === name);
      return { name, total: mine.length, shown: 0, groups: sortGroups(groupFindings(mine), ids), picked: new Map() };
    })
    .filter((s) => s.total);
  // The kinds of warnings that are left out are named, so that a reader who came for one of them knows.
  const more = (left) => {
    const n = left.reduce((sum, [, count]) => sum + count, 0);
    const kinds = left.map(([name, count]) => `${name} ${count}`).join(', ');
    return `Not shown: ${plural(n, 'more warning')} (${kinds}). Show all: ${commandLine('check', project, postQuantum ? '--all --pqc' : '--all')}`;
  };
  const last = [...tail, '', more(sections.map((s) => [s.name, s.total]))];
  const head = headWith(maxBytes - bytes([...opening, '', count, ...last].join('\n')) - 3);
  let used = bytes([...head, ...last].join('\n')) + 2;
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
  // First the top entry of every section, so that no kind of warning is missing from the page; then the
  // rest in reading order until the page is full.
  for (const section of sections) pick(section, 0);
  fill: for (const section of sections)
    for (let i = section.picked.size ? 1 : 0; i < section.groups.length; i++) if (!pick(section, i)) break fill;

  const lines = [...head];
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
  const left = sections.filter((s) => s.shown < s.total).map((s) => [s.name, s.total - s.shown]);
  if (left.length) lines.push('', more(left));
  return [...lines, ...tail].join('\n');
}

// diff. New places come first; places that only moved come last.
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
    ...diff.disappeared.map((d) => row('disappeared', d, d.line)),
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
  formatDiff,
  formatReport,
  quotedPath,
};
