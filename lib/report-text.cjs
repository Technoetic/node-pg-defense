'use strict';

// The report a person or an agent reads first. It states what the run read and what it did not look at,
// and it never derives safety from an empty list: the scanner cannot know what it missed.
// The JSON report keeps every detail; this file only selects, orders and shortens.

const { isPostQuantum, controlTitle } = require('./controls.cjs');
const { NOT_READ_REASONS } = require('./workspace.cjs');
const { fileLimitation } = require('./report-coverage.cjs');

const DEFAULT_REPORT_BYTES = 10_000;
const STATEMENT =
  'A warning asks for a review; it is not proof of a hole. No warning means that no rule matched in the files that were read; it does not show that the app is safe.';
const EDIT_CHECK =
  'Check that the value was not already quote-doubled before this line. If it was, a search for O\'Brien now finds nothing.';

// Reading order. A control belongs to the first section that lists it; post-quantum controls are folded.
const SECTIONS = [
  { name: 'SQL text and input', ids: ['01', '02', '04', '05', '06', '10', '16', '09', '11', '12', '13', '14', '15', '07', '08'] },
  { name: 'Credentials and connection', ids: ['35', '36', '37', '03', '38'] },
  { name: 'Roles and server functions', ids: ['31', '32', '33', '34', '17', '18', '19', '20', '21', '70', '71'] },
  { name: 'Versions with known holes', ids: ['30'] },
  { name: 'Source text and operations', ids: ['23', '27', '28', '29', '22', '24', '25', '26'] },
];

const bytes = (text) => Buffer.byteLength(text, 'utf8');
const plural = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;

// File names and messages come from the scanned project. Terminal control characters and invisible or
// direction-changing characters are shown as escapes, so that a name cannot rewrite the screen.
function visible(value) {
  return String(value).replace(
    /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]/g,
    (ch) => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'),
  );
}

// Names in the fixed part of the default report. The middle of a very long name is left out, because the
// report has to stay below its limit whatever the project calls its files. --all and --json give all of it.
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

// A warning in a test file is real, but it is rarely the one to look at first.
const TEST_FILE = /(?:(?:^|\/)(?:tests?|specs?|__tests__|__mocks__|fixtures?|e2e)\/|\.(?:test|spec)\.[cm]?[jt]sx?$)/i;
const inTests = (finding) => TEST_FILE.test(finding.file);

function kindOf(finding) {
  if (finding.kind === 'notice') return 'notice';
  return isPostQuantum(finding.control) ? 'post_quantum' : 'warning';
}

function countBy(list, key) {
  const out = Object.create(null);
  for (const item of list) {
    const k = key(item);
    out[k] = (out[k] || 0) + 1;
  }
  return out;
}

// The short facts of a run. Every number here is a count of something that happened.
function buildOverview({ files, skipped, notRead, parseFailedPaths, findings, candidates, applied }) {
  const kinds = countBy(findings, kindOf);
  let javascript = 0;
  let typescript = 0;
  let sql = 0;
  let other = 0;
  let lockfilesNotChecked = 0;
  for (const { path } of files) {
    const limit = fileLimitation(path);
    if (limit === 'typescript_token_fallback_only') typescript++;
    else if (/\.[cm]?jsx?$/i.test(path)) javascript++;
    else if (/\.(?:sql|prisma)$/i.test(path)) sql++;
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
      total: kinds.warning || 0,
      inTestFiles: findings.filter((f) => kindOf(f) === 'warning' && inTests(f)).length,
      byControl: countBy(findings.filter((f) => kindOf(f) === 'warning'), (f) => f.control),
      postQuantum: kinds.post_quantum || 0,
    },
    notices: kinds.notice || 0,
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
    if (!groups.has(key)) groups.set(key, { control: f.control, message: f.message, places: [], tests: [] });
    groups.get(key)[inTests(f) ? 'tests' : 'places'].push(`${visible(f.file)}:${f.line}`);
  }
  return [...groups.values()].map(({ tests, places, ...group }) => ({
    ...group,
    places: [...places, ...tests],
    firstTest: places.length,
  }));
}

function groupLines(group, { places, messageLimit }) {
  const shown = group.places.slice(0, places);
  const rest = group.places.length - shown.length;
  const lines = [`  [${group.control}] ${shorten(group.message, messageLimit)}`];
  let line = '       ';
  for (const [i, place] of shown.entries()) {
    const piece = (i ? ', ' : '') + place;
    if (line.length + piece.length > 160 && line.trim()) {
      lines.push(line + ',');
      line = '       ' + place;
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
  if (o.filesNotParsed) lines.push(`Not parsed: ${plural(o.filesNotParsed, 'JavaScript file')}. Review them by hand.`);
  if (o.doesNotFollow.includes('versions_in_pnpm_or_yarn_lockfiles'))
    lines.push('Versions inside pnpm-lock.yaml or yarn.lock were not checked.');
  if (o.filesSkipped) {
    const by = report.summary.skippedByReason;
    lines.push(`Skipped ${plural(o.filesSkipped, 'file')}: ${Object.keys(by).map((k) => `${by[k]} ${k}`).join(', ')}.`);
  }
  if (o.notRead.total) {
    const texts = { nested_package: 'nested package', dot_folder: 'dot folder', build_folder: 'build or vendor folder', dot_file: 'dot file', linked: 'link', minified: 'minified file', type_declaration: 'type declaration file', unsafe_name: 'unsafe name' };
    const list = Object.entries(o.notRead.byReason).map(([reason, n]) => {
      const what = plural(n, texts[reason] || reason);
      if (reason === 'type_declaration' || reason === 'minified') return what;
      const names = report.notRead.filter((x) => x.reason === reason).slice(0, 3).map((x) => shortName(x.path));
      return `${what} (${names.join(', ')}${n > names.length ? ', ...' : ''})`;
    });
    lines.push(`Not read: ${list.join('; ')}.`);
  }
  return lines;
}

function commandFor(flags, project) {
  const known = typeof project === 'string' && bytes(visible(project)) <= 300;
  return `node scripts/pg-defense.cjs check --project ${known ? '"' + visible(project) + '"' : '<package-directory>'} ${flags}`;
}

function formatFull(report, { postQuantum }) {
  const lines = [];
  const findings = report.findings.filter((f) => kindOf(f) === 'warning' || (postQuantum && kindOf(f) === 'post_quantum'));
  for (const f of findings) lines.push(`warning ${visible(f.file)}:${f.line} [${f.control}] ${visible(f.message)}`);
  // One line for the files that the SQL analysis does not read at all; the other notices name their file.
  const unread = report.findings.filter((f) => kindOf(f) === 'notice' && fileLimitation(f.file) !== null);
  if (unread.length) lines.push(`notice ${plural(unread.length, 'TypeScript file')}: SQL text was not analysed`);
  for (const f of report.findings)
    if (kindOf(f) === 'notice' && fileLimitation(f.file) === null) lines.push(`notice ${visible(f.file)}:${f.line} ${visible(f.message)}`);
  for (const s of report.skipped) lines.push(`skipped ${visible(s.file)} [${s.reasonCode || 'unreadable'}] ${s.reason}`);
  for (const n of report.notRead) lines.push(`not read ${visible(n.path)} [${n.reason}] ${NOT_READ_REASONS[n.reason] || ''}`.trimEnd());
  lines.push('', 'Checklist (status and first related line; a line is a place to look, not a warning):');
  for (const c of report.controls) {
    if (!postQuantum && isPostQuantum(c.id)) continue;
    const first = c.evidence[0];
    lines.push(`  ${c.id}  ${c.status}  ${controlTitle(c.id)}${first ? `  ${visible(first.file)}:${first.line}` : ''}`);
  }
  if (postQuantum && report.hndlInventory) {
    for (const item of report.hndlInventory.items)
      lines.push(`long-term data ${visible(item.file)} [${item.category}] ${item.pqProtected ? 'post-quantum wrapping seen' : 'no post-quantum wrapping seen'}`);
  }
  return lines;
}

// check and apply. The default stays below maxBytes for an app of any size; --all has no limit.
function formatReport(report, { all = false, postQuantum = false, project = null, maxBytes = DEFAULT_REPORT_BYTES } = {}) {
  const o = report.overview;
  const head = [
    `node-pg-defense ${report.scanFingerprint.rulesetVersion} ${report.command} | ${report.stack}`,
    ...coverageLines(report),
    '',
  ];
  const warnings = report.findings.filter((f) => kindOf(f) === 'warning');
  const pq = report.findings.filter((f) => kindOf(f) === 'post_quantum');
  const tests = o.warnings.inTestFiles;
  head.push(`Warnings: ${warnings.length}${tests ? ` (${tests} in test files)` : ''}. ${STATEMENT}`);

  const tail = [];
  if (report.candidates.length) {
    const done = report.command === 'apply';
    tail.push('', `Automatic edits: ${report.candidates.length} ${done ? 'applied' : 'possible (apply)'}. ${EDIT_CHECK}`);
    const cap = all ? report.candidates.length : 12;
    for (const c of report.candidates.slice(0, cap)) tail.push(`  ${all ? visible(c.file) : shortName(c.file)}:${c.line}`);
    if (report.candidates.length > cap) tail.push(`  and ${report.candidates.length - cap} more`);
  }
  if (report.transaction) {
    tail.push(`Change set ${report.transaction}. Undo all of it: node scripts/pg-defense.cjs restore --project <package-directory>`);
  }
  for (const d of report.crossLayerConvergence.divergences)
    tail.push(`Settings and server version disagree: ${all ? visible(d.detail) : shortName(d.detail, 400)}`);
  if (!postQuantum) {
    tail.push(
      '',
      pq.length
        ? `Post-quantum cryptography: ${plural(pq.length, 'warning')} folded. Show: ${commandFor('--pqc', project)}`
        : 'Post-quantum cryptography: nothing to report. Its 33 checks are listed with --all --pqc.',
    );
  }

  if (all) {
    return [...head, '', ...formatFull(report, { postQuantum }), ...tail].join('\n');
  }

  const more = (n) => `Not shown: ${plural(n, 'more warning')}. Show all: ${commandFor(postQuantum ? '--all --pqc' : '--all', project)}`;
  tail.push('Other output: --all (every line and the checklist), --json (full data), --sarif (code-scanning format).');
  const sections = SECTIONS.map((s) => ({ name: s.name, order: s.ids }));
  if (postQuantum) sections.push({ name: 'Post-quantum cryptography', order: null });
  const selected = postQuantum ? [...warnings, ...pq] : warnings;
  const body = [];
  let shown = 0;
  let used = bytes([...head, ...tail, '', more(selected.length)].join('\n')) + 2;
  let full = false;
  for (const section of sections) {
    const mine = section.order
      ? selected.filter((f) => section.order.includes(f.control))
      : selected.filter((f) => isPostQuantum(f.control));
    if (!mine.length) continue;
    const groups = groupFindings(mine).sort((a, b) => {
      const byControl = section.order
        ? section.order.indexOf(a.control) - section.order.indexOf(b.control)
        : Number(a.control) - Number(b.control);
      return byControl || b.firstTest - a.firstTest || b.places.length - a.places.length;
    });
    const title = ['', `${section.name} (${mine.length})`];
    let opened = false;
    for (const group of groups) {
      if (full) break;
      let placed = false;
      for (const places of [8, 3, 1]) {
        const lines = groupLines(group, { places, messageLimit: 300 });
        const add = bytes([...(opened ? [] : title), ...lines].join('\n')) + 1;
        if (used + add > maxBytes) continue;
        body.push(...(opened ? [] : title), ...lines);
        opened = true;
        used += add;
        shown += Math.min(places, group.places.length);
        placed = true;
        break;
      }
      if (!placed) full = true;
    }
  }
  const lines = [...head, ...body];
  if (shown < selected.length) lines.push('', more(selected.length - shown));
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
      `The reports come from different versions of this tool (${visible(rulesets.before ?? 'unknown')} and ${visible(rulesets.after ?? 'unknown')}). A warning can be new because a rule or its text changed.`,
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
  DEFAULT_REPORT_BYTES,
  STATEMENT,
  EDIT_CHECK,
  SECTIONS,
  buildOverview,
  formatReport,
  formatDiff,
  groupFindings,
  kindOf,
  visible,
};
