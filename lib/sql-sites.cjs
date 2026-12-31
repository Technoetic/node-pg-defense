'use strict';

// The places of a package where SQL text is built from something that is not a constant, in the order in
// which to look at them:
//   first  a value from a request (or a text column of the database) enters the text, and no check was seen
//          that keeps it from changing the statement
//   check  the value comes from code that was not followed, or passes through a function that was not read
//   low    the value was checked, converted or quoted on the way, or whoever runs the app sets it; the reason
//          says which
// Nothing from the package is executed. The list is a reading aid, not a proof in either direction.

const vm = require('node:vm');
const { Project } = require('./sites/project.cjs');
const { Analysis, BudgetError } = require('./sites/interp.cjs');
const { Library } = require('./sites/library.cjs');
const { Sites } = require('./sites/judge.cjs');
const { RowScope } = require('./sites/row-scope.cjs');
const { scanSqlFunctions } = require('./sites/plpgsql.cjs');
const { isTestFile } = require('./test-file.cjs');

// Words that can begin a statement, words that can follow them, and calls that take SQL.
// The methods of pg-promise are called any() or none(), and its statements can stand in .sql files: its name decides.
// { views: () => 'views + 1' } is how typeorm takes SQL text in place of a value. The table builder of knex writes the
// names of an enum type, a comment and an action as they are; an action between quotes is a constant. In sql`'${name}'`
// a name that has quotes stands between quotes. sql([text]) and sql.fragment([text]) write their text as it is.
const SEED = /\b(?:(select|insert\s+into|update|delete\s+from|with|create|alter|drop|truncate|copy|execute)|(from|into|set|table|where|values|as|schema|view|index|role|function))\b|\.(?:query|execute|unsafe|raw|literal|\$?(?:queryRaw|executeRaw)\w*|\w+Raw|createQueryBuilder)\b|\bRaw\s*\(|\bCompiledQuery\b|\bQueryStream\b|['"]pg-promise['"]|\bQueryFile\b|\.(?:specificType|clearTable|enu)\b|\.enum\(\s{0,9}[^\s[(),][^(),\n]{0,80},|\.(?:comment|onDelete|onUpdate|deferrable)\(\s{0,9}[\w$`]|:\s{0,9}\(\)\s{0,9}=>\s{0,9}['"`]|\bsql(?:<[^`]{0,80}>)?`[^`]{0,400}'\$\{|\bsql(?:\.fragment)?(?:<[^`(]{0,80}>)?\(/gi;
const NEAR = 400; // characters between the two words
const MAX_SOURCE_BYTES = 24 * 1024 * 1024;
const MAX_FILE_BYTES = 1024 * 1024;
const FILE_MILLISECONDS = 5_000;
// Steps for the second look at functions that read what a request wrote, and the most as a share of all steps.
const SECOND_LOOK = 200_000;
const SECOND_LOOK_SHARE = 0.5;
// What a large package has to divide, as shares of all steps. Handlers two or more calls away from SQL wait when
// this much is used, until the functions next to SQL had their turn.
const HANDLER_SHARE = 0.45;
// One function that stands behind many routes, such as a wrapper, uses no more than this before the others.
const ONE_SHARE = 0.1;
// Up to here every run may take what it needs. After that it gets a fair part first, and more at the end.
const FREE_SHARE = 0.25;
const FAIR_STEPS = 60_000;
// Kept for functions whose callers were stopped at a limit.
const RESERVE = 0.05;
const SETUP = ['use', 'register', 'addHook'];
const MAX_SETUPS = 60;

// Stops a function that runs too long. The parser and the analysis are the only code that runs in it.
function within(milliseconds, run) {
  const key = Symbol.for('node-pg-defense.task');
  let result;
  globalThis[key] = () => {
    result = run();
  };
  try {
    timed(milliseconds);
  } finally {
    delete globalThis[key];
  }
  return result;
}
let script = null;
function timed(milliseconds) {
  script ??= new vm.Script("globalThis[Symbol.for('node-pg-defense.task')]()", { filename: 'node-pg-defense-task.js' });
  script.runInThisContext({ timeout: milliseconds });
}

// Can this file hold a SQL text or call a database? Everything else is read only when such a file needs it. The text
// is read once from word to word, so that a long file costs its length and is not cut.
function holdsSql(text) {
  let start = -Infinity; // the end of the last word that can begin a statement
  SEED.lastIndex = 0;
  for (let m; (m = SEED.exec(text)); ) {
    if (!m[1] && !m[2]) return true;
    // INSERT INTO and DELETE FROM hold a word that can follow another one.
    const second = m[2] ? m.index : m[1].length > 8 ? SEED.lastIndex - 4 : NaN;
    if (second - start <= NEAR) return true;
    if (m[1]) start = SEED.lastIndex;
  }
  return false;
}

function chooseFiles(project) {
  const seeds = [];
  const reversed = new Map();
  for (const [file, text] of project.files) {
    for (const to of project.imports(file)) {
      const list = reversed.get(to);
      if (list) list.push(file);
      else reversed.set(to, [file]);
    }
    if (holdsSql(text)) seeds.push(file);
  }
  const chosen = new Set(seeds);
  let ring = seeds;
  for (let depth = 0; depth < 6 && ring.length; depth++) {
    const next = [];
    for (const file of ring) for (const user of reversed.get(file) ?? []) if (!chosen.has(user)) {
      chosen.add(user);
      next.push(user);
    }
    ring = next;
  }
  let bytes = 0;
  const kept = [];
  const dropped = [];
  for (const file of chosen) {
    const size = project.files.get(file).length;
    if (size > MAX_FILE_BYTES || bytes + size > MAX_SOURCE_BYTES) {
      dropped.push([file, size > MAX_FILE_BYTES ? 'too_large' : 'beyond_total_size']);
      continue;
    }
    bytes += size;
    kept.push(file);
  }
  return { kept, dropped, seeds: seeds.length };
}

// Tests build SQL on purpose and never see a request. A file with such a name that other code of the package
// loads is no test: a laboratory app can keep its routes in src/tests.
function withoutTests(files) {
  const all = new Project(files);
  const code = [...all.files.keys()].filter((file) => !isTestFile(file));
  const tests = new Set(files.map((f) => f.path).filter((file) => isTestFile(file) && (all.files.has(file) || /\.sql$/i.test(file))));
  for (const file of code) for (const to of all.imports(file)) if (tests.delete(to)) code.push(to);
  if (!tests.size || !code.length) return { project: all, kept: files, tests: [] };
  const kept = files.filter((f) => !tests.has(f.path));
  return { project: new Project(kept), kept, tests: [...tests].sort() };
}

function listSqlSites(files, options = {}) {
  const started = Date.now();
  const { project, kept: scanned, tests } = withoutTests(files);
  const { kept, dropped, seeds } = chooseFiles(project);
  project.within = (run) => within(options.fileMilliseconds ?? FILE_MILLISECONDS, run);
  const analysed = new Set(kept);
  const functions = scanSqlFunctions(scanned);
  const problems = new Map([...functions.problems, ...dropped]);
  const library = new Library(project);
  let sites = null;
  let rows = null;
  const analysis = new Analysis(project, {
    library,
    onSink: (sink) => {
      sites.add(sink);
      rows.add(sink);
    },
    onBound: (sink) => rows.add(sink),
    onRoot: (root) => rows.finishRoot(root),
    onText: (value, root) => sites.built(value, root),
    onUnderstood: (file, node) => sites.read(file, node),
    limits: options.limits,
  });
  sites = new Sites(analysis, functions.byName);
  rows = new RowScope(analysis, (params, mark) => sites.passed(params, mark));
  const guard = (file, run) => {
    try {
      within(options.fileMilliseconds ?? FILE_MILLISECONDS, run);
      return true;
    } catch (error) {
      if (error instanceof BudgetError) {
        problems.set(file, 'stopped_at_limit');
        return analysis.steps <= analysis.stepLimitAll;
      }
      if (error && error.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') {
        problems.set(file, 'stopped_at_limit');
        analysis.recover();
        return true;
      }
      if (error instanceof RangeError) {
        problems.set(file, 'too_deep');
        return true;
      }
      throw error;
    }
  };
  const allSteps = analysis.stepLimitAll;
  analysis.stepLimitAll = allSteps * (1 - RESERVE);
  for (const file of kept) guard(file, () => analysis.module(file));
  analysis.rankFunctions();
  let going = true;
  for (const file of kept) {
    if (!going) break;
    going = guard(file, () => analysis.load(file));
  }
  analysis.forget();
  const entries = new Map(); // the handlers so far: one function can stand for several methods
  for (const file of kept) going &&= guard(file, () => library.entries.addFiles(analysis, [file], entries));
  // Request handlers first, then functions that nothing in the package calls. In both groups the code next to
  // SQL comes first, so that a limit costs the least.
  const far = [];
  const waiting = [];
  const cut = [];
  const used = new Map();
  const full = analysis.stepLimitRoot;
  const start = (file, run) => {
    analysis.stepLimitRoot = analysis.steps > analysis.stepLimitAll * FREE_SHARE ? Math.min(FAIR_STEPS, full) : full;
    analysis.trial = analysis.stepLimitRoot < full;
    analysis.wasCut = false;
    going = guard(file, run);
    if (analysis.wasCut && analysis.trial) cut.push([file, run]);
    analysis.stepLimitRoot = full;
    analysis.trial = false;
  };
  const again = () => {
    for (const [file, run] of cut.splice(0)) if (going) going = guard(file, run);
  };
  const drain = (all, limit = Infinity) => {
    analysis.roots.sort((a, b) => analysis.inOrder(a, b));
    while (going && analysis.roots.length) {
      const root = analysis.roots.shift();
      const near = analysis.nearOf(root);
      if (!all && near === Infinity) far.push(root);
      else if (limit < Infinity && ((near > 1 && analysis.steps > limit) || used.get(root.fn.node) > analysis.stepLimitAll * ONE_SHARE)) waiting.push(root);
      else {
        const before = analysis.steps;
        start(root.fn.file, () => analysis.runEntry(root));
        used.set(root.fn.node, (used.get(root.fn.node) ?? 0) + analysis.steps - before);
      }
    }
  };
  const goOn = (all) => {
    analysis.roots.push(...waiting.splice(0));
    drain(all);
  };
  const alone = (info, all) => {
    if (info.evaluated || !going) return;
    start(info.file, () => analysis.runGeneric(info));
    info.evaluated = true;
    // The handlers that it registered run behind their checks, before anything looks at them alone.
    drain(all);
  };
  // A function that puts an application together runs before the handlers: it says what stands in front of them.
  let setups = 0;
  for (const info of analysis.fnInfo.values()) {
    if (!going || setups >= MAX_SETUPS) break;
    if (info.evaluated || info.parent.parent || !SETUP.some((name) => info.calls.has(name))) continue;
    setups++;
    going = guard(info.file, () => analysis.runGeneric(info));
  }
  drain(false, analysis.stepLimitAll * HANDLER_SHARE);
  for (const all of [false, true]) {
    if (all) {
      // What seems to have nothing to do with SQL is run with the steps that are left.
      if (analysis.steps > analysis.stepLimitAll / 2) break;
      analysis.roots.push(...far.splice(0));
      drain(true);
    }
    for (let round = 0; going && round < 6; round++) {
      const open = [...analysis.fnInfo.values()].filter((f) => !f.evaluated && (all || f.near !== Infinity)).sort((a, b) => a.near - b.near || a.order - b.order);
      if (!open.length) break;
      // Next to SQL first, then what takes a request: it shows what really arrives there.
      for (const info of open) if (info.near === 0) alone(info, all);
      const late = cut.splice(0);
      for (const info of open) if (info.near === 1 && library.entries.asks(info)) alone(info, all);
      again();
      cut.push(...late);
      for (const info of open) {
        if (waiting.length && info.near > 1) goOn(all);
        alone(info, all);
      }
      goOn(all);
    }
  }
  again();
  if (going) {
    // What one request leaves in a variable of the program is read by another one.
    const limit = analysis.steps + Math.max(SECOND_LOOK, analysis.steps * SECOND_LOOK_SHARE);
    for (const root of analysis.again()) {
      if (!going) break;
      const file = root.fn?.file ?? root.info.file;
      if (analysis.steps > limit) problems.set(file, 'stopped_at_limit');
      else going = guard(file, () => analysis.runEntry(root));
    }
  }
  // A caller that was stopped early may pass anything. What it calls next to SQL runs once with unknown arguments.
  analysis.stepLimitAll = allSteps;
  analysis.stepLimitRoot = Math.min(FAIR_STEPS, full);
  let left = true;
  for (const info of analysis.openFunctions()) {
    left &&= guard(info.file, () => analysis.runGeneric(info));
    if (!left) analysis.unseen(info);
  }
  // So does what code behind an import that was not followed can call, and what the package gives to other code.
  if (analysis.steps < allSteps * FREE_SHARE) analysis.stepLimitRoot = full;
  for (const { file, info, run } of analysis.callsFromUnseen()) {
    left &&= guard(file, run);
    if (!left && info) analysis.unseen(info);
  }
  for (const [file, why] of analysis.problems) if (!problems.has(file)) problems.set(file, why);
  const found = sites.finish();
  const told = new Set(found.filter((s) => s.level !== 'low').map((s) => `${s.file}:${s.line}:${s.value}`));
  const list = [...found, ...sites.unplaced(analysis.texts, told)];
  for (const { fn, ...site } of functions.sites) {
    // The call in the application is the better place to look at, and its note names this line.
    const calls = fn ? sites.functionCalls.get(`${fn.id}/${fn.index}`) : undefined;
    if (calls?.open) continue;
    list.push(calls && !calls.unsure ? { ...site, level: 'low', reason: 'is a parameter of a database function, and the calls found in this package pass fixed text or a checked value', note: null } : site);
  }
  const order = { first: 3, check: 2, low: 1 };
  list.sort((a, b) => order[b.level] - order[a.level] || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  return {
    sites: list,
    rows: rows.finish(scanned),
    stats: {
      sourceFiles: project.files.size, analysedFiles: kept.length, seedFiles: seeds, testFiles: tests, calls: sites.calls.size, fixedCalls: sites.fixedCalls.size,
      finished: going, complete: going && problems.size === 0, steps: analysis.steps, reused: analysis.reused, skipped: analysis.skipped, milliseconds: Date.now() - started,
    },
    problems: [...problems].map(([file, reason]) => ({ file, reason })).sort((a, b) => (a.file < b.file ? -1 : 1)),
    // Whether the text of a call at this line was read, and whether the file was analysed at all. A file that
    // holds no SQL text and is not used by such a file is left out.
    wasRead: (file, line) => Boolean(sites.readLines.get(file)?.has(line)),
    wasAnalysed: (file) => analysed.has(file),
    // What an edit needs, which names a call by its position as file:offset.
    wasReadAt: (call) => sites.readCalls.has(call),
    within: (site, chosen) => sites.within(site, chosen),
    withinEach: (site, calls) => sites.withinEach(site, calls),
  };
}

module.exports = { listSqlSites };
