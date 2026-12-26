'use strict';

// The places of a package where SQL text is built from something that is not a constant, in the order in
// which to look at them:
//   first  a value from a request (or a text column of the database) enters the text, and no check was seen
//          that keeps it from changing the statement
//   check  the value comes from code that was not followed, or passes through a function that was not read
//   low    the value was checked, converted or quoted on the way; the reason says how
// Nothing from the package is executed. The list is a reading aid, not a proof in either direction.

const vm = require('node:vm');
const { Project } = require('./sites/project.cjs');
const { Analysis, BudgetError } = require('./sites/interp.cjs');
const { Library } = require('./sites/library.cjs');
const { Sites } = require('./sites/judge.cjs');
const { scanSqlFunctions } = require('./sites/plpgsql.cjs');
const { isTestFile } = require('./test-file.cjs');

// Words that can begin a statement, words that can follow them, and calls that take SQL.
const SEED = /\b(?:(select|insert\s+into|update|delete\s+from|with|create|alter|drop|truncate|copy|execute)|(from|into|set|table|where|values|as|schema|view|index|role|function))\b|\.(?:query|execute|unsafe|raw|literal|\$?(?:queryRaw|executeRaw)\w*|\w+Raw|createQueryBuilder)\b|\bRaw\s*\(|\bCompiledQuery\b|\bQueryStream\b/gi;
const NEAR = 400; // characters between the two words
const MAX_SOURCE_BYTES = 24 * 1024 * 1024;
const MAX_FILE_BYTES = 1024 * 1024;
const FILE_MILLISECONDS = 5_000;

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
      dropped.push(file);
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
  const analysed = new Set(kept);
  const functions = scanSqlFunctions(scanned);
  const problems = new Map([...functions.problems, ...dropped.map((f) => [f, 'too_large'])]);
  const library = new Library(project);
  let sites = null;
  const analysis = new Analysis(project, {
    library,
    onSink: (sink) => sites.add(sink),
    onText: (value, root) => sites.built(value, root),
    onUnderstood: (file, node) => sites.read(file, node),
    limits: options.limits,
  });
  sites = new Sites(analysis, functions.byName);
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
  for (const file of kept) guard(file, () => analysis.module(file));
  analysis.rankFunctions();
  let going = true;
  for (const file of kept) {
    if (!going) break;
    going = guard(file, () => analysis.load(file));
  }
  // Request handlers first, then functions that nothing in the package calls. In both groups the code next to
  // SQL comes first, so that a limit costs the least.
  const near = (fn) => analysis.fnInfo.get(fn.node)?.near ?? Infinity;
  const far = [];
  const drain = (all) => {
    analysis.roots.sort((a, b) => near(a.fn) - near(b.fn));
    while (going && analysis.roots.length) {
      const root = analysis.roots.shift();
      if (!all && near(root.fn) === Infinity) far.push(root);
      else going = guard(root.fn.file, () => analysis.runRoot(root.fn, root.args, { kind: root.kind }));
    }
  };
  drain(false);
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
      for (const info of open) {
        if (info.evaluated || !going) continue;
        going = guard(info.file, () => analysis.runGeneric(info));
        info.evaluated = true;
      }
      drain(all);
    }
  }
  for (const [file, why] of analysis.problems) if (!problems.has(file)) problems.set(file, why);
  const list = [...sites.finish(), ...sites.unplaced(analysis.texts)];
  for (const { fn, ...site } of functions.sites) {
    // The call in the application is the better place to look at, and its note names this line.
    const open = fn ? sites.functionCalls.get(`${fn.name}/${fn.index}`) : undefined;
    if (open === true) continue;
    list.push(open === false ? { ...site, level: 'low', reason: 'is a parameter of a database function, and the calls found in this package pass fixed text or a checked value', note: null } : site);
  }
  const order = { first: 3, check: 2, low: 1 };
  list.sort((a, b) => order[b.level] - order[a.level] || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  return {
    sites: list,
    stats: {
      sourceFiles: project.files.size, analysedFiles: kept.length, seedFiles: seeds, testFiles: tests, calls: sites.calls.size, fixedCalls: sites.fixedCalls.size,
      finished: going, complete: going && problems.size === 0, steps: analysis.steps, reused: analysis.reused, skipped: analysis.skipped, milliseconds: Date.now() - started,
    },
    problems: [...problems].map(([file, reason]) => ({ file, reason })).sort((a, b) => (a.file < b.file ? -1 : 1)),
    // Whether the text of a call at this line was read, and whether the file was analysed at all. A file that
    // holds no SQL text and is not used by such a file is left out.
    wasRead: (file, line) => Boolean(sites.readLines.get(file)?.has(line)),
    wasAnalysed: (file) => analysed.has(file),
  };
}

module.exports = { listSqlSites };
