'use strict';

// v0.6.0 audit fix LIN-5: lib/js-parse.cjs is the single entry point to the bundled parser. It
// extends acorn's Parser at run time so that scope name lists, scope lookups and regular
// expression literals take bounded work, and it leaves vendor/acorn.cjs untouched. These tests
// compare the wrapper with stock acorn (same trees, comments and errors), pin the one documented
// difference (regex patterns are not validated and their Literal.value is null), bound the work
// on the reviewer inputs, and keep the wrapper the only module that loads the parser. Audit fix
// R3-PAR-1: input with more than MAX_SCOPE_DEPTH scopes open at once is refused, so work that
// acorn does once per open scope is bounded by that limit instead of by the size of the stack.
// Labels and loops (MAX_LABEL_DEPTH) and classes (MAX_CLASS_DEPTH) nest without a scope and have
// their own. R3B-VAR-1: a var-style declaration is answered from a count kept per function body
// instead of a walk through the open scopes. R3B-LIM-2: a JavaScript file the scanner could not
// parse always gets the manual-review finding. R3D-1: one parse may take STEPS_PER_CHARACTER
// steps for every character of its text, which bounds work that acorn repeats. R3D-2: the
// closing brace of a unicode escape is not searched for again and again. R3D-3: the label limit
// is checked where an entry is added to the label list, not for every statement. R3E-LIM-2: a
// refusal by a limit or by the stack is final, and the text is not read again as a script.
// R3E-LIM-3 and R3E-LIM-4: the review finding is for files that are not empty, whatever their
// extension, unless the codemod analysis already asks for a review. R3E-VAR-1: that no var-style
// declaration reaches the walk of the bundled parser is counted, not only timed.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const acorn = require('../vendor/acorn.cjs');
const jsParse = require('../lib/js-parse.cjs');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');
const { analyzeSource } = require('../lib/refactor.cjs');

const { parse, isParseLimit, MAX_SCOPE_DEPTH, MAX_LABEL_DEPTH, MAX_CLASS_DEPTH, STEPS_PER_CHARACTER } = jsParse;
const root = path.resolve(__dirname, '..');
const jsParseModule = path.join(root, 'lib', 'js-parse.cjs');
const jsScanModule = path.join(root, 'lib', 'js-scan.cjs');

// Characters the sources under test need and this file does not hold literally: a backslash, a
// backtick and the two Unicode line separators.
const BS = String.fromCharCode(92);
const BT = String.fromCharCode(96);
const LS = String.fromCharCode(0x2028);
const PS = String.fromCharCode(0x2029);

// Stock acorn compiles every regular expression literal and the wrapper does not, so the value
// of those Literal nodes (and of regexp tokens) is dropped on both sides before comparing.
function withoutRegexValue(counts) {
  return (key, value) => {
    if (typeof value === 'bigint') return String(value) + 'n';
    if (value && value.type === 'Literal' && value.regex) {
      if (counts) counts.regex += 1;
      return { ...value, value: null };
    }
    if (value && typeof value.pattern === 'string' && typeof value.flags === 'string' && 'value' in value) {
      return { ...value, value: null };
    }
    return value;
  };
}

// What one parser makes of one source: the syntax tree as JSON with the comments (and the tokens
// when asked), or the error with its position.
function outcome(parseFn, text, options, counts) {
  const comments = [];
  const tokens = [];
  const { tokens: wantTokens, ...rest } = options;
  let ast;
  try {
    ast = parseFn(text, {
      ecmaVersion: 'latest',
      locations: true,
      ...rest,
      onComment: comments,
      ...(wantTokens ? { onToken: tokens } : {}),
    });
  } catch (error) {
    // Anything but a parser error is a bug in the wrapper or in this file.
    if (!(error instanceof SyntaxError) || typeof error.pos !== 'number') throw error;
    return {
      error: error.message,
      pos: error.pos,
      raisedAt: error.raisedAt,
      line: error.loc.line,
      column: error.loc.column,
    };
  }
  return {
    tree: JSON.stringify(ast, withoutRegexValue(counts)),
    comments: JSON.stringify(comments),
    tokens: JSON.stringify(tokens, withoutRegexValue()),
  };
}

function brief(result) {
  return result.error === undefined
    ? 'parses (' + result.tree.length + ' characters of JSON)'
    : 'throws ' + result.error + ', raised at ' + result.raisedAt;
}

// Asserts that the wrapper and stock acorn make the same thing of a source; returns what that is.
// Not deepEqual: a mismatch between two trees of several megabytes should not print them.
function sameAsStock(text, options, label, counts) {
  const ours = outcome(parse, text, options);
  const theirs = outcome(acorn.parse, text, options, counts);
  const same = ['tree', 'comments', 'tokens', 'error', 'pos', 'raisedAt', 'line', 'column'].every(
    (key) => ours[key] === theirs[key],
  );
  assert.ok(same, label + ': the wrapper ' + brief(ours) + ', stock acorn ' + brief(theirs));
  return theirs;
}

test('LIN-5: the parser wrapper builds the same trees and comments as stock acorn on real sources', () => {
  // vendor/acorn.cjs itself is the largest source in the repository.
  const files = ['vendor/acorn.cjs'];
  for (const dir of ['lib', 'scripts']) {
    for (const name of fs.readdirSync(path.join(root, dir)).sort()) {
      if (name.endsWith('.cjs')) files.push(dir + '/' + name);
    }
  }
  assert.ok(files.includes('lib/js-parse.cjs') && files.includes('scripts/pg-defense.cjs'));
  const counts = { regex: 0 };
  let parsed = 0;
  let comments = 0;
  for (const rel of files) {
    const text = fs.readFileSync(path.join(root, rel), 'utf8');
    for (const sourceType of ['module', 'script']) {
      const options = { sourceType, allowReturnOutsideFunction: true, allowHashBang: true };
      const result = sameAsStock(text, options, rel + ' as ' + sourceType, counts);
      if (result.tree !== undefined) {
        parsed += 1;
        comments += JSON.parse(result.comments).length;
      }
    }
  }
  // The comparison covered trees with regex literals and comments, not parse errors alone.
  assert.ok(parsed >= files.length, parsed + ' of ' + files.length * 2 + ' parses succeeded');
  assert.ok(counts.regex >= 100, counts.regex + ' regex literals compared');
  assert.ok(comments >= 100, comments + ' comments compared');
});

// One declaration of a name, by kind.
const DECLARATIONS = {
  let: (name) => 'let ' + name + ';',
  const: (name) => 'const ' + name + ' = 0;',
  class: (name) => 'class ' + name + ' {}',
  function: (name) => 'function ' + name + '() {}',
  generator: (name) => 'function* ' + name + '() {}',
  var: (name) => 'var ' + name + ';',
  varPattern: (name) => 'var { ' + name + ' } = {};',
  letPattern: (name) => 'let [' + name + '] = [];',
};

// Two declarations placed in the same scope, in nested blocks, in sibling blocks, across a
// function boundary, in a class static block, in a switch and in the arms of other statements.
const PAIR_FRAMES = [
  (first, second) => first + ' ' + second,
  (first, second) => first + ' { ' + second + ' }',
  (first, second) => '{ ' + first + ' } ' + second,
  (first, second) => '{ ' + first + ' { ' + second + ' } }',
  (first, second) => '{ { ' + first + ' } ' + second + ' }',
  (first, second) => '{ ' + first + ' } { ' + second + ' }',
  (first, second) => first + ' { { { ' + second + ' } } }',
  (first, second) => '{ { { ' + first + ' } } } ' + second,
  (first, second) => 'function f() { ' + first + ' ' + second + ' }',
  (first, second) => 'function f() { ' + first + ' { ' + second + ' } }',
  (first, second) => 'function f() { { ' + first + ' } ' + second + ' }',
  (first, second) => first + ' function f() { ' + second + ' }',
  (first, second) => 'function f() { ' + first + ' } ' + second,
  (first, second) => '{ ' + first + ' function f() { { ' + second + ' } } }',
  (first, second) => '(() => { ' + first + ' { ' + second + ' } })();',
  (first, second) => '(() => { { ' + first + ' } ' + second + ' })();',
  (first, second) => 'class C { static { ' + first + ' ' + second + ' } }',
  (first, second) => 'class C { static { ' + first + ' { ' + second + ' } } }',
  (first, second) => 'class C { static { { ' + first + ' } ' + second + ' } }',
  (first, second) => first + ' class C { static { ' + second + ' } }',
  (first, second) => '{ ' + first + ' class C { static { { ' + second + ' } } } }',
  (first, second) => 'class C { m() { ' + first + ' { ' + second + ' } } }',
  (first, second) => 'switch (0) { case 0: ' + first + ' default: ' + second + ' }',
  (first, second) => 'switch (0) { case 0: { ' + first + ' } default: ' + second + ' }',
  (first, second) => 'switch (0) { default: ' + first + ' { ' + second + ' } }',
  (first, second) => 'if (x) { ' + first + ' } else { ' + second + ' }',
  (first, second) => 'for (;;) { ' + first + ' { ' + second + ' } }',
  (first, second) => 'x: { { ' + first + ' } ' + second + ' }',
  (first, second) => 'try { ' + first + ' } finally { ' + second + ' }',
  (first, second) => 'try { { ' + first + ' } ' + second + ' } catch { ' + second + ' }',
];

// A binding of the name a that is not a statement (parameter, catch parameter, loop variable,
// the name of a function or class) in front of one declaration of a. The simple-catch exception,
// catch (a) { var a; }, is among them.
const HEAD_FRAMES = [
  (second) => 'function f(a) { ' + second + ' }',
  (second) => 'function f(a) { { ' + second + ' } }',
  (second) => 'function f(a, a) { ' + second + ' }',
  (second) => 'function f({ a }, ...b) { ' + second + ' }',
  (second) => 'var f = function (a = 1, [b] = []) { { ' + second + ' } };',
  (second) => '((a) => { ' + second + ' })();',
  (second) => '((a) => { { ' + second + ' } })();',
  (second) => 'try {} catch (a) { ' + second + ' }',
  (second) => 'try {} catch (a) { { ' + second + ' } }',
  (second) => 'try {} catch ([a]) { ' + second + ' }',
  (second) => 'try {} catch ({ a }) { { ' + second + ' } }',
  (second) => 'let a; try {} catch (a) { { ' + second + ' } }',
  (second) => '{ try {} catch (a) { ' + second + ' } let a; }',
  (second) => 'for (let a;;) { ' + second + ' }',
  (second) => 'for (var a;;) { ' + second + ' }',
  (second) => 'for (const a of []) { { ' + second + ' } }',
  (second) => 'for (const [a] in {}) { ' + second + ' }',
  (second) => 'function a() { ' + second + ' }',
  (second) => '(function a() { { ' + second + ' } });',
  (second) => 'class a { static { ' + second + ' } }',
  (second) => '(class a { m(a) { ' + second + ' } });',
];

const IMPORTS = [
  'import a from "m";',
  'import { a } from "m";',
  'import { b as a } from "m";',
  'import * as a from "m";',
  'import a, { a } from "m";',
  'import { a, b as a } from "m";',
];

const IMPORT_FRAMES = [
  (imported, second) => imported + ' ' + second,
  (imported, second) => second + ' ' + imported,
  (imported, second) => imported + ' { ' + second + ' }',
  (imported, second) => '{ ' + second + ' } ' + imported,
  (imported, second) => imported + ' function f() { ' + second + ' }',
];

// A local export list before, after and without the declaration of its name, and export forms
// that declare the name themselves.
const EXPORT_FRAMES = [
  () => 'export { a };',
  (decl) => decl + ' export { a };',
  (decl) => 'export { a }; ' + decl,
  (decl) => '{ ' + decl + ' } export { a };',
  (decl) => 'export { a }; { ' + decl + ' }',
  (decl) => 'function f() { ' + decl + ' } export { a };',
  (decl) => 'export { a as b }; ' + decl,
  (decl) => decl + ' export { a, a as c };',
  (decl) => decl + ' export { a }; export { a };',
  (decl) => 'export { a, b }; ' + decl,
  (decl) => 'export { b, a }; ' + decl + ' var b;',
  (decl) => 'export ' + decl,
  (decl) => 'export ' + decl + ' export { a };',
  (decl) => decl + ' export default a;',
  (decl) => 'import a from "m"; export { a }; { ' + decl + ' }',
  (decl) => 'export { a } from "m"; ' + decl,
];

// Names far down a long list: the lists behind the wrapper must answer as acorn's arrays did.
function longListCases() {
  const names = Array.from({ length: 300 }, (_, i) => 'n' + i);
  const lines = (keyword) => names.map((name) => keyword + ' ' + name + ';').join(' ');
  const list = names.join(', ');
  return [
    ['long let list, then const', lines('let') + ' const n137 = 0;'],
    ['long let list, then var', lines('let') + ' var n299;'],
    ['long var list, then let', lines('var') + ' let n0;'],
    ['long var list, then function', lines('var') + ' function n150() {}'],
    ['long var list, then var', lines('var') + ' var n150;'],
    ['long var list in a block, then let in the enclosing block', '{ { ' + lines('var') + ' } let n137; }'],
    ['long var list in a block, then let outside', '{ { ' + lines('var') + ' } } let n137;'],
    ['long var list in a block, then let in a later block', '{ ' + lines('var') + ' } { let n137; }'],
    ['long var list in a function, then let outside', 'function f() { { ' + lines('var') + ' } } let n137;'],
    ['long let list, then var in a block', lines('let') + ' { { var n42; } }'],
    ['long parameter list, then let', 'function f(' + list + ') { let n299; }'],
    ['long parameter list, then var and let', 'function f(' + list + ') { var n299; let m; }'],
    ['long destructuring, then let', 'const { ' + list + ' } = {}; let n1;'],
    ['long import list, then const', 'import { ' + list + ' } from "m"; const n298 = 0;'],
    ['long import list with a repeat', 'import { ' + list + ', n7 } from "m";'],
    ['long export list, all declared', lines('var') + ' export { ' + list + ' };'],
    ['long export list, one undeclared', lines('var') + ' export { ' + list + ', zz };'],
    ['long export list before its declarations', 'export { ' + list + ' }; ' + lines('let')],
    ['long export list, one never declared', 'export { ' + list + ', zz }; ' + lines('var')],
    ['long class list, then class', names.map((name) => 'class ' + name + ' {}').join(' ') + ' class n200 {}'],
    ['long function list, then let', names.map((name) => 'function ' + name + '() {}').join(' ') + ' let n200;'],
    ['long catch body', 'try {} catch (e) { ' + lines('let') + ' var e; var n3; }'],
  ];
}

function declarationCases() {
  const cases = longListCases();
  const kinds = Object.keys(DECLARATIONS);
  for (const first of kinds) {
    for (const second of kinds) {
      PAIR_FRAMES.forEach((frame, i) => {
        cases.push(['pair ' + i + ' ' + first + ' ' + second, frame(DECLARATIONS[first]('a'), DECLARATIONS[second]('a'))]);
      });
    }
  }
  for (const kind of kinds) {
    const decl = DECLARATIONS[kind]('a');
    HEAD_FRAMES.forEach((frame, i) => cases.push(['head ' + i + ' ' + kind, frame(decl)]));
    EXPORT_FRAMES.forEach((frame, i) => cases.push(['export ' + i + ' ' + kind, frame(decl)]));
    for (const imported of IMPORTS) {
      IMPORT_FRAMES.forEach((frame, i) => cases.push(['import ' + i + ' ' + kind, frame(imported, decl)]));
    }
  }
  return cases;
}

// Runs every [label, source] through both parsers in the three source types and counts what stock
// acorn said, so a table that only ever parses, or only ever fails, shows up.
function compareCases(cases) {
  const seen = { parsed: 0, redeclared: 0, undefinedExport: 0, otherError: 0 };
  for (const [label, text] of cases) {
    for (const sourceType of ['module', 'script', 'commonjs']) {
      const result = sameAsStock(text, { sourceType }, label + ' as ' + sourceType + ': ' + text.slice(0, 120));
      if (result.error === undefined) seen.parsed += 1;
      else if (result.error.includes('has already been declared')) seen.redeclared += 1;
      else if (/^Export '.{1,8}' is not defined/.test(result.error)) seen.undefinedExport += 1;
      else seen.otherError += 1;
    }
  }
  return seen;
}

test('LIN-5: duplicate declarations and undefined exports are reported exactly as stock acorn reports them', () => {
  const cases = declarationCases();
  assert.ok(cases.length > 2000, cases.length + ' cases');
  const seen = compareCases(cases);
  assert.ok(seen.parsed > 1000, JSON.stringify(seen));
  assert.ok(seen.redeclared > 1000, JSON.stringify(seen));
  assert.ok(seen.undefinedExport > 20, JSON.stringify(seen));
});

// A fixed stream of numbers in [0, 1), so every run builds the same programs.
function numberStream(seed) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 4294967296;
  };
}

// Statements that declare a few shared names in nested scopes of every kind.
function randomStatements(next, names, depth) {
  const pick = (list) => list[Math.floor(next() * list.length)];
  const body = () => randomStatements(next, names, depth + 1);
  const kinds = Object.keys(DECLARATIONS);
  const out = [];
  const count = 1 + Math.floor(next() * 3);
  for (let i = 0; i < count; i += 1) {
    const roll = depth >= 4 ? 0 : Math.floor(next() * 14);
    if (roll <= 4) out.push(DECLARATIONS[pick(kinds)](pick(names)));
    else if (roll === 5) out.push('{ ' + body() + ' }');
    else if (roll === 6) out.push('function ' + pick(names) + '(' + pick(names) + ') { ' + body() + ' }');
    else if (roll === 7) out.push('if (x) { ' + body() + ' } else { ' + body() + ' }');
    else if (roll === 8) out.push('try { ' + body() + ' } catch (' + pick(names) + ') { ' + body() + ' }');
    else if (roll === 9) out.push('for (' + pick(['let', 'var', 'const']) + ' ' + pick(names) + ' of []) { ' + body() + ' }');
    else if (roll === 10) out.push('switch (x) { case 0: ' + body() + ' default: ' + body() + ' }');
    else if (roll === 11) out.push('class ' + pick(names) + ' { static { ' + body() + ' } }');
    else if (roll === 12) out.push('(() => { ' + body() + ' })();');
    else if (depth === 0) out.push('export { ' + pick(names) + ' };');
    else out.push('{ var ' + pick(names) + '; }');
  }
  return out.join(' ');
}

test('LIN-5: generated programs of nested scopes get the same verdict from the wrapper and stock acorn', () => {
  const next = numberStream(20260);
  const pool = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p'];
  const cases = [];
  for (let i = 0; i < 600; i += 1) {
    // Few names make clashes likely, many names let whole programs parse.
    const names = pool.slice(0, [2, 4, 8, 16][i % 4]);
    cases.push(['program ' + i, randomStatements(next, names, 0)]);
  }
  const seen = compareCases(cases);
  assert.ok(seen.parsed > 100, JSON.stringify(seen));
  assert.ok(seen.redeclared > 100, JSON.stringify(seen));
});

// Statements whose validity depends on the enclosing function, class member, field initializer
// or static block. acorn decides them through currentVarScope and currentThisScope, which the
// wrapper answers from what it noted when each scope was entered.
const CONTEXT_STATEMENTS = [
  'return;',
  'yield;',
  'yield 1;',
  'var yield;',
  'x = yield;',
  'await 0;',
  'var await;',
  'x = await;',
  'for await (const q of r) {}',
  'arguments;',
  'x = () => arguments;',
  'x = () => { { arguments; } };',
  'super.x;',
  'super();',
  'x = () => super.x;',
  'new.target;',
  'x = () => new.target;',
  'this;',
  'using y = null;',
  'function inner() { return; }',
  'class K { x = arguments; }',
  'class K { x = () => arguments; }',
  'class K { x = function () { arguments; }; }',
  'class K { x = await; }',
  'class K { x = yield; }',
  'class K { x = new.target; }',
  'class K { x = super.y; }',
  'class K { static x = () => { { return; } }; }',
  'class K { static { await; } }',
  'class K { static { arguments; } }',
  'class K { static { return; } }',
  'class K { static { var await; } }',
  'class K { static { (() => arguments); } }',
  'class K { static { function z() { arguments; await; return; } } }',
  'class K { static { super.y; new.target; } }',
  'class K extends (await 0) {}',
];

const CONTEXT_FRAMES = [
  (s) => s,
  (s) => '{ ' + s + ' }',
  (s) => '{ { { ' + s + ' } } }',
  (s) => 'function f() { ' + s + ' }',
  (s) => 'function f() { { { ' + s + ' } } }',
  (s) => 'function* g() { ' + s + ' }',
  (s) => 'function* g() { { ' + s + ' } }',
  (s) => 'function* g() { function h() { ' + s + ' } }',
  (s) => 'function* g() { (() => { { ' + s + ' } }); }',
  (s) => 'async function f() { ' + s + ' }',
  (s) => 'async function f() { { ' + s + ' } }',
  (s) => 'async function f() { function h() { { ' + s + ' } } }',
  (s) => 'async function f() { (() => { { ' + s + ' } }); }',
  (s) => 'async function* f() { for (;;) { ' + s + ' } }',
  (s) => '(() => { ' + s + ' });',
  (s) => '(() => { { ' + s + ' } });',
  (s) => '(async () => { { ' + s + ' } });',
  (s) => 'function f() { (() => { (() => { { ' + s + ' } }); }); }',
  (s) => 'class C { m() { ' + s + ' } }',
  (s) => 'class C { m() { { (() => { ' + s + ' }); } } }',
  (s) => 'class C { static m() { { ' + s + ' } } }',
  (s) => 'class C { *m() { { ' + s + ' } } }',
  (s) => 'class C { async m() { { ' + s + ' } } }',
  (s) => 'class C { get p() { { ' + s + ' } } }',
  (s) => 'class C extends D { constructor() { ' + s + ' } }',
  (s) => 'class C extends D { constructor() { { (() => { { ' + s + ' } }); } } }',
  (s) => 'class C extends D { constructor() { function h() { ' + s + ' } } }',
  (s) => 'class C { x = () => { ' + s + ' }; }',
  (s) => 'class C { x = () => { { ' + s + ' } }; }',
  (s) => 'class C { x = function () { { ' + s + ' } }; }',
  (s) => 'class C { static x = async () => { { ' + s + ' } }; }',
  (s) => 'class C { static { ' + s + ' } }',
  (s) => 'class C { static { { ' + s + ' } } }',
  (s) => 'class C { static { (() => { { ' + s + ' } }); } }',
  (s) => 'class C { static { function h() { { ' + s + ' } } } }',
  (s) => 'class C { static { class E { m() { { ' + s + ' } } } } }',
  (s) => 'x = { m() { { ' + s + ' } } };',
  (s) => 'x = { get p() { ' + s + ' } };',
  (s) => 'x = { f: function () { { ' + s + ' } } };',
  (s) => 'x = { f: () => { { ' + s + ' } } };',
  (s) => 'x = { async *m() { { ' + s + ' } } };',
  (s) => 'switch (0) { default: { ' + s + ' } }',
  (s) => 'try { ' + s + ' } catch (e) { { ' + s + ' } }',
  (s) => 'for (const z of []) { { ' + s + ' } }',
  (s) => 'if (x) { ' + s + ' } else { { ' + s + ' } }',
  (s) => 'label: { { ' + s + ' } }',
  (s) => 'function f() { class C { x = () => { { ' + s + ' } }; } }',
  (s) => 'async function f() { class C { static { { ' + s + ' } } } }',
  (s) => 'function* g() { class C { m() { { ' + s + ' } } } }',
];

test('LIN-5: return, yield, await, arguments, super and new.target are accepted and rejected exactly as stock acorn does', () => {
  const optionSets = [
    { sourceType: 'module' },
    { sourceType: 'script' },
    { sourceType: 'commonjs' },
    { sourceType: 'script', allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true, allowSuperOutsideMethod: true },
  ];
  const messages = new Set();
  let parsed = 0;
  let rejected = 0;
  for (const statement of CONTEXT_STATEMENTS) {
    for (const frame of CONTEXT_FRAMES) {
      const text = frame(statement);
      optionSets.forEach((options, i) => {
        const result = sameAsStock(text, options, 'option set ' + i + ': ' + text);
        if (result.error === undefined) {
          parsed += 1;
        } else {
          rejected += 1;
          // The message without its (line:column) suffix.
          messages.add(result.error.slice(0, result.error.lastIndexOf(' (')));
        }
      });
    }
  }
  assert.ok(parsed > 2000 && rejected > 2000, parsed + ' accepted, ' + rejected + ' rejected');
  // Every rule that reads one of the two cached scopes fired somewhere in the table.
  for (const message of [
    "'return' outside of function",
    "Cannot use 'yield' as identifier inside a generator",
    "Cannot use 'await' as identifier inside an async function",
    "Cannot use 'arguments' in class field initializer",
    'Cannot use arguments in class static initialization block',
    'Cannot use await in class static initialization block',
    "'super' keyword outside a method",
    'super() call outside constructor of a subclass',
    "'new.target' can only be used in functions and class static block",
  ]) {
    assert.ok(messages.has(message), 'no source was rejected with: ' + message);
  }
});

test('LIN-5: regex literals end where stock acorn ends them, and flags are checked the same way', () => {
  const sources = [
    // A slash inside a class, escaped slashes and brackets
    'x = /[/]/;',
    'x = /[/]/g.test(y) / 2;',
    'x = /[^/]+/.exec(y);',
    'x = /a' + BS + '/b/;',
    'x = /[' + BS + ']/]/;',
    'x = /[/' + BS + ']]/;',
    'x = /[' + BS + '/]/;',
    'x = /[[]/;',
    'x = /]/;',
    'x = /[a' + BS + BS + ']/;',
    'x = /' + BS + '[/;',
    'x = /' + BS + BS + '/;',
    'x = /' + BS + '//;',
    'x = /(?:)/;',
    'x = /a{1,2}/;',
    'x = /(?<n>a)' + BS + 'k<n>/;',
    'x = /' + String.fromCodePoint(0x1f600) + '/u;',
    // Division where a regex could start, and a regex where division could
    'x = (a) / b / c;',
    'x = a / b / c;',
    'x = a++ / b / c;',
    'x = y[0] / 2 / z;',
    'x = f() / 2 / z;',
    'x = this / a / 1;',
    'x = 1 /2/ 3;',
    'x = {} / 1;',
    'x = a.b /c/ d;',
    'x = y / /a/.source.length;',
    'x = /a/ / /b/;',
    'x = /a/.exec(s)[0] / 2;',
    'function f() { return /re/.test(s); }',
    'function f() { return a / b / c; }',
    'x = typeof /re/;',
    'x = void /re/g, /b/;',
    'x = (/re/);',
    'x = (a, /b/);',
    'x = [/a/, /b/g];',
    'x = { a: /a/ };',
    'x = a ? /b/ : /c/;',
    'x = !/a/.test(y) && /b/.test(z);',
    'x = () => /a/;',
    'x = /a|b/ instanceof RegExp;',
    'x = b in /a/;',
    'throw /a/;',
    '++/a/.lastIndex;',
    '/re/.test(x);',
    'if (a) /re/.test(b);',
    'while (a) /re/.test(b);',
    '{} /re/.test(a);',
    'a\n/re/g.exec(b);',
    'x = a\n/b/g;',
    'x = /a/y\n/b/.test(c);',
    'x = /a/\n/b/;',
    'x = /=/;',
    'x /= /=/.source.length;',
    'x = a /= 2;',
    'await /a/;',
    'yield /a/;',
    'for (const m of s.matchAll(/a/g)) {}',
    'class A { x = /a/; static { /b/.test(c); } m() { return /c/; } }',
    BT + '${/}/.source}' + BT + ';',
    'x = ' + BT + 'a${b / c / d}e' + BT + ';',
    // Comments next to slashes
    'x = // comment\n1;',
    'x = /* c */ /a/;',
    'x = /a//* c */;',
    'x = /a/ /* c */ / 2;',
    // Flags
    'x = /a/gimsuyd;',
    'x = /a/v;',
    'x = /a/gg;',
    'x = /a/x;',
    'x = /a/uv;',
    'x = /a/g1;',
    'x = /(/x;',
    'x = /a/' + String.fromCodePoint(0x1d7d8) + ';',
    'x = /a/' + BS + 'u0067;',
    'x = /a/g' + BS + 'u0069;',
    'x = /a/' + BS + 'u00zz;',
    // Literals that do not end
    'x = /abc',
    'x = /abc\n/;',
    'x = /abc\r/;',
    'x = /abc' + LS + '/;',
    'x = /abc' + PS + '/;',
    'x = /abc' + BS,
    'x = /abc' + BS + '\n/;',
    'x = /abc' + BS + LS + '/;',
    'x = /[abc\n]/;',
    'x = /[abc',
    'x = /[abc/;',
    'x = )/a/;',
  ];
  const counts = { regex: 0 };
  let errors = 0;
  for (const text of sources) {
    for (const sourceType of ['module', 'script']) {
      const label = JSON.stringify(text) + ' as ' + sourceType;
      const result = sameAsStock(text, { sourceType, tokens: true, ranges: true }, label, counts);
      if (result.error !== undefined) errors += 1;
    }
  }
  assert.ok(counts.regex >= 80, counts.regex + ' regex literals compared');
  assert.ok(errors >= 30, errors + ' sources rejected alike');

  // Which flags exist depends on the ecmaVersion option; every pairing agrees with stock acorn.
  const editions = [3, 5, 6, 8, 9, 12, 13, 14, 15, 16, 2015, 2018, 2021, 2022, 2024, 'latest'];
  const flagSets = ['', 'g', 'i', 'm', 'u', 'y', 's', 'd', 'v', 'gim', 'gimsuyd', 'dgimsvy'].concat(
    ['gg', 'gig', 'uu', 'uv', 'vu', 'uvu', 'ss', 'dd', 'vv', 'x', 'gx', 'xg', 'G'],
  );
  const verdicts = { parsed: 0, invalid: 0, duplicate: 0 };
  for (const ecmaVersion of editions) {
    for (const flags of flagSets) {
      const label = 'flags ' + JSON.stringify(flags) + ' at ecmaVersion ' + ecmaVersion;
      const result = sameAsStock('x = /a/' + flags + ';', { ecmaVersion, sourceType: 'script' }, label);
      if (result.error === undefined) verdicts.parsed += 1;
      else if (result.error.startsWith('Invalid regular expression flag')) verdicts.invalid += 1;
      else if (result.error.startsWith('Duplicate regular expression flag')) verdicts.duplicate += 1;
    }
  }
  assert.equal(verdicts.parsed + verdicts.invalid + verdicts.duplicate, editions.length * flagSets.length);
  assert.ok(verdicts.parsed > 100 && verdicts.invalid > 100 && verdicts.duplicate > 50, JSON.stringify(verdicts));
});

test('LIN-5: the documented difference - regex patterns are not validated and Literal.value is null', () => {
  const options = { ecmaVersion: 'latest', sourceType: 'module' };
  const literalOf = (ast) => ast.body[0].declarations[0].init;

  // Stock acorn rejects each of these patterns; the wrapper keeps the literal with value null.
  for (const pattern of ['(', 'a)', 'a**', '?', '[b-a]', '(?<n>a)(?<n>b)']) {
    const text = 'const r = /' + pattern + '/g;';
    assert.throws(() => acorn.parse(text, options), /Invalid regular expression/, pattern);
    const literal = literalOf(parse(text, options));
    assert.equal(literal.type, 'Literal', pattern);
    assert.equal(literal.value, null, pattern);
    assert.equal(literal.raw, '/' + pattern + '/g', pattern);
    assert.deepEqual(literal.regex, { pattern, flags: 'g' }, pattern);
  }

  // A valid pattern has value null as well, where stock acorn holds the compiled RegExp.
  const text = 'const r = /a+/gi;';
  assert.ok(literalOf(acorn.parse(text, options)).value instanceof RegExp);
  const literal = literalOf(parse(text, options));
  assert.equal(literal.value, null);
  assert.deepEqual(literal.regex, { pattern: 'a+', flags: 'gi' });

  // For the scanner this means: the unbalanced parenthesis no longer sends the whole file to the
  // line-pattern fallback, so the tree scan reports the pool option on line 2.
  const scanned = inspectJsSecurity(
    ['const junk = /(/;', 'const pool = new Pool({ ssl: { rejectUnauthorized: false } });'].join('\n'),
    'src/db.js',
  );
  assert.equal(scanned.parsed, true);
  assert.ok(scanned.findings.some((f) => f.control === '36' && f.line === 2));
});

test('LIN-5: nesting deeper than the stack allows is a parse error, and both callers keep their fallback', () => {
  const deep = 'x = ' + '('.repeat(20000) + '0' + ')'.repeat(20000) + ';';
  for (const parseFn of [parse, acorn.parse]) {
    assert.throws(
      () => parseFn(deep, { ecmaVersion: 'latest' }),
      (error) => error instanceof SyntaxError && error.message.startsWith('Not enough stack space to parse input'),
    );
  }
  assert.equal(inspectJsSecurity(deep, 'src/deep.js').parsed, false);
  const analysis = analyzeSource(deep, 'deep.js');
  assert.deepEqual(analysis.edits, []);
  assert.ok(analysis.findings.some((f) => f.message.includes('could not be parsed')));
});

test('R3-PAR-1: more open scopes, labels and loops, or class bodies than the limits are refused, fewer parse as stock acorn parses them, and both callers keep their fallback', () => {
  assert.equal(MAX_SCOPE_DEPTH, 128);
  const options = { ecmaVersion: 'latest', sourceType: 'module', locations: true };
  // Every repetition nests one more scope inside the top-level scope.
  const nests = [
    ['blocks', (n) => '{'.repeat(n) + 'var a;' + '}'.repeat(n)],
    ['functions', (n) => 'function f(){'.repeat(n) + '}'.repeat(n)],
    ['arrows', (n) => 'x = ' + '() => '.repeat(n) + '0;'],
    ['catch clauses', (n) => 'try{}catch(e){'.repeat(n) + '}'.repeat(n)],
    ['loop heads', (n) => 'for(let i;;)'.repeat(n) + ';'],
    ['plain loop heads', (n) => 'for(;;)'.repeat(n) + ';'],
  ];
  for (const [label, nest] of nests) {
    const allowed = nest(MAX_SCOPE_DEPTH - 1);
    assert.equal(JSON.stringify(parse(allowed, options)), JSON.stringify(acorn.parse(allowed, options)), label);
    const refused = nest(MAX_SCOPE_DEPTH);
    assert.doesNotThrow(() => acorn.parse(refused, options), label);
    assert.throws(
      () => parse(refused, options),
      (error) =>
        error instanceof SyntaxError &&
        error.message.startsWith('More than ' + MAX_SCOPE_DEPTH + ' scopes are open at once') &&
        Number.isInteger(error.pos) &&
        error.loc.line === 1,
      label,
    );
  }

  // Labels and loops, and class bodies nested through a computed key, open no scope and have
  // limits of their own. acorn keeps one label list per function body. A static block opens a
  // scope and nests a class body, and meets the lower class limit first.
  const labels = (n) => Array.from({ length: n }, (_, i) => 'l' + i + ':').join('') + ';';
  const others = [
    ['labels', MAX_LABEL_DEPTH, labels, 'More than ' + MAX_LABEL_DEPTH + ' labels and loops are open at once'],
    ['loops', MAX_LABEL_DEPTH, (n) => 'while(0)'.repeat(n) + ';', 'More than ' + MAX_LABEL_DEPTH + ' labels and loops are open at once'],
    ['do loops', MAX_LABEL_DEPTH, (n) => 'do '.repeat(n) + ';' + ' while(0);'.repeat(n), 'More than ' + MAX_LABEL_DEPTH + ' labels and loops are open at once'],
    [
      'labels and loops mixed',
      MAX_LABEL_DEPTH,
      (n) => Array.from({ length: n }, (_, i) => (i % 2 ? 'while(0)' : 'm' + i + ':')).join('') + ';',
      'More than ' + MAX_LABEL_DEPTH + ' labels and loops are open at once',
    ],
    [
      'labels in a nested function body',
      MAX_LABEL_DEPTH,
      (n) => labels(MAX_LABEL_DEPTH).replace(';', '') + '(function(){' + labels(n) + '});',
      'More than ' + MAX_LABEL_DEPTH + ' labels and loops are open at once',
    ],
    [
      'classes through computed keys',
      MAX_CLASS_DEPTH,
      (n) => 'x = ' + 'class{['.repeat(n - 1) + 'class{}' + '](){}}'.repeat(n - 1) + ';',
      'More than ' + MAX_CLASS_DEPTH + ' class bodies are open at once',
    ],
    [
      'classes through static blocks',
      MAX_CLASS_DEPTH,
      (n) => 'class C{static{'.repeat(n) + '}}'.repeat(n),
      'More than ' + MAX_CLASS_DEPTH + ' class bodies are open at once',
    ],
  ];
  assert.equal(MAX_LABEL_DEPTH, 128);
  assert.equal(MAX_CLASS_DEPTH, 32);
  for (const [label, limit, nest, message] of others) {
    const allowed = nest(limit);
    assert.equal(JSON.stringify(parse(allowed, options)), JSON.stringify(acorn.parse(allowed, options)), label);
    const refused = nest(limit + 1);
    assert.doesNotThrow(() => acorn.parse(refused, options), label);
    assert.throws(
      () => parse(refused, options),
      (error) => error instanceof SyntaxError && error.message.startsWith(message) && Number.isInteger(error.pos),
      label,
    );
  }
  // acorn reads the parameters of an arrow function before it opens the arrow's scope, so arrows
  // nested through parameter defaults are never open together and no limit applies to them.
  const defaults = 'x = ' + '(a = '.repeat(300) + '1' + ') => 1'.repeat(300) + ';';
  assert.equal(JSON.stringify(parse(defaults, options)), JSON.stringify(acorn.parse(defaults, options)));
  // An extends clause is parsed before the class body opens, so it does not nest class bodies.
  const heritage = 'x = ' + 'class extends ('.repeat(100) + 'class{}' + '){}'.repeat(100) + ';';
  assert.equal(JSON.stringify(parse(heritage, options)), JSON.stringify(acorn.parse(heritage, options)));
  // A private name declared in the outermost class and used in the innermost one is handed
  // outwards once per class; at the limit that stays within the budget.
  const classUses = (classes) =>
    'class A{#p;' + '[class{'.repeat(classes - 1) + 'm(a){' + 'a.#p;'.repeat(48 * 1024) + '}' + '}](){}'.repeat(classes - 1) + '}';
  const startedClasses = process.hrtime.bigint();
  assert.equal(parse(classUses(MAX_CLASS_DEPTH), options).body.length, 1);
  const classesMs = Number(process.hrtime.bigint() - startedClasses) / 1e6;
  assert.ok(classesMs < PARSE_BUDGET_MS, 'private names in the deepest class nesting took ' + Math.round(classesMs) + ' ms');

  // A refused file is a file that does not parse: the scanner falls back to its line rules and
  // the codemod analysis asks for a manual review.
  const deepSource = 'const tls = { rejectUnauthorized: false };' + String.fromCharCode(10) + nests[0][1](MAX_SCOPE_DEPTH);
  const scanned = inspectJsSecurity(deepSource, 'src/deep.js');
  assert.equal(scanned.parsed, false);
  assert.ok(scanned.findings.some((f) => f.control === '36' && f.line === 1));
  const analysis = analyzeSource(deepSource, 'deep.js');
  assert.deepEqual(analysis.edits, []);
  assert.ok(analysis.findings.some((f) => f.message.includes('could not be parsed')));

  // A var-style declaration is answered from the count its region keeps of the open scopes that
  // refuse the name, instead of a walk through those scopes. Whatever was declared before it,
  // and wherever, the verdict is the one stock acorn gives.
  const repeats = [
    // Parameters, function names and loop heads.
    'function f(a = 1, { b }, ...c){ var a; var b; var c; let d; }',
    'function f(a = 1){ let a; }',
    '(a, { b }) => { var a; var b; let c; };',
    '(a) => { let a; };',
    'var f = function g(){ var g; let h; };',
    'var f = function g(){ let g; };',
    'for (var a in {}) { var a; let b; }',
    'for (var a of []) { let a; }',
    'for (let a of []) { var a; }',
    'function* g(){ var g; yield g; }',
    'async function h(){ var h; await h; }',
    '{ function* g(){} var g; }',
    '{ async function h(){} var h; }',
    // Names that refuse a var declaration from an enclosing scope, and the ones that do not.
    'var a; { function a(){} }',
    '{ function a(){} } var a;',
    '{ function a(){} { var a; } }',
    'function f(){ function a(){} { var a; } }',
    'try {} catch (e) { { var e; } }',
    'try {} catch (e) { let f; { var f; } }',
    'try {} catch ([e]) { { var e; } }',
    'switch (0) { case 0: let a; break; default: { var a; } }',
    'label: for (;;) { var a; let a; }',
    '{ let a; } { var a; }',
    '{ { let a; } var a; }',
    '{ let a; { { { var b; } } var a; } }',
    'function f(){ let a; return function(){ var a; }; }',
    'let a; function f(){ var a; }',
    'let a; class C { static { var a; } }',
    'class C { static { let a; { var a; } } }',
    // Class fields, imports, and exports of names declared with var elsewhere.
    'class C { x = () => { var a; var a; let b; }; }',
    'class C { static { var a; } } var a; let b;',
    "import a from 'm'; var a;",
    "import { a as b } from 'm'; { var b; }",
    'export { a }; function f(){ var a; }',
    'export { a }; class C { static { var a; } }',
    'export { a }; { { var a; } }',
    'export { a }; var b; { var a; }',
    'var a; var a; let a;',
    'var a; var a; var b; var a;',
    '{ var a; var a; let a; }',
    '{ var a; function a(){} var a; }',
    'function f(){ var a; function a(){} var a; }',
    "function f(){ 'use strict'; var a; function a(){} var a; }",
    "function f(){ 'use strict'; var a; function a(){} var a; let a; }",
    'function f(a, a){ var a; var a; }',
    'function f(a){ var a; var a; let a; }',
    '{ var a; { let a; } var a; }',
    '{ var a; { let a; var a; } }',
    '{ let a; { var b; var b; var a; } }',
    '{ { var a; var a; } let a; }',
    '{ { var a; var a; } var a; { let a; } }',
    'try {} catch (e) { var e; var e; }',
    'try {} catch (e) { var e; var e; let e; }',
    'try {} catch ({ e }) { var e; }',
    'var a; export { a }; var a;',
    'export { a }; { var a; var a; }',
    'export { a }; { var b; var b; }',
    'for (var i;;) { var i; var i; let i; }',
    'for (let i;;) { var i; }',
    'switch (0) { case 0: var a; var a; default: let a; }',
    'class C { static { var a; var a; let a; } }',
    'class C { static { var a; var a; } } var a; let a;',
    'var a; function a(){} var a; class a {}',
    'label: { var a; var a; } let a;',
  ];
  for (const source of repeats) {
    for (const sourceType of ['module', 'script', 'commonjs']) {
      const verdict = (parseFn) => {
        try {
          return JSON.stringify(parseFn(source, { ecmaVersion: 'latest', sourceType, locations: true }));
        } catch (error) {
          return error.constructor.name + ': ' + error.message + ' @' + error.pos + '/' + error.raisedAt;
        }
      };
      assert.equal(verdict(parse), verdict(acorn.parse), sourceType + ': ' + source);
    }
  }

  // The reviewer input: a var statement of many declarators inside 2,500 blocks that each declare
  // a lexical name and a function. acorn visits every enclosing block for each declarator. The
  // input is refused at once; the deepest nesting of the same shape that parses stays in budget.
  const declarators = 'a,'.repeat(128 * 1024) + 'a';
  const shape = (blocks) => '{let b;function c(){}'.repeat(blocks) + 'var ' + declarators + ';' + '}'.repeat(blocks);
  const timed = (source) => {
    const started = process.hrtime.bigint();
    let failed = null;
    try {
      parse(source, options);
    } catch (error) {
      failed = error;
    }
    return [Number(process.hrtime.bigint() - started) / 1e6, failed];
  };
  const [refusedMs, refusedError] = timed(shape(2500));
  assert.ok(refusedError instanceof SyntaxError && refusedError.message.startsWith('More than ' + MAX_SCOPE_DEPTH + ' scopes'));
  assert.ok(refusedMs < PARSE_BUDGET_MS, 'the refused input took ' + Math.round(refusedMs) + ' ms');
  // Each block of the shape holds a function, so the function scope is one level deeper.
  const [deepestMs, deepestError] = timed(shape(MAX_SCOPE_DEPTH - 2));
  assert.equal(deepestError, null);
  assert.ok(deepestMs < PARSE_BUDGET_MS, 'the deepest input that parses took ' + Math.round(deepestMs) + ' ms');

  // The second reviewer input: var declarations made from new sibling blocks, so every one is the
  // first of its scope, inside the deepest nesting of blocks that each declare a lexical name and
  // a function. acorn asks each of the open scopes for every declaration (about five times the
  // flat text for this input); the region's count makes the nested text cost what the flat one
  // costs. Best of three runs each, taken in turns so that a busy machine slows both alike.
  const siblings = '{var a,b,c,d,e,f,g,h}'.repeat(12 * 1024);
  const nestedSiblings = '{let x;function y(){}'.repeat(MAX_SCOPE_DEPTH - 2) + siblings + '}'.repeat(MAX_SCOPE_DEPTH - 2);
  const best = [Infinity, Infinity];
  for (let round = 0; round < 3; round += 1) {
    [nestedSiblings, siblings].forEach((source, i) => {
      const [ms, failed] = timed(source);
      assert.equal(failed, null);
      best[i] = Math.min(best[i], ms);
    });
  }
  assert.ok(
    best[0] < 2.5 * best[1] + 50,
    'var declarations took ' + Math.round(best[0]) + ' ms inside the nested blocks and ' + Math.round(best[1]) + ' ms without them',
  );
  // The same property without a clock (R3E-VAR-1): none of the var declarations of that input
  // reaches the declareName of the bundled parser, whose walk over the open scopes the count
  // replaces. The lexical name and the function of every nested block do reach it.
  const stockDeclareName = acorn.Parser.prototype.declareName;
  const reached = { varStyle: 0, other: 0 };
  acorn.Parser.prototype.declareName = function (name, bindingType, pos) {
    reached[bindingType === 1 ? 'varStyle' : 'other'] += 1;
    return stockDeclareName.call(this, name, bindingType, pos);
  };
  try {
    for (const sourceType of ['script', 'module']) {
      parse(nestedSiblings, { ecmaVersion: 'latest', sourceType });
    }
  } finally {
    acorn.Parser.prototype.declareName = stockDeclareName;
  }
  assert.deepEqual(reached, { varStyle: 0, other: 2 * 2 * (MAX_SCOPE_DEPTH - 2) });

  // A labelled statement is checked against a set of the open label names instead of a scan of
  // the open labels. The verdicts, the trees (label kinds decide what break and continue may
  // name) and the errors are those of stock acorn.
  const labelled = [
    'a: a: ;',
    'a: b: a: ;',
    'a: { a: ; }',
    'a: ; a: ;',
    'a: { b: ; } b: ;',
    'a: function f(){ a: ; }',
    'a: (function(){ a: ; });',
    'a: (() => { a: ; });',
    'a: class C { static { a: ; } }',
    'a: class C { m(){ a: ; } }',
    'a: b: while (0) { continue a; }',
    'a: b: { continue a; }',
    'a: while (0) { b: { continue b; } }',
    'a: b: for (;;) { break a; continue b; }',
    'a: switch (0) { case 0: break a; }',
    'a: switch (0) { case 0: continue a; }',
    'a: b: switch (0) { default: break b; }',
    'a: { break a; } break a;',
    'a: while (0) { function f(){ break a; } }',
    'a: while (0) { (() => { continue a; }); }',
    'while (0) { a: { continue; } }',
    'a: do b: for (;;) continue a; while (0);',
    'x: y: z: x: ;',
    'x: y: z: { x: ; }',
    'yield: ;',
    'await: ;',
    'async: ;',
    'let: ;',
    'a: function* g(){ a: yield; }',
    'a: if (1) b: ; else a: ;',
    'a: if (1) b: ; else b: ;',
    'a: try { a: ; } catch (e) { a: ; } finally { a: ; }',
    'a: try { b: ; } catch (e) { b: ; } finally { b: ; }',
    'a: with (x) a: ;',
  ];
  for (const source of labelled) {
    for (const sourceType of ['module', 'script', 'commonjs']) {
      const verdict = (parseFn) => {
        try {
          return JSON.stringify(parseFn(source, { ecmaVersion: 'latest', sourceType, locations: true }));
        } catch (error) {
          return error.constructor.name + ': ' + error.message + ' @' + error.pos + '/' + error.raisedAt;
        }
      };
      assert.equal(verdict(parse), verdict(acorn.parse), sourceType + ': ' + source);
    }
  }
  // Labelled statements under the largest number of labels that may be open cost about what the
  // same statements cost with no label around them. (At this depth stock acorn stays within the
  // factor too; the limit is what keeps it there, and the set keeps the cost level below it.)
  const chain = 'abcdefghijklmnopqrstuvwxyz'.split('').join(':') + ':;';
  const statements = chain.repeat(3 * 1024);
  const underLabels = Array.from({ length: MAX_LABEL_DEPTH - 26 }, (_, i) => 'L' + i + ':').join('') + '{' + statements + '}';
  const bestLabels = [Infinity, Infinity];
  for (let round = 0; round < 3; round += 1) {
    [underLabels, statements].forEach((source, i) => {
      const [ms, failed] = timed(source);
      assert.equal(failed, null);
      bestLabels[i] = Math.min(bestLabels[i], ms);
    });
  }
  assert.ok(
    bestLabels[0] < 2.5 * bestLabels[1] + 50,
    'labelled statements took ' + Math.round(bestLabels[0]) + ' ms under the open labels and ' + Math.round(bestLabels[1]) + ' ms without them',
  );
});

test('R3D-1, R3D-2: a parse that repeats work goes over the step budget, dense text that repeats nothing does not, and unclosed unicode escapes cost no search to the end of the text', () => {
  assert.equal(STEPS_PER_CHARACTER, 16);
  const options = { ecmaVersion: 'latest', sourceType: 'module', locations: true };
  const same = (source, label) =>
    assert.equal(JSON.stringify(parse(source, options)), JSON.stringify(acorn.parse(source, options)), label || source.slice(0, 40));

  // The densest texts that repeat nothing take two to three steps per character.
  const N = 96 * 1024;
  const dense = [
    ';'.repeat(N),
    'a;'.repeat(N / 2),
    'var ' + 'a,'.repeat(N / 2) + 'a;',
    'var {' + 'a,'.repeat(N / 2) + 'a} = x;',
    '[a]=1;'.repeat(N / 6),
    't' + BT + BT + ';'.repeat(1) + ('t' + BT + BT + ';').repeat(N / 4),
    'a:;'.repeat(N / 3),
    'class C {' + 'a;'.repeat(N / 2) + '}',
    ('[a,'.repeat(20) + 'b' + ']=1'.repeat(20) + ';').repeat(400),
  ];
  for (const source of dense) same(source);

  // The reviewer input: assignment patterns nested level in level, with a default on every
  // level. acorn checks the targets of an inner pattern again when every level around it is
  // closed, so the work grows with depth times size while tokens and nodes do not.
  const nested = (depth, width) => ('[' + 'x=0,'.repeat(width)).repeat(depth) + 'y' + ']=0'.repeat(depth) + ';';
  same(nested(20, 8), 'nested patterns within the budget');
  same(nested(100, 8), 'nested patterns within the budget');
  for (const depth of [300, 600]) {
    const source = nested(depth, 8);
    assert.doesNotThrow(() => acorn.parse(source, options));
    const started = process.hrtime.bigint();
    assert.throws(
      () => parse(source, options),
      (error) =>
        error instanceof SyntaxError &&
        error.message.startsWith('The parse took more than ' + STEPS_PER_CHARACTER + ' steps per character') &&
        Number.isInteger(error.pos),
    );
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    assert.ok(ms < PARSE_BUDGET_MS, 'the refused parse took ' + Math.round(ms) + ' ms');
  }
  // A refused file is a file that does not parse for both callers.
  const refused = 'const tls = { rejectUnauthorized: false };' + String.fromCharCode(10) + nested(300, 8);
  const scanned = inspectJsSecurity(refused, 'src/nested.js');
  assert.equal(scanned.parsed, false);
  assert.ok(scanned.findings.some((f) => f.control === '36' && f.line === 1));
  assert.ok(analyzeSource(refused, 'nested.js').findings.some((f) => f.message.includes('could not be parsed')));

  // Unicode escapes with braces: the verdicts, positions and trees of stock acorn, in strings,
  // templates, tagged templates and identifiers, with the closing brace near, far or missing.
  const u = BS + 'u{';
  const escapes = [
    "'" + u + "41}'",
    "'" + u + "000041}'",
    "'" + u + "10FFFF}'",
    "'" + u + "110000}'",
    "'" + u + "}'",
    "'" + u + "4g}'",
    "'" + u + "41'",
    "'" + u + "41'; x = {}",
    "'" + u + "'",
    BT + u + '41}' + BT,
    BT + u + BT,
    BT + u + '41' + BT + '; x = {}',
    't' + BT + u + '41}' + BT,
    't' + BT + u + BT,
    't' + BT + u + 'zz}' + BT,
    't' + BT + u + BT + '; x = {}',
    't' + BT + u + BT + '; t' + BT + u + BT + '; x = {}; t' + BT + u + BT + ';',
    't' + BT + u + '41' + BT + '; t' + BT + u + '42}' + BT + '; t' + BT + u + BT,
    't' + BT + u + '${1}' + u + '41}${2}' + u + BT,
    'a' + u + '62}c = 1;',
    'var ' + u + '61};',
    'var ' + u + '61;',
    'x = { a: 1 }; t' + BT + u + BT + ';',
  ];
  for (const source of escapes) {
    for (const sourceType of ['module', 'script']) {
      const verdict = (parseFn) => {
        try {
          return JSON.stringify(parseFn(source, { ecmaVersion: 'latest', sourceType, locations: true }));
        } catch (error) {
          return error.constructor.name + ': ' + error.message + ' @' + error.pos + '/' + error.raisedAt;
        }
      };
      assert.equal(verdict(parse), verdict(acorn.parse), sourceType + ': ' + source);
    }
  }
  // Tagged templates with an unclosed escape and no closing brace anywhere behind them: stock
  // acorn searches to the end of the text for each one. Best of two runs each, taken in turns.
  const count = 96 * 1024;
  const unclosed = ('t' + BT + u + BT + ';').repeat(count);
  const closed = ('t' + BT + u + '41}' + BT + ';').repeat(count);
  const best = [Infinity, Infinity];
  for (let round = 0; round < 2; round += 1) {
    [unclosed, closed].forEach((source, i) => {
      const started = process.hrtime.bigint();
      parse(source, options);
      best[i] = Math.min(best[i], Number(process.hrtime.bigint() - started) / 1e6);
    });
  }
  assert.ok(
    best[0] < 3.5 * best[1] + 50,
    'unclosed escapes took ' + Math.round(best[0]) + ' ms and closed ones ' + Math.round(best[1]) + ' ms',
  );
});

test('R3E-LIM-2: a refusal by a limit, the step budget or the stack is final, and the text is not read again as a script', () => {
  const LF = String.fromCharCode(10);
  const options = { ecmaVersion: 'latest', locations: true };
  // Read as a module, line 2 is an await expression, nested blocks, a query call and a division.
  // Read as a script, everything from the second slash to the last one is a single regular
  // expression literal, so the blocks and the call are not code at all.
  const twoReadings = (nest) =>
    'const db = globalThis.db, id = 1, b = 1, c = 1, g = 1;' + LF + 'await /a/ /b; ' + nest + " db.any('SELECT * FROM t WHERE id = ' + id); c/g;" + LF;
  const blocks = (n) => '{'.repeat(n) + '}'.repeat(n);
  const within = twoReadings(blocks(MAX_SCOPE_DEPTH - 1));
  assert.doesNotThrow(() => parse(within, { ...options, sourceType: 'module' }));
  const scannedWithin = inspectJsSecurity(within, 'src/two.js');
  assert.equal(scannedWithin.parsed, true);
  assert.ok(scannedWithin.findings.some((f) => f.control === '06' && f.line === 2));

  const refusals = [
    ['scopes', blocks(MAX_SCOPE_DEPTH)],
    ['labels', Array.from({ length: MAX_LABEL_DEPTH + 1 }, (_, i) => 'l' + i + ':').join('') + ';'],
    ['class bodies', 'x = ' + 'class{['.repeat(MAX_CLASS_DEPTH) + 'class{}' + '](){}}'.repeat(MAX_CLASS_DEPTH) + ';'],
    ['steps', ('[' + 'x=0,'.repeat(8)).repeat(600) + 'y' + ']=0'.repeat(600) + ';'],
    ['stack', 'x = ' + '('.repeat(20000) + '0' + ')'.repeat(20000) + ';'],
  ];
  for (const [label, nest] of refusals) {
    const source = twoReadings(nest);
    // The module reading is refused and marked; the script reading would parse.
    assert.throws(
      () => parse(source, { ...options, sourceType: 'module' }),
      (error) => error instanceof SyntaxError && isParseLimit(error),
      label,
    );
    assert.doesNotThrow(() => parse(source, { ...options, sourceType: 'script' }), label);
    // Neither caller takes the script reading: the scanner falls back to its line rules and the
    // codemod analysis asks for a review and plans nothing.
    assert.equal(inspectJsSecurity(source, 'src/two.js').parsed, false, label);
    const analysis = analyzeSource(source, 'two.js');
    assert.deepEqual(analysis.edits, [], label);
    assert.ok(analysis.findings.some((f) => f.message.includes('could not be parsed')), label);
  }
  // An ordinary syntax error is not a limit, and the other reading is still tried after it.
  assert.throws(
    () => parse('with (x) y;', { ...options, sourceType: 'module' }),
    (error) => error instanceof SyntaxError && !isParseLimit(error),
  );
  assert.equal(inspectJsSecurity('with (x) y;', 'src/with.js').parsed, true);
  assert.equal(isParseLimit(new SyntaxError('x')), false);
  assert.equal(isParseLimit(null), false);
});

// Runs in a child process: replaces the scanner by one that reports it could not parse, then
// runs the check command of scripts/pg-defense.cjs on the project and prints the findings.
// No double quote or backslash in here: the source of this function is passed on a command line.
function unparsedScannerChild() {
  const jsScan = require(process.argv[1]);
  if (process.argv[4] === 'stub') jsScan.inspectJsSecurity = () => ({ parsed: false, findings: [] });
  const { runDefense } = require(process.argv[2]);
  process.stdout.write(JSON.stringify(runDefense('check', process.argv[3]).findings));
}

test('R3B-LIM-2: a JavaScript file the scanner could not parse gets the manual-review finding even when the codemod analysis parses it', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v060-parse-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const LF = String.fromCharCode(10);
  const files = {
    'package.json': JSON.stringify({ name: 'v060-parse-fixture', dependencies: { pg: '^8.13.0' } }),
    'src/a.js': 'const value = 1;' + LF + 'module.exports = { value };' + LF,
    'src/b.ts': 'export const value: number = 1;' + LF,
    'src/c.cjsx': 'const value = 1;' + LF + 'module.exports = { value };' + LF,
    'src/d.jsx': 'const value = 1;' + LF,
    'src/empty.js': '',
    'src/empty.mjs': '',
  };
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content, 'utf8');
  }
  const code = '(' + unparsedScannerChild.toString() + ')()';
  const findingsWith = (mode) => {
    const r = spawnSync(process.execPath, ['-e', code, jsScanModule, path.join(root, 'scripts', 'pg-defense.cjs'), dir, mode], {
      encoding: 'utf8',
      // A work tree around the temp directory must not decide which files are read.
      env: { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(dir) },
      windowsHide: true,
    });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  };
  const review = (f) => f.control === '01' && /could not be parsed/.test(f.message);
  assert.deepEqual(findingsWith('real').filter(review), []);
  const stubbed = findingsWith('stub').filter(review);
  // One finding for every file that is not empty and has no review finding of its own: the
  // .ts and .jsx files keep the TypeScript and JSX finding, and nothing failed to parse in an
  // empty file.
  assert.deepEqual(stubbed.map((f) => f.file + ':' + f.line).sort(), ['src/a.js:1', 'src/c.cjsx:1']);
});

// Runs in a child process started with --expose-gc: builds each input, parses it once with
// lib/js-parse.cjs under the options parseWithComments uses (the const lines also go through
// inspectJsSecurity), and prints [milliseconds, input length, items found, MiB held] per input.
// No double quote or backslash in here: the source of this function is passed on a command line.
function parseTimingChild() {
  const { parse: parseSource } = require(process.argv[1]);
  const { inspectJsSecurity: inspect } = require(process.argv[2]);
  // The number of nested blocks: the deepest nesting that still parses.
  const depth = Number(process.argv[3]);
  const KIB = 1024;
  const LF = String.fromCharCode(10);
  const name = (i) => 'a' + i.toString(36);
  // Calls make(i) for i = 0, 1, 2... while the pieces fit the budget; returns how many fit.
  const howMany = (budget, make) => {
    let used = 0;
    for (let i = 0; ; i += 1) {
      used += make(i).length;
      if (used > budget) return i;
    }
  };
  const list = (count, make) => Array.from({ length: count }, (_, i) => make(i));
  const constLine = (i) => 'const ' + name(i) + '=0;' + LF;
  const varLine = (i) => 'var ' + name(i) + '=0;' + LF;
  const consts = howMany(1024 * KIB, constLine);
  const bindings = howMany(512 * KIB - 32, (i) => name(i) + ',');
  const exported = howMany(512 * KIB - 16, (i) => varLine(i) + name(i) + ',');
  const groups = Math.floor((512 * KIB - 16) / 8);
  const blockVars = howMany(126 * KIB, (i) => 'var ' + name(i) + ';');
  const inputs = [
    ['const lines', list(consts, constLine).join(''), (ast) => ast.body.length],
    [
      'destructuring',
      'const {' + list(bindings, name).join(',') + '} = globalThis;' + LF,
      (ast) => ast.body[0].declarations[0].id.properties.length,
    ],
    [
      'export list',
      list(exported, varLine).join('') + 'export {' + list(exported, name).join(',') + '};' + LF,
      (ast) => ast.body[ast.body.length - 1].specifiers.length,
    ],
    [
      'regex groups',
      'const r = /' + '(?<a>x)|'.repeat(groups) + 'y/;' + LF,
      (ast) => ast.body[0].declarations[0].init.regex.pattern.length,
    ],
    [
      // The only input with a comment. It closes the innermost block, so the parser reports it
      // while all the blocks are open and every var declaration has passed through them.
      'nested block vars',
      '{'.repeat(depth) + list(blockVars, (i) => 'var ' + name(i) + ';').join('') + '/* innermost */' + '}'.repeat(depth) + LF,
      () => blockVars,
    ],
  ];
  const elapsed = (started) => Math.round(Number(process.hrtime.bigint() - started) / 1e6);
  const out = {};
  for (const [label, text, items] of inputs) {
    global.gc();
    const before = process.memoryUsage().heapUsed;
    let held = 0;
    const started = process.hrtime.bigint();
    const ast = parseSource(text, {
      ecmaVersion: 'latest',
      sourceType: 'module',
      locations: true,
      allowReturnOutsideFunction: true,
      allowHashBang: true,
      // What the parser holds at the comment, after a full collection.
      onComment: () => {
        global.gc();
        held = process.memoryUsage().heapUsed - before;
      },
    });
    out[label] = [elapsed(started), text.length, items(ast), Math.round(held / (1024 * KIB))];
  }
  const started = process.hrtime.bigint();
  const scanned = inspect(inputs[0][1], 'src/consts.js');
  out['const lines scan'] = [elapsed(started), inputs[0][1].length, scanned.parsed ? 1 : 0, 0];
  // The same identifiers inside the nested blocks and in a single block: the best of three
  // runs each, taken in turns so that a busy machine slows both alike.
  const identifiers = 'a;'.repeat(64 * KIB);
  const nested = '{'.repeat(depth) + identifiers + '}'.repeat(depth);
  const flat = '{' + identifiers + '}';
  const best = [Infinity, Infinity];
  for (let round = 0; round < 3; round += 1) {
    [nested, flat].forEach((text, i) => {
      const from = process.hrtime.bigint();
      parseSource(text, { ecmaVersion: 'latest', sourceType: 'module', locations: true });
      best[i] = Math.min(best[i], Number(process.hrtime.bigint() - from) / 1e6);
    });
  }
  out['nested identifiers'] = best.map((ms) => Math.round(ms * 10) / 10);
  process.stdout.write(JSON.stringify(out));
}

// Budget and child timeout as in test/v060-conf.test.cjs. On a developer machine the wrapper
// needs 3 to 200 ms per input, and stock acorn needs about 5 s for the const lines, 9 s for the
// destructuring statement, 7 s for the export list and 10 s for the regex literal, so a
// regression runs into the child timeout instead of holding the suite for half a minute.
const PARSE_BUDGET_MS = 2000;
const PARSE_TIMEOUT_MS = 15000;
// Held by the parser inside the deepest nesting that parses (MAX_SCOPE_DEPTH - 1 blocks) after
// about 14,000 var declarations: 11 MiB with one record per function body, almost all of it the
// tree. acorn's list per block holds 25 MiB there. Unlike a time, these figures do not depend on
// the machine.
const NESTED_VARS_HELD_MIB = 18;
// Identifiers inside that nesting against the same identifiers in one block. The scope lookups
// acorn makes for every identifier cost the wrapper the same in both texts (ratio 1.0 to 1.1
// measured; stock acorn 1.6 to 1.7), so the nesting that the limit allows may not cost several
// times the flat text.
const NESTED_IDENTIFIER_FACTOR = 3;

test('LIN-5: one scope with many names, one export list, one regex of same-named groups and nested blocks take bounded work', () => {
  const code = '(' + parseTimingChild.toString() + ')()';
  const depth = MAX_SCOPE_DEPTH - 1;
  const r = spawnSync(process.execPath, ['--expose-gc', '-e', code, jsParseModule, jsScanModule, String(depth)], {
    encoding: 'utf8',
    timeout: PARSE_TIMEOUT_MS,
    windowsHide: true,
  });
  assert.equal(r.error, undefined, 'timing child did not finish within ' + PARSE_TIMEOUT_MS + ' ms: ' + (r.error && r.error.code));
  assert.equal(r.status, 0, r.stderr);
  const results = JSON.parse(r.stdout);
  const KIB = 1024;
  // [input, least length, least number of names, groups or statements]
  const expected = [
    ['const lines', 1023 * KIB, 60000],
    ['destructuring', 511 * KIB, 80000],
    ['export list', 511 * KIB, 25000],
    ['regex groups', 511 * KIB, 500 * KIB],
    ['nested block vars', 126 * KIB, 10000],
    ['const lines scan', 1023 * KIB, 1],
  ];
  assert.deepEqual(Object.keys(results), [...expected.map(([label]) => label), 'nested identifiers']);
  for (const [label, leastLength, leastItems] of expected) {
    const [ms, length, items] = results[label];
    assert.ok(length >= leastLength && length <= 1024 * KIB, label + ' is ' + length + ' characters');
    assert.ok(items >= leastItems, label + ' holds ' + items + ' items');
    assert.ok(ms < PARSE_BUDGET_MS, label + ' took ' + ms + ' ms at ' + length + ' characters');
  }
  const held = results['nested block vars'][3];
  assert.ok(held >= 1 && held < NESTED_VARS_HELD_MIB, 'the parser held ' + held + ' MiB inside the nested blocks');
  const [nestedMs, flatMs] = results['nested identifiers'];
  assert.ok(
    nestedMs < NESTED_IDENTIFIER_FACTOR * flatMs + 20,
    'identifiers took ' + nestedMs + ' ms inside ' + depth + ' nested blocks and ' + flatMs + ' ms in one block',
  );
});

test('LIN-5: lib/js-parse.cjs is the only module under lib/ and scripts/ that loads or drives the parser', () => {
  assert.deepEqual(Object.keys(jsParse), ['parse', 'isParseLimit', 'MAX_SCOPE_DEPTH', 'MAX_LABEL_DEPTH', 'MAX_CLASS_DEPTH', 'STEPS_PER_CHARACTER']);
  const loadsParser = /require\(\s{0,8}['"][^'"\n]{0,200}acorn[^'"\n]{0,200}['"]\s{0,8}\)/;
  const drivesParser = /\bacorn\s{0,8}\.\s{0,8}(?:parse|parseExpressionAt|tokenizer|Parser)\b/;
  const usesWrapper = /require\(\s{0,8}['"]\.\/js-parse\.cjs['"]\s{0,8}\)/;
  const others = [];
  const viaWrapper = [];
  for (const dir of ['lib', 'scripts']) {
    for (const name of fs.readdirSync(path.join(root, dir)).sort()) {
      if (!name.endsWith('.cjs')) continue;
      const rel = dir + '/' + name;
      const source = fs.readFileSync(path.join(root, rel), 'utf8');
      if (rel === 'lib/js-parse.cjs') {
        assert.ok(loadsParser.test(source) && drivesParser.test(source), rel + ' loads and extends the parser');
        continue;
      }
      if (loadsParser.test(source) || drivesParser.test(source)) others.push(rel);
      if (usesWrapper.test(source)) viaWrapper.push(rel);
    }
  }
  assert.deepEqual(others, []);
  // scripts/check-doc-parity.cjs names vendor/acorn.cjs as a path it expects in SECURITY.md; it
  // neither loads nor calls the parser.
  assert.deepEqual(viaWrapper, ['lib/js-scan.cjs', 'lib/refactor.cjs']);
});

test('LIN-5: the scope internals that lib/js-parse.cjs relies on are those of the bundled acorn', () => {
  const lines = fs.readFileSync(path.join(root, 'vendor', 'acorn.cjs'), 'utf8').split('\n');
  const code = lines.filter((line) => !line.trim().startsWith('//'));
  const has = (text) => code.some((line) => line.includes(text));

  // SCOPE_VAR in lib/js-parse.cjs is 1 | 2 | 256, and a var declaration stops at such a scope.
  assert.ok(has('SCOPE_TOP = 1,'));
  assert.ok(has('SCOPE_FUNCTION = 2,'));
  assert.ok(has('SCOPE_CLASS_STATIC_BLOCK = 256,'));
  assert.ok(has('SCOPE_VAR = SCOPE_TOP | SCOPE_FUNCTION | SCOPE_CLASS_STATIC_BLOCK;'));
  assert.ok(has('if (scope$3.flags & SCOPE_VAR) { break }'));
  // BIND_VAR in lib/js-parse.cjs is 1; the var walk is the last branch of declareName, which
  // has a single caller that never passes BIND_NONE or BIND_OUTSIDE. The wrapper answers that
  // branch itself, so every line of it is pinned here: what refuses the declaration, what is
  // noted on the way, where the walk ends and how the error is raised.
  assert.ok(has('SCOPE_SIMPLE_CATCH = 32,'));
  assert.ok(has('if (scope$3.lexical.indexOf(name) > -1 && !((scope$3.flags & SCOPE_SIMPLE_CATCH) && scope$3.lexical[0] === name) ||'));
  assert.ok(has('!this.treatFunctionsAsVarInScope(scope$3) && scope$3.functions.indexOf(name) > -1) {'));
  assert.ok(has('scope$3.var.push(name);'));
  assert.ok(has('if (this.inModule && (scope$3.flags & SCOPE_TOP))'));
  assert.ok(has('{ delete this.undefinedExports[name]; }'));
  assert.ok(has('return (scope.flags & SCOPE_FUNCTION) || !this.inModule && (scope.flags & SCOPE_TOP)'));
  assert.ok(has("if (redeclared) { this.raiseRecoverable(pos, (\"Identifier '\" + name + \"' has already been declared\")); }"));
  assert.ok(has('pp$4.raiseRecoverable = pp$4.raise;'));
  // The message with which acorn reports an exhausted stack; the wrapper marks it as a limit.
  assert.ok(has('{ this.raise(this.start, "Not enough stack space to parse input"); }'));
  assert.ok(has('this.scopeStack.pop();'));
  // enterScope reads this.inModule, which the constructor sets before it opens the first scope.
  const lineOf = (text) => code.findIndex((line) => line.includes(text));
  assert.ok(lineOf('this.inModule = options.sourceType === "module";') > 0);
  assert.ok(lineOf('this.inModule = options.sourceType === "module";') < lineOf('this.scopeStack = [];'));
  assert.ok(has('BIND_VAR = 1,'));
  assert.ok(has('if (bindingType !== BIND_OUTSIDE) { this.declareName(expr.name, bindingType, expr.start); }'));
  assert.equal(code.filter((line) => line.includes('.declareName(')).length, 1);
  assert.ok(has('if (bindingType === BIND_LEXICAL) {'));
  assert.ok(has('} else if (bindingType === BIND_SIMPLE_CATCH) {'));
  assert.ok(has('} else if (bindingType === BIND_FUNCTION) {'));
  // parseLabeledStatement is answered by the wrapper with a set for the duplicate check; these
  // are the lines of acorn's method that it repeats.
  assert.ok(has('pp$8.parseLabeledStatement = function(node, maybeName, expr, context) {'));
  assert.ok(has('if (label.name === maybeName)'));
  assert.ok(has("{ this.raise(expr.start, \"Label '\" + maybeName + \"' is already declared\");"));
  assert.ok(has('var kind = this.type.isLoop ? "loop" : this.type === types$1._switch ? "switch" : null;'));
  assert.ok(has('if (label$1.statementStart === node.start) {'));
  assert.ok(has('label$1.statementStart = this.start;'));
  assert.ok(has('label$1.kind = kind;'));
  assert.ok(has('this.labels.push({name: maybeName, kind: kind, statementStart: this.start});'));
  assert.ok(has('node.body = this.parseStatement(context ? context.indexOf("label") === -1 ? context + "label" : context : "label");'));
  assert.ok(has('return this.finishNode(node, "LabeledStatement")'));
  assert.ok(has('var loopLabel = {kind: "loop"}, switchLabel = {kind: "switch"};'));
  // The methods the wrapper counts steps in, and the \u{ search it repeats with a remembered
  // answer. The four statements that put a loop or switch entry on the label list are the
  // ones in which the wrapper checks the label limit.
  assert.ok(has('pp.nextToken = function() {'));
  assert.ok(has('pp$2.finishNode = function(node, type) {'));
  assert.ok(has('pp$2.finishNodeAt = function(node, type, pos, loc) {'));
  assert.ok(has('pp$7.checkLValSimple = function(expr, bindingType, checkClashes) {'));
  assert.ok(has('var codePos = ++this.pos;'));
  assert.ok(has('code = this.readHexChar(this.input.indexOf("}", this.pos) - this.pos);'));
  assert.ok(has('if (code > 0x10FFFF) { this.invalidStringToken(codePos, "Code point out of bounds"); }'));
  assert.equal(code.filter((line) => line.includes('this.input.indexOf("}"')).length, 1);
  assert.ok(has('pp$8.parseDoStatement = function(node) {'));
  assert.ok(has('pp$8.parseForStatement = function(node) {'));
  assert.ok(has('pp$8.parseWhileStatement = function(node) {'));
  assert.ok(has('pp$8.parseSwitchStatement = function(node) {'));
  assert.equal(code.filter((line) => line.includes('this.labels.push(loopLabel);')).length, 3);
  assert.equal(code.filter((line) => line.includes('this.labels.push(switchLabel);')).length, 1);
  // The two stacks whose depth the wrapper limits besides the scope stack: one entry per open
  // class body, and one per open label, loop or switch statement of the current function body.
  assert.ok(has('this.privateNameStack.push(element);'));
  assert.ok(has('var privateNameMap = this.enterClassBody();'));
  assert.equal(code.filter((line) => line.includes('this.labels.push(')).length, 5);
  assert.equal(code.filter((line) => line.includes('this.labels = [];')).length, 3);
  // enterScope pushes exactly one new scope, whose lists the wrapper replaces.
  assert.ok(has('this.scopeStack.push(new Scope(flags));'));
  // The two walks down the scope stack that the wrapper answers from what it noted in
  // enterScope: SCOPE_ARROW is 16 and SCOPE_CLASS_FIELD_INIT is 512 there, and a scope's flags
  // are set once.
  assert.ok(has('SCOPE_ARROW = 16,'));
  assert.ok(has('SCOPE_CLASS_FIELD_INIT = 512,'));
  assert.ok(has('if (scope.flags & (SCOPE_VAR | SCOPE_CLASS_FIELD_INIT | SCOPE_CLASS_STATIC_BLOCK)) { return scope }'));
  assert.ok(has('if (scope.flags & (SCOPE_VAR | SCOPE_CLASS_FIELD_INIT | SCOPE_CLASS_STATIC_BLOCK) &&'));
  assert.ok(has('!(scope.flags & SCOPE_ARROW)) { return scope }'));
  assert.ok(!code.some((line) => /flags\s{0,2}[|&^]=/.test(line)));

  // Every use of the three name lists. The wrapper's lists implement push and indexOf, and only
  // the lexical list is an array whose element 0 can be read. A var list must only ever be asked
  // whether indexOf is -1, because the wrapper does not return the first index there.
  const uses = new Set();
  for (const line of code) {
    for (const match of line.matchAll(/\.(lexical|functions|var)\b/g)) {
      const tail = line.slice(match.index + match[0].length, match.index + match[0].length + 40);
      let use = 'other: ' + tail;
      if (tail.startsWith(' = [];')) use = 'new';
      else if (/^\.indexOf\((?:name|id\.name)\) (?:> -1|=== -1)/.test(tail)) use = 'indexOf compared with -1';
      else if (tail.startsWith('.push(name);')) use = 'push';
      else if (tail.startsWith('[0] === name')) use = 'element 0';
      uses.add(match[1] + ': ' + use);
    }
  }
  assert.deepEqual([...uses].sort(), [
    'functions: indexOf compared with -1',
    'functions: new',
    'functions: push',
    'lexical: element 0',
    'lexical: indexOf compared with -1',
    'lexical: new',
    'lexical: push',
    'var: indexOf compared with -1',
    'var: new',
    'var: push',
  ]);
});
