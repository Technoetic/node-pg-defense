'use strict';

// The default report folds the warnings of the post-quantum controls. What is wrong today without any
// quantum computer must not disappear there, so every text that may be folded stands in a list. A new or
// changed text fails here until somebody has read it and put it into the list or into ORDINARY_CRYPTO.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { parse } = require('../lib/js-parse.cjs');
const { isPostQuantum } = require('../lib/controls.cjs');
const { kindOf } = require('../lib/warning-kind.cjs');

const SCANNERS = ['pqc-scan', 'config-scan', 'js-scan', 'sql-scan', 'advisories', 'refactor'];
const LIST = path.join(__dirname, 'fixtures/folded-texts.json');
// Enough to tell the texts apart; the rest of a text can be improved without an entry here.
const LENGTH = 70;

function* nodesOf(node) {
  yield node;
  for (const value of Object.values(node)) {
    for (const child of Array.isArray(value) ? value : [value]) if (child && typeof child.type === 'string') yield* nodesOf(child);
  }
}

// Every string that an expression of the scanners' source can become. {} stands for a part that depends on
// the scanned file, null for something that is no text.
function textsOf(node, names, depth = 0) {
  const inner = (n) => textsOf(n, names, depth + 1);
  if (!node || depth > 6) return [null];
  if (node.type === 'Literal') return [typeof node.value === 'string' ? node.value : null];
  if (node.type === 'TemplateLiteral') {
    let out = [''];
    node.quasis.forEach((quasi, i) => {
      out = out.map((text) => text + quasi.value.cooked);
      const part = node.expressions[i];
      if (!part) return;
      const values = part.type === 'Identifier' && names.has(part.name) ? inner(part) : [null];
      out = out.flatMap((text) => values.map((value) => text + (value ?? '{}')));
    });
    return out;
  }
  if (node.type === 'ConditionalExpression') return [...inner(node.consequent), ...inner(node.alternate)];
  if (node.type === 'Identifier' && names.has(node.name)) return inner(names.get(node.name));
  if (node.type === 'CallExpression' && node.callee.type === 'Identifier' && names.has(node.callee.name)) return inner(names.get(node.callee.name));
  if (node.type === 'ArrowFunctionExpression' && node.body.type !== 'BlockStatement') return inner(node.body);
  if (node.type === 'FunctionDeclaration' || node.type === 'ArrowFunctionExpression')
    return [...nodesOf(node.body)].filter((n) => n.type === 'ReturnStatement').flatMap((n) => inner(n.argument));
  return [null];
}

// The calls add('39', line, message, detail) of one scanner for the post-quantum controls.
function warningsIn(name) {
  const source = fs.readFileSync(path.join(__dirname, `../lib/${name}.cjs`), 'utf8');
  const nodes = [...nodesOf(parse(source, { ecmaVersion: 'latest', sourceType: 'script', locations: true }))];
  const names = new Map();
  for (const n of nodes) {
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init) names.set(n.id.name, n.init);
    if (n.type === 'FunctionDeclaration') names.set(n.id.name, n);
  }
  const calls = nodes.filter((n) => n.type === 'CallExpression' && n.arguments[0]?.type === 'Literal' && /^\d\d$/.test(n.arguments[0].value));
  return calls.map(({ arguments: [control, line, message], loc }) => ({
    control: control.value,
    line,
    at: `lib/${name}.cjs:${loc.start.line}`,
    texts: textsOf(message, names).filter((text) => text !== null),
  }));
}

const warnings = SCANNERS.flatMap(warningsIn);

test('every text that the default report may fold has been read and stands in the list', () => {
  const folded = {};
  for (const { control, texts, at } of warnings.filter((w) => isPostQuantum(w.control))) {
    assert.ok(texts.length, `${at}: the text of this warning cannot be read from the source`);
    for (const text of texts) {
      if (kindOf({ control, message: text }) === 'post_quantum') (folded[control] ??= new Set()).add(text.slice(0, LENGTH));
    }
  }
  const found = Object.fromEntries(Object.entries(folded).map(([control, texts]) => [control, [...texts].sort()]));
  assert.deepEqual(found, JSON.parse(fs.readFileSync(LIST, 'utf8')));
});

test('no warning is written without a line', () => {
  assert.ok(warnings.length > 200);
  for (const { line, at } of warnings) assert.notEqual(line.type === 'Literal' && line.value, 0, at);
});
