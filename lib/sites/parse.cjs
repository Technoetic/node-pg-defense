'use strict';

// Parses JavaScript, TypeScript, JSX and TSX for the list of SQL-building places. The codemod keeps its own
// parser (lib/js-parse.cjs): an automatic edit must not depend on a parser that repairs errors.

const { parse: babelParse } = require('../../vendor/babel-parser.cjs');
const { isStackFull } = require('../internal-errors.cjs');

const COMMON = {
  sourceType: 'unambiguous',
  allowReturnOutsideFunction: true,
  allowAwaitOutsideFunction: true,
  allowSuperOutsideMethod: true,
  allowUndeclaredExports: true,
  allowNewTargetOutsideFunction: true,
  allowImportExportEverywhere: true,
  errorRecovery: true,
  attachComment: false,
  createParenthesizedExpressions: false,
};
const JS = ['decoratorAutoAccessors', 'explicitResourceManagement', 'importAttributes', 'classStaticBlock'];
const OLD = 'decorators-legacy'; // allows a decorator on a parameter, as NestJS and TypeORM need it
const NEW = 'decorators'; // allows export in front of the decorator

function pluginSets(file) {
  if (/\.tsx$/i.test(file)) return [['typescript', 'jsx', OLD, ...JS], ['typescript', 'jsx', NEW, ...JS]];
  if (/\.[cm]?ts$/i.test(file)) return [['typescript', OLD, ...JS], ['typescript', NEW, ...JS]];
  return [['jsx', OLD, ...JS], ['jsx', ['flow', { all: true }], OLD, ...JS], ['jsx', NEW, ...JS]];
}

// A node keeps the first and last line only. Offsets, columns and the position objects are dropped, because
// the trees of a whole package are held in memory at the same time. A call keeps the offset of its end in the
// file: no other call ends there, and the codemod names the calls that it edits in the same way.
function compact(root, cut) {
  const stack = [root];
  let nodes = 0;
  while (stack.length) {
    const node = stack.pop();
    nodes++;
    const loc = node.loc;
    if (loc) {
      if (node.type === 'CallExpression') node.at = node.end + cut;
      node.start = loc.start.line;
      node.end = loc.end.line;
      node.loc = undefined;
    }
    if (node.extra) node.extra = undefined;
    if (node.errors) node.errors = undefined;
    // function (this: Builder, name) of TypeScript: `this` is only a type there, and no argument arrives for it.
    if (Array.isArray(node.params) && node.params[0]?.type === 'Identifier' && node.params[0].name === 'this') node.params.shift();
    for (const key in node) {
      const value = node[key];
      if (value === null || typeof value !== 'object') continue;
      if (Array.isArray(value)) {
        for (const child of value) if (child && typeof child.type === 'string') stack.push(child);
      } else if (typeof value.type === 'string' && key !== 'loc') stack.push(value);
    }
  }
  return nodes;
}

function parseModule(text, file) {
  let failure = null;
  let fault = null;
  const cut = text.startsWith('\ufeff') ? 1 : 0;
  if (cut) text = text.slice(cut); // a hashbang is only one at the very start
  for (const plugins of pluginSets(file)) {
    let program;
    try {
      program = babelParse(text, { ...COMMON, plugins }).program;
    } catch (error) {
      if (error && error.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') throw error;
      // Any other error is a fault of the parser. The text may well be in order then, so it has no syntax error as long
      // as no set of plugins could read it.
      if (error instanceof SyntaxError || isStackFull(error)) failure ??= error;
      else fault ??= { error };
      continue;
    }
    program.comments = undefined;
    return { program, nodes: compact(program, cut), error: null };
  }
  if (fault) throw fault.error;
  return { program: null, nodes: 0, error: failure };
}

// Every node of a program, with the one around it and the key under which it stands there.
function* nodesOf(program) {
  const stack = [[program, null, null]];
  while (stack.length) {
    const found = stack.pop();
    yield found;
    const [node] = found;
    for (const key in node) {
      const value = node[key];
      if (value === null || typeof value !== 'object') continue;
      if (Array.isArray(value)) {
        for (const child of value) if (child && typeof child.type === 'string') stack.push([child, node, key]);
      } else if (typeof value.type === 'string') stack.push([value, node, key]);
    }
  }
}

const isType = ({ importKind, exportKind }) => /^type/.test(importKind ?? exportKind ?? '');

// What the code of a file loads, without what it takes types from. null when the file cannot be parsed.
function importsOf(text, file) {
  const { program } = parseModule(text, file);
  if (!program) return null;
  const out = new Set();
  for (const [node] of nodesOf(program)) {
    const { type, specifiers: names = [] } = node;
    let from = null;
    if (type === 'CallExpression') from = node.callee.type === 'Import' || node.callee.name === 'require' ? node.arguments[0] : null;
    else if (type === 'TSImportEqualsDeclaration') from = node.moduleReference.expression; // import a = require('b')
    else if (type === 'ImportDeclaration' || type === 'ExportNamedDeclaration' || type === 'ExportAllDeclaration') from = node.source;
    if (from?.type === 'StringLiteral' && !isType(node) && !(names.length && names.every(isType))) out.add(from.value);
  }
  return out;
}

module.exports = { parseModule, importsOf, nodesOf };
