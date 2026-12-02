'use strict';

// A fixed, synthetic corpus. Neither this command nor the comparison parser takes project input.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { parse } = require('@typescript-eslint/typescript-estree');
const { inspectJsSecurity } = require('../../lib/js-scan.cjs');
const { runDefense } = require('../pg-defense.cjs');

const pairs = [
  {
    id: 'same-line-tls',
    js: 'function options() { return new Pool({ ssl: false }); }',
    ts: 'function options(): unknown { return new Pool({ ssl: false }); }',
    control: '36', expected: true,
  },
  {
    id: 'multiline-tls',
    js: 'function options() { return new Pool({\n  ssl: false\n}); }',
    ts: 'function options(): unknown { return new Pool({\n  ssl: false\n}); }',
    control: '36', expected: true, knownFallbackGap: true,
  },
  {
    id: 'verified-tls',
    js: 'function options() { return new Pool({ ssl: { rejectUnauthorized: true } }); }',
    ts: 'function options(): unknown { return new Pool({ ssl: { rejectUnauthorized: true } }); }',
    control: '36', expected: false,
  },
  {
    id: 'fixed-binding',
    js: 'function lookup(id) { return db.query("SELECT $1::text", [id]); }',
    ts: 'function lookup(id: string) { return db.query("SELECT $1::text", [id]); }',
    control: '06', expected: false,
  },
  {
    id: 'extension-only',
    js: 'const client = new Pool({ ssl: false });',
    ts: 'const client = new Pool({ ssl: false });',
    control: '36', expected: true,
  },
];

function referenceTree(source, extension) {
  return parse(source, {
    filePath: 'fixture.' + extension,
    sourceType: 'module',
    project: false,
    projectService: false,
  });
}

// The corpus only adds parameter or return type annotations. Compare the remaining syntax
// to guard against accidentally measuring two programs with different runtime expressions.
function runtimeShape(tree) {
  return JSON.stringify(tree, (key, value) =>
    ['typeAnnotation', 'returnType', 'range', 'loc'].includes(key) ? undefined : value);
}

function measure(projectFindings, id, extension, source, control) {
  const file = id + '.' + extension;
  const scan = inspectJsSecurity(source, file);
  const forFile = projectFindings.filter((finding) => finding.file === file);
  const review = forFile.some((finding) =>
    finding.control === '01' && /could not be parsed|require a project-aware review/.test(finding.message));
  const flagged = scan.findings.some((finding) => finding.control === control);
  assert.equal(forFile.some((finding) => finding.control === control), flagged, id + ' public check');
  if (!scan.parsed) assert.equal(review, true, id + ' missing review');
  return { analysis: scan.parsed ? 'ast' : 'line-fallback', flagged, review };
}

function measurePair(projectFindings, pair) {
  const jsTree = referenceTree(pair.js, 'js');
  const tsTree = referenceTree(pair.ts, 'ts');
  assert.ok(runtimeShape(jsTree) === runtimeShape(tsTree), pair.id + ' runtime syntax');
  const js = measure(projectFindings, pair.id, 'js', pair.js, pair.control);
  const ts = measure(projectFindings, pair.id, 'ts', pair.ts, pair.control);
  assert.equal(js.analysis, 'ast', pair.id);
  assert.equal(js.flagged, pair.expected, pair.id);
  const knownGap = pair.knownFallbackGap && ts.analysis === 'line-fallback' && !ts.flagged;
  if (!knownGap) assert.equal(ts.flagged, pair.expected, pair.id);
  return { id: pair.id, control: pair.control, js, ts, comparison: knownGap ? 'coverage-gap' : 'match' };
}

// Model just a local, single-return wrapper for a designated fixture receiver. Positions are
// zero-based. Any indirect forwarding, extra statements, or transformed argument is unknown.
function wrapperPositions(source, extension) {
  const body = referenceTree(source, extension).body;
  if (body.length !== 1 || body[0].type !== 'FunctionDeclaration') return null;
  const fn = body[0];
  if (fn.body.body.length !== 1 || fn.body.body[0].type !== 'ReturnStatement') return null;
  const call = fn.body.body[0].argument;
  if (call?.type !== 'CallExpression' || call.optional || call.arguments.length !== 2) return null;
  const member = call.callee;
  if (member.type !== 'MemberExpression' || member.computed || member.optional ||
      member.object.type !== 'Identifier' || member.object.name !== 'fixtureDb' ||
      member.property.type !== 'Identifier' || member.property.name !== 'query') return null;
  if (!fn.params.every((param) => param.type === 'Identifier') ||
      fn.params.some((param) => param.name === 'fixtureDb')) return null;
  const names = fn.params.map((param) => param.name);
  const positions = call.arguments.map((arg) => arg.type === 'Identifier' ? names.indexOf(arg.name) : -1);
  if (positions.includes(-1) || positions[0] === positions[1]) return null;
  return { sqlParameter: positions[0], bindingsParameter: positions[1] };
}

function checkWrappers() {
  const wrappers = [
    {
      js: 'function run(values, text) { return fixtureDb.query(text, values); }',
      ts: 'function run(values: string[], text: string) { return fixtureDb.query(text, values); }',
      expected: { sqlParameter: 1, bindingsParameter: 0 },
    },
    {
      js: 'function run(text, values) { return fixtureDb.query(text, values); }',
      ts: 'function run(text: string, values: string[]) { return fixtureDb.query(text, values); }',
      expected: { sqlParameter: 0, bindingsParameter: 1 },
    },
    {
      js: 'function run(text, values) { return otherRun(text, values); }',
      ts: 'function run(text: string, values: string[]) { return otherRun(text, values); }',
      expected: null,
    },
  ];
  let resolved = 0;
  for (const wrapper of wrappers) {
    for (const extension of ['js', 'ts']) {
      assert.deepEqual(wrapperPositions(wrapper[extension], extension), wrapper.expected);
    }
    if (wrapper.expected) resolved++;
  }
  return { resolvedPairs: resolved, unknownPairs: wrappers.length - resolved };
}

function main() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-ts-coverage-'));
  try {
    fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ name: 'fixture', dependencies: { pg: '8' } }));
    for (const pair of pairs) {
      for (const extension of ['js', 'ts']) {
        fs.writeFileSync(path.join(root, pair.id + '.' + extension), pair[extension]);
      }
    }
    const incomplete = 'const placeholder:';
    fs.writeFileSync(path.join(root, 'incomplete.ts'), incomplete);
    const report = runDefense('check', root);
    const results = pairs.map((pair) => measurePair(report.findings, pair));
    assert.throws(() => referenceTree(incomplete, 'ts'));
    const invalid = measure(report.findings, 'incomplete', 'ts', incomplete, '36');
    assert.equal(invalid.analysis, 'line-fallback');
    const wrappers = checkWrappers();
    console.log(JSON.stringify({
      pairs: results,
      referenceSyntaxRejected: { id: 'incomplete', analysis: invalid.analysis, status: 'unknown', review: invalid.review },
      wrappers,
    }, null, 2));
  } finally {
    fs.rmSync(root, { force: true, recursive: true });
  }
}

if (require.main === module) main();
