'use strict';

// A fixed, synthetic corpus. Neither this command nor the comparison parser takes project input.
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { parse } = require('@typescript-eslint/typescript-estree');
const { inspectJsSecurity } = require('../../lib/js-scan.cjs');
const { runDefense } = require('../pg-defense.cjs');

const original = [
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
    control: '36', expected: true,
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

function tlsVariant(id, body, expected) {
  return {
    id, control: '36', expected,
    js: 'function options() { ' + body + ' }',
    ts: 'function options(): unknown { ' + body + ' }',
  };
}

const heldOut = [
  tlsVariant('client-multiline', 'return new Client({\n  application_name: "fixture",\n  ssl: false,\n});', true),
  tlsVariant('pool-with-comment', 'return new Pool({\n  // Fixture connection options\n  ssl: false,\n  max: 4,\n});', true),
  tlsVariant('client-tls-enabled', 'return new Client({\n  ssl: true,\n});', false),
  tlsVariant('pool-certificate-check', 'return new Pool({\n  ssl: { rejectUnauthorized: true },\n});', false),
  tlsVariant('unrelated-options', 'const client = new Pool({ max: 4 });\nconst preferences = { ssl: false };\nreturn client;', false),
];
const pairs = [
  ...original.map((pair) => ({ cohort: 'original', ...pair })),
  ...heldOut.map((pair) => ({ cohort: 'held-out', ...pair })),
];
const incomplete = 'const placeholder:';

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

// Up to v0.33.0 the report asked for a review of each TypeScript file. Since v0.34.0 it says once for all of them that
// the rules outside the SQL list compare words only, and counts the files.
function asksForReview(report, file, forFile) {
  const { overview } = report;
  return forFile.some((finding) =>
    finding.control === '01' && /could not be parsed|require a project-aware review/.test(finding.message)) ||
    (file.endsWith('.ts') && overview?.filesReadByKind.typescript > 0 &&
      overview.doesNotFollow.includes('typescript_syntax_outside_the_sql_list'));
}

function measure(report, id, extension, source, control) {
  const file = id + '.' + extension;
  const scan = inspectJsSecurity(source, file);
  const forFile = report.findings.filter((finding) => finding.file === file);
  const review = asksForReview(report, file, forFile);
  const flagged = forFile.some((finding) => finding.control === control);
  return { analysis: scan.parsed ? 'ast' : 'line-fallback', flagged, review };
}

function measurePair(report, pair) {
  const jsTree = referenceTree(pair.js, 'js');
  const tsTree = referenceTree(pair.ts, 'ts');
  assert.ok(runtimeShape(jsTree) === runtimeShape(tsTree), pair.id + ' runtime syntax');
  const js = measure(report, pair.id, 'js', pair.js, pair.control);
  const ts = measure(report, pair.id, 'ts', pair.ts, pair.control);
  assert.equal(js.analysis, 'ast', pair.id);
  return {
    id: pair.id, control: pair.control, cohort: pair.cohort, expected: pair.expected, js, ts,
    comparison: js.flagged === ts.flagged ? 'match' : 'coverage-gap',
  };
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

// Store the observed v0.7.0 decisions independently of the expected labels.
function snapshot(results, invalid) {
  const sources = pairs.map(({ cohort, id, control, expected, js, ts }) => [cohort, id, control, expected, js, ts]);
  function observed(extension, field) {
    return results.filter((row) => row[extension][field]).map((row) => row.id);
  }
  return {
    corpusSha256: createHash('sha256').update(JSON.stringify([sources, incomplete])).digest('hex'),
    cases: results.map((row) => row.id),
    flagged: { js: observed('js', 'flagged'), ts: observed('ts', 'flagged') },
    review: { js: observed('js', 'review'), ts: observed('ts', 'review') },
    incomplete: invalid,
  };
}

function compare(result, baseline) {
  for (const ext of ['js', 'ts']) {
    const scan = result[ext];
    scan.baseline = {
      flagged: baseline.flagged[ext].includes(result.id),
      review: baseline.review[ext].includes(result.id),
    };
    if (result.expected && scan.flagged) {
      scan.outcome = scan.baseline.flagged ? 'retained-detection' : 'new-detection';
    } else if (result.expected) {
      scan.outcome = 'miss';
    } else {
      scan.outcome = scan.flagged ? 'false-positive' : 'clear';
    }
    scan.reviewLost = scan.baseline.review && !scan.review;
  }
}

function summarize(rows) {
  function score(read) {
    let matchedPairs = 0;
    let missedTs = 0;
    let falsePositiveTs = 0;
    for (const row of rows) {
      const js = read(row.js);
      const ts = read(row.ts);
      if (js.flagged === ts.flagged) matchedPairs++;
      if (row.expected && !ts.flagged) missedTs++;
      if (!row.expected && ts.flagged) falsePositiveTs++;
    }
    return { matchedPairs, missedTs, falsePositiveTs };
  }
  return {
    pairs: rows.length,
    expectedDetections: rows.filter((row) => row.expected).length,
    benignControls: rows.filter((row) => !row.expected).length,
    baseline: score((scan) => scan.baseline),
    candidate: score((scan) => scan),
    newDetectionsTs: rows.filter((row) => row.ts.outcome === 'new-detection').length,
    baselineReviewsTs: rows.filter((row) => row.ts.baseline.review).length,
    retainedReviewsTs: rows.filter((row) => row.ts.baseline.review && row.ts.review).length,
  };
}

function summarizeControl(rows) {
  function byLanguage(ext) {
    const count = (predicate) => rows.filter((row) => predicate(row[ext], row)).length;
    return {
      missedEvidence: count((scan, row) => row.expectedEvidence && !scan.evidence),
      falsePositiveEvidence: count((scan, row) => !row.expectedEvidence && scan.evidence),
      missedFindings: count((scan, row) => row.expected && !scan.flagged),
      falsePositiveFindings: count((scan, row) => !row.expected && scan.flagged),
      ast: count((scan) => scan.analysis === 'ast'),
      lineFallback: count((scan) => scan.analysis === 'line-fallback'),
      manualReviews: count((scan) => scan.review),
    };
  }
  return {
    pairs: rows.length,
    expectedEvidence: rows.filter((row) => row.expectedEvidence).length,
    expectedFindings: rows.filter((row) => row.expected).length,
    matchedEvidence: rows.filter((row) => row.js.evidence === row.ts.evidence).length,
    matchedFindings: rows.filter((row) => row.js.flagged === row.ts.flagged).length,
    js: byLanguage('js'),
    ts: byLanguage('ts'),
  };
}

function checkControlPairs(root, failures) {
  // Keep the v0.7.0 comparison independent of this corpus, including on a historical checkout.
  const fixtures = require('./control-pairs.cjs');
  const corpusSha256 = createHash('sha256').update(JSON.stringify(fixtures)).digest('hex');
  assert.equal(corpusSha256, '77501d2311045447fbea8cd9380d2c1b9ba4b8a8b96031476a2ebacc1f73213a',
    'control pair sources and labels');
  const results = [];
  for (const pair of fixtures) {
    // A control reports at most five locations. Isolate each pair so the cap
    // cannot hide matches from later files or get mistaken for a test miss.
    const project = path.join(root, pair.id);
    fs.mkdirSync(project);
    fs.copyFileSync(path.join(root, 'package.json'), path.join(project, 'package.json'));
    for (const ext of ['js', 'ts']) fs.writeFileSync(path.join(project, pair.id + '.' + ext), pair[ext]);
    const report = runDefense('check', project);
    assert.equal(report.summary.scannedFiles, 3, pair.id + ' scanned files');
    assert.equal(report.summary.skippedFiles, 0, pair.id + ' skipped files');
    assert.equal(report.summary.plannedEdits, 0, pair.id + ' unexpected edit');
    assert.equal(report.overview.filesReadByKind.typescript, 1, pair.id + ' TypeScript files');
    const row = measurePair(report, pair);
    row.expectedEvidence = pair.expectedEvidence;
    const control = report.controls.find((item) => item.id === pair.control);
    assert.ok(control, 'missing control ' + pair.control);
    for (const ext of ['js', 'ts']) {
      const file = pair.id + '.' + ext;
      const scan = row[ext];
      scan.evidence = control.evidence.some((location) => location.file === file);
      if (scan.evidence !== pair.expectedEvidence) failures.push(file + (scan.evidence ? ' unexpected' : ' missing') + ' evidence');
      if (scan.flagged !== pair.expected) failures.push(file + (scan.flagged ? ' unexpected' : ' missing') + ' finding');
      if (scan.review !== (ext === 'ts')) failures.push(file + (scan.review ? ' unexpected' : ' missing') + ' review');
      if (scan.analysis !== (ext === 'ts' ? 'line-fallback' : 'ast')) failures.push(file + ' changed analysis mode');
    }
    row.evidenceComparison = row.js.evidence === row.ts.evidence ? 'match' : 'coverage-gap';
    results.push(row);
  }
  const groups = {};
  for (const control of new Set(results.map((row) => row.control))) {
    groups[control] = summarizeControl(results.filter((row) => row.control === control));
  }
  return { corpusSha256, groups, total: summarizeControl(results), pairs: results };
}

function main(args) {
  assert.ok(args.length === 0 || (args.length === 1 && args[0] === '--check-baseline'),
    'Usage: node scripts/ts-coverage/verify.cjs [--check-baseline]');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-ts-coverage-'));
  try {
    fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ name: 'fixture', dependencies: { pg: '8' } }));
    for (const pair of pairs) {
      for (const extension of ['js', 'ts']) {
        fs.writeFileSync(path.join(root, pair.id + '.' + extension), pair[extension]);
      }
    }
    fs.writeFileSync(path.join(root, 'incomplete.ts'), incomplete);
    const report = runDefense('check', root);
    if (report.overview) assert.equal(report.overview.filesReadByKind.typescript, pairs.length + 1, 'TypeScript files');
    const results = pairs.map((pair) => measurePair(report, pair));
    assert.throws(() => referenceTree(incomplete, 'ts'));
    const invalid = measure(report, 'incomplete', 'ts', incomplete, '36');
    assert.equal(invalid.analysis, 'line-fallback');
    assert.equal(invalid.review, true, 'incomplete missing review');
    assert.equal(invalid.flagged, false, 'incomplete unexpected TLS finding');
    const wrappers = checkWrappers();
    const observations = snapshot(results, invalid);
    const baseline = require('./baseline-v0.7.0.json');
    assert.equal(observations.corpusSha256, baseline.observations.corpusSha256, 'baseline fixture digest');
    assert.deepEqual(observations.cases, baseline.observations.cases, 'baseline case IDs');
    if (args[0] === '--check-baseline') {
      assert.deepEqual(observations, baseline.observations, 'recorded release observations');
      console.log('Reproduced ' + baseline.version + ' decisions for ' + results.length + ' pairs.');
      return;
    }
    const failures = [];
    for (const row of results) {
      compare(row, baseline.observations);
      for (const ext of ['js', 'ts']) {
        const scan = row[ext];
        if (scan.flagged !== row.expected) failures.push(row.id + '.' + ext + ' ' + scan.outcome);
        if (scan.reviewLost || (scan.analysis === 'line-fallback' && !scan.review)) {
          failures.push(row.id + '.' + ext + ' missing review');
        }
      }
    }
    const groups = {};
    for (const cohort of ['original', 'held-out']) {
      groups[cohort] = summarize(results.filter((row) => row.cohort === cohort));
    }
    const controlPairs = checkControlPairs(root, failures);
    console.log(JSON.stringify({
      baseline: { version: baseline.version, commit: baseline.commit, corpusSha256: observations.corpusSha256 },
      groups,
      pairs: results,
      controlPairs,
      referenceSyntaxRejected: { id: 'incomplete', analysis: invalid.analysis, status: 'unknown', review: invalid.review },
      wrappers,
    }, null, 2));
    if (failures.length) {
      console.error('Coverage regression: ' + failures.join(', '));
      process.exitCode = 1;
    }
  } finally {
    fs.rmSync(root, { force: true, recursive: true });
  }
}

if (require.main === module) main(process.argv.slice(2));
