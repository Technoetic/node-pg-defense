'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const { analyzeSource } = require('../lib/refactor.cjs');

const prefix = "const {Pool} = require('pg'); const db = new Pool();\n";
const select = "db.query(`SELECT p.id, p.email FROM app.people AS p WHERE p.email = '${email}'`)";

function apply(source, filename = 'api.cjs') {
  const result = analyzeSource(source, filename);
  let transformed = source;
  for (const edit of [...result.edits].reverse()) {
    transformed = transformed.slice(0, edit.start) + edit.replacement + transformed.slice(edit.end);
  }
  return { ...result, transformed };
}

test('converts a proven pg equality and preserves surrounding source and line offsets', () => {
  const source = prefix + select + '; // keeps this comment\r\n';
  const out = apply(source);
  assert.equal(out.edits.length, 1);
  assert.equal(out.edits[0].line, 2);
  assert.equal(out.edits[0].control, '01');
  assert.match(out.transformed, /p\.email = \$1/);
  assert.ok(out.transformed.endsWith('; // keeps this comment\r\n'));
  assert.deepEqual(apply(out.transformed).edits, []);
  assert.deepEqual(apply(out.transformed).findings, []);
});

test('recognizes exact CommonJS and ESM pg bindings with constructor aliases', () => {
  for (const [name, declaration] of [
    ['app.cjs', "const driver = require('pg'); const db = new driver.Client();"],
    ['app.cjs', "const {Client: Conn} = require('pg'); const db = new Conn();"],
    ['app.cjs', "const Connection = require('pg').Client; const db = new Connection();"],
    ['app.mjs', "import { Pool as P } from 'pg'; const db = new P();"],
    ['app.mjs', "import driver from 'pg'; const db = new driver.Pool();"],
    ['app.mjs', "import * as driver from 'pg'; const db = new driver.Client();"],
  ]) {
    const out = apply(declaration + '\nasync function lookup(email) { return ' + select + '; }', name);
    assert.equal(out.edits.length, 1, declaration);
  }
});

test('actual transformed call binds once in order and keeps template string coercion', () => {
  const original =
    prefix + "db.query(`SELECT * FROM people WHERE a = '${input.first}' AND b = '${input.second}'`);";
  const out = apply(original);
  assert.equal(out.edits.length, 1);
  for (const [first, second] of [
    [null, undefined],
    [42, "O'Reilly"],
    [{ toString: () => 'hello' }, 'end'],
  ]) {
    const order = [];
    const calls = [];
    class Pool {
      query(...args) {
        calls.push(args);
      }
    }
    const input = {
      get first() {
        order.push('first');
        return first;
      },
      get second() {
        order.push('second');
        return second;
      },
    };
    vm.runInNewContext(out.transformed, { require: () => ({ Pool }), input });
    assert.deepEqual(order, ['first', 'second']);
    assert.equal(calls[0][0], 'SELECT * FROM people WHERE a = $1 AND b = $2');
    assert.deepEqual(Array.from(calls[0][1]), [String(first), String(second)]);
  }
});

test('unknown dialects, shadowing, receiver escapes and method modifications stay unchanged', () => {
  const cases = [
    "const { Pool } = require('another-driver'); const db = new Pool(); " + select,
    'const Pool = class {}; const db = new Pool(); ' + select,
    prefix + 'function lookup(db) { return ' + select + '; }',
    prefix + 'function change(require) {} ' + select,
    prefix + 'const shared = db; ' + select,
    prefix + 'hook(db); ' + select,
    prefix + 'module.exports = db; ' + select,
    prefix + 'db.query = replacement; ' + select,
    prefix + 'db[method](); ' + select,
    prefix + 'Pool.prototype.query = replacement; ' + select,
    prefix + "Object.defineProperty(db, 'query', options); " + select,
    "import { Pool } from 'pg'; export const db = new Pool(); " + select,
    "const wrapper = require('pg-wrapper'); const db = new wrapper.Pool(); " + select,
    prefix + 'eval(code); ' + select,
  ];
  for (const source of cases) assert.deepEqual(apply(source, 'app.js').edits, [], source);
});

test('reports unsupported SQL positions and complex calls for review', () => {
  const templates = [
    '`SELECT id FROM ${table}`',
    '`SELECT id FROM people ORDER BY ${sort}`',
    "`SELECT id FROM people WHERE name LIKE '%${name}%'`",
    "`SELECT id FROM people WHERE name=E'${name}'`",
    "`SELECT id FROM people WHERE name = '${name}' /* note */`",
    "`SELECT id FROM people WHERE name = '${name}' AND id = $1`",
    "`SELECT id FROM people WHERE name = '${format(name)}'`",
    "`SELECT id FROM people WHERE name = '\\n${name}'`",
    "`SELECT id FROM people WHERE name = '${name}'`, callback",
    '{ text: getText(), values: [name] }',
    "'SELECT id FROM people WHERE name = ' + name",
  ];
  for (const expression of templates) {
    const result = apply(prefix + 'db.query(' + expression + ');');
    assert.equal(result.edits.length, 0, expression);
    assert.ok(
      result.findings.some((f) => f.kind === 'review' && f.line === 2),
      expression,
    );
  }
});

test('parse errors and TypeScript give a notice instead of a warning, and ordinary fixed queries are quiet', () => {
  for (const [source, name] of [
    [prefix + select, 'x.ts'],
    ['const a = ;', 'x.cjs'],
  ]) {
    const result = apply(source, name);
    assert.equal(result.edits.length, 0);
    assert.equal(result.findings[0].kind, 'notice');
  }
  assert.deepEqual(apply(prefix + "db.query('SELECT id FROM example');").findings, []);
});

test('computed or optional query calls preserve code and explicitly require review', () => {
  for (const accessor of ["db['query']", 'db?.query', 'db.query?.']) {
    const src = prefix + select.replace('db.query', accessor);
    const out = apply(src);
    assert.equal(out.edits.length, 0, accessor);
    assert.ok(
      out.findings.some((f) => f.kind === 'review'),
      accessor,
    );
  }
});

test('a second pg instance must not obscure a change to the shared query prototype', () => {
  for (const sideEffect of [
    'const second = new Pool(); second.constructor.prototype.query = replacement;',
    'forward(new Pool());',
  ])
    assert.equal(apply(prefix + sideEffect + select).edits.length, 0);
});

test('does not reinterpret manually quoted values as literal bind values', () => {
  const preparations = [
    `const email = input.replaceAll("'", "''");`,
    `function prepare(s) { return s.replace(/'/g, "''"); } const email = prepare(input);`,
    `const email = input.split("'").join("''");`,
    `const email = escapeLiteral(input);`,
    `const email = helpers.quoteString(input);`,
    `const email = format('%L', input);`,
  ];
  for (const prep of preparations) {
    const out = apply(prefix + prep + select);
    assert.equal(out.edits.length, 0, prep);
    assert.ok(
      out.findings.some((f) => f.kind === 'review'),
      prep,
    );
  }
});

test('checks constructor option keys and refuses configurable receiver implementations', () => {
  const declaration = (options) =>
    "const {Pool} = require('pg'); const db = new Pool(" + options + ');';
  for (const options of [
    '{}',
    '{connectionString: process.env.DATABASE_URL, max: 3}',
    "{host: 'localhost', port: 5432, ssl: false}",
  ]) {
    assert.equal(apply(declaration(options) + select).edits.length, 1, options);
  }
  for (const options of [
    'options',
    '{Client: OtherClient}',
    '{query: other}',
    '{...options}',
    '{[key]: value}',
    '{connection: custom}',
    '{stream: custom}',
    '{get host() { return host; }}',
    'first, second',
  ]) {
    const out = apply(declaration(options) + select);
    assert.equal(out.edits.length, 0, options);
    assert.ok(
      out.findings.some((f) => f.kind === 'review'),
      options,
    );
  }
});
