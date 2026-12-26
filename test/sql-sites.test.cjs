'use strict';
// The list of the places where SQL text is built: which places of small packages are in it, and with which
// level. The packages stand in test/fixtures/sql-sites, each with what is right for it.
const assert = require('node:assert/strict');
const test = require('node:test');
const { listSqlSites } = require('../lib/sql-sites.cjs');
const { EMPTY } = require('../lib/sites/values.cjs');
const { APP, MANIFEST, readPackages, placesIn } = require('./fixtures/sql-sites/read.cjs');

const js = (path, ...lines) => ({ path, text: lines.join('\n') + '\n' });
const run = (...files) => listSqlSites([MANIFEST, ...files]);

function hasPlaces({ files, expected }) {
  const out = listSqlSites(files);
  assert.deepEqual(placesIn(out), expected);
  assert.deepEqual(out.problems, []);
  assert.equal(out.stats.complete, true);
}

for (const group of ['modules', 'checks', 'places', 'flow', 'shapes']) {
  test(`places of the packages in ${group}.txt`, async (t) => {
    for (const one of readPackages(group)) await t.test(one.name, () => hasPlaces(one));
  });
}

// The list is wrong for these packages today. They hold what is right.
const OPEN = readPackages('open');
test('packages whose places are not right yet', async (t) => {
  for (const one of OPEN) await t.test(one.name, { todo: true }, () => hasPlaces(one));
});

test('a place says where the value comes from and which call runs the text', () => {
  const { sites } = run(
    js('src/db.js', "const pool = new (require('pg').Pool)();", 'exports.run = (text) =>', '  pool.query(text);'),
    js('src/a.js', "const app = require('express')();", "const { run } = require('./db');", "app.get('/', (req) => {", '  const { sort } = req.query;', '  return run(`SELECT *', '    FROM t ORDER BY ${sort}`);', '});'),
  );
  assert.equal(sites.length, 1);
  const { via, runs, ...site } = sites[0];
  assert.deepEqual(site, {
    file: 'src/a.js', line: 6, endLine: 6, level: 'first', value: 'sort', source: 'req.query.sort', origin: 'request', place: 'ORDER BY',
    reason: 'comes from the request', note: null, through: null, kind: 'statement', certain: true,
  });
  assert.deepEqual([runs.file, runs.line], ['src/db.js', 3]);
  // The calls on the way, the nearest first.
  assert.equal(via[0], 'src/a.js:5');
});

test('a place to check names the function that was not read', () => {
  const { sites } = run(js('a.js', APP, "const { clean } = require('some-cleaner');", "app.get('/', (req) => pool.query('SELECT * FROM t WHERE a = ' + clean(req.query.a)));"));
  assert.deepEqual(sites.map((s) => [s.level, s.origin, s.through]), [['check', 'request', 'clean()']]);
});

test('a schema that is given to a package that was not read', () => {
  const list = (route) => run(js('a.js', APP, "const { z } = require('zod');", "const Joi = require('joi');", "const tools = require('some-tools');", route)).sites.map((s) => s.level);
  const behind = (check) => list("app.get('/', " + check + ', async (req) => pool.query(`SELECT * FROM t ORDER BY ${req.query.sort}`));');
  const names = "z.object({ sort: z.enum(['name', 'price']) })";
  // The package may refuse the request or only write a line about it.
  for (const check of [`tools.validateRequest({ query: ${names} })`, `tools(${names}, 'query')`, `tools.guard(z.object({ query: ${names}.partial(), body: z.object({}) }))`,
    "tools.create().query(Joi.object({ sort: Joi.valid('name', 'price') }))", "tools.validate({ query: { sort: Joi.string().valid('name', 'price') } })"]) assert.deepEqual(behind(check), ['check'], check);
  // It says nothing about the value, or it is about another part of the request.
  for (const check of ['tools.validateRequest({ query: z.object({ sort: z.string().min(1) }) })', `tools.validateRequest({ body: ${names} })`, `tools(${names}, 'body')`,
    'tools.guard(z.object({ query: z.object({ page: z.coerce.number() }) }))', 'tools.limit({ max: 100 })']) assert.deepEqual(behind(check), ['first'], check);
  // The schema of the rows of a database call.
  assert.deepEqual(list("app.get('/', async (req) => tools.query(`SELECT * FROM t ORDER BY ${req.query.sort}`, z.object({ id: z.number() })));"), ['first']);
});

// The pipe that the documentation of Nest shows. For some types it lets every value through.
test('a pipe that a package of Nest wrote itself', () => {
  const pipe = (end, start = 'if (!metatype || !this.toValidate(metatype)) return value;') => js('src/dto.pipe.ts', "import { PipeTransform, Injectable, ArgumentMetadata, BadRequestException } from '@nestjs/common';",
    "import { validate } from 'class-validator';", "import { plainToInstance } from 'class-transformer';", '@Injectable()', 'export class DtoPipe implements PipeTransform<any> {', '  async transform(value: any, { metatype }: ArgumentMetadata) {', '    ' + start,
    '    const object = plainToInstance(metatype, value);', '    const errors = await validate(object);', `    if (errors.length > 0) ${end}`, '    return value;', '  }', '  private toValidate(metatype: Function): boolean { return ![String, Boolean, Number, Array, Object].includes(metatype as any); }', '}');
  const levels = (check, ...pipeParts) => run(pipe(...pipeParts), js('src/items.controller.ts', "import { Controller, Get, Query } from '@nestjs/common';", "import { IsIn, IsString } from 'class-validator';", "import { Pool } from 'pg';", "import { DtoPipe } from './dto.pipe';",
    `class ListDto { ${check} sort: string; }`, "@Controller('items')", 'export class ItemsController {', '  private pool = new Pool();', '  @Get()', '  async list(@Query(new DtoPipe()) query: ListDto) { return (await this.pool.query(`SELECT * FROM t ORDER BY ${query.sort}`)).rows; }', '}')).sites.map((s) => s.level);
  const refuses = "throw new BadRequestException('Validation failed');";
  assert.deepEqual(levels("@IsIn(['name', 'price'])", refuses), ['check']);
  assert.deepEqual(levels("@IsIn(['name', 'price'])", refuses, ''), ['low']);
  assert.deepEqual(levels('@IsString()', refuses), ['first']);
  assert.deepEqual(levels("@IsIn(['name', 'price'])", 'console.warn(errors);'), ['first']);
  // This list is shared by all values.
  assert.equal(EMPTY.length, 0);
});

test('a check that the package adds to express-validator', () => {
  const list = (check) => run(js('a.js', APP, "const { ExpressValidator } = require('express-validator');", "const own = new ExpressValidator({ isKnownColumn: (v) => ['name'].includes(v) });", `app.get('/', ${check}, async (req) => {`,
    '  if (!own.validationResult(req).isEmpty()) return;', '  pool.query(`SELECT * FROM t ORDER BY ${req.query.sort}`);', '});')).sites.map((s) => s.level);
  assert.deepEqual(list("own.query('sort').isKnownColumn()"), ['check']);
  assert.deepEqual(list("own.query('sort').isIn(['name'])"), ['low']);
  assert.deepEqual(list("own.query('sort').notEmpty()"), ['first']);
});

test('text that is composed and not seen in a call stays in the list', () => {
  const { sites } = run(js('a.js', "exports.text = (name) => `SELECT * FROM t WHERE name = '${name}'`;"));
  assert.deepEqual(placesIn({ sites }), [['a.js', 1, 'check', 'name', 'a value between quotes']]);
  assert.equal(sites[0].runs, null);
  assert.match(sites[0].note, /was not found/);
});

test('an argument that a database function puts into SQL text', () => {
  const sql = { path: 'db/find.sql', text: "CREATE FUNCTION find_items(p_id int, p_sort text) RETURNS SETOF items LANGUAGE plpgsql AS $$\nBEGIN\n  RETURN QUERY EXECUTE 'SELECT * FROM items ORDER BY ' || p_sort;\nEND $$;\n" };
  const call = (second) => run(sql, js('a.js', APP, "app.get('/', (req) => pool.query('SELECT * FROM find_items($1, $2)', [req.query.id, " + second + ']));'));
  const open = call('req.query.sort').sites;
  assert.deepEqual(placesIn({ sites: open }), [['a.js', 2, 'first', 'req.query.sort', 'an argument of find_items()']]);
  assert.match(open[0].note, /db\/find\.sql:3/);
  // Fixed text in every call: the place in the function is not open any more.
  assert.deepEqual(placesIn(call("'name'")), [['db/find.sql', 3, 'low', 'p_sort', 'ORDER BY']]);
  // Without a call nobody knows what the function gets.
  assert.deepEqual(placesIn(run(sql)), [['db/find.sql', 3, 'check', 'p_sort', 'ORDER BY']]);
});

test('a file that cannot be parsed is named, and the others are read', () => {
  const good = js('b.js', APP, "app.get('/', (req) => pool.query('SELECT ' + req.query.a));");
  const out = run(js('a.js', "const q = 'SELECT 1 FROM t' +;"), good);
  assert.deepEqual(out.problems, [{ file: 'a.js', reason: 'not_parsed' }]);
  assert.equal(out.stats.complete, false);
  assert.equal(out.stats.finished, true);
  assert.deepEqual(placesIn(out), [['b.js', 2, 'first', 'req.query.a', 'a select list']]);
});

test('files of tests are left out unless other code loads them', () => {
  const query = (path) => js(path, APP, "app.get('/', (req) => pool.query('SELECT ' + req.query.a));");
  const main = js('src/app.js', "require('./tests/routes');");
  const out = run(main, query('src/tests/routes.js'), query('test/db.test.js'), { path: 'test/setup.sql', text: 'SELECT 1;\n' });
  assert.deepEqual(out.stats.testFiles, ['test/db.test.js', 'test/setup.sql']);
  assert.deepEqual(out.sites.map((s) => s.file), ['src/tests/routes.js']);
  // What a loaded file loads belongs to the app as well.
  const chain = run(main, js('src/tests/routes.js', "require('./more');"), query('src/tests/more.js'));
  assert.deepEqual(chain.stats.testFiles, []);
  assert.deepEqual(chain.sites.map((s) => s.file), ['src/tests/more.js']);
  // A package that holds nothing but tests is read.
  assert.deepEqual(run(query('test/only.test.js')).sites.map((s) => s.file), ['test/only.test.js']);
});

test('calls with fixed text are counted and their lines are known as read', () => {
  const out = run(js('a.js', APP, "app.get('/', async (req) => {", "  await pool.query('SELECT * FROM t WHERE a = $1', [req.query.a]);", '  await pool.query(', '    `SELECT * FROM t ORDER BY ${req.query.b}`', '  );', '});'));
  assert.deepEqual([out.stats.calls, out.stats.fixedCalls], [2, 1]);
  assert.deepEqual([1, 2, 3, 4, 5, 6, 7].filter((line) => out.wasRead('a.js', line)), [3, 4, 5, 6]);
  assert.equal(out.wasRead('b.js', 3), false);
});

test('places to look at first stand in front, and then file and line decide', () => {
  const text = (path) => js(path, APP, "app.get('/', async (req) => {", '  await pool.query(`SELECT * FROM t LIMIT ${Number(req.query.n)}`);', '  await pool.query(`SELECT * FROM t WHERE a = ${req.session.a}`);', '  await pool.query(`SELECT * FROM t WHERE a = ${req.query.a}`);', '});');
  const { sites } = run(text('b.js'), text('a.js'));
  assert.deepEqual(sites.map((s) => `${s.level} ${s.file}:${s.line}`), ['first a.js:5', 'first b.js:5', 'check a.js:4', 'check b.js:4', 'low a.js:3', 'low b.js:3']);
});

test('input without a source file gives an empty list', () => {
  for (const files of [[], [MANIFEST], [{ path: 'README.md', text: 'SELECT * FROM t' }]]) {
    const out = listSqlSites(files);
    assert.deepEqual([out.sites, out.problems, out.stats.complete], [[], [], true]);
  }
});
