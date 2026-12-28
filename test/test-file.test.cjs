'use strict';
// Which paths count as tests. The report puts them last, and the list of SQL places leaves them out.
const assert = require('node:assert/strict');
const test = require('node:test');
const { isTestFile } = require('../lib/test-file.cjs');

const TESTS = [
  'test/db.js', 'tests/db.ts', 'src/test/db.js', 'packages/api/tests/helpers/db.ts', 'Test/db.js',
  'spec/db.js', 'specs/db.ts', 'src/__tests__/db.ts', 'src/__test__/db.ts', 'src/__mocks__/pg.js', '__fixtures__/a.js',
  'fixtures/a.js', 'test/fixture/a.sql', 'e2e/login.ts', 'cypress/support/commands.ts', 'playwright/login.ts',
  'integration-test/a.js', 'integration-tests/a.js', 'benchmark/a.js', 'benchmarks/a.mjs',
  'src/db.test.js', 'src/db.spec.ts', 'src/db.test.mts', 'src/db.test.cjs', 'src/db.spec.tsx', 'src/Button.stories.jsx', 'src/login.e2e.ts',
  'src/db-test.js', 'src/db_spec.js', 'test.js', 'src/test.ts', 'spec.js',
  // The name counts even where a framework makes an address from the folder.
  'app/tests/page.test.tsx',
];
const CODE = [
  'src/db.js', 'index.ts', 'src/tests-of-quality.ts', 'src/tests-of-quality/index.ts', 'contest.js', 'src/contest.ts', 'latest.ts', 'src/latest.js',
  'src/attest.js', 'src/testing.ts', 'src/testimonials.ts', 'src/inspec.ts', 'src/specials/list.js', 'src/contests/list.js', 'src/latest/a.js',
  'src/test-results.ts', 'src/spec-sheet.js', 'src/special.js', 'src/my-fixtures-list.js', 'src/db.test.json', 'src/testdb.js', 'src/unittests/a.js',
  // app/tests/page.tsx is the page /tests of the app.
  'app/tests/page.tsx', 'app/api/tests/route.ts', 'app/tests/layout.jsx', 'src/routes/tests/+page.server.ts', 'src/routes/tests/+server.js',
];

test('names and folders of tests', () => {
  assert.deepEqual(TESTS.filter((file) => !isTestFile(file)), []);
});

test('names that only look like tests', () => {
  assert.deepEqual(CODE.filter((file) => isTestFile(file)), []);
});
