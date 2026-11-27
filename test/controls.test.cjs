'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { assessControls } = require('../lib/controls.cjs');

function byId(report, id) {
  return report.find((item) => item.id === id);
}

test('returns the complete, ordered checklist even when the input has no evidence', () => {
  const report = assessControls([]);
  assert.deepEqual(
    report.map((c) => c.id),
    Array.from({ length: 30 }, (_, i) => String(i + 1).padStart(2, '0')),
  );
  for (const item of report) {
    assert.deepEqual(
      Object.keys(item).sort(),
      [
        'id',
        'categoryId',
        'category',
        'title',
        'mode',
        'status',
        'evidence',
        'action',
        'verification',
      ].sort(),
    );
    assert.ok(item.action.length > 20 && item.verification.length > 20);
    assert.deepEqual(item.evidence, []);
    assert.equal(
      item.status,
      item.mode === 'external' ? 'external-evidence-required' : 'needs-review',
    );
  }
  assert.equal(byId(report, '01').mode, 'codemod');
  assert.equal(byId(report, '03').mode, 'external');
  assert.equal(byId(report, '10').mode, 'review');
});

test('keeps the seven original categories in order with stable numeric IDs and Korean labels', () => {
  const expected = [
    ['SQL 값 바인딩', 3],
    ['안전한 데이터 접근 API', 3],
    ['입력 검증', 3],
    ['동적 SQL 처리', 7],
    ['DB 권한과 피해 범위', 5],
    ['배포 전 검증', 5],
    ['운영 탐지와 유지관리', 4],
  ];
  const report = assessControls([]);
  assert.deepEqual(
    report.map((c) => [c.categoryId, c.category]),
    expected.flatMap(([label, count], i) => Array.from({ length: count }, () => [i + 1, label])),
  );
});

test('marks only a proposed codemod as a candidate without echoing source or messages', () => {
  const files = [
    { path: 'src/db.ts', text: '// fixture\nclient.query(queryText); // example-private-value' },
  ];
  const location = { file: 'src/db.ts', line: 2, control: '01', message: 'example-private-value' };
  const proposed = byId(assessControls(files, { changes: [location], findings: [location] }), '01');
  assert.equal(proposed.status, 'candidate');
  assert.deepEqual(
    proposed.evidence.map(({ file, line }) => [file, line]),
    [['src/db.ts', 2]],
  );
  assert.ok(!JSON.stringify(proposed).includes('example-private-value'));
  assert.equal(byId(assessControls(files, { findings: [location] }), '01').status, 'needs-review');
});

test('SQL and migration signals are review locations, never deployment proof', () => {
  const files = [
    {
      path: 'db/migrations/schema.sql',
      text: '-- fixture\nALTER TABLE invoices ENABLE ROW LEVEL SECURITY;',
    },
    { path: 'src/search.ts', text: 'const field = "ORDER BY";' },
    { path: 'README.md', text: 'pg_stat_statements' },
  ];
  const report = assessControls(files);
  const rls = byId(report, '19');
  assert.equal(rls.status, 'external-evidence-required');
  assert.equal(rls.evidence[0].line, 2);
  assert.equal(byId(report, '10').status, 'observed');
  assert.deepEqual(byId(report, '29').evidence, []);
});

test('bounds evidence, deduplicates locations and only accepts valid analyzed paths', () => {
  const file = {
    path: 'src/handlers.ts',
    text: Array(18).fill('const field = "ORDER BY";').join('\n'),
  };
  const events = [
    { file: '/host/private.js', line: 1, control: '10' },
    { file: '../private.js', line: 1, control: '10' },
    { file: 'src/handlers.ts', line: -1, control: '10' },
    { file: 'src/absent.ts', line: 1, control: '10' },
    { file: 'src/handlers.ts', line: 12, control: '10' },
    { file: 'src/handlers.ts', line: 12, control: '10' },
  ];
  const one = byId(assessControls([file], { findings: events }), '10');
  assert.equal(one.status, 'needs-review');
  assert.equal(one.evidence.length, 5);
  assert.deepEqual(
    one.evidence.map((x) => x.line),
    [12, 1, 2, 3, 4],
  );
  assert.ok(one.evidence.every((x) => x.file === file.path));
  const two = byId(assessControls([file]), '10');
  assert.equal(two.status, 'observed');
});

test('package version inventory points at relevant manifest entries without exposing values', () => {
  const file = {
    path: 'package.json',
    text: '{\n  "dependencies": {\n    "pg": "private-version-string"\n  }\n}',
  };
  const item = byId(assessControls([file]), '30');
  assert.equal(item.evidence[0].line, 3);
  assert.equal(item.status, 'external-evidence-required');
  assert.ok(!JSON.stringify(item).includes('private-version-string'));
});

test('every documented table row corresponds to exactly one of the 30 runtime controls', () => {
  const docs = readFileSync(join(__dirname, '..', 'docs', 'controls.md'), 'utf8');
  const rows = [...docs.matchAll(/^\| (\d{2}) \| (.*?) \|/gm)].map((m) => [m[1], m[2]]);
  assert.deepEqual(
    rows,
    assessControls([]).map(({ id, title }) => [id, title]),
  );
});

test('all 30 controls can point a reviewer to a benign source or configuration example', () => {
  const examples = [
    ['01', 'db.ts', 'client.query(text)'],
    ['02', 'db.ts', 'const options = {name: "report", text: sql};'],
    ['03', 'pgbouncer.ini', 'pool_mode = transaction'],
    ['04', 'repo.ts', 'const base = repository.createQueryBuilder();'],
    ['05', 'report.sql', '-- @name FindInvoices'],
    ['06', 'repo.ts', 'const part = Prisma.raw(fixedFragment);'],
    ['07', 'input.ts', 'const fields = z.strictObject({});'],
    ['08', 'input.ts', 'const value = form.safeParse(input);'],
    ['09', 'input.ts', 'const pageSize = 20;'],
    ['10', 'find.sql', 'SELECT id FROM invoices ORDER BY id'],
    ['11', 'find.sql', 'SELECT id FROM invoices WHERE id = ANY($1::uuid[])'],
    ['12', 'search.sql', 'SELECT id FROM products WHERE name ILIKE $1'],
    ['13', 'search.sql', 'SELECT jsonb_path_exists(document, query, vars)'],
    ['14', 'search.sql', 'SELECT plainto_tsquery($1)'],
    ['15', 'repo.ts', 'const text = "SELECT set_config($1, $2, true)";'],
    ['16', 'function.sql', 'LANGUAGE plpgsql'],
    ['17', 'role.sql', 'CREATE ROLE runtime_user'],
    ['18', 'role.sql', 'GRANT SELECT ON invoices TO runtime_user'],
    ['19', 'table.sql', 'ALTER TABLE invoices ENABLE ROW LEVEL SECURITY'],
    ['20', 'tenant.ts', 'const tenantId = session.tenantId;'],
    ['21', 'db.conf', 'lock_timeout = 1000'],
    ['22', 'package.json', '{"tool": "safeql"}'],
    ['23', 'eslint.config.mjs', 'const rules = {"no-restricted-imports": []};'],
    ['24', '.github/workflows/ci.yml', 'uses: github/codeql-action/init@v4'],
    ['25', 'repo.test.ts', 'assert.deepEqual(one.values, [name]);'],
    ['26', 'test/integration.js', 'const {PostgreSqlContainer} = require("testcontainers");'],
    ['27', 'error.ts', 'logger.warn(record);'],
    ['28', 'db.conf', 'pgaudit.log = write'],
    ['29', 'stats.sql', 'SELECT queryid FROM pg_stat_statements'],
    ['30', 'pnpm-lock.yaml', '  pg:'],
  ];
  for (const [id, path, line] of examples) {
    const item = byId(assessControls([{ path, text: '\n' + line }]), id);
    assert.equal(item.evidence[0]?.line, 2, id);
    assert.equal(
      item.status,
      item.mode === 'external' ? 'external-evidence-required' : 'observed',
      id,
    );
  }
});

test('non-source files and forged changes to review-only controls do not generate a candidate', () => {
  const files = [
    { path: '.env', text: 'pgaudit secret' },
    { path: 'src/search.ts', text: 'const sql = "ORDER BY id";' },
  ];
  const report = assessControls(files, {
    changes: [{ file: 'src/search.ts', line: 1, control: '10' }],
  });
  assert.equal(byId(report, '10').status, 'observed');
  assert.deepEqual(byId(report, '28').evidence, []);
});

test('filters rooted paths even when preceded by a current-directory prefix', () => {
  const files = ['./C:/private/search.ts', './/private/search.ts', './relative/search.ts'].map(
    (path) => ({ path, text: 'const sql = "ORDER BY id";' }),
  );
  assert.deepEqual(
    byId(assessControls(files), '10').evidence.map((item) => item.file),
    ['relative/search.ts'],
  );
});
