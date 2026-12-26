'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { inspectAdvisories, PG_MIN_MINOR_BY_MAJOR } = require('../lib/advisories.cjs');
const { assessControls } = require('../lib/controls.cjs');

const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');
const ADVISORY_DETAIL = '보안 공지 수정 하한 미만 또는 주의 버전 표식';
const PGBOUNCER_CVES = [
  'CVE-2025-2291',
  'CVE-2025-12819',
  'CVE-2026-6664',
  'CVE-2026-6665',
  'CVE-2026-6666',
  'CVE-2026-6667',
  'CVE-2026-19888',
  'CVE-2026-6668',
  'CVE-2026-6669',
  'CVE-2026-107348',
  'CVE-2026-107349',
  'CVE-2026-107350',
  'CVE-2026-145678',
  'CVE-2026-145679',
  'CVE-2026-145680',
  'CVE-2026-145681',
  'CVE-2026-145682',
  'CVE-2026-145683',
  'CVE-2026-145684',
  'CVE-2026-145685',
  'CVE-2026-145686',
  'CVE-2026-145687',
];

function citedCves(message) {
  return [...new Set(message.match(/CVE-\d{4}-\d{4,7}/g) || [])].sort();
}

// Every JSON layout inspectAdvisories reads: lockfile v3 (packages), v2 (packages + dependencies),
// v1 (dependencies objects), a nested node_modules key, npm-shrinkwrap.json and an exact pin in package.json.
function lockfileFixtures(pkg, version) {
  const root = { name: 'fixture-app', version: '1.0.0' };
  const fixtures = [
    [
      'lockfile v3',
      'package-lock.json',
      { name: 'fixture-app', lockfileVersion: 3, packages: { '': root, ['node_modules/' + pkg]: { version } } },
    ],
    [
      'lockfile v2',
      'package-lock.json',
      {
        name: 'fixture-app',
        lockfileVersion: 2,
        packages: { '': root, ['node_modules/' + pkg]: { version } },
        dependencies: { [pkg]: { version } },
      },
    ],
    ['lockfile v1', 'package-lock.json', { name: 'fixture-app', lockfileVersion: 1, dependencies: { [pkg]: { version } } }],
    [
      'nested lockfile entry',
      'package-lock.json',
      {
        name: 'fixture-app',
        lockfileVersion: 3,
        packages: { '': root, ['node_modules/fixture-host/node_modules/' + pkg]: { version } },
      },
    ],
    [
      'npm-shrinkwrap.json',
      'npm-shrinkwrap.json',
      { name: 'fixture-app', lockfileVersion: 3, packages: { '': root, ['node_modules/' + pkg]: { version } } },
    ],
    ['package.json exact pin', 'package.json', { name: 'fixture-app', devDependencies: { [pkg]: version } }],
  ];
  return fixtures.map(([label, file, data]) => [label, file, JSON.stringify(data, null, 2)]);
}

// Advisory messages for one pinned version; every lockfile layout must agree on them.
function lockfileMessages(pkg, version) {
  let expected = null;
  for (const [label, file, text] of lockfileFixtures(pkg, version)) {
    const where = pkg + '@' + version + ' in ' + label;
    const findings = inspectAdvisories(text, file);
    const lines = text.split('\n');
    for (const f of findings) {
      assert.deepEqual(Object.keys(f).sort(), ['control', 'detail', 'file', 'line', 'message'], where);
      assert.equal(f.control, '30', where);
      assert.equal(f.file, file, where);
      assert.equal(f.detail, ADVISORY_DETAIL, where);
      assert.ok(lines[f.line - 1].includes(pkg + '"'), where + ' points at line ' + f.line);
    }
    const messages = findings.map((f) => f.message);
    if (expected === null) expected = messages;
    else assert.deepEqual(messages, expected, where);
  }
  return expected;
}

function assertFlagged(pkg, versions, cves) {
  for (const version of versions) {
    const messages = lockfileMessages(pkg, version);
    assert.equal(messages.length, 1, pkg + '@' + version + ' should be flagged once');
    for (const cve of cves) assert.ok(messages[0].includes(cve), pkg + '@' + version + ' cites ' + cve);
  }
}

function assertClean(pkg, versions) {
  for (const version of versions) {
    assert.deepEqual(lockfileMessages(pkg, version), [], pkg + '@' + version + ' should not be flagged');
  }
}

// Dockerfile FROM (plain and --platform) and compose image: (plain, quoted and list item) for one image reference.
function containerFixtures(image) {
  return [
    ['Dockerfile FROM', 'Dockerfile', ['# syntax=docker/dockerfile:1', 'FROM ' + image + ' AS base', 'RUN true'].join('\n'), 2],
    ['Dockerfile --platform', 'deploy/Dockerfile.prod', 'FROM --platform=linux/amd64 ' + image, 1],
    ['compose image', 'docker-compose.yml', ['services:', '  svc:', '    image: ' + image].join('\n'), 3],
    ['compose quoted image', 'compose.yaml', ['services:', '  svc:', '    image: "' + image + '"'].join('\n'), 3],
    ['compose list item', 'compose.prod.yml', ['jobs:', "  - image: '" + image + "'"].join('\n'), 2],
  ];
}

function containerMessages(image) {
  let expected = null;
  for (const [label, file, text, line] of containerFixtures(image)) {
    const where = image + ' in ' + label;
    const findings = inspectAdvisories(text, file);
    for (const f of findings) {
      assert.deepEqual(Object.keys(f).sort(), ['control', 'detail', 'file', 'line', 'message'], where);
      assert.equal(f.control, '30', where);
      assert.equal(f.file, file, where);
      assert.equal(f.line, line, where);
      assert.equal(f.detail, ADVISORY_DETAIL, where);
    }
    const messages = findings.map((f) => f.message);
    if (expected === null) expected = messages;
    else assert.deepEqual(messages, expected, where);
  }
  return expected;
}

test('B1 kysely: 0.26.0 up to 0.28.16 cites CVE-2026-44635 and the PostgreSQL ->$ / ->>$ scope', () => {
  // At the lower bound, just above it, inside, and just below the fix.
  assertFlagged('kysely', ['0.26.0', '0.26.1', '0.27.0', '0.28.16'], ['CVE-2026-44635']);
  // Just below the lower bound (the older kysely CVEs that reach 0.25.x are MySQL-only), at the fix, above it.
  assertClean('kysely', ['0.25.9', '0.28.17', '0.28.18', '0.29.0']);
  const [message] = lockfileMessages('kysely', '0.28.16');
  for (const needle of ['->$', '->>$', '.key()', '.at()', 'PostgreSQL', 'MySQL/SQLite', '>= 0.28.17']) {
    assert.ok(message.includes(needle), needle);
  }
  assert.deepEqual(citedCves(message), ['CVE-2026-44635']);
  // Version ranges are not resolved, as with the other exact-version rules.
  assert.deepEqual(
    inspectAdvisories(JSON.stringify({ dependencies: { kysely: '^0.27.0' } }), 'package.json'),
    [],
  );
});

test('B2 typeorm: below 0.3.31 and 1.x below 1.1.0, including 1.0.0 prereleases, cite CVE-2026-73651 as code injection', () => {
  // Older line, just below the 0.3.31 fix, at the 1.x lower bound and inside the 1.x range.
  assertFlagged('typeorm', ['0.2.45', '0.3.30', '1.0.0', '1.0.5'], ['CVE-2026-73651']);
  // Decision: 1.0.0 beta and nightly builds predate 1.0.0 and both fixes, so they are flagged even though
  // they sort below the advisory's 1.0.0 lower bound.
  assertFlagged('typeorm', ['1.0.0-beta.1', '1.0.0-beta.3', '1.0.0-nightly.20260713'], ['CVE-2026-73651']);
  // At and above each fix.
  assertClean('typeorm', ['0.3.31', '0.3.32', '1.1.0', '1.1.1', '2.0.0']);
  const [message] = lockfileMessages('typeorm', '0.3.30');
  for (const needle of [
    'migration:generate',
    'code injection',
    'not SQL injection',
    'DEFAULT',
    'COMMENT',
    'CHECK',
    'view definitions',
    '1.0.0 prereleases',
    '>= 0.3.31',
    '>= 1.1.0',
  ]) {
    assert.ok(message.includes(needle), needle);
  }
  assert.deepEqual(citedCves(message), ['CVE-2026-73651']);
});

test('B3 sequelize: v5 and older cite the 2023 CVEs without a backport; v6 keeps CVE-2026-30951', () => {
  assertFlagged(
    'sequelize',
    ['3.35.1', '4.44.4', '5.0.0', '5.22.5'],
    ['CVE-2023-25813', 'CVE-2023-22578', 'CVE-2023-22579'],
  );
  // At the v6 lower bound and just below the v6 fix.
  assertFlagged('sequelize', ['6.0.0', '6.37.7'], ['CVE-2026-30951']);
  // At and above the fix.
  assertClean('sequelize', ['6.37.8', '6.37.9']);
  const [old] = lockfileMessages('sequelize', '5.22.5');
  assert.deepEqual(citedCves(old), ['CVE-2023-22578', 'CVE-2023-22579', 'CVE-2023-25813']);
  assert.match(old, /no v5-or-older release/);
  assert.match(old, />= 6\.37\.8/);
  const [v6] = lockfileMessages('sequelize', '6.37.7');
  assert.deepEqual(citedCves(v6), ['CVE-2026-30951']);
  // CVE-2026-69240 is Oracle-only and is never cited.
  assert.ok(![old, v6].some((m) => m.includes('CVE-2026-69240')));
});

test('B4 MikroORM: core and knex cover v5 and older, sql stays v7-only, postgresql is a lockstep proxy for CVE-2026-84993', () => {
  assertFlagged(
    '@mikro-orm/core',
    ['4.5.10', '5.9.8', '6.0.0', '6.6.15', '7.0.0-dev.3', '7.1.6'],
    ['CVE-2026-34220', 'CVE-2026-84993'],
  );
  assertClean('@mikro-orm/core', ['6.6.16', '6.6.17', '7.1.7', '7.2.0']);
  assertFlagged('@mikro-orm/knex', ['4.5.10', '5.9.8', '6.6.13'], ['CVE-2026-44680']);
  assertClean('@mikro-orm/knex', ['6.6.14', '6.6.15', '7.0.0']);
  assertFlagged('@mikro-orm/sql', ['7.0.0', '7.0.13'], ['CVE-2026-44680']);
  // @mikro-orm/sql is the v7 package: the below-6 widening applies only to core and knex.
  assertClean('@mikro-orm/sql', ['5.9.8', '6.6.13', '7.0.14']);
  assertFlagged('@mikro-orm/postgresql', ['6.0.0', '6.6.15', '7.0.0', '7.1.6'], ['CVE-2026-84993']);
  // No advisory names @mikro-orm/postgresql, so its v0.5.0 ranges are kept and not extended below 6.
  assertClean('@mikro-orm/postgresql', ['5.9.8', '6.6.16', '7.1.7']);

  // Each MikroORM rule cites only CVEs whose published ranges its own range covers.
  const expected = [
    ['@mikro-orm/core', '6.6.15', ['CVE-2026-34220', 'CVE-2026-84993']],
    ['@mikro-orm/core', '5.9.8', ['CVE-2026-34220', 'CVE-2026-84993']],
    ['@mikro-orm/knex', '5.9.8', ['CVE-2026-44680']],
    ['@mikro-orm/sql', '7.0.13', ['CVE-2026-44680']],
    ['@mikro-orm/postgresql', '6.6.15', ['CVE-2026-84993']],
    ['@mikro-orm/postgresql', '7.1.6', ['CVE-2026-84993']],
  ];
  for (const [pkg, version, cves] of expected) {
    const [message] = lockfileMessages(pkg, version);
    assert.deepEqual(citedCves(message), cves, pkg + '@' + version);
  }
  assert.match(lockfileMessages('@mikro-orm/postgresql', '6.6.15')[0], /lockstep/);
  assert.match(lockfileMessages('@mikro-orm/core', '5.9.8')[0], /v5 and older have no patched release/);
  assert.match(lockfileMessages('@mikro-orm/knex', '5.9.8')[0], /v5 and older have no patched release/);
});

test('B5 PgBouncer images: below-floor and unresolved floating tags have distinct evidence', () => {
  const flagged = [
    'pgbouncer/pgbouncer:1.11.0',
    // Just below the removed 1.17.0 lower bound.
    'edoburu/pgbouncer:1.16.1',
    'bitnami/pgbouncer:1.17.0',
    'edoburu/pgbouncer:v1.22.1-p0',
    // Just below the fix, with edoburu's -p0 packaging suffix and as a plain tag.
    'edoburu/pgbouncer:v1.26.0-p0',
    'registry.example.invalid/mirror/pgbouncer:1.26.0',
    'bitnami/pgbouncer:1.26.1',
    'edoburu/pgbouncer:v1.26.1-p0',
    // Floating two-part tags on lines that never received the fixes.
    'edoburu/pgbouncer:1.25',
    'edoburu/pgbouncer:1.24-alpine',
  ];
  for (const image of flagged) {
    const messages = containerMessages(image);
    assert.equal(messages.length, 1, image);
    assert.deepEqual(citedCves(messages[0]), [...PGBOUNCER_CVES].sort(), image);
    assert.match(messages[0], />= 1\.26\.2/);
    assert.ok(!messages[0].includes('1.17.0'), 'the old 1.17.0 lower bound is gone');
  }
  const clean = [
    // At and above the fix, including the -p0 packaging of 1.26.2.
    'bitnami/pgbouncer:1.26.2',
    'edoburu/pgbouncer:v1.26.2-p0',
    'edoburu/pgbouncer:1.27.0',
    // A different image whose name starts with pgbouncer.
    'prometheuscommunity/pgbouncer-exporter:v0.9.0',
    'prometheuscommunity/pgbouncer-exporter',
  ];
  for (const image of clean) assert.deepEqual(containerMessages(image), [], image);
  // v0.32.0: a tag that is not a release number says that the version check did not run (it was silent before).
  for (const image of ['edoburu/pgbouncer', 'edoburu/pgbouncer:latest', 'edoburu/pgbouncer:1custom', 'edoburu/pgbouncer:1.26custom']) {
    const findings = inspectAdvisories('FROM ' + image, 'Dockerfile');
    assert.equal(findings.length, 1, image);
    assert.match(findings[0].message, /^The PgBouncer image version is not known .*the version check did not run\./);
    assert.equal(findings[0].detail, '정확한 실행 패치 미확인');
  }
  for (const image of ['edoburu/pgbouncer:1.26', 'edoburu/pgbouncer:1.27', 'edoburu/pgbouncer:1', 'edoburu/pgbouncer:v1.26-p0']) {
    const findings = inspectAdvisories('FROM ' + image, 'Dockerfile');
    assert.equal(findings.length, 1, image);
    assert.match(findings[0].message, /does not establish the deployed patch/);
    assert.equal(findings[0].detail, '정확한 실행 패치 미확인');
    assert.deepEqual(citedCves(findings[0].message), []);
  }
  // Prose and comments that mention an old tag are not image directives.
  assert.deepEqual(
    inspectAdvisories(
      ['RUN echo "from pgbouncer:1.20.0"', '# FROM pgbouncer:1.20.0', '  # image: pgbouncer:1.20.0'].join('\n'),
      'Dockerfile',
    ),
    [],
  );
});

test('B6 PostgreSQL 14 is end-of-life after 14.25: every 14.x and major-only 14 tag takes the EOL branch', () => {
  assert.equal(Object.hasOwn(PG_MIN_MINOR_BY_MAJOR, '14'), false);
  assert.equal(PG_MIN_MINOR_BY_MAJOR[15], 20);
  const eol = [
    'postgres:14',
    'postgres:14-alpine',
    'postgres:14.0',
    'postgres:14.25',
    'postgres:14.25-bookworm',
    'ghcr.io/example-org/postgres:14.24-alpine',
    'postgres:13.5',
    'postgres:9.6',
  ];
  for (const image of eol) {
    const messages = containerMessages(image);
    assert.equal(messages.length, 1, image);
    assert.match(messages[0], /end-of-life/, image);
    for (const needle of ['<= 14', '14.25', '2026-11-12']) assert.ok(messages[0].includes(needle), image + ' ' + needle);
    assert.doesNotMatch(messages[0], /CVE-2026-120154/, image);
  }
  // Supported majors keep the minor-release baseline: just below, at and above the 15.x floor.
  const [minorMessage] = containerMessages('postgres:15.19');
  assert.match(minorMessage, /CVE-2026-120154/);
  assert.doesNotMatch(minorMessage, /end-of-life/);
  for (const image of ['postgres:15.20', 'postgres:15.21', 'postgres:16.16', 'postgres:18.7']) {
    assert.deepEqual(containerMessages(image), [], image);
  }
  for (const image of ['postgres:15', 'postgres:16', 'postgres:17', 'postgres:18-alpine']) {
    const findings = inspectAdvisories('FROM ' + image, 'Dockerfile');
    assert.equal(findings.length, 1, image);
    assert.match(findings[0].message, /does not establish the deployed minor version/);
    assert.equal(findings[0].detail, '정확한 실행 패치 미확인');
    assert.deepEqual(citedCves(findings[0].message), []);
  }
  // v0.32.0: no version number to compare is reported instead of passing silently.
  for (const image of ['postgres:latest', 'postgres:18custom', 'postgres:18.7custom', 'postgres:18000000']) {
    const findings = inspectAdvisories('FROM ' + image, 'Dockerfile');
    assert.equal(findings.length, 1, image);
    assert.match(findings[0].message, /^The PostgreSQL image version is not known .*the version check did not run\./);
    assert.equal(findings[0].detail, '정확한 실행 패치 미확인');
  }
  // A multi-stage Dockerfile reports each stage on its own line.
  const multi = ['FROM postgres:14.25 AS db', 'FROM edoburu/pgbouncer:1.25 AS pool', 'FROM postgres:17.12 AS ok'].join('\n');
  assert.deepEqual(
    inspectAdvisories(multi, 'Dockerfile').map((f) => f.line),
    [1, 2],
  );
});

test('control 13 marks the Kysely ->$ JSON-path reference but not .key( / .at( or a plain ->', () => {
  const evidence = (file, text) => {
    const item = assessControls([{ path: file, text }]).find((c) => c.id === '13');
    return { lines: item.evidence.map((e) => e.line), status: item.status };
  };
  for (const [file, text] of [
    ['src/profile.ts', "// fixture\nconst q = db.selectFrom('person').select((eb) => eb.ref('profile', '->$').key(userKey).as('v'));"],
    ['src/profile.ts', "// fixture\nconst q = db.selectFrom('person').select((eb) => eb.ref('profile', '->>$').key('nick').as('v'));"],
    ['src/profile.js', '// fixture\nconst text = `SELECT data->${field} FROM docs`;'],
    ['queries/profile.sql', '-- fixture\nSELECT data->$1 FROM docs;'],
  ]) {
    assert.deepEqual(evidence(file, text), { lines: [2], status: 'observed' }, text);
  }
  for (const [file, text] of [
    // Kysely's PostgreSQL ->/->> chain binds each key as a string literal.
    ['src/profile.ts', "const q = eb.ref('profile', '->').key(userKey);"],
    // The 'queries' scope covers every source file, so .key( and .at( would flood the report.
    ['src/list.ts', 'const last = items.at(-1); const name = storage.key(0); const v = path.at(0);'],
    ['src/notes.ts', 'const parts = label.split("->"); // a -> b'],
  ]) {
    assert.deepEqual(evidence(file, text), { lines: [], status: 'needs-review' }, text);
  }
});

function assertFast(label, fn) {
  // Generous limit on purpose: a regression to quadratic time on these inputs takes far longer.
  const started = process.hrtime.bigint();
  fn();
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
  assert.ok(elapsedMs < 2000, label + ' took ' + Math.round(elapsedMs) + ' ms');
}

test('control 13 and the container image regexes stay linear on 64 KiB+ adversarial lines', () => {
  // 128 KiB: a quadratic regression (for example an unbounded gap before the ->$ marker) needs several seconds here.
  const size = 128 * 1024;
  const fill = (unit) => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
  const control13Inputs = [
    fill('->'),
    fill('-'),
    fill('->-$'),
    fill('-->'),
    fill('#>'),
    fill('where: {'),
    'where' + ' '.repeat(size) + ':' + ' '.repeat(size) + 'x',
    'jsonb_path_' + fill('a') + '-',
  ];
  for (const text of control13Inputs) {
    assert.ok(text.length >= 64 * 1024);
    for (const file of ['src/long.ts', 'long.sql']) {
      assertFast('control 13 ' + file + ' ' + JSON.stringify(text.slice(0, 12)), () =>
        assessControls([{ path: file, text }]),
      );
    }
  }
  const imageInputs = [
    'FROM ' + fill('a/') + 'pgbouncer:1',
    'FROM ' + fill('a/') + 'postgres:',
    'FROM ' + fill('a') + '/pgbouncer:1.2.3',
    'FROM' + fill(' --x'),
    'FROM --' + fill('x') + ' pgbouncer:1.2.3',
    fill(' ') + 'image: pgbouncer:1.2.3',
    'image: ' + fill('pgbouncer:1.'),
    'image: pgbouncer:' + fill('1'),
    'FROM pgbouncer:1.' + fill('2'),
    'FROM postgres:' + fill('1'),
    'image: ' + fill(':'),
    '- image: ' + fill('"'),
    fill('- '),
  ];
  for (const text of imageInputs) {
    assert.ok(text.length >= 64 * 1024);
    for (const file of ['Dockerfile', 'docker-compose.yml']) {
      assertFast('image ' + file + ' ' + JSON.stringify(text.slice(0, 12)), () => inspectAdvisories(text, file));
    }
  }
});

test('check reports the new advisories and the ->$ marker without echoing versions, registries or tags', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v060-adv-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const pins = {
    kysely: '0.27.3',
    typeorm: '0.2.29',
    sequelize: '5.21.13',
    '@mikro-orm/core': '5.7.12',
    '@mikro-orm/knex': '5.7.12',
    '@mikro-orm/postgresql': '6.6.11',
    pg: '8.13.0',
  };
  const packages = { '': { name: 'fixture-adv', version: '1.0.0' } };
  for (const [name, version] of Object.entries(pins)) packages['node_modules/' + name] = { version };
  const files = {
    'package.json': JSON.stringify({ name: 'fixture-adv', dependencies: { pg: '^8.13.0', kysely: '^0.27.0' } }, null, 2),
    'package-lock.json': JSON.stringify({ name: 'fixture-adv', lockfileVersion: 3, packages }, null, 2),
    Dockerfile: [
      'FROM registry.example.invalid/canary-team/pgbouncer:1.19.4 AS pool',
      'FROM postgres:14.17-alpine AS db',
    ].join('\n'),
    'docker-compose.yml': ['services:', '  pool:', '    image: "edoburu/pgbouncer:1.23"'].join('\n'),
    'src/profile.ts': [
      "import { Kysely } from 'kysely';",
      "export const pick = (db: Kysely<any>, field: string) => db.selectFrom('person').select((eb) => eb.ref('profile', '->$').key(field).as('v'));",
    ].join('\n'),
  };
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  const r = spawnSync(process.execPath, [cli, 'check', '--project', dir, '--json'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  const report = JSON.parse(r.stdout);

  const f30 = report.findings.filter((f) => f.control === '30');
  for (const cve of [
    'CVE-2026-44635',
    'CVE-2026-73651',
    'CVE-2023-25813',
    'CVE-2026-34220',
    'CVE-2026-44680',
    'CVE-2026-84993',
    'CVE-2026-107350',
  ]) {
    assert.ok(f30.some((f) => f.message.includes(cve)), cve);
  }
  assert.ok(f30.some((f) => f.file === 'Dockerfile' && f.line === 1 && f.message.includes('CVE-2026-107350')));
  assert.ok(f30.some((f) => f.file === 'Dockerfile' && f.line === 2 && /end-of-life/.test(f.message)));
  assert.ok(f30.some((f) => f.file === 'docker-compose.yml' && f.line === 3));
  for (const f of report.findings) {
    // A notice (what the scan did not do) carries its kind; a warning has the four fields only.
    const kind = f.kind === undefined ? [] : ['kind'];
    assert.deepEqual(Object.keys(f).sort(), ['control', 'file', ...kind, 'line', 'message']);
    if (kind.length) assert.equal(f.kind, 'notice');
  }
  const c13 = report.controls.find((c) => c.id === '13');
  assert.deepEqual(
    c13.evidence.map((e) => [e.file, e.line]),
    [['src/profile.ts', 2]],
  );

  const raw = JSON.stringify(report);
  for (const canary of [
    '0.27.3',
    '0.2.29',
    '5.21.13',
    '5.7.12',
    '6.6.11',
    '1.19.4',
    '14.17',
    'registry.example.invalid',
    'canary-team',
    'pgbouncer:1.23',
    'eb.ref(',
  ]) {
    assert.ok(!raw.includes(canary), canary + ' leaked into the report');
  }
});

test('check distinguishes unresolved floating image versions from patch-floor findings without leaking image tags', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v0302-images-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'fixture-image', dependencies: { pg: '8.21.0' } }));
  const digest = 'ab'.repeat(32);
  const docker = [
    'FROM --platform=linux/amd64 registry.example.invalid/private-team/postgres:18-alpine@sha256:' + digest + ' AS db',
    'FROM postgres:18.6 AS olddb',
    'FROM postgres:18.7 AS fixdb',
    'FROM edoburu/pgbouncer:v1.26-p0 AS floatingpool',
    'FROM edoburu/pgbouncer:1.26.1 AS oldpool',
    'FROM edoburu/pgbouncer:1.26.2 AS fixpool',
    'RUN echo "FROM postgres:18"',
    '# FROM edoburu/pgbouncer:1.26',
  ].join('\n');
  fs.writeFileSync(path.join(dir, 'Dockerfile'), docker);
  fs.writeFileSync(path.join(dir, 'compose.yml'), ['services:', '  pool:', '    image: "edoburu/pgbouncer:1"'].join('\n'));
  const run = spawnSync(process.execPath, [cli, 'check', '--project', dir, '--json'], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  const report = JSON.parse(run.stdout);
  const f30 = report.findings.filter(f => f.control === '30');
  assert.deepEqual(f30.filter(f => f.file === 'Dockerfile').map(f => f.line), [1, 2, 4, 5]);
  const unresolved = f30.filter(f => /does not establish/.test(f.message));
  assert.equal(unresolved.length, 3);
  assert.equal(unresolved.some(f => f.file === 'compose.yml' && f.line === 3), true);
  for (const f of unresolved) assert.deepEqual(citedCves(f.message), []);
  const evidence = report.controls.find(c => c.id === '30').evidence;
  assert.equal(evidence.filter(e => e.detail === '정확한 실행 패치 미확인').length, 3);
  assert.equal(evidence.filter(e => e.detail === ADVISORY_DETAIL).length, 2);
  assert.equal(report.controls.length, 73);
  for (const marker of ['registry.example.invalid', 'private-team', digest, 'postgres:18-alpine', 'pgbouncer:v1.26-p0']) {
    assert.ok(!JSON.stringify(report).includes(marker), marker);
  }
});
