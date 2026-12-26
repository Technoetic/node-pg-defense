'use strict';

// v0.32.0: version rules (control 30).
// Every group checks both sides: what must be reported, and what must stay quiet.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { inspectAdvisories, listAdvisoryMeasurements, PG_MIN_MINOR_BY_MAJOR } = require('../lib/advisories.cjs');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');

const BELOW_FLOOR = '보안 공지 수정 하한 미만 또는 주의 버전 표식';
const UNRESOLVED = '정확한 실행 패치 미확인';

const lock = (packages) =>
  inspectAdvisories(
    JSON.stringify({
      name: 'fixture',
      lockfileVersion: 3,
      packages: Object.fromEntries(Object.entries(packages).map(([name, version]) => ['node_modules/' + name, { version }])),
    }),
    'package-lock.json',
  );
const manifest = (fields) => inspectAdvisories(JSON.stringify({ name: 'fixture', ...fields }, null, 2), 'package.json');
const from = (image) => inspectAdvisories('FROM ' + image + '\n', 'Dockerfile');
const compose = (image) => inspectAdvisories('services:\n  db:\n    image: ' + image + '\n', 'docker-compose.yml');

// New and changed messages are English and at most two sentences long.
function assertShortEnglish(message) {
  assert.doesNotMatch(message, /[\u3131-\u318e\uac00-\ud7a3]/, message);
  const sentences = message.replace(/e\.g\./g, 'eg').match(/\.(?=\s|$)/g) || [];
  assert.ok(sentences.length >= 1 && sentences.length <= 2, sentences.length + ' sentences: ' + message);
}

const OTEL = {
  // [last affected release before the fix, first fixed release] of GHSA-qqmp-wf37-98f9
  '@opentelemetry/instrumentation-cassandra-driver': ['0.65.0', '0.66.0'],
  '@opentelemetry/instrumentation-knex': ['0.64.0', '0.65.0'],
  '@opentelemetry/instrumentation-mongoose': ['0.66.0', '0.67.0'],
  '@opentelemetry/instrumentation-mysql': ['0.66.0', '0.67.0'],
  '@opentelemetry/instrumentation-mysql2': ['0.66.0', '0.67.0'],
  '@opentelemetry/instrumentation-oracledb': ['0.45.0', '0.46.0'],
  '@opentelemetry/instrumentation-pg': ['0.72.0', '0.73.0'],
  '@opentelemetry/instrumentation-tedious': ['0.39.0', '0.40.0'],
};

test('OpenTelemetry instrumentations are reported below the version that fixed CVE-2026-104872 and not from it on', () => {
  for (const [pkg, [affected, fixed]] of Object.entries(OTEL)) {
    for (const version of ['0.1.0', affected]) {
      const findings = lock({ [pkg]: version });
      assert.equal(findings.length, 1, pkg + '@' + version);
      assert.equal(findings[0].detail, BELOW_FLOOR);
      assert.ok(findings[0].message.includes('CVE-2026-104872') && findings[0].message.includes('>= ' + fixed), pkg);
      assertShortEnglish(findings[0].message);
    }
    for (const version of [fixed, '0.99.0', '1.0.0']) assert.deepEqual(lock({ [pkg]: version }), [], pkg + '@' + version);
    // Same reading as the neighbouring rules: an exact pin in package.json counts, a range does not.
    assert.equal(manifest({ dependencies: { [pkg]: affected } }).length, 1);
    assert.deepEqual(manifest({ dependencies: { [pkg]: '^' + affected } }), []);
    assert.deepEqual(manifest({ dependencies: { [pkg]: '*' } }), []);
  }
  // Lockfile v1 and npm-shrinkwrap.json.
  const v1 = JSON.stringify({ lockfileVersion: 1, dependencies: { '@opentelemetry/instrumentation-pg': { version: '0.72.0' } } });
  for (const file of ['package-lock.json', 'npm-shrinkwrap.json']) assert.equal(inspectAdvisories(v1, file).length, 1, file);
});

test('loading an OpenTelemetry instrumentation is no longer a warning by itself: the version decides', () => {
  for (const file of ['src/tracing.js', 'src/tracing.ts']) {
    const source =
      "const { KnexInstrumentation } = require('@opentelemetry/instrumentation-knex');\n" +
      "const { PgInstrumentation } = require('@opentelemetry/instrumentation-pg');\n" +
      'const instrumentations = [new KnexInstrumentation(), new PgInstrumentation()];\n';
    assert.deepEqual(inspectJsSecurity(source, file).findings, [], file);
  }
});

test('a pinned auto-instrumentations-node below 0.79.0 is reported from package.json only', () => {
  const META = '@opentelemetry/auto-instrumentations-node';
  const [finding, ...rest] = manifest({ dependencies: { pg: '8.23.1', [META]: '0.78.0' } });
  assert.deepEqual(rest, []);
  assert.equal(finding.line, 5);
  assert.match(finding.message, /below 0\.79\.0 .*CVE-2026-104872.*>= 0\.79\.0/);
  assertShortEnglish(finding.message);
  assert.deepEqual(manifest({ dependencies: { [META]: '0.79.0' } }), []);
  assert.deepEqual(manifest({ dependencies: { [META]: '^0.78.0' } }), []);
  // An override may already install the fixed instrumentation.
  for (const field of [
    { overrides: { '@opentelemetry/instrumentation-pg': '0.73.0' } },
    { resolutions: { '@opentelemetry/instrumentation-pg': '0.73.0' } },
    { pnpm: { overrides: { '@opentelemetry/instrumentation-pg': '0.73.0' } } },
  ]) {
    assert.deepEqual(manifest({ dependencies: { [META]: '0.78.0' }, ...field }), []);
  }
  assert.equal(manifest({ dependencies: { [META]: '0.78.0' }, overrides: { semver: '7.7.0' } }).length, 1);
  // A lockfile lists what is installed, so only the instrumentations count there.
  assert.deepEqual(lock({ [META]: '0.78.0', '@opentelemetry/instrumentation-pg': '0.73.0' }), []);
  assert.equal(lock({ [META]: '0.78.0', '@opentelemetry/instrumentation-pg': '0.72.0' }).length, 1);
});

test('pg-protocol is reported up to 1.16.1, the last version CVE-2026-142201 covers', () => {
  for (const version of ['1.7.0', '1.10.3', '1.16.0', '1.16.1']) {
    const findings = lock({ 'pg-protocol': version });
    assert.equal(findings.length, 1, version);
    assert.match(findings[0].message, /CVE-2026-142201; no fixed release existed on 2026-12-26/);
    assertShortEnglish(findings[0].message);
  }
  for (const version of ['1.16.2', '1.17.0', '2.0.0']) assert.deepEqual(lock({ 'pg-protocol': version }), [], version);
  assert.deepEqual(manifest({ dependencies: { 'pg-protocol': '^1.10.0' } }), [], 'a range is not resolved');
});

test('pg-connection-string 2.x is not warned about sslmode, 3.x is', () => {
  for (const version of ['2.13.0', '2.14.0', '2.14.1']) assert.deepEqual(lock({ 'pg-connection-string': version }), [], version);
  // Below 2.13.0 only the prototype rule is left.
  const old = lock({ 'pg-connection-string': '2.10.0' });
  assert.equal(old.length, 1);
  assert.match(old[0].message, /below 2\.13\.0/);
  for (const version of ['3.0.0', '3.1.4', '3.0.0-beta.1']) {
    const findings = lock({ 'pg-connection-string': version });
    assert.equal(findings.length, 1, version);
    assert.match(findings[0].message, /sslmode=verify-full/);
    assertShortEnglish(findings[0].message);
  }
});

test('an app on the newest node-postgres packages gets the one warning that has no fixed release', () => {
  const findings = lock({
    pg: '8.23.1',
    'pg-pool': '3.14.0',
    'pg-connection-string': '2.14.1',
    'pg-protocol': '1.16.1',
    '@opentelemetry/instrumentation-knex': '0.71.0',
    '@opentelemetry/instrumentation-pg': '0.80.0',
  });
  assert.deepEqual(
    findings.map((f) => f.message.match(/CVE-\d{4}-\d+/)[0]),
    ['CVE-2026-142201'],
  );
});

const DIGEST = '@sha256:' + 'ab'.repeat(32);

test('an image without a readable version says that the version check did not run', () => {
  const cases = {
    PostgreSQL: [
      'postgres',
      'postgres:latest',
      'postgres:alpine',
      'postgres:19beta1',
      'postgres:${PG_VERSION}',
      'postgres:$PG_VERSION',
      'postgres:${PG_VERSION:-18.7}-alpine',
      'postgres' + DIGEST,
      'docker.io/library/postgres',
      '${REGISTRY}/postgres:latest',
      'postgis/postgis:latest',
      'bitnami/postgresql:latest',
    ],
    PgBouncer: ['edoburu/pgbouncer', 'edoburu/pgbouncer:latest', 'pgbouncer:${TAG}', 'edoburu/pgbouncer' + DIGEST],
    'Node.js': ['node', 'node:latest', 'node:lts-alpine', 'node:current', 'node:${NODE_VERSION}', 'node:$NODE_VERSION-slim', 'node' + DIGEST],
  };
  for (const [product, images] of Object.entries(cases)) {
    for (const image of images) {
      for (const [findings, line] of [
        [from(image), 1],
        [from('--platform=linux/amd64 ' + image + ' AS base'), 1],
        [compose(image), 3],
        [compose('"' + image + '"'), 3],
      ]) {
        assert.equal(findings.length, 1, image);
        assert.equal(findings[0].control, '30');
        assert.equal(findings[0].line, line);
        assert.equal(findings[0].detail, UNRESOLVED);
        assert.ok(findings[0].message.startsWith('The ' + product + ' image version is not known'), image);
        assert.match(findings[0].message, /so the version check did not run\./);
        assertShortEnglish(findings[0].message);
        assert.ok(!findings[0].message.includes('REGISTRY') && !findings[0].message.includes('sha256'), 'no source text');
      }
    }
  }
});

test('images with a readable version keep their own answer, and other images stay quiet', () => {
  for (const image of [
    'postgres:18.7',
    'postgres:19.0-alpine',
    'postgres:18.7' + DIGEST,
    '${REGISTRY}/postgres:16.16',
    'bitnami/postgresql:18.7.0-debian-12-r0',
    'edoburu/pgbouncer:v1.26.2-p0',
    'node:24.24.0-alpine',
    // Supported floating Node.js lines stay quiet on purpose.
    'node:22',
    'node:24-slim',
    'scratch',
    '${BASE_IMAGE}',
    'my-node',
    'example/postgres-exporter:latest',
    'prom/node-exporter',
    'postgresql-client:latest',
  ]) {
    assert.deepEqual(from(image), [], image);
    assert.deepEqual(compose(image), [], image);
  }
  // A registry variable or a longer tag does not hide the version behind it.
  for (const image of ['${REGISTRY}/postgres:16.2', '${REG:-docker.io/library}/postgres:16.2', 'supabase/postgres:15.8.1.060', 'cloudnative-pg/postgresql:16.2']) {
    assert.match(from(image)[0].message, /below the 2026-11 security patch baseline/, image);
  }
  assert.match(from('bitnami/postgresql:14.1.0')[0].message, /end-of-life major release/);
  assert.match(from('${REGISTRY}/node:20')[0].message, /end-of-life or unsupported release line/);
  assert.match(from('postgis/postgis:15-3.4')[0].message, /does not establish the deployed minor version/);
  // Prose and comments are not image lines.
  assert.deepEqual(inspectAdvisories('RUN echo "from postgres"\n# FROM postgres\nENV X=image: node\n', 'Dockerfile'), []);
});

test('a later FROM that names an earlier build stage is not an image without a version', () => {
  const dockerfile = [
    'FROM node:24.24.0-alpine AS node',
    'FROM node AS build',
    'FROM postgres:18.7 AS Postgres',
    'FROM postgres',
    'FROM node:24.24.0 AS other',
    'FROM pgbouncer',
  ].join('\n');
  assert.deepEqual(
    inspectAdvisories(dockerfile, 'Dockerfile').map((f) => f.line),
    [6],
  );
});

test('PostgreSQL 19 has a floor, and a major version without one is named instead of skipped', () => {
  assert.equal(PG_MIN_MINOR_BY_MAJOR[19], 0);
  assert.deepEqual(from('postgres:19.0'), []);
  assert.deepEqual(from('postgres:19.1-trixie'), []);
  assert.match(from('postgres:19')[0].message, /does not establish the deployed minor version/);
  for (const [image, product] of [
    ['postgres:20.1', 'PostgreSQL'],
    ['node:28.1.0', 'Node.js'],
    ['node:27', 'Node.js'],
  ]) {
    const findings = from(image);
    assert.equal(findings.length, 1, image);
    assert.equal(findings[0].detail, UNRESOLVED);
    assert.ok(findings[0].message.startsWith('This tool has no security baseline for this ' + product + ' major version'), image);
    assert.match(findings[0].message, /so the version check did not run\./);
    assertShortEnglish(findings[0].message);
  }
  const floor = listAdvisoryMeasurements().find((m) => m.quantity === 'postgresql_minor_19');
  assert.deepEqual(floor, {
    quantity: 'postgresql_minor_19',
    value: 0,
    unit: 'minor_version',
    source: 'vendor',
    sourceRelease: '2026-11-19',
  });
});

test('the new line readers stay linear on 128 KiB adversarial input', () => {
  const size = 128 * 1024;
  const fill = (unit) => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
  const inputs = [
    ['Dockerfile', 'FROM ' + fill('${A}/') + 'postgres'],
    ['Dockerfile', 'FROM ' + fill('a') + '/node'],
    ['Dockerfile', 'FROM x' + fill(' AS ')],
    ['Dockerfile', 'FROM x AS y' + fill(' ') + 'z'],
    ['docker-compose.yml', 'image: ' + fill('postgres:')],
  ];
  for (const [file, text] of inputs) {
    const started = process.hrtime.bigint();
    inspectAdvisories(text, file);
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
    assert.ok(elapsedMs < 2000, file + ' ' + JSON.stringify(text.slice(0, 40)) + ' took ' + Math.round(elapsedMs) + ' ms');
  }
});
