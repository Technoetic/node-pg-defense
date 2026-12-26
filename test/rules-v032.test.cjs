'use strict';

// v0.32.0: version rules (control 30) and post-quantum configuration rules (controls 39 and 59).
// Every group checks both sides: what must be reported, and what must stay quiet.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const acorn = require('../vendor/acorn.cjs');
const {
  ADVISORY_NOT_ANSWERED,
  assessAdvisoryVintage,
  inspectAdvisories,
  isVersionNotKnown,
  listAdvisoryMeasurements,
  NODE_MIN_VERSION_BY_MAJOR,
  PG_MIN_MINOR_BY_MAJOR,
} = require('../lib/advisories.cjs');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');
const { inspectPqcSecurity } = require('../lib/pqc-scan.cjs');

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
const control = (id, text, file) => inspectPqcSecurity(text, file).filter((f) => f.control === id);

// New and changed messages are English and at most two sentences long, and the default report cuts them after 300 characters.
function assertShortEnglish(message) {
  assert.doesNotMatch(message, /[\u3131-\u318e\uac00-\ud7a3]/, message);
  const sentences = message.replace(/e\.g\./g, 'eg').match(/\.(?=\s|$)/g) || [];
  assert.ok(sentences.length >= 1 && sentences.length <= 2, sentences.length + ' sentences: ' + message);
  assert.ok(message.length <= 300, message.length + ' characters: ' + message);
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

const driverOf = (pkg) => pkg.slice('@opentelemetry/instrumentation-'.length);

test('OpenTelemetry instrumentations are reported below the version that fixed CVE-2026-104872 and not from it on', () => {
  for (const [pkg, [affected, fixed]] of Object.entries(OTEL)) {
    // A driver version that no other rule reports.
    const driver = { [driverOf(pkg)]: '99.0.0' };
    for (const version of ['0.1.0', affected]) {
      const findings = lock({ [pkg]: version, ...driver });
      assert.equal(findings.length, 1, pkg + '@' + version);
      assert.equal(findings[0].detail, BELOW_FLOOR);
      assert.ok(findings[0].message.includes('CVE-2026-104872') && findings[0].message.includes(pkg.slice(15) + ' ' + fixed + '. '), pkg);
      assertShortEnglish(findings[0].message);
      assert.deepEqual(lock({ [pkg]: version }), [], pkg + ' without its driver');
    }
    for (const version of [fixed, '0.99.0', '1.0.0']) assert.deepEqual(lock({ [pkg]: version, ...driver }), [], pkg + '@' + version);
    // package.json: an exact pin counts, and so does a range that ends below the fixed version. A caret on 0.x stays in its minor.
    const minor = affected.slice(0, affected.lastIndexOf('.'));
    for (const spec of [affected, '^' + affected, '~' + affected, '^' + minor, minor, minor + '.x']) {
      assert.equal(manifest({ dependencies: { [pkg]: spec } }).length, 1, pkg + ' ' + spec);
    }
    for (const spec of ['^' + fixed, '~' + fixed, '>=' + affected, '^' + affected + ' || ^' + fixed, '0.x', '*', 'latest']) {
      assert.deepEqual(manifest({ dependencies: { [pkg]: spec } }), [], pkg + ' ' + spec);
    }
  }
  // Lockfile v1 and npm-shrinkwrap.json. In v1 a driver can stand below the package that uses it.
  const v1 = (dependencies) =>
    JSON.stringify({ lockfileVersion: 1, dependencies: { '@opentelemetry/instrumentation-pg': { version: '0.72.0' }, ...dependencies } });
  for (const file of ['package-lock.json', 'npm-shrinkwrap.json']) {
    assert.equal(inspectAdvisories(v1({ pg: { version: '8.23.1' } }), file).length, 1, file);
    assert.equal(inspectAdvisories(v1({ db: { version: '1.0.0', dependencies: { pg: { version: '8.23.1' } } } }), file).length, 1, file);
    assert.deepEqual(inspectAdvisories(v1({}), file), [], file);
  }
});

test('one old auto-instrumentations-node is one warning, and it names the drivers that are installed', () => {
  const affected = Object.fromEntries(Object.entries(OTEL).map(([pkg, [version]]) => [pkg, version]));
  const installed = { '@opentelemetry/auto-instrumentations-node': '0.78.0', ...affected, pg: '8.23.1' };
  const packages = Object.fromEntries(Object.entries(installed).map(([name, version]) => ['node_modules/' + name, { version }]));
  const text = JSON.stringify({ lockfileVersion: 3, packages }, null, 2);
  const [finding, ...rest] = inspectAdvisories(text, 'package-lock.json');
  assert.deepEqual(rest, []);
  assert.match(finding.message, /fixed in instrumentation-pg 0\.73\.0\. Upgrade to that or to auto-instrumentations-node 0\.79\.0;/);
  assert.doesNotMatch(finding.message, /mysql|mongoose|tedious/);
  assert.match(text.split('\n')[finding.line - 1], /instrumentation-pg"/);
  // All eight, and every other combination, stay short.
  const names = Object.keys(OTEL);
  for (let mask = 1; mask < 1 << names.length; mask++) {
    const used = names.filter((_, index) => mask & (1 << index));
    const drivers = Object.fromEntries(used.map((pkg) => [driverOf(pkg), '99.0.0']));
    const findings = lock({ ...affected, ...drivers });
    assert.equal(findings.length, 1);
    for (const pkg of names) assert.equal(findings[0].message.includes(driverOf(pkg) + ' ' + OTEL[pkg][1]), used.includes(pkg), pkg);
    assertShortEnglish(findings[0].message);
  }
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
  assert.equal(manifest({ dependencies: { [META]: '^0.78.0' } }).length, 1, 'this range never reaches 0.79.0');
  for (const spec of ['^0.79.0', '>=0.70.0', '*']) assert.deepEqual(manifest({ dependencies: { [META]: spec } }), [], spec);
  // An override may already install the fixed instrumentation.
  for (const field of [
    { overrides: { '@opentelemetry/instrumentation-pg': '0.73.0' } },
    { resolutions: { '@opentelemetry/instrumentation-pg': '0.73.0' } },
    { pnpm: { overrides: { '@opentelemetry/instrumentation-pg': '0.73.0' } } },
  ]) {
    assert.deepEqual(manifest({ dependencies: { [META]: '0.78.0', '@opentelemetry/instrumentation-knex': '^0.44.0' }, ...field }), []);
  }
  // Or the meta package itself is replaced.
  for (const field of [{ overrides: { [META]: '0.79.0' } }, { resolutions: { ['**/' + META]: '0.79.0' } }, { pnpm: { overrides: { [META]: '0.79.0' } } }]) {
    assert.deepEqual(manifest({ dependencies: { [META]: '^0.78.0' }, ...field }), []);
  }
  for (const other of ['semver', '@opentelemetry/api', '@opentelemetry/sdk-node']) {
    assert.equal(manifest({ dependencies: { [META]: '0.78.0' }, overrides: { [other]: '7.7.0' } }).length, 1, other);
    assert.equal(manifest({ dependencies: { [META]: '0.78.0' }, resolutions: { [other]: '7.7.0' } }).length, 1, other);
  }
  // A lockfile lists what is installed, so only the instrumentations count there.
  assert.deepEqual(lock({ pg: '8.23.1', [META]: '0.78.0', '@opentelemetry/instrumentation-pg': '0.73.0' }), []);
  assert.equal(lock({ pg: '8.23.1', [META]: '0.78.0', '@opentelemetry/instrumentation-pg': '0.72.0' }).length, 1);
});

test('pg-protocol is reported up to 1.16.1, the last version CVE-2026-142201 covers', () => {
  for (const version of ['1.7.0', '1.10.3', '1.16.0', '1.16.1']) {
    const findings = lock({ 'pg-protocol': version });
    assert.equal(findings.length, 1, version);
    assert.match(findings[0].message, /\(CVE-2026-142201\)\. Reject NUL bytes before connecting; no fixed release existed on 2026-12-26\.$/);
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
      '${REGISTRY_PREFIX}postgres',
      '${REGISTRY:-docker.io/}postgres:alpine',
      'postgis/postgis:latest',
      'bitnami/postgresql:latest',
    ],
    PgBouncer: ['edoburu/pgbouncer', 'edoburu/pgbouncer:latest', '${A}${B}pgbouncer', 'pgbouncer:${TAG}', 'edoburu/pgbouncer' + DIGEST],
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
        assert.match(findings[0].message, /a variable; ARG and :- defaults are not read\)/);
      }
    }
  }
});

test('the advice for an unknown or floating image version names the current floors', () => {
  for (const [major, minor] of Object.entries(PG_MIN_MINOR_BY_MAJOR)) {
    for (const image of ['postgres', 'postgres:16-alpine']) {
      assert.match(from(image)[0].message, new RegExp('[ /]' + major + '\\.' + minor + '[ .]'), image);
    }
  }
  assertShortEnglish(from('postgres:16-alpine')[0].message);
  for (const { major, minor, patch } of Object.values(NODE_MIN_VERSION_BY_MAJOR)) {
    assert.match(from('node:lts')[0].message, new RegExp('[ /]' + [major, minor, patch].join('\\.') + '[ .]'));
  }
  assert.match(from('pgbouncer')[0].message, / 1\.26\.2 or later\.$/);
});

test('images with a readable version keep their own answer, and other images stay quiet', () => {
  for (const image of [
    'postgres:18.7',
    'postgres:19.0-alpine',
    'postgres:18.7' + DIGEST,
    '${REGISTRY}/postgres:16.16',
    '${P}postgres:18.7',
    '${P}node:24.24.0-alpine',
    '${P}my-node:18',
    '${REG}/dpage/pgadmin4:9.20',
    '${REG}/pgvector/pgvector:0.8.7-pg18',
    '${REG}/pgvector/pgvector:pg18',
    'bitnami/postgresql:18.7.0-debian-12-r0',
    'edoburu/pgbouncer:v1.26.2-p0',
    'node:24.24.0-alpine',
    // Supported floating Node.js lines stay quiet on purpose.
    'node:22',
    'node:24-slim',
    'scratch',
    '${BASE_IMAGE}',
    'my-node',
    // Called "node", but not Node.js.
    'calico/node:v3.27.0',
    'quay.io/calico/node:latest',
    'kindest/node:v1.31.0' + DIGEST,
    'example/postgres-exporter:latest',
    'prom/node-exporter',
    'postgresql-client:latest',
  ]) {
    assert.deepEqual(from(image), [], image);
    assert.deepEqual(compose(image), [], image);
  }
  // A registry variable or a longer tag does not hide the version behind it.
  for (const image of [
    '${REGISTRY}/postgres:16.2',
    '${REG:-docker.io/library}/postgres:16.2',
    '${REG:-docker.io/}postgres:16.2',
    'supabase/postgres:15.8.1.060',
    'cloudnative-pg/postgresql:16.2',
  ]) {
    assert.match(from(image)[0].message, /below the 2026-11 security patch baseline/, image);
  }
  assert.match(from('bitnami/postgresql:14.1.0')[0].message, /end-of-life major release/);
  assert.match(from('${REGISTRY}/node:20')[0].message, /end-of-life or unsupported release line/);
  assert.match(from('${REGISTRY_PREFIX}node:18-alpine')[0].message, /end-of-life or unsupported release line/);
  assert.match(compose('${DOCKER_REGISTRY:-}pgbouncer:1.20.0')[0].message, /below 1\.26\.2/);
  for (const [image, message] of [
    ['dpage/pgadmin4:9.1', /^pgAdmin 4 container image is below 9\.20/],
    ['pgvector/pgvector:0.8.0-pg17', /^pgvector container image is below 0\.8\.7/],
    ['timescale/pgvectorscale:0.9.0', /^pgvectorscale container image is below 0\.9\.1/],
  ]) {
    for (const registry of ['', 'docker.io/', '${REG}/', '${REG}', '${REG:-docker.io}/', '${REG:-docker.io/}', 'ghcr.io/${TEAM}/', '${A}/${B}/']) {
      for (const findings of [from(registry + image), compose(registry + image)]) {
        assert.equal(findings.length, 1, registry + image);
        assert.match(findings[0].message, message);
      }
    }
  }
  assert.match(from('cimg/node:18.20')[0].message, /end-of-life or unsupported release line/);
  assert.match(from('postgis/postgis:15-3.4')[0].message, /does not establish the deployed minor version/);
  // Prose and comments are not image lines.
  assert.deepEqual(inspectAdvisories('RUN echo "from postgres"\n# FROM postgres\nENV X=image: node\n', 'Dockerfile'), []);
});

test('an image named only by a variable cannot be recognised, and the report lists that limit', () => {
  for (const image of ['${POSTGRES_IMAGE}', '${IMAGE:-postgres:16}', '$IMAGE']) assert.deepEqual(from(image), [], image);
  assert.ok(ADVISORY_NOT_ANSWERED.some((limit) => limit.includes('images named only by a variable')));
  assert.deepEqual(assessAdvisoryVintage().notAnswered, [...ADVISORY_NOT_ANSWERED]);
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

test('an image behind COPY --from or RUN --mount is read, and a build stage there is not an image', () => {
  const lines = (text) => inspectAdvisories('FROM node:24.24.0 AS postgres\nFROM postgres AS build\n' + text + '\n', 'Dockerfile');
  for (const [text, message] of [
    ['COPY --from=node:18-alpine /usr/local/bin/node /bin/', /^Node\.js container image uses an end-of-life/],
    ['  copy --chown=1:1 --from=postgres:16.2 /a /b', /^PostgreSQL container image minor version is below/],
    ['COPY --from=${P}postgres:12 --link /a /b', /^PostgreSQL container image uses an end-of-life/],
    ['RUN --mount=type=bind,from=edoburu/pgbouncer:1.20.0,target=/x true', /^PgBouncer container image is below/],
    ['RUN --mount=type=cache,target=/y --mount=from=library/postgres,target=/x true', /^The PostgreSQL image version is not known/],
  ]) {
    const findings = lines(text);
    assert.deepEqual(findings.map((f) => f.line), [3], text);
    assert.match(findings[0].message, message);
  }
  for (const text of [
    'COPY --from=0 /a /b',
    'COPY --from=build /a /b',
    'COPY --from=postgres /a /b',
    'COPY --from=${STAGE} /a /b',
    'COPY --from=postgres:18.7 /a /b',
    'COPY postgres:16.2 /b',
    'RUN --mount=type=cache,target=/postgres:16.2 true',
    'RUN tool --from=postgres:16.2',
    '# COPY --from=postgres:16.2 /a /b',
  ]) {
    assert.deepEqual(lines(text), [], text);
  }
});

test('flags on the next lines of COPY, RUN and FROM are read, and one image is reported once per line', () => {
  const lines = (...text) => inspectAdvisories(text.join('\n') + '\n', 'Dockerfile').map((f) => f.line);
  assert.deepEqual(lines('RUN --mount=type=bind,from=node:18,target=/x \\', '  --mount=type=bind,from=postgres:12,target=/y true'), [1, 2]);
  assert.deepEqual(lines('COPY \\', '  --from=node:18 \\', '  --chown=1:1 \\', '  /a /b'), [2]);
  assert.deepEqual(lines('COPY --chown=1:1 \\', '# a comment may stand between', '  --from=node:18 /a /b'), [3]);
  assert.deepEqual(lines('FROM --platform=linux/amd64 \\', '  node:18 AS tools', 'COPY --from=tools /a /b'), [2]);
  assert.deepEqual(lines('RUN --mount=type=bind,from=node:18,target=/x --mount=type=bind,from=node:18,target=/y true'), [1]);
  // The name of a stage can stand on the next line, too.
  assert.deepEqual(lines('FROM node:24.24.0 \\', '  AS node', 'FROM node:24.24.0', 'COPY --from=node /a /b'), []);
  assert.deepEqual(lines('FROM --platform=linux/amd64 \\', 'node:24.24.0 \\', '# a comment', 'AS node', 'COPY --from=node /a /b'), []);
  assert.deepEqual(lines('FROM node:24.24.0', '  AS node', 'COPY --from=node /a /b'), [3]);
  // After the first word of the command nothing is a flag of the instruction.
  assert.deepEqual(lines('RUN tool \\', '  --from=postgres:12'), []);
  assert.deepEqual(lines('RUN --mount=type=cache,target=/c tool \\', '  --mount=type=bind,from=postgres:12'), []);
  assert.deepEqual(lines('COPY --chown=1:1 /a /b', '  --from=postgres:12'), []);
  assert.deepEqual(lines('ENV A=1 \\', '  --from=postgres:12'), []);
});

test('an image tag without a patch number is old only when its minor version is', () => {
  const { minor } = NODE_MIN_VERSION_BY_MAJOR[24];
  assert.deepEqual(from('node:24.' + minor), []);
  assert.equal(from('node:24.' + (minor - 1)).length, 1);
});

test('the table of versions counts as stale from one day after its last allowed day on', () => {
  const status = (days) => assessAdvisoryVintage({ asOf: '2026-01-01', nowMs: Date.parse('2026-01-01T00:00:00Z') + days * 86_400_000 + (days > 90 ? 1 : 0), maxAgeDays: 90 }).status;
  assert.deepEqual([0, 90, 91].map(status), ['fresh', 'fresh', 'stale']);
});

test('a report can tell "version not known" from a known hole by the message alone', () => {
  const unknown = new Set();
  for (const image of [
    ...['postgres', 'postgres:16', 'postgres:20.1', 'postgres:12', 'postgres:16.2', 'pgbouncer', 'pgbouncer:1.26', 'pgbouncer:1.20.0'],
    ...['node', 'node:26', 'node:28.1.0', 'node:18', 'node:24.1.0', 'dpage/pgadmin4:9.1', 'pgvector/pgvector:0.8.0-pg17'],
  ]) {
    const [finding, ...rest] = from(image);
    assert.deepEqual(rest, [], image);
    assert.equal(isVersionNotKnown(finding.message), finding.detail === UNRESOLVED, image);
    if (finding.detail === UNRESOLVED) unknown.add(finding.message);
  }
  assert.equal(unknown.size, 8);
  assert.equal(isVersionNotKnown(lock({ pg: '8.0.0' })[0].message), false);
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

test('control 59: the word dot is not DNS over TLS', () => {
  const quiet = [
    "const help = 'Use dot notation, for example author.name';",
    'const dot = a.x * b.x; const dotProduct = dot / 2;',
    "const dot = fileName.lastIndexOf('.');",
    "const dot = dnsName.lastIndexOf('.');",
    "const DOT = '.'; const labels = dnsName.split(DOT);",
    "const files = await glob('**/*', { dot: true });",
    "const graph = 'schema.dot';",
    "const label = 'DoT damage per tick';",
    "const theme = {\n  dot: { fill: 'red' },\n  line: { stroke: 'blue' },\n};",
    // A function body is not a DNS setting, although it talks to DNS.
    "function encode(o) {\n  const s = o.kind === 'dot' ? '.' : '-';\n  return dnsEncode(s);\n}",
  ];
  for (const code of quiet) {
    for (const [file, text] of [
      ['src/a.js', code],
      // A type annotation sends the file through the token-based path.
      ['src/a.ts', code + '\nconst typed: number = 1;'],
    ]) {
      assert.deepEqual(control('59', text, file), [], file + ': ' + code);
    }
  }
  const jsx = "export const Chart = () => <Line dataKey=\"n\" dot={false} activeDot={{ r: 4 }} />;";
  for (const file of ['src/chart.jsx', 'src/chart.tsx']) assert.deepEqual(control('59', jsx, file), [], file);
});

test('control 59: DoT, DoH, DoQ and QUIC settings are still reported', () => {
  const reported = [
    ["const resolver = { doh: 'https://dns.example/dns-query', ecdhCurve: 'X25519' };", 1],
    ["const doh = 'https://dns.example/dns-query';", 1],
    ["const upstream = {\n  host: '192.0.2.1',\n  port: 853,\n  dot: true,\n};", 4],
    ["const upstream = {\n  protocol: 'dot',\n  host: 'dns.example',\n};", 2],
    ["const upstreams = [\n  // primary\n  {\n    kind: 'doq',\n    address: '192.0.2.1',\n    port: 853,\n  },\n];", 4],
    ["const servers = ['tls://192.0.2.1:853']; const mode = 'dot';", 1],
    ["const transport = 'dns-over-tls';", 1],
    ["logger.info('DoT resolver enabled');", 1],
    ['const r = dotResolver;', 1],
    ["const t = { quic: true, alpn: 'h3' };", 1],
  ];
  for (const [code, line] of reported) {
    for (const [file, text] of [
      ['src/a.js', code],
      ['src/a.ts', code + '\nconst typed: number = 1;'],
    ]) {
      assert.deepEqual(
        control('59', text, file).map((f) => f.line),
        [line],
        file + ': ' + code,
      );
    }
  }
  // A hybrid group in the file still clears the warning.
  assert.deepEqual(control('59', "const resolver = { doh: 'https://dns.example', ecdhCurve: 'X25519MLKEM768' };", 'src/a.js'), []);
});

test('control 59: the classical group list rule reads the same DNS context', () => {
  const list = "const tls = { ecdhCurve: 'X25519:P-256' };\n";
  for (const [file, tail] of [
    ['src/a.js', ''],
    ['src/a.ts', 'const typed: number = 1;\n'],
  ]) {
    const lines = (code) =>
      inspectJsSecurity(code + list + tail, file)
        .findings.filter((f) => f.control === '59')
        .map((f) => f.line);
    assert.deepEqual(lines("const help = 'Use dot notation';\n"), [], file);
    assert.deepEqual(lines("const files = glob('**/*', { dot: true });\n"), [], file);
    assert.deepEqual(lines("const resolver = { dot: true, port: 853 };\n"), [1], file);
    assert.deepEqual(lines("const transport = { quic: true, alpn: 'h3' };\n"), [1], file);
  }
});

test('control 49: a TypeScript file gets one warning for each classical group setting, at its own line', () => {
  const source = [
    "import { Pool } from 'pg';",
    'export const pool = new Pool({',
    "  ssl: { rejectUnauthorized: true, ecdhCurve: 'X25519' },",
    '});',
    'export const other = {',
    '  ecdhCurve:',
    "    'P-256:P-384',",
    '};',
    "export const hybrid = { ecdhCurve: 'X25519MLKEM768:X25519' };",
  ].join('\n');
  for (const [file, tail] of [
    ['src/db.js', ''],
    ['src/db.ts', '\nexport const typed: number = 1;\n'],
  ]) {
    const pinned = control('49', source + tail, file).filter((f) => /classical/i.test(f.message));
    assert.deepEqual(pinned.map((f) => f.line), [3, 6], file);
  }
});

const HAPROXY_OK = 'global\n  ssl-default-bind-curves X25519MLKEM768:X25519\n  ssl-default-bind-options ssl-min-ver TLSv1.3\n';
const haproxy = (text) => control('39', text, 'haproxy.cfg');

test('HAProxy: curves, ciphersuites and ssl-min-ver on a bind or server line are read', () => {
  // Present and classical-only.
  for (const line of [
    'bind :443 ssl crt /a.pem curves X25519:P-256',
    'bind :443 ssl crt /a.pem curves "X25519:P-256" alpn h2',
    'server db 192.0.2.1:5432 ssl verify required curves P-256',
    'server-template db 3 db.example:5432 ssl curves P-256',
    'default-server ssl curves P-256',
  ]) {
    const findings = haproxy('frontend f\n  ' + line + '\n');
    assert.deepEqual(findings.map((f) => f.line), [2], line);
    assert.match(findings[0].message, /omits RFC 10024 hybrid PQC groups; put X25519MLKEM768/);
    assertShortEnglish(findings[0].message);
  }
  assert.match(haproxy('listen l\n  bind :443 ssl crt /a.pem ciphersuites TLS_AES_128_GCM_SHA256\n')[0].message, /128-bit/);
  const old = haproxy('listen l\n  bind :443 ssl crt /a.pem curves X25519MLKEM768:X25519 ssl-min-ver TLSv1.2\n');
  assert.deepEqual(old.map((f) => f.line), [2]);
  assert.match(old[0].message, /Set ssl-min-ver TLSv1\.3; if some clients still need TLS 1\.2/);
  assertShortEnglish(old[0].message);
  // The bind line inherits the default minimum version.
  assert.deepEqual(
    haproxy('global\n  ssl-default-bind-options ssl-min-ver TLSv1.2\nlisten l\n  bind :443 ssl crt /a.pem curves X25519MLKEM768\n').map((f) => f.line),
    [2],
  );
  // force-tlsv13 on the line leaves only TLS 1.3, whatever the default minimum version is.
  for (const [options, line] of [['ssl-min-ver TLSv1.2', ' force-tlsv13'], ['force-tlsv13', '']]) {
    const text = 'global\n  ssl-default-bind-options ' + options + '\nfrontend f\n  bind :443 ssl crt /a.pem curves X25519MLKEM768:X25519' + line + '\n';
    assert.deepEqual(haproxy(text), [], text);
  }
  // Hybrid and TLS 1.3 only, and absent.
  assert.deepEqual(haproxy('listen l\n  bind :443 ssl crt /a.pem curves X25519MLKEM768:X25519 ssl-min-ver TLSv1.3\n'), []);
  assert.deepEqual(haproxy('listen l\n  bind :443 ssl crt /a.pem\n  server db 192.0.2.1:5432 ssl\n'), []);
});

test('HAProxy: a hybrid default keeps plain bind lines quiet and an overriding line is judged by its own values', () => {
  assert.deepEqual(haproxy(HAPROXY_OK + 'listen l\n  bind :443 ssl crt /a.pem\n  bind :8443 ssl crt /b.pem alpn h2 ssl-min-ver TLSv1.3\n'), []);
  // Names and values that only look like options, comments and variables say nothing about the groups.
  assert.deepEqual(
    haproxy(HAPROXY_OK + 'listen l\n  bind /run/curves ssl crt /a.pem\n  server curves 192.0.2.1:5432 ssl\n  # bind :9443 ssl curves P-256\n  bind :9443 ssl crt /a.pem curves "$CURVES"\n'),
    [],
  );
  const override = haproxy(HAPROXY_OK + 'listen l\n  bind :443 ssl crt /a.pem curves X25519 ssl-min-ver TLSv1.2\n');
  assert.deepEqual(override.map((f) => f.line), [5]);
  assert.match(override[0].message, /omits RFC 10024/);
  assert.deepEqual(haproxy(HAPROXY_OK + 'listen l\n  bind :443 ssl crt /a.pem ssl-min-ver TLSv1.2\n').map((f) => f.line), [5]);
});

const nginx = (text) => control('39', text, 'nginx.conf');

test('nginx: a directive is read to its semicolon, not to the end of the line', () => {
  const split = nginx('http {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve\n    X25519:prime256v1;\n}\n');
  assert.deepEqual(split.map((f) => f.line), [3]);
  assert.match(split[0].message, /only classical curves .*; put X25519MLKEM768/);
  assertShortEnglish(split[0].message);
  assert.deepEqual(nginx('server { listen 443 ssl; ssl_ecdh_curve X25519:prime256v1; }\n').map((f) => f.line), [1]);
  const old = nginx('ssl_ecdh_curve X25519MLKEM768:X25519;\nssl_protocols\n  TLSv1.2 # old clients\n  TLSv1.3;\n');
  assert.deepEqual(old.map((f) => f.line), [2]);
  assert.match(old[0].message, /Allow only TLSv1\.3; if some clients still need TLS 1\.2/);
  assertShortEnglish(old[0].message);

  for (const clean of [
    'http {\n  ssl_protocols\n    TLSv1.3;\n  ssl_ecdh_curve\n    X25519MLKEM768:X25519;\n}\n',
    'ssl_ecdh_curve "X25519MLKEM768 / X25519:prime256v1";\n',
    'http {\n  ssl_protocols TLSv1.3;\n}\n',
    '# ssl_ecdh_curve\n#   X25519;\n',
    // `auto` leaves the list to OpenSSL, so it is not a classical-only list.
    'ssl_ecdh_curve auto;\n',
  ]) {
    assert.deepEqual(nginx(clean), [], clean);
  }
  // A line without its semicolon does not swallow the directive after it.
  assert.deepEqual(nginx('ssl_session_timeout 1d\nssl_ecdh_curve X25519;\n').map((f) => f.line), [2]);
  assert.deepEqual(nginx('<% if tls %>\nssl_ecdh_curve X25519;\n<% end %>\n').map((f) => f.line), [2]);
});

test('postgresql.conf: ssl_ecdh_curve and the missing ssl_groups are one finding', () => {
  const pg = (text) => control('39', text, 'postgresql.conf');
  const findings = pg("ssl = on\nssl_ecdh_curve = 'prime256v1'\nssl_min_protocol_version = 'TLSv1.2'\n");
  assert.deepEqual(findings.map((f) => f.line), [2]);
  assert.match(findings[0].message, /On PostgreSQL 18 or later replace it with ssl_groups .* on 17 or older keep it until you upgrade/);
  // PostgreSQL 18 renamed the setting and still accepts the old name.
  assert.doesNotMatch(findings[0].message, /removed/);
  assertShortEnglish(findings[0].message);
  // Both causes stay reported when they are separate.
  assert.deepEqual(pg('ssl = on\n').map((f) => f.line), [1]);
  assert.deepEqual(pg("ssl = on\nssl_ecdh_curve = 'prime256v1'\nssl_groups = 'X25519:prime256v1'\n").map((f) => f.line), [2, 3]);
  assert.deepEqual(pg("ssl = on\nssl_groups = 'X25519MLKEM768:X25519'\nssl_min_protocol_version = 'TLSv1.3'\n"), []);
});

test('no warning text of the rule modules is longer than 300 characters', () => {
  // The default report cuts a longer text, and the advice stands at its end. A value that is only known while the rule runs
  // counts as the longest one that can stand there, or as 40 characters. The tests above check the texts that insert more.
  const LONGEST = new Map([
    ['base', 'postgresql.auto.conf'.length],
    ['label', 'refresh_materialized_view'.length],
  ]);
  for (const file of ['advisories', 'config-scan', 'js-scan', 'pqc-scan', 'sql-scan']) {
    const source = fs.readFileSync(path.join(__dirname, '../lib', file + '.cjs'), 'utf8');
    const constants = new Map(LONGEST);
    const lengthOf = (node) => {
      if (node.type === 'Literal') return typeof node.value === 'string' ? node.value.length : null;
      if (node.type === 'Identifier') return constants.get(node.name) ?? null;
      if (node.type === 'TemplateLiteral') {
        const inserted = node.expressions.reduce((sum, item) => sum + (lengthOf(item) ?? 40), 0);
        return node.quasis.reduce((sum, item) => sum + item.value.cooked.length, inserted);
      }
      const parts = { BinaryExpression: ['left', 'right'], ConditionalExpression: ['consequent', 'alternate'] }[node.type];
      if (!parts || (node.type === 'BinaryExpression' && node.operator !== '+')) return null;
      const [a, b] = parts.map((part) => lengthOf(node[part]));
      if (a === null && b === null) return null;
      return node.type === 'BinaryExpression' ? (a ?? 40) + (b ?? 40) : Math.max(a ?? 40, b ?? 40);
    };
    let texts = 0;
    const walk = (node) => {
      if (Array.isArray(node)) return node.forEach(walk);
      if (!node || typeof node.type !== 'string') return;
      // String.raw holds the source of a regular expression here, never a text of the report.
      if (node.type === 'TaggedTemplateExpression') return;
      const length = lengthOf(node);
      if (length !== null) {
        if (length > 60) texts++;
        assert.ok(length <= 300, 'lib/' + file + '.cjs:' + node.loc.start.line + ' has a text of ' + length + ' characters');
        return;
      }
      for (const value of Object.values(node)) if (value && typeof value === 'object') walk(value);
      if (node.type === 'VariableDeclarator' && node.init && lengthOf(node.init) !== null) constants.set(node.id.name, lengthOf(node.init));
    };
    walk(acorn.parse(source, { ecmaVersion: 'latest', locations: true }));
    assert.ok(texts > 20, file + ': only ' + texts + ' texts were found');
  }
});

test('the new line readers stay linear on 128 KiB adversarial input', () => {
  const size = 128 * 1024;
  const fill = (unit) => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
  const inputs = [
    ['Dockerfile', 'FROM ' + fill('${A}/') + 'postgres'],
    ['Dockerfile', 'FROM ' + fill('a') + '/node'],
    ['Dockerfile', 'FROM ' + fill('${A}') + 'postgres'],
    ['Dockerfile', 'COPY' + fill(' --from=a')],
    ['Dockerfile', 'RUN --mount=' + fill('from=,')],
    ['Dockerfile', 'FROM x' + fill(' AS ')],
    ['Dockerfile', 'FROM x AS y' + fill(' ') + 'z'],
    ['docker-compose.yml', 'image: ' + fill('postgres:')],
    ['nginx.conf', fill(';')],
    ['nginx.conf', 'ssl_ecdh_curve ' + fill('X25519 ')],
    ['nginx.conf', fill('ssl_ecdh_curve\n')],
    ['nginx.conf', fill('{ ssl_ecdh_curve ')],
    ['haproxy.cfg', 'bind :443 ' + fill('curves ')],
    ['haproxy.cfg', fill('bind :1 curves P-256\n')],
    ['src/a.js', '// @ts-nocheck\nconst x = {\n' + fill('  dot: 1,\n') + '};\n'],
    ['src/a.ts', 'let t: number = 1;\n' + fill('{ dot: 1, ')],
    ['src/a.ts', 'let t: number = 1;\n' + fill('dot = {\n')],
    ['src/a.ts', 'let t: number = 1;\nconst s = "' + fill('dot dns') + '";'],
  ];
  for (const [file, text] of inputs) {
    const inspect = /docker/i.test(file) ? inspectAdvisories : inspectPqcSecurity;
    const started = process.hrtime.bigint();
    inspect(text, file);
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
    assert.ok(elapsedMs < 2000, file + ' ' + JSON.stringify(text.slice(0, 40)) + ' took ' + Math.round(elapsedMs) + ' ms');
  }
});
