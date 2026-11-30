'use strict';

// v0.6.0 CONF package: postgresql.conf / postgresql.auto.conf TLS and logging settings,
// committed libpq client files (.pgpass, pg_service.conf), package.json PGPASSWORD scripts,
// and container PGSSLMODE values. All secrets below are obviously fake test values.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { inspectConfigSecurity } = require('../lib/config-scan.cjs');
const { assessControls } = require('../lib/controls.cjs');
const { scanProject, atomicApply } = require('../lib/workspace.cjs');

const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');
const FAKE = 'fake-test-value-not-a-secret';

function pairs(text, file) {
  return inspectConfigSecurity(text, file).map((f) => [f.control, f.line]);
}

// Each case is [text, expected [control, line] pairs]; every case is its own file.
function assertCases(file, cases) {
  for (const [text, expected] of cases) {
    assert.deepEqual(pairs(text, file), expected, file + ' ' + JSON.stringify(text));
  }
}

function tempProject(t, files, prefix = 'npd-v060-conf-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, ...rel.split('/'));
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

const pgPackage = JSON.stringify({ name: 'conf-fixture', dependencies: { pg: '8.13.1' } });

test('S3: ssl_min_protocol_version TLSv1 and TLSv1.1 are control 36; TLSv1.2+, max version and comments are not', () => {
  for (const file of ['postgresql.conf', 'postgresql.auto.conf', 'db/postgresql.conf']) {
    assertCases(file, [
      ["ssl_min_protocol_version = 'TLSv1'", [['36', 1]]],
      ['ssl_min_protocol_version = TLSv1.1   # legacy clients', [['36', 1]]],
      ["ssl_min_protocol_version 'tlsv1'", [['36', 1]]],
      ["SSL_MIN_PROTOCOL_VERSION='TLSv1.1'", [['36', 1]]],
      ["ssl = on\n\nssl_min_protocol_version = 'TLSv1'", [['36', 3]]],
      ["ssl_min_protocol_version = 'TLSv1.2'", []],
      ["ssl_min_protocol_version = 'TLSv1.3'", []],
      ["#ssl_min_protocol_version = 'TLSv1'", []],
      ["   # ssl_min_protocol_version = 'TLSv1'", []],
      ["ssl_max_protocol_version = 'TLSv1.1'", []],
      ["ssl_min_protocol_version = 'TLSv1'\nssl_min_protocol_version = 'TLSv1.3'", []],
    ]);
  }
  const [finding] = inspectConfigSecurity("ssl_min_protocol_version = 'TLSv1'", 'postgresql.conf');
  assert.equal(finding.detail, '전송 TLS 비활성화 또는 인증서 검증 우회 표식');
  assert.match(finding.message, /TLSv1\.2/);
});

test('S3: ssl_ciphers is parsed as OpenSSL tokens, so exclusions and the PostgreSQL default are not flagged', () => {
  const quoted = (value) => "ssl_ciphers = '" + value + "'";
  assertCases('postgresql.conf', [
    // The verified fixture: an explicit RC4 token after the PostgreSQL default.
    [quoted('HIGH:MEDIUM:+3DES:!aNULL:RC4'), [['36', 1]]],
    [quoted('HIGH:NULL'), [['36', 1]]],
    [quoted('HIGH:eNULL'), [['36', 1]]],
    [quoted('HIGH:aNULL'), [['36', 1]]],
    [quoted('ADH:HIGH'), [['36', 1]]],
    [quoted('AECDH:HIGH'), [['36', 1]]],
    [quoted('EXP'), [['36', 1]]],
    [quoted('EXPORT'), [['36', 1]]],
    [quoted('LOW'), [['36', 1]]],
    [quoted('MD5'), [['36', 1]]],
    [quoted('DES'), [['36', 1]]],
    [quoted('RC4-SHA:AES128-SHA'), [['36', 1]]],
    [quoted('EXP-RC4-MD5'), [['36', 1]]],
    [quoted('NULL-SHA256'), [['36', 1]]],
    [quoted('ADH-AES256-SHA'), [['36', 1]]],
    [quoted('DES-CBC-SHA'), [['36', 1]]],
    [quoted('EDH-RSA-DES-CBC-SHA'), [['36', 1]]],
    [quoted('TLS_RSA_WITH_DES_CBC_SHA'), [['36', 1]]],
    [quoted('TLS_DH_anon_WITH_AES_128_CBC_SHA'), [['36', 1]]],
    // '+' inside a string is a logical AND; a leading '+' only reorders, so the name is still read.
    [quoted('HIGH:kRSA+RC4'), [['36', 1]]],
    [quoted('HIGH:+RC4'), [['36', 1]]],
    // Commas and spaces are also separators; unquoted values and trailing comments are read.
    [quoted('HIGH, eNULL'), [['36', 1]]],
    [quoted('HIGH LOW'), [['36', 1]]],
    ['ssl_ciphers = RC4   # legacy', [['36', 1]]],
    // Negatives: PostgreSQL default, common hardening strings, exclusions, 3DES and commands.
    [quoted('HIGH:MEDIUM:+3DES:!aNULL'), []],
    [quoted('HIGH:!aNULL:!MD5'), []],
    [quoted('ALL:!ADH:!LOW:!EXP:!MD5:@STRENGTH'), []],
    [quoted('HIGH:-NULL:-RC4'), []],
    [quoted('HIGH:!eNULL:!EXPORT:!DES:!RC4'), []],
    [quoted('DES-CBC3-SHA:3DES:EDH-RSA-DES-CBC3-SHA'), []],
    [quoted('TLS_RSA_WITH_3DES_EDE_CBC_SHA'), []],
    [quoted('ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM'), []],
    [quoted('ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384'), []],
    [quoted('HIGH:aECDSA:aRSA:@SECLEVEL=2'), []],
    ["# ssl_ciphers = 'RC4'", []],
    [quoted('RC4') + "\n" + quoted('HIGH:!aNULL'), []],
  ]);
});

test('S3: ssl_ciphers also splits on ";" and compares names case-insensitively, as OpenSSL 4.0 does', () => {
  const quoted = (value) => "ssl_ciphers = '" + value + "'";
  assertCases('postgresql.conf', [
    // OpenSSL separates cipher strings with ';' as well as ':', ',' and spaces.
    [quoted('HIGH;LOW'), [['36', 1]]],
    [quoted('HIGH; RC4-SHA'), [['36', 1]]],
    [quoted('HIGH;!MD5'), []],
    [quoted('HIGH;MEDIUM;+3DES;!aNULL'), []],
    [quoted('HIGH;-RC4;!eNULL'), []],
    // OpenSSL 4.0 and later match names case-insensitively, so lowercase weak names count there,
    // and the retired aliases aDH and aECDH resolve to the anonymous ADH and AECDH.
    [quoted('high:rc4'), [['36', 1]]],
    [quoted('HIGH:low'), [['36', 1]]],
    [quoted('HIGH:Exp'), [['36', 1]]],
    [quoted('HIGH:anull'), [['36', 1]]],
    [quoted('HIGH:aDH'), [['36', 1]]],
    [quoted('HIGH:aECDH'), [['36', 1]]],
    [quoted('HIGH:kRSA+rc4'), [['36', 1]]],
    [quoted('HIGH:adh-aes256-sha'), [['36', 1]]],
    [quoted('HIGH:des-cbc-sha'), [['36', 1]]],
    [quoted('HIGH:tls_dh_anon_with_aes_128_cbc_sha'), [['36', 1]]],
    // Lowercase exclusions and strong lowercase names stay unflagged.
    [quoted('high:!anull:!md5'), []],
    [quoted('HIGH:!aDH:!aECDH:-adh'), []],
    [quoted('ecdhe-ecdsa-aes128-gcm-sha256:ecdhe-rsa-aes256-gcm-sha384'), []],
    [quoted('des-cbc3-sha:3des:tls_rsa_with_3des_ede_cbc_sha'), []],
  ]);
});

test('S3: log_connections and log_disconnections off/false/0/no/empty are control 28; on and PG18 option lists are not', () => {
  for (const setting of ['log_connections', 'log_disconnections']) {
    assertCases('postgresql.conf', [
      [setting + ' = off', [['28', 1]]],
      [setting + ' = false', [['28', 1]]],
      [setting + ' = 0', [['28', 1]]],
      [setting + ' = no', [['28', 1]]],
      [setting + " = ''", [['28', 1]]],
      [setting + " = 'off'", [['28', 1]]],
      [setting.toUpperCase() + ' = OFF', [['28', 1]]],
      [setting + ' off   # too noisy', [['28', 1]]],
      [setting + '=0', [['28', 1]]],
      [setting + ' = on', []],
      [setting + ' = true', []],
      [setting + " = 'on'", []],
      ['# ' + setting + ' = off', []],
      [setting + ' =', []],
      // The last assignment in a file wins.
      [setting + ' = off\n' + setting + ' = on', []],
      [setting + ' = on\n' + setting + ' = off', [['28', 2]]],
    ]);
  }
  // PostgreSQL 18 turns log_connections into an option list; non-empty lists are never flagged.
  assertCases('postgresql.conf', [
    ["log_connections = 'receipt,authentication,authorization'", []],
    ["log_connections = 'all'", []],
    ["log_connections = 'setup_durations'", []],
    ["log_connections = 'receipt, authentication'", []],
  ]);
  const [finding] = inspectConfigSecurity('log_connections = off', 'postgresql.auto.conf');
  assert.equal(finding.control, '28');
  assert.equal(finding.detail, '감사 또는 로그 설정 표식');
});

test('S3: debug_print_parse, debug_print_rewritten and debug_print_plan on/true/1/yes are control 28', () => {
  for (const setting of ['debug_print_parse', 'debug_print_rewritten', 'debug_print_plan']) {
    assertCases('postgresql.conf', [
      [setting + ' = on', [['28', 1]]],
      [setting + ' = true', [['28', 1]]],
      [setting + ' = 1', [['28', 1]]],
      [setting + ' = yes', [['28', 1]]],
      [setting + " = 'on'   # trace", [['28', 1]]],
      [setting + ' = off', []],
      [setting + ' = false', []],
      ['#' + setting + ' = on', []],
    ]);
  }
  assertCases('postgresql.conf', [
    ['debug_pretty_print = on', []],
    ["log_statement = 'all'", []],
  ]);
});

test('S3: findings from one postgresql.conf stay in line order and never echo values', () => {
  const text = [
    'ssl = on',
    "ssl_min_protocol_version = 'TLSv1'",
    "ssl_ciphers = 'HIGH:MEDIUM:+3DES:!aNULL:RC4'",
    'log_connections = off',
    'log_disconnections = off',
    'debug_print_parse = on',
    'debug_print_plan = on',
    "log_statement = 'all'",
    'ssl = off',
  ].join('\n');
  const findings = inspectConfigSecurity(text, 'postgresql.conf');
  assert.deepEqual(
    findings.map((f) => [f.control, f.line]),
    [
      ['36', 2],
      ['36', 3],
      ['28', 4],
      ['28', 5],
      ['28', 6],
      ['28', 7],
      ['36', 9],
    ],
  );
  for (const f of findings) {
    assert.deepEqual(Object.keys(f).sort(), ['control', 'detail', 'file', 'line', 'message']);
    assert.ok(!/TLSv1'|RC4'|HIGH:MEDIUM/.test(f.message), f.message);
  }
  // postgresql.auto.conf (ALTER SYSTEM output) gets the same rules, including the existing ssl = off.
  assert.deepEqual(pairs("# Do not edit this file manually!\nssl = 'off'\nlog_connections = 'off'", 'postgresql.auto.conf'), [
    ['36', 2],
    ['28', 3],
  ]);
});

test('S3: a committed .pgpass flags every non-comment, non-empty line without echoing the entry', () => {
  const text = [
    '# hostname:port:database:username:password',
    '',
    '   ',
    'db.example.invalid:5432:app:app:' + FAKE,
    '  # indented comment',
    '*:*:*:replicator:' + FAKE,
  ].join('\n');
  for (const file of ['.pgpass', 'deploy/.pgpass', 'deploy\\.pgpass']) {
    const findings = inspectConfigSecurity(text, file);
    assert.deepEqual(
      findings.map((f) => [f.control, f.line]),
      [
        ['35', 4],
        ['35', 6],
      ],
      file,
    );
    assert.ok(!JSON.stringify(findings).includes(FAKE), file);
    assert.equal(findings[0].detail, '하드코딩된 DB 연결 문자열 또는 자격증명 리터럴 표식');
  }
  assert.deepEqual(pairs('# only a reminder comment\n\n', '.pgpass'), []);
  // Exact names only.
  for (const other of ['.pgpass.bak', 'pgpass', '.PGPASS', '.pgpassrc']) {
    assert.deepEqual(pairs('db:5432:app:app:' + FAKE, other), [], other);
  }
});

test('S3: pg_service.conf and .pg_service.conf are control 35 only when a literal password= key is present', () => {
  for (const file of ['pg_service.conf', '.pg_service.conf', 'etc/pg_service.conf']) {
    assertCases(file, [
      ['[app]\nhost=db.example.invalid\nuser=app\npassword=' + FAKE, [['35', 4]]],
      ['[app]\n  password = ' + FAKE, [['35', 2]]],
      ['[app]\nPASSWORD=' + FAKE, [['35', 2]]],
      ['# comment\n[app]\nhost=db.example.invalid\nport=5432\nsslmode=verify-full', []],
      ['[app]\npassword=', []],
      ['[app]\npassword=   ', []],
      ['[app]\npassword=${PGPASSWORD}', []],
      ['[app]\npassword=$PGPASSWORD', []],
      ['[app]\npassword=<password>', []],
      ['[app]\npassword=***', []],
      ['[app]\n# password=' + FAKE, []],
      ['[app]\npassfile=/run/secrets/pgpass', []],
    ]);
  }
  const findings = inspectConfigSecurity('[app]\npassword=' + FAKE, 'pg_service.conf');
  assert.ok(!JSON.stringify(findings).includes(FAKE));
  assert.deepEqual(pairs('[app]\npassword=' + FAKE, 'PG_SERVICE.CONF'), []);
});

test('S5: package.json scripts that set PGPASSWORD to a literal are control 35 at the script line', () => {
  const manifest = {
    name: 'scripts-fixture',
    description: 'Set PGPASSWORD=' + FAKE + ' before running',
    config: { scripts: { nested: 'PGPASSWORD=' + FAKE + ' psql' } },
    scripts: {
      migrate: 'PGPASSWORD=' + FAKE + ' psql -h db -f db/m.sql',
      fromEnv: 'PGPASSWORD=$PGPASS psql -h db',
      fromEnvBraces: 'PGPASSWORD=${PGPASS} psql -h db',
      crossEnv: 'cross-env PGPASSWORD=' + FAKE + ' psql',
      shell: 'sh -c "PGPASSWORD=\\"' + FAKE + '\\" psql"',
      shellFromEnv: 'sh -c "PGPASSWORD=\\"$PGPASS\\" psql"',
      exported: 'export PGPASSWORD=' + FAKE + ' && psql',
      single: "sh -c 'PGPASSWORD=" + FAKE + " psql'",
      placeholder: 'PGPASSWORD=<password> psql',
      masked: 'PGPASSWORD=*** psql',
      empty: 'PGPASSWORD= psql',
      command: 'PGPASSWORD=$(cat /run/secrets/pg) psql',
      windows: 'set PGPASSWORD=%PGPASS%&& psql',
      prefixed: 'MY_PGPASSWORD=' + FAKE + ' node seed.js',
      later: 'npm run build && PGPASSWORD=' + FAKE + ' pg_dump app',
    },
  };
  const text = JSON.stringify(manifest, null, 2);
  const lineOf = (key) => text.split('\n').findIndex((l) => l.includes('"' + key + '":')) + 1;
  const findings = inspectConfigSecurity(text, 'package.json');
  assert.deepEqual(
    findings.map((f) => f.line),
    ['migrate', 'crossEnv', 'shell', 'exported', 'single', 'later'].map(lineOf),
  );
  assert.ok(findings.every((f) => f.control === '35'));
  assert.ok(!JSON.stringify(findings).includes(FAKE));

  // Minified manifests, CRLF line ends and a BOM keep line numbers aligned with the report.
  assert.deepEqual(
    pairs(JSON.stringify({ scripts: { m: 'PGPASSWORD=' + FAKE + ' psql' } }), 'package.json'),
    [['35', 1]],
  );
  const crlf = '{\r\n  "name": "x",\r\n  "scripts": {\r\n    "m": "PGPASSWORD=' + FAKE + ' psql"\r\n  }\r\n}\r\n';
  assert.deepEqual(pairs(String.fromCharCode(0xfeff) + crlf, 'package.json'), [['35', 4]]);
  // Invalid JSON, non-object scripts and other files are ignored.
  assert.deepEqual(pairs('{"scripts": {"m": "PGPASSWORD=' + FAKE + ' psql"', 'package.json'), []);
  assert.deepEqual(pairs('{"scripts": ["PGPASSWORD=' + FAKE + ' psql"]}', 'package.json'), []);
  assert.deepEqual(pairs('{"scripts": {"m": "PGPASSWORD=' + FAKE + ' psql"}}', 'other.json'), []);
});

test('S5: docker-style --env=PGPASSWORD=<literal> and -e=PGPASSWORD=<literal> scripts are control 35; expansions and placeholders are not', () => {
  const manifest = {
    name: 'docker-scripts-fixture',
    scripts: {
      envEq: 'docker run --rm --env=PGPASSWORD=' + FAKE + ' postgres:17 psql -h db',
      shortEq: 'docker run --rm -e=PGPASSWORD=' + FAKE + ' postgres:17 psql -h db',
      envEqQuoted: 'docker run --env=PGPASSWORD="' + FAKE + '" postgres:17 psql',
      envEqSingle: "podman run --env=PGPASSWORD='" + FAKE + "' postgres:17 psql",
      envEqLater: 'docker run --env=PGHOST=db --env=PGPASSWORD=' + FAKE + ' postgres:17 psql',
      envEqVar: 'docker run --env=PGPASSWORD=$PGPASS postgres:17 psql',
      envEqBraces: 'docker run --env=PGPASSWORD=${PGPASS} postgres:17 psql',
      shortEqVar: 'docker run -e=PGPASSWORD=${PGPASS} postgres:17 psql',
      envEqPlaceholder: 'docker run --env=PGPASSWORD=<password> postgres:17 psql',
      envEqMasked: 'docker run --env=PGPASSWORD=*** postgres:17 psql',
      envEqCommand: 'docker run --env=PGPASSWORD=$(cat /run/secrets/pg) postgres:17 psql',
      envEqEmpty: 'docker run --env=PGPASSWORD= postgres:17 psql',
      passThrough: 'docker run --env=PGPASSWORD --env PGPASSWORD postgres:17 psql',
      prefixed: 'docker run --env=MY_PGPASSWORD=' + FAKE + ' node seed.js',
      envFile: 'docker run --env-file=.env postgres:17 psql',
    },
  };
  const text = JSON.stringify(manifest, null, 2);
  const lineOf = (key) => text.split('\n').findIndex((l) => l.includes('"' + key + '":')) + 1;
  const findings = inspectConfigSecurity(text, 'package.json');
  assert.deepEqual(
    findings.map((f) => [f.control, f.line]),
    ['envEq', 'shortEq', 'envEqQuoted', 'envEqSingle', 'envEqLater'].map((key) => ['35', lineOf(key)]),
  );
  assert.ok(!JSON.stringify(findings).includes(FAKE));
  assert.deepEqual(
    pairs(JSON.stringify({ scripts: { m: 'docker run --env=PGPASSWORD=' + FAKE + ' postgres:17 psql' } }), 'package.json'),
    [['35', 1]],
  );
});

test('J1: container PGSSLMODE disable, allow, prefer and no-verify are control 36 in compose and Dockerfile', () => {
  const compose = [
    'services:',
    '  app:',
    '    environment:',
    '      PGSSLMODE: disable',
    '      - PGSSLMODE=no-verify',
    '      - "PGSSLMODE=allow"',
    "      PGSSLMODE: 'prefer'   # dev only",
    '      "PGSSLMODE": "disable"',
    '      PGSSLMODE : allow',
    '      PGSSLMODE: verify-full',
    '      PGSSLMODE: require',
    '      PGSSLMODE: verify-ca',
    '      PGSSLMODE: ${PGSSLMODE}',
    // Compose substitutes the default when the variable is unset.
    '      PGSSLMODE: "${PGSSLMODE:-disable}"',
    '      # PGSSLMODE: disable',
    '      pgsslmode: disable',
    '      MY_PGSSLMODE: disable',
    '      PGSSLMODE: ""',
    '      PGSSLMODE:',
    '      PGSSLMODE: <mode>',
  ].join('\n');
  for (const file of ['docker-compose.yml', 'compose.yaml', 'deploy/docker-compose.prod.yml']) {
    assert.deepEqual(pairs(compose, file), [
      ['36', 4],
      ['36', 5],
      ['36', 6],
      ['36', 7],
      ['36', 8],
      ['36', 9],
      ['36', 14],
    ]);
  }
  const dockerfile = [
    'FROM node:22-alpine',
    'ENV PGSSLMODE=disable',
    'ENV PGSSLMODE prefer',
    'ENV PGHOST=db PGSSLMODE=no-verify',
    'env PGSSLMODE="allow"',
    // Legacy "ENV name value" form (first word has no '='): the value is the literal "= allow".
    'ENV PGSSLMODE = allow',
    'ENV PGSSLMODEX=1 PGSSLMODE=allow',
    'ENV PGHOST=db \\',
    '    PGSSLMODE=disable',
    'ENV PGSSLMODE=verify-full',
    'ENV PGSSLMODE require',
    '# ENV PGSSLMODE=disable',
    'ENV PGSSLMODEX=disable',
    'ARG PGSSLMODE_DEFAULT=disable',
    'RUN echo PGSSLMODE: none',
  ].join('\n');
  for (const file of ['Dockerfile', 'Dockerfile.prod', 'deploy\\Dockerfile']) {
    assert.deepEqual(pairs(dockerfile, file), [
      ['36', 2],
      ['36', 3],
      ['36', 4],
      ['36', 5],
      ['36', 7],
      ['36', 9],
    ]);
  }
  const [finding] = inspectConfigSecurity('    PGSSLMODE: disable', 'docker-compose.yml');
  assert.match(finding.message, /verify-full/);
  assert.equal(finding.detail, '전송 TLS 비활성화 또는 인증서 검증 우회 표식');
  // Hidden Unicode inside the value does not hide a weak mode.
  const zwsp = String.fromCharCode(0x200b);
  assert.deepEqual(pairs('    PGSSLMODE: dis' + zwsp + 'able', 'docker-compose.yml'), [['36', 1]]);
  // Only container files: the same text elsewhere is not a container environment.
  assert.deepEqual(pairs('PGSSLMODE: disable', 'config.yml'), []);
});

test('J1: ${PGSSLMODE:-mode} and ${PGSSLMODE-mode} defaults are judged as the mode used when the variable is unset', () => {
  const compose = [
    'services:',
    '  app:',
    '    environment:',
    '      PGSSLMODE: "${PGSSLMODE:-disable}"',
    '      PGSSLMODE: ${PGSSLMODE-prefer}',
    "      PGSSLMODE: '${PGSSLMODE:-no-verify}'",
    '      - PGSSLMODE=${PGSSLMODE:-allow}',
    '      - "PGSSLMODE=${PGSSLMODE-disable}"',
    '      PGSSLMODE: ${PGSSLMODE:-${FALLBACK_SSLMODE:-disable}}',
    '      PGSSLMODE: ${pgsslmode:-disable}   # unset in CI',
    // Negatives: strong defaults, no default, unknown expansions, escapes and placeholders.
    '      PGSSLMODE: ${PGSSLMODE:-verify-full}',
    '      PGSSLMODE: ${PGSSLMODE-require}',
    '      PGSSLMODE: ${PGSSLMODE:-}',
    '      PGSSLMODE: ${PGSSLMODE:?required}',
    '      PGSSLMODE: ${PGSSLMODE:-$FALLBACK_SSLMODE}',
    '      PGSSLMODE: ${PGSSLMODE:-${FALLBACK_SSLMODE}}',
    '      PGSSLMODE: $${PGSSLMODE:-disable}',
    '      PGSSLMODE: ${PGSSLMODE:-<mode>}',
    '      PGSSLMODE: ${PGSSLMODE:-disable}-suffix',
    '      MY_PGSSLMODE: ${MY_PGSSLMODE:-disable}',
  ].join('\n');
  const findings = inspectConfigSecurity(compose, 'docker-compose.yml');
  assert.deepEqual(
    findings.map((f) => [f.control, f.line]),
    [4, 5, 6, 7, 8, 9, 10].map((line) => ['36', line]),
  );
  // The default gets the same fixed weak-mode message as a literal value.
  const weak = inspectConfigSecurity('      PGSSLMODE: disable', 'docker-compose.yml')[0];
  for (const f of findings) {
    assert.equal(f.message, weak.message);
    assert.equal(f.detail, weak.detail);
  }
  // A non-lowercase default gets the node-postgres case message, as a literal does.
  const [upper] = inspectConfigSecurity('      PGSSLMODE: ${PGSSLMODE:-REQUIRE}', 'docker-compose.yml');
  assert.match(upper.message, /lowercase/);

  const dockerfile = [
    'FROM node:22-alpine',
    'ARG PGSSLMODE',
    'ENV PGSSLMODE=${PGSSLMODE:-disable}',
    'ENV PGSSLMODE="${PGSSLMODE-no-verify}"',
    'ENV PGSSLMODE ${PGSSLMODE:-prefer}',
    'ENV PGSSLMODE=${PGSSLMODE:-verify-full}',
    'ENV PGSSLMODE=${PGSSLMODE}',
    // Single quotes and an escaped '$' keep the text literal, so no default applies.
    "ENV PGSSLMODE='${PGSSLMODE:-disable}'",
    'ENV PGSSLMODE=\\${PGSSLMODE:-disable}',
  ].join('\n');
  assert.deepEqual(pairs(dockerfile, 'Dockerfile'), [
    ['36', 3],
    ['36', 4],
    ['36', 5],
  ]);
});

test('J1: Dockerfile ENV is read as name=value pairs only when the first word has "=", otherwise as the legacy "ENV name value" form', () => {
  const dockerfile = [
    'FROM node:22-alpine',
    // Legacy form: the value is the rest of the line, so these set no valid mode.
    'ENV PGSSLMODE = allow',
    'ENV PGSSLMODE =disable',
    'ENV PGSSLMODE allow # Dockerfile has no inline comments',
    'ENV PGSSLMODE verify-full extra',
    // Pair form: an empty value, a word without '=', a pair inside another value, escaped quotes.
    'ENV PGSSLMODE= disable',
    'ENV A=1 PGSSLMODE',
    'ENV OPTS="-c PGSSLMODE=disable" PGHOST=db',
    'ENV PGSSLMODE=\\"disable\\"',
    // A continued legacy value goes on past this line, so it is unknown here.
    'ENV PGSSLMODE prefer \\',
    '    PGHOST db',
    // Positives: quoted and blank-padded legacy values, quoted pairs and keys, escapes.
    'ENV PGSSLMODE "prefer"',
    "ENV PGSSLMODE 'no-verify'",
    'ENV PGSSLMODE   allow   ',
    'ENV PGSSLMODE\tdisable',
    'ENV PGHOST="db host" PGSSLMODE="prefer"',
    'ENV "PGSSLMODE"=disable',
    'ENV PGSSLMODE=dis\\able',
    'ENV PGHOST=db PGSSLMODE=allow \\',
    '    PGPORT=5432',
  ].join('\n');
  const findings = inspectConfigSecurity(dockerfile, 'Dockerfile');
  assert.deepEqual(
    findings.map((f) => [f.control, f.line]),
    [12, 13, 14, 15, 16, 17, 18, 19].map((line) => ['36', line]),
  );
  const weak = inspectConfigSecurity('ENV PGSSLMODE=disable', 'Dockerfile')[0].message;
  assert.ok(findings.every((f) => f.message === weak));
});

test('R1: a non-lowercase PGSSLMODE gets a fixed node-postgres message, not the weak-mode one', () => {
  const compose = [
    'services:',
    '  app:',
    '    environment:',
    '      PGSSLMODE: REQUIRE',
    '      - PGSSLMODE=Verify-Full',
    '      PGSSLMODE: "VERIFY-CA"',
    '      PGSSLMODE: DISABLE',
    '      PGSSLMODE: verify-full',
    '      PGSSLMODE: Bogus',
    '      PGSSLMODE: ${PGSSLMODE}',
  ].join('\n');
  const findings = inspectConfigSecurity(compose, 'docker-compose.yml');
  assert.deepEqual(
    findings.map((f) => [f.control, f.line]),
    [
      ['36', 4],
      ['36', 5],
      ['36', 6],
      ['36', 7],
    ],
  );
  const messages = new Set(findings.map((f) => f.message));
  assert.equal(messages.size, 1);
  const [message] = messages;
  assert.match(message, /node-postgres/);
  assert.match(message, /lowercase/);
  const weak = inspectConfigSecurity('      PGSSLMODE: disable', 'docker-compose.yml')[0].message;
  assert.notEqual(message, weak);
  assert.deepEqual(pairs('ENV PGSSLMODE=Require\nENV PGSSLMODE NO-VERIFY', 'Dockerfile'), [
    ['36', 1],
    ['36', 2],
  ]);
});

test('workspace: .pgpass, pg_service.conf, .pg_service.conf and postgresql.auto.conf are eligible; other dotfiles stay out', (t) => {
  const root = tempProject(t, {
    'package.json': pgPackage,
    '.pgpass': 'db:5432:app:app:' + FAKE + '\n',
    '.pg_service.conf': '[app]\npassword=' + FAKE + '\n',
    'pg_service.conf': '[app]\nhost=db\n',
    'postgresql.auto.conf': "ssl = 'off'\n",
    'deploy/.pgpass': 'db:5432:app:app:' + FAKE + '\n',
    'deploy/.pg_service.conf': '[app]\nhost=db\n',
    'etc/pg_service.conf': '[app]\nhost=db\n',
    '.eslintrc.json': '{}',
    '.github/workflows/ci.yml': 'name: ci\n',
    '.github/workflows/.pgpass': 'db:5432:app:app:' + FAKE + '\n',
    '.config/.pgpass': 'db:5432:app:app:' + FAKE + '\n',
    'vendor/.pgpass': 'db:5432:app:app:' + FAKE + '\n',
    '.env': 'PGPASSWORD=' + FAKE + '\n',
    '.npmrc': 'registry=https://registry.example.invalid/\n',
    '.pgpass.bak': 'db:5432:app:app:' + FAKE + '\n',
    '.pgpassrc': 'x\n',
    '.git-credentials': 'x\n',
    'pgpass': 'x\n',
  });
  const files = scanProject(root).files.map((f) => f.path).sort();
  assert.deepEqual(files, [
    '.eslintrc.json',
    '.github/workflows/ci.yml',
    '.pg_service.conf',
    '.pgpass',
    'deploy/.pg_service.conf',
    'deploy/.pgpass',
    'etc/pg_service.conf',
    'package.json',
    'pg_service.conf',
    'postgresql.auto.conf',
  ]);
  // Read-only: a client secret file is never an edit target.
  assert.throws(() => atomicApply(root, [{ path: '.pgpass', before: 'a', after: 'b' }]));
  assert.throws(() => atomicApply(root, [{ path: 'pg_service.conf', before: 'a', after: 'b' }]));
});

test('workspace: with Git, committed client files are listed and ignored ones are respected', (t) => {
  const root = tempProject(t, {
    'package.json': pgPackage,
    '.pgpass': 'db:5432:app:app:' + FAKE + '\n',
    '.pg_service.conf': '[app]\nhost=db\n',
    'deploy/.pgpass': 'db:5432:app:app:' + FAKE + '\n',
    '.env': 'x\n',
    '.gitignore': 'deploy/.pgpass\n',
  });
  if (spawnSync('git', ['init', '-q', root]).status !== 0) return t.skip('git unavailable');
  assert.deepEqual(scanProject(root).files.map((f) => f.path).sort(), [
    '.pg_service.conf',
    '.pgpass',
    'package.json',
  ]);
});

test('end to end: check reports every new rule with content-free findings and control evidence', (t) => {
  const pkg = JSON.stringify(
    {
      name: 'conf-e2e',
      dependencies: { pg: '8.13.1' },
      scripts: { migrate: 'PGPASSWORD=' + FAKE + ' psql -h db -f db/m.sql' },
    },
    null,
    2,
  );
  const root = tempProject(t, {
    'package.json': pkg,
    'postgresql.conf': [
      'ssl = on',
      "ssl_min_protocol_version = 'TLSv1'",
      "ssl_ciphers = 'HIGH:MEDIUM:+3DES:!aNULL:RC4'",
      'log_connections = off',
      'debug_print_plan = on',
    ].join('\n'),
    'postgresql.auto.conf': "ssl = 'off'\n",
    '.pgpass': 'db.example.invalid:5432:app:app:' + FAKE + '\n',
    'pg_service.conf': '[app]\nhost=db.example.invalid\npassword=' + FAKE + '\n',
    'docker-compose.yml': [
      'services:',
      '  app:',
      '    environment:',
      '      PGSSLMODE: disable',
      '      PGHOST: db',
    ].join('\n'),
    'Dockerfile': 'FROM node:22-alpine\nENV PGSSLMODE=REQUIRE\n',
  });
  const r = spawnSync(process.execPath, [cli, 'check', '--project', root, '--json'], {
    encoding: 'utf8',
  });
  assert.equal(r.status, 0, r.stderr);
  assert.ok(!r.stdout.includes(FAKE), 'fake secret leaked into the report');
  const report = JSON.parse(r.stdout);
  assert.equal(report.summary.scannedFiles, 7);
  const has = (file, control, line) =>
    report.findings.some((f) => f.file === file && f.control === control && f.line === line);
  assert.ok(has('postgresql.conf', '36', 2));
  assert.ok(has('postgresql.conf', '36', 3));
  assert.ok(has('postgresql.conf', '28', 4));
  assert.ok(has('postgresql.conf', '28', 5));
  assert.ok(has('postgresql.auto.conf', '36', 1));
  assert.ok(has('.pgpass', '35', 1));
  assert.ok(has('pg_service.conf', '35', 3));
  assert.ok(has('package.json', '35', 7));
  assert.ok(has('docker-compose.yml', '36', 4));
  assert.ok(has('Dockerfile', '36', 2));

  const evidence = (id) => report.controls.find((c) => c.id === id).evidence;
  assert.ok(evidence('28').some((e) => e.file === 'postgresql.conf' && e.line === 4));
  assert.ok(evidence('35').some((e) => e.file === 'package.json' && e.line === 7));
  assert.ok(evidence('35').some((e) => e.file === 'pg_service.conf' && e.line === 3));
  assert.ok(evidence('36').some((e) => e.file === 'postgresql.conf' && e.line === 2));
  for (const id of ['28', '35', '36']) {
    for (const e of evidence(id)) assert.deepEqual(Object.keys(e).sort(), ['detail', 'file', 'line']);
  }
});

test('associated control evidence for config findings keeps fixed detail text only', () => {
  const text = 'log_connections = off\n';
  const findings = inspectConfigSecurity(text, 'postgresql.conf').map(({ file, control, line, detail }) => ({
    file,
    control,
    line,
    detail,
  }));
  const report = assessControls([{ path: 'postgresql.conf', text }], { findings });
  const item = report.find((c) => c.id === '28');
  assert.deepEqual(item.evidence.map((e) => e.line), [1]);
  assert.ok(
    ['감사 또는 로그 설정 표식', '코드 분석기가 검토를 요청한 위치'].includes(item.evidence[0].detail),
    item.evidence[0].detail,
  );
  assert.equal(item.status, 'external-evidence-required');
  const forged = assessControls([{ path: 'postgresql.conf', text }], {
    findings: [{ ...findings[0], detail: 'log_connections = off' }],
  });
  assert.ok(!JSON.stringify(forged).includes('log_connections = off'));
});

test('new CONF parsers and regexes stay linear on adversarial 64 KiB inputs', () => {
  const size = 64 * 1024;
  const fill = (unit) => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
  const pkg = (script) => JSON.stringify({ scripts: { s: script } });
  const inputs = [
    // PG_CONF_SETTING_RE and readConfValue
    ['postgresql.conf', fill('a') + ' = off'],
    ['postgresql.conf', 'log_connections' + fill(' ') + 'off'],
    ['postgresql.conf', 'log_connections' + fill(' \t') + '='],
    ['postgresql.conf', fill('_.')],
    ['postgresql.conf', "ssl_ciphers = '" + fill("''")],
    ['postgresql.conf', "ssl_ciphers = '" + fill('\\')],
    ['postgresql.auto.conf', fill('log_connections = off\n')],
    // CIPHER_LIST_SEPARATOR_RE, WEAK_CIPHER_NAME_RE, ANON_CIPHER_NAME_RE, SINGLE_DES_NAME_RE
    ['postgresql.conf', "ssl_ciphers = '" + fill(':, ') + "'"],
    ['postgresql.conf', "ssl_ciphers = '" + fill('DES-') + "'"],
    ['postgresql.conf', "ssl_ciphers = '" + fill('DES_CBC') + "'"],
    ['postgresql.conf', "ssl_ciphers = '" + fill('+') + "'"],
    ['postgresql.conf', "ssl_ciphers = '" + fill('EX') + "'"],
    ['postgresql.conf', "ssl_ciphers = '" + fill('ADH') + "'"],
    ['postgresql.conf', "ssl_ciphers = '" + fill('!aNULL:') + "'"],
    ['postgresql.conf', "ssl_ciphers = '" + fill(';') + "'"],
    ['postgresql.conf', "ssl_ciphers = '" + fill('adh;') + "'"],
    // PG_SERVICE_PASSWORD_RE and .pgpass
    ['pg_service.conf', 'password' + fill(' ') + 'x'],
    ['pg_service.conf', 'password' + fill(' \t') + '=' + fill('$')],
    ['.pgpass', fill('x')],
    ['.pgpass', fill('\n')],
    // SCRIPT_PGPASSWORD_RE and the JSON token walk
    ['package.json', pkg(fill('PGPASSWORD') + '=')],
    ['package.json', pkg(fill(' PGPASSWORD=$x'))],
    ['package.json', pkg('PGPASSWORD="$' + fill('a'))],
    ['package.json', pkg("PGPASSWORD='$" + fill(" PGPASSWORD='$"))],
    ['package.json', pkg('PGPASSWORD=\\"$' + fill(' PGPASSWORD=\\"$'))],
    ['package.json', pkg(fill('\\"') + ' PGPASSWORD=$x')],
    ['package.json', JSON.stringify({ scripts: Object.fromEntries(Array.from({ length: 4000 }, (_, i) => ['s' + i, 'PGPASSWORD=$X'])) })],
    ['package.json', pkg(fill(' --env=PGPASSWORD=$x'))],
    ['package.json', pkg(fill('--env=') + 'PGPASSWORD=$x')],
    ['package.json', pkg(fill(' -e=PGPASSWORD=$x'))],
    // DOCKER_ENV_PREFIX_RE, DOCKER_ENV_PAIR_RE and the PGSSLMODE line parser
    ['Dockerfile', 'ENV' + fill(' ') + 'x'],
    ['Dockerfile', 'ENV ' + fill(' PGSSLMODE=$x')],
    ['Dockerfile', 'ENV A=1' + fill(' PGSSLMODE=$x')],
    ['Dockerfile', 'ENV A=1' + fill(' PGSSLMODE="$x')],
    ['Dockerfile', 'ENV PGSSLMODE' + fill(' ')],
    ['Dockerfile', 'ENV PGSSLMODE="' + fill('a')],
    ['Dockerfile', fill('ENV PGSSLMODE=disable\n')],
    ['docker-compose.yml', '- ' + fill(' ') + 'PGSSLMODE'],
    ['docker-compose.yml', 'PGSSLMODE' + fill(' ') + 'x'],
    ['docker-compose.yml', '"PGSSLMODE=' + fill('a')],
    ['docker-compose.yml', fill('      PGSSLMODE: REQUIRE\n')],
    // BuildKit-style ENV word splitting, legacy values and continuations
    ['Dockerfile', 'ENV A=1 ' + fill('B ')],
    ['Dockerfile', 'ENV ' + fill('"\\')],
    ['Dockerfile', 'ENV PGSSLMODE ' + fill('\\')],
    ['Dockerfile', 'ENV PGSSLMODE ' + fill("'$")],
    ['Dockerfile', 'ENV PGSSLMODE ' + fill('= ')],
    ['Dockerfile', 'ENV PGSSLMODE=' + fill('\\"')],
    ['Dockerfile', fill('ENV PGSSLMODE prefer \\\n')],
    // DEFAULT_EXPANSION_RE and nested defaults
    ['Dockerfile', 'ENV PGSSLMODE=' + fill('${A:-') + fill('}')],
    ['docker-compose.yml', 'PGSSLMODE: ' + fill('${A:-') + fill('}')],
    ['docker-compose.yml', 'PGSSLMODE: ${' + fill('A') + ':-disable}'],
    ['docker-compose.yml', 'PGSSLMODE: "${PGSSLMODE:-' + fill('a') + '}"'],
    ['docker-compose.yml', fill('      PGSSLMODE: ${PGSSLMODE:-disable}\n')],
  ];
  for (const [file, text] of inputs) {
    assert.ok(text.length >= size, file);
    const started = process.hrtime.bigint();
    inspectConfigSecurity(text, file);
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
    assert.ok(elapsedMs < 2000, file + ' ' + JSON.stringify(text.slice(0, 24)) + ' took ' + Math.round(elapsedMs) + ' ms');
  }
});
