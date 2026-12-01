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
const configScanModule = path.resolve(__dirname, '../lib/config-scan.cjs');
const workspaceModule = path.resolve(__dirname, '../lib/workspace.cjs');
const FAKE = 'fake-test-value-not-a-secret';
const chr = (code) => String.fromCharCode(code);
const SECRET_DETAIL = '하드코딩된 DB 연결 문자열 또는 자격증명 리터럴 표식';
const TLS_DETAIL = '전송 TLS 비활성화 또는 인증서 검증 우회 표식';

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
  assert.equal(finding.detail, TLS_DETAIL);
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
    // '+' inside a string is a logical AND. A leading '+' only moves suites that are already
    // enabled to the end of the list (OpenSSL CIPHER_ORD), so it enables nothing (SEM-07).
    [quoted('HIGH:kRSA+RC4'), [['36', 1]]],
    [quoted('HIGH:+RC4'), []],
    [quoted('HIGH:!aNULL:+RC4'), []],
    [quoted('HIGH:!aNULL:+aNULL:+eNULL'), []],
    // Commas and spaces are also separators; unquoted values and trailing comments are read.
    [quoted('HIGH, eNULL'), [['36', 1]]],
    [quoted('HIGH LOW'), [['36', 1]]],
    ['ssl_ciphers = RC4   # legacy', [['36', 1]]],
    // 'ALL:!ADH' still enables the anonymous AECDH suites (OpenSSL 3.5 ciphers -v lists
    // AECDH-AES256-SHA and AECDH-AES128-SHA for this string).
    [quoted('ALL:!ADH:!LOW:!EXP:!MD5:@STRENGTH'), [['36', 1]]],
    // Negatives: PostgreSQL default, common hardening strings, exclusions, 3DES and commands.
    [quoted('HIGH:MEDIUM:+3DES:!aNULL'), []],
    [quoted('HIGH:!aNULL:!MD5'), []],
    [quoted('ALL:!ADH:!AECDH:!LOW:!EXP:!MD5:@STRENGTH'), []],
    [quoted('ALL:!aNULL:!eNULL:!LOW:!EXP:!MD5:@STRENGTH'), []],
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

test('SEM-07: ssl_ciphers ALL is weak unless aNULL (or both ADH and AECDH) is excluded, and COMPLEMENTOFALL selects eNULL', () => {
  const quoted = (value) => "ssl_ciphers = '" + value + "'";
  assertCases('postgresql.conf', [
    // ALL is every suite except eNULL, so it keeps the anonymous ADH and AECDH suites.
    [quoted('ALL'), [['36', 1]]],
    [quoted('all'), [['36', 1]]],
    [quoted('ALL:!eNULL'), [['36', 1]]],
    [quoted('ALL:@SECLEVEL=0'), [['36', 1]]],
    [quoted('ALL:!ADH'), [['36', 1]]],
    [quoted('ALL:!AECDH'), [['36', 1]]],
    [quoted('!ADH:ALL'), [['36', 1]]],
    // EDH and EECDH name the authenticated DHE and ECDHE suites only.
    [quoted('ALL:!EDH:!EECDH'), [['36', 1]]],
    // '-' removes only what earlier strings added, so a later ALL adds the suites back.
    [quoted('-aNULL:ALL'), [['36', 1]]],
    [quoted('ALL:-aNULL:ALL'), [['36', 1]]],
    // COMPLEMENTOFALL is exactly the eNULL suites.
    [quoted('COMPLEMENTOFALL'), [['36', 1]]],
    [quoted('complementofall'), [['36', 1]]],
    [quoted('HIGH:!aNULL:COMPLEMENTOFALL'), [['36', 1]]],
    // Exclusions of both anonymous groups: '!' anywhere, '-' after the last ALL.
    [quoted('ALL:!aNULL'), []],
    [quoted('ALL:!anull:!enull'), []],
    [quoted('!aNULL:ALL'), []],
    [quoted('ALL:-aNULL'), []],
    [quoted('ALL:!ADH:!AECDH'), []],
    [quoted('ALL:-ADH:!AECDH'), []],
    [quoted('!AECDH:ALL:-ADH'), []],
    [quoted('ALL:!kDHE:!kECDHE'), []],
    [quoted('ALL:!kEDH:!kEECDH'), []],
    [quoted('ALL:!DH:!ECDH'), []],
    [quoted('ALL;!aNULL'), []],
    [quoted('ALL, !aNULL'), []],
    // A leading '+' only reorders, so +ALL and +COMPLEMENTOFALL enable nothing.
    [quoted('HIGH:!aNULL:+ALL'), []],
    [quoted('HIGH:!aNULL:+COMPLEMENTOFALL'), []],
    [quoted('HIGH:!aNULL:!COMPLEMENTOFALL'), []],
    [quoted('DEFAULT'), []],
  ]);
  const weak = inspectConfigSecurity(quoted('RC4'), 'postgresql.conf')[0];
  for (const value of ['ALL', 'COMPLEMENTOFALL']) {
    const [finding] = inspectConfigSecurity(quoted(value), 'postgresql.conf');
    assert.equal(finding.message, weak.message, value);
    assert.equal(finding.detail, TLS_DETAIL, value);
  }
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

test('SEM-06: PostgreSQL boolean spellings (prefixes of false/no, "of", any case) turn the connection logs off', () => {
  for (const setting of ['log_connections', 'log_disconnections']) {
    for (const file of ['postgresql.conf', 'postgresql.auto.conf']) {
      assertCases(file, [
        [setting + ' = f', [['28', 1]]],
        [setting + ' = fa', [['28', 1]]],
        [setting + ' = fal', [['28', 1]]],
        [setting + ' = FALS', [['28', 1]]],
        [setting + ' = n', [['28', 1]]],
        [setting + ' = N', [['28', 1]]],
        [setting + ' = of', [['28', 1]]],
        [setting + " = 'Of'", [['28', 1]]],
        [setting + ' of   # spelled short', [['28', 1]]],
        // On spellings, a lone 'o' (ambiguous, which PostgreSQL rejects) and longer words are not off.
        [setting + ' = t', []],
        [setting + ' = ye', []],
        [setting + ' = 1', []],
        [setting + ' = o', []],
        [setting + ' = offf', []],
        [setting + ' = falsey', []],
        [setting + ' = nope', []],
        [setting + ' = 00', []],
      ]);
    }
  }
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

test('SEM-06: debug_print_* set to a prefix of true or yes (any case) is control 28; off spellings and other words are not', () => {
  for (const setting of ['debug_print_parse', 'debug_print_rewritten', 'debug_print_plan']) {
    for (const file of ['postgresql.conf', 'postgresql.auto.conf']) {
      assertCases(file, [
        [setting + ' = t', [['28', 1]]],
        [setting + ' = tr', [['28', 1]]],
        [setting + ' = tru', [['28', 1]]],
        [setting + ' = TRU', [['28', 1]]],
        [setting + ' = T', [['28', 1]]],
        [setting + ' = y', [['28', 1]]],
        [setting + ' = ye', [['28', 1]]],
        [setting + " = 'Ye'", [['28', 1]]],
        [setting + ' = ON', [['28', 1]]],
        [setting + ' = o', []],
        [setting + ' = of', []],
        [setting + ' = f', []],
        [setting + ' = n', []],
        [setting + ' = truex', []],
        [setting + ' = yess', []],
        [setting + ' = onn', []],
        [setting + ' = 01', []],
      ]);
    }
  }
  // The finding's end-to-end file: lines 2 and 3 used to be silent.
  const auto = "ssl_min_protocol_version = 'TLSv1'\nlog_disconnections = of\ndebug_print_plan = t\nlog_connections = off\n";
  assert.deepEqual(pairs(auto, 'db/postgresql.auto.conf'), [
    ['36', 1],
    ['28', 2],
    ['28', 3],
    ['28', 4],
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

test('CLAIMS-4: postgresql.auto.conf findings name postgresql.auto.conf and ALTER SYSTEM, never postgresql.conf', () => {
  const text = [
    '# Do not edit this file manually!',
    '# It will be overwritten by the ALTER SYSTEM command.',
    "ssl = 'off'",
    "password_encryption = 'md5'",
    "listen_addresses = '*'",
  ].join('\n');
  const expected = [
    ['36', 3],
    ['37', 4],
    ['37', 5],
  ];
  const conf = inspectConfigSecurity(text, 'postgresql.conf');
  assert.deepEqual(
    conf.map((f) => [f.control, f.line]),
    expected,
  );
  for (const f of conf) assert.match(f.message, /^postgresql\.conf (?:disables|configures|binds) /);
  const autoMessages = new Set();
  for (const file of ['postgresql.auto.conf', 'pg/postgresql.auto.conf', 'deploy/pgdata/PostgreSQL.Auto.Conf']) {
    const findings = inspectConfigSecurity(text, file);
    assert.deepEqual(
      findings.map((f) => [f.control, f.line]),
      expected,
      file,
    );
    for (const [i, f] of findings.entries()) {
      autoMessages.add(f.message);
      assert.match(f.message, /^postgresql\.auto\.conf (?:disables|configures|binds) /, file);
      assert.match(f.message, /ALTER SYSTEM/, file);
      // The finding's broken goal: the text attributed the setting to postgresql.conf.
      assert.ok(!f.message.includes('postgresql.conf'), f.message);
      assert.notEqual(f.message, conf[i].message);
      // Same control evidence detail as postgresql.conf, and no echoed value.
      assert.equal(f.detail, conf[i].detail);
      assert.ok(!f.message.includes("'off'") && !f.message.includes("'md5'"), f.message);
    }
  }
  // One fixed text per rule, whatever the path or letter case of the file name.
  assert.equal(autoMessages.size, 3);
});

test('S3: a committed .pgpass is reported once, at its first credential entry, without echoing it', () => {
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
      [['35', 4]],
      file,
    );
    assert.ok(!JSON.stringify(findings).includes(FAKE), file);
    assert.equal(findings[0].detail, SECRET_DETAIL);
    assert.match(findings[0].message, /^Committed libpq password file \(\.pgpass\) holds a credential entry/);
  }
  assert.deepEqual(pairs('# only a reminder comment\n\n', '.pgpass'), []);
  // Exact names only.
  for (const other of ['.pgpass.bak', 'pgpass', '.PGPASS', '.pgpassrc']) {
    assert.deepEqual(pairs('db:5432:app:app:' + FAKE, other), [], other);
  }
});

test('FP-3: a .pgpass password field (the fifth field, with backslash escapes) that is a placeholder or template is not reported', () => {
  const entry = (password) => 'db.example.invalid:5432:app:app:' + password;
  assertCases('.pgpass', [
    // The finding's template, rendered by envsubst at container start.
    ['# template rendered by envsubst at container start\ndb:5432:*:app:${PGPASSWORD}', []],
    ['${PGHOST}:${PGPORT}:${PGDATABASE}:${PGUSER}:${PGPASSWORD}', []],
    [entry('$PGPASSWORD'), []],
    [entry('${PGPASSWORD}'), []],
    [entry('<password>'), []],
    [entry('***'), []],
    [entry('xxxx'), []],
    [entry('?'), []],
    [entry('%PGPASSWORD%'), []],
    [entry('$(cat /run/secrets/pg)'), []],
    [entry('{{ .Values.pgPassword }}'), []],
    [entry('{{{pg_password}}}'), []],
    [entry('{% pg_password %}'), []],
    [entry(''), []],
    [entry('   '), []],
    // libpq needs five fields; shorter lines never supply a password.
    ['db.example.invalid:5432:app:' + FAKE, []],
    ['see docs/db.md for the credentials', []],
    [FAKE, []],
    // A backslash escapes ':' and '\', so an escaped colon does not start a new field.
    ['db\\:primary:5432:app:app:${PGPASSWORD}', []],
    ['db.example.invalid:5432:app:app:pre\\:' + FAKE, [['35', 1]]],
    ['db.example.invalid:5432:app:app:\\' + FAKE, [['35', 1]]],
    // Literal passwords, also with extra fields or a template in another field.
    [entry(FAKE), [['35', 1]]],
    [entry(FAKE + ':extra'), [['35', 1]]],
    ['{{ db_host }}:5432:app:app:' + FAKE, [['35', 1]]],
    // Placeholder lines before the first credential line are skipped.
    [[entry('${PGPASSWORD}'), entry('<password>'), entry(FAKE), entry(FAKE)].join('\n'), [['35', 3]]],
  ]);
  // The sibling pg_service.conf rule exempts the same values, so both client files agree.
  for (const value of ['${PGPASSWORD}', '$PGPASSWORD', '<password>', '***', '{{ .Values.pgPassword }}']) {
    assert.deepEqual(pairs(entry(value), '.pgpass'), [], value);
    assert.deepEqual(pairs('[app]\npassword=' + value, 'pg_service.conf'), [], value);
  }
});

// Compares the count first, so a regression that returns one finding per line fails on a short
// message instead of a deep comparison (and diff) of a large array.
function assertFewPairs(text, file, expected) {
  const findings = inspectConfigSecurity(text, file);
  assert.equal(findings.length, expected.length, file + ' returned ' + findings.length + ' findings');
  assert.deepEqual(
    findings.map((f) => [f.control, f.line]),
    expected,
    file,
  );
  return findings;
}

test('LIN-4/PLAT-2: client secret files get at most one finding each, however many lines they hold', () => {
  // 50,000 lines per file: the old rule returned one finding per line.
  const lines = (line) => line.repeat(50000);
  // The finding's input shape: one-character lines, none of them a credential entry.
  assertFewPairs(lines('x\n'), '.pgpass', []);
  // Every line a credential entry: one finding, at the first.
  assertFewPairs(lines('*:*:*:*:' + FAKE + '\n'), '.pgpass', [['35', 1]]);
  const nested = assertFewPairs('# local only\n' + lines('*:*:*:*:' + FAKE + '\n'), 'deploy/.pgpass', [['35', 2]]);
  assert.ok(!JSON.stringify(nested).includes(FAKE));
  assertFewPairs('[app]\n' + lines('password=' + FAKE + '\n'), 'pg_service.conf', [['35', 2]]);
  assertFewPairs(lines('[s]\npassword=' + FAKE + '\n'), '.pg_service.conf', [['35', 2]]);
  // Only placeholder entries: no finding at all.
  assertFewPairs(lines('*:*:*:*:${PGPASSWORD}\n'), '.pgpass', []);
  assertFewPairs(lines('[s]\npassword=${PGPASSWORD}\n'), 'pg_service.conf', []);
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
      ['[app]\npassword={{ .Values.pgPassword }}', []],
      ['[app]\n# password=' + FAKE, []],
      ['[app]\npassfile=/run/secrets/pgpass', []],
      // One finding per file, at the first literal password.
      ['[a]\npassword=${PGPASSWORD}\n[b]\npassword=' + FAKE + '\n[c]\npassword=' + FAKE, [['35', 4]]],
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
      template: 'PGPASSWORD={{pg_password}} psql && PGPASSWORD="{{ pg_password }}" pg_dump',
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

test('PLAT-3: PowerShell $env:PGPASSWORD, Set-Item Env: and SetEnvironmentVariable literals in package.json scripts are control 35', () => {
  const flagged = {
    pwshCommand: 'pwsh -NoProfile -Command "$env:PGPASSWORD=\'' + FAKE + '\'; psql -h db -f db/m.sql"',
    rawSingle: "$env:PGPASSWORD='" + FAKE + "'; psql -h db",
    rawDouble: '$env:PGPASSWORD="' + FAKE + '"; psql -h db',
    spaced: "$Env:PGPASSWORD = '" + FAKE + "'; psql -h db",
    upper: '$ENV:pgpassword  =  "' + FAKE + '"; psql -h db',
    braced: "${env:PGPASSWORD} = '" + FAKE + "'; psql -h db",
    escapedQuotes: 'powershell -Command "$env:PGPASSWORD=\\"' + FAKE + '\\"; psql"',
    doubledQuote: "$env:PGPASSWORD='it''s-" + FAKE + "'; psql",
    backtick: '$env:PGPASSWORD="`"' + FAKE + '"; psql',
    numeric: '$env:PGPASSWORD = 12345678; psql -h db',
    setItem: "Set-Item Env:PGPASSWORD '" + FAKE + "'; psql",
    setItemNamed: 'Set-Item -Path Env:\\PGPASSWORD -Value "' + FAKE + '"; psql',
    newItem: "New-Item -Path 'Env:PGPASSWORD' -Value '" + FAKE + "'; psql",
    setEnv: "[Environment]::SetEnvironmentVariable('PGPASSWORD', '" + FAKE + "'); psql",
    setEnvProcess: '[System.Environment]::SetEnvironmentVariable("PGPASSWORD", "' + FAKE + '", "Process"); psql',
  };
  const silent = {
    // Expansions, commands, placeholders, templates and reads are not literals.
    fromEnv: '$env:PGPASSWORD = $env:DB_PASS; psql',
    fromEnvQuoted: '$env:PGPASSWORD = "$env:DB_PASS"; psql',
    fromCommand: '$env:PGPASSWORD = (Get-Content /run/secrets/pg); psql',
    bareCommand: '$env:PGPASSWORD = Get-DbSecret; psql',
    nullValue: '$env:PGPASSWORD = $null; psql',
    emptyValue: "$env:PGPASSWORD = ''; psql",
    placeholder: "$env:PGPASSWORD = '<password>'; psql",
    template: "$env:PGPASSWORD = '{{ pg_password }}'; psql",
    numericWord: '$env:PGPASSWORD = 1234abc; psql',
    readOnly: 'Write-Host $env:PGPASSWORD; psql',
    readArgument: "Write-Output $env:PGPASSWORD 'label'; psql",
    removed: 'Remove-Item Env:PGPASSWORD; psql',
    otherNames: "$env:PGPASSWORD_FILE = '/run/secrets/pg'; $env:MY_PGPASSWORD = '" + FAKE + "'; psql",
    setEnvFromVar: "[Environment]::SetEnvironmentVariable('PGPASSWORD', $secret); psql",
    getEnv: "[Environment]::GetEnvironmentVariable('PGPASSWORD'); psql",
  };
  const text = JSON.stringify({ name: 'pwsh-fixture', scripts: { ...flagged, ...silent } }, null, 2);
  const lineOf = (key) => text.split('\n').findIndex((l) => l.includes('"' + key + '":')) + 1;
  const findings = inspectConfigSecurity(text, 'package.json');
  assert.deepEqual(
    findings.map((f) => [f.control, f.line]),
    Object.keys(flagged).map((key) => ['35', lineOf(key)]),
  );
  assert.ok(!JSON.stringify(findings).includes(FAKE));
  assert.ok(!JSON.stringify(findings).includes('12345678'));
  // The same fixed message as the POSIX and cmd.exe forms.
  const posix = inspectConfigSecurity(JSON.stringify({ scripts: { m: 'PGPASSWORD=' + FAKE + ' psql' } }), 'package.json')[0];
  for (const f of findings) {
    assert.equal(f.message, posix.message);
    assert.equal(f.detail, SECRET_DETAIL);
  }
  // The finding's manifest: the PowerShell line (2) is now flagged like the cmd.exe line (3).
  const repro = [
    '{"name":"f4","dependencies":{"pg":"8.13.1"},"scripts":{',
    '"migrate":"pwsh -NoProfile -Command \\"$env:PGPASSWORD=\'' + FAKE + '\'; psql -h db -f db/m.sql\\"",',
    '"migrateCmd":"set PGPASSWORD=' + FAKE + '&& psql -h db -f db/m.sql"}}',
  ].join('\n');
  assert.deepEqual(pairs(repro, 'package.json'), [
    ['35', 2],
    ['35', 3],
  ]);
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
    // Legacy "ENV name value" form (first word has no '='): the value is the literal "= allow", which
    // is not a valid mode (SEM-05).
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
      ['36', 6],
      ['36', 7],
      ['36', 9],
    ]);
  }
  const findings = inspectConfigSecurity(dockerfile, 'Dockerfile');
  const unknown = findings.find((f) => f.line === 6).message;
  assert.match(unknown, /not a valid mode/);
  assert.ok(findings.filter((f) => f.line !== 6).every((f) => f.message !== unknown));
  const [finding] = inspectConfigSecurity('    PGSSLMODE: disable', 'docker-compose.yml');
  assert.match(finding.message, /verify-full/);
  assert.equal(finding.detail, TLS_DETAIL);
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
    // Legacy form: the value is the rest of the line, so these set a value that is not a valid mode,
    // which node-postgres ignores (TLS off) and libpq rejects (SEM-05).
    'ENV PGSSLMODE = allow',
    'ENV PGSSLMODE =disable',
    'ENV PGSSLMODE allow # Dockerfile has no inline comments',
    'ENV PGSSLMODE verify-full extra',
    // Pair form: an empty value, a word without '=', a pair inside another value, escaped quotes
    // (the value keeps the quote characters, so it is not a valid mode either).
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
    [2, 3, 4, 5, 9, 12, 13, 14, 15, 16, 17, 18, 19].map((line) => ['36', line]),
  );
  const weak = inspectConfigSecurity('ENV PGSSLMODE=disable', 'Dockerfile')[0].message;
  const unknown = inspectConfigSecurity('ENV PGSSLMODE=verify_full', 'Dockerfile')[0].message;
  const messageAt = (line) => findings.find((f) => f.line === line).message;
  for (const line of [2, 3, 4, 5, 9]) assert.equal(messageAt(line), unknown, String(line));
  for (const line of [12, 13, 14, 15, 16, 17, 18, 19]) assert.equal(messageAt(line), weak, String(line));
});

test('SEM-05: a container PGSSLMODE that is not a valid mode is control 36 with a fixed message; valid modes, empty values, expansions and templates are not', () => {
  const compose = [
    'services:',
    '  app:',
    '    environment:',
    '      PGSSLMODE: verify_full',
    '      PGSSLMODE: required',
    '      PGSSLMODE: "true"',
    '      PGSSLMODE: on',
    "      PGSSLMODE: '1'",
    '      PGSSLMODE: enable',
    // Quotes keep spaces in the value; a plain scalar runs to a comment or the end of the line.
    '      PGSSLMODE: "verify-full "',
    "      PGSSLMODE: ' verify-full'",
    '      PGSSLMODE: verify-full extra',
    '      PGSSLMODE: verify-full#ca',
    '      - PGSSLMODE=verify_full',
    '      - "PGSSLMODE=verify-full "',
    // A plain list item keeps its quote characters in the value, as compose reads it.
    '      - PGSSLMODE="verify-full"',
    '      PGSSLMODE: ${PGSSLMODE:-verify_full}',
    "      PGSSLMODE: '= allow'",
    // Negatives.
    '      PGSSLMODE: verify-full   # pinned',
    '      PGSSLMODE: "require"',
    "      PGSSLMODE: 'verify-ca'",
    '      - PGSSLMODE=verify-full # pinned',
    '      - "PGSSLMODE=verify-full"',
    '      PGSSLMODE: " "',
    '      PGSSLMODE: ${PGSSLMODE}',
    '      PGSSLMODE: verify-full$SUFFIX',
    '      PGSSLMODE: <mode>',
    '      PGSSLMODE: "{{ .Values.sslmode }}"',
    '      PGSSLMODE: # set by the platform',
    '      PGSSLMODE: ${PGSSLMODE:-verify-full}',
  ].join('\n');
  const findings = inspectConfigSecurity(compose, 'docker-compose.yml');
  const lines = [4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18];
  assert.deepEqual(
    findings.map((f) => [f.control, f.line]),
    lines.map((line) => ['36', line]),
  );
  const unknown = findings[0];
  assert.equal(new Set(findings.map((f) => f.message)).size, 1);
  assert.match(unknown.message, /not a valid mode/);
  assert.match(unknown.message, /node-postgres/);
  assert.match(unknown.message, /libpq rejects it/);
  assert.match(unknown.message, /PGSSLMODE=verify-full/);
  assert.equal(unknown.detail, TLS_DETAIL);
  for (const leaked of ['verify_full', 'required', 'enable', 'verify-full extra', '= allow']) {
    assert.ok(!JSON.stringify(findings).includes(leaked), leaked);
  }
  const weak = inspectConfigSecurity('      PGSSLMODE: disable', 'docker-compose.yml')[0].message;
  const lowercase = inspectConfigSecurity('      PGSSLMODE: REQUIRE', 'docker-compose.yml')[0].message;
  assert.notEqual(unknown.message, weak);
  assert.notEqual(unknown.message, lowercase);

  const nbsp = chr(0xa0);
  const dockerfile = [
    'FROM node:22-alpine',
    'ENV PGSSLMODE=verify_full',
    'ENV PGSSLMODE required',
    'ENV PGSSLMODE=true PGHOST=db',
    'ENV PGSSLMODE="verify-full "',
    'ENV PGSSLMODE = allow',
    // BuildKit splits words and trims lines at Unicode spaces too, so these set verify-full.
    'ENV PGSSLMODE=verify-full' + nbsp + 'PGHOST=db',
    'ENV PGSSLMODE=verify-full' + chr(0x3000),
    'ENV PGSSLMODE verify-full' + chr(0x2003),
    'ENV PGSSLMODE=require',
    '    PGSSLMODE="verify-full"',
  ].join('\n');
  const dockerFindings = inspectConfigSecurity(dockerfile, 'Dockerfile');
  assert.deepEqual(
    dockerFindings.map((f) => [f.control, f.line]),
    [2, 3, 4, 5, 6].map((line) => ['36', line]),
  );
  assert.ok(dockerFindings.every((f) => f.message === unknown.message));
  // The finding's fixtures, one file each.
  assert.deepEqual(pairs('FROM node:22\nENV PGSSLMODE=verify_full', 'Dockerfile'), [['36', 2]]);
  assert.deepEqual(pairs('FROM node:22\nENV PGSSLMODE = allow', 'Dockerfile'), [['36', 2]]);
});

test('SEM-05: YAML nulls, aliases, anchors, tags, block scalars and Dockerfile line continuations are not read as invalid modes', () => {
  const compose = [
    'services:',
    '  app:',
    '    environment:',
    // YAML nulls: compose takes the variable from the shell environment.
    '      PGSSLMODE: ~',
    '      PGSSLMODE: null',
    '      PGSSLMODE: Null',
    '      PGSSLMODE: NULL   # from the host',
    // No literal on this line: alias, anchor, tag, block scalars and a flow collection.
    '      PGSSLMODE: *sslmode',
    '      PGSSLMODE: &sslmode verify-full',
    '      PGSSLMODE: !!str verify-full',
    '      PGSSLMODE: >-',
    '      PGSSLMODE: |',
    '      PGSSLMODE: [verify-full]',
    // Quoted, in a list item or longer, the same words are strings that are not valid modes.
    '      PGSSLMODE: "null"',
    "      PGSSLMODE: '~'",
    '      - PGSSLMODE=null',
    '      PGSSLMODE: nullx',
  ].join('\n');
  const composeFindings = assertFewPairs(compose, 'docker-compose.yml', [14, 15, 16, 17].map((line) => ['36', line]));
  const unknown = inspectConfigSecurity('ENV PGSSLMODE=verify_full', 'Dockerfile')[0].message;
  assert.ok(composeFindings.every((f) => f.message === unknown));

  const dockerfile = [
    'FROM node:22-alpine',
    // A backslash that ends the line continues the instruction, so it is not part of the value.
    'ENV PGHOST=db \\',
    '    PGSSLMODE=verify-full\\',
    '    PGPORT=5432',
    'RUN PGHOST=db \\',
    '    PGSSLMODE=require\\   ',
    '    psql -c "select 1"',
    'ENV PGSSLMODE=verify-full\\',
    '    PGPORT=5432',
    // A weak or unknown value before the backslash is still judged.
    'ENV PGHOST=db \\',
    '    PGSSLMODE=disable\\',
    '    PGPORT=5432',
    'ENV PGHOST=db \\',
    '    PGSSLMODE=verify_full\\',
    '    PGPORT=5432',
    // An escaped backslash does not continue the line, so the value keeps a backslash.
    '    PGSSLMODE=verify-full\\\\',
  ].join('\n');
  const dockerFindings = assertFewPairs(dockerfile, 'Dockerfile', [11, 14, 16].map((line) => ['36', line]));
  const weak = inspectConfigSecurity('ENV PGSSLMODE=disable', 'Dockerfile')[0].message;
  assert.deepEqual(
    dockerFindings.map((f) => f.message),
    [weak, unknown, unknown],
  );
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
    // Not a mode in any case: the unknown-value message (SEM-05), not the lowercase one.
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
      ['36', 9],
    ],
  );
  const messages = new Set(findings.filter((f) => f.line !== 9).map((f) => f.message));
  assert.equal(messages.size, 1);
  const [message] = messages;
  assert.match(message, /node-postgres/);
  assert.match(message, /lowercase/);
  const weak = inspectConfigSecurity('      PGSSLMODE: disable', 'docker-compose.yml')[0].message;
  assert.notEqual(message, weak);
  const bogus = findings.find((f) => f.line === 9).message;
  assert.match(bogus, /not a valid mode/);
  assert.notEqual(bogus, message);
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

// Git configured only by the test: a private HOME and XDG_CONFIG_HOME, an empty global config file
// (GIT_CONFIG_GLOBAL) and no system config, without GIT_* variables of a parent Git process. Host
// excludes (core.excludesFile or ~/.config/git/ignore), hooks and signing settings cannot change
// the result.
function hermeticGitEnv(home) {
  const env = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!/^GIT_/i.test(key)) env[key] = value;
  }
  fs.mkdirSync(path.join(home, 'xdg', 'git'), { recursive: true });
  fs.mkdirSync(path.join(home, 'hooks'), { recursive: true });
  const globalConfig = path.join(home, 'gitconfig');
  fs.writeFileSync(globalConfig, '');
  return {
    ...env,
    HOME: home,
    XDG_CONFIG_HOME: path.join(home, 'xdg'),
    GIT_CONFIG_GLOBAL: globalConfig,
    GIT_CONFIG_NOSYSTEM: '1',
  };
}

// The product's file list, computed in a child process that inherits only the given environment,
// because scanProject runs git ls-files itself.
function listedFiles(root, env) {
  const code =
    'const { scanProject } = require(process.argv[1]);' +
    'process.stdout.write(JSON.stringify(scanProject(process.argv[2]).files.map((f) => f.path).sort()));';
  const r = spawnSync(process.execPath, ['-e', code, workspaceModule, root], {
    env,
    encoding: 'utf8',
    windowsHide: true,
  });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
}

test('workspace: with Git, committed client files are listed even when ignored, and untracked ignored ones are left out (PLAT-5)', (t) => {
  const root = tempProject(t, {
    'package.json': pgPackage,
    '.pgpass': 'db:5432:app:app:' + FAKE + '\n',
    '.pg_service.conf': '[app]\nhost=db\n',
    'deploy/.pgpass': 'db:5432:app:app:' + FAKE + '\n',
    '.env': 'x\n',
    '.gitignore': 'deploy/.pgpass\n',
  });
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v060-git-home-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const env = hermeticGitEnv(home);
  const forwardSlashes = (p) => p.split(path.sep).join('/');
  const git = (...args) =>
    spawnSync(
      'git',
      [
        '-C',
        root,
        '-c',
        'core.hooksPath=' + forwardSlashes(path.join(home, 'hooks')),
        '-c',
        'commit.gpgsign=false',
        '-c',
        'core.autocrlf=false',
        '-c',
        'user.name=npd-test',
        '-c',
        'user.email=npd-test@example.invalid',
        ...args,
      ],
      { env, encoding: 'utf8', windowsHide: true },
    );
  const init = git('init', '-q');
  if (init.error || init.status !== 0) return t.skip('git unavailable');

  // Untracked, with no host excludes: the client files are listed and .gitignore is respected.
  assert.deepEqual(listedFiles(root, env), ['.pg_service.conf', '.pgpass', 'package.json']);

  // A global excludes file (Git's default XDG location) that ignores client files, as a host may
  // have: untracked client files now drop out, which is what Git's ignore rules say.
  fs.writeFileSync(path.join(home, 'xdg', 'git', 'ignore'), '.pgpass\n*.conf\n');
  assert.deepEqual(listedFiles(root, env), ['package.json']);

  // Committed files are listed through --cached even though the global rule ignores them; the
  // ignored, untracked deploy/.pgpass stays out. Only the intended files are added (add -f).
  const add = git('add', '-f', '--', 'package.json', '.pgpass', '.pg_service.conf', '.gitignore');
  assert.equal(add.status, 0, add.stderr);
  const commit = git('commit', '-q', '-m', 'fixture');
  assert.equal(commit.status, 0, commit.stderr);
  assert.deepEqual(listedFiles(root, env), ['.pg_service.conf', '.pgpass', 'package.json']);

  // The same through core.excludesFile in the global config file, the finding's host setting.
  const excludes = path.join(home, 'excludes');
  fs.writeFileSync(excludes, '.pgpass\n*.conf\n');
  fs.writeFileSync(env.GIT_CONFIG_GLOBAL, '[core]\n\texcludesFile = ' + forwardSlashes(excludes) + '\n');
  fs.writeFileSync(path.join(home, 'xdg', 'git', 'ignore'), '');
  fs.mkdirSync(path.join(root, 'extra'));
  fs.writeFileSync(path.join(root, 'extra', '.pgpass'), 'db:5432:app:app:' + FAKE + '\n');
  assert.deepEqual(listedFiles(root, env), ['.pg_service.conf', '.pgpass', 'package.json']);
  fs.writeFileSync(env.GIT_CONFIG_GLOBAL, '');
  assert.deepEqual(listedFiles(root, env), ['.pg_service.conf', '.pgpass', 'extra/.pgpass', 'package.json']);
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

test('LIN-4/PLAT-2 end to end: a committed .pgpass of many lines keeps the check --json report small', (t) => {
  // 128 KiB inputs. The old rule wrote one finding per line, about 18 MB of JSON for the first file
  // (the 16 MiB buffer below stops such a report), and 4 MiB of short lines overflowed the report.
  for (const [label, body, expected] of [
    ['one-character lines', 'x\n'.repeat(65536), []],
    ['credential lines', ('*:*:*:*:' + FAKE + '\n').repeat(3542), [1]],
  ]) {
    const root = tempProject(t, { 'package.json': pgPackage, '.pgpass': body });
    const r = spawnSync(process.execPath, [cli, 'check', '--project', root, '--json'], {
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
      timeout: 15000,
      windowsHide: true,
    });
    assert.equal(r.error, undefined, label + ': ' + (r.error && r.error.code));
    assert.equal(r.status, 0, label + ': ' + String(r.stderr).slice(0, 300));
    assert.ok(r.stdout.length < 256 * 1024, label + ': report has ' + r.stdout.length + ' characters');
    assert.ok(!r.stdout.includes(FAKE), label);
    const report = JSON.parse(r.stdout);
    assert.equal(report.summary.skippedFiles, 0, label);
    const own = report.findings.filter((f) => f.file === '.pgpass');
    assert.equal(own.length, expected.length, label);
    assert.deepEqual(
      own.map((f) => [f.control, f.line]),
      expected.map((line) => ['35', line]),
      label,
    );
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
  const nbsp = chr(0xa0);
  const inputs = [
    // PG_CONF_SETTING_RE and readConfValue
    ['postgresql.conf', fill('a') + ' = off'],
    ['postgresql.conf', 'log_connections' + fill(' ') + 'off'],
    ['postgresql.conf', 'log_connections' + fill(' \t') + '='],
    ['postgresql.conf', fill('_.')],
    ['postgresql.conf', "ssl_ciphers = '" + fill("''")],
    ['postgresql.conf', "ssl_ciphers = '" + fill('\\')],
    ['postgresql.auto.conf', fill('log_connections = off\n')],
    // parsePgBool on long values
    ['postgresql.conf', 'debug_print_plan = ' + fill('t')],
    ['postgresql.conf', "log_connections = '" + fill('of') + "'"],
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
    // ALL and its anonymous-suite exclusions
    ['postgresql.conf', "ssl_ciphers = '" + fill('ALL:-aNULL:') + "'"],
    ['postgresql.conf', "ssl_ciphers = '" + fill('!ADH:ALL:+ALL:') + "'"],
    // PG_SERVICE_PASSWORD_RE and .pgpass
    ['pg_service.conf', 'password' + fill(' ') + 'x'],
    ['pg_service.conf', 'password' + fill(' \t') + '=' + fill('$')],
    ['.pgpass', fill('x')],
    ['.pgpass', fill('\n')],
    ['.pgpass', fill('\\:')],
    ['.pgpass', fill(':')],
    ['.pgpass', '::::' + fill('\\x')],
    ['.pgpass', fill('a:b:c:d:${X}\n')],
    ['.pgpass', '::::{{' + fill(' ')],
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
    // Unicode-space separators (LIN-1) and the PowerShell forms
    ['package.json', pkg(fill('PGPASSWORD=$x' + nbsp))],
    ['package.json', pkg(fill('PGPASSWORD=$x' + chr(0x3000)))],
    ['package.json', pkg(fill('$env:PGPASSWORD=$x'))],
    ['package.json', pkg("$env:PGPASSWORD='$" + fill("$env:PGPASSWORD=''"))],
    ['package.json', pkg('$env:PGPASSWORD="$' + fill('$env:PGPASSWORD=""'))],
    ['package.json', pkg('$env:PGPASSWORD="$' + fill('`'))],
    ['package.json', pkg(fill('$env:PGPASSWORD = 1a'))],
    ['package.json', pkg('$env:PGPASSWORD' + fill(' '))],
    ['package.json', pkg(fill("Set-Item Env:PGPASSWORD '$"))],
    ['package.json', pkg(fill("SetEnvironmentVariable('PGPASSWORD', '$"))],
    ['package.json', pkg(fill('${env:PGPASSWORD}=\\"$'))],
    // DOCKER_ENV_PREFIX_RE, DOCKER_ENV_PAIR_RE and the PGSSLMODE line parser
    ['Dockerfile', 'ENV' + fill(' ') + 'x'],
    ['Dockerfile', 'ENV ' + fill(' PGSSLMODE=$x')],
    ['Dockerfile', 'ENV A=1' + fill(' PGSSLMODE=$x')],
    ['Dockerfile', 'ENV A=1' + fill(' PGSSLMODE="$x')],
    ['Dockerfile', 'ENV PGSSLMODE' + fill(' ')],
    ['Dockerfile', 'ENV PGSSLMODE="' + fill('a')],
    ['Dockerfile', fill('ENV PGSSLMODE=disable\n')],
    ['Dockerfile', 'ENV ' + fill('PGSSLMODE=x' + nbsp)],
    ['Dockerfile', 'ENV PGSSLMODE x' + fill(chr(0x3000))],
    ['docker-compose.yml', '- ' + fill(' ') + 'PGSSLMODE'],
    ['docker-compose.yml', 'PGSSLMODE' + fill(' ') + 'x'],
    ['docker-compose.yml', '"PGSSLMODE=' + fill('a')],
    ['docker-compose.yml', fill('      PGSSLMODE: REQUIRE\n')],
    // YAML scalars: plain values with '#', blank runs, doubled quotes, nulls and indicators
    ['docker-compose.yml', 'PGSSLMODE: ' + fill('a#')],
    ['docker-compose.yml', 'PGSSLMODE: x' + fill(' ') + 'y'],
    ['docker-compose.yml', '- PGSSLMODE=' + fill(' ')],
    ['docker-compose.yml', "PGSSLMODE: '" + fill("''")],
    ['docker-compose.yml', fill('      PGSSLMODE: verify_full\n')],
    ['docker-compose.yml', 'PGSSLMODE: ' + fill('~')],
    ['docker-compose.yml', 'PGSSLMODE: ' + fill('*')],
    ['docker-compose.yml', fill('      PGSSLMODE: null\n')],
    // Env-style values that end in a line continuation
    ['Dockerfile', '    PGSSLMODE=' + fill('\\')],
    ['Dockerfile', '    PGSSLMODE=x\\' + fill(' ')],
    ['Dockerfile', fill('    PGSSLMODE=verify-full\\\n')],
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

// Runs in a child process: times inspectConfigSecurity on inputs built from [file, prefix, unit,
// suffix, wrapAsPackageJson] cases read from stdin, where the unit repeats until the body reaches
// the given size. A package.json case puts the body into scripts.s of a pg manifest.
function linearTimingChild() {
  const { inspectConfigSecurity: inspect } = require(process.argv[1]);
  const size = Number(process.argv[2]);
  const cases = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
  const out = [];
  for (const [file, prefix, unit, suffix, wrap] of cases) {
    const body = prefix + unit.repeat(Math.ceil(size / unit.length)) + suffix;
    const text = wrap ? JSON.stringify({ name: 'demo', dependencies: { pg: '8.11.3' }, scripts: { s: body } }) : body;
    const started = process.hrtime.bigint();
    inspect(text, file);
    out.push(Math.round(Number(process.hrtime.bigint() - started) / 1e6));
  }
  process.stdout.write(JSON.stringify(out));
}

// A quadratic regression would run for minutes, so the child gets a hard timeout and the test fails
// at that point instead of waiting. The budget is about thirty times the slowest 1 MiB case on a
// developer machine (70 ms; most take 5-20 ms), and the timeout keeps each test under 20 s even
// when a reader regresses.
const LINEAR_BUDGET_MS = 2000;
const LINEAR_TIMEOUT_MS = 15000;

function assertLinearAtSize(cases, size, budgetMs, timeoutMs) {
  const r = spawnSync(process.execPath, ['-e', '(' + linearTimingChild.toString() + ')()', configScanModule, String(size)], {
    input: JSON.stringify(cases),
    encoding: 'utf8',
    timeout: timeoutMs,
    windowsHide: true,
  });
  assert.equal(r.error, undefined, 'timing child did not finish within ' + timeoutMs + ' ms: ' + (r.error && r.error.code));
  assert.equal(r.status, 0, r.stderr);
  const times = JSON.parse(r.stdout);
  assert.equal(times.length, cases.length);
  cases.forEach(([file, prefix, unit], i) => {
    assert.ok(
      times[i] < budgetMs,
      file + ' ' + JSON.stringify((prefix + unit).slice(0, 32)) + ' took ' + times[i] + ' ms at ' + size + ' characters',
    );
  });
}

test('LIN-1: the reviewer input of $-led PGPASSWORD assignments separated by Unicode spaces stays linear at 1 MiB', () => {
  // Every separator the finding lists (U+2000-U+200A sampled at both ends and the middle). The old
  // reader rescanned the script to its end per match: 3 s at 128 KiB and about 170 s at 1 MiB for
  // U+00A0, so the old code runs into the child timeout here.
  const separators = [0xa0, 0x1680, 0x2000, 0x2005, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000];
  const cases = separators.map((code) => ['package.json', '', 'PGPASSWORD=$x' + chr(code), '', true]);
  cases.push(['package.json', '', 'PGPASSWORD=${PW}' + chr(0x3000), '', true]);
  cases.push(['package.json', '', '-e=PGPASSWORD=$PW' + chr(0x2003), '', true]);
  cases.push(['package.json', 'cross-env ', 'PGPASSWORD=$PW' + chr(0x202f), ' psql', true]);
  assertLinearAtSize(cases, 1024 * 1024, LINEAR_BUDGET_MS, LINEAR_TIMEOUT_MS);
  // A literal after Unicode spaces is still found, and the value never reaches the report.
  for (const code of [0xa0, 0x2028, 0x3000]) {
    const script = ('PGPASSWORD=$x' + chr(code)).repeat(1000) + 'PGPASSWORD=' + FAKE + chr(code) + 'psql';
    const findings = inspectConfigSecurity(JSON.stringify({ scripts: { s: script } }), 'package.json');
    assert.deepEqual(findings.map((f) => [f.control, f.line]), [['35', 1]], code.toString(16));
    assert.ok(!JSON.stringify(findings).includes(FAKE));
  }
});

test('new script, PowerShell, YAML, .pgpass and Docker readers stay linear at 1 MiB', () => {
  const nbsp = chr(0xa0);
  // Every case makes fewer than 50,000 findings, also with the v0.6.0 rules before these fixes.
  const cases = [
    // PowerShell readers: unquoted values, quote doubling, backtick escapes, nested-shell quotes.
    ['package.json', '', '$env:PGPASSWORD=$x', '', true],
    ['package.json', "$env:PGPASSWORD='$", "$env:PGPASSWORD=''", '', true],
    ['package.json', '', "$env:PGPASSWORD='$''", '', true],
    ['package.json', '$env:PGPASSWORD="$', '$env:PGPASSWORD=""', '', true],
    ['package.json', '$env:PGPASSWORD="$', '`', '', true],
    ['package.json', '$env:PGPASSWORD="$', '`"', '', true],
    ['package.json', '', '$env:PGPASSWORD="$`"', '', true],
    ['package.json', '', '$env:PGPASSWORD = 1a', '', true],
    ['package.json', '', "Set-Item Env:PGPASSWORD '$", '', true],
    ['package.json', '', "SetEnvironmentVariable('PGPASSWORD', '$", '', true],
    ['package.json', '', '${env:PGPASSWORD}=\\"$', '', true],
    ['package.json', '$env:PGPASSWORD', ' ', '', true],
    // POSIX readers mixed with PowerShell openers and escaped quotes.
    ['package.json', 'PGPASSWORD="$', ' PGPASSWORD=\\"$', '', true],
    ['package.json', "PGPASSWORD='$", '$env:PGPASSWORD="$', '', true],
    ['package.json', '', 'PGPASSWORD=$x$env:PGPASSWORD=$y', '', true],
    ['package.json', '', ' PGPASSWORD="$x" PGPASSWORD=\'$y\' $env:PGPASSWORD="$z"', '', true],
    // .pgpass fields and escapes, pg_service.conf placeholders.
    ['.pgpass', '', '\\:', '', false],
    ['.pgpass', '::::', '\\x', '', false],
    ['.pgpass', '', 'a:b:c:d:${PGPASSWORD_FROM_ENV}\n', '', false],
    ['pg_service.conf', '', '[s]\npassword=${PGPASSWORD_FROM_ENV}\n', '', false],
    // YAML values and Dockerfile words.
    ['docker-compose.yml', 'PGSSLMODE: ', 'a#', '', false],
    ['docker-compose.yml', 'PGSSLMODE: x', ' ', 'y', false],
    ['docker-compose.yml', '', '      PGSSLMODE: verify_full\n', '', false],
    ['docker-compose.yml', '', '      PGSSLMODE: ~\n', '', false],
    ['docker-compose.yml', "PGSSLMODE: '", "''", '', false],
    ['Dockerfile', 'ENV ', 'PGSSLMODE=x' + nbsp, '', false],
    ['Dockerfile', 'ENV PGSSLMODE x', chr(0x3000), '', false],
    ['Dockerfile', '', 'ENV PGSSLMODE = allow\n', '', false],
    ['Dockerfile', '', '    PGSSLMODE=verify-full\\\n', '', false],
    ['Dockerfile', '    PGSSLMODE=', '\\', '', false],
    // Cipher lists with ALL and exclusions, boolean values.
    ['postgresql.conf', "ssl_ciphers = '", 'ALL:-aNULL:', "'", false],
    ['postgresql.conf', '', 'debug_print_plan = t\n', '', false],
  ];
  assertLinearAtSize(cases, 1024 * 1024, LINEAR_BUDGET_MS, LINEAR_TIMEOUT_MS);
});

test('<name>.Dockerfile gets the same container value checks as Dockerfile.<name>', () => {
  const text = ['FROM node:22', 'ENV PGSSLMODE=disable', 'ENV POSTGRES_PASSWORD=' + FAKE].join('\n');
  const expected = pairs(text, 'Dockerfile.db');
  assert.deepEqual(expected.map(([control]) => control).sort(), ['35', '36']);
  assert.deepEqual(pairs(text, 'db.Dockerfile'), expected);
  assert.deepEqual(pairs(text, 'deploy/app.prod.Dockerfile'), expected);
  assert.ok(!JSON.stringify(inspectConfigSecurity(text, 'db.Dockerfile')).includes(FAKE));
  assert.deepEqual(pairs(text, 'notes.dockerfile.txt'), []);
});
