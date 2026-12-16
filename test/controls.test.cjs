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
    Array.from({ length: 73 }, (_, i) => String(i + 1).padStart(2, '0')),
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

test('keeps the twelve categories in order with stable numeric IDs and Korean labels', () => {
  const expected = [
    ['SQL 값 바인딩', 3],
    ['안전한 데이터 접근 API', 3],
    ['입력 검증', 3],
    ['동적 SQL 처리', 7],
    ['DB 권한과 피해 범위', 5],
    ['배포 전 검증', 5],
    ['운영 탐지와 유지관리', 4],
    ['서버 기능과 권한 상승 경로', 4],
    ['전송 암호화·인증·자격증명과 백업 경계', 4],
    ['포스트퀀텀 암호(PQC) 전환과 암호 민첩성', 31],
    ['확장 공급망과 Node 런타임 경계', 2],
    ['PQC 실구현·키 무결성과 사이드채널 경계', 2],
  ];
  const report = assessControls([]);
  assert.deepEqual(
    report.map((c) => [c.categoryId, c.category]),
    expected.flatMap(([label, count], i) => Array.from({ length: count }, () => [i + 1, label])),
  );
});

test('every control has a category with a numeric ID from 1 to 12', () => {
  const report = assessControls([]);
  assert.equal(report.length, 73);
  for (const item of report) {
    assert.ok(Number.isInteger(item.categoryId), item.id);
    assert.ok(item.categoryId >= 1 && item.categoryId <= 12, item.id);
    assert.equal(typeof item.category, 'string', item.id);
    assert.ok(item.category.length > 0, item.id);
  }
  assert.deepEqual(
    [...new Set(report.map((item) => item.categoryId))],
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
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

test('every documented table row corresponds to exactly one of the 73 runtime controls', () => {
  const docs = readFileSync(join(__dirname, '..', 'docs', 'controls.md'), 'utf8');
  const controlsSection = docs.split(/^##\s+분류별 번호/m)[0];
  const rows = [...controlsSection.matchAll(/^\| (\d{2}) \| (.*?) \|/gm)].map((m) => [m[1], m[2]]);
  assert.deepEqual(
    rows,
    assessControls([]).map(({ id, title }) => [id, title]),
  );
  const cells = [...controlsSection.matchAll(/^\| (\d{2}) \| .*? \| .*? \| (.*?) \| (.*?) \|$/gm)].map(
    (m) => [m[1], m[2], m[3]],
  );
  assert.deepEqual(
    cells,
    assessControls([]).map(({ id, action, verification }) => [id, action, verification]),
  );
});

test('all 73 controls can point a reviewer to a benign source or configuration example', () => {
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
    ['31', 'load.sql', "COPY invoices FROM '/srv/import/invoices.csv'"],
    ['32', 'schema.sql', 'CREATE EXTENSION IF NOT EXISTS postgres_fdw;'],
    ['33', 'role.sql', 'GRANT pg_read_all_data TO backup_reader;'],
    ['34', 'settings.sql', 'GRANT SET ON PARAMETER work_mem TO report_role;'],
    ['35', 'docker-compose.yml', '      POSTGRES_PASSWORD: example-fixture-value'],
    ['36', 'db.js', 'const tlsOpts = { rejectUnauthorized: false };'],
    ['37', 'pg_hba.conf', 'host all all 10.0.0.0/8 md5'],
    ['38', 'repl.sql', "SELECT * FROM pg_create_logical_replication_slot('s1', 'pgoutput');"],
    ['39', 'postgresql.conf', "ssl_groups = 'X25519MLKEM768:SecP256r1MLKEM768'"],
    ['40', 'db.ts', 'const cfg = { channel_binding: "require" };'],
    ['41', 'kem.ts', 'const out = crypto.encapsulate(recipientPub);'],
    ['42', 'schema.sql', 'CREATE TABLE crypto_key_envelopes (kem_ct BYTEA STORAGE EXTERNAL);'],
    ['43', 'auth.ts', "const jwk = { kty: 'AKP', alg: 'ML-DSA-65' };"],
    ['44', 'kms.ts', "const cmd = new EncapsulateCommand({ KeyId: id, EncapsulationAlgorithm: 'ML_KEM' });"],
    ['45', 'worker.ts', 'const threads = process.env.UV_THREADPOOL_SIZE;'],
    ['46', 'openssl.cnf', 'default_properties = fips=yes'],
    ['47', 'kem.js', 'const out = combineSecrets(parts, domain);'],
    ['48', 'bundle.js', 'const pfx = createPkcs12(key, cert, passphrase);'],
    ['49', 'postgresql.conf', "ssl_groups = 'X25519MLKEM768'"],
    ['50', 'policy.ts', "const policy = { profile: 'cnsa2', sig: 'ml-dsa-65' };"],
    ['51', 'cert.ts', "const oid = '1.3.6.1.5.5.7.6.39';"],
    ['52', 'hpke.ts', 'const hpke = { kemId: 0x0041, aeadId: 0x0003, kdfId: 0x0001 };'],
    ['53', 'sshd_config', 'KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256'],
    ['54', 'kms.ts', 'const policy = { allowClassical: true };'],
    ['55', 'sign.ts', "const alg = 'slh-dsa-sha2-256s';"],
    ['56', 'rsa.ts', 'const opts = { padding: crypto.constants.RSA_PKCS1_PADDING };'],
    ['57', 'backup.ts', "const cmd = 'pg_basebackup -D /backup --wal-method=stream';"],
    ['58', 'release.ts', 'const ok = await verifyReleaseSignature(artifact, sig);'],
    ['59', 'quic.ts', "const transport = { quic: true, alpn: 'h3' };"],
    ['60', 'vpn.ts', "const ike = { proposal: 'aes256-sha256-modp2048', dhGroup: 'modp2048' };"],
    ['61', 'inventory.ts', 'const hndl = listLongTermRetentionData();'],
    ['62', 'tls.ts', "server.on('resumeSession', handler);"],
    ['63', 'tls.ts', "const o = { sigalgs: 'mldsa65' };"],
    ['64', 'ech.ts', 'const cfg = { echConfigList: list };'],
    ['65', 'verify.ts', "const evidence = { formalVerification: 'verified', specFile: 'Spec.lean' };"],
    ['66', 'watchlist.ts', "const watchlist = { alg_id: 'HQC-192' };"],
    ['67', 'kem.ts', "const evidence = { decapsulate: 'constantTime' };"],
    ['68', 'dns.ts', "const policy = { dnssecAlgorithms: [13, 18] };"] ,
    ['69', 'mtc.ts', 'const cfg = { mtcProof: proof, cosignerPolicy: policy };'],
    ['70', 'postgresql.conf', "extension_control_path = '$libdir'"],
    ['71', 'package.json', '{"scripts": {"start": "node --permission --allow-fs-read=./data app.js"}}'],
    ['72', 'kem-dir.ts', 'const ok = verifyKeyPairConsistency(priv, pub);'],
    ['73', 'sign-hedged.ts', 'const sig = await signPqAsync(priv, msg, { verifyAfterSign: true });'],
  ];
  assert.equal(examples.length, 73);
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

// Each case is [path, text, expected evidence lines]. An empty list means no match.
function assertMatches(id, cases) {
  for (const [path, text, lines] of cases) {
    const item = byId(assessControls([{ path, text }]), id);
    const label = id + ' ' + JSON.stringify(text);
    assert.deepEqual(
      item.evidence.map((e) => e.line),
      lines,
      label,
    );
    assert.equal(item.status, lines.length > 0 ? 'observed' : 'needs-review', label);
  }
}

test('control 31 finds server file access and program execution, not client-side copies', () => {
  assertMatches('31', [
    ['load.sql', "-- fixture\nCOPY t TO PROGRAM 'gzip'", [2]],
    ['load.sql', "COPY t\nFROM PROGRAM 'cat x'", [2]],
    ['read.sql', "-- fixture\nSELECT pg_read_file('postgresql.conf')", [2]],
    ['import.sql', "-- fixture\nSELECT lo_import('/etc/hosts')", [2]],
    ['src/load.js', `// fixture\nawait client.query("COPY t FROM '/tmp/a.csv'")`, [2]],
    ['load.sql', '-- fixture\nCOPY t FROM STDIN WITH (FORMAT csv)', []],
    ['export.sql', '-- fixture\nCOPY (SELECT 1) TO STDOUT', []],
    ['client.sql', "-- fixture\n\\copy t FROM 'local.csv'", []],
    ['src/load.js', "// fixture\nconst stream = client.query(copyFrom('COPY t FROM STDIN'))", []],
    ['src/files.js', "// fixture\nimport { copy, move } from 'fs-extra';", []],
    ['src/files.js', "// fixture\nimport copy from 'copy-to-clipboard';", []],
    ['src/files.js', "// fixture\nimport { copy as cp } from 'fs-extra';", []],
  ]);
});

test('control 32 finds extensions and languages that reach outside the server', () => {
  assertMatches('32', [
    ['schema.sql', '-- fixture\nCREATE EXTENSION dblink;', [2]],
    ['schema.sql', '-- fixture\nCREATE EXTENSION IF NOT EXISTS "file_fdw";', [2]],
    ['schema.sql', '-- fixture\nCREATE LANGUAGE plperlu;', [2]],
    ['function.sql', '-- fixture\n$$ LANGUAGE plpython3u;', [2]],
    ['server.sql', "-- fixture\nOPTIONS (user 'svc', password_required 'false')", [2]],
    ['server.sql', '-- fixture\nCREATE USER MAPPING FOR PUBLIC SERVER remote', [2]],
    ['remote.sql', "-- fixture\nSELECT dblink_connect_u('dbname=x')", [2]],
    ['function.sql', '-- fixture\n$$ LANGUAGE "plperlu";', [2]],
    ['function.sql', '-- fixture\n$$ LANGUAGE plpythonu;', [2]],
    ['schema.sql', '-- fixture\nCREATE EXTENSION IF NOT EXISTS pgcrypto;', []],
    ['schema.sql', '-- fixture\nCREATE EXTENSION "uuid-ossp";', []],
    ['function.sql', '-- fixture\nCREATE FUNCTION f() RETURNS int LANGUAGE plpgsql', []],
    ['server.sql', '-- fixture\nCREATE USER MAPPING FOR app_user SERVER remote', []],
    ['server.sql', "-- fixture\nOPTIONS (password_required 'true')", []],
  ]);
});

test('control 33 finds high-risk role attributes and predefined role grants', () => {
  assertMatches('33', [
    ['role.sql', '-- fixture\nCREATE ROLE admin SUPERUSER LOGIN;', [2]],
    ['role.sql', '-- fixture\nALTER ROLE app BYPASSRLS;', [2]],
    ['role.sql', '-- fixture\nCREATE USER ops WITH CREATEROLE;', [2]],
    ['role.sql', 'CREATE ROLE repl WITH\n  REPLICATION\n  LOGIN;', [2]],
    ['role.sql', '-- fixture\nGRANT pg_read_server_files TO loader;', [2]],
    ['role.sql', '-- fixture\nGRANT pg_write_all_data TO etl;', [2]],
    ['role.sql', '-- fixture\nCREATE ROLE mapping_admin SUPERUSER;', [2]],
    ['role.sql', '-- fixture\nREVOKE GRANT OPTION FOR pg_read_all_data FROM analyst;', []],
    ['role.sql', '-- fixture\nCREATE ROLE app NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOREPLICATION;', []],
    ['role.sql', '-- fixture\nREVOKE pg_read_all_data FROM analyst;', []],
    ['src/config.js', '// fixture\n  replication: {', []],
    ['role.sql', '-- fixture\nGRANT SELECT ON invoices TO app;', []],
  ]);
});

test('control 34 finds ALTER SYSTEM and parameter privilege grants', () => {
  assertMatches('34', [
    ['settings.sql', "-- fixture\nALTER SYSTEM SET archive_command = '/usr/local/bin/archive %p %f';", [2]],
    ['settings.sql', '-- fixture\nALTER SYSTEM RESET ALL;', [2]],
    ['settings.sql', '-- fixture\nGRANT ALTER SYSTEM ON PARAMETER archive_command TO ops;', [2]],
    ['settings.sql', '-- fixture\nGRANT SET ON PARAMETER work_mem TO report_role;', [2]],
    ['settings.sql', '-- fixture\nGRANT ALL ON PARAMETER archive_command TO ops;', [2]],
    ['settings.sql', '-- fixture\nGRANT ALL PRIVILEGES ON PARAMETER work_mem TO ops;', [2]],
    ['settings.sql', '-- fixture\nREVOKE GRANT OPTION FOR SET ON PARAMETER work_mem FROM r;', []],
    ['settings.sql', '-- fixture\nREVOKE GRANT  OPTION FOR SET ON PARAMETER work_mem FROM r;', []],
    ['settings.sql', '-- fixture\nGRANT ALL ON TABLE t TO app;', []],
    ['settings.sql', "-- fixture\nSET work_mem = '64MB';", []],
    ['settings.sql', "-- fixture\nALTER DATABASE app SET work_mem = '64MB';", []],
    ['settings.sql', '-- fixture\nALTER ROLE app SET search_path = app;', []],
    ['settings.sql', '-- fixture\nGRANT SELECT ON invoices TO app;', []],
  ]);
});

test('the linear-time rewrites of controls 32, 33 and 37 mark the same lines as the earlier patterns', () => {
  // Control 32: password_required with and without quotes and blanks around them.
  assertMatches('32', [
    ['server.sql', "-- fixture\nOPTIONS (user 'svc', password_required 'false')", [2]],
    ['server.sql', '-- fixture\nOPTIONS (password_required false)', [2]],
    ['server.sql', "-- fixture\nOPTIONS (password_required    '   false')", [2]],
    ['server.sql', "-- fixture\nOPTIONS (password_required\t'false')", [2]],
    ['server.sql', '-- fixture\nOPTIONS (PASSWORD_REQUIRED FALSE)', [2]],
    ['server.sql', "-- fixture\nOPTIONS (password_required 'true')", []],
    ['server.sql', "-- fixture\nOPTIONS (password_required '' false)", []],
    ['server.sql', "-- fixture\nOPTIONS (password_required 'falsey')", []],
  ]);
  // Control 33: a role attribute that opens a line, then a terminator, the end or another option.
  assertMatches('33', [
    ['role.sql', '-- fixture\n  SUPERUSER;', [2]],
    ['role.sql', '-- fixture\nWITH BYPASSRLS', [2]],
    ['role.sql', '-- fixture\n  CREATEROLE   ', [2]],
    ['role.sql', '-- fixture\n  REPLICATION\tLOGIN', [2]],
    ['role.sql', '-- fixture\n  SUPERUSER   ;', [2]],
    ['role.sql', '-- fixture\n  SUPERUSER x', []],
    ['role.sql', '-- fixture\n  SUPERUSERS', []],
    ['role.sql', '-- fixture\n  NOSUPERUSER;', []],
    ['role.sql', '-- fixture\n  SUPERUSER LOGINS', []],
  ]);
  // Control 37: weak methods and wide CIDRs after the third field, never on reject rules.
  const hba = (text) => byId(assessControls([{ path: 'pg_hba.conf', text: '# fixture\n' + text }]), '37');
  for (const [text, lines] of [
    ['host all all 10.0.0.0/8 md5', [2]],
    ['host  all   all      md5', [2]],
    ['hostssl all app 0.0.0.0/0 scram-sha-256', [2]],
    ['local all all\ttrust', [2]],
    ['  host all all ::/0 cert', [2]],
    ['host all all 10.0.0.0/8 password  # local note', [2]],
    ['host all all 10.0.0.0/8 scram-sha-256', []],
    ['host all all 0.0.0.0/0 reject', []],
    ['host all all 10.0.0.0/8 md5x', []],
    ['host all md5', []],
    ['hostfoo all all 10.0.0.0/8 md5', []],
  ]) {
    const item = hba(text);
    assert.deepEqual(item.evidence.map((e) => e.line), lines, text);
    assert.equal(item.status, 'external-evidence-required', text);
  }
});

test('control 17 ignores user mappings and control 19 sees security_invoker views', () => {
  const mapping = byId(
    assessControls([{ path: 'server.sql', text: 'CREATE USER MAPPING FOR app_user SERVER remote' }]),
    '17',
  );
  assert.equal(mapping.evidence.length, 0);
  const user = byId(assessControls([{ path: 'role.sql', text: 'CREATE USER app_user LOGIN' }]), '17');
  assert.equal(user.evidence.length, 1);
  const prefixed = byId(
    assessControls([{ path: 'role.sql', text: 'CREATE USER mapping_svc LOGIN;' }]),
    '17',
  );
  assert.equal(prefixed.evidence.length, 1);
  const view = byId(
    assessControls([
      { path: 'view.sql', text: 'CREATE VIEW v WITH (security_invoker = true) AS SELECT 1' },
    ]),
    '19',
  );
  assert.equal(view.evidence.length, 1);
});

test('new server capability evidence does not echo the matched source line', () => {
  const report = assessControls([
    { path: 'load.sql', text: "-- fixture\nCOPY t TO PROGRAM 'cat /srv/example-private-value'" },
  ]);
  const item = byId(report, '31');
  assert.deepEqual(
    item.evidence,
    [{ file: 'load.sql', line: 2, detail: '서버 파일 접근 또는 프로그램 실행 SQL 표식' }],
  );
  assert.ok(!JSON.stringify(report).includes('example-private-value'));
});

test('long lines without semicolons are checked in linear time', () => {
  // Unbounded gaps between keywords made these inputs take seconds per line.
  // The limit is generous on purpose: a regression to quadratic time takes far longer.
  const size = 300000;
  const repeat = (unit) => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
  const inputs = [
    repeat('COPY '),
    repeat('GRANT x '),
    repeat('CREATE ROLE r '),
    repeat('GRANT SET ON x '),
    'CREATE ROLE ' + 'a'.repeat(size),
    'CREATE ROLE "' + 'b'.repeat(size),
    'GRANT' + ' '.repeat(size),
  ];
  for (const text of inputs) {
    const started = process.hrtime.bigint();
    assessControls([{ path: 'long.sql', text }]);
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
    assert.ok(elapsedMs < 3000, text.slice(0, 20) + ' took ' + Math.round(elapsedMs) + ' ms');
  }
});

test('invisible and bidirectional Unicode characters do not hide high-risk SQL markers', () => {
  assertMatches('31', [
    ['load.sql', "-- fixture\nCOPY t TO PRO\u200BGRAM 'id'", [2]],
    ['load.sql', "-- fixture\nCOPY t TO \u202EPROGRAM 'id'", [2]],
    ['load.sql', "-- fixture\nCOPY t TO PRO\u00ADGRAM 'id'", [2]],
    ['load.sql', "-- fixture\nCOPY t TO PRO\uFEFFGRAM 'id'", [2]],
    ['load.sql', "-- fixture\nCOPY t TO PRO\u{E0041}GRAM 'id'", [2]],
    ['load.sql', "-- fixture\nCOPY t TO PRO\u2062GRAM 'id'", [2]],
  ]);
  assertMatches('32', [['ext.sql', '-- fixture\nCREATE EXTENSION db\u200Blink;', [2]]]);
  assertMatches('33', [['role.sql', '-- fixture\nCREATE ROLE app SUPER\u034FUSER;', [2]]]);
  assertMatches('34', [['sys.sql', "-- fixture\nALTER SYS\u200BTEM SET archive_command = 'x';", [2]]]);
  const { scanInvisibleUnicode } = require('../lib/unicode.cjs');
  assert.deepEqual(scanInvisibleUnicode('\uFEFFSELECT 1;\n'), []);
  assert.deepEqual(scanInvisibleUnicode('SELECT \uFEFF1;\n'), [{ line: 1, kinds: ['invisible'] }]);
  assert.deepEqual(scanInvisibleUnicode('SELECT \u{E0041}1;\n'), [{ line: 1, kinds: ['invisible'] }]);
  assert.deepEqual(scanInvisibleUnicode('SELECT \u20621;\n'), [{ line: 1, kinds: ['invisible'] }]);
});

test('inline block comments, multiline SQL, escape strings, dollar idents and wide whitespace gaps are caught in linear time', () => {
  assertMatches('31', [
    ['load.sql', "COPY t " + ' '.repeat(510) + "TO PROGRAM 'id';", [1]],
    ['load.sql', "COPY t /* a /* nested */ b */ TO PROGRAM 'id';", [1]],
    ['src/load.js', "COPY t " + ' '.repeat(510) + "TO /* note */ PROGRAM 'id';", [1]],
  ]);
  assertMatches('32', [['ext.sql', '-- fixture\nCREATE\n  EXTENSION dblink;', [2]]]);
  assertMatches('33', [['role.sql', 'CREATE ROLE a ' + ' '.repeat(510) + 'SUPERUSER;', [1]]]);
  assertMatches('34', [
    ['sys.sql', "ALTER /* note */ SYSTEM SET archive_command = 'x';", [1]],
    ['sys.sql', "ALTER /* outer /* inner */ */ SYSTEM RESET ALL;", [1]],
    ['sys.sql', "-- fixture\nALTER\n  SYSTEM SET archive_command = 'x';", [2]],
    ['sys.sql', "SELECT E'don\\'t';\nALTER /* note */\nSYSTEM RESET ALL;", [2]],
    ['sys.sql', "SELECT foo$bar$baz;\nALTER /* note */\nSYSTEM RESET ALL;", [2]],
    ['src/sys.js', 'await client.query("ALTER /* hide */ SYSTEM RESET ALL");', [1]],
    ['src/sys.js', "const s = \"SELECT E'don\\'t'; ALTER /* note */ SYSTEM RESET ALL;\";", [1]],
  ]);
  const giantComment = '/* ' + 'x'.repeat(200000) + ' */ ALTER SYSTEM RESET ALL;';
  const started = process.hrtime.bigint();
  const report = assessControls([{ path: 'giant.sql', text: giantComment }]);
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
  assert.ok(elapsedMs < 2000, 'giant comment took ' + Math.round(elapsedMs) + ' ms');
  assert.equal(byId(report, '34').evidence[0]?.line, 1);
});

test('control 19 surfaces partitioned child tables, attach partition, rules and NOT VALID constraints without ordinary prose FPs', () => {
  for (const sql of [
    "CREATE TABLE inv_2026 PARTITION OF invoices FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');",
    "ALTER TABLE invoices ATTACH PARTITION inv_2026 FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');",
    'CREATE TABLE invoices (id int, tenant_id int) PARTITION BY RANGE (id);',
    'CREATE RULE protect_del AS ON DELETE TO invoices DO INSTEAD NOTHING;',
    'ALTER TABLE invoices ADD CONSTRAINT chk_pos CHECK (amount > 0) NOT VALID;',
  ]) {
    const item = byId(assessControls([{ path: 'schema.sql', text: '\n' + sql }]), '19');
    assert.equal(item.evidence[0]?.line, 2, sql);
    assert.equal(item.status, 'external-evidence-required', sql);
  }
  for (const [file, benign] of [
    ['src/validator.ts', 'const msg = "Email is not valid";'],
    ['queries/report.sql', 'SELECT id, row_number() OVER (PARTITION BY tenant_id ORDER BY id) FROM invoices;'],
  ]) {
    const item = byId(assessControls([{ path: file, text: benign }]), '19');
    assert.deepEqual(item.evidence, [], benign);
  }
});
