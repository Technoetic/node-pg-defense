'use strict';

// v0.6.0 package SQL: RLS policy disjuncts (S1), GRANT review signals (S2), SQL credential
// literals (S5-SQL) and DO blocks as procedural code (S4-DO) in lib/sql-scan.cjs and lib/controls.cjs,
// plus the review fixes: a linear code-segment scan, the dblink connection-string position,
// CASE ... END inside policy expressions and template placeholders as role passwords, and the
// audit fixes: psql COPY ... FROM STDIN data blocks (CLAIMS-1) and quoted "public" grantees (SEM-02).

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { assessControls } = require('../lib/controls.cjs');
const {
  SEGMENT_PATTERNS,
  extractSqlStatements,
  inspectSqlSecurity,
  scanSqlCodeSegments,
} = require('../lib/sql-scan.cjs');

const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');

const GENERIC_19 = 'RLS·뷰·파티션·규칙 또는 ON CONFLICT 표식';
const GENERIC_18 = '권한 부여·회수 또는 검사 표식';
const ANALYZER_DETAIL = '코드 분석기가 검토를 요청한 위치';
const ALWAYS_TRUE_DETAIL = '항상 참(true)인 RLS 정책 선언 표식';
const INVERTED_AUTH_DETAIL = '미인증 세션에서 참이 되는 RLS 정책 분기 표식';
const GRANT_DETAIL = 'PUBLIC 대상 또는 재위임 가능한 권한 부여 검토 신호';
const CREDENTIAL_DETAIL = '하드코딩된 DB 연결 문자열 또는 자격증명 리터럴 표식';

// Obviously fake values used only to prove that reports never echo them.
const FAKE_PW = 'FAKE-TEST-ONLY-pw-0001';
const FAKE_SCRAM =
  'SCRAM-SHA-256$4096:ZmFrZXNhbHQ=$ZmFrZXN0b3JlZGtleQ==:ZmFrZXNlcnZlcmtleQ==';
const FAKE_MD5 = 'md5' + 'deadbeef'.repeat(4);

function sqlFindings(sql, file = 'db/migrations/001.sql') {
  return inspectSqlSecurity(extractSqlStatements(sql), sql.split(/\r\n|\r|\n/), file);
}

function kinds(findings, control) {
  return findings
    .filter((f) => f.control === control)
    .map((f) => [f.line, f.message, f.detail]);
}

function runCheck(t, files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-v060-sql-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  const r = spawnSync(process.execPath, [cli, 'check', '--project', dir, '--json'], {
    encoding: 'utf8',
  });
  assert.equal(r.status, 0, r.stderr);
  return { report: JSON.parse(r.stdout), raw: r.stdout };
}

const isOrTrue = (m) => /top-level OR true disjunct \(pgrls SEC011\)/.test(m);
const isTautology = (m) => /OR 1=1 or OR '1'='1' tautology/.test(m) && !/pgrls/.test(m);
const isInvertedAuth = (m) => /IS NULL disjunct/.test(m) && /pgrls SEC004/.test(m);

test('S1: top-level OR true, OR 1=1 / OR \'1\'=\'1\' and inverted-auth disjuncts in USING and WITH CHECK', () => {
  const cases = [
    ["CREATE POLICY p ON t USING (tenant_id = current_setting('app.tenant')::int OR true);", isOrTrue],
    ['ALTER POLICY p ON t WITH CHECK (owner = current_user OR TRUE);', isOrTrue],
    ['CREATE POLICY p ON t USING (true OR owner = current_user);', isOrTrue],
    ['CREATE POLICY p ON t USING (a OR (b OR (true)));', isOrTrue],
    ['CREATE POLICY p ON t USING (owner = auth.uid() OR 1=1);', isTautology],
    ['CREATE POLICY p ON t USING (owner = auth.uid() OR 1 = 1);', isTautology],
    ["CREATE POLICY p ON t USING (owner = auth.uid() OR '1'='1');", isTautology],
    ["CREATE POLICY p ON t USING (owner = auth.uid() OR '1' = '1');", isTautology],
    // pg_dump prints casts and redundant parentheses.
    ["CREATE POLICY p ON t USING (((owner = auth.uid()) OR ('1'::text = '1'::text)));", isTautology],
    ['CREATE POLICY p ON t USING (auth.uid() IS NULL OR owner = auth.uid());', isInvertedAuth],
    ['CREATE POLICY p ON t USING (owner = auth.uid() OR auth.role() IS NULL);', isInvertedAuth],
    ["CREATE POLICY p ON t USING ((auth.jwt() IS NULL) OR (auth.jwt() ->> 'role') = 'admin');", isInvertedAuth],
    ["CREATE POLICY p ON t USING (owner = x OR current_setting('request.jwt.claim.sub', true) IS NULL);", isInvertedAuth],
    ["CREATE POLICY p ON t USING (((current_setting('app.uid'::text, true) IS NULL) OR (owner = 1)));", isInvertedAuth],
    ['CREATE POLICY p ON t FOR INSERT WITH CHECK (AUTH.UID() IS NULL OR owner = auth.uid());', isInvertedAuth],
  ];
  for (const [sql, expected] of cases) {
    const f19 = kinds(sqlFindings(sql), '19');
    assert.equal(f19.length, 1, sql);
    const [line, message, detail] = f19[0];
    assert.equal(line, 1, sql);
    assert.ok(expected(message), sql + ' -> ' + message);
    assert.notEqual(detail, GENERIC_19, sql);
    assert.equal(detail, expected === isInvertedAuth ? INVERTED_AUTH_DETAIL : ALWAYS_TRUE_DETAIL, sql);
  }

  // Multi-line statements, both clauses, and a policy created inside an idempotent DO block.
  const multi = [
    'CREATE POLICY tenant_read ON app.invoices',
    '  FOR ALL',
    '  USING (',
    '    owner = auth.uid()',
    '    OR 1=1',
    '  )',
    '  WITH CHECK (auth.uid() IS NULL',
    '    OR owner = auth.uid());',
    'DO $$',
    'BEGIN',
    '  CREATE POLICY p2 ON app.invoices',
    '    USING (tenant_id = 1 OR true);',
    'EXCEPTION WHEN duplicate_object THEN NULL;',
    'END',
    '$$;',
  ].join('\n');
  const found = kinds(sqlFindings(multi), '19');
  assert.equal(found.length, 3);
  assert.ok(found.some(([line, m]) => line === 1 && isTautology(m)));
  assert.ok(found.some(([line, m]) => line === 1 && isInvertedAuth(m)));
  assert.ok(found.some(([line, m]) => line === 11 && isOrTrue(m)));

  // The pre-existing USING (true) finding stays as it was, without a second OR-disjunct finding.
  const plain = kinds(sqlFindings('CREATE POLICY p ON t USING (true);'), '19');
  assert.equal(plain.length, 1);
  assert.match(plain[0][1], /always-true USING\/WITH CHECK \(true\)/);
});

test('S1 negatives: not a top-level literal tautology or not a listed auth function', () => {
  const negatives = [
    // A column whose name starts with true, or a comparison with true, is not the literal true.
    'CREATE POLICY p ON t USING (owner = auth.uid() OR true_owner = auth.uid());',
    'CREATE POLICY p ON t USING (owner = auth.uid() OR true = is_admin);',
    // OR is_public is not a literal tautology, so this rule does not fire. pgrls reports this
    // shape as an anonymous-access leak, so it is not a safe policy either.
    'CREATE POLICY p ON t USING (owner = auth.uid() OR is_public);',
    'CREATE POLICY p ON t USING (owner = auth.uid() OR 1=10);',
    "CREATE POLICY p ON t USING (owner = auth.uid() OR '1'='2');",
    // current_user and session_user are never NULL, so pgrls SEC004 leaves them out on purpose.
    'CREATE POLICY p ON t USING (current_user IS NULL OR owner = current_user);',
    'CREATE POLICY p ON t USING (session_user IS NULL OR owner = session_user);',
    // One-argument and missing_ok = false forms raise instead of returning NULL.
    "CREATE POLICY p ON t USING (current_setting('app.uid') IS NULL OR owner = 1);",
    "CREATE POLICY p ON t USING (current_setting('app.uid', false) IS NULL OR owner = 1);",
    // Not top-level: under AND, under NOT and inside a subquery.
    'CREATE POLICY p ON t USING (tenant_id = 1 AND (owner = 2 OR true));',
    'CREATE POLICY p ON t USING (NOT (owner = 2 OR true));',
    'CREATE POLICY p ON t USING (EXISTS (SELECT 1 FROM m WHERE m.uid = owner OR true));',
    // Only the exact function forms count.
    'CREATE POLICY p ON t USING ((SELECT auth.uid()) IS NULL OR owner = auth.uid());',
    'CREATE POLICY p ON t USING (auth.uid() IS NOT NULL OR owner = 1);',
    // A lone IS NULL clause has no OR disjunct.
    'CREATE POLICY p ON t USING (auth.uid() IS NULL);',
    'CREATE POLICY p ON t USING (owner = auth.uid()) WITH CHECK (owner = auth.uid());',
  ];
  for (const sql of negatives) {
    assert.deepEqual(kinds(sqlFindings(sql), '19'), [], sql);
  }
});

test('S2: GRANT TO PUBLIC, WITH GRANT OPTION, WITH ADMIN OPTION/TRUE and default PUBLIC grants are review signals', () => {
  const isPublic = (m) => /^GRANT \.\.\. TO PUBLIC is a review signal, not a violation/.test(m);
  const isDefault = (m) => /^ALTER DEFAULT PRIVILEGES .* review signal, not a violation/.test(m);
  const isGrantOption = (m) => /^GRANT \.\.\. WITH GRANT OPTION is a review signal, not a violation/.test(m);
  const isAdmin = (m) => /^GRANT role \.\.\. WITH ADMIN OPTION or ADMIN TRUE is a review signal/.test(m);
  const cases = [
    ['GRANT SELECT ON TABLE accounts TO PUBLIC;', [isPublic]],
    ['GRANT SELECT ON accounts TO app_ro, PUBLIC;', [isPublic]],
    ['grant select on accounts to app_ro, group public;', [isPublic]],
    // pg_dump output of PostgreSQL 14 and older: a true but expected hit, worded as a review signal.
    ['GRANT ALL ON SCHEMA public TO PUBLIC;', [isPublic]],
    ['GRANT EXECUTE ON FUNCTION app.f(integer, text) TO PUBLIC;', [isPublic]],
    ['GRANT SELECT ON accounts TO app WITH GRANT OPTION;', [isGrantOption]],
    ['GRANT admin_role TO app WITH ADMIN OPTION;', [isAdmin]],
    ['GRANT admin_role TO app WITH ADMIN TRUE;', [isAdmin]],
    ['GRANT admin_role TO app WITH INHERIT FALSE, ADMIN TRUE GRANTED BY owner_role;', [isAdmin]],
    ['ALTER DEFAULT PRIVILEGES IN SCHEMA app GRANT EXECUTE ON FUNCTIONS TO PUBLIC;', [isDefault]],
    [
      'ALTER DEFAULT PRIVILEGES FOR ROLE owner_role GRANT SELECT ON TABLES TO app WITH GRANT OPTION;',
      [isGrantOption],
    ],
  ];
  for (const [sql, expected] of cases) {
    const f18 = kinds(sqlFindings(sql), '18');
    assert.equal(f18.length, expected.length, sql);
    expected.forEach((check, i) => {
      assert.equal(f18[i][0], 1, sql);
      assert.ok(check(f18[i][1]), sql + ' -> ' + f18[i][1]);
      assert.equal(f18[i][2], GRANT_DETAIL, sql);
      assert.match(f18[i][2], /검토 신호$/);
    });
  }

  const multi = [
    'GRANT SELECT,',
    '      INSERT',
    '  ON ALL TABLES IN SCHEMA app',
    '  TO app_rw,',
    '     PUBLIC;',
    'DO $$',
    'BEGIN',
    '  IF NOT EXISTS (SELECT 1) THEN',
    '    GRANT admin_role TO ops',
    '      WITH ADMIN OPTION;',
    '  END IF;',
    'END $$;',
  ].join('\n');
  const found = kinds(sqlFindings(multi), '18');
  assert.deepEqual(
    found.map(([line, m]) => [line, isPublic(m) ? 'public' : isAdmin(m) ? 'admin' : m]),
    [
      [1, 'public'],
      [9, 'admin'],
    ],
  );
});

test('S2 negatives: REVOKE, the schema named public, ADMIN FALSE and look-alike names', () => {
  const negatives = [
    'REVOKE ALL ON SCHEMA public FROM PUBLIC;',
    'REVOKE SELECT ON accounts FROM app_ro, PUBLIC;',
    'REVOKE GRANT OPTION FOR SELECT ON accounts FROM app;',
    'REVOKE ADMIN OPTION FOR admin_role FROM app;',
    'ALTER DEFAULT PRIVILEGES IN SCHEMA app REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;',
    'GRANT USAGE ON SCHEMA public TO app;',
    'GRANT SELECT ON ALL TABLES IN SCHEMA public TO app_rw;',
    'GRANT SELECT ON public.accounts TO app_ro;',
    'GRANT admin_role TO app WITH ADMIN FALSE;',
    'GRANT admin_role TO app WITH INHERIT TRUE, SET FALSE;',
    'GRANT SELECT ON accounts TO public_reader;',
    'GRANT SELECT ON accounts TO "PUBLIC";',
    'GRANT SELECT ON accounts TO app GRANTED BY owner_role;',
  ];
  for (const sql of negatives) {
    assert.deepEqual(kinds(sqlFindings(sql), '18'), [], sql);
  }
});

test('S5-SQL: literal role, user mapping and dblink passwords are control 35 findings without the value', () => {
  const isRole = (m) => /^Literal password in CREATE or ALTER ROLE\/USER; PostgreSQL receives it in cleartext/.test(m);
  const isVerifier = (m) => /^Pre-hashed SCRAM-SHA-256 or MD5 password verifier/.test(m) && /offline-crackable/.test(m);
  const isMapping = (m) => /^Literal password in a CREATE or ALTER USER MAPPING OPTIONS list/.test(m);
  const isDblink = (m) => /^Literal password in a dblink connection string/.test(m);
  const cases = [
    [`CREATE ROLE app LOGIN PASSWORD '${FAKE_PW}';`, 1, isRole],
    [`ALTER ROLE app WITH PASSWORD '${FAKE_PW}';`, 1, isRole],
    [`CREATE USER app WITH LOGIN ENCRYPTED PASSWORD '${FAKE_PW}' VALID UNTIL 'infinity';`, 1, isRole],
    [`ALTER USER app PASSWORD E'${FAKE_PW}';`, 1, isRole],
    [`CREATE ROLE app PASSWORD $$${FAKE_PW}$$;`, 1, isRole],
    [`CREATE ROLE app\n  LOGIN\n  PASSWORD\n    '${FAKE_PW}';`, 4, isRole],
    [`CREATE ROLE app PASSWORD '${FAKE_SCRAM}';`, 1, isVerifier],
    [`ALTER ROLE app PASSWORD '${FAKE_MD5}';`, 1, isVerifier],
    [`CREATE USER MAPPING FOR app SERVER remote OPTIONS (user 'app', password '${FAKE_PW}');`, 1, isMapping],
    [
      `CREATE USER MAPPING FOR app SERVER remote OPTIONS (\n    "user" 'app',\n    "password" '${FAKE_PW}'\n);`,
      3,
      isMapping,
    ],
    [`ALTER USER MAPPING FOR app SERVER remote OPTIONS (SET password '${FAKE_PW}');`, 1, isMapping],
    [`ALTER USER MAPPING FOR app SERVER remote OPTIONS (ADD password '${FAKE_PW}');`, 1, isMapping],
    [
      `SELECT dblink_connect('c1', 'host=db.example.invalid dbname=app user=app password=${FAKE_PW}');`,
      1,
      isDblink,
    ],
    [`SELECT * FROM dblink('host=h password = ''${FAKE_PW} x''', 'SELECT 1') AS r(x int);`, 1, isDblink],
    [`SELECT dblink_exec(\n  'dbname=app password=${FAKE_PW}',\n  'SELECT 1');`, 2, isDblink],
    [`SELECT dblink_connect_u('postgresql://h/app?user=app&password=${FAKE_PW}');`, 1, isDblink],
  ];
  for (const [sql, line, expected] of cases) {
    const findings = sqlFindings(sql);
    const f35 = kinds(findings, '35');
    assert.equal(f35.length, 1, sql);
    assert.equal(f35[0][0], line, sql);
    assert.ok(expected(f35[0][1]), sql + ' -> ' + f35[0][1]);
    assert.equal(f35[0][2], CREDENTIAL_DETAIL, sql);
    const json = JSON.stringify(findings);
    for (const secret of [FAKE_PW, FAKE_SCRAM, FAKE_MD5, 'deadbeef', 'ZmFrZXNhbHQ']) {
      assert.ok(!json.includes(secret), 'value echoed for ' + sql);
    }
  }
  // The verifier message is separate from the cleartext message.
  assert.notEqual(
    kinds(sqlFindings(`CREATE ROLE a PASSWORD '${FAKE_SCRAM}';`), '35')[0][1],
    kinds(sqlFindings(`CREATE ROLE a PASSWORD '${FAKE_PW}';`), '35')[0][1],
  );

  // Role creation inside an idempotent DO block is reported at the PASSWORD line.
  const doBlock = [
    'DO $$',
    'BEGIN',
    "  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app') THEN",
    `    CREATE ROLE app LOGIN PASSWORD '${FAKE_PW}';`,
    '  END IF;',
    'END',
    '$$;',
  ].join('\n');
  assert.deepEqual(
    kinds(sqlFindings(doBlock), '35').map(([line, m]) => [line, isRole(m)]),
    [[4, true]],
  );
});

test('S5-SQL negatives: NULL, psql variables, empty strings, placeholders and computed connection strings', () => {
  const negatives = [
    'CREATE ROLE app LOGIN PASSWORD NULL;',
    "ALTER ROLE app PASSWORD :'pw';",
    'ALTER ROLE app PASSWORD :pw;',
    'ALTER ROLE app PASSWORD :"pw";',
    "CREATE ROLE app PASSWORD '';",
    "CREATE ROLE app PASSWORD '   ';",
    "CREATE ROLE app PASSWORD '${PG_APP_PASSWORD}';",
    "CREATE ROLE app PASSWORD '$PG_APP_PASSWORD';",
    "CREATE ROLE app PASSWORD '<password>';",
    "CREATE ROLE app PASSWORD '***';",
    "CREATE ROLE app PASSWORD 'xxxx';",
    "CREATE ROLE app PASSWORD '%s';",
    "CREATE ROLE app PASSWORD ':pw';",
    'CREATE ROLE app PASSWORD $$$$;',
    "ALTER ROLE app SET password_encryption = 'scram-sha-256';",
    "ALTER ROLE app VALID UNTIL '2030-01-01';",
    "CREATE USER MAPPING FOR app SERVER remote OPTIONS (user 'app', password :'pw');",
    "CREATE USER MAPPING FOR app SERVER remote OPTIONS (user 'app', password '');",
    'ALTER USER MAPPING FOR app SERVER remote OPTIONS (DROP password);',
    "CREATE USER MAPPING FOR app SERVER remote OPTIONS (user 'app', password_required 'false');",
    "SELECT dblink_connect('c1', 'host=h user=app password=' || current_setting('app.remote_pw'));",
    "SELECT dblink_connect('c1', format('host=h password=%s', pw));",
    "SELECT dblink_connect('c1', 'host=h dbname=app user=app');",
    "SELECT dblink_connect('c1', 'host=h password=${REMOTE_PW}');",
    "SELECT dblink_connect('c1', 'host=h password=''''');",
    "SELECT dblink_connect('c1', 'host=h sslpassword_file=x');",
    "SELECT dblink('c1', 'SELECT 1');",
  ];
  for (const sql of negatives) {
    assert.deepEqual(kinds(sqlFindings(sql), '35'), [], sql);
  }
  // psql meta-command lines are not SQL and end the current statement.
  const psql = ["\\set pw 'not-used-here'", "CREATE ROLE app PASSWORD :'pw';"].join('\n');
  assert.deepEqual(kinds(sqlFindings(psql), '35'), []);
});

const isDblinkMessage = (m) => /^Literal password in a dblink connection string/.test(m);

test('S5-SQL dblink: only the connection-string argument position is a libpq connection string', () => {
  const positives = [
    // dblink_connect(connstr) and dblink_connect(connname, connstr), also the _u variant.
    [`SELECT dblink_connect('host=h dbname=app password=${FAKE_PW}');`, 1],
    [`SELECT dblink_connect('c1', 'host=h password = ${FAKE_PW}');`, 1],
    [`SELECT public.dblink_connect_u('c1', 'host=h password=${FAKE_PW}');`, 1],
    [`SELECT DBLINK_CONNECT('c1', E'host=h password=${FAKE_PW}');`, 1],
    // dblink and dblink_exec with (connstr, sql[, fail_on_error]).
    [`SELECT * FROM dblink('host=h password=${FAKE_PW}', 'SELECT 1', false) AS t(x int);`, 1],
    [`SELECT dblink_exec('dbname=app password=${FAKE_PW}', 'UPDATE t SET a = 1', true);`, 1],
    [`SELECT dblink_exec('dbname=app password=${FAKE_PW}', $q$SELECT 1$q$);`, 1],
    [`SELECT *\n  FROM dblink(\n    'host=h password=${FAKE_PW}',\n    'SELECT 1') AS t(x int);`, 3],
    // The connection string is checked even when the SQL argument is built from parts.
    [`SELECT dblink_exec('host=h password=${FAKE_PW}', 'DELETE FROM t WHERE id = ' || p_id);`, 1],
  ];
  for (const [sql, line] of positives) {
    const findings = sqlFindings(sql);
    const f35 = kinds(findings, '35');
    assert.equal(f35.length, 1, sql);
    assert.equal(f35[0][0], line, sql);
    assert.ok(isDblinkMessage(f35[0][1]), sql + ' -> ' + f35[0][1]);
    assert.equal(f35[0][2], CREDENTIAL_DETAIL, sql);
    assert.ok(!JSON.stringify(findings).includes(FAKE_PW), 'value echoed for ' + sql);
  }

  const negatives = [
    // The review's four benign statements: a SQL argument is not a connection string, and the
    // one-argument dblink(sql) and dblink_exec(sql) forms have no connection string at all.
    "SELECT dblink_exec('archive', 'UPDATE users SET password = NULL WHERE deleted_at < now()');",
    "SELECT * FROM dblink('SELECT count(*) FROM users WHERE password = crypt(''x'', password)') AS t(n bigint);",
    "SELECT dblink_exec('UPDATE accounts SET password = DEFAULT');",
    "PERFORM dblink_exec('remote', 'UPDATE app_users SET password = crypt(' || quote_literal(p_pw) || ', gen_salt(''bf'')) WHERE id = ' || p_id);",
    // The same statements inside a DO block.
    [
      'DO $$',
      'BEGIN',
      "  PERFORM dblink_exec('remote', 'UPDATE app_users SET password = crypt(' || quote_literal(p_pw) || ', gen_salt(''bf'')) WHERE id = ' || p_id);",
      "  PERFORM dblink_exec('UPDATE accounts SET password = DEFAULT');",
      'END $$;',
    ].join('\n'),
    // A named connection plus SQL that sets a password column.
    "SELECT * FROM dblink('legacy', 'SELECT id FROM users WHERE password = ''x1''') AS t(id int);",
    // dblink(sql, fail_on_error) and dblink_exec(sql, fail_on_error): the first argument is SQL.
    "SELECT * FROM dblink('SELECT id FROM users WHERE password = secret1', false) AS t(id int);",
    "SELECT dblink_exec('UPDATE users SET password = DEFAULT WHERE id = 1', TRUE);",
    // A foreign server name in the connection-string position, and argument counts that no
    // dblink_connect signature has.
    "SELECT dblink_connect('c1', 'remote_server');",
    "SELECT dblink_connect('c1', 'host=h', 'password=x1');",
    'SELECT dblink_connect();',
    // An argument that is an expression, not one string literal, is not checked.
    "SELECT dblink_connect('c1', concat('host=h password=', pw));",
    "SELECT dblink_connect('c1', ('host=h password=' || pw));",
    // An unbalanced call.
    "SELECT dblink_connect('c1', 'host=h password=x1'",
  ];
  for (const sql of negatives) {
    assert.deepEqual(kinds(sqlFindings(sql), '35'), [], sql);
  }
});

test('S1: an OR inside CASE ... END is not a top-level policy disjunct', () => {
  // Inside CASE ... END each statement has an OR operand that is a literal tautology or an
  // inverted auth check, which a split at every same-depth OR would take as a disjunct.
  const negatives = [
    // The review's two statements.
    'CREATE POLICY p ON t USING (CASE WHEN a OR true OR b THEN owner = auth.uid() ELSE false END);',
    'CREATE POLICY p ON t USING (CASE WHEN a OR 1=1 OR b THEN owner = auth.uid() END);',
    "CREATE POLICY p ON t USING (CASE WHEN a OR '1'='1' OR b THEN owner = auth.uid() END);",
    'CREATE POLICY p ON t USING (CASE WHEN a OR auth.uid() IS NULL OR b THEN false ELSE owner = auth.uid() END);',
    'CREATE POLICY p ON t USING (case when a or true or b then owner = auth.uid() else false end);',
    // Nested CASE expressions, a simple CASE and a CASE as one of the disjuncts.
    'CREATE POLICY p ON t USING (CASE WHEN x THEN CASE WHEN a OR true OR b THEN c END ELSE d END);',
    'CREATE POLICY p ON t USING (CASE kind WHEN 1 THEN a OR true OR b ELSE false END);',
    'CREATE POLICY p ON t USING (owner = auth.uid() OR CASE WHEN a OR true OR c THEN b ELSE false END);',
    'CREATE POLICY p ON t WITH CHECK ((CASE WHEN a OR 1=1 OR c THEN b END) OR owner = auth.uid());',
    [
      'CREATE POLICY p ON t',
      '  USING (',
      '    CASE',
      '      WHEN a',
      '        OR true',
      '        OR b',
      '      THEN owner = auth.uid()',
      '      ELSE false',
      '    END',
      '  );',
    ].join('\n'),
    // A CASE that is never closed keeps the rest of the expression together.
    'CREATE POLICY p ON t USING (CASE WHEN a OR true);',
  ];
  for (const sql of negatives) {
    assert.deepEqual(kinds(sqlFindings(sql), '19'), [], sql);
  }

  const positives = [
    // Disjuncts next to a closed CASE are still top-level.
    ['CREATE POLICY p ON t USING (CASE WHEN a THEN b ELSE c END OR true);', isOrTrue],
    ['CREATE POLICY p ON t USING (true OR CASE WHEN a OR b THEN c END);', isOrTrue],
    ['CREATE POLICY p ON t USING (CASE WHEN a OR b THEN c END OR auth.uid() IS NULL);', isInvertedAuth],
    [
      'CREATE POLICY p ON t USING (CASE WHEN x THEN CASE WHEN y THEN z END END OR 1=1);',
      isTautology,
    ],
    // t.case and t.end are column names, not CASE and END.
    ['CREATE POLICY p ON t USING (t.case = 1 OR true);', isOrTrue],
    ['CREATE POLICY p ON t USING (CASE WHEN t.end > now() THEN false END OR 1=1);', isTautology],
    ['CREATE POLICY p ON t USING (CASE WHEN t . end > 0 THEN a END OR true);', isOrTrue],
  ];
  for (const [sql, expected] of positives) {
    const f19 = kinds(sqlFindings(sql), '19');
    assert.equal(f19.length, 1, sql);
    assert.equal(f19[0][0], 1, sql);
    assert.ok(expected(f19[0][1]), sql + ' -> ' + f19[0][1]);
  }
});

test('S5-SQL: a password that is wholly a template placeholder is not a literal password', () => {
  const negatives = [
    // Helm, Go templates, Jinja and Mustache.
    "CREATE ROLE app LOGIN PASSWORD '{{ app_password }}';",
    "CREATE ROLE app LOGIN PASSWORD '{{.Values.auth.password}}';",
    "ALTER ROLE app PASSWORD '{{- .Values.postgresql.password | trim -}}';",
    "ALTER USER app WITH PASSWORD ' {{ vault_app_password }} ';",
    "CREATE ROLE app PASSWORD '{{{ app_password }}}';",
    "CREATE ROLE app PASSWORD '{% app_password %}';",
    // Python pyformat (psycopg).
    "CREATE ROLE app PASSWORD '%(app_password)s';",
    // The same placeholders in user mapping options and dblink connection strings.
    "CREATE USER MAPPING FOR app SERVER remote OPTIONS (user 'app', password '{{ remote_password }}');",
    "SELECT dblink_connect('c1', 'host=h password={{ remote_password }}');",
    "SELECT dblink_connect('c1', 'host=h password={{remote_password}} dbname=app');",
    "SELECT dblink_connect('c1', 'host=h password={% remote_password %}');",
    "SELECT dblink_connect('c1', 'host=h password=%(remote_password)s');",
    "SELECT dblink_connect('c1', 'host=h password=''{{ remote_password }}''');",
    "SELECT dblink_connect_u('postgresql://h/app?user=app&password={{ remote_password }}&sslmode=verify-full');",
  ];
  for (const sql of negatives) {
    assert.deepEqual(kinds(sqlFindings(sql), '35'), [], sql);
  }

  // A template inside a longer value, or an unterminated one, is still a literal password.
  const positives = [
    `CREATE ROLE app PASSWORD '${FAKE_PW}-{{ suffix }}';`,
    "CREATE ROLE app PASSWORD '{{ unterminated';",
    "CREATE ROLE app PASSWORD '{{ a } }';",
    `SELECT dblink_connect('c1', 'host=h password={{ pw }}${FAKE_PW}');`,
    `SELECT dblink_connect('c1', 'host=h password={{${FAKE_PW}');`,
  ];
  for (const sql of positives) {
    const findings = sqlFindings(sql);
    assert.equal(kinds(findings, '35').length, 1, sql);
    assert.ok(!JSON.stringify(findings).includes(FAKE_PW), 'value echoed for ' + sql);
  }
});

test('comments and string literals that only look like the S1, S2 and S5 forms are ignored', () => {
  const lookalikes = [
    '-- CREATE POLICY p ON t USING (a OR true);',
    '/* GRANT SELECT ON t TO PUBLIC; */',
    '/* outer /* CREATE ROLE app PASSWORD \'' + FAKE_PW + '\'; */ still comment */',
    "SELECT 'CREATE POLICY p ON t USING (a OR true)';",
    "SELECT 'GRANT SELECT ON t TO PUBLIC WITH GRANT OPTION';",
    "SELECT E'CREATE ROLE app PASSWORD \\'" + FAKE_PW + "\\'';",
    "COMMENT ON POLICY p ON t IS 'USING (a OR 1=1)';",
    'COMMENT ON ROLE app IS $c$ GRANT ALL ON t TO PUBLIC $c$;',
    "SELECT $$CREATE ROLE app PASSWORD '" + FAKE_PW + "'$$;",
    "SELECT 'dblink_connect(''c'', ''password=" + FAKE_PW + "'')';",
    'CREATE POLICY p ON t USING (owner = 1 -- OR true',
    ');',
    'CREATE POLICY q ON t USING (owner = 1 /* OR 1=1 */);',
    'CREATE TABLE "GRANT SELECT ON t TO PUBLIC" (id int);',
    'DO $$',
    'BEGIN',
    "  -- CREATE ROLE app PASSWORD '" + FAKE_PW + "';",
    '  /* GRANT admin_role TO app WITH ADMIN OPTION; */',
    "  RAISE NOTICE 'GRANT SELECT ON t TO PUBLIC';",
    'END $$;',
  ].join('\n');
  const findings = sqlFindings(lookalikes);
  assert.deepEqual(
    findings.filter((f) => ['18', '19', '35'].includes(f.control)),
    [],
  );
});

test('code segments keep exact lines across CRLF, nested bodies and psql meta-commands, and skip Prisma files', () => {
  const crlf = [
    'SELECT 1;',
    '\\connect app',
    'GRANT SELECT ON t',
    '  TO PUBLIC;',
    'CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $fn$',
    'BEGIN',
    "  EXECUTE $q$ CREATE ROLE r PASSWORD '" + FAKE_PW + "' $q$;",
    'END',
    '$fn$;',
  ].join('\r\n');
  const findings = sqlFindings(crlf);
  assert.deepEqual(
    findings.filter((f) => ['18', '35'].includes(f.control)).map((f) => [f.control, f.line]),
    [
      ['18', 3],
      ['35', 7],
    ],
  );

  const segs = scanSqlCodeSegments("SELECT 'a;b', \"x;y\"; SELECT $t$ c;d $t$;\nSELECT 2");
  assert.deepEqual(
    segs.map((s) => s.code),
    ["SELECT '_', \"_\"", "SELECT '_'", 'SELECT 2'],
  );
  assert.equal(JSON.stringify(segs).includes('a;b'), true, 'values stay in memory for classification');

  const prisma = 'GRANT SELECT ON t TO PUBLIC;\n';
  assert.deepEqual(
    inspectSqlSecurity(extractSqlStatements(prisma), prisma.split('\n'), 'prisma/schema.prisma'),
    [],
  );
});

test('routine and DO bodies are scanned as SQL only for plpgsql, sql or an unstated language', () => {
  const bodies = [
    'CREATE FUNCTION g() RETURNS void LANGUAGE plpgsql AS $$',
    'BEGIN',
    '  GRANT SELECT ON t TO PUBLIC;',
    'END $$;',
    'CREATE FUNCTION py() RETURNS void LANGUAGE plpython3u AS $$',
    '# GRANT SELECT ON t TO PUBLIC',
    '$$;',
    'CREATE FUNCTION js() RETURNS void AS $js$',
    "  // CREATE ROLE r PASSWORD '" + FAKE_PW + "'",
    "$js$ LANGUAGE 'plv8';",
    'DO LANGUAGE plperl $$',
    '# GRANT SELECT ON t TO PUBLIC',
    '$$;',
    'DO $$',
    '# GRANT SELECT ON t TO PUBLIC',
    '$$ LANGUAGE plpython3u;',
    'DO LANGUAGE "plpgsql" $$ BEGIN GRANT SELECT ON t2 TO PUBLIC; END $$;',
  ].join('\n');
  assert.deepEqual(
    sqlFindings(bodies)
      .filter((f) => ['18', '35'].includes(f.control))
      .map((f) => [f.control, f.line]),
    [
      ['18', 3],
      ['18', 17],
    ],
  );
});

test('end to end: specific details, not the generic markers, and no value in the report', (t) => {
  const migration = [
    'CREATE POLICY p1 ON app.invoices USING (owner = auth.uid() OR true);',
    'CREATE POLICY p2 ON app.invoices USING (auth.uid() IS NULL OR owner = auth.uid());',
    'GRANT SELECT ON app.invoices TO app_ro, PUBLIC;',
    `CREATE ROLE app LOGIN PASSWORD '${FAKE_PW}';`,
    `ALTER ROLE app PASSWORD '${FAKE_SCRAM}';`,
    'DO $$',
    'BEGIN',
    '  PERFORM 1;',
    'END $$;',
  ].join('\n');
  const { report, raw } = runCheck(t, {
    'package.json': JSON.stringify({ name: 'v060-sql-fixture', dependencies: { pg: '^8.13.0' } }),
    'db/migrations/001.sql': migration,
  });
  for (const secret of [FAKE_PW, FAKE_SCRAM, 'ZmFrZXNhbHQ']) assert.ok(!raw.includes(secret));
  const file = 'db/migrations/001.sql';
  const evidence = (id) => report.controls.find((c) => c.id === id).evidence.filter((e) => e.file === file);
  const detailAt = (id, line) => evidence(id).find((e) => e.line === line)?.detail;

  // S1: both policy lines carry a finding detail, never the generic 19 marker.
  assert.equal(detailAt('19', 1), ALWAYS_TRUE_DETAIL);
  assert.ok([INVERTED_AUTH_DETAIL, ANALYZER_DETAIL].includes(detailAt('19', 2)), detailAt('19', 2));
  assert.notEqual(detailAt('19', 2), GENERIC_19);
  // S2: the GRANT line is a review signal, not the generic 18 marker.
  assert.ok([GRANT_DETAIL, ANALYZER_DETAIL].includes(detailAt('18', 3)), detailAt('18', 3));
  assert.notEqual(detailAt('18', 3), GENERIC_18);
  // S5: both role passwords are credential literal evidence.
  assert.equal(detailAt('35', 4), CREDENTIAL_DETAIL);
  assert.equal(detailAt('35', 5), CREDENTIAL_DETAIL);
  // S4-DO: the DO block start is control 16 evidence.
  assert.ok(evidence('16').some((e) => e.line === 6));

  const messages = (control, line) =>
    report.findings.filter((f) => f.file === file && f.control === control && f.line === line).map((f) => f.message);
  assert.ok(messages('19', 1).some(isOrTrue));
  assert.ok(messages('19', 2).some(isInvertedAuth));
  assert.ok(messages('18', 3).some((m) => /review signal, not a violation/.test(m)));
  assert.ok(messages('35', 4).some((m) => /cleartext/.test(m)));
  assert.ok(messages('35', 5).some((m) => /offline-crackable/.test(m)));
});

test('S4-DO: DO blocks are control 16 procedural code, ON CONFLICT DO, rules and JS do-loops are not', () => {
  const lines16 = (file, text) =>
    assessControls([{ path: file, text }]).find((c) => c.id === '16').evidence.map((e) => e.line);
  const doBody = "$$\nDECLARE r record;\nBEGIN\n  FOR r IN SELECT tablename FROM pg_tables LOOP\n    EXECUTE 'TRUNCATE ' || r.tablename;\n  END LOOP;\nEND;\n$$;";
  assert.deepEqual(lines16('db/m.sql', 'DO ' + doBody), [1]);
  assert.deepEqual(lines16('db/m.sql', '-- fixture\ndo $body$ BEGIN PERFORM 1; END $body$;'), [2]);
  assert.deepEqual(lines16('db/m.sql', "-- fixture\nDO LANGUAGE 'plpgsql' $$ BEGIN PERFORM 1; END $$;"), [2]);
  assert.deepEqual(lines16('db/m.sql', "-- fixture\nDO 'BEGIN PERFORM 1; END';"), [2]);
  // DO alone on its line: the multi-line statement view finds it.
  assert.deepEqual(lines16('db/m.sql', '-- fixture\nDO\n' + doBody), [2]);
  // Embedded in a JavaScript template literal.
  const js = ['await client.query(`', '  DO $$', '  BEGIN', '    PERFORM 1;', '  END $$;', '`);'].join('\n');
  assert.deepEqual(lines16('src/migrate.js', js), [2]);
  const report = assessControls([{ path: 'db/m.sql', text: 'DO ' + doBody }]);
  const c16 = report.find((c) => c.id === '16');
  assert.equal(c16.status, 'observed');
  assert.equal(c16.evidence[0].detail, 'PL/pgSQL 함수·DO 블록 또는 동적 실행 표식');

  for (const [file, text] of [
    ['db/m.sql', 'INSERT INTO t (id) VALUES (1) ON CONFLICT (id)\nDO UPDATE SET id = EXCLUDED.id;'],
    ['db/m.sql', 'INSERT INTO t (id) VALUES (1) ON CONFLICT\nDO NOTHING;'],
    ['db/m.sql', 'CREATE RULE r AS ON DELETE TO t\nDO INSTEAD NOTHING;'],
    ['db/m.sql', 'CREATE RULE r AS ON UPDATE TO t\nDO ALSO NOTIFY t;'],
    ['db/m.sql', '-- DO $$ BEGIN PERFORM 1; END $$;'],
    ['db/m.sql', "SELECT 'DO $$ BEGIN PERFORM 1; END $$';"],
    ['db/m.sql', "-- fixture\nDO 'not a block';"],
    ['src/loop.js', 'let i = 0;\ndo {\n  i++;\n} while (i < 3);'],
    ['src/loop.js', 'do $(el).hide(); while (false);'],
  ]) {
    assert.deepEqual(lines16(file, text), [], text);
  }
});

// Adversarial strings of at least 64 KiB aimed at every new regex: long runs of the characters and
// keywords each pattern consumes, unterminated quotes, separators and near-miss prefixes.
const ADVERSARIAL_SIZE = 70000;
function adversarialStrings() {
  const fill = (unit) => unit.repeat(Math.ceil(ADVERSARIAL_SIZE / unit.length)).slice(0, ADVERSARIAL_SIZE);
  const units = [
    'a', ' ', '\t', '_', '$', "'", '"', '(', ')', ',', ':', '=', '1', 'x', 'A',
    'AS ', 'DO ', 'DO LANGUAGE ', 'EXECUTE ', "'_'", '"_"', 'OR ', 'true ', '1 = ', "'_' :: text = ",
    'auth . uid ( ) ', 'current_setting ( ', "'_' :: text , ", 'IS ', 'GRANT ', 'REVOKE ', ' OPTION',
    'ALTER DEFAULT ', 'GROUP ', 'ADMIN ', 'CREATE ROLE ', 'ALTER USER ', 'CREATE USER MAPPING ',
    'dblink_connect_u ', 'dblink ( ', ' password', '?password\t', '&password ', 'password=',
    ':a', "'a", 'SCRAM-SHA-256$', '1:', 'A=$', 'md5', 'f0',
    'CREATE POLICY', 'ALTER DEFAULT PRIVILEGES', ' USER MAPPING', 'GRANT OPTION ', 'ADMIN TRUE, ',
    'pg_catalog . current_setting ( ', "'_' = '_' ", 'auth.uid() IS NULL ', '.prisma', 'x.prism',
    'LANGUAGE ', "LANGUAGE '", 'LANGUAGE "', 'plpgsql ', 'LANGUAGE\t',
    '{', '}', '{{', '}}', '{{{ ', '{%', '%}', '%(', ')s', '{{ x }}', '{% x %}', '%(x)s',
  ];
  const out = units.map(fill);
  out.push('SCRAM-SHA-256$1:' + 'A'.repeat(ADVERSARIAL_SIZE) + '$');
  out.push('md5' + 'a'.repeat(ADVERSARIAL_SIZE));
  out.push(':' + 'a'.repeat(ADVERSARIAL_SIZE) + "'");
  out.push('DO LANGUAGE "' + '_'.repeat(ADVERSARIAL_SIZE));
  out.push('{{' + ' '.repeat(ADVERSARIAL_SIZE) + '}}');
  out.push('{{{' + 'x'.repeat(ADVERSARIAL_SIZE) + '}}');
  out.push('{%' + '%'.repeat(ADVERSARIAL_SIZE) + '}');
  out.push('%(' + 'a'.repeat(ADVERSARIAL_SIZE) + ')s');
  return out;
}

test('every new segment regex stays linear on 64 KiB adversarial inputs', () => {
  const inputs = adversarialStrings();
  assert.ok(inputs.every((s) => s.length >= 65536));
  const entries = Object.entries(SEGMENT_PATTERNS);
  assert.ok(entries.length >= 24);
  for (const [name, re] of entries) {
    const started = process.hrtime.bigint();
    for (const input of inputs) {
      if (re.global) {
        let count = 0;
        for (const _ of input.matchAll(re)) count++;
        assert.ok(count >= 0);
      } else {
        re.test(input);
      }
    }
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
    assert.ok(elapsedMs < 2000, name + ' took ' + Math.round(elapsedMs) + ' ms');
  }
});

test('the control 16 DO alternative and the code-segment scan stay linear on 64 KiB adversarial SQL', () => {
  const n = ADVERSARIAL_SIZE;
  const timed = (label, fn) => {
    const started = process.hrtime.bigint();
    fn();
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
    assert.ok(elapsedMs < 3000, label + ' took ' + Math.round(elapsedMs) + ' ms');
  };
  for (const text of [
    'DO' + ' '.repeat(n) + 'x',
    'DO LANGUAGE' + ' '.repeat(n) + 'x',
    "DO LANGUAGE '" + 'a'.repeat(n),
    'DO LANGUAGE "' + 'a'.repeat(n),
    "DO '" + ' '.repeat(n) + 'x',
    'DO '.repeat(n / 3),
    'DO $' + 'a'.repeat(n),
  ]) {
    for (const file of ['long.sql', 'src/long.js']) {
      timed(file + ' ' + text.slice(0, 16), () => assessControls([{ path: file, text }]));
    }
  }

  const nested = (depth) => {
    let open = '';
    let close = '';
    for (let i = 0; i < depth; i++) {
      open += 'DO $t' + i + '$ ';
      close = ' $t' + i + '$' + close;
    }
    return open + 'x'.repeat(n) + close + ';';
  };
  const sqlInputs = [
    'CREATE POLICY p ON t USING (' + 'a OR '.repeat(n / 5) + 'true);',
    'CREATE POLICY p ON t USING (' + '('.repeat(n / 2) + 'true' + ')'.repeat(n / 2) + ');',
    'CREATE POLICY p ON t USING (' + '(a OR '.repeat(n / 6) + 'true' + ')'.repeat(n / 6) + ');',
    'CREATE POLICY p ON t ' + 'USING (a) WITH CHECK (b) '.repeat(n / 25),
    'CREATE POLICY '.repeat(n / 14),
    'CREATE POLICY p ON t USING (' + 'auth.uid() IS NULL OR '.repeat(n / 22) + 'true);',
    'GRANT x TO '.repeat(n / 11),
    'GRANT a TO ' + 'b, '.repeat(n / 3) + 'PUBLIC;',
    'GRANT a TO b WITH ' + 'ADMIN TRUE, '.repeat(n / 12) + ';',
    'GRANT '.repeat(n / 6),
    'REVOKE x FROM y; ' + 'GRANT OPTION '.repeat(n / 13),
    'ALTER DEFAULT PRIVILEGES ' + 'GRANT a TO PUBLIC '.repeat(n / 18),
    'CREATE ROLE r ' + 'PASSWORD '.repeat(n / 9),
    "CREATE ROLE r PASSWORD '" + 'x'.repeat(n) + "';",
    'CREATE ROLE r ' + "PASSWORD '' ".repeat(n / 12),
    'CREATE USER MAPPING FOR a SERVER s OPTIONS (' + "password 'x', ".repeat(n / 14) + ');',
    "SELECT dblink_connect('" + 'password='.repeat(n / 9) + "');",
    "SELECT dblink('" + ' password=x'.repeat(n / 11) + "');",
    "SELECT dblink('password=" + 'a'.repeat(n) + "');",
    'SELECT ' + 'dblink('.repeat(n / 7),
    "SELECT dblink_exec('x', 'y'" + ", 'password=z'".repeat(n / 14) + ');',
    'SELECT dblink(' + "'a', ".repeat(n / 5) + "'b');",
    'SELECT ' + 'dblink_exec('.repeat(n / 12) + "'x'" + ')'.repeat(n / 12) + ';',
    "SELECT dblink_connect('c', 'password={{" + ' '.repeat(n) + "');",
    "SELECT dblink_connect('" + 'password={{ '.repeat(n / 12) + "');",
    "CREATE ROLE r PASSWORD '{{" + 'x'.repeat(n) + "';",
    'CREATE POLICY p ON t USING (' + 'CASE WHEN a OR '.repeat(n / 15) + 'true);',
    'CREATE POLICY p ON t USING (' + 'CASE WHEN a OR b THEN c END OR '.repeat(n / 31) + 'true);',
    'CREATE POLICY p ON t USING (' + 'END OR '.repeat(n / 7) + 'true);',
    'CREATE POLICY p ON t USING (' + 'x.case OR '.repeat(n / 10) + 'true);',
    'DO ' + '$a$ '.repeat(n / 4),
    'DO $$' + 'x'.repeat(n),
    'AS ' + Array.from({ length: n / 8 }, (_, i) => '$t' + i + '$').join(' AS '),
    nested(40),
    "'" + 'x'.repeat(n),
    "E'" + "\\'".repeat(n / 2),
    '"' + 'x'.repeat(n),
    '/*' + '/*'.repeat(n / 2),
    '--' + 'x'.repeat(n),
    '\\set x 1\n'.repeat(n / 8),
    'SELECT 1;'.repeat(n / 9),
    ';'.repeat(n),
    '\n'.repeat(n),
    // COPY ... FROM STDIN data blocks: many on one line, many short ones, unterminated rows.
    'COPY t FROM stdin;'.repeat(n / 18),
    'COPY t FROM stdin;'.repeat(n / 36) + '\n' + "x'\n\\.\n".repeat(n / 12),
    "COPY t FROM stdin;\nx'$$/*\"\n\\.\n".repeat(n / 27),
    "COPY t FROM stdin;\n" + "'".repeat(n),
    'COPY t FROM stdin;\n' + '\\.\n'.repeat(n / 3),
    'COPY t (' + 'a, '.repeat(n / 3) + 'b) FROM stdin;\nx\n\\.\n',
    // \copy ... from stdin lines: many short blocks, one long argument list, unclosed quotes.
    "\\copy t from stdin\nx'\n\\.\n".repeat(n / 24),
    '\\copy t from stdin\n'.repeat(n / 19),
    '\\copy t (' + '"a", '.repeat(n / 5) + 'b) from stdin\nx\n\\.\n',
    '\\copy "' + 'x'.repeat(n),
    '\\copy t from ' + "'".repeat(n),
  ];
  for (const sql of sqlInputs) {
    assert.ok(sql.length >= 65536, sql.slice(0, 30));
    timed(sql.slice(0, 30), () => {
      inspectSqlSecurity(extractSqlStatements(sql), sql.split('\n'), 'big.sql');
      scanSqlCodeSegments(sql);
    });
  }
});

// The segment scan once tested its look-behind against seg.code.slice(-96) and seg.code.slice(-512)
// of the segment string it was still appending to. V8 copies the whole string for such a slice, so
// one statement with a dollar quote every few characters took O(n^2) time. Where this was
// measured, the quadratic scan took 9 s to 41 s for each input below and the bounded look-behind
// 0.08 s to 0.41 s, so the budget leaves a wide margin for a slow CI machine and is still a
// third or less of what the quadratic scan needs.
const LINEAR_SCAN_BUDGET_MS = 3000;
const LINEAR_SCAN_BYTES = 2 * 1024 * 1024;

function repeatToSize(head, unit, tail, size = LINEAR_SCAN_BYTES) {
  const parts = [];
  let length = head.length + tail.length;
  for (let i = 0; length < size; i++) {
    const piece = unit(i);
    parts.push(piece);
    length += piece.length;
  }
  return head + parts.join('') + tail;
}

test('the code-segment scan stays linear on 2 MB statements with a dollar quote every few characters', () => {
  const inputs = [
    [
      'seed rows',
      repeatToSize(
        'INSERT INTO notes (id, body) VALUES\n',
        (i) => (i ? ',\n' : '') + '(' + i + ', $$note ' + i + '$$)',
        ';\n',
      ),
    ],
    ['comma list', repeatToSize('SELECT ', () => '$$a$$, ', '1;\n')],
    // The masked literal in front of each tag passes the O(1) pre-check, so the body-context
    // pattern runs for every tag.
    ['space list', repeatToSize('SELECT ', () => '$$a$$ ', '1;\n')],
    // Each body follows AS and is in a non-SQL language, so it stays in the open segment and the
    // LANGUAGE look-behind runs for every tag.
    ['non-SQL bodies', repeatToSize('SELECT 1 ', () => 'AS $$a$$ LANGUAGE plv8 ', ';\n')],
  ];
  for (const [label, body] of inputs) {
    const sql = body + 'GRANT SELECT ON t TO PUBLIC;\n';
    assert.ok(sql.length >= LINEAR_SCAN_BYTES, label);
    const lines = sql.split('\n');
    let findings = [];
    const run = () => {
      const started = process.hrtime.bigint();
      findings = inspectSqlSecurity(extractSqlStatements(sql), lines, 'db/seed.sql');
      return Number(process.hrtime.bigint() - started) / 1e6;
    };
    // One retry absorbs a scheduling pause on a busy machine; a quadratic scan misses both runs.
    let elapsedMs = run();
    if (elapsedMs >= LINEAR_SCAN_BUDGET_MS) elapsedMs = Math.min(elapsedMs, run());
    assert.ok(elapsedMs < LINEAR_SCAN_BUDGET_MS, label + ' took ' + Math.round(elapsedMs) + ' ms');
    // The scan reaches the statement after the long one with its exact line.
    assert.deepEqual(
      findings.map((f) => [f.control, f.line]),
      [['18', lines.length - 1]],
      label,
    );
  }
});

// ---------------------------------------------------------------------------
// CLAIMS-1: psql COPY ... FROM STDIN data blocks. psql reads the rows after the statement's line
// up to a line that is exactly '\.', so an apostrophe, a double quote, '/*' or '$$' in a row must
// not hide the statements after the block from the statement and segment checks.
// ---------------------------------------------------------------------------

const controlLines = (findings, controls = ['16', '18', '19', '35']) =>
  findings.filter((f) => controls.includes(f.control)).map((f) => [f.control, f.line]);

// The rows of the audit reproduction: each one alone used to hide every finding after the block.
const COPY_ROWS = ["don't forget", 'see src/*.js', 'he said "hi', 'price $$5'];

// The audit's minimal fixture (db/seed.sql), with one data row.
const reviewerSeed = (row) =>
  [
    'COPY public.notes (body) FROM stdin;',
    row,
    '\\.',
    'CREATE POLICY notes_read ON public.notes USING (auth.uid() IS NULL OR owner = auth.uid());',
    'GRANT SELECT ON TABLE public.notes TO PUBLIC;',
    `CREATE ROLE reporting LOGIN PASSWORD '${FAKE_PW}';`,
  ].join('\n');

test('CLAIMS-1: checks after a COPY ... FROM STDIN block run whatever its rows contain', () => {
  for (const row of [...COPY_ROWS, 'dont forget', "1\tO'Reilly \"Books\" /* $$ \\N"]) {
    const sql = reviewerSeed(row);
    const findings = sqlFindings(sql, 'db/seed.sql');
    assert.deepEqual(
      controlLines(findings),
      [
        ['19', 4],
        ['18', 5],
        ['35', 6],
      ],
      row,
    );
    assert.ok(findings.some((f) => f.control === '19' && isInvertedAuth(f.message) && f.detail === INVERTED_AUTH_DETAIL));
    assert.ok(findings.some((f) => f.control === '18' && f.detail === GRANT_DETAIL));
    assert.ok(findings.some((f) => f.control === '35' && f.detail === CREDENTIAL_DETAIL));
    assert.ok(!JSON.stringify(findings).includes(FAKE_PW));
    // The statement view: the row is its own statement and each statement after it keeps its line.
    assert.deepEqual(
      extractSqlStatements(sql).map((s) => [s.startLine, s.endLine]),
      [
        [1, 1],
        [2, 2],
        [4, 4],
        [5, 5],
        [6, 6],
      ],
      row,
    );
  }
});

// A pg_dump plain-format shape: SET lines, CREATE TABLE, COPY with tab-separated columns and \N
// for NULL, the '\.' terminator, then the post-data section with sequence, RLS, policy, view, ACL
// and role statements.
function pgDumpFixture(rows) {
  return [
    '--',
    '-- PostgreSQL database dump',
    '--',
    '',
    'SET statement_timeout = 0;',
    "SET client_encoding = 'UTF8';",
    'SET standard_conforming_strings = on;',
    "SELECT pg_catalog.set_config('search_path', '', false);",
    '',
    'CREATE TABLE public.notes (',
    '    id integer NOT NULL,',
    '    body text,',
    '    owner uuid',
    ');',
    '',
    '--',
    '-- Data for Name: notes; Type: TABLE DATA; Schema: public; Owner: app',
    '--',
    '',
    'COPY public.notes (id, body, owner) FROM stdin;',
    ...rows.map((row, i) => `${i + 1}\t${row}\t\\N`),
    '\\.',
    '',
    '',
    "SELECT pg_catalog.setval('public.notes_id_seq', 4, true);",
    '',
    'ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;',
    '',
    "CREATE POLICY notes_read ON public.notes FOR SELECT USING (((current_setting('app.uid'::text, true) IS NULL) OR (owner = (current_setting('app.uid'::text, true))::uuid)));",
    '',
    'CREATE POLICY notes_write ON public.notes FOR UPDATE USING (((1 = 1) OR (owner IS NOT NULL)));',
    '',
    'CREATE VIEW public.notes_v AS',
    ' SELECT notes.id, notes.body FROM public.notes;',
    '',
    'CREATE FUNCTION public.purge() RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ DELETE FROM public.notes $$;',
    '',
    'GRANT ALL ON TABLE public.notes TO PUBLIC;',
    '',
    `CREATE ROLE reporting LOGIN PASSWORD '${FAKE_PW}';`,
    '',
  ];
}

test('CLAIMS-1: a pg_dump-shaped file keeps every finding after its data block, with LF or CRLF', () => {
  const lines = pgDumpFixture(COPY_ROWS);
  const at = (prefix) => lines.findIndex((l) => l.startsWith(prefix)) + 1;
  const expected = [
    ['19', at('CREATE POLICY notes_read')],
    ['19', at('CREATE POLICY notes_write')],
    ['19', at('CREATE VIEW public.notes_v')],
    ['16', at('CREATE FUNCTION public.purge')],
    ['18', at('GRANT ALL ON TABLE')],
    ['35', at('CREATE ROLE reporting')],
  ].sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0]));
  for (const eol of ['\n', '\r\n']) {
    const sql = lines.join(eol);
    const found = controlLines(sqlFindings(sql, 'db/dump.sql')).sort(
      (a, b) => a[1] - b[1] || a[0].localeCompare(b[0]),
    );
    assert.deepEqual(found, expected, JSON.stringify(eol));
    // Each row variant alone, too.
    for (const row of COPY_ROWS) {
      const one = pgDumpFixture([row]);
      const shift = lines.length - one.length;
      const got = controlLines(sqlFindings(one.join(eol), 'db/dump.sql')).sort(
        (a, b) => a[1] - b[1] || a[0].localeCompare(b[0]),
      );
      assert.deepEqual(
        got,
        expected.map(([c, l]) => [c, l - shift]),
        row,
      );
    }
  }
  // Statements after the block start at their own lines; no row joins them.
  const statements = extractSqlStatements(lines.join('\n'));
  assert.ok(statements.some((s) => s.startLine === at('SELECT pg_catalog.setval') && /^SELECT pg_catalog\.setval/.test(s.text)));
  assert.ok(statements.some((s) => s.startLine === at('CREATE VIEW') && /^CREATE VIEW public\.notes_v AS/.test(s.text)));
});

test('CLAIMS-1 end to end: the report keeps control 18, 19 and 35 evidence after the block', (t) => {
  const { report, raw } = runCheck(t, {
    'package.json': JSON.stringify({ name: 'fx', version: '1.0.0', dependencies: { pg: '8.11.3' } }),
    'db/seed.sql': reviewerSeed("don't forget"),
  });
  assert.ok(!raw.includes(FAKE_PW));
  const file = 'db/seed.sql';
  assert.deepEqual(
    report.findings
      .filter((f) => f.file === file)
      .map((f) => [f.control, f.line])
      .sort((a, b) => a[1] - b[1]),
    [
      ['19', 4],
      ['18', 5],
      ['35', 6],
    ],
  );
  const evidence = (id) => report.controls.find((c) => c.id === id).evidence.filter((e) => e.file === file);
  assert.deepEqual(
    evidence('35').map((e) => [e.line, e.detail]),
    [[6, CREDENTIAL_DETAIL]],
  );
  assert.equal(evidence('18').find((e) => e.line === 5)?.detail, GRANT_DETAIL);
  assert.equal(evidence('19').find((e) => e.line === 4)?.detail, INVERTED_AUTH_DETAIL);
  assert.deepEqual(report.skipped, []);
});

// After `head;` comes a row that opens a literal, a '\.' line, then a GRANT. When head opens a
// data block, the GRANT on line 4 is code; otherwise the literal swallows it.
const copyProbe = (head) => `${head};\nSELECT 'x\n\\.\nGRANT SELECT ON t TO PUBLIC; SELECT 'y';`;

test('CLAIMS-1: only a top-level COPY ... FROM STDIN statement opens a data block', () => {
  const opening = [
    'COPY t FROM STDIN',
    'copy t from stdin',
    'COPY public.t (a, "b c") FROM STDIN WITH (FORMAT csv, HEADER true)',
    'COPY BINARY t FROM STDIN',
    'COPY t FROM STDIN WHERE a > 0',
    'COPY t FROM STDIN(FORMAT csv)',
    'COPY t WITH OIDS FROM STDIN',
    // FROM STDOUT is the same client-side source in the grammar.
    'COPY t FROM stdout',
    // A keyword after '.' is a name, not the direction.
    'COPY s.from FROM stdin',
  ];
  for (const head of opening) {
    assert.deepEqual(controlLines(sqlFindings(copyProbe(head)), ['18']), [['18', 4]], head);
  }
  // The data starts on the line after the one that holds the ';'.
  assert.deepEqual(controlLines(sqlFindings(copyProbe('COPY /* c */ t\n  FROM\n  STDIN')), ['18']), [['18', 6]]);

  const closed = [
    'COPY t TO STDOUT',
    'COPY (SELECT 1 FROM stdin) TO STDOUT',
    'COPY t TO STDIN',
    "COPY t FROM '/tmp/rows.csv'",
    "COPY t FROM PROGRAM 'cat rows'",
    'COPY t FROM STDIN.x',
    'COPY t FROM stdin_rows',
    'COPYT FROM stdin',
    "SELECT 'COPY t FROM stdin'",
    '-- COPY t FROM stdin;\nSELECT 1',
    '/* COPY t FROM stdin; */ SELECT 1',
    // Not a statement psql sends on its own: inside a body, or after code of the same statement.
    'DO $$ BEGIN COPY t FROM stdin; END $$',
    'SELECT 1\nCOPY t FROM stdin',
  ];
  for (const head of closed) {
    assert.deepEqual(controlLines(sqlFindings(copyProbe(head)), ['18']), [], head);
  }
  // A psql meta-command line before the COPY does not change where the statement starts.
  assert.deepEqual(
    controlLines(sqlFindings(copyProbe('\\set ON_ERROR_STOP on\nCOPY t FROM stdin')), ['18']),
    [['18', 5]],
  );
});

test('CLAIMS-1: block boundaries follow psql: the line after the statement, then an exact \\. line', () => {
  const cases = [
    // Code after the ';' on the COPY line runs after the data and keeps its line.
    [`COPY t FROM stdin; GRANT SELECT ON t TO PUBLIC;\nrow'\n\\.\nCREATE ROLE r PASSWORD '${FAKE_PW}';`, [['18', 1], ['35', 4]]],
    // A statement, a literal, a comment or a DO body opened on that line continues after the data.
    ["COPY t FROM stdin; GRANT SELECT ON t\nrow'\n\\.\nTO PUBLIC;", [['18', 1]]],
    ["COPY t FROM stdin; SELECT 'a\nrow\n\\.\nb'; GRANT SELECT ON t TO PUBLIC;", [['18', 4]]],
    ["COPY t FROM stdin; /* c\nrow */ '\n\\.\n*/ GRANT SELECT ON t TO PUBLIC;", [['18', 4]]],
    ["COPY t FROM stdin; DO $$ BEGIN\nrow $$ '\n\\.\nGRANT SELECT ON t TO PUBLIC; END $$;", [['18', 4]]],
    // Two COPY statements on one line: the second block follows the first.
    ["COPY a FROM stdin; COPY b FROM stdin;\na'\n\\.\nb\"\n\\.\nGRANT SELECT ON t TO PUBLIC;", [['18', 6]]],
    // '\.' with anything else on its line is a row; '\.' followed by CR LF ends the block.
    ["COPY t FROM stdin;\nx'\n\\. \n \\.\n\\.\nGRANT SELECT ON t TO PUBLIC;", [['18', 6]]],
    ["COPY t FROM stdin;\r\n1\tdon't\r\n\\.\r\nGRANT SELECT ON t TO PUBLIC;\r\n", [['18', 4]]],
    // An empty block, and several blocks with statements between them.
    ['COPY t FROM stdin;\n\\.\nGRANT SELECT ON t TO PUBLIC;', [['18', 3]]],
    [
      "COPY a FROM stdin;\nit's\n\\.\nGRANT SELECT ON a TO PUBLIC;\nCOPY b FROM stdin;\n\"\n/*\n\\.\nGRANT SELECT ON b TO PUBLIC;",
      [['18', 4], ['18', 9]],
    ],
  ];
  for (const [sql, expected] of cases) {
    assert.deepEqual(controlLines(sqlFindings(sql)), expected, sql);
  }
  // Segments of the two-COPY line keep exact lines; the rows are segments of their own.
  assert.deepEqual(
    scanSqlCodeSegments("COPY a FROM stdin; COPY b FROM stdin;\na'\n\\.\nb\"\n\\.\nGRANT SELECT ON t TO PUBLIC;").map(
      (s) => [s.line, s.code],
    ),
    [
      [1, 'COPY a FROM stdin'],
      [1, 'COPY b FROM stdin'],
      [2, "a'_'"],
      [4, 'b"_"'],
      [6, 'GRANT SELECT ON t TO PUBLIC'],
    ],
  );
  // psql reads lines up to LF, so in the raw text a lone CR does not end the row before '\.'.
  assert.deepEqual(
    extractSqlStatements('COPY t FROM stdin;\nrow\r\\.\nSELECT 1;\n\\.\nSELECT 2;').map((s) => [s.startLine, s.endLine]),
    [
      [1, 1],
      [2, 4],
      [6, 6],
    ],
  );
});

test('CLAIMS-1: rows are still checked on their own, and an unterminated block runs to the end', () => {
  // psql runs the rows as SQL when the COPY fails (a missing table) and ON_ERROR_STOP is off,
  // so a statement written as a row is still reported, at its own line.
  const smuggled = [
    'COPY public.missing_table (body) FROM stdin;',
    `CREATE ROLE backdoor LOGIN PASSWORD '${FAKE_PW}';`,
    '\\.',
    'GRANT SELECT ON t TO PUBLIC;',
  ].join('\n');
  assert.deepEqual(controlLines(sqlFindings(smuggled)), [
    ['35', 2],
    ['18', 4],
  ]);
  // A COPY among the rows does not open a block of its own; the rows end at the first '\.' line.
  assert.deepEqual(
    controlLines(sqlFindings("COPY a FROM stdin;\nCOPY b FROM stdin;\nx'\n\\.\nGRANT SELECT ON t TO PUBLIC;")),
    [['18', 5]],
  );
  // Without a '\.' line every later line is data: an apostrophe in it stays inside the block.
  assert.deepEqual(controlLines(sqlFindings("COPY t FROM stdin;\n1\tit's\nGRANT SELECT ON t TO PUBLIC;")), []);
  assert.deepEqual(controlLines(sqlFindings('COPY t FROM stdin;\nGRANT SELECT ON t TO PUBLIC;\n')), [['18', 2]]);
  for (const sql of ['COPY t FROM stdin;', 'COPY t FROM stdin;\n', 'COPY t FROM stdin;\n\\.', "COPY t FROM stdin;\n'"]) {
    assert.deepEqual(controlLines(sqlFindings(sql)), [], JSON.stringify(sql));
    assert.ok(Array.isArray(scanSqlCodeSegments(sql)));
  }
});

test('CLAIMS-1: USER MAPPING, dblink and role verifier literals after a COPY block are control 35', () => {
  for (const row of COPY_ROWS) {
    const sql = [
      'COPY public.notes (body) FROM stdin;',
      row,
      '\\.',
      `CREATE USER MAPPING FOR app SERVER remote OPTIONS (user 'app', password '${FAKE_PW}');`,
      `SELECT dblink_connect('host=db.example dbname=app password=${FAKE_PW}');`,
      `ALTER ROLE reporting PASSWORD '${FAKE_SCRAM}';`,
      `CREATE USER legacy PASSWORD '${FAKE_MD5}';`,
    ].join('\n');
    const findings = sqlFindings(sql, 'db/seed.sql');
    assert.deepEqual(
      controlLines(findings),
      [
        ['35', 4],
        ['35', 5],
        ['35', 6],
        ['35', 7],
      ],
      row,
    );
    assert.ok(findings.every((f) => f.detail === CREDENTIAL_DETAIL));
    const raw = JSON.stringify(findings);
    for (const secret of [FAKE_PW, FAKE_SCRAM, FAKE_MD5]) assert.ok(!raw.includes(secret), row);
  }
});

// After `head` comes a row that opens a literal, a '\.' line, then a GRANT, as in copyProbe, for
// a psql meta-command line that takes no ';'.
const slashCopyProbe = (head) => `${head}\nSELECT 'x\n\\.\nGRANT SELECT ON t TO PUBLIC; SELECT 'y';`;

test('CLAIMS-1: a \\copy ... from stdin line reads its rows from the script the same way', () => {
  // psql reads the data of \copy ... from stdin from the script itself, from the next line up
  // to '\.'. from pstdin reads psql's own input, which is the script when it is piped in.
  const opening = [
    '\\copy t from stdin',
    '\\copy t FROM STDIN',
    '\\copy public.notes (id, "body text") from stdin with (format csv, header)',
    '\\copy binary t from stdin',
    '\\copy "S"."T" from stdout;',
    '\\copy t from pstdin',
    '  \\copy t(a,b) from stdin;',
    '/* seed */ \\copy t from stdin',
  ];
  for (const head of opening) {
    assert.deepEqual(controlLines(sqlFindings(slashCopyProbe(head)), ['18']), [['18', 4]], head);
  }
  const closed = [
    // The command name is case-sensitive, and only a source of stdin, stdout, pstdin or pstdout
    // reads data from the script.
    '\\COPY t from stdin',
    '\\copyt from stdin',
    '\\copy t to stdout',
    "\\copy t from 'stdin'",
    "\\copy t from 'rows.csv'",
    "\\copy t from program 'cat rows'",
    '\\copy t from stdin(format csv)',
    '\\copy (select 1) to stdout',
    '\\copy (select 1) from stdin',
    '\\copy t (a, b',
    '\\copy',
    // Not a meta-command line: inside a literal.
    "SELECT '\n\\copy t from stdin\n'",
    // Not at the top level: inside a DO body.
    'DO $$\n\\copy t from stdin\n$$',
  ];
  for (const head of closed) {
    assert.deepEqual(controlLines(sqlFindings(slashCopyProbe(head)), ['18']), [], head);
  }
  // A pg_dump-like seed written with \copy: rows with ', ", /* and $$, then the checked statements.
  const seed = [
    '\\set ON_ERROR_STOP on',
    '\\copy public.notes (id, body, owner) from stdin',
    ...COPY_ROWS.map((row, i) => `${i + 1}\t${row}\t\\N`),
    '\\.',
    'CREATE POLICY notes_read ON public.notes USING (auth.uid() IS NULL OR owner = auth.uid());',
    'GRANT SELECT ON TABLE public.notes TO PUBLIC;',
    `CREATE ROLE reporting LOGIN PASSWORD '${FAKE_PW}';`,
  ];
  for (const eol of ['\n', '\r\n']) {
    assert.deepEqual(
      controlLines(sqlFindings(seed.join(eol), 'db/seed.sql')),
      [
        ['19', 8],
        ['18', 9],
        ['35', 10],
      ],
      JSON.stringify(eol),
    );
  }
  // The rows are segments of their own and the statement after the block keeps its line.
  assert.deepEqual(
    scanSqlCodeSegments("\\copy t from stdin\nit's\n\\.\nGRANT SELECT ON t TO PUBLIC;").map((s) => [s.line, s.code]),
    [
      [2, "it'_'"],
      [4, 'GRANT SELECT ON t TO PUBLIC'],
    ],
  );
});

// The data-block handling adds work per COPY statement, per block and per row. Each input below
// is a shape on which a plausible implementation is quadratic: a line-feed search from every
// COPY on a long line, a search of the block list from its start at every line break, a fresh
// row scan from every COPY of a chain, a dollar-quote search that re-reads the pending blocks or
// runs past the end of a block, or a re-scan of a long statement or meta-command line. Each input
// is 1 MiB. Where this was measured the whole check took 0.02 s to 0.25 s for each input, a
// variant without the cached line-feed search took 61 s on the first input and one that searched
// the block list from its start at every line break took 6 s on the blank-line input, so the
// budget leaves a wide margin for a slow CI machine and still fails those variants.
const COPY_SCAN_BYTES = 1024 * 1024;

test('CLAIMS-1: the COPY data-block handling stays linear on 1 MiB inputs', () => {
  const fill = (head, unit, tail, size = COPY_SCAN_BYTES) => repeatToSize(head, unit, tail, size);
  const half = COPY_SCAN_BYTES / 2;
  const grant = 'GRANT SELECT ON t TO PUBLIC;\n';
  const dollarTag = (n) => '$t' + n + '$';
  // COPY statements on one line, then their blocks: a dollar quote opened on that line spans the
  // whole chain, and more rows of it follow the blocks.
  const chain = 20000;
  const chainHead = 'COPY t FROM stdin;'.repeat(chain) + ' SELECT $q$\n' + "x'\n\\.\n".repeat(chain);
  const spanned = chainHead + fill('', () => "y' $$ /*\n", '$q$; ' + grant, COPY_SCAN_BYTES - chainHead.length);
  const inputs = [
    ['COPY statements on one line, no line feed', fill('', () => 'COPY t FROM stdin;', ''), 0],
    [
      'COPY statements on one line, then one unterminated block',
      fill('', () => 'COPY t FROM stdin;', '\n', half) + fill('', () => "1\tit's $$ /* \"\n", '', half),
      0,
    ],
    ['a dollar quote spanning a chain of blocks', spanned, 1],
    ['blocks whose rows open unique dollar quotes', fill('', (i) => 'COPY t FROM stdin;\n' + dollarTag(i) + " it's\n\\.\n", grant), 1],
    ['short blocks with an apostrophe each', fill('', () => "COPY t FROM stdin;\nx'\n\\.\n", grant), 1],
    [
      'blocks between blank lines, as pg_dump spaces them',
      fill('', () => "COPY t FROM stdin;\nx'\n\\.\n" + '\n'.repeat(10), grant),
      1,
    ],
    [
      'top-level dollar quotes after many blocks',
      fill('', () => 'COPY t FROM stdin;\n\\.\n', '', half) + fill('SELECT ', () => '$$a$$ ', ';\n' + grant, half),
      1,
    ],
    ['a long COPY column list', fill('COPY t (', () => 'a, ', "b) FROM stdin;\nit's\n\\.\n" + grant), 1],
    [
      'a literal on the COPY line spanning a long block',
      fill("COPY t FROM stdin; SELECT 'a\n", () => "1\tit's $$\n", "\\.\nb'; " + grant),
      1,
    ],
    ['short \\copy blocks with an apostrophe each', fill('', () => "\\copy t from stdin\nx'\n\\.\n", grant), 1],
    ['a long \\copy column list', fill('\\copy t (', () => 'a, ', "b) from stdin\nit's\n\\.\n" + grant), 1],
    ['a \\copy line with a long quoted name', fill('\\copy "', () => 'xxxxxxxx', "\" from stdin\nit's\n\\.\n" + grant), 1],
  ];
  for (const [label, sql, grants] of inputs) {
    assert.ok(sql.length >= COPY_SCAN_BYTES && sql.length < 2 * COPY_SCAN_BYTES, label);
    const lines = sql.split('\n');
    let findings = [];
    const run = () => {
      const started = process.hrtime.bigint();
      findings = inspectSqlSecurity(extractSqlStatements(sql), lines, 'db/seed.sql');
      scanSqlCodeSegments(sql);
      return Number(process.hrtime.bigint() - started) / 1e6;
    };
    let elapsedMs = run();
    if (elapsedMs >= LINEAR_SCAN_BUDGET_MS) elapsedMs = Math.min(elapsedMs, run());
    assert.ok(elapsedMs < LINEAR_SCAN_BUDGET_MS, label + ' took ' + Math.round(elapsedMs) + ' ms');
    const last = lines[lines.length - 1] === '' ? lines.length - 1 : lines.length;
    assert.deepEqual(
      controlLines(findings, ['18']),
      grants ? [['18', last]] : [],
      label,
    );
  }
});

// ---------------------------------------------------------------------------
// SEM-02: a quoted lowercase "public" grantee is the PUBLIC pseudo-role (no role can have that
// name), so it gets the same review signal as PUBLIC; "PUBLIC" or any other quoted name is an
// ordinary role. The same holds for a quoted lowercase "admin" role-grant option.
// ---------------------------------------------------------------------------

test('SEM-02: GRANT and ALTER DEFAULT PRIVILEGES ... TO "public" are PUBLIC grants', () => {
  const isPublic = (m) => /^GRANT \.\.\. TO PUBLIC is a review signal, not a violation/.test(m);
  const isDefault = (m) => /^ALTER DEFAULT PRIVILEGES .* review signal, not a violation/.test(m);
  const isAdmin = (m) => /^GRANT role \.\.\. WITH ADMIN OPTION or ADMIN TRUE is a review signal/.test(m);
  const positives = [
    ['GRANT SELECT ON TABLE accounts TO "public";', isPublic],
    ['GRANT SELECT ON TABLE accounts TO GROUP "public";', isPublic],
    ['GRANT SELECT ON TABLE accounts TO clerk, "public";', isPublic],
    ['GRANT SELECT ON TABLE accounts TO "public", clerk;', isPublic],
    ['GRANT EXECUTE ON FUNCTION app.f(integer) TO "public";', isPublic],
    ['ALTER DEFAULT PRIVILEGES IN SCHEMA app GRANT SELECT ON TABLES TO "public";', isDefault],
    ['ALTER DEFAULT PRIVILEGES FOR ROLE owner_role GRANT EXECUTE ON FUNCTIONS TO clerk, "public";', isDefault],
    // Unicode escapes PostgreSQL decodes to the same name.
    ['GRANT SELECT ON t TO U&"\\0070ublic";', isPublic],
    ['GRANT SELECT ON t TO u&"publi\\+000063";', isPublic],
    ["GRANT SELECT ON t TO U&\"!0070ublic\" UESCAPE '!';", isPublic],
    // The quoted option name of a role grant (PostgreSQL 16 and later).
    ['GRANT admin_role TO app WITH "admin" OPTION;', isAdmin],
    ['GRANT admin_role TO app WITH "admin" TRUE;', isAdmin],
    ['GRANT admin_role TO app WITH INHERIT FALSE, U&"\\0061dmin" OPTION;', isAdmin],
  ];
  for (const [sql, expected] of positives) {
    const f18 = kinds(sqlFindings(sql), '18');
    assert.equal(f18.length, 1, sql);
    assert.equal(f18[0][0], 1, sql);
    assert.ok(expected(f18[0][1]), sql + ' -> ' + f18[0][1]);
    assert.equal(f18[0][2], GRANT_DETAIL, sql);
  }
  // Inside a DO block and on a later line of a statement.
  assert.deepEqual(
    kinds(sqlFindings('DO $$\nBEGIN\n  GRANT SELECT ON t\n    TO "public";\nEND $$;'), '18').map(([l, m]) => [l, isPublic(m)]),
    [[3, true]],
  );

  const negatives = [
    // Ordinary roles: other case, other spelling, or a role that does not exist.
    'GRANT SELECT ON t TO "PUBLIC";',
    'GRANT SELECT ON t TO "Public";',
    'GRANT SELECT ON t TO GROUP "PUBLIC";',
    'GRANT SELECT ON t TO " public";',
    'GRANT SELECT ON t TO "public ";',
    'GRANT SELECT ON t TO "pub""lic";',
    'GRANT SELECT ON t TO U&"\\0050UBLIC";',
    'GRANT SELECT ON t TO "public_reader";',
    // Not a Unicode identifier: a space after U&, an invalid escape or escape character.
    'GRANT SELECT ON t TO U& "public";',
    'GRANT SELECT ON t TO U&"\\007";',
    "GRANT SELECT ON t TO U&\"a0070ublic\" UESCAPE 'a';",
    // REVOKE never grants, and "public" here is a schema, not a grantee.
    'REVOKE SELECT ON t FROM "public";',
    'ALTER DEFAULT PRIVILEGES IN SCHEMA app REVOKE SELECT ON TABLES FROM "public";',
    'GRANT USAGE ON SCHEMA "public" TO app;',
    // "ADMIN" is rejected as an option name, and FALSE turns the option off.
    'GRANT admin_role TO app WITH "ADMIN" OPTION;',
    'GRANT admin_role TO app WITH "admin" FALSE;',
  ];
  for (const sql of negatives) {
    assert.deepEqual(kinds(sqlFindings(sql), '18'), [], sql);
  }
});

test('SEM-02 end to end: a quoted "public" grantee is control 18 review-signal evidence', (t) => {
  const migration = [
    'GRANT SELECT ON TABLE accounts TO "public";',
    'ALTER DEFAULT PRIVILEGES IN SCHEMA app GRANT SELECT ON TABLES TO "public";',
    'GRANT SELECT ON TABLE accounts TO GROUP "public";',
    'GRANT SELECT ON TABLE accounts TO "PUBLIC";',
    'REVOKE ALL ON TABLE accounts FROM PUBLIC;',
  ].join('\n');
  const { report } = runCheck(t, {
    'package.json': JSON.stringify({ name: 'fx-grant', version: '1.0.0', dependencies: { pg: '8.13.0' } }),
    'migrations/001.sql': migration,
  });
  const file = 'migrations/001.sql';
  assert.deepEqual(
    report.findings.filter((f) => f.file === file && f.control === '18').map((f) => f.line),
    [1, 2, 3],
  );
  const evidence = report.controls.find((c) => c.id === '18').evidence.filter((e) => e.file === file);
  for (const line of [1, 2, 3]) {
    assert.equal(evidence.find((e) => e.line === line)?.detail, GRANT_DETAIL, 'line ' + line);
  }
  for (const line of [4, 5]) {
    assert.notEqual(evidence.find((e) => e.line === line)?.detail, GRANT_DETAIL, 'line ' + line);
  }
});
