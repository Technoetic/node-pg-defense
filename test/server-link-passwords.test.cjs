'use strict';

// Control 35 in the connections between PostgreSQL servers: a password written into the connection string
// of a subscription, a standby or dblink. Every string that has to be reported stands next to one that
// looks alike and holds no password.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { extractSqlStatements, inspectSqlSecurity } = require('../lib/sql-scan.cjs');
const { inspectConfigSecurity } = require('../lib/config-scan.cjs');
const { allowsPlaintext, passwordsIn, readConninfo } = require('../lib/conninfo.cjs');

const CLI = path.join(__dirname, '..', 'scripts', 'pg-defense.cjs');
const FAKE = 'Zq9canary';
const SUBSCRIPTION = /^Literal password in the connection string of a CREATE or ALTER SUBSCRIPTION;/;
const ALTER_SYSTEM = /^Literal password in an ALTER SYSTEM SET primary_conninfo;/;
const DBLINK = /^Literal password in a dblink connection string;/;
const STANDBY = /^primary_conninfo stores a literal password;/;

const scan = (text) => inspectSqlSecurity(extractSqlStatements(text), text.split('\n'), 'db/001.sql');
const lines = (findings, message) => findings.filter((f) => f.control === '35' && message.test(f.message)).map((f) => f.line);
const sql = (text, message) => lines(scan(text), message);
const conf = (text, file = 'postgresql.conf') => lines(inspectConfigSecurity(text, file), STANDBY);
const subscription = (conninfo) => `CREATE SUBSCRIPTION s CONNECTION '${conninfo}' PUBLICATION p;`;

test('the passwords are read from both forms of a connection string', () => {
  for (const [text, ...expected] of [
    ['host=db1 password=pw1', 'pw1'],
    ["host = db1 password = 'p w\\'1'", "p w'1"],
    ['host=db1'],
    ['host=db1 password='],
    ["host=db1 application_name='x password=no'"],
    ['host=db1 sslpassword=no passfile=/run/pgpass'],
    ['postgresql://repl:pw1@db1/app', 'pw1'],
    ['postgres://repl:p%40w:1@db1:5432/app?sslmode=verify-full', 'p@w:1'],
    ['postgresql://db1/app?user=repl&password=p%26w', 'p&w'],
    ['postgresql://repl@db1/app'],
    ['postgresql://repl:@db1/app'],
    ['postgresql://db1:5432/app'],
    // libpq takes what stands before the first '/' as the host here.
    ['postgresql://db1:5432/a@b'],
    // libpq uses the last one, but both are written down.
    ['host=db1 password=old password=new', 'old', 'new'],
    // No character of a template ends the user or the password.
    ['postgresql://${USER:-repl}@db1/app'],
    ['postgresql://${USER:-repl}:pw1@db1/app', 'pw1'],
    ['postgresql://<%= @user %>:pw1@db1/app', 'pw1'],
    ['postgresql://repl:<%= @pw %>@db1/app', '<%= @pw %>'],
    ['postgresql://{{ a/b }}:{{ c@d }}@db1/app', '{{ c@d }}'],
    // A template block that touches a value is not part of it.
    ['{% if p %}password={{ p }}{% endif %} host=db1', '{{ p }}'],
    ['{% if show %}password=xxxxxx{% else %}password={{ p }}{% endif %}{% if m %}sslmode=require{% endif %}', 'xxxxxx', '{{ p }}'],
    ['password={% if p %}{{ p }}{% else %}pw1{% endif %} host=db1', '{{ p }}', 'pw1'],
    ['{% if a %}host=x password=pw1 {% else %}host=y password={{ p }}{% endif %}', 'pw1', '{{ p }}'],
  ]) {
    assert.deepEqual(passwordsIn(text), expected, text);
  }
});

test('a password in a subscription, in ALTER SYSTEM or in dblink is reported at the line of the string', () => {
  for (const [text, message, expected] of [
    [subscription(`host=pub user=repl password=${FAKE}`), SUBSCRIPTION, [1]],
    [`CREATE SUBSCRIPTION s\n  CONNECTION 'host=pub\n    password=${FAKE}'\n  PUBLICATION p;`, SUBSCRIPTION, [2]],
    [`alter subscription s connection 'host=pub password=''${FAKE} x''';`, SUBSCRIPTION, [1]],
    [subscription(`postgresql://repl:${FAKE}@pub/app`), SUBSCRIPTION, [1]],
    // A password is a secret on the same machine too, and TLS does not make it less of one.
    [subscription(`host=localhost password=${FAKE}`), SUBSCRIPTION, [1]],
    [subscription(`host=pub password=${FAKE} sslmode=verify-full`), SUBSCRIPTION, [1]],
    // Strings with a line break between them are one string.
    [`CREATE SUBSCRIPTION s CONNECTION 'host=pub '\n  'password=${FAKE}' PUBLICATION p;`, SUBSCRIPTION, [1]],
    [`DO $$ BEGIN CREATE SUBSCRIPTION s CONNECTION 'password=${FAKE}' PUBLICATION p; END $$;`, SUBSCRIPTION, [1]],
    [`ALTER SYSTEM SET primary_conninfo = 'host=db1 password=${FAKE}';`, ALTER_SYSTEM, [1]],
    [`\nALTER SYSTEM SET primary_conninfo TO 'postgres://repl:${FAKE}@db1';`, ALTER_SYSTEM, [2]],
    [`SELECT dblink_connect('c1', 'postgresql://app:${FAKE}@db2/app');`, DBLINK, [1]],
    [`SELECT * FROM dblink('postgresql://app:${FAKE}@db2/app', 'SELECT 1') AS r(x int);`, DBLINK, [1]],
    [`SELECT dblink_connect('host=db2 '\n  'password=${FAKE}');`, DBLINK, [1]],
    [`SELECT dblink_connect('host=db2 password=${FAKE}');`, DBLINK, [1]],
    // A literal next to a template or to a later password.
    [`SELECT dblink_connect('host=db2 password=${FAKE} password=\${PW}');`, DBLINK, [1]],
    [subscription(`host=pub password={% if p %}{{ p }}{% else %}${FAKE}{% endif %}`), SUBSCRIPTION, [1]],
  ]) {
    assert.deepEqual(sql(text, message), expected, text);
    assert.equal(scan(text).filter((f) => f.control === '35').length, 1, text);
  }
});

test('placeholders, templates, comments and other text are not reported', () => {
  for (const conninfo of [
    'host=pub user=repl',
    'host=pub user=repl passfile=/run/secrets/pgpass',
    'host=pub password=',
    'host=pub password=${REPL_PASSWORD}',
    'host=pub password=$REPL_PASSWORD',
    'host=pub password=<password>',
    'host=pub password=********',
    'host=pub password=xxxxxx',
    'host=pub password=%s',
    'host=pub password=%(pw)s',
    'host=pub password={{ repl_password }}',
    "host=pub password=''{{ repl_password }}''",
    'host=pub password=<%= @password %>',
    '{% if show %}password=xxxxxx{% else %}password={{ data.password }}{% endif %}',
    'postgresql://repl@pub/app',
    'postgresql://repl:${REPL_PASSWORD}@pub/app',
    'postgresql://repl:<password>@pub/app',
    'postgresql://repl:{{ pw }}@pub/app',
    'postgresql://repl:<%= @pw %>@pub/app',
    'postgresql://repl:${PW:-a@b}@pub/app',
  ]) {
    assert.deepEqual(scan(subscription(conninfo)).filter((f) => f.control === '35'), [], conninfo);
  }
  for (const text of [
    `-- ${subscription(`password=${FAKE}`)}`,
    `/* ALTER SYSTEM SET primary_conninfo = 'password=${FAKE}'; */ SELECT 1;`,
    `INSERT INTO notes VALUES ('CREATE SUBSCRIPTION s CONNECTION ''password=${FAKE}''');`,
    `COMMENT ON SUBSCRIPTION s IS 'password=${FAKE}';`,
    "CREATE SUBSCRIPTION s CONNECTION :'conninfo' PUBLICATION p;",
    "ALTER SYSTEM SET primary_conninfo = '';",
    // The first argument names a connection, the second is SQL.
    `SELECT dblink('c1', 'SELECT ''postgresql://app:${FAKE}@db2/app''');`,
  ]) {
    assert.deepEqual(scan(text).filter((f) => f.control === '35'), [], text);
  }
});

test('every primary_conninfo of a server file that is not a comment is read', () => {
  assert.deepEqual(conf(`wal_level = replica\nprimary_conninfo = 'host=db1 user=repl password=${FAKE}'`), [2]);
  // The form that pg_basebackup -R writes.
  assert.deepEqual(conf(`primary_conninfo = 'user=repl password=''${FAKE}'' host=db1 sslmode=verify-full'`, 'postgresql.auto.conf'), [1]);
  assert.deepEqual(conf(`primary_conninfo = 'postgresql://repl:${FAKE}@db1'`), [1]);
  assert.deepEqual(conf(`primary_conninfo = 'password=${FAKE}'\nprimary_conninfo = 'host=db1 passfile=/run/pgpass'`), [1]);
  assert.deepEqual(conf(`#primary_conninfo = 'password=${FAKE}'\nprimary_conninfo = ''`), []);
  for (const value of ['${PW}', '$PW', '%PW%', '<pw>', '{{ pw }}', '****']) {
    assert.deepEqual(conf(`primary_conninfo = 'host=db1 password=${value}'`), [], value);
  }
});

test('a template in the address does not hide the host from control 36', () => {
  assert.equal(allowsPlaintext(readConninfo('postgresql://repl:<%= @pw %>@localhost/app?sslmode=disable')), false);
  assert.equal(allowsPlaintext(readConninfo('postgresql://repl:<%= @pw %>@db1/app?sslmode=disable')), true);
});

test('no form of the report repeats the password', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-link-password-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const write = (name, text) => fs.writeFileSync(path.join(dir, name), text);
  write('package.json', '{"name":"a","version":"1.0.0","dependencies":{"pg":"8.23.1"}}');
  write('db.js', "const { Pool } = require('pg');\nmodule.exports = new Pool();\n");
  write('postgresql.conf', `primary_conninfo = 'host=db1 password=${FAKE} sslmode=disable'\n`);
  write('postgresql.auto.conf', `primary_conninfo = 'postgresql://repl:${FAKE}@db1/app'\n`);
  write('links.sql', [
    subscription(`host=pub password=${FAKE} sslmode=disable`),
    `ALTER SUBSCRIPTION s CONNECTION 'postgresql://repl:${FAKE}@pub/app';`,
    `ALTER SYSTEM SET primary_conninfo = 'password=${FAKE}';`,
    `SELECT dblink_connect('postgresql://app:${FAKE}@db2/app');`,
  ].join('\n'));
  const run = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', maxBuffer: 1 << 26, windowsHide: true });
  const check = (...flags) => run('check', '--project', dir, ...flags);
  const json = check('--json');
  assert.equal(JSON.parse(json.stdout).findings.filter((f) => f.control === '35').length, 6);
  const before = path.join(dir, 'before.json');
  const after = path.join(dir, 'after.json');
  fs.writeFileSync(after, json.stdout);
  fs.writeFileSync(before, JSON.stringify({ ...JSON.parse(json.stdout), findings: [] }));
  const outputs = [json, check(), check('--all'), check('--all', '--pqc'), check('--sarif'), check('--sarif', '--all')];
  outputs.push(run('diff', '--before', before, '--after', after, '--all'), run('diff', '--before', before, '--after', after, '--json'));
  for (const [i, p] of outputs.entries()) {
    assert.equal(p.status, 0, `output ${i}: ${p.stderr}`);
    assert.match(p.stdout, /links\.sql/, `output ${i}`);
    assert.doesNotMatch(p.stdout + p.stderr, /canary/i, `output ${i}`);
  }
});

test('the time to read a password grows with the length of the string', () => {
  // At this length a reader that searches again at every opener takes seconds.
  const n = 500000;
  for (const [name, text] of [
    ['URI user', 'postgres://' + '${'.repeat(n) + '@h'],
    ['URI password', 'postgres://u:' + '{%'.repeat(n) + '@h'],
    ['template blocks', 'password=' + '{%%}'.repeat(n)],
    ['open template blocks', "password='" + '{% a '.repeat(n) + "'"],
    ['passwords', 'password=x '.repeat(n)],
  ]) {
    let best = Infinity;
    for (let i = 0; i < 3; i++) {
      const start = process.hrtime.bigint();
      passwordsIn(text);
      best = Math.min(best, Number(process.hrtime.bigint() - start) / 1e6);
    }
    assert.ok(best < 1500, `${name} took ${best} ms`);
  }
});
