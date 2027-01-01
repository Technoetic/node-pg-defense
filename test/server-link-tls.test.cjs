'use strict';

// Control 36 beyond the connection of the app: connections between PostgreSQL servers that can go on
// without TLS, and settings that write the keys of TLS connections to a file. Every setting that has to
// be reported stands next to one that looks alike and is right.

const test = require('node:test');
const assert = require('node:assert/strict');
const { extractSqlStatements, inspectSqlSecurity } = require('../lib/sql-scan.cjs');
const { inspectConfigSecurity } = require('../lib/config-scan.cjs');
const { allowsPlaintext, readConninfo } = require('../lib/conninfo.cjs');

const SERVER_LINK = /^Connection to another PostgreSQL server /;
const STANDBY = /^primary_conninfo sets sslmode /;
const KEYLOG_FLAG = /^--tls-keylog makes Node\.js write /;
const KEYLOG_ENV = /^Container configuration sets SSLKEYLOGFILE\./;

const lines = (findings, message) => findings.filter((f) => f.control === '36' && message.test(f.message)).map((f) => f.line);
const sql = (text) => lines(inspectSqlSecurity(extractSqlStatements(text), text.split('\n'), 'db/001.sql'), SERVER_LINK);
const conf = (text, file = 'postgresql.conf') => lines(inspectConfigSecurity(text, file), STANDBY);
const plaintext = (text) => allowsPlaintext(readConninfo(text));

test('a connection string to another machine is reported when its sslmode does not enforce TLS', () => {
  for (const [text, expected] of [
    ['host=db1 sslmode=disable', true],
    ['host=db1 sslmode=allow', true],
    ["host = 'db1' sslmode = 'prefer'", true],
    ['host=db1 sslmode=verify-full sslmode=disable', true],
    ['host=db1 sslmode=disable sslmode=verify-full', false],
    ['host=db1 sslmode=require', false],
    ['host=db1 sslmode=verify-ca', false],
    // libpq uses prefer here, but the file does not say what PGSSLMODE is.
    ['host=db1', false],
    // libpq refuses these modes: it compares them with case.
    ['host=db1 sslmode=DISABLE', false],
    ['host=db1 sslmode=', false],
    // The text is part of another value.
    [String.raw`host=db1 application_name='x sslmode=disable' sslmode=require`, false],
    [String.raw`host=db1 application_name=a\ sslmode=disable sslmode=require`, false],
    [String.raw`host=db1 options='it\'s' sslmode=disable`, true],
    // Nothing leaves the machine.
    ['dbname=app sslmode=disable', false],
    ['host=localhost sslmode=disable', false],
    ['host=127.0.0.1 sslmode=prefer', false],
    ['host=::1 sslmode=prefer', false],
    ['host=/var/run/postgresql sslmode=disable', false],
    ['host=@socket sslmode=disable', false],
    ['host=localhost,db2 sslmode=prefer', true],
    ['host=localhost hostaddr=10.0.0.4 sslmode=prefer', true],
    ['host=127.0.0.1.example.com sslmode=prefer', true],
    // libpq ends the connection when there is no encryption.
    ['host=db1 sslmode=prefer channel_binding=require', false],
    ['host=db1 sslmode=prefer channel_binding=prefer', true],
    ['host=db1 sslmode=disable gssencmode=require', false],
    ['host=db1 sslmode=prefer sslnegotiation=direct', false],
    ['host=db1 sslmode=prefer sslrootcert=system', false],
    // Templates, and a placeholder that looks like the name of a socket.
    ['host={{ primary | default("x") }} user={{ u }} sslmode=prefer', true],
    ['{% if tls %}sslmode=verify-full{% endif %} host=<%= @primary %>', false],
    ['host=@@HOST@@ sslmode=disable', true],
    // URIs.
    ['postgresql://repl@db1:5432/app?sslmode=disable', true],
    ['postgres://repl:p%40ss@db1/app?application_name=a&sslmode=prefer', true],
    ['postgresql://repl@db1/app?sslmode=verify-full', false],
    ['postgresql://repl@db1/app?ssl=true', false],
    ['postgresql://db1/app', false],
    ['postgresql://localhost,127.0.0.1:5433/app?sslmode=disable', false],
    ['postgresql://[::1]:5432/app?sslmode=disable', false],
    ['postgresql://[2001:db8::1]:5432/app?sslmode=disable', true],
    ['postgresql://%2Fvar%2Frun%2Fpostgresql/app?sslmode=disable', false],
    ['postgresql:///app?host=db1&sslmode=disable', true],
    ['postgresql:///app?sslmode=disable', false],
    ['postgresql://db1/app?sslmode=%zz', false],
    ['postgres://u:p?w@db1/app?sslmode=disable', true],
    ['postgres://u:p@localhost/app?sslmode=disable&application_name=a@b', false],
    ['word host=db1 sslmode=disable', true],
    // An entry without an address falls back to its host; a service names the host in another file.
    ['host=localhost,db2 hostaddr=127.0.0.1, sslmode=disable', true],
    ['host=db1,db2 hostaddr=127.0.0.1,127.0.0.1 sslmode=disable', false],
    ['service=prod sslmode=disable', true],
    ['host=db1 sslmode=prefer sslcertmode=require', false],
    ['', false],
    ['c1', false],
  ]) {
    assert.equal(plaintext(text), expected, text);
  }
});

test('subscriptions, foreign servers and dblink are read at the line of the setting', () => {
  assert.deepEqual(sql("CREATE SUBSCRIPTION s\n  CONNECTION 'host=pub dbname=app sslmode=disable'\n  PUBLICATION p;"), [2]);
  assert.deepEqual(sql("ALTER SUBSCRIPTION s CONNECTION 'host=pub sslmode=prefer';"), [1]);
  assert.deepEqual(sql("create server f foreign data wrapper postgres_fdw\noptions (host 'db2', dbname 'app',\n  sslmode 'disable');"), [3]);
  assert.deepEqual(sql("CREATE SERVER f FOREIGN DATA WRAPPER postgres_fdw OPTIONS (\"host\" 'db2', \"sslmode\" 'allow');"), [1]);
  // The host of the server stands in another statement.
  assert.deepEqual(sql("ALTER SERVER f OPTIONS (SET sslmode 'prefer');"), [1]);
  assert.deepEqual(sql("ALTER SERVER f OPTIONS (ADD sslmode 'disable');"), [1]);
  assert.deepEqual(sql("SELECT dblink_connect('c1', 'host=db2 sslmode=disable');"), [1]);
  assert.deepEqual(sql("SELECT * FROM dblink('host=db2 sslmode=prefer', 'SELECT 1') AS r(x int);"), [1]);
  assert.deepEqual(sql("DO $$ BEGIN PERFORM dblink_connect('host=db2 sslmode=disable'); END $$;"), [1]);

  assert.deepEqual(sql("CREATE SERVER f FOREIGN DATA WRAPPER postgres_fdw OPTIONS (HOST 'db2', SSLMODE 'disable');"), [1]);
  assert.deepEqual(sql("ALTER SYSTEM SET primary_conninfo = 'host=db1 sslmode=disable';\nALTER SYSTEM SET primary_conninfo TO 'host=db1 sslmode=prefer';"), [1, 2]);
  // Strings with a line break between them are one string.
  assert.deepEqual(sql("CREATE SUBSCRIPTION s CONNECTION 'host=db1 '\n  'sslmode=disable' PUBLICATION p;"), [1]);
  assert.deepEqual(sql("SELECT dblink_connect('host=db1 '\n'sslmode=disable');"), [1]);
  assert.deepEqual(sql("CREATE SUBSCRIPTION s CONNECTION 'host=db1 sslmode=disable '\n'sslmode=verify-full' PUBLICATION p;"), []);
  // A foreign server that the file changes later.
  const server = (options) => `CREATE SERVER IF NOT EXISTS f FOREIGN DATA WRAPPER postgres_fdw OPTIONS (${options});\n`;
  assert.deepEqual(sql(`${server("host 'localhost'")}ALTER SERVER f OPTIONS (ADD sslmode 'disable');`), []);
  assert.deepEqual(sql(`${server("host 'localhost'")}ALTER SERVER g OPTIONS (ADD sslmode 'disable');`), [2]);
  assert.deepEqual(sql(`${server("sslmode 'disable'")}ALTER SERVER f OPTIONS (ADD host 'db2');`), [2]);
  assert.deepEqual(sql(`${server("host 'db1', sslmode 'disable'")}ALTER SERVER f OPTIONS (SET host 'db2');`), [1]);
  assert.deepEqual(sql(`${server("sslmode 'disable'")}ALTER SERVER f OPTIONS (DROP sslmode, ADD host 'db2');`), []);

  for (const text of [
    "CREATE SUBSCRIPTION s CONNECTION 'host=pub sslmode=verify-full sslrootcert=ca.pem' PUBLICATION p;",
    "CREATE SUBSCRIPTION s CONNECTION 'host=pub dbname=app' PUBLICATION p;",
    "-- CREATE SUBSCRIPTION s CONNECTION 'host=pub sslmode=disable' PUBLICATION p;",
    "/* ALTER SERVER f OPTIONS (SET sslmode 'disable'); */ SELECT 1;",
    "INSERT INTO notes VALUES ('CREATE SUBSCRIPTION s CONNECTION ''host=pub sslmode=disable''');",
    "ALTER SUBSCRIPTION s DISABLE; SELECT connection 'host=pub sslmode=disable';",
    "CREATE SERVER f FOREIGN DATA WRAPPER postgres_fdw OPTIONS (host 'db2', sslmode 'require');",
    "CREATE SERVER f FOREIGN DATA WRAPPER postgres_fdw OPTIONS (dbname 'app', sslmode 'disable');",
    "CREATE SERVER f FOREIGN DATA WRAPPER postgres_fdw OPTIONS (host 'localhost', sslmode 'disable');",
    'ALTER SERVER f OPTIONS (DROP sslmode);',
    "ALTER SERVER f OPTIONS (SET host 'disable');",
    "CREATE SERVER f FOREIGN DATA WRAPPER file_fdw; SELECT options ('x', 'sslmode');",
    "SELECT dblink('c1', 'SELECT ''host=db2 sslmode=disable''');",
  ]) {
    assert.deepEqual(sql(text), [], text);
  }
});

test('the last primary_conninfo of a server file decides', () => {
  assert.deepEqual(conf("wal_level = replica\nprimary_conninfo = 'host=primary user=repl sslmode=prefer'"), [2]);
  // The form that pg_basebackup -R writes.
  assert.deepEqual(conf("primary_conninfo = 'user=repl channel_binding=prefer host=''primary'' sslmode=prefer sslcertmode=allow gssencmode=prefer'", 'postgresql.auto.conf'), [1]);
  assert.deepEqual(conf("primary_conninfo = 'host=primary sslmode=disable'\nprimary_conninfo = 'host=primary sslmode=verify-full'"), []);
  assert.deepEqual(conf("#primary_conninfo = 'host=primary sslmode=disable'\nprimary_conninfo = ''"), []);
  assert.deepEqual(conf("primary_conninfo = 'host=primary user=repl'"), []);
});

test('--tls-keylog is reported where the app is started, not in a script for debugging', () => {
  const flag = (text, file) => lines(inspectConfigSecurity(text, file), KEYLOG_FLAG);
  assert.deepEqual(flag('FROM node:24\nCMD ["node", "--tls-keylog=/tmp/k.log", "server.js"]', 'Dockerfile'), [2]);
  assert.deepEqual(flag('services:\n  app:\n    environment:\n      NODE_OPTIONS: --tls-keylog=/tmp/k.log', 'compose.yml'), [4]);
  assert.deepEqual(flag('FROM node:24\n# node --tls-keylog=/tmp/k.log\nCMD ["node", "server.js"]', 'Dockerfile'), []);
  const script = (name, command) => flag(JSON.stringify({ scripts: { [name]: command } }, null, 2), 'package.json');
  assert.deepEqual(script('start', 'node --tls-keylog=/var/log/k.log server.js'), [3]);
  assert.deepEqual(script('devices', 'node --tls-keylog=/var/log/k.log server.js'), [3]);
  for (const name of ['dev', 'start:debug', 'startDebug', 'develop', 'pretest', 'start:tests', 'trace', 'start-with-tls-keylog']) {
    assert.deepEqual(script(name, 'node --tls-keylog=k.log server.js'), [], name);
  }
  assert.deepEqual(script('start', 'node --tls_keylog k.log server.js'), [3]);
  assert.deepEqual(script('start', 'node --tls-keylog-viewer server.js'), []);
  assert.deepEqual(flag('      NODE_OPTIONS: ""  # set --tls-keylog=/tmp/k to debug', 'compose.yml'), []);
  assert.deepEqual(script('start', 'node --tls-min-v1.3 server.js'), []);
  assert.deepEqual(flag('{"config": {"start": "node --tls-keylog=k.log server.js"}, "scripts": {}}', 'package.json'), []);
});

test('SSLKEYLOGFILE is reported in a container when it has a value', () => {
  const env = (text, file) => lines(inspectConfigSecurity(text, file), KEYLOG_ENV);
  assert.deepEqual(env('FROM node:24\nENV SSLKEYLOGFILE=/tmp/keys.log', 'Dockerfile'), [2]);
  assert.deepEqual(env('ENV NODE_ENV=production SSLKEYLOGFILE=/tmp/keys.log', 'Dockerfile'), [1]);
  assert.deepEqual(env('ENV SSLKEYLOGFILE /tmp/keys.log', 'Dockerfile'), [1]);
  assert.deepEqual(env('    environment:\n      SSLKEYLOGFILE: /tmp/keys.log', 'compose.yml'), [2]);
  assert.deepEqual(env('    environment:\n      - "SSLKEYLOGFILE=${KEYS:-/tmp/keys.log}"', 'compose.yml'), [2]);
  for (const line of ['SSLKEYLOGFILE: ${DIR}/keys.log', 'SSLKEYLOGFILE: ${DIR:-/tmp}/keys.log', '- SSLKEYLOGFILE=$PWD/keys.log']) {
    assert.deepEqual(env(line, 'compose.yml'), [1], line);
  }
  assert.deepEqual(env('ENV SSLKEYLOGFILE=$HOME/keys.log', 'Dockerfile'), [1]);
  for (const line of [
    '      SSLKEYLOGFILE: /dev/null',
    '      SSLKEYLOGFILE: $KEYS',
    '      SSLKEYLOGFILE: "${A:-${B}}"',
    '      SSLKEYLOGFILE: ""',
    '      - SSLKEYLOGFILE=',
    '      - SSLKEYLOGFILE',
    '      - SSLKEYLOGFILE=${SSLKEYLOGFILE}',
    '      SSLKEYLOGFILE: "${KEYS:+/tmp/keys.log}"',
    '      # SSLKEYLOGFILE: /tmp/keys.log',
    '      MITMPROXY_SSLKEYLOGFILE: /tmp/keys.log',
    '      - SSLKEYLOGFILES=/tmp/keys.log',
  ]) {
    assert.deepEqual(env(line, 'compose.yml'), [], line);
  }
});

test('no warning repeats the text of the setting', () => {
  const statements = [
    "ALTER SUBSCRIPTION s CONNECTION 'host=canary.example sslmode=disable';",
    "CREATE SERVER f FOREIGN DATA WRAPPER postgres_fdw OPTIONS (host 'canary.example', sslmode 'disable');",
    "SELECT dblink_connect('host=canary.example sslmode=disable');",
  ];
  const found = [
    ...inspectSqlSecurity(extractSqlStatements(statements.join('\n')), statements, 'a.sql'),
    ...inspectConfigSecurity('CMD node --tls-keylog=/canary.example server.js', 'Dockerfile'),
    ...inspectConfigSecurity("primary_conninfo = 'host=canary.example sslmode=disable'", 'postgresql.conf'),
    ...inspectConfigSecurity('ENV SSLKEYLOGFILE=/canary.example', 'Dockerfile'),
  ];
  assert.equal(found.filter((f) => f.control === '36').length, 6);
  assert.doesNotMatch(JSON.stringify(found), /canary/);
});

test('the time to read a connection grows with its length', () => {
  const time = (run, text) => {
    let best = Infinity;
    for (let i = 0; i < 3; i++) {
      const start = process.hrtime.bigint();
      run(text);
      best = Math.min(best, Number(process.hrtime.bigint() - start) / 1e6);
    }
    return best;
  };
  const n = 50000;
  for (const [name, run, text] of [
    ['unclosed templates', readConninfo, '{{ '.repeat(n)],
    ['unclosed templates in a value', readConninfo, 'a=' + '${{%<%'.repeat(n)],
    ['keys without a value', readConninfo, 'k '.repeat(n)],
    ['blanks', readConninfo, 'k' + ' '.repeat(n)],
    ['backslashes', readConninfo, "a='" + '\\'.repeat(n)],
    ['hosts', plaintext, 'sslmode=disable host=' + ','.repeat(n)],
    ['a long host', plaintext, 'sslmode=disable host=' + '127.'.repeat(n)],
    ['URI authority', readConninfo, 'postgres://' + '@['.repeat(n)],
    ['URI parameters', readConninfo, 'postgres://h/?' + 'a=%&'.repeat(n)],
    ['statements', sql, 'CREATE SERVER '.repeat(n / 4)],
    ['open lists', sql, 'CREATE SERVER s OPTIONS ('.repeat(n / 8)],
    ['joined strings', sql, "CREATE SUBSCRIPTION s CONNECTION 'a'" + "\n'a'".repeat(n)],
    ['expansions', (t) => inspectConfigSecurity(t, 'compose.yml'), 'SSLKEYLOGFILE: ' + '${a'.repeat(n)],
    ['container lines', (t) => inspectConfigSecurity(t, 'Dockerfile'), 'ENV ' + 'SSLKEYLOGFILE= '.repeat(n / 8)],
  ]) {
    assert.ok(time(run, text) < 1500, `${name} took ${time(run, text)} ms`);
  }
});
