'use strict';

// One place decides what is a warning, what is folded as post-quantum and what is only a notice.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { ORDINARY_CRYPTO, isOrdinaryCrypto, kindOf, titleOf, versionNotKnown } = require('../lib/warning-kind.cjs');
const { controlTitle, isPostQuantum } = require('../lib/controls.cjs');
const { inspectPqcSecurity } = require('../lib/pqc-scan.cjs');
const { inspectConfigSecurity } = require('../lib/config-scan.cjs');
const { inspectAdvisories } = require('../lib/advisories.cjs');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');

const read = (name) => fs.readFileSync(path.join(__dirname, '../lib', name), 'utf8');
const scanners = ['pqc-scan.cjs', 'config-scan.cjs', 'js-scan.cjs', 'sql-scan.cjs', 'advisories.cjs'].map(read).join('\n');

test('every entry of the list is the beginning of a warning text that the scanner still uses', () => {
  for (const [control, { title, texts }] of Object.entries(ORDINARY_CRYPTO)) {
    assert.ok(isPostQuantum(control), control);
    assert.match(title, /^[\x20-\x7e]{8,80}$/);
    assert.notEqual(title, controlTitle(control));
    for (const text of texts) {
      const starts = ["'", '"', '`'].some((quote) => scanners.includes(quote + text));
      assert.ok(starts, `${control}: ${text}`);
    }
  }
});

test('a version that could not be read has a title of its own and is still a warning', () => {
  const found = (text) => inspectAdvisories(text, 'Dockerfile').filter((f) => f.control === '30');
  const [unknown] = found('FROM postgres:latest\n');
  const [old] = found('FROM postgres:16.2\n');
  assert.deepEqual([unknown, old].map(kindOf), ['warning', 'warning']);
  assert.deepEqual([unknown, old].map(versionNotKnown), [true, false]);
  assert.equal(titleOf(unknown), 'Versions that this check could not see');
  assert.equal(titleOf(old), controlTitle('30'));
  assert.equal(versionNotKnown({ control: '31', message: unknown.message }), false);
});

const scan = (file, text) => [
  ...inspectPqcSecurity(text, file),
  ...inspectConfigSecurity(text, file),
  ...(/\.js$/.test(file) ? inspectJsSecurity(text, file).findings : []),
];

test('TLS 1.1 and older are reported wherever a proxy sets the versions, and newer ones are not', () => {
  const cases = [
    ['pgbouncer.ini', (v) => `server_tls_protocols = ${v}\n`, ['all', 'legacy', 'tlsv1.0', 'tlsv1.1, tlsv1.2', 'tlsv1.2:tlsv1', '!tlsv1.0', '"all"'], ['secure', 'tlsv1.2', 'tlsv1.2,tlsv1.3', 'tlsv1.3', 'all,!tlsv1.0,!tlsv1.1']],
    ['nginx.conf', (v) => `  proxy_ssl_protocols ${v};\n`, ['TLSv1', 'SSLv3 TLSv1.2', 'TLSv1.1 TLSv1.2 TLSv1.3'], ['TLSv1.2', 'TLSv1.2 TLSv1.3']],
    ['haproxy.cfg', (v) => `global\n  ssl-default-server-options ssl-min-ver ${v}\n`, ['SSLv3', 'TLSv1.0', 'TLSv1.1'], ['TLSv1.2', 'TLSv1.3']],
    ['haproxy.cfg', (v) => `listen db\n  bind :5432 ssl crt a.pem ssl-min-ver ${v}\n`, ['TLSv1.0'], ['TLSv1.2']],
    ['envoy.yaml', (v) => `tls_params:\n  tls_minimum_protocol_version: ${v}\n`, ['TLSv1_0', 'TLSv1_1'], ['TLSv1_2', 'TLSv1_3', 'TLS_AUTO']],
  ];
  for (const [file, text, old, fine] of cases) {
    const reported = (value) => scan(file, text(value)).filter((f) => f.control === '36' && /accepts TLS 1\.1 or older/.test(f.message));
    for (const value of old) assert.deepEqual(reported(value).map(kindOf), ['warning'], `${file} ${value}`);
    for (const value of fine) assert.deepEqual(reported(value), [], `${file} ${value}`);
  }
});

test('one encrypted key header is one ordinary warning', () => {
  const pem = (type) => `const k = \`-----BEGIN ${type} KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\nAA\n-----END ${type} KEY-----\`;\n`;
  const warnings = (text) => scan('src/a.js', text).filter((f) => kindOf(f) === 'warning').map((f) => [f.control, f.line]);
  assert.deepEqual(warnings(pem('PUBLIC') + 'crypto.createPublicKey(k);\n'), [['56', 2]]);
  assert.deepEqual(warnings(pem('PUBLIC') + pem('RSA PUBLIC') + 'crypto.createPublicKey(k);\n'), [['56', 2], ['56', 7]]);
  assert.deepEqual(warnings(pem('RSA PRIVATE') + 'crypto.createPrivateKey(k);\n'), []);
});

test('two encrypted blocks on neighbouring lines are told apart', () => {
  const one = (name, type) => `const ${name} = '-----BEGIN ${type} KEY-----\\nProc-Type: 4,ENCRYPTED\\nAA\\n-----END ${type} KEY-----';\n`;
  const lines = (...blocks) => scan('src/a.js', blocks.join('')).filter((f) => f.control === '56').map((f) => f.line);
  assert.deepEqual(lines(one('a', 'RSA PRIVATE'), one('b', 'PUBLIC')), [2]);
  assert.deepEqual(lines(one('a', 'PUBLIC'), one('b', 'PUBLIC')), [1, 2]);
  assert.deepEqual(lines(one('a', 'PUBLIC'), one('b', 'RSA PRIVATE')), [1]);
  assert.deepEqual(lines(one('a', 'RSA PRIVATE'), one('b', 'EC PRIVATE')), []);
});

test('an own check of the host name is judged by itself, not by the rest of the file', () => {
  const call = 'tls.checkServerIdentity(host, cert)';
  const right = [
    `checkServerIdentity: (host, cert) => ${call}`,
    "checkServerIdentity: (_host, cert) => tls.checkServerIdentity('db.internal', cert)",
    `checkServerIdentity: (host, cert) => {\n    return ${call};\n  }`,
    `checkServerIdentity(host, cert) { return ${call} || pinned(cert); }`,
    `checkServerIdentity: function (host, cert) { return ${call} }`,
    `checkServerIdentity: function check(host, cert) {\n    const err = ${call};\n    if (err) return err;\n    if (cert.fingerprint256 !== pin) return new Error('pin');\n  }`,
    `checkServerIdentity(host, cert) {\n    const err = ${call}\n    if (err) { throw err }\n  }`,
    `checkServerIdentity(host, cert) { let e = ${call}; return e ?? pinned(cert); }`,
  ];
  const typed = `checkServerIdentity: (host: string, cert: tls.PeerCertificate): Error | undefined => ${call}`;
  const wrong = [
    'checkServerIdentity: () => undefined',
    'checkServerIdentity: pinnedOnly',
    'checkServerIdentity',
    // The answer is dropped, or only a part of it is handed on.
    `checkServerIdentity(host, cert) { ${call}; }`,
    `checkServerIdentity(host, cert) { const err = ${call}; if (err) console.warn(err.message); }`,
    `checkServerIdentity(host, cert) { const err = ${call}; if (err && err.code !== 'ERR_TLS_CERT_ALTNAME_INVALID') return err; }`,
    `checkServerIdentity(host, cert) { const err = ${call}; if (err) return undefined; }`,
    `checkServerIdentity(host, cert) { const err = ${call}; if (err) return err && null; }`,
    `checkServerIdentity(host, cert) { return ${call}, undefined; }`,
    `checkServerIdentity: (host, cert) => ${call} && undefined`,
    `checkServerIdentity: (host, cert) => ${call} ? undefined : undefined`,
    // Not always asked, or asked whether the certificate fits itself.
    `checkServerIdentity(host, cert) { if (host === 'db') return undefined; return ${call}; }`,
    'checkServerIdentity: (host, cert) => tls.checkServerIdentity(cert.subject.CN, cert)',
    'checkServerIdentity: (host, cert) => tls.checkServerIdentity(host, other)',
    // Another function of the same name.
    'checkServerIdentity: (host, cert) => mine.checkServerIdentity(host, cert)',
  ];
  const pool = (option) => `new Pool({ ssl: { ca, ${option} } });\n`;
  for (const file of ['src/a.js', 'src/a.ts', 'src/a.tsx']) {
    const found = (text) => scan(file, text).filter((f) => f.control === '40').map((f) => f.line);
    // The type keeps the JavaScript parser from reading a TypeScript file.
    const top = file === 'src/a.js' ? 'let x;\n' : 'let x: unknown;\n';
    for (const option of file === 'src/a.js' ? right : [...right, typed]) assert.deepEqual(found(top + pool(option)), [], file + ' ' + option);
    for (const option of wrong) {
      assert.deepEqual(found(top + pool(option)), [2], file + ' ' + option);
      // A right check, a helper, a comment and a text in the same file do not excuse it.
      assert.deepEqual(found(top + pool(right[0]) + pool(option)), [3], file + ' second ' + option);
      assert.deepEqual(found(top + `const probe = (host, cert) => ${call}; // ${call}\nconst t = '${call}';\n` + pool(option)), [4], file + ' helper ' + option);
    }
    assert.deepEqual(found(top + 'tls.checkServerIdentity = () => undefined;\n'), [2], file);
    assert.deepEqual(found(top + `const probe = (socket) => tls.checkServerIdentity('db', socket.getPeerCertificate());\n`), [], file);
    // The bare name can be any function, so it is reported, at the replacement and not at the import.
    assert.deepEqual(found("import { checkServerIdentity } from 'node:tls';\n" + top + pool('checkServerIdentity: (host, cert) => checkServerIdentity(host, cert)')), [3], file);
  }
});

test('an own check of the host name points at its line, and is fine when it asks the built-in one', () => {
  for (const file of ['src/a.js', 'src/a.ts', 'src/a.tsx']) {
    // The type in the second text keeps the JavaScript parser from reading a TypeScript file.
    for (const type of file === 'src/a.js' ? [''] : ['', ': unknown']) {
      const own = (body) => `const x${type} = 1;\nconst ssl = {\n  ca,\n  checkServerIdentity(host, cert) { ${body} },\n};\n`;
      const lines = (text) => scan(file, text).filter((f) => f.control === '40').map((f) => f.line);
      assert.deepEqual(lines(own('return undefined;')), [4], file + type);
      assert.deepEqual(lines(own('return pinned(cert) ? undefined : new Error(host);')), [4], file + type);
      assert.deepEqual(lines(own('return tls.checkServerIdentity(host, cert);')), [], file + type);
    }
  }
});

test('a script in package.json is judged by the value of its TLS setting', () => {
  const found = (script) => {
    const findings = scan('package.json', JSON.stringify({ name: 'x', scripts: { db: script } }, null, 2)).filter((f) => ['36', '39', '40'].includes(f.control));
    for (const f of findings) assert.equal(kindOf(f), 'warning');
    return findings.map((f) => [f.control, f.line]);
  };
  assert.deepEqual(found('psql "postgres://h/db?sslmode=prefer"'), [['39', 4]]);
  assert.deepEqual(found("psql 'host=h sslmode=allow'"), [['39', 4]]);
  for (const mode of ['disable', 'no-verify', 'require', 'verify-ca']) {
    assert.deepEqual(found(`psql "postgres://h/db?sslmode=${mode}" -f a.sql`), [['36', 4]], mode);
    assert.deepEqual(found(`DATABASE_URL='postgres://h/db?a=1&sslmode=${mode}' node migrate.js`), [['36', 4]], mode);
    assert.deepEqual(found(`psql "host=h sslmode = '${mode}'"`), [['36', 4]], mode);
    assert.deepEqual(scan('package.json', `{\n"config": { "sslmode": "${mode}" }\n}`).filter((f) => f.control === '36').map((f) => f.line), [2], mode);
  }
  for (const quiet of ['$MODE', 'verify-full', 'requirements']) assert.deepEqual(found('psql "postgres://h/db?sslmode=' + quiet + '"'), [], quiet);
  assert.deepEqual(scan('package.json', '{"config":{"sslmode":"verify-full"},"keywords":["sslmode"]}'), []);
  assert.deepEqual(found('psql "sslmode=verify-full sslrootcert=ca.pem"'), []);
  assert.deepEqual(scan('package.json', '{"config":{"ssl":{"caFile":"ca.pem"}}}').map((f) => [f.control, f.line]), [['40', 1]]);
});

test('weak encryption of today is a warning, the move to post-quantum algorithms is folded', () => {
  const cases = [
    ['src/a.js', "crypto.createCipheriv('aes-256-gcm', key, '000000000000');\n", '42', /static or all-zero/, 'warning'],
    ['src/a.js', "const d = crypto.createDecipheriv('aes-256-gcm', key, iv);\nreturn d.update(data);\n", '42', /without final/, 'warning'],
    ['src/a.js', "crypto.privateDecrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, data);\n", '56', /RSA_PKCS1_PADDING/, 'warning'],
    ['src/a.js', "tls.createServer({ minVersion: 'TLSv1.1' });\n", '56', /minVersion/, 'warning'],
    ['src/a.js', "new Pool({ host: 'db', sslmode: 'prefer' });\n", '39', /plaintext/, 'warning'],
    ['src/a.js', "new Pool({ scramMaxIterations: 0 });\n", '40', /scramMaxIterations/, 'warning'],
    ['src/a.js', "tls.connect({ checkServerIdentity: () => undefined, ecdhCurve: 'X25519MLKEM768' });\n", '40', /host name is not verified/, 'warning'],
    ['src/a.js', "crypto.createCipheriv('aes-256-cbc', key, iv);\n", '42', /does not authenticate/, 'warning'],
    ['src/a.ts', "crypto.createCipheriv('aes-256-cbc', key, iv);\n", '42', /does not authenticate/, 'warning'],
    ['src/a.js', "crypto.createCipheriv('des-ede3-cbc', key, iv);\n", '42', /does not authenticate/, 'warning'],
    ['src/a.js', "crypto.createCipheriv('aes-128-gcm', key, iv);\n", '42', /128-bit key/, 'post_quantum'],
    ['db/a.sql', "UPDATE t SET a = encrypt_iv(b, 'key', 'iv', 'aes-cbc');\n", '42', /pgcrypto database-side encryption/, 'warning'],
    ['db/a.sql', "INSERT INTO t VALUES (pgp_sym_encrypt('x', 'secret'));\n", '42', /pgcrypto database-side encryption/, 'warning'],
    ['db/a.sql', 'CREATE EXTENSION pgcrypto;\n', '42', /exclude pgcrypto for PQC/, 'post_quantum'],
    ['src/a.js', "execSync('pg_basebackup -D - | openssl enc -aes-256-cbc -out b.enc');\n", '57', /openssl enc/, 'warning'],
    ['postgresql.conf', "archive_command = 'openssl enc -aes-256-cbc -in %p -out /a/%f'\n", '57', /openssl enc/, 'warning'],
    ['postgresql.conf', "archive_command = 'cp %p /a/%f'\n", '57', /no ML-KEM hybrid wrapping marker/, 'post_quantum'],
    // The mode itself is reported by control 36; control 40 adds what it means for hybrid groups.
    ['pgbouncer.ini', '[pgbouncer]\nserver_tls_sslmode = prefer\n', '36', /weakens client\/server TLS mode/, 'warning'],
    ['pgbouncer.ini', '[pgbouncer]\nserver_tls_sslmode = prefer\n', '40', /never requires it/, 'post_quantum'],
    ['pgbouncer.ini', '[pgbouncer]\nclient_tls_protocols = tlsv1.1,tlsv1.2\n', '36', /PgBouncer accepts TLS 1\.1 or older \(client_tls_protocols\)/, 'warning'],
    ['pgbouncer.ini', '[pgbouncer]\nclient_tls_protocols = secure\n', '40', /allows pre-TLS 1\.3/, 'post_quantum'],
    ['nginx.conf', 'ssl_protocols TLSv1 TLSv1.2;\nssl_ecdh_curve X25519MLKEM768;\n', '36', /Nginx accepts TLS 1\.1 or older \(ssl_protocols\)/, 'warning'],
    ['nginx.conf', 'ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n', '39', /allow TLS 1\.2 or older/, 'post_quantum'],
    ['sshd_config', 'KexAlgorithms diffie-hellman-group14-sha1\n', '53', /weak finite-field/, 'warning'],
    ['postgresql.conf', "ssl = on\nssl_groups = 'X25519:prime256v1'\n", '39', /classical-only/, 'post_quantum'],
    ['src/a.js', "tls.connect({ ecdhCurve: 'X25519' });\n", '39', /omits RFC 10024/, 'post_quantum'],
    ['sshd_config', 'KexAlgorithms curve25519-sha256\n', '53', /classical-only key exchange/, 'post_quantum'],
  ];
  for (const [file, text, control, message, kind] of cases) {
    const found = scan(file, text).filter((f) => f.control === control && message.test(f.message));
    assert.ok(found.length > 0, `${file}: ${text}`);
    for (const f of found) {
      assert.equal(kindOf(f), kind, f.message);
      assert.equal(titleOf(f) === controlTitle(control), !isOrdinaryCrypto(f));
    }
  }
});
