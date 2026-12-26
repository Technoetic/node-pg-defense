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

test('weak encryption of today is a warning, the move to post-quantum algorithms is folded', () => {
  const cases = [
    ['src/a.js', "crypto.createCipheriv('aes-256-gcm', key, '000000000000');\n", '42', /static or all-zero/, 'warning'],
    ['src/a.js', "const d = crypto.createDecipheriv('aes-256-gcm', key, iv);\nreturn d.update(data);\n", '42', /without final/, 'warning'],
    ['src/a.js', "crypto.privateDecrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, data);\n", '56', /RSA_PKCS1_PADDING/, 'warning'],
    ['src/a.js', "tls.createServer({ minVersion: 'TLSv1.1' });\n", '56', /minVersion/, 'warning'],
    ['src/a.js', "new Pool({ host: 'db', sslmode: 'prefer' });\n", '39', /plaintext/, 'warning'],
    ['src/a.js', "new Pool({ scramMaxIterations: 0 });\n", '40', /scramMaxIterations/, 'warning'],
    ['src/a.js', "tls.connect({ checkServerIdentity: () => undefined, ecdhCurve: 'X25519MLKEM768' });\n", '40', /hostname verification/, 'warning'],
    ['pgbouncer.ini', '[pgbouncer]\nserver_tls_sslmode = prefer\n', '40', /never requires it/, 'warning'],
    ['sshd_config', 'KexAlgorithms diffie-hellman-group14-sha1\n', '53', /weak finite-field/, 'warning'],
    ['postgresql.conf', "ssl = on\nssl_groups = 'X25519:prime256v1'\n", '39', /classical-only/, 'post_quantum'],
    ['src/a.js', "tls.connect({ ecdhCurve: 'X25519' });\n", '39', /omits RFC 10024/, 'post_quantum'],
    ['sshd_config', 'KexAlgorithms curve25519-sha256\n', '53', /classical-only key exchange/, 'post_quantum'],
  ];
  for (const [file, text, control, message, kind] of cases) {
    const found = [
      ...inspectPqcSecurity(text, file),
      ...inspectConfigSecurity(text, file),
      ...(/\.js$/.test(file) ? inspectJsSecurity(text, file).findings : []),
    ].filter((f) => f.control === control && message.test(f.message));
    assert.ok(found.length > 0, `${file}: ${text}`);
    for (const f of found) {
      assert.equal(kindOf(f), kind, f.message);
      assert.equal(titleOf(f) === controlTitle(control), !isOrdinaryCrypto(f));
    }
  }
});
