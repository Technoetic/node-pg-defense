'use strict';

// Independent fixture expectations. This drives the public CLI as a child
// process; it does not call the classifier or synthesize a socket.
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const [name, port, caPath, pgModule] = process.argv.slice(2);
const expected = {
  'classical-auth-hybrid': { status: 'pass', reason: null, group: 'X25519MLKEM768', auth: 'classical-certificate-chain' },
  'pqc-auth-hybrid': { status: 'pass', reason: null, group: 'X25519MLKEM768', auth: 'pqc-certificate-chain' },
  'hybrid-rejected': { status: 'nonpass', reasons: { fail: 'tls-negotiation-rejected', unmeasured: 'connection-unavailable' } },
  'classical-observed': { status: 'fail', reason: 'hybrid-group-required', group: 'X25519', auth: 'classical-certificate-chain' },
  'hostname-rejected': { status: 'fail', reason: 'certificate-hostname-rejected' },
  'trust-rejected': { status: 'fail', reason: 'certificate-trust-rejected' },
  'unreachable': { status: 'unmeasured', reason: 'connection-unavailable' },
};
const expect = expected[name];
assert.ok(expect && /^\d{1,5}$/.test(port));
const cli = path.join(__dirname, '../../../scripts/verify-postgres-pqc.cjs');
const args = [cli, '--disposable', 'postgres://fixture@127.0.0.1:' + port + '/fixture',
  '--ca', caPath, '--pg-module', pgModule, '--json'];
if (name === 'classical-observed') args.push('--probe-classical');
const result = spawnSync(process.execPath, args, { encoding: 'utf8', timeout: 20000, maxBuffer: 64 * 1024 });
assert.equal(result.error, undefined);
const report = JSON.parse(result.stdout);
assert.equal(result.status, expect.status === 'pass' ? 0 : 1);
assert.equal(report.schema, 'node-pg-defense/postgres-pqc-tls/v1');
if (expect.status === 'nonpass') {
  assert.ok(Object.hasOwn(expect.reasons, report.status));
  assert.equal(report.reason, expect.reasons[report.status]);
} else {
  assert.equal(report.status, expect.status);
  assert.equal(report.reason, expect.reason);
}
if (expect.group) {
  assert.equal(report.socket.group, expect.group);
  assert.equal(report.socket.sessionReused, false);
  assert.equal(report.socket.authorized, true);
  assert.equal(report.socket.certificate.authentication, expect.auth);
  assert.equal(report.socket.certificate.hostnameVerified, true);
  assert.equal(report.socket.certificate.chainAnchored, true);
  assert.equal(report.socket.certificate.rows.length, 2);
  const expectedKey = expect.auth === 'pqc-certificate-chain' ? 'ml-dsa-65' : 'ec';
  for (const row of report.socket.certificate.rows) {
    assert.equal(row.keyAlgorithm, expectedKey);
    if (expect.auth === 'pqc-certificate-chain') assert.equal(row.signatureAlgorithmOid, '2.16.840.1.101.3.4.3.18');
    assert.ok(['socket-api', 'supplied-ca-verified'].includes(row.source));
  }
  assert.equal(report.socket.protocol, 'TLSv1.3');
  assert.equal(report.socket.cipher, 'TLS_AES_256_GCM_SHA384');
  assert.equal(report.sameSocket, true);
  assert.equal(report.postgres.serverVersionNum, 180007);
  assert.equal(report.postgres.sameBackend, true);
  assert.equal(report.postgres.sqlMarkerMatched, true);
  assert.equal(report.postgres.ssl, true);
  assert.equal(report.postgres.protocol, report.socket.protocol);
  assert.equal(report.postgres.cipher, report.socket.cipher);
  assert.equal(report.postgres.bits, 256);
} else {
  assert.equal(report.socket, null);
  assert.equal(report.postgres, null);
}
const password = process.env.NPD_FIXTURE_PASSWORD;
if (password) assert.ok(!result.stdout.includes(password) && !result.stderr.includes(password));
console.log(JSON.stringify({ case: name, status: 'verified', report }));
