'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { parseOptions, runtimeSupported, classify, postgresObservation, socketObservation,
  certificateObservation, errorReason, HYBRID, CIPHER, verify } = require('../scripts/verify-postgres-pqc.cjs');

const cli = path.join(__dirname, '../scripts/verify-postgres-pqc.cjs');
const ca = path.resolve('fixture-ca.crt');
const pg = path.resolve('fixture-driver');
const args = (url = 'postgres://fixture@127.0.0.1:5432/fixture') => [
  '--disposable', url, '--ca', ca, '--pg-module', pg,
];
const good = () => ({
  socket: {
    authorized: true, encrypted: true, protocol: 'TLSv1.3', cipher: CIPHER,
    group: HYBRID, groupObserved: true, sessionReused: false,
    certificate: { hostnameVerified: true, chainAnchored: true, authentication: 'classical-certificate-chain' },
  },
  postgres: { serverVersionNum: 180007, sameBackend: true, sqlMarkerMatched: true,
    ssl: true, protocol: 'TLSv1.3', cipher: CIPHER, bits: 256 },
  sameSocket: true,
});

test('PQC PostgreSQL fixture CLI only accepts an explicit literal-loopback fixture target', () => {
  assert.equal(parseOptions(args()).host, '127.0.0.1');
  assert.equal(parseOptions(args('postgresql://fixture@[::1]:5432/fixture')).host, '::1');
  assert.equal(parseOptions([...args(), '--probe-classical']).classical, true);
  assert.equal(parseOptions(['--help']).help, true);
  for (const url of [
    'postgres://fixture@localhost:5432/fixture',
    'postgres://fixture@192.0.2.10:5432/fixture',
    'postgres://fixture@127.0.0.2:5432/fixture',
    'postgres://fixture@127.1:5432/fixture',
    'postgres://fixture@0x7f000001:5432/fixture',
    'postgres://fixture@127.0.0.1/fixture',
    'postgres://fixture@127.0.0.1:0/fixture',
    'postgres://fixture@127.0.0.1:65536/fixture',
    'postgres://fixture@127.0.0.1:5432/production',
    'postgres://admin@127.0.0.1:5432/fixture',
    'postgres://fixture:SECRET_CANARY@127.0.0.1:5432/fixture',
    'postgres://fixture@127.0.0.1:5432/fixture?sslmode=disable',
    'postgres://fixture@127.0.0.1:5432/fixture#fragment',
  ]) assert.throws(() => parseOptions(args(url)), /invalid-fixture-url/);
  assert.throws(() => parseOptions([...args(), '--ca', ca]), /invalid-arguments/);
  assert.throws(() => parseOptions(['--disposable', args()[1], '--ca', 'relative', '--pg-module', pg]), /invalid-arguments/);
});

test('PQC fixture CLI errors do not echo URL password or target', () => {
  const r = spawnSync(process.execPath, [cli, ...args('postgres://fixture:SECRET_CANARY@127.0.0.1:5432/fixture')], { encoding: 'utf8' });
  assert.equal(r.status, 2);
  assert.doesNotMatch(r.stdout + r.stderr, /SECRET_CANARY/);
  assert.match(r.stderr, /Usage:/);
});

test('unsupported runtime is separate from failed remote evidence', () => {
  assert.equal(runtimeSupported({ node: '22.16.0', openssl: '3.0.16' }), false);
  assert.equal(runtimeSupported({ node: '24.24.0', openssl: '3.4.9' }), false);
  assert.equal(runtimeSupported({ node: '24.24.0', openssl: '3.5.10' }), true);
  assert.equal(runtimeSupported({ node: '26.15.1', openssl: '3.6.1' }), true);
  assert.equal(runtimeSupported({ node: '24.24.0', openssl: '' }), false);
});

test('hybrid key exchange can pass with separately labelled classical certificate authentication', () => {
  assert.deepEqual(classify(good()), { status: 'pass', reason: null });
  const report = good();
  report.socket.certificate.authentication = 'pqc-certificate-chain';
  assert.deepEqual(classify(report), { status: 'pass', reason: null });
});

test('classical fallback and unknown observed groups are never allowed', () => {
  for (const group of ['X25519', 'SecP256r1MLKEM768', null]) {
    const report = good();
    report.socket.group = group;
    assert.deepEqual(classify(report), { status: 'fail', reason: 'hybrid-group-required' });
  }
  assert.deepEqual(classify({ ...good(), classicalProbe: true }), { status: 'fail', reason: 'hybrid-group-required' });
});

test('missing group, socket, SQL row, identity and certificate path evidence are unmeasured', () => {
  for (const mutate of [
    x => { x.socket.groupObserved = false; },
    x => { x.socket.sessionReused = null; },
    x => { x.socket = null; },
    x => { x.sameSocket = false; },
    x => { x.postgres = null; },
    x => { x.postgres.sameBackend = null; },
    x => { x.postgres.sqlMarkerMatched = null; },
    x => { x.postgres.bits = null; },
    x => { x.postgres.serverVersionNum = null; },
    x => { x.socket.certificate = null; },
    x => { x.socket.certificate.hostnameVerified = null; },
    x => { x.socket.certificate.chainAnchored = false; },
  ]) {
    const report = good(); mutate(report);
    assert.equal(classify(report).status, 'unmeasured');
  }
  assert.equal(socketObservation({}, null), null);
  assert.equal(certificateObservation(null, null).authentication, 'unknown');
});

test('only a freshly measured handshake can support the hybrid key exchange claim', () => {
  const report = good();
  assert.equal(classify(report).status, 'pass');
  report.socket.sessionReused = true;
  assert.deepEqual(classify(report), { status: 'fail', reason: 'fresh-handshake-required' });
  delete report.socket.sessionReused;
  assert.deepEqual(classify(report), { status: 'unmeasured', reason: 'session-resumption-evidence-missing' });
});

test('same-session PostgreSQL evidence rejects wrong marker, backend, TLS properties or identity', () => {
  for (const mutate of [
    x => { x.socket.authorized = false; },
    x => { x.socket.encrypted = false; },
    x => { x.socket.certificate.hostnameVerified = false; },
    x => { x.postgres.sameBackend = false; },
    x => { x.postgres.sqlMarkerMatched = false; },
    x => { x.postgres.serverVersionNum = 170012; },
    x => { x.postgres.ssl = false; },
    x => { x.postgres.protocol = 'TLSv1.2'; },
    x => { x.postgres.cipher = 'TLS_AES_128_GCM_SHA256'; },
    x => { x.socket.protocol = 'TLSv1.2'; },
    x => { x.postgres.bits = 128; },
  ]) {
    const report = good(); mutate(report);
    assert.equal(classify(report).status, 'fail');
  }
});

test('pg_stat_ssl rows are bound by backend PID, and unknown values are not copied', () => {
  const row = { backend_pid: 101, ssl_pid: 101, server_version_num: 180007, marker: 42,
    ssl: true, tls_version: 'TLSv1.3', cipher: CIPHER, bits: 256 };
  assert.equal(postgresObservation([row], 101).sameBackend, true);
  assert.equal(postgresObservation([row], 102).sameBackend, false);
  assert.equal(postgresObservation([row], undefined).sameBackend, null);
  assert.equal(postgresObservation([], 101), null);
  assert.equal(postgresObservation([row, row], 101), null);
  assert.equal(postgresObservation([{ ...row, cipher: 'SECRET_CANARY' }], 101).cipher, null);
});

test('error reasons are bounded and no raw error text is disclosed', () => {
  assert.equal(errorReason({ code: 'ERR_TLS_CERT_ALTNAME_INVALID' }, 'connect'), 'certificate-hostname-rejected');
  assert.equal(errorReason({ code: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' }, 'connect'), 'certificate-trust-rejected');
  assert.equal(errorReason({ code: 'ERR_SSL_TLSV1_ALERT_HANDSHAKE_FAILURE' }, 'connect'), 'tls-negotiation-rejected');
  assert.equal(errorReason({ code: 'SECRET_CANARY', message: 'SECRET_CANARY' }, 'connect'), 'connection-unavailable');
  assert.equal(errorReason(new Error('SECRET_CANARY'), 'sql'), 'sql-evidence-unavailable');
});

test('exported verify rejects invalid fixture targets before reading the CA, loading a driver or connecting', async () => {
  const net = require('node:net');
  const originalConnect = net.Socket.prototype.connect;
  let caReads = 0, driverReads = 0, connectionAttempts = 0;
  net.Socket.prototype.connect = function () {
    connectionAttempts++;
    throw Error('network must not be reached for invalid options');
  };
  try {
    for (const invalid of [
      { host: '192.0.2.10' }, { host: 'localhost' }, { host: '127.0.0.2' },
      { user: 'admin' }, { database: 'production' }, { port: 0 }, { port: 65536 },
    ]) {
      const options = { ...parseOptions(args()), ...invalid };
      Object.defineProperty(options, 'caPath', { get() { caReads++; return ca; } });
      Object.defineProperty(options, 'driverPath', { get() { driverReads++; return pg; } });
      const report = await verify(options);
      assert.equal(report.status, 'fail');
      assert.equal(report.reason, 'invalid-fixture-options');
      assert.equal(report.socket, null);
      assert.equal(report.postgres, null);
    }
    assert.equal((await verify(null)).reason, 'invalid-fixture-options');
  } finally { net.Socket.prototype.connect = originalConnect; }
  assert.equal(caReads, 0);
  assert.equal(driverReads, 0);
  assert.equal(connectionAttempts, 0);
});

test('missing local CA cannot become a pass or initiate a connection', async () => {
  const result = await verify(parseOptions(args()));
  assert.notEqual(result.status, 'pass');
  assert.ok(['unsupported', 'unmeasured'].includes(result.status));
  assert.equal(result.socket, null);
  assert.equal(result.postgres, null);
});
