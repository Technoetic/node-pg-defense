#!/usr/bin/env node
'use strict';

// An opt-in, loopback-only PostgreSQL fixture probe. No dependency is installed
// or loaded by the ordinary scanner. Never infer a negotiated group from config.
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const crypto = require('node:crypto');

const SCHEMA = 'node-pg-defense/postgres-pqc-tls/v1';
const FIXTURE_NAME = 'npd-pg18-fixture';
const HYBRID = 'X25519MLKEM768';
const ALLOWED_HYBRID_GROUPS = Object.freeze([HYBRID, 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024']);
const ALLOWED_HYBRID_GROUP_SET = new Set(ALLOWED_HYBRID_GROUPS);
const CLASSICAL = 'X25519';
const CIPHER = 'TLS_AES_256_GCM_SHA384';
const DRIVER_VERSION = '8.23.1';
const TIMEOUT = 5000;
const USAGE = [
  'Usage: node scripts/verify-postgres-pqc.cjs --disposable postgres://USER@127.0.0.1:PORT/DATABASE --ca ABSOLUTE_PATH --pg-module ABSOLUTE_PATH [--group X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024] [--probe-classical] [--json]',
  'Use a temporary PostgreSQL 18+ fixture with a certificate SAN of npd-pg18-fixture.',
  'Use NPD_FIXTURE_PASSWORD for its password. No production database, proxy, or write is tested.',
  '--probe-classical is a negative control, never an accepted PQC result.',
].join('\n');

const PQ_KEYS = new Set(['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87',
  'slh-dsa-sha2-128s', 'slh-dsa-sha2-128f', 'slh-dsa-sha2-192s', 'slh-dsa-sha2-192f',
  'slh-dsa-sha2-256s', 'slh-dsa-sha2-256f', 'slh-dsa-shake-128s', 'slh-dsa-shake-128f',
  'slh-dsa-shake-192s', 'slh-dsa-shake-192f', 'slh-dsa-shake-256s', 'slh-dsa-shake-256f']);
const CLASSICAL_KEYS = new Set(['ec', 'rsa', 'rsa-pss', 'ed25519', 'ed448']);
const PQ_SIGS = new Set([
  ...[17, 18, 19].map(n => '2.16.840.1.101.3.4.3.' + n),
  ...Array.from({ length: 12 }, (_, i) => '2.16.840.1.101.3.4.3.' + (20 + i)),
]);
const CLASSICAL_SIGS = new Set([
  '1.2.840.10045.4.3.2', '1.2.840.10045.4.3.3', '1.2.840.10045.4.3.4',
  '1.2.840.113549.1.1.10', '1.2.840.113549.1.1.11', '1.2.840.113549.1.1.12', '1.2.840.113549.1.1.13',
  '1.3.101.112', '1.3.101.113',
]);
const KNOWN_GROUPS = new Set([HYBRID, CLASSICAL, 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024',
  'secp256r1', 'secp384r1', 'prime256v1', 'P-256', 'P-384', 'X448']);

function parseOptions(args) {
  if (args.length === 1 && args[0] === '--help') return { help: true };
  const opts = {};
  for (let i = 0; i < args.length; i++) {
    const key = args[i];
    if (Object.hasOwn(opts, key)) throw Error('invalid-arguments');
    if (key === '--probe-classical' || key === '--json') opts[key] = true;
    else if (key === '--disposable' || key === '--ca' || key === '--pg-module' || key === '--group') {
      const value = args[++i];
      if (!value || value.startsWith('--')) throw Error('invalid-arguments');
      opts[key] = value;
    } else throw Error('invalid-arguments');
  }
  if (!opts['--disposable'] || !opts['--ca'] || !opts['--pg-module']) throw Error('invalid-arguments');
  const group = opts['--group'] ?? HYBRID;
  if (!ALLOWED_HYBRID_GROUP_SET.has(group)) throw Error('invalid-arguments');
  if (opts['--probe-classical'] && opts['--group']) throw Error('invalid-arguments');
  let target;
  try { target = new URL(opts['--disposable']); } catch { throw Error('invalid-fixture-url'); }
  // A literal loopback address and explicit port only. No URL SSL overrides.
  const parsed = /^(?:postgres|postgresql):\/\/([^@/?#]+)@(127\.0\.0\.1|\[::1\]):([0-9]{1,5})\/([^/?#]+)$/.exec(opts['--disposable']);
  if (!parsed || !['postgres:', 'postgresql:'].includes(target.protocol) ||
      !['127.0.0.1', '[::1]'].includes(target.hostname) || target.password || !target.port ||
      target.search || target.hash || !target.username || !/^\/[^/]+$/.test(target.pathname)) {
    throw Error('invalid-fixture-url');
  }
  let user, database;
  try {
    user = decodeURIComponent(target.username);
    database = decodeURIComponent(target.pathname.slice(1));
  } catch { throw Error('invalid-fixture-url'); }
  const port = Number(target.port);
  if (!/^[A-Za-z0-9_]{1,63}$/.test(user) || !/^[A-Za-z0-9_]{1,63}$/.test(database) ||
      user !== 'fixture' || database !== 'fixture' || !Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw Error('invalid-fixture-url');
  }
  if (!path.isAbsolute(opts['--ca']) || !path.isAbsolute(opts['--pg-module'])) throw Error('invalid-arguments');
  return {
    json: opts['--json'] === true, classical: opts['--probe-classical'] === true, group,
    host: target.hostname === '[::1]' ? '::1' : target.hostname,
    port, user, database, caPath: opts['--ca'], driverPath: opts['--pg-module'],
  };
}

function runtimeSupported(versions = process.versions) {
  const match = /^(\d+)\.(\d+)\./.exec(versions.openssl || '');
  return Number(String(versions.node || '').split('.')[0]) >= 24 &&
    !!match && (Number(match[1]) > 3 || (Number(match[1]) === 3 && Number(match[2]) >= 5));
}

function readAnchor(caPath) {
  const limit = 64 * 1024;
  const st = fs.lstatSync(caPath);
  if (!st.isFile() || st.size < 1 || st.size > limit) throw Error('invalid-ca');
  // Open only the explicit bounded regular file. O_NOFOLLOW is available on
  // supporting platforms; even if the file changes after lstat, fstat and a
  // bounded read prevent an unbounded allocation.
  const fd = fs.openSync(caPath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
  let pem;
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.size < 1 || opened.size > limit) throw Error('invalid-ca');
    const buffer = Buffer.alloc(limit + 1);
    let count = 0;
    while (count < buffer.length) {
      const n = fs.readSync(fd, buffer, count, buffer.length - count, null);
      if (n === 0) break;
      count += n;
    }
    if (count < 1 || count > limit) throw Error('invalid-ca');
    pem = buffer.subarray(0, count);
  } finally { fs.closeSync(fd); }
  if (pem.length > 64 * 1024 || !/^\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*$/.test(pem.toString('ascii'))) {
    throw Error('invalid-ca');
  }
  const cert = new crypto.X509Certificate(pem);
  if (!cert.ca || !cert.checkIssued(cert) || !cert.verify(cert.publicKey)) throw Error('invalid-ca');
  return { pem, cert };
}

function keyFamily(keyType) {
  return PQ_KEYS.has(keyType) ? 'pqc' : CLASSICAL_KEYS.has(keyType) ? 'classical' : 'unknown';
}

function signatureFamily(oid) {
  return PQ_SIGS.has(oid) ? 'pqc' : CLASSICAL_SIGS.has(oid) ? 'classical' : 'unknown';
}

function certificateRow(cert, source) {
  const keyType = cert.publicKey.asymmetricKeyType;
  const oid = cert.signatureAlgorithmOid;
  const key = keyFamily(keyType), signature = signatureFamily(oid);
  return {
    source,
    keyAlgorithm: key === 'unknown' ? null : keyType,
    signatureAlgorithmOid: signature === 'unknown' ? null : oid,
    keyFamily: key, signatureFamily: signature,
  };
}

// Trust path is observed from the live TLSSocket. Only one explicit fixture CA
// is trusted; if the runtime omits it from the returned chain, report incomplete
// unless it cryptographically signs the last returned certificate. This does
// not claim to observe the wire CertificateVerify signature algorithm.
function certificateObservation(leaf, anchor) {
  if (!leaf || !anchor) return { hostnameVerified: null, chainAnchored: false, authentication: 'unknown', rows: [] };
  let hostnameVerified = null;
  try { hostnameVerified = leaf.checkHost(FIXTURE_NAME, { subject: 'never', wildcards: false }) === FIXTURE_NAME; }
  catch { /* missing identity evidence must not pass */ }
  let current = leaf;
  const rows = [];
  const seen = new Set();
  let chainAnchored = false;
  try {
    while (current && rows.length < 8 && !seen.has(current.fingerprint256)) {
      seen.add(current.fingerprint256);
      rows.push(certificateRow(current, 'socket-api'));
      if (current.fingerprint256 === anchor.fingerprint256) { chainAnchored = true; break; }
      const issuer = current.issuerCertificate;
      if (!issuer || issuer === current || seen.has(issuer.fingerprint256)) {
        if (rows.length < 8 && current.checkIssued(anchor) && current.verify(anchor.publicKey)) {
          rows.push(certificateRow(anchor, 'supplied-ca-verified'));
          chainAnchored = true;
        }
        break;
      }
      if (!current.checkIssued(issuer) || !current.verify(issuer.publicKey)) break;
      current = issuer;
    }
  } catch { /* unknown chain must not be promoted */ }
  const families = rows.flatMap(r => [r.keyFamily, r.signatureFamily]);
  const authentication = !chainAnchored || families.includes('unknown') ? 'unknown'
    : families.every(f => f === 'pqc') ? 'pqc-certificate-chain'
      : families.every(f => f === 'classical') ? 'classical-certificate-chain' : 'mixed-certificate-chain';
  return { hostnameVerified, chainAnchored, authentication, rows };
}

function socketObservation(socket, anchor) {
  if (!(socket instanceof tls.TLSSocket)) return null;
  const out = { authorized: typeof socket.authorized === 'boolean' ? socket.authorized : null,
    encrypted: typeof socket.encrypted === 'boolean' ? socket.encrypted : null,
    protocol: null, cipher: null, group: null, groupObserved: false, sessionReused: null, certificate: null };
  try {
    const protocol = socket.getProtocol();
    const reused = socket.isSessionReused();
    out.sessionReused = typeof reused === 'boolean' ? reused : null;
    out.protocol = protocol === 'TLSv1.3' || protocol === 'TLSv1.2' ? protocol : null;
    const cipher = socket.getCipher()?.standardName;
    out.cipher = cipher === CIPHER || cipher === 'TLS_AES_128_GCM_SHA256' || cipher === 'TLS_CHACHA20_POLY1305_SHA256' ? cipher : null;
    const group = socket.getEphemeralKeyInfo()?.name;
    out.groupObserved = typeof group === 'string' && group.length > 0;
    out.group = KNOWN_GROUPS.has(group) ? group : null;
    out.certificate = certificateObservation(socket.getPeerX509Certificate(), anchor);
  } catch { /* incomplete observation */ }
  return out;
}

function postgresObservation(rows, expectedPid) {
  if (!Array.isArray(rows) || rows.length !== 1) return null;
  const row = rows[0];
  if (!row || typeof row !== 'object') return null;
  const serverVersionNum = Number.isSafeInteger(row.server_version_num) && row.server_version_num >= 100000 &&
    row.server_version_num < 990000 ? row.server_version_num : null;
  return {
    serverVersionNum,
    sameBackend: [expectedPid, row.backend_pid, row.ssl_pid].every(pid => Number.isSafeInteger(pid) && pid > 0)
      ? row.backend_pid === expectedPid && row.ssl_pid === expectedPid : null,
    sqlMarkerMatched: Number.isSafeInteger(row.marker) ? row.marker === 42 : null,
    ssl: typeof row.ssl === 'boolean' ? row.ssl : null,
    protocol: row.tls_version === 'TLSv1.3' || row.tls_version === 'TLSv1.2' ? row.tls_version : null,
    cipher: row.cipher === CIPHER || row.cipher === 'TLS_AES_128_GCM_SHA256' || row.cipher === 'TLS_CHACHA20_POLY1305_SHA256' ? row.cipher : null,
    bits: [128, 256].includes(row.bits) ? row.bits : null,
  };
}

function classify({ socket, postgres, sameSocket, classicalProbe = false, expectedGroup = HYBRID }) {
  if (!socket || !postgres || sameSocket !== true) return { status: 'unmeasured', reason: 'same-session-evidence-missing' };
  if ([socket.authorized, socket.encrypted, socket.certificate?.hostnameVerified].some(v => typeof v !== 'boolean'))
    return { status: 'unmeasured', reason: 'tls-authentication-evidence-missing' };
  if (socket.authorized !== true || socket.encrypted !== true || socket.certificate.hostnameVerified !== true)
    return { status: 'fail', reason: 'authenticated-tls-required' };
  if (socket.certificate?.chainAnchored !== true) return { status: 'unmeasured', reason: 'certificate-path-evidence-missing' };
  if (typeof socket.sessionReused !== 'boolean') return { status: 'unmeasured', reason: 'session-resumption-evidence-missing' };
  if (socket.sessionReused) return { status: 'fail', reason: 'fresh-handshake-required' };
  if ([postgres.sameBackend, postgres.sqlMarkerMatched].some(v => typeof v !== 'boolean'))
    return { status: 'unmeasured', reason: 'sql-evidence-unavailable' };
  if (!postgres.sameBackend || !postgres.sqlMarkerMatched) return { status: 'fail', reason: 'same-backend-sql-mismatch' };
  if (!Number.isSafeInteger(postgres.serverVersionNum)) return { status: 'unmeasured', reason: 'postgres-version-missing' };
  if (Math.floor(postgres.serverVersionNum / 10000) < 18) return { status: 'fail', reason: 'postgres18-required' };
  if ([postgres.ssl, socket.protocol, postgres.protocol, socket.cipher, postgres.cipher, postgres.bits].some(v => v == null))
    return { status: 'unmeasured', reason: 'tls-session-evidence-missing' };
  if (postgres.ssl !== true || socket.protocol !== 'TLSv1.3' || postgres.protocol !== socket.protocol ||
      socket.cipher !== CIPHER || postgres.cipher !== socket.cipher || postgres.bits !== 256)
    return { status: 'fail', reason: 'tls-session-policy-mismatch' };
  if (socket.groupObserved !== true) return { status: 'unmeasured', reason: 'negotiated-group-missing' };
  if (!ALLOWED_HYBRID_GROUP_SET.has(expectedGroup) || socket.group !== expectedGroup || classicalProbe)
    return { status: 'fail', reason: 'hybrid-group-required' };
  return { status: 'pass', reason: null };
}

const SQL = "SELECT pg_backend_pid()::int AS backend_pid, current_setting('server_version_num')::int AS server_version_num, 42::int AS marker, ssl.pid::int AS ssl_pid, ssl.ssl, ssl.version AS tls_version, ssl.cipher, ssl.bits::int AS bits FROM pg_catalog.pg_stat_ssl AS ssl WHERE ssl.pid = pg_backend_pid()";

function errorReason(error, phase) {
  // A closed vocabulary prevents driver errors from disclosing credentials,
  // peer certificate material, IP addresses, or server-supplied arbitrary text.
  if (error?.code === 'ERR_TLS_CERT_ALTNAME_INVALID') return 'certificate-hostname-rejected';
  if (['DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
    'UNABLE_TO_GET_ISSUER_CERT', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'CERT_HAS_EXPIRED',
    'CERT_NOT_YET_VALID', 'CERT_SIGNATURE_FAILURE'].includes(error?.code)) return 'certificate-trust-rejected';
  if (typeof error?.code === 'string' && /^ERR_SSL_/.test(error.code)) return 'tls-negotiation-rejected';
  return phase === 'sql' ? 'sql-evidence-unavailable' : 'connection-unavailable';
}

// Preserve the loopback boundary for direct module callers as well as the
// CLI. Do this before reading the CA, loading the caller's driver module, or
// opening a socket.
function validFixtureOptions(options) {
  return !!options && ['127.0.0.1', '::1'].includes(options.host) &&
    options.user === 'fixture' && options.database === 'fixture' &&
    Number.isSafeInteger(options.port) && options.port >= 1 && options.port <= 65535 &&
    typeof options.classical === 'boolean' &&
    (options.group === undefined || ALLOWED_HYBRID_GROUP_SET.has(options.group)) &&
    typeof options.caPath === 'string' && path.isAbsolute(options.caPath) &&
    typeof options.driverPath === 'string' && path.isAbsolute(options.driverPath);
}

async function verify(options) {
  const requestedGroup =
    options?.group === undefined
      ? HYBRID
      : (ALLOWED_HYBRID_GROUP_SET.has(options.group) ? options.group : null);
  const report = {
    schema: SCHEMA, scope: 'one-disposable-postgresql18-client-session',
    claim: 'hybrid-kex-with-authenticated-tls-and-sql-corroboration',
    offeredGroup: options?.classical === true ? CLASSICAL : requestedGroup,
    runtime: { node: process.versions.node, openssl: process.versions.openssl },
    socket: null, postgres: null, sameSocket: null,
    limitations: ['fresh-handshake-only-not-resumption', 'not-certificateverify-wire-algorithm', 'not-production-or-proxy-evidence', 'not-fips-certification'],
  };
  const finish = (status, reason) => ({ ...report, status, reason });
  if (!validFixtureOptions(options)) return finish('fail', 'invalid-fixture-options');
  if (!runtimeSupported()) return finish('unsupported', 'node24-openssl35-required');
  try { tls.createSecureContext({ minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: report.offeredGroup, ciphers: CIPHER }); }
  catch { return finish('unsupported', 'local-tls-profile-unavailable'); }
  let anchor;
  try { anchor = readAnchor(options.caPath); }
  catch { return finish('unmeasured', 'fixture-ca-unavailable'); }
  let driver, driverVersion;
  try {
    driverVersion = require(path.join(options.driverPath, 'package.json')).version;
    if (driverVersion !== DRIVER_VERSION) return finish('unsupported', 'fixture-driver-version-mismatch');
    driver = require(options.driverPath);
    if (typeof driver.Client !== 'function') return finish('unmeasured', 'fixture-driver-unavailable');
  } catch { return finish('unmeasured', 'fixture-driver-unavailable'); }
  report.fixtureDriverVersion = driverVersion;
  const password = process.env.NPD_FIXTURE_PASSWORD;
  if (typeof password !== 'string' || !password || password.length > 4096) return finish('unmeasured', 'fixture-password-unavailable');
  // Explicit config, not a connection string; TLS query options cannot override it.
  // Disable default direct negotiation; exercise PostgreSQL SSLRequest.
  let client, phase = 'connect';
  try {
    client = new driver.Client({
      host: options.host, port: options.port, user: options.user, database: options.database,
      password, sslnegotiation: 'postgres', ssl: {
        ca: anchor.pem, rejectUnauthorized: true, servername: FIXTURE_NAME,
        minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: report.offeredGroup, ciphers: CIPHER,
      },
      connectionTimeoutMillis: TIMEOUT, query_timeout: TIMEOUT, statement_timeout: TIMEOUT,
      application_name: 'node-pg-defense-postgres-pqc-fixture',
      options: '-c default_transaction_read_only=on', client_encoding: 'UTF8',
    });
    client.on('error', () => { /* caught via explicit connection/query operations */ });
    await client.connect();
    const stream = client.connection?.stream;
    report.socket = socketObservation(stream, anchor.cert);
    phase = 'sql';
    const result = await client.query(SQL);
    report.postgres = postgresObservation(result.rows, client.processID);
    report.sameSocket = stream instanceof tls.TLSSocket && stream === client.connection?.stream && !stream.destroyed;
    return { ...report, ...classify({ ...report, classicalProbe: options.classical, expectedGroup: requestedGroup }) };
  } catch (error) {
    const reason = errorReason(error, phase);
    return finish(reason.endsWith('-rejected') ? 'fail' : 'unmeasured', reason);
  } finally {
    if (client) {
      // pg's end() can wait indefinitely on broken connections. Destroy the
      // fixture socket on timeout; do not leave an idle session behind.
      let timer;
      try {
        await Promise.race([
          client.end(),
          new Promise(resolve => { timer = setTimeout(() => { client.connection?.stream?.destroy(); resolve(); }, TIMEOUT); }),
        ]);
      } catch { client.connection?.stream?.destroy(); }
      finally { clearTimeout(timer); }
    }
  }
}

async function main(args) {
  let options;
  try { options = parseOptions(args); }
  catch { console.error(USAGE); return 2; }
  if (options.help) { console.log(USAGE); return 0; }
  const report = await verify(options);
  console.log(JSON.stringify(report, null, options.json ? 0 : 2));
  return report.status === 'pass' ? 0 : 1;
}

if (require.main === module) main(process.argv.slice(2)).then(code => { process.exitCode = code; }, () => {
  console.error('postgres-pqc-fixture-probe-failed'); process.exitCode = 1;
});

module.exports = { parseOptions, runtimeSupported, readAnchor, certificateObservation, socketObservation,
  postgresObservation, classify, verify, errorReason, SCHEMA, FIXTURE_NAME, HYBRID, ALLOWED_HYBRID_GROUPS, CIPHER };
