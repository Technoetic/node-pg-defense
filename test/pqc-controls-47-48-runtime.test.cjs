// Build a synthetic PBMAC1 (RFC 9579/9879) and a plain PBKDF2 PKCS#12 with node:crypto, and run the
// CLI's DER readers on both plus a real OpenSSL-derived CRL. Unit test for control 48 runtime evidence.
'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const { pkcs12MacFamily, crlSignatureEvidence, verifyOtsLedger, verifyCombinerBinding } = require('../scripts/verify-pqc.cjs');

// --- minimal DER writer -------------------------------------------------------------------------
function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function tlv(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}
const seq = (...parts) => tlv(0x30, Buffer.concat(parts));
const octet = (buf) => tlv(0x04, buf);
const nul = () => Buffer.from([0x05, 0x00]);
function oid(dotted) {
  const parts = dotted.split('.').map(Number);
  const first = 40 * parts[0] + parts[1];
  const bytes = [first];
  for (const part of parts.slice(2)) {
    const chunk = [];
    let v = part;
    do {
      chunk.unshift(v & 0x7f);
      v = Math.floor(v / 128);
    } while (v > 0);
    for (let i = 0; i < chunk.length - 1; i += 1) chunk[i] |= 0x80;
    bytes.push(...chunk);
  }
  return tlv(0x06, Buffer.from(bytes));
}
const integer = (n) => tlv(0x02, Buffer.from([n]));

// Wrap an authenticated safe into a PFX envelope with the given MAC algorithm options.
// contentInfo is SEQ { data, [0] EXPLICIT OCTET STRING authenticatedSafe }, as OpenSSL writes it.
function buildPfx({ macParts }) {
  const authenticatedSafe = seq(seq(oid('1.2.840.113549.1.7.1'), tlv(0xa0, octet(Buffer.from('synthetic')))));
  const contentInfo = seq(oid('1.2.840.113549.1.7.1'), tlv(0xa0, octet(authenticatedSafe)));
  const macData = seq(...macParts);
  return seq(integer(3), contentInfo, macData);
}

test('48: a PBMAC1 PKCS#12 is read as pbkdf2 + hmac-sha256 with a 32-byte MAC', () => {
  const pfx = buildPfx({
    macParts: [
      seq(seq(oid('1.2.840.113549.1.5.14'), seq(oid('1.2.840.113549.2.9'))), octet(crypto.randomBytes(32))),
      octet(crypto.randomBytes(16)),
      seq(oid('1.2.840.113549.1.5.12'), seq(octet(crypto.randomBytes(16)), integer(2048))),
      seq(oid('1.2.840.113549.2.9')),
    ],
  });
  const evidence = pkcs12MacFamily(pfx);
  assert.equal(evidence.ok, true);
  assert.equal(evidence.family, 'pbmac1');
  assert.equal(evidence.mac, 'pbmac1');
  assert.equal(evidence.digest, '1.2.840.113549.1.5.14');
  assert.equal(evidence.kdf, 'pbkdf2');
  assert.equal(evidence.prf, 'hmac-sha256');
  assert.equal(evidence.macBytes, 32);
});

test('48: a legacy PBKDF2 PKCS#12 is not reported as PBMAC1', () => {
  const pfx = buildPfx({
    macParts: [
      seq(seq(oid('1.2.840.113549.2.9')), octet(crypto.randomBytes(32))),
      octet(crypto.randomBytes(16)),
      integer(2048),
    ],
  });
  const evidence = pkcs12MacFamily(pfx);
  assert.equal(evidence.ok, false);
  assert.equal(evidence.family, 'pkcs12-mac');
  assert.equal(evidence.mac, '1.2.840.113549.2.9');
});

test('48: a real OpenSSL PKCS#12 and CRL are read', () => {
  const openssl = process.platform === 'win32'
    ? 'C:/Program Files/Git/usr/bin/openssl.exe'
    : 'openssl';
  if (!fs.existsSync(openssl)) {
    // The KAT path may run where OpenSSL is only available inside the test image; skip cleanly.
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-p12-'));
  const run = (args) => spawnSync(openssl, args, { cwd: dir, encoding: 'utf8' });
  try {
    run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'k.pem', '-out', 'c.pem',
      '-days', '2', '-subj', '/CN=synthetic']);
    const exported = run(['pkcs12', '-export', '-inkey', 'k.pem', '-in', 'c.pem', '-out', 'a.p12',
      '-passout', 'pass:test', '-macalg', 'sha256']);
    if (exported.status === 0) {
      const evidence = pkcs12MacFamily(fs.readFileSync(path.join(dir, 'a.p12')));
      // OpenSSL's default MAC is PBKDF2 with HMAC-SHA-256; PBMAC1 needs explicit support.
      assert.ok(evidence.macPresent, JSON.stringify(evidence));
      assert.equal(evidence.macBytes, 32);
      assert.ok(['pkcs12-mac', 'pbmac1'].includes(evidence.family));
    }
    const ca = path.join(dir, 'ca');
    run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem',
      '-days', '2', '-subj', '/CN=ca']);
    fs.writeFileSync(path.join(dir, 'index.txt'), '');
    fs.writeFileSync(path.join(dir, 'crlnumber'), '1000\n');
    fs.writeFileSync(path.join(dir, 'openssl.cnf'), [
      '[ca]', 'default_ca = CA_default',
      '[CA_default]', 'database = index.txt', 'crlnumber = crlnumber', 'default_md = sha256',
      'default_crl_days = 10', 'certificate = ca.pem', 'private_key = ca.key',
      'unique_subject = no', '',
    ].join('\n'));
    run(['ca', '-gencrl', '-config', 'openssl.cnf', '-out', 'crl.pem']);
    const pid = spawnSync(openssl, ['crl', '-in', path.join(dir, 'crl.pem'), '-outform', 'DER'],
      { encoding: 'buffer' });
    if (pid.status === 0) {
      const evidence = crlSignatureEvidence(pid.stdout);
      assert.equal(evidence.ok, true, JSON.stringify(evidence));
      assert.match(evidence.signatureOid, /^1\.2\.840\.113549\.1\.1\./);
      assert.equal(evidence.nextUpdatePresent, true);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('47: the combiner binding and the OTS replay detector', () => {
  const parts = {
    kMlkem: crypto.randomBytes(32),
    kX25519: crypto.randomBytes(32),
    cMlkem: crypto.randomBytes(1088),
    cX25519Eph: crypto.randomBytes(32),
    ekMlkem: crypto.randomBytes(1184),
    ekX25519Static: crypto.randomBytes(32),
  };
  const binding = verifyCombinerBinding(parts);
  assert.equal(binding.ok, true);
  assert.equal(binding.controls.orderSwapPreserved, true);
  assert.equal(binding.controls.domainSeparatorUsed, true);
  assert.equal(binding.controls.lengthBound, true);

  assert.equal(verifyOtsLedger([{ index: 0, state: 'settled' }, { index: 1, state: 'settled' }]).ok, true);
  const replay = verifyOtsLedger([{ index: 0, state: 'settled' }, { index: 0, state: 'settled' }]);
  assert.equal(replay.ok, false);
  assert.ok(replay.problems.includes('index-reused'));
  const rewind = verifyOtsLedger([{ index: 3, state: 'settled' }, { index: 1, state: 'settled' }]);
  assert.equal(rewind.ok, false);
  assert.ok(rewind.problems.includes('index-went-backwards'));
});
