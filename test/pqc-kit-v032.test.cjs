'use strict';

// v0.32.0: rules of lib/pqc-kit.cjs that a caller can no longer skip by leaving an option out.
// Inputs are checked before the native PQC check, so those tests also run on Node 22.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const kit = require('../lib/pqc-kit.cjs');
const { inspectSqlSecurity, extractSqlStatements } = require('../lib/sql-scan.cjs');

const native = kit.isNativePqcSupported();
const needsNative = { skip: !native && 'native PQC runtime required' };

function hasCode(code, pattern = /./) {
  return (e) => e instanceof Error && e.code === code && pattern.test(e.message);
}

// Made by lib/pqc-kit.cjs of v0.31.0 for the recipient key below. If one of these stops opening,
// DEKs and backups that users already stored have become unreadable.
const V031_TENANT_DEK = [
  'fHNcmMzKogjjvPevGKUJ3clR5X6G/zTWKEbrzj76W0DdpJ0mDMv+N9u+3RO/tmUIox6w69/9pQ4ZbZooQDQq67J2lnfF9UAI',
  'kZBt2Hw6+KvvI145HZE5cEwOZ1vugfaz4nWPBbW3/k+gU6IgRaJX3+eitHkJC8Mn9GqNO4EZg/vztHHzAUPXpPiGqAPuZ1pB',
  'YYCuZn+Ypl/xaJkc7omcBDGdmqu2NsuBjasvy4YI2dkbMSXY3kEmqjEz04sBOmsFvW+QWx8ypRF2+c2jQjej+tL8+zpf7hJV',
  'DDNGRB0hUCCVTcuhmURwYmmGE9NVhWS2Ka/klTS2/m3Nq20mM0Za69JJ4nDgxaofi4B6EMrkog5iQ3sMHLWfnpKkxk0NFtqw',
  '23NwbOrVgw1/as30yFk7oO+XbI3PJ5LYz1JHo1/motfggFhRXD9fNRrsu2eeA6vDUZPkBqEXnZ84adivobB/OcLlDFu9LqaA',
  'SAvlCVNyDl8DabndATPR5IASQCNfyVgMm7ns6RcTIAiDTQ6JPRHYUGn6MHwRzEz/qVrwzjL6OMymsrKcMh8MXZzMbU+cYcfZ',
  'czV9C/rBLodR2ocd3v85bEz0RbkUG6Vh94m/mokG5tni/iElk1zhr31F1gQQJF8nGawEnwe+UinYQX5InwMnETswVLPp020n',
  'gu8zvZdVkyXVloiNJgphR/heXk0ZLBEMg0BYibYRBvav3OR35qb6oKZhPGlx1BERvUCYDWqEiQVDirPvmK8Q02Kocne3P8hA',
  'Rx5tXH29KzVF/F5Q9pLJJlXAXALg94BJaqC2m/kA/qnFUXm9+EubXC547oh5S+jLXvHXSaGYDqEugHHQ+Yto/A5gLefRC42h',
  'MSSENzH34fNf/cJRcqii7U4/m+nwrcTgIobdicXFt/JY2EIkA10caMwg4Sy/J36SIvff3u5rgz94T2FbVLrGrkR6mzuaisD8',
  'KoYy0ZWYY2Wfp9VZ0HGihdQrzdgq54E7lhp4U/651wG70cTM0jWgVLm18VHK3phvpOT1fiTWlM3m500jiueScIqfbhhPHvyi',
  'fQ2tRPHA/9REzKlIb/ZQWeu0wZBOuJSQJbywxeaGqa5URGrU9Ns5fMTQuQpsNf0A2E/gtLdx4QbPuxF8hGetRoBw/QvxxQZk',
  'bfY0i6NthB8Gwb4/A7P8s/lJkPA/6/WNLp6CqRFo4d6kV8+aurLINX0GHbz3+IS5T/N1ZXpOuBEVt6cj1+ioIJyT/1WOfKmn',
  'De4Q8hPuIXCnuYz9GPWaeQDn1syO4X7R9r2Pom9jNu5EP0qWMWSWR/957Rjc24EOnxeNRpQqRA6F/3XinLO0HWNymhQuI0qM',
  'LJSZjV8lOISocgWza/nDClkfkb9vAUN4iqze/QSof/Zy6JtwgLoUUe/g1TgxhaZuTdLlyY/a5tF83vTVeiLBjlxrf3n2DCMv',
  'CYkc9nQIsPYScZL7KM9kKyXqc2Nc48/8I3G6PJjobVeGpszxWr3WOzX+Jii5VGX+I2S1K9P/7VIsbDK3qaWBYRhF4atTcn07',
  'BuVrpVb8j01H6hKwyae7LkqizlAaD5LQcZzcgewaGDFX46CKBMKazNHkPokQnnQjatDF61yeJc8VdZIYBN+JQSphQUl66j/B',
  '3mibMw==',
].join('');
const V031_BACKUP = [
  'hzdjDNxhxKbasZZzoeatVa1bxMW39gIo0t7rRYnPMVFcAYFOxNbLurjWjGTy86pKJuR4xxEyu5aQn5OOplhblVtiy82Wgmfq',
  '3bCtSkXU2TqKHPhK19U+wta3N3JWkmLtj+QpIA4VV+D3fVibdCCdbWpDfsr4V5RP/+S6ivyRiA6Y5/19dSJkB0+ooTVTwoBV',
  'A6Jqd6PyEvtQukWBn+husvC7GwLeLA3B8krf30yJ0a9qAy3wOlAXDGrHDLnDZXCe0VzzaSmaW8Y3a65SB4oIddjEtK9eyHzc',
  'thrRjJKaV9XZprLFm8a5P1jOj9ot3u+p8k4qbRgOCC8EnsxWpJSy9JEIgphmhD5FnxdIMWDLyd0T8tVnXauAwy5ynMfbn7bC',
  'Kti/lls/lItgYX6+6ZFo0DZJDSWmvrK6ByIfkvpWFsmEAcHceTkcvu8XA2KqLB9T7Bd7W3Z2LTiwly+W64SR6N9ApQPRMd8F',
  'uXq4RTYdea8D2zrc6fZcWr1Lt+moElixN8UwEOMYITlMwBkyY42hgl+Clnu9PhhhaS2YCj+6MlnMCxjJp6fno/m5WqV4N0y/',
  'y+MePEyXU+MYWk3qgwcJoAvKeAeQzcd8whfXvvloOK5lqLrxcyYFZ3TUw1hlX0eVSmBQiC6bfaLj5hLI5eB2DRi9XHNFaGoE',
  'tw2LZewId9vos0odAdfzN8gNNsV118sprIotm7fMtXX5Tx/gNBgYn1gCxmzxUa7DBVZQiJntqEKsnDNU6EaieVKqMd8XQoJz',
  'XxDdxGrYiEllN+t69HFCDJiIBkzbLIPr6A2QAZDrN7N1U6ZLRSjpsZ6Z4p0HVVV5FTotH1Dn3c7173JfksQekZfuzaTDw0GS',
  'mEVLok8C4drj3KXVP0OWWc00izRwEtiNy7UvBy8lQkHNSOii0yurLBWVqVyB/v7mX3La+ZJK/3JZDIMOG5PIgSWVAgWYbn08',
  '32A+D+BzkiYVFlWlAnqpJ4mLX9b8rObiujeEmYca0YvM5yxjo/vxggPTw1MFCRB+TII/LH6cRNjZxzHiD3u0S18tT6dtQCag',
  'OwikXlEQpteZtvOSnz5XaoMpI+FUlEhvYa0T2l34YwBFaYJQTd0aXN62WuusI/WABZUPV3bViWskz8RUaWRyKXYs5g1mRyCM',
  'fDMcPX0HxbfmptDkgq+Dl+8kXbimpM56XKyV2aY7lN4Dd+wYvOEEc6xA3uDyi/TmvsFDgMUXdsaUwhY4ZvKKTtgJtjdo+Eiq',
  'KcHkE6NiBegZiMnppQoQsKlXcEhJmJMBm2bFnfLbup2G3gl764CW2z72nD1KA0wV7nqtZwtKRM3hC0TeIkPUMao7xQAs7aBX',
  'UgvmGPglSpssscxJPan2Bv/7wGsPJSk9F8r5YovhrIG9vhb4h4jqMZRlIGUQnsmlGbX0Eze7ieOs61xfrMLAmMSV98bQbtnr',
  '5YneDxSRSchaev0YMR2tUQMpO1eFrUivSH1w7AHCCDb0+D/6MQgIK5E4Sgn4u+5oRHgxczzwD2NUrGj2VdYsjXKlLzNXOZS7',
  '10WAw7eMi0uEFXGrZYhSF/vps2Vl70ZiVek28HzG3IVBYUyP0fAgw82AQ3sxDgsGvADCs6BU5r1MoE+UuA4BtzctcA5mAdS9',
  'cG71iEaf0ROzitUxrra0ghxea83yT/Q7AhVmJe/qRtOKU+gUo3FA+dWbSkNns9jj6FTeqJUR6H1X+Yh3bO5ji4LxwSp0frG8',
  'MMTypbSuZ3NDdgb08YxGo040b+ICtoFTEEz9a9tVIh0UT38r1A==',
].join('');

// A fixed key made from public text. It protects nothing and is only good for the vectors above.
function v031Recipient() {
  const digest = (alg, text) => crypto.createHash(alg).update(text).digest();
  const mlkemPrivateKey = crypto.createPrivateKey({
    key: digest('sha512', 'npd kit fixture: ml-kem-768 seed'), format: 'raw-seed', asymmetricKeyType: 'ml-kem-768',
  });
  const x25519PrivateKey = crypto.createPrivateKey({
    key: digest('sha256', 'npd kit fixture: x25519 private'), format: 'raw-private', asymmetricKeyType: 'x25519',
  });
  return { variant: 'X25519MLKEM768', mlkemPrivateKey, x25519PrivateKey };
}

function cut(base64, sizes) {
  const all = Buffer.from(base64, 'base64');
  let at = 0;
  return sizes.map((size) => all.subarray(at, (at += size)));
}

function v031Wrapped(parts, keyVersion) {
  const [mlkemCiphertext, x25519EphemeralPublic, iv, ciphertext, authTag, commitTag] = parts;
  return {
    encapsulation: { variant: 'X25519MLKEM768', mlkemCiphertext, x25519EphemeralPublic },
    wrapped: { version: 1, alg: 'AES-256-GCM-CTX', keyVersion, iv, ciphertext, authTag, commitTag },
  };
}

const DEK_PART_SIZES = [1088, 32, 12, 32, 16, 48];

test('tenant DEK wrap and unwrap name the missing or misspelled binding field', async () => {
  const dek = Buffer.alloc(32, 7);
  const good = { tenantId: 'a', epoch: 1, keyId: 'k' };
  const missing = [undefined, null, Number.NaN, Infinity, '', '  ', true, {}, [], ['a'], Symbol('a'), new Date(0), Buffer.from('a')];
  for (const field of ['tenantId', 'epoch', 'keyId']) {
    for (const value of missing) {
      const options = { ...good, [field]: value };
      await assert.rejects(kit.wrapTenantDek({}, dek, options), hasCode('PQC_INVALID_INPUT', new RegExp('^' + field + ' ')));
      assert.throws(() => kit.unwrapTenantDek({}, {}, options), hasCode('PQC_INVALID_INPUT', new RegExp('^' + field + ' ')));
    }
  }
  // The same typo on both sides used to wrap and unwrap under the text "undefined".
  const typo = { tenant_id: 'a', epoch: 1, keyId: 'k' };
  await assert.rejects(kit.wrapTenantDek({}, dek, typo), hasCode('PQC_INVALID_INPUT', /^tenantId /));
  assert.throws(() => kit.unwrapTenantDek({}, {}, typo), hasCode('PQC_INVALID_INPUT', /^tenantId /));
  for (const none of [undefined, null]) {
    await assert.rejects(kit.wrapTenantDek({}, dek, none), hasCode('PQC_INVALID_INPUT', /^tenantId /));
    assert.throws(() => kit.unwrapTenantDek({}, {}, none), hasCode('PQC_INVALID_INPUT', /^tenantId /));
  }
  assert.throws(() => kit.unwrapTenantDek({}, undefined, good), hasCode('PQC_INVALID_CIPHERTEXT'));
  await assert.rejects(kit.wrapBackupArtifact({}, 'x', { backupId: '  ' }), hasCode('PQC_INVALID_INPUT', /^backupId /));
  await assert.rejects(kit.wrapBackupArtifact({}, 'x', { backupId: 'b', createdAt: '  ' }), hasCode('PQC_INVALID_INPUT', /^createdAt /));
  await assert.rejects(kit.wrapBackupArtifact({}, 'x', { backupId: 'b', createdAt: new Date(Number.NaN) }), hasCode('PQC_INVALID_INPUT', /^createdAt /));
});

test('real tenant, epoch and key values round trip and stay bound', needsNative, async () => {
  const kp = await kit.generateHybridKemKeyPair();
  const dek = crypto.randomBytes(32);
  for (const [tenantId, epoch, keyId] of [['a', 1, 'k'], ['a|b', '2026-12', 'k:1'], [0, 0, 0], [7n, 1.5, 'k']]) {
    const wrapped = await kit.wrapTenantDek(kp.publicBundle, dek, { tenantId, epoch, keyId });
    assert.ok(kit.unwrapTenantDek(kp.privateBundle, wrapped, { tenantId, epoch, keyId }).equals(dek));
    // A database gives the same values back as text.
    const asText = { tenantId: String(tenantId), epoch: String(epoch), keyId: String(keyId) };
    assert.ok(kit.unwrapTenantDek(kp.privateBundle, wrapped, asText).equals(dek));
    for (const other of [{ tenantId: 'x' }, { epoch: 'x' }, { keyId: 'x' }]) {
      assert.throws(() => kit.unwrapTenantDek(kp.privateBundle, wrapped, { ...asText, ...other }), hasCode('PQC_COMMITMENT_MISMATCH'));
    }
  }
});

test('DEKs and backups made by v0.31.0 still open', needsNative, async () => {
  const recipient = v031Recipient();
  const dek = crypto.createHash('sha256').update('npd kit fixture: dek').digest();
  const wrapped = v031Wrapped(cut(V031_TENANT_DEK, DEK_PART_SIZES), 'kek-2026-12');
  assert.ok(kit.unwrapTenantDek(recipient, wrapped, { tenantId: 'tenant-7', epoch: 3, keyId: 'kek-2026-12' }).equals(dek));
  assert.throws(
    () => kit.unwrapTenantDek(recipient, wrapped, { tenantId: 'tenant-8', epoch: 3, keyId: 'kek-2026-12' }),
    hasCode('PQC_COMMITMENT_MISMATCH'),
  );

  const parts = cut(V031_BACKUP, [...DEK_PART_SIZES, 12, 29, 16, 48]);
  const [iv, ciphertext, authTag, commitTag] = parts.slice(DEK_PART_SIZES.length);
  const createdAt = '2026-12-01T03:00:00.000Z';
  const backup = {
    schema: 'node-pg-defense/pq-backup-envelope/v1',
    backupId: 'backup-2026-12-01',
    walStartLsn: '0/3000060',
    createdAt,
    wrappedDek: v031Wrapped(parts, 'backup-2026-12-01'),
    payload: { version: 1, alg: 'AES-256-GCM-CTX', keyVersion: createdAt, iv, ciphertext, authTag, commitTag },
  };
  assert.equal(kit.unwrapBackupArtifact(recipient, backup).toString('utf8'), 'PG-WAL-RECORD made by v0.31.0');
});

test('a backup dated with a Date object still opens after JSON storage', needsNative, async () => {
  const kp = await kit.generateHybridKemKeyPair();
  const when = new Date('2026-12-01T03:00:00.000Z');
  const bundle = await kit.wrapBackupArtifact(kp.publicBundle, 'wal', { backupId: 'b', createdAt: when });
  assert.equal(bundle.createdAt, '2026-12-01T03:00:00.000Z');
  assert.equal(kit.unwrapBackupArtifact(kp.privateBundle, fromJson(JSON.stringify(bundle))).toString(), 'wal');
  // v0.31.0 bound the String() text of a Date and kept the Date object in the bundle.
  const old = await kit.wrapBackupArtifact(kp.publicBundle, 'wal', { backupId: 'b', createdAt: String(when) });
  assert.equal(kit.unwrapBackupArtifact(kp.privateBundle, { ...old, createdAt: when }).toString(), 'wal');
});

function fromJson(text) {
  return JSON.parse(text, (key, value) => (value && value.type === 'Buffer' && Array.isArray(value.data) ? Buffer.from(value.data) : value));
}

const DIRECTORY_CONTEXT = 'node-pg-defense/key-directory/v1';

async function directorySetup() {
  const signer = crypto.generateKeyPairSync('ml-dsa-65');
  const kp = await kit.generateHybridKemKeyPair();
  const entry = (extra) => kit.signKeyDirectoryEntry(signer.privateKey, {
    tenantId: 'acme', keyId: 'kek-1', variant: kp.variant, publicKeyFingerprint: kit.keyFingerprintSha256(kp.publicBundle), ...extra,
  });
  const check = (signed, extra) => kit.verifyKeyDirectoryEntry(signer.publicKey, signed, {
    tenantId: 'acme', keyId: 'kek-1', publicKey: kp.publicBundle, ...extra,
  });
  return { signer, kp, entry, check };
}

test('a directory entry is only accepted for the key that will really be used', needsNative, async () => {
  const { signer, kp, entry, check } = await directorySetup();
  const signed = await entry();
  assert.deepEqual(await check(signed), { ok: true, reason: null });

  const reasonOf = async (...args) => {
    const result = await check(...args);
    assert.equal(result.ok, false);
    return result.reason;
  };
  // Each of these three was optional, and an entry for any tenant and any key was accepted without them.
  for (const none of [undefined, null, '', '  ', {}]) {
    assert.equal(await reasonOf(signed, { tenantId: none }), 'expected_tenant_required');
    assert.equal(await reasonOf(signed, { keyId: none }), 'expected_key_id_required');
    assert.equal(await reasonOf(signed, { publicKey: none }), 'public_key_required');
  }
  assert.equal((await kit.verifyKeyDirectoryEntry(signer.publicKey, signed)).reason, 'expected_tenant_required');
  assert.equal((await kit.verifyKeyDirectoryEntry(signer.publicKey, signed, null)).reason, 'expected_tenant_required');
  assert.equal(await reasonOf(signed, { publicKey: kp.mlkem.privateKey }), 'public_key_required');

  // An attacker who swaps the keys also swaps the fingerprint text that travels with them.
  const attacker = await kit.generateHybridKemKeyPair();
  const swapped = { ...attacker.publicBundle, publicKeyFingerprint: kp.publicBundle.publicKeyFingerprint };
  assert.equal(await reasonOf(signed, { publicKey: swapped }), 'fingerprint_mismatch');
  assert.equal(await reasonOf(signed, { publicKey: swapped, publicKeyFingerprint: kp.publicBundle.publicKeyFingerprint }), 'fingerprint_mismatch');
  const halfSwapped = { ...kp.publicBundle, x25519PublicKey: attacker.x25519.publicKey };
  assert.equal(await reasonOf(signed, { publicKey: halfSwapped }), 'fingerprint_mismatch');
  assert.equal(await reasonOf(signed, { publicKeyFingerprint: 'ff' }), 'fingerprint_mismatch');

  assert.equal(await reasonOf(signed, { tenantId: 'other' }), 'tenant_mismatch');
  assert.equal(await reasonOf(signed, { keyId: 'other' }), 'key_id_mismatch');
  assert.equal(await reasonOf(signed, { variant: 'X25519MLKEM1024' }), 'variant_mismatch');
  assert.equal(await reasonOf(await entry({ variant: 'X25519MLKEM1024' })), 'variant_mismatch');
  assert.equal(await reasonOf({ ...signed, tenantId: 'other' }, { tenantId: 'other' }), 'invalid_signature');
  assert.equal(await reasonOf({ ...signed, signatureB64: undefined }), 'missing_signature');
  const stranger = crypto.generateKeyPairSync('ml-dsa-65');
  const foreign = await kit.verifyKeyDirectoryEntry(stranger.publicKey, signed, { tenantId: 'acme', keyId: 'kek-1', publicKey: kp.publicBundle });
  assert.equal(foreign.reason, 'invalid_signature');
});

test('directory entries work for a single KEM key, number ids and stored dates', needsNative, async () => {
  const { signer, kp, entry, check } = await directorySetup();
  const mlkem = kp.mlkem.publicKey;
  const single = await entry({ variant: 'ML-KEM-768', publicKeyFingerprint: kit.keyFingerprintSha256(mlkem), tenantId: 7 });
  assert.deepEqual(await check(single, { publicKey: mlkem, tenantId: 7 }), { ok: true, reason: null });
  assert.deepEqual(await check(single, { publicKey: mlkem, tenantId: '7' }), { ok: true, reason: null });
  // The same raw bytes under another key type are another key.
  const wrongType = await entry({ variant: 'ML-KEM-1024', publicKeyFingerprint: kit.keyFingerprintSha256(mlkem) });
  assert.equal((await check(wrongType, { publicKey: mlkem })).reason, 'variant_mismatch');

  const issuedAt = new Date('2026-12-01T00:00:00.000Z');
  const expiresAt = new Date('2027-03-01T00:00:00.000Z');
  const nowMs = Date.parse('2026-12-16T00:00:00Z');
  const dated = await entry({ issuedAt, expiresAt });
  assert.equal((await check(JSON.parse(JSON.stringify(dated)), { nowMs })).ok, true, 'Date objects survive JSON storage');
  await assert.rejects(entry({ issuedAt: 'not a date' }), hasCode('PQC_INVALID_INPUT', /^issuedAt /));
  await assert.rejects(entry({ expiresAt: new Date(Number.NaN) }), hasCode('PQC_INVALID_INPUT', /^expiresAt /));

  // Entries that v0.31.0 signed: the signed bytes are this exact JSON text.
  const fingerprint = kp.publicBundle.publicKeyFingerprint;
  const oldText = '{"schema":"node-pg-defense/recipient-key-dir/v1","tenantId":"acme","keyId":"kek-1","variant":"X25519MLKEM768",' +
    `"publicKeyFingerprint":"${fingerprint}","issuedAt":"2026-12-01T00:00:00Z","expiresAt":"2027-03-01T00:00:00Z"}`;
  const oldSignature = await kit.signPqAsync(signer.privateKey, oldText, { context: DIRECTORY_CONTEXT });
  const { schema, ...oldFields } = JSON.parse(oldText);
  assert.equal(schema, 'node-pg-defense/recipient-key-dir/v1');
  assert.equal((await check({ ...oldFields, signatureB64: oldSignature.toString('base64') }, { nowMs })).ok, true);
});

test('directory entries from the future are refused beyond five minutes of clock skew', needsNative, async () => {
  const { entry, check } = await directorySetup();
  const nowMs = Date.parse('2026-12-16T00:00:00Z');
  const issuedIn = async (minutes) => check(
    await entry({ issuedAt: new Date(nowMs + minutes * 60_000), expiresAt: new Date(nowMs + 86_400_000) }), { nowMs },
  );
  assert.equal((await issuedIn(-1)).ok, true);
  assert.equal((await issuedIn(5)).ok, true);
  assert.equal((await issuedIn(6)).reason, 'issued_in_future');
  const farFuture = await entry({ issuedAt: '2099-01-01T00:00:00Z', expiresAt: '2099-02-01T00:00:00Z' });
  assert.equal((await check(farFuture)).reason, 'issued_in_future');
  assert.equal((await check(await entry(), { nowMs: null })).ok, false);
  assert.equal((await check(await entry(), { nowMs: Number.NaN })).reason, 'expired_entry');
});

test('wrapTenantDekForDirectoryEntry names a missing field on every runtime', async () => {
  for (const [field, options] of [
    ['tenantId', undefined], ['tenantId', { epoch: 1, keyId: 'k' }], ['epoch', { tenantId: 'a', keyId: 'k' }], ['keyId', { tenantId: 'a', epoch: 1 }],
  ]) {
    await assert.rejects(kit.wrapTenantDekForDirectoryEntry(options), hasCode('PQC_INVALID_INPUT', new RegExp('^' + field + ' ')));
  }
});

test('wrapTenantDekForDirectoryEntry encrypts to the key it checked', needsNative, async () => {
  const { signer, kp, entry } = await directorySetup();
  const attacker = await kit.generateHybridKemKeyPair();
  const dek = crypto.randomBytes(32);
  const binding = { tenantId: 'acme', epoch: '2026-12', keyId: 'kek-1' };
  const call = async (extra) => kit.wrapTenantDekForDirectoryEntry({
    directoryVerifyPublicKey: signer.publicKey, signedEntry: await entry(), recipientPublicBundle: kp.publicBundle, dek, ...binding, ...extra,
  });
  const wrapped = await call();
  assert.deepEqual(Object.keys(wrapped), ['encapsulation', 'wrapped']);
  assert.ok(kit.unwrapTenantDek(kp.privateBundle, wrapped, binding).equals(dek));

  const refused = (reason) => (e) => hasCode('PQC_DIRECTORY_REJECTED', new RegExp(reason))(e) && e.reason === reason;
  await assert.rejects(call({ recipientPublicBundle: attacker.publicBundle }), refused('fingerprint_mismatch'));
  await assert.rejects(call({ recipientPublicBundle: undefined }), refused('public_key_required'));
  await assert.rejects(call({ tenantId: 'other' }), refused('tenant_mismatch'));
  await assert.rejects(call({ signedEntry: undefined }), refused('missing_signature'));
  await assert.rejects(call({ directoryVerifyPublicKey: undefined }), refused('invalid_signature'));
  await assert.rejects(call({ nowMs: Date.parse('2099-01-01T00:00:00Z') }), refused('expired_entry'));

  // The caller's object changes while the signature check is still running.
  const moving = { ...kp.publicBundle };
  const pending = kit.wrapTenantDekForDirectoryEntry({
    directoryVerifyPublicKey: signer.publicKey, signedEntry: await entry(), recipientPublicBundle: moving, dek, ...binding,
  });
  Object.assign(moving, attacker.publicBundle);
  assert.ok(kit.unwrapTenantDek(kp.privateBundle, await pending, binding).equals(dek));
});

// A token with a valid signature and any claims, as a careless or older issuer could make it.
async function signRawJwt(privateKey, payload, header) {
  const part = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const input = `${part({ alg: 'ML-DSA-65', typ: 'JWT', ...header })}.${part(payload)}`;
  return `${input}.${(await kit.signPqAsync(privateKey, input)).toString('base64url')}`;
}

const NOW = 1_800_000_000;

test('verifyPqJwt refuses to work without an expected audience', needsNative, async () => {
  const signer = crypto.generateKeyPairSync('ml-dsa-65');
  const token = await signRawJwt(signer.privateKey, { aud: 'api', exp: NOW + 60 });
  const verify = (audience) => kit.verifyPqJwt(token, signer.publicKey, { algorithms: ['ML-DSA-65'], nowSeconds: NOW, audience });
  for (const audience of [undefined, null, '', '  ', [], [''], ['api', ''], [1], 5, {}, true]) {
    await assert.rejects(verify(audience), hasCode('PQC_AUDIENCE_REQUIRED'));
  }
  await assert.rejects(
    kit.verifyPqJwt(token, signer.publicKey, { algorithms: ['ML-DSA-65'], nowSeconds: NOW, audiance: 'api' }),
    hasCode('PQC_AUDIENCE_REQUIRED'),
  );
  assert.equal((await verify('api')).payload.aud, 'api');
  assert.equal((await verify(['web', 'api'])).payload.aud, 'api');
});

test('verifyPqJwt accepts only tokens for this audience that expire', needsNative, async () => {
  const signer = crypto.generateKeyPairSync('ml-dsa-65');
  const verify = async (payload, options) => kit.verifyPqJwt(await signRawJwt(signer.privateKey, payload), signer.publicKey, {
    algorithms: ['ML-DSA-65'], nowSeconds: NOW, audience: 'api', ...options,
  });
  for (const aud of ['api', ['api'], ['web', 'api']]) {
    assert.deepEqual((await verify({ aud, exp: NOW + 60 })).payload, { aud, exp: NOW + 60 });
  }
  for (const exp of [undefined, null, '1800000060', true, [NOW + 60], {}]) {
    await assert.rejects(verify({ aud: 'api', exp }), hasCode('PQC_INVALID_JWT', /exp/));
  }
  await assert.rejects(verify({ aud: 'api', exp: NOW - 31 }), hasCode('PQC_TOKEN_EXPIRED'));
  for (const aud of [undefined, 'web', ['web'], [], 'API', 'api ', '']) {
    await assert.rejects(verify({ aud, exp: NOW + 60 }), hasCode('PQC_AUDIENCE_MISMATCH'));
  }
  for (const aud of [null, 5, {}, true, ['api', 1], [['api']]]) {
    await assert.rejects(verify({ aud, exp: NOW + 60 }), hasCode('PQC_INVALID_JWT', /aud/));
  }
});

test('an exp that JSON reads as Infinity is not an expiry date', needsNative, async () => {
  const signer = crypto.generateKeyPairSync('ml-dsa-65');
  const part = (text) => Buffer.from(text).toString('base64url');
  const input = `${part('{"alg":"ML-DSA-65"}')}.${part('{"aud":"api","exp":1e999}')}`;
  const token = `${input}.${(await kit.signPqAsync(signer.privateKey, input)).toString('base64url')}`;
  await assert.rejects(
    kit.verifyPqJwt(token, signer.publicKey, { algorithms: ['ML-DSA-65'], audience: 'api' }), hasCode('PQC_INVALID_JWT', /exp/),
  );
});

test('verifyPqJwt checks the signature before it looks at any claim', needsNative, async () => {
  const signer = crypto.generateKeyPairSync('ml-dsa-65');
  const other = crypto.generateKeyPairSync('ml-dsa-65');
  for (const payload of [{ aud: 'web', exp: NOW + 60 }, { aud: 'api' }, { aud: 'api', exp: NOW - 3600 }, {}]) {
    const token = await signRawJwt(other.privateKey, payload);
    await assert.rejects(
      kit.verifyPqJwt(token, signer.publicKey, { algorithms: ['ML-DSA-65'], nowSeconds: NOW, audience: 'api' }),
      hasCode('PQC_INVALID_SIGNATURE'),
    );
  }
});

test('signPqJwt refuses a token without an audience', needsNative, async () => {
  const signer = crypto.generateKeyPairSync('ml-dsa-65');
  const sign = (claims, options) => kit.signPqJwt(claims, signer.privateKey, { nowSeconds: NOW, ...options });
  for (const [claims, options] of [
    [{ sub: 'u' }, {}], [{ aud: '' }, {}], [{ aud: ' ' }, {}], [{ aud: [] }, {}], [{ aud: null }, {}], [{}, { audience: '' }], [{}, { audience: [] }],
  ]) {
    await assert.rejects(sign(claims, options), hasCode('PQC_AUDIENCE_REQUIRED'));
  }
  for (const [claims, options] of [
    [{ aud: 5 }, {}], [{ aud: {} }, {}], [{ aud: ['a', 1] }, {}], [{ aud: ['a', ''] }, {}], [{}, { audience: 5 }],
    [{ aud: 'api' }, { audience: 'web' }], [{ aud: ['api', 'web'] }, { audience: 'api' }], [{ aud: 'api' }, { audience: ['api', 'web'] }],
  ]) {
    await assert.rejects(sign(claims, options), hasCode('PQC_INVALID_INPUT', /aud/));
  }
  for (const [claims, options, aud] of [
    [{ aud: 'api' }, {}, 'api'], [{}, { audience: 'api' }, 'api'], [{ aud: null }, { audience: 'api' }, 'api'],
    [{ aud: 'api' }, { audience: 'api' }, 'api'], [{ aud: ['api', 'web'] }, { audience: ['web', 'api'] }, ['api', 'web']],
    [{ aud: 'api' }, { audience: ['api'] }, 'api'], [{}, { audience: ['api', 'web'] }, ['api', 'web']],
  ]) {
    const { token } = await sign({ sub: 'u', ...claims }, options);
    const { payload } = await kit.verifyPqJwt(token, signer.publicKey, { algorithms: ['ML-DSA-65'], nowSeconds: NOW, audience: 'api' });
    assert.deepEqual(payload, { sub: 'u', aud, iat: NOW, exp: NOW + 900 });
  }
});

test('verifyPqJwt refuses critical header extensions it does not know', needsNative, async () => {
  const signer = crypto.generateKeyPairSync('ml-dsa-65');
  const verify = async (header) => kit.verifyPqJwt(
    await signRawJwt(signer.privateKey, { aud: 'api', exp: NOW + 60 }, header), signer.publicKey,
    { algorithms: ['ML-DSA-65'], nowSeconds: NOW, audience: 'api' },
  );
  for (const crit of [['b64'], ['x'], [], null, 'x']) {
    await assert.rejects(verify({ crit, b64: false }), hasCode('PQC_INVALID_JWT', /critical/));
  }
  assert.equal((await verify({ kid: 'k', x: 1 })).header.x, 1);
});

test('verifyPqJwt checks the issuer when one is asked for', needsNative, async () => {
  const signer = crypto.generateKeyPairSync('ml-dsa-65');
  const verify = async (claims, options) => kit.verifyPqJwt(
    await signRawJwt(signer.privateKey, { aud: 'api', exp: NOW + 60, ...claims }), signer.publicKey,
    { algorithms: ['ML-DSA-65'], nowSeconds: NOW, audience: 'api', ...options },
  );
  assert.equal((await verify({ iss: 'login' }, { issuer: 'login' })).payload.iss, 'login');
  assert.equal((await verify({ iss: 'login' }, { issuer: ['old-login', 'login'] })).payload.iss, 'login');
  assert.equal((await verify({ iss: 'anyone' }, {})).payload.iss, 'anyone');
  for (const iss of ['other', undefined, null, ['login'], 'LOGIN']) {
    await assert.rejects(verify({ iss }, { issuer: 'login' }), hasCode('PQC_ISSUER_MISMATCH'));
  }
  for (const issuer of [undefined, null, '', [], 5, ['login', '']]) {
    await assert.rejects(verify({ iss: 'login' }, { issuer }), hasCode('PQC_INVALID_INPUT', /^issuer /));
  }
});

test('the JWT functions name an option they do not know', needsNative, async () => {
  const signer = crypto.generateKeyPairSync('ml-dsa-65');
  await assert.rejects(kit.signPqJwt({ aud: 'api' }, signer.privateKey, { issuer: 'login' }), hasCode('PQC_INVALID_INPUT', /signPqJwt.*"issuer"/));
  const { token } = await kit.signPqJwt({ aud: 'api' }, signer.privateKey);
  await assert.rejects(
    kit.verifyPqJwt(token, signer.publicKey, { algorithms: ['ML-DSA-65'], audience: 'api', iss: 'login' }),
    hasCode('PQC_INVALID_INPUT', /verifyPqJwt.*"iss"/),
  );
});

test('a token is not accepted on or after its expiry time plus the allowed skew', needsNative, async () => {
  const signer = crypto.generateKeyPairSync('ml-dsa-65');
  const token = await signRawJwt(signer.privateKey, { aud: 'api', exp: NOW });
  const verify = (nowSeconds, maxClockSkewSeconds) => kit.verifyPqJwt(token, signer.publicKey, {
    algorithms: ['ML-DSA-65'], audience: 'api', nowSeconds, maxClockSkewSeconds,
  });
  await verify(NOW - 1, 0);
  await assert.rejects(verify(NOW, 0), hasCode('PQC_TOKEN_EXPIRED'));
  await verify(NOW + 29);
  await assert.rejects(verify(NOW + 30), hasCode('PQC_TOKEN_EXPIRED'));
});

// Looks like a Buffer of the given size to the kit without taking any memory.
function claimedBuffer(length) {
  return Object.create(Buffer.prototype, { length: { value: length } });
}

const TOO_LARGE = 2 ** 31 - 1;
const cell = { table: 't', rowId: '1', column: 'c', keyVersion: 'v1' };

test('data that node:crypto cannot take in one call gets a named error', async () => {
  const dek = Buffer.alloc(32, 7);
  const envelope = kit.encryptEnvelope({ dek, plaintext: 'x', ...cell });
  const tooLarge = hasCode('PQC_INPUT_TOO_LARGE', /2147483647 bytes.*Split the file/);
  assert.throws(() => kit.encryptEnvelope({ dek, plaintext: claimedBuffer(TOO_LARGE), ...cell }), tooLarge);
  assert.throws(() => kit.decryptEnvelope({ dek, envelope: { ...envelope, ciphertext: claimedBuffer(TOO_LARGE) }, ...cell }), tooLarge);
  await assert.rejects(kit.wrapBackupArtifact({}, claimedBuffer(TOO_LARGE), { backupId: 'b' }), tooLarge);
  // One byte less passes the size check. The stand-in has no memory behind it, so another error follows.
  const passesTheCheck = (e) => e.code !== 'PQC_INPUT_TOO_LARGE';
  assert.throws(() => kit.encryptEnvelope({ dek, plaintext: claimedBuffer(TOO_LARGE - 1), ...cell }), passesTheCheck);
});

test('HPKE and signatures name data that is too large', needsNative, async () => {
  const kem = crypto.generateKeyPairSync('ml-kem-768');
  const sealed = kit.hpkeSeal({ recipientPublicKey: kem.publicKey, plaintext: 'x' });
  const tooLarge = hasCode('PQC_INPUT_TOO_LARGE', /Split the file/);
  for (const field of ['plaintext', 'aad', 'info']) {
    assert.throws(() => kit.hpkeSeal({ recipientPublicKey: kem.publicKey, plaintext: 'x', [field]: claimedBuffer(TOO_LARGE) }), tooLarge);
  }
  const open = (extra) => kit.hpkeOpen({ recipientPrivateKey: kem.privateKey, enc: sealed.enc, ciphertext: sealed.ciphertext, ...extra });
  for (const field of ['aad', 'info']) assert.throws(() => open({ [field]: claimedBuffer(TOO_LARGE) }), tooLarge);
  // The 16-byte tag at the end is not passed to the cipher, so the largest message that can be sealed can also be opened.
  assert.throws(() => open({ ciphertext: claimedBuffer(TOO_LARGE + 16) }), tooLarge);
  assert.throws(() => open({ ciphertext: claimedBuffer(TOO_LARGE + 15) }), (e) => e.code !== 'PQC_INPUT_TOO_LARGE');

  const signer = crypto.generateKeyPairSync('ml-dsa-65');
  await assert.rejects(kit.signPqAsync(signer.privateKey, claimedBuffer(TOO_LARGE)), tooLarge);
  await assert.rejects(kit.verifyPqAsync(signer.publicKey, claimedBuffer(TOO_LARGE), Buffer.alloc(3309)), tooLarge);
  assert.equal(await kit.verifyPqAsync(signer.publicKey, 'x', Buffer.alloc(3309)), false);
});

async function signedBackup() {
  const signer = crypto.generateKeyPairSync('ml-dsa-65');
  const kp = await kit.generateHybridKemKeyPair();
  const bundle = await kit.wrapBackupArtifact(kp.publicBundle, 'wal bytes', { backupId: 'b-1', walStartLsn: '0/10', createdAt: '2026-12-01T03:00:00.000Z' });
  const signature = await kit.signBackupArtifact(signer.privateKey, bundle);
  return { signer, kp, bundle, signature, verify: (b, s = signature) => kit.verifyBackupArtifact(signer.publicKey, b, s) };
}

// Every leaf of the bundle as a path of names, for example ['payload', 'iv'].
function leafPaths(value, path = []) {
  if (value === null || typeof value !== 'object' || Buffer.isBuffer(value)) return [path];
  return Object.entries(value).flatMap(([name, inner]) => leafPaths(inner, [...path, name]));
}

function withChangedLeaf(value, path) {
  if (path.length > 0) return { ...value, [path[0]]: withChangedLeaf(value[path[0]], path.slice(1)) };
  if (Buffer.isBuffer(value)) {
    const copy = Buffer.from(value);
    copy[copy.length - 1] ^= 1;
    return copy;
  }
  return typeof value === 'number' ? value + 1 : value + 'x';
}

test('a backup signature covers every field of the bundle', needsNative, async () => {
  const { signer, kp, bundle, signature, verify } = await signedBackup();
  assert.equal(signature.length, 3309);
  assert.equal(await verify(bundle), true);
  assert.equal(await verify(fromJson(JSON.stringify(bundle)), Buffer.from(signature.toString('base64'), 'base64')), true);

  const paths = leafPaths(bundle);
  assert.equal(paths.length, 21, paths.map((p) => p.join('.')).join(' '));
  for (const path of paths) assert.equal(await verify(withChangedLeaf(bundle, path)), false, path.join('.'));
  // The same characters, divided differently between two neighbouring fields.
  assert.equal(await verify({ ...bundle, backupId: 'b-10', walStartLsn: '/10' }), false);

  // Encrypting to the public key alone makes a backup that opens. The signature is what tells it apart.
  const forged = await kit.wrapBackupArtifact(kp.publicBundle, 'DROP TABLE accounts', bundle);
  assert.equal(kit.unwrapBackupArtifact(kp.privateBundle, forged).toString(), 'DROP TABLE accounts');
  assert.equal(await verify(forged), false);
  const stranger = crypto.generateKeyPairSync('ml-dsa-65');
  assert.equal(await verify(bundle, await kit.signBackupArtifact(stranger.privateKey, bundle)), false);
  assert.equal(await kit.verifyBackupArtifact(stranger.publicKey, bundle, signature), false);
  assert.equal(await kit.verifyBackupArtifact(signer.privateKey, bundle, signature), false);

  // The signature stays optional for opening, so backups made by v0.31.0 can still be read.
  assert.equal(kit.unwrapBackupArtifact(kp.privateBundle, bundle).toString(), 'wal bytes');
});

test('an incomplete backup bundle is neither signed nor accepted', needsNative, async () => {
  const { signer, bundle, signature, verify } = await signedBackup();
  const incomplete = [undefined, null, {}, 'text', JSON.parse(JSON.stringify(bundle)), { ...bundle, schema: 'x' }];
  for (const name of Object.keys(bundle)) incomplete.push({ ...bundle, [name]: undefined });
  for (const broken of incomplete) {
    assert.equal(await verify(broken), false);
    await assert.rejects(kit.signBackupArtifact(signer.privateKey, broken), hasCode('PQC_INVALID_CIPHERTEXT', /wrapBackupArtifact/));
  }
  for (const none of [null, '', signature.toString('base64'), Buffer.alloc(0), {}]) assert.equal(await verify(bundle, none), false);
  assert.equal(await kit.verifyBackupArtifact(signer.publicKey, bundle), false);

  // 2 ** 32 does not even fit into the length field in front of the bytes.
  for (const size of [TOO_LARGE - 1, 2 ** 32]) {
    const big = { ...bundle, payload: { ...bundle.payload, ciphertext: claimedBuffer(size) } };
    await assert.rejects(kit.signBackupArtifact(signer.privateKey, big), hasCode('PQC_INPUT_TOO_LARGE', /Split the file/));
    await assert.rejects(verify(big), hasCode('PQC_INPUT_TOO_LARGE'));
  }
});

test('the signed backup bytes and their FIPS 204 context stay as they were released', needsNative, async () => {
  const { signer, bundle, verify } = await signedBackup();
  const { encapsulation, wrapped } = bundle.wrappedDek;
  const envelope = (e) => ['1', 'AES-256-GCM-CTX', e.keyVersion, e.iv, e.ciphertext, e.authTag, e.commitTag];
  const bytes = Buffer.concat([
    'node-pg-defense/pq-backup-envelope/v1', 'b-1', '0/10', '2026-12-01T03:00:00.000Z',
    'X25519MLKEM768', encapsulation.mlkemCiphertext, encapsulation.x25519EphemeralPublic, ...envelope(wrapped), ...envelope(bundle.payload),
  ].flatMap((field) => {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(Buffer.byteLength(field));
    return [length, Buffer.from(field)];
  }));
  const context = 'node-pg-defense/backup-artifact/v1';
  assert.equal(await verify(bundle, await kit.signPqAsync(signer.privateKey, bytes, { context })), true);
  // A signature the same key made for another purpose does not count.
  for (const other of [undefined, '', DIRECTORY_CONTEXT]) {
    assert.equal(await verify(bundle, await kit.signPqAsync(signer.privateKey, bytes, { context: other })), false);
  }
});

const beforeNode24 = Number(process.versions.node.split('.')[0]) < 24;
test('the backup signature functions refuse a runtime without native signatures', { skip: !beforeNode24 && 'only for Node.js before 24' }, async () => {
  await assert.rejects(kit.signBackupArtifact({}, {}), hasCode('PQC_UNSUPPORTED_RUNTIME'));
  await assert.rejects(kit.verifyBackupArtifact({}, {}, Buffer.alloc(1)), hasCode('PQC_UNSUPPORTED_RUNTIME'));
});

function cacheWithClock(options) {
  const clock = { now: 1_000 };
  const cache = new kit.ZeroizingDekCache({ ttlMs: 500, now: () => clock.now, ...options });
  return { clock, cache };
}

test('expired DEKs are wiped without anybody asking for them', () => {
  const dek = Buffer.alloc(32, 7);
  for (const [name, touch] of [
    ['set', (cache) => cache.set('other', dek)], ['get', (cache) => cache.get('other')], ['size', (cache) => cache.size],
  ]) {
    const { clock, cache } = cacheWithClock();
    cache.set('k1', dek);
    const stored = cache._map.get('k1').dek;
    clock.now = 1_499;
    touch(cache);
    assert.ok(stored.equals(dek), name + ' keeps a key that has not expired');
    clock.now = 1_500;
    touch(cache);
    assert.ok(stored.equals(Buffer.alloc(32)), name + ' wipes an expired key');
    assert.equal(cache._map.has('k1'), false);
  }
  assert.ok(dek.equals(Buffer.alloc(32, 7)), 'the caller keeps its own buffer');
});

test('wiping expired DEKs leaves the others alone, whatever their order of use', () => {
  const { clock, cache } = cacheWithClock();
  const dek = (n) => Buffer.alloc(32, n);
  cache.set('first', dek(1));
  clock.now = 1_200;
  cache.set('second', dek(2));
  clock.now = 1_300;
  cache.set('third', dek(3));
  cache.get('first'); // now the most recently used, still the first to expire
  clock.now = 1_500;
  assert.equal(cache.size, 2);
  assert.equal(cache.get('first'), null);
  assert.ok(cache.get('second').equals(dek(2)));
  clock.now = 1_700;
  assert.equal(cache.get('second'), null);
  assert.ok(cache.get('third').equals(dek(3)));
  cache.set('third', dek(4)); // replacing a key starts its time again
  clock.now = 2_199;
  assert.ok(cache.get('third').equals(dek(4)));
  clock.now = Number.NaN;
  assert.equal(cache.get('third'), null, 'a broken clock wipes instead of keeping');
  assert.equal(cache.wipedCount, 4);
});

test('the DEK cache still evicts the least recently used key and hands out copies', () => {
  const { cache } = cacheWithClock({ maxEntries: 2 });
  cache.set('a', Buffer.alloc(32, 1));
  cache.set('b', Buffer.alloc(32, 2));
  const copy = cache.get('a');
  cache.set('c', Buffer.alloc(32, 3));
  assert.equal(cache.get('b'), null);
  copy.fill(0);
  assert.ok(cache.get('a').equals(Buffer.alloc(32, 1)));
  assert.equal(cache.delete('a'), true);
  assert.equal(cache.delete('a'), false);
  assert.equal(cache.size, 1);
});

test('a real DEK cache wipes on its own timer, and clear and dispose stop it', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  const cache = new kit.ZeroizingDekCache({ ttlMs: 1_000 });
  const keep = (id) => {
    cache.set(id, Buffer.alloc(32, 7));
    return cache._map.get(id).dek;
  };
  const wiped = (dek) => dek.equals(Buffer.alloc(32));
  const first = keep('first');
  t.mock.timers.tick(600);
  const second = keep('second');
  t.mock.timers.tick(399);
  assert.equal(wiped(first), false);
  t.mock.timers.tick(1);
  assert.equal(wiped(first), true, 'wiped by the timer: nobody touched the cache');
  assert.equal(wiped(second), false);
  t.mock.timers.tick(600);
  assert.equal(wiped(second), true, 'the timer goes on while keys are left');

  const third = keep('third');
  cache.clear();
  assert.equal(wiped(third), true);
  const fourth = keep('fourth');
  assert.ok(cache.get('fourth').equals(Buffer.alloc(32, 7)), 'clear leaves a usable cache');
  cache.dispose();
  assert.equal(wiped(fourth), true);
  assert.equal(cache.size, 0);
  assert.equal(cache.get('fourth'), null);
  assert.throws(() => cache.set('fifth', Buffer.alloc(32, 7)), hasCode('PQC_CACHE_DISPOSED'));
  cache.dispose();
});

test('a time to live longer than a timer can wait does not wipe early', (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  const cache = new kit.ZeroizingDekCache({ ttlMs: 2 ** 31 + 5_000 });
  cache.set('k', Buffer.alloc(32, 7));
  const stored = cache._map.get('k').dek;
  t.mock.timers.tick(2 ** 31 - 1);
  assert.equal(stored[0], 7);
  t.mock.timers.tick(5_001);
  assert.equal(stored[0], 0);
});

test('the DEK cache timer works in real time and does not keep the process alive', () => {
  const run = (ttlMs, waitMs) => {
    const script = [
      'const { ZeroizingDekCache } = require(process.argv[1]);',
      'const cache = new ZeroizingDekCache({ ttlMs: ' + ttlMs + ' });',
      "cache.set('k', Buffer.alloc(32, 7));",
      "const stored = cache._map.get('k').dek;",
      'const end = Date.now() + ' + waitMs + ';',
      '(function wait() { if (stored[0] !== 0 && Date.now() < end) setTimeout(wait, 5); })();',
      "process.on('exit', () => console.log(stored[0]));",
    ].join('\n');
    return spawnSync(process.execPath, ['-e', script, require.resolve('../lib/pqc-kit.cjs')], { encoding: 'utf8', timeout: 60_000 });
  };
  const wiped = run(20, 30_000);
  assert.equal(wiped.status, 0, wiped.stderr);
  assert.equal(wiped.stdout.trim(), '0', 'wiped by the timer');
  // An hour left on the clock: if the timer held the process, this would run into the 60 s limit.
  const ended = run(3_600_000, 0);
  assert.equal(ended.status, 0, String(ended.error || ended.stderr));
  assert.equal(ended.stdout.trim(), '7', 'the process ended before the key expired');
});

test('the DEK cache refuses options it cannot use', () => {
  for (const options of [{ maxEntries: 0 }, { maxEntries: 1.5 }, { ttlMs: 0 }, { ttlMs: Number.NaN }, { ttlMs: Infinity }, { now: null }, { now: 5 }]) {
    assert.throws(() => new kit.ZeroizingDekCache(options), hasCode('PQC_INVALID_INPUT'));
  }
});

test('visibly broken seeds are refused, and the check does not claim more than that', () => {
  const bytes = (length, f) => Buffer.from(Array.from({ length }, (_, i) => f(i) & 0xff));
  const check = (seed, asymmetricKeyType = seed.length === 64 ? 'ml-kem-768' : 'ml-dsa-65') => kit.assertSeedEntropy(seed, { asymmetricKeyType });
  const half = crypto.randomBytes(32);
  for (const [name, seed, reason] of [
    ['0..63', bytes(64, (i) => i), /counts up/], ['200..263', bytes(64, (i) => i + 200), /counts up/], ['63..0', bytes(64, (i) => 63 - i), /counts down/],
    ['0..31', bytes(32, (i) => i), /counts up/], ['abcdefgh x 8', Buffer.from('abcdefgh'.repeat(8)), /8-byte pattern/],
    ['the same half twice', Buffer.concat([half, half]), /32-byte pattern/], ['a 24-byte pattern, last one cut off', bytes(64, (i) => (i % 24) * 9), /24-byte pattern/],
    ['zeros', Buffer.alloc(64), /all-zero/],
  ]) {
    assert.throws(() => check(seed), hasCode('PQC_DEGENERATE_SEED', reason), name);
  }
  // The codes for the older cases stay the same.
  assert.throws(() => check(Buffer.alloc(64, 0x11)), hasCode('PQC_LOW_ENTROPY_SEED'));
  assert.throws(() => check(bytes(64, (i) => i % 2)), hasCode('PQC_LOW_ENTROPY_SEED'));

  for (let i = 0; i < 200; i++) assert.equal(check(crypto.randomBytes(i % 2 ? 64 : 32)).length, i % 2 ? 64 : 32);
  // Predictable, but not visibly broken: the check passes it, and the documentation says so.
  assert.equal(check(crypto.createHash('sha512').update('password').digest()).length, 64);
  assert.equal(check(bytes(64, (i) => i * 3)).distinctBytes, 64);
});

// Column names per table, read from the generated SQL.
function ddlColumns(ddl) {
  const tables = {};
  for (const [, name, body] of ddl.matchAll(/CREATE TABLE IF NOT EXISTS \w+\.(\w+) \(\n([\s\S]*?)\n\);/g)) {
    tables[name] = body.split('\n').map((line) => line.trim().split(' ')[0]).filter((word) => /^[a-z]/.test(word));
  }
  return tables;
}

test('the PostgreSQL tables have a column for everything the kit returns', () => {
  const tables = ddlColumns(kit.buildPg18PqcDdl());
  assert.deepEqual(Object.keys(tables), ['pqc_key_lifecycle', 'pqc_recipient_keys', 'pqc_envelopes']);
  for (const column of [
    'tenant_id', 'key_id', 'epoch', 'kem_variant', 'mlkem_ciphertext', 'x25519_ephemeral_public',
    'wrap_version', 'wrap_alg', 'wrap_iv', 'wrapped_dek', 'wrap_auth_tag', 'wrap_commit_tag', 'public_key_fingerprint', 'state', 'retire_after',
  ]) assert.ok(tables.pqc_key_lifecycle.includes(column), column);
  for (const column of [
    'tenant_id', 'key_id', 'epoch', 'table_name', 'row_id', 'column_name', 'key_version', 'envelope_version', 'alg', 'iv', 'ciphertext', 'auth_tag', 'commit_tag',
  ]) assert.ok(tables.pqc_envelopes.includes(column), column);
  for (const column of ['kem_variant', 'public_key', 'public_key_fingerprint', 'directory_sig', 'issued_at', 'expires_at']) {
    assert.ok(tables.pqc_recipient_keys.includes(column), column);
  }
  const ddl = kit.buildPg18PqcDdl({ schema: 'app', tablePrefix: 'x' });
  // Tenant and key together: a row of one tenant cannot point at a key of another.
  assert.match(ddl, /FOREIGN KEY \(tenant_id, key_id, epoch\) REFERENCES app\.x_key_lifecycle \(tenant_id, key_id, epoch\)/);
  assert.match(ddl, /WHEN 'X25519MLKEM768' THEN 1088 WHEN 'X25519MLKEM1024' THEN 1568 END/);
  assert.match(ddl, /WHEN 'X25519MLKEM768' THEN 1216 WHEN 'ML-KEM-768' THEN 1184 WHEN 'X25519MLKEM1024' THEN 1600 WHEN 'ML-KEM-1024' THEN 1568 END/);
  assert.deepEqual(inspectSqlSecurity(extractSqlStatements(ddl), ddl.split('\n'), 'migrations/001.sql'), []);
});

test('the PostgreSQL trigger allows exactly the changes canTransitionKeyState allows', () => {
  const ddl = kit.buildPg18PqcDdl();
  const allowed = new Set();
  for (const [, from, list] of ddl.matchAll(/OLD\.state = '(\w+)' AND NEW\.state IN \(([^)]*)\)/g)) {
    for (const [, to] of list.matchAll(/'(\w+)'/g)) allowed.add(from + ' ' + to);
  }
  assert.equal(allowed.size, 5);
  for (const from of kit.KEY_LIFECYCLE_STATES) {
    for (const to of kit.KEY_LIFECYCLE_STATES) {
      assert.equal(allowed.has(from + ' ' + to), kit.canTransitionKeyState(from, to), from + ' -> ' + to);
    }
  }
  assert.match(ddl, /BEFORE UPDATE ON pqc_vault\.pqc_key_lifecycle\n {2}FOR EACH ROW WHEN \(OLD\.state IS DISTINCT FROM NEW\.state\)/);
});

test('verify-pqc says which results are built-in examples and which checks did not run', () => {
  const cli = path.join(__dirname, '..', 'scripts', 'verify-pqc.cjs');
  const run = spawnSync(process.execPath, [cli, '--runtime', '--json'], { encoding: 'utf8', timeout: 120_000 });
  const report = JSON.parse(run.stdout);
  const byDefect = Object.fromEntries(report.defectClasses.map((entry) => [entry.defect, entry]));
  assert.equal(byDefect['tls-key-exchange'].observation, 'measured');
  assert.equal(byDefect['tls-key-exchange'].status, 'not-run');
  assert.equal(byDefect['stored-signature'].status, 'not-run');
  assert.equal(byDefect['runtime-state'].status, native ? 'pass' : 'fail');
  assert.equal(byDefect['service-certificate'].status, 'not-observed');
  if (native) {
    const { checks } = report.runtime;
    assert.equal(checks.revokedKeyLedger.scope, 'built-in-example');
    assert.equal(checks.combinerBinding.otsLedgerScope, 'built-in-example');
    assert.equal(checks.pqcKit.ok, true);
  }
});

const NOT_AUDITED = 'This kit has not been audited by an outside cryptographer.';

test('the kit and its document say first that nobody outside has audited them', () => {
  const source = fs.readFileSync(require.resolve('../lib/pqc-kit.cjs'), 'utf8');
  assert.equal(source.split(/\r?\n/).find((line) => line.startsWith('//')), '// ' + NOT_AUDITED);
  const doc = fs.readFileSync(path.join(__dirname, '..', 'docs', 'pqc-kit.md'), 'utf8');
  const [title, first] = doc.split(/\r?\n/).filter((line) => line.trim());
  assert.match(title, /^# /);
  assert.ok(first.includes(NOT_AUDITED), first);
  for (const name of Object.keys(kit)) assert.ok(doc.includes('`' + name + '`'), 'docs/pqc-kit.md does not explain ' + name);
});

// Stand-in for the pg driver: keeps rows in memory and knows only the statements of the document.
// It takes the column names from the generated SQL, so a column that does not exist is an error.
function pgStandIn(target, ourKit) {
  const tables = {};
  const fail = (code, message) => Object.assign(new Error(message), { code });
  const names = (text) => text.split(',').map((name) => name.trim());
  target.Client = class Client {
    async connect() {}
    async end() {}
    async query(text, values = []) {
      if (text.startsWith('CREATE SCHEMA')) {
        for (const [, name, body] of text.matchAll(/CREATE TABLE IF NOT EXISTS ([\w.]+) \(\n([\s\S]*?)\n\);/g)) {
          tables[name] = { columns: new Set(body.split('\n').map((line) => line.trim().split(' ')[0])), rows: [] };
        }
        return { rows: [] };
      }
      const [, verb, name] = text.match(/^\s*(INSERT INTO|SELECT \* FROM|UPDATE) ([\w.]+)/);
      const table = tables[name];
      const value = (placeholder) => values[Number(placeholder.trim().slice(1)) - 1];
      const known = (column) => {
        if (!table.columns.has(column)) throw fail('42703', 'column ' + column + ' does not exist');
        return column;
      };
      if (verb === 'INSERT INTO') {
        const [, columns, placeholders] = text.match(/\(([^)]+)\)\s*VALUES \(([^)]+)\)\s*$/);
        const cells = names(placeholders).map(value);
        if (cells.length !== values.length || cells.length !== names(columns).length || cells.includes(undefined)) throw fail('42601', 'wrong number of values');
        table.rows.push(Object.fromEntries(names(columns).map((column, i) => [known(column), cells[i]])));
        return { rows: [] };
      }
      const conditions = text.split('WHERE')[1].split('AND').map((part) => part.split('='));
      const rows = table.rows.filter((row) => conditions.every(([column, placeholder]) => row[known(column.trim())] === value(placeholder)));
      if (verb === 'UPDATE') {
        const state = value(text.match(/SET state = (\$\d+)/)[1]);
        for (const row of rows) {
          if (row.state !== state && !ourKit.canTransitionKeyState(row.state, state)) throw fail('23514', 'state change refused');
          row.state = state;
        }
      }
      return { rows };
    }
  };
}

// Stand-in for the v0.31.0 kit with the strings that version bound, missing values included.
function v031StandIn(target, ourKit) {
  const domain = 'node-pg-defense/tenant-dek-wrap/v1';
  const cell = ({ tenantId, epoch, keyId }) => ({ table: 'tenant_deks', rowId: tenantId + ':' + epoch, column: 'wrapped_dek', keyVersion: String(keyId) });
  const info = ({ tenantId, epoch, keyId }) => [tenantId, epoch, keyId].map(String).join('|');
  target.wrapTenantDek = async (bundle, dek, options) => {
    const { encapsulation, sharedKey } = await ourKit.hybridEncapsulate(bundle, { domain, info: info(options) });
    return { encapsulation, wrapped: ourKit.encryptEnvelope({ dek: sharedKey, plaintext: dek, ...cell(options) }) };
  };
  target.unwrapTenantDek = (bundle, { encapsulation, wrapped }, options) => ourKit.decryptEnvelope({
    dek: ourKit.hybridDecapsulate(bundle, encapsulation, { domain, info: info(options) }), envelope: wrapped, ...cell(options),
  });
}

// Loads the blocks one after the other: the next one starts when the one before has nothing left to do.
function runBlocks(count) {
  let next = 1;
  process.on('beforeExit', () => {
    if (next > count) return;
    console.log('block ' + next);
    require('./block-' + next + '.cjs');
    next += 1;
    setImmediate(() => {});
  });
}

test('every code block in docs/pqc-kit.md runs', needsNative, (t) => {
  const doc = fs.readFileSync(path.join(__dirname, '..', 'docs', 'pqc-kit.md'), 'utf8').replace(/\r\n/g, '\n');
  const blocks = [...doc.matchAll(/^```(\w*)\n([\s\S]*?)^```$/gm)];
  assert.equal(doc.match(/^```/gm).length, blocks.length * 2);
  assert.deepEqual(blocks.map(([, language]) => language), Array(6).fill('js'), 'a block in another language would not be tested');

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-pqc-kit-doc-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.mkdirSync(path.join(dir, 'node_modules', 'pg'), { recursive: true });
  fs.copyFileSync(require.resolve('../lib/pqc-kit.cjs'), path.join(dir, 'pqc-kit.cjs'));
  const standIn = (make, kitPath) => '(' + make + ')(module.exports, require(' + JSON.stringify(kitPath) + '));\n';
  fs.writeFileSync(path.join(dir, 'node_modules', 'pg', 'index.js'), standIn(pgStandIn, '../../pqc-kit.cjs'));
  fs.writeFileSync(path.join(dir, 'pqc-kit-v0.31.0.cjs'), standIn(v031StandIn, './pqc-kit.cjs'));
  blocks.forEach(([, , code], i) => fs.writeFileSync(path.join(dir, 'block-' + (i + 1) + '.cjs'), code));
  fs.writeFileSync(path.join(dir, 'run.cjs'), '(' + runBlocks + ')(' + blocks.length + ');\n');

  const run = spawnSync(process.execPath, ['run.cjs'], { cwd: dir, encoding: 'utf8', timeout: 120_000 });
  assert.equal(run.status, 0, run.stdout + run.stderr);
  assert.deepEqual(run.stdout.trim().split(/\r?\n/), blocks.map((_, i) => 'block ' + (i + 1)));
});
