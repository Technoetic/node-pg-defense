'use strict';

// v0.32.0: rules of lib/pqc-kit.cjs that a caller can no longer skip by leaving an option out.
// Inputs are checked before the native PQC check, so those tests also run on Node 22.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const kit = require('../lib/pqc-kit.cjs');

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
