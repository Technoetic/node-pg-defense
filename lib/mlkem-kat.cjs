'use strict';

const { createPrivateKey } = require('node:crypto');

// RFC 9935 §§3, 6. Each OID is 2.16.840.1.101.3.4.4 followed by its
// parameter set identifier. AlgorithmIdentifier parameters must be absent.
const PARAMETER_SETS = new Map([
  ['ml-kem-512',  { keySize: 1632, oidSuffix: 1 }],
  ['ml-kem-768',  { keySize: 2400, oidSuffix: 2 }],
  ['ml-kem-1024', { keySize: 3168, oidSuffix: 3 }],
]);
const VERSION = Buffer.from([0x02, 0x01, 0x00]);
const ALGORITHM_PREFIX = Buffer.from('300b06096086480165030404', 'hex');

// All expanded keys and their containing structures have two-byte DER lengths.
function expandedKeyHeader(tag, length) {
  return Buffer.from([tag, 0x82, length >>> 8, length & 0xff]);
}

function importExpandedMlKemPrivateKey(parameterSet, expandedPrivateKey) {
  const params = typeof parameterSet === 'string' && PARAMETER_SETS.get(parameterSet.toLowerCase());
  if (!params) throw new TypeError('Unsupported ML-KEM parameter set');
  if (!Buffer.isBuffer(expandedPrivateKey) || expandedPrivateKey.length !== params.keySize) {
    throw new TypeError('Invalid ML-KEM expanded key size or encoding');
  }

  // OneAsymmetricKey v1, wrapping the RFC 9935 expandedKey OCTET STRING
  // inside the privateKey OCTET STRING. Encode once so the copy can be erased.
  const algorithm = Buffer.concat([ALGORITHM_PREFIX, Buffer.from([params.oidSuffix])]);
  const innerHeader = expandedKeyHeader(0x04, params.keySize);
  const privateKeySize = innerHeader.length + params.keySize;
  const outerHeader = expandedKeyHeader(0x04, privateKeySize);
  const sequenceSize = VERSION.length + algorithm.length + outerHeader.length + privateKeySize;
  const der = Buffer.concat([
    expandedKeyHeader(0x30, sequenceSize), VERSION, algorithm, outerHeader, innerHeader, expandedPrivateKey,
  ]);
  try {
    return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  } finally {
    der.fill(0);
  }
}

module.exports = { importExpandedMlKemPrivateKey };
