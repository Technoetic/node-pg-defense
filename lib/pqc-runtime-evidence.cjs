'use strict';

const tls = require('node:tls');

// Upstream release ranges, inclusive of patch 0 and exclusive of the fixed patch.
// https://openssl-library.org/news/vulnerabilities-3.5/#CVE-2026-35190
const FIXED_PATCH = new Map([['3.5', 10], ['4.0', 4], ['4.1', 1]]);
const RELEASE_VERSION = /^(\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:\+quic)?$/;
const TLS_VERSIONS = new Set(['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3']);

function classifyOpenSsl35190Version(version) {
  const parsed = typeof version === 'string' && RELEASE_VERSION.exec(version);
  if (!parsed) return 'unknown';
  const fixed = FIXED_PATCH.get(`${parsed[1]}.${parsed[2]}`);
  return fixed !== undefined && Number(parsed[3]) < fixed ? 'within-listed-range' : 'outside-listed-ranges';
}

function collectPqcRuntimeEvidence() {
  const min = tls.DEFAULT_MIN_VERSION;
  const max = tls.DEFAULT_MAX_VERSION;
  const group = tls.DEFAULT_ECDH_CURVE;
  let groupSelection = 'unknown';
  if (typeof group === 'string' && group.length > 0) {
    groupSelection = group === 'auto' ? 'auto' : 'explicit';
  }
  const openssl = process.versions.openssl;
  return {
    node: process.versions.node,
    openssl: openssl || null,
    tls: {
      scope: 'process-defaults',
      defaultMinVersion: TLS_VERSIONS.has(min) ? min : 'unknown',
      defaultMaxVersion: TLS_VERSIONS.has(max) ? max : 'unknown',
      defaultGroupSelection: groupSelection,
    },
    advisory: {
      id: 'CVE-2026-35190',
      source: 'https://openssl-library.org/news/vulnerabilities-3.5/#CVE-2026-35190',
      upstreamAffectedReleases: Array.from(FIXED_PATCH, ([branch, patch]) => ({
        from: `${branch}.0`, before: `${branch}.${patch}`,
      })),
      upstreamVersionRange: classifyOpenSsl35190Version(openssl),
      appliesTo: 'TLS 1.3 servers configured with the Suite B certificate flag',
      suiteBCertificateFlag: 'unknown',
      vendorBackport: 'unknown',
    },
  };
}

module.exports = { classifyOpenSsl35190Version, collectPqcRuntimeEvidence };
