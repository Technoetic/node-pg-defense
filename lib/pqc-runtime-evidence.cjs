'use strict';

const tls = require('node:tls');

// Advisory snapshot vintage (data_vintage pattern): verified against OpenSSL upstream
// security advisories (through 2026-12-22), OpenJS Node.js Dec 2026 security releases,
// KISA KNVD, and the 2026-12-30 USG Follow-Up PQC Joint Statement.
const ADVISORY_BASELINE_AS_OF = '2026-12-30';

// Upstream OpenSSL release ranges, inclusive of patch 0 and exclusive of the fixed patch.
const FIXED_PATCH_35190 = new Map([['3.5', 10], ['4.0', 4], ['4.1', 1]]);
const FIXED_PATCH_DEC22 = new Map([['3.0', 25], ['3.5', 11], ['4.0', 5], ['4.1', 2]]);

const OPENSSL_ADVISORIES = Object.freeze([
  Object.freeze({
    id: 'CVE-2026-2673',
    source: 'https://openssl-library.org/news/vulnerabilities-3.5/#CVE-2026-2673',
    fixedByBranch: new Map([['3.5', 6], ['3.6', 2]]),
    appliesTo: 'TLS 1.3 servers whose group configuration interpolates the DEFAULT keyword (flattens PQC tuples and can silently downgrade to classical groups)',
  }),
  Object.freeze({
    id: 'CVE-2026-34182',
    source: 'https://openssl-library.org/news/vulnerabilities-3.5/#CVE-2026-34182',
    fixedByBranch: new Map([['3.0', 21], ['3.4', 6], ['3.5', 7], ['3.6', 3], ['4.0', 1]]),
    appliesTo: 'CMS AuthEnvelopedData processing permitting non-AEAD ciphers or truncated authentication tags',
  }),
  Object.freeze({
    id: 'CVE-2026-54872',
    source: 'https://openssl-library.org/news/vulnerabilities-3.5/#CVE-2026-54872',
    fixedByBranch: new Map([['3.5', 9], ['3.6', 5], ['4.0', 3]]),
    appliesTo: 'Generic elliptic-curve scalar multiplication timing side-channel for ECDSA/SM2 on non-NIST curves (e.g. Brainpool; NIST P-256/P-384/P-521 dedicated paths unaffected)',
  }),
  Object.freeze({
    id: 'CVE-2026-88823',
    source: 'https://openssl-library.org/news/vulnerabilities-3.5/#CVE-2026-88823',
    fixedByBranch: new Map([['3.5', 10], ['4.0', 4], ['4.1', 1]]),
    appliesTo: 'AES-GCM-SIV callers performing incremental AAD updates that include a zero-length AAD chunk',
  }),
  Object.freeze({
    id: 'CVE-2026-35190',
    source: 'https://openssl-library.org/news/vulnerabilities-3.5/#CVE-2026-35190',
    fixedByBranch: FIXED_PATCH_35190,
    appliesTo: 'TLS 1.3 servers configured with the Suite B certificate flag',
  }),
  Object.freeze({
    id: 'CVE-2026-120665',
    source: 'https://openssl-library.org/news/secadv/20261201.txt',
    fixedByBranch: new Map([['4.0', 4], ['4.1', 1]]),
    appliesTo: 'TLS 1.3 clients using Encrypted Client Hello (ECH) after a HelloRetryRequest rejecting ECH',
  }),
  Object.freeze({
    id: 'CVE-2026-120666',
    source: 'https://openssl-library.org/news/secadv/20261201.txt',
    fixedByBranch: FIXED_PATCH_35190,
    appliesTo: 'AES-SIV silently ignores Additional Authenticated Data (AAD) supplied after plaintext (fixed 3.5.10 / 4.0.4 / 4.1.1)',
  }),
  Object.freeze({
    id: 'CVE-2026-84786',
    source: 'https://openssl-library.org/news/secadv/20261201.txt',
    fixedByBranch: new Map([['3.0', 24], ['3.5', 10], ['4.0', 4], ['4.1', 1]]),
    appliesTo: 'DANE-enabled TLS clients processing unusual certificate and TLSA record combinations (NULL pointer dereference DoS; KISA KNVD 2026-12-01)',
  }),
  // KISA KNVD OpenSSL 공지 2026-12-02 (id=6b0fcbadfb29608ce113ce04), fixed in 3.5.10 / 4.0.4 / 4.1.1.
  // CVE-2026-120667 and CVE-2026-123780 affect only 4.0 and 4.1 (not the 3.5 branch).
  Object.freeze({
    id: 'CVE-2026-95691',
    source: 'https://knvd.krcert.or.kr/info/vuln/notice/detail?id=6b0fcbadfb29608ce113ce04',
    fixedByBranch: FIXED_PATCH_35190,
    appliesTo: 'Retransmitted QUIC CRYPTO frames can cause DoS or one-byte disclosure (CWE-416; KISA KNVD 2026-12-02, fixed 3.5.10 / 4.0.4 / 4.1.1)',
  }),
  Object.freeze({
    id: 'CVE-2026-95692',
    source: 'https://knvd.krcert.or.kr/info/vuln/notice/detail?id=6b0fcbadfb29608ce113ce04',
    fixedByBranch: FIXED_PATCH_35190,
    appliesTo: 'Out-of-bounds read and incorrect IV length handling in AES-GCM-SIV (CWE-125; KISA KNVD 2026-12-02, fixed 3.5.10 / 4.0.4 / 4.1.1)',
  }),
  Object.freeze({
    id: 'CVE-2026-107493',
    source: 'https://knvd.krcert.or.kr/info/vuln/notice/detail?id=6b0fcbadfb29608ce113ce04',
    fixedByBranch: FIXED_PATCH_35190,
    appliesTo: 'Use-after-free in PEM_X509_INFO_read_bio_ex (KISA KNVD 2026-12-02, fixed 3.5.10 / 4.0.4 / 4.1.1)',
  }),
  Object.freeze({
    id: 'CVE-2026-107494',
    source: 'https://knvd.krcert.or.kr/info/vuln/notice/detail?id=6b0fcbadfb29608ce113ce04',
    fixedByBranch: FIXED_PATCH_35190,
    appliesTo: 'Unbounded QUIC RETIRE_CONNECTION_ID frame sending queue (CWE-770; KISA KNVD 2026-12-02, fixed 3.5.10 / 4.0.4 / 4.1.1)',
  }),
  Object.freeze({
    id: 'CVE-2026-107496',
    source: 'https://knvd.krcert.or.kr/info/vuln/notice/detail?id=6b0fcbadfb29608ce113ce04',
    fixedByBranch: FIXED_PATCH_35190,
    appliesTo: 'CMS_encrypt EC group order 1 infinite loop (KISA KNVD 2026-12-02, fixed 3.5.10 / 4.0.4 / 4.1.1)',
  }),
  Object.freeze({
    id: 'CVE-2026-120667',
    source: 'https://knvd.krcert.or.kr/info/vuln/notice/detail?id=6b0fcbadfb29608ce113ce04',
    fixedByBranch: new Map([['4.0', 4], ['4.1', 1]]),
    appliesTo: 'Heap buffer overflow when re-encoding cached ASN.1 items above INT_MAX (CWE-787; affects 4.0 / 4.1 only, fixed 4.0.4 / 4.1.1)',
  }),
  Object.freeze({
    id: 'CVE-2026-121482',
    source: 'https://knvd.krcert.or.kr/info/vuln/notice/detail?id=6b0fcbadfb29608ce113ce04',
    fixedByBranch: FIXED_PATCH_35190,
    appliesTo: 'Relative CRL distribution point names rebuilt per CRL during X.509 verification (CWE-407; KISA KNVD 2026-12-02, fixed 3.5.10 / 4.0.4 / 4.1.1)',
  }),
  Object.freeze({
    id: 'CVE-2026-123780',
    source: 'https://knvd.krcert.or.kr/info/vuln/notice/detail?id=6b0fcbadfb29608ce113ce04',
    fixedByBranch: new Map([['4.0', 4], ['4.1', 1]]),
    appliesTo: 'Unbounded ECH transcript buffer growth (CWE-770; affects 4.0 / 4.1 only, fixed 4.0.4 / 4.1.1)',
  }),
  Object.freeze({
    id: 'CVE-2026-124709',
    source: 'https://knvd.krcert.or.kr/info/vuln/notice/detail?id=6b0fcbadfb29608ce113ce04',
    fixedByBranch: FIXED_PATCH_35190,
    appliesTo: 'Unbounded memory retention in QUIC server for rejected streams (CWE-401; KISA KNVD 2026-12-02, fixed 3.5.10 / 4.0.4 / 4.1.1)',
  }),
  // OpenSSL 2026-12-22 security advisory (fixes committed upstream; scheduled releases 3.0.25 / 3.5.11 / 4.0.5 / 4.1.2).
  Object.freeze({
    id: 'CVE-2026-120664',
    source: 'https://openssl-library.org/news/timeline/',
    fixedByBranch: FIXED_PATCH_DEC22,
    appliesTo: 'Quadratic RFC 3779 IPAddrBlocks X.509 path validation CPU DoS when custom verify callbacks ignore X509_V_ERR_INVALID_EXTENSION (fixed 3.0.25 / 3.5.11 / 4.0.5 / 4.1.2)',
  }),
  Object.freeze({
    id: 'CVE-2026-95690',
    source: 'https://openssl-library.org/news/timeline/',
    fixedByBranch: FIXED_PATCH_DEC22,
    appliesTo: 'Excessive memory allocation in DTLS handshake message reassembly (fixed 3.0.25 / 3.5.11 / 4.0.5 / 4.1.2)',
  }),
]);

// Verified Node.js Oct/Nov/Dec 2026 security release floors (OpenJS Dec 9, 2026 + KISA KNVD).
const NODE_BASELINE_FIXED = Object.freeze({
  22: Object.freeze({ major: 22, minor: 24, patch: 0 }),
  24: Object.freeze({ major: 24, minor: 24, patch: 0 }),
  26: Object.freeze({ major: 26, minor: 15, patch: 1 }),
});
const NODE_OLDEST_SUPPORTED_MAJOR = 22;
const NODE_UNSUPPORTED_ODD_MAJORS = new Set([23, 25]);
const NODE_BASELINE_CVES = Object.freeze([
  'CVE-2026-143937',
  'CVE-2026-143942',
  'CVE-2026-143943',
  'CVE-2026-143948',
  'CVE-2026-144277',
  'CVE-2026-144283',
  'CVE-2026-143949',
  'CVE-2026-123864',
  'CVE-2026-123872',
  'CVE-2026-123867',
  'CVE-2026-123863',
  'CVE-2026-105483',
  'CVE-2026-106069',
  'CVE-2026-105482',
  'CVE-2026-111497',
]);

// 2026-12-30 USG Follow-Up Joint Statement on Quantum-Resilient Cryptography (NSA/CISA/NIST/OMB).
const USG_PQC_STATEMENT_2026_12_30 = Object.freeze({
  publishedDate: '2026-12-30',
  immediateMitigation: Object.freeze(['DSA', 'IKE-DH-22', 'IKE-DH-23', 'IKE-DH-24', 'BN254', 'BLS12-381']),
  rapidTransition: Object.freeze(['P-256', 'Ed25519', 'X25519-standalone', 'RSA-2048']),
  interimAllowedWithPqc: Object.freeze(['P-384', 'X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024']),
  pqcTargets: Object.freeze(['ML-KEM-768', 'ML-KEM-1024', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA']),
  signingKeyGuidance: 'Distinguish routine signing-key superseding (keep verifying historical signatures) from compromise revocation',
});

const RELEASE_VERSION = /^(\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:\+quic)?$/;
const NODE_RELEASE_VERSION = /^v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})$/;
const TLS_VERSIONS = new Set(['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3']);

function classifyOpenSslAdvisoryVersion(version, fixedByBranch) {
  const parsed = typeof version === 'string' && RELEASE_VERSION.exec(version);
  if (!parsed) return 'unknown';
  const fixed = fixedByBranch.get(`${parsed[1]}.${parsed[2]}`);
  return fixed !== undefined && Number(parsed[3]) < fixed ? 'within-listed-range' : 'outside-listed-ranges';
}

function classifyOpenSsl35190Version(version) {
  return classifyOpenSslAdvisoryVersion(version, FIXED_PATCH_35190);
}

function compareSemverTuple(a, b) {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  return a.patch - b.patch;
}

function classifyNodeAdvisoryVersion(version) {
  const parsed = typeof version === 'string' && NODE_RELEASE_VERSION.exec(version);
  if (!parsed) return 'unknown';
  const v = { major: Number(parsed[1]), minor: Number(parsed[2]), patch: Number(parsed[3]) };
  if (v.major < NODE_OLDEST_SUPPORTED_MAJOR) return 'end-of-life-major';
  if (NODE_UNSUPPORTED_ODD_MAJORS.has(v.major)) return 'within-listed-range';
  const floor = NODE_BASELINE_FIXED[v.major];
  if (!floor) return 'outside-listed-ranges';
  return compareSemverTuple(v, floor) < 0 ? 'within-listed-range' : 'outside-listed-ranges';
}

// KpqC (Korea post-quantum cryptography) identifier mapping (control 61, v0.18.0).
// The four KpqC algorithms selected by Korea NIS, each mapped to the NIST FIPS 203/204/205
// counterpart it can substitute for without a schema change (control 46 already abstracts
// algorithm identifiers this way). The mapping is descriptive only: Node.js / OpenSSL
// expose no native KpqC provider, so `nativeSupport` stays 'unknown' until one is linked.
const KPQC_ALGORITHMS = Object.freeze([
  Object.freeze({ id: 'SMAUG-T', kind: 'kem', nistCounterpart: 'ML-KEM', note: 'lattice KEM; maps to ML-KEM (FIPS 203) key-encapsulation slots' }),
  Object.freeze({ id: 'NTRU+', kind: 'kem', nistCounterpart: 'ML-KEM', note: 'lattice KEM; maps to ML-KEM (FIPS 203) key-encapsulation slots' }),
  Object.freeze({ id: 'HAETAE', kind: 'signature', nistCounterpart: 'ML-DSA', note: 'lattice signature; maps to ML-DSA (FIPS 204) signature slots' }),
  Object.freeze({ id: 'AIMer', kind: 'signature', nistCounterpart: 'ML-DSA', note: 'MPC-in-the-head signature; maps to ML-DSA (FIPS 204) signature slots' }),
]);

function collectKpqcEvidence() {
  return {
    schema: 'node-pg-defense/kpqc-mapping/v1',
    nativeSupport: 'unknown',
    algorithms: KPQC_ALGORITHMS.map((a) => ({ ...a })),
  };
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
  const nodeVersion = process.versions.node;
  const advisories = OPENSSL_ADVISORIES.map((entry) => ({
    id: entry.id,
    source: entry.source,
    upstreamAffectedReleases: Array.from(entry.fixedByBranch, ([branch, patch]) => ({
      from: `${branch}.0`,
      before: `${branch}.${patch}`,
    })),
    upstreamVersionRange: classifyOpenSslAdvisoryVersion(openssl, entry.fixedByBranch),
    appliesTo: entry.appliesTo,
    vendorBackport: 'unknown',
  }));
  const primary = advisories.find((a) => a.id === 'CVE-2026-35190');

  return {
    advisoryBaselineAsOf: ADVISORY_BASELINE_AS_OF,
    node: nodeVersion,
    openssl: openssl || null,
    tls: {
      scope: 'process-defaults',
      defaultMinVersion: TLS_VERSIONS.has(min) ? min : 'unknown',
      defaultMaxVersion: TLS_VERSIONS.has(max) ? max : 'unknown',
      defaultGroupSelection: groupSelection,
    },
    advisory: {
      ...primary,
      suiteBCertificateFlag: 'unknown',
    },
    advisories,
    kpqc: collectKpqcEvidence(),
    usgStatement20261230: USG_PQC_STATEMENT_2026_12_30,
    nodeAdvisories: {
      baselineAsOf: ADVISORY_BASELINE_AS_OF,
      source: 'https://nodejs.org/en/blog/vulnerability/december-2026-security-releases',
      knvdNotice: 'https://knvd.krcert.or.kr/info/cve',
      baselineFixedReleases: Object.entries(NODE_BASELINE_FIXED).map(([major, f]) => ({
        major: Number(major),
        fixed: `${f.major}.${f.minor}.${f.patch}`,
      })),
      upstreamVersionRange: classifyNodeAdvisoryVersion(nodeVersion),
      cves: [...NODE_BASELINE_CVES],
      branchAdvisories: [{
        cve: 'CVE-2026-143945',
        major: 26,
        fixed: '26.15.1',
        source: 'https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability',
        knvdNotice: 'https://knvd.krcert.or.kr/info/vuln/notice/detail?id=6b24f0d798358ed962f5a6ea',
      }],
      vendorBackport: 'unknown',
    },
  };
}

module.exports = {
  ADVISORY_BASELINE_AS_OF,
  OPENSSL_ADVISORIES,
  KNVD_OPENSSL_NOTICE_2026_12_02: 'https://knvd.krcert.or.kr/info/vuln/notice/detail?id=6b0fcbadfb29608ce113ce04',
  KPQC_ALGORITHMS,
  USG_PQC_STATEMENT_2026_12_30,
  collectKpqcEvidence,
  NODE_BASELINE_FIXED,
  classifyOpenSslAdvisoryVersion,
  classifyOpenSsl35190Version,
  classifyNodeAdvisoryVersion,
  collectPqcRuntimeEvidence,
};
