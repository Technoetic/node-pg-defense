'use strict';

// What an entry of the findings is: a warning, a warning about post-quantum cryptography that the short
// report folds, or a notice about something the scan did not do. The text report, SARIF, the exit codes
// and the comparison of two reports all ask here, so they cannot disagree. The decision needs only the
// control and the text, because a report keeps no more than that.

const { isPostQuantum, controlTitle } = require('./controls.cjs');
const { isVersionNotKnown } = require('./advisories.cjs');

const LIMITATION_MESSAGES = new Set([
  'TypeScript and JSX require a project-aware review.',
  'The JavaScript source could not be parsed; review it manually.',
]);

// Reports before v0.32 list the limitations of the scan among the findings and do not mark them.
const isNotice = (finding) => finding.kind === 'notice' || LIMITATION_MESSAGES.has(finding.message);

// The controls 39 to 69, 72 and 73 are about post-quantum cryptography: the move to it and code that uses
// its algorithms. Some of their rules find mistakes in ordinary encryption, TLS and SSH, which are wrong
// today without any quantum computer. Such a warning is never folded. The entries are the beginnings of
// the warning texts, the titles stand for the title of the control. test/warning-kind.test.cjs checks
// that every entry still belongs to a text of the scanner, and test/fixtures/folded-texts.json names the
// texts that may be folded: a new text fails the tests until somebody has decided about it.
const ORDINARY_CRYPTO = Object.freeze({
  39: {
    title: 'TLS settings in the connection string',
    texts: ['node-postgres connectionString contains SSL query parameters', 'sslmode=prefer or allow'],
  },
  40: {
    title: 'Login and TLS settings of the database connection',
    texts: [
      'Connection string sets scramMaxIterations',
      'Connection string sets channel_binding=require with sslmode',
      'Connection string reaches pg-connection-string',
      'Committed connection string points sslcert/sslkey/sslrootcert',
      'channel_binding=require is combined with ssl disabled',
      'channel_binding=require is set without require_auth',
      'channel_binding/require_auth options are passed to pg',
      'require_auth allowlist permits password or md5',
      'scramMaxIterations',
      'CA certificate assigned through an alias key',
      'Deprecated node-postgres enableChannelBinding option',
      'Custom checkServerIdentity override',
    ],
  },
  42: {
    title: 'Authenticated encryption of stored data',
    texts: [
      'AEAD cipher configures authTagLength below 16 bytes',
      'AEAD createCipheriv uses',
      'AEAD createDecipheriv calls',
      'AES-GCM-SIV setAAD()',
      'Multiple AES-GCM-SIV setAAD()',
      'AES-256-GCM encryption detected without setAAD()',
      'The selected non-AEAD cipher does not authenticate',
      'pgcrypto database-side encryption function detected',
    ],
  },
  44: { title: 'Deletion of encryption keys', texts: ['KMS ScheduleKeyDeletionCommand detected'] },
  53: { title: 'Weak SSH key exchange', texts: ['SSH KexAlgorithms includes a weak finite-field group'] },
  54: { title: 'Deprecated legacy cryptography', texts: ['Legacy DSA algorithm configured'] },
  56: {
    title: 'Old TLS versions, RSA padding and client certificates',
    texts: [
      'TLS server combines requestCert: true and rejectUnauthorized: false',
      'Legacy RSA_PKCS1_PADDING detected',
      'Encrypted PEM header',
      'TLSv1 / TLSv1.1 minVersion',
      // Not a weakness: the scan of a very large file stopped early. Folding it would hide the gap.
      'PQC AST walker hit its',
    ],
  },
  57: { title: 'Encryption of backups', texts: ['Backup or WAL encryption with openssl enc'] },
  60: { title: 'Weak IPsec key exchange groups', texts: ['Deprecated RFC 5114 IKE DH group (22/23/24) configured'] },
  62: {
    title: 'TLS session reuse and early data',
    texts: ['External TLS session cache', 'TLS 0-RTT early data is enabled'],
  },
  64: {
    title: 'Fallback and key rotation of Encrypted Client Hello',
    texts: ['ECH failure falls back to plaintext SNI', 'A static ECH key is configured'],
  },
  68: { title: 'DNSSEC validation', texts: ['DNSSEC validation is disabled'] },
});

function ordinaryCrypto(finding) {
  const entry = ORDINARY_CRYPTO[Number(finding.control)];
  return entry && entry.texts.some((start) => String(finding.message).startsWith(start)) ? entry : null;
}

const isOrdinaryCrypto = (finding) => ordinaryCrypto(finding) !== null;

function kindOf(finding) {
  if (isNotice(finding)) return 'notice';
  return isPostQuantum(finding.control) && !isOrdinaryCrypto(finding) ? 'post_quantum' : 'warning';
}

// A version that could not be read is no known hole, so it does not stand under that title.
const versionNotKnown = (finding) => finding.control === '30' && isVersionNotKnown(finding.message);

function titleOf(finding) {
  if (versionNotKnown(finding)) return 'Versions that this check could not see';
  return ordinaryCrypto(finding)?.title ?? controlTitle(finding.control);
}

// A place that the apply command can edit is the surest warning of all, but a report lists it under
// candidates and not under findings. Whoever counts or shows warnings has to add these places.
const CANDIDATE_MESSAGE = 'The value is written into the SQL text. The apply command can bind it.';

// The same for a package in which apply edits nothing. One such warning stands for a file.
const HELD_BACK_MESSAGE = 'Resolve the driver identity, lockfile and enclosing workspace before editing this package.';

const candidateWarnings = (candidates) =>
  (Array.isArray(candidates) ? candidates : [])
    .filter((c) => c && typeof c === 'object' && typeof c.file === 'string')
    .map((c) => ({ file: c.file, control: c.control, line: c.line, message: CANDIDATE_MESSAGE, candidate: c }));

module.exports = {
  CANDIDATE_MESSAGE,
  HELD_BACK_MESSAGE,
  ORDINARY_CRYPTO,
  candidateWarnings,
  isNotice,
  isOrdinaryCrypto,
  kindOf,
  titleOf,
  versionNotKnown,
};
