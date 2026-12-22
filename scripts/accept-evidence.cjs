'use strict';

// Reviewer-only entry point. Never run this script, or load its state, from a
// submitted checkout. Only the accept operation reads a submitted envelope.
const fs = require('node:fs');
const path = require('node:path');
const { randomBytes } = require('node:crypto');
const { requirePqSignatureApi } = require('../lib/pqc-kit.cjs');
const { JSON_LIMIT, input, isDigest, parseDocument, sha256 } = require('../lib/evidence-receipt.cjs');
const { checkEvidence, readBytes } = require('./verify-evidence.cjs');

const USAGE = [
  'usage: node scripts/accept-evidence.cjs COMMAND --state PRIVATE_FILE [options]',
  '  init',
  '  trust --spki-sha256 HASH --valid-until YYYY-MM-DDTHH:mm:ssZ [--replaces HASH]',
  '  revoke --spki-sha256 HASH',
  '  issue --policy POLICY.json --ttl-seconds 1..86400',
  '  accept --challenge HEX --receipt DSSE.json --issuer-spki PUBLIC.der --artifacts DIR',
  '  status [--challenge HEX]',
  'Use one persistent, reviewer-controlled local database and clock. Only accept can return admitted=true.',
].join('\n');

const COMMANDS = new Map([
  ['init', []],
  ['trust', ['--spki-sha256', '--valid-until', '--replaces']],
  ['revoke', ['--spki-sha256']],
  ['issue', ['--policy', '--ttl-seconds']],
  ['accept', ['--challenge', '--receipt', '--issuer-spki', '--artifacts']],
  ['status', ['--challenge']],
]);

class Denied extends Error {}
function requireThat(ok, message) {
  if (!ok) throw new Denied(message);
}

function optionsFor(command, args) {
  const flags = COMMANDS.get(command);
  if (!flags) throw new Error('invalid command');
  const options = new Map();
  for (let i = 0; i < args.length; i += 2) {
    const key = args[i], value = args[i + 1];
    if ((key !== '--state' && !flags.includes(key)) || !value || value.startsWith('--') || options.has(key)) {
      throw new Error('unexpected option');
    }
    options.set(key, value);
  }
  for (const flag of ['--state', ...flags]) {
    if (!options.has(flag) && flag !== '--replaces' && !(command === 'status' && flag === '--challenge')) {
      throw new Error('missing option');
    }
  }
  for (const flag of ['--spki-sha256', '--replaces', '--challenge']) {
    if (options.has(flag) && !isDigest(options.get(flag))) throw new Error('invalid digest or challenge');
  }
  return Object.fromEntries([...options].map(([key, value]) => [key.slice(2), value]));
}

const iso = ms => new Date(ms).toISOString();
const APPLICATION_ID = 0x4e504445; // NPDE
function openLedger(file, create) {
  const { DatabaseSync } = require('node:sqlite');
  const name = path.resolve(file);
  if (/^(?:file:|:memory:)/i.test(file) || /^(?:\\\\|\/\/)/.test(name) ||
      (process.platform === 'win32' && name.slice(2).includes(':'))) throw new Error('invalid state path');
  const privateEntry = stat => process.platform === 'win32' ||
    ((stat.mode & 0o077) === 0 && stat.uid === process.getuid());
  const parent = fs.lstatSync(path.dirname(name));
  if (!parent.isDirectory() || !privateEntry(parent)) throw new Error('private local directory required');
  // Do not silently start over on state loss. A failed init leaves a file
  // requiring operator review rather than permitting implicit re-initialization.
  if (create) fs.closeSync(fs.openSync(name, 'wx', 0o600));
  const entry = fs.lstatSync(name);
  if (!entry.isFile() || entry.nlink !== 1 || !privateEntry(entry) || (!create && !entry.size)) {
    throw new Error('invalid state file');
  }
  const db = new DatabaseSync(name, { timeout: 5000, allowExtension: false, enableForeignKeyConstraints: true });
  try {
    db.exec('PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;');
    if (db.prepare('PRAGMA journal_mode').get().journal_mode !== 'delete') throw new Error('unexpected journal');
    if (create) {
      db.exec(`
        BEGIN IMMEDIATE;
        PRAGMA application_id=${APPLICATION_ID};
        PRAGMA user_version=1;
        CREATE TABLE clock (id INTEGER PRIMARY KEY CHECK(id=1), last_ms INTEGER NOT NULL) STRICT;
        INSERT INTO clock VALUES (1, 0);
        CREATE TABLE issuers (
          pin TEXT PRIMARY KEY, enrolled INTEGER NOT NULL, expires INTEGER NOT NULL,
          state TEXT NOT NULL CHECK(state IN ('current','retired','revoked')), ended INTEGER,
          CHECK(expires>enrolled), CHECK((state='current')=(ended IS NULL))
        ) STRICT;
        CREATE UNIQUE INDEX sole_issuer ON issuers(state) WHERE state='current';
        CREATE TABLE requests (
          challenge TEXT PRIMARY KEY, pin TEXT NOT NULL REFERENCES issuers(pin),
          policy BLOB NOT NULL, digest TEXT NOT NULL, issued INTEGER NOT NULL, expires INTEGER NOT NULL,
          consumed INTEGER, receipt TEXT, CHECK(expires>issued),
          CHECK((consumed IS NULL)=(receipt IS NULL)),
          CHECK(consumed IS NULL OR (consumed>=issued AND consumed<expires))
        ) STRICT;
        COMMIT;
      `);
    }
    if (db.prepare('PRAGMA application_id').get().application_id !== APPLICATION_ID ||
        db.prepare('PRAGMA user_version').get().user_version !== 1 ||
        db.prepare('PRAGMA quick_check(1)').get().quick_check !== 'ok') throw new Error('invalid ledger');
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

function checkedTime(db) {
  const now = Date.now();
  const { last_ms } = db.prepare('SELECT last_ms FROM clock WHERE id=1').get();
  requireThat(now >= last_ms, 'reviewer clock is behind the last recorded operation');
  return now;
}

function write(db, change) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const now = checkedTime(db);
    const result = change(now);
    db.prepare('UPDATE clock SET last_ms=? WHERE id=1').run(now);
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

function current(db) {
  return db.prepare("SELECT pin,expires FROM issuers WHERE state='current'").get();
}

function manage(db, command, opts, now) {
  const pin = opts['spki-sha256'];
  const previous = current(db);
  if (command === 'revoke') {
    requireThat(previous?.pin === pin, 'issuer is not current');
    db.prepare("UPDATE issuers SET state='revoked',ended=? WHERE pin=?").run(now, pin);
    return { revoked: pin };
  }
  const until = opts['valid-until'];
  const expires = Date.parse(until);
  requireThat(expires > now && [iso(expires), iso(expires).replace('.000Z', 'Z')].includes(until),
    'expected a future UTC expiry');
  requireThat(previous?.pin === opts.replaces, 'current issuer does not match the expected predecessor');
  requireThat(!db.prepare('SELECT 1 FROM issuers WHERE pin=?').get(pin), 'issuer already used');
  if (previous) db.prepare("UPDATE issuers SET state='retired',ended=? WHERE pin=?").run(now, previous.pin);
  db.prepare("INSERT INTO issuers VALUES (?,?,?,'current',NULL)").run(pin, now, expires);
  return { trusted: pin, validUntil: iso(expires), retired: previous?.pin ?? null };
}

function issue(db, opts) {
  const raw = readBytes(opts.policy, JSON_LIMIT);
  const policy = parseDocument(raw);
  input(policy, 'policy', true);
  const pin = policy.issuer.spkiSha256;
  const ttl = Number(opts['ttl-seconds']);
  requireThat(Number.isInteger(ttl) && ttl >= 1 && ttl <= 86400 && String(ttl) === opts['ttl-seconds'],
    'expected a lifetime of 1 to 86400 seconds');
  return write(db, now => {
    const key = current(db);
    const expires = now + ttl * 1000;
    requireThat(key?.pin === pin && expires <= key.expires, 'issuer not trusted for the requested lifetime');
    const challenge = randomBytes(32).toString('hex');
    const policySha256 = sha256(raw);
    db.prepare('INSERT INTO requests VALUES (?,?,?,?,?,?,NULL,NULL)')
      .run(challenge, pin, raw, policySha256, now, expires);
    return { challenge, policySha256, spkiSha256: pin, expiresAt: iso(expires) };
  });
}

function lookup(db, challenge, now) {
  const row = db.prepare(`SELECT r.*, i.state, i.expires AS keyExpiry
    FROM requests r JOIN issuers i ON i.pin=r.pin WHERE r.challenge=?`).get(challenge);
  requireThat(row, 'unknown challenge');
  const status = row.consumed !== null ? 'consumed' : row.state !== 'current' ? row.state :
    now >= row.expires || now >= row.keyExpiry ? 'expired' : 'pending';
  return { ...row, status };
}

function pending(db, challenge, now) {
  const row = lookup(db, challenge, now);
  requireThat(row.status === 'pending' && now >= row.issued, 'challenge is no longer pending');
  requireThat(sha256(row.policy) === row.digest, 'stored policy mismatch');
  return row;
}

function accept(db, opts) {
  const { challenge } = opts;
  const snapshot = pending(db, challenge, checkedTime(db));
  const document = parseDocument(snapshot.policy);
  requireThat(document?.issuer?.spkiSha256 === snapshot.pin, 'stored issuer mismatch');
  // Keep slow file reads outside the write transaction. Re-check time,
  // trust and single use after acquiring the writer lock, before committing.
  const report = checkEvidence(document, {
    receiptFile: opts.receipt, issuerSpkiFile: opts['issuer-spki'], artifactDir: opts.artifacts,
  }, { challenge, policySha256: snapshot.digest });
  requireThat(report.accepted === true, 'subject, claim set or artifact mismatch');
  return write(db, now => {
    const fresh = pending(db, challenge, now);
    requireThat(fresh.pin === snapshot.pin && fresh.digest === snapshot.digest, 'review request changed');
    const { receiptSha256 } = report.signature;
    const result = db.prepare(`UPDATE requests SET consumed=?, receipt=?
      WHERE challenge=? AND consumed IS NULL AND expires>?`).run(now, receiptSha256, challenge, now);
    requireThat(result.changes === 1, 'challenge not consumed');
    return {
      admitted: true, challenge, policySha256: fresh.digest, spkiSha256: fresh.pin,
      receiptSha256, admittedAt: iso(now), checkedClaims: report.checks.length,
    };
  });
}

function status(db, opts) {
  const now = checkedTime(db);
  if (opts.challenge) {
    const r = lookup(db, opts.challenge, now);
    return {
      challenge: r.challenge, status: r.status, policySha256: r.digest, spkiSha256: r.pin,
      expiresAt: iso(r.expires), receiptSha256: r.receipt, consumedAt: r.consumed === null ? null : iso(r.consumed),
    };
  }
  // Derive both views from the same query, even if an issuer is rotated
  // while the caller is collecting status.
  const history = db.prepare('SELECT pin AS spkiSha256, state, enrolled, expires, ended FROM issuers ORDER BY rowid').all();
  const key = history.find(row => row.state === 'current');
  return {
    currentIssuer: key ? { spkiSha256: key.spkiSha256, validUntil: iso(key.expires), expired: now >= key.expires } : null,
    history,
  };
}

function main([command, ...args]) {
  if (command === '--help' && !args.length) {
    process.stdout.write(USAGE + '\n');
    return;
  }
  const opts = optionsFor(command, args);
  requirePqSignatureApi();
  const db = openLedger(opts.state, command === 'init');
  let result;
  try {
    if (command === 'init') result = { initialized: true };
    else if (command === 'status') {
      db.exec('BEGIN');
      result = status(db, opts);
      db.exec('COMMIT');
    } else if (command === 'issue') result = issue(db, opts);
    else if (command === 'accept') result = accept(db, opts);
    else result = write(db, now => manage(db, command, opts, now));
  } finally {
    db.close();
  }
  process.stdout.write(JSON.stringify({ schema: 'node-pg-defense/evidence-admission/v1', command, ...result }) + '\n');
}

if (require.main === module) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    const denied = error instanceof Denied || error.code === 'EVIDENCE_AUTH_FAILED';
    const unsupported = error.code === 'PQC_UNSUPPORTED_RUNTIME';
    const message = error instanceof Denied ? error.message : denied ? 'untrusted signature or request' :
      unsupported ? 'native ML-DSA-65 unavailable' : 'check arguments, evidence files and private ledger';
    process.stderr.write((denied ? 'EVIDENCE_DENIED: ' : 'EVIDENCE_ERROR: ') + message + '\n');
    process.exitCode = denied ? 2 : 1;
  }
}
