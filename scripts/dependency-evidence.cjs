#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { parseArgs } = require('node:util');
const { osvEvidence, libpqEvidence, sha256 } = require('../lib/dependency-evidence.cjs');
const { sameFileIdentity } = require('../lib/workspace.cjs');

const LOCK_LIMIT = 16 * 1024 * 1024;
const REPORT_LIMIT = 32 * 1024 * 1024;

function readInput(file, max) {
  let fd;
  try {
    const before = fs.lstatSync(file, { bigint: true });
    if (!before.isFile()) return null;
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK || 0) | (fs.constants.O_NOFOLLOW || 0));
    const st = fs.fstatSync(fd, { bigint: true });
    if (!st.isFile() || !sameFileIdentity(st, before) || !st.size || st.size > BigInt(max)) return null;
    const size = Number(st.size);
    const buffer = Buffer.alloc(size + 1);
    let end = 0;
    while (end < buffer.length) {
      const n = fs.readSync(fd, buffer, end, buffer.length - end);
      if (!n) break;
      end += n;
    }
    const after = fs.lstatSync(file, { bigint: true });
    if (end !== size || !after.isFile() || after.dev !== before.dev || !sameFileIdentity(st, after) ||
        after.size !== st.size || after.ctimeNs !== st.ctimeNs || after.mtimeNs !== st.mtimeNs) return null;
    return buffer.subarray(0, end);
  } catch { return null; }
  finally { if (fd !== undefined) fs.closeSync(fd); }
}

function readSmallJson(file) {
  const data = readInput(file, 16 * 1024);
  try { return data && JSON.parse(data.toString('utf8')); } catch { return null; }
}

function capture(args) {
  const { values: v } = parseArgs({ args, options: {
    scanner: { type: 'string' }, lockfile: { type: 'string' }, bundle: { type: 'string' },
    'offline-db': { type: 'string' }, 'db-as-of': { type: 'string' },
  } });
  if (!v.scanner || !path.isAbsolute(v.scanner) || !v.lockfile || !v.bundle ||
      Boolean(v['offline-db']) !== Boolean(v['db-as-of'])) throw new Error();
  const name = path.basename(v.lockfile);
  if (!['pnpm-lock.yaml', 'yarn.lock'].includes(name)) return { osv: { status: 'not_checked', reason: 'unsupported_lockfile' } };
  const lock = readInput(v.lockfile, LOCK_LIMIT);
  if (!lock) return { osv: { status: 'incomplete', reason: 'unreadable_lockfile' } };
  const version = spawnSync(v.scanner, ['--version'], { encoding: 'utf8', timeout: 15000, maxBuffer: 8192, windowsHide: true });
  const scannerVersion = /^osv-scanner version: (2\.\d{1,4}\.\d{1,4})\s*$/m.exec(version.stdout || '')?.[1];
  if (version.status !== 0 || !scannerVersion) return { osv: { status: 'failed', reason: 'scanner_version' } };

  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-osv-'));
  try {
    const copy = path.join(temp, name);
    fs.writeFileSync(copy, lock, { mode: 0o600 });
    const config = path.join(temp, 'empty.toml');
    fs.writeFileSync(config, '', { mode: 0o600 });
    const flags = ['scan', 'source', '--config', config, '--verbosity', 'warn', '--all-packages', '--all-vulns',
      '--format', 'json', '--lockfile', copy];
    if (v['offline-db']) flags.push('--offline', '--local-db-path', path.resolve(v['offline-db']));
    const proc = spawnSync(v.scanner, flags, { cwd: temp, timeout: 120000, maxBuffer: REPORT_LIMIT, windowsHide: true });
    const scannedAt = new Date().toISOString();
    const reportBytes = proc.stdout || Buffer.alloc(0);
    const receipt = {
      schemaVersion: 1, scannerVersion, profile: 'single-lock-all-packages', scannedAt,
      advisoriesAsOf: v['db-as-of'] || scannedAt, exitCode: proc.status ?? -1,
      diagnostics: !proc.error && !proc.stderr?.length ? 'clear' : 'needs_review',
      lockSha256: sha256(lock), reportSha256: sha256(reportBytes),
    };
    // Reserve this bundle name exclusively. Write the receipt last so interrupted captures
    // cannot be imported as complete evidence. Roll back files we created on a write error.
    fs.mkdirSync(v.bundle, { mode: 0o700 });
    const created = [];
    try {
      for (const [file, data] of [['osv.json', reportBytes], ['receipt.json', JSON.stringify(receipt)]]) {
        const target = path.join(v.bundle, file);
        const fd = fs.openSync(target, 'wx', 0o600);
        created.push(target);
        try { fs.writeFileSync(fd, data); } finally { fs.closeSync(fd); }
      }
    } catch (error) {
      for (const target of created.reverse()) fs.unlinkSync(target);
      fs.rmdirSync(v.bundle);
      throw error;
    }
    return { osv: osvEvidence({ lockName: name, lockBytes: readInput(v.lockfile, LOCK_LIMIT), receipt, reportBytes }) };
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
}

function emit(results) {
  console.log(JSON.stringify({ schemaVersion: 1, ...results }));
  const states = Object.values(results).map(r => r.status);
  if (states.some(s => ['incomplete', 'failed', 'needs_review', 'not_checked'].includes(s))) return 2;
  if (states.some(s => ['advisories_reported', 'affected'].includes(s))) return 1;
  return 0;
}

function run(args) {
  if (args[0] === 'capture') return emit(capture(args.slice(1)));
  const { values } = parseArgs({ args, options: {
    lockfile: { type: 'string' }, 'osv-report': { type: 'string' }, receipt: { type: 'string' },
    libpq: { type: 'string' }, 'deployment-sha256': { type: 'string' }, help: { type: 'boolean' },
  } });
  if (values.help) {
    console.log('node scripts/dependency-evidence.cjs capture --scanner <absolute-executable> --lockfile <file> --bundle <new-directory> [--offline-db <cache> --db-as-of <UTC>]');
    console.log('node scripts/dependency-evidence.cjs [--lockfile <file> --osv-report <json> --receipt <json>] [--libpq <inventory.json> --deployment-sha256 <digest>]');
    return 0;
  }
  const scanOpts = [values.lockfile, values['osv-report'], values.receipt];
  const clientOpts = [values.libpq, values['deployment-sha256']];
  if ([scanOpts, clientOpts].some(group => group.some(Boolean) && !group.every(Boolean)) ||
      ![...scanOpts, ...clientOpts].some(Boolean)) throw new Error();
  const results = {};
  if (values.lockfile) {
    results.osv = osvEvidence({
      lockName: path.basename(values.lockfile), lockBytes: readInput(values.lockfile, LOCK_LIMIT),
      receipt: readSmallJson(values.receipt), reportBytes: readInput(values['osv-report'], REPORT_LIMIT),
    });
  }
  if (values.libpq) results.libpq = libpqEvidence(readSmallJson(values.libpq), values['deployment-sha256']);
  return emit(results);
}

try { process.exitCode = run(process.argv.slice(2)); }
catch {
  console.log(JSON.stringify({ schemaVersion: 1, error: 'invalid_options' }));
  process.exitCode = 2;
}
