'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { libpqEvidence, osvEvidence, sha256 } = require('../lib/dependency-evidence.cjs');
const { inspectAdvisories } = require('../lib/advisories.cjs');

const NOW = '2026-12-03T00:00:00.000Z';
const now = Date.parse(NOW);
const image = 'b'.repeat(64);

function scan(lockName = 'yarn.lock', vulnerabilities = []) {
  const lockBytes = Buffer.from('synthetic CI checkout');
  const item = { package: { name: 'pg', ecosystem: 'npm', version: '8.16.3' } };
  if (vulnerabilities.length) item.vulnerabilities = vulnerabilities;
  const source = { source: { path: 'private/app/' + lockName, type: 'lockfile' }, packages: [item] };
  const reportBytes = Buffer.from(JSON.stringify({ results: [source] }));
  const receipt = {
    schemaVersion: 1, profile: 'single-lock-all-packages', diagnostics: 'clear', scannerVersion: '2.7.1',
    exitCode: vulnerabilities.length ? 1 : 0, scannedAt: NOW, advisoriesAsOf: NOW,
    lockSha256: sha256(lockBytes), reportSha256: sha256(reportBytes),
  };
  return { lockName, lockBytes, receipt, reportBytes, now };
}

function withReport(input, change) {
  const data = JSON.parse(input.reportBytes);
  change(data);
  input.reportBytes = Buffer.from(JSON.stringify(data));
  input.receipt.reportSha256 = sha256(input.reportBytes);
  return input;
}

test('OSV receipts label the npm libpq binding separately from PostgreSQL client patch evidence', () => {
  const report = withReport(scan('yarn.lock', [{ id: 'GHSA-j32j-2hxv-rqf7', aliases: ['CVE-2022-25852'] }]), data => {
    data.results[0].packages[0].package = { name: 'libpq', version: '1.8.9', ecosystem: 'npm' };
  });
  assert.deepEqual(osvEvidence(report).pgPackages, [{
    name: 'libpq', version: '1.8.9', advisoryRecords: 1,
    advisoryIds: ['CVE-2022-25852', 'GHSA-j32j-2hxv-rqf7'],
  }]);
});

test('exact source inventory and exit status are required for a negative assertion', () => {
  for (const [file, manager] of [['yarn.lock', 'yarn'], ['pnpm-lock.yaml', 'pnpm']]) {
    const result = osvEvidence(scan(file));
    assert.equal(result.manager, manager);
    assert.equal(result.status, 'no_reported_advisories');
    assert.equal(result.scannedPackageEntries, 1);
    assert.equal(result.pgPackages[0].version, '8.16.3');
  }
  for (const edit of [
    r => { r.results = []; },
    r => { r.results.push(r.results[0]); },
    r => { r.results[0].source.type = 'git'; },
    r => { r.results[0].source.path = 'other/pnpm-lock.yaml'; },
    r => { r.results[0].packages = []; },
    r => { r.results[0].packages[0].package.version = 'workspace:*'; },
    r => { r.results[0].packages[0].package.version = '1.2.3-00'; },
    r => { r.results[0].packages[0].vulnerabilities = null; },
  ]) assert.equal(osvEvidence(withReport(scan(), edit)).status, 'incomplete');
  const failed = scan();
  failed.receipt.exitCode = 128;
  failed.reportBytes = null;
  assert.equal(osvEvidence(failed).status, 'failed');
  assert.equal(osvEvidence(scan('package-lock.json')).status, 'not_checked');
});

test('receipt binds both inputs, scanner version and advisory snapshot age', () => {
  for (const [key, value] of [
    ['reportSha256', image], ['lockSha256', image], ['scannedAt', '2026-12-04T00:00:00Z'],
    ['advisoriesAsOf', '2026-11-22T00:00:00Z'], ['advisoriesAsOf', '2026-11-31T00:00:00Z'],
    ['scannerVersion', '1.9.0'], ['profile', 'filtered'], ['exitCode', 1], ['diagnostics', 'needs_review'],
  ]) {
    const input = scan();
    input.receipt[key] = value;
    assert.equal(osvEvidence(input).status, 'incomplete', key);
  }
  const input = scan();
  input.lockBytes = Buffer.from('changed');
  assert.equal(osvEvidence(input).reason, 'snapshot_mismatch');
});

test('findings from private packages are counted while only permitted public details leave the adapter', () => {
  const record = { id: 'PRIVATE-DO-NOT-PRINT', aliases: ['GHSA-2345-6789-cfgh', 'PRIVATE-DO-NOT-PRINT'], summary: 'PRIVATE-DO-NOT-PRINT' };
  const input = withReport(scan('yarn.lock', [record]), r => {
    r.results[0].packages[0].package.version = '1.2.3-PRIVATE-DO-NOT-PRINT';
    r.results[0].packages.push({ package: { name: 'PRIVATE-DO-NOT-PRINT', ecosystem: 'npm', version: '1.2.3' }, vulnerabilities: [record] });
  });
  const result = osvEvidence(input);
  assert.equal(result.status, 'advisories_reported');
  assert.equal(result.scannedPackageEntries, 2);
  assert.equal(result.advisoryRecords, 2);
  assert.deepEqual(result.pgPackages, [{ name: 'pg', version: null, advisoryRecords: 1, advisoryIds: ['GHSA-2345-6789-cfgh'] }]);
  assert.doesNotMatch(JSON.stringify(result), /PRIVATE-DO-NOT-PRINT|private\/app/);
  input.receipt.exitCode = 0;
  assert.equal(osvEvidence(input).status, 'incomplete');
});

const native = {
  schemaVersion: 1, deploymentSha256: image, observedAt: NOW, binding: 'native',
  largeObjectApi: 'used', packageOrigin: 'upstream', packageVersion: '18.3',
};
function client(changes, deployment = image) {
  return libpqEvidence({ ...native, ...changes }, deployment, now).status;
}

test('CVE-2026-6477 is assessed against the deployed client and API use', () => {
  for (const [major, minor] of [[14, 23], [15, 18], [16, 14], [17, 10], [18, 4]]) {
    assert.equal(client({ packageVersion: major + '.' + minor }), 'fixed');
    assert.equal(client({ packageVersion: major + '.' + (minor - 1) }), 'affected');
  }
  assert.equal(client({ binding: 'javascript', largeObjectApi: 'unknown' }), 'not_applicable');
  assert.equal(client({ binding: 'javascript' }), 'needs_review');
  assert.equal(client({ binding: 'unknown' }), 'needs_review');
  assert.equal(client({ largeObjectApi: 'unused' }), 'not_applicable');
  assert.equal(client({ largeObjectApi: 'unknown' }), 'needs_review');
  assert.equal(client({ packageVersion: '19.0' }), 'needs_review');
  assert.equal(client({ packageVersion: '18.4beta1' }), 'needs_review');
  assert.equal(client({ packageOrigin: 'distribution', packageVersion: 'vendor:18.3-2', vendorStatus: 'fixed' }), 'fixed');
  assert.equal(client({ packageOrigin: 'distribution', packageVersion: '18.4-2' }), 'needs_review');
  assert.equal(client({ binding: 'javascript', observedAt: '2026-10-01T00:00:00Z' }), 'needs_review');
  assert.equal(client({}, 'a'.repeat(64)), 'needs_review');
});

test('CVE-2026-120154 retains its separate PostgreSQL server patch and EOL boundaries', () => {
  function imageMessages(tag) {
    return inspectAdvisories('FROM postgres:' + tag, 'Dockerfile').map(f => f.message).join('\n');
  }
  for (const [major, minor] of [[15, 20], [16, 16], [17, 12], [18, 7]]) {
    assert.match(imageMessages(major + '.' + (minor - 1)), /CVE-2026-120154/);
    assert.doesNotMatch(imageMessages(major + '.' + minor), /CVE-2026-120154/);
  }
  assert.match(imageMessages('14.25'), /end-of-life/i);
});

test('CLI consumes the artifacts, returns bounded status and does not print private paths', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-private-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const input = scan('yarn.lock', [{ id: 'CVE-2026-12345' }]);
  const lock = path.join(dir, 'yarn.lock');
  const report = path.join(dir, 'osv.json');
  const meta = path.join(dir, 'receipt.json');
  const timestamp = new Date().toISOString();
  fs.writeFileSync(lock, input.lockBytes);
  fs.writeFileSync(report, input.reportBytes);
  fs.writeFileSync(meta, JSON.stringify({ ...input.receipt, scannedAt: timestamp, advisoriesAsOf: timestamp }));
  const cli = path.join(__dirname, '..', 'scripts', 'dependency-evidence.cjs');
  const args = [cli, '--lockfile', lock, '--osv-report', report, '--receipt', meta];
  const pass = spawnSync(process.execPath, args, { encoding: 'utf8' });
  assert.equal(pass.status, 1);
  assert.equal(JSON.parse(pass.stdout).osv.status, 'advisories_reported');
  fs.appendFileSync(lock, 'changed');
  const incomplete = spawnSync(process.execPath, args, { encoding: 'utf8' });
  assert.equal(incomplete.status, 2);
  assert.equal(JSON.parse(incomplete.stdout).osv.reason, 'snapshot_mismatch');
  const bad = spawnSync(process.execPath, [cli, '--private-argument'], { encoding: 'utf8' });
  assert.equal(bad.status, 2);
  assert.doesNotMatch(pass.stdout + pass.stderr + incomplete.stdout + bad.stdout + bad.stderr, /npd-private|private-argument|private\/app/);
});
