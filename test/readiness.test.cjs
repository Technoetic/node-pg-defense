'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawnSync } = require('node:child_process');
const { assessReadiness } = require('../lib/readiness.cjs');
const { readEvidence } = require('../lib/operation-input.cjs');
const cli = path.resolve(__dirname, '../scripts/pg-defense.cjs');
const example = path.resolve(__dirname, '../docs/examples/readiness.json');
const replay = path.resolve(__dirname, '../docs/examples/shield-replay.json');
const read = file => JSON.parse(fs.readFileSync(file, 'utf8'));
function sample() {
  const input = read(example);
  input.inventory.registered.push(2);
  input.revocations[0].rejectedAt = '2026-12-30T03:05:00Z';
  input.restores.push({ at: '2026-01-02T00:00:00Z', restored: true, verified: true });
  return input;
}
function run(...args) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 30000 });
}
function result(id, edit) {
  const doc = sample();
  edit(doc);
  return assessReadiness(doc).checks.find(c => c.id === id).status;
}

test('relative to a dated scope, all 16 checks have observations and five link to historical static warnings', () => {
  const report = assessReadiness(sample());
  assert.deepEqual(report.summary, { met: 16, gap: 0, unknown: 0 });
  assert.deepEqual(report.checks.filter(c => c.relatedControl).map(c => c.id), [2, 5, 9, 14, 15]);
  assert.equal(report.asOf, sample().asOf);
  const { schema, asOf } = sample();
  assert.equal(assessReadiness({ schema, asOf }).summary.unknown, 16);
  assert.equal(assessReadiness({ schema, asOf, inventory: { keys: [], services: [] } }).summary.unknown, 16);
});

const negative = [
  d => d.inventory.registered.pop(),
  d => { d.tls[1].tls13 = false; },
  d => { d.exposure[0].externalReachable = true; },
  d => { d.isolation[1].allowed = true; },
  d => { d.secretScans[0].findings++; },
  d => { d.reset[0].replayAccepted = true; },
  d => { d.inventory.keys[0].services.push(2); },
  d => { d.budgets[0].hardStop = false; },
  d => { d.ownership[0].otherAccepted = true; },
  d => { d.traffic.events[1].autoBlocked = true; },
  d => { d.departures[0].rotations[1].at = '2026-12-30T15:00:00Z'; },
  d => { d.revocations[0].rejectedAt = '2026-12-30T03:05:01Z'; },
  d => { d.alerts[0].acknowledgedAt = '2026-12-30T04:10:01Z'; },
  d => { d.logs.days--; },
  d => { d.patches[0].patchedAt = '2026-12-30T00:00:01Z'; },
  d => { d.restores[0].at = '2025-12-31T11:59:59Z'; },
];
const missing = [
  d => { delete d.inventory.external; }, d => d.tls.pop(), d => d.exposure.pop(),
  d => d.isolation.pop(), d => { d.secretScans[0].complete = false; }, d => d.reset.pop(),
  d => { d.inventory.services.push(3); }, d => d.budgets.pop(), d => d.ownership.pop(),
  d => { delete d.traffic.events[0].autoBlocked; }, d => d.departures[0].rotations.pop(),
  d => d.revocations.pop(), d => d.alerts.pop(), d => { delete d.logs; },
  d => d.patches.pop(), d => d.restores.pop(),
];
for (let n = 1; n <= 16; n++) {
  test('operation ' + n + ' separates a contrary observation from a missing one', () => {
    assert.equal(result(n, negative[n - 1]), 'gap');
    assert.equal(result(n, missing[n - 1]), 'unknown');
  });
}

test('partial coverage cannot hide a known gap, even with unrelated rows', () => {
  assert.equal(result(2, d => { d.tls.pop(); d.tls[0].tls13 = false; }), 'gap');
  assert.equal(result(8, d => { d.budgets[1].key = 9; }), 'unknown');
  assert.equal(result(8, d => { d.budgets[0].dailyLimit = 0; }), 'gap');
  assert.equal(result(12, d => { d.revocations[0].otherKeyWorks = false; }), 'gap');
  assert.equal(result(6, d => { d.reset[0].missingAccepted = true; }), 'gap');
  assert.equal(result(6, d => { d.reset[0].expiredAccepted = true; }), 'gap');
  assert.equal(result(6, d => { d.reset[0].validAccepted = false; }), 'gap');
  assert.equal(result(10, d => { d.traffic.events[0].autoBlocked = false; }), 'gap');
  assert.equal(result(10, d => { d.traffic.events.forEach(e => delete e.autoBlocked); }), 'unknown');
  assert.equal(result(10, d => { d.traffic.events = d.traffic.events.slice(0,1); }), 'unknown');
  assert.equal(result(16, d => { d.restores[0].verified = false; }), 'gap');
});

test('measured false positives and missed requests do not erase missing observations', () => {
  const input = sample();
  input.traffic.events[1].autoBlocked = true;
  input.traffic.events[2].autoBlocked = false;
  delete input.traffic.events[3].autoBlocked;
  const report = assessReadiness(input);
  const measured = report.replay.measured;
  assert.equal(report.checks[9].status, 'gap');
  assert.equal(report.checks[9].missing, 1);
  assert.equal(report.checks[9].gaps, 2);
  assert.deepEqual([measured.falsePositives, measured.missed, measured.wrong], [1, 1, 2]);
  assert.equal(report.replay.status, 'met');
});

test('the public asset list can contradict development isolation or declared service scope', () => {
  assert.equal(result(3, d => { d.inventory.external.push(3); }), 'gap');
  assert.equal(result(7, d => { d.inventory.services.pop(); }), 'gap');
  assert.equal(result(7, d => { delete d.inventory.services; }), 'unknown');
  assert.equal(result(7, d => { delete d.inventory.services; d.inventory.keys[0].services.push(2); }), 'gap');
  assert.equal(result(11, d => { d.departures[0].rotations[0].at = null; }), 'gap');
});

test('dates use the stated local calendar for rotations and a rolling year for restores', () => {
  assert.equal(result(11, d => { d.departures[0].rotations[0].at = '2026-12-30T14:59:59Z'; }), 'met');
  assert.equal(result(11, d => { delete d.timeZone; }), 'unknown');
  assert.equal(result(16, d => { d.restores[0].at = '2025-12-31T12:00:00Z'; }), 'met');
  assert.equal(result(16, d => { d.restores.push({ at: d.asOf, restored: false, verified: false }); }), 'gap');
  assert.equal(result(13, d => { d.alerts[0].acknowledgedAt = null; }), 'gap');
  assert.equal(result(13, d => { d.alerts = [{ at: d.asOf, acknowledgedAt: null }]; }), 'unknown');
  assert.equal(result(15, d => { d.patches[0].patchedAt = null; }), 'gap');
});

test('ambiguous identities, bad dates, unsupported fields and mixed types are rejected', () => {
  for (const edit of [
    d => { d.apiKey = 'never-log-me'; },
    d => { d.asOf = '2026-02-30T00:00:00Z'; },
    d => { d.timeZone = 'Invalid/Zone'; },
    d => { d.alerts[0].acknowledgedAt = '2026-12-30T03:00:00Z'; },
    d => { d.restores[0].at = '2027-01-02T00:00:00Z'; },
    d => { d.inventory.keys[0].id = 2; },
    d => { d.tls.push(d.tls[0]); },
    d => { d.isolation.push(d.isolation[0]); },
    d => { d.inventory.external.push(1); },
    d => { d.secretScans[0].findings = -1; },
    d => { d.tls[1].tls13 = 'true'; },
    d => { d.inventory.keys[1].id = 'never-log-me'; },
    d => { d.inventory.keys[0].services = []; },
    d => { d.logs.days = Infinity; },
    d => { d.traffic.events[0].label = 'unknown'; },
    d => { d.traffic.events[0].atMs = 21; },
    d => { d.revocations[0].requestedAt = '2026-12-30T04:00:00Z'; },
  ]) {
    const doc = sample();
    edit(doc);
    assert.throws(() => assessReadiness(doc), e => e.code === 'INVALID_REPORT' && !e.message.includes('never-log-me'));
  }
});

test('the evidence reader refuses a changed file even when its size is unchanged', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-reader-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'observations.json');
  fs.copyFileSync(example, file);
  const readSync = fs.readSync;
  let changed = false;
  t.mock.method(fs, 'readSync', (...args) => {
    const bytes = readSync(...args);
    if (!changed) {
      fs.utimesSync(file, 946684800, 946684800);
      changed = true;
    }
    return bytes;
  });
  assert.throws(() => readEvidence(file), { code: 'INVALID_REPORT' });
  assert.equal(changed, true);
});

test('CLI prints only derived results, uses an explicit gate, and never edits the evidence', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-ops-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'ops.json');
  const cmd = (...args) => run('readiness', '--evidence', file, '--json', ...args);
  fs.copyFileSync(example, file);
  const input = fs.readFileSync(file);
  const incomplete = cmd('--strict');
  assert.equal(incomplete.status, 3, incomplete.stderr);
  assert.deepEqual(JSON.parse(incomplete.stdout).summary, { met: 13, gap: 2, unknown: 1 });
  assert.equal(cmd().status, 0);
  assert.deepEqual(fs.readFileSync(file), input);
  const doc = sample();
  doc.inventory.registered.length = 0;
  fs.writeFileSync(file, JSON.stringify(doc));
  assert.equal(cmd('--strict').status, 4);
  const mixed = sample();
  mixed.traffic.events[1].autoBlocked = true;
  delete mixed.traffic.events[0].autoBlocked;
  fs.writeFileSync(file, JSON.stringify(mixed));
  assert.equal(cmd('--strict').status, 3);
  assert.match(run('readiness', '--evidence', file).stdout, /1 gap, 1 missing/);
  fs.writeFileSync(file, JSON.stringify(sample()));
  assert.equal(cmd('--strict').status, 0);
  assert.doesNotMatch(cmd().stdout, /2026-12-30T04:00|dailyLimit|requestedAt/);
  assert.match(run('readiness', '--evidence', file).stdout, /16 met/);
  assert.equal(run('readiness', '--project', dir).status, 1);
  assert.equal(run('check', '--evidence', file).status, 1);
  assert.equal(run('shield-replay', '--evidence', replay, '--strict').status, 0);
  assert.equal(run('readiness', '--evidence', file, '--evidence', file).status, 1);
  for (const invalid of ['{"never-log-me":', '{"name":"never-log-me"}', '{"a":1,"\\u0061":2}', Buffer.from([0xc0, 0x80])]) {
    fs.writeFileSync(file, invalid);
    const bad = cmd();
    assert.equal(bad.status, 1);
    assert.equal(JSON.parse(bad.stderr).errorCode, 'INVALID_REPORT');
    assert.doesNotMatch(bad.stderr, /never-log-me/);
  }
  // JSON.parse alone would keep the second name and accept this document.
  fs.writeFileSync(file, JSON.stringify(sample()).replace('"days":90', '"days":1,"\\u0064ays":90'));
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).logs.days, 90);
  assert.throws(() => readEvidence(file), { code: 'INVALID_REPORT' });
  fs.writeFileSync(file, Buffer.alloc(2 * 1024 * 1024 + 1, 32));
  assert.throws(() => readEvidence(file), { code: 'INVALID_REPORT' });
  assert.throws(() => readEvidence(dir), { code: 'INVALID_REPORT' });
  assert.equal(run('readiness').status, 1);
});
