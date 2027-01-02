'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createShield, replayTraffic } = require('../lib/request-shield.cjs');
const sample = () => JSON.parse(require('node:fs').readFileSync(
  require('node:path').resolve(__dirname, '../docs/examples/shield-replay.json'), 'utf8'));

function call(mw, url, account, headers = {}) {
  const res = { headers: {}, setHeader(k, v) { this.headers[k] = v; }, end() { this.ended = true; } };
  let next = 0;
  const req = { url, account, headers, socket: { remoteAddress: '192.0.2.8' } };
  mw(req, res, () => { next++; });
  assert.equal(Number(Boolean(res.ended)) + next, 1);
  return { ...res, next };
}

test('observe is the default and never hands URL, identity or headers to the sink', () => {
  const events = [];
  const guard = createShield({ decoys: ['/unused'], identify: req => req.account, onEvent: e => events.push(e) });
  assert.equal(call(guard, '/unused?key=do-not-copy', 'test-subject', { authorization: 'do-not-copy' }).next, 1);
  assert.equal(call(guard, '/invoices', 'test-subject').next, 1);
  assert.equal(guard.stats().wouldBlock, 2);
  assert.equal(guard.stats().blocked, 0);
  assert.equal(events.length, 2);
  assert.doesNotMatch(JSON.stringify([events, guard.stats()]), /key=|unused|invoices|test-subject|do-not-copy|192\.0/);
  guard.setMode('enforce');
  assert.equal(call(guard, '/invoices', 'test-subject').next, 1);
});

test('quarantine is scoped to an explicit identity, expires at the boundary and can be cleared', () => {
  let now = 0;
  const guard = createShield({ decoys: ['/unused'], mode: 'enforce', identify: r => r.account, now: () => now, ttlMs: 1000 });
  assert.equal(call(guard, '/unused-later', 'a').next, 1);
  assert.equal(call(guard, '/app?dest=/unused', 'a').next, 1);
  const hit = call(guard, '/unused?ignored', 'a');
  assert.equal(hit.statusCode, 404);
  assert.equal(hit.headers['Cache-Control'], 'no-store');
  assert.equal(call(guard, '/app', 'b').next, 1);
  now = 999;
  assert.equal(call(guard, '/app', 'a').statusCode, 403);
  now = 1000;
  assert.equal(call(guard, '/app', 'a').next, 1);
  call(guard, '/unused', 'a');
  assert.equal(guard.release('a'), true);
  assert.equal(call(guard, '/app', 'a').next, 1);
  call(guard, '/unused', 'a');
  guard.setMode('off');
  assert.equal(call(guard, '/unused', 'a').next, 1);
  guard.setMode('enforce');
  assert.equal(call(guard, '/app', 'a').next, 1);
});

test('no automatic IP or forwarded-header quarantine, including missing identifiers', () => {
  const guard = createShield({ decoys: ['/private-bait'], mode: 'enforce' });
  const headers = { 'x-forwarded-for': '192.0.2.1' };
  assert.equal(call(guard, '/private-bait', undefined, headers).statusCode, 404);
  assert.equal(call(guard, '/', undefined, headers).next, 1);
  assert.equal(guard.stats().tracked, 0);
});

test('fixed capacity, sink and identity errors do not take the application down', () => {
  const guard = createShield({ mode: 'enforce', decoys: ['/bait'], maxSubjects: 1,
    identify: req => { if (req.account === 'error') throw Error('private'); return req.account; },
    onEvent() { throw Error('private'); } });
  call(guard, '/bait', 'a');
  call(guard, '/bait', 'b');
  assert.equal(guard.stats().tracked, 1);
  assert.equal(guard.stats().overflows, 1);
  assert.equal(call(guard, '/', 'b').next, 1);
  assert.equal(call(guard, '/', 'a').statusCode, 403);
  assert.equal(call(guard, '/', 'error').next, 1);
  assert.equal(call(guard, '/bait', 'error').statusCode, 404);
  assert.doesNotMatch(JSON.stringify(guard.stats()), /private/);
  assert.throws(() => guard({ url: '/' }, {}, () => { throw Error('app error'); }), /app error/);
});

test('async callback errors are contained and a bad clock does not create an indefinite hold', async () => {
  const failing = async () => { throw Error('unavailable'); };
  const guard = createShield({ mode: 'enforce', decoys: ['/unused'], identify: failing, onEvent: failing });
  assert.equal(call(guard, '/unused').statusCode, 404);
  const clock = createShield({ mode: 'enforce', decoys: ['/unused'], now: failing });
  assert.equal(call(clock, '/unused').next, 1);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(guard.stats().errors, 2);
  assert.equal(guard.stats().tracked, 0);
  assert.equal(clock.stats().errors, 2);
});

test('live decisions and offline decisions agree under load, repeated signals and expiry', () => {
  const events = [];
  let now = 0;
  const policy = { maxSubjects: 3, ttlMs: 1000 };
  const guard = createShield({ ...policy, mode: 'enforce', decoys: ['/marker'],
    identify: req => req.account, now: () => now });
  for (let i = 0; i < 300; i++) {
    now += 41;
    const marker = i % 3 === 0;
    const subject = i % 7 || null;
    const { next } = call(guard, marker ? '/marker' : '/ordinary', subject);
    events.push({ atMs: now, subject, kind: marker ? 'decoy' : 'request',
      label: i % 4 === 0 ? 'normal' : 'unwanted', autoBlocked: !next });
  }
  const replay = replayTraffic({ schema: 'node-pg-defense/replay/v1', events, ...policy });
  assert.ok(replay.overflows > 0);
  assert.equal(replay.overflows, guard.stats().overflows);
  assert.equal(replay.wouldBlock, guard.stats().blocked);
  assert.equal(replay.measured.falsePositives, replay.falsePositives);
  assert.equal(replay.measured.missed, replay.missed);
  assert.ok(replay.measured.missed > 0 && replay.measured.falsePositives > 0);
});

test('reserved exact paths and constrained options only', () => {
  for (const opts of [{}, { decoys: [] }, { decoys: ['/'] }, { decoys: ['/a?x'] }, { decoys: ['/x/../y'] },
    { decoys: ['/x'], mode: 'on' }, { decoys: ['/x'], ttlMs: 0 }, { decoys: ['/x'], maxSubjects: Infinity },
    { decoys: ['/x'], trustProxy: true }]) assert.throws(() => createShield(opts));
});

test('replay counts independent labels, unaffected subjects, misses and expiry without retaining subjects', () => {
  const data = sample();
  const clean = replayTraffic(data);
  assert.equal(clean.status, 'met');
  assert.deepEqual([clean.wouldBlock, clean.falsePositives, clean.missed], [2, 0, 0]);
  data.events[1].subject = 1;
  data.events[2].subject = null;
  const gap = replayTraffic(data);
  assert.equal(gap.status, 'gap');
  assert.deepEqual([gap.falsePositives, gap.missed], [1, 1]);
  assert.doesNotMatch(JSON.stringify(gap), /subject|autoBlocked|atMs/);
  data.events = [];
  assert.equal(replayTraffic(data).status, 'unknown');
  data.events = sample().events.slice(0, 1);
  assert.equal(replayTraffic(data).status, 'unknown');
  assert.equal(replayTraffic(data).measured.missingClasses, 1);
});
