'use strict';

// Opt-in middleware. Never read forwarding headers, cookies, IPs or request bodies.
const { requireValid, record, uint, id, bool } = require('./operation-input.cjs');
const DEFAULT_TTL = 60000;
const DEFAULT_CAP = 4096;
const validTtl = n => uint(n) && n >= 1000 && n <= 3600000;
const validCap = n => uint(n) && n > 0 && n <= 65536;
const validMode = m => ['observe', 'enforce', 'off'].includes(m);
const validIdentity = k => id(k) || (typeof k === 'string' && k.length > 0 && k.length <= 128 && k.trim().length > 0);

function engine(ttlMs, maxSubjects) {
  // Fixed deadlines in insertion order. Repeated hits cannot extend a quarantine forever.
  const until = new Map();
  const stats = { seen: 0, decoys: 0, wouldBlock: 0, overflows: 0 };
  function expire(at) {
    for (const [key, end] of until) {
      if (end > at) break;
      until.delete(key);
    }
  }
  function inspect(at, key, decoy) {
    expire(at);
    stats.seen++;
    const held = until.has(key);
    if (decoy) {
      stats.decoys++;
      if (key !== null && !held) {
        if (until.size < maxSubjects) until.set(key, at + ttlMs);
        else stats.overflows++;
      }
    }
    if (decoy || held) stats.wouldBlock++;
    return decoy ? 'decoy' : held ? 'quarantine' : null;
  }
  return { inspect, stats, until, expire };
}

function createShield(options) {
  record(options, ['decoys'], ['mode', 'identify', 'ttlMs', 'maxSubjects', 'onEvent', 'now'], 'shield options');
  const { decoys, identify, ttlMs = DEFAULT_TTL, maxSubjects = DEFAULT_CAP,
    now = () => performance.now(), onEvent } = options;
  let mode = options.mode === undefined ? 'observe' : options.mode;
  requireValid(validMode(mode) && validTtl(ttlMs) && validCap(maxSubjects), 'shield policy');
  requireValid(typeof now === 'function' && (identify === undefined || typeof identify === 'function') &&
    (onEvent === undefined || typeof onEvent === 'function'), 'shield callback');
  requireValid(Array.isArray(decoys) && decoys.length > 0 && decoys.length <= 64, 'reserved paths');
  const paths = new Set();
  for (const p of decoys) {
    requireValid(typeof p === 'string' && p.length > 1 && p.length <= 256 &&
      /^\/[A-Za-z0-9._~/-]+$/.test(p) && !p.slice(1).split('/').some(s => !s || s === '.' || s === '..') &&
      !paths.has(p), 'reserved path');
    paths.add(p);
  }
  const state = engine(ttlMs, maxSubjects);
  let blocked = 0;
  let errors = 0;
  let last = 0;
  function clock() {
    const t = now();
    if (!Number.isFinite(t) || t < last || t > Number.MAX_SAFE_INTEGER - ttlMs) {
      if (t && typeof t.then === 'function') Promise.resolve(t).catch(() => {});
      throw Error('invalid clock');
    }
    last = t;
    return t;
  }
  function countError() { errors++; }
  function subject(req) {
    if (!identify) return null;
    try {
      const k = identify(req);
      if (k == null) return null;
      if (validIdentity(k)) return k;
      if (typeof k.then === 'function') Promise.resolve(k).catch(() => {});
    } catch { /* Do not expose application errors. */ }
    countError();
    return null;
  }
  function send(reason, deny) {
    if (!onEvent) return;
    try {
      const result = onEvent({ reason, action: deny ? 'block' : 'would-block' });
      if (result && typeof result.then === 'function') Promise.resolve(result).catch(countError);
    } catch { countError(); }
  }
  function guard(req, res, next) {
    if (mode === 'off') return next();
    let reason;
    try {
      const url = req.url;
      const mark = url.indexOf('?');
      const path = mark < 0 ? url : url.slice(0, mark);
      const key = subject(req);
      reason = state.inspect(clock(), key, paths.has(path));
    } catch { countError(); }
    // Application and response errors belong to the framework. Do not call next twice.
    if (!reason) return next();
    const deny = mode === 'enforce';
    send(reason, deny);
    if (!deny) return next();
    blocked++;
    res.statusCode = reason === 'decoy' ? 404 : 403;
    res.setHeader('Cache-Control', 'no-store');
    return res.end();
  }
  guard.stats = () => {
    try { state.expire(clock()); } catch { countError(); }
    return { mode, ...state.stats, blocked, tracked: state.until.size, errors };
  };
  guard.release = key => state.until.delete(key);
  guard.setMode = value => {
    requireValid(validMode(value), 'shield mode');
    if (value !== mode) state.until.clear();
    mode = value;
  };
  return guard;
}

// The same decision logic runs against a caller-labelled, anonymised timeline.
// The measured outcome is independent of what this policy would have done.
function replayTraffic(data) {
  record(data, ['schema', 'events'], ['ttlMs', 'maxSubjects'], 'replay');
  const { ttlMs = DEFAULT_TTL, maxSubjects = DEFAULT_CAP, events } = data;
  requireValid(data.schema === 'node-pg-defense/replay/v1' && validTtl(ttlMs) && validCap(maxSubjects) &&
    Array.isArray(events) && events.length <= 20000, 'replay');
  const state = engine(ttlMs, maxSubjects);
  let last = 0, normal = 0, missed = 0, falsePositives = 0;
  let observed = 0, measuredMisses = 0, measuredFalsePositives = 0;
  for (const e of events) {
    record(e, ['atMs', 'subject', 'kind', 'label'], ['autoBlocked'], 'replay event');
    requireValid(uint(e.atMs) && e.atMs >= last && e.atMs <= Number.MAX_SAFE_INTEGER - ttlMs &&
      (e.subject === null || id(e.subject)) && ['decoy', 'request'].includes(e.kind) &&
      ['normal', 'unwanted'].includes(e.label), 'replay event');
    last = e.atMs;
    const deny = Boolean(state.inspect(e.atMs, e.subject, e.kind === 'decoy'));
    const wanted = e.label === 'normal';
    if (wanted) normal++;
    if (wanted && deny) falsePositives++;
    if (!wanted && !deny) missed++;
    if (Object.hasOwn(e, 'autoBlocked')) {
      requireValid(bool(e.autoBlocked), 'observed outcome');
      observed++;
      if (wanted && e.autoBlocked) measuredFalsePositives++;
      if (!wanted && !e.autoBlocked) measuredMisses++;
    }
  }
  const missingClasses = Number(normal === 0) + Number(normal === events.length);
  const both = missingClasses === 0;
  const wrong = measuredFalsePositives + measuredMisses;
  return {
    schema: 'node-pg-defense/replay-result/v1',
    status: missed || falsePositives || state.stats.overflows ? 'gap' : both ? 'met' : 'unknown',
    ...state.stats, normal, unwanted: events.length - normal, falsePositives, missed,
    measured: {
      observed, wrong, missing: events.length - observed, missingClasses,
      falsePositives: measuredFalsePositives, missed: measuredMisses,
      status: wrong ? 'gap' : both && observed === events.length ? 'met' : 'unknown',
    },
  };
}

module.exports = { createShield, replayTraffic };
