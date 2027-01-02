'use strict';

// Evaluate supplied observations only. An empty set is never evidence of success.
const { requireValid, record, uint, id, bool } = require('./operation-input.cjs');
const { replayTraffic } = require('./request-shield.cjs');

const prompts = [
  ['Public inventory', 'Compare externally exposed assets with the independently maintained register.'],
  ['TLS 1.3', 'Record an actual TLS 1.3 check for each external service.', '36'],
  ['Development sites', 'Review every development site for external reachability.'],
  ['Service isolation', 'Confirm isolation for every directed pair of service boundaries.'],
  ['Source secrets', 'Supply a complete secret scan for every repository, without any secret values.', '35'],
  ['One-time recovery', 'Check successful recovery and refusal without the factor, after use and after expiry.'],
  ['Key separation', 'Map each opaque key ID to one service. Account for every declared service.'],
  ['Daily spend caps', 'Confirm an enforced positive daily limit for every AI and cloud key.'],
  ['API ownership', 'Supply owner and non-owner outcomes for every API in scope.', '19'],
  ['Automatic blocking', 'Supply measured automatic decisions with both ordinary and unwanted traffic.'],
  ['Offboarding', 'Match each departing user’s key inventory to rotations on the same local day.'],
  ['External key withdrawal', 'Confirm rejection within 300 seconds while a separate key remains usable.'],
  ['Critical alert acknowledgement', 'Confirm a human response within 600 seconds of each alert.'],
  ['Log retention', 'Check the separate log store and at least 90 days of retention.', '28'],
  ['Known fixes', 'Check remediation within seven days of each known issue.', '30'],
  ['Restore drill', 'Verify a successful restore and integrity check within the last 12 months.'],
];

const bools = names => Object.fromEntries(names.map(name => [name, bool]));
const verdict = ok => ok ? 'met' : 'gap';
function list(value, where) {
  requireValid(Array.isArray(value) && value.length <= 20000, where);
  return value;
}

function ids(values, where) {
  const rows = list(values, where);
  const set = new Set(rows);
  requireValid(set.size === rows.length && rows.every(id), where);
  return set;
}

function fields(row, validators, where) {
  record(row, Object.keys(validators), [], where);
  for (const [key, valid] of Object.entries(validators)) requireValid(valid(row[key]), where);
}

// An observed gap survives missing observations. The counts retain both pieces of information.
function measurement(expected, results) {
  const gaps = results.filter(t => t === 'gap').length;
  const missing = expected - results.length + results.filter(t => t === 'unknown').length;
  return {
    status: gaps ? 'gap' : !expected || missing ? 'unknown' : 'met',
    expected, gaps, missing,
  };
}

function rowsFor(scope, rows, key, validators, inspect, where) {
  const observed = new Set();
  const results = [];
  for (const row of list(rows, where)) {
    fields(row, { [key]: id, ...validators }, where);
    requireValid(!observed.has(row[key]), where);
    observed.add(row[key]);
    const outcome = inspect(row);
    if (scope.has(row[key])) results.push(outcome);
  }
  return measurement(scope.size, results);
}

function instant(text, latest = Infinity) {
  requireValid(typeof text === 'string' && /^[1-9]\d{3}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(text), 'UTC time');
  const t = Date.parse(text);
  requireValid(Number.isFinite(t) && t <= latest && new Date(t).toISOString() === text.slice(0, -1) + '.000Z', 'UTC time');
  return t;
}

function deadline(start, end, asOf, seconds) {
  const a = instant(start, asOf);
  const b = end === null ? asOf : instant(end, asOf);
  requireValid(a <= b, 'event order');
  if (b - a > seconds * 1000) return 'gap';
  return end === null ? 'unknown' : 'met';
}

function localDay(zone) {
  if (zone === undefined) return null;
  requireValid(typeof zone === 'string' && zone.length <= 64 && /^(?:UTC|[A-Za-z_]+\/[A-Za-z0-9_+/-]+)$/.test(zone), 'time zone');
  try {
    const fmt = new Intl.DateTimeFormat('en-CA', { timeZone: zone, year: 'numeric', month: '2-digit', day: '2-digit' });
    return value => fmt.format(value);
  } catch { requireValid(false, 'time zone'); }
}

function offboarding(rows, day, asOf) {
  const results = [];
  let expected = 0;
  for (const row of list(rows, 'departures')) {
    record(row, ['leftAt', 'keys', 'rotations'], [], 'departure');
    const start = instant(row.leftAt, asOf);
    const keys = ids(row.keys, 'departure keys');
    requireValid(keys.size > 0, 'departure keys');
    expected += keys.size;
    const rotated = new Set();
    for (const entry of list(row.rotations, 'rotations')) {
      record(entry, ['key', 'at'], [], 'rotation');
      requireValid(keys.has(entry.key) && !rotated.has(entry.key), 'rotation key');
      rotated.add(entry.key);
      const end = entry.at === null ? asOf : instant(entry.at, asOf);
      requireValid(end >= start, 'rotation order');
      if (!day) results.push('unknown');
      else if (day(start) !== day(end)) results.push('gap');
      else results.push(entry.at === null ? 'unknown' : 'met');
    }
  }
  return measurement(expected, results);
}

function serviceChecks(services, keys, isolation, hasScope) {
  // Count observed directions without materialising the Cartesian product.
  const pairs = new Set();
  const checks = [];
  for (const row of list(isolation, 'isolation')) {
    fields(row, { source: id, target: id, allowed: bool }, 'isolation');
    const pair = row.source + '/' + row.target;
    requireValid(row.source !== row.target && !pairs.has(pair), 'isolation pair');
    pairs.add(pair);
    if (services.has(row.source) && services.has(row.target)) checks.push(verdict(!row.allowed));
  }
  const owners = new Set();
  const known = new Set();
  const shared = new Set();
  const capped = new Set();
  const external = new Set();
  for (const key of list(keys, 'keys')) {
    record(key, ['id', 'services', 'provider', 'external'], [], 'key');
    requireValid(id(key.id) && !known.has(key.id) && bool(key.external) &&
      ['ai', 'cloud', 'other'].includes(key.provider), 'key');
    known.add(key.id);
    const bindings = ids(key.services, 'key services');
    requireValid(bindings.size > 0, 'key services');
    for (const service of bindings) {
      owners.add(service);
      if (bindings.size > 1) shared.add(service);
    }
    if (key.external) external.add(key.id);
    if (key.provider !== 'other') capped.add(key.id);
  }
  const bindings = [...owners].map(s => {
    if (shared.has(s)) return 'gap';
    return hasScope ? verdict(services.has(s)) : 'unknown';
  });
  const referenced = new Set([...owners, ...services]);
  return {
    isolation: measurement(services.size > 1 ? services.size * (services.size - 1) : 0, checks),
    separation: measurement(referenced.size, bindings),
    capped, external,
  };
}

function restoreDrill(rows, asOf) {
  const cutoff = new Date(asOf);
  const month = cutoff.getUTCMonth();
  cutoff.setUTCFullYear(cutoff.getUTCFullYear() - 1);
  if (cutoff.getUTCMonth() !== month) cutoff.setUTCDate(0); // Feb 29 -> Feb 28
  let latest = -Infinity;
  let ok = false;
  for (const row of list(rows, 'restores')) {
    record(row, ['at', 'restored', 'verified'], [], 'restore drill');
    const at = instant(row.at, asOf);
    requireValid(bool(row.restored) && bool(row.verified), 'restore drill');
    const passed = row.restored && row.verified && at >= cutoff.getTime();
    if (at > latest) ok = passed;
    else if (at === latest) ok = ok && passed;
    latest = Math.max(latest, at);
  }
  return measurement(1, rows.length ? [verdict(ok)] : []);
}

function assessReadiness(doc) {
  record(doc, ['schema', 'asOf'], ['timeZone', 'inventory', 'tls', 'exposure', 'isolation',
    'secretScans', 'reset', 'budgets', 'ownership', 'traffic', 'departures', 'revocations',
    'alerts', 'logs', 'patches', 'restores'], 'operations document');
  requireValid(doc.schema === 'node-pg-defense/operations/v1', 'operations schema');
  const asOf = instant(doc.asOf);
  const day = localDay(doc.timeZone);
  const { inventory = {}, isolation = [], departures = [], alerts = [], patches = [], restores = [] } = doc;
  record(inventory, [], ['external', 'registered', 'development', 'services', 'repositories',
    'resetFlows', 'keys', 'apis'], 'inventory');
  const scope = field => ids(Object.hasOwn(inventory, field) ? inventory[field] : [], 'inventory.' + field);
  const rows = field => Object.hasOwn(doc, field) ? doc[field] : [];
  const external = scope('external');
  const registered = scope('registered');
  const byService = serviceChecks(scope('services'), Object.hasOwn(inventory, 'keys') ? inventory.keys : [],
    isolation, Object.hasOwn(inventory, 'services'));
  const tests = [];
  tests.push(measurement(external.size, Object.hasOwn(inventory, 'registered')
    ? [...external].map(i => verdict(registered.has(i))) : []));
  tests.push(rowsFor(external, rows('tls'), 'asset', { tls13: bool }, r => verdict(r.tls13), 'tls'));
  const dev = scope('development');
  const exposure = rowsFor(dev, rows('exposure'), 'site', { externalReachable: bool },
    r => verdict(!r.externalReachable && !external.has(r.site)), 'exposure');
  const tested = new Set(rows('exposure').map(r => r.site));
  for (const site of dev) {
    if (external.has(site) && !tested.has(site)) {
      exposure.status = 'gap';
      exposure.gaps++;
    }
  }
  tests.push(exposure);
  tests.push(byService.isolation);
  tests.push(rowsFor(scope('repositories'), rows('secretScans'), 'repo', { complete: bool, findings: uint },
    r => r.findings ? 'gap' : r.complete ? 'met' : 'unknown', 'secretScans'));
  tests.push(rowsFor(scope('resetFlows'), rows('reset'), 'flow',
    bools(['validAccepted', 'missingAccepted', 'replayAccepted', 'expiredAccepted']),
    r => verdict(r.validAccepted && !r.missingAccepted && !r.replayAccepted && !r.expiredAccepted), 'reset'));
  tests.push(byService.separation);
  tests.push(rowsFor(byService.capped, rows('budgets'), 'key', { dailyLimit: uint, hardStop: bool },
    r => verdict(r.dailyLimit > 0 && r.hardStop), 'budgets'));
  tests.push(rowsFor(scope('apis'), rows('ownership'), 'api', bools(['ownerAccepted', 'otherAccepted']),
    r => verdict(r.ownerAccepted && !r.otherAccepted), 'ownership'));
  const replay = doc.traffic === undefined ? null : replayTraffic(doc.traffic);
  if (replay) {
    const { status, wrong, missing, missingClasses } = replay.measured;
    tests.push({ status, expected: replay.seen, gaps: wrong, missing, missingClasses });
  } else tests.push(measurement(1, []));
  tests.push(offboarding(departures, day, asOf));
  tests.push(rowsFor(byService.external, rows('revocations'), 'key',
    { requestedAt: t => typeof t === 'string', rejectedAt: t => t === null || typeof t === 'string', otherKeyWorks: bool },
    r => {
      const timely = deadline(r.requestedAt, r.rejectedAt, asOf, 300);
      return r.otherKeyWorks ? timely : 'gap';
    }, 'revocations'));
  tests.push(measurement(list(alerts, 'alerts').length, alerts.map(r => {
    record(r, ['at', 'acknowledgedAt'], [], 'alert');
    return deadline(r.at, r.acknowledgedAt, asOf, 600);
  })));
  if (doc.logs !== undefined) fields(doc.logs, { separate: bool, days: uint }, 'logs');
  tests.push(measurement(1, doc.logs ? [verdict(doc.logs.separate && doc.logs.days >= 90)] : []));
  tests.push(measurement(list(patches, 'patches').length, patches.map(r => {
    record(r, ['knownAt', 'patchedAt'], [], 'patch');
    return deadline(r.knownAt, r.patchedAt, asOf, 7 * 86400);
  })));
  tests.push(restoreDrill(restores, asOf));
  const summary = { met: 0, gap: 0, unknown: 0 };
  const checks = tests.map((result, i) => {
    const [name, action, relatedControl] = prompts[i];
    summary[result.status]++;
    return { id: i + 1, name, ...result, ...(relatedControl ? { relatedControl } : {}), action };
  });
  return { schema: 'node-pg-defense/readiness-result/v1', asOf: doc.asOf, scope: 'submitted-observations-only',
    summary, checks, ...(replay ? { replay } : {}) };
}

module.exports = { assessReadiness };
