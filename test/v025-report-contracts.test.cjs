'use strict';

// v0.25.0 report contracts: specificFirstPathway (BioQ /pathway·/ot_target), unitConsensusEnvelope
// (BioQ /gdsc·/tox_measured), driverCoverageCluster (BioQ /eggnog·/hprc) and freshnessRevisitLadder
// (AstroQ /freshness·/revisit/ladder), plus report/diff linkage and docs.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const contracts = require('../lib/contracts.cjs');
const { runDefense } = require('../scripts/pg-defense.cjs');

test('v0.25.0: specificFirstPathway ranks concrete pathways and never guesses generic ones', () => {
  const findings = [
    { file: 'package.json', control: '30', line: 1, message: 'pg below floor' },
    { file: 'src/db.js', control: '01', line: 4, message: 'raw concat' },
    { file: 'src/db.js', control: '19', line: 9, message: 'rls review' },
    { file: 'src/x.js', control: '55', line: 2, message: 'unmapped control' },
  ];
  const out = contracts.buildSpecificFirstPathway({ findings, cbom: { scannedFiles: 3 }, controls: [] });
  assert.equal(out.schema, 'node-pg-defense/specific-first-pathway/v1');
  const byControl = new Map(out.items.map((i) => [i.control, i]));
  assert.equal(byControl.get('30').specificity, 'exact_version');
  assert.equal(byControl.get('30').essential, true);
  assert.ok(byControl.get('30').tractability.includes('version_bump'));
  assert.ok(byControl.get('30').safetyEvents.includes('lockfile_skew'));
  // 30: 0.5*1 + 0.3*1 + 0.2*(1-1) = 0.8; 01: 0.5*0.75 + 0.3*1 + 0 = 0.675
  assert.equal(byControl.get('30').score, 0.8);
  assert.equal(byControl.get('01').score, 0.675);
  assert.equal(out.ranked[0], '30');
  assert.equal(byControl.get('30').rank, 1);
  // generic_review and unmapped controls get no rank and status needs_analysis.
  assert.equal(byControl.get('19').specificity, 'generic_review');
  assert.equal(byControl.get('19').rank, null);
  assert.equal(byControl.get('19').status, 'needs_analysis');
  assert.equal(byControl.get('55').rank, null);
  assert.equal(byControl.get('55').pathway, null);
  assert.deepEqual(out.needsAnalysis.sort(), ['19', '55']);
  assert.deepEqual(out.unmapped.map((u) => u.control), ['55']);
  assert.equal(out.summary.ranked, 2);
});

test('v0.25.0: unitConsensusEnvelope lists sources apart, marks missing unit/source unverified, and tracks supersession', () => {
  const out = contracts.buildUnitConsensusEnvelope({
    measurements: [
      // same quantity from two sources with the same value: agreed, listed apart
      { quantity: 'postgresql_minor_18', value: 7, unit: 'minor_version', source: 'vendor', sourceRelease: '2026-11-12' },
      { quantity: 'postgresql_minor_18', value: 7, unit: 'minor_version', source: 'knvd', sourceRelease: '2026-12-11' },
      // conflicting values in one unit
      { quantity: 'pgbouncer_patch', value: 2, unit: 'patch', source: 'vendor', sourceRelease: '2026-12-15' },
      { quantity: 'pgbouncer_patch', value: 1, unit: 'patch', source: 'nvd', sourceRelease: '2026-12-10' },
      // missing unit/source: unverified and cannot be a pass basis
      { quantity: 'node_minor_24', value: 24, source: 'vendor', sourceRelease: '2026-12-09' },
      { quantity: 'node_minor_24', value: 24 },
      // superseded within the same source and unit
      { quantity: 'postgresql_minor_17', value: 11, unit: 'minor_version', source: 'vendor', sourceRelease: '2026-08-13' },
      { quantity: 'postgresql_minor_17', value: 12, unit: 'minor_version', source: 'vendor', sourceRelease: '2026-11-12' },
    ],
    advisoryVintage: { asOf: '2026-12-16', status: 'fresh', ageDays: 2 },
    evidenceTruncation: { truncated: true },
  });
  assert.equal(out.schema, 'node-pg-defense/unit-consensus-envelope/v1');
  assert.equal(out.rule, 'merge_sources_forbidden_unverified_cannot_pass');
  assert.equal(out.summaryBasis, 'truncated');
  const groups = new Map(out.groups.map((g) => [g.quantity, g]));
  assert.equal(groups.get('postgresql_minor_18').agreement, 'agreed');
  assert.deepEqual(groups.get('postgresql_minor_18').sources, ['knvd', 'vendor']);
  assert.equal(groups.get('postgresql_minor_18').values.length, 2);
  assert.equal(groups.get('pgbouncer_patch').agreement, 'conflict');
  assert.equal(groups.get('node_minor_24').agreement, 'unverified');
  assert.ok(groups.get('node_minor_24').values.every((v) => v.unverified && v.passBasis === false));
  assert.equal(out.unverified.length, 2);
  const v17 = groups.get('postgresql_minor_17').values;
  const old = v17.find((v) => v.value === 11);
  assert.equal(old.supersededBy, '2026-11-12');

  const single = contracts.buildUnitConsensusEnvelope({
    measurements: [{ quantity: 'x', value: 1, unit: 'u', source: 'vendor', sourceRelease: '2026-12-01' }],
  });
  assert.equal(single.groups[0].agreement, 'single_source');
  assert.equal(single.summaryBasis, 'all_matches');
});

test('v0.25.0: driverCoverageCluster always emits the family census and exposes postgres.js/prisma as no_rule', () => {
  const files = [
    {
      path: 'package.json',
      text: JSON.stringify({
        dependencies: { pg: '8.21.0', postgres: '3.4.0', '@prisma/client': '6.0.0', slonik: '46.0.0' },
      }),
    },
    {
      path: 'src/db.js',
      text: [
        "const { Pool } = require('pg');",
        "const postgres = require('postgres');",
        "const { PrismaClient } = require('@prisma/client');",
        'const pool = new Pool(); pool.query("SELECT 1");',
        'const sql = postgres(); sql`SELECT 1`;',
        'const prisma = new PrismaClient(); prisma.$queryRaw`SELECT 1`;',
      ].join('\n'),
    },
  ];
  const out = contracts.buildDriverCoverageCluster({ files });
  assert.equal(out.schema, 'node-pg-defense/driver-coverage-cluster/v1');
  assert.equal(out.caveat, 'call_site_ratio_not_statistical_coverage');
  assert.equal(out.clusters.length, 11);
  const byFamily = new Map(out.clusters.map((c) => [c.family, c]));
  for (const family of ['node-postgres', 'postgres.js', 'prisma', 'drizzle', 'knex', 'sequelize', 'typeorm', 'kysely', 'mikro-orm', 'slonik', 'pg-promise']) {
    assert.ok(byFamily.has(family), family);
  }
  assert.ok(byFamily.get('postgres.js').detected);
  assert.deepEqual(byFamily.get('postgres.js').gaps, ['no_rule']);
  assert.deepEqual(byFamily.get('postgres.js').rules, []);
  assert.ok(byFamily.get('prisma').detected);
  assert.deepEqual(byFamily.get('prisma').gaps, ['no_rule']);
  assert.ok(byFamily.get('node-postgres').detected);
  assert.deepEqual(byFamily.get('node-postgres').gaps, []);
  assert.ok(byFamily.get('node-postgres').coverage.of >= 1);
  assert.ok(byFamily.get('slonik').detected);
  assert.deepEqual(byFamily.get('slonik').gaps, ['partial']);
  assert.deepEqual(byFamily.get('knex').gaps, ['not_present']);
  assert.equal(out.summary.notPresent, 11 - 4);

  // Census is still complete for an empty project.
  const empty = contracts.buildDriverCoverageCluster({});
  assert.equal(empty.clusters.length, 11);
  assert.ok(empty.clusters.every((c) => c.gaps.includes('not_present')));
});

test('v0.25.0: freshnessRevisitLadder degrades on stale/unavailable layers and excludes revisit candidates', () => {
  const nowMs = Date.parse('2026-12-18T00:00:00Z');
  const full = contracts.buildFreshnessRevisitLadder({
    advisoryVintage: { asOf: '2026-12-16', status: 'fresh' },
    nowMs,
  });
  assert.equal(full.schema, 'node-pg-defense/freshness-revisit-ladder/v1');
  assert.equal(full.verdictConfidence, 'full');
  assert.equal(full.cleanSummaryAllowed, true);
  assert.deepEqual(
    full.ladder.map((l) => l.rung),
    ['kev_24h', 'cve_7d', 'vendor_30d', 'pqc_standard_90d', 'references_180d'],
  );
  assert.ok(full.layers.find((l) => l.name === 'nvd').status === 'fresh');
  assert.ok(full.layers.find((l) => l.name === 'pqc_references').ageDays === 0);

  const stale = contracts.buildFreshnessRevisitLadder({
    advisoryVintage: { asOf: '2026-09-01', status: 'stale' },
    nowMs,
  });
  assert.equal(stale.verdictConfidence, 'degraded');
  assert.equal(stale.cleanSummaryAllowed, false);
  assert.ok(stale.layers.some((l) => l.status === 'stale'));

  const unavailable = contracts.buildFreshnessRevisitLadder({
    layers: [
      { name: 'nvd', asOf: null, ttlDays: 30 },
      { name: 'vendor', asOf: '2026-12-16', ttlDays: 30 },
    ],
    nowMs,
  });
  assert.equal(unavailable.verdictConfidence, 'degraded');
  assert.equal(unavailable.layers[0].status, 'unavailable');

  // Previous report with missing layer -> one_side_empty; pairs are not "zero violations".
  const prev = {
    freshnessRevisitLadder: { layers: [{ name: 'nvd', asOf: '2026-12-10', status: 'fresh' }] },
    revisit: {
      revealed: [
        { control: '09', status: 'truncated' },
        { control: '31', status: 'truncated' },
      ],
      knownRules: ['09'],
    },
  };
  const withPrev = contracts.buildFreshnessRevisitLadder({
    advisoryVintage: { asOf: '2026-12-16', status: 'fresh' },
    previousReport: prev,
    nowMs,
  });
  assert.equal(withPrev.pairs.find((p) => p.before === '2026-12-10').status, 'comparable');
  assert.equal(withPrev.pairs.find((p) => p.before === null).status, 'one_side_empty');
  assert.equal(withPrev.revisit.excluded, true);
  assert.equal(withPrev.revisit.revealedCount, 2);
  assert.equal(withPrev.revisit.candidates.length, 2);
  assert.equal(withPrev.revisit.candidates[0].known, true);
  assert.ok(withPrev.revisit.candidates.every((c) => Array.isArray(c.caveats) && c.caveats.length > 0));
  assert.equal(withPrev.verdictConfidence, 'degraded');
});

test('v0.25.0: check report always carries the four new contracts, diff carries verdict changes, docs describe them', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-contracts-v025-'));
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'svc', dependencies: { pg: '8.20.0', postgres: '3.4.0' } }));
    fs.writeFileSync(path.join(dir, 'index.js'), "const { Pool } = require('pg');\nconst pool = new Pool();\npool.query(\"SELECT pg_read_file('/etc/passwd')\");\n");
    fs.writeFileSync(path.join(dir, 'm.sql'), 'SELECT * INTO t2 FROM t;\n');
    const report = runDefense('check', dir);
    for (const key of ['specificFirstPathway', 'unitConsensusEnvelope', 'driverCoverageCluster', 'freshnessRevisitLadder']) {
      assert.ok(report[key], key);
      assert.match(report[key].schema, /^node-pg-defense\//);
    }
    assert.ok(report.driverCoverageCluster.clusters.some((c) => c.family === 'postgres.js' && c.gaps.includes('no_rule')));
    assert.equal(report.freshnessRevisitLadder.verdictConfidence, 'full');
    assert.ok(report.unitConsensusEnvelope.values.length > 0);

    const before = JSON.parse(JSON.stringify(report));
    const after = JSON.parse(JSON.stringify(report));
    after.specificFirstPathway.summary.ranked += 1;
    after.unitConsensusEnvelope.summary.conflict += 1;
    after.freshnessRevisitLadder.verdictConfidence = 'degraded';
    const diff = contracts.diffDefenseReports(before, after);
    for (const key of ['specificFirstPathway', 'unitConsensusEnvelope', 'freshnessRevisitLadder']) {
      assert.ok(diff.contracts.changed.includes(key), key);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const root = path.resolve(__dirname, '..');
  const controlsMd = fs.readFileSync(path.join(root, 'docs', 'controls.md'), 'utf8');
  const references = fs.readFileSync(path.join(root, 'docs', 'references.md'), 'utf8');
  for (const name of ['specificFirstPathway', 'unitConsensusEnvelope', 'driverCoverageCluster', 'freshnessRevisitLadder']) {
    assert.match(controlsMd, new RegExp(name));
  }
  assert.match(controlsMd, /0\.5×specificity/);
  assert.match(controlsMd, /needs_analysis/);
  assert.match(controlsMd, /degraded/);
  for (const endpoint of ['/pathway', '/ot_target', '/gdsc', '/tox_measured', '/eggnog', '/hprc', '/freshness', '/revisit/ladder']) {
    assert.ok(references.includes(endpoint), endpoint);
  }
});
