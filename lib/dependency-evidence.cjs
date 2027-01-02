'use strict';

const { createHash } = require('node:crypto');
const path = require('node:path');

const MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const LOCK_MANAGERS = new Map([['pnpm-lock.yaml', 'pnpm'], ['yarn.lock', 'yarn']]);
const PUBLIC_PACKAGES = new Set([
  'pg', 'pg-native', 'libpq', 'pg-promise', 'pg-format', 'pg-connection-string', 'knex', 'kysely',
  'drizzle-orm', 'sequelize', 'typeorm', '@mikro-orm/core', '@mikro-orm/postgresql',
  '@mikro-orm/knex', '@mikro-orm/sql',
]);
const EXACT_VERSION = /^(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const PRINTABLE_VERSION = /^\d{1,9}\.\d{1,9}\.\d{1,9}(?:-(?:alpha|beta|rc)(?:\.\d{1,6})?)?$/;
const PUBLIC_ADVISORY = /^(?:CVE-\d{4}-\d{4,12}|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4})$/;
const SHA256 = /^[a-f0-9]{64}$/;
const CLIENT_FIX = new Map([[14, 23], [15, 18], [16, 14], [17, 10], [18, 4]]);

function sha256(data) {
  return createHash('sha256').update(data).digest('hex');
}

function fresh(isoDate, now) {
  if (typeof isoDate !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(isoDate)) return false;
  const ms = Date.parse(isoDate);
  const canonical = isoDate.includes('.') ? isoDate : isoDate.slice(0, -1) + '.000Z';
  if (!Number.isFinite(ms) || new Date(ms).toISOString() !== canonical) return false;
  return ms <= now && now - ms <= MAX_AGE_MS;
}

function osvEvidence({ lockName, lockBytes, receipt, reportBytes, now = Date.now() }) {
  const manager = LOCK_MANAGERS.get(lockName);
  if (!manager) return { status: 'not_checked', reason: 'unsupported_lockfile' };
  function incomplete(reason) { return { manager, status: 'incomplete', reason }; }
  if (receipt?.schemaVersion !== 1 || receipt.profile !== 'single-lock-all-packages' || typeof receipt.scannerVersion !== 'string' ||
      !/^2\.\d{1,4}\.\d{1,4}$/.test(receipt.scannerVersion) ||
      !Number.isInteger(receipt.exitCode)) return incomplete('invalid_receipt');
  if (![0, 1].includes(receipt.exitCode)) return { manager, status: 'failed', reason: 'scanner_exit' };
  if (receipt.diagnostics !== 'clear') return incomplete('scanner_diagnostic');
  if (!fresh(receipt.scannedAt, now) || !fresh(receipt.advisoriesAsOf, now) ||
      Date.parse(receipt.advisoriesAsOf) > Date.parse(receipt.scannedAt)) return incomplete('evidence_age');
  if (!lockBytes?.length || !reportBytes?.length || sha256(lockBytes) !== receipt.lockSha256 ||
      sha256(reportBytes) !== receipt.reportSha256) return incomplete('snapshot_mismatch');

  let report;
  try { report = JSON.parse(reportBytes.toString('utf8')); } catch { return incomplete('invalid_json'); }
  if (!Array.isArray(report?.results) || report.results.length !== 1) return incomplete('source_coverage');
  const src = report.results[0];
  if (src?.source?.type !== 'lockfile' || typeof src.source.path !== 'string' ||
      path.win32.basename(src.source.path) !== lockName || !Array.isArray(src.packages) ||
      !src.packages.length) return incomplete('source_coverage');

  const pgPackages = [];
  let findings = 0;
  for (const item of src.packages) {
    const p = item?.package;
    if (p?.ecosystem !== 'npm' || typeof p.name !== 'string' || !p.name.trim() ||
        typeof p.version !== 'string' || p.version.length > 128) return incomplete('unresolved_package');
    const version = EXACT_VERSION.exec(p.version);
    if (!version || version[1]?.split('.').some(id => /^0\d+$/.test(id))) return incomplete('unresolved_package');
    const vulnerabilities = item.vulnerabilities === undefined ? [] : item.vulnerabilities;
    if (!Array.isArray(vulnerabilities)) return incomplete('invalid_advisory');
    const publicIds = new Set();
    for (const v of vulnerabilities) {
      if (typeof v?.id !== 'string' || !v.id.length) return incomplete('invalid_advisory');
      findings++;
      if (PUBLIC_PACKAGES.has(p.name)) {
        if (PUBLIC_ADVISORY.test(v.id)) publicIds.add(v.id);
        if (Array.isArray(v.aliases)) {
          for (const alias of v.aliases) if (typeof alias === 'string' && PUBLIC_ADVISORY.test(alias)) publicIds.add(alias);
        }
      }
    }
    if (PUBLIC_PACKAGES.has(p.name)) {
      pgPackages.push({
        name: p.name, version: PRINTABLE_VERSION.test(p.version) ? p.version : null,
        advisoryRecords: vulnerabilities.length, advisoryIds: [...publicIds].sort(),
      });
    }
  }
  if ((receipt.exitCode === 1) !== (findings > 0)) return incomplete('exit_report_disagree');
  return {
    manager, status: findings ? 'advisories_reported' : 'no_reported_advisories',
    scannerVersion: receipt.scannerVersion, scannedAt: receipt.scannedAt, advisoriesAsOf: receipt.advisoriesAsOf,
    scannedPackageEntries: src.packages.length, advisoryRecords: findings, pgPackages,
  };
}

function libpqEvidence(e, deploymentSha256, now = Date.now()) {
  const advisory = 'CVE-2026-6477';
  const result = (status, reason) => ({ advisory, status, reason });
  if (e?.schemaVersion !== 1 || typeof deploymentSha256 !== 'string' || !SHA256.test(deploymentSha256) ||
      e.deploymentSha256 !== deploymentSha256 || !fresh(e.observedAt, now)) return result('needs_review', 'deployment_evidence');
  if (!['used', 'unused', 'unknown'].includes(e.largeObjectApi)) return result('needs_review', 'api_unconfirmed');
  if (e.binding === 'javascript' && e.largeObjectApi === 'used') return result('needs_review', 'inconsistent_evidence');
  if (e.binding === 'javascript') return result('not_applicable', 'javascript_only');
  if (e.binding !== 'native') return result('needs_review', 'binding_unconfirmed');
  if (e.largeObjectApi === 'unused') return result('not_applicable', 'api_unused');
  let patch;
  if (e.packageOrigin === 'distribution' && typeof e.packageVersion === 'string' &&
      e.packageVersion.trim().length && ['fixed', 'affected'].includes(e.vendorStatus)) {
    patch = e.vendorStatus;
  } else if (e.packageOrigin === 'upstream' && typeof e.packageVersion === 'string') {
    const match = /^(1[4-8])\.(0|[1-9]\d{0,4})$/.exec(e.packageVersion);
    if (match) patch = Number(match[2]) >= CLIENT_FIX.get(Number(match[1])) ? 'fixed' : 'affected';
  }
  if (patch === 'fixed') return result('fixed', 'client_package_fixed');
  if (patch === 'affected' && e.largeObjectApi === 'used') return result('affected', 'applicable_client_package');
  return result('needs_review', patch === 'affected' ? 'api_unconfirmed' : 'patch_unconfirmed');
}

module.exports = { libpqEvidence, osvEvidence, sha256 };
