'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');
const { spawnSync } = require('node:child_process');
const { buildCbom } = require('../lib/pqc-scan.cjs');
const { collectPqcRuntimeEvidence } = require('../lib/pqc-runtime-evidence.cjs');

// Fit between two independent inventory outputs (the browser's DependencyReport and the capability
// dictionary) so the hand-off is mechanical. Without one this is just another unverified claim.

function normalizeText(value, limit) {
  return String(value === null || value === undefined ? '' : value).replace(/\s+/g, ' ').trim().slice(0, limit || 80);
}

function item(text, field) {
  return { field, text: normalizeText(text) };
}

function buildInventoryFacts() {
  const evidence = collectPqcRuntimeEvidence();
  const idle = tls.DEFAULT_ECDH_CURVE && /^x25519mlkem768/i.test(tls.DEFAULT_ECDH_CURVE);
  return {
    source: 'runtime-defaults',
    items: [
      // `runtime.*` and `readiness.*` are also keys a CBOM emits, so the fit between the two
      // inventories has facts to compare rather than two disjoint lists.
      item(evidence.node, 'runtime.node'),
      item(evidence.openssl, 'runtime.openssl'),
      item(Number(String(evidence.node).split('.')[0]) >= 24 ? 'ready' : 'not-ready', 'readiness.node24Plus'),
      item(evidence.tls.defaultMinVersion, 'runtime.tls.defaultMinVersion'),
      item(evidence.tls.defaultMaxVersion, 'runtime.tls.defaultMaxVersion'),
      item(evidence.tls.defaultGroupSelection, 'runtime.tls.defaultGroupSelection'),
      item(evidence.advisory.upstreamVersionRange, 'runtime.openssl.advisory.versionRange'),
      item(idle ? 'x25519mlkem768-default' : 'not-x25519mlkem768-default', 'runtime.tls.defaultGroupHybrid'),
    ],
  };
}

function toCbomFacts(cbom) {
  const c = cbom || {};
  const join = (v) => (Array.isArray(v) ? (v.length ? v.join(';') : 'none') : v === null || v === undefined ? 'none' : String(v));
  // Dotted keys: the attestation grammar is `cbom.<group>.<field>: <value>`.
  const items = [
    item(c.schema, 'meta.schema'),
    item(c.scannedFiles, 'meta.scannedFiles'),
    item(c.pqcFindingsCount, 'meta.pqcFindingsCount'),
    item(join(c.algorithmsObserved), 'algorithms.observed'),
    item(join(c.tlsHybridGroupsObserved), 'groups.tlsHybridObserved'),
    item(join(c.kmsHsmProvidersObserved), 'keys.kmsHsmProvidersObserved'),
    item(join(c.kpqcAlgorithmsObserved), 'algorithms.kpqcObserved'),
  ];
  const readiness = c.containerReadiness || {};
  items.push(item(join(readiness.postgresql18PlusReady), 'readiness.postgresql18Plus'));
  items.push(item(join(readiness.node24PlusReady) === 'none' ? 'none' : (readiness.node24PlusReady ? 'ready' : 'not-ready'), 'readiness.node24Plus'));
  return { source: 'cbom', items };
}

function namedFacts(report) {
  const out = {};
  if (report.runtime) {
    out.runtime = { source: 'verify-pqc/runtime', items: [item(report.runtime.status, 'status')] };
  }
  if (report.transition && report.transition.cryptoAgilityPosture) {
    const posture = report.transition.cryptoAgilityPosture;
    out.transition = {
      source: 'verify-pqc/transition',
      items: Object.entries(posture).map(([k, v]) => item(v, `cryptoAgilityPosture.${k}`)),
    };
  }
  if (report.coverage) {
    out.coverage = {
      source: 'verify-pqc/coverage',
      items: [
        item(report.coverage.complete ? 'complete' : 'partial', 'coverage'),
        ...report.coverage.uncovered.map((u) => item(u.defect, 'coverage.uncovered')),
      ],
    };
  }
  return out;
}

const KIND_LABEL = {
  'tls-key-exchange': 'TLS 1.3 hybrid key exchange (loopback)',
  'certificate-signature': 'PQC certificate signature (loopback)',
  'stored-signature': 'PQC stored signatures (bundled KAT)',
  'runtime-state': 'Node.js / OpenSSL runtime checks',
  'advisory-baseline': 'offline advisory baseline (inspection date)',
  'service-certificate': 'deployed service certificate chain',
  'peer-policy': 'remote peer PQC policy',
  'version-pin-freshness': 'pinned release freshness',
};

function buildAttestation(sources, report, signature) {
  const lines = [];
  lines.push('# node-pg-defense PQC attestation');
  lines.push('');
  lines.push(`issued: ${new Date().toISOString()}`);
  const posture = (report && report.transition && report.transition.cryptoAgilityPosture) || {};
  lines.push(`posture.key-exchange: ${posture.keyExchange || 'unconfirmed'}`);
  lines.push(`posture.certificate-signature: ${posture.certificateSignature || 'unconfirmed'}`);
  lines.push(`posture.stored-signature: ${posture.storedSignature || 'unconfirmed'}`);
  lines.push(`posture.advisory-baseline: ${posture.advisoryBaseline || 'unconfirmed'}`);
  lines.push('');
  lines.push('## inventory: inventory');
  for (const [name, fields] of Object.entries((sources && sources.inventory) || {})) {
    for (const f of fields.items || []) lines.push(`inventory.${f.field}: ${f.text}`);
  }
  lines.push('');
  lines.push('## evidence: cbom');
  const evidenceItems = (sources && sources.cbom && sources.cbom.items) || [];
  for (const f of evidenceItems) lines.push(`cbom.${f.field}: ${f.text}`);
  if (report && Array.isArray(report.coverage && report.coverage.uncovered)) {
    lines.push('');
    lines.push('## unconfirmed defect classes');
    for (const u of report.coverage.uncovered) {
      lines.push(`- ${u.defect}: ${KIND_LABEL[u.defect] || u.defect} (${u.status}/${u.reason})`);
    }
  }
  if (signature) {
    lines.push('');
    lines.push(`signature.family: ${signature.family}`);
    lines.push(`signature.context: ${signature.context}`);
    if (signature.signatureBytes != null) lines.push(`signature.bytes: ${signature.signatureBytes}`);
  }
  lines.push('');
  return lines.join('\n');
}

function splitFacts(attestation) {
  const inventory = {};
  const cbom = {};
  let section = null;
  for (const line of String(attestation || '').split(/\r?\n/)) {
    if (line === '## inventory: inventory') { section = inventory; continue; }
    if (line === '## evidence: cbom') { section = cbom; continue; }
    if (/^## /.test(line)) { section = null; continue; }
    if (!section) continue;
    if (!/^[a-z]+\./.test(line)) continue;
    const m = /^(inventory|cbom)\.([^\s.:]+)\.([^\s:]+):\s?(.*)$/.exec(line);
    if (!m) continue;
    if (!section[m[2]]) section[m[2]] = { items: [] };
    section[m[2]].items.push(item(m[4], m[3]));
  }
  return { inventory, cbom };
}

function buildSources(report, cbom) {
  return {
    inventory: { runtime: buildInventoryFacts() },
    cbom: toCbomFacts(cbom || buildCbom([])),
    transition: (namedFacts(report || {})).transition || null,
  };
}

const MIN_SIGN_KEY_TYPE = 'ml-dsa-65';
const SIGN_CONTEXT = Buffer.from('NODE-PG-DEFENSE-ATTESTATION-v1', 'utf8');

function signAttestation(attestation, privateKeyPem) {
  const cryptoNode = require('node:crypto');
  if (!privateKeyPem) return { ok: false, reason: 'sign_key_missing' };
  let key;
  try {
    key = cryptoNode.createPrivateKey(privateKeyPem);
  } catch {
    return { ok: false, reason: 'sign_key_unreadable' };
  }
  const uses = String(key.asymmetricKeyType || '');
  if (!/^(ml-dsa-|slh-dsa-)/i.test(uses)) {
    // A classical key here would be readable later by a quantum adversary (harvest-now, forge-later).
    return { ok: false, reason: 'sign_key_not_pqc', family: uses || 'unknown' };
  }
  const signature = cryptoNode.sign(null, Buffer.from(attestation, 'utf8'), { key, context: SIGN_CONTEXT });
  return {
    ok: true,
    family: /^slh-dsa-/i.test(uses) ? 'SLH-DSA' : 'ML-DSA',
    keyType: uses,
    context: SIGN_CONTEXT.toString('utf8'),
    signatureBytes: signature.length,
    signatureB64: signature.toString('base64'),
  };
}

function verifyAttestation(attestation, publicKeyPem, signatureB64) {
  try {
    const key = require('node:crypto').createPublicKey(publicKeyPem);
    if (!/^(ml-dsa-|slh-dsa-)/i.test(String(key.asymmetricKeyType))) {
      return { ok: false, reason: 'verify_key_not_pqc', family: key.asymmetricKeyType };
    }
    const ok = require('node:crypto').verify(null, Buffer.from(attestation, 'utf8'), { key, context: SIGN_CONTEXT },
      Buffer.from(signatureB64, 'base64'));
    return { ok, family: /^slh-dsa-/i.test(String(key.asymmetricKeyType)) ? 'SLH-DSA' : 'ML-DSA' };
  } catch {
    return { ok: false, reason: 'verify_failed' };
  }
}

// Consistency is "every key present in both inventories has the same value"; a key present in one
// alone is reported, never treated as agreement.
function checkConsistency(attestation) {
  const parts = splitFacts(attestation);
  const flatten = (groups) => {
    const map = new Map();
    for (const [name, fields] of Object.entries(groups)) {
      for (const f of fields.items || []) {
        const k = `${name}.${f.field}`;
        map.set(k, map.has(k) ? `${map.get(k)}|${f.text}` : f.text);
      }
    }
    return map;
  };
  const left = flatten(parts.inventory);
  const right = flatten(parts.cbom);
  // The two inventories name the same runtime with different prefixes (inventory.runtime.node,
  // cbom.runtime.node); a shared fact is compared under its common tail.
  const tail = (k) => k.replace(/^(inventory|cbom)\./, '');
  const byTail = new Map();
  for (const [k, v] of right) byTail.set(tail(k), v);
  const shared = [];
  const mismatched = [];
  for (const [k, v] of left) {
    const t = tail(k);
    if (!byTail.has(t)) continue;
    shared.push(t);
    if (byTail.get(t) !== v) mismatched.push({ key: t, inventory: v, cbom: byTail.get(t) });
  }
  return {
    ok: mismatched.length === 0 && shared.length > 0,
    shared: shared.length,
    matched: shared.length - mismatched.length,
    onlyInInventory: [...left.keys()].map(tail).filter((k) => !byTail.has(k)),
    onlyInEvidence: [...byTail.keys()].filter((k) => ![...left.keys()].map(tail).includes(k)),
    mismatched,
  };
}

function lintClaim(claim, attestation) {
  const problems = [];
  const text = String(claim || '');
  const { inventory, cbom } = splitFacts(attestation);
  const flat = new Map();
  for (const groups of [inventory, cbom]) {
    for (const [name, fields] of Object.entries(groups)) {
      for (const f of fields.items || []) flat.set(`${name}.${f.field}`, f.text);
    }
  }
  // A number in the claim must be an inventory value or a field whose value contains it.
  for (const m of text.matchAll(/(\d+(?:\.\d+){1,3})/g)) {
    const value = m[1];
    if (![...flat.values()].some((v) => String(v) === value || (` ${v} `).includes(` ${value} `))) {
      problems.push({ kind: 'number-not-in-inventory', value });
    }
  }
  if (/^\s*(absent|none|verified|implemented|it uses)/i.test(text) && !/[a-z][\w.-]*\.[\w.-]+:/.test(text)) {
    problems.push({ kind: 'claim-without-key', value: text.slice(0, 60) });
  }
  return problems;
}

module.exports = {
  buildInventoryFacts, toCbomFacts, buildAttestation, splitFacts, buildSources,
  signAttestation, verifyAttestation, checkConsistency, lintClaim, KIND_LABEL,
  normalizeText, item, SIGN_CONTEXT, MIN_SIGN_KEY_TYPE,
};
