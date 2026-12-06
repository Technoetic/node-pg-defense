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

// `text` is the bounded display form written to the attestation; `value` keeps the whole
// whitespace-collapsed fact so a comparison is never decided by the display limit.
function item(text, field) {
  return { field, text: normalizeText(text), value: normalizeText(text, 1024) };
}

function buildInventoryFacts() {
  const evidence = collectPqcRuntimeEvidence();
  const idle = tls.DEFAULT_ECDH_CURVE && /^x25519mlkem768/i.test(tls.DEFAULT_ECDH_CURVE);
  return {
    source: 'runtime-defaults',
    items: [
      // `runtime.*` and `readiness.*` are also keys a CBOM emits, so the fit between the two
      // inventories has facts to compare rather than two disjoint lists.
      // The version as Node.js reports it; a CBOM's `runtime.node` may be a pinned image tag,
      // so the process's own version keeps a name of its own.
      item(evidence.node, 'nodeString'),
      item(evidence.openssl, 'openssl'),
      item(evidence.tls.defaultMinVersion, 'tls.defaultMinVersion'),
      item(evidence.tls.defaultMaxVersion, 'tls.defaultMaxVersion'),
      item(evidence.tls.defaultGroupSelection, 'tls.defaultGroupSelection'),
      item(evidence.advisory.upstreamVersionRange, 'openssl.advisory.versionRange'),
      item(idle ? 'x25519mlkem768-default' : 'not-x25519mlkem768-default', 'tls.defaultGroupHybrid'),
    ],
  };
}

function toCbomFacts(cbom, runtimeNode) {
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
  // The Node.js version the scanned project pins (Dockerfile tag), when the CBOM saw one: the same
  // fact the runtime inventory measures as runtime.nodeString, so it is spelled the same way.
  if (typeof c.scannedNode === 'string' && /^\d+\.\d+\.\d+/.test(c.scannedNode) && typeof runtimeNode === 'string') {
    items.push(item(runtimeNode, 'runtime.nodeString'));
  }
  const readiness = c.containerReadiness || {};
  const nodeReady = readiness.node24PlusReady;
  items.push(item(readiness.postgresql18PlusReady === true ? 'ready' : readiness.postgresql18PlusReady === false ? 'not-ready' : 'unknown', 'readiness.postgresql18Plus'));
  items.push(item(nodeReady === true ? 'ready' : nodeReady === false ? 'not-ready' : 'unknown', 'readiness.node24PlusImage'));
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
    // Section already says `inventory.`; the fact key repeats the group it belongs to (runtime.*).
    for (const f of fields.items || []) lines.push(`inventory.${name}.${f.field}: ${f.text}`);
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
    // Every class, not only the unconfirmed ones, so a reader has the wording without the report.
    if (Array.isArray(report.defectClasses) && report.defectClasses.length > 0) {
      const unconfirmed = new Set(report.coverage.uncovered.map((u) => u.defect));
      lines.push('');
      lines.push('## defect classes');
      for (const c of report.defectClasses) {
        lines.push(`${unconfirmed.has(c.defect) ? 'unconfirmed' : 'closed'}.${c.defect}: ${c.label} (${c.observation})`);
      }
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

// Parses the attestation grammar. A section header takes the bucket it names, so a second header
// cannot reclassify facts; a repeated fact keeps its first value and is reported in `problems`.
function splitFacts(attestation) {
  const inventory = {};
  const cbom = {};
  const problems = [];
  const seen = new Set();
  let section = null;
  for (const line of String(attestation || '').split(/\r?\n/)) {
    if (line === '## inventory: inventory') { section = inventory; continue; }
    if (line === '## evidence: cbom') { section = cbom; continue; }
    if (/^## /.test(line)) { section = null; continue; }
    if (!section) continue;
    const m = /^(inventory|cbom)\.([^\s.:]+)\.([^\s:]+):\s?(.*)$/.exec(line);
    if (!m) continue;
    const group = m[2];
    const field = m[3];
    const key = `${section === inventory ? 'inventory' : 'cbom'}.${group}.${field}`;    if (seen.has(key)) {
      problems.push({ kind: 'duplicate-fact', value: key });
      continue;
    }
    seen.add(key);
    if (!section[group]) section[group] = { items: [] };
    section[group].items.push(item(m[4], field));
  }
  return { inventory, cbom, problems };
}

// The runtime inventory reports this process's Node; a CBOM that scanned the same version shares it.
function runtimeNodeOf(report) {
  const source = report && report.runtime && report.runtime.node;
  if (typeof source === 'string' && /^\d+\.\d+\.\d+/.test(source)) return source;
  return process.versions.node;
}

// `keepInventory` lets a caller supply its own facts (tests pin them); the default builds them from
// this process.
function buildSources(report, cbom, { keepInventory = false } = {}) {
  return {
    inventory: keepInventory ? null : { runtime: buildInventoryFacts() },
    cbom: toCbomFacts(cbom || buildCbom([]), runtimeNodeOf(report)),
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
// alone is reported, never treated as agreement. Values are compared as written (whitespace
// collapsed, not truncated), so a difference past a display limit still counts.
function checkConsistency(attestation) {
  const parts = splitFacts(attestation);
  // Both sides keep the CBOM/runtime group and field names, so a fact is compared on that path alone.
  const flatten = (groups) => {
    const map = new Map();
    for (const [name, fields] of Object.entries(groups)) {
      for (const f of fields.items || []) map.set(name + '.' + f.field, Object.hasOwn(f, 'value') ? f.value : f.text);
    }
    return map;
  };
  const left = flatten(parts.inventory);
  const right = flatten(parts.cbom);
  const shared = [];
  const mismatched = [];
  for (const [key, value] of left) {
    if (!right.has(key)) continue;
    shared.push(key);
    if (right.get(key) !== value) mismatched.push({ key, inventory: value, cbom: right.get(key) });
  }
  return {
    ok: mismatched.length === 0 && shared.length > 0 && parts.problems.length === 0,
    shared: shared.length,
    matched: shared.length - mismatched.length,
    problems: parts.problems,
    onlyInInventory: [...left.keys()].filter((k) => !right.has(k)),
    onlyInEvidence: [...right.keys()].filter((k) => !left.has(k)),
    mismatched,
  };
}

// The report's own terminology, for whoever reads an attestation of it.
function buildDefectClasses(defectClasses) {
  return defectClasses.map((d) => ({ defect: d.defect, label: d.label, observation: d.observation }));
}

function lintClaim(claim, attestation) {
  const problems = [];
  const text = String(claim || '');
  const { inventory, cbom } = splitFacts(attestation);
  const flat = new Map();
  for (const groups of [inventory, cbom]) {
    for (const [name, fields] of Object.entries(groups)) {
      for (const f of fields.items || []) flat.set(`${name}.${f.field}`, Object.hasOwn(f, 'value') ? f.value : f.text);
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
  signAttestation, verifyAttestation, checkConsistency, lintClaim, KIND_LABEL, buildDefectClasses,
  normalizeText, item, SIGN_CONTEXT, MIN_SIGN_KEY_TYPE,
};
