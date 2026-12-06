'use strict';

// Fit the two inventories inside a signed attestation: every fact present on both sides must agree.
// The parser lives in lib/pqc-inventory-parse.cjs so every entry point answers the same way.
// usage: fitInventory <attestation.md>   ->   "shared=<n> mismatch=<m>" and exit 0 only when they agree.

const fs = require('node:fs');
const { parse } = require('../lib/pqc-inventory-parse.cjs');

function strip(key, prefix) {
  return key.startsWith(prefix + '.') ? key.slice(prefix.length + 1) : key;
}

function fit(text) {
  const { inventory, cbom, problems } = parse(text);
  const shared = [];
  const mismatched = [];
  for (const [rawKey, value] of inventory) {
    const key = strip(rawKey, 'inventory');
    if (!cbom.has('cbom.' + key)) continue;
    shared.push(key);
    if (cbom.get('cbom.' + key) !== value) mismatched.push({ key, inventory: value, evidence: cbom.get('cbom.' + key) });
  }
  return { shared: shared.length, mismatched, problems };
}

function main(argv) {
  if (argv.length !== 1) {
    console.error('usage: fitInventory <attestation.md>');
    return 2;
  }
  const { shared, mismatched, problems } = fit(fs.readFileSync(argv[0], 'utf8'));
  for (const p of problems) console.log(`${p.kind} ${p.value}`);
  for (const m of mismatched) console.log(`mismatch ${m.key}: ${m.inventory} != ${m.evidence}`);
  console.log(`shared=${shared} mismatch=${mismatched.length}`);
  return shared > 0 && mismatched.length === 0 && problems.length === 0 ? 0 : 1;
}

module.exports = { parse, fit };

if (require.main === module) process.exitCode = main(process.argv.slice(2));
