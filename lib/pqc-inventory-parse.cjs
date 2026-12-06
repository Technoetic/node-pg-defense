#!/usr/bin/env node
'use strict';

// Split an attestation into a map of fact lines. The first occurrence of a key wins, so a
// duplicate cannot hide an earlier value; every duplicate is also reported. Only the two section
// headers open a section, so a forged header cannot reclassify facts.

const INVENTORY_HEADER = '## inventory: inventory';
const EVIDENCE_HEADER = '## evidence: cbom';

function parse(text) {
  const sections = { inventory: new Map(), cbom: new Map() };
  const problems = [];
  let section = null;
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    if (line === INVENTORY_HEADER) { section = 'inventory'; continue; }
    if (line === EVIDENCE_HEADER) { section = 'cbom'; continue; }
    if (line.startsWith('## ')) { section = null; continue; }
    if (section === null) continue;
    const m = /^(inventory|cbom)\.(.+)$/.exec(line);
    if (!m) continue;
    const colon = m[2].indexOf(':');
    if (colon < 1) continue;
    const key = m[1] + '.' + m[2].slice(0, colon);
    if (sections[section].has(key)) {
      problems.push({ kind: 'duplicate-fact', value: key });
      continue;
    }
    sections[section].set(key, m[2].slice(colon + 1).replace(/^\s/, ''));
  }
  return { inventory: sections.inventory, cbom: sections.cbom, problems };
}

module.exports = { parse, INVENTORY_HEADER, EVIDENCE_HEADER };
