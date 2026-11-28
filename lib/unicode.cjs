'use strict';

// Trojan Source bidirectional controls (USENIX Security 2023) and
// dangerous Default_Ignorable / invisible smuggling code points (IEEE S&P 2022, UTS #39).
const BIDI_RE = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/;
const INVISIBLE_RE = /[\u00AD\u034F\u200B-\u200D\u2060\u3164\uFFA0\uFEFF]/;
const STRIP_ALL_RE = /[\u00AD\u034F\u061C\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\u3164\uFEFF\uFFA0]/g;

function stripLeadingBom(text) {
  return typeof text === 'string' && text.startsWith('\uFEFF') ? text.slice(1) : text;
}

// Linear-time O(N) scan returning at most maxHits line locations without echoing raw source.
function scanInvisibleUnicode(text, maxHits = 5) {
  if (typeof text !== 'string' || !text) return [];
  const body = stripLeadingBom(text);
  const lines = body.split(/\r\n|\r|\n/);
  const hits = [];
  for (let i = 0; i < lines.length && hits.length < maxHits; i++) {
    const line = lines[i];
    const hasBidi = BIDI_RE.test(line);
    const hasInvisible = INVISIBLE_RE.test(line);
    if (!hasBidi && !hasInvisible) continue;
    const kinds = [];
    if (hasBidi) kinds.push('bidi');
    if (hasInvisible) kinds.push('invisible');
    hits.push({ line: i + 1, kinds });
  }
  return hits;
}

// Removes leading BOM and dangerous invisible/bidi controls while preserving line breaks 1:1.
function stripInvisibleUnicode(text) {
  if (typeof text !== 'string' || !text) return '';
  return stripLeadingBom(text).replace(STRIP_ALL_RE, '');
}

module.exports = {
  BIDI_RE,
  INVISIBLE_RE,
  scanInvisibleUnicode,
  stripInvisibleUnicode,
};
