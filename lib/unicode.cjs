'use strict';

// Trojan Source bidirectional controls (USENIX Security 2023) and
// dangerous Default_Ignorable / invisible smuggling code points (IEEE S&P 2022, UTS #39),
// including Unicode Tags (U+E0000..U+E007F) and invisible math/format operators.
// Variation selector U+FE0F is intentionally excluded so standard emoji remain valid.
const BIDI_RE = /[\u{061C}\u{200E}\u{200F}\u{202A}-\u{202E}\u{2066}-\u{2069}]/u;
const INVISIBLE_RE =
  /[\u{00AD}\u{034F}\u{115F}\u{1160}\u{17B4}\u{17B5}\u{180E}\u{200B}-\u{200D}\u{2060}-\u{2064}\u{206A}-\u{206F}\u{3164}\u{FEFF}\u{FFA0}\u{E0000}-\u{E007F}]/u;
const STRIP_ALL_RE =
  /[\u{00AD}\u{034F}\u{061C}\u{115F}\u{1160}\u{17B4}\u{17B5}\u{180E}\u{200B}-\u{200F}\u{202A}-\u{202E}\u{2060}-\u{2064}\u{2066}-\u{206F}\u{3164}\u{FEFF}\u{FFA0}\u{E0000}-\u{E007F}]/gu;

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

// Text from a scanned project on its way to a screen. Control characters, line separators and every
// character above that is invisible or turns the reading direction are shown as escapes, so that a file
// name cannot rewrite the screen or hide a part of itself.
const HIDDEN_RE =
  /[\u{0000}-\u{001F}\u{007F}-\u{009F}\u{00AD}\u{034F}\u{061C}\u{115F}\u{1160}\u{17B4}\u{17B5}\u{180E}\u{200B}-\u{200F}\u{2028}-\u{202E}\u{2060}-\u{206F}\u{3164}\u{FEFF}\u{FFA0}\u{FFF9}-\u{FFFB}\u{E0000}-\u{E007F}]/gu;

function showHidden(text) {
  return String(text).replace(HIDDEN_RE, (found) =>
    Array.from({ length: found.length }, (_, i) => '\\u' + found.charCodeAt(i).toString(16).padStart(4, '0')).join(''),
  );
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
  showHidden,
  stripInvisibleUnicode,
};
