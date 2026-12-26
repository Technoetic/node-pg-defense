'use strict';

// A library replaces the marks of a statement text: $1:raw or ${name} in pg-promise, %L or %2$s in pg-format. The
// program builds such a text from parts, and a mark can be spread over several of them: '$1' + (x ? ':raw' : ':name').
// Two versions of a text also share their beginning, and that can end in the middle of a mark. Read part by part such
// a mark would not be seen, and its value would be missing in the list without a word.

const { Hole } = require('./values.cjs');

const isNumber = (v) => v.k === 'num' || (v.k === 'lit' && typeof v.v === 'number') || (v.k === 'un' && v.vs.every(isNumber));
const versionsIn = (p) => p?.alt ?? (p instanceof Hole && p.value.k === 'text' ? [p.value.parts] : null);
// One character for a part that is not constant: \u0002 a number, \u0003 a part with versions, \u0001 anything else.
const signOf = (p) => (versionsIn(p) ? '\u0003' : p instanceof Hole && isNumber(p.value) ? '\u0002' : '\u0001');
const flatOf = (parts) => parts.map((p) => (typeof p === 'string' ? p.replace(/[\u0001-\u0003]/g, ' ') : signOf(p))).join('');

// Reads a list of parts along its flat text.
class Reader {
  constructor(parts) {
    this.parts = parts;
    this.flat = flatOf(parts);
    this.at = 0;
    this.start = 0;
    this.pos = 0;
  }

  // The parts from here to a position of the flat text.
  take(to) {
    const out = [];
    while (this.pos < to) {
      const p = this.parts[this.at];
      const end = this.start + (typeof p === 'string' ? p.length : 1);
      const stop = Math.min(to, end);
      if (stop > this.pos) out.push(typeof p === 'string' ? p.slice(this.pos - this.start, stop - this.start) : p);
      this.pos = stop;
      if (stop < end) break;
      this.at++;
      this.start = end;
    }
    return out;
  }

  rest() {
    return this.take(this.flat.length);
  }
}

// What a language says about its marks: cut(flat) finds a mark that has begun at the end of a text, as its position and
// the kind of the cut; goes[kind] is what the mark goes on with; rest is what belongs to it in the text that follows.
class Marks {
  constructor(language, constantsOf) {
    this.language = language;
    this.constantsOf = constantsOf;
    this.versions = new Map();
    this.first = new Map();
    this.last = new Map();
  }

  // The versions of a part, or null for a constant and for a single value. A value that is checked against a list of
  // constants has them as its versions.
  versionsOf(p) {
    if (typeof p === 'string' || !(p instanceof Hole)) return p?.alt ?? null;
    if (!this.versions.has(p)) this.versions.set(p, versionsIn(p) ?? (p.value.k === 'safe' ? this.constantsOf(p.value)?.map((c) => [String(c)]) : null) ?? null);
    return this.versions.get(p);
  }

  // The kinds of a cut mark that the text of a part goes on with, as bits, and whether the part can be empty.
  startOf(p) {
    const versions = this.versionsOf(p);
    if (!versions) {
      const c = typeof p === 'string' ? p[0] : signOf(p);
      return { kinds: c === undefined ? 0 : this.language.goes.reduce((bits, re, i) => bits | (re.test(c) ? 1 << i : 0), 0), empty: c === undefined };
    }
    let kinds = 0;
    let empty = false;
    for (const v of versions) {
      const s = this.starts(v);
      kinds |= s.kinds;
      empty ||= s.empty;
    }
    return { kinds, empty };
  }

  starts(parts) {
    let known = this.first.get(parts);
    if (!known) {
      known = { kinds: 0, empty: true };
      for (let i = 0; i < parts.length && known.empty; i++) {
        const s = this.startOf(parts[i]);
        known = { kinds: known.kinds | s.kinds, empty: s.empty };
      }
      this.first.set(parts, known);
    }
    return known;
  }

  // The kinds of a cut mark that a text with these parts can end with, as bits.
  ends(parts) {
    if (this.last.has(parts)) return this.last.get(parts);
    let kinds = 0;
    for (let end = parts.length; end >= 0; ) {
      let from = end;
      while (from > 0 && !this.versionsOf(parts[from - 1])) from--;
      const flat = flatOf(parts.slice(from, end));
      const cut = this.language.cut(flat);
      if (cut) kinds |= 1 << cut.kind;
      if (cut || !from || this.language.rest.exec(flat)[0].length < flat.length) break;
      const versions = this.versionsOf(parts[from - 1]);
      // What stands behind an open part can change the kind of the cut.
      if (versions.some((v) => this.ends(v))) kinds |= flat ? (1 << this.language.goes.length) - 1 : versions.reduce((bits, v) => bits | this.ends(v), 0);
      end = versions.some((v) => this.starts(v).empty) ? from - 1 : -1;
    }
    this.last.set(parts, kinds);
    return kinds;
  }

  // The same text in parts that hold whole marks. The given list comes back when no mark is cut.
  whole(given) {
    // What the text from a part on can begin with.
    const after = new Array(given.length + 1).fill(0);
    for (let i = given.length - 1; i >= 0; i--) {
      const s = this.startOf(given[i]);
      after[i] = s.kinds | (s.empty ? after[i + 1] : 0);
    }
    const out = [];
    // Where the constants and single values at the end of out begin.
    let single = 0;
    let changed = false;
    const put = (versions, hole) => {
      // A value with constants keeps its own place.
      if (hole instanceof Hole && hole.value.k !== 'text') out.push(hole);
      out.push({ alt: versions });
      single = out.length;
      changed = true;
    };
    for (let i = 0; i < given.length; i++) {
      const p = given[i];
      const versions = this.versionsOf(p);
      const before = single && single === out.length ? this.versionsOf(out[single - 1]) : null;
      if (before && before.some((v) => this.ends(v) & after[i])) {
        const last = out.pop();
        if (versions) {
          const closed = before.filter((v) => !(this.ends(v) & after[i]));
          put([...(closed.length ? [[{ alt: closed }, p]] : []), ...before.filter((v) => this.ends(v) & after[i]).map((v) => [...v, p])], last);
          continue;
        }
        let end = i + 1;
        while (end < given.length && !this.versionsOf(given[end])) end++;
        const reader = new Reader(given.slice(i, end));
        const more = reader.take(this.language.rest.exec(reader.flat)[0].length);
        put(before.map((v) => [...v, ...more]), last);
        out.push(...reader.rest());
        i = end - 1;
        continue;
      }
      if (versions && single < out.length) {
        const reader = new Reader(out.slice(single));
        const cut = this.language.cut(reader.flat);
        if (cut && (1 << cut.kind) & after[i]) {
          out.length = single;
          out.push(...reader.take(cut.at));
          const begun = reader.rest();
          put(versions.map((v) => [...begun, ...v]), p);
          continue;
        }
      }
      out.push(p);
      if (versions) single = out.length;
    }
    return changed ? out : given;
  }
}

module.exports = { Marks, Reader, isNumber, versionsIn };
