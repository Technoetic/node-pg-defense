'use strict';

// A library replaces the marks of a statement text: $1:raw or ${name} in pg-promise, %L or %2$s in pg-format. The
// program builds such a text from parts, and a mark can be spread over several of them: '$1' + (x ? ':raw' : ':name').
// Two versions of a text also share their beginning, and that can end in the middle of a mark. Read part by part such
// a mark would not be seen, and its value would be missing in the list without a word.
//
// The library looks for its marks in the whole text, also in what the program has put into it. A value that got its
// quotes before can hold a mark itself: another value is written there, and a quote in it ends the text around the mark.

const T = require('./text-safety.cjs');
const { Hole, der, safe, text } = require('./values.cjs');
const { originOf } = require('./interp.cjs');
const { judge } = require('./judge.cjs');

const OUTSIDE = new Set(['request', 'stored', 'session', 'external', 'cli']);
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

// ----- the values in a text ------------------------------------------------------------------------------

const isLow = (v, state) => (judge(v, state)?.level ?? 'low') === 'low';
const behind = (state) => ({ quote: state.quote, tail: state.quote === null ? (state.tail + 'x').slice(-400) : state.tail });
const withValue = (hole, value) => (value === hole.value ? hole : Object.assign(Object.create(Hole.prototype), hole, { value }));

// The list with change(part, state) in place of each constant and each value; the given list comes back when nothing
// changed. state tells which quotes stand around the part. Versions of a text can share their parts, so each list is
// read once for each kind of quote around it.
function rewrite(parts, start, change, done = new Map()) {
  const key = `${start.quote}|${start.tail.slice(-2)}`;
  if (!done.has(parts)) done.set(parts, new Map());
  const earlier = done.get(parts).get(key);
  if (earlier) return earlier;
  const out = [];
  let state = start;
  for (const p of parts) {
    const versions = versionsIn(p);
    if (!versions) {
      const made = typeof p === 'string' || p instanceof Hole ? change(p, state) : p;
      for (const x of Array.isArray(made) ? made : [made]) out.push(x);
      state = typeof p === 'string' ? T.advance(state, p) : behind(state);
      continue;
    }
    const list = versions.map((x) => rewrite(x, state, change, done));
    out.push(list.every((x, i) => x.parts === versions[i]) ? p : p.alt ? { alt: list.map((x) => x.parts) } : withValue(p, text(list[0].parts)));
    state = list.reduce((x, y) => (y.parts.length > x.parts.length ? y : x)).state;
  }
  const result = { parts: out.length === parts.length && out.every((p, i) => p === parts[i]) ? parts : out, state };
  done.get(parts).set(key, result);
  return result;
}

// Whether a value from outside can hold the sign that a mark begins with. Quotes around it do not change that.
const hasMark = (parts, sign, depth = 0) => parts.some((p) => (typeof p === 'string' ? p.includes(sign) : p instanceof Hole ? holdsMark(p.value, sign) : Boolean(p?.alt) && (depth > 20 || p.alt.some((x) => hasMark(x, sign, depth + 1)))));

function holdsMark(v, sign, depth = 0, seen = new Map()) {
  if (!v || depth > 40) return Boolean(v);
  if (!seen.has(v)) {
    seen.set(v, false);
    const some = (list) => list.some((x) => x && holdsMark(x, sign, depth + 1, seen));
    seen.set(v, {
      un: () => some(v.vs),
      arr: () => some([...v.items, v.rest]),
      obj: () => some([...[...v.props.values()].map((c) => c.v), v.rest]),
      text: () => hasMark(v.parts, sign, depth + 1),
      src: () => v.type !== 'number' && OUTSIDE.has(originOf(v)),
      der: () => v.twice !== sign && (v.mask === null || T.has(v.mask, sign)) && some([v.base]),
      safe: () => !v.check.fixed && !v.check.values && (v.check.mask === undefined || T.has(v.check.mask, sign)) && some([v.base]),
    }[v.k]?.() ?? false);
  }
  return seen.get(v);
}

// Whether one of the values is text from outside that is not limited to a word or a number. Quotes of its own do not
// help a value that is written between other quotes.
function isOpen(a, v, depth = 0) {
  if (!v || depth > 4) return Boolean(v);
  if (v.k === 'un') return v.vs.some((x) => isOpen(a, x, depth + 1));
  if (v.k === 'arr') return [...v.items, v.rest].some((x) => x && isOpen(a, x, depth + 1));
  if (v.k === 'obj') return [...[...v.props.values()].map((c) => a.read(c)), v.rest].some((x) => x && isOpen(a, x, depth + 1));
  return OUTSIDE.has(originOf(v)) && !(isLow(v, T.startState()) && isLow(v, { quote: "'", tail: '' }));
}

// A value with quotes in a text that is formatted once more, or the same value when it cannot hold a mark. One value
// has one answer, so that the versions of a text still share it.
const loosened = new WeakMap();
function again(hole, state, sign, weak) {
  if (!holdsMark(hole.value, sign) || !isLow(hole.value, state)) return hole;
  const known = loosened.get(hole) ?? loosened.set(hole, new Map()).get(hole);
  const through = 'a text that is formatted again';
  if (!known.has(weak)) known.set(weak, withValue(hole, safe(Object.assign(der(hole.value, 'argument', { key: through }), { through }), { weak })));
  return known.get(weak);
}

// The node of the value that a mark takes, when the values are written in the call itself.
function valueNode(node, number, name) {
  const list = node.arguments?.[1];
  // concat() of pg-promise reads the text and its values from the same argument.
  if (!list || list === node.arguments[0]) return list ?? node;
  if (list.type === 'ArrayExpression' && number > 0 && !list.elements.slice(0, number).some((e) => !e || e.type === 'SpreadElement')) return list.elements[number - 1] ?? list;
  if (list.type !== 'ObjectExpression' || !name || list.properties.some((p) => p.type === 'SpreadElement')) return list;
  return list.properties.find((p) => p.type === 'ObjectProperty' && !p.computed && (p.key.name ?? p.key.value) === name)?.value ?? list;
}

module.exports = { Marks, Reader, versionsIn, OUTSIDE, isLow, behind, withValue, rewrite, hasMark, holdsMark, isOpen, again, valueNode };
