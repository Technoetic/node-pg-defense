'use strict';

// What the analysis knows about a value. A value is one of:
//   lit    a constant (string, number, boolean, null, undefined, bigint, RegExp as { re, flags })
//   num    a number or a boolean that code computed; its text cannot carry SQL
//   bool   a condition, with what is known when it is true (t) and when it is false (f)
//   text   text that is composed of constants and places (Hole)
//   src    data from outside: a request, a parameter of a function nobody calls, the database, settings
//   der    data that a function made from other data (trim, slice, JSON.parse ...)
//   safe   a value that passed a check or a conversion, with the characters that it can hold
//   obj, arr, fn, cls, inst, set, map   program objects
//   ext    something from a package that is not part of the project
//   un     one of several values
//   unk    unknown

const { ALL, charsOf, has, wordsIn } = require('./text-safety.cjs');

let serial = 0;
const nextSerial = () => ++serial;

class Cell {
  constructor(v) {
    this.v = v;
    this.born = nextSerial();
  }
}

// A place where a value enters a text.
class Hole {
  constructor(value, file, node, label, how) {
    this.value = value;
    this.file = file;
    this.line = node.start;
    this.endLine = node.end;
    this.label = label;
    this.how = how;
  }
}

const UNDEF = { k: 'lit', v: undefined };
const NULL = { k: 'lit', v: null };
const NUM = { k: 'num' };
const EMPTY = [];
const lit = (v) => (v === undefined ? UNDEF : v === null ? NULL : { k: 'lit', v });
const num = (of) => (of ? { k: 'num', of } : NUM);
const bool = (t = EMPTY, f = EMPTY) => ({ k: 'bool', t, f });
const unk = (why) => ({ k: 'unk', why, kids: null, born: nextSerial() });
const src = (origin, name, type = null) => ({ k: 'src', o: origin, name, type, kids: null, born: nextSerial() });
const obj = (props = new Map(), rest = null) => ({ k: 'obj', props, rest, born: nextSerial() });
// loose: from this index on, an element can stand at any place; not set when the items stand as they are written.
const arr = (items = [], rest = null, loose = undefined) => ({ k: 'arr', items, rest, born: nextSerial(), from: null, loose });
// puts: written whenever something is put in, so that a loop which fills a set or a map is read again.
const setOf = (items) => ({ k: 'set', list: items, puts: new Cell(UNDEF) });
// Where test() and exec() of a pattern with the g flag begin. by: the call that found it out. zero: at the start of the text.
const lastIndex = (by, zero = false) => Object.assign(unk('lastIndex'), { by, zero });
// A pattern that was made in this call, by this node.
const regExp = (re, flags, made, node) => lit({ re, flags, made, node, at: flags.includes('g') ? Object.assign(new Cell(lastIndex(made, true)), { once: true }) : null });
const mapOf = (table) => ({ k: 'map', table, puts: new Cell(UNDEF), born: nextSerial() });
const ext = (role, data = {}) => ({ k: 'ext', role, ...data, kids: null });

// The same operation on the same value gives the same object, so that a check on x.trim() is also known
// for the next x.trim(). signs: what is known about the minus signs of the result, see signsOf().
function der(base, via, extra = null) {
  if (!base || typeof base !== 'object') return unk(via);
  const key = extra?.key ? `${via}:${extra.key}` : via;
  base.ders ??= new Map();
  let out = base.ders.get(key);
  if (!out) {
    out = { k: 'der', base, via, step: key, mask: extra?.mask ?? null, signs: extra?.signs ?? null, doubled: extra?.doubled ?? '', kids: null };
    base.ders.set(key, out);
  }
  return out;
}

function safe(base, check) {
  return { k: 'safe', base, check };
}

// What is known about the characters of a value: what a function left in it and, when a check followed, what that says.
// null: nothing.
function charactersOf(v) {
  if (v.k === 'der') {
    if (v.mask === null && !v.signs) return null;
    const mask = v.mask ?? ALL;
    return { mask, words: wordsIn(mask), dash: true, lastDash: true, ...v.signs, doubled: v.doubled };
  }
  if (v.k !== 'safe' || v.check.weak || v.check.shape) return null;
  const c = v.check;
  const own = v.passed && !c.fixed ? charactersOf(v.base) : null;
  if (!own) return c;
  const mask = (c.mask ?? ALL) & own.mask;
  return {
    ...c, mask, words: Math.min(c.words ?? 1, wordsIn(mask)), dash: Boolean(c.dash) && own.dash, lastDash: Boolean(c.lastDash ?? c.dash) && own.lastDash,
    single: c.single || own.single, full: c.full || own.full, doubled: own.doubled + (c.doubled ?? ''),
  };
}

// The minus signs in it. dash: two of them can stand side by side; lastDash: one can stand at the end; single: there is
// one at most; full: the text is never empty.
const signsOf = ({ mask, dash, lastDash, single, full }) => (has(mask ?? ALL, '-')
  ? { dash: Boolean(dash), lastDash: Boolean(lastDash ?? dash), single: Boolean(single), full: Boolean(full) }
  : { dash: false, lastDash: false, single: true, full: Boolean(full) });

// How much a value matters for the result: interp.cjs sets this to the rank of its origin. When a list is
// too long, the values that matter most are kept, so that a limit never makes a request value disappear.
let rank = () => 0;
const rankWith = (fn) => { rank = fn; };
// These have no origin at all, and it takes no walk through their parts to know that.
const PLAIN = new Set(['lit', 'bool', 'fn', 'cls', 'map', 'set', 'inst']);
function strongest(list, n) {
  if (list.length <= n) return list;
  const plain = list.filter((v) => PLAIN.has(v.k));
  if (plain.length >= list.length - n) {
    const out = new Set(plain.slice(n - list.length));
    return list.filter((v) => !out.has(v));
  }
  // The last values without an origin go first. When there are enough of them, no other rank is needed.
  const ranks = new Map();
  const out = new Set();
  for (let i = list.length - 1; i >= 0 && out.size < list.length - n; i--) {
    ranks.set(list[i], rank(list[i]));
    if (!ranks.get(list[i])) out.add(list[i]);
  }
  if (out.size === list.length - n) return list.filter((v) => !out.has(v));
  const sorted = [...list].sort((a, b) => ranks.get(b) - ranks.get(a));
  // Objects and lists hold several values, and the one that is read later can be harmless in all that stay: the last
  // place is for what the others hold.
  const more = n > 1 && sorted.slice(n).some((v) => (v.k === 'obj' || v.k === 'arr') && ranks.get(v) > 0);
  const kept = new Set(sorted.slice(0, more ? n - 1 : n));
  const strong = list.filter((v) => kept.has(v));
  if (more) strong.push(together(sorted.slice(n - 1).filter((v) => (v.k === 'obj' || v.k === 'arr') && ranks.get(v) > 0)));
  return strong;
}

// One object for many: each field holds what the same field of all of them can hold.
const MAX_FIELDS = 4000;
let nested = 0;
let fields = 0;
function together(list) {
  if (!nested) fields = 0;
  const n = list[0].k === 'arr' ? list[0].items.length : -1;
  const keys = n < 0 && list.every((v) => v.k === 'obj' && !v.rest && !v.proto && !v.getters) ? [...new Set(list.flatMap((v) => [...v.props.keys()]))] : null;
  if (!keys && !list.every((v) => v.k === 'arr' && !v.rest && v.items.length === n)) return unk('one of many values');
  fields += list.length * (keys?.length ?? n);
  if (nested > 2 || fields > MAX_FIELDS) return unk('one of many values');
  nested++;
  const out = keys
    ? obj(new Map(keys.map((k) => [k, new Cell(union(list.map((v) => v.props.get(k)?.v ?? UNDEF)))])))
    : arr(list[0].items.map((_, i) => union(list.map((v) => v.items[i]))));
  nested--;
  return out;
}

const MAX_UNION = 24;
function union(list) {
  let out = [];
  const seen = new Set();
  let number = -1;
  let checked = false;
  const add = (v) => {
    if (!v) return;
    if (v.k === 'un') {
      for (const x of v.vs) add(x);
      return;
    }
    const key = v.k === 'lit' && (typeof v.v !== 'object' || v.v === null) ? `${typeof v.v}:${String(v.v)}` : v.k === 'num' ? 'num' : v;
    if (seen.has(key)) {
      // One of two numbers: what a comparison with one of them says does not hold for the other.
      const x = key === 'num' ? out[number] : v;
      if (x !== v && (x.lengthOf || x.indexIn || x.noneIn)) out[number] = { k: 'num', of: x.of ?? v.of ?? null, outside: x.outside ?? v.outside, why: x.why ?? v.why };
      return;
    }
    seen.add(key);
    if (key === 'num') number = out.length;
    if (v.passed) checked = true;
    out.push(v);
  };
  for (const v of list) add(v);
  // A value that was checked on one way and not on the other one is a value that was not checked.
  if (checked) out = out.filter((v) => !v.passed || !seen.has(v.base));
  if (!out.length) return UNDEF;
  if (out.length === 1) return out[0];
  if (out.length > MAX_UNION) {
    // Constants are merged into one constant-like value; everything else keeps its place.
    const constants = out.filter((v) => v.k === 'lit');
    const others = out.filter((v) => v.k !== 'lit');
    if (constants.length > 4) return { k: 'un', vs: [oneOfConstants(constants), ...strongest(others, MAX_UNION)] };
    return { k: 'un', vs: strongest(out, MAX_UNION) };
  }
  return { k: 'un', vs: out };
}

function oneOfConstants(values, base = null) {
  let mask = 0n;
  for (const v of values) mask |= charsOf(String(v.v));
  return safe(base ?? unk('constants'), { form: 'fixed list', mask, words: 0, fixed: true, why: 'one of the fixed values in the code' });
}

const isText = (v) => v.k === 'text' || (v.k === 'lit' && typeof v.v === 'string');
const isStringy = (v) => isText(v) || (v.k === 'un' && v.vs.length > 0 && v.vs.every(isStringy)) || (v.k === 'safe' && v.check.form !== 'number') || (v.k === 'der' && v.text === true);

const MAX_PARTS = 2000;
function text(parts) {
  const out = [];
  for (const p of parts) {
    if (p === '') continue;
    if (typeof p === 'string' && typeof out[out.length - 1] === 'string') out[out.length - 1] += p;
    else out.push(p);
    if (out.length > MAX_PARTS) {
      // judge.cjs reports the text: what follows was not read.
      out.push({ cut: true });
      break;
    }
  }
  if (!out.length) return lit('');
  if (out.length === 1 && typeof out[0] === 'string') return lit(out[0]);
  return { k: 'text', parts: out };
}

// The parts of a text; every other value becomes one hole.
function partsOf(value, makeHole) {
  if (value.k === 'text') return value.parts;
  if (value.k === 'lit' && !(value.v && typeof value.v === 'object')) return [String(value.v)];
  if (value.k === 'un' && value.vs.some(isText)) {
    const alts = value.vs.map((v) => partsOf(v, makeHole));
    if (alts.every((a) => a.length === 1 && a[0] === alts[0][0] && typeof a[0] === 'string')) return alts[0];
    return [{ alt: alts }];
  }
  return [makeHole(value)];
}

// Two versions of a text after a branch. The common beginning is kept once, so that ten optional
// conditions stay ten parts and do not become 2^10 texts.
function joinTexts(a, b) {
  const pa = a.k === 'text' ? a.parts : [String(a.v)];
  const pb = b.k === 'text' ? b.parts : [String(b.v)];
  let n = 0;
  while (n < pa.length && n < pb.length && pa[n] === pb[n]) n++;
  let head = pa.slice(0, n);
  let ra = pa.slice(n);
  let rb = pb.slice(n);
  if (typeof ra[0] === 'string' && typeof rb[0] === 'string') {
    const [x, y] = [ra[0], rb[0]];
    let m = 0;
    while (m < x.length && m < y.length && x[m] === y[m]) m++;
    if (m) {
      head = [...head, x.slice(0, m)];
      ra = [x.slice(m), ...ra.slice(1)].filter((p) => p !== '');
      rb = [y.slice(m), ...rb.slice(1)].filter((p) => p !== '');
    }
  }
  if (!n && !head.length) return null;
  if (!ra.length && !rb.length) return a;
  return text([...head, { alt: [ra, rb] }]);
}

function join(a, b) {
  if (a === b) return a;
  if (isText(a) && isText(b) && (a.k === 'text' || b.k === 'text')) {
    const joined = joinTexts(a, b);
    if (joined) return joined;
  }
  if (a.k === 'arr' && b.k === 'arr' && a.from === b.from && a.from) return a;
  return union([a, b]);
}

module.exports = {
  Cell, Hole, UNDEF, NULL, NUM, EMPTY, ALL,
  lit, num, bool, unk, src, obj, arr, setOf, mapOf, ext, lastIndex, regExp, der, safe, charactersOf, signsOf, union, oneOfConstants, text, partsOf, join,
  isText, isStringy, nextSerial, rankWith, strongest,
};
