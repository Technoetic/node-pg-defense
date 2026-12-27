'use strict';

// text.replace(pattern, value), text.replaceAll(mark, value) and text.split(mark).join(value): where does the
// value enter the text, and which characters can the result hold? A value never gets lost here: when the mark
// is not found, the result says that the value can stand in the text.

const T = require('./text-safety.cjs');
const { escaped } = T;
const { Hole, UNDEF, NUM, lit, unk, src, der, safe, charactersOf, signsOf, text, union, isText } = require('./values.cjs');
const { originOf, nameOf, unwrapNode } = require('./interp.cjs');

const QUOTES = ["'", '"', '\\', '`'];
const NAME = '[\\w$.-]{1,80}'; // a name in a mark that is put together: '{' + key + '}'
const MAX_CALLS = 40; // of one callback for the marks of one text

// ----- patterns on constant text --------------------------------------------------------------------------

const ONE_WORK = 3e7; // steps of one pattern on one text
const ALL_WORK = 1.5e9; // steps of all patterns of a package
const TOKEN = /\\(?:u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[pP]\{[^}]{1,40}\}|[^])|\[(?:\\[^]|[^\]\\])*\]|\((?:\?(?::|<?[=!]|<[A-Za-z_$][\w$]*>))?|\)|\||[*+?]|\{\d+(?:,\d*)?\}|[^]/g;
const REPEATS = /^(?:[*+?]|\{\d)/;

// An upper limit for the steps of a pattern on n characters. A repeated group is Infinity, and so are parts of
// any length that can hold the same characters (a*a*): a crafted file would use them to stop the scan.
function workOf(source, flags, n) {
  if (source.length > 300 || flags.includes('v')) return Infinity;
  const atoms = [];
  const open = [];
  let choices = 0;
  let closed = -1; // the first part of the group that ends here
  for (const [t] of source.matchAll(TOKEN)) {
    if (REPEATS.test(t)) {
      if (closed >= 0) {
        if (t !== '?') return Infinity;
        choices++;
        for (let i = closed; i < atoms.length; i++) atoms[i].min = 0;
        closed = -1;
        continue;
      }
      const last = atoms[atoms.length - 1];
      if (!last) return Infinity;
      if (t === '?') {
        if (!last.many) choices++; // else it only makes the repetition lazy
        if (!last.many) last.min = 0;
      } else if (t === '*' || t === '+') {
        last.many = true;
        if (t === '*') last.min = 0;
      } else {
        const [, from, comma, to] = /^\{(\d+)(,?)(\d*)\}$/.exec(t);
        if (Number(from) === 0) last.min = 0;
        if (comma && from !== to) last.many = true;
        if (Number(from) > 1000 || Number(to) > 1000) return Infinity;
      }
      continue;
    }
    closed = -1;
    if (t[0] === '(') open.push(atoms.length);
    else if (t === ')') closed = open.pop() ?? -1;
    else if (t === '|') {
      choices++;
      if (!open.length) atoms.push({ mask: 0n, min: 1, many: false });
    } else if (/^\\[1-9k]/.test(t)) return Infinity;
    else if (!/^(?:\^|\$|\\b|\\B)$/.test(t)) atoms.push({ mask: T.matchedPart(t, flags)?.mask ?? T.ALL, min: 1, many: false });
  }
  let many = 0;
  let unsure = 0;
  atoms.forEach((x, i) => {
    if (!x.many) return;
    many++;
    for (let j = i + 1; j < atoms.length; j++) {
      if ((atoms[j].mask & x.mask) !== 0n) {
        unsure++;
        break;
      }
      if (atoms[j].min) break;
    }
  });
  return n ** (1 + (many ? 1 : 0) + (many > 1 ? unsure : 0)) * 2 ** choices;
}

// Runs constant patterns of the package on constant texts of the package, within limits.
class Patterns {
  constructor() {
    this.work = 0;
    this.seen = new Map();
  }

  // Every match, or null when the pattern is not run.
  matches(a, source, flags, s) {
    const key = `${flags}/${source}\0${s}`;
    let out = this.seen.get(key);
    if (out !== undefined) return out;
    out = null;
    a.steps += (source.length + (s.length >> 3)) >> 1;
    const work = workOf(source, flags, s.length + 1);
    if (work <= ONE_WORK && this.work + work <= ALL_WORK) {
      this.work += work;
      try {
        out = [];
        for (const m of s.matchAll(new RegExp(source, flags.replace(/[gy]/g, '') + 'g'))) {
          out.push({ at: m.index, text: m[0], groups: m.slice(1), names: m.groups ?? null });
          if (out.length >= 300) break;
        }
      } catch {
        out = null; // not a valid pattern
      }
    }
    if (this.seen.size < 2000 && key.length < 5000) this.seen.set(key, out);
    return out;
  }
}

// Numbers that the code computes stand as 0 in a text: the mark '$0' can be $1, $2 ..., and '$1' can be the $0
// of a text that was numbered by a loop.
function withNumbers(source) {
  let out = '';
  let digits = '';
  let found = false;
  const flush = () => {
    if (digits) out += /^0+$/.test(digits) ? '\\d{1,9}' : `(?:${digits}|0)`;
    digits = '';
  };
  for (const [t] of source.matchAll(TOKEN)) {
    if (/^\d$/.test(t)) {
      digits += t;
      found = true;
      continue;
    }
    flush();
    out += t;
  }
  flush();
  return found ? out : null;
}

// The source of a pattern that is not one constant: '{' + key + '}', new RegExp(':' + key), one of several marks.
function sourceOf(pattern) {
  const oneOf = (list, plain) => (list.length && list.length <= 40 ? `(?:${list.map((s) => (plain ? escaped(s) : s)).join('|')})` : NAME);
  const fromParts = (parts, plain) => {
    let out = '';
    for (const p of parts) {
      if (typeof p === 'string') out += plain ? escaped(p) : p;
      else if (p.alt && p.alt.every((x) => x.length <= 1 && x.every((y) => typeof y === 'string'))) out += oneOf(p.alt.map((x) => x[0] ?? ''), plain);
      else out += NAME;
      if (out.length > 300) return null;
    }
    // A pattern of names alone says nothing about the place.
    return out.replaceAll(NAME, '') ? out : null;
  };
  const read = (v, plain) => {
    if (v.k === 'lit' && typeof v.v === 'string') return plain ? escaped(v.v) : v.v;
    if (v.k === 'text') return fromParts(v.parts, plain);
    const values = v.k === 'safe' ? v.check.values : v.k === 'un' && v.vs.every((x) => x.k === 'lit') ? v.vs.map((x) => x.v) : null;
    return values?.length && values.every((x) => typeof x === 'string') ? oneOf(values, plain) : null;
  };
  if (pattern.k === 'unk') return pattern.pattern ? read(pattern.pattern, false) : null;
  return read(pattern, true);
}

// What marks usually look like, for a pattern that nobody knows: {{name}}, ${name}, {name}, <name>, :name, $1, %s, ?
const ANY_MARK = /\{\{[^{}]{0,80}\}\}|\$\{[^{}]{0,80}\}|\{[^{}\s]{0,80}\}|<%[^%]{0,80}%>|<[\w-]{1,80}>|\[\[?[\w-]{1,80}\]\]?|%[sdjioIL]|__\w{1,80}__|:[A-Za-z_]\w{0,80}|[$@#][\w-]{1,80}|\?/g;
const anyMarks = (s) => [...s.matchAll(ANY_MARK)].slice(0, 300).map((m) => ({ at: m.index, text: m[0], groups: null, names: null }));

// The replacement text of JavaScript: $& is the match, $1 a group, $$ a dollar sign.
const expand = (by, m) => by.replace(/\$(?:([$&`'])|(\d\d?)|<([^>]*)>)/g, (all, c, n, name) => {
  if (c === '$') return '$';
  if (c === '&') return m.text;
  if (c) return '';
  if (name !== undefined) return m.names ? m.names[name] ?? '' : all;
  return m.groups && Number(n) >= 1 && Number(n) <= m.groups.length ? m.groups[Number(n) - 1] ?? '' : all;
});

// ----- characters -----------------------------------------------------------------------------------------

// Every character that the text of a value can hold; ALL when that is not known.
function charsIn(v, depth = 0) {
  if (!v || depth > 20) return T.ALL;
  switch (v.k) {
    case 'lit': return v.v !== null && typeof v.v === 'object' ? T.ALL : T.charsOf(String(v.v));
    case 'num': return T.NUMBER;
    case 'bool': return T.LETTER;
    case 'der': return v.mask ?? T.ALL;
    case 'safe': return v.check.weak ? charsIn(v.base, depth + 1) : v.check.shape ? T.ALL : v.check.mask || T.WORD;
    case 'un': return v.vs.reduce((mask, x) => mask | charsIn(x, depth + 1), 0n);
    case 'text': return charsOfParts(v.parts, depth + 1);
    default: return T.ALL;
  }
}
function charsOfParts(parts, depth) {
  let mask = 0n;
  for (const p of parts) {
    if (mask === T.ALL) break;
    if (typeof p === 'string') mask |= T.charsOf(p);
    else if (p instanceof Hole) mask |= charsIn(p.value, depth + 1);
    else if (p.alt && depth < 20) for (const x of p.alt) mask |= charsOfParts(x, depth + 1);
    else mask = T.ALL;
  }
  return mask;
}

const hasHoles = (parts) => parts.some((p) => typeof p !== 'string' && (!p.alt || p.alt.some(hasHoles)));

// The value without its checks and conversions.
function rootOf(v) {
  for (let i = 0; v && i < 40 && (v.k === 'der' || v.k === 'safe' || (v.k === 'num' && v.of)); i++) v = v.k === 'num' ? v.of : v.base;
  return v;
}
// Does something stand in this value that comes neither from the code nor from the given value?
function holdsOther(v, root, depth = 0) {
  if (depth > 20) return true;
  if (v.k === 'un') return v.vs.some((x) => holdsOther(x, root, depth + 1));
  if (v.k === 'text') {
    const walk = (parts, d) => d > 20 || parts.some((p) => typeof p !== 'string' && (p instanceof Hole ? holdsOther(p.value, root, depth + 1) : p.alt ? p.alt.some((x) => walk(x, d + 1)) : true));
    return walk(v.parts, 0);
  }
  return originOf(v) !== 'none' && rootOf(v) !== root;
}

const constantOf = (v) => (v.k === 'lit' && (v.v === null || typeof v.v !== 'object') ? String(v.v) : null);
const callable = (v) => v.k === 'fn' || (v.k === 'ext' && (v.role === 'js' || v.role === 'fn' || v.role === 'unknown' || v.role === 'native')) || (v.k === 'un' && v.vs.length > 0 && v.vs.every(callable));

// The groups that a pattern keeps, each with its name, its own pattern and whether it can be missing. null when
// they are not found.
function groupsOf(source, flags = '') {
  const out = [];
  const open = [];
  let i = 0;
  let last = null;
  for (const [t] of source.matchAll(TOKEN)) {
    if (last && /^(?:[*?]|\{0)/.test(t)) for (let n = last.first; n < last.end; n++) out[n].missing = true;
    last = null;
    if (t[0] === '(') {
      const keeps = t === '(' || /^\(\?<[^=!]/.test(t);
      open.push({ keeps: keeps ? out.length : -1, first: out.length, from: i + t.length });
      if (keeps) out.push({ name: t === '(' ? null : t.slice(3, -1), source: '', missing: false });
    } else if (t === ')' && open.length) {
      const group = open.pop();
      if (group.keeps >= 0) out[group.keeps].source = source.slice(group.from, i);
      last = { first: group.first, end: out.length };
    } else if (t === '|') for (const g of out.slice(open.length ? open[open.length - 1].first : 0)) g.missing = true;
    i += t.length;
  }
  // Groups behind a | are missing when the first choice matches.
  if (source.includes('|')) for (const g of out) g.missing = true;
  // The empty choice always matches, so this only counts the groups.
  try {
    if (source.length <= 2000 && new RegExp(source + '|', flags.replace(/[gy]/g, '')).exec('').length === out.length + 1) return out;
  } catch {
    // Not a pattern for this version of JavaScript.
  }
  return null;
}

// ----- the calls ------------------------------------------------------------------------------------------

// from: 'replace', 'replaceAll' or 'join' (after split); nodes: the expressions of the text and of the value.
function replaceText(lib, a, target, from, pattern, value, node, nodes) {
  if (target.k === 'un') return union(target.vs.map((v) => (v.k === 'lit' && typeof v.v !== 'string' ? v : replaceText(lib, a, v, from, pattern, value, node, nodes))));
  if (target.k === 'lit' && typeof target.v !== 'string') return target;
  const re = pattern.k === 'lit' && pattern.v && typeof pattern.v === 'object' && pattern.v.re !== undefined ? pattern.v : null;
  const plain = re ? null : constantOf(pattern);
  const by = constantOf(value);
  if (target.k === 'lit' && plain !== null && by !== null && !/\d/.test(plain)) {
    if (from === 'join') return lit(target.v.split(plain).join(by));
    return lit(from === 'replaceAll' ? target.v.replaceAll(plain, by) : target.v.replace(plain, by));
  }
  const call = { lib, a, target, from, pattern, re, plain, value, by, node, nodes, everywhere: from !== 'replace' || Boolean(re?.flags.includes('g')), calls: callable(value) };
  // The expression that the callback returns names the place better than "function".
  const body = call.calls ? unwrapNode(nodes.value) : null;
  call.valueNode = body?.type === 'ArrowFunctionExpression' && body.body.type !== 'BlockStatement' ? body.body : nodes.value;
  call.targetNode = nodes.target;
  lib.patterns ??= new Patterns();
  return isText(target) ? intoText(call) : intoOpenText(call);
}

// Text whose constant parts are known: '... {where} ...'.replace('{where}', where).
function intoText(call) {
  const { lib, a, target, re, plain, by } = call;
  const parts = target.k === 'text' ? target.parts : [target.v];
  a.steps += parts.length >> 3;
  const run = (source, flags) => (s) => lib.patterns.matches(a, source, flags, s);
  const finders = [];
  if (plain !== null) finders.push({ sure: true, find: (s) => everyIndex(s, plain) });
  else if (re) finders.push({ sure: true, find: run(re.re, re.flags) });
  const numbers = plain !== null ? withNumbers(escaped(plain)) : re ? withNumbers(re.re) : null;
  if (numbers) finders.push({ sure: false, find: run(numbers, re?.flags ?? '') });
  if (!finders.length) {
    const source = sourceOf(call.pattern);
    if (source) finders.push({ sure: false, find: run(source, call.pattern.flags ?? '') });
  }
  const insert = insertion(call);
  // A pattern for single characters changes the values in the text in the same way as the text around them.
  if (hasHoles(parts) && removedBy(call)) return text(fill(call, parts, finders[0], insert, { hit: false, going: true, read: true, made: new Map(), values: true }, true));
  let exact = finders[0]?.sure ?? false;
  for (const [i, finder] of finders.entries()) {
    const state = { hit: false, going: true, read: true, made: new Map() };
    const out = fill(call, parts, finder, insert, state, true);
    if (state.hit) return text(out);
    if (!state.read || (i > 0 && numbers)) exact = exact && state.read;
  }
  const inserted = insert(null);
  // A constant that is put into a text at an unknown place changes nothing that matters here.
  if (by !== null || !hasHoles(inserted)) return target;
  if (exact) {
    if (target.k === 'lit') return target;
    // The mark can only come with one of the values in the text.
    const state = { hit: false, made: new Map() };
    const out = behindHoles(call, parts, inserted, state);
    return state.hit ? text(out) : target;
  }
  const state = { hit: false, going: true, read: true, made: new Map() };
  const out = fill(call, parts, { sure: false, find: anyMarks }, insert, state, true);
  return text(state.hit ? out : [...parts, { alt: [[], inserted] }]);
}

function everyIndex(s, mark) {
  if (mark === '') return [{ at: 0, text: '', groups: [], names: null }];
  const out = [];
  for (let i = s.indexOf(mark); i >= 0 && out.length < 2000; i = s.indexOf(mark, i + mark.length)) out.push({ at: i, text: mark, groups: [], names: null });
  return out;
}

// The parts of a text with the value at every mark. Optional parts can stand in several places of a text; each
// is read once.
function fill(call, parts, finder, insert, state, always) {
  const out = [];
  for (const p of parts) {
    if (state.values && p instanceof Hole) {
      if (!state.made.has(p)) state.made.set(p, inValue(call, p));
      out.push(state.made.get(p));
      continue;
    }
    if (!state.going || (typeof p !== 'string' && !p.alt)) {
      out.push(p);
      continue;
    }
    if (p.alt) {
      if (!state.made.has(p)) state.made.set(p, { alt: p.alt.map((x) => fill(call, x, finder, insert, state, false)) });
      out.push(state.made.get(p));
      continue;
    }
    const list = finder.find(p);
    if (!list) state.read = false;
    let last = 0;
    for (const m of list ?? []) {
      state.hit = true;
      out.push(p.slice(last, m.at), ...(finder.sure ? insert(m) : [{ alt: [[m.text], insert(m)] }]));
      last = m.at + m.text.length;
      if (!call.everywhere && finder.sure && always) {
        state.going = false;
        break;
      }
    }
    out.push(p.slice(last));
  }
  return out;
}

function inValue(call, hole) {
  const v = replaceText(call.lib, call.a, hole.value, call.from, call.pattern, call.value, call.node, call.nodes);
  if (isText(v)) return { alt: [v.k === 'text' ? v.parts : [String(v.v)]] };
  return Object.assign(Object.create(Hole.prototype), hole, { value: v }); // the same place in the code
}

// The characters that the call takes out of every text, 0n when the pattern looks at more than single characters.
function removedBy(call) {
  const { re, plain, everywhere } = call;
  if (!re) return plain !== null && plain.length === 1 && everywhere ? T.charsOf(plain) : 0n;
  const flags = flagsOf(call);
  // A pattern that also looks at the characters around the match does not remove every one of them.
  return flags.includes('y') || /\(\?<?[=!]|\\[bB]/.test(re.re) ? 0n : T.removedByReplace(re.re, flags) ?? 0n;
}
// split() cuts at every match, with or without the g flag.
const flagsOf = ({ from, re, everywhere }) => (!re ? (everywhere ? 'g' : '') : from === 'join' ? re.flags.replace('g', '') + 'g' : re.flags);

function behindHoles(call, parts, inserted, state) {
  const { re, plain } = call;
  const needed = plain !== null ? T.charsOf(plain) : 0n;
  const possible = re ? T.matchedPart(re.re, re.flags)?.mask ?? T.ALL : T.ALL;
  const out = [];
  for (const p of parts) {
    if (p.alt) {
      if (!state.made.has(p)) state.made.set(p, { alt: p.alt.map((x) => behindHoles(call, x, inserted, state)) });
      out.push(state.made.get(p));
      continue;
    }
    out.push(p);
    if (!(p instanceof Hole)) continue;
    const chars = charsIn(p.value);
    if ((needed & ~chars) !== 0n || (possible & chars) === 0n) continue;
    state.hit = true;
    out.push({ alt: [[], inserted] });
  }
  return out;
}

// A function that gives the parts for one match, or for a match that is not known (null).
function insertion(call) {
  const { lib, a, value, by, node, valueNode, target } = call;
  const short = (parts) => (parts.length > 3 ? [{ alt: [parts] }] : parts);
  if (by !== null) return (m) => [m && call.from !== 'join' ? expand(by, m) : by];
  if (!call.calls) {
    const parts = short(a.toParts(value, valueNode, 'replace'));
    return () => parts;
  }
  const seen = new Map();
  return (m) => {
    const key = m?.groups && seen.size < MAX_CALLS ? `${m.text}\0${m.groups.join('\0')}` : '';
    if (!seen.has(key)) {
      // 0 can be any number that the code computed.
      const given = (g) => (g === undefined ? UNDEF : g === '0' ? NUM : lit(g));
      const args = key ? [lit(m.text), ...m.groups.map(given), NUM, target] : [m && !m.groups ? lit(m.text) : unk('match'), unk('group'), unk('group')];
      const v = lib.callback(a, value, args, node);
      seen.set(key, v.k === 'never' ? [] : short(a.toParts(v, valueNode, 'replace')));
    }
    return seen.get(key);
  };
}

// Text that is not in this package or comes from outside: a request value, a template from a file.
function intoOpenText(call) {
  const { lib, a, target, from, re, plain, value, by, node } = call;
  if (target.k === 'safe' && target.check.shape && staysQuoted(call)) return target;
  const checked = target.k === 'num' ? { form: 'number', mask: T.NUMBER, words: 0, single: true, why: target.why ?? 'is used in a calculation' } : target.k === 'safe' ? charactersOf(target) : null;
  const own = target.k === 'safe' ? target.base : target;
  const flags = flagsOf(call);
  const removed = removedBy(call);
  const shown = re ? `/${re.re}/${flags}` : plain !== null ? JSON.stringify(plain) : '?';

  if (by !== null) {
    const added = T.charsOf(from === 'join' ? by : by.replace(/\$(?:([$&`'])|\d\d?|<[^>]*>)/g, (_, c) => (c === '$' ? '$' : '')));
    const twice = QUOTES.filter((q) => (removed === T.charsOf(q) && by === q + q) || (by === '$&$&' && T.has(removed, q) && (!re || oneCharacter(re)))).join('');
    if (twice) return result(call, own, checked, { shown: `${shown}:${by}`, removed: 0n, added: 0n, twice });
    const chars = (checked?.mask ?? own.mask ?? T.ALL) & ~removed;
    if (QUOTES.some((q) => T.has(added, q)) && !QUOTES.some((q) => T.has(added & chars, q)) && !by.includes('$')) {
      // '"' + name.replace(/\./g, '"."') + '"': only the constant holds quotes, so they are read as part of the SQL text.
      const hole = a.hole(result(call, own, checked, { shown: `${shown}:`, removed, added: 0n }), call.targetNode, 'replace');
      return text([hole, { alt: [[], [by, hole]] }]);
    }
    return result(call, own, checked, { shown: `${shown}:${by}`, removed, added, space: /\s/.test(by), gap: by === '' });
  }
  if (!call.calls) return around(call, value);

  const known = (checked ? checked.mask || T.WORD : T.ALL) & (own.k === 'der' ? own.mask ?? T.ALL : T.ALL);
  const at = `${shown}:f${value.node ? `${value.file}:${value.node.start}` : value.name ?? ''}`;
  const piece = (part, name) => {
    const v = der(own, 'match', { key: `${shown}${name}` });
    return part && (part.mask & known) !== T.ALL ? safe(v, { form: 'pattern', ...part, mask: part.mask & known, why: `is the part that matches ${shown.slice(0, 50)}` }) : v;
  };
  const exact = removed && (!re || oneCharacter(re)) ? byCharacter(call, own, checked, { removed, known, shown: at, piece }) : null;
  if (exact) return exact;
  const read = (source) => T.matchedPart(source, flags);
  const groups = re ? (groupsOf(re.re, re.flags) ?? []).map((g, i) => (g.missing ? union([piece(read(g.source), `#${i + 1}`), UNDEF]) : piece(read(g.source), `#${i + 1}`))) : [];
  const v = lib.callback(a, value, [plain !== null ? lit(plain) : piece(re ? read(re.re) : null, ''), ...groups, NUM, target], node);
  if (v.k === 'never') return result(call, own, checked, { shown: at, removed: 0n, added: 0n });
  if (holdsOther(v, rootOf(own))) return around(call, v);
  const added = charsIn(v);
  if (added !== T.ALL && !QUOTES.some((q) => T.has(added, q))) return result(call, own, checked, { shown: at, removed, added, made: constantOf(v), space: (added & T.SPACE) !== 0n, gap: true });
  const open = { shown: at, removed: 0n, added: T.ALL, gap: true };
  if (!T.has(removed, "'")) return result(call, own, checked, open);
  // Every quote is handed to the callback, and what comes back for it was not read.
  const out = result({ ...call, from: `${from}()` }, own, checked, open);
  out.through ??= `${from}()`;
  return out;
}

// A quoted name or value stays one when the call neither touches its quotes nor writes others.
function staysQuoted({ lib, a, target, re, plain, value, by, node, calls }) {
  const quotes = target.check.shape === 'identifier' ? ['"'] : ["'", '\\'];
  if (!quotes.every((q) => leavesAlone(re, plain, q))) return false;
  const added = by !== null ? T.charsOf(by) : calls ? charsIn(lib.callback(a, value, [unk('match'), unk('group'), unk('group')], node)) : T.ALL;
  return !quotes.some((q) => T.has(added, q));
}

// The quotes that can stand alone in a value. In the others every quote is followed by a second one.
function loneQuotes(v, out, depth = 0) {
  const s = constantOf(v);
  if (s !== null) for (const q of QUOTES) if (s.replaceAll(q + q, '').includes(q)) out.add(q);
  if (s !== null || depth > 20) return;
  if (v.k === 'un') for (const x of v.vs) loneQuotes(x, out, depth + 1);
  else if (v.k === 'text' && v.parts.every((p) => typeof p === 'string' || p instanceof Hole)) for (const p of v.parts) loneQuotes(typeof p === 'string' ? lit(p) : p.value, out, depth + 1);
  else {
    const chars = charsIn(v);
    for (const q of QUOTES) if (T.has(chars, q)) out.add(q);
  }
}

// Does the pattern match exactly one character at a time?
const oneCharacter = (re) => Boolean(re) && !Array.from(re.re.matchAll(TOKEN), ([t]) => t).some((t) => REPEATS.test(t));

// A callback that gets one character at a time is run for every quote by itself, and once for the others.
function byCharacter(call, own, checked, { removed, known, shown, piece }) {
  const { lib, a, re, value, node, target } = call;
  const lone = new Set();
  let added = 0n;
  let rest = removed & known;
  for (const q of QUOTES) {
    if (!T.has(rest, q)) continue;
    rest &= ~T.charsOf(q);
    const m = re ? lib.patterns.matches(a, re.re, re.flags, q)?.[0] : { text: q, groups: [] };
    if (!m) return null;
    const v = lib.callback(a, value, [lit(m.text), ...m.groups.map(lit), NUM, target], node);
    if (v.k === 'never') continue;
    if (constantOf(v) === null) return null;
    added |= charsIn(v);
    loneQuotes(v, lone);
  }
  if (rest) {
    const part = { mask: rest, words: 1, dash: true };
    const v = lib.callback(a, value, [piece(part, ':rest'), ...((re && groupsOf(re.re, re.flags)) || []).map((g, i) => union([piece(part, `:rest#${i + 1}`), UNDEF])), NUM, target], node);
    if (v.k !== 'never') {
      if (holdsOther(v, rootOf(own))) return null;
      added |= charsIn(v);
      loneQuotes(v, lone);
    }
  }
  const twice = QUOTES.filter((q) => T.has(added, q) && T.has(removed, q) && !lone.has(q)).join('');
  return result(call, own, checked, { shown, removed, added, twice, space: (added & T.SPACE) !== 0n, gap: true });
}

// The text as it was, with the value somewhere in it.
function around(call, value) {
  const { a, target, targetNode, valueNode, from } = call;
  const hole = a.hole(target, targetNode, 'replace');
  const inserted = a.toParts(unplaced(value, `${from}()`), valueNode, 'replace');
  return text([hole, { alt: [[], [...inserted, hole]] }]);
}

// Nobody read the text around the mark. A value that is harmless only between quotes may stand without them.
function unplaced(v, through) {
  if (v.k === 'un') return union(v.vs.map((x) => unplaced(x, through)));
  const props = v.k === 'der' ? (v.mask !== null || v.doubled ? { mask: v.mask ?? T.ALL, doubled: v.doubled } : null) : v.k === 'safe' && !v.check.fixed && !v.check.shape && !v.check.weak ? v.check : null;
  if (!props || T.escapes({ quote: "'", tail: '' }, props) !== null || T.escapes({ quote: null, tail: '' }, props) === null) return v;
  const origin = originOf(v);
  if (origin === 'none') return v;
  const out = src(origin, nameOf(v) ?? 'value');
  out.through = through;
  return out;
}

// The minus signs of a text after the call. known: what was known about its characters; made: the constant that is
// written at every match, null when it is not one; gap: something can be missing, and what stood around it comes together.
function signsAfter(call, known, mask, { added, made, gap }) {
  const { re, plain, everywhere } = call;
  const was = signsOf(known ?? { dash: true });
  const source = re ? re.re : plain !== null ? escaped(plain) : null;
  const left = source !== null && made !== null ? T.signsLeft(source, flagsOf(call), made, mask ?? T.ALL) : null;
  const adds = T.has(added, '-');
  // One sign that is written once into a text without any.
  const one = left?.one || (adds && !everywhere && made?.split('-').length === 2 && !T.has(known?.mask ?? T.ALL, '-'));
  const meets = adds || (gap && !was.single && !(source !== null && T.onlyAtEnds(source, flagsOf(call))));
  return signsOf({ mask, dash: !one && !left?.apart && (was.dash || meets), lastDash: was.lastDash || gap || adds, single: one || (was.single && !adds), full: was.full && !gap });
}

// The value after the call, with what is still known about its characters.
function result(call, own, checked, { shown, removed, added, made = null, twice = '', space = false, gap = false }) {
  const { re, plain, from } = call;
  const change = (mask) => (mask & ~removed) | added;
  const before = own.k === 'der' ? own : null;
  const kept = [...(before?.doubled ?? '')].filter((q) => !twice.includes(q) && !T.has(added, q) && leavesAlone(re, plain, q)).join('');
  const known = before?.mask ?? null;
  const mask = added === T.ALL || (known === null && !removed) ? null : change(known ?? T.ALL);
  // Text that is not a constant can bring $& and the like.
  const put = { added, made: made ?? (from === 'join' || !call.by?.includes('$') ? call.by : null), gap };
  const signs = signsAfter(call, before && charactersOf(before), mask, put);
  const out = der(own, from, { key: shown, mask, signs: mask !== null || !signs.dash ? signs : null, doubled: kept + twice });
  if (call.by === '%%' && removed === T.charsOf('%')) out.twice = '%'; // 100%% is how a text for pg-format or util.format() writes 100%
  if (!checked) return out;
  if (checked.fixed) return safe(own, { ...checked, mask: change(checked.mask ?? 0n), values: undefined });
  if (added === T.ALL) return out;
  const limits = {
    form: checked.form === 'number' ? 'pattern' : checked.form, mask: change(checked.mask ?? T.ALL), why: checked.why, own: checked.own, doubled: out.doubled,
    words: space ? (call.everywhere ? Infinity : (checked.words ?? 1) + 1) : checked.words,
    ...signsAfter(call, checked, change(checked.mask ?? T.ALL), put),
  };
  return keepCheck(out, limits);
}

// A checked value that was changed. When the check is too weak for a name, the value stays open for later checks.
function keepCheck(base, check, via = base.via ?? 'text') {
  if (check.fixed || T.escapes({ quote: null, tail: '' }, check) === null) return safe(base, check);
  const signs = signsOf(check);
  return der(base, via, { key: `checked:${check.mask}:${Object.values(signs).map(Number).join('')}`, mask: check.mask ?? null, signs, doubled: base.doubled ?? '' });
}

// Can the pattern neither match this quote nor stand between two of them? Then doubled quotes stay doubled.
function leavesAlone(re, plain, quote) {
  if (plain !== null) return plain !== '' && !plain.includes(quote);
  if (!re || /\(\?<?[=!]|\\b|\\B/.test(re.re)) return false;
  const part = T.matchedPart(re.re, re.flags);
  if (!part || T.has(part.mask, quote)) return false;
  try {
    return !new RegExp(re.re, re.flags.replace(/[gy]/g, '')).test('');
  } catch {
    return false;
  }
}

module.exports = { replaceText, Patterns, keepCheck, leavesAlone, removedBy, charsIn, groupsOf, callable, constantOf };
