'use strict';

// Judges one value at one place of a SQL text, and collects the places.

const T = require('./text-safety.cjs');
const { callsIn, anyCall, meant, argumentsFor } = require('./plpgsql.cjs');
const { Hole, isSearched } = require('./values.cjs');
const { originOf, nameOf, labelOf, unwrapNode } = require('./interp.cjs');

const LEVEL = { first: 3, check: 2, low: 1 };
// The calls that cut a text or change it.
const CHANGES = /^(?:slice|substring|substr|charAt|at|split|join|replace|replaceAll|match|trim|toLowerCase|toUpperCase)$/;
const CHANGED = 'the code put this text together, and then cut or changed it: its values are fine where they stood before, but where they stand now is not followed';
const MAX_VERSIONS = 2_000;
const FROM = {
  request: 'comes from the request',
  stored: 'was read from the database',
  session: 'comes from the session or the request context',
  external: 'comes from another service',
  param: 'is a parameter, and no caller was found',
  unknown: 'comes from code that was not followed',
  cli: 'comes from the command line',
  catalog: 'was read from the system catalog',
  data: 'was read from a file',
  file: 'was read from a file',
  env: 'is set by whoever runs the app',
  computed: 'is computed by the database from fixed values',
};
// What a type in TypeScript says about a value. Nothing checks it at run time: the caller can be one that nobody found.
const DECLARED = { number: 'a number', boolean: 'a boolean', date: 'a Date', list: 'a fixed list of values' };
// Columns that hold numbers or times by their name. A guess for the order of the list, not a proof.
const NUMBER_NAME = /(?:^|[._])(?:id|\w+_id|\w+Id|count|total|sum|max|min|n|num|number|size|limit|offset|page|version|age|year|month|day|\w+_at|\w+At|seq|sequence|\w+Sequence|oid|len|length|idx|index|\w+Index|i)$/;
// Columns that hold the name of a table and the like by their own name. The word begins there: vegetable is no table. A
// catalog has names such as indexrelname, parenttable and subtable.
const TABLE_WORDS = 'table|schema|relation|rel_?name|nsp_?name';
const ANY_WORDS = `${TABLE_WORDS}|column|index|constraint|att_?name|typ_?name|sequence`;
const named = (words, start) => new RegExp(`${start}(?:${words})_?(?:name)?$`);
const TABLE_NAME = named(TABLE_WORDS, '(?:^|[._])');
const ANY_NAME = named(ANY_WORDS, '(?:^|[._])');
const CATALOG_NAME = named(ANY_WORDS, '');

// null: nothing from outside enters here.
let judged = 0;
function judge(v, state, depth = 0) {
  if (!v) return null;
  if (!depth) judged = 0;
  if (depth > 60 || ++judged > 4000) return { ...open('unknown', null, null, state), why: 'is nested deeper than the analysis reads' };
  switch (v.k) {
    case 'lit':
    case 'bool':
    case 'obj':
    case 'inst':
    case 'cls':
    case 'fn':
    case 'never':
    case 'set':
    case 'map': return null;
    case 'num': {
      const base = v.of ?? v.outside;
      if (!base) return null;
      const origin = originOf(base);
      return origin === 'none' ? null : limited({ level: 'low', origin, name: nameOf(base), why: v.why ?? 'is used in a calculation' }, state);
    }
    case 'un': {
      let worst = null;
      for (const x of v.vs) worst = worse(worst, judge(x, state, depth + 1));
      return worst;
    }
    case 'arr': {
      let worst = null;
      for (const x of v.rest ? [...v.items, v.rest] : v.items) worst = worse(worst, judge(x, state, depth + 1));
      return worst;
    }
    case 'text': {
      let worst = null;
      let minus = false;
      const walk = (parts) => {
        for (const p of parts) {
          if (p instanceof Hole) {
            worst = worse(worst, judge(p.value, minus ? { ...state, minus } : state, depth + 1));
            minus = endsWithMinus(p.value);
          } else if (p && p.alt) p.alt.forEach(walk);
          else if (p) minus = false;
        }
      };
      walk(v.parts);
      return worst;
    }
    case 'ext': {
      if (v.role === 'date') return v.base ? { level: 'low', origin: originOf(v.base), name: nameOf(v.base), why: 'is a Date object' } : null;
      if (v.role === 'fragment' || v.role === 'sql' || v.role === 'js' || v.role === 'env') return null;
      if (v.role === 'buffer' || v.role === 'url' || v.role === 'search') return v.base ? judge(v.base, state, depth + 1) : null;
      return open('unknown', v.name ?? null, null, state);
    }
    case 'unk': return open('unknown', v.why ?? null, null, state);
    case 'src': {
      const declared = DECLARED[v.type];
      if (declared) return limited({ level: 'check', origin: v.o, name: v.name, why: `is declared as ${declared}, but a declaration is not checked at run time` }, v.type === 'number' ? state : null);
      return ofText(open(v.o === 'req' ? 'request' : v.o, v.name, v.through ?? null, state, isDeclaredText(v)), v);
    }
    case 'der': {
      const origin = originOf(v);
      if (origin === 'none') return null;
      const reason = v.mask !== null || v.doubled ? T.escapes(state, { mask: v.mask ?? T.ALL, doubled: v.doubled ?? '', words: v.mask === null ? 1 : wordsAfterStrip(v.mask), dash: v.mask !== null && T.has(v.mask, '-') }) : 'unchecked';
      if (reason === null) return limited({ level: 'low', origin, name: nameOf(v), why: v.doubled ? 'has its quotes doubled' : 'has the dangerous characters removed' }, state, v.mask ?? T.ALL);
      const out = ofText(open(origin, nameOf(v), throughOf(v), state, isDeclaredText(v)), v);
      if (v.doubled && out) out.note = `doubling the quote does not help here: the value ${reason}`;
      else if (v.mask !== null && out) out.note = `after ${v.via}() the value ${reason}`;
      return atLineEnd(out, reason);
    }
    case 'safe': {
      const c = v.check;
      const origin = originOf(v.base);
      if (c.weak) {
        const out = judge(v.base, state, depth + 1);
        if (out && out.level !== 'low') out.note = c.weak;
        // A schema that was not read may be a good check.
        if (c.unread && out?.level === 'first') out.level = 'check';
        return out;
      }
      let reason = c.fixed ? null : T.escapes(state, c);
      // Cleaned first, and refused then because of --: both hold for the same text.
      const both = reason !== null && v.passed && c.dash === false && v.base.k === 'der' && v.base.mask !== null ? { ...c, mask: (c.mask ?? T.ALL) & v.base.mask, words: wordsAfterStrip(v.base.mask) } : c;
      if (both !== c) reason = T.escapes(state, both);
      if (reason === null) return c.own || origin === 'none' ? null : limited({ level: 'low', origin, name: nameOf(v.base), why: c.why }, c.fixed || c.shape ? null : state, both.mask);
      const out = judge(v.base, state, depth + 1);
      // As far as is known a part that was cut out can end with a minus sign. Nothing else speaks against it.
      const cut = c.cut && out?.level === 'first' && T.escapes(state, { ...both, lastDash: false }) === null;
      if (cut) out.level = 'check';
      if (out && out.level !== 'low') out.note = `${c.why}, but ${cut ? 'the part of it that is used here may end with a minus sign in front of another one' : `the value ${reason}`}`;
      return atLineEnd(out, reason);
    }
    default: return null;
  }
}

// A value that was checked or converted. A number can still be negative: directly behind a minus sign its own sign
// begins a comment.
function limited(outcome, state, mask = T.ALL) {
  if (!state || outcome.origin === 'env' || !T.behindMinus(state, mask)) return outcome;
  return { ...outcome, level: 'check', note: `the value ${T.BEHIND_MINUS}` };
}

// A comment sign that cuts nothing off is no reason to look here first.
const atLineEnd = (out, reason) => (out?.level === 'first' && reason === T.ENDS_LINE ? { ...out, level: 'check' } : out);

// Whether a value that was checked can end with a minus sign. One that was not checked is an entry of its own.
function endsWithMinus(v) {
  if (v.k === 'un') return v.vs.some(endsWithMinus);
  if (v.k !== 'safe' || v.check.weak || v.check.shape) return false;
  return v.check.fixed ? Boolean(v.check.values?.some((x) => String(x).endsWith('-'))) : Boolean(v.check.lastDash) && T.has(v.check.mask ?? T.ALL, '-');
}

// A class that keeps letters and spaces lets a sender write several words.
const wordsAfterStrip = (mask) => ((mask & T.SPACE) !== 0n && (mask & T.LETTER) !== 0n ? Infinity : 1);

// When a search says too little for the place of a text, the values in the text are looked at one by one, as without the
// search.
function composedText(v, state) {
  return isSearched(v) && (v.check.weak || T.escapes(state, v.check) !== null) ? v.base : v;
}

function throughOf(v) {
  for (let i = 0; v && i < 12; i++) {
    if (v.through) return v.through;
    v = v.base;
  }
  return null;
}

// What is known of a column besides its name: 'text' when the model of the package declares it as text, otherwise what the
// statement that read it says about its tables, see rows().
function isDeclaredText(v) {
  for (let i = 0; v && v.k !== 'src' && i < 60; i++) v = v.base;
  if (v?.type === 'text') return 'text';
  for (let i = 0; v && !v.tables && i < 60; i++) v = v.up;
  return v?.tables ?? null;
}

// Whether a column that was read back holds the name of a table and the like. For a column of the app's own tables that
// counts only where a table or a schema is named. When nobody knows the tables, it can come from a catalog.
function holdsName(name, state, column) {
  const words = name.replace(/(?<=[A-Za-z\d])(?=[A-Z][a-z])/g, '_').toLowerCase();
  if (column === 'catalog') return CATALOG_NAME.test(words);
  if (column === 'own') return TABLE_NAME.test(words) && T.namesTable(state);
  return ANY_NAME.test(words) && !/['$]$/.test(state.quote ?? '');
}

function open(origin, name, through, state, column = null) {
  if (origin === 'none') return null;
  let level = 'check';
  if (origin === 'request' && !through) level = 'first';
  else if (origin === 'stored') level = through || (column !== 'text' && NUMBER_NAME.test(name ?? '')) || /(?:^|\.)row(?:s?\[|$)[^.]*$/.test(name ?? '') || holdsName(name ?? '', state, column) ? 'check' : 'first';
  // A file that is run as it is holds SQL. A part of it that enters a statement is data.
  else if (origin === 'env' || origin === 'file' || origin === 'computed' || (origin === 'data' && state.quote === null && /(?:^|;)\s*$/.test(state.tail))) level = 'low';
  return { level, origin, name, why: FROM[origin], through };
}

// made: the texts of the package that a value was cut out of or made from by changing them, see placesIn().
function ofText(outcome, v) {
  if (outcome?.level !== 'first') return outcome;
  for (let i = 0; v && i < 60; i++) {
    if (v.k === 'text') return { ...outcome, made: [v] };
    v = v.k === 'safe' || (v.k === 'der' && CHANGES.test(v.via)) ? v.base : v.k === 'src' && v.up?.via === 'split' ? v.up : null;
  }
  return outcome;
}

// A value that is open whatever the texts say comes before one that is asked for again.
const rankOf = (o) => (o.level === 'first' && o.made ? 2.5 : LEVEL[o.level]);
function worse(a, b) {
  if (!a) return b;
  if (!b) return a;
  const by = rankOf(b) - rankOf(a);
  return by > 0 ? b : by === 0 && a.level === 'first' && a.made ? { ...a, made: [...new Set([...a.made, ...b.made])] } : a;
}

class Sites {
  constructor(analysis, functions) {
    this.analysis = analysis;
    this.functions = functions;
    this.sites = new Map();
    this.calls = new Set();
    this.fixedCalls = new Set();
    this.texts = new Map(); // SQL text that was composed and not yet seen in a database call
    this.reached = new Map(); // database call -> whether a run with known arguments got there, and other runs
    this.functionCalls = new Map(); // 'id/argument' of a database function -> what its calls pass, see sqlFunctions
    this.callTexts = new Map(); // text of a statement -> the calls of database functions in it
    this.readLines = new Map(); // file -> the lines of the calls whose text was read, with or without a place
    this.readCalls = new Set(); // the same calls by their position
    this.listed = new Map(); // entry of the list -> its place
    this.again = { deep: 0, left: 2_000 }; // how often placesIn() may still read a text again
  }

  read(file, node) {
    let lines = this.readLines.get(file);
    if (!lines) this.readLines.set(file, (lines = new Set()));
    for (let line = node.start; line <= Math.min(node.end, node.start + 200); line++) lines.add(line);
    this.readCalls.add(positionOf(file, node));
  }

  add(sink) {
    const call = `${sink.file}:${sink.node.start}`;
    const { value } = sink;
    let open = false;
    const start = () => (sink.kind === 'fragment' ? { quote: null, tail: fragmentTail(sink.method), more: true } : T.startState());
    const each = (found) => {
      for (const { hole, state, outcome } of found) {
        open = true;
        this.record(hole, state, { ...outcome }, sink);
      }
    };
    for (const w of value.k === 'un' ? value.vs : [value]) {
      const v = composedText(w, { next: '', ...start() });
      if (v.k === 'text') {
        const found = this.placesOf(v, start());
        each(found);
        if (found.cut) {
          const outcome = { level: 'check', origin: 'unknown', name: null, why: 'has more parts than the analysis reads; look at the rest by hand', through: null };
          each([{ hole: new Hole(v, sink.file, sink.argNode, labelOf(sink.argNode), 'cut'), state: start(), outcome }]);
        }
      }
      else if (v.k !== 'lit') {
        const hole = new Hole(v, sink.file, sink.argNode, labelOf(sink.argNode), 'whole');
        const outcome = judge(v, { next: '', ...start() });
        if (outcome) each(this.placesIn(hole, start(), outcome, ''));
      }
    }
    this.sqlFunctions(sink);
    const runs = this.reached.get(call) ?? this.reached.set(call, { known: false, guessed: new Set() }).get(call);
    if (!sink.root?.generic) runs.known = true;
    else if (runs.guessed.size < 40) runs.guessed.add(sink.root);
    this.calls.add(call);
    this.read(sink.file, sink.node);
    if (!open) this.fixedCalls.add(call);
  }

  // A text that was searched and then cut or changed is one open value. Its own values are read once more where they stood
  // before: those that are open there are the ones to look at. When none is, the change itself is left to be looked at.
  placesIn(hole, state, { made, ...outcome }, next) {
    const { again } = this;
    if (!made || outcome.level !== 'first' || again.deep > 6 || (again.left -= made.length) < 0) return [{ hole, state, outcome }];
    again.deep++;
    const lists = made.map((text) => this.placesOf(text, state, next));
    again.deep--;
    const open = lists.flatMap((list) => list.filter((x) => x.outcome.level === 'first'));
    if (open.length) return open;
    return [{ hole, state, outcome: lists.some((list) => list.cut) ? outcome : { ...outcome, level: 'check', note: CHANGED } }];
  }

  // Every place of a text with what enters there. A part that stands in several versions of the text is read
  // once for each kind of quote around it, with and without more text behind it on its line or a minus sign in front.
  // next: the fixed text behind this one.
  placesOf(value, start, next = '') {
    const key = `${start.quote}|${start.tail}|${start.minus ? '-' : ''}|${next}`;
    value.places ??= new Map();
    const earlier = value.places.get(key);
    if (earlier) return earlier;
    const found = [];
    const done = new Map();
    let left = 20_000;
    // after: the fixed text behind these parts
    const visit = (parts, state, after) => {
      const ends = done.get(parts) ?? done.set(parts, new Map()).get(parts);
      const from = `${state.quote}|${T.lineGoesOn({ next: after })}|${state.minus ? '-' : ''}`;
      if (ends.has(from)) return ends.get(from) ?? state;
      ends.set(from, null);
      for (let i = 0; i < parts.length; i++) {
        const p = parts[i];
        if (--left < 0 || p?.cut) {
          found.cut = true;
          return state;
        }
        if (typeof p === 'string') state = p ? T.advance(state, p) : state;
        else if (p instanceof Hole) {
          const place = { ...state, next: T.following(parts, i + 1, after), more: start.more };
          const inner = composedText(p.value, place);
          if (inner.k === 'text') {
            state = visit(inner.parts, state, place.next);
            continue;
          }
          const seen = done.get(p) ?? done.set(p, new Map()).get(p);
          const kind = `${state.quote}|${T.lineGoesOn(place)}|${state.minus ? '-' : ''}`;
          // An element of a joined list, directly behind itself: still the same place.
          if (!seen.has(state.quote)) seen.set(state.quote, place);
          else if (state.minus) place.place = T.placeName(seen.get(state.quote));
          if (!seen.has(kind)) {
            seen.set(kind, true);
            const outcome = judge(p.value, place);
            if (outcome) found.push(...this.placesIn(p, place, outcome, place.next));
          }
          state = state.quote === null ? { quote: null, tail: (state.tail + 'x').slice(-400), minus: endsWithMinus(p.value) } : { quote: state.quote, tail: state.tail };
        } else if (p && p.alt) {
          let next = null;
          let size = -1;
          let minus = false;
          const behind = T.following(parts, i + 1, after);
          for (const a of p.alt) {
            const end = visit(a, state, behind);
            minus ||= end.quote === null && (end.minus || end.tail.endsWith('-'));
            if (a.length > size) {
              size = a.length;
              next = end;
            }
          }
          state = next ? { ...next, minus } : state;
        }
      }
      ends.set(from, state);
      return state;
    };
    visit(value.parts, start, next);
    value.places.set(key, found);
    return found;
  }

  // SELECT find_items($1): the function in the database may build SQL from its argument. What the calls pass for
  // an argument is kept: open (listed at the call) and unsure (not understood), or neither.
  sqlFunctions(sink) {
    if (!this.functions?.size) return;
    const seen = new Set();
    const read = (parts, first) => {
      if (seen.has(parts) || seen.size > MAX_VERSIONS) return;
      seen.add(parts);
      let text = '';
      for (const p of parts) {
        if (typeof p === 'string') text += p;
        else if (p?.alt || p?.value?.k === 'text') {
          text += '\u0001';
          for (const a of p.alt ?? [p.value.parts]) read(a, false);
        } else text += '\0';
      }
      for (const call of this.callsOf(text, first)) this.sqlFunction(call, sink);
    };
    for (const w of sink.value.k === 'un' ? sink.value.vs : [sink.value]) {
      const v = w.k === 'safe' && w.base.k === 'text' ? w.base : w;
      if (v.k === 'lit' && typeof v.v === 'string') read([v.v], true);
      else if (v.k === 'text') read(v.parts, true);
    }
    // Not every version of the text was read: any call can stand in the others.
    if (seen.size > MAX_VERSIONS) for (const call of anyCall(this.functions)) this.sqlFunction(call, sink);
  }

  callsOf(text, first) {
    const key = first ? text : '\u0001' + text;
    const earlier = this.callTexts.get(key);
    if (earlier) return earlier;
    const calls = this.namesFunction(text) ? callsIn(text, this.functions, first) : [];
    if (this.callTexts.size > 5_000) this.callTexts.clear();
    this.callTexts.set(key, calls);
    return calls;
  }

  // Whether the name of a database function stands in front of a bracket: a quick look before the text is read.
  namesFunction(text) {
    const isWord = (i) => i >= 0 && /[\w$\u0080-\uffff]/.test(text[i]);
    for (let i = text.indexOf('('); i >= 0; i = text.indexOf('(', i + 1)) {
      let end = i;
      while (end > 0 && /\s/.test(text[end - 1])) end--;
      if (text[end - 1] === '"') end--;
      let start = end;
      while (isWord(start - 1)) start--;
      if (end - start < 200 && this.functions.has(text.slice(start, end).toLowerCase())) return true;
    }
    return false;
  }

  sqlFunction(call, sink) {
    const count = call.args?.length ?? 0;
    const names = [...call.named.keys()];
    const list = this.functions.get(call.name);
    for (const fn of call.args === null ? list : meant(list, count, names, call.schema)) {
      for (const open of fn.open) {
        const used = `${fn.id}/${open.index}`;
        const state = this.functionCalls.get(used) ?? this.functionCalls.set(used, { open: false, unsure: open.others }).get(used);
        for (const parts of call.args === null ? [null] : argumentsFor(fn, open, call.args, call.named)) {
          if (parts === undefined) continue; // the default of the function
          for (const part of parts ?? [null]) {
            const value = part && this.passed(sink.params, part);
            if (!value) {
              state.unsure = true;
              continue;
            }
            const outcome = judge(value, { quote: null, tail: 'EXECUTE ', table: open.table });
            if (!outcome) continue;
            if (outcome.level !== 'low') state.open = true;
            this.passes(call, fn, open, part, value, outcome, sink);
          }
        }
      }
    }
  }

  // The value that stands for $1, ? or :name. null: not known.
  passed(params, { mark, key }) {
    if (!params) return null;
    if (params.k === 'obj' && (params.props.has('replacements') || params.props.has('bind'))) params = this.analysis.getProp(params, params.props.has('replacements') ? 'replacements' : 'bind');
    let value = null;
    if (key !== undefined) value = params.k === 'arr' ? null : this.analysis.getProp(params, key);
    else if (Number.isNaN(mark)) return null;
    else if (params.k === 'arr' || params.k === 'un') value = this.analysis.itemOf(params, mark);
    else if (params.k === 'src' || params.k === 'der') value = mark === 0 ? params : this.analysis.itemOf(params, mark);
    return value && !(value.k === 'lit' && value.v === undefined) ? value : null;
  }

  passes(call, fn, open, { mark }, value, outcome, sink) {
    const lines = open.lines.length > 6 ? [...open.lines.slice(0, 5), `${open.lines.length - 5} more lines`] : open.lines;
    const there = open.stays && outcome.level !== 'low' ? `; there it ${open.stays}` : '';
    outcome.note = `${outcome.note ? `${outcome.note}; ` : ''}the database function ${call.name} puts this argument into SQL text (${open.file ?? fn.file}:${lines.join(', ')})${open.definer ? ' and runs with the rights of its owner' : ''}${there}`;
    const { file, node } = callThatNames(sink, call.name);
    const list = node.arguments?.map(unwrapNode).find((n) => n?.type === 'ArrayExpression')?.elements;
    const label = list?.[mark] && !list.some((n) => n?.type === 'SpreadElement') ? labelOf(list[mark]) : nameOf(value) ?? labelOf(node.arguments?.[1] ?? node);
    this.record({ file, line: node.start, endLine: Math.min(node.end, node.start + 6), label, how: 'function' }, { quote: null, tail: '', place: `an argument of ${call.name}()` }, outcome, sink);
  }

  // SQL text that was composed, before it is known whether it reaches a database call.
  built(value, root) {
    if (this.texts.size > 20_000) return;
    for (const { hole, state, outcome } of this.placesOf(value, T.startState())) {
      const key = `${hole.file}:${hole.line}:${hole.label}`;
      let site = this.texts.get(key);
      if (!site) this.texts.set(key, (site = { file: hole.file, line: hole.line, endLine: hole.endLine, value: hole.label, outcomes: [] }));
      this.keep(site, { ...outcome, place: T.placeName(state), generic: Boolean(root?.generic), rootNode: root?.fn?.node ?? null, unseen: root?.kind === 'unseen' });
    }
  }

  // Texts that look like SQL and were not seen to arrive anywhere, and texts in code that was not reached.
  unplaced(texts, told) {
    const lines = new Set();
    for (const s of this.sites.values()) for (let l = s.line; l <= Math.min(s.endLine, s.line + 40); l++) lines.add(`${s.file}:${l}`);
    // Lines of texts that were also composed in a real call.
    const settled = new Set();
    for (const { file, node, roots } of texts.values()) if ([...roots].some((root) => !this.isGuess(root))) for (let l = node.start; l <= Math.min(node.end, node.start + 60); l++) settled.add(`${file}:${l}`);
    const out = [];
    for (const { file, line, endLine, value, outcomes } of this.texts.values()) {
      if (lines.has(`${file}:${line}`)) continue;
      let real = outcomes.filter((o) => !this.goesAway(o));
      if (!real.length) {
        if (settled.has(`${file}:${line}`)) continue;
        real = outcomes;
      }
      let best = real[0];
      for (const o of real) if (LEVEL[o.level] > LEVEL[best.level]) best = o;
      out.push({
        file, line, endLine, level: best.level === 'low' ? 'low' : 'check', value, source: best.name && best.name !== value ? best.name : null,
        origin: best.origin, place: best.place, reason: this.aboutCallers(best).reason, note: best.note ?? (best.level === 'low' ? null : 'the call that runs this text was not found'), through: best.through ?? null,
        runs: null, kind: 'text', certain: false, via: [],
      });
      if (best.level !== 'low') told.add(`${file}:${line}:${value}`);
    }
    for (const { file, node, seen } of texts.values()) {
      if (seen) continue;
      const open = holesOfNode(node);
      // Another run came here with the same places, and they are on the list to look at.
      if (open.every((n) => told.has(`${file}:${n.start}:${labelOf(n)}`))) continue;
      out.push({
        file, line: open[0].start, endLine: open[open.length - 1].end, level: 'check', value: open.map((n) => labelOf(n)).slice(0, 3).join(', '), source: null,
        origin: 'unknown', place: 'the statement text', reason: 'stands in code that the analysis did not reach', note: null, through: null,
        runs: null, kind: 'text', certain: false, via: [],
      });
    }
    return out;
  }

  record(hole, state, outcome, sink) {
    const place = hole.how === 'whole' ? (sink.kind === 'fragment' ? 'the whole SQL fragment' : 'the whole statement') : state.place ?? T.placeName(state);
    let level = outcome.level;
    // Whether anybody calls the function like this is not known.
    const unseen = sink.root?.kind === 'unseen';
    if ((!sink.certain || unseen) && level === 'first') level = 'check';
    const note = outcome.note ?? sink.note ?? (hole.how === 'raw' ? 'pg-promise writes this value into the text without quotes (:raw, :value, ^ or #)' : !sink.certain && outcome.level === 'first' ? 'the analysis cannot tell whether this call goes to a database' : null);
    const key = `${hole.file}:${hole.line}:${hole.label}`;
    let site = this.sites.get(key);
    if (!site) {
      site = { file: hole.file, line: hole.line, endLine: hole.endLine, value: hole.label, how: hole.how, outcomes: [] };
      this.sites.set(key, site);
    }
    const root = sink.root;
    const via = [];
    for (let f = sink.frame; f && via.length < 6; f = f.up) if (f.callNode && f.callFile) via.push(`${f.callFile}:${f.callNode.start}`);
    this.keep(site, {
      level, origin: outcome.origin, name: outcome.name, why: outcome.why, note, through: outcome.through ?? null, place,
      runs: { file: sink.file, line: sink.node.start, method: sink.method }, certain: sink.certain, kind: sink.kind,
      generic: Boolean(root?.generic), rootNode: root?.fn?.node ?? null, unseen, via,
    }, positionOf(sink.file, sink.node));
  }

  // One run of the package can put the same value into the same place many times. Each finding counts once
  // for each starting point, so that many equal ones do not push out a different one. It keeps the calls that it
  // was made in. An edit of one call says nothing about the others, so a long list leaves out only what adds nothing
  // to its call: a finding of the same level or a higher one is there. One about an argument does not count for that,
  // because it goes away when the callers of its function are known.
  keep(site, outcome, call) {
    site.known ??= new Map();
    site.highest ??= new Map(); // call and kind of place -> the highest level that stays there
    const from = outcome.rootNode ?? 'module';
    const known = site.known.get(from) ?? site.known.set(from, new Map()).get(from);
    const key = `${outcome.level}|${outcome.origin}|${outcome.name}|${outcome.note}|${outcome.place}|${outcome.generic}|${outcome.unseen}`;
    const earlier = known.get(key);
    const at = `${call}|${outcome.place}`;
    const level = LEVEL[outcome.level];
    const highest = site.highest.get(at) ?? 0;
    if (!earlier && site.outcomes.length >= 400 && outcome.level !== 'first' && level <= highest) {
      site.full = true;
      return;
    }
    const goesAway = outcome.generic && !outcome.unseen && (outcome.origin === 'param' || outcome.origin === 'unknown');
    if (level > highest && !goesAway) site.highest.set(at, level);
    if (earlier) {
      if (!earlier.calls.has(call)) earlier.calls.set(call, outcome);
      return;
    }
    outcome.calls = new Map([[call, outcome]]);
    known.set(key, outcome);
    site.outcomes.push(outcome);
  }

  // A run with unknown arguments of a function that the package itself calls.
  isGuess(root) {
    return Boolean(root?.generic && root.fn && this.hasCallers(root.fn.node));
  }

  // Whether this database call was reached with arguments that the package itself passes.
  isCalled(call) {
    const runs = this.reached.get(call);
    return Boolean(runs && (runs.known || [...runs.guessed].some((root) => !this.isGuess(root))));
  }

  // Whether the calls of this function are known, and all of them were followed to their end.
  hasCallers(node) {
    const info = node ? this.analysis.fnInfo.get(node) : null;
    return Boolean(info) && !this.analysis.isOpen(info);
  }

  // A guess about an argument does not count when the calls of the function are known. It does when code that is not read
  // can call the function, see callsFromUnseen().
  goesAway({ generic, unseen, origin, rootNode }) {
    return generic && !unseen && (origin === 'param' || origin === 'unknown') && this.hasCallers(rootNode);
  }

  // What is said about a value that enters by a function whose callers were not found, or not all of them.
  aboutCallers({ generic, rootNode, unseen, why, note }) {
    const info = generic ? this.analysis.fnInfo.get(rootNode) : null;
    const isParam = why === FROM.param;
    return {
      reason: info?.called && isParam ? 'is a parameter, and not every caller was found' : why,
      note: note ?? (info?.unseenBy && (isParam || unseen) ? `an import in ${info.unseenBy} that was not followed can lead here` : null),
    };
  }

  finish() {
    const { isBroken } = this.analysis;
    for (const site of this.sites.values()) {
      const entry = this.analysis.attempt(site.file, () => this.entry(site, site.outcomes), null);
      if (entry) this.listed.set(entry, site);
    }
    if (this.analysis.isBroken !== isBroken) {
      // An error came on the way: the places that were left out before it belong into the list after all.
      this.listed.clear();
      return this.finish();
    }
    return [...this.listed.keys()].sort((a, b) => LEVEL[b.level] - LEVEL[a.level] || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  }

  // What the list says about a place, going by these outcomes. null: there is nothing to look at. seen: only what was
  // seen to enter counts, not a parameter for which every caller that was found passes fixed text. After an error in the
  // analysis there can be another caller, so the place stays in the list.
  entry(site, outcomes, seen = site.how === 'whole' && !this.analysis.isBroken) {
    let list = outcomes.filter((o) => !this.goesAway(o));
    if (!list.length) {
      // Only a real call that arrived here with other values shows that the callers pass fixed text.
      const shown = !site.full && outcomes.some((o) => this.isCalled(`${o.runs.file}:${o.runs.line}`));
      if (shown && seen) return null;
      list = shown ? outcomes.map((o) => ({ ...o, level: 'low', why: 'is a parameter, and the callers found in this package pass fixed text, a checked value or one that is listed at its own line' })) : outcomes;
    }
    let best = list[0];
    for (const o of list) if (LEVEL[o.level] > LEVEL[best.level] || (o.level === best.level && !best.certain && o.certain)) best = o;
    return {
      file: site.file, line: site.line, endLine: site.endLine, level: best.level, value: site.value, source: best.name && best.name !== site.value ? best.name : null,
      origin: best.origin, place: best.place, ...this.aboutCallers(best), through: best.through, runs: best.runs, kind: best.kind, certain: best.certain, via: best.via,
    };
  }

  // The entry that the list would have if only some of these calls were there. chosen(call, place) says which.
  within(entry, chosen) {
    const site = this.listed.get(entry);
    const outcomes = site.outcomes.flatMap(({ calls, place }) => [...calls].find(([call]) => chosen(call, place))?.[1] ?? []);
    return outcomes.length ? this.entry(site, outcomes) : null;
  }

  // The same for each of these calls alone, but only what was seen to enter: pairs of its position and the entry.
  // calls: a Map with the positions.
  withinEach(entry, calls) {
    const site = this.listed.get(entry);
    const outcomes = new Map();
    for (const o of site?.outcomes ?? []) {
      for (const [call, own] of o.calls) if (calls.has(call)) outcomes.set(call, outcomes.get(call) ?? []).get(call).push(own);
    }
    return [...outcomes].map(([call, list]) => [call, this.entry(site, list, true)]);
  }
}

// A call of the application. Two of them can stand in one line, so that a line does not name one.
const positionOf = (file, node) => `${file}:${node.at}`;

// A statement often goes through helpers such as many(text, values). The call that has the name of the
// database function in its text is the one to show, or else the one that passes a list of values.
function callThatNames(sink, name) {
  const calls = [{ file: sink.file, node: sink.node }];
  for (let f = sink.frame; f && calls.length < 12; f = f.up) if (f.callNode?.arguments && f.callFile) calls.push({ file: f.callFile, node: f.callNode });
  const writes = (node, depth = 0) => {
    node = unwrapNode(node);
    if (!node || depth > 4) return false;
    if (node.type === 'StringLiteral') return node.value.toLowerCase().includes(name);
    if (node.type === 'TemplateLiteral') return node.quasis.some((q) => (q.value.cooked ?? q.value.raw).toLowerCase().includes(name));
    if (node.type === 'BinaryExpression') return writes(node.left, depth + 1) || writes(node.right, depth + 1);
    if (node.type === 'TaggedTemplateExpression') return writes(node.quasi, depth + 1);
    if (node.type === 'ObjectExpression') return node.properties.some((p) => p.type === 'ObjectProperty' && writes(p.value, depth + 1));
    return false;
  };
  return calls.find((c) => (c.node.arguments ?? [c.node]).some((n) => writes(n)))
    ?? calls.find((c) => c.node.arguments?.some((n) => unwrapNode(n)?.type === 'ArrayExpression'))
    ?? calls[0];
}

// The places of an expression that are not constants by their spelling.
function holesOfNode(node) {
  const out = [];
  const add = (n) => {
    n = unwrapNode(n);
    if (!n || /^(?:String|Numeric|Boolean|Null)Literal$/.test(n.type)) return;
    if (n.type === 'TemplateLiteral') n.expressions.forEach(add);
    else if (n.type === 'BinaryExpression' && n.operator === '+') {
      add(n.left);
      add(n.right);
    } else if (n.type === 'ConditionalExpression') {
      add(n.consequent);
      add(n.alternate);
    } else if (!(n.type === 'Identifier' && /^[A-Z][A-Z0-9_]*$/.test(n.name))) out.push(n);
  };
  add(node);
  return out;
}

function fragmentTail(method) {
  const last = String(method).split('.').pop();
  if (/orderBy/i.test(last)) return ' ORDER BY ';
  if (/groupBy/i.test(last)) return ' GROUP BY ';
  if (/where|having/i.test(last) || /on$/i.test(last)) return ' WHERE ';
  if (/join/i.test(last)) return ' JOIN x ON ';
  if (/select/i.test(last)) return ' SELECT ';
  return ' SQL ';
}

module.exports = { Sites, judge, LEVEL };
