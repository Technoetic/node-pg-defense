'use strict';

// What pg-promise makes of a statement text and its values, read from the released 12.9.0 (the recorded cases are in
// test/fixtures/library-behaviour.json). A value gets its quotes in the text, except where a mark, a column or its
// own type asks for raw text: $1:raw, ${name^}, $1:value, a column 'name^', { rawType: true, toPostgres }. And quotes
// that pg-promise adds between other quotes ('%$1%') end the text around the mark.

const path = require('node:path').posix;
const T = require('./text-safety.cjs');
const { Cell, Hole, UNDEF, lit, bool, unk, obj, arr, ext, der, safe, union, text } = require('./values.cjs');
const { originOf, nameOf } = require('./interp.cjs');
const { judge } = require('./judge.cjs');
const { Marks, Reader, versionsIn } = require('./marks.cjs');

// A part of the text that is not constant stands as \u0002 (a number) or \u0001 (anything else), see marks.cjs.
const MARKS = '\\^|~|#|:raw|:alias|:name|:json|:csv|:list|:value|:\\u0001';
const NAME = '[\\w$\\u0001\\u0002]{1,400}(?:\\.[\\w$\\u0001\\u0002]{1,400}){0,20}';
const VARIABLE = new RegExp(
  `\\$(?:(\\d{1,17}|[\\u0001\\u0002])(?![\\d\\u0002])(${MARKS})?|` +
    [['\\{', '\\}'], ['\\(', '\\)'], ['<', '>'], ['\\[', '\\]'], ['/', '/']].map(([a, b]) => `${a}\\s*(${NAME})(${MARKS})?\\s*${b}`).join('|') +
    ')',
  'g',
);
const COLUMN = new RegExp(`^\\??([\\w$]+)(${MARKS})?$`);
// How a mark can be cut: behind the dollar sign, behind its number, in the word behind the colon, or before its bracket closes.
const CUT = /\$(?:(\d{0,17}|[\u0001\u0002])(:[a-z]{0,5})?|[{(<[/]\s*[\w$.\u0001\u0002]{0,400}\s*(?::[a-z]{0,6}|[\^~#])?\s*)$/;
const LANGUAGE = {
  goes: [/[\d{(<[/\u0001\u0002]/, /[\d:^~#\u0002]/, /[a-z\u0001]/, /[\w$.:^~#\s})>\]/\u0001\u0002]/],
  rest: /^[{(<[/]?\s*[\w$.\u0001\u0002]{0,400}\s*(?::[a-z\u0001]{0,6}|[\^~#])?\s*[})>\]/]?/,
  cut(flat) {
    const end = flat.slice(-430);
    const m = CUT.exec(end);
    return m && { at: flat.length - end.length + m.index, kind: m[1] === undefined ? 3 : m[2] ? 2 : m[1] ? 1 : 0 };
  },
};
const markOf = (m) => ({ number: m[1] ?? null, name: m[3] ?? m[5] ?? m[7] ?? m[9] ?? m[11] ?? null, mark: m[2] ?? m[4] ?? m[6] ?? m[8] ?? m[10] ?? m[12] ?? '' });
const RAW = new Set(['^', ':raw', '#', ':value', ':\u0001']);
const NAMES = new Set(['~', ':name', ':alias']);
const OUTSIDE = new Set(['request', 'stored', 'session', 'external', 'cli']);
const TWICE = { form: 'quoted value', shape: 'literal', words: 0, own: true, why: 'is quoted as a value by pg-promise' };
const NAME_TWICE = { form: 'quoted name', shape: 'identifier', words: 0, own: true, why: 'is quoted as a name by pg-promise' };
const MAX_COLUMNS = 400;

const isUndefined = (v) => v.k === 'lit' && v.v === undefined;
const isOff = (v) => !v || (v.k === 'lit' && !v.v);
// A mark can also stand in a value that the program has put into the text.
const hasMark = (parts, depth = 0) => parts.some((p) => (typeof p === 'string' ? p.includes('$') : p instanceof Hole ? holdsMark(p.value) : Boolean(p?.alt) && (depth > 20 || p.alt.some((x) => hasMark(x, depth + 1)))));

class PgPromise {
  constructor(library, { quotedName, quotedValue }) {
    this.library = library;
    this.quotedName = quotedName;
    this.quotedValue = quotedValue;
    // The two symbols of a type of its own. Under their plain names both spellings are the same property.
    this.symbols = obj(new Map([['toPostgres', new Cell(lit('toPostgres'))], ['rawType', new Cell(lit('rawType'))]]));
  }

  // ----- a statement and its values ----------------------------------------------------------------------

  // The statement text with the values in it. Only the values that can change the statement become places; every other
  // mark stays as it is written. A text with several versions is read in each of them. keep: the program gets the text
  // back and can format it again, so the values with quotes are kept in it as well.
  format(a, value, params, node, keep = false, depth = 0, whole = value) {
    if (!value) return UNDEF;
    if (depth > 5) return value;
    if (value.k === 'fn') return this.format(a, this.library.callback(a, value, [params ?? UNDEF], node, params ?? UNDEF), params, node, keep, depth + 1);
    if (value.k === 'un') return union(value.vs.map((v) => this.format(a, v, params, node, keep, depth + 1, whole)));
    if (value.k === 'ext' && value.role === 'query-file') return this.format(a, value.base, params, node, keep, depth + 1);
    if (!params || isUndefined(params)) return value;
    const parts = value.k === 'text' ? value.parts : value.k === 'lit' && typeof value.v === 'string' ? [value.v] : null;
    if (parts) {
      if (!hasMark(parts)) return value;
      // Versions of a text can share their parts: each list is read once for each kind of quote around it.
      const run = { params, node, whole, keep, open: null, left: 20_000, done: new Map(), marks: new Marks(LANGUAGE, (v) => a.constantsOf(v)), quoted: null, weak: new Map() };
      const out = this.fill(a, parts, T.startState(), run);
      if (run.left < 0) return text([...out.parts, { cut: true }]);
      return out.changed ? text(out.parts) : value;
    }
    if (value.k === 'lit' || value.k === 'obj' || value.k === 'inst') return value;
    if (value.sqlText) return union([value, ...this.changed(a, value.sqlText, params, node, keep, depth)]);
    const constants = value.k === 'safe' ? a.constantsOf(value) : null;
    if (constants) return union([value, ...this.changed(a, union(constants.map(lit)), params, node, keep, depth)]);
    return this.unread(a, value, params, node);
  }

  // The versions of a text in which a value becomes a place.
  changed(a, value, params, node, keep, depth) {
    return (value.k === 'un' ? value.vs : [value]).map((v) => ({ v, out: this.format(a, v, params, node, keep, depth + 1) })).filter((x) => x.out !== x.v).map((x) => x.out);
  }

  fill(a, given, state, run) {
    const { params, node } = run;
    const key = `${state.quote}|${state.tail.slice(-2)}`;
    const earlier = run.done.get(given)?.get(key);
    if (earlier) return earlier;
    if (!run.done.has(given)) run.done.set(given, new Map());
    run.left -= given.length + 1;
    if (run.left < 0) return { parts: given, state, changed: false };
    const reader = new Reader(run.marks.whole(given));
    const out = [];
    let changed = false;
    const go = (list) => {
      for (const p of list) {
        const versions = versionsIn(p);
        if (!versions) {
          const part = p instanceof Hole ? this.again(a, p, state, run) : p;
          changed ||= part !== p;
          out.push(part);
          state = typeof p === 'string' ? T.advance(state, p) : behind(state);
          continue;
        }
        let next = state;
        let size = -1;
        let other = false;
        const alt = versions.map((x) => {
          const r = this.fill(a, x, state, run);
          other ||= r.changed;
          if (x.length > size) {
            size = x.length;
            next = r.state;
          }
          return r.parts;
        });
        changed ||= other;
        out.push(other ? { alt } : p);
        state = next;
      }
    };
    for (const m of reader.flat.matchAll(VARIABLE)) {
      go(reader.take(m.index));
      const { number, name, mark } = markOf(m);
      const { value, holder } = this.pick(a, params, number, name);
      const written = this.written(a, RAW.has(mark) ? this.chosen(value, name ?? number, state, run) : value, holder, mark, state, valueNode(node, number, name), run.keep);
      const inside = reader.take(m.index + m[0].length);
      // Of a mark that is replaced only the parts that are not constant stay.
      go(written ? inside.filter((p) => typeof p !== 'string') : inside);
      for (const p of written ?? []) {
        out.push(p);
        state = typeof p === 'string' ? T.advance(state, p) : behind(state);
      }
      changed ||= Boolean(written);
    }
    go(reader.rest());
    const result = { parts: out, state, changed };
    run.done.get(given).set(key, result);
    return result;
  }

  // pg-promise looks for marks in the whole text, also in what the program has put into it. A value that got its quotes
  // before can hold $1 or ${name}: then a quoted value is written there, and those quotes end the text around it.
  again(a, p, state, run) {
    if (!holdsMark(p.value) || (judge(p.value, state)?.level ?? 'low') !== 'low') return p;
    run.open ??= this.isOpen(a, run.params);
    if (!run.open) return p;
    const weak = 'pg-promise formats this text once more: a mark like $1 in this value is replaced by a value with quotes, and they end the text around it';
    return Object.assign(Object.create(Hole.prototype), p, { value: safe(this.library.passed(p.value, 'a text that is formatted again'), { weak }) });
  }

  // Whether one of the values is text from outside that is not limited to a word or a number.
  isOpen(a, v, depth = 0) {
    if (!v || depth > 4) return Boolean(v);
    if (v.k === 'un') return v.vs.some((x) => this.isOpen(a, x, depth + 1));
    if (v.k === 'arr') return [...v.items, v.rest].some((x) => x && this.isOpen(a, x, depth + 1));
    if (v.k === 'obj') return [...[...v.props.values()].map((c) => a.read(c)), v.rest].some((x) => x && this.isOpen(a, x, depth + 1));
    return OUTSIDE.has(originOf(v)) && (judge(v, T.startState())?.level ?? 'low') !== 'low';
  }

  // The program writes $1:raw in one version of the text and $1:name in another, and one version of the value is
  // checked. Which of them come together was not seen: the open versions are not sure to arrive without quotes.
  chosen(value, name, state, run) {
    if (value.k !== 'un') return value;
    const weak = 'the statement writes this value with quotes in one version and without in another, and the value has a checked version: which ones come together was not seen';
    const versions = value.vs.map((v) => this.weakened(v, state, weak, run.weak));
    // A constant is no such version: req.query.sort || 'name' is a default and no choice.
    if (versions.every((v, i) => v === value.vs[i]) || !versions.some((v, i) => v === value.vs[i] && v.k !== 'lit')) return value;
    run.quoted ??= this.quotedMarks(run.whole, run);
    return run.quoted.has(name) ? union(versions) : value;
  }

  // The value with everything in it that needs a look or more marked as not sure to arrive like this.
  weakened(v, state, weak, done) {
    if (v.k !== 'text') return (judge(v, state)?.level ?? 'low') === 'low' ? v : safe(this.library.passed(v, 'a choice between versions'), { weak });
    // Versions of a text can share their parts, so each list is read once for each kind of quote around it.
    const walk = (parts, start) => {
      const key = `${start.quote}|${start.tail.slice(-2)}`;
      if (!done.has(parts)) done.set(parts, new Map());
      const earlier = done.get(parts).get(key);
      if (earlier) return earlier;
      let at = start;
      const list = parts.map((p) => {
        const before = at;
        if (typeof p === 'string') {
          at = T.advance(at, p);
          return p;
        }
        if (p?.alt) {
          const alt = p.alt.map((x) => walk(x, before));
          at = alt.reduce((x, y) => (y.parts.length > x.parts.length ? y : x), { parts: [], end: before }).end;
          return alt.every((x, i) => x.parts === p.alt[i]) ? p : { alt: alt.map((x) => x.parts) };
        }
        at = behind(at);
        const value = p instanceof Hole ? this.weakened(p.value, before, weak, done) : null;
        return !value || value === p.value ? p : Object.assign(Object.create(Hole.prototype), p, { value });
      });
      const result = { parts: list.every((p, i) => p === parts[i]) ? parts : list, end: at };
      done.get(parts).set(key, result);
      return result;
    };
    const { parts } = walk(v.parts, state);
    return parts === v.parts ? v : text(parts);
  }

  // The variables that stand in some version of the text with a mark that quotes them.
  quotedMarks(value, run) {
    const out = new Set();
    const seen = new Set();
    const read = (given) => {
      if (seen.has(given) || seen.size > 2000) return;
      seen.add(given);
      const parts = run.marks.whole(given);
      for (const p of parts) versionsIn(p)?.forEach(read);
      for (const m of new Reader(parts).flat.matchAll(VARIABLE)) {
        const { number, name, mark } = markOf(m);
        if (!RAW.has(mark)) out.add(name ?? number);
      }
    };
    for (const v of value.k === 'un' ? value.vs : [value]) read(v.k === 'text' ? v.parts : v.k === 'lit' && typeof v.v === 'string' ? [v.v] : []);
    return out;
  }

  // The value that $1 or ${name.part} stands for, and the object that holds it.
  pick(a, params, digits, name) {
    if (params.k === 'un') {
      const list = params.vs.map((p) => this.pick(a, p, digits, name));
      return { value: union(list.map((x) => x.value)), holder: union(list.map((x) => x.holder)) };
    }
    const found = (value, holder = params) => ({ value: value ?? UNDEF, holder });
    if (name === null) {
      const number = /\d/.test(digits) ? Number(digits) : 0;
      const list = params.k === 'arr' ? params : params.k === 'safe' && params.base.k === 'arr' ? params.base : null;
      // A number that is computed stands as 0 in the text: then it can be any of the values.
      if (list) return found(number ? a.itemOf(list, number - 1) : a.elementOf(list));
      // One value that is not a list is $1. With an object the marks have names, so $1 stays in the text.
      if (params.k === 'obj' || params.k === 'inst') return found(this.typeOf(a, params) ? params : digits === '\u0001' ? a.elementOf(params) : UNDEF);
      const open = params.k === 'src' || params.k === 'der' || params.k === 'unk' || params.k === 'safe';
      if (number === 1 || !open) return found(number > 1 ? UNDEF : params);
      return found(number ? a.itemOf(params, number - 1) : union([params, a.elementOf(params)]));
    }
    if (params.k === 'arr') return found(UNDEF);
    if (/[\u0001\u0002]/.test(name)) return found(a.elementOf(params));
    if (name === 'this') return found(params);
    let holder = params;
    let value = params;
    for (const key of name.split('.')) {
      holder = value;
      value = a.getProp(value, key) ?? UNDEF;
    }
    return found(value, holder);
  }

  // The parts that a value leaves in the text where pg-promise does not protect it, or null: then the mark can stay.
  // With keep a protected value that can hold a mark itself is a part as well.
  written(a, value, holder, mark, state, node, keep = false) {
    if (isUndefined(value)) return null;
    const { plain, raw } = this.resolve(a, value, holder, node);
    if (RAW.has(mark)) return a.toParts(union([...plain, ...raw].map((v) => this.open(v, mark))), node, 'raw');
    const out = [];
    if (raw.length && !NAMES.has(mark)) out.push(...a.toParts(union(raw.map((v) => (mark === ':json' ? this.library.jsonOf(v) : v))), node, 'raw'));
    if (state.quote !== null) {
      const twice = plain.map((v) => (v.k === 'lit' || v.k === 'num' || v.k === 'bool' || (v.k === 'ext' && v.role === 'date') ? v : safe(v, NAMES.has(mark) ? NAME_TWICE : TWICE)));
      if (NAMES.has(mark)) twice.push(...raw.map((v) => safe(v, NAME_TWICE)));
      if (twice.some((v) => v.k !== 'lit' && v.k !== 'bool')) out.push(...a.toParts(union(twice), node, 'quoted'));
    }
    if (!out.length && keep && plain.some((v) => holdsMark(v))) return a.toParts(safe(value, NAMES.has(mark) ? NAME_TWICE : TWICE), node, 'quoted');
    return out.length ? out : null;
  }

  // The text of a value behind a :raw or :value mark. The elements of a list keep their quotes.
  open(v, mark) {
    if (mark === ':\u0001') return this.library.passed(v, 'a mark that was not read');
    if (mark === '#' || mark === ':value') {
      if (v.k === 'lit') return v;
      if (v.k === 'arr') return arr(v.items.map((x) => this.open(x, mark)), v.rest ? this.open(v.rest, mark) : null);
      return der(v.k === 'obj' ? this.library.jsonOf(v) : v, 'value', { doubled: "'" });
    }
    if (v.k === 'arr') return arr(v.items.map((x) => (x.k === 'lit' ? x : safe(x, TWICE))), v.rest ? safe(v.rest, TWICE) : null);
    return v.k === 'obj' ? this.library.jsonOf(v) : v;
  }

  // Functions are called, and an object with toPostgres() gives another value. plain gets its quotes, raw does not.
  resolve(a, value, holder, node) {
    const plain = [];
    const raw = [];
    let left = 300;
    const visit = (v, from, isRaw, depth, inList) => {
      const again = --left > 0 && depth < 6;
      if (again && v.k === 'un') {
        for (const x of v.vs) visit(x, from, isRaw, depth + 1, inList);
        return;
      }
      if (again && v.k === 'fn') {
        visit(this.library.callback(a, v, [from], node, from), from, isRaw, depth + 1, inList);
        return;
      }
      const type = again ? this.typeOf(a, v) : null;
      if (type) {
        visit(this.library.callback(a, type.make, [v], node, v), v, isRaw || type.raw, depth + 1, inList);
        return;
      }
      if (isRaw) raw.push(v);
      else if (!inList) plain.push(v);
      if (again && !isRaw && v.k === 'arr') for (const x of v.rest ? [...v.items.slice(0, 200), v.rest] : v.items.slice(0, 200)) if (x.k === 'obj' || x.k === 'inst' || x.k === 'fn' || x.k === 'un' || x.k === 'arr') visit(x, from, false, depth + 1, true);
    };
    visit(value, holder, false, 0, false);
    return { plain, raw };
  }

  // { rawType, toPostgres() }: a type that the program made for pg-promise.
  typeOf(a, v) {
    if (v.k !== 'obj' && v.k !== 'inst') return null;
    const make = a.getProp(v, 'toPostgres');
    if (make.k !== 'fn' && !(make.k === 'un' && make.vs.some((x) => x.k === 'fn'))) return null;
    return { make, raw: !isOff(a.getProp(v, 'rawType')) };
  }

  // The statement text is not known. When nothing would show that, the values from outside are listed: a :raw mark in
  // the text would write them without quotes.
  unread(a, value, params, node) {
    const origin = originOf(value);
    if (origin !== 'none' && origin !== 'env' && origin !== 'file' && !(value.k === 'safe' && value.check.fixed)) return value;
    const list = this.outside(a, params, 'pg-promise');
    if (!list.length) return value;
    const at = node.arguments?.[1] ?? node;
    const weak = 'the statement text was not read; a :raw, :value, ^ or # mark in it writes this value without quotes';
    return text([a.hole(value, node.arguments?.[0] ?? node, 'whole'), ...list.flatMap((v) => [' ', a.hole(safe(v, { weak }), at, 'argument')])]);
  }

  // The parts of the arguments that come from outside, as values that passed through a function that was not read.
  outside(a, params, name, limit = 12) {
    const list = params.k === 'arr' ? (params.rest ? [...params.items, params.rest] : params.items) : params.k === 'obj' ? [...[...params.props.values()].map((c) => a.read(c)), ...(params.rest ? [params.rest] : [])] : [params];
    return list.filter((v) => v.k !== 'fn' && OUTSIDE.has(originOf(v))).slice(0, limit).map((v) => this.library.passed(v, name));
  }

  // db.func('name', values) and db.proc('name', values) quote the name and write SELECT * FROM "name"($1, $2).
  routine(a, key, args, node) {
    const params = args[1] && !isUndefined(args[1]) ? args[1] : null;
    const count = !params ? 0 : params.k === 'arr' ? Math.min(params.items.length + (params.rest ? 1 : 0), 100) : 1;
    const name = args[0]?.k === 'lit' ? String(args[0].v) : 'name';
    const statement = lit(`${key === 'proc' ? 'CALL' : 'SELECT * FROM'} ${name}(${Array.from({ length: count }, (_, i) => '$' + (i + 1)).join(', ')})`);
    return params ? this.format(a, statement, params, node) : statement;
  }

  // ----- pgp.as ------------------------------------------------------------------------------------------

  as(a, key, args, node) {
    const first = args[0] ?? UNDEF;
    const by = `pgp.as.${key}()`;
    if (key === 'format') return this.format(a, first, args[1], node, true);
    if (key === 'func') {
      const { plain, raw } = this.resolve(a, first, args[2] ?? UNDEF, node);
      return union(isOff(args[1]) ? [...plain.map((v) => this.quotedValue(v, by)), ...raw] : [...plain, ...raw].map((v) => this.open(v, ':raw')));
    }
    const value = first.k === 'fn' ? this.library.callback(a, first, [UNDEF], node) : first;
    if (key === 'name' || key === 'alias') return this.quotedName(value, by);
    if (key === 'raw') return value;
    if (key === 'value') return this.open(value, ':value');
    if (key === 'number') return a.toNumber(value, `is written as a number by ${by}, which refuses text`);
    if (key === 'bool') return bool();
    // The second argument of these four switches the quotes off.
    if (!isOff(args[1])) {
      if (key === 'text') return value;
      if (key === 'json') return this.library.jsonOf(value);
      if (key === 'date') return safe(value, { form: 'date', mask: T.WORD | T.charsOf('-:.+ '), words: 0, why: `is written as a date by ${by}, which refuses text` });
      if (key === 'buffer') return safe(value, { form: 'pattern', mask: T.HEX | T.charsOf('\\x'), words: 1, why: `is written as hex digits by ${by}` });
    }
    return this.quotedValue(value, by);
  }

  // ----- pgp.helpers -------------------------------------------------------------------------------------

  // insert(), update(), values() and sets() write quoted names and quoted values, but a column chooses with its mark
  // (name^), mod, cast or init how its value is written. undefined: not a function that writes text.
  helper(a, key, args, node) {
    if (key === 'concat') return this.concat(a, args[0] ?? UNDEF, node);
    if (key === 'ColumnSet' || key === 'Column' || key === 'TableName' || key === '_TN') return this.construct(a, key, args, node);
    if (key !== 'insert' && key !== 'update' && key !== 'values' && key !== 'sets') return undefined;
    const data = args[0] ?? UNDEF;
    const at = node.arguments?.[0] ?? node;
    const rows = data.k === 'arr' ? a.elementOf(data) : data;
    const places = [];
    const add = (parts) => {
      if (parts) places.push(...(places.length ? [', '] : []), ...parts);
    };
    const { list, open } = isOff(args[1]) ? this.keys(a, rows) : this.columns(a, args[1]);
    for (const column of list) add(this.columnParts(a, column, rows, node, at));
    if (open.length) add(this.openColumns(a, key, isOff(args[1]) ? null : union(open), rows, at));
    const head = key === 'insert' ? ['INSERT INTO "table" VALUES ('] : key === 'update' ? ['UPDATE "table" SET "column"='] : key === 'values' ? ['('] : ['"column"='];
    const out = text([...head, ...(places.length ? places : ['DEFAULT']), ...(key === 'insert' || key === 'values' ? [')'] : [])]);
    const empty = key === 'update' && args[3]?.k === 'obj' ? a.getProp(args[3], 'emptyUpdate') : UNDEF;
    return isOff(empty) ? out : union([out, empty]);
  }

  // Which columns of the data get raw text is not known.
  openColumns(a, key, columns, rows, at) {
    const from = this.openPart(a, rows);
    if (!columns) {
      if (!from) return null;
      if (key === 'insert') return a.toParts(safe(from, { ...NAME_TWICE, own: false, why: 'names the columns with its keys, which get quotes; a key that switches the quotes of a value off names a column twice, and PostgreSQL refuses that' }), at, 'keys');
      if (key === 'sets') return a.toParts(safe(from, { ...NAME_TWICE, own: false, why: 'names the columns with its keys, which get quotes, but a key that ends with ^ or :raw writes the value of another key without quotes: give the list of columns' }), at, 'keys');
      return a.toParts(safe(from, { weak: 'without a list of columns the keys choose the format: a key that ends with ^ or :raw writes a value without quotes' }), at, 'keys');
    }
    const values = this.outside(a, rows.k === 'un' ? arr(rows.vs) : rows, 'pgp.helpers');
    if (!values.length) return null;
    // Object.keys(data): a mark names a column twice, which a list of columns refuses.
    if (from && nameOf(columns) === `${nameOf(from)} (its keys)`) return a.toParts(safe(from, { ...NAME_TWICE, own: false, why: 'names the columns with its keys, which get quotes; pg-promise refuses a list that names a column twice' }), at, 'keys');
    const weak = 'the list of columns was not read; a column with ^, :raw or :value writes its value without quotes';
    if (originOf(columns) === 'request') return a.toParts(union(values.map((v) => safe(v.base, { weak: 'the request chooses the columns; a column that ends with ^ or :raw writes its value without quotes' }))), at, 'keys');
    return a.toParts(union(values.map((v) => safe(v, { weak }))), at, 'keys');
  }

  // The part of the data whose keys are not known.
  openPart(a, rows, depth = 0) {
    if (depth > 4) return rows;
    if (rows.k === 'un') {
      const list = rows.vs.map((v) => this.openPart(a, v, depth + 1)).filter(Boolean);
      return list.length ? union(list) : null;
    }
    if (rows.k === 'obj') return rows.openKey ?? rows.rest ?? null;
    if (rows.k === 'safe') return this.openPart(a, rows.base, depth + 1);
    return rows.k === 'src' || rows.k === 'der' || rows.k === 'unk' ? rows : null;
  }

  // Without a list the keys of the data are read like a list of columns.
  keys(a, rows, depth = 0) {
    if (rows.k === 'obj') return this.columns(a, arr([...rows.props.keys()].slice(0, MAX_COLUMNS).map(lit), rows.openKey ?? rows.rest ?? null));
    if (rows.k === 'un' && depth < 4) {
      const all = rows.vs.map((v) => this.keys(a, v, depth + 1));
      return { list: all.flatMap((x) => x.list).slice(0, MAX_COLUMNS), open: all.flatMap((x) => x.open) };
    }
    return { list: [], open: rows.k === 'lit' ? [] : [rows] };
  }

  columns(a, value) {
    const list = [];
    const open = [];
    const add = (v, depth) => {
      if (depth > 6 || list.length >= MAX_COLUMNS) {
        open.push(v);
        return;
      }
      if (v.k === 'lit') {
        const m = COLUMN.exec(String(v.v));
        if (m) list.push({ name: m[1], prop: m[1], mark: m[2] ?? '' });
      } else if (v.k === 'un') for (const x of v.vs) add(x, depth + 1);
      else if (v.k === 'arr') for (const x of v.rest ? [...v.items, v.rest] : v.items) add(x, depth + 1);
      else if (v.k === 'ext' && (v.role === 'pgp-columns' || v.role === 'pgp-column')) add(v.base, depth + 1);
      else if (v.k === 'obj' && !depth) for (const x of [...[...v.props.keys()].map(lit), ...(v.rest ? [v.openKey ?? v.rest] : [])]) add(x, depth + 1);
      else if (v.k === 'obj') {
        const text = (key) => {
          const x = a.getProp(v, key);
          return x.k === 'lit' && x.v ? String(x.v) : null;
        };
        const name = text('name') ?? 'column';
        const mod = a.getProp(v, 'mod');
        const given = (key) => (isOff(a.getProp(v, key)) ? null : a.getProp(v, key));
        list.push({ name, prop: text('prop') ?? name, mark: isOff(mod) ? '' : mod.k === 'lit' ? String(mod.v) : ':raw', init: given('init'), def: given('def'), cast: given('cast') });
      } else open.push(v);
    };
    add(value, 0);
    return { list, open };
  }

  // The parts that the value of one column leaves in the text, or null.
  columnParts(a, column, rows, node, at) {
    let value = a.getProp(rows, column.prop) ?? UNDEF;
    if (column.init) {
      const about = obj(new Map([['source', new Cell(rows)], ['name', new Cell(lit(column.prop))], ['value', new Cell(value)], ['exists', new Cell(bool())]]));
      value = this.library.callback(a, column.init, [about], node, rows);
    } else if (column.def) value = union([value, column.def]);
    const parts = this.written(a, value, rows, column.mark, T.startState(), at, true) ?? [];
    if (column.cast && column.cast.k !== 'lit') parts.push('::', ...a.toParts(column.cast, node, 'template'));
    return parts.some((p) => typeof p !== 'string') ? parts : null;
  }

  // concat(['text', { query, values }, file]) formats each query like any other and joins them with ;
  concat(a, list, node) {
    const at = node.arguments?.[0] ?? node;
    const query = (q, depth = 0) => {
      if (q.k === 'un' && depth < 4) return union(q.vs.map((x) => query(x, depth + 1)));
      // Format reads the values from the second argument of a call, and here they stand in the first.
      if (q.k === 'obj') return this.format(a, a.getProp(q, 'query'), a.getProp(q, 'values'), { ...node, arguments: [at, at] }, true);
      return q.k === 'ext' ? this.format(a, q, null, node) : q;
    };
    if (list.k !== 'arr') return list.k === 'src' || list.k === 'der' || list.k === 'unk' ? list : query(list);
    const parts = [];
    for (const q of list.rest ? [...list.items, list.rest] : list.items) parts.push(...(parts.length ? [';'] : []), ...a.toParts(query(q), at, 'template'));
    return text(parts);
  }

  // ----- classes -----------------------------------------------------------------------------------------

  construct(a, name, args, node) {
    const first = args[0] ?? UNDEF;
    if (name === 'QueryFile') return this.queryFile(a, args, node);
    if (name === 'ColumnSet') return ext('pgp-columns', { name, base: first.k === 'obj' ? arr([...first.props.keys()].slice(0, MAX_COLUMNS).map(lit), first.openKey ?? first.rest ?? null) : first });
    if (name === 'Column') return ext('pgp-column', { name, base: first });
    // TableName writes "schema"."table".
    if (first.k === 'obj') {
      const outside = ['table', 'schema'].map((key) => a.getProp(first, key)).filter((v) => v.k !== 'lit');
      return outside.length ? this.quotedName(union(outside), 'pgp.helpers.TableName') : lit('"table"');
    }
    return this.quotedName(first, 'pgp.helpers.TableName');
  }

  // The members of a ColumnSet. undefined: not known.
  columnSet(a, target, key, args, node) {
    const { list, open } = this.columns(a, target.base);
    const more = open.length ? this.quotedName(union(open), 'pgp.helpers.ColumnSet') : null;
    const joined = (write) => text([list.map(write).join(','), ...(more ? [',', ...a.toParts(more, node, 'template')] : [])]);
    switch (key) {
      case 'names': return joined((c) => `"${c.name}"`);
      // The text of a format: the values come with the statement that it is put into.
      case 'variables': return joined((c) => '${' + c.prop + c.mark + '}');
      case 'assign': return joined((c) => `"${c.name}"=\${${c.prop}${c.mark}}`);
      case 'assignColumns': {
        const option = (name) => (args[0]?.k === 'obj' ? a.getProp(args[0], name) : UNDEF);
        const before = (v) => (isOff(v) ? [] : [...a.toParts(this.quotedName(v, 'assignColumns()'), node, 'template'), '.']);
        return text([...before(option('to')), '"column"=', ...before(option('from')), joined((c) => `"${c.name}"`)].flatMap((p) => (p.k ? a.toParts(p, node, 'template') : [p])));
      }
      case 'columns': return arr(list.map((c) => obj(new Map([['name', new Cell(lit(c.name))], ['prop', new Cell(lit(c.prop))], ['escapedName', new Cell(lit(`"${c.name}"`))], ['mod', new Cell(lit(c.mark || undefined))], ['cast', new Cell(c.cast ?? UNDEF)], ['variable', new Cell(lit('${' + c.prop + c.mark + '}'))]]))), more);
      case 'table': return lit('"table"');
      case 'extend':
      case 'merge': {
        const added = args[0] ?? UNDEF;
        return ext('pgp-columns', { name: 'ColumnSet', base: arr([target.base, added.k === 'obj' ? arr([...added.props.keys()].slice(0, MAX_COLUMNS).map(lit), added.openKey ?? added.rest ?? null) : added]) });
      }
      case 'canUpdate': return bool();
      case 'prepare': return args[0] ?? UNDEF;
      default: return undefined;
    }
  }

  // ----- files -------------------------------------------------------------------------------------------

  // new QueryFile(path, options): the text of a .sql file that was scanned is read like any other statement.
  queryFile(a, args, node) {
    const file = args[0] ?? UNDEF;
    const options = args[1]?.k === 'obj' ? args[1] : null;
    const { texts, all } = this.library.sqlFiles(file);
    const out = [];
    if (texts.length) {
      const bare = options && (!isOff(a.getProp(options, 'minify')) || !isOff(a.getProp(options, 'compress')));
      const params = options ? a.getProp(options, 'params') : null;
      const base = union(texts.map((s) => lit(bare ? withoutComments(s) : s)));
      out.push(ext('query-file', { name: 'QueryFile', base: params ? this.format(a, base, params, node, true) : base }));
    }
    // A file that the request names holds a text that somebody else can choose.
    if (!all) out.push(OUTSIDE.has(originOf(file)) ? der(file, 'QueryFile') : ext('unknown', { name: 'pg-promise.QueryFile object', key: null }));
    return union(out);
  }
}

// Whether a value from outside can hold a dollar sign, and with it a mark. Quotes around it do not change that.
function holdsMark(v, depth = 0, seen = new Map()) {
  if (!v || depth > 40) return Boolean(v);
  if (!seen.has(v)) {
    seen.set(v, false);
    const some = (list) => list.some((x) => x && holdsMark(x, depth + 1, seen));
    seen.set(v, {
      un: () => some(v.vs),
      arr: () => some([...v.items, v.rest]),
      obj: () => some([...[...v.props.values()].map((c) => c.v), v.rest]),
      text: () => hasMark(v.parts, depth + 1),
      src: () => v.type !== 'number' && OUTSIDE.has(originOf(v)),
      der: () => (v.mask === null || T.has(v.mask, '$')) && some([v.base]),
      safe: () => !v.check.fixed && !v.check.values && (v.check.mask === undefined || T.has(v.check.mask, '$')) && some([v.base]),
    }[v.k]?.() ?? false);
  }
  return seen.get(v);
}

// The node of the value that a mark takes, when the values are written in the call itself.
function valueNode(node, number, name) {
  const list = node.arguments?.[1];
  // concat() reads the text and its values from the same argument.
  if (!list || list === node.arguments[0]) return list ?? node;
  if (list.type === 'ArrayExpression' && number > 0 && !list.elements.slice(0, number).some((e) => !e || e.type === 'SpreadElement')) return list.elements[number - 1] ?? list;
  if (list.type !== 'ObjectExpression' || !name || list.properties.some((p) => p.type === 'SpreadElement')) return list;
  return list.properties.find((p) => p.type === 'ObjectProperty' && !p.computed && (p.key.name ?? p.key.value) === name)?.value ?? list;
}

const behind = (state) => ({ quote: state.quote, tail: state.quote === null ? (state.tail + 'x').slice(-400) : state.tail });

// The text without its comments, as the option minify leaves it. A quote that is not closed ends the search.
function withoutComments(s) {
  const out = [];
  let from = 0;
  let i = 0;
  const past = (end, size) => (end === -1 ? s.length : end + size);
  while (i < s.length) {
    const c = s[i];
    if (c === "'" || c === '"') i = past(s.indexOf(c, i + 1), 1);
    else if (c === '$') {
      const tag = /^\$(?:[A-Za-z_]\w{0,60})?\$/.exec(s.slice(i, i + 64))?.[0];
      i = tag ? past(s.indexOf(tag, i + tag.length), tag.length) : i + 1;
    } else if ((c === '-' && s[i + 1] === '-') || (c === '/' && s[i + 1] === '*')) {
      out.push(s.slice(from, i), ' ');
      if (c === '/') i = past(s.indexOf('*/', i + 2), 2);
      else while (i < s.length && s[i] !== '\n' && s[i] !== '\r') i++;
      from = i;
    } else i++;
  }
  out.push(s.slice(from));
  return out.join('');
}

// path.join() and its neighbours for constant parts. The app stands in /app. Of a path with an unknown beginning the
// constant end is kept.
function joinPath(key, args) {
  const texts = [];
  let known = true;
  for (const v of args) {
    if (v.k === 'lit' && v.v !== undefined) {
      texts.push(String(v.v));
      continue;
    }
    known = false;
    texts.length = 0;
    const last = v.k === 'text' ? v.parts[v.parts.length - 1] : v.tail;
    if (typeof last === 'string') texts.push(last);
  }
  if (known) {
    if (key === 'resolve') return { path: path.resolve('/app', ...texts), tail: null };
    if (key === 'join') return { path: path.join(...texts), tail: null };
    const first = texts[0] ?? '';
    return { path: key === 'basename' ? path.basename(first, texts[1]) : key === 'dirname' ? path.dirname(first) : path.normalize(first), tail: null };
  }
  const tail = (key === 'join' || key === 'resolve') && texts.length ? path.normalize(texts.join('/')).replace(/^\/+/, '') : null;
  return { path: null, tail: tail && !tail.startsWith('..') ? tail : null };
}

module.exports = { PgPromise, joinPath, OUTSIDE };
