'use strict';

// SQL text that database functions build and run with EXECUTE. The body of every PL/pgSQL function and DO
// block is read statement by statement; the result says which argument of a function can reach the text of a
// statement. Whether that matters is decided at the calls in the application (judge.cjs, sqlFunctions).

const T = require('./text-safety.cjs');

const MAX_FILE = 4 * 1024 * 1024;
const MAX_TOKENS = 200_000;
const MAX_PARTS = 600;
const MAX_STEPS = 60_000;
const MAX_LINKS = 2_000_000;

// In a JavaScript file a line break of the SQL text can stand as \n.
const MAY_DEFINE = /create(?:\s|\\[nrt])+(?:or(?:\s|\\[nrt])+replace(?:\s|\\[nrt])+)?(?:function|procedure)\b/i;
const MAY_DO = /(?:^|[^\w$]|\\[nrt])do(?:\s|\\[nrt])+(?:language\s+\w+\s+)?\\?\$/i;
const HAS_EXECUTE = /(?:\b|\\[nrt])execute\b/i;

// Values of these types cannot hold SQL text, whatever the caller sends.
const SAFE_TYPE = /^(?:(?:small|big)?int(?:eger|2|4|8)?|(?:small|big)?serial|numeric|decimal|real|float[48]?|double|money|bool(?:ean)?|uuid|date|time(?:tz)?|timestamp(?:tz)?|interval|oid|reg(?:class|type|proc|procedure|oper|operator|role|namespace|config|dictionary|collation)|inet|cidr|macaddr8?|bit|varbit|bytea)$/i;
const SIGNED_TYPE = /^(?:(?:small|big)?int(?:eger|2|4|8)?|numeric|decimal|real|float[48]?|double|money)$/i;
// These functions write their own quotes, so that the result stands on its own and not between other quotes.
const QUOTING = new Map([
  ['quote_ident', { safe: 'is quoted with quote_ident()', shape: 'identifier' }],
  ['quote_literal', { safe: 'is quoted with quote_literal()', shape: 'literal' }],
  ['quote_nullable', { safe: 'is quoted with quote_nullable()', shape: 'literal' }],
  ['%I', { safe: 'is quoted with format %I', shape: 'identifier' }],
  ['%L', { safe: 'is quoted with format %L', shape: 'literal' }],
]);
const NUMBER_CALL = /^(?:length|char_length|octet_length|count|sum|avg|abs|ceil|ceiling|floor|round|trunc|mod|power|sqrt|random|extract|date_part|array_length|cardinality|array_upper|array_lower|position|strpos|ascii|hashtext|hashtextextended|pg_backend_pid|txid_current|width_bucket|sign|to_number|age|date_trunc|to_timestamp|make_date|make_interval|md5|sha256|gen_random_uuid|uuid_generate_v4|to_date)$/i;
const CHANGES_TEXT = /^(?:initcap|trim|btrim|ltrim|rtrim|substr|substring|left|right|lpad|rpad|replace|regexp_replace|translate|split_part|to_char|jsonb?_\w+|row_to_json|string_to_array|string_to_table|regexp_split_to_\w+|regexp_match(?:es)?|reverse|repeat|overlay|normalize|convert_from|encode|unaccent)$/;
// Functions in a FROM that only take their arguments apart.
const TAKES_APART = /^(?:unnest|generate_series|regexp_split_to_table|string_to_table|jsonb?_\w+)$/;
const CATALOG = /^(?:information_schema|pg_catalog|pg_(?:class|tables|namespace|attribute|constraint|indexes|index|views|matviews|proc|type|sequences|roles|partition_tree|inherits|policies|trigger|stat_\w+))$/i;
const OWN_NAMES = /^(?:tg_(?:op|table_name|table_schema|name|when|level|relid|nargs|argv|relname)|current_(?:user|schema|date|time|timestamp|role|catalog)|session_user|user|localtime|localtimestamp|found|sqlstate|sqlerrm|true|false|null)$/i;

const lower = (s) => s.toLowerCase();

// What a backslash and the characters behind it mean in E'...'.
function escaped(text, i) {
  const m = /^(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{4})|([0-7]{1,3}))/.exec(text.slice(i, i + 5));
  if (m) return [String.fromCharCode(m[3] ? parseInt(m[3], 8) : parseInt(m[1] ?? m[2], 16)), m[0].length];
  const c = text[i];
  return [c === 'n' ? '\n' : c === 't' ? '\t' : c === 'r' ? '\r' : c ?? '', 1];
}

// stop is asked after every token and ends the reading; end holds the place where it ended.
function tokenize(text, from, to, lineOf, stop = null) {
  const out = [];
  // The search for the end of a quote must not run through the rest of a long file again and again.
  if (to < text.length) text = text.slice(0, to);
  let i = from;
  let broken = false; // a line break stands behind the last token
  const push = (t, v, start) => {
    out.push({ t, v, at: start, line: lineOf(start) });
    broken = false;
  };
  while (i < to && out.length < MAX_TOKENS) {
    if (stop && out.length && stop(out)) break;
    const c = text[i];
    if (c === ' ' || c === '\n' || c === '\t' || c === '\r' || c === '\f') {
      if (c === '\n') broken = true;
      i++;
      continue;
    }
    if (c === '-' && text[i + 1] === '-') {
      const end = text.indexOf('\n', i);
      i = end < 0 || end > to ? to : end;
      continue;
    }
    if (c === '/' && text[i + 1] === '*') {
      let depth = 1;
      i += 2;
      while (i < to && depth) {
        if (text[i] === '*' && text[i + 1] === '/') {
          depth--;
          i += 2;
        } else if (text[i] === '/' && text[i + 1] === '*') {
          depth++;
          i += 2;
        } else i++;
      }
      continue;
    }
    if (c === "'" || ((c === 'E' || c === 'e') && text[i + 1] === "'")) {
      const start = i;
      // 'a' and 'b' in two lines are one constant.
      const last = out[out.length - 1];
      const joins = c === "'" && broken && last?.t === 'str' && !last.body;
      const escapes = c !== "'" || (joins && last.escapes === true);
      i += c === "'" ? 1 : 2;
      let v = '';
      while (i < to) {
        if (escapes && text[i] === '\\') {
          const [char, size] = escaped(text, i + 1);
          v += char;
          i += 1 + size;
        } else if (text[i] === "'") {
          if (text[i + 1] !== "'") break;
          v += "'";
          i += 2;
        } else v += text[i++];
      }
      i++;
      if (joins) last.v += v;
      else push('str', v, start);
      if (escapes) out[out.length - 1].escapes = true;
      broken = false;
      continue;
    }
    if (c === '"') {
      const start = i++;
      let v = '';
      while (i < to) {
        if (text[i] === '"') {
          if (text[i + 1] !== '"') break;
          v += '"';
          i += 2;
        } else v += text[i++];
      }
      i++;
      push('name', v, start);
      continue;
    }
    if (c === '$') {
      const tag = /^\$(?:[A-Za-z_\u0080-\uffff][\w\u0080-\uffff]*)?\$/.exec(text.slice(i, i + 80));
      if (tag) {
        const start = i;
        const end = text.indexOf(tag[0], i + tag[0].length);
        const stop = end < 0 || end > to ? to : end;
        push('str', text.slice(i + tag[0].length, stop), start);
        out[out.length - 1].body = [i + tag[0].length, stop];
        i = stop + tag[0].length;
        continue;
      }
      const place = /^\$\d+/.exec(text.slice(i, i + 12));
      if (place) {
        push('id', place[0], i);
        i += place[0].length;
        continue;
      }
    }
    if (/[A-Za-z_\u0080-\uffff]/.test(c)) {
      const start = i++;
      while (i < to && /[\w$\u0080-\uffff]/.test(text[i])) i++;
      push('id', text.slice(start, i), start);
      continue;
    }
    if (/\d/.test(c)) {
      const start = i++;
      while (i < to && /[\d_a-zA-Z]/.test(text[i])) i++;
      if (text[i] === '.' && text[i + 1] !== '.') {
        i++;
        while (i < to && /[\d_]/.test(text[i])) i++;
      }
      push('num', text.slice(start, i), start);
      continue;
    }
    const op = /^(?:!~\*|->>|#>>|\|\||:=|::|=>|<>|!=|<=|>=|!~|~\*|->|#>|\.\.|<<|>>)/.exec(text.slice(i, i + 3));
    push('op', op ? op[0] : c, i);
    i += op ? op[0].length : 1;
  }
  out.end = i;
  return out;
}

const isWord = (tok, ...words) => tok !== undefined && tok.t === 'id' && words.includes(lower(tok.v));
const isOp = (tok, v) => tok !== undefined && tok.t === 'op' && tok.v === v;
const isName = (tok) => tok !== undefined && (tok.t === 'id' || tok.t === 'name');
const opens = (tok) => tok.t === 'op' && (tok.v === '(' || tok.v === '[');
const closes = (tok) => tok.t === 'op' && (tok.v === ')' || tok.v === ']');
const isJson = (tok) => tok.t === 'op' && /^(?:->>?|#>>?)$/.test(tok.v);
const isCalculation = (tok) => tok.t === 'op' && /^(?:[-+*/%<>=]|<>|!=|<=|>=)$/.test(tok.v);

// Index of the bracket that closes the one at i.
function closing(toks, i) {
  let depth = 0;
  for (let j = i; j < toks.length; j++) {
    if (toks[j].t !== 'op') continue;
    if (toks[j].v === '(' || toks[j].v === '[') depth++;
    else if ((toks[j].v === ')' || toks[j].v === ']') && --depth === 0) return j;
  }
  return toks.length;
}

// Index of the first token that fits, or of the last one, outside of brackets and of CASE ... END. -1: none.
function outside(toks, matches, { from = 0, last = false } = {}) {
  let depth = 0;
  let cases = 0;
  let found = -1;
  for (let j = from; j < toks.length; j++) {
    const tok = toks[j];
    if (opens(tok)) depth++;
    else if (closes(tok)) depth--;
    else if (isWord(tok, 'case')) cases++;
    else if (cases && isWord(tok, 'end')) cases--;
    else if (depth <= 0 && cases === 0 && matches(tok, j)) {
      if (!last) return j;
      found = j;
    }
  }
  return found;
}

function split(toks, matches) {
  const out = [];
  let depth = 0;
  let cases = 0;
  let from = 0;
  for (let j = 0; j < toks.length; j++) {
    const tok = toks[j];
    if (tok.t === 'op' && (tok.v === '(' || tok.v === '[')) depth++;
    else if (tok.t === 'op' && (tok.v === ')' || tok.v === ']')) depth--;
    else if (isWord(tok, 'case')) cases++;
    else if (isWord(tok, 'end') && cases) cases--;
    else if (depth === 0 && cases === 0 && matches(tok)) {
      out.push(toks.slice(from, j));
      from = j + 1;
    }
  }
  out.push(toks.slice(from));
  return out;
}
const byComma = (toks) => split(toks, (t) => isOp(t, ','));

// A variable that is written: a, a.b or a[1]. null: something else stands there.
function targetAt(toks, i) {
  if (!isName(toks[i])) return null;
  const target = { path: [toks[i].v], element: false, line: toks[i].line, next: i + 1 };
  for (;;) {
    if (isOp(toks[target.next], '.') && isName(toks[target.next + 1])) {
      target.path.push(toks[target.next + 1].v);
      target.next += 2;
    } else if (isOp(toks[target.next], '[')) {
      target.element = true;
      target.next = closing(toks, target.next) + 1;
    } else return target;
  }
}

// INTO a, b stands in front of the select list, behind it or at the end. The rest is the statement without it.
function withoutInto(toks) {
  const at = outside(toks, (t, i) => isWord(t, 'into') && !isWord(toks[i - 1], 'insert', 'merge'));
  if (at < 0) return { targets: [], rest: toks };
  let i = isWord(toks[at + 1], 'strict') ? at + 2 : at + 1;
  const targets = [];
  for (;;) {
    const target = targetAt(toks, i);
    if (!target) break;
    targets.push(target);
    i = target.next;
    if (!isOp(toks[i], ',')) break;
    i++;
  }
  return { targets, rest: [...toks.slice(0, at), ...toks.slice(i)] };
}

// The SELECTs of a query, more than one in a UNION: the select list, and the words that say where the rows
// come from.
function queries(toks, depth = 0) {
  const out = [];
  let round = 0;
  let head = -1; // where the first SELECT stands
  let list = -1;
  let end = -1;
  const close = (i) => {
    if (list >= 0) out.push({ list: toks.slice(list, end < 0 ? i : end), rest: [...toks.slice(0, head), ...(end < 0 ? [] : toks.slice(end, i))] });
    list = end = -1;
  };
  for (let i = 0; i < toks.length; i++) {
    const tok = toks[i];
    if (opens(tok)) {
      if (round === 0 && list < 0 && depth < 8 && (isWord(toks[i + 1], 'select', 'with') || isOp(toks[i + 1], '(')) && !isWord(toks[0], 'with')) {
        const last = closing(toks, i);
        out.push(...queries(toks.slice(i + 1, last), depth + 1));
        i = last;
      } else round++;
    } else if (closes(tok)) round--;
    else if (round) continue;
    else if (isWord(tok, 'select')) {
      close(i);
      if (head < 0) head = i;
      list = i + 1;
      if (isWord(toks[list], 'all', 'distinct')) list++;
      if (isWord(toks[list], 'on') && isOp(toks[list + 1], '(')) list = closing(toks, list + 1) + 1;
      i = list - 1;
    } else if (list >= 0 && end < 0 && isWord(tok, 'from', 'where', 'order', 'limit', 'group', 'having', 'offset', 'window', 'for')) end = i;
    else if (isWord(tok, 'union', 'intersect', 'except')) close(i);
  }
  close(toks.length);
  return out;
}

// --- values: { k: 'text', parts } or { k: 'hole', ... }. Parts are strings, holes and { alt: [parts, ...] }.
// Of a hole, safe says why the value cannot leave its place, shape which quotes stand around it already, check
// which characters a pattern admits, and also the other values that went into the same quotes.

const constant = (s) => ({ k: 'text', parts: s === '' ? [] : [s] });
const hole = (origin, name, line, more) => ({ k: 'hole', origin, name, line, index: -1, safe: null, shape: null, check: null, signed: false, doubled: '', also: null, ...more });
const partsOf = (v) => (v.k === 'text' ? v.parts : [v]);
const placed = (v, line) => (v.k === 'hole' ? { ...v, line } : v);
const tooMany = () => hole('unknown', 'more values than are read', 0);

// The places of a text without its fixed parts, the ones that are not known to be safe first.
function openFirst(parts) {
  const places = parts.filter((p) => typeof p !== 'string');
  const sorted = [...places.filter((p) => !p.safe), ...places.filter((p) => p.safe)];
  return sorted.length > MAX_PARTS ? [...sorted.slice(0, MAX_PARTS - 1), tooMany()] : sorted;
}

function joined(values) {
  let parts = values.flatMap(partsOf);
  if (parts.length > MAX_PARTS) {
    const merged = [];
    for (const p of parts) {
      if (typeof p === 'string' && typeof merged[merged.length - 1] === 'string') merged[merged.length - 1] += p;
      else merged.push(p);
    }
    // Very long texts keep the places of their values and lose some of the fixed text between them.
    parts = merged.length > MAX_PARTS ? openFirst(merged) : merged;
  }
  return { k: 'text', parts };
}

function either(values) {
  const list = [];
  for (const v of values) {
    const parts = partsOf(v);
    if (!list.some((x) => x === parts || (x.length === parts.length && x.every((p, i) => p === parts[i])))) list.push(parts);
  }
  if (list.length === 1) return values[0].k === 'hole' ? values[0] : { k: 'text', parts: list[0] };
  // A text that grows step by step has the same beginning in all versions. It stays outside, so that fifty
  // optional conditions are fifty short alternatives and not fifty levels.
  let same = 0;
  while (list.every((x) => same < x.length && x[same] === list[0][same])) same++;
  const start = list[0].slice(0, same);
  const ends = same ? list.map((x) => x.slice(same)) : list;
  // Of more than twelve versions the last one stands for the others: their open places.
  const alt = ends.length > 12 ? [...ends.slice(0, 11), openFirst(ends.slice(11).flat())] : ends;
  return { k: 'text', parts: [...start, { alt }] };
}

function holesOf(v) {
  if (v.k === 'hole') return [v];
  const out = [];
  const seen = new Set();
  const open = [[v.parts, 0]];
  for (let left = 40_000; open.length; ) {
    const top = open[open.length - 1];
    if (top[1] >= top[0].length) {
      open.pop();
      continue;
    }
    if (--left < 0) return [...out, tooMany()];
    const p = top[0][top[1]++];
    if (typeof p === 'string' || seen.has(p)) continue;
    if (!p.alt) out.push(p);
    else {
      seen.add(p);
      for (let i = p.alt.length - 1; i >= 0; i--) open.push([p.alt[i], 0]);
    }
  }
  return out;
}

const constantText = (v) => (v.k === 'text' && v.parts.every((p) => typeof p === 'string') ? v.parts.join('') : null);

// --- facts: what a condition says about a variable. check: the characters that it can hold, or null when the
// value is one of the code's own.

const FIXED = { safe: 'is compared with a fixed list', check: null };
const endOf = (check) => check.lastDash ?? check.dash;
const weaker = (a, b) => (a === b || !b.check ? a : !a.check ? b : { safe: a.safe, check: { mask: a.check.mask | b.check.mask, words: Math.max(a.check.words, b.check.words), dash: a.check.dash || b.check.dash, lastDash: endOf(a.check) || endOf(b.check) } });
// Both facts hold: a pattern that lets minus signs through, and a test that refuses two of them side by side.
const stronger = (a, b) => (a === b || !a.check ? a : !b.check ? b : { safe: a.check.mask === T.ALL ? b.safe : a.safe, check: { mask: a.check.mask & b.check.mask, words: Math.min(a.check.words, b.check.words), dash: a.check.dash && b.check.dash, lastDash: endOf(a.check) && endOf(b.check) } });
const addFacts = (known, facts) => {
  for (const [name, fact] of facts) known.set(name, known.has(name) ? stronger(known.get(name), fact) : fact);
  return known;
};
// What is known about a text in which this mark was not found. null: nothing.
function refused(mark) {
  const check = mark === null ? null : T.without(mark);
  return check && { safe: `is refused when it holds ${JSON.stringify(mark)}`, check };
}
const HOLDS = { '=': (a, b) => a === b, '<>': (a, b) => a !== b, '!=': (a, b) => a !== b, '>': (a, b) => a > b, '<': (a, b) => a < b, '>=': (a, b) => a >= b, '<=': (a, b) => a <= b };

const CLASSES = {
  alnum: 'a-zA-Z0-9\\u0080-\\uffff', alpha: 'a-zA-Z\\u0080-\\uffff', digit: '0-9', lower: 'a-z\\u0080-\\uffff', upper: 'A-Z\\u0080-\\uffff',
  word: 'a-zA-Z0-9_\\u0080-\\uffff', xdigit: '0-9a-fA-F', space: '\\s', blank: ' \\t',
};
// A pattern of PostgreSQL as one of JavaScript. null: it has something that means nothing or something else there.
function patternText(re) {
  if (re.length > 400 || /\(\?[a-z]*\)|^\*{3}|\\[mMyYAZ]|\[[.=]/.test(re)) return null;
  let known = true;
  const text = re.replace(/\[:(\w+):\]/g, (m, name) => {
    if (!Object.hasOwn(CLASSES, name)) known = false;
    return CLASSES[name];
  });
  return known ? text : null;
}

// What a pattern says about the whole value when it matches, or when it does not.
function checkedBy(re, flags, matches) {
  const text = patternText(re);
  if (text === null) return null;
  const { match, none } = T.describePattern(text, flags);
  if (matches) return match;
  return none === null || (none.mask === T.ALL && none.dash) ? null : { ...none, words: T.wordsIn(none.mask), lastDash: true };
}

// What is known about one part of a text that is cut at a mark.
function withoutMark(check, mark) {
  const mask = /^[\0-\x7f]$/.test(mark) ? check.mask & ~T.charsOf(mark) : check.mask;
  return { mask, words: T.wordsIn(mask), dash: check.dash && mark !== '--' && T.has(mask, '-'), lastDash: endOf(check) };
}

class Body {
  constructor(fn, enums, known) {
    this.fn = fn;
    this.enums = enums;
    this.known = known; // names of the functions that the package defines
    this.sinks = [];
    this.calls = [];
    this.steps = 0;
    this.ran = new Set(); // the words EXECUTE that were read
    this.frames = []; // loops and named blocks around the statement
    this.journals = []; // what the blocks around it have written, for their exception handlers
    this.hidden = []; // outer variables whose names an inner block uses again
    this.begin();
  }

  // The state at the start of the function.
  begin() {
    this.vars = new Map();
    this.types = new Map();
    this.facts = new Map();
    this.scope = null;
    let given = 0;
    this.fn.params.forEach((p, n) => {
      const out = p.mode === 'out';
      const index = out && !this.fn.procedure ? -1 : given++; // a call passes no value for OUT
      const value = out ? constant('') : hole('param', p.name || `$${n + 1}`, this.fn.line, { index, ...this.typed(p.type, 'is declared as') });
      if (p.name) {
        this.types.set(lower(p.name), p.type);
        this.vars.set(lower(p.name), value);
      }
      this.vars.set(`$${n + 1}`, value);
    });
    for (const name of ['new', 'old']) if (!this.vars.has(name)) this.vars.set(name, hole('stored', name, this.fn.line, { row: true }));
  }

  // What a type says about its values, or null.
  typed(type, words) {
    const base = lower(String(type).slice(0, 200)).replace(/\([^()]*\)/g, '').replace(/(?:\s*\[\d*\])+$/, '').replace(/^(?:pg_catalog|public)\./, '').trim();
    const first = base.split(/\s+/)[0];
    return SAFE_TYPE.test(first) || this.enums.has(base) ? { safe: `${words} ${type}`, signed: SIGNED_TYPE.test(first) } : null;
  }

  write(name, value) {
    this.vars.set(name, value);
    this.remember(name, value);
  }

  // Keeps what was written for the exception handlers around it.
  remember(name, value) {
    const journal = this.journals[this.journals.length - 1];
    if (!journal) return;
    const list = journal.get(name);
    if (!list) journal.set(name, new Set([value]));
    else if (list.size < 40) list.add(value);
    else journal.set(name, new Set([either([...list, value])]));
  }

  assign(name, value, line) {
    const type = this.types.get(name);
    const limits = type ? this.typed(type, 'is declared as') : null;
    this.facts.delete(name);
    this.write(name, limits ? this.made(value, limits, line) : value);
  }

  assignTo(target, value) {
    const name = lower(target.path[0]);
    if (target.path.length === 1 && !target.element) return this.assign(name, value, target.line);
    const field = lower(target.path[1] ?? '');
    // f.p and label.p are the variable p.
    if (field && !this.vars.has(name) && this.vars.has(field)) return this.assign(field, value, target.line);
    // An element of a list or a field of a row: the old value stays beside the new one.
    const old = this.vars.get(name) ?? constant('');
    const next = { ...either([old, value]) };
    if (field && !target.element && (old.fields?.size ?? 0) < 100) {
      next.base = old.base ?? old;
      next.fields = new Map(old.fields).set(field, value);
    } else next.base = next.fields = undefined;
    this.facts.delete(name);
    this.write(name, next);
  }

  // --- state

  snapshot() {
    this.steps += this.vars.size >> 5;
    return { vars: new Map(this.vars), facts: new Map(this.facts) };
  }

  merged(states) {
    const vars = new Map(states[0].vars);
    for (const name of new Set(states.flatMap((e) => [...e.vars.keys()]))) {
      const values = [...new Set(states.map((e) => e.vars.get(name)).filter(Boolean))];
      vars.set(name, values.length === 1 ? values[0] : either(values));
    }
    const facts = new Map();
    for (const name of states[0].facts.keys()) if (states.every((e) => e.facts.has(name))) facts.set(name, states.map((e) => e.facts.get(name)).reduce(weaker));
    return { vars, facts };
  }

  // Goes on with what several ways leave behind. true: no way leads here.
  join(states) {
    if (!states.length) return true;
    const { vars, facts } = states.length === 1 ? states[0] : this.merged(states);
    this.vars = new Map(vars);
    this.facts = new Map(facts);
    return false;
  }

  // Runs several branches from the same state and joins what they leave behind.
  branches(runs) {
    const start = this.snapshot();
    const ends = [];
    for (const run of runs) {
      this.vars = new Map(start.vars);
      this.facts = new Map(start.facts);
      if (!run()) ends.push(this.snapshot());
    }
    if (!this.join(ends)) return false;
    this.vars = start.vars;
    this.facts = start.facts;
    return true;
  }

  // --- expressions

  value(toks, depth = 0) {
    if (++this.steps > MAX_STEPS || depth > 24) return hole('unknown', null, toks[0]?.line ?? this.fn.line);
    const pieces = split(toks, (t) => isOp(t, '||'));
    if (pieces.length > 1) return joined(pieces.map((p) => this.value(p, depth + 1)));
    if (!toks.length) return constant('');
    const line = toks[0].line;
    // A cast at the end decides the type of the whole operand; behind data ->> 'key' it belongs to the key.
    const cast = outside(toks, (t, i) => i > 0 && isOp(t, '::'), { last: true });
    if (cast > 0) {
      const operand = toks.slice(0, cast);
      const type = outside(operand, isJson) < 0 ? this.typed(typeName(toks.slice(cast + 1, cast + 40)), 'is cast to') : null;
      const inner = this.value(operand, depth + 1);
      return type ? this.made(inner, type, line) : inner;
    }
    if (isOp(toks[0], '(') && closing(toks, 0) === toks.length - 1) {
      const inside = toks.slice(1, -1);
      return isWord(inside[0], 'select', 'with') ? this.selected(inside, depth + 1) : this.value(inside, depth + 1);
    }
    if (isWord(toks[0], 'case')) return this.caseValue(toks, depth + 1);
    if (toks.length === 1 && (toks[0].t === 'str' || toks[0].t === 'num')) return constant(toks[0].v);
    if (toks.length === 2 && isName(toks[0]) && toks[1].t === 'str') return constant(toks[1].v); // date '2026-01-01'
    if (isWord(toks[0], 'array') && isOp(toks[1], '[')) return either(byComma(toks.slice(2, closing(toks, 1))).map((t) => this.value(t, depth + 1)));
    if (isWord(toks[0], 'array') && isOp(toks[1], '(')) return this.selected(toks.slice(2, closing(toks, 1)), depth + 1);
    if (isName(toks[0])) {
      let i = 1;
      const path = [toks[0].v];
      while (isOp(toks[i], '.') && isName(toks[i + 1])) {
        path.push(toks[i + 1].v);
        i += 2;
      }
      if (isOp(toks[i], '(')) {
        const end = closing(toks, i);
        let rest = end + 1;
        while (isWord(toks[rest], 'filter', 'over', 'within', 'group')) rest = isOp(toks[rest + 1], '(') ? closing(toks, rest + 1) + 1 : rest + 1;
        if (outside(toks, isCalculation, { from: rest }) < 0) return this.call(lower(path[path.length - 1]), byComma(toks.slice(i + 1, end)).filter((a) => a.length), line, depth + 1);
      } else if (i === toks.length || isOp(toks[i], '[') || outside(toks, isJson) > 0) return this.variable(path, line);
    }
    // Arithmetic, comparisons and what else there is: only a value that could be text is of interest.
    if (outside(toks, isCalculation) >= 0) return constant('0');
    const named = toks.filter((t) => isName(t) && this.vars.has(lower(t.v))).slice(0, 20).map((t) => this.variable([t.v], line));
    const open = named.filter((v) => holesOf(v).some((h) => !h.safe));
    return open.length > 1 ? joined(open) : open[0] ?? named[0] ?? hole('unknown', toks.slice(0, 20).map((t) => t.v).join(' ').slice(0, 60), line);
  }

  // The right side of an assignment. It can have the words of a query: q := name FROM t WHERE id = 1.
  expression(toks) {
    if (outside(toks, (t, i) => isWord(t, 'from') && !isWord(toks[i - 1], 'distinct')) <= 0) return this.value(toks);
    return this.selected([{ t: 'id', v: 'select', at: toks[0].at, line: toks[0].line }, ...toks], 1);
  }

  // The value after a cast, a check or a quoting function. A value that is limited already stays as it is. New
  // quotes take the place of earlier ones; the other values that stand in them go along.
  made(v, mark, line) {
    const inner = holesOf(v);
    if (!inner.length) return v;
    const loose = inner.filter((h) => !h.safe || h.shape || h.check);
    if (!loose.length) return { ...inner[0], line };
    const main = loose.find((h) => !h.safe) ?? loose[0];
    return {
      ...main, line, safe: mark.safe, shape: mark.shape ?? null, check: mark.check ?? null, signed: mark.signed === true, doubled: '',
      also: loose.length > 1 ? loose.filter((h) => h !== main).slice(0, 20) : null, fields: undefined, base: undefined,
    };
  }

  // The text after a function that cuts or changes it: quotes that were written around it do not count any more.
  // after: what the change makes of the characters that are known.
  changed(v, line, more = null, after = null) {
    const all = holesOf(v);
    if (!all.length) return v;
    const holes = all.flatMap((h) => (h.shape ? [h, ...(h.also ?? [])] : [h])).map((h) => ({
      ...h, line, ...(h.shape || h.doubled ? { safe: null, shape: null, doubled: '', also: null } : null),
      ...(!h.safe || h.shape ? more : after && h.check ? { check: after(h.check) } : null), ...(more?.doubled && !h.shape ? { doubled: h.doubled + more.doubled } : null),
    }));
    const open = holes.filter((h) => !h.safe || h.check);
    const seen = new Set();
    const list = (open.length ? open : holes.slice(0, 1)).filter((h) => !seen.has(`${h.index}:${h.name}`) && seen.add(`${h.index}:${h.name}`)).slice(0, 40);
    return list.length === 1 ? list[0] : joined(list);
  }

  variable(path, line) {
    let name = lower(path[0]);
    let value = this.vars.get(name);
    if (value === undefined && path.length > 1 && name === lower(this.fn.name)) {
      name = lower(path[1]);
      value = this.vars.get(name);
      path = path.slice(1);
    }
    if (value !== undefined) {
      const fact = this.facts.get(name);
      if (path.length > 1) {
        const field = value.fields?.get(lower(path[1]));
        value = field ?? value.base ?? value;
        if (value.k === 'hole' && (value.row || !field)) value = { ...value, name: path.join('.') };
      }
      // Cleaned first and checked then: both hold.
      return fact ? this.made(value, value.k === 'hole' && value.safe && value.check ? stronger(value, fact) : fact, line) : placed(value, line);
    }
    if (path.length === 1 && OWN_NAMES.test(name)) return constant('x');
    if (this.scope) return this.scope.k === 'hole' ? { ...this.scope, name: path.join('.'), line } : this.scope;
    return hole('unknown', path.join('.'), line);
  }

  call(name, args, line, depth) {
    if (name === 'format') return this.format(args, line, depth);
    args = args.map((a) => (isWord(a[0], 'distinct', 'all', 'variadic') ? a.slice(1) : a));
    if (QUOTING.has(name)) return args.length ? this.made(this.value(args[0], depth), QUOTING.get(name), line) : constant('');
    if (name === 'cast' && args.length === 1) {
      const parts = split(args[0], (t) => isWord(t, 'as'));
      const inner = this.value(parts[0], depth);
      const type = this.typed(typeName(parts[1] ?? []), 'is cast to');
      return type ? this.made(inner, type, line) : inner;
    }
    if (NUMBER_CALL.test(name)) return constant('0');
    if (name === 'current_setting') return hole('session', `current_setting(${args[0]?.[0]?.v ?? ''})`, line);
    if (OWN_NAMES.test(name) || /^(?:now|clock_timestamp|statement_timestamp|current_database|current_schemas|version|to_reg\w+)$/.test(name)) return constant('x');
    if (/^(?:pg_get_\w+|col_description|obj_description)$/.test(name)) return hole('catalog', `${name}()`, line);
    // string_agg(x, ', ' ORDER BY y)
    const values = args.map((a) => this.value(a.slice(0, outside([...a, { t: 'id', v: 'order' }], (t) => isWord(t, 'order'))), depth));
    const fixed = values.map(constantText);
    switch (name) {
      case 'concat': return joined(values);
      case 'concat_ws': return joined(values.length > 2 && fixed[0] === null ? values.slice(1).flatMap((v) => [v, values[0]]) : values.slice(1));
      case 'coalesce':
      case 'greatest':
      case 'least':
      case 'array_append':
      case 'array_prepend':
      case 'array_cat': return either(values.length ? values : [constant('')]);
      case 'nullif':
      case 'array_remove':
      case 'unnest':
      case 'lower':
      case 'upper':
      case 'max':
      case 'min':
      case 'any_value':
      case 'array_agg': return placed(values[0] ?? constant(''), line);
      // string_agg(quote_ident(x), ', ') keeps the quoting of its parts.
      case 'string_agg':
      case 'array_to_string': return fixed.slice(1).includes(null) ? joined([...values, values[0]]) : values[0] ?? constant('');
      case 'trim':
      case 'btrim':
      case 'ltrim':
      case 'rtrim':
        if (args.length === 1 && outside(args[0], (t) => isWord(t, 'from')) < 0) return placed(values[0], line);
        break;
      case 'encode':
        if (fixed[1] === 'hex' || fixed[1] === 'base64') return constant('0');
      // falls through
      case 'convert_from': {
        // The bytes become text again, with every quote that is in them.
        const inner = holesOf(joined(values));
        return inner.length ? this.changed(joined(inner.map((h) => ({ ...h, safe: null, shape: null, check: null }))), line) : constant('x');
      }
      case 'replace':
        if (values.length === 3 && fixed[1] !== null && fixed[2] !== null) return this.replaced(values[0], fixed[1], fixed[2], line);
        break;
      case 'regexp_replace': {
        const pattern = fixed[1] === null || !fixed[3]?.includes('g') ? null : patternText(fixed[1]);
        if (pattern !== null && fixed[2] !== null) return this.cleaned(values[0], pattern, fixed[3], fixed[2], line);
        break;
      }
      case 'split_part':
      case 'string_to_array':
      case 'string_to_table':
        if (fixed[1]) return this.changed(values[0], line, null, (check) => withoutMark(check, fixed[1]));
        break;
      default:
    }
    const all = joined(values);
    const open = holesOf(all).filter((h) => !h.safe || h.shape || h.check);
    if (CHANGES_TEXT.test(name)) return open.length || !values.length ? this.changed(all, line) : placed(holesOf(all)[0] ?? values[0], line);
    // A function that was not read can do anything with what it gets.
    const loose = open.filter((h) => !h.safe).slice(0, 20).map((h) => ({ ...h, line, through: name }));
    return loose.length === 0 ? hole('unknown', `${name}()`, line) : loose.length === 1 ? loose[0] : joined(loose);
  }

  replaced(v, from, to, line) {
    const quote = from === "'" || from === '"' ? from : null;
    if (quote && to === quote + quote) return this.changed(v, line, { doubled: quote });
    // 'a.b' -> "a"."b" is a usual way to quote a name with its schema.
    if (from === '.' && to === '"."' && holesOf(v).every((h) => h.shape !== 'literal')) return placed(v, line);
    if (from && holesOf(v).every((h) => h.safe && !h.shape)) return this.cleaned(v, T.escaped(from), 'g', to, line);
    return /['"\\]/.test(from + to) ? this.changed(v, line) : placed(v, line);
  }

  // The text in which a constant stands at every place that a pattern finds. A class of characters is gone then.
  cleaned(v, pattern, flags, to, line) {
    const removed = T.removedByReplace(pattern, flags);
    const after = (check) => {
      const mask = (check.mask & ~(removed ?? 0n)) | T.charsOf(to);
      // \& writes what was found.
      const left = to.includes('\\') ? null : T.signsLeft(pattern, flags, to, mask);
      const dash = !left?.apart && !left?.one && (check.dash || !to || to.includes('-'));
      return { mask, words: T.wordsIn(mask), dash: dash && T.has(mask, '-'), lastDash: T.has(mask, '-') };
    };
    return this.changed(v, line, removed === null ? null : { safe: 'has the dangerous characters removed', check: after({ mask: T.ALL, dash: true }) }, after);
  }

  // format('... %I ... %L ... %s', a, b, c)
  format(args, line, depth) {
    if (!args.length) return constant('');
    const spread = args.length > 1 && isWord(args[args.length - 1][0], 'variadic') ? args.length - 2 : Infinity; // this list stands for all arguments behind it
    const values = args.slice(1).map((a) => ({ value: this.value(isWord(a[0], 'variadic') ? a.slice(1) : a, depth), line: a[0]?.line ?? line }));
    const done = new Map();
    // at: how many arguments were read. Versions of a template can differ in that, so it is a list of numbers.
    const read = (parts, at, round) => {
      const out = [];
      for (const p of parts) {
        if (typeof p !== 'string') {
          if (!p.alt) {
            out.push(p);
            continue;
          }
          const ends = done.get(p) ?? done.set(p, new Map()).get(p);
          let end = ends.get(at.join());
          if (!end) {
            const versions = round > 200 ? [{ parts: [tooMany()], at }] : p.alt.map((a) => read(a, at, round + 1));
            const next = [...new Set(versions.flatMap((v) => v.at))].sort((a, b) => a - b);
            end = { part: { alt: versions.map((v) => v.parts) }, at: next.length > 8 ? values.slice(0, 40).map((_, i) => i) : next };
            ends.set(at.join(), end);
          }
          out.push(end.part);
          at = end.at;
          continue;
        }
        let from = 0;
        for (const m of p.matchAll(/%(?:(\d+)\$)?(-?(?:\d+|\*(?:\d+\$)?)?)([sIL%])/g)) {
          out.push(p.slice(from, m.index));
          from = m.index + m[0].length;
          if (m[3] === '%') {
            out.push('%');
            continue;
          }
          if (/^-?\*$/.test(m[2])) at = at.map((n) => n + 1); // the width is an argument as well
          const places = m[1] ? [Number(m[1]) - 1] : at;
          at = places.map((n) => n + 1);
          const found = places.map((n) => values[Math.min(n, spread)]).filter(Boolean).map((arg) => {
            if (m[3] === 's') return arg.value;
            return holesOf(arg.value).length ? this.made(arg.value, QUOTING.get(`%${m[3]}`), arg.line) : constant('x');
          });
          if (found.length) out.push(...partsOf(found.length === 1 ? found[0] : either(found)));
        }
        out.push(p.slice(from));
      }
      return { parts: out.filter((p) => p !== ''), at };
    };
    return { k: 'text', parts: read(partsOf(this.value(args[0], depth)), [0], 0).parts };
  }

  caseValue(toks, depth) {
    const values = [];
    let from = -1;
    let round = 0; // open brackets
    let inner = 0; // CASE inside of this one
    for (let i = 1; i < toks.length; i++) {
      const tok = toks[i];
      if (opens(tok)) round++;
      else if (closes(tok)) round--;
      else if (round) continue;
      else if (isWord(tok, 'case')) inner++;
      else if (inner) {
        if (isWord(tok, 'end')) inner--;
      } else if (isWord(tok, 'then')) from = i + 1;
      else if (isWord(tok, 'when', 'else', 'end')) {
        if (from >= 0) values.push(this.value(toks.slice(from, i), depth));
        from = isWord(tok, 'else') ? i + 1 : -1;
        if (isWord(tok, 'end')) break;
      }
    }
    return values.length ? either(values) : constant('');
  }

  // --- queries. Names in them are columns; when the rows are made of an argument, so are they.

  // The columns of every SELECT of a query: { value, name, star }.
  columns(toks, depth = 1) {
    const outer = this.scope;
    return queries(toks).map(({ list, rest }) => {
      // A query inside of a query sees the columns of both.
      const own = rest.length ? this.rowsOf(rest) : null;
      this.scope = own && !(outer?.origin === 'param' && own.origin !== 'param') ? own : outer;
      const row = byComma(list).filter((item) => item.length).map((item) => this.column(item, depth));
      this.scope = outer;
      return row;
    });
  }

  column(item, depth) {
    const last = item[item.length - 1];
    if (isOp(last, '*') && (item.length === 1 || isOp(item[item.length - 2], '.'))) return { star: true, name: null, value: this.scope ?? hole('stored', null, last.line, { row: true }) };
    const as = outside(item, (t) => isWord(t, 'as'));
    let words = as > 0 ? item.slice(0, as) : item;
    let name = as > 0 ? item[as + 1] : null;
    const before = item[item.length - 2];
    if (as < 0 && before && isName(last) && !isWord(last, 'end', 'null', 'true', 'false') && (before.t === 'str' || before.t === 'num' || closes(before) || (isName(before) && !isWord(before, 'collate', 'zone', 'is', 'not', 'and', 'or', 'like', 'ilike', 'in', 'from', 'to')))) {
      name = last;
      words = item.slice(0, -1);
    }
    if (!name) {
      const plain = words.slice(0, Math.max(1, outside([...words, { t: 'op', v: '::' }], (t) => isOp(t, '::'))));
      const target = targetAt(plain, 0);
      if (target && (target.next === plain.length || isOp(plain[target.next], '('))) name = { v: target.path[target.path.length - 1] };
    }
    return { star: false, name: name ? lower(name.v) : null, value: this.value(words, depth) };
  }

  // The columns with the versions of a UNION side by side. null: the number of columns is not known.
  sideBySide(toks, depth) {
    const all = this.columns(toks, depth);
    if (!all.length || all.some((row) => row.length !== all[0].length || row.some((c) => c.star))) return null;
    return all[0].map((c, i) => (all.length === 1 ? c : { ...c, value: either(all.map((row) => row[i].value)) }));
  }

  // The value of a sub-select that gives one column.
  selected(toks, depth) {
    const all = this.columns(toks, depth).flat().map((c) => c.value);
    return all.length ? either(all) : this.rowsOf(toks);
  }

  // A row of a query: any column can be in it, and those with a name are known by it.
  rowOf(toks, name, line) {
    const all = this.columns(toks);
    const flat = all.flat();
    if (!flat.length) return { ...this.rowsOf(toks), name, line };
    const star = flat.find((c) => c.star);
    const value = either(flat.map((c) => c.value));
    if (flat.length === 1) return value.k === 'hole' && value.row ? { ...value, name, line } : value;
    const fields = new Map((all.length === 1 ? flat : []).filter((c) => c.name && !c.star).map((c) => [c.name, c.value]));
    return { ...value, fields, base: star?.value };
  }

  // Where the rows come from. An argument that only chooses the rows, in WHERE and the like, says nothing about
  // the text in them.
  rowsOf(toks) {
    const line = toks[0]?.line ?? this.fn.line;
    const outer = [];
    let quiet = false;
    let kept = false; // quiet in front of a WHEN
    let list = false; // behind FROM: a comma brings the next table
    let table = false;
    let tables = 0;
    let catalogs = 0;
    let made = 0; // functions that take their arguments apart
    const names = new Set(); // WITH name AS (...)
    for (let i = 0; i < toks.length; i++) {
      const tok = toks[i];
      if (opens(tok)) {
        outer.push({ quiet, list });
        list = table = false;
      } else if (closes(tok)) ({ quiet, list } = outer.pop() ?? { quiet: false, list: false });
      else if (isWord(tok, 'where', 'having', 'order', 'group', 'limit', 'offset', 'on', 'using')) {
        quiet = true;
        list = list && isWord(tok, 'on', 'using');
      } else if (isWord(tok, 'when')) {
        kept = quiet;
        quiet = true;
      } else if (isWord(tok, 'then')) quiet = kept;
      else if (isWord(tok, 'select', 'union', 'intersect', 'except', 'from', 'join')) {
        quiet = outer[outer.length - 1]?.quiet ?? false;
        list = table = isWord(tok, 'from', 'join');
      } else if (isOp(tok, ',')) {
        table = list;
        if (list) quiet = outer[outer.length - 1]?.quiet ?? false;
      } else if (isName(tok) && !(isOp(toks[i - 1], '.') && lower(toks[i - 2]?.v ?? '') !== lower(this.fn.name))) {
        const name = lower(tok.v);
        const target = targetAt(toks, i);
        const called = isOp(toks[target.next], '(');
        if (isWord(toks[i + 1], 'as') && isOp(toks[i + 2], '(') && !table) names.add(name);
        if (table && !isWord(tok, 'lateral', 'only')) {
          table = false;
          if (called ? TAKES_APART.test(lower(target.path[target.path.length - 1])) : names.has(name)) made++;
          else {
            tables++;
            if (CATALOG.test(name)) catalogs++;
          }
        }
        if (quiet || called || isWord(toks[i - 1], 'as')) continue;
        const open = this.vars.get(name) && !this.facts.has(name) ? this.openArgument(this.vars.get(name)) : null;
        if (open) return hole('param', open.name, line, { index: open.index, row: true });
      }
    }
    if (made && !tables) return constant('x');
    return hole(tables && tables === catalogs ? 'catalog' : 'stored', null, line, { row: true });
  }

  // The first argument of the function that is part of a value and was not checked.
  openArgument(value) {
    this.asked ??= new WeakMap();
    if (!this.asked.has(value)) this.asked.set(value, holesOf(value).find((h) => h.origin === 'param' && !h.safe) ?? null);
    return this.asked.get(value);
  }

  // --- conditions. factsOf(cond, true) are the names that are known to be harmless when cond holds.

  factsOf(toks, holds, depth = 0) {
    const none = new Map();
    if (depth > 40) return none;
    let from = 0;
    let to = toks.length;
    for (let round = 0; ; from++) {
      if (isWord(toks[from], 'not')) holds = !holds;
      else if (isOp(toks[from], '(') && ++round < 40 && closing(toks, from) === to - 1) to--;
      else break;
    }
    if (from) toks = toks.slice(from, to);
    const sidesOf = split(toks, (t) => isWord(t, 'or'));
    const parts = sidesOf.length > 1 ? sidesOf : split(toks, (t) => isWord(t, 'and'));
    if (parts.length > 1) {
      // Each side of an AND that holds, or of an OR that does not, gives its facts. Otherwise only what all sides give.
      const sides = parts.map((x) => this.factsOf(x, holds, depth + 1));
      if ((sidesOf.length > 1) !== holds) return sides.reduce(addFacts, none);
      return new Map([...sides[0]].filter(([name]) => sides.every((m) => m.has(name))).map(([name]) => [name, sides.map((m) => m.get(name)).reduce(weaker)]));
    }
    const at = outside(toks, (t, i) => i > 0 && (isWord(t, 'in', 'not', 'is', 'like', 'ilike') || (t.t === 'op' && /^(?:[<>]=?|=|<>|!=|!?~\*?)$/.test(t.v))));
    if (at < 0) {
      if (isWord(toks[0], 'exists') && holds && toks.some((t) => isName(t) && CATALOG.test(t.v))) {
        toks.forEach((t, i) => {
          if (isOp(t, '=')) for (const side of [toks[i - 1], toks[i + 1]]) if (isName(side) && this.vars.get(lower(side.v))?.origin === 'param') none.set(lower(side.v), { safe: 'was found in the system catalog', check: null });
        });
      }
      return none;
    }
    const found = searchedIn(toks.slice(0, at));
    const name = found ? found.name : nameUnder(toks.slice(0, at));
    if (!name) return none;
    const only = (fact) => new Map([[name, fact]]);
    let op = lower(toks[at].v);
    let right = toks.slice(at + 1);
    let same = holds;
    if (found) {
      // The place of a mark is 0 when it is not there.
      const fact = refused(constantText(this.value(found.mark, 1)));
      const n = right.length === 1 && right[0].t === 'num' ? Number(right[0].v) : NaN;
      return fact && Object.hasOwn(HOLDS, op) && HOLDS[op](0, n) === holds && [1, 2, 1e9].every((i) => HOLDS[op](i, n) !== holds) ? only(fact) : none;
    }
    if (op === 'not') {
      op = lower(right[0]?.v ?? '');
      right = right.slice(1);
      same = !holds;
    }
    if (op === 'is') {
      const no = isWord(right[0], 'not');
      return isWord(right[no ? 1 : 0], 'null') && same !== no ? only({ safe: 'is NULL here', check: null }) : none;
    }
    if (op === '<>' || op === '!=') same = !holds;
    if (op === 'in' || op === '=' || op === '<>' || op === '!=') {
      if (!same) return none;
      const list = isWord(right[0], 'any', 'all', 'some') ? right.slice(1) : right;
      const words = list.filter((t) => t.t === 'str' || t.t === 'num' || isName(t));
      if (words.length && words.every((t) => t.t !== 'id' || /^(?:array|text|varchar|any|all)$/i.test(t.v))) return only(FIXED);
      if (isWord(right[0], 'any') || op === 'in') {
        const v = this.value(list, 1);
        if (constantText(v) !== null || (v.k === 'text' && !holesOf(v).length)) return only(FIXED);
      }
      return none;
    }
    if (op === 'like' || op === 'ilike') {
      const fact = same ? null : refused(/^%([^%_\\]+)%$/.exec(constantText(this.value(right, 1)) ?? '')?.[1] ?? null);
      return fact ? only(fact) : none;
    }
    if (!/^!?~\*?$/.test(op)) return none;
    if (op.startsWith('!')) same = !holds;
    const pattern = constantText(this.value(right, 1));
    const check = pattern === null ? null : checkedBy(pattern, op.endsWith('*') ? 'i' : '', same);
    return check ? only({ safe: 'is checked with a pattern', check }) : none;
  }

  learn(facts) {
    addFacts(this.facts, facts);
  }

  // --- statements. Every run returns true when the code after it is not reached.

  block(list) {
    for (const s of list) if (this.statement(s)) return true;
    return false;
  }

  statement(s) {
    if (++this.steps > MAX_STEPS) return true;
    switch (s.k) {
      case 'block': return this.scoped(s);
      case 'if': {
        const denied = new Map(); // what is known when none of the conditions before held
        const runs = s.arms.map(({ cond, body }) => {
          this.record(cond);
          this.steps += denied.size >> 4;
          const facts = addFacts(new Map(denied), this.factsOf(cond, true));
          addFacts(denied, this.factsOf(cond, false));
          return () => {
            this.learn(facts);
            return this.block(body);
          };
        });
        return this.branches([...runs, () => {
          this.learn(denied);
          return s.other ? this.block(s.other) : false;
        }]);
      }
      case 'case': {
        this.record(s.operand);
        const name = nameUnder(s.operand);
        const runs = s.arms.map(({ cond, body }) => {
          this.record(cond);
          const facts = !s.operand.length ? this.factsOf(cond, true) : name && cond.every((t) => t.t === 'str' || t.t === 'num' || isOp(t, ',')) ? new Map([[name, FIXED]]) : new Map();
          return () => {
            this.learn(facts);
            return this.block(body);
          };
        });
        return this.branches([...runs, () => (s.other ? this.block(s.other) : true)]);
      }
      case 'loop': {
        this.record(s.head);
        this.loopHead(s.head);
        const frame = { label: s.label, loop: true, states: [], hidden: this.hidden.length };
        this.frames.push(frame);
        for (let i = 0; i < 2; i++) {
          this.branches([() => this.block(s.body), () => false]);
          // EXIT and CONTINUE lead here as well.
          this.join([this.snapshot(), ...frame.states]);
          frame.states = [];
        }
        this.frames.pop();
        return false;
      }
      default: return this.simple(s.toks);
    }
  }

  // DECLARE ... BEGIN ... EXCEPTION ... END
  scoped(s) {
    const names = new Set(s.declare.map((d) => lower(d.name)));
    const before = { vars: this.vars, types: this.types, facts: this.facts };
    const outer = [...names].map((name) => ({ name, value: before.vars.get(name), type: before.types.get(name), fact: before.facts.get(name) }));
    const journal = this.journals.length || s.handlers.length ? new Map() : null;
    if (journal) this.journals.push(journal);
    this.hidden.push(outer);
    for (const d of s.declare) this.declare(d);
    const frame = { label: s.label, loop: false, states: [], hidden: this.hidden.length };
    this.frames.push(frame);
    let ends = s.handlers.length ? this.guarded(s, journal) : this.block(s.body);
    this.frames.pop();
    if (frame.states.length) ends = this.join([...(ends ? [] : [this.snapshot()]), ...frame.states]);
    // Here the names of this block end, and an outer variable with the same name comes back.
    this.hidden.pop();
    restore(this, outer);
    if (journal) {
      this.journals.pop();
      for (const [name, values] of journal) if (!names.has(name)) for (const value of values) this.remember(name, value);
    }
    return ends;
  }

  // An error can come after every statement of the block. The handler, and the code behind it, can find each
  // value that a variable had on the way, and a check in the block says nothing there.
  guarded(s, journal) {
    const start = this.snapshot();
    journal.clear();
    const ends = [];
    if (!this.block(s.body)) ends.push(this.snapshot());
    const vars = new Map(start.vars);
    for (const [name, values] of journal) vars.set(name, either([start.vars.get(name) ?? constant(''), ...values]));
    const facts = [...start.facts].filter(([name]) => !journal.has(name));
    for (const h of s.handlers) {
      this.vars = new Map(vars);
      this.facts = new Map(facts);
      if (!this.block(h)) ends.push(this.snapshot());
    }
    return this.join(ends);
  }

  declare(d) {
    const name = lower(d.name);
    this.types.set(name, d.type);
    if (d.query) {
      this.record(d.query);
      this.assign(name, this.rowOf(d.query, d.name, d.line), d.line);
      return;
    }
    if (d.init) this.record(d.init);
    this.assign(name, d.init ? this.expression(d.init) : constant(''), d.line);
  }

  // EXIT and CONTINUE go on at the end or at the head of the loop with the values of this point.
  leave(label) {
    for (let i = this.frames.length - 1; i >= 0; i--) {
      const frame = this.frames[i];
      if (label ? frame.label !== label : !frame.loop) continue;
      const state = this.snapshot();
      for (let n = this.hidden.length - 1; n >= frame.hidden; n--) restore(state, this.hidden[n]);
      frame.states = frame.states.length < 40 ? [...frame.states, state] : [this.merged(frame.states), state];
      return;
    }
  }

  loopHead(toks) {
    if (isWord(toks[0], 'for')) {
      const at = outside(toks, (t) => isWord(t, 'in'));
      const targets = byComma(toks.slice(1, Math.max(at, 1))).map((t) => targetAt(t, 0)).filter(Boolean);
      let rest = toks.slice(at + 1);
      if (isWord(rest[0], 'execute')) {
        this.run(rest.slice(1), rest[0]);
        for (const t of targets) this.assignTo(t, hole('stored', t.path.join('.'), t.line, { row: true }));
        return;
      }
      if (outside(rest, (t) => isOp(t, '..')) >= 0) {
        for (const t of targets) this.assignTo(t, constant('0'));
        return;
      }
      if (isOp(rest[0], '(') && closing(rest, 0) === rest.length - 1) rest = rest.slice(1, -1);
      // FOR r IN cursor(arguments)
      const cursor = isName(rest[0]) && (rest.length === 1 || isOp(rest[1], '(')) ? this.vars.get(lower(rest[0].v)) : undefined;
      if (cursor) for (const t of targets) this.assignTo(t, cursor.k === 'hole' && cursor.row ? { ...cursor, name: t.path.join('.') } : cursor);
      else this.fill(targets, rest);
    } else if (isWord(toks[0], 'foreach')) {
      const at = outside(toks, (t) => isWord(t, 'array'));
      const target = targetAt(toks, 1);
      if (at > 0 && target) this.assignTo(target, this.value(toks.slice(at + 1)));
    }
  }

  // Puts the columns of a query into variables: one for each column, or all into one row.
  fill(targets, query, named = true) {
    if (!targets.length) return;
    const columns = targets.length === 1 && named ? null : this.sideBySide(query);
    const label = (t, value) => (named && value.k === 'hole' && value.row ? { ...value, name: t.path.join('.') } : value);
    if (columns && columns.length === targets.length) targets.forEach((t, i) => this.assignTo(t, label(t, columns[i].value)));
    else if (targets.length === 1) this.assignTo(targets[0], this.rowOf(query, targets[0].path.join('.'), targets[0].line));
    else for (const t of targets) this.assignTo(t, { ...this.rowsOf(query), name: t.path.join('.'), line: t.line });
  }

  // EXECUTE text [INTO target] [USING values]
  run(toks, word) {
    this.ran.add(word);
    const value = this.value(split(toks, (t) => isWord(t, 'into', 'using'))[0]);
    this.sinks.push({ value, line: word.line });
    for (const t of withoutInto(toks).targets) this.assignTo(t, hole('stored', t.path.join('.'), t.line, { row: true }));
  }

  // Calls of other functions of the package with the arguments that they get.
  record(toks) {
    for (let i = 0; i + 1 < toks.length; i++) {
      const tok = toks[i];
      if (!isOp(toks[i + 1], '(') || !isName(tok) || !this.known.has(lower(tok.v)) || this.steps > MAX_STEPS) continue;
      const end = closing(toks, i + 1);
      this.steps += 1 + ((end - i) >> 4);
      const args = [];
      const named = new Map();
      for (const arg of byComma(toks.slice(i + 2, end))) {
        if (!arg.length) continue;
        const isNamed = isName(arg[0]) && (isOp(arg[1], '=>') || isOp(arg[1], ':='));
        if (isNamed) named.set(lower(arg[0].v), args.length);
        args.push(this.value(isNamed ? arg.slice(2) : isWord(arg[0], 'variadic') ? arg.slice(1) : arg));
      }
      this.calls.push({ name: lower(tok.v), schema: isOp(toks[i - 1], '.') && isName(toks[i - 2]) ? lower(toks[i - 2].v) : null, args, named });
    }
  }

  simple(toks) {
    if (!toks.length) return false;
    const [head] = toks;
    this.record(toks);
    if (isWord(head, 'execute')) {
      this.run(toks.slice(1), head);
      return false;
    }
    if (isWord(head, 'return', 'open')) {
      const at = outside(toks, (t) => isWord(t, 'execute'));
      if (at > 0) this.run(toks.slice(at + 1), toks[at]);
      else if (isWord(head, 'open')) {
        const query = outside(toks, (t) => isWord(t, 'for'));
        const target = targetAt(toks, 1);
        if (query > 0 && target) this.assignTo(target, this.rowOf(toks.slice(query + 1), target.path.join('.'), target.line));
      }
      return isWord(head, 'return') && !isWord(toks[1], 'query', 'next');
    }
    if (isWord(head, 'raise')) return !isWord(toks[1], 'notice', 'warning', 'info', 'log', 'debug');
    if (isWord(head, 'exit', 'continue')) {
      const when = toks.findIndex((t) => isWord(t, 'when'));
      this.leave(isName(toks[1]) && when !== 1 ? lower(toks[1].v) : null);
      if (when < 0) return true;
      this.learn(this.factsOf(toks.slice(when + 1), false));
      return false;
    }
    const target = targetAt(toks, 0);
    if (target && (isOp(toks[target.next], ':=') || isOp(toks[target.next], '='))) {
      this.assignTo(target, this.expression(toks.slice(target.next + 1)));
      return false;
    }
    if (isWord(head, 'get')) {
      // GET STACKED DIAGNOSTICS message = MESSAGE_TEXT
      for (const item of byComma(toks.slice(toks.findIndex((t) => isWord(t, 'diagnostics')) + 1))) {
        const t = targetAt(item, 0);
        if (t) this.assignTo(t, isWord(item[t.next + 1], 'row_count', 'pg_routine_oid') ? constant('0') : hole('unknown', t.path.join('.'), t.line));
      }
      return false;
    }
    if (isWord(head, 'call')) {
      // A procedure can write its INOUT arguments.
      const from = toks.findIndex((t) => isOp(t, '('));
      if (from > 0) for (const arg of byComma(toks.slice(from + 1, closing(toks, from)))) {
        const t = targetAt(arg, 0);
        if (t && t.next === arg.length && this.vars.has(lower(t.path[0]))) this.assignTo(t, either([this.variable(t.path, t.line), hole('unknown', t.path.join('.'), t.line)]));
      }
      return false;
    }
    const { targets, rest } = withoutInto(toks);
    if (!targets.length) return false;
    const returning = outside(rest, (t) => isWord(t, 'returning'));
    if (isWord(head, 'fetch', 'move')) {
      const cursor = rest.length > 1 ? this.vars.get(lower(rest[rest.length - 1].v)) : undefined;
      for (const t of targets) this.assignTo(t, cursor && !(cursor.k === 'hole' && cursor.row) && holesOf(cursor).length ? cursor : { ...(cursor?.k === 'hole' ? cursor : hole('stored', null, t.line, { row: true })), name: t.path.join('.'), line: t.line });
    } else if (returning >= 0) {
      const outer = this.scope;
      this.scope = hole('stored', null, head.line, { row: true });
      this.fill(targets, [{ ...head, t: 'id', v: 'select' }, ...rest.slice(returning + 1)], false);
      this.scope = outer;
    } else if (isWord(head, 'select', 'with')) this.fill(targets, rest, false);
    return false;
  }

  // Every EXECUTE that the reader did not come to, for example behind too many nested blocks, is still a place.
  rest(toks) {
    let left = 200;
    for (let i = 0; i < toks.length && left; i++) {
      if (!isWord(toks[i], 'execute') || this.ran.has(toks[i]) || isWord(toks[i - 1], 'grant', 'revoke') || isWord(toks[i + 1], 'on', 'function', 'procedure')) continue;
      left--;
      let end = i + 1;
      while (end < toks.length && !isOp(toks[end], ';')) end++;
      this.begin();
      const from = this.sinks.length;
      this.run(toks.slice(i + 1, Math.min(end, i + 2000)), toks[i]);
      for (const sink of this.sinks.slice(from)) sink.unread = true;
    }
  }
}

function restore(state, hidden) {
  for (const { name, value, type, fact } of hidden) {
    for (const [map, old] of [[state.vars, value], [state.types, type], [state.facts, fact]]) {
      if (!map) continue;
      if (old === undefined) map.delete(name);
      else map.set(name, old);
    }
  }
}

const typeName = (toks) => toks.slice(0, 40).map((t) => t.v).join(' ').replace(/ ?([().[\],]) ?/g, '$1').trim();

// lower(trim(x)), coalesce(x, '') and x::text say something about x.
function nameUnder(toks) {
  for (let i = 0; i < 6; i++) {
    const cast = toks.findIndex((t) => isOp(t, '::'));
    if (cast > 0) toks = toks.slice(0, cast);
    if (toks.length === 1 && isName(toks[0])) return lower(toks[0].v);
    if (isOp(toks[0], '(') && closing(toks, 0) === toks.length - 1) toks = toks.slice(1, -1);
    else if (isWord(toks[0], 'lower', 'upper', 'trim', 'btrim', 'coalesce') && isOp(toks[1], '(')) toks = byComma(toks.slice(2, closing(toks, 1)))[0];
    else return null;
  }
  return null;
}

// position('--' in p) and strpos(p, '--'): the variable that is searched, and the mark. null: anything else.
function searchedIn(toks) {
  if (!isWord(toks[0], 'position', 'strpos') || !isOp(toks[1], '(') || closing(toks, 1) !== toks.length - 1) return null;
  const inner = toks.slice(2, -1);
  const [text = [], mark = null] = isWord(toks[0], 'strpos') ? byComma(inner) : split(inner, (t) => isWord(t, 'in')).reverse();
  const name = nameUnder(text);
  return name && mark ? { name, mark } : null;
}

// --- reading statements

function parseBlock(toks, at, depth, label = null) {
  // at stands on DECLARE or BEGIN.
  const declare = [];
  let i = at;
  if (isWord(toks[i], 'declare')) {
    i++;
    while (i < toks.length && !isWord(toks[i], 'begin')) {
      let end = i;
      while (end < toks.length && !isOp(toks[end], ';')) end++;
      const decl = toks.slice(i, end);
      if (isName(decl[0])) {
        const { v: name, line } = decl[0];
        const cursor = decl.findIndex((t, k) => k > 0 && k < 4 && isWord(t, 'cursor'));
        const query = cursor > 0 ? outside(decl, (t) => isWord(t, 'for', 'is'), { from: cursor }) : -1;
        const init = decl.findIndex((t, k) => k > 0 && (isOp(t, ':=') || isOp(t, '=') || isWord(t, 'default')));
        if (isWord(decl[1], 'alias')) declare.push({ name, type: '', init: decl.slice(3), line }); // name ALIAS FOR $1
        else if (cursor > 0) declare.push({ name, type: 'cursor', init: null, query: query > 0 ? decl.slice(query + 1) : null, line });
        else {
          const type = typeName((init > 0 ? decl.slice(1, init) : decl.slice(1)).filter((t) => !isWord(t, 'constant', 'not', 'null')));
          declare.push({ name, type, init: init > 0 ? decl.slice(init + 1) : null, line });
        }
      }
      i = end + 1;
      if (isWord(toks[i], 'declare')) i++;
    }
  }
  i++; // BEGIN
  const [body, next] = parseList(toks, i, depth + 1, (t) => isWord(t, 'end', 'exception'));
  i = next;
  const handlers = [];
  if (isWord(toks[i], 'exception')) {
    i++;
    while (isWord(toks[i], 'when')) {
      while (i < toks.length && !isWord(toks[i], 'then')) i++;
      const [list, after] = parseList(toks, i + 1, depth + 1, (t) => isWord(t, 'end', 'when'));
      handlers.push(list);
      i = after;
    }
  }
  i++; // END
  if (isName(toks[i]) && isOp(toks[i + 1], ';')) i++;
  if (isOp(toks[i], ';')) i++;
  return [{ k: 'block', declare, body, handlers, label }, i];
}

// The index of the word that ends a condition. A CASE in the condition has its own WHEN and THEN.
const wordAt = (toks, from, word) => {
  const at = outside(toks, (t) => isWord(t, word), { from });
  return at < 0 ? toks.length : at;
};

function parseList(toks, i, depth, stop) {
  const out = [];
  let label = null;
  while (i < toks.length && !stop(toks[i])) {
    const before = i;
    if (depth > 60) {
      toks.tooDeep = true;
      return [out, toks.length];
    }
    if (isOp(toks[i], ';')) {
      i++;
      continue;
    }
    if (isOp(toks[i], '<<')) {
      label = isName(toks[i + 1]) ? lower(toks[i + 1].v) : null;
      while (i < toks.length && !isOp(toks[i], '>>')) i++;
      i++;
      continue;
    }
    if (isWord(toks[i], 'declare', 'begin')) {
      const [block, next] = parseBlock(toks, i, depth, label);
      out.push(block);
      i = next;
    } else if (isWord(toks[i], 'if')) {
      const arms = [];
      let other = null;
      let from = i + 1;
      while (i < toks.length) {
        i = wordAt(toks, from, 'then');
        const cond = toks.slice(from, i);
        const [body, next] = parseList(toks, i + 1, depth + 1, (t) => isWord(t, 'elsif', 'elseif', 'else', 'end'));
        arms.push({ cond, body });
        i = next;
        if (isWord(toks[i], 'elsif', 'elseif')) {
          from = i + 1;
          i++;
          continue;
        }
        if (isWord(toks[i], 'else')) [other, i] = parseList(toks, i + 1, depth + 1, (t) => isWord(t, 'end'));
        break;
      }
      while (i < toks.length && !isOp(toks[i], ';')) i++;
      i++;
      out.push({ k: 'if', arms, other });
    } else if (isWord(toks[i], 'case')) {
      const arms = [];
      let other = null;
      const first = i + 1;
      i = wordAt(toks, first, 'when');
      const operand = toks.slice(first, i);
      while (isWord(toks[i], 'when')) {
        const from = i + 1;
        i = wordAt(toks, from, 'then');
        const cond = toks.slice(from, i);
        const [body, next] = parseList(toks, i + 1, depth + 1, (t) => isWord(t, 'when', 'else', 'end'));
        arms.push({ cond, body });
        i = next;
      }
      if (isWord(toks[i], 'else')) [other, i] = parseList(toks, i + 1, depth + 1, (t) => isWord(t, 'end'));
      while (i < toks.length && !isOp(toks[i], ';')) i++;
      i++;
      out.push({ k: 'case', operand, arms, other });
    } else if (isWord(toks[i], 'loop', 'while', 'for', 'foreach')) {
      const from = i;
      i = wordAt(toks, i, 'loop');
      const head = toks.slice(from, i);
      const [body, next] = parseList(toks, i + 1, depth + 1, (t) => isWord(t, 'end'));
      i = next;
      while (i < toks.length && !isOp(toks[i], ';')) i++;
      i++;
      out.push({ k: 'loop', head, body, label });
    } else {
      let round = 0;
      while (i < toks.length && !(round <= 0 && isOp(toks[i], ';'))) {
        if (isOp(toks[i], '(')) round++;
        else if (isOp(toks[i], ')')) round--;
        i++;
      }
      out.push({ k: 'simple', toks: toks.slice(before, i) });
      i++;
    }
    label = null;
    if (i <= before) i = before + 1;
  }
  return [out, i];
}

function parameters(toks) {
  return byComma(toks).filter((p) => p.length).map((p) => {
    let i = 0;
    let mode = 'in';
    if (isWord(p[0], 'in', 'out', 'inout', 'variadic')) {
      mode = lower(p[0].v);
      i = 1;
    }
    const end = p.findIndex((t, k) => k > i && (isWord(t, 'default') || isOp(t, '=') || isOp(t, ':=')));
    const rest = p.slice(i, end < 0 ? p.length : end);
    // A parameter without a name has only a type.
    const named = rest.length > 1 && isName(rest[0]) && isName(rest[1]) && !isWord(rest[0], 'double', 'character', 'timestamp', 'time', 'bit', 'national');
    return { name: named ? rest[0].v : '', type: typeName(named ? rest.slice(1) : rest), mode, optional: end >= 0 };
  });
}

// --- finding the functions in the files

function lineIndex(text) {
  const starts = [0];
  for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  return (offset) => {
    let low = 0;
    let high = starts.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if (starts[mid] <= offset) low = mid;
      else high = mid - 1;
    }
    return low + 1;
  };
}

// The text that a JavaScript file gives to the database: in a literal \$ is $ and \n is a line break. The lines
// are those of the file. An escape without a meaning of its own, such as \w, stays as it is written.
function literalText(text) {
  const lineOf = lineIndex(text);
  if (!text.includes('\\')) return { text, lineOf };
  const out = [];
  const marks = [0]; // offsets in the new text, and how far the file is ahead there
  const ahead = [0];
  let size = 0;
  let from = 0;
  const escape = /\bString\.raw\s*`|\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|\r?\n|[\\$`'"nrt])/g;
  const end = /\\[\s\S]|`/g;
  for (let m = escape.exec(text); m; m = escape.exec(text)) {
    if (m[0][0] === 'S') {
      end.lastIndex = m.index + m[0].length;
      for (let e = end.exec(text); e; e = end.exec(text)) {
        escape.lastIndex = e.index + e[0].length;
        if (e[0] === '`') break;
      }
      continue;
    }
    const c = m[0][1];
    const code = m[1] ?? m[2];
    const char = code ? String.fromCharCode(parseInt(code, 16)) : c === 'n' ? '\n' : c === 'r' ? '\r' : c === 't' ? '\t' : c === '\n' || c === '\r' ? '' : c;
    out.push(text.slice(from, m.index), char);
    size += m.index - from + char.length;
    from = m.index + m[0].length;
    marks.push(size);
    ahead.push(from - size);
  }
  out.push(text.slice(from));
  return {
    text: out.join(''),
    lineOf(offset) {
      let low = 0;
      let high = marks.length - 1;
      while (low < high) {
        const mid = (low + high + 1) >> 1;
        if (marks[mid] <= offset) low = mid;
        else high = mid - 1;
      }
      return lineOf(offset + ahead[low]);
    },
  };
}

// The part of a migration that takes it back: a file of its own, a function down(), or a mark in a comment.
const DOWN_FILE = /(?:^|[/._-])(?:down|undo|rollback|revert)\.sql$|(?:^|\/)(?:down|undo|rollback|revert)\/[^/]*\.sql$/i;
const PART_OF_CODE = /(?:(?<![.\w$])|\bexports\.)(up|down)\s*(?:=(?![=>])|:|\()/g;
const PART_OF_SQL = /^[ \t]*--[-+=@! \t]*(?:(?:goose[ \t]+|migrate(?::|[ \t]+))(up|down)\b|(up|down|undo|rollback)\b[ \t]*(?:migration|script|sql|section|part)?[-=: \t]*$)/gim;

// The type of an argument in one spelling. int4 and integer make the same function, varchar(20) and varchar too.
const TYPE_NAME = new Map(Object.entries({
  int: 'integer', int4: 'integer', int2: 'smallint', int8: 'bigint', bool: 'boolean', varchar: 'character varying', bpchar: 'character', char: 'character', decimal: 'numeric',
  float: 'double precision', float8: 'double precision', float4: 'real', timestamptz: 'timestamp with time zone', timetz: 'time with time zone',
  'timestamp without time zone': 'timestamp', 'time without time zone': 'time',
}));
function sameType(type) {
  const text = lower(type.slice(0, 200)).replace(/\([^()]*\)/g, ' ').replace(/\barray\b/g, '[]');
  const name = text.replace(/\[[^\]]*\]/g, ' ').replace(/\s+/g, ' ').trim().replace(/^(?:pg_catalog|public)\./, '');
  return (TYPE_NAME.get(name) ?? name) + (text.includes('[') ? '[]' : '');
}
const signature = (params) => params.filter((p) => p.mode !== 'out').map((p) => sameType(p.type)).join(',');

function definitions(file) {
  const { path: name } = file;
  const script = !/\.sql$/i.test(name);
  const { text, lineOf } = script ? literalText(file.text) : { text: file.text, lineOf: lineIndex(file.text) };
  const out = [];
  const parts = [...text.matchAll(script ? PART_OF_CODE : PART_OF_SQL)].slice(0, 10_000);
  let part = 0;
  let down = !script && DOWN_FILE.test(name);
  const whole = down;
  const isDown = (at) => {
    for (; part < parts.length && parts[part].index <= at; part++) down = whole || !/^up$/i.test(parts[part][1] ?? parts[part][2]);
    return down;
  };
  // A line that is a comment as a whole creates nothing.
  const isComment = (at) => /(?:^|\n)[ \t]*(?:--|\/\/|\*)[^\n]*$/.test(at > 300 ? text.slice(at - 300, at) : `\n${text.slice(0, at)}`);
  const start = /\bcreate\s+(?:or\s+replace\s+)?(function|procedure)\s+|\bdo\s+(?:language\s+\w+\s+)?(?=\$)|\bdrop\s+(?:function|procedure|routine)\s+(?:if\s+exists\s+)?/gi;
  for (let m = start.exec(text); m; m = start.exec(text)) {
    if (isComment(m.index)) continue;
    const from = m.index + m[0].length;
    const common = { file: name, at: m.index, line: lineOf(m.index), down: isDown(m.index) };
    if (/^drop/i.test(m[0])) {
      const toks = tokenize(text, from, Math.min(text.length, from + 2000), lineOf, (list) => isOp(list[list.length - 1], ';'));
      for (let i = 0; ; i++) {
        const target = targetAt(toks, i);
        if (!target) break;
        i = target.next;
        const bracket = isOp(toks[i], '(');
        const last = bracket ? closing(toks, i) : i - 1;
        out.push({ ...common, drop: true, schema: target.path.length > 1 ? target.path[0] : '', name: target.path[target.path.length - 1], types: bracket ? signature(parameters(toks.slice(i + 1, last))) : null });
        i = last + 1;
        if (!isOp(toks[i], ',')) break;
      }
      continue;
    }
    // Up to the end of the statement; the body is one string token of it. The search goes on behind the text
    // that was read here, so that no text is read twice.
    let bodies = 0;
    let read = 0;
    let atomic = 0; // the END words that BEGIN ATOMIC and a CASE in it still wait for
    const toks = tokenize(text, from, text.length, lineOf, (list) => {
      for (; read < list.length; read++) {
        if (list[read].body) bodies++;
        if (atomic ? isWord(list[read], 'case') : isWord(list[read], 'atomic') && isWord(list[read - 1], 'begin')) atomic++;
        else if (atomic && isWord(list[read], 'end')) atomic--;
      }
      const t = list[list.length - 1];
      return (isOp(t, ';') && !atomic) || (list.length > 1 && isWord(t, 'create')) || (bodies > 0 && isWord(t, 'const', 'await', 'export'));
    });
    const head = isOp(toks[toks.length - 1], ';') ? toks.slice(0, -1) : toks;
    start.lastIndex = Math.max(start.lastIndex, toks.length > 1 && isWord(toks[toks.length - 1], 'create') ? toks[toks.length - 1].at : toks.end);
    if (/^do/i.test(m[0])) {
      if (head[0]?.body) out.push({ ...common, name: 'DO', schema: '', params: [], definer: false, body: head[0].body, text, lineOf });
      continue;
    }
    const open = head.findIndex((t) => isOp(t, '('));
    if (open < 1) continue;
    const close = closing(head, open);
    const rest = head.slice(close + 1);
    const language = rest.findIndex((t) => isWord(t, 'language'));
    const kind = language >= 0 ? lower(rest[language + 1]?.v ?? '') : 'sql';
    let body = rest.find((t, i) => t.t === 'str' && isWord(rest[i - 1], 'as'));
    // The SQL standard writes the body without quotes: RETURN f(p) or BEGIN ATOMIC SELECT f(p); END
    const bare = body || kind !== 'sql' ? -1 : rest.findIndex((t, i) => isWord(t, 'return') || (isWord(t, 'atomic') && isWord(rest[i - 1], 'begin')));
    if (bare >= 0) body = { body: [rest[bare].at + rest[bare].v.length, toks === head ? Math.min(toks.end, text.length) : toks[toks.length - 1].at], line: rest[bare].line };
    if (!body || !/^(?:plpgsql|sql)$/.test(kind)) continue;
    out.push({
      ...common, name: head[open - 1].v, schema: isOp(head[open - 2], '.') && isName(head[open - 3]) ? head[open - 3].v : '', params: parameters(head.slice(open + 1, close)),
      procedure: /^procedure$/i.test(m[1]), sql: kind === 'sql', definer: rest.some((t, i) => isWord(t, 'definer') && isWord(rest[i - 1], 'security')),
      body: body.body ?? null, quoted: body.body ? null : body.v, bodyLine: body.line, text, lineOf,
    });
  }
  // DROP and CREATE of one name in one file replace a function. Any other DROP can belong to a script that is
  // never run together with the rest, so that the function stays.
  const again = new Map(out.filter((d) => !d.drop && !d.down).map((d) => [lower(d.name), d.at]));
  return out.filter((d) => !d.drop || (!d.down && (again.get(lower(d.name)) ?? -1) > d.at));
}

// Files that run one after the other stand in one directory, or in directories that begin with a number, such as
// migrations/20260101_init/migration.sql.
function treeOf(file) {
  const dirs = file.split('/').slice(0, -1);
  while (/^v?\d/i.test(dirs[dirs.length - 1] ?? '')) dirs.pop();
  return dirs.join('/');
}

// The functions that exist when all files have run. A later one replaces an earlier one only when schema, name
// and types are the same: PostgreSQL keeps functions apart by all three. Two directories can belong to two apps, or
// hold a dump beside the migrations: nobody knows which version the database has, so that both are kept.
function lastVersions(all) {
  const names = new Intl.Collator('en', { numeric: true });
  const inOrder = (a, b) => names.compare(a.file, b.file) || a.at - b.at;
  all.sort(inOrder);
  const byName = new Map();
  const blocks = [];
  const nameIn = (d) => `${lower(d.schema || 'public')}.${lower(d.name)}`;
  const versionsOf = (d) => {
    const name = `${treeOf(d.file)}:${nameIn(d)}`;
    return byName.get(name) ?? byName.set(name, new Map()).get(name);
  };
  const created = new Set();
  for (const down of [false, true]) {
    for (const d of all) {
      if (d.down !== down) continue;
      if (d.name === 'DO' && !d.drop) {
        blocks.push(d);
        continue;
      }
      const versions = versionsOf(d);
      if (d.drop) {
        if (d.types === null) versions.clear();
        else versions.delete(d.types);
        continue;
      }
      // What a migration restores when it is taken back counts only for a function that is created nowhere else.
      const key = signature(d.params);
      if (!down || !created.has(`${nameIn(d)}(${key}`)) versions.set(key, d);
    }
    if (!down) for (const versions of byName.values()) for (const [key, d] of versions) created.add(`${nameIn(d)}(${key}`);
  }
  return [...blocks, ...[...byName.values()].flatMap((versions) => [...versions.values()])].sort(inOrder);
}

const WHY = {
  param: 'is a parameter of a database function',
  stored: 'was read from the database',
  catalog: 'was read from the system catalog',
  session: 'comes from a session setting',
  unknown: 'comes from a call that was not followed',
};

// The functions of this name that a call with these arguments can mean.
function meant(list, count, names, schema = null) {
  const inSchema = schema === null ? list : list.filter((f) => f.schema === schema);
  const all = inSchema.length ? inSchema : list;
  const fitting = all.filter(({ params }) => {
    const variadic = params[params.length - 1]?.mode === 'variadic';
    const needed = params.filter((p) => !p.optional && p.mode !== 'variadic').length;
    return count >= needed && (variadic || count <= params.length) && names.every((n) => params.some((p) => lower(p.name) === n));
  });
  return fitting.length ? fitting : all;
}

function scanSqlFunctions(files) {
  const all = [];
  const enums = new Set();
  const problems = new Map();
  for (const file of files) {
    if (!/\.(?:sql|[cm]?[jt]sx?)$/i.test(file.path)) continue;
    const found = MAY_DEFINE.test(file.text) || (HAS_EXECUTE.test(file.text) && MAY_DO.test(file.text));
    if (file.text.length > MAX_FILE) {
      if (found && HAS_EXECUTE.test(file.text)) problems.set(file.path, 'too_large');
      continue;
    }
    for (const m of file.text.matchAll(/\bcreate\s+type\s+([\w."]+)\s+as\s+enum\b/gi)) enums.add(lower(m[1].replaceAll('"', '').split('.').pop()));
    if (found) all.push(...definitions(file));
  }
  const last = lastVersions(all);
  const functions = [];
  const sites = [];
  const known = new Set(last.map((fn) => lower(fn.name)));
  last.forEach((fn, number) => {
    const quoted = fn.body === null;
    const inQuotes = quoted ? lineIndex(fn.quoted) : null;
    const end = quoted ? fn.quoted.length : fn.body[1];
    const toks = quoted
      ? tokenize(fn.quoted, 0, end, (offset) => fn.bodyLine + (/\.sql$/i.test(fn.file) ? inQuotes(offset) - 1 : 0))
      : tokenize(fn.text, fn.body[0], end, fn.lineOf);
    if (toks.end < end) problems.set(fn.file, 'stopped_at_limit');
    const body = new Body(fn, enums, known);
    try {
      if (fn.sql) body.record(toks);
      else {
        const at = toks.findIndex((t) => isWord(t, 'declare', 'begin'));
        if (at < 0) return;
        const label = isOp(toks[0], '<<') && isName(toks[1]) ? lower(toks[1].v) : null;
        body.statement(parseBlock(toks, at, 0, label)[0]);
        body.rest(toks);
      }
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      problems.set(fn.file, 'too_deep');
    }
    if (body.steps > MAX_STEPS) problems.set(fn.file, 'stopped_at_limit');
    if (toks.tooDeep) problems.set(fn.file, 'too_deep');
    const entry = {
      id: `${fn.file}:${fn.line}:${number}`, name: lower(fn.name), schema: lower(fn.schema || 'public'), file: fn.file, line: fn.line,
      params: fn.procedure ? fn.params : fn.params.filter((p) => p.mode !== 'out'), definer: fn.definer, open: [], calls: body.calls,
    };
    functions.push(entry);
    // A loop is read twice, and a text can run at several places: one line and value is one place.
    const places = new Map();
    for (const sink of body.sinks) placesOf(sink, entry, places);
    sites.push(...places.values());
  });
  const byName = new Map();
  for (const f of functions) if (f.name !== 'do') byName.set(f.name, [...(byName.get(f.name) ?? []), f]);
  link(functions, byName, problems);
  return { byName, sites, problems };
}

// A function that passes its argument on to an open argument of another function is open as well.
function link(functions, byName, problems) {
  const callers = new Map(); // function -> the calls that can mean it
  for (const f of functions) {
    for (const call of f.calls) {
      for (const target of meant(byName.get(call.name) ?? [], call.args.length, [...call.named.keys()], call.schema)) {
        const list = callers.get(target);
        if (list) list.push([f, call]);
        else callers.set(target, [[f, call]]);
      }
    }
  }
  let left = MAX_LINKS;
  const waiting = functions.flatMap((f) => f.open.map((open) => [f, open]));
  for (let next = 0; next < waiting.length; next++) {
    const [target, open] = waiting[next];
    for (const [f, call] of callers.get(target) ?? []) {
      if (--left < 0) {
        // Functions that call this one can have an open argument that is not known.
        problems.set(target.file, 'stopped_at_limit');
        return;
      }
      for (const arg of argumentsFor(target, open, call.args, call.named)) {
        for (const h of holesOf(arg)) {
          left--;
          if (h.safe || h.origin === 'catalog') continue;
          // What the callers of f send arrives here as well. A function that calls itself brings nothing new.
          if (f !== target || h.origin !== 'param' || h.index !== open.index) open.others = true;
          if (h.origin !== 'param' || h.index < 0 || f.open.some((o) => o.index === h.index)) continue;
          const more = { ...open, index: h.index, name: h.name, others: false };
          f.open.push(more);
          waiting.push([f, more]);
        }
      }
    }
  }
}

// What a call passes for an open argument: by its name, by its place, or everything from there on for VARIADIC.
function argumentsFor(fn, open, args, named) {
  const at = named.get(lower(open.name));
  if (at !== undefined) return [args[at]];
  const first = named.size ? Math.min(...named.values()) : args.length;
  if (fn.params[open.index]?.mode === 'variadic') return args.slice(open.index, first);
  return open.index < first ? [args[open.index]] : [];
}

function placesOf(sink, fn, places) {
  const seen = new Set();
  const done = new Map(); // versions of a text -> the state behind them, for each kind of quote in front
  const visit = (parts, state, depth, after) => {
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (typeof p === 'string') state = T.advance(state, p);
      else if (p.alt) {
        const ends = done.get(p) ?? done.set(p, new Map()).get(p);
        if (ends.has(state.quote)) {
          state = ends.get(state.quote);
          continue;
        }
        const quote = state.quote;
        const next = T.following(parts, i + 1, after);
        let end = state;
        let size = -1;
        if (depth > 300) note(tooMany(), state, sink, fn, places);
        else for (const a of p.alt) {
          const behind = visit(a, state, depth + 1, next);
          if (a.length > size) {
            size = a.length;
            end = behind;
          }
        }
        ends.set(quote, end);
        state = end;
      } else {
        const place = { ...state, next: T.following(parts, i + 1, after) };
        const key = `${p.line}:${p.name}:${p.safe || p.doubled ? `${p.safe}:${p.doubled}:${state.quote}:${T.lineGoesOn(place)}` : null}`;
        if (!seen.has(key)) {
          seen.add(key);
          note(p, place, sink, fn, places);
        }
        state = { quote: state.quote, tail: state.quote === null ? (state.tail + 'x').slice(-400) : state.tail };
      }
    }
    return state;
  };
  visit(partsOf(sink.value), T.startState(), 0, '');
}

// Whether a value cannot leave its place here (why), or what stands against it (but).
function safety(p, state) {
  if (p.safe) {
    const bad = p.shape ? T.escapes(state, { shape: p.shape }) : p.check ? T.escapes(state, p.check) : null;
    if (bad) return { why: null, but: `${p.safe}, but the value ${bad}`, limited: bad === T.ENDS_LINE };
    if (p.shape || !(p.signed || p.check) || !T.behindMinus(state, p.check?.mask)) return { why: p.safe, but: null };
    return { why: null, but: `${p.safe}, but the value ${T.BEHIND_MINUS}`, limited: true };
  }
  if (p.doubled) {
    const bad = T.escapes(state, { doubled: p.doubled });
    return bad ? { why: null, but: `doubling the quote does not help here: the value ${bad}` } : { why: 'has its quotes doubled', but: null };
  }
  return { why: null, but: null };
}

function note(p, state, sink, fn, places) {
  const { why, but, limited = false } = safety(p, state);
  const stays = p.safe ? but : null; // for the entry of a call that passes the value
  // Two values that went into the same quotes: when these do not help, both are open.
  if (!why && p.shape && p.also) for (const h of p.also) note({ ...h, ...(h.shape ? { safe: null, shape: null } : null), line: p.line }, state, sink, fn, places);
  const place = T.placeName(state);
  const argument = p.origin === 'param' && !why && !limited && !sink.unread;
  if (argument) {
    const open = fn.open.find((o) => o.index === p.index);
    if (!open) fn.open.push({ index: p.index, name: p.name, file: fn.file, lines: [p.line], definer: fn.definer, others: false, stays });
    else {
      if (!open.lines.includes(p.line) && open.lines.length < 40) open.lines.push(p.line);
      if (open.stays !== stays) open.stays = null;
    }
  }
  const low = Boolean(why) || p.origin === 'catalog';
  const line = p.line || sink.line;
  const key = `${line}:${p.name}`;
  if (places.has(key) && (low || places.get(key).level !== 'low')) return;
  const who = `${fn.name === 'do' ? 'a DO block' : `the database function ${fn.name}`} puts it into SQL text${fn.definer ? ', and it runs with the rights of its owner' : ''}`;
  places.set(key, {
    file: fn.file, line, endLine: line, level: low ? 'low' : 'check', value: p.name || 'a value', source: null, origin: p.origin, place,
    reason: why ?? WHY[p.origin], note: low ? null : but ? `${but}; ${who}` : who,
    through: null, runs: { file: fn.file, line: sink.line, method: 'EXECUTE' }, kind: 'function', certain: true, via: [],
    fn: argument ? { id: fn.id, name: fn.name, index: p.index } : null,
  });
}

// --- calls in the SQL text of the application

const NO_CALL = ['function', 'procedure', 'routine', 'aggregate', 'table', 'into', 'references', 'copy', 'trigger', 'type'];
const PASSES_ON = /^(?:coalesce|nullif|lower|upper|initcap|b?trim|[lr]trim|left|right|[lr]pad|substr|substring|replace|regexp_replace|translate|split_part|concat|concat_ws|row|to_jsonb?|jsonb?_build_\w+|array_append|array_remove|array_to_string|string_to_array|unnest)$/;
const MAX_CALLS = 500;
const MAX_ARGUMENTS = 2_000;

// The calls of known database functions in the text of a statement, for judge.cjs. A value that the text was put
// together with stands in it as \0, one of several texts as \1; numbered: the marks ? can be counted from the start.
// An argument is a list of what it is made of: { mark } for $1 and ?, { key } for :name and its like. It is null
// when that is not known, a column for example. Constants and values of a safe type leave nothing in the list.
function callsIn(text, functions, numbered = true) {
  const toks = tokenize(text, 0, text.length, () => 0);
  if (toks.end < text.length) return anyCall(functions);
  const ends = new Map();
  const outer = [];
  let marks = numbered ? 0 : NaN;
  for (let i = 0; i < toks.length; i++) {
    const tok = toks[i];
    if (tok.t !== 'op') continue;
    if (opens(tok)) outer.push(i);
    else if (closes(tok)) ends.set(outer.pop(), i);
    else if (tok.v === '\u0001') marks = NaN;
    else if (tok.v === '?' && !(isOp(toks[i + 1], '|') || isOp(toks[i + 1], '&'))) {
      tok.mark = marks++;
      // knex: ?? is one mark for a name.
      if (isOp(toks[i + 1], '?') && toks[i + 1].at === tok.at + 1) i++;
    }
  }
  const out = [];
  for (let i = 0; i + 1 < toks.length; i++) {
    if (!isName(toks[i]) || !isOp(toks[i + 1], '(') || !functions.has(lower(toks[i].v))) continue;
    const schema = isOp(toks[i - 1], '.') && isName(toks[i - 2]) ? lower(toks[i - 2].v) : null;
    const before = schema === null ? i - 1 : i - 3;
    if (isWord(toks[before], ...NO_CALL) || (isWord(toks[before], 'exists') && isWord(toks[before - 1], 'if', 'not'))) continue;
    const call = { name: lower(toks[i].v), schema, args: [], named: new Map() };
    out.push(call);
    if (out.length > MAX_CALLS) return [...out.slice(0, -1), ...anyCall(functions)];
    const end = ends.get(i + 1);
    // What is too long, or does not end, is a call with an argument that nobody knows.
    if (end === undefined || end - i > MAX_ARGUMENTS) {
      call.args = null;
      continue;
    }
    if (end === i + 2) continue;
    for (let arg of byComma(toks.slice(i + 2, end))) {
      if (isWord(arg[0], 'variadic')) arg = arg.slice(1);
      else if (isName(arg[0]) && (isOp(arg[1], '=>') || isOp(arg[1], ':='))) {
        call.named.set(lower(arg[0].v), call.args.length);
        arg = arg.slice(2);
      }
      call.args.push(madeOf(arg));
    }
  }
  return out;
}

// For a text that was not read to its end: every function can be called there, with anything.
const anyCall = (functions) => [...functions.keys()].map((name) => ({ name, schema: null, args: null, named: new Map() }));

function madeOf(toks, depth = 0) {
  if (!toks.length || depth > 12) return null;
  const all = (parts) => {
    const out = [];
    for (const part of parts) {
      const made = madeOf(part, depth + 1);
      if (made === null) return null;
      out.push(...made);
    }
    return out;
  };
  const [first] = toks;
  // pg-promise: ${name}, $(name), $<name>, $[name] and $/name/
  if (isOp(first, '$') && toks[1]?.t === 'op' && /[{(<[/]/.test(toks[1].v) && isName(toks[2]) && toks.length <= 8) return [{ key: toks[2].v }];
  if (isOp(first, ':') && isName(toks[1]) && toks.length === 2) return [{ key: toks[1].v }];
  if (toks.length === 1) {
    if (first.t === 'str' || first.t === 'num') return [];
    if (first.mark !== undefined) return [{ mark: first.mark }];
    if (first.t !== 'id') return null;
    return first.v[0] === '$' ? [{ mark: Number(first.v.slice(1)) - 1 }] : OWN_NAMES.test(first.v) || isWord(first, 'default') ? [] : null;
  }
  if (toks.length === 2 && first.mark !== undefined && isOp(toks[1], '?')) return [{ mark: first.mark }];
  if (outside(toks, (t) => isWord(t, 'and', 'or', 'is', 'like', 'ilike', 'in', 'between')) > 0) return known(toks);
  const parts = split(toks, (t) => isOp(t, '||'));
  if (parts.length > 1) return all(parts);
  if (outside(toks, (t, i) => isCalculation(t) && !isOp(toks[i - 1], '$')) >= 0) return known(toks);
  const cast = outside(toks, (t) => isOp(t, '::') || isWord(t, 'collate'), { last: true });
  if (cast > 0) return isOp(toks[cast], '::') && isSafeType(typeName(toks.slice(cast + 1))) ? known(toks) : madeOf(toks.slice(0, cast), depth + 1);
  const json = outside(toks, isJson);
  if (json > 0) return madeOf(toks.slice(0, json), depth + 1);
  // date '2026-01-01'
  if (toks.length === 2 && first.t === 'id' && toks[1].t === 'str') return [];
  let open = 0;
  while (isName(toks[open]) && isOp(toks[open + 1], '.')) open += 2;
  const name = isName(toks[open]) ? lower(toks[open++].v) : null;
  if (!toks[open] || !opens(toks[open]) || closing(toks, open) !== toks.length - 1) return null;
  const inner = toks.slice(open + 1, -1);
  if (isWord(inner[0], 'select', 'with', 'values', 'table')) return null;
  if (name === 'cast') {
    const [value, type] = split(inner, (t) => isWord(t, 'as'));
    return type && isSafeType(typeName(type)) ? known(value) : madeOf(value, depth + 1);
  }
  if (name !== null && NUMBER_CALL.test(name)) return known(inner);
  if (name === null || name === 'array' || PASSES_ON.test(name)) return inner.length ? all(byComma(inner)) : [];
  return /^(?:now|gen_random_uuid|clock_timestamp|statement_timestamp|current_database|version)$/.test(name) ? [] : null;
}

// A number, a date or a condition: whatever it is made of, it cannot hold SQL text. Only a value that was put into
// the text could bring more with it.
const known = (toks) => (toks.some((t) => t.t === 'op' && (t.v === '\0' || t.v === '\u0001')) ? null : []);
const isSafeType = (type) => SAFE_TYPE.test(lower(type).replace(/\(.*$|\[.*$/, '').replace(/^(?:pg_catalog)\./, '').replace(/^double precision$/, 'double').replace(/^(time(?:stamp)?) with(?:out)? time zone$/, '$1').trim());

module.exports = { scanSqlFunctions, meant, argumentsFor, callsIn, anyCall };
