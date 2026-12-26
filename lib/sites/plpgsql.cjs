'use strict';

// SQL text that database functions build and run with EXECUTE. The body of every PL/pgSQL function and DO
// block is read statement by statement; the result says which argument of a function can reach the text of a
// statement. Whether that matters is decided at the calls in the application (judge.cjs, sqlFunctions).

const T = require('./text-safety.cjs');

const HAS_FUNCTION = /\b(?:function|procedure|do)\b/i;
const HAS_EXECUTE = /\bexecute\b/i;
const MAX_TOKENS = 200_000;
const MAX_PARTS = 600;
const MAX_STEPS = 60_000;

// Values of these types cannot hold SQL text, whatever the caller sends.
const SAFE_TYPE = /^(?:(?:small|big)?int(?:eger|2|4|8)?|(?:small|big)?serial|numeric|decimal|real|float[48]?|double|money|bool(?:ean)?|uuid|date|time(?:tz)?|timestamp(?:tz)?|interval|oid|reg(?:class|type|proc|procedure|oper|operator|role|namespace|config|dictionary|collation)|inet|cidr|macaddr8?|bit|varbit|bytea)$/i;
const QUOTING = new Map([['quote_ident', 'is quoted with quote_ident()'], ['quote_literal', 'is quoted with quote_literal()'], ['quote_nullable', 'is quoted with quote_nullable()']]);
const NUMBER_CALL = /^(?:length|char_length|octet_length|count|sum|avg|abs|ceil|ceiling|floor|round|trunc|mod|power|sqrt|random|extract|date_part|array_length|cardinality|array_upper|array_lower|position|strpos|ascii|hashtext|hashtextextended|pg_backend_pid|txid_current|width_bucket|sign|to_number|age|date_trunc|to_timestamp|make_date|make_interval|md5|sha256|encode|gen_random_uuid|uuid_generate_v4|to_date)$/i;
const CATALOG = /\b(?:information_schema|pg_catalog|pg_(?:class|tables|namespace|attribute|constraint|indexes|index|views|matviews|proc|type|sequences|roles|partition_tree|inherits|policies|trigger|stat_\w+))\b/i;
const OWN_NAMES = /^(?:tg_(?:op|table_name|table_schema|name|when|level|relid|nargs|argv|relname)|current_(?:user|schema|date|time|timestamp|role|catalog)|session_user|user|localtime|localtimestamp|found|sqlstate|sqlerrm|true|false|null)$/i;

const lower = (s) => s.toLowerCase();

// stop is asked after every token and ends the reading; end holds the place where it ended.
function tokenize(text, from, to, lineOf, stop = null) {
  const out = [];
  let i = from;
  const push = (t, v, start) => out.push({ t, v, at: start, line: lineOf(start) });
  while (i < to && out.length < MAX_TOKENS) {
    if (stop && out.length && stop(out)) break;
    const c = text[i];
    if (c === ' ' || c === '\n' || c === '\t' || c === '\r' || c === '\f') {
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
      const escapes = c !== "'";
      i += escapes ? 2 : 1;
      let v = '';
      while (i < to) {
        if (escapes && text[i] === '\\') {
          const n = text[i + 1];
          v += n === 'n' ? '\n' : n === 't' ? '\t' : n ?? '';
          i += 2;
        } else if (text[i] === "'") {
          if (text[i + 1] !== "'") break;
          v += "'";
          i += 2;
        } else v += text[i++];
      }
      i++;
      push('str', v, start);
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

// Index after the bracket that closes the one at i.
function closing(toks, i) {
  let depth = 0;
  for (let j = i; j < toks.length; j++) {
    if (toks[j].t !== 'op') continue;
    if (toks[j].v === '(' || toks[j].v === '[') depth++;
    else if ((toks[j].v === ')' || toks[j].v === ']') && --depth === 0) return j;
  }
  return toks.length;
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

// --- values: { k: 'text', parts } or { k: 'hole', ... }. Parts are strings, holes and { alt: [parts, ...] }.

const constant = (s) => ({ k: 'text', parts: s === '' ? [] : [s] });
const hole = (origin, name, line, more) => ({ k: 'hole', origin, name, line, index: -1, safe: null, doubled: false, ...more });
const partsOf = (v) => (v.k === 'text' ? v.parts : [v]);
const placed = (v, line) => (v.k === 'hole' ? { ...v, line } : v);

// The places of a text without its fixed parts, the ones that are not known to be safe first.
function openFirst(parts) {
  const places = parts.filter((p) => typeof p !== 'string');
  return [...places.filter((p) => !p.safe), ...places.filter((p) => p.safe)];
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
    parts = merged.length > MAX_PARTS ? openFirst(merged).slice(0, MAX_PARTS) : merged;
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
  // Of more than twelve versions the last one stands for the others: their open places.
  const alt = list.length > 12 ? [...list.slice(0, 11), openFirst(list.slice(11).flat()).slice(0, MAX_PARTS)] : list;
  return { k: 'text', parts: [{ alt }] };
}

function holesOf(v, out = [], seen = new Set()) {
  const walk = (parts) => {
    if (seen.has(parts)) return;
    seen.add(parts);
    for (const p of parts) {
      if (typeof p === 'string') continue;
      if (p.alt) p.alt.forEach(walk);
      else out.push(p);
    }
  };
  walk(partsOf(v));
  return out;
}

const constantText = (v) => (v.k === 'text' && v.parts.every((p) => typeof p === 'string') ? v.parts.join('') : null);

class Body {
  constructor(fn, enums, known) {
    this.fn = fn;
    this.enums = enums;
    this.known = known; // names of the functions that the package defines
    this.vars = new Map();
    this.types = new Map();
    this.facts = new Map();
    this.sinks = [];
    this.calls = [];
    this.steps = 0;
    fn.params.forEach((p, index) => {
      if (p.mode === 'out') {
        this.set(p.name, constant(''));
        this.types.set(lower(p.name), p.type);
        return;
      }
      const value = this.safeType(p.type)
        ? hole('param', p.name, fn.line, { index, safe: `is declared as ${p.type}` })
        : hole('param', p.name, fn.line, { index });
      if (p.name) this.vars.set(lower(p.name), value);
      this.vars.set(`$${index + 1}`, value);
    });
  }

  safeType(type) {
    const base = lower(String(type)).replace(/\s*\([^)]*\)/g, '').replace(/(?:\s*\[\d*\])+$/, '').replace(/^(?:pg_catalog|public)\./, '').trim();
    return SAFE_TYPE.test(base.split(/\s+/)[0]) || this.enums.has(base);
  }

  set(name, value) {
    if (name) this.vars.set(lower(name), value);
  }

  snapshot() {
    return { vars: new Map(this.vars), facts: new Map(this.facts) };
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
    if (!ends.length) {
      this.vars = start.vars;
      this.facts = start.facts;
      return true;
    }
    this.vars = new Map(ends[0].vars);
    this.facts = new Map([...ends[0].facts].filter(([name]) => ends.every((e) => e.facts.has(name))));
    for (const name of new Set(ends.flatMap((e) => [...e.vars.keys()]))) {
      const values = [...new Set(ends.map((e) => e.vars.get(name)).filter(Boolean))];
      this.vars.set(name, values.length === 1 ? values[0] : either(values));
    }
    return false;
  }

  // --- expressions

  value(toks, depth = 0) {
    if (++this.steps > MAX_STEPS || depth > 24) return hole('unknown', null, toks[0]?.line ?? this.fn.line);
    const pieces = split(toks, (t) => isOp(t, '||'));
    if (pieces.length > 1) return joined(pieces.map((p) => this.value(p, depth + 1)));
    if (!toks.length) return constant('');
    const line = toks[0].line;
    // A cast at the end decides the type of the whole operand.
    const cast = toks.findLastIndex((t, i) => isOp(t, '::') && closedBefore(toks, i));
    if (cast > 0) {
      const type = typeName(toks.slice(cast + 1));
      const inner = this.value(toks.slice(0, cast), depth + 1);
      return this.safeType(type) ? this.made(inner, `is cast to ${type}`, line) : inner;
    }
    if (isOp(toks[0], '(') && closing(toks, 0) === toks.length - 1) {
      const inside = toks.slice(1, -1);
      return isWord(inside[0], 'select', 'with') ? this.select(inside, depth + 1) : this.value(inside, depth + 1);
    }
    if (isWord(toks[0], 'case')) return this.caseValue(toks, depth + 1);
    if (toks.length === 1) {
      const tok = toks[0];
      if (tok.t === 'str') return constant(tok.v);
      if (tok.t === 'num') return constant(tok.v);
    }
    if (isWord(toks[0], 'array') && isOp(toks[1], '[')) return either(byComma(toks.slice(2, closing(toks, 1))).map((t) => this.value(t, depth + 1)));
    if (isName(toks[0])) {
      let i = 1;
      const path = [toks[0].v];
      while (isOp(toks[i], '.') && isName(toks[i + 1])) {
        path.push(toks[i + 1].v);
        i += 2;
      }
      if (isOp(toks[i], '(')) {
        const end = closing(toks, i);
        const args = byComma(toks.slice(i + 1, end)).filter((a) => a.length);
        const rest = toks.slice(end + 1);
        if (!rest.length || !rest.some((t) => t.t === 'op' && /^[-+*/%<>=]/.test(t.v))) return this.call(lower(path[path.length - 1]), args, line, depth + 1);
      } else if (i === toks.length) return this.variable(path, line);
      else if (isOp(toks[i], '[') || toks.some((t) => isOp(t, '->>') || isOp(t, '->') || isOp(t, '#>>') || isOp(t, '#>'))) return this.variable(path, line);
    }
    // Arithmetic, comparisons and what else there is: only a value that could be text is of interest.
    if (toks.some((t) => t.t === 'op' && /^(?:[-+*/%<>]|=|<>|!=|<=|>=)$/.test(t.v))) return constant('0');
    const named = toks.find((t) => isName(t) && this.vars.has(lower(t.v)));
    return named ? this.variable([named.v], line) : hole('unknown', toks.map((t) => t.v).join(' ').slice(0, 60), line);
  }

  made(v, why, line) {
    const inner = holesOf(v);
    if (!inner.length) return v;
    const first = inner.find((h) => !h.safe) ?? inner[0];
    return { ...first, safe: first.safe ?? why, line };
  }

  variable(path, line) {
    const name = lower(path[0]);
    const value = this.vars.get(name) ?? (path.length > 1 && name === lower(this.fn.name) ? this.vars.get(lower(path[1])) : undefined);
    if (value !== undefined) {
      const why = this.facts.get(name);
      const v = path.length > 1 && value.k === 'hole' ? { ...value, name: path.join('.') } : value;
      if (why && v.k === 'hole') return { ...v, safe: v.safe ?? why, line };
      if (why) return this.made(v, why, line);
      return placed(v, line);
    }
    if (path.length === 1 && OWN_NAMES.test(name)) return constant('x');
    if (name === 'new' || name === 'old') return hole('stored', path.join('.'), line);
    if (this.scope) return { ...this.scope, name: path.join('.'), line };
    return hole('unknown', path.join('.'), line);
  }

  call(name, args, line, depth) {
    if (QUOTING.has(name)) return args.length ? this.made(this.value(args[0], depth), QUOTING.get(name), line) : constant('');
    if (name === 'format') return this.format(args, line, depth);
    if (name === 'cast' && args.length === 1) {
      const parts = split(args[0], (t) => isWord(t, 'as'));
      const inner = this.value(parts[0], depth);
      const type = typeName(parts[1] ?? []);
      return this.safeType(type) ? this.made(inner, `is cast to ${type}`, line) : inner;
    }
    if (NUMBER_CALL.test(name)) return constant('0');
    if (name === 'replace' && args.length === 3 && args[1].length === 1 && args[1][0].v === "'" && args[2].length === 1 && args[2][0].v === "''") {
      const inner = this.value(args[0], depth);
      return inner.k === 'hole' ? { ...inner, doubled: true, line } : inner;
    }
    if (name === 'concat_ws') return joined(args.slice(1).map((a) => this.value(a, depth)));
    if (name === 'concat') return joined(args.map((a) => this.value(a, depth)));
    if (/^(?:coalesce|nullif|greatest|least)$/.test(name)) return either((name === 'nullif' ? args.slice(0, 1) : args).map((a) => this.value(a, depth)));
    if (/^(?:string_agg|array_agg|array_to_string|unnest|lower|upper|initcap|trim|btrim|ltrim|rtrim|substr|substring|left|right|lpad|rpad|replace|regexp_replace|translate|split_part|to_char|jsonb?_\w+|row_to_json|array_append|array_cat|array_remove|string_to_array|regexp_split_to_\w+|reverse|repeat|overlay|normalize|convert_from|max|min|any_value|current_setting|unaccent)$/.test(name)) {
      if (name === 'current_setting') return hole('session', `current_setting(${args[0]?.[0]?.v ?? ''})`, line);
      const values = args.map((a) => this.value(a, depth));
      const open = values.flatMap((v) => holesOf(v));
      if (!open.length) return values[0] ?? constant('');
      // string_agg(quote_ident(x), ', ') keeps the quoting of its parts.
      return name === 'string_agg' || name === 'array_agg' || name === 'array_to_string' ? values[0] : placed(open.find((h) => !h.safe) ?? open[0], line);
    }
    if (OWN_NAMES.test(name) || /^(?:now|clock_timestamp|statement_timestamp|current_database|current_schemas|version|pg_get_\w+|to_reg\w+|col_description|obj_description)$/.test(name)) return constant('x');
    const values = args.map((a) => this.value(a, depth));
    const open = values.flatMap((v) => holesOf(v)).find((h) => !h.safe);
    return open ? { ...open, line, through: name } : hole('unknown', `${name}()`, line);
  }

  // format('... %I ... %L ... %s', a, b, c)
  format(args, line, depth) {
    if (!args.length) return constant('');
    const pattern = this.value(args[0], depth);
    const values = args.slice(1).map((a) => ({ value: this.value(a, depth), line: a[0]?.line ?? line }));
    let next = 0;
    const out = [];
    const read = (parts) => {
      for (const p of parts) {
        if (typeof p !== 'string') {
          out.push(p);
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
          const arg = values[m[1] ? Number(m[1]) - 1 : next];
          next = m[1] ? Number(m[1]) : next + 1;
          if (!arg) continue;
          const v = m[3] === 's' ? arg.value : this.made(arg.value, m[3] === 'I' ? 'is quoted with format %I' : 'is quoted with format %L', arg.line);
          if (m[3] !== 's' && v.k === 'text') out.push('x');
          else out.push(...partsOf(v));
        }
        out.push(p.slice(from));
      }
    };
    read(partsOf(pattern));
    return { k: 'text', parts: out.filter((p) => p !== '') };
  }

  caseValue(toks, depth) {
    const values = [];
    let i = 1;
    let from = -1;
    let level = 0;
    for (; i < toks.length; i++) {
      const tok = toks[i];
      if (tok.t === 'op' && (tok.v === '(' || tok.v === '[')) level++;
      else if (tok.t === 'op' && (tok.v === ')' || tok.v === ']')) level--;
      else if (level === 0 && isWord(tok, 'case')) level += 1000;
      else if (level >= 1000 && isWord(tok, 'end')) level -= 1000;
      else if (level === 0 && isWord(tok, 'then', 'else')) from = i + 1;
      else if (level === 0 && isWord(tok, 'when', 'else', 'end') && from >= 0) {
        values.push(this.value(toks.slice(from, i), depth));
        from = isWord(tok, 'else') ? i + 1 : -1;
        if (isWord(tok, 'end')) break;
      }
      if (level === 0 && isWord(tok, 'end') && from < 0) break;
    }
    return values.length ? either(values) : constant('');
  }

  // The value of a sub-select. Names in it are columns; when the rows come from an argument, so do they.
  select(toks, depth) {
    const from = split(toks, (t) => isWord(t, 'from', 'where', 'order', 'limit', 'group'));
    const head = from[0].slice(isWord(from[0][0], 'select') ? 1 : 0);
    const outer = this.scope;
    this.scope = this.rowsOf(toks.slice(from[0].length + 1), toks[0]?.line ?? this.fn.line);
    const list = byComma(head.filter((t) => !isWord(t, 'distinct', 'all'))).map((e) => this.value(split(e, (t) => isWord(t, 'as'))[0], depth));
    this.scope = outer;
    return list.length === 1 ? list[0] : either(list.length ? list : [constant('')]);
  }

  rowsOf(toks, line) {
    for (const t of toks) {
      if (!isName(t)) continue;
      const v = this.vars.get(lower(t.v));
      if (v && v.k === 'hole' && v.origin === 'param' && !v.safe && !this.facts.has(lower(t.v))) return hole('param', v.name, line, { index: v.index });
    }
    return hole(CATALOG.test(toks.map((t) => t.v).join(' ')) ? 'catalog' : 'stored', null, line);
  }

  // --- conditions. facts(cond, true) are the names that are known to be harmless when cond holds.

  factsOf(toks, holds) {
    let from = 0;
    let to = toks.length;
    for (;;) {
      if (isWord(toks[from], 'not')) holds = !holds;
      else if (isOp(toks[from], '(') && closing(toks, from) === to - 1) to--;
      else break;
      from++;
    }
    if (from) toks = toks.slice(from, to);
    const either = split(toks, (t) => isWord(t, 'or'));
    const both = either.length > 1 ? either : split(toks, (t) => isWord(t, 'and'));
    if (both.length > 1) {
      // Each side of an AND that holds, or of an OR that does not, gives its facts. Otherwise only what all sides give.
      const sides = both.map((x) => this.factsOf(x, holds));
      if ((either.length > 1) !== holds) return new Map(sides.flatMap((m) => [...m]));
      return new Map([...sides[0]].filter(([name]) => sides.every((m) => m.has(name))));
    }
    const out = new Map();
    const at = toks.findIndex((t, i) => i > 0 && (isWord(t, 'in', 'not', 'is') || (t.t === 'op' && /^(?:=|<>|!=|!?~\*?)$/.test(t.v))) && closedBefore(toks, i));
    if (at < 0) {
      if (isWord(toks[0], 'exists') && holds && CATALOG.test(toks.map((t) => t.v).join(' '))) {
        toks.forEach((t, i) => {
          if (isOp(t, '=')) for (const side of [toks[i - 1], toks[i + 1]]) if (isName(side) && this.vars.get(lower(side.v))?.origin === 'param') out.set(lower(side.v), 'was found in the system catalog');
        });
      }
      return out;
    }
    const name = nameUnder(toks.slice(0, at));
    if (!name) return out;
    let op = lower(toks[at].v);
    let right = toks.slice(at + 1);
    let same = holds;
    if (op === 'not') {
      op = lower(right[0]?.v ?? '');
      right = right.slice(1);
      same = !holds;
    }
    if (op === 'is') {
      const no = isWord(right[0], 'not');
      if (isWord(right[no ? 1 : 0], 'null') && same !== no) out.set(name, 'is NULL here');
      return out;
    }
    if (op === '<>' || op === '!=') same = !holds;
    if (op === 'in' || op === '=' || op === '<>' || op === '!=') {
      if (!same) return out;
      const list = isWord(right[0], 'any', 'all', 'some') ? right.slice(1) : right;
      const words = list.filter((t) => t.t === 'str' || t.t === 'num' || isName(t));
      if (words.length && words.every((t) => t.t !== 'id' || /^(?:array|text|varchar|any|all)$/i.test(t.v))) out.set(name, 'is compared with a fixed list');
      else if (isWord(right[0], 'any') || op === 'in') {
        const v = this.value(list, 1);
        if (constantText(v) !== null || (v.k === 'text' && !holesOf(v).length)) out.set(name, 'is compared with a fixed list');
      }
      return out;
    }
    if (op.startsWith('!')) same = !holds;
    if (same && right[0]?.t === 'str' && harmlessPattern(right[0].v)) out.set(name, 'is checked with a pattern');
    return out;
  }

  // --- statements. Every run returns true when the code after it is not reached.

  block(list) {
    for (const s of list) if (this.statement(s)) return true;
    return false;
  }

  withFacts(facts, run) {
    for (const [name, why] of facts) this.facts.set(name, why);
    return run();
  }

  statement(s) {
    if (++this.steps > MAX_STEPS) return true;
    switch (s.k) {
      case 'block': {
        for (const d of s.declare) {
          this.types.set(lower(d.name), d.type);
          const value = d.init ? this.value(d.init) : constant('');
          this.assign(d.name, value, d.line);
        }
        const ends = this.block(s.body);
        for (const h of s.handlers) this.branches([() => this.block(h), () => false]);
        return ends;
      }
      case 'if': {
        const before = [];
        const runs = s.arms.map((arm) => {
          const known = [...before];
          before.push(arm.cond);
          return () => {
            for (const c of known) this.withFacts(this.factsOf(c, false), () => false);
            return this.withFacts(this.factsOf(arm.cond, true), () => this.block(arm.body));
          };
        });
        runs.push(() => {
          for (const c of before) this.withFacts(this.factsOf(c, false), () => false);
          return s.other ? this.block(s.other) : false;
        });
        return this.branches(runs);
      }
      case 'case': return this.branches([...s.arms.map((arm) => () => this.block(arm.body)), () => (s.other ? this.block(s.other) : true)]);
      case 'loop': {
        this.loopHead(s.head);
        for (let i = 0; i < 2; i++) this.branches([() => this.block(s.body), () => false]);
        return false;
      }
      default: return this.simple(s.toks);
    }
  }

  assign(name, value, line) {
    const type = this.types.get(lower(name));
    this.facts.delete(lower(name));
    this.vars.set(lower(name), type && this.safeType(type) ? this.made(value, `is declared as ${type}`, line) : value);
  }

  loopHead(toks) {
    if (isWord(toks[0], 'for')) {
      const at = toks.findIndex((t) => isWord(t, 'in'));
      const names = toks.slice(1, at < 0 ? 1 : at).filter(isName);
      let rest = toks.slice(at + 1);
      if (isWord(rest[0], 'execute')) {
        this.run(rest.slice(1), rest[0].line);
        for (const n of names) this.vars.set(lower(n.v), hole('stored', n.v, n.line));
        return;
      }
      if (rest.some((t) => isOp(t, '..'))) {
        for (const n of names) this.vars.set(lower(n.v), constant('0'));
        return;
      }
      if (isOp(rest[0], '(')) rest = rest.slice(1);
      const rows = this.rowsOf(rest, rest[0]?.line ?? this.fn.line);
      this.record(rest);
      for (const n of names) this.vars.set(lower(n.v), { ...rows, name: n.v });
    } else if (isWord(toks[0], 'foreach')) {
      const at = toks.findIndex((t) => isWord(t, 'array'));
      if (at > 0 && isName(toks[1])) this.assign(toks[1].v, this.value(toks.slice(at + 1)), toks[1].line);
    }
  }

  // EXECUTE text [INTO target] [USING values]
  run(toks, line) {
    const parts = split(toks, (t) => isWord(t, 'into', 'using'));
    const value = this.value(parts[0]);
    this.sinks.push({ value, line });
    const into = toks.findIndex((t) => isWord(t, 'into'));
    if (into >= 0) for (const t of toks.slice(into + 1)) {
      if (isWord(t, 'using')) break;
      if (isName(t) && !isWord(t, 'strict')) this.assign(t.v, hole('stored', t.v, t.line), t.line);
    }
  }

  // Calls of other functions of the database with the arguments that they get.
  record(toks) {
    toks.forEach((t, i) => {
      if (!isName(t) || !isOp(toks[i + 1], '(') || !this.known.has(lower(t.v)) || this.steps > MAX_STEPS) return;
      const end = closing(toks, i + 1);
      this.steps += 1 + ((end - i) >> 4);
      const args = byComma(toks.slice(i + 2, end));
      this.calls.push({ name: lower(t.v), line: t.line, args: args.map((a) => this.value(isOp(a[1], '=>') || isOp(a[1], ':=') ? a.slice(2) : a)), named: args.map((a) => ((isOp(a[1], '=>') || isOp(a[1], ':=')) && isName(a[0]) ? lower(a[0].v) : null)) });
    });
  }

  simple(toks) {
    if (!toks.length) return false;
    const [head] = toks;
    if (isWord(head, 'execute')) {
      this.run(toks.slice(1), head.line);
      return false;
    }
    if (isWord(head, 'return') || isWord(head, 'open')) {
      const at = toks.findIndex((t) => isWord(t, 'execute'));
      if (at > 0 && at < 8) this.run(toks.slice(at + 1), toks[at].line);
      else this.record(toks);
      return isWord(head, 'return') && !isWord(toks[1], 'query', 'next');
    }
    if (isWord(head, 'raise')) return !isWord(toks[1], 'notice', 'warning', 'info', 'log', 'debug');
    if (isWord(head, 'exit', 'continue')) return !toks.some((t) => isWord(t, 'when'));
    if (isName(head)) {
      const at = toks.findIndex((t, i) => i > 0 && i < 8 && (isOp(t, ':=') || isOp(t, '=')) && closedBefore(toks, i));
      if (at > 0 && !isWord(head, 'select', 'insert', 'update', 'delete', 'perform', 'with', 'set', 'merge', 'call')) {
        const value = this.value(toks.slice(at + 1));
        // An element of an array or a field of a record: the old value stays beside the new one.
        if (at === 1) this.assign(head.v, value, head.line);
        else this.vars.set(lower(head.v), either([this.vars.get(lower(head.v)) ?? constant(''), value]));
        return false;
      }
    }
    this.record(toks);
    if (isWord(head, 'select', 'with')) {
      const into = toks.findIndex((t) => isWord(t, 'into'));
      if (into > 0) {
        const end = toks.findIndex((t, i) => i > into && (isWord(t, 'from', 'where', 'order', 'limit', 'group')));
        const names = byComma(toks.slice(into + 1, end < 0 ? toks.length : end)).map((x) => x.find((t) => isName(t) && !isWord(t, 'strict'))).filter(Boolean);
        const fromAt = toks.findIndex((t) => isWord(t, 'from'));
        const listed = byComma(toks.slice(1, fromAt > 0 && fromAt < into ? fromAt : into));
        const outer = this.scope;
        this.scope = fromAt > 0 ? this.rowsOf(toks.slice(fromAt + 1), head.line) : null;
        names.forEach((n, i) => this.assign(n.v, names.length === listed.length ? this.value(split(listed[i], (t) => isWord(t, 'as'))[0]) : hole('stored', n.v, n.line), n.line));
        this.scope = outer;
      }
    }
    return false;
  }
}

function closedBefore(toks, i) {
  let depth = 0;
  for (let j = 0; j < i; j++) if (toks[j].t === 'op') depth += toks[j].v === '(' || toks[j].v === '[' ? 1 : toks[j].v === ')' || toks[j].v === ']' ? -1 : 0;
  return depth === 0;
}

const typeName = (toks) => toks.map((t) => t.v).join(' ').replace(/ ?([().[\],]) ?/g, '$1').trim();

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

// A pattern that covers the whole value and admits no quote, space, bracket, semicolon or backslash.
function harmlessPattern(re) {
  if (re.length > 400 || !re.startsWith('^') || !re.endsWith('$') || /(?:^|[^\\])\|/.test(re.replace(/\([^()]*\)/g, ''))) return false;
  const rest = re.slice(1, -1).replace(/\[\^?\]?(?:\\.|[^\]\\])*\]|\\./g, (m) => {
    if (m[0] === '\\') return /[wd]/.test(m[1]) ? 'w' : m[1] === '.' ? 'w' : '!';
    return m[1] === '^' || /['"\s;()\\]/.test(m.slice(1, -1).replace(/\\[wd.-]/g, '')) || /[!-/]-|-[:-~]/.test(m.replace(/a-z|A-Z|0-9/g, '')) ? '!' : 'w';
  });
  return !/[.'"\s;!]/.test(rest);
}

// --- reading statements

function parseBlock(toks, at, depth) {
  // at stands on DECLARE or BEGIN.
  const declare = [];
  let i = at;
  if (isWord(toks[i], 'declare')) {
    i++;
    while (i < toks.length && !isWord(toks[i], 'begin')) {
      let end = i;
      while (end < toks.length && !isOp(toks[end], ';')) end++;
      const decl = toks.slice(i, end);
      if (isName(decl[0]) && !isWord(decl[1], 'alias', 'cursor')) {
        const init = decl.findIndex((t, k) => k > 0 && (isOp(t, ':=') || isOp(t, '=') || isWord(t, 'default')));
        const type = typeName((init > 0 ? decl.slice(1, init) : decl.slice(1)).filter((t) => !isWord(t, 'constant', 'not', 'null')));
        declare.push({ name: decl[0].v, type, init: init > 0 ? decl.slice(init + 1) : null, line: decl[0].line });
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
  return [{ k: 'block', declare, body, handlers }, i];
}

function parseList(toks, i, depth, stop) {
  const out = [];
  while (i < toks.length && !stop(toks[i])) {
    const before = i;
    if (depth > 60) return [out, toks.length];
    if (isOp(toks[i], ';')) {
      i++;
      continue;
    }
    if (isOp(toks[i], '<<')) {
      while (i < toks.length && !isOp(toks[i], '>>')) i++;
      i++;
      continue;
    }
    if (isWord(toks[i], 'declare', 'begin')) {
      const [block, next] = parseBlock(toks, i, depth);
      out.push(block);
      i = next;
    } else if (isWord(toks[i], 'if')) {
      const arms = [];
      let other = null;
      let from = i + 1;
      while (i < toks.length) {
        while (i < toks.length && !isWord(toks[i], 'then')) i++;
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
      while (i < toks.length && !isWord(toks[i], 'when')) i++;
      while (isWord(toks[i], 'when')) {
        const from = i + 1;
        while (i < toks.length && !isWord(toks[i], 'then')) i++;
        const [body, next] = parseList(toks, i + 1, depth + 1, (t) => isWord(t, 'when', 'else', 'end'));
        arms.push({ cond: toks.slice(from, i), body });
        i = next;
      }
      if (isWord(toks[i], 'else')) [other, i] = parseList(toks, i + 1, depth + 1, (t) => isWord(t, 'end'));
      while (i < toks.length && !isOp(toks[i], ';')) i++;
      i++;
      out.push({ k: 'case', arms, other });
    } else if (isWord(toks[i], 'loop', 'while', 'for', 'foreach')) {
      const from = i;
      let round = 0;
      while (i < toks.length && !(round === 0 && isWord(toks[i], 'loop'))) {
        if (isOp(toks[i], '(')) round++;
        else if (isOp(toks[i], ')')) round--;
        i++;
      }
      const head = toks.slice(from, i);
      const [body, next] = parseList(toks, i + 1, depth + 1, (t) => isWord(t, 'end'));
      i = next;
      while (i < toks.length && !isOp(toks[i], ';')) i++;
      i++;
      out.push({ k: 'loop', head, body });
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
    return { name: named ? rest[0].v : '', type: typeName(named ? rest.slice(1) : rest), mode };
  });
}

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

function definitions(file) {
  const { path: name, text } = file;
  const lineOf = lineIndex(text);
  const out = [];
  const start = /\bcreate\s+(?:or\s+replace\s+)?(?:function|procedure)\s+|\bdo\s+(?:language\s+\w+\s+)?(?=\$)/gi;
  for (let m = start.exec(text); m; m = start.exec(text)) {
    const from = m.index + m[0].length;
    // Up to the end of the statement; the body is one string token of it. The search goes on behind the text
    // that was read here, so that no text is read twice.
    let bodies = 0;
    let read = 0;
    const toks = tokenize(text, from, text.length, lineOf, (list) => {
      for (; read < list.length; read++) if (list[read].body) bodies++;
      const t = list[list.length - 1];
      return isOp(t, ';') || (bodies > 0 && isWord(t, 'create', 'const', 'await', 'export'));
    });
    const head = isOp(toks[toks.length - 1], ';') ? toks.slice(0, -1) : toks;
    start.lastIndex = Math.max(start.lastIndex, isWord(toks[toks.length - 1], 'create') ? toks[toks.length - 1].at : toks.end);
    if (/^do/i.test(m[0])) {
      if (head[0]?.body) out.push({ file: name, name: 'DO', line: lineOf(m.index), params: [], definer: false, body: head[0].body, text, lineOf });
      continue;
    }
    const open = head.findIndex((t) => isOp(t, '('));
    if (open < 1) continue;
    const close = closing(head, open);
    const rest = head.slice(close + 1);
    const language = rest.findIndex((t) => isWord(t, 'language'));
    const body = rest.find((t, i) => t.t === 'str' && isWord(rest[i - 1], 'as'));
    const kind = language >= 0 ? lower(rest[language + 1]?.v ?? '') : 'sql';
    if (!body || !/^(?:plpgsql|sql)$/.test(kind)) continue;
    const range = body.body ?? [body.at + 1, body.at + 1 + body.v.length];
    out.push({
      file: name, name: head[open - 1].v, line: lineOf(m.index), params: parameters(head.slice(open + 1, close)), sql: kind === 'sql',
      definer: rest.some((t, i) => isWord(t, 'definer') && isWord(rest[i - 1], 'security')), body: range, quoted: body.body ? null : body.v, text, lineOf,
    });
  }
  return out;
}

const WHY = {
  param: 'is a parameter of a database function',
  stored: 'was read from the database',
  catalog: 'was read from the system catalog',
  session: 'comes from a session setting',
  unknown: 'comes from a call that was not followed',
};

function scanSqlFunctions(files) {
  const all = [];
  const enums = new Set();
  for (const file of files) {
    if (!/\.(?:sql|[cm]?[jt]sx?)$/i.test(file.path) || file.text.length > 4 * 1024 * 1024) continue;
    for (const m of file.text.matchAll(/\bcreate\s+type\s+([\w."]+)\s+as\s+enum\b/gi)) enums.add(lower(m[1].replaceAll('"', '').split('.').pop()));
    if (HAS_FUNCTION.test(file.text) && HAS_EXECUTE.test(file.text)) all.push(...definitions(file));
    else if (/\bcreate\s+(?:or\s+replace\s+)?(?:function|procedure)\b/i.test(file.text)) all.push(...definitions(file));
  }
  // A later migration replaces the function of an earlier one.
  all.sort((a, b) => a.file.localeCompare(b.file, 'en', { numeric: true }) || a.line - b.line);
  const last = new Map();
  for (const fn of all) last.set(fn.name === 'DO' ? `DO ${fn.file}:${fn.line}` : `${lower(fn.name)}/${fn.params.length}`, fn);

  const functions = [];
  const sites = [];
  const problems = new Map();
  const known = new Set([...last.values()].map((fn) => lower(fn.name)));
  for (const fn of last.values()) {
    const body = new Body(fn, enums, known);
    if (fn.quoted === null || fn.quoted === undefined) fn.toks = tokenize(fn.text, fn.body[0], fn.body[1], fn.lineOf);
    else fn.toks = tokenize(fn.quoted, 0, fn.quoted.length, () => fn.line);
    if (fn.sql) body.record(fn.toks);
    else {
      const at = fn.toks.findIndex((t) => isWord(t, 'declare', 'begin'));
      if (at < 0) continue;
      body.statement(parseBlock(fn.toks, at, 0)[0]);
    }
    const entry = { name: lower(fn.name), file: fn.file, line: fn.line, params: fn.params, definer: fn.definer, open: [], calls: body.calls };
    functions.push(entry);
    if (body.steps > MAX_STEPS) problems.set(fn.file, 'stopped_at_limit');
    for (const sink of body.sinks) placesOf(sink, entry, sites);
  }
  // A function that passes its argument on to an open argument of another function is open as well.
  const byName = new Map();
  for (const f of functions) if (f.name !== 'do') byName.set(f.name, [...(byName.get(f.name) ?? []), f]);
  for (let round = 0, changed = true; changed && round < 6; round++) {
    changed = false;
    for (const f of functions) {
      for (const call of f.calls) {
        for (const target of byName.get(call.name) ?? []) {
          for (const open of [...target.open]) {
            const named = call.named.indexOf(lower(open.name));
            const arg = named >= 0 ? call.args[named] : call.args[open.index];
            for (const h of arg ? holesOf(arg) : []) {
              if (h.origin !== 'param' || h.safe || f.open.some((o) => o.index === h.index)) continue;
              f.open.push({ ...open, index: h.index, name: h.name });
              changed = true;
            }
          }
        }
      }
    }
  }
  return { byName, sites, problems };
}

function placesOf(sink, fn, sites) {
  const seen = new Set();
  const done = new Map(); // versions of a text -> the state behind them, for each kind of quote in front
  const visit = (parts, state, depth) => {
    for (const p of parts) {
      if (typeof p === 'string') state = T.advance(state, p);
      else if (p.alt) {
        const ends = done.get(p) ?? done.set(p, new Map()).get(p);
        if (ends.has(state.quote)) {
          state = ends.get(state.quote);
          continue;
        }
        const quote = state.quote;
        let next = state;
        let size = -1;
        for (const a of p.alt) {
          const end = depth > 40 ? state : visit(a, state, depth + 1);
          if (a.length > size) {
            size = a.length;
            next = end;
          }
        }
        ends.set(quote, next);
        state = next;
      } else {
        const why = p.safe ?? (p.doubled && T.escapes(state, { mask: T.ALL, doubled: "'", words: 1, dash: false }) === null ? 'has its quotes doubled' : null);
        const key = `${p.line}:${p.name}:${Boolean(why)}`;
        if (!seen.has(key)) {
          seen.add(key);
          note(p, state, why, sink, fn, sites);
        }
        state = { quote: state.quote, tail: state.quote === null ? (state.tail + 'x').slice(-400) : state.tail };
      }
    }
    return state;
  };
  visit(partsOf(sink.value), T.startState(), 0);
}

function note(p, state, why, sink, fn, sites) {
  const place = T.placeName(state);
  if (!why && p.origin === 'param' && !fn.open.some((o) => o.index === p.index)) fn.open.push({ index: p.index, name: p.name || `$${p.index + 1}`, line: p.line, file: fn.file, place, definer: fn.definer });
  const level = why || p.origin === 'catalog' ? 'low' : 'check';
  sites.push({
    file: fn.file, line: p.line, endLine: p.line, level, value: p.name || (p.index >= 0 ? `$${p.index + 1}` : 'a value'), source: null, origin: p.origin, place,
    reason: why ?? WHY[p.origin], note: why || p.origin === 'catalog' ? null : `${fn.name === 'do' ? 'a DO block' : `the database function ${fn.name}`} puts it into SQL text${fn.definer ? ', and it runs with the rights of its owner' : ''}`,
    through: null, runs: { file: fn.file, line: sink.line, method: 'EXECUTE' }, kind: 'function', certain: true, via: [],
    fn: !why && p.origin === 'param' ? { name: fn.name, index: p.index } : null,
  });
}

module.exports = { scanSqlFunctions };
