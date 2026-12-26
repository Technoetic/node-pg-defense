'use strict';

// Packages that check input, convert it, or make values of their own: zod, joi, yup, valibot, superstruct, typebox,
// JSON schemas (ajv, fastify), express-validator, class-validator, celebrate, the input checks of hono, hapi, tRPC and
// Nest, validator, date packages, crypto and packages for ids. library.cjs asks this file first.
//
// A schema is a rule, a small object that nobody changes after it was made:
//   any      says nothing about the value (also "a string": text without a pattern protects nothing)
//   unread   this part of the schema was not understood: the value stays open and is worth a look
//   check    the value passes one check: some characters, or a list of constants
//   number, date, step, replace, transform    the value is converted
//   refine   a function of the package looks at the value
//   object, array, tuple, set, union, both, default, catch, lazy, pipe    made of other rules
// run() says what a value is after the rule accepted it, and collects what is then known about the input itself.
// Two rules decide every doubt: a result is never narrower than what the package really hands out, and what was
// not understood stays visible.

const T = require('./text-safety.cjs');
const { Cell, UNDEF, NUM, EMPTY, lit, bool, unk, obj, arr, setOf, ext, der, safe, union, nextSerial } = require('./values.cjs');
const { originOf, NUMERIC_CHECK, constantsCheck, meet } = require('./interp.cjs');

const DEPTH = 16; // schemas inside schemas
const PARTS = 600; // parts of a schema that are applied to one value
const FACTS = 200; // what one check can say about its input
const LINKS = 60; // calls in one chain: string().min(1).max(9)...
const NEVER = { k: 'never' };
const HEX = T.HEX;
const ALNUM = T.LETTER | T.DIGIT;
const C = T.charsOf;

// ----- rules -----------------------------------------------------------------------------------------------

const CHANGES = new Set(['transform', 'catch', 'unread']);
const rule = (t, data, parts = EMPTY) => ({ t, ...data, changes: CHANGES.has(t) || parts.some((p) => p.changes) });
const ANY = rule('any');
const unreadRule = (what) => rule('unread', { what });
const checkRule = (check) => rule('check', { check });
// input: the text before the conversion is a number too, as soon as the check passed.
const number = (why, input = true) => rule('number', { why, input });
const date = (input) => rule('date', { input });
const step = (via) => rule('step', { via });
const transform = (fn, keep = false) => rule('transform', { fn, keep });
const refine = (fn, more) => rule('refine', { fn, ...more });
const lazy = (fn, lib) => rule('lazy', { fn, lib });
const array = (of) => rule('array', { of }, [of]);
const both = (list) => (list.length === 1 ? list[0] : rule('both', { list }, list));
const fallback = (t, of, value) => rule(t, { of, value }, [of]);
const oneOf = (list) => (list.length === 1 ? list[0] : list.length ? rule('union', { list }, list) : ANY);
// rest: what happens to keys that the schema does not name: 'drop', 'refuse', 'keep' or { key, of }.
// open: a part of the shape was not read, so a key may be checked or not.
const object = ({ shape, open }, rest) => rule('object', { shape, open, rest }, typeof rest === 'object' ? [...shape.values(), rest.of] : [...shape.values()]);
const NO_SHAPE = { shape: new Map(), open: null };
function pipe(...rules) {
  const list = [];
  for (const r of rules) {
    if (r.t === 'pipe') list.push(...r.list);
    else if (r.t !== 'any') list.push(r);
  }
  if (list.length > LINKS) return unreadRule('a long schema');
  return !list.length ? ANY : list.length === 1 ? list[0] : rule('pipe', { list }, list);
}

// ----- characters ------------------------------------------------------------------------------------------

// What a text can hold when it has one of these formats. Email addresses, addresses of pages, IPv6 with a zone, cuid
// and JWT are missing on purpose: the patterns that the packages use for them let a quote through.
const chars = (mask, words = 1, dash = false) => ({ form: 'pattern', mask, words, dash });
const FORMATS = {
  uuid: chars(HEX | C('-')),
  wrapped: chars(HEX | C('-:[]{}()')), // joi also takes a GUID in brackets
  urn: chars(ALNUM | C('-:')),
  id: chars(ALNUM),
  token: chars(T.WORD | C('-'), 1, true),
  word: chars(T.WORD),
  hex: chars(HEX),
  digits: chars(T.DIGIT),
  code: chars(ALNUM | C('- ')),
  date: chars(T.DIGIT | C('-/.')),
  time: chars(T.DIGIT | C(':.,+-TZtzAPMapm ')),
  datetime: chars(T.DIGIT | C('-:.,+TZWtzw') | T.SPACE),
  duration: chars(ALNUM | C('.,+-')),
  ipv4: chars(T.DIGIT | C('./')),
  ip: chars(ALNUM | C(':./%-'), 1, true),
  mac: chars(HEX | C(':-. ')),
  host: chars(ALNUM | C('.-') | T.HIGH, 1, true),
  phone: chars(T.DIGIT | C('+-().') | T.SPACE | T.HIGH),
  base64: chars(T.WORD | C('+/=-') | T.SPACE, Infinity, true),
  version: chars(ALNUM | C('.+-'), 1, true),
};
const format = (name, by) => checkRule({ ...FORMATS[name], why: `is checked by ${by}` });
const DATE = { form: 'date', mask: T.ALL & ~C("'\"\\$;"), words: 0, fixed: true, why: 'is a Date object' };

const ZOD_FORMATS = {
  uuid: 'uuid', guid: 'uuid', uuidv4: 'uuid', uuidv6: 'uuid', uuidv7: 'uuid', cuid2: 'id', ulid: 'id', xid: 'id', ksuid: 'id', nanoid: 'token', date: 'date', time: 'time', datetime: 'datetime', duration: 'duration',
  ip: 'ip', cidr: 'ip', ipv4: 'ipv4', cidrv4: 'ipv4', mac: 'mac', hostname: 'host', hex: 'hex', hash: 'base64', base64: 'base64', base64url: 'token', e164: 'phone',
};
const VALIBOT_FORMATS = {
  uuid: 'uuid', ulid: 'id', cuid2: 'id', nanoid: 'token', isoDate: 'date', isoDateTime: 'datetime', isoTime: 'time', isoTimeSecond: 'time', isoTimestamp: 'datetime', isoWeek: 'datetime', hexadecimal: 'id', digits: 'digits', octal: 'id', decimal: 'number',
  base64: 'base64', mac: 'mac', mac48: 'mac', mac64: 'mac', ipv4: 'ipv4', slug: 'token', hash: 'hex', imei: 'code',
};
const JOI_FORMATS = { alphanum: 'id', token: 'word', hex: 'id', guid: 'wrapped', uuid: 'wrapped', isoDate: 'datetime', isoDuration: 'duration', base64: 'base64' };
const JSON_FORMATS = { uuid: 'urn', date: 'date', time: 'time', 'date-time': 'datetime', 'iso-time': 'time', 'iso-date-time': 'datetime', duration: 'duration', ipv4: 'ipv4', hostname: 'host' };
// Measured with validator 13.15.35: each function was given texts with quotes, spaces, brackets and comment signs.
const VALIDATOR_FORMATS = {
  isUUID: 'uuid', isMongoId: 'id', isHexadecimal: 'id', isMD5: 'hex', isHash: 'hex', isULID: 'id', isISO8601: 'datetime', isRFC3339: 'datetime', isDate: 'date', isTime: 'time', isMilitaryTime: 'time', isIP: 'ip', isIPRange: 'ip', isMACAddress: 'mac',
  isBase32: 'base64', isBase58: 'id', isBase64: 'base64', isJWT: 'version', isISO31661Alpha2: 'id', isISO31661Alpha3: 'id', isISO31661Numeric: 'digits', isISO4217: 'id', isISO4217CurrencyCode: 'id', isISO6391: 'id', isISO15924: 'id', isBoolean: 'id', isLocale: 'token', isSemVer: 'version',
  isEthereumAddress: 'id', isBtcAddress: 'id', isISIN: 'id', isISRC: 'id', isEAN: 'digits', isISBN: 'code', isISSN: 'code', isMobilePhone: 'phone', isPostalCode: 'code', isDateString: 'datetime', isBooleanString: 'id', isPhoneNumber: 'phone',
};
const VALIDATOR_NUMBERS = /^is(?:Int|Float|Numeric|Decimal|Port|Number|NumberString|Positive|Negative|DivisibleBy|Latitude|Longitude)$/;

// ----- values ----------------------------------------------------------------------------------------------

// The value goes through something that was not read.
function unread(v, what) {
  if (v.k === 'lit' || v.k === 'num' || v.k === 'bool' || originOf(v) === 'none') return unk(what);
  const out = der(v, what);
  out.through ??= what;
  return out;
}

// The same value with what a later check found out about it or about its parts.
function settle(a, v, facts, depth = 0) {
  if (!facts.length || depth > 4) return v;
  switch (v.k) {
    case 'obj': {
      const out = obj(new Map(), v.rest);
      if (v.openKey) out.openKey = v.openKey;
      for (const [key, cell] of v.props) out.props.set(key, new Cell(settle(a, a.read(cell), facts, depth + 1)));
      return out;
    }
    case 'arr': return arr(v.items.map((x) => settle(a, x, facts, depth + 1)), v.rest ? settle(a, v.rest, facts, depth + 1) : null);
    case 'un': return union(v.vs.map((x) => settle(a, x, facts, depth + 1)));
    case 'safe': {
      const base = settle(a, v.base, facts, depth + 1);
      return base === v.base ? a.withFacts(facts, v) : safe(base, v.check);
    }
    default: return a.withFacts(facts, v);
  }
}

const fresh = () => '#' + nextSerial();
// The error of a check: there is none when the check passed.
const problem = (facts) => ({ k: 'un', vs: [ext('problem', { name: 'the error of a check', key: fresh(), f: facts }), UNDEF], f: facts });
// A list of errors, which is empty when the check passed.
const problems = (facts) => ext('problems', { name: 'the errors of a check', key: fresh(), facts });
const countOf = (facts) => ({ k: 'num', of: null, zero: facts, f: facts });
const isSchema = (v) => (v?.k === 'ext' && v.role === 'schema') || (v?.k === 'un' && v.vs.length > 0 && v.vs.every(isSchema));
// What an object holds under names that are not listed one by one.
function openPart(v) {
  if (v.k !== 'obj') return v;
  if (!v.rest && !v.openKey) return null;
  const out = obj(new Map(), v.rest);
  if (v.openKey) out.openKey = v.openKey;
  return out;
}
// The parts of a value that a schema describes without naming the keys. Each part is made when somebody asks for it.
class Parts extends Map {
  constructor(make) {
    super();
    this.make = make;
  }

  get(key) {
    if (!super.has(key)) super.set(key, this.make(key));
    return super.get(key);
  }
}
const isFunction = (v) => v.k === 'fn' || (v.k === 'ext' && v.role !== 'schema') || (v.k === 'un' && v.vs.some((x) => x.k === 'fn'));
const isTrue = (v) => v?.k === 'lit' && v.v === true;
const textOf = (v) => (v?.k === 'lit' && typeof v.v === 'string' ? v.v : null);
const patternIn = (v) => (v.k === 'lit' && v.v && typeof v.v === 'object' && v.v.re !== undefined ? v.v : null);
const flat = (args) => args.flatMap((v) => (v.k === 'arr' ? [...v.items, ...(v.rest ? [v.rest] : [])] : [v]));
const context = (node, more) => ({ strict: true, cast: false, unknown: null, node, facts: [], budget: { left: PARTS }, ...more });
function learn(c, facts) {
  for (const f of facts) if (c.facts.length < FACTS) c.facts.push(f);
}

const LIBS = new Map(Object.entries({
  zod: 'zod', 'zod/v4': 'zod', 'zod/v3': 'zod', 'zod/mini': 'zod', 'zod/v4-mini': 'zod', '@zod/mini': 'zod', joi: 'joi', '@hapi/joi': 'joi', yup: 'yup', valibot: 'valibot', superstruct: 'superstruct', '@sinclair/typebox': 'typebox', typebox: 'typebox',
}));
const HOME = { zod: 'z', joi: 'Joi', typebox: 'Type' };
const PLACES = { query: 'query', params: 'params', param: 'params', body: 'body', json: 'body', form: 'body', payload: 'payload', headers: 'headers', header: 'headers', cookies: 'cookies', cookie: 'cookies' };

class Checks {
  constructor(library) {
    this.library = library;
    this.project = library.project;
  }

  // ----- packages ----------------------------------------------------------------------------------------

  // undefined: not a package of this file. null: the module itself, or a member that is not known.
  packageValue(name, key) {
    const isDefault = key === 'default';
    const lib = LIBS.get(name);
    if (lib) return isDefault || key === HOME[lib] ? ext('schema-lib', { lib, name: lib }) : this.libMember({ lib }, key);
    const single = /^validator\/(?:es\/)?lib\/(\w+)(?:\.js)?$/.exec(name);
    if (single) return isDefault ? ext('fn', { name: 'validator.' + single[1] }) : null;
    const old = /^uuid\/(v\d)$/.exec(name);
    if (old) return isDefault ? ext('fn', { name: 'uuid.' + old[1] }) : null;
    switch (name) {
      case 'crypto':
      case 'uuid':
      case 'nanoid':
      case 'nanoid/non-secure':
      case 'ulid':
      case 'cuid':
      case '@paralleldrive/cuid2': return isDefault ? null : ext('fn', { name: `${name}.${key}` });
      default: return undefined;
    }
  }

  libMember(ns, key) {
    if (ns.lib === 'zod') {
      if (key === 'coerce' || key === 'iso') return ext('schema-lib', { lib: 'zod', name: 'zod.' + key, [key]: true });
      if (key === 'NEVER') return NEVER;
      if (key === 'z') return ext('schema-lib', { lib: 'zod', name: 'zod' });
    }
    return ext('schema-fn', { lib: ns.lib, fn: key, ns, name: `${ns.name ?? ns.lib}.${key}` });
  }

  member(a, v, key) {
    switch (v.role) {
      case 'schema-lib': return this.libMember(v, key);
      case 'schema': return this.schemaMember(a, v, key);
      case 'problem': return key === 'length' ? countOf(v.f) : ext('problem', { name: v.name, key: v.key, f: v.f });
      case 'issues': return ext('issues', { name: v.name });
      default: return undefined;
    }
  }

  // target.key(args). undefined: not a call of this file.
  method(a, target, key, args, node) {
    if (target.k !== 'ext') return undefined;
    switch (target.role) {
      case 'schema-lib': return this.factory(a, target, key, args, node);
      case 'schema': return this.schemaMethod(a, target, key, args, node);
      case 'issues': return NEVER; // ctx.addIssue(), helpers.error(): the value is refused
      default: return undefined;
    }
  }

  call(a, fn, args, node) {
    switch (fn.role) {
      case 'schema-fn': return this.factory(a, fn.ns ?? fn, fn.fn, args, node);
      case 'bound': return this.method(a, fn.of, fn.does, args, node);
      case 'issues': return NEVER;
      case 'module': return /^(?:uuid|nanoid|cuid)$/.test(fn.name) ? this.generate(a, `${fn.name}.${fn.name}`, args, node) : undefined;
      default: return undefined;
    }
  }

  construct() {
    return undefined;
  }

  factory(a, ns, key, args, node) {
    switch (ns.lib) {
      case 'zod': return this.zod(a, ns, key, args, node);
      default: return undefined;
    }
  }

  schema(lib, s, more = null) {
    return ext('schema', { lib, s, name: lib, key: fresh(), ...more });
  }

  // ----- what a rule does with a value -------------------------------------------------------------------

  // c.strict: the result exists only when the check passed (parse() throws). Otherwise the result is there in any
  // case (joi, ajv), and c.facts hold only after the code has looked at the error.
  run(a, r, value, c, depth = 0) {
    if (r.t === 'any' || value.k === 'never') return value;
    a.step();
    if (depth > DEPTH || --c.budget.left < 0) return unread(value, 'a deep schema');
    const inner = (part, v, more) => this.run(a, part, v, more ? { ...c, ...more } : c, depth + 1);
    switch (r.t) {
      case 'unread': return unread(value, r.what);
      case 'check': {
        if (c.cast || value.k === 'lit' || value.k === 'num') return value;
        learn(c, a.factsOn(value, r.check));
        return c.strict ? safe(value, r.check) : value;
      }
      case 'number': {
        if (value.k === 'num') return value;
        if (r.input) learn(c, a.factsOn(value, { ...NUMERIC_CHECK, why: r.why }));
        return c.strict ? a.toNumber(value, r.why) : value;
      }
      case 'date': {
        if (value.k === 'ext' && value.role === 'date') return value;
        if (r.input) learn(c, a.factsOn(value, DATE));
        if (c.strict) return ext('date', { base: value.k === 'lit' ? null : value });
        const out = der(value, 'date');
        learn(c, [[out, DATE]]);
        return out;
      }
      case 'step': return this.library.builtinMethod(a, value, r.via, [], c.node, null) ?? value;
      case 'replace': return value.k === 'src' || value.k === 'der' || value.k === 'safe' ? this.library.replaceCall(a, value, 'replace', [r.from, r.by], c.node) : unread(value, 'replace()');
      case 'transform': {
        if (!isFunction(r.fn)) return unread(value, 'a function of the schema');
        const { out, facts } = this.ask(a, r.fn, [value, ext('issues', { name: 'the check' })], c.node);
        if (out.k === 'never') return NEVER;
        learn(c, facts);
        const result = r.keep && out.k === 'lit' && out.v === undefined ? value : out;
        return c.strict ? result : this.later(a, r, value, result, c);
      }
      case 'refine': {
        if (c.cast) return value;
        if (!isFunction(r.fn)) return unread(value, 'a function of the schema');
        const issues = ext('issues', { name: 'the check' });
        const { out, facts } = this.ask(a, r.fn, r.payload ? [obj(new Map([['value', new Cell(value)], ['issues', new Cell(issues)]]))] : [value, issues], c.node);
        const yes = r.quiet ? facts : [...facts, ...a.truth(out).t];
        learn(c, yes);
        return c.strict ? settle(a, value, yes) : value;
      }
      case 'object': return this.runObject(a, r, value, c, depth);
      case 'array': {
        if (value.k === 'arr' && value.items.length <= 24) return arr(value.items.map((x) => inner(r.of, a.known(x))), value.rest ? inner(r.of, a.known(value.rest)) : null);
        return arr([], inner(r.of, a.elementOf(value)));
      }
      case 'tuple': {
        // The items of a list from outside are one value for the analysis, so only what all items have in common is known.
        const facts = [];
        const item = (part, v) => {
          const mine = { ...c, facts: [] };
          const out = this.run(a, part, v, mine, depth + 1);
          facts.push(mine.facts);
          return out;
        };
        const items = r.items.map((x, i) => item(x, a.itemOf(value, i)));
        const rest = r.of ? item(r.of, a.elementOf(value)) : null;
        if (value.k === 'arr') for (const list of facts) learn(c, list);
        else if (facts.length) learn(c, facts.reduce(meet));
        return arr(items, rest);
      }
      case 'set': return setOf(arr([], inner(r.of, a.elementOf(value))));
      case 'union': {
        const results = [];
        let facts = null;
        for (const part of r.list.slice(0, 24)) {
          const mine = { ...c, facts: [] };
          results.push(this.run(a, part, value, mine, depth + 1));
          facts = facts ? meet(facts, mine.facts) : mine.facts;
        }
        if (r.list.length > 24) results.push(unread(value, 'a long list of schemas'));
        else learn(c, facts);
        return union(results.filter((v) => v.k !== 'never'));
      }
      case 'both': {
        let out = null;
        for (const part of r.list.slice(0, 24)) {
          const mine = inner(part, value);
          out = out ? this.merged(a, out, mine, value) : mine;
        }
        return out ?? value;
      }
      case 'default':
      case 'catch': {
        // catch() turns every input into something that passes, so nothing is known about the input.
        const got = inner(r.of, value, r.t === 'catch' ? { strict: true, facts: [] } : null);
        return union([got, isFunction(r.value) ? this.ask(a, r.value, [], c.node).out : r.value].filter((v) => v.k !== 'never'));
      }
      case 'lazy': return this.run(a, this.ruleOf(a, this.ask(a, r.fn, [value], c.node).out, r.lib), value, c, depth + 2);
      case 'pipe': {
        let out = value;
        let mine = c;
        for (const part of r.list) {
          out = this.run(a, part, out, mine, depth + 1);
          // After a conversion the next checks say nothing about the input. A result that may exist without a passed
          // check is a value of its own there, see later().
          if (part.changes && c.strict) mine = { ...c, facts: [] };
        }
        return out;
      }
      default: return unread(value, 'a schema');
    }
  }

  runObject(a, r, value, c, depth) {
    const out = obj();
    const rest = c.unknown && r.rest === 'refuse' ? c.unknown : r.rest;
    if (r.open) a.copyInto(out, unread(value, r.open));
    else if (rest === 'keep') a.copyInto(out, value);
    else if (typeof rest === 'object') this.runOthers(a, rest, value, out, c, depth, r.shape.size > 0);
    else {
      if (!c.strict) a.copyInto(out, value);
      if ((rest === 'refuse' || !c.strict) && (value.k === 'src' || value.k === 'der' || value.k === 'unk')) learn(c, a.factsOn(a.keyOf(value), constantsCheck([...r.shape.keys()], 'must be a name in the schema')));
    }
    for (const [key, part] of r.shape) out.props.set(key, new Cell(this.run(a, part, a.getProp(value, key), c, depth + 1)));
    return out;
  }

  // The keys that a schema does not name but describes: record(), catchall(), additionalProperties: { ... }.
  runOthers(a, { key, of }, value, out, c, depth, named) {
    const run = (part, v, mine) => this.run(a, part, v, mine, depth + 1);
    const open = openPart(value);
    if (open && c.strict && (key || of.t !== 'any')) {
      const names = a.keyOf(open);
      const name = key ? run(key, names, c) : names;
      // Beside named keys this says nothing about every value of the input.
      const any = run(of, a.getProp(open, '[]'), named ? { ...c, facts: [] } : c);
      const part = der(value, 'part ' + fresh());
      part.kids = new Parts((k) => (k === '(key)' ? name : k === '[]' ? any : run(of, a.getProp(open, k), { ...c, facts: [], budget: { left: 100 } })));
      a.copyInto(out, part);
    } else if (open) {
      const mine = named ? { ...c, facts: [] } : c;
      if (key) run(key, a.keyOf(open), c);
      run(of, a.getProp(open, '[]'), mine);
      a.copyInto(out, open);
    }
    if (value.k !== 'obj') return;
    if (value.props.size > 200) a.copyInto(out, unread(value, 'a large object'));
    for (const [name, cell] of [...value.props].slice(0, 200)) out.props.set(name, new Cell(run(of, a.read(cell), c)));
  }

  // The result of two schemas that both accepted the same input. Both hold the same value under the same name, so the
  // checks of both have passed.
  merged(a, x, y, raw) {
    if (x.k === 'never' || y.k === 'never') return NEVER;
    if (x === y) return x;
    const each = (v, merge) => union([...v.vs.slice(0, 12).map(merge), ...(v.vs.length > 12 ? [unread(raw, 'a long list of schemas')] : [])]);
    if (x.k === 'un' && x.vs.some((v) => v.k === 'obj')) return each(x, (v) => this.merged(a, v, y, raw));
    if (y.k === 'un' && y.vs.some((v) => v.k === 'obj')) return each(y, (v) => this.merged(a, x, v, raw));
    if (x.k === 'obj' || y.k === 'obj') {
      const out = obj();
      const sides = [x, y].filter((v) => v.k === 'obj');
      for (const v of [x, y]) if (openPart(v)) a.copyInto(out, openPart(v));
      for (const key of new Set(sides.flatMap((v) => [...v.props.keys()]))) {
        const [one, two] = sides.filter((v) => v.props.has(key)).map((v) => a.read(v.props.get(key)));
        out.props.set(key, new Cell(two ? this.merged(a, one, two, a.getProp(raw, key)) : one));
      }
      return out;
    }
    if (x === raw || x.k === 'src') return y;
    if (y === raw || y.k === 'src') return x;
    return y.k === 'safe' ? safe(x, y.check) : x;
  }

  // Runs a function that a schema holds. What it finds out is handed back and not used at once: whether a failed
  // check ends the code is decided where the schema is used.
  ask(a, fn, args, node) {
    const saved = a.facts;
    try {
      const out = this.library.callback(a, fn, args, node);
      return { out, facts: a.factsSince(a.facts, saved) };
    } finally {
      a.facts = saved;
    }
  }

  // joi hands out a value also when a check failed. What a function of the schema made is such a value: it gets an
  // object of its own, and what is known about it holds after the code has looked at the error.
  later(a, r, value, result, c) {
    if (result === value || result.k === 'lit' || result.k === 'unk' || result.k === 'bool' || result.k === 'obj' || result.k === 'arr') return result;
    r.id ??= nextSerial();
    const out = der(value, 'converted', { key: String(r.id) });
    for (let v = result; ; v = v.base) {
      if (v.k === 'safe') learn(c, [[out, v.check]]);
      else if (v.k === 'num') learn(c, [[out, { ...NUMERIC_CHECK, why: v.why ?? 'is converted by the schema' }]]);
      else if (v.k === 'ext' && v.role === 'date') learn(c, [[out, DATE]]);
      if (v.k !== 'safe') return out;
    }
  }

  // A check that throws: the code after the call has the checked value, and after an async one when it waits for it.
  must(a, r, value, node, more) {
    const c = context(node, more);
    const out = this.run(a, r, value, c);
    if (more?.async && a.promised) return a.promised(out, c.facts);
    a.addFacts(c.facts);
    return out;
  }

  // Whether a value passes.
  passes(a, r, value, node, more) {
    const c = context(node, { strict: false, ...more });
    this.run(a, r, value, c);
    return bool(c.facts);
  }

  // A check that hands back an object: { success, data, error }.
  tried(a, r, value, node, names, more) {
    const c = context(node, more);
    const out = this.run(a, r, value, c);
    return obj(new Map([[names.ok, new Cell(bool(c.facts))], [names.value, new Cell(out)], [names.error, new Cell(problem(c.facts))]]));
  }

  // ----- reading schemas ---------------------------------------------------------------------------------

  ruleOf(a, v, lib) {
    if (v?.k === 'ext' && v.role === 'schema') return v.s;
    if (v?.k === 'un') {
      const list = v.vs.filter((x) => !(x.k === 'lit' && (x.v === undefined || x.v === null)));
      if (list.length > 1 && list.length <= 24) return oneOf(list.map((x) => this.ruleOf(a, x, lib)));
      if (list.length === 1) return this.ruleOf(a, list[0], lib);
    }
    return unreadRule('a schema');
  }

  shapeOf(a, v, lib) {
    if (v.k === 'lit' && v.v === undefined) return NO_SHAPE;
    if (v.k !== 'obj') return { shape: new Map(), open: 'a schema' };
    const shape = new Map();
    for (const [key, cell] of v.props) {
      if (shape.size >= 400) return { shape, open: 'a large schema' };
      shape.set(key, this.ruleOf(a, a.read(cell), lib));
    }
    return { shape, open: v.rest ? 'a schema' : null };
  }

  // "Is one of these": constants of the code, or a list that the code holds elsewhere.
  list(a, values, why) {
    const constants = [];
    let open = false;
    for (const v of values) {
      const known = a.constantsOf(v);
      if (known) constants.push(...known);
      // A reference to another field, or a list that the sender chooses, limits nothing.
      else if ((v.k === 'ext' && v.role === 'schema-ref') || originOf(v) === 'request') return ANY;
      else open = true;
    }
    if (open) return checkRule({ form: 'list', mask: 0n, words: 0, why });
    if (!constants.some((v) => v !== undefined)) return ANY;
    return checkRule({ ...constantsCheck(constants, why), values: constants.length <= 40 ? constants : undefined });
  }

  elements(a, v) {
    if (v.k === 'arr') return [...v.items.map((x) => a.known(x)), ...(v.rest ? [a.known(v.rest)] : [])];
    if (v.k === 'set') return this.elements(a, v.list);
    if (v.k === 'obj') return [...[...v.props.values()].map((c) => a.read(c)), ...(v.rest ? [v.rest] : [])];
    if (v.k === 'lit' || a.constantsOf(v)) return [v];
    return [a.elementOf(v)];
  }

  pattern(v, flags = null) {
    const re = patternIn(v) ?? (textOf(v) !== null ? { re: v.v, flags: flags ?? '' } : null);
    if (!re) return unreadRule('a pattern that was not read');
    const info = T.describePattern(re.re, re.flags);
    const shown = `/${re.re.length > 50 ? re.re.slice(0, 47) + '...' : re.re}/${re.flags}`;
    return checkRule(info.match ? { form: 'pattern', ...info.match, why: `must match ${shown}` } : { weak: `the check ${shown} ${info.weak}` });
  }

  // The names that most schema packages share. undefined: not one of them.
  build(a, lib, key, args) {
    const [first = UNDEF, second = UNDEF] = args;
    const one = (v) => this.ruleOf(a, v, lib);
    const many = (v) => (v.k === 'arr' ? flat([v]).map(one) : [unreadRule('a list of schemas')]);
    switch (key) {
      case 'object': return object(this.shapeOf(a, first, lib), lib === 'superstruct' ? 'refuse' : 'drop');
      case 'strictObject': return object(this.shapeOf(a, first, lib), 'refuse');
      case 'looseObject':
      case 'type': return object(this.shapeOf(a, first, lib), 'keep');
      case 'objectWithRest': return object(this.shapeOf(a, first, lib), { key: null, of: one(second) });
      case 'string': return ANY;
      case 'number': case 'int': case 'int32': case 'uint32': case 'float32': case 'float64': case 'bigint': case 'int64': case 'uint64': case 'integer': case 'nan':
      case 'boolean': case 'stringbool': case 'null': case 'undefined': case 'void': case 'never': return number(`is converted or checked by ${lib}`);
      case 'date': return date(true);
      case 'enum': case 'enum_': case 'nativeEnum': case 'enums': case 'picklist': case 'literal': return this.list(a, this.elements(a, first), `must be in a ${lib} ${key.replace('_', '').replace('nativeEnum', 'enum')}`);
      case 'array': return array(first.k === 'lit' ? ANY : one(first));
      case 'set': return rule('set', { of: one(first) }, [one(first)]);
      case 'tuple': {
        const items = many(first);
        return first.k === 'arr' && !first.rest ? rule('tuple', { items, of: isSchema(second) ? one(second) : null }, items) : unreadRule('a list of schemas');
      }
      case 'record': {
        const two = args.length > 1 && isSchema(second);
        return object(NO_SHAPE, { key: two ? one(first) : null, of: one(two ? second : first) });
      }
      case 'union': case 'xor': return oneOf(many(first));
      case 'variant': case 'discriminatedUnion': return oneOf(many(second));
      case 'intersection': case 'intersect': return both(first.k === 'arr' ? many(first) : args.map(one));
      case 'any': case 'unknown': case 'instance': case 'instanceof': return ANY;
      case 'lazy': return isFunction(first) ? lazy(first, lib) : unreadRule('a schema');
      default: return undefined;
    }
  }

  // Changes the object at the start of a schema and keeps what was added behind it.
  onObject(r, change) {
    if (r.t === 'object') return change(r);
    if (r.t === 'pipe' && r.list[0].t === 'object' && !r.changes) return pipe(change(r.list[0]), ...r.list.slice(1));
    return unreadRule('a changed schema');
  }

  extended(a, r, v, lib) {
    const more = isSchema(v) ? this.ruleOf(a, v, lib) : null;
    const added = more ? (more.t === 'object' ? more : more.t === 'pipe' && more.list[0].t === 'object' ? more.list[0] : { shape: new Map(), open: 'a schema' }) : this.shapeOf(a, v, lib);
    return this.onObject(r, (o) => object({ shape: new Map([...o.shape, ...added.shape]), open: o.open ?? added.open }, o.rest));
  }

  // pick({ a: true }), pick(['a'])
  picked(a, r, v, keep) {
    const names = v.k === 'obj' && !v.rest ? [...v.props.keys()] : v.k === 'arr' ? a.constantsOf(a.elementOf(v))?.map(String) : null;
    if (!names) return unreadRule('a changed schema');
    return this.onObject(r, (o) => object({ shape: new Map([...o.shape].filter(([key]) => names.includes(key) === keep)), open: o.open }, o.rest));
  }

  schemaMember(a, v, key) {
    v.kids ??= new Map();
    let out = v.kids.get(key);
    if (out) return out;
    const r = v.s.t === 'pipe' ? v.s.list[0] : v.s;
    const again = (part) => this.schema(v.lib, part);
    const values = r.t === 'check' ? r.check.values : null;
    if ((key === 'shape' || key === 'fields' || key === 'entries' || key === 'schema') && r.t === 'object') {
      out = obj(new Map([...r.shape].map(([name, part]) => [name, new Cell(again(part))])), r.open ? unk('a schema') : null);
    } else if (key === 'element' && r.t === 'array') out = again(r.of);
    else if ((key === 'options' || key === 'values') && values) out = arr(values.map(lit));
    else if ((key === 'enum' || key === 'Enum' || key === 'Values') && values) out = obj(new Map(values.map((x) => [String(x), new Cell(lit(x))])));
    else if (key === 'options' && r.t === 'union') out = arr(r.list.map(again));
    else out = ext('bound', { of: v, does: key, name: `${v.lib}.${key}`, key: v.key });
    v.kids.set(key, out);
    return out;
  }

  schemaMethod(a, target, key, args, node) {
    switch (target.lib) {
      case 'zod': return this.zodMethod(a, target, key, args, node);
      default: return undefined;
    }
  }

  // ----- zod ---------------------------------------------------------------------------------------------

  zod(a, ns, key, args, node) {
    const [first = UNDEF, second = UNDEF] = args;
    const make = (s) => this.schema('zod', s);
    const one = (v) => this.ruleOf(a, v, 'zod');
    if (ns.coerce) {
      if (key === 'number' || key === 'bigint') return make(number('is converted by zod'));
      if (key === 'boolean') return make(number('is converted by zod', false));
      return make(key === 'date' ? date(false) : key === 'string' ? ANY : unreadRule(`zod coerce.${key}()`));
    }
    if (ns.iso) return make(ZOD_FORMATS[key] ? format(ZOD_FORMATS[key], `zod iso.${key}()`) : unreadRule(`zod iso.${key}()`));
    const known = this.build(a, 'zod', key, args);
    if (known) return make(known);
    switch (key) {
      case 'preprocess': return make(pipe(transform(first), one(second)));
      case 'transform':
      case 'overwrite': return make(transform(first));
      case 'pipe': return make(pipe(one(first), one(second)));
      case 'codec': return make(args[2]?.k === 'obj' ? pipe(one(first), transform(a.getProp(args[2], 'decode')), one(second)) : unreadRule('zod codec()'));
      case 'custom': return make(isFunction(first) ? refine(first) : ANY);
      case 'stringFormat': return make(isFunction(second) ? refine(second) : this.pattern(second));
      case 'partialRecord': return make(object(NO_SHAPE, { key: one(first), of: one(second) }));
      case 'looseRecord':
      case 'json': return make(ANY);
      case 'toJSONSchema': case 'treeifyError': case 'prettifyError': case 'flattenError': case 'formatError': case 'registry': case 'config': case 'locales': case 'setErrorMap': return unk(`zod ${key}()`);
      default:
    }
    // zod/mini writes every method as a function: z.optional(schema), z.parse(schema, value).
    if (isSchema(first) && key !== 'function') return this.schemaMethod(a, first.k === 'un' ? make(one(first)) : first, key.replace(/^_/, ''), args.slice(1), node);
    return make(this.zodStep(a, key, args) ?? unreadRule(`zod ${key}()`));
  }

  // A check or a conversion in a chain. null: not known.
  zodStep(a, key, args) {
    const [first = UNDEF] = args;
    switch (key) {
      case 'regex': return this.pattern(first);
      case 'trim': case 'toLowerCase': case 'toUpperCase': return step(key);
      case 'refine': return refine(first);
      case 'superRefine': return refine(first, { quiet: true });
      case 'check': return pipe(...args.map((v) => (isSchema(v) ? this.ruleOf(a, v, 'zod') : refine(v, { quiet: true, payload: true }))));
      case 'transform': case 'overwrite': return transform(first);
      case 'min': case 'max': case 'length': case 'nonempty': case 'includes': case 'startsWith': case 'endsWith': case 'normalize': case 'lowercase': case 'uppercase': case 'email': case 'url': case 'httpUrl': case 'emoji': case 'jwt': case 'cuid': case 'ipv6': case 'cidrv6':
      case 'minLength': case 'maxLength': case 'minSize': case 'maxSize': case 'size': case 'gt': case 'gte': case 'lt': case 'lte': case 'int': case 'positive': case 'negative': case 'nonnegative': case 'nonpositive': case 'multipleOf': case 'step': case 'finite': case 'safe': case 'mime': case 'property': return ANY;
      default: return ZOD_FORMATS[key] ? format(ZOD_FORMATS[key], `zod ${key}()`) : null;
    }
  }

  zodMethod(a, target, key, args, node) {
    const r = target.s;
    const [first = UNDEF] = args;
    const make = (s) => this.schema('zod', s);
    const rest = (what) => make(this.onObject(r, (o) => object(o, what)));
    switch (key) {
      case 'parse': case 'parseAsync': case 'decode': case 'decodeAsync': return this.must(a, r, first, node, { async: key.endsWith('Async') });
      case 'safeParse': case 'safeParseAsync': case 'spa': case 'safeDecode': case 'safeDecodeAsync': return this.tried(a, r, first, node, { ok: 'success', value: 'data', error: 'error' });
      case 'optional': case 'nullable': case 'nullish': case 'nonoptional': case 'exactOptional': case 'describe': case 'meta': case 'register': case 'brand': case 'readonly': case 'openapi': case 'clone': case 'promise': case 'exclude': case 'extract':
      case 'partial': case 'deepPartial': case 'required': return target;
      case 'unwrap': case 'innerType': case 'sourceType': case 'removeDefault': case 'removeCatch': return r.t === 'default' || r.t === 'catch' || r.t === 'array' ? make(r.of) : target;
      case 'strict': return rest('refuse');
      case 'strip': return rest('drop');
      case 'passthrough': case 'loose': return rest('keep');
      case 'catchall': return rest({ key: null, of: this.ruleOf(a, first, 'zod') });
      case 'extend': case 'safeExtend': case 'augment': return make(this.extended(a, r, first, 'zod'));
      case 'merge': {
        const other = this.ruleOf(a, first, 'zod');
        const joined = this.extended(a, r, first, 'zod');
        return make(other.t === 'object' ? this.onObject(joined, (o) => object(o, other.rest)) : joined);
      }
      case 'pick': return make(this.picked(a, r, first, true));
      case 'omit': return make(this.picked(a, r, first, false));
      case 'keyof': return make(r.t === 'object' && !r.open ? this.list(a, [...r.shape.keys()].map(lit), 'must be a name in the zod object') : unreadRule('zod keyof()'));
      case 'array': return make(array(r));
      case 'or': return make(oneOf([r, this.ruleOf(a, first, 'zod')]));
      case 'and': return make(both([r, this.ruleOf(a, first, 'zod')]));
      case 'default': case 'prefault': return make(fallback('default', r, first));
      case 'catch': return make(fallback('catch', r, first));
      case 'pipe': return make(pipe(r, this.ruleOf(a, first, 'zod')));
      case 'isOptional': case 'isNullable': return bool();
      default: return make(pipe(r, this.zodStep(a, key, args) ?? unreadRule(`zod ${key}()`)));
    }
  }

  // ----- values that the code makes itself ---------------------------------------------------------------

  // crypto, uuid, nanoid ...: only what is listed here is known to be a new value. Everything else goes the way of a
  // function that was not read: decrypted text is as open as any other.
  generate(a, fn, args, node, name = fn) {
    const { library } = this;
    const [first = UNDEF] = args;
    const key = fn.slice(fn.lastIndexOf('.') + 1);
    const generated = (what) => safe(unk(what), { form: 'generated', mask: T.WORD | C('-'), words: 1, why: `is generated by ${what}`, own: true });
    const bytes = () => {
      // randomBytes(16, (error, buffer) => ...)
      const done = args.find((v) => v.k === 'fn');
      const out = ext('buffer');
      if (done) library.callback(a, done, [unk('error'), out], node);
      return done ? UNDEF : out;
    };
    switch (key) {
      case 'createHash': case 'createHmac': return ext('hash');
      case 'hash': return args[2] ? library.extMethod(a, ext('hash'), 'digest', [args[2]], node, null) : library.extMethod(a, ext('hash'), 'digest', [lit('hex')], node, null);
      case 'randomBytes': case 'pseudoRandomBytes': case 'scryptSync': case 'pbkdf2Sync': case 'hkdfSync': case 'scrypt': case 'pbkdf2': case 'hkdf': case 'randomFillSync': return bytes();
      case 'randomInt': case 'version': case 'decodeTime': return NUM;
      case 'validate': return bool(a.factsOn(first, { ...FORMATS.uuid, why: 'is checked to be a UUID' }));
      case 'timingSafeEqual': case 'isCuid': return bool();
      case 'customAlphabet': return ext('fn', { name: 'nanoid.nanoid' });
      case 'monotonicFactory': case 'factory': return ext('fn', { name: 'ulid.ulid' });
      case 'init': return ext('fn', { name: 'cuid.createId' });
      case 'randomUUID': case 'v1': case 'v3': case 'v4': case 'v5': case 'v6': case 'v7': case 'uuid': case 'nanoid': case 'ulid': case 'cuid': case 'createId': case 'slug': case 'NIL': case 'MAX': return generated(`${key}()`);
      default: return library.unknownCall(a, name, args, node);
    }
  }

  // ----- validator ---------------------------------------------------------------------------------------

  // What validator.isX(value, ...args) says about the value. null: nothing.
  validatorRule(a, key, args, by = `validator.${key}()`) {
    const [first = UNDEF, second = UNDEF] = args;
    const why = `is checked with ${by}`;
    if (VALIDATOR_NUMBERS.test(key)) return checkRule({ ...NUMERIC_CHECK, why });
    if (key === 'isIn') {
      // An object allows its keys, a text every part of it.
      if (textOf(first) !== null) return checkRule({ ...constantsCheck([first.v], 'must be part of a fixed text'), fixed: false, words: Infinity });
      if (first.k === 'obj' && !first.rest) return this.list(a, [...first.props.keys()].map(lit), 'must be in the allowed values');
      return first.k === 'lit' ? null : this.list(a, this.elements(a, first), 'must be in the allowed values');
    }
    if (key === 'equals') return this.list(a, [first], 'must be equal to a fixed value');
    if (key === 'matches') return this.pattern(first, textOf(second));
    if (key === 'isWhitelisted') {
      const allowed = first.k === 'arr' ? a.constantsOf(a.elementOf(first))?.join('') : textOf(first);
      return allowed ? checkRule({ form: 'pattern', mask: C(allowed), words: allowed.includes(' ') ? Infinity : 1, dash: allowed.includes('-'), why }) : null;
    }
    if (key === 'isAlpha' || key === 'isAlphanumeric') {
      // The alphabets for Persian and Thai hold a quote or a space, and { ignore } allows more characters.
      const locale = textOf(first);
      if (first.k === 'lit' ? locale !== null && /^(?:fa|th)/.test(locale) : args.length > 0 && first.k !== 'obj') return null;
      const options = first.k === 'obj' ? first : second;
      const extra = options.k === 'obj' && !options.rest ? (options.props.has('ignore') ? textOf(a.getProp(options, 'ignore')) : '') : options.k === 'lit' ? '' : null;
      return extra === null ? null : checkRule({ form: 'pattern', mask: ALNUM | T.HIGH | C(extra), words: extra.includes(' ') ? Infinity : 1, dash: extra.includes('-'), why });
    }
    // Before version 13 isDate() asked Date.parse(), which skips every remark in brackets.
    if (key === 'isDate' && this.project.isOlder('validator', [13, 0, 0])) return null;
    return VALIDATOR_FORMATS[key] ? checkRule({ ...FORMATS[VALIDATOR_FORMATS[key]], why }) : null;
  }

  validatorCall(a, key, args, node) {
    const [value = UNDEF, ...options] = args;
    if (key === 'isEmpty') return bool();
    if (key.startsWith('is') || key === 'equals' || key === 'matches') {
      const r = this.validatorRule(a, key, options);
      return r ? this.passes(a, r, value, node) : bool();
    }
    if (key === 'toInt' || key === 'toFloat' || key === 'toBoolean') return a.toNumber(value, `is converted with validator.${key}()`);
    if (key === 'toDate') return ext('date', { base: value.k === 'lit' ? null : value });
    if (key === 'contains') return bool();
    if (key === 'whitelist' && textOf(options[0] ?? UNDEF) !== null && (value.k === 'src' || value.k === 'der' || value.k === 'safe')) return this.library.replaceCall(a, value, 'replace', [lit({ re: `[^${options[0].v}]`, flags: 'g' }), lit('')], node);
    return der(value, `validator.${key}`);
  }
}

module.exports = { Checks };
