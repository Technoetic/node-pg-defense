'use strict';

// Packages that check input, convert it, or make values of their own: zod, joi, yup, valibot, superstruct, typebox,
// JSON schemas (ajv), validator, date packages, crypto and packages for ids. guards.cjs knows which of these checks
// stand in front of a handler.
//
// A schema is a rule, a small object that nobody changes after it was made:
//   any      says nothing about the value
//   text     the value is a string: without a pattern that protects nothing, but it is no list
//   unread   this part of the schema was not understood: the value stays open and is worth a look
//   check    the value passes one check: some characters, or a list of constants
//   number, date, step, replace, transform, convert    the value is converted
//   refine   a function of the package looks at the value; rejects: its promise refuses only by being rejected
//   object, array, tuple, set, union, both, default, catch, lazy, pipe    made of other rules
// run() says what a value is after the rule accepted it, and collects what is then known about the input itself.
// Two rules decide every doubt: a result is never narrower than what the package really hands out, and what was
// not understood stays visible.

const T = require('./text-safety.cjs');
const { Cell, UNDEF, NUM, EMPTY, lit, bool, unk, obj, arr, setOf, ext, der, safe, union, nextSerial, strongest } = require('./values.cjs');
const { originOf, NUMERIC_CHECK, constantsCheck, meet } = require('./interp.cjs');

const DEPTH = 16; // schemas inside schemas
const PARTS = 600; // parts of a schema that are applied to one value
const FACTS = 200; // what one check can say about its input
const TEXTS = 40; // parts of its input that one check knows to be no list
const LINKS = 60; // calls in one chain: string().min(1).max(9)...
const VALUES = 4000; // constants in one chain: valid('a', 'b', ...)
const NEVER = { k: 'never' };
const HEX = T.HEX;
const ALNUM = T.LETTER | T.DIGIT;
const C = T.charsOf;

// ----- rules -----------------------------------------------------------------------------------------------

const CHANGES = new Set(['transform', 'catch', 'unread', 'convert']);
const rule = (t, data, parts = EMPTY) => ({ t, ...data, changes: CHANGES.has(t) || parts.some((p) => p.changes) });
const ANY = rule('any');
const TEXT = rule('text');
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
    case 'un': {
      const each = union(v.vs.map((x) => settle(a, x, facts, depth + 1)));
      // default('name').isIn([...]) looks at what default() made: the value of the sender or the constant.
      const { k, check } = a.withFacts(facts, v);
      return k === 'safe' ? safe(each, check) : each;
    }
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
// A list of errors, which is empty when the check passed. failed: what is known when it is not empty.
const problems = (facts, failed = EMPTY) => ext('problems', { name: 'the errors of a check', key: fresh(), facts, failed });
// What validationResult() gives: an object around the list, which has no length. fields: what is known about each field.
const checkResult = (fields, failed = EMPTY) => ext('check-result', { name: 'the errors of a check', key: fresh(), fields, facts: fields.flatMap((x) => x.facts), failed });
const countOf = (facts, failed = EMPTY) => ({ k: 'num', of: null, zero: facts, more: failed, t: failed, f: facts });
// if (errors.length > 0), if (errors.length === 0): what is known when the list of errors is empty.
function compareCount(op, a, b) {
  const [count, n] = a.zero ? [a, b] : [b, a];
  if (n.k !== 'lit' || typeof n.v !== 'number') return bool();
  const turned = a.zero ? op : { '<': '>', '>': '<', '<=': '>=', '>=': '<=' }[op] ?? op;
  const holds = (x) => (turned === '<' ? x < n.v : turned === '>' ? x > n.v : turned === '<=' ? x <= n.v : turned === '>=' ? x >= n.v : (x === n.v) === (turned[0] === '='));
  const only = (want) => holds(0) === want && [1, 2, 1e9].every((x) => holds(x) !== want);
  return only(true) ? bool(count.zero, count.more) : only(false) ? bool(count.more, count.zero) : bool();
}
// ({ value }) => ...: some functions get the value in an object.
const payload = (value, issues) => obj(new Map([['value', new Cell(value)], ['issues', new Cell(issues)]]), value.k === 'obj' ? unk('the input') : value);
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
const isFalse = (v) => v?.k === 'lit' && v.v === false;
const isNo = (v) => v?.k === 'lit' && !v.v;
// A constant that is no text, or an empty one.
const isHarmless = (v) => v.k === 'lit' && (typeof v.v !== 'string' || v.v === '') && !patternIn(v);
const textOf = (v) => (v?.k === 'lit' && typeof v.v === 'string' ? v.v : null);
const patternIn = (v) => (v.k === 'lit' && v.v && typeof v.v === 'object' && v.v.re !== undefined ? v.v : null);
const flat = (args) => args.flatMap((v) => (v.k === 'arr' ? [...v.items, ...(v.rest ? [v.rest] : [])] : [v]));
const context = (node, more) => ({ strict: true, cast: false, unknown: null, node, facts: [], budget: { left: PARTS }, ...more });
function learn(c, facts) {
  for (const f of facts) if (c.facts.length - (c.facts.texts ?? 0) < FACTS) c.facts.push(f);
}

// ctx.addIssue(), issues.push(): the value is refused.
const REFUSES = /^(?:addIssues?|push|report|fail)$/;
// helpers.error(), this.createError(): this only makes the error. The value is refused when the function returns it.
const MAKES_ERROR = /^(?:error|message|createError)$/;
const isRefusal = (v) => (v.k === 'ext' && v.role === 'refusal') || (v.k === 'un' && v.vs.every(isRefusal));

// Methods that do not change which characters a value can hold.
const JOI_QUIET = new Set(['min', 'max', 'length', 'email', 'uri', 'ip', 'hostname', 'domain', 'creditCard', 'dataUri', 'required', 'optional', 'exist', 'presence', 'forbidden', 'strip', 'label', 'description', 'note', 'tag', 'tags', 'meta', 'example', 'unit', 'message', 'messages', 'error', 'warning', 'warn', 'rule', 'ruleset', '$', 'keep', 'id', 'shared', 'result', 'precision', 'integer', 'positive', 'negative', 'multiple', 'port', 'greater', 'less', 'sign', 'unsafe', 'sparse', 'single', 'unique', 'sort', 'has', 'encoding', 'and', 'or', 'xor', 'oxor', 'nand', 'with', 'without', 'assert', 'instance', 'ref', 'schema', 'empty', 'strict', 'invalid', 'disallow', 'not', 'truthy', 'falsy', 'sensitive', 'match', 'arity', 'minArity', 'maxArity', 'tailor']);
const YUP_QUIET = new Set(['min', 'max', 'length', 'email', 'url', 'cuid', 'required', 'notRequired', 'nullable', 'nonNullable', 'nullish', 'optional', 'defined', 'strip', 'strict', 'label', 'meta', 'typeError', 'integer', 'positive', 'negative', 'moreThan', 'lessThan', 'truncate', 'round', 'ensure', 'compact', 'clone', 'isTrue', 'isFalse', 'notOneOf', 'partial', 'deepPartial', 'unknown']);
const VALIBOT_QUIET = /^(?:file|blob|function|promise|symbol|(?:min|max|not|gt|lt)(?:Value|Length|Size|Bytes|Graphemes|Words|Entries)?|value|length|size|bytes|graphemes|words|entries|nonEmpty|empty|email|rfcEmail|url|emoji|bic|creditCard|ip|ipv6|includes|excludes|startsWith|endsWith|integer|finite|safeInteger|multipleOf|mimeType|everyItem|someItem|checkItems|none|sortItems|filterItems|findItem|brand|flavor|readonly|description|title|metadata|examples|args|returns|parseJson|stringifyJson)$/;
const JSON_NUMBERS = new Set(['integer', 'number', 'boolean']);
const DATE_LIBS = new Map([['dayjs', 'dayjs'], ['moment', 'moment'], ['moment-timezone', 'moment'], ['luxon', 'luxon'], ['date-fns', 'date-fns'], ['date-fns-tz', 'date-fns']]);
const DATE_PARTS = /^(?:(?:milli)?seconds?|minutes?|hours?|days?|dates?|weekday|isoWeekday|dayOfYear|weeks?|isoWeeks?|months?|quarters?|years?|weekYear|isoWeekYear)$/;
const OUTSIDE = new Set(['src', 'der', 'safe', 'unk', 'text']);
// What a chain of joi or yup says before anything was called.
const CHAIN = { core: ANY, steps: EMPTY, checks: EMPTY, only: null, allow: EMPTY, after: EMPTY, whens: EMPTY, options: null };

// concat() and when(): what both chains say. Values of valid() add up.
function mergedChain(x, y) {
  let { core } = y;
  if (core.t === 'any') core = x.core;
  else if (core.t === 'object' && x.core.t === 'object') {
    const shape = new Map(x.core.shape);
    for (const [key, r] of core.shape) shape.set(key, shape.has(key) ? oneOf([shape.get(key), r]) : r);
    core = object({ shape, open: x.core.open ?? core.open }, x.core.rest === core.rest || (core.rest === 'keep' && !core.shape.size) ? x.core.rest : 'keep');
  } else if (core.t === 'array' && x.core.t === 'array') core = core.of.t === 'any' ? x.core : x.core.of.t === 'any' ? core : array(oneOf([x.core.of, core.of]));
  const out = { ...x, ...y, core };
  for (const key of ['steps', 'checks', 'allow', 'after', 'whens']) out[key] = [...x[key], ...y[key]];
  out.only = x.only || y.only ? [...(x.only ?? EMPTY), ...(y.only ?? EMPTY)] : null;
  out.options = { ...x.options, ...y.options };
  out.raw = x.raw || y.raw;
  out.insensitive = x.insensitive || y.insensitive;
  return out;
}

const LIBS = new Map(Object.entries({
  zod: 'zod', 'zod/v4': 'zod', 'zod/v3': 'zod', 'zod/mini': 'zod', 'zod/v4-mini': 'zod', '@zod/mini': 'zod', joi: 'joi', '@hapi/joi': 'joi', yup: 'yup', valibot: 'valibot', superstruct: 'superstruct', '@sinclair/typebox': 'typebox', typebox: 'typebox',
}));
const HOME = { zod: 'z', joi: 'Joi', typebox: 'Type' };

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
    if (name === 'ajv' || /^ajv\/dist\/20\d\d(?:\.js)?$/.test(name)) return isDefault || /^Ajv(?:20\d\d)?$/.test(key) ? ext('class', { of: 'ajv', lib: 'ajv', name: 'Ajv' }) : null;
    if (/^ajv-(?:formats|errors|keywords)$/.test(name)) return ext('schema-fn', { lib: 'same', fn: name, name });
    if (/^(?:@sinclair\/)?typebox\/(?:value|compiler|compile)$/.test(name)) {
      const ns = { lib: 'typebox', name: 'typebox', tools: true };
      return key === 'Value' || key === 'TypeCompiler' || isDefault ? ext('schema-lib', ns) : ext('schema-fn', { lib: 'typebox', fn: key, ns, name: 'typebox.' + key });
    }
    const dates = DATE_LIBS.get(name);
    if (dates === 'date-fns') return isDefault ? null : ext('date-lib', { lib: dates, fn: key, name: 'date-fns.' + key });
    if (dates) return ext('date-lib', { lib: dates, fn: isDefault ? dates : key, name: isDefault ? dates : `${dates}.${key}` });
    const oneDate = /^date-fns(?:-tz)?\/(?:esm\/)?([a-z]\w+)(?:\/index(?:\.js)?)?$/.exec(name);
    if (oneDate && !/^(?:fp|locale|constants|esm)$/.test(oneDate[1])) return ext('date-lib', { lib: 'date-fns', fn: oneDate[1], name: 'date-fns.' + oneDate[1] });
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
      case 'problems':
        if (key === 'length') return countOf(v.facts, v.failed);
        return /^(?:\d+|\[\])$/.test(key) ? ext('problem', { name: v.name, key: v.key, f: v.facts }) : unk(`${key} of a list of errors`);
      case 'check-result': return key === 'errors' ? problems(v.facts, v.failed) : unk(`${key} of validationResult()`);
      case 'errors-by-field': {
        const facts = v.fields.filter((x) => x.field === key).flatMap((x) => x.facts);
        return facts.length ? problem(facts) : unk('the errors of a field');
      }
      case 'checker': return key === 'errors' && v.errors ? a.read(v.errors) : unk(`${v.name} ${key}`);
      case 'ajv': return unk(`ajv ${key}`);
      case 'date-lib': return ext('date-lib', { lib: v.lib, fn: key, name: `${v.name}.${key}` });
      case 'date':
        if (!v.lib) return undefined;
        if (key === 'isValid') return bool();
        return DATE_PARTS.test(key) || /^(?:weekNumber|ordinal|offset|daysInMonth|ts)$/.test(key) ? NUM : unread(v.base ?? unk('date'), `${v.lib} ${key}`);
      case 'issues':
        if (key === 'issues' && !v.stops) return ext('issues', { name: v.name });
        if (this.refusal(v, key)) return ext('issues', { name: v.name, fn: key, stops: v.stops });
        // The request, the object around the value, options: whatever a function reads there can be missing.
        return a.known(a.child((v.around ??= unk('the context of a check')), key));
      default: return undefined;
    }
  }

  // What a function of the context does to the value. null: nothing that is known.
  refusal(v, key) {
    if ((v.stops ?? MAKES_ERROR).test(key)) return ext('refusal', { name: 'an error of the check', key: fresh() });
    return !v.stops && REFUSES.test(key) ? NEVER : null;
  }

  // target.key(args). undefined: not a call of this file.
  method(a, target, key, args, node) {
    if (target.k !== 'ext') return undefined;
    switch (target.role) {
      case 'schema-lib': return this.factory(a, target, key, args, node);
      case 'schema': return this.schemaMethod(a, target, key, args, node);
      case 'issues': return this.refusal(target, key) ?? unk(`${key}() of the check`);
      case 'problems': return key === 'First' ? problem(target.facts) : undefined;
      case 'check-result':
        if (key === 'isEmpty') return bool(target.facts, target.failed);
        if (key === 'throw') {
          a.addFacts(target.facts);
          return UNDEF;
        }
        return key === 'array' ? problems(target.facts, target.failed) : key === 'formatWith' ? target : key === 'mapped' ? ext('errors-by-field', { name: target.name, key: fresh(), fields: target.fields }) : undefined;
      case 'checker':
        if (key === 'Check') return this.passes(a, target.s, args[0] ?? UNDEF, node);
        if (key === 'Decode' || key === 'Parse') return this.must(a, target.s, args[0] ?? UNDEF, node);
        return key === 'Errors' ? problems(this.passes(a, target.s, args[0] ?? UNDEF, node).t) : undefined;
      case 'ajv': return this.ajvMethod(a, target, key, args, node);
      case 'date-lib': return this.dateCall(a, target.lib, key, args, node);
      case 'date': return target.lib ? this.dateMethod(a, target, key, args) : undefined;
      default: return undefined;
    }
  }

  call(a, fn, args, node) {
    switch (fn.role) {
      case 'schema-fn': return this.factory(a, fn.ns ?? fn, fn.fn, args, node);
      case 'bound': return this.method(a, fn.of, fn.does, args, node);
      case 'issues': return this.refusal(fn, fn.fn ?? '') ?? unk('the check');
      case 'module': {
        if (/^(?:uuid|nanoid|cuid)$/.test(fn.name)) return this.generate(a, `${fn.name}.${fn.name}`, args, node);
        const main = this.packageValue(fn.name, 'default');
        return main?.k === 'ext' && main.role !== 'module' && main.role !== 'fn' ? this.call(a, main, args, node) : undefined;
      }
      case 'class': return fn.of === 'ajv' ? this.ajv(a, args[0]) : undefined;
      case 'checker': {
        const out = this.passes(a, fn.s, args[0] ?? UNDEF, node);
        if (fn.errors) a.write(fn.errors, problem(out.t));
        return out;
      }
      case 'date-lib': return this.dateCall(a, fn.lib, fn.fn, args, node);
      default: return undefined;
    }
  }

  construct(a, cls, args) {
    if (cls.role === 'module') cls = this.packageValue(cls.name, 'default') ?? cls;
    return cls.role === 'class' && cls.of === 'ajv' ? this.ajv(a, args[0]) : undefined;
  }

  factory(a, ns, key, args, node) {
    switch (ns.lib) {
      case 'zod': return this.zod(a, ns, key, args, node);
      case 'joi': return this.joi(a, ns, key, args, node);
      case 'yup': return this.yup(a, ns, key, args);
      case 'valibot': return this.valibot(a, ns, key, args, node);
      case 'superstruct': return this.superstruct(a, ns, key, args, node);
      case 'typebox': return this.typebox(a, ns, key, args, node);
      case 'same': return args[0] ?? UNDEF; // addFormats(ajv)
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
    if (r.t === 'text') {
      if ((c.facts.texts ??= 0) < TEXTS) {
        const facts = a.noList(value);
        c.facts.texts += facts.length;
        c.facts.push(...facts);
      }
      return value;
    }
    a.step();
    if (depth > DEPTH || --c.budget.left < 0) return unread(value, 'a deep schema');
    const inner = (part, v, more) => this.run(a, part, v, more ? { ...c, ...more } : c, depth + 1);
    switch (r.t) {
      case 'unread':
        learn(c, a.factsOn(value, { weak: `is checked by a schema with a part that was not read (${r.what})`, unread: true }));
        return c.strict ? unread(value, r.what) : value;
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
        const issues = ext('issues', { name: 'the check', stops: r.stops });
        const { out, facts } = this.ask(a, r.fn, r.payload ? [payload(value, issues)] : [value, r.original ? value : issues], c.node, null, c.facts);
        if (out.k === 'never') return NEVER;
        learn(c, facts);
        const result = r.keep ? this.orSame(a, out, value) : out;
        return c.strict ? result : this.later(a, r, value, result, c);
      }
      case 'refine': {
        if (c.cast) return value;
        if (!isFunction(r.fn)) return unread(value, 'a function of the schema');
        const issues = ext('issues', { name: 'the check' });
        const { out, given, facts } = this.ask(a, r.fn, r.payload ? [payload(value, issues)] : [value, issues], c.node, issues, c.facts);
        const yes = r.quiet ? facts : [...facts, ...a.truth(r.rejects ? given : out).t];
        learn(c, yes);
        return c.strict ? settle(a, value, yes) : value;
      }
      case 'raw': {
        const mine = { ...c, facts: [] };
        this.run(a, r.of, value, mine, depth + 1);
        learn(c, mine.facts);
        return c.strict ? settle(a, value, mine.facts) : value;
      }
      case 'convert':
        // This conversion happens in any case, also when a check before it failed.
        if (r.check) return safe(value, r.check);
        if (r.of) return this.run(a, r.of, value, { ...c, strict: true, facts: [] }, depth + 1);
        if (r.to === 'date') return value.k === 'ext' && value.role === 'date' ? value : ext('date', { base: value.k === 'lit' ? null : value });
        return r.to === 'number' ? a.toNumber(value, r.why) : value.k === 'lit' ? value : der(value, r.why);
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
    const rest = c.unknown && r.rest === c.unknown.from && r.shape.size ? c.unknown.to : r.rest;
    if (r.open) a.copyInto(out, unread(value, r.open));
    else if (rest === 'keep') a.copyInto(out, value);
    else if (typeof rest === 'object') this.runOthers(a, rest, value, out, c, depth, r.shape.size > 0);
    else {
      const names = () => constantsCheck([...r.shape.keys()], 'must be a name in the schema');
      const open = openPart(value);
      if (rest === 'refuse' && open === value) learn(c, a.factsOn(a.keyOf(value), names()));
      if (rest === 'refuse' && !c.strict) a.copyInto(out, value);
      // The result loses the other names, the input keeps them.
      else if (!c.strict && open) this.apart(a, out, value, a.keyOf(open), (k) => a.getProp(open, k), (name) => learn(c, [[name, names()]]));
    }
    for (const [key, part] of r.shape) out.props.set(key, new Cell(this.run(a, part, a.getProp(value, key), c, depth + 1)));
    return out;
  }

  // The keys that a schema does not name but describes: record(), catchall(), additionalProperties: { ... }.
  runOthers(a, { key, of: rest }, value, out, c, depth, named) {
    const of = rest.t === 'text' ? ANY : rest;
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
      if (key) run(key, a.keyOf(open), c);
      run(of, a.getProp(open, '[]'), named ? { ...c, facts: [] } : c);
      // What the check says about the unnamed parts holds for this result: each of them is the same value here.
      const got = run(of, der(a.getProp(open, '[]'), 'part ' + fresh()), c);
      this.apart(a, out, value, a.keyOf(open), () => got, key ? (name) => run(key, name, c) : null);
    }
    if (value.k !== 'obj') return;
    if (value.props.size > 200) a.copyInto(out, unread(value, 'a large object'));
    for (const [name, cell] of [...value.props].slice(0, 200)) out.props.set(name, new Cell(run(of, a.read(cell), c)));
  }

  // The parts of a result under names that are not listed. They are values of their own, so that what is known about
  // them is not said about the input.
  apart(a, out, value, names, part, tell) {
    const name = der(names, 'part ' + fresh());
    if (tell) tell(name);
    const all = der(value, 'part ' + fresh());
    all.kids = new Parts((k) => (k === '(key)' ? name : part(k)));
    a.copyInto(out, all);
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
  // check ends the code is decided where the schema is used. known: what the schema has found out before. given: the
  // result before anybody waited for it.
  ask(a, fn, args, node, self = null, known = EMPTY) {
    const before = a.facts;
    try {
      a.addFacts(known.filter(([, check]) => check.form === 'no list'));
      const saved = a.facts;
      let out = fn.k === 'fn' ? a.call(fn, fn.self ?? self ?? UNDEF, args, node, { ends: (r) => this.refused(a, r) }) : this.library.callback(a, fn, args, node);
      const given = out;
      // An async function: the packages wait for it.
      if (a.settle) out = a.settle(out);
      const end = { v: out, facts: a.facts };
      out = this.refused(a, end) ? NEVER : end.v;
      a.facts = end.facts;
      if (out.k === 'un' && out.vs.some((v) => v.k === 'never')) out = union(out.vs.filter((v) => v.k !== 'never'));
      return { out, given, facts: a.factsSince(a.facts, saved) };
    } finally {
      a.facts = before;
    }
  }

  // Whether the function refuses the value where it ends like this. After ok ? value : helpers.error('...') only the
  // way on which it does not is left.
  refused(a, end) {
    if (isRefusal(end.v)) return true;
    if (end.v.k !== 'un' || !end.v.vs.some(isRefusal)) return false;
    const { value, after } = a.outcome((end.v.ways ?? end.v.vs.map((v) => ({ v, facts: EMPTY }))).filter((w) => !isRefusal(w.v)));
    if (value.k === 'never') return true;
    const saved = a.facts;
    a.facts = end.facts;
    a.addFacts(after);
    end.v = a.known(value);
    end.facts = a.facts;
    a.facts = saved;
    return false;
  }

  // external() of joi keeps the value where the function returns nothing.
  orSame(a, out, value) {
    const isNothing = (v) => v.k === 'lit' && v.v === undefined;
    if (isNothing(out)) return value;
    if (out.k !== 'un' || !out.vs.some(isNothing)) return out;
    return a.oneOf((out.ways ?? out.vs.map((v) => ({ v, facts: EMPTY }))).map((w) => (isNothing(w.v) ? { v: a.withFacts(w.facts, value), facts: w.facts } : w)));
  }

  // joi hands out a value also when a check failed. What a function of the schema made is such a value: it gets an
  // object of its own, and what is known about it holds after the code has looked at the error.
  later(a, r, value, result, c, i = 0) {
    if (result.k === 'un') return union(result.vs.map((v, n) => this.later(a, r, value, v, c, n + 1)));
    if (result === value || result.k === 'lit' || result.k === 'unk' || result.k === 'bool' || result.k === 'obj' || result.k === 'arr') return result;
    r.id ??= nextSerial();
    const out = der(value, 'converted', { key: `${r.id}/${i}` });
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
    if (more?.async) return this.arrives(a, out, c.facts);
    a.addFacts(c.facts);
    return out;
  }

  // hidden: nothing of the result can be read from the promise.
  arrives(a, out, facts, hidden = false) {
    if (a.promised) return a.promised(out, facts, hidden);
    a.addFacts(facts);
    return out;
  }

  // joi hands back { value, error }: the value is there also when the check failed.
  loose(a, r, value, node, more, done = null) {
    const c = context(node, { strict: false, ...more });
    const out = this.run(a, r, value, c);
    if (done) {
      this.library.callback(a, done, [problem(c.facts), out], node);
      return UNDEF;
    }
    return obj(new Map([['value', new Cell(out)], ['error', new Cell(problem(c.facts))], ['warning', new Cell(unk('a warning'))]]));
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
    const result = obj(new Map([[names.ok, new Cell(bool(c.facts))], [names.value, new Cell(out)], [names.error, new Cell(problem(c.facts))]]));
    return more?.async ? this.arrives(a, result, EMPTY, true) : result;
  }

  // ----- reading schemas ---------------------------------------------------------------------------------

  ruleOf(a, v, lib) {
    if (lib === 'joi') return this.joiRule(a, v);
    if (v?.k === 'ext' && v.role === 'schema') return v.s;
    if (v?.k === 'un') {
      const list = v.vs.filter((x) => !(x.k === 'lit' && (x.v === undefined || x.v === null)));
      if (list.length > 1 && list.length <= 24) return oneOf(list.map((x) => this.ruleOf(a, x, lib)));
      if (list.length === 1) return this.ruleOf(a, list[0], lib);
    }
    return unreadRule('a schema');
  }

  shapeOf(a, v, lib, depth = 0) {
    const read = typeof lib === 'function' ? lib : lib === 'joi' ? (x) => this.joiRule(a, x, depth) : (x) => this.ruleOf(a, x, lib);
    if (v.k === 'lit' && v.v === undefined) return NO_SHAPE;
    if (v.k !== 'obj') return { shape: new Map(), open: 'a schema' };
    const shape = new Map();
    for (const [key, cell] of v.props) {
      if (shape.size >= 400) return { shape, open: 'a large schema' };
      shape.set(key, read(a.read(cell)));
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
      case 'object': return object(this.shapeOf(a, first, lib), lib !== 'superstruct' ? 'drop' : first.k === 'lit' ? 'keep' : 'refuse');
      case 'strictObject': return object(this.shapeOf(a, first, lib), 'refuse');
      case 'looseObject':
      case 'type': return object(this.shapeOf(a, first, lib), 'keep');
      case 'objectWithRest': return object(this.shapeOf(a, first, lib), { key: null, of: one(second) });
      case 'string': return TEXT;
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
      case 'joi': return this.joiMethod(a, target, key, args, node);
      case 'yup': return this.yupMethod(a, target, key, args, node);
      case 'valibot': return key === 'parse' ? this.must(a, target.s, args[0] ?? UNDEF, node) : undefined;
      case 'superstruct': return /^(?:create|mask|assert|is|validate)$/.test(key) ? this.superstruct(a, null, key, [args[0] ?? UNDEF, target], node) : undefined;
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
      return make(key === 'date' ? date(false) : key === 'string' ? step('toString') : unreadRule(`zod coerce.${key}()`));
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
      case 'safeParse': case 'safeParseAsync': case 'spa': case 'safeDecode': case 'safeDecodeAsync': return this.tried(a, r, first, node, { ok: 'success', value: 'data', error: 'error' }, { async: key === 'spa' || key.endsWith('Async') });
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

  // ----- joi and yup --------------------------------------------------------------------------------------

  // These packages collect what a chain says, and the order of the calls does not matter to them.
  // core: the type; steps: conversions; checks: what a value must pass; only: the values of valid() and oneOf();
  // allow: values that pass without the checks; after: what stands around all of it, default() for example;
  // whens: for each when() the chains of which one is added.
  chain(a, lib, more) {
    let rec = { ...CHAIN, ...more };
    if (rec.steps.length + rec.checks.length + rec.after.length + rec.whens.length > LINKS || (rec.only?.length ?? 0) + rec.allow.length > VALUES) rec = { ...CHAIN, core: unreadRule('a long schema') };
    const out = this.schema(lib, null, { rec });
    // Made when somebody asks for it: most links of a chain are only a step to the next one.
    let made = null;
    Object.defineProperty(out, 's', { get: () => (made ??= this.joined(a, lib, rec)) });
    return out;
  }

  joined(a, lib, rec) {
    let ways = [rec];
    for (const options of rec.whens) {
      if (ways.length * options.length > 16 || options.some((x) => x?.whens.length)) return unreadRule('a schema with many conditions');
      ways = ways.flatMap((w) => options.map((x) => (x ? mergedChain(w, x) : w)));
    }
    return oneOf(ways.map((w) => {
      // valid() of joi lets its values pass without the other checks; yup runs them as well.
      const list = w.only ? [this.listOf(a, w, [...w.only, ...w.allow]), ...(lib === 'joi' ? EMPTY : w.checks)] : w.checks;
      let s = pipe(w.core, ...w.steps, ...list);
      const more = w.only ? EMPTY : w.allow.filter((v) => !isHarmless(v));
      if (more.length) s = oneOf([this.listOf(a, w, more), s]);
      if (w.raw) s = rule('raw', { of: s }, [s]);
      return w.after.reduce((r, wrap) => wrap(r), s);
    }));
  }

  listOf(a, { insensitive }, values) {
    const why = 'must be one of the values in the schema';
    if (!insensitive) return this.list(a, values, why);
    const s = this.list(a, values.flatMap((v) => (textOf(v) === null ? [v] : [lit(v.v.toLowerCase()), lit(v.v.toUpperCase())])), why);
    return s.t === 'check' ? checkRule({ ...s.check, values: undefined }) : s;
  }

  // What stands where joi wants a schema: a schema, a constant, a pattern, a list of choices, an object of keys.
  joiRule(a, v, depth = 0) {
    if (v.k === 'ext' && v.role === 'schema') return v.s;
    if (depth > DEPTH) return unreadRule('a deep schema');
    if (v.k === 'un') return v.vs.length > 24 ? unreadRule('a schema') : oneOf(v.vs.map((x) => this.joiRule(a, x, depth + 1)));
    if (v.k === 'lit') return v.v === undefined ? ANY : patternIn(v) ? this.pattern(v) : this.list(a, [v], 'must be the value in the schema');
    if (v.k === 'arr' && !v.rest) return v.items.length > 24 ? unreadRule('a long list of schemas') : oneOf(v.items.map((x) => this.joiRule(a, x, depth + 1)));
    if (v.k === 'obj') return object(this.shapeOf(a, v, 'joi', depth + 1), 'refuse');
    return unreadRule('a schema');
  }

  joiOptions(a, v) {
    if (v.k === 'lit' || v.k === 'fn') return {};
    if (v.k !== 'obj' || v.rest) return { unknown: { from: 'refuse', to: 'keep' } };
    const strip = a.getProp(v, 'stripUnknown');
    if (isTrue(strip) || (strip.k === 'obj' && isTrue(a.getProp(strip, 'objects')))) return { unknown: { from: 'refuse', to: 'drop' } };
    const allow = a.getProp(v, 'allowUnknown');
    return isNo(allow) && isNo(strip) ? {} : { unknown: { from: 'refuse', to: 'keep' } };
  }

  joi(a, ns, key, args, node) {
    const [first = UNDEF, second = UNDEF] = args;
    const make = (core, more) => this.chain(a, 'joi', { core, ...more });
    switch (key) {
      case 'string': return make(TEXT);
      case 'any': case 'binary': case 'func': case 'function': case 'symbol': return make(ANY);
      case 'number': case 'boolean': case 'bool': return make(number('is converted or checked by joi'));
      case 'date': return make(date(false));
      case 'object': return make(first.k === 'lit' ? object(NO_SHAPE, 'keep') : object(this.shapeOf(a, first, 'joi'), 'refuse'));
      case 'array': return make(array(ANY), { items: EMPTY });
      case 'alternatives': case 'alt': return make(args.length ? oneOf(flat(args).map((v) => this.joiRule(a, v))) : ANY, { choices: args.length ? flat(args) : EMPTY });
      case 'ref': case 'in': case 'x': case 'expression': case 'override': return ext('schema-ref', { name: 'joi.ref' });
      case 'defaults': case 'extend': case 'types': return ext('schema-lib', { lib: 'joi', name: 'joi' });
      case 'compile': case 'build': return this.schema('joi', this.joiRule(a, first), { rec: null });
      case 'attempt': return this.must(a, this.joiRule(a, second), first, node, this.joiOptions(a, args[3] ?? args[2] ?? UNDEF));
      case 'assert':
        this.must(a, this.joiRule(a, second), first, node, this.joiOptions(a, args[3] ?? args[2] ?? UNDEF));
        return UNDEF;
      case 'validate': return this.loose(a, this.joiRule(a, second), first, node, this.joiOptions(a, args[2] ?? UNDEF), args.find((v, i) => i > 1 && v.k === 'fn'));
      case 'isSchema': case 'isError': case 'isRef': case 'isExpression': return bool();
      case 'link': return make(unreadRule('joi link()'));
      default: return this.joiMethod(a, make(ANY), key, args, node);
    }
  }

  joiMethod(a, target, key, args, node) {
    const [first = UNDEF, second = UNDEF] = args;
    const s = target.s;
    switch (key) {
      case 'validate': return this.loose(a, s, first, node, { ...target.rec?.options, ...this.joiOptions(a, second) }, args.find((v, i) => i > 0 && v.k === 'fn'));
      case 'validateAsync': return this.must(a, s, first, node, { ...target.rec?.options, ...this.joiOptions(a, second), async: true });
      case 'describe': case 'type': return unk(`joi ${key}()`);
      default:
    }
    const rec = target.rec ?? { ...CHAIN, core: s };
    const make = (more) => this.chain(a, 'joi', { ...rec, ...more });
    const step1 = (r) => make({ steps: [...rec.steps, r] });
    const check = (r) => make({ checks: [...rec.checks, r] });
    // It may also add to the values of valid().
    const open = (what) => make({ after: [...rec.after, (r) => oneOf([r, unreadRule(what)])] });
    const onKeys = (change) => make({ core: this.onObject(rec.core.t === 'any' ? object(NO_SHAPE, 'keep') : rec.core, change) });
    switch (key) {
      case 'valid': case 'equal': return make({ only: [...(rec.only ?? EMPTY), ...flat(args)] });
      case 'only': return isFalse(first) ? make({ only: null, allow: [...rec.allow, ...(rec.only ?? EMPTY)] }) : make({ only: rec.only ?? EMPTY });
      case 'allow': return make({ allow: [...rec.allow, ...flat(args)] });
      case 'insensitive': return isFalse(first) ? target : make({ insensitive: true });
      case 'pattern': case 'regex': {
        if (rec.core.t === 'object') {
          const names = patternIn(first) ? this.pattern(first) : this.joiRule(a, first);
          return onKeys((o) => object(o, o.rest === 'refuse' || (o.rest === 'keep' && !o.shape.size && !rec.loose) ? { key: names, of: this.joiRule(a, second) } : 'keep'));
        }
        const inverted = second.k === 'obj' && !isNo(a.getProp(second, 'invert'));
        return check(inverted || (second.k !== 'obj' && second.k !== 'lit') ? ANY : this.pattern(first));
      }
      case 'trim': case 'normalize': return isFalse(first) ? target : step1(step(key));
      case 'lowercase': return step1(step('toLowerCase'));
      case 'uppercase': return step1(step('toUpperCase'));
      case 'case': return target;
      case 'truncate': return step1(step('slice'));
      case 'replace': return step1(rule('replace', { from: first, by: second }));
      case 'custom': case 'external': return check(transform(first, true));
      case 'iso': case 'timestamp': return rec.core.t === 'date' ? make({ core: date(true) }) : target;
      case 'raw': return isFalse(first) ? target : make({ raw: true });
      case 'default': return make({ after: [...rec.after, (r) => fallback('default', r, first)] });
      case 'failover': return make({ after: [...rec.after, (r) => fallback('catch', r, first)] });
      case 'keys':
      case 'append': {
        if (first.k === 'lit') return key === 'keys' ? make({ core: object(NO_SHAPE, 'keep') }) : target;
        const { core } = rec;
        return make({ core: this.extended(a, core.t !== 'any' && (core.t !== 'object' || core.shape.size) ? core : object(NO_SHAPE, rec.loose ? 'keep' : typeof core.rest === 'object' ? core.rest : 'refuse'), first, 'joi') });
      }
      case 'unknown': return make({ core: this.onObject(rec.core.t === 'any' ? object(NO_SHAPE, 'keep') : rec.core, (o) => object(o, isFalse(first) ? 'refuse' : 'keep')), loose: !isFalse(first) });
      case 'rename': return onKeys((o) => object({ shape: o.shape, open: 'a renamed key' }, o.rest));
      case 'items': {
        const items = [...(rec.items ?? EMPTY), ...flat(args).map((v) => this.joiRule(a, v))];
        return make({ items, core: array(oneOf(items)) });
      }
      case 'ordered': return make({ core: array(oneOf([rec.core.of ?? ANY, ...flat(args).map((v) => this.joiRule(a, v))])) });
      case 'try': {
        const choices = [...(rec.choices ?? EMPTY), ...flat(args)];
        return make({ choices, core: oneOf(choices.map((v) => this.joiRule(a, v))) });
      }
      case 'conditional': case 'when': {
        const options = this.cases(a, [first, second].find((v) => v.k === 'obj') ?? UNDEF);
        if (!options) return open(`joi ${key}()`);
        if (key === 'conditional') return make({ core: oneOf(options.map((v) => (v ? this.joiRule(a, v) : ANY))) });
        return make({ whens: [...rec.whens, options.map((v) => (v ? this.chainOf(v, () => this.joiRule(a, v)) : null))] });
      }
      case 'concat': return isSchema(first) && first.rec ? make(mergedChain(rec, first.rec)) : open('joi concat()');
      case 'options': case 'prefs': case 'preferences': return make({ options: { ...rec.options, ...this.joiOptions(a, first) } });
      case 'extract': return rec.core.t === 'object' && textOf(first) !== null && rec.core.shape.has(first.v) ? this.schema('joi', rec.core.shape.get(first.v), { rec: null }) : this.schema('joi', unreadRule('joi extract()'), { rec: null });
      case 'cast': return textOf(first) === 'string' || isFalse(first) ? target : open('joi cast()');
      default:
        if (JOI_FORMATS[key]) return check(format(JOI_FORMATS[key], `joi ${key}()`));
        return JOI_QUIET.has(key) ? target : open(`joi ${key}()`);
    }
  }

  // { is, then, otherwise } or { switch: [{ is, then }, ...], otherwise }: the schemas of which one is used, null for
  // none of them. null instead of the list: not read.
  cases(a, v) {
    if (v.k !== 'obj' || v.rest) return null;
    const get = (o, k) => (o.props.has(k) ? a.read(o.props.get(k)) : null);
    const list = get(v, 'switch');
    if (!list) return [get(v, 'then'), get(v, 'otherwise')];
    if (list.k !== 'arr' || list.rest || list.items.length > 8 || list.items.some((x) => x.k !== 'obj' || x.rest)) return null;
    return [...list.items.map((x) => get(x, 'then')), get(v, 'otherwise') ?? (list.items.length ? get(list.items[list.items.length - 1], 'otherwise') : null)];
  }

  chainOf(v, read) {
    return v.k === 'ext' && v.role === 'schema' && v.rec ? v.rec : { ...CHAIN, core: read() };
  }

  yup(a, ns, key, args) {
    const [first = UNDEF, second = UNDEF] = args;
    const make = (core) => this.chain(a, 'yup', { core });
    const one = (v) => this.ruleOf(a, v, 'yup');
    switch (key) {
      case 'string': return make(TEXT);
      case 'mixed': case 'any': return make(ANY);
      case 'number': case 'boolean': case 'bool': return make(number('is converted or checked by yup'));
      case 'date': return make(date(false));
      case 'object': return make(object(this.shapeOf(a, first, 'yup'), 'keep'));
      case 'array': return make(array(first.k === 'lit' ? ANY : one(first)));
      case 'tuple': return make(this.build(a, 'yup', 'tuple', args));
      case 'lazy': return this.schema('yup', isFunction(first) ? lazy(first, 'yup') : unreadRule('a schema'), { rec: null });
      case 'ref': return ext('schema-ref', { name: 'yup.ref' });
      case 'setLocale': case 'addMethod': return UNDEF;
      case 'isSchema': return bool();
      case 'reach': return this.schema('yup', isSchema(first) && first.s.t === 'object' && textOf(second) !== null && first.s.shape.has(second.v) ? first.s.shape.get(second.v) : unreadRule('yup reach()'), { rec: null });
      default: return this.schema('yup', unreadRule(`yup ${key}()`), { rec: null });
    }
  }

  yupMethod(a, target, key, args, node) {
    const [first = UNDEF, second = UNDEF] = args;
    const s = target.s;
    const options = () => {
      if (second.k === 'lit') return {};
      const strip = second.k === 'obj' ? a.getProp(second, 'stripUnknown') : UNDEF;
      return isTrue(strip) ? { unknown: { from: 'keep', to: 'drop' } } : {};
    };
    switch (key) {
      case 'validateSync': return this.must(a, s, first, node, options());
      case 'validate': return this.must(a, s, first, node, { ...options(), async: true });
      case 'isValidSync': return this.passes(a, s, first, node);
      case 'isValid': return this.arrives(a, this.passes(a, s, first, node), EMPTY);
      case 'cast': return this.run(a, s, first, context(node, { cast: true, ...options() }));
      case 'validateAt': case 'validateSyncAt': return unread(second, `yup ${key}()`);
      case 'describe': case 'getDefault': return unk(`yup ${key}()`);
      default:
    }
    const rec = target.rec ?? { ...CHAIN, core: s };
    const make = (more) => this.chain(a, 'yup', { ...rec, ...more });
    const step1 = (r) => make({ steps: [...rec.steps, r] });
    const check = (r) => make({ checks: [...rec.checks, r] });
    const onKeys = (change) => make({ core: this.onObject(rec.core, change) });
    switch (key) {
      case 'oneOf': case 'equals': return make({ only: [...(rec.only ?? EMPTY), ...this.elements(a, first)] });
      case 'matches': return check(this.pattern(first));
      case 'uuid': return check(format('uuid', 'yup uuid()'));
      case 'datetime': return check(format('datetime', 'yup datetime()'));
      case 'trim': return step1(step('trim'));
      case 'lowercase': return step1(step('toLowerCase'));
      case 'uppercase': return step1(step('toUpperCase'));
      case 'transform': return step1(rule('transform', { fn: first, original: true })); // (value, the original value)
      case 'json': return step1(unreadRule('yup json()'));
      case 'test': {
        const fn = args.findLast((v) => v.k === 'fn') ?? (first.k === 'obj' ? a.getProp(first, 'test') : UNDEF);
        return check(refine(fn));
      }
      case 'when': {
        const more = args[args.length - 1] ?? UNDEF;
        // A function gets the values and the schema. Where the schema stands changed with version 1.
        const built = (fn, given) => {
          const { out } = this.ask(a, fn, given, node);
          return out.k === 'lit' ? s : this.ruleOf(a, out, 'yup');
        };
        const options = isFunction(more) ? [more] : this.cases(a, more);
        if (!options) return check(unreadRule('yup when()'));
        return this.schema('yup', oneOf(options.map((v) => {
          if (!v) return s;
          if (isFunction(v)) return built(v, v === more ? [arr([], unk('a field')), target, target] : [target]);
          return this.joined(a, 'yup', mergedChain(rec, this.chainOf(v, () => this.ruleOf(a, v, 'yup'))));
        })), { rec: null });
      }
      case 'of': return make({ core: array(this.ruleOf(a, first, 'yup')) });
      case 'shape': return make({ core: this.extended(a, rec.core, first, 'yup') });
      case 'concat': return isSchema(first) && first.rec ? make(mergedChain(rec, first.rec)) : check(unreadRule('yup concat()'));
      case 'noUnknown': return onKeys((o) => object(o, isFalse(first) ? 'keep' : 'drop'));
      case 'exact': return onKeys((o) => object(o, 'refuse'));
      case 'pick': case 'omit': return make({ core: this.picked(a, rec.core, first, key === 'pick') });
      case 'default': return first.k === 'lit' && first.v === undefined ? target : make({ after: [...rec.after, (r) => fallback('default', r, first)] });
      default: return YUP_QUIET.has(key) ? target : check(unreadRule(`yup ${key}()`));
    }
  }

  // ----- valibot and superstruct --------------------------------------------------------------------------

  valibot(a, ns, name, args, node) {
    const [first = UNDEF, second = UNDEF] = args;
    const key = name.replace(/(?:Async|_)$/, '');
    const more = { async: name.endsWith('Async') };
    const make = (s) => this.schema('valibot', s);
    const one = (v) => this.ruleOf(a, v, 'valibot');
    switch (key) {
      case 'parse': return this.must(a, one(first), second, node, more);
      case 'assert':
        this.must(a, one(first), second, node);
        return UNDEF;
      case 'is': return this.passes(a, one(first), second, node);
      case 'safeParse': return this.tried(a, one(first), second, node, { ok: 'success', value: 'output', error: 'issues' }, { ...more, strict: false });
      case 'parser': return ext('bound', { of: make(one(first)), does: 'parse', name: 'valibot.parser', key: fresh() });
      case 'pipe': return make(pipe(...args.map(one)));
      case 'optional': case 'nullable': case 'nullish': case 'undefinedable': case 'exactOptional': return make(args.length > 1 ? fallback('default', one(first), second) : one(first));
      case 'nonOptional': case 'nonNullable': case 'nonNullish': case 'partial': case 'required': case 'config': case 'forward': case 'unwrap': case 'message': return make(one(first));
      case 'fallback': return make(fallback('catch', one(first), second));
      case 'pick': case 'omit': return make(this.picked(a, one(first), second, key === 'pick'));
      case 'looseTuple': case 'strictTuple': case 'tupleWithRest': return make(this.build(a, 'valibot', 'tuple', [first, key === 'tupleWithRest' ? second : make(ANY)]));
      case 'keyof': return make(this.namesOf(a, one(first), 'must be a name in the valibot object'));
      case 'regex': return make(this.pattern(first));
      case 'values': return make(this.list(a, this.elements(a, first), 'must be in a list of the schema'));
      case 'trim': case 'trimStart': case 'trimEnd': case 'toLowerCase': case 'toUpperCase': case 'normalize': return make(step(key));
      case 'transform': return make(transform(first));
      case 'toNumber': case 'toBoolean': case 'toBigint': return make(number('is converted by valibot', key !== 'toBoolean'));
      case 'toDate': return make(date(false));
      case 'check': case 'custom': return make(isFunction(first) ? refine(first) : ANY);
      case 'partialCheck': return make(refine(second));
      default:
    }
    if (VALIBOT_FORMATS[key]) return make(VALIBOT_FORMATS[key] === 'number' ? checkRule({ ...NUMERIC_CHECK, why: 'is checked by valibot decimal()' }) : format(VALIBOT_FORMATS[key], `valibot ${key}()`));
    const known = this.build(a, 'valibot', key, args);
    return make(known ?? (VALIBOT_QUIET.test(key) ? ANY : unreadRule(`valibot ${key}()`)));
  }

  superstruct(a, ns, key, args, node) {
    const [first = UNDEF, second = UNDEF, third = UNDEF] = args;
    const make = (s) => this.schema('superstruct', s);
    const one = (v) => this.ruleOf(a, v, 'superstruct');
    switch (key) {
      case 'create': case 'mask': return this.must(a, one(second), first, node, key === 'mask' ? { unknown: { from: 'refuse', to: 'drop' } } : null);
      case 'assert':
        this.must(a, one(second), first, node);
        return UNDEF;
      case 'is': return this.passes(a, one(second), first, node);
      case 'validate': {
        const c = context(node, { strict: false });
        const out = this.run(a, one(second), first, c);
        return arr([problem(c.facts), out]);
      }
      case 'optional': case 'nullable': case 'nonempty': case 'size': case 'min': case 'max': case 'deprecated': case 'partial': return make(first.k === 'obj' ? object(this.shapeOf(a, first, 'superstruct'), 'refuse') : one(first));
      case 'defaulted': return make(fallback('default', one(first), second));
      case 'coerce': return make(pipe(oneOf([transform(third), ANY]), one(first)));
      case 'trimmed': return make(pipe(step('trim'), one(first)));
      case 'pattern': return make(pipe(one(first), this.pattern(second)));
      case 'refine': return make(pipe(one(first), refine(third)));
      case 'define': return make(refine(second));
      case 'dynamic': return make(isFunction(first) ? lazy(first, 'superstruct') : unreadRule('a schema'));
      case 'assign': return make(args.slice(1).reduce((r, v) => this.extended(a, r, v, 'superstruct'), one(first)));
      case 'pick': case 'omit': return make(this.picked(a, one(first), second, key === 'pick'));
      default: return make(this.build(a, 'superstruct', key, args) ?? unreadRule(`superstruct ${key}()`));
    }
  }

  namesOf(a, r, why) {
    return r.t === 'object' && !r.open && r.rest !== 'keep' ? this.list(a, [...r.shape.keys()].map(lit), why) : unreadRule('the names of a schema');
  }

  // ----- JSON schemas: ajv, fastify, typebox --------------------------------------------------------------

  // The keywords of a JSON schema all have to hold, so each part that was read counts for itself.
  // env.formats: whether the formats are checked, and those that the code added; env.root: where #/... points to;
  // env.shared: schemas with a name; env.removes: names that a schema does not list are taken out.
  json(a, v, env, depth = 0) {
    if (isSchema(v)) return this.ruleOf(a, v, 'json');
    if (v.k === 'lit' && typeof v.v === 'boolean') return ANY;
    if (v.k !== 'obj' || depth > DEPTH || --env.budget.left < 0) return unreadRule('a JSON schema');
    if (v.rest) return unreadRule('a part of a JSON schema');
    const get = (key) => (v.props.has(key) ? a.read(v.props.get(key)) : null);
    const inner = (x) => this.json(a, x, env, depth + 1);
    const ref = get('$ref');
    if (ref) return this.jsonRef(a, textOf(ref), env, depth);
    const parts = [];
    const constant = get('const');
    if (constant) parts.push(this.list(a, [constant], 'must be the value in the schema'));
    const values = get('enum');
    if (values) parts.push(this.list(a, this.elements(a, values), 'must be in the enum of the schema'));
    const type = get('type');
    const types = !type ? [] : type.k === 'arr' && !type.rest ? type.items.map(textOf) : [textOf(type)];
    const flatType = types.length > 0 && types.every((x) => x === 'string' || x === 'null' || JSON_NUMBERS.has(x));
    if (types.length && types.every((x) => x === 'null' || JSON_NUMBERS.has(x))) parts.push(number('is checked or converted by the schema'));
    else if (flatType) parts.push(TEXT);
    // A pattern or a format says nothing about a list or an object: without a type they pass.
    const pattern = get('pattern');
    if (pattern && flatType) parts.push(this.pattern(pattern, 'u'));
    const name = get('format');
    if (name && flatType) parts.push(this.jsonFormat(textOf(name), env));
    if (v.props.has('properties') || v.props.has('patternProperties') || v.props.has('additionalProperties')) parts.push(this.jsonObject(a, get, inner, env));
    const items = get('items');
    if (types.length === 1 && types[0] === 'array') {
      const tuple = get('prefixItems') ?? (items?.k === 'arr' ? items : null);
      const more = tuple === items ? get('additionalItems') : items;
      if (tuple?.k === 'arr' && !tuple.rest) {
        const list = tuple.items.map(inner);
        parts.push(rule('tuple', { items: list, of: isFalse(more ?? UNDEF) ? null : more ? inner(more) : ANY }, list));
      } else if (items && items.k !== 'arr') parts.push(array(inner(items)));
    }
    for (const key of ['anyOf', 'oneOf']) if (get(key)) parts.push(get(key).k === 'arr' && !get(key).rest ? oneOf(get(key).items.slice(0, 24).map(inner)) : unreadRule('a list of schemas'));
    const all = get('allOf');
    if (all) parts.push(...(all.k === 'arr' && !all.rest ? all.items.slice(0, 24).map(inner) : [unreadRule('a list of schemas')]));
    const known = parts.filter((r) => r.t !== 'any');
    return known.length ? both(known) : ANY;
  }

  jsonObject(a, get, inner, env) {
    const named = get('properties');
    const shape = named ? this.shapeOf(a, named, inner) : NO_SHAPE;
    const more = get('additionalProperties');
    const names = get('patternProperties');
    if (names) {
      const list = names.k === 'obj' && !names.rest ? [...names.props] : null;
      if (!list || list.length > 24) return object({ shape: shape.shape, open: 'a JSON schema' }, 'keep');
      const rest = isFalse(more ?? UNDEF) ? { key: oneOf(list.map(([key]) => this.pattern(lit(key), 'u'))), of: oneOf(list.map(([, cell]) => inner(a.read(cell)))) } : 'keep';
      return object(shape, rest);
    }
    return object(shape, env.removes || isFalse(more ?? UNDEF) ? 'refuse' : !more || isTrue(more) ? 'keep' : { key: null, of: inner(more) });
  }

  jsonFormat(name, env) {
    if (!env.formats || name === null) return ANY;
    const added = env.added?.get(name);
    if (added) return added;
    return Object.hasOwn(JSON_FORMATS, name) ? format(JSON_FORMATS[name], `the format ${name}`) : ANY;
  }

  // '#/definitions/name', 'name#', 'name#/definitions/other'
  jsonRef(a, ref, env, depth) {
    if (ref === null) return unreadRule('a part of a JSON schema');
    const at = ref.indexOf('#');
    const name = at < 0 ? ref : ref.slice(0, at);
    let v = name ? env.shared?.get(name) : env.root;
    if (!v || depth > DEPTH) return unreadRule('a named JSON schema');
    const root = v;
    for (const part of at < 0 ? [] : ref.slice(at + 1).split('/').slice(1)) v = v.k === 'obj' && !v.rest ? a.getProp(v, part) : UNDEF;
    if (v.k !== 'obj' || env.inside.includes(v)) return unreadRule(v.k === 'obj' ? 'a JSON schema that contains itself' : 'a named JSON schema');
    return this.json(a, v, { ...env, root, inside: [...env.inside, v] }, depth + 1);
  }

  jsonEnv(a, v, more) {
    return { formats: true, added: null, shared: null, removes: false, budget: { left: PARTS }, inside: EMPTY, ...more, root: v };
  }

  typebox(a, ns, key, args, node) {
    const [first = UNDEF, second = UNDEF] = args;
    const make = (s) => this.schema('typebox', s);
    const one = (v) => this.ruleOf(a, v, 'typebox');
    const many = (v) => (v.k === 'arr' && !v.rest ? v.items.slice(0, 24).map(one) : [unreadRule('a list of schemas')]);
    const plain = (type) => {
      if (first.k !== 'lit' && (first.k !== 'obj' || first.rest)) return unreadRule('the options of a schema');
      const v = obj(new Map(first.k === 'obj' ? first.props : []));
      v.props.set('type', new Cell(lit(type)));
      return this.json(a, v, this.jsonEnv(a, v));
    };
    if (ns.tools) return this.typeboxValue(a, key, args, node);
    switch (key) {
      case 'String': return make(plain('string'));
      case 'Number': case 'Integer': case 'Boolean': case 'Null': case 'BigInt': return make(number('is checked or converted by the schema'));
      case 'Object': {
        const more = second.k === 'obj' && !second.rest ? a.getProp(second, 'additionalProperties') : second.k === 'lit' ? UNDEF : unk('options');
        return make(object(this.shapeOf(a, first, 'typebox'), isFalse(more) ? 'refuse' : isSchema(more) ? { key: null, of: one(more) } : 'keep'));
      }
      case 'Array': return make(array(one(first)));
      case 'Tuple': return make(this.build(a, 'typebox', 'tuple', [first]));
      case 'Union': return make(oneOf(many(first)));
      case 'Intersect': case 'Composite': return make(both(many(first)));
      case 'Literal': return make(this.list(a, [first], 'must be the value in the schema'));
      case 'Enum': return make(this.list(a, this.elements(a, first), 'must be in the enum of the schema'));
      case 'Record': return make(object(NO_SHAPE, { key: one(first), of: one(second) }));
      case 'Optional': case 'Readonly': case 'ReadonlyOptional': case 'Partial': case 'Required': return make(one(first));
      case 'Pick': case 'Omit': return make(this.picked(a, one(first), second, key === 'Pick'));
      case 'KeyOf': return make(this.namesOf(a, one(first), 'must be a name in the schema'));
      case 'RegExp': case 'RegEx': return make(this.pattern(first));
      case 'Unsafe': return make(this.json(a, first, this.jsonEnv(a, first)));
      case 'Any': case 'Unknown': return make(ANY);
      case 'Date': return make(date(false));
      default: return make(unreadRule(`typebox ${key}()`));
    }
  }

  // Value.Check(schema, value), TypeCompiler.Compile(schema)
  typeboxValue(a, key, args, node) {
    const r = this.ruleOf(a, args[0] ?? UNDEF, 'typebox');
    const value = args[args.length - 1] ?? UNDEF;
    switch (key) {
      case 'Check': return this.passes(a, r, value, node);
      case 'Parse': case 'Decode': return this.must(a, r, value, node);
      case 'Assert':
        this.must(a, r, value, node);
        return UNDEF;
      case 'Errors': return problems(this.passes(a, r, value, node).t);
      case 'Compile': return ext('checker', { name: 'typebox', key: fresh(), s: r });
      default: return unread(value, `typebox ${key}()`);
    }
  }

  // new Ajv(options)
  ajv(a, options = UNDEF) {
    const { project } = this;
    const known = options.k === 'lit' || (options.k === 'obj' && !options.rest);
    const off = (key) => options.k === 'obj' && options.props.has(key) && isFalse(a.getProp(options, key));
    // Formats are part of ajv 6. Later versions refuse an unknown format, unless strict mode is off: then it is ignored.
    const formats = known && !off('validateFormats') && !off('format') && (project.uses('ajv-formats') || !(off('strict') || off('strictSchema')));
    const removes = options.k === 'obj' && textOf(a.getProp(options, 'removeAdditional')) === 'all';
    const out = ext('ajv', { name: 'ajv', key: fresh(), formats, removes, added: new Map(), shared: new Map() });
    const schemas = options.k === 'obj' ? a.getProp(options, 'schemas') : UNDEF;
    for (const v of schemas.k === 'arr' ? schemas.items : []) this.share(a, out, v);
    return out;
  }

  // A schema with a name, for $ref and validate('name', value).
  share(a, target, v, name = null) {
    const id = name ?? (v.k === 'obj' ? textOf(a.getProp(v, '$id')) ?? textOf(a.getProp(v, 'id')) : null);
    if (id === null || target.shared.size >= 400) return;
    const key = id.replace(/#$/, '');
    // Two schemas with one name: which of them is used was not followed.
    target.shared.set(key, target.shared.has(key) && target.shared.get(key) !== v ? unk('a schema') : v);
  }

  ajvRule(a, ajv, v) {
    const id = textOf(v);
    const schema = id === null ? v : ajv.shared.get(id.replace(/#$/, ''));
    return schema ? this.json(a, schema, this.jsonEnv(a, schema, { formats: ajv.formats, added: ajv.added, shared: ajv.shared, removes: ajv.removes })) : unreadRule('a named JSON schema');
  }

  ajvMethod(a, target, key, args, node) {
    const [first = UNDEF, second = UNDEF] = args;
    switch (key) {
      case 'compile': case 'compileAsync':
        if (first.k === 'obj') this.share(a, target, first);
        return ext('checker', { name: 'ajv', key: fresh(), s: this.ajvRule(a, target, first), errors: new Cell(UNDEF) });
      case 'getSchema': return ext('checker', { name: 'ajv', key: fresh(), s: this.ajvRule(a, target, first), errors: new Cell(UNDEF) });
      case 'validate': return this.passes(a, this.ajvRule(a, target, first), second, node);
      case 'addSchema':
        for (const v of first.k === 'arr' ? first.items : [first]) this.share(a, target, v, textOf(second));
        return target;
      case 'addFormat':
        if (textOf(first) !== null && target.added.size < 400) target.added.set(first.v, target.added.has(first.v) ? unreadRule('a format') : isFunction(second) ? refine(second) : this.pattern(second.k === 'obj' ? a.getProp(second, 'validate') : second));
        return target;
      case 'addKeyword': case 'addVocabulary': case 'addMetaSchema': case 'removeSchema': case 'opts': return target;
      default: return undefined;
    }
  }

  // ----- dates --------------------------------------------------------------------------------------------

  // dayjs, moment, luxon, date-fns: whatever a date was made from, the package writes digits and names when it is
  // asked for text, or that the date is invalid. Only the format and the fields that repeat the input stay open.
  dateFrom(args, lib) {
    const parts = args.flatMap((v) => (v.k === 'un' ? v.vs : [v])).map((v) => (v.k === 'ext' && v.role === 'date' ? v.base : v)).filter((v) => v && OUTSIDE.has(v.k));
    return ext('date', { base: strongest(parts, 1)[0] ?? null, lib, name: lib ?? 'Date' });
  }

  dateText(base, how) {
    return safe(base ?? unk('date'), { form: 'date', mask: T.WORD | C('-:.+ ,/()') | T.HIGH, words: 0, fixed: true, why: `is written by ${how}`, own: !base });
  }

  // A format of the code gives a date. Any other format stands in the text itself, [quoted] or 'quoted' parts of it as
  // they are.
  formatted(a, base, format, how) {
    const fixed = !format || format.k === 'ext' || format.k === 'obj' || a.constantsOf(format);
    return fixed ? this.dateText(base, how) : union([format, ...(base ? [this.dateText(base, how)] : [])]);
  }

  dateCall(a, lib, fn, args, node) {
    const make = () => this.dateFrom(args, lib === 'date-fns' ? undefined : lib);
    const { base } = this.dateFrom(args.slice(0, 1));
    if (/^is[A-Z]/.test(fn)) return bool();
    if (lib === 'date-fns') {
      if (/^(?:format|lightFormat)$/.test(fn)) return this.formatted(a, base, args[1], `date-fns ${fn}()`);
      if (fn === 'formatInTimeZone') return this.formatted(a, base, args[2], `date-fns ${fn}()`);
      if (/^(?:formatISO|formatRFC|formatDistance|formatRelative|formatDuration|intlFormat)/.test(fn)) return this.dateText(base, `date-fns ${fn}()`);
      if (/^(?:get[A-Z]|differenceIn|compare)/.test(fn)) return NUM;
      if (/^each[A-Z]/.test(fn)) return arr([], this.dateFrom(args));
      return /^(?:add|sub|startOf|endOf|set|parse|next|previous|last)|^(?:toDate|fromUnixTime|min|max|closestTo|roundTo\w+|toZonedTime|fromZonedTime|utcToZonedTime|zonedTimeToUtc)$/.test(fn) ? make() : undefined;
    }
    if (lib === 'luxon') return /^(?:from[A-Z]\w*|now|local|utc|min|max|after|before|between)$/.test(fn) ? make() : undefined;
    if (/^(?:extend|locale|updateLocale|defineLocale|setDefault)$/.test(fn)) return ext('date-lib', { lib, fn: lib, name: lib });
    if (fn === 'guess') return this.dateText(null, `${lib}.tz.guess()`);
    return /^(?:dayjs|moment|utc|unix|tz|parseZone|min|max|duration|local)$/.test(fn) ? make() : undefined;
  }

  dateMethod(a, target, key, args) {
    const { base, lib } = target;
    const how = `${lib} ${key}()`;
    if (key === 'format' || key === 'toFormat') return this.formatted(a, base, args[0], how);
    if (/^(?:to(?:String|ISOString|JSON|ISO|ISODate|ISOTime|ISOWeekDate|SQL|SQLDate|SQLTime|RFC2822|HTTP|LocaleString|Relative|RelativeCalendar|Human|Now)|from|fromNow|humanize)$/.test(key)) return this.dateText(base, how);
    if (/^is[A-Z]/.test(key) || key === 'hasSame') return bool();
    if (key === 'toDate' || key === 'toJSDate') return ext('date', { base });
    if (/^(?:valueOf|unix|toMillis|toSeconds|toUnixInteger|daysInMonth|weeksInYear|as|as[A-Z]\w*|get)$/.test(key) || (key === 'diff' && lib !== 'luxon')) return NUM;
    if (DATE_PARTS.test(key)) return args.length ? target : NUM;
    return /^(?:add|subtract|plus|minus|startOf|endOf|set|setZone|setLocale|utc|local|tz|clone|locale|utcOffset|toUTC|toLocal|diff|diffNow|shiftTo|normalize)$/.test(key) ? target : unread(base ?? unk('date'), how);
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
      if (textOf(first) !== null) return checkRule({ ...constantsCheck([first.v], 'must be part of a fixed text'), fixed: false, words: Infinity, dash: first.v.includes('--'), lastDash: first.v.includes('-') });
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

module.exports = {
  Checks,
  rules: {
    ANY, TEXT, rule, unreadRule, checkRule, number, date, step, transform, refine, array, both, fallback, oneOf, object, pipe,
    unread, settle, problem, problems, checkResult, compareCount, fresh, isSchema, isFunction, isTrue, isFalse, isNo, textOf, flat, context,
  },
};
