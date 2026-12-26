'use strict';

// Runs the code of a package on properties instead of values: a variable holds "a constant", "a number",
// "req.query.sort" or "one of the keys of SORT_COLUMNS". Branches are run separately and joined, so that a
// check protects only the code that runs after it. Functions are followed into other files with the
// arguments of the real call. Nothing from the package is executed.

const { parseModule } = require('./parse.cjs');
const T = require('./text-safety.cjs');
const {
  Cell, Hole, UNDEF, NULL, NUM, EMPTY,
  lit, num, bool, unk, src, obj, arr, setOf, mapOf, ext, der, safe, union, oneOfConstants, text, partsOf, join,
  isText, isStringy, nextSerial, rankWith, strongest,
} = require('./values.cjs');

const STEP_LIMIT_ROOT = 200_000;
const STEP_LIMIT_ALL = 8_000_000;
const CALL_DEPTH = 24;
const MEMO_COST = 25; // functions that cost less are run again
const FAR_DEPTH = 3; // nested calls of functions that do not lead to SQL
const FUNCTION_STEPS = 24_000; // for one function inside one root
const MEMO_SIZE = 160; // values in one description of a call
const EXPRESSION_DEPTH = 700;

class BudgetError extends Error {}

// Text that is SQL by its words. Upper case is enough inside a sentence; lower case has to start the text.
const SQL_WORDS = new RegExp([
  /\bSELECT\b[^]{0,2000}?\bFROM\b/, /\bINSERT\s+INTO\b/, /\bUPDATE\s+\S+(?:\s+(?:AS\s+)?\w+)?\s+SET\b/, /\bDELETE\s+FROM\b/, /\bWITH\s+(?:RECURSIVE\s+)?\S+\s+AS\s*\(/,
  /\b(?:CREATE|ALTER|DROP|TRUNCATE|COMMENT\s+ON|REINDEX|REFRESH)\s+(?:OR\s+REPLACE\s+|UNIQUE\s+|TEMP(?:ORARY)?\s+|UNLOGGED\s+|MATERIALIZED\s+)*(?:TABLE|INDEX|VIEW|SCHEMA|FUNCTION|TYPE|SEQUENCE|ROLE|USER|DATABASE|POLICY|TRIGGER|EXTENSION|COLUMN|CONSTRAINT|PUBLICATION|SUBSCRIPTION)\b/,
  /\bORDER\s+BY\b/, /\bGROUP\s+BY\b/, /\bWHERE\b[^]{0,400}?(?:=|<|>|\bIN\b|\bLIKE\b|\bILIKE\b|\bIS\b|\bBETWEEN\b)/, /\bILIKE\b/, /\bSET\s+(?:LOCAL|SESSION|ROLE)\b/,
  /\bCOPY\s+\S+[^]{0,200}?\b(?:FROM|TO)\s+(?:STDIN|STDOUT|PROGRAM)\b/, /^\s*(?:WHERE|AND|OR|HAVING|LIMIT|OFFSET|RETURNING|(?:LEFT\s+|RIGHT\s+|INNER\s+|FULL\s+|CROSS\s+)?(?:OUTER\s+)?JOIN)\s+(?:\S|$)/,
  /->>\s*['"]/, /\b(?:jsonb?_\w+|to_ts(?:vector|query)|\w+_to_tsquery|EXISTS|COALESCE|NULLIF|CAST|ROW_NUMBER|COUNT|SUM)\s*\(/, /::(?:text|int|integer|bigint|jsonb?|uuid|date|timestamptz?|numeric|regclass)\b/,
].map((r) => r.source).join('|'));
const SQL_WORDS_LOW = /^\s*(?:select\b[^]{0,2000}?\bfrom\b|insert\s+into\b|update\s+\S+\s+set\b|delete\s+from\b|with\s+(?:recursive\s+)?\S+\s+as\s*\(|(?:create|alter|drop|truncate)\s+(?:or\s+replace\s+|unique\s+|temp(?:orary)?\s+|materialized\s+)*(?:table|index|view|schema|function|type|sequence|role|user|database|policy|trigger|extension)\b|order\s+by\s|group\s+by\s|where\s+\S+\s*(?:=|<|>|in\b|like\b|ilike\b|is\b))/;
const isSqlText = (s) => SQL_WORDS.test(s) || SQL_WORDS_LOW.test(s);
const SQL_CALL = /^(?:\$?(?:query|execute)(?:Raw\w*|Sync|One|All|Many|Stream)?|\w+Raw|raw|literal|unsafe|oneOrNone|manyOrNone|createQueryBuilder)$/;

// The constant words of a text that is composed in one expression, or null when nothing is put into it.
function composedText(node) {
  if (node.type === 'TemplateLiteral') return node.expressions.length ? node.quasis.map((q) => q.value.cooked ?? q.value.raw).join(' ? ') : null;
  const out = [];
  let open = false;
  let n = node;
  const one = (x) => {
    x = unwrapNode(x);
    if (x.type === 'StringLiteral') out.push(x.value);
    else if (x.type === 'TemplateLiteral') {
      out.push(x.quasis.map((q) => q.value.cooked ?? q.value.raw).join(' ? '));
      if (x.expressions.length) open = true;
    } else {
      out.push(' ? ');
      if (x.type !== 'NumericLiteral') open = true;
    }
  };
  for (; n.type === 'BinaryExpression' && n.operator === '+'; n = n.left) one(n.right);
  one(n);
  return open ? out.reverse().join('') : null;
}

const TOO_LONG = new Error('too long');
const FUNCTION = /^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|ObjectMethod|ClassMethod|ClassPrivateMethod)$/;
const WRAPPERS = new Set(['TSAsExpression', 'TSSatisfiesExpression', 'TSNonNullExpression', 'TSTypeAssertion', 'TypeCastExpression', 'TSInstantiationExpression', 'ParenthesizedExpression', 'ChainExpression', 'AwaitExpression']);

function unwrapNode(node) {
  while (node && WRAPPERS.has(node.type)) node = node.expression ?? node.argument;
  return node;
}

// Names of built-in methods: a function of the package with such a name says nothing about its callers.
const COMMON_NAME = new Set(['get', 'set', 'has', 'add', 'map', 'filter', 'forEach', 'reduce', 'some', 'every', 'push', 'pop', 'then', 'catch', 'finally', 'join', 'split', 'slice', 'replace', 'trim', 'next', 'call', 'apply', 'bind', 'on', 'once', 'emit', 'keys', 'values', 'entries', 'includes', 'indexOf', 'test', 'match', 'toString', 'constructor', 'json', 'send', 'status', 'log', 'error', 'info', 'warn', 'debug', 'sort', 'concat', 'Error', 'Date', 'String', 'Number', 'Boolean', 'Array', 'Object', 'Promise', 'Map', 'Set', 'resolve', 'reject', 'end', 'close', 'write', 'read', 'stringify', 'parse', 'assign', 'length']);

// A short name of an expression for the report.
function labelOf(node, depth = 0) {
  node = unwrapNode(node);
  if (!node || depth > 6) return '...';
  switch (node.type) {
    case 'Identifier': return node.name;
    case 'ThisExpression': return 'this';
    case 'Super': return 'super';
    case 'PrivateName': return '#' + node.id.name;
    case 'StringLiteral': return JSON.stringify(node.value.length > 24 ? node.value.slice(0, 21) + '...' : node.value);
    case 'NumericLiteral': return String(node.value);
    case 'MemberExpression':
    case 'OptionalMemberExpression': {
      const o = labelOf(node.object, depth + 1);
      return node.computed ? `${o}[${labelOf(node.property, depth + 1)}]` : `${o}.${labelOf(node.property, depth + 1)}`;
    }
    case 'CallExpression':
    case 'OptionalCallExpression': {
      const args = node.arguments.length ? (node.arguments.length === 1 ? labelOf(node.arguments[0], depth + 2) : '...') : '';
      return `${labelOf(node.callee, depth + 1)}(${args})`;
    }
    case 'NewExpression': return `new ${labelOf(node.callee, depth + 1)}(...)`;
    case 'TemplateLiteral': return 'template text';
    case 'BinaryExpression': return `${labelOf(node.left, depth + 2)} ${node.operator} ${labelOf(node.right, depth + 2)}`;
    case 'LogicalExpression': return `${labelOf(node.left, depth + 2)} ${node.operator} ${labelOf(node.right, depth + 2)}`;
    case 'ConditionalExpression': return `${labelOf(node.consequent, depth + 2)} or ${labelOf(node.alternate, depth + 2)}`;
    case 'UnaryExpression': return `${node.operator}${labelOf(node.argument, depth + 1)}`;
    case 'ArrowFunctionExpression':
    case 'FunctionExpression': return 'function';
    case 'ArrayExpression': return '[...]';
    case 'ObjectExpression': return '{...}';
    case 'AssignmentPattern': return labelOf(node.left, depth + 1);
    default: return '...';
  }
}

const REQUEST_KEYS = new Set([
  'query', 'params', 'param', 'body', 'headers', 'header', 'cookies', 'signedCookies', 'url', 'originalUrl', 'path', 'hostname', 'host', 'subdomains',
  'files', 'file', 'rawBody', 'searchParams', 'nextUrl', 'json', 'text', 'formData', 'queryStringParameters', 'multiValueQueryStringParameters',
  'pathParameters', 'querystring', 'rawQueryString', 'rawPath', 'valid', 'queries', 'form', 'args', 'input', 'message', 'ip', 'ips', 'baseUrl', 'protocol', 'get', 'method',
]);
const INNER_REQUEST = new Set(['req', 'request', 'raw']);
const REQUEST_NAME = /^_?(?:req|request|ctx|context|c|event|evt)$/;
const RANK = { request: 6, stored: 5, session: 4, external: 4, param: 3, unknown: 3, cli: 3, catalog: 2, env: 1, computed: 1, none: 0 };

// Where a value comes from; of several origins the one that matters most. Objects share their parts, so
// each part is visited once. What lies beyond the limits is unknown, never harmless.
const VISITS = 3000;
const NESTING = 100;
let walk = 0; // the number of the present walk is written on every value that it has met
let visits = 0;
let limit = VISITS;

function originOf(v) {
  if (v?.k === 'text' && v.origin) return v.origin;
  walk++;
  visits = 0;
  const out = origin(v, 0);
  if (v?.k === 'text') v.origin = out; // a text never changes, and it can have many parts
  return out;
}
function origin(v, depth) {
  while (v && (v.k === 'der' || v.k === 'safe' || (v.k === 'num' && v.of))) v = v.k === 'num' ? v.of : v.base;
  if (!v) return 'none';
  switch (v.k) {
    case 'src': return v.o === 'req' ? 'request' : v.o;
    case 'unk':
    case 'ext': return 'unknown';
    case 'un':
    case 'arr':
    case 'obj':
    case 'text': break;
    default: return 'none';
  }
  if (v.walk === walk) return 'none'; // counted where it was met first
  v.walk = walk;
  if (++visits > limit || depth > NESTING) return 'unknown';
  if (v.k === 'un') return worstOrigin(v.vs, depth);
  if (v.k === 'arr') {
    const best = v.rest ? origin(v.rest, depth + 1) : 'none';
    return best === 'request' ? best : worstOrigin(v.items, depth, best);
  }
  if (v.k === 'obj') {
    let best = v.rest ? origin(v.rest, depth + 1) : 'none';
    for (const c of v.props.values()) {
      if (best === 'request') break;
      const o = origin(c.v, depth + 1);
      if (RANK[o] > RANK[best]) best = o;
    }
    return best;
  }
  return partsOrigin(v.parts, depth);
}
function worstOrigin(list, depth, best = 'none') {
  for (const v of list) {
    if (best === 'request') break;
    const o = origin(v, depth + 1);
    if (RANK[o] > RANK[best]) best = o;
  }
  return best;
}
function partsOrigin(parts, depth) {
  if (visits > limit || depth > NESTING) return 'unknown';
  let best = 'none';
  const more = (o) => { if (RANK[o] > RANK[best]) best = o; };
  for (const p of parts) {
    if (best === 'request') break;
    if (typeof p === 'string' || p.walk === walk) continue;
    if (p instanceof Hole) more(origin(p.value, depth + 1));
    else if (p.alt) {
      p.walk = walk;
      visits++;
      for (const a of p.alt) more(partsOrigin(a, depth + 1));
    } else more('unknown');
  }
  return best;
}
// To choose among too many values, a look at the first parts of each is enough: what was not seen counts as nearly the worst.
rankWith((v) => {
  limit = 20;
  const o = originOf(v);
  const cut = visits > limit;
  limit = VISITS;
  return cut && o !== 'request' ? RANK.request - 0.5 : RANK[o];
});
function holesOf(parts, out = []) {
  for (const p of parts) {
    if (p instanceof Hole) out.push(p.value);
    else if (p && p.alt) for (const a of p.alt) holesOf(a, out);
    if (out.length > 60) break;
  }
  return out;
}

// The name of the value that decides the origin.
function nameOf(v, depth = 0) {
  while (v && (v.k === 'der' || v.k === 'safe' || (v.k === 'num' && v.of))) v = v.k === 'num' ? v.of : v.base;
  if (!v || depth > 12) return null;
  switch (v.k) {
    case 'src': return v.name;
    case 'un': {
      if (v.named !== undefined) return v.named;
      const list = v.vs.map((x) => ({ x, rank: RANK[originOf(x)] })).sort((a, b) => b.rank - a.rank);
      let name = null;
      for (let i = 0; i < 4 && i < list.length && !name; i++) name = nameOf(list[i].x, depth + 1);
      if (depth < 4) v.named = name;
      return name;
    }
    case 'text': {
      const list = holesOf(v.parts);
      return list.length ? nameOf(list[0], depth + 1) : null;
    }
    case 'arr': return nameOf(v.items[0] ?? v.rest, depth + 1);
    default: return null;
  }
}

class Scope {
  constructor(parent, isFunction = false) {
    this.parent = parent;
    this.vars = new Map();
    this.fn = isFunction ? this : parent ? parent.fn : this;
    this.types = null;
  }
}

// What is known of a value that counts as false: undefined, null, '', 0, false or NaN. It holds no text that a
// sender chose.
const NOTHING = { form: 'empty', mask: 0n, words: 0, empty: true, why: 'is empty here' };
const UNSAID = { t: EMPTY, f: EMPTY };
const NEVER = { k: 'never' };
const NONE = new Map(); // nothing was written
const failure = () => Object.assign(unk('error'), { solid: true }); // what is thrown is an object, it counts as true
const MAX_WAYS = 12;

// Two lists of facts, one for each of two ways: what is known whichever way was taken.
function meet(a, b) {
  if (!a) return b;
  if (!a.length || !b.length) return EMPTY;
  if (a === b) return a;
  const left = byValue(a);
  const right = byValue(b);
  const out = [];
  for (const [v, c] of left) {
    const d = right.get(v) ?? emptyAbove(v, right);
    if (!d) continue;
    if (c.side !== undefined) {
      if (c.side === d.side) out.push([v, c]);
    } else out.push([v, c === d ? c : widen(c, d)]);
  }
  if (left.empties) {
    for (const [v, d] of right) {
      const c = left.has(v) ? null : emptyAbove(v, left);
      if (c) out.push([v, widen(d, c)]);
    }
  }
  return out;
}
// Facts that hold together, with one check for each value.
function byValue(list) {
  const out = new Map();
  for (const [v, c] of list) {
    const d = out.get(v);
    out.set(v, d && d !== c ? narrow(d, c) : c);
    if (c.empty) out.empties = true;
  }
  return out;
}
// The parts of an empty value are empty: with s = '' no piece of s.split(',') holds anything.
function emptyAbove(v, facts) {
  if (!facts.empties) return null;
  for (let i = 0, x = v.up ?? v.base; x && i < 12; i++, x = x.up ?? x.base) if (facts.get(x)?.empty) return NOTHING;
  return null;
}
function widen(c, d) {
  if (c.weak || d.weak) return c.weak ? c : d;
  // "Empty or one of the list" does no more harm than "one of the list".
  if (c.empty && d.empty) return c.mask > d.mask ? c : d;
  if (c.empty || d.empty) {
    const list = c.empty ? d : c;
    return list.values && !list.values.includes(undefined) ? { ...list, values: [...list.values, undefined] } : list;
  }
  if (c.shape !== d.shape) return { form: 'check', mask: T.ALL, words: Infinity, why: c.why };
  const values = c.values && d.values ? [...new Set([...c.values, ...d.values])] : EMPTY;
  return { form: c.form === d.form ? c.form : 'check', shape: c.shape, mask: (c.mask ?? T.ALL) | (d.mask ?? T.ALL), words: Math.max(c.words ?? 1, d.words ?? 1), dash: c.dash || d.dash, fixed: c.fixed && d.fixed, values: values.length && values.length <= 40 ? values : undefined, why: c.why };
}
const narrowed = new WeakMap(); // two checks -> their sum, so that a value that is read again is the same value
function narrow(c, d) {
  if (c.side !== undefined || d.side !== undefined) return d;
  if (c.weak) return d;
  if (d.weak) return c;
  if (c.empty || d.empty) return c.empty ? c : d;
  if (c.shape || d.shape) return c.shape ? c : d;
  const known = narrowed.get(c) ?? narrowed.set(c, new WeakMap()).get(c);
  let out = known.get(d);
  if (!out) {
    const mask = (c.mask ?? T.ALL) & (d.mask ?? T.ALL);
    const both = c.values && d.values ? c.values.filter((v) => d.values.includes(v)) : c.values ?? d.values;
    out = { form: c.fixed ? c.form : d.form, mask, words: Math.min(c.words ?? Infinity, d.words ?? Infinity), dash: c.dash && d.dash, fixed: c.fixed || d.fixed, values: both?.length ? both : d.values, why: c.fixed ? c.why : d.why };
    known.set(d, out);
  }
  return out;
}

// The facts are a list that grows at its front only, so that every branch keeps its own state of it. Every 16th entry
// has a table of all facts up to there: a value is looked up in a few steps, however much is known. Only the last tables
// are kept.
const TABLE_STEP = 16;
const TABLE_SIZE = 500;
const TABLES = 64;
function tableOf(last) {
  const late = [];
  let f = last;
  for (; f && !f.table; f = f.next) late.push(f);
  // Without a limit a long function would copy more and more. The oldest facts are forgotten first.
  const table = new Map(!f ? undefined : f.table.size > TABLE_SIZE ? [...f.table].slice(-TABLE_SIZE >> 1) : f.table);
  for (let i = late.length - 1; i >= 0; i--) {
    const { v, check } = late[i];
    const old = table.get(v);
    if (old) table.delete(v);
    table.set(v, old ? narrow(old, check) : check);
  }
  return table;
}

// A check in words. Two checks with the same words are treated alike.
const signatures = new WeakMap();
function sigOf(c) {
  let sig = signatures.get(c);
  if (!sig) signatures.set(c, (sig = `c${c.form}:${c.shape ?? ''}:${c.mask ?? ''}:${c.words ?? ''}:${c.dash ?? ''}:${c.fixed ?? ''}:${c.weak ?? ''}:${c.why ?? ''}:${c.values?.join('|') ?? ''}(`));
  return sig;
}

// Whether a value can count as true (want) or as false in a condition.
function canBe(v, want) {
  if (v.pending) return want;
  switch (v.k) {
    case 'lit': return Boolean(v.v) === want;
    case 'obj':
    case 'arr':
    case 'fn':
    case 'cls':
    case 'inst':
    case 'set':
    case 'map':
    case 'ns': return want;
    case 'never': return false;
    case 'ext': return want || (v.role === 'unknown' && !v.solid);
    case 'text': return want || !v.parts.some((p) => typeof p === 'string');
    case 'un': return v.vs.some((x) => canBe(x, want));
    default: return want || !v.solid;
  }
}
const sameList = (a, b) => {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
};
const isIndex = (key) => key.charCodeAt(0) < 58 && /^\d+$/.test(key);
const AWAITED = new WeakSet(); // the expressions that an await waits for
const PLAIN = new Set(['src', 'der', 'safe', 'unk', 'text', 'num', 'ext', 'fn', 'cls']);
// Whether a later test can tell the ways from each other by their values. Two texts that are never empty look the same.
function apart(ways) {
  const kindOf = ({ v }) => (saysMore(v) || !(PLAIN.has(v.k) || (v.k === 'un' && v.vs.every((x) => PLAIN.has(x.k)))) ? 4 : 0) | (canBe(v, true) ? 1 : 0) | (canBe(v, false) ? 2 : 0);
  const first = kindOf(ways[0]);
  return first > 3 || ways.some((w) => kindOf(w) !== first);
}
const isBoolean = (v) => v.k === 'bool' || (v.k === 'lit' && typeof v.v === 'boolean') || (v.k === 'un' && v.vs.every(isBoolean));
const isNullish = (v) => v.k === 'lit' && (v.v === undefined || v.v === null);
const saysMore = (v) => (v.k === 'bool' ? v.t.length > 0 || v.f.length > 0 : Boolean(v.ways || v.t?.length || v.f?.length));

// What is left of a value that counts as false, or null when it cannot.
function emptyPart(v) {
  if (!canBe(v, false)) return null;
  if (v.k === 'lit' || v.k === 'num') return v;
  if (v.k === 'bool') return lit(false);
  if (v.k === 'text') return lit('');
  return v.k === 'un' ? union(v.vs.map(emptyPart)) : UNDEF;
}
// What is left of a value that counts as true, or null when it cannot.
function fullPart(v) {
  if (v.pending) return v;
  if (!canBe(v, true)) return null;
  if (v.k === 'bool') return lit(true);
  return v.k === 'un' && v.vs.some((x) => x.k === 'bool' || !canBe(x, true)) ? union(v.vs.map(fullPart)) : v;
}

// Whether a value says something about others when it is tested, or a field of it does.
const collects = (v) => saysMore(v) || Boolean(v.taken || (v.filled && saysMore(v.filled.v)));
const tellsMore = (v) => collects(v) || (v.k === 'obj' && [...v.props.values()].some((c) => c.v && collects(c.v))) || (v.k === 'un' && v.vs.some(tellsMore));
// The same value without what it says about others.
function bare(v) {
  if (!tellsMore(v)) return v;
  if (v.k === 'bool') return bool();
  if (v.k === 'arr') return { ...v, filled: null, taken: null };
  if (v.k === 'obj') return obj(new Map([...v.props].map(([key, c]) => [key, c.v && collects(c.v) ? new Cell(bare(c.v)) : c])), v.rest);
  return { k: 'un', vs: v.vs.map(bare) };
}
// Whether v is the element "every" of a list, or made from it.
function isPart(v, every) {
  while (every.k === 'safe') every = every.base;
  for (let i = 0, x = v; x && i < 40; i++, x = x.up ?? x.base) if (x === every || (every.k === 'un' && every.vs.some((y) => x === (y.k === 'safe' ? y.base : y)))) return true;
  return false;
}

// Every element, or every key, of data from outside: the one value that stands for all of them.
const isEvery = (v) => !v.whole && (v.step === '[]' || v.step === '(key)');
// What a copy of a value must not share with it.
const OWN_PARTS = { kids: null, ders: null, nths: null, list: null, checked: null, made: null, again: null, opened: null, tested: undefined, state: undefined, now: undefined, same: undefined, sid: undefined, wholes: undefined, named: undefined, written: undefined };

const NUMERIC_CHECK = { form: 'number', mask: T.NUMBER, words: 0, why: 'checked to be a number' };
const constantsCheck = (values, why) => {
  let mask = 0n;
  for (const v of values) mask |= T.charsOf(String(v));
  return { form: 'fixed list', mask, words: 0, fixed: true, why };
};

// Whether for (let i = 0; i < x; i++) counts through x.
function counterOf({ init, test, update }) {
  const first = init?.type === 'VariableDeclaration' ? init.declarations[0] : null;
  if (first?.id.type !== 'Identifier' || first.init?.type !== 'NumericLiteral' || first.init.value !== 0) return false;
  const isIt = (n) => n?.type === 'Identifier' && n.name === first.id.name;
  if (test?.type !== 'BinaryExpression' || test.operator !== '<' || !isIt(test.left)) return false;
  if (update?.type === 'UpdateExpression') return update.operator === '++' && isIt(update.argument);
  return update?.type === 'AssignmentExpression' && update.operator === '+=' && isIt(update.left) && update.right.type === 'NumericLiteral' && update.right.value === 1;
}

class Analysis {
  constructor(project, { library, onSink, onText, onUnderstood = () => {}, limits = {} }) {
    this.project = project;
    this.library = library;
    this.onSink = onSink;
    this.onText = onText;
    this.onUnderstood = onUnderstood;
    this.modules = new Map();
    this.fnInfo = new Map();
    this.roots = [];
    this.facts = null;
    this.tables = [];
    this.marked = false; // whether a fact says which way was taken
    this.journal = null;
    this.began = 0; // when the running branch began: what is older than that may stay as it was
    this.frame = null;
    this.depth = 0;
    this.exprDepth = 0;
    this.steps = 0;
    this.rootSteps = 0;
    this.root = null;
    this.open = null; // the innermost function, loop, switch or try that is running
    this.stepLimitAll = limits.steps ?? STEP_LIMIT_ALL;
    this.stepLimitRoot = limits.rootSteps ?? STEP_LIMIT_ROOT;
    this.problems = new Map();
    this.implementers = null;
    this.genericInstances = new Map();
    this.nodes = 0;
    this.texts = new Map(); // expressions that compose SQL text -> { file, node, fn, seen }
    this.sinkLog = [];
    this.touchLog = [];
    this.oldest = Infinity; // the oldest variable that was written since the running call began
    this.rootMemo = new Map();
    this.reused = 0;
    this.skipped = 0;
    this.far = 0; // how many functions that do not lead to SQL are running inside each other
  }

  step() {
    this.steps++;
    if (++this.rootSteps > this.stepLimitRoot) throw new BudgetError('root');
    if (this.steps > this.stepLimitAll) throw new BudgetError('all');
  }

  // ----- modules -----------------------------------------------------------------------------------------

  module(file) {
    let m = this.modules.get(file);
    if (m) return m;
    m = { file, state: 'new', program: null, scope: new Scope(null, true), exports: new Map(), stars: [], cjs: null, functions: [], typeAliases: new Map() };
    m.scope.module = m;
    this.modules.set(file, m);
    const source = this.project.files.get(file);
    if (source === undefined) {
      m.state = 'done';
      return m;
    }
    const parsed = parseModule(source, file);
    if (!parsed.program) {
      m.state = 'done';
      m.failed = true;
      this.problems.set(file, 'not_parsed');
      return m;
    }
    this.nodes += parsed.nodes;
    m.program = parsed.program;
    this.indexFunctions(m);
    return m;
  }

  indexFunctions(m) {
    m.top = { file: m.file, parent: null, calls: new Set(), sql: false };
    const stack = [{ node: m.program, name: null, cls: null, fn: m.top, inSum: false }];
    let tagged = null; // the text of a tagged template belongs to its tag
    while (stack.length) {
      const { node, name, cls, fn, inSum } = stack.pop();
      let childClass = cls;
      let childFn = fn;
      let sum = false;
      if (FUNCTION.test(node.type)) {
        const own = node.id?.name ?? (node.key && !node.computed ? node.key.name ?? node.key.value ?? node.key.id?.name : null) ?? name;
        const info = { node, file: m.file, name: own ?? null, cls, parent: fn, calls: new Set(), sql: false, near: Infinity, cost: 0, memo: null, closure: null, evaluated: false, called: false, order: this.fnInfo.size };
        this.fnInfo.set(node, info);
        m.functions.push(info);
        childClass = null;
        childFn = info;
      } else if (node.type === 'ClassDeclaration' || node.type === 'ClassExpression') childClass = node;
      else if (node.type === 'TSTypeAliasDeclaration' || node.type === 'TSInterfaceDeclaration') m.typeAliases.set(node.id.name, node);
      else if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression' || node.type === 'NewExpression') {
        const callee = unwrapNode(node.callee);
        const called = callee.type === 'Identifier' ? callee.name : callee.property?.name;
        if (called) {
          fn.calls.add(called);
          if (SQL_CALL.test(called)) fn.sql = true;
        }
        for (const a of node.arguments) {
          const given = a.type === 'Identifier' ? a.name : a.type === 'MemberExpression' && !a.computed ? a.property.name : null;
          if (given) fn.calls.add(given);
        }
      } else if (node.type === 'TaggedTemplateExpression') {
        fn.sql ||= /sql|raw/i.test(labelOf(node.tag));
        tagged = node.quasi;
      } else if (node !== tagged && (node.type === 'TemplateLiteral' || (node.type === 'BinaryExpression' && node.operator === '+')) && !inSum) {
        const words = composedText(node);
        if (words !== null && isSqlText(words)) {
          fn.sql = true;
          this.texts.set(node, { file: m.file, node, seen: false, roots: new Set() });
        }
        sum = node.type === 'BinaryExpression';
      } else if (node.type === 'BinaryExpression' && node.operator === '+') sum = true;
      const children = [];
      for (const key in node) {
        const value = node[key];
        if (value === null || typeof value !== 'object') continue;
        const label =
          node.type === 'VariableDeclarator' && key === 'init' ? node.id.name ?? null
          : (node.type === 'ObjectProperty' || node.type === 'ClassProperty') && key === 'value' ? node.key?.name ?? node.key?.value ?? null
          : node.type === 'AssignmentExpression' && key === 'right' ? (node.left.type === 'MemberExpression' ? node.left.property.name ?? null : node.left.name ?? null)
          : null;
        if (Array.isArray(value)) {
          for (const c of value) if (c && typeof c.type === 'string') children.push({ node: c, name: null, cls: childClass, fn: childFn, inSum: false });
        } else if (typeof value.type === 'string') children.push({ node: value, name: label, cls: childClass, fn: childFn, inSum: sum });
      }
      for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]);
    }
    // What an inner function does counts for the function around it.
    for (let i = m.functions.length - 1; i >= 0; i--) {
      const info = m.functions[i];
      info.parent.sql ||= info.sql;
      for (const name of info.calls) info.parent.calls.add(name);
    }
  }

  // How many calls away is each function from code that composes or runs SQL? Judged by names, so it only
  // decides what is looked at first.
  rankFunctions() {
    const callers = new Map();
    const all = [...this.fnInfo.values()];
    for (const info of all) for (const name of info.calls) {
      const list = callers.get(name);
      if (list) list.push(info);
      else callers.set(name, [info]);
    }
    let ring = all.filter((f) => f.sql);
    for (const f of ring) f.near = 0;
    for (let distance = 1; ring.length && distance <= 12; distance++) {
      const next = [];
      const names = new Set(ring.map((f) => f.name).filter((n) => n && !COMMON_NAME.has(n)));
      for (const name of names) for (const caller of callers.get(name) ?? []) if (caller.near === Infinity) {
        caller.near = distance;
        next.push(caller);
      }
      ring = next;
    }
  }

  // Runs the top level of a file once, in the state of a fresh program.
  load(file) {
    const m = this.module(file);
    if (m.state !== 'new') return m;
    m.state = 'running';
    const saved = [this.facts, this.journal, this.frame, this.depth, this.exprDepth, this.open, this.rootSteps, this.root];
    this.facts = null;
    this.journal = null;
    this.depth = 0;
    this.exprDepth = 0;
    this.open = null;
    this.rootSteps = 0;
    this.root = { file, fn: null, generic: false };
    this.frame = { fn: null, file, module: m, thisVal: unk('this'), returns: [], yields: null, args: null };
    const moduleObj = obj();
    m.cjs = new Cell(obj());
    moduleObj.props.set('exports', m.cjs);
    m.scope.vars.set('module', new Cell(moduleObj));
    m.scope.vars.set('exports', { get v() { return m.cjs.v; }, set v(_) { /* a new value of exports is not exported */ }, born: 0 });
    m.scope.vars.set('__dirname', new Cell(lit('/app')));
    m.scope.vars.set('__filename', new Cell(lit('/app/' + file)));
    try {
      this.hoist(m.program.body, m.scope);
      this.execList(m.program.body, m.scope);
    } catch (error) {
      if (error instanceof BudgetError) this.problems.set(file, 'stopped_at_limit');
      else if (error instanceof RangeError) this.problems.set(file, 'too_deep');
      else throw error;
    } finally {
      [this.facts, this.journal, this.frame, this.depth, this.exprDepth, this.open, this.rootSteps, this.root] = saved;
      m.state = 'done';
    }
    return m;
  }

  getExport(file, name, seen = new Set()) {
    if (seen.has(file + '\0' + name)) return null;
    seen.add(file + '\0' + name);
    if (!this.project.files.has(file)) {
      const value = this.fromJson(this.project.jsonValue(file), file);
      return name === '*' || name === 'default' ? value : this.getProp(value, name);
    }
    const m = this.load(file);
    if (name === '*') return { k: 'ns', file, m };
    const cell = m.exports.get(name);
    if (cell) return this.read(cell);
    if (name !== 'default') {
      for (const star of m.stars) {
        const hit = typeof star === 'string' ? this.getExport(star, name, seen) : this.getProp(star, name);
        if (hit && hit.k !== 'lit') return hit;
      }
    }
    if (m.cjs && !m.exports.size) {
      const whole = this.read(m.cjs);
      if (name === 'default') return whole.k === 'obj' && whole.props.has('default') ? this.getProp(whole, 'default') : whole;
      return this.getProp(whole, name);
    }
    return null;
  }

  requireValue(fromFile, specifier) {
    const file = this.project.resolve(fromFile, specifier);
    if (file) {
      if (!this.project.files.has(file)) return this.fromJson(this.project.jsonValue(file), file);
      const m = this.load(file);
      if (m.exports.size || m.stars.length) return { k: 'ns', file, m };
      return m.cjs ? this.read(m.cjs) : unk('module');
    }
    if (/^\.{0,2}\//.test(specifier)) return unk('module ' + specifier);
    return this.library.moduleValue(specifier.replace(/^node:/, ''));
  }

  fromJson(value, name, depth = 0) {
    if (value === null || typeof value !== 'object') return lit(value);
    if (depth > 4) return unk('json');
    if (Array.isArray(value)) return arr(value.slice(0, 64).map((v) => this.fromJson(v, name, depth + 1)));
    return obj(new Map(Object.entries(value).slice(0, 200).map(([k, v]) => [k, new Cell(this.fromJson(v, name, depth + 1))])));
  }

  // ----- state: variables, checks, branches --------------------------------------------------------------

  read(cell) {
    let v = cell.v;
    if (v && v.k === 'imp') {
      const value = this.importValue(v);
      if (value === null) return unk('import');
      if (this.modules.get(v.file)?.state === 'done' || !v.file) cell.v = value;
      v = value;
    }
    return this.known(v ?? UNDEF);
  }

  importValue(imp) {
    if (imp.file) return this.getExport(imp.file, imp.name);
    const mod = this.library.moduleValue(imp.source);
    if (imp.name === '*') return mod;
    if (imp.name === 'default') return this.library.defaultExport(mod);
    return this.library.member(this, mod, imp.name);
  }

  write(cell, value) {
    if (this.journal && !this.journal.has(cell)) this.journal.set(cell, cell.v);
    if (this.open) this.keep(cell);
    cell.v = value;
    cell.wrote = nextSerial();
    if (cell.born < this.oldest) this.oldest = cell.born;
  }

  // An object or a list of the program was changed.
  touch(target) {
    target.changed = nextSerial();
    this.touchLog.push(target);
  }

  addFacts(list) {
    for (const [v, check] of list) if (v && v.k !== 'lit') {
      const next = this.facts;
      this.facts = { v, check, next, n: next ? next.n + 1 : 1, table: null };
      if (this.facts.n % TABLE_STEP === 0) this.tabulate(this.facts);
      if (check.side !== undefined) this.marked = true;
    }
  }

  tabulate(facts) {
    facts.table = tableOf(facts);
    this.tables.push(facts);
    if (this.tables.length > 2 * TABLES) for (const old of this.tables.splice(0, TABLES)) old.table = null;
  }

  factAbout(facts, v) {
    let check = null;
    let n = 0;
    let f = facts;
    for (; f && !f.table; f = f.next, n++) if (f.v === v) check = check ? narrow(f.check, check) : f.check;
    const old = f ? f.table.get(v) : undefined;
    if (n > 2 * TABLE_STEP) this.tabulate(facts); // its table was given up since then
    return old && check ? narrow(old, check) : check ?? old ?? null;
  }

  known(v, facts = this.facts) {
    if (!facts || !v) return v;
    if (v.k === 'lit' || v.k === 'fn' || v.k === 'cls' || v.k === 'ext' || v.k === 'num' || v.k === 'bool') return v;
    // A value that was read after one check can have passed another one since then.
    if (v.k === 'safe') {
      if (!v.passed) return v;
      const now = this.known(v.base, facts);
      return now.k !== 'safe' || now.check === v.check ? v : this.passed(v.base, narrow(v.check, now.check));
    }
    if (v.state === facts) return v.now;
    const own = v.same ?? v;
    let check = this.factAbout(facts, own);
    for (const w of this.wholesOf(own)) {
      const more = this.factAbout(facts, w);
      if (more) check = check ? narrow(more, check) : more;
    }
    // The same value is read again and again while nothing new is known.
    v.now = check ? this.passed(v, check) : v.k === 'un' ? this.knownChoice(v, facts) : v;
    v.state = facts;
    return v.now;
  }

  knownChoice(v, facts) {
    const open = v.ways && this.openWays(v.ways, facts);
    if (open && open.length < v.ways.length) {
      v.opened ??= new Map();
      const key = open.map((w) => v.ways.indexOf(w)).join();
      let out = v.opened.get(key);
      if (!out) v.opened.set(key, (out = this.choose(open)));
      return this.known(out, facts);
    }
    let changed = false;
    const vs = v.vs.map((x) => {
      const y = x.k === 'un' ? x : this.known(x, facts);
      if (y !== x) changed = true;
      return y;
    });
    return changed ? this.sameChoice(v, union(vs)) : v;
  }

  passed(v, check) {
    v.checked ??= new Map();
    let out = v.checked.get(check);
    if (!out) {
      out = safe(v, check);
      out.passed = true;
      v.checked.set(check, out);
    }
    return out;
  }

  // The same choice between several values, of which more is known now. What is checked later is checked for both.
  sameChoice(v, out) {
    if (out.k !== 'un') return out;
    const own = v.same ?? v;
    const old = own.again;
    if (old && old.vs.length === out.vs.length && old.vs.every((x, i) => x === out.vs[i])) return old;
    own.again = { ...v, ...OWN_PARTS, vs: out.vs, same: own };
    return own.again;
  }

  // The ways that are still possible: after if (error) return, the way on which error was set is not.
  openWays(ways, facts) {
    const mark = (w) => {
      const last = w.facts[w.facts.length - 1];
      return last && last[1].side !== undefined ? last : null;
    };
    if (!this.marked || !ways.some(mark)) return ways;
    const open = ways.filter((w) => {
      const m = mark(w);
      if (!m) return true;
      const taken = this.factAbout(facts, m[0]);
      return !taken || taken.side === m[1].side;
    });
    return open.length ? open : ways;
  }

  // One of several values, each with what is known on its way. The ways stay with the value, so that a later
  // test of it (if (error) return) tells what was checked on the way that goes on.
  choose(ways) {
    let out = ways[0].v;
    for (let i = 1; i < ways.length; i++) out = join(out, ways[i].v);
    if (out.k !== 'un' || out === ways[0].v || !ways.some((w) => w.facts.length || saysMore(w.v))) return out;
    if (!apart(ways)) {
      // Only another variable that was set on the same way can tell which one was taken.
      ways = ways.map((w) => ({ ...w, facts: w.facts.filter(([, c]) => c.side !== undefined) }));
      if (!ways.some((w) => w.facts.length)) return out;
    }
    let size = 0;
    for (const w of ways) size += w.v.size ?? 1;
    if (ways.length > MAX_WAYS || size > 2 * MAX_WAYS) {
      const { t, f } = this.truthOfWays({ ways });
      return { ...out, t, f };
    }
    out.ways = ways;
    out.size = size;
    return out;
  }

  // The same for the result of an expression or a function: true or false becomes one condition.
  oneOf(ways) {
    if (ways.length === 1) return ways[0].v;
    if (!ways.every((w) => isBoolean(w.v))) return this.choose(ways);
    const { t, f } = this.truthOfWays({ ways });
    return bool(t, f);
  }

  // A union that is made again from the same values is the same choice: a check of x.name counts for the next x.name.
  again(holder, key, parts, make = () => union(parts)) {
    holder.made ??= new Map();
    let old = holder.made.get(key);
    if (!old) holder.made.set(key, (old = { parts: null, out: null, raw: null, un: null }));
    if (!old.parts || !sameList(old.parts, parts)) {
      old.parts = parts;
      old.out = make();
    }
    const { out } = old;
    if (out.k !== 'un') return out;
    const raw = out.vs.map((x) => (x.passed ? x.base : x));
    if (old.un && sameList(old.raw, raw)) return this.known(this.sameChoice(old.un, out));
    old.raw = raw;
    old.un = out;
    return out;
  }

  branch(facts, run) {
    const savedFacts = this.facts;
    const savedJournal = this.journal;
    const savedBegan = this.began;
    this.journal = new Map();
    this.began = nextSerial();
    this.addFacts(facts);
    let done = 0;
    const mods = new Map();
    let end;
    try {
      done = run() || 0;
    } finally {
      for (const [cell, old] of this.journal) {
        if (cell.born > this.began) {
          // It came into being on this way: nobody can have it without having gone this way.
          cell.v = this.known(cell.v);
          continue;
        }
        mods.set(cell, this.known(cell.v));
        if (this.open) this.keep(cell);
        cell.v = old;
        cell.wrote = nextSerial();
      }
      end = this.facts;
      this.facts = savedFacts;
      this.journal = savedJournal;
      this.began = savedBegan;
    }
    return { done, mods, facts: end };
  }

  takeSide(side) {
    for (const [cell, v] of side.mods) this.write(cell, v);
    this.facts = side.facts;
  }

  merge(a, b) {
    if (a.done && b.done) return Math.min(a.done, b.done);
    if (a.done || b.done) this.takeSide(a.done ? b : a);
    else this.arrive([a, b]);
    return 0;
  }

  // Goes on where several ways meet.
  arrive(sides) {
    if (sides.length === 1) return this.takeSide(sides[0]);
    const cells = new Set();
    for (const side of sides) for (const cell of side.mods.keys()) cells.add(cell);
    let lists = sides.map((side) => this.factsSince(side.facts, this.facts));
    const both = lists.reduce(meet);
    if (cells.size > 1) {
      // Variables that were set on the same way belong together: { query, error }.
      const branches = { k: 'branches' };
      lists = lists.map((list, i) => [...list, [branches, { side: i }]]);
    }
    for (const cell of cells) {
      this.write(cell, this.choose(sides.map((side, i) => ({ v: (side.mods.has(cell) ? side.mods.get(cell) : this.known(cell.v, side.facts)) ?? UNDEF, facts: lists[i] }))));
    }
    this.addFacts(both);
    return undefined;
  }

  // ----- what can be left in the middle: a function, a loop, a switch, a block with a name, a try ----------

  // The code behind it is reached on several ways, and on each of them a variable holds what it held where the way
  // began. That value is noted when the variable is written the next time.
  enter(kind, labels = EMPTY) {
    return (this.open = { kind, labels, up: this.open, start: this.facts, leaves: [], cells: new Map() });
  }

  leave(t) {
    t.leaves.push({ facts: this.facts, at: nextSerial(), since: null });
  }

  // break and continue
  jump(node) {
    const goes = node.type === 'ContinueStatement';
    const label = node.label?.name;
    let t = this.open;
    for (; t && t.kind !== 'function'; t = t.up) {
      if (goes ? t.kind === 'round' && (!label || t.labels.includes(label)) : label ? t.kind !== 'round' && t.labels.includes(label) : t.kind === 'loop' || t.kind === 'switch') {
        this.leave(t);
        break;
      }
    }
    return 1;
  }

  // An error leaves the nearest try.
  raise() {
    for (let t = this.open; t; t = t.up) if (t.kind === 'try') return this.leave(t);
    return undefined;
  }

  // The value of this variable goes now. Who has left since it was written has seen it.
  keep(cell) {
    for (let t = this.open; t; t = t.up) {
      const n = t.leaves.length;
      if (!n || t.leaves[n - 1].at < cell.born) continue;
      let seen = t.cells.get(cell);
      if (!seen) {
        // Who left before the variable was there knows nothing of it.
        let low = 0;
        for (let high = n; low < high;) {
          const middle = (low + high) >> 1;
          if (t.leaves[middle].at < cell.born) low = middle + 1;
          else high = middle;
        }
        t.cells.set(cell, (seen = { n: low, ways: [] }));
      }
      if (seen.n < n) this.note(t, seen, cell.v ?? UNDEF);
    }
  }

  note(t, seen, value) {
    const n = t.leaves.length;
    const v = n - seen.n === 1 ? this.known(value, t.leaves[n - 1].facts) : value;
    const last = seen.ways[seen.ways.length - 1];
    if (last && (last.v === v || seen.ways.length >= MAX_WAYS)) {
      last.v = join(last.v, v);
      last.to = n;
    } else seen.ways.push({ v, from: seen.n, to: n });
    seen.n = n;
  }

  // Goes on behind it: done says how the statement itself ended.
  close(t, done) {
    this.open = t.up;
    const n = t.leaves.length;
    if (!n) return done;
    const end = this.facts;
    const since = (leave) => (leave.since ??= this.factsSince(leave.facts, t.start));
    const atEnd = done ? null : this.factsSince(end, t.start);
    for (const [cell, seen] of t.cells) {
      if (seen.n < n) this.note(t, seen, cell.v ?? UNDEF);
      const ways = seen.ways.map((w) => ({ v: w.v, facts: EMPTY }));
      if (!done) ways.push({ v: this.known(cell.v ?? UNDEF, end), facts: atEnd });
      if (ways.length > 1 && apart(ways)) seen.ways.forEach((w, i) => {
        if (w.to - w.from <= 4) ways[i].facts = t.leaves.slice(w.from, w.to).map(since).reduce(meet);
      });
      this.write(cell, this.choose(ways));
    }
    if (t.kind === 'function') return done; // the caller learns from the values that are returned
    let after = atEnd ?? since(t.leaves[0]);
    for (const leave of t.leaves) if (after.length) after = meet(after, since(leave));
    this.facts = t.start;
    this.addFacts(after);
    return 0;
  }

  // ----- statements: 0 goes on, 1 break or continue, 2 return, 3 throw ------------------------------------

  hoist(list, scope) {
    for (const raw of list) {
      const node = raw.type === 'ExportNamedDeclaration' || raw.type === 'ExportDefaultDeclaration' ? raw.declaration : raw;
      if (!node) continue;
      if (node.type === 'FunctionDeclaration' && node.id) this.declare(scope, node.id.name, this.closure(node, scope));
      else if (node.type === 'ImportDeclaration') this.bindImport(node, scope);
    }
  }

  declare(scope, name, value) {
    const cell = new Cell(value);
    scope.vars.set(name, cell);
    return cell;
  }

  bindImport(node, scope) {
    const source = node.source.value;
    const file = this.project.resolve(this.frame.file, source);
    for (const spec of node.specifiers) {
      const name = spec.type === 'ImportDefaultSpecifier' ? 'default' : spec.type === 'ImportNamespaceSpecifier' ? '*' : spec.imported.name ?? spec.imported.value;
      this.declare(scope, spec.local.name, { k: 'imp', file, source: source.replace(/^node:/, ''), name });
    }
  }

  execList(list, scope) {
    for (const node of list) {
      const done = this.exec(node, scope);
      if (done) return done;
    }
    return 0;
  }

  execBlock(list, scope) {
    const inner = new Scope(scope);
    this.hoist(list, inner);
    return this.execList(list, inner);
  }

  exec(node, scope, labels = EMPTY) {
    this.step();
    switch (node.type) {
      case 'ExpressionStatement': {
        const value = this.eval(node.expression, scope);
        return value.k === 'never' ? 3 : 0;
      }
      case 'VariableDeclaration':
        for (const d of node.declarations) {
          if (node.declare) continue;
          const value = d.init ? this.eval(d.init, scope) : UNDEF;
          const target = node.kind === 'var' ? scope.fn : scope;
          if (d.id.type === 'Identifier') {
            this.bindName(target, d.id.name, this.withType(value, d.id, scope), node.kind === 'var', Boolean(d.init));
          } else this.bind(d.id, value, target, node.kind === 'var' ? 'var' : 'let');
        }
        return 0;
      case 'FunctionDeclaration':
        if (node.id && !scope.vars.has(node.id.name)) this.declare(scope, node.id.name, this.closure(node, scope));
        return 0;
      case 'ClassDeclaration': {
        const cls = this.evalClass(node, scope);
        if (node.id) this.declare(scope, node.id.name, cls);
        return 0;
      }
      case 'ReturnStatement': {
        let value = node.argument ? this.eval(node.argument, scope) : UNDEF;
        if (this.frame.fn?.node.async) value = this.settle(value);
        if (value.k === 'never') return 3;
        this.frame.returns.push({ v: this.known(value), facts: this.facts });
        if (this.frame.target) this.leave(this.frame.target);
        return 2;
      }
      case 'ThrowStatement':
        this.eval(node.argument, scope);
        this.raise();
        return 3;
      case 'IfStatement': {
        const c = this.cond(node.test, scope);
        const a = this.branch(c.t, () => this.exec(node.consequent, scope));
        const b = this.branch(c.f, () => (node.alternate ? this.exec(node.alternate, scope) : 0));
        return this.merge(a, b);
      }
      case 'BlockStatement':
      case 'StaticBlock':
        return this.execBlock(node.body, scope);
      case 'ForStatement': {
        const inner = new Scope(scope);
        if (node.init) {
          if (node.init.type === 'VariableDeclaration') this.exec(node.init, inner);
          else this.eval(node.init, inner);
        }
        // for (let i = 0; i < list.length; i++) takes one element in each round, like for...of.
        const counter = counterOf(node) && this.eval(node.test.right, inner).lengthOf ? this.lookup(inner, node.test.left.name) : null;
        if (counter) this.write(counter, NUM);
        return this.loop(() => {
          const c = node.test ? this.cond(node.test, inner) : UNSAID;
          let place;
          const round = this.branch(c.t, () => {
            const list = counter && this.eval(node.test.right, inner).lengthOf;
            const wrote = counter?.wrote;
            if (list) place = this.indexPlace(node.test.left, inner);
            if (place) place = list.k === 'arr' ? this.placeIn(list, place) : ':' + place;
            const done = this.body(node.body, inner, labels);
            if (counter && counter.wrote !== wrote) place = undefined; // some elements were left out
            if (!done && node.update) this.eval(node.update, inner);
            return done;
          });
          round.place = place;
          return round;
        }, labels);
      }
      case 'ForOfStatement':
      case 'ForInStatement': {
        const list = this.eval(node.right, scope);
        const every = node.type === 'ForInStatement' ? this.keyOf(list) : this.elementOf(list);
        return this.loop(() => {
          const inner = new Scope(scope);
          const place = this.somewhere();
          const round = this.branch(EMPTY, () => {
            const element = this.one(every, place);
            if (node.left.type === 'VariableDeclaration') this.bind(node.left.declarations[0].id, element, node.left.kind === 'var' ? scope.fn : inner, 'let');
            else this.bind(node.left, element, inner, 'assign');
            return this.body(node.body, inner, labels);
          });
          round.place = place;
          return round;
        }, labels);
      }
      case 'WhileStatement':
        return this.loop(() => {
          const c = this.cond(node.test, scope);
          return this.branch(c.t, () => this.body(node.body, scope, labels));
        }, labels);
      case 'DoWhileStatement':
        return this.loop(() => this.branch(EMPTY, () => {
          const done = this.body(node.body, scope, labels);
          if (!done) this.cond(node.test, scope);
          return done;
        }), labels, true);
      case 'SwitchStatement':
        return this.execSwitch(node, scope, labels);
      case 'TryStatement': {
        const t = node.handler ? this.enter('try') : null;
        const a = this.branch(EMPTY, () => this.exec(node.block, scope));
        let done;
        if (node.handler) {
          this.open = t.up;
          const b = this.branch(EMPTY, () => {
            // The block can stop at any point: what it wrote may or may not have happened.
            for (const [cell, v] of a.mods) this.write(cell, join(cell.v ?? UNDEF, v));
            for (const [cell, seen] of t.cells) for (const w of seen.ways) this.write(cell, join(cell.v ?? UNDEF, w.v));
            const inner = new Scope(scope);
            if (node.handler.param) this.bind(node.handler.param, failure(), inner, 'let');
            return this.execBlock(node.handler.body.body, inner);
          });
          done = this.merge(a, b);
        } else done = this.merge(a, { done: 3, mods: new Map(), facts: this.facts });
        if (node.finalizer) {
          const last = this.exec(node.finalizer, scope);
          if (last) return last;
        }
        return done;
      }
      case 'BreakStatement':
      case 'ContinueStatement': return this.jump(node);
      case 'LabeledStatement': {
        const names = [...labels, node.label.name];
        if (/^(?:For|While|DoWhile|Switch|Labeled)/.test(node.body.type)) return this.exec(node.body, scope, names);
        const t = this.enter('block', names);
        return this.close(t, this.exec(node.body, scope));
      }
      case 'ExportNamedDeclaration':
        return this.execExport(node, scope);
      case 'ExportDefaultDeclaration': {
        const d = node.declaration;
        let value;
        if (d.type === 'FunctionDeclaration') value = d.id ? this.read(scope.vars.get(d.id.name)) : this.closure(d, scope);
        else if (d.type === 'ClassDeclaration') {
          value = this.evalClass(d, scope);
          if (d.id) this.declare(scope, d.id.name, value);
        } else if (d.type === 'Identifier' && scope.vars.has(d.name)) {
          this.frame.module.exports.set('default', scope.vars.get(d.name));
          return 0;
        } else value = d.type.startsWith('TS') ? UNDEF : this.eval(d, scope);
        this.frame.module.exports.set('default', new Cell(value));
        return 0;
      }
      case 'ExportAllDeclaration': {
        const file = this.project.resolve(this.frame.file, node.source.value);
        const target = file ?? this.library.moduleValue(node.source.value.replace(/^node:/, ''));
        if (node.exported) this.frame.module.exports.set(node.exported.name, new Cell(file ? { k: 'imp', file, source: node.source.value, name: '*' } : target));
        else this.frame.module.stars.push(target);
        return 0;
      }
      case 'TSExportAssignment':
        this.write(this.frame.module.cjs, this.eval(node.expression, scope));
        return 0;
      case 'TSImportEqualsDeclaration':
        if (node.moduleReference.type === 'TSExternalModuleReference') this.declare(scope, node.id.name, this.requireValue(this.frame.file, node.moduleReference.expression.value));
        return 0;
      case 'TSEnumDeclaration':
        this.declare(scope, node.id.name, this.evalEnum(node, scope));
        return 0;
      case 'TSModuleDeclaration':
        return node.body && node.body.type === 'TSModuleBlock' && !node.declare ? this.execBlock(node.body.body, scope) : 0;
      default:
        return 0;
    }
  }

  // The body of a loop, once. A continue goes on at its end.
  body(node, scope, labels) {
    const t = this.enter('round', labels);
    return this.close(t, this.exec(node, scope));
  }

  // Runs the body twice: the second time stands for every later round. What is known at the end of each round about its
  // element is known about every element behind the loop, unless the loop was left before.
  loop(run, labels, atLeastOnce = false) {
    const t = this.enter('loop', labels);
    const start = this.facts;
    let done = 0;
    let every = null;
    let flags = EMPTY;
    for (let i = 0; i < 2; i++) {
      const round = run();
      if (round.done) {
        // No round comes to its end: nothing was done, or the loop was left.
        if (i === 0 && atLeastOnce) done = round.done;
        every = EMPTY;
        break;
      }
      const facts = round.place ? this.factsSince(round.facts, start) : EMPTY;
      const all = this.forAll(facts, round.place);
      every = every ? meet(every, all) : all;
      if (i === 0 && atLeastOnce) this.takeSide(round);
      else this.arrive([{ mods: NONE, facts: this.facts }, round]);
      if (!round.mods.size) break;
      if (!round.place) continue;
      if (i === 0) flags = this.flagsOf(round, facts);
      else this.takeFlags(flags, round, facts);
    }
    this.addFacts(every);
    return this.close(t, done);
  }

  // Variables that may say whether an element was refused: ok = false, error = '...'. A flag speaks of all elements when
  // its value behind a round tells its value in front of that round as well. A mark shows that.
  flagsOf(round, facts) {
    const flags = [];
    for (const [cell, first] of round.mods) {
      const { v } = cell;
      if ((v.k !== 'bool' && v.k !== 'un') || !canBe(v, true) || !canBe(v, false)) continue;
      const mark = { k: 'branches' };
      const { t, f } = this.truth(v);
      this.write(cell, { ...v, ...OWN_PARTS, ways: undefined, t: [[mark, { side: 1 }], ...t], f: [[mark, { side: 0 }], ...f] });
      flags.push({ cell, first, mark, facts, place: round.place });
    }
    return flags;
  }

  takeFlags(flags, round, facts) {
    for (const flag of flags) {
      const { cell } = flag;
      const last = round.mods.get(cell);
      if (!last || (cell.v.k !== 'bool' && cell.v.k !== 'un')) continue;
      const all = (side) => {
        const says = (v) => (side ? this.truth(v).t : this.truth(v).f);
        const late = says(last);
        if (!late.some(([v, c]) => v === flag.mark && c.side === side)) return EMPTY;
        return meet(this.forAll([...flag.facts, ...says(flag.first)], flag.place), this.forAll([...facts, ...late], round.place));
      };
      const t = all(1);
      const f = all(0);
      const now = this.truth(cell.v);
      if (t.length || f.length) this.write(cell, { ...cell.v, ...OWN_PARTS, ways: undefined, t: [...t, ...now.t], f: [...f, ...now.f] });
    }
  }

  execSwitch(node, scope, labels) {
    const value = this.eval(node.discriminant, scope);
    const inner = new Scope(scope);
    const t = this.enter('switch', labels);
    let worst = 3;
    let falling = null;
    let tests = [];
    let rest = false; // whether these labels hold default
    for (const c of node.cases) {
      if (c.test) tests.push(this.eval(c.test, inner));
      else rest = true;
      if (!c.consequent.length && c !== node.cases[node.cases.length - 1]) continue;
      const facts = rest ? EMPTY : this.matched(value, tests);
      const from = falling;
      const side = this.branch(from ? EMPTY : facts, () => {
        if (from) this.arrive([this.branch(facts, () => 0), from]);
        return this.execList(c.consequent, inner);
      });
      tests = [];
      rest = false;
      falling = side.done ? null : side;
      if (side.done) worst = Math.min(worst, side.done);
    }
    const ends = falling ? [falling] : [];
    // Without a default nothing may have matched.
    if (!node.cases.some((c) => !c.test)) ends.push({ mods: NONE, facts: this.facts });
    if (ends.length) this.arrive(ends);
    return this.close(t, ends.length ? 0 : worst);
  }

  // What is known behind case a: case b:
  matched(value, tests) {
    if (tests.length > 8) return this.sameAs(value, tests);
    const isTrue = value.k === 'lit' && value.v === true;
    return tests.map((test) => (isTrue ? this.truth(test).t : this.equal(value, test).t)).reduce(meet, null) ?? EMPTY;
  }

  execExport(node, scope) {
    const m = this.frame.module;
    if (node.exportKind === 'type') return 0;
    if (node.declaration) {
      const d = node.declaration;
      const done = this.exec(d, scope);
      const names = [];
      if (d.type === 'VariableDeclaration') for (const x of d.declarations) this.patternNames(x.id, names);
      else if (d.id) names.push(d.id.name);
      for (const name of names) if (scope.vars.has(name)) m.exports.set(name, scope.vars.get(name));
      return done;
    }
    const file = node.source ? this.project.resolve(this.frame.file, node.source.value) : null;
    for (const spec of node.specifiers) {
      const outer = spec.exported.name ?? spec.exported.value;
      if (node.source) {
        const name = spec.type === 'ExportNamespaceSpecifier' ? '*' : spec.type === 'ExportDefaultSpecifier' ? 'default' : spec.local.name ?? spec.local.value;
        m.exports.set(outer, new Cell({ k: 'imp', file, source: node.source.value.replace(/^node:/, ''), name }));
      } else {
        const local = spec.local.name;
        // The declaration may come later in the file.
        m.exports.set(outer, { get v() { return scope.vars.get(local)?.v ?? UNDEF; }, set v(x) { const c = scope.vars.get(local); if (c) c.v = x; }, born: 0 });
      }
    }
    return 0;
  }

  patternNames(p, out) {
    if (!p) return;
    switch (p.type) {
      case 'Identifier': out.push(p.name); break;
      case 'AssignmentPattern': this.patternNames(p.left, out); break;
      case 'RestElement': this.patternNames(p.argument, out); break;
      case 'ArrayPattern': for (const e of p.elements) this.patternNames(e, out); break;
      case 'ObjectPattern': for (const e of p.properties) this.patternNames(e.type === 'RestElement' ? e.argument : e.value, out); break;
      case 'TSParameterProperty': this.patternNames(p.parameter, out); break;
    }
  }

  // ----- names and patterns ------------------------------------------------------------------------------

  lookup(scope, name) {
    for (let s = scope; s; s = s.parent) {
      const cell = s.vars.get(name);
      if (cell) return cell;
    }
    return null;
  }

  bindName(scope, name, value, isVar, hasInit = true) {
    if (isVar) {
      const cell = scope.vars.get(name);
      if (cell) {
        if (hasInit) this.write(cell, value);
        return;
      }
    }
    this.declare(scope, name, value);
  }

  bind(pattern, value, scope, mode) {
    this.step();
    switch (pattern.type) {
      case 'Identifier':
        if (mode === 'assign') {
          const cell = this.lookup(scope, pattern.name);
          if (cell) this.write(cell, value);
          else this.declare(this.frame.module.scope, pattern.name, value);
        } else this.bindName(scope, pattern.name, value, mode === 'var');
        return;
      case 'AssignmentPattern': {
        let v = value;
        if (v.k === 'lit' && v.v === undefined) v = this.eval(pattern.right, scope);
        else if (v.k === 'src' || v.k === 'unk' || v.k === 'der') v = union([v, this.eval(pattern.right, scope)]);
        else if (v.k === 'un' && v.vs.some((x) => x.k === 'lit' && x.v === undefined)) v = union([...v.vs.filter((x) => !(x.k === 'lit' && x.v === undefined)), this.eval(pattern.right, scope)]);
        this.bind(pattern.left, v, scope, mode);
        return;
      }
      case 'ObjectPattern': {
        const taken = [];
        for (const p of pattern.properties) {
          if (p.type === 'RestElement') {
            this.bind(p.argument, this.without(value, taken), scope, mode);
            continue;
          }
          const key = p.computed ? this.keyText(this.eval(p.key, scope)) : p.key.name ?? String(p.key.value);
          if (key !== null) taken.push(key);
          this.bind(p.value, key === null ? this.elementOf(value) : this.getProp(value, key, p), scope, mode);
        }
        return;
      }
      case 'ArrayPattern':
        pattern.elements.forEach((e, i) => {
          if (!e) return;
          if (e.type === 'RestElement') this.bind(e.argument, this.rest(value, i), scope, mode);
          else this.bind(e, this.itemOf(value, i), scope, mode);
        });
        return;
      case 'RestElement':
        this.bind(pattern.argument, value, scope, mode);
        return;
      case 'TSParameterProperty': {
        this.bind(pattern.parameter, value, scope, mode);
        const names = [];
        this.patternNames(pattern.parameter, names);
        const self = this.frame.thisVal;
        if (names[0] && self && self.k === 'inst') self.props.set(names[0], new Cell(this.read(scope.vars.get(names[0]))));
        return;
      }
      case 'MemberExpression':
      case 'OptionalMemberExpression':
        this.assignMember(pattern, value, scope);
        return;
      default: {
        const inner = unwrapNode(pattern);
        if (inner !== pattern) this.bind(inner, value, scope, mode);
      }
    }
  }

  without(value, keys) {
    if (value.k !== 'obj') return value;
    const props = new Map();
    for (const [k, c] of value.props) if (!keys.includes(k)) props.set(k, new Cell(c.v));
    return obj(props, value.rest);
  }

  // The elements from a place on. Those before it are not among them, so a check of these says nothing about those.
  rest(value, from) {
    if (value.k !== 'arr') return arr([], this.known(this.nth(this.elementOf(value), 'from' + from)));
    const out = arr(value.items.slice(from), value.rest && from > value.items.length ? this.nth(value.rest, this.placeIn(value, 'from' + (from - value.items.length))) : value.rest);
    if (value.sure !== undefined) out.sure = Math.max(0, value.sure - from);
    return out;
  }

  // The element at a place that is known.
  itemOf(value, i, seen = undefined) {
    switch (value.k) {
      case 'arr': {
        const n = value.items.length;
        const sure = value.moved && n ? 0 : value.sure ?? n;
        if (i < sure) return this.known(value.items[i]);
        if (sure === n) return value.rest ? this.known(this.nth(value.rest, this.placeIn(value, i - n))) : UNDEF;
        // Behind a push that may not have happened, or behind elements that nobody counted, any of them can stand here.
        const rest = value.rest ? this.known(this.nth(value.rest, this.placeIn(value, i))) : UNDEF;
        const { facts } = this;
        const old = value.made?.get('#' + i);
        if (old && old.facts === facts && old.n === n && old.sure === sure && old.rest === rest) return old.now;
        const now = this.again(value, '#' + i, [...value.items.slice(sure).map((x) => this.known(x)), rest, UNDEF]);
        Object.assign(value.made.get('#' + i), { facts, n, sure, rest, now });
        return now;
      }
      case 'un': return this.partOfWays(value, '#' + i, (x, met) => this.itemOf(x, i, met), seen);
      case 'safe': return safe(this.itemOf(value.base, i), value.check);
      case 'src':
      case 'der':
      case 'unk': return this.known(this.nth(this.child(value, '[]'), ':' + i));
      default: return this.elementOf(value);
    }
  }

  // The name of a place in a list. The lists of split() and of a request keep their places when they are read again.
  placeIn(list, i) {
    return `${list.as ?? list.born}${list.moved ? '@' + list.moved : ''}:${i}`;
  }

  // A part of a value that is one of several, or of nothing. The ways share their values, so each is read once.
  partOfWays(v, key, part, seen = new Map()) {
    const ways = v.ways?.filter((w) => !isNullish(w.v));
    const from = ways?.length ? ways.map((w) => w.v) : v.vs.filter((x) => !isNullish(x));
    const parts = from.map((x) => {
      let out = seen.get(x);
      if (!out) seen.set(x, (out = part(x, seen)));
      return out;
    });
    return this.again(v, key, parts, ways?.length ? () => this.choose(parts.map((x, i) => ({ v: x, facts: ways[i].facts }))) : undefined);
  }

  // One element of a list that is an object of its own: a check of the first element says nothing about the second.
  // The same place gives the same object; without a place it is some element, a new one each time. Such a place keeps
  // its own elements: nobody can ask for them again when the loop has gone on.
  one(v, place = this.somewhere()) {
    return this.known(this.nth(v, place));
  }

  somewhere() {
    return { elements: new Map() };
  }

  nth(v, place) {
    switch (v.k) {
      case 'safe': {
        const base = this.nth(v.base, place);
        return v.passed ? this.passed(base, v.check) : safe(base, v.check);
      }
      case 'num': return v.of || v.lengthOf || v.indexIn ? { k: 'num', of: v.of ? this.nth(v.of, place) : null, outside: v.outside, prefix: v.prefix, why: v.why } : v;
      case 'bool': return v.t.length || v.f.length ? bool() : v;
      case 'arr': return v.pair ? Object.assign(arr(v.items.map((x) => this.nth(x, place))), { pair: true }) : v; // [key, value] of entries()
      case 'src':
      case 'der':
      case 'unk':
      case 'un':
      case 'text': break;
      default: return v; // a constant, or an object of the program that everybody shares
    }
    const at = place.elements ?? (v.nths ??= new Map());
    const key = place.elements ? v : place;
    let out = at.get(key);
    if (!out) at.set(key, (out = this.placed(v, place)));
    return out;
  }

  placed(v, place) {
    if (v.k === 'der') return this.stepFrom(this.nth(v.base, place), v);
    // x[].name at one place is the name of one element.
    if (v.up && !isEvery(v)) for (let i = 0, x = v.up; x && i < 40; i++, x = x.up ?? x.base) if (isEvery(x)) return this.stepFrom(this.nth(v.up, place), v);
    const out = { ...v, ...OWN_PARTS, whole: v, place };
    if (v.k === 'un') {
      const facts = (list) => list.map(([x, c]) => (c.side === undefined ? [this.nth(x, place), c] : [x, c]));
      out.vs = v.vs.map((x) => this.nth(x, place));
      const small = !v.ways || v.ways.reduce((n, w) => n + w.facts.length, 0) <= 60;
      out.ways = v.ways && small ? v.ways.map((w) => ({ ...w, v: this.nth(w.v, place), facts: facts(w.facts) })) : undefined;
      out.t = v.t && facts(v.t);
      out.f = v.f && facts(v.f);
      out.left = undefined;
    } else if (v.k !== 'text') {
      out.near = out;
      if (place[0] === ':' && v.name?.endsWith('[]')) out.name = `${v.name.slice(0, -2)}[${place.slice(1)}]`;
    }
    return out;
  }

  // The step that led to v, done again from another value.
  stepFrom(from, v) {
    if (v.k === 'der') {
      from.ders ??= new Map();
      let out = from.ders.get(v.step);
      if (!out) from.ders.set(v.step, (out = { ...v, ...OWN_PARTS, base: from }));
      return out;
    }
    const out = this.child(from, v.step);
    return v.whole ? this.nth(out, v.place) : out;
  }

  // For a part of one element: the same part of every element, as far as anybody has asked for it. What was checked
  // there holds here.
  wholesOf(v) {
    if (v.wholes) return v.wholes;
    const out = [];
    let all = true;
    const add = (w) => {
      if (!w) all = false;
      else if (out.length < 8) out.push(w);
    };
    if (v.whole) {
      add(v.whole);
      for (const w of this.wholesOf(v.whole)) {
        add(w);
        if (!v.place.elements) add(w.nths?.get(v.place));
      }
      if (!v.whole.wholes) all = false;
    } else if (v.step !== undefined) {
      let from = v.k === 'der' ? v.base : v.up;
      while (from && from.k === 'safe') from = from.base;
      if (from) {
        for (const w of this.wholesOf(from)) add((v.k === 'der' ? w.ders : w.kids)?.get(v.step));
        if (!from.wholes) all = false;
      }
    }
    if (all) v.wholes = out.length ? out : EMPTY;
    return out;
  }

  // The same part of every element, for a part of the element at this place; null when it is not one. Values share
  // their parts, so each is looked at once, and only so many of them.
  lift(v, place, seen = this.seenAt(place), depth = 0) {
    while (v.k === 'safe') v = v.base;
    if (v.place === place) return v.whole;
    if (v.k !== 'un' && v.step === undefined) return null;
    if (seen.has(v)) return seen.get(v);
    seen.set(v, null);
    if (depth > 40 || seen.size > 2000) return null;
    let out;
    if (v.k === 'un') {
      const list = [];
      for (const x of v.vs) {
        const to = x.k === 'lit' ? x : this.lift(x, place, seen, depth + 1);
        if (!to) return null;
        list.push(to);
      }
      out = list.some((x) => x.k !== 'lit') ? union(list) : null;
    } else {
      const from = v.k === 'der' ? v.base : v.up;
      const to = from ? this.lift(from, place, seen, depth + 1) : null;
      out = to && this.stepFrom(to, v);
    }
    seen.set(v, out);
    return out;
  }

  seenAt(place) {
    return place?.elements ? (place.lifted ??= new Map()) : new Map();
  }

  // Facts about the element at this place, turned into facts about every element.
  forAll(facts, place) {
    const out = [];
    const seen = this.seenAt(place);
    for (const [v, c] of facts) {
      const every = c.side === undefined ? this.lift(v, place, seen) : null;
      if (!every) continue;
      out.push([every.same ?? every, c]);
      if (every.k === 'un') for (const x of every.vs) this.factsOn(x, c, out);
    }
    return out;
  }

  // Every element of a list as one value: a check of it is a check of all. For a single one see one().
  elementOf(v) {
    switch (v.k) {
      case 'arr': {
        const list = v.items.map((x) => this.known(x));
        if (v.rest) list.push(this.known(v.rest));
        return list.length > 1 ? this.again(v, '[]', list) : list[0] ?? UNDEF;
      }
      case 'set': return this.elementOf(v.list);
      case 'map': return Object.assign(arr([v.keys ? this.elementOf(v.keys) : unk('key'), v.values ? this.elementOf(v.values) : unk('value')]), { pair: true });
      case 'un': return this.again(v, '[]', v.vs.map((x) => this.elementOf(x)));
      case 'safe': return safe(this.elementOf(v.base), v.check);
      case 'text':
      case 'lit': return typeof v.v === 'string' || v.k === 'text' ? v : UNDEF;
      case 'obj': return union([...[...v.props.values()].map((c) => this.read(c)), ...(v.rest ? [v.rest] : [])]);
      case 'src':
      case 'der':
      case 'unk': return this.known(this.child(v, '[]'));
      default: return unk('element');
    }
  }

  keyOf(v) {
    switch (v.k) {
      case 'obj': {
        const keys = [...v.props.keys()].map((k) => lit(k));
        if (v.rest) keys.push(this.known(this.child(v.rest.k === 'src' || v.rest.k === 'der' ? v.rest : unk('key'), '(key)')));
        return keys.length ? union(keys) : UNDEF;
      }
      case 'un': return union(v.vs.map((x) => this.keyOf(x)));
      case 'safe': return this.keyOf(v.base);
      case 'arr': return NUM;
      case 'src':
      case 'der':
      case 'unk': return this.known(this.child(v, '(key)'));
      default: return unk('key');
    }
  }

  // A part of data from outside. The same part is always the same object, so that a check on it is remembered.
  child(v, key) {
    if (v.k === 'safe') return this.child(v.base, key);
    v.kids ??= new Map();
    let out = v.kids.get(key);
    if (out) return out;
    const base = nameOf(v);
    const shown = key === '[]' ? '[]' : key === '(key)' ? ' (its keys)' : key[0] === '[' ? '[...]' : /^(?:[A-Za-z_$][\w$]*(?:\(\))?|\d+)$/.test(key) ? (/^\d/.test(key) ? `[${key}]` : '.' + key) : `[${JSON.stringify(key.length > 30 ? key.slice(0, 27) + '...' : key)}]`;
    let origin = originOf(v);
    if (v.k === 'src' && v.o === 'req') {
      origin = INNER_REQUEST.has(key) ? 'req' : REQUEST_KEYS.has(key) || (key === 'payload' && this.library.usesHapi) ? 'request' : 'session';
    }
    out = { k: 'src', o: origin === 'none' ? 'unknown' : origin, name: base ? base + shown : key, type: null, kids: null, up: v, step: key };
    for (let x = v; x; x = x.k === 'der' ? x.base : null) if (x.near) out.near = x.near;
    if (v.k === 'der' && v.through) out.through = v.through;
    if (v.k === 'src' && v.through) out.through = v.through;
    v.kids.set(key, out);
    return out;
  }

  keyText(v) {
    if (v.k === 'lit' && (typeof v.v === 'string' || typeof v.v === 'number')) return String(v.v);
    return null;
  }

  getProp(v, key, node = null, seen = undefined) {
    if (!v) return UNDEF;
    switch (v.k) {
      case 'obj': {
        const cell = v.props.get(key);
        if (cell) return this.read(cell);
        if (v.rest) return v.rest.k === 'src' || v.rest.k === 'der' ? this.partOf(v.rest, key) : this.known(v.rest);
        return UNDEF;
      }
      case 'inst': return this.instanceProp(v, key);
      case 'cls': {
        for (let c = v; c && c.k === 'cls'; c = c.parent) {
          const cell = c.statics.get(key);
          if (cell) return this.read(cell);
        }
        return key === 'name' ? lit(v.name || '') : UNDEF;
      }
      case 'ns': return this.getExport(v.file, key) ?? (key === 'default' ? v : unk('export ' + key));
      case 'un': {
        if (key === 'length' && v.vs.some((x) => !isNullish(x))) return { k: 'num', lengthOf: v };
        return this.partOfWays(v, key, (x, met) => this.getProp(x, key, node, met), seen);
      }
      case 'safe': {
        if (key === 'length') return { k: 'num', lengthOf: v };
        if (v.check.form === 'elements') return this.getProp(v.base, key, node);
        return this.getProp(v.base, key, node);
      }
      case 'arr':
        if (key === 'length') return { k: 'num', lengthOf: v };
        return isIndex(key) ? this.itemOf(v, Number(key)) : unk(key);
      case 'set':
      case 'map': return key === 'size' ? NUM : unk(key);
      case 'lit':
        if (typeof v.v === 'string') return key === 'length' ? NUM : /^\d+$/.test(key) ? lit(v.v[Number(key)]) : unk(key);
        return UNDEF;
      case 'text': return key === 'length' ? NUM : unk(key);
      case 'num':
      case 'bool': return UNDEF;
      case 'fn': {
        const cell = v.props?.get(key);
        return cell ? this.read(cell) : key === 'length' ? NUM : key === 'name' ? lit(v.node?.id?.name ?? '') : unk(key);
      }
      case 'ext': return this.library.member(this, v, key, node);
      case 'src':
      case 'der':
      case 'unk':
        if (key === 'length' || key === 'size') return key === 'size' ? NUM : { k: 'num', lengthOf: v };
        if (isIndex(key) && !v.kids?.has(key)) return this.itemOf(v, Number(key));
        return this.partOf(v, key);
      default: return unk(key);
    }
  }

  // obj[key] with a key that is not a constant.
  lookupDynamic(o, keyValue, node, place = undefined) {
    if (o.k === 'un') return union(o.vs.filter((x) => x.k !== 'lit').map((x) => this.lookupDynamic(x, keyValue, node, place)));
    if (this.isNumberValue(keyValue)) return this.one(this.elementOf(o), place && (o.k === 'arr' ? this.placeIn(o, place) : ':' + place));
    const constants = this.constantsOf(keyValue);
    if (constants && o.k !== 'src' && o.k !== 'unk') return union(constants.map((c) => this.getProp(o, String(c), node)));
    if (o.k === 'obj') {
      const values = [...o.props.values()].map((c) => this.read(c));
      if (o.rest) values.push(this.known(this.child(o.rest.k === 'src' || o.rest.k === 'der' ? o.rest : unk('value'), '[]')));
      const out = union([...values, UNDEF]);
      if (!o.rest && out.k === 'un') return { ...out, t: [[keyValue.k === 'safe' ? keyValue.base : keyValue, constantsCheck([...o.props.keys()], `is looked up in a fixed table (${labelOf(node?.object ?? null)})`)]] };
      return out;
    }
    if (o.k === 'arr') return this.one(this.elementOf(o), place && this.placeIn(o, place));
    if (o.k === 'inst' || o.k === 'cls') return unk('dynamic property');
    if (o.k === 'src' || o.k === 'der' || o.k === 'unk') return this.known(this.child(o, `[${nameOf(keyValue) ?? 'key'}${this.keyMark(keyValue)}]`));
    if (o.k === 'ext') return this.library.member(this, o, null, node) ?? unk('property');
    return unk('property');
  }

  // Two keys with one name are two keys when each is another element of a list: x[names[0]] and x[names[1]].
  keyMark(v) {
    while (v.k === 'safe' || v.k === 'der') v = v.base;
    if (!v.near) return '';
    v.near.sid ??= nextSerial();
    return '#' + v.near.sid;
  }

  // Which element p[i] means: the same one until i is written again. undefined: nobody can tell.
  indexPlace(node, scope) {
    let last = 0;
    let left = 12;
    const same = (n) => {
      n = unwrapNode(n);
      if (--left < 0) return false;
      switch (n.type) {
        case 'NumericLiteral': return true;
        case 'Identifier': {
          const cell = this.lookup(scope, n.name);
          if (cell) last = Math.max(last, cell.wrote ?? 0, cell.born);
          return Boolean(cell);
        }
        case 'BinaryExpression': return n.left.type !== 'PrivateName' && same(n.left) && same(n.right);
        case 'MemberExpression': return !n.computed && n.property.name === 'length' && same(n.object);
        default: return false;
      }
    };
    return same(node) ? `${labelOf(node)}|${last}` : undefined;
  }

  assignMember(node, value, scope) {
    const target = this.eval(node.object, scope);
    const key = node.computed ? this.keyText(this.eval(node.property, scope)) : node.property.type === 'PrivateName' ? '#' + node.property.id.name : node.property.name;
    this.setProp(target, key, value, node, scope);
  }

  setProp(target, key, value, node = null, scope = null) {
    switch (target.k) {
      case 'obj':
      case 'inst':
        this.touch(target);
        this.fill(target, true);
        if (key === null) {
          if (target.k === 'obj') {
            const k = node && scope ? this.eval(node.property, scope) : null;
            target.rest = target.rest ? join(target.rest, value) : value;
            if (k && (k.k === 'src' || k.k === 'der')) target.openKey = k;
          }
          return;
        }
        this.put(target.props, key, value, target.born);
        return;
      case 'cls':
        this.oldest = 0;
        if (key !== null) this.put(target.statics, key, value);
        return;
      case 'fn':
        this.oldest = 0;
        target.props ??= new Map();
        if (key !== null) this.put(target.props, key, value);
        return;
      case 'arr':
        this.pushTo(target, value, node);
        if (key === 'length') target.filled = null; // errors.length = 0
        return;
      case 'un':
        for (const v of target.vs) if (v.k !== 'lit') this.setProp(v, key, value, node, scope);
        return;
      case 'src':
      case 'der':
      case 'unk':
        if (key !== null) {
          // req.user = ..., ctx.state.x = ...: the new value is seen by the code that runs after it.
          this.oldest = 0;
          target.written ??= new Map();
          this.put(target.written, key, value, 0, target.written.has(key) ? UNDEF : this.child(target, key));
        }
        return;
      default:
    }
  }

  // Writes a property of something that is there already. On every way that does not come along here it holds what it held.
  put(props, key, value, born = 0, before = UNDEF) {
    let cell = props.get(key);
    if (!cell) {
      cell = new Cell(before);
      cell.born = born;
      props.set(key, cell);
    }
    this.write(cell, value);
  }

  // What was written there, or the part as it came.
  partOf(v, key) {
    const cell = v.written?.get(key);
    return cell ? this.read(cell) : this.known(this.child(v, key));
  }

  // Something is put into a list or an object that was empty: whoever finds it empty afterwards knows which checks have
  // passed. That does not hold when there may have been nothing to put in, or when it happens later, in an async
  // function that nobody waits for.
  fill(target, certain) {
    const { filled } = target;
    if (!filled) return;
    for (let f = this.frame; certain && f && f.began > target.born; f = f.up) if (f.late) certain = false;
    this.write(filled, certain ? lit(true) : bool(EMPTY, this.truth(this.read(filled)).f));
  }

  pushTo(list, value, node, certain = true) {
    // From here on nobody knows which element stands where: the push may not happen, or uncounted elements stand before it.
    if (list.sure === undefined && (list.rest || list.born < this.began)) list.sure = list.items.length;
    this.fill(list, certain);
    if (node) {
      this.touch(list);
      list.pushed ??= new Map();
      const n = (list.pushed.get(node) || 0) + 1;
      list.pushed.set(node, n);
      if (n > 2) {
        list.rest = list.rest ? join(list.rest, value) : value;
        return;
      }
    }
    if (list.items.length >= 64) list.rest = list.rest ? join(list.rest, value) : value;
    else list.items.push(value);
  }

  // ----- promises ----------------------------------------------------------------------------------------

  // What an async function returns. Its checks have run when the promise is awaited: until then the caller knows
  // nothing of them, and an error in it stops nobody.
  promised(value, after) {
    if (!after.length && value.k !== 'never' && !tellsMore(value)) return value;
    const { k } = value;
    const promise = k === 'never' || k === 'lit' || k === 'num' || k === 'bool' ? unk('promise') : { ...bare(value), from: null };
    promise.solid = true;
    promise.pending = { value, after };
    return promise;
  }

  // await
  settle(v) {
    const { value, after } = this.settled(v);
    if (after.length) this.addFacts(after);
    return value === v ? v : this.known(value);
  }

  settled(v) {
    if (v.pending) return v.pending;
    if (v.k !== 'un' || !v.vs.some((x) => x.pending)) return { value: v, after: EMPTY };
    const ways = [];
    for (const w of v.ways ?? v.vs.map((x) => ({ v: x, facts: EMPTY }))) {
      const { value, after } = this.settled(w.v);
      if (value.k !== 'never') ways.push({ v: value, facts: after.length ? [...w.facts, ...after] : w.facts });
    }
    return this.outcome(ways);
  }

  // One of several ways was taken, and nobody knows which: what is known on all of them.
  outcome(ways) {
    if (!ways.length) return { value: NEVER, after: EMPTY };
    let after = ways[0].facts;
    for (const w of ways.slice(1)) after = meet(after, w.facts);
    return { value: this.oneOf(ways), after };
  }

  // Promise.all(): when it is there, every one of the promises is.
  together(list) {
    if (list.k === 'un') return union(list.vs.map((x) => this.together(x)));
    if (list.k !== 'arr' || !(list.rest?.pending || list.items.some((x) => x.pending || x.k === 'un'))) return list;
    let after = EMPTY;
    let fails = false;
    const one = (v, i) => {
      const got = this.settled(v);
      if (got.after.length) after = [...after, ...got.after];
      if (got.value.k !== 'never') return got.value;
      if (i < (list.sure ?? list.items.length)) fails = true;
      return UNDEF;
    };
    const out = arr(list.items.map(one), list.rest ? one(list.rest, Infinity) : null);
    [out.all, out.as, out.sure] = [list.all, list.as ?? list.born, list.sure];
    return this.promised(fails ? NEVER : out, after);
  }

  // p.then(f, g), p.catch(g) and p.finally(f). The functions run later: what they check is known behind them and not
  // in the code that goes on here.
  later(p, key, args, node) {
    const before = this.facts;
    const ways = [];
    const sides = [{ mods: NONE, facts: before }];
    const run = (fn, given, value) => {
      const side = this.branch(EMPTY, () => {
        const v = fn && fn.k !== 'lit' ? this.settle(this.library.callback(this, fn, given, node)) : value;
        if (v.k === 'never') return 3;
        ways.push({ v: key === 'finally' ? value : this.known(v), facts: this.factsSince(this.facts, before) });
        return 0;
      });
      if (!side.done && side.mods.size) sides.push({ mods: side.mods, facts: before });
      this.facts = before;
    };
    const value = this.settle(p);
    if (value.k === 'never') {
      if (key === 'finally') run(args[0], EMPTY, value);
      this.facts = before;
    } else if (key === 'catch') run(null, EMPTY, value);
    else run(args[0], key === 'then' ? [value] : EMPTY, value);
    const failed = key === 'then' ? args[1] : key === 'catch' ? args[0] : null;
    if (failed && failed.k !== 'lit') run(failed, [failure()], UNDEF);
    this.arrive(sides);
    const out = this.outcome(ways);
    return this.promised(out.value, out.after);
  }

  // list.forEach(run)
  forEach(every, once, run) {
    this.loop(() => {
      const place = this.somewhere();
      const round = this.branch(EMPTY, () => (run(this.one(every, place)).k === 'never' ? 3 : 0));
      round.place = place;
      return round;
    }, EMPTY, once);
  }

  about(facts, every) {
    return facts.filter(([v]) => isPart(v, every));
  }

  // Runs what is known to run only for the elements of a list. There may be none, so nothing else is known afterwards.
  forElements(every, certain, run) {
    const before = this.facts;
    let out;
    const side = this.branch(EMPTY, () => {
      out = run();
      return out.k === 'never' ? 3 : 0;
    });
    if (certain) {
      this.takeSide(side);
      return out;
    }
    if (side.mods.size && !side.done) this.arrive([{ mods: NONE, facts: before }, { mods: side.mods, facts: before }]);
    this.addFacts(this.about(this.factsSince(side.facts, before), every));
    return out.pending && out.pending.after.length ? this.promised(out.pending.value, this.about(out.pending.after, every)) : out;
  }

  // Runs a function that somebody else may call later, or never.
  maybe(run) {
    let out;
    const before = this.facts;
    const side = this.branch(EMPTY, () => {
      out = run();
      return out.k === 'never' ? 3 : 0;
    });
    if (side.mods.size && !side.done) this.arrive([{ mods: NONE, facts: before }, { mods: side.mods, facts: before }]);
    return out;
  }

  // One of several functions is called, and nobody knows which: only what each of them checks is known afterwards.
  either(list, complete, run) {
    const out = [];
    const sides = complete ? [] : [{ mods: NONE, facts: this.facts }];
    for (const x of list) {
      const side = this.branch(x.facts ?? EMPTY, () => {
        const v = run(x);
        if (v.k === 'never') return 3;
        out.push(v);
        return 0;
      });
      if (!side.done) sides.push(side);
    }
    if (sides.length) this.arrive(sides);
    return out.length || !complete ? out : [NEVER];
  }

  // ----- conditions --------------------------------------------------------------------------------------

  truth(v) {
    if (v.pending) return UNSAID; // a promise counts as true, whatever comes out of it
    if (v.k === 'bool') return v;
    if (v.k === 'num' && v.lengthOf) return { t: EMPTY, f: this.whenEmpty(v.lengthOf) };
    if (v.k !== 'un' && v.k !== 'src' && v.k !== 'der' && v.k !== 'unk' && v.k !== 'safe') return v.t || v.f ? { t: v.t ?? EMPTY, f: v.f ?? EMPTY } : UNSAID;
    const { t = EMPTY, f = EMPTY } = v.k === 'un' ? this.truthOfWays(v) : v;
    const own = this.factsOn(v, NOTHING);
    return { t, f: f.length ? [...f, ...own] : own };
  }

  // What is known when one of several values counts as true, and when it counts as false: what holds on every
  // way that can lead there.
  truthOfWays(v) {
    if (v.t || v.f) return v;
    // Kept, because a value with ways can hold others with ways.
    if (v.tested) return v.tested;
    const ways = v.ways ?? v.vs.map((x) => ({ v: x, facts: EMPTY }));
    v.tested = {
      t: this.onWays(ways, (w) => canBe(w.v, true), (x) => this.truth(x).t),
      f: this.onWays(ways, (w) => !w.full && canBe(w.v, false), (x) => this.truth(x).f),
    };
    return v.tested;
  }

  // What holds on every way that is possible, with what the value of the way itself says.
  onWays(ways, possible, inner) {
    let out = null;
    for (const w of ways) {
      if (!possible(w)) continue;
      const more = inner(w.v);
      const all = !more.length ? w.facts : w.facts.length ? [...more, ...w.facts] : more;
      out = out ? meet(out, all) : all;
      if (!out.length) break;
    }
    return out ?? EMPTY;
  }

  // What is known when a text or a list has the length 0.
  whenEmpty(v) {
    if (v.k === 'arr') {
      // The elements of a filtered list are not all elements.
      const none = v.all && v.rest && !v.items.length ? this.factsOn(v.rest, NOTHING) : EMPTY;
      // errors.push(...) tells what was wrong; without it every check has passed.
      return v.filled && !v.moved ? [...none, ...this.truth(this.read(v.filled)).f] : none;
    }
    if (v.ways) return [...this.onWays(v.ways, (w) => !this.isFilled(w.v), (x) => this.whenEmpty(x)), ...this.factsOn(v, NOTHING)];
    const out = this.factsOn(v, NOTHING);
    if (v.k === 'src' || v.k === 'der' || v.k === 'unk') out.push([this.child(v, '[]'), NOTHING]);
    return out;
  }

  cond(node, scope) {
    return this.truth(this.eval(node, scope));
  }

  constantsOf(v) {
    if (v.k === 'lit' && (typeof v.v !== 'object' || v.v === null)) return [v.v];
    if (v.k === 'safe' && v.check.values) return v.check.values;
    if (v.k === 'un') {
      const out = [];
      for (const x of v.vs) {
        const c = this.constantsOf(x);
        if (!c) return null;
        out.push(...c);
      }
      return out;
    }
    return null;
  }

  // Facts for "value is one of these constants".
  sameAs(value, constants, why = 'is compared with fixed values') {
    const list = [];
    for (const c of constants) {
      const known = this.constantsOf(c);
      if (!known) return EMPTY;
      list.push(...known);
    }
    const check = { ...constantsCheck(list, why), values: list.length <= 40 ? list : undefined };
    return this.factsOn(value, check);
  }

  // A check on a converted value also says something about the value before the conversion.
  factsOn(value, check, out = []) {
    let v = value;
    for (let i = 0; i < 8 && v; i++) {
      if (v.k === 'safe') {
        v = v.base;
        continue;
      }
      if (v.k === 'lit') break;
      out.push([v.same ?? v, check]);
      if (v.k === 'un') {
        // Which of the values it is stays open. Only x of x || 'id' is known as well: it is empty or was checked.
        if (v.left && !check.weak) check = widen(NOTHING, check);
        const next = v.left ?? this.onlyMember(v, check);
        if (!next) break;
        v = next;
        continue;
      }
      if (v.k === 'der' && (v.via === 'toLowerCase' || v.via === 'toUpperCase' || v.via === 'same')) {
        check = { ...check, mask: T.swapCase(check.mask ?? T.ALL), values: undefined };
        v = v.base;
        continue;
      }
      if (v.k === 'der' && v.via === 'trim' && check.mask !== undefined) {
        // The value before trim() can hold white space at its ends and nothing else.
        check = { ...check, mask: check.mask | T.SPACE, words: Math.max(check.words ?? 1, 1), values: undefined };
        v = v.base;
        continue;
      }
      if (v.k === 'num' && v.of && !v.prefix && check.form === 'number') {
        v = v.of;
        continue;
      }
      break;
    }
    return out;
  }

  // The one value of a union that can have passed the check: its constants are not in the list.
  onlyMember(v, check) {
    const open = v.vs.filter((x) => x.k !== 'lit' || check.weak || (check.empty ? !x.v : check.values ? check.values.some((c) => String(c) === String(x.v)) : T.within(T.charsOf(String(x.v)), check.mask ?? T.ALL)));
    return open.length === 1 && open[0].k !== 'lit' && open[0].k !== 'un' ? open[0] : null;
  }

  isNumberValue(v) {
    return v.k === 'num' || (v.k === 'lit' && (typeof v.v === 'number' || typeof v.v === 'bigint')) || (v.k === 'un' && v.vs.every((x) => this.isNumberValue(x)));
  }

  compare(op, a, b) {
    if (op === '===' || op === '==' || op === '!==' || op === '!=') {
      const { t, f } = this.equal(a, b, op.length === 2);
      return op[0] === '=' ? bool(t, f) : bool(f, t);
    }
    if ((a.lengthOf && b.k === 'lit') || (b.lengthOf && a.k === 'lit')) return this.compareLength(op, a, b);
    if (a.lengthOf && b.lengthOf) {
      const [left, right] = [this.allTaken(a, b), this.allTaken(b, a)];
      return op === '<' ? bool(EMPTY, left) : op === '>' ? bool(EMPTY, right) : op === '>=' ? bool(left) : bool(right);
    }
    // < and > convert to a number only when the other side is a number.
    let t = EMPTY;
    let f = EMPTY;
    if (a.indexIn && b.k === 'lit') {
      if ((op === '>' && b.v === -1) || (op === '>=' && b.v === 0)) t = a.indexIn;
      if ((op === '<' && b.v === 0) || (op === '<=' && b.v === -1)) f = a.indexIn;
      return bool(t, f);
    }
    const why = { ...NUMERIC_CHECK, why: 'is compared with a number' };
    if (this.isNumberValue(b)) t = this.factsOn(a, why);
    else if (this.isNumberValue(a)) t = this.factsOn(b, why);
    return bool(t, f);
  }

  // What is known when a and b are equal (t), and when they are not (f).
  equal(a, b, loose = false) {
    const [x, c] = b.k === 'lit' || this.constantsOf(b) ? [a, b] : [b, a];
    if (x.pending || c.pending) return UNSAID;
    if (c.k !== 'lit') {
      let t = EMPTY;
      if (x.lengthOf && c.lengthOf) t = [...this.allTaken(x, c), ...this.allTaken(c, x)];
      else if (this.constantsOf(c)) t = this.sameAs(x, [c]);
      else if (a.k === 'num' && b.k !== 'num') t = this.factsOn(b, { ...NUMERIC_CHECK, why: 'is compared with its own number' });
      else if (b.k === 'num' && a.k !== 'num') t = this.factsOn(a, { ...NUMERIC_CHECK, why: 'is compared with its own number' });
      return { t, f: EMPTY };
    }
    if (x.typeOf) {
      if (c.v === 'number' || c.v === 'boolean' || c.v === 'bigint') return { t: this.factsOn(x.typeOf, { ...NUMERIC_CHECK, why: `is checked with typeof === '${c.v}'` }), f: EMPTY };
      return { t: c.v === 'undefined' ? this.factsOn(x.typeOf, NOTHING) : EMPTY, f: EMPTY };
    }
    if (x.lengthOf && typeof c.v === 'number') return this.compareLength('===', x, c);
    let t = this.waysEqual(x, c, loose, true);
    let f = this.waysEqual(x, c, loose, false);
    if (isNullish(c)) {
      t = [...t, ...this.truth(x).f];
      // Not null says that a match was found, because the value is a list or null.
      const rest = (x.k === 'un' ? x.vs : [x]).filter((v) => !(isNullish(v) && (loose || v.v === c.v)));
      if (rest.length && !rest.some((v) => canBe(v, false))) f = [...f, ...this.truth(x).t];
    } else if (typeof c.v === 'boolean') {
      const inner = this.truth(x);
      if (c.v) t = [...t, ...inner.t];
      else if (!loose || isBoolean(x)) t = [...t, ...inner.f];
      if (isBoolean(x)) f = [...f, ...(c.v ? inner.f : inner.t)];
    } else if (x.indexIn && c.v === -1) f = [...f, ...x.indexIn];
    else if (this.constantsOf(c)) t = [...t, ...this.sameAs(x, [c])];
    return { t, f };
  }

  // What holds on every way on which the value can be equal to a constant (want), or can differ from it.
  waysEqual(x, c, loose, want) {
    if (!x.ways) return EMPTY;
    const equal = (v) => (loose ? v.v == c.v : v.v === c.v); // eslint-disable-line eqeqeq
    const can = (v) => {
      if (v.k === 'un') return v.vs.some(can);
      if (v.k === 'lit') return equal(v) === want;
      return !want || !(v.pending || v.k === 'obj' || v.k === 'arr' || v.k === 'fn' || v.k === 'inst' || (v.k === 'bool' && typeof c.v !== 'boolean'));
    };
    return this.onWays(x.ways, (w) => can(w.v) && !(w.full && want && !c.v), (v) => (v.k === 'bool' && typeof c.v === 'boolean' ? (c.v === want ? v.t : v.f) : this.waysEqual(v, c, loose, want)));
  }

  // A filtered list that is as long as the whole list: every element has passed, when neither was changed since.
  allTaken(part, whole) {
    const own = (v) => (v.k === 'safe' ? own(v.base) : v.same ?? v);
    const { taken } = part.lengthOf;
    if (!taken || own(taken.from) !== own(whole.lengthOf)) return EMPTY;
    return [part.lengthOf, taken.list].some((list) => list.changed > taken.at || list.moved > taken.at) ? EMPTY : taken.facts;
  }

  // A list that holds an element whatever happened before. What was pushed in a branch may be missing.
  isFilled(v) {
    return v.k === 'arr' && !v.moved && Boolean(v.split || (v.sure ?? v.items.length));
  }

  // x.length compared with a number: only what it says about the length 0 matters.
  compareLength(op, a, b) {
    const [list, n] = a.lengthOf ? [a.lengthOf, b] : [b.lengthOf, a];
    if (n.k !== 'lit' || typeof n.v !== 'number') return bool();
    const turned = a.lengthOf ? op : { '<': '>', '>': '<', '<=': '>=', '>=': '<=' }[op] ?? op;
    const holds = (length) => (turned === '===' ? length === n.v : turned === '<' ? length < n.v : turned === '>' ? length > n.v : turned === '<=' ? length <= n.v : length >= n.v);
    // Lengths up to two decide: a comparison with a larger number treats 1 and 2 like 0.
    const only = (want) => holds(0) === want && holds(1) !== want && holds(2) !== want && holds(1e9) !== want;
    return bool(only(true) ? this.whenEmpty(list) : EMPTY, only(false) ? this.whenEmpty(list) : EMPTY);
  }

  // ----- expressions -------------------------------------------------------------------------------------

  eval(node, scope) {
    this.step();
    if (++this.exprDepth > EXPRESSION_DEPTH) {
      this.exprDepth--;
      return unk('nesting');
    }
    try {
      return this.evalNode(node, scope) ?? unk('value');
    } finally {
      this.exprDepth--;
    }
  }

  hole(value, node, how = 'template') {
    return new Hole(value, this.frame.file, node, labelOf(node), how);
  }

  toParts(value, node, how) {
    if (!value) return ['undefined'];
    if (value.k === 'num' && !value.of && !value.outside) return ['0'];
    if (value.k === 'bool') return ['true'];
    if (value.k === 'arr') return this.joinParts(value, ',', node);
    if (value.k === 'safe' && isText(value.base) && value.check.keep) return value.base.k === 'text' ? value.base.parts : [String(value.base.v)];
    if (value.k === 'obj' || value.k === 'inst') {
      const own = this.getProp(value, 'toString');
      if (own.k === 'fn') return this.toParts(this.call(own, value, [], node), node, how);
      return ['[object Object]'];
    }
    return partsOf(value, (v) => (v.k === 'lit' ? String(v.v) : v.k === 'num' && !v.of && !v.outside ? '0' : v.k === 'bool' ? 'true' : v.k === 'arr' ? { alt: [this.joinParts(v, ',', node)] } : this.hole(v, node, how)));
  }

  joinParts(list, separator, node) {
    const out = [];
    const items = list.items.map((x) => this.known(x));
    items.forEach((item, i) => {
      if (i) out.push(separator);
      out.push(...this.toParts(item, node, 'join'));
    });
    if (list.rest) {
      const again = this.toParts(this.known(list.rest), node, 'join');
      if (items.length) out.push({ alt: [[], [separator, ...again]] });
      else out.push(...again, { alt: [[], [separator, ...again]] });
    }
    return out;
  }

  // SQL text that was composed here; whether it reaches a database call is seen later.
  composed(node, value) {
    const record = this.texts.get(node);
    if (record) {
      record.seen = true;
      if (record.roots.size < 12) record.roots.add(this.root);
      if (value.k === 'text') this.onText(value, this.root);
    }
    return value;
  }

  // A function that returns SQL text: its parts may have been put together in several steps.
  returnedText(value, depth = 0) {
    if (value.k === 'text') {
      if (value.sql === undefined) {
        const words = [];
        let left = 300;
        const walk = (parts) => {
          for (const p of parts) {
            if (--left < 0) return;
            if (typeof p === 'string') words.push(p);
            else if (p && p.alt) p.alt.forEach(walk);
            else words.push(' ? ');
          }
        };
        walk(value.parts);
        value.sql = isSqlText(words.join(''));
      }
      if (value.sql) this.onText(value, this.root);
    } else if (depth < 3) {
      if (value.k === 'un') for (const x of value.vs) this.returnedText(x, depth + 1);
      else if (value.k === 'arr') for (const x of value.items.slice(0, 12)) this.returnedText(x, depth + 1);
      else if (value.k === 'obj') for (const c of [...value.props.values()].slice(0, 20)) if (c.v && c.v.k !== 'imp') this.returnedText(c.v, depth + 1);
    }
  }

  concat(values, nodes) {
    if (values.every((v) => this.isNumberValue(v))) return num();
    const parts = [];
    values.forEach((v, i) => parts.push(...this.toParts(v, nodes[i], 'concat')));
    return text(parts);
  }

  evalNode(node, scope) {
    switch (node.type) {
      case 'StringLiteral': return lit(node.value);
      case 'NumericLiteral': return lit(node.value);
      case 'BooleanLiteral': return lit(node.value);
      case 'BigIntLiteral': return lit(node.value);
      case 'NullLiteral': return NULL;
      case 'RegExpLiteral': return { k: 'lit', v: { re: node.pattern, flags: node.flags } };
      case 'TemplateLiteral': {
        const parts = [];
        node.quasis.forEach((q, i) => {
          parts.push(q.value.cooked ?? q.value.raw);
          if (i < node.expressions.length) {
            const e = node.expressions[i];
            parts.push(...this.toParts(this.eval(e, scope), e, 'template'));
          }
        });
        return this.composed(node, text(parts));
      }
      case 'TaggedTemplateExpression': return this.evalTagged(node, scope);
      case 'Identifier': return this.evalName(node, scope);
      case 'ThisExpression': return this.frame.thisVal ?? UNDEF;
      case 'Super': return unk('super');
      case 'TSAsExpression':
      case 'TSSatisfiesExpression':
      case 'TSNonNullExpression':
      case 'TSTypeAssertion':
      case 'TSInstantiationExpression':
      case 'TypeCastExpression':
      case 'ParenthesizedExpression': return this.eval(node.expression, scope);
      case 'AwaitExpression': {
        AWAITED.add(node.argument);
        const value = this.settle(this.eval(node.argument, scope));
        this.raise();
        return value;
      }
      case 'YieldExpression': {
        const value = node.argument ? this.eval(node.argument, scope) : UNDEF;
        if (this.frame.yields) this.frame.yields.push(node.delegate ? this.elementOf(value) : value);
        return unk('yield');
      }
      case 'MemberExpression':
      case 'OptionalMemberExpression': return this.evalMember(node, scope);
      case 'BinaryExpression': return this.evalBinary(node, scope);
      case 'LogicalExpression': return this.evalLogical(node, scope);
      case 'ConditionalExpression': {
        const c = this.cond(node.test, scope);
        let a;
        let b;
        const left = this.branch(c.t, () => {
          a = this.known(this.eval(node.consequent, scope));
          return a.k === 'never' ? 3 : 0;
        });
        const right = this.branch(c.f, () => {
          b = this.known(this.eval(node.alternate, scope));
          return b.k === 'never' ? 3 : 0;
        });
        const ways = [{ v: a, facts: this.factsSince(left.facts, this.facts) }, { v: b, facts: this.factsSince(right.facts, this.facts) }];
        this.merge(left, right);
        return left.done ? b : right.done ? a : this.oneOf(ways);
      }
      case 'UnaryExpression': return this.evalUnary(node, scope);
      case 'UpdateExpression': {
        const old = this.eval(node.argument, scope);
        const value = old.k === 'num' || old.k === 'lit' ? NUM : num(old);
        this.bind(node.argument, value, scope, 'assign');
        return value;
      }
      case 'AssignmentExpression': return this.evalAssign(node, scope);
      case 'SequenceExpression': {
        let value = UNDEF;
        for (const e of node.expressions) value = this.eval(e, scope);
        return value;
      }
      case 'ObjectExpression': return this.evalObject(node, scope);
      case 'ArrayExpression': {
        const out = arr();
        if (!node.elements.length) out.filled = new Cell(lit(false));
        for (const e of node.elements) {
          if (!e) out.items.push(UNDEF);
          else if (e.type === 'SpreadElement') this.spreadInto(out, this.eval(e.argument, scope));
          else this.pushTo(out, this.eval(e, scope), null);
        }
        return out;
      }
      case 'FunctionExpression':
      case 'ArrowFunctionExpression': return this.closure(node, scope);
      case 'ClassExpression': return this.evalClass(node, scope);
      case 'NewExpression': {
        const made = this.evalNew(node, scope);
        if (made.k === 'unk' || made.k === 'ext') made.solid = true; // an object counts as true
        return made;
      }
      case 'CallExpression':
      case 'OptionalCallExpression': return this.evalCall(node, scope);
      case 'ImportExpression': return this.importCall(this.eval(node.source, scope));
      case 'MetaProperty': return unk('meta');
      case 'JSXElement':
      case 'JSXFragment':
        this.evalJsx(node, scope);
        return unk('jsx');
      default: return unk(node.type);
    }
  }

  evalJsx(node, scope) {
    for (const a of node.openingElement?.attributes ?? []) {
      const value = a.type === 'JSXSpreadAttribute' ? a.argument : a.value?.type === 'JSXExpressionContainer' ? a.value.expression : null;
      if (value && value.type !== 'JSXEmptyExpression') this.eval(value, scope);
    }
    for (const c of node.children ?? []) {
      if (c.type === 'JSXElement' || c.type === 'JSXFragment') this.evalJsx(c, scope);
      else if ((c.type === 'JSXExpressionContainer' || c.type === 'JSXSpreadChild') && c.expression.type !== 'JSXEmptyExpression') this.eval(c.expression, scope);
    }
  }

  evalTagged(node, scope) {
    const target = unwrapNode(node.tag);
    let tag;
    if (target.type === 'MemberExpression' || target.type === 'OptionalMemberExpression') {
      const o = this.eval(target.object, scope);
      tag = target.computed ? unk('tag') : this.getProp(o, target.property.name, target);
    } else tag = this.eval(target, scope);
    if (tag.k === 'un') tag = tag.vs.find((v) => v.k === 'fn' || v.k === 'ext') ?? tag;
    return this.library.evalTag(this, tag, node, scope);
  }

  spreadInto(out, value) {
    if (value.k === 'arr') {
      if (value.sure !== undefined) out.sure ??= out.items.length + value.sure;
      for (const x of value.items) this.pushTo(out, x, null);
      if (value.rest) out.rest = out.rest ? join(out.rest, value.rest) : value.rest;
    } else if (value.k === 'un') for (const v of value.vs) this.spreadInto(out, v);
    else if (value.k !== 'lit') {
      const e = this.elementOf(value);
      out.rest = out.rest ? join(out.rest, e) : e;
    }
  }

  evalName(node, scope) {
    const cell = this.lookup(scope, node.name);
    if (cell) return this.read(cell);
    if (node.name === 'undefined') return UNDEF;
    if (node.name === 'NaN' || node.name === 'Infinity') return NUM;
    if (node.name === 'arguments') return this.frame.args ? arr(this.frame.args) : unk('arguments');
    return this.library.global(node.name) ?? unk(node.name);
  }

  evalMember(node, scope) {
    if (node.object.type === 'Super') {
      const self = this.frame.thisVal;
      const m = this.superMethod(node.property.name);
      return m ? { ...m, self } : unk('super');
    }
    const o = this.eval(node.object, scope);
    if (!node.computed) return this.getProp(o, node.property.type === 'PrivateName' ? '#' + node.property.id.name : node.property.name, node);
    const k = this.eval(node.property, scope);
    const key = this.keyText(k);
    return key !== null ? this.getProp(o, key, node) : this.lookupDynamic(o, k, node, this.indexPlace(node.property, scope));
  }

  evalBinary(node, scope) {
    if (node.operator === '+') {
      // Long sums nest to the left; they are read in a loop.
      const nodes = [];
      let n = node;
      while (n.type === 'BinaryExpression' && n.operator === '+') {
        nodes.push(n.right);
        n = n.left;
      }
      nodes.push(n);
      nodes.reverse();
      const values = nodes.map((x) => this.eval(x, scope));
      return this.composed(node, this.concat(values, nodes));
    }
    const a = node.left.type === 'PrivateName' ? unk('private') : this.eval(node.left, scope);
    const b = this.eval(node.right, scope);
    switch (node.operator) {
      case '===': case '!==': case '==': case '!=':
      case '<': case '>': case '<=': case '>=':
        return this.compare(node.operator, a, b);
      case 'in': {
        const target = b.k === 'safe' ? b.base : b;
        if (a.k === 'lit' && (target.k === 'src' || target.k === 'der' || target.k === 'unk')) return bool(EMPTY, this.factsOn(this.child(target, String(a.v)), NOTHING));
        if (a.k === 'lit' && target.ways) {
          const has = (w, want) => w.v.k !== 'obj' || w.v.rest || w.v.props.has(String(a.v)) === want;
          return bool(this.onWays(target.ways, (w) => has(w, true), () => EMPTY), this.onWays(target.ways, (w) => has(w, false), () => EMPTY));
        }
        if (target.k === 'obj' && !target.rest) return bool(this.factsOn(a, constantsCheck([...target.props.keys()], `must be a key of ${labelOf(node.right)}`)));
        return bool();
      }
      case 'instanceof': {
        if (labelOf(node.right) === 'Date') return bool(this.factsOn(a, { ...NUMERIC_CHECK, form: 'date', mask: T.ALL & ~T.charsOf("'\"\\$;"), why: 'is a Date object' }));
        return bool();
      }
      default: {
        const outside = [a, b].find((v) => v.k === 'num' ? v.of || v.outside : v.k !== 'lit' && v.k !== 'bool');
        return outside ? { k: 'num', of: null, outside: outside.k === 'num' ? outside.of ?? outside.outside : outside } : NUM;
      }
    }
  }

  evalLogical(node, scope) {
    const { operator } = node;
    const a = this.eval(node.left, scope);
    // What is known when the right side runs, and when the left side decides alone.
    const says = operator === '??' ? this.equal(a, NULL, true) : this.truth(a);
    const [on, alone] = operator === '||' ? [says.f, says.t] : [says.t, says.f];
    let b;
    const side = this.branch(on, () => {
      b = this.known(this.eval(node.right, scope));
      return b.k === 'never' ? 3 : 0;
    });
    const ran = this.factsSince(side.facts, this.facts);
    this.merge(side, this.branch(alone, () => 0));
    let left = operator === '&&' ? emptyPart(a) : operator === '||' ? fullPart(a) : a.k === 'un' ? union(a.vs.filter((x) => !isNullish(x))) : a;
    if (left && operator === '??' && isNullish(left)) left = null;
    if (!left) return b;
    if (operator !== '&&') left = this.withFacts(alone, left);
    // check(x) || fail(): after it the check has passed.
    if (b.k === 'never') return left;
    const ways = [{ v: left, facts: alone, full: operator === '||' }, { v: b, facts: ran }];
    if (isBoolean(a) && isBoolean(b)) return this.oneOf(ways);
    // That x is empty when x || 'id' gives 'id' needs no note. With x ?? [] it does: then x has no elements.
    const out = (operator === '&&' ? on.length : alone.length) || ran.length > on.length || saysMore(b) || b.k === 'arr' ? this.choose(ways) : join(left, b);
    if (operator !== '&&' && out.k === 'un' && out !== b && out !== left && (a.k === 'src' || a.k === 'der' || a.k === 'unk' || a.k === 'un' || a.k === 'safe')) out.left = a;
    return out;
  }

  withFacts(facts, v) {
    const saved = this.facts;
    this.addFacts(facts);
    const out = this.known(v);
    this.facts = saved;
    return out;
  }

  evalUnary(node, scope) {
    const v = this.eval(node.argument, scope);
    switch (node.operator) {
      case '!': {
        const t = this.truth(v);
        return bool(t.f, t.t);
      }
      case 'typeof': return { k: 'un', vs: [lit('string'), lit('number'), lit('object'), lit('undefined')], typeOf: v };
      case '+': return this.toNumber(v, 'is converted with +');
      case '-':
        if (v.k === 'lit' && typeof v.v === 'number') return lit(-v.v);
        return this.toNumber(v, 'is converted to a number');
      case '~': return this.toNumber(v, 'is converted to a number');
      case 'void': return UNDEF;
      case 'delete': {
        const o = node.argument.type === 'MemberExpression' ? this.eval(node.argument.object, scope) : null;
        if (o && o.filled) o.filled = null;
        return bool();
      }
      default: return unk(node.operator);
    }
  }

  toNumber(v, why) {
    if (v.k === 'lit') return typeof v.v === 'string' && v.v.trim() !== '' && !Number.isNaN(Number(v.v)) ? lit(Number(v.v)) : typeof v.v === 'number' ? v : NUM;
    if (v.k === 'num') return v;
    if (v.k === 'un' && v.vs.every((x) => x.k === 'lit' || (x.k === 'num' && !x.of && !x.outside))) return NUM;
    return { k: 'num', of: v, why };
  }

  evalAssign(node, scope) {
    if (node.operator === '=') {
      let value = this.eval(node.right, scope);
      const left = unwrapNode(node.left);
      if (left.type === 'Identifier') value = this.known(value);
      this.bind(left, value, scope, 'assign');
      return value;
    }
    const left = unwrapNode(node.left);
    const old = this.eval(left, scope);
    let value;
    if (node.operator === '+=') {
      const right = this.eval(node.right, scope);
      value = this.concat([old, right], [left, node.right]);
    } else if (node.operator === '||=' || node.operator === '??=') {
      const right = this.eval(node.right, scope);
      const kept = old.k === 'lit' && (node.operator === '||=' ? !old.v : old.v === undefined || old.v === null) ? null : old;
      value = kept ? union([kept, right]) : right;
    } else if (node.operator === '&&=') value = union([old, this.eval(node.right, scope)]);
    else {
      const right = this.eval(node.right, scope);
      const outside = [old, right].find((v) => v.k !== 'num' && v.k !== 'lit');
      value = outside ? { k: 'num', of: null, outside } : NUM;
    }
    this.bind(left, value, scope, 'assign');
    return value;
  }

  evalObject(node, scope) {
    const out = obj();
    if (!node.properties.length) out.filled = new Cell(lit(false));
    for (const p of node.properties) {
      if (p.type === 'SpreadElement') {
        this.copyInto(out, this.eval(p.argument, scope));
        continue;
      }
      let key = p.computed ? null : p.key.name ?? String(p.key.value);
      if (p.computed) {
        const k = this.eval(p.key, scope);
        key = this.keyText(k);
        if (key === null) {
          const value = p.type === 'ObjectMethod' ? this.closure(p, scope) : this.eval(p.value, scope);
          out.rest = out.rest ? join(out.rest, value) : value;
          if (k.k === 'src' || k.k === 'der') out.openKey = k;
          continue;
        }
      }
      if (p.type === 'ObjectMethod') {
        const fn = this.closure(p, scope);
        fn.home = out;
        if (p.kind === 'get') out.props.set(key, new Cell({ k: 'getter', fn, self: out }));
        else if (p.kind !== 'set') out.props.set(key, new Cell(fn));
      } else out.props.set(key, new Cell(this.eval(p.value, scope)));
    }
    for (const [key, cell] of out.props) if (cell.v.k === 'getter') out.props.set(key, new Cell(this.call(cell.v.fn, out, [], node)));
    return out;
  }

  copyInto(target, value) {
    if (value.k === 'obj') {
      for (const [k, c] of value.props) target.props.set(k, new Cell(this.read(c)));
      if (value.rest) target.rest = target.rest ? join(target.rest, value.rest) : value.rest;
      if (value.openKey) target.openKey = value.openKey;
    } else if (value.k === 'un') {
      for (const v of value.vs) this.copyInto(target, v);
    } else if (value.k === 'src' || value.k === 'der' || value.k === 'safe') {
      const v = value.k === 'safe' ? value.base : value;
      target.rest = target.rest ? join(target.rest, v) : v;
    } else if (value.k === 'inst') for (const [k, c] of value.props) target.props.set(k, new Cell(c.v));
    else if (value.k === 'ns') for (const [k, c] of value.m.exports) target.props.set(k, new Cell(c.v?.k === 'imp' ? this.read(c) : c.v));
    else if (value.k === 'ext' || value.k === 'unk') target.rest = target.rest ?? unk('spread');
  }

  evalEnum(node, scope) {
    const out = obj();
    let next = 0;
    for (const m of node.members ?? node.body?.members ?? []) {
      const key = m.id.name ?? m.id.value;
      let value = lit(next++);
      if (m.initializer) {
        value = this.eval(m.initializer, scope);
        if (value.k === 'lit' && typeof value.v === 'number') next = value.v + 1;
      }
      out.props.set(key, new Cell(value));
    }
    return out;
  }

  // ----- functions and classes ---------------------------------------------------------------------------

  closure(node, scope) {
    const fn = { k: 'fn', node, scope, file: this.frame.file, module: this.frame.module, self: node.type === 'ArrowFunctionExpression' ? this.frame.thisVal : null, props: null, cls: null };
    const info = this.fnInfo.get(node);
    if (info) info.closure = fn;
    return fn;
  }

  evalClass(node, scope) {
    const inner = new Scope(scope);
    const parent = node.superClass ? this.eval(node.superClass, scope) : null;
    const cls = { k: 'cls', node, name: node.id?.name ?? null, file: this.frame.file, module: this.frame.module, scope: inner, parent, methods: new Map(), getters: new Map(), statics: new Map(), fields: [], ctor: null, ders: null };
    if (node.id) this.declare(inner, node.id.name, cls);
    for (const m of node.body.body) {
      const isPrivate = m.key?.type === 'PrivateName';
      const key = m.key ? (isPrivate ? '#' + m.key.id.name : m.computed ? this.keyText(this.eval(m.key, scope)) : m.key.name ?? String(m.key.value)) : null;
      if (m.type === 'ClassMethod' || m.type === 'ClassPrivateMethod') {
        if (!m.body) continue;
        const fn = this.closure(m, inner);
        fn.cls = cls;
        fn.self = null;
        if (m.kind === 'constructor') cls.ctor = fn;
        else if (key === null) continue;
        else if (m.static) {
          fn.self = cls;
          cls.statics.set(key, new Cell(m.kind === 'get' ? this.call(fn, cls, [], m) : fn));
        } else if (m.kind === 'get') cls.getters.set(key, fn);
        else if (m.kind !== 'set') cls.methods.set(key, fn);
      } else if ((m.type === 'ClassProperty' || m.type === 'ClassPrivateProperty' || m.type === 'ClassAccessorProperty') && key !== null) {
        if (m.static) {
          const saved = this.frame.thisVal;
          this.frame.thisVal = cls;
          cls.statics.set(key, new Cell(m.value ? this.eval(m.value, inner) : UNDEF));
          this.frame.thisVal = saved;
        } else cls.fields.push({ key, node: m });
      } else if (m.type === 'StaticBlock') {
        const saved = this.frame.thisVal;
        this.frame.thisVal = cls;
        this.execBlock(m.body, inner);
        this.frame.thisVal = saved;
      }
    }
    this.library.classDeclared(this, cls, node);
    return cls;
  }

  construct(cls, args, node) {
    const inst = { k: 'inst', cls, props: new Map(), born: nextSerial(), extParent: null };
    this.initInstance(inst, cls, args, node);
    return inst;
  }

  initInstance(inst, cls, args, node) {
    if (cls.k !== 'cls') {
      if (cls.k === 'ext') inst.extParent = this.library.construct(this, cls, args, node);
      return;
    }
    const run = (body) => {
      const saved = this.frame;
      this.frame = { fn: null, file: cls.file, module: cls.module, thisVal: inst, returns: [], yields: null, args: null, home: cls };
      try {
        body();
      } finally {
        this.frame = saved;
      }
    };
    const fields = () => run(() => {
      for (const f of cls.fields) {
        const typed = f.node.typeAnnotation && !f.node.value ? this.typedValue(f.node.typeAnnotation.typeAnnotation, f.key, cls.scope, 'field') : null;
        inst.props.set(f.key, new Cell(f.node.value ? this.eval(f.node.value, cls.scope) : typed ?? UNDEF));
      }
    });
    if (cls.ctor) {
      if (!cls.parent) fields();
      inst.pendingFields ??= [];
      if (cls.parent) inst.pendingFields.push(fields);
      this.call(cls.ctor, inst, args, node, { home: cls });
    } else {
      if (cls.parent) this.initInstance(inst, cls.parent, args, node);
      fields();
    }
  }

  superCall(args, node) {
    const inst = this.frame.thisVal;
    const home = this.frame.home;
    if (inst?.k !== 'inst' || !home?.parent) return UNDEF;
    this.initInstance(inst, home.parent, args, node);
    const fields = inst.pendingFields?.pop();
    if (fields) fields();
    return UNDEF;
  }

  superMethod(name) {
    let c = this.frame.home?.parent ?? this.frame.fn?.cls?.parent;
    while (c && c.k === 'cls') {
      const m = c.methods.get(name) ?? this.valueOfCell(c.statics.get(name));
      if (m) return m;
      c = c.parent;
    }
    return null;
  }

  valueOfCell(cell) {
    return cell ? this.read(cell) : null;
  }

  instanceProp(inst, key) {
    const cell = inst.props.get(key);
    if (cell) return this.read(cell);
    for (let c = inst.cls; c && c.k === 'cls'; c = c.parent) {
      const m = c.methods.get(key);
      if (m) return { ...m, self: inst };
      const g = c.getters.get(key);
      if (g) return this.call(g, inst, [], c.node);
    }
    if (inst.extParent) return this.library.member(this, inst.extParent, key);
    if (inst.generic) {
      const value = src('param', 'this.' + key);
      inst.props.set(key, new Cell(value));
      return value;
    }
    return UNDEF;
  }

  // An object of a class whose constructor arguments are not known (dependency injection, exported classes).
  genericInstance(cls) {
    let inst = this.genericInstances.get(cls);
    if (inst) return inst;
    inst = { k: 'inst', cls, props: new Map(), born: nextSerial(), extParent: null, generic: true };
    this.genericInstances.set(cls, inst);
    const args = cls.ctor ? cls.ctor.node.params.map((p, i) => this.genericParam(cls.ctor, p, i)) : [];
    if (cls.ctor) {
      const info = this.fnInfo.get(cls.ctor.node);
      if (info) info.evaluated = true;
    }
    this.initInstance(inst, cls, args, cls.node);
    return inst;
  }

  evalNew(node, scope) {
    const callee = this.eval(node.callee, scope);
    const args = this.evalArgs(node.arguments, scope);
    if (callee.k === 'cls') return this.construct(callee, args, node);
    if (callee.k === 'fn') {
      const inst = obj();
      const out = this.call(callee, inst, args, node);
      return out.k === 'obj' ? out : inst;
    }
    if (callee.k === 'un') {
      const hit = callee.vs.find((v) => v.k === 'cls' || v.k === 'fn' || v.k === 'ext');
      if (hit?.k === 'cls') return this.construct(hit, args, node);
      if (hit?.k === 'ext') return this.library.construct(this, hit, args, node);
    }
    if (callee.k === 'ext') return this.library.construct(this, callee, args, node);
    return this.library.constructUnknown(this, callee, args, node);
  }

  evalArgs(list, scope) {
    const out = [];
    out.open = list.length > 0; // whether there may be no argument at all
    for (const a of list) {
      const v = a.type === 'SpreadElement' ? this.eval(a.argument, scope) : null;
      if (!v || this.isFilled(v)) out.open = false;
      if (v) {
        if (v.k === 'arr') {
          out.push(...v.items);
          if (v.rest) out.push(v.rest);
        } else out.push(this.elementOf(v));
      } else if (a.type === 'ArgumentPlaceholder') out.push(unk('placeholder'));
      else out.push(this.eval(a, scope));
    }
    return out;
  }

  importCall(v) {
    if (v.k !== 'lit' || typeof v.v !== 'string') return unk('import');
    const file = this.project.resolve(this.frame.file, v.v);
    return file ? this.getExport(file, '*') ?? unk('import') : this.library.moduleValue(v.v.replace(/^node:/, ''));
  }

  evalCall(node, scope) {
    const callee = unwrapNode(node.callee);
    if (callee.type === 'Super') return this.superCall(this.evalArgs(node.arguments, scope), node);
    if (callee.type === 'Import') return this.importCall(node.arguments[0] ? this.eval(node.arguments[0], scope) : unk('import'));
    if (callee.type === 'Identifier' && callee.name === 'require' && !this.lookup(scope, 'require')) {
      const a = node.arguments[0] ? this.eval(node.arguments[0], scope) : null;
      return a && a.k === 'lit' && typeof a.v === 'string' ? this.requireValue(this.frame.file, a.v) : unk('require');
    }
    if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') {
      if (callee.object.type === 'Super') {
        const fn = this.superMethod(callee.property.name);
        const args = this.evalArgs(node.arguments, scope);
        return fn ? this.call(fn, this.frame.thisVal, args, node) : this.library.unknownCall(this, 'super.' + callee.property.name, args, node);
      }
      const target = this.eval(callee.object, scope);
      let key;
      if (callee.computed) {
        const k = this.eval(callee.property, scope);
        key = this.keyText(k);
        if (key === null) {
          const fn = this.lookupDynamic(target, k, callee);
          return this.callValue(fn, target, this.evalArgs(node.arguments, scope), node, labelOf(callee));
        }
      } else key = callee.property.type === 'PrivateName' ? '#' + callee.property.id.name : callee.property.name;
      const args = this.evalArgs(node.arguments, scope);
      return this.invoke(target, key, args, node, callee);
    }
    const fn = this.eval(callee, scope);
    const args = this.evalArgs(node.arguments, scope);
    return this.callValue(fn, UNDEF, args, node, labelOf(callee));
  }

  callValue(fn, self, args, node, name) {
    switch (fn.k) {
      case 'fn': return this.call(fn, fn.self ?? self, args, node);
      case 'un': {
        const list = fn.vs.filter((v) => v.k === 'fn' || v.k === 'ext');
        if (!list.length) break;
        const complete = list.length <= 6 && fn.vs.every((v) => v.k === 'lit' || list.includes(v));
        return union(this.either(list.slice(0, 6), complete, (v) => this.callValue(v, self, args, node, name)));
      }
      case 'ext': return this.library.call(this, fn, args, node, name);
      case 'cls': return this.library.unknownCall(this, name, args, node);
      default:
    }
    return this.library.callUnknown(this, fn, args, node, name);
  }

  // target.key(...args)
  invoke(target, key, args, node, callee) {
    if (target.pending && (key === 'then' || key === 'catch' || key === 'finally')) return this.later(target, key, args, node);
    switch (target.k) {
      case 'un': {
        const list = target.vs.filter((v) => !(v.k === 'lit' && (v.v === undefined || v.v === null)));
        if (!list.length) return UNDEF;
        if (list.length === 1) return this.invoke(list[0], key, args, node, callee);
        const ways = target.ways?.filter((w) => !isNullish(w.v));
        if (ways?.length && list.length <= 8) {
          const kept = [];
          this.either(ways, true, (w) => {
            const v = this.invoke(w.v, key, args, node, callee);
            if (v.k !== 'never') kept.push({ v, facts: w.facts });
            return v;
          });
          if (!kept.length) return NEVER;
          return kept.some((w) => w.facts.length) ? this.choose(kept) : this.again(target, `${node.start}.${key}()`, kept.map((w) => w.v), () => this.choose(kept));
        }
        return union(this.either(strongest(list, 8), list.length <= 8, (v) => this.invoke(v, key, args, node, callee)));
      }
      case 'fn': {
        if (key === 'call') return this.call(target, args[0] ?? UNDEF, args.slice(1), node);
        if (key === 'apply') return this.call(target, args[0] ?? UNDEF, args[1]?.k === 'arr' ? args[1].items : args[1] ? [this.elementOf(args[1])] : [], node);
        if (key === 'bind') {
          // The bound function goes somewhere else, so the calls in this package are not all of its calls.
          const info = this.fnInfo.get(target.node);
          if (info) info.handedOut = true;
          return { ...target, self: target.node.type === 'ArrowFunctionExpression' ? target.self : args[0] ?? target.self, bound: [...(target.bound ?? []), ...args.slice(1)] };
        }
        const own = target.props?.get(key);
        if (own) return this.callValue(this.read(own), target, args, node, labelOf(callee));
        return this.library.unknownCall(this, labelOf(callee), args, node);
      }
      case 'obj': {
        const cell = target.props.get(key);
        if (cell) {
          const fn = this.read(cell);
          if (fn.k === 'fn') return this.call(fn, fn.self ?? target, args, node);
          if (fn.k !== 'lit') return this.callValue(fn, target, args, node, labelOf(callee));
        }
        return this.library.objectMethod(this, target, key, args, node, callee);
      }
      case 'inst': {
        const fn = this.instanceProp(target, key);
        if (fn.k === 'fn') return this.call(fn, target.props.has(key) ? fn.self ?? target : target, args, node);
        if (target.extParent) return this.library.method(this, target.extParent, key, args, node, callee);
        if (fn.k !== 'lit') return this.callValue(fn, target, args, node, labelOf(callee));
        return this.library.objectMethod(this, target, key, args, node, callee);
      }
      case 'cls': {
        const fn = this.getProp(target, key);
        if (fn.k === 'fn') return this.call(fn, target, args, node);
        let parent = target.parent;
        while (parent && parent.k === 'cls') parent = parent.parent;
        if (parent && parent.k === 'ext') return this.library.method(this, parent, key, args, node, callee);
        return this.library.unknownCall(this, labelOf(callee), args, node);
      }
      case 'ns': {
        const fn = this.getProp(target, key);
        return this.callValue(fn, UNDEF, args, node, labelOf(callee));
      }
      default:
        return this.library.method(this, target, key, args, node, callee);
    }
  }

  // Runs a function of the package with these arguments and returns what it returns.
  call(fn, self, args, node, { home = null, generic = false } = {}) {
    const info = this.fnInfo.get(fn.node);
    if (info && !generic) info.called = true;
    if (fn.bound?.length) args = [...fn.bound, ...args];
    if (!fn.node.body) return unk('declaration');
    if (this.depth >= CALL_DEPTH) return unk('call depth');
    let active = 0;
    for (let f = this.frame; f; f = f.up) if (f.fn && f.fn.node === fn.node) active++;
    if (active >= 2) return unk('recursion');
    this.step();
    if (info) {
      if (info.root !== this.root) {
        info.root = this.root;
        info.used = 0;
      } else if (info.used > FUNCTION_STEPS) return this.notRun(fn, args, node);
      if (info.near === Infinity && this.far >= FAR_DEPTH && info.cost > MEMO_COST) return this.notRun(fn, args, node);
    }
    const known = info && info.cost > MEMO_COST && !fn.node.generator ? this.describeCall(fn, self, args, Math.min(MEMO_SIZE, info.cost)) : null;
    if (known) {
      const earlier = (known.shared ? info.memo : null)?.get(known.key) ?? this.rootMemo.get(fn.node)?.get(known.key);
      if (earlier && this.canReuse(earlier, known)) {
        const before = this.facts;
        const value = this.reuse(earlier, self, args);
        if (!fn.node.async) return value;
        const after = this.factsSince(this.facts, before);
        this.facts = before;
        return this.promised(value, after);
      }
    }
    if (info) info.evaluated = true;
    const began = nextSerial();
    const stepsBefore = this.steps;
    const sinksBefore = this.sinkLog.length;
    const touchesBefore = this.touchLog.length;
    const oldestBefore = this.oldest;
    this.oldest = Infinity;
    const isArrow = fn.node.type === 'ArrowFunctionExpression';
    const frame = {
      fn, file: fn.file, module: fn.module, up: this.frame, callNode: node, callFile: this.frame?.file,
      thisVal: isArrow ? fn.self ?? UNDEF : self ?? UNDEF,
      home: home ?? fn.cls ?? (isArrow ? fn.homeFrame : null),
      returns: [], yields: fn.node.generator ? [] : null, args, target: null,
      began, late: fn.node.async && !AWAITED.has(node),
    };
    const savedFrame = this.frame;
    const savedOpen = this.open;
    const savedExpr = this.exprDepth;
    const startFacts = this.facts;
    this.frame = frame;
    frame.target = this.enter('function');
    this.depth++;
    const farBefore = this.far;
    this.far = info && info.near === Infinity ? farBefore + 1 : 0;
    const scope = new Scope(fn.scope, true);
    let done = 0;
    let result;
    // A function's own changes to outer variables happen; its inner branches are joined by exec().
    try {
      if (fn.node.id && fn.node.type === 'FunctionExpression') this.declare(scope, fn.node.id.name, fn);
      fn.node.params.forEach((p, i) => {
        if (p.type === 'RestElement') this.bind(p, arr(args.slice(i)), scope, 'let');
        else this.bind(p, this.withParamType(args[i] ?? UNDEF, p, scope), scope, 'let');
      });
      if (fn.node.body.type === 'BlockStatement') {
        this.hoist(fn.node.body.body, scope);
        done = this.execList(fn.node.body.body, scope);
        if (done === 0) frame.returns.push({ v: UNDEF, facts: this.facts });
      } else {
        let value = this.eval(fn.node.body, scope);
        if (fn.node.async) value = this.settle(value);
        if (value.k !== 'never') frame.returns.push({ v: this.known(value), facts: this.facts });
      }
      this.close(frame.target, done);
      result = this.returned(frame, startFacts);
    } finally {
      this.frame = savedFrame;
      this.open = savedOpen;
      this.depth--;
      this.far = farBefore;
      this.exprDepth = savedExpr;
      this.facts = startFacts;
      if (info) {
        info.cost = Math.max(info.cost, this.steps - stepsBefore);
        if (!active) info.used += this.steps - stepsBefore;
      }
      const oldest = this.oldest;
      this.oldest = Math.min(oldest, oldestBefore);
      if (known && result) {
        const changed = this.touchLog.slice(touchesBefore).filter((v) => v.born < began);
        const pure = oldest >= began && !changed.length;
        const sinks = this.sinkLog.slice(sinksBefore);
        if (sinks.length <= 40) {
          const entry = { self, args, value: frame.returns.length ? result.value : NEVER, after: result.after, pure, changed, ids: known.ids, sinks, root: this.root, facts: known.shared ? null : startFacts, at: nextSerial() };
          const store = pure && known.shared ? (info.memo ??= new Map()) : this.memoOfRoot(fn.node);
          if (store.size < 60) store.set(known.key, entry);
        }
      }
    }
    // What a generator checks happens when somebody asks for its values.
    if (frame.yields) return arr([], union(frame.yields.length ? frame.yields : [UNDEF]));
    const value = frame.returns.length ? result.value : NEVER;
    const { k } = value;
    if (k === 'text' || k === 'arr' || k === 'obj' || k === 'un') this.returnedText(value);
    if (fn.node.async) return this.promised(value, result.after);
    if (result.after.length) this.addFacts(result.after);
    return value;
  }

  // A function that is too far from SQL or too expensive: its result is something made from its arguments.
  notRun(fn, args, node) {
    this.skipped++;
    return this.library.unknownCall(this, fn.node.id?.name ?? this.fnInfo.get(fn.node)?.name ?? 'function', args.filter((v) => v.k !== 'fn'), node);
  }

  // Changes whenever something in the object is changed.
  versionOf(v, depth = 0) {
    let max = v.changed ?? 0;
    if (v.k === 'arr') {
      if (depth < 3) for (const x of v.items) if (x.k === 'arr' || x.k === 'obj') max = Math.max(max, this.versionOf(x, depth + 1));
      return max;
    }
    for (const c of v.props.values()) {
      if (c.wrote > max) max = c.wrote;
      const x = c.v;
      if (depth < 3 && x && (x.k === 'arr' || x.k === 'obj' || x.k === 'inst')) max = Math.max(max, this.versionOf(x, depth + 1));
    }
    return max;
  }

  // ----- the same call again -----------------------------------------------------------------------------

  memoOfRoot(node) {
    let store = this.rootMemo.get(node);
    if (!store) this.rootMemo.set(node, (store = new Map()));
    return store;
  }

  // A text that is equal for two calls which this analysis would treat alike, or null.
  describeCall(fn, self, args, size) {
    const out = [];
    const ids = new Set();
    // Elements of one list share their name; which of them are the same one is part of the description.
    const elements = new Map();
    const which = (v) => `~${elements.get(v) ?? elements.set(v, elements.size).get(v)}`;
    let left = size;
    const id = (v) => {
      v.sid ??= nextSerial();
      return '#' + v.sid;
    };
    const add = (v, depth) => {
      if (!v) {
        out.push('-');
        return;
      }
      if (--left < 0) throw TOO_LONG;
      if (v.pending) out.push('p' + id(v.pending));
      switch (v.k) {
        case 'lit': out.push(v.v !== null && typeof v.v === 'object' ? `/${v.v.re}/${v.v.flags}` : `${typeof v.v}:${String(v.v)}`); return;
        case 'num':
          out.push(v.lengthOf ? 'n' + id(v.lengthOf) : 'n');
          if (v.of || v.outside) add(v.of ?? v.outside, depth + 1);
          return;
        case 'bool': out.push(v.t.length || v.f.length ? 'b' + id(v) : 'b'); return;
        case 'unk': out.push(`u${v.why ?? ''}${v.near ? which(v.near) : ''}`); return;
        case 'src': out.push(`s${v.o}:${v.name}:${v.type ?? ''}:${v.through ?? ''}${v.near ? which(v.near) : ''}`); return;
        case 'der':
          out.push(`d${v.via}:${v.mask ?? ''}:${v.doubled}(`);
          add(v.base, depth + 1);
          return;
        case 'safe':
          out.push(sigOf(v.check));
          add(v.base, depth + 1);
          return;
        case 'text':
          parts(v.parts, depth);
          return;
        case 'un':
          out.push('|', String(v.vs.length), which(v.same ?? v));
          for (const x of v.vs) add(x, depth + 1);
          if (v.ways) ways(v, depth);
          else if (v.t?.length || v.f?.length) out.push(id(v));
          return;
        case 'inst':
          ids.add(v);
          out.push(`${id(v)}@${this.versionOf(v)}`);
          return;
        case 'obj':
        case 'arr': {
          if (v.changed) {
            ids.add(v);
            out.push(id(v));
          }
          if (depth > 5) {
            if (!v.sid || !out[out.length - 1].startsWith('#')) out.push(id(v));
            return;
          }
          if (v.k === 'arr') {
            out.push('[' + v.items.length);
            for (const x of v.items) add(this.known(x), depth + 1);
          } else {
            out.push('{' + v.props.size);
            for (const [k, c] of v.props) {
              out.push(k);
              const x = c.v;
              if (x && x.k === 'imp') out.push(`i${x.file ?? x.source}:${x.name}`);
              else add(x ? this.known(x) : x, depth + 1);
            }
          }
          if (v.rest) {
            out.push('...');
            add(v.rest, depth + 1);
          }
          return;
        }
        case 'fn':
          v.scope.sid ??= nextSerial();
          out.push(`f${v.file}:${v.node.start}:${v.scope.sid}`);
          if (v.self && v.self.k === 'inst') out.push(id(v.self));
          return;
        case 'ext':
          out.push(`e${v.role}:${v.name ?? ''}:${v.key ?? ''}`);
          if (v.base) add(v.base, depth + 1);
          return;
        case 'set':
          out.push('S');
          add(v.list, depth + 1);
          return;
        case 'ns': out.push('ns' + v.file); return;
        default: out.push(id(v));
      }
    };
    const parts = (list, depth) => {
      out.push('t' + list.length);
      for (const p of list) {
        if (typeof p === 'string') out.push(p);
        else if (p instanceof Hole) add(p.value, depth + 1);
        else if (p && p.alt) for (const a of p.alt) parts(a, depth);
      }
    };
    // What a value says about others when it is tested, in words: the same text in the next round of a loop.
    const branches = new Map();
    const ways = (v, depth) => {
      for (const w of v.ways) {
        if ((left -= w.facts.length) < 0) throw TOO_LONG;
        out.push(w.full ? 'W' : 'w');
        add(w.v, depth + 1);
        for (const [x, c] of w.facts) {
          if (c.side === undefined) out.push(id(x), sigOf(c));
          else out.push(`y${branches.get(x) ?? branches.set(x, branches.size).get(x)}:${c.side}`);
        }
      }
    };
    try {
      fn.scope.sid ??= nextSerial();
      out.push(String(fn.scope.sid));
      add(self ?? null, 0);
      out.push(String(args.length));
      for (const v of args) add(v, 0);
    } catch (error) {
      if (error === TOO_LONG) return null;
      throw error;
    } finally {
      this.steps += (size - left) >> 2;
    }
    // A function at the top of a file sees nothing but its arguments and the variables of the file.
    let shared = true;
    for (let s = fn.scope; s; s = s.parent) if (s.fn.parent) {
      shared = false;
      break;
    }
    return { key: out.join('\u0001'), ids, shared, scope: shared ? null : fn.scope };
  }

  canReuse(entry, call) {
    if (!call.shared) {
      if (entry.root !== this.root) return false;
      // The outer variables have to be as they were, and what was known then has to be known now.
      for (let s = call.scope; s && s.fn.parent; s = s.parent) for (const c of s.vars.values()) if (c.wrote > entry.at) return false;
      let n = 0;
      if (entry.facts) for (let f = this.facts; f !== entry.facts; f = f.next) if (!f || ++n > 400) return false;
    }
    if (entry.pure) return true;
    return entry.root === this.root && entry.changed.every((v) => call.ids.has(v));
  }

  reuse(entry, self, args) {
    this.reused++;
    if (entry.root !== this.root) for (const s of entry.sinks) this.report({ ...s, frame: this.frame });
    else this.sinkLog.push(...entry.sinks);
    // Facts speak about the arguments of the earlier call; here they are about the arguments of this one.
    let same = null;
    const pair = (a, b, depth) => {
      if (!a || !b || a === b || same.has(a) || depth > 3) return;
      same.set(a, b);
      if (a.k === 'safe' && b.k === 'safe') pair(a.base, b.base, depth);
      else if (a.k === 'num') pair(a.of, b.of, depth);
      else if (a.k === 'obj' && b.k === 'obj') for (const [k, c] of a.props) pair(c.v, b.props.get(k)?.v, depth + 1);
      else if (a.k === 'arr' && b.k === 'arr') {
        a.items.forEach((x, i) => pair(x, b.items[i], depth + 1));
        pair(a.rest, b.rest, depth + 1);
      } else if (a.k === 'un' && b.k === 'un') a.vs.forEach((x, i) => pair(x, b.vs[i], depth + 1));
      else if (a.k === 'der' && b.k === 'der') pair(a.base, b.base, depth);
      if (b.k !== 'src' && b.k !== 'der' && b.k !== 'unk') return;
      if (a.kids) for (const [k, x] of a.kids) pair(x, this.child(b, k), depth + 1);
      if (a.nths) for (const [place, x] of a.nths) if (place[0] === ':') pair(x, this.nth(b, place), depth);
    };
    const moved = (v) => {
      if (!v) return v;
      if (!same) {
        same = new Map();
        pair(entry.self, self, 0);
        entry.args.forEach((a, i) => pair(a, args[i], 0));
      }
      return same.get(v) ?? v;
    };
    const facts = (list) => (list.length ? list.map(([v, c]) => [moved(v), c]) : list);
    if (entry.after.length) this.addFacts(facts(entry.after));
    const { value } = entry;
    switch (value.k) {
      case 'bool': return value.t.length || value.f.length ? bool(facts(value.t), facts(value.f)) : value;
      case 'src':
      case 'der':
      case 'unk': return moved(value);
      case 'safe': return safe(moved(value.base), value.check);
      case 'un': {
        if (!value.t && !value.f && !value.ways) return value;
        const ways = value.ways?.map((w) => ({ ...w, v: w.v.k === 'un' ? w.v : moved(w.v), facts: facts(w.facts) }));
        return { ...value, vs: value.vs.map(moved), ways, t: value.t && facts(value.t), f: value.f && facts(value.f) };
      }
      case 'obj': {
        const out = obj(new Map([...value.props].map(([k, c]) => [k, new Cell(c.v)])), value.rest);
        if (value.openKey) out.openKey = value.openKey;
        return out;
      }
      case 'arr': {
        const out = arr(value.items.slice(), value.rest);
        out.from = value.from;
        return out;
      }
      default: return value;
    }
  }

  // A database call or an SQL tag in which nothing can enter the text.
  understood(node) {
    this.onUnderstood(this.frame.file, node);
  }

  report(sink) {
    const full = { ...sink, root: this.root };
    this.sinkLog.push(full);
    this.onSink(full);
  }

  // The facts that were added since then, the oldest first.
  factsSince(end, start) {
    if (end === start) return EMPTY;
    const out = [];
    for (let f = end; f && f !== start && out.length < 200; f = f.next) out.push([f.v, f.check]);
    return out.reverse();
  }

  returned(frame, start) {
    const ways = frame.returns.map((r) => ({ v: r.v, facts: this.factsSince(r.facts, start) }));
    if (!ways.length) return { value: UNDEF, after: EMPTY };
    let after = ways[0].facts;
    for (const w of ways.slice(1)) after = meet(after, w.facts);
    return { value: this.oneOf(ways), after };
  }

  // ----- types and unknown callers -----------------------------------------------------------------------

  withType(value, idNode, scope) {
    if (!idNode.typeAnnotation || (value.k !== 'src' && value.k !== 'unk')) return value;
    if (value.k === 'src' && value.o !== 'param') return value;
    const typed = this.typedValue(idNode.typeAnnotation.typeAnnotation, nameOf(value) ?? idNode.name, scope, 'param');
    return typed ?? value;
  }

  withParamType(value, param, scope) {
    const id = param.type === 'AssignmentPattern' ? param.left : param.type === 'TSParameterProperty' ? (param.parameter.type === 'AssignmentPattern' ? param.parameter.left : param.parameter) : param;
    if (!id.typeAnnotation || value.k !== 'unk') return value;
    return this.typedValue(id.typeAnnotation.typeAnnotation, id.name ?? 'argument', scope, 'param') ?? value;
  }

  // What a TypeScript type says about a value that nobody in the package hands over.
  typedValue(type, name, scope, origin) {
    if (!type) return null;
    switch (type.type) {
      case 'TSNumberKeyword':
      case 'TSBigIntKeyword':
      case 'TSBooleanKeyword': return src(origin === 'field' ? 'param' : origin, name, 'number');
      case 'TSStringKeyword': return src(origin === 'field' ? 'param' : origin, name, 'string');
      case 'TSLiteralType': return src('param', name, 'list');
      case 'TSUnionType': {
        const parts = type.types.filter((t) => t.type !== 'TSUndefinedKeyword' && t.type !== 'TSNullKeyword');
        if (parts.length && parts.every((t) => t.type === 'TSLiteralType' || t.type === 'TSNumberKeyword' || t.type === 'TSBooleanKeyword')) return src('param', name, parts.every((t) => t.type === 'TSLiteralType') ? 'list' : 'number');
        return parts.length === 1 ? this.typedValue(parts[0], name, scope, origin) : null;
      }
      case 'TSArrayType': {
        const inner = this.typedValue(type.elementType, name + '[]', scope, origin);
        return inner ? arr([], inner) : null;
      }
      case 'TSTypeOperator': return this.typedValue(type.typeAnnotation, name, scope, origin);
      case 'TSParenthesizedType': return this.typedValue(type.typeAnnotation, name, scope, origin);
      case 'TSTypeReference': {
        const typeName = type.typeName.type === 'Identifier' ? type.typeName.name : null;
        const args = type.typeParameters?.params ?? type.typeArguments?.params ?? [];
        if (typeName === 'Promise' || typeName === 'Readonly' || typeName === 'NonNullable' || typeName === 'Required') return this.typedValue(args[0], name, scope, origin);
        if (typeName === 'Array' || typeName === 'ReadonlyArray') {
          const inner = this.typedValue(args[0], name + '[]', scope, origin);
          return inner ? arr([], inner) : null;
        }
        if (typeName === 'Date') return src('param', name, 'number');
        const alias = typeName && this.frame?.module?.typeAliases.get(typeName);
        if (alias && alias.type === 'TSTypeAliasDeclaration' && alias !== type) {
          this.typeDepth = (this.typeDepth ?? 0) + 1;
          try {
            if (this.typeDepth < 6) {
              const hit = this.typedValue(alias.typeAnnotation, name, scope, origin);
              if (hit) return hit;
            }
          } finally {
            this.typeDepth--;
          }
        }
        const cell = typeName ? this.lookup(scope, typeName) : type.typeName.type === 'TSQualifiedName' && type.typeName.left.type === 'Identifier' ? this.lookup(scope, type.typeName.left.name) : null;
        if (cell) {
          let v = this.read(cell);
          if (type.typeName.type === 'TSQualifiedName') v = this.getProp(v, type.typeName.right.name);
          if (v.k === 'cls') return this.genericInstance(v);
          if (v.k === 'ext') return this.library.typed(this, v, typeName, name) ?? null;
          if (v.k === 'obj' && !v.rest && [...v.props.values()].every((c) => c.v.k === 'lit')) return src('param', name, 'list');
        }
        const implementer = typeName ? this.implementerOf(typeName) : null;
        if (implementer) return this.genericInstance(implementer);
        return this.library.typedByName(typeName, name);
      }
      default: return null;
    }
  }

  implementerOf(name) {
    if (!this.implementers) {
      this.implementers = new Map();
      for (const m of this.modules.values()) {
        if (!m.program) continue;
        for (const raw of m.program.body) {
          const node = raw.type === 'ExportNamedDeclaration' || raw.type === 'ExportDefaultDeclaration' ? raw.declaration : raw;
          if (node?.type !== 'ClassDeclaration' || !node.implements) continue;
          for (const i of node.implements) {
            const n = i.expression?.name;
            if (!n) continue;
            const list = this.implementers.get(n) ?? [];
            list.push({ m, node });
            this.implementers.set(n, list);
          }
        }
      }
    }
    const list = this.implementers.get(name);
    if (!list || list.length !== 1) return null;
    const { m, node } = list[0];
    this.load(m.file);
    const cell = node.id && m.scope.vars.get(node.id.name);
    return cell && cell.v.k === 'cls' ? cell.v : null;
  }

  genericParam(fn, param, index) {
    let p = param;
    if (p.type === 'TSParameterProperty') p = p.parameter;
    const fallback = p.type === 'AssignmentPattern' ? p.right : null;
    if (p.type === 'AssignmentPattern') p = p.left;
    if (p.type === 'RestElement') return arr([], src('param', labelOf(p.argument)));
    const name = p.type === 'Identifier' ? p.name : `argument ${index + 1}`;
    const decorated = this.library.decoratedParam(this, param, p, name, fn);
    if (decorated) return decorated;
    if (p.typeAnnotation?.typeAnnotation) {
      const typed = this.typedValue(p.typeAnnotation.typeAnnotation, name, fn.scope, 'param');
      if (typed) return typed;
    }
    if (p.type === 'Identifier' && REQUEST_NAME.test(p.name)) return src('req', p.name);
    if (p.type === 'ObjectPattern') {
      const keys = p.properties.map((x) => x.key?.name);
      // Next.js, Remix, SvelteKit and tRPC hand the request over as one destructured object.
      const whole = src('param', fn.node.id?.name ? `${fn.node.id.name}(${name})` : name);
      const framework = index === 0 && fn.node.params.length < 3 && (keys.includes('searchParams') || (keys.includes('input') && keys.includes('ctx')) || (keys.includes('params') && ['request', 'req', 'query', 'cookies', 'locals', 'url'].some((k) => keys.includes(k))));
      if (!framework && !keys.includes('req') && !keys.includes('request')) return whole;
      const out = obj(new Map(), whole);
      for (const key of keys) {
        if (key === 'req' || key === 'request') out.props.set(key, new Cell(src('req', key)));
        else if (framework && ['params', 'searchParams', 'query', 'input', 'url', 'cookies'].includes(key)) out.props.set(key, new Cell(src('request', key)));
        else if (framework && ['ctx', 'context', 'locals', 'session'].includes(key)) out.props.set(key, new Cell(src('session', key)));
      }
      return out;
    }
    if (fallback && (fallback.type === 'NumericLiteral' || fallback.type === 'BooleanLiteral')) return src('param', name, 'number');
    return src('param', name);
  }

  // ----- roots -------------------------------------------------------------------------------------------

  addRoot(fn, args, kind) {
    this.roots.push({ fn, args, kind });
  }

  runRoot(fn, args, { self = null, generic = false, kind = 'function' } = {}) {
    const saved = [this.facts, this.journal, this.frame, this.depth, this.exprDepth, this.open, this.rootSteps, this.root];
    this.facts = null;
    this.journal = new Map();
    this.depth = 0;
    this.exprDepth = 0;
    this.open = null;
    this.rootSteps = 0;
    this.root = { file: fn.file, fn, generic, kind };
    this.began = nextSerial();
    this.rootMemo = new Map();
    this.sinkLog = [];
    this.touchLog = [];
    this.frame = { fn: null, file: fn.file, module: fn.module, thisVal: UNDEF, returns: [], yields: null, args: null };
    try {
      return this.call(fn, self ?? fn.self ?? UNDEF, args, fn.node, { generic });
    } catch (error) {
      if (error instanceof BudgetError) {
        this.problems.set(fn.file, 'stopped_at_limit');
        if (this.steps > this.stepLimitAll) throw error;
      } else if (error instanceof RangeError) this.problems.set(fn.file, 'too_deep');
      else throw error;
      return UNDEF;
    } finally {
      // What a handler writes into module variables is not carried over to the next handler.
      for (const [cell, old] of this.journal) {
        cell.v = old;
        cell.wrote = nextSerial();
      }
      [this.facts, this.journal, this.frame, this.depth, this.exprDepth, this.open, this.rootSteps, this.root] = saved;
      this.far = 0;
    }
  }

  runGeneric(info) {
    let fn = info.closure;
    if (!fn) {
      const m = this.modules.get(info.file);
      fn = { k: 'fn', node: info.node, scope: m.scope, file: info.file, module: m, self: null, props: null, cls: null };
    }
    info.evaluated = true;
    let self = fn.self;
    if (fn.cls && !self) self = this.genericInstanceSafely(fn.cls);
    const saved = this.frame;
    this.frame = { fn: null, file: info.file, module: fn.module, thisVal: UNDEF, returns: [], yields: null, args: null };
    let args;
    try {
      args = fn.node.params.map((p, i) => this.genericParam(fn, p, i));
    } finally {
      this.frame = saved;
    }
    this.runRoot(fn, args, { self, generic: true });
  }

  genericInstanceSafely(cls) {
    const saved = [this.facts, this.journal, this.frame, this.depth, this.exprDepth, this.open, this.rootSteps, this.root];
    this.facts = null;
    this.journal = null;
    this.open = null;
    this.rootSteps = 0;
    this.depth = 0;
    this.exprDepth = 0;
    this.root = { file: cls.file, fn: cls.ctor, generic: true, kind: 'constructor' };
    this.frame = { fn: null, file: cls.file, module: cls.module, thisVal: UNDEF, returns: [], yields: null, args: null };
    try {
      return this.genericInstance(cls);
    } catch (error) {
      if (error instanceof BudgetError && this.steps <= this.stepLimitAll) return this.genericInstances.get(cls);
      if (error instanceof RangeError) return this.genericInstances.get(cls);
      throw error;
    } finally {
      [this.facts, this.journal, this.frame, this.depth, this.exprDepth, this.open, this.rootSteps, this.root] = saved;
    }
  }
}

module.exports = { Analysis, BudgetError, labelOf, originOf, nameOf, unwrapNode, RANK, NUMERIC_CHECK, constantsCheck, REQUEST_NAME, holesOf };
