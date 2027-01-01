'use strict';

// Runs the code of a package on properties instead of values: a variable holds "a constant", "a number",
// "req.query.sort" or "one of the keys of SORT_COLUMNS". Branches are run separately and joined, so that a
// check protects only the code that runs after it. Functions are followed into other files with the
// arguments of the real call. Nothing from the package is executed.

const { isStackFull } = require('../internal-errors.cjs');
const { parseModule, nodesOf } = require('./parse.cjs');
const T = require('./text-safety.cjs');
const {
  Cell, Hole, UNDEF, NULL, NUM, EMPTY,
  lit, num, bool, unk, src, obj, arr, setOf, mapOf, ext, lastIndex, regExp, der, safe, union, oneOfConstants, text, partsOf, join,
  isText, isStringy, nextSerial, rankWith, strongest,
} = require('./values.cjs');

const STEP_LIMIT_ROOT = 200_000;
const STEP_LIMIT_ALL = 8_000_000;
const CALL_DEPTH = 24;
const SQL_DEPTH = 4;
const MEMO_COST = 25; // functions that cost less are run again
const FAR_DEPTH = 3; // nested calls of functions that do not lead to SQL
const FAR_COST = 1000; // steps of such a function that changes something: a dearer one is not run again
const FUNCTION_STEPS = 24_000; // for one function inside one root, after its second run
const ADDED_STEPS = 500_000; // for the calls of methods that are put on a prototype or a model one by one
const GIVEN_STEPS = 200_000; // at least, for the functions that the package gives to other code
const MEMO_SIZE = 160; // values in one description of a call
const EXPRESSION_DEPTH = 700;
const PROTOTYPES = 20; // objects behind each other in a chain of prototypes

class BudgetError extends Error {}
const isLimit = (error) => error instanceof BudgetError || isStackFull(error);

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

// The functions of a file that no other code can call: private ones of a class, those that are written right into a call,
// and those that belong to a name which the file uses for calls only, such as name(), name.method() and new Name().
function ownFunctions(program) {
  const own = new Set();
  const held = []; // [name, function that is reached by this name]
  const made = []; // [class, name of an object of it]
  const used = new Set(); // names that stand elsewhere than in a call
  const called = new Set(); // what stands in front of a method that is called
  const add = (node, name = null) => {
    node = unwrapNode(node);
    if (FUNCTION.test(node?.type)) name === null ? own.add(node) : held.push([name, node]);
    const parts = node?.type === 'ObjectExpression' ? node.properties : /^Class[DE]/.test(node?.type) ? node.body.body : [];
    for (const part of name === null ? [] : parts) add(part.value ?? part, part.key?.type === 'PrivateName' || /^pr/.test(part.accessibility) ? null : name);
  };
  for (const [node, parent, key] of nodesOf(program)) {
    const { type, declaration } = node;
    if (type === 'Identifier') {
      const isName = key === 'id' || key === 'callee' || key === 'tag' || called.has(node) || ((key === 'property' || key === 'key') && !parent.computed);
      if (!isName) used.add(node.name);
    } else if (type === 'VariableDeclarator') add(node.init, node.id.name);
    else if (type === 'FunctionDeclaration' || type === 'ClassDeclaration') add(node, node.id?.name);
    else if (/^(?:Optional)?CallExpression$|^NewExpression$/.test(type)) {
      const callee = unwrapNode(node.callee);
      if (callee.object) called.add(unwrapNode(callee.object));
      for (const value of [callee, ...node.arguments]) if (FUNCTION.test(unwrapNode(value).type)) add(value);
      if (type === 'NewExpression' && !called.has(node)) made.push([callee.name, parent.type === 'VariableDeclarator' ? parent.id.name : null]);
    }
    if (/^Export/.test(type)) for (const x of declaration?.declarations ?? [declaration]) used.add(x?.id?.name);
  }
  for (const [name, object] of made) if (!object || used.has(object)) used.add(name);
  for (const [name, node] of held) if (name && !used.has(name)) own.add(node);
  return own;
}

// Names of built-in methods: a function of the package with such a name says nothing about its callers.
const COMMON_NAME = new Set(['get', 'set', 'has', 'add', 'map', 'filter', 'forEach', 'reduce', 'some', 'every', 'push', 'pop', 'then', 'catch', 'finally', 'join', 'split', 'slice', 'replace', 'trim', 'next', 'call', 'apply', 'bind', 'on', 'once', 'emit', 'keys', 'values', 'entries', 'includes', 'indexOf', 'test', 'match', 'toString', 'constructor', 'json', 'send', 'status', 'log', 'error', 'info', 'warn', 'debug', 'sort', 'concat', 'Error', 'Date', 'String', 'Number', 'Boolean', 'Array', 'Object', 'Promise', 'Map', 'Set', 'resolve', 'reject', 'end', 'close', 'write', 'read', 'stringify', 'parse', 'assign', 'length']);

// How strongly an operator binds. The parser does not keep the parentheses of the source.
const BINDS = new Map([['??'], ['||'], ['&&'], ['|'], ['^'], ['&'], ['==', '!=', '===', '!=='], ['<', '>', '<=', '>=', 'in', 'instanceof'], ['<<', '>>', '>>>'], ['+', '-'], ['*', '/', '%'], ['**']].flatMap((list, i) => list.map((op) => [op, i + 1])));
const ALWAYS = 20;
function operand(node, depth, least) {
  node = unwrapNode(node);
  const own = node?.type === 'ConditionalExpression' ? 0 : node?.type === 'UnaryExpression' ? ALWAYS - 1 : BINDS.get(node?.operator) ?? ALWAYS;
  return own < least ? `(${labelOf(node, depth)})` : labelOf(node, depth);
}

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
      const o = operand(node.object, depth + 1, ALWAYS);
      return node.computed ? `${o}[${labelOf(node.property, depth + 1)}]` : `${o}.${labelOf(node.property, depth + 1)}`;
    }
    case 'CallExpression':
    case 'OptionalCallExpression': {
      const args = node.arguments.length ? (node.arguments.length === 1 ? labelOf(node.arguments[0], depth + 2) : '...') : '';
      return `${operand(node.callee, depth + 1, ALWAYS)}(${args})`;
    }
    case 'NewExpression': return `new ${labelOf(node.callee, depth + 1)}(...)`;
    case 'TemplateLiteral': return 'template text';
    case 'TaggedTemplateExpression': return `${operand(node.tag, depth + 1, ALWAYS)} template text`;
    case 'BinaryExpression':
    case 'LogicalExpression': {
      const own = BINDS.get(node.operator) ?? 0;
      return `${operand(node.left, depth + 2, own)} ${node.operator} ${operand(node.right, depth + 2, own + 1)}`;
    }
    case 'ConditionalExpression': return `${labelOf(node.consequent, depth + 2)} or ${labelOf(node.alternate, depth + 2)}`;
    case 'UnaryExpression': return `${node.operator}${operand(node.argument, depth + 1, ALWAYS - 1)}`;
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
  'pathParameters', 'querystring', 'rawQueryString', 'rawPath', 'arguments', 'valid', 'queries', 'form', 'args', 'input', 'message', 'ip', 'ips', 'baseUrl', 'protocol', 'get', 'method',
]);
const INNER_REQUEST = new Set(['req', 'request', 'raw', 'node']);
const REQUEST_NAME = /^_?(?:req|request|ctx|context|c|event|evt)$/;
const OPENNESS = { request: 3, stored: 3, session: 2, external: 2, param: 2, unknown: 2, cli: 2, data: 2, catalog: 2, env: 1, file: 1, computed: 1, none: 0 };
const RANK = { request: 6, stored: 5, session: 4, external: 4, param: 3, unknown: 3, cli: 3, data: 3, catalog: 2, file: 1, env: 1, computed: 1, none: 0 };

// A whole request, or an object that holds one: what a framework hands over.
const isRequest = (v) => (v?.k === 'src' ? v.o === 'req' || v.o === 'request' : v?.k === 'obj' && [...v.props.values()].some((c) => c.v?.k === 'src' && isRequest(c.v)));

// Where a value comes from; of several origins the one that matters most. Objects share their parts, so
// each part is visited once. What lies beyond the limits is unknown, never harmless.
const VISITS = 3000;
const NESTING = 100;
const INSTANCE = 60; // visits inside an instance: the services of an app hold each other
const RANKING = 100; // visits for one of many values
let walk = 0; // the number of the present walk is written on every value that it has met
let left = 0;
let changeable = false; // an object or a list was met

function originOf(v, visits = VISITS) {
  // A text does not change once it is composed, and a long one is asked for many times.
  if (v?.k === 'text' && v.origin) return v.origin;
  walk++;
  left = visits;
  changeable = false;
  const out = origin(v, 0);
  if (v?.k === 'text' && (left >= 0 || visits === VISITS)) v.origin = out;
  return out;
}
function origin(v, depth) {
  while (v && (v.k === 'der' || v.k === 'safe' || (v.k === 'num' && v.of))) v = v.k === 'num' ? v.of : v.base;
  if (!v) return 'none';
  if (v.k !== 'lit') left--;
  switch (v.k) {
    case 'src': return v.o === 'req' ? 'request' : v.o;
    case 'unk':
    case 'ext': return 'unknown';
    case 'un':
    case 'arr':
    case 'obj':
    case 'inst':
    case 'text': break;
    default: return 'none';
  }
  if (v.origin) return v.origin;
  if (v.walk === walk) return 'none'; // counted where it was met first
  v.walk = walk;
  if (left < 0 || depth > NESTING) return 'unknown';
  if (v.k === 'un') return worstOrigin(v.vs, depth);
  if (v.k !== 'text') changeable = true;
  if (v.k === 'arr') {
    const best = v.rest ? origin(v.rest, depth + 1) : 'none';
    return best === 'request' ? best : worstOrigin(v.items, depth, best);
  }
  if (v.k === 'obj') return fieldsOrigin(v, depth);
  if (v.k === 'inst') {
    const before = left;
    const some = left = Math.min(left, INSTANCE);
    const best = fieldsOrigin(v, depth);
    left += before - some;
    return best;
  }
  return partsOrigin(v.parts, depth);
}
function fieldsOrigin(v, depth) {
  let best = v.rest ? origin(v.rest, depth + 1) : 'none';
  for (const c of v.props.values()) {
    if (best === 'request' || left < 0) break;
    const o = origin(c.v, depth + 1);
    if (RANK[o] > RANK[best]) best = o;
  }
  return left < 0 && best === 'none' ? 'unknown' : best;
}
function worstOrigin(list, depth, best = 'none') {
  for (const v of list) {
    if (best === 'request' || left < 0) break;
    const o = origin(v, depth + 1);
    if (RANK[o] > RANK[best]) best = o;
  }
  return left < 0 && best === 'none' ? 'unknown' : best;
}
function partsOrigin(parts, depth) {
  if (--left < 0 || depth > NESTING) return 'unknown';
  let best = 'none';
  const more = (o) => { if (RANK[o] > RANK[best]) best = o; };
  for (const p of parts) {
    if (best === 'request' || left < 0) break;
    if (typeof p === 'string' || p.walk === walk) continue;
    if (p instanceof Hole) more(origin(p.value, depth + 1));
    else if (p.alt) {
      p.walk = walk;
      for (const a of p.alt) more(partsOrigin(a, depth + 1));
    } else more('unknown');
  }
  return left < 0 && best === 'none' ? 'unknown' : best;
}
// To choose among too many values, a look at the first parts of each is enough: what was not seen counts as nearly the worst.
rankWith((v) => {
  if (v.rank !== undefined) return v.rank;
  left = RANKING;
  const o = originOf(v, RANKING);
  let rank = left < 0 && o !== 'request' ? RANK.request - 0.5 : RANK[o];
  if (v.k === 'safe' || v.k === 'num' || (v.k === 'der' && (v.mask !== null || v.doubled))) rank /= 10; // any value without a check says more
  // What an object holds can change. It can only lose the highest rank then, and too high a rank does no harm.
  if ((v.k === 'text' && !changeable) || (rank >= RANK.request - 0.5 && v.k !== 'src')) v.rank = rank;
  return rank;
});
function holesOf(parts, out = [], seen = new Set()) {
  for (const p of parts) {
    if (p instanceof Hole) out.push(p.value);
    else if (p && p.alt && !seen.has(p)) {
      seen.add(p); // versions of a text share their parts
      for (const a of p.alt) holesOf(a, out, seen);
    }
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

// The old values of the variables that a branch writes.
class Journal extends Map {
  born = nextSerial();
  puts = null; // the chains and promises that the branch puts into lists from before it, see under()

  // up: the journal around this one, for recover().
  constructor(up = null) {
    super();
    this.up = up;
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
// A text, or anything else that is no list. The fact stands beside the value, see noList().
const NO_LIST = { form: 'no list', mask: T.ALL, words: Infinity, why: 'is no list' };
// What these methods and functions make is a text; slice() and concat() of a list give a list.
const MAKES_TEXT = /^(?:trim|toLowerCase|toUpperCase|normalize|substring|substr|charAt|padStart|padEnd|repeat|replace|replaceAll|match|split|decoded|hex|base64|JSON\.stringify|path)$/;
// These fields of a request are texts, whoever sends it.
const REQUEST_TEXT = /^(?:path|url|originalUrl|baseUrl|hostname|host|ip|method|protocol)$/;
// Only a text has these methods: with a list the code does not get past x.trim().
const ONLY_TEXT = /^(?:trim|trimStart|trimEnd|toLowerCase|toUpperCase|normalize|substring|substr|charAt|charCodeAt|codePointAt|padStart|padEnd|repeat|replace|replaceAll|match|matchAll|search|split|startsWith|endsWith|localeCompare)$/;
const NEVER = { k: 'never' };
const NONE = new Map(); // nothing was written
const failure = () => Object.assign(unk('error'), { solid: true }); // what is thrown is an object, it counts as true
const MAX_WAYS = 12;
const MAX_ROUNDS = 12;
const HOLDS = new Set(['fn', 'cls', 'inst', 'obj', 'arr', 'set', 'map', 'un']); // values in which functions can be
const MAX_GIVEN = 12;
const MAX_LOOK = 1000; // values that are looked through in one that goes to other code
// What other code takes a function from: the global object, an application, an object that nobody knows.
const HOSTS = new Set(['js', 'router', 'hapi', 'unknown']);

// The names in a class that other code cannot use. A class that extends it can use the protected ones.
function hiddenIn({ node, ctor }, extended) {
  const of = ctor?.node.params.filter((p) => p.type === 'TSParameterProperty') ?? [];
  const names = [...node.body.body, ...of].filter((m) => m.accessibility === 'private' || (m.accessibility === 'protected' && !extended));
  return new Set(names.map((m) => m.key?.name ?? m.key?.value ?? m.parameter?.name ?? m.parameter?.left.name));
}

// The same for an object of this class, whichever of its classes declares the name.
function hiddenOf(cls) {
  if (cls.hidden) return cls.hidden;
  const out = new Set();
  for (let c = cls; c?.k === 'cls'; c = c.parent) for (const name of hiddenIn(c, false)) out.add(name);
  return (cls.hidden = out);
}

// The constructor that runs for a new object: a class without one has that of the class it extends.
function ctorOf(cls) {
  let c = cls;
  while (c?.k === 'cls' && !c.ctor) c = c.parent;
  return c?.k === 'cls' ? c.ctor : null;
}

// [mark, RAN]: somebody has waited for the promise with this mark, so the work behind it is done. left: it was done under a
// condition, and these checks, one for each value, are what counts of it whichever way was taken.
const RAN = { side: 1, ran: true };

// Two lists of facts, one for each of two ways: what is known whichever way was taken. Work that was done on one of them
// stays done: what came out of it is asked for later.
function meet(a, b) {
  if (!a) return b;
  if (a === b) return a;
  let out = a.length && b.length ? common(a, b) : EMPTY;
  for (const list of [a, b]) for (const fact of list) if (fact[1].ran && !out.some(([v]) => v === fact[0])) out = [fact, ...out];
  return out;
}
const met = (lists) => lists.reduce(meet);
// if (!chains.length) return: nobody goes this way when a chain is in the list.
const NO_WAY = [[{ k: 'branches', never: true }, { side: 1 }]];
// The same where a condition has chosen the way: what was done on one of them was not done on the others.
function meetAll(given) {
  const lists = given.length < 2 ? given : given.filter((list) => !list.some(([v]) => v.never));
  if (lists.length < 2) return lists[0] ?? met(given);
  const all = met(lists);
  if (!all.some(([, c]) => c.ran)) return all;
  const ways = lists.map(byValue);
  return all.flatMap(([mark, c]) => {
    if (!c.ran) return [[mark, c]];
    if (mark.field) return changedOn(mark, ways);
    return ways.some((way) => way.get(mark)?.side === 0) ? EMPTY : [[mark, checkedOn(mark, ways)]];
  });
}
const checksOf = (mark) => (mark.checks ??= byValue(mark.says ?? EMPTY)); // what the work with this mark finds out
// for (const name of ['from', 'to']) if (req.query[name]) await query(name).isDate().run(req): one name after the other.
function emptyInTurn(v, way) {
  const isName = (name) => (name.k === 'un' ? name.vs.some(isName) : name.k === 'lit' && String(name.v) === v.step);
  if (way.empties && v.up) for (const [x, c] of way) if (c.empty && x.under?.place && x.up === v.up && isName(x.under)) return NOTHING;
  return null;
}
// Checks that ran on some of the ways. They count for a value that the others know as well: it is empty there, or it has
// passed other checks. A request with an error does not come through, whatever else was checked.
function checkedOn(mark, ways) {
  const from = ways.filter((way) => !way.has(mark.failed));
  if (from.every((way) => way.has(mark) && !way.get(mark).left)) return RAN;
  const left = new Map();
  for (const [v, c] of checksOf(mark)) {
    let all = c;
    for (const way of from) {
      let known = way.get(v) ?? emptyAbove(v, way) ?? emptyInTurn(v, way);
      for (const [other, how] of way) {
        const d = how.ran ? (how.left ?? checksOf(other)).get(v) : null;
        if (d) known = known ? narrow(known, d) : d;
      }
      all = known && all && (known === all ? all : widen(all, known));
    }
    if (all) left.set(v, all);
  }
  return { ...RAN, left };
}
// A conversion that happened on some of the ways. It counts when the others had nothing to convert, or when they have
// converted the same field themselves: then the first of the last conversions stays, and those behind it are open.
function changedOn(mark, ways) {
  for (const way of ways) {
    if (emptyAbove(mark, way) ?? emptyInTurn(mark.base, way)) continue;
    let last = null;
    for (const [other, how] of way) if (how.ran && other.field === mark.field && other.key === mark.key && !(last?.at > other.at)) last = other;
    if (!last) return mark.sent.k === 'un' || ways.some((x) => x.get(mark)?.side === 0) ? EMPTY : [[mark.sent, mark.note]];
    if (last.at < mark.at) return EMPTY;
  }
  return [[mark, RAN]];
}
// What both lists say.
function common(a, b) {
  const left = byValue(a);
  const right = byValue(b);
  const out = [];
  for (const [v, c] of left) {
    const d = right.get(v) ?? emptyAbove(v, right);
    if (!d) continue;
    if (c.side !== undefined) {
      if (c.side === d.side) out.push([v, d.left ? d : c]);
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
// Checks of a name say which names can be: names holds one test for each way, and one of them has to fit.
const MAX_NAMES = 12;
const withNames = (c, names) => (c.names === names ? c : { ...c, names });
function widen(c, d) {
  const names = c.names && d.names ? [...new Set([...c.names, ...d.names])] : undefined;
  return withNames(widened(c, d), names && names.length <= MAX_NAMES ? names : undefined);
}
function widened(c, d) {
  if (c.weak || d.weak) return c.weak ? c : d;
  // "Empty or one of the list" does no more harm than "one of the list".
  if (c.empty && d.empty) return c.mask > d.mask ? c : d;
  if (c.empty || d.empty) {
    const list = c.empty ? d : c;
    return list.values && !list.values.includes(undefined) ? { ...list, values: [...list.values, undefined] } : list;
  }
  if (c.form === 'start' && d.form === 'start') return { ...c, starts: [...new Set([...c.starts, ...d.starts])] };
  if (c.shape !== d.shape) return { form: 'check', mask: T.ALL, words: Infinity, why: c.why };
  const values = c.values && d.values ? [...new Set([...c.values, ...d.values])] : EMPTY;
  return { form: c.form === d.form ? c.form : 'check', shape: c.shape, mask: (c.mask ?? T.ALL) | (d.mask ?? T.ALL), words: Math.max(c.words ?? 1, d.words ?? 1), dash: c.dash || d.dash, lastDash: c.lastDash || d.lastDash, fixed: c.fixed && d.fixed, values: values.length && values.length <= 40 ? values : undefined, why: c.why };
}
const narrowed = new WeakMap(); // two checks -> their sum, so that a value that is read again is the same value
const named = new WeakMap();
function narrow(c, d) {
  const out = narrowedBy(c, d);
  const names = d.names ?? c.names;
  if (out.names === names || c.side !== undefined || d.side !== undefined) return out;
  const known = named.get(c) ?? named.set(c, new WeakMap()).get(c);
  let both = known.get(d);
  if (!both) known.set(d, (both = withNames(out, names)));
  return both;
}
function narrowedBy(c, d) {
  if (c.side !== undefined || d.side !== undefined) return d.left && !c.left ? c : d;
  if (c.weak) return d;
  if (d.weak) return c;
  if (c.empty || d.empty) return c.empty ? c : d;
  // A known beginning limits no characters: the other check stays, and the beginning is only noted.
  if (c.form === 'start') return { ...d, starts: c.starts };
  if (d.form === 'start') return { ...c, starts: d.starts };
  if (c.shape || d.shape) return c.shape ? c : d;
  const known = narrowed.get(c) ?? narrowed.set(c, new WeakMap()).get(c);
  let out = known.get(d);
  if (!out) {
    const mask = (c.mask ?? T.ALL) & (d.mask ?? T.ALL);
    const both = c.values && d.values ? c.values.filter((v) => d.values.includes(v)) : c.values ?? d.values;
    out = { form: c.fixed ? c.form : d.form, mask, words: Math.min(c.words ?? Infinity, d.words ?? Infinity), dash: c.dash && d.dash, lastDash: (c.lastDash ?? c.dash) && (d.lastDash ?? d.dash), fixed: c.fixed || d.fixed, values: both?.length ? both : d.values, why: c.fixed ? c.why : d.why };
    known.set(d, out);
  }
  return out;
}

// Values that code calls or reads from. Data that is copied over them does not enter a text in their place.
const DATA_ROLES = new Set(['fragment', 'unknown', 'date', 'buffer', 'url', 'search', 'hash', 'env']);
const isCode = (v) => v.k === 'fn' || v.k === 'cls' || v.k === 'inst' || v.k === 'ns' || v.k === 'getter' || (v.k === 'ext' && !DATA_ROLES.has(v.role)) || (v.k === 'un' && v.vs.some(isCode));
const isMissing = (v) => (v.k === 'lit' ? v.v === undefined : v.k === 'un' && v.vs.some(isMissing));
// May be undefined at run time: a field of a request, a parameter.
const isUnsure = (v) => isMissing(v) || v.k === 'src' || v.k === 'der' || v.k === 'unk' || (v.k === 'un' && v.vs.some(isUnsure));
const isContainer = (v) => v.k === 'obj' || v.k === 'inst' || v.k === 'arr' || (v.k === 'un' && v.vs.some(isContainer));
const NO_PROPS = new Map();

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
    const { v, check, at } = late[i];
    const old = table.get(v);
    if (old) table.delete(v);
    table.set(v, old ? { check: narrow(old.check, check), at: old.at } : { check, at });
  }
  return table;
}

// A check in words. Two checks with the same words are treated alike.
const signatures = new WeakMap();
function sigOf(c) {
  let sig = signatures.get(c);
  if (!sig) signatures.set(c, (sig = `c${c.form}:${c.shape ?? ''}:${c.mask ?? ''}:${c.words ?? ''}:${c.dash ?? ''}:${c.lastDash ?? ''}:${c.cut ?? ''}:${c.fixed ?? ''}:${c.weak ?? ''}:${c.why ?? ''}:${c.values?.join('|') ?? ''}:${c.names?.map((n) => n.id).join('|') ?? ''}(`));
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
// Whether a condition always counts as true or as false: an object that is there does, and so does the method of
// a request to a handler that takes one method. A constant is left open, because the code may change it later.
function certain(v) {
  if (v.pending) return true;
  if (v.k === 'bool') return v.always;
  if (v.k === 'un') return v.vs.every((x) => certain(x) === true) ? true : undefined;
  return v.k !== 'lit' && v.k !== 'never' && v.k !== 'text' && canBe(v, true) && !canBe(v, false) ? true : undefined;
}
// A value that was written with a checked name is not under a name that the check refuses.
const canBeNamed = (names, key) => key === '[]' || key === '(key)' || names.some((n) => n.fits(key));
const namedOnly = (v, names) => (isCode(v) || v.k === 'lit' || v.names ? v : { ...v, names });
const isPlain = (v) => v?.k === 'lit' && (v.v === null || typeof v.v !== 'object');
const sameList = (a, b) => {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i] && !(isPlain(a[i]) && isPlain(b[i]) && a[i].v === b[i].v)) return false;
  return true;
};
const isIndex = (key) => key.charCodeAt(0) < 58 && /^\d+$/.test(key);
const AWAITED = new WeakSet(); // the expressions that an await waits for
const ENDS = new WeakMap(); // what saysMoreAtItsEnd() found out
// Whether something is known because a round of this loop came to its end. counts[name] = await count(name) waits and goes
// on whatever comes out: it says nothing, and to read it for each name costs much.
function saysMoreAtItsEnd(body) {
  let out = ENDS.get(body);
  if (out !== undefined) return out;
  let waits = false;
  out = false;
  const list = [body];
  while (list.length && !out) {
    const x = list.pop();
    out = x.type === 'ReturnStatement' || x.type === 'ThrowStatement' || x.type === 'BreakStatement';
    waits ||= x.type === 'AwaitExpression';
    if (!FUNCTION.test(x.type)) for (const v of Object.values(x)) for (const y of Array.isArray(v) ? v : [v]) if (y && typeof y.type === 'string') list.push(y);
  }
  out ||= !waits;
  ENDS.set(body, out);
  return out;
}
const PLAIN = new Set(['src', 'der', 'safe', 'unk', 'text', 'num', 'ext', 'fn', 'cls']);
// Whether a later test can tell the ways from each other by their values. Two texts that are never empty look the same.
// Two promises do not: behind an await only the one that was not rejected is left.
function apart(ways) {
  const kindOf = ({ v }) => (v.pending || saysMore(v) || !(PLAIN.has(v.k) || (v.k === 'un' && v.vs.every((x) => PLAIN.has(x.k)))) ? 4 : 0) | (canBe(v, true) ? 1 : 0) | (canBe(v, false) ? 2 : 0);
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
// Whether code that is not read got this list, or one of these lists: it may have taken elements out, so that an empty list
// no longer says that a check has passed.
const emptied = (v) => (v.k === 'un' ? v.vs.some(emptied) : v.filled === null);
const tellsMore = (v) => collects(v) || (v.k === 'obj' && [...v.props.values()].some((c) => c.v && collects(c.v))) || (v.k === 'un' && v.vs.some(tellsMore));
// The same value without what it says about others.
function bare(v) {
  if (!tellsMore(v)) return v;
  if (v.k === 'bool') return bool();
  if (v.k === 'arr') return { ...v, filled: null, taken: null };
  if (v.k === 'obj') return { ...v, props: new Map([...v.props].map(([key, c]) => [key, c.v && collects(c.v) ? new Cell(bare(c.v)) : c])), filled: null, sid: undefined, absent: undefined };
  // The error of a check, as safeParse() gives it, is no union but has facts of its own.
  return v.k === 'un' ? { k: 'un', vs: v.vs.map(bare) } : { ...v, t: undefined, f: undefined };
}

// Under these names stand what was written on data from outside with a key that is not known, and such keys.
const ANY = '(any)';
const ANY_KEY = '(any key)';
const isAny = (key) => key === ANY || key === ANY_KEY;
// Conversions after which a checked field is as harmless as before.
const HARMLESS = new Set(['trim', 'toLowerCase', 'toUpperCase', 'same']);

// Methods that make a text from a text, and what a check of the result says about the text before.
const CONVERSION = /^(?:to(?:Locale)?(?:Lower|Upper)Case|trim(?:Start|End)?|toString|normalize|replace(?:All)?|slice|substring|substr)$/;
// Methods whose function tests one element after the other.
const TESTS_EACH = new Set(['every', 'some', 'filter', 'find', 'findLast', 'findIndex', 'findLastIndex']);
const OF_LIST = new Set(['join', 'map', 'flatMap', 'forEach', 'filter', 'reduce', 'every', 'some', 'values', 'entries']);
const viaOf = (key) => (/Case$/.test(key) ? 'toLowerCase' : /^trim/.test(key) ? 'trim' : key === 'toString' ? 'same' : null);
function checkBefore(via, check) {
  if (via === 'toLowerCase' || via === 'toUpperCase' || via === 'same') return { ...check, mask: T.swapCase(check.mask ?? T.ALL), values: undefined };
  // The value before trim() can hold white space at its ends and nothing else.
  return via === 'trim' && check.mask !== undefined ? { ...check, mask: check.mask | T.SPACE, words: Math.max(check.words ?? 1, 1), values: undefined } : null;
}

// Whether checks run when this value is called, or have been started with it: a chain, a promise, a list of them.
function isRun(v, depth = 0) {
  if (v.pending) return v.pending.after.some(([, c]) => c.ran);
  if (v.k === 'ext') return v.role === 'chain' || v.role === 'chains';
  const list = depth > 2 ? EMPTY : v.k === 'un' ? v.vs : v.k === 'arr' ? (v.rest ? [...v.items, v.rest] : v.items) : EMPTY;
  return list.some((x) => isRun(x, depth + 1));
}
// The same value where it is there under conditions only: { ways, mark, side }. ways: what is known on the ways without it,
// and which such values stand there. null: these ways have not met yet. mark: tells which way was taken.
function under(v, conditions, depth = 0) {
  if (!isRun(v, depth)) return v;
  const each = (x) => under(x, conditions, depth + 1);
  const unless = [...(v.unless ?? EMPTY), ...conditions];
  if (v.pending) return { ...v, sid: undefined, pending: { ...v.pending, sid: undefined }, unless };
  if (v.k === 'ext') return { ...v, sid: undefined, key: '#' + nextSerial(), unless };
  if (v.k === 'un') return { ...v, ...OWN_PARTS, vs: v.vs.map(each), ways: v.ways?.map((w) => ({ ...w, v: each(w.v) })) };
  return { ...v, sid: undefined, made: null, pushed: v.pushed && new Map(v.pushed), items: v.items.map(each), rest: v.rest && each(v.rest) };
}
// A condition has chosen between these values. A function can run checks as well: which one it is stays with the choice.
const isCall = (v) => v.k === 'fn' || (v.k === 'un' && v.vs.some((x) => x.k === 'fn'));
function chosen(ways) {
  if (ways.length < 2 || !ways.some((w) => isRun(w.v) || isCall(w.v))) return ways;
  const mark = { k: 'branches', chooses: true };
  return ways.map((w, side) => ({
    ...w,
    v: under(w.v, [{ mark, side, ways: ways.filter((x) => x !== w).map((x) => ({ facts: x.facts, vs: [x.v] })) }]),
    facts: [...w.facts, [mark, { side }]],
  }));
}

// Every element, or every key, of data from outside: the one value that stands for all of them.
const isEvery = (v) => !v.whole && (v.step === '[]' || v.step === '(key)');
// What a copy of a value must not share with it.
const OWN_PARTS = { kids: null, ders: null, nths: null, list: null, checked: null, made: null, again: null, opened: null, over: null, tested: undefined, state: undefined, now: undefined, same: undefined, sid: undefined, wholes: undefined, named: undefined, own: undefined, owned: undefined };

const INDEXES = [{ id: 'index', fits: isIndex }];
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
  constructor(project, { library, onSink, onText, onUnderstood = () => {}, onBound = () => {}, onRoot = () => {}, onFailure = () => {}, limits = {} }) {
    this.project = project;
    this.library = library;
    this.onSink = onSink;
    this.onText = onText;
    this.onUnderstood = onUnderstood;
    this.onBound = onBound;
    this.onRoot = onRoot;
    this.onFailure = onFailure;
    this.failedFiles = new Set(); // files in which an error stopped the analysis that nobody expected, see failed()
    this.isBroken = false; // whether there was such an error at all
    this.thrown = null; // the last such error and the file that was being read
    this.modules = new Map();
    this.fnInfo = new Map();
    this.roots = [];
    this.facts = null;
    this.tables = [];
    this.marked = false; // whether a fact says which way was taken
    this.journal = null;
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
    this.writeLog = [];
    this.oldest = Infinity; // the oldest variable that was written since the running call began
    this.oldestFact = Infinity; // the oldest check that was used since the running call began
    this.rootBorn = 0; // what is older than the running root is state of the program and not of one request
    this.turn = 0; // another number for every file or root that is run by itself: the order of two of them is not known
    this.baseJournal = null; // the journal outside of all branches
    this.loads = []; // files that were loaded while the root was running: [first, last] serial number
    this.world = 0; // another number as soon as a root changes the state of the program
    this.baseWorld = 0;
    this.left = new Map(); // variable of the program -> what roots wrote into it
    this.watched = []; // variables of the program that functions read
    this.inPlace = new Map(); // lists and tables of the program that a root changed -> how open they were before
    this.ran = new Set(); // roots that can run again
    this.ownCells = []; // what the running root wrote on requests and other values from outside
    this.oldestTouched = Infinity; // the same for objects and lists
    this.rootMemo = new Map();
    this.reused = 0;
    this.skipped = 0;
    this.trial = false; // the running root has a part of its steps only, and runs again when it needs more
    this.wasCut = false;
    this.cutIn = new Map(); // root -> the functions that did not run to their end in it
    this.listParams = new Set(); // the names in paths such as /files/*name: Express 5 hands over a list for them
    this.far = 0; // how many functions that do not lead to SQL are running inside each other
    this.waiting = []; // the changes of code that waits until a file it needs is loaded
    this.released = new Map(); // what went to code that is not read, see release()
    this.addedSteps = 0;
    this.addedDepth = 0;
  }

  step() {
    this.steps++;
    if (++this.rootSteps > this.stepLimitRoot) this.stop('root');
    if (this.steps > this.stepLimitAll) this.stop('all');
  }

  // A limit is reached. What the running functions would have done with their arguments is not known.
  stop(limit) {
    for (let f = this.frame; f; f = f.up) if (f.info) this.unfinished(f.info);
    throw new BudgetError(limit);
  }

  // An error that is no limit is a fault of this tool, and something in the code of the package sets it off. Only the run
  // that met it ends. What it would still have done is not known: the files count as not read to their end, and from
  // here on nothing that was seen shows that a value is harmless. file: where the run began. The error can come from
  // another file that it had reached.
  failed(error, file) {
    const at = this.thrown && this.thrown.error === error ? this.thrown.file : file;
    this.thrown = null;
    this.isBroken = true;
    for (const name of [at, file]) if (name) this.failedFiles.add(name);
    this.onFailure(error, at, file);
  }

  // The file whose code was being read when the error came first.
  threwIn(error, file) {
    if (!this.thrown || this.thrown.error !== error) this.thrown = { error, file };
  }

  // For a step that reads another file than the code that runs: an error is about that file.
  reading(file, run) {
    try {
      return run();
    } catch (error) {
      if (!isLimit(error) && error?.code !== 'ERR_SCRIPT_EXECUTION_TIMEOUT') this.threwIn(error, file);
      throw error;
    }
  }

  attempt(file, run, otherwise) {
    try {
      return run();
    } catch (error) {
      this.failed(error, file);
      return otherwise;
    }
  }

  // Puts back what the branches inside this journal changed. They do it themselves, unless the error came while they did.
  undo(base) {
    for (let journal = this.journal; journal && journal !== base; journal = journal.up) for (const [cell, old] of journal) {
      cell.v = old;
      cell.wrote = nextSerial();
    }
    this.journal = base;
  }

  unfinished(info) {
    const by = this.root?.fn?.node ?? this.root;
    (info.cutBy ??= new Set()).add(by);
    const list = this.cutIn.get(by);
    if (list) list.push(info);
    else this.cutIn.set(by, [info]);
  }

  // ----- modules -----------------------------------------------------------------------------------------

  module(file) {
    let m = this.modules.get(file);
    if (m) return m;
    m = { file, state: 'parsing', program: null, scope: new Scope(null, true), exports: new Map(), stars: [], cjs: null, functions: [], typeAliases: new Map() };
    m.scope.module = m;
    this.modules.set(file, m);
    const source = this.project.files.get(file);
    if (source === undefined) {
      m.state = 'done';
      return m;
    }
    try {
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
      m.state = 'new';
    } catch (error) {
      if (isLimit(error)) throw error;
      m.state = 'done';
      m.failed = true;
      this.failed(error, file);
    }
    return m;
  }

  // A time limit stops the code at any point, and none of its finally blocks runs. This puts back what they would
  // have put back, and names every file that was not read to its end.
  recover() {
    for (const last of [this.journal, ...this.waiting.reverse()]) for (let journal = last; journal; journal = journal.up) for (const [cell, old] of journal) {
      cell.v = old;
      cell.wrote = nextSerial();
    }
    this.waiting = [];
    this.facts = null;
    this.journal = this.baseJournal = null;
    this.turn = 0;
    this.rootBorn = 0;
    this.world = this.baseWorld;
    this.writeLog = [];
    this.loads = [];
    this.frame = null;
    this.root = null;
    this.depth = 0;
    this.exprDepth = 0;
    this.rootSteps = 0;
    this.open = null;
    this.oldest = Infinity;
    this.oldestTouched = Infinity;
    this.far = 0;
    this.typeDepth = 0;
    this.addedDepth = 0;
    for (const m of this.modules.values()) if (m.state === 'parsing' || m.state === 'running') {
      if (m.state === 'parsing') m.failed = true;
      m.state = 'done';
      this.problems.set(m.file, 'stopped_at_limit');
    }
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
        if (node.params[0]?.type === 'Identifier' && node.params[0].name === 'this') node.params.shift(); // a TypeScript type, no argument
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
    const saved = [this.facts, this.journal, this.baseJournal, this.turn, this.frame, this.depth, this.exprDepth, this.open, this.rootSteps, this.root, this.rootBorn, this.writeLog];
    this.waiting.push(this.journal);
    this.facts = null;
    this.journal = this.baseJournal = null;
    this.turn ||= nextSerial();
    this.writeLog = [];
    this.depth = 0;
    this.exprDepth = 0;
    this.open = null;
    this.rootSteps = 0;
    this.rootBorn = 0;
    const began = nextSerial();
    this.root = { file, fn: null, generic: false };
    this.frame = { fn: null, file, module: m, thisVal: unk('this'), returns: [], yields: null, args: null };
    const moduleObj = obj();
    m.cjs = new Cell(obj());
    moduleObj.props.set('exports', m.cjs);
    m.scope.vars.set('module', new Cell(moduleObj));
    m.scope.vars.set('exports', { get v() { return m.cjs.v; }, set v(_) { /* a new value of exports is not exported */ }, born: 0 });
    m.scope.vars.set('__dirname', new Cell(lit(('/app/' + file).replace(/\/[^/]*$/, ''))));
    m.scope.vars.set('__filename', new Cell(lit('/app/' + file)));
    try {
      this.hoist(m.program.body, m.scope);
      this.execList(m.program.body, m.scope);
    } catch (error) {
      if (error instanceof BudgetError) this.problems.set(file, 'stopped_at_limit');
      else if (isStackFull(error)) this.problems.set(file, 'too_deep');
      else {
        this.undo(null);
        this.failed(error, file);
      }
    } finally {
      [this.facts, this.journal, this.baseJournal, this.turn, this.frame, this.depth, this.exprDepth, this.open, this.rootSteps, this.root, this.rootBorn, this.writeLog] = saved;
      this.waiting.pop();
      if (this.rootBorn) this.loads.push([began, nextSerial()]);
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
        const hits = star.map((x) => (typeof x === 'string' ? this.getExport(x, name, seen) : this.getProp(x, name))).filter((hit) => hit && hit.k !== 'lit');
        if (hits.length) return hits.length > 1 ? union(hits) : hits[0];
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
    const all = this.project.meanings(fromFile, specifier).map(({ file, source }) => {
      if (file) {
        if (!this.project.files.has(file)) return this.fromJson(this.project.jsonValue(file), file);
        const m = this.load(file);
        if (m.exports.size || m.stars.length) return { k: 'ns', file, m };
        return m.cjs ? this.read(m.cjs) : unk('module');
      }
      if (/^\.{0,2}\//.test(source)) return unk('module ' + source);
      return this.library.moduleValue(source.replace(/^node:/, ''));
    });
    return all.length > 1 ? union(all) : all[0];
  }

  // What an import takes under a name. any: there is a value for each of the files and packages that it can mean.
  importOf(source, name, meanings = this.project.meanings(this.frame.file, source)) {
    const all = meanings.map((x) => ({ k: 'imp', file: x.file, source: x.source.replace(/^node:/, ''), name }));
    return all.length > 1 ? { k: 'imp', file: null, source: all.map((v) => v.file ?? v.source).join('|'), name, any: all.map((v) => new Cell(v)) } : all[0];
  }

  fromJson(value, name, depth = 0) {
    if (value === null || typeof value !== 'object') return lit(value);
    if (depth > 4) return unk('json');
    if (Array.isArray(value)) return arr(value.slice(0, 64).map((v) => this.fromJson(v, name, depth + 1)));
    return obj(new Map(Object.entries(value).slice(0, 200).map(([k, v]) => [k, new Cell(this.fromJson(v, name, depth + 1))])));
  }

  // ----- state: variables, checks, branches --------------------------------------------------------------

  // seen: the import cells on the way here. Files that hand a name on to each other lead back to one of them.
  read(cell, seen = null) {
    let v = cell.v;
    if (this.isShared(cell.born)) this.noteReader(cell, v);
    if (v?.k === 'imp' && v.any) {
      // One without this name is not the one that is meant: the program would not start with it.
      const all = v.any.map((c) => this.read(c, seen));
      const found = all.filter((x) => x.k !== 'unk' || x.why !== 'import');
      v = this.remade(v, 'any', found.length ? found : all);
    } else if (v && v.k === 'imp') {
      // The import of a variable shows what the variable holds now.
      const live = v.file && this.load(v.file).state === 'done' ? this.modules.get(v.file).exports.get(v.name) : null;
      if (live) {
        const next = live.local?.() ?? live;
        if (next === cell || seen?.has(next)) return unk('import');
        return this.read(next, (seen ?? new Set()).add(cell));
      }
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
    this.writeLog.push(cell);
    if (this.open) this.keep(cell);
    cell.v = value;
    cell.wrote = nextSerial();
    if (cell.born < this.oldest) this.oldest = cell.born;
    if (!cell.once && this.isShared(cell.born) && this.openness(value)) {
      // Other requests can read it from now on, and results that were computed with the old value are of no use.
      const before = this.left.get(cell);
      this.left.set(cell, before ? join(before, value) : value);
      this.world = cell.wrote;
    }
  }

  // Whether something that was made at this time is state of the program and not of the running root.
  isShared(born) {
    return born < this.rootBorn || (this.loads.length > 0 && this.loads.some(([first, last]) => born > first && born < last));
  }

  // An object or a list of the program was changed. shared: the change is not in a variable of its own, so
  // that it stays when the root ends.
  touch(target, shared = true) {
    target.changed = nextSerial();
    if (target.born < this.oldestTouched) this.oldestTouched = target.born;
    this.touchLog.push(target);
    if (shared && this.isShared(target.born)) {
      if (!this.inPlace.has(target)) this.inPlace.set(target, this.openness(target));
      this.world = target.changed;
    }
  }

  // How much a value can bring from outside: 0 nothing, 1 settings and files, 2 unknown, 3 a request or a
  // text of the database. Numbers and conditions carry no SQL.
  openness(v) {
    switch (v?.k) {
      case 'set': return this.openness(v.list);
      case 'map': return this.openness(v.table);
      case 'inst': {
        let most = 0;
        let left = 40;
        for (const c of v.props.values()) if (--left > 0 && c.v && c.v.k !== 'inst') most = Math.max(most, this.openness(c.v));
        return most;
      }
      case 'src':
      case 'der':
      case 'safe':
      case 'text':
      case 'un':
      case 'arr':
      case 'obj':
      case 'unk': return Math.max(OPENNESS[originOf(v)], v.openKey ? OPENNESS[originOf(v.openKey)] : 0);
      default: return 0;
    }
  }

  // Which functions look at a variable of the program: they run again when a request turns out to write it.
  noteReader(cell, v) {
    if (v && (v.k === 'fn' || v.k === 'cls' || v.k === 'ext' || v.k === 'ns' || v.k === 'imp')) return;
    const reader = this.frame?.info ?? this.root?.info;
    if (!reader || cell.reader === reader) return;
    cell.reader = reader;
    if (!cell.readers) {
      cell.readers = new Set();
      this.watched.push(cell);
    }
    cell.readers.add(reader);
  }

  // A property that is not there. The first one who writes it uses the same variable.
  missing(target, key) {
    if (this.isShared(target.born ?? 0)) {
      target.absent ??= new Map();
      let cell = target.absent.get(key);
      if (!cell) target.absent.set(key, (cell = this.propertyCell(target, UNDEF)));
      this.noteReader(cell, UNDEF);
    }
    return UNDEF;
  }

  // The variable of a property is as old as its object.
  propertyCell(target, value) {
    const cell = new Cell(value);
    cell.born = target.born ?? 0;
    return cell;
  }

  // req.user = ..., ctx.state.x = ...: seen by the code that runs after it on the same path.
  putOwn(target, key, value) {
    if (!this.givesBack(target, key, value)) this.release(value);
    target.own ??= new Map();
    let cell = target.own.get(key);
    if (!cell) {
      let top = target;
      for (let d = 0; d < 40 && (top.up || top.base); d++) {
        top.owned = true;
        top = top.up ?? top.base;
      }
      top.owned = target.owned = true;
      cell = new Cell(isAny(key) ? UNDEF : this.unchecked(() => this.fieldOf(target, key)));
      cell.born = top.born ?? 0;
      cell.once = top.once;
      target.own.set(key, cell);
    }
    // req.query is read again from the address each time in Express 5: what is written there gets lost.
    if (!isAny(key) && ((target.o === 'req' && key === 'query') || (target.step === 'query' && target.up?.o === 'req')) && this.library.checks.major('express') > 4) value = join(this.child(target, key), value);
    if (cell.root !== this.root) {
      cell.root = this.root;
      this.ownCells.push(cell);
    }
    this.write(cell, value);
  }

  // Whether what stands on this target is followed from here on. An object on a request that goes on to other functions,
  // on its response or on the application is. A function that stands there itself is not. ctx.body is written as text.
  givesBack(target, key, value) {
    let top = target;
    for (let d = 0; d < 40 && (top.up || top.base); d++) top = top.up ?? top.base;
    return key === 'body' || (Boolean(top.goesOn) && value.k !== 'fn');
  }

  // This value goes to code that is not read, which can call each function in it with anything, now or later. The code
  // in it is kept for callsFromUnseen(), once for each function, class and file. An object that lives longer than this
  // run can still be filled and is looked into in the end, and so is what is too large to be looked through here.
  // What a run with unknown arguments gives away counts as long as the callers of that function are not known.
  release(value) {
    const { root } = this;
    const into = root?.generic && root.info && root.kind !== 'unseen' ? (root.info.letGo ??= new Map()) : this.released;
    const keep = (key, v) => {
      this.oldest = 0;
      if (!into.has(key)) into.set(key, v);
    };
    const stack = [value];
    for (let left = MAX_LOOK; stack.length; ) {
      const v = stack.pop();
      if (v?.pending) stack.push(v.pending.value);
      else if (v?.k === 'un') stack.push(...v.vs);
      else if (v?.k === 'fn') keep(v.node, v);
      else if (v?.k === 'ns') keep(v.m, v);
      else if (v?.k === 'cls' || (v?.k === 'ext' && (v.own || v.listeners))) keep(v, v);
      else if (HOLDS.has(v?.k)) {
        left -= 1 + (v.props?.size ?? v.items?.length ?? 0);
        if (left < 0 || !root?.fn || this.isShared(v.born)) {
          keep(v, v);
          continue;
        }
        // One object of a class shows the methods of all.
        if (v.k === 'inst') keep(v.cls?.methods ?? v, v);
        const hidden = v.k === 'inst' && v.cls ? hiddenOf(v.cls) : null;
        for (const [key, cell] of v.props ?? []) if (!hidden || !(key.startsWith('#') || hidden.has(key))) stack.push(cell.v);
        for (const fns of [v.getters, v.setters]) stack.push(...fns?.values() ?? []);
        stack.push(...v.items ?? [], v.rest, v.proto, v.list, v.table);
      }
    }
  }

  // A value without what is known here: another branch may not know it.
  unchecked(run) {
    const saved = this.facts;
    this.facts = null;
    const out = run();
    this.facts = saved;
    return out;
  }

  // A field of data from outside: what the code wrote there, or what was sent. A write with a key that is not known
  // may have replaced it.
  fieldOf(target, key, sent = () => this.known(this.child(target, key))) {
    const own = target.own?.get(key);
    if (own) return this.read(own);
    const any = this.anyOf(target);
    return any ? this.remade(target, '+' + key, [sent(), this.partOf(any, key)]) : sent();
  }

  // What was written with a key that is not known, or null.
  anyOf(target) {
    const cell = target.own?.get(ANY);
    const v = cell ? this.read(cell) : UNDEF;
    return isNullish(v) ? null : v.k === 'un' && v.vs.some(isNullish) ? union(v.vs.filter((x) => !isNullish(x))) : v;
  }

  // Everything that the code itself put into data from outside, whatever the key.
  putInto(target) {
    const out = [];
    if (target.own && target.o !== 'req') for (const [key, cell] of target.own) if (!isAny(key)) {
      const v = this.read(cell);
      if (!isCode(v)) out.push(v);
    }
    const any = this.anyOf(target);
    if (any) out.push(this.partOf(any, '[]'));
    for (const v of target.list?.items ?? []) out.push(this.known(v));
    return out;
  }

  // target[k] = value on data from outside: every field may hold the value afterwards. from: value is not one value but
  // holds the fields that are copied, as in Object.assign().
  putAny(target, k, value, from = null) {
    const constants = k ? this.constantsOf(k) : null;
    if (constants) {
      for (const c of constants) if (c !== undefined) this.putOwn(target, String(c), union([this.fieldOf(target, String(c)), value]));
      return;
    }
    if (!from && k) {
      if (this.writesBack(target, k, value)) return;
      // x[k] = y[k] copies y: under each name stands what y holds there.
      if (value.k === 'src' && value.up && value.step === this.stepOf(k)) from = value.up;
    }
    const names = k?.k === 'safe' ? k.check.names : k && this.isNumberValue(k) ? INDEXES : undefined;
    let more = from ? this.ownOf(from)?.rest ?? from : value;
    if (names) more = more.k === 'un' ? union(more.vs.map((x) => namedOnly(x, names))) : namedOnly(more, names);
    for (const [key, cell] of [...target.own ?? []]) if (!isAny(key) && !isCode(this.read(cell))) this.putOwn(target, key, union([this.read(cell), this.partOf(more, key)]));
    const old = this.anyOf(target);
    this.putOwn(target, ANY, old ? join(old, more) : more);
    const key = from ? this.keyOf(from) : k ?? unk('key');
    const keys = target.own.get(ANY_KEY);
    this.putOwn(target, ANY_KEY, keys && !isNullish(this.read(keys)) ? join(this.read(keys), key) : key);
  }

  // x[k] = x[k].trim(), or the same with the pairs of Object.entries(x).
  writesBack(target, k, value) {
    if (value.k === 'un') return value.vs.every((v) => this.writesBack(target, k, v));
    while (value.k === 'safe' || (value.k === 'der' && HARMLESS.has(value.via))) value = value.base;
    if (value.k !== 'src') return false;
    if (value.up === target && value.step === this.stepOf(k)) return true;
    const kids = target.kids;
    return Boolean(kids && value.whole && value.place === k.place && value.whole === kids.get('[]') && k.whole && k.whole === kids.get('(key)'));
  }

  addFacts(list) {
    for (const [v, check] of list) if (v && v.k !== 'lit') {
      const next = this.facts;
      this.facts = { v, check, next, n: next ? next.n + 1 : 1, table: null, at: nextSerial() };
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
    let at = Infinity;
    let n = 0;
    let f = facts;
    for (; f && !f.table; f = f.next, n++) if (f.v === v) {
      check = check ? narrow(f.check, check) : f.check;
      at = f.at;
    }
    const old = f ? f.table.get(v) : undefined;
    if (n > 2 * TABLE_STEP) this.tabulate(facts); // its table was given up since then
    if (old) {
      check = check ? narrow(old.check, check) : old.check;
      at = old.at;
    }
    if (at < this.oldestFact) this.oldestFact = at;
    return check;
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
    if (v.state === facts) {
      if (v.oldest < this.oldestFact) this.oldestFact = v.oldest;
      return v.now;
    }
    const before = this.oldestFact;
    this.oldestFact = Infinity;
    const own = v.same ?? v;
    let check = this.factAbout(facts, own);
    for (const w of this.wholesOf(own)) {
      const more = this.factAbout(facts, w);
      if (more) check = check ? narrow(more, check) : more;
    }
    // What a check says of texts only holds as soon as the value is known to be one.
    if (check?.ofText && this.isNoList(own)) check = check.ofText;
    // The same value is read again and again while nothing new is known.
    v.now = check ? this.passed(v, check) : v.k === 'un' ? this.knownChoice(v, facts) : v;
    v.state = facts;
    v.oldest = this.oldestFact;
    if (before < this.oldestFact) this.oldestFact = before;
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
    if (v.layers) {
      // The value from before a conversion can be such a choice too, of which more is known now.
      const parts = v.ways.map((w) => this.known(w.v, facts));
      if (parts.some((x, i) => x !== v.ways[i].v)) {
        if (!v.over || !sameList(v.over.parts, parts)) v.over = { parts, out: this.choose(v.ways.map((w, i) => ({ ...w, v: parts[i] }))) };
        return this.known(v.over.out, facts);
      }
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
    if (!apart(ways) && !ways.some((w) => isCall(w.v))) {
      // Only another variable that was set on the same way can tell which one was taken, or the call of a function.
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
  remade(holder, key, parts, make = () => union(parts)) {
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
    const journal = new Journal(savedJournal);
    this.journal = journal;
    this.addFacts(facts);
    let done = 0;
    const mods = new Map();
    let end;
    try {
      done = run() || 0;
    } finally {
      for (const [cell, old] of this.journal) {
        if (cell.born > this.journal.born) {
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
    }
    return { done, mods, facts: end, puts: journal.puts };
  }

  takeSide(side) {
    for (const [cell, v] of side.mods) this.write(cell, v);
    this.facts = side.facts;
  }

  // sure: which of the two is taken, when that is certain. The other one was read for its SQL.
  merge(a, b, sure = undefined, join = meetAll) {
    if (join === meetAll && sure === undefined) this.parted([a, b]);
    if (sure !== undefined && !a.done && !b.done) {
      this.takeSide(sure ? a : b);
      return 0;
    }
    if (a.done && b.done) return Math.min(a.done, b.done);
    if (a.done || b.done) this.takeSide(a.done ? b : a);
    else this.arrive([a, b], join);
    return 0;
  }

  // What was put into a list on one of these ways is there when that way was taken.
  parted(sides) {
    for (const side of sides) if (side.puts) {
      side.puts.ways = sides.filter((x) => x !== side && !(x.done > 1)).map((x) => ({ facts: this.factsSince(x.facts, this.facts), vs: x.puts?.vs ?? EMPTY }));
    }
  }

  // Goes on where several ways meet. join: how what is known on them comes together.
  arrive(sides, join = met) {
    if (sides.length === 1) return this.takeSide(sides[0]);
    const cells = new Set();
    for (const side of sides) for (const cell of side.mods.keys()) cells.add(cell);
    let lists = sides.map((side) => this.factsSince(side.facts, this.facts));
    const both = join(lists);
    if (cells.size > 1) {
      // Variables that were set on the same way belong together: { query, error }.
      const branches = { k: 'branches' };
      lists = lists.map((list, i) => [...list, [branches, { side: i }]]);
    }
    for (const cell of cells) {
      const ways = sides.map((side, i) => ({ v: (side.mods.has(cell) ? side.mods.get(cell) : this.known(cell.v, side.facts)) ?? UNDEF, facts: lists[i] }));
      this.write(cell, this.choose(join === meetAll ? chosen(ways) : ways));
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
      this.write(cell, this.choose(t.kind === 'loop' ? ways : chosen(ways)));
    }
    if (t.kind === 'function') return done; // the caller learns from the values that are returned
    let after = atEnd ?? since(t.leaves[0]);
    // A loop is left when all is done or when a check has failed. Everywhere else a condition has chosen the way.
    if (t.kind !== 'loop') after = meetAll([after, ...t.leaves.map(since)]);
    else for (const leave of t.leaves) if (after.length) after = meet(after, since(leave));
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
    const meanings = this.project.meanings(this.frame.file, node.source.value);
    for (const spec of node.specifiers) {
      const name = spec.type === 'ImportDefaultSpecifier' ? 'default' : spec.type === 'ImportNamespaceSpecifier' ? '*' : spec.imported.name ?? spec.imported.value;
      this.declare(scope, spec.local.name, this.importOf(node.source.value, name, meanings));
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
        const test = this.eval(node.test, scope, true);
        const c = this.truth(test);
        const a = this.branch(c.t, () => this.exec(node.consequent, scope));
        const b = this.branch(c.f, () => (node.alternate ? this.exec(node.alternate, scope) : 0));
        return this.merge(a, b, certain(test));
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
        const take = (one) => {
          const inner = new Scope(scope);
          const element = node.await ? this.settle(one) : one;
          if (node.left.type === 'VariableDeclaration') this.bind(node.left.declarations[0].id, element, node.left.kind === 'var' ? scope.fn : inner, 'let');
          else this.bind(node.left, element, inner, 'assign');
          return this.body(node.body, inner, labels);
        };
        if (node.type === 'ForOfStatement' && this.isCounted(list) && saysMoreAtItsEnd(node.body)) {
          const { changed } = list;
          const all = this.branch(EMPTY, () => this.eachRound(list.items, take, labels));
          // A list that was changed on the way has other rounds than these.
          if (list.changed === changed) {
            this.takeSide(all);
            return all.done;
          }
        }
        // for...of also takes what a round has put into the list; for...in keeps to the keys that were there.
        const keys = node.type === 'ForInStatement' ? this.keyOf(list) : null;
        return this.loop(() => {
          const place = this.somewhere();
          const before = this.changedAt(list);
          const round = this.branch(EMPTY, () => take(this.one(keys ?? this.elementOf(list), place)));
          round.place = place;
          round.more = !keys && this.changedAt(list) !== before;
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
          done = this.merge(a, b, undefined, met);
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
        const { exports, stars } = this.frame.module;
        if (node.exported) exports.set(node.exported.name, new Cell(this.importOf(node.source.value, '*')));
        else stars.push(this.project.meanings(this.frame.file, node.source.value).map(({ file, source }) => file ?? this.library.moduleValue(source.replace(/^node:/, ''))));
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

  // Whether for...of can take the elements of this list one by one: all of them are known, and they are few, also when
  // such loops lie in each other.
  isCounted(list) {
    if (list.k !== 'arr' || list.rest || list.loose !== undefined || !list.items.length) return false;
    let n = list.items.length;
    for (let t = this.open; t && n <= MAX_ROUNDS; t = t.up) n *= t.rounds ?? 1;
    return n <= MAX_ROUNDS;
  }

  // One round for each element. What is known at the end of a round holds in the next one and behind the loop.
  eachRound(items, run, labels) {
    const t = this.enter('loop', labels);
    t.rounds = items.length;
    let done = 0;
    for (const item of [...items]) {
      done = run(this.known(item));
      if (done) break;
    }
    return this.close(t, done);
  }

  // Runs the body twice: the second time stands for every later round. What is known at the end of each round about its
  // element is known about every element behind the loop, unless the loop was left before. more: whether a later round can
  // find something new although no variable was changed. A while loop ends because something was changed.
  loop(run, labels, atLeastOnce = false) {
    const t = this.enter('loop', labels);
    const start = this.facts;
    let done = 0;
    let every = null;
    let flags = EMPTY;
    for (let i = 0; i < 2; i++) {
      const touched = this.touchLog.length;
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
      if (!round.mods.size && !(round.more ?? this.touchLog.length > touched)) break;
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
    const sides = [];
    let tests = [];
    let rest = false; // whether these labels hold default
    for (const c of node.cases) {
      if (c.test) tests.push(this.eval(c.test, inner));
      else rest = true;
      if (!c.consequent.length && c !== node.cases[node.cases.length - 1]) continue;
      const facts = rest ? EMPTY : this.matched(value, tests);
      const from = falling;
      const side = this.branch(from ? EMPTY : facts, () => {
        if (from) this.arrive([this.branch(facts, () => 0), from], meetAll);
        return this.execList(c.consequent, inner);
      });
      sides.push(side);
      tests = [];
      rest = false;
      falling = side.done ? null : side;
      if (side.done) worst = Math.min(worst, side.done);
    }
    const ends = falling ? [falling] : [];
    // Without a default nothing may have matched.
    if (!node.cases.some((c) => !c.test)) ends.push({ mods: NONE, facts: this.facts });
    this.parted([...new Set([...sides, ...ends])]);
    if (ends.length) this.arrive(ends, meetAll);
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
    for (const spec of node.specifiers) {
      const outer = spec.exported.name ?? spec.exported.value;
      if (node.source) {
        const name = spec.type === 'ExportNamespaceSpecifier' ? '*' : spec.type === 'ExportDefaultSpecifier' ? 'default' : spec.local.name ?? spec.local.value;
        m.exports.set(outer, new Cell(this.importOf(node.source.value, name)));
      } else {
        const local = spec.local.name;
        // The declaration may come later in the file.
        m.exports.set(outer, { get v() { return scope.vars.get(local)?.v ?? UNDEF; }, set v(x) { const c = scope.vars.get(local); if (c) c.v = x; }, local: () => scope.vars.get(local), born: 0 });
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

  // The rest of { a, b, ...rest }: the keys that were taken out are not in it, so that a later spread of the rest
  // does not bring them back.
  without(value, keys) {
    if (value.k === 'un') return union(value.vs.map((v) => this.without(v, keys)));
    const open = (value.k === 'src' && !value.type) || value.k === 'der' || value.k === 'unk';
    if (value.k !== 'obj' && !(open && keys.length)) return value;
    const props = new Map();
    const own = (open && this.ownOf(value)) || { props: value.props ?? NO_PROPS, rest: open ? value : value.rest };
    for (const [k, c] of own.props) props.set(k, new Cell(this.read(c)));
    for (const k of keys) if (open || value.rest) props.set(k, new Cell(UNDEF));
    else props.delete(k);
    const out = obj(props, own.rest);
    if (value.openKey) out.openKey = value.openKey;
    return out;
  }

  // The elements from a place on. Those before it are not among them, so a check of these says nothing about those.
  rest(value, from) {
    if (value.k !== 'arr') return arr([], this.known(this.nth(this.elementOf(value), 'from' + from)));
    const { items, rest, loose } = value;
    const later = rest && from > items.length ? this.nth(rest, this.placeIn(value, 'from' + (from - items.length))) : rest;
    return arr(items.slice(Math.min(from, loose ?? from)), later, loose === undefined ? undefined : Math.max(0, loose - from));
  }

  // The element at a place that is known.
  itemOf(value, i, seen = undefined) {
    switch (value.k) {
      case 'arr': {
        const n = value.items.length;
        const sure = Math.min(value.loose ?? n, n);
        if (i < sure) return this.known(value.items[i]);
        if (sure === n) return value.rest ? this.known(this.nth(value.rest, this.placeIn(value, i - n))) : UNDEF;
        // Behind a push that may not have happened, or behind elements that nobody counted, any of them can stand here.
        const rest = value.rest ? this.known(this.nth(value.rest, this.placeIn(value, i))) : UNDEF;
        const { facts } = this;
        const { changed } = value;
        const old = value.made?.get('#' + i);
        if (old && old.facts === facts && old.n === n && old.sure === sure && old.rest === rest && old.changed === changed) {
          if (old.oldest < this.oldestFact) this.oldestFact = old.oldest;
          return old.now;
        }
        const before = this.oldestFact;
        this.oldestFact = Infinity;
        const now = this.remade(value, '#' + i, [...value.items.slice(sure).map((x) => this.known(x)), rest, UNDEF]);
        Object.assign(value.made.get('#' + i), { facts, n, sure, rest, changed, now, oldest: this.oldestFact });
        if (before < this.oldestFact) this.oldestFact = before;
        return now;
      }
      case 'un': return this.partOfWays(value, '#' + i, (x, met) => this.itemOf(x, i, met), seen);
      case 'safe': return safe(this.itemOf(value.base, i), value.check);
      case 'src':
      case 'der':
      case 'unk': return this.fieldOf(value, String(i), () => this.known(this.nth(this.child(value, '[]'), ':' + i)));
      default: return this.elementOf(value);
    }
  }

  // The name of a place in a list. The lists of split() and of a request keep their places when they are read again.
  placeIn(list, i) {
    return `${this.placesOf(list)}:${i}`;
  }

  placesOf(list) {
    return `${list.as ?? list.born}${list.moved ? '@' + list.moved : ''}`;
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
    return this.remade(v, key, parts, ways?.length ? () => this.choose(parts.map((x, i) => ({ v: x, facts: ways[i].facts }))) : undefined);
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
      out.was = v.was && { ...v.was, v: this.nth(v.was.v, place) };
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
    const out = this.child(from, v.step, v.as);
    if (v.under) out.under ??= v.under;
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
        return list.length > 1 ? this.remade(v, '[]', list) : list[0] ?? UNDEF;
      }
      case 'set': return this.elementOf(v.list);
      case 'map': return Object.assign(arr([this.keyOf(v.table), this.elementOf(v.table)]), { pair: true });
      case 'ext': return this.library.elementOf(this, v);
      case 'un': return this.remade(v.same ?? v, '[]', v.vs.map((x) => this.elementOf(x)));
      // The text cannot end with a minus sign, but one of its characters can be one.
      case 'safe': return safe(this.elementOf(v.base), v.check.lastDash === false ? { ...v.check, lastDash: true } : v.check);
      case 'text':
      case 'lit': return typeof v.v === 'string' || v.k === 'text' ? v : UNDEF;
      case 'inst': return this.iterated(v) ?? unk('element');
      case 'obj': return this.iterated(v) ?? this.library.anyValue(this, v, this.library.othersOf(this, v));
      case 'src':
        // The elements of a request are the chunks of its body.
        if (v.o === 'req') return this.known(this.child(v, 'body'));
      // falls through
      case 'der':
      case 'unk': {
        const put = this.putInto(v);
        const sent = this.known(this.child(v, '[]'));
        return put.length ? this.remade(v, '+[]', [sent, ...put]) : sent;
      }
      default: return unk('element');
    }
  }

  // The elements of a list, or of one of several lists, as one value when all of them have passed a check. Otherwise null.
  checkedElements(v) {
    const isOutside = (x) => x.k === 'src' || x.k === 'der' || x.k === 'unk';
    // Without a question for the elements there is no check of them.
    if (v.k === 'un' ? !(v.same ?? v).made?.has('[]') || !v.vs.every((x) => x.k === 'arr' || isOutside(x) || isNullish(x)) : !isOutside(v) || !v.kids?.has('[]')) return null;
    const all = this.elementOf(v);
    const isChecked = (x) => Boolean(x.passed) && !x.check.weak && !x.check.empty;
    // A constant that the code added needs no check.
    return isChecked(all) || (all.k === 'un' && all.vs.some(isChecked) && all.vs.every((x) => isPlain(x) || isChecked(x))) ? all : null;
  }

  // The same for a value that becomes text. for...of also takes the characters of a text one by one, and what each of
  // them may be says little about the whole: only letters and digits stay one word.
  checkedText(v) {
    const all = this.checkedElements(v);
    if (!all || (v.k === 'un' && v.vs.every((x) => x.k === 'arr' || isNullish(x)))) return all;
    const isWord = (x) => !x.passed || x.check.form === 'number' || T.within(x.check.mask ?? T.ALL, T.WORD);
    return (all.k === 'un' ? all.vs : [all]).every(isWord) ? all : null;
  }

  keyOf(v) {
    switch (v.k) {
      case 'obj':
      case 'inst': {
        const keys = [...v.props.keys()].map((k) => lit(k));
        const open = this.openKeys(v);
        if (open) keys.push(this.known(open));
        if (v.generic || v.extParent) keys.push(unk('key'));
        return keys.length ? union(keys) : UNDEF;
      }
      case 'un': return union(v.vs.map((x) => this.keyOf(x)));
      case 'safe': return this.keyOf(v.base);
      case 'arr': return NUM;
      case 'src':
      case 'der':
      case 'unk': {
        const more = v.own?.get(ANY_KEY);
        const sent = this.known(this.child(v, '(key)'));
        return more && !isNullish(this.read(more)) ? this.remade(v, '+(key)', [sent, this.read(more)]) : sent;
      }
      default: return unk('key');
    }
  }

  // A part of data from outside. The same part is always the same object, so that a check on it is remembered.
  // as: how it is shown, when the key says more than that.
  child(v, key, as = key) {
    if (v.k === 'safe') return this.child(v.base, key, as);
    v.kids ??= new Map();
    let out = v.kids.get(key);
    if (out) return out;
    if (v.verb && key === 'method') {
      out = { k: 'lit', v: v.verb, fixed: true };
      v.kids.set(key, out);
      return out;
    }
    const base = nameOf(v);
    const shown = as === '[]' ? '[]' : as === '(key)' ? ' (its keys)' : as[0] === '[' ? '[...]' : /^(?:[A-Za-z_$][\w$]*(?:\(\))?|\d+)$/.test(as) ? (/^\d/.test(as) ? `[${as}]` : '.' + as) : `[${JSON.stringify(as.length > 30 ? as.slice(0, 27) + '...' : as)}]`;
    let origin = originOf(v);
    if (v.k === 'src' && v.o === 'req') {
      origin = INNER_REQUEST.has(key) ? 'req' : REQUEST_KEYS.has(key) || (key === 'payload' && this.library.usesHapi) ? 'request' : 'session';
    } else if (key === 'params' && v.step === 'context' && v.up?.o === 'req') origin = 'request'; // event.context.params of h3
    out = { k: 'src', o: origin === 'none' ? 'unknown' : origin, name: base ? base + shown : as, type: null, kids: null, up: v, step: key };
    if (as !== key) out.as = as;
    for (let x = v; x; x = x.k === 'der' ? x.base : null) if (x.near) out.near = x.near;
    // clean(text).split(',') went through clean() as well.
    for (let b = v, i = 0; b && i < 12 && !out.through; b = b.base, i++) if (b.through) out.through = b.through;
    if (v.k === 'src' && v.o !== 'req') out.inner = true; // not one of the objects that hold the fields of a request
    if (v.upload || (v.k === 'src' && v.o === 'req' && (key === 'file' || key === 'files'))) out.upload = true;
    // A column that the model declares as text, or the row that holds it.
    if (v.texts?.has(key)) out.type = 'text';
    else if (v.texts && /^(?:\[\]|\d+|rows|dataValues|get\(\)|toJSON\(\))$/.test(key)) out.texts = v.texts;
    v.kids.set(key, out);
    return out;
  }

  // What an object holds under one key when its keys are not known: a part of what was copied into it, or the
  // value that was written with an unknown key. Each key has its own value, so that a check of one says nothing
  // about the others.
  partOf(rest, key) {
    if (rest.names && !canBeNamed(rest.names, key)) return UNDEF;
    if (rest.k === 'un') return this.remade(rest, '.' + key, rest.vs.map((v) => this.partOf(v, key)));
    if (rest.k === 'ext' && rest.role === 'env') return this.getProp(rest, key);
    return this.known((rest.k === 'src' && !rest.type) || rest.k === 'der' || rest.k === 'unk' ? this.child(rest, key) : rest);
  }

  // The keys of an object that are not known by name, or null.
  openKeys(v) {
    if (v.openKey) return v.openKey;
    const keys = (r) => (r.k === 'un' ? union(r.vs.map(keys)) : this.child((r.k === 'src' && !r.type) || r.k === 'der' || r.k === 'unk' ? r : (v.someKey ??= unk('key')), '(key)'));
    return v.rest ? keys(v.rest) : null;
  }

  // Texts and lists have a length, sets and maps a size. A sender can name a field like that.
  lengthOf(v) {
    const field = () => this.known(this.child(v, 'length'));
    if (v.k === 'src' && v.o === 'request') return v.inner ? { k: 'num', of: field(), lengthOf: v, why: 'is the length of a text or a list' } : field();
    return v.k === 'der' && (v.via === 'JSON.parse' || v.via === 'parse') ? field() : { k: 'num', lengthOf: v };
  }

  keyText(v) {
    if (v.sym) return v.sym;
    if (v.k === 'lit' && (typeof v.v === 'string' || typeof v.v === 'number')) return String(v.v);
    // [Symbol.iterator] and the like are names that no text can be.
    return v.k === 'ext' && v.role === 'js' && v.name.startsWith('Symbol.') ? '@@' + v.name.slice(7) : null;
  }

  // The method of an own object that a feature of the language calls, or null.
  ownMethod(v, name) {
    if (v.k !== 'inst' && !(v.k === 'obj' && v.props.has(name))) return null;
    const fn = this.getProp(v, name);
    return fn.k === 'fn' ? fn : null;
  }

  // One of the values that an own object with [Symbol.iterator]() gives.
  iterated(v) {
    const make = this.ownMethod(v, '@@iterator') ?? this.ownMethod(v, '@@asyncIterator');
    if (!make) return null;
    const out = this.call(make, v, [], make.node);
    const next = this.ownMethod(out, 'next');
    return next ? this.getProp(this.call(next, out, [], next.node), 'value') : this.elementOf(out);
  }

  getProp(v, key, node = null, seen = undefined) {
    if (!v) return UNDEF;
    switch (v.k) {
      case 'obj': {
        const getter = v.getters?.get(key);
        if (getter) return this.call(getter, v, [], node ?? getter.node);
        const cell = v.props.get(key);
        if (cell) return this.read(cell);
        this.missing(v, key);
        return this.inherited(v, key, node);
      }
      case 'inst': return this.instanceProp(v, key);
      case 'cls': {
        let c = v;
        for (; c && c.k === 'cls'; c = c.parent) {
          const getter = c.staticGetters?.get(key);
          if (getter) return this.call(getter, v, [], node ?? getter.node);
          const cell = c.statics.get(key);
          if (cell) return this.read(cell);
          if (c.rest) return this.partOf(c.rest, key);
        }
        if (key === 'prototype') return this.prototypeOf(v);
        if (key === 'name') return lit(v.name || '');
        this.missing(v, key);
        // Model.sequelize: a class of a package has properties that are not known here.
        return c && c.k !== 'lit' ? this.getProp(c, key, node) : UNDEF;
      }
      case 'ns': return this.getExport(v.file, key) ?? (key === 'default' ? v : unk('export ' + key));
      case 'un': {
        if (key === 'length') {
          const all = union(v.vs.filter((x) => !isNullish(x)).map((x) => this.getProp(x, key, node)));
          if (all.k === 'num') return { ...all, lengthOf: v };
        }
        return this.partOfWays(v, key, (x, met) => this.getProp(x, key, node, met), seen);
      }
      case 'safe': return key === 'length' && !v.check.weak ? { k: 'num', lengthOf: v } : this.getProp(v.base, key, node);
      case 'arr':
        if (key === 'length') return { k: 'num', lengthOf: v };
        return isIndex(key) ? this.itemOf(v, Number(key)) : v.props?.has(key) ? this.known(v.props.get(key)) : unk(key);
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
        if (cell) return this.read(cell);
        if (v.rest) return this.partOf(v.rest, key);
        return key === 'prototype' ? this.prototypeOf(v) : key === 'length' ? NUM : key === 'name' ? lit(v.node?.id?.name ?? '') : unk(key);
      }
      case 'ext': {
        const own = v.own?.get(key);
        return own && !SQL_CALL.test(key) ? this.read(own) : this.library.member(this, v, key, node);
      }
      case 'src':
      case 'der':
      case 'unk': {
        const own = v.own?.get(key);
        if (own) return this.read(own);
        if (key === 'length') return this.lengthOf(v);
        if (key === 'size' && v.upload) return NUM; // counted by the server
        if (isIndex(key) && !v.kids?.has(key)) return this.itemOf(v, Number(key));
        return this.fieldOf(v, key);
      }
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
      let values = [...o.props].map(([key, c]) => (o.getters ? this.getProp(o, key, node) : this.read(c)));
      if (o.rest) values.push(this.partOf(o.rest, '[]'));
      // RULES[req.params.kind] is a switch: the request says which of these chains run.
      if (originOf(keyValue) === 'request') values = chosen(values.map((v) => ({ v, facts: EMPTY }))).map((w) => w.v);
      const out = union([...values, UNDEF]);
      if (!o.rest && out.k === 'un') return { ...out, t: [[keyValue.k === 'safe' ? keyValue.base : keyValue, constantsCheck([...o.props.keys()], `is looked up in a fixed table (${labelOf(node?.object ?? null)})`)]] };
      return out;
    }
    if (o.k === 'arr') return this.one(this.elementOf(o), place && this.placeIn(o, place));
    if (o.k === 'inst' || o.k === 'cls') {
      // It can be a method or any of the fields: what came from a request is not forgotten.
      const open = [...(o.props ?? o.statics).values()].map((c) => this.read(c)).filter((v) => (v.k === 'src' || v.k === 'der' || v.k === 'safe' || v.k === 'text' || v.k === 'un') && originOf(v) === 'request');
      if (o.rest) open.push(this.partOf(o.rest, '[]'));
      return union([unk('dynamic property'), ...open]);
    }
    if (o.k === 'src' || o.k === 'der' || o.k === 'unk') {
      const out = this.child(o, this.stepOf(keyValue));
      out.under ??= keyValue;
      const put = this.putInto(o);
      return put.length ? this.remade(o, '+' + out.step, [this.known(out), ...put]) : this.known(out);
    }
    if (o.k === 'ext' && o.role === 'proxy') return this.library.trapped(this, o, keyValue, node) ?? this.lookupDynamic(o.base, keyValue, node);
    if (o.k === 'ext') return this.library.member(this, o, null, node) ?? unk('property');
    return unk('property');
  }

  // The step to x[key] with a key that is not a constant.
  stepOf(key) {
    return `[${nameOf(key) ?? 'key'}${this.keyMark(key)}]`;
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
    const k = node.computed ? this.eval(node.property, scope) : null;
    const key = k ? this.keyText(k) : node.property.type === 'PrivateName' ? '#' + node.property.id.name : node.property.name;
    this.setProp(target, key, value, node, k);
  }

  // test() and exec() of a pattern with the g flag begin where its last match ended, and at the start of the text when
  // there was none: one value can make them skip the start of the next one. start: whether this one begins there. none:
  // what is known when it finds nothing, for the next one.
  testFrom({ at, made, node }, value) {
    const { frame } = this;
    // has(/'/g, x) makes the pattern for this one call.
    const own = made === frame || (made === frame?.up && frame.args?.includes(value) && frame.callNode?.arguments?.includes(node));
    // What another call left there does not count, because it may run once for each element of a list.
    const isStart = (v) => (v.k === 'un' ? v.vs.every(isStart) : v.k === 'safe' ? v.base.by === frame : v.zero && (v.by === frame || (own && v.by === made)));
    const start = isStart(this.known(at.v));
    // Other requests use this pattern as well, and nobody here has set it back.
    if (!start && !own && at.v.by === made && this.isShared(at.born)) return { start, none: EMPTY };
    const next = lastIndex(frame);
    this.write(at, next);
    return { start, none: start || own ? [[next, NOTHING]] : EMPTY };
  }

  // target[key] = value. key is null when it is not one constant; k is what is known about it then.
  setProp(target, key, value, node = null, k = null) {
    // PATTERN.lastIndex = 0: the next test() begins at the start again.
    if (key === 'lastIndex' && target.k === 'lit' && target.v?.re !== undefined && target.v.at) {
      const { at, made } = target.v;
      const first = at.v.by === made && this.isShared(at.born);
      this.write(at, lastIndex(this.frame, value.k === 'lit' && value.v === 0));
      // Until now testFrom() has not noted what a call does to this pattern, so none of these calls can be reused.
      if (first) this.world = at.wrote;
    }
    switch (target.k) {
      case 'obj':
      case 'inst': {
        const setter = key === null ? null : this.setterOf(target, key);
        if (setter) {
          this.call(setter, target, [value], node ?? setter.node);
          return;
        }
        this.touch(target, key === null || key === '__proto__');
        this.fill(target, true);
        if (key === null) this.setOpen(target, k, value, true);
        else if (key === '__proto__') target.proto = value;
        else this.put(target, key, value, true);
        return;
      }
      case 'cls': {
        this.oldest = 0;
        const setter = key === null ? null : this.setterOf(target, key);
        if (setter) this.call(setter, target, [value], node ?? setter.node);
        else if (key === null) this.setOpen(target, k, value, true);
        else this.put(target, key, value, true);
        return;
      }
      case 'fn':
        this.oldest = 0;
        target.props ??= new Map();
        if (key === null) this.setOpen(target, k, value, true);
        else this.put(target, key, value, true);
        return;
      case 'ext':
        // Item.search = function ...: a method that the package adds to an object of a library.
        if (key !== null && value.k === 'fn') {
          this.oldest = 0;
          target.own ??= new Map();
          target.own.set(key, new Cell(value));
        }
        // app.context.db = db and global.db = db: nobody follows it from there. A method on a model is found again.
        if (value.k !== 'fn' || HOSTS.has(target.role)) this.release(value);
        return;
      case 'arr':
        this.library.setItem(this, target, key, value, node);
        return;
      case 'un':
        for (const v of target.vs) if (v.k !== 'lit') this.setProp(v, key, value, node, k);
        return;
      case 'safe':
        this.setProp(target.base, key, value, node, k);
        return;
      case 'src':
      case 'der':
      case 'unk':
        if (key !== null) this.putOwn(target, key, value);
        else this.putAny(target, k, value);
        return;
      default:
    }
  }

  // Copying the keys of an object is work that no statement stands for.
  spend(n) {
    this.steps += n;
    this.rootSteps += n;
    if (this.rootSteps > this.stepLimitRoot) this.stop('root');
    if (this.steps > this.stepLimitAll) this.stop('all');
  }

  // What is under a key now, or null when nothing is.
  current(target, key) {
    const cell = (target.props ?? target.statics).get(key);
    return cell ? this.read(cell) : target.rest ? this.partOf(target.rest, key) : null;
  }

  // live: other code holds the object, so the change belongs to the branch that makes it.
  put(target, key, value, live) {
    const props = target.props ?? target.statics;
    if (!live) {
      props.set(key, this.propertyCell(target, value));
      target.getters?.delete(key);
      target.setters?.delete(key);
      return;
    }
    if (target.getters?.has(key)) return; // it can only be read
    let cell = props.get(key);
    if (!cell) {
      cell = target.absent?.get(key) ?? this.propertyCell(target, UNDEF);
      if (target.rest) cell.v = this.partOf(target.rest, key);
      props.set(key, cell);
    }
    this.write(cell, value);
  }

  // A write with a key that is not one constant: each key that it can be may hold the value afterwards. asIs: a name
  // from outside that was checked against a list stays such a name.
  setOpen(target, k, value, live, asIs = false) {
    const constants = k && !asIs ? this.constantsOf(k) : null;
    if (constants) {
      this.spend(constants.length);
      for (const c of constants) if (c !== undefined) this.put(target, String(c), union([this.current(target, String(c)) ?? UNDEF, value]), live);
      return;
    }
    const props = target.props ?? target.statics;
    let bare = k;
    while (bare?.k === 'safe' && bare.check.form !== 'number') bare = bare.base;
    const digits = bare !== null && (bare.k === 'safe' || this.isNumberValue(bare));
    const names = k?.k === 'safe' ? k.check.names : undefined;
    const head = bare?.k === 'text' && typeof bare.parts[0] === 'string' ? bare.parts[0] : '';
    this.spend(props.size * (names ? 20 : 1));
    for (const [key, cell] of props) {
      if ((digits && !/^\d+$/.test(key)) || !key.startsWith(head) || (names && !canBeNamed(names, key)) || isCode(cell.v)) continue;
      this.put(target, key, union([this.read(cell), value]), live);
    }
    if (names) value = value.k === 'un' ? union(value.vs.map((x) => namedOnly(x, names))) : namedOnly(value, names);
    const before = this.openKeys(target);
    target.openKey = before ? join(before, k ?? unk('key')) : k ?? unk('key');
    target.rest = target.rest ? join(target.rest, value) : value;
  }

  setterOf(target, key) {
    if (target.k === 'cls') {
      for (let c = target; c && c.k === 'cls'; c = c.parent) {
        const setter = c.staticSetters?.get(key);
        if (setter || c.statics.has(key)) return setter ?? null;
      }
      return null;
    }
    const own = target.setters?.get(key);
    if (own || target.props.has(key)) return own ?? null;
    let c = target.cls;
    for (; c && c.k === 'cls'; c = c.parent) if (c.setters.has(key)) return c.setters.get(key);
    let p = c?.k === 'fn' ? this.prototypeOf(c) : target.proto;
    for (let n = 0; p?.k === 'obj' && n < PROTOTYPES; n++, p = p.proto) if (p.setters?.has(key)) return p.setters.get(key);
    return null;
  }

  // Every setter that a write to this object can reach.
  settersOf(target) {
    const out = new Map(target.setters ?? []);
    let c = target.cls;
    for (; c && c.k === 'cls'; c = c.parent) for (const [key, fn] of c.setters) if (!out.has(key)) out.set(key, fn);
    let p = c?.k === 'fn' ? this.prototypeOf(c) : target.proto;
    for (let n = 0; p?.k === 'obj' && n < PROTOTYPES; n++, p = p.proto) for (const [key, fn] of p.setters ?? []) if (!out.has(key)) out.set(key, fn);
    return out;
  }

  // Object.defineProperty(target, k, { value }) or { get, set }.
  defineProperty(target, k, descriptor, node) {
    if (target.k === 'un') {
      for (const v of target.vs) if (v.k !== 'lit') this.defineProperty(v, k, descriptor, node);
      return;
    }
    const key = this.keyText(k);
    const get = this.getProp(descriptor, 'get');
    const set = this.getProp(descriptor, 'set');
    if (key !== null && (get.k === 'fn' || set.k === 'fn') && (target.k === 'obj' || target.k === 'inst')) {
      this.touch(target);
      this.put(target, key, get.k === 'fn' ? this.call(get, target, [], node) : UNDEF, false);
      if (get.k === 'fn') (target.getters ??= new Map()).set(key, get);
      if (set.k === 'fn') (target.setters ??= new Map()).set(key, set);
      return;
    }
    if (get.k !== 'fn' && descriptor.k === 'obj' && !descriptor.rest && !descriptor.props.has('value')) return; // only { enumerable: false } and the like
    const value = get.k === 'fn' ? this.call(get, target, [], node) : this.getProp(descriptor, 'value');
    if (key !== null && (target.k === 'obj' || target.k === 'inst')) {
      // The property itself is replaced: a setter with this name does not run.
      this.touch(target);
      this.fill(target, true);
      target.getters?.delete(key);
      this.put(target, key, value, true);
    } else this.setProp(target, key, value, node, k);
  }

  // A key that the object does not have itself: what stands for its unknown keys, or what its prototype has.
  inherited(v, key, node) {
    const open = v.rest ? this.partOf(v.rest, key) : null;
    let up = null;
    let p = v.proto;
    for (let n = 0; p && !up; n++, p = p.proto) {
      if (p.k !== 'obj' || n >= PROTOTYPES) {
        up = p.k === 'obj' ? unk(key) : this.getProp(p, key, node);
        break;
      }
      const getter = p.getters?.get(key);
      if (getter) return this.call(getter, v, [], node ?? getter.node);
      const cell = p.props.get(key);
      up = cell ? this.read(cell) : p.rest ? this.partOf(p.rest, key) : null;
    }
    if (!up || !open) return up ?? open ?? UNDEF;
    return isCode(up) ? up : union([open, up]);
  }

  // The object that holds the methods of a constructor function or a class, so that code can add to it.
  prototypeOf(v) {
    if (v.k === 'cls') {
      if (!v.proto) {
        v.proto = obj(new Map([...v.methods].map(([key, fn]) => [key, new Cell(fn)])));
        v.proto.getters = v.getters;
        v.proto.setters = v.setters;
        if (v.parent && v.parent.k !== 'lit') v.proto.proto = v.parent.k === 'cls' || v.parent.k === 'fn' ? this.prototypeOf(v.parent) : v.parent;
      }
      return v.proto;
    }
    v.props ??= new Map();
    if (!v.props.has('prototype')) v.props.set('prototype', new Cell(obj(new Map([['constructor', new Cell(v)]]))));
    return this.read(v.props.get('prototype'));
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
    if (this.journal && isRun(value)) {
      const conditions = [];
      for (let j = this.journal; j && list.born < j.born; j = j.up) {
        (j.puts ??= { vs: [], ways: null }).vs.push(value);
        conditions.push(j.puts);
      }
      if (conditions.length) value = under(value, conditions);
    }
    // Behind elements whose number is not known, and in a branch, the new one has no fixed place.
    if (list.rest || (this.journal && list.born < this.journal.born)) list.loose = Math.min(list.loose ?? Infinity, list.items.length);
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
  // hidden: the value has no part that somebody may ask the promise for.
  promised(value, after, hidden = false) {
    if (!after.length && value.k !== 'never' && !hidden && !tellsMore(value)) return value;
    const { k } = value;
    const promise = hidden || k === 'never' || k === 'lit' || k === 'num' || k === 'bool' ? unk('promise') : { ...bare(value), from: null };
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
    if (v.pending) return v.unless ? { value: v.pending.value, after: this.whenThere(v, v.pending.after, (x) => this.settled(x.k === 'arr' ? this.together(x) : x).after) } : v.pending;
    if (v.k !== 'un' || !v.vs.some((x) => x.pending)) return { value: v, after: EMPTY };
    const ways = [];
    for (const w of v.ways ?? v.vs.map((x) => ({ v: x, facts: EMPTY }))) {
      const { value, after } = this.settled(w.v);
      if (value.k !== 'never') ways.push({ v: value, facts: after.length ? [...w.facts, ...after] : w.facts });
    }
    return this.outcome(ways);
  }

  // What is known behind something that is there under a condition. after: what it does when it is there. does: what one of
  // the values on the other ways does.
  whenThere(v, after, does) {
    for (const { ways, mark, side } of v.unless ?? EMPTY) {
      if (!ways || (mark && this.factAbout(this.facts, mark)?.side === side)) continue;
      after = meetAll([after, ...ways.map((w) => [...w.facts, ...w.vs.flatMap(does)])]);
    }
    return after;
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
      if (i < (list.loose ?? list.items.length)) fails = true;
      return UNDEF;
    };
    const out = arr(list.items.map(one), list.rest ? one(list.rest, Infinity) : null);
    [out.all, out.as, out.loose] = [list.all, this.placesOf(list), list.loose];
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
      round.more = false;
      return round;
    }, EMPTY, once);
  }

  about(facts, every) {
    if (!facts.length) return facts;
    const mine = this.library.partsOf(every);
    return facts.filter(([v, c]) => c.ran || mine(v));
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
    if (!out.pending?.after.length) return out;
    const { value, after } = this.settled(out);
    return this.promised(value, this.about(after, every));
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
  either(list, complete, run, join = met) {
    const out = [];
    const sides = complete ? [] : [{ mods: NONE, facts: this.facts }];
    for (const x of list) {
      const side = this.branch(x.facts?.filter(([v]) => !v.chooses) ?? EMPTY, () => {
        const v = run(x);
        if (v.k === 'never') return 3;
        out.push(v);
        return 0;
      });
      if (!side.done) sides.push(side);
    }
    if (sides.length) this.arrive(sides, join);
    return out.length || !complete ? out : [NEVER];
  }

  // ----- conditions --------------------------------------------------------------------------------------

  truth(v) {
    if (isRun(v) && !canBe(v, false)) return { t: v.k === 'un' ? this.truthOfWays(v).t : EMPTY, f: NO_WAY };
    if (v.pending) return UNSAID; // a promise counts as true, whatever comes out of it
    if (v.k === 'bool') return v;
    if (v.k === 'num' && v.lengthOf) return { t: EMPTY, f: this.whenEmpty(v.lengthOf) };
    if (v.k !== 'un' && v.k !== 'src' && v.k !== 'der' && v.k !== 'unk' && v.k !== 'safe' && v.k !== 'text') return v.t || v.f ? { t: v.t ?? EMPTY, f: v.f ?? EMPTY } : UNSAID;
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
    const lists = [];
    for (const w of ways) {
      if (!possible(w)) continue;
      const more = inner(w.v);
      if (!more.length && !w.facts.length) return EMPTY;
      lists.push(!more.length ? w.facts : w.facts.length ? [...more, ...w.facts] : more);
    }
    return lists.length ? meetAll(lists) : EMPTY;
  }

  // What is known when a text or a list has the length 0.
  whenEmpty(v) {
    if (v.k === 'arr') {
      if (this.isFilled(v) && isRun(v)) return NO_WAY;
      // The elements of a filtered list are not all elements.
      const none = v.all && v.rest && !v.items.length ? this.factsOn(v.rest, NOTHING) : EMPTY;
      // errors.push(...) tells what was wrong; without it every check has passed.
      return v.filled && !v.moved ? [...none, ...this.truth(this.read(v.filled)).f] : none;
    }
    const none = v.taken && !emptied(v) && this.changedAt(v) <= v.taken.at ? this.truth(this.read(v.filled)).f : EMPTY;
    if (v.ways) return [...none, ...this.onWays(v.ways, (w) => emptied(w.v) || !this.isFilled(w.v), (x) => this.whenEmpty(x)), ...this.factsOn(v, NOTHING)];
    const out = [...none, ...this.factsOn(v, NOTHING)];
    if (v.k === 'src' || v.k === 'der' || v.k === 'unk') out.push([this.child(v, '[]'), NOTHING]);
    return out;
  }

  cond(node, scope) {
    return this.truth(this.eval(node, scope, true));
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

  // What is known when data from outside does not have this key: nothing stands under it.
  withoutKey(target, key) {
    if (target.k !== 'src' && target.k !== 'der' && target.k !== 'unk') return EMPTY;
    return this.factsOn(key.k === 'lit' ? this.child(target, String(key.v)) : this.lookupDynamic(target, key), NOTHING);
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
        const before = v.was && checkBefore(v.was.via, check);
        if (before) this.factsOn(v.was.v, before, out);
        // Which of the values it is stays open. Only x of x || 'id' is known as well: it is empty or was checked.
        if (v.left && !check.weak) check = widen(NOTHING, check);
        const next = v.left ?? this.onlyMember(v, check);
        if (!next) break;
        v = next;
        continue;
      }
      const before = v.k === 'der' ? checkBefore(v.via, check) : null;
      if (before) {
        check = before;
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

  // What is known when a value is no list. x.includes("'") of a list compares whole elements, and only that needs it.
  noList(v) {
    while (v.k === 'safe') v = v.base;
    return v.k === 'src' || v.k === 'der' || v.k === 'un' ? [[der(v.same ?? v, 'no list'), NO_LIST]] : EMPTY;
  }

  isNoList(v) {
    switch (v.k) {
      case 'safe': return Boolean(v.check.own) || this.isNoList(v.base);
      case 'un':
        if (v.vs.every((x) => this.isNoList(x))) return true;
        break;
      case 'src':
        // A type that is only declared does not hold for a request. A parameter in a path and a header are texts.
        if (v.written || v.up?.via === 'split' || (v.o !== 'request' && (v.type === 'string' || v.type === 'text'))) return true;
        if (v.up?.up?.o === 'req' && (v.up.step === 'headers' || (v.up.step === 'params' && !this.listParams.has(v.step)))) return true;
        if (v.up?.o === 'req' && REQUEST_TEXT.test(v.step)) return true;
        break;
      case 'der':
        if (v.written || MAKES_TEXT.test(v.via) || ((v.via === 'slice' || v.via === 'at') && this.isNoList(v.base))) return true;
        break;
      default: return true;
    }
    return this.known(this.noList(v)[0][0]).k === 'safe';
  }

  // String(x), x.toString(): the same characters, and no list any more. What is found out about one holds for both.
  written(v) {
    if (v.k === 'safe') return v.passed ? this.known(this.written(v.base)) : safe(this.written(v.base), v.check);
    if ((v.k !== 'src' && v.k !== 'der' && v.k !== 'un') || this.isNoList(v)) return v;
    const own = v.same ?? v;
    const old = own.asText;
    if (old && (v.k !== 'un' || old.writtenFrom === v)) return old;
    const out = { ...v, ...OWN_PARTS, asText: undefined, written: true, same: own, writtenFrom: v };
    if (v.k === 'un') {
      out.vs = v.vs.map((x) => this.written(x));
      out.ways = v.ways?.map((w) => ({ ...w, v: this.written(w.v) }));
    }
    own.asText = out;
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
    if (a.zero || b.zero) return this.library.checks.count(op, a, b);
    if (op === '===' || op === '==' || op === '!==' || op === '!=') {
      const { t, f } = this.equal(a, b, op.length === 2);
      const out = op[0] === '=' ? bool(t, f) : bool(f, t);
      const [x, c] = b.k === 'lit' ? [a, b] : [b, a];
      const same = c.k !== 'lit' ? undefined : x.fixed ? x.v === c.v : isNullish(c) && certain(x) ? false : undefined;
      if (same !== undefined) out.always = same === (op[0] === '=');
      return out;
    }
    if ((a.lengthOf && b.k === 'lit') || (b.lengthOf && a.k === 'lit')) return this.compareLength(op, a, b);
    if (a.lengthOf && b.lengthOf) {
      const [left, right] = [this.allTaken(a, b), this.allTaken(b, a)];
      return op === '<' ? bool(EMPTY, left) : op === '>' ? bool(EMPTY, right) : op === '>=' ? bool(left) : bool(right);
    }
    // < and > convert to a number only when the other side is a number.
    let t = EMPTY;
    let f = EMPTY;
    if ((a.indexIn || a.noneIn) && b.k === 'lit') {
      const { indexIn: found = EMPTY, noneIn: none = EMPTY } = a;
      if ((op === '>' && b.v === -1) || (op === '>=' && b.v === 0)) [t, f] = [found, none];
      if ((op === '<' && b.v === 0) || (op === '<=' && b.v === -1)) [t, f] = [none, found];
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
      return { t: c.v === 'undefined' ? this.factsOn(x.typeOf, NOTHING) : c.v === 'string' ? this.noList(x.typeOf) : EMPTY, f: EMPTY };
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
    } else if ((x.indexIn || x.noneIn) && c.v === -1) {
      t = [...t, ...x.noneIn ?? EMPTY];
      f = [...f, ...x.indexIn ?? EMPTY];
    }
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
    const isThere = (w) => (w.full && !c.v) || (isNullish(c) && (w.there === 'text' || (w.there && !loose && c.v === undefined)));
    return this.onWays(x.ways, (w) => can(w.v) && !(want && isThere(w)), (v) => (v.k === 'bool' && typeof c.v === 'boolean' ? (c.v === want ? v.t : v.f) : this.waysEqual(v, c, loose, want)));
  }

  // A filtered list that is as long as the whole list: every element has passed, when neither was changed since.
  allTaken(part, whole) {
    const own = (v) => (v.k === 'safe' ? own(v.base) : v.same ?? v);
    const { taken } = part.lengthOf;
    if (!taken || own(taken.from) !== own(whole.lengthOf)) return EMPTY;
    return [part.lengthOf, taken.list].some((list) => this.changedAt(list) > taken.at) ? EMPTY : taken.facts;
  }

  // When a list, or one of several lists, was changed last. A set, a map and a list from outside keep their elements in a
  // value of their own; those that code of the package hands out can be anywhere, so that every change counts there.
  changedAt(v) {
    if (v.k === 'un') return Math.max(...v.vs.map((x) => this.changedAt(x)));
    if (v.k === 'obj' || v.k === 'inst') return this.touchLog.at(-1)?.changed ?? 0;
    const inner = v.list ?? v.table;
    return Math.max(v.changed ?? 0, v.moved ?? 0, inner?.changed ?? 0, inner?.moved ?? 0);
  }

  // A list that holds an element whatever happened before. What was pushed in a branch may be missing.
  isFilled(v) {
    return v.k === 'arr' && !v.moved && Boolean(v.split || (v.loose ?? v.items.length));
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

  // test: only whether the value counts as true is asked for.
  eval(node, scope, test = false) {
    this.step();
    if (++this.exprDepth > EXPRESSION_DEPTH) {
      this.exprDepth--;
      return unk('nesting');
    }
    try {
      return this.evalNode(node, scope, test) ?? unk('value');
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
    const all = value.k === 'arr' ? null : this.checkedText(value);
    if (value.k === 'arr' || all) return this.joinParts(all ? arr([], all) : value, ',', node);
    const wraps = (v) => v.k === 'ext' && v.base && (v.role === 'buffer' || v.role === 'lodash');
    if (wraps(value)) return this.toParts(value.role === 'buffer' ? this.library.derive(value, 'decoded') : value.base, node, how);
    if (value.k === 'safe' && isText(value.base) && value.check.keep) return value.base.k === 'text' ? value.base.parts : [String(value.base.v)];
    if (value.k === 'obj' || value.k === 'inst') {
      const own = this.ownMethod(value, '@@toPrimitive') ?? (how === 'concat' ? this.ownMethod(value, 'valueOf') : null) ?? this.ownMethod(value, 'toString');
      return own ? this.toParts(this.call(own, value, [], node), node, how) : ['[object Object]'];
    }
    return partsOf(value, (v) => (v.k === 'lit' ? String(v.v) : v.k === 'num' && !v.of && !v.outside ? '0' : v.k === 'bool' ? 'true' : v.k === 'arr' || wraps(v) ? { alt: [this.toParts(v, node, how)] } : this.hole(v, node, how)));
  }

  // The text of a list. A separator that is not one constant comes as the parts of its text.
  joinParts(list, separator, node) {
    // Long parts are wrapped, so that their size does not multiply with the number of elements.
    const between = typeof separator === 'string' ? [separator] : separator.length > 3 ? [{ alt: [separator] }] : separator;
    const out = [];
    const items = list.items.map((x) => this.known(x));
    items.forEach((item, i) => {
      if (i) out.push(...between);
      out.push(...this.toParts(item, node, 'join'));
    });
    if (list.rest) {
      const again = this.toParts(this.known(list.rest), node, 'join');
      if (items.length) out.push({ alt: [[], [...between, ...again]] });
      else out.push(...again, { alt: [[], [...between, ...again]] });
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

  evalNode(node, scope, test) {
    switch (node.type) {
      case 'StringLiteral': return lit(node.value);
      case 'NumericLiteral': return lit(node.value);
      case 'BooleanLiteral': return lit(node.value);
      case 'BigIntLiteral': return lit(node.value);
      case 'NullLiteral': return NULL;
      case 'RegExpLiteral': return regExp(node.pattern, node.flags, this.frame, node);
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
      case 'LogicalExpression': return this.evalLogical(node, scope, test);
      case 'ConditionalExpression': {
        const test = this.eval(node.test, scope, true);
        const c = this.truth(test);
        const sure = certain(test);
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
        this.merge(left, right, sure);
        if (sure !== undefined && !left.done && !right.done) return sure ? a : b;
        return left.done ? b : right.done ? a : this.oneOf(chosen(ways));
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
      // import.meta.url and its like name this file, as __dirname does.
      case 'MetaProperty': return node.meta.name === 'import' ? obj(new Map([['url', new Cell(lit('file:///app/a.js'))], ['dirname', new Cell(lit('/app'))], ['filename', new Cell(lit('/app/a.js'))]]), unk('meta')) : unk('meta');
      case 'JSXElement':
      case 'JSXFragment':
        this.evalJsx(node, scope);
        return unk('jsx');
      default: return unk(node.type);
    }
  }

  // <Items q={q} load={load} /> calls Items, with values that are not followed from here, and Items can call load.
  evalJsx(node, scope) {
    const named = (n) => (n.type === 'JSXMemberExpression' ? this.getProp(named(n.object), n.property.name) : this.evalName(n, scope));
    const name = node.openingElement?.name;
    if (name?.type === 'JSXMemberExpression' || (name?.type === 'JSXIdentifier' && !/^[a-z]/.test(name.name))) this.release(named(name));
    for (const a of node.openingElement?.attributes ?? []) {
      const value = a.type === 'JSXSpreadAttribute' ? a.argument : a.value?.type === 'JSXExpressionContainer' ? a.value.expression : null;
      if (value && value.type !== 'JSXEmptyExpression') this.release(this.eval(value, scope));
    }
    for (const c of node.children ?? []) {
      if (c.type === 'JSXElement' || c.type === 'JSXFragment') this.evalJsx(c, scope);
      else if ((c.type === 'JSXExpressionContainer' || c.type === 'JSXSpreadChild') && c.expression.type !== 'JSXEmptyExpression') this.release(this.eval(c.expression, scope));
    }
  }

  evalTagged(node, scope) {
    const target = unwrapNode(node.tag);
    let tag;
    if (target.type === 'MemberExpression' || target.type === 'OptionalMemberExpression') {
      const o = this.eval(target.object, scope);
      tag = target.computed ? unk('tag') : this.getProp(o, target.property.name, target);
    } else tag = this.eval(target, scope);
    const values = node.quasi.expressions.map((e) => this.eval(e, scope));
    return this.eachOf(tag, (v) => v.k === 'fn' || v.k === 'ext', (v) => this.library.evalTag(this, v, values, node));
  }

  // Runs one of several functions or classes, and nobody knows which: a stand-in does not hide the real one.
  eachOf(v, fits, run) {
    const list = v.k === 'un' ? v.vs.filter(fits) : [];
    if (list.length < 2) return run(list[0] ?? v);
    return union(this.either(list.slice(0, 6), list.length <= 6 && v.vs.every((x) => x.k === 'lit' || fits(x)), run));
  }

  spreadInto(out, value) {
    if (value.loose !== undefined || value.k === 'un') out.loose = Math.min(out.loose ?? Infinity, out.items.length + (value.loose ?? 0));
    if (value.k === 'arr') {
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
        if (target.k === 'src' || target.k === 'der' || target.k === 'unk') return bool(EMPTY, this.withoutKey(target, a));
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

  evalLogical(node, scope, test) {
    const { operator } = node;
    const part = test && operator !== '??';
    const a = this.eval(node.left, scope, part);
    // What is known when the right side runs, and when the left side decides alone.
    const says = operator === '??' ? this.equal(a, NULL, true) : this.truth(a);
    const [on, alone] = operator === '||' ? [says.f, says.t] : [says.t, says.f];
    let b;
    const side = this.branch(on, () => {
      b = this.known(this.eval(node.right, scope, part));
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
    const ways = chosen([{ v: left, facts: alone, full: operator === '||' }, { v: b, facts: ran }]);
    if (isBoolean(a) && isBoolean(b)) return this.oneOf(ways);
    // That x is empty when x || 'id' gives 'id' needs no note. With x ?? [] it does: then x has no elements.
    const out = (operator === '&&' ? on.length || b.lengthOf : alone.length) || ran.length > on.length || saysMore(b) || b.k === 'arr' || isRun(b) || isRun(left) || isCall(b) ? this.choose(ways) : join(left, b);
    if (test && operator === '||' && !certain(out)) {
      const { t, f } = this.truthOfWays({ ways }); // when it is false, both are
      return bool(t, f);
    }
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

  // delete o.key. A spread of the object does not hand the key on afterwards.
  evalDelete(node, scope) {
    const member = unwrapNode(node.argument);
    if (member.type !== 'MemberExpression' && member.type !== 'OptionalMemberExpression') this.eval(member, scope);
    else {
      const target = this.eval(member.object, scope);
      const key = member.computed ? this.keyText(this.eval(member.property, scope)) : member.property.name;
      for (const o of target.k === 'un' ? target.vs : [target]) {
        if (key === null || (o.k !== 'obj' && o.k !== 'inst')) continue;
        const old = this.current(o, key);
        if (!old) continue;
        this.touch(o, false);
        o.filled = null;
        o.getters?.delete(key);
        this.put(o, key, target.k === 'un' ? union([old, UNDEF]) : UNDEF, true);
      }
    }
    return bool();
  }

  evalUnary(node, scope) {
    if (node.operator === 'delete') return this.evalDelete(node, scope);
    const v = this.eval(node.argument, scope, node.operator === '!');
    switch (node.operator) {
      case '!': {
        const t = this.truth(v);
        const out = bool(t.f, t.t);
        const is = certain(v);
        if (is !== undefined) out.always = !is;
        return out;
      }
      case 'typeof': return { k: 'un', vs: [lit('string'), lit('number'), lit('object'), lit('undefined')], typeOf: v };
      case '+': return this.toNumber(v, 'is converted with +');
      case '-':
        if (v.k === 'lit' && typeof v.v === 'number') return lit(-v.v);
        return this.toNumber(v, 'is converted to a number');
      case '~': return this.toNumber(v, 'is converted to a number');
      case 'void': return UNDEF;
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
          this.setOpen(out, k, p.type === 'ObjectMethod' ? this.closure(p, scope) : this.eval(p.value, scope), false);
          continue;
        }
      }
      if (p.type === 'ObjectMethod') {
        const fn = this.closure(p, scope);
        fn.home = out;
        if (p.kind === 'get') {
          if (!out.setters?.has(key)) this.put(out, key, UNDEF, false);
          out.props.set(key, new Cell({ k: 'getter', fn, self: out }));
          (out.getters ??= new Map()).set(key, fn);
        } else if (p.kind === 'set') {
          if (!out.getters?.has(key)) out.props.delete(key);
          (out.setters ??= new Map()).set(key, fn);
        } else this.put(out, key, fn, false);
      } else if (key === '__proto__' && !p.computed && !p.shorthand) out.proto = this.eval(p.value, scope);
      else this.put(out, key, this.eval(p.value, scope), false);
    }
    // A getter runs at each read. Its value now is for code that takes all values at once.
    if (out.getters) for (const [key, fn] of out.getters) out.props.set(key, new Cell(this.call(fn, out, [], node)));
    return out;
  }

  // What { ...value } hands over: the keys that are known by name, and what stands for the others. null: nothing.
  ownOf(value, depth = 0) {
    switch (value.k) {
      case 'obj': return value.getters ? { props: new Map([...value.props.keys()].map((key) => [key, new Cell(this.getProp(value, key))])), rest: value.rest, from: value } : { props: value.props, rest: value.rest, from: value };
      case 'inst': return { props: value.props, rest: value.rest ?? (value.generic ? (value.open ??= src('param', 'this')) : value.extParent ? (value.open ??= unk('spread')) : null), from: value };
      case 'cls': return { props: value.statics, rest: value.rest ?? null, from: value };
      case 'fn': return { props: value.props ? new Map([...value.props].filter(([key]) => key !== 'prototype')) : NO_PROPS, rest: value.rest ?? null, from: value };
      case 'safe': return this.ownOf(value.base, depth);
      case 'arr': return { props: new Map(value.items.map((v, i) => [String(i), new Cell(v)])), rest: null };
      case 'ns': {
        const { m } = value;
        if (!m.exports.size && m.cjs && depth < 3) return this.ownOf(this.read(m.cjs), depth + 1);
        return { props: m.exports, rest: m.stars.length ? unk('spread') : null };
      }
      case 'src':
      case 'der':
      case 'unk': {
        if (value.type && value.k !== 'unk') return null;
        if (!value.own) return { props: NO_PROPS, rest: value };
        // What the code wrote there is copied as it is now.
        const any = this.anyOf(value);
        return { props: new Map([...value.own].filter(([key]) => !isAny(key)).map(([key, cell]) => [key, new Cell(this.read(cell))])), rest: any ? union([value, any]) : value };
      }
      case 'ext': return { props: NO_PROPS, rest: value.role === 'env' ? value : (value.open ??= unk('spread')) };
      default: return null;
    }
  }

  // { ...value } and Object.assign(target, value). A source whose keys are not known can replace every key that is
  // there already; what is written after it stays as it is. Of several possible sources each may be the one.
  // how: 'assign'; 'merge' (lodash: a missing value changes nothing, objects are joined); 'defaults' (what is there
  // already wins). live: see put().
  copyInto(target, value, { live = false, how = 'assign', node = null } = {}) {
    const sources = (value.k === 'un' ? value.vs : [value]).map((v) => this.ownOf(v));
    const open = sources.some((s) => s?.rest);
    const lists = (value.k === 'un' ? value.vs : [value]).filter((v) => v.k === 'arr' && v.rest);
    const keys = new Set();
    for (const s of sources) if (s) for (const key of s.props.keys()) keys.add(key);
    if (!keys.size && !open && !lists.length) return;
    this.spend((keys.size * sources.length) >> 2);
    if (live) {
      this.touch(target, open);
      this.fill(target, false);
    }
    const setters = live && (target.setters || target.cls || target.proto) ? this.settersOf(target) : NO_PROPS;
    const props = target.props;
    if (open) {
      this.spend(props.size);
      for (const key of props.keys()) keys.add(key);
    }
    for (const key of keys) {
      const old = this.current(target, key);
      const setter = setters.get(key);
      const next = union(sources.map((s) => {
        const cell = s?.props.get(key);
        if (cell) {
          const v = this.read(cell);
          if (!old || setter) return v;
          if (how === 'defaults') return isUnsure(old) ? union([old, v]) : old;
          return isMissing(v) || (how === 'merge' && (isUnsure(v) || (isContainer(v) && isContainer(old)))) ? union([old, v]) : v;
        }
        if (!s?.rest || (old && (isCode(old) || (how === 'defaults' && !isUnsure(old))))) return old ?? UNDEF;
        return old ? union([old, this.partOf(s.rest, key)]) : this.partOf(s.rest, key);
      }));
      if (setter) this.call(setter, target, [next], node ?? setter.node);
      else if (next !== old) this.put(target, key, next, live);
    }
    for (const s of sources) if (s?.rest) {
      // Object.assign(this, req.query) runs the setters of the class when the sender uses their names.
      for (const [key, setter] of setters) if (!keys.has(key)) this.maybe(() => this.call(setter, target, [this.partOf(s.rest, key)], node ?? setter.node));
      if (target.openKey || s.from?.openKey) {
        const mine = this.openKeys(target);
        const more = this.openKeys(s.from ?? s);
        target.openKey = mine ? join(mine, more) : more;
      }
      target.rest = target.rest ? join(target.rest, s.rest) : s.rest;
    }
    // The elements of a list whose place is not known stand under some number.
    for (const { rest } of lists) this.setOpen(target, NUM, this.known(rest), live);
  }

  // Object.assign(target, ...sources) and its relatives. fresh: nothing else holds the target yet.
  assign(target, sources, node, { how = 'assign', fresh = false } = {}) {
    if (target.k === 'obj' || target.k === 'inst') {
      for (const v of sources) this.copyInto(target, v, { live: !fresh || Boolean(target.setters), how, node });
      return target;
    }
    if (target.k === 'un') return union(target.vs.filter((v) => v.k !== 'lit').map((v) => this.assign(v, sources, node, { how })));
    while (target.k === 'safe') target = target.base;
    const outside = target.k === 'src' || target.k === 'der' || target.k === 'unk';
    if (outside) for (const v of sources) this.copyOnto(target, v, how);
    else for (const v of sources) for (const one of v.k === 'un' ? v.vs : [v]) {
      const own = this.ownOf(one);
      if (own) for (const [key, cell] of own.props) this.setProp(target, key, this.read(cell), node);
      if (own?.rest && (target.k === 'cls' || target.k === 'fn' || target.k === 'arr')) this.setProp(target, null, this.partOf(own.rest, '[]'), node);
    }
    if (target.k === 'cls' || target.k === 'fn' || target.k === 'ext') return target;
    // Something from outside, with more keys: the result is written down as an object of its own.
    const out = obj();
    for (const v of [target, ...sources]) this.copyInto(out, v, { how });
    return out;
  }

  // copyInto() for a target from outside, whose own fields are not known.
  copyOnto(target, value, how) {
    const sources = (value.k === 'un' ? value.vs : [value]).map((v) => this.ownOf(v));
    const keys = new Set(sources.flatMap((s) => (s ? [...s.props.keys()] : EMPTY)));
    this.spend((keys.size * sources.length) >> 2);
    const before = new Map([...keys].map((key) => [key, this.fieldOf(target, key)]));
    // A field that was found in a fixed list is there, so that a default does not replace it.
    const isThere = (v) => v.k === 'safe' && Boolean(v.check.fixed) && !v.check.values?.includes(undefined);
    const open = sources.filter((s) => s?.rest);
    const known = how === 'defaults' && open.length ? [...new Set([...target.kids?.keys() ?? [], ...target.own?.keys() ?? []])] : EMPTY;
    const kept = known.filter((key) => /^\w/.test(key)).map((key) => [key, this.fieldOf(target, key)]).filter(([, v]) => isThere(v));
    for (const s of open) this.putAny(target, null, s.rest, s.rest);
    for (const [key, v] of kept) this.putOwn(target, key, v);
    for (const [key, old] of before) {
      if (how === 'defaults' && isThere(old)) continue;
      this.putOwn(target, key, union(sources.map((s) => {
        const cell = s?.props.get(key);
        if (!cell) return s?.rest ? union([old, this.partOf(s.rest, key)]) : old;
        const v = this.read(cell);
        return how === 'defaults' || isMissing(v) || (how === 'merge' && (isUnsure(v) || isContainer(v))) ? union([old, v]) : v;
      })));
    }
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
    let parent = node.superClass ? this.eval(node.superClass, scope) : null;
    // Of several classes the one of a package counts: it can run SQL, and a stand-in for it does not.
    if (parent?.k === 'un') parent = parent.vs.find((v) => v.k === 'ext') ?? parent.vs.find((v) => v.k === 'cls' || v.k === 'fn') ?? parent;
    const cls = { k: 'cls', node, name: node.id?.name ?? null, file: this.frame.file, module: this.frame.module, scope: inner, parent, methods: new Map(), getters: new Map(), setters: new Map(), statics: new Map(), fields: [], ctor: null, ders: null };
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
          if (m.kind === 'set') (cls.staticSetters ??= new Map()).set(key, fn);
          else cls.statics.set(key, new Cell(m.kind === 'get' ? this.call(fn, cls, [], m) : fn));
          if (m.kind === 'get') (cls.staticGetters ??= new Map()).set(key, fn);
        } else if (m.kind === 'get') cls.getters.set(key, fn);
        else if (m.kind === 'set') cls.setters.set(key, fn);
        else cls.methods.set(key, fn);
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
      else if (cls.k === 'fn') this.call(cls, inst, args, node);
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
        // A field without a value does not hide what the constructor of the parent put there.
        if (!f.node.value && inst.props.has(f.key)) continue;
        const typed = f.node.typeAnnotation && !f.node.value ? this.typedValue(f.node.typeAnnotation.typeAnnotation, f.key, cls.scope, 'field') : null;
        const value = f.node.value ? this.eval(f.node.value, cls.scope) : typed ?? UNDEF;
        inst.props.set(f.key, new Cell(!f.node.value && inst.rest ? union([this.partOf(inst.rest, f.key), value]) : value));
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
    const own = inst.getters?.get(key);
    if (own) return this.call(own, inst, [], own.node);
    const cell = inst.props.get(key);
    if (cell) return this.read(cell);
    const open = inst.rest ? this.partOf(inst.rest, key) : null;
    let c = inst.cls;
    for (; c && c.k === 'cls'; c = c.parent) {
      // Methods can be added to the prototype after the class.
      const added = c.proto?.props.get(key);
      const m = added ? this.read(added) : c.methods.get(key);
      if (m) return m.k === 'fn' ? { ...m, self: inst } : open ? union([open, m]) : m;
      const g = c.getters.get(key);
      if (g) return this.call(g, inst, [], c.node);
    }
    if (c && c.k === 'fn') {
      const up = this.inherited({ k: 'obj', props: inst.props, rest: null, proto: this.prototypeOf(c) }, key, c.node);
      if (up.k === 'fn') return { ...up, self: inst };
      if (up.k !== 'lit' || up.v !== undefined) return open ? union([open, up]) : up;
    }
    if (open) return open;
    if (key === 'constructor' && !inst.generic) return inst.cls;
    if (inst.extParent) return this.library.member(this, inst.extParent, key);
    if (inst.generic) {
      const value = src('param', 'this.' + key);
      inst.props.set(key, new Cell(value));
      return value;
    }
    return this.missing(inst, key);
  }

  // An object of a class whose constructor arguments are not known (dependency injection, exported classes).
  genericInstance(cls) {
    let inst = this.genericInstances.get(cls);
    if (inst) return inst;
    inst = { k: 'inst', cls, props: new Map(), born: nextSerial(), extParent: null, generic: true };
    this.genericInstances.set(cls, inst);
    const ctor = ctorOf(cls);
    const args = ctor ? ctor.node.params.map((p, i) => this.genericParam(ctor, p, i)) : [];
    const info = this.fnInfo.get(ctor?.node);
    if (info) info.evaluated = true;
    this.initInstance(inst, cls, args, cls.node);
    return inst;
  }

  evalNew(node, scope) {
    const callee = this.eval(node.callee, scope);
    const args = this.evalArgs(node.arguments, scope);
    return this.eachOf(callee, (v) => v.k === 'cls' || v.k === 'fn' || v.k === 'ext', (v) => {
      if (v.k === 'cls') return this.construct(v, args, node);
      if (v.k === 'fn') return this.constructWith(v, args, node);
      return v.k === 'ext' ? this.library.construct(this, v, args, node) : this.library.constructUnknown(this, v, args, node);
    });
  }

  // new Items(db) where Items is a function: its methods are on Items.prototype.
  constructWith(fn, args, node) {
    const inst = obj();
    const proto = this.prototypeOf(fn);
    if (proto.k !== 'lit') inst.proto = proto;
    const out = this.call(fn, inst, args, node);
    return out.k === 'obj' || out.k === 'inst' || out.k === 'fn' || out.k === 'arr' ? out : inst;
  }

  evalArgs(list, scope) {
    const out = [];
    out.open = list.length > 0; // whether there may be no argument at all
    for (const a of list) {
      const v = a.type === 'SpreadElement' ? this.eval(a.argument, scope) : null;
      if (!v || this.isFilled(v)) out.open = false;
      if (v) {
        if (v.k === 'arr') {
          const late = v.loose < v.items.length ? this.itemOf(v, v.loose) : null;
          out.push(...(late ? v.items.map((x, i) => (i < v.loose ? x : late)) : v.items));
          if (v.rest) out.push(v.rest);
        } else out.push(this.elementOf(v));
      } else if (a.type === 'ArgumentPlaceholder') out.push(unk('placeholder'));
      else out.push(this.eval(a, scope));
    }
    return out;
  }

  importCall(v) {
    if (v.k !== 'lit' || typeof v.v !== 'string') return unk('import');
    return this.read(new Cell(this.importOf(v.v, '*')));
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
        const calls = (v) => v.k === 'fn' || v.k === 'ext';
        const list = fn.vs.filter(calls);
        if (!list.length) break;
        const complete = list.length <= 6 && fn.vs.every((v) => v.k === 'lit' || list.includes(v));
        const skips = node.optional && fn.vs.some(isNullish); // check?.(req) calls nothing then
        const run = (v) => this.callValue(v, self, args, node, name);
        if (!fn.ways?.some((w) => w.facts.some(([v]) => v.chooses))) return union(this.either(list.slice(0, 6), complete && !skips, run));
        // What the condition that has chosen it says is known while a function runs, and behind it.
        const ways = fn.ways.filter(({ v }) => (v.k === 'un' ? v.vs.some(calls) : calls(v) || (skips && isNullish(v))));
        const all = complete && ways.length <= 6;
        const kept = all ? [] : [{ v: UNDEF, facts: EMPTY }];
        this.either(ways.slice(0, 6), all, (w) => {
          const v = isNullish(w.v) ? UNDEF : run(w.v);
          if (v.k !== 'never') kept.push({ v, facts: w.facts });
          return v;
        }, meetAll);
        return kept.length ? this.oneOf(chosen(kept)) : NEVER;
      }
      case 'ext': return this.library.call(this, fn, args, node, name);
      case 'cls': return this.library.unknownCall(this, name, args, node);
      default:
    }
    return this.library.callUnknown(this, fn, args, node, name);
  }

  // The text that a method makes from one of several values. The same call gives the same choice again, so that a check
  // of it is known for the next one, and a check of the choice before the call can follow from it.
  converted(target, key, args, out) {
    const given = args.map((v) => (v.k !== 'lit' ? null : isPlain(v) ? `${typeof v.v}:${v.v}` : `/${v.v.re}/${v.v.flags}`));
    if (out.k !== 'un' || given.includes(null)) return out;
    const via = viaOf(key);
    if (via) out.was ??= { v: target, via };
    return this.remade(target.same ?? target, `${key}(${given.join('\u0001')})`, out.vs, () => out);
  }

  // The same method of each of several values.
  invokeEach(target, key, args, node, callee) {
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
      return kept.some((w) => w.facts.length) ? this.choose(kept) : this.remade(target, `${node.start}.${key}()`, kept.map((w) => w.v), () => this.choose(kept));
    }
    return union(this.either(strongest(list, 8), list.length <= 8, (v) => this.invoke(v, key, args, node, callee)));
  }

  // target.key(...args)
  invoke(target, key, args, node, callee) {
    if (target.pending && (key === 'then' || key === 'catch' || key === 'finally')) return this.later(target, key, args, node);
    if (ONLY_TEXT.test(key) && !node.optional) {
      this.addFacts(this.noList(target));
      target = this.known(target);
    }
    switch (target.k) {
      case 'un': {
        const all = OF_LIST.has(key) ? this.checkedElements(target) : null;
        if (all) return this.invoke(arr([], all), key, args, node, callee);
        const [sinks, touches] = [this.sinkLog.length, this.touchLog.length];
        const out = this.invokeEach(target, key, args, node, callee);
        // A function that runs SQL or fills a list does not run once more.
        const quiet = this.sinkLog.length === sinks && this.touchLog.length === touches;
        if (TESTS_EACH.has(key) || (key === 'forEach' && quiet)) return this.library.testEach(this, target, key, args, node, out);
        if (key === 'includes') return this.library.testText(this, target, args[0], out);
        return CONVERSION.test(key) ? this.converted(target, key, args, out) : out;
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
        const own = target.props.has(key);
        const fn = own ? this.getProp(target, key, node) : target.proto ? this.inherited(target, key, node) : UNDEF;
        const unread = () => this.library.objectMethod(this, target, key, args, node, callee);
        if (fn.k === 'fn') return own ? this.call(fn, fn.self ?? target, args, node) : this.callAdded(fn, target, args, node, unread);
        if (own ? fn.k !== 'lit' : fn.k === 'un' && fn.vs.some((v) => v.k === 'fn')) return this.callValue(fn, target, args, node, labelOf(callee));
        return unread();
      }
      case 'inst': {
        const fn = this.instanceProp(target, key);
        if (fn.k === 'fn') return this.call(fn, target.props.has(key) ? fn.self ?? target : target, args, node);
        if (target.extParent) return this.library.method(this, target.extParent, key, args, node, callee);
        if (fn.k !== 'lit' && (!target.rest || target.props.has(key))) return this.callValue(fn, target, args, node, labelOf(callee));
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
      default: {
        // Item.search = function ... on a model of a library. What a library runs as SQL stays with it: a wrapper
        // around pool.query() must not hide the call.
        const own = target.k === 'ext' && !SQL_CALL.test(key) ? target.own?.get(key) : null;
        const fn = own ? this.read(own) : UNDEF;
        const unread = () => this.library.method(this, target, key, args, node, callee);
        if (fn.k === 'fn') return this.callAdded(fn, target, args, node, unread);
        return own ? this.callValue(fn, target, args, node, labelOf(callee)) : unread();
      }
    }
  }

  // A method that was put on a prototype or on the model of a library. Old packages have hundreds of them that call
  // each other, so that these calls share a number of steps. What is not read here is read for itself later, like a
  // function that nothing calls: its parameters are unknown then.
  callAdded(fn, self, args, node, unread) {
    let read = false;
    const before = this.steps;
    if (this.addedSteps <= ADDED_STEPS) {
      this.addedDepth++;
      try {
        const out = this.call(fn, fn.self ?? self, args, node);
        read = true;
        return out;
      } finally {
        if (!--this.addedDepth) this.addedSteps += this.steps - before;
        if (!read) this.readLater(fn);
      }
    }
    this.skipped++;
    this.readLater(fn);
    return unread();
  }

  readLater(fn) {
    const info = this.fnInfo.get(fn.node);
    if (!info) return;
    info.handedOut = true; // not every call was read
    if (!info.generic) info.evaluated = false;
  }

  // Runs a function of the package with these arguments and returns what it returns.
  call(fn, self, args, node, { home = null, generic = false, ends = null } = {}) {
    const info = this.fnInfo.get(fn.node);
    if (info && !generic) info.called = true;
    if (fn.bound?.length) args = [...fn.bound, ...args];
    if (!fn.node.body) return unk('declaration');
    // A function that composes SQL text, and what is written inside it, is followed a little deeper.
    if (this.depth >= CALL_DEPTH + (info && (info.near === 0 || info.parent.near === 0) ? SQL_DEPTH : 0)) {
      if (info) this.unfinished(info);
      this.leaveOut(fn, self, args);
      return unk('call depth');
    }
    let active = 0;
    for (let f = this.frame; f; f = f.up) if (f.fn && f.fn.node === fn.node) active++;
    if (active >= 2) return unk('recursion');
    this.step();
    if (info) {
      const caller = this.frame?.info ?? this.root?.info;
      if (caller && info.caller !== caller) {
        info.caller = caller;
        (info.callers ??= new Set()).add(caller);
      }
      if (info.root !== this.root) {
        info.root = this.root;
        info.used = 0;
        info.runs = 0;
      } else if (info.used > FUNCTION_STEPS && info.runs > 1) {
        this.unfinished(info);
        return this.notRun(fn, self, args, node);
      }
      // Its result says nothing about a constructor, a function that fills an object, or send() in front of a query.
      if (info.near === Infinity && this.far >= FAR_DEPTH && info.cost > (info.acts ? FAR_COST : MEMO_COST)) return this.notRun(fn, self, args, node);
    }
    const known = info && info.cost > MEMO_COST && !fn.node.generator && !ends ? this.describeCall(fn, self, args, Math.min(MEMO_SIZE, info.cost), node) : null;
    if (known) {
      const earlier = (known.shared && this.world === this.baseWorld ? info.memo : null)?.get(known.key) ?? this.rootMemo.get(fn.node)?.get(known.key);
      if (earlier && this.canReuse(earlier, known)) {
        const before = this.facts;
        const value = this.reuse(earlier, self, args);
        if (!fn.node.async) return value;
        const after = this.factsSince(this.facts, before);
        this.facts = before;
        return this.promised(value, after);
      }
    }
    if (info) {
      info.evaluated = true;
      info.runs++;
    }
    const began = nextSerial();
    const stepsBefore = this.steps;
    const sinksBefore = this.sinkLog.length;
    const touchesBefore = this.touchLog.length;
    const oldestBefore = [this.oldest, this.oldestTouched, this.oldestFact];
    this.oldest = this.oldestTouched = this.oldestFact = Infinity;
    const worldBefore = this.world;
    const writesBefore = this.writeLog.length;
    const isArrow = fn.node.type === 'ArrowFunctionExpression';
    const frame = {
      fn, info, file: fn.file, module: fn.module, up: this.frame, callNode: node, callFile: this.frame?.file,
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
      const open = ends ? frame.returns.filter((r) => !ends(r)) : EMPTY;
      if (open.length) frame.returns = open;
      result = this.returned(frame, startFacts);
    } catch (error) {
      if (!isLimit(error)) {
        this.threwIn(error, fn.file);
        // What it would have done with its arguments is not known.
        if (info) this.unfinished(info);
      }
      throw error;
    } finally {
      this.frame = savedFrame;
      this.open = savedOpen;
      this.depth--;
      this.far = farBefore;
      this.exprDepth = savedExpr;
      this.facts = startFacts;
      const { oldest, oldestTouched, oldestFact } = this;
      this.oldest = Math.min(oldest, oldestBefore[0]);
      this.oldestTouched = Math.min(oldestTouched, oldestBefore[1]);
      this.oldestFact = Math.min(oldestFact, oldestBefore[2]);
      const changed = oldestTouched < began ? this.touchLog.slice(touchesBefore).filter((v) => v.born < began) : EMPTY;
      if (info) {
        info.cost = Math.max(info.cost, this.steps - stepsBefore);
        if (!active) info.used += this.steps - stepsBefore;
        if (this.sinkLog.length > sinksBefore) for (const s of this.sinkLog.slice(sinksBefore, sinksBefore + 40)) {
          const i = s.value.k === 'text' ? args.indexOf(s.value) : -1;
          if (i >= 0) (info.hands ??= new Map()).set(`${s.file}:${s.node.start}`, { i, sink: s });
        }
        info.sql ||= this.sinkLog.length > sinksBefore; // also through a name like send()
        info.acts ||= info.sql || oldest < began || changed.length > 0;
        if (changed.length) {
          // What it changes, for a call that a limit leaves out: which of its arguments, and objects like this.list.
          info.changed = new Set(changed.slice(-20));
          info.fills ??= new Set();
          [self, ...args].forEach((v, i) => {
            if (!info.changed.has(v) && !(v?.k === 'un' && v.vs.some((x) => info.changed.has(x)))) return;
            info.fills.add(i);
            this.gave(info, v);
          });
        }
        for (const v of args) if (v?.own && [...v.own.values()].some((c) => (c.wrote ?? c.born) >= began)) this.gave(info, v);
      }
      if (known && result) {
        const pure = oldest >= began && !changed.length;
        const sinks = this.sinkLog.slice(sinksBefore);
        if (sinks.length <= 40) {
          // leans: a check from before the call decided something in it.
          const leans = oldestFact < began;
          const wrote = pure ? EMPTY : [...new Set(this.writeLog.slice(writesBefore))].filter((c) => c.born < began).map((c) => [c, c.v]);
          const entry = { self, args, born: began, value: frame.returns.length ? result.value : NEVER, after: result.after, pure, changed, ids: known.ids, sinks, root: this.root, facts: known.shared && !leans ? null : startFacts, at: nextSerial(), leans, oldestFact, wrote, world: worldBefore };
          const store = pure && known.shared && !leans && worldBefore === this.baseWorld ? (info.memo ??= new Map()) : this.memoOfRoot(fn.node);
          if (store.size < 60) store.set(known.key, entry);
        }
      }
    }
    // What a generator checks happens when somebody asks for its values.
    if (frame.yields) {
      const list = arr([], union(frame.yields.length ? frame.yields : [UNDEF]));
      if (info) this.gave(info, list);
      return list;
    }
    const value = frame.returns.length ? result.value : NEVER;
    const { k } = value;
    if (info) this.gave(info, value);
    if (k === 'text' || k === 'arr' || k === 'obj' || k === 'un') this.returnedText(value);
    if (fn.node.async) return this.promised(value, result.after);
    if (result.after.length) this.addFacts(result.after);
    return value;
  }

  // What a function returned, or put into an object that it got. Code that is not read can get the same from it, see
  // callsFromUnseen().
  gave(info, v) {
    if (info.gives?.size >= MAX_GIVEN) return;
    const { k, own } = v.pending?.value ?? v;
    if (HOLDS.has(k) || own) (info.gives ??= new Set()).add(v);
  }

  // A function that is too far from SQL or too expensive: its result is something made from its arguments.
  notRun(fn, self, args, node) {
    this.skipped++;
    // A text that it hands to the database as it is gets there all the same.
    for (const { i, sink } of this.fnInfo.get(fn.node)?.hands?.values() ?? []) if (args[i]) this.report({ ...sink, value: args[i], params: null, frame: this.frame });
    this.leaveOut(fn, self, args);
    return this.library.unknownCall(this, fn.node.id?.name ?? this.fnInfo.get(fn.node)?.name ?? 'function', args.filter((v) => v.k !== 'fn'), node, true);
  }

  // A limit leaves out this call. What the function gets here is not known to the places in it, and when it is a value
  // of a request, the function is read for itself later, and the objects that it was seen to change can hold anything.
  leaveOut(fn, self, args) {
    const info = this.fnInfo.get(fn.node);
    const origins = [self, ...args].map((v) => originOf(v, RANKING));
    if (!info || origins.every((o) => o === 'none')) return;
    info.handedOut = true;
    if (!origins.includes('request')) return;
    if (info.sql || info.near !== Infinity) this.readLater(fn);
    const open = new Set(info.changed);
    [self, ...args].forEach((v, i) => {
      if (info.fills?.has(i)) for (const x of v?.k === 'un' ? v.vs : [v]) open.add(x);
    });
    for (const v of open) {
      if (v?.k === 'arr') this.pushTo(v, unk('call limit'), fn.node);
      else if (v?.k === 'obj' || v?.k === 'inst') this.setProp(v, null, unk('call limit'));
    }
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
  describeCall(fn, self, args, size, node) {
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
      if (v.names) out.push('N' + v.names.map((n) => n.id).join('|'));
      switch (v.k) {
        case 'lit':
          // A pattern with the g flag remembers a place, unless it was made for this one call, see testFrom().
          out.push(v.v !== null && typeof v.v === 'object' ? `/${v.v.re}/${v.v.flags}${v.v.at && !node?.arguments?.includes(v.v.node) ? id(v.v.at) : ''}` : `${typeof v.v}:${String(v.v)}`);
          return;
        case 'num':
          out.push(v.lengthOf ? 'n' + id(v.lengthOf) : v.noneIn ? 'n' + id(v) : 'n');
          if (v.of || v.outside) add(v.of ?? v.outside, depth + 1);
          return;
        case 'bool': out.push(v.t.length || v.f.length ? 'b' + id(v) : 'b', String(v.always ?? '')); return;
        case 'unk':
          out.push(`u${v.why ?? ''}${v.near ? which(v.near) : ''}`);
          if (v.owned) owned(v, depth);
          return;
        case 'src':
          out.push(`s${v.o}:${v.name}:${v.type ?? ''}:${v.through ?? ''}:${v.verb ?? ''}${v.written ? ':w' : ''}${v.near ? which(v.near) : ''}`);
          if (v.owned) owned(v, depth);
          return;
        case 'der':
          out.push(`d${v.via}:${v.mask ?? ''}:${v.doubled}${v.written ? ':w' : ''}(`);
          add(v.base, depth + 1);
          if (v.owned) owned(v, depth);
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
          if (v.taken) out.push((emptied(v) ? '&-' : '&') + id(v));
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
          if (v.taken || (v.filled && saysMore(v.filled.v))) out.push((emptied(v) ? '&-' : '&') + id(v));
          if (depth > 5) {
            if (!v.sid || !out[out.length - 1].startsWith('#')) out.push(id(v));
            return;
          }
          if (v.k === 'arr') {
            out.push(`[${v.items.length}:${v.loose ?? ''}`);
            if (v.template) out.push('T' + id(v.template.node));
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
          if (v.openKey) {
            out.push('[]');
            add(v.openKey, depth + 1);
          }
          if (v.proto) out.push('^' + id(v.proto) + (v.proto.k === 'obj' || v.proto.k === 'inst' ? '@' + this.versionOf(v.proto) : ''));
          if (v.getters || v.setters) out.push('=' + id(v));
          return;
        }
        case 'fn':
          v.scope.sid ??= nextSerial();
          out.push(`f${v.file}:${v.node.start}:${v.scope.sid}`);
          if (v.self && v.self.k === 'inst') out.push(id(v.self));
          return;
        case 'ext':
          out.push(`e${v.role}:${v.name ?? ''}:${v.key ?? ''}`);
          if (v.own) out.push(id(v));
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
    // What the package itself wrote on a request or a response.
    const owned = (v, depth) => {
      if (depth > 12) throw TOO_LONG;
      for (const [k, c] of v.own ?? []) {
        out.push('=' + k);
        add(this.known(c.v), depth + 1);
      }
      for (const [k, x] of v.kids ?? []) if (x.owned) {
        out.push('.' + k);
        owned(x, depth + 1);
      }
      for (const [k, x] of v.ders ?? []) if (x.owned) {
        out.push('>' + k);
        owned(x, depth + 1);
      }
    };
    const parts = (list, depth) => {
      // Versions of a text share their parts: written out one by one they can be endless without one value.
      if (--left < 0) throw TOO_LONG;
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
    if (entry.world !== this.world) return false; // a variable of the program was written in between
    if (!call.shared || entry.leans) {
      if (entry.root !== this.root) return false;
      // The outer variables have to be as they were, and what was known then has to be known now.
      for (let s = call.scope; s && s.fn.parent; s = s.parent) for (const c of s.vars.values()) if (c.wrote > entry.at) return false;
      for (const c of this.ownCells) if (c.wrote > entry.at) return false;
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
      if (a.kids) for (const [k, x] of a.kids) pair(x, this.child(b, k, x.as), depth + 1);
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
    if (entry.oldestFact < this.oldestFact) this.oldestFact = entry.oldestFact;
    for (const [cell, v] of entry.wrote) this.write(cell, moved(v));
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
        for (const more of ['openKey', 'proto', 'getters', 'setters']) if (value[more]) out[more] = value[more];
        return out;
      }
      case 'arr': {
        const out = arr(value.items.slice(), value.rest, value.loose);
        out.from = value.from;
        out.props = value.props;
        return out;
      }
      default: return value;
    }
  }

  // A database call or an SQL tag in which nothing can enter the text.
  understood(node) {
    this.onUnderstood(this.frame.file, node);
  }

  // The text of an SQL tag with a sign for each value that it binds.
  bound(value, holes, node, labels) {
    this.onBound({ value, holes, node, labels, file: this.frame.file, root: this.root });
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
    return { value: this.oneOf(chosen(ways)), after: meetAll(ways.map((w) => w.facts)) };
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
      case 'TSBigIntKeyword': return src(origin === 'field' ? 'param' : origin, name, 'number');
      case 'TSBooleanKeyword': return src(origin === 'field' ? 'param' : origin, name, 'boolean');
      case 'TSStringKeyword': return src(origin === 'field' ? 'param' : origin, name, 'string');
      case 'TSLiteralType': return src('param', name, 'list');
      case 'TSUnionType': {
        const parts = type.types.filter((t) => t.type !== 'TSUndefinedKeyword' && t.type !== 'TSNullKeyword');
        const kinds = parts.map((t) => ({ TSLiteralType: 'list', TSNumberKeyword: 'number', TSBooleanKeyword: 'boolean' })[t.type]);
        if (parts.length && kinds.every(Boolean)) return src('param', name, kinds.find((k) => k !== 'list') ?? 'list');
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
        if (typeName === 'Date') return src('param', name, 'date');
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
    const entered = this.library.entries.param(this, fn, param, index);
    if (entered) return entered;
    let p = param;
    if (p.type === 'TSParameterProperty') p = p.parameter;
    if (p.type === 'AssignmentPattern') p = p.left;
    if (p.type === 'RestElement') return arr([], src('param', labelOf(p.argument)));
    const name = p.type === 'Identifier' ? p.name : `argument ${index + 1}`;
    // sql: (CUBE) => ... in the data model of a Cube server
    if (name === 'CUBE' && this.library.global(name)) return this.library.global(name);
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
      const hook = index === 0 && keys.includes('event') && keys.includes('resolve'); // handle() of SvelteKit
      const framework = index === 0 && fn.node.params.length < 3 && (keys.includes('searchParams') || (keys.includes('input') && keys.includes('ctx')) || (keys.includes('params') && ['request', 'req', 'query', 'cookies', 'locals', 'url'].some((k) => keys.includes(k))));
      if (!framework && !hook && !keys.includes('req') && !keys.includes('request')) return whole;
      const out = obj(new Map(), whole);
      for (const key of keys) {
        if (key === 'req' || key === 'request' || (hook && key === 'event')) out.props.set(key, new Cell(src('req', key)));
        else if (framework && ['params', 'searchParams', 'query', 'input', 'url', 'cookies'].includes(key)) out.props.set(key, new Cell(src('request', key)));
        else if (framework && ['ctx', 'context', 'locals', 'session'].includes(key)) out.props.set(key, new Cell(src('session', key)));
      }
      return out;
    }
    return src('param', name);
  }

  // ----- roots -------------------------------------------------------------------------------------------

  addRoot(fn, args, kind) {
    this.roots.push({ fn, args, kind });
  }

  runEntry(root) {
    this.ran.add(root);
    if (root.layer) return this.library.entries.run(this, root);
    if (root.generic) return this.runGeneric(root.info);
    if (root.args) return this.runRoot(root.fn, root.args, { kind: root.kind, way: root.way });
    return this.runGeneric(root.info, { fn: root.fn, generic: false, kind: root.kind });
  }

  // Code outside the package calls this function. One that is handed out while the program starts, such as
  // the function of a timer, runs again later: it reads what requests wrote in between. known: these are the
  // arguments that it gets, not a guess from its parameters.
  runHanded(fn, args, node, known = false) {
    if (this.root?.fn || this.rootBorn) return this.call(fn, fn.self ?? unk('this'), args, node);
    const info = this.fnInfo.get(fn.node);
    if (info) this.ran.add({ fn, args: known ? args : null, kind: 'callback', info });
    const { world } = this;
    this.rootBorn = nextSerial();
    try {
      return this.call(fn, fn.self ?? unk('this'), args, node);
    } finally {
      this.rootBorn = 0;
      this.world = world;
    }
  }

  // All files are loaded: what functions returned while the variables of the program were still being filled
  // is not used any more.
  forget() {
    for (const info of this.fnInfo.values()) info.memo = null;
    this.baseWorld = this.world = nextSerial();
  }

  // Requests share the variables of the program. When one of them left something there that is more open than
  // what stood there before, the functions that read it run once more. From here on such a variable holds any
  // of the values that were seen in it. Returns the roots, those next to SQL first.
  again() {
    const readers = new Set();
    for (const [cell, value] of this.left) {
      const before = cell.v ?? UNDEF;
      if (this.openness(value) > this.openness(before)) for (const info of cell.readers ?? []) readers.add(info);
      cell.v = join(before, value);
      cell.wrote = nextSerial();
    }
    for (const cell of this.watched) if (this.grewOpen(cell.v)) for (const info of cell.readers) readers.add(info);
    // A set can be extended while it is read: the callers of the callers follow.
    for (const info of readers) for (const caller of info.callers ?? []) readers.add(caller);
    this.forget();
    // One that no call leads from to SQL has nothing to show.
    return [...this.ran].filter((root) => readers.has(root.info ?? this.fnInfo.get(root.fn.node)) && this.nearOf(root) !== Infinity).sort((a, b) => this.inOrder(a, b));
  }

  // Functions next to SQL that ran only with what some callers pass, while another function that calls them, as
  // far as names tell, did not run to its end.
  openFunctions() {
    const own = new Map(); // file -> the names of its functions
    for (const { file, name } of this.fnInfo.values()) (own.get(file) ?? own.set(file, new Set()).get(file)).add(name);
    const from = new Map(); // name -> the files with a stopped caller; a name of the same file is meant there first
    for (const info of this.fnInfo.values()) if (info.cutBy?.size) {
      for (const name of info.calls) if (!COMMON_NAME.has(name)) (from.get(name) ?? from.set(name, new Set()).get(name)).add(own.get(info.file).has(name) ? info.file : '');
    }
    const out = [...this.fnInfo.values()].filter((f) => f.near === 0 && f.evaluated && !f.asRoot && f.node.params.length && (from.get(f.name)?.has('') || from.get(f.name)?.has(f.file)));
    for (const info of out) info.openCallers = true;
    return out;
  }

  // An import that was not followed can mean a file of the package. Code that nobody has seen then holds what this file
  // exports: it can call these functions, the methods of these classes and objects, and what these functions give to it.
  // What ran only with the arguments of the callers that were found is handed out here, to run once with unknown ones.
  // The same holds for what the package itself gave to code that is not read, see release().
  // Gives { file, run } for everything that has to run, with info for a function.
  *callsFromUnseen() {
    const files = [...this.modules.values()].map((m) => ({ m, by: this.project.mayBeLost(m.file) ?? this.failedUser(m.file) })).filter((f) => f.by);
    const all = [...this.fnInfo.values()];
    if (!files.length && !this.released.size && !all.some((f) => f.letGo)) return;
    const outer = new Set(all.map((f) => f.parent));
    const near = new Set(all.filter((f) => f.near !== Infinity));
    for (const info of near) for (const caller of info.callers ?? []) near.add(caller);
    const seen = new Set();
    const reached = new Map(); // function -> the file with the import
    let found = [];
    for (const { m, by } of files) found.push(...(yield* this.callable({ k: 'ns', file: m.file, m }, by, seen)));
    for (let isLast = !files.length; found.length || !isLast; ) {
      if (!found.length) {
        // What nobody was seen to hand out, although the file does not keep it to itself.
        isLast = true;
        for (const { m, by } of files) {
          const own = m.program ? ownFunctions(m.program) : null;
          for (const info of m.functions) if (info.called && !reached.has(info) && !own.has(info.node)) found.push({ info, fn: info.closure, cls: info.closure?.cls, by });
        }
      }
      found.sort((a, b) => a.info.near - b.info.near || a.info.order - b.info.order || Number(!a.cls) - Number(!b.cls));
      for (const { info, fn, cls, by } of found) {
        info.openCallers = true;
        info.unseenBy ??= by;
        reached.set(info, by);
        // A handler already gets everything from the request.
        if (!info.evaluated || info.asRoot || info.entry || !(near.has(info) || info.gives) || !(info.node.params.length || cls || outer.has(info))) continue;
        yield { file: info.file, info, run: () => this.runGeneric(info, { fn, cls, kind: 'unseen' }) };
      }
      found = [];
      for (const [info, by] of reached) for (const v of info.gives ?? []) found.push(...(yield* this.callable(v, by, seen)));
    }
    // A tenth of the steps so far may go into this, and no more than half of those that are left.
    const limit = this.steps + Math.min(Math.max(GIVEN_STEPS, this.steps / 10), (this.stepLimitAll - this.steps) / 2);
    const add = (info) => {
      if (this.isOpen(info)) for (const [key, v] of info.letGo ?? []) if (!this.released.has(key)) this.released.set(key, v);
    };
    all.forEach(add);
    const opened = new Set();
    const waiting = [];
    const more = []; // values to look into: who gets a function gets what it returns
    for (let done = 0; ; ) {
      more.push(...[...this.released.values()].slice(done));
      done = this.released.size;
      while (more.length) for (const { info, fn, cls } of yield* this.callable(more.pop(), null, seen)) {
        // The package made this object, and its fields are known: what a run on an unknown one showed does not count.
        const isOwn = (fn.self?.k === 'inst' && !fn.self.generic) || fn.self?.k === 'obj';
        if (!isOwn) info.openCallers = true;
        add(info);
        if (opened.has(info)) continue;
        opened.add(info);
        more.push(...info.gives ?? []);
        // One that a library got directly has already run with unknown arguments, and a handler with a request. A cheap
        // one that is far from SQL runs too: it may return functions, like get(name) of a registry.
        const isDone = info.handed || info.entry || (info.openCallers ? info.asRoot : !info.called);
        if (info.evaluated && !isDone && (near.has(info) || info.cost <= MEMO_COST) && (info.node.params.length || cls)) waiting.push({ info, fn, cls });
      }
      if (done < this.released.size) continue;
      if (!waiting.length) return;
      // Next to SQL first, then what costs the least.
      waiting.sort((a, b) => Number(a.info.near > 0) - Number(b.info.near > 0) || a.info.cost - b.info.cost || a.info.order - b.info.order);
      const { info, fn, cls } = waiting.shift();
      if (this.steps <= limit) {
        yield { file: info.file, info, run: () => this.runGeneric(info, { fn, cls, kind: 'unseen' }) };
        more.push(...info.gives ?? []);
      } else if (near.has(info)) {
        this.problems.set(info.file, 'stopped_at_limit');
        if (info.near === 0) this.unseen(info);
      }
    }
  }

  // A file with an import of this one that was not read to its end because of an error, or null.
  failedUser(file) {
    for (const by of this.failedFiles) if (by !== file && this.project.files.has(by) && this.project.imports(by).has(file)) return by;
    return null;
  }

  // Whether this function can have callers that nobody has seen.
  isOpen(info) {
    return !info.called || Boolean(info.handedOut || info.cutBy?.size || info.openCallers);
  }

  // The functions that somebody can call who holds this value. An object of a class is made on the way, for what the
  // constructor puts into it.
  *callable(value, by, seen) {
    const out = [];
    const stack = [value];
    const add = (fn, cls = null) => {
      const info = fn.k === 'fn' ? this.fnInfo.get(fn.node) : null;
      if (info) out.push({ info, fn, cls, by });
    };
    const open = (cells, self = null, hidden = null) => {
      for (const [key, cell] of cells ?? []) {
        if (hidden && (key.startsWith('#') || hidden.has(key))) continue;
        if ((cell.v?.k === 'imp' && cell.v.any ? cell.v.any : [cell]).some(({ v }) => v?.k === 'imp' && !v.any && this.modules.get(v.file)?.state !== 'done')) continue;
        const v = this.read(cell);
        stack.push(self && v.k === 'fn' && !v.self ? { ...v, self } : v);
      }
    };
    // What a class and those that it extends hold. self: an object of it.
    const openClass = (from, cls, self) => {
      const hidden = new Set();
      const names = new Set();
      let c = from;
      if (!self && ctorOf(c)) add(ctorOf(c), cls);
      for (; c?.k === 'cls'; c = c.parent) {
        for (const name of hiddenIn(c, !self)) hidden.add(name);
        if (!self) open(c.statics, null, hidden);
        open(c.proto?.props, self, hidden);
        for (const fns of [c.methods, c.getters, c.setters]) for (const [name, fn] of fns) if (!name.startsWith('#') && !hidden.has(name) && !names.has(name)) add(self ? { ...fn, self } : fn, cls);
        for (const fns of [c.methods, c.getters, c.setters]) for (const name of fns.keys()) names.add(name);
        if (!self) for (const [name, fn] of [...c.staticGetters ?? [], ...c.staticSetters ?? []]) if (!name.startsWith('#') && !hidden.has(name)) add(fn);
      }
      if (c?.k === 'fn') open(this.prototypeOf(c).props, self);
      open(self?.props, self, hidden);
    };
    while (stack.length) {
      const v = stack.pop();
      const key = v?.k === 'ns' ? v.m : v;
      if (!key || seen.has(key)) continue;
      seen.add(key);
      if (v.pending) {
        stack.push(v.pending.value);
        continue;
      }
      switch (v.k) {
        case 'ns':
          open(v.m.exports);
          if (v.m.cjs) stack.push(this.read(v.m.cjs));
          for (const x of v.m.stars.flat()) stack.push(typeof x === 'string' ? { k: 'ns', file: x, m: this.modules.get(x) } : x);
          break;
        case 'fn':
          add(v);
          open(v.props);
          break;
        case 'cls':
          openClass(v, v, null);
          yield { file: v.file, run: () => this.genericInstanceSafely(v) };
          stack.push(this.genericInstances.get(v));
          break;
        case 'inst':
          openClass(v.cls, v.generic ? v.cls : null, v);
          for (const fn of v.getters?.values() ?? []) add({ ...fn, self: v });
          stack.push(v.extParent);
          break;
        case 'obj':
          open(v.props, v);
          for (const fns of [v.getters, v.setters]) for (const fn of fns?.values() ?? []) add({ ...fn, self: v });
          stack.push(v.proto, v.rest);
          break;
        case 'arr': stack.push(...v.items, v.rest); break;
        case 'set': stack.push(v.list); break;
        case 'map': stack.push(v.table); break;
        case 'un': stack.push(...v.vs); break;
        case 'ext':
        case 'src':
        case 'der':
        case 'unk':
          // What the package puts on a request is followed, or it was released on the way there.
          if (by || v.k === 'ext') open(v.own, v);
          stack.push(...(v.listeners ?? []).map((l) => l.fn));
          break;
      }
    }
    return out;
  }

  // The texts in this function count as not reached.
  unseen(info) {
    for (const text of this.texts.values()) if (text.file === info.file && text.node.start >= info.node.start && text.node.end <= info.node.end) text.seen = false;
  }

  // How far a root is from SQL.
  nearOf(root) {
    return root.near ?? (root.info ?? this.fnInfo.get(root.fn.node))?.near ?? Infinity;
  }

  // What is next to SQL comes first, and what may turn out to have run with something else comes last.
  inOrder(a, b) {
    return Number(a.after ?? false) - Number(b.after ?? false) || this.nearOf(a) - this.nearOf(b);
  }

  // Whether requests put something into this list or table that is more open than what it held.
  grewOpen(v, depth = 0) {
    switch (v?.k) {
      case 'map': return this.grewOpen(v.table);
      case 'set': return this.grewOpen(v.list);
      case 'un': return depth < 3 && v.vs.some((x) => this.grewOpen(x, depth + 1));
      case 'arr':
        if (this.inPlace.has(v)) return this.openness(v) > this.inPlace.get(v);
        return depth < 3 && v.items.some((x) => x.k !== 'lit' && this.grewOpen(x, depth + 1));
      case 'obj': return this.inPlace.has(v) && this.openness(v) > this.inPlace.get(v);
      default: return false;
    }
  }

  runRoot(fn, args, { self = null, generic = false, kind = 'function', run = null, way = null } = {}) {
    const saved = [this.facts, this.journal, this.baseJournal, this.turn, this.frame, this.depth, this.exprDepth, this.open, this.rootSteps, this.root, this.rootBorn, this.world, this.writeLog];
    this.facts = null;
    this.journal = this.baseJournal = new Journal();
    this.depth = 0;
    this.exprDepth = 0;
    this.open = null;
    this.rootSteps = 0;
    this.rootBorn = this.turn = nextSerial();
    this.loads = [];
    this.world = this.baseWorld;
    this.writeLog = [];
    const info = this.fnInfo.get(fn.node);
    if (info && !generic && args?.some(isRequest)) info.entry = true;
    this.root = { file: fn.file, fn, generic, kind, info, way };
    for (const info of this.cutIn.get(fn.node) ?? []) info.cutBy.delete(fn.node);
    this.cutIn.delete(fn.node);
    this.rootMemo = new Map();
    this.sinkLog = [];
    this.touchLog = [];
    this.ownCells = [];
    this.oldestFact = Infinity;
    this.frame = { fn: null, file: fn.file, module: fn.module, thisVal: UNDEF, returns: [], yields: null, args: null };
    try {
      return run ? run() : this.call(fn, self ?? fn.self ?? UNDEF, args, fn.node, { generic });
    } catch (error) {
      if (error instanceof BudgetError) {
        this.wasCut = true;
        if (!this.trial) this.problems.set(fn.file, 'stopped_at_limit');
        if (this.steps > this.stepLimitAll) throw error;
      } else if (isStackFull(error)) this.problems.set(fn.file, 'too_deep');
      else {
        this.undo(this.baseJournal);
        this.failed(error, fn.file);
      }
      return UNDEF;
    } finally {
      this.attempt(fn.file, () => this.onRoot(this.root));
      // What a handler writes into module variables is not carried over to the next handler: again() shows it
      // to the functions that read them.
      // The variables of the functions that ran here keep their last value for the closures that go on living.
      for (const [cell, old] of this.journal) if (this.isShared(cell.born)) {
        cell.v = old;
        cell.wrote = nextSerial();
      }
      [this.facts, this.journal, this.baseJournal, this.turn, this.frame, this.depth, this.exprDepth, this.open, this.rootSteps, this.root, this.rootBorn, this.world, this.writeLog] = saved;
      this.far = 0;
    }
  }

  // cls: the class whose object the function is called on, when it is not the one that declares it
  runGeneric(info, { fn = info.closure, cls = fn?.cls, generic = true, kind = 'function' } = {}) {
    if (generic) this.ran.add((info.asRoot ??= { fn, args: null, kind, info, generic }));
    if (!fn) {
      const m = this.modules.get(info.file);
      fn = { k: 'fn', node: info.node, scope: m.scope, file: info.file, module: m, self: null, props: null, cls: null };
    }
    info.evaluated = info.generic = true;
    let self = fn.self;
    if (cls && !self) self = this.genericInstanceSafely(cls);
    const saved = this.frame;
    this.frame = { fn: null, file: info.file, module: fn.module, thisVal: UNDEF, returns: [], yields: null, args: null };
    let args;
    try {
      args = fn.node.params.map((p, i) => this.genericParam(fn, p, i)).slice(fn.bound?.length ?? 0);
    } finally {
      this.frame = saved;
    }
    this.runRoot(fn, args, { self, generic, kind });
  }

  genericInstanceSafely(cls) {
    const saved = [this.facts, this.journal, this.frame, this.depth, this.exprDepth, this.open, this.rootSteps, this.root];
    this.waiting.push(this.journal);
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
      if (isStackFull(error)) return this.genericInstances.get(cls);
      if (isLimit(error)) throw error;
      this.undo(null);
      this.failed(error, cls.file);
      return this.genericInstances.get(cls);
    } finally {
      [this.facts, this.journal, this.frame, this.depth, this.exprDepth, this.open, this.rootSteps, this.root] = saved;
      this.waiting.pop();
    }
  }
}

module.exports = { Analysis, BudgetError, labelOf, originOf, nameOf, unwrapNode, RANK, NUMERIC_CHECK, constantsCheck, REQUEST_NAME, holesOf, meet, meetAll, RAN, Journal, OWN_PARTS };
