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
const SQL_DEPTH = 4;
const MEMO_COST = 25; // functions that cost less are run again
const FAR_DEPTH = 3; // nested calls of functions that do not lead to SQL
const FUNCTION_STEPS = 24_000; // for one function inside one root
const ADDED_STEPS = 500_000; // for the calls of methods that are put on a prototype or a model one by one
const MEMO_SIZE = 160; // values in one description of a call
const EXPRESSION_DEPTH = 700;
const PROTOTYPES = 20; // objects behind each other in a chain of prototypes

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
  'pathParameters', 'querystring', 'rawQueryString', 'rawPath', 'arguments', 'valid', 'queries', 'form', 'args', 'input', 'message', 'ip', 'ips', 'baseUrl', 'protocol', 'get', 'method',
]);
const INNER_REQUEST = new Set(['req', 'request', 'raw', 'node']);
const REQUEST_NAME = /^_?(?:req|request|ctx|context|c|event|evt)$/;
const OPENNESS = { request: 3, stored: 3, session: 2, external: 2, param: 2, unknown: 2, cli: 2, data: 2, catalog: 2, env: 1, file: 1, none: 0 };
const RANK = { request: 6, stored: 5, session: 4, external: 4, param: 3, unknown: 3, cli: 3, data: 3, catalog: 2, file: 1, env: 1, none: 0 };

// Where a value comes from; of several origins the one that matters most. Objects share their parts, so
// each part is visited once. What lies beyond the limits is unknown, never harmless.
const VISITS = 3000;
const NESTING = 100;
const INSTANCE = 60; // visits inside an instance: the services of an app hold each other
const RANKING = 100; // visits for one of many values
const met = new Set();
let left = 0;

function originOf(v, visits = VISITS) {
  if (met.size) met.clear();
  // A text does not change once it is composed, and a long one is asked for many times.
  if (v?.k === 'text' && v.origin) return v.origin;
  left = visits;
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
  if (met.has(v)) return 'none'; // counted where it was met first
  met.add(v);
  if (left < 0 || depth > NESTING) return 'unknown';
  if (v.k === 'un') return worstOrigin(v.vs, depth);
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
    if (typeof p === 'string' || met.has(p)) continue;
    if (p instanceof Hole) more(origin(p.value, depth + 1));
    else if (p.alt) {
      met.add(p);
      for (const a of p.alt) more(partsOrigin(a, depth + 1));
    } else more('unknown');
  }
  return left < 0 && best === 'none' ? 'unknown' : best;
}
rankWith((v) => RANK[originOf(v, RANKING)]);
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
      const list = v.vs.map((x) => ({ x, rank: RANK[originOf(x)] })).sort((a, b) => b.rank - a.rank);
      for (const { x } of list.slice(0, 4)) {
        const n = nameOf(x, depth + 1);
        if (n) return n;
      }
      return null;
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

// Two lists of facts that both hold: what is known in either of two cases.
function meet(a, b) {
  if (!a.length || !b.length) return EMPTY;
  const out = [];
  for (const [v, c] of a) {
    const other = b.find(([w]) => w === v);
    if (other) out.push([v, c === other[1] ? c : widen(c, other[1])]);
  }
  return out;
}
function widen(c, d) {
  if (c.weak || d.weak) return c.weak ? c : d;
  if (c.shape !== d.shape) return { form: 'check', mask: T.ALL, words: Infinity, why: c.why };
  return { form: c.form === d.form ? c.form : 'check', shape: c.shape, mask: (c.mask ?? T.ALL) | (d.mask ?? T.ALL), words: Math.max(c.words ?? 1, d.words ?? 1), dash: c.dash || d.dash, fixed: c.fixed && d.fixed, why: c.why };
}
function narrow(c, d) {
  if (c.weak) return d;
  if (d.weak) return c;
  if (c.shape || d.shape) return c.shape ? c : d;
  const mask = (c.mask ?? T.ALL) & (d.mask ?? T.ALL);
  return { form: c.fixed ? c.form : d.form, mask, words: Math.min(c.words ?? Infinity, d.words ?? Infinity), dash: c.dash && d.dash, fixed: c.fixed || d.fixed, why: c.fixed ? c.why : d.why };
}

// Values that code calls or reads from. Data that is copied over them does not enter a text in their place.
const DATA_ROLES = new Set(['fragment', 'unknown', 'date', 'buffer', 'url', 'search', 'hash', 'env']);
const isCode = (v) => v.k === 'fn' || v.k === 'cls' || v.k === 'inst' || v.k === 'ns' || v.k === 'getter' || (v.k === 'ext' && !DATA_ROLES.has(v.role)) || (v.k === 'un' && v.vs.some(isCode));
const isMissing = (v) => (v.k === 'lit' ? v.v === undefined : v.k === 'un' && v.vs.some(isMissing));
// May be undefined at run time: a field of a request, a parameter.
const isUnsure = (v) => isMissing(v) || v.k === 'src' || v.k === 'der' || v.k === 'unk' || (v.k === 'un' && v.vs.some(isUnsure));
const isContainer = (v) => v.k === 'obj' || v.k === 'inst' || v.k === 'arr' || (v.k === 'un' && v.vs.some(isContainer));
const NO_PROPS = new Map();

const NUMERIC_CHECK = { form: 'number', mask: T.NUMBER, words: 0, why: 'checked to be a number' };
const constantsCheck = (values, why) => {
  let mask = 0n;
  for (const v of values) mask |= T.charsOf(String(v));
  return { form: 'fixed list', mask, words: 0, fixed: true, why };
};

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
    this.journal = null;
    this.frame = null;
    this.depth = 0;
    this.exprDepth = 0;
    this.steps = 0;
    this.rootSteps = 0;
    this.root = null;
    this.loops = [];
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
    this.rootMemo = new Map();
    this.reused = 0;
    this.skipped = 0;
    this.trial = false; // the running root has a part of its steps only, and runs again when it needs more
    this.wasCut = false;
    this.cutIn = new Map(); // root -> the functions that did not run to their end in it
    this.far = 0; // how many functions that do not lead to SQL are running inside each other
    this.waiting = []; // the changes of code that waits until a file it needs is loaded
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
    this.loops = [];
    this.oldest = Infinity;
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
    const saved = [this.facts, this.journal, this.baseJournal, this.turn, this.frame, this.depth, this.exprDepth, this.loops, this.rootSteps, this.root, this.rootBorn, this.writeLog];
    this.waiting.push(this.journal);
    this.facts = null;
    this.journal = this.baseJournal = null;
    this.turn ||= nextSerial();
    this.writeLog = [];
    this.depth = 0;
    this.exprDepth = 0;
    this.loops = [];
    this.rootSteps = 0;
    this.rootBorn = 0;
    const began = nextSerial();
    this.root = { file, fn: null, generic: false };
    this.frame = { fn: null, file, module: m, thisVal: unk('this'), returns: [], exits: [], yields: null, args: null };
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
      else if (error instanceof RangeError) this.problems.set(file, 'too_deep');
      else throw error;
    } finally {
      [this.facts, this.journal, this.baseJournal, this.turn, this.frame, this.depth, this.exprDepth, this.loops, this.rootSteps, this.root, this.rootBorn, this.writeLog] = saved;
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
    if (this.isShared(cell.born)) this.noteReader(cell, v);
    if (v && v.k === 'imp') {
      // The import of a variable shows what the variable holds now.
      const live = v.file && this.load(v.file).state === 'done' ? this.modules.get(v.file).exports.get(v.name) : null;
      if (live) return this.read(live.local?.() ?? live);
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
    target.own ??= new Map();
    let cell = target.own.get(key);
    if (!cell) {
      let top = target;
      for (let d = 0; d < 40 && (top.up || top.base); d++) {
        top.owned = true;
        top = top.up ?? top.base;
      }
      top.owned = target.owned = true;
      cell = new Cell(this.child(target, key));
      cell.born = top.born ?? 0;
      cell.once = top.once;
      target.own.set(key, cell);
    }
    // req.query is read again from the address each time in Express 5: what is written there gets lost.
    if ((target.o === 'req' && key === 'query') || (target.key === 'query' && target.up?.o === 'req')) value = join(this.child(target, key), value);
    if (cell.root !== this.root) {
      cell.root = this.root;
      this.ownCells.push(cell);
    }
    this.write(cell, value);
  }

  addFacts(list) {
    for (const [v, check] of list) if (v && v.k !== 'lit') this.facts = { v, check, next: this.facts, at: nextSerial() };
  }

  known(v, facts = this.facts) {
    if (!facts || !v) return v;
    if (v.k === 'lit' || v.k === 'fn' || v.k === 'cls' || v.k === 'ext' || v.k === 'num' || v.k === 'bool') return v;
    let check = null;
    let n = 0;
    for (let f = facts; f && n < 400; f = f.next, n++) if (f.v === v) {
      check = check ? narrow(f.check, check) : f.check;
      if (f.at < this.oldestFact) this.oldestFact = f.at;
    }
    if (check) {
      v.checked ??= new Map();
      let out = v.checked.get(check);
      if (!out) {
        out = safe(v, check);
        v.checked.set(check, out);
      }
      return out;
    }
    if (v.k === 'un') {
      let changed = false;
      const vs = v.vs.map((x) => {
        const y = x.k === 'un' ? x : this.known(x, facts);
        if (y !== x) changed = true;
        return y;
      });
      if (changed) return union(vs);
    }
    return v;
  }

  branch(facts, run) {
    const savedFacts = this.facts;
    const savedJournal = this.journal;
    this.journal = new Journal(savedJournal);
    this.addFacts(facts);
    let done = 0;
    const mods = new Map();
    let end;
    try {
      done = run() || 0;
    } finally {
      for (const [cell, old] of this.journal) {
        mods.set(cell, this.known(cell.v));
        cell.v = old;
        cell.wrote = nextSerial();
      }
      end = this.facts;
      this.facts = savedFacts;
      this.journal = savedJournal;
    }
    return { done, mods, facts: end };
  }

  park(side) {
    if (!side.mods.size || side.done === 3) return;
    if (side.done === 1 && this.loops.length) this.loops[this.loops.length - 1].push(side.mods);
    else this.frame.exits.push(side.mods);
  }

  takeSide(side) {
    for (const [cell, v] of side.mods) this.write(cell, v);
    this.facts = side.facts;
  }

  merge(a, b) {
    if (a.done && b.done) {
      this.park(a);
      this.park(b);
      return a.done === 1 || b.done === 1 ? 1 : a.done === 2 || b.done === 2 ? 2 : 3;
    }
    if (a.done) {
      this.park(a);
      this.takeSide(b);
      return 0;
    }
    if (b.done) {
      this.park(b);
      this.takeSide(a);
      return 0;
    }
    const cells = new Set([...a.mods.keys(), ...b.mods.keys()]);
    for (const cell of cells) {
      const va = a.mods.has(cell) ? a.mods.get(cell) : this.known(cell.v, a.facts);
      const vb = b.mods.has(cell) ? b.mods.get(cell) : this.known(cell.v, b.facts);
      this.write(cell, join(va, vb));
    }
    return 0;
  }

  absorb(list) {
    for (const mods of list) for (const [cell, v] of mods) this.write(cell, join(cell.v ?? UNDEF, v));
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

  exec(node, scope) {
    this.step();
    switch (node.type) {
      case 'ExpressionStatement': {
        const value = this.eval(node.expression, scope);
        const call = unwrapNode(node.expression);
        if (call.type === 'CallExpression' && value.k === 'never') return 3;
        return 0;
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
        const value = node.argument ? this.eval(node.argument, scope) : UNDEF;
        if (value.k === 'never') return 3;
        this.frame.returns.push({ v: this.known(value), facts: this.facts });
        return 2;
      }
      case 'ThrowStatement':
        this.eval(node.argument, scope);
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
        // A counter that starts as a number and is only counted stays a number.
        return this.loop((first) => {
          const c = node.test ? this.cond(node.test, inner) : { t: EMPTY, f: EMPTY };
          return this.branch(c.t, () => {
            const done = this.exec(node.body, inner);
            if (node.update) this.eval(node.update, inner);
            return done;
          }, first);
        });
      }
      case 'ForOfStatement':
      case 'ForInStatement': {
        const list = this.eval(node.right, scope);
        const element = node.type === 'ForInStatement' ? this.keyOf(list) : this.elementOf(list);
        return this.loop(() => {
          const inner = new Scope(scope);
          return this.branch(EMPTY, () => {
            if (node.left.type === 'VariableDeclaration') this.bind(node.left.declarations[0].id, element, node.left.kind === 'var' ? scope.fn : inner, 'let');
            else this.bind(node.left, element, inner, 'assign');
            return this.exec(node.body, inner);
          });
        });
      }
      case 'WhileStatement':
        return this.loop(() => {
          const c = this.cond(node.test, scope);
          return this.branch(c.t, () => this.exec(node.body, scope));
        });
      case 'DoWhileStatement': {
        this.loops.push([]);
        const done = this.exec(node.body, scope);
        this.absorb(this.loops.pop());
        if (done > 1) return done;
        this.cond(node.test, scope);
        return 0;
      }
      case 'SwitchStatement':
        return this.execSwitch(node, scope);
      case 'TryStatement': {
        const a = this.branch(EMPTY, () => this.exec(node.block, scope));
        let done;
        if (node.handler) {
          const b = this.branch(EMPTY, () => {
            // The block can stop at any point: what it wrote may or may not have happened.
            for (const [cell, v] of a.mods) this.write(cell, join(cell.v ?? UNDEF, v));
            const inner = new Scope(scope);
            if (node.handler.param) this.bind(node.handler.param, unk('error'), inner, 'let');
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
      case 'ContinueStatement':
        return 1;
      case 'LabeledStatement':
        return this.exec(node.body, scope);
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

  loop(run) {
    this.loops.push([]);
    for (let i = 0; i < 2; i++) {
      const once = run(i === 0);
      const mods = once.mods;
      if (once.done > 1) {
        if (once.done === 2) this.frame.exits.push(mods);
      } else for (const [cell, v] of mods) this.write(cell, join(cell.v ?? UNDEF, v));
      this.absorb(this.loops[this.loops.length - 1].splice(0));
      if (!mods.size) break;
    }
    this.loops.pop();
    return 0;
  }

  execSwitch(node, scope) {
    const value = this.eval(node.discriminant, scope);
    const inner = new Scope(scope);
    this.loops.push([]);
    let alive = !node.cases.some((c) => !c.test);
    let falling = null;
    const seen = [];
    const ends = [];
    let waiting = [];
    for (const c of node.cases) {
      if (c.test) {
        const t = this.eval(c.test, inner);
        if (waiting) waiting.push(t);
        seen.push(t);
      } else waiting = null;
      if (!c.consequent.length && c !== node.cases[node.cases.length - 1]) continue;
      const constants = waiting && waiting.every((t) => t.k === 'lit' || (t.k === 'safe' && t.check.fixed));
      const isTrue = value.k === 'lit' && value.v === true;
      const facts = isTrue
        ? waiting && waiting.length === 1 ? this.truth(waiting[0]).t : EMPTY
        : constants ? this.sameAs(value, waiting) : EMPTY;
      const start = falling;
      const side = this.branch(facts, () => {
        if (start) for (const [cell, v] of start.mods) this.write(cell, join(cell.v ?? UNDEF, v));
        return this.execList(c.consequent, inner);
      });
      waiting = [];
      if (side.done === 0) falling = side;
      else {
        falling = null;
        if (side.done === 1) {
          alive = true;
          ends.push(side.mods);
        } else this.park(side);
      }
    }
    if (falling) {
      alive = true;
      ends.push(falling.mods);
    }
    this.loops[this.loops.length - 1].push(...ends);
    const pending = this.loops.pop();
    const hasDefault = node.cases.some((c) => !c.test);
    if (pending.length) {
      const cells = new Set(pending.flatMap((m) => [...m.keys()]));
      for (const cell of cells) {
        const versions = pending.map((m) => (m.has(cell) ? m.get(cell) : cell.v ?? UNDEF));
        let value2 = versions[0];
        for (const v of versions.slice(1)) value2 = join(value2, v);
        this.write(cell, hasDefault ? value2 : join(cell.v ?? UNDEF, value2));
      }
    }
    return alive ? 0 : 2;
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
    if (!open) for (const [k, c] of value.props) props.set(k, new Cell(this.read(c)));
    for (const k of keys) if (open || value.rest) props.set(k, new Cell(UNDEF));
    else props.delete(k);
    const out = obj(props, open ? value : value.rest);
    if (value.openKey) out.openKey = value.openKey;
    return out;
  }

  rest(value, from) {
    if (value.k === 'arr') return arr(value.items.slice(Math.min(from, value.loose ?? from)), value.rest, value.loose === undefined ? undefined : Math.max(0, value.loose - from));
    return arr([], this.elementOf(value));
  }

  itemOf(value, i) {
    if (value.k === 'arr' && i >= value.loose) return this.elementOf({ k: 'arr', items: value.items.slice(value.loose), rest: value.rest });
    if (value.k === 'arr') return i < value.items.length ? this.known(value.items[i]) : value.rest ? this.known(value.rest) : UNDEF;
    if (value.k === 'un') return union(value.vs.map((v) => this.itemOf(v, i)));
    return this.elementOf(value);
  }

  // One element of a list whose position is not known.
  elementOf(v) {
    switch (v.k) {
      case 'arr': {
        const list = v.items.map((x) => this.known(x));
        if (v.rest) list.push(this.known(v.rest));
        return list.length ? union(list) : UNDEF;
      }
      case 'set': return this.elementOf(v.list);
      case 'map': return arr([this.keyOf(v.table), this.elementOf(v.table)]);
      case 'ext': return this.library.elementOf(this, v);
      case 'un': return union(v.vs.map((x) => this.elementOf(x)));
      case 'safe': return safe(this.elementOf(v.base), v.check);
      case 'text':
      case 'lit': return typeof v.v === 'string' || v.k === 'text' ? v : UNDEF;
      case 'inst': return this.iterated(v) ?? unk('element');
      case 'obj': return this.iterated(v) ?? this.library.anyValue(this, v);
      case 'src':
        // The elements of a request are the chunks of its body.
        if (v.o === 'req') return this.known(this.child(v, 'body'));
      // falls through
      case 'der':
      case 'unk': return this.known(this.child(v, '[]'));
      default: return unk('element');
    }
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
      case 'unk': return this.known(this.child(v, '(key)'));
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
    const base = nameOf(v);
    const shown = as === '[]' ? '[]' : as === '(key)' ? ' (its keys)' : as[0] === '[' ? '[...]' : /^(?:[A-Za-z_$][\w$]*(?:\(\))?|\d+)$/.test(as) ? (/^\d/.test(as) ? `[${as}]` : '.' + as) : `[${JSON.stringify(as.length > 30 ? as.slice(0, 27) + '...' : as)}]`;
    let origin = originOf(v);
    if (v.k === 'src' && v.o === 'req') {
      origin = INNER_REQUEST.has(key) ? 'req' : REQUEST_KEYS.has(key) || (key === 'payload' && this.library.usesHapi) ? 'request' : 'session';
    } else if (key === 'params' && v.key === 'context' && v.up?.o === 'req') origin = 'request'; // event.context.params of h3
    out = { k: 'src', o: origin === 'none' ? 'unknown' : origin, name: base ? base + shown : as, type: null, kids: null, up: v, key };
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
    if (rest.k === 'un') return union(rest.vs.map((v) => this.partOf(v, key)));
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
    if (v.k === 'src' && v.o === 'request') return v.inner ? { k: 'num', of: field(), why: 'is the length of a text or a list' } : field();
    return v.k === 'der' && (v.via === 'JSON.parse' || v.via === 'parse') ? field() : NUM;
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

  getProp(v, key, node = null) {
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
      case 'un': return union(v.vs.filter((x) => !(x.k === 'lit' && (x.v === undefined || x.v === null))).map((x) => this.getProp(x, key, node)));
      case 'safe': return key === 'length' && !v.check.weak ? NUM : this.getProp(v.base, key, node);
      case 'arr':
        if (key === 'length') return NUM;
        return /^\d+$/.test(key) ? this.itemOf(v, Number(key)) : v.props?.has(key) ? this.known(v.props.get(key)) : unk(key);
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
        return this.known(this.child(v, key));
      }
      default: return unk(key);
    }
  }

  // obj[key] with a key that is not a constant.
  lookupDynamic(o, keyValue, node) {
    if (o.k === 'un') return union(o.vs.filter((x) => x.k !== 'lit').map((x) => this.lookupDynamic(x, keyValue, node)));
    if (keyValue.k === 'num' || (keyValue.k === 'un' && keyValue.vs.every((x) => x.k === 'num'))) return this.elementOf(o);
    const constants = this.constantsOf(keyValue);
    if (constants && o.k !== 'src' && o.k !== 'unk') return union(constants.map((c) => this.getProp(o, String(c), node)));
    if (o.k === 'obj') {
      const values = [...o.props].map(([key, c]) => (o.getters ? this.getProp(o, key, node) : this.read(c)));
      if (o.rest) values.push(this.partOf(o.rest, '[]'));
      const out = union([...values, UNDEF]);
      if (!o.rest && out.k === 'un') return { ...out, t: [[keyValue.k === 'safe' ? keyValue.base : keyValue, constantsCheck([...o.props.keys()], `is looked up in a fixed table (${labelOf(node?.object ?? null)})`)]] };
      return out;
    }
    if (o.k === 'arr') return this.elementOf(o);
    if (o.k === 'inst' || o.k === 'cls') {
      // It can be a method or any of the fields: what came from a request is not forgotten.
      const open = [...(o.props ?? o.statics).values()].map((c) => this.read(c)).filter((v) => (v.k === 'src' || v.k === 'der' || v.k === 'safe' || v.k === 'text' || v.k === 'un') && originOf(v) === 'request');
      if (o.rest) open.push(this.partOf(o.rest, '[]'));
      return union([unk('dynamic property'), ...open]);
    }
    if (o.k === 'src' || o.k === 'der' || o.k === 'unk') {
      const out = this.child(o, `[${nameOf(keyValue) ?? 'key'}]`);
      out.under ??= keyValue;
      return this.known(out);
    }
    if (o.k === 'ext' && o.role === 'proxy') return this.library.trapped(this, o, keyValue, node) ?? this.lookupDynamic(o.base, keyValue, node);
    if (o.k === 'ext') return this.library.member(this, o, null, node) ?? unk('property');
    return unk('property');
  }

  assignMember(node, value, scope) {
    const target = this.eval(node.object, scope);
    const k = node.computed ? this.eval(node.property, scope) : null;
    const key = k ? this.keyText(k) : node.property.type === 'PrivateName' ? '#' + node.property.id.name : node.property.name;
    this.setProp(target, key, value, node, k);
  }

  // target[key] = value. key is null when it is not one constant; k is what is known about it then.
  setProp(target, key, value, node = null, k = null) {
    switch (target.k) {
      case 'obj':
      case 'inst': {
        const setter = key === null ? null : this.setterOf(target, key);
        if (setter) {
          this.call(setter, target, [value], node ?? setter.node);
          return;
        }
        this.touch(target, key === null || key === '__proto__');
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
    const head = bare?.k === 'text' && typeof bare.parts[0] === 'string' ? bare.parts[0] : '';
    this.spend(props.size);
    for (const [key, cell] of props) {
      if ((digits && !/^\d+$/.test(key)) || !key.startsWith(head) || isCode(cell.v)) continue;
      this.put(target, key, union([this.read(cell), value]), live);
    }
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

  pushTo(list, value, node) {
    // Behind elements whose number is not known, and in a branch, the new one has no fixed place.
    if (list.rest || (this.journal && list.born < this.journal.born)) list.loose = Math.min(list.loose ?? Infinity, list.items.length);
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

  // ----- conditions --------------------------------------------------------------------------------------

  truth(v) {
    if (v.k === 'bool') return v;
    if (v.t || v.f) return { t: v.t ?? EMPTY, f: v.f ?? EMPTY };
    if (v.k === 'un') {
      const parts = v.vs.filter((x) => !(x.k === 'lit' && !x.v));
      if (parts.length === 1 && parts.length < v.vs.length) return { t: this.truth(parts[0]).t, f: EMPTY };
    }
    return { t: EMPTY, f: EMPTY };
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
      out.push([v, check]);
      if (v.k === 'un') {
        for (const x of v.vs) if (x.k !== 'lit' && x.k !== 'un') this.factsOn(x, check, out);
        break;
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

  isNumberValue(v) {
    return v.k === 'num' || (v.k === 'lit' && (typeof v.v === 'number' || typeof v.v === 'bigint')) || (v.k === 'un' && v.vs.every((x) => this.isNumberValue(x)));
  }

  compare(op, a, b) {
    if (a.zero || b.zero) return this.library.checks.count(op, a, b);
    if (op === '===' || op === '==' || op === '!==' || op === '!=') {
      let t = EMPTY;
      let f = EMPTY;
      const [x, c] = b.k === 'lit' || this.constantsOf(b) ? [a, b] : [b, a];
      if (x.typeOf && c.k === 'lit') {
        if (c.v === 'number' || c.v === 'boolean' || c.v === 'bigint') t = this.factsOn(x.typeOf, { ...NUMERIC_CHECK, why: `is checked with typeof === '${c.v}'` });
        if (c.v === 'undefined') f = EMPTY;
      } else if (c.k === 'lit' && (c.v === undefined || c.v === null)) {
        // match() === undefined leaves null: the check counts when every falsy value is left out.
        if (x.k === 'un' && x.vs.every((v) => v.k !== 'bool' && (v.k !== 'lit' || v.v || (op.length === 2 ? v.v === undefined || v.v === null : v.v === c.v)))) f = this.truth(x).t;
      } else if (c.k === 'lit' && typeof c.v === 'boolean') {
        const inner = this.truth(x);
        t = c.v ? inner.t : inner.f;
        f = c.v ? inner.f : inner.t;
      } else if (x.indexIn && c.k === 'lit' && c.v === -1) f = x.indexIn;
      else if (this.constantsOf(c)) t = this.sameAs(x, [c]);
      else if (a.k === 'num' && b.k !== 'num') t = this.factsOn(b, { ...NUMERIC_CHECK, why: 'is compared with its own number' });
      else if (b.k === 'num' && a.k !== 'num') t = this.factsOn(a, { ...NUMERIC_CHECK, why: 'is compared with its own number' });
      return op[0] === '=' ? bool(t, f) : bool(f, t);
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
      case 'AwaitExpression': return this.eval(node.argument, scope);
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
          return 0;
        });
        const right = this.branch(c.f, () => {
          b = this.known(this.eval(node.alternate, scope));
          return 0;
        });
        this.merge(left, right);
        const out = join(a, b);
        // const ok = cond ? true : false keeps what the condition says.
        if (a.k === 'lit' && b.k === 'lit' && typeof a.v === 'boolean' && typeof b.v === 'boolean') return a.v ? bool(c.t, c.f) : bool(c.f, c.t);
        return out;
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
      case 'NewExpression': return this.evalNew(node, scope);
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
    return key !== null ? this.getProp(o, key, node) : this.lookupDynamic(o, k, node);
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
    const a = this.eval(node.left, scope);
    const ta = this.truth(a);
    let b;
    const facts = node.operator === '&&' ? ta.t : node.operator === '||' ? ta.f : EMPTY;
    let tb;
    const side = this.branch(facts, () => {
      b = this.known(this.eval(node.right, scope));
      tb = this.truth(b);
      return 0;
    });
    this.merge(side, { done: 0, mods: new Map(), facts: this.facts });
    const isBool = (v) => v.k === 'bool' || (v.k === 'lit' && typeof v.v === 'boolean') || v.t || v.f;
    if (node.operator === '&&') {
      const t = [...ta.t, ...tb.t];
      const f = meet(ta.f, tb.f);
      if (isBool(a) && isBool(b)) return bool(t, f);
      const out = a.k === 'bool' || isBool(a) ? union([lit(false), b]) : union([a.k === 'src' || a.k === 'der' || a.k === 'unk' ? UNDEF : a, b]);
      return t.length ? { ...(out.k === 'un' ? out : { k: 'un', vs: [out] }), t } : out;
    }
    if (node.operator === '||') {
      const t = meet(ta.t, tb.t);
      const f = [...ta.f, ...tb.f];
      if (isBool(a) && isBool(b)) return bool(t, f);
      const left = a.k === 'un' ? union(a.vs.filter((x) => !(x.k === 'lit' && !x.v))) : a;
      const kept = left.k === 'lit' && !left.v ? null : ta.t.length && a.k !== 'bool' ? this.withFacts(ta.t, left) : left;
      return kept ? union([kept, b]) : b;
    }
    const left = a.k === 'un' ? union(a.vs.filter((x) => !(x.k === 'lit' && (x.v === undefined || x.v === null)))) : a;
    return left.k === 'lit' && (left.v === undefined || left.v === null) ? b : union([left, b]);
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
        o.getters?.delete(key);
        this.put(o, key, target.k === 'un' ? union([old, UNDEF]) : UNDEF, true);
      }
    }
    return bool();
  }

  evalUnary(node, scope) {
    if (node.operator === 'delete') return this.evalDelete(node, scope);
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
      case 'der': return value.type ? null : { props: NO_PROPS, rest: value };
      case 'unk': return { props: NO_PROPS, rest: value };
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
    const keys = new Set();
    for (const s of sources) if (s) for (const key of s.props.keys()) keys.add(key);
    if (!keys.size && !open) return;
    this.spend((keys.size * sources.length) >> 2);
    if (live) this.touch(target, open);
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
      for (const [key, setter] of setters) if (!keys.has(key)) this.perhaps(() => this.call(setter, target, [this.partOf(s.rest, key)], node ?? setter.node));
      if (target.openKey || s.from?.openKey) {
        const mine = this.openKeys(target);
        const more = this.openKeys(s.from ?? s);
        target.openKey = mine ? join(mine, more) : more;
      }
      target.rest = target.rest ? join(target.rest, s.rest) : s.rest;
    }
  }

  // Runs code that may or may not run in the program.
  perhaps(run) {
    const side = this.branch(EMPTY, () => {
      run();
      return 0;
    });
    this.merge(side, { done: 0, mods: new Map(), facts: this.facts });
  }

  // Object.assign(target, ...sources) and its relatives. fresh: nothing else holds the target yet.
  assign(target, sources, node, { how = 'assign', fresh = false } = {}) {
    if (target.k === 'obj' || target.k === 'inst') {
      for (const v of sources) this.copyInto(target, v, { live: !fresh || Boolean(target.setters), how, node });
      return target;
    }
    if (target.k === 'un') return union(target.vs.filter((v) => v.k !== 'lit').map((v) => this.assign(v, sources, node, { how })));
    for (const v of sources) for (const one of v.k === 'un' ? v.vs : [v]) {
      const own = this.ownOf(one);
      if (own) for (const [key, cell] of own.props) this.setProp(target, key, this.read(cell), node);
      if (own?.rest && (target.k === 'cls' || target.k === 'fn')) this.setProp(target, null, this.partOf(own.rest, '[]'), node);
    }
    if (target.k === 'cls' || target.k === 'fn' || target.k === 'ext') return target;
    // Something from outside, with more keys: the result is written down as an object of its own.
    const out = obj();
    for (const v of [target, ...sources]) this.copyInto(out, v, { how });
    return out;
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
      this.frame = { fn: null, file: cls.file, module: cls.module, thisVal: inst, returns: [], exits: [], yields: null, args: null, home: cls };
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
    if (callee.k === 'fn') return this.constructWith(callee, args, node);
    if (callee.k === 'un') {
      const hit = callee.vs.find((v) => v.k === 'cls' || v.k === 'fn' || v.k === 'ext');
      if (hit?.k === 'cls') return this.construct(hit, args, node);
      if (hit?.k === 'fn') return this.constructWith(hit, args, node);
      if (hit?.k === 'ext') return this.library.construct(this, hit, args, node);
    }
    if (callee.k === 'ext') return this.library.construct(this, callee, args, node);
    return this.library.constructUnknown(this, callee, args, node);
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
    for (const a of list) {
      if (a.type === 'SpreadElement') {
        const v = this.eval(a.argument, scope);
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
        return union(list.slice(0, 6).map((v) => this.callValue(v, self, args, node, name)));
      }
      case 'ext': return this.library.call(this, fn, args, node, name);
      case 'cls': return this.library.unknownCall(this, name, args, node);
      default:
    }
    return this.library.callUnknown(this, fn, args, node, name);
  }

  // target.key(...args)
  invoke(target, key, args, node, callee) {
    switch (target.k) {
      case 'un': {
        const list = target.vs.filter((v) => !(v.k === 'lit' && (v.v === undefined || v.v === null)));
        if (!list.length) return UNDEF;
        if (list.length === 1) return this.invoke(list[0], key, args, node, callee);
        return union(strongest(list, 8).map((v) => this.invoke(v, key, args, node, callee)));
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
      } else if (info.used > FUNCTION_STEPS) {
        this.unfinished(info);
        return this.notRun(fn, args, node);
      }
      if (info.near === Infinity && this.far >= FAR_DEPTH && info.cost > MEMO_COST) return this.notRun(fn, args, node);
    }
    const known = info && info.cost > MEMO_COST && !fn.node.generator && !ends ? this.describeCall(fn, self, args, Math.min(MEMO_SIZE, info.cost)) : null;
    if (known) {
      const earlier = (known.shared && this.world === this.baseWorld ? info.memo : null)?.get(known.key) ?? this.rootMemo.get(fn.node)?.get(known.key);
      if (earlier && this.canReuse(earlier, known)) return this.reuse(earlier, self, args);
    }
    if (info) info.evaluated = true;
    const began = nextSerial();
    const stepsBefore = this.steps;
    const sinksBefore = this.sinkLog.length;
    const touchesBefore = this.touchLog.length;
    const oldestBefore = this.oldest;
    this.oldest = Infinity;
    const oldestFactBefore = this.oldestFact;
    this.oldestFact = Infinity;
    const worldBefore = this.world;
    const writesBefore = this.writeLog.length;
    const isArrow = fn.node.type === 'ArrowFunctionExpression';
    const frame = {
      fn, info, file: fn.file, module: fn.module, up: this.frame, callNode: node, callFile: this.frame?.file,
      thisVal: isArrow ? fn.self ?? UNDEF : self ?? UNDEF,
      home: home ?? fn.cls ?? (isArrow ? fn.homeFrame : null),
      returns: [], exits: [], yields: fn.node.generator ? [] : null, args,
    };
    const savedFrame = this.frame;
    const savedLoops = this.loops;
    const savedExpr = this.exprDepth;
    const startFacts = this.facts;
    this.frame = frame;
    this.loops = [];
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
        const value = this.eval(fn.node.body, scope);
        frame.returns.push({ v: this.known(value), facts: this.facts });
      }
      if (frame.exits.length) this.absorb(frame.exits);
      const open = ends ? frame.returns.filter((r) => !ends(r)) : EMPTY;
      if (open.length) frame.returns = open;
      result = this.returned(frame, startFacts);
    } finally {
      this.frame = savedFrame;
      this.loops = savedLoops;
      this.depth--;
      this.far = farBefore;
      this.exprDepth = savedExpr;
      this.facts = startFacts;
      if (info) {
        info.cost = Math.max(info.cost, this.steps - stepsBefore);
        if (!active) info.used += this.steps - stepsBefore;
        if (this.sinkLog.length > sinksBefore) for (const s of this.sinkLog.slice(sinksBefore, sinksBefore + 40)) {
          const i = s.value.k === 'text' ? args.indexOf(s.value) : -1;
          if (i >= 0) (info.hands ??= new Map()).set(`${s.file}:${s.node.start}`, { i, sink: s });
        }
      }
      const oldest = this.oldest;
      this.oldest = Math.min(oldest, oldestBefore);
      const oldestFact = this.oldestFact;
      this.oldestFact = Math.min(oldestFact, oldestFactBefore);
      if (known && result) {
        const changed = this.touchLog.slice(touchesBefore).filter((v) => v.born < began);
        const pure = oldest >= began && !changed.length;
        const sinks = this.sinkLog.slice(sinksBefore);
        if (sinks.length <= 40) {
          // leans: a check from before the call decided something in it.
          const leans = oldestFact < began;
          const wrote = pure ? EMPTY : [...new Set(this.writeLog.slice(writesBefore))].filter((c) => c.born < began).map((c) => [c, c.v]);
          const entry = { self, args, value: frame.returns.length ? result.value : { k: 'never' }, after: result.after, pure, changed, ids: known.ids, sinks, root: this.root, facts: startFacts, at: nextSerial(), leans, oldestFact, wrote, world: worldBefore };
          const store = pure && known.shared && !leans && worldBefore === this.baseWorld ? (info.memo ??= new Map()) : this.memoOfRoot(fn.node);
          if (store.size < 60) store.set(known.key, entry);
        }
      }
    }
    if (result.after.length) this.addFacts(result.after);
    if (frame.yields) return arr([], union(frame.yields.length ? frame.yields : [UNDEF]));
    if (!frame.returns.length) return { k: 'never' };
    const { k } = result.value;
    if (k === 'text' || k === 'arr' || k === 'obj' || k === 'un') this.returnedText(result.value);
    return result.value;
  }

  // A function that is too far from SQL or too expensive: its result is something made from its arguments.
  notRun(fn, args, node) {
    this.skipped++;
    // A text that it hands to the database as it is gets there all the same.
    for (const { i, sink } of this.fnInfo.get(fn.node)?.hands?.values() ?? []) if (args[i]) this.report({ ...sink, value: args[i], params: null, frame: this.frame });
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
      switch (v.k) {
        case 'lit': out.push(v.v !== null && typeof v.v === 'object' ? `/${v.v.re}/${v.v.flags}` : `${typeof v.v}:${String(v.v)}`); return;
        case 'num':
          out.push('n');
          if (v.of || v.outside) add(v.of ?? v.outside, depth + 1);
          return;
        case 'bool': out.push(v.t.length || v.f.length ? 'b' + id(v) : 'b'); return;
        case 'unk':
          out.push('u' + (v.why ?? ''));
          if (v.owned) owned(v, depth);
          return;
        case 'src':
          out.push(`s${v.o}:${v.name}:${v.type ?? ''}:${v.through ?? ''}`);
          if (v.owned) owned(v, depth);
          return;
        case 'der':
          out.push(`d${v.via}:${v.mask ?? ''}:${v.doubled}(`);
          add(v.base, depth + 1);
          if (v.owned) owned(v, depth);
          return;
        case 'safe':
          v.check.sig ??= `c${v.check.form}:${v.check.shape ?? ''}:${v.check.mask ?? ''}:${v.check.words ?? ''}:${v.check.dash ?? ''}:${v.check.fixed ?? ''}:${v.check.weak ?? ''}:${v.check.why ?? ''}(`;
          out.push(v.check.sig);
          add(v.base, depth + 1);
          return;
        case 'text':
          parts(v.parts, depth);
          return;
        case 'un':
          out.push('|', String(v.vs.length));
          for (const x of v.vs) add(x, depth + 1);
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
            out.push(`[${v.items.length}:${v.loose ?? ''}`);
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
      out.push('t' + list.length);
      for (const p of list) {
        if (typeof p === 'string') out.push(p);
        else if (p instanceof Hole) add(p.value, depth + 1);
        else if (p && p.alt) for (const a of p.alt) parts(a, depth);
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
      if (a.kids && (b.k === 'src' || b.k === 'der' || b.k === 'unk')) for (const [k, x] of a.kids) pair(x, this.child(b, k), depth + 1);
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
      case 'un': return value.t || value.f ? { ...value, vs: value.vs.map(moved), t: facts(value.t ?? EMPTY), f: facts(value.f ?? EMPTY) } : value;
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

  report(sink) {
    const full = { ...sink, root: this.root };
    this.sinkLog.push(full);
    this.onSink(full);
  }

  factsSince(end, start) {
    const out = [];
    for (let f = end; f && f !== start && out.length < 200; f = f.next) out.push([f.v, f.check]);
    return out;
  }

  returned(frame, start) {
    const list = frame.returns.map((r) => ({ v: r.v, facts: this.factsSince(r.facts, start) }));
    if (!list.length) return { value: UNDEF, after: EMPTY };
    let after = list[0].facts;
    for (const r of list.slice(1)) after = meet(after, r.facts);
    const isBool = (v) => v.k === 'bool' || (v.k === 'lit' && (typeof v.v === 'boolean' || v.v === undefined || v.v === null)) || v.t;
    if (list.some((r) => r.v.k === 'bool' || (r.v.k === 'lit' && typeof r.v.v === 'boolean') || r.v.t) && list.every((r) => isBool(r.v))) {
      let t = null;
      let f = null;
      for (const r of list) {
        const inner = this.truth(r.v);
        if (r.v.k !== 'lit' || r.v.v) {
          const mine = [...r.facts, ...inner.t];
          t = t ? meet(t, mine) : mine;
        }
        if (r.v.k !== 'lit' || !r.v.v) {
          const mine = [...r.facts, ...inner.f];
          f = f ? meet(f, mine) : mine;
        }
      }
      if (list.length === 1 && !list[0].facts.length) return { value: list[0].v, after };
      return { value: bool(t ?? EMPTY, f ?? EMPTY), after };
    }
    let value = list[0].v;
    for (const r of list.slice(1)) value = join(value, r.v);
    return { value, after };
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
    const entered = this.library.entries.param(this, fn, param, index);
    if (entered) return entered;
    let p = param;
    if (p.type === 'TSParameterProperty') p = p.parameter;
    const fallback = p.type === 'AssignmentPattern' ? p.right : null;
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

  runEntry(root) {
    this.ran.add(root);
    if (root.layer) return this.library.entries.run(this, root);
    if (root.generic) return this.runGeneric(root.info);
    if (root.args) return this.runRoot(root.fn, root.args, { kind: root.kind });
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
    return [...this.ran].filter((root) => readers.has(root.info ?? this.fnInfo.get(root.fn.node))).sort((a, b) => this.inOrder(a, b));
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

  runRoot(fn, args, { self = null, generic = false, kind = 'function', run = null } = {}) {
    const saved = [this.facts, this.journal, this.baseJournal, this.turn, this.frame, this.depth, this.exprDepth, this.loops, this.rootSteps, this.root, this.rootBorn, this.world, this.writeLog];
    this.facts = null;
    this.journal = this.baseJournal = new Journal();
    this.depth = 0;
    this.exprDepth = 0;
    this.loops = [];
    this.rootSteps = 0;
    this.rootBorn = this.turn = nextSerial();
    this.loads = [];
    this.world = this.baseWorld;
    this.writeLog = [];
    this.root = { file: fn.file, fn, generic, kind, info: this.fnInfo.get(fn.node) };
    for (const info of this.cutIn.get(fn.node) ?? []) info.cutBy.delete(fn.node);
    this.cutIn.delete(fn.node);
    this.rootMemo = new Map();
    this.sinkLog = [];
    this.touchLog = [];
    this.ownCells = [];
    this.oldestFact = Infinity;
    this.frame = { fn: null, file: fn.file, module: fn.module, thisVal: UNDEF, returns: [], exits: [], yields: null, args: null };
    try {
      return run ? run() : this.call(fn, self ?? fn.self ?? UNDEF, args, fn.node, { generic });
    } catch (error) {
      if (error instanceof BudgetError) {
        this.wasCut = true;
        if (!this.trial) this.problems.set(fn.file, 'stopped_at_limit');
        if (this.steps > this.stepLimitAll) throw error;
      } else if (error instanceof RangeError) this.problems.set(fn.file, 'too_deep');
      else throw error;
      return UNDEF;
    } finally {
      // What a handler writes into module variables is not carried over to the next handler: again() shows it
      // to the functions that read them.
      // The variables of the functions that ran here keep their last value for the closures that go on living.
      for (const [cell, old] of this.journal) if (this.isShared(cell.born)) {
        cell.v = old;
        cell.wrote = nextSerial();
      }
      [this.facts, this.journal, this.baseJournal, this.turn, this.frame, this.depth, this.exprDepth, this.loops, this.rootSteps, this.root, this.rootBorn, this.world, this.writeLog] = saved;
      this.far = 0;
    }
  }

  runGeneric(info, { fn = info.closure, generic = true, kind = 'function' } = {}) {
    if (generic) this.ran.add((info.asRoot ??= { fn, args: null, kind, info, generic }));
    if (!fn) {
      const m = this.modules.get(info.file);
      fn = { k: 'fn', node: info.node, scope: m.scope, file: info.file, module: m, self: null, props: null, cls: null };
    }
    info.evaluated = info.generic = true;
    let self = fn.self;
    if (fn.cls && !self) self = this.genericInstanceSafely(fn.cls);
    const saved = this.frame;
    this.frame = { fn: null, file: info.file, module: fn.module, thisVal: UNDEF, returns: [], exits: [], yields: null, args: null };
    let args;
    try {
      args = fn.node.params.map((p, i) => this.genericParam(fn, p, i));
    } finally {
      this.frame = saved;
    }
    this.runRoot(fn, args, { self, generic, kind });
  }

  genericInstanceSafely(cls) {
    const saved = [this.facts, this.journal, this.frame, this.depth, this.exprDepth, this.loops, this.rootSteps, this.root];
    this.waiting.push(this.journal);
    this.facts = null;
    this.journal = null;
    this.loops = [];
    this.rootSteps = 0;
    this.depth = 0;
    this.exprDepth = 0;
    this.root = { file: cls.file, fn: cls.ctor, generic: true, kind: 'constructor' };
    this.frame = { fn: null, file: cls.file, module: cls.module, thisVal: UNDEF, returns: [], exits: [], yields: null, args: null };
    try {
      return this.genericInstance(cls);
    } catch (error) {
      if (error instanceof BudgetError && this.steps <= this.stepLimitAll) return this.genericInstances.get(cls);
      if (error instanceof RangeError) return this.genericInstances.get(cls);
      throw error;
    } finally {
      [this.facts, this.journal, this.frame, this.depth, this.exprDepth, this.loops, this.rootSteps, this.root] = saved;
      this.waiting.pop();
    }
  }
}

module.exports = { Analysis, BudgetError, labelOf, originOf, nameOf, unwrapNode, RANK, NUMERIC_CHECK, constantsCheck, REQUEST_NAME, holesOf, meet, Journal };
