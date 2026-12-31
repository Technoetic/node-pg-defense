'use strict';

// Statements that pick a row by an id from the request and do not name the column of the organisation, although the
// table has one: SELECT * FROM invoices WHERE id = $1. Whoever changes the number then sees the invoice of another
// customer. The value is bound, so nothing is wrong with the SQL text, and no rule about injection says a word.
//
// Whether such a row may be handed out is decided by the whole way of the request. So a statement counts only when
// nothing that ran for the same request looks at the organisation: no other statement about the same table, no
// comparison in the code, no function with the name of such a check. Policies of the database (row-level security)
// count for the whole table. What is left is a place to check and no warning: the code cannot say whether a table is
// shared on purpose.

const { Hole, OPEN_MARK } = require('./values.cjs');
const { originOf, nameOf, labelOf } = require('./interp.cjs');

const MAX_TEXT = 20_000; // characters of one statement in the code
const MAX_STATEMENTS = 400; // of one request
const MAX_NODES = 40_000; // of one function
const MAX_NAME = 200; // characters of a name that are looked at

// ----- reading SQL ---------------------------------------------------------------------------------------

const WORD = /[A-Za-z_\u0080-\uffff][\w$\u0080-\uffff]*/y;
const NUMBER = /\d[\w.]*/y;
const BLANK = /\s+/y;
const TAG = /\$(?:[A-Za-z_]\w{0,60})?\$/y;
const NAMED = /\$(?:\{\s{0,9}([\w$.]{1,80})[^{}]{0,40}\}|\(\s{0,9}([\w$.]{1,80})[^()]{0,40}\)|<\s{0,9}([\w$.]{1,80})[^<>]{0,40}>|\[\s{0,9}([\w$.]{1,80})[^[\]]{0,40}\]|\/\s{0,9}([\w$.]{1,80})[^/]{0,40}\/)/y;

// The words, values and signs of a text, each with its depth of brackets. A name keeps its last part: b.name of a.b.name.
function* tokensOf(text) {
  let depth = 0;
  let marks = 0; // ? marks and holes so far
  let holes = 0;
  const at = (re, i) => {
    re.lastIndex = i;
    return re.exec(text);
  };
  for (let i = 0; i < text.length; ) {
    const c = text[i];
    let m;
    if ((m = at(BLANK, i))) i += m[0].length;
    else if (c === '-' && text[i + 1] === '-') {
      const end = text.indexOf('\n', i);
      i = end < 0 ? text.length : end;
    } else if (c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      i = end < 0 ? text.length : end + 2;
    } else if (c === "'") {
      let end = i + 1;
      while (end < text.length && (text[end] !== "'" || text[end + 1] === "'")) end += text[end] === "'" ? 2 : 1;
      yield { t: 'text', v: text.slice(i + 1, end), depth };
      i = end + 1;
    } else if (c === '"') {
      const end = text.indexOf('"', i + 1);
      const v = text.slice(i + 1, end < 0 ? text.length : end);
      yield { t: 'word', v: v.toLowerCase(), quoted: true, depth };
      i = end < 0 ? text.length : end + 1;
    } else if (c === '$' && /\d/.test(text[i + 1] ?? '')) {
      m = at(NUMBER, i + 1);
      yield { t: 'value', mark: parseInt(m[0], 10) - 1, depth };
      i += 1 + m[0].length;
    } else if (c === '$' && text[i + 1] === OPEN_MARK) {
      holes++;
      yield { t: 'value', mark: null, depth };
      i += 2;
    } else if (c === '$' && (m = at(NAMED, i))) {
      yield { t: 'value', key: m[1] ?? m[2] ?? m[3] ?? m[4] ?? m[5], depth };
      i += m[0].length;
    } else if (c === '$' && (m = at(TAG, i))) {
      const end = text.indexOf(m[0], i + m[0].length);
      yield { t: 'text', v: text.slice(i + m[0].length, end < 0 ? text.length : end), depth };
      i = end < 0 ? text.length : end + m[0].length;
    } else if (c === OPEN_MARK) {
      yield { t: 'value', hole: holes++, depth };
      i++;
    } else if (c === '?') {
      yield { t: 'value', mark: marks++, depth };
      i++;
    } else if (c === ':' && text[i + 1] === ':') {
      // A cast says nothing about the value.
      m = at(WORD, i + 2);
      i += 2 + (m ? m[0].length : 0);
      if (text.startsWith('[]', i)) i += 2;
    } else if (c === ':' && (m = at(WORD, i + 1))) {
      yield { t: 'value', key: m[0], depth };
      i += 1 + m[0].length;
    } else if ((m = at(WORD, i))) {
      yield { t: 'word', v: m[0].toLowerCase(), depth };
      i += m[0].length;
    } else if ((m = at(NUMBER, i))) {
      yield { t: 'number', v: m[0], depth };
      i += m[0].length;
    } else {
      if (c === ')') depth--;
      yield { t: 'sign', v: c, depth };
      if (c === '(') depth++;
      i++;
    }
  }
}

// schema.table and alias.column as one name.
function joined(tokens) {
  const out = [];
  for (const token of tokens) {
    const dot = out[out.length - 1];
    const owner = out[out.length - 2];
    if (token.t === 'word' && dot?.t === 'sign' && dot.v === '.' && owner?.t === 'word') {
      out.splice(-2, 2, { ...token, of: owner.v });
    } else out.push(token);
  }
  return out;
}

const isWord = (token, ...words) => token?.t === 'word' && !token.quoted && !token.of && words.includes(token.v);
const isSign = (token, sign) => token?.t === 'sign' && token.v === sign;
const AFTER_WHERE = ['returning', 'order', 'limit', 'group', 'for', 'offset', 'union', 'intersect', 'except', 'having', 'window', 'fetch'];
const NO_ALIAS = new Set(['where', 'set', 'join', 'inner', 'left', 'right', 'full', 'cross', 'natural', 'on', 'using', 'lateral', 'only', 'tablesample', ...AFTER_WHERE]);

// The tables of a list: FROM invoices i JOIN orgs AS o ON ...
function tablesIn(list) {
  const tables = new Map(); // alias or name -> name
  let main = null;
  let expects = true;
  const depth = list[0]?.depth ?? 0;
  for (let i = 0; i < list.length; i++) {
    const token = list[i];
    if (token.depth !== depth) continue;
    if (isWord(token, 'join') || isSign(token, ',')) expects = true;
    else if (isWord(token, 'only', 'lateral')) continue;
    else if (expects && token.t === 'word') {
      expects = false;
      let next = i + 1;
      if (isSign(list[next], '(')) continue; // a function
      if (isWord(list[next], 'as')) next++;
      const alias = list[next]?.t === 'word' && !list[next].of && !NO_ALIAS.has(list[next].v) ? list[next].v : null;
      main ??= token.v;
      tables.set(token.v, token.v);
      if (alias) tables.set(alias, token.v);
    } else if (expects) expects = false; // a subquery or a value: no table by name
  }
  return { main, tables };
}

// A condition without the brackets around it.
function bare(list) {
  for (let i = 0; i < 9 && isSign(list[0], '(') && isSign(list[list.length - 1], ')'); i++) {
    const { depth } = list[0];
    if (list.findIndex((x) => x.depth === depth && isSign(x, ')')) !== list.length - 1) break;
    list = list.slice(1, -1);
  }
  return list;
}

function split(list, word) {
  const out = [[]];
  const depth = list[0]?.depth ?? 0;
  for (const token of list) {
    if (token.depth === depth && isWord(token, word)) out.push([]);
    else out[out.length - 1].push(token);
  }
  return out;
}

// column = value, value = column, column = ANY(value), column IN (value, ...); null: another condition
function equality(list) {
  const [a, b, ...rest] = bare(list);
  if (a?.t === 'value' && isSign(b, '=') && rest.length === 1 && rest[0].t === 'word') return { column: rest[0], values: [a] };
  if (a?.t !== 'word') return null;
  if (isSign(b, '=')) {
    if (rest.length === 1 && rest[0].t === 'value') return { column: a, values: [rest[0]] };
    if (isWord(rest[0], 'any', 'cast') && isSign(rest[1], '(') && rest[2]?.t === 'value') return { column: a, values: [rest[2]] };
  }
  if (isWord(b, 'in') && isSign(rest[0], '(') && rest.slice(1, -1).every((x) => x.t === 'value' || isSign(x, ','))) return { column: a, values: rest.filter((x) => x.t === 'value') };
  return null;
}

// What a statement does with its rows. null: nothing that is read here.
//   conditions: those that every row has to meet; open: a part of the condition is not known
//   named: the columns that decide which rows are taken, wherever they stand; shown: the columns that are read
function readStatement(text) {
  if (text.length > MAX_TEXT) return null;
  const tokens = joined(tokensOf(text));
  const [first] = tokens;
  if (!isWord(first, 'select', 'update', 'delete', 'insert')) return null;
  const find = (from, ...words) => tokens.findIndex((x, i) => i >= from && x.depth === 0 && isWord(x, ...words));
  const end = tokens.findIndex((x) => isSign(x, ';'));
  if (end >= 0) tokens.length = end;
  if (first.v === 'insert') {
    const table = tokens[2]?.t === 'word' ? tokens[2].v : null;
    const open = tokens.findIndex((x) => isSign(x, '('));
    const columns = [];
    if (open > 0 && open <= 5) for (let i = open + 1; i < tokens.length && tokens[i].depth > 0; i++) if (tokens[i].t === 'word') columns.push(tokens[i].v);
    const select = find(3, 'select');
    if (!table || select < 0) return table ? { verb: 'insert', table, columns } : null;
    // INSERT INTO invoices (...) SELECT ... FROM invoices WHERE id = $1 copies a row.
    const copied = readTokens(tokens.slice(select));
    return { ...copied, verb: 'insert', into: table, columns };
  }
  return readTokens(tokens);
}

function readTokens(tokens) {
  const [first] = tokens;
  const find = (from, ...words) => tokens.findIndex((x, i) => i >= from && x.depth === 0 && isWord(x, ...words));
  const where = find(1, 'where');
  const from = first.v === 'update' ? 1 : find(1, 'from') + 1;
  if (!from) return null;
  const set = first.v === 'update' ? find(1, 'set') : -1;
  const stop = where < 0 ? find(from, ...AFTER_WHERE) : where;
  const last = stop < 0 ? tokens.length : stop;
  const { main, tables } = tablesIn(tokens.slice(from, set > 0 ? set : last));
  if (!main) return null;
  if (set > 0) {
    const more = find(set, 'from');
    if (more > 0 && more < last) for (const [alias, table] of tablesIn(tokens.slice(more + 1, last)).tables) tables.set(alias, table);
  }
  const shown = first.v === 'select' ? tokens.slice(1, from - 1) : [];
  const after = where < 0 ? -1 : find(where, ...AFTER_WHERE);
  const condition = where < 0 ? [] : tokens.slice(where + 1, after < 0 ? undefined : after);
  const parts = split(condition, 'and');
  const conditions = parts.map(equality);
  // A list of columns behind SET can be put together by the code. A condition cannot, or nobody knows what it says.
  const isValue = (x, i, list) => x.t === 'value' && (x.hole === undefined || /^[=<>(,]$/.test(list[i - 1]?.v ?? '') || isWord(list[i - 1], 'like', 'ilike', 'any', 'and', 'between'));
  const named = new Set([...tokens.slice(from, set > 0 ? set : last), ...condition].filter((x) => x.t === 'word').map((x) => x.v));
  return {
    verb: first.v, table: main, tables, conditions, named,
    others: parts.filter((_, i) => !conditions[i]),
    either: split(condition, 'or').length > 1,
    open: condition.some((x, i, list) => x.t === 'value' && !isValue(x, i, list)) || tokens.slice(from, set > 0 ? set : last).some((x) => x.hole !== undefined),
    shown: shown.filter((x) => x.t === 'word').map((x) => x.v),
    all: shown.some((x) => isSign(x, '*')),
    number: shown.length === 1 && shown[0].t === 'number',
  };
}

// ----- the tables of the app -----------------------------------------------------------------------------

// Names of a column that says by themselves to which customer a row belongs. Any other name, such as account_id or
// carrier_id, is learned from the app: it compares the column with the field of that name of the signed-in user.
const CERTAIN = /^(?:(?:org|organi[sz]ation|tenant|workspace)_?(?:id|uuid|guid|key|slug|code)|tenant)$/;
// What a signed-in user has besides a customer.
const OWN = /^(?:id|uuid|guid|uid|(?:user|member|owner|author|creator|person|employee|staff|manager|session|role|plan|parent|device|profile|department|country|language|locale|time_?zone|status|type|created_?by|updated_?by)(?:_?(?:id|uuid|name))?|e?mail|name|login|token|phone)$/i;
// The end of a name that points to something. A name such as tenant_id counts for more: a teacher is compared with a class
// more often than with the school.
const NAMES = /(?:id|uuid|guid|key|slug|code)$|^(?:tenant|company|customer|account)$/i;
const MORE = 10;
const plain = (name) => name.replace(/_/g, '').toLowerCase();
// The tables in which an app keeps who is signed in.
const PEOPLE = /(?:^|_)(?:users?|members?|memberships?|sessions?|accounts?|tokens?|api_?keys?|keys|staff|employees?|profiles?|people|persons?|logins?|agents?|admins?)$/;

class Schema {
  constructor() {
    this.columns = new Map(); // table -> its columns
    this.guarded = new Set(); // tables with row-level security
    this.guardsAll = false;
  }

  add(table, column) {
    const list = this.columns.get(table) ?? this.columns.set(table, new Set()).get(table);
    list.add(column);
  }

  // CREATE TABLE, ALTER TABLE ... ADD COLUMN and ALTER TABLE ... ENABLE ROW LEVEL SECURITY
  read(text) {
    let list = [];
    const take = () => {
      this.statement(list);
      list = [];
    };
    for (const token of joined(tokensOf(text))) {
      if (token.t === 'text' && /enable\s+row\s+level\s+security/i.test(token.v)) this.guardsAll = true;
      if (isSign(token, ';')) take();
      else if (list.length < 5_000) list.push(token);
    }
    take();
  }

  statement(list) {
    const at = list.findIndex((x) => isWord(x, 'table'));
    if (at < 1 || at > 4 || !isWord(list[0], 'create', 'alter')) return;
    let i = at + 1;
    while (isWord(list[i], 'if', 'not', 'exists', 'only')) i++;
    const table = list[i]?.t === 'word' ? list[i].v : null;
    if (!table) return;
    if (isWord(list[0], 'create')) {
      const depth = list[i + 1]?.depth;
      if (!isSign(list[i + 1], '(')) return;
      for (let k = i + 1; k < list.length; k++) {
        if (list[k].depth === depth && isSign(list[k], ')')) break;
        if ((k === i + 1 || (isSign(list[k], ',') && list[k].depth === depth + 1)) && list[k + 1]?.t === 'word') this.add(table, list[k + 1].v);
      }
      return;
    }
    for (let k = i + 1; k < list.length; k++) {
      if (isWord(list[k], 'enable', 'force') && isWord(list[k + 1], 'row')) this.guarded.add(table);
      if (!isWord(list[k], 'add')) continue;
      let next = k + 1;
      while (isWord(list[next], 'column', 'if', 'not', 'exists')) next++;
      if (list[next]?.t === 'word') this.add(table, list[next].v);
    }
  }
}

// ----- what the code does with the organisation ----------------------------------------------------------

const FUNCTION = /^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|ObjectMethod|ClassMethod|ClassPrivateMethod)$/;
const COMPARES = new Set(['===', '!==', '==', '!=']);
// assertSameTenant(), canAccess(), requireOwnership(), checkInvoiceAccess()
const CHECK_NAME = /^(?:(?:assert|check|ensure|verify|require|can|has|is|must|may|authori[sz]e|guard|enforce|validate)[A-Za-z]*(?:Access|Own(?:s|er|ed|ership)?|Permi(?:t|tted|ssions?)|Belong(?:s|sTo)?|Tenant|Org|Organi[sz]ation|Workspace|Company|Member(?:ship)?|Allowed|Scope)\w*|(?:is|has)?(?:same|belongs?|owns?|owned|match(?:es)?)[A-Za-z]*(?:Tenant|Org|Organi[sz]ation|Workspace|Company|Account|Customer|Client|Team|Scope|Owner)\w*|(?:tenant|org|organi[sz]ation|workspace|company|account)(?:Match|Owns|Owned|Allows)\w*|authori[sz]e\w*|can(?:View|Read|Edit|Update|Delete|See|Manage|Access)\w*)$/;
// Work for the staff of the provider, who see all customers.
const PROVIDER = /(?:super[-_]?(?:admin|user)|(?:platform|system|global|internal|site|root)[-_]?(?:admin|operator|staff|user)|is[-_]?staff|back[-_]?office|\bops[-_]?(?:auth|users?|roles?|staff|admin))/i;

// A link that the app signed: verifyLink(id, expires, signature)
const SIGNED = /verif|sign(?:ed|ature)/i;
// Code that asks who sent the request.
const IDENTITY = /^(?:(?:current|auth|req|signedIn)?_?user(?:_?id)?|session|auth|authorization|viewer|member|principal)$/i;
// id of req.user.id and of row['id'], or null
function nameIn(node) {
  let name = null;
  if (node?.type === 'Identifier') ({ name } = node);
  else if (/MemberExpression$/.test(node?.type ?? '')) name = node.computed ? node.property.value : node.property.name;
  return typeof name === 'string' && name.length <= MAX_NAME ? name : null;
}
// What is compared or handed over, without what turns it into a text or a number.

function inner(node) {
  while (node && /^(?:TS(?:As|NonNull|Satisfies|TypeAssertion)\w*|ParenthesizedExpression|ChainExpression|AwaitExpression)$/.test(node.type)) node = node.expression ?? node.argument;
  if (node?.type === 'CallExpression' && node.arguments.length === 1 && /^(?:String|Number|BigInt|parseInt)$/.test(node.callee.name ?? '')) return inner(node.arguments[0]);
  if (node?.type === 'CallExpression' && !node.arguments.length && /^(?:toString|toLowerCase)$/.test(node.callee.property?.name ?? '')) return inner(node.callee.object);
  return node;
}
// row.uploaded_by !== req.user.id
const isPerson = (node) =>
  (node?.type === 'Identifier' && /^(?:current|auth)?user_?id$/i.test(node.name)) ||
  (/^(?:id|user_?id)$/i.test(nameIn(node) ?? '') && /user$|session|viewer|principal|auth|^me$/i.test(nameIn(inner(node.object)) ?? ''));
const isField = (node) => /MemberExpression$/.test(node?.type ?? '') && !isPerson(node) && !/^(?:params|query|body)$/.test(nameIn(inner(node.object)) ?? '');
const isConstant = (node) => !node || node.type === 'UnaryExpression' || (/Literal$/.test(node.type) && node.type !== 'TemplateLiteral') || (node.type === 'Identifier' && node.name === 'undefined');

// What a function does to find out who may have a row. What a function inside it does belongs to that one.
//   compares: the names that it compares with something that is not a constant; signed: those that a signature covers
//   checks: it calls a check by name or asks whether the row is the user's own; provider: it is for the staff of the
//   provider; asks: it asks who sent the request
const seenIn = new WeakMap();
function habitsOf(fn) {
  const known = seenIn.get(fn);
  if (known) return known;
  const out = { compares: new Set(), signed: new Set(), checks: false, provider: false, asks: false };
  seenIn.set(fn, out);
  const stack = [...fn.params, fn.body];
  for (let n = 0; stack.length && n < MAX_NODES; n++) {
    const node = stack.pop();
    if (!node || FUNCTION.test(node.type)) continue;
    if (node.type === 'BinaryExpression' && COMPARES.has(node.operator)) {
      const [a, b] = [inner(node.left), inner(node.right)];
      if (!isConstant(a) && !isConstant(b)) for (const name of [nameIn(a), nameIn(b)]) if (name) out.compares.add(plain(name));
      if ((isPerson(a) && isField(b)) || (isPerson(b) && isField(a))) out.checks = true;
    } else if (/CallExpression$/.test(node.type)) {
      const name = nameIn(node.callee) ?? '';
      if (node.arguments.length && CHECK_NAME.test(name)) out.checks = true;
      if (node.arguments.length > 1 && SIGNED.test(name)) for (const x of node.arguments) if (nameIn(inner(x))) out.signed.add(plain(nameIn(inner(x))));
      if (/^(?:includes|has|equals|isEqual|some|every)$/.test(name)) for (const x of node.arguments) if (nameIn(inner(x))) out.compares.add(plain(nameIn(inner(x))));
    } else {
      const word = node.type === 'StringLiteral' ? node.value : node.type === 'Identifier' ? node.name : '';
      if (word && word.length <= MAX_NAME) {
        if (PROVIDER.test(word)) out.provider = true;
        if (IDENTITY.test(word)) out.asks = true;
      }
    }
    stack.push(...childrenOf(node));
  }
  return out;
}

// ----- the places ----------------------------------------------------------------------------------------

const ROW_ID = /^(?:id|uuid|guid|uid|pk|public_?id|external_?id)$/;
const LINK = /^\w+_?id$/i;
const singular = (table) => (/ies$/.test(table) ? table.slice(0, -3) + 'y' : /(?:ss|x|ch|sh)es$/.test(table) ? table.slice(0, -2) : table.replace(/s$/, ''));
const isIdOf = (column, table) => ROW_ID.test(column) || plain(column) === plain(singular(table)) + 'id' || plain(column) === plain(table) + 'id';
// A value that only the owner of the row knows, or a sign that the row is for everybody.
const SECRET = /token|secret|hash|password|signature|nonce|otp|api_?key|share|invite/;
const SHARED = /^(?:is_?)?(?:public|published|shared|global|system|template|default)\w*$|^visibility$/;
const SENT_BY_CLIENT = /(?:^|\.)(?:headers?|cookies?|signedCookies|authorization)\b/i;
// user.companyId, where nobody saw who made the user
const SIGNED_IN = /(?:^|\.)(?:(?:current|auth|signed_?in)?_?(?:user|member|account|session|viewer|principal|identity|actor|claims|auth))\.\w+$/i;
// req.clerk.merchant_id, as the code says it: what a tag of a driver returns has no origin
const FIELD_OF_USER = /^(?:req|request|ctx|context|c)\.(?!(?:params|query|body|headers|cookies)\b)\w+(?:\.\w+)+$/;
const MADE = /\(\)\W{1,9}\w|(?:key|token|id)(?:\[\w{0,40}\])?\.\w/i;
const PUBLIC_PATH = /(?:^|\/)(?:public|open|click|track(?:ing)?|pixel|unsubscribe|embed|shared?|widgets?)(?:\/|$)/i;
const PROVIDER_PATH = /(?:^|\/)(?:internal|super-?admin|back-?office|staff|platform|_internal|cron|webhooks?|hooks)(?:\/|$)/i;

function throughOf(v) {
  for (let i = 0; v && i < 12; i++) {
    if (v.through) return v.through;
    v = v.k === 'num' ? v.of : v.base;
  }
  return null;
}

// The app tells the database for whom it asks: SELECT set_config('app.org_id', $1, true), SET search_path TO <a value>.
// Settings such as statement_timeout have no dot in their name.
const CHOOSES = /\bset_config\s{0,9}\(\s{0,9}(?:'[^'.]{1,80}\.|[$?:\u0001])|\bset\s{1,9}(?:local\s{1,9}|session\s{1,9})?(?:[a-z_]\w{0,80}\.[a-z_]|(?:search_path|role)\s{0,9}(?:=|\bto\b)?\s{0,9}["']?\u0001)|\bset_(?:tenant|org\w{0,40})\s{0,9}\(/i;

class RowScope {
  constructor(analysis, passed) {
    this.analysis = analysis;
    this.passed = passed; // the value that stands for a mark, see Sites
    this.schema = new Schema();
    this.known = new Map(); // text -> statement
    this.root = null; // the request that is running
    this.list = [];
    this.evidence = []; // column and the table that the value was read from, for each comparison with a field of the same name
    this.people = new Set(); // tables that were read with a token, a cookie or the session: they say who is signed in
    this.scoped = new Map(); // table -> column -> where a statement uses it
    this.runs = new Map(); // place -> handler -> { route, open }
    this.open = false; // the app chooses the organisation for the whole connection
  }

  // sink: a call with its text and values, as for the list. holes: the values of a tagged template.
  add(sink) {
    const { value, raw, params, holes = null, file, node, root } = sink;
    for (const v of (raw ?? value).k === 'un' ? (raw ?? value).vs : [raw ?? value]) {
      const { text, values, more } = holes ? { text: value, values: holes, more: '' } : flatten(v);
      if (!text) continue;
      let statement = this.known.get(text);
      if (statement === undefined) {
        statement = this.read(text);
        if (this.known.size < 20_000) this.known.set(text, statement);
      }
      if (!statement) continue;
      if (statement.verb === 'insert') for (const column of statement.columns) this.schema.add(statement.into ?? statement.table, column);
      if (!statement.conditions) continue;
      const item = { statement, more: more.toLowerCase(), ...(holes ? { file, line: node.start } : placeOf(this.analysis, sink)), conditions: [] };
      const valuesOf = (x) => (x.hole !== undefined ? [values[x.hole]] : x.mark === null ? this.counted(params) : this.valuesAt(params, x));
      item.others = statement.others.map((list) => ({ list, values: list.filter((x) => x.t === 'value').flatMap(valuesOf) }));
      for (const c of statement.conditions) if (c) item.conditions.push({ column: c.column.v, table: this.tableOf(statement, c.column), values: c.values.flatMap(valuesOf), marks: c.values });
      for (const c of item.conditions) {
        this.schema.add(c.table, c.column);
        if (c.values.some((v) => (OWN.test(c.column) || SECRET.test(c.column) ? isFromSession(v) : isHeader(v)))) this.people.add(c.table);
        if (OWN.test(c.column) || !NAMES.test(c.column)) continue;
        for (const v of c.values.flatMap(variants)) if (v && plain(lastName(v)) === plain(c.column)) this.evidence.push([c.column, isFromSession(v) ? null : originOf(v) === 'stored' ? rowOf(v) ?? '' : '']);
        if (holes && c.marks.some((x) => FIELD_OF_USER.test(labelOf(sink.labels[x.hole]) ?? '') && plain(labelOf(sink.labels[x.hole]).split('.').pop()) === plain(c.column))) this.evidence.push([c.column, null]);
        const of = this.scoped.get(c.table) ?? this.scoped.set(c.table, new Map()).get(c.table);
        if (!of.has(c.column)) of.set(c.column, { file: item.file, line: item.line });
      }
      if (root !== this.root) {
        this.root = root;
        this.list = [];
      }
      if (this.list.length < MAX_STATEMENTS) this.list.push(item);
    }
  }

  read(text) {
    if (/^\s*(?:create|alter)\b/i.test(text)) this.schema.read(text);
    if (CHOOSES.test(text)) this.open = true;
    return readStatement(text);
  }

  tableOf(statement, column) {
    return (column.of && statement.tables.get(column.of)) || (column.of ?? statement.table);
  }

  // The list of values can be another one on each way.
  valuesAt(params, { mark, key }) {
    const lists = params?.k === 'un' ? params.vs.filter((v) => v.k === 'arr' || v.k === 'obj' || v.k === 'src' || v.k === 'der') : [params];
    return lists.map((v) => this.passed(v, { mark: key === undefined ? mark : NaN, key }));
  }

  // $${n}: which value it takes is counted by the code. The ones with the name of an id can be meant.
  counted(params) {
    if (params?.k !== 'arr') return [null];
    const list = [...params.items, params.rest].flatMap(variants).filter(Boolean);
    const ids = list.filter((v) => /(?:^|[._])\w*id$/i.test(nameOf(v) ?? ''));
    return ids.length ? ids : [null];
  }

  // A request has run to its end. What ran for it is marked in the functions.
  finishRoot(root) {
    if (this.root !== root) return;
    const list = this.list;
    this.root = null;
    this.list = [];
    const picks = list.filter((item) => this.picks(item));
    if (!picks.length) return;
    const ran = [...this.analysis.fnInfo.values()].filter((info) => info.root === root);
    const habits = ran.map((info) => habitsOf(info.node));
    const compares = new Set(habits.flatMap((h) => [...h.compares]));
    const { way } = root;
    // Only the route of a web request that was seen with everything in front of it says that nothing looks at the
    // organisation. What stands in front of a listener, a procedure or a resolver is not known.
    const isWhole = Boolean(way?.isWhole) && !this.analysis.cutIn.has(root.fn.node);
    const signed = new Set(habits.flatMap((h) => [...h.signed]));
    // A form or a link in a mail is open to everybody, and nothing there asks who sent the request.
    const isPublic = way?.paths?.some((p) => PUBLIC_PATH.test(p)) && !habits.some((h) => h.asks);
    const free = isPublic || habits.some((h) => h.checks || h.provider) || ran.some((info) => PROVIDER.test(info.name ?? '')) || Boolean(way?.paths?.some((p) => PROVIDER_PATH.test(p)));
    for (const item of picks) {
      const key = `${item.file}:${item.line}`;
      const place = this.runs.get(key) ?? this.runs.set(key, { item, by: new Map() }).get(key);
      const run = { route: Boolean(way?.isRoute), isWhole, free, compares, signed, list };
      const handler = root.fn?.node ?? root;
      if (!place.by.has(handler)) place.by.set(handler, []);
      if (place.by.get(handler).length < 12) place.by.get(handler).push(run);
    }
  }

  // Rows by an id from the request, and no other condition that somebody else could not meet: the conditions with such
  // an id, or null.
  picks({ statement: s, conditions, others }) {
    if (s.either || s.open || s.number) return null;
    const ids = conditions.filter((c) => (isIdOf(c.column, c.table) || LINK.test(c.column)) && c.values.some(isChosen));
    if (!ids.length) return null;
    if (others.some(({ list, values }) => values.some((v) => !isFree(v)) || list.some((x) => x.t === 'word' && (isWord(x, 'select', 'exists', 'current_setting') || SHARED.test(x.v) || (values.length && SECRET.test(x.v)))))) return null;
    for (const c of conditions) if (!ids.includes(c) && (SECRET.test(c.column) || !c.values.every(isFree))) return null;
    return ids;
  }

  // An app has one name for its customers. It is the one that it compares most often with the signed-in user: where teams
  // belong to an organisation and everything else belongs to a team, that is the team.
  get customer() {
    if (this.chosen !== undefined) return this.chosen;
    const uses = new Map();
    for (const [column, table] of this.evidence) if (table === null || this.people.has(table) || PEOPLE.test(table)) uses.set(plain(column), (uses.get(plain(column)) ?? 0) + (CERTAIN.test(column) ? MORE : 1));
    const [most] = [...uses].sort((a, b) => b[1] - a[1]);
    return (this.chosen = most?.[0] ?? null);
  }

  // The column that says to whom a row of this table belongs, or null.
  columnOf(table) {
    const { customer } = this;
    return [...(this.schema.columns.get(table) ?? [])].find((c) => (customer ? plain(c) === customer : CERTAIN.test(c)) && !isIdOf(c, table)) ?? null;
  }

  // The table that a column such as project_id points to, or null.
  linked(column) {
    if (!LINK.test(column)) return null;
    if (!this.names) this.names = new Map([...this.schema.columns.keys()].map((table) => [plain(singular(table)), table]));
    return this.names.get(plain(column).replace(/id$/, '')) ?? null;
  }

  // To whom the rows of a table belong: { column }, or { column, through, link } when the row of another table says it, as
  // for the cards of a list of a board. The one who wrote a row is no such table.
  ownerOf(table, above = []) {
    const column = this.columnOf(table);
    if (column) return { column, through: null, link: null };
    for (const link of above.length < 3 ? this.schema.columns.get(table) ?? [] : []) {
      const through = this.linked(link);
      if (!through || through === table || above.includes(through) || (this.people.size ? this.people.has(through) : PEOPLE.test(through))) continue;
      const owner = this.ownerOf(through, [...above, table]);
      if (owner) return { column: owner.column, through: owner.through ?? through, link };
    }
    return null;
  }

  finish(files) {
    for (const f of files) if (/\.sql$/i.test(f.path)) this.schema.read(f.text);
    // Row-level security that some file sets up covers the tables that it names. When no file does, it can cover all.
    if (this.schema.guardsAll || (this.open && !this.schema.guarded.size)) return [];
    const out = [];
    for (const { item, by } of this.runs.values()) {
      const place = this.judge(item, by);
      if (place) out.push(place);
    }
    return out.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  }

  judge(item, by) {
    const { statement } = item;
    // The row itself comes first, then the one that it hangs on, then the rows that hang on something shared.
    const ids = this.picks(item);
    if (ids.some((c) => plain(c.column) === this.customer || CERTAIN.test(c.column))) return null; // it asks for a customer
    const picked = ids.map((id) => {
      const own = isIdOf(id.column, id.table);
      const table = own ? id.table : [this.linked(id.column), id.table].find((t) => t && this.ownerOf(t));
      return { id, own, table, owner: table && this.ownerOf(table) };
    });
    const target = picked.find((p) => p.own) ?? picked.find((p) => p.owner);
    if (!target?.owner) return null;
    const { column } = target.owner;
    const isNamed = (s) => [...s.statement.named].some((c) => plain(c) === plain(column) || CERTAIN.test(c)) || s.more.includes(column);
    if (isNamed(item)) return null;
    if ([...statement.tables.values(), target.table].some((t) => this.schema.guarded.has(t))) return null;
    if (statement.shown.length && !statement.all && statement.shown.every((c) => CERTAIN.test(c) || plain(c) === plain(column))) return null;
    // if (req.params.id !== req.user.id): what the client chose is compared itself
    const chosen = new Set(ids.flatMap((c) => c.values.filter(isChosen)).map((v) => plain(lastName(v))).filter(Boolean));
    const names = new Set(ids.flatMap((c) => c.values.filter(isChosen)).map((v) => nameOf(v)));
    // A comparison in the code with the customer, with what links the row to one, or with the id itself.
    const decides = (name) => name === plain(column) || CERTAIN.test(name) || name === plain(target.owner.link ?? column) || chosen.has(name);
    const settled = (run) =>
      run.free ||
      [...run.signed].some((name) => chosen.has(name)) ||
      [...run.compares].some(decides) ||
      run.list.some((s) => s !== item && ((isNamed(s) && picked.some(({ table }) => table && this.settles(s, table, column))) || this.keepsOut(s, names, isNamed)));
    // A way through the app where nothing keeps strangers out. A handler that runs without a route in front of it
    // counts only when no route leads to the statement.
    const handlers = [...by.values()];
    const routes = handlers.filter((runs) => runs.some((r) => r.route));
    if (!(routes.length ? routes : handlers).some((runs) => !runs.some((run) => !run.isWhole || settled(run)))) return null;
    const example = this.scoped.get(target.table)?.get(column) ?? this.scoped.get(target.owner.through)?.get(column) ?? [...this.scoped.values()].map((m) => m.get(column)).find(Boolean) ?? null;
    return { file: item.file, line: item.line, verb: statement.verb, table: target.table, column, through: target.owner.through, value: nameOf(target.id.values.find(isChosen)) ?? 'a value from the request', example };
  }

  // The same id was looked up together with the customer or with the signed-in user, in whatever table.
  keepsOut(s, names, isNamed) {
    const isSame = (c) => (ROW_ID.test(c.column) || LINK.test(c.column)) && c.values.some((v) => isChosen(v) && names.has(nameOf(v)));
    if (s.statement.either || !s.conditions.some(isSame)) return false;
    const isUser = (v) => isFromSession(v) || (originOf(v) === 'stored' && (this.people.has(rowOf(v)) || PEOPLE.test(rowOf(v) ?? '')));
    return isNamed(s) || s.conditions.some((c) => c.values.flatMap(variants).some((v) => v && isUser(v)));
  }

  // Another statement of the same request that asks for the organisation: of the same table, or with what its row says.
  settles(s, table, column) {
    if ([...s.statement.tables.values()].includes(table)) return true;
    return s.conditions.some((c) => (plain(c.column) === plain(column) || isIdOf(c.column, c.table)) && c.values.some((v) => rowOf(v) === table));
  }
}

// The table that a value was read from, or null.
function rowOf(v) {
  for (let i = 0; v && i < 60; i++) {
    if (v.table) return v.table;
    v = v.k === 'num' ? v.of : v.base ?? v.up;
  }
  return null;
}
const lastName = (v) => /[\w$]*$/.exec((nameOf(v) ?? '').slice(-MAX_NAME).replace(/\(\)$|\[\w*\]$/, ''))[0];
const variants = (v) => (v?.k === 'un' ? v.vs : [v]);
const isHeader = (v) => Boolean(v) && originOf(v) === 'request' && SENT_BY_CLIENT.test(nameOf(v) ?? '');
// What only a signed-in user brings along: the session, a header or a cookie, or what a function made of one of them.
const isFromSession = (v) => {
  if (!v) return false;
  const origin = originOf(v);
  if ((origin === 'param' || origin === 'unknown') && SIGNED_IN.test(nameOf(v) ?? '')) return true;
  return origin === 'session' || (origin === 'request' && (SENT_BY_CLIENT.test(nameOf(v) ?? '') || Boolean(throughOf(v))));
};
// A constant and what the client chooses keep nobody out.
const isFree = (v) => Boolean(v) && (originOf(v) === 'none' || isChosen(v));
// A value that the request holds itself. What a function made of it, as a row that was looked up, is another thing:
// findByKey(req.body.apiKey).id
const isChosen = (v) => Boolean(v) && originOf(v) === 'request' && !throughOf(v) && !SENT_BY_CLIENT.test(nameOf(v) ?? '') && !MADE.test(nameOf(v) ?? '') && !/token|secret|signature/i.test(nameOf(v) ?? '');

// Where the text of a statement is written: a helper such as query(text, values) gets it from its caller, and a constant
// can stand in front of the call.
function placeOf(analysis, sink) {
  let { frame, file } = sink;
  let node = sink.argNode ?? sink.node;
  for (let i = 0; i < 12; i++) {
    if (node.type === 'ObjectExpression') node = node.properties.find((p) => /^(?:text|sql|query)$/.test(p.key?.name ?? ''))?.value ?? node;
    if (node.type === 'MemberExpression' && !node.computed && node.property.name) return written(analysis, node.property.name, sink) ?? { file, line: node.start };
    if (node.type !== 'Identifier') break;
    const { name } = node;
    const params = frame?.fn?.node.params ?? [];
    const at = params.findIndex((p) => (p.type === 'AssignmentPattern' ? p.left : p).name === name);
    if (at >= 0) {
      const given = frame.callNode?.arguments?.[at];
      if (!given || !frame.callFile) break;
      [node, file, frame] = [given, frame.callFile, frame.up];
      continue;
    }
    const [made] = [...declared(frame?.fn?.node.body, name), ...declared(analysis.modules.get(file)?.program, name)];
    if (!made) return written(analysis, name, sink) ?? { file, line: node.start };
    node = made;
  }
  return { file, line: node.start };
}

// A constant of another file, by its name and its text: queries.receipt
function written(analysis, name, { raw, value }) {
  const text = (raw ?? value).k === 'lit' ? (raw ?? value).v : null;
  if (text === null) return null;
  for (const m of analysis.modules.values()) {
    const node = declared(m.program, name).find((x) => x.value === text || x.quasis?.[0].value.cooked === text);
    if (node) return { file: m.file, line: node.start };
  }
  return null;
}

// What a constant is set to: const sql = '...'
const constantsIn = new WeakMap();
function declared(body, name) {
  if (!body) return [];
  let known = constantsIn.get(body);
  if (!known) {
    constantsIn.set(body, (known = new Map()));
    const put = (key, node) => (known.has(key) ? known.get(key).push(node) : known.set(key, [node]));
    const stack = [body];
    for (let n = 0; stack.length && n < MAX_NODES; n++) {
      const node = stack.pop();
      if (FUNCTION.test(node.type)) continue;
      if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init) put(node.id.name, node.init);
      else if (/^(?:Object|Class)Property$/.test(node.type) && node.key.name && /^(?:StringLiteral|TemplateLiteral)$/.test(node.value?.type ?? '')) put(node.key.name, node.value);
      stack.push(...childrenOf(node));
    }
  }
  return known.get(name) ?? [];
}

function childrenOf(node) {
  const out = [];
  for (const key in node) {
    const value = node[key];
    if (value === null || typeof value !== 'object') continue;
    if (Array.isArray(value)) {
      for (const x of value) if (x && typeof x.type === 'string') out.push(x);
    } else if (typeof value.type === 'string') out.push(value);
  }
  return out;
}

// The text with a sign for each value, those values, and the versions that were left out.
function flatten(value) {
  if (value.k === 'safe') value = value.base;
  if (value.k === 'lit') return { text: typeof value.v === 'string' ? value.v : '', values: [], more: '' };
  if (value.k !== 'text') return { text: '', values: [], more: '' };
  let text = '';
  let more = '';
  const values = [];
  const walk = (parts, depth) => {
    for (const p of parts) {
      if (text.length + more.length > 2 * MAX_TEXT || depth > 20) return;
      if (typeof p === 'string') text += p;
      else if (p instanceof Hole && p.value.k === 'text') walk(p.value.parts, depth + 1);
      else if (p instanceof Hole && p.value.k === 'lit' && p.value.v !== undefined) text += String(p.value.v);
      else if (p instanceof Hole) {
        text += OPEN_MARK;
        values.push(p.value);
      } else if (p?.alt) {
        const longest = p.alt.reduce((a, b) => (b.length > a.length ? b : a), []);
        walk(longest, depth + 1);
        for (const a of p.alt) if (a !== longest) more += ' ' + a.filter((x) => typeof x === 'string').join(' ');
      }
    }
  };
  walk(value.parts, 0);
  return { text, values, more };
}

module.exports = { RowScope, readStatement };
