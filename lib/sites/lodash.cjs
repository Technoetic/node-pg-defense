'use strict';

// lodash and underscore: functions that take lists and objects apart, change text and put it together. What is
// not here is treated like a call of any other package: what goes in can come out, and nobody looked at how.

const T = require('./text-safety.cjs');
const { Cell, UNDEF, NUM, EMPTY, lit, unk, bool, arr, obj, ext, der, safe, union, join, nextSerial, strongest } = require('./values.cjs');
const { replaceText, callable } = require('./replace.cjs');

// Other names for the same function, most of them from underscore.
const SAME = {
  each: 'forEach', collect: 'map', pluck: 'map', select: 'filter', where: 'filter', detect: 'find', findWhere: 'find', inject: 'reduce', foldl: 'reduce', any: 'some', all: 'every',
  contains: 'includes', include: 'includes', unique: 'uniq', head: 'first', entries: 'toPairs', pairs: 'toPairs', object: 'zipObject', extend: 'assign', hasIn: 'has', result: 'get',
};
// The names of the packages for one function are written small: lodash.groupby.
const NAMES = new Map(
  ('forEach flatMap groupBy keyBy countBy mapValues mapKeys pickBy omitBy uniqBy sortBy orderBy flattenDeep cloneDeep toPairs fromPairs zipObject takeRight dropRight takeWhile dropWhile findLast '
    + 'snakeCase camelCase kebabCase upperFirst lowerFirst startCase upperCase lowerCase toLower toUpper toNumber toInteger toSafeInteger toString trimStart trimEnd padStart padEnd castArray '
    + 'isInteger isNumber isFinite defaultTo escapeRegExp').split(' ').map((name) => [name.toLowerCase(), name]));
const nameOf = (key) => (Object.hasOwn(SAME, key) ? SAME[key] : NAMES.get(key) ?? key);

// These take a collection and look at every element. The others get one version of a value that can be several.
const COLLECTION = new Set(['map', 'flatMap', 'forEach', 'filter', 'reject', 'partition', 'find', 'findLast', 'some', 'every', 'reduce', 'transform', 'groupBy', 'keyBy', 'countBy', 'mapValues', 'mapKeys', 'pickBy', 'omitBy']);
// _(list).join(', ') is the text itself, while _(list).map(f) goes on as a chain.
const ENDS = new Set(['get', 'has', 'join', 'first', 'last', 'nth', 'find', 'findLast', 'findIndex', 'indexOf', 'reduce', 'includes', 'some', 'every', 'sum', 'sumBy', 'size', 'max', 'min', 'mean', 'sample', 'pop', 'shift', 'clone', 'cloneDeep',
  'trim', 'trimStart', 'trimEnd', 'toString', 'toLower', 'toUpper', 'toNumber', 'toInteger', 'pad', 'padStart', 'padEnd', 'repeat', 'replace', 'escape', 'snakeCase', 'camelCase', 'kebabCase', 'upperFirst', 'lowerFirst', 'capitalize', 'startCase', 'upperCase', 'lowerCase', 'template', 'identity', 'defaultTo', 'clamp', 'startsWith', 'endsWith']);

const isNothing = (v) => v.k === 'lit' && (v.v === undefined || v.v === null);
const ofText = (v, method, args, lib, a, node) => {
  if (v.k === 'un') return union(v.vs.map((x) => ofText(x, method, args, lib, a, node)));
  return isNothing(v) ? lit('') : lib.builtinMethod(a, v, method, args, node, null) ?? v;
};
const words = (v, more, why) => safe(v, { form: 'pattern', mask: T.LETTER | T.DIGIT | T.HIGH | T.charsOf(more), words: more.includes(' ') ? Infinity : 1, why });
const inAnyOrder = (list) => arr([...list.items], list.rest, list.items.length + (list.rest ? 1 : 0) > 1 ? 0 : list.loose);

// The names in 'a.b[0]' or ['a', 'b'], null when one of them is not a constant.
function pathOf(a, v) {
  if (v.k === 'arr') return v.rest || v.loose !== undefined || v.items.some((x) => a.keyText(x) === null) ? null : v.items.map((x) => a.keyText(x));
  const name = a.keyText(v);
  return name === null ? null : name.split(/[.[\]"']+/).filter(Boolean);
}
const at = (a, v, by) => {
  const path = pathOf(a, by);
  return path ? path.reduce((o, k) => a.getProp(o, k) ?? UNDEF, v) : a.lookupDynamic(v, by, null);
};

// The elements of a collection as [key, value]: the keys are numbers in a list and names in an object. Data from
// outside can be both, and then a sender chooses the names.
function pairsOf(lib, a, v, namesOnly = false) {
  const open = (key, value) => ({ items: [], rest: [key, value], loose: 0 });
  switch (v.k) {
    case 'arr': return { items: v.items.map((x, i) => [lit(i), a.known(x)]), rest: v.rest ? [NUM, a.known(v.rest)] : null, loose: v.loose };
    case 'set': return pairsOf(lib, a, v.list);
    case 'obj': {
      const list = lib.globalCall(a, 'Object.entries', [v], null, null);
      return { items: list.items.map((p) => p.items), rest: list.rest ? list.rest.items : null, loose: list.loose };
    }
    case 'un': {
      const all = v.vs.filter((x) => x.k !== 'lit').map((x) => pairsOf(lib, a, x, namesOnly));
      if (all.length === 1) return { ...all[0], loose: 0 };
      const pairs = all.flatMap((p) => [...p.items, ...(p.rest ? [p.rest] : [])]);
      return pairs.length ? open(union(pairs.map((p) => p[0])), union(pairs.map((p) => p[1]))) : { items: [], rest: null };
    }
    case 'src':
    case 'der':
    case 'unk': return open(namesOnly ? a.keyOf(v) : union([NUM, a.keyOf(v)]), a.elementOf(v));
    case 'lit':
    case 'num':
    case 'bool': return { items: [], rest: null };
    default: return open(namesOnly ? unk('key') : NUM, a.elementOf(v));
  }
}

// What a function, or the name of a property that stands for one, makes from an element.
function apply(lib, a, by, args, node) {
  if (by === undefined || isNothing(by)) return args[0];
  if (callable(by)) return lib.callback(a, by, args, node);
  return by.k === 'arr' || by.k === 'obj' ? bool() : at(a, args[0], by);
}

// Calls use(result, pair) for every element with the result of the function; the answers are in the order of the
// elements. A check in the function holds for its element.
function each(lib, a, from, by, node, collection, use) {
  const run = (pair, sure) => {
    const go = () => apply(lib, a, by, [pair[1], pair[0], collection], node);
    return use(a.known(a.forElements(arr(pair), sure, go)), pair);
  };
  let { items, rest } = from;
  if (items.length > 24) {
    const all = [...items, ...(rest ? [rest] : [])];
    rest = [union(all.map((p) => p[0])), union(all.map((p) => p[1]))];
    items = [];
  }
  return arr(items.map((p, i) => run(p, !(i >= from.loose))), rest ? run(rest, false) : null, items === from.items ? from.loose : 0);
}

const keepIf = (lib, a, side) => (result, pair) => lib.accepted(a, a.truth(result)[side], pair[1]);
const allOf = (list) => [...list.items, ...(list.rest ? [list.rest] : [])];

function ofCollection(lib, a, key, args, node) {
  const [first = UNDEF, by] = args;
  const names = key === 'mapValues' || key === 'mapKeys' || key === 'pickBy' || key === 'omitBy';
  const from = pairsOf(lib, a, first, names);
  const over = (use) => each(lib, a, from, by, node, first, use);
  const table = obj();
  const put = (name, value) => lib.putUnder(a, table, name, value);
  switch (key) {
    case 'map': return over((r) => r);
    case 'flatMap': return lib.flatten(a, over((r) => r));
    case 'forEach':
      over((r) => r);
      // A second round, because the body may read what the first one wrote.
      if (from.rest || from.items.length > 1) over((r) => r);
      return first;
    case 'filter':
    case 'reject': return inAnyOrder(over(keepIf(lib, a, key === 'filter' ? 't' : 'f')));
    case 'partition': return arr([inAnyOrder(over(keepIf(lib, a, 't'))), inAnyOrder(over(keepIf(lib, a, 'f')))]);
    case 'find':
    case 'findLast': return union([...allOf(over(keepIf(lib, a, 't'))), UNDEF]);
    case 'some':
    case 'every': {
      const all = allOf(over((r, pair) => {
        const about = lib.partsOf(arr(pair));
        const { t, f } = a.truth(r);
        const mine = (facts) => facts.filter(([v]) => about(v));
        return key === 'every' ? bool(mine(t), EMPTY) : bool(EMPTY, mine(f));
      }));
      return all.length === 1 ? all[0] : bool(all.flatMap((r) => r.t), all.flatMap((r) => r.f));
    }
    case 'reduce':
    case 'transform': {
      const items = [...from.items];
      let acc = args.length > 2 ? args[2] : key === 'transform' ? obj() : (items.shift() ?? from.rest)?.[1] ?? UNDEF;
      const step = ([name, value]) => lib.callback(a, by, [acc, value, name, first], node);
      const next = (r) => (key === 'transform' ? acc : r);
      for (const [i, pair] of items.slice(0, 24).entries()) acc = next(i >= from.loose ? join(acc, a.forElements(arr(pair), false, () => step(pair))) : step(pair));
      const more = [...items.slice(24), ...(from.rest ? [from.rest] : [])];
      if (more.length) {
        const pair = [union(more.map((p) => p[0])), union(more.map((p) => p[1]))];
        for (let i = 0; i < 2; i++) acc = next(join(acc, a.forElements(arr(pair), false, () => step(pair))));
      }
      return acc;
    }
    case 'groupBy':
      over((name, pair) => {
        const known = lib.namesOf(a, name);
        if (!known) put(name, arr([], pair[1]));
        for (const n of known ?? []) table.props.set(n, new Cell(arr([], join(table.props.get(n)?.v.rest ?? pair[1], pair[1]))));
        return name;
      });
      return table;
    case 'keyBy':
    case 'countBy':
      over((name, pair) => {
        put(name, key === 'keyBy' ? pair[1] : NUM);
        return name;
      });
      return table;
    case 'mapValues':
    case 'mapKeys':
      over((r, pair) => {
        put(key === 'mapKeys' ? r : pair[0], key === 'mapKeys' ? pair[1] : r);
        return r;
      });
      return table;
    default: // pickBy, omitBy
      over((r, pair) => {
        const facts = a.truth(r)[key === 'pickBy' ? 't' : 'f'];
        put(lib.accepted(a, facts, pair[0]), lib.accepted(a, facts, pair[1]));
        return r;
      });
      return table;
  }
}

// The result of one of these functions, or undefined.
function call(lib, a, key, args, node) {
  const [first = UNDEF, second = UNDEF, third] = args;
  if (COLLECTION.has(key)) return ofCollection(lib, a, key, args, node);
  if (first.k === 'un' && key !== 'chain' && key !== 'template' && key !== 'set' && key !== 'defaultTo' && key !== 'assign' && key !== 'merge' && key !== 'defaults') {
    const versions = first.vs.filter((v) => !isNothing(v));
    const out = strongest(versions, 8).map((v) => call(lib, a, key, [v, ...args.slice(1)], node));
    return out.length && out.every((v) => v !== undefined) ? union([...out, ...(versions.length < first.vs.length ? [call(lib, a, key, [UNDEF, ...args.slice(1)], node)] : [])]) : undefined;
  }
  const list = () => (first.k === 'obj' ? arr([], a.elementOf(first)) : lib.asList(a, first));
  const part = (from, to) => lib.sliceList(a, list(), to === undefined ? [from] : [from, to]);
  const count = (sign) => (second.k === 'lit' && Number.isInteger(second.v) ? lit(sign * second.v) : args.length > 1 ? unk('count') : lit(sign));
  switch (key) {
    case 'get': {
      const got = at(a, first, second);
      return third ? union([got, third]) : got;
    }
    case 'has': return lib.keyCheck(a, first, second, 'the object');
    case 'set': {
      const path = pathOf(a, second);
      if (!path?.length || first.k === 'lit') {
        if (first.k === 'obj') lib.putUnder(a, first, second, third ?? UNDEF);
        else if (first.k !== 'lit') a.setProp(first, null, third ?? UNDEF, node);
        return first;
      }
      let o = first;
      for (const name of path.slice(0, -1)) {
        let next = a.getProp(o, name);
        if (next.k === 'lit') {
          next = obj();
          a.setProp(o, name, next);
        }
        o = next;
      }
      a.setProp(o, path[path.length - 1], third ?? UNDEF);
      return first;
    }
    case 'keys': return lib.keysOf(a, first);
    case 'values': return lib.globalCall(a, 'Object.values', args, node, null);
    case 'toPairs': return lib.globalCall(a, 'Object.entries', args, node, null);
    case 'fromPairs': return lib.newMap(a, first).table;
    case 'zipObject': {
      const [names, values] = [list(), lib.asList(a, second)];
      const table = obj();
      const exact = !names.rest && names.loose === undefined && !values.rest && values.loose === undefined;
      if (exact) names.items.forEach((name, i) => lib.putUnder(a, table, name, values.items[i] ?? UNDEF));
      else lib.putUnder(a, table, a.elementOf(names), a.elementOf(values));
      return table;
    }
    case 'invert': {
      const table = obj();
      const { items, rest } = pairsOf(lib, a, first, true);
      for (const [name, value] of [...items, ...(rest ? [rest] : [])]) lib.putUnder(a, table, value, name);
      return table;
    }
    case 'join': return lib.builtinMethod(a, list(), 'join', args.slice(1), node, null);
    case 'includes': return lib.builtinMethod(a, first.k === 'obj' ? list() : first, 'includes', args.slice(1), node, null) ?? bool();
    case 'first': return second.k === 'lit' && typeof second.v === 'number' && args.length === 2 ? part(lit(0), count(1)) : a.itemOf(list(), 0);
    case 'last': return lib.builtinMethod(a, list(), 'at', [lit(-1)], node, null);
    case 'nth': return lib.builtinMethod(a, list(), 'at', [args.length > 1 ? second : lit(0)], node, null);
    case 'take': return part(lit(0), count(1));
    case 'takeRight': return part(count(-1));
    case 'drop': return part(count(1));
    case 'dropRight': return part(lit(0), count(-1));
    case 'tail': return part(lit(1));
    case 'initial': return part(lit(0), lit(-1));
    case 'slice': return lib.sliceList(a, list(), args.slice(1));
    case 'takeWhile': return callable(second) ? lib.builtinMethod(a, list(), 'filter', [second], node, null) : inAnyOrder(list());
    case 'dropWhile':
    case 'compact':
    case 'uniq':
    case 'uniqBy':
    case 'sortBy':
    case 'orderBy':
    case 'reverse':
    case 'shuffle':
    case 'sampleSize':
    case 'difference':
    case 'without': return key === 'compact' ? lib.builtinMethod(a, list(), 'filter', [lib.global('Boolean')], node, null) : inAnyOrder(list());
    case 'intersection': {
      const element = a.elementOf(list());
      return arr([], args.slice(1).reduce((v, other) => lib.accepted(a, lib.memberCheck(a, lib.asList(a, other), v, 'the allowed values').t, v), element));
    }
    case 'concat': return lib.builtinMethod(a, first.k === 'arr' ? first : arr([first]), 'concat', args.slice(1), node, null);
    case 'union': return inAnyOrder(lib.builtinMethod(a, list(), 'concat', args.slice(1), node, null));
    case 'flatten': return lib.flatten(a, list());
    case 'flattenDeep': return lib.flatten(a, lib.flatten(a, lib.flatten(a, list())));
    case 'chunk': return arr([], inAnyOrder(list()));
    case 'castArray': return first.k === 'arr' ? first : args.length ? arr([first]) : arr();
    case 'times': {
      const n = first.k === 'lit' && Number.isInteger(first.v) && first.v >= 0 && first.v <= 24 ? first.v : null;
      const run = (i) => a.known(apply(lib, a, args[1], [i], node));
      return n === null ? arr([], run(NUM)) : arr(Array.from({ length: n }, (_, i) => run(lit(i))));
    }
    case 'range': return arr([], NUM);
    case 'size':
    case 'sum':
    case 'sumBy':
    case 'mean':
    case 'random':
    case 'findIndex':
    case 'indexOf': return NUM;
    case 'max':
    case 'min':
    case 'maxBy':
    case 'minBy':
    case 'sample': return union([a.elementOf(list()), UNDEF]);
    case 'identity':
    case 'clone':
    case 'cloneDeep': return first;
    case 'defaultTo': return union([...(first.k === 'un' ? first.vs : [first]).filter((v) => !isNothing(v)), second]);
    case 'tap':
      lib.callback(a, second, [first], node);
      return first;
    case 'thru': return lib.callback(a, second, [first], node);
    case 'partial': return first.k === 'fn' ? a.invoke(first, 'bind', [UNDEF, ...args.slice(1)], node, null) : undefined;
    case 'trim':
    case 'trimStart':
    case 'trimEnd': return ofText(first, key, EMPTY, lib, a, node);
    case 'toLower':
    case 'toUpper': return ofText(first, key + 'Case', EMPTY, lib, a, node);
    case 'split':
    case 'replace':
    case 'repeat':
    case 'padStart':
    case 'padEnd': return ofText(first, key, args.slice(1), lib, a, node);
    case 'pad': return ofText(ofText(first, 'padStart', args.slice(1), lib, a, node), 'padEnd', args.slice(1), lib, a, node);
    case 'capitalize':
    case 'upperFirst':
    case 'lowerFirst':
      if (first.k !== 'lit') return ofText(first, 'toLowerCase', EMPTY, lib, a, node);
      return lit(changeFirst(String(first.v ?? ''), key));
    case 'startCase':
    case 'upperCase':
    case 'lowerCase': return first.k === 'lit' ? first : words(first, ' ', `is written with lodash ${key}()`);
    // An HTML text: the quotes are gone, but outside quotes it holds everything that SQL needs.
    case 'escape': return first.k === 'lit' || first.k === 'num' ? first : der(first, 'lodash.escape', { mask: T.ALL & ~T.charsOf('<>"\'') });
    case 'chain': return ext('lodash', { base: first, chained: true });
    case 'template': return template(lib, a, args, node);
    default: return undefined;
  }
}

const changeFirst = (s, key) => (key === 'lowerFirst' ? s.slice(0, 1).toLowerCase() : s.slice(0, 1).toUpperCase()) + (key === 'capitalize' ? s.slice(1).toLowerCase() : s.slice(1));

// _(list).map(f).join(', ') and _.chain(list).map(f).value()
function chained(lib, a, target, key, args, node, label) {
  const { base } = target;
  if (key === 'value' || key === 'valueOf' || key === 'toJSON') return base;
  if (key === 'commit') return target;
  const name = nameOf(key);
  const wrap = (v) => ext('lodash', { base: v, chained: target.chained });
  if (key === 'push' || key === 'unshift' || key === 'splice' || key === 'sort') {
    const list = arr([...lib.asList(a, base).items], lib.asList(a, base).rest, lib.asList(a, base).loose);
    lib.builtinMethod(a, list, key, args, node, null);
    return wrap(list);
  }
  const out = lib.lodashCall(a, key, [base, ...args], node, label, true);
  return target.chained || !ENDS.has(name) ? wrap(out) : out;
}

// ----- templates ------------------------------------------------------------------------------------------

// A function that this analysis gives to the code: what it does with its arguments is written here.
const native = (name, run) => ext('native', { name, key: String(nextSerial()), run });

// _.template('... <%= name %> ...') returns a function that puts data into the text. The marks can be changed.
function template(lib, a, args, node) {
  const [source = UNDEF, options = UNDEF] = args;
  const own = options.k === 'obj' ? a.getProp(options, 'interpolate') : UNDEF;
  const pattern = own.k === 'lit' && own.v?.re !== undefined ? lit({ re: own.v.re, flags: 'g' }) : lit({ re: '<%[^%]*%>|\\$\\{[^}]*\\}', flags: 'g' });
  return native('template', ([data = UNDEF], call) => {
    const mark = native('mark', ([match = UNDEF, inner]) => {
      const text = match.k === 'lit' ? String(match.v) : null;
      return placed(lib, a, data, text === null ? null : own.k === 'lit' && own.v?.re !== undefined && inner?.k === 'lit' ? `<%=${inner.v}%>` : text, call);
    });
    return replaceText(lib, a, source, 'replace', pattern, mark, call, { target: node.arguments?.[0] ?? node, value: call.arguments?.[0] ?? call });
  });
}

// The value that takes the place of one mark.
function placed(lib, a, data, mark, node) {
  const all = () => lib.unknownCall(a, 'template()', [...(data.k === 'obj' ? Array.from(data.props.values(), (c) => a.read(c)) : []), ...(data.k === 'obj' ? (data.rest ? [data.rest] : []) : [data])], node);
  const found = mark === null ? null : /^(?:<%([=-]?)|\$?\{)([\s\S]*?)(?:%>|\})$/.exec(mark);
  if (!found) return all();
  // <% if (x) { %> writes nothing itself.
  if (mark.startsWith('<%') && !found[1]) return lit('');
  const code = found[2].trim();
  const path = /^[\w$]+(?:\.[\w$]+|\[\d+\])*$/.test(code) ? code.split(/[.[\]]+/).filter(Boolean) : null;
  const read = (names) => names.reduce((o, k) => a.getProp(o, k) ?? UNDEF, data);
  let v = path ? read(path) : UNDEF;
  if (isNothing(v) && path?.length > 1) v = read(path.slice(1)); // <%= obj.name %>
  if (isNothing(v)) {
    // An expression, or a variable of the template: it is made from the data that it names, else from any of it.
    const used = [...new Set(code.match(/[A-Za-z_$][\w$]*/g) ?? [])].slice(0, 20).map((name) => a.getProp(data, name)).filter((x) => !isNothing(x));
    return used.length ? lib.unknownCall(a, 'template()', used, node) : all();
  }
  return found[1] === '-' ? call(lib, a, 'escape', [v], node) ?? v : v;
}

module.exports = { call, nameOf, chained };
