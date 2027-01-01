'use strict';

// The functions behind a GraphQL schema: which of them the server calls, and what it hands to them. The server
// checks every argument against the schema. An Int, a Float or a Boolean is no text any more and an enum has fixed
// names, but a String, an ID and a scalar of the package hold what the client has sent.

const { Cell, UNDEF, lit, unk, src, obj, arr, ext, safe, union } = require('./values.cjs');
const { labelOf, constantsCheck } = require('./interp.cjs');
const { parseModule } = require('./parse.cjs');
const { rules: { unread } } = require('./validators.cjs');

const NAMES = '(?:@?apollo(?:-server|/server)|(?:@[\\w-]+/)?graphql|@graphql-|mercurius|nexus|@pothos/|type-graphql|postgraphile|express-graphql)';
const PACKAGE = new RegExp(`^${NAMES}`);
const IMPORT = new RegExp(`(?:\\bfrom|\\brequire\\s*\\(|\\bimport)\\s*['"]${NAMES}`);
const TOP = ['Query', 'Mutation', 'Subscription'];
const NUMBER = /^(?:Int|Float|Boolean)$/;
// Types that take any text.
const TAKES_ALL = /^(?:GraphQL)?(?:String|ID|JSON|JSONObject|NonEmptyString)$/;
// Files with a schema in one of their texts.
const HOLDS_SCHEMA = /\btype\s+(?:Query|Mutation|Subscription)\b|\bextend\s+type\s+\w|\binput\s+\w+\s*[@{]|\bgql\b|\bbuildSchema\b|\btypeDefs\b/;
const DEFINES = /\b(?:type|input|enum|interface)\s+\w/;
const TOKEN = /"""[^]*?"""|"(?:[^"\\\n]|\\.)*"|#[^\n]*|\w+|[{}()[\]:!=@]/g;
const DEFINITION = /^(?:type|input|enum|interface|union|scalar|directive|schema|extend)$/;
const MAX_TEXT = 4_000_000; // characters of all files with a schema
const MAX_PARTS = 400; // parts of the arguments of one function
const NESTING = 4;

class Graph {
  constructor(entries) {
    this.entries = entries;
    this.library = entries.library;
    const { packages, files } = this.library.project;
    this.used = [...packages].some((name) => PACKAGE.test(name)) || [...files.values()].some((text) => IMPORT.test(text));
    this.known = new Map(); // function -> the scopes in which it was seen
    this.classes = new Map(); // class -> the types of its fields
    this.schema = null;
  }

  // ----- the schema --------------------------------------------------------------------------------------

  // Every text of the package that looks like a schema, read once. A field that is defined twice has the
  // arguments of both. Without an answer an argument is text.
  read(a) {
    if (this.schema) return this.schema;
    const schema = (this.schema = { ready: false, fields: new Map(), inputs: new Map(), enums: new Map() });
    let left = MAX_TEXT;
    for (const [file, text] of this.library.project.files) {
      if (!HOLDS_SCHEMA.test(text)) continue;
      if ((left -= text.length) < 0) return schema;
      a.reading(file, () => this.readFile(a.modules.get(file)?.program ?? parseModule(text, file).program, schema));
    }
    schema.ready = true;
    return schema;
  }

  readFile(program, schema) {
    const stack = [program];
    while (stack.length) {
      const node = stack.pop();
      if (!node) continue;
      const found = node.type === 'StringLiteral' ? node.value : node.type === 'TemplateLiteral' ? node.quasis.map((q) => q.value.cooked ?? q.value.raw).join(' ') : '';
      if (DEFINES.test(found)) readSchema(found, schema);
      for (const key in node) {
        const value = node[key];
        if (Array.isArray(value)) {
          for (const x of value) if (x && typeof x.type === 'string') stack.push(x);
        } else if (value && typeof value.type === 'string') stack.push(value);
      }
    }
  }

  // What arrives for one argument, when it has one of these types.
  value(a, types, base, left, depth = 0) {
    const { enums, inputs } = this.schema ?? this.read(a);
    return union(types.map((t) => {
      if (left.n-- <= 0 || depth > NESTING) return base;
      if (t.list) return arr([], this.value(a, [t.list], a.child(base, '[]'), left, depth + 1));
      if (NUMBER.test(t.name)) return { k: 'num', of: base, why: `is checked as ${t.name} by the GraphQL schema` };
      if (t.unread) return unread(base, `the GraphQL type ${t.unread}`);
      const why = 'must be in an enum of the GraphQL schema';
      if (t.values) return safe(base, { ...constantsCheck(t.values, why), values: t.values });
      const names = enums.get(t.name);
      const fields = t.cls ? this.fieldsOfClass(a, t.cls) : t.fields ?? inputs.get(t.name);
      if (!names) return fields ? this.object(a, fields, base, left, depth + 1) : t.name === 'String' || t.name === 'ID' ? a.written(base) : base;
      // The resolvers may give another value for a name of the schema, so the names say nothing about the value.
      return fields ? base : safe(base, constantsCheck([...names], why));
    }));
  }

  object(a, fields, base, left, depth = 0) {
    const props = new Map();
    for (const [name, types] of fields) {
      if (left.n <= 0) break;
      props.set(name, new Cell(this.value(a, types, a.child(base, name), left, depth)));
    }
    return obj(props, base);
  }

  // ----- types that code makes ---------------------------------------------------------------------------

  typeOf(v, depth = 0) {
    if (v?.k === 'ext' && v.role === 'gql-type') return v.type;
    if (v?.k === 'lit') return { name: String(v.v) };
    if (v?.k === 'arr' && v.items.length && depth < NESTING) return { list: this.typeOf(v.items[0], depth + 1) };
    return { name: /(?:^|\.)(?:GraphQL)?(Int|Float|Boolean)$/.exec(v?.k === 'ext' ? v.name ?? '' : '')?.[1] ?? null };
  }

  // new GraphQLList(GraphQLInt), nonNull(intArg()), t.arg.int(), enumType(...). null: no type of GraphQL.
  made(a, name, args, node) {
    const [first, second] = args;
    const short = name.slice(name.lastIndexOf('.') + 1).replace(/^new /, '');
    const type = (t) => ext('gql-type', { name, type: t });
    const isType = first?.k === 'ext' && first.role === 'gql-type';
    const number = /^(int|float|boolean)Arg$/.exec(short) ?? /(?:^|\.)arg\.(int|float|boolean)(List)?$/.exec(name);
    if (number) {
      const t = { name: number[1][0].toUpperCase() + number[1].slice(1) };
      return type(number[2] ? { list: t } : t);
    }
    switch (short) {
      case 'nonNull':
      case 'nullable': return isType ? first : null;
      case 'list': return isType ? type({ list: first.type }) : null;
      case 'arg': return first?.k === 'obj' && first.props.has('type') ? type(this.typeOf(a.getProp(first, 'type'))) : null;
      case 'GraphQLNonNull': return type(this.typeOf(first));
      case 'GraphQLList': return type({ list: this.typeOf(first) });
      case 'enumType':
      case 'GraphQLEnumType': {
        const config = first?.k === 'obj' ? first : second?.k === 'obj' ? second : null;
        const list = config && a.getProp(config, config.props.has('members') ? 'members' : 'values');
        const values = list?.k === 'obj' && !list.rest ? [...list.props].map(([key, cell]) => this.enumValue(a, key, a.read(cell))) : list?.k === 'arr' && !list.rest ? list.items.map((x) => this.enumValue(a, null, x)) : [];
        return type(values.length && values.every((x) => x !== null) ? { values } : { name: null });
      }
      case 'GraphQLInputObjectType': {
        const fields = this.fieldsOf(a, first, node);
        return type({ fields: new Map(fields.map(([key, field]) => [key, [this.typeOf(a.getProp(field, 'type'))]])) });
      }
      case 'GraphQLObjectType':
      case 'GraphQLInterfaceType': {
        const own = first?.k === 'obj' ? a.getProp(first, 'name') : UNDEF;
        for (const [key, field] of this.fieldsOf(a, first, node)) this.field(a, field, own.k === 'lit' ? [`${own.v}.${key}`] : []);
        return type({ name: null });
      }
      default: return null;
    }
  }

  // The value that a resolver gets for a name of an enum: the name, or what the code gives for it.
  enumValue(a, key, v) {
    const value = v.k === 'obj' ? (v.props.has('value') ? a.getProp(v, 'value') : key === null ? a.getProp(v, 'name') : lit(key)) : v;
    if (value.k === 'lit' && value.v !== undefined && value.v !== null) return value.v;
    return value.k === 'lit' ? key : null;
  }

  fieldsOf(a, config, node) {
    let fields = config?.k === 'obj' ? a.getProp(config, 'fields') : UNDEF;
    if (fields.k === 'fn') fields = this.library.handOver(a, fields, node);
    return fields.k === 'obj' ? [...fields.props].map(([key, cell]) => [key, a.read(cell)]).filter(([, field]) => field.k === 'obj') : [];
  }

  // ----- functions that the server calls -------------------------------------------------------------------

  // Arguments of a call that belongs to no function of the package: { typeDefs, resolvers }, { schema, rootValue },
  // [{ Query: ... }] and { type, args, resolve }.
  look(a, values, node) {
    if (!this.used) return;
    for (const value of values) for (const v of value.k === 'arr' ? value.items : [value]) {
      if (v.k !== 'obj') continue;
      if (v.props.has('resolvers')) this.resolvers(a, a.getProp(v, 'resolvers'), true);
      if (v.props.has('rootValue')) this.rootValue(a, a.getProp(v, 'rootValue'), node);
      if (v.props.has('resolve') && (v.props.has('type') || v.props.has('args'))) this.field(a, v, []);
      this.resolvers(a, v, false);
    }
  }

  // An export of a file: the resolvers of one part of the schema, or the functions of one type.
  exported(a, name, value) {
    if (!this.used || value.k !== 'obj') return;
    if (TOP.includes(name)) this.fields(a, name, value);
    else this.resolvers(a, value, false);
  }

  // { Query: { items(parent, args, context, info) }, Item: { ... } }. sure: the name of the object says it.
  resolvers(a, value, sure, depth = 0) {
    if ((value.k === 'arr' || value.k === 'un') && depth < 3) {
      for (const v of value.items ?? value.vs) this.resolvers(a, v, sure, depth + 1);
      return;
    }
    if (value.k !== 'obj' || !(sure || TOP.some((name) => value.props.has(name)))) return;
    for (const [type, cell] of value.props) this.fields(a, type, a.read(cell));
  }

  fields(a, type, value) {
    if (value.k !== 'obj') return;
    for (const [name, cell] of value.props) {
      if (name.startsWith('__')) continue; // __resolveType() has other parameters
      const v = a.read(cell);
      for (const x of v.k === 'un' ? v.vs : [v]) {
        if (x.k === 'fn') this.run(a, x, [`${type}.${name}`]);
        else if (x.k === 'obj') this.field(a, x, [`${type}.${name}`]);
      }
    }
  }

  // { type, args, resolve }: the types of the arguments stand next to the function, or in the schema.
  field(a, config, keys) {
    const args = config.props.has('args') ? a.getProp(config, 'args') : null;
    const own = args?.k === 'obj' ? new Map([...args.props].map(([name, cell]) => {
      const v = a.read(cell);
      return [name, [this.typeOf(v.k === 'obj' ? a.getProp(v, 'type') : v)]];
    })) : null;
    for (const key of ['resolve', 'subscribe']) {
      const fn = config.props.has(key) ? a.getProp(config, key) : UNDEF;
      if (fn.k === 'fn') this.run(a, fn, keys, { own });
    }
  }

  // The functions of a root value get no parent.
  rootValue(a, value, node, depth = 0) {
    const run = (name, fn) => {
      if (fn.k === 'fn') this.run(a, fn, TOP.map((type) => `${type}.${name}`), { root: true });
    };
    if (value.k === 'fn' && depth < 2) this.rootValue(a, this.library.handOver(a, value, node), node, depth + 1);
    else if (value.k === 'un' && depth < 2) for (const v of value.vs) this.rootValue(a, v, node, depth + 1);
    else if (value.k === 'obj') for (const [name, cell] of value.props) run(name, a.read(cell));
    else if (value.k === 'inst') {
      const { ready, fields } = this.read(a);
      const all = ready && [...fields.keys()].some((key) => key.startsWith('Query.'));
      const names = new Set(value.props.keys());
      for (let c = value.cls; c?.k === 'cls'; c = c.parent) for (const name of c.methods.keys()) names.add(name);
      // Other methods of the class cannot be called from outside.
      for (const name of names) if (name[0] !== '#' && (!all || TOP.some((type) => fields.has(`${type}.${name}`)))) run(name, a.getProp(value, name));
    }
  }

  run(a, fn, keys, { root = false, own = null } = {}) {
    const scopes = this.known.get(fn.node) ?? this.known.set(fn.node, new Set()).get(fn.node);
    if (scopes.has(fn.scope) || scopes.size > 3) return;
    scopes.add(fn.scope);
    const info = a.fnInfo.get(fn.node);
    if (info) info.entry = true;
    const at = root ? 0 : 1;
    const args = this.entries.within(a, fn, () => {
      const list = root ? [] : [this.parent(a, fn)];
      list.push(this.given(a, fn, at, keys, own));
      for (let i = at + 1; i < at + 3; i++) list.push(fn.node.params[i] ? a.genericParam(fn, fn.node.params[i], i) : unk(i === at + 1 ? 'context' : 'info'));
      return list;
    });
    a.roots.push({ fn, args, kind: 'handler', near: this.entries.nearOf(a, fn) });
  }

  isKnown(fn) {
    return Boolean(this.known.get(fn.node)?.has(fn.scope));
  }

  // What the resolver of the object above has returned.
  parent(a, fn) {
    const param = fn.node.params[0];
    const p = param?.type === 'AssignmentPattern' ? param.left : param;
    const type = p?.typeAnnotation?.typeAnnotation;
    return (type && a.typedValue(type, p.name ?? 'parent', fn.scope, 'param')) ?? src('param', p?.name ?? 'parent');
  }

  given(a, fn, at, keys, own) {
    const param = fn.node.params[at];
    const p = param?.type === 'AssignmentPattern' ? param.left : param;
    const base = src('request', p?.name ?? 'args');
    const { ready, fields } = this.read(a);
    const known = own ?? (ready ? keys.map((key) => fields.get(key)).find(Boolean) : null);
    if (known) return this.object(a, known, base, { n: MAX_PARTS });
    return this.entries.declaredParts(fn.module, p?.typeAnnotation?.typeAnnotation, base);
  }

  // ----- classes with decorators -------------------------------------------------------------------------

  // @Arg('limit', () => Int) limit, @Args('limit', { type: () => Int }) limit, @Args() args: ItemsArgs
  decorated(a, call, p, fn, value) {
    if (!this.used) return value;
    return this.value(a, [this.declared(a, call, p.typeAnnotation?.typeAnnotation, fn.scope)], value, { n: MAX_PARTS });
  }

  // The decorator names the type. Without that, TypeScript writes the type of the parameter into the program.
  declared(a, call, type, scope) {
    for (const arg of call?.arguments ?? []) {
      const named = arg.type === 'ObjectExpression' ? arg.properties.find((x) => x.key?.name === 'type')?.value : arg;
      if (named?.type === 'ArrowFunctionExpression' && named.body.type !== 'BlockStatement') return this.named(a, named.body, scope);
    }
    switch (type?.type) {
      case 'TSNumberKeyword': return { name: 'Float' };
      case 'TSBooleanKeyword': return { name: 'Boolean' };
      case 'TSTypeReference': {
        const cell = type.typeName.type === 'Identifier' ? a.lookup(scope, type.typeName.name) : null;
        const v = cell ? a.read(cell) : UNDEF;
        return v.k === 'cls' ? { cls: v } : { name: null };
      }
      default: return { name: null };
    }
  }

  named(a, node, scope) {
    if (node.type === 'ArrayExpression') return { list: node.elements[0] ? this.named(a, node.elements[0], scope) : { name: null } };
    const name = labelOf(node).split('.').pop();
    if (/^(?:GraphQL)?(?:Int|Float|Boolean)$|^Number$/.test(name)) return { name: name === 'Number' ? 'Float' : name.replace('GraphQL', '') };
    const v = a.eval(node, scope);
    if (v.k === 'cls') return { cls: v };
    // An enum of TypeScript that was made known with registerEnumType().
    const values = v.k === 'obj' && !v.rest && v.props.size ? [...v.props.values()].map((c) => a.read(c)) : [];
    if (values.length && values.every((x) => x.k === 'lit' && typeof x.v !== 'object')) return { values: values.map((x) => x.v) };
    // An enum or a scalar of another package: the server checks the value, and what it lets through was not read.
    return { name: null, unread: (v.k === 'ext' || v.k === 'unk') && !TAKES_ALL.test(name) ? name : null };
  }

  // Only fields with a decorator are part of the schema, and only these are checked.
  fieldsOfClass(a, cls) {
    const known = this.classes.get(cls);
    if (known) return known;
    const fields = new Map();
    this.classes.set(cls, fields);
    for (let c = cls; c?.k === 'cls'; c = c.parent) for (const { key, node } of c.fields) {
      const d = node.decorators?.find((x) => x.expression.type === 'CallExpression' && /(?:^|\.)Field$/.test(labelOf(x.expression.callee)));
      if (d && !fields.has(key)) fields.set(key, [this.declared(a, d.expression, node.typeAnnotation?.typeAnnotation, c.scope)]);
    }
    return fields;
  }
}

// ----- the text of a schema ------------------------------------------------------------------------------

// type Query { items(sort: Sort = NAME, limit: Int!): [Item!]! }  input Page { after: ID }  enum Sort { NAME PRICE }
function readSchema(text, { fields, inputs, enums }) {
  const tokens = text.match(TOKEN).filter((t) => t[0] !== '"' && t[0] !== '#');
  let i = 0;
  const isName = (t) => t !== undefined && /^\w/.test(t);
  const pass = (open, close) => {
    let depth = 0;
    do {
      if (tokens[i] === open) depth++;
      else if (tokens[i] === close) depth--;
      i++;
    } while (i < tokens.length && depth > 0);
  };
  const type = () => {
    let lists = 0;
    for (; tokens[i] === '['; i++) lists++;
    let out = { name: isName(tokens[i]) ? tokens[i++] : null };
    for (; tokens[i] === ']' || tokens[i] === '!'; i++) if (tokens[i] === ']' && lists-- > 0) out = { list: out };
    return out;
  };
  // A default value and directives.
  const rest = () => {
    while (tokens[i] === '=' || tokens[i] === '@') {
      const isDefault = tokens[i++] === '=';
      if (isDefault && tokens[i] === '[') pass('[', ']');
      else if (isDefault && tokens[i] === '{') pass('{', '}');
      else i++;
      if (!isDefault && tokens[i] === '(') pass('(', ')');
    }
  };
  // name(name: Type): Type ... to the closing bracket; add() gets every name with its type and its arguments.
  const list = (close, add) => {
    for (i++; i < tokens.length && tokens[i] !== close; ) {
      const name = tokens[i++];
      if (!isName(name)) continue;
      const args = new Map();
      if (tokens[i] === '(' && close === '}') list(')', (key, t) => args.set(key, t));
      if (tokens[i] !== ':') continue;
      i++;
      add(name, type(), args);
      rest();
    }
    i++;
  };
  const into = (map, key) => map.get(key) ?? map.set(key, new Map()).get(key);
  const note = (map, key, t) => {
    const all = map.get(key);
    if (!all) map.set(key, [t]);
    else if (all.length < 8) all.push(t);
  };
  while (i < tokens.length) {
    const word = tokens[i++];
    if (!/^(?:type|input|enum|interface)$/.test(word) || !isName(tokens[i])) continue;
    const name = tokens[i++];
    while (i < tokens.length && tokens[i] !== '{' && !DEFINITION.test(tokens[i])) {
      if (tokens[i] === '(') pass('(', ')');
      else i++;
    }
    if (tokens[i] !== '{') continue;
    if (word === 'enum') {
      const values = enums.get(name) ?? enums.set(name, new Set()).get(name);
      for (i++; i < tokens.length && tokens[i] !== '}'; ) {
        if (isName(tokens[i])) values.add(tokens[i++]);
        else if (tokens[i] === '@') rest();
        else i++;
      }
    } else if (word === 'input') {
      const map = into(inputs, name);
      list('}', (key, t) => note(map, key, t));
    } else {
      list('}', (key, t, args) => {
        const map = into(fields, `${name}.${key}`);
        for (const [arg, one] of args) note(map, arg, one);
      });
    }
  }
}

module.exports = { Graph };
