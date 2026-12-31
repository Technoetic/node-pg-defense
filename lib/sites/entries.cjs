'use strict';

// How a request gets into the code of the package: which middlewares and hooks run before which handler, and
// what a framework hands to the functions of a file. A handler is run together with what comes before it,
// one function calling the next one, so that a check or a value of a middleware is known behind it.

const { Cell, UNDEF, EMPTY, lit, src, unk, obj, arr, der, ext, nextSerial } = require('./values.cjs');
const { REQUEST_NAME, labelOf, unwrapNode, meetAll } = require('./interp.cjs');
const { Graph } = require('./graphql.cjs');

const MAX_ELEMENTS = 32; // functions in front of a handler
const MAX_WAYS = 6; // ways from the application to a router
const MAX_NEXT = 4; // times one middleware is followed when it goes on in several places
const MAX_COUNT = 24; // the same for all middlewares in front of one handler
const PREFIX_STEPS = 1_200_000; // for all middlewares of a package
const CONTEXT = /^_?(?:ctx|context|c)$/;
const RESPONSE_NAME = /^_?(?:res|resp|response|reply|rep|next)$/;
const CONTEXT_LIB = /^(?:koa|koa-router|@koa\/router|hono|@hono\/zod-openapi)$/;
const ERROR_NAME = /^_?(?:e|er|err|error|ex|exc|exception|cause|reason)$/i;
const ERROR_MAKER = /err|exception|boom|forbid|unauth|denied|invalid|badrequest|notfound|fail/i;
// The hooks of a Fastify route in the order in which they run.
const HOOKS = ['onRequest', 'preParsing', 'preValidation', 'preHandler'];
const SENT = { form: 'sent' };

// Files whose exports a framework calls. In Next.js the name of the file says it, in SvelteKit as well.
const PAGE = /(?:^|\/)app\/(?:.*\/)?(?:page|layout|template|default|opengraph-image|twitter-image|icon|apple-icon)\.[jt]sx?$/;
const ROUTE = /(?:^|\/)app\/(?:.*\/)?route\.[jt]sx?$/;
const API = /(?:^|\/)pages\/api\/.*\.[jt]sx?$/;
const OLD_PAGE = /(?:^|\/)pages\/.*\.[jt]sx?$/;
const KIT = /(?:^|\/)\+(?:page|layout|server)(?:\.server)?\.[jt]s$/;
const REMIX = /^(?:@remix-run\/|@react-router\/|react-router$|@shopify\/(?:remix-oxygen|hydrogen)$)/;
const HTTP_METHOD = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ALL)$/;
const EVENT_PARTS = new Set(['params', 'request', 'url', 'cookies', 'searchParams']);
const REQUEST_PARTS = new Set(['req', 'request', 'searchParams']);
const LAMBDA_PARTS = new Set(['pathParameters', 'queryStringParameters', 'multiValueQueryStringParameters', 'rawQueryString', 'requestContext', 'headers', 'body']);
// Functions that read a part of the request: h3 (Nuxt), hono/cookie.
const PARTS = new Map(Object.entries({
  getQuery: 'query', getValidatedQuery: 'query', readBody: 'body', readRawBody: 'body', readValidatedBody: 'body', readFormData: 'body', readMultipartFormData: 'body',
  getRouterParam: 'params', getRouterParams: 'params', getValidatedRouterParams: 'params', getHeader: 'headers', getHeaders: 'headers', getRequestHeader: 'headers', getRequestHeaders: 'headers',
  getCookie: 'cookies', parseCookies: 'cookies', getRequestURL: 'url', getRequestPath: 'path',
}));
// tRPC and builders of the same kind: procedure.input(schema).query(({ input }) => ...)
const BUILDERS = /(?:\bfrom|\brequire\s*\()\s*['"](?:@trpc\/server|@orpc\/server|next-safe-action|zsa|@tanstack\/\w+-start)['"/]/;
const INPUTS = /^(?:input|schema|inputSchema|validator|inputValidator)$/;
const RESOLVERS = /^(?:query|mutation|subscription|handler|action|stateAction)$/;
// createParamDecorator() of NestJS, type-graphql and routing-controllers, with what each hands to the function.
const PARAM_DECORATOR = /^(?:(.+)\.)?createParam(?:eter)?Decorator$/;
const RESOLVER_PARTS = new Set(['root', 'args', 'context', 'info']);
// They end the function that calls them.
const LEAVES = /^(?:next\/navigation\.(?:notFound|redirect|permanentRedirect|forbidden|unauthorized)|@sveltejs\/kit\.(?:error|redirect))$/;

const isFn = (v) => v?.k === 'fn';
const isRouter = (v) => v?.k === 'ext' && v.role === 'router';
const paramsOf = (fn) => fn.node.params.map((p) => (p.type === 'AssignmentPattern' ? p.left : p));
const segments = (path) => path.split('/').filter(Boolean);
const holds = (p, names) => p?.type === 'ObjectPattern' && p.properties.some((x) => names.has(x.key?.name));
const isAction = (node) => Boolean(node?.directives?.some((d) => d.value?.value === 'use server'));

// Whether everything under these paths comes past a middleware with that path: 'yes', 'no' or 'maybe'.
// undefined: without a path; null: a path that is not known.
function covers(use, paths) {
  if (use === undefined) return 'yes';
  if (use === null) return 'maybe';
  const open = use.map((p) => p.replace(/(?:\/?\*\w*|\/?\{\*\w+\}|\/?\(\.\*\)|\/:\w+\*)$/, ''));
  if (open.some((p) => !segments(p).length)) return 'yes';
  if (paths === null) return 'maybe';
  if (paths === undefined) return 'no';
  const one = (front, path) => {
    const a = segments(front);
    const b = segments(path);
    if (a.length > b.length) return 'no';
    let result = 'yes';
    for (let i = 0; i < a.length; i++) {
      if (a[i] === b[i] || /^:\w+$/.test(a[i])) continue;
      if (!/[:*+?()[\]{}]/.test(a[i])) return 'no';
      result = 'maybe';
    }
    return result;
  };
  const best = paths.map((path) => {
    const all = open.map((front) => one(front, path));
    return all.includes('yes') ? 'yes' : all.includes('maybe') ? 'maybe' : 'no';
  });
  return best.every((x) => x === 'yes') ? 'yes' : best.every((x) => x === 'no') ? 'no' : 'maybe';
}

const joined = (fronts, paths) => {
  if (fronts === null || paths === null) return null;
  if (!fronts) return paths;
  if (!paths) return fronts;
  return fronts.flatMap((a) => paths.map((b) => `${a.replace(/\/+$/, '')}/${b.replace(/^\/+/, '')}`)).slice(0, 8);
};
const same = (a, b) => Boolean(a && b) && a.length === b.length && a.every((x, i) => x === b[i]);

class Entries {
  constructor(library) {
    this.library = library;
    this.usesRemix = [...library.project.packages].some((name) => REMIX.test(name));
    this.graph = new Graph(this);
    this.done = new Map(); // function -> the state of the program in which it ran behind its middlewares
    this.inFront = new Set(); // functions that ran in front of another one
    this.spent = 0;
  }

  // ----- what is registered ------------------------------------------------------------------------------

  // The path in front of the handlers, and the handlers.
  split(args) {
    const list = [...args];
    const texts = [];
    const read = (v) => (v.k === 'lit' && typeof v.v === 'string' ? [v.v] : v.k === 'arr' && !v.rest && v.items.length && v.items.every((x) => x.k === 'lit' && typeof x.v === 'string') ? v.items.map((x) => x.v) : null);
    // A route of @koa/router can have a name in front of its path.
    while (list.length && texts.length < 2 && read(list[0])) texts.push(read(list.shift()));
    if (texts.length) return { paths: texts[texts.length - 1], rest: list };
    const [first] = list;
    if (list.length > 1 && first.k !== 'fn' && !(first.k === 'arr' && first.items.some(isFn)) && !(first.k === 'ext' && first.role !== 'unknown') && !(first.k === 'obj' && first.props.size) && first.k !== 'un') return { paths: null, rest: list.slice(1) };
    return { paths: undefined, rest: list };
  }

  // The functions and routers in the arguments, in the order in which they run.
  items(a, args) {
    const out = [];
    const add = (v, sure, hook, depth) => {
      if (depth > 3 || !v) return;
      if (v.k === 'fn') out.push({ fn: v, sure, hook });
      else if (isRouter(v)) out.push({ router: v.owner ?? v, sure });
      else if (v.k === 'arr') for (const x of v.rest ? [...v.items, v.rest] : v.items) add(x, sure && x !== v.rest, hook, depth + 1);
      else if (v.k === 'un') {
        const fns = v.vs.filter((x) => x.k === 'fn' || isRouter(x) || x.k === 'arr');
        for (const x of fns) add(x, sure && fns.length === 1, hook, depth + 1);
      } else if (v.k === 'obj') {
        for (const key of HOOKS) if (v.props.has(key)) add(a.getProp(v, key), sure, true, depth + 1);
        for (const key of ['handler', 'handle']) if (v.props.has(key)) add(a.getProp(v, key), sure, hook, depth + 1);
      } else if (this.library.passes) out.push({ other: v, sure });
    };
    for (const v of args) add(v, true, false, 0);
    return out;
  }

  // app.use(...), router.get('/path', ...), an entry of fastify.addHook()
  register(a, target, verb, args, kind = verb === 'use' ? 'use' : 'route') {
    const router = target.owner ?? target;
    const { paths, rest } = target.at !== undefined ? { paths: target.at, rest: args } : kind === 'hook' ? { paths: undefined, rest: args } : this.split(args);
    for (const path of paths ?? []) for (const [, name] of path.matchAll(/\*(\w+)/g)) a.listParams.add(name);
    const items = this.items(a, rest);
    const layer = { kind, verb, paths, items: [], router, sure: a.journal === a.baseJournal, turn: a.turn, file: a.frame?.module?.file ?? a.frame?.file };
    for (const item of items) {
      if (item.fn && this.handlesErrors(item.fn)) a.addRoot(item.fn, this.library.requestArgs(item.fn), 'handler');
      else layer.items.push(item);
    }
    const fns = layer.items.filter((x) => x.fn).map((x) => x.fn);
    router.layers ??= [];
    // A loop is read twice.
    if (router.layers.some((l) => l.verb === verb && l.kind === kind && same(l.paths ?? [], paths ?? []) && l.items.length === layer.items.length && l.items.every((x, i) => x.router === layer.items[i].router && x.fn?.node === layer.items[i].fn?.node && x.fn?.scope === layer.items[i].fn?.scope))) return;
    router.layers.push(layer);
    layer.items.forEach((x, i) => { if (x.router && x.router !== router) (x.router.mounts ??= []).push({ parent: router, layer, at: i }); });
    if (fns.length) this.addRoot(a, layer, fns);
  }

  addRoot(a, layer, fns) {
    // The last one is the handler. What stands in front of all routes runs with them.
    a.roots.push({ fn: fns[fns.length - 1], kind: 'handler', layer, near: Math.min(...fns.map((fn) => this.nearOf(a, fn))), after: layer.kind !== 'route' });
  }

  // How far a function is from SQL. A wrapper is as near as the functions it was given.
  nearOf(a, fn, depth = 0) {
    let near = a.fnInfo.get(fn.node)?.near ?? Infinity;
    if (near === Infinity && depth < 3) {
      for (let s = fn.scope; s && s.fn.parent; s = s.parent) for (const c of s.vars.values()) if (isFn(c.v)) near = Math.min(near, this.nearOf(a, c.v, depth + 1) + 1);
    }
    return near;
  }

  handlesErrors(fn) {
    const params = paramsOf(fn);
    return params.length >= 4 && !REQUEST_NAME.test(params[0].name ?? '');
  }

  // A function with the shape of a handler that is given to code of another package, such as asyncHandler():
  // the result is most often registered behind some middlewares. It runs by itself when that is not seen.
  later(a, fn) {
    if (this.graph.isKnown(fn)) return true;
    const params = paramsOf(fn);
    const name = params[0]?.name ?? '';
    if (params.length > 3 || !REQUEST_NAME.test(name)) return false;
    if (params.length > 1 ? !RESPONSE_NAME.test(params[1].name ?? '') : !CONTEXT.test(name) || a.root?.fn) return false;
    const router = { k: 'none', layers: [] };
    const layer = { kind: 'use', verb: 'use', paths: undefined, items: [{ fn, sure: true }], router, sure: true, turn: a.turn };
    router.layers.push(layer);
    this.addRoot(a, layer, [fn]);
    return true;
  }

  // ----- functions that a framework finds by the name of their file or export -----------------------------

  addFiles(a, files, seen = new Map()) {
    for (const file of files) {
      const m = a.modules.get(file);
      if (!m?.program) continue;
      let names = [...m.exports];
      if (!names.length && m.cjs) {
        const whole = a.read(m.cjs);
        names = [['default', m.cjs], ...(whole.k === 'obj' ? whole.props : [])];
      }
      for (const [name, cell] of names) {
        const value = a.read(cell);
        this.graph.exported(a, name, value);
        const fns = isFn(value) ? [value] : value.k === 'un' ? value.vs.filter(isFn) : name === 'actions' && value.k === 'obj' ? [...value.props.values()].map((c) => a.read(c)).filter(isFn) : [];
        for (const fn of fns) {
          const role = this.roleOf(m, name, fn);
          if (seen.has(fn) && role) {
            const [request] = seen.get(fn) ?? [];
            if (request?.verb !== name) delete request?.verb; // one function for several methods
          }
          if (!role || seen.has(fn)) continue;
          const args = this.argsOf(m, role, fn);
          if (role === 'route' && /^(?:GET|POST|PUT|PATCH|DELETE)$/.test(name)) args[0].verb = name;
          seen.set(fn, args);
          a.roots.push({ fn, args, kind: 'handler', near: this.nearOf(a, fn), way: { isRoute: true, isWhole: true } });
        }
      }
    }
  }

  // What this export gets. 'event': one object with the request or its parts; 'route': the request and such an
  // object; 'api': the request and the answer; 'action': nothing but data from the browser.
  roleOf(m, name, fn) {
    const { file } = m;
    const [first, second] = paramsOf(fn);
    if (isAction(m.program)) return 'action';
    if (HTTP_METHOD.test(name)) return ROUTE.test(file) ? 'route' : KIT.test(file) || holds(first, EVENT_PARTS) ? 'event' : holds(second, EVENT_PARTS) ? 'route' : null;
    if (PAGE.test(file)) return /^(?:default|generateMetadata|generateViewport)$/.test(name) ? 'event' : null;
    if (API.test(file)) return name === 'default' ? 'api' : null;
    if (OLD_PAGE.test(file)) return name === 'getServerSideProps' || (name === 'getStaticProps' && !/\bfallback\s*:\s*false\b/.test(this.library.project.files.get(file))) ? 'event' : null;
    if (KIT.test(file)) return /^(?:load|actions|fallback)$/.test(name) ? 'event' : null;
    if (name === 'loader' || name === 'action') return this.usesRemix ? 'event' : null;
    if (/^(?:handler|main|lambdaHandler)$/.test(name)) return holds(first, LAMBDA_PARTS) ? 'event' : null;
    return /^onRequest(?:Get|Post|Put|Patch|Delete|Head|Options)?$/.test(name) && holds(first, EVENT_PARTS) ? 'event' : null;
  }

  argsOf(m, role, fn) {
    const names = paramsOf(fn).map((p) => p.name ?? null);
    if (role === 'action') return fn.node.params.map((p, i) => this.actionParam(m, p, i));
    if (role === 'route') return [src('req', names[0] ?? 'request'), src('req', names[1] ?? 'context')];
    return [src('req', names[0] ?? (role === 'api' ? 'req' : 'context')), unk(role === 'api' ? 'response' : 'context')];
  }

  // An argument of a server action. What the declaration says is not checked when the program runs.
  actionParam(m, param, index) {
    const p = param.type === 'AssignmentPattern' ? param.left : param;
    if (p.type === 'RestElement') return arr([], src('request', labelOf(p.argument)));
    const type = p.typeAnnotation?.typeAnnotation;
    return this.declaredParts(m, type, src('request', p.name ?? `argument ${index + 1}`, this.declared(m, type, 0)));
  }

  // The same for the parts of an object: { id, name }: { id: number; name: string }
  declaredParts(m, type, base) {
    const alias = type?.type === 'TSTypeReference' ? m.typeAliases.get(type.typeName.name) : null;
    const from = alias?.type === 'TSInterfaceDeclaration' ? alias.body.body : (alias?.typeAnnotation ?? type)?.members;
    const props = new Map();
    for (const x of Array.isArray(from) ? from : []) {
      const kind = x.type === 'TSPropertySignature' && x.key.name ? this.declared(m, x.typeAnnotation?.typeAnnotation, 1) : null;
      if (kind) props.set(x.key.name, new Cell(src('request', `${base.name}.${x.key.name}`, kind)));
    }
    return props.size ? obj(props, base) : base;
  }

  // Runs code that reads the declaration of a function, as if it stood in the file of the function.
  within(a, fn, run) {
    const saved = a.frame;
    a.frame = { fn: null, file: fn.file, module: fn.module, thisVal: UNDEF, returns: [], exits: [], yields: null, args: null };
    try {
      return run();
    } finally {
      a.frame = saved;
    }
  }

  declared(m, type, depth) {
    switch (type?.type) {
      case 'TSNumberKeyword':
      case 'TSBigIntKeyword': return 'number';
      case 'TSBooleanKeyword': return 'boolean';
      case 'TSLiteralType': return 'list';
      case 'TSUnionType': {
        const all = type.types.filter((t) => t.type !== 'TSUndefinedKeyword' && t.type !== 'TSNullKeyword').map((t) => this.declared(m, t, depth + 1));
        return all.length && all.every(Boolean) ? (all.includes('list') ? 'list' : all[0]) : null;
      }
      case 'TSTypeReference': {
        const alias = depth < 5 ? m.typeAliases.get(type.typeName.name) : null;
        return alias?.type === 'TSTypeAliasDeclaration' ? this.declared(m, alias.typeAnnotation, depth + 1) : null;
      }
      default: return null;
    }
  }

  // A parameter of a function that nothing in the package calls. null: nothing says what it gets.
  param(a, fn, param, index) {
    if (isAction(fn.node.body)) return this.actionParam(fn.module, param, index);
    const p = param.type === 'AssignmentPattern' ? param.left : param;
    if (index === 1 && ROUTE.test(fn.file) && holds(p, EVENT_PARTS)) return src('req', 'context');
    return null;
  }

  // Whether the parameters are those of code that handles a request. Such a function is run a little earlier.
  asks(info) {
    return (info.asks ??= isAction(info.node.body) || info.node.params.some((param) => {
      const inner = param.type === 'TSParameterProperty' ? param.parameter : param;
      const p = inner.type === 'AssignmentPattern' ? inner.left : inner;
      if ([...(param.decorators ?? []), ...(p.decorators ?? [])].some((d) => this.library.requestDecorator(d))) return true;
      return p.type === 'Identifier' ? /^_?req(?:uest)?$/.test(p.name) : holds(p, REQUEST_PARTS);
    }));
  }

  // Calls that hand out a part of the request, or that end the function. null: nothing of that.
  hostCall(a, name, args, node) {
    if (LEAVES.test(name)) return { k: 'never' };
    const own = PARAM_DECORATOR.exec(name);
    if (own) {
      const factory = args[0]?.k === 'obj' ? a.getProp(args[0], 'value') : args[0];
      const kind = factory !== args[0] ? 'action' : own[1] === 'type-graphql' || holds(factory?.node?.params[0], RESOLVER_PARTS) ? 'resolver' : 'nest';
      if (isFn(factory)) return ext('param-decorator', { name: 'decorator', factory, kind });
    }
    if (/^(?:\w+\.)?Gql(?:ExecutionContext|ArgumentsHost)\.create$/.test(name) && args[0]?.o === 'req') return args[0];
    if (this.graph.used) {
      const type = this.graph.made(a, name, args, node);
      if (type) return type;
      this.graph.look(a, args, node);
    }
    if (name === 'next/headers.headers' || name === 'next/headers.cookies') return a.known((this.hosted ??= src('req', '')) && a.child(this.hosted, name.slice(13)));
    const [first, second] = args;
    const part = first?.k === 'src' && first.o === 'req' ? PARTS.get(name.split('.').pop()) : undefined;
    if (!part) return null;
    const value = a.child(first, part);
    if (second?.k === 'lit' && typeof second.v === 'string') return a.known(a.child(value, second.v));
    if (!second || (second.k !== 'fn' && second.k !== 'ext')) return a.known(value);
    // readValidatedBody(event, check): what the check returns, unless it only says yes or no.
    const checked = this.library.callback(a, second, [a.known(value)], node);
    return checked.k === 'bool' || checked.k === 'lit' ? a.known(value) : checked;
  }

  // The input of a procedure comes from the client and passes the schemas first. null: no such builder.
  procedure(a, target, key, args, node, label) {
    const isOne = target.k === 'ext' && target.role === 'procedure-builder';
    const [first] = args;
    if (INPUTS.test(key) && args.length === 1 && (isOne || this.isInput(first))) return ext('procedure-builder', { name: 'procedure', schemas: [...(target.schemas ?? []), first].slice(-16) });
    if (!isOne) return null;
    if (!RESOLVERS.test(key) || !isFn(first)) {
      this.library.unknownCall(a, label, args, node); // use(), output(), meta()
      return target;
    }
    const raw = src('request', 'input');
    let input = null;
    for (const schema of target.schemas) {
      const next = this.parsed(a, schema, raw, node);
      // Two objects are put together.
      input = input?.k === 'obj' && next.k === 'obj' ? obj(new Map([...input.props, ...next.props]), input.rest ?? next.rest) : next;
    }
    const ctx = src('session', 'ctx');
    const parts = Object.entries({ input, parsedInput: input, data: input, rawInput: raw, clientInput: raw, ctx, context: ctx });
    a.roots.push({ fn: first, args: [obj(new Map(parts.map(([name, v]) => [name, new Cell(v)])), src('param', 'the call'))], kind: 'handler', near: this.nearOf(a, first) });
    return ext('unknown', { name: 'procedure' });
  }

  isInput(v) {
    if (v.k === 'ext' && v.role === 'zod-schema') return true;
    this.usesBuilders ??= [...this.library.project.files.values()].some((text) => BUILDERS.test(text));
    return this.usesBuilders && (v.k === 'fn' || v.k === 'unk' || v.k === 'der' || (v.k === 'ext' && v.role === 'unknown'));
  }

  parsed(a, schema, raw, node) {
    if (schema.k === 'ext' && schema.role === 'zod-schema') return this.library.zodParse(a, schema, raw, node, 0);
    if (schema.k === 'fn') {
      const out = this.library.callback(a, schema, [raw], node);
      return out.k === 'bool' || out.k === 'lit' ? raw : out;
    }
    const out = der(raw, 'input()');
    out.through = 'input()';
    return out;
  }

  // ----- routers of the known packages -------------------------------------------------------------------

  // A method of a router or an application. undefined: it does nothing that matters here.
  routerMethod(a, target, key, args, node, label) {
    const { library } = this;
    const [first, second] = args;
    const quiet = () => {
      library.unknownCall(a, label, args, node);
      return target;
    };
    switch (key) {
      case 'route': {
        if (first?.k === 'obj') {
          const path = first.props.has('url') ? a.getProp(first, 'url') : first.props.has('path') ? a.getProp(first, 'path') : null;
          const method = first.props.has('method') ? a.getProp(first, 'method') : null;
          this.register(a, target, method?.k === 'lit' ? String(method.v).toLowerCase() : 'all', path ? [path, first] : [first], 'route');
          return target;
        }
        // app.route('/books', books) of hono mounts a router.
        if (isRouter(second)) {
          this.register(a, target, 'use', args);
          return target;
        }
        const { paths } = this.split(first ? [first, lit(0)] : []);
        return ext('router', { lib: target.lib, owner: target.owner ?? target, at: paths ?? null, settings: target.settings, locals: target.locals });
      }
      case 'param': {
        const fn = args.find(isFn);
        if (!fn) return undefined;
        const name = first?.k === 'lit' ? String(first.v) : null;
        const router = target.owner ?? target;
        (router.layers ??= []).push({ kind: 'param', verb: 'param', name, paths: undefined, items: [{ fn, sure: a.journal === a.baseJournal }], router, turn: a.turn });
        this.addRoot(a, router.layers[router.layers.length - 1], [fn]);
        return target;
      }
      case 'addHook':
        if (first?.k === 'lit' && HOOKS.includes(first.v)) {
          this.register(a, target, first.v, args.slice(1), 'hook');
          return target;
        }
        return quiet();
      case 'register': {
        const plugins = first?.k === 'un' ? first.vs.filter(isFn) : isFn(first) ? [first] : [];
        if (!plugins.length) {
          this.graph.look(a, args.slice(1), node);
          for (const v of args) a.release(v);
        }
        for (const plugin of plugins.slice(0, 3)) {
          // What a plugin adds stays in it, unless fastify-plugin says otherwise.
          let inner = target;
          if (!plugin.shared) {
            inner = this.router(a, target.lib);
            const prefix = second?.k === 'obj' && second.props.has('prefix') ? a.getProp(second, 'prefix') : null;
            this.register(a, target, 'use', prefix ? [prefix, inner] : [inner]);
          }
          library.callback(a, plugin, [inner, second ?? unk('options'), unk('done')], node);
        }
        return target;
      }
      case 'set':
        if (first && second && target.settings) {
          const name = a.keyText(first);
          if (name !== null) a.setProp(target.settings, name, second);
        }
        return target;
      case 'get':
        // app.get('name') reads a setting.
        if (args.length === 1 && first.k === 'lit' && target.settings) return a.getProp(target.settings, String(first.v));
        break;
      default:
    }
    if (library.isRoute(target, key, args)) {
      this.register(a, target, key, args);
      return target;
    }
    if (key === 'use' || (library.isVerb(key) && args.length)) {
      if (args.some((v) => isRouter(v) || (v.k === 'arr' && v.items.some(isRouter)))) this.register(a, target, key, args);
      return target;
    }
    return /^(?:listen|disable|enable|decorate|decorateRequest|decorateReply|setErrorHandler|ready|routes|middleware|allowedMethods|engine|prefix|basePath|group|callback)$/.test(key) ? quiet() : undefined;
  }

  // What app.set() and app.locals hold is as old as the application.
  router(a, lib) {
    const kept = (why) => Object.assign(unk(why), { goesOn: true });
    return ext('router', { lib, settings: kept('app.settings'), locals: kept('app.locals'), turn: a.turn, file: a.frame?.module?.file ?? a.frame?.file });
  }

  // ----- what runs before what ---------------------------------------------------------------------------

  // The functions of a router that run before this layer, for a request with one of these paths.
  before(layer, paths) {
    const { router } = layer;
    const out = [];
    const at = router.layers.indexOf(layer);
    router.layers.forEach((l, i) => {
      if (l === layer || l.kind === 'param') return;
      let { sure } = l;
      if (l.kind === 'hook') {
        // The hooks of a context hold for all of its routes, no matter which one was written first.
      } else if (l.turn === layer.turn) {
        if (i > at) return;
      } else if (l.turn !== router.turn || l.file !== router.file) sure = false; // which file ran first?
      const way = l.kind === 'route' ? (this.sameRoute(l, layer, paths) ? 'yes' : 'no') : covers(l.paths, paths);
      if (way === 'no') return;
      out.push(...this.elements(l, l.items, sure && way === 'yes', paths, 0));
    });
    return out;
  }

  sameRoute(l, layer, paths) {
    if (l.verb !== 'all' && l.verb !== layer.verb) return false;
    if (same(l.paths, layer.paths)) return true;
    return l.verb === 'all' && Boolean(l.paths?.every((p) => /\*\w*\}?$/.test(p))) && covers(l.paths, paths) === 'yes';
  }

  elements(layer, items, sure, paths, depth) {
    const out = [];
    for (const item of items) {
      if (item.fn || item.other) {
        const known = layer.paths?.some((p) => /:/.test(p));
        out.push({ ...item, sure: sure && item.sure, kind: layer.kind === 'hook' || item.hook ? 'hook' : layer.kind, lib: layer.router.lib, name: layer.name, params: layer.kind !== 'use' || Boolean(known && paths?.every((p) => layer.paths.some((x) => p.startsWith(x)))) });
      } else if (item.router && depth < 3 && !CONTEXT_LIB.test(item.router.lib ?? '')) {
        // A router without a route for this path goes on, behind its own middlewares.
        for (const l of item.router.layers ?? []) if (l.kind === 'use' && l.paths === undefined) out.push(...this.elements(l, l.items, sure && item.sure && l.sure, paths, depth + 1));
      }
    }
    return out;
  }

  // From the application down to the router of this layer: one list of functions for each way.
  ways(router, paths, depth = 0) {
    const mounts = router.mounts ?? [];
    if (!mounts.length || depth > 4) return [{ elements: [], paths, top: router }];
    const out = [];
    for (const { parent, layer, at } of mounts.slice(0, MAX_WAYS)) {
      const full = joined(layer.paths, paths);
      const inner = [...this.before(layer, full), ...this.paramChecks(layer), ...this.elements(layer, layer.items.slice(0, at), layer.sure, full, 0)];
      for (const way of this.ways(parent, full, depth + 1)) out.push({ elements: [...way.elements, ...inner], paths: way.paths, top: way.top });
    }
    // A way that is not looked at counts as one without any check.
    if (mounts.length > MAX_WAYS || out.length > MAX_WAYS) return [...out.slice(0, MAX_WAYS), { elements: [], paths, top: router }];
    return out;
  }

  // app.param('id', ...) runs for the routes of the same router that have :id in their own path.
  paramChecks(layer) {
    if (!layer.paths) return [];
    const names = new Set(layer.paths.flatMap((p) => [...p.matchAll(/[:*](\w+)/g)].map((m) => m[1])));
    return (layer.router.layers ?? []).filter((l) => l.kind === 'param' && names.has(l.name)).flatMap((l) => this.elements(l, l.items, layer.paths.length === 1, layer.paths, 0));
  }

  // ----- running -----------------------------------------------------------------------------------------

  ran(a, fn) {
    return this.done.get(fn) === a.baseWorld;
  }

  // All ways to a handler. A middleware that already ran in front of a route is not run again.
  run(a, root) {
    const { layer } = root;
    if (!layer) {
      if (!this.ran(a, root.fn)) a.runRoot(root.fn, root.args, { kind: root.kind, way: root.way });
      return;
    }
    const mine = layer.items.filter((x) => x.fn);
    if (root.after && mine.every((x) => this.ran(a, x.fn))) return;
    const own = [...this.paramChecks(layer), ...this.elements(layer, layer.items.filter((x) => !x.router), true, layer.paths, 0).map((el) => ({ ...el, params: true }))];
    if (this.spent < PREFIX_STEPS) {
      const inner = this.before(layer, layer.paths);
      for (const way of this.ways(layer.router, layer.paths)) this.start(a, root, [...way.elements, ...inner].slice(-MAX_ELEMENTS), own, way.top, way.paths ?? undefined);
    }
    // A limit was reached in front of it.
    for (const x of mine) if (!this.ran(a, x.fn)) this.start(a, { ...root, fn: x.fn }, EMPTY, own.filter((el) => el.fn === x.fn), layer.router, null);
  }

  // paths: those of the request from the application down to the handler; null when the functions in front of it are left out
  start(a, root, front, own, top, paths) {
    a.runRoot(root.fn, null, {
      kind: root.kind,
      way: { isRoute: root.layer.kind === 'route', isWhole: paths !== null, paths },
      run: () => {
        const [first] = paramsOf(root.fn);
        const lib = own[own.length - 1]?.lib;
        const req = src('req', first?.name ?? (CONTEXT_LIB.test(lib ?? '') ? 'ctx' : 'req'));
        const res = unk('response');
        if (lib === 'hono' || lib === '@hono/zod-openapi') req.hono = true;
        if (lib === 'fastify') res.answered = unk('sent');
        if (top?.k === 'ext') a.putOwn(req, 'app', top);
        const chain = { elements: [...front, ...own], own: front.length, req, res, id: nextSerial(), count: 0, params: a.child(req, 'params'), elsewhere: src('request', `${req.name}.params`) };
        this.go(a, chain, 0);
        return UNDEF;
      },
    });
  }

  go(a, chain, i) {
    const el = chain.elements[i];
    if (!el) return;
    if (!el.fn) {
      this.library.passes(a, el.other, chain.req, el.sure);
      this.go(a, chain, i + 1);
      return;
    }
    if (!el.sure && i < chain.elements.length - 1) {
      // It may run or not: what it writes may be there, and what it checks does not count.
      const side = a.branch(EMPTY, () => {
        this.step(a, chain, i, ext('next', { name: `${chain.id}/${i}`, chain: null }));
        return 0;
      });
      a.merge(side, { done: 0, mods: new Map(), facts: a.facts });
      this.go(a, chain, i + 1);
      return;
    }
    const start = a.facts;
    const next = ext('next', { name: `${chain.id}/${i}`, chain, at: i, went: 0, unsure: null });
    const asyncHook = el.kind === 'hook' && el.fn.node.params.length < 3;
    this.step(a, chain, i, next, asyncHook);
    if (i === chain.elements.length - 1 || (next.went && !next.more)) return;
    if (!asyncHook) {
      // It goes on in a place that was not seen, or it never does.
      a.facts = start;
      if (next.unsure) a.addFacts(next.unsure);
    }
    this.go(a, chain, i + 1);
  }

  step(a, chain, i, next, asyncHook = false) {
    const el = chain.elements[i];
    const { req, res } = chain;
    const before = a.steps;
    const inner = chain.inner ?? 0;
    chain.inner = 0;
    this.done.set(el.fn, a.baseWorld);
    // What it puts on the request is followed when a function behind it was seen.
    if (i < chain.elements.length - 1) this.inFront.add(el.fn.node);
    const wentOn = req.goesOn;
    req.goesOn = res.goesOn = this.inFront.has(el.fn.node);
    const info = a.fnInfo.get(el.fn.node);
    if (info) info.entry = true;
    // req.params belongs to the path of the function that reads it, and that one can run inside another one.
    const outside = a.child(req, 'params');
    const params = el.params ? chain.params : chain.elsewhere;
    req.kids.set('params', params);
    try {
      const context = CONTEXT_LIB.test(el.lib ?? '') || (!el.lib && CONTEXT.test(paramsOf(el.fn)[0]?.name ?? ''));
      let args;
      if (el.kind === 'param') {
        const value = el.name === null ? src('request', `${req.name}.params.${el.name ?? 'param'}`) : a.known(a.child(params, el.name));
        args = context ? [value, req, next] : [req, res, next, value, lit(el.name)];
      } else args = context ? [req, next] : [req, res, next];
      // On these ways the answer is sent and the hook is the last one.
      const ends = asyncHook ? (r) => r.v === res || r.v?.base === res || a.factsSince(r.facts, null).some(([v]) => v === res.answered) : null;
      const out = a.call(el.fn, el.fn.self ?? UNDEF, args, el.fn.node, { ends });
      if (asyncHook) a.settle(out); // the framework waits for it
    } finally {
      req.goesOn = res.goesOn = wentOn;
      req.kids.set('params', outside);
      const all = a.steps - before;
      if (i < chain.own) this.spent += all - chain.inner;
      chain.inner = inner + all;
    }
  }

  // next() inside a middleware: the rest of the way runs here, with what is known here.
  goOn(a, next, args, node) {
    const { chain } = next;
    if (!chain) return UNDEF;
    let facts = EMPTY;
    const wait = () => {
      const here = [...a.factsSince(a.facts, null), ...facts];
      next.unsure = next.unsure ? meetAll([next.unsure, here]) : here;
      return UNDEF;
    };
    if (args.length) {
      const v = a.known(args[0]);
      const given = node?.arguments?.[0] ? unwrapNode(node.arguments[0]) : null;
      if (this.isTrue(v) || given?.type === 'NewExpression') return UNDEF; // an error, or 'route'
      facts = a.truth(v).f;
      const name = given ? labelOf(given) : '';
      if ((given?.type === 'Identifier' && ERROR_NAME.test(name)) || v.why === 'error' || (v.k !== 'lit' && ERROR_MAKER.test(name))) {
        // next(err) most often stands behind if (err). It counts when there is no other way on.
        return wait();
      }
    }
    if (next.went >= MAX_NEXT || chain.count >= MAX_COUNT) {
      // Too many ways: the rest runs once behind this function, with what holds on all of them.
      next.more = true;
      return wait();
    }
    next.went++;
    chain.count++;
    const saved = [a.facts, a.frame, a.open, a.depth, a.exprDepth, a.far];
    let frame = a.frame;
    while (frame.up) frame = frame.up;
    try {
      [a.frame, a.open, a.depth, a.exprDepth, a.far] = [frame, null, 0, 0, 0];
      a.addFacts(facts);
      this.go(a, chain, next.at + 1);
    } finally {
      [a.facts, a.frame, a.open, a.depth, a.exprDepth, a.far] = saved;
    }
    return UNDEF;
  }

  isTrue(v) {
    switch (v.k) {
      case 'lit': return Boolean(v.v);
      case 'un': return v.vs.every((x) => this.isTrue(x));
      case 'ext': return v.role !== 'unknown';
      case 'text':
      case 'inst':
      case 'obj':
      case 'arr':
      case 'fn':
      case 'cls':
      case 'map':
      case 'set': return true;
      default: return false;
    }
  }

  // What a decorator of the package takes out of the request: createParamDecorator((data, ctx) => ...). null: the
  // decorator is none of these.
  ownDecorator(a, d, fn) {
    const call = d.expression.type === 'CallExpression' ? d.expression : null;
    const saved = [a.facts, a.journal, a.rootSteps];
    [a.facts, a.journal, a.rootSteps] = [null, new Map(), 0];
    try {
      let made = a.eval(call ? call.callee : d.expression, fn.scope);
      let [first] = call?.arguments ?? EMPTY;
      // function Sorting() { return createParamDecorator(...); }
      if (call && isFn(made)) [made, first] = [a.eval(call, fn.scope), undefined];
      if (made.k !== 'ext' || made.role !== 'param-decorator') return null;
      const data = made.data ?? (first && !/Pipe$/.test(labelOf(first.type === 'NewExpression' ? first.callee : first)) ? a.eval(first, fn.scope) : UNDEF);
      const { factory, kind } = made;
      const context = src('req', 'context');
      const parts = (list) => obj(new Map(Object.entries(list).map(([key, v]) => [key, new Cell(v)])));
      const given = kind === 'resolver' ? [parts({ root: unk('root'), args: src('request', 'args'), context, info: unk('info') })]
        : kind === 'action' ? [parts({ request: src('req', 'request'), context, response: unk('response'), next: unk('next') }), unk('value')] : [data, context];
      const out = a.call(factory, factory.self ?? UNDEF, given, d.expression);
      // Nothing at all is what comes out of a function that was not understood.
      return out.k === 'never' || (out.k === 'lit' && out.v === undefined) ? unk('decorator') : out;
    } finally {
      for (const [cell, old] of a.journal) {
        cell.v = old;
        cell.wrote = nextSerial();
      }
      [a.facts, a.journal, a.rootSteps] = saved;
    }
  }

  // The context of NestJS leads to the request: context.switchToHttp().getRequest(), context.getArgByIndex(0).
  hostContext(a, req, key, args) {
    switch (key) {
      case 'switchToHttp':
      case 'switchToWs':
      case 'switchToRpc':
      case 'getContext': return req;
      case 'getRequest': return a.child(req, 'request');
      case 'getArgByIndex': return args[0]?.k === 'lit' && args[0].v === 0 ? a.child(req, 'request') : null;
      case 'getData': return a.known(a.child(req, 'message'));
      case 'getArgs': return a.known(a.child(req, 'args'));
      case 'getResponse':
      case 'getNext': return unk('response');
      default: return null;
    }
  }

  // c.set('user', ...) and c.get('user') of Hono. In other frameworks get() reads a header.
  contextMethod(a, req, key, args) {
    const host = this.hostContext(a, req, key, args);
    if (host) return host;
    // request.all(), request.qs() and request.only(['sort']) of AdonisJS
    if (args.length ? (key === 'only' || key === 'except') && args[0].k === 'arr' : key === 'all' || key === 'qs') return a.known(a.child(req, key === 'qs' ? 'query' : 'input'));
    const name = args.length ? a.keyText(args[0]) : null;
    if (name === null) return null;
    if (key === 'input') return a.known(a.child(a.child(req, 'input'), name));
    if (key === 'set' && args.length === 2) {
      a.setProp(a.child(req, 'var'), name, args[1]);
      return UNDEF;
    }
    if (key === 'get' && args.length === 1 && (req.hono || req.kids?.get('var')?.own?.has(name))) return a.getProp(a.child(req, 'var'), name);
    return null;
  }

  // reply.code(400).send(...): every method answers with the reply, and some of them end the request.
  replyMethod(a, res, key, args, node, label) {
    if (args.some(isFn)) this.library.unknownCall(a, label, args, node);
    if (/^(?:send|redirect|sendFile|download|view|callNotFound|hijack)$/.test(key)) a.addFacts([[res.answered, SENT]]);
    return res;
  }
}

module.exports = { Entries, covers };
