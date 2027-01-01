'use strict';

// Checks that stand in front of a handler: express-validator, celebrate, the schemas of Fastify, Hapi, Hono, tRPC and
// similar builders, and the ValidationPipe of Nest with a class that has decorators. validators.cjs says what a schema
// does with a value. This file says which schema runs in front of which function, and whether a request that does not
// fit is refused there or whether the handler has to look at the result.

const T = require('./text-safety.cjs');
const { Cell, UNDEF, EMPTY, lit, unk, src, obj, arr, ext, union, isText, nextSerial } = require('./values.cjs');
const { labelOf, meet, meetAll, RAN, Journal } = require('./interp.cjs');
const { readJson } = require('./project.cjs');
const { Checks: Schemas, rules } = require('./validators.cjs');

const {
  ANY, TEXT, rule, unreadRule, number, date, step, transform, refine, array, both, fallback, oneOf, object, pipe,
  unread, settle, problem, problems, checkResult, compareCount, fresh, isSchema, isFunction, isTrue, isFalse, isNo, textOf, flat, context,
} = rules;

const VERB = /^(?:get|post|put|patch|delete|del|all|options|head|use)$/;
// Where a request keeps what these functions name.
const PLACES = { query: 'query', querystring: 'query', params: 'params', param: 'params', path: 'params', body: 'body', json: 'body', form: 'body', payload: 'payload', headers: 'headers', header: 'headers', cookies: 'cookies', cookie: 'cookies', state: 'state', signedCookies: 'signedCookies' };
const PLACE_NAMES = Object.entries(PLACES);
const EVERYWHERE = ['body', 'cookies', 'headers', 'params', 'query'];
const HONO = { zValidator: 'zod', sValidator: 'zod', vValidator: 'valibot', tbValidator: 'typebox', scValidator: null, arktypeValidator: null, typiaValidator: null, validator: null };
const EARLY = { weak: 'the promise of run() is not awaited, so its check has not looked at the value yet' };
const FAILED = { side: 1 }; // [req.failed, FAILED]: a check of this request has found an error
// The statement can stand under the same condition, and the other way can hold a check of its own: neither is followed.
const PARTLY = { weak: 'run() stands under a condition, and the analysis does not know whether this value can get here without the check', unread: true };
const UNCHANGED = { weak: 'run() stands under a condition, and the analysis does not know whether this value can get here without the conversion', unread: true };
// What the request sent, below the conversions that a condition has put over it.
const asSent = (v) => (v.k === 'safe' ? asSent(v.base) : v.layers && v.ways ? asSent(v.ways[0].v) : v);
const RESPONSES = /^(?:text|json|body|html|redirect|newResponse|notFound)$/;
const INPUTS = /^(?:input|schema|inputSchema|validator|inputValidator)$/;
const RESOLVERS = /^(?:query|mutation|subscription|handler|action|stateAction|resolver)$/;
const WATCHED = /^(?:get|post|put|patch|delete|del|all|options|head|use|route|openapi|valid|addSchema|setValidatorCompiler|input|schema|inputSchema|validator|inputValidator)$/;
const MAPPED = /^(?:PartialType|PickType|OmitType|IntersectionType)$/;
// Decorators that describe a field and do not check it.
const QUIET = /^(?:Api\w*|Expose|Exclude|Field|(?:Primary|PrimaryGenerated|Create|CreateDate|Update|UpdateDate|DeleteDate|Version|ObjectId|View|Virtual|Join)?Column|Prop|Index|Unique|Property|OneToMany|ManyToOne|OneToOne|ManyToMany|JoinTable|Allow)$/;
const CONVERTED = 'is converted by class-transformer';
// Methods of express-validator that check no characters.
const SAYS_NOTHING = /^(?:optional|withMessage|bail|hide|exists|notEmpty|isEmpty|isString|isLength|isByteLength|isArray|isObject|ltrim|rtrim|stripLow|toArray)$/;

const bracketed = (text, at) => {
  // The text between this bracket and its partner.
  let depth = 0;
  for (let i = at; i < text.length && i < at + 4000; i++) {
    if ('([{'.includes(text[i])) depth++;
    else if (')]}'.includes(text[i]) && --depth === 0) return text.slice(at + 1, i);
  }
  return text.slice(at + 1, at + 4000);
};
// A quote or a comment without an end goes on to the end of the file, so that each character is read once.
const withoutComments = (text) => text.replace(/("(?:[^"\\\n]|\\.)*"?|'(?:[^'\\\n]|\\.)*'?|`(?:[^`\\]|\\[\s\S])*`?)|\/\/[^\n]*|\/\*(?:[^*]|\*(?!\/))*(?:\*\/|$)/g, (m, s) => s ?? ' ');
const inside = (dir, file) => dir === '' || file.startsWith(dir + '/');
const isChain = (v) => v.k === 'ext' && v.role === 'chain';
// Whether this code can refuse a value: it holds a throw.
function canThrow(node) {
  const list = [node];
  for (let n = 0; list.length && n < 4000; n++) {
    const x = list.pop();
    if (x.type === 'ThrowStatement') return true;
    for (const v of Object.values(x)) for (const y of Array.isArray(v) ? v : [v]) if (y && typeof y.type === 'string') list.push(y);
  }
  return false;
}
const isRecord = (r, depth = 0) => r.t === 'object' || (depth < 4 && (r.list ?? (r.of?.t ? [r.of] : EMPTY)).some((x) => isRecord(x, depth + 1)));
const dirOf = (file) => (file.includes('/') ? file.slice(0, file.lastIndexOf('/')) : '');

class Checks extends Schemas {
  constructor(library) {
    super(library);
    this.named = new Map(); // schemas of fastify.addSchema()
    this.compiler = null; // the function of fastify.setValidatorCompiler()
    this.collected = null; // what registerDecorator() was called with
    this.tested = null; // what validate() said while a pipe of the package runs
    this.classRules = new Map();
    this.texts = new Map(); // what mentions() found
    this.versions = new Map(); // what major() found
    this.apps = null; // the applications of Nest and their global pipes
  }

  // ----- packages ----------------------------------------------------------------------------------------

  packageValue(name, key) {
    const known = super.packageValue(name, key);
    if (known !== undefined) return known;
    const fn = (lib) => ext('schema-fn', { lib, fn: key, name: `${lib}.${key}` });
    const isDefault = key === 'default';
    if (/^express-validator(?:\/(?:check|filter))?$/.test(name)) return isDefault ? null : fn('express-validator');
    if (Object.hasOwn(HONO, key) && /^(?:@hono\/(?:zod|standard|valibot|typebox|arktype|typia|schema)-validator|hono\/validator)$/.test(name)) return fn('hono');
    switch (name) {
      case 'celebrate':
        if (key === 'Joi') return ext('schema-lib', { lib: 'joi', name: 'joi' });
        if (key === 'Segments') return obj(new Map(['query', 'body', 'params', 'headers', 'cookies', 'signedCookies'].map((s) => [s.toUpperCase(), new Cell(lit(s))])));
        return isDefault ? null : fn('celebrate');
      case '@hono/zod-openapi':
        if (key === 'z') return ext('schema-lib', { lib: 'zod', name: 'zod' });
        return key === 'createRoute' ? ext('schema-fn', { lib: 'same', fn: key, name: key }) : undefined;
      case 'hapi':
      case '@hapi/hapi': return key === 'server' || key === 'Server' ? ext('class', { of: 'hapi', name: 'Hapi.Server' }) : isDefault ? null : undefined;
      case 'class-validator':
      case 'class-transformer': return isDefault ? null : fn(name);
      case '@nestjs/common': return key === 'ValidationPipe' ? ext('class', { of: 'pipe', name: key }) : key === 'applyDecorators' ? fn('class-validator') : undefined;
      case '@nestjs/mapped-types':
      case '@nestjs/swagger':
      case '@nestjs/graphql': return MAPPED.test(key) ? fn('class-validator') : undefined;
      case 'nestjs-zod':
      case 'nestjs-zod/dto':
        if (key === 'ZodValidationPipe') return ext('class', { of: 'pipe', name: key, zod: true });
        return key === 'createZodDto' ? fn('class-validator') : undefined;
      default: return undefined;
    }
  }

  factory(a, ns, key, args, node) {
    switch (ns.lib) {
      case 'express-validator': return this.expressValidator(a, ns, key, args, node);
      case 'celebrate': return this.celebrate(a, key, args, node);
      case 'hono': return this.honoGuard(a, key, args, node);
      case 'class-validator': return this.classValidator(a, key, args, node);
      case 'class-transformer': return this.classTransformer(a, key, args, node);
      default: return super.factory(a, ns, key, args, node);
    }
  }

  construct(a, cls, args) {
    if (cls.role === 'class' && cls.of === 'hapi') return this.hapi(a, args[0]);
    if (cls.role === 'class' && cls.of === 'pipe') return { ...ext('pipe', { name: cls.name, zod: cls.zod, key: fresh() }), ...this.pipeOptions(a, args[0]) };
    // new ExpressValidator({ ownCheck }, { ownSanitizer })
    if (cls.role === 'schema-fn' && cls.lib === 'express-validator') return ext('schema-lib', { lib: 'express-validator', name: 'express-validator', custom: args.length > 0 });
    return super.construct(a, cls, args);
  }

  call(a, fn, args, node, name) {
    if (this.plain) return (this.plain = undefined);
    if (fn.role === 'class' && fn.of === 'hapi') return this.hapi(a, args[0]);
    const known = super.call(a, fn, args, node);
    if (known !== undefined || fn.holder || (fn.role !== 'unknown' && fn.role !== 'module')) return known;
    return this.hinted(a, fn, fn.key ?? '', args, () => this.library.call(a, fn, args, node, name));
  }

  method(a, target, key, args, node, callee) {
    if (this.plain) return (this.plain = undefined);
    const known = super.method(a, target, key, args, node);
    if (known !== undefined) return known;
    if (target.k === 'ext') {
      switch (target.role) {
        case 'toolkit': return key === 'takeover' ? { k: 'never' } : target;
        case 'chain': return this.chainMethod(a, target, key, args, node);
        case 'chains': return key === 'run' ? this.checked(a, target, args[0]) : undefined;
        case 'procedure': return this.procedureMethod(a, target, key, args, node, callee);
        case 'hapi': return this.hapiMethod(a, target, key, args, node, callee);
        case 'schema-fn': return key === 'withDefaults' && target.fn === 'validationResult' ? target : undefined;
        default:
      }
    }
    if (key === 'run' && target.k === 'arr' && target.items.some(isChain)) return this.checked(a, target, args[0]); // checkSchema().run(req)
    const out = WATCHED.test(key) ? this.watched(a, target, key, args, node, callee) : undefined;
    if (out !== undefined || (target.k !== 'unk' && !(target.k === 'ext' && target.role === 'unknown' && !target.holder))) return out;
    return this.hinted(a, target, key, args, () => this.library.method(a, target, key, args, node, callee));
  }

  // validate({ query: schema }), validate(schema, 'query'), validator.query(schema) of a package that was not read: what
  // comes out may stand in front of a handler. The call itself is read like any other (it may be a database call with a
  // schema for the rows). undefined: no schema among the arguments.
  hinted(a, target, key, args, call) {
    if (!args.length || args.length > 4 || args.some((v) => v.k === 'fn')) return undefined;
    const list = [];
    const place = args.map(textOf).find((s) => s && Object.hasOwn(PLACES, s)) ?? (Object.hasOwn(PLACES, key) ? key : null);
    for (const v of args) {
      if (isSchema(v)) {
        const s = this.ruleOf(a, v, 'zod');
        // The schema of a whole request names its parts.
        const parts = !place && s.t === 'object' ? PLACE_NAMES.filter(([name]) => s.shape.has(name) && isRecord(s.shape.get(name))) : EMPTY;
        if (parts.length) for (const [name, where] of parts) list.push([where, s.shape.get(name)]);
        else for (const where of place ? [PLACES[place]] : ['query', 'params', 'body']) list.push([where, s]);
      } else if (v.k === 'obj') {
        for (const [name, where] of PLACE_NAMES) {
          const part = v.props.has(name) ? a.read(v.props.get(name)) : UNDEF;
          if (isSchema(part) || (part.k === 'obj' && this.holdsSchema(a, part))) list.push([where, this.joiRule(a, part)]);
        }
      }
    }
    if (!list.length) return undefined;
    this.plain = true; // the next call or method comes from here and is not looked at again
    const out = call();
    return out.k === 'unk' && out !== target ? { ...out, hints: list } : out;
  }

  holdsSchema(a, v) {
    let n = 0;
    for (const cell of v.props.values()) {
      if (isSchema(a.read(cell))) return true;
      if (++n > 40) break;
    }
    return false;
  }

  // Comparisons of the number of errors.
  count(op, a, b) {
    return compareCount(op, a, b);
  }

  // Calls on objects that may be a router, a request or a builder of another package.
  watched(a, target, key, args, node, callee) {
    const [first = UNDEF, second = UNDEF] = args;
    if (key === 'valid') return target.k === 'src' && target.o === 'req' ? this.valid(a, target, textOf(first)) : undefined;
    if (key === 'addSchema' && first.k === 'obj' && this.project.uses('fastify')) {
      this.share(a, { shared: this.named }, first);
      return target;
    }
    if (key === 'setValidatorCompiler' && isFunction(first) && this.project.uses('fastify')) {
      this.compiler = first;
      return target;
    }
    if (INPUTS.test(key)) {
      const isOpen = first.k === 'fn' || first.k === 'unk' || (first.k === 'ext' && first.role === 'unknown');
      const isInput = isSchema(first) || (isOpen && key === 'input' && args.length === 1 && this.project.uses('@trpc/server'));
      return isInput ? this.procedureMethod(a, ext('procedure', { inputs: [], key: fresh(), name: 'procedure' }), key, args, node, callee) : undefined;
    }
    if (key === 'openapi' && first.k === 'obj' && second.k === 'fn') return this.openApi(a, target, first, args.slice(1), node);
    if (key === 'route') return this.routes(a, target, first, node, false);
    if (VERB.test(key) && this.project.uses('fastify') && args.some((v) => v.k === 'obj' && v.props.has('schema')) && this.library.isRoute(target, key, args)) {
      this.register(a, target, key, args.flatMap((v) => (v.k === 'obj' ? this.fastifyParts(a, v, node) : [v])));
      return target;
    }
    return undefined;
  }

  // ----- in front of a handler ---------------------------------------------------------------------------

  // The handlers of one route, with the checks between them.
  register(a, target, verb, args) {
    this.library.entries.register(a, target, verb, args);
  }

  // Whether a value checks a request without being a function of the package, as in app.use(celebrate(...)).
  isGuard(v, depth = 0) {
    if (v.k === 'arr') return depth < 3 && v.items.slice(0, 40).some((x) => this.isGuard(x, depth + 1));
    return Boolean(v.hints) || (v.k === 'ext' && (v.role === 'chain' || v.role === 'chains' || v.role === 'guard'));
  }

  // What such a check says about the request. sure: it always runs before the handler.
  inFront(a, v, req, sure) {
    if (!sure || req?.k !== 'src' || v.k === 'arr' || !this.isGuard(v)) return;
    if (v.hints) this.hint(a, v, req);
    else if (v.role === 'guard') this.guard(a, v, req);
    else this.attach(a, v, req);
  }

  // A package got a schema and was not read: it may refuse what does not fit, or only write a line about it. So the
  // values that the schema limits are worth a look and no more.
  hint(a, v, req) {
    const holders = [req, ...(this.project.uses('koa') ? [a.child(req, 'request')] : []), ...(this.project.uses('hono') ? [a.child(req, 'req')] : [])];
    for (const holder of holders) {
      this.mark(a, holder);
      for (const [where, s] of v.hints) {
        const raw = a.known(a.child(holder, where));
        const c = context(null, { strict: false });
        this.run(a, s, raw, c);
        this.remember(a, raw, c.facts.map(([x, check]) => [x, { weak: `${check.why ?? check.weak ?? 'is checked'}, in a package that was not read`, unread: true }]));
      }
    }
  }

  guard(a, v, req) {
    const holder = v.lib === 'hono' ? a.child(req, 'req') : req;
    this.mark(a, req);
    this.mark(a, holder);
    for (const [where, { s, more }] of v.parts) {
      const place = PLACES[where] ?? where;
      const raw = a.known(a.child(holder, place));
      const c = context(v.node, { strict: !v.loose, ...more });
      const out = this.run(a, s, raw, c);
      if (v.lib === 'hono') (holder.valid ??= new Map()).set(where, out);
      else holder.kids.set(place, out);
      if (v.loose) holder.kids.set('validationError', problem([...(holder.problems = [...(holder.problems ?? EMPTY), ...c.facts])]));
      else {
        a.addFacts(c.facts);
        // What was checked can still be read: c.req.query('sort'), or the value that a function of the schema handed back.
        this.remember(a, raw, c.facts);
      }
    }
  }

  // Tells the parts of a value of this request what a check found out about them.
  remember(a, v, facts, depth = 0) {
    if (!facts.length || depth > 3) return;
    for (const [key, part] of v.kids ?? EMPTY) {
      this.remember(a, part, facts, depth + 1);
      v.kids.set(key, settle(a, part, facts));
    }
  }

  // A request that was checked is not the same as one that was not, also where the result of a call is used again. The
  // call that checks it has changed it, so it is read again for the request of another route.
  mark(a, req) {
    req.type = 'checked ' + nextSerial();
    req.kids ??= new Map();
    a.oldest = 0;
  }

  // c.req.valid('query'): only a validator in front of the handler makes this value.
  valid(a, req, where) {
    if (where !== null && req.valid?.has(where)) return req.valid.get(where);
    return this.project.uses('hono') ? unread(a.child(req, PLACES[where] ?? 'body'), 'a validator that was not found') : undefined;
  }

  // ----- express-validator -------------------------------------------------------------------------------

  expressValidator(a, ns, key, args, node) {
    const [first = UNDEF, second = UNDEF] = args;
    const place = Object.hasOwn(PLACES, key) ? PLACES[key] : null;
    if (key === 'check' || place) return this.fieldChain({ where: ns.where ?? (place ? [place] : EVERYWHERE), fields: this.fieldsOf(a, first), node, custom: ns.custom });
    switch (key) {
      case 'buildCheckFunction': return ext('schema-fn', { lib: 'express-validator', fn: 'check', name: key, where: this.placesOf(first), key: fresh() });
      case 'checkExact': return arr(flat(flat(args)));
      case 'checkSchema': return this.chainsOf(a, first, second, node);
      case 'oneOf': return ext('chains', { name: 'express-validator', key: fresh(), groups: flat([first]).map((v) => flat([v])) });
      case 'validationResult': return checkResult(this.finished(a, first), first.failed ? [[first.failed, FAILED]] : EMPTY);
      case 'matchedData': return this.matched(a, first, second);
      default: return undefined;
    }
  }

  // steps: rules in the order of the calls; not: the next check is turned round; off: behind if(); custom: with checks
  // of the package.
  fieldChain(more) {
    return ext('chain', { name: 'express-validator', key: fresh(), steps: EMPTY, not: false, off: false, custom: false, ...more });
  }

  placesOf(v) {
    return flat([v]).map(textOf).filter((s) => s && Object.hasOwn(PLACES, s)).map((s) => PLACES[s]);
  }

  fieldsOf(a, v) {
    if (v.k === 'lit' && v.v === undefined) return [''];
    const list = v.k === 'arr' ? a.constantsOf(a.elementOf(v)) : a.constantsOf(v);
    return list ? list.filter((x) => typeof x === 'string').slice(0, 40) : [];
  }

  chainMethod(a, v, key, args, node) {
    const [first = UNDEF, second = UNDEF] = args;
    const next = (more) => this.fieldChain({ where: v.where, fields: v.fields, node: v.node, steps: v.steps, off: v.off, custom: v.custom, unless: v.unless, ...more });
    const add = (r) => next({ steps: v.steps.length < 60 ? [...v.steps, r] : [unreadRule('a long chain')] });
    const check = (r) => (v.not || v.off || !r ? next() : add(r));
    // Behind if() a conversion happens or not.
    const change = (r) => add(v.off ? oneOf([r, ANY]) : r);
    switch (key) {
      case 'not': return next({ not: !v.not });
      case 'if': return next({ off: true });
      case 'run': return this.checked(a, v, first);
      // What the promise of an async function holds is not looked at: async (v) => OK.includes(v) refuses nothing.
      case 'custom': return check(refine(first, { rejects: true }));
      case 'isString': return check(TEXT);
      case 'customSanitizer': return change(rule('convert', { of: transform(first) }));
      case 'toInt': case 'toFloat': case 'toBoolean': return change(rule('convert', { to: 'number', why: `is converted by ${key}()` }));
      case 'toDate': return change(rule('convert', { to: 'date' }));
      case 'trim': return change(first.k === 'lit' && first.v === undefined ? step('trim') : ANY);
      case 'toLowerCase': case 'toUpperCase': return change(step(key));
      case 'whitelist': case 'blacklist': return change(textOf(first) === null ? ANY : rule('replace', { from: lit({ re: `[${key === 'whitelist' ? '^' : ''}${first.v}]`, flags: 'g' }), by: lit('') }));
      // Quotes, slashes and angle brackets become &#x27; and so on.
      case 'escape': return change(rule('convert', { check: { form: 'pattern', mask: T.ALL & ~T.charsOf('\'"`<>/\\'), words: Infinity, dash: true, why: 'has its quotes replaced by escape()' } }));
      // What was checked before is not true for the new text.
      case 'unescape': case 'normalizeEmail': return change(rule('convert', { why: key }));
      case 'default': return change(fallback('default', ANY, first));
      case 'replace': return change(fallback('default', ANY, second));
      default: return check(this.validatorRule(a, key, args, `${key}()`) ?? (v.custom && !SAYS_NOTHING.test(key) ? unreadRule(`${key}()`) : null));
    }
  }

  // chain.run(req): a promise of the errors, as validationResult() gives them. when: a mark for that promise. Until
  // somebody has waited for it, the check has not looked at the value, and a conversion has not happened.
  checked(a, v, req = UNDEF) {
    if (req.k !== 'src') return this.arrives(a, checkResult(EMPTY), EMPTY, true);
    const chains = flat([v]).filter((x) => x.k === 'ext');
    const when = { k: 'branches', failed: (req.failed ??= { k: 'branches' }) };
    const found = chains.flatMap((x) => this.attach(a, x, req, when));
    const facts = found.flatMap((x) => x.facts);
    when.says = facts.filter(([, c]) => c.side === undefined);
    const after = found.length ? [[when, RAN], ...facts.filter(([, c]) => c.ran)] : EMPTY;
    return this.arrives(a, checkResult(found, [[req.failed, FAILED]]), a.whenThere(chains.find((x) => x.unless) ?? v, after, (x) => this.does(a, x, req)), true);
  }

  // What is known of a request when this value has run on it: a chain, a list of them, or a promise.
  does(a, v, req) {
    if (v.pending) return a.settled(v).after;
    if (v.k === 'un') return meetAll(v.vs.map((x) => this.does(a, x, req)));
    return flat([v]).flatMap((x) => (x !== v ? this.does(a, x, req) : x.role === 'chain' || x.role === 'chains' ? this.found(a, x, req).flatMap((f) => f.facts) : EMPTY));
  }

  // What the request knows of its checks at this place.
  finished(a, req) {
    return (req.checks ?? EMPTY).map((x) => {
      const ran = x.when ? a.factAbout(a.facts, x.when) : RAN;
      if (ran && !ran.left) return x;
      this.mark(a, req); // the same call says more when it comes later
      return { ...x, facts: x.facts.filter(([, c]) => c.side === undefined).map(([v]) => [v, ran ? ran.left.get(v) ?? PARTLY : EARLY]) };
    });
  }

  // checkSchema({ sort: { in: ['query'], isIn: { options: [['name', 'price']] } } })
  chainsOf(a, schema, places, node) {
    if (schema.k !== 'obj') return arr([]);
    const out = [];
    for (const [field, cell] of [...schema.props].slice(0, 200)) {
      const def = a.read(cell);
      if (def.k !== 'obj' || def.rest) continue;
      const own = this.placesOf(def.props.has('in') ? a.getProp(def, 'in') : places);
      let chain = this.fieldChain({ where: own.length ? own : EVERYWHERE, fields: [field], node });
      for (const [key, part] of def.props) {
        if (/^(?:in|errorMessage|optional|bail|exists)$/.test(key)) continue;
        const v = a.read(part);
        if (isFalse(v)) continue;
        const options = v.k === 'obj' && v.props.has('options') ? a.getProp(v, 'options') : UNDEF;
        if (v.k === 'obj' && isTrue(a.getProp(v, 'negated'))) chain = this.chainMethod(a, chain, 'not', [], node);
        chain = this.chainMethod(a, chain, key, options.k === 'arr' ? options.items : options === UNDEF ? [] : [options], node);
      }
      out.push(chain);
    }
    return arr(out);
  }

  // Runs a chain on a request. What it finds out waits in req.checks until validationResult() is asked.
  attach(a, v, req, when = null) {
    this.mark(a, req);
    const found = this.found(a, v, req, when);
    req.checks = [...(req.checks ?? EMPTY), ...found].slice(-200);
    return found;
  }

  // when: null for a chain in front of the handler. undefined: only looks what the chain would find out.
  found(a, v, req, when) {
    if (v.role !== 'chains') return this.outcomes(a, v, req, when);
    // One group has to pass, and which one is not known.
    const facts = v.groups.slice(0, 24).map((group) => group.filter(isChain).flatMap((x) => this.outcomes(a, x, req, when).flatMap((f) => f.facts)));
    return [{ name: null, facts: facts.length && v.groups.length <= 24 ? facts.reduce(meet) : EMPTY, when }];
  }

  outcomes(a, v, req, when) {
    const s = pipe(...v.steps);
    const out = [];
    for (const place of v.where) {
      // The query of Express 5 is made again whenever it is read, so a conversion does not stay there.
      const stays = place !== 'query' || this.major('express') < 5;
      for (const field of v.fields) {
        const names = field.split(/[.[\]]+/).filter(Boolean).map((x) => x.replace(/^['"]|['"]$/g, ''));
        const last = names.pop();
        const part = (at, name) => (name === '*' ? a.elementOf(at) : a.getProp(at, name));
        const holder = names.slice(0, 12).reduce(part, a.child(req, place));
        const raw = last === undefined ? holder : part(holder, last);
        const c = context(v.node, { strict: false });
        const value = this.run(a, s, raw, c);
        // The checks in front of a conversion say something about its result too.
        if (value !== raw) for (let good = this.run(a, s, raw, context(v.node)); good.k === 'safe' && good !== value; good = good.base) c.facts.push([value, good.check]);
        if (value !== raw && stays && last !== undefined && last !== '*' && holder.kids && when !== undefined) {
          let now = value;
          if (when) {
            // The value from before stays as well: only who knows this mark knows that the conversion has happened.
            const mark = { k: 'branches', field: holder, key: last, at: nextSerial(), base: raw.k === 'safe' ? raw.base : raw, sent: asSent(raw), note: UNCHANGED };
            now = a.choose([{ v: holder.kids.get(last) ?? raw, facts: [[mark, { side: 0 }]] }, { v: value, facts: [[mark, RAN]] }]);
            now.layers = Boolean(now.ways);
            c.facts.push([mark, RAN]);
          }
          holder.kids.set(last, now);
        }
        out.push({ name: names.length || last === undefined || last === '*' ? null : last, field, value, facts: c.facts, when });
      }
    }
    return out;
  }

  // The newest main version that a package.json of the project asks for. Infinity: not known.
  major(name) {
    let out = this.versions.get(name);
    if (out) return out;
    out = 0;
    for (const [file, text] of this.project.json) {
      if (!/(?:^|\/)package\.json$/i.test(file)) continue;
      const m = readJson(text);
      const wanted = m?.dependencies?.[name] ?? m?.devDependencies?.[name];
      if (wanted !== undefined) out = Math.max(out, Number(/\d{1,6}/.exec(String(wanted))?.[0] ?? Infinity));
    }
    this.versions.set(name, out ||= Infinity);
    return out;
  }

  // matchedData(req): the values that passed their checks.
  matched(a, req, options) {
    if (req.k !== 'src') return undefined;
    const open = () => unread(a.child(req, 'body'), 'matchedData()');
    if (!req.checks) return open();
    const all = options.k === 'obj' && options.props.has('onlyValidData');
    const known = this.finished(a, req).flatMap((x) => x.facts);
    const out = obj(new Map(), req.checks.some((x) => x.name === null) ? open() : null);
    for (const { name, value, facts } of req.checks) {
      if (name === null) continue;
      const v = all ? value : settle(a, value, [...known, ...facts]);
      out.props.set(name, new Cell(out.props.has(name) ? union([a.read(out.props.get(name)), v]) : v));
    }
    return out;
  }

  // ----- celebrate, Hono ---------------------------------------------------------------------------------

  // celebrate({ [Segments.QUERY]: Joi.object({ ... }) }, options): answers 400 by itself.
  celebrate(a, key, args, node) {
    const [schema = UNDEF, options = UNDEF] = key === 'celebrator' ? [args[2], args[1]] : args;
    if (key !== 'celebrate' && !(key === 'celebrator' && args.length > 2)) return undefined;
    if (schema.k !== 'obj') return undefined;
    const parts = new Map();
    for (const [where, cell] of schema.props) if (Object.hasOwn(PLACES, where)) parts.set(where, { s: this.joiRule(a, a.read(cell)), more: this.joiOptions(a, options) });
    return ext('guard', { lib: 'celebrate', name: 'celebrate', key: fresh(), node, parts });
  }

  // zValidator('query', schema), validator('query', (value, c) => ...)
  honoGuard(a, key, args, node) {
    const [where = UNDEF, v = UNDEF] = args;
    if (textOf(where) === null) return undefined;
    const s = key === 'validator' ? rule('transform', { fn: v, stops: RESPONSES }) : HONO[key] ? this.ruleOf(a, v, HONO[key]) : unreadRule(`${key}()`);
    return ext('guard', { lib: 'hono', name: key, key: fresh(), node, parts: new Map([[where.v, { s }]]) });
  }

  // app.openapi(createRoute({ request: { query: schema, body: { content: { 'application/json': { schema } } } } }), handler)
  openApi(a, target, route, handlers, node) {
    const request = a.getProp(route, 'request');
    const parts = new Map();
    if (request.k === 'obj') {
      for (const [from, to] of [['query', 'query'], ['params', 'param'], ['headers', 'header'], ['cookies', 'cookie']]) if (request.props.has(from)) parts.set(to, { s: this.ruleOf(a, a.getProp(request, from), 'zod') });
      const content = request.props.has('body') ? a.getProp(a.getProp(request, 'body'), 'content') : UNDEF;
      if (content.k === 'obj') for (const [type, cell] of content.props) parts.set(/json/.test(type) ? 'json' : 'form', { s: this.ruleOf(a, a.getProp(a.read(cell), 'schema'), 'zod') });
    }
    const path = a.getProp(route, 'path');
    const verb = textOf(a.getProp(route, 'method')) ?? 'all';
    this.register(a, target, verb, [path, ext('guard', { lib: 'hono', name: 'createRoute', key: fresh(), node, parts }), ...handlers]);
    return target;
  }

  // ----- routes that are written as an object: Fastify and Hapi ------------------------------------------

  // route({ url, schema, handler }) of Fastify, route({ path, options: { validate }, handler }) of Hapi, also in a list.
  // undefined: no route with a check in it.
  routes(a, target, v, node, always, defaults = null) {
    const list = flat([v]).filter((r) => r.k === 'obj' && (r.props.has('path') || r.props.has('url')));
    const settings = (r) => (r.props.has('options') ? a.getProp(r, 'options') : r.props.has('config') ? a.getProp(r, 'config') : UNDEF);
    if (!list.length || (!always && !list.some((r) => (r.props.has('schema') && this.project.uses('fastify')) || (settings(r).k === 'obj' && settings(r).props.has('validate'))))) return undefined;
    for (const r of list) {
      const options = settings(r);
      const path = a.getProp(r, r.props.has('url') ? 'url' : 'path');
      const verb = textOf(a.getProp(r, 'method'))?.toLowerCase() ?? 'all';
      let parts = this.fastifyParts(a, r, node);
      if (options.k === 'obj') {
        const pre = options.props.has('pre') ? flat(flat([a.getProp(options, 'pre')])).map((x) => (x.k === 'obj' ? a.getProp(x, 'method') : x)).filter((x) => x.k === 'fn') : [];
        parts = [...this.hapiGuard(a, a.getProp(options, 'validate'), defaults, node), ...pre, a.getProp(r.props.has('handler') ? r : options, 'handler')];
      }
      this.register(a, target, verb, [path, ...parts]);
    }
    return target;
  }

  // Fastify checks the request between two groups of hooks and answers 400 by itself.
  fastifyParts(a, options, node) {
    if (!options.props.has('schema')) return [options];
    const early = obj();
    const late = obj(new Map(options.props), options.rest);
    late.props.delete('schema');
    for (const key of ['onRequest', 'preParsing', 'preValidation']) {
      if (!late.props.has(key)) continue;
      early.props.set(key, late.props.get(key));
      late.props.delete(key);
    }
    const schema = a.getProp(options, 'schema');
    const parts = new Map();
    const add = (where, v) => parts.set(where, { s: this.fastifyRule(a, v, node) });
    if (schema.k === 'obj') {
      for (const [where, cell] of schema.props) if (/^(?:querystring|query|params|body|headers)$/.test(where)) add(where, a.read(cell));
    }
    // A part that was not read may hold any of them.
    if (schema.k !== 'obj' || schema.rest) for (const where of ['querystring', 'params', 'body']) if (!parts.has(where) && !(where === 'querystring' && parts.has('query'))) parts.set(where, { s: unreadRule('a Fastify schema') });
    const loose = options.props.has('attachValidation') && !isNo(a.getProp(options, 'attachValidation'));
    return [early, ext('guard', { lib: 'fastify', name: 'a Fastify schema', key: fresh(), node, parts, loose }), late];
  }

  fastifyRule(a, v, node) {
    if (isSchema(v)) return this.ruleOf(a, v, 'json');
    if (v.k === 'obj' && v.props.has('content') && !v.props.has('type')) {
      const content = a.getProp(v, 'content');
      return content.k === 'obj' && !content.rest && content.props.size ? oneOf([...content.props.values()].map((cell) => this.fastifyRule(a, a.getProp(a.read(cell), 'schema'), node))) : unreadRule('a Fastify schema');
    }
    // { sort: { type: 'string' } } is short for an object with these properties.
    const full = v.k !== 'obj' || ['type', 'properties', '$ref', 'oneOf', 'anyOf', 'allOf', 'enum', 'const', '$merge', '$patch'].some((key) => v.props.has(key) && a.read(v.props.get(key)).k !== 'obj') || v.props.has('properties');
    const schema = full ? v : obj(new Map([['type', new Cell(lit('object'))], ['properties', new Cell(v)]]));
    // The package can bring its own function for the schemas, also after the routes were read.
    if (this.mentions(/\bsetValidatorCompiler\b/)) {
      const out = this.compiler ? this.ask(a, this.compiler, [obj(new Map([['schema', new Cell(schema)]]))], node).out : UNDEF;
      return out.k === 'ext' && out.role === 'checker' ? out.s : unreadRule('a compiler of the package');
    }
    return this.json(a, schema, this.jsonEnv(a, schema, { shared: this.named }));
  }

  hapi(a, options = UNDEF) {
    const routes = options.k === 'obj' ? a.getProp(options, 'routes') : UNDEF;
    return ext('hapi', { name: 'server', key: fresh(), defaults: routes.k === 'obj' ? a.getProp(routes, 'validate') : null });
  }

  hapiMethod(a, target, key, args, node, callee) {
    const [first = UNDEF] = args;
    if (key === 'route') {
      this.routes(a, target, first, node, true, target.defaults);
      return UNDEF;
    }
    if (key === 'register') {
      for (const v of flat([first])) {
        const plugin = v.k === 'obj' && v.props.has('plugin') ? a.getProp(v, 'plugin') : v;
        const fn = plugin.k === 'obj' ? a.getProp(plugin, 'register') : plugin;
        if (fn.k === 'fn') this.library.callback(a, fn, [target, v.k === 'obj' ? a.getProp(v, 'options') : UNDEF], node);
      }
      return UNDEF;
    }
    this.library.unknownCall(a, labelOf(callee), args, node);
    return key === 'start' || key === 'stop' || key === 'initialize' || key === 'ext' || key === 'validator' ? UNDEF : unk(`server.${key}()`);
  }

  // validate: { query, params, payload, headers, state, options, failAction }
  hapiGuard(a, validate, defaults, node) {
    if (validate.k !== 'obj') return validate.k === 'lit' ? [] : [ext('guard', { lib: 'hapi', name: 'a Hapi schema', key: fresh(), node, parts: new Map(['query', 'params', 'payload'].map((where) => [where, { s: unreadRule('a Hapi schema') }])) })];
    const setting = (key) => (validate.props.has(key) ? a.getProp(validate, key) : defaults?.k === 'obj' ? a.getProp(defaults, key) : UNDEF);
    const parts = new Map();
    for (const where of ['query', 'params', 'payload', 'headers', 'state']) {
      const v = a.getProp(validate, where);
      if (v.k === 'lit') continue;
      parts.set(where, { s: v.k === 'fn' ? transform(v, true) : this.joiRule(a, v), more: this.joiOptions(a, setting('options')) });
    }
    return parts.size && this.refuses(a, setting('failAction'), node) ? [ext('guard', { lib: 'hapi', name: 'a Hapi schema', key: fresh(), node, parts })] : [];
  }

  // Whether a request that does not fit ends there. 'log' and 'ignore' go on, a function decides itself.
  refuses(a, v, node) {
    if (v.k === 'lit') return v.v === undefined || v.v === 'error';
    if (v.k !== 'fn') return false;
    const { out } = this.ask(a, v, [src('req', 'request'), ext('toolkit', { name: 'h' }), ext('problem', { name: 'the error of a check', key: fresh(), f: EMPTY })], node);
    return out.k === 'never';
  }

  // ----- tRPC and similar builders -----------------------------------------------------------------------

  // procedure.input(schema).query(({ input }) => ...), action.schema(schema).action(({ parsedInput }) => ...)
  procedureMethod(a, target, key, args, node, callee) {
    const [first = UNDEF] = args;
    if (INPUTS.test(key) && args.length) {
      const s = isSchema(first) ? this.ruleOf(a, first, 'zod') : first.k === 'fn' ? transform(first) : unreadRule('a schema');
      return ext('procedure', { name: 'procedure', key: fresh(), inputs: [...target.inputs, s].slice(-24) });
    }
    if (RESOLVERS.test(key) && first.k === 'fn') {
      const raw = src('request', 'input');
      const c = context(node);
      const input = this.run(a, both(target.inputs), raw, c);
      const ctx = src('session', 'ctx');
      const given = obj(new Map([['input', input], ['parsedInput', input], ['data', input], ['rawInput', raw], ['clientInput', raw], ['ctx', ctx], ['context', ctx]].map(([name, v]) => [name, new Cell(v)])), src('param', 'the call'));
      a.addRoot(first, [given], 'handler');
      return ext('unknown', { name: 'procedure' });
    }
    if (RESOLVERS.test(key) && isText(first)) return undefined; // a query with SQL text
    this.library.unknownCall(a, labelOf(callee), args, node);
    return target;
  }

  // ----- classes with decorators -------------------------------------------------------------------------

  classValidator(a, key, args, node) {
    const [first = UNDEF, second = UNDEF] = args;
    switch (key) {
      case 'validate': case 'validateSync': {
        const facts = this.factsOfClass(a, first, node);
        this.tested?.push(...facts);
        return key === 'validate' ? this.arrives(a, problems(facts), EMPTY, true) : problems(facts);
      }
      case 'validateOrReject': return this.arrives(a, UNDEF, this.factsOfClass(a, first, node));
      case 'registerDecorator': {
        const validator = first.k === 'obj' ? a.getProp(first, 'validator') : UNDEF;
        this.collected?.push(this.ownRule(a, validator, node));
        return UNDEF;
      }
      case 'applyDecorators': return ext('decorator', { name: key, key: fresh(), list: args });
      case 'createZodDto': return ext('class', { of: 'dto', name: key, zod: this.ruleOf(a, first, 'zod') });
      case 'PartialType': case 'PickType': case 'OmitType': case 'IntersectionType': {
        const names = second.k === 'arr' ? a.constantsOf(a.elementOf(second)) : null;
        return ext('class', { of: 'dto', name: key, from: key === 'IntersectionType' ? args : [first], names, does: key });
      }
      default:
    }
    const options = args.findLast((v) => v.k === 'obj' && ['each', 'message', 'groups', 'always', 'context'].some((x) => v.props.has(x)));
    const more = { name: key, key: fresh() };
    if (options?.props.has('groups') || key === 'ValidateIf') return ext('decorator', { ...more, off: key === 'ValidateIf' });
    const each = Boolean(options) && isTrue(a.getProp(options, 'each'));
    if (key === 'ValidateNested') return ext('decorator', { ...more, nested: true, each });
    return ext('decorator', { ...more, s: this.decoratorRule(a, key, args, node), each });
  }

  decoratorRule(a, key, args, node) {
    const [first = UNDEF, second = UNDEF] = args;
    const why = `is checked with @${key}()`;
    switch (key) {
      case 'IsString': return TEXT;
      case 'IsIn': case 'IsEnum': return this.list(a, this.elements(a, first), why);
      case 'Equals': return this.list(a, [first], why);
      case 'Matches': return this.pattern(first, textOf(second));
      case 'IsInt': case 'IsNumber': case 'IsPositive': case 'IsNegative': case 'Min': case 'Max': case 'IsDivisibleBy': case 'IsBoolean': return number(why); // they ask for typeof value === 'number'
      case 'IsDate': return date(false);
      case 'ValidateBy': return this.ownRule(a, first.k === 'obj' ? a.getProp(first, 'validator') : UNDEF, node);
      case 'Validate': return this.ownRule(a, first, node);
      default: return this.validatorRule(a, key.replace(/^Is/, 'is'), args, `@${key}()`) ?? ANY;
    }
  }

  // { validate(value, args) { return ... } }, or a class with this method
  ownRule(a, v, node) {
    const holder = v.k === 'cls' ? a.construct(v, [], node) : v;
    const fn = holder.k === 'obj' || holder.k === 'inst' ? a.getProp(holder, 'validate') : UNDEF;
    return fn.k === 'fn' ? refine(fn) : unreadRule('a check of the package');
  }

  classTransformer(a, key, args, node) {
    const [first = UNDEF, second = UNDEF] = args;
    const more = { name: key, key: fresh() };
    switch (key) {
      case 'Type': return ext('decorator', { ...more, type: first });
      case 'Transform': return ext('decorator', { ...more, change: first });
      case 'Expose': case 'Exclude': return ext('decorator', { ...more, open: first.k === 'obj' && first.props.has('name') });
      case 'plainToClass': case 'plainToInstance':
        if (first.k !== 'cls') return undefined;
        return this.accepted(a, first, second, { does: 'convert', transform: true }, node);
      default: return undefined;
    }
  }

  // The value of a request as an object of a class. does: 'all' (a pipe), 'convert' or 'check'.
  accepted(a, cls, value, options, node) {
    const saved = a.facts;
    try {
      const out = this.run(a, this.classRule(a, cls, options), value, context(node));
      if (out.k !== 'obj') return out;
      out.dto = cls;
      for (let c = cls; c?.k === 'cls'; c = c.parent) {
        for (const [name, fn] of c.methods) if (!out.props.has(name)) out.props.set(name, new Cell({ ...fn, self: out }));
        for (const [name, fn] of c.getters) if (!out.props.has(name)) out.props.set(name, new Cell(a.call(fn, out, [], c.node)));
      }
      return out;
    } finally {
      a.facts = saved;
    }
  }

  factsOfClass(a, v, node) {
    const cls = v.dto ?? (v.k === 'inst' ? v.cls : null);
    if (cls?.k !== 'cls') return EMPTY;
    const c = context(node, { strict: false });
    this.run(a, this.classRule(a, cls, { does: 'check', transform: true }), v, c);
    return c.facts;
  }

  classRule(a, cls, options, within = []) {
    if (cls.k === 'ext') {
      if (cls.zod) return cls.zod;
      if (cls.of !== 'dto') return object({ shape: new Map(), open: 'a class of a package' }, 'keep');
      let shape = new Map();
      let open = null;
      for (const from of cls.from) {
        const r = this.classRule(a, from, options, within);
        if (r.t !== 'object') return unreadRule('a class');
        shape = new Map([...shape, ...r.shape]);
        open ??= r.open;
      }
      if (cls.does === 'PickType' || cls.does === 'OmitType') {
        if (!cls.names) open = 'the names of a class';
        else shape = new Map([...shape].filter(([key]) => cls.names.includes(key) === (cls.does === 'PickType')));
      }
      return object({ shape, open }, options.whitelist ? 'drop' : 'keep');
    }
    if (cls.k !== 'cls' || within.length > 8 || within.includes(cls)) return unreadRule('a class');
    const kind = [options.does, ...['transform', 'whitelist', 'implicit'].map((key) => Boolean(options[key]))].join();
    const known = this.classRules.get(cls) ?? this.classRules.set(cls, new Map()).get(cls);
    if (known.has(kind)) return known.get(kind);
    const inner = [...within, cls];
    const parent = cls.parent ? this.classRule(a, cls.parent, options, inner) : null;
    let out;
    if (parent && !cls.fields.length) out = parent;
    else {
      const shape = new Map(parent?.shape ?? EMPTY);
      const open = parent && parent.t !== 'object' ? 'a class' : parent?.open ?? null;
      const saved = [a.frame, a.facts];
      a.frame = { fn: null, file: cls.file, module: cls.module, thisVal: cls, returns: [], exits: [], yields: null, args: null, home: cls };
      try {
        for (const field of cls.fields.slice(0, 400)) shape.set(field.key, this.fieldRule(a, cls, field, options, inner, shape.get(field.key)));
      } finally {
        [a.frame, a.facts] = saved;
      }
      out = object({ shape, open: cls.fields.length > 400 ? 'a large class' : open }, options.whitelist ? 'drop' : 'keep');
    }
    // Inside of another class the rule can lack what refers back to it.
    if (!within.length) known.set(kind, out);
    return out;
  }

  // known: the rule of the parent class. Its decorators count also when a child class writes the field down again.
  fieldRule(a, cls, field, options, within, known) {
    const byDefault = (r) => (field.node.value ? fallback('default', r, a.eval(field.node.value, cls.scope)) : r);
    if (known && !field.node.decorators?.length) return byDefault(known);
    const type = field.node.typeAnnotation?.typeAnnotation;
    const isList = type?.type === 'TSArrayType' || (type?.type === 'TSTypeReference' && type.typeName?.name === 'Array');
    const found = { checks: [], convert: [], type: null, isList, numeric: false, nested: false, each: false, off: false, open: false, any: false };
    for (const d of field.node.decorators ?? []) this.decorated(a, field, a.eval(d.expression, cls.scope), labelOf(d.expression.type === 'CallExpression' ? d.expression.callee : d.expression).split('.').pop(), found);
    const steps = [];
    if (options.does !== 'check') {
      if (found.open) steps.push(unreadRule('a decorator'));
      const to = found.type ? this.ask(a, found.type, [], field.node).out : null;
      const made = to ? this.typeName(to) : options.implicit ? { TSNumberKeyword: 'Number', TSBooleanKeyword: 'Boolean' }[type?.type] : null;
      if (made === 'Number' || made === 'Boolean' || made === 'BigInt') {
        // Number('x') is NaN: the text before the conversion is a number only when a check asks for one.
        const s = number(CONVERTED, made === 'Number' && found.numeric);
        steps.push(isList ? array(s) : s);
      }
      else if (made === 'Date') steps.push(date(false));
      if (to?.k === 'cls') {
        const part = this.classRule(a, to, found.nested ? options : { ...options, does: 'convert' }, within);
        steps.push(isList || found.each ? array(part) : part);
      }
      steps.push(...found.convert);
    } else if (found.nested && found.type) {
      const to = this.ask(a, found.type, [], field.node).out;
      if (to.k === 'cls') steps.push(isList || found.each ? array(this.classRule(a, to, options, within)) : this.classRule(a, to, options, within));
    }
    const checks = found.off || options.does === 'convert' ? EMPTY : found.checks;
    let out = pipe(...steps, ...checks);
    // Without { transform: true } the handler gets what the sender sent; only the check saw the converted object.
    if (!options.transform && steps.length) out = rule('raw', { of: out }, [out]);
    if (options.whitelist && !found.any) out = unreadRule('a field without a check');
    return byDefault(out);
  }

  typeName(v) {
    return v.k === 'ext' && v.role === 'js' ? v.name : null;
  }

  // One decorator of a field: of class-validator, of class-transformer, or a function of the package that makes one.
  decorated(a, field, v, name, found, depth = 0) {
    if (v.k === 'ext' && v.role === 'decorator') {
      found.any = true;
      if (v.list) for (const x of depth < 4 ? v.list : []) this.decorated(a, field, x, name, found, depth + 1);
      if (v.s && v.s.t !== 'any') {
        // With { each: true } a value that is no list is checked itself. Its text is that of a list with one part.
        found.checks.push(!v.each ? v.s : found.isList ? array(v.s) : oneOf([array(v.s), v.s]));
        if (v.s.t === 'number' || v.s.check?.fixed) found.numeric = true;
      }
      if (v.type) found.type = v.type;
      // Before version 0.3.2 the function got the value itself.
      if (v.change) found.convert.push(rule('transform', { fn: v.change, payload: !this.project.isOlder('class-transformer', [0, 3, 2]) }));
      for (const key of ['nested', 'each', 'off', 'open']) if (v[key]) found[key] = true;
      return;
    }
    if (v.k === 'fn') {
      const outer = this.collected;
      this.collected = [];
      const out = this.library.callback(a, v, [obj(), lit(field.key), UNDEF], field.node);
      const { collected } = this;
      this.collected = outer;
      if (collected.length) {
        found.any = true;
        found.checks.push(...collected);
        return;
      }
      if (out.k === 'ext' && out.role === 'decorator' && depth < 4) {
        this.decorated(a, field, out, name, found, depth + 1);
        return;
      }
    }
    if (!QUIET.test(name)) found.open = true;
  }

  // ----- Nest --------------------------------------------------------------------------------------------

  // The value of @Query() query: Dto and similar, after the pipes that stand in front of it. null: there are none.
  // A class without such a pipe is only a type.
  nestParam(a, value, { which, call, p, fn }) {
    const saved = [a.facts, a.journal, a.rootSteps];
    a.journal = new Journal(a.journal);
    a.rootSteps = 0;
    try {
      const pipes = this.pipesFor(a, call, fn, which);
      return pipes.length ? pipes.reduce((v, x) => this.piped(a, x, v, { type: p.typeAnnotation?.typeAnnotation, which, call, fn }), value) : null;
    } finally {
      // What a pipe writes does not stay, like in a handler.
      for (const [cell, old] of a.journal) {
        cell.v = old;
        cell.wrote = nextSerial();
      }
      [a.facts, a.journal, a.rootSteps] = saved;
    }
  }

  pipesFor(a, call, fn, which) {
    const { project } = this;
    // Nest gives headers, cookies and messages of a socket to no global pipe. A message queue may have one.
    if (/^(?:Headers|Cookies|Ip|HostParam)$/.test(which)) return [];
    const out = [];
    const common = which === 'MessageBody' ? null : this.globalPipe(a, fn.file);
    if (common) out.push(which === 'Payload' ? { role: 'unread' } : common);
    // routing-controllers checks classes by itself.
    const skips = (call?.arguments ?? []).some((x) => x.type === 'ObjectExpression' && x.properties.some((q) => q.key?.name === 'validate' && q.value?.value === false));
    if (/^(?:Query|Path|Body|Header|Cookie)Params?$|^(?:Body|Params)$/.test(which) && project.uses('routing-controllers') && project.uses('class-validator') && !skips && !this.mentions(/\bvalidation\s*:\s*false\b/)) out.push({ role: 'pipe', transform: true });
    const read = (node) => {
      const v = a.eval(node, fn.scope);
      if (v.k === 'lit' || v.k === 'num' || v.k === 'bool' || v.k === 'text' || v.k === 'obj' || v.k === 'arr') return; // data of the decorator
      const made = v.k === 'cls' ? a.genericInstance(v) : v;
      if (made.k === 'ext' && made.role === 'class' && made.of === 'pipe') out.push({ role: 'pipe', zod: made.zod });
      else out.push(made.k === 'inst' || (made.k === 'ext' && made.role === 'pipe') ? made : { role: 'unread' });
    };
    for (const holder of [fn.cls?.node, fn.node]) {
      for (const d of holder?.decorators ?? []) if (d.expression.type === 'CallExpression' && labelOf(d.expression.callee).split('.').pop() === 'UsePipes') d.expression.arguments.forEach(read);
    }
    for (const arg of call?.arguments ?? []) {
      const name = labelOf(arg.type === 'NewExpression' ? arg.callee : arg).split('.').pop();
      // @Arg('limit', () => Int): the function names the type, and GraphQL checks it.
      if (name === 'DefaultValuePipe' || (arg.type === 'ArrowFunctionExpression' && /^Args?$/.test(which))) continue;
      // new ParseArrayPipe() cuts a text into parts, and only { items } checks them.
      if (name === 'ParseArrayPipe') out.push({ role: 'list', options: arg.arguments?.length ? a.eval(arg.arguments[0], fn.scope) : UNDEF });
      else read(arg);
    }
    return out;
  }

  piped(a, pipe1, value, at) {
    const { type, which, call, fn } = at;
    if (pipe1.k === 'inst') {
      const own = a.getProp(pipe1, 'transform');
      if (own.k !== 'fn') return pipe1.extParent?.role === 'pipe' ? this.piped(a, pipe1.extParent, value, at) : unread(value, 'a pipe');
      const about = obj(new Map([['type', new Cell(lit({ Query: 'query', Param: 'param', Body: 'body' }[which] ?? 'custom'))], ['metatype', new Cell(this.classOf(a, type, fn) ?? unk('metatype'))]]));
      const outer = this.tested;
      this.tested = [];
      const { out, facts } = this.ask(a, own, [value, about], fn.node);
      // It checks a class and refuses some values. For which types it lets all of them through was not followed.
      const some = canThrow(own.node) ? this.tested.map(([v, check]) => [v, { weak: `${check.why ?? 'is checked'} in a pipe that lets some values through`, unread: true }]) : EMPTY;
      this.tested = outer;
      if (out.k === 'never') return unread(value, 'a pipe');
      const all = [...facts, ...some];
      this.remember(a, value, all);
      return settle(a, out, all);
    }
    if (pipe1.role === 'list') return this.listPipe(a, pipe1.options, value, fn);
    if (pipe1.role !== 'pipe') return unread(value, 'a pipe');
    const cls = this.classOf(a, type, fn);
    if (cls) {
      let top = cls;
      while (top?.k === 'cls') top = top.parent;
      // Each of the two pipes passes the classes of the other one on.
      return Boolean(pipe1.zod) === Boolean(top?.zod) ? this.accepted(a, cls, value, { ...pipe1, transform: pipe1.transform || pipe1.zod, does: 'all' }, fn.node) : value;
    }
    if (pipe1.transform && call?.arguments.length && (type?.type === 'TSNumberKeyword' || type?.type === 'TSBooleanKeyword')) return { k: 'num', of: value, why: 'is converted by the ValidationPipe' };
    return value;
  }

  // new ParseArrayPipe({ items: Number }) and { items: ItemDto }
  listPipe(a, options, value, fn) {
    const items = options.k === 'obj' ? a.getProp(options, 'items') : UNDEF;
    const element = a.elementOf(value);
    if (items.k === 'cls') return arr([], this.accepted(a, items, element, { ...this.pipeOptions(a, options), transform: true, does: 'all' }, fn.node));
    if (/^(?:Number|Boolean)$/.test(this.typeName(items) ?? '')) return arr([], a.toNumber(element, 'is converted by ParseArrayPipe'));
    return items.k === 'lit' || this.typeName(items) === 'String' ? arr([], element) : arr([], unread(element, 'a pipe'));
  }

  // The class that a type names: Dto or dtos.Dto. An interface, a type and what is imported with "import type" are
  // gone at run time.
  classOf(a, type, fn) {
    if (type?.type !== 'TSTypeReference') return null;
    const long = type.typeName.type === 'TSQualifiedName';
    const { name } = long ? type.typeName.left : type.typeName;
    if (!name) return null;
    if (fn.module?.program?.body.some((n) => n.type === 'ImportDeclaration' && n.specifiers.some((x) => x.local.name === name && (n.importKind === 'type' || x.importKind === 'type')))) return null;
    const cell = a.lookup(fn.scope, name);
    let v = cell ? a.read(cell) : null;
    if (v && long) v = a.getProp(v, type.typeName.right.name);
    return v?.k === 'cls' ? v : null;
  }

  pipeOptions(a, v = UNDEF) {
    const on = (o, key) => o.k === 'obj' && isTrue(a.getProp(o, key));
    // With groups the decorators without a group do nothing.
    if (v.k === 'obj' && v.props.has('groups')) return { role: 'unread' };
    return { transform: on(v, 'transform'), whitelist: on(v, 'whitelist'), implicit: v.k === 'obj' && on(a.getProp(v, 'transformOptions'), 'enableImplicitConversion') };
  }

  // Whether the text of some file matches.
  mentions(pattern) {
    if (!this.texts.has(pattern.source)) this.texts.set(pattern.source, [...this.project.files.values()].some((text) => pattern.test(text)));
    return this.texts.get(pattern.source);
  }

  // The apps that one file starts, and the pipes that it gives to all routes.
  pipesOf(path, text, apps, pipes) {
    const code = withoutComments(text);
    const dir = dirOf(path);
    if (/\bNestFactory\s*\.\s*create/.test(code)) apps.push({ dir, pipe: null });
    let n = 0;
    for (const m of code.matchAll(/\buseGlobalPipes\s*(?=\()|\{(?=[^{}]{0,200}\bprovide\s*:\s*APP_PIPE\b)/g)) {
      if (++n > 20) break;
      const found = this.pipeInText(bracketed(code, m[0] === '{' ? m.index : m.index + m[0].length), code);
      if (found) pipes.push({ dir, pipe: found });
    }
  }

  // app.useGlobalPipes(new ValidationPipe({ ... })) or { provide: APP_PIPE, ... }: read from the text, because the file
  // that starts the app is far from the SQL. With several apps in one package the one above the file counts.
  globalPipe(a, file) {
    if (!this.apps) {
      // After an error no pipe is known, and that stays so for the files that ask next.
      this.apps = [{ dir: '', pipe: null }];
      const apps = [];
      const pipes = [];
      for (const [path, text] of this.project.files) {
        if (!/NestFactory|useGlobalPipes|APP_PIPE/.test(text)) continue;
        a.reading(path, () => this.pipesOf(path, text, apps, pipes));
      }
      if (!apps.length) apps.push({ dir: '', pipe: null });
      for (const { dir, pipe: found } of pipes) {
        const near = apps.filter((x) => inside(x.dir, dir + '/x'));
        for (const x of near.length ? near : apps) x.pipe ??= found;
      }
      this.apps = apps;
    }
    const above = this.apps.filter((x) => inside(x.dir, file)).sort((x, y) => y.dir.length - x.dir.length);
    const pipes = (above.length ? above.slice(0, 1) : this.apps).map((x) => x.pipe);
    if (pipes.includes(null)) return null;
    if (pipes.some((x) => x.role !== 'pipe')) return { role: 'unread' };
    const all = (key) => pipes.every((x) => x[key]);
    return { role: 'pipe', transform: all('transform'), whitelist: all('whitelist'), implicit: all('implicit'), zod: all('zod') };
  }

  // The pipe between these brackets, or the one that the file makes elsewhere. null: a pipe that checks nothing.
  pipeInText(text, code) {
    const named = /\b(Zod)?ValidationPipe\b/;
    if (!named.test(text)) {
      const made = /\bnew\s+(?:Zod)?ValidationPipe\s*\(/.exec(code);
      const isCheck = /valid|schema|zod|joi|sanit/i.test(text);
      if (!made || !(isCheck || /pipes?\b/i.test(text))) return isCheck ? { role: 'unread' } : null;
      text = made[0] + bracketed(code, made.index + made[0].length - 1);
    }
    if (/\bgroups\s*:/.test(text)) return { role: 'unread' };
    const on = (key) => new RegExp(`\\b${key}\\s*:\\s*true\\b`).test(text);
    return { role: 'pipe', zod: Boolean(named.exec(text)[1]), transform: on('transform'), whitelist: on('whitelist'), implicit: on('enableImplicitConversion') };
  }
}

module.exports = { Checks };
