'use strict';

// Values that arrive in a function through Node.js itself: the chunks of a request body, the arguments of an
// event, the arguments of a timer, and what AsyncLocalStorage keeps for a request. The caller of such a
// function is not in the package, but where its values come from is.

const { UNDEF, NUM, EMPTY, lit, unk, bool, arr, obj, ext, union, join } = require('./values.cjs');

const LISTEN = new Set(['on', 'once', 'addListener', 'prependListener', 'prependOnceListener', 'onAny']);
const EMITTERS = { events: 'EventEmitter', eventemitter3: 'EventEmitter', eventemitter2: 'EventEmitter2', emittery: 'default', 'tiny-emitter': 'TinyEmitter' };
// More than these are not kept apart.
const MAX_LISTENERS = 200;
const MAX_SENT = 40;
// So many calls of listeners are followed one by one: for one event, and for all events of one emitter.
const MAX_CALLS = 40;
const MAX_RUNS = 400;

function packageValue(lib, name, key) {
  if (Object.hasOwn(EMITTERS, name)) return key === 'default' || key === EMITTERS[name] ? ext('class', { of: 'emitter', name: 'EventEmitter' }) : null;
  if (name === 'mitt' || name === 'nanoevents') return key === 'default' || key === 'createNanoEvents' ? ext('fn', { name: 'create-emitter' }) : null;
  if (name === 'async_hooks') return key === 'AsyncLocalStorage' ? ext('class', { of: 'store', name: key }) : null;
  if (key === 'default') return null;
  if (name === 'timers') return lib.global(key);
  if (name === 'timers/promises' || name === 'stream/consumers') return ext('fn', { name: `${name}.${key}` });
  return null;
}

function packageCall(lib, a, fn, args) {
  const first = args[0] ?? UNDEF;
  switch (fn) {
    case 'create-emitter': return ext('emitter');
    // The promise of a timer gives back the value that it got.
    case 'timers/promises.setTimeout': return args[1] ?? UNDEF;
    case 'timers/promises.setImmediate': return first;
    case 'stream/consumers.text':
    case 'stream/consumers.json':
    case 'stream/consumers.buffer': {
      if (first.k !== 'src' && first.k !== 'der') return undefined;
      const body = first.o === 'req' ? a.known(a.child(first, 'body')) : first;
      return fn.endsWith('buffer') ? ext('buffer', { base: body }) : lib.derive(body, fn.endsWith('json') ? 'JSON.parse' : 'decoded');
    }
    default: return undefined;
  }
}

// Runs a function that is called later or perhaps never. What it writes may have happened for the code that
// follows, and a check in it says nothing about the values there.
function later(a, run) {
  const { facts } = a;
  let out;
  const side = a.branch(EMPTY, () => {
    out = run();
    return 0;
  });
  a.merge(side, { done: 0, mods: new Map(), facts });
  a.facts = facts;
  return out;
}

const callable = (v) => v !== undefined && (v.k === 'fn' || v.k === 'ext' || (v.k === 'un' && v.vs.some((x) => x.k === 'fn')));
const eventName = (v) => (v?.k === 'lit' && v.v !== undefined ? String(v.v) : null);
// null is a name that is not known. '*' and patterns such as 'order.*' are taken as every name.
const fits = (listener, name) => listener === null || name === null || listener === name || listener.includes('*');

// request.on('data', ...) and request.on('end', ...)
function requestEvent(lib, a, target, args, node) {
  const name = eventName(args[0]);
  const fn = args[1];
  if (!callable(fn)) return undefined;
  if (target.streamOf !== a.root) {
    target.streamOf = a.root;
    target.waiting = [];
  }
  if (name === 'data') {
    later(a, () => lib.callback(a, fn, [a.known(a.child(target, 'body'))], node));
    // These were added before the listener that collects the body, and they run after it.
    for (const other of target.waiting) later(a, () => lib.callback(a, other, [], node));
  } else if (name === 'end' || name === 'close' || name === 'readable') {
    if (target.waiting.length < 8) target.waiting.push(fn);
    later(a, () => lib.callback(a, fn, [], node));
  } else if (fn.k === 'fn') later(a, () => lib.handOver(a, fn, node));
  return target;
}

// mitt gives a listener for all events the name of the event first.
const argumentsFor = (listener, sent) => (listener.name === '*' ? [sent.name === null ? unk('event') : lit(sent.name), ...sent.args] : sent.args);

// Runs a listener with the values of one event. When these calls are too many, the values are collected, and the
// listener is run once more later with all of them. A listener that sends events itself gets three such runs.
function tell(lib, a, target, listener, sent, node, many = false) {
  const args = argumentsFor(listener, sent);
  target.runs = (target.runs ?? 0) + 1;
  if (!many && target.runs <= MAX_RUNS) return later(a, () => lib.callback(a, listener.fn, args, node));
  if (listener.fn.k !== 'fn') return UNDEF;
  if (listener.again && a.roots.includes(listener.again)) {
    const all = listener.again.args;
    args.forEach((v, i) => { all[i] = join(all[i] ?? UNDEF, v); });
  } else if ((listener.rounds = (listener.rounds ?? 0) + 1) <= 3) {
    a.addRoot(listener.fn, listener.rounds === 3 ? args.map((v) => join(v, unk('event'))) : [...args], 'handler');
    listener.again = a.roots[a.roots.length - 1];
  }
  return UNDEF;
}

function listen(lib, a, target, key, args, node) {
  const all = key === 'onAny';
  const fn = args[all ? 0 : 1];
  if (!callable(fn)) return target;
  const listener = { name: all ? '*' : eventName(args[0]), fn };
  target.listeners ??= [];
  if (target.listeners.length < MAX_LISTENERS && !target.listeners.some((l) => l.fn === fn && l.name === listener.name)) target.listeners.push(listener);
  const earlier = (target.sent ?? []).filter((s) => fits(listener.name, s.name));
  for (const s of earlier) tell(lib, a, target, listener, s, node);
  // In a function the listener sees what is known there. One of the module is run when an event is sent, or at
  // the end with unknown arguments when nothing in the package sends it.
  if (!earlier.length && fn.k === 'fn' && a.root?.fn) later(a, () => lib.handOver(a, fn, node));
  return target;
}

function send(lib, a, target, args, node) {
  const event = { name: eventName(args[0]), args: args.slice(1).map((v) => a.known(v)) };
  a.oldest = 0; // the listeners can be others the next time
  const sent = (target.sent ??= []);
  if (!sent.some((s) => s.name === event.name && s.args.length === event.args.length && s.args.every((v, i) => v === event.args[i]))) {
    if (sent.length < MAX_SENT) sent.push(event);
    else {
      // The last one stands for all that follow.
      const last = sent[MAX_SENT - 1];
      sent[MAX_SENT - 1] = {
        name: last.name === event.name ? last.name : null,
        args: Array.from({ length: Math.max(last.args.length, event.args.length) }, (_, i) => join(last.args[i] ?? UNDEF, event.args[i] ?? UNDEF)),
      };
    }
  }
  return (target.listeners ?? []).filter((l) => fits(l.name, event.name)).map((l, i) => tell(lib, a, target, l, event, node, i >= MAX_CALLS));
}

function emitterMethod(lib, a, target, key, args, node) {
  if (LISTEN.has(key)) return listen(lib, a, target, key, args, node);
  switch (key) {
    case 'emit':
      send(lib, a, target, args, node);
      return bool();
    case 'emitAsync': return arr([], union([UNDEF, ...send(lib, a, target, args, node)]));
    case 'listeners':
    case 'rawListeners': return arr([], union([UNDEF, ...(target.listeners ?? []).map((l) => l.fn)]));
    case 'listenerCount': return NUM;
    case 'off':
    case 'removeListener':
    case 'removeAllListeners':
    case 'setMaxListeners': return target;
    default: return undefined;
  }
}

// AsyncLocalStorage: what run() and enterWith() put in is what getStore() gives in the functions behind them.
function storeMethod(lib, a, target, key, args, node) {
  const box = (target.box ??= obj());
  switch (key) {
    case 'run':
    case 'exit': {
      const run = key === 'run';
      const before = box.props.get('store')?.v ?? UNDEF;
      put(lib, a, target, run ? a.known(args[0] ?? UNDEF) : UNDEF);
      const out = lib.callback(a, args[run ? 1 : 0], args.slice(run ? 2 : 1), node);
      a.setProp(box, 'store', before);
      return out;
    }
    case 'enterWith':
      put(lib, a, target, a.known(args[0] ?? UNDEF));
      return UNDEF;
    case 'getStore': {
      a.oldest = 0; // another call can find another content
      const now = a.getProp(box, 'store');
      if (now.k !== 'lit' || now.v !== undefined) return now;
      if (target.seen) return union([target.seen, UNDEF]);
      if (a.root?.kind === 'handler') (target.readers ??= new Set()).add(a.root.fn);
      else target.asked = true;
      return unk('getStore()');
    }
    case 'disable': return UNDEF;
    default: return undefined;
  }
}

function put(lib, a, target, value) {
  a.setProp(target.box, 'store', value);
  if (value.k === 'lit') return;
  target.seen = target.seen ? join(target.seen, value) : value;
  if (target.asked) a.release(value); // a function that already ran found nothing in it
  // Handlers that asked for the content before something was put in: they are run once more.
  const { readers } = target;
  target.readers = null;
  for (const fn of readers ?? []) if (fn !== a.root?.fn) a.addRoot(fn, lib.requestArgs(fn), 'handler');
}

// The answer of a method of these objects, or undefined.
function method(lib, a, target, key, args, node) {
  if (target.k === 'src') return target.o === 'req' && LISTEN.has(key) ? requestEvent(lib, a, target, args, node) : undefined;
  if (target.role === 'emitter') return emitterMethod(lib, a, target, key, args, node);
  return target.role === 'store' ? storeMethod(lib, a, target, key, args, node) : undefined;
}

// setTimeout(fn, 10, value) and the like: the further arguments are those of the function.
function timer(lib, a, name, args, node) {
  const more = args.slice(name === 'setTimeout' || name === 'setInterval' ? 2 : 1);
  const [fn] = args;
  for (const f of callable(fn) ? (fn.k === 'un' ? fn.vs : [fn]) : []) later(a, () => (f.k === 'fn' ? a.runHanded(f, more, node, true) : lib.callback(a, f, more, node)));
  return unk('timer');
}

module.exports = { packageValue, packageCall, method, timer, later };
