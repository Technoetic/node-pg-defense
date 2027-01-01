'use strict';

// Loaded with node -r in front of the command: gives one function of this tool a fault that some source text sets off,
// as a real one would. NPD_FAULT is "module#function", and the function fails when its first argument holds SET_OFF or
// when it is about the name explode, as a method of the analysis is for req.query.x.explode().
// The message repeats the text, as that of JSON.parse() does. Something found in a file with SET_OFF in its name sets the
// fault off as well. NPD_FAULT_WITH: only calls fail whose second argument has this text in it. NPD_FAULT_ALWAYS: every
// call fails.

const path = require('node:path');

// node --test runs every file below test/ by itself as well, and then there is nothing to do.
if (process.env.NPD_FAULT) {
  const [file, name] = process.env.NPD_FAULT.split('#');
  const target = require(path.resolve(__dirname, '../../../lib', file));
  const { owner, key } = name.includes('.') ? { owner: target[name.split('.')[0]].prototype, key: name.split('.')[1] } : { owner: target, key: name };
  const kinds = { RangeError, SyntaxError, TypeError };
  const only = process.env.NPD_FAULT_WITH;
  const real = owner[key];
  owner[key] = function (...args) {
    const text = typeof args[0] === 'string' ? args[0] : typeof this?.input === 'string' ? this.input : Array.isArray(args[0]) ? args[0].map((f) => f?.text).join('\n') : '';
    const isSetOff = process.env.NPD_FAULT_ALWAYS || text.includes('SET_OFF') || args.includes('explode') || args[1]?.findings?.some((f) => f.file.includes('SET_OFF'));
    if (isSetOff && (!only || JSON.stringify(args[1]).includes(only))) throw new kinds[process.env.NPD_FAULT_KIND ?? 'SyntaxError'](`Unexpected token in ${text}`);
    return real.apply(this, args);
  };
}
