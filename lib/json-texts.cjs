'use strict';

// The names and texts in a parsed JSON value, read without a function that calls itself: JSON.parse() takes any depth, and
// a package.json with some thousand levels would fill the stack.

// Whether test(text, isName) holds for a name or a text anywhere in the value. The entries of a list have no name.
function someText(value, test) {
  const open = [value];
  while (open.length) {
    const next = open.pop();
    if (typeof next === 'string' && test(next, false)) return true;
    if (!next || typeof next !== 'object') continue;
    const isList = Array.isArray(next);
    for (const key of Object.keys(next)) {
      if (!isList && test(key, true)) return true;
      open.push(next[key]);
    }
  }
  return false;
}

module.exports = { someText };
