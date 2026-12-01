'use strict';

// The single entry point to the bundled parser. vendor/acorn.cjs stays byte-identical; this
// module extends its Parser class at run time, because three parts of acorn do work that grows
// faster than the size of one file:
//
// - Scope name lists. acorn keeps the names declared in each scope in arrays. It searches them
//   with indexOf for every new binding and for every name of a local export list, so one scope
//   with k bindings costs k * k steps. It also pushes every var declaration to each enclosing
//   block, so d nested blocks around k declarations hold d * k entries.
// - Scope lookups. For every identifier acorn walks down the scope stack to the enclosing
//   function several times, so k identifiers inside d nested blocks cost d * k steps.
// - Regular expression literals. acorn validates every pattern (groups that share a name are
//   compared pairwise) and then compiles it with the engine's RegExp constructor, which
//   compares them pairwise again.
// - Nesting depth. Some work stays in acorn that is done once per enclosing scope: every var
//   declaration visits each block around it, for example. Only the stack size limits how deep
//   scopes can nest, a few thousand levels that differ between machines and call sites, so a
//   file built for it costs thousands of steps per declaration. Scopes nested deeper than
//   MAX_SCOPE_DEPTH are therefore refused with a SyntaxError, the way acorn itself refuses
//   input that exhausts the stack. The walk a var declaration makes through the scopes around
//   it is also made only once per scope and name. Labels and loops (every break and continue
//   searches the open ones) and classes (a private name used in an inner class is handed
//   outwards one class at a time) nest without opening a scope and have limits of their own.
//
// What callers get: the same syntax tree and the same errors as acorn.parse, including
// duplicate declarations and undefined exports, with one difference. A regular expression
// literal is delimited by the lexical grammar and its flags are checked, but its pattern is not
// validated and its Literal node always has value null (ESTree allows null; node.regex still
// holds pattern and flags). The scanner never evaluates a pattern. Input that nests deeper than
// MAX_SCOPE_DEPTH, MAX_LABEL_DEPTH or MAX_CLASS_DEPTH does not parse; callers treat it like any
// other file that does not parse.

const acorn = require('../vendor/acorn.cjs');

// The largest number of scopes that may be open at once, the top-level scope included. Functions,
// blocks, catch clauses, loop heads with their own bindings, switch bodies, class static blocks
// and class field initialisers each open one. Ordinary code keeps a few dozen open at most.
const MAX_SCOPE_DEPTH = 128;
// The largest number of labels, loops and switch statements that may be open at once inside one
// function body (acorn starts a new list for each body), and the largest number of class bodies
// that may be open at once. Ordinary code nests a handful of either.
const MAX_LABEL_DEPTH = 128;
const MAX_CLASS_DEPTH = 32;

// acorn does not export its scope flags, so the ones used here are repeated, and
// test/v060-parse.test.cjs checks them against the bundled file. SCOPE_VAR marks a scope that
// holds var declarations: SCOPE_TOP | SCOPE_FUNCTION | SCOPE_CLASS_STATIC_BLOCK.
const SCOPE_VAR = 1 | 2 | 256;
const SCOPE_ARROW = 16;
const SCOPE_CLASS_FIELD_INIT = 512;
// acorn's binding kind for var-style declarations (var statements, parameters, function
// declarations where functions are treated as vars), repeated here like the scope flags.
const BIND_VAR = 1;

// The lexical or function names of one scope. acorn appends with push(name), asks indexOf(name)
// and reads element 0, and nothing else (the test file pins that against the bundled file too).
// The elements are the ones acorn would hold; the first index of every name is also kept in a
// Map, so indexOf answers without scanning. Only push keeps the Map in step with the elements.
class NameList extends Array {
  push(name) {
    // Most scopes declare few names or none, so the Map is created with the first one.
    if (this.firstIndex === undefined) this.firstIndex = new Map();
    if (!this.firstIndex.has(name)) this.firstIndex.set(name, this.length);
    return super.push(name);
  }

  indexOf(name) {
    const index = this.firstIndex === undefined ? undefined : this.firstIndex.get(name);
    return index === undefined ? -1 : index;
  }
}

// The var names of one region: a function body, the top level or a class static block. Every
// name is kept with the place of its latest declaration in the order of declaration. acorn
// asks a var list only whether indexOf(name) is -1.
class RegionVars {
  constructor() {
    this.region = this;
    this.count = 0;
    this.latest = null;
  }

  push(name) {
    if (this.latest === null) this.latest = new Map();
    this.latest.set(name, this.count);
    this.count += 1;
  }

  indexOf(name) {
    const at = this.latest === null ? undefined : this.latest.get(name);
    return at === undefined ? -1 : at;
  }
}

// The var list of a scope inside a region that hands var declarations on: a block, a catch
// clause, a loop head, a switch body. acorn pushes a var declaration to every scope from the
// current one out to the region's own, so a list per scope would copy every name once per
// enclosing block, and a Map per scope would do so at a higher price. While such a scope is
// open, every var declaration of its region is made in it or deeper and so passes through it.
// Its list therefore holds exactly the names the region recorded after the scope was entered,
// and the scope only remembers where the record stood then. (acorn still visits every
// enclosing block for each var declaration; those visits no longer store anything.)
class BlockVars {
  constructor(region) {
    this.region = region;
    this.since = region.count;
  }

  // The same walk reaches the region's own list, which records the name.
  push() {}

  // -1, or the index of the name's latest declaration in this scope's list.
  indexOf(name) {
    const at = this.region.indexOf(name);
    return at < this.since ? -1 : at - this.since;
  }
}

// The flags g, i and m are valid in every edition. These came later, each with the ECMAScript
// edition that introduced it, numbered the way acorn numbers its ecmaVersion option (6 is
// ES2015, 15 is ES2024).
const LATER_REGEXP_FLAGS = new Map([
  ['u', 6],
  ['y', 6],
  ['s', 9],
  ['d', 13],
  ['v', 15],
]);

function isRegexpFlag(flag, edition) {
  if (flag === 'g' || flag === 'i' || flag === 'm') return true;
  const since = LATER_REGEXP_FLAGS.get(flag);
  return since !== undefined && since <= edition;
}

// An unknown flag, a repeated flag, and u together with v are errors, with acorn's messages.
// Every round that does not raise uses up one of at most eight distinct flags, so the work is
// a bounded number of passes over the flags.
function checkRegexpFlags(parser, start, flags) {
  const edition = parser.options.ecmaVersion;
  for (let i = 0; i < flags.length; i += 1) {
    const flag = flags[i];
    if (!isRegexpFlag(flag, edition)) parser.raise(start, 'Invalid regular expression flag');
    if (flags.includes(flag, i + 1)) parser.raise(start, 'Duplicate regular expression flag');
  }
  if (edition >= 15 && flags.includes('u') && flags.includes('v')) {
    parser.raise(start, 'Invalid regular expression flag');
  }
}

const BoundedParser = acorn.Parser.extend(
  (Base) =>
    class extends Base {
      enterScope(flags) {
        // Refused before the scope is pushed: the work acorn does per enclosing scope is then
        // bounded by the limit, on every machine, and no longer by the size of the stack.
        if (this.scopeStack.length >= MAX_SCOPE_DEPTH) {
          this.raise(this.start, 'Scopes are nested deeper than ' + MAX_SCOPE_DEPTH + ' levels');
        }
        super.enterScope(flags);
        const stack = this.scopeStack;
        const scope = stack[stack.length - 1];
        // The outermost scope holds var declarations, so every other scope has one below it.
        const outer = stack.length > 1 ? stack[stack.length - 2] : null;
        scope.lexical = new NameList();
        scope.functions = new NameList();
        scope.var = flags & SCOPE_VAR ? new RegionVars() : new BlockVars(outer.var.region);
        // What acorn's currentVarScope and currentThisScope find by walking down from here.
        // Scope flags never change, so the answers are fixed when the scope is entered.
        const stopsWalk = (flags & (SCOPE_VAR | SCOPE_CLASS_FIELD_INIT)) !== 0;
        scope.varScope = stopsWalk ? scope : outer.varScope;
        scope.thisScope = stopsWalk && !(flags & SCOPE_ARROW) ? scope : outer.thisScope;
      }

      // A class body inside a class body: through a computed key that takes no scope at all.
      // When a class ends acorn hands every private name it did not declare to the class
      // around it, one class at a time. (An extends clause is parsed before the body opens.)
      enterClassBody() {
        if (this.privateNameStack.length >= MAX_CLASS_DEPTH) {
          this.raise(this.start, 'Classes are nested deeper than ' + MAX_CLASS_DEPTH + ' levels');
        }
        return super.enterClassBody();
      }

      // Labels, loops and switch statements nest without opening a scope too, and every break
      // and continue searches the open ones. Refused where the statement inside them starts.
      parseStatement(context, topLevel, exports) {
        if (this.labels.length > MAX_LABEL_DEPTH) {
          this.raise(this.start, 'Labels and loops are nested deeper than ' + MAX_LABEL_DEPTH + ' levels');
        }
        return super.parseStatement(context, topLevel, exports);
      }

      // acorn walks a var declaration out through every scope up to its function. When the
      // same name is declared again while the same scope is the innermost one, that walk
      // cannot end differently: a lexical or function declaration of the name made in this
      // scope since then was refused against the var, and nothing is declared in an enclosing
      // scope while this one is open. Its effects (the name noted in the var lists, a pending
      // export cleared) are already in place. So the walk is made once per scope and name.
      declareName(name, bindingType, pos) {
        if (bindingType !== BIND_VAR) {
          super.declareName(name, bindingType, pos);
          return;
        }
        const scope = this.currentScope();
        if (scope.varDeclared === undefined) scope.varDeclared = new Set();
        else if (scope.varDeclared.has(name)) return;
        super.declareName(name, bindingType, pos);
        scope.varDeclared.add(name);
      }

      // acorn asks for these two scopes several times for every identifier it reads.
      currentVarScope() {
        return this.currentScope().varScope;
      }

      currentThisScope() {
        return this.currentScope().thisScope;
      }

      // Called with this.pos just behind the opening slash. Finds the closing slash the way
      // the RegularExpressionLiteral lexical grammar defines it and reads the flags. The
      // pattern is neither validated nor compiled: both steps take quadratic time on
      // same-named groups, and no caller evaluates a pattern.
      readRegexp() {
        const input = this.input;
        const start = this.pos;
        let pos = start;
        let inClass = false;
        for (;;) {
          const code = pos < input.length ? input.charCodeAt(pos) : -1;
          if (code === -1 || acorn.isNewLine(code)) {
            // The literal has to end on the line it starts on, also right behind a backslash.
            this.pos = pos;
            this.raise(start, 'Unterminated regular expression');
          }
          if (code === 92) {
            // A backslash takes the next character with it. A line terminator or the end of
            // input in that place is left for the next round, which raises.
            const next = pos + 1 < input.length ? input.charCodeAt(pos + 1) : -1;
            pos += next === -1 || acorn.isNewLine(next) ? 1 : 2;
            continue;
          }
          if (code === 91) inClass = true;
          else if (code === 93) inClass = false;
          else if (code === 47 && !inClass) break; // inside [...] a slash is an ordinary character
          pos += 1;
        }
        const pattern = input.slice(start, pos);
        this.pos = pos + 1;
        const flagsStart = this.pos;
        const flags = this.readWord1();
        if (this.containsEsc) this.unexpected(flagsStart);
        checkRegexpFlags(this, start, flags);
        return this.finishToken(acorn.tokTypes.regexp, { pattern, flags, value: null });
      }
    },
);

// Takes the same arguments as acorn.parse.
function parse(text, options) {
  return BoundedParser.parse(text, options);
}

module.exports = { parse, MAX_SCOPE_DEPTH, MAX_LABEL_DEPTH, MAX_CLASS_DEPTH };
