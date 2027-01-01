'use strict';

// The single entry point to the bundled parser. vendor/acorn.cjs stays byte-identical; this
// module extends its Parser class at run time, because several parts of acorn do work that
// grows faster than the size of one file, or with the depth of its nesting:
//
// - Scope name lists. acorn keeps the names declared in each scope in arrays. It searches them
//   with indexOf for every new binding and for every name of a local export list, so one scope
//   with k bindings costs k * k steps. It also pushes every var declaration to each enclosing
//   block, so d nested blocks around k declarations hold d * k entries.
// - Var declarations. For every var-style declaration acorn walks out through the scopes up to
//   the enclosing function and asks each of them for a name that refuses it, so k declarations
//   inside d nested blocks cost d * k steps. The extension counts, per region (function body,
//   class static block or top level), the open scopes that refuse each name, and answers from
//   that count.
// - Scope lookups. For every identifier acorn walks down the scope stack to the enclosing
//   function several times, so k identifiers inside d nested blocks cost d * k steps.
// - Labels. For every labelled statement acorn compares the new label with each open one, so
//   k labelled statements under d open labels cost d * k steps. The extension keeps the open
//   label names of each label list in a map.
// - Regular expression literals. acorn validates every pattern (groups that share a name are
//   compared pairwise) and then compiles it with the engine's RegExp constructor, which
//   compares them pairwise again.
// - Stack messages. acorn tells an exhausted stack from other errors by testing the message
//   with a regular expression that backtracks over the rest of the line for every word stack
//   in it, so a syntax error that quotes a long name made of that word takes time quadratic in
//   the length of the name. The extension answers the same question in linear time, without a
//   regular expression.
// - Unicode escapes. acorn looks for the closing brace of every \u{ escape from the escape
//   onwards, to the end of the text when none follows, and a tagged template may hold any
//   number of such escapes. The extension remembers where the next closing brace is.
// - BigInt literals. acorn turns the digits of a BigInt literal into a BigInt and, for the
//   syntax tree, back into a decimal string. The engine takes more than linear time to write
//   a long BigInt as a decimal string (and to read a long decimal literal), so one literal of a
//   few million digits costs more than the rest of a large file. The extension reads a literal
//   whose digits and separators take more than MAX_BIGINT_VALUE_LENGTH characters by the same
//   rules and leaves it unconverted.
// - Repeated work in general. acorn checks the targets of a nested assignment pattern again
//   at every level of the nesting, and a general parser has more places of that kind than a
//   review finds. The extension therefore counts steps (a token read, a node finished, an
//   assignment target checked, an array or object pattern checked, a hole of an array pattern
//   passed over, a declaration) and gives up when one parse takes more than
//   STEPS_PER_CHARACTER of them for every character of the text and more than MIN_STEPS.
//   Ordinary code takes less than one, and the densest text that repeats nothing about three.
// - Nesting depth. Other work stays in acorn that is done once per enclosing level: await and
//   similar checks walk the open scopes, every break and continue searches the open labels,
//   loops and switch statements, and a private name used in an inner class is handed outwards
//   one class at a time. Only the stack size limits how deep these can nest: a few hundred to a
//   few thousand levels, depending on the kind of nesting, the machine and the call site. Input
//   that has more scopes, more labels, loops and switch statements, or more class bodies open at
//   once than the three limits below is therefore refused with a SyntaxError, the way acorn
//   itself refuses input that exhausts the stack. The limits are checked where acorn opens a
//   scope, adds an entry to a label list or opens a class body, in calls that return before the
//   nested code is read, so the checks cost no stack frame per level of nesting.
//
// What callers get: the same syntax tree and the same errors as acorn.parse, including
// duplicate declarations and undefined exports, with four differences. A regular expression
// literal is delimited by the lexical grammar and its flags are checked, but its pattern is not
// validated and its Literal node always has value null (ESTree allows null; node.regex still
// holds pattern and flags). The scanner never evaluates a pattern. The Literal node of a BigInt
// literal whose digits and separators take more than MAX_BIGINT_VALUE_LENGTH characters has
// value null too, and its bigint holds the literal as written without the n and without
// separators, a 0x, 0o or 0b prefix included (acorn would hold the decimal digits). Input that
// goes over
// MAX_SCOPE_DEPTH, MAX_LABEL_DEPTH or MAX_CLASS_DEPTH does not parse, and neither does input
// whose parse goes over the step budget; callers treat it like any other file that does not
// parse. Such a refusal, like an exhausted stack, is no verdict on the syntax: the error is
// marked (isParseLimit), and a caller that reads a text first as a module and then as a script
// must not go on to the other reading after it, because that reading may be one the file never
// runs under.

const acorn = require('../vendor/acorn.cjs');
const { isStackFull } = require('./internal-errors.cjs');

// The largest number of scopes that may be open at once, the top-level scope included. A
// function, a block, a catch clause, every for, for-in and for-of statement, a switch body, a
// class static block and a class field initialiser each open one; while and do statements do
// not. (acorn reads the parameters of an arrow function before it opens the arrow's scope, so
// arrows nested through parameter defaults are never open together.) Ordinary code keeps a few
// dozen open at most.
const MAX_SCOPE_DEPTH = 128;
// The largest number of labels, loops and switch statements that may be open at once in one
// label list (acorn starts a new list at the top level, for every function body and for every
// class static block), and the largest number of class bodies that may be open at once.
// Ordinary code nests a handful of either.
const MAX_LABEL_DEPTH = 128;
const MAX_CLASS_DEPTH = 32;
// The steps one parse may take for every character of its text, and the number of steps that
// every parse may take however short the text is.
const STEPS_PER_CHARACTER = 16;
const MIN_STEPS = 65536;
// The longest BigInt literal, in digits and separators (behind the prefix of a hexadecimal,
// octal or binary one), whose digits are converted to a value. Ordinary code holds literals of
// some dozens of digits, and no caller reads the value.
const MAX_BIGINT_VALUE_LENGTH = 1024;
// acorn recognises an exhausted stack by the message of the error (catchStackOverflow below):
// /\bstack\b.*\b(exceeded|overflow)\b/i or /\btoo much recursion\b/i. speaksOfStack gives the
// same answer in one pass over the message and without a regular expression: the first
// expression backtracks once for every word stack in a line, and on Node 22 a regular
// expression that is compiled for the first time near the end of the stack (where this test
// runs) ends the process. The first expression holds when, on one line of the message, a word
// stack is followed by a word exceeded or overflow. In those expressions (flag i, no flag u) a
// word character is one of A-Z, a-z, 0-9 and _, an ASCII letter matches only itself in either
// case, and the dot does not match LF, CR, U+2028 or U+2029.
function isWordCode(code) {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95;
}

function isLineTerminatorCode(code) {
  return code === 10 || code === 13 || code === 0x2028 || code === 0x2029;
}

// Whether text holds the lowercase phrase at position at, in any ASCII case, between word
// boundaries.
function phraseAt(text, at, phrase) {
  if (at + phrase.length > text.length) return false;
  if (at > 0 && isWordCode(text.charCodeAt(at - 1))) return false;
  for (let i = 0; i < phrase.length; i += 1) {
    let code = text.charCodeAt(at + i);
    if (code >= 65 && code <= 90) code += 32;
    if (code !== phrase.charCodeAt(i)) return false;
  }
  const after = at + phrase.length;
  return after === text.length || !isWordCode(text.charCodeAt(after));
}

function speaksOfStack(message) {
  let stackSeen = false;
  for (let at = 0; at < message.length; at += 1) {
    if (isLineTerminatorCode(message.charCodeAt(at))) {
      stackSeen = false;
      continue;
    }
    if (phraseAt(message, at, 'too much recursion')) return true;
    if (!stackSeen) stackSeen = phraseAt(message, at, 'stack');
    else if (phraseAt(message, at, 'exceeded') || phraseAt(message, at, 'overflow')) return true;
  }
  return false;
}

// acorn does not export its scope flags or binding kinds, so the ones used here are repeated,
// and test/v060-parse.test.cjs checks them against the bundled file. SCOPE_VAR marks a scope
// that holds var declarations: SCOPE_TOP | SCOPE_FUNCTION | SCOPE_CLASS_STATIC_BLOCK.
const SCOPE_TOP = 1;
const SCOPE_FUNCTION = 2;
const SCOPE_VAR = SCOPE_TOP | SCOPE_FUNCTION | 256;
const SCOPE_ARROW = 16;
const SCOPE_SIMPLE_CATCH = 32;
const SCOPE_CLASS_FIELD_INIT = 512;
// The binding kind of var-style declarations: var statements, parameters, and function
// declarations where functions are treated as vars; and the kind acorn assumes when none is given.
const BIND_VAR = 1;
const BIND_NONE = 0;

// The lexical or function names of one scope. acorn appends with push(name), asks indexOf(name)
// and reads element 0, and nothing else (the test file pins that against the bundled file too).
// The elements are the ones acorn would hold; the first index of every name is also kept in a
// Map, so indexOf answers without scanning. Only push keeps the Map in step with the elements.
//
// A name in such a list can refuse a var-style declaration of the same name made in its scope
// or deeper: every lexical name does, except the parameter of a simple catch clause (element 0
// of that scope's list), and a function name does where functions are not treated as vars. The
// list reports those names to the var region of its scope when they are pushed, and takes them
// back when a block ends.
class NameList extends Array {
  attach(region, refuses, catchParameter) {
    this.region = region;
    this.refuses = refuses;
    this.catchParameter = catchParameter;
    return this;
  }

  push(name) {
    // Most scopes declare few names or none, so the Map is created with the first one.
    if (this.firstIndex === undefined) this.firstIndex = new Map();
    if (!this.firstIndex.has(name)) this.firstIndex.set(name, this.length);
    if (this.refuses && !(this.catchParameter && this.length === 0)) this.region.refuse(name);
    return super.push(name);
  }

  indexOf(name) {
    const index = this.firstIndex === undefined ? undefined : this.firstIndex.get(name);
    return index === undefined ? -1 : index;
  }

  release() {
    if (!this.refuses) return;
    for (let i = this.catchParameter ? 1 : 0; i < this.length; i += 1) this.region.allow(this[i]);
  }
}

// The var names of one region: a function body, the top level or a class static block. Every
// name is kept with the place of its latest declaration in the order of declaration. acorn
// asks a var list only whether indexOf(name) is -1.
//
// The region also counts, for every name, the open scopes of the region that refuse a var-style
// declaration of it. The open scopes of a region are exactly the ones between its own scope and
// the innermost scope, which are the ones acorn would visit for such a declaration.
class RegionVars {
  constructor(top) {
    this.region = this;
    this.top = top;
    this.count = 0;
    this.latest = null;
    this.refused = null;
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

  refuse(name) {
    if (this.refused === null) this.refused = new Map();
    this.refused.set(name, (this.refused.get(name) || 0) + 1);
  }

  allow(name) {
    const scopes = this.refused.get(name);
    if (scopes === 1) this.refused.delete(name);
    else this.refused.set(name, scopes - 1);
  }

  refusesVar(name) {
    return this.refused !== null && this.refused.has(name);
  }
}

// The var list of a scope inside a region that hands var declarations on: a block, a catch
// clause, a loop head, a switch body. acorn pushes a var declaration to every scope from the
// current one out to the region's own, so a list per scope would copy every name once per
// enclosing block, and a Map per scope would do so at a higher price. While such a scope is
// open, every var declaration of its region is made in it or deeper and so passes through it.
// Its list therefore holds exactly the names the region recorded after the scope was entered,
// and the scope only remembers where the record stood then.
class BlockVars {
  constructor(region) {
    this.region = region;
    this.since = region.count;
  }

  // The region's own list records the name.
  push() {}

  // -1, or the index of the name's latest declaration in this scope's list.
  indexOf(name) {
    const at = this.region.indexOf(name);
    return at < this.since ? -1 : at - this.since;
  }
}

// The label list of the top level, of a function body or of a class static block. acorn pushes
// an entry for every label, loop and switch statement and pops it when the statement ends, and
// every break and continue searches the list. The labels accessor of the parser below turns
// every list acorn creates into one of these, so the label limit is checked in push, where acorn
// adds an entry. openNames tells whether a label name is open in this list; a name stays in the
// map, false, once its statement ends, so that the map is not shrunk and rebuilt for every
// labelled statement.
class LabelList extends Array {
  push(entry) {
    if (this.length >= MAX_LABEL_DEPTH) {
      this.parser.refuse(this.parser.start, 'More than ' + MAX_LABEL_DEPTH + ' labels, loops and switch statements are open at once');
    }
    return super.push(entry);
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
        // Refused before the scope is pushed: the work acorn does per open scope is then
        // bounded by the limit, on every machine, and no longer by the size of the stack.
        if (this.scopeStack.length >= MAX_SCOPE_DEPTH) {
          this.refuse(this.start, 'More than ' + MAX_SCOPE_DEPTH + ' scopes are open at once');
        }
        super.enterScope(flags);
        const stack = this.scopeStack;
        const scope = stack[stack.length - 1];
        // The outermost scope holds var declarations, so every other scope has one below it.
        const outer = stack.length > 1 ? stack[stack.length - 2] : null;
        const holdsVars = (flags & SCOPE_VAR) !== 0;
        const region = holdsVars ? new RegionVars((flags & SCOPE_TOP) !== 0) : outer.var.region;
        scope.var = holdsVars ? region : new BlockVars(region);
        // What acorn's treatFunctionsAsVarInScope answers for this scope.
        const functionsAsVars = (flags & SCOPE_FUNCTION) !== 0 || (!this.inModule && (flags & SCOPE_TOP) !== 0);
        scope.lexical = new NameList().attach(region, true, (flags & SCOPE_SIMPLE_CATCH) !== 0);
        scope.functions = new NameList().attach(region, !functionsAsVars, false);
        // What acorn's currentVarScope and currentThisScope find by walking down from here.
        // Scope flags never change, so the answers are fixed when the scope is entered.
        const stopsWalk = (flags & (SCOPE_VAR | SCOPE_CLASS_FIELD_INIT)) !== 0;
        scope.varScope = stopsWalk ? scope : outer.varScope;
        scope.thisScope = stopsWalk && !(flags & SCOPE_ARROW) ? scope : outer.thisScope;
      }

      // A scope that holds var declarations takes its region with it. A block gives back the
      // names with which it refused var declarations of its region.
      exitScope() {
        const scope = this.scopeStack[this.scopeStack.length - 1];
        if (!(scope.flags & SCOPE_VAR)) {
          scope.lexical.release();
          scope.functions.release();
        }
        super.exitScope();
      }

      // acorn walks a var-style declaration out through every scope up to the one that holds
      // var declarations. A scope on the way refuses it when the name is among its lexical
      // names (the parameter of a simple catch clause excepted) or, where functions are not
      // treated as vars, among its function names. Otherwise the name is noted in every var
      // list on the way and, at the top level of a module, a pending export of it is cleared.
      // The region has that answer counted and keeps the one record of the name.
      declareName(name, bindingType, pos) {
        this.countStep();
        if (bindingType !== BIND_VAR) {
          super.declareName(name, bindingType, pos);
          return;
        }
        const region = this.currentScope().var.region;
        if (region.refusesVar(name)) {
          this.raiseRecoverable(pos, "Identifier '" + name + "' has already been declared");
          return;
        }
        region.push(name);
        if (this.inModule && region.top) delete this.undefinedExports[name];
      }

      // A class body inside a class body: through a computed key that takes no scope at all.
      // When a class ends acorn hands every private name it did not declare to the class
      // around it, one class at a time. (An extends clause is parsed before the body opens.)
      enterClassBody() {
        if (this.privateNameStack.length >= MAX_CLASS_DEPTH) {
          this.refuse(this.start, 'More than ' + MAX_CLASS_DEPTH + ' class bodies are open at once');
        }
        return super.enterClassBody();
      }

      // Every label, loop and switch statement puts an entry on the label list of its function
      // body, class static block or top level, and every break and continue searches that list.
      // Labels and while and do statements open no scope, so the scope limit does not bound the
      // list. acorn assigns this.labels a new empty array at the top level, for every function
      // body and for every class static block, and assigns the list around it back when the
      // body ends. Every new array becomes a LabelList, which checks the label limit when acorn
      // adds an entry; a list that comes back is kept as it is. No statement method is
      // overridden for the limit, so it costs no stack frame per nested statement.
      get labels() {
        return this.labelList;
      }

      set labels(list) {
        if (list instanceof LabelList) {
          this.labelList = list;
          return;
        }
        const labels = new LabelList();
        labels.parser = this;
        labels.openNames = new Map();
        for (const entry of list) labels.push(entry);
        this.labelList = labels;
      }

      // acorn's own method with one change: whether the label is already open is asked of the
      // map of open names on the label list instead of comparing the name with every open
      // label. Loops and switch statements put entries without a name on the list; they never
      // match a label. The list checks the label limit when the entry is pushed.
      parseLabeledStatement(node, maybeName, expr, context) {
        const labels = this.labels;
        if (labels.openNames.get(maybeName) === true) {
          this.raise(expr.start, "Label '" + maybeName + "' is already declared");
        }
        const kind = this.type.isLoop ? 'loop' : this.type === acorn.tokTypes._switch ? 'switch' : null;
        // Labels put on the same statement just before this one take its place and kind.
        for (let i = labels.length - 1; i >= 0; i -= 1) {
          const label = labels[i];
          if (label.statementStart !== node.start) break;
          label.statementStart = this.start;
          label.kind = kind;
        }
        labels.push({ name: maybeName, kind, statementStart: this.start });
        labels.openNames.set(maybeName, true);
        node.body = this.parseStatement(context ? (context.indexOf('label') === -1 ? context + 'label' : context) : 'label');
        labels.pop();
        labels.openNames.set(maybeName, false);
        node.label = expr;
        return this.finishNode(node, 'LabeledStatement');
      }

      // acorn's own method, with its test of the message answered by speaksOfStack. It turns an
      // error whose message speaks of the stack into its SyntaxError 'Not enough stack space to
      // parse input', going by the message alone, so a syntax error that quotes a name such as
      // stack$overflow is turned into the same message. The message stays acorn's, but only an
      // error that acorn did not raise itself (the engine's) is marked as a limit: after any
      // other error the other reading is still tried.
      catchStackOverflow(f) {
        try {
          return f();
        } catch (error) {
          if (!(error instanceof Error)) throw error;
          // An error passes every enclosing frame with the same message, and nested expressions
          // put hundreds of frames around it. The answer is kept for the error object during
          // this parse, with the message it was given for; a message that changed is read again.
          const message = String(error.message);
          if (this.stackVerdicts === undefined) this.stackVerdicts = new WeakMap();
          const known = this.stackVerdicts.get(error);
          let speaks;
          if (known !== undefined && known.message === message) {
            speaks = known.speaks;
          } else {
            speaks = speaksOfStack(message);
            this.stackVerdicts.set(error, { message, speaks });
          }
          if (!speaks) throw error;
          if (error instanceof SyntaxError && typeof error.pos === 'number') {
            this.raise(this.start, 'Not enough stack space to parse input');
          }
          return this.refuse(this.start, 'Not enough stack space to parse input');
        }
      }

      // One step per token read, node finished, simple assignment target checked, array or
      // object pattern checked, hole of an array pattern passed over and declaration
      // (declareName above). The count runs down from a budget that grows with the text, so
      // the same text is refused or parsed on every machine alike.
      countStep() {
        this.countSteps(1);
      }

      countSteps(steps) {
        if (this.stepsLeft === undefined) {
          this.stepsLeft = Math.max(MIN_STEPS, STEPS_PER_CHARACTER * this.input.length);
        }
        this.stepsLeft -= steps;
        if (this.stepsLeft < 0) {
          this.refuse(this.pos, 'The parse took more than ' + STEPS_PER_CHARACTER + ' steps per character');
        }
      }

      // Raises acorn's SyntaxError for a limit and marks it: the text was not judged.
      refuse(pos, message) {
        try {
          this.raise(pos, message);
        } catch (error) {
          error.parseLimit = true;
          throw error;
        }
      }

      // A token is counted where it is finished and not in nextToken: acorn calls nextToken
      // from itself for every HTML-like comment line, and an override there would cost each
      // of those calls a stack frame.
      finishToken(type, value) {
        this.countStep();
        return super.finishToken(type, value);
      }

      finishNode(node, type) {
        this.countStep();
        return super.finishNode(node, type);
      }

      finishNodeAt(node, type, pos, loc) {
        this.countStep();
        return super.finishNodeAt(node, type, pos, loc);
      }

      checkLValSimple(expr, bindingType, checkClashes) {
        this.countStep();
        return super.checkLValSimple(expr, bindingType, checkClashes);
      }

      // acorn's own method, with patterns and holes counted. acorn checks the targets of a
      // nested assignment pattern again at every level of the nesting. A name is counted in
      // checkLValSimple; a pattern is counted here, and so is every hole of an array pattern,
      // which acorn passes over without a call, so a nest whose innermost elements hold no name
      // goes against the budget like one that holds names. The method replaces acorn's instead
      // of calling it, so the walk takes no more stack frames than acorn's.
      checkLValPattern(expr, bindingType, checkClashes) {
        if (bindingType === undefined) bindingType = BIND_NONE;
        switch (expr.type) {
          case 'ObjectPattern':
            this.countStep();
            for (let i = 0, list = expr.properties; i < list.length; i += 1) {
              this.checkLValInnerPattern(list[i], bindingType, checkClashes);
            }
            break;
          case 'ArrayPattern':
            this.countStep();
            for (let i = 0, list = expr.elements; i < list.length; i += 1) {
              const element = list[i];
              if (element) this.checkLValInnerPattern(element, bindingType, checkClashes);
              else this.countStep();
            }
            break;
          default:
            this.checkLValSimple(expr, bindingType, checkClashes);
        }
      }

      // Whether the digits that start at from belong to a BigInt literal that acorn would
      // convert and that is longer than MAX_BIGINT_VALUE_LENGTH. Digits and separators are told
      // apart the way acorn's readInt tells them apart.
      longBigIntFrom(from, radix) {
        const edition = this.options.ecmaVersion;
        if (edition < 11) return false;
        const input = this.input;
        let pos = from;
        for (;;) {
          const code = input.charCodeAt(pos);
          if (!(edition >= 12 && code === 95)) {
            const digit = code >= 97 ? code - 97 + 10 : code >= 65 ? code - 65 + 10 : code >= 48 && code <= 57 ? code - 48 : Infinity;
            if (!(digit < radix)) break;
          }
          pos += 1;
        }
        return input.charCodeAt(pos) === 110 && pos - from > MAX_BIGINT_VALUE_LENGTH;
      }

      // acorn's own two methods for the case of a long BigInt literal: the digits are read and
      // checked by readInt as acorn reads them, and the token gets no value. parseLiteral then
      // takes node.bigint from the text, as acorn does where the engine has no BigInt. A
      // literal that starts with 0 and has more digits is a legacy octal one for acorn and never
      // a BigInt. Should readInt not end where the scan ended, acorn's method reads the text.
      readNumber(startsWithDot) {
        const start = this.pos;
        if (startsWithDot || this.input.charCodeAt(start) === 48 || !this.longBigIntFrom(start, 10)) {
          return super.readNumber(startsWithDot);
        }
        this.readInt(10, undefined, true);
        if (this.input.charCodeAt(this.pos) !== 110) {
          this.pos = start;
          return super.readNumber(startsWithDot);
        }
        ++this.pos;
        if (acorn.isIdentifierStart(this.fullCharCodeAtPos())) this.raise(this.pos, 'Identifier directly after number');
        return this.finishToken(acorn.tokTypes.num, null);
      }

      readRadixNumber(radix) {
        const start = this.pos;
        if (!this.longBigIntFrom(start + 2, radix)) return super.readRadixNumber(radix);
        this.pos += 2;
        if (this.readInt(radix) === null || this.input.charCodeAt(this.pos) !== 110) {
          this.pos = start;
          return super.readRadixNumber(radix);
        }
        ++this.pos;
        return this.finishToken(acorn.tokTypes.num, null);
      }

      // What this.input.indexOf('}', pos) returns, remembered for the stretch of text it
      // covers: up to that brace, or to the end of the text when there is none.
      closingBraceFrom(pos) {
        const known = this.braceFrom !== undefined && pos >= this.braceFrom && (this.braceAt === -1 || pos <= this.braceAt);
        if (!known) {
          this.braceFrom = pos;
          this.braceAt = this.input.indexOf('}', pos);
        }
        return this.braceAt;
      }

      // acorn's own method for the \u{...} form, with the search for the closing brace
      // answered by closingBraceFrom.
      readCodePoint() {
        if (this.input.charCodeAt(this.pos) !== 123) return super.readCodePoint();
        if (this.options.ecmaVersion < 6) this.unexpected();
        const codePos = ++this.pos;
        const code = this.readHexChar(this.closingBraceFrom(this.pos) - this.pos);
        ++this.pos;
        if (code > 0x10ffff) this.invalidStringToken(codePos, 'Code point out of bounds');
        return code;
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
  try {
    return BoundedParser.parse(text, options);
  } catch (error) {
    // The engine's errors for a lack of resources that reach here as they are (a stack that
    // runs out outside the two places where acorn converts it, a string that grows too long)
    // end the parse without a verdict on the syntax too.
    if (error instanceof RangeError) error.parseLimit = true;
    throw error;
  }
}

// True for an error with which parse gave up because of a nesting limit, the step budget or the
// stack, and not because of the syntax of the text.
function isParseLimit(error) {
  return error instanceof Error && error.parseLimit === true;
}

// True for an error that says something about the text: its syntax, or that it goes beyond a limit. Any other one is a
// fault of this tool, and nobody may take the file for one with a syntax error because of it.
const isAboutText = (error) => error instanceof SyntaxError || isParseLimit(error) || isStackFull(error);

// Recognize the decorator introducer in the review lexer only. Acorn's normal parse still
// rejects decorators. In quoted text, a comment or a regex @ is read by its own token reader.
const decorator = new acorn.TokenType('@');
class ReviewLexer extends BoundedParser {
  getTokenFromCode(code) {
    if (code !== 64) return super.getTokenFromCode(code);
    this.pos++;
    return this.finishToken(decorator);
  }
}

// A TypeScript annotation can prevent a full JavaScript parse while still consisting of
// ordinary JavaScript tokens. Stop at unsupported syntax or excessive lexical nesting.
function* tokensForReview(text) {
  const lexer = ReviewLexer.tokenizer(text, { ecmaVersion: 'latest', sourceType: 'module', locations: true });
  try {
    while (lexer.context.length <= MAX_SCOPE_DEPTH) {
      const token = lexer.getToken();
      if (token.type.label === 'eof') return;
      yield token;
    }
  } catch (error) {
    if (!isAboutText(error)) throw error;
  }
}

module.exports = {
  isAboutText,
  parse,
  isParseLimit,
  tokensForReview,
  MAX_SCOPE_DEPTH,
  MAX_LABEL_DEPTH,
  MAX_CLASS_DEPTH,
  STEPS_PER_CHARACTER,
  MAX_BIGINT_VALUE_LENGTH,
};
