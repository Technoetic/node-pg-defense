'use strict';

// Errors that nobody expected while the files of a package were read. Each one is a fault of this tool that something
// in a file sets off. It costs what was being done with that file and not the whole report, and the report names it.

const path = require('node:path');

const ROOT = path.resolve(__dirname, '..') + path.sep;
const NAMES = new Set(['Error', 'TypeError', 'RangeError', 'ReferenceError', 'SyntaxError', 'URIError', 'EvalError', 'AssertionError']);
const MAX_PLACES = 4;

// A part of an error, when it is a text. What was thrown can be anything.
function textOf(error, key) {
  try {
    return typeof error?.[key] === 'string' ? error[key] : '';
  } catch {
    return '';
  }
}

// A stack that is full, for code that is nested very deeply. The engine has this kind of error for other things as well,
// as for a text that gets too long or a number that is out of range, and those are faults of this tool.
const isStackFull = (error) => error instanceof RangeError && /call stack/i.test(textOf(error, 'message'));

// What a bug report needs: the kind of the error and the places in the code of this tool. The message is left out,
// because it can repeat the code of the app, as that of JSON.parse() and of RegExp() does.
function describe(error) {
  const at = [];
  for (const line of textOf(error, 'stack').split('\n')) {
    const start = line.indexOf(ROOT);
    const place = start >= 0 && /^\s+at /.test(line) ? /^((?:lib|scripts|vendor)[\\/][\w./\\-]{1,100}\.cjs:\d+:\d+)\)?$/.exec(line.slice(start + ROOT.length)) : null;
    if (place && at.length < MAX_PLACES) at.push(place[1].replace(/\\/g, '/'));
  }
  const name = textOf(error, 'name');
  return { error: NAMES.has(name) ? name : 'Error', at };
}

class InternalErrors {
  constructor() {
    this.list = [];
    this.known = new Set();
  }

  // file: null for a step that reads the whole package at once. step: what was being done, see STEPS. startedIn: the
  // file where the run began that had reached this one.
  add(error, file, step, startedIn = file) {
    const entry = { file, step, ...(startedIn === file ? {} : { startedIn }), ...describe(error) };
    const key = JSON.stringify(entry);
    if (this.known.has(key)) return;
    this.known.add(key);
    this.list.push(entry);
  }

  attempt(file, step, run, otherwise) {
    try {
      return run();
    } catch (error) {
      this.add(error, file, step);
      return otherwise;
    }
  }

  // For a step that goes through all files by itself: it runs again without those that it cannot read. An error that no
  // single file sets off is not for this list.
  withoutFailing(files, step, run) {
    try {
      return run(files);
    } catch (error) {
      const good = files.filter((file) => this.attempt(file.path, step, () => (run([file]), true), false));
      if (good.length === files.length) throw error;
      return run(good);
    }
  }

  get files() {
    return filesOf(this.list);
  }
}

// The files that the entries name.
const filesOf = (list) => [...new Set(list.flatMap((e) => [e.file, e.startedIn]).filter(Boolean))].sort();

const SQL_LIST = 'sql_list';
const READ_ONLY_SETTING = 'read_only_setting';
const STEPS = Object.freeze({
  [SQL_LIST]: 'the list of places where SQL text is built',
  rules: 'the other rules',
  [READ_ONLY_SETTING]: 'the setting that makes the database read-only',
  automatic_edit: 'the automatic edit',
  checklist: 'the checklist',
  inventory: 'the list of cryptography in use',
});

module.exports = { InternalErrors, READ_ONLY_SETTING, SQL_LIST, STEPS, describe, filesOf, isStackFull };
