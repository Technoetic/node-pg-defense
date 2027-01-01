'use strict';

// Errors that nobody expected while a package was read and its report put together. Each one is a fault of this tool that
// something in the package sets off. It costs what was being done and not the whole report, and the report says so.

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

// Whether an error is a fault of this tool, and neither something that the user is told (codedError in lib/workspace.cjs)
// nor an answer of the file system or of the permissions that Node.js was started with.
const isFault = (error) => !error?.isStated && !error?.syscall && error?.code !== 'ERR_ACCESS_DENIED';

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
  // file where the run began that had reached this one. part: the part of the report that is missing now.
  add(error, file, step, startedIn = file, part = null) {
    const entry = { file, step, ...(part ? { part } : {}), ...(startedIn === file ? {} : { startedIn }), ...describe(error) };
    const key = JSON.stringify(entry);
    if (this.known.has(key)) return;
    this.known.add(key);
    this.list.push(entry);
  }

  // What is no fault of this tool is thrown on.
  attempt(file, step, run, otherwise) {
    try {
      return run();
    } catch (error) {
      if (!isFault(error)) throw error;
      this.add(error, file, step);
      return otherwise;
    }
  }

  // For a part of the report that is made from what was found: without it the others stay.
  part(name, run, otherwise = null) {
    try {
      return run();
    } catch (error) {
      this.add(error, null, REPORT, null, name);
      return otherwise;
    }
  }

  // For a step that goes through all files by itself: it runs again without those that it cannot read. When it fails all
  // the same, the files set the error off only together, or none of them does. Then nothing is left of the step.
  withoutFailing(files, step, name, run, otherwise = null) {
    try {
      return run(files);
    } catch (first) {
      let error = first;
      const good = files.filter((file) => this.attempt(file.path, step, () => (run([file]), true), false));
      try {
        if (good.length < files.length) return run(good);
      } catch (second) {
        error = second;
      }
      this.add(error, null, step, null, name);
      return otherwise;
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
const PACKAGES = 'packages';
const FILE_LIST = 'file_list';
const REPORT = 'report';
const OUTPUT = 'output';
const STEPS = Object.freeze({
  [FILE_LIST]: 'the list of files to read',
  [PACKAGES]: 'the packages that package.json and the lock files name',
  [SQL_LIST]: 'the list of places where SQL text is built',
  rules: 'the other rules',
  [READ_ONLY_SETTING]: 'the setting that makes the database read-only',
  automatic_edit: 'the automatic edit',
  checklist: 'the checklist',
  inventory: 'the lists of cryptography and drivers in use',
  [REPORT]: 'a part of the report that is made from the results',
  [OUTPUT]: 'the usual form of the report',
});

// Whether code can be missing in the list of places where SQL text is built. Then no place of it is called harmless.
const isListBroken = (list = []) => list.some((e) => e?.step === SQL_LIST || e?.step === FILE_LIST);

// Whether a driver can be there that nobody saw: in package.json, or in a file that was not read.
const arePackagesHidden = (list = []) => list.some((e) => e?.step === PACKAGES || e?.step === FILE_LIST);

// Steps that read all files at once. When one of them gives nothing, no file was looked at to the end.
const readsAllFiles = ({ file, step }) => file === null && [FILE_LIST, 'checklist', 'inventory'].includes(step);

module.exports = { FILE_LIST, InternalErrors, OUTPUT, PACKAGES, READ_ONLY_SETTING, REPORT, SQL_LIST, STEPS, arePackagesHidden, describe, filesOf, isFault, isListBroken, isStackFull, readsAllFiles };
