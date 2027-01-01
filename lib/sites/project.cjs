'use strict';

// The files of a package and how they load each other. Nothing is executed and no file is opened here:
// the caller hands over the text that the scan has read.

const path = require('node:path').posix;
const { importsOf } = require('./parse.cjs');

const SOURCE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
const DECLARATION = /\.d\.[cm]?ts$/i;
const EXTENSIONS = ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.json'];
const SWAPS = [[/\.js$/i, ['.ts', '.tsx', '.jsx']], [/\.mjs$/i, ['.mts']], [/\.cjs$/i, ['.cts']], [/\.jsx$/i, ['.tsx']]];

function readJson(text) {
  if (typeof text !== 'string') return null;
  try {
    return JSON.parse(text);
  } catch {
    // tsconfig.json may hold comments and trailing commas.
    try {
      const bare = text.replace(/("(?:[^"\\]|\\.)*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (m, s) => s || '').replace(/,(\s*[}\]])/g, '$1');
      return JSON.parse(bare);
    } catch {
      return null;
    }
  }
}

const SPECIFIER = /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+|\brequire\s*\(\s*)(?:'([^'\n]{1,300})'|"([^"\n]{1,300})")/g;

// The modules of Node.js. Asking node:module for them would add a powerful module to what `check` loads.
const NODE_MODULES = new Set(
  ('assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns domain events fs http http2 https ' +
    'inspector module net os path perf_hooks process punycode querystring readline repl stream string_decoder sys timers tls trace_events tty url ' +
    'util v8 vm wasi worker_threads zlib').split(' '),
);
const ofNode = (specifier) => specifier.startsWith('node:') || NODE_MODULES.has(specifier.split('/')[0]);

// The last part of a path, which an alias keeps: "~/db/items" and "src/database/items.ts" both end in "items".
const stemOf = (file) => file.replace(/\.[cm]?[jt]sx?$/i, '').replace(/\/index$/, '');
const nameOf = (file) => stemOf(file).split('/').pop();
const anyName = (specifier) => nameOf(specifier.replace(/\/+$/, '')).replace(/^[@#~$].*/, ''); // '' can mean any file

// Whether an import is one of types only: it brings nothing that can be called. before: the text in front of its "from".
function bringsNothing(before) {
  if (/\b(?:im|ex)port\s+type\s+(?:[\w$]+|\*(?:\s*as\s+[\w$]+)?|\{[^{}]*\})\s*$/.test(before)) return true;
  const names = /\b(?:im|ex)port\s*\{([^{}]*)\}\s*$/.exec(before);
  return Boolean(names) && names[1].split(',').every((name) => !name.trim() || /^\s*type\s+(?!as\b)/.test(name));
}

// What an entry of "imports" in package.json can mean. Node.js takes the first condition that holds. "node" and "default"
// always do, and so does one of "import" and "require": nothing behind them counts. Any other one, such as "production",
// can hold where the program runs, but not those for tests, browsers and types.
const ELSEWHERE = new Set(['types', 'browser', 'test', 'tests', 'testing', 'mock', 'mocks', 'stub', 'stubs', 'fake', 'fakes', 'jest', 'vitest', 'mocha', 'storybook', 'e2e']);
const MAX_TARGETS = 6;
function targetsOf(entry) {
  const usual = new Set();
  const others = new Set();
  // Returns whether one of the targets in x is taken in any case.
  const read = (x, list, depth) => {
    if (typeof x === 'string') {
      if (!x || /^(?:\/|\.(?!\/))/.test(x)) return false; // Node.js refuses it
      (usual.size < MAX_TARGETS ? list : others).add(x);
      return true;
    }
    if (!x || typeof x !== 'object' || depth > 8) return false;
    const isList = Array.isArray(x);
    const met = new Set();
    const isDone = () => met.has('default') || met.has('node') || (met.has('import') && met.has('require'));
    for (const [key, y] of Object.entries(x)) {
      const name = isList ? 'default' : key;
      const isAway = isDone() || name.toLowerCase().split(/[-_:@]/).some((word) => ELSEWHERE.has(word));
      if (read(y, isAway ? others : list, depth + 1)) met.add(name);
    }
    return isDone();
  };
  read(entry, usual, 0);
  return { usual: [...usual], others: [...others].filter((x) => !usual.has(x)) };
}

const MAX_PARSED = 1024 * 1024; // characters of one file that loads() reads
const ALL_PARSED = 8 * MAX_PARSED; // and of all files

class Project {
  // onFailure(error, file): without it an error that nobody expected is thrown.
  constructor(files, onFailure = null) {
    this.onFailure = onFailure;
    this.within = (run) => run(); // sql-sites.cjs puts a time limit here
    this.toParse = ALL_PARSED;
    this.files = new Map();
    this.json = new Map();
    this.sql = new Map();
    this.byTail = new Map();
    this.aliases = []; // { head, tail, folder, and the targets }: "@db/*" has a head and a tail, "@db" has only a head
    for (const f of files) {
      if (!f || typeof f.text !== 'string' || typeof f.path !== 'string') continue;
      if (SOURCE.test(f.path) && !DECLARATION.test(f.path)) this.files.set(f.path, f.text);
      else if (/\.json$/i.test(f.path)) this.json.set(f.path, f.text);
      else if (/\.sql$/i.test(f.path)) this.sql.set(f.path, f.text);
    }
    for (const file of this.files.keys()) {
      const parts = stemOf(file).split('/');
      for (let n = 1; n <= Math.min(parts.length, 4); n++) {
        const tail = parts.slice(-n).join('/');
        const list = this.byTail.get(tail);
        if (list) list.push(file);
        else this.byTail.set(tail, [file]);
      }
    }
    for (const [file, text] of this.json) this.attempt(file, () => {
      if (!/(?:^|\/)[jt]sconfig(?:\.[\w-]+)?\.json$/i.test(file)) return;
      const options = readJson(text)?.compilerOptions;
      if (!options || typeof options !== 'object') return;
      const base = path.join(path.dirname(file), typeof options.baseUrl === 'string' ? options.baseUrl : '.');
      if (typeof options.baseUrl === 'string') this.addAlias('*', { paths: [base + '/*'] });
      if (options.paths && typeof options.paths === 'object') {
        for (const [key, targets] of Object.entries(options.paths))
          if (Array.isArray(targets)) this.addAlias(key, { paths: targets.filter((target) => typeof target === 'string').map((target) => path.join(base, target)) });
      }
    });
    this.manifest = readJson(this.json.get('package.json')) || {};
    this.packages = new Set();
    for (const [file, text] of this.json) this.attempt(file, () => {
      if (!/(?:^|\/)package\.json$/i.test(file)) return;
      const m = readJson(text);
      for (const key of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'])
        if (m && m[key] && typeof m[key] === 'object') for (const name of Object.keys(m[key])) this.packages.add(name);
      const folder = file.slice(0, -'package.json'.length);
      for (const [key, entry] of Object.entries(m?.imports ?? {})) if (key.startsWith('#')) this.addAlias(key, targetsOf(entry), folder);
    });
    this.aliases.sort((a, b) => b.folder.length - a.folder.length || b.head.length - a.head.length);
  }

  attempt(file, run) {
    try {
      run();
    } catch (error) {
      if (!this.onFailure) throw error;
      this.onFailure(error, file);
    }
  }

  // "paths" of tsconfig.json, of which the first file that is there counts, and "imports" of package.json, which hold
  // for the files in its folder.
  addAlias(key, targets, folder = '') {
    const star = key.indexOf('*');
    this.aliases.push({ head: star < 0 ? key : key.slice(0, star), tail: star < 0 ? null : key.slice(star + 1), folder, ...targets });
  }

  // What these settings say about an import, the most likely one first.
  *settings(from, specifier) {
    for (const { head, tail, folder, paths, usual, others } of this.aliases) {
      if (!from.startsWith(folder) || !specifier.startsWith(head)) continue;
      if (tail === null ? specifier !== head : specifier.length < head.length + tail.length || !specifier.endsWith(tail)) continue;
      const part = tail === null ? '*' : specifier.slice(head.length, specifier.length - tail.length);
      const fill = (targets) => targets?.map((target) => target.replace(/\*/g, () => part));
      yield { folder, paths: fill(paths), usual: fill(usual), others: fill(others) };
    }
  }

  uses(name) {
    return this.packages.has(name);
  }

  // Whether the installed version is known and older. The lock file says what is installed; without one only
  // an exact version in package.json does.
  isOlder(name, than) {
    const m = /^\s*=?\s*(\d{1,9})\.(\d{1,9})\.(\d{1,9})/.exec(this.versionOf(name));
    const at = m ? than.findIndex((n, i) => Number(m[i + 1]) !== n) : -1;
    return at >= 0 && Number(m[at + 1]) < than[at];
  }

  // Whether the installed version is known to be this one or a later one: ^1.2.3 and ~1.2.3 allow nothing older.
  isAtLeast(name, version) {
    const m = /^\s*(?:=|\^|~|>=)?\s*(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?![\w.-]|\s*\|)/.exec(this.versionOf(name));
    const at = m ? version.findIndex((n, i) => Number(m[i + 1]) !== n) : 0;
    return Boolean(m) && (at < 0 || Number(m[at + 1]) > version[at]);
  }

  versionOf(name) {
    this.lock ??= readJson(this.json.get('package-lock.json')) ?? {};
    const wanted = this.manifest.dependencies?.[name] ?? this.manifest.devDependencies?.[name];
    const text = this.lock.packages?.[`node_modules/${name}`]?.version ?? this.lock.dependencies?.[name]?.version ?? wanted;
    return typeof text === 'string' ? text : '';
  }

  // The texts of the .sql files that a path stands for. The app runs in /app; of a path from somewhere else, or with an
  // unknown beginning, the end is compared, and then several files can be meant.
  sqlTexts(file) {
    const wanted = path.normalize(file.replace(/^\/app\//, '')).replace(/^(?:\.\.\/)+/, '');
    if (this.sql.has(wanted)) return [this.sql.get(wanted)];
    if (wanted.startsWith('/')) return [];
    if (!this.sqlByName) {
      this.sqlByName = new Map();
      for (const name of this.sql.keys()) {
        const last = path.basename(name);
        const list = this.sqlByName.get(last);
        if (list) list.push(name);
        else this.sqlByName.set(last, [name]);
      }
    }
    return (this.sqlByName.get(path.basename(wanted)) ?? []).filter((name) => name.endsWith('/' + wanted)).map((name) => this.sql.get(name));
  }

  at(target) {
    let base = path.normalize(target);
    if (base.startsWith('../')) return null;
    base = base.replace(/^\.\//, '').replace(/\/$/, '');
    for (const ext of EXTENSIONS) if (this.files.has(base + ext) || (ext === '' && this.json.has(base)) || (ext === '.json' && this.json.has(base + ext))) return base + ext;
    for (const [from, to] of SWAPS) if (from.test(base)) for (const ext of to) if (this.files.has(base.replace(from, ext))) return base.replace(from, ext);
    for (const ext of EXTENSIONS) if (ext && this.files.has(`${base === '.' ? '' : base + '/'}index${ext}`)) return `${base === '.' ? '' : base + '/'}index${ext}`;
    return null;
  }

  // The file behind an import, or null for a package from outside.
  resolve(from, specifier) {
    return typeof specifier === 'string' ? this.meanings(from, specifier).find((x) => x.file)?.file ?? null : null;
  }

  // What an import means: a file of the package, or null and the name of what is not in it. There are several when more
  // than one target of "imports" in package.json is possible. open: the names of files that it can mean besides these,
  // '' for any file.
  meanings(from, specifier) {
    const as = (file) => ({ file, source: specifier });
    if (specifier.startsWith('.')) return [as(this.at(path.join(path.dirname(from), specifier)))];
    if (specifier.startsWith('/')) return [as(this.at(specifier.slice(1)))];
    const open = [];
    const tried = [specifier];
    for (const setting of this.settings(from, specifier)) {
      if (setting.paths) {
        const hit = setting.paths.map((target) => this.at(target)).find((file) => file && file !== from);
        if (hit) return Object.assign([as(hit)], { open });
        tried.push(...setting.paths);
      } else {
        const found = this.imported(setting, from, as);
        open.push(...found.open);
        if (found.some((x) => x.file || x.source !== specifier)) return Object.assign(found, { open });
      }
    }
    // An alias whose setting was not read (bundler, workspace package): accept a unique match of the path's end.
    const alias = /^(?:[@~#$]\/|\$lib\/|[@~#$]|src\/|app\/)(.+)$/.exec(specifier);
    const hits = alias && !this.isDeclared(specifier) ? this.byTail.get(stemOf(alias[1]).split('/').slice(-4).join('/')) : null;
    if (hits?.length === 1 && hits[0] !== from) return Object.assign([as(hits[0])], { open });
    if (this.isLost(specifier)) open.push(...tried.map(anyName));
    return Object.assign([as(null)], { open });
  }

  // The targets of "imports" in package.json that can count where the program runs: packages and files. A file that is not
  // there comes from a build, and its source has the same name. Without that nobody knows what it holds.
  imported({ folder, usual, others }, from, as) {
    const isInside = (target) => target.startsWith('./');
    const fileAt = (target) => {
      const file = isInside(target) ? this.at(path.join(folder, target)) : null;
      return file === from ? null : file;
    };
    const there = [...usual, ...others].map(fileAt).filter(Boolean);
    const out = [];
    const open = [];
    for (const target of usual.length ? usual : others.filter((x) => !isInside(x) || fileAt(x)).slice(0, 1)) {
      const file = fileAt(target) ?? (isInside(target) ? there.find((x) => nameOf(x) === nameOf(target)) ?? this.sourceOf(target, folder, from) : null);
      const x = file || isInside(target) ? as(file) : { file: null, source: target };
      if (!file && (isInside(target) || this.isLost(target))) open.push(anyName(target));
      if (!out.some((y) => y.file === x.file && y.source === x.source)) out.push(x);
    }
    return Object.assign(out, { open: [...open, ...there.filter((file) => !out.some((x) => x.file === file))] });
  }

  // The only file in the folder whose path ends like this one.
  sourceOf(target, folder, from) {
    const parts = stemOf(target).split('/');
    for (let n = Math.min(parts.length, 4); n > 0; n--) {
      const hits = this.byTail.get(parts.slice(-n).join('/'))?.filter((file) => file.startsWith(folder) && file !== from);
      if (hits?.length) return hits.length === 1 ? hits[0] : null;
    }
    return null;
  }

  isDeclared(specifier) {
    return this.packages.has(specifier.split('/').slice(0, specifier.startsWith('@') ? 2 : 1).join('/'));
  }

  // An import that is neither a file, nor a declared package, nor part of Node.js: an alias whose setting was not
  // found. A package that is installed without being declared looks the same. With '${name}' in it, it stands in the text
  // of code that a program writes.
  isLost(specifier) {
    return !/^\.{0,2}\/|[\s{}]/.test(specifier) && !ofNode(specifier) && !this.isDeclared(specifier);
  }

  // The first file with such an import that can mean this file, or null. What this file exports can then have callers
  // that nobody has seen. "@db/items" means a file with the name items, and "@db" alone can mean any file.
  mayBeLost(file) {
    if (!this.lostRead) for (const name of this.files.keys()) this.imports(name);
    this.lostRead = true;
    for (const name of ['', nameOf(file), file]) {
      const list = this.lost.get(name);
      for (const [by, specifiers] of list ?? []) {
        if (by === file) continue;
        if (this.loads(by, specifiers)) return by;
        list.delete(by);
      }
    }
    return null;
  }

  // Whether the code of a file has one of these imports. The same words can stand in a text or in a comment, so the
  // parser decides. A file that it does not read counts as one that has them.
  loads(file, specifiers) {
    this.loadCache ??= new Map(); // file -> what it loads, or null
    if (!this.loadCache.has(file)) {
      const text = this.files.get(file);
      this.toParse -= text.length;
      let all = null;
      try {
        if (text.length <= MAX_PARSED && this.toParse >= 0) all = this.within(() => importsOf(text, file));
      } catch (error) {
        if (error?.code !== 'ERR_SCRIPT_EXECUTION_TIMEOUT') throw error;
      }
      this.loadCache.set(file, all);
    }
    const all = this.loadCache.get(file);
    return !all || [...specifiers].some((specifier) => all.has(specifier));
  }

  // Which files each file loads, read from the text without parsing it.
  imports(file) {
    this.importCache ??= new Map();
    this.lost ??= new Map(); // name of a file, '' for every name, or a path -> the files with such an import -> these imports
    let out = this.importCache.get(file);
    if (out) return out;
    out = new Set();
    this.importCache.set(file, out);
    this.attempt(file, () => this.readImports(file, out));
    return out;
  }

  readImports(file, out) {
    const text = this.files.get(file);
    const read = new Map();
    for (const m of text.matchAll(SPECIFIER)) {
      const specifier = m[1] ?? m[2];
      let open = read.get(specifier);
      if (!open) {
        const found = this.meanings(file, specifier);
        for (const x of found) if (this.files.has(x.file)) out.add(x.file);
        read.set(specifier, (open = found.open ?? []));
      }
      if (!open.length || bringsNothing(text.slice(Math.max(0, m.index - 2000), m.index))) continue;
      read.set(specifier, []);
      for (const name of open) {
        const list = this.lost.get(name) ?? this.lost.set(name, new Map()).get(name);
        (list.get(file) ?? list.set(file, new Set()).get(file)).add(specifier);
      }
    }
  }

  jsonValue(file) {
    return readJson(this.json.get(file));
  }
}

module.exports = { Project, SOURCE, DECLARATION, readJson };
