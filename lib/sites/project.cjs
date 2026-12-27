'use strict';

// The files of a package and how they load each other. Nothing is executed and no file is opened here:
// the caller hands over the text that the scan has read.

const path = require('node:path').posix;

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
const nameOf = (file) => file.replace(/\.[cm]?[jt]sx?$/i, '').replace(/\/index$/, '').split('/').pop();

class Project {
  constructor(files) {
    this.files = new Map();
    this.json = new Map();
    this.sql = new Map();
    this.byTail = new Map();
    this.aliases = [];
    for (const f of files) {
      if (!f || typeof f.text !== 'string' || typeof f.path !== 'string') continue;
      if (SOURCE.test(f.path) && !DECLARATION.test(f.path)) this.files.set(f.path, f.text);
      else if (/\.json$/i.test(f.path)) this.json.set(f.path, f.text);
      else if (/\.sql$/i.test(f.path)) this.sql.set(f.path, f.text);
    }
    for (const file of this.files.keys()) {
      const stem = file.replace(/\.[^./]+$/, '').replace(/\/index$/, '');
      const parts = stem.split('/');
      for (let n = 1; n <= Math.min(parts.length, 4); n++) {
        const tail = parts.slice(-n).join('/');
        const list = this.byTail.get(tail);
        if (list) list.push(file);
        else this.byTail.set(tail, [file]);
      }
    }
    for (const [file, text] of this.json) {
      if (!/(?:^|\/)[jt]sconfig(?:\.[\w-]+)?\.json$/i.test(file)) continue;
      const options = readJson(text)?.compilerOptions;
      if (!options || typeof options !== 'object') continue;
      const base = path.join(path.dirname(file), typeof options.baseUrl === 'string' ? options.baseUrl : '.');
      if (typeof options.baseUrl === 'string') this.aliases.push({ prefix: '', target: base });
      if (options.paths && typeof options.paths === 'object') {
        for (const [key, targets] of Object.entries(options.paths)) {
          if (!Array.isArray(targets)) continue;
          for (const target of targets) {
            if (typeof target !== 'string') continue;
            if (key.endsWith('*') && target.endsWith('*')) this.aliases.push({ prefix: key.slice(0, -1), target: path.join(base, target.slice(0, -1) || '.') });
            else this.aliases.push({ exact: key, target: path.join(base, target) });
          }
        }
      }
    }
    this.aliases.sort((a, b) => (b.prefix || b.exact || '').length - (a.prefix || a.exact || '').length);
    this.manifest = readJson(this.json.get('package.json')) || {};
    this.packages = new Set();
    for (const text of [...this.json].filter(([f]) => /(?:^|\/)package\.json$/i.test(f)).map(([, t]) => t)) {
      const m = readJson(text);
      for (const key of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'])
        if (m && m[key] && typeof m[key] === 'object') for (const name of Object.keys(m[key])) this.packages.add(name);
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
    if (typeof specifier !== 'string') return null;
    if (specifier.startsWith('.')) return this.at(path.join(path.dirname(from), specifier));
    if (specifier.startsWith('/')) return this.at(specifier.slice(1));
    for (const alias of this.aliases) {
      if (alias.exact !== undefined) {
        if (alias.exact === specifier) {
          const hit = this.at(alias.target);
          if (hit && hit !== from) return hit;
        }
      } else if (specifier.startsWith(alias.prefix)) {
        const hit = this.at(path.join(alias.target, specifier.slice(alias.prefix.length)));
        if (hit && hit !== from) return hit;
      }
    }
    // An alias whose setting was not read (bundler, workspace package): accept a unique match of the path's end.
    const alias = /^(?:[@~#$]\/|[@~#]|\$lib\/|src\/|app\/)(.+)$/.exec(specifier);
    if (alias && !this.packages.has(specifier.split('/').slice(0, specifier.startsWith('@') ? 2 : 1).join('/'))) {
      const tail = alias[1].replace(/\.[cm]?[jt]sx?$/i, '').split('/').slice(-4).join('/');
      const hits = this.byTail.get(tail);
      if (hits && hits.length === 1 && hits[0] !== from) return hits[0];
    }
    return null;
  }

  // An import that is neither a file, nor a declared package, nor part of Node.js: an alias whose setting was not
  // found. A package that is installed without being declared looks the same.
  isLost(specifier) {
    if (/^\.{0,2}\//.test(specifier) || ofNode(specifier)) return false;
    return !this.packages.has(specifier.split('/').slice(0, specifier.startsWith('@') ? 2 : 1).join('/'));
  }

  // Whether such an import can mean this file. Its functions can then have callers that nobody has seen.
  mayBeLost(file) {
    for (const name of this.files.keys()) this.imports(name);
    return this.lost.has(nameOf(file));
  }

  // Which files each file loads, read from the text without parsing it.
  imports(file) {
    this.importCache ??= new Map();
    this.lost ??= new Set();
    let out = this.importCache.get(file);
    if (out) return out;
    out = new Set();
    for (const m of this.files.get(file).matchAll(SPECIFIER)) {
      const specifier = m[1] ?? m[2];
      const hit = this.resolve(file, specifier);
      if (hit && this.files.has(hit)) out.add(hit);
      else if (!hit && this.isLost(specifier)) this.lost.add(nameOf(specifier));
    }
    this.importCache.set(file, out);
    return out;
  }

  jsonValue(file) {
    return readJson(this.json.get(file));
  }
}

module.exports = { Project, SOURCE, DECLARATION, readJson };
