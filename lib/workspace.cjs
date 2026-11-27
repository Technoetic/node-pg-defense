'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const stateName = '.node-pg-defense';
const skippedDirs = new Set([
  'node_modules',
  'vendor',
  'dist',
  'build',
  'out',
  'coverage',
  'generated',
  'target',
  'fixtures-private',
  'bower_components',
]);
const sourceExt = /\.(?:[cm]?[jt]sx?|sql|prisma)$/i;
const writableExt = /\.(?:[cm]?js)$/i;
const lockfiles = new Set(['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'npm-shrinkwrap.json']);
const sizeLimit = 4 * 1024 * 1024;
const budget = 64 * 1024 * 1024;
const digest = (input) => crypto.createHash('sha256').update(input).digest('hex');
const stat = (p) => fs.lstatSync(p, { throwIfNoEntry: false });
const textDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function safeParts(rel, allowConfig = false) {
  if (typeof rel !== 'string' || /[\\:\x00-\x1f]/.test(rel) || path.posix.isAbsolute(rel))
    return false;
  const parts = rel.split('/');
  return parts.every((part, i) => {
    const config =
      allowConfig &&
      i === 0 &&
      ((part === '.github' && (parts.length === 1 || ['workflows', 'codeql'].includes(parts[1]))) ||
        part === '.semgrep' ||
        (parts.length === 1 && /^\.(?:eslintrc|semgrep)\.(?:json|ya?ml)$/.test(part)));
    return (
      part &&
      (!part.startsWith('.') || config) &&
      !skippedDirs.has(part.toLowerCase()) &&
      !/[ .]$/.test(part)
    );
  });
}

function targetPath(root, rel) {
  if (!safeParts(rel, true)) throw Error('Unsafe project path');
  let p = root;
  for (const part of rel.split('/')) {
    p = path.join(p, part);
    const st = stat(p);
    if (!st || st.isSymbolicLink()) throw Error('Missing or linked project path: ' + rel);
  }
  if (fs.realpathSync.native(p) !== path.join(root, ...rel.split('/'))) {
    // Case folding on Windows and junction resolution both require comparing the real locations.
    if (path.relative(path.join(root, ...rel.split('/')), fs.realpathSync.native(p)) !== '')
      throw Error('Linked project path: ' + rel);
  }
  return p;
}

function eligible(rel) {
  const name = path.posix.basename(rel);
  if (!safeParts(rel, true) || /\.min\.[cm]?js$|\.d\.[cm]?ts$/i.test(name)) return false;
  if (rel.startsWith('.')) return /\.(?:ya?ml|json)$/i.test(name);
  return (
    sourceExt.test(name) ||
    name === 'package.json' ||
    lockfiles.has(name) ||
    /^(?:Dockerfile(?:\.[\w-]+)?|(?:docker-)?compose(?:\.[\w-]+)*\.ya?ml|postgresql\.conf|pgbouncer\.ini)$/.test(
      name,
    )
  );
}

function git(root, args) {
  return spawnSync('git', ['--no-optional-locks', '-c', 'core.fsmonitor=false', '-C', root, ...args], {
    encoding: 'utf8',
    windowsHide: true,
    maxBuffer: 32 * 1024 * 1024,
  });
}

function candidates(root) {
  const probe = git(root, ['rev-parse', '--is-inside-work-tree']);
  if (probe.status === 0 && probe.stdout.trim() === 'true') {
    const listed = git(root, [
      'ls-files',
      '-z',
      '--cached',
      '--others',
      '--exclude-standard',
      '--',
      '.',
    ]);
    if (listed.status !== 0 || listed.error) throw Error('Cannot enumerate project files with Git');
    return [...new Set(listed.stdout.split('\0').filter(eligible))].sort();
  }
  if (stat(path.join(root, '.git')))
    throw Error('Git required to respect this repository’s ignore rules');
  const paths = [];
  const directories = [''];
  while (directories.length) {
    const rel = directories.pop();
    for (const entry of fs.readdirSync(path.join(root, rel), { withFileTypes: true })) {
      const name = rel ? rel + '/' + entry.name : entry.name;
      if (!safeParts(name, true) || entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (!stat(path.join(root, name, 'package.json'))) directories.push(name);
      } else if (entry.isFile() && eligible(name)) paths.push(name);
    }
  }
  return paths.sort();
}

function readText(root, rel) {
  const p = targetPath(root, rel);
  const st = stat(p);
  if (!st.isFile() || st.size > sizeLimit) throw Error('not a regular file within size limit');
  const data = fs.readFileSync(p);
  if (data.length > sizeLimit || data.includes(0)) throw Error('binary or oversized file');
  return textDecoder.decode(data);
}

function registrySpec(name, spec) {
  if (typeof spec !== 'string') return false;
  if (spec.startsWith('npm:' + name + '@')) spec = spec.slice(name.length + 5);
  return /^([0-9a-z*~^<>=|.+ -]+)$/i.test(spec) && !!spec.trim();
}

function hasOverride(value, name) {
  if (!value || typeof value !== 'object') return false;
  return Object.entries(value).some(
    ([key, child]) =>
      key === name ||
      key.startsWith(name + '@') ||
      key.endsWith('/' + name) ||
      key.endsWith('>' + name) ||
      hasOverride(child, name),
  );
}

function lockedAsOther(files, name) {
  for (const f of files.filter((f) => ['package-lock.json', 'npm-shrinkwrap.json'].includes(f.path))) {
    let lock;
    try {
      lock = JSON.parse(f.text);
    } catch {
      return true;
    }
    const entry = lock?.packages?.['node_modules/' + name] || lock?.dependencies?.[name];
    if (
      entry &&
      (entry.link ||
        (entry.name && entry.name !== name) ||
        (typeof entry.resolved === 'string' && !/^https?:\/\//i.test(entry.resolved)) ||
        (typeof entry.version === 'string' && !registrySpec(name, entry.version)))
    )
      return true;
  }
  return false;
}

function hasParentPackage(root) {
  // Only inspect marker presence; do not read another workspace's source or config.
  for (let dir = path.dirname(root); dir !== root; dir = path.dirname(dir)) {
    if (
      ['package.json', 'pnpm-workspace.yaml', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml'].some(
        (n) => !!stat(path.join(dir, n)),
      )
    )
      return true;
    if (path.dirname(dir) === dir) break;
  }
  return false;
}

function scanProject(input) {
  const root = fs.realpathSync.native(input);
  let manifest;
  try {
    manifest = JSON.parse(readText(root, 'package.json').replace(/^\uFEFF/, ''));
  } catch {
    throw Error('A Node.js project with a readable UTF-8 package.json is required');
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest))
    throw Error('Invalid package.json');
  const deps = Object.assign(
    Object.create(null),
    manifest.dependencies,
    manifest.peerDependencies,
    manifest.optionalDependencies,
  );
  const drivers = [
    'pg',
    'postgres',
    '@neondatabase/serverless',
    '@prisma/adapter-pg',
    'pg-native',
    '@mikro-orm/postgresql',
    '@sequelize/postgres',
  ];
  const files = [],
    skipped = [];
  let bytes = 0;
  const names = candidates(root);
  if (names.length > 15000)
    throw Error('Project exceeds 15,000 eligible files; select a smaller package root');
  const excludedPackages = new Map();
  function belongsToRoot(folder) {
    if (folder === '.') return true;
    if (!excludedPackages.has(folder)) {
      const parent = path.posix.dirname(folder);
      let allowed = belongsToRoot(parent);
      if (allowed) {
        try {
          allowed = !stat(path.join(targetPath(root, folder), 'package.json'));
        } catch {
          allowed = false;
        }
      }
      excludedPackages.set(folder, allowed);
    }
    return excludedPackages.get(folder);
  }
  for (const rel of names) {
    if (!belongsToRoot(path.posix.dirname(rel))) continue;
    let text;
    try {
      text = readText(root, rel);
    } catch {
      skipped.push({ file: rel, reason: 'unreadable, linked, binary or oversized' });
      continue;
    }
    bytes += Buffer.byteLength(text);
    if (bytes > budget)
      throw Error('Project exceeds the 64 MiB scan budget; select a smaller package root');
    files.push({ path: rel, text });
  }
  const prisma = files.find(
    (f) =>
      f.path.endsWith('.prisma') &&
      /\bdatasource\s+\w+\s*\{[^}]*?\bprovider\s*=\s*"postgresql"/.test(
        f.text.replace(/\/\*[\s\S]*?\*\/|\/\/[^\r\n]*/g, ''),
      ),
  );
  const overrides = [
    manifest.overrides,
    manifest.resolutions,
    manifest.pnpm?.overrides,
    manifest.pnpm?.patchedDependencies,
  ];
  const known = drivers.filter(
    (name) =>
      registrySpec(name, deps[name]) &&
      !overrides.some((x) => hasOverride(x, name)) &&
      !lockedAsOther(files, name),
  );
  const pgDependency = known[0];
  if (!pgDependency && !prisma)
    throw Error(
      'No supported PostgreSQL dependency or PostgreSQL Prisma datasource in this Node.js package',
    );
  const ambiguousLock =
    skipped.some((f) => lockfiles.has(f.file)) ||
    files.some(
      (f) =>
        ['pnpm-lock.yaml', 'yarn.lock'].includes(f.path) &&
        /(?:patch:|patchedDependencies:|npm:[^\s"']+@)/.test(f.text),
    );
  const canTransformPg = known.includes('pg') && !ambiguousLock && !hasParentPackage(root);
  return { root, files, skipped, stack: pgDependency || 'prisma:postgresql', canTransformPg };
}

function stateDir(root, create) {
  const dir = path.join(root, stateName);
  const st = stat(dir);
  if (!st && !create) return null;
  if (!st) {
    try {
      fs.mkdirSync(dir, { mode: 0o700 });
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
    }
  }
  const actual = stat(dir);
  if (
    !actual.isDirectory() ||
    actual.isSymbolicLink() ||
    path.relative(dir, fs.realpathSync.native(dir)) !== ''
  )
    throw Error('Unsafe local state directory');
  const marker = path.join(dir, '.gitignore');
  const cleanMarker = '# node-pg-defense local change history\n*\n';
  if (!stat(marker)) {
    if (fs.readdirSync(dir).length) throw Error('Existing local state directory has unknown contents');
    try {
      fs.writeFileSync(marker, cleanMarker, { flag: 'wx', mode: 0o600 });
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
    }
  }
  if (
    !stat(marker).isFile() ||
    stat(marker).isSymbolicLink() ||
    stat(marker).size !== Buffer.byteLength(cleanMarker) ||
    fs.readFileSync(marker, 'utf8') !== cleanMarker
  )
    throw Error('Unrecognized local state directory');
  return dir;
}

function withLock(dir, fn) {
  const p = path.join(dir, 'writer.lock');
  let fd;
  try {
    fd = fs.openSync(p, 'wx', 0o600);
  } catch (e) {
    if (e.code === 'EEXIST') throw Error('Writer lock present. See README recovery instructions.');
    throw e;
  }
  try {
    fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, host: os.hostname() }));
    fs.closeSync(fd);
    fd = undefined;
    return fn();
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
    fs.unlinkSync(p);
  }
}

function replaceFile(p, content, mode, expected) {
  const tmp = path.join(path.dirname(p), '.pg-defense-' + crypto.randomUUID() + '.tmp');
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try {
    try {
      fs.writeFileSync(fd, content);
      fs.fchmodSync(fd, mode & 0o777);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    if (
      expected &&
      (!stat(p)?.isFile() || stat(p).nlink !== 1 || digest(fs.readFileSync(p)) !== expected)
    )
      throw Error('File changed during update');
    fs.renameSync(tmp, p);
  } finally {
    if (stat(tmp)) fs.unlinkSync(tmp);
  }
}

function journal(dir) {
  const p = path.join(dir, 'journal.json');
  const st = stat(p);
  if (!st?.isFile() || st.isSymbolicLink() || st.size > 8 * 1024 * 1024)
    throw Error('Invalid recovery journal');
  const data = JSON.parse(fs.readFileSync(p, 'utf8'));
  if (
    data.version !== 1 ||
    !['prepared', 'applied', 'restored'].includes(data.phase) ||
    !Array.isArray(data.files) ||
    !data.files.length ||
    data.files.some(
      (f) =>
        !safeParts(f.path) ||
        !writableExt.test(f.path) ||
        !/^([a-f\d]{64})$/.test(f.before) ||
        !/^([a-f\d]{64})$/.test(f.after),
    ) ||
    new Set(data.files.map((f) => f.path)).size !== data.files.length
  )
    throw Error('Invalid change set in journal');
  return data;
}

function transactions(dir) {
  return fs
    .readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isDirectory() && /^\d{13}-[a-f\d-]{36}$/.test(e.name))
    .map((e) => {
      const folder = path.join(dir, e.name);
      return { id: e.name, folder, data: journal(folder) };
    })
    .sort((a, b) => b.id.localeCompare(a.id));
}

function setPhase(dir, data, phase) {
  replaceFile(
    path.join(dir, 'journal.json'),
    JSON.stringify({ ...data, phase }, null, 2) + '\n',
    0o600,
  );
}
function checkedSource(root, rel) {
  if (!safeParts(rel) || !writableExt.test(rel)) throw Error('Unsafe edit target');
  const p = targetPath(root, rel);
  const st = stat(p);
  if (!st.isFile() || st.nlink !== 1 || st.size > sizeLimit)
    throw Error('Unsafe or changed edit target: ' + rel);
  return { p, mode: st.mode, hash: digest(fs.readFileSync(p)) };
}

function atomicApply(project, changes) {
  if (!changes.length) return null;
  const root = fs.realpathSync.native(project);
  const dir = stateDir(root, true);
  return withLock(dir, () => {
    const history = transactions(dir);
    if (history.some((t) => t.data.phase === 'prepared'))
      throw Error('An unfinished change set needs restore');
    if (new Set(changes.map((f) => f.path)).size !== changes.length)
      throw Error('Duplicate edit target');
    const files = changes.map((c) => {
      if (typeof c.after !== 'string' || Buffer.byteLength(c.after) > sizeLimit)
        throw Error('New source exceeds the editable size limit: ' + c.path);
      const src = checkedSource(root, c.path);
      if (src.hash !== digest(c.before)) throw Error('File changed since analysis: ' + c.path);
      return { path: c.path, before: src.hash, after: digest(c.after) };
    });
    const previous = history.length ? Number(history[0].id.slice(0, 13)) : 0;
    const id = Math.max(Date.now(), previous + 1) + '-' + crypto.randomUUID();
    const staging = path.join(dir, '.preparing-' + id),
      folder = path.join(dir, id);
    fs.mkdirSync(staging, { mode: 0o700 });
    changes.forEach((c, i) =>
      fs.writeFileSync(path.join(staging, i + '.bak'), c.before, { flag: 'wx', mode: 0o600 }),
    );
    const data = { version: 1, phase: 'prepared', files };
    setPhase(staging, data, 'prepared');
    fs.renameSync(staging, folder);
    // A crash after this point leaves enough information to restore every original.
    try {
      for (const [i, c] of changes.entries()) {
        const src = checkedSource(root, c.path);
        replaceFile(src.p, c.after, src.mode, files[i].before);
      }
      setPhase(folder, data, 'applied');
    } catch (error) {
      try {
        recover(root, folder, data);
      } catch {
        throw Error(
          'Apply stopped with an unfinished change set; use restore after resolving any conflicting edits',
        );
      }
      throw error;
    }
    return id;
  });
}

function recover(root, folder, data) {
  const current = data.files.map((f, i) => {
    const src = checkedSource(root, f.path);
    const backup = path.join(folder, i + '.bak');
    const bst = stat(backup);
    if (!bst?.isFile() || bst.isSymbolicLink() || bst.size > sizeLimit)
      throw Error('Missing or invalid backup for ' + f.path);
    const original = fs.readFileSync(backup);
    if (digest(original) !== f.before) throw Error('Backup integrity error: ' + f.path);
    if (src.hash !== f.before && src.hash !== f.after)
      throw Error('Restore conflict; file changed: ' + f.path);
    return { src, original, needsWrite: src.hash !== f.before };
  });
  setPhase(folder, data, 'prepared');
  for (const { src, original, needsWrite } of current)
    if (needsWrite) replaceFile(src.p, original, src.mode, src.hash);
  setPhase(folder, data, 'restored');
  return current.filter((f) => f.needsWrite).length;
}

function restoreLatest(project) {
  const root = fs.realpathSync.native(project);
  const dir = stateDir(root, false);
  if (!dir) return { count: 0, transaction: null };
  return withLock(dir, () => {
    const txs = transactions(dir);
    const t =
      txs.find((t) => t.data.phase === 'prepared') || txs.find((t) => t.data.phase === 'applied');
    return t
      ? { count: recover(root, t.folder, t.data), transaction: t.id }
      : { count: 0, transaction: null };
  });
}
module.exports = { scanProject, atomicApply, restoreLatest, digest, sizeLimit };
