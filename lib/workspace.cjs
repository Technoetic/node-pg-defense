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
const deployFile =
  /^(?:Dockerfile(?:\.[\w-]+)?|[\w-]+(?:\.[\w-]+)*\.Dockerfile|(?:docker-)?compose(?:\.[\w-]+)*\.ya?ml|postgresql\.conf|postgresql\.auto\.conf|pg_hba\.conf|pg_ident\.conf|pgbouncer\.ini|sshd_config|ssh_config|ipsec\.conf|strongswan\.conf|swanctl\.conf|named\.conf(?:\.[\w-]+)?|unbound\.conf|nginx(?:[.-][\w-]+(?:\.[\w-]+)*)?\.conf|haproxy(?:[.-][\w-]+(?:\.[\w-]+)*)?\.cfg|envoy(?:[.-][\w-]+(?:\.[\w-]+)*)?\.ya?ml|openssl(?:[.-][\w-]+(?:\.[\w-]+)*)?\.cnf|fipsmodule\.cnf)$/i;
// Committed libpq client files that can hold passwords; read-only and reported without values.
// Exact names only: every other dotfile keeps the existing rules.
const clientSecretFiles = new Set(['.pgpass', 'pg_service.conf', '.pg_service.conf']);
const sizeLimit = 4 * 1024 * 1024;
const budget = 64 * 1024 * 1024;
const digest = (input) => crypto.createHash('sha256').update(input).digest('hex');
const stat = (p) => fs.lstatSync(p, { throwIfNoEntry: false });
const textDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

const SKIP_REASONS = Object.freeze({
  symlink: 'linked or missing path',
  not_regular_file: 'not a regular file',
  oversized: 'exceeds 4 MiB file size limit',
  binary: 'binary file containing NUL byte',
  invalid_utf8: 'invalid UTF-8 encoding',
  unreadable: 'unreadable file',
});

const IGNORABLE_DIR_FSYNC_CODES = new Set([
  'EINVAL',
  'EBADF',
  'EISDIR',
  'EROFS',
  'EPERM',
  'ENOTSUP',
  'ENOSYS',
]);

function codedError(message, code, reasonCode) {
  const err = new Error(message);
  if (code) err.code = code;
  if (reasonCode) err.reasonCode = reasonCode;
  return err;
}

// Best-effort POSIX directory fsync (Pillai et al., OSDI 2014 / ALICE durability ordering).
// Windows does not support fsync on directory file descriptors opened via fs.openSync.
function fsyncDir(dirPath) {
  if (process.platform === 'win32') return;
  let fd;
  try {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_DIRECTORY || 0);
    fd = fs.openSync(dirPath, flags);
    fs.fsyncSync(fd);
  } catch (err) {
    if (!err || !IGNORABLE_DIR_FSYNC_CODES.has(err.code)) throw err;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function writeDurableFile(filePath, content, mode) {
  const fd = fs.openSync(filePath, 'wx', mode);
  try {
    try {
      fs.writeFileSync(fd, content);
      fs.fchmodSync(fd, mode & 0o777);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  } catch (err) {
    if (stat(filePath)) fs.unlinkSync(filePath);
    throw err;
  }
}

const MAX_APPEND_LINE_BYTES = 1024 * 1024;
const APPEND_CHUNK_BYTES = 4096;

// Crash-safe append-only log tail scanner adapted from shirudo-dev/shirudo util/io.c (BSD-2-Clause).
function lastLineEnd(fd, chunkSize = APPEND_CHUNK_BYTES, knownSize = null) {
  if (!Number.isInteger(chunkSize) || chunkSize <= 0) {
    throw codedError('Invalid append scan chunk size', 'INVALID_APPEND_LINE');
  }
  const size = knownSize === null ? fs.fstatSync(fd).size : knownSize;
  if (size <= 0) return 0;
  let pos = size;
  const buf = Buffer.allocUnsafe(Math.min(chunkSize, size));
  while (pos > 0) {
    const step = Math.min(buf.length, pos);
    pos -= step;
    let filled = 0;
    while (filled < step) {
      const n = fs.readSync(fd, buf, filled, step - filled, pos + filled);
      if (n <= 0) break;
      filled += n;
    }
    const idx = buf.subarray(0, filled).lastIndexOf(0x0a);
    if (idx !== -1) return pos + idx + 1;
  }
  return 0;
}

function validateAppendLine(line, maxLineBytes = MAX_APPEND_LINE_BYTES) {
  let raw;
  if (typeof line === 'string') {
    raw = Buffer.from(line, 'utf8');
  } else if (Buffer.isBuffer(line)) {
    raw = line;
    try {
      textDecoder.decode(raw);
    } catch {
      throw codedError('Append line must be valid UTF-8', 'INVALID_APPEND_LINE');
    }
  } else {
    throw codedError('Append line must be a string or Buffer', 'INVALID_APPEND_LINE');
  }
  if (!raw.length || raw.length > maxLineBytes) {
    throw codedError('Append line is empty or exceeds maximum length', 'INVALID_APPEND_LINE');
  }
  if (raw.includes(0x0a) || raw.includes(0x0d) || raw.includes(0x00)) {
    throw codedError('Append line must not contain newline, CR, or NUL bytes', 'INVALID_APPEND_LINE');
  }
  return raw;
}

function sameFileIdentity(handleStat, pathStat) {
  if (handleStat.ino !== pathStat.ino) return false;
  if (handleStat.dev === pathStat.dev) return true;
  // On Windows (Node 22.16 / libuv fast-stat via GetFileInformationByName on Windows Server 2025),
  // path-based lstatSync can report dev === 0n while handle-based fstatSync reports the volume serial.
  return process.platform === 'win32' && (handleStat.dev === 0n || pathStat.dev === 0n);
}

function openCheckedAppendTarget(filePath, { writable, create, mode = 0o600 }) {
  const parent = path.dirname(filePath);
  const parentStat = stat(parent);
  if (!parentStat || !parentStat.isDirectory() || parentStat.isSymbolicLink()) {
    throw codedError('Unsafe append log parent directory', 'UNSAFE_PATH');
  }
  let preStat = fs.lstatSync(filePath, { bigint: true, throwIfNoEntry: false });
  if (preStat) {
    if (!preStat.isFile() || preStat.isSymbolicLink() || preStat.nlink !== 1n) {
      throw codedError('Unsafe append log target', 'UNSAFE_PATH');
    }
  }
  const noFollow = fs.constants.O_NOFOLLOW || 0;
  const baseFlags = (writable ? fs.constants.O_RDWR : fs.constants.O_RDONLY) | noFollow;
  let fd;
  let created = false;
  try {
    if (create && !preStat) {
      try {
        fd = fs.openSync(filePath, baseFlags | fs.constants.O_CREAT | fs.constants.O_EXCL, mode);
        created = true;
      } catch (err) {
        if (err.code !== 'EEXIST') throw err;
        preStat = fs.lstatSync(filePath, { bigint: true, throwIfNoEntry: false });
        if (!preStat || !preStat.isFile() || preStat.isSymbolicLink() || preStat.nlink !== 1n) {
          throw codedError('Unsafe append log target', 'UNSAFE_PATH');
        }
        fd = fs.openSync(filePath, baseFlags);
      }
    } else {
      fd = fs.openSync(filePath, baseFlags);
    }
    const fst = fs.fstatSync(fd, { bigint: true });
    if (!fst.isFile() || fst.nlink !== 1n) {
      throw codedError('Unsafe append log target', 'UNSAFE_PATH');
    }
    if (preStat) {
      if (!sameFileIdentity(fst, preStat)) {
        throw codedError('Append log target changed during open', 'UNSAFE_PATH');
      }
      const postStat = fs.lstatSync(filePath, { bigint: true, throwIfNoEntry: false });
      if (
        !postStat ||
        !postStat.isFile() ||
        postStat.isSymbolicLink() ||
        postStat.nlink !== 1n ||
        !sameFileIdentity(fst, postStat)
      ) {
        throw codedError('Append log target changed during open', 'UNSAFE_PATH');
      }
    } else if (process.platform === 'win32') {
      const postStat = fs.lstatSync(filePath, { bigint: true, throwIfNoEntry: false });
      if (
        !postStat ||
        !postStat.isFile() ||
        postStat.isSymbolicLink() ||
        postStat.nlink !== 1n ||
        !sameFileIdentity(fst, postStat)
      ) {
        throw codedError('Unsafe append log target', 'UNSAFE_PATH');
      }
    }
    return { fd, created };
  } catch (err) {
    if (fd !== undefined) fs.closeSync(fd);
    throw err;
  }
}

function writeAllAt(fd, buf, offset) {
  let written = 0;
  while (written < buf.length) {
    const n = fs.writeSync(fd, buf, written, buf.length - written, offset + written);
    if (n <= 0) throw new Error('Short write on append log');
    written += n;
  }
}

function appendLineDurable(filePath, line, options = {}) {
  const maxLineBytes = options.maxLineBytes ?? MAX_APPEND_LINE_BYTES;
  const mode = options.mode ?? 0o600;
  const payload = validateAppendLine(line, maxLineBytes);
  const frame = Buffer.concat([payload, Buffer.from('\n')]);
  const { fd, created } = openCheckedAppendTarget(filePath, { writable: true, create: true, mode });
  let cleanEnd = 0;
  let truncatedBytes = 0;
  try {
    const size = fs.fstatSync(fd).size;
    cleanEnd = lastLineEnd(fd, APPEND_CHUNK_BYTES, size);
    truncatedBytes = size - cleanEnd;
    if (truncatedBytes > 0) {
      fs.ftruncateSync(fd, cleanEnd);
      fs.fsyncSync(fd);
    }
    try {
      writeAllAt(fd, frame, cleanEnd);
      fs.fsyncSync(fd);
    } catch (err) {
      try {
        fs.ftruncateSync(fd, cleanEnd);
        fs.fsyncSync(fd);
      } catch {
        // Best-effort rollback of torn write
      }
      throw err;
    }
  } finally {
    fs.closeSync(fd);
  }
  if (created && options.fsyncParent !== false) {
    fsyncDir(path.dirname(filePath));
  }
  return {
    status: 'appended',
    bytesWritten: frame.length,
    cleanEnd,
    truncatedBytes,
    hadPartialTail: truncatedBytes > 0,
    newSize: cleanEnd + frame.length,
    created,
  };
}

function recoverTrailingLine(filePath, { apply = false } = {}) {
  const { fd } = openCheckedAppendTarget(filePath, { writable: Boolean(apply), create: false });
  try {
    const size = fs.fstatSync(fd).size;
    const cleanEnd = lastLineEnd(fd, APPEND_CHUNK_BYTES, size);
    const truncatedBytes = size - cleanEnd;
    if (apply && truncatedBytes > 0) {
      fs.ftruncateSync(fd, cleanEnd);
      fs.fsyncSync(fd);
    }
    return {
      status: truncatedBytes > 0 ? (apply ? 'recovered' : 'partial_tail_detected') : 'clean',
      applied: Boolean(apply),
      originalSize: size,
      cleanEnd,
      truncatedBytes,
      hadPartialTail: truncatedBytes > 0,
    };
  } finally {
    fs.closeSync(fd);
  }
}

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
    const clientFile = allowConfig && i === parts.length - 1 && clientSecretFiles.has(part);
    return (
      part &&
      (!part.startsWith('.') || config || clientFile) &&
      !skippedDirs.has(part.toLowerCase()) &&
      !/[ .]$/.test(part)
    );
  });
}

function targetPath(root, rel) {
  if (!safeParts(rel, true)) throw codedError('Unsafe project path', 'UNSAFE_PATH', 'unreadable');
  let p = root;
  for (const part of rel.split('/')) {
    p = path.join(p, part);
    const st = stat(p);
    if (!st || st.isSymbolicLink())
      throw codedError('Missing or linked project path: ' + rel, 'UNSAFE_PATH', 'symlink');
  }
  if (fs.realpathSync.native(p) !== path.join(root, ...rel.split('/'))) {
    // Case folding on Windows and junction resolution both require comparing the real locations.
    if (path.relative(path.join(root, ...rel.split('/')), fs.realpathSync.native(p)) !== '')
      throw codedError('Linked project path: ' + rel, 'UNSAFE_PATH', 'symlink');
  }
  return p;
}

// Scan scope. safeParts(rel, true) rejects every dot-named path part except a leading .github/workflows,
// .github/codeql or .semgrep directory, the root .eslintrc / .semgrep JSON or YAML file and a final libpq
// client file name. Under a leading dot directory only YAML and JSON files are read, so a .pgpass,
// pg_service.conf or .pg_service.conf is read at the package root or in a subdirectory without a
// dot-named part (docs/scope.md and docs/controls.md state this scope). Container files: Dockerfile,
// Dockerfile.<name>, <name>.Dockerfile (Docker's documented naming for extra Dockerfiles) and
// (docker-)compose*.yml. Edge and crypto configuration files admitted for PQC TLS / FIPS inspection:
// nginx*.conf, haproxy*.cfg, envoy*.ya?ml, openssl*.cnf and fipsmodule.cnf. OpenSSH configuration
// files admitted for PQ SSH inspection (control 53): sshd_config and ssh_config. VPN/IPsec
// configuration files admitted for PQ KEM inspection (control 60): ipsec.conf, strongswan.conf
// and swanctl.conf. DNS resolver configuration files admitted for PQ DNSSEC inspection
// (control 68): named.conf (and named.conf.*) and unbound.conf.
function eligible(rel) {
  const name = path.posix.basename(rel);
  if (!safeParts(rel, true) || /\.min\.[cm]?js$|\.d\.[cm]?ts$/i.test(name)) return false;
  if (rel.startsWith('.'))
    return /\.(?:ya?ml|json)$/i.test(name) || (rel === name && clientSecretFiles.has(name));
  return (
    sourceExt.test(name) ||
    name === 'package.json' ||
    lockfiles.has(name) ||
    clientSecretFiles.has(name) ||
    deployFile.test(name)
  );
}

// What the scan leaves out by name. Nothing at these paths is opened, so the report has to name them:
// a count of files read says nothing about a folder that nobody looked into. Files that Git ignores are
// never listed here because `git ls-files --exclude-standard` does not return them.
const NOT_READ_REASONS = Object.freeze({
  dot_folder: 'folder name starts with a dot',
  dot_file: 'file name starts with a dot',
  build_folder: 'build, vendor or generated folder',
  nested_package: 'folder with its own package.json; check it separately',
  linked: 'symbolic link',
  minified: 'minified JavaScript',
  type_declaration: 'TypeScript declaration file',
  unsafe_name: 'path contains characters that are not accepted',
});

function wouldRead(name) {
  return sourceExt.test(name) || name === 'package.json' || lockfiles.has(name) || deployFile.test(name);
}

// The part of the path that keeps a listed file out of the scan, or null when no rule of ours does.
function leftOut(rel) {
  const parts = rel.split('/');
  const name = parts[parts.length - 1];
  if (/^\.env(?:\.|$)/.test(name) && !parts.slice(0, -1).some((part) => skippedDirs.has(part.toLowerCase())))
    return { path: rel, reason: 'dot_file' };
  if (!wouldRead(name)) return null;
  if (/[\\:\x00-\x1f]/.test(rel) || parts.some((part) => /[ .]$/.test(part)))
    return { path: rel, reason: 'unsafe_name' };
  for (let i = 0; i < parts.length - 1; i++) {
    const at = parts.slice(0, i + 1).join('/');
    if (skippedDirs.has(parts[i].toLowerCase())) return { path: at, reason: 'build_folder' };
    if (parts[i].startsWith('.')) return { path: at, reason: 'dot_folder' };
  }
  if (name.startsWith('.')) return { path: rel, reason: 'dot_file' };
  if (/\.min\.[cm]?js$/i.test(name)) return { path: rel, reason: 'minified' };
  if (/\.d\.[cm]?ts$/i.test(name)) return { path: rel, reason: 'type_declaration' };
  return null;
}

function git(root, args) {
  return spawnSync('git', ['--no-optional-locks', '-c', 'core.fsmonitor=false', '-C', root, ...args], {
    encoding: 'utf8',
    windowsHide: true,
    maxBuffer: 32 * 1024 * 1024,
  });
}

function candidates(root, note = () => {}) {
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
    if (listed.status !== 0 || listed.error)
      throw codedError('Cannot enumerate project files with Git', 'GIT_REQUIRED');
    const names = new Set();
    for (const rel of listed.stdout.split('\0')) {
      if (!rel) continue;
      if (eligible(rel)) names.add(rel);
      else note(leftOut(rel));
    }
    return [...names].sort();
  }
  if (stat(path.join(root, '.git')))
    throw codedError('Git required to respect this repository’s ignore rules', 'GIT_REQUIRED');
  const paths = [];
  const directories = [''];
  while (directories.length) {
    const rel = directories.pop();
    for (const entry of fs.readdirSync(path.join(root, rel), { withFileTypes: true })) {
      const name = rel ? rel + '/' + entry.name : entry.name;
      if (entry.name === 'node_modules' || entry.name === stateName) continue;
      if (entry.isSymbolicLink()) {
        note({ path: name, reason: 'linked' });
        continue;
      }
      if (entry.isDirectory()) {
        if (!safeParts(name, true)) note(leftOut(name + '/package.json'));
        else if (stat(path.join(root, name, 'package.json'))) note({ path: name, reason: 'nested_package' });
        else directories.push(name);
      } else if (entry.isFile()) {
        if (eligible(name)) paths.push(name);
        else note(leftOut(name));
      }
    }
  }
  return paths.sort();
}

function readText(root, rel) {
  const p = targetPath(root, rel);
  const st = stat(p);
  if (!st || !st.isFile())
    throw codedError('not a regular file', 'UNREADABLE_FILE', 'not_regular_file');
  if (st.size > sizeLimit)
    throw codedError('exceeds size limit', 'OVERSIZED_FILE', 'oversized');
  let data;
  try {
    data = fs.readFileSync(p);
  } catch {
    throw codedError('unreadable file', 'UNREADABLE_FILE', 'unreadable');
  }
  if (data.length > sizeLimit)
    throw codedError('exceeds size limit', 'OVERSIZED_FILE', 'oversized');
  if (data.includes(0)) throw codedError('binary file', 'BINARY_FILE', 'binary');
  try {
    return textDecoder.decode(data);
  } catch {
    throw codedError('invalid UTF-8 file', 'INVALID_UTF8', 'invalid_utf8');
  }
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
  let root;
  try {
    root = fs.realpathSync.native(input);
  } catch {
    throw codedError('Project directory does not exist or is inaccessible', 'INVALID_PROJECT');
  }
  let manifest;
  try {
    manifest = JSON.parse(readText(root, 'package.json').replace(/^\uFEFF/, ''));
  } catch {
    throw codedError(
      'A Node.js project with a readable UTF-8 package.json is required',
      'INVALID_MANIFEST',
    );
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest))
    throw codedError('Invalid package.json', 'INVALID_MANIFEST');
  const deps = Object.assign(
    Object.create(null),
    manifest.dependencies,
    manifest.peerDependencies,
    manifest.optionalDependencies,
  );
  const drivers = [
    'pg',
    'postgres',
    'pg-promise',
    'slonik',
    '@neondatabase/serverless',
    '@prisma/adapter-pg',
    'pg-native',
    '@mikro-orm/postgresql',
    '@sequelize/postgres',
  ];
  const files = [],
    skipped = [];
  let bytes = 0;
  const notRead = new Map();
  const names = candidates(root, (item) => {
    if (item && !notRead.has(item.path)) notRead.set(item.path, item.reason);
  });
  if (names.length > 15000)
    throw codedError(
      'Project exceeds 15,000 eligible files; select a smaller package root',
      'FILE_LIMIT_EXCEEDED',
    );
  const excludedPackages = new Map();
  function belongsToRoot(folder) {
    if (folder === '.') return true;
    if (!excludedPackages.has(folder)) {
      const parent = path.posix.dirname(folder);
      let allowed = belongsToRoot(parent);
      if (allowed) {
        try {
          allowed = !stat(path.join(targetPath(root, folder), 'package.json'));
          if (!allowed) notRead.set(folder, 'nested_package');
        } catch {
          allowed = false;
          notRead.set(folder, 'linked');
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
    } catch (err) {
      const reasonCode =
        err && typeof err.reasonCode === 'string' && Object.hasOwn(SKIP_REASONS, err.reasonCode)
          ? err.reasonCode
          : 'unreadable';
      skipped.push({ file: rel, reasonCode, reason: SKIP_REASONS[reasonCode] });
      continue;
    }
    bytes += Buffer.byteLength(text);
    if (bytes > budget)
      throw codedError(
        'Project exceeds the 64 MiB scan budget; select a smaller package root',
        'BUDGET_EXCEEDED',
      );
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
  const ambiguousLock =
    skipped.some((f) => lockfiles.has(f.file)) ||
    files.some(
      (f) =>
        ['pnpm-lock.yaml', 'yarn.lock'].includes(f.path) &&
        /(?:patch:|patchedDependencies:|npm:[^\s"']+@)/.test(f.text),
    );
  const canTransformPg = known.includes('pg') && !ambiguousLock && !hasParentPackage(root);
  return {
    root,
    files,
    skipped,
    notRead: [...notRead].map(([file, reason]) => ({ path: file, reason })).sort((a, b) => (a.path < b.path ? -1 : 1)),
    // null: nothing in the package says that its database is PostgreSQL.
    stack: pgDependency || (prisma ? 'prisma:postgresql' : null),
    otherDatabase: OTHER_DATABASES.find((name) => typeof deps[name] === 'string') ?? null,
    canTransformPg,
  };
}

const OTHER_DATABASES = [
  'mysql', 'mysql2', 'mariadb', 'mssql', 'tedious', 'oracledb', 'sqlite3', 'better-sqlite3', '@libsql/client', 'mongodb', 'mongoose',
];

function missingDriver(otherDatabase) {
  const named = otherDatabase ? ` (package.json names ${otherDatabase})` : '';
  return codedError(
    'No supported PostgreSQL dependency or PostgreSQL Prisma datasource in this Node.js package' + named,
    'MISSING_PG_EVIDENCE',
  );
}

function stateDir(root, create) {
  const dir = path.join(root, stateName);
  const st = stat(dir);
  if (!st && !create) return null;
  if (!st) {
    try {
      fs.mkdirSync(dir, { mode: 0o700 });
      fsyncDir(root);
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
    throw codedError('Unsafe local state directory', 'UNSAFE_STATE_DIR');
  const marker = path.join(dir, '.gitignore');
  const cleanMarker = '# node-pg-defense local change history\n*\n';
  if (!stat(marker)) {
    if (fs.readdirSync(dir).length)
      throw codedError('Existing local state directory has unknown contents', 'UNSAFE_STATE_DIR');
    try {
      writeDurableFile(marker, cleanMarker, 0o600);
      fsyncDir(dir);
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
    throw codedError('Unrecognized local state directory', 'UNSAFE_STATE_DIR');
  return dir;
}

function withLock(dir, fn) {
  const p = path.join(dir, 'writer.lock');
  let fd;
  try {
    fd = fs.openSync(p, 'wx', 0o600);
  } catch (e) {
    if (e.code === 'EEXIST')
      throw codedError('Writer lock present. See README recovery instructions.', 'LOCK_PRESENT');
    throw e;
  }
  try {
    fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, host: os.hostname() }));
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fsyncDir(dir);
    return fn();
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
    fs.unlinkSync(p);
    fsyncDir(dir);
  }
}

// A new text is written to a temporary file next to its source and then renamed over it. The name
// goes into the journal before the file exists, so that after a forced stop a later run can tell
// its own leftover from any other file.
const tempPattern = /^\.pg-defense-[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}\.tmp$/;
const tempName = () => '.pg-defense-' + crypto.randomUUID() + '.tmp';

function replaceFile(p, content, mode, expected, temp = tempName()) {
  const parent = path.dirname(p);
  const tmp = path.join(parent, temp);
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
      throw codedError('File changed during update', 'CONFLICT_CHANGED');
    fs.renameSync(tmp, p);
    fsyncDir(parent);
  } finally {
    if (stat(tmp)) fs.unlinkSync(tmp);
  }
}

function journal(dir) {
  const p = path.join(dir, 'journal.json');
  const st = stat(p);
  if (!st?.isFile() || st.isSymbolicLink() || st.size > 8 * 1024 * 1024)
    throw codedError('Invalid recovery journal', 'INVALID_JOURNAL');
  let data;
  try {
    data = JSON.parse(fs.readFileSync(p, 'utf8'));
  } catch {
    throw codedError('Invalid recovery journal', 'INVALID_JOURNAL');
  }
  if (
    data?.version !== 1 ||
    !['prepared', 'applied', 'restored'].includes(data.phase) ||
    !Array.isArray(data.files) ||
    !data.files.length ||
    data.files.some(
      (f) =>
        !safeParts(f?.path) ||
        !writableExt.test(f.path) ||
        !/^([a-f\d]{64})$/.test(f.before) ||
        !/^([a-f\d]{64})$/.test(f.after) ||
        // Journals written before v0.32.0 have no temporary name.
        (f.temp !== undefined && !(typeof f.temp === 'string' && tempPattern.test(f.temp))),
    ) ||
    new Set(data.files.map((f) => f.path)).size !== data.files.length
  )
    throw codedError('Invalid change set in journal', 'INVALID_JOURNAL');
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
  if (!safeParts(rel) || !writableExt.test(rel))
    throw codedError('Unsafe edit target', 'UNSAFE_PATH');
  const p = targetPath(root, rel);
  const st = stat(p);
  if (!st.isFile() || st.nlink !== 1 || st.size > sizeLimit)
    throw codedError('Unsafe or changed edit target: ' + rel, 'UNSAFE_PATH');
  return { p, mode: st.mode, hash: digest(fs.readFileSync(p)) };
}

// Why a file has to be left alone although its text could be edited, or null. Replacing a hard-linked
// file would leave the old text under its other name, and a read-only file was protected by someone.
// A caller that wants the other files edited reports this reason and leaves the file out of the
// change set; atomicApply itself refuses the whole set.
function editBlocker(root, rel) {
  const p = targetPath(root, rel);
  const st = stat(p);
  if (!st.isFile()) return 'not a regular file';
  if (st.nlink !== 1) return 'hard link, the file has another name';
  // The mode is checked first because access() always succeeds for root.
  if (!(st.mode & 0o222)) return 'read-only file';
  try {
    fs.accessSync(p, fs.constants.W_OK);
  } catch {
    return 'no permission to write the file';
  }
  return null;
}

// Names every file in the way, not only the first one, so that they can be dealt with in one go.
function conflictError(message, conflicts, code) {
  const err = codedError(message + conflicts.map((c) => c.path + ' (' + c.why + ')').join(', '), code);
  err.files = conflicts.map((c) => c.path);
  return err;
}

// Removes the temporary files that a forced stop of this unfinished change set left next to its
// sources, and returns their paths. Anything else stays: another name, folder or change set, a
// link, a file with a second name. An older journal has no names; there only a file with the exact
// text this change set was writing is taken for its own.
function removeLeftovers(root, data) {
  const removed = [];
  for (const f of data.files) {
    const folder = path.posix.dirname(f.path);
    let dir;
    let names;
    try {
      dir = folder === '.' ? root : targetPath(root, folder);
      names = f.temp ? [f.temp] : fs.readdirSync(dir).filter((name) => tempPattern.test(name));
    } catch {
      continue; // The folder is gone or linked elsewhere now.
    }
    for (const name of names) {
      const p = path.join(dir, name);
      const st = stat(p);
      if (!st?.isFile() || st.nlink !== 1) continue;
      try {
        if (!f.temp && (st.size > sizeLimit || ![f.before, f.after].includes(digest(fs.readFileSync(p)))))
          continue;
        fs.unlinkSync(p);
        removed.push(folder === '.' ? name : folder + '/' + name);
      } catch {
        // A leftover that another program holds open must not keep the sources from being restored.
      }
    }
  }
  return removed;
}

function preflightEventLog(dir) {
  const logPath = path.join(dir, 'events.jsonl');
  const st = stat(logPath);
  if (st && (!st.isFile() || st.isSymbolicLink() || st.nlink !== 1)) {
    throw codedError('Unsafe local event log inside state directory', 'UNSAFE_STATE_DIR');
  }
  return logPath;
}

function recordLifecycleEventBestEffort(logPath, payload) {
  try {
    appendLineDurable(logPath, JSON.stringify(payload), { mode: 0o600 });
  } catch {
    // journal.json is the authoritative transactional SSOT; do not roll back or discard a committed apply/restore.
  }
}

function atomicApply(project, changes) {
  if (!changes.length) return null;
  const root = fs.realpathSync.native(project);
  const dir = stateDir(root, true);
  return withLock(dir, () => {
    const eventLogPath = preflightEventLog(dir);
    const history = transactions(dir);
    const unfinished = history.filter((t) => t.data.phase === 'prepared');
    for (const t of unfinished) removeLeftovers(root, t.data);
    if (unfinished.length)
      throw codedError('An unfinished change set needs restore', 'UNFINISHED_CHANGESET');
    if (new Set(changes.map((f) => f.path)).size !== changes.length)
      throw codedError('Duplicate edit target', 'DUPLICATE_TARGET');
    const blocked = [];
    const changed = [];
    const files = changes.map((c) => {
      if (typeof c.after !== 'string' || Buffer.byteLength(c.after) > sizeLimit)
        throw codedError('New source exceeds the editable size limit: ' + c.path, 'OVERSIZED_EDIT');
      const why = editBlocker(root, c.path);
      if (why) {
        blocked.push({ path: c.path, why });
        return null;
      }
      const src = checkedSource(root, c.path);
      if (src.hash !== digest(c.before)) changed.push({ path: c.path, why: 'changed since analysis' });
      return { path: c.path, before: src.hash, after: digest(c.after), temp: tempName() };
    });
    if (blocked.length)
      throw conflictError('Nothing was changed. Files that must not be replaced: ', blocked, 'UNSAFE_PATH');
    if (changed.length)
      throw conflictError('Nothing was changed. Conflicting files: ', changed, 'CONFLICT_CHANGED');
    const previous = history.length ? Number(history[0].id.slice(0, 13)) : 0;
    const id = Math.max(Date.now(), previous + 1) + '-' + crypto.randomUUID();
    const staging = path.join(dir, '.preparing-' + id),
      folder = path.join(dir, id);
    const data = { version: 1, phase: 'prepared', files };
    fs.mkdirSync(staging, { mode: 0o700 });
    try {
      changes.forEach((c, i) => writeDurableFile(path.join(staging, i + '.bak'), c.before, 0o600));
      setPhase(staging, data, 'prepared');
      fs.renameSync(staging, folder);
      fsyncDir(dir);
    } catch (err) {
      if (stat(staging)) fs.rmSync(staging, { recursive: true, force: true });
      throw err;
    }
    // Backup files, prepared journal and both directory entries are flushed before mutating sources.
    try {
      for (const [i, c] of changes.entries()) {
        const src = checkedSource(root, c.path);
        replaceFile(src.p, c.after, src.mode, files[i].before, files[i].temp);
      }
      setPhase(folder, data, 'applied');
    } catch (error) {
      try {
        recover(root, folder, data);
      } catch (conflict) {
        const files = conflict.files || [];
        const err = codedError(
          'Apply stopped with an unfinished change set; use restore after resolving any conflicting edits' +
            (files.length ? ': ' + files.join(', ') : ''),
          'UNFINISHED_CHANGESET',
        );
        err.files = files;
        throw err;
      }
      throw error;
    }
    recordLifecycleEventBestEffort(eventLogPath, {
      schema: 1,
      event: 'applied',
      transaction: id,
      fileCount: files.length,
    });
    return id;
  });
}

function recover(root, folder, data) {
  // Every file is checked before the first one is written.
  const conflicts = [];
  const current = data.files.map((f, i) => {
    let src;
    try {
      src = checkedSource(root, f.path);
    } catch (e) {
      if (e.code !== 'UNSAFE_PATH') throw e;
      conflicts.push({ path: f.path, why: 'missing, renamed, linked or too large' });
      return null;
    }
    const backup = path.join(folder, i + '.bak');
    const bst = stat(backup);
    if (!bst?.isFile() || bst.isSymbolicLink() || bst.size > sizeLimit)
      throw codedError('Missing or invalid backup for ' + f.path, 'BACKUP_INTEGRITY');
    const original = fs.readFileSync(backup);
    if (digest(original) !== f.before)
      throw codedError('Backup integrity error: ' + f.path, 'BACKUP_INTEGRITY');
    const needsWrite = src.hash !== f.before;
    if (src.hash !== f.before && src.hash !== f.after)
      conflicts.push({ path: f.path, why: 'edited after apply', edited: true });
    // Windows does not replace a read-only file; elsewhere the rename works as before.
    else if (needsWrite && process.platform === 'win32' && !(src.mode & 0o222))
      conflicts.push({ path: f.path, why: 'read-only file' });
    return { src, original, needsWrite };
  });
  if (conflicts.length)
    throw conflictError(
      'Restore conflict, nothing was changed: ',
      conflicts,
      conflicts.some((c) => c.edited) ? 'CONFLICT_CHANGED' : 'UNSAFE_PATH',
    );
  const next = { ...data, files: data.files.map((f) => ({ ...f, temp: tempName() })) };
  setPhase(folder, next, 'prepared');
  current.forEach(({ src, original, needsWrite }, i) => {
    if (needsWrite) replaceFile(src.p, original, src.mode, src.hash, next.files[i].temp);
  });
  setPhase(folder, next, 'restored');
  return current.filter((f) => f.needsWrite).length;
}

function restoreLatest(project) {
  let root;
  try {
    root = fs.realpathSync.native(project);
  } catch {
    throw codedError('Project directory does not exist or is inaccessible', 'INVALID_PROJECT');
  }
  const dir = stateDir(root, false);
  if (!dir) return { count: 0, transaction: null, removedTemporaryFiles: [] };
  return withLock(dir, () => {
    const eventLogPath = preflightEventLog(dir);
    const txs = transactions(dir);
    const t =
      txs.find((t) => t.data.phase === 'prepared') || txs.find((t) => t.data.phase === 'applied');
    if (!t) return { count: 0, transaction: null, removedTemporaryFiles: [] };
    const removedTemporaryFiles = t.data.phase === 'prepared' ? removeLeftovers(root, t.data) : [];
    const count = recover(root, t.folder, t.data);
    recordLifecycleEventBestEffort(eventLogPath, {
      schema: 1,
      event: 'restored',
      transaction: t.id,
      fileCount: count,
    });
    return { count, transaction: t.id, removedTemporaryFiles };
  });
}
module.exports = {
  sameFileIdentity,
  scanProject,
  missingDriver,
  atomicApply,
  editBlocker,
  restoreLatest,
  digest,
  sizeLimit,
  SKIP_REASONS,
  NOT_READ_REASONS,
  fsyncDir,
  lastLineEnd,
  appendLineDurable,
  recoverTrailingLine,
  MAX_APPEND_LINE_BYTES,
};
