'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { FILE_LIST, PACKAGES, isFault } = require('./internal-errors.cjs');
const { someText } = require('./json-texts.cjs');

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
  /^(?:Dockerfile(?:\.[\w-]+)?|[\w-]+(?:\.[\w-]+)*\.Dockerfile|(?:docker-)?compose(?:\.[\w-]+)*\.ya?ml|postgresql\.conf|postgresql\.auto\.conf|pg_hba\.conf|pg_ident\.conf|pg_hosts\.conf|pgbouncer\.ini|pgpool\.conf|sshd_config|ssh_config|ipsec\.conf|strongswan\.conf|swanctl\.conf|named\.conf(?:\.[\w-]+)?|unbound\.conf|nginx(?:[.-][\w-]+(?:\.[\w-]+)*)?\.conf|haproxy(?:[.-][\w-]+(?:\.[\w-]+)*)?\.cfg|envoy(?:[.-][\w-]+(?:\.[\w-]+)*)?\.ya?ml|openssl(?:[.-][\w-]+(?:\.[\w-]+)*)?\.cnf|fipsmodule\.cnf)$/i;
// Committed libpq client files that can hold passwords; read-only and reported without values.
// Exact names only: every other dotfile keeps the existing rules.
const clientSecretFiles = new Set(['.pgpass', 'pg_service.conf', '.pg_service.conf']);
const sizeLimit = 4 * 1024 * 1024;
const budget = 64 * 1024 * 1024;
const digest = (input) => crypto.createHash('sha256').update(input).digest('hex');
const stat = (p) => fs.lstatSync(p, { throwIfNoEntry: false });
const textDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

const SKIP_REASONS = Object.freeze({
  symlink: 'linked path',
  missing: 'listed by Git but not on disk',
  not_regular_file: 'not a regular file',
  oversized: 'exceeds 4 MiB file size limit',
  binary: 'binary file containing NUL byte',
  invalid_utf8: 'invalid UTF-8 encoding',
  unreadable: 'unreadable file',
  unreadable_folder: 'folder that could not be opened; its files may be missing from this report',
  internal_error: 'not read because of an internal error of this tool',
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
  err.isStated = true; // what the user is told, and no fault of this tool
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

// Two spellings of one name: Windows and macOS usually ignore case, and macOS also ignores how an
// accented letter is composed.
const foldName = (name) => name.normalize('NFC').toLowerCase();

function targetPath(root, rel) {
  if (!safeParts(rel, true)) throw codedError('Unsafe project path', 'UNSAFE_PATH', 'unreadable');
  let p = root;
  for (const part of rel.split('/')) {
    p = path.join(p, part);
    const st = stat(p);
    if (!st) throw codedError('Missing project path: ' + rel, 'FILE_MISSING', 'missing');
    if (st.isSymbolicLink()) throw codedError('Linked project path: ' + rel, 'UNSAFE_PATH', 'symlink');
  }
  // No part was a link a moment ago, so the real path may differ in spelling only.
  if (foldName(fs.realpathSync.native(p)) !== foldName(p))
    throw codedError('Linked project path: ' + rel, 'UNSAFE_PATH', 'symlink');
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
// The path aliases in it say which file an import means.
const pathAliasFile = /^[jt]sconfig(?:\.[\w-]+)?\.json$/i;

function eligible(rel) {
  const name = path.posix.basename(rel);
  if (!safeParts(rel, true) || /\.min\.[cm]?js$|\.d\.[cm]?ts$/i.test(name)) return false;
  if (rel.startsWith('.'))
    return /\.(?:ya?ml|json)$/i.test(name) || (rel === name && clientSecretFiles.has(name));
  return (
    sourceExt.test(name) ||
    name === 'package.json' ||
    pathAliasFile.test(name) ||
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
  submodule: 'Git submodule; check it separately',
  nested_repository: 'folder with its own Git repository; check it separately',
  linked: 'symbolic link',
  minified: 'minified JavaScript',
  type_declaration: 'TypeScript declaration file',
  unsafe_name: 'path contains characters that are not accepted',
});

function wouldRead(name) {
  return sourceExt.test(name) || name === 'package.json' || pathAliasFile.test(name) || lockfiles.has(name) || deployFile.test(name);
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

// A folder that is not looked into. When a dot or build folder above it is left out anyway, that is named.
function leftOutFolder(folder, reason) {
  const above = leftOut(folder + '/package.json');
  return above && above.reason !== 'unsafe_name' ? above : { path: folder, reason };
}

// Git reads the configuration that lies in the project, and the project can come from somebody else. It
// may shape the list of files, but it must not make Git start a program or fetch anything. One way stays
// open, because Git has no option against it: it opens the files that .git names, and on Windows such a path
// can lie on another computer.
const GIT_OPTIONS = [
  '--no-optional-locks',
  // Would be a program that says which files have changed. Git 2.35.1 and older take any text for its name,
  // also "false". The empty value switches it off in every version.
  '-c', 'core.fsmonitor=',
  // A repository without a work tree can lie in a project as ordinary files. Git then refuses its
  // configuration; insideBareRepository() decides the same for a Git that does not know this setting.
  '-c', 'safe.bareRepository=explicit',
];
const GIT_ENV = {
  // Git translates its messages, and some of them have to be recognised below.
  LC_ALL: 'C',
  // In a partial clone Git fetches a missing object, with the programs that the configuration names for it.
  GIT_NO_LAZY_FETCH: '1',
  // A Git that does not know the line above starts the fetch. This allows it no way to connect, whatever the
  // configuration says: "none" is no protocol.
  GIT_ALLOW_PROTOCOL: 'none',
  // Nothing may wait for a password.
  GIT_TERMINAL_PROMPT: '0',
};

function git(root, args, input) {
  const env = { ...process.env, ...GIT_ENV };
  if (!env.GIT_WORK_TREE) {
    // Git sets GIT_DIR for a hook in a linked worktree. Passed on alone, it makes the folder given with -C
    // the top of the repository, and every name comes out at the wrong place. GIT_INDEX_FILE stays: a hook
    // is asked about the files of the commit that is being made.
    delete env.GIT_DIR;
    delete env.GIT_PREFIX;
  }
  return spawnSync('git', [...GIT_OPTIONS, '-C', root, ...args], {
    // Windows looks for a program in the current folder first, and that is often the project. A git.exe that
    // lies there must not be started in the place of Git.
    cwd: __dirname,
    encoding: 'utf8',
    windowsHide: true,
    maxBuffer: 128 * 1024 * 1024,
    env,
    input,
  });
}

// What is at this place. Undefined also in a folder that this user may not search, and below a file.
function look(p, how = stat) {
  try {
    return how(p, { throwIfNoEntry: false });
  } catch {
    return undefined;
  }
}

// True when Git would take this folder, or one above it, for a repository without a work tree. The folders
// are looked at in the order in which Git does it, and a .git file or folder comes first in each of them.
function insideBareRepository(root) {
  // With both set, Git is told where the repository is and does not look for one.
  if (process.env.GIT_DIR && process.env.GIT_WORK_TREE) return false;
  const isRepository = (dir) => {
    const [head, common, objects, refs] = ['HEAD', 'commondir', 'objects', 'refs'].map((name) => look(path.join(dir, name)));
    return !!head && !head.isDirectory() && !!(common || (objects && refs));
  };
  for (let dir = root; ; dir = path.dirname(dir)) {
    const own = path.join(dir, '.git');
    if (look(own, fs.statSync)?.isFile() || isRepository(own)) return false;
    if (isRepository(dir)) return true;
    if (path.dirname(dir) === dir) return false;
  }
}

// True when Git says that it had to go on without something from its object store. It still ends with 0.
const gitMissesObject = ({ stderr }) => /^(?:error|fatal): /m.test(stderr);

// Git goes on without a folder that it cannot open and only says so on stderr, with the path from the
// top of the repository. A line that cannot be taken apart stands for the project folder itself.
function foldersNotOpened(stderr, prefix) {
  const parts = stderr.split(/^warning: could not open directory '/m).slice(1);
  return parts.map((part) => {
    const end = part.search(/': [^'\n]*(?:\n|$)/);
    const folder = part.slice(0, Math.max(end, 0)).replace(/\/$/, '') + '/';
    return (folder.startsWith(prefix) ? folder.slice(prefix.length) : folder).slice(0, -1) || '.';
  });
}

// The text of a link, or null for anything else. Git for Windows writes a tracked link (mode 120000) as a
// file that holds this text, unless links are switched on.
function linkText(p, mode) {
  try {
    const st = stat(p);
    if (st?.isSymbolicLink()) return fs.readlinkSync(p);
    return mode === '120000' && st?.isFile() && st.size <= 4096 ? fs.readFileSync(p, 'utf8') : null;
  } catch {
    return null; // In a folder that this user may not search.
  }
}

// Told from the text of the link alone. It is not followed: the target can be outside the project, and on
// Windows even a look at \\computer\share signs the user in there. A link that cannot be judged is named.
function linksToFolder(root, rel, mode) {
  const p = path.join(root, rel);
  const text = linkText(p, mode);
  if (text === null) return false;
  const inside = path.relative(root, path.resolve(path.dirname(p), text)).split(path.sep).join('/');
  try {
    return !inside || stat(targetPath(root, inside)).isDirectory();
  } catch (e) {
    return e.reasonCode !== 'missing';
  }
}

// What Git can be asked about this folder. Without a repository: null.
function repositoryOf(root, needed = 'Git required to respect this repository’s ignore rules') {
  if (insideBareRepository(root)) return { bare: true };
  const probe = git(root, ['rev-parse', '--is-inside-work-tree', '--show-prefix']);
  const inGit = probe.status === 0 && /^true\r?\n(.*)/s.exec(probe.stdout);
  if (inGit) return { prefix: inGit[1].replace(/\r?\n$/, '') };
  if (stat(path.join(root, '.git'))) throw codedError(needed, 'GIT_REQUIRED');
  return null;
}

// The entries for every file that is tracked or not ignored, or null when that list would have a gap: Git
// goes on without an object that is missing, and from here it is not allowed to fetch one.
function entriesFromGit(root) {
  // "? name" is an untracked entry, "H 100644 <object> 0<tab>name" a tracked one with its mode.
  const listed = git(root, [
    'ls-files',
    '-z',
    '-t',
    '--stage',
    '--cached',
    '--others',
    '--exclude-standard',
    '--',
    '.',
  ]);
  // An older Git tries to fetch all the same and is refused. Now and then that ends Git itself, while it still writes to
  // the fetch that has gone.
  if (listed.signal === 'SIGPIPE' && gitMissesObject(listed)) return null;
  if (listed.status !== 0 || listed.error)
    throw codedError('Cannot enumerate project files with Git', 'GIT_REQUIRED');
  if (gitMissesObject(listed)) return null;
  const entries = listed.stdout.split('\0').filter(Boolean);
  // "S" is a file that a sparse checkout left out. When its folder is there all the same, Git takes the
  // ignore rules from its object store, and it does not say when they are missing there.
  const rules = [];
  for (const entry of entries) {
    const stored = /^S \d{6} ([\da-f]+) \d\t/.exec(entry);
    const parts = stored ? entry.slice(stored[0].length).split('/') : [];
    if (parts.pop() !== '.gitignore') continue;
    // Part by part, because Git does not go through a link either.
    let folder = root;
    if (!parts.every((part) => look((folder = path.join(folder, part)))?.isDirectory())) continue;
    if (!look(path.join(folder, '.gitignore'))?.isFile()) rules.push(stored[1]);
  }
  if (rules.length) {
    const found = git(root, ['cat-file', '--batch-check'], rules.join('\n') + '\n');
    if (found.status !== 0 || / missing$/m.test(found.stdout)) return null;
  }
  return { entries, stderr: listed.stderr };
}

// The names that may be read, the folders that could not be listed, and why Git's ignore rules were not used
// although there is a repository. What is left out on purpose goes to note(). each(name, run): runs what is done with one
// name, and an error costs that name only.
function candidates(root, note, each, attempt) {
  const fromGit = () => {
    const repository = repositoryOf(root);
    return { repository, listed: repository && !repository.bare && entriesFromGit(root) };
  };
  const { repository, listed, hasFailed } = attempt(null, FILE_LIST, fromGit, { hasFailed: true });
  if (listed) {
    const names = new Set();
    for (const entry of listed.entries) {
      const tracked = /^[^?] (\d{6}) [\da-f]+ \d\t/.exec(entry);
      const mode = tracked ? tracked[1] : '';
      const rel = entry.slice(tracked ? tracked[0].length : 2);
      each(rel, () => {
        if (mode === '160000') note(leftOutFolder(rel, 'submodule'));
        else if (rel.endsWith('/')) {
          // Git does not look into an untracked folder that is a repository of its own.
          const folder = rel.slice(0, -1);
          const linked = linkText(path.join(root, folder), mode) !== null;
          note(leftOutFolder(folder, linked ? 'linked' : 'nested_repository'));
        } else if (eligible(rel)) names.add(rel);
        else if ((!tracked || mode === '120000') && linksToFolder(root, rel, mode))
          note(leftOutFolder(rel, 'linked'));
        else note(leftOut(rel));
      });
    }
    return { names: [...names].sort(), notOpened: attempt(null, FILE_LIST, () => foldersNotOpened(listed.stderr, repository.prefix), []) };
  }
  const rulesNotUsed = hasFailed ? 'internal_error' : repository && (repository.bare ? 'bare_repository' : 'missing_object');
  const names = [];
  const notOpened = [];
  const directories = [''];
  while (directories.length) {
    const rel = directories.pop();
    let entries;
    try {
      if (rel && stat(path.join(root, rel, 'package.json'))) {
        note({ path: rel, reason: 'nested_package' });
        continue;
      }
      entries = fs.readdirSync(path.join(root, rel), { withFileTypes: true });
    } catch {
      notOpened.push(rel || '.');
      continue;
    }
    for (const entry of entries) {
      const name = rel ? rel + '/' + entry.name : entry.name;
      if (entry.name === 'node_modules' || entry.name === stateName || name === '.git') continue;
      each(name, () => {
        if (entry.isSymbolicLink()) note({ path: name, reason: 'linked' });
        else if (entry.isDirectory()) {
          if (safeParts(name, true)) directories.push(name);
          else note(leftOutFolder(name, 'unsafe_name'));
        } else if (entry.isFile()) {
          if (eligible(name)) names.push(name);
          else note(leftOut(name));
        }
      });
    }
  }
  return { names: names.sort(), notOpened, rulesNotUsed };
}

// Git can list one file under two names that differ in case only, for example after a rename that was
// not told to Git. Such a file is read once, under the name it has on disk.
function oneNamePerFile(root, names) {
  const extra = new Set();
  for (const group of Map.groupBy(names, foldName).values()) {
    if (group.length < 2) continue;
    const kept = new Map();
    for (const rel of group) {
      let real;
      try {
        real = fs.realpathSync.native(targetPath(root, rel));
      } catch {
        continue; // Missing or linked: readText() says so.
      }
      const onDisk = path.join(root, rel) === real;
      if (kept.has(real)) extra.add(onDisk ? kept.get(real) : rel);
      if (onDisk || !kept.has(real)) kept.set(real, rel);
    }
  }
  return names.filter((rel) => !extra.has(rel));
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
  return someText(
    value,
    (key, isName) =>
      isName && (key === name || key.startsWith(name + '@') || key.endsWith('/' + name) || key.endsWith('>' + name)),
  );
}

function lockedAsOther(text, name) {
  let lock;
  try {
    lock = JSON.parse(text);
  } catch {
    return true;
  }
  const entry = lock?.packages?.['node_modules/' + name] || lock?.dependencies?.[name];
  return Boolean(
    entry &&
      (entry.link ||
        (entry.name && entry.name !== name) ||
        (typeof entry.resolved === 'string' && !/^https?:\/\//i.test(entry.resolved)) ||
        (typeof entry.version === 'string' && !registrySpec(name, entry.version))),
  );
}

// Whether one of these holds: true, false, or null when an error hid one and no other holds.
function anyOf(values) {
  let hidden = false;
  for (const value of values) {
    if (value) return true;
    hidden ||= value === null;
  }
  return hidden ? null : false;
}

// A Prisma schema whose data source is PostgreSQL. What stands in a comment does not count.
function namesPostgresql(text) {
  return /\bdatasource\s+\w+\s*\{[^}]{0,1000}?\bprovider\s*=\s*"postgresql"/.test(
    text.replace(/\/\*[\s\S]*?\*\/|\/\/[^\r\n]*|(\/\*[\s\S]*$)/g, (_, open = '') => open.replace(/\/\/[^\r\n]*/g, '')),
  );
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

// A report about nothing would look like a clean one.
function nothingToRead(root, notOpened, rulesNotUsed, hasFailed) {
  let why = 'None of the files in it could be read.';
  if (hasFailed) why = 'This tool met an internal error at each of them.';
  else if (notOpened) why = 'The folder could not be opened.';
  else if (!rulesNotUsed && git(root, ['check-ignore', '-q', 'package.json']).status === 0)
    why = 'Git ignores the files in it, and ignored files are left out.';
  return codedError('No file of this folder was read. ' + why, 'NOTHING_TO_READ');
}

// What package.json, the lock files and a Prisma schema say about the database of the package.
function recognisePackages(root, manifest, files, skipped, attempt) {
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
    // The npm binding identifies a PostgreSQL project for checks. Automatic
    // transformations still require an independently resolved pg dependency.
    'libpq',
  ];
  const prisma = files.find((f) => f.path.endsWith('.prisma') && attempt(f.path, PACKAGES, () => namesPostgresql(f.text), false));
  const overrides = [
    manifest.overrides,
    manifest.resolutions,
    manifest.pnpm?.overrides,
    manifest.pnpm?.patchedDependencies,
  ];
  const npmLocks = files.filter((f) => ['package-lock.json', 'npm-shrinkwrap.json'].includes(f.path));
  // Whether another package can stand behind this name. null: an error hid it.
  const isReplaced = (name) =>
    anyOf([
      attempt('package.json', PACKAGES, () => overrides.some((x) => hasOverride(x, name)), null),
      ...npmLocks.map((f) => attempt(f.path, PACKAGES, () => lockedAsOther(f.text, name), null)),
    ]);
  const replaced = new Map(); // of the drivers that package.json takes from the registry
  for (const name of drivers) {
    const isRegular = attempt('package.json', PACKAGES, () => registrySpec(name, deps[name]), null);
    if (isRegular !== false) replaced.set(name, isRegular && isReplaced(name));
  }
  // "catalog:" leaves the version to the pnpm-workspace.yaml above this package. The name says that the package
  // uses PostgreSQL. An edit needs to know more than that.
  const pgDependency =
    drivers.find((name) => replaced.get(name) === false) ??
    drivers.find((name) => typeof deps[name] === 'string' && deps[name].startsWith('catalog:') && isReplaced(name) === false);
  // null: an error hid whether apply can edit this package. apply then stops, and check shows what it would edit.
  const locksNotRead = skipped.filter((f) => lockfiles.has(f.file) || f.file === '.');
  const cannotEdit = !replaced.has('pg') || anyOf([
    replaced.get('pg'),
    ...locksNotRead.map((f) => (f.reasonCode === 'internal_error' ? null : true)),
    ...files
      .filter((f) => ['pnpm-lock.yaml', 'yarn.lock'].includes(f.path))
      .map((f) => attempt(f.path, PACKAGES, () => /(?:patch:|patchedDependencies:|npm:[^\s"'][^\s"'@:]*@)/.test(f.text), null)),
    attempt(null, PACKAGES, () => hasParentPackage(root), null),
  ]);
  return {
    // null: nothing in the package says that its database is PostgreSQL.
    stack: pgDependency || (prisma ? 'prisma:postgresql' : null),
    otherDatabase: OTHER_DATABASES.find((name) => typeof deps[name] === 'string') ?? null,
    canTransformPg: cannotEdit === null ? null : !cannotEdit,
  };
}

// errors: takes the errors that nobody expected. They cost what was being read, and the report says so. Without it such an
// error is thrown. What is wrong with the folder or with package.json itself is thrown in any case.
function scanProject(input, errors = null) {
  const attempt = (file, step, run, otherwise) => (errors ? errors.attempt(file, step, run, otherwise) : run());
  let root;
  try {
    root = fs.realpathSync.native(input);
  } catch {
    throw codedError('Project directory does not exist or is inaccessible', 'INVALID_PROJECT');
  }
  let manifest;
  try {
    manifest = JSON.parse(readText(root, 'package.json').replace(/^\uFEFF/, ''));
  } catch (error) {
    if (!errors || !isFault(error) || error instanceof SyntaxError)
      throw codedError('A Node.js project with a readable UTF-8 package.json is required', 'INVALID_MANIFEST');
    errors.add(error, 'package.json', PACKAGES);
  }
  if (manifest === null || (manifest !== undefined && typeof manifest !== 'object') || Array.isArray(manifest))
    throw codedError('Invalid package.json', 'INVALID_MANIFEST');
  const files = [],
    skipped = [];
  let bytes = 0;
  const notRead = new Map();
  const note = (item) => {
    if (item && !notRead.has(item.path)) notRead.set(item.path, item.reason);
  };
  const skip = (file, reasonCode) => skipped.push({ file, reasonCode, reason: SKIP_REASONS[reasonCode] });
  const each = (name, run) => {
    if (attempt(name, FILE_LIST, () => (run(), true), false)) return;
    // Git names a file in a conflict more than once.
    const file = name.replace(/\/$/, '');
    if (!skipped.some((s) => s.file === file)) skip(file, 'internal_error');
  };
  const listed = candidates(root, note, each, attempt);
  if (listed.names.length > 15000)
    throw codedError(
      'Project exceeds 15,000 eligible files; select a smaller package root',
      'FILE_LIMIT_EXCEEDED',
    );
  const names = attempt(null, FILE_LIST, () => oneNamePerFile(root, listed.names), listed.names);
  const nameSet = new Set(names);
  const unreadableFolders = new Set();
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
        } catch (e) {
          // The files of a deleted folder are named one by one, unless it was a package of its own.
          const deleted = e.reasonCode === 'missing';
          allowed = deleted && !nameSet.has(folder + '/package.json');
          if (deleted && !allowed) notRead.set(folder, 'nested_package');
          else if (e.reasonCode === 'symlink') notRead.set(folder, 'linked');
          else if (!deleted) {
            if (isFault(e)) errors?.add(e, folder, FILE_LIST);
            unreadableFolders.add(folder);
          }
        }
      }
      excludedPackages.set(folder, allowed);
    }
    return excludedPackages.get(folder);
  }
  for (const folder of listed.notOpened) {
    // A folder that is left out by its name would not have been read anyway.
    const byName = folder === '.' ? null : leftOut(folder + '/package.json');
    if (byName) note(leftOutFolder(folder, byName.reason));
    else if (belongsToRoot(folder)) unreadableFolders.add(folder);
  }
  for (const rel of names) {
    let text;
    try {
      if (!belongsToRoot(path.posix.dirname(rel))) continue;
      text = readText(root, rel);
    } catch (err) {
      if (errors && isFault(err)) {
        errors.add(err, rel, FILE_LIST);
        skip(rel, 'internal_error');
      } else skip(rel, typeof err.reasonCode === 'string' && Object.hasOwn(SKIP_REASONS, err.reasonCode) ? err.reasonCode : 'unreadable');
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
  if (!files.length) throw nothingToRead(root, unreadableFolders.has('.'), listed.rulesNotUsed, skipped.some((s) => s.reasonCode === 'internal_error'));
  for (const folder of unreadableFolders) skip(folder, 'unreadable_folder');
  skipped.sort((a, b) => (a.file < b.file ? -1 : 1));
  return {
    root,
    files,
    skipped,
    notRead: [...notRead].map(([file, reason]) => ({ path: file, reason })).sort((a, b) => (a.path < b.path ? -1 : 1)),
    // Nothing is known about the packages when an error takes package.json or all of this.
    stack: null,
    otherDatabase: null,
    canTransformPg: null,
    ...(manifest && attempt(null, PACKAGES, () => recognisePackages(root, manifest, files, skipped, attempt))),
    // Why files that Git ignores are among them, or null when that is not so or there is no repository.
    rulesNotUsed: listed.rulesNotUsed ?? null,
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
  // The marker is the first thing in the folder. Another first run can write it at this very moment, so
  // the look at the folder comes before the look at the marker.
  if (!fs.readdirSync(dir).length) {
    try {
      writeDurableFile(marker, cleanMarker, 0o600);
      fsyncDir(dir);
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
    }
  }
  const found = stat(marker);
  if (!found) throw codedError('Existing local state directory has unknown contents', 'UNSAFE_STATE_DIR');
  if (found.isFile() && found.nlink === 1 && found.size < Buffer.byteLength(cleanMarker)) {
    // A stop while the marker was written leaves only its beginning, and nothing else in the folder; so
    // does a run that is still writing it. Then it is completed, which gives the same text in both cases.
    // Any other short text is not ours and is refused below.
    if (fs.readdirSync(dir).length === 1 && cleanMarker.startsWith(fs.readFileSync(marker, 'utf8'))) {
      const fd = fs.openSync(marker, 'r+');
      try {
        writeAllAt(fd, Buffer.from(cleanMarker), 0);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
    }
  }
  // In a clone that brings the folder along, Git for Windows usually gives the marker other line ends. Git
  // reads it the same way, and apply has to work beside such a history.
  const markers = [cleanMarker, cleanMarker.replaceAll('\n', '\r\n')];
  if (
    !stat(marker).isFile() ||
    stat(marker).isSymbolicLink() ||
    stat(marker).size > Buffer.byteLength(markers[1]) ||
    !markers.includes(fs.readFileSync(marker, 'utf8'))
  )
    throw codedError('Unrecognized local state directory', 'UNSAFE_STATE_DIR');
  return dir;
}

const transactionName = /^\d{13}-[a-f\d-]{36}$/;

// What the lock file tells about the run that holds it. Only values of the expected form are repeated,
// because anything can stand in a file; after a stop it can also be empty.
function lockOwner(dir, p) {
  let lock;
  try {
    const st = stat(p);
    if (st.isFile() && st.size <= 4096) lock = JSON.parse(fs.readFileSync(p, 'utf8'));
  } catch {
    // Not readable, or cut short.
  }
  const known = [];
  if (['apply', 'restore'].includes(lock?.command)) known.push(lock.command);
  if (transactionName.test(lock?.transaction)) known.push('change set ' + lock.transaction);
  if (Number.isSafeInteger(lock?.pid) && lock.pid > 0) known.push('process ' + lock.pid);
  // 253 characters are the longest host name. Those of hosted build machines are often longer than 64.
  if (typeof lock?.host === 'string' && /^[\p{L}\p{N}._-]{1,253}$/u.test(lock.host))
    known.push('host ' + lock.host);
  if (!known.length) return 'does not say which one.';
  const names = 'names ' + known.join(', ') + '.';
  if (lock.command !== 'restore' || !transactionName.test(lock.transaction)) return names;
  // A second restore would take back the change set before this one, so the user has to know how far the
  // first one got.
  try {
    const { phase } = journal(path.join(dir, lock.transaction));
    return names + ` That change set is ${phase === 'restored' ? 'already restored' : 'not restored yet'}.`;
  } catch {
    return names; // The next restore says what is wrong with the journal.
  }
}

// After a forced stop the lock stays, because from here nobody can tell whether the other run has ended:
// it may work on another computer. The user decides, and the message names what is needed for that.
function withLock(dir, command, fn) {
  const p = path.join(dir, 'writer.lock');
  const owner = { pid: process.pid, host: os.hostname(), command };
  let fd;
  try {
    fd = fs.openSync(p, 'wx', 0o600);
  } catch (e) {
    if (e.code !== 'EEXIST') throw e;
    const message =
      'Another apply or restore is running in this project, or an earlier one was stopped. ' +
      `${stateName}/writer.lock ${lockOwner(dir, p)} This run changed nothing.`;
    throw codedError(message, 'LOCK_PRESENT');
  }
  const nameChangeSet = (transaction) => {
    try {
      // The new text is the longer one, so nothing of the old one stays behind it.
      fs.writeFileSync(p, JSON.stringify({ ...owner, transaction }), { flag: 'r+' });
    } catch {
      // The id only helps to find the right folder after a stop.
    }
  };
  try {
    fs.writeFileSync(fd, JSON.stringify(owner));
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fsyncDir(dir);
    return fn(nameChangeSet);
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
    fs.unlinkSync(p);
    fsyncDir(dir);
  }
}

// One line about an error. A system error comes without the call and the full paths that follow in it.
function causeOf(err) {
  if (err.reasonCode === 'missing') return 'missing or renamed';
  if (!err.syscall) return err.message;
  const text = err.message.split(', ')[0];
  // The temporary file is made first. When that fails, no other program is in the way.
  const making = err.syscall === 'open' && tempPattern.test(path.basename(err.path || ''));
  if (making && ['EPERM', 'EACCES', 'EROFS'].includes(err.code))
    return text + ', no new file can be created in this folder';
  // Windows does not replace a file that another program holds open.
  return process.platform === 'win32' && ['EPERM', 'EACCES', 'EBUSY'].includes(err.code)
    ? text + ', probably open in another program'
    : text;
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

function readJournal(dir) {
  const p = path.join(dir, 'journal.json');
  const st = stat(p);
  if (!st?.isFile() || st.isSymbolicLink() || st.size > 8 * 1024 * 1024)
    throw codedError('Invalid recovery journal', 'INVALID_JOURNAL');
  try {
    return JSON.parse(fs.readFileSync(p, 'utf8'));
  } catch {
    throw codedError('Invalid recovery journal', 'INVALID_JOURNAL');
  }
}

function journal(dir, data = readJournal(dir)) {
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

// A change set decides what is written, so it must not come with the project. Its journal names the file
// number of the folder it lies in: in a clone, a copy or an unpacked archive that folder has another one,
// and a project that is moved on the same disk keeps it. The number of the device would add little and can
// change without a move, for example when a network drive is connected again.
function folderNumber(folder) {
  const number = BigInt.asUintN(64, fs.statSync(folder, { bigint: true }).ino);
  // Some file systems have no such number and answer with 0 or with all bits set.
  return number === 0n || number === 2n ** 64n - 1n ? undefined : String(number);
}

// What Git tracks of the change history. A name can be spelt in another case in its index than on the disk.
function trackedHistory(root) {
  const needed = 'Git has to say whether the change history came with this repository, and it did not answer';
  const repository = repositoryOf(root, needed);
  if (!repository || repository.bare) return { any: false, has: () => false };
  const listed = git(root, ['ls-files', '-z', '--', '.']);
  if (listed.status !== 0 || listed.error || gitMissesObject(listed)) throw codedError(needed, 'GIT_REQUIRED');
  const text = listed.stdout.toLowerCase();
  const names = text.split('\0').filter((name) => name === stateName || name.startsWith(stateName + '/'));
  const ids = new Set(text.match(/\d{13}-[a-f\d-]{36}/g));
  // The name alone, without anything below it, is a submodule.
  return { any: names.length > 0, has: (id) => ids.has(id) || names.includes(stateName) };
}

// The change sets, newest first. `reason` says why nothing may be written from one that is not shown to be
// from this folder.
function changeSets(root, dir, tracked) {
  return fs
    .readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isDirectory() && transactionName.test(e.name))
    .map(({ name: id }) => {
      const folder = path.join(dir, id);
      tracked ??= trackedHistory(root);
      if (tracked.has(id)) return { id, folder, reason: 'tracked_by_git' };
      let data;
      try {
        data = readJournal(folder);
      } catch {
        return { id, folder, reason: null }; // transactions() says what is wrong with it.
      }
      const [made, here] = [data?.folderNumber, folderNumber(folder)];
      if (made === undefined || here === undefined) return { id, folder, data, reason: 'origin_unknown' };
      return { id, folder, data, reason: made === here ? null : 'made_elsewhere' };
    })
    .sort((a, b) => b.id.localeCompare(a.id));
}

function transactions(root, dir) {
  const all = changeSets(root, dir);
  for (const t of all) {
    // Nothing in a journal that came from elsewhere is looked at.
    if (['tracked_by_git', 'made_elsewhere'].includes(t.reason)) continue;
    try {
      t.data = journal(t.folder, t.data);
    } catch (err) {
      // One damaged journal stops every run, so the message has to say which one it is.
      throw err.code === 'INVALID_JOURNAL'
        ? codedError(`${err.message}: ${stateName}/${t.id}/journal.json`, err.code)
        : err;
    }
  }
  return all;
}

const nameAndReason = ({ id, reason }) => ({ id, reason });

// For check and apply: the part of a change history that apply and restore leave alone, or null. A change
// set of v0.34.0 or earlier does not say where it was made; to apply it matters when it is unfinished.
function historyNotUsed(root, command) {
  const dir = path.join(root, stateName);
  try {
    if (!stat(dir)?.isDirectory()) return null;
    const tracked = trackedHistory(root);
    const matters = (t) =>
      t.reason === 'origin_unknown' ? command === 'apply' && t.data?.phase === 'prepared' : t.reason;
    const others = changeSets(root, dir, tracked).filter(matters).map(nameAndReason);
    return tracked.any || others.length ? { trackedByGit: tracked.any, changeSets: others } : null;
  } catch {
    return null; // apply and restore say what is wrong with the folder.
  }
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
  const detail = conflicts.map((c) => c.path + ' (' + c.why + ')').join(', ');
  const err = codedError(message + detail, code);
  err.detail = detail;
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
  const root = fs.realpathSync.native(project);
  // Without an edit nothing is created, but a change set that was stopped is still reported.
  if (!changes.length && !stat(path.join(root, stateName))) return null;
  const dir = stateDir(root, true);
  return withLock(dir, 'apply', (nameChangeSet) => {
    const eventLogPath = preflightEventLog(dir);
    const history = transactions(root, dir).filter((t) => !t.reason);
    const unfinished = history.filter((t) => t.data.phase === 'prepared');
    for (const t of unfinished) removeLeftovers(root, t.data);
    if (unfinished.length)
      throw codedError('An unfinished change set needs restore: ' + unfinished[0].id, 'UNFINISHED_CHANGESET');
    if (!changes.length) return null;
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
    nameChangeSet(id);
    const staging = path.join(dir, '.preparing-' + id),
      folder = path.join(dir, id);
    fs.mkdirSync(staging, { mode: 0o700 });
    const data = { version: 1, phase: 'prepared', folderNumber: folderNumber(staging), files };
    try {
      changes.forEach((c, i) => writeDurableFile(path.join(staging, i + '.bak'), c.before, 0o600));
      setPhase(staging, data, 'prepared');
      fs.renameSync(staging, folder);
      if (folderNumber(folder) !== data.folderNumber) {
        // This file system gives a folder another number with another name, so the number shows nothing.
        delete data.folderNumber;
        setPhase(folder, data, 'prepared');
      }
      fsyncDir(dir);
    } catch (err) {
      if (stat(staging)) fs.rmSync(staging, { recursive: true, force: true });
      throw err;
    }
    // Backup files, prepared journal and both directory entries are flushed before mutating sources.
    let at = null;
    try {
      for (const [i, c] of changes.entries()) {
        at = c.path;
        const src = checkedSource(root, c.path);
        replaceFile(src.p, c.after, src.mode, files[i].before, files[i].temp);
      }
      at = null;
      setPhase(folder, data, 'applied');
    } catch (error) {
      const stopped = 'Apply stopped at ' + (at || 'its journal') + ' (' + causeOf(error) + '). ';
      try {
        recover(root, folder, data);
      } catch (conflict) {
        const message = stopped + 'Its edits could not all be taken back: ' + (conflict.detail || conflict.message);
        const err = codedError(message, 'UNFINISHED_CHANGESET');
        err.files = conflict.files || [];
        throw err;
      }
      const err = codedError(stopped + 'The edits before it were taken back, so no file is changed.', error.code);
      err.files = at ? [at] : [];
      throw err;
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
    const backup = path.join(folder, i + '.bak');
    const bst = stat(backup);
    if (!bst?.isFile() || bst.isSymbolicLink() || bst.size > sizeLimit)
      throw codedError('Missing or invalid backup for ' + f.path, 'BACKUP_INTEGRITY');
    const original = fs.readFileSync(backup);
    if (digest(original) !== f.before)
      throw codedError('Backup integrity error: ' + f.path, 'BACKUP_INTEGRITY');
    let src;
    try {
      src = checkedSource(root, f.path);
    } catch (e) {
      // The backup was just found to be intact, so its place helps when the file is really gone.
      const saved = `; its text before apply is in ${stateName}/${path.basename(folder)}/${i}.bak`;
      if (e.code === 'FILE_MISSING') conflicts.push({ path: f.path, why: causeOf(e) + saved, code: e.code });
      else if (e.code === 'UNSAFE_PATH')
        conflicts.push({ path: f.path, why: 'linked, has a second name or is too large', code: e.code });
      else conflicts.push({ path: f.path, why: causeOf(e), code: 'UNFINISHED_CHANGESET' });
      return null;
    }
    const needsWrite = src.hash !== f.before;
    if (src.hash !== f.before && src.hash !== f.after)
      conflicts.push({ path: f.path, why: 'edited after apply', code: 'CONFLICT_CHANGED' });
    // Windows does not replace a read-only file; elsewhere the rename works as before.
    else if (needsWrite && process.platform === 'win32' && !(src.mode & 0o222))
      conflicts.push({ path: f.path, why: 'read-only file', code: 'UNSAFE_PATH' });
    return { src, original, needsWrite };
  });
  if (conflicts.length) {
    // One set of next steps is printed. A later edit comes first, because there text can be lost.
    const order = ['CONFLICT_CHANGED', 'FILE_MISSING', 'UNFINISHED_CHANGESET'];
    const code = order.find((c) => conflicts.some((x) => x.code === c)) || 'UNSAFE_PATH';
    throw conflictError('Restore conflict, nothing was changed: ', conflicts, code);
  }
  const next = { ...data, files: data.files.map((f) => ({ ...f, temp: tempName() })) };
  let back = current.filter((f) => !f.needsWrite).length;
  let at = null;
  try {
    setPhase(folder, next, 'prepared');
    for (const [i, { src, original, needsWrite }] of current.entries()) {
      if (!needsWrite) continue;
      at = data.files[i].path;
      replaceFile(src.p, original, src.mode, src.hash, next.files[i].temp);
      back++;
    }
    at = null;
    setPhase(folder, next, 'restored');
  } catch (e) {
    const detail =
      `stopped at ${at || 'its journal'} (${causeOf(e)}); ` +
      `${back} of ${current.length} file(s) have their original text`;
    const code = e.code === 'CONFLICT_CHANGED' ? e.code : 'UNFINISHED_CHANGESET';
    const err = codedError('Restore ' + detail + '. Run restore again.', code);
    err.detail = detail;
    err.files = at ? [at] : [];
    throw err;
  }
  return current.filter((f) => f.needsWrite).length;
}

// With `ownHistory` the user says that a change set without a folder number was made here.
function restoreLatest(project, { ownHistory = false } = {}) {
  let root;
  try {
    root = fs.realpathSync.native(project);
  } catch {
    throw codedError('Project directory does not exist or is inaccessible', 'INVALID_PROJECT');
  }
  const dir = stateDir(root, false);
  if (!dir) return { count: 0, transaction: null, removedTemporaryFiles: [] };
  return withLock(dir, 'restore', (nameChangeSet) => {
    const eventLogPath = preflightEventLog(dir);
    const all = transactions(root, dir);
    const next = (list) => list.find((t) => t.data.phase === 'prepared') || list.find((t) => t.data.phase === 'applied');
    const own = (t) => !t.reason || (ownHistory && t.reason === 'origin_unknown');
    const t = next(all.filter(own));
    const unknown = next(all.filter((t) => t.reason === 'origin_unknown'));
    if (!t && unknown)
      throw codedError(
        `Nothing was changed. Nothing shows that change set ${unknown.id} was made in this folder: v0.34.0 and earlier did not write that down, and it can also have come with the project.`,
        'HISTORY_ORIGIN_UNKNOWN',
      );
    const others = all.filter((t) => !own(t) && t.data?.phase !== 'restored').map(nameAndReason);
    const notUsed = others.length
      ? { historyNotUsed: { trackedByGit: others.some((t) => t.reason === 'tracked_by_git'), changeSets: others } }
      : {};
    if (!t) return { count: 0, transaction: null, removedTemporaryFiles: [], ...notUsed };
    // From here on it is an own one, also when this run is stopped.
    if (t.reason) t.data.folderNumber = folderNumber(t.folder);
    nameChangeSet(t.id);
    const removedTemporaryFiles = t.data.phase === 'prepared' ? removeLeftovers(root, t.data) : [];
    const count = recover(root, t.folder, t.data);
    recordLifecycleEventBestEffort(eventLogPath, {
      schema: 1,
      event: 'restored',
      transaction: t.id,
      fileCount: count,
    });
    return { count, transaction: t.id, removedTemporaryFiles, ...notUsed };
  });
}
module.exports = {
  sameFileIdentity,
  scanProject,
  missingDriver,
  atomicApply,
  editBlocker,
  restoreLatest,
  historyNotUsed,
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
