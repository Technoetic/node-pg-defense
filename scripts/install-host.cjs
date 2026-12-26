'use strict';

const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const controls = require('../lib/controls.cjs');
const { version } = require('../package.json');

const marketplace = 'node-pg-defense-local';
const repository = 'Technoetic/node-pg-defense';
const selector = 'node-pg-defense@' + marketplace;
const skillNames = {
  agy: 'Use the installed node-pg-defense skill.',
  claude: '/node-pg-defense:node-pg-defense',
  codex: '$node-pg-defense:node-pg-defense',
};

function reviewPrompt(host) {
  if (!Object.hasOwn(skillNames, host)) throw new Error(`Unsupported plugin host: ${host}`);
  const count = controls.assessControls([]).length;
  return [
    skillNames[host],
    `Review the Node.js and PostgreSQL application in the current directory with the ${count} defense controls.`,
    'The installer already made the automatic edits: check for each one that the value was not escaped before, and preserve the existing changes.',
    'Find every place where SQL text is built, also behind the helper functions of the application, and fix the confirmed holes.',
    'Use existing policies and code evidence. Ask before choosing missing business or tenant permissions.',
    'Run the relevant local tests with synthetic data. Report on about one page: confirmed holes, changes, test results, open decisions and what you did not look at.',
  ].join(' ');
}

function nativeProgram(host) {
  const windows = process.platform === 'win32';
  const executable = windows ? host + '.exe' : host;
  const directories = (process.env.PATH || '').split(path.delimiter).filter(path.isAbsolute);
  if (host === 'agy') directories.push(path.join(os.homedir(), '.gemini', 'bin'));
  if (host === 'claude') directories.push(path.join(os.homedir(), '.local', 'bin'));

  for (const dir of directories) {
    const binary = path.join(dir, executable);
    if (fs.statSync(binary, { throwIfNoEntry: false })?.isFile()) return [binary];
    if (windows && host === 'codex') {
      // npm's Windows shim invokes this JS file. Avoid passing paths through cmd.exe.
      const entry = path.join(dir, 'node_modules', '@openai', 'codex', 'bin', 'codex.js');
      if (fs.statSync(entry, { throwIfNoEntry: false })?.isFile()) return [process.execPath, entry];
    }
  }
  throw new Error(
    `Host CLI ${host} was not found. Install it and make its executable available on PATH.`,
  );
}

// capture: return stdout instead of showing it, and put stderr into the error.
function runNative(host, args, { cwd, capture = false } = {}) {
  const [binary, ...prefix] = nativeProgram(host);
  const result = spawnSync(binary, [...prefix, ...args], {
    cwd,
    encoding: 'utf8',
    stdio: capture ? ['ignore', 'pipe', 'pipe'] : 'inherit',
    windowsHide: true,
    shell: false,
  });
  if (result.error) throw result.error;
  const words = args[1] === 'marketplace' ? 3 : 2;
  const operation = cwd ? 'interactive session' : args.slice(0, words).join(' ');
  if (result.status !== 0) {
    const detail = capture && result.stderr ? ' ' + result.stderr.trim() : '';
    throw new Error(`${host} ${operation} failed (${result.signal || result.status}).${detail}`);
  }
  return result.stdout;
}

// Printed for the user to paste: cmd.exe knows only double quotes, and a POSIX shell expands $ inside them.
function commandLines(host, commands) {
  const lines = (quote, indent = '  ') => {
    const word = (text) => (/^[\w@./:-]+$/.test(text) ? text : quote(text));
    return commands.map((args) => indent + [host, ...args].map(word).join(' '));
  };
  if (process.platform !== 'win32') return lines((text) => "'" + text.replaceAll("'", "'\\''") + "'");
  // PowerShell expands $ and the backtick inside double quotes and ends them at a curly one, and cmd.exe
  // replaces %NAME%. A path with one of these needs a line for each shell.
  if (!commands.flat().some((text) => /[$`%\u201c-\u201e]/.test(text))) return lines((text) => `"${text}"`);
  return [
    '  In cmd.exe:',
    // With a quote next to each % the name between two of them matches no variable. A backslash in front
    // of a quote has to be doubled.
    ...lines((text) => `"${text.replace(/(\\*)%/g, '$1$1"%"')}"`, '    '),
    '  In PowerShell:',
    ...lines((text) => `'${text.replace(/['\u2018-\u201b]/g, '$&$&')}'`, '    '),
  ];
}

function failure(...lines) {
  return new Error(lines.flat().join('\n'));
}

const codex = {
  list: ['plugin', 'list', '--json', '--available', '--marketplace', marketplace],
  unregister: ['plugin', 'marketplace', 'remove', marketplace],
  upgrade: ['plugin', 'marketplace', 'upgrade', marketplace],
  install: ['plugin', 'add', selector],
  register: (folder) => ['plugin', 'marketplace', 'add', folder],
  registerRelease: ['plugin', 'marketplace', 'add', repository, '--ref', 'v' + version],
};

// Codex stores local folders as Windows verbatim paths (\\?\D:\folder, \\?\UNC\server\share).
function plainPath(value) {
  return value.replace(/^\\\\\?\\UNC\\/i, '\\\\').replace(/^\\\\\?\\/, '');
}

function sameFolder(left, right) {
  try {
    return fs.realpathSync.native(left) === fs.realpathSync.native(right);
  } catch {
    return false; // one of them is gone
  }
}

// What does Codex have under our marketplace name? No `source` means no registration.
// `unknown` holds the reason when Codex cannot say: an older CLI without this listing, or a registered
// folder that is gone. One missing folder, also of another marketplace, makes the whole listing fail.
async function codexState(run) {
  let list;
  try {
    list = JSON.parse(await run('codex', codex.list, { capture: true }));
  } catch (error) {
    return { unknown: error.message };
  }
  if (!Array.isArray(list?.installed)) return { unknown: 'the plugin list has an unexpected format.' };
  const row = [...list.installed, ...(list.available ?? [])].find(
    (item) => item?.marketplaceName === marketplace,
  );
  if (!row) return {};
  const { sourceType, source } = row.marketplaceSource ?? {};
  if (typeof source !== 'string') return { unknown: 'the plugin list does not name the source.' };
  return { local: sourceType === 'local', source: plainPath(source), version: row.installed && row.version };
}

function describeCodex(state) {
  if (state.unknown) return 'Codex could not say what it has registered: ' + state.unknown;
  if (!state.source) return `Codex has no ${marketplace} registration now and does not offer the plugin.`;
  const copy = state.version ? `version ${state.version} is installed` : 'the plugin is not installed';
  return `Codex has ${marketplace} registered from ${state.source}; ${copy}.`;
}

// The commands that lead from this state to the plugin installed from `folder`.
function finishCodex(state, folder) {
  const commands = [codex.install];
  if (state.source && sameFolder(state.source, folder)) return commandLines('codex', commands);
  commands.unshift(codex.register(folder));
  if (state.source) commands.unshift(codex.unregister);
  const lines = commandLines('codex', commands);
  if (state.unknown)
    lines.push(
      'If Codex answers that the name is already added from a different source, run this first:',
      ...commandLines('codex', [codex.unregister]),
    );
  return lines;
}

// Codex keeps one source per marketplace name and refuses a second one, so a release in a new folder
// needs the earlier registration removed first. Only our own name is ever removed.
async function installCodex(folder, run) {
  const before = await codexState(run);
  if (before.source && !before.local)
    throw failure(
      `Nothing was changed. ${describeCodex(before)}`,
      `That source is not a folder, so the installer does not replace it. To get version ${version} from GitHub, run:`,
      commandLines('codex', [codex.unregister, codex.registerRelease, codex.install]),
      // Codex does not show the tag of a registration, and for a fixed one upgrade still reports success.
      'Only if it was registered without --ref, this also gets the newest version; a fixed tag stays as it is:',
      commandLines('codex', [codex.upgrade, codex.install]),
      'To use this folder instead, run:',
      finishCodex(before, folder),
    );
  const stopped = async (what) => {
    const now = await codexState(run);
    return failure(what, describeCodex(now), 'To finish by hand, run:', finishCodex(now, folder));
  };
  const replace = Boolean(before.source) && !sameFolder(before.source, folder);
  if (replace) {
    // Look before removing: an incomplete copy must not cost the user the registration that works.
    const catalog = path.join(folder, '.agents', 'plugins', 'marketplace.json');
    let name;
    try {
      ({ name } = JSON.parse(fs.readFileSync(catalog, 'utf8')));
    } catch {
      // reported on the next line
    }
    if (name !== marketplace)
      throw failure(`Nothing was changed. ${catalog} is missing or damaged; unpack the plugin again.`);
    console.log(`${describeCodex(before)} Replacing this registration with ${folder}.`);
    try {
      await run('codex', codex.unregister);
    } catch (error) {
      throw await stopped('The earlier registration was not removed: ' + error.message);
    }
  }
  try {
    await run('codex', codex.register(folder));
  } catch (error) {
    let what = `Codex did not register ${folder}: ${error.message}`;
    if (replace) {
      // Codex does not offer the installed copy without a registration, so put the earlier one back.
      try {
        await run('codex', codex.register(before.source));
        what += ' The earlier registration was put back.';
      } catch (again) {
        what += ' The earlier registration was not put back: ' + again.message;
      }
    }
    throw await stopped(what);
  }
  try {
    await run('codex', codex.install);
  } catch (error) {
    throw await stopped('The folder is registered, but the plugin was not installed from it: ' + error.message);
  }
}

// `marketplace add` points an existing registration at the new folder. `install` then keeps the recorded
// version of an installed plugin and only `update` writes the new one (seen with 2.1.330 and 2.1.358).
async function installClaude(folder, run) {
  const commands = [
    ['plugin', 'marketplace', 'add', folder],
    ['plugin', 'install', selector],
    ['plugin', 'update', selector],
  ];
  const states = [
    'Claude Code did not register the folder.',
    `Claude Code has ${marketplace} registered from ${folder}, but the plugin was not installed from it.`,
    `Claude Code reads the plugin from ${folder}, but its recorded version was not updated.`,
  ];
  for (const [index, args] of commands.entries()) {
    try {
      await run('claude', args);
    } catch (error) {
      throw failure(
        `${states[index]} ${error.message}`,
        'To see what is installed now, run:',
        commandLines('claude', [['plugin', 'list']]),
        'To finish by hand, run:',
        commandLines('claude', commands.slice(index)),
      );
    }
  }
}

async function installHost(host, { root, run = runNative }) {
  if (!['agy', 'claude', 'codex'].includes(host)) throw new Error(`Unsupported plugin host: ${host}`);
  if (!path.isAbsolute(root)) throw new Error('Plugin distribution root must be an absolute path.');
  const source = fs.realpathSync(root);
  if (run === runNative) nativeProgram(host); // a missing CLI needs one line, not repair commands
  if (host === 'codex') return installCodex(source, run);
  if (host === 'claude') return installClaude(source, run);
  // Antigravity replaces an installed copy by itself.
  await run(host, ['plugin', 'install', source]);
}

async function launchReview(host, { project, run = runNative }) {
  const prompt = reviewPrompt(host);
  if (typeof project !== 'string' || !path.isAbsolute(project))
    throw new Error('Application directory must be an absolute path.');
  const cwd = fs.realpathSync(project);
  if (!fs.statSync(cwd).isDirectory()) throw new Error('Application path must be a directory.');
  const args = [];
  if (host === 'agy') args.push('--prompt-interactive');
  if (host === 'codex') args.push('--cd', cwd);
  args.push(prompt);
  await run(host, args, { cwd });
}

module.exports = { installHost, launchReview, reviewPrompt };
