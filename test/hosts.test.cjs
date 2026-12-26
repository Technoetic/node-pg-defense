const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const controls = require('../lib/controls.cjs');

const root = path.resolve(__dirname, '..');
const name = 'node-pg-defense';
const catalog = 'node-pg-defense-local';
const read = (rel) => JSON.parse(fs.readFileSync(path.join(root, rel), 'utf8'));

test('one native skill ships for agy, Claude Code, and Codex', () => {
  const hosts = ['plugin.json', '.claude-plugin/plugin.json', '.codex-plugin/plugin.json'].map(read);
  assert.deepEqual(
    hosts.map((host) => host.name),
    [name, name, name],
  );
  assert.equal(new Set(hosts.map((host) => host.version)).size, 1);
  assert.equal(hosts[2].skills, './skills/');
  const claude = read('.claude-plugin/marketplace.json');
  const codex = read('.agents/plugins/marketplace.json');
  for (const market of [claude, codex]) {
    assert.equal(market.name, catalog);
    assert.deepEqual(
      market.plugins.map((item) => item.name),
      [name],
    );
  }
  assert.equal(claude.plugins[0].source, './');
  assert.deepEqual(codex.plugins[0].source, { source: 'local', path: './' });
  const skill = fs.readFileSync(path.join(root, 'skills', name, 'SKILL.md'), 'utf8');
  assert.match(skill, /^---\r?\nname: node-pg-defense\r?\n/);
  assert.match(skill, /scripts\/pg-defense\.cjs/);
  assert.match(skill, /--project/);
});

test('native installation uses separate argv and registers only the requested host', async () => {
  const { installHost } = require('../scripts/install-host.cjs');
  const commands = {
    agy: [['agy', ['plugin', 'install', root]]],
    claude: [
      ['claude', ['plugin', 'marketplace', 'add', root]],
      ['claude', ['plugin', 'install', name + '@' + catalog]],
      ['claude', ['plugin', 'update', name + '@' + catalog]],
    ],
    codex: [
      ['codex', ['plugin', 'list', '--json', '--available', '--marketplace', catalog]],
      ['codex', ['plugin', 'marketplace', 'add', root]],
      ['codex', ['plugin', 'add', name + '@' + catalog]],
    ],
  };
  for (const host of Object.keys(commands)) {
    const seen = [];
    await installHost(host, {
      root,
      run: (command, args) => {
        seen.push([command, args]);
      },
    });
    assert.deepEqual(seen, commands[host]);
  }
});

test('unsupported host and registration errors stop installation', async () => {
  const { installHost } = require('../scripts/install-host.cjs');
  await assert.rejects(
    async () =>
      installHost('unknown', {
        root,
        run() {
          assert.fail('unexpected native call');
        },
      }),
    /host/i,
  );
  const calls = [];
  await assert.rejects(
    async () =>
      installHost('codex', {
        root,
        run(command, args) {
          calls.push(args.slice(0, 3).join(' '));
          throw new Error('native host denied');
        },
      }),
    /native host denied/,
  );
  // The listing only reads. A refused registration stops before the plugin is installed.
  assert.deepEqual(calls, ['plugin list --json', 'plugin marketplace add', 'plugin list --json']);
});

test('agent handoff sends one interactive prompt in the selected application directory', async () => {
  const { launchReview } = require('../scripts/install-host.cjs');
  const cwd = fs.realpathSync(root);
  const count = controls.assessControls([]).length;
  const prefixes = {
    agy: 'Use the installed node-pg-defense skill.',
    claude: '/node-pg-defense:node-pg-defense',
    codex: '$node-pg-defense:node-pg-defense',
  };
  for (const host of ['agy', 'claude', 'codex']) {
    const calls = [];
    await launchReview(host, {
      project: root,
      run: (command, args, options) => {
        calls.push({ command, args, options });
      },
    });
    assert.equal(calls.length, 1);
    const [{ command, args, options }] = calls;
    assert.equal(command, host);
    assert.deepEqual(options, { cwd });
    const prompt = args.at(-1);
    assert.ok(prompt.startsWith(prefixes[host] + ' Review '), prompt);
    assert.ok(prompt.includes(' with the ' + count + ' defense controls.'), prompt);
    assert.match(prompt, /existing policies/);
    assert.match(prompt, /tests/);
    assert.deepEqual(
      args.slice(0, -1),
      host === 'agy' ? ['--prompt-interactive'] : host === 'codex' ? ['--cd', cwd] : [],
    );
  }
});

test('the common review prompt follows the current catalogue without a hard-coded total', async (t) => {
  const { launchReview } = require('../scripts/install-host.cjs');
  const expanded = [...controls.assessControls([]), { id: 'synthetic' }];
  t.mock.method(controls, 'assessControls', () => expanded);
  const requests = [];
  for (const host of ['agy', 'claude', 'codex']) {
    await launchReview(host, {
      project: root,
      run: (_command, args) => {
        const prompt = args.at(-1);
        requests.push(prompt.slice(prompt.indexOf('Review the ')));
      },
    });
  }
  assert.equal(requests.length, 3);
  assert.equal(new Set(requests).size, 1);
  assert.ok(requests[0].includes(' with the ' + expanded.length + ' defense controls.'), requests[0]);
});

test('agent handoff rejects unknown hosts and non-directories without launching a session', async () => {
  const { launchReview } = require('../scripts/install-host.cjs');
  const run = () => assert.fail('unexpected agent session');
  await assert.rejects(async () => launchReview('other', { project: root, run }), /host/i);
  await assert.rejects(async () => launchReview('codex', { project: '.', run }), /absolute/i);
  await assert.rejects(async () => launchReview('claude', { project: __filename, run }), /directory/i);
});
