'use strict';

// Runs the publishing half of scripts/release-workflow.sh against a local Git remote and a stand-in for GitHub.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const has = tool => spawnSync(tool, ['--version']).status === 0;
const opts = { skip: !(process.platform === 'linux' && has('bash') && has('jq') && has('git')) && 'Needs Linux with bash, jq and git' };
const repo = 'Technoetic/node-pg-defense';
const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');

// GitHub as curl, gh and git see it, with its state in one file. STOP_AT names a write that fails, LOSE_AT one that is
// made but whose answer is lost. state.refuse holds how often a kind of request is refused, or a list
// of which ones, and state.asked every request.
const standIn = `#!${process.execPath}
const fs = require('node:fs');
const path = require('node:path');
const { STATE, STOP_AT, LOSE_AT, BUNDLE } = process.env;
const state = JSON.parse(fs.readFileSync(STATE));
const args = process.argv.slice(2);
const save = () => fs.writeFileSync(STATE, JSON.stringify(state));
const out = value => process.stdout.write(typeof value === 'string' ? value : JSON.stringify(value));
const value = flag => args[args.indexOf(flag) + 1];
const write = name => {
  if (STOP_AT === name) { console.error('stopped at ' + name); process.exit(1); }
  state.writes.push(name);
};
const done = (name, answer) => {
  save();
  if (LOSE_AT === name) { console.error('no answer to ' + name); process.exit(1); }
  if (answer) out(answer);
};
const program = path.basename(process.argv[1]);
const refusal = JSON.stringify({ message: 'API rate limit exceeded', status: '403' });
const refused = kind => {
  state.asked.push(program + ' ' + kind);
  const plan = state.refuse[kind];
  if (Array.isArray(plan)) { const now = plan.shift(); save(); return now; }
  const left = plan || 0;
  if (left) state.refuse[kind] = left - 1;
  save();
  return left > 0;
};
// Like the real gh, which prints the body of the refusal where the answer would be.
const ask = kind => { if (refused(kind)) { out(refusal); console.error('gh: refused (HTTP 403)'); process.exit(1); } };
if (program === 'git') {
  const push = args.includes('push');
  const kind = push ? 'push' : args.at(-1).endsWith('^{}') ? 'tagged commit'
    : args[0] === 'ls-remote' && state.asked.includes('git push') ? 'pushed tag' : args[0];
  if (refused(kind)) { console.error('fatal: HTTP 403'); process.exit(128); }
  const { status } = require('node:child_process').spawnSync(process.env.REAL_GIT, args, { stdio: 'inherit' });
  process.exit(push && LOSE_AT === 'tag' ? 1 : status);
} else if (program === 'curl') {
  const address = args.find(arg => arg.startsWith('https://'));
  const file = args.includes('-o') ? value('-o') : null;
  const put = bytes => file ? fs.writeFileSync(file, bytes) : process.stdout.write(bytes);
  const open = state.releases.find(release => !release.draft);
  if (/authorization|oauth2|example/i.test(args.join(' '))) throw Error('curl must stay signed out');
  if (refused(address.includes('/cli/cli/') ? 'gh' : address.includes('api.github.com') ? 'public lookup' : 'download')) {
    if (args.includes('-w')) { put(refusal); out('403'); process.exit(); }
    if (file) put('partial');
    process.exit(22);
  }
  if (address.includes('/cli/cli/')) put(fs.readFileSync(process.env.GH_ARCHIVE));
  else if (address.includes('/releases/tags/')) {
    put(JSON.stringify(open || {}));
    if (args.includes('-w')) out(open ? '200' : '404');
    else if (!open) process.exit(22);
  } else put(Buffer.from(open.assets.find(asset => address.endsWith('/' + asset.name)).bytes, 'base64'));
} else if (args[0] === 'run') {
  if (refused('bundle')) {
    fs.mkdirSync(value('--dir'), { recursive: true });
    fs.writeFileSync(path.join(value('--dir'), 'partial'), '');
    process.exit(1);
  }
  if (fs.existsSync(value('--dir'))) throw Error('the folder is not empty');
  fs.cpSync(BUNDLE, value('--dir'), { recursive: true });
} else {
  const address = args.find(arg => /^(repos|https:)/.test(arg));
  const id = Number(/releases\\/(\\d+)/.exec(address)?.[1]);
  const release = state.releases.find(item => item.id === id);
  const method = args.includes('--method') ? value('--method') : 'GET';
  const field = name => args.find(arg => arg.startsWith(name + '=')).slice(name.length + 1);
  if (method === 'GET') ask(address.includes('/runs/') ? 'run' : address.includes('/tags/') ? 'tag' : address.includes('?') ? 'list' : 'id');
  if (address.includes('/actions/runs/')) out(state.run);
  else if (method === 'DELETE') {
    const asset = Number(address.split('/assets/')[1]);
    write('delete ' + asset);
    for (const item of state.releases) item.assets = item.assets.filter(file => file.id !== asset);
    done('delete ' + asset);
  } else if (address.includes('/tags/')) {
    // Drafts are not found by their tag.
    const open = state.releases.find(item => !item.draft);
    if (open) out(open);
    else { out({ message: 'Not Found', status: '404' }); process.exit(1); }
  } else if (method === 'GET') out(address.includes('?') ? state.list ?? state.releases : release);
  else if (method === 'PATCH') { write('publish'); release.draft = false; done('publish', release); }
  else if (address.startsWith('https:')) {
    const name = address.split('name=')[1];
    write('upload ' + name);
    const bytes = fs.readFileSync(value('--input'));
    release.assets.push({ id: 900 + release.assets.length, name, state: 'uploaded', bytes: bytes.toString('base64'),
      digest: 'sha256:' + require('node:crypto').createHash('sha256').update(bytes).digest('hex') });
    done('upload ' + name, release.assets.at(-1));
  } else {
    write('draft');
    const made = { id: 100 + state.releases.length, tag_name: field('tag_name'), target_commitish: field('target_commitish'),
      name: field('name'), body: fs.readFileSync(field('body').slice(1), 'utf8').trimEnd(), draft: true, prerelease: false,
      author: { login: 'github-actions[bot]' }, assets: [] };
    made.upload_url = 'https://uploads.github.com/repos/${repo}/releases/' + made.id + '/assets{?name,label}';
    state.releases.push(made);
    done('draft', made);
  }
}
`;

function setup(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-publish-'));
  t.after(() => fs.rmSync(dir, { force: true, recursive: true }));
  const at = (...parts) => path.join(dir, ...parts);
  const env = { ...process.env, GIT_CONFIG_GLOBAL: at('gitconfig'), GIT_CONFIG_NOSYSTEM: '1' };
  const git = (...args) => execFileSync('git', args, { cwd: at('work'), env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  fs.mkdirSync(at('work', 'docs/releases'), { recursive: true });
  fs.writeFileSync(at('gitconfig'), '[user]\nname = example\nemail = example@example.com\n[init]\ndefaultBranch = main\n');
  execFileSync('git', ['init', '-q', '--bare', at('remote.git')], { env });
  git('init', '-q');
  git('remote', 'add', 'origin', at('remote.git'));
  const merge = (version, more) => {
    fs.writeFileSync(at('work', 'package.json'), JSON.stringify({ version, ...more }));
    fs.writeFileSync(at('work', `docs/releases/v${version}.md`), `# Node PG Defense v${version}\n\nExample.\n`);
    git('add', '-A');
    git('commit', '-q', '--allow-empty', '-m', version);
    git('push', '-q', 'origin', 'main');
    return git('rev-parse', 'HEAD');
  };
  const commit = merge('9.9.9');
  git('tag', '-m', 'example', 'v9.9.9');
  const object = git('rev-parse', 'v9.9.9');
  const tag = execFileSync('git', ['cat-file', 'tag', 'v9.9.9'], { cwd: at('work'), env });
  git('tag', '-d', 'v9.9.9');

  fs.mkdirSync(at('bundle'));
  const files = ['node-pg-defense-v9.9.9.zip', 'RELEASE.json', 'SHA256SUMS.txt', 'SHA256SUMS.txt.sig', 'provenance.json',
    'release-key.pem', 'release.tag', 'tag-signing.pub'];
  for (const name of files) fs.writeFileSync(at('bundle', name), name === 'release.tag' ? tag : 'example ' + name);
  const manifest = files.map(name => `${sha256(fs.readFileSync(at('bundle', name)))}  ${name}\n`).join('');

  const program = 'gh_2.108.0_linux_amd64/bin/gh';
  fs.mkdirSync(at('bin'));
  fs.mkdirSync(at('net'));
  fs.mkdirSync(path.dirname(at(program)), { recursive: true });
  for (const name of ['bin/curl', 'net/git', program]) fs.writeFileSync(at(name), standIn, { mode: 0o755 });
  // The script insists on the public address of the repository, so git is a stand-in too.
  const real = execFileSync('bash', ['-c', 'command -v git'], { encoding: 'utf8' }).trim();
  fs.writeFileSync(at('bin/git'), `#!/bin/bash\ncase "$*" in\n'remote get-url origin') echo https://github.com/${repo} ;;\n` +
    `fetch*|ls-remote*|*' push '*) exec ${at('net/git')} "$@" ;;\n*) exec ${real} "$@" ;;\nesac\n`, { mode: 0o755 });
  fs.writeFileSync(at('bin/sleep'), '#!/bin/bash\necho "$1" >> "$SLEEPS"\neval "$ON_SLEEP"\n', { mode: 0o755 });
  execFileSync('tar', ['-czf', at('gh.tar.gz'), '-C', dir, program]);
  const source = fs.readFileSync(path.join(__dirname, '../scripts/release-workflow.sh'), 'utf8').replaceAll('\r', '');
  const pinned = /\b[0-9a-f]{64}\b/.exec(source)[0];
  fs.writeFileSync(at('publish.sh'), source.replace(pinned, sha256(fs.readFileSync(at('gh.tar.gz')))));

  const run = { head_sha: commit, head_branch: 'main', head_repository: { full_name: repo }, path: '.github/workflows/release.yml',
    event: 'push', status: 'completed', conclusion: 'success' };
  const state = () => JSON.parse(fs.readFileSync(at('state.json')));
  const change = edit => { const next = state(); edit(next); fs.writeFileSync(at('state.json'), JSON.stringify(next)); };
  fs.writeFileSync(at('state.json'), JSON.stringify({ run, releases: [], writes: [], asked: [], refuse: {} }));
  const publish = extra => {
    fs.writeFileSync(at('sleeps'), '');
    const result = spawnSync('bash', [at('publish.sh'), 'publish'], { cwd: at('work'), encoding: 'utf8', env: { ...env,
      ON_SLEEP: '', PATH: at('bin') + path.delimiter + env.PATH, STATE: at('state.json'), SLEEPS: at('sleeps'), REAL_GIT: real, BUNDLE: at('bundle'), GH_ARCHIVE: at('gh.tar.gz'),
      GITHUB_REPOSITORY: repo, GITHUB_REF: 'refs/heads/main', GITHUB_SHA: commit, GITHUB_STEP_SUMMARY: at('summary'), GH_TOKEN: 'example',
      SOURCE_COMMIT: commit, BUNDLE_RUN: '5', TAG: 'v9.9.9', TAG_OBJECT: object, EXPECTED_MANIFEST_SHA: sha256(manifest),
      AFTER_MERGE: 'true', ...extra } });
    return { status: result.status, error: result.stderr, sleeps: fs.readFileSync(at('sleeps'), 'utf8').split('\n').filter(Boolean).map(Number) };
  };
  const remoteTag = () => git('ls-remote', '--refs', 'origin', 'refs/tags/v9.9.9').split('\t')[0];
  return { publish, state, change, real, merge, git, object, remoteTag, commit, files };
}

function assertPublished({ state, remoteTag, object, files, commit }) {
  const { releases } = state();
  assert.equal(releases.length, 1);
  assert.equal(releases[0].draft, false);
  assert.equal(releases[0].target_commitish, commit);
  assert.deepEqual(releases[0].assets.map(asset => asset.name).sort(), [...files].sort());
  assert.equal(remoteTag(), object);
}

test('a merge publishes the signed tag and the eight files, and a second run changes nothing', opts, t => {
  const at = setup(t);
  const first = at.publish();
  assert.equal(first.status, 0, first.error);
  assertPublished(at);
  const { writes } = at.state();
  assert.equal(writes.length, 10);
  const second = at.publish();
  assert.equal(second.status, 0, second.error);
  assert.deepEqual(at.state().writes, writes);
});

test('a run that stopped half way goes on from there when it is started again', opts, t => {
  for (const stop of ['draft', 'upload provenance.json', 'publish']) {
    const at = setup(t);
    assert.notEqual(at.publish({ STOP_AT: stop }).status, 0, stop);
    assert.equal(at.remoteTag(), at.object);
    assert.ok(at.state().releases.every(release => release.draft));
    const again = at.publish();
    assert.equal(again.status, 0, stop + again.error);
    assertPublished(at);
    // Nothing is made or uploaded twice.
    assert.equal(at.state().writes.length, 10, stop);
  }
});

test('a draft or a tag that this run did not make stops the release', opts, t => {
  const cases = [
    ['another author', state => { state.releases[0].author.login = 'example'; }],
    ['other notes', state => { state.releases[0].body += '\nMore.'; }],
    ['another commit', state => { state.releases[0].target_commitish = 'main'; }],
    ['two drafts', state => { state.releases.push({ ...state.releases[0], id: 200 }); }],
    ['another file', state => { state.releases[0].assets[0].digest = 'sha256:' + '0'.repeat(64); }],
  ];
  const at = setup(t);
  assert.notEqual(at.publish({ STOP_AT: 'publish' }).status, 0);
  const saved = at.state();
  for (const [name, edit] of cases) {
    at.change(state => { Object.assign(state, structuredClone(saved)); edit(state); });
    assert.notEqual(at.publish().status, 0, name);
    assert.ok(at.state().releases.every(release => release.draft), name);
    assert.deepEqual(at.state().writes, saved.writes, name);
  }

  const other = setup(t);
  other.git('tag', '-m', 'another', 'v9.9.9');
  other.git('push', '-q', 'origin', 'v9.9.9');
  other.git('tag', '-d', 'v9.9.9');
  assert.notEqual(other.publish().status, 0);
  assert.deepEqual(other.state().writes, []);

  const early = setup(t);
  early.change(state => { state.releases.push({ ...saved.releases[0], target_commitish: early.commit }); });
  assert.match(early.publish().error, /was not made by this run/);
  assert.equal(early.remoteTag(), '');
});

test('nothing is published once main has another version, or from another workflow event', opts, t => {
  const at = setup(t);
  for (const event of ['pull_request', 'schedule', 'workflow_run']) {
    at.change(state => { state.run.event = event; });
    assert.notEqual(at.publish().status, 0, event);
  }
  at.change(state => { state.run.event = 'push'; state.run.path = '.github/workflows/verify.yml'; });
  assert.notEqual(at.publish().status, 0);
  at.change(state => { state.run.path = '.github/workflows/release.yml'; });
  // The version went back, and then the same number came again with other code.
  for (const version of ['9.9.8', '9.9.9']) {
    at.merge(version);
    at.git('reset', '-q', '--soft', at.commit);
    assert.match(at.publish().error, /main did not stay at 9\.9\.9/);
    at.git('reset', '-q', '--hard', 'origin/main');
  }
  assert.equal(at.remoteTag(), '');
  assert.deepEqual(at.state().writes, []);
});

test('a merge that keeps the version does not stop the release', opts, t => {
  const at = setup(t);
  at.merge('9.9.9', { license: 'MIT' });
  at.git('reset', '-q', '--hard', at.commit);
  const result = at.publish();
  assert.equal(result.status, 0, result.error);
  assertPublished(at);
});

test('an upload that broke off is replaced', opts, t => {
  const at = setup(t);
  assert.notEqual(at.publish({ STOP_AT: 'upload release.tag' }).status, 0);
  at.change(state => { state.releases[0].assets.at(-1).state = 'starter'; });
  // Deleting it is a write too, and its answer may get lost.
  assert.notEqual(at.publish({ LOSE_AT: 'delete ' + at.state().releases[0].assets.at(-1).id }).status, 0);
  const result = at.publish();
  assert.equal(result.status, 0, result.error);
  assertPublished(at);
  assert.equal(at.state().writes.filter(name => name.startsWith('delete')).length, 1);
});

test('a manual run still asks for the release ID before it goes on with an existing tag', opts, t => {
  const at = setup(t);
  assert.notEqual(at.publish({ AFTER_MERGE: 'false', STOP_AT: 'upload RELEASE.json' }).status, 0);
  assert.match(at.publish({ AFTER_MERGE: 'false' }).error, /before resuming by release ID/);
  at.change(state => { state.refuse.id = 4; });
  const resumed = at.publish({ AFTER_MERGE: 'false', RESUME_RELEASE_ID: String(at.state().releases[0].id) });
  assert.equal(resumed.status, 0, resumed.error);
  assert.deepEqual(resumed.sleeps, [5, 15, 60, 120]);
  assertPublished(at);
});

// What the job reads, in the order in which it first asks. A refused one must never pass for "there is no such release".
const reads = ['gh', 'run', 'bundle', 'fetch', 'ls-remote', 'list', 'pushed tag', 'tagged commit', 'id', 'tag', 'download'];
const count = (list, item) => list.filter(entry => entry === item).length;

test('GitHub refusing every request without a sign-in to its API does not stop a release', opts, t => {
  const at = setup(t);
  at.change(state => { state.refuse['public lookup'] = 1000; });
  const result = at.publish();
  assert.equal(result.status, 0, result.error);
  assertPublished(at);
  assert.deepEqual(result.sleeps, []);
  // The files are still fetched without a sign-in, which shows that everyone can.
  assert.deepEqual([...new Set(at.state().asked.filter(name => name.startsWith('curl')))], ['curl gh', 'curl download']);
  assert.equal(count(at.state().asked, 'curl download'), 8);
});

test('a refused read is tried five times, then stops the release, and no write is made twice', opts, t => {
  for (const kind of reads) {
    const at = setup(t);
    // The first run is refused five times and gives up. The second is refused four times and gets its answer.
    at.change(state => { state.refuse[kind] = 9; });
    const result = at.publish();
    assert.notEqual(result.status, 0, kind);
    assert.deepEqual(result.sleeps, [5, 15, 60, 120], kind);
    // Before the first write everything must be known. The last two only check what is already public.
    if (reads.indexOf(kind) < reads.indexOf('pushed tag')) {
      assert.deepEqual(at.state().writes, [], kind);
      assert.equal(at.remoteTag(), '', kind);
    }
    assert.equal(at.state().releases.some(release => !release.draft), ['tag', 'download'].includes(kind), kind);
    const again = at.publish();
    assert.equal(again.status, 0, kind + again.error);
    assert.deepEqual(again.sleeps, [5, 15, 60, 120], kind);
    assertPublished(at);
    assert.equal(at.state().writes.length, 10, kind);
    assert.equal(new Set(at.state().writes).size, 10, kind);
  }
});

test('a manual run does not take a refused lookup for a missing release either', opts, t => {
  const at = setup(t);
  at.change(state => { state.refuse.list = 5; });
  assert.notEqual(at.publish({ AFTER_MERGE: 'false' }).status, 0);
  assert.deepEqual(at.state().writes, []);
  assert.equal(at.remoteTag(), '');
  assert.equal(at.publish({ AFTER_MERGE: 'false' }).status, 0);
  assertPublished(at);
  // Now it is public, and a second manual run sees that.
  const { writes } = at.state();
  const second = at.publish({ AFTER_MERGE: 'false' });
  assert.equal(second.status, 0, second.error);
  assert.deepEqual(at.state().writes, writes);
});

test('an answer that is not a list of releases does not pass for "there is none"', opts, t => {
  const at = setup(t);
  for (const list of ['', '{}', 'null', '{"message":"Not Found"}', '[]{"message":"refused"}', '[{"tag_name":']) {
    at.change(state => { state.list = list; });
    assert.notEqual(at.publish().status, 0, list);
    assert.deepEqual(at.state().writes, [], list);
    assert.equal(at.remoteTag(), '', list);
  }
});

test('a version that main takes back while the job waits for GitHub is not published', opts, t => {
  for (const kind of ['ls-remote', 'list', 'pushed tag', 'id']) {
    const at = setup(t);
    const back = at.merge('9.9.8');
    at.git('push', '-q', '-f', 'origin', at.commit + ':refs/heads/main');
    at.git('reset', '-q', '--hard', at.commit);
    at.change(state => { state.refuse[kind] = 1; });
    const result = at.publish({ ON_SLEEP: `${at.real} push -q origin ${back}:refs/heads/main` });
    assert.deepEqual(result.sleeps, [5], kind);
    assert.match(result.error, /main did not stay at 9\.9\.9/, kind);
    assert.ok(at.state().releases.every(release => release.draft), kind);
    // The tag was already there before the last two.
    assert.equal(at.remoteTag(), ['pushed tag', 'id'].includes(kind) ? at.object : '', kind);
  }
});

test('files that change while the job waits for its last look at main are not published', opts, t => {
  const at = setup(t);
  assert.notEqual(at.publish({ STOP_AT: 'publish' }).status, 0);
  at.change(state => { state.refuse.fetch = [false, true]; });
  const result = at.publish({ ON_SLEEP: `sed -i 's/"digest":"sha256:[0-9a-f]*"/"digest":"sha256:0"/' "$STATE"` });
  assert.deepEqual(result.sleeps, [5]);
  assert.notEqual(result.status, 0);
  assert.equal(at.state().releases[0].draft, true);
});

test('a run that is started again after main went on writes nothing more', opts, t => {
  const at = setup(t);
  assert.notEqual(at.publish({ STOP_AT: 'upload RELEASE.json' }).status, 0);
  const { writes } = at.state();
  at.merge('9.9.10');
  at.git('reset', '-q', '--hard', at.commit);
  assert.match(at.publish().error, /main did not stay/);
  assert.deepEqual(at.state().writes, writes);
  // Neither does a main that no longer has the commit at all.
  at.git('push', '-q', '-f', 'origin', at.git('commit-tree', '-m', 'example', 'HEAD^{tree}') + ':refs/heads/main');
  assert.match(at.publish().error, /no longer in main/);
  assert.deepEqual(at.state().writes, writes);
});

test('a write whose answer was lost is not made again', opts, t => {
  const lost = setup(t);
  assert.notEqual(lost.publish({ LOSE_AT: 'tag' }).status, 0);
  assert.equal(lost.remoteTag(), lost.object);
  assert.equal(lost.publish().status, 0);
  assertPublished(lost);
  assert.equal(count(lost.state().asked, 'git push'), 1);
  for (const name of ['draft', 'upload provenance.json', 'publish']) {
    const at = setup(t);
    assert.notEqual(at.publish({ LOSE_AT: name }).status, 0, name);
    assert.equal(count(at.state().writes, name), 1, name);
    const again = at.publish();
    assert.equal(again.status, 0, name + again.error);
    assertPublished(at);
    assert.equal(at.state().writes.length, 10, name);
  }
});

test('the job that chooses the bundle asks again, and never takes a refusal for "nothing to publish"', opts, t => {
  const text = fs.readFileSync(path.join(__dirname, '../.github/workflows/publish-release.yml'), 'utf8').replaceAll('\r', '');
  const step = /\n {8}id: choose\n[^]*?\n {8}run: \|\n([^]*?)\n {2}[a-z]/.exec(text)[1].replace(/^ {10}/gm, '');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-choose-'));
  t.after(() => fs.rmSync(dir, { force: true, recursive: true }));
  const choose = (refusals, total) => {
    const output = path.join(dir, 'output');
    fs.writeFileSync(output, '');
    const result = spawnSync('bash', ['-c', `tries=0
gh() { echo "$*" >> tries; if (( $(wc -l < tries) <= ${refusals} )); then echo '{"status":"403"}'; return 1; fi; echo ${total}; }
sleep() { :; }
rm -f tries
${step}`], { cwd: dir, encoding: 'utf8', env: { ...process.env, COMMIT: 'a'.repeat(40), RUN: '5', GITHUB_EVENT_NAME: 'workflow_run',
      GITHUB_REPOSITORY: repo, GITHUB_OUTPUT: output } });
    return [result.status === 0, fs.readFileSync(output, 'utf8'), fs.readFileSync(path.join(dir, 'tries'), 'utf8').split('\n').length - 1];
  };
  const chosen = `commit=${'a'.repeat(40)}\nrun=5\n`;
  assert.deepEqual(choose(0, 1), [true, chosen, 1]);
  assert.deepEqual(choose(4, 1), [true, chosen, 5]);
  assert.deepEqual(choose(4, 0), [true, '', 5]);
  assert.deepEqual(choose(9, 1), [false, '', 5]);
});
