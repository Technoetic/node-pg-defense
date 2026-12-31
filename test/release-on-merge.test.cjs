'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { decide, github, maxAttempts, restart } = require('../scripts/release-on-merge.cjs');

const root = path.join(__dirname, '..');
const read = name => fs.readFileSync(path.join(root, name), 'utf8').replaceAll('\r', '');
const { version } = require('../package.json');

function repository(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-merge-'));
  t.after(() => fs.rmSync(dir, { force: true, recursive: true, maxRetries: 5 }));
  const git = (...args) => execFileSync('git', ['-c', 'user.name=example', '-c', 'user.email=example@example.com',
    '-c', 'commit.gpgsign=false', '-c', 'tag.gpgsign=false', '-c', 'core.autocrlf=false', ...args],
  { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  git('init', '-q', '-b', 'main');
  const commit = (number, files = {}) => {
    const all = { 'package.json': JSON.stringify({ version: number }), ...files };
    for (const [name, text] of Object.entries(all)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), text);
    }
    git('add', '-A');
    git('commit', '-q', '--allow-empty', '-m', 'example');
    return git('rev-parse', 'HEAD').trim();
  };
  return { dir, git, commit };
}
const notes = number => ({ [`docs/releases/v${number}.md`]: `# Node PG Defense v${number}\n\nExample.\n` });

test('this version has release notes and a place in the change log', () => {
  assert.match(read(`docs/releases/v${version}.md`), new RegExp(`^# Node PG Defense v${version.replaceAll('.', '\\.')}\n\n\\S`));
  assert.ok(read('CHANGELOG.md').includes(`\n## [${version}](https://github.com/Technoetic/node-pg-defense/releases/tag/v${version}) · `));
});

test('only a merge that raises the version is released', t => {
  const { git, commit } = repository(t);
  const first = commit('0.9.0', notes('0.9.0'));
  git('tag', 'v0.9.0');
  const same = commit('0.9.0', { 'src/a.js': '1' });
  assert.equal(decide({ before: first, commit: same, git }).release, false);
  const raised = commit('0.10.0', notes('0.10.0'));
  assert.equal(decide({ before: same, commit: raised, git }).release, true);
  // The next merge does not release a version that an earlier merge raised and that has no tag yet.
  const next = commit('0.10.0', { 'src/a.js': '2' });
  assert.equal(decide({ before: raised, commit: next, git }).release, false);
  git('tag', '-m', 'signed', 'v0.10.0', raised);
  assert.equal(decide({ before: same, commit: raised, git }).release, false);
  // Going back to a published version releases nothing.
  const back = commit('0.9.0');
  assert.equal(decide({ before: next, commit: back, git }).release, false);
});

test('a merge that must not be released quietly stops with an error', t => {
  const { git, commit } = repository(t);
  const first = commit('0.9.0');
  git('tag', 'v0.9.0');
  const cases = [
    ['0.8.9', notes('0.8.9'), /not higher than 0\.9\.0/],
    ['0.9.1', { 'docs/releases/v0.9.1.md': 'Node PG Defense\n\nExample.\n' }, /no release notes/],
    ['0.10.0', {}, /v0\.10\.0/],
    ['0.11.0', { 'docs/releases/v0.11.0.md': '# Node PG Defense v0.10.0\n\nExample.\n' }, /no release notes/],
    ['0.12.0', { 'docs/releases/v0.12.0.md': '# Node PG Defense v0.12.0\n' }, /no release notes/],
    ['1.0.0-rc.1', notes('1.0.0-rc.1'), /Not a stable version/],
    ['1.0.0\nrelease=true', {}, /Not a stable version/],
  ];
  for (const [number, files, message] of cases) {
    const at = commit(number, files);
    assert.throws(() => decide({ before: first, commit: at, git }), message, number);
    git('reset', '-q', '--hard', first);
  }
  const raised = commit('0.10.0', notes('0.10.0'));
  assert.throws(() => decide({ before: '0'.repeat(40), commit: raised, git }), /full commits/);
  assert.throws(() => decide({ before: undefined, commit: raised, git }), /full commits/);
  assert.throws(() => decide({ before: raised, commit: first, git }));
  git('tag', 'v0.20.0');
  assert.throws(() => decide({ before: first, commit: raised, git }), /not higher than 0\.20\.0/);
});

const lost = 'The job was not acquired by Runner of type hosted even after multiple attempts';
const idleJob = { id: 7, name: 'verify / test (macos-latest, 24)', conclusion: 'cancelled', runner_id: 0, runner_name: '', steps: [] };
const passed = { id: 1, name: 'preflight', conclusion: 'success' };
const waiting = { id: 9, name: 'publish', conclusion: 'skipped' };

// attempts[n] holds the jobs of attempt n + 1. GitHub shows the old attempt once more after a restart.
async function play(attempts, { change = {}, messages = [lost], stale = 0, answer = () => true, outage = () => null } = {}) {
  let looks = 0;
  let attempt = 1;
  let shown = 1;
  let old = 0;
  const posts = [];
  const lines = [];
  const call = async (method, address) => {
    if (method === 'POST') {
      posts.push(address);
      // The request arrives (true), arrives without an answer ('late') or gets lost ('lost').
      const how = answer(posts.length);
      if (how !== 'lost') {
        attempt++;
        old = stale;
      }
      if (how !== true) throw how instanceof Error ? how : Error('HTTP 502');
      return null;
    }
    const problem = outage(++looks);
    if (problem) throw problem;
    if (address.includes('/annotations')) return messages.map(message => ({ message }));
    if (address.includes('/jobs')) return { total_count: attempts[shown - 1].length, jobs: attempts[shown - 1] };
    shown = old-- > 0 ? shown : attempt;
    const ok = attempts[shown - 1].every(job => job.conclusion === 'success');
    return { path: '.github/workflows/publish-release.yml', event: 'workflow_run', head_branch: 'main', status: 'completed',
      head_repository: { full_name: 'Technoetic/node-pg-defense' }, run_attempt: shown, conclusion: ok ? 'success' : 'failure', ...change };
  };
  let clock = 0;
  const error = await restart({ call, run: '42', sleep: async time => { clock += time; }, now: () => clock, log: line => lines.push(line) })
    .then(() => null, problem => problem.message);
  return { error, posts, lines };
}

test('jobs that never got a machine start again until they pass', async () => {
  const done = [passed, { ...idleJob, conclusion: 'success' }, { ...waiting, conclusion: 'success' }];
  const idle = [passed, idleJob, waiting];
  const result = await play([idle, idle, done], { stale: 2 });
  assert.equal(result.error, null);
  assert.deepEqual(result.posts, Array(2).fill('/actions/runs/42/rerun-failed-jobs'));
  assert.deepEqual((await play([done])).posts, []);
  // A request whose answer was lost is asked for again only if no new attempt shows up.
  const late = await play([idle, done], { stale: 2, answer: () => 'late' });
  assert.deepEqual([late.error, late.posts.length], [null, 1]);
  const again = await play([idle, done], { answer: n => n > 1 || 'lost' });
  assert.deepEqual([again.error, again.posts.length], [null, 2]);
  // GitHub does not answer three times: for the run, for its jobs and for the annotation.
  const quiet = await play([idle, done], { outage: n => [1, 3, 6].includes(n) && Error('HTTP 502') });
  assert.deepEqual([quiet.error, quiet.posts.length], [null, 1]);
  const closed = await play([idle, done], { outage: () => Object.assign(Error('HTTP 404'), { refused: true }) });
  assert.deepEqual([closed.error, closed.posts.length], ['HTTP 404', 0]);
  const refused = await play([idle, done], { answer: () => Object.assign(Error('HTTP 403'), { refused: true }) });
  assert.deepEqual([refused.error, refused.posts.length], ['HTTP 403', 1]);
});

test('GitHub is asked again only for reading, and only after a passing problem', async t => {
  const real = global.fetch;
  t.after(() => { global.fetch = real; });
  const ask = async (method, statuses) => {
    let calls = 0;
    global.fetch = async () => {
      const [status, headers, message = ''] = [statuses[Math.min(calls++, statuses.length - 1)]].flat();
      if (!status) throw Error('no connection');
      return new Response(JSON.stringify({ message }), { status, headers });
    };
    return github(method, '/example', 0).then(() => ['ok', calls], error => [Boolean(error.refused), calls]);
  };
  assert.deepEqual(await ask('GET', [502, 429, 0, 200]), ['ok', 4]);
  assert.deepEqual(await ask('GET', [500]), [false, 5]);
  assert.deepEqual(await ask('GET', [404]), [true, 1]);
  assert.deepEqual(await ask('POST', [502]), [false, 1]);
  assert.deepEqual(await ask('POST', [403]), [true, 1]);
  assert.deepEqual(await ask('POST', [201]), ['ok', 1]);
  // GitHub also answers 403 when it only wants fewer requests for a while. A lack of permission does not pass.
  const limits = [[403, { 'retry-after': '60' }], [403, { 'x-ratelimit-remaining': '0' }], [403, {}, 'You have exceeded a secondary rate limit.']];
  assert.deepEqual(await ask('GET', [...limits, 200]), ['ok', 4]);
  for (const limit of limits) assert.deepEqual(await ask('POST', [limit]), [false, 1]);
  assert.deepEqual(await ask('GET', [[403, { 'x-ratelimit-remaining': '4000' }, 'Resource not accessible by integration']]), [true, 1]);
});

test('a job that ran, or that a person cancelled, is not started again', async () => {
  for (const [job, messages] of [
    [{ ...idleJob, conclusion: 'failure' }, [lost]],
    [{ ...idleJob, runner_id: 3, runner_name: 'GitHub Actions 3' }, [lost]],
    [{ ...idleJob, steps: [{ name: 'Set up job' }] }, [lost]],
    [idleJob, ['The run was canceled by @example.']],
    [idleJob, []],
  ]) {
    const { error, posts } = await play([[passed, job, waiting]], { messages });
    assert.match(error, /ended as failure \(verify/);
    assert.deepEqual(posts, []);
  }
  // One real failure is enough to leave the run alone.
  const mixed = await play([[passed, idleJob, { id: 8, name: 'hosts', conclusion: 'failure', runner_id: 5, steps: [{}] }]]);
  assert.match(mixed.error, /\(hosts\)/);
  assert.deepEqual(mixed.posts, []);
});

test('restarts end, and only the release run after a merge is touched', async () => {
  const endless = await play(Array(maxAttempts + 5).fill([passed, idleJob, waiting]));
  assert.equal(endless.posts.length, maxAttempts - 1);
  assert.match(endless.error, /No machine/);
  assert.match((await play([[idleJob]], { change: { status: 'in_progress' } })).error, /not finished in time/);
  for (const change of [{ path: '.github/workflows/verify.yml' }, { event: 'workflow_dispatch' }, { head_branch: 'other' },
    { head_repository: { full_name: 'example/node-pg-defense' } }]) {
    const { error, posts } = await play([[passed, idleJob]], { change });
    assert.match(error, /Not a release run/);
    assert.deepEqual(posts, []);
  }
  await assert.rejects(restart({ run: '1/../2' }), /Invalid run ID/);
});

test('signing, publishing and restarting keep separate permissions, and none runs for a pull request', () => {
  const names = ['release.yml', 'publish-release.yml', 'restart-release.yml'];
  const [sign, publish, again] = names.map(name => read('.github/workflows/' + name));
  for (const text of [sign, publish, again]) {
    assert.match(text, /^permissions: \{\}$/m);
    assert.doesNotMatch(text, /pull_request/);
  }
  const writes = text => [...text.matchAll(/^ +([a-z-]+): write\b/gm)].map(match => match[1]);
  assert.deepEqual(writes(sign), ['id-token', 'attestations']);
  assert.deepEqual(writes(publish), ['contents']);
  assert.deepEqual(writes(again), ['actions']);
  assert.match(sign, /\n {2}push:\n {4}branches: \[main\]\n {4}paths: \[package\.json\]\n/);
  assert.match(publish, /\n {4}needs: \[preflight, verify, typescript, hosts, rls\]\n/);
  assert.ok(publish.includes(`workflows: [${/^name: (.*)$/m.exec(sign)[1]}]`));
  assert.ok(again.includes(`workflows: [${/^name: (.*)$/m.exec(publish)[1]}]`));
});

test('a download that GitHub refuses for a moment does not fail a job that a release needs', () => {
  for (const name of fs.readdirSync(path.join(root, '.github/workflows'))) {
    for (const [line] of read('.github/workflows/' + name).matchAll(/^.*\bcurl .*$/gm)) assert.match(line, / --retry 5 --retry-all-errors /, name);
  }
});

// What decides whether a merge publishes. A change here needs the same care as a change of the scripts.
test('the conditions of the release jobs stay as reviewed', () => {
  const conditions = name => {
    const jobs = read('.github/workflows/' + name).split(/^jobs:$/m)[1].split(/^ {2}(?=[a-z]+:$)/m).slice(1);
    return Object.fromEntries(jobs.map(job => [/^[a-z]+/.exec(job)[0],
      /^ {4}if: (?:>-\n)?([^]*?)\n {4}[a-z-]+:/m.exec(job)?.[1].replace(/\s+/g, ' ').trim()]));
  };
  const main = "github.repository == 'Technoetic/node-pg-defense' && github.ref == 'refs/heads/main'";
  assert.deepEqual(conditions('release.yml'), {
    decide: `${main} && github.event_name == 'push'`,
    bundle: `!cancelled() && ${main} && (github.event_name == 'workflow_dispatch' || ` +
      "(needs.decide.result == 'success' && needs.decide.outputs.release == 'true'))",
  });
  assert.deepEqual(conditions('publish-release.yml'), {
    source: `${main} && (github.event_name == 'workflow_dispatch' || (github.event.workflow_run.event == 'push' && ` +
      "github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.head_repository.full_name == github.repository))",
    preflight: `needs.source.outputs.commit != '' && ${main}`,
    verify: undefined,
    typescript: undefined,
    hosts: undefined,
    rls: undefined,
    publish: `(github.event_name == 'workflow_run' || inputs.publish) && ${main}`,
  });
  assert.deepEqual(conditions('restart-release.yml'), {
    restart: "github.repository == 'Technoetic/node-pg-defense' && github.event.workflow_run.event == 'workflow_run' && " +
      "github.event.workflow_run.conclusion != 'success' && github.event.workflow_run.conclusion != 'skipped'",
  });
  const publish = read('.github/workflows/publish-release.yml');
  assert.ok(publish.includes("\n          AFTER_MERGE: ${{ github.event_name == 'workflow_run' }}\n"));
  assert.ok(publish.replace(/\s+/g, ' ').includes("group: >- ${{ github.event_name == 'workflow_run' && " +
    "(github.event.workflow_run.event != 'push' || github.event.workflow_run.conclusion != 'success') && " +
    "format('npd-nothing-{0}', github.run_id) || 'npd-explicit-release' }} cancel-in-progress: false"));
});
