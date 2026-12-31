#!/usr/bin/env node
'use strict';

// Used only by the release workflows on main. See docs/release-signing.md.
//   decide   says whether the pushed commit is a new version. It reads Git and writes nothing.
//   restart  starts the jobs of a release run again that never got a machine from GitHub.
const fs = require('node:fs');
const { execFileSync } = require('node:child_process');

const repo = 'Technoetic/node-pg-defense';
const releaseFile = '.github/workflows/publish-release.yml';
const maxAttempts = 12;

const parse = version => {
  const match = /^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$/.exec(version);
  if (!match) throw Error('Not a stable version: ' + JSON.stringify(version));
  return match.slice(1).map(Number);
};
const isHigher = (a, b) => {
  const [x, y] = [parse(a), parse(b)];
  const at = x.findIndex((part, index) => part !== y[index]);
  return at !== -1 && x[at] > y[at];
};

// Returns { release, reason }. A state that must not be released quietly is an error.
function decide({ before, commit, git }) {
  for (const id of [before, commit]) {
    if (!/^[0-9a-f]{40}$/.test(id || '') || /^0+$/.test(id)) throw Error('Expected the full commits before and after the push');
  }
  git('merge-base', '--is-ancestor', before, commit);
  const versionAt = id => JSON.parse(git('show', id + ':package.json')).version;
  const version = versionAt(commit);
  const previous = versionAt(before);
  parse(version);
  if (version === previous) return { release: false, reason: `The version is still ${version}` };
  const tags = git('tag', '--list', 'v*').split('\n').map(tag => tag.slice(1)).filter(tag => /^\d+\.\d+\.\d+$/.test(tag));
  if (tags.includes(version)) return { release: false, reason: `v${version} already has its tag` };
  for (const older of [previous, ...tags]) {
    if (!isHigher(version, older)) throw Error(`${version} is not higher than ${older}`);
  }
  const notes = git('show', `${commit}:docs/releases/v${version}.md`);
  if (!notes.startsWith(`# Node PG Defense v${version}\n`) || notes.trim().split('\n').length < 3) {
    throw Error(`docs/releases/v${version}.md has no release notes for this version`);
  }
  return { release: true, reason: `${version} follows ${previous}` };
}

// GitHub cancels a job that waited in vain for a machine. It has no runner and no steps, and an annotation says so.
// A job that ran, or that a person cancelled, is not one of these.
async function neverStarted(get, job) {
  if (job.conclusion !== 'cancelled' || job.runner_id || job.runner_name || job.steps?.length) return false;
  const notes = await get(`/check-runs/${job.id}/annotations?per_page=100`);
  return notes && notes.some(({ message }) => /^The job was not acquired by Runner\b/.test(message));
}

async function restart({ call, run, sleep, log = console.log, pause = 30000, limit = 5 * 3600000, now = Date.now }) {
  if (!/^[1-9]\d{0,15}$/.test(run || '')) throw Error('Invalid run ID');
  const end = now() + limit;
  let asked = 0;
  let seen = 0;
  const get = async path => {
    try {
      return await call('GET', path);
    } catch (error) {
      if (error.refused) throw error;
      log(error.message);
      return null;
    }
  };
  for (; now() < end; await sleep(pause)) {
    const found = await get(`/actions/runs/${run}`);
    if (!found) continue; // GitHub does not answer for now.
    if (found.path !== releaseFile || found.event !== 'workflow_run' || found.head_branch !== 'main' ||
        found.head_repository?.full_name !== repo) throw Error('Not a release run started by a merge');
    // Right after a restart GitHub may still show the attempt before it.
    if (found.status !== 'completed') continue;
    // After ten looks at the same attempt the request is taken for lost.
    if (found.run_attempt <= asked && ++seen < 10) continue;
    if (found.conclusion === 'success') return log('The release run passed');
    const list = await get(`/actions/runs/${run}/jobs?filter=latest&per_page=100`);
    if (!list) continue;
    const { total_count: total, jobs } = list;
    if (jobs.length !== total) throw Error(`GitHub listed ${jobs.length} of ${total} jobs`);
    // The jobs behind one that did not pass are skipped, and start again with it.
    const failed = jobs.filter(job => !['success', 'skipped'].includes(job.conclusion));
    const idle = await Promise.all(failed.map(job => neverStarted(get, job)));
    if (idle.includes(null)) continue;
    if (!failed.length || idle.includes(false)) {
      const names = failed.filter((job, index) => !idle[index]).map(job => job.name).join(', ');
      throw Error(`The release run ended as ${found.conclusion} (${names || 'no failed job'}). Read its log before running it again.`);
    }
    const names = failed.map(job => job.name).join(', ');
    if (found.run_attempt >= maxAttempts) throw Error(`No machine for ${names} in ${found.run_attempt} attempts`);
    log(`Attempt ${found.run_attempt}: GitHub had no machine for ${names}. Starting again.`);
    asked = found.run_attempt;
    seen = 0;
    try {
      await call('POST', `/actions/runs/${run}/rerun-failed-jobs`);
    } catch (error) {
      if (error.refused) throw error;
      // Only the answer may be lost. The next looks show whether the attempt has begun.
      log(error.message);
    }
  }
  throw Error('The release run has not finished in time');
}

const wait = time => new Promise(resolve => setTimeout(resolve, time));

async function github(method, path, pause = 5000) {
  for (let tries = 1; ; tries++) {
    let problem;
    try {
      const response = await fetch(`https://api.github.com/repos/${repo}${path}`, {
        method,
        headers: {
          accept: 'application/vnd.github+json',
          authorization: 'Bearer ' + process.env.GH_TOKEN,
          'user-agent': 'node-pg-defense-release',
          'x-github-api-version': '2022-11-28',
        },
        signal: AbortSignal.timeout(30000),
      });
      if (response.ok) return method === 'GET' ? await response.json() : null;
      problem = Error(`${method} ${path}: HTTP ${response.status}`);
      // GitHub also answers 403 when it only wants fewer requests for a while.
      const limited = response.status === 429 || (response.status === 403 && (response.headers.has('retry-after') ||
        response.headers.get('x-ratelimit-remaining') === '0' || /rate limit/i.test(await response.text())));
      problem.refused = response.status < 500 && !limited;
    } catch (error) {
      problem = Error(`${method} ${path}: ${error.message}`);
    }
    // A restart whose answer was lost may have been made, so it is not asked for again here.
    if (method !== 'GET' || problem.refused || tries >= 5) throw problem;
    await wait(pause * tries);
  }
}

async function main([command]) {
  if (command === 'decide') {
    const git = (...args) => execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    const { release, reason } = decide({ before: process.env.BEFORE, commit: process.env.GITHUB_SHA, git });
    console.log(`${release ? 'Release' : 'No release'}: ${reason}`);
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `release=${release}\n`);
  } else if (command === 'restart') {
    await restart({ call: github, run: process.env.RELEASE_RUN, sleep: wait });
  } else {
    throw Error('Expected decide or restart');
  }
}

if (require.main === module) {
  main(process.argv.slice(2)).catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
module.exports = { decide, github, maxAttempts, restart };
