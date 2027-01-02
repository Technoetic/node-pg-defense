'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { runDefense } = require('../scripts/pg-defense.cjs');
const { inspectAdvisories } = require('../lib/advisories.cjs');

function findings(data, name = 'package.json') {
  return inspectAdvisories(typeof data === 'string' ? data : JSON.stringify(data), name)
    .filter(f => f.control === '30' && f.message.includes('CVE-2022-25852'));
}

for (const [pkg, older, fixed] of [['pg-native', '3.0.0', '3.0.1'], ['libpq', '1.8.9', '1.8.10']]) {
  test('CVE-2022-25852: npm ' + pkg + ' accepts the fixed boundary and avoids guesses', () => {
    for (const version of [older, fixed + '-rc.1', '0.1.0']) {
      const rows = findings({ optionalDependencies: { [pkg]: version } });
      assert.equal(rows.length, 1);
      assert.ok(rows[0].message.includes(pkg) && rows[0].message.includes(fixed));
      assert.match(rows[0].message, /npm/);
    }
    for (const version of [fixed, '4.0.0', '^' + older, 'latest', 'workspace:*']) {
      assert.deepEqual(findings({ dependencies: { [pkg]: version } }), []);
    }
  });

  test('CVE-2022-25852: npm, pnpm, and Yarn pinned records for ' + pkg, () => {
    for (const [version, count] of [[older, 1], [fixed, 0]]) {
      const packages = { ['node_modules/wrapper/node_modules/' + pkg]: { version } };
      for (const file of ['package-lock.json', 'npm-shrinkwrap.json']) {
        assert.equal(findings({ packages }, file).length, count, file);
      }
      assert.equal(findings("lockfileVersion: '9.0'\npackages:\n  " + pkg + '@' + version + ":\n    resolution: {}\n", 'pnpm-lock.yaml').length, count);
      assert.equal(findings('"' + pkg + '@^1":\n  version "' + version + '"\n', 'yarn.lock').length, count);
    }
  });
}

test('CVE-2022-25852: independent npm components, no system libpq or unrelated packages', () => {
  assert.equal(findings({ dependencies: { 'pg-native': '3.0.0', libpq: '1.8.9' } }).length, 2);
  assert.equal(findings({ dependencies: { 'pg-native': '3.0.1', libpq: '1.8.9' } }).length, 1);
  assert.deepEqual(findings({ dependencies: { pg: '8.22.0', 'pg-pool': '1.0.0', '@example/libpq': '1.0.0' } }), []);
  assert.deepEqual(findings('FROM postgres:17\nRUN apt-get install libpq-dev\n', 'Dockerfile'), []);
});

test('checking a project that only names the npm libpq binding never enables automatic pg edits', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-libpq-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const manifest = path.join(root, 'package.json');
  const js = path.join(root, 'app.js');
  fs.writeFileSync(js, "'use strict';\n");
  for (const [version, count] of [['1.8.9', 1], ['1.8.10', 0]]) {
    fs.writeFileSync(manifest, JSON.stringify({ dependencies: { libpq: version } }));
    const r = runDefense('check', root);
    assert.equal(r.stack, 'libpq');
    assert.equal(r.driverEligibleForAutomaticEdit, false);
    assert.equal(r.findings.filter(f => f.message.includes('CVE-2022-25852')).length, count);
  }
  fs.writeFileSync(manifest, JSON.stringify({ dependencies: { libpq: 'npm:other@1.8.9' } }));
  assert.throws(() => runDefense('check', root), { code: 'MISSING_PG_EVIDENCE' });
});
