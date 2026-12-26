'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { scanInvisibleUnicode } = require('../lib/unicode.cjs');
const { assessControls } = require('../lib/controls.cjs');
const { analyzeSource } = require('../lib/refactor.cjs');
const { parseOptions, sample, applyEdits } = require('../scripts/verify-postgres.cjs');
const { runParityChecks } = require('../scripts/check-doc-parity.cjs');

const root = path.resolve(__dirname, '..');

test('the vendored parsers match the SHA-256 recorded in vendor/README.md', () => {
  const readme = fs.readFileSync(path.join(root, 'vendor', 'README.md'), 'utf8');
  const bundled = { 'acorn.cjs': 'ACORN-LICENSE', 'babel-parser.cjs': 'BABEL-PARSER-LICENSE' };
  for (const [file, licenseFile] of Object.entries(bundled)) {
    const section = readme.slice(readme.indexOf('`' + file + '` is the unmodified'));
    const match = section.match(/Bundled file SHA-256 `([a-f0-9]{64})`/);
    assert.ok(match, 'vendor/README.md must declare a 64-hex SHA-256 digest of ' + file);
    const actual = crypto
      .createHash('sha256')
      .update(fs.readFileSync(path.join(root, 'vendor', file)))
      .digest('hex');
    assert.equal(actual, match[1], file);
    const license = fs.readFileSync(path.join(root, 'vendor', licenseFile), 'utf8');
    assert.ok(license.length > 100 && /MIT/i.test(license), licenseFile);
  }
  const files = fs.readdirSync(path.join(root, 'vendor'), { withFileTypes: true }).filter((entry) => entry.isFile()).map((entry) => entry.name);
  assert.deepEqual(files.sort(), ['README.md', ...Object.entries(bundled).flat()].sort());
});

test('repository text files contain zero Trojan Source Bidi or dangerous invisible Unicode controls', () => {
  const textExt = /\.(?:[cm]?js|json|md|yml|yaml|svg|txt)$/i;
  const ignoreDirs = new Set(['.git', 'node_modules', '.node-pg-defense']);
  const hits = [];

  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      assert.equal(entry.isSymbolicLink(), false, 'unexpected symlink: ' + entry.name);
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!ignoreDirs.has(entry.name)) walk(full);
        continue;
      }
      if (!entry.isFile()) continue;
      if (!textExt.test(entry.name) && !/(?:^|-)LICENSE$/.test(entry.name)) continue;
      const rel = path.relative(root, full).replace(/\\/g, '/');
      if (rel === 'vendor/acorn.cjs' || rel === 'vendor/babel-parser.cjs') continue;
      const content = fs.readFileSync(full, 'utf8');
      const found = scanInvisibleUnicode(content);
      if (found.length) hits.push({ file: rel, lines: found.map((h) => h.line) });
    }
  }

  walk(root);
  assert.deepEqual(hits, []);
});

test('manifests, release badge, README and package tree membership stay aligned with zero runtime dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.optionalDependencies, undefined);
  assert.equal(pkg.peerDependencies, undefined);

  const manifests = [
    pkg.version,
    JSON.parse(fs.readFileSync(path.join(root, 'plugin.json'), 'utf8')).version,
    JSON.parse(fs.readFileSync(path.join(root, '.claude-plugin', 'plugin.json'), 'utf8')).version,
    JSON.parse(fs.readFileSync(path.join(root, '.codex-plugin', 'plugin.json'), 'utf8')).version,
    JSON.parse(fs.readFileSync(path.join(root, '.claude-plugin', 'marketplace.json'), 'utf8'))
      .plugins[0].version,
  ];
  assert.equal(new Set(manifests).size, 1, 'all manifests must share one version');
  const version = pkg.version;

  const badge = fs.readFileSync(path.join(root, 'docs', 'art', 'badge-release.svg'), 'utf8');
  assert.ok(badge.includes('v' + version), 'release badge must match package version');
  for (const name of ['README.md', 'README.en.md']) {
    const readme = fs.readFileSync(path.join(root, name), 'utf8');
    assert.ok(readme.includes('releases/tag/v' + version), name + ' badge link must match version');
    assert.ok(readme.includes('--branch v' + version), name + ' clone command must match version');
    // The sample report names the version that printed it.
    assert.ok(readme.includes('node-pg-defense ' + version + ' check'), name + ' sample report must match version');
  }
  assert.ok(fs.existsSync(path.join(root, 'SECURITY.md')));

  const expectedRootEntries = new Set([
    '.agents',
    '.claude-plugin',
    '.codex-plugin',
    '.git',
    '.gitattributes',
    '.github',
    '.gitignore',
    'CHANGELOG.md',
    'CONTRIBUTING.md',
    'LICENSE',
    'README.en.md',
    'README.md',
    'SECURITY.md',
    'docs',
    'lib',
    'package.json',
    'plugin.json',
    'scripts',
    'skills',
    'test',
    'vendor',
  ]);
  const actualRootEntries = fs
    .readdirSync(root)
    .filter((name) => name !== 'node_modules' && name !== '.DS_Store');
  for (const name of actualRootEntries) {
    assert.ok(expectedRootEntries.has(name), 'unexpected root entry: ' + name);
  }
});

test('CLI runs cleanly from an unrelated current working directory (relocated-CWD portability)', (t) => {
  const app = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-portability-app-'));
  const foreignCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'npd-portability-cwd-'));
  t.after(() => {
    fs.rmSync(app, { recursive: true, force: true });
    fs.rmSync(foreignCwd, { recursive: true, force: true });
  });
  fs.writeFileSync(
    path.join(app, 'package.json'),
    JSON.stringify({ name: 'relocated-fixture', dependencies: { pg: '8' } }),
  );
  fs.writeFileSync(
    path.join(app, 'query.cjs'),
    "const { Pool } = require('pg');\nconst db = new Pool();\nexports.find = id => db.query(`SELECT id FROM items WHERE id = '${id}'`);\n",
  );
  const cli = path.join(root, 'scripts', 'pg-defense.cjs');
  const res = spawnSync(process.execPath, [cli, 'check', '--project', app, '--json'], {
    cwd: foreignCwd,
    encoding: 'utf8',
  });
  assert.equal(res.status, 0, res.stderr);
  const data = JSON.parse(res.stdout);
  assert.equal(data.controls.length, 73);
  assert.equal(data.summary.plannedEdits, 1);
  assert.equal(fs.existsSync(path.join(foreignCwd, '.node-pg-defense')), false);
});

test('verify-postgres fixture rewrites all 3 queries idempotently and rejects unsafe connection URLs', () => {
  const initial = analyzeSource(sample, 'fixture.cjs');
  assert.equal(initial.edits.length, 3);
  const rewritten = applyEdits(sample, initial.edits);
  assert.equal(analyzeSource(rewritten, 'fixture.cjs').edits.length, 0);

  const parsed = parseOptions(['--disposable', 'postgres://fixture@127.0.0.1:5432/fixture']);
  assert.equal(parsed.connection.host, '127.0.0.1');
  assert.equal(parsed.connection.port, 5432);

  for (const bad of [
    ['--disposable', 'postgres://fixture@example.com:5432/fixture'],
    ['--disposable', 'postgres://fixture:secret@127.0.0.1:5432/fixture'],
    ['--disposable', 'postgres://fixture@127.0.0.1:5432/fixture?sslmode=disable'],
    ['--disposable', 'postgres://fixture@127.0.0.1:5432/fixture', '--pg-module', './pg'],
  ]) {
    assert.throws(() => parseOptions(bad));
  }
});

test('none of the 73 controls echo source literals into report JSON (zero-leakage sweep)', () => {
  const examples = [
    ['01', 'db.ts', 'client.query(text)'],
    ['02', 'db.ts', 'const options = {name: "report", text: sql};'],
    ['03', 'pgbouncer.ini', 'pool_mode = transaction'],
    ['04', 'repo.ts', 'const base = repository.createQueryBuilder();'],
    ['05', 'report.sql', '-- @name FindInvoices'],
    ['06', 'repo.ts', 'const part = Prisma.raw(fixedFragment);'],
    ['07', 'input.ts', 'const fields = z.strictObject({});'],
    ['08', 'input.ts', 'const value = form.safeParse(input);'],
    ['09', 'input.ts', 'const pageSize = 20;'],
    ['10', 'find.sql', 'SELECT id FROM invoices ORDER BY id'],
    ['11', 'find.sql', 'SELECT id FROM invoices WHERE id = ANY($1::uuid[])'],
    ['12', 'search.sql', 'SELECT id FROM products WHERE name ILIKE $1'],
    ['13', 'search.sql', 'SELECT jsonb_path_exists(document, query, vars)'],
    ['14', 'search.sql', 'SELECT plainto_tsquery($1)'],
    ['15', 'repo.ts', 'const text = "SELECT set_config($1, $2, true)";'],
    ['16', 'function.sql', 'LANGUAGE plpgsql'],
    ['17', 'role.sql', 'CREATE ROLE runtime_user'],
    ['18', 'role.sql', 'GRANT SELECT ON invoices TO runtime_user'],
    ['19', 'table.sql', 'ALTER TABLE invoices ENABLE ROW LEVEL SECURITY'],
    ['20', 'tenant.ts', 'const tenantId = session.tenantId;'],
    ['21', 'db.conf', 'lock_timeout = 1000'],
    ['22', 'package.json', '{"tool": "safeql"}'],
    ['23', 'eslint.config.mjs', 'const rules = {"no-restricted-imports": []};'],
    ['24', '.github/workflows/ci.yml', 'uses: github/codeql-action/init@v4'],
    ['25', 'repo.test.ts', 'assert.deepEqual(one.values, [name]);'],
    ['26', 'test/integration.js', 'const {PostgreSqlContainer} = require("testcontainers");'],
    ['27', 'error.ts', 'logger.warn(record);'],
    ['28', 'db.conf', 'pgaudit.log = write'],
    ['29', 'stats.sql', 'SELECT queryid FROM pg_stat_statements'],
    ['30', 'pnpm-lock.yaml', '  pg:'],
    ['31', 'load.sql', "COPY invoices FROM '/srv/import/invoices.csv'"],
    ['32', 'schema.sql', 'CREATE EXTENSION IF NOT EXISTS postgres_fdw;'],
    ['33', 'role.sql', 'GRANT pg_read_all_data TO backup_reader;'],
    ['34', 'settings.sql', 'GRANT SET ON PARAMETER work_mem TO report_role;'],
    ['35', 'docker-compose.yml', '      POSTGRES_PASSWORD: example-fixture-value'],
    ['36', 'db.js', 'const tlsOpts = { rejectUnauthorized: false };'],
    ['37', 'pg_hba.conf', 'host all all 10.0.0.0/8 md5'],
    ['38', 'repl.sql', "SELECT * FROM pg_create_logical_replication_slot('s1', 'pgoutput');"],
    ['39', 'postgresql.conf', "ssl_groups = 'X25519MLKEM768:SecP256r1MLKEM768'"],
    ['40', 'db.ts', 'const cfg = { channel_binding: "require" };'],
    ['41', 'kem.ts', 'const out = crypto.encapsulate(recipientPub);'],
    ['42', 'schema.sql', 'CREATE TABLE crypto_key_envelopes (kem_ct BYTEA STORAGE EXTERNAL);'],
    ['43', 'auth.ts', "const jwk = { kty: 'AKP', alg: 'ML-DSA-65' };"],
    ['44', 'kms.ts', "const cmd = new EncapsulateCommand({ KeyId: id, EncapsulationAlgorithm: 'ML_KEM' });"],
    ['45', 'worker.ts', 'const threads = process.env.UV_THREADPOOL_SIZE;'],
    ['46', 'openssl.cnf', 'default_properties = fips=yes'],
    ['47', 'kem.js', 'const out = combineSecrets(parts, domain);'],
    ['48', 'bundle.js', 'const pfx = createPkcs12(key, cert, passphrase);'],
    ['49', 'postgresql.conf', "ssl_groups = 'X25519MLKEM768'"],
    ['50', 'policy.ts', "const policy = { profile: 'cnsa2', sig: 'ml-dsa-65' };"],
    ['51', 'cert.ts', "const oid = '1.3.6.1.5.5.7.6.39';"],
    ['52', 'hpke.ts', 'const hpke = { kemId: 0x0041, aeadId: 0x0003, kdfId: 0x0001 };'],
    ['53', 'sshd_config', 'KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256'],
    ['54', 'kms.ts', 'const policy = { allowClassical: true };'],
    ['55', 'sign.ts', "const alg = 'slh-dsa-sha2-256s';"],
    ['56', 'rsa.ts', 'const opts = { padding: crypto.constants.RSA_PKCS1_PADDING };'],
    ['57', 'backup.ts', "const cmd = 'pg_basebackup -D /backup --wal-method=stream';"],
    ['58', 'release.ts', 'const ok = await verifyReleaseSignature(artifact, sig);'],
    ['59', 'quic.ts', "const transport = { quic: true, alpn: 'h3' };"],
    ['60', 'vpn.ts', "const ike = { proposal: 'aes256-sha256-modp2048', dhGroup: 'modp2048' };"],
    ['61', 'inventory.ts', 'const hndl = listLongTermRetentionData();'],
    ['62', 'tls.ts', "server.on('resumeSession', handler);"],
    ['63', 'tls.ts', "const o = { sigalgs: 'mldsa65' };"],
    ['64', 'ech.ts', 'const cfg = { echConfigList: list };'],
    ['65', 'verify.ts', "const evidence = { formalVerification: 'verified', specFile: 'Spec.lean' };"],
    ['66', 'watchlist.ts', "const watchlist = { alg_id: 'HQC-192' };"],
    ['67', 'kem.ts', "const evidence = { decapsulate: 'constantTime' };"],
    ['68', 'dns.ts', "const policy = { dnssecAlgorithms: [13, 18] };"] ,
    ['69', 'mtc.ts', 'const cfg = { mtcProof: proof, cosignerPolicy: policy };'],
    ['70', 'postgresql.conf', "extension_control_path = '$libdir'"],
    ['71', 'package.json', '{"scripts": {"start": "node --permission --allow-fs-read=./data app.js"}}'],
    ['72', 'kem-dir.ts', 'const ok = verifyKeyPairConsistency(priv, pub);'],
    ['73', 'sign-hedged.ts', 'const sig = await signPqAsync(priv, msg, { verifyAfterSign: true });'],
  ];
  assert.equal(examples.length, 73);
  for (const [id, file, line] of examples) {
    const marker = 'SYNTHETIC_CANARY_TOKEN_' + id;
    const text = file.endsWith('.json')
      ? JSON.stringify({ ...JSON.parse(line), canary: marker })
      : line +
        (file.endsWith('.sql')
          ? ' -- ' + marker
          : /\.(?:[cm]?[jt]sx?)$/i.test(file)
            ? ' // ' + marker
            : ' # ' + marker);
    const report = assessControls([{ path: file, text }]);
    const item = report.find((c) => c.id === id);
    assert.ok(item.evidence.length >= 1, 'expected evidence for control ' + id);
    assert.ok(!JSON.stringify(report).includes(marker), 'canary leaked on control ' + id);
  }
});

test('bidirectional doc-vs-code CLI, errorCode, control catalogue, SECURITY.md, and badge parity passes', () => {
  const parity = runParityChecks(root);
  assert.equal(parity.status, 'pass', JSON.stringify(parity, null, 2));
  assert.equal(parity.cliFlagParity.ok, true);
  assert.equal(parity.errorCodeParity.ok, true);
  assert.equal(parity.controlCatalogueParity.ok, true);
  assert.equal(parity.securityClaimsParity.ok, true);
  assert.equal(parity.badgeParity.ok, true);
});
