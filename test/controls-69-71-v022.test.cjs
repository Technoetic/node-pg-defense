'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { assessControls } = require('../lib/controls.cjs');
const { inspectPqcSecurity } = require('../lib/pqc-scan.cjs');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');
const { extractSqlStatements, inspectSqlSecurity } = require('../lib/sql-scan.cjs');
const { inspectConfigSecurity } = require('../lib/config-scan.cjs');
const { inspectAdvisories } = require('../lib/advisories.cjs');

function pqcHas(src, file, control) {
  return inspectPqcSecurity(src, file).some((f) => f.control === control);
}
function jsHas(src, file, control) {
  return inspectJsSecurity(src, file).findings.some((f) => f.control === control);
}
function sqlHas(src, control) {
  const stmts = extractSqlStatements(src);
  return inspectSqlSecurity(stmts, src.split('\n'), 'db/migrations/001.sql').some(
    (f) => f.control === control,
  );
}
function cfgHas(src, file, control) {
  return inspectConfigSecurity(src, file).some((f) => f.control === control);
}
function advHas(src, file, control) {
  return inspectAdvisories(src, file).some((f) => f.control === control);
}

test('v0.22.0: catalogue grows to 73 controls, category 10 at 39-69, category 11 at 70-71', () => {
  const report = assessControls([]);
  assert.equal(report.length, 73);
  const cat10 = report.filter((c) => c.categoryId === 10);
  assert.equal(cat10.length, 31);
  assert.equal(cat10[cat10.length - 1].id, '69');
  const cat11 = report.filter((c) => c.categoryId === 11);
  assert.deepEqual(
    cat11.map((c) => c.id),
    ['70', '71'],
  );
  assert.equal(cat11[0].category, '확장 공급망과 Node 런타임 경계');
  for (const id of ['69', '70', '71']) {
    const item = report.find((c) => c.id === id);
    assert.ok(item.action.length > 20 && item.verification.length > 20, id);
  }
  assert.match(report.find((c) => c.id === '69').action, /draft-ietf-plants/);
  assert.match(report.find((c) => c.id === '70').action, /extension_control_path/);
  assert.match(report.find((c) => c.id === '71').action, /allow-fs-read/);
  // Strengthened controls carry the new criteria.
  assert.match(report.find((c) => c.id === '30').action, /CVE-2026-145783/);
  assert.match(report.find((c) => c.id === '30').action, /CVE-2026-103484/);
  assert.match(report.find((c) => c.id === '38').action, /CVE-2026-120145/);
  assert.match(report.find((c) => c.id === '37').action, /oauth_validator_libraries/);
  assert.match(report.find((c) => c.id === '03').action, /track_extra_parameters/);
  assert.match(report.find((c) => c.id === '04').action, /연산자 객체/);
  assert.match(report.find((c) => c.id === '66').action, /2026\/2124/);
  assert.match(report.find((c) => c.id === '47').action, /draft-connolly-cfrg-xwing-kem-11/);
  assert.match(report.find((c) => c.id === '36').action, /CVE-2026-142201/);
});

test('v0.22.0: Control 69 MTC proof/cosigner/fallback have JS AST and TS fallback parity', () => {
  for (const ext of ['.js', '.ts']) {
    assert.ok(
      pqcHas('const cfg = { mtcProof: p, verifyProof: false, cosignerPolicy: pol };', 'src/mtc' + ext, '69'),
      'proof off ' + ext,
    );
    assert.ok(
      pqcHas('const cfg = { merkleTreeCert: cert, landmark: lm };', 'src/mtc' + ext, '69'),
      'no cosigner ' + ext,
    );
    assert.ok(
      !pqcHas(
        'const cfg = { merkleTreeCert: cert, cosignerPolicy: pol, verifyProof: true };',
        'src/mtc' + ext,
        '69',
      ),
      'cosigner present clean ' + ext,
    );
    assert.ok(
      pqcHas("const cfg = { standaloneFallback: 'ecdsa', cosignerPolicy: pol };", 'src/mtc' + ext, '69'),
      'standalone classical ' + ext,
    );
  }
});

test('v0.22.0: Control 66 Falcon online signing, OID hardcoding, Control 47 X-Wing group confusion', () => {
  for (const ext of ['.js', '.ts']) {
    assert.ok(pqcHas('const sig = falcon.sign(msg, key);', 'src/sign' + ext, '66'), 'falcon sign ' + ext);
    assert.ok(
      pqcHas("const registry = { hqcOid: '1.3.6.1.4.1.99999.1' };", 'src/reg' + ext, '66'),
      'hqc oid ' + ext,
    );
    assert.ok(
      pqcHas("const tls = { groups: 'X25519MLKEM768:X-Wing' };", 'src/tls' + ext, '47'),
      'xwing group ' + ext,
    );
    assert.ok(
      !pqcHas("const tls = { groups: 'X25519MLKEM768:SecP256r1MLKEM768' };", 'src/tls' + ext, '47'),
      'hybrid groups clean ' + ext,
    );
  }
});

test('v0.22.0: Control 70 extension supply chain in SQL and postgresql.conf', () => {
  assert.ok(sqlHas('CREATE EXTENSION IF NOT EXISTS pgcrypto;', '70'), 'unpinned version');
  assert.ok(!sqlHas("CREATE EXTENSION IF NOT EXISTS pgcrypto VERSION '1.3';", '70'), 'pinned clean');
  assert.ok(sqlHas("CREATE EXTENSION myext FROM 'myext--1.0.sql';", '70'), 'from path');
  assert.ok(
    cfgHas("extension_control_path = '/tmp/ext:$libdir'\n", 'postgresql.conf', '70'),
    'writable first path',
  );
  assert.ok(
    cfgHas("extension_control_path = 'relative/ext:$libdir'\n", 'postgresql.conf', '70'),
    'relative path',
  );
  assert.ok(
    !cfgHas("extension_control_path = '$libdir'\n", 'postgresql.conf', '70'),
    'libdir clean',
  );
});

test('v0.22.0: Control 71 permission model misuse in container, package.json and JS', () => {
  assert.ok(
    cfgHas('CMD ["node", "--permission", "--allow-fs-read=*", "app.js"]\n', 'Dockerfile', '71'),
    'fs all dockerfile',
  );
  assert.ok(
    cfgHas(
      'CMD node --permission --allow-child-process --allow-addons app.js\n',
      'Dockerfile',
      '71',
    ),
    'child+addons dockerfile',
  );
  assert.ok(
    !cfgHas('CMD node --permission --allow-fs-read=./data app.js\n', 'Dockerfile', '71'),
    'scoped clean',
  );
  const pkg = JSON.stringify(
    { scripts: { start: 'node --permission --allow-fs-write=* app.js' } },
    null,
    2,
  );
  assert.ok(cfgHas(pkg, 'package.json', '71'), 'fs write package.json');
  assert.ok(
    jsHas("spawn('node', ['--permission', '--allow-fs-read=*', 'app.js']);", 'src/run.js', '71'),
    'fs all js',
  );
});

test('v0.22.0: Control 30 pgAdmin/pgvector/OpenSSL floors and pg-protocol watchlist', () => {
  assert.ok(advHas('services:\n  admin:\n    image: dpage/pgadmin4:9.19\n', 'docker-compose.yml', '30'), 'pgadmin old');
  assert.ok(!advHas('services:\n  admin:\n    image: dpage/pgadmin4:9.20\n', 'docker-compose.yml', '30'), 'pgadmin fixed');
  assert.ok(advHas('FROM pgvector/pgvector:0.8.0-pg17\n', 'Dockerfile', '30'), 'pgvector old');
  assert.ok(!advHas('FROM pgvector/pgvector:0.8.7-pg17\n', 'Dockerfile', '30'), 'pgvector fixed');
  assert.ok(
    cfgHas('RUN apt-get install -y openssl=3.5.9-1\n', 'Dockerfile', '30'),
    'openssl pin old',
  );
  assert.ok(
    !cfgHas('RUN apt-get install -y openssl=3.5.10-1\n', 'Dockerfile', '30'),
    'openssl pin fixed',
  );
  assert.ok(
    cfgHas("ENV AUTHENTICATION_SOURCES='[\"kerberos\"]'\n", 'Dockerfile', '30'),
    'pgadmin kerberos',
  );
  const lock = JSON.stringify(
    {
      name: 'x',
      lockfileVersion: 3,
      packages: { '': { name: 'x' }, 'node_modules/pg-protocol': { version: '1.7.0' } },
    },
    null,
    2,
  );
  assert.ok(advHas(lock, 'package-lock.json', '30'), 'pg-protocol watchlist');
});

test('v0.22.0: Controls 03/37/38 pooler TLS, OAuth/RADIUS, subscription scope', () => {
  assert.ok(
    cfgHas('client_tls_sslmode = verify-full\nserver_tls_sslmode = disable\n', 'pgbouncer.ini', '03'),
    'one-side tls',
  );
  assert.ok(
    !cfgHas(
      'client_tls_sslmode = verify-full\nserver_tls_sslmode = verify-full\n',
      'pgbouncer.ini',
      '03',
    ),
    'both-side tls clean',
  );
  assert.ok(cfgHas('pool_mode = transaction\n', 'pgbouncer.ini', '03'), 'transaction no track');
  assert.ok(
    !cfgHas('pool_mode = transaction\ntrack_extra_parameters = search_path\n', 'pgbouncer.ini', '03'),
    'transaction tracked clean',
  );
  assert.ok(cfgHas('host all all 10.0.0.0/8 oauth\n', 'pg_hba.conf', '37'), 'oauth no ssl');
  assert.ok(!cfgHas('hostssl all all 10.0.0.0/8 oauth\n', 'pg_hba.conf', '37'), 'oauth hostssl clean');
  assert.ok(cfgHas('hostssl all all 10.0.0.0/8 radius\n', 'pg_hba.conf', '37'), 'radius removal');
  assert.ok(
    sqlHas(
      "CREATE SUBSCRIPTION s CONNECTION 'host=pub dbname=app' PUBLICATION p WITH (password_required = false);",
      '38',
    ),
    'subscription no password',
  );
  assert.ok(sqlHas('CREATE PUBLICATION p FOR ALL TABLES;', '38'), 'publication all tables');
  assert.ok(!sqlHas('CREATE PUBLICATION p FOR TABLE invoices;', '38'), 'publication scoped clean');
});

test('v0.22.0: Controls 04/07/08 operator injection and 36 NUL connection values', () => {
  assert.ok(
    jsHas('const user = await prisma.user.findFirst({ where: req.body });', 'src/auth.js', '07'),
    'where req.body',
  );
  assert.ok(
    jsHas('const user = await prisma.user.findFirst({ where: { ...req.body } });', 'src/auth.js', '07'),
    'where spread',
  );
  assert.ok(
    jsHas('const user = await prisma.user.findFirst({ where: req.body });', 'src/auth.ts', '07'),
    'where req.body ts fallback',
  );
  assert.ok(
    !jsHas(
      'const user = await prisma.user.findFirst({ where: { token: String(req.body.token) } });',
      'src/auth.js',
      '07',
    ),
    'primitive token clean',
  );
  assert.ok(
    jsHas('const pool = new Pool({ user: req.body.user, database: "app" });', 'src/db.js', '36'),
    'connection value from request',
  );
  assert.ok(
    !jsHas('const pool = new Pool({ user: process.env.PGUSER, database: "app" });', 'src/db.js', '36'),
    'env connection clean',
  );
});

test('v0.24.0: docs and manifests carry 73 controls and version 0.24.0', () => {
  const root = path.join(__dirname, '..');
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(pkg.version, '0.24.0');
  const controlsMd = fs.readFileSync(path.join(root, 'docs', 'controls.md'), 'utf8');
  assert.match(controlsMd, /방어 통제 73개/);
  for (const id of ['69', '70', '71']) {
    assert.match(controlsMd, new RegExp('^\\| ' + id + ' \\|', 'm'), id);
  }
  const references = fs.readFileSync(path.join(root, 'docs', 'references.md'), 'utf8');
  assert.match(references, /draft-ietf-plants-merkle-tree-certs/);
  assert.match(references, /CVE-2026-145783/);
  assert.match(references, /CVE-2026-120145/);
  const notes = fs.readFileSync(path.join(root, 'docs', 'releases', 'v0.22.0.md'), 'utf8');
  assert.match(notes, /71개/);
});
