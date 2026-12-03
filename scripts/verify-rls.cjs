'use strict';

const { randomBytes } = require('node:crypto');
const { parseOptions } = require('./verify-postgres.cjs');

const usage = [
  'Usage: node scripts/verify-rls.cjs --disposable postgres://USER@127.0.0.1:PORT/DATABASE [--pg-module ABSOLUTE_PATH]',
  'Requires a disposable loopback PostgreSQL database with pgTAP installed in public.',
  'Use NPD_FIXTURE_PASSWORD for the setup account. The fixture creates and removes a schema and login.',
].join('\n');

class FixtureAssertion extends Error {}

async function createFixture(admin, name, password) {
  // Both identifier and password are generated locally from hexadecimal bytes.
  await admin.query('BEGIN');
  try {
    await admin.query(`CREATE ROLE ${name} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '${password}'`);
    await admin.query(`CREATE SCHEMA ${name}`);
    await admin.query(`CREATE TABLE ${name}.items (
      tenant text NOT NULL, revisions integer NOT NULL, slot integer NOT NULL, PRIMARY KEY (tenant, slot))`);
    await admin.query(`INSERT INTO ${name}.items VALUES ('a', 0, 1), ('b', 0, 1)`);
    await admin.query(`ALTER TABLE ${name}.items ENABLE ROW LEVEL SECURITY`);
    await admin.query(`CREATE POLICY tenant_scope ON ${name}.items TO ${name}
      USING (tenant = current_setting('npd.tenant', true))
      WITH CHECK (tenant = current_setting('npd.tenant', true))`);
    await admin.query(`GRANT USAGE ON SCHEMA ${name} TO ${name}`);
    await admin.query(`GRANT SELECT, INSERT, UPDATE ON ${name}.items TO ${name}`);
    await admin.query('COMMIT');
  } catch (error) {
    await admin.query('ROLLBACK');
    throw error;
  }
}

async function asTenant(pool, name, tenant, end, check) {
  const client = await pool.connect();
  let completed = false;
  try {
    await client.query('BEGIN');
    const { rows: [session] } = await client.query(
      `SELECT pg_backend_pid() AS pid, current_user = $1 AS service_role,
        row_security_active($2::regclass) AS enforcing,
        nullif(current_setting('npd.tenant', true), '') IS NULL AS empty_context`,
      [name, name + '.items'],
    );
    await check(session.service_role && session.enforcing, 'service role is subject to row security');
    await check(session.empty_context, 'tenant context starts empty');
    const hidden = await client.query(`SELECT tenant FROM ${name}.items`);
    await check(hidden.rowCount === 0, 'unassigned session sees no rows');

    await client.query("SELECT set_config('npd.tenant', $1, true)", [tenant]);
    const visible = await client.query(`SELECT tenant FROM ${name}.items`);
    await check(visible.rowCount === 1 && visible.rows[0].tenant === tenant, 'only own row is visible');
    const own = await client.query(`UPDATE ${name}.items SET revisions = revisions + 1 WHERE tenant = $1`, [tenant]);
    await check(own.rowCount === 1, 'own row can be updated');
    const other = tenant === 'a' ? 'b' : 'a';
    const foreign = await client.query(`UPDATE ${name}.items SET revisions = revisions + 1 WHERE tenant = $1`, [other]);
    await check(foreign.rowCount === 0, 'other tenant row cannot be updated');

    await client.query('SAVEPOINT write_policy');
    const added = await client.query(`INSERT INTO ${name}.items VALUES ($1, 0, 2)`, [tenant]);
    await check(added.rowCount === 1, 'own tenant row can be inserted');
    let denied = false;
    try {
      await client.query(`INSERT INTO ${name}.items VALUES ($1, 0, 2)`, [other]);
    } catch (error) {
      denied = error.code === '42501';
    }
    await client.query('ROLLBACK TO SAVEPOINT write_policy');
    await check(denied, 'new row for another tenant is rejected by policy');
    await client.query(end);
    completed = true;
    return session.pid;
  } finally {
    // An interrupted transaction must not go back into the reusable pool.
    client.release(!completed);
  }
}

async function verify(driver, connection) {
  const { Client, Pool } = require(driver);
  const name = 'npd_rls_' + randomBytes(12).toString('hex');
  const password = randomBytes(24).toString('hex');
  const admin = new Client(connection);
  let fixtureCreated = false;
  let pool;
  let assertions = 0;
  const planned = 54; // Six tenant transactions x eight checks, plus two checks for each pair.
  try {
    await admin.connect();
    await admin.query('SELECT public.plan($1::int)', [planned]);
    const check = async (condition, label) => {
      const { rows: [row] } = await admin.query('SELECT public.ok($1, $2) AS tap', [condition, label]);
      if (!row.tap.startsWith('ok ')) throw new FixtureAssertion(label);
      assertions++;
    };
    await createFixture(admin, name, password);
    fixtureCreated = true;
    pool = new Pool({ ...connection, user: name, password, max: 1, application_name: 'npd-rls-service' });
    let idleError;
    pool.on('error', (error) => { idleError = error; });
    // The admin's expected revisions accumulate across these pairs. Every second checkout rolls back.
    const pairs = [
      { first: 'a', end: 'COMMIT', second: 'b', expectedA: 1, expectedB: 0 },
      { first: 'a', end: 'ROLLBACK', second: 'b', expectedA: 1, expectedB: 0 },
      { first: 'b', end: 'COMMIT', second: 'a', expectedA: 1, expectedB: 1 },
    ];
    for (const { first, end, second, expectedA, expectedB } of pairs) {
      const firstPid = await asTenant(pool, name, first, end, check);
      const secondPid = await asTenant(pool, name, second, 'ROLLBACK', check);
      const label = `${first} ${end} then ${second} ROLLBACK`;
      await check(Number.isInteger(firstPid) && firstPid > 0 && firstPid === secondPid,
        `${label}: both tenants used the same PostgreSQL backend`);
      const { rows } = await admin.query(`SELECT tenant, slot, revisions FROM ${name}.items ORDER BY tenant, slot`);
      await check(rows.length === 2 &&
        rows[0].tenant === 'a' && rows[0].slot === 1 && rows[0].revisions === expectedA &&
        rows[1].tenant === 'b' && rows[1].slot === 1 && rows[1].revisions === expectedB,
        `${label}: only the committed own-row changes persisted`);
    }
    if (idleError) throw idleError;
    const finish = await admin.query('SELECT * FROM public.finish()');
    if (finish.rowCount !== 0 || assertions !== planned) throw new FixtureAssertion('pgTAP plan incomplete');
    return { fixture: 'pooled-tenant-rls', status: 'passed', assertions, boundaries: ['commit', 'rollback'] };
  } finally {
    try {
      if (pool) await pool.end();
    } finally {
      try {
        if (fixtureCreated) {
          await admin.query(`BEGIN; DROP TABLE ${name}.items; DROP SCHEMA ${name}; DROP ROLE ${name}; COMMIT`);
        }
      } finally {
        await admin.end();
      }
    }
  }
}

async function main(args) {
  if (args.length === 1 && args[0] === '--help') return console.log(usage);
  let options;
  try {
    options = parseOptions(args);
  } catch {
    process.exitCode = 2;
    return console.error(usage);
  }
  console.log(JSON.stringify(await verify(options.driver, options.connection)));
}

if (require.main === module) {
  main(process.argv.slice(2)).catch((error) => {
    // PostgreSQL errors and driver messages can contain credentials, SQL or connection details.
    const sqlState = /^[0-9A-Z]{5}$/.test(error.code || '') ? error.code : undefined;
    const failedCheck = error instanceof FixtureAssertion ? error.message : undefined;
    console.error(JSON.stringify({ fixture: 'pooled-tenant-rls', status: 'failed', failedCheck, sqlState }));
    process.exitCode = 1;
  });
}
