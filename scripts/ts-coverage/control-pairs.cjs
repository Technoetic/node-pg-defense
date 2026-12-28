'use strict';

// Standalone source strings, never executed. Adapted from the public benign
// examples in test/controls.test.cjs and the original fixed-binding pair.
// Specify both observations up front: a checklist location can be appropriate
// even when no separate finding is expected for the same control.
function fixture(control, id, label, expression, parameter = '', type = 'string') {
  if (!['none', 'evidence', 'finding'].includes(label)) throw Error('Unknown fixture label for ' + id);
  const typed = parameter ? parameter + ': ' + type : '';
  const body = ' {\n  return ' + expression + ';\n}';
  return {
    control, id,
    expected: label === 'finding',
    expectedEvidence: label !== 'none',
    js: 'function example(' + parameter + ')' + body,
    ts: 'function example(' + typed + '): unknown' + body,
  };
}

module.exports = [
  fixture('02', 'named-query', 'evidence', 'client.query({ name: "report", text: "SELECT 1" })'),
  fixture('02', 'position-value', 'evidence', 'client.query("SELECT $1::text", [value])', 'value'),
  fixture('02', 'unnamed-query', 'none', 'client.query({ text: "SELECT 1" })'),
  fixture('02', 'fixed-value', 'none', 'client.query("SELECT 2::int")'),

  fixture('04', 'orm-builder', 'evidence', 'repository.createQueryBuilder("invoice")'),
  fixture('04', 'orm-bind', 'evidence', 'sequelize.query(\n    "SELECT $1::text", { bind: [value] }\n  )', 'value'),
  fixture('04', 'direct-bind', 'none', 'pool.query("SELECT $1::int", [id])', 'id', 'number'),
  fixture('04', 'local-record', 'none', 'records.find(row => row.id === id)', 'id', 'number'),

  fixture('06', 'fixed-fragment', 'finding', 'Prisma.raw("id")'),
  // v0.34.0: the list of SQL places reads that this text is fixed and its value bound, so there is no finding.
  fixture('06', 'knex-bound', 'evidence', 'knex.raw("SELECT ?", [value])', 'value'),
  fixture('06', 'fixed-projection', 'none', 'db.query("SELECT id FROM invoices")'),
  fixture('06', 'bound-selection', 'none', 'db.query("SELECT id FROM invoices WHERE id = $1", [id])', 'id'),

  fixture('10', 'column-name', 'finding', 'sql.identifier(["id"])'),
  fixture('10', 'fixed-order', 'evidence', 'db.query("SELECT id FROM invoices ORDER BY id")'),
  fixture('10', 'fixed-limit', 'none', 'db.query("SELECT id FROM invoices LIMIT 3")'),
  fixture('10', 'local-sort', 'none', 'ids.slice().sort()', 'ids', 'string[]'),

  fixture('11', 'any-list', 'evidence', 'db.query("SELECT id FROM invoices WHERE id = ANY($1::uuid[])", [ids])', 'ids', 'string[]'),
  fixture('11', 'list-rows', 'evidence', 'db.query("SELECT unnest($1::text[])", [values])', 'values', 'string[]'),
  fixture('11', 'single-uuid', 'none', 'db.query("SELECT $1::uuid", [id])', 'id'),
  fixture('11', 'array-size', 'none', 'db.query("SELECT cardinality($1::text[])", [values])', 'values', 'string[]'),

  fixture('12', 'pattern-folded', 'evidence', 'db.query("SELECT id FROM products WHERE name ILIKE $1", [term])', 'term'),
  fixture('12', 'pattern-strict', 'evidence', 'db.query("SELECT id FROM products WHERE name LIKE $1", [term])', 'term'),
  fixture('12', 'exact-name', 'none', 'db.query("SELECT id FROM products WHERE name = $1", [term])', 'term'),
  fixture('12', 'prefix-check', 'none', 'db.query("SELECT starts_with(name, $1) FROM products", [term])', 'term'),

  fixture('13', 'json-key', 'evidence', 'db.query("SELECT document ->> $1::text FROM records", [key])', 'key'),
  fixture('13', 'json-path', 'evidence', 'db.query("SELECT jsonb_path_exists(document, query, vars) FROM records")'),
  fixture('13', 'json-field', 'none', 'db.query("SELECT document FROM records")'),
  fixture('13', 'json-string', 'none', 'JSON.stringify({ value })', 'value'),

  // v0.24.0: set_config(..., true) in autocommit is now a finding (setting lives for one statement).
  fixture('15', 'transaction-config', 'finding', 'client.query("SELECT set_config($1, $2, true)", ["application_name", name])', 'name'),
  // v0.24.0: SET LOCAL outside a BEGIN block is now a finding (server warns and the value is lost).
  fixture('15', 'transaction-local', 'finding', 'client.query("SET LOCAL statement_timeout = 1000")'),
  fixture('15', 'transaction-begin', 'none', 'client.query("BEGIN")'),
  fixture('15', 'transaction-end', 'none', 'client.query("COMMIT")'),
];
