'use strict';
// Stored functions that build SQL text: which argument can reach the text of a statement, and which one was
// checked, converted or quoted on the way. A call in the application decides later whether that matters.
const assert = require('node:assert/strict');
const test = require('node:test');
const { scanSqlFunctions } = require('../lib/sites/plpgsql.cjs');

const fn = (args, body, head = '') => `CREATE OR REPLACE FUNCTION f(${args}) RETURNS SETOF t LANGUAGE plpgsql ${head} AS $$\n${body}\n$$;`;
const execute = (args, text) => fn(args, `BEGIN\n RETURN QUERY EXECUTE ${text};\nEND`);
const checked = (body) => fn('p text, q text, n int, b boolean', `DECLARE v text; r record;\nBEGIN\n${body}\nEND`);
const scan = (text) => scanSqlFunctions([{ path: 'x.sql', text }]);
// 'f 0' for each function argument that can reach the text of a statement.
const openOf = (r) => [...r.byName.values()].flat().flatMap((f) => f.open.map((o) => `${f.name} ${o.index}`)).sort();

// name, SQL, open arguments
const CASES = [
  ['text between quotes', execute('p_a text', "'SELECT * FROM t WHERE a = ''' || p_a || ''''"), ['f 0']],
  ['quote_ident', execute('p_a text', "'SELECT * FROM t ORDER BY ' || quote_ident(p_a)"), []],
  ['quote_literal', execute('p_a text', "'SELECT * FROM t WHERE a = ' || quote_literal(p_a)"), []],
  ['format %I', execute('p_a text', "format('SELECT * FROM t ORDER BY %I', p_a)"), []],
  ['format %s', execute('p_a text', "format('SELECT * FROM t ORDER BY %s', p_a)"), ['f 0']],
  ['format with positions', execute('p_a text, p_b text', "format('SELECT %2$I FROM t ORDER BY %1$s', p_a, p_b)"), ['f 0']],
  ['format %I and %s', execute('p_a text, p_dir text', "format('SELECT * FROM t ORDER BY %I %s', p_a, p_dir)"), ['f 1']],
  ['a number', execute('p_a int', "'SELECT * FROM t LIMIT ' || p_a"), []],
  ['USING', execute('p_a text', "'SELECT * FROM t WHERE a = $1' USING p_a"), []],
  ['a cast to a number', execute('p_a text', "'SELECT * FROM t WHERE id = ' || p_a::int"), []],
  ['a cast to regclass', execute('p_a text', "'SELECT * FROM ' || p_a::regclass"), []],
  ['doubled quotes between quotes', execute('p_a text', "'SELECT * FROM t WHERE a = ''' || replace(p_a, '''', '''''') || ''''"), []],
  ['doubled quotes without quotes around them', execute('p_a text', "'SELECT * FROM t WHERE a = ' || replace(p_a, '''', '''''')"), ['f 0']],
  ['a list of names', execute('p_a text[]', "'SELECT ' || array_to_string(p_a, ', ') || ' FROM t'"), ['f 0']],
  ['coalesce', execute("p_a text DEFAULT 'id'", "'SELECT * FROM t ORDER BY ' || coalesce(p_a, 'id')"), ['f 0']],
  ['NOT IN with RAISE EXCEPTION', fn('p_a text', "BEGIN\n IF p_a NOT IN ('id','name') THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t ORDER BY ' || p_a;\nEND"), []],
  ['NOT IN with RAISE NOTICE', fn('p_a text', "BEGIN\n IF p_a NOT IN ('id','name') THEN RAISE NOTICE 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t ORDER BY ' || p_a;\nEND"), ['f 0']],
  ['IN around the statement', fn('p_a text', "BEGIN\n IF p_a IN ('a','b') THEN\n  RETURN QUERY EXECUTE 'SELECT * FROM t ORDER BY ' || p_a;\n END IF;\nEND"), []],
  ['= ANY with RETURN', fn('p_a text', "BEGIN\n IF NOT (p_a = ANY (ARRAY['a','b'])) THEN RETURN; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t ORDER BY ' || p_a;\nEND"), []],
  ['a pattern with both anchors', fn('p_a text', "BEGIN\n IF p_a !~ '^[a-z_]+$' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t ORDER BY ' || p_a;\nEND"), []],
  ['a pattern without the end anchor', fn('p_a text', "BEGIN\n IF p_a !~ '^[a-z_]+' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t ORDER BY ' || p_a;\nEND"), ['f 0']],
  ['a quote that is taken out wherever it stands', execute('p_a text', "'SELECT * FROM t WHERE a = ''' || regexp_replace(p_a, '''', '', 'g') || ''''"), []],
  ['a quote that is taken out behind other characters', execute('p_a text', "'SELECT * FROM t WHERE a = ''' || regexp_replace(p_a, '(?<!x)''', '', 'g') || ''''"), ['f 0']],
  ['alternatives inside the anchors', fn('p_a text', "BEGIN\n IF p_a !~ '^(asc|desc)$' THEN RAISE EXCEPTION 'x'; END IF;\n EXECUTE 'SELECT 1 ORDER BY ' || p_a;\nEND"), []],
  ['alternatives with one anchor each', fn('p_a text', "BEGIN\n IF p_a !~ '^asc|desc$' THEN RAISE EXCEPTION 'x'; END IF;\n EXECUTE 'SELECT 1 ORDER BY ' || p_a;\nEND"), ['f 0']],
  ['a column that must exist', fn('p_a text', "BEGIN\n IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 't' AND column_name = p_a) THEN RAISE EXCEPTION 'x'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t ORDER BY ' || p_a;\nEND"), []],
  ['a statement in a variable', fn('p_a text, p_b text', "DECLARE\n q text := 'SELECT * FROM t';\nBEGIN\n IF p_a IS NOT NULL THEN\n  q := q || ' WHERE a ILIKE ''%' || p_a || '%''';\n END IF;\n RETURN QUERY EXECUTE q;\nEND"), ['f 0']],
  ['CASE with fixed results', fn('p_a text', "DECLARE d text;\nBEGIN\n d := CASE WHEN lower(p_a) = 'desc' THEN 'DESC' ELSE 'ASC' END;\n RETURN QUERY EXECUTE 'SELECT * FROM t ORDER BY id ' || d;\nEND"), []],
  ['CASE as a statement', fn('p_a text', "DECLARE c text;\nBEGIN\n CASE p_a WHEN 'x' THEN c := 'a'; WHEN 'y' THEN c := 'b'; ELSE c := 'c'; END CASE;\n RETURN QUERY EXECUTE 'SELECT * FROM t ORDER BY ' || c;\nEND"), []],
  ['ELSIF', fn('p_a text', "DECLARE c text;\nBEGIN\n IF p_a = 'x' THEN c := 'a'; ELSIF p_a = 'y' THEN c := p_a; ELSE c := 'c'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t ORDER BY ' || c;\nEND"), []],
  ['a new value for the parameter', fn('p_a text', "BEGIN\n p_a := quote_ident(p_a);\n RETURN QUERY EXECUTE 'SELECT * FROM t ORDER BY ' || p_a;\nEND"), []],
  ['string_agg of quoted keys and values', fn('p_a jsonb', "DECLARE s text;\nBEGIN\n SELECT string_agg(quote_ident(key) || ' = ' || quote_literal(value), ', ') INTO s FROM jsonb_each_text(p_a);\n EXECUTE 'UPDATE t SET ' || s;\nEND"), []],
  ['string_agg of open keys', fn('p_a jsonb', "DECLARE s text;\nBEGIN\n SELECT string_agg(key || ' = ' || quote_literal(value), ', ') INTO s FROM jsonb_each_text(p_a);\n EXECUTE 'UPDATE t SET ' || s;\nEND"), ['f 0']],
  ['FOR ... IN EXECUTE', fn('p_a text', "DECLARE r record;\nBEGIN\n FOR r IN EXECUTE 'SELECT * FROM ' || p_a LOOP\n  RAISE NOTICE '%', r;\n END LOOP;\nEND"), ['f 0']],
  ['OPEN ... FOR EXECUTE', fn('p_a text', "DECLARE c refcursor;\nBEGIN\n OPEN c FOR EXECUTE 'SELECT * FROM t WHERE ' || p_a;\nEND"), ['f 0']],
  ['SECURITY DEFINER', fn('p_a text', "BEGIN\n EXECUTE 'DROP TABLE ' || p_a;\nEND", 'SECURITY DEFINER'), ['f 0']],
  ['a body between simple quotes', "CREATE FUNCTION f(p_a text) RETURNS void AS '\nBEGIN\n EXECUTE ''DELETE FROM '' || p_a;\nEND' LANGUAGE plpgsql;", ['f 0']],
  ['a function that passes its argument on', `${execute('p_a text', "'SELECT * FROM t ORDER BY ' || p_a")}\nCREATE FUNCTION g(x int, p_b text) RETURNS SETOF t LANGUAGE sql AS $$ SELECT * FROM f(p_b) $$;`, ['f 0', 'g 1']],
  ['a parameter without a name', "CREATE FUNCTION f(text, int) RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE 'DROP TABLE ' || $1; END $$;", ['f 0']],
  ['a DO block over the catalog', "DO $$ DECLARE r record; BEGIN FOR r IN SELECT tablename FROM pg_tables LOOP EXECUTE 'DROP TABLE ' || r.tablename; END LOOP; END $$;", []],
  // A refusal of one mark, a statement that is searched when it is finished, and a checked text that is changed.
  ['rows of an argument in which one mark was refused', checked(" IF p LIKE '%;%' THEN RAISE EXCEPTION 'bad'; END IF;\n SELECT string_agg(e, ',') INTO v FROM unnest(string_to_array(p, ',')) e;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a IN (' || v || ') AND b = 1';"), ['f 0']],
  ['rows of an argument in a loop, one mark refused', checked(" IF position(';' in p) > 0 THEN RAISE EXCEPTION 'bad'; END IF;\n FOR r IN SELECT e FROM unnest(string_to_array(p, ',')) e LOOP RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ' || r.e || ' AND b = 1'; END LOOP;"), ['f 0']],
  ['a finished statement that is searched for a mark', checked(" v := 'SELECT * FROM ' || p || ' WHERE b = 1 ORDER BY ' || q;\n IF position(';' in v) > 0 THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE v;"), ['f 0', 'f 1']],
  ['a finished statement with one quoted name, searched', checked(" v := format('SELECT * FROM %I WHERE b = 1 ORDER BY %s', p, q);\n IF v LIKE '%;%' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE v;"), ['f 1']],
  ['a finished statement with a quoted value, searched', checked(" v := 'SELECT * FROM t WHERE a = ' || quote_literal(p);\n IF position(';' in v) > 0 THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE v;"), []],
  ['a finished statement from format %L, searched', checked(" v := format('SELECT * FROM t WHERE a = %L', p);\n IF v LIKE '%--%' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE v;"), []],
  ['doubled quotes, one mark refused before', checked(" IF p LIKE '%--%' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ''' || replace(p, '''', '''''') || ''' AND b = 1';"), []],
  ['doubled quotes, one mark refused behind', checked(" v := replace(p, '''', '''''');\n IF position(';' in v) > 0 THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ''' || v || ''' AND b = 1';"), []],
  ['a pattern, then commas taken out', checked(" IF p !~ '^-?[0-9,]+(\\.[0-9]+)?$' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ' || replace(p, ',', '') || ' AND b = 1';"), []],
  ['a pattern, then commas turned into quotes and commas', checked(" IF p !~ '^[a-z0-9,]+$' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a IN (' || '''' || replace(p, ',', ''',''') || '''' || ') AND b = 1';"), []],
  ['a pattern, then a colon turned into a space', checked(" IF p !~ '^[a-z_]+:(asc|desc)$' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE b = 1 ORDER BY ' || replace(p, ':', ' ') || ' LIMIT 5';"), []],
  ['a pattern, then a minus sign turned into AND', checked(" IF p !~ '^\\d+-\\d+$' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a BETWEEN ' || replace(p, '-', ' AND ') || ' AND b = 1';"), []],
  ['cut at quotes and joined with quotes', checked(" IF p LIKE '%--%' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ''' || array_to_string(string_to_array(p, ''''), '''') || ''' AND b = 1';"), ['f 0']],
  ['digits and signs, cut and joined with a minus sign', checked(" IF p !~ '^[0-9-]+$' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ' || array_to_string(string_to_array(p, '-'), '-') || ' AND b = 1';"), ['f 0']],
  ['digits and signs, two in a row refused, then repeated', checked(" IF p !~ '^[0-9-]+$' OR p LIKE '%--%' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ' || repeat(p, 2) || ' AND b = 1';"), ['f 0']],
  ['digits and signs, two in a row refused, side by side', checked(" IF p !~ '^[0-9-]+$' OR p LIKE '%--%' THEN RAISE EXCEPTION 'bad'; END IF;\n IF q !~ '^[0-9-]+$' OR q LIKE '%--%' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ' || p || q || ' AND b = 1';"), ['f 0', 'f 1']],
  ['two in a row looked for behind the outer signs only', checked(" IF p !~ '^[0-9-]+$' OR btrim(p, '-') LIKE '%--%' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ' || p || ' AND b = 1';"), ['f 0']],
  ['a refusal of a quote that another condition gets around', checked(" IF NOT p LIKE '%''%' OR b THEN RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ''' || p || ''''; END IF;"), ['f 0']],
  ['a refusal of a quote that needs a second condition', checked(" IF NOT position('''' in p) = 0 AND n > 3 THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ''' || p || ''' AND b = 1';"), ['f 0']],
  ['a quote refused with a pattern', checked(" IF p ~ '''' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ''' || p || ''' AND b = 1';"), []],
  ['a quote refused only behind other characters', checked(" IF p ~ '(?<!x)''' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ''' || p || ''' AND b = 1';"), ['f 0']],
  ['a sign at the end of a number', checked(" IF p !~ '^[0-9]+-?$' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ' || p || ' AND b = 1';"), []],
  ['a sign at the end of a number in front of another one', checked(" IF p !~ '^[0-9]+-?$' THEN RAISE EXCEPTION 'bad'; END IF;\n RETURN QUERY EXECUTE 'SELECT * FROM t WHERE a = ' || p || '-1 AND b = 1';"), ['f 0']],
  // More shapes than the first 38.
  ['a procedure', 'CREATE PROCEDURE f(IN p text) LANGUAGE plpgsql AS $body$ BEGIN EXECUTE p; COMMIT; END $body$;', ['f 0']],
  ['= as an assignment', fn('p text', "DECLARE q text;\nBEGIN\n q = 'SELECT ' || p;\n EXECUTE q;\nEND"), ['f 0']],
  ['SELECT text INTO', fn('p text', "DECLARE q text;\nBEGIN\n SELECT 'SELECT ' || p INTO q;\n EXECUTE q;\nEND"), ['f 0']],
  ['concat and concat_ws', fn('p text, r text', "BEGIN\n EXECUTE concat('SELECT ', p);\n EXECUTE concat_ws(' ', 'SELECT', r);\nEND"), ['f 0', 'f 1']],
  ['FOREACH over a split text', fn('p text', "DECLARE x text;\nBEGIN\n FOREACH x IN ARRAY string_to_array(p, ',') LOOP\n  EXECUTE 'DROP TABLE ' || x;\n END LOOP;\nEND"), ['f 0']],
  ['LIKE is no check', fn('p text', "BEGIN\n IF p LIKE 'a%' THEN EXECUTE 'SELECT ' || p; END IF;\nEND"), ['f 0']],
  // Shapes that the reader once missed or took for safe.
  ['CASE inside of CASE in a sum', `CREATE FUNCTION f(p text, q int) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE 'SELECT ' || CASE q WHEN 1 THEN CASE WHEN q > 2 THEN CASE WHEN q > 3 THEN 'a' ELSE 'b' END ELSE p END ELSE 'y' END || ' FROM t';
END $$;`, ['f 0']],
  ['CASE inside of CASE with fixed results', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE 'SELECT 1 ORDER BY ' || CASE WHEN p = 'a' THEN CASE WHEN p = 'b' THEN 'a' ELSE CASE p WHEN 'q' THEN 'b' ELSE 'c' END END ELSE 'd' END;
END $$;`, []],
  ['CASE in the condition of a CASE and in brackets', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE CASE WHEN (CASE WHEN p IS NULL THEN 1 ELSE 2 END) = 1 THEN 'a' ELSE (CASE WHEN p = 'b' THEN 'b' ELSE p END) END;
END $$;`, ['f 0']],
  ['SELECT INTO STRICT with two variables', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE a text; b text;
BEGIN
  SELECT INTO STRICT a, b 'x', 'SELECT ' || p FROM t WHERE c = 1;
  EXECUTE a;
  EXECUTE b;
END $$;`, ['f 0']],
  ['INTO at the end of the statement', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE q text;
BEGIN
  SELECT 'SELECT ' || p FROM t WHERE c = 1 INTO q;
  EXECUTE q;
END $$;`, ['f 0']],
  ['WITH in front of SELECT ... INTO', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE q text;
BEGIN
  WITH x AS (SELECT 1 AS a FROM t) SELECT 'SELECT ' || p INTO q FROM x;
  EXECUTE q;
END $$;`, ['f 0']],
  ['an aggregate INTO a number', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE n int; m text;
BEGIN
  SELECT count(*) INTO n FROM t WHERE a = p;
  SELECT INTO m max(id) FROM t;
  EXECUTE 'SELECT 1 LIMIT ' || n;
END $$;`, []],
  ['INTO the fields of a record', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE r t%ROWTYPE;
BEGIN
  SELECT p, 'x' INTO r.a, r.b;
  EXECUTE 'SELECT ' || r.a;
END $$;`, ['f 0']],
  ['quoting functions between quotes', `CREATE FUNCTION f(p text, q text, r text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE 'SELECT ''' || quote_literal(p) || '''';
  EXECUTE 'SELECT * FROM "' || quote_ident(q) || '"';
  EXECUTE format('SELECT * FROM "%I"', r);
END $$;`, ['f 0', 'f 1', 'f 2']],
  ['quotes that are cut off or replaced again', `CREATE FUNCTION f(p text, q text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE 'SELECT ' || substr(quote_literal(p), 2);
  EXECUTE 'SELECT * FROM t WHERE a = ' || replace(quote_literal(q), '''', '');
END $$;`, ['f 0', 'f 1']],
  ['quoting functions and doubled quotes where they belong', `CREATE FUNCTION f(p text, q text, r text[], s text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE 'SELECT ' || quote_nullable(p) || ' FROM ' || quote_ident(q);
  EXECUTE format('SELECT %s FROM t WHERE a = %L', (SELECT string_agg(quote_ident(x), ', ') FROM unnest(r) x), s);
  EXECUTE 'SELECT ''' || replace(p, '''', '''''') || ''' FROM "' || replace(q, '"', '""') || '"';
END $$;`, []],
  ['two values in one quote_literal between quotes', `CREATE FUNCTION f(p text, q text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE 'SELECT ''' || quote_literal(p || q) || '''';
END $$;`, ['f 0', 'f 1']],
  ['a check in the block of the statement', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  IF p NOT IN ('a') THEN RAISE EXCEPTION 'x'; END IF;
  EXECUTE p;
EXCEPTION WHEN others THEN RAISE NOTICE 'failed';
END $$;`, []],
  ['handlers that end the function or raise again', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  BEGIN
    IF p NOT IN ('a') THEN RAISE EXCEPTION 'x'; END IF;
  EXCEPTION WHEN raise_exception THEN RAISE; WHEN others THEN RETURN;
  END;
  EXECUTE p;
END $$;`, []],
  ['a statement in the handler of the check', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  IF p NOT IN ('a') THEN RAISE EXCEPTION 'x'; END IF;
  PERFORM 1;
EXCEPTION WHEN others THEN
  EXECUTE 'INSERT INTO log VALUES (''' || p || ''')';
END $$;`, ['f 0']],
  ['a handler that goes on although the block returns', `CREATE FUNCTION f(p text) RETURNS text LANGUAGE plpgsql AS $$
DECLARE q text := 'x';
BEGIN
  BEGIN
    q := p;
    RETURN g(1);
  EXCEPTION WHEN others THEN RAISE NOTICE 'x';
  END;
  EXECUTE q;
END $$;`, ['f 0']],
  ['a value from the middle of a block with a handler', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE q text := 'x';
BEGIN
  BEGIN
    q := 'SELECT ' || p;
    PERFORM g();
    q := 'SELECT 1';
  EXCEPTION WHEN others THEN NULL;
  END;
  EXECUTE q;
END $$;`, ['f 0']],
  ['format with two versions of its template', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE q text := 'SELECT * FROM t WHERE true';
BEGIN
  IF p IS NOT NULL THEN q := q || ' AND name = ''%s'''; END IF;
  EXECUTE format(q, p);
END $$;`, ['f 0']],
  ['EXIT takes the value out of the loop', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE q text; i int;
BEGIN
  FOR i IN 1..3 LOOP
    IF i = 2 THEN q := 'SELECT ' || p; EXIT; END IF;
  END LOOP;
  EXECUTE q;
END $$;`, ['f 0']],
  ['a variable of an inner block hides the one outside', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE q text := p;
BEGIN
  DECLARE q text := 'SELECT 1';
  BEGIN
    PERFORM 1;
  END;
  EXECUTE q;
END $$;`, ['f 0']],
  ['encode with escape gives the text back', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE 'SELECT ' || encode(p::bytea, 'escape');
  EXECUTE 'SELECT ''' || encode(p::bytea, 'hex') || '''';
END $$;`, ['f 0']],
  ['ALIAS FOR $1', `CREATE FUNCTION f(text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE p ALIAS FOR $1;
BEGIN
  EXECUTE 'SELECT ' || p;
END $$;`, ['f 0']],
  ['fixed text over two lines', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE 'SELECT * FROM t '
          'WHERE a = $1' USING p;
END $$;`, []],
  ['rows that are made of the argument', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE r record;
BEGIN
  FOR r IN SELECT trim(x) AS name FROM regexp_split_to_table(p, ',') x LOOP
    EXECUTE 'DELETE FROM ' || r.name;
  END LOOP;
END $$;`, ['f 0']],
  ['a pattern that reads line by line', fn('p text', "BEGIN\n IF p ~ '(?n)^[a-z]+$' THEN EXECUTE 'SELECT ' || p; END IF;\nEND"), ['f 0']],
];
for (const [name, sql, open] of CASES) {
  test(`argument of a stored function: ${name}`, () => {
    const out = scan(sql);
    assert.deepEqual(openOf(out), open);
    assert.equal(out.problems.size, 0);
    // An argument that is open is also a place to check, and never a warning by itself.
    assert.equal(out.sites.some((s) => s.level === 'check' && s.origin === 'param'), open.length > 0);
    assert.ok(out.sites.every((s) => s.level !== 'first'));
  });
}

test('a later definition replaces an earlier one, and the place names its line', () => {
  const before = { path: 'db/2_a.sql', text: execute('p_a text', "'SELECT ' || p_a") };
  const after = { path: 'db/10_b.sql', text: execute('p_a text', "'SELECT ' || quote_ident(p_a)") };
  assert.deepEqual(openOf(scanSqlFunctions([after, before])), []);
  const { sites } = scanSqlFunctions([before]);
  assert.deepEqual(sites.map((s) => [s.file, s.line, s.level, s.value, s.place, s.runs.line]), [['db/2_a.sql', 3, 'check', 'p_a', 'a select list', 3]]);
});

const MIGRATION = `exports.up = (pool) => pool.query(\`\n${execute('p_a text', "'SELECT * FROM t ORDER BY ' || p_a")}\n\`);\n`;
test('a function inside a migration that is written in JavaScript', () => {
  assert.deepEqual(openOf(scanSqlFunctions([{ path: 'migrations/1.js', text: MIGRATION }])), ['f 0']);
  assert.deepEqual(openOf(scanSqlFunctions([{ path: 'migrations/1.js', text: MIGRATION.replaceAll('$$', () => '$body$') }])), ['f 0']);
});

const N = 200_000;
const body = (text, head = 'CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$ ') => `${head}${text} $$;`;
// Inputs that run the argument p. A place or a problem has to be left of them, however long they are.
const LARGE = {
  'a sum': (n) => body(`BEGIN EXECUTE 'a' ${'|| p '.repeat(n / 5)}; END`),
  'a sum of fixed text': (n) => body(`BEGIN EXECUTE 'a' ${"|| 'b' ".repeat(n / 7)}|| p; END`),
  'brackets': (n) => body(`BEGIN EXECUTE ${'('.repeat(n / 2)}p${')'.repeat(n / 2)}; END`),
  'calls inside each other': (n) => body(`BEGIN EXECUTE ${'f('.repeat(n / 4)}p${')'.repeat(n / 4)}; END`),
  'calls in PERFORM': (n) => body(`BEGIN PERFORM ${'f('.repeat(n / 4)}p${')'.repeat(n / 4)}; EXECUTE p; END`),
  'conditions': (n) => body(`DECLARE q text := ''; BEGIN ${'IF p IS NOT NULL THEN q := q || p; END IF; '.repeat(n / 40)}EXECUTE q; END`),
  'loops inside each other': (n) => body(`DECLARE q text := ''; BEGIN ${'FOR r IN 1..3 LOOP q := q || p; '.repeat(n / 500)}${'END LOOP; '.repeat(n / 500)}EXECUTE q; END`),
  'arguments': (n) => `CREATE FUNCTION f(${'p text, '.repeat(n / 8)}x int) RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE p; END $$;`,
  'variables': (n) => body(`DECLARE ${'a text := p; '.repeat(n / 13)}BEGIN EXECUTE a; END`),
  'arguments of format': (n) => body(`BEGIN EXECUTE format('${'%s'.repeat(n / 4)}', ${'p,'.repeat(n / 8)}p); END`),
  'a pattern': (n) => body(`BEGIN IF p !~ '^[${'\\\\a'.repeat(n / 8)}$' THEN RAISE EXCEPTION 'x'; END IF; EXECUTE p; END`),
  'statements': (n) => body(`DECLARE a int; BEGIN ${'a := 1; '.repeat(n / 8)}EXECUTE p; END`),
  'statements beyond the number of words that are read': (n) => body(`DECLARE a int; BEGIN ${'a := 1; '.repeat(n / 3)}EXECUTE p; END`),
};
for (const [name, make] of Object.entries(LARGE)) {
  test(`a large stored function keeps its place: ${name}`, () => {
    for (const n of [2000, N / 4, N]) {
      const out = scan(make(n));
      assert.ok(out.sites.some((s) => s.level === 'check') || out.problems.has('x.sql'), `${n}`);
      if (n === 2000) assert.ok(out.sites.some((s) => s.level === 'check'));
    }
  });
}

// Broken or endless text: it only has to be read to its end.
const BROKEN = {
  'headers without a body': 'create function '.repeat(N / 16),
  'headers with an open bracket': 'create function f( execute '.repeat(N / 27),
  'open dollar quotes': 'do $a$ execute '.repeat(N / 15),
  'blocks that do not end': body('BEGIN '.repeat(N / 6)),
  'comments that do not end': body(`BEGIN ${'/*'.repeat(N / 2)}`),
  'quotes that do not end': `create function f(p text) returns void as '${"''".repeat(N / 2)}execute`,
  'conditions with AND': body(`BEGIN IF ${"p = 'a' AND ".repeat(N / 12)}p = 'b' THEN EXECUTE p; END IF; END`),
  'blocks without quotes that do not end': 'create function f(p text) returns text begin atomic select case '.repeat(N / 64),
  'one block without quotes that does not end': `create function f(p text) returns text begin atomic ${'select case p when f(p) then 1 '.repeat(N / 31)}`,
  'NOT': body(`BEGIN IF ${'NOT '.repeat(N / 4)}p = 'b' THEN EXECUTE p; END IF; END`),
};
for (const [name, text] of Object.entries(BROKEN)) {
  test(`a large crafted text is read to its end: ${name}`, { timeout: 15_000 }, () => {
    assert.ok(Array.isArray(scan(text).sites));
  });
}

// Shapes that hid a statement or a check once.
const nested = (n, text) => body(`BEGIN EXECUTE ${"CASE WHEN p IS NULL THEN 'a' ELSE ".repeat(n)}${text} ${'END '.repeat(n)}; END`);
const HIDDEN = {
  'three CASE inside each other': () => assert.deepEqual(openOf(scan(nested(3, 'p'))), ['f 0']),
  'SELECT INTO with the variable in front': () => assert.deepEqual(openOf(scan(body("DECLARE q text; BEGIN SELECT INTO q 'SELECT ' || p; EXECUTE q; END"))), ['f 0']),
  'SELECT INTO with a column': () => assert.equal(scan(body('DECLARE q text; BEGIN SELECT INTO q name FROM t WHERE a = p; EXECUTE q; END')).sites[0]?.level, 'check'),
  'more than 60 IF inside each other': () => {
    const out = scan(body(`BEGIN ${'IF p IS NOT NULL THEN '.repeat(61)}EXECUTE p; ${'END IF; '.repeat(61)}END`));
    assert.ok(out.sites.some((s) => s.level === 'check') || out.problems.has('x.sql'));
  },
  'quote_literal between quotes': () => assert.deepEqual(openOf(scan(body("BEGIN EXECUTE 'SELECT ''' || quote_literal(p) || ''''; END"))), ['f 0']),
  'quote_ident between quotes': () => assert.deepEqual(openOf(scan(body("BEGIN EXECUTE 'SELECT ''' || quote_ident(p) || ''''; END"))), ['f 0']),
  'format %L between quotes': () => assert.deepEqual(openOf(scan(body("BEGIN EXECUTE format('SELECT ''%L''', p); END"))), ['f 0']),
  'functions with the same name and other types': () => assert.deepEqual(openOf(scan(`${body('BEGIN EXECUTE p; END')}\nCREATE FUNCTION f(p int) RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1; END $$;`)), ['f 0']),
  'functions with the same name in two schemas': () => assert.deepEqual(openOf(scan(`${body('BEGIN EXECUTE p; END', 'CREATE FUNCTION a.f(p text) RETURNS void LANGUAGE plpgsql AS $$ ')}\nCREATE FUNCTION b.f(p text) RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1; END $$;`)), ['f 0']),
  'an exception that the block itself catches': () => assert.deepEqual(openOf(scan(body("BEGIN BEGIN IF p NOT IN ('a') THEN RAISE EXCEPTION 'x'; END IF; EXCEPTION WHEN others THEN NULL; END; EXECUTE p; END"))), ['f 0']),
  'an argument that eight functions pass on': () => {
    const wrappers = Array.from({ length: 8 }, (_, i) => `CREATE FUNCTION f${i + 1}(p text) RETURNS void LANGUAGE sql AS $$ SELECT f${i + 2}(p) $$;`);
    assert.equal(openOf(scan([...wrappers, body('BEGIN EXECUTE p; END', 'CREATE FUNCTION f9(p text) RETURNS void LANGUAGE plpgsql AS $$ ')].join('\n'))).length, 9);
  },
  // In a template literal \$ means the same as $.
  'dollar quotes with a backslash in a JavaScript migration': () => assert.deepEqual(openOf(scanSqlFunctions([{ path: 'migrations/1.js', text: MIGRATION.replaceAll('$$', () => '\\$\\$') }])), ['f 0']),
  'one place in a loop is listed once': () => assert.equal(scan(body("DECLARE r record; BEGIN FOR r IN SELECT name FROM users LOOP EXECUTE 'DROP TABLE ' || r.name; END LOOP; END")).sites.length, 1),
};
for (const [name, run] of Object.entries(HIDDEN)) test(`a stored function that hides nothing: ${name}`, run);

// The argument chooses rows only: what the rows hold was read from the database.
const STORED = [
  ['a column chosen by the argument', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE q text;
BEGIN
  SELECT INTO q name FROM t WHERE a = p;
  EXECUTE q;
END $$;`, 'name'],
  ['SELECT * INTO a record', `CREATE FUNCTION f(p int) RETURNS void LANGUAGE plpgsql AS $$
DECLARE r record;
BEGIN
  SELECT * INTO r FROM users WHERE id = p;
  EXECUTE 'DROP TABLE ' || r.name;
END $$;`, 'r.name'],
  ['RETURNING INTO', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE q text;
BEGIN
  INSERT INTO names (name) VALUES (p) RETURNING name INTO q;
  EXECUTE 'DROP TABLE ' || q;
END $$;`, 'name'],
  ['FETCH INTO', `CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$
DECLARE c CURSOR FOR SELECT name FROM names; q text;
BEGIN
  OPEN c;
  LOOP
    FETCH c INTO q;
    EXIT WHEN NOT FOUND;
    EXECUTE 'DROP TABLE ' || q;
  END LOOP;
END $$;`, 'q'],
  ['the argument chooses the rows only', `CREATE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE r record;
BEGIN
  FOR r IN SELECT table_name FROM registry WHERE owner = p LOOP
    EXECUTE 'DELETE FROM ' || r.table_name;
  END LOOP;
END $$;`, 'r.table_name'],
];
for (const [name, sql, value] of STORED) {
  test(`a stored function runs what a table holds: ${name}`, () => {
    const out = scan(sql);
    assert.deepEqual(openOf(out), []);
    assert.deepEqual(out.sites.map((s) => [s.level, s.origin, s.value]), [['check', 'stored', value]]);
  });
}

test('one signature is one function, however its types are written', () => {
  const [one, two] = [`CREATE FUNCTION public.f(p varchar(20), n int, list int[]) RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE p; END $$;`, `CREATE OR REPLACE FUNCTION f(p character varying, n integer, list integer[] DEFAULT NULL) RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1; END $$;`];
  assert.deepEqual(openOf(scanSqlFunctions([{ path: 'db/1.sql', text: one }, { path: 'db/2.sql', text: two }])), []);
  // Another type is another function, unless the old one is dropped.
  const other = 'CREATE FUNCTION f(p bigint, s text) RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1; END $$;';
  const first = { path: 'db/1.sql', text: 'CREATE FUNCTION f(p int, s text) RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE s; END $$;' };
  assert.deepEqual(openOf(scanSqlFunctions([first, { path: 'db/2.sql', text: other }])), ['f 1']);
  assert.deepEqual(openOf(scanSqlFunctions([first, { path: 'db/2.sql', text: `DROP FUNCTION f(int, text);\n${other}` }])), []);
});

test('functions of two directories do not replace each other', () => {
  const runs = execute('p_a text', "'SELECT ' || p_a");
  const quotes = execute('p_a text', "'SELECT ' || quote_ident(p_a)");
  const open = (...files) => openOf(scanSqlFunctions(files.map(([path, text]) => ({ path, text }))));
  // Two apps, and a dump beside the migrations.
  assert.deepEqual(open(['apps/a/db/f.sql', runs], ['apps/b/db/f.sql', quotes]), ['f 0']);
  assert.deepEqual(open(['db/migrations/1.sql', quotes], ['db/functions/f.sql', runs]), ['f 0']);
  // Migrations with a directory for each step.
  assert.deepEqual(open(['prisma/migrations/20260101_a/migration.sql', runs], ['prisma/migrations/20260202_b/migration.sql', quotes]), []);
  assert.deepEqual(open(['db/v2/f.sql', runs], ['db/v10/f.sql', quotes]), []);
  // The way back in a directory of its own.
  assert.deepEqual(open(['deploy/f.sql', quotes], ['revert/f.sql', runs]), []);
});

test('a function whose body stands without quotes', () => {
  const runs = `${execute('p text', 'p')}\n`;
  for (const rest of ['LANGUAGE sql RETURN f(p);', 'RETURN f(p)', 'BEGIN ATOMIC SELECT f(p); END;', "BEGIN ATOMIC\n  SELECT CASE n WHEN 1 THEN 'a' ELSE 'b' END;\n  SELECT 1;\n  SELECT f(p);\nEND;"]) {
    assert.deepEqual(openOf(scan(`${runs}CREATE FUNCTION g(n int, p text) RETURNS void ${rest}`)), ['f 0', 'g 1'], rest);
  }
  assert.deepEqual(openOf(scan(`${runs}CREATE FUNCTION g(p text) RETURNS void RETURN f('SELECT 1');\nCREATE FUNCTION h(p text) RETURNS void BEGIN ATOMIC SELECT 1; END;\nCREATE FUNCTION i(p text) RETURNS void LANGUAGE sql AS $$ SELECT f(p) $$;`)), ['f 0', 'i 0']);
});

test('the way back of a migration does not replace its way forward', () => {
  const text = "exports.up = (pool) => pool.query(`CREATE OR REPLACE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE p; END $$;`);\nexports.down = (pool) => pool.query(`CREATE OR REPLACE FUNCTION f(p text) RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1; END $$;`);";
  assert.deepEqual(openOf(scanSqlFunctions([{ path: 'migrations/1.js', text }])), ['f 0']);
});

test('a stored function in a JavaScript literal is read as the database gets it', () => {
  const read = (path, text) => {
    const out = scanSqlFunctions([{ path, text }]);
    return [openOf(out), out.sites.map((s) => [s.level, s.line, s.value])];
  };
  // The line of the literal, because its own lines are written as \n.
  assert.deepEqual(read('migrations/2.js', "module.exports.up = (db) =>\n  db.query('CREATE FUNCTION f(p text) RETURNS void AS $$\\nBEGIN\\n  -- build it\\n  EXECUTE \\'SELECT * FROM t ORDER BY \\' || p;\\nEND $$ LANGUAGE plpgsql');"), [['f 0'], [['check', 2, 'p']]]);
  // In a template literal \\w is \w.
  assert.deepEqual(read('migrations/3.ts', "export async function up(db: any) {\n  await db.query(`CREATE FUNCTION f(p text) RETURNS void AS \\$body\\$\n  BEGIN\n    IF p !~ '^[\\\\w.]+$' THEN RAISE EXCEPTION 'x'; END IF;\n    EXECUTE 'SELECT * FROM t ORDER BY ' || p;\n  END \\$body\\$ LANGUAGE plpgsql`);\n}"), [[], [['low', 5, 'p']]]);
});

test('a number directly behind a minus sign in a stored function', () => {
  const { sites } = scan(`CREATE FUNCTION f(p int) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE 'SELECT * FROM t WHERE a = b-' || p || ' AND c = 1';
  EXECUTE 'SELECT * FROM t WHERE a = b - ' || p;
END $$;`);
  assert.deepEqual(sites.map((s) => [s.level, s.line]), [['check', 3], ['low', 4]]);
  assert.match(sites[0].note, /second minus sign/);
});
