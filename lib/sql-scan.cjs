'use strict';

const { allowsPlaintext, readConninfo } = require('./conninfo.cjs');

// Single-pass O(N) PostgreSQL-aware lexical normalizer for static SQL review.
// Preserves 1-based line numbers and caps normalized statement buffers to stay strictly linear-time.

const DEFAULT_MAX_STATEMENT_CHARS = 65536;
const IDENT_CHAR_RE = /[A-Za-z0-9_$]/;

function isEscapeStringPrefix(text, quoteIndex) {
  if (quoteIndex < 1) return false;
  const prev = text[quoteIndex - 1];
  if (prev !== 'E' && prev !== 'e') return false;
  return quoteIndex < 2 || !IDENT_CHAR_RE.test(text[quoteIndex - 2]);
}

function matchDollarTag(text, index) {
  if (text[index] !== '$') return null;
  if (index > 0 && IDENT_CHAR_RE.test(text[index - 1])) return null;
  let end = index + 1;
  const limit = Math.min(text.length, index + 66);
  if (end < limit && /[A-Za-z_]/.test(text[end])) {
    end++;
    while (end < limit && /[A-Za-z0-9_]/.test(text[end])) end++;
  }
  if (end < text.length && text[end] === '$') return text.slice(index, end + 1);
  return null;
}

// Collapses balanced (including PostgreSQL nested) /* ... */ comments on a single SQL line
// outside single-quoted (including E'...') and double-quoted literals.
function stripInlineBlockComments(line) {
  if (typeof line !== 'string' || !line.includes('/*')) return line;
  let out = '';
  let i = 0;
  let inSingle = false;
  let inEscapeSingle = false;
  let inDouble = false;
  const n = line.length;
  while (i < n) {
    const ch = line[i];
    if (inSingle) {
      out += ch;
      if (inEscapeSingle && ch === '\\' && i + 1 < n) {
        out += line[i + 1];
        i += 2;
        continue;
      }
      if (ch === "'") {
        if (line[i + 1] === "'") {
          out += "'";
          i += 2;
          continue;
        }
        inSingle = false;
        inEscapeSingle = false;
      }
      i++;
      continue;
    }
    if (inDouble) {
      out += ch;
      if (ch === '"') {
        if (line[i + 1] === '"') {
          out += '"';
          i += 2;
          continue;
        }
        inDouble = false;
      }
      i++;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      inEscapeSingle = isEscapeStringPrefix(line, i);
      out += ch;
      i++;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === '/' && line[i + 1] === '*') {
      let depth = 1;
      let j = i + 2;
      while (j < n && depth > 0) {
        if (line[j] === '/' && line[j + 1] === '*') {
          depth++;
          j += 2;
        } else if (line[j] === '*' && line[j + 1] === '/') {
          depth--;
          j += 2;
        } else {
          j++;
        }
      }
      if (depth === 0) {
        out += ' ';
        i = j;
        continue;
      }
      // Unclosed block comment on this line; leave remainder untouched for line matching.
      out += line.slice(i);
      break;
    }
    out += ch;
    i++;
  }
  return out;
}

// Collapses balanced (including nested) /* ... */ comments regardless of surrounding JS/TS quotes,
// used only as an additive review view for embedded SQL strings in application source files.
function stripAnyBlockComments(line) {
  if (typeof line !== 'string' || !line.includes('/*')) return line;
  let out = '';
  let i = 0;
  const n = line.length;
  while (i < n) {
    if (line[i] === '/' && line[i + 1] === '*') {
      let depth = 1;
      let j = i + 2;
      while (j < n && depth > 0) {
        if (line[j] === '/' && line[j + 1] === '*') {
          depth++;
          j += 2;
        } else if (line[j] === '*' && line[j + 1] === '/') {
          depth--;
          j += 2;
        } else {
          j++;
        }
      }
      if (depth === 0) {
        out += ' ';
        i = j;
        continue;
      }
      out += line.slice(i);
      break;
    }
    out += line[i];
    i++;
  }
  return out;
}

// ---------------------------------------------------------------------------
// psql COPY ... FROM STDIN data blocks.
// psql sends a top-level COPY ... FROM STDIN statement and then reads that COPY's data from the
// script itself: the lines after the line that holds the statement's ';', up to a line that is
// exactly '\.' or the end of the input. A \copy ... from stdin meta-command line reads its data
// the same way, from the line after it. psql reads lines up to '\n', so '\.\r\n' also ends the
// data and a lone '\r' does not end a line. The rows are data, not SQL: an apostrophe, a double
// quote, '/*' or '$$' in them must not swallow, join or shift the statements around the block,
// and line numbers stay exact. psql still runs the rows as SQL when the COPY itself fails (a
// missing table, for example) and ON_ERROR_STOP is off, so both scans keep the rows covered the
// way they were before: each block is split into statements and segments of its own, which start
// fresh at the block's first row and end at its last one. A block the scan opens where psql would
// not therefore only cuts statements at its edges; it never hides a row from the checks.
// ---------------------------------------------------------------------------

// Any COPY statement contains this; text without it has no data block to look for.
const COPY_HINT_RE = /copy/i;
const NO_BLOCKS = Object.freeze([]);

// The data block whose first row starts at index start: rowsEnd is where its last row ends, before
// the line break that ends it, and end is just past the '\.' line. end is `to` when the data runs
// to the end of the input.
function copyDataExtent(text, start, to) {
  let lineStart = start;
  for (let i = start; i < to; i++) {
    if (text.charCodeAt(i) !== 10) continue;
    const length = i - lineStart;
    if (
      (length === 2 || (length === 3 && text.charCodeAt(lineStart + 2) === 13)) &&
      text.charCodeAt(lineStart) === 92 &&
      text.charCodeAt(lineStart + 1) === 46
    )
      return { start, rowsEnd: trimLastLineBreak(text, start, lineStart), end: i + 1 };
    lineStart = i + 1;
  }
  return { start, rowsEnd: trimLastLineBreak(text, start, to), end: to };
}

// stop, moved back over one line break (\n, \r\n or \r) that ends text[start, stop).
function trimLastLineBreak(text, start, stop) {
  let end = stop;
  if (end > start && text.charCodeAt(end - 1) === 10) end--;
  if (end > start && text.charCodeAt(end - 1) === 13) end--;
  return end;
}

// Line breaks in text[from, to), counted the way the line numbers count them: \r\n, \r or \n.
function countLineBreaks(text, from, to) {
  let count = 0;
  for (let i = from; i < to; i++) {
    const c = text.charCodeAt(i);
    if (c === 10) {
      count++;
    } else if (c === 13) {
      count++;
      if (i + 1 < to && text.charCodeAt(i + 1) === 10) i++;
    }
  }
  return count;
}

// The index of the closing dollar-quote tag in text[from, end), or -1. Data blocks in skips (in
// order, from index k on) are not searched: the tag that ends a quote spanning a block is after it.
function findDollarClose(text, tag, from, end, skips, k) {
  const last = end - tag.length;
  while (k < skips.length && skips[k].start < from) k++;
  for (let j = from; j <= last; j++) {
    if (k < skips.length && j === skips[k].start) {
      j = skips[k++].end - 1;
      continue;
    }
    if (text.charCodeAt(j) === 36 && text.startsWith(tag, j)) return j;
  }
  return -1;
}

// Replaces single-quoted (including E''), dollar-quoted strings and comments with '' / spaces so
// statement classification reads only SQL keywords and identifiers. Double-quoted identifiers are
// kept so a quoted "SELECT" or "INTO" is never mistaken for a keyword.
function maskSqlStringLiterals(text, maskQuotedIds = true) {
  let out = '';
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    const escapeString =
      (ch === 'E' || ch === 'e') && text[i + 1] === "'" && (i === 0 || !IDENT_CHAR_RE.test(text[i - 1]));
    if (escapeString || ch === "'") {
      out += "''";
      i += escapeString ? 2 : 1;
      while (i < n) {
        if (escapeString && text[i] === '\\' && i + 1 < n) {
          i += 2;
          continue;
        }
        if (text[i] === "'") {
          if (text[i + 1] === "'") {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === '$') {
      const tag = matchDollarTag(text, i);
      if (tag) {
        const close = text.indexOf(tag, i + tag.length);
        out += "''";
        i = close === -1 ? n : close + tag.length;
        continue;
      }
    }
    if (ch === '"' && maskQuotedIds) {
      // A quoted identifier is one opaque word, so its text never counts as a keyword.
      let j = i + 1;
      while (j < n) {
        if (text[j] === '"') {
          if (text[j + 1] === '"') {
            j += 2;
            continue;
          }
          j++;
          break;
        }
        j++;
      }
      out += ' _qid_ ';
      i = j;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function firstKeyword(code) {
  const m = /^\s*(?:_qid_|[A-Za-z_][A-Za-z0-9_$]*)/.exec(code);
  return m ? m[0].toLowerCase() : '';
}

// Returns the first parenthesis-depth-0 keyword after a WITH clause (the main statement of a CTE).
function cteMainVerb(code) {
  let depth = 0;
  const tokens = code.match(/[()]|[A-Za-z_][A-Za-z0-9_$]*/g) || [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t === '(') depth++;
    else if (t === ')') depth = Math.max(0, depth - 1);
    else if (depth === 0 && i > 0) {
      const lower = t.toLowerCase();
      if (['select', 'insert', 'update', 'delete', 'merge'].includes(lower)) return lower;
    }
  }
  return 'select';
}

const SELECT_INTO_RE =
  /\bSELECT\b[\s\S]{0,4096}?\bINTO\s+(?:(?:TEMP|TEMPORARY|UNLOGGED)\s+)?(?:TABLE\s+)?(?!(?:STRICT\b|\$))(?:_qid_|[A-Za-z_][A-Za-z0-9_$]*)/i;
const CTAS_RE = /\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:TEMP|TEMPORARY|UNLOGGED)\s+)?TABLE\b[\s\S]{0,4096}?\bAS\b\s*(?:WITH\b|SELECT\b|VALUES\b|\(\s*SELECT\b)/i;
const REFRESH_MV_RE = /\bREFRESH\s+MATERIALIZED\s+VIEW\b/i;
const ROW_LOCK_RE = /\bFOR\s+(?:NO\s+KEY\s+UPDATE|KEY\s+SHARE|UPDATE|SHARE)\b/i;
const SEQUENCE_MUTATION_RE = /\b(?:nextval|setval)\s*\(/i;

// v0.25.0 L1 statement classification (sqlguard-bench, Zenodo 10.5281/zenodo.23927631):
// a statement is not read-only just because its first keyword is SELECT/WITH. Write-capable
// SELECT forms (SELECT ... INTO, CTAS, REFRESH MATERIALIZED VIEW) and CTE-led DML are marked
// writes; row locks and sequence mutations are marked locks (they fail on a read-only role too).
function classifySqlStatement(text) {
  const code = maskSqlStringLiterals(typeof text === 'string' ? text : '');
  const lead = firstKeyword(code);
  const kinds = [];
  let writes = false;
  let locks = false;
  if (lead === 'with') {
    const main = cteMainVerb(code);
    if (['insert', 'update', 'delete', 'merge'].includes(main)) {
      writes = true;
      kinds.push('cte_' + main);
    }
  }
  if (SELECT_INTO_RE.test(code)) {
    writes = true;
    kinds.push('select_into');
  }
  if (CTAS_RE.test(code)) {
    writes = true;
    kinds.push('ctas');
  }
  if (REFRESH_MV_RE.test(code)) {
    writes = true;
    kinds.push('refresh_materialized_view');
  }
  if (ROW_LOCK_RE.test(code)) {
    locks = true;
    kinds.push('row_lock');
  }
  if (SEQUENCE_MUTATION_RE.test(code)) {
    locks = true;
    kinds.push('sequence_state');
  }
  return { writes, locks, kinds, lead };
}

// Identifiers that can call into server files, large objects, extensions or other server-side
// surfaces. The allowlist below is the read-only surface default for pg_catalog calls: anything
// qualified as pg_catalog.* (or an unqualified pg_*/lo_* name) outside it is needs_review.
const READONLY_PG_CATALOG_ALLOWLIST = new Set([
  'abs', 'acos', 'age', 'array_agg', 'array_length', 'array_to_string', 'ascii', 'asin', 'atan', 'atan2',
  'avg', 'btrim', 'cardinality', 'cbrt', 'ceil', 'ceiling', 'char_length', 'character_length', 'chr',
  'clock_timestamp', 'coalesce', 'col_description', 'concat', 'concat_ws', 'convert', 'convert_from', 'convert_to',
  'cos', 'cot', 'count', 'current_database', 'current_date', 'current_query', 'current_schema', 'current_schemas',
  'current_setting', 'current_time', 'current_timestamp', 'current_user', 'date_bin', 'date_part', 'date_trunc',
  'decode', 'degrees', 'dense_rank', 'div', 'encode', 'exp', 'extract', 'first_value', 'floor', 'format',
  'generate_series', 'greatest', 'height', 'initcap', 'isempty', 'isfinite', 'json_agg', 'json_array_elements', 'pg_get_serial_sequence',
  'json_array_elements_text', 'json_array_length', 'json_build_array', 'json_build_object', 'json_each',
  'json_each_text', 'json_object', 'json_object_agg', 'json_object_keys', 'json_populate_record',
  'json_populate_recordset', 'json_strip_nulls', 'json_to_record', 'json_to_recordset', 'json_typeof',
  'jsonb_agg', 'jsonb_array_elements', 'jsonb_array_elements_text', 'jsonb_array_length', 'jsonb_build_array',
  'jsonb_build_object', 'jsonb_each', 'jsonb_each_text', 'jsonb_object', 'jsonb_object_agg', 'jsonb_object_keys',
  'jsonb_pretty', 'jsonb_set', 'jsonb_strip_nulls', 'jsonb_typeof', 'justify_days', 'justify_hours', 'justify_interval',
  'lag', 'last_value', 'lead', 'least', 'left', 'length', 'ln', 'localtime', 'localtimestamp', 'log', 'lower',
  'lpad', 'ltrim', 'make_date', 'make_interval', 'make_time', 'make_timestamp', 'make_timestamptz', 'max',
  'md5', 'min', 'mod', 'now', 'nth_value', 'ntile', 'nullif', 'num_nonnulls', 'num_nulls', 'numeric_scale',
  'obj_description', 'octet_length', 'percent_rank', 'percentile_cont', 'percentile_disc', 'pg_client_encoding',
  'pg_typeof', 'pi', 'position', 'power', 'quote_ident', 'quote_literal', 'quote_nullable', 'radians', 'random',
  'rank', 'regexp_count', 'regexp_instr', 'regexp_like', 'regexp_match', 'regexp_matches', 'regexp_replace',
  'regexp_split_to_array', 'regexp_split_to_table', 'regexp_substr', 'repeat', 'replace', 'reverse', 'right',
  'round', 'row_number', 'row_to_json', 'rpad', 'rtrim', 'scale', 'session_user', 'setseed', 'sha256', 'sign',
  'sin', 'split_part', 'sqrt', 'starts_with', 'statement_timestamp', 'stddev', 'stddev_pop', 'stddev_samp',
  'string_agg', 'string_to_array', 'strpos', 'substr', 'substring', 'sum', 'tan', 'timeofday', 'to_char',
  'to_date', 'to_json', 'to_jsonb', 'to_number', 'to_timestamp', 'transaction_timestamp', 'translate', 'trim',
  'trunc', 'unnest', 'upper', 'user', 'variance', 'var_pop', 'var_samp', 'version', 'width_bucket', 'xmlagg',
  'xpath', 'xpath_exists',
]);
const DANGER_SQL_FUNCTIONS = new Set([
  'pg_read_file', 'pg_read_binary_file', 'pg_stat_file', 'pg_ls_dir', 'pg_ls_logdir', 'pg_ls_waldir',
  'pg_ls_tmpdir', 'pg_ls_archive_statusdir', 'pg_ls_logicalsnapdir', 'pg_ls_logicalmapdir', 'pg_ls_replslotdir',
  'pg_ls_histfile', 'lo_import', 'lo_export', 'lo_from_bytea', 'lo_get', 'lo_put', 'lo_create', 'lo_unlink',
  'lo_open', 'lo_close', 'lo_write', 'lo_read', 'lo_lseek', 'lo_lseek64', 'lo_tell', 'lo_tell64', 'lo_truncate',
  'lo_truncate64', 'dblink_connect_u', 'dblink_exec', 'query_to_xml',
  'query_to_xmlschema', 'query_to_xml_and_xmlschema', 'cursor_to_xml', 'cursor_to_xmlschema', 'table_to_xml',
  'table_to_xmlschema', 'table_to_xml_and_xmlschema', 'schema_to_xml', 'pg_sleep', 'pg_advisory_lock',
  'pg_advisory_xact_lock', 'pg_try_advisory_lock',
]);

// Calls that an application makes as a matter of course: a message to those that listen, and locks that it names itself.
// They reach no file and no program. They are not read-only either, so they stay out of the allowlist and are reported
// on a read-only surface.
const APPLICATION_SQL_FUNCTIONS = new Set([
  'pg_notify', 'pg_advisory_lock', 'pg_advisory_lock_shared', 'pg_advisory_unlock', 'pg_advisory_unlock_shared',
  'pg_advisory_unlock_all', 'pg_advisory_xact_lock', 'pg_advisory_xact_lock_shared', 'pg_try_advisory_lock',
  'pg_try_advisory_lock_shared', 'pg_try_advisory_xact_lock', 'pg_try_advisory_xact_lock_shared',
]);

// A name from the scanned file is cut in a message, so that the message stays within 300 characters.
const shortName = (name) => (name.length > 40 ? name.slice(0, 37) + '...' : name);

// Extracts function calls (schema-qualified, double-quoted, Unicode-escaped U&"...") from SQL with
// single-quoted literals already masked. Returns [{schema, name, key}] lowercased.
function extractSqlFunctionCalls(maskedText) {
  const tokens = [];
  let i = 0;
  const n = maskedText.length;
  const isIdentStart = (c) => /[A-Za-z_\u0080-\uffff]/.test(c);
  const isIdentPart = (c) => /[A-Za-z0-9_$\u0080-\uffff]/.test(c);
  while (i < n) {
    const ch = maskedText[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    // Unicode-escaped quoted identifier: U&"..."/u&"..."
    if ((ch === 'U' || ch === 'u') && maskedText[i + 1] === '&' && maskedText[i + 2] === '"') {
      let j = i + 3;
      let raw = '';
      while (j < n) {
        if (maskedText[j] === '"') {
          if (maskedText[j + 1] === '"') {
            raw += '"';
            j += 2;
            continue;
          }
          j++;
          break;
        }
        raw += maskedText[j++];
      }
      const decoded = raw.replace(/\\([0-9A-Fa-f]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
      tokens.push({ type: 'ident', value: decoded.toLowerCase() });
      i = j;
      continue;
    }
    if (ch === '"') {
      let j = i + 1;
      let raw = '';
      while (j < n) {
        if (maskedText[j] === '"') {
          if (maskedText[j + 1] === '"') {
            raw += '"';
            j += 2;
            continue;
          }
          j++;
          break;
        }
        raw += maskedText[j++];
      }
      tokens.push({ type: 'ident', value: raw.toLowerCase() });
      i = j;
      continue;
    }
    if (isIdentStart(ch)) {
      let j = i + 1;
      while (j < n && isIdentPart(maskedText[j])) j++;
      tokens.push({ type: 'ident', value: maskedText.slice(i, j).toLowerCase() });
      i = j;
      continue;
    }
    if (ch === "'") {
      // masked '' placeholder
      i += 2;
      continue;
    }
    tokens.push({ type: 'punct', value: ch });
    i++;
  }
  const calls = [];
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k];
    if (t.type !== 'ident') continue;
    // schema.name(...)
    if (tokens[k + 1] && tokens[k + 1].type === 'punct' && tokens[k + 1].value === '.' && tokens[k + 2] && tokens[k + 2].type === 'ident') {
      if (tokens[k + 3] && tokens[k + 3].type === 'punct' && tokens[k + 3].value === '(') {
        calls.push({ schema: t.value, name: tokens[k + 2].value, key: `${t.value}.${tokens[k + 2].value}` });
      }
      continue;
    }
    if (tokens[k - 1] && tokens[k - 1].type === 'punct' && tokens[k - 1].value === '.') continue;
    if (tokens[k + 1] && tokens[k + 1].type === 'punct' && tokens[k + 1].value === '(') {
      calls.push({ schema: null, name: t.value, key: t.value });
    }
  }
  return calls;
}

// True when a function call is outside the read-only allowlist (default-deny for pg_catalog.*,
// lo_*, and dangerous server-access functions).
function isDisallowedReadOnlyCall(call) {
  const key = call.key;
  const bare = call.name;
  if (DANGER_SQL_FUNCTIONS.has(bare)) return true;
  if (call.schema === 'pg_catalog') return !READONLY_PG_CATALOG_ALLOWLIST.has(bare);
  if (call.schema === null) {
    if (READONLY_PG_CATALOG_ALLOWLIST.has(bare)) return false;
    if (bare.startsWith('lo_') || bare.startsWith('pg_')) return true;
    return false;
  }
  return false;
}

// Whether control 31 reports the call.
function isReportedCall(call, readOnlySurface) {
  return isDisallowedReadOnlyCall(call) && (readOnlySurface || !APPLICATION_SQL_FUNCTIONS.has(call.name));
}

const READONLY_SURFACE_SQL_RE =
  /\b(?:default_transaction_read_only\s*(?:(?:=|to)\s*)?'?(?:on|true|1)'?|SET\s+(?:SESSION\s+)?CHARACTERISTICS\s+AS\s+TRANSACTION\s+READ\s+ONLY|SET\s+(?:SESSION\s+|LOCAL\s+)?TRANSACTION\b[A-Za-z,\s]{0,200}?\bREAD\s+ONLY|START\s+TRANSACTION\s+[^;]{0,120}\bREAD\s+ONLY|BEGIN\s+(?:TRANSACTION\s+|WORK\s+)?[^;]{0,120}\bREAD\s+ONLY)/i;

function sqlTextDeclaresReadOnlySurface(text) {
  return READONLY_SURFACE_SQL_RE.test(typeof text === 'string' ? maskSqlStringLiterals(text) : '');
}

// Splits a SQL document into whitespace-normalized statements with exact 1-based line spans.
function extractSqlStatements(text, maxStmtChars = DEFAULT_MAX_STATEMENT_CHARS) {
  if (typeof text !== 'string' || !text) return [];
  const statements = [];
  // The code-segment scan finds the data blocks, so both views agree on where they are.
  const blocks = COPY_HINT_RE.test(text) ? findCopyDataBlocks(text) : NO_BLOCKS;
  extractStatementRange(text, 0, text.length, 1, maxStmtChars, blocks, statements);
  return statements;
}

// Appends the statements of text[from, to), which starts at line firstLine. Each block in blocks
// is left out of the statements around it and split into statements of its own.
function extractStatementRange(text, from, to, firstLine, maxStmtChars, blocks, statements) {
  let line = firstLine;
  let startLine = 0;
  let endLine = 0;
  let buf = '';
  let lastSpace = false;
  let bi = 0;

  function appendChar(ch) {
    if (buf.length >= maxStmtChars) return;
    buf += ch;
    lastSpace = false;
  }

  function appendSpace() {
    if (!startLine || lastSpace || buf.length >= maxStmtChars) return;
    buf += ' ';
    lastSpace = true;
  }

  function flush() {
    const trimmed = buf.trim();
    if (trimmed && startLine > 0) {
      const hints = classifySqlStatement(trimmed);
      statements.push({
        startLine,
        endLine: endLine || startLine,
        text: trimmed,
        writes: hints.writes,
        locks: hints.locks,
        kinds: hints.kinds,
      });
    }
    startLine = 0;
    endLine = 0;
    buf = '';
    lastSpace = false;
  }

  // Called after a line break that ends at j. When COPY data starts at j, splits each block
  // there into statements of its own, moves the line count past the blocks and returns the index
  // after the last '\.' line; otherwise returns j.
  function afterLineBreak(j) {
    while (bi < blocks.length && blocks[bi].start < j) bi++;
    while (bi < blocks.length && blocks[bi].start === j) {
      const block = blocks[bi++];
      if (block.rowsEnd > block.start)
        extractStatementRange(text, block.start, block.rowsEnd, line, maxStmtChars, NO_BLOCKS, statements);
      line += countLineBreaks(text, block.start, block.end);
      j = block.end;
    }
    return j;
  }

  let i = from;
  while (i < to) {
    const ch = text[i];
    if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && i + 1 < to && text[i + 1] === '\n') i++;
      line++;
      appendSpace();
      i = afterLineBreak(i + 1);
      continue;
    }
    if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v') {
      appendSpace();
      i++;
      continue;
    }
    // Single-line SQL comment: -- ...
    if (ch === '-' && i + 1 < to && text[i + 1] === '-') {
      i += 2;
      while (i < to && text[i] !== '\n' && text[i] !== '\r') i++;
      appendSpace();
      continue;
    }
    // Nested PostgreSQL block comment: /* ... */
    if (ch === '/' && i + 1 < to && text[i + 1] === '*') {
      let depth = 1;
      i += 2;
      while (i < to && depth > 0) {
        if (text[i] === '\r' || text[i] === '\n') {
          if (text[i] === '\r' && i + 1 < to && text[i + 1] === '\n') i++;
          line++;
          i = afterLineBreak(i + 1);
        } else if (text[i] === '/' && i + 1 < to && text[i + 1] === '*') {
          depth++;
          i += 2;
        } else if (text[i] === '*' && i + 1 < to && text[i + 1] === '/') {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
      appendSpace();
      continue;
    }
    // Statement delimiter
    if (ch === ';') {
      flush();
      i++;
      continue;
    }
    if (!startLine) startLine = line;
    endLine = line;
    // Single-quoted string literal (including PostgreSQL E'...' / e'...' escape strings)
    if (ch === "'") {
      const escapeMode = isEscapeStringPrefix(text, i);
      appendChar(ch);
      i++;
      while (i < to) {
        const c = text[i];
        if (c === '\r' || c === '\n') {
          if (c === '\r' && i + 1 < to && text[i + 1] === '\n') i++;
          line++;
          appendChar(' ');
          i = afterLineBreak(i + 1);
          continue;
        }
        if (escapeMode && c === '\\' && i + 1 < to) {
          appendChar(c);
          const next = text[i + 1];
          if (next === '\r' || next === '\n') {
            if (next === '\r' && i + 2 < to && text[i + 2] === '\n') i++;
            line++;
            appendChar(' ');
            i = afterLineBreak(i + 2);
            endLine = line;
            continue;
          }
          appendChar(next);
          endLine = line;
          i += 2;
          continue;
        }
        appendChar(c);
        endLine = line;
        if (c === "'") {
          if (i + 1 < to && text[i + 1] === "'") {
            appendChar("'");
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    // Double-quoted identifier
    if (ch === '"') {
      appendChar(ch);
      i++;
      while (i < to) {
        const c = text[i];
        if (c === '\r' || c === '\n') {
          if (c === '\r' && i + 1 < to && text[i + 1] === '\n') i++;
          line++;
          appendChar(' ');
          i = afterLineBreak(i + 1);
          continue;
        }
        appendChar(c);
        endLine = line;
        if (c === '"') {
          if (i + 1 < to && text[i + 1] === '"') {
            appendChar('"');
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    // PostgreSQL dollar-quoted string literal (only outside an identifier)
    if (ch === '$') {
      const tag = matchDollarTag(text, i);
      if (tag && i + tag.length <= to) {
        for (const c of tag) appendChar(c);
        i += tag.length;
        // Bounded by `to`: a block's own scan never searches past the block.
        const closeIdx = findDollarClose(text, tag, i, to, blocks, bi);
        const stop = closeIdx === -1 ? to : closeIdx;
        while (i < stop) {
          const c = text[i];
          if (c === '\r' || c === '\n') {
            if (c === '\r' && i + 1 < stop && text[i + 1] === '\n') i++;
            line++;
            appendChar(' ');
            i = afterLineBreak(i + 1);
          } else {
            appendChar(c);
            i++;
          }
        }
        if (closeIdx !== -1) {
          for (const c of tag) appendChar(c);
          i = closeIdx + tag.length;
        }
        endLine = line;
        continue;
      }
    }
    appendChar(ch);
    i++;
  }
  flush();
}

// Single-pass O(N) stripper for SQL -- single-line comments outside quotes.
function stripSqlLineComments(line) {
  if (typeof line !== 'string' || !line.includes('--')) return line;
  let out = '';
  let i = 0;
  let inSingle = false;
  let inEscapeSingle = false;
  let inDouble = false;
  const n = line.length;
  while (i < n) {
    const ch = line[i];
    if (inSingle) {
      out += ch;
      if (inEscapeSingle && ch === '\\' && i + 1 < n) {
        out += line[i + 1];
        i += 2;
        continue;
      }
      if (ch === "'") {
        if (line[i + 1] === "'") {
          out += "'";
          i += 2;
          continue;
        }
        inSingle = false;
        inEscapeSingle = false;
      }
      i++;
      continue;
    }
    if (inDouble) {
      out += ch;
      if (ch === '"') {
        if (line[i + 1] === '"') {
          out += '"';
          i += 2;
          continue;
        }
        inDouble = false;
      }
      i++;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      inEscapeSingle = isEscapeStringPrefix(line, i);
      out += ch;
      i++;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === '-' && line[i + 1] === '-') {
      break;
    }
    out += ch;
    i++;
  }
  return out;
}

const ROUTINE_START_RE = /^\s*(?:CREATE(?:\s+OR\s+REPLACE)?|ALTER)\s+(?:FUNCTION|PROCEDURE)\b/i;
// v0.24.0: transaction-local settings in SQL files (now-next.nl 2026-10 / PgBouncer transaction pooling).
// Only a statement-leading BEGIN opens a transaction block; BEGIN inside a CREATE FUNCTION or DO body does not.
const TXN_OPEN_RE = /^\s*BEGIN\s*(?:;|$|TRANSACTION\b|WORK\b|ISOLATION\b|READ\b|DEFERRABLE\b|NOT\b)/i;
const TXN_CLOSE_RE = /^\s*(?:COMMIT|ROLLBACK|END)\b/i;
const SET_CONFIG_LOCAL_SQL_RE = /\bset_config\s*\([^()]{0,120},\s*(?:true|1|'t'|'true'|'on')\s*\)/i;
const SET_LOCAL_SQL_RE = /\bSET\s{1,8}LOCAL\b/i;
const MSG_SQL_TXN_LOCAL_OUTSIDE =
  'set_config(..., true) or SET LOCAL is issued outside an explicit BEGIN .. COMMIT block; in autocommit it applies to one statement only. Open the unit of work with BEGIN, read current_setting back inside the transaction, and set track_extra_parameters when PgBouncer pools it (control 15).';
const SECURITY_DEFINER_RE = /\bSECURITY\s+DEFINER\b/i;
const ROUTINE_BODY_SPLIT_RE = /\bAS\s+(?:\$[A-Za-z_0-9]*\$|'|E')|\bBEGIN\s+ATOMIC\b/i;
const SET_SEARCH_PATH_RE = /\bSET\s+search_path\s*(?:=|TO)\s*([^;]+)/i;
const ALWAYS_TRUE_POLICY_RE =
  /\b(?:CREATE|ALTER)\s+POLICY\b[\s\S]{0,1000}?\b(?:USING|WITH\s+CHECK)\s*\(\s*\(?\s*true\s*\)?\s*\)/i;
const CREATE_PLAIN_VIEW_RE =
  /^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:TEMP|TEMPORARY)\s+)?VIEW\b/i;
const SECURITY_INVOKER_OPT_RE =
  /\bWITH\s*\([^)]{0,400}\bsecurity_invoker\b(?:\s*=\s*(?:'?(?:true|on|1)'?))?(?:\s*,|\s*\))/i;
const INSERT_INTO_RE = /\bINSERT\s+INTO\b/i;
const ON_CONFLICT_RE = /\bON\s+CONFLICT\b/i;
const DO_UPDATE_RE = /\bDO\s+UPDATE\b/i;
const EXTENSION_PUBLIC_RE =
  /\bCREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?"?[\w-]+"?[\s\S]{0,300}?\bSCHEMA\s+"?public"?\b/i;
const LOGICAL_SLOT_RE =
  /\b(?:pg_create_logical_replication_slot|pg_logical_slot_(?:get|peek)_(?:binary_)?changes)\s*\(|\bCREATE_REPLICATION_SLOT\b/i;
const PSQL_DANGEROUS_META_RE = /^\s*\\(?:unrestrict\b|!)/i;
// v0.22.0: logical replication subscription/publication scope (control 38) and
// extension supply chain (control 70). A superuser-owned subscription connected to
// an untrusted publisher can replicate system catalogs into code execution
// (CVE-2026-120145); password_required = false and FOR ALL TABLES widen that path.
const SUBSCRIPTION_RE = /\bCREATE\s+SUBSCRIPTION\b/i;
const SUBSCRIPTION_NO_PASSWORD_RE = /\bpassword_required(?:\s*=\s*|\s+)'?(?:false|off|0)\b/i;
const PUBLICATION_ALL_TABLES_RE = /\bCREATE\s+PUBLICATION\b[\s\S]{0,300}?\bFOR\s+ALL\s+TABLES\b/i;
const CREATE_EXTENSION_RE =
  /\bCREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?"?[\w-]+"?([\s\S]{0,300})/i;
const EXTENSION_VERSION_RE = /\bVERSION\s+'[^']{1,64}'/i;
const EXTENSION_FROM_RE = /\bFROM\s+'[^']{1,256}'/i;
const DETAIL_EXTENSION = '확장 설치·허용목록·버전 고정 또는 extension_control_path 표식';
// v0.25.0 fixed Korean detail strings (controls 09/19/31).
const DETAIL_WRITE_SELECT = '쓰기형 SELECT 또는 읽기 전용 표면 우회 표식';
const DETAIL_READONLY_FUNCTION = '읽기 전용 표면 허용목록 밖 함수 호출 표식';
const DETAIL_ROLE_OWNERSHIP = 'DROP OWNED·REASSIGN OWNED 또는 SET ROLE 반납 경로 표식';

// Checks whether a SET search_path clause in a routine header pins a safe schema list:
// empty (''), or trusted schemas with no `public` and `pg_temp` only allowed at the end.
function hasSafePinnedSearchPath(headerText) {
  const m = headerText.match(SET_SEARCH_PATH_RE);
  if (!m) return false;
  // Trim trailing routine attributes like SECURITY DEFINER, STABLE, COST, ROWS, PARALLEL, etc.
  const rawList = m[1]
    .split(/\b(?:SECURITY|LANGUAGE|VOLATILE|STABLE|IMMUTABLE|STRICT|CALLED|RETURNS|COST|ROWS|PARALLEL|LEAKPROOF|NOT\s+LEAKPROOF|SET|RESET|EXTERNAL|WINDOW|SUPPORT|TRANSFORM)\b/i)[0]
    .trim();
  if (!rawList) return false;
  if (rawList === "''") return true;
  const parts = rawList
    .split(',')
    .map((p) => p.trim().replace(/^["']|["']$/g, '').toLowerCase())
    .filter((p) => p.length > 0);
  if (!parts.length) return false;
  if (parts.some((p) => p === 'public' || p === '$user' || p === 'default')) return false;
  const pgTempIdx = parts.indexOf('pg_temp');
  if (pgTempIdx !== -1 && pgTempIdx !== parts.length - 1) return false;
  return true;
}

// Extract routine attributes outside dollar-quoted ($tag$...$tag$) or single-quoted ('...' / E'...') bodies.
function extractRoutineAttributes(text) {
  const bodyMatch = text.match(ROUTINE_BODY_SPLIT_RE);
  if (!bodyMatch || bodyMatch.index === undefined) return text;
  const beforeBody = text.slice(0, bodyMatch.index);
  let afterBody = '';
  const bodyStart = text.slice(bodyMatch.index);
  const tagMatch = bodyStart.match(/^AS\s+(\$[A-Za-z_0-9]*\$)/i);
  if (tagMatch) {
    const closeIdx = bodyStart.indexOf(tagMatch[1], tagMatch[0].length);
    if (closeIdx !== -1) afterBody = bodyStart.slice(closeIdx + tagMatch[1].length);
  } else {
    const quoteMatch = bodyStart.match(/^AS\s+(E?)'/i);
    if (quoteMatch) {
      const escapeMode = quoteMatch[1].length > 0;
      let j = quoteMatch[0].length;
      while (j < bodyStart.length) {
        const ch = bodyStart[j];
        if (escapeMode && ch === '\\' && j + 1 < bodyStart.length) {
          j += 2;
          continue;
        }
        if (ch === "'") {
          if (bodyStart[j + 1] === "'") {
            j += 2;
            continue;
          }
          afterBody = bodyStart.slice(j + 1);
          break;
        }
        j++;
      }
    }
  }
  return beforeBody + ' ' + afterBody;
}

// ---------------------------------------------------------------------------
// Code-segment view for statement-level checks (v0.6.0).
// One linear pass over the whole SQL file removes comments, collapses every whitespace run to
// one space and masks each single-quoted or dollar-quoted literal as the fixed token '_' and each
// quoted identifier as "_". Dollar-quoted bodies that follow AS, DO, DO LANGUAGE x or EXECUTE are
// scanned as code when their language is plpgsql, sql or unstated, so statements inside DO blocks
// and routine bodies are checked too. Segments end at ';', at body boundaries and at psql
// meta-command lines. Literal values stay in memory only to tell placeholders, empty strings and
// verifiers apart; they never reach a finding.
// The look-behind before each dollar quote reads a fixed-size ring of the open segment's last
// code units, never the growing segment string itself, so each step costs O(1) amortized.
// ---------------------------------------------------------------------------

const LITERAL_VALUE_CAP = 8192;
const IDENT_VALUE_CAP = 256;
const SECRET_VALUE_CAP = 1024;
const TEMPLATE_PLACEHOLDER_CAP = 260;
const MAX_BODY_NESTING = 8;
const MAX_PAREN_UNWRAP = 64;
const MAX_OR_NESTING = 16;
const MAX_KEYWORDS_PER_SEGMENT = 64;
const BODY_CONTEXT_LOOKBEHIND = 96;
const LANGUAGE_LOOKBEHIND = 512;
// The window of raw text after a body's closing tag that may hold its LANGUAGE clause.
const LANGUAGE_LOOKAHEAD = 320;
// A power of two that holds the longest look-behind above.
const CODE_TAIL_SIZE = 1024;
const CODE_TAIL_MASK = CODE_TAIL_SIZE - 1;
const MASKED_LITERAL = "'_'";
const MASKED_IDENT = '"_"';

// Every regex below runs on bounded or anchored input without nested unbounded quantifiers.
// Global (g) patterns are only used through String.prototype.matchAll, which clones them.
const SEGMENT_PATTERNS = Object.freeze({
  bodyContext:
    /(?:^|[^\w$"'])(?:AS|DO|EXECUTE) ?$|(?:^|[^\w$"'])DO LANGUAGE (?:"_"|'_'|[A-Za-z_][\w$]{0,62}) ?$/i,
  languageBefore: /\bLANGUAGE ('_'|"_"|[A-Za-z_][\w$]{0,62})/gi,
  languageAfter:
    /^[^;]{0,256}?\bLANGUAGE\s{1,64}(?:'([^'\r\n]{1,63})'|"([^"\r\n]{1,63})"|([A-Za-z_][\w$]{0,62}))/i,
  sqlBodyLanguage: /^(?:plpgsql|sql)$/i,
  segmentPrefilter: /POLICY|GRANT|PASSWORD|MAPPING|dblink|SUBSCRIPTION|SERVER|primary_conninfo/i,
  policyKeyword: /\b(?:CREATE|ALTER) POLICY\b/gi,
  policyLeafTrue: /^true$/i,
  policyLeafOneEqualsOne: /^1 ?= ?1$/,
  policyLeafQuotedOnes: /^'_'(?: ?:: ?text)? ?= ?'_'(?: ?:: ?text)?$/i,
  policyLeafAuthIsNull:
    /^(?:auth ?\. ?(?:uid|role|jwt) ?\( ?\)|(?:pg_catalog ?\. ?)?current_setting ?\( ?'_'(?: ?:: ?text)? ?, ?true ?\)) ?IS NULL$/i,
  grantKeyword: /\b(?:REVOKE|GRANT)\b/gi,
  grantOptionFollows: /^ ?OPTION\b/i,
  defaultPrivileges: /\bALTER DEFAULT PRIVILEGES\b/i,
  publicGrantee: /^(?:GROUP )?PUBLIC$/i,
  adminOption: /^ADMIN (?:OPTION|TRUE)$/i,
  // Run on at most six code units cut from a U&"..." identifier, and on one UESCAPE character.
  unicodeEscapeDigits: /^[0-9A-Fa-f]{4,6}$/,
  invalidUnicodeEscapeChar: /^[0-9A-Fa-f+'" \t\n\r\f\v]$/,
  roleKeyword: /\b(?:CREATE|ALTER) (?:ROLE|USER)\b(?! MAPPING\b)/gi,
  userMappingKeyword: /\b(?:CREATE|ALTER) USER MAPPING\b/gi,
  subscriptionKeyword: /\b(?:CREATE|ALTER) SUBSCRIPTION\b/gi,
  standbySetting: /\bALTER SYSTEM SET primary_conninfo ?(?:=|TO\b) ?/gi,
  serverKeyword: /\b(?:CREATE|ALTER) SERVER\b/gi,
  dblinkCall: /\bdblink(_connect(?:_u)?|_exec)? ?\(/gi,
  conninfoPrefilter: /password/i,
  conninfoPassword: /(?:^|[\s?&])password[ \t]{0,16}=/gi,
  psqlVariableValue: /^:(?:'[A-Za-z_]\w{0,62}'|"[A-Za-z_]\w{0,62}"|[A-Za-z_]\w{0,62})$/,
  // A whole value that a template engine fills in before the SQL runs: {{ x }} and {{{ x }}}
  // (Helm, Go templates, Jinja, Mustache), {% x %} (Jinja) and %(name)s (Python pyformat).
  templatePlaceholder:
    /^(?:\{\{\{[^{}]{0,256}\}\}\}|\{\{[^{}]{0,256}\}\}|\{%[^{}]{0,256}%\}|%\([^()]{1,64}\)s)$/,
  scramVerifier:
    /^SCRAM-SHA-256\$\d{1,10}:[A-Za-z0-9+/=]{1,1024}\$[A-Za-z0-9+/=]{1,1024}:[A-Za-z0-9+/=]{1,1024}$/,
  md5Verifier: /^md5[0-9a-f]{32}$/,
  prismaFile: /\.prisma$/i,
});

const RLS_OR_TRUE_MESSAGE =
  'RLS policy USING or WITH CHECK has a top-level OR true disjunct (pgrls SEC011), so the policy admits every row; remove the branch and restrict rows by authenticated tenant or role.';
const RLS_TAUTOLOGY_MESSAGE =
  "RLS policy USING or WITH CHECK has a top-level OR 1=1 or OR '1'='1' tautology disjunct (node-pg-defense extension), so the policy admits every row; remove the branch and restrict rows by authenticated tenant or role.";
const RLS_INVERTED_AUTH_MESSAGE =
  'RLS policy USING or WITH CHECK has a top-level IS NULL disjunct on auth.uid(), auth.role(), auth.jwt() or current_setting(name, true) (pgrls SEC004), which is true for sessions without an authenticated identity, so they pass. Drop the IS NULL branch and enforce authentication before the query.';
const RLS_ALWAYS_TRUE_DETAIL = '항상 참(true)인 RLS 정책 선언 표식';
const RLS_INVERTED_AUTH_DETAIL = '미인증 세션에서 참이 되는 RLS 정책 분기 표식';

const GRANT_PUBLIC_MESSAGE =
  'GRANT ... TO PUBLIC is a review signal, not a violation: every current and future role receives the privilege. pg_dump output of PostgreSQL 14 and older and some extensions grant to PUBLIC on purpose, so confirm the grant is intended (dev-sec postgres-baseline postgres-17 checks the table case).';
const DEFAULT_PRIVILEGES_PUBLIC_MESSAGE =
  'ALTER DEFAULT PRIVILEGES ... GRANT ... TO PUBLIC is a review signal, not a violation: every object created later in its scope receives the PUBLIC grant automatically, so confirm the default is intended (pgrls SEC044 checks the table case).';
const GRANT_OPTION_MESSAGE =
  'GRANT ... WITH GRANT OPTION is a review signal, not a violation: the grantee can grant the privilege to other roles, so confirm the delegation is intended (dev-sec postgres-baseline postgres-18 checks the table case).';
const ADMIN_OPTION_MESSAGE =
  'GRANT role ... WITH ADMIN OPTION or ADMIN TRUE is a review signal, not a violation: the member can grant and revoke membership in the role for other roles, so confirm the delegation is intended.';
const GRANT_REVIEW_DETAIL = 'PUBLIC 대상 또는 재위임 가능한 권한 부여 검토 신호';

const ROLE_PASSWORD_MESSAGE =
  'Literal password in CREATE or ALTER ROLE/USER; PostgreSQL receives it in cleartext and it can be logged in client command history or the server log. Remove it from the repository, set it at deploy time from secret storage and rotate it.';
const ROLE_VERIFIER_MESSAGE =
  'Pre-hashed SCRAM-SHA-256 or MD5 password verifier in CREATE or ALTER ROLE/USER; a stored verifier is offline-crackable, so keep it out of the repository and rotate the password.';
const USER_MAPPING_PASSWORD_MESSAGE =
  'Literal password in a CREATE or ALTER USER MAPPING OPTIONS list; remove it from the repository, set it at deploy time from secret storage and rotate it.';
const DBLINK_PASSWORD_MESSAGE =
  'Literal password in a dblink connection string; remove it from the repository, connect through a foreign server and a user mapping set at deploy time, and rotate it.';
const SERVER_LINK_MESSAGE =
  'Connection to another PostgreSQL server (subscription, foreign server, dblink or primary_conninfo) sets sslmode to disable, allow or prefer, so its rows can travel without TLS; set sslmode=verify-full with sslrootcert.';
const TRANSPORT_TLS_DETAIL = '전송 TLS 비활성화 또는 인증서 검증 우회 표식';
const CREDENTIAL_LITERAL_DETAIL = '하드코딩된 DB 연결 문자열 또는 자격증명 리터럴 표식';

let placeholderSecretRe = null;
function isPlaceholderSecret(value) {
  // Loaded lazily so that sql-scan.cjs never takes part in a require cycle with js-scan.cjs.
  if (!placeholderSecretRe) placeholderSecretRe = require('./js-scan.cjs').PLACEHOLDER_SECRET_RE;
  return placeholderSecretRe.test(value);
}

function isTemplatePlaceholder(value) {
  return SEGMENT_PATTERNS.templatePlaceholder.test(value);
}

// Returns null for an empty value, a placeholder, a template placeholder or a psql variable
// name; otherwise 'verifier' for a pre-hashed SCRAM-SHA-256 or MD5 verifier and 'cleartext'
// for anything else. The value is never stored.
function classifySecretValue(raw) {
  const value = String(raw).slice(0, SECRET_VALUE_CAP).trim();
  if (!value) return null;
  if (
    isPlaceholderSecret(value) ||
    isTemplatePlaceholder(value) ||
    SEGMENT_PATTERNS.psqlVariableValue.test(value)
  )
    return null;
  if (SEGMENT_PATTERNS.scramVerifier.test(value) || SEGMENT_PATTERNS.md5Verifier.test(value))
    return 'verifier';
  return 'cleartext';
}

// The LANGUAGE of a routine or DO body: the last LANGUAGE clause in `before`, the last
// LANGUAGE_LOOKBEHIND code units of the segment in front of the body, else one at the start of
// `ahead`, a bounded window of the text after the closing tag. null when none is written.
function bodyLanguage(seg, before, ahead) {
  const tailStart = seg.code.length - before.length;
  let name = null;
  for (const m of before.matchAll(SEGMENT_PATTERNS.languageBefore)) {
    const token = m[1];
    const pos = tailStart + m.index + m[0].length - token.length;
    if (token === MASKED_LITERAL) name = itemAt(seg.lits, pos)?.value ?? null;
    else if (token === MASKED_IDENT) name = itemAt(seg.idents, pos)?.value ?? null;
    else name = token;
  }
  if (name === null && ahead) {
    const m = SEGMENT_PATTERNS.languageAfter.exec(ahead);
    if (m) name = m[1] ?? m[2] ?? m[3];
  }
  return name;
}

// True when `code`, the code of one whole top-level statement, is COPY ... FROM STDIN. The
// grammar also takes FROM STDOUT as the client side, so it counts too; COPY ... TO, FROM 'file'
// and FROM PROGRAM read no data from the script. The first FROM or TO outside parentheses that
// is not a name after '.' gives the direction: BINARY, a column list and the old WITH OIDS
// option come before it. Only the end, a space or '(' may follow STDIN; anything else is a
// syntax error, so psql reads no data. One pass over the statement.
function isCopyFromClient(code) {
  if (!keywordAt(code, 0, 'COPY')) return false;
  let depth = 0;
  for (let i = 4; i < code.length; i++) {
    const c = code.charCodeAt(i);
    if (c === 40) {
      depth++;
    } else if (c === 41) {
      if (depth > 0) depth--;
    } else if (depth === 0) {
      if (keywordTokenAt(code, i, 'TO')) return false;
      if (keywordTokenAt(code, i, 'FROM')) {
        const at = skipSpace(code, i + 4);
        let after = -1;
        if (keywordAt(code, at, 'STDIN')) after = at + 5;
        else if (keywordAt(code, at, 'STDOUT')) after = at + 6;
        if (after === -1) return false;
        const next = code.charCodeAt(after);
        return after === code.length || next === 32 || next === 40;
      }
    }
  }
  return false;
}

// Whitespace between the arguments of a psql meta-command.
function isMetaArgSpace(c) {
  return c === 32 || c === 9 || c === 10 || c === 13 || c === 11 || c === 12;
}

// True when text[a, b), a psql meta-command line, is \copy ... from stdin: psql then reads the
// data from the script itself, from the next line up to '\.', as for COPY ... FROM STDIN. The
// arguments are split the way psql's parse_slash_copy splits them: an optional binary, the table
// (a name, '.' and a name, then an optional column list), from or to, then the source. stdin and
// stdout read the script; pstdin and pstdout read psql's own input, which is the script too when
// it is piped in, so they count as well. A query, a file name or PROGRAM reads no script data. The
// command name is case-sensitive, the words are not. One pass over the line.
function isSlashCopyFromClient(text, a, b) {
  if (!text.startsWith('\\copy', a) || a + 5 > b) return false;
  let i = a + 5;
  if (i < b && !isMetaArgSpace(text.charCodeAt(i))) return false;
  let tokenStart = i;
  // Moves past the next token and returns its first character, or '' at the end of the line.
  // Each character of delims is a token of its own; a token that starts with quote runs to the
  // matching quote, a doubled quote staying inside; any other token runs to whitespace, a delimiter
  // or a quote.
  const next = (delims, quote) => {
    while (i < b && isMetaArgSpace(text.charCodeAt(i))) i++;
    if (i >= b) return '';
    tokenStart = i;
    const ch = text[i++];
    if (delims.includes(ch)) return ch;
    if (ch === quote) {
      while (i < b) {
        if (text[i] !== quote) i++;
        else if (i + 1 < b && text[i + 1] === quote) i += 2;
        else {
          i++;
          break;
        }
      }
      return ch;
    }
    while (i < b && !isMetaArgSpace(text.charCodeAt(i)) && !delims.includes(text[i]) && text[i] !== quote) i++;
    return ch;
  };
  // The token just read is word (lowercase), ignoring case.
  const is = (word) => i - tokenStart === word.length && text.slice(tokenStart, i).toLowerCase() === word;
  const NAME_DELIMS = '.,()';
  let t = next(NAME_DELIMS, '"');
  if (t && is('binary')) t = next(NAME_DELIMS, '"');
  // A query copies only to the client: COPY (query) FROM is rejected, so no data is read.
  if (!t || t === '(') return false;
  t = next(NAME_DELIMS, '"');
  if (t === '.') {
    if (!next(NAME_DELIMS, '"')) return false;
    t = next(NAME_DELIMS, '"');
  }
  if (t === '(') {
    do t = next('()', '"');
    while (t && t !== ')');
    if (!t) return false;
    t = next(NAME_DELIMS, '"');
  }
  if (!t || !is('from')) return false;
  if (!next(';', "'")) return false;
  return is('stdin') || is('stdout') || is('pstdin') || is('pstdout');
}

// Splits SQL text into code segments: { line, code, nl, lits, idents }.
// nl holds the code offsets at which line breaks occurred, so lineAt() maps any offset to a line.
function scanSqlCodeSegments(text) {
  const segments = [];
  if (typeof text !== 'string' || !text) return segments;
  scanCodeRange(text, 0, text.length, 1, segments, [], null);
  return segments;
}

// The COPY ... FROM STDIN and \copy ... from stdin data blocks of text, in order:
// { start, rowsEnd, end } (copyDataExtent).
function findCopyDataBlocks(text) {
  const blocks = [];
  scanCodeRange(text, 0, text.length, 1, null, blocks, null);
  return blocks;
}

// Scans text[from, to), which starts at line firstLine. segments, when not null, receives the
// code segments. blocks, when not null, turns on COPY data handling and receives each data block
// of a top-level COPY ... FROM STDIN statement or \copy ... from stdin line; the block is left out
// of the segments around it and, when segments are kept, its rows are scanned on their own with
// rowRing as the tail ring.
function scanCodeRange(text, from, to, firstLine, segments, blocks, rowRing) {
  const copyData = blocks !== null;
  let line = firstLine;
  let lineHasCode = false;
  let lastSpace = true;
  let seg = null;
  // stmtHasCode: the open top-level statement has code. segFresh: the open segment began with
  // its top-level statement, so its code is the whole statement so far.
  let stmtHasCode = false;
  let segFresh = true;
  // Data blocks that start after the next line feed, in order; each one starts where the one
  // before it ends. Several COPY statements on one line queue their blocks one after another.
  let pending = [];
  // The last line-feed search: the first '\n' at or after lfFrom is at lfAt (-1: none before to).
  let lfFrom = -1;
  let lfAt = -1;
  let rowsRing = null;
  // tailRing[k & CODE_TAIL_MASK] is code unit k of the open segment, for its last CODE_TAIL_SIZE
  // units. Slicing seg.code while it still grows would copy the whole segment on every dollar
  // quote (V8 flattens the concatenated string), which is quadratic in one long statement.
  // The scans of data rows, which never nest, share one ring that the caller passes in.
  const tailRing = rowRing || new Uint16Array(CODE_TAIL_SIZE);

  function open() {
    seg = { line, code: '', nl: [], lits: [], idents: [] };
    lastSpace = true;
    segFresh = !stmtHasCode;
  }
  function close() {
    if (seg.code.length > 0 && segments) segments.push(seg);
    open();
  }
  function newline() {
    line++;
    lineHasCode = false;
    seg.nl.push(seg.code.length);
  }
  function append(s) {
    const at = seg.code.length;
    seg.code += s;
    for (let k = 0; k < s.length; k++) tailRing[(at + k) & CODE_TAIL_MASK] = s.charCodeAt(k);
  }
  // A necessary condition for SEGMENT_PATTERNS.bodyContext, which ends with a keyword, a language
  // name or a masked token and at most one space: the last other code unit is a word character
  // (isWordCharCode accepts a superset of the pattern's) or the closing quote of a masked token.
  function mayEndBodyContext() {
    let k = seg.code.length - 1;
    if (k >= 0 && tailRing[k & CODE_TAIL_MASK] === 32) k--;
    if (k < 0) return false;
    const c = tailRing[k & CODE_TAIL_MASK];
    return c === 34 || c === 39 || isWordCharCode(c);
  }
  // The last `count` code units of the open segment: seg.code.slice(-count) for a count up to
  // CODE_TAIL_SIZE, built from the ring in O(count).
  function codeTail(count) {
    const stop = seg.code.length;
    const from = Math.max(0, stop - Math.min(count, CODE_TAIL_SIZE));
    if (from === stop) return '';
    const a = from & CODE_TAIL_MASK;
    const b = stop & CODE_TAIL_MASK;
    if (a < b) return String.fromCharCode.apply(null, tailRing.subarray(a, b));
    return (
      String.fromCharCode.apply(null, tailRing.subarray(a)) +
      String.fromCharCode.apply(null, tailRing.subarray(0, b))
    );
  }
  function space() {
    if (!lastSpace) {
      append(' ');
      lastSpace = true;
    }
  }
  function put(s) {
    append(s);
    lastSpace = false;
    lineHasCode = true;
    stmtHasCode = true;
  }

  // The first line feed at or after p before `to`, or -1. p never decreases between calls, so the
  // cached answer keeps the searches linear even with many COPY statements on one line.
  function nextLineFeed(p) {
    if (lfFrom !== -1 && p >= lfFrom && (lfAt === -1 || p <= lfAt)) return lfAt;
    lfFrom = p;
    lfAt = -1;
    for (let k = p; k < to; k++) {
      if (text.charCodeAt(k) === 10) {
        lfAt = k;
        break;
      }
    }
    return lfAt;
  }

  // A top-level COPY ... FROM STDIN statement or a \copy ... from stdin line ended just before p.
  // Its data starts after the next line feed, or where the data of an earlier COPY statement on
  // the same line ends.
  function queueCopyData(p) {
    let start;
    if (pending.length) {
      start = pending[pending.length - 1].end;
    } else {
      const lf = nextLineFeed(p);
      if (lf === -1) return;
      start = lf + 1;
    }
    if (start >= to) return;
    const block = copyDataExtent(text, start, to);
    pending.push(block);
    blocks.push(block);
  }

  // Moves past count line breaks that hold no code of the open segment.
  function skipLines(count) {
    if (count === 0) return;
    if (seg.code.length === 0) {
      seg.nl.length = 0;
      seg.line = line + count;
    } else {
      for (let k = 0; k < count; k++) seg.nl.push(seg.code.length);
    }
    line += count;
    lineHasCode = false;
  }

  // Called after a line break that ends at j. When pending COPY data starts at j, scans the rows
  // of each block on their own, moves the line count past the blocks and returns the index after
  // the last '\.' line; otherwise returns j. Whatever was open before the data (a statement, a
  // quote, a comment or a body) continues after it, the way psql reads the script.
  function afterLineBreak(j) {
    if (pending.length === 0 || j !== pending[0].start) return j;
    const done = pending;
    pending = [];
    for (const block of done) {
      if (segments && block.rowsEnd > block.start) {
        if (!rowsRing) rowsRing = new Uint16Array(CODE_TAIL_SIZE);
        scanCodeRange(text, block.start, block.rowsEnd, line, segments, null, rowsRing);
      }
      skipLines(countLineBreaks(text, block.start, block.end));
    }
    return done[done.length - 1].end;
  }

  // text[a, min(b, a + size)) without the rows of pending COPY data, for look-ups that read ahead
  // in the raw text. The block of a COPY statement after a is never in the LANGUAGE look-ahead,
  // which stops at the statement's ';'. A \copy line after a has no ';', so rows of its block that
  // fall in the window can still name the language of the body before it, as they did before
  // data blocks were known; that only decides whether that one body is scanned as SQL.
  function textAhead(a, b, size) {
    const limit = Math.min(b, a + size);
    if (pending.length === 0 || pending[0].start < a || pending[0].start >= limit)
      return text.slice(a, limit);
    const head = text.slice(a, pending[0].start);
    const resume = pending[pending.length - 1].end;
    return head + text.slice(resume, Math.min(b, resume + size - head.length));
  }

  function scanQuoted(i, end) {
    const escapeMode = isEscapeStringPrefix(text, i);
    const start = seg.code.length;
    put(MASKED_LITERAL);
    let value = '';
    let j = i + 1;
    while (j < end) {
      const c = text[j];
      if (c === '\n' || c === '\r') {
        if (c === '\r' && j + 1 < end && text[j + 1] === '\n') j++;
        newline();
        if (value.length < LITERAL_VALUE_CAP) value += '\n';
        j = afterLineBreak(j + 1);
        continue;
      }
      if (escapeMode && c === '\\' && j + 1 < end) {
        const next = text[j + 1];
        if (next === '\n' || next === '\r') {
          j += next === '\r' && j + 2 < end && text[j + 2] === '\n' ? 3 : 2;
          newline();
          if (value.length < LITERAL_VALUE_CAP) value += '\n';
          j = afterLineBreak(j);
          continue;
        }
        if (value.length < LITERAL_VALUE_CAP) value += next;
        j += 2;
        continue;
      }
      if (c === "'") {
        if (j + 1 < end && text[j + 1] === "'") {
          if (value.length < LITERAL_VALUE_CAP) value += "'";
          j += 2;
          continue;
        }
        j++;
        break;
      }
      if (value.length < LITERAL_VALUE_CAP) value += c;
      j++;
    }
    lineHasCode = true;
    seg.lits.push({ start, value });
    return j;
  }

  function scanIdent(i, end) {
    const start = seg.code.length;
    put(MASKED_IDENT);
    let value = '';
    let j = i + 1;
    while (j < end) {
      const c = text[j];
      if (c === '\n' || c === '\r') {
        if (c === '\r' && j + 1 < end && text[j + 1] === '\n') j++;
        newline();
        j = afterLineBreak(j + 1);
        continue;
      }
      if (c === '"') {
        if (j + 1 < end && text[j + 1] === '"') {
          if (value.length < IDENT_VALUE_CAP) value += '"';
          j += 2;
          continue;
        }
        j++;
        break;
      }
      if (value.length < IDENT_VALUE_CAP) value += c;
      j++;
    }
    lineHasCode = true;
    seg.idents.push({ start, value });
    return j;
  }

  function scanDollarLiteral(bodyStart, bodyEnd) {
    const start = seg.code.length;
    put(MASKED_LITERAL);
    const value = textAhead(bodyStart, bodyEnd, LITERAL_VALUE_CAP);
    let j = bodyStart;
    while (j < bodyEnd) {
      const c = text[j];
      if (c === '\n' || c === '\r') {
        if (c === '\r' && j + 1 < bodyEnd && text[j + 1] === '\n') j++;
        newline();
        j = afterLineBreak(j + 1);
        continue;
      }
      j++;
    }
    lineHasCode = true;
    seg.lits.push({ start, value });
  }

  function scanRange(start, end, depth) {
    let i = start;
    while (i < end) {
      const ch = text[i];
      if (ch === '\n' || ch === '\r') {
        if (ch === '\r' && i + 1 < end && text[i + 1] === '\n') i++;
        newline();
        space();
        i = afterLineBreak(i + 1);
        continue;
      }
      if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v') {
        space();
        i++;
        continue;
      }
      if (ch === '-' && i + 1 < end && text[i + 1] === '-') {
        i += 2;
        while (i < end && text[i] !== '\n' && text[i] !== '\r') i++;
        space();
        continue;
      }
      if (ch === '/' && i + 1 < end && text[i + 1] === '*') {
        let nesting = 1;
        i += 2;
        while (i < end && nesting > 0) {
          const c = text[i];
          if (c === '\n' || c === '\r') {
            if (c === '\r' && i + 1 < end && text[i + 1] === '\n') i++;
            newline();
            i = afterLineBreak(i + 1);
          } else if (c === '/' && i + 1 < end && text[i + 1] === '*') {
            nesting++;
            i += 2;
          } else if (c === '*' && i + 1 < end && text[i + 1] === '/') {
            nesting--;
            i += 2;
          } else {
            i++;
          }
        }
        space();
        continue;
      }
      // psql meta-command line (\set, \connect, ...): not SQL, and it ends the current segment.
      if (ch === '\\' && !lineHasCode) {
        const metaStart = i;
        while (i < end && text[i] !== '\n' && text[i] !== '\r') i++;
        // \copy ... from stdin reads its data from the lines after this one.
        if (copyData && depth === 0 && isSlashCopyFromClient(text, metaStart, i)) queueCopyData(i);
        close();
        continue;
      }
      if (ch === ';') {
        // Only a top-level ';' ends what psql sends; inside a body it ends a statement of the body.
        if (copyData && depth === 0) {
          if (segFresh && isCopyFromClient(seg.code)) queueCopyData(i + 1);
          stmtHasCode = false;
        }
        close();
        i++;
        continue;
      }
      if (ch === "'") {
        i = scanQuoted(i, end);
        continue;
      }
      if (ch === '"') {
        i = scanIdent(i, end);
        continue;
      }
      if (ch === '$') {
        const tag = matchDollarTag(text, i);
        if (tag && i + tag.length <= end) {
          const bodyStart = i + tag.length;
          const closeAt = findDollarClose(text, tag, bodyStart, end, pending, 0);
          const bodyEnd = closeAt === -1 ? end : closeAt;
          const next = closeAt === -1 ? end : closeAt + tag.length;
          let isSqlBody = false;
          if (
            depth < MAX_BODY_NESTING &&
            mayEndBodyContext() &&
            SEGMENT_PATTERNS.bodyContext.test(codeTail(BODY_CONTEXT_LOOKBEHIND))
          ) {
            // Bodies in other procedural languages (plpython3u, plv8, plperl, ...) are not SQL.
            const ahead = next < end ? textAhead(next, end, LANGUAGE_LOOKAHEAD) : '';
            const language = bodyLanguage(seg, codeTail(LANGUAGE_LOOKBEHIND), ahead);
            isSqlBody = language === null || SEGMENT_PATTERNS.sqlBodyLanguage.test(language);
          }
          if (isSqlBody) {
            close();
            scanRange(bodyStart, bodyEnd, depth + 1);
            close();
          } else {
            scanDollarLiteral(bodyStart, bodyEnd);
          }
          i = next;
          continue;
        }
      }
      put(ch);
      i++;
    }
  }

  open();
  scanRange(from, to, 0);
  close();
}

function lineAt(seg, pos) {
  let lo = 0;
  let hi = seg.nl.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (seg.nl[mid] <= pos) lo = mid + 1;
    else hi = mid;
  }
  return seg.line + lo;
}

function firstIndexAtOrAfter(items, pos) {
  let lo = 0;
  let hi = items.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (items[mid].start < pos) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

function itemAt(items, pos) {
  const k = firstIndexAtOrAfter(items, pos);
  return k < items.length && items[k].start === pos ? items[k] : null;
}

// A literal token at pos, also behind an E, N or U& string prefix.
function literalAt(seg, pos) {
  const code = seg.code;
  if (code.startsWith(MASKED_LITERAL, pos)) return itemAt(seg.lits, pos);
  const c = code[pos];
  const prefixed = c === 'E' || c === 'e' || c === 'N' || c === 'n';
  if (prefixed && code.startsWith(MASKED_LITERAL, pos + 1)) return itemAt(seg.lits, pos + 1);
  if ((c === 'U' || c === 'u') && code[pos + 1] === '&' && code.startsWith(MASKED_LITERAL, pos + 2))
    return itemAt(seg.lits, pos + 2);
  return null;
}

function isWordCharCode(c) {
  return (
    (c >= 48 && c <= 57) ||
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    c === 95 ||
    c === 36 ||
    c >= 128
  );
}

// Case-insensitive keyword (uppercase, single spaces) at pos with word boundaries on both sides.
function keywordAt(code, pos, keyword) {
  const end = pos + keyword.length;
  if (end > code.length) return false;
  if (pos > 0 && isWordCharCode(code.charCodeAt(pos - 1))) return false;
  if (end < code.length && isWordCharCode(code.charCodeAt(end))) return false;
  for (let k = 0; k < keyword.length; k++) {
    let c = code.charCodeAt(pos + k);
    if (c >= 97 && c <= 122) c -= 32;
    if (c !== keyword.charCodeAt(k)) return false;
  }
  return true;
}

function skipSpace(code, pos) {
  return code.charCodeAt(pos) === 32 ? pos + 1 : pos;
}

function parenMatch(code) {
  const match = new Int32Array(code.length).fill(-1);
  const stack = [];
  for (let i = 0; i < code.length; i++) {
    const c = code.charCodeAt(i);
    if (c === 40) {
      stack.push(i);
    } else if (c === 41 && stack.length) {
      const open = stack.pop();
      match[open] = i;
      match[i] = open;
    }
  }
  return match;
}

// Calls visit(i) for each index in [s, e) at the paren depth of s, skipping nested groups.
// Stops at an unbalanced '(' or at a ')' that closes an enclosing group.
// Returns the index at which visit returned true, or -1.
function scanSameDepth(code, match, s, e, visit) {
  let i = s;
  while (i < e) {
    const c = code.charCodeAt(i);
    if (c === 40) {
      const m = match[i];
      if (m <= i || m >= e) return -1;
      i = m + 1;
      continue;
    }
    if (c === 41) return -1;
    if (visit(i)) return i;
    i++;
  }
  return -1;
}

// Splits [s, e) at same-depth separators. sepLength(i) returns the separator length at i, or 0.
function splitSameDepth(code, match, s, e, sepLength) {
  const parts = [];
  let partStart = s;
  let i = s;
  while (i < e) {
    const c = code.charCodeAt(i);
    if (c === 40) {
      const m = match[i];
      if (m <= i || m >= e) break;
      i = m + 1;
      continue;
    }
    const len = sepLength(i);
    if (len > 0) {
      parts.push([partStart, i]);
      i += len;
      partStart = i;
      continue;
    }
    i++;
  }
  parts.push([partStart, e]);
  return parts;
}

function trimRange(code, s, e) {
  while (s < e && code.charCodeAt(s) === 32) s++;
  while (e > s && code.charCodeAt(e - 1) === 32) e--;
  return [s, e];
}

function unwrapParens(code, match, s, e) {
  [s, e] = trimRange(code, s, e);
  for (let k = 0; k < MAX_PAREN_UNWRAP && e - s >= 2; k++) {
    if (code.charCodeAt(s) !== 40 || match[s] !== e - 1) break;
    [s, e] = trimRange(code, s + 1, e - 1);
  }
  return [s, e];
}

// A keyword token, not a column label after '.' such as t.end or t.case.
function keywordTokenAt(code, pos, keyword) {
  if (!keywordAt(code, pos, keyword)) return false;
  let p = pos - 1;
  if (p >= 0 && code.charCodeAt(p) === 32) p--;
  return p < 0 || code.charCodeAt(p) !== 46;
}

// Splits at same-depth OR. CASE ... END groups its WHEN conditions the way parentheses do, so
// an OR inside it is not a separator; an unclosed CASE keeps the rest of the range together.
function splitOr(code, match, s, e) {
  let caseDepth = 0;
  return splitSameDepth(code, match, s, e, (i) => {
    if (keywordTokenAt(code, i, 'CASE')) caseDepth++;
    else if (caseDepth > 0 && keywordTokenAt(code, i, 'END')) caseDepth--;
    else if (caseDepth === 0 && keywordAt(code, i, 'OR')) return 2;
    return 0;
  });
}

function splitComma(code, match, s, e) {
  return splitSameDepth(code, match, s, e, (i) => (code.charCodeAt(i) === 44 ? 1 : 0));
}

function classifyPolicyLeaf(seg, s, e) {
  if (e - s > 200) return null;
  const leaf = seg.code.slice(s, e);
  if (SEGMENT_PATTERNS.policyLeafTrue.test(leaf)) return 'or-true';
  if (SEGMENT_PATTERNS.policyLeafOneEqualsOne.test(leaf)) return 'tautology';
  if (SEGMENT_PATTERNS.policyLeafQuotedOnes.test(leaf)) {
    const left = itemAt(seg.lits, s);
    const right = itemAt(seg.lits, s + leaf.lastIndexOf(MASKED_LITERAL));
    return left && right && left.value === '1' && right.value === '1' ? 'tautology' : null;
  }
  if (SEGMENT_PATTERNS.policyLeafAuthIsNull.test(leaf)) return 'inverted-auth';
  return null;
}

// Top-level disjuncts of a policy expression. Nested OR groups are flattened because OR is
// associative; disjuncts under AND, NOT, CASE, a function call or a subquery are not top-level.
function policyDisjunctKinds(seg, match, s, e) {
  const code = seg.code;
  const kinds = new Set();
  [s, e] = unwrapParens(code, match, s, e);
  const top = splitOr(code, match, s, e);
  if (top.length < 2) return kinds;
  const stack = top.map(([a, b]) => [a, b, 1]);
  while (stack.length) {
    const [a0, b0, level] = stack.pop();
    const [a, b] = unwrapParens(code, match, a0, b0);
    const parts = level < MAX_OR_NESTING ? splitOr(code, match, a, b) : [[a, b]];
    if (parts.length > 1) {
      for (const [pa, pb] of parts) stack.push([pa, pb, level + 1]);
      continue;
    }
    const kind = classifyPolicyLeaf(seg, a, b);
    if (kind) kinds.add(kind);
  }
  return kinds;
}

function keywordStarts(code, re) {
  const starts = [];
  for (const m of code.matchAll(re)) {
    starts.push(m.index);
    if (starts.length >= MAX_KEYWORDS_PER_SEGMENT) break;
  }
  return starts;
}

// S1: always-true and inverted-auth disjuncts in CREATE/ALTER POLICY USING and WITH CHECK.
function inspectPolicySegment(seg, getMatch, add) {
  const code = seg.code;
  const starts = keywordStarts(code, SEGMENT_PATTERNS.policyKeyword);
  for (let k = 0; k < starts.length; k++) {
    const p = starts[k];
    const limit = k + 1 < starts.length ? starts[k + 1] : code.length;
    const match = getMatch();
    const kinds = new Set();
    scanSameDepth(code, match, p, limit, (i) => {
      let keywordLength = 0;
      if (keywordAt(code, i, 'USING')) keywordLength = 5;
      else if (keywordAt(code, i, 'WITH CHECK')) keywordLength = 10;
      if (!keywordLength) return false;
      const open = skipSpace(code, i + keywordLength);
      if (code.charCodeAt(open) !== 40) return false;
      const closeAt = match[open];
      if (closeAt <= open || closeAt >= limit) return true;
      for (const kind of policyDisjunctKinds(seg, match, open + 1, closeAt)) kinds.add(kind);
      return false;
    });
    const line = lineAt(seg, p);
    if (kinds.has('or-true')) add('19', line, RLS_OR_TRUE_MESSAGE, RLS_ALWAYS_TRUE_DETAIL);
    if (kinds.has('tautology')) add('19', line, RLS_TAUTOLOGY_MESSAGE, RLS_ALWAYS_TRUE_DETAIL);
    if (kinds.has('inverted-auth'))
      add('19', line, RLS_INVERTED_AUTH_MESSAGE, RLS_INVERTED_AUTH_DETAIL);
  }
}

// The body of a U&"..." identifier with its escapes decoded: the escape character followed by
// four hex digits, by '+' and six hex digits, or by itself. null for an escape PostgreSQL rejects.
// The body is at most IDENT_VALUE_CAP code units, so this is bounded.
function decodeUnicodeIdent(body, escape) {
  let out = '';
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch !== escape) {
      out += ch;
      continue;
    }
    if (body[i + 1] === escape) {
      out += escape;
      i++;
      continue;
    }
    const at = body[i + 1] === '+' ? i + 2 : i + 1;
    const digits = at === i + 2 ? 6 : 4;
    const hex = body.slice(at, at + digits);
    if (!SEGMENT_PATTERNS.unicodeEscapeDigits.test(hex) || hex.length !== digits) return null;
    const point = parseInt(hex, 16);
    if (point > 0x10ffff) return null;
    out += String.fromCodePoint(point);
    i = at + digits - 1;
  }
  return out;
}

// The name a quoted identifier at pos spells, with the index just past it: "x", or U&"x" with an
// optional UESCAPE 'c' clause, decoded the way PostgreSQL decodes it. The scan masks every quoted
// identifier as "_" and keeps its value in seg.idents. null when no such token starts at pos or
// its escapes are invalid.
function quotedNameAt(seg, pos) {
  const code = seg.code;
  if (code.startsWith(MASKED_IDENT, pos)) {
    const ident = itemAt(seg.idents, pos);
    return ident ? { value: ident.value, end: pos + MASKED_IDENT.length } : null;
  }
  const c = code.charCodeAt(pos);
  if ((c !== 85 && c !== 117) || code.charCodeAt(pos + 1) !== 38) return null;
  if (pos > 0 && isWordCharCode(code.charCodeAt(pos - 1))) return null;
  if (!code.startsWith(MASKED_IDENT, pos + 2)) return null;
  const ident = itemAt(seg.idents, pos + 2);
  if (!ident) return null;
  let end = pos + 2 + MASKED_IDENT.length;
  let escape = '\\';
  const at = skipSpace(code, end);
  if (keywordAt(code, at, 'UESCAPE')) {
    const lit = literalAt(seg, skipSpace(code, at + 7));
    if (!lit || lit.value.length !== 1 || SEGMENT_PATTERNS.invalidUnicodeEscapeChar.test(lit.value))
      return null;
    escape = lit.value;
    end = lit.start + MASKED_LITERAL.length;
  }
  const value = decodeUnicodeIdent(ident.value, escape);
  return value === null ? null : { value, end };
}

// PUBLIC or GROUP PUBLIC as a grantee, also written as a quoted identifier: PostgreSQL takes a
// quoted lowercase "public" (or U&"\0070ublic") grantee as the PUBLIC pseudo-role, and no role
// can have that name. "PUBLIC" or any other quoted name is an ordinary role.
function isPublicGrantee(seg, a, b) {
  const code = seg.code;
  if (b - a <= 12 && SEGMENT_PATTERNS.publicGrantee.test(code.slice(a, b))) return true;
  const at = keywordAt(code, a, 'GROUP') ? skipSpace(code, a + 5) : a;
  const name = quotedNameAt(seg, at);
  return name !== null && name.end === b && name.value === 'public';
}

// ADMIN OPTION or ADMIN TRUE in a role grant's WITH list. PostgreSQL 16 and later read the option
// name as a label, so a quoted lowercase "admin" is the same option; "ADMIN" is rejected.
function isAdminOption(seg, a, b) {
  const code = seg.code;
  if (b - a <= 16 && SEGMENT_PATTERNS.adminOption.test(code.slice(a, b))) return true;
  const name = quotedNameAt(seg, a);
  if (name === null || name.value !== 'admin') return false;
  const at = skipSpace(code, name.end);
  return (
    (keywordAt(code, at, 'OPTION') && at + 6 === b) || (keywordAt(code, at, 'TRUE') && at + 4 === b)
  );
}

// S2: GRANT ... TO PUBLIC, WITH GRANT OPTION, WITH ADMIN OPTION/TRUE and default PUBLIC grants.
function inspectGrantSegment(seg, getMatch, add) {
  const code = seg.code;
  const grants = [];
  let first = true;
  for (const m of code.matchAll(SEGMENT_PATTERNS.grantKeyword)) {
    if (first) {
      first = false;
      // A REVOKE statement (including REVOKE GRANT OPTION FOR) never grants anything.
      if (m[0].length === 6) return;
    }
    if (m[0].length !== 5) continue;
    if (SEGMENT_PATTERNS.grantOptionFollows.test(code.slice(m.index + 5, m.index + 13))) continue;
    grants.push(m.index);
    if (grants.length >= MAX_KEYWORDS_PER_SEGMENT) break;
  }
  if (!grants.length) return;
  const match = getMatch();
  const defaultAt = code.search(SEGMENT_PATTERNS.defaultPrivileges);
  for (let k = 0; k < grants.length; k++) {
    const g = grants[k];
    const limit = k + 1 < grants.length ? grants[k + 1] : code.length;
    const toAt = scanSameDepth(code, match, g + 5, limit, (i) => keywordAt(code, i, 'TO'));
    if (toAt === -1) continue;
    const listStart = toAt + 2;
    const withAt = scanSameDepth(
      code,
      match,
      listStart,
      limit,
      (i) => keywordAt(code, i, 'WITH') || keywordAt(code, i, 'GRANTED'),
    );
    const listEnd = withAt === -1 ? limit : withAt;
    const isDefault = defaultAt !== -1 && defaultAt < g;
    const line = lineAt(seg, isDefault ? defaultAt : g);
    for (const [a0, b0] of splitComma(code, match, listStart, listEnd)) {
      const [a, b] = trimRange(code, a0, b0);
      if (isPublicGrantee(seg, a, b)) {
        add(
          '18',
          line,
          isDefault ? DEFAULT_PRIVILEGES_PUBLIC_MESSAGE : GRANT_PUBLIC_MESSAGE,
          GRANT_REVIEW_DETAIL,
        );
        break;
      }
    }
    if (withAt === -1 || !keywordAt(code, withAt, 'WITH')) continue;
    const grantedAt = scanSameDepth(code, match, withAt + 4, limit, (i) =>
      keywordAt(code, i, 'GRANTED'),
    );
    const [optStart, optEnd] = trimRange(code, withAt + 4, grantedAt === -1 ? limit : grantedAt);
    if (keywordAt(code, optStart, 'GRANT OPTION')) {
      add('18', line, GRANT_OPTION_MESSAGE, GRANT_REVIEW_DETAIL);
      continue;
    }
    for (const [a0, b0] of splitComma(code, match, optStart, optEnd)) {
      const [a, b] = trimRange(code, a0, b0);
      if (isAdminOption(seg, a, b)) {
        add('18', line, ADMIN_OPTION_MESSAGE, GRANT_REVIEW_DETAIL);
        break;
      }
    }
  }
}

function isConninfoSpace(ch) {
  return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f' || ch === '\v';
}

// Returns true when a libpq connection string literal sets password to a real-looking value.
function conninfoHasLiteralPassword(value) {
  if (!SEGMENT_PATTERNS.conninfoPrefilter.test(value)) return false;
  for (const m of value.matchAll(SEGMENT_PATTERNS.conninfoPassword)) {
    const uriParam = m[0][0] === '?' || m[0][0] === '&';
    let j = m.index + m[0].length;
    for (let k = 0; k < 16 && (value[j] === ' ' || value[j] === '\t'); k++) j++;
    let secret = '';
    if (!uriParam && value[j] === "'") {
      let k = j + 1;
      while (k < value.length && value[k] !== "'" && secret.length < SECRET_VALUE_CAP) {
        if (value[k] === '\\' && k + 1 < value.length) {
          secret += value[k + 1];
          k += 2;
        } else {
          secret += value[k];
          k++;
        }
      }
    } else {
      let k = j;
      // A template placeholder such as {{ name }} or {% name %} may contain spaces.
      if (value[j] === '{' && (value[j + 1] === '{' || value[j + 1] === '%')) {
        const closer = value[j + 1] === '{' ? '}}' : '%}';
        const close = value.slice(j + 2, j + 2 + TEMPLATE_PLACEHOLDER_CAP).indexOf(closer);
        if (close !== -1) k = j + 2 + close + closer.length;
      }
      while (
        k < value.length &&
        k - j < SECRET_VALUE_CAP &&
        !isConninfoSpace(value[k]) &&
        !(uriParam && value[k] === '&')
      )
        k++;
      secret = value.slice(j, k);
    }
    if (classifySecretValue(secret)) return true;
  }
  return false;
}

// S5: literal passwords in CREATE/ALTER ROLE/USER, USER MAPPING OPTIONS and dblink connection
// strings.
function inspectSecretSegment(seg, getMatch, add) {
  const code = seg.code;
  const roles = keywordStarts(code, SEGMENT_PATTERNS.roleKeyword);
  for (let k = 0; k < roles.length; k++) {
    const limit = k + 1 < roles.length ? roles[k + 1] : code.length;
    scanSameDepth(code, getMatch(), roles[k], limit, (i) => {
      if (!keywordAt(code, i, 'PASSWORD')) return false;
      const at = skipSpace(code, i + 8);
      const lit = literalAt(seg, at);
      const kind = lit ? classifySecretValue(lit.value) : null;
      if (kind)
        add(
          '35',
          lineAt(seg, at),
          kind === 'verifier' ? ROLE_VERIFIER_MESSAGE : ROLE_PASSWORD_MESSAGE,
          CREDENTIAL_LITERAL_DETAIL,
        );
      return false;
    });
  }

  const mappings = keywordStarts(code, SEGMENT_PATTERNS.userMappingKeyword);
  for (let k = 0; k < mappings.length; k++) {
    const limit = k + 1 < mappings.length ? mappings[k + 1] : code.length;
    const match = getMatch();
    scanSameDepth(code, match, mappings[k], limit, (i) => {
      if (!keywordAt(code, i, 'OPTIONS')) return false;
      const open = skipSpace(code, i + 7);
      if (code.charCodeAt(open) !== 40) return false;
      const closeAt = match[open];
      if (closeAt <= open) return true;
      for (const [a0, b0] of splitComma(code, match, open + 1, closeAt)) {
        let [a] = trimRange(code, a0, b0);
        if (keywordAt(code, a, 'DROP')) continue;
        if (keywordAt(code, a, 'ADD') || keywordAt(code, a, 'SET')) a = skipSpace(code, a + 3);
        let nameEnd = -1;
        if (keywordAt(code, a, 'PASSWORD')) {
          nameEnd = a + 8;
        } else if (code.startsWith(MASKED_IDENT, a)) {
          const ident = itemAt(seg.idents, a);
          if (ident && ident.value === 'password') nameEnd = a + MASKED_IDENT.length;
        }
        if (nameEnd === -1) continue;
        const at = skipSpace(code, nameEnd);
        const lit = literalAt(seg, at);
        if (lit && classifySecretValue(lit.value))
          add('35', lineAt(seg, at), USER_MAPPING_PASSWORD_MESSAGE, CREDENTIAL_LITERAL_DETAIL);
      }
      return true;
    });
  }

  for (const lit of dblinkConnstrLiterals(seg, getMatch)) {
    if (lit.pieces === 1 && conninfoHasLiteralPassword(lit.value))
      add('35', lineAt(seg, lit.start), DBLINK_PASSWORD_MESSAGE, CREDENTIAL_LITERAL_DETAIL);
  }
}

// The connection strings of the dblink calls in a segment. Only a whole string literal argument is
// read, not an expression built from one.
function dblinkConnstrLiterals(seg, getMatch) {
  const code = seg.code;
  const literals = [];
  let calls = 0;
  for (const m of code.matchAll(SEGMENT_PATTERNS.dblinkCall)) {
    if (++calls > MAX_KEYWORDS_PER_SEGMENT) break;
    const open = m.index + m[0].length - 1;
    const match = getMatch();
    const closeAt = match[open];
    if (closeAt <= open) continue;
    const arg = dblinkConnstrArgument(code, match, (m[1] || '').toLowerCase(), open, closeAt);
    if (!arg) continue;
    const lit = joinedLiteralAt(seg, arg[0]);
    if (lit && lit.end === arg[1]) literals.push(lit);
  }
  return literals;
}

// The name of an entry of an OPTIONS list, written bare or in double quotes, and where it ends.
function optionNameAt(seg, pos) {
  if (seg.code.startsWith(MASKED_IDENT, pos)) {
    const ident = itemAt(seg.idents, pos);
    return ident && { name: ident.value, end: pos + MASKED_IDENT.length };
  }
  let end = pos;
  while (end < seg.code.length && isWordCharCode(seg.code.charCodeAt(end))) end++;
  return end === pos ? null : { name: seg.code.slice(pos, end).toLowerCase(), end };
}

// The literal at pos with the literals that go on with it: PostgreSQL reads strings with only white space
// and a line break between them as one.
function joinedLiteralAt(seg, pos) {
  const first = literalAt(seg, pos);
  if (!first) return null;
  const values = [first.value];
  let end = first.start + MASKED_LITERAL.length;
  for (;;) {
    const at = skipSpace(seg.code, end);
    const next = seg.code.startsWith(MASKED_LITERAL, at) ? itemAt(seg.lits, at) : null;
    if (!next || lineAt(seg, at) === lineAt(seg, end - 1)) break;
    values.push(next.value);
    end = at + MASKED_LITERAL.length;
  }
  return { start: first.start, end, value: values.join(''), pieces: values.length };
}

// The settings that the OPTIONS list at `open` changes, each with its literal, or null when it is dropped.
function serverOptions(seg, match, open) {
  const options = new Map();
  for (const [a0, b0] of splitComma(seg.code, match, open + 1, match[open])) {
    let [a] = trimRange(seg.code, a0, b0);
    const dropped = keywordAt(seg.code, a, 'DROP');
    if (dropped) a = skipSpace(seg.code, a + 4);
    else if (keywordAt(seg.code, a, 'ADD') || keywordAt(seg.code, a, 'SET')) a = skipSpace(seg.code, a + 3);
    const option = optionNameAt(seg, a);
    if (option && dropped) options.set(option.name, null);
    const lit = option && !dropped && joinedLiteralAt(seg, skipSpace(seg.code, option.end));
    if (lit) options.set(option.name, lit);
  }
  return options;
}

// Connections that this server opens to another one: subscriptions, foreign servers, dblink and the
// primary of a standby. The rows of the database travel over them, so a mode that goes on in plaintext
// matters as much as in the app. `servers` holds the settings of the foreign servers of the file so far.
function inspectServerLinks(seg, getMatch, add, servers) {
  const code = seg.code;
  const report = (lit, params) => {
    if (allowsPlaintext(params)) add('36', lineAt(seg, lit.start), SERVER_LINK_MESSAGE, TRANSPORT_TLS_DETAIL);
  };
  // Calls read(at, start) for the first `clause` of every statement that starts with `keyword`.
  const eachClause = (keyword, clause, read) => {
    const starts = keywordStarts(code, keyword);
    for (let k = 0; k < starts.length; k++) {
      scanSameDepth(code, getMatch(), starts[k], starts[k + 1] ?? code.length, (i) => {
        if (!keywordAt(code, i, clause)) return false;
        read(skipSpace(code, i + clause.length), starts[k]);
        return true;
      });
    }
  };
  eachClause(SEGMENT_PATTERNS.subscriptionKeyword, 'CONNECTION', (at) => {
    const lit = joinedLiteralAt(seg, at);
    if (lit) report(lit, readConninfo(lit.value));
  });
  for (const m of code.matchAll(SEGMENT_PATTERNS.standbySetting)) {
    const lit = joinedLiteralAt(seg, m.index + m[0].length);
    if (lit) report(lit, readConninfo(lit.value));
  }
  eachClause(SEGMENT_PATTERNS.serverKeyword, 'OPTIONS', (at, start) => {
    if (code.charCodeAt(at) !== 40 || getMatch()[at] <= at) return;
    const altered = keywordAt(code, start, 'ALTER');
    const head = /^(?:CREATE|ALTER) SERVER (?:IF NOT EXISTS )?/i.exec(code.slice(start, start + 40))[0];
    const name = optionNameAt(seg, start + head.length)?.name;
    // The host of a server that this file does not create is not known.
    const params = altered ? (servers.get(name) ?? new Map([['host', '?']])) : new Map();
    const reported = altered && allowsPlaintext(params);
    const options = serverOptions(seg, getMatch(), at);
    for (const [option, lit] of options) {
      if (lit) params.set(option, lit.value);
      else params.delete(option);
    }
    if (name) servers.set(name, params);
    const lit = options.get('sslmode') ?? (reported ? null : options.get('host') ?? options.get('hostaddr'));
    if (lit) report(lit, params);
  });
  for (const lit of dblinkConnstrLiterals(seg, getMatch)) report(lit, readConninfo(lit.value));
}

// The trimmed range of the dblink call argument that is a libpq connection string, or null.
// dblink_connect and dblink_connect_u take (connstr) or (connname, connstr). dblink and
// dblink_exec take (connname or connstr, sql[, fail_on_error]); their (sql) and
// (sql, fail_on_error) forms have no connection string, and a SQL argument is never one.
function dblinkConnstrArgument(code, match, suffix, open, closeAt) {
  const args = splitComma(code, match, open + 1, closeAt).map(([a, b]) => trimRange(code, a, b));
  if (args.length === 1 && args[0][0] === args[0][1]) return null;
  if (suffix === '_connect' || suffix === '_connect_u') {
    if (args.length === 1) return args[0];
    return args.length === 2 ? args[1] : null;
  }
  if (args.length < 2) return null;
  if (args.length === 2) {
    const [a, b] = args[1];
    if (b - a === 4 && keywordAt(code, a, 'TRUE')) return null;
    if (b - a === 5 && keywordAt(code, a, 'FALSE')) return null;
  }
  return args[0];
}

function inspectSqlCodeSegments(text, add) {
  const servers = new Map();
  for (const seg of scanSqlCodeSegments(text)) {
    if (!SEGMENT_PATTERNS.segmentPrefilter.test(seg.code)) continue;
    let match = null;
    const getMatch = () => match || (match = parenMatch(seg.code));
    inspectPolicySegment(seg, getMatch, add);
    inspectGrantSegment(seg, getMatch, add);
    inspectSecretSegment(seg, getMatch, add);
    inspectServerLinks(seg, getMatch, add, servers);
  }
}

// Deterministic, content-free SQL semantic security analysis (pgspot / splinter / 2025-2026 PG CVEs).
function inspectSqlSecurity(statements, cleanLines, filePath, options = {}) {
  const findings = [];
  const seen = new Set();
  function add(control, line, message, detail) {
    const key = `${control}:${line}:${message}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ file: filePath, control, line, message, detail });
  }

  const fileLower = String(filePath || '').toLowerCase();
  const isMigrationFile = /(?:^|\/)(?:migrations?|migrate|schema|seeds?)(?:\/|$)|\.sql$/i.test(fileLower);
  // Read-only surface (L3): a session/transaction declared READ ONLY, or a server/database/role
  // default setting. On that surface a write-capable SELECT or a non-allowlisted pg_catalog/lo_*
  // call is escalated from a review signal to a control finding.
  let readOnlyDefault = options && options.readOnlySurface === true;
  let readOnlyTxn = false;
  const RO_TXN_START_RE = /\b(?:BEGIN|START)\s+(?:TRANSACTION\s+|WORK\s+)?[^;]{0,120}\bREAD\s+ONLY\b/i;
  const RO_SET_TXN_RE =
    /\bSET\s+(?:SESSION\s+|LOCAL\s+)?TRANSACTION\b[A-Za-z,\s]{0,200}?\bREAD\s+ONLY\b/i;
  const RW_TXN_RE = /\b(?:(?:BEGIN|START)\s+[^;]{0,120}\bREAD\s+WRITE\b|SET\s+(?:SESSION\s+|LOCAL\s+)?TRANSACTION\s+[^;]{0,120}\bREAD\s+WRITE\b)/i;
  const RO_DEFAULT_ON_RE = /\b(?:default_transaction_read_only\s*(?:(?:=|to)\s*)?'?(?:on|true|1)'?|CHARACTERISTICS\s+AS\s+TRANSACTION\s+READ\s+ONLY)\b/i;
  const RO_DEFAULT_OFF_RE = /\b(?:default_transaction_read_only\s*(?:(?:=|to)\s*)?'?(?:off|false|0)'?|CHARACTERISTICS\s+AS\s+TRANSACTION\s+READ\s+WRITE)\b/i;
  const viewNames = new Set();
  const reportedCalls = new Set();
  const allStatementText = (statements || []).map((s) => (s && typeof s.text === 'string' ? s.text : '')).join('\n');
  const hasResetRole = /\bRESET\s+ROLE\b|\bSET\s+(?:LOCAL\s+|SESSION\s+)?ROLE\s+\bNONE\b|\bset_config\s*\(\s*'role'\s*,\s*'none'/i.test(
    maskSqlStringLiterals(allStatementText, false),
  );
  let reportedSetRole = false;
  let reportedDropOwned = false;
  let reportedReassignOwned = false;
  let reportedRestrictKey = false;

  // First pass: collect CREATE VIEW names so an INSERT ... ON CONFLICT target can be matched to
  // an auto-updatable view (CVE-2026-16237).
  for (const stmt of statements || []) {
    if (!stmt || typeof stmt.text !== 'string') continue;
    const vm = /^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:TEMP|TEMPORARY)\s+)?VIEW\b/i.exec(stmt.text);
    if (!vm) continue;
    const masked = maskSqlStringLiterals(stmt.text, false);
    const nm = /\bVIEW\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)(?:\s*\.\s*(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*))?)/i.exec(masked);
    if (!nm) continue;
    const parts = nm[1].split('.').map((part) => part.trim().replace(/^"|"$/g, '').replace(/""/g, '"').toLowerCase());
    viewNames.add(parts[parts.length - 1]);
  }

  let transactionOpen = false;
  for (const stmt of statements || []) {
    const text = stmt.text;
    const line = stmt.startLine;
    const stateCode = maskSqlStringLiterals(text, false);
    if (RO_DEFAULT_ON_RE.test(stateCode)) readOnlyDefault = true;
    if (RO_DEFAULT_OFF_RE.test(stateCode)) readOnlyDefault = false;
    if (TXN_CLOSE_RE.test(text)) readOnlyTxn = false;
    if (RO_TXN_START_RE.test(stateCode) || RO_SET_TXN_RE.test(stateCode)) readOnlyTxn = true;
    if (RW_TXN_RE.test(stateCode)) readOnlyTxn = false;
    const statementSurface = readOnlyDefault || readOnlyTxn;

    if (TXN_CLOSE_RE.test(text)) transactionOpen = false;
    const localSettings = SET_CONFIG_LOCAL_SQL_RE.exec(text) || SET_LOCAL_SQL_RE.exec(text);
    if (localSettings && !transactionOpen) {
      const before = text.slice(0, localSettings.index);
      const lineOffset = (before.match(/\r\n|\r|\n/g) || []).length;
      add('15', line + lineOffset, MSG_SQL_TXN_LOCAL_OUTSIDE, '트랜잭션 블록 밖 set_config·SET LOCAL 표식');
    }
    if (TXN_OPEN_RE.test(text)) transactionOpen = true;
    if (ROUTINE_START_RE.test(text)) {
      const attrs = extractRoutineAttributes(text);
      if (SECURITY_DEFINER_RE.test(attrs) && !hasSafePinnedSearchPath(attrs)) {
        add(
          '16',
          line,
          "SECURITY DEFINER routine lacks a safe pinned SET search_path (pgspot PS003 / splinter 0011); pin SET search_path = '' or trusted schemas ending with pg_temp.",
          'SET search_path 미고정 SECURITY DEFINER 함수 표식',
        );
      }
      // CVE-2026-136498 (PostgreSQL Anonymizer CVSS 9.9, KNVD 2026-12-11): unqualified non-builtin
      // type cast inside SECURITY DEFINER can be shadowed by a pg_temp type to escalate to superuser.
      // Strip single-quoted string literals first so IPv6/URI strings like '::ffff:127.0.0.1' are ignored.
      if (SECURITY_DEFINER_RE.test(attrs)) {
        const sqlNoStrings = text.replace(/'(?:''|[^'])*'/g, "''");
        const castMatches = sqlNoStrings.matchAll(/::\s*([a-z_][a-z0-9_]*)(?!\s*\.)\b/gi);
        const BUILTIN_PG_TYPES = new Set([
          'text', 'varchar', 'char', 'character', 'bpchar', 'name', 'money', 'bit', 'varbit',
          'int', 'int2', 'int4', 'int8', 'integer', 'smallint', 'bigint', 'numeric', 'decimal', 'real', 'float4', 'float8', 'double',
          'bool', 'boolean', 'bytea', 'uuid', 'json', 'jsonb', 'jsonpath', 'xml',
          'date', 'time', 'timetz', 'timestamp', 'timestamptz', 'interval',
          'daterange', 'tsrange', 'tstzrange', 'int4range', 'int8range', 'numrange',
          'datemultirange', 'tsmultirange', 'tstzmultirange', 'int4multirange', 'int8multirange', 'nummultirange',
          'tsvector', 'tsquery', 'pg_lsn', 'xid', 'xid8', 'cid', 'tid',
          'inet', 'cidr', 'macaddr', 'macaddr8', 'point', 'line', 'lseg', 'box', 'path', 'polygon', 'circle',
          'oid', 'regclass', 'regtype', 'regproc', 'regprocedure', 'regoper', 'regoperator', 'regrole', 'regnamespace',
          'regconfig', 'regdictionary', 'regcollation', 'void', 'record',
        ]);
        for (const cm of castMatches) {
          if (!BUILTIN_PG_TYPES.has(cm[1].toLowerCase())) {
            add(
              '16',
              line,
              'SECURITY DEFINER routine contains an unqualified non-builtin type cast (::type); a pg_temp type can shadow it for superuser privilege escalation (CVE-2026-136498 class). Schema-qualify custom type casts and pin SET search_path.',
              'SET search_path 미고정 SECURITY DEFINER 함수 표식',
            );
            break;
          }
        }
      }
    }

    if (ALWAYS_TRUE_POLICY_RE.test(text)) {
      add(
        '19',
        line,
        'RLS policy uses an always-true USING/WITH CHECK (true) predicate (splinter / CVE-2025-48757 class); restrict rows by authenticated tenant or role.',
        '항상 참(true)인 RLS 정책 선언 표식',
      );
    }

    if (
      CREATE_PLAIN_VIEW_RE.test(text) &&
      !/^\s*CREATE\s+(?:OR\s+REPLACE\s+)?MATERIALIZED\s+VIEW\b/i.test(text)
    ) {
      const asMatch = text.match(/\bAS\b/i);
      const viewHeader = asMatch && asMatch.index !== undefined ? text.slice(0, asMatch.index) : text;
      if (!SECURITY_INVOKER_OPT_RE.test(viewHeader)) {
        add(
          '19',
          line,
          'View declaration omits security_invoker = true (splinter 0010); verify whether the view bypasses caller RLS policies on PostgreSQL 15+.',
          'security_invoker 미지정 뷰 선언 표식',
        );
      }
    }

    // Strictly linear O(N) ordered keyword check (eliminates multiplicative backtracking).
    const insMatch = text.match(INSERT_INTO_RE);
    if (insMatch) {
      const afterInsert = text.slice(insMatch.index + insMatch[0].length);
      const confMatch = afterInsert.match(ON_CONFLICT_RE);
      if (confMatch && DO_UPDATE_RE.test(afterInsert.slice(confMatch.index + confMatch[0].length))) {
        add(
          '19',
          line,
          'INSERT ... ON CONFLICT DO UPDATE detected; verify PostgreSQL patch level (CVE-2026-120154) and RLS policy isolation.',
          'RLS 대상 INSERT ... ON CONFLICT DO UPDATE 경계 표식',
        );
      }
      if (confMatch) {
        const tail = afterInsert.slice(confMatch.index + confMatch[0].length);
        const doUpdateOrSelect = /\bDO\s+(?:UPDATE|SELECT)\b/i.test(tail.slice(0, 200));
        if (doUpdateOrSelect) {
          const targetMatch = /^\s*(?:(?:"?[A-Za-z_][A-Za-z0-9_$]*"?)\s*\.\s*)?"?([A-Za-z_][A-Za-z0-9_$]*)"?/i.exec(afterInsert);
          const target = targetMatch ? targetMatch[1].toLowerCase() : '';
          if (target && viewNames.has(target)) {
            add(
              '19',
              line,
              `INSERT ... ON CONFLICT DO ${/DO\s+SELECT/i.test(tail.slice(0, 200)) ? 'SELECT' : 'UPDATE'} targets the auto-updatable view ${shortName(target)}; repeated upserts can reach rows that its WHERE clause hides (CVE-2026-16237, CVE-2026-120154, fixed in 18.7/17.12/16.16/15.20/14.25). Do not expose such views to upserts (control 19).`,
              'RLS 대상 INSERT ... ON CONFLICT DO UPDATE 경계 표식',
            );
          }
        }
      }
    }

    // v0.25.0 L1: write-capable statements whose first keyword is SELECT/CREATE/REFRESH, and
    // CTE-led DML (WITH ... INSERT/UPDATE/DELETE/MERGE).
    const stmtHints = stmt.writes !== undefined ? stmt : classifySqlStatement(text);
    if (stmtHints.writes) {
      const kinds = Array.isArray(stmtHints.kinds) ? stmtHints.kinds : [];
      const writeSelect = kinds.some((k) =>
        ['select_into', 'ctas', 'refresh_materialized_view', 'cte_insert', 'cte_update', 'cte_delete', 'cte_merge'].includes(k),
      );
      if (writeSelect) {
        const label = kinds.find((k) => k !== 'row_lock') || 'write_select';
        if (statementSurface) {
          add(
            '09',
            line,
            `Write-capable ${label} statement runs on a read-only surface; READ ONLY does not turn it into a read, and first-keyword classifiers miss it (sqlguard-bench, Zenodo 10.5281/zenodo.23927631; CWE-863/281). Reject it and enforce read_only at the connection (control 09).`,
            DETAIL_WRITE_SELECT,
          );
        } else {
          add(
            '09',
            line,
            `Write-capable ${label} statement starts with SELECT/CREATE/REFRESH and is misclassified as read-only by first-keyword classifiers (sqlguard-bench, Zenodo 10.5281/zenodo.23927631); confirm the runtime role cannot create tables and enforce read_only at the connection (control 09).`,
            DETAIL_WRITE_SELECT,
          );
        }
      }
    }

    // v0.25.0 L3: function-call extraction + default-deny allowlist. Handles quoted,
    // schema-qualified (pg_catalog."pg_read_file") and Unicode-escaped names.
    const callText = maskSqlStringLiterals(text, false);
    for (const call of extractSqlFunctionCalls(callText)) {
      if (!isReportedCall(call, statementSurface)) continue;
      const rk = `${line}:${call.key}`;
      if (reportedCalls.has(rk)) continue;
      reportedCalls.add(rk);
      if (statementSurface) {
        add(
          '31',
          line,
          `Read-only surface calls ${shortName(call.key)}() outside the pg_catalog read-only allowlist; READ ONLY still permits server file, large-object and extension functions (sqlguard-bench, Zenodo 10.5281/zenodo.23927631). Remove the call and restrict the role (controls 09/31).`,
          DETAIL_READONLY_FUNCTION,
        );
      } else {
        add(
          '31',
          line,
          `Server-side function ${shortName(call.key)}() is outside the read-only allowlist (quoted, schema-qualified and Unicode-escaped names are normalized); remove server file/large-object access from application SQL (control 31).`,
          DETAIL_READONLY_FUNCTION,
        );
      }
    }

    // v0.25.0: DROP OWNED / REASSIGN OWNED can strip RESTRICTIVE RLS policies from unowned
    // tables (CVE-2026-116311).
    const codeNoStrings = maskSqlStringLiterals(text, false);
    if (/\bDROP\s+OWNED\s+BY\b/i.test(codeNoStrings)) {
      if (!reportedDropOwned) {
        reportedDropOwned = true;
        add(
          '19',
          line,
          isMigrationFile
            ? 'DROP OWNED BY can remove RESTRICTIVE RLS policies on unowned tables (CVE-2026-116311, fixed in 18.7/17.12/16.16/15.20/14.25); replace it in migrations with explicit drops of the objects it should own (control 19).'
            : 'Runtime SQL executes DROP OWNED BY; a role can remove itself from RESTRICTIVE RLS policies on unowned tables and then read or modify blocked rows (CVE-2026-116311). Replace with explicit object drops and keep RESTRICTIVE policies managed by ALTER POLICY only (control 19).',
          DETAIL_ROLE_OWNERSHIP,
        );
      }
    }
    if (/\bREASSIGN\s+OWNED\s+BY\b/i.test(codeNoStrings)) {
      if (!reportedReassignOwned) {
        reportedReassignOwned = true;
        add(
          '19',
          line,
          isMigrationFile
            ? 'REASSIGN OWNED BY changes ownership of every dependent object at once; list the target objects explicitly in migrations and keep RESTRICTIVE RLS policies under ALTER POLICY (CVE-2026-116311 class, control 19).'
            : 'Runtime SQL executes REASSIGN OWNED BY; bulk ownership changes can move objects out from under RESTRICTIVE RLS policy management (CVE-2026-116311 class). Own each object explicitly (control 19).',
          DETAIL_ROLE_OWNERSHIP,
        );
      }
    }
    if (/\bSET\s+(?:LOCAL\s+|SESSION\s+)?ROLE\b/i.test(codeNoStrings)) {
      if (!hasResetRole && !reportedSetRole) {
        reportedSetRole = true;
        add(
          '19',
          line,
          'SET ROLE without a matching RESET ROLE in this SQL file; a pooled connection can keep the switched role and its cached RLS plans for the next request (CVE-2026-14666, fixed in 18.6/17.11/16.15/15.19/14.24). RESET ROLE in finally and do not reuse pooled sessions across roles (controls 15/19).',
          DETAIL_ROLE_OWNERSHIP,
        );
      }
    }

    if (EXTENSION_PUBLIC_RE.test(text)) {
      add(
        '32',
        line,
        'Extension installed into public schema (splinter 0014); install extensions into a dedicated schema.',
        'public 스키마에 확장 설치 선언 표식',
      );
    }

    if (LOGICAL_SLOT_RE.test(text)) {
      add(
        '38',
        line,
        'Logical replication slot creation or decoding detected; restrict REPLICATION privileges and verify PostgreSQL >= 18.6/17.11/16.15 (CVE-2026-6471).',
        '논리 복제 슬롯 또는 비신뢰 psql 덤프 메타명령 표식',
      );
    }

    if (SUBSCRIPTION_RE.test(text) && SUBSCRIPTION_NO_PASSWORD_RE.test(text)) {
      add(
        '38',
        line,
        'Logical replication subscription disables password_required; with a superuser-owned subscription and an untrusted publisher, replicated system catalogs can reach code execution (CVE-2026-120145). Keep password_required on and own the subscription with a least-privilege role.',
        '논리 복제 슬롯 또는 비신뢰 psql 덤프 메타명령 표식',
      );
    }

    if (PUBLICATION_ALL_TABLES_RE.test(text)) {
      add(
        '38',
        line,
        'Publication uses FOR ALL TABLES; scope the publication to the tables the subscriber needs so catalog and unrelated data stay out of the replication path (CVE-2026-120145 class).',
        '논리 복제 슬롯 또는 비신뢰 psql 덤프 메타명령 표식',
      );
    }

    const extensionMatch = text.match(CREATE_EXTENSION_RE);
    if (extensionMatch) {
      const tail = extensionMatch[1] || '';
      if (EXTENSION_FROM_RE.test(tail)) {
        add(
          '70',
          line,
          'CREATE EXTENSION loads from an explicit script path (FROM); pin the extension through the allowlist and record the installed file digest instead (control 70).',
          DETAIL_EXTENSION,
        );
      } else if (!EXTENSION_VERSION_RE.test(tail)) {
        add(
          '70',
          line,
          'CREATE EXTENSION does not pin a VERSION; C extensions are native code inside the server, so install only allowlisted extensions at a pinned version and record the file digest (control 70).',
          DETAIL_EXTENSION,
        );
      }
      if (/\bCREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?"?anon"?\b/i.test(text)) {
        add(
          '70',
          line,
          'PostgreSQL Anonymizer (anon) extension detected; audit against CVSS 9.9 superuser escalation and TABLESAMPLE masking SQL injection advisories (CVE-2026-136493..136498, KNVD 2026-12-11) and verify patched version.',
          DETAIL_EXTENSION,
        );
      }
      if (/\bCREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?"?pg_tde"?\b/i.test(text)) {
        add(
          '42',
          line,
          'Percona pg_tde block-level TDE extension detected; TDE protects physical data files but does not replace application-layer PQC envelope encryption (ML-KEM + CTX AES-256-GCM) or WAL PQ wrapping (controls 42/57).',
          '저장 데이터 봉투 암호화·pgcrypto 배제 또는 TOAST·B-tree 표식',
        );
      }
    }
    if (/@extschema@|@extowner@/i.test(text)) {
      add(
        '70',
        line,
        'Unquoted PostgreSQL extension-script substitution (@extschema@/@extowner@) detected; special characters or newlines in object names can cause superuser SQL injection on PostgreSQL < 18.7/17.12/16.16/15.20 (CVE-2026-120153).',
        DETAIL_EXTENSION,
      );
    }
    if (/\bSECURITY\s+LABEL\s+FOR\s+anon\b/i.test(text) && /\bTABLESAMPLE\b/i.test(text)) {
      add(
        '70',
        line,
        'PostgreSQL Anonymizer TABLESAMPLE masking label detected; table owners can inject SQL into masking queries on unpatched anon releases (CVE-2026-136493, KNVD 2026-12-11).',
        DETAIL_EXTENSION,
      );
    }
  }

  // Statement-level RLS disjunct, GRANT review and SQL credential literal checks need the whole file.
  // Prisma schema files share the SQL scan path but contain no SQL statements.
  if (Array.isArray(cleanLines) && !SEGMENT_PATTERNS.prismaFile.test(String(filePath || ''))) {
    inspectSqlCodeSegments(cleanLines.join('\n'), add);
  }

  for (let i = 0; i < (cleanLines || []).length; i++) {
    if (PSQL_DANGEROUS_META_RE.test(cleanLines[i])) {
      add(
        '38',
        i + 1,
        'psql \\unrestrict or \\! meta-command detected in SQL file; treat untrusted dumps as executable code (CVE-2025-8714 / CVE-2026-18408 / CVE-2026-116330).',
        '논리 복제 슬롯 또는 비신뢰 psql 덤프 메타명령 표식',
      );
    }
    // CVE-2026-116330: the tar-format restore.sql restriction key was predictable. A short or
    // literal key (e.g. the documented sample or a value derived from dump content) is a review
    // signal; restore.sql is not a documented file and must not be run by psql from an untrusted dump.
    const restrictMatch = /^\s*\\restrict\s+(\S{1,256})\s*$/i.exec(cleanLines[i]);
    if (restrictMatch && !reportedRestrictKey) {
      const key = restrictMatch[1];
      const weakKey = key.length < 32 || /^(?:[0-9a-f]{1,31}|restore|key|secret|postgres|pg_dump)$/i.test(key);
      if (weakKey) {
        reportedRestrictKey = true;
        add(
          '38',
          i + 1,
          'psql \\restrict uses a short or predictable restriction key; with it a compromised origin server can run code as the psql OS user (CVE-2026-116330, fixed in 18.7/17.12/16.16/15.20/14.25). Use a patched pg_dump/psql and restore untrusted dumps with pg_restore --clean --if-exists (control 38).',
          '논리 복제 슬롯 또는 비신뢰 psql 덤프 메타명령 표식',
        );
      }
    }
  }

  return findings;
}

module.exports = {
  DEFAULT_MAX_STATEMENT_CHARS,
  SEGMENT_PATTERNS,
  matchDollarTag,
  findCopyDataBlocks,
  stripInlineBlockComments,
  stripAnyBlockComments,
  stripSqlLineComments,
  extractSqlStatements,
  scanSqlCodeSegments,
  inspectSqlSecurity,
  classifySqlStatement,
  extractSqlFunctionCalls,
  isDisallowedReadOnlyCall,
  isReportedCall,
  sqlTextDeclaresReadOnlySurface,
  maskSqlStringLiterals,
  READONLY_PG_CATALOG_ALLOWLIST,
  DETAIL_WRITE_SELECT,
  DETAIL_READONLY_FUNCTION,
  DETAIL_ROLE_OWNERSHIP,
};
