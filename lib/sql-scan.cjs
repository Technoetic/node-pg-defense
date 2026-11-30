'use strict';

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

// Splits a SQL document into whitespace-normalized statements with exact 1-based line spans.
function extractSqlStatements(text, maxStmtChars = DEFAULT_MAX_STATEMENT_CHARS) {
  if (typeof text !== 'string' || !text) return [];
  const statements = [];
  let line = 1;
  let startLine = 0;
  let endLine = 0;
  let buf = '';
  let lastSpace = false;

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
      statements.push({ startLine, endLine: endLine || startLine, text: trimmed });
    }
    startLine = 0;
    endLine = 0;
    buf = '';
    lastSpace = false;
  }

  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && text[i + 1] === '\n') i++;
      line++;
      appendSpace();
      i++;
      continue;
    }
    if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v') {
      appendSpace();
      i++;
      continue;
    }
    // Single-line SQL comment: -- ...
    if (ch === '-' && text[i + 1] === '-') {
      i += 2;
      while (i < n && text[i] !== '\n' && text[i] !== '\r') i++;
      appendSpace();
      continue;
    }
    // Nested PostgreSQL block comment: /* ... */
    if (ch === '/' && text[i + 1] === '*') {
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (text[i] === '\r' || text[i] === '\n') {
          if (text[i] === '\r' && text[i + 1] === '\n') i++;
          line++;
          i++;
        } else if (text[i] === '/' && text[i + 1] === '*') {
          depth++;
          i += 2;
        } else if (text[i] === '*' && text[i + 1] === '/') {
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
      while (i < n) {
        const c = text[i];
        if (c === '\r' || c === '\n') {
          if (c === '\r' && text[i + 1] === '\n') i++;
          line++;
          appendChar(' ');
          i++;
          continue;
        }
        if (escapeMode && c === '\\' && i + 1 < n) {
          appendChar(c);
          const next = text[i + 1];
          if (next === '\r' || next === '\n') {
            if (next === '\r' && text[i + 2] === '\n') i++;
            line++;
            appendChar(' ');
            i += 2;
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
          if (text[i + 1] === "'") {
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
      while (i < n) {
        const c = text[i];
        if (c === '\r' || c === '\n') {
          if (c === '\r' && text[i + 1] === '\n') i++;
          line++;
          appendChar(' ');
          i++;
          continue;
        }
        appendChar(c);
        endLine = line;
        if (c === '"') {
          if (text[i + 1] === '"') {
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
      if (tag) {
        for (const c of tag) appendChar(c);
        i += tag.length;
        const closeIdx = text.indexOf(tag, i);
        if (closeIdx === -1) {
          while (i < n) {
            const c = text[i];
            if (c === '\r' || c === '\n') {
              if (c === '\r' && text[i + 1] === '\n') i++;
              line++;
              appendChar(' ');
            } else {
              appendChar(c);
            }
            i++;
          }
          endLine = line;
        } else {
          while (i < closeIdx) {
            const c = text[i];
            if (c === '\r' || c === '\n') {
              if (c === '\r' && text[i + 1] === '\n') i++;
              line++;
              appendChar(' ');
            } else {
              appendChar(c);
            }
            i++;
          }
          for (const c of tag) appendChar(c);
          i = closeIdx + tag.length;
          endLine = line;
        }
        continue;
      }
    }
    appendChar(ch);
    i++;
  }
  flush();
  return statements;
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
  segmentPrefilter: /POLICY|GRANT|PASSWORD|MAPPING|dblink/i,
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
  roleKeyword: /\b(?:CREATE|ALTER) (?:ROLE|USER)\b(?! MAPPING\b)/gi,
  userMappingKeyword: /\b(?:CREATE|ALTER) USER MAPPING\b/gi,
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
  'RLS policy USING or WITH CHECK has a top-level IS NULL disjunct on auth.uid(), auth.role(), auth.jwt() or current_setting(name, true) (pgrls SEC004), which is true for sessions without an authenticated identity, so they pass the policy; drop the IS NULL branch and enforce authentication before the query.';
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

function findDollarClose(text, tag, from, end) {
  const last = end - tag.length;
  for (let j = from; j <= last; j++) {
    if (text.charCodeAt(j) === 36 && text.startsWith(tag, j)) return j;
  }
  return -1;
}

// The LANGUAGE of a routine or DO body: the last LANGUAGE clause in `before`, the last
// LANGUAGE_LOOKBEHIND code units of the segment in front of the body, else one within a bounded
// window after the closing tag. null when none is written.
function bodyLanguage(seg, before, text, after, end) {
  const tailStart = seg.code.length - before.length;
  let name = null;
  for (const m of before.matchAll(SEGMENT_PATTERNS.languageBefore)) {
    const token = m[1];
    const pos = tailStart + m.index + m[0].length - token.length;
    if (token === MASKED_LITERAL) name = itemAt(seg.lits, pos)?.value ?? null;
    else if (token === MASKED_IDENT) name = itemAt(seg.idents, pos)?.value ?? null;
    else name = token;
  }
  if (name === null && after < end) {
    const m = SEGMENT_PATTERNS.languageAfter.exec(text.slice(after, Math.min(end, after + 320)));
    if (m) name = m[1] ?? m[2] ?? m[3];
  }
  return name;
}

// Splits SQL text into code segments: { line, code, nl, lits, idents }.
// nl holds the code offsets at which line breaks occurred, so lineAt() maps any offset to a line.
function scanSqlCodeSegments(text) {
  const segments = [];
  if (typeof text !== 'string' || !text) return segments;
  let line = 1;
  let lineHasCode = false;
  let lastSpace = true;
  let seg = null;
  // tailRing[k & CODE_TAIL_MASK] is code unit k of the open segment, for its last CODE_TAIL_SIZE
  // units. Slicing seg.code while it still grows would copy the whole segment on every dollar
  // quote (V8 flattens the concatenated string), which is quadratic in one long statement.
  const tailRing = new Uint16Array(CODE_TAIL_SIZE);

  function open() {
    seg = { line, code: '', nl: [], lits: [], idents: [] };
    lastSpace = true;
  }
  function close() {
    if (seg.code.length > 0) segments.push(seg);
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
        j++;
        continue;
      }
      if (escapeMode && c === '\\' && j + 1 < end) {
        const next = text[j + 1];
        if (next === '\n' || next === '\r') {
          j += next === '\r' && j + 2 < end && text[j + 2] === '\n' ? 3 : 2;
          newline();
          if (value.length < LITERAL_VALUE_CAP) value += '\n';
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
        j++;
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

  function scanDollarLiteral(from, to) {
    const start = seg.code.length;
    put(MASKED_LITERAL);
    const value = text.slice(from, Math.min(to, from + LITERAL_VALUE_CAP));
    for (let j = from; j < to; j++) {
      const c = text[j];
      if (c === '\n' || c === '\r') {
        if (c === '\r' && j + 1 < to && text[j + 1] === '\n') j++;
        newline();
      }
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
        i++;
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
            i++;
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
        while (i < end && text[i] !== '\n' && text[i] !== '\r') i++;
        close();
        continue;
      }
      if (ch === ';') {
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
          const from = i + tag.length;
          const closeAt = findDollarClose(text, tag, from, end);
          const bodyEnd = closeAt === -1 ? end : closeAt;
          const next = closeAt === -1 ? end : closeAt + tag.length;
          let isSqlBody = false;
          if (
            depth < MAX_BODY_NESTING &&
            mayEndBodyContext() &&
            SEGMENT_PATTERNS.bodyContext.test(codeTail(BODY_CONTEXT_LOOKBEHIND))
          ) {
            // Bodies in other procedural languages (plpython3u, plv8, plperl, ...) are not SQL.
            const language = bodyLanguage(seg, codeTail(LANGUAGE_LOOKBEHIND), text, next, end);
            isSqlBody = language === null || SEGMENT_PATTERNS.sqlBodyLanguage.test(language);
          }
          if (isSqlBody) {
            close();
            scanRange(from, bodyEnd, depth + 1);
            close();
          } else {
            scanDollarLiteral(from, bodyEnd);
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
  scanRange(0, text.length, 0);
  close();
  return segments;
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
      if (b - a <= 12 && SEGMENT_PATTERNS.publicGrantee.test(code.slice(a, b))) {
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
      if (b - a <= 16 && SEGMENT_PATTERNS.adminOption.test(code.slice(a, b))) {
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

  let calls = 0;
  for (const m of code.matchAll(SEGMENT_PATTERNS.dblinkCall)) {
    if (++calls > MAX_KEYWORDS_PER_SEGMENT) break;
    const open = m.index + m[0].length - 1;
    const match = getMatch();
    const closeAt = match[open];
    if (closeAt <= open) continue;
    const arg = dblinkConnstrArgument(code, match, (m[1] || '').toLowerCase(), open, closeAt);
    if (!arg) continue;
    // Only a whole string literal argument is checked, not an expression built from one.
    const lit = literalAt(seg, arg[0]);
    if (!lit || lit.start + MASKED_LITERAL.length !== arg[1]) continue;
    if (conninfoHasLiteralPassword(lit.value))
      add('35', lineAt(seg, lit.start), DBLINK_PASSWORD_MESSAGE, CREDENTIAL_LITERAL_DETAIL);
  }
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
  for (const seg of scanSqlCodeSegments(text)) {
    if (!SEGMENT_PATTERNS.segmentPrefilter.test(seg.code)) continue;
    let match = null;
    const getMatch = () => match || (match = parenMatch(seg.code));
    inspectPolicySegment(seg, getMatch, add);
    inspectGrantSegment(seg, getMatch, add);
    inspectSecretSegment(seg, getMatch, add);
  }
}

// Deterministic, content-free SQL semantic security analysis (pgspot / splinter / 2025-2026 PG CVEs).
function inspectSqlSecurity(statements, cleanLines, filePath) {
  const findings = [];
  const seen = new Set();
  function add(control, line, message, detail) {
    const key = `${control}:${line}:${message}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ file: filePath, control, line, message, detail });
  }

  for (const stmt of statements || []) {
    const text = stmt.text;
    const line = stmt.startLine;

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
        'psql \\unrestrict or \\! meta-command detected in SQL file; treat untrusted dumps as executable code (CVE-2025-8714 / CVE-2026-18408).',
        '논리 복제 슬롯 또는 비신뢰 psql 덤프 메타명령 표식',
      );
    }
  }

  return findings;
}

module.exports = {
  DEFAULT_MAX_STATEMENT_CHARS,
  SEGMENT_PATTERNS,
  stripInlineBlockComments,
  stripAnyBlockComments,
  stripSqlLineComments,
  extractSqlStatements,
  scanSqlCodeSegments,
  inspectSqlSecurity,
};
