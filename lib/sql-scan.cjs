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
  stripInlineBlockComments,
  stripAnyBlockComments,
  stripSqlLineComments,
  extractSqlStatements,
  inspectSqlSecurity,
};
