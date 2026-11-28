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

module.exports = {
  DEFAULT_MAX_STATEMENT_CHARS,
  stripInlineBlockComments,
  stripAnyBlockComments,
  extractSqlStatements,
};
