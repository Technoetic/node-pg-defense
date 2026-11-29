'use strict';

const acorn = require('../vendor/acorn.cjs');
const { stripInvisibleUnicode } = require('./unicode.cjs');

const PG_URI_CREDS_RE = /\bpostgres(?:ql)?:\/\/[^/\s:@'"]+?:([^/\s@'"]+)@[^/\s'"]+/i;
const PLACEHOLDER_SECRET_RE =
  /^(?:\$\{[^}]*\}|\$[A-Za-z_]\w*|<[^>]+>|%\w|\?|\*+|x+)$/i;
const WEAK_SSLMODE_RE = /[?&]sslmode=(?:disable|allow|prefer|no-verify)\b/i;
const DOWNGRADE_SSLMODE_RE = /[?&]sslmode=(?:require|verify-ca)\b/i;
const POOL_CTORS = new Set(['Pool', 'Client', 'Sql', 'Kysely', 'Sequelize', 'DataSource']);
const RAW_METHODS = new Set(['unsafe', 'raw']);
const ESCAPE_METHODS = new Set(['escapeLiteral', 'escapeIdentifier']);
const REGEX_PRECEDING_KEYWORDS = new Set([
  'return',
  'case',
  'throw',
  'in',
  'of',
  'typeof',
  'void',
  'delete',
  'new',
  'yield',
  'await',
  'else',
  'do',
]);
const REGEX_PRECEDING_PUNCT = new Set('=([{,;:!?&|^~+-*%<>');
const MAX_CONN_OBJ_DEPTH = 8;

function maskSpanPreservingNewlines(text, start, end) {
  let out = '';
  for (let i = start; i < end; i++) {
    const ch = text[i];
    out += ch === '\r' || ch === '\n' ? ch : ' ';
  }
  return out;
}

// Single-pass linear O(N) fallback comment stripper for TypeScript or partial snippets.
// Preserves strings (terminating ' and " on unescaped newlines), template literals,
// RegExp literals (including character classes and \/ escapes), and 1-based line numbers.
// Leaves unclosed /* comments untouched rather than blanking to EOF.
function stripJsCommentsLinear(text) {
  if (typeof text !== 'string' || (!text.includes('//') && !text.includes('/*'))) return text;
  let out = '';
  let i = 0;
  const n = text.length;
  let canStartRegex = true;
  let noSlashBefore = -1;
  let noBracketBefore = -1;

  while (i < n) {
    const ch = text[i];

    // Whitespace preserves regex context except newlines also allow regex on next line
    if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v') {
      out += ch;
      i++;
      continue;
    }
    if (ch === '\r' || ch === '\n') {
      out += ch;
      canStartRegex = true;
      i++;
      continue;
    }

    // Single- or double-quoted string literal (cannot span unescaped newline)
    if (ch === "'" || ch === '"') {
      const q = ch;
      out += ch;
      i++;
      while (i < n) {
        const c = text[i];
        if (c === '\r' || c === '\n') {
          break;
        }
        out += c;
        if (c === '\\' && i + 1 < n) {
          out += text[i + 1];
          i += 2;
          continue;
        }
        i++;
        if (c === q) break;
      }
      canStartRegex = false;
      continue;
    }

    // Template literal (may span lines)
    if (ch === '`') {
      out += ch;
      i++;
      while (i < n) {
        const c = text[i];
        out += c;
        if (c === '\\' && i + 1 < n) {
          out += text[i + 1];
          i += 2;
          continue;
        }
        i++;
        if (c === '`') break;
      }
      canStartRegex = false;
      continue;
    }

    // Line comment
    if (ch === '/' && text[i + 1] === '/') {
      out += '  ';
      i += 2;
      while (i < n && text[i] !== '\n' && text[i] !== '\r') {
        out += ' ';
        i++;
      }
      continue;
    }

    // Block comment (only strip if closed; unclosed /* stays intact)
    if (ch === '/' && text[i + 1] === '*') {
      const closeIdx = text.indexOf('*/', i + 2);
      if (closeIdx === -1) {
        out += text.slice(i);
        break;
      }
      out += maskSpanPreservingNewlines(text, i, closeIdx + 2);
      i = closeIdx + 2;
      continue;
    }

    // RegExp literal when context allows '/' to begin a regex.
    // Line-scoped failure watermarks keep scanning strictly linear O(N) on pathological inputs like '/['.repeat(N).
    if (ch === '/' && canStartRegex && i >= noSlashBefore) {
      let j = i + 1;
      let inClass = false;
      let closed = false;
      while (j < n) {
        const c = text[j];
        if (c === '\r' || c === '\n') break;
        if (c === '\\' && j + 1 < n && text[j + 1] !== '\r' && text[j + 1] !== '\n') {
          j += 2;
          continue;
        }
        if (c === '[') {
          if (j < noBracketBefore) {
            inClass = true;
            break;
          }
          inClass = true;
          j++;
          continue;
        }
        if (c === ']' && inClass) {
          inClass = false;
          j++;
          continue;
        }
        if (c === '/' && !inClass) {
          closed = true;
          j++;
          while (j < n && /[a-z]/i.test(text[j])) j++;
          break;
        }
        j++;
      }
      if (closed) {
        out += text.slice(i, j);
        i = j;
        canStartRegex = false;
        continue;
      }
      if (inClass) noBracketBefore = Math.max(noBracketBefore, j);
      else noSlashBefore = Math.max(noSlashBefore, j);
    }

    // Identifier / keyword token
    if (/[A-Za-z_$]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_$]/.test(text[j])) j++;
      const word = text.slice(i, j);
      out += word;
      canStartRegex = REGEX_PRECEDING_KEYWORDS.has(word);
      i = j;
      continue;
    }

    out += ch;
    canStartRegex = REGEX_PRECEDING_PUNCT.has(ch);
    i++;
  }
  return out;
}

function parseWithComments(text) {
  for (const sourceType of ['module', 'script']) {
    const comments = [];
    try {
      const ast = acorn.parse(text, {
        ecmaVersion: 'latest',
        sourceType,
        locations: true,
        allowReturnOutsideFunction: true,
        allowHashBang: true,
        onComment: comments,
      });
      return { ast, comments };
    } catch {
      // Try script mode or fall back cleanly for TypeScript / partial files.
    }
  }
  return null;
}

function stripJsComments(text) {
  if (typeof text !== 'string' || (!text.includes('//') && !text.includes('/*'))) return text;
  const parsed = parseWithComments(text);
  if (!parsed) return stripJsCommentsLinear(text);
  if (!parsed.comments.length) return text;
  const sorted = parsed.comments.slice().sort((a, b) => a.start - b.start);
  let out = '';
  let last = 0;
  for (const c of sorted) {
    if (c.start < last || c.end > text.length) continue;
    out += text.slice(last, c.start) + maskSpanPreservingNewlines(text, c.start, c.end);
    last = c.end;
  }
  out += text.slice(last);
  return out;
}

function propKeyName(prop) {
  if (!prop || !prop.key) return null;
  if (!prop.computed && prop.key.type === 'Identifier') return prop.key.name;
  if (prop.key.type === 'Literal' && typeof prop.key.value === 'string') return prop.key.value;
  return null;
}

function memberPropName(node) {
  if (!node || node.type !== 'MemberExpression') return null;
  if (!node.computed && node.property.type === 'Identifier') return node.property.name;
  if (node.computed && node.property.type === 'Literal' && typeof node.property.value === 'string') {
    return node.property.value;
  }
  return null;
}

function isProcessEnvMember(node, envKey) {
  if (!node || node.type !== 'MemberExpression') return false;
  if (memberPropName(node) !== envKey) return false;
  const obj = node.object;
  return (
    obj &&
    obj.type === 'MemberExpression' &&
    !obj.computed &&
    obj.object &&
    obj.object.type === 'Identifier' &&
    obj.object.name === 'process' &&
    obj.property &&
    obj.property.type === 'Identifier' &&
    obj.property.name === 'env'
  );
}

function isNonEmptySecretLiteral(node) {
  if (!node) return false;
  if (node.type === 'Literal' && typeof node.value === 'string') {
    const trimmed = node.value.trim();
    return trimmed.length > 0 && !PLACEHOLDER_SECRET_RE.test(trimmed);
  }
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0 && node.quasis.length === 1) {
    const trimmed = (node.quasis[0].value.cooked || '').trim();
    return trimmed.length > 0 && !PLACEHOLDER_SECRET_RE.test(trimmed);
  }
  return false;
}

function templateToInspectableString(node) {
  if (!node || node.type !== 'TemplateLiteral') return null;
  return node.quasis.map((q) => q.value.cooked ?? q.value.raw).join('${expr}');
}

function hasEmbeddedPgPassword(value) {
  if (typeof value !== 'string') return false;
  const m = value.match(PG_URI_CREDS_RE);
  if (!m) return false;
  const pwd = m[1].trim();
  return pwd.length > 0 && !PLACEHOLDER_SECRET_RE.test(pwd);
}

function inspectUriString(val, line, addFinding) {
  if (typeof val !== 'string' || !val) return;
  if (hasEmbeddedPgPassword(val)) {
    addFinding(
      '35',
      line,
      'Hardcoded PostgreSQL connection URI with embedded credentials detected; remove inline secrets from source code.',
      '하드코딩된 DB 연결 문자열 또는 자격증명 리터럴 표식',
    );
  }
  if (/postgres(?:ql)?:\/\//i.test(val) || /\bsslmode=/i.test(val)) {
    if (WEAK_SSLMODE_RE.test(val)) {
      addFinding(
        '36',
        line,
        'Weak or disabled PostgreSQL sslmode detected in connection URI; require sslmode=verify-full.',
        '전송 TLS 비활성화 또는 인증서 검증 우회 표식',
      );
    } else if (DOWNGRADE_SSLMODE_RE.test(val)) {
      if (/[?&]uselibpqcompat=true\b/i.test(val)) {
        addFinding(
          '36',
          line,
          'uselibpqcompat=true with sslmode=require or verify-ca actively disables full certificate/hostname verification; specify sslmode=verify-full.',
          '전송 TLS 비활성화 또는 인증서 검증 우회 표식',
        );
      } else {
        addFinding(
          '36',
          line,
          'PostgreSQL sslmode=require or verify-ca will weaken to libpq semantics in pg v9 / pg-connection-string v3; specify sslmode=verify-full explicitly.',
          '전송 TLS 비활성화 또는 인증서 검증 우회 표식',
        );
      }
    }
  }
}

function inspectConnectionObject(objNode, addFinding, depth = 0) {
  if (!objNode || objNode.type !== 'ObjectExpression' || depth >= MAX_CONN_OBJ_DEPTH) return;
  for (const prop of objNode.properties) {
    if (prop.type !== 'Property') continue;
    const key = propKeyName(prop);
    const line = prop.loc ? prop.loc.start.line : 1;
    if (key === 'password' && isNonEmptySecretLiteral(prop.value)) {
      addFinding(
        '35',
        line,
        'Hardcoded database password literal detected in connection configuration; move credentials to secret storage or environment variables.',
        '하드코딩된 DB 연결 문자열 또는 자격증명 리터럴 표식',
      );
    } else if (key === 'connectionString' || key === 'url' || key === 'uri') {
      const str =
        prop.value.type === 'Literal' && typeof prop.value.value === 'string'
          ? prop.value.value
          : templateToInspectableString(prop.value);
      if (str) inspectUriString(str, line, addFinding);
    } else if (key === 'connection' && prop.value.type === 'ObjectExpression') {
      inspectConnectionObject(prop.value, addFinding, depth + 1);
    }
  }
}

// Narrow linear fallback for TypeScript files where Acorn cannot parse type syntax.
const TS_REJECT_UNAUTH_RE = /\brejectUnauthorized\s*:\s*false\b/;
const TS_NODE_TLS_ZERO_RE = /\bNODE_TLS_REJECT_UNAUTHORIZED\b\s*=\s*['"]?0['"]?/;
const TS_POOL_PASSWORD_RE =
  /\b(?:new\s+(?:Pool|Client|Sql|Kysely|Sequelize|DataSource)\s*\(|(?:createPool|postgres|knex|pgPromise|pgp)\s*\()[^;\n]{0,200}\bpassword\s*:\s*['"`]([^'"`\r\n]+)['"`]/;
const TS_RAW_SQL_RE = /\b\w*(?:sql|prisma|knex|drizzle|kysely|slonik)\.(?:unsafe|raw)\b/i;
const TS_ESCAPE_RE = /\b(?:escapeLiteral|escapeIdentifier)\s*\(/;
const TS_IDENT_RE = /\b\w*sql\.identifier\s*\(/i;

function inspectTsFallback(cleanText, addFinding) {
  const codeLines = stripJsCommentsLinear(cleanText).split(/\r\n|\r|\n/);
  for (let i = 0; i < codeLines.length; i++) {
    const lineText = codeLines[i];
    const line = i + 1;
    if (TS_REJECT_UNAUTH_RE.test(lineText)) {
      addFinding(
        '36',
        line,
        'TLS certificate verification is disabled via rejectUnauthorized: false; verify server certificates instead.',
        '전송 TLS 비활성화 또는 인증서 검증 우회 표식',
      );
    }
    if (TS_NODE_TLS_ZERO_RE.test(lineText)) {
      addFinding(
        '36',
        line,
        'Process-wide TLS certificate validation is disabled via NODE_TLS_REJECT_UNAUTHORIZED=0.',
        '전송 TLS 비활성화 또는 인증서 검증 우회 표식',
      );
    }
    if (/postgres(?:ql)?:\/\//i.test(lineText) || /\bsslmode=/i.test(lineText)) {
      inspectUriString(lineText, line, addFinding);
    }
    const pwdMatch = lineText.match(TS_POOL_PASSWORD_RE);
    if (pwdMatch) {
      const trimmed = pwdMatch[1].trim();
      if (trimmed && !PLACEHOLDER_SECRET_RE.test(trimmed)) {
        addFinding(
          '35',
          line,
          'Hardcoded database password literal detected in connection configuration; move credentials to secret storage or environment variables.',
          '하드코딩된 DB 연결 문자열 또는 자격증명 리터럴 표식',
        );
      }
    }
    if (TS_RAW_SQL_RE.test(lineText)) {
      addFinding(
        '06',
        line,
        'Raw or unsafe SQL boundary call detected; verify static structure and separate bound values.',
        'Raw SQL API 표식',
      );
    }
    if (TS_ESCAPE_RE.test(lineText)) {
      addFinding(
        '06',
        line,
        'Client-side SQL escaping helper detected; prefer server-side parameter binding and verify UTF-8 encoding safety (CVE-2025-1094 class).',
        'Raw SQL API 표식',
      );
    }
    if (TS_IDENT_RE.test(lineText)) {
      addFinding(
        '10',
        line,
        'Dynamic SQL identifier builder detected; map user input to an explicit allowlist and confirm patched ORM version (CVE-2026-39356 class).',
        '정렬 또는 식별자 조립 표식',
      );
    }
  }
}

// Deterministic, content-free AST security inspection reusing vendored vendor/acorn.cjs.
function inspectJsSecurity(text, filePath) {
  const findings = [];
  if (typeof text !== 'string' || !text) return { parsed: false, findings };
  const cleanText = stripInvisibleUnicode(text);
  const seen = new Set();
  function addFinding(control, line, message, detail) {
    const key = `${control}:${line}:${message}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ file: filePath, control, line, message, detail });
  }

  const parsed = parseWithComments(cleanText);
  if (!parsed) {
    inspectTsFallback(cleanText, addFinding);
    return { parsed: false, findings };
  }

  const stack = [parsed.ast];
  while (stack.length) {
    const node = stack.pop();
    if (!node || typeof node !== 'object') continue;
    const line = node.loc ? node.loc.start.line : 1;

    if (node.type === 'Property') {
      const key = propKeyName(node);
      if (
        key === 'rejectUnauthorized' &&
        node.value &&
        node.value.type === 'Literal' &&
        node.value.value === false
      ) {
        addFinding(
          '36',
          line,
          'TLS certificate verification is disabled via rejectUnauthorized: false; verify server certificates instead.',
          '전송 TLS 비활성화 또는 인증서 검증 우회 표식',
        );
      }
    } else if (node.type === 'AssignmentExpression') {
      if (
        isProcessEnvMember(node.left, 'NODE_TLS_REJECT_UNAUTHORIZED') &&
        node.right &&
        node.right.type === 'Literal' &&
        (node.right.value === '0' || node.right.value === 0)
      ) {
        addFinding(
          '36',
          line,
          'Process-wide TLS certificate validation is disabled via NODE_TLS_REJECT_UNAUTHORIZED=0.',
          '전송 TLS 비활성화 또는 인증서 검증 우회 표식',
        );
      }
    } else if (node.type === 'NewExpression') {
      const calleeName =
        node.callee.type === 'Identifier'
          ? node.callee.name
          : memberPropName(node.callee);
      if (calleeName && POOL_CTORS.has(calleeName) && node.arguments[0]) {
        inspectConnectionObject(node.arguments[0], addFinding, 0);
      }
    } else if (node.type === 'CallExpression' || node.type === 'TaggedTemplateExpression') {
      const callee = node.type === 'CallExpression' ? node.callee : node.tag;
      if (callee && callee.type === 'MemberExpression') {
        const mName = memberPropName(callee);
        const objName =
          callee.object.type === 'Identifier'
            ? callee.object.name
            : memberPropName(callee.object);
        if (mName && RAW_METHODS.has(mName) && objName && /(?:sql|prisma|knex|drizzle|kysely|slonik)/i.test(objName)) {
          addFinding(
            '06',
            line,
            'Raw or unsafe SQL boundary call detected; verify static structure and separate bound values.',
            'Raw SQL API 표식',
          );
        } else if (mName && ESCAPE_METHODS.has(mName)) {
          addFinding(
            '06',
            line,
            'Client-side SQL escaping helper detected; prefer server-side parameter binding and verify UTF-8 encoding safety (CVE-2025-1094 class).',
            'Raw SQL API 표식',
          );
        } else if (mName === 'identifier' && objName && /sql/i.test(objName)) {
          addFinding(
            '10',
            line,
            'Dynamic SQL identifier builder detected; map user input to an explicit allowlist and confirm patched ORM version (CVE-2026-39356 class).',
            '정렬 또는 식별자 조립 표식',
          );
        }
      } else if (
        node.type === 'CallExpression' &&
        callee &&
        callee.type === 'Identifier' &&
        /^(?:createPool|postgres|knex|pgPromise|pgp)$/i.test(callee.name)
      ) {
        for (const arg of node.arguments) {
          if (arg && arg.type === 'ObjectExpression') inspectConnectionObject(arg, addFinding, 0);
        }
      }
    } else if (node.type === 'Literal' && typeof node.value === 'string') {
      inspectUriString(node.value, line, addFinding);
    } else if (node.type === 'TemplateLiteral') {
      const joined = templateToInspectableString(node);
      if (joined) inspectUriString(joined, line, addFinding);
    }

    for (const key of Object.keys(node)) {
      if (key === 'loc' || key === 'start' || key === 'end' || key === 'range') continue;
      const child = node[key];
      if (Array.isArray(child)) {
        for (let i = child.length - 1; i >= 0; i--) {
          if (child[i] && typeof child[i].type === 'string') stack.push(child[i]);
        }
      } else if (child && typeof child.type === 'string') {
        stack.push(child);
      }
    }
  }

  return { parsed: true, findings };
}

module.exports = {
  stripJsComments,
  stripJsCommentsLinear,
  inspectJsSecurity,
  hasEmbeddedPgPassword,
  PG_URI_CREDS_RE,
  PLACEHOLDER_SECRET_RE,
  WEAK_SSLMODE_RE,
  DOWNGRADE_SSLMODE_RE,
};
