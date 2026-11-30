'use strict';

const { stripInvisibleUnicode } = require('./unicode.cjs');
const { PLACEHOLDER_SECRET_RE } = require('./js-scan.cjs');

// Content-free configuration security analyzer for pg_hba.conf, postgresql.conf,
// postgresql.auto.conf, pgbouncer.ini, Dockerfile*, docker-compose*.yml, package.json scripts and
// committed libpq client files (.pgpass, pg_service.conf, .pg_service.conf).
// Never echoes raw secrets, IPs, or line text.

const HBA_RULE_RE =
  /^\s*(local|hostssl|hostnossl|hostgssenc|hostnogssenc|host)\s+(\S+)\s+(\S+)\s+(.*)$/i;
const WEAK_HBA_METHODS = new Set(['trust', 'password', 'md5', 'ident']);
const PG_CONF_SSL_OFF_RE = /^\s*ssl\s*=\s*['"]?(?:off|false|0)['"]?\b/i;
const PG_CONF_MD5_RE = /^\s*password_encryption\s*=\s*['"]?md5['"]?\b/i;
const PG_CONF_LISTEN_ALL_RE = /^\s*listen_addresses\s*=\s*['"]?\*['"]?/i;
const PGB_WEAK_AUTH_RE = /^\s*auth_type\s*=\s*['"]?(?:trust|any|plain|md5)['"]?\b/i;
const PGB_WEAK_TLS_RE =
  /^\s*(?:client|server)_tls_sslmode\s*=\s*['"]?(?:disable|allow|prefer)['"]?\b/i;
// Strictly linear O(N) prefix match — avoids ReDoS backtracking on long lines.
const COMPOSE_ENV_KEY_RE =
  /^\s*(?:-\s*)?(?:ENV\s+)?(POSTGRES_PASSWORD|PGPASSWORD)(?:\s*[:=]\s*|\s+)(.*)$/i;

// postgresql.conf / postgresql.auto.conf: "name = value", "name=value" or "name value".
// Anchored prefix only (no trailing .* or $), so a line never backtracks over its value.
const PG_CONF_SETTING_RE = /^([A-Za-z_][\w.]{0,200})[ \t]*(?:=[ \t]*)?/;
const PG_CONF_TRACKED = new Set([
  'ssl_min_protocol_version',
  'ssl_ciphers',
  'log_connections',
  'log_disconnections',
  'debug_print_parse',
  'debug_print_rewritten',
  'debug_print_plan',
]);
const PG_BOOL_OFF = new Set(['off', 'false', 'no', '0']);
const PG_BOOL_ON = new Set(['on', 'true', 'yes', '1']);
const PG_WEAK_TLS_VERSIONS = new Set(['tlsv1', 'tlsv1.1']);
// OpenSSL cipher-string categories that only select weak suites. OpenSSL 3.x matches cipher
// strings case-sensitively and OpenSSL 4.0 and later case-insensitively, so names are compared in
// lowercase. On case-insensitive builds the retired aliases aDH and aECDH resolve to the anonymous
// ADH and AECDH. Sources: dev-sec postgres-baseline postgres-12 (Apache-2.0) and the pgdsat 6.10
// check name (GPL-3.0, cited by number only).
const WEAK_CIPHER_CATEGORIES = new Set(
  [
    'NULL',
    'eNULL',
    'aNULL',
    'ADH',
    'AECDH',
    'EXP',
    'EXPORT',
    'EXPORT40',
    'EXPORT56',
    'LOW',
    'MD5',
    'RC4',
    'DES',
  ].map((name) => name.toLowerCase()),
);
const WEAK_CIPHER_NAME_RE = /RC4|MD5|NULL|EXP/i;
const ANON_CIPHER_NAME_RE = /^(?:ADH|AECDH)-|_anon_/i;
// Single DES suites (DES-CBC-SHA, EDH-RSA-DES-CBC-SHA, TLS_RSA_WITH_DES_CBC_SHA), not DES-CBC3 or 3DES_EDE.
const SINGLE_DES_NAME_RE = /(?:^|[-_])DES[-_]CBC[-_]/i;
// OpenSSL separates cipher strings with ':', ';', ',' and spaces.
const CIPHER_LIST_SEPARATOR_RE = /[:;,\s]+/;

// pg_service.conf / .pg_service.conf: libpq INI keys; only the password key is a secret.
const PG_SERVICE_PASSWORD_RE = /^password[ \t]*=/i;

// package.json scripts: a PGPASSWORD= assignment at a shell word boundary, anywhere in the value,
// including the docker-style --env=PGPASSWORD=<value> and -e=PGPASSWORD=<value> flag forms.
const SCRIPT_PGPASSWORD_RE = /(?:^|[\s;&|('"`])(?:--env=|-e=)?PGPASSWORD=/gi;
const SHELL_WORD_END = new Set(' \t\n\r\f\v;&|()<>\'"`');

// Compose / Dockerfile PGSSLMODE. The key is case-sensitive like the environment variable;
// the Dockerfile ENV instruction itself is case-insensitive.
const PGSSLMODE_KEY = 'PGSSLMODE';
const DOCKER_ENV_PREFIX_RE = /ENV[ \t]+/iy;
const DOCKER_BLANKS = new Set(' \t\v\f\r');
// Compose and Dockerfile "${NAME:-default}" (unset or empty) and "${NAME-default}" (unset) fall
// back to the default, so the default is the mode to judge. Nested defaults are followed up to
// MAX_DEFAULT_DEPTH; other expansions ($NAME, ${NAME}, ${NAME:?err}, ${NAME:+alt}) stay unknown.
const DEFAULT_EXPANSION_RE = /\$\{[A-Za-z_][A-Za-z0-9_]{0,200}:?-/y;
const MAX_DEFAULT_DEPTH = 8;
// libpq tools treat allow and prefer as opportunistic; node-postgres maps disable and allow to TLS
// off and no-verify to rejectUnauthorized: false.
const WEAK_PGSSLMODES = new Set(['disable', 'allow', 'prefer', 'no-verify']);
const KNOWN_PGSSLMODES = new Set([
  'disable',
  'allow',
  'prefer',
  'require',
  'verify-ca',
  'verify-full',
  'no-verify',
]);

const DETAIL_TLS = '전송 TLS 비활성화 또는 인증서 검증 우회 표식';
const DETAIL_SECRET = '하드코딩된 DB 연결 문자열 또는 자격증명 리터럴 표식';
const DETAIL_AUDIT = '감사 또는 로그 설정 표식';

// Linear O(N) comment stripper outside single/double quotes for config files.
function stripConfigComment(line, allowSemicolon) {
  let quote = '';
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (quote === '"' && ch === '\\' && i + 1 < line.length) {
        i++;
        continue;
      }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === '#' || (allowSemicolon && ch === ';')) {
      return line.slice(0, i);
    }
  }
  return line;
}

// Extract raw secret value from RHS of ENV/compose assignment without regex backtracking.
// Handles quoted secrets containing '#' or "'" as well as unquoted values with trailing '# comment'.
function extractSecretValue(rhs) {
  const s = rhs.trimStart();
  if (!s) return '';
  const first = s[0];
  if (first === '"' || first === "'") {
    let val = '';
    for (let i = 1; i < s.length; i++) {
      const ch = s[i];
      if (first === '"' && ch === '\\' && i + 1 < s.length) {
        val += s[++i];
        continue;
      }
      if (ch === first) return val.trim();
      val += ch;
    }
    return val.trim();
  }
  const hashIdx = s.indexOf('#');
  return (hashIdx === -1 ? s : s.slice(0, hashIdx)).trim();
}

// postgresql.conf value: a quoted string ('' and backslash escapes) or one unquoted token.
// Returns null when the setting has no value at all.
function readConfValue(rest) {
  const s = rest.trim();
  if (!s) return null;
  const quote = s[0];
  if (quote === "'" || quote === '"') {
    let value = '';
    for (let i = 1; i < s.length; i++) {
      const ch = s[i];
      if (ch === '\\' && i + 1 < s.length) {
        value += s[++i];
        continue;
      }
      if (ch === quote) {
        if (s[i + 1] === quote) {
          value += quote;
          i++;
          continue;
        }
        break;
      }
      value += ch;
    }
    return { value: value.trim(), quoted: true };
  }
  const ws = s.search(/\s/);
  return { value: ws === -1 ? s : s.slice(0, ws), quoted: false };
}

function isWeakCipherComponent(part) {
  return (
    WEAK_CIPHER_CATEGORIES.has(part.toLowerCase()) ||
    WEAK_CIPHER_NAME_RE.test(part) ||
    ANON_CIPHER_NAME_RE.test(part) ||
    SINGLE_DES_NAME_RE.test(part)
  );
}

// OpenSSL cipher list: ':' (also ';', ',' and spaces) separates strings; '!' and '-' remove suites,
// '+' as a prefix only reorders, '+' inside a string is a logical AND, '@' starts a command.
function hasWeakCipher(value) {
  for (const token of value.split(CIPHER_LIST_SEPARATOR_RE)) {
    if (!token || token[0] === '!' || token[0] === '-' || token[0] === '@') continue;
    const body = token[0] === '+' ? token.slice(1) : token;
    if (body.split('+').some(isWeakCipherComponent)) return true;
  }
  return false;
}

// Shell word after "NAME=": a quoted string or an unquoted run up to a shell delimiter.
function readShellWord(s, start) {
  // A nested shell string escapes its quotes: sh -c "PGPASSWORD=\"value\" psql".
  if (s[start] === '\\' && (s[start + 1] === '"' || s[start + 1] === "'")) {
    const end = s.indexOf(s.slice(start, start + 2), start + 2);
    return end === -1 ? s.slice(start + 2) : s.slice(start + 2, end);
  }
  const quote = s[start];
  if (quote === "'" || quote === '"') {
    let value = '';
    for (let i = start + 1; i < s.length; i++) {
      const ch = s[i];
      if (quote === '"' && ch === '\\' && i + 1 < s.length) {
        value += s[++i];
        continue;
      }
      if (ch === quote) return value;
      value += ch;
    }
    return value;
  }
  let end = start;
  while (end < s.length && !SHELL_WORD_END.has(s[end])) end++;
  return s.slice(start, end);
}

// A literal secret, not an expansion ($VAR, ${VAR}, $(cmd), backtick, %VAR%) or a placeholder.
function isLiteralSecret(value) {
  const v = value.trim();
  return v.length > 0 && !/^[$`%]/.test(v) && !PLACEHOLDER_SECRET_RE.test(v);
}

function decodeJsonString(raw) {
  try {
    const value = JSON.parse(raw);
    return typeof value === 'string' ? value : '';
  } catch {
    return '';
  }
}

// String values of the top-level "scripts" object with the 1-based line of each value.
// One linear token walk over text that JSON.parse already accepted; JSON strings cannot span lines.
function packageScriptValues(text) {
  const out = [];
  const stack = [];
  let line = 1;
  let expectKey = false;
  let rootKey = '';
  let scriptsDepth = -1;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\n') {
      line++;
      continue;
    }
    if (ch === '\r') {
      if (text[i + 1] !== '\n') line++;
      continue;
    }
    if (ch === '"') {
      const start = i;
      for (i++; i < text.length && text[i] !== '"'; i++) {
        if (text[i] === '\\') i++;
      }
      const top = stack[stack.length - 1];
      if (top === '{' && expectKey) {
        expectKey = false;
        if (stack.length === 1) rootKey = decodeJsonString(text.slice(start, i + 1));
      } else if (top === '{' && stack.length === scriptsDepth) {
        out.push({ line, value: decodeJsonString(text.slice(start, i + 1)) });
      }
      continue;
    }
    if (ch === '{' || ch === '[') {
      stack.push(ch);
      expectKey = ch === '{';
      if (ch === '{' && stack.length === 2 && rootKey === 'scripts') scriptsDepth = 2;
      continue;
    }
    if (ch === '}' || ch === ']') {
      if (stack.length === scriptsDepth) scriptsDepth = -1;
      stack.pop();
      expectKey = false;
      continue;
    }
    if (ch === ',') expectKey = stack[stack.length - 1] === '{';
  }
  return out;
}

// Every literal PGPASSWORD assignment inside one npm script value.
function scriptHasLiteralPgPassword(script) {
  const s = stripInvisibleUnicode(script);
  SCRIPT_PGPASSWORD_RE.lastIndex = 0;
  for (let m = SCRIPT_PGPASSWORD_RE.exec(s); m; m = SCRIPT_PGPASSWORD_RE.exec(s)) {
    if (isLiteralSecret(readShellWord(s, SCRIPT_PGPASSWORD_RE.lastIndex))) return true;
  }
  return false;
}

function skipBlanks(s, i) {
  while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i++;
  return i;
}

// Assigned value at s[start]: a quoted string, or an unquoted token ending at whitespace or '#'.
function readAssignedValue(s, start) {
  const i = skipBlanks(s, start);
  const quote = s[i];
  if (quote === '"' || quote === "'") {
    let value = '';
    for (let j = i + 1; j < s.length; j++) {
      const ch = s[j];
      if (quote === '"' && ch === '\\' && j + 1 < s.length) {
        value += s[++j];
        continue;
      }
      if (ch === quote) break;
      value += ch;
    }
    return value.trim();
  }
  let end = i;
  while (end < s.length && s[end] !== '#' && s[end] !== ' ' && s[end] !== '\t') end++;
  return s.slice(i, end);
}

function skipDockerBlanks(s, i, end) {
  while (i < end && DOCKER_BLANKS.has(s[i])) i++;
  return i;
}

// Next raw word of a Dockerfile instruction, split like BuildKit's parseWords: blanks end a word
// outside quotes and a backslash keeps the next character (not inside single quotes). eq is the
// first '=' of the raw word, where BuildKit splits a name=value pair.
function nextDockerWord(s, i, end) {
  const from = skipDockerBlanks(s, i, end);
  if (from >= end) return null;
  let quote = '';
  let to = from;
  for (; to < end; to++) {
    const ch = s[to];
    if (quote) {
      if (ch === quote) quote = '';
      else if (ch === '\\' && quote === '"') to++;
    } else if (DOCKER_BLANKS.has(ch)) {
      break;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '\\') {
      to++;
    }
  }
  if (to > end) to = end;
  let eq = from;
  while (eq < to && s[eq] !== '=') eq++;
  return { from, to, eq: eq < to ? eq : -1 };
}

// s[from, to) as BuildKit's shell lexer reads a word: quotes are removed and a backslash escapes
// the next character (inside double quotes only '"', '$' and '\'). Expansions stay as written for
// effectivePgsslmode; a literal '$' (escaped or single-quoted) cannot be a mode, so it returns ''.
function dockerWordValue(s, from, to) {
  const chunks = [];
  let quote = '';
  let run = from;
  for (let i = from; i < to; i++) {
    const ch = s[i];
    if (quote === "'") {
      if (ch === '$') return '';
      if (ch !== "'") continue;
      chunks.push(s.slice(run, i));
      run = i + 1;
      quote = '';
    } else if (ch === '\\') {
      const next = i + 1 < to ? s[i + 1] : '';
      if (quote === '"' && next && next !== '"' && next !== '$' && next !== '\\') continue;
      if (next === '$') return '';
      chunks.push(s.slice(run, i));
      run = i + 1;
      i++;
    } else if (quote ? ch === quote : ch === '"' || ch === "'") {
      chunks.push(s.slice(run, i));
      run = i + 1;
      quote = quote ? '' : ch;
    }
  }
  if (run < to) chunks.push(s.slice(run, to));
  return chunks.join('').trim();
}

// Dockerfile ENV the way BuildKit's parser reads it: when the first word contains '=', every word
// is a name=value pair; otherwise the legacy "ENV name value" form takes the rest of the line as
// the value, so "ENV PGSSLMODE = allow" sets the literal "= allow" and an inline '#' is part of the
// value. A trailing backslash continues the instruction on the next line, which is not joined here,
// so a continued legacy value is unknown.
function dockerEnvPgsslmodes(line, start) {
  const values = [];
  let end = line.length;
  while (end > start && DOCKER_BLANKS.has(line[end - 1])) end--;
  const continued = end > start && line[end - 1] === '\\' && line[end - 2] !== '\\';
  if (continued) end--;
  const first = nextDockerWord(line, start, end);
  if (!first) return values;
  if (first.eq === -1) {
    if (continued) return values;
    let nameEnd = first.from;
    while (nameEnd < end && !DOCKER_BLANKS.has(line[nameEnd])) nameEnd++;
    const valueStart = skipDockerBlanks(line, nameEnd, end);
    if (valueStart < end && dockerWordValue(line, first.from, nameEnd) === PGSSLMODE_KEY) {
      values.push(dockerWordValue(line, valueStart, end));
    }
    return values;
  }
  for (let word = first; word; word = nextDockerWord(line, word.to, end)) {
    if (word.eq !== -1 && dockerWordValue(line, word.from, word.eq) === PGSSLMODE_KEY) {
      values.push(dockerWordValue(line, word.eq + 1, word.to));
    }
  }
  return values;
}

// The mode a PGSSLMODE value selects when its variables are unset: a literal is itself, a
// "${NAME:-default}" or "${NAME-default}" is its default, and any other expansion is unknown ('').
function effectivePgsslmode(value) {
  let start = 0;
  let end = value.length;
  for (let depth = 0; value[start] === '$'; depth++) {
    DEFAULT_EXPANSION_RE.lastIndex = start;
    if (depth === MAX_DEFAULT_DEPTH || value[end - 1] !== '}' || !DEFAULT_EXPANSION_RE.test(value)) {
      return '';
    }
    start = DEFAULT_EXPANSION_RE.lastIndex;
    end--;
  }
  return value.slice(start, end).trim();
}

// PGSSLMODE values assigned on one compose or Dockerfile line: compose map ("PGSSLMODE: v"),
// compose list ("- PGSSLMODE=v", "- 'PGSSLMODE=v'"), env-style and continuation lines, and
// Dockerfile ENV (see dockerEnvPgsslmodes). Flow-style compose maps and lists ({...}, [...]) are
// not parsed. Values never leave this module.
function pgsslmodeValues(line) {
  const values = [];
  let i = skipBlanks(line, 0);
  if (line[i] === '-' && (line[i + 1] === ' ' || line[i + 1] === '\t')) i = skipBlanks(line, i + 1);
  DOCKER_ENV_PREFIX_RE.lastIndex = i;
  if (DOCKER_ENV_PREFIX_RE.test(line)) return dockerEnvPgsslmodes(line, DOCKER_ENV_PREFIX_RE.lastIndex);
  let quote = '';
  if (line[i] === '"' || line[i] === "'") quote = line[i++];
  if (!line.startsWith(PGSSLMODE_KEY, i)) return values;
  i += PGSSLMODE_KEY.length;
  if (quote && line[i] === quote) {
    quote = '';
    i++;
  }
  i = skipBlanks(line, i);
  if (line[i] !== ':' && line[i] !== '=') return values;
  if (quote) {
    const end = line.indexOf(quote, i + 1);
    values.push((end === -1 ? line.slice(i + 1) : line.slice(i + 1, end)).trim());
  } else {
    values.push(readAssignedValue(line, i + 1));
  }
  return values;
}

function inspectConfigSecurity(text, filePath) {
  const findings = [];
  if (typeof text !== 'string' || !text || typeof filePath !== 'string') return findings;
  const name = filePath.split(/[\\/]/).pop();
  const base = name.toLowerCase();
  const cleanText = stripInvisibleUnicode(text);
  const lines = cleanText.split(/\r\n|\r|\n/);
  const seen = new Set();

  function add(control, line, message, detail) {
    const key = `${control}:${line}:${message}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ file: filePath, control, line, message, detail });
  }

  if (base === 'pg_hba.conf') {
    for (let i = 0; i < lines.length; i++) {
      const stripped = stripConfigComment(lines[i], false).trim();
      if (!stripped) continue;
      const m = stripped.match(HBA_RULE_RE);
      if (!m) continue;
      const connType = m[1].toLowerCase();
      const restTokens = m[4].trim().split(/\s+/);
      const method = (restTokens[restTokens.length - 1] || '').toLowerCase();
      const methodToken =
        restTokens.find((tok) =>
          /^(?:trust|reject|scram-sha-256|md5|password|gss|sspi|ident|peer|pam|ldap|radius|cert|bsd)$/i.test(
            tok,
          ),
        ) || method;
      const lowerMethod = methodToken.toLowerCase();
      const hasWildcard = restTokens.some(
        (tok) => tok === '0.0.0.0/0' || tok === '::/0' || tok.toLowerCase() === 'all',
      );

      if (WEAK_HBA_METHODS.has(lowerMethod)) {
        add(
          '37',
          i + 1,
          'Weak authentication method (trust/password/md5/ident) declared in pg_hba.conf; require scram-sha-256 or cert.',
          '취약한 호스트 인증 방식 또는 비밀번호 해시 설정 표식',
        );
      }
      if (lowerMethod !== 'reject' && (connType === 'hostnossl' || (connType === 'host' && hasWildcard))) {
        add(
          '36',
          i + 1,
          'pg_hba.conf permits non-TLS TCP connections (host/hostnossl); enforce hostssl with TLS.',
          DETAIL_TLS,
        );
      }
      if (connType !== 'local' && hasWildcard && lowerMethod !== 'reject') {
        add(
          '37',
          i + 1,
          'pg_hba.conf grants network-wide CIDR access (0.0.0.0/0 or ::/0); restrict allowed source subnets.',
          '취약한 호스트 인증 방식 또는 비밀번호 해시 설정 표식',
        );
      }
    }
    return findings;
  }

  if (base === 'postgresql.conf' || base === 'postgresql.auto.conf') {
    // The last assignment of a setting in a file wins, as in PostgreSQL itself.
    const lastSetting = new Map();
    for (let i = 0; i < lines.length; i++) {
      const stripped = stripConfigComment(lines[i], false).trim();
      if (!stripped) continue;
      if (PG_CONF_SSL_OFF_RE.test(stripped)) {
        add(
          '36',
          i + 1,
          'postgresql.conf disables TLS (ssl = off); enable TLS with verified certificates.',
          DETAIL_TLS,
        );
      }
      if (PG_CONF_MD5_RE.test(stripped)) {
        add(
          '37',
          i + 1,
          'postgresql.conf configures legacy password_encryption = md5; migrate to scram-sha-256.',
          '취약한 호스트 인증 방식 또는 비밀번호 해시 설정 표식',
        );
      }
      if (PG_CONF_LISTEN_ALL_RE.test(stripped)) {
        add(
          '37',
          i + 1,
          'postgresql.conf binds listen_addresses = *; restrict listening interfaces and pair with hostssl pg_hba rules.',
          '취약한 호스트 인증 방식 또는 비밀번호 해시 설정 표식',
        );
      }
      const setting = PG_CONF_SETTING_RE.exec(stripped);
      if (!setting) continue;
      const key = setting[1].toLowerCase();
      if (PG_CONF_TRACKED.has(key)) {
        lastSetting.set(key, { line: i + 1, rest: stripped.slice(setting[0].length) });
      }
    }
    for (const [key, { line, rest }] of lastSetting) {
      const parsed = readConfValue(rest);
      if (!parsed) continue;
      const lower = parsed.value.toLowerCase();
      if (key === 'ssl_min_protocol_version' && PG_WEAK_TLS_VERSIONS.has(lower)) {
        add(
          '36',
          line,
          'Server configuration accepts TLS 1.0 or 1.1 (ssl_min_protocol_version); require TLSv1.2 or later.',
          DETAIL_TLS,
        );
      } else if (key === 'ssl_ciphers' && hasWeakCipher(parsed.value)) {
        add(
          '36',
          line,
          'Server configuration enables weak TLS cipher suites (NULL, anonymous, export, LOW, MD5, RC4 or single DES) in ssl_ciphers; exclude them or keep the PostgreSQL default.',
          DETAIL_TLS,
        );
      } else if (
        (key === 'log_connections' || key === 'log_disconnections') &&
        (PG_BOOL_OFF.has(lower) || (parsed.quoted && lower === ''))
      ) {
        add(
          '28',
          line,
          'Server configuration turns off connection or disconnection logging (log_connections / log_disconnections); enable both to keep a session audit trail.',
          DETAIL_AUDIT,
        );
      } else if (key.startsWith('debug_print_') && PG_BOOL_ON.has(lower)) {
        add(
          '28',
          line,
          'Server configuration enables debug_print_parse, debug_print_rewritten or debug_print_plan, which write query trees with literal values to the server log; turn them off.',
          DETAIL_AUDIT,
        );
      }
    }
    findings.sort((a, b) => a.line - b.line);
    return findings;
  }

  if (base === 'pgbouncer.ini') {
    for (let i = 0; i < lines.length; i++) {
      const stripped = stripConfigComment(lines[i], true).trim();
      if (!stripped) continue;
      if (PGB_WEAK_AUTH_RE.test(stripped)) {
        add(
          '37',
          i + 1,
          'pgbouncer.ini configures weak auth_type (trust/any/plain/md5); use scram-sha-256 or cert.',
          '취약한 호스트 인증 방식 또는 비밀번호 해시 설정 표식',
        );
      }
      if (PGB_WEAK_TLS_RE.test(stripped)) {
        add(
          '36',
          i + 1,
          'pgbouncer.ini disables or weakens client/server TLS mode; enforce verify-full where supported.',
          '전송 TLS 비활성화 또는 인증서 검증 우회 표식',
        );
      }
    }
    return findings;
  }

  if (name === '.pgpass') {
    for (let i = 0; i < lines.length; i++) {
      const entry = lines[i].trim();
      if (!entry || entry[0] === '#') continue;
      add(
        '35',
        i + 1,
        'Committed libpq password file (.pgpass) holds a credential entry; remove it from the repository, keep it outside the project with 0600 permissions and rotate the password.',
        DETAIL_SECRET,
      );
    }
    return findings;
  }

  if (name === 'pg_service.conf' || name === '.pg_service.conf') {
    for (let i = 0; i < lines.length; i++) {
      const entry = lines[i].trim();
      if (!entry || entry[0] === '#' || entry[0] === '[') continue;
      const key = PG_SERVICE_PASSWORD_RE.exec(entry);
      if (!key) continue;
      if (!isLiteralSecret(entry.slice(key[0].length))) continue;
      add(
        '35',
        i + 1,
        'Committed libpq connection service file stores a password; remove it from the service file and supply it from a secret store or a local password file.',
        DETAIL_SECRET,
      );
    }
    return findings;
  }

  if (name === 'package.json') {
    if (!/PGPASSWORD=/i.test(cleanText)) return findings;
    let manifest;
    try {
      manifest = JSON.parse(cleanText);
    } catch {
      return findings;
    }
    if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) return findings;
    for (const { line, value } of packageScriptValues(cleanText)) {
      if (!scriptHasLiteralPgPassword(value)) continue;
      add(
        '35',
        line,
        'package.json script sets PGPASSWORD to a literal value; read it from the environment or a secret store and rotate the password.',
        DETAIL_SECRET,
      );
    }
    return findings;
  }

  if (/^(?:dockerfile(?:\.[\w-]+)?|(?:docker-)?compose(?:\.[\w-]+)*\.ya?ml)$/i.test(base)) {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/^\s*#/.test(line)) continue;
      const m = line.match(COMPOSE_ENV_KEY_RE);
      if (m) {
        const val = extractSecretValue(m[2]);
        if (val && !PLACEHOLDER_SECRET_RE.test(val)) {
          add(
            '35',
            i + 1,
            'Hardcoded PostgreSQL password literal detected in container configuration; supply via runtime secrets or environment substitution.',
            DETAIL_SECRET,
          );
        }
      }
      for (const value of pgsslmodeValues(line)) {
        const mode = effectivePgsslmode(value);
        if (!mode || mode[0] === '$' || PLACEHOLDER_SECRET_RE.test(mode)) continue;
        if (WEAK_PGSSLMODES.has(mode)) {
          add(
            '36',
            i + 1,
            'Container configuration sets PGSSLMODE to disable, allow, prefer or no-verify, which permits plaintext or unverified PostgreSQL connections (libpq tools such as psql treat allow and prefer as opportunistic); set PGSSLMODE=verify-full.',
            DETAIL_TLS,
          );
        } else if (mode !== mode.toLowerCase() && KNOWN_PGSSLMODES.has(mode.toLowerCase())) {
          add(
            '36',
            i + 1,
            'PGSSLMODE is not written in lowercase; node-postgres compares it case-sensitively, ignores the value and uses its default, which is TLS off unless the code sets ssl. Write the mode in lowercase, such as verify-full.',
            DETAIL_TLS,
          );
        }
      }
    }
  }

  return findings;
}

module.exports = { inspectConfigSecurity, stripConfigComment, extractSecretValue };
