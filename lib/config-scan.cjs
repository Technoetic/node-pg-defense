'use strict';

const { stripInvisibleUnicode } = require('./unicode.cjs');
const { allowsPlaintext, passwordsIn, readConninfo } = require('./conninfo.cjs');
const { PLACEHOLDER_SECRET_RE } = require('./js-scan.cjs');

// Content-free configuration security analyzer for pg_hba.conf, postgresql.conf,
// postgresql.auto.conf, pgbouncer.ini, Dockerfile*, docker-compose*.yml, package.json scripts and
// committed libpq client files (.pgpass, pg_service.conf, .pg_service.conf).
// Never echoes raw secrets, IPs, or line text.
// Linear time: regexes use bounded quantifiers or anchored prefixes. An unquoted value ends at the
// first character that can start the next match, and a quoted value ends at its closing quote, so
// two values read with the same quoting share at most one run of quote characters and each character
// is read a bounded number of times. Readers join collected slices once instead of growing a string
// one character at a time.

// The s flag lets the rest of a line hold U+2028 too. Without it the match fails there and is tried
// again for every blank before it.
const HBA_RULE_RE =
  /^\s*(local|hostssl|hostnossl|hostgssenc|hostnogssenc|host)\s+(\S+)\s+(\S+)\s+(.*)$/is;
const WEAK_HBA_METHODS = new Set(['trust', 'password', 'md5', 'ident']);
const PG_CONF_SSL_OFF_RE = /^\s*ssl\s*=\s*['"]?(?:off|false|0)['"]?\b/i;
const PG_CONF_MD5_RE = /^\s*password_encryption\s*=\s*['"]?md5['"]?\b/i;
const PG_CONF_LISTEN_ALL_RE = /^\s*listen_addresses\s*=\s*['"]?\*['"]?/i;
const PGB_WEAK_AUTH_RE = /^\s*auth_type\s*=\s*['"]?(?:trust|any|plain|md5)['"]?\b/i;
const PGB_WEAK_TLS_RE =
  /^\s*(?:client|server)_tls_sslmode\s*=\s*['"]?(?:disable|allow|prefer)['"]?\b/i;
// Strictly linear O(N) prefix match — avoids ReDoS backtracking on long lines.
const COMPOSE_ENV_KEY_RE =
  /^\s*(?:-\s*)?(?:ENV\s+)?(POSTGRES_PASSWORD|PGPASSWORD)(?:\s*[:=]\s*|\s+)(.*)$/is;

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
  'extension_control_path',
  'md5_password_warnings',
  'primary_conninfo',
]);
const PG_WEAK_TLS_VERSIONS = new Set(['tlsv1', 'tlsv1.1']);
// The settings above live in either server file. ALTER SYSTEM writes postgresql.auto.conf, which the
// server reads after postgresql.conf, so its values win; each message names only the file kind that
// was scanned and says how that kind is changed.
const SERVER_CONF_MESSAGES = {
  'postgresql.conf': {
    sslOff: 'postgresql.conf disables TLS (ssl = off); enable TLS with verified certificates.',
    md5: 'postgresql.conf configures legacy password_encryption = md5; migrate to scram-sha-256.',
    listenAll:
      'postgresql.conf binds listen_addresses = *; restrict listening interfaces and pair with hostssl pg_hba rules.',
  },
  'postgresql.auto.conf': {
    sslOff:
      'postgresql.auto.conf disables TLS (ssl = off); ALTER SYSTEM writes this file and its values override the main configuration file, so enable TLS with verified certificates through ALTER SYSTEM.',
    md5:
      'postgresql.auto.conf configures legacy password_encryption = md5; ALTER SYSTEM writes this file and its values override the main configuration file, so set scram-sha-256 through ALTER SYSTEM.',
    listenAll:
      'postgresql.auto.conf binds listen_addresses = *; ALTER SYSTEM writes this file and its values override the main configuration file, so restrict listening interfaces through ALTER SYSTEM and pair with hostssl pg_hba rules.',
  },
};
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
    // COMPLEMENTOFALL selects exactly the eNULL suites that ALL leaves out.
    'COMPLEMENTOFALL',
  ].map((name) => name.toLowerCase()),
);
const WEAK_CIPHER_NAME_RE = /RC4|MD5|NULL|EXP/i;
const ANON_CIPHER_NAME_RE = /(?:^(?:ADH|AECDH)-|_anon_)/i;
// Single DES suites (DES-CBC-SHA, EDH-RSA-DES-CBC-SHA, TLS_RSA_WITH_DES_CBC_SHA), not DES-CBC3 or 3DES_EDE.
const SINGLE_DES_NAME_RE = /(?:^|[-_])DES[-_]CBC[-_]/i;
// OpenSSL separates cipher strings with ':', ';', ',' and spaces.
const CIPHER_LIST_SEPARATOR_RE = /[:;,\s]+/;
// OpenSSL "ALL" selects every suite except eNULL, so it keeps the anonymous (aNULL) suites: ADH
// (anonymous DH key exchange) and AECDH (anonymous ECDH). An exclusion of aNULL removes both groups;
// ADH, DH, kDHE and kEDH remove the first and AECDH, ECDH, kECDHE and kEECDH the second.
// OpenSSL 3.5 "ciphers -v" lists AECDH-AES256-SHA for "ALL:!ADH" and no anonymous suite for
// "ALL:!aNULL" or "ALL:!ADH:!AECDH".
const ANON_DH_EXCLUSIONS = new Set(['anull', 'adh', 'dh', 'kdhe', 'kedh']);
const ANON_ECDH_EXCLUSIONS = new Set(['anull', 'aecdh', 'ecdh', 'kecdhe', 'keecdh']);

// A whole value that a template engine fills in before use: {{ x }} and {{{ x }}} (Helm, Go
// templates, Jinja, Mustache) and {% x %} (Jinja), the same forms sql-scan.cjs exempts.
const TEMPLATE_PLACEHOLDER_RE =
  /^(?:\{\{\{[^{}]{0,256}\}\}\}|\{\{[^{}]{0,256}\}\}|\{%[^{}]{0,256}%\})$/;

// pg_service.conf / .pg_service.conf: libpq INI keys; only the password key is a secret.
const PG_SERVICE_PASSWORD_RE = /^password[ \t]*=/i;

// package.json scripts: a PGPASSWORD= assignment at a shell word boundary, anywhere in the value,
// including the docker-style --env=PGPASSWORD=<value> and -e=PGPASSWORD=<value> flag forms.
const SCRIPT_PGPASSWORD_RE = /(?:^|[\s;&|('"`])(?:--env=|-e=)?PGPASSWORD=/gi;
// An unquoted shell word ends at these characters and at every other character \s matches (the
// Unicode spaces), which covers each boundary SCRIPT_PGPASSWORD_RE accepts: the next assignment
// always ends the previous unquoted word, so no unquoted word is read past the next match.
const SHELL_WORD_END = new Set(' \t\n\r\f\v;&|()<>\'"`');
const SPACE_RE = /\s/;
// PowerShell assignments: $env:PGPASSWORD = <value>, ${env:PGPASSWORD} = <value>, Set-Item or
// New-Item Env:PGPASSWORD [-Value] <value>, and [Environment]::SetEnvironmentVariable('PGPASSWORD',
// <value>). Blank runs are bounded; the value starts where the match ends.
const PWSH_PGPASSWORD_RE =
  /\$(?:env:PGPASSWORD|\{env:PGPASSWORD\})[ \t]{0,64}=[ \t]{0,64}|(?<![\w-])(?:Set|New)-Item[ \t]{1,64}(?:-Path[ \t]{1,64})?['"]?Env:[\\/]?PGPASSWORD['"]?[ \t]{1,64}(?:-Value[ \t]{1,64})?|SetEnvironmentVariable\([ \t]{0,64}(?:'PGPASSWORD'|"PGPASSWORD"|\\"PGPASSWORD\\")[ \t]{0,64},[ \t]{0,64}/gi;

// Compose / Dockerfile environment. A name is case-sensitive like the environment variable;
// the Dockerfile ENV instruction itself is case-insensitive.
const DOCKER_ENV_PREFIX_RE = /ENV[ \t]+/iy;
// BuildKit splits a legacy "ENV name value" at ASCII blanks (reWhitespace) ...
const DOCKER_BLANKS = new Set(' \t\v\f\r');
// ... but splits words and trims instruction lines with Go's unicode.IsSpace.
const GO_SPACES = new Set(
  [
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004,
    0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000,
  ].map((code) => String.fromCharCode(code)),
);
// Compose and Dockerfile "${NAME:-default}" (unset or empty) and "${NAME-default}" (unset) fall
// back to the default, so the default is the mode to judge. Nested defaults are followed up to
// MAX_DEFAULT_DEPTH; other expansions ($NAME, ${NAME}, ${NAME:?err}, ${NAME:+alt}) stay unknown.
const DEFAULT_EXPANSION_RE = /\$\{[A-Za-z_][A-Za-z0-9_]{0,200}:?-/y;
const MAX_DEFAULT_DEPTH = 8;
// YAML core-schema nulls and the indicators a plain scalar cannot start with (alias, anchor, tag,
// block scalar, flow collection and reserved characters).
const YAML_NULL_RE = /^(?:~|null|Null|NULL)$/;
const YAML_INDICATOR_START = new Set('*&!|>[{%@`');
// libpq tools treat allow and prefer as opportunistic; node-postgres maps disable and allow to TLS
// off and no-verify to rejectUnauthorized: false.
const WEAK_PGSSLMODES = new Set(['disable', 'allow', 'prefer', 'no-verify']);
// Every mode node-postgres recognizes (compared case-sensitively): any other value falls back to its
// default, which is TLS off unless the code sets ssl, and libpq refuses values outside its six modes.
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
const DETAIL_AUTH = '취약한 호스트 인증 방식 또는 비밀번호 해시 설정 표식';
// v0.22.0: controls 03 (PgBouncer both-side TLS), 70 (extension supply chain),
// 71 (Node permission model) fixed Korean detail strings, shared with lib/controls.cjs.
const DETAIL_POOLER = '풀러 제품 또는 설정 표식';
const DETAIL_EXTENSION = '확장 설치·허용목록·버전 고정 또는 extension_control_path 표식';
const DETAIL_PERMISSION = 'Node permission model 허용 범위 또는 오용 표식';
const DETAIL_ADVISORY = '보안 공지 수정 하한 미만 또는 주의 버전 표식';
const DETAIL_RESTORE_PATH = 'pg_dump tar restore.sql 복원 경로 또는 예측 가능한 restriction 키 표식';

// v0.22.0 container / script checks. pgAdmin server-mode Kerberos (control 30),
// pinned system OpenSSL below the 2026-12 floors (control 30), and Node permission
// model misuse (control 71). All patterns are bounded and line-scoped.
const PGADMIN_KERBEROS_RE = /\bAUTHENTICATION_SOURCES\b[^;\n]{0,200}\bkerberos\b/i;
const OPENSSL_PIN_RE =
  /\b(?:openssl|libssl3?|libssl-dev)\s*=\s*['"]?(\d{1,3})\.(\d{1,3})\.(\d{1,3})/i;
const OPENSSL_FLOORS = new Map([
  ['3.5', 10],
  ['4.0', 4],
  ['4.1', 1],
]);
const PERMISSION_FS_ALL_RE = /--allow-fs-(?:read|write)=\*/;
const PERMISSION_CHILD_RE = /--allow-child-process\b/;
const PERMISSION_ADDONS_RE = /--allow-addons\b/;

function inspectPermissionFlags(lines, add) {
  let childLine = 0;
  let addonsLine = 0;
  for (let i = 0; i < lines.length; i++) {
    if (/^\s*#/.test(lines[i])) continue;
    if (PERMISSION_FS_ALL_RE.test(lines[i])) {
      add(
        '71',
        i + 1,
        'Node permission model grants --allow-fs-read=* or --allow-fs-write=*; whole-filesystem access removes the boundary. Scope it to the directories the process needs (control 71).',
        DETAIL_PERMISSION,
      );
    }
    if (!childLine && PERMISSION_CHILD_RE.test(lines[i])) childLine = i + 1;
    if (!addonsLine && PERMISSION_ADDONS_RE.test(lines[i])) addonsLine = i + 1;
  }
  if (childLine && addonsLine) {
    add(
      '71',
      Math.max(childLine, addonsLine),
      'Node permission model allows both --allow-child-process and --allow-addons; together they let sandboxed code spawn processes and load native code, removing the boundary (control 71; boundary-bypass CVE-2026-143946 / CVE-2026-123873 class).',
      DETAIL_PERMISSION,
    );
  }
}

const PGPASS_MESSAGE =
  'Committed libpq password file (.pgpass) holds a credential entry (reported once per file); remove the file from the repository, keep it outside the project with 0600 permissions and rotate its passwords.';
const PG_SERVICE_MESSAGE =
  'Committed libpq connection service file stores a password (reported once per file); remove every password from the service file and supply it from a secret store or a local password file.';
const STANDBY_LINK_MESSAGE =
  'primary_conninfo sets sslmode to disable, allow or prefer, so this standby can receive every change of the database without TLS; set sslmode=verify-full with sslrootcert.';
const STANDBY_PASSWORD_MESSAGE =
  'primary_conninfo stores a literal password; remove it from the repository, keep it in the password file (.pgpass) of the standby server and rotate it.';
const KEYLOG_FLAG_RE = /--tls[-_]keylog(?![\w-])/;
const KEYLOG_FLAG_MESSAGE =
  '--tls-keylog makes Node.js write the keys of its TLS connections to a file. Whoever reads the file can decrypt recorded traffic, with ML-KEM too; remove the option outside a debugging session and delete the file.';
const KEYLOG_ENV_MESSAGE =
  'Container configuration sets SSLKEYLOGFILE. Node.js and libpq do not read it by themselves, but curl, Python and code with a keylog listener write the keys of their TLS connections there, and whoever reads the file can decrypt recorded traffic; remove it outside a debugging session.';
// A script with such a name is started by hand while somebody debugs, not where the app runs.
const DEBUG_WORDS = new Set(['dev', 'develop', 'development', 'debug', 'test', 'tests', 'pretest', 'posttest', 'trace', 'keylog']);
const isDebugScript = (name) =>
  name.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z]+/).some((word) => DEBUG_WORDS.has(word));
const PGSSLMODE_WEAK_MESSAGE =
  'Container configuration sets PGSSLMODE to disable, allow, prefer or no-verify, which permits plaintext or unverified PostgreSQL connections (libpq tools such as psql treat allow and prefer as opportunistic); set PGSSLMODE=verify-full.';
const PGSSLMODE_CASE_MESSAGE =
  'PGSSLMODE is not written in lowercase; node-postgres compares it case-sensitively, ignores the value and uses its default, which is TLS off unless the code sets ssl. Write the mode in lowercase, such as verify-full.';
const PGSSLMODE_UNKNOWN_MESSAGE =
  'Container configuration sets PGSSLMODE to a value that is not a valid mode; check the spelling and stray spaces. node-postgres ignores it and uses its default, which is TLS off unless the code sets ssl, and libpq rejects it. Set PGSSLMODE=verify-full.';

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

// Quoted string body from s[from] to the closing quote (or the end of s). escape is the character
// that keeps the next one ('' for none); with doubling, two quotes in a row read as one quote.
// One forward pass; the unescaped runs are joined once.
function readQuoted(s, from, quote, escape, doubling) {
  const parts = [];
  let run = from;
  for (let i = from; i < s.length; i++) {
    const ch = s[i];
    if (ch === escape && i + 1 < s.length) {
      parts.push(s.slice(run, i));
      run = ++i;
    } else if (ch === quote) {
      if (!doubling || s[i + 1] !== quote) {
        parts.push(s.slice(run, i));
        return parts.join('');
      }
      parts.push(s.slice(run, ++i));
      run = i + 1;
    }
  }
  parts.push(s.slice(run));
  return parts.join('');
}

// Extract raw secret value from RHS of ENV/compose assignment without regex backtracking.
// Handles quoted secrets containing '#' or "'" as well as unquoted values with trailing '# comment'.
function extractSecretValue(rhs) {
  const s = rhs.trimStart();
  if (!s) return '';
  const first = s[0];
  if (first === '"' || first === "'") {
    return readQuoted(s, 1, first, first === '"' ? '\\' : '', false).trim();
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
    return { value: readQuoted(s, 1, quote, '\\', true).trim(), quoted: true };
  }
  const ws = s.search(/\s/);
  return { value: ws === -1 ? s : s.slice(0, ws), quoted: false };
}

// PostgreSQL parse_bool_with_len (utils/adt/bool.c): case-insensitive prefixes of true, false, yes
// and no, "on" and "of"/"off" (at least two characters), and 1 or 0. null for anything else.
function parsePgBool(value) {
  if (!value || value.length > 5) return null;
  const v = value.toLowerCase();
  switch (v[0]) {
    case 't':
      return 'true'.startsWith(v) ? true : null;
    case 'f':
      return 'false'.startsWith(v) ? false : null;
    case 'y':
      return 'yes'.startsWith(v) ? true : null;
    case 'n':
      return 'no'.startsWith(v) ? false : null;
    case 'o':
      if (v === 'on') return true;
      return v === 'of' || v === 'off' ? false : null;
    case '1':
      return v === '1' ? true : null;
    case '0':
      return v === '0' ? false : null;
    default:
      return null;
  }
}

function isWeakCipherComponent(part) {
  return (
    WEAK_CIPHER_CATEGORIES.has(part.toLowerCase()) ||
    WEAK_CIPHER_NAME_RE.test(part) ||
    ANON_CIPHER_NAME_RE.test(part) ||
    SINGLE_DES_NAME_RE.test(part)
  );
}

// OpenSSL cipher list: ':' (also ';', ',' and spaces) separates strings; '!' deletes suites for good,
// '-' removes them until a later string adds them again, '+' as a prefix only moves suites that are
// already enabled (so it enables nothing), '+' inside a string is a logical AND and '@' starts a
// command. ALL is weak unless both anonymous groups are excluded (see ANON_DH_EXCLUSIONS).
function hasWeakCipher(value) {
  const tokens = value.split(CIPHER_LIST_SEPARATOR_RE);
  let lastAll = -1;
  let dhDeleted = false;
  let ecdhDeleted = false;
  let dhRemovedAt = -1;
  let ecdhRemovedAt = -1;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (!token || token[0] === '@' || token[0] === '+') continue;
    if (token[0] === '!' || token[0] === '-') {
      const body = token.slice(1).toLowerCase();
      const dh = ANON_DH_EXCLUSIONS.has(body);
      const ecdh = ANON_ECDH_EXCLUSIONS.has(body);
      if (token[0] === '!') {
        dhDeleted = dhDeleted || dh;
        ecdhDeleted = ecdhDeleted || ecdh;
      } else {
        if (dh) dhRemovedAt = i;
        if (ecdh) ecdhRemovedAt = i;
      }
      continue;
    }
    if (token.toLowerCase() === 'all') {
      lastAll = i;
      continue;
    }
    if (token.split('+').some(isWeakCipherComponent)) return true;
  }
  if (lastAll === -1) return false;
  return !(dhDeleted || dhRemovedAt > lastAll) || !(ecdhDeleted || ecdhRemovedAt > lastAll);
}

function isShellWordEnd(ch) {
  return SHELL_WORD_END.has(ch) || (ch.charCodeAt(0) > 0x7f && SPACE_RE.test(ch));
}

// Shell word after "NAME=": a quoted string or an unquoted run up to a shell delimiter or space.
function readShellWord(s, start) {
  // A nested shell string escapes its quotes: sh -c "PGPASSWORD=\"value\" psql".
  if (s[start] === '\\' && (s[start + 1] === '"' || s[start + 1] === "'")) {
    const end = s.indexOf(s.slice(start, start + 2), start + 2);
    return end === -1 ? s.slice(start + 2) : s.slice(start + 2, end);
  }
  const quote = s[start];
  if (quote === '"') return readQuoted(s, start + 1, quote, '\\', false);
  if (quote === "'") return readQuoted(s, start + 1, quote, '', false);
  let end = start;
  while (end < s.length && !isShellWordEnd(s[end])) end++;
  return s.slice(start, end);
}

// PowerShell value: a single-quoted string ('' is a quote), a double-quoted string (a backtick
// escapes and "" is a quote), a nested-shell \"...\" string or an unquoted number. A bare word runs
// a command and '$', '(' or '@' start an expression, so none of those is a literal ('').
function readPwshValue(s, start) {
  const ch = s[start];
  if (ch === '\\') {
    return s[start + 1] === '"' || s[start + 1] === "'" ? readShellWord(s, start) : '';
  }
  if (ch === "'") return readQuoted(s, start + 1, ch, '', true);
  if (ch === '"') return readQuoted(s, start + 1, ch, '`', true);
  let end = start;
  while (end < s.length && s.charCodeAt(end) >= 48 && s.charCodeAt(end) <= 57) end++;
  if (end === start || /[\w.]/.test(s[end] || '')) return '';
  return s.slice(start, end);
}

// A literal secret, not an expansion ($VAR, ${VAR}, $(cmd), backtick, %VAR%), a placeholder or a
// template placeholder ({{ x }}, {% x %}).
function isLiteralSecret(value) {
  const v = value.trim();
  return (
    v.length > 0 &&
    !/^[$`%]/.test(v) &&
    !PLACEHOLDER_SECRET_RE.test(v) &&
    !TEMPLATE_PLACEHOLDER_RE.test(v)
  );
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
  let name = '';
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
        name = decodeJsonString(text.slice(start, i + 1));
        if (stack.length === 1) rootKey = name;
      } else if (top === '{' && stack.length === scriptsDepth) {
        out.push({ line, name, value: decodeJsonString(text.slice(start, i + 1)) });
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

// Whether one npm script value assigns PGPASSWORD a literal, in POSIX sh, cmd.exe, docker flag or
// PowerShell syntax. Each pattern is one forward regex pass. An unquoted value stops where the next
// match can begin, and a quoted value stops no later than the opening quote of the next value read
// the same way (a PowerShell value may share one run of quotes with it), so the whole check is
// linear in the script length.
function scriptHasLiteralPgPassword(script) {
  const s = stripInvisibleUnicode(script);
  if (!/PGPASSWORD/i.test(s)) return false;
  SCRIPT_PGPASSWORD_RE.lastIndex = 0;
  for (let m = SCRIPT_PGPASSWORD_RE.exec(s); m; m = SCRIPT_PGPASSWORD_RE.exec(s)) {
    if (isLiteralSecret(readShellWord(s, SCRIPT_PGPASSWORD_RE.lastIndex))) return true;
  }
  PWSH_PGPASSWORD_RE.lastIndex = 0;
  for (let m = PWSH_PGPASSWORD_RE.exec(s); m; m = PWSH_PGPASSWORD_RE.exec(s)) {
    if (isLiteralSecret(readPwshValue(s, PWSH_PGPASSWORD_RE.lastIndex))) return true;
  }
  return false;
}

// The password of a .pgpass entry "hostname:port:database:username:password" as libpq's
// passwordFromFile reads it: ':' separates fields and a backslash keeps the next character. null when
// the line has fewer than five fields, because libpq never takes a password from such a line.
function pgpassPassword(line) {
  let colons = 0;
  let i = 0;
  for (; i < line.length && colons < 4; i++) {
    if (line[i] === '\\') i++;
    else if (line[i] === ':') colons++;
  }
  if (colons < 4) return null;
  const parts = [];
  let run = i;
  for (; i < line.length && line[i] !== ':'; i++) {
    if (line[i] === '\\' && i + 1 < line.length) {
      parts.push(line.slice(run, i));
      run = ++i;
    }
  }
  parts.push(line.slice(run, i));
  return parts.join('');
}

function skipBlanks(s, i) {
  while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i++;
  return i;
}

// Env-style value at s[start] (PGSSLMODE=v on a Dockerfile continuation or shell line): a quoted
// string as written, or an unquoted token ending at a blank or '#'. A backslash that ends the line
// (with only blanks after it, not itself escaped) continues the Dockerfile instruction on the next
// line, as BuildKit's continuation rule reads it, so it is not part of the value.
function readAssignedValue(s, start) {
  const i = skipBlanks(s, start);
  if (s[i] === '"') return readQuoted(s, i + 1, '"', '\\', false);
  if (s[i] === "'") return readQuoted(s, i + 1, "'", '', false);
  let end = i;
  while (end < s.length && s[end] !== '#' && s[end] !== ' ' && s[end] !== '\t') end++;
  if (end > i && s[end - 1] === '\\' && s[end - 2] !== '\\' && skipBlanks(s, end) === s.length) end--;
  return s.slice(i, end);
}

// The rest of a YAML plain scalar from s[start]: it ends at a comment (a '#' after a blank) and drops
// trailing blanks; quotes inside it are ordinary characters.
function readYamlPlain(s, start) {
  let end = start;
  while (end < s.length && !(s[end] === '#' && (s[end - 1] === ' ' || s[end - 1] === '\t'))) end++;
  while (end > start && (s[end - 1] === ' ' || s[end - 1] === '\t')) end--;
  return s.slice(start, end);
}

// A YAML map value on one line: a double-quoted scalar (backslash escapes), a single-quoted scalar
// ('' is a quote) or a plain scalar, each as YAML reads it, so spaces inside quotes stay in the value.
// A plain null (~, null) leaves the variable to the shell environment in compose, and a value that
// starts with an alias, anchor, tag, block scalar or flow collection indicator is not a literal on
// this line; both read as '' (no mode to judge).
function readYamlScalar(s, start) {
  const i = skipBlanks(s, start);
  if (s[i] === '"') return readQuoted(s, i + 1, '"', '\\', false);
  if (s[i] === "'") return readQuoted(s, i + 1, "'", '', true);
  if (YAML_INDICATOR_START.has(s[i])) return '';
  const plain = readYamlPlain(s, i);
  return YAML_NULL_RE.test(plain) ? '' : plain;
}

function skipDockerBlanks(s, i, end) {
  while (i < end && DOCKER_BLANKS.has(s[i])) i++;
  return i;
}

// Next raw word of a Dockerfile instruction, split like BuildKit's parseWords: unicode.IsSpace ends a
// word outside quotes and a backslash keeps the next character (not inside single quotes). eq is the
// first '=' of the raw word, where BuildKit splits a name=value pair.
function nextDockerWord(s, i, end) {
  let from = i;
  while (from < end && GO_SPACES.has(s[from])) from++;
  if (from >= end) return null;
  let quote = '';
  let to = from;
  for (; to < end; to++) {
    const ch = s[to];
    if (quote) {
      if (ch === quote) quote = '';
      else if (ch === '\\' && quote === '"') to++;
    } else if (GO_SPACES.has(ch)) {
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
// the next character (inside double quotes only '"', '$' and '\'); blanks inside quotes stay in the
// value. Expansions stay as written for effectiveValue; a literal '$' (escaped or single-quoted)
// cannot be a mode, so it returns ''.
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
  return chunks.join('');
}

// Dockerfile ENV the way BuildKit's parser reads it: when the first word contains '=', every word
// is a name=value pair; otherwise the legacy "ENV name value" form takes the rest of the line as
// the value, so "ENV PGSSLMODE = allow" sets the literal "= allow" and an inline '#' is part of the
// value. A trailing backslash continues the instruction on the next line, which is not joined here,
// so a continued legacy value is unknown. A line that does not continue is trimmed like
// strings.TrimSpace.
function dockerEnvValues(line, start, name) {
  const values = [];
  let end = line.length;
  while (end > start && DOCKER_BLANKS.has(line[end - 1])) end--;
  const continued = end > start && line[end - 1] === '\\' && line[end - 2] !== '\\';
  if (continued) end--;
  else while (end > start && GO_SPACES.has(line[end - 1])) end--;
  const first = nextDockerWord(line, start, end);
  if (!first) return values;
  if (first.eq === -1) {
    if (continued) return values;
    let nameEnd = first.from;
    while (nameEnd < end && !DOCKER_BLANKS.has(line[nameEnd])) nameEnd++;
    const valueStart = skipDockerBlanks(line, nameEnd, end);
    if (valueStart < end && dockerWordValue(line, first.from, nameEnd) === name) {
      values.push(dockerWordValue(line, valueStart, end));
    }
    return values;
  }
  for (let word = first; word; word = nextDockerWord(line, word.to, end)) {
    if (word.eq !== -1 && dockerWordValue(line, word.from, word.eq) === name) {
      values.push(dockerWordValue(line, word.eq + 1, word.to));
    }
  }
  return values;
}

// The value that an environment entry has when its variables are unset: a literal is itself, a
// "${NAME:-default}" or "${NAME-default}" is its default as written, and any other expansion is
// unknown ('').
function effectiveValue(value) {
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
  return value.slice(start, end);
}

// The values given to the environment variable `name` on a compose or Dockerfile line, as the platform
// reads them: compose map values ("NAME: v") and list items ("- NAME=v", "- 'NAME=v'") as YAML scalars,
// env-style continuation and shell lines ("NAME=v") as shell words, and Dockerfile ENV (see
// dockerEnvValues). Flow-style compose maps and lists ({...}, [...]) are not parsed. Values never
// leave this module.
function envValues(line, name) {
  const values = [];
  let i = skipBlanks(line, 0);
  let listItem = false;
  if (line[i] === '-' && (line[i + 1] === ' ' || line[i + 1] === '\t')) {
    i = skipBlanks(line, i + 1);
    listItem = true;
  }
  DOCKER_ENV_PREFIX_RE.lastIndex = i;
  if (DOCKER_ENV_PREFIX_RE.test(line)) return dockerEnvValues(line, DOCKER_ENV_PREFIX_RE.lastIndex, name);
  let quote = '';
  if (line[i] === '"' || line[i] === "'") quote = line[i++];
  if (!line.startsWith(name, i)) return values;
  i += name.length;
  if (quote && line[i] === quote) {
    quote = '';
    i++;
  }
  i = skipBlanks(line, i);
  const separator = line[i];
  if (separator !== ':' && separator !== '=') return values;
  if (quote) {
    // A quoted "PGSSLMODE=v" item: the value runs to the item's closing quote.
    values.push(readQuoted(line, i + 1, quote, quote === '"' ? '\\' : '', quote === "'"));
  } else if (separator === ':') {
    values.push(readYamlScalar(line, i + 1));
  } else if (listItem) {
    // A plain list item keeps everything after '=', quotes included, as compose does.
    values.push(readYamlPlain(line, i + 1));
  } else {
    values.push(readAssignedValue(line, i + 1));
  }
  return values;
}

// True when an environment entry has a value whatever its variables are: a literal, a default, or text
// next to an expansion, as in $HOME/keys.log. /dev/null keeps nothing.
function hasFixedValue(value) {
  let text = value;
  for (let depth = 0; depth < MAX_DEFAULT_DEPTH && text.includes('$'); depth++) {
    text = text.replace(/\$(?:\{[^{}]*\}|\w+)/g, '');
  }
  const fixed = (effectiveValue(value) || text).trim();
  return fixed !== '' && fixed !== '/dev/null' && !fixed.includes('${');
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

  // v0.25.0: CVE-2026-116330 — a tar-format pg_dump carries an undocumented restore.sql whose
  // predictable restriction key lets a compromised origin run code as the psql OS user. Flag a
  // committed restore.sql and any restore path that feeds restore.sql to psql.
  const restoreSqlLine = lines.findIndex((line) => /\brestore\.sql\b/i.test(line));
  if (base === 'restore.sql') {
    add(
      '38',
      1,
      'restore.sql is a psql script from tar-format pg_dump; with a predictable restriction key a compromised origin server can run code as the psql OS user (CVE-2026-116330, fixed in 18.7/17.12/16.16/15.20/14.25). Remove it and restore untrusted dumps with pg_restore --clean --if-exists (control 38).',
      DETAIL_RESTORE_PATH,
    );
  } else {
    const psqlRestore = lines.findIndex((line) => /\bpsql\b[^\n]{0,300}?(?:-f|file\s{0,20}=|<)\s{0,20}[^\s<]{0,200}restore\.sql\b/i.test(line));
    const hasDumpPath = restoreSqlLine !== -1 && /\bpsql\b/i.test(cleanText) && (/\bpg_restore\b/i.test(cleanText) || /\btar\b/i.test(cleanText));
    if (psqlRestore !== -1 || hasDumpPath) {
      add(
        '38',
        (psqlRestore !== -1 ? psqlRestore : restoreSqlLine) + 1,
        'Backup restore path runs psql -f restore.sql from a tar-format dump; its predictable restriction key lets a compromised origin server run code as the psql OS user (CVE-2026-116330, fixed in 18.7/17.12/16.16/15.20/14.25). Restore untrusted dumps with pg_restore --clean --if-exists (control 38).',
        DETAIL_RESTORE_PATH,
      );
    }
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
          /^(?:trust|reject|scram-sha-256|md5|password|gss|sspi|ident|peer|pam|ldap|radius|cert|bsd|oauth)$/i.test(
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
          DETAIL_AUTH,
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
          DETAIL_AUTH,
        );
      }
      // PostgreSQL 18 OAuth 2.0 sends a bearer token, so it is only safe over TLS;
      // the validator library is trusted in-server code (control 37).
      if (lowerMethod === 'oauth' && connType !== 'hostssl') {
        add(
          '37',
          i + 1,
          'pg_hba.conf allows OAuth authentication without hostssl; OAuth bearer tokens require TLS, so restrict the rule to hostssl and treat oauth_validator_libraries as trusted in-server code.',
          DETAIL_AUTH,
        );
      }
      // PostgreSQL 19 removes RADIUS authentication; flag it during migration (control 37).
      if (lowerMethod === 'radius') {
        add(
          '37',
          i + 1,
          'pg_hba.conf uses RADIUS authentication, which PostgreSQL 19 removes; migrate to scram-sha-256, cert or OAuth over hostssl before upgrading.',
          DETAIL_AUTH,
        );
      }
    }
    return findings;
  }

  if (base === 'postgresql.conf' || base === 'postgresql.auto.conf') {
    const messages = SERVER_CONF_MESSAGES[base];
    // The last assignment of a setting in a file wins, as in PostgreSQL itself.
    const lastSetting = new Map();
    for (let i = 0; i < lines.length; i++) {
      const stripped = stripConfigComment(lines[i], false).trim();
      if (!stripped) continue;
      if (PG_CONF_SSL_OFF_RE.test(stripped)) add('36', i + 1, messages.sslOff, DETAIL_TLS);
      if (PG_CONF_MD5_RE.test(stripped)) add('37', i + 1, messages.md5, DETAIL_AUTH);
      if (PG_CONF_LISTEN_ALL_RE.test(stripped)) add('37', i + 1, messages.listenAll, DETAIL_AUTH);
      const setting = PG_CONF_SETTING_RE.exec(stripped);
      if (!setting) continue;
      const key = setting[1].toLowerCase();
      if (PG_CONF_TRACKED.has(key)) {
        lastSetting.set(key, { line: i + 1, rest: stripped.slice(setting[0].length) });
      }
      // A password is in the file even when a later line replaces the setting.
      if (key === 'primary_conninfo') {
        const conninfo = readConfValue(stripped.slice(setting[0].length));
        if (conninfo && passwordsIn(conninfo.value).some(isLiteralSecret))
          add('35', i + 1, STANDBY_PASSWORD_MESSAGE, DETAIL_SECRET);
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
        // PostgreSQL 18 also takes an option list for log_connections; a list is never a boolean.
        (parsePgBool(parsed.value) === false || (parsed.quoted && lower === ''))
      ) {
        add(
          '28',
          line,
          'Server configuration turns off connection or disconnection logging (log_connections / log_disconnections); enable both to keep a session audit trail.',
          DETAIL_AUDIT,
        );
      } else if (key.startsWith('debug_print_') && parsePgBool(parsed.value) === true) {
        add(
          '28',
          line,
          'Server configuration enables debug_print_parse, debug_print_rewritten or debug_print_plan, which write query trees with literal values to the server log; turn them off.',
          DETAIL_AUDIT,
        );
      } else if (key === 'md5_password_warnings' && parsePgBool(parsed.value) === false) {
        add(
          '37',
          line,
          'Server configuration disables md5_password_warnings (PostgreSQL 19 migration guard); keep MD5 login warnings enabled until every role has migrated to scram-sha-256.',
          DETAIL_AUTH,
        );
      } else if (key === 'primary_conninfo') {
        if (allowsPlaintext(readConninfo(parsed.value))) add('36', line, STANDBY_LINK_MESSAGE, DETAIL_TLS);
      } else if (key === 'extension_control_path') {
        // PostgreSQL 18 takes the first control file found on this path, so a writable
        // or relative entry ahead of the system directory shadow-replaces an extension
        // with attacker code (control 70). $libdir and absolute system paths are fine.
        const entries = parsed.value.split(':').map((entry) => entry.trim()).filter(Boolean);
        const risky = entries.some(
          (entry) =>
            entry === '.' ||
            entry.startsWith('./') ||
            entry.startsWith('../') ||
            /^\/(?:tmp|var\/tmp|home|dev\/shm)(?:\/|$)/.test(entry) ||
            (!entry.startsWith('/') && !entry.startsWith('$libdir')),
        );
        if (risky) {
          add(
            '70',
            line,
            'extension_control_path contains a relative or writable directory; PostgreSQL 18 uses the first control file found, so a planted control file shadow-replaces an extension with native code. Keep only $libdir and read-only absolute paths (control 70).',
            DETAIL_EXTENSION,
          );
        }
      }
    }
    findings.sort((a, b) => a.line - b.line);
    return findings;
  }

  // PostgreSQL 19 pg_hosts.conf: per-SNI virtual host TLS certificate and cipher mapping.
  if (base === 'pg_hosts.conf') {
    for (let i = 0; i < lines.length; i++) {
      const stripped = stripConfigComment(lines[i], false).trim();
      if (!stripped) continue;
      const line = i + 1;
      if (/\b(?:ssl\s*=\s*['"]?(?:off|false|0)['"]?|no_ssl)\b/i.test(stripped)) {
        add(
          '36',
          line,
          'pg_hosts.conf disables TLS for a virtual host entry; enforce TLSv1.2+ across all PostgreSQL 19 SNI hosts.',
          DETAIL_TLS,
        );
      }
      const minVer = /\bssl_min_protocol_version\s*=\s*['"]?([A-Za-z0-9_.]{1,24})['"]?/i.exec(stripped);
      if (minVer && PG_WEAK_TLS_VERSIONS.has(minVer[1].toLowerCase())) {
        add(
          '36',
          line,
          'pg_hosts.conf permits TLS 1.0 or 1.1 for a virtual host; require TLSv1.2 or TLSv1.3 across all SNI entries.',
          DETAIL_TLS,
        );
      }
      const ciphers = /\bssl_ciphers\s*=\s*['"]?([^#'"\r\n]{1,512})['"]?/i.exec(stripped);
      if (ciphers && hasWeakCipher(ciphers[1])) {
        add(
          '36',
          line,
          'pg_hosts.conf enables weak TLS cipher suites in ssl_ciphers; exclude NULL, anonymous, export, LOW, MD5, RC4 and single DES suites.',
          DETAIL_TLS,
        );
      }
      const tokens = stripped.split(/\s+/);
      const hasRiskyPath = tokens.some((rawTok) => {
        const eq = rawTok.indexOf('=');
        const val = (eq === -1 ? rawTok : rawTok.slice(eq + 1)).replace(/^['"]|['"]$/g, '');
        if (!val || (!val.includes('/') && !val.startsWith('.'))) return false;
        return (
          val === '..' ||
          val.startsWith('./') ||
          val.startsWith('../') ||
          val.includes('/../') ||
          val.endsWith('/..') ||
          /^\/(?:tmp|var\/tmp|dev\/shm)(?:\/|$)/.test(val)
        );
      });
      if (hasRiskyPath) {
        add(
          '36',
          line,
          'pg_hosts.conf references a relative or writable certificate/key path; confine PostgreSQL 19 SNI TLS certificates and private keys to read-only absolute paths owned by the postgres user.',
          DETAIL_TLS,
        );
      }
    }
    return findings;
  }

  // Pgpool-II pgpool.conf: last-wins TLS, pool_hba, and watchdog IPC authentication (CVE-2026-92867..92873).
  if (base === 'pgpool.conf') {
    const lastSetting = new Map();
    for (let i = 0; i < lines.length; i++) {
      const stripped = stripConfigComment(lines[i], false).trim();
      if (!stripped) continue;
      const line = i + 1;
      const setting = PG_CONF_SETTING_RE.exec(stripped);
      if (!setting) continue;
      const key = setting[1].toLowerCase();
      const parsed = readConfValue(stripped.slice(setting[0].length));
      if (!parsed) continue;
      if (key === 'ssl' || key === 'enable_pool_hba' || key === 'use_watchdog' || key === 'wd_authkey') {
        lastSetting.set(key, { value: parsed.value, line });
      }
    }
    const sslEntry = lastSetting.get('ssl');
    if (sslEntry && parsePgBool(sslEntry.value) === false) {
      add(
        '36',
        sslEntry.line,
        'pgpool.conf disables TLS (ssl = off); enable TLS with verified certificates between clients, Pgpool-II, and PostgreSQL backends.',
        DETAIL_TLS,
      );
    }
    const hbaEntry = lastSetting.get('enable_pool_hba');
    if (hbaEntry && parsePgBool(hbaEntry.value) === false) {
      add(
        '37',
        hbaEntry.line,
        'pgpool.conf disables enable_pool_hba; enable pool_hba.conf with hostssl and scram-sha-256 to prevent unrestricted pooler access.',
        DETAIL_AUTH,
      );
    }
    const wdEntry = lastSetting.get('use_watchdog');
    const authEntry = lastSetting.get('wd_authkey');
    if (wdEntry && parsePgBool(wdEntry.value) === true && (!authEntry || authEntry.value.trim().length === 0)) {
      add(
        '03',
        authEntry ? authEntry.line : wdEntry.line,
        'pgpool.conf enables watchdog (use_watchdog = on) without a non-empty wd_authkey; unauthenticated watchdog IPC allows cluster takeover. Set a strong wd_authkey and upgrade Pgpool-II (CVE-2026-92867..92873).',
        DETAIL_POOLER,
      );
    }
    return findings;
  }

  if (base === 'pgbouncer.ini') {
    // client_tls_* and server_tls_* are independent: requiring TLS on one side only
    // leaves a plaintext hop on the other (control 03).
    const tlsMode = {};
    let poolModeLine = 0;
    let trackExtra = false;
    let authQueryLine = 0;
    let authQueryText = '';
    let authTypeVal = '';
    for (let i = 0; i < lines.length; i++) {
      const stripped = stripConfigComment(lines[i], true).trim();
      if (!stripped) continue;
      if (PGB_WEAK_AUTH_RE.test(stripped)) {
        add(
          '37',
          i + 1,
          'pgbouncer.ini configures weak auth_type (trust/any/plain/md5); use scram-sha-256 or cert.',
          DETAIL_AUTH,
        );
      }
      if (PGB_WEAK_TLS_RE.test(stripped)) {
        add(
          '36',
          i + 1,
          'pgbouncer.ini disables or weakens client/server TLS mode; enforce verify-full where supported.',
          DETAIL_TLS,
        );
      }
      const tls = stripped.match(/^(client|server)_tls_sslmode\s*=\s*['"]?([a-z-]+)['"]?/i);
      if (tls) tlsMode[tls[1].toLowerCase()] = { mode: tls[2].toLowerCase(), line: i + 1 };
      if (/^pool_mode\s*=\s*['"]?transaction['"]?\b/i.test(stripped)) poolModeLine = i + 1;
      if (/^track_extra_parameters\s*=/i.test(stripped)) trackExtra = true;
      const atMatch = stripped.match(/^auth_type\s*=\s*['"]?([a-z0-9_-]+)['"]?/i);
      if (atMatch) authTypeVal = atMatch[1].toLowerCase();
      const aqMatch = stripped.match(/^auth_query\s*=\s*(.+)$/is);
      if (aqMatch) {
        authQueryLine = i + 1;
        authQueryText = aqMatch[1].trim();
      }
    }
    if (authQueryLine) {
      if (!/\bIS\s+NOT\s+NULL\b/i.test(authQueryText) && !/\brolvaliduntil\b/i.test(authQueryText)) {
        add(
          '03',
          authQueryLine,
          'pgbouncer.ini auth_query does not exclude NULL/expired passwords (rolpassword IS NOT NULL / rolvaliduntil); PgBouncer < 1.26.2 accepted literal "md5" for NULL auth_query results (CVE-2026-145678). Upgrade to >= 1.26.2 and filter NULL/expired passwords in auth_query (control 03).',
          DETAIL_POOLER,
        );
      }
      if (['plain', 'trust', 'cert', 'peer'].includes(authTypeVal)) {
        add(
          '03',
          authQueryLine,
          'pgbouncer.ini pairs auth_query with plain/trust/cert/peer auth_type; PgBouncer < 1.26.2 could run client queries with auth_user privileges on login resumption (CVE-2026-145682). Upgrade to >= 1.26.2 and prefer scram-sha-256 (control 03).',
          DETAIL_POOLER,
        );
      }
    }
    const strong = new Set(['require', 'verify-ca', 'verify-full']);
    for (const [side, other] of [
      ['client', 'server'],
      ['server', 'client'],
    ]) {
      if (tlsMode[side] && strong.has(tlsMode[side].mode) && !(tlsMode[other] && strong.has(tlsMode[other].mode))) {
        add(
          '03',
          tlsMode[side].line,
          `pgbouncer.ini requires TLS on the ${side} side only; ${other}_tls_sslmode is missing or weaker, leaving a plaintext hop. Enforce TLS on both sides (control 03).`,
          DETAIL_POOLER,
        );
      }
    }
    if (poolModeLine && !trackExtra) {
      add(
        '03',
        poolModeLine,
        'pgbouncer.ini uses transaction pooling without track_extra_parameters; session state (search_path, role, prepared statements) can leak between clients. Set track_extra_parameters or use session pooling (control 03).',
        DETAIL_POOLER,
      );
    }
    return findings;
  }

  // Committed libpq client files get one finding each, at the first line that holds a literal
  // password, so the report size does not grow with the file.
  if (name === '.pgpass') {
    for (let i = 0; i < lines.length; i++) {
      const entry = lines[i];
      const trimmed = entry.trim();
      if (!trimmed || trimmed[0] === '#') continue;
      const password = pgpassPassword(entry);
      if (password === null || !isLiteralSecret(password)) continue;
      add('35', i + 1, PGPASS_MESSAGE, DETAIL_SECRET);
      break;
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
      add('35', i + 1, PG_SERVICE_MESSAGE, DETAIL_SECRET);
      break;
    }
    return findings;
  }

  if (name === 'package.json') {
    if (!/PGPASSWORD|--allow-|--tls[-_]keylog/i.test(cleanText)) return findings;
    let manifest;
    try {
      manifest = JSON.parse(cleanText);
    } catch {
      return findings;
    }
    if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) return findings;
    const scriptLines = [];
    for (const { line, name: script, value } of packageScriptValues(cleanText)) {
      scriptLines[line - 1] = value;
      if (KEYLOG_FLAG_RE.test(value) && !isDebugScript(script)) add('36', line, KEYLOG_FLAG_MESSAGE, DETAIL_TLS);
      if (!scriptHasLiteralPgPassword(value)) continue;
      add(
        '35',
        line,
        'package.json script sets PGPASSWORD to a literal value; read it from the environment or a secret store and rotate the password.',
        DETAIL_SECRET,
      );
    }
    inspectPermissionFlags(
      Array.from({ length: lines.length }, (_, i) => scriptLines[i] || ''),
      add,
    );
    return findings;
  }

  // Container files: Dockerfile, Dockerfile.<name>, <name>.Dockerfile and (docker-)compose*.yml,
  // the same names lib/workspace.cjs and lib/advisories.cjs read.
  if (/^(?:dockerfile(?:\.[\w-]+)?|[\w-]+(?:\.[\w-]+)*\.dockerfile|(?:docker-)?compose(?:\.[\w-]+)*\.ya?ml)$/i.test(base)) {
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
      if (KEYLOG_FLAG_RE.test(line) && KEYLOG_FLAG_RE.test(/\.ya?ml$/.test(base) ? stripConfigComment(line, false) : line)) {
        add('36', i + 1, KEYLOG_FLAG_MESSAGE, DETAIL_TLS);
      }
      if (envValues(line, 'SSLKEYLOGFILE').some(hasFixedValue)) {
        add('36', i + 1, KEYLOG_ENV_MESSAGE, DETAIL_TLS);
      }
      if (PGADMIN_KERBEROS_RE.test(line)) {
        add(
          '30',
          i + 1,
          'pgAdmin AUTHENTICATION_SOURCES enables kerberos; pgAdmin 4 below 9.20 allows a server-mode Kerberos authentication bypass to an administrator session (CVE-2026-145783). Upgrade pgAdmin to >= 9.20 (control 30).',
          DETAIL_ADVISORY,
        );
      }
      const opensslPin = line.match(OPENSSL_PIN_RE);
      if (opensslPin) {
        const floor = OPENSSL_FLOORS.get(`${opensslPin[1]}.${opensslPin[2]}`);
        if (floor !== undefined && Number(opensslPin[3]) < floor) {
          add(
            '30',
            i + 1,
            'Pinned system/container OpenSSL is below the 2026-12 security floor (3.5.10 / 4.0.4 / 4.1.1), which fixes CVE-2026-95691, CVE-2026-107493 and others (KISA KNVD 2026-12-02). The Node.js floor covers only its own OpenSSL; PostgreSQL, PgBouncer and base images need their own evidence (control 30).',
            DETAIL_ADVISORY,
          );
        }
      }
      if (/[?&]scramMaxIterations=(\d{1,9})\b/i.test(line)) {
        const m = /[?&]scramMaxIterations=(\d{1,9})\b/i.exec(line);
        const n = Number(m[1]);
        if (n === 0) {
          add(
            '40',
            i + 1,
            'Connection string sets scramMaxIterations=0, which disables the cap on the SCRAM iteration count; a malicious server can stall PBKDF2 on the event loop (brianc/node-postgres#3655 / #3677, default cap 100000, included in pg 8.21.0). Keep the default cap or a bounded value <= 100000 (control 40).',
            DETAIL_TLS,
          );
        } else if (n > 100000) {
          add(
            '40',
            i + 1,
            'Connection string sets scramMaxIterations above the 100000 default cap; a server-chosen SCRAM iteration count above 100000 can stall PBKDF2 on the event loop (brianc/node-postgres#3655 / #3677). Keep the default 100000 (control 40).',
            DETAIL_TLS,
          );
        }
      }
      if (/[?&]channel_binding=require\b/i.test(line) && /(?:[?&]sslmode=(?:disable|allow|prefer)\b|PGSSLMODE\s*[:=]\s*['"]?(?:disable|allow|prefer)\b)/i.test(line)) {
        add(
          '40',
          i + 1,
          'Connection string sets channel_binding=require with sslmode disable/allow/prefer; channel binding needs TLS and SCRAM-SHA-256-PLUS, so the requirement fails silently (brianc/node-postgres#3746, open as of 2026-12-10). Use sslmode=verify-full and require_auth=scram-sha-256 (control 40).',
          DETAIL_TLS,
        );
      }
      for (const value of envValues(line, 'PGSSLMODE')) {
        const mode = effectiveValue(value);
        const bare = mode.trim();
        // Empty means unset to node-postgres (or no literal on this line); '$' leaves an expansion
        // unknown; placeholders and templates are filled in later.
        if (
          !bare ||
          mode.includes('$') ||
          PLACEHOLDER_SECRET_RE.test(bare) ||
          TEMPLATE_PLACEHOLDER_RE.test(bare)
        ) {
          continue;
        }
        if (WEAK_PGSSLMODES.has(mode)) {
          add('36', i + 1, PGSSLMODE_WEAK_MESSAGE, DETAIL_TLS);
        } else if (KNOWN_PGSSLMODES.has(mode)) {
          continue;
        } else if (KNOWN_PGSSLMODES.has(mode.toLowerCase())) {
          add('36', i + 1, PGSSLMODE_CASE_MESSAGE, DETAIL_TLS);
        } else {
          add('36', i + 1, PGSSLMODE_UNKNOWN_MESSAGE, DETAIL_TLS);
        }
      }
    }
    inspectPermissionFlags(lines, add);
  }

  return findings;
}

// True when a configuration file declares a server- or session-wide read-only surface
// (default_transaction_read_only = on, or a connection option that sets it).
function detectConfigReadOnlySurface(text) {
  if (typeof text !== 'string' || !text) return false;
  return /\bdefault_transaction_read_only\s*(?:(?:=|to)\s*)?['"]?(?:on|true|1)['"]?\b/i.test(text);
}

module.exports = { inspectConfigSecurity, stripConfigComment, extractSecretValue, detectConfigReadOnlySurface };
