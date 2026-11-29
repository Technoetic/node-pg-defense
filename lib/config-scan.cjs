'use strict';

const { stripInvisibleUnicode } = require('./unicode.cjs');
const { PLACEHOLDER_SECRET_RE } = require('./js-scan.cjs');

// Content-free configuration security analyzer for pg_hba.conf, postgresql.conf, pgbouncer.ini,
// Dockerfile*, and docker-compose*.yml. Never echoes raw secrets, IPs, or line text.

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

function inspectConfigSecurity(text, filePath) {
  const findings = [];
  if (typeof text !== 'string' || !text || typeof filePath !== 'string') return findings;
  const base = filePath.split(/[\\/]/).pop().toLowerCase();
  const lines = stripInvisibleUnicode(text).split(/\r\n|\r|\n/);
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
          '전송 TLS 비활성화 또는 인증서 검증 우회 표식',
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

  if (base === 'postgresql.conf') {
    for (let i = 0; i < lines.length; i++) {
      const stripped = stripConfigComment(lines[i], false).trim();
      if (!stripped) continue;
      if (PG_CONF_SSL_OFF_RE.test(stripped)) {
        add(
          '36',
          i + 1,
          'postgresql.conf disables TLS (ssl = off); enable TLS with verified certificates.',
          '전송 TLS 비활성화 또는 인증서 검증 우회 표식',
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
    }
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

  if (/^(?:dockerfile(?:\.[\w-]+)?|(?:docker-)?compose(?:\.[\w-]+)*\.ya?ml)$/i.test(base)) {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/^\s*#/.test(line)) continue;
      const m = line.match(COMPOSE_ENV_KEY_RE);
      if (!m) continue;
      const val = extractSecretValue(m[2]);
      if (val && !PLACEHOLDER_SECRET_RE.test(val)) {
        add(
          '35',
          i + 1,
          'Hardcoded PostgreSQL password literal detected in container configuration; supply via runtime secrets or environment substitution.',
          '하드코딩된 DB 연결 문자열 또는 자격증명 리터럴 표식',
        );
      }
    }
  }

  return findings;
}

module.exports = { inspectConfigSecurity, stripConfigComment, extractSecretValue };
