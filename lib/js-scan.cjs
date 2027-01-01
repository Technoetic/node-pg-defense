'use strict';

const { isAboutText, parse, isParseLimit, tokensForReview } = require('./js-parse.cjs');
const { stripInvisibleUnicode } = require('./unicode.cjs');
const {
  classifySqlStatement,
  extractSqlFunctionCalls,
  isReportedCall,
  maskSqlStringLiterals,
  sqlTextDeclaresReadOnlySurface,
} = require('./sql-scan.cjs');

const PG_URI_CREDS_RE = /\bpostgres(?:ql)?:\/\/[^/\s:@'"]+?:([^/\s@'"]+)@[^/\s'"]+/i;
const PLACEHOLDER_SECRET_RE =
  /^(?:\$\{[^}]*\}|\$[A-Za-z_]\w*|<[^>]+>|%\w|\?|\*+|x+)$/i;
const WEAK_SSLMODE_RE = /[?&]sslmode=(?:disable|allow|prefer|no-verify)\b/i;
const DOWNGRADE_SSLMODE_RE = /[?&]sslmode=(?:require|verify-ca)\b/i;
// Decoded query values are compared with the same alternatives as the two patterns above.
const WEAK_SSLMODE_VALUE_RE = /^(?:disable|allow|prefer|no-verify)\b/i;
const DOWNGRADE_SSLMODE_VALUE_RE = /^(?:require|verify-ca)\b/i;
const PG_SCHEME_RE = /postgres(?:ql)?:\/\//i;
// Strings without a postgres scheme can only match the sslmode value rules, which need an exact
// lowercase sslmode key, so another driver's camelCase sslMode key does not pass this gate.
const SSLMODE_KEY_RE = /\bsslmode=/;
// Each piece is at most one URI or query fragment: whitespace and quotes end it.
const URI_TOKEN_SPLIT_RE = /[\s'"`]+/;
// Longer keys or values cannot decode to sslmode, ssl, 0 or no-verify; they stay undecoded.
const MAX_QUERY_PART_DECODE = 64;
// Sequelize has its own check (inspectSequelizeArgs): it does not hand its options to the driver.
const POOL_CTORS = new Set(['Pool', 'Client', 'Sql', 'Kysely', 'DataSource']);
// Sequelize v7 ships as @sequelize/core and passes a top-level ssl option to node-postgres;
// Sequelize v6 (the sequelize package) reads ssl only from dialectOptions.
const SEQUELIZE_V7_MODULE = '@sequelize/core';
const RAW_METHODS = new Set(['unsafe', 'raw']);
const RAW_RECEIVER_RE = /(?:sql|prisma|knex|drizzle|kysely|slonik)/i;
// Knex query-builder methods that take raw SQL text first and an optional bindings argument second.
const KNEX_RAW_METHODS = new Set([
  'fromRaw',
  'whereRaw',
  'orWhereRaw',
  'andWhereRaw',
  'havingRaw',
  'orHavingRaw',
  'joinRaw',
  'groupByRaw',
  'orderByRaw',
]);
// pg-promise query methods that take the query text first and an optional values argument second.
const PGP_QUERY_METHODS = new Set([
  'any',
  'one',
  'none',
  'many',
  'oneOrNone',
  'manyOrNone',
  'multi',
  'result',
]);
// The generic names (raw on any receiver, and the pg-promise names) also belong to jQuery,
// EventEmitter2, micromatch and IRC clients, so those rules need a SQL statement or clause
// keyword in the static text of the first argument. Bounded quantifiers only.
const SQL_KEYWORD_RE =
  /\b(?:select|insert|update|delete|with|create|alter|drop|truncate|grant|revoke|call|copy|explain|values|merge|from|where|join|order\s{1,32}by|group\s{1,32}by|returning|limit|into|set|reassign)\b/i;
// The keyword check reads at most this many characters of static text per call.
const MAX_SQL_STATIC_TEXT = 4096;
// A statement keyword cannot tell a database call from an event call: SQL fragments carry none
// and event names often do. The receiver's name can, so the generic rules need no keyword on a
// receiver named like a database handle (see isDbReceiver): one word of the name is in this list
// or ends in db (db, kdb, pgDb, userDB). The pg-promise README keeps its database object in db
// and opens transactions with db.tx; the Knex guide names its instances knex and pg and its
// transaction callbacks trx or transaction. database, pgp, conn, connection and txn are other
// usual spellings of the same handles. knex also covers call receivers such as Model.knex(); a
// receiver whose name contains knex gets the RAW_RECEIVER_RE message first.
const DB_RECEIVER_WORDS = new Set([
  'database',
  'pg',
  'pgp',
  'knex',
  'conn',
  'connection',
  'trx',
  'tx',
  'txn',
  'transaction',
]);
// The pg-promise README names the task and transaction context t, and task follows db.task. They
// count only for the pg-promise query methods, in lowercase, as the only word of the name (t1 and
// t2 also count, because digits separate words) of a receiver that is not a call: the context has
// no raw method, and t is also a usual name for a translation function and, in minified
// front-end code, for jQuery.
const PGP_CONTEXT_NAMES = new Set(['t', 'task']);
// Longer receiver names are not read.
const MAX_RECEIVER_NAME = 64;
// The words of an identifier: a run of capitals that no lowercase letter follows (DB in userDB,
// PG in PGPool), or one optional capital and the lowercase letters after it. Digits, _ and $
// separate words. The quantifiers are bounded by MAX_RECEIVER_NAME.
const NAME_WORD_RE = /[A-Z]{1,64}(?![a-z])|[A-Z]?[a-z]{1,64}/g;
// pg-promise formatting calls whose output is escaped SQL text (see isPgpFormattingCall).
const PGP_SAFE_HELPERS = new Set(['insert', 'update', 'values', 'sets']);
const PGP_SAFE_AS = new Set([
  'alias',
  'array',
  'bool',
  'buffer',
  'csv',
  'date',
  'format',
  'func',
  'json',
  'name',
  'number',
  'text',
]);
// as.* formatters whose second argument is a raw flag that skips escaping.
const PGP_AS_RAW_FLAG = new Set(['buffer', 'date', 'func', 'json', 'text']);
// Raw-text (^, :raw) and open-value (#, :value) filters in an as.format template skip quoting.
const PGP_UNQUOTED_FILTER_RE = /[\^#]|:(?:raw|value)\b/;
// The sslmode names that node-postgres and libpq use. node-postgres turns any other PGSSLMODE
// value into ssl=false.
const KNOWN_PGSSLMODES = new Set([
  'disable',
  'allow',
  'prefer',
  'require',
  'verify-ca',
  'verify-full',
  'no-verify',
]);
const ENV_ASSIGN_OPERATORS = new Set(['=', '||=', '??=']);
const ESCAPE_METHODS = new Set(['escapeLiteral', 'escapeIdentifier']);

const DETAIL_RAW_SQL = 'Raw SQL API 표식';
const DETAIL_TLS = '전송 TLS 비활성화 또는 인증서 검증 우회 표식';
// v0.22.0: ORM operator injection (controls 04/07), pg-protocol NUL connection
// values (control 36 watchlist) and Node permission model misuse (control 71).
const DETAIL_ORM = '쿼리 빌더 또는 ORM 호출 표식';
const DETAIL_PERMISSION = 'Node permission model 허용 범위 또는 오용 표식';
// v0.23.0: KNVD/Node/Knex/bounded-SQL controls.
const DETAIL_PAGE_LIMIT = '길이 또는 페이지 범위 표식';
// v0.24.0: server column-name prototype pollution, pooled transaction-local settings,
// stacked multi-statement queries (MCP/agent read-only escape) and validate-before-canonicalize.
const DETAIL_ROW_PROTOTYPE = 'DB 결과 행 프로토타입 오염 표식';
const DETAIL_TXN_LOCAL = '트랜잭션 블록 밖 set_config·SET LOCAL 표식';
const DETAIL_MULTI_STATEMENT = '다중 스테이트먼트 또는 스택 쿼리 탈출 표식';
const DETAIL_CANONICALIZE = 'URL·호스트명 정규화 전 검증 표식';
// v0.25.0: MCP read-only surface (L1 write-select, L3 allowlist), SET ROLE+pooling,
// DROP OWNED and auto-updatable view ON CONFLICT (sqlguard-bench / PG 18.6-18.7 CVEs).
const DETAIL_WRITE_SELECT = '쓰기형 SELECT 또는 읽기 전용 표면 우회 표식';
const DETAIL_READONLY_FUNCTION = '읽기 전용 표면 허용목록 밖 함수 호출 표식';
const DETAIL_ROLE_OWNERSHIP = 'DROP OWNED·REASSIGN OWNED 또는 SET ROLE 반납 경로 표식';
const REQUEST_ROOTS = new Set(['req', 'request']);
const REQUEST_INPUT_PROPS = new Set(['body', 'query', 'params']);
const CONNECTION_VALUE_KEYS = new Set(['user', 'database', 'host', 'password', 'application_name', 'options', 'replication']);
const PERMISSION_FS_ALL_RE = /--allow-fs-(?:read|write)=\*/;
const PERMISSION_CHILD_RE = /--allow-child-process\b/;
const PERMISSION_ADDONS_RE = /--allow-addons\b/;
const TS_OPERATOR_INJECTION_RE =
  /\b(?:where|data)\s*:\s*(?:\{\s*\.\.\.\s*)?(?:req|request)\.(?:body|query|params)\b/;
const SCHEMA_VALIDATOR_RECEIVERS = new Set(['z', 'zod', 'joi', 'Joi', 'yup', 'v', 'Type', 'valibot']);
const MSG_KNEX_ENU_DDL =
  'Knex .enu()/.enum() passes dynamic or quote-containing enum values; Knex <= 3.3.0 fails to escape single quotes in PostgreSQL enum DDL (CVE-2026-142190). Restrict enum values to static allowlisted literals without quotes and upgrade Knex.';
// v0.35.0 bounded linear-time rules: Sequelize dynamic dialectModulePath (CWE-94 / CVE-2026-155833 class),
// Knex .select() dynamic $select column-alias bypass (CVE-2026-162582), and MCP server DATABASE_URL without read-only role.
const SEQUELIZE_DYNAMIC_MODULE_PATH_RE =
  /\bdialectModulePath\s{0,16}:\s{0,16}(?:`[^`\r\n]{0,200}\$\{|(?!['"`]|(?:undefined|null|string|never|unknown|any)\b)[A-Za-z_$][\w$.[\]]{0,120})/;
const KNEX_DYNAMIC_SELECT_RE =
  /\.select\s{0,16}\(\s{0,16}(?:(?:req|request)\.(?:query|body|params)\b|[\w$.]{0,64}\.\$select\b|\$select\b)/;
const MCP_CONTEXT_RE = /\b(?:McpServer|mcpServers|@modelcontextprotocol\/sdk)\b/;
const MCP_RAW_DB_ENV_RE = /\b(?:DATABASE_URL|POSTGRES_URL|PGPASSWORD)\b/;
const MCP_READONLY_GUARD_RE =
  /(?:default_transaction_read_only|TRANSACTION\s+READ\s+ONLY|\bread_only\b|\breadonly[_-]?(?:role|user|db|url|pool|conn|client)\b|[?&]mode=ro\b)/i;
const MSG_SEQUELIZE_DIALECT_MODULE =
  'Sequelize dialectModulePath is set dynamically; untrusted or variable module paths allow arbitrary code execution via require() (CWE-94 / CVE-2026-155833 class). Omit dialectModulePath or bind a static module.';
const MSG_KNEX_DYNAMIC_SELECT =
  'Dynamic request input or $select is passed to .select(); Knex parses "col as alias" strings as SQL column aliases, bypassing field-protection hooks (CVE-2026-162582). Filter requested columns against a static allowlist.';
const MSG_MCP_DB_NO_READONLY =
  'MCP server configuration exposes DATABASE_URL/PGPASSWORD without a visible read-only role or default_transaction_read_only=on boundary; bind AI agent database sessions to a least-privilege read-only role (control 37).';
const TLS_CHECK_SERVER_IDENTITY_RE = /\bcheckServerIdentity\b/;
const TLS_SESSION_RESUME_RE = /\bsession\s*:|\bgetSession\s*\(|\bon\s*\(\s*['"]session['"]/;
const TLS_SECURE_CONN_RE = /['"]secureConnection['"]/;
const SOCKET_DESTROY_RE = /\.destroy\s*\(/;
const BLOCKLIST_RE = /\b(?:new\s+(?:net\.)?BlockList|blockList)\b/;
const WORKER_THREADS_RE = /\b(?:worker_threads|new\s+Worker\s*\()/;
const ADHOC_REQ_SQL_RE =
  /\.(?:query|unsafe|raw)\s*\(\s*(?:req|request)\.(?:body|query)\.(?:sql|query|statement)\b/;
const QUERY_BOUND_RE = /\b(?:LIMIT\s+\d|LIMIT\s+\$|maxRows|statement_timeout|rowLimit)\b/i;
// v0.33.0 (KISA KNVD 2026-12-09, CVE-2026-143938, CVSS 6.8): SNICallback + createSecureContext
// or server.addContext() with an empty ca list while requestCert: true is configured bypasses mTLS verification on unpatched Node.
const SNI_CALLBACK_RE = /\b(?:SNICallback|addContext)\b/;
const CREATE_SECURE_CTX_RE = /\b(?:createSecureContext|addContext)\s{0,16}\(/;
const REQUEST_CERT_TRUE_RE = /\brequestCert\s{0,16}:\s{0,16}true\b/;
const EMPTY_CA_OPT_RE = /\bca\s{0,16}:\s{0,16}(?:\[\s{0,16}\]|['"`]\s{0,16}['"`]|null\b|undefined\b)/;

// True for req.body / request.query / req.params member chains (one level).
function isRequestInput(node) {
  if (!node || node.type !== 'MemberExpression') return false;
  const prop = memberPropName(node);
  if (!REQUEST_INPUT_PROPS.has(prop)) return false;
  return node.object && node.object.type === 'Identifier' && REQUEST_ROOTS.has(node.object.name);
}

// True when a where/data value is a request object or an object spreading one:
// operator objects ({ not: ... }, { contains: ... }) then widen an equality
// check on a token/API key into a predicate (controls 04/07).
function isOperatorInjectionValue(node) {
  if (isRequestInput(node)) return true;
  if (!node || node.type !== 'ObjectExpression') return false;
  return node.properties.some(
    (prop) => prop.type === 'SpreadElement' && isRequestInput(prop.argument),
  );
}

// True for member chains rooted at req/request (req.body.user, request.query.db).
function isRequestRooted(node) {
  let current = node;
  for (let depth = 0; depth < 8 && current && current.type === 'MemberExpression'; depth++) {
    current = current.object;
  }
  return current && current.type === 'Identifier' && REQUEST_ROOTS.has(current.name);
}

// Node permission model misuse in spawn arguments or script strings (control 71):
// whole-filesystem grants, and child-process + addons together.
function inspectPermissionFlagLines(codeLines, addFinding) {
  let childLine = 0;
  let addonsLine = 0;
  for (let i = 0; i < codeLines.length; i++) {
    if (PERMISSION_FS_ALL_RE.test(codeLines[i])) {
      addFinding(
        '71',
        i + 1,
        'Node permission model grants --allow-fs-read=* or --allow-fs-write=*; whole-filesystem access removes the boundary. Scope it to the directories the process needs (control 71).',
        DETAIL_PERMISSION,
      );
    }
    if (!childLine && PERMISSION_CHILD_RE.test(codeLines[i])) childLine = i + 1;
    if (!addonsLine && PERMISSION_ADDONS_RE.test(codeLines[i])) addonsLine = i + 1;
  }
    if (childLine && addonsLine) {
    addFinding(
      '71',
      Math.max(childLine, addonsLine),
      'Node permission model allows both --allow-child-process and --allow-addons; together they let sandboxed code spawn processes and load native code, removing the boundary (control 71; boundary-bypass CVE-2026-143946 / CVE-2026-123873 class).',
      DETAIL_PERMISSION,
    );
  }
}

// v0.23.0: Shared linear-time JS/TS security rules (Node TLS CVE-2026-144277 / CVE-2026-144283,
// BlockList+Worker CVE-2026-143949, unbounded ad-hoc analytical SQL). The OpenTelemetry db.user leak
// (CVE-2026-104872) depends on the installed version, so lib/advisories.cjs reports it from package.json and lockfiles.
function inspectV023SecurityLines(codeLines, addFinding) {
  let checkServerIdLine = 0;
  let tlsSessionLine = 0;
  let secureConnLine = 0;
  let destroyLine = 0;
  let blockListLine = 0;
  let workerLine = 0;
  let adhocSqlLine = 0;
  let hasQueryBound = false;
  let sniCallbackLine = 0;
  let createSecureCtxLine = 0;
  let requestCertTrueLine = 0;
  let emptyCaLine = 0;

  for (let i = 0; i < codeLines.length; i++) {
    const lineText = codeLines[i];
    const line = i + 1;
    if (!checkServerIdLine && TLS_CHECK_SERVER_IDENTITY_RE.test(lineText)) checkServerIdLine = line;
    if (!tlsSessionLine && TLS_SESSION_RESUME_RE.test(lineText)) tlsSessionLine = line;
    if (!secureConnLine && TLS_SECURE_CONN_RE.test(lineText)) secureConnLine = line;
    if (!destroyLine && SOCKET_DESTROY_RE.test(lineText)) destroyLine = line;
    if (!blockListLine && BLOCKLIST_RE.test(lineText)) blockListLine = line;
    if (!workerLine && WORKER_THREADS_RE.test(lineText)) workerLine = line;
    if (!adhocSqlLine && ADHOC_REQ_SQL_RE.test(lineText)) adhocSqlLine = line;
    if (!hasQueryBound && QUERY_BOUND_RE.test(lineText)) hasQueryBound = true;
    if (!sniCallbackLine && SNI_CALLBACK_RE.test(lineText)) sniCallbackLine = line;
    if (!createSecureCtxLine && CREATE_SECURE_CTX_RE.test(lineText)) createSecureCtxLine = line;
    if (!requestCertTrueLine && REQUEST_CERT_TRUE_RE.test(lineText)) requestCertTrueLine = line;
    if (!emptyCaLine && EMPTY_CA_OPT_RE.test(lineText)) emptyCaLine = line;
  }

  if (sniCallbackLine && createSecureCtxLine && requestCertTrueLine && emptyCaLine) {
    addFinding(
      '36',
      Math.max(sniCallbackLine, createSecureCtxLine, emptyCaLine),
      'TLS SNICallback/addContext configures an empty ca list while requestCert: true is set; Node.js < 22.24.0 / 24.24.0 / 26.15.0 can bypass client certificate verification (CVE-2026-143938). Pass an explicit trusted CA bundle and upgrade Node.js.',
      DETAIL_TLS,
    );
  }

  if (checkServerIdLine && tlsSessionLine) {
    addFinding(
      '36',
      Math.max(checkServerIdLine, tlsSessionLine),
      'TLS session resumption combined with checkServerIdentity can bypass hostname validation on vulnerable Node.js runtimes (CVE-2026-144277); upgrade Node.js to >= 22.24.0 / 24.24.0 / 26.15.0 and verify peer identity on resumed sessions.',
      DETAIL_TLS,
    );
  }
  if (secureConnLine && destroyLine) {
    addFinding(
      '36',
      Math.max(secureConnLine, destroyLine),
      'Calling socket.destroy() inside a TLS secureConnection listener can allow HTTPS/HTTP/2 authorization bypass on vulnerable Node.js runtimes (CVE-2026-144283); upgrade Node.js to >= 22.24.0 / 24.24.0 / 26.15.0 and guard socket authorization state.',
      DETAIL_TLS,
    );
  }
  if (blockListLine && workerLine) {
    addFinding(
      '71',
      Math.max(blockListLine, workerLine),
      'net.BlockList rules do not automatically propagate into worker_threads Workers on vulnerable Node.js runtimes (CVE-2026-143949); re-apply network egress rules inside each worker and upgrade Node.js.',
      DETAIL_PERMISSION,
    );
  }
  if (adhocSqlLine && !hasQueryBound) {
    addFinding(
      '09',
      adhocSqlLine,
      'Ad-hoc request SQL execution has no visible LIMIT, maxRows, or statement_timeout cap; enforce explicit row limits, statement_timeout, and a read-only database role for analytical queries.',
      DETAIL_PAGE_LIMIT,
    );
  }
}

function isStaticSafeKnexEnumTokens(argTokens) {
  if (!argTokens || argTokens.length < 2) return false;
  if (argTokens[0].type.label !== '[' || argTokens[argTokens.length - 1].type.label !== ']') return false;
  const inner = argTokens.slice(1, -1);
  if (inner.length === 0) return true;
  let expectString = true;
  for (let k = 0; k < inner.length; k++) {
    const tok = inner[k];
    if (expectString) {
      if (tok.type.label !== 'string' || typeof tok.value !== 'string' || tok.value.includes("'")) {
        return false;
      }
      expectString = false;
    } else {
      if (tok.type.label !== ',') return false;
      expectString = true;
    }
  }
  return true;
}

// Token-based multiline-safe Knex .enu()/.enum() scanner for TS fallback (JS/TS parity for CVE-2026-142190).
function inspectTsKnexEnu(cleanText, addFinding) {
  const toks = [...tokensForReview(cleanText)];
  for (let i = 0; i + 2 < toks.length; i++) {
    if (toks[i].type.label !== '.') continue;
    const methodTok = toks[i + 1];
    if (methodTok.type.label !== 'name' || (methodTok.value !== 'enu' && methodTok.value !== 'enum')) continue;
    if (toks[i + 2].type.label !== '(') continue;
    const recvTok = i > 0 ? toks[i - 1] : null;
    if (recvTok && recvTok.type.label === 'name' && SCHEMA_VALIDATOR_RECEIVERS.has(recvTok.value)) continue;

    const args = [];
    let current = [];
    let depth = 0;
    let closed = false;
    for (let j = i + 3; j < toks.length; j++) {
      const t = toks[j];
      const lbl = t.type.label;
      if (lbl === '(' || lbl === '[' || lbl === '{' || lbl === '${') {
        depth++;
        current.push(t);
      } else if (lbl === ')' || lbl === ']' || lbl === '}') {
        if (depth === 0 && lbl === ')') {
          if (current.length > 0 || args.length > 0) args.push(current);
          closed = true;
          break;
        }
        if (depth > 0) depth--;
        current.push(t);
      } else if (lbl === ',' && depth === 0) {
        args.push(current);
        current = [];
      } else {
        current.push(t);
      }
    }
    if (!closed || args.length < 2) continue;
    const arg0 = args[0];
    if (!arg0 || arg0.length === 0) continue;
    if (arg0[0].type.label === '[' || arg0[0].type.label === '{') continue;
    if (!isStaticSafeKnexEnumTokens(args[1])) {
      const line = methodTok.loc ? methodTok.loc.start.line : 1;
      addFinding('06', line, MSG_KNEX_ENU_DDL, DETAIL_RAW_SQL);
    }
  }
}

function isStaticSafeKnexEnumArray(node) {
  if (!node || node.type !== 'ArrayExpression') return false;
  for (const el of node.elements) {
    if (!el || el.type !== 'Literal' || typeof el.value !== 'string') return false;
    if (el.value.includes("'")) return false;
  }
  return true;
}
const MSG_RAW_CALL =
  'Raw or unsafe SQL boundary call detected; verify static structure and separate bound values.';
const MSG_ESCAPING =
  'Client-side SQL escaping helper detected; prefer server-side parameter binding and verify UTF-8 encoding safety (CVE-2025-1094 class).';
const MSG_IDENTIFIER_BUILDER =
  'Dynamic SQL identifier builder detected; map user input to an explicit allowlist and confirm patched ORM version (CVE-2026-39356 class).';
const MSG_RAW_DYNAMIC =
  'Raw SQL text is built from template expressions or string concatenation without a bindings argument; pass values through bindings (Knex ? for values, ?? for identifiers) instead of splicing them into the SQL text.';
const MSG_RAW_DYNAMIC_WITH_BINDINGS =
  'Raw SQL text is assembled from template expressions or string concatenation next to a bindings argument; confirm that only fixed SQL fragments or generated ? placeholders are concatenated.';
const MSG_PGP_DYNAMIC =
  'pg-promise query text is built from template expressions or string concatenation without a values argument; use $1 or named formatting placeholders with a values argument instead.';
const MSG_PGP_DYNAMIC_WITH_VALUES =
  'pg-promise query text is built from template expressions or string concatenation next to a values argument; JavaScript splices that text in before pg-promise formats the query, so the values argument does not escape it. Move every dynamic part into $1 or named placeholders, :name for identifiers.';
const MSG_SSLMODE_KEY_CASE =
  'node-postgres matches connection URI query keys case-sensitively and ignores this non-lowercase sslmode key, so TLS stays at its default (off) unless ssl or PGSSLMODE sets it elsewhere; write the key as lowercase sslmode=verify-full.';
const MSG_URI_SSL_ZERO =
  'Connection URI ssl=0 makes node-postgres connect without TLS and overrides PGSSLMODE; remove it and specify sslmode=verify-full.';
const MSG_URI_SSL_NO_VERIFY =
  'Connection URI ssl=no-verify makes node-postgres skip server certificate verification; specify sslmode=verify-full with a trusted CA.';
const MSG_ENV_SSLMODE_OFF =
  'PGSSLMODE set to disable or allow in code is an explicit TLS-off switch: wherever the connection config leaves ssl unset, node-postgres connects without TLS, the same as its default ssl=false; set PGSSLMODE=verify-full instead.';
const MSG_ENV_SSLMODE_NO_VERIFY =
  'PGSSLMODE=no-verify set in code makes node-postgres skip server certificate verification wherever the connection config leaves ssl unset; set PGSSLMODE=verify-full with a trusted CA instead.';
const MSG_ENV_SSLMODE_CASE =
  'node-postgres matches PGSSLMODE values case-sensitively and ignores this non-lowercase value, so TLS stays at its default (off) wherever the connection config leaves ssl unset; use a lowercase value such as verify-full.';
const MSG_ENV_SSLMODE_UNKNOWN =
  'PGSSLMODE set in code to a value other than disable, allow, prefer, require, verify-ca, verify-full or no-verify is not recognized by node-postgres, which falls back to its default ssl=false wherever the connection config leaves ssl unset; set PGSSLMODE=verify-full instead.';
const MSG_SSL_FALSE =
  'ssl: false explicitly disables TLS for this database connection and, in node-postgres, overrides an environment-level PGSSLMODE=require; configure ssl with certificate verification instead.';
const MSG_HOST_NUL =
  'Database hostname contains an embedded NUL byte; Node.js DNS resolution can truncate NUL-containing hostnames (CVE-2026-105482). Use a canonical ASCII hostname or IP address.';
const MSG_HOST_FULLWIDTH_IP =
  'Database hostname contains fullwidth Unicode digits or dots; non-canonical fullwidth IPv4 literals can bypass Node.js TLS hostname verification (CVE-2026-105483). Use canonical ASCII dotted-decimal IPv4 or a DNS hostname.';
const MSG_HOST_NONCANONICAL_IP =
  'Database host uses a non-canonical (octal, hexadecimal, or shorthand) IPv4 literal; loose IPv4 parsing can bypass Node.js TLS checkServerIdentity validation (CVE-2026-106069 / CVE-2026-106072). Use canonical dotted-decimal IPv4 or a DNS hostname.';
const MSG_HOST_BRACKETED_IPV6 =
  'Database host option uses a bracketed IPv6 literal; Node.js < 22.24.0 / 24.24.0 / 26.15.0 can misclassify bracketed IPv6 literals during TLS hostname verification (CVE-2026-143943). Pass an unbracketed IPv6 address or DNS hostname.';
const BRACKETED_IPV6_HOST_RE = /^\[[0-9a-f:.]{2,45}(?:%(?:25)?[A-Za-z0-9_.-]{1,32})?\]$/i;
const PG_URI_HOST_RE = /\bpostgres(?:ql)?:\/\/(?:[^/\s@?#"'`;,)]{1,512}@)?(\[[^\]]{1,128}\]|[^/\s:?#"'`;,)]{1,256})/gi;
const FULLWIDTH_IP_RE = /[\uFF10-\uFF19\uFF0E]/;
const CANONICAL_IPV4_RE = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/;
const LOOSE_NUMERIC_IPV4_RE =
  /^(?:0x[0-9a-f]{1,64}|\d{1,64})(?:\.(?:0x[0-9a-f]{1,64}|\d{1,64})){0,3}\.?$/i;
const RAW_JS_NUL_ESCAPE_RE = /(?:^|[^\\])(?:\\\\)*\\(?:u0000|u\{0+\}|x00|0(?![0-7]))/i;
const TS_POOL_HOST_RE =
  /\b(?:new\s+(?:[\w$]{1,64}\.)?(?:Pool|Client|Sql|Kysely|Sequelize|DataSource)\s*\(|(?:createPool|postgres|knex|pgPromise|pgp)\s*\()[^;\n]{0,200}\bhost\s*:\s*['"`]([^'"`\r\n]{1,256})['"`]/;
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
      const ast = parse(text, {
        ecmaVersion: 'latest',
        sourceType,
        locations: true,
        allowReturnOutsideFunction: true,
        allowHashBang: true,
        onComment: comments,
      });
      return { ast, comments };
    } catch (error) {
      // A limit or the stack ended the parse without a verdict on the syntax. The text is not
      // read the other way then: a file can read differently as a module and as a script, and
      // the script reading may be one it never runs under.
      if (isParseLimit(error)) return null;
      if (!isAboutText(error)) throw error;
      // Otherwise try script mode, or fall back cleanly for TypeScript / partial files.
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

function isRequireOf(node, moduleName) {
  return (
    !!node &&
    node.type === 'CallExpression' &&
    node.callee.type === 'Identifier' &&
    node.callee.name === 'require' &&
    node.arguments.length === 1 &&
    node.arguments[0].type === 'Literal' &&
    node.arguments[0].value === moduleName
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

// Percent-decodes one query key or value the way URLSearchParams does ('+' is a space).
// Malformed escapes keep the raw text instead of throwing.
function decodeQueryPart(raw) {
  if (raw.length > MAX_QUERY_PART_DECODE || (!raw.includes('%') && !raw.includes('+'))) return raw;
  try {
    return decodeURIComponent(raw.replace(/\+/g, ' '));
  } catch {
    return raw;
  }
}

// Collects key=value pairs that start after '?' or '&' in one token, the same boundaries the
// [?&]sslmode= patterns use. A value ends at the next '?', '&' or '#'. One linear pass: every
// character is read by at most one key or value scan.
function queryParams(token) {
  const params = [];
  const n = token.length;
  let i = 0;
  while (i < n) {
    const c = token[i];
    if (c !== '?' && c !== '&') {
      i++;
      continue;
    }
    let j = i + 1;
    while (j < n && token[j] !== '=' && token[j] !== '?' && token[j] !== '&' && token[j] !== '#') j++;
    if (j >= n || token[j] !== '=') {
      i = j;
      continue;
    }
    let k = j + 1;
    while (k < n && token[k] !== '?' && token[k] !== '&' && token[k] !== '#') k++;
    params.push({
      key: decodeQueryPart(token.slice(i + 1, j)),
      value: decodeQueryPart(token.slice(j + 1, k)),
    });
    i = k;
  }
  return params;
}

// Summarizes the TLS-related query parameters of every URI or query fragment in a string,
// following node-postgres (pg-connection-string) semantics: keys and values are matched
// case-sensitively after percent-decoding, sslmode, sslcert, sslkey or sslrootcert replace an
// ssl=... value with a TLS object, sslnegotiation=direct turns TLS on when nothing else in the
// URI sets ssl, and the last ssl and sslnegotiation values win.
function tlsQuerySummary(text) {
  const summary = {
    weak: false,
    downgrade: false,
    libpqCompat: false,
    keyCase: false,
    sslZero: false,
    sslNoVerify: false,
    setsTls: false,
  };
  for (const token of text.split(URI_TOKEN_SPLIT_RE)) {
    if (!token.includes('?') && !token.includes('&')) continue;
    const params = queryParams(token);
    if (!params.length) continue;
    let exactSslmode = false;
    let tlsObject = false;
    let sslValue = null;
    let caseVariantKey = false;
    let negotiation = null;
    for (const { key, value } of params) {
      if (key === 'sslmode') {
        exactSslmode = true;
        if (value) tlsObject = true;
        // Values keep the earlier case-insensitive match: DISABLE is a harmless over-match.
        if (WEAK_SSLMODE_VALUE_RE.test(value)) summary.weak = true;
        else if (DOWNGRADE_SSLMODE_VALUE_RE.test(value)) summary.downgrade = true;
      } else if (key === 'ssl') {
        sslValue = value;
      } else if (key === 'sslcert' || key === 'sslkey' || key === 'sslrootcert') {
        if (value) tlsObject = true;
      } else if (key === 'uselibpqcompat') {
        if (value === 'true') summary.libpqCompat = true;
      } else if (key === 'sslnegotiation') {
        negotiation = value;
      } else if (key.length === 7 && key.toLowerCase() === 'sslmode') {
        caseVariantKey = true;
      }
    }
    const directNegotiation = negotiation === 'direct';
    // node-postgres merges these URI settings over the options object, replacing its ssl value.
    if (tlsObject || sslValue !== null || directNegotiation) summary.setsTls = true;
    // Other drivers' URLs also use ssl=0, ssl=no-verify and camelCase sslMode keys, so these
    // node-postgres rules count only tokens that carry a postgres:// or postgresql:// scheme.
    if ((caseVariantKey || sslValue !== null) && PG_SCHEME_RE.test(token)) {
      if (caseVariantKey && !exactSslmode && sslValue === null && !tlsObject && !directNegotiation) {
        summary.keyCase = true;
      }
      if (sslValue !== null && !tlsObject) {
        if (sslValue === '0') summary.sslZero = true;
        else if (sslValue === 'no-verify') summary.sslNoVerify = true;
      }
    }
  }
  return summary;
}

function inspectHostLiteral(rawHost, line, addFinding, { rawJsLiteral = false, fromUri = false } = {}) {
  if (typeof rawHost !== 'string' || !rawHost || rawHost.length > 256) return;
  const host = rawHost.trim();
  if (!host) return;
  if (host.includes('\0') || /%00/i.test(host) || (rawJsLiteral && RAW_JS_NUL_ESCAPE_RE.test(host))) {
    addFinding('36', line, MSG_HOST_NUL, DETAIL_TLS);
    return;
  }
  if (!fromUri && host.includes(':') && BRACKETED_IPV6_HOST_RE.test(host)) {
    addFinding('36', line, MSG_HOST_BRACKETED_IPV6, DETAIL_TLS);
    return;
  }
  if (FULLWIDTH_IP_RE.test(host)) {
    addFinding('36', line, MSG_HOST_FULLWIDTH_IP, DETAIL_TLS);
    return;
  }
  if (LOOSE_NUMERIC_IPV4_RE.test(host)) {
    const isCanonical =
      CANONICAL_IPV4_RE.test(host) && host.split('.').every((octet) => Number(octet) <= 255);
    if (!isCanonical) {
      addFinding('36', line, MSG_HOST_NONCANONICAL_IP, DETAIL_TLS);
    }
  }
}

function inspectUriString(val, line, addFinding, opts) {
  if (typeof val !== 'string' || !val) return;
  if (hasEmbeddedPgPassword(val)) {
    addFinding(
      '35',
      line,
      'Hardcoded PostgreSQL connection URI with embedded credentials detected; remove inline secrets from source code.',
      '하드코딩된 DB 연결 문자열 또는 자격증명 리터럴 표식',
    );
  }
  if (PG_SCHEME_RE.test(val)) {
    for (const hm of val.matchAll(PG_URI_HOST_RE)) {
      if (hm[1]) inspectHostLiteral(hm[1], line, addFinding, { ...opts, fromUri: true });
    }
  }
  if (!PG_SCHEME_RE.test(val) && !SSLMODE_KEY_RE.test(val)) return;
  const tls = tlsQuerySummary(val);
  if (tls.weak) {
    addFinding(
      '36',
      line,
      'Weak or disabled PostgreSQL sslmode detected in connection URI; require sslmode=verify-full.',
      DETAIL_TLS,
    );
  } else if (tls.downgrade) {
    if (tls.libpqCompat) {
      addFinding(
        '36',
        line,
        'uselibpqcompat=true with sslmode=require or verify-ca actively disables full certificate/hostname verification; specify sslmode=verify-full.',
        DETAIL_TLS,
      );
    } else {
      addFinding(
        '36',
        line,
        'PostgreSQL sslmode=require or verify-ca will weaken to libpq semantics in pg v9 / pg-connection-string v3; specify sslmode=verify-full explicitly.',
        DETAIL_TLS,
      );
    }
  }
  if (tls.keyCase) addFinding('36', line, MSG_SSLMODE_KEY_CASE, DETAIL_TLS);
  if (tls.sslZero) addFinding('36', line, MSG_URI_SSL_ZERO, DETAIL_TLS);
  if (tls.sslNoVerify) addFinding('36', line, MSG_URI_SSL_NO_VERIFY, DETAIL_TLS);
}

function fixedStringValue(node) {
  if (!node) return null;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0 && node.quasis.length === 1) {
    const cooked = node.quasis[0].value.cooked;
    return typeof cooked === 'string' ? cooked : null;
  }
  return null;
}

// node-postgres reads PGSSLMODE with a case-sensitive switch: disable and allow give ssl=false,
// no-verify turns certificate checks off, and any unrecognized value (a non-lowercase spelling,
// or a typo such as verify_full) falls back to ssl=false.
function inspectPgSslModeValue(value, line, addFinding) {
  if (value === 'disable' || value === 'allow') {
    addFinding('36', line, MSG_ENV_SSLMODE_OFF, DETAIL_TLS);
  } else if (value === 'no-verify') {
    addFinding('36', line, MSG_ENV_SSLMODE_NO_VERIFY, DETAIL_TLS);
  } else if (value !== value.toLowerCase()) {
    addFinding('36', line, MSG_ENV_SSLMODE_CASE, DETAIL_TLS);
  } else if (!KNOWN_PGSSLMODES.has(value)) {
    addFinding('36', line, MSG_ENV_SSLMODE_UNKNOWN, DETAIL_TLS);
  }
}

// A string literal, or a template literal with each expression replaced by a ${expr} marker.
function inspectableString(node) {
  if (node && node.type === 'Literal' && typeof node.value === 'string') return node.value;
  return templateToInspectableString(node);
}

// sslFalseAt names where a literal ssl: false reaches node-postgres: 'self' checks this object
// (node-postgres style options), 'connection' only nested connection objects (knex) and
// 'dialectOptions' only a nested dialectOptions object (Sequelize v6); null checks none.
// outerUriSetsTls is true when a connection URI passed next to this object sets TLS, because the
// driver merges that URI over these options.
function inspectConnectionObject(
  objNode,
  addFinding,
  depth = 0,
  sslFalseAt = null,
  outerUriSetsTls = false,
) {
  if (!objNode || objNode.type !== 'ObjectExpression' || depth >= MAX_CONN_OBJ_DEPTH) return;
  let sslFalseLine = 0;
  let uriSetsTls = outerUriSetsTls;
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
    } else if (key === 'host') {
      const hostVal = fixedStringValue(prop.value);
      if (hostVal !== null) inspectHostLiteral(hostVal, line, addFinding);
    } else if (key === 'connectionString' || key === 'url' || key === 'uri') {
      const str = inspectableString(prop.value);
      if (str) {
        inspectUriString(str, line, addFinding);
        // node-postgres merges the parsed connection string over the options object.
        if (tlsQuerySummary(str).setsTls) uriSetsTls = true;
      }
    } else if (key === 'connection' && prop.value.type === 'ObjectExpression') {
      inspectConnectionObject(
        prop.value,
        addFinding,
        depth + 1,
        sslFalseAt === 'connection' ? 'self' : null,
      );
    } else if (
      key === 'dialectOptions' &&
      sslFalseAt === 'dialectOptions' &&
      prop.value.type === 'ObjectExpression'
    ) {
      // Sequelize ignores URI keys on its own options object; only a URI argument is merged
      // over dialectOptions.
      inspectConnectionObject(prop.value, addFinding, depth + 1, 'self', outerUriSetsTls);
    } else if (
      key === 'ssl' &&
      sslFalseAt === 'self' &&
      prop.value.type === 'Literal' &&
      prop.value.value === false
    ) {
      sslFalseLine = line;
    }
  }
  if (sslFalseLine && !uriSetsTls) addFinding('36', sslFalseLine, MSG_SSL_FALSE, DETAIL_TLS);
}

// Sequelize v6 (the sequelize package) hands node-postgres only dialectOptions.ssl: its PostgreSQL
// connection manager picks ssl from dialectOptions, so a top-level ssl option never reaches the
// driver. The options object is the only argument, the second after a connection URI (Sequelize
// merges the URI's TLS settings over dialectOptions, so a URI that sets TLS wins) or the fourth
// after database, username and password. Sequelize v7 (@sequelize/core) takes one options object
// and passes its top-level ssl to node-postgres, so a module that imports it gets the pool check.
function inspectSequelizeArgs(args, addFinding, sequelizeV7) {
  const first = args[0];
  if (first && first.type === 'ObjectExpression') {
    inspectConnectionObject(first, addFinding, 0, sequelizeV7 ? 'self' : 'dialectOptions');
  } else if (args.length === 2) {
    const uri = inspectableString(first);
    const uriSetsTls = !!uri && tlsQuerySummary(uri).setsTls;
    inspectConnectionObject(args[1], addFinding, 0, 'dialectOptions', uriSetsTls);
  } else if (args.length >= 4) {
    inspectConnectionObject(args[3], addFinding, 0, 'dialectOptions');
  }
}

// require('@sequelize/core') or import('@sequelize/core'), also behind await or a member access.
function isSequelizeV7Load(node) {
  let n = node;
  for (let i = 0; n && i < MAX_CONN_OBJ_DEPTH; i++) {
    if (n.type === 'MemberExpression') n = n.object;
    else if (n.type === 'AwaitExpression') n = n.argument;
    else break;
  }
  if (!n) return false;
  if (isRequireOf(n, SEQUELIZE_V7_MODULE)) return true;
  return (
    n.type === 'ImportExpression' &&
    n.source.type === 'Literal' &&
    n.source.value === SEQUELIZE_V7_MODULE
  );
}

// True when a top-level import declaration or variable declaration loads Sequelize v7.
function importsSequelizeV7(program) {
  for (const stmt of program.body) {
    if (stmt.type === 'ImportDeclaration') {
      if (stmt.source && stmt.source.value === SEQUELIZE_V7_MODULE) return true;
    } else if (stmt.type === 'VariableDeclaration') {
      for (const decl of stmt.declarations) {
        if (isSequelizeV7Load(decl.init)) return true;
      }
    }
  }
  return false;
}

// A template literal with at least one expression, or a + chain with an operand that is not a
// literal. Explicit stack: no recursion on long concatenations; it stops at the first dynamic part.
function isDynamicSqlText(node) {
  if (!node) return false;
  if (node.type === 'TemplateLiteral') return node.expressions.length > 0;
  if (node.type !== 'BinaryExpression' || node.operator !== '+') return false;
  const stack = [node];
  while (stack.length) {
    const part = stack.pop();
    if (part.type === 'BinaryExpression' && part.operator === '+') {
      stack.push(part.left, part.right);
    } else if (part.type === 'TemplateLiteral') {
      if (part.expressions.length) return true;
    } else if (part.type !== 'Literal') {
      return true;
    }
  }
  return false;
}

// pgp, or a member that ends in .pgp such as this.pgp or db.$config.pgp.
function isPgpRoot(node) {
  return (node.type === 'Identifier' && node.name === 'pgp') || memberPropName(node) === 'pgp';
}

// pg-promise formatting calls whose output is escaped SQL text: helpers.insert, update, values and
// sets, and the as.* formatters, called through pgp (pgp.helpers.update) or a destructured
// helpers or as binding. Not counted: as.value (an open value without quotes), helpers.concat
// (raw query strings), a raw flag, and as.format unless its template is a fixed string without
// raw (^, :raw) or open-value (#, :value) filters.
function isPgpFormattingCall(node) {
  if (node.type !== 'CallExpression' || node.callee.type !== 'MemberExpression') return false;
  const method = memberPropName(node.callee);
  const ns = node.callee.object;
  const nsName =
    ns.type === 'Identifier'
      ? ns.name
      : ns.type === 'MemberExpression' && isPgpRoot(ns.object)
        ? memberPropName(ns)
        : null;
  if (nsName === 'helpers') return PGP_SAFE_HELPERS.has(method);
  if (nsName !== 'as' || !PGP_SAFE_AS.has(method)) return false;
  if (method === 'format') {
    const template = fixedStringValue(node.arguments[0]);
    return template !== null && !PGP_UNQUOTED_FILTER_RE.test(template);
  }
  if (PGP_AS_RAW_FLAG.has(method)) {
    const raw = node.arguments[1];
    return !raw || (raw.type === 'Literal' && raw.value === false);
  }
  return true;
}

// The name an expression goes by: an identifier, or the last property of a member chain (this.db,
// ctx.state.db, this.#db).
function receiverName(node) {
  if (node.type === 'Identifier') return node.name;
  if (node.type !== 'MemberExpression') return null;
  if (node.property.type === 'PrivateIdentifier') return node.property.name;
  return memberPropName(node);
}

// True when the receiver of a method call is named like a database handle: one word of its name
// is in DB_RECEIVER_WORDS or ends in db. A call receiver goes by the function it calls (getDb(),
// Model.knex(), pgp(cn)), and an await in front of the receiver is skipped. Words are compared in
// lowercase, so feedback, sandbox, cardBody and dblclick do not match. pgpContext also accepts
// PGP_CONTEXT_NAMES. A name that starts with $ is a jQuery object by convention ($el, $(...)) and
// never matches. The name is at most MAX_RECEIVER_NAME characters and is read once.
function isDbReceiver(node, pgpContext) {
  const target = node.type === 'AwaitExpression' ? node.argument : node;
  const isCall = target.type === 'CallExpression';
  const name = receiverName(isCall ? target.callee : target);
  if (!name || name.length > MAX_RECEIVER_NAME || name[0] === '$') return false;
  const words = name.match(NAME_WORD_RE);
  if (!words) return false;
  if (pgpContext && !isCall && words.length === 1 && PGP_CONTEXT_NAMES.has(words[0])) return true;
  return words.some((w) => {
    const word = w.toLowerCase();
    return word.endsWith('db') || DB_RECEIVER_WORDS.has(word);
  });
}

// Like isDynamicSqlText, and the static text (template quasis and string literal operands, read
// left to right, at most MAX_SQL_STATIC_TEXT characters in all) must hold a SQL keyword, unless
// dbReceiver says that the call is made on a database handle: there dynamic text is enough.
// pgpFormatted counts pg-promise formatting calls as static operands. One pass with an explicit
// stack; each piece is tested once, and the pass stops as soon as the answer is known.
function isDynamicSqlLikeText(node, pgpFormatted, dbReceiver) {
  if (!node) return false;
  const isChain = node.type === 'BinaryExpression' && node.operator === '+';
  if (node.type !== 'TemplateLiteral' && !isChain) return false;
  let dynamic = false;
  let sqlLike = dbReceiver;
  let budget = MAX_SQL_STATIC_TEXT;
  const readStatic = (text) => {
    if (sqlLike || budget <= 0 || typeof text !== 'string' || !text) return;
    const piece = text.length > budget ? text.slice(0, budget) : text;
    budget -= piece.length;
    if (SQL_KEYWORD_RE.test(piece)) sqlLike = true;
  };
  const isDynamicOperand = (part) => !(pgpFormatted && isPgpFormattingCall(part));
  const stack = [node];
  while (stack.length) {
    const part = stack.pop();
    if (part.type === 'BinaryExpression' && part.operator === '+') {
      stack.push(part.right, part.left);
      continue;
    }
    if (part.type === 'TemplateLiteral') {
      if (!dynamic) dynamic = part.expressions.some(isDynamicOperand);
      for (const quasi of part.quasis) {
        if (sqlLike || budget <= 0) break;
        readStatic(quasi.value.cooked ?? quasi.value.raw);
      }
    } else if (part.type === 'Literal') {
      readStatic(part.value);
    } else if (!dynamic) {
      dynamic = isDynamicOperand(part);
    }
    if (dynamic && sqlLike) return true;
    if (!sqlLike && budget <= 0) return false;
  }
  return false;
}

// Knex raw-SQL methods and pg-promise query methods whose first argument splices dynamic text.
// The Knex *Raw names are distinctive and keep the plain check. The generic names (raw on any
// receiver except String, and the pg-promise names) also belong to jQuery, EventEmitter2,
// micromatch and IRC clients, so their static text must also look like SQL, unless the receiver
// is named like a database handle (isDbReceiver): a fragment such as an ORDER BY operand or a
// condition appended to a base query has no keyword of its own. A bindings argument
// turns the Knex case into a review marker because Knex documents a safe idiom that concatenates
// generated ? placeholders. pg-promise formats the whole text only after JavaScript has spliced
// it: the values argument does not escape the spliced parts. Without a values argument the text
// is sent unchanged, so output of pg-promise's own formatting helpers counts as static there;
// with one, that output is formatted a second time and stays dynamic.
function inspectDynamicSqlCall(node, mName, callee, objName, addFinding) {
  const line =
    callee.property && callee.property.loc ? callee.property.loc.start.line : node.loc.start.line;
  const text = node.arguments[0];
  const knexRaw = KNEX_RAW_METHODS.has(mName);
  if (knexRaw || (mName === 'raw' && objName !== 'String')) {
    const dynamic = knexRaw
      ? isDynamicSqlText(text)
      : isDynamicSqlLikeText(text, false, isDbReceiver(callee.object, false));
    if (!dynamic) return;
    addFinding(
      '06',
      line,
      node.arguments.length > 1 ? MSG_RAW_DYNAMIC_WITH_BINDINGS : MSG_RAW_DYNAMIC,
      DETAIL_RAW_SQL,
    );
  } else if (PGP_QUERY_METHODS.has(mName)) {
    // An explicit undefined, as in db.result(text, undefined, cb), is no values argument.
    const values = node.arguments[1];
    const withValues = !!values && !(values.type === 'Identifier' && values.name === 'undefined');
    if (!isDynamicSqlLikeText(text, !withValues, isDbReceiver(callee.object, true))) return;
    addFinding(
      '06',
      line,
      withValues ? MSG_PGP_DYNAMIC_WITH_VALUES : MSG_PGP_DYNAMIC,
      DETAIL_RAW_SQL,
    );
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
// process.env.PGSSLMODE = 'value' (also ||= and ??=); comparisons such as === are not assignments.
const TS_PGSSLMODE_RE =
  /\bprocess\.env(?:\.PGSSLMODE\b|\[\s*['"`]PGSSLMODE['"`]\s*\])\s*(?:\|\||\?\?)?=(?!=)\s*(['"`])([^'"`\r\n]{0,32})\1/;
// A literal ssl: false in pool constructor options written on the same line.
const TS_POOL_SSL_FALSE_RE =
  /\bnew\s+(?:Pool|Client|Sql|Kysely|DataSource)\s*\([^;\n]{0,200}\bssl\s*:\s*false\b/;
// Sequelize on the same line: v6 reads ssl only from dialectOptions (no nested braces before it),
// v7 (@sequelize/core) from its top-level options.
const TS_SEQUELIZE_DIALECT_SSL_FALSE_RE =
  /\bnew\s{1,16}Sequelize\s{0,16}\([^;\n]{0,200}\bdialectOptions\s{0,16}:\s{0,16}\{[^{};\n]{0,200}\bssl\s{0,16}:\s{0,16}false\b/;
const TS_SEQUELIZE_SSL_FALSE_RE =
  /\bnew\s{1,16}Sequelize\s{0,16}\([^;\n]{0,200}\bssl\s{0,16}:\s{0,16}false\b/;
const TS_SEQUELIZE_V7_RE =
  /\bfrom\s{0,16}['"]@sequelize\/core['"]|\b(?:require|import)\s{0,16}\(\s{0,16}['"`]@sequelize\/core['"`]/;

// A direct options literal is normal JavaScript even when its enclosing function has type
// annotations. Return the property line only when this object sets ssl to literal false
// and no connection URI or unknown option could override it.
function fallbackPoolSslLine(objectText) {
  let object;
  try {
    object = parse('(' + objectText + ')', {
      ecmaVersion: 'latest', sourceType: 'module', locations: true,
    }).body[0].expression;
  } catch (error) {
    if (error instanceof SyntaxError || error instanceof RangeError) return 0;
    throw error;
  }
  if (object.type !== 'ObjectExpression') return 0;
  let sslLine = 0;
  for (const prop of object.properties) {
    if (prop.type !== 'Property' || prop.computed || prop.kind !== 'init') return 0;
    const key = propKeyName(prop);
    if (key === 'ssl') {
      sslLine = prop.value.type === 'Literal' && prop.value.value === false ? prop.loc.start.line : 0;
    } else if (key === 'connectionString' || key === 'url' || key === 'uri') {
      const value = fixedStringValue(prop.value);
      if (value === null || tlsQuerySummary(value).setsTls) return 0;
    }
  }
  return sslLine;
}

// Review marker for a bare new Pool or new Client; the binding's origin still needs review.
// Parse non-overlapping option objects of at most 512 tokens. Strings, comments and
// regex literals cannot introduce a constructor token. Complex TS stays on manual review.
function multilineTsPoolSslLines(text) {
  const lines = new Set();
  if (!text.includes('ssl') || !text.includes('new') || !/\b(?:Pool|Client)\b/.test(text)) return lines;
  let previous, beforePrevious, thirdLast;
  let start = null;
  let constructorLine = 0;
  let close = null;
  let depth = 0;
  let optionTokens = 0;
  for (const token of tokensForReview(text)) {
    const label = token.type.label;
    if (start) {
      if (close) {
        if ((label === ')' || label === ',') && constructorLine < close.loc.end.line) {
          const relativeLine = fallbackPoolSslLine(text.slice(start.start, close.end));
          const propertyLine = start.loc.start.line + relativeLine - 1;
          if (relativeLine && propertyLine > constructorLine) lines.add(propertyLine);
        }
        start = null;
      } else if (++optionTokens > 512) {
        start = null;
      } else if (label === '{' || label === '${') {
        depth++;
      } else if (label === '}' && --depth === 0) {
        close = token;
      }
    }
    if (!start && label === '{' && previous?.type.label === '(' &&
        beforePrevious?.type.label === 'name' &&
        (beforePrevious.value === 'Pool' || beforePrevious.value === 'Client') &&
        thirdLast?.type.label === 'new') {
      start = token;
      constructorLine = thirdLast.loc.start.line;
      close = null;
      depth = 1;
      optionTokens = 1;
    }
    thirdLast = beforePrevious;
    beforePrevious = previous;
    previous = token;
  }
  return lines;
}

// Linear token-stream check for single-line and multiline TS pool/client host literals
// (handles new Pool({ host }), new pg.Pool({ host }), createPool({ host }), knex({ connection: { host } }),
// and decodes JS string NUL escapes such as \u0000 / \x00 / \0 via Acorn's lexer).
const TS_HOST_CALL_NAMES = new Set([
  'Pool',
  'Client',
  'Sql',
  'Kysely',
  'Sequelize',
  'DataSource',
  'createPool',
  'postgres',
  'knex',
  'pgPromise',
  'pgp',
]);

function inspectTsPoolHosts(text, addFinding) {
  if (!text.includes('host')) return;
  let inObj = false;
  let depth = 0;
  let objTokens = 0;
  let prev = null;
  let prev2 = null;
  let prev3 = null;
  let pendingTemplateHost = null;
  for (const tok of tokensForReview(text)) {
    const label = tok.type.label;
    if (pendingTemplateHost) {
      if (label === '`') {
        inspectHostLiteral(pendingTemplateHost.value, pendingTemplateHost.line, addFinding);
      }
      pendingTemplateHost = null;
    }
    if (inObj) {
      if (++objTokens > 512) {
        inObj = false;
      } else if (label === '{' || label === '${') {
        depth++;
      } else if (label === '}') {
        if (--depth === 0) inObj = false;
      } else if (
        depth <= 2 &&
        label === 'string' &&
        typeof tok.value === 'string' &&
        prev?.type.label === ':' &&
        prev2 &&
        ((prev2.type.label === 'name' && prev2.value === 'host') ||
          (prev2.type.label === 'string' && prev2.value === 'host'))
      ) {
        inspectHostLiteral(tok.value, tok.loc.start.line, addFinding);
      } else if (
        depth <= 2 &&
        label === 'template' &&
        typeof tok.value === 'string' &&
        prev?.type.label === '`' &&
        prev2?.type.label === ':' &&
        prev3 &&
        ((prev3.type.label === 'name' && prev3.value === 'host') ||
          (prev3.type.label === 'string' && prev3.value === 'host'))
      ) {
        // Defer by one token so only static no-substitution template literals (closed by '`', not '${') are inspected.
        pendingTemplateHost = { value: tok.value, line: tok.loc.start.line };
      }
    } else if (
      label === '{' &&
      prev?.type.label === '(' &&
      prev2?.type.label === 'name' &&
      TS_HOST_CALL_NAMES.has(prev2.value)
    ) {
      inObj = true;
      depth = 1;
      objTokens = 1;
    }
    prev3 = prev2;
    prev2 = prev;
    prev = tok;
  }
}

// Control 59 (v0.18.0): QUIC / DoH / DoT / DoQ configuration. The `quic` token in a
// version suffix (e.g. OpenSSL `3.5.9+quic`) is not a transport configuration, so the
// marker requires a config-shaped context (key, constructor, resolver name, ALPN `h3` via http3).
const QUIC_CONFIG_RE =
  /(?:\bquic\s*[:=]|\bquicTransport\b|\bcreateQuicSocket\b|['"]quic['"]|\bhttp3\b|dns-over-(?:https|tls|quic)|\bdohResolver\b|\bdotResolver\b|\bdoqResolver\b)/i;
// `dot` is also an everyday word (dot notation, a colour dot, glob's { dot: true }), so doh, dot and doq count only in the
// RFC spelling or written as a setting, and only where the line or the object around the setting names DNS, a resolver or port 853.
const DNS_ACRONYM_RE = /\bDo[HTQ]\b/;
const DNS_ACRONYM_SETTING_RE =
  /\b(?:doh|dot|doq)\b['"]?\s{0,20}[:=]\s{0,20}(?:['"`][\w[]|[{[\d]|true\b|process\.env\b)|['"](?:doh|dot|doq)['"]/i;
const DNS_PLACE_RE =
  /(?<![A-Za-z0-9])(?:dns|Dns|DNS)|[a-z0-9](?:Dns|DNS)(?![a-z])|[Rr]esolver|RESOLVER|[Nn]ame[Ss]erver|NAMESERVER|(?:[Pp]ort|PORT)\W{1,5}853\b|[:@#]853\b/;
const DNS_OBJECT_REACH = 12;

// Lines from the '{' that opens the object literal around codeLines[index] to its '}', at most DNS_OBJECT_REACH lines away.
// '' when the nearest open brace starts a function, class or block.
function enclosingObjectText(codeLines, index) {
  const at = Math.max(0, codeLines[index].search(DNS_ACRONYM_SETTING_RE));
  let depth = 0;
  let first = -1;
  for (let i = index; first === -1 && i >= 0 && i >= index - DNS_OBJECT_REACH; i--) {
    const text = codeLines[i].slice(0, 1000);
    for (let k = i === index ? Math.min(at, text.length) - 1 : text.length - 1; k >= 0; k--) {
      if (text[k] === '}') depth++;
      else if (text[k] === '{' && depth-- === 0) {
        const above = codeLines.slice(Math.max(0, i - 3), i).map((l) => l.slice(-200));
        const before = [...above, text.slice(0, k)].join(' ').trimEnd();
        if (!/(?:[=(\[,:?]|\breturn|\bdefault)$/.test(before)) return '';
        first = i;
        break;
      }
    }
  }
  if (first === -1) return '';
  depth = 0;
  let last = index;
  for (let i = index; i < codeLines.length && i <= index + DNS_OBJECT_REACH; i++) {
    const text = codeLines[i].slice(0, 1000);
    last = i;
    let closed = false;
    for (let k = i === index ? at : 0; k < text.length && !closed; k++) {
      if (text[k] === '{') depth++;
      else if (text[k] === '}' && depth-- === 0) closed = true;
    }
    if (closed) break;
  }
  return codeLines.slice(first, last + 1).join('\n');
}

function isQuicOrDnsTransport(codeLines, index) {
  const lineText = codeLines[index];
  if (QUIC_CONFIG_RE.test(lineText)) return true;
  const isSetting = DNS_ACRONYM_SETTING_RE.test(lineText);
  if (!isSetting && !DNS_ACRONYM_RE.test(lineText)) return false;
  return DNS_PLACE_RE.test(lineText) || (isSetting && DNS_PLACE_RE.test(enclosingObjectText(codeLines, index)));
}

// Control 59 (v0.18.0): QUIC / DoH / DoT / DoQ transport pinned to a classical-only
// TLS group list. This is the js-scan (AST + TS fallback) mirror of the pqc-scan rule:
// it fires only when an explicit ecdhCurve/groups value lists classical groups only,
// so a QUIC endpoint that already negotiates an ML-KEM hybrid group stays clean.
const QUIC_PQ_GROUP_RE = /\bml-kem-(?:512|768|1024)\b|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024/i;
const QUIC_GROUP_LIST_RE =
  /\b(?:ecdhCurve|groups|ssl_groups|sslGroups)\s*[:=]\s*['"`]([^'"`\r\n]{1,200})['"`]/;
const CLASSICAL_GROUP_TOKEN_RE = /^(?:X25519|prime256v1|secp256r1|P-256|secp384r1|P-384|secp521r1|P-521|X448)$/i;
const DETAIL_QUIC = 'QUIC·DoH·DoT·DoQ PQC KEM 또는 고전 TLS 전용 표식';
const MSG_QUIC_CLASSICAL_GROUPS =
  'QUIC / DoH / DoT / DoQ transport pins a classical-only TLS group list (no ML-KEM hybrid group); negotiate X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024 (RFC 10024) for QUIC (RFC 9000), DoH (RFC 8484), DoT (RFC 7858) and DoQ (RFC 9250) (control 59).';
function inspectQuicClassicalPqc(codeLines, addFinding) {
  let markerLine = 0;
  for (let i = 0; i < codeLines.length; i++) {
    if (isQuicOrDnsTransport(codeLines, i)) {
      markerLine = i + 1;
      break;
    }
  }
  if (!markerLine) return;
  const fullCode = codeLines.join('\n');
  if (QUIC_PQ_GROUP_RE.test(fullCode)) return;
  for (let i = 0; i < codeLines.length; i++) {
    const m = QUIC_GROUP_LIST_RE.exec(codeLines[i]);
    if (!m) continue;
    const tokens = m[1].split(/[:,\s]+/).filter(Boolean);
    if (tokens.length > 0 && tokens.every((tok) => CLASSICAL_GROUP_TOKEN_RE.test(tok))) {
      addFinding('59', markerLine, MSG_QUIC_CLASSICAL_GROUPS, DETAIL_QUIC);
      return;
    }
  }
}

function inspectTsFallback(cleanText, addFinding, filePath) {
  const codeLines = stripJsCommentsLinear(cleanText).split(/\r\n|\r|\n/);
  const multilineSsl = /\.[cm]?ts$/i.test(filePath) ? multilineTsPoolSslLines(cleanText) : null;
  inspectTsPoolHosts(cleanText, addFinding);
  const sequelizeSslFalseRe = codeLines.some((l) => TS_SEQUELIZE_V7_RE.test(l))
    ? TS_SEQUELIZE_SSL_FALSE_RE
    : TS_SEQUELIZE_DIALECT_SSL_FALSE_RE;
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
    if (PG_SCHEME_RE.test(lineText) || SSLMODE_KEY_RE.test(lineText)) {
      inspectUriString(lineText, line, addFinding, { rawJsLiteral: true });
    }
    const envMatch = lineText.match(TS_PGSSLMODE_RE);
    if (envMatch) inspectPgSslModeValue(envMatch[2], line, addFinding);
    // Same-line approximation of the AST rule: a connection URI that sets TLS overrides ssl: false.
    if (
      multilineSsl?.delete(line) ||
      ((TS_POOL_SSL_FALSE_RE.test(lineText) || sequelizeSslFalseRe.test(lineText)) &&
        !tlsQuerySummary(lineText).setsTls)
    ) {
      addFinding('36', line, MSG_SSL_FALSE, DETAIL_TLS);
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
    const hostMatch = lineText.match(TS_POOL_HOST_RE);
    if (hostMatch) inspectHostLiteral(hostMatch[1], line, addFinding, { rawJsLiteral: true });
    if (TS_RAW_SQL_RE.test(lineText)) {
      addFinding(
        '06',
        line,
        MSG_RAW_CALL,
        'Raw SQL API 표식',
      );
    }
    if (TS_ESCAPE_RE.test(lineText)) {
      addFinding(
        '06',
        line,
        MSG_ESCAPING,
        'Raw SQL API 표식',
      );
    }
    if (TS_IDENT_RE.test(lineText)) {
      addFinding(
        '10',
        line,
        MSG_IDENTIFIER_BUILDER,
        '정렬 또는 식별자 조립 표식',
      );
    }
    if (TS_OPERATOR_INJECTION_RE.test(lineText)) {
      addFinding(
        '07',
        line,
        'Request object (req.body/query/params) is passed or spread directly into an ORM where/data value; operator objects such as { not: ... } or { contains: ... } widen an equality check on a token or API key. Pick allowlisted fields and coerce secret fields to primitive strings (controls 04/07/08).',
        DETAIL_ORM,
      );
    }
  }
  // The lexer also counts U+2028 and U+2029. Report any property lines beyond the
  // legacy CR/LF line count in the order the lexer encountered them.
  for (const line of multilineSsl ?? []) addFinding('36', line, MSG_SSL_FALSE, DETAIL_TLS);
  inspectQuicClassicalPqc(codeLines, addFinding);
  inspectPermissionFlagLines(codeLines, addFinding);
  inspectV023SecurityLines(codeLines, addFinding);
  inspectV024SecurityLines(codeLines, addFinding);
  inspectV024SqlLines(codeLines, addFinding, { readOnlySurface: detectJsReadOnlySurface(cleanText) });
  inspectV025SecurityLines(codeLines, addFinding);
  inspectV027SecurityLines(codeLines, addFinding);
  inspectV035SecurityLines(codeLines, addFinding, { isTsFallback: true });
  inspectTsKnexEnu(cleanText, addFinding);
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
    inspectTsFallback(cleanText, addFinding, filePath);
    return { parsed: false, findings };
  }

  const sequelizeV7 = importsSequelizeV7(parsed.ast);
  const jsReadOnlySurface = detectJsReadOnlySurface(cleanText);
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
      if ((key === 'where' || key === 'data') && isOperatorInjectionValue(node.value)) {
        addFinding(
          '07',
          line,
          'Request object (req.body/query/params) is passed or spread directly into an ORM where/data value; operator objects such as { not: ... } or { contains: ... } widen an equality check on a token or API key. Pick allowlisted fields and coerce secret fields to primitive strings (controls 04/07/08).',
          DETAIL_ORM,
        );
      }
      if (CONNECTION_VALUE_KEYS.has(key) && isRequestRooted(node.value)) {
        addFinding(
          '36',
          line,
          'Connection value (user/database/host/password) comes from request input; pg-protocol startup() does not reject NUL bytes, so a crafted value can inject server parameters such as search_path (CVE-2026-142201; no fixed release existed on 2026-12-26). Reject NUL bytes before connecting (control 36).',
          DETAIL_TLS,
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
      } else if (
        ENV_ASSIGN_OPERATORS.has(node.operator) &&
        isProcessEnvMember(node.left, 'PGSSLMODE')
      ) {
        const value = fixedStringValue(node.right);
        if (value !== null) inspectPgSslModeValue(value, line, addFinding);
      }
    } else if (node.type === 'NewExpression') {
      const calleeName =
        node.callee.type === 'Identifier'
          ? node.callee.name
          : memberPropName(node.callee);
      if (calleeName === 'Sequelize') {
        inspectSequelizeArgs(node.arguments, addFinding, sequelizeV7);
      } else if (calleeName && POOL_CTORS.has(calleeName) && node.arguments[0]) {
        inspectConnectionObject(node.arguments[0], addFinding, 0, 'self');
      }
    } else if (node.type === 'CallExpression' || node.type === 'TaggedTemplateExpression') {
      const callee = node.type === 'CallExpression' ? node.callee : node.tag;
      if (callee && callee.type === 'MemberExpression') {
        const mName = memberPropName(callee);
        const objName =
          callee.object.type === 'Identifier'
            ? callee.object.name
            : memberPropName(callee.object);
        if (mName && RAW_METHODS.has(mName) && objName && RAW_RECEIVER_RE.test(objName)) {
          addFinding(
            '06',
            line,
            MSG_RAW_CALL,
            'Raw SQL API 표식',
          );
        } else if (mName && ESCAPE_METHODS.has(mName)) {
          addFinding(
            '06',
            line,
            MSG_ESCAPING,
            'Raw SQL API 표식',
          );
        } else if (mName === 'identifier' && objName && /sql/i.test(objName)) {
          addFinding(
            '10',
            line,
            MSG_IDENTIFIER_BUILDER,
            '정렬 또는 식별자 조립 표식',
          );
        } else if (
          node.type === 'CallExpression' &&
          (mName === 'enu' || mName === 'enum') &&
          !(objName && SCHEMA_VALIDATOR_RECEIVERS.has(objName)) &&
          node.arguments.length >= 2 &&
          node.arguments[0] &&
          node.arguments[0].type !== 'ArrayExpression' &&
          node.arguments[0].type !== 'ObjectExpression' &&
          !isStaticSafeKnexEnumArray(node.arguments[1])
        ) {
          addFinding('06', line, MSG_KNEX_ENU_DDL, DETAIL_RAW_SQL);
        } else if (mName && node.type === 'CallExpression') {
          inspectDynamicSqlCall(node, mName, callee, objName, addFinding);
        }
      } else if (
        node.type === 'CallExpression' &&
        callee &&
        callee.type === 'Identifier' &&
        /^(?:createPool|postgres|knex|pgPromise|pgp)$/i.test(callee.name)
      ) {
        // Knex passes its connection object to the node-postgres client unchanged.
        const sslFalseAt = /^knex$/i.test(callee.name) ? 'connection' : null;
        for (const arg of node.arguments) {
          if (arg && arg.type === 'ObjectExpression') {
            inspectConnectionObject(arg, addFinding, 0, sslFalseAt);
          }
        }
      } else if (node.type === 'CallExpression' && isRequireOf(callee, 'knex')) {
        // CommonJS form require('knex')({ client: 'pg', connection: { ... } }).
        for (const arg of node.arguments) {
          if (arg && arg.type === 'ObjectExpression') {
            inspectConnectionObject(arg, addFinding, 0, 'connection');
          }
        }
      }
    } else if (node.type === 'Literal' && typeof node.value === 'string') {
      inspectUriString(node.value, line, addFinding);
      if (node.value.length <= MAX_SQL_STATIC_TEXT)
        inspectV024SqlText(node.value, line, addFinding, { readOnlySurface: jsReadOnlySurface });
    } else if (node.type === 'TemplateLiteral') {
      const joined = templateToInspectableString(node);
      if (joined) {
        inspectUriString(joined, line, addFinding);
        if (joined.length <= MAX_SQL_STATIC_TEXT)
          inspectV024SqlText(joined, line, addFinding, { readOnlySurface: jsReadOnlySurface });
      }
    } else if (node.type === 'BinaryExpression' && node.operator === '+') {
      // Static string concatenation such as 'SELECT pg_catalog.' + '"pg_read_file"(...)' is folded
      // once so quoted/concatenated bypasses are inspected as one SQL text.
      const folded = foldStaticString(node, 0);
      if (folded !== null && folded.length > 0 && folded.length <= MAX_SQL_STATIC_TEXT) {
        inspectUriString(folded, line, addFinding);
        inspectV024SqlText(folded, line, addFinding, { readOnlySurface: jsReadOnlySurface });
      }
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

  const jsCodeLines = stripJsComments(cleanText).split(/\r\n|\r|\n/);
  inspectQuicClassicalPqc(jsCodeLines, addFinding);
  inspectPermissionFlagLines(jsCodeLines, addFinding);
  inspectV023SecurityLines(jsCodeLines, addFinding);
  inspectV024SecurityLines(jsCodeLines, addFinding);
  inspectV025SecurityLines(jsCodeLines, addFinding);
  inspectV027SecurityLines(jsCodeLines, addFinding);
  inspectV035SecurityLines(jsCodeLines, addFinding);
  return { parsed: true, findings };
}

// Folds a chain of string literals, static template literals and + concatenations (bounded depth).
function foldStaticString(node, depth) {
  if (!node || depth > 8) return null;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node.type === 'TemplateLiteral' && Array.isArray(node.expressions) && node.expressions.length === 0) {
    return node.quasis.map((q) => q.value.cooked ?? q.value.raw).join('');
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = foldStaticString(node.left, depth + 1);
    if (left === null) return null;
    const right = foldStaticString(node.right, depth + 1);
    if (right === null) return null;
    if (left.length + right.length > MAX_SQL_STATIC_TEXT * 2) return null;
    return left + right;
  }
  return null;
}

// True when JavaScript/config text declares a read-only surface: Pool/Client option read_only/readOnly,
// a DSN options=-c default_transaction_read_only=on, or SQL strings that open a READ ONLY transaction.
function detectJsReadOnlySurface(text) {
  if (typeof text !== 'string' || !text) return false;
  if (/\bdefault_transaction_read_only\s*(?:=|to)\s*['"]?(?:on|true|1)/i.test(text)) return true;
  if (/\b(?:read_?only|transactionReadOnly)\s*:\s*true\b/i.test(text)) return true;
  if (/\b(?:BEGIN|START)\s+(?:TRANSACTION\s+|WORK\s+)?[^'"`;]{0,120}\bREAD\s+ONLY\b/i.test(text)) return true;
  if (/\bSET\s+(?:SESSION\s+|LOCAL\s+)?TRANSACTION\s+[^'"`;]{0,120}\bREAD\s+ONLY\b/i.test(text)) return true;
  if (/\bSET\s+(?:SESSION\s+)?CHARACTERISTICS\s+AS\s+TRANSACTION\s+READ\s+ONLY\b/i.test(text)) return true;
  return false;
}

// ---------------------------------------------------------------------------
// v0.24.0 static rules
// ---------------------------------------------------------------------------

const MSG_ROW_PROTOTYPE =
  'Query-result rows are merged into a plain object without a column-name guard; a column named __proto__ (SELECT 1 AS "__proto__", or a view) sets the prototype of that object. Reject __proto__/constructor/prototype keys or copy into Object.create(null), and upgrade pg to >= 8.21.0 (control 08).';
const MSG_TXN_LOCAL_OUTSIDE =
  'set_config(..., true) or SET LOCAL runs outside an explicit BEGIN..COMMIT block; in autocommit it lasts for that one statement, and behind a transaction-pooling PgBouncer the next query can read another tenant\'s rows. Use BEGIN .. COMMIT on one client and set track_extra_parameters (controls 15/19).';
const MSG_MULTI_STATEMENT =
  'One query() call carries more than one top-level SQL statement; untrusted text with COMMIT ends a BEGIN ... READ ONLY wrapper, and the write after it runs (Datadog Security Labs). Send a single statement per call or a named prepared statement, with a least-privilege role (controls 09/15).';
const MSG_STACKED_READ_ONLY_ESCAPE =
  'A COMMIT (or ROLLBACK) statement is followed by a write statement in the same query text; the read-only transaction ends early and the write runs in a new implicit transaction. Reject multi-statement input and run untrusted read-only SQL as a single prepared statement (controls 09/15).';
const MSG_VALIDATE_BEFORE_CANONICALIZE =
  'A host/domain name is checked with endsWith/includes/startsWith on the raw value, which then builds a URL, host or address; a character such as / # ? cuts the parsed host after the check (CWE-180, CVE-2026-126837 class). Canonicalize first (domainToASCII) and validate that value (control 36).';

// Rows merged into a plain object from a query result. Each pattern is bounded and anchored on a
// result-row identifier (row / rows[i] / <x>.rows[i]) so unrelated object copies stay quiet.
const ROW_MERGE_RE =
  /\bObject\.assign\s*\(\s*[A-Za-z_$][\w$.]{0,40}\s*,\s*(?:[A-Za-z_$][\w$]{0,20}\s*\.\s*)?(?:row|rows\s*\[\s*(?:[\w$]{1,21}\s*)?\])\s*[,)]|\{\s*\.\.\.\s*(?:[A-Za-z_$][\w$]{0,20}\s*\.\s*)?(?:row|rows\s*\[\s*(?:[\w$]{1,21}\s*)?\])\b|\bObject\.fromEntries\s*\(\s*(?:rows|result\s*\.\s*rows|[A-Za-z_$][\w$]{0,20}\.rows)\b/;
const ROW_KEY_COPY_RE =
  /[A-Za-z_$][\w$.]{0,40}\s*\[\s*(?:col(?:umn)?|key|field|prop|name)\w{0,16}\s*\]\s*=(?!=)\s*[^;{}]{0,80}?\b(?:row|rows\s*\[\s*(?:[\w$]{1,21}\s*)?\])\s*\[/;
const ROW_PROTOTYPE_GUARD_RE =
  /\bObject\.hasOwn\b|\bhasOwnProperty\s*\(|Object\.create\s*\(\s*null\s*\)|Object\.setPrototypeOf|['"]__proto__['"]|\b__proto__\b/;

// Host/domain suffix checks and the sinks that re-parse the raw value.
const HOST_SUFFIX_CHECK_RE =
  /\b([A-Za-z_$][\w$]{0,40})\s*\.\s*(?:endsWith|startsWith|includes)\s*\(/;
// Only a host-shaped receiver is treated as a host/domain check.
const HOST_NAME_RECEIVER_RE = /host|hostname|domain|srv|target|addr|address|seedlist|^name$/i;
const HOST_CONTEXT_RE = /\b(?:host|hostname|domain|srv|target|seedlist|addr|address)\w{0,20}\b/i;
const HOST_CANONICALIZE_GUARD_RE =
  /\b(?:domainToASCII|normalizeDnsName|dnsNameToASCII|FORBIDDEN_DOMAIN_CODE_POINTS|normalizeSrvAllowedHostsSuffix)\b|\.normalize\s*\(/;
const HOST_REPARSE_SINK_RE = /\bnew\s{1,8}URL\s*\(|\bHostAddress\b|\b(?:host|hostname|servername)\s{0,8}:\s{0,8}[A-Za-z_$]|\bhttps?\.(?:request|get)\s*\(/;

// set_config(name, value, is_local) with a literal local flag, or SET LOCAL.
const SET_CONFIG_LOCAL_RE = /\bset_config\s*\([^()]{0,120},\s*(?:true|1|'t'|'true'|'on')\s*\)/i;
const SET_LOCAL_RE = /\bSET\s{1,8}LOCAL\b/i;

// True when `index` sits inside a BEGIN .. COMMIT/ROLLBACK/END block of the same text.
function insideExplicitTransaction(text, index) {
  const before = text.slice(0, index);
  const after = text.slice(index);
  return /\bBEGIN\b/i.test(before) && /\b(?:COMMIT|ROLLBACK|END)\b/i.test(after);
}

// Splits a static SQL text into top-level statements, ignoring semicolons inside single/double
// quotes, dollar-quoted bodies and comments. Bounded: at most `maxStatements` parts are returned
// and the text is read once.
function splitSqlTopLevelStatements(text, maxStatements = 16) {
  if (typeof text !== 'string' || !text) return [];
  const statements = [];
  let start = -1;
  let i = 0;
  const n = text.length;
  let inSingle = false;
  let inDouble = false;
  let dollarTag = null;
  const flush = (end) => {
    if (start === -1) return;
    const piece = text.slice(start, end).trim();
    start = -1;
    if (piece) statements.push(piece);
  };
  while (i < n && statements.length < maxStatements) {
    const ch = text[i];
    if (dollarTag) {
      if (text.startsWith(dollarTag, i)) {
        i += dollarTag.length;
        dollarTag = null;
      } else i++;
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        if (text[i + 1] === "'") i += 2;
        else {
          inSingle = false;
          i++;
        }
      } else i++;
      continue;
    }
    if (inDouble) {
      if (ch === '"') {
        if (text[i + 1] === '"') i += 2;
        else {
          inDouble = false;
          i++;
        }
      } else i++;
      continue;
    }
    if (ch === '-' && text[i + 1] === '-') {
      const nl = text.indexOf('\n', i);
      i = nl === -1 ? n : nl + 1;
      continue;
    }
    if (ch === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      i = end === -1 ? n : end + 2;
      continue;
    }
    if (ch === "'" || ch === '"') {
      if (start === -1) start = i;
      if (ch === "'") inSingle = true;
      else inDouble = true;
      i++;
      continue;
    }
    if (ch === '$') {
      // $1 placeholders and $tag$ dollar quotes; only the latter opens a body.
      const m = /^\$[A-Za-z_]?[A-Za-z0-9_]{0,62}\$/.exec(text.slice(i, i + 66));
      if (m) {
        if (start === -1) start = i;
        dollarTag = m[0];
        i += m[0].length;
        continue;
      }
    }
    if (ch === ';') {
      flush(i);
      i++;
      continue;
    }
    if (start === -1 && !/\s/.test(ch)) start = i;
    i++;
  }
  flush(n);
  return statements;
}

const STATEMENT_BEGIN_RE = /^\s*BEGIN\b/i;
const STATEMENT_END_RE = /^\s*(?:COMMIT|ROLLBACK|END)\b/i;
const STATEMENT_WRITE_RE = /^\s*(?:DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|INSERT|UPDATE|DELETE|COPY|MERGE|CALL|DO|SET|REASSIGN|COMMENT)\b/i;
// A multi-statement finding needs SQL on both sides: every statement must open with a PostgreSQL
// statement keyword, so a JavaScript module string such as "export {a} from './x';\n// note" that
// merely contains a SQL keyword is not read as two statements.
const SQL_STATEMENT_LEAD_RE =
  /^(?:SELECT|INSERT|UPDATE|DELETE|WITH|BEGIN|START|COMMIT|ROLLBACK|END|SAVEPOINT|RELEASE|SET|RESET|SHOW|CREATE|ALTER|DROP|TRUNCATE|GRANT|REVOKE|DO|CALL|COPY|EXPLAIN|VACUUM|ANALYZE|MERGE|VALUES|PREPARE|DEALLOCATE|EXECUTE|DISCARD|COMMENT|REINDEX|CLUSTER|CHECKPOINT|LISTEN|NOTIFY|UNLISTEN|LOCK|REFRESH|SECURITY|IMPORT|DECLARE|FETCH|MOVE|CLOSE)\b/i;
// Leading comments and whitespace before the first keyword of a statement.
function stripLeadingSqlComments(text, limit = 512) {
  let i = 0;
  const n = Math.min(text.length, limit);
  for (;;) {
    while (i < n && /\s/.test(text[i])) i++;
    if (text[i] === '-' && text[i + 1] === '-') {
      const nl = text.indexOf('\n', i);
      if (nl === -1 || nl >= n) return '';
      i = nl + 1;
      continue;
    }
    if (text[i] === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      if (end === -1 || end >= n) return '';
      i = end + 2;
      continue;
    }
    return text.slice(i);
  }
}

const RO_TXN_START_RE = /\b(?:BEGIN|START)\s+(?:TRANSACTION\s+|WORK\s+)?[^;]{0,120}\bREAD\s+ONLY\b/i;
const RO_SET_TXN_RE =
  /\bSET\s+(?:SESSION\s+|LOCAL\s+)?TRANSACTION\b[A-Za-z,\s]{0,200}?\bREAD\s+ONLY\b/i;
const RW_TXN_RE = /\b(?:(?:BEGIN|START)\s+[^;]{0,120}\bREAD\s+WRITE\b|SET\s+(?:SESSION\s+|LOCAL\s+)?TRANSACTION\s+[^;]{0,120}\bREAD\s+WRITE\b)/i;
const RO_DEFAULT_ON_RE = /\b(?:default_transaction_read_only\s*(?:(?:=|to)\s*)?'?(?:on|true|1)'?|CHARACTERISTICS\s+AS\s+TRANSACTION\s+READ\s+ONLY)\b/i;
const RO_DEFAULT_OFF_RE = /\b(?:default_transaction_read_only\s*(?:(?:=|to)\s*)?'?(?:off|false|0)'?|CHARACTERISTICS\s+AS\s+TRANSACTION\s+READ\s+WRITE)\b/i;
const TXN_END_RE = /^\s*(?:COMMIT|ROLLBACK|END)\b/i;
const WRITE_SELECT_KINDS = new Set([
  'select_into',
  'ctas',
  'refresh_materialized_view',
  'cte_insert',
  'cte_update',
  'cte_delete',
  'cte_merge',
]);
const MSG_WRITE_SELECT_READONLY =
  'A write-capable statement (SELECT ... INTO, CREATE TABLE AS, REFRESH MATERIALIZED VIEW or WITH ... INSERT/UPDATE/DELETE/MERGE) runs on a read-only surface; a first-keyword classifier calls it a read (sqlguard-bench; CWE-863/281). Reject them and enforce read_only at the connection (control 09).';
const MSG_WRITE_SELECT_REVIEW =
  'A write-capable statement starts with SELECT/CREATE/REFRESH or a WITH CTE and is misclassified as read-only by first-keyword classifiers (sqlguard-bench, Zenodo 10.5281/zenodo.23927631). Confirm the runtime role cannot create tables and enforce read_only at the connection (control 09).';
const MSG_READONLY_FUNCTION =
  'A function outside the pg_catalog read-only allowlist (server file, large-object or extension function) is called on a read-only surface; READ ONLY still permits pg_read_file, pg_ls_dir and lo_import (sqlguard-bench). Remove the call and restrict the role (controls 09/31).';
const MSG_FUNCTION_ALLOWLIST_REVIEW =
  'A server-side function outside the read-only allowlist is called from SQL; quoted identifiers, schema-qualified names and string concatenation are normalized before allowlist matching (control 31).';
const MSG_DROP_OWNED_JS =
  'Raw SQL executes DROP OWNED BY or REASSIGN OWNED BY; a runtime role can strip RESTRICTIVE RLS policies from tables it does not own (CVE-2026-116311, fixed in 18.7/17.12/16.16/15.20/14.25). Replace with explicit object drops and manage RESTRICTIVE policies only with ALTER POLICY (control 19).';
const MSG_VIEW_ON_CONFLICT_JS =
  'INSERT ... ON CONFLICT DO UPDATE/SELECT targets an auto-updatable view defined in the same SQL text; repeated upserts bypass the view WHERE condition (CVE-2026-16237 and CVE-2026-120154, fixed in 18.7/17.12/16.16/15.20/14.25). Do not expose views with WHERE/RLS conditions to upserts (control 19).';
const MSG_SET_ROLE_POOL =
  'SET ROLE (or set_config(\'role\', ...)) runs on a pooled client and the return path has no RESET ROLE; the next request can inherit the role and cached RLS plans (CVE-2026-14666, fixed in 18.6/17.11/16.15/15.19/14.24). Reset the role in finally or use SET LOCAL ROLE in a transaction (controls 15/19).';

// One static SQL text: multi-statement queries, stacked read-only escapes and transaction-local
// settings issued outside an explicit transaction block. v0.25.0 adds the L1 write-select
// classifier and L3 function allowlist on read-only surfaces.
function inspectV024SqlText(sqlText, line, addFinding, ctx = {}) {
  if (typeof sqlText !== 'string' || !sqlText) return;
  const text = sqlText.length > MAX_SQL_STATIC_TEXT ? sqlText.slice(0, MAX_SQL_STATIC_TEXT) : sqlText;
  if (!SQL_KEYWORD_RE.test(text) && !SET_CONFIG_LOCAL_RE.test(text) && !SET_LOCAL_RE.test(text)) return;
  const statements = splitSqlTopLevelStatements(text);
  const multi = statements.length >= 2 && statements.every((s) => SQL_STATEMENT_LEAD_RE.test(stripLeadingSqlComments(s)));
  if (multi) {
    const firstIsBegin = STATEMENT_BEGIN_RE.test(statements[0]);
    const lastIsEnd = STATEMENT_END_RE.test(statements[statements.length - 1]);
    // A BEGIN .. COMMIT block in one text is the documented safe form; a stray second statement after
    // the closing COMMIT is not, and is reported below as a stacked escape.
    const writeAfterFinish = statements.some(
      (s, idx) => idx > 0 && STATEMENT_END_RE.test(statements[idx - 1]) && STATEMENT_WRITE_RE.test(s),
    );
    if (!(firstIsBegin && lastIsEnd && !writeAfterFinish)) {
      addFinding('09', line, MSG_MULTI_STATEMENT, DETAIL_MULTI_STATEMENT);
    }
    if (writeAfterFinish) {
      addFinding('09', line, MSG_STACKED_READ_ONLY_ESCAPE, DETAIL_MULTI_STATEMENT);
    }
  }
  const localMatch = SET_CONFIG_LOCAL_RE.exec(text);
  const setLocalMatch = SET_LOCAL_RE.exec(text);
  const localIndex = localMatch ? localMatch.index : setLocalMatch ? setLocalMatch.index : -1;
  if (localIndex >= 0 && !insideExplicitTransaction(text, localIndex)) {
    addFinding('15', line, MSG_TXN_LOCAL_OUTSIDE, DETAIL_TXN_LOCAL);
  }

  // v0.25.0 L1/L3 (sqlguard-bench): classify every top-level statement of the static SQL text.
  let readOnlyDefault = ctx.readOnlySurface === true;
  let readOnlyTxn = false;
  const disallowedSurface = new Set();
  const disallowedReview = new Set();
  let writeSelect = false;
  let dropOwned = false;
  for (const statement of statements) {
    const code = maskSqlStringLiterals(statement, false);
    const stateCode = maskSqlStringLiterals(statement, true);
    if (RO_DEFAULT_ON_RE.test(stateCode)) readOnlyDefault = true;
    if (RO_DEFAULT_OFF_RE.test(stateCode)) readOnlyDefault = false;
    if (TXN_END_RE.test(statement)) readOnlyTxn = false;
    if (RO_TXN_START_RE.test(stateCode) || RO_SET_TXN_RE.test(stateCode)) readOnlyTxn = true;
    if (RW_TXN_RE.test(stateCode)) readOnlyTxn = false;
    const surface = readOnlyDefault || readOnlyTxn;
    const hints = classifySqlStatement(statement);
    if (hints.writes && hints.kinds.some((k) => WRITE_SELECT_KINDS.has(k))) writeSelect = true;
    for (const call of extractSqlFunctionCalls(code)) {
      if (!isReportedCall(call, surface)) continue;
      if (surface) disallowedSurface.add(call.key);
      else disallowedReview.add(call.key);
    }
    if (/\b(?:DROP|REASSIGN)\s+OWNED\s+BY\b/i.test(code)) dropOwned = true;
  }
  const effectiveSurface = ctx.readOnlySurface === true || readOnlyDefault;
  if (writeSelect) {
    addFinding(
      '09',
      line,
      effectiveSurface ? MSG_WRITE_SELECT_READONLY : MSG_WRITE_SELECT_REVIEW,
      DETAIL_WRITE_SELECT,
    );
  }
  if (disallowedSurface.size > 0) {
    addFinding('31', line, MSG_READONLY_FUNCTION, DETAIL_READONLY_FUNCTION);
  }
  if (disallowedReview.size > 0) {
    addFinding('31', line, MSG_FUNCTION_ALLOWLIST_REVIEW, DETAIL_READONLY_FUNCTION);
  }
  if (dropOwned) addFinding('19', line, MSG_DROP_OWNED_JS, DETAIL_ROLE_OWNERSHIP);
  // Auto-updatable view target for INSERT ... ON CONFLICT DO UPDATE/SELECT in the same text.
  const viewNames = new Set();
  for (const vm of text.matchAll(/CREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:TEMP|TEMPORARY)\s+)?VIEW\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:"?[A-Za-z_][\w$]*"?\s*\.\s*)?"?([A-Za-z_][\w$]*)"?/gi)) {
    viewNames.add(vm[1].toLowerCase());
  }
  if (viewNames.size > 0) {
    for (const im of text.matchAll(/\bINSERT\s+INTO\s+(?:"?[A-Za-z_][\w$]*"?\s*\.\s*)?"?([A-Za-z_][\w$]*)"?([\s\S]{0,400}?)\bON\s+CONFLICT\b([\s\S]{0,200}?)\bDO\s+(?:UPDATE|SELECT)\b/gi)) {
      if (viewNames.has(im[1].toLowerCase())) {
        addFinding('19', line, MSG_VIEW_ON_CONFLICT_JS, 'RLS 대상 INSERT ... ON CONFLICT DO UPDATE 경계 표식');
        break;
      }
    }
  }
}

// v0.27.0 file-level JS/TS rules: brianc/node-postgres#3651 — pg-connection-string reads sslcert,
// sslkey and sslrootcert paths with fs.readFileSync() without validation. A dynamic or untrusted
// connectionString combined with those parameters can read any process-readable file and send it
// to the server as the TLS client certificate/key; a committed absolute or traversal path is a review.
const SSL_FILE_READ_PARAM_RE = /[?&](?:sslcert|sslkey|sslrootcert)=([^&#\s'"`]{1,512})/i;
const DYNAMIC_CONN_STRING_RE = /\b(?:connectionString|url|uri)\s*:\s*(?!['"`])[A-Za-z_$]|\b(?:connectionString|url|uri)\s*:\s*`[^`\r\n]{0,400}\$\{|\bnew\s+(?:Pool|Client)\s*\(\s*[A-Za-z_$]|\bpg\.connect\s*\(\s*[A-Za-z_$]/;
const MSG_CONN_STRING_SSL_FILE_READ =
  'Connection string reaches pg-connection-string, which reads its sslcert/sslkey/sslrootcert paths with fs.readFileSync() unchecked (brianc/node-postgres#3651); an untrusted string can send a readable file to the server. Pass a trusted static string or an application-built ssl object (controls 36/40).';
const MSG_CONN_STRING_STATIC_SSL_PATH =
  'Committed connection string points sslcert/sslkey/sslrootcert at an absolute or parent-relative path; pg-connection-string calls fs.readFileSync() on it without validation (brianc/node-postgres#3651). Use an application-built ssl object with a confined path (controls 36/40).';
function inspectV027SecurityLines(codeLines, addFinding) {
  if (!Array.isArray(codeLines) || !codeLines.length) return;
  const fullCode = codeLines.join('\n');
  const hasSslFileParam = SSL_FILE_READ_PARAM_RE.test(fullCode) || /\b(?:sslcert|sslkey|sslrootcert)\b/.test(fullCode);
  if (!hasSslFileParam) return;
  let reportedDynamic = false;
  let reportedStaticPath = false;
  for (let i = 0; i < codeLines.length; i++) {
    const lineText = codeLines[i];
    const line = i + 1;
    if (reportedDynamic) break;
    if (!DYNAMIC_CONN_STRING_RE.test(lineText)) continue;
    // A template literal that also carries sslcert/sslkey/sslrootcert directly on the line is
    // itself the file-read path; otherwise any dynamic connection string in a file that uses
    // those parameters is reportable.
    reportedDynamic = true;
    addFinding('36', line, MSG_CONN_STRING_SSL_FILE_READ, '전송 TLS 비활성화 또는 인증서 검증 우회 표식');
    addFinding('40', line, MSG_CONN_STRING_SSL_FILE_READ, 'SCRAM 채널 바인딩·PQC 인증서 또는 DB 프록시 경계 표식');
  }
  if (!reportedDynamic) {
    for (let i = 0; i < codeLines.length; i++) {
      const lineText = codeLines[i];
      const m = /[?&](?:sslcert|sslkey|sslrootcert)=([^&#\s'"`]{1,512})/i.exec(lineText);
      if (!m) continue;
      let value = m[1];
      try {
        value = decodeURIComponent(value);
      } catch {
        // keep the raw value
      }
      if (!/^(?:\/|\.\.|[A-Za-z]:\\)|(?:^|\/)\.\.(?:\/|$)/.test(value)) continue;
      reportedStaticPath = true;
      addFinding('36', i + 1, MSG_CONN_STRING_STATIC_SSL_PATH, '전송 TLS 비활성화 또는 인증서 검증 우회 표식');
      addFinding('40', i + 1, MSG_CONN_STRING_STATIC_SSL_PATH, 'SCRAM 채널 바인딩·PQC 인증서 또는 DB 프록시 경계 표식');
      break;
    }
  }
}

// v0.35.0 shared JS/TS linear-time rules: Sequelize dynamic dialectModulePath (CVE-2026-155833 class),
// Knex .select() dynamic $select column-alias bypass (CVE-2026-162582), MCP DATABASE_URL without read-only
// guard, and TS fallback parity for request-rooted pg-protocol startup parameters (CVE-2026-142201).
const TS_CONN_STARTUP_TAINT_RE =
  /\b(?:user|database|host|password|application_name|options|replication)\s{0,16}:\s{0,16}(?:req|request)\.(?:body|query|params)\b/;
function inspectV035SecurityLines(codeLines, addFinding, { isTsFallback = false } = {}) {
  if (!Array.isArray(codeLines) || !codeLines.length) return;
  const fullCode = codeLines.join('\n');
  const hasMcpContext = MCP_CONTEXT_RE.test(fullCode);
  const hasMcpReadonly = MCP_READONLY_GUARD_RE.test(fullCode);
  let reportedSequelizeMod = false;
  let reportedKnexSelect = false;
  let reportedMcpDb = false;
  for (let i = 0; i < codeLines.length; i++) {
    const lineText = codeLines[i];
    const line = i + 1;
    if (!reportedSequelizeMod && SEQUELIZE_DYNAMIC_MODULE_PATH_RE.test(lineText)) {
      reportedSequelizeMod = true;
      addFinding('06', line, MSG_SEQUELIZE_DIALECT_MODULE, DETAIL_ORM);
    }
    if (!reportedKnexSelect && KNEX_DYNAMIC_SELECT_RE.test(lineText)) {
      reportedKnexSelect = true;
      addFinding('10', line, MSG_KNEX_DYNAMIC_SELECT, '정렬 또는 식별자 조립 표식');
    }
    if (!reportedMcpDb && hasMcpContext && !hasMcpReadonly && MCP_RAW_DB_ENV_RE.test(lineText)) {
      reportedMcpDb = true;
      addFinding('37', line, MSG_MCP_DB_NO_READONLY, '취약한 호스트 인증 방식 또는 비밀번호 해시 설정 표식');
    }
    if (isTsFallback && TS_CONN_STARTUP_TAINT_RE.test(lineText)) {
      addFinding(
        '36',
        line,
        'Connection value (user/database/host/password) comes from request input; pg-protocol startup() does not reject NUL bytes, so a crafted value can inject server parameters such as search_path (CVE-2026-142201; no fixed release existed on 2026-12-26). Reject NUL bytes before connecting (control 36).',
        DETAIL_TLS,
      );
    }
  }
}

// v0.25.0 file-level JS/TS rules: SET ROLE on a pooled client without a RESET ROLE on the release path.
function inspectV025SecurityLines(codeLines, addFinding) {
  if (!Array.isArray(codeLines) || !codeLines.length) return;
  const fullCode = codeLines.join('\n');
  const setRoleMatch = /\bSET\s+(?:LOCAL\s+|SESSION\s+)?ROLE\b|set_config\s*\(\s*['"`]role['"`]/i.exec(fullCode);
  if (!setRoleMatch) return;
  const hasResetRole = /\bRESET\s+ROLE\b|\bSET\s+(?:LOCAL\s+|SESSION\s+)?ROLE\s+NONE\b|set_config\s*\(\s*['"`]role['"`]\s*,\s*['"`]none['"`]/i.test(fullCode);
  const hasReleasePath = /\.release\s*\(|\bfinally\b/.test(fullCode);
  if (hasResetRole || !hasReleasePath) return;
  const before = fullCode.slice(0, setRoleMatch.index);
  const line = (before.match(/\r\n|\r|\n/g) || []).length + 1;
  addFinding('19', line, MSG_SET_ROLE_POOL, DETAIL_ROLE_OWNERSHIP);
}

// Line-aware SQL view for the non-parsing (TS/JSX) fallback: each single-line string literal (quoted
// or backtick) is read as SQL text, so a query built on one line keeps its statement boundaries.
// A template literal spanning lines is left to the AST path or to manual review.
const FALLBACK_STRING_LITERAL_RE = /(['"`])((?:\\.|(?!\1)[^\\\r\n]){0,4096})\1/g;
function inspectV024SqlLines(codeLines, addFinding, ctx = {}) {
  if (!Array.isArray(codeLines) || !codeLines.length) return;
  for (let i = 0; i < codeLines.length; i++) {
    const lineText = codeLines[i];
    if (!lineText.includes(';') && !SET_CONFIG_LOCAL_RE.test(lineText) && !SET_LOCAL_RE.test(lineText)) continue;
    FALLBACK_STRING_LITERAL_RE.lastIndex = 0;
    let m;
    while ((m = FALLBACK_STRING_LITERAL_RE.exec(lineText)) !== null) {
      inspectV024SqlText(m[2].replace(/\\(['"`])/g, '$1'), i + 1, addFinding, ctx);
    }
  }
}

// Linear line scan over comment-stripped JS/TS code for row-model pollution and
// validate-before-canonicalize host checks. Called from both the AST and fallback paths.
function inspectV024SecurityLines(codeLines, addFinding) {
  if (!Array.isArray(codeLines) || !codeLines.length) return;
  const fullCode = codeLines.join('\n');
  const hasRowGuard = ROW_PROTOTYPE_GUARD_RE.test(fullCode);
  let reportedRowPrototype = false;

  const canonicalizes = HOST_CANONICALIZE_GUARD_RE.test(fullCode);
  const hostContext = HOST_CONTEXT_RE.test(fullCode);
  let reportedCanonicalize = false;
  let pendingSuffixVar = null;
  let pendingSuffixLine = 0;

  for (let i = 0; i < codeLines.length; i++) {
    const lineText = codeLines[i];
    const line = i + 1;
    if (!reportedRowPrototype && !hasRowGuard && (ROW_MERGE_RE.test(lineText) || ROW_KEY_COPY_RE.test(lineText))) {
      reportedRowPrototype = true;
      addFinding('08', line, MSG_ROW_PROTOTYPE, DETAIL_ROW_PROTOTYPE);
    }
    if (!canonicalizes && hostContext && HOST_SUFFIX_CHECK_RE.test(lineText)) {
      const suffix = HOST_SUFFIX_CHECK_RE.exec(lineText);
      if (suffix && HOST_NAME_RECEIVER_RE.test(suffix[1])) {
        pendingSuffixVar = suffix[1];
        pendingSuffixLine = line;
      }
    }
    if (
      !reportedCanonicalize &&
      !canonicalizes &&
      pendingSuffixVar &&
      line - pendingSuffixLine <= 60 &&
      HOST_REPARSE_SINK_RE.test(lineText)
    ) {
      // The raw value validated by the suffix check is re-parsed as a host 60 lines or fewer later
      // (same line included): the check and the parse disagree on where the host ends.
      const varUse = new RegExp('[^\\w$]' + pendingSuffixVar.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&') + '[^\\w$]');
      if (varUse.test(lineText)) {
        addFinding('36', line, MSG_VALIDATE_BEFORE_CANONICALIZE, DETAIL_CANONICALIZE);
        reportedCanonicalize = true;
        pendingSuffixVar = null;
      }
    }
    if (reportedCanonicalize) break;
  }
}

// The texts of the rules that judge one call by its shape. lib/site-findings.cjs leaves them out where the list of SQL
// places has read the call.
const CALL_SHAPE_MESSAGES = Object.freeze([
  MSG_RAW_CALL,
  MSG_IDENTIFIER_BUILDER,
  MSG_RAW_DYNAMIC,
  MSG_RAW_DYNAMIC_WITH_BINDINGS,
  MSG_PGP_DYNAMIC,
  MSG_PGP_DYNAMIC_WITH_VALUES,
]);

module.exports = {
  CALL_SHAPE_MESSAGES,
  MSG_ESCAPING,
  stripJsComments,
  stripJsCommentsLinear,
  inspectJsSecurity,
  isQuicOrDnsTransport,
  hasEmbeddedPgPassword,
  splitSqlTopLevelStatements,
  inspectV024SqlText,
  detectJsReadOnlySurface,
  foldStaticString,
  inspectV025SecurityLines,
  MSG_WRITE_SELECT_READONLY,
  MSG_READONLY_FUNCTION,
  MSG_SET_ROLE_POOL,
  PG_URI_CREDS_RE,
  PLACEHOLDER_SECRET_RE,
  WEAK_SSLMODE_RE,
  DOWNGRADE_SSLMODE_RE,
};
