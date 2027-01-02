'use strict';

// Deterministic, offline, content-free advisory baseline for Control 30.
// All thresholds are verified against official PostgreSQL, PgBouncer, Pgpool-II, Adminer, OpenJS Node.js,
// GitHub Security Advisory, NVD, and KISA KNVD records through 2026-12-30.
// Never echoes raw version strings or private registry metadata into findings.

const { someText } = require('./json-texts.cjs');

const ADVISORY_BASELINE_AS_OF = '2026-12-30';
const ADVISORY_NOT_ANSWERED = Object.freeze([
  'pnpm-lock.yaml and yarn.lock semver range/workspace/override resolution (pinned entries checked; full graph needs OSV)',
  'OS-packaged OpenSSL/libpq backports outside pinned container image tags',
  'container images named only by a variable (such as ${IMAGE}), and image references outside Dockerfiles and compose files',
  'non-Node.js native/WASM PQC bindings outside package.json/package-lock.json',
]);

const EXACT_SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:-([a-z]+)(?:\.(\d+))?)?$/i;
// Line-anchored container image directives (avoids prose FPs like `RUN echo "from postgres:..."` and supports --platform and custom registries).
// Every quantifier is bounded, and each repeated group ends in a delimiter that its body cannot match
// (whitespace after a flag, `/` after a registry path part), so a failed match on a long line stays linear.
// Tag suffixes after the version (`-alpine`, `-p0`, `@sha256:...`) are ignored. A registry path may hold a variable
// (`${REGISTRY}/postgres:16.4`), because the tag after it is still readable.
// `postgresql` (Bitnami, CloudNativePG) and `postgis` tags start with the PostgreSQL version too; Supabase adds two more parts (15.8.1.060).
const PG_IMAGE_RE =
  /^\s{0,200}(?:FROM(?:\s{1,200}--\S{1,512}){0,16}\s{1,200}|(?:-\s{0,200})?image\s{0,200}:\s{0,200})['"]?(?:[\w.:${}-]{1,256}\/){0,64}(?:postgres(?:ql)?|postgis):(\d{1,6})(?:\.(\d{1,6})(?:\.\d{1,6}){0,2})?(?=$|[-@\s'"])/i;
const PG_IMAGE_NAMES = new Set(['postgres', 'postgresql', 'postgis']);
// PgBouncer tags are X.Y.Z (with packaging suffixes such as edoburu's -p0), or floating X.Y / X tags.
// A numeric token must end at whitespace, a quote, a packaging suffix, or a digest; do not classify arbitrary tag prefixes.
const PGBOUNCER_IMAGE_RE =
  /^\s{0,200}(?:FROM(?:\s{1,200}--\S{1,512}){0,16}\s{1,200}|(?:-\s{0,200})?image\s{0,200}:\s{0,200})['"]?(?:[\w.:${}-]{1,256}\/){0,64}pgbouncer:v?(\d{1,6})(?:\.(\d{1,6})(?:\.(\d{1,6}))?)?(?=$|[-@\s'"])/i;
// Node.js runtime image tags: supported floating majors 22/24 are not flagged; 26 without an exact patch and a tag
// without a version (none, `lts`, a variable) remain unresolved, while EOL/unsupported majors (<= 20, 21, 23, 25)
// and pinned X.Y / X.Y.Z tags below the Dec 2026 security floors are flagged.
const NODE_IMAGE_RE =
  /^\s{0,200}(?:FROM(?:\s{1,200}--\S{1,512}){0,16}\s{1,200}|(?:-\s{0,200})?image\s{0,200}:\s{0,200})['"]?(?:[\w.:${}-]{1,256}\/){0,64}node:v?(\d{1,6})(?:\.(\d{1,6})(?:\.(\d{1,6}))?)?(?![\d])/i;
// pgAdmin 4 image tags are X.Y (dpage/pgadmin4:9.19) with optional patch. A major-only
// tag such as `pgadmin4:9` does not match, so it is never flagged.
const PGADMIN_IMAGE_RE =
  /^\s{0,200}(?:FROM(?:\s{1,200}--\S{1,512}){0,16}\s{1,200}|(?:-\s{0,200})?image\s{0,200}:\s{0,200})['"]?(?:[\w.:${}-]{1,256}\/){0,64}pgadmin4:v?(\d{1,6})\.(\d{1,6})(?:\.(\d{1,6}))?/i;
// Adminer image tags (GHSA-ppcf-545x-q33p CVSS 9.8 pre-auth PostgreSQL RCE, GHSA-g58q-jvwr-x3pg CVSS 8.0, fixed in 6.3.4; no CVE assigned).
const ADMINER_IMAGE_RE =
  /^\s{0,200}(?:FROM(?:\s{1,200}--\S{1,512}){0,16}\s{1,200}|(?:-\s{0,200})?image\s{0,200}:\s{0,200})['"]?(?:[\w.:${}-]{1,256}\/){0,64}adminer:v?(\d{1,6})(?:\.(\d{1,6})(?:\.(\d{1,6}))?)?(?=$|[-@\s'"])/i;
// Pgpool-II image tags (CVE-2026-92867..92873 fixed in 4.7.3 / 4.6.8 / 4.5.13 / 4.4.18 / 4.3.21; 4.8+ unaffected).
const PGPOOL_IMAGE_RE =
  /^\s{0,200}(?:FROM(?:\s{1,200}--\S{1,512}){0,16}\s{1,200}|(?:-\s{0,200})?image\s{0,200}:\s{0,200})['"]?(?:[\w.:${}-]{1,256}\/){0,64}pgpool(?:2|-ii)?:v?(\d{1,6})\.(\d{1,6})(?:\.(\d{1,6}))?(?=$|[-@\s'"])/i;
// pgvector image tags carry the extension version first (pgvector/pgvector:0.8.0-pg17).
// A PostgreSQL-only tag such as `pgvector:pg17` does not match.
const PGVECTOR_IMAGE_RE =
  /^\s{0,200}(?:FROM(?:\s{1,200}--\S{1,512}){0,16}\s{1,200}|(?:-\s{0,200})?image\s{0,200}:\s{0,200})['"]?(?:[\w.:${}-]{1,256}\/){0,64}pgvector:v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})/i;
// Timescale pgvectorscale image tags (CVE-2026-116489 fixed in 0.9.1).
const PGVECTORSCALE_IMAGE_RE =
  /^\s{0,200}(?:FROM(?:\s{1,200}--\S{1,512}){0,16}\s{1,200}|(?:-\s{0,200})?image\s{0,200}:\s{0,200})['"]?(?:[\w.:${}-]{1,256}\/){0,64}pgvectorscale:v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})/i;
// A variable directly before the name (`${PREFIX}node:18`, `${REGISTRY:-docker.io/}postgres:16.4`) is read as a registry path.
const PREFIX_VARIABLE_RE =
  /^(\s{0,200}(?:FROM(?:\s{1,200}--\S{1,512}){0,16}\s{1,200}|(?:-\s{0,200})?image\s{0,200}:\s{0,200})['"]?)(?:\$\{[^}\s]{1,256}\}){1,4}(?=[a-z])/i;
// `COPY --from=` and `RUN --mount=...,from=` name an earlier build stage or an image.
const INSTRUCTION_FLAGS_RE = /^\s{0,200}(?:COPY|RUN)((?:\s{1,200}--\S{1,512}){1,16})/i;
// A line that ends in a backslash before anything but flags was written: the next line goes on with the same instruction.
const OPEN_INSTRUCTION_RE = /^\s{0,200}(FROM|COPY|RUN)(?:\s{1,200}--\S{1,512}){0,16}\s{1,200}\\\s*$/i;
const FLAG_IMAGE_RE = /\s--(?:from=|mount=(?:\S{1,500},)?from=)([^\s,]{1,512})/gi;
// Any image reference, whatever its tag looks like. The version rules above only match a tag that starts with a number.
const IMAGE_REF_RE =
  /^\s{0,200}(?:FROM(?:\s{1,200}--\S{1,512}){0,16}\s{1,200}|(?:-\s{0,200})?image\s{0,200}:\s{0,200})['"]?([^\s'"]{1,1024})(?=$|[\s'"])/i;
const BUILD_STAGE_RE = /^\s{0,200}FROM\s.*\sAS\s{1,200}([\w.-]{1,128})\s*$/i;
// Calico's network agent and the node image of kind (Kubernetes in Docker) are called "node" but are not Node.js.
const OTHER_NODE_IMAGE_RE = /(?:^|\/)(?:calico|kindest)\/node(?::|$)/;

// The image references of a line, each in the form of a FROM or image line that the rules above read.
function imageLines(lineText) {
  const flags = INSTRUCTION_FLAGS_RE.exec(lineText);
  const named = flags ? Array.from(flags[1].matchAll(FLAG_IMAGE_RE), (m) => 'FROM ' + m[1]) : [lineText];
  return Array.from(new Set(named), (text) => text.replace(PREFIX_VARIABLE_RE, '$1x/'));
}

// Repository name of the image on a line, without registry, tag and digest; '' when there is none.
// `FROM db` after `FROM postgres AS db` names the earlier build stage, not an image.
function imageName(lineText, buildStages) {
  const match = IMAGE_REF_RE.exec(lineText);
  if (!match) return '';
  const reference = match[1].split('@', 1)[0].toLowerCase();
  if (buildStages.has(reference) || OTHER_NODE_IMAGE_RE.test(reference)) return '';
  return reference.slice(reference.lastIndexOf('/') + 1).split(':', 1)[0];
}

function parseSemver(raw) {
  if (typeof raw !== 'string') return null;
  const m = raw.trim().match(EXACT_SEMVER_RE);
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    preTag: m[4] ? m[4].toLowerCase() : null,
    preNum: m[5] !== undefined ? Number(m[5]) : null,
  };
}

function compareCore(a, b) {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  return a.patch - b.patch;
}

function ltVersion(v, target) {
  const c = compareCore(v, target);
  if (c !== 0) return c < 0;
  if (v.preTag && !target.preTag) return true;
  if (!v.preTag && target.preTag) return false;
  if (v.preTag && target.preTag && v.preTag === target.preTag) {
    return (v.preNum ?? 0) < (target.preNum ?? 0);
  }
  return false;
}

function gteVersion(v, target) {
  return !ltVersion(v, target);
}

// First fixed versions of CVE-2026-104872 (GHSA-qqmp-wf37-98f9, reviewed 2026-10-05): these instrumentations wrote the
// database user name to the span attribute db.user. The advisory lists every earlier version as affected.
const OTEL_DB_USER_FIXED = Object.freeze({
  '@opentelemetry/instrumentation-cassandra-driver': '0.66.0',
  '@opentelemetry/instrumentation-knex': '0.65.0',
  '@opentelemetry/instrumentation-mongoose': '0.67.0',
  '@opentelemetry/instrumentation-mysql': '0.67.0',
  '@opentelemetry/instrumentation-mysql2': '0.67.0',
  '@opentelemetry/instrumentation-oracledb': '0.46.0',
  '@opentelemetry/instrumentation-pg': '0.73.0',
  '@opentelemetry/instrumentation-tedious': '0.40.0',
});
const OTEL_PREFIX = '@opentelemetry/instrumentation-';
const OTEL_META_FIXED = '0.79.0';

// ^0.44.0, ~0.44.1, 0.44 and 0.44.x never leave 0.44, so such a range can prove that no fixed version is allowed.
// Wider ranges (>=0.44.0, *) may install a fixed version and are not compared.
function rangeStaysBelow(raw, fixed) {
  const m = /^\s*(?:[~^]\s*)?0\.(\d{1,9})(?:\.(?:\d{1,9}|[x*]))?\s*$/i.exec(raw);
  return m !== null && Number(m[1]) < parseSemver(fixed).minor;
}

// One message for all affected instrumentations of a file: they share the cause and the fix.
function otelDbUserMessage(packages) {
  const list = packages.map((pkg) => `${pkg.slice(OTEL_PREFIX.length)} ${OTEL_DB_USER_FIXED[pkg]}`).join(', ');
  const names = packages.length === 1 ? list : `{${list}}`;
  const message =
    `OpenTelemetry writes the database user name to traces as db.user (CVE-2026-104872); fixed in instrumentation-${names}. ` +
    `Upgrade to that or to auto-instrumentations-node ${OTEL_META_FIXED}`;
  // The stopgap is left out when a long list would push the message over 300 characters.
  const stopgap = '; until then delete db.user in a span processor';
  return message.length + stopgap.length < 300 ? message + stopgap + '.' : message + '.';
}

// Both control 30 and the source analysis use the installed driver's own release line.
function postgresObjectNeedsPatch(v) {
  return (v.major === 3 && ltVersion(v, { major: 3, minor: 4, patch: 11 })) ||
    (v.major === 4 && ltVersion(v, { major: 4, minor: 3, patch: 0 }));
}

const NPM_RULES = [
  // GHSA-j32j-2hxv-rqf7 lists two npm releases. Neither floor applies to the
  // native PostgreSQL client library supplied by an operating system.
  {
    pkg: 'pg-native',
    test: (v) => ltVersion(v, { major: 3, minor: 0, patch: 1 }),
    message: 'Pinned npm pg-native is below 3.0.1 (CVE-2022-25852, denial of service). Upgrade to 3.0.1 or later and check the resolved npm libpq version.',
  },
  {
    pkg: 'libpq',
    test: (v) => ltVersion(v, { major: 1, minor: 8, patch: 10 }),
    message: 'Pinned npm libpq is below 1.8.10 (CVE-2022-25852, denial of service). Upgrade the npm binding to 1.8.10 or later. Check the system library separately.',
  },
  {
    pkg: 'pg-promise',
    test: (v) => ltVersion(v, { major: 11, minor: 5, patch: 5 }),
    message:
      'Pinned pg-promise version is below 11.5.5 (CVE-2025-29744 negative-number SQL injection); upgrade to >= 11.5.5.',
  },
  {
    // CVE-2026-25544 (GHSA-xx6w-jxg9-2wh8, CVSS 9.8 Critical): @payloadcms/drizzle < 3.73.0 allows SQL injection
    // via JSON/RichText where filters in the PostgreSQL/SQLite Drizzle adapters.
    pkg: '@payloadcms/drizzle',
    test: (v) => ltVersion(v, { major: 3, minor: 73, patch: 0 }),
    message:
      'Pinned @payloadcms/drizzle version is below 3.73.0 (CVE-2026-25544: PostgreSQL SQL injection in Drizzle adapter); upgrade to >= 3.73.0.',
  },
  {
    pkg: 'drizzle-orm',
    test: (v) =>
      (v.major === 0 && ltVersion(v, { major: 0, minor: 45, patch: 2 })) ||
      (v.major === 1 &&
        v.minor === 0 &&
        v.patch === 0 &&
        (v.preTag === 'alpha' || (v.preTag === 'beta' && (v.preNum ?? 0) < 20))),
    message:
      'Pinned drizzle-orm version is below 0.45.2 / 1.0.0-beta.20 (CVE-2026-39356 escapeName SQL injection); upgrade to a patched release.',
  },
  {
    pkg: 'sequelize',
    test: (v) =>
      v.major === 6 && ltVersion(v, { major: 6, minor: 37, patch: 8 }),
    message:
      'Pinned sequelize v6 version is below 6.37.8 (CVE-2026-30951 JSON/JSONB cast SQL injection); upgrade to >= 6.37.8.',
  },
  {
    // GHSA ranges for CVE-2023-25813 (< 6.19.1), CVE-2023-22578 (< 6.29.0) and CVE-2023-22579 (< 6.28.1)
    // list no patched v5-or-older release. CVE-2026-30951 is v6-only and CVE-2026-69240 is Oracle-only, so neither is cited here.
    // CVE-2023-22579 is GHSA-vqfx-gj96-3w95, "Unsafe fall-through in getWhereConditions": an invalid where value is
    // ignored instead of throwing an error.
    pkg: 'sequelize',
    test: (v) => v.major < 6,
    message:
      'Pinned sequelize version is v5 or older; no v5-or-older release patches CVE-2023-25813 (SQL injection through replacements, CWE-89), CVE-2023-22578 (attribute strings with parentheses reach SQL raw, CWE-790) or CVE-2023-22579 (an invalid where value is ignored, CWE-843); upgrade to >= 6.37.8.',
  },
  {
    // CVE-2026-34220 (GHSA: core < 6.6.10, 7.0.0-dev.0 to < 7.0.6) and CVE-2026-84993 (NVD: < 6.6.16, 7.0.0 to < 7.1.7)
    // both cover v5 and older. Core is installed with every MikroORM driver, so its floor carries CVE-2026-84993.
    pkg: '@mikro-orm/core',
    test: (v) =>
      v.major < 6 ||
      (v.major === 6 && ltVersion(v, { major: 6, minor: 6, patch: 16 })) ||
      (v.major === 7 && ltVersion(v, { major: 7, minor: 1, patch: 7 })),
    message:
      'Pinned @mikro-orm/core version is below 6.6.16 / 7.1.7 (CVE-2026-34220 / CVE-2026-84993 SQL injection; v5 and older have no patched release); upgrade to a patched release.',
  },
  {
    // No GHSA names @mikro-orm/postgresql, and NVD gives CVE-2026-84993 no CPE or npm package name. The CVE text places the
    // hole in the shared SQL layer and names the PostgreSQL driver among the affected ones. MikroORM publishes all packages
    // with one version number, so this rule keeps the v0.5.0 ranges as a lockstep proxy and is not extended below 6.
    pkg: '@mikro-orm/postgresql',
    test: (v) =>
      (v.major === 6 && ltVersion(v, { major: 6, minor: 6, patch: 16 })) ||
      (v.major === 7 && ltVersion(v, { major: 7, minor: 1, patch: 7 })),
    message:
      'Pinned @mikro-orm/postgresql version is below 6.6.16 / 7.1.7, the fix for CVE-2026-84993 (ORDER BY direction SQL injection in the shared SQL layer). No GitHub advisory lists @mikro-orm/postgresql; this is a lockstep-version proxy. Upgrade every @mikro-orm package to a patched release.',
  },
  {
    // GHSA for CVE-2026-44680 gives @mikro-orm/knex <= 6.6.13, which includes v5 and older.
    pkg: '@mikro-orm/knex',
    test: (v) => v.major < 6 || (v.major === 6 && ltVersion(v, { major: 6, minor: 6, patch: 14 })),
    message:
      'Pinned @mikro-orm/knex version is below 6.6.14 (CVE-2026-44680 identifier/JSON-path SQL injection; v5 and older have no patched release); upgrade to >= 6.6.14.',
  },
  {
    // @mikro-orm/sql is the v7 successor of @mikro-orm/knex, so older majors are not checked.
    pkg: '@mikro-orm/sql',
    test: (v) => v.major === 7 && ltVersion(v, { major: 7, minor: 0, patch: 14 }),
    message:
      'Pinned @mikro-orm/sql version is below 7.0.14 (CVE-2026-44680 identifier/JSON-path SQL injection); upgrade to >= 7.0.14.',
  },
  {
    // GHSA-pv5w-4p9q-p3v2: >= 0.26.0, < 0.28.17. CVE-2026-32763, CVE-2026-33442 and CVE-2026-33468 are MySQL/SQLite-only.
    pkg: 'kysely',
    test: (v) =>
      gteVersion(v, { major: 0, minor: 26, patch: 0 }) &&
      ltVersion(v, { major: 0, minor: 28, patch: 17 }),
    message:
      'Pinned kysely version is >= 0.26.0 and below 0.28.17 (CVE-2026-44635 JSON-path traversal through ->$ / ->>$ references with .key() / .at(); on PostgreSQL only the ->$ / ->>$ operators are affected, and the other 2026 kysely CVEs are MySQL/SQLite only); upgrade to >= 0.28.17.',
  },
  {
    // GHSA-2rp8-mm9q-fp49: < 0.3.31 and >= 1.0.0, < 1.1.0. The 1.0.0 beta and nightly prereleases were published
    // before 1.0.0 and before both fixes, so they are flagged too, although they sort below the advisory's 1.0.0 bound.
    pkg: 'typeorm',
    test: (v) =>
      (v.major === 0 && ltVersion(v, { major: 0, minor: 3, patch: 31 })) ||
      (v.major === 1 && ltVersion(v, { major: 1, minor: 1, patch: 0 })),
    message:
      'Pinned typeorm version is below 0.3.31 / 1.1.0 (1.0.0 prereleases too): migration:generate copies PostgreSQL column DEFAULT, COMMENT, CHECK and view definitions into code that runs when the migration is loaded (CVE-2026-73651 code injection, not SQL injection); upgrade to >= 0.3.31 or >= 1.1.0.',
  },
  {
    pkg: 'postgres',
    test: postgresObjectNeedsPatch,
    message:
      'A request object passed to postgres sql() can be mistaken for a template. Upgrade to 3.4.11 or later on 3.x or 4.3.0 or later on 4.x and build a fresh object from allowed keys.',
  },
  {
    pkg: 'pg-format',
    anySpec: true,
    test: () => true,
    message:
      'pg-format upstream repository (datalanche/node-pg-format) has been archived since 2022; prefer parameterized queries and strict allowlists over %s formatting.',
  },
  {
    // brianc/node-postgres#3656 (merged 2026-05-11, released in pg 8.21.0 on 2026-05-18): Result rows are
    // built with Object.create(null) and the connection-string parser returns null-prototype objects, so a
    // server-supplied column name such as __proto__ (SELECT 1 AS "__proto__") can no longer pollute
    // Object.prototype inside the driver.
    pkg: 'pg',
    test: (v) => ltVersion(v, { major: 8, minor: 21, patch: 0 }),
    message:
      'Pinned pg (node-postgres) version is below 8.21.0, which fixes prototype pollution through server-supplied column names (brianc/node-postgres#3656) and adds scramMaxIterations (default 100000) against PBKDF2 event-loop DoS (#3655 / #3677). Upgrade to >= 8.21.0 and do not set scramMaxIterations: 0.',
  },
  {
    // No 2.x release has the weaker sslmode meaning: the published index.js of 2.9.1, 2.10.0, 2.10.1, 2.11.0, 2.12.0, 2.13.0,
    // 2.14.0 and 2.14.1 treats prefer, require and verify-ca as verify-full, and from 2.10.0 it prints that 3.0.0 will change
    // this (read 2026-12-26; npm has no 3.x yet). So 2.x is not reported, and the rule waits for the version that changes it.
    pkg: 'pg-connection-string',
    test: (v) => v.major >= 3,
    message:
      'pg-connection-string 2.x announced that 3.x gives sslmode=prefer, require and verify-ca the weaker libpq meaning, which can leave the server certificate or host name unchecked. Set sslmode=verify-full in every connection string, including those that come from environment variables.',
  },
  {
    // Same fix family as pg 8.21.0 (brianc/node-postgres#3656): parse()/toClientConfig() now return
    // null-prototype objects, so a connection string such as ?__proto__=x cannot walk into a prototype.
    pkg: 'pg-connection-string',
    test: (v) => ltVersion(v, { major: 2, minor: 13, patch: 0 }),
    message:
      'Pinned pg-connection-string version is below 2.13.0 (connection-string query keys such as __proto__ were parsed into normal-prototype objects; brianc/node-postgres#3656, fixed in 2.13.0 / pg 8.21.0); upgrade to >= 2.13.0.',
  },
  {
    // CVE-2026-142201 (GHSA-rwhc-7ccg-62mq, "through 1.16.1"): startup() writes connection values without rejecting NUL bytes.
    // No fixed release exists (read 2026-12-26): startup() in the published dist/serializer.js of 1.10.3, 1.14.0, 1.15.0,
    // 1.16.0 and 1.16.1, the newest release, has no such check; 1.16.2, which VulDB names as the fix, is not on npm; and the
    // fix, brianc/node-postgres#3883, is not merged. Later versions are outside the advisory's range and are not reported,
    // so read startup() of the next release before trusting this bound.
    pkg: 'pg-protocol',
    test: (v) => ltVersion(v, { major: 1, minor: 16, patch: 2 }),
    message:
      'pg-protocol up to 1.16.1 writes NUL bytes in startup values unchecked, so request input used as user, database, application_name or options can set server parameters such as search_path (CVE-2026-142201). Reject NUL bytes before connecting; no fixed release existed on 2026-12-26.',
  },
  {
    // CVE-2026-142190 (KNVD 2026-12-02, CVSS 7.7 High): Knex <= 3.3.0 SQL injection via unescaped
    // enu() schema builder values affecting PostgreSQL DDL statements; no fixed release tagged above 3.3.0 yet.
    pkg: 'knex',
    test: (v) => ltVersion(v, { major: 3, minor: 3, patch: 1 }),
    message:
      'Pinned knex version is <= 3.3.0 (CVE-2026-142190: unescaped enum values in schema builder .enu() allow PostgreSQL DDL SQL injection; KISA KNVD 2026-12-02); avoid dynamic/untrusted values in .enu() and upgrade once a patched release > 3.3.0 is published.',
  },
  {
    // noble-post-quantum 0.8.0 (2026-12-08, GPG-signed transparent release): XOF blockLen: 0 rejection
    // sampler infinite loop, ML-KEM prepared-key use after clean(), ML-DSA verify() signature ownership
    // copy, hybrid keygen caller-seed aliasing, Falcon NTRU equation verification. Audit scope: the only
    // self-audit is 0.6.1 (Apr 2026); the ACVP work (arXiv:2608.13784 / Zenodo 21910571) is a
    // reproducibility study, not an audit. README disclaims constant-time execution (JIT/GC/bigint).
    // This is a review signal that the installed copy is outside the audited/reviewed baseline, not a
    // hard floor and never constant-time evidence (control 73).
    pkg: '@noble/post-quantum',
    test: (v) => ltVersion(v, { major: 0, minor: 8, patch: 0 }),
    message:
      'Pinned @noble/post-quantum version is below 0.8.0, which fixes a rejection-sampler infinite loop and ML-KEM key use after clean(). The only self-audit is 0.6.1, and the ACVP study (arXiv:2608.13784) is not an audit; treat this as a review signal and never as constant-time evidence (control 73).',
  },
  {
    // The advisory does not name the meta package, but its ranges decide what is installed: 0.78.0 asks for knex ^0.64.0 and
    // pg ^0.72.0 (a caret on 0.x never reaches the next minor), 0.79.0 (2026-07-23) for ^0.65.0 and ^0.73.0. A lockfile lists
    // the installed instrumentations themselves, so this rule only reads package.json.
    pkg: '@opentelemetry/auto-instrumentations-node',
    manifestOnly: true,
    test: (v) => ltVersion(v, parseSemver(OTEL_META_FIXED)),
    testRange: (raw) => rangeStaysBelow(raw, OTEL_META_FIXED),
    message:
      '@opentelemetry/auto-instrumentations-node below 0.79.0 installs database instrumentations that write the database user name to traces as db.user (CVE-2026-104872). Upgrade to >= 0.79.0, and until then delete db.user in a span processor.',
  },
  {
    // CVE-2026-162582 (2026-12-30, CVSS 7.1 High): @feathersjs/knex < 5.1.0 allows authenticated users
    // to read protected columns (e.g. password hashes) by aliasing columns in $select query filters.
    pkg: '@feathersjs/knex',
    test: (v) => ltVersion(v, { major: 5, minor: 1, patch: 0 }),
    message:
      'Pinned @feathersjs/knex version is below 5.1.0 (CVE-2026-162582: $select column-alias information disclosure bypasses protect/resolveExternal); upgrade to >= 5.1.0.',
  },
  {
    // CVE-2026-137980 / CVE-2026-133890 (cache-store tiny-chunk memory DoS, fixed in 7.30.4 / 8.14.1) and
    // CVE-2026-141997 (HTTP/1.1 paused-parser uncaught AssertionError crash, fixed in 6.29.2 / 7.30.4 / 8.4.1).
    pkg: 'undici',
    test: (v) =>
      v.major < 6 ||
      (v.major === 6 && ltVersion(v, { major: 6, minor: 29, patch: 2 })) ||
      (v.major === 7 && ltVersion(v, { major: 7, minor: 30, patch: 4 })) ||
      (v.major === 8 && ltVersion(v, { major: 8, minor: 14, patch: 1 })),
    message:
      'Pinned undici version is below 6.29.2 / 7.30.4 / 8.14.1 (CVE-2026-137980 cache-store tiny-chunk memory DoS and CVE-2026-141997 HTTP/1.1 paused-parser uncaught AssertionError crash); upgrade to a patched release.',
  },
];

// Verified PostgreSQL minimum fixed minor versions covering CVE-2026-120154 (Nov 2026) and CVE-2026-6471/15741/18408 (Aug 2026).
// Also below these minors: CVE-2026-14666 (the RLS policy cache ignores role changes) and CVE-2026-19385 (pg_dump heap buffer
// overflow on a long function transform list, CWE-787, CVSS 8.8), both fixed in 18.6 / 17.11 / 16.15 / 15.19 / 14.24 on 2026-08-13;
// CVE-2026-116311 (DROP OWNED removes RESTRICTIVE RLS policies on unowned tables), CVE-2026-16237 (INSERT ... ON CONFLICT on an
// auto-updatable view ignores the view WHERE clause) and CVE-2026-116330 (predictable restriction key in the restore.sql of a tar
// dump), fixed in 18.7 / 17.12; and CVE-2026-6460 / 116317 / 116318. The message names the main ones only.
// PostgreSQL 14 is not listed: 14.25 (2026-11-12) was its final release, so every 14.x image takes the end-of-life branch.
// PostgreSQL 19: 19.0 (2026-11-19) is the first release and still the latest minor (https://www.postgresql.org/versions.json, read 2026-12-26).
const PG_MIN_MINOR_BY_MAJOR = Object.freeze({
  19: 0,
  18: 7,
  17: 12,
  16: 16,
  15: 20,
});
// Majors below this are end-of-life and receive no further security fixes.
const PG_OLDEST_SUPPORTED_MAJOR = 15;

// PgBouncer 1.26.2 ("Ten for the price of one", 2026-12-15) carries every fix below:
// CVE-2025-2291 (1.24.1), CVE-2025-12819 (1.25.1), CVE-2026-6664..6667 (1.25.2),
// CVE-2026-19888/6668/6669 (1.26.0), CVE-2026-107348..107350 (1.26.1), and
// CVE-2026-145678..145687 (1.26.2: auth_query NULL->"md5" bypass, HBA LDAP replication,
// SCRAM empty password, Parse OOM double-free, auth_user escalation, CopyData cross-user SQL smuggling).
const PGBOUNCER_FIXED = Object.freeze({ major: 1, minor: 26, patch: 2 });
// A floating two-part tag (X.Y) selects a line, not an exact deployed version. Lines older than 1.26 are below the floor.
const PGBOUNCER_FIXED_LINE = Object.freeze({ major: 1, minor: 26, patch: 0 });
// Adminer 6.3.4 (2026-12-25): GHSA-ppcf-545x-q33p (CVSS 9.8 pre-auth PostgreSQL RCE) & GHSA-g58q-jvwr-x3pg (CVSS 8.0); no CVE assigned.
const ADMINER_FIXED = Object.freeze({ major: 6, minor: 3, patch: 4 });
const ADMINER_FIXED_LINE = Object.freeze({ major: 6, minor: 3, patch: 0 });
// Pgpool-II 4.x patch floors covering CVE-2026-92867 through CVE-2026-92873 (4.8+ unaffected).
const PGPOOL_MIN_PATCH_BY_MINOR = Object.freeze({
  '4.3': 21,
  '4.4': 18,
  '4.5': 13,
  '4.6': 8,
  '4.7': 3,
});

// Verified Node.js Oct/Nov/Dec 2026 security release floors (OpenJS Dec 9, 2026 + KISA KNVD 2026-12-09 / 2026-12-11).
// Covers CVE-2026-143937 (TLS-PSK cross-realm resumption bypass), CVE-2026-143938 (KNVD 2026-12-09 CVSS 6.8, SNI mTLS empty CA list verification bypass),
// CVE-2026-143941 (HTTP/2 use-after-free of an in-flight file read when a respondWithFD() stream is
// reset, CVSS 7.5, fixed in the same 22.24.0 / 24.24.0 / 26.15.0 releases for the December 9 advisories),
// CVE-2026-143942 (TLS 1.2 renegotiation stale socket.authorized), CVE-2026-143943 (bracketed IPv6 TLS hostname bypass),
// CVE-2026-143948 (crypto encrypted public PEM stdin-blocking DoS), CVE-2026-123864 (TLS private-key heap UAF),
// CVE-2026-123872 (improper auth), CVE-2026-123867 (mTLS SNI bypass), CVE-2026-123863 (HTTP/2 crash),
// CVE-2026-105483/106069 (IPv4 TLS hostname bypass), CVE-2026-105482 (NUL DNS truncation), and CVE-2026-111497 (Brotli RCE).
// Also CVE-2026-144277, CVE-2026-144283 and CVE-2026-143949. The message names the main ones only.
// Node 26 only: CVE-2026-143945, fixed in 26.15.1; KNVD notice 2026-12-18.
const NODE_MIN_VERSION_BY_MAJOR = Object.freeze({
  22: Object.freeze({ major: 22, minor: 24, patch: 0 }),
  24: Object.freeze({ major: 24, minor: 24, patch: 0 }),
  26: Object.freeze({ major: 26, minor: 15, patch: 1 }),
});
const NODE_OLDEST_SUPPORTED_MAJOR = 22;
const NODE_UNSUPPORTED_ODD_MAJORS = new Set([23, 25]);

const DETAIL_BELOW_FLOOR = '보안 공지 수정 하한 미만 또는 주의 버전 표식';
const DETAIL_UNRESOLVED_VERSION = '정확한 실행 패치 미확인';

function unknownVersionMessage(product, advice) {
  return (
    `The ${product} image version is not known (no tag, a tag that is not a release number, a digest or a variable; ARG and :- defaults are not read), so the version check did not run. ` +
    `Pin a tag with the full version, or ${advice}.`
  );
}
// The versions in the advice come from the tables above, so an update of a floor reaches these messages too.
const dotted = ({ major, minor, patch }) => `${major}.${minor}.${patch}`;
const PG_FLOORS = Object.entries(PG_MIN_MINOR_BY_MAJOR).map(([major, minor]) => `${major}.${minor}`).reverse();
const PG_UNKNOWN_VERSION = unknownVersionMessage('PostgreSQL', `compare the version the server reports with ${PG_FLOORS.join(' / ')}`);
const PGBOUNCER_UNKNOWN_VERSION = unknownVersionMessage('PgBouncer', `check that SHOW VERSION reports ${dotted(PGBOUNCER_FIXED)} or later`);
const ADMINER_UNKNOWN_VERSION = unknownVersionMessage('Adminer', `confirm Adminer ${dotted(ADMINER_FIXED)} or later for GHSA-ppcf-545x-q33p`);
const PGPOOL_IMAGE_NAMES = new Set(['pgpool', 'pgpool2', 'pgpool-ii']);
const PGPOOL_UNKNOWN_VERSION = unknownVersionMessage('Pgpool-II', 'confirm Pgpool-II 4.7.3 / 4.6.8 / 4.5.13 / 4.4.18 / 4.3.21 or later');
const NODE_UNKNOWN_VERSION = unknownVersionMessage(
  'Node.js',
  `compare the output of node --version with ${Object.values(NODE_MIN_VERSION_BY_MAJOR).map(dotted).reverse().join(' / ')}`,
);

function noBaselineMessage(product) {
  return `This tool has no security baseline for this ${product} major version, so the version check did not run. Update the tool, or compare the image version with the ${product} security releases yourself.`;
}
const PG_NO_BASELINE = noBaselineMessage('PostgreSQL');
const NODE_NO_BASELINE = noBaselineMessage('Node.js');
const PG_FLOATING = `Floating PostgreSQL image tag does not establish the deployed minor version; compare the version the server reports with ${PG_FLOORS.join(' / ')}.`;
const PGBOUNCER_FLOATING = `Floating PgBouncer image tag does not establish the deployed patch; verify the resolved image digest and running PgBouncer version against ${dotted(PGBOUNCER_FIXED)} or later.`;
const ADMINER_FLOATING = `Floating Adminer image tag does not establish the deployed patch; confirm resolved Adminer ${dotted(ADMINER_FIXED)} or later for GHSA-ppcf-545x-q33p (pre-auth PostgreSQL RCE).`;
const PGPOOL_FLOATING =
  'Floating Pgpool-II image tag does not establish the deployed patch; confirm resolved Pgpool-II 4.7.3 / 4.6.8 / 4.5.13 / 4.4.18 / 4.3.21 or later for CVE-2026-92867 through CVE-2026-92873.';
const NODE_FLOATING =
  'Floating Node.js 26 image tag does not establish the deployed patch; confirm resolved Node 26.15.1 or later for CVE-2026-143945.';

// Findings that say "the version is not known", not "this version has a known hole". A report keeps the message of a finding
// but not its detail, so the exact texts are the mark.
const VERSION_NOT_KNOWN_MESSAGES = new Set([
  PG_UNKNOWN_VERSION,
  PGBOUNCER_UNKNOWN_VERSION,
  ADMINER_UNKNOWN_VERSION,
  PGPOOL_UNKNOWN_VERSION,
  NODE_UNKNOWN_VERSION,
  PG_NO_BASELINE,
  NODE_NO_BASELINE,
  PG_FLOATING,
  PGBOUNCER_FLOATING,
  ADMINER_FLOATING,
  PGPOOL_FLOATING,
  NODE_FLOATING,
]);
const isVersionNotKnown = (message) => VERSION_NOT_KNOWN_MESSAGES.has(message);

// Every line lookup below is for a quoted key that ends with one of these package names.
const RULE_PACKAGES = [...new Set([...NPM_RULES.map((rule) => rule.pkg), ...Object.keys(OTEL_DB_USER_FIXED)])];
const RULE_PACKAGE_SET = new Set(RULE_PACKAGES);

// One pass over the raw text. Maps the text between two consecutive double quotes on one line, when it
// ends with a rule package name, to the first line it occurs on. A needle '"key"' whose key holds no
// double quote and no line break occurs on a line exactly when such a quoted span on that line equals
// the key, so a lookup returns the line the earlier top-down String.includes scan returned, without
// rescanning the file for every flagged entry (that scan was quadratic in the number of entries).
// A key that holds a double quote never equals a span; it falls through to the next needle.
function quotedSpanLines(text) {
  const first = new Map();
  let line = 1;
  let open = -1;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 34) {
      if (
        open !== -1 &&
        RULE_PACKAGES.some((name) => i - open - 1 >= name.length && text.startsWith(name, i - name.length))
      ) {
        const inner = text.slice(open + 1, i);
        if (!first.has(inner)) first.set(inner, line);
      }
      open = i;
    } else if (c === 10 || c === 13) {
      // Line breaks as text.split(/\r\n|\r|\n/) counts them; a quoted span never crosses one.
      if (c === 13 && text.charCodeAt(i + 1) === 10) i++;
      line++;
      open = -1;
    }
  }
  return first;
}

// Same order as before: the exact lockfile key, then "node_modules/<name>", then "<name>", then line 1.
function findPackageLine(spans, pkgName, exactLockKey) {
  for (const key of [exactLockKey, 'node_modules/' + pkgName, pkgName]) {
    if (!key) continue;
    const line = spans.get(key);
    if (line !== undefined) return line;
  }
  return 1;
}

function inspectLockOrManifest(text, filePath) {
  const findings = [];
  let data;
  try {
    data = JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    return findings;
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) return findings;
  // Built on the first flagged entry only, so a lockfile with nothing to report costs no extra pass.
  let spans = null;
  const seen = new Set();
  const isManifest = /(?:^|[\\/])package\.json$/i.test(filePath);
  // npm overrides, Yarn resolutions and pnpm.overrides can replace what a pinned meta package or a range installs.
  const readMetaPins =
    isManifest &&
    !someText([data.overrides, data.resolutions, data.pnpm?.overrides], (text) =>
      /@opentelemetry\/(?:instrumentation-|auto-instrumentations-node)/.test(text),
    );
  // Instrumentations below their fixed version: package name -> line.
  const otelBelow = new Map();
  const installed = new Set();

  function checkPkg(pkgName, rawVersion, exactLockKey) {
    const parsed = parseSemver(rawVersion);
    installed.add(pkgName);
    const otelFixed = Object.hasOwn(OTEL_DB_USER_FIXED, pkgName) ? OTEL_DB_USER_FIXED[pkgName] : null;
    if (otelFixed && !otelBelow.has(pkgName)) {
      if (parsed ? ltVersion(parsed, parseSemver(otelFixed)) : readMetaPins && rangeStaysBelow(rawVersion, otelFixed)) {
        if (spans === null) spans = quotedSpanLines(text);
        otelBelow.set(pkgName, findPackageLine(spans, pkgName, exactLockKey));
      }
    }
    for (const rule of NPM_RULES) {
      if (rule.pkg !== pkgName) continue;
      if (!rule.anySpec && !(parsed ? rule.test(parsed) : rule.testRange?.(rawVersion))) continue;
      if (rule.manifestOnly && !readMetaPins) continue;
      if (spans === null) spans = quotedSpanLines(text);
      const line = findPackageLine(spans, pkgName, exactLockKey);
      const dedup = `${pkgName}:${line}:${rule.message}`;
      if (seen.has(dedup)) continue;
      seen.add(dedup);
      findings.push({
        file: filePath,
        control: '30',
        line,
        message: rule.message,
        detail: DETAIL_BELOW_FLOOR,
      });
    }
  }

  if (data.packages && typeof data.packages === 'object') {
    for (const [key, entry] of Object.entries(data.packages)) {
      if (!entry || typeof entry !== 'object' || typeof entry.version !== 'string') continue;
      const idx = key.lastIndexOf('node_modules/');
      if (idx === -1) continue;
      const pkgName = key.slice(idx + 'node_modules/'.length);
      checkPkg(pkgName, entry.version, key);
    }
  }
  for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
    const map = data[field];
    if (!map || typeof map !== 'object') continue;
    for (const [pkgName, entry] of Object.entries(map)) {
      const raw = typeof entry === 'string' ? entry : entry && typeof entry.version === 'string' ? entry.version : null;
      if (raw) checkPkg(pkgName, raw, null);
    }
  }
  // auto-instrumentations-node installs all eight. An instrumentation does nothing without its driver, and a lock file lists
  // every installed driver; package.json does not, so there the declared instrumentation counts by itself.
  // A version 1 lock file nests packages below the ones that use them, so there the quoted name is enough.
  const hasDriver = (name) => isManifest || installed.has(name) || (!data.packages && text.includes(`"${name}"`));
  const affected = [...otelBelow.keys()].filter((pkg) => hasDriver(pkg.slice(OTEL_PREFIX.length))).sort();
  if (affected.length) {
    findings.push({
      file: filePath,
      control: '30',
      line: Math.min(...affected.map((pkg) => otelBelow.get(pkg))),
      message: otelDbUserMessage(affected),
      detail: DETAIL_BELOW_FLOOR,
    });
  }
  return findings;
}

function inspectContainerImages(text, filePath) {
  const findings = [];
  const lines = text.split(/\r\n|\r|\n/);
  const buildStages = new Set();
  const unresolved = (line, message) =>
    findings.push({ file: filePath, control: '30', line, message, detail: DETAIL_UNRESOLVED_VERSION });
  const checkImage = (lineText, line) => {
    const image = imageName(lineText, buildStages);
    const pgMatch = lineText.match(PG_IMAGE_RE);
    if (!pgMatch && PG_IMAGE_NAMES.has(image)) unresolved(line, PG_UNKNOWN_VERSION);
    if (pgMatch) {
      const major = Number(pgMatch[1]);
      const minor = pgMatch[2] !== undefined ? Number(pgMatch[2]) : null;
      const minMinor = PG_MIN_MINOR_BY_MAJOR[major];
      if (major < PG_OLDEST_SUPPORTED_MAJOR) {
        findings.push({
          file: filePath,
          control: '30',
          line,
          message:
            'PostgreSQL container image uses an end-of-life major release (<= 14; 14.25 was the final 14.x release, on 2026-11-12); upgrade to a supported patched PostgreSQL version.',
          detail: DETAIL_BELOW_FLOOR,
        });
      } else if (minor === null) {
        unresolved(line, PG_FLOATING);
      } else if (minMinor === undefined) {
        unresolved(line, PG_NO_BASELINE);
      } else if (minor < minMinor) {
        findings.push({
          file: filePath,
          control: '30',
          line,
          message:
            'PostgreSQL container image minor version is below the 2026-11 security patch baseline (upgrade to >= 18.7 / 17.12 / 16.16 / 15.20). It fixes CVE-2026-120154, CVE-2026-14666, CVE-2026-16237, CVE-2026-116311 (row security and views), CVE-2026-19385, CVE-2026-116330 (pg_dump) and others.',
          detail: DETAIL_BELOW_FLOOR,
        });
      }
    }

    const pgbMatch = lineText.match(PGBOUNCER_IMAGE_RE);
    if (!pgbMatch && image === 'pgbouncer') unresolved(line, PGBOUNCER_UNKNOWN_VERSION);
    if (pgbMatch) {
      const majorOnly = pgbMatch[2] === undefined;
      const floating = pgbMatch[3] === undefined;
      const ver = {
        major: Number(pgbMatch[1]),
        minor: majorOnly ? 0 : Number(pgbMatch[2]),
        patch: floating ? 0 : Number(pgbMatch[3]),
      };
      const below = majorOnly
        ? ver.major < PGBOUNCER_FIXED.major
        : ltVersion(ver, floating ? PGBOUNCER_FIXED_LINE : PGBOUNCER_FIXED);
      if (below) {
        findings.push({
          file: filePath,
          control: '30',
          line,
          message:
            'PgBouncer container image is below 1.26.2, which fixed ten CVEs (CVE-2026-145678 to CVE-2026-145687) such as an auth_query NULL->"md5" bypass and CopyData smuggling between clients; 1.24.1 to 1.26.1 fixed twelve more (CVE-2025-2291 to CVE-2026-107350). Upgrade to >= 1.26.2.',
          detail: DETAIL_BELOW_FLOOR,
        });
      } else if (floating) {
        unresolved(line, PGBOUNCER_FLOATING);
      }
    }

    const pgadminMatch = lineText.match(PGADMIN_IMAGE_RE);
    if (pgadminMatch) {
      const ver = {
        major: Number(pgadminMatch[1]),
        minor: Number(pgadminMatch[2]),
        patch: pgadminMatch[3] !== undefined ? Number(pgadminMatch[3]) : 0,
      };
      if (ltVersion(ver, { major: 9, minor: 20, patch: 0 })) {
        findings.push({
          file: filePath,
          control: '30',
          line,
          message:
            'pgAdmin 4 container image is below 9.20; 9.20 (2026-12-10) fixed 14 security issues including CVE-2026-145783, a server-mode Kerberos authentication bypass (4.30-9.19) that grants an administrator session without a ticket. Upgrade to >= 9.20 and check AUTHENTICATION_SOURCES for kerberos.',
          detail: DETAIL_BELOW_FLOOR,
        });
      }
    }

    const adminerMatch = lineText.match(ADMINER_IMAGE_RE);
    if (!adminerMatch && image === 'adminer') unresolved(line, ADMINER_UNKNOWN_VERSION);
    if (adminerMatch) {
      const majorOnly = adminerMatch[2] === undefined;
      const floating = adminerMatch[3] === undefined;
      const ver = {
        major: Number(adminerMatch[1]),
        minor: majorOnly ? 0 : Number(adminerMatch[2]),
        patch: floating ? 0 : Number(adminerMatch[3]),
      };
      const below = majorOnly
        ? ver.major < ADMINER_FIXED.major
        : ltVersion(ver, floating ? ADMINER_FIXED_LINE : ADMINER_FIXED);
      const couldBeBelow = majorOnly
        ? ver.major === ADMINER_FIXED.major
        : ver.major === ADMINER_FIXED.major && ver.minor === ADMINER_FIXED.minor;
      if (below) {
        findings.push({
          file: filePath,
          control: '30',
          line,
          message:
            'Adminer container image is below 6.3.4 (GHSA-ppcf-545x-q33p CVSS 9.8 pre-auth PostgreSQL RCE and GHSA-g58q-jvwr-x3pg CVSS 8.0; no CVE assigned); upgrade to >= 6.3.4 and restrict Adminer from public networks.',
          detail: DETAIL_BELOW_FLOOR,
        });
      } else if (floating && couldBeBelow) {
        unresolved(line, ADMINER_FLOATING);
      }
    }

    const pgpoolMatch = lineText.match(PGPOOL_IMAGE_RE);
    if (!pgpoolMatch && PGPOOL_IMAGE_NAMES.has(image)) unresolved(line, PGPOOL_UNKNOWN_VERSION);
    if (pgpoolMatch) {
      const major = Number(pgpoolMatch[1]);
      const minor = Number(pgpoolMatch[2]);
      const patch = pgpoolMatch[3] !== undefined ? Number(pgpoolMatch[3]) : null;
      const minPatch = PGPOOL_MIN_PATCH_BY_MINOR[`${major}.${minor}`];
      if (major < 4 || (major === 4 && minor < 3)) {
        findings.push({
          file: filePath,
          control: '30',
          line,
          message:
            'Pgpool-II container image uses an end-of-life release line (< 4.3); upgrade to a patched Pgpool-II release (>= 4.7.3 / 4.6.8 / 4.5.13 / 4.4.18 / 4.3.21) fixing CVE-2026-92867 through CVE-2026-92873.',
          detail: DETAIL_BELOW_FLOOR,
        });
      } else if (minPatch !== undefined && patch === null) {
        unresolved(line, PGPOOL_FLOATING);
      } else if (minPatch !== undefined && patch !== null && patch < minPatch) {
        findings.push({
          file: filePath,
          control: '30',
          line,
          message:
            'Pgpool-II container image is below the 2026 security patch baseline (4.7.3 / 4.6.8 / 4.5.13 / 4.4.18 / 4.3.21, fixing CVE-2026-92867 through CVE-2026-92873); upgrade to a patched Pgpool-II release.',
          detail: DETAIL_BELOW_FLOOR,
        });
      }
    }

    const pgvectorMatch = lineText.match(PGVECTOR_IMAGE_RE);
    if (pgvectorMatch) {
      const ver = {
        major: Number(pgvectorMatch[1]),
        minor: Number(pgvectorMatch[2]),
        patch: Number(pgvectorMatch[3]),
      };
      if (ltVersion(ver, { major: 0, minor: 8, patch: 7 })) {
        findings.push({
          file: filePath,
          control: '30',
          line,
          message:
            'pgvector container image is below 0.8.7 (CVE-2026-103484 IVFFlat index-build OOB write CVSS 8.8; versions <= 0.8.1 also affected by CVE-2026-3172 parallel HNSW buffer overflow); upgrade to >= 0.8.7 and restrict runtime index-creation privileges.',
          detail: DETAIL_BELOW_FLOOR,
        });
      }
    }

    const pgvsMatch = lineText.match(PGVECTORSCALE_IMAGE_RE);
    if (pgvsMatch) {
      const ver = {
        major: Number(pgvsMatch[1]),
        minor: Number(pgvsMatch[2]),
        patch: Number(pgvsMatch[3]),
      };
      if (ltVersion(ver, { major: 0, minor: 9, patch: 1 })) {
        findings.push({
          file: filePath,
          control: '30',
          line,
          message:
            'pgvectorscale container image is below 0.9.1 (CVE-2026-116489: type confusion via unqualified DiskANN operator classes, CVSS 7.7, KISA KNVD 2026-10-26); upgrade to >= 0.9.1.',
          detail: DETAIL_BELOW_FLOOR,
        });
      }
    }

    const nodeMatch = image === 'node' ? lineText.match(NODE_IMAGE_RE) : null;
    if (!nodeMatch && image === 'node') unresolved(line, NODE_UNKNOWN_VERSION);
    if (nodeMatch) {
      const major = Number(nodeMatch[1]);
      const minor = nodeMatch[2] !== undefined ? Number(nodeMatch[2]) : null;
      const patch = nodeMatch[3] !== undefined ? Number(nodeMatch[3]) : null;
      if (major < NODE_OLDEST_SUPPORTED_MAJOR || NODE_UNSUPPORTED_ODD_MAJORS.has(major)) {
        findings.push({
          file: filePath,
          control: '30',
          line,
          message:
            'Node.js container image uses an end-of-life or unsupported release line (<= 20, 21, 23, or 25); upgrade to a patched LTS/Current release (>= 22.24.0, >= 24.24.0, or >= 26.15.1).',
          detail: DETAIL_BELOW_FLOOR,
        });
      } else if (major === 26 && patch === null && (minor === null || minor >= 15)) {
        unresolved(line, NODE_FLOATING);
      } else {
        const floor = NODE_MIN_VERSION_BY_MAJOR[major];
        if (!floor) unresolved(line, NODE_NO_BASELINE);
        else if (minor !== null) {
          const below =
            patch === null
              ? minor < floor.minor
              : ltVersion({ major, minor, patch }, floor);
          if (below) {
            findings.push({
              file: filePath,
              control: '30',
              line,
              message:
                'Node.js container image is below the 2026-12 security patch baseline (>= 22.24.0 / >= 24.24.0 / >= 26.15.1; fixes CVE-2026-143941 (HTTP/2 use-after-free), CVE-2026-143942, CVE-2026-143943, CVE-2026-143948 and others); upgrade to a patched release.' +
                (major === 26 ? ' Node 26 only: CVE-2026-143945 is fixed in 26.15.1.' : ''),
              detail: DETAIL_BELOW_FLOOR,
            });
          }
        }
      }
    }
  };
  let open = ''; // the instruction that this line goes on with
  let inFrom = false; // a FROM line with its image goes on, so the name of the stage can still follow
  for (let i = 0; i < lines.length; i++) {
    if (/^\s*#/.test(lines[i])) continue;
    const text = open + lines[i];
    for (const lineText of imageLines(text)) checkImage(lineText, i + 1);
    const stage = BUILD_STAGE_RE.exec(inFrom ? 'FROM image ' + text : text);
    if (stage) buildStages.add(stage[1].toLowerCase());
    inFrom = (inFrom || /^\s*FROM\s/i.test(text)) && /\\\s*$/.test(text);
    const instruction = OPEN_INSTRUCTION_RE.exec(text);
    open = instruction ? instruction[1] + ' ' : '';
  }
  return findings;
}

// Shared helper for concrete pinned versions discovered in pnpm-lock.yaml and yarn.lock.
// Strictly checks pinned versions against NPM_RULES (excluding manifestOnly) and OTEL_DB_USER_FIXED;
// never resolves ranges, workspaces, or overrides (partial-coverage honesty remains in report-coverage.cjs).
function createLockEntryEvaluator(filePath) {
  const findings = [];
  const seen = new Set();
  const otelBelow = new Map();
  const installed = new Set();

  function evaluate(pkgName, rawVersion, line) {
    if (!pkgName) return;
    installed.add(pkgName);
    if (!RULE_PACKAGE_SET.has(pkgName)) return;
    const parsed = parseSemver(rawVersion);
    const otelFixed = Object.hasOwn(OTEL_DB_USER_FIXED, pkgName) ? OTEL_DB_USER_FIXED[pkgName] : null;
    if (otelFixed && parsed && !otelBelow.has(pkgName) && ltVersion(parsed, parseSemver(otelFixed))) {
      otelBelow.set(pkgName, line);
    }
    for (const rule of NPM_RULES) {
      if (rule.pkg !== pkgName || rule.manifestOnly) continue;
      if (!rule.anySpec && !(parsed && rule.test(parsed))) continue;
      const dedup = `${pkgName}:${line}:${rule.message}`;
      if (seen.has(dedup)) continue;
      seen.add(dedup);
      findings.push({
        file: filePath,
        control: '30',
        line,
        message: rule.message,
        detail: DETAIL_BELOW_FLOOR,
      });
    }
  }

  function finalize() {
    const affected = [...otelBelow.keys()].filter((pkg) => installed.has(pkg.slice(OTEL_PREFIX.length))).sort();
    if (affected.length) {
      findings.push({
        file: filePath,
        control: '30',
        line: Math.min(...affected.map((pkg) => otelBelow.get(pkg))),
        message: otelDbUserMessage(affected),
        detail: DETAIL_BELOW_FLOOR,
      });
    }
    return findings;
  }

  return { evaluate, finalize };
}

// Strict linear-time O(N) pnpm-lock.yaml (v5/v6/v8/v9) concrete package entry scanner.
// Reads `packages:` (and `snapshots:` only when `packages:` was absent) keys like:
//   `  pg@8.18.0:` | `  /@feathersjs/knex@5.0.3:` | `  '/@mikro-orm/core@6.6.10(pg@8.20.0)':` | `  /pg/8.18.0:`
const PNPM_TOP_SECTION_RE = /^([A-Za-z][A-Za-z0-9_-]{0,63}):\s*$/;
function parsePnpmPackageKey(rawKey) {
  let s = rawKey.trim();
  if (s.endsWith(':')) s = s.slice(0, -1).trim();
  if ((s.startsWith("'") && s.endsWith("'")) || (s.startsWith('"') && s.endsWith('"'))) {
    s = s.slice(1, -1);
  }
  if (s.startsWith('/')) s = s.slice(1);
  const parenIdx = s.indexOf('(');
  if (parenIdx !== -1) s = s.slice(0, parenIdx);
  const stripPeer = (ver) => {
    const uIdx = ver.indexOf('_');
    return uIdx !== -1 ? ver.slice(0, uIdx) : ver;
  };
  if (s.startsWith('@')) {
    const scopeSlash = s.indexOf('/');
    if (scopeSlash <= 1) return null;
    const atIdx = s.indexOf('@', scopeSlash + 1);
    const secondSlash = s.indexOf('/', scopeSlash + 1);
    if (atIdx !== -1 && (secondSlash === -1 || atIdx < secondSlash)) {
      return { name: s.slice(0, atIdx), version: stripPeer(s.slice(atIdx + 1)) };
    }
    if (secondSlash > scopeSlash + 1) {
      return { name: s.slice(0, secondSlash), version: stripPeer(s.slice(secondSlash + 1)) };
    }
    return null;
  }
  const atIdx = s.indexOf('@');
  const firstSlash = s.indexOf('/');
  if (atIdx > 0 && (firstSlash === -1 || atIdx < firstSlash)) {
    return { name: s.slice(0, atIdx), version: stripPeer(s.slice(atIdx + 1)) };
  }
  if (firstSlash > 0) {
    return { name: s.slice(0, firstSlash), version: stripPeer(s.slice(firstSlash + 1)) };
  }
  return null;
}

const PNPM_IMPORTER_DEP_KEY_RE = /^ {6}['"]?(@?[A-Za-z0-9._/-]{1,214})['"]?:\s*(.*)$/;
const PNPM_IMPORTER_VER_RE = /^ {8}version:\s*['"]?([^\s'"]{1,128})['"]?\s*$/;

function stripPnpmPeerSuffix(rawVer) {
  let v = rawVer.trim();
  const paren = v.indexOf('(');
  if (paren !== -1) v = v.slice(0, paren);
  const under = v.indexOf('_');
  if (under !== -1) v = v.slice(0, under);
  return v.trim();
}

function inspectPnpmLockYaml(text, filePath) {
  const lines = text.replace(/^\uFEFF/, '').split(/\r\n|\r|\n/);
  const evaluator = createLockEntryEvaluator(filePath);
  let section = '';
  let sawPackagesSection = false;
  let inImporterDeps = false;
  let importerPkg = null;
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (!raw || raw[0] === '#') continue;
    if (raw[0] !== ' ' && raw[0] !== '\t') {
      const sec = PNPM_TOP_SECTION_RE.exec(raw);
      section = sec ? sec[1] : '';
      if (section === 'packages') sawPackagesSection = true;
      inImporterDeps = false;
      importerPkg = null;
      continue;
    }
    if (section === 'importers') {
      if (raw.length > 512) continue;
      if (raw.startsWith('    ') && raw[4] !== ' ' && raw[4] !== '\t') {
        const sub = raw.trim();
        inImporterDeps =
          sub === 'dependencies:' ||
          sub === 'devDependencies:' ||
          sub === 'optionalDependencies:' ||
          sub === 'peerDependencies:';
        importerPkg = null;
        continue;
      }
      if (!inImporterDeps) continue;
      if (raw.startsWith('      ') && raw[6] !== ' ' && raw[6] !== '\t') {
        const dm = PNPM_IMPORTER_DEP_KEY_RE.exec(raw);
        if (!dm) {
          importerPkg = null;
          continue;
        }
        importerPkg = dm[1];
        const inlineVal = dm[2].trim().replace(/^['"]|['"]$/g, '');
        if (inlineVal && !inlineVal.startsWith('{')) {
          const ver = stripPnpmPeerSuffix(inlineVal);
          if (ver) evaluator.evaluate(importerPkg, ver, i + 1);
          importerPkg = null;
        }
        continue;
      }
      if (importerPkg && raw.startsWith('        ')) {
        const vm = PNPM_IMPORTER_VER_RE.exec(raw);
        if (vm) {
          const ver = stripPnpmPeerSuffix(vm[1]);
          if (ver) evaluator.evaluate(importerPkg, ver, i + 1);
          importerPkg = null;
        }
      }
      continue;
    }
    if (section !== 'packages' && !(section === 'snapshots' && !sawPackagesSection)) continue;
    // Direct child of `packages:` / `snapshots:` has exactly 2 leading spaces and ends with `:` or `: {}`.
    if (raw.length > 512 || !raw.startsWith('  ') || raw[2] === ' ' || raw[2] === '\t') continue;
    let trimmed = raw.trim();
    if (trimmed.startsWith('#')) continue;
    if (trimmed.endsWith(': {}')) trimmed = trimmed.slice(0, -3);
    if (!trimmed.endsWith(':')) continue;
    const parsed = parsePnpmPackageKey(trimmed);
    if (parsed && parsed.name && parsed.version) {
      evaluator.evaluate(parsed.name, parsed.version, i + 1);
    }
  }
  return evaluator.finalize();
}

// Strict linear-time O(N) yarn.lock (Classic v1 + Berry v2/v3/v4) concrete pinned-version scanner.
const YARN_VERSION_LINE_RE = /^\s{1,8}version(?::\s{1,8}|\s{1,8})['"]?([^\s'"]{1,64})['"]?\s*$/;
function parseYarnHeaderPackages(headerLine) {
  let body = headerLine.trim();
  if (!body.endsWith(':')) return [];
  body = body.slice(0, -1).trim();
  const names = new Set();
  for (const part of body.split(',')) {
    if (names.size >= 16) break;
    // Yarn Berry wraps multi-specifier headers in one outer quote pair (`"pkgA@npm:^1, pkgB@npm:^2":`),
    // so strip leading and trailing quote characters independently on each comma-separated token.
    const tok = part.trim().replace(/^['"]+|['"]+$/g, '').trim();
    if (!tok || tok === '__metadata') continue;
    const atIdx = tok.indexOf('@', tok.startsWith('@') ? 1 : 0);
    if (atIdx <= 0) continue;
    const pkgName = tok.slice(0, atIdx);
    if (pkgName && pkgName.length <= 214) names.add(pkgName);
  }
  return [...names];
}

function inspectYarnLock(text, filePath) {
  const lines = text.replace(/^\uFEFF/, '').split(/\r\n|\r|\n/);
  const evaluator = createLockEntryEvaluator(filePath);
  let currentPkgs = [];
  let headerLine = 1;
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (!raw || !raw.trim()) {
      currentPkgs = [];
      continue;
    }
    if (raw[0] === '#') continue;
    if (raw[0] !== ' ' && raw[0] !== '\t') {
      currentPkgs = raw.length <= 2048 ? parseYarnHeaderPackages(raw) : [];
      headerLine = i + 1;
      continue;
    }
    if (currentPkgs.length === 0 || raw.length > 256) continue;
    const verMatch = YARN_VERSION_LINE_RE.exec(raw);
    if (verMatch) {
      for (const pkgName of currentPkgs) {
        evaluator.evaluate(pkgName, verMatch[1], headerLine);
      }
      currentPkgs = [];
    }
  }
  return evaluator.finalize();
}

function inspectAdvisories(text, filePath) {
  if (typeof text !== 'string' || !text || typeof filePath !== 'string') return [];
  const base = filePath.split(/[\\/]/).pop();
  const lower = base.toLowerCase();
  if (lower === 'package.json' || lower === 'package-lock.json' || lower === 'npm-shrinkwrap.json') {
    return inspectLockOrManifest(text, filePath);
  }
  if (lower === 'pnpm-lock.yaml') {
    return inspectPnpmLockYaml(text, filePath);
  }
  if (lower === 'yarn.lock') {
    return inspectYarnLock(text, filePath);
  }
  // Container files: Dockerfile, Dockerfile.<name>, <name>.Dockerfile (Docker's documented naming for
  // extra Dockerfiles) and (docker-)compose*.yml, the same names lib/workspace.cjs reads.
  if (/^(?:dockerfile(?:\.[\w-]+)?|[\w-]+(?:\.[\w-]+)*\.dockerfile|(?:docker-)?compose(?:\.[\w-]+)*\.ya?ml)$/i.test(base)) {
    return inspectContainerImages(text, filePath);
  }
  return [];
}

// Offline vintage metadata (informed by BioQ /variant data_vintage + not_answered):
// reports the advisory snapshot age and explicit non-covered scopes so stale baselines
// cannot silently read as zero-vulnerability assurance.
function assessAdvisoryVintage(nowOrOpts = Date.now(), maxAgeDaysArg = 90) {
  const dayMs = 86_400_000;
  let asOf = ADVISORY_BASELINE_AS_OF;
  let nowMs = Date.now();
  let maxAgeDays = maxAgeDaysArg;
  if (nowOrOpts && typeof nowOrOpts === 'object' && !(nowOrOpts instanceof Date)) {
    if (typeof nowOrOpts.asOf === 'string' && nowOrOpts.asOf) asOf = nowOrOpts.asOf;
    if (nowOrOpts.nowMs !== undefined) nowMs = Number(nowOrOpts.nowMs);
    else if (nowOrOpts.now instanceof Date) nowMs = nowOrOpts.now.getTime();
    if (nowOrOpts.maxAgeDays !== undefined) maxAgeDays = Number(nowOrOpts.maxAgeDays);
  } else if (nowOrOpts instanceof Date) {
    nowMs = nowOrOpts.getTime();
  } else if (nowOrOpts !== undefined) {
    nowMs = Number(nowOrOpts);
  }
  const parsedAsOf = Date.parse(`${asOf}T00:00:00Z`);
  const ageMs = Number.isFinite(parsedAsOf) && Number.isFinite(nowMs) ? nowMs - parsedAsOf : null;
  const ageDays = ageMs !== null ? Math.floor(ageMs / dayMs) : null;
  let status = 'unconfirmed';
  if (ageMs !== null) {
    if (parsedAsOf - nowMs > dayMs) status = 'future';
    else if (ageMs > maxAgeDays * dayMs) status = 'stale';
    else status = 'fresh';
  }
  return {
    asOf,
    asOfBasis: 'offline_advisory_baseline',
    ageDays,
    maxAgeDays,
    status,
    notAnswered: [...ADVISORY_NOT_ANSWERED],
  };
}

// Offline unit-bearing advisory floor values for the unitConsensusEnvelope report contract.
// Every source is listed separately (vendor / nvd / knvd are never merged into one number).
function listAdvisoryMeasurements() {
  const out = [];
  for (const [major, minor] of Object.entries(PG_MIN_MINOR_BY_MAJOR)) {
    out.push({
      quantity: `postgresql_minor_${major}`,
      value: minor,
      unit: 'minor_version',
      source: 'vendor',
      sourceRelease: major === '19' ? '2026-11-19' : '2026-11-12',
    });
  }
  for (const [major, floor] of Object.entries(NODE_MIN_VERSION_BY_MAJOR)) {
    out.push({
      quantity: `node_minor_${major}`,
      value: floor.minor,
      unit: 'minor_version',
      source: 'vendor',
      sourceRelease: '2026-12-09',
    });
  }
  out.push({ quantity: 'node_patch_26_15', value: 1, unit: 'patch_version',
    source: 'vendor', sourceRelease: '2026-12-17' });
  out.push({
    quantity: 'pgbouncer_patch_1_26',
    value: PGBOUNCER_FIXED.patch,
    unit: 'patch_version',
    source: 'vendor',
    sourceRelease: '2026-12-15',
  });
  // Domestic cross-check sources kept separate from vendor entries.
  out.push({
    quantity: 'postgresql_minor_18',
    value: 7,
    unit: 'minor_version',
    source: 'knvd',
    sourceRelease: '2026-12-11',
  });
  out.push({
    quantity: 'pgbouncer_patch_1_26',
    value: PGBOUNCER_FIXED.patch,
    unit: 'patch_version',
    source: 'knvd',
    sourceRelease: '2026-12-29',
  });
  return out;
}

module.exports = {
  ADVISORY_BASELINE_AS_OF,
  listAdvisoryMeasurements,
  ADVISORY_NOT_ANSWERED,
  assessAdvisoryVintage,
  parseSemver,
  postgresObjectNeedsPatch,
  inspectAdvisories,
  inspectPnpmLockYaml,
  inspectYarnLock,
  isVersionNotKnown,
  PG_MIN_MINOR_BY_MAJOR,
  NODE_MIN_VERSION_BY_MAJOR,
};
