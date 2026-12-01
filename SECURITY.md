# Security Policy

## Scope and Trust Model

`node-pg-defense` is a local, zero-runtime-dependency Node.js static analyzer and narrowly bounded AST codemod for Node.js + PostgreSQL applications.

- **Read-only inspection (`check`)**: reads eligible UTF-8 text files inside the selected package root (`lib/workspace.cjs`, `lib/controls.cjs`, `lib/unicode.cjs`, `lib/js-scan.cjs`, `lib/js-parse.cjs`, `lib/sql-scan.cjs`, `lib/config-scan.cjs`, `lib/advisories.cjs`), never executes target application code, never loads target `node_modules`, and never opens database or network connections.
- **Bounded edits (`apply` / `restore`)**: modifies only verified single-argument `pg.Pool` / `pg.Client` `SELECT ... WHERE ...` templates inside the selected package, refuses files with hidden bidirectional or invisible Unicode controls, verifies SHA-256 hashes before write and restore, flushes backup files and (on POSIX) journal directory entries before replacing source files, and records content-free lifecycle entries in `.node-pg-defense/events.jsonl` via crash-safe tail-recovering `appendLineDurable()` (`lib/workspace.cjs`).
- **Bundled parser integrity**: `vendor/acorn.cjs` (acorn 8.19.0) is verified against the SHA-256 digest recorded in [vendor/README.md](vendor/README.md) by `test/integrity.test.cjs` on every test run. `lib/js-parse.cjs` is the only module that loads the parser. It leaves the bundled file unchanged and extends the parser class at run time, so that the time to parse one file does not grow with the square of the number of declarations in one scope or of the same-named groups in one regular expression literal (`test/v060-parse.test.cjs`). For that reason the pattern of a regular expression literal is not validated, and its `Literal.value` is `null`. Input that has more than 128 scopes open at once (the top-level scope included), more than 128 labels, loops and `switch` statements open at once inside one function body, or more than 32 class bodies open at once is refused with a syntax error, which bounds the work the parser does once per open level; such a file is reported as one that could not be parsed.
- **Bidirectional doc-vs-code parity & adversarial audit protocol**: `scripts/check-doc-parity.cjs` (run inside `test/integrity.test.cjs` and CI) mechanically checks CLI `--flag` parity, emitted `errorCode` / `SKIP_REASONS` parity, 38-control catalogue parity (`docs/controls.md`), `SECURITY.md` module/test coverage, release badge alignment, and fail-closed validation of `node-pg-defense/security-audit-report/v1` audit reports ([audit protocol](docs/security-audit-protocol.md)).
- **Prompt-injection hygiene boundary**: instructions in `skills/node-pg-defense/SKILL.md` and invisible-Unicode checks are defense-in-depth hygiene, not a mathematical guarantee against adaptive prompt injection (see `arXiv:2510.09023`). Enforcement of write boundaries remains in deterministic engine checks (`lib/workspace.cjs`, `lib/refactor.cjs`, and host permissions).
- **Release integrity**: tagged releases under `refs/tags/v*` are protected against updates and deletions by a repository tag ruleset. Because a repository administrator can alter settings, release integrity is additionally anchored by published `SHA256SUMS.txt` digests verified against the git tag archive.

## Reporting a Vulnerability

If you discover a security vulnerability in `node-pg-defense` (for example, a path-traversal bypass in `lib/workspace.cjs`, an unsound codemod rewrite in `lib/refactor.cjs`, or a scan that takes super-linear time on one file within the size limits, such as a regex denial-of-service vector in `lib/controls.cjs` or a lockfile lookup in `lib/advisories.cjs` that rescans the file for every entry):

1. If GitHub Private Vulnerability Reporting is enabled on this repository, use the **Security → Report a vulnerability** form to submit details privately.
2. Otherwise, open a minimal public issue asking for a private contact channel without posting exploit payloads, customer data, or credentials.

Please include reproduction steps using synthetic fixtures only, the Node.js version, OS, and the commit or release tag tested.
