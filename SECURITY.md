# Security Policy

## Scope and Trust Model

`node-pg-defense` is a local, zero-runtime-dependency Node.js static analyzer and narrowly bounded AST codemod for Node.js + PostgreSQL applications.

- **Read-only inspection (`check`)**: reads eligible UTF-8 text files inside the selected package root, never executes target application code, never loads target `node_modules`, and never opens database or network connections.
- **Bounded edits (`apply` / `restore`)**: modifies only verified single-argument `pg.Pool` / `pg.Client` `SELECT ... WHERE ...` templates inside the selected package, refuses files with hidden bidirectional or invisible Unicode controls, verifies SHA-256 hashes before write and restore, and flushes backup files and (on POSIX) journal directory entries before replacing source files.
- **Bundled parser integrity**: `vendor/acorn.cjs` (acorn 8.19.0) is verified against the SHA-256 digest recorded in [vendor/README.md](vendor/README.md) by `test/integrity.test.cjs` on every test run.
- **Prompt-injection hygiene boundary**: instructions in `skills/node-pg-defense/SKILL.md` and invisible-Unicode checks are defense-in-depth hygiene, not a mathematical guarantee against adaptive prompt injection (see `arXiv:2510.09023`). Enforcement of write boundaries remains in deterministic engine checks (`lib/workspace.cjs`, `lib/refactor.cjs`, and host permissions).
- **Release integrity**: tagged releases under `refs/tags/v*` are protected against updates and deletions by a repository tag ruleset. Because a repository administrator can alter settings, release integrity is additionally anchored by published `SHA256SUMS.txt` digests verified against the git tag archive.

## Reporting a Vulnerability

If you discover a security vulnerability in `node-pg-defense` (for example, a path-traversal bypass in `lib/workspace.cjs`, an unsound codemod rewrite in `lib/refactor.cjs`, or a regex denial-of-service vector in `lib/controls.cjs`):

1. If GitHub Private Vulnerability Reporting is enabled on this repository, use the **Security → Report a vulnerability** form to submit details privately.
2. Otherwise, open a minimal public issue asking for a private contact channel without posting exploit payloads, customer data, or credentials.

Please include reproduction steps using synthetic fixtures only, the Node.js version, OS, and the commit or release tag tested.
