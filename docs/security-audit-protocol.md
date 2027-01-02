# Structured Adversarial Security Audit Protocol

This protocol defines the evidence contract for security and pre-release reviews of `node-pg-defense` and reviewed Node.js + PostgreSQL applications. It adapts the adversarial security-audit discipline from [`shirudo-dev/shirudo`](https://github.com/shirudo-dev/shirudo) (`.agents/skills/security-audit/`, `BSD-2-Clause`, commit `dbdb125e`) to pure-Node.js static analysis and bounded codemod reviews—with zero runtime dependencies and no external code copied.

## 1. Five-Element Finding Contract

Every reported security or correctness finding **must** include all five concrete elements before escalation:

1. **`adversary_and_input`**: Who holds the capability and what exact untrusted input or sequence triggers the path (for example, an HTTP query parameter reaching a raw SQL fragment, a symlinked target file in a package, or a malformed `pg_hba.conf` entry).
2. **`guard`**: Which deterministic check, AST transform, SQL scanner, or path guard is supposed to prevent the issue (exact file and function).
3. **`trust_boundary`**: Which boundary from [`SECURITY.md`](../SECURITY.md) is crossed (read-only `check`, bounded `apply`/`restore`, content-free reporting, invisible-Unicode refusal, or vendored parser integrity).
4. **`broken_goal`**: Which stated security or integrity invariant fails.
5. **`observed_result`**: The concrete failure observed via code inspection or a synthetic fixture reproduction (never real credentials, customer rows, or speculative chains).

### Explicit Not-Findings

Do **not** report any of the following as vulnerabilities:

- Runtime behaviors outside static inspection already disclosed in [`docs/controls.md`](controls.md) (`external-evidence-required`) or [`SECURITY.md`](../SECURITY.md).
- Same-user local adversaries who already hold arbitrary write permission to the plugin directory itself.
- Speculative unverified attack chains without a reachable code path or synthetic witness.

## 2. Mandatory Self-Refutation ("Refute it")

Before reporting any candidate finding, attempt to refute it:

- Check upstream path canonicalization (`targetPath`, `safeParts`, `realpathSync.native`), AST literal/comment guards, SHA-256 pre-write checks, and `O_NOFOLLOW` / `lstatSync` checks.
- Record `refutation_attempted: true` and a concise `refutation_summary` stating why the finding survived refutation (or discard the candidate if refuted).

## 3. Global Sibling-Path Variant Hunting

Once a bug class is confirmed in one path, hunt all sibling paths (`variant_hunt_paths`) across:

- Parallel scanners (`lib/js-scan.cjs`, `lib/sql-scan.cjs`, `lib/config-scan.cjs`, `lib/advisories.cjs`, `lib/pqc-scan.cjs`, `lib/controls.cjs`, `lib/unicode.cjs`) and the parser entry point (`lib/js-parse.cjs`) used by `lib/js-scan.cjs`, `lib/pqc-scan.cjs`, through `lib/controls.cjs`, and by the codemod analysis in `lib/refactor.cjs`.
- Parallel mutation and recovery paths (`atomicApply`, `restoreLatest`, `replaceFile`, `appendLineDurable`, `recoverTrailingLine`).
- All host entrypoints (`scripts/pg-defense.cjs`, `scripts/install.cjs`, `scripts/install-host.cjs`, `scripts/verify-postgres.cjs`, `scripts/verify-pqc.cjs`).

## 4. Bidirectional Claims ↔ Code Verification

Enforced mechanically by `node scripts/check-doc-parity.cjs` and `test/integrity.test.cjs`:

- **CLI flags (`README.md` / `SKILL.md` / `docs/*.md` ↔ `scripts/*.cjs`)**: zero phantom documented flags and zero undocumented public CLI flags.
- **Emitted error codes (`lib/workspace.cjs`, `lib/operation-input.cjs`, `lib/operation-signature.cjs` and `scripts/pg-defense.cjs` ↔ `NEXT_LEGAL_STEPS`)**: every emitted CLI error code (`INVALID_OPTIONS`, `INVALID_PROJECT`, `INVALID_MANIFEST`, `MISSING_PG_EVIDENCE`, `NOTHING_TO_READ`, `FILE_LIMIT_EXCEEDED`, `BUDGET_EXCEEDED`, `GIT_REQUIRED`, `LOCK_PRESENT`, `UNFINISHED_CHANGESET`, `CONFLICT_CHANGED`, `FILE_MISSING`, `BACKUP_INTEGRITY`, `INVALID_JOURNAL`, `HISTORY_ORIGIN_UNKNOWN`, `UNSAFE_STATE_DIR`, `UNSAFE_PATH`, `DUPLICATE_TARGET`, `OVERSIZED_EDIT`, `FILE_NOT_ANALYSED`, `INVALID_APPEND_LINE`, `INVALID_REPORT`, `EVIDENCE_AUTH_FAILED`, `PQC_UNSUPPORTED_RUNTIME`) has deterministic recovery guidance, and `SKIP_REASONS` (`symlink`, `missing`, `not_regular_file`, `oversized`, `binary`, `invalid_utf8`, `unreadable`, `unreadable_folder`, `internal_error`) stay aligned.
- **73-control catalogue (`lib/controls.cjs` ↔ `docs/controls.md`)**: every control ID (`01`–`73`), title, and category (`1`–`12`) matches bidirectionally.
- **Revisit diff (`pg-defense.cjs diff`)**: compare two JSON check reports offline with `node scripts/pg-defense.cjs diff --before before.json --after after.json --json` to identify observations under new controls (`revealed`), newly seen or absent warnings (`appeared`, `disappeared`), line shifts (`moved`), and repeated observations (`unchanged`). Review `unassessed` paths and `ambiguous` groups separately. Check [comparison limits](report-comparison.md) before making any claims about fixes or regressions.
- **`SECURITY.md` claims ↔ code & tests**: every cited repo file exists and every core defense module has test coverage.

## 5. Three-State Coverage Matrix

Partition every audited surface into three pairwise-disjoint buckets:

| State | Meaning |
| --- | --- |
| `read_clean` | Inspected directly and no unrefuted findings remain. |
| `not_read` | Not inspected in this pass; never imply clean coverage. |
| `out_of_scope` | Explicitly excluded with documented rationale. |

## 6. Machine-Checkable Audit Report Validation (`node-pg-defense/security-audit-report/v1`)

Validate an audit report JSON fail-closed alongside all repository doc-vs-code parity gates:

```sh
node scripts/check-doc-parity.cjs --root . --json
node scripts/check-doc-parity.cjs --root . --audit-report audit-report.json --json
```
