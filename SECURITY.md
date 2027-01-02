# Security policy

What the tool protects, which version gets fixes, how to report a hole, and what happens after that. The technical part begins at [How the boundaries are built](#how-the-boundaries-are-built).

## What is protected

You may run the tool on a project that somebody else wrote. For every project folder:

- `check` changes no file, runs no code of the project and opens no connection to a database or to another computer. One exception, on Windows: a `.git` that came with the project can lead Git to a file on another computer. Windows then connects to that computer and may sign you in there. [What to do](#known-limits).
- `apply` and `restore` write only inside the folder that you name. `apply` keeps a copy of every file before it changes the file, and both stop before the first write when a file is not the one they expect. They use no change history that came with the project.
- A rule that finds a password or a key prints the file and the line, not the value. The list of SQL places can print a short text of the source: [What a report shows](#what-a-report-shows) says which.
- A file that was made to hold up `check` meets a limit. The cases that still take long are named under [Known limits](#known-limits).

A way around one of these that is not named under [Known limits](#known-limits) is a vulnerability, and so is an automatic edit that changes what the code means. A warning that is missing or wrong is an ordinary fault: please write a [public issue](https://github.com/Technoetic/node-pg-defense/issues).

## Which version gets fixes

Only the [newest release](https://github.com/Technoetic/node-pg-defense/releases/latest). Older versions are not repaired. [How to update](docs/upgrade.md) (Korean).

## Reporting a vulnerability

Use the private form of GitHub: [Security → Report a vulnerability](https://github.com/Technoetic/node-pg-defense/security/advisories/new). It is switched on for this repository. You need a GitHub account.

Please write:

- the release or the commit, the version of Node.js and the operating system,
- the steps, with a small project that you made up for the report. Send no real data, no passwords and no code of a customer.

If the form does not open, write a public issue that asks for a private way to talk, without any detail of the fault.

One person maintains this project. No time is promised for an answer or for a repair.

## When a release has a fault

GitHub locks the files and the tag of a published release (every release since v0.30.2), so they cannot be changed or exchanged. A new release with a higher number repairs the fault, and its notes begin with the versions that have it. The notes of an older release may not say that it has the fault, so look at the [newest release](https://github.com/Technoetic/node-pg-defense/releases/latest) from time to time.

Published advisories: [GHSA-6227-4cf7-mc3g](https://github.com/Technoetic/node-pg-defense/security/advisories/GHSA-6227-4cf7-mc3g) and [GHSA-7c4g-4cf3-9f85](https://github.com/Technoetic/node-pg-defense/security/advisories/GHSA-7c4g-4cf3-9f85). v0.34.1 repairs both.

## When the maintainer is away

- The licence is MIT. You may change the tool and pass it on.
- The tool has no dependencies and needs no server. An installed copy keeps working, and `check` needs no network.
- What gets old is the table of known vulnerable versions. It is part of the tool; `check --json` shows its date as `advisoryVintage.asOf`.
- Anybody can go on with a fork. A copy of the repository installs itself from its own folder: `node scripts/install.cjs --host claude --no-apply`.

---

## How the boundaries are built

`node-pg-defense` is a local static analyzer for Node.js and PostgreSQL applications, with a small automatic edit. It has no runtime dependency.

### What `check` reads

`check` reads UTF-8 text files inside the package folder that you name. It never runs code of that package and never loads its `node_modules`. It opens no database or network connection; the one exception, on Windows, is named under [Known limits](#known-limits).

These modules read files, apply the rules and write the report: `lib/workspace.cjs`, `lib/controls.cjs`, `lib/unicode.cjs`, `lib/js-scan.cjs`, `lib/js-parse.cjs`, `lib/sql-scan.cjs`, `lib/config-scan.cjs`, `lib/conninfo.cjs`, `lib/advisories.cjs`, `lib/pqc-scan.cjs`, `lib/tls-groups.cjs`, `lib/contracts.cjs`, `lib/evidence-triangulation.cjs`, `lib/warning-kind.cjs`, `lib/report-text.cjs`, `lib/report-plain.cjs`, `lib/sarif.cjs`, `lib/json-texts.cjs`.

These make the list of SQL places: `lib/sql-sites.cjs`, `lib/site-findings.cjs`, `lib/internal-errors.cjs`, `lib/test-file.cjs`, `lib/sites/project.cjs`, `lib/sites/parse.cjs`, `lib/sites/values.cjs`, `lib/sites/interp.cjs`, `lib/sites/library.cjs`, `lib/sites/validators.cjs`, `lib/sites/guards.cjs`, `lib/sites/entries.cjs`, `lib/sites/events.cjs`, `lib/sites/graphql.cjs`, `lib/sites/lodash.cjs`, `lib/sites/replace.cjs`, `lib/sites/pg-promise.cjs`, `lib/sites/marks.cjs`, `lib/sites/text-safety.cjs`, `lib/sites/judge.cjs`, `lib/sites/plpgsql.cjs`, `lib/sites/row-scope.cjs`.

`test/loaded-modules.test.cjs` runs `check` and records every module that the process loads. The test fails when

- a file outside this repository or a file of the inspected package is loaded,
- a built-in module other than `node:child_process`, `node:crypto`, `node:fs`, `node:os`, `node:path` and `node:vm` is loaded,
- the global `fetch`, `WebSocket` or `EventSource` is called.

This record does not see a socket that is opened without loading a module by name. It also does not follow other programs that the process starts. There is one: Git.

### What Git does

`check` and `apply` start Git to learn which files of the package Git tracks or ignores. When there is a change history in `.node-pg-defense/`, `check`, `apply` and `restore` also ask Git whether it tracks that history; if Git cannot answer, `apply` and `restore` change nothing. They use commands of Git that only read, such as `git ls-files`, and start no other program.

Git also reads the configuration that lies in the project folder, and that can come from somebody else. It may shape the list of files, but it must not make Git start a program or open a connection. So every call carries settings that win over it:

- `core.fsmonitor=` with an empty value: no program that tells Git which files have changed.
- `GIT_NO_LAZY_FETCH=1` and `GIT_ALLOW_PROTOCOL=none`: no fetch of a missing object, and no protocol to connect with.
- `GIT_TERMINAL_PROMPT=0`: no question that waits for an answer.
- `safe.bareRepository=explicit`: no configuration from a repository that lies in the project as ordinary files.

When the project folder, or one above it, is itself such a repository, Git is not started. When Git lacks an object that the list needs, or this tool fails while it asks Git, `check` lists the files without Git. In all these cases the report says that the ignore rules of Git were not used. `lib/workspace.cjs` holds this part.

Git has no setting against one more way: it opens the files that `.git` names, and on Windows such a file can lie on another computer ([Known limits](#known-limits)).

### The list of SQL places

`lib/sql-sites.cjs` parses the JavaScript and TypeScript files of the package and follows values through variables, functions, classes and files. It computes with properties of values ("a constant", "a number", "`req.query.sort`") and never runs the code.

`node:vm` serves one purpose: a constant one-line script of this tool starts the parser and the analysis of one file, so that the engine can stop them after 5 seconds. No text of the inspected package is compiled or run there. The script is no sandbox.

A file of more than 1 MiB and what lies beyond 24 MiB in one package are not analysed. One run has 8,000,000 steps, one starting point 200,000. The report names what met a limit (`sqlSites.files.notAnalysed`, `finished`, `complete`). A value that lies behind a limit counts as unknown, not as harmless.

An error that nobody expected is a fault of this tool. In `check` it costs the step or the part of the report that met it: the report names the file or the part (`internalErrors`), and when the list of SQL places was hit or a file could not be read because of it, no place of that run counts as harmless. `apply` then changes nothing. Without a file to read there is no report. `lib/internal-errors.cjs` keeps the kind of the error and the places in this tool, never its message, which can repeat the inspected code.

### What a report shows

A report holds paths, line numbers, sentences of the tool and names from your project. Look through it before you send it to somebody.

- **Passwords, keys and connection addresses.** The rules that look for them print the file, the line and a fixed sentence, never the value. Files named `.env` are not opened; only their name is looked at.
- **The list of SQL places** prints the expression that goes into the SQL text as it stands in the source: names of variables, fields, functions and request parameters, and numbers. A text that is written into the expression is printed too: up to 24 characters in full, of a longer one the first 21 characters and `...`. So the short password in `req.body.password || 'letmein'` would be in the report.
- **An expression in a stored function** that the tool could not take apart is printed with up to 60 characters of its source, texts included.
- Nothing else of the SQL text is printed, and no value of an environment variable.

File names and texts from the inspected project are printed with control, invisible and direction-changing characters escaped. The SARIF output holds paths relative to the repository and no absolute path of the machine.

### What a report does not say

The report is a list of places to review. The scanner cannot know what it missed, so the text report (`lib/report-text.cjs`) and the SARIF output (`lib/sarif.cjs`) state only what was read, what was not read and which rule matched. No output calls a project safe, passed or proven. `lib/warning-kind.cjs` decides for the text, SARIF, the exit codes and the comparison alike what is a warning and what is folded as post-quantum.

### Saved reports and their comparison

`lib/report-coverage.cjs` records the status of the input paths as SHA-256 path identifiers. Guessed names can be checked against these identifiers, and findings and skipped entries hold paths in plain text. Treat a saved report as sensitive.

`diff` checks the coverage digest and the counters of two reports, without opening the paths that they name. This check cannot show that a report is genuine, that both reports describe the same project, or that a missing warning was fixed.

### `apply` and `restore`

`apply` changes only `SELECT ... WHERE ...` templates that are the single argument of a query of a verified `pg.Pool` or `pg.Client`, inside the selected package. The conditions are in [the page on the scope](docs/scope.md) (Korean). `lib/workspace.cjs` does the writing:

- It refuses files with hidden bidirectional or invisible Unicode characters, and leaves hard-linked and read-only files alone and names them.
- It compares SHA-256 hashes before it writes and before it restores. A restore checks every file of a change set before the first write and names all files in conflict.
- It uses only change sets that were made in that very `.node-pg-defense/` folder and that Git does not track. It knows them by the file number of their folder, which stands in the journal ([how far that goes](#known-limits)). One that came with the project, in a clone, a copy or an archive, is named and left alone. Change sets of v0.34.0 and earlier do not say where they were made: [what to do with them](docs/upgrade.md) (Korean).
- It removes only temporary files that its own unfinished change set left behind.
- It flushes backup files and, on POSIX, the directory entries of the journal before it replaces a source file.
- It records content-free entries in `.node-pg-defense/events.jsonl` with `appendLineDurable()`, which repairs a line that a crash cut off.

### The bundled parsers

`test/integrity.test.cjs` compares both parsers with the SHA-256 digests in [vendor/README.md](vendor/README.md) on every test run: `vendor/acorn.cjs` (acorn 8.19.0) and `vendor/babel-parser.cjs` (@babel/parser 7.29.21).

Only `lib/sites/parse.cjs` loads the second one, for the list of SQL places. The automatic edit does not use it, because it repairs errors in the text and goes on (`test/loaded-modules.test.cjs`). Everything below is about acorn.

`lib/js-parse.cjs` is the only module that loads acorn. It leaves the bundled file unchanged and extends the parser class at run time. So the time to parse one file does not grow with the square of the number of declarations in one scope, of the same-named groups in one regular expression literal, or of the length of a name that a syntax error quotes (`test/v060-parse.test.cjs`).

For that reason the pattern of a regular expression literal is not validated, and its `Literal.value` is `null`. A BigInt literal whose digits and separators take more than 1,024 characters is read by the same rules but not converted, because the engine takes more than linear time to write a long BigInt as a decimal string and to read a long decimal literal. Its `Literal.value` is `null`, and its `Literal.bigint` holds the literal as written, a `0x`, `0o` or `0b` prefix included, without the `n` and without separators.

A file that meets one of these limits is reported as one that could not be parsed:

| Limit | Counted |
| --- | --- |
| 128 scopes open at once | the top-level scope included |
| 128 labels, loops and `switch` statements open at once | in one function body, class static block or top level of a file |
| 32 class bodies open at once | in the file |
| 16 steps for every character of the text | 65,536 steps are allowed however short the text is |

A step is one token read, one node finished, one assignment target or pattern checked, one hole of an array pattern passed over, or one declaration. Ordinary code takes less than one step for a character.

A refusal by one of these limits or by an exhausted stack is final: the text is not read again as a script after it was refused as a module. Only the engine's own stack error counts as an exhausted stack. Acorn also reports a syntax error whose message quotes a name such as `stack$overflow` with its message for an exhausted stack, and after such an error the other reading is still tried.

When the parse that checks a planned edit stops at a limit or at the stack, the edit is skipped and the file gets a review finding.

### Known limits

These are known and not repaired:

- **A `.git` that came with the project, on Windows.** A `.git` folder or `.git` file from somebody else, for example out of an archive, can name a file on another computer (`//computer/share`). The commands that read a project start Git, and Git opens that file. Windows then connects to that computer and may sign you in there. Check a copy from which every `.git`, also in subfolders, was deleted. A project that you cloned yourself is not concerned: there your own Git made `.git`.
- **The mark of a change set.** The file number that shows where a change set was made is not secret. An archive with very many change sets and guessed numbers could hit the right one by chance, and `restore` would then use it.
- **Several parses of one file.** One run parses a JavaScript file up to ten times: as a module and as a script, for the JS security scanner, the PQC scanner, the comment stripper, the codemod analysis and its replay. The time for one file is a multiple of one parse.
- **Module or script.** The scanner reads every JavaScript file as a module first, and as a script only when the module reading has a syntax error. The codemod analysis does the same except for `.cjs` files (script only) and `.mjs` files (module only), whatever the `"type"` of the package is. A file written so that both readings parse and differ is judged by its module reading, also where Node.js runs it as a script.
- **Near the edge of the stack.** The scanner, the comment stripper behind the catalogue markers and the codemod analysis parse a file separately, and one parse can fail where another succeeds. When only the comment stripper fails, the markers of that file come from the linear comment stripper without a note.
- **Runs of `-->` lines.** In a script, acorn tests the text between the last token and every HTML-like `-->` comment line for a line break. A run of such lines after one long line costs time in proportion to the run times the line. A crafted 4 MiB script took 23 s in `check` on Node 22.16.0, and one parse of it 0.3 s on Node 24.
- **Memory.** A 4 MiB file of about two million declarations needs between 768 MiB and 1 GiB of heap. Under a smaller heap limit the run ends with the engine's out-of-memory error and without a report.

### Documents that agree with the code

`scripts/check-doc-parity.cjs` compares the documents with the code, in `test/integrity.test.cjs` and in CI: the options of the commands, the values of `errorCode` and `SKIP_REASONS`, the 73 controls in `docs/controls.md`, the modules and tests that this page names, and the release badge. It also checks the form of audit reports (`node-pg-defense/security-audit-report/v1`, see the [audit protocol](docs/security-audit-protocol.md)) and refuses one that is not complete.

### Text in a project that speaks to an AI program

A file of an inspected project can hold sentences that are meant for the AI program that reads it. The instructions in `skills/node-pg-defense/SKILL.md` and the check for invisible characters make that harder. They are no guarantee (see `arXiv:2510.09023`). What may be written is decided by the code, in `lib/workspace.cjs` and `lib/refactor.cjs`, and by the permissions of the host program.

### The files of a release

From v0.19.0 on you can check the published ZIP: [how to check a release](docs/release-signing.md) (Korean). The provenance of GitHub Actions vouches for the one-time public key, for this repository, the signing workflow, the ref and the source commit. The ML-DSA-65 signature covers the list of checksums, with the ZIP and the SSH-signed tag object. The source archives that GitHub makes itself are not in that list. Earlier tags may lack signatures or checksums.

### Evidence files

`scripts/verify-evidence.cjs` and `lib/evidence-receipt.cjs` check signed evidence files without a network, on two levels:

- A trusted v1 policy checks the expected bytes.
- A trusted v2 policy also pins one ML-DSA-65 issuer by SHA-256 of the DER SPKI and requires a matching `--issuer-spki`. The verifier authenticates the DSSE message before it uses its claims. Only `accepted: true` and exit 0 mean success for v2.

To separate duties between several parties, such as the issuer and an independent reproducer, `lib/evidence-receipt.cjs` has a `t-of-n` ML-DSA-65 quorum API (`signQuorumEvidenceReceipt` / `authenticateQuorumReceipt`). It pins distinct DER SPKI keys and rejects a signer that appears twice (`EVIDENCE_DUPLICATE_SIGNER`).

Keep policies and public keys away from the submitter, use a fresh trusted context for every build, and retire old policies when a key changes. A replay against the same policy and context is possible. The offline check shows neither a trusted time nor whether a signer was revoked, and neither an independent reproduction nor a safe deployment. Keep private keys out of the command line and the repository.

**Single-use admission.** Only a trusted reviewer runs `scripts/accept-evidence.cjs`: from a pinned installation, with an isolated OS account, a private local directory, a reliable clock and one durable SQLite ledger. A separate receipt profile signs the challenge and the policy hash. Only a successful `accept` with exit 0 and `admitted: true` commits a new admission; a status lookup or a file verification cannot grant one.

Never forward untrusted arguments, load reviewer state from a submission, or let an automated workspace run administrative commands. A restored or forked ledger can make old requests valid again. After a loss of state or a suspected rollback, stop admission, retire the affected key out of band, and start again with a new key, new contexts and new requests. See `docs/evidence-admission.md`.

## Optional evidence commands

**Operational checks.** `lib/operation-input.cjs` reads a local evidence file (2 MiB maximum). The caller controls its collection and completeness. `lib/readiness.cjs` checks submitted observations, independent of the 73 static controls. `lib/request-shield.cjs` provides replay and opt-in middleware, with no network client or automatic registration. Observation is the default. Use dedicated, unused paths and trusted subject IDs only. No IP or forwarded header is treated as identity. Quarantines are per process, bounded and lost on restart. Missing identity or capacity leaves ordinary requests unaffected. See [operational boundaries](docs/operations.md).

**Signed operations.** With both `--trust` and `--signature`, `lib/operation-signature.cjs` also reads a reviewer-controlled request and a detached DSSE envelope (16 KiB each). The reviewer must protect the request and its parent directory from the submitter, pin the issuer's public key independently and issue a fresh challenge for each run. Require both flags in protected CI configuration. Supplying neither retains unsigned mode. The native ML-DSA-65 verifier checks the exact bytes subsequently assessed, the command and the reviewer's live request. The same request can be verified repeatedly until expiry. Readiness checks the declared `asOf` age. Relative replay offsets provide no collection time. Signatures provide no confidentiality, proof of complete collection, trusted timestamp or automatic key revocation. Keep private keys with the issuer. Never ask a user to paste them.

**Row level security.** The pooled RLS verifier authenticates with a generated non-owner service login in a disposable loopback database and checks a synthetic policy. The authorization of a real service has to be tested with the tenant memberships and database roles of that service. See [the RLS fixture contract](docs/rls-verification.md).

**Dependencies.** The dependency verifier reads trusted CI artifacts for an identified lockfile or deployment. An SHA-256 match binds the supplied files to each other. The identity of the CI job, the deployment inventory and the advisory source come from the operator. Keep complete scanner reports in the CI environment and share the reduced evidence output. See [dependency evidence](docs/dependency-evidence.md).

**TypeScript coverage.** The [comparison](docs/ts-coverage.md) runs on fixtures of this repository in a separate development package. Its counts apply to those fixtures and the selected controls.

**Post-quantum kit.** The PQC kit `lib/pqc-kit.cjs` and the transparency log module `lib/pqc-transparency.cjs` have not been audited by an outside cryptographer. Their rules and limits are in [the kit document](docs/pqc-kit.md). `lib/pqc-transparency.cjs` implements zero-dependency RFC 9162 Merkle inclusion and consistency proofs, C2SP-style ML-DSA/composite signed checkpoints, and an append-only `AntiRollbackLog`, so that callers can detect checkpoint rollbacks or split views without trusting a single storage host.

The optional PQC verifier (`scripts/verify-pqc.cjs`) and the kit have no dependencies and contact no external network or database. They run

- local runtime checks of `node:crypto`: FIPS 203/204/205, the SP 800-227 + CFRG hybrid KEM combiner, RFC 9180 HPKE-PQ including sender-authenticated Encrypt-then-Sign, CTX key-committing AEAD, recipient key-pair consistency and an ML-DSA authenticated key directory, hedged-only ML-DSA async signing with sign-then-verify, strict-AND composite `MLDSA65-Ed25519`/`MLDSA87-Ed25519` signatures, RFC 9864/9964 PQ-JWT + BFF opaque session tokens, a zeroizing DEK cache, SHA-384 Merkle batch signing, and single-shot or CRYPTO 2015 STREAM chunked backup/WAL PQ wrapping,
- ephemeral TLS 1.3 checks on `127.0.0.1`: RFC 9881 `ML-DSA-65` X.509 certificates, RFC 9266 `tls-exporter` channel binding, and `CVE-2026-2673` `DEFAULT` HRR probes,
- bounded (<= 16 MiB) NIST ACVP JSON vector checks for `ML-KEM`, `ML-DSA` and `SLH-DSA`,
- offline content-free CBOM generation: the default form or ECMA-424 CycloneDX 1.6 JSON, and CBOM diffs with `lib/contracts.cjs`.

See the [PQC verification contract](docs/pqc-verification.md).

**PostgreSQL over post-quantum TLS.** The separate optional verifier (`scripts/verify-postgres-pqc.cjs`) connects only to an explicitly named disposable loopback PostgreSQL 18 fixture. It requires authenticated TLS 1.3, an observed X25519MLKEM768 group on the actual client TLS socket, matching read-only SQL and `pg_stat_ssl` evidence from that same session, and an explicit non-resumed handshake. Certificate key and signature families and the path to the explicit fixture CA are reported separately. It makes no claim about a CertificateVerify wire signature, a production network, a proxy or FIPS certification. The pinned disposable integration matrix is an additional mandatory Verify job; the ordinary offline scanner and the runtime dependencies are unchanged. See [PostgreSQL PQC TLS fixture verification](docs/postgres-pqc-tls.md).

**Known-answer tests.** The offline `--kat` gate in `scripts/verify-pqc.cjs` runs 36 external vector cases and 2 internal HPKE-ML-KEM-1024 consistency checks. `kat.bySource` has the separate counts.

- `lib/mlkem-kat.cjs` imports expanded NIST test keys into the native provider.
- `lib/cctv-kat.cjs` compares CCTV decapsulation and Wycheproof key generation.
- `lib/xwing-kat.cjs` checks draft-11 X-Wing public keys and shared secrets.
- `lib/mldsa-kat.cjs` verifies Wycheproof FIPS 204 ML-DSA-44/65/87 valid and tampered negative-control signatures.
- `lib/hpke-kat.cjs` checks Wycheproof RFC 9180 / `draft-ietf-hpke-pq` `ML-KEM-768` base-mode decryption, with FIPS 203 implicit rejection and tampered ciphertext, tag and AAD as negative controls, and `ML-KEM-1024` + `AES-256-GCM` self-consistency.
- `scripts/verify-pqc.cjs` also checks bundled NIST ACVP FIPS 204 `ML-DSA` and FIPS 205 `SLH-DSA` vectors.

Separate CI jobs compare bundled public NIST ML-KEM and ML-DSA cases with pinned C implementations (`mlkem-native` and `mldsa-native`), and check the interoperability with a library that is not OpenSSL, the pinned Go library `cloudflare/circl` (`scripts/crosscheck-circl.cjs`: NIST ACVP and live bidirectional ML-DSA-65 and ML-KEM-768).

**Runtime and transition reports.** `lib/pqc-runtime-evidence.cjs` and `lib/pqc-transition-evidence.cjs` compare the linked OpenSSL and Node.js versions with verified upstream advisory ranges (`advisoryBaselineAsOf`, including OpenJS Dec 2026 `CVE-2026-143942`/`143943`/`143948` and OpenSSL `CVE-2026-84786`), and report the separated readiness (`claimAllowed` and `descriptiveClaimAllowed`) and the local TLS defaults. The configuration of a server, vendor backports and FIPS 140-3 module validation need evidence from the deployment.
