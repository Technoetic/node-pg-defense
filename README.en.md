# Node PG Defense

<div align="center">
  <a href="https://github.com/Technoetic/node-pg-defense/releases/tag/v0.40.0"><img src="docs/art/badge-release.svg" alt="Release v0.40.0"></a>
  <a href="package.json"><img src="docs/art/badge-node.svg" alt="Node.js 22.16.0 or newer"></a>
  <a href="LICENSE"><img src="docs/art/badge-license.svg" alt="MIT license"></a>
</div>

Reads the code of an application that uses Node.js and PostgreSQL and points to places worth a review for SQL injection and database security. It works as a plugin for Claude Code, Codex and Antigravity, or as one command. It needs no packages and opens no network or database connection while it checks ([one exception on Windows](SECURITY.md#known-limits)).

[한국어](README.md) · [Quick start](#start) · [How much does it find?](#measured) · [Install the plugin](#install) · [Commands](#commands) · [Documents](#docs)

The Korean README and the documents in `docs/` are the reference; most of them are in Korean. The report itself is in English.

## What it does

- **It finds the places where a value enters SQL text.** It follows values from a request or from the database through functions, files and TypeScript to the SQL text, and lists the places in the order in which to look at them, with where the value comes from and where it goes. [How to read the list](docs/sql-sites.md) (Korean)
- **It names queries that leave out the customer.** When a table has a column such as `org_id` and a query picks its row only by an id from the request, the query is listed as a place to check. It is not counted as a warning. [How to read this list](docs/row-scope.md) (Korean)
- **It points to settings to review.** It warns about lines that match one of 73 controls in 12 groups: passwords in code, TLS checks that are switched off, dangerous role attributes and so on.
- **It names versions with known holes.** It compares drivers, ORMs, PostgreSQL, PgBouncer and Node.js with the published fixed versions.
- **It edits one kind of query.** It turns simple `pg` lookups into parameterized queries and keeps the originals, so that you can undo it.

### Operations evidence and request replay

Use `readiness` for 16 checks of de-identified operational records, including key withdrawal, alert timing and restore drills. Missing evidence stays unknown. Use `shield-replay` to estimate false positives and missed requests without sending traffic.

```sh
node scripts/pg-defense.cjs readiness --evidence docs/examples/readiness.json
node scripts/pg-defense.cjs shield-replay --evidence docs/examples/shield-replay.json
```

The examples are synthetic. See [the input contract and optional Node.js middleware](docs/operations.md). No application is instrumented automatically.

In the development tree, both commands accept `--trust request.json --signature signature.json` together to verify an **ML-DSA-65 signature** and its request window. The reviewer issues the request using an independently pinned public key. Requires Node.js 24.8+ with a compatible provider. [Example and limits](docs/operations.md#signed-operations)

## What it does not do

- **It does not call an application safe.** A warning asks for a review. No warning does not mean that the application is safe.
- **It cannot follow every way.** It does not follow values into installed packages, into other packages of the repository, or through calls that are only decided when the code runs. A person or an agent has to read those parts, and the skill in this plugin tells the agent to do so. [What is read and what is not](docs/scope.md)

<a name="start"></a>

## Quick start

You need Node.js 22.16.0 or newer and Git. Replace `../my-service` with the folder that holds the `package.json` of your application. `check` changes no file.

```sh
git clone --branch v0.40.0 https://github.com/Technoetic/node-pg-defense.git
cd node-pg-defense
node scripts/pg-defense.cjs check --project "../my-service"
```

This is the report for a small example application.

```text
node-pg-defense 0.40.0 check | pg
Read 4 files: 3 JavaScript, 1 settings, manifests and lock files.
SQL text was followed through the functions and files of this package, but not into installed packages or other packages of the repository.

Warnings: 2 (1 can be edited automatically). A warning asks for a review; it is not proof of a hole. A short or empty list does not show that the app is safe: the rules know only some patterns and saw only the files that were read.

SQL text built from other values: 1 to look at first, 1 to check
  [01] The value is written into the SQL text. The apply command can bind it. Check first that the value was not already quote-doubled before this line; if it was, a search for O'Brien would find nothing after the edit.
    src/people.js:4  email
  To check, not counted as warnings: the analysis could not tell where the value comes from, whether its check is enough, or what runs the text.
    src/orders.js:2  sort -> ORDER BY; is a parameter, and no caller was found; runs in src/db.js:3

Credentials and connection (1)
  [36] TLS in transit and certificate checks
    TLS certificate verification is disabled via rejectUnauthorized: false; verify server certificates instead.
      src/db.js:2
```

The default report of `check` stays below 10 KB for an application of any size. When something does not fit, it says how much of each kind is left and which command shows all of it. The number in brackets is the number of the [control](docs/controls.md).

<a name="measured"></a>

## How much does it find?

Four AI agents that had no part in making the tool wrote 60 vulnerable and 60 safe pieces of code, which were run against PostgreSQL to confirm which attacks work. The pieces stayed closed until the analysis of this tool was finished, and were measured once. After the defects found in the review before the release were repaired, a repeat gave the same verdict for every piece.

| Tool | Found, of 60 vulnerable | Warned about, of 60 safe |
| --- | ---: | ---: |
| node-pg-defense v0.34.0 | 58 | 1 |
| node-pg-defense v0.33.0 | 34 | 51 |
| CodeQL 2.27.7 | 30 | 1 |
| eslint-plugin-sonarjs 4.2.3 | 14 | 9 |
| semgrep 1.176.1 (four public rule sets) | 2 | 2 |

v0.34.1 gives the same verdict as v0.34.0 for all 120 pieces. The pieces with their labels (`measured.json`) and what each tool said about them (`measured-results.json`) are published in [`test/fixtures/detection/`](test/fixtures/detection/README.md#the-measured-cases). The large application below, the list of its planted places and the records of the agent sessions are not published.

- **Strong.** It found 24 of the 25 vulnerable TypeScript pieces. It found all 15 that use Prisma, TypeORM, Drizzle, Kysely or postgres.js; CodeQL found none of these.
- **Weak.** These pieces are short. In a large application expect more mistakes. In one with 1,269 source files and 24 planted places it named 18 to look at first and 5 to check; for the last one it named the line of the helper function that the value goes through. It also warned about 2 of 12 safe places. For 9 of 10 published vulnerabilities the place was in the list, but 7 of these were only "to check", not warnings.
- **In that large application it hardly helped a large model, and it helped a small one that was told to use the skill.** Measured with a candidate of v0.34.0 before its release: of the 24 places Opus 5.6 found 22 without the plugin and 22 or 23 with it. Haiku 5.5 found 14 to 15 without it and 18 to 20 when the request named the skill. In a small application with 16 places both models closed all of them without the plugin as well (measured with v0.31.0).
- **Automatic edit.** For 6,912 pairs of ordinary input the query gave the same result before and after the edit. In 4,080 of them, however, the value did not fit the column and both sides gave the same error. The edit is narrow: 15 reports on public applications offered none.

CodeQL also finds other kinds of vulnerabilities than SQL injection. Use both. The method and the other numbers are in [Measurements](docs/measurements.md) (Korean).

<a name="install"></a>

## Install the plugin

Run the line for your program only. It registers the plugin and edits no application.

```sh
node scripts/install.cjs --host claude --no-apply
node scripts/install.cjs --host codex --no-apply
node scripts/install.cjs --host agy --no-apply
```

To edit the queries of an application as well, give its folder with `--project` in place of `--no-apply`. With both options the installer registers the plugin and only shows what it would edit.

> [!IMPORTANT]
> These commands register the plugin and then **edit the application** given with `--project`. Commit your work first.

```sh
node scripts/install.cjs --host claude --project "../my-service"
node scripts/install.cjs --host codex --project "../my-service"
node scripts/install.cjs --host agy --project "../my-service"
```

With `--start-agent` added here the agent starts in the application folder when the registration is done. Claude Code and Codex keep reading the registered plugin folder, so do not delete or move it. Upgrading, checking the installed version and removing are described in [Upgrade and remove](docs/upgrade.md) (Korean, with commands).

After that, ask in the application folder.

| Program | Name of the skill |
| --- | --- |
| Claude Code | `/node-pg-defense:node-pg-defense` |
| Codex | `$node-pg-defense:node-pg-defense` |
| Antigravity | `/node-pg-defense` |

Example: "Find the places with SQL injection in this project. Do not change anything; show me the evidence." Haiku 5.5 did not call the skill by itself in any of the four sessions that we measured with v0.31.0. Name it when you want a small model to use it.

<a name="commands"></a>

## Commands

| Command | What it does |
| --- | --- |
| `check` | Checks and reports. Changes nothing. |
| `apply` | Makes the automatic edits. The originals are kept in `.node-pg-defense/` of the application. A read-only or hard-linked file is named and left alone. |
| `restore` | Undoes the last `apply`. If a file was edited later, it names every such file and changes nothing. For an `apply` of v0.34.0 or earlier add `--own-history`. After the project was copied or moved to another disk, it does not undo what was applied before ([details](docs/upgrade.md#코드를-고치기-전에-커밋하세요), Korean). |
| `diff` | Compares two `check --json` reports. |

```sh
node scripts/pg-defense.cjs check --project "../my-service" --all
node scripts/pg-defense.cjs apply --project "../my-service"
node scripts/pg-defense.cjs restore --project "../my-service"
node scripts/pg-defense.cjs diff --before before.json --after after.json
```

`apply` and `restore` write a new file and put it in place of the old one. On Windows, permissions set on that one file and its hidden and system attributes are lost; on macOS and Linux, its owner, group and ACLs are ([details](docs/scope.md#고친-파일에서-남지-않는-것), Korean).

`check` also takes `--all` (every warning and the checklist), `--pqc` (post-quantum controls), `--json` (all data) and `--sarif` (SARIF 2.1.0 for code-scanning pages).

### In CI

| Option | Exit code | When |
| --- | ---: | --- |
| `--fail-on-incomplete` | 3 | A selected file was skipped or not analysed. A project with TypeScript files, a `pnpm-lock.yaml` or a `yarn.lock` always ends here. A folder named `build`, `out`, `target`, `vendor` or the like is not read even when Git tracks it, and this option does not react to it: look at the `Not read` line of the report ([what is not read](docs/scope.md#읽지-않는-파일), Korean). |
| `--fail-on-warning` | 4 | There is a warning. A place that can be edited automatically is a warning too. |
| `--fail-on-candidate` | 2 | An automatic edit is possible. |
| `diff --fail-on-new-warning` | 4 | There is a warning that the earlier report does not have. |

With several options the upper row wins. An error ends with 1, everything else with 0. When this tool meets an internal error, `check` names the file or the part of the report that it cost at the top and shows everything else. With any of the options above the run then ends with 3. Without them the exit code is 0, so look for the line `INTERNAL ERROR` ([details](docs/scope.md#이-도구가-내부-오류를-내면), Korean). Exit code 0 means that none of the chosen conditions was met, not that the application is safe. For an application that already has many warnings, start with `diff --fail-on-new-warning`. [CI example and comparison](docs/report-comparison.md) (Korean, with commands)

## The automatic edit

```js
// before
pool.query(`SELECT id FROM people WHERE email = '${email}'`);

// after
pool.query("SELECT id FROM people WHERE email = $1", [`${email}`]);
```

It edits only a query that meets all of these conditions. Everything else is left as it is and stands in the list at its own level; only a place to look at first is a warning.

- **The query.** A simple `SELECT` that a JavaScript file passes as the single argument. The value has to be compared with an equals sign; several conditions may be joined with `AND`.
- **Where the pool is made.** A `Pool` or `Client` of `pg` that the same file creates. `new Pool()` has no options, or their values are only strings, numbers, `true` or `false`, and single variables (`process.env.DATABASE_URL` included). With an object in the options, such as `ssl: { … }`, with an option that this tool does not know, such as `maxUses`, or with the options in a variable, the query is not edited.
- **How the pool is used.** The file uses the pool only through `query`, `connect` and `end`. When it exports the pool (`module.exports = pool`), calls another method such as `pool.on(…)` or passes the pool to a function, no query of that file is edited.
- **The file.** It holds no code that changes quotes by hand. When a file calls `.replace(…)` or uses a name with `escape` in it, no query of that file is edited.

So the queries of an application that creates its pool in one file and exports it to the others are not edited. [All conditions](docs/scope.md#자동으로-고치는-조건) (Korean)

> [!WARNING]
> If another place has already doubled the quotes of the value (`'` to `''`), a value such as `O'Brien` is not found any more after the edit. The report of `apply` lists the edited lines first; check for each where its value comes from.

<a name="docs"></a>

## Documents

| Question | Document |
| --- | --- |
| How to read the list of SQL places | [SQL places](docs/sql-sites.md) |
| Which queries could show a row of another customer? | [Queries without the customer](docs/row-scope.md) |
| What is read and what is not? | [Scope](docs/scope.md) |
| What does each control ask for? | [73 controls](docs/controls.md) |
| How do I use it in CI and compare two reports? | [Report comparison](docs/report-comparison.md) |
| How do I upgrade or remove it? | [Upgrade and remove](docs/upgrade.md) |
| Is the file that I downloaded genuine? | [Release signing](docs/release-signing.md) |
| How do I report a vulnerability in this tool? | [Security policy](SECURITY.md) (English) |
| How do I report a missed or a wrong warning, or run the tests? | [Contributing](CONTRIBUTING.md) |
| What changed in each version? | [Change log](CHANGELOG.md) |

**Post-quantum cryptography.** 33 of the controls are about the move to post-quantum cryptography. They do not concern most applications yet, so the default report folds them into one line; `--pqc` shows them. What these controls find that is wrong today without any quantum computer, such as a fixed nonce, TLS 1.0 or `sslmode: 'prefer'`, is not folded and appears as an ordinary warning. The [cryptography kit](docs/pqc-kit.md) in `lib/pqc-kit.cjs` **has not been audited by an outside cryptographer.** Read its limits before you use it.

[MIT license](LICENSE) · [Sources and licenses of the bundled Acorn and Babel parsers](vendor/README.md)
