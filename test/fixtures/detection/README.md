# Labelled cases for the list of SQL places

`test/detection.test.cjs` runs `lib/sql-sites.cjs` on these files and compares every case with its result here.
The code is in JSON (path -> text), so that scanners do not read it as code of this repository.
It is example code with SQL injections on purpose: do not copy it into an app.

| File | Content |
|---|---|
| `labelled.json` | 120 short route files in one package, 60 with an injection and 60 without |
| `parts-app-js.json` | an order app with 16 planted places (`I01`-`I16`) and 8 harmless ones (`D01`-`D08`) |
| `parts-app-ts.json` | the same app in TypeScript |
| `advisories.json` | 12 small packages, each with the shape of a public advisory, and their repaired versions |
| `measured.json` | the 120 [measured cases](#the-measured-cases), each a small package: 60 with an injection and 60 without |
| `measured-results.json` | what each compared tool said about each of them, and the version of the tool |
| `measured-table.cjs` | prints the comparison table again from these two files |

The packages in `advisories.json` were written for this repository. They follow the way of the value into the SQL
text that the advisory describes and contain no code of the named projects. Both versions ran on PostgreSQL 18.7
with the released libraries: `attack` (after `before`, if there is one) is the request that reads another table in
the first version and does not in the repaired one. `repairedFiles` holds only the files that differ.

## Fields of a case

- `places`: the lines that count. They come from the key of the case, not from the output of the tool.
- `now`: the highest level (`none`, `low`, `check`, `first`) that the list gives there today.
- `repairedNow`: the highest level anywhere in the repaired version.
- `right`: only in a case that the list gets wrong: what it should say, and why it does not.

## How the cases are counted

- An injection is found when a `first` place lies between one line before and one line after `places`, or when its
  text runs on these lines.
- A case without an injection is raised when it has any `first` place. For `D01`-`D08` only `places` count, and the
  test also checks that no `first` place lies outside the 16 planted ones.
- `I10` is a database function. The list shows the call that hands it the value, so that line is one of its `places`.

When a change alters a result, the test names the case. Look at the case first. If the new result is right, change
`now` (and remove `right`), and raise the totals in the test when more cases are found.

Left out of the two apps: lock files, seed data, their tests and the container settings. The password in
`src/config` was replaced with a placeholder. No line was removed.

## The measured cases

The comparison table in the README and in [docs/measurements.md](../../../docs/measurements.md) ("58 of 60") was
measured on `measured.json`, not on `labelled.json`. The first command prints the table again and runs this copy of
the tool on the cases. The second one writes them into a new folder as 120 packages, for another tool.

```sh
node test/fixtures/detection/measured-table.cjs
node test/fixtures/detection/measured-table.cjs --write <folder>
```

**These cases are not unseen any more.**

- An AI program wrote them on 2026-12-26: four agents, 30 cases each. They had no part in making the tool and were not
  given its code. Their instructions did not say what the compared tools find or miss.
- They stayed closed until the analysis of v0.34.0 was finished, and were opened on 2026-12-27. All tools ran on them
  that day. The analysis was repaired after that, in the review before the release. v0.34.0 as released gives every
  case the same answer as the first run.
- They have been public since v0.34.1 and are tests from now on. What a later version finds in them says nothing about
  code that it has not met.

**The attacks were tried.** Every case ran with PostgreSQL 18.7. The request `good` was answered with 200 or 201 in all
120. The request `bad` moved the sequence `public.pwn` in the 60 cases with an injection and in none of the others. The
8 Prisma cases ran with a stand-in for the generated client, which hands the SQL objects of Prisma to `pg`.

**Every tool is counted in the same way**, and only with its rules about SQL injection (`measured-results.json` names
them):

- An injection is found when a warning is on the lines of `places`, one line before or after them, or on a line of
  `exec`. Where the text of a place runs does not count, so this is stricter than above. Of this tool only the first
  line of a place counts. The other tools can name several lines, and each of them counts.
- A case without an injection is warned about when it has a warning anywhere.
- `extra.sql` does not count, because 30 cases share it. No tool warned there.

**Fields that only these cases have:**

- `exec`: the lines that hand the SQL text to the driver. `places` are those where the value enters the text. In a case
  without an injection they are the lines that look like it.
- `pair`: each author wrote pairs with a similar purpose, one case with an injection and one without.
- `entry`: the file that exports the express router.
- `good` and `bad`: a request that has to work, and the attack. `m` is the method (GET if it is missing), `u` the path,
  `q` the query, `h` the headers, `b` the body. `@P` stands for `nextval('public.pwn')`, `@D` for
  `nextval($$public.pwn$$)`, and what follows `@B` at the beginning of a text is sent in base64. In `a1-29` and
  `a2-25` the text of the attack is already in the database.

In `files`, `schema.sql` has the tables of all cases, and `a1/extra.sql` to `a4/extra.sql` have what the cases of one
author add. The texts and the key are the measured ones. A checksum in `measured-results.json` holds them, because the
recorded answers belong to exactly these texts. So do not repair a case, and do not edit the recorded answers. When a
later version gives another result, change `now` in `measured.json`.

Changed for this copy: three fields of the key have the names of the earlier set (`language`, `library`, `places`), and
`now` and `right` are new. Each `package.json` was written for the measurement: express, pg and what else the code
loads. Left out: the reports of the tools and the program that sent the requests.
