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
