# SQL 글을 만드는 자리의 목록

`check`는 패키지 안에서 SQL 글에 상수가 아닌 값이 들어가는 자리를 찾아, 먼저 볼 순서로 늘어놓습니다. 앱의 코드를 실행하지 않습니다. 함수와 파일을 따라가며 값이 어디서 왔고 SQL 글에 닿기 전에 무엇을 거쳤는지 읽습니다.

목록은 읽는 순서를 정해 주는 것입니다. **목록에 있다고 취약점이 증명된 것이 아니고, 목록에 없다고 안전한 것도 아닙니다.** 얼마나 찾고 얼마나 놓치는지 잰 값은 [측정 결과](measurements.md)에 있습니다.

## 읽는 법

```text
SQL text built from other values: 17 to look at first, 2 to check, 9 not from outside, or checked, converted or quoted on the way (--all lists them)
  A value from a request, or one read back from the database, enters the SQL text here, and no check was seen that keeps it from changing the statement. The text runs in src/db/query.js:6 unless a line names another call.
  [01] Bind these values: write $1 in the text and pass the value beside it
    src/repositories/parts.js:19  sku (req.params.sku) -> a value between quotes
  [10] A name or a sort direction cannot be bound: take it from a fixed list in the code
    src/repositories/parts.js:10  sort || "sku" (req.query.sort) -> ORDER BY
```

첫 줄은 이런 뜻입니다. `src/repositories/parts.js` 19행에서 변수 `sku`가 SQL 글의 따옴표 사이에 들어갑니다. 그 값은 요청의 `req.params.sku`에서 왔고, 글을 실행하는 곳은 `src/db/query.js` 6행입니다. 줄 끝에 `runs here`가 있으면 그 자리의 호출이 글을 바로 실행하고, `the call that runs this text was not found`가 있으면 글을 실행하는 호출을 찾지 못한 것입니다.

| 단계 | 뜻 | 경고 |
| --- | --- | --- |
| 먼저 볼 곳 `first` | 요청에서 온 값이나 DB에 저장됐던 글이 SQL 글에 들어가는데, 문장을 바꾸지 못하게 막는 검사를 보지 못했습니다. | 예. `--fail-on-warning`과 `--sarif`에 들어갑니다. |
| 확인할 곳 `check` | 값이 어디서 왔는지 끝까지 알지 못했습니다. 읽지 않은 코드에서 왔거나, 모르는 함수를 거쳤거나, 부르는 곳을 찾지 못했거나 다 찾았다고 할 수 없는 함수의 인자입니다. `offset: number`처럼 TypeScript로 형만 선언한 인자도 여기에 듭니다. 요청에서 온 값이어도, 글을 실행하는 호출을 찾지 못했거나 거친 검사로 충분한지 판단하지 못했으면 여기에 둡니다. | 아니요. 보고서에 따로 적습니다. `--sarif`에는 `--all`을 함께 붙였을 때만 `note`로 들어갑니다. |
| 거른 곳 `low` | 숫자로 바꾸거나, 정해진 목록과 견주거나, 이름이나 값으로 따옴표를 씌운 것을 보았습니다. 환경 변수에서 온 값과 경로가 정해진 파일에서 읽은 값은 앱을 돌리는 사람이 정하므로, 검사를 보지 못했어도 여기에 둡니다. 줄마다 까닭을 적습니다. | 아니요. `--all`과 `--json`에만 나옵니다. |

`apply`가 고칠 수 있는 호출은 v0.33.0처럼 단계와 상관없이 01번 경고입니다. 글에 들어가는 값이 상수이거나 이미 거른 값이어도 그렇습니다. 줄에 적힌 값의 단계가 모두 `low`이면 `low:`와 까닭을 적습니다. 밖에서 온 값을 보지 못했으면 `no value from outside was seen here`라고만 적고 단계는 적지 않습니다. 목록이 찾지 못한 코드가 그 함수에 다른 값을 넘길 수 있기 때문입니다. 끝까지 읽지 못한 파일이 있을 때는 둘 다 적지 않습니다. 아래에서 13행의 값은 숫자로 바꾼 것이고, 16행의 값은 코드에 적힌 상수입니다.

```text
    src/orders.js:9  id (req.query.id)
    src/orders.js:13  number (req.query.number); low: is converted with Number()
    src/orders.js:16  no value from outside was seen here
```

대괄호 안의 숫자는 [73개 항목](controls.md)의 번호이고, 고치는 방법이 다르면 묶음도 다릅니다.

| 묶음 | 고치는 방법 |
| --- | --- |
| 01 값 | 글에는 `$1`을 적고 값은 따로 넘깁니다. |
| 11 목록 | 목록을 배열 하나로 넘깁니다. 예: `id = ANY($1)` |
| 10 이름과 정렬 방향 | 매개변수로 넘길 수 없습니다. 코드에 정해 둔 목록에서 고르게 합니다. |
| 06 문장 전체나 조각 | 정해 둔 문장을 실행합니다. |
| 16 저장 함수 | 함수 안에서 이름은 `format('%I')`로, 값은 `EXECUTE ... USING`으로 넘기게 고칩니다. |

## 따라가는 것

- **이 패키지의 코드.** JavaScript와 TypeScript의 함수, 클래스, 모듈을 파일을 넘어 따라갑니다. `import`, `require`, `tsconfig.json`과 `jsconfig.json`의 경로 별칭, `package.json`의 `imports`를 읽습니다. 갈래마다 따로 읽어서, 검사는 그 검사를 지난 코드에서만 효력이 있습니다.
- **요청에서 온 값.** Express, Fastify, Koa, Hono, NestJS, Next.js 같은 프레임워크의 처리기, GraphQL 리졸버, tRPC 절차의 인자에서 시작합니다. 모르는 프레임워크도 `req`, `request`, `ctx`, `event` 같은 이름의 인자에서 `query`, `params`, `body`, `headers` 등을 읽으면 요청으로 봅니다.
- **DB에서 다시 읽은 글.** 조회 결과의 글 열을 SQL 글에 이어 붙이면 먼저 볼 곳입니다. 다음은 한 단계 낮춰 확인할 곳으로 둡니다.
  - 이름이 번호나 시각처럼 보이는 열과 시스템 카탈로그에서 읽은 이름.
  - 앱의 표에서 읽은 열 가운데 이름이 `table`, `schema`, `relation` 같은 낱말로 끝나고(`table_name`, `schemaName`) `FROM`이나 `SET search_path`처럼 표나 스키마의 이름이 올 자리에 들어가는 것. 작은따옴표 사이나 `ORDER BY`에 들어가면 낮추지 않습니다. `timetable`처럼 그 낱말이 따로 떨어져 있지 않은 이름도 낮추지 않습니다.
  - ORM으로 읽었거나 표 이름을 계산한 문장이라 어느 표에서 읽었는지 모를 때, 이름이 위의 낱말이나 `column`, `index`, `constraint`, `sequence`로 끝나는 열. 작은따옴표 사이에 들어가면 낮추지 않습니다.
- **데이터베이스 호출.** `pg`(커서와 스트림 포함), `postgres`, `pg-promise`, `slonik`, Neon, Vercel Postgres, Knex, Sequelize, TypeORM, Prisma, Drizzle, Kysely, MikroORM의 원시 SQL 호출과, 이름이 `query`나 `execute`처럼 생긴 앱의 도우미 함수입니다. 매개변수로 넘긴 값은 자리로 치지 않습니다.
- **저장 함수.** `.sql` 파일의 PL/pgSQL 함수가 인자를 `EXECUTE`에 이어 붙이면, 그 함수를 부르는 코드의 자리를 알려 줍니다.

## 검사로 치는 것과 치지 않는 것

값이 들어가는 자리에 따라 다르게 판정합니다. 따옴표 사이에서는 작은따옴표를 쓸 수 없으면 되고, 따옴표 밖에서는 이름이나 숫자 하나로만 이루어져야 합니다. 조건의 연산자 자리에서는 `=`, `<`, `>`, `!`와 글자로만 된 한 낱말도 됩니다.

| 거른 것으로 봄 | 거르지 못한 것으로 봄 |
| --- | --- |
| `Number()`, `parseInt()`, zod의 `z.number()`처럼 숫자로 바꿈 | TypeScript의 형 선언(`as number`, `x: number`). 실행할 때 확인하지 않습니다. |
| 정해진 목록이나 객체에서 고름 | 목록과 견준 뒤 다른 변수를 씀 |
| `^`와 `$`로 전체를 묶은 정규식 | 앞이나 뒤가 열린 정규식, `m` 깃발이 있는 정규식 |
| 빼기 부호를 하나까지만 받는 정규식(`^-?\d+$`). 숫자와 빼기 부호만 받고 `--`는 거절함(`x.includes('--')`) | 숫자와 빼기 부호를 모두 남긴 값(`replace(/[^\d.-]/g, '')`). `5--`가 되면 그 줄의 나머지가 주석으로 바뀝니다. |
| 따옴표 사이에 넣을 값에 작은따옴표가 있으면 거절함(`/'/.test(x)`) | 둘레의 글자까지 보고 거절함. `/(?<!\\)'/`는 `\'`를 통과시킵니다. |
| 드라이버의 이름·값 따옴표 함수(`escapeIdentifier`, `pg-format`의 `%I`와 `%L` 등) | 따옴표를 씌운 값을 다시 따옴표 사이에 넣음 |
| 작은따옴표를 겹친 값을 보통 따옴표 사이에 넣음 | 같은 값을 `E'...'` 안이나 따옴표 밖에 넣음 |

거른 것으로 보아도 권하는 방법은 아닙니다. 값은 매개변수로 넘기는 편이 안전합니다.

express-validator의 검사를 `run()`으로 직접 실행하는 코드에서는, 조건에 따라 실행한 검사로 충분한지 알 수 없으면 확인할 곳으로 둡니다.

코드가 값을 넣어 만든 글을 검사한 다음 `slice()`, `split()`, `replace()` 등으로 자르거나 바꾸면, 그 값들이 지금 어디에 있는지는 따라가지 않습니다. 검사가 그대로 충분하면 거른 것으로 봅니다. 충분하지 않으면 값을 원래 있던 자리에서 다시 봅니다. 열린 값이 있으면 그 자리를 먼저 볼 곳에 적고, 없으면 자르거나 바꾼 자리를 확인할 곳에 적습니다.

## 따라가지 않는 것

- 설치된 패키지와 저장소의 다른 패키지, 파일을 찾지 못한 `import`. 거기서 돌아온 값은 확인할 곳으로 둡니다. 그런 `import`가 이 패키지의 파일을 가리킬 수 있으면, 보지 못한 코드가 그 파일이 내보내는 함수를 부를 수 있으므로 그 함수의 인자도 확인할 곳으로 둡니다. `@db/items`는 이름이 `items`인 파일을, `@db`나 `#db`는 어느 파일이든 가리킬 수 있다고 봅니다.
- 실행해야만 알 수 있는 연결: 이름을 계산해서 고른 메서드, 파일이나 환경에서 읽어 온 처리기, `eval`.
- 프레임워크가 대신 불러 주는 함수 가운데 일부. NestJS의 `useValue`로 등록한 객체의 함수나, 미들웨어가 `req.db`에 담아 GraphQL 리졸버가 부르는 함수가 그렇습니다. 부르는 코드가 하나도 보이지 않으면 그 인자를 확인할 곳으로 둡니다. 고정된 글을 넘기는 호출만 보이면 목록에 나오지 않습니다.
  - hapi의 `server.bind()`에 넘긴 객체의 함수, `express.request`나 `Koa.prototype`에 붙인 함수, 넘긴 뒤에 값을 채운 변수의 함수도 그렇습니다. 예를 들어 Apollo에 `context: () => ({ db })`를 넘기고 나중에 `db`를 채우면 고정된 글을 넘기는 호출만 보여 목록에서 빠질 수 있습니다.
  - TypeORM의 `getCustomRepository()`로 부른 함수는 목록에 나오지만 거른 곳(`low`)으로 분류될 수 있습니다.
- express-validator의 검사를 `run()`으로 직접 실행하면서, 검사 함수를 목록이나 표에서 골라 부르거나, 반복문을 `break`로 빠져나오거나, `catch` 다음으로 계속 가는 코드. 실행되지 않은 검사도 실행한 것으로 보므로 직접 읽으세요.
- `a || b`를 변수에 담아 두고 그 변수로 요청을 돌려보내는 코드(`const invalid = errors.length || req.fileValidationError; if (invalid) return …`). 앞에서 검사한 값도 먼저 볼 곳에 나올 수 있습니다. 조건을 `if` 안에 바로 쓰면 알아봅니다.
- 잘못된 값을 모은 목록을 객체나 배열에 담아 읽지 않은 코드에 넘기고(`report({ unknown })`), 그 뒤에 목록이 비었는지로 검사하는 코드. 그 코드가 목록을 비웠을 수 있는데도 거른 곳(`low`)으로 둡니다. 목록을 바로 넘기면(`report(unknown)`) 검사한 것으로 치지 않습니다.
- `await`를 빠뜨려 Promise를 그대로 검사하면서 필드 안의 필드를 보는 코드(`const r = parse(x); if (r.a?.error) return;`). 이런 검사는 아무것도 막지 못하는데 거른 곳(`low`)으로 둘 수 있습니다.
- `EXECUTE` 말고 다른 언어(PL/Python 등)로 쓴 저장 함수.
- 이름이 시험 파일인 파일. 다른 코드가 불러 쓰면 읽고, 빠뜨린 파일은 보고서에 적습니다.
- 1 MiB를 넘는 파일. 다만 읽은 파일이 불러 쓰면 따라갑니다.
- SQL도 데이터베이스 호출도 없고 그런 파일에 쓰이지도 않는 파일.

## 한도에 닿으면

아주 큰 패키지에서는 정해 둔 분석 단계 수를 다 쓸 수 있습니다. 그러면 보고서가 그 사실을 적습니다.

- `The SQL analysis used up its steps before it had followed every function, so places can be missing below.` 이 줄이 나오면 목록에 빠진 자리가 있을 수 있습니다. 더 작은 패키지를 골라 다시 검사하세요.
- `SQL text not followed to the end in: ...` 뒤에 적힌 파일은 끝까지 읽지 못했으니 직접 읽으세요. 1 MiB를 넘는 파일이 그렇고, SQL이 든 파일과 그것을 불러 쓰는 파일을 합쳐 24 MiB를 넘긴 뒤의 파일도 그렇습니다. 이유도 함께 적습니다. 이런 파일도 읽은 파일이 불러 쓰면 따라가므로, 그 파일의 자리가 목록에 함께 나올 수 있습니다. 크기는 글자 수로 셉니다.

끝까지 읽지 못한 파일에는 v0.33.0까지 쓰던 규칙을 그대로 적용합니다. 한도 너머의 값은 안전하다고 하지 않고 확인할 곳으로 둡니다.

분석 도중에 이 도구가 내부 오류를 내면 그 파일을 `internal_error`라는 이유로 적고 나머지를 계속 읽습니다. 그 보고서의 목록에는 거른 곳(`low`)이 없습니다. 읽지 못한 코드가 다른 파일에 무엇을 넘기는지 모르기 때문입니다. [이 도구가 내부 오류를 내면](scope.md#이-도구가-내부-오류를-내면)에 자세히 적었습니다.

목록의 원소를 하나씩 검사하는 `for...of` 반복문은 원소 12개까지만 하나씩 따라갑니다. 반복문이 겹치면 원소 수를 곱해서 셉니다. 12개를 넘으면 그 안에서 한 검사를 보지 못한 것으로 치므로, 바르게 검사한 값도 먼저 볼 곳에 남을 수 있습니다.

## JSON

`check --json`의 `sqlSites`에 있습니다.

| 이름 | 뜻 |
| --- | --- |
| `sites[]` | 자리마다 `file`, `line`, `endLine`, `level`, `control`, `value`(코드에 적힌 이름), `source`(요청의 어느 값인지), `origin`, `place`, `reason`, `through`(값이 거친 함수 가운데 읽지 못한 것), `note`, `kind`(아래), `runs`(실행하는 호출), `via`(거쳐 온 호출), `automaticEdit`(`apply`가 이 값을 매개변수로 바꾸는가), `raisedFrom`(내부 오류 때문에 `low`에서 올린 자리에만 있음) |
| `counts` | 단계마다의 수 |
| `calls` | 찾은 데이터베이스 호출 수와, 그 가운데 글이 고정된 호출 수 |
| `files` | 소스 파일 수와 분석한 파일 수, 빠뜨린 시험 파일, 읽지 못한 파일과 이유 |
| `complete`, `finished` | 모든 파일을 끝까지 읽었는가, 한도나 내부 오류에 걸리지 않고 끝났는가. 둘 다 걸렸으면 `usedUpSteps`가 더 있다 |

`kind`는 글이 어디로 가는지 알려 줍니다. `statement`는 문장을 통째로 실행하는 호출, `fragment`는 쿼리 빌더에 넘긴 문장 조각, `function`은 저장 함수의 `EXECUTE`, `text`는 실행하는 호출을 찾지 못한 글입니다.

`apply`가 고치는 호출과 고치지 않는 호출에 같은 값이 들어가면, `automaticEdit`가 참인 자리와 거짓인 자리로 나누어 적습니다.

## 보고서에 나오는 이름

SQL 글에 들어가는 식을 코드에 적힌 대로 보여 줍니다. 그래서 변수, 속성, 함수의 이름과 요청 값의 이름이 보고서에 나옵니다. 나머지 SQL 글은 싣지 않습니다.

그 식 안에 적힌 글자도 나옵니다. 24자까지는 그대로, 더 길면 앞의 21자와 `...`만 적습니다. 저장 함수에서 이 도구가 풀지 못한 식은 그 코드를 60자까지 적습니다. `req.body.password || 'letmein'`처럼 식에 적어 둔 짧은 비밀번호는 보고서에 남습니다.

보고서를 밖에 보내기 전에 이름과 이런 글자가 드러나도 되는지 확인하세요.
