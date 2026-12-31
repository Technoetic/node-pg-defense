# 조직 조건이 빠진 쿼리의 목록

`SELECT * FROM invoices WHERE id = $1`은 값을 매개변수로 넘겨서 SQL 인젝션이 아닙니다. 그런데 `invoices`에 `org_id`가 있고 `id`를 요청에서 받는다면, 번호만 바꿔 다른 회사의 청구서를 볼 수 있습니다. v0.36.0부터 `check`는 이런 자리를 찾아 따로 적습니다.

목록에 나온 자리는 **확인할 곳이고 경고가 아닙니다.** 경고 수와 종료 코드는 그대로이고, `--fail-on-warning`에도 걸리지 않습니다. **목록이 없다고 안전한 것도 아닙니다.** 찾은 자리가 없으면 보고서에 아무 말도 적지 않습니다.

## 읽는 법

```text
Rows picked by an id from the request, without the customer they belong to: 2 to check, not counted as warnings
  [20] Add the column to the condition, or see that an earlier check ties this id to the customer of the signed-in user
    src/invoices.js:5  reads invoices by req.params.id without org_id; src/invoices.js:9 names it
    src/invoices.js:13  deletes invoices by req.params.id without org_id; src/invoices.js:9 names it
```

첫 줄은 이런 뜻입니다. `src/invoices.js` 5행의 쿼리가 요청의 `req.params.id`로 `invoices`의 행을 고르는데 조건에 `org_id`가 없습니다. 같은 파일 9행의 쿼리는 `org_id`를 조건에 씁니다.

표에 그 열이 없고 다른 표를 거쳐야 주인을 알 수 있으면 `reads cards by req.params.id, and org_id of boards is not asked for`처럼 적습니다.

자리마다 다음을 확인하세요.

1. 그 앞의 코드가 이 번호를 로그인한 사용자의 조직과 견주는가. 견주면 넘어가도 됩니다.
2. 모든 고객이 함께 쓰는 표나, 서비스를 운영하는 직원만 쓰는 화면인가. 그렇다면 넘어가도 됩니다.
3. 둘 다 아니면 조건에 `AND org_id = $2`를 더하고 값은 세션에서 가져옵니다. `$2`를 이미 쓰고 있으면 다음 번호를 쓰고, 열이 다른 표에 있으면 그 표를 조인해 조건을 겁니다. 외부 서비스가 부르는 웹훅이면 조직 조건 대신 요청의 서명을 확인합니다. 요청에서 받은 조직 번호는 소속을 확인하기 전에는 쓰지 않습니다.

## 알리는 조건

아래를 모두 채운 자리만 적습니다.

- 웹 요청의 처리기에서, 앞에 놓인 미들웨어까지 모두 따라간 쿼리입니다.
- `SELECT`, `UPDATE`, `DELETE`, `INSERT ... SELECT`가 `params`, `query`, `body`에서 온 번호로 행을 고릅니다.
- 그 표나 그 표가 가리키는 표에 고객을 나타내는 열이 있습니다. `org_id`, `organization_id`, `tenant_id`, `workspace_id` 같은 이름은 그대로 알아봅니다. `company_id`처럼 다른 뜻일 수도 있는 이름은, 앱의 SQL이 그 열을 로그인한 사용자의 같은 이름의 값과 견줄 때만 고객의 열로 봅니다. 앱의 SQL이 이런 열을 로그인한 사용자의 값과 견주면, 주로 견준 열 이름 하나만 고객의 열로 봅니다. 열은 `.sql` 파일의 `CREATE TABLE`과 `ALTER TABLE`, 앱의 다른 쿼리에서 읽습니다.
- 같은 요청에서 실행된 다른 코드에 조직을 확인하는 흔적이 없습니다.

다음 가운데 하나라도 보이면 적지 않습니다.

| 흔적 | 예 |
| --- | --- |
| 같은 표나 같은 번호를 조직이나 로그인한 사용자와 함께 조회함 | `WHERE id = $1 AND org_id = $2`, `WHERE invoice_id = $1 AND user_id = $2` |
| 행의 조직이나 작성자를 코드에서 견줌 | `if (row.org_id !== req.user.orgId)` |
| 이름으로 보아 권한을 확인하는 함수를 부름 | `assertSameOrg()`, `canAccess()`, `authorize()` |
| 번호까지 서명한 링크를 확인함 | `verifyLink(req.params.id, expires, signature)` |
| 표에 행 수준 보안(RLS)이 켜져 있음 | `ALTER TABLE invoices ENABLE ROW LEVEL SECURITY` |
| 앱이 연결에 조직을 정해 주고, 어느 표에 RLS가 있는지는 파일에 없음 | `set_config('app.org_id', $1, true)` |
| 서비스를 운영하는 직원의 화면 | `/internal/...`, `superadmin` |
| 경로 이름으로 보아 외부 서비스나 예약 작업이 부름 | `/webhooks/...`, `/hooks/...`, `/cron/...` |
| 로그인을 묻지 않는 공개 경로 | `/public/...`, `/unsubscribe/...` |
| 모르는 사람은 알 수 없는 값이나 공개 표시가 조건에 있음 | `share_token = $2`, `is_public = true` |

이 가운데 이름만 보고 넘어간 것은 틀릴 수 있습니다. `authorize()`가 역할만 확인하고 조직은 보지 않아도 이 목록은 조용합니다.

## 찾지 못하는 것

- Prisma, Drizzle, Sequelize 같은 ORM의 메서드로 만든 쿼리. SQL 글로 적은 쿼리만 읽습니다.
- GraphQL 리졸버, tRPC 절차, 소켓과 큐의 처리기. 앞에서 무엇을 확인했는지 다 보이지 않아 적지 않습니다.
- 경로에서 받은 조직 번호를 소속 확인 없이 조건에 쓴 쿼리(`WHERE org_id = $1`에 `req.params.orgId`).
- `user_id`처럼 한 사람의 행을 가르는 열이 빠진 쿼리. 고객을 나타내는 열만 봅니다.
- 조건을 코드로 이어 붙인 쿼리, `OR`가 든 조건, 이름을 계산해서 정하는 표.
- 정책의 내용. RLS가 켜져 있으면 정책이 맞다고 보고 적지 않습니다. [19번과 26번 항목](controls.md)으로 따로 확인하세요.
- [SQL 글을 만드는 자리의 목록](sql-sites.md#따라가지-않는-것)이 따라가지 않는 코드. 한도에 닿아 끝까지 따라가지 못한 요청도 적지 않습니다.

얼마나 찾고 얼마나 잘못 알리는지 잰 값은 [측정 결과](measurements.md#조직-조건이-빠진-쿼리)에 있습니다.

## JSON과 SARIF

`check --json`의 `rowScope`에 있습니다.

| 이름 | 뜻 |
| --- | --- |
| `places[]` | 자리마다 `file`, `line`, `verb`(`select`, `update`, `delete`, `insert`), `table`, `column`(빠진 열), `through`(열이 다른 표에 있으면 그 표, 없으면 `null`), `value`(번호가 온 곳), `example`(그 열을 조건에 쓴 쿼리의 자리, 없으면 `null`), `control`(`20`) |
| `finished` | 한도 안에서 끝났는가. `false`이면 빠진 자리가 있을 수 있습니다. |

`--sarif`에는 `--all`을 함께 붙였을 때만 수준이 `note`인 결과로 들어갑니다. `diff`는 이 목록을 견주지 않습니다.

보고서에는 표와 열의 이름, 요청 값의 이름이 나옵니다. 나머지 SQL 글은 싣지 않습니다.
