# Node PG Defense

**English:** This offline tool reads a Node.js and PostgreSQL application and lists the places where a value can change an SQL statement. [Read this page in English](README.en.md).

<p>
  <a href="https://github.com/Technoetic/node-pg-defense/releases/tag/v0.40.0"><img src="docs/art/badge-release.svg" alt="릴리스 v0.40.0"></a>
  <a href="package.json"><img src="docs/art/badge-node.svg" alt="Node.js 22.16.0 이상"></a>
  <a href="LICENSE"><img src="docs/art/badge-license.svg" alt="MIT 라이선스"></a>
</p>

Node.js와 PostgreSQL을 쓰는 앱의 코드를 읽어 SQL 인젝션과 데이터베이스 보안에서 살펴볼 곳을 알려 주는 오프라인 도구입니다. Claude Code, Codex, Antigravity의 플러그인이나 명령 한 줄로 쓰며, 외부 패키지 설치와 네트워크·DB 연결 없이 동작합니다([Windows에서 예외 하나](docs/scope.md)).

<!-- md-viz:start:example -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/example-check-apply-dark.svg">
  <img src="docs/art/example-check-apply.svg" width="640" alt="예제 앱 4개 파일을 check로 검사하고 단순 pg 쿼리 1건을 apply로 자동 수정하는 예시. src/people.js 4행은 먼저 볼 곳이고, apply가 WHERE email = $1과 값 배열로 고치면서 원본을 보관한다. src/orders.js 2행의 정렬 값 sort는 부르는 곳을 찾지 못해 확인할 곳으로 적힌다. src/db.js 2행의 rejectUnauthorized: false는 36번 TLS 경고다. 이미 $1로 분리된 src/orders.js 3행은 보고서에 나오지 않는다">
</picture>
<!-- md-viz:end:example -->

[English](README.en.md) · [빠른 시작](#start) · [하는 일](#하는-일) · [얼마나 찾나](#measured) · [플러그인 설치](#install) · [명령](#commands) · [문서](#docs) · [변경 기록](CHANGELOG.md)

<a name="start"></a>

## 빠른 시작

Node.js 22.16.0 이상과 Git이 필요합니다. `../my-service`를 앱의 `package.json`이 있는 폴더로 바꾸세요. `check`는 아무 파일도 바꾸지 않습니다.

1. 저장소의 v0.40.0 태그를 내려받고 폴더로 이동합니다.
2. 대상 앱에 `check`를 실행해 경고와 자동 수정 후보를 확인합니다.

```sh
git clone --branch v0.40.0 https://github.com/Technoetic/node-pg-defense.git
cd node-pg-defense
node scripts/pg-defense.cjs check --project "../my-service"
```

위 그림의 작은 예제 앱을 검사하면 아래 보고서가 나옵니다(보고서 문장은 영어).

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

`check`의 기본 보고서는 앱이 아무리 커도 10KB를 넘지 않습니다. 다 싣지 못하면 분류마다 남은 수와 모두 보는 명령을 적습니다. 대괄호 안의 숫자는 [73개 항목](docs/controls.md)의 번호입니다.

### 원하는 작업 바로 찾기

| 원하는 작업 | 사용할 명령·기능 |
| --- | --- |
| 변경 없이 보안 경고 확인 | [`check`](#commands) (`--all`, `--pqc`, `--json`, `--sarif`) |
| 값이 들어가는 자리를 먼저 볼 순서로 읽기 | [SQL 자리 목록](docs/sql-sites.md) |
| 단순 `pg` 조회 자동 수정·복구 | [`apply` · `restore`](#commands) · [자동 수정 조건](#자동으로-고치는-코드) |
| PR에서 새 경고만 차단 (CI) | [`diff --fail-on-new-warning`](#ci에서-쓰기) |
| 코딩 에이전트 플러그인 연결 | [`install.cjs`](#install) (Claude Code · Codex · Antigravity) |
| 탐지율·오탐 한계와 측정 수치 | [얼마나 찾나](#measured) · [보는 것과 보지 않는 것](docs/scope.md) |

## 하는 일

<!-- md-viz:start:architecture -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/architecture-dark.svg">
  <img src="docs/art/architecture.svg" width="640" alt="CLI·에이전트가 오프라인 엔진을 거쳐 로컬 파일만 읽고 수정. CLI · CI, 에이전트 플러그인 → node-pg-defense (오프라인): 73개 규칙 분석, SQL 자리 추적, 단순 pg 자동 수정 → 패키지·설정, 소스 코드">
</picture>
<!-- md-viz:end:architecture -->

- **SQL 글에 값이 들어가는 자리를 찾아 줍니다.** 요청이나 DB에서 온 값을 함수, 파일, TypeScript까지 따라가 SQL 글에 닿는 자리를 먼저 볼 순서로 늘어놓습니다. 값이 어디서 왔고 어디에 들어가는지 함께 적습니다. [읽는 법](docs/sql-sites.md)
- **조직 조건이 빠진 쿼리를 알려 줍니다.** 표에 `org_id`가 있는데 요청에서 받은 번호로만 행을 고르는 쿼리를 확인할 곳으로 적습니다. 경고로는 세지 않습니다. [읽는 법](docs/row-scope.md)
- **설정에서 살펴볼 곳을 알려 줍니다.** 12개 분류의 73개 항목에 맞는 줄을 경고로 보여 줍니다. 코드에 적힌 비밀번호, 꺼진 TLS 검증, 위험한 역할 권한 같은 것입니다.
- **알려진 취약 버전을 알려 줍니다.** 드라이버, ORM, PostgreSQL, PgBouncer, Node.js의 버전을 공지된 수정 판과 견줍니다.
- **한 가지 꼴의 쿼리를 고칩니다.** `pg`의 단순한 조회를 매개변수 쿼리로 바꾸고, 원본을 보관해 되돌릴 수 있게 합니다.

### 운영 기록과 요청 차단 점검

`readiness`는 익명화한 운영 기록에서 키 회수 시간, 경보 확인 시간, 복구 훈련 등 16개 운영 기준을 확인합니다. 기록이 없으면 미확인으로 표시합니다. `shield-replay`는 요청을 보내지 않고, 특정 경로에 접근한 사용자를 잠시 차단할 경우 정상 요청이 얼마나 영향을 받는지 계산합니다.

```sh
node scripts/pg-defense.cjs readiness --evidence docs/examples/readiness.json
node scripts/pg-defense.cjs shield-replay --evidence docs/examples/shield-replay.json
```

예제는 가상 자료입니다. [입력 형식과 선택형 Node.js 미들웨어](docs/operations.md)를 참고하세요. 앱에 자동으로 설치하거나 운영 정책을 바꾸지 않습니다.

개발판에서는 두 명령에 `--trust request.json --signature signature.json`을 함께 지정해 발행자의 **ML-DSA-65 서명**과 요청 기한을 확인할 수 있습니다. 검토자가 미리 확보한 공개키로 요청을 만듭니다. Node.js 24.8 이상과 호환되는 암호 제공자가 필요합니다. [서명 예제와 검증 범위](docs/operations.md#signed-operations)

## 하지 않는 일

- **안전하다고 판정하지 않습니다.** 경고는 살펴보라는 부탁입니다. 경고가 0건이어도 안전하다는 뜻이 아닙니다.
- **모든 길을 따라가지는 못합니다.** 설치된 패키지 안, 저장소의 다른 패키지, 실행해야 정해지는 호출은 따라가지 않습니다. 그 부분은 사람이나 에이전트가 읽어야 하고, 플러그인의 스킬이 에이전트에게 그 일을 시킵니다. [보는 것과 보지 않는 것](docs/scope.md)

<a name="measured"></a>

## 얼마나 찾나

취약한 코드 60건과 안전한 코드 60건은 이 도구를 만드는 데 참여하지 않은 AI 에이전트 네 개가 썼습니다. 공격이 통하는지는 PostgreSQL에서 실행해 확인했습니다. 이 도구의 분석기를 다 만들 때까지 열지 않고 두었다가 한 번만 쟀습니다. 그 뒤 공개 전 검토에서 나온 결함을 고치고 되풀이해도 사례마다 판정이 같았습니다.

<!-- md-viz:start:benchmark -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/benchmark-tools-dark.svg">
  <img src="docs/art/benchmark-tools.svg" width="640" alt="v0.34.0은 취약 58건을 찾고 안전 1건에 경고. PostgreSQL 18.7 검증 120건 · 취약은 높을수록, 안전은 낮을수록 좋음. node-pg-defense v0.34.0: 취약 60건 중 찾음 58, 안전 60건 중 경고 1; node-pg-defense v0.33.0: 취약 60건 중 찾음 34, 안전 60건 중 경고 51; CodeQL 2.27.7: 취약 60건 중 찾음 30, 안전 60건 중 경고 1; eslint-plugin-sonarjs 4.2.3: 취약 60건 중 찾음 14, 안전 60건 중 경고 9; semgrep 1.176.1: 취약 60건 중 찾음 2, 안전 60건 중 경고 2">
</picture>

<details><summary>도구별 측정 수치 보기</summary>

| 도구 | 취약 60건 중 찾음 | 안전 60건 중 경고 |
|:--|--:|--:|
| node-pg-defense v0.34.0 | 58 | 1 |
| node-pg-defense v0.33.0 | 34 | 51 |
| CodeQL 2.27.7 | 30 | 1 |
| eslint-plugin-sonarjs 4.2.3 | 14 | 9 |
| semgrep 1.176.1 | 2 | 2 |

</details>
<!-- md-viz:end:benchmark -->

v0.34.1의 판정은 120건 모두 v0.34.0과 같습니다. 사례와 정답(`measured.json`), 도구마다의 판정(`measured-results.json`)은 [`test/fixtures/detection/`](test/fixtures/detection/README.md#the-measured-cases)에 공개했습니다. 아래에 나오는 큰 앱과 거기에 심은 자리의 목록, 에이전트 세션의 기록은 공개하지 않았습니다.

- **강한 곳.** TypeScript의 취약 25건 중 24건을 찾았습니다. Prisma, TypeORM, Drizzle, Kysely, postgres.js의 취약 15건은 모두 찾았고, CodeQL은 여기서 하나도 찾지 못했습니다.
- **약한 곳.** 위의 사례는 짧은 코드입니다. 큰 앱에서는 더 많이 틀립니다. 소스 파일이 1,269개인 앱에 심은 24곳 중 18곳을 먼저 볼 곳으로, 5곳을 확인할 곳으로 알렸고, 1곳은 그 줄이 아니라 값이 거쳐 가는 도우미 함수의 줄을 알렸습니다. 안전한 자리 12곳 중 2곳에도 경고했습니다. 공개된 취약점 10건 중 9건의 자리가 목록에 나왔지만, 그 가운데 7건은 경고가 아니라 "확인할 곳"이었습니다.
- **그 큰 앱에서 큰 모델에는 도움이 거의 없었고, 스킬 이름을 적어 부탁한 작은 모델에는 도움이 됐습니다.** v0.34.0의 공개 전 판으로 재니, 24곳 가운데 Opus 5.6은 플러그인 없이 22곳, 있을 때 22~23곳을 찾았습니다. Haiku 5.5는 없을 때 14~15곳, 스킬 이름을 적어 부탁했을 때 18~20곳을 찾았습니다. 인젝션이 16곳인 작은 앱에서는 두 모델 모두 플러그인 없이도 16곳을 다 막았습니다(v0.31.0으로 잰 값).
- **자동 수정.** 정상 입력 6,912쌍에서 고치기 전과 후가 같았습니다. 다만 그 가운데 4,080쌍은 값이 열의 형식에 맞지 않아 양쪽이 같은 오류를 낸 경우입니다. 고칠 수 있는 꼴이 좁아서, 공개 앱을 검사한 보고서 15개에는 고칠 곳이 하나도 없었습니다.

CodeQL은 SQL 말고 다른 종류의 취약점도 찾습니다. 함께 쓰세요. 재는 방법과 나머지 값은 [측정 결과](docs/measurements.md)에 있습니다.

<a name="install"></a>

## 플러그인 설치

쓰는 프로그램에 맞는 한 줄만 실행하세요. 플러그인을 등록할 뿐이고 앱은 고치지 않습니다.

```sh
node scripts/install.cjs --host claude --no-apply
node scripts/install.cjs --host codex --no-apply
node scripts/install.cjs --host agy --no-apply
```

등록하면서 앱의 쿼리도 고치려면 `--no-apply` 대신 `--project`로 앱 폴더를 적습니다. 둘을 함께 적으면 등록하고, 앱에서 고칠 곳은 보여 주기만 합니다.

> [!IMPORTANT]
> 아래 명령은 플러그인을 등록하고, 이어서 `--project`로 고른 앱을 **자동으로 고칩니다**. 앱의 변경을 먼저 커밋하세요.

```sh
node scripts/install.cjs --host claude --project "../my-service"
node scripts/install.cjs --host codex --project "../my-service"
node scripts/install.cjs --host agy --project "../my-service"
```

여기에 `--start-agent`를 붙이면 등록이 끝난 뒤 앱 폴더에서 에이전트가 바로 시작합니다. Claude Code와 Codex는 등록한 플러그인 폴더를 계속 읽으므로 그 폴더를 지우거나 옮기지 마세요. 새 판으로 올리기, 설치된 판 확인, 지우기는 [올리기와 지우기](docs/upgrade.md)에 있습니다.

설치한 뒤에는 앱 폴더에서 아래 이름으로 부탁합니다. 예: “이 프로젝트에서 SQL 인젝션이 있는 곳을 찾아 줘. 고치지는 말고 근거와 함께 알려 줘.” Haiku 5.5는 v0.31.0으로 재 본 네 번 모두 스킬을 스스로 부르지 않았으므로, 작은 모델에서 쓰려면 이름을 함께 적으세요.

| 프로그램 | 스킬 이름 |
| --- | --- |
| Claude Code | `/node-pg-defense:node-pg-defense` |
| Codex | `$node-pg-defense:node-pg-defense` |
| Antigravity | `/node-pg-defense` |

<a name="commands"></a>

## 명령

```mermaid
flowchart TD
    A["check (읽기 전용)"] --> B["보고서 (10KB 이하 · JSON · SARIF)"]
    B --> C["--fail-on-… 옵션의 종료 코드<br>3 불완전 → 4 경고 → 2 후보 → 0"]
    B --> D["diff --fail-on-new-warning<br>새 경고가 있으면 종료 코드 4"]
    A --> E["apply (커밋 후 실행)"]
    E --> F["사전 검사 통과 시<br>.node-pg-defense/ 원본 백업 후 수정"]
    F --> G["restore<br>사후 수정 없으면 마지막 apply 복구"]
```

| 명령 | 하는 일 |
| --- | --- |
| `check` | 검사하고 보고합니다. 아무것도 바꾸지 않습니다. |
| `apply` | 자동 수정을 적용합니다. 원본은 앱의 `.node-pg-defense/`에 보관합니다. 읽기 전용이거나 하드 링크가 있는 파일은 건드리지 않고 이름을 알립니다. |
| `restore` | 마지막 `apply`를 되돌립니다. 그 뒤에 고친 파일이 하나라도 있으면 그 이름을 모두 알리고 아무 파일도 바꾸지 않습니다. v0.34.0 이하로 고친 것을 되돌릴 때는 `--own-history`를 붙입니다. 프로젝트를 복사하거나 다른 디스크로 옮긴 뒤에는 그 전에 고친 것을 되돌리지 못합니다([자세히](docs/upgrade.md#코드를-고치기-전에-커밋하세요)). |
| `diff` | `check --json` 보고서 두 개를 견줍니다. |

```sh
node scripts/pg-defense.cjs check --project "../my-service" --all
node scripts/pg-defense.cjs apply --project "../my-service"
node scripts/pg-defense.cjs restore --project "../my-service"
node scripts/pg-defense.cjs diff --before before.json --after after.json
```

<details><summary>옵션과 파일 속성 주의사항 보기</summary>

- `check`에는 `--all`(경고 전부와 항목 목록), `--pqc`(양자내성암호 항목 포함), `--json`(전체 자료), `--sarif`(코드 검사 화면용 SARIF 2.1.0)를 붙일 수 있습니다.
- `apply`와 `restore`는 파일을 새로 써서 바꿔 넣습니다. Windows에서는 그 파일에만 따로 준 권한과 숨김·시스템 속성이, macOS와 Linux에서는 소유자·그룹·ACL이 남지 않습니다([자세히](docs/scope.md#고친-파일에서-남지-않는-것)).

</details>

### CI에서 쓰기

| 옵션 | 종료 코드 | 언제 |
| --- | ---: | --- |
| `--fail-on-incomplete` | 3 | 고른 파일 가운데 건너뛰거나 분석하지 못한 것이 있을 때. TypeScript 파일이나 `pnpm-lock.yaml`, `yarn.lock`이 있으면 늘 여기에 걸립니다. 이름이 `build`, `out`, `target`, `vendor` 등인 폴더는 Git이 추적해도 읽지 않는데, 그런 폴더에는 걸리지 않습니다. 보고서의 `Not read` 줄에서 확인하세요([읽지 않는 파일](docs/scope.md#읽지-않는-파일)). |
| `--fail-on-warning` | 4 | 경고가 있을 때. 자동으로 고칠 수 있는 곳도 경고입니다. |
| `--fail-on-candidate` | 2 | 자동 수정 후보가 있을 때 |
| `diff --fail-on-new-warning` | 4 | 앞 보고서에 없던 경고가 있을 때 |

여러 개를 붙이면 위에 있는 것이 먼저입니다. 오류는 1, 나머지는 0입니다. 이 도구가 내부 오류를 내면 `check`는 못 읽은 파일이나 못 만든 부분을 보고서 맨 위에 적고 나머지 결과를 보여 줍니다. 이때 위의 옵션을 하나라도 붙였으면 3으로 끝나고, 붙이지 않았으면 0이니 `INTERNAL ERROR` 줄이 있는지 보세요([자세히](docs/scope.md#이-도구가-내부-오류를-내면)). 종료 코드 0은 안전하다는 뜻이 아니라 고른 조건에 걸리지 않았다는 뜻입니다. 이미 경고가 많은 앱에서는 `diff --fail-on-new-warning`부터 쓰세요. [CI 예제와 비교 방법](docs/report-comparison.md)

## 자동으로 고치는 코드

```js
// 고치기 전
pool.query(`SELECT id FROM people WHERE email = '${email}'`);

// 고친 뒤
pool.query("SELECT id FROM people WHERE email = $1", [`${email}`]);
```

아래를 모두 채운 쿼리만 고칩니다. 나머지는 그대로 두고 목록에 단계대로 적습니다. 그 가운데 먼저 볼 곳만 경고입니다.

- **쿼리.** JavaScript 파일에서 인자 하나로 넘긴 단순한 `SELECT`. 값이 등호로 비교되는 자리여야 하고, 조건은 `AND`로 여러 개 이을 수 있습니다.
- **풀을 만든 곳.** 그 파일이 직접 만든 `pg`의 `Pool`이나 `Client`. `new Pool()`의 옵션은 없거나, 값이 글자, 숫자, `true`와 `false`, 변수 하나(`process.env.DATABASE_URL` 포함)로만 되어 있어야 합니다. `ssl: { … }`처럼 객체가 들었거나, `maxUses`처럼 이 도구가 모르는 옵션이 있거나, 옵션을 변수로 넘겼으면 고치지 않습니다.
- **풀을 쓰는 방법.** 그 파일에서 `query`, `connect`, `end`로만 쓴 풀. 풀을 내보내거나(`module.exports = pool`), `pool.on(…)`처럼 다른 메서드를 부르거나, 다른 함수에 넘긴 파일에서는 쿼리를 하나도 고치지 않습니다.
- **파일.** 따옴표를 손으로 바꾸는 코드가 없는 파일. `.replace(…)`를 부르거나 `escape`가 든 이름을 쓰는 파일의 쿼리는 고치지 않습니다.

풀을 한 파일에서 만들어 다른 파일로 내보내는 앱의 쿼리는 그래서 고치지 않습니다. [조건 전체](docs/scope.md#자동으로-고치는-조건)

> [!WARNING]
> 값의 따옴표를 다른 곳에서 이미 겹쳐 두었다면(`'` → `''`) 고친 뒤 `O'Brien` 같은 값을 찾지 못합니다. `apply`의 보고서가 고친 줄을 맨 앞에 알려 주니, 그 줄마다 값이 어디서 왔는지 확인하세요.

<a name="docs"></a>

## 문서

| 알고 싶은 것 | 문서 |
| --- | --- |
| SQL 자리 목록 읽기 | [SQL 글을 만드는 자리의 목록](docs/sql-sites.md) |
| 다른 고객의 행을 볼 수 있는 쿼리 찾기 | [조직 조건이 빠진 쿼리의 목록](docs/row-scope.md) |
| 무엇을 읽고 무엇을 읽지 않나 | [보는 것과 보지 않는 것](docs/scope.md) |
| 항목마다 할 일과 확인 방법 | [73개 항목](docs/controls.md) |
| CI에 넣기, 두 보고서 견주기 | [보고서 비교](docs/report-comparison.md) |
| 올리기, 설치된 판 확인, 지우기 | [올리기와 지우기](docs/upgrade.md) |
| 내려받은 파일이 진짜인지 확인하기 | [릴리스 서명](docs/release-signing.md) |
| pnpm과 Yarn 잠금 파일의 취약 버전 | [의존성 증거](docs/dependency-evidence.md) |
| 행 수준 보안을 실제 DB에서 시험하기 | [RLS 시험](docs/rls-verification.md) |
| 세 프로그램에서 설치와 복구 확인하기 | [호스트 시험](docs/host-verification.md) |
| 같은 코드의 JavaScript와 TypeScript 결과 차이 | [JS·TS 비교](docs/ts-coverage.md) |
| 감사 기록 남기기, 서명한 증거 확인하기 | [감사 규약](docs/security-audit-protocol.md) · [증거 파일](docs/evidence-file-verification.md) · [일회용 승인](docs/evidence-admission.md) |
| 규칙의 근거가 된 공식 문서와 공지 | [참고 출처](docs/references.md) |

### 양자내성암호(PQC)

73개 항목 가운데 33개는 양자내성암호로 옮겨 가는 일에 관한 것입니다. 대부분의 앱에는 아직 해당하지 않으므로 기본 보고서에서는 한 줄로 접고, `--pqc`를 붙이면 펼칩니다. 이 항목들이 찾는 것 가운데 고정된 논스, TLS 1.0, `sslmode: 'prefer'`처럼 양자컴퓨터와 상관없이 지금 문제인 것은 접지 않고 보통 경고로 냅니다. PostgreSQL 18과 양자내성 TLS로 실제로 연결되는지는 [연결 시험](docs/postgres-pqc-tls.md)으로, Node.js 런타임과 암호 시험 벡터는 [PQC 검증](docs/pqc-verification.md)으로 확인합니다.

`lib/pqc-kit.cjs`의 [암호 키트](docs/pqc-kit.md)는 **외부 암호 전문가의 감사를 받지 않았습니다.** 쓰기 전에 문서의 한계를 읽으세요.

## 시험과 기여

모든 변경은 Windows, macOS, Linux와 Node.js 두 판에서 시험합니다([검증 기록](https://github.com/Technoetic/node-pg-defense/actions/workflows/verify.yml)). 저장소에서 직접 돌리려면 `npm test`를 실행하세요. 놓친 취약점이나 틀린 경고를 알리는 방법은 [기여 안내](CONTRIBUTING.md)에, 이 도구의 취약점을 알리는 방법은 [보안 정책](SECURITY.md)에 있습니다.

<!-- md-viz:start:repo-tree -->
<details><summary>저장소 구조 보기</summary>

- [`.agents/`](.agents)
  - [`plugins/`](.agents/plugins)
- [`.claude-plugin/`](.claude-plugin): Claude Code 플러그인·마켓플레이스 매니페스트
  - [`marketplace.json`](.claude-plugin/marketplace.json)
  - [`plugin.json`](.claude-plugin/plugin.json)
- [`.codex-plugin/`](.codex-plugin): Codex 플러그인 매니페스트
  - [`plugin.json`](.codex-plugin/plugin.json)
- [`.github/`](.github)
  - [`workflows/`](.github/workflows)
- [`docs/`](docs): 범위, 73개 항목, 측정 결과, CI·업그레이드·PQC 문서
  - [`art/`](docs/art): README·문서용 라이트/다크 SVG와 배지
  - [`releases/`](docs/releases)
- [`lib/`](lib): 정적 분석기, 73개 규칙, 자동 수정기, PQC 키트
  - [`sites/`](lib/sites): SQL 글에 들어가는 값을 함수와 파일을 넘어 따라가는 부분
- [`scripts/`](scripts): CLI 진입점(pg-defense·install)과 검증·릴리스 스크립트
  - [`fixtures/`](scripts/fixtures)
  - [`ts-coverage/`](scripts/ts-coverage)
  - [`accept-evidence.cjs`](scripts/accept-evidence.cjs)
  - [`check-doc-parity.cjs`](scripts/check-doc-parity.cjs): 문서·코드·플래그·항목 수 일치 검증
  - [`crosscheck-circl.cjs`](scripts/crosscheck-circl.cjs)
  - [`crosscheck-mldsa.cjs`](scripts/crosscheck-mldsa.cjs)
  - [`crosscheck-mlkem.cjs`](scripts/crosscheck-mlkem.cjs)
  - [`dependency-evidence.cjs`](scripts/dependency-evidence.cjs)
  - [`fitInventory.cjs`](scripts/fitInventory.cjs)
  - [`fitInventory.sh`](scripts/fitInventory.sh)
  - [`install-host.cjs`](scripts/install-host.cjs)
  - [`install.cjs`](scripts/install.cjs): Claude Code·Codex·Antigravity 플러그인 등록기
  - [`pg-defense.cjs`](scripts/pg-defense.cjs): check·apply·restore·diff 메인 CLI
  - [`release-workflow.sh`](scripts/release-workflow.sh)
  - [`release.cjs`](scripts/release.cjs)
  - [`verify-evidence.cjs`](scripts/verify-evidence.cjs)
  - [`verify-hosts.cjs`](scripts/verify-hosts.cjs): 세 호스트 CLI 설치·재검사·복구 검증
  - [`verify-postgres-pqc.cjs`](scripts/verify-postgres-pqc.cjs): PostgreSQL 18 하이브리드 PQC TLS 연결 시험
  - [`verify-postgres.cjs`](scripts/verify-postgres.cjs): 일회용 PostgreSQL 자동 수정 전후 결과 대조
  - [`verify-pqc.cjs`](scripts/verify-pqc.cjs): PQC 런타임·KAT·루프백 TLS 검증
  - [`verify-rls.cjs`](scripts/verify-rls.cjs): 풀 연결 재사용 행 수준 보안(RLS) 시험
- [`skills/`](skills): 에이전트 호스트용 스킬 안내 문서
  - [`node-pg-defense/`](skills/node-pg-defense)
- [`test/`](test): 단위·안전장치·문서 일치·회귀 시험 (npm test)
- [`vendor/`](vendor): 내장 Acorn·Babel 파서와 PQC 시험 벡터(외부 의존성 0개)
- [`.gitattributes`](.gitattributes)
- [`.gitignore`](.gitignore)
- [`CHANGELOG.md`](CHANGELOG.md)
- [`CONTRIBUTING.md`](CONTRIBUTING.md)
- [`LICENSE`](LICENSE)
- [`package.json`](package.json)
- [`plugin.json`](plugin.json): Antigravity 플러그인 매니페스트
- [`README.en.md`](README.en.md)
- [`README.md`](README.md)
- [`SECURITY.md`](SECURITY.md)

</details>
<!-- md-viz:end:repo-tree -->

[MIT 라이선스](LICENSE) · [함께 든 Acorn과 Babel 파서의 출처와 라이선스](vendor/README.md)
