# 무엇을 보고, 무엇을 보지 않나

`check`는 `--project`로 고른 패키지 하나의 파일을 읽습니다. 앱의 코드를 실행하지 않고, 데이터베이스나 네트워크에 연결하지 않습니다. 보지 않은 것은 보고서의 `INTERNAL ERROR`, `SQL text was followed`, `SQL text not followed`, `Not parsed`, `Skipped`, `Not read`로 시작하는 줄에 나옵니다.

네트워크에 연결하지 않는다는 데에는 Windows에서 예외가 하나 있습니다. 프로젝트와 함께 온 `.git`이 다른 컴퓨터의 파일을 가리키면 Git이 그 컴퓨터에 접속하고, Windows가 거기에 로그인할 수도 있습니다. 압축 파일로 받은 프로젝트는 하위 폴더에 든 것까지 `.git`을 모두 지운 복사본을 검사하세요. 자세한 내용은 [보안 정책의 Known limits](../SECURITY.md#known-limits)(영어)에 있습니다.

## 따라가지 않는 것

이 도구는 자기가 놓친 것을 알지 못하므로, 경고가 0건이어도 안전하다는 뜻이 아닙니다. SQL 글에 값이 들어가는 자리는 함수와 파일을 넘어 따라가 [목록](sql-sites.md)으로 보여 주지만, 다음은 사람이나 에이전트가 코드를 읽어야 합니다.

- **설치된 패키지와 저장소의 다른 패키지.** 거기서 돌아온 값은 어디서 왔는지 모른다고 적습니다. 다른 패키지에서 부르는 함수는 인자에 무엇이 들어오는지 모릅니다.
- **실행해야 이어지는 코드.** 이름을 계산해서 고른 메서드, 설정 파일에서 읽어 온 처리기, `eval` 같은 것입니다.
- **누가 어느 행을 볼 수 있나.** 조직 조건이 빠진 쿼리는 SQL 글로 적힌 것만 [목록](row-scope.md)으로 보여 줍니다. ORM의 메서드로 만든 쿼리와, 소속을 확인하지 않고 받은 조직 번호는 직접 읽어야 합니다.
- **SQL 글 말고 다른 항목.** 비밀번호, TLS, 역할, 버전 같은 항목은 규칙에 맞는 줄에만 경고가 붙습니다. TypeScript 파일에서는 이름으로 알아볼 수 있는 호출과 설정만 봅니다. JSX가 든 JavaScript 파일(`.jsx`)은 SQL 목록만 읽고 다른 규칙은 적용하지 못하며, 보고서에 그렇게 적습니다.
- **운영 중인 서버.** 파일에 적힌 설정만 봅니다. 실제 역할, 권한, 서버 설정은 서버에서 확인해야 합니다.

얼마나 찾고 얼마나 놓치는지 잰 값은 [측정 결과](measurements.md)에 있습니다.

## 검사할 수 있는 패키지

- `package.json`의 실행, 선택, 피어 의존성에 다음 가운데 하나가 있으면 PostgreSQL을 쓰는 패키지로 봅니다: `pg`, `postgres`, `pg-promise`, `slonik`, `@neondatabase/serverless`, `@prisma/adapter-pg`, `pg-native`, `@mikro-orm/postgresql`, `@sequelize/postgres`. Prisma 설정의 데이터소스가 PostgreSQL이어도 그렇습니다.
- 드라이버가 없어도 SQL 글을 만드는 코드가 있으면 `check`는 검사합니다. 여러 패키지로 나뉜 저장소의 공용 패키지가 그렇습니다. 보고서 첫 줄에 `PostgreSQL not confirmed`라고 적고, 자동으로 고치지 않습니다. 고칠 수 있는 꼴이 있으면 고치지 않은 이유를 보고서 끝에 적습니다. 이런 패키지에 `apply`를 쓰면 `MISSING_PG_EVIDENCE` 오류로 멈춥니다.
- 다른 데이터베이스의 드라이버(`mysql2` 등)만 있거나, 드라이버도 SQL 글도 없으면 `check`도 `MISSING_PG_EVIDENCE` 오류로 멈춥니다.
- 자체 `package.json`이 있는 하위 폴더는 다른 패키지로 보고 읽지 않습니다. 보고서에 이름이 나오니 따로 검사하세요.
- Git이 무시하는 폴더를 고르면 읽을 파일이 하나도 없어서 `NOTHING_TO_READ` 오류로 멈춥니다. 그 폴더에서 `git check-ignore -v package.json`을 실행하면 어느 규칙 때문인지 나옵니다.
- 자동 수정은 `pg`의 출처가 확실할 때만 합니다. [아래](#자동으로-고치는-조건)에 조건이 있습니다.

## 읽는 파일

- JavaScript, TypeScript, SQL, Prisma 소스
- `package.json`과 잠금 파일(`package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`)
- 경로 별칭이 든 `tsconfig.json`, `jsconfig.json`(`tsconfig.build.json` 같은 변형 포함)
- 컨테이너 설정: `Dockerfile`, `Dockerfile.<이름>`, `<이름>.Dockerfile`, `compose.yml`과 `docker-compose.yml`(`docker-compose.prod.yml` 같은 변형과 `.yaml` 포함)
- PostgreSQL과 풀러 설정: `postgresql.conf`, `postgresql.auto.conf`, `pg_hba.conf`, `pg_ident.conf`, `pgbouncer.ini`
- 앞단 서버와 암호 설정: `nginx*.conf`, `haproxy*.cfg`, `envoy*.yaml`, `openssl*.cnf`, `fipsmodule.cnf`, `sshd_config`, `ssh_config`, `ipsec.conf`, `strongswan.conf`, `swanctl.conf`, `named.conf`, `unbound.conf`
- 커밋된 libpq 클라이언트 파일(`.pgpass`, `pg_service.conf`, `.pg_service.conf`). 패키지 루트와 경로에 점(`.`)으로 시작하는 디렉터리가 없는 하위 디렉터리에서만 읽습니다. 값은 보고서에 싣지 않습니다.

Git 작업 폴더에서는 Git이 무시하는 파일을 읽지 않습니다. 앱 폴더와 그 위에 `.git`이 없고 환경 변수 `GIT_DIR`로만 저장소를 가리키면 Git을 쓰지 않는 폴더로 보고 무시 규칙도 따르지 않습니다. 이때는 `GIT_WORK_TREE`도 함께 주세요.

두 경우에는 `check`가 폴더를 직접 훑습니다. 그러면 Git이 무시하는 파일도 읽고, 그 사실과 이유를 보고서에 한 줄(`Git's ignore rules were not used`)로 적습니다.

- 검사할 폴더나 그 위의 폴더가 bare 저장소(작업 파일 없이 Git 기록만 두는 폴더)일 때
- 일부만 받은 저장소(partial clone)에 무시 규칙을 읽는 데 필요한 것이 빠져 있을 때. 이때 `apply`는 아무것도 고치지 않고 멈춥니다. 믿는 프로젝트라면 `git status`를 한 번 실행해 Git이 빠진 것을 받게 한 뒤 다시 실행하세요.

## 읽지 않는 파일

- 점으로 시작하는 폴더. `.github/workflows`, `.github/codeql`, `.semgrep`의 YAML과 JSON만 읽습니다. `.devcontainer/`, `.config/` 같은 나머지 폴더는 보고서의 `Not read` 줄에 이름이 나옵니다.
- `.env` 파일. 이름만 알려 주고 열지 않습니다.
- `node_modules`와, 빌드 결과나 받아 온 코드가 흔히 들어 있는 이름의 폴더: `dist`, `build`, `out`, `coverage`, `generated`, `target`, `vendor`, `bower_components`, `fixtures-private`. 대문자로 적었어도, **Git이 추적하는 폴더여도** 읽지 않습니다. 그때는 `Not read` 줄에 이름이 나옵니다.
- Git 작업 폴더에서는 하위 모듈(submodule)과 자기 `.git`이 있는 하위 폴더. SQL이 들어 있어도 읽지 않고 `Not read` 줄에 이름만 나옵니다. 따로 검사하세요.
- 심볼릭 링크(폴더를 가리키는 것도 포함), 압축된 JavaScript(`*.min.js`), TypeScript 선언 파일(`*.d.ts`)
- 4 MiB를 넘는 파일, UTF-8이 아닌 파일, 바이너리 파일. `Skipped` 줄에 이유와 함께 나옵니다.
- 권한이 없어 열지 못한 폴더, Git 목록에는 있지만 디스크에 없는 파일. 나머지는 그대로 검사하고 `Skipped` 줄에 나옵니다.

`Skipped`에 나온 것이 있으면 `--fail-on-incomplete`가 종료 코드 3으로 끝납니다. `Not read`에만 나온 것은 종료 코드를 바꾸지 않습니다.

그래서 앱의 코드가 `build`, `out`, `target`, `vendor` 같은 이름의 폴더에 있으면, 그 안에 인젝션이 있어도 `--fail-on-incomplete`와 `--fail-on-warning`이 모두 0으로 끝납니다. CI에서는 `Not read` 줄을 함께 보세요. 이름은 세 개까지 나오고 `--all`을 붙이면 모두 나옵니다. 그 코드도 검사하려면 폴더 이름을 바꾸거나, 이름을 바꾼 사본에서 `check`를 실행하세요.

파일이 15,000개를 넘거나 합이 64 MiB를 넘으면 검사를 멈춥니다. 더 작은 패키지를 고르세요.

## 자동으로 고치는 조건

`apply`는 아래를 모두 채운 쿼리만 고칩니다. 하나라도 어긋나면 그대로 두고 [목록](sql-sites.md)에 적습니다.

**패키지**

- `package.json`의 `dependencies`, `optionalDependencies`, `peerDependencies` 가운데 하나에 `pg`가 있고, npm 저장소에서 받는 것이어야 합니다. `workspace:`, `catalog:`, Git 주소, 다른 패키지를 가리키는 별칭(`npm:…`)이면 고치지 않습니다.
- `overrides`나 `resolutions`로 `pg`를 바꾸지 않아야 하고, 잠금 파일이 다른 폴더나 패치를 가리키지 않아야 합니다.
- 그 위의 폴더에 `package.json`, `pnpm-workspace.yaml`이나 잠금 파일이 없어야 합니다. 여러 패키지로 나뉜 저장소의 패키지는 그래서 고치지 않습니다.

**파일**

- 확장자가 `.js`, `.cjs`, `.mjs`여야 합니다. TypeScript와 JSX 파일은 고치지 않습니다.
- 읽기 전용 파일, 다른 이름으로도 연결된 파일(하드 링크), 보이지 않는 문자가 든 파일은 고치지 않습니다.
- 따옴표를 손으로 바꾸는 코드가 있으면 그 파일의 쿼리는 하나도 고치지 않습니다. `.replace`, `.replaceAll`, `.split`, `.join`을 쓰거나 `escape`, `quote`, `sanitize`가 든 이름이 있으면, SQL과 관계없는 코드여도 그렇게 봅니다.
- 어느 드라이버를 쓰는지 흐리는 코드가 있어도 그 파일의 쿼리는 하나도 고치지 않습니다. `eval`, 함수 안에서 부른 `require('pg')`, `require.main`, `pg.types.setTypeParser(…)`, 풀의 이름을 다른 변수에 다시 쓴 코드가 그렇습니다.

**풀**

- 그 파일이 `pg`에서 가져온 `Pool`이나 `Client`로, 함수 밖에서 `const`로 만들어야 합니다. 다른 파일에서 가져온 풀과 `pool.connect()`로 받은 클라이언트의 쿼리는 고치지 않습니다.
- 그 파일에서 풀을 `query`, `connect`, `end`로만 써야 합니다. 풀을 내보내거나(`module.exports = pool`), `pool.on(…)`처럼 다른 메서드를 부르거나, 다른 함수에 넘기면 그 파일의 쿼리는 하나도 고치지 않습니다. 쿼리를 실행하는 것이 그 풀인지 파일만 보고는 알 수 없기 때문입니다.
- 옵션은 없거나, 값이 글자, 숫자, `true`와 `false`, `null`, 변수 하나(`process.env.DATABASE_URL` 포함)로만 되어 있어야 합니다. `ssl: { … }`처럼 객체가 들었거나, `maxUses`처럼 이 도구가 모르는 옵션이 있거나, 옵션을 변수로 넘기면 고치지 않습니다.

**쿼리**

- 인자는 하나이고, 그 자리에 적은 템플릿 글자여야 합니다. `+`로 이은 글, 변수에 먼저 담은 글, `{ text: … }` 객체, 값 배열이나 콜백을 함께 넘긴 호출은 고치지 않습니다.
- `SELECT 열 FROM 표 WHERE 열 = '${값}'` 꼴이어야 합니다. 같은 꼴의 조건을 `AND`로 이어도 되고, 표에 `AS`로 별칭을 붙여도 됩니다. `OR`, `JOIN`, `ORDER BY`, `LIMIT`, `LIKE`, `>=`, `count(*)`, 값 자리에 상수가 적힌 조건이 있으면 고치지 않습니다. `INSERT`, `UPDATE`, `DELETE`도 고치지 않습니다.
- 값은 따옴표 안에 혼자 있어야 하고, `email`이나 `req.params.id`처럼 이름과 점으로만 되어 있어야 합니다. `id.trim()`, `a[0]`, `a?.b`, `a || b`는 고치지 않습니다.

## 고친 파일에서 남지 않는 것

`apply`와 `restore`는 새 내용을 임시 파일에 다 쓴 다음 원래 파일과 바꿔치기합니다. 쓰는 도중에 멈춰도 반만 쓴 파일이 남지 않습니다. `restore`는 내용을 바이트까지 되돌리지만, 파일에 붙은 다음 것은 `apply`에서 이미 없어지고 `restore`로도 돌아오지 않습니다.

- **Windows**: 그 파일에만 따로 준 권한은 없어지고 폴더의 권한을 물려받습니다. 숨김과 시스템 속성도 없어집니다.
- **macOS와 Linux**: 읽기, 쓰기, 실행 권한은 그대로 둡니다. 소유자, 그룹, ACL은 옮기지 않습니다.

이런 파일이 있으면 `apply` 전에 적어 두었다가 다시 설정하세요. Windows에서는 `icacls <파일>`과 `attrib <파일>`로 볼 수 있습니다.

## 버전을 견주는 범위

`package.json`에 정확한 버전으로 고정한 패키지, npm 잠금 파일(`package-lock.json`·`npm-shrinkwrap.json`), 컨테이너 설정의 이미지 태그를 기준표와 견줍니다. `latest`나 `postgres:16`처럼 판을 알 수 없는 태그는 그렇다고 알리지만, `node:22`와 `node:24`에는 아무 말도 하지 않습니다. 버전 범위는 견주지 않습니다. 예외는 OpenTelemetry DB 계측 패키지로, `^0.44.0`처럼 고쳐진 버전에 닿을 수 없는 범위도 보고합니다. `pnpm-lock.yaml`·`yarn.lock`도 고정된 버전 항목은 오프라인 기준표와 부분 대조하지만, 워크스페이스·패치·별칭·범위 해석을 모두 따라가지 않으므로 부분 검사(`unchecked_pnpm_or_yarn_lockfile`)로 표기합니다. pnpm과 Yarn을 쓰면 [OSV-Scanner 결과를 확인하는 방법](dependency-evidence.md)을 함께 쓰세요. 기준표는 검사할 때 인터넷에서 새로 받지 않습니다. 기준표 전체를 마지막으로 확인한 날짜는 JSON 보고서의 `advisoryVintage`에 있고, 몇몇 항목은 그 뒤에 확인한 것입니다.

## 12개 분류

| 분류 | 항목 | 보는 것 |
| --- | --- | --- |
| 1. SQL 값 바인딩 | 01–03 | 값을 SQL 글에 이어 붙인 자리, 준비된 문장, 풀러와 드라이버 설정 |
| 2. 안전한 데이터 접근 API | 04–06 | ORM과 쿼리 빌더, 원시 SQL을 받는 호출, SQL 이스케이프 함수 |
| 3. 입력 검증 | 07–09 | 받을 필드, 형식, 크기, 한 번에 여러 문장을 보내는 호출 |
| 4. 동적 SQL 처리 | 10–16 | 열 이름과 정렬 방향, 목록, 검색, JSON 경로, 세션 설정, 저장 함수 |
| 5. DB 권한과 피해 범위 | 17–21 | 런타임 역할, 상속 권한, 행 수준 보안, 테넌트 연결, 시간 제한 |
| 6. 배포 전 검증 | 22–26 | 스키마 대조, 린트, 데이터 흐름 검사, 회귀 시험, 실제 DB 시험 |
| 7. 운영 탐지와 유지관리 | 27–30 | 오류 응답과 로그, 감사, 쿼리 지문, 패키지와 서버의 알려진 취약 버전 |
| 8. 서버 기능과 권한 상승 경로 | 31–34 | 서버 파일과 프로그램 실행, 서버 밖에 닿는 확장, 위험한 역할 속성, `ALTER SYSTEM` |
| 9. 전송 암호화·인증·자격증명과 백업 경계 | 35–38 | 코드에 적힌 비밀번호, TLS 검증, 호스트 인증, 논리 복제와 덤프 |
| 10. 포스트퀀텀 암호(PQC) 전환과 암호 민첩성 | 39–69 | 하이브리드 키 교환, 인증서와 서명, 키 수명, 백업 암호화 |
| 11. 확장 공급망과 Node 런타임 경계 | 70–71 | PostgreSQL 확장의 출처와 버전, Node.js 권한 모델 |
| 12. PQC 실구현·키 무결성과 사이드채널 경계 | 72–73 | 이 저장소의 [암호 키트](pqc-kit.md)와 같은 구현이 지켜야 할 조건 |

항목마다 할 일과 확인 방법은 [73개 항목](controls.md)에 있습니다. 10번과 12번 분류(33개 항목)는 기본 보고서에서 한 줄로 접히고 `--pqc`를 붙이면 펼쳐집니다. 다만 이 항목들이 찾은 것 가운데 지금의 TLS나 암호 설정이 잘못됐다는 경고는 접지 않습니다.

35번은 연결 문자열과 컨테이너 설정의 비밀번호, 패키지 루트나 경로에 점(`.`)으로 시작하는 디렉터리가 없는 하위 디렉터리에 커밋된 `.pgpass`와 `pg_service.conf`, `package.json` 스크립트의 `PGPASSWORD`를 봅니다. 복제, 구독, `postgres_fdw`, dblink처럼 PostgreSQL 서버끼리 잇는 연결에 적힌 비밀번호도 봅니다. 36번은 `rejectUnauthorized: false`, 약한 `sslmode`, 그리고 node-postgres가 인식하지 못해 TLS 없이 연결하게 되는 `PGSSLMODE` 값을 봅니다. 서버끼리 잇는 연결의 약한 `sslmode`와, TLS 키를 파일로 남기는 `--tls-keylog`·`SSLKEYLOGFILE`도 봅니다. 무엇을 보고 무엇을 보지 않는지는 [규칙이 파일을 읽는 방법](controls.md#규칙이-파일을-읽는-방법)에 있습니다.

## 이 도구가 내부 오류를 내면

어떤 코드는 이 도구의 결함을 건드려 예상하지 못한 오류를 냅니다. 그런 오류는 하던 일만 멈추고, 보고서의 나머지는 그대로 나옵니다.

- 보고서 맨 위에 `INTERNAL ERROR`로 시작하는 줄과 파일 이름이 나옵니다. 그 파일은 끝까지 분석하지 못한 것이니 직접 읽으세요. 신고할 때 옮길 줄도 함께 나오는데, 오류의 종류와 이 도구 안의 위치만 있고 앱의 코드는 없습니다.
- `--json`에는 `internalErrors`가 생깁니다. 항목마다 `file`(패키지 전체를 한꺼번에 다루는 단계이면 `null`), `step`, `error`, `at`이 있고, 다른 파일에서 시작한 분석이 그 파일에서 멈췄으면 `startedIn`도 있습니다. 내부 오류가 없으면 이 이름 자체가 없습니다. `--sarif`에는 수준이 `error`인 도구 알림으로 들어갑니다. 두 형식에서는 같은 내용을 표준 오류로도 씁니다.
- `--fail-on-`으로 시작하는 옵션을 하나라도 붙였으면 종료 코드가 3입니다. 못 읽은 곳에 그 옵션이 찾는 것이 있을 수 있기 때문입니다. 붙이지 않으면 0입니다. `diff --fail-on-new-warning`도 뒤 보고서에 내부 오류가 있으면 3으로 끝납니다.
- SQL 글의 값은 파일을 넘어 따라가므로, 못 읽은 코드가 다른 파일의 자리에도 영향을 줍니다. 그래서 내부 오류가 SQL 목록을 만들다가 났으면 그 보고서는 어느 자리도 거른 곳(`low`)이라고 하지 않고 확인할 곳(`check`)으로 올립니다. 올린 자리에는 `raisedFrom: "low"`가 붙습니다. 호출 하나만 보는 예전 규칙도 모든 파일에 다시 적용하므로, 안전한 코드에 경고가 더 나올 수 있습니다.
- `apply`는 아무것도 고치지 않고 `FILE_NOT_ANALYSED` 오류(종료 코드 1)로 멈춥니다. 고친 자리를 검토할 때 견줄 보고서에 빈 곳이 있기 때문입니다.

파일 하나의 문제가 아닌 오류는 전처럼 종료 코드 1로 끝나고 보고서가 나오지 않습니다. 옵션이 틀렸거나, 폴더나 드라이버가 없거나, `package.json`과 lock 파일로 패키지를 알아보다가 난 오류, 다 모은 결과로 보고서를 만들다가 난 오류가 그렇습니다.

## 코드를 읽는 한도

SQL 글을 만드는 자리는 저장소에 든 Babel 파서로 JavaScript와 TypeScript를 읽어 찾습니다. 한도는 [목록의 설명](sql-sites.md#한도에-닿으면)에 있습니다. 나머지 규칙과 자동 수정은 저장소에 든 Acorn 파서로 JavaScript만 읽습니다([두 파서의 출처와 라이선스](../vendor/README.md)). 일부러 만든 거친 파일 때문에 검사가 끝없이 길어지지 않도록 Acorn을 쓸 때도 한도를 둡니다.

- 동시에 열린 함수나 블록이 128개, 동시에 열린 라벨·반복문·`switch`가 128개, 동시에 열린 클래스 본문이 32개를 넘는 파일은 읽지 않습니다.
- 글자당 16단계를 넘게 쓰는 파일도 읽다가 멈춥니다. 보통 코드는 글자당 1단계가 되지 않습니다.
- 정규식 리터럴의 안쪽 문법은 검사하지 않습니다.

읽지 못한 파일은 `Not parsed`로 세고, 이름으로 알아볼 수 있는 것만 봅니다. 자세한 근거는 [보안 정책](../SECURITY.md)에 있습니다.
