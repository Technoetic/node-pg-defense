# Node PG Defense

**Node.js + PostgreSQL 프로젝트의 SQL 인젝션 방어를 리팩터링하는 Antigravity CLI(agy)·Claude Code·Codex 플러그인입니다.** 기존 소스에서 확인 가능한 단순 `pg` 조회는 설치 명령이 바로 고칩니다. 에이전트는 같은 프로젝트에서 7개 분류의 30개 항목을 검토하고, 기존 정책과 테스트로 뒷받침되는 변경을 이어서 적용합니다.

**30은 점검 항목 수입니다.** 결정적 자동 변환은 **01번의 일부**를 담당합니다. 예를 들어 테넌트 A가 B의 자료를 볼 수 있는지, 감사 로그를 얼마나 오래 보관해야 하는지는 업무 정책과 실제 역할을 확인해야 합니다. 보고서에는 수정한 파일, 관찰한 위치, 확인에 필요한 증거가 각각 표시됩니다. [30개 항목과 확인 방법](docs/controls.md)

## 설치하고 적용하기

Node.js 22.16.0 이상, Git, 사용할 호스트의 CLI를 준비합니다. 에이전트 대화에는 해당 호스트의 정상 로그인 또는 모델 설정을 사용합니다. 플러그인의 분석·변환기는 필요한 파서를 포함해 로컬에서 동작합니다.

플러그인과 대상 앱을 서로 다른 디렉터리에 둡니다. 아래 예에서 `../my-service`는 **기존 앱의 package.json이 있는 폴더**입니다.

```sh
git clone --branch v0.1.0 https://github.com/Technoetic/node-pg-defense.git
cd node-pg-defense
```

사용하는 호스트의 명령 **한 줄**을 실행합니다.

| 호스트 | 설치 + 자동 변환 + 대화형 리팩터링 |
|---|---|
| Antigravity CLI | `node scripts/install.cjs --host agy --project "../my-service" --start-agent` |
| Claude Code | `node scripts/install.cjs --host claude --project "../my-service" --start-agent` |
| Codex | `node scripts/install.cjs --host codex --project "../my-service" --start-agent` |

이 명령은 먼저 대상이 Node.js + PostgreSQL 패키지인지 확인합니다. 그런 다음 **선택한 호스트에 등록 → 적용 가능한 코드 변환과 원본 보관 → 대상 폴더에서 해당 호스트의 대화형 세션 시작** 순서로 실행됩니다. 마지막 단계에서 호스트의 일반 권한 설정이 적용됩니다. `--start-agent`를 생략하면 등록과 결정적 변환까지 수행합니다. 직접 마켓플레이스에서 등록한 경우에는 아래 스킬을 대상 앱에서 호출해야 리팩터링이 시작됩니다. 로컬 마켓플레이스에서 향후 업데이트할 수 있도록 설치에 사용한 플러그인 폴더를 보관하세요.

| 이미 설치한 호스트 | 대상 프로젝트에서 호출 |
|---|---|
| agy | `/node-pg-defense` 또는 설치된 스킬 이름으로 요청 |
| Claude Code | `/node-pg-defense:node-pg-defense` |
| Codex | `$node-pg-defense:node-pg-defense` |

예를 들어 “이 프로젝트의 30개 항목을 검토하고, 기존 테스트로 확인할 수 있는 변경을 적용해 줘. 운영 증거가 필요한 항목은 따로 표시해 줘”라고 요청할 수 있습니다.

## 바뀌는 코드

예를 들어 공식 `pg` 패키지에서 이 파일이 직접 생성한 `Pool`이 있고, 호출자가 가공 전 이메일을 넘긴다고 가정합니다. 단순 `SELECT`의 동등 비교에서 문자열 전체가 보간 값이면 다음 호출로 변환합니다.

```js
// 변경 전
pool.query(`SELECT id FROM people WHERE email = '${email}'`);

// 변경 후
pool.query("SELECT id FROM people WHERE email = $1", [`${email}`]);
```

값 배열의 템플릿은 기존 JavaScript 보간의 문자열 변환과 평가 횟수를 보존합니다. 같은 코드를 다시 적용하면 추가 수정은 0건입니다. 따옴표를 포함하는 일반 이름, 정상 이름, 존재하지 않는 이름을 실제 PostgreSQL의 기준 쿼리와 대조하는 검증기도 포함합니다.

### 적용 범위

- **직접 변환** — JS·CJS·ESM에서 출처가 확인되는 `pg.Pool`·`pg.Client`, 한 인자의 템플릿 호출, 고정된 단순 SELECT와 전체 값 자리의 동등 비교. 여러 비교는 `AND`로 연결할 수 있습니다. 비표준 클라이언트 설정, SQL 이스케이프 흔적, 출처를 확정할 수 없는 호출은 검토 대상으로 둡니다.
- **에이전트가 근거를 확인한 뒤 적용** — TypeScript·JSX, 조직의 쿼리 래퍼, PostgreSQL용 ORM, 정렬 허용 목록, JSON 검색, 세션 설정, 저장 함수, 원시 SQL 사용 규칙, 회귀 테스트. 다른 모듈이 미리 SQL 인용한 값, 커스텀 드라이버, 서버 문자열 설정도 확인 대상입니다. 자동 변환은 일반 PostgreSQL 문자열 설정과 가공 전 값을 전제로 합니다.
- **실제 증거로 확인** — 풀러 모드, 역할 상속, RLS 읽기·쓰기, 시간 제한, 감사 설정, 배포된 패키지·DB 패치 상태. 운영 권한이나 데이터베이스 상태를 바꾸려면 별도로 대상과 권한을 정합니다.

패키지는 실행·선택·피어 의존성에 표준 PostgreSQL 드라이버가 있거나 Prisma 데이터소스가 PostgreSQL로 지정돼 있어야 합니다. 중첩된 다른 Node 패키지는 따로 점검합니다. 상위 워크스페이스·드라이버 재정의 등으로 `pg`의 출처를 확정하기 어려운 패키지는 에이전트 검토 경로를 사용합니다. TS 및 분석할 수 없는 소스는 보고서에 남깁니다.

## 먼저 미리 보거나 되돌리기

다음 명령은 플러그인 폴더에서 실행합니다. 엔진은 대상 앱의 실행 코드·설정 모듈을 로드하거나 DB에 연결하지 않습니다.

```sh
node scripts/pg-defense.cjs check --project "../my-service" --json
node scripts/pg-defense.cjs apply --project "../my-service" --json
node scripts/pg-defense.cjs restore --project "../my-service" --json
```

`check`는 파일을 변경하지 않습니다. CI에는 `check --project "../my-service" --fail-on-candidate`를 쓸 수 있습니다. 종료 코드 2는 지원하는 자동 수정 후보가 있다는 뜻이며, 0은 해당 후보가 발견되지 않았다는 뜻입니다. 실행 오류는 1입니다. `--json`의 `summary.appliedEdits`는 이번 실행이 실제로 반영한 수이고, `controls`의 증거는 수정 전 스캔 시점 기준입니다. 변경 뒤 현재 상태는 `check`로 다시 확인합니다.

`apply`는 대상 앱의 `.node-pg-defense/` 아래에 원본과 해시를 로컬 보관합니다. `restore`는 가장 최근 복구 대상의 결정적 변환을 되돌립니다. 사용자가 같은 파일을 추가 편집한 경우 충돌을 알리고 그 내용을 보존합니다. 에이전트가 대화 중 따로 편집한 파일은 앱의 버전 관리로 추적하세요. 실행이 중단돼 `writer.lock`이 남았다면 잠금에 기록된 호스트·PID의 프로세스가 완전히 종료됐는지 먼저 확인하세요. 종료가 확인된 경우 잠금 파일만 치운 뒤 `restore`를 실행합니다.

스캔은 선택한 패키지의 JS·TS·SQL·Prisma 소스, 패키지·잠금 파일 및 선별된 CI·DB 구성 파일을 대상으로 합니다. Git 작업 트리에서는 Git의 무시 규칙을 따릅니다. 링크·빌드 결과·의존성 디렉터리는 건너뜁니다. 4 MiB가 넘는 개별 파일은 건너뛰고, 전체 스캔 예산 64 MiB 또는 대상 15,000파일을 넘으면 더 작은 패키지를 선택해야 합니다. 런타임을 재정의하는 다른 모듈과 배포 환경의 실제 권한은 코드 스캔만으로 확정할 수 없습니다.

## 검증과 라이선스

```sh
node --test
node scripts/verify-postgres.cjs --help
```

두 번째 명령은 별도 일회용 PostgreSQL에서 검증하는 방법을 안내합니다. 검증 시 사용할 DB와 테스트 드라이버를 명시해야 하며 세션 임시 테이블을 사용합니다. [MIT 라이선스](LICENSE) · [포함된 Acorn 파서의 출처와 라이선스](vendor/README.md)
