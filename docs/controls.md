# Node.js + PostgreSQL 방어 통제 38개

보고서는 분석기에 전달한 프로젝트 파일을 대상으로 각 통제의 적용 방법과 확인 방법을 반환한다. `evidence`에는 해당 위치를 열어 볼 수 있는 상대 경로, 1부터 시작하는 줄 번호, 고정된 짧은 설명만 담는다. 같은 파일의 같은 줄은 한 번만 표시하며, 각 통제에 최대 다섯 곳을 제공한다. 각 통제가 참고한 공식 문서·프로젝트·논문·보안 공지 목록은 [공개 참고 출처](references.md)에 정리했다.

## 결과 읽기

| `status` | 읽는 방법 |
| --- | --- |
| `candidate` | 변환기가 01번 통제에서 다룰 수 있는 변경을 찾았다. 디스크에 실제 반영된 수정 건수는 실행 결과에서 따로 확인한다. |
| `observed` | 분석 대상 줄에서 관련 API 또는 설정 표식을 발견했다. 코드를 열어 실제 동작을 대조한다. |
| `needs-review` | 편집기 또는 정적 분석기가 명시적으로 검토를 요청했거나 일치하는 소스 표식이 없다. 사용 중인 라이브러리·래퍼·기능 범위를 확인한다. |
| `external-evidence-required` | 운영 역할, 풀러·호스트 인증 설정, CI 또는 테스트 DB의 실효 결과가 필요하다. 정적 파일에 관련 선언을 발견해도 이 상태를 유지한다. |

한 통제의 여러 호출 가운데 일부만 자동 수정 후보여도 그 통제는 `candidate`로 표시될 수 있다. 변환기가 남긴 다른 검토 항목도 별도로 확인한다. 이 표식의 개수로 해당 서비스의 보안 수준을 산정할 수 없다. 통제 매칭은 원문 줄과 불가시·양방향 유니코드 제거 사본을 함께 대조하며, 주요 보안 통제에서는 내장 Acorn 파서 기반 JS/TS 주석 제거와 SQL `--`·`/* ... */` 주석 제거를 적용한다. `.sql`·`.prisma` 파일의 16–19·31–34·38번은 여러 줄 문장(최대 64 KiB 정규화 버퍼)까지 보조 검사한다. `.sql` 파일의 문장 단위 분석은 psql `COPY ... FROM stdin` 뒤의 데이터 블록(`\.` 줄까지)을 앞뒤 문장과 끊어 읽으므로, 블록 안의 따옴표·주석 시작(`/*`)·`$$`가 블록 뒤 문장을 가리지 않는다. 블록의 행은 건너뛰지 않고 그대로 문장 검사를 받는다. `COPY`가 실패하고 `ON_ERROR_STOP`이 꺼져 있으면 psql이 그 행을 SQL로 실행하기 때문이다. 06번의 동적 SQL 본문 판정은 내장 파서가 읽은 JavaScript 파일에서, 호출의 첫 인자로 직접 넘긴 템플릿 리터럴(식 포함)이나 `+` 연결만 본다. 변수·조건식·쿼리 객체를 거쳐 들어온 본문은 판정하지 않는다. `raw`와 pg-promise 쿼리 메서드 이름(`any`·`one`·`none`·`many`·`oneOrNone`·`manyOrNone`·`multi`·`result`)은 DB와 무관한 라이브러리도 쓰므로 수신자 이름으로 가른다. 수신자 이름의 한 단어가 `database`·`pg`·`pgp`·`knex`·`conn`·`connection`·`trx`·`tx`·`txn`·`transaction`이거나 `db`로 끝나면(`db`·`kdb`·`userDb`·`this.db`·`getDb()`) 그런 본문을 SQL 키워드가 없어도 보고하고, pg-promise 메서드에서는 호출식이 아닌 수신자의 이름이 소문자 `t` 또는 `task` 한 단어뿐일 때(`t1`·`_t`·`ctx.task`는 해당, `the_task`·`task()`는 아님)도 같게 본다. 단어는 camelCase 경계와 숫자·`_`·`$`에서 나누므로 `dbconn`·`pgpool` 같은 소문자 합성어는 한 단어로 읽고, 64자를 넘는 이름은 읽지 않는다. 이름은 멤버 체인의 마지막 속성만 읽으며(`knex.schema.raw`·`db.client.raw`의 수신자 이름은 `schema`·`client`), `$`로 시작하는 이름과 이름이 아닌 수신자(`(trx || knex)`·`dbs[tenant]`·`this`)는 해당하지 않는다. 이름만으로 가르므로 DB와 무관한 객체가 이런 이름을 쓰면 그 호출도 보고되며, 검토에서 걸러야 한다. 그 밖의 수신자(`client`·`pool`·`repo`·`emitter`·jQuery 객체 등)에서는 첫 인자의 고정 문자열에 스캐너가 정한 SQL 문·절 키워드(`SELECT`·`INSERT`·`UPDATE`·`DELETE`·`WITH`·`CREATE`·`ALTER`·`DROP`·`TRUNCATE`·`GRANT`·`REVOKE`·`CALL`·`COPY`·`EXPLAIN`·`VALUES`·`MERGE`·`FROM`·`WHERE`·`JOIN`·`ORDER BY`·`GROUP BY`·`RETURNING`·`LIMIT`·`INTO`·`SET`)가 있을 때만 보고한다. `AND`·`OR`·`OFFSET`·`HAVING`·`UNION`은 이 목록에 없으므로, 그런 수신자에 넘긴 조각은 보고하지 않을 수 있다. 키워드는 첫 인자를 직접 이루는 문자열 리터럴과 템플릿의 고정 부분에서 앞 4,096자까지만 찾는다. pg-promise 메서드를 값 인자 없이 부를 때는 `helpers.insert`·`update`·`values`·`sets`와 이스케이프하는 `as.*` 포매터 호출(`pgp`를 거치거나 `helpers`·`as`라는 이름의 바인딩)을 고정 문자열로 치므로, 동적 부분이 그런 호출뿐인 본문은 보고하지 않는다. 이 판정도 이름만 보므로 같은 이름을 쓰는 다른 객체와 구별하지 못한다. 이와 별개로, 이름에 `sql`·`prisma`·`knex`·`drizzle`·`kysely`·`slonik`이 들어간 수신자의 `raw`·`unsafe` 호출은 인자와 관계없이 이전 판부터 있던 Raw SQL 경계 표식으로 표시된다. 소스와 SQL 파일 밖에서는 `pg_hba.conf`·`pg_ident.conf`·`postgresql.conf`·`postgresql.auto.conf`·`pgbouncer.ini`·컨테이너 설정(`Dockerfile`·`Dockerfile.<이름>`·`<이름>.Dockerfile`·Compose 파일), 커밋된 libpq 클라이언트 파일(`.pgpass`·`pg_service.conf`·`.pg_service.conf`, 값은 보고하지 않음)과 `package.json` 스크립트의 `PGPASSWORD`도 점검한다. libpq 클라이언트 파일은 패키지 루트와 경로에 점(`.`)으로 시작하는 디렉터리가 없는 하위 디렉터리에서만 읽는다. 점으로 시작하는 디렉터리에서는 `.github/workflows`·`.github/codeql`·`.semgrep`의 YAML·JSON 파일만 읽으므로 `.devcontainer/` 같은 그 밖의 점 디렉터리 안 파일은 점검하지 않으며 건너뛴 파일 목록에도 나타나지 않는다. 30번의 오프라인 패치 하한은 `package.json`에 고정한 정확한 버전, npm 잠금 파일(`package-lock.json`·`npm-shrinkwrap.json`)과 컨테이너 설정의 이미지 태그에만 대조한다. `pnpm-lock.yaml`·`yarn.lock`은 버전 단서로만 표시하고 패치 하한과 대조하지 않는다. 그럼에도 문자열 조합이나 동적 생성 SQL 전체를 AST 수준으로 증명하지는 않으므로, 프로젝트 정책이 확인되지 않으면 기존 동작을 유지하고 미확인 조건과 시험에 필요한 입력을 보고한다. 특정 기능을 제공하지 않는 프로젝트는 담당자가 그 근거와 범위를 기록할 수 있다.

## 통제별 적용과 확인

| ID | 통제 | 처리 범위 | 적용할 일 | 확인할 결과 |
| --- | --- | --- | --- | --- |
| 01 | SQL 본문과 값 분리 | 제한적 자동 수정 | 확인된 pg 값 자리만 자동 수정한다. 나머지 호출은 SQL 본문과 값 배열을 분리할 수 있는지 실제 인자 타입을 점검한다. | 서로 다른 정상 입력 두 개로 호출해 SQL 본문의 동일성, 값 배열의 차이, 기대한 결과 행을 확인한다. |
| 02 | 준비된 문장 이름과 값 바인딩 | 코드 검토 | 반복 쿼리의 캐시 정책과 바인딩을 구분한다. 이름을 붙일 때 같은 이름을 쓰는 모든 SQL 본문을 대조한다. | 문장 이름 없이도 바인딩이 동작하는지 확인하고 이름을 사용하는 경우 두 풀 연결에서 재실행한다. |
| 03 | 풀러와 드라이버 설정 | 외부 증거 | 배포에 쓰는 풀러 종류·모드와 준비된 문장 지원 여부를 확인한 뒤 이에 맞는 드라이버 설정을 선택한다. | 서비스와 같은 풀러를 거치는 비운영 연결에서 두 값을 조회해 서버 바인딩과 연결 재사용 결과를 기록한다. |
| 04 | ORM과 쿼리 빌더의 값 API | 코드 검토 | 현재 PostgreSQL 방언에서 값과 구조를 받는 인자를 구별하고, 외부 값에는 해당 라이브러리의 값 API를 사용한다. | 같은 조건에 다른 값을 넘겨 SQL 템플릿과 값 배열을 대조한다. 클라이언트 치환 옵션도 함께 확인한다. |
| 05 | 고정 SQL과 타입 연결 | 코드 검토 | 반복·리포트 쿼리의 구조를 고정하고 입력과 결과 타입을 같은 변경에서 검토한다. 프로젝트가 채택한 생성기를 사용한다. | 테스트 스키마에서 타입을 다시 생성하고 빌드한 뒤 예상 열 이름과 NULL 허용 여부를 검증한다. |
| 06 | Raw SQL 호출 경계 | 코드 검토 | Raw SQL 호출마다 라이브러리와 인자의 역할을 확인한다. 필요한 호출은 검토한 모듈에 모으고 허용 경로의 소유자를 정한다. Knex의 raw·whereRaw 등 Raw 메서드와 pg-promise 쿼리 메서드에 넘기는 SQL 본문에는 값을 이어 붙이지 말고, Knex의 ? 바인딩(식별자는 ??)이나 pg-promise의 $1·이름 형식 변수(식별자는 :name 필터)로 전달한다. Sequelize의 replacements는 값을 이스케이프해 쿼리 전송 전에 SQL 본문에 넣고, bind 매개변수는 SQL 본문 밖에서 따로 DB에 보낸다. 이 도구는 replacements가 where·literal과 섞여 주입 경로가 된 CVE-2023-25813(6.19.1 미만)을 근거로 외부 값에 bind를 권한다. | 승인된 호출과 승인 경로 밖의 동일 호출을 정적 검사에 넣어 두 위치를 구분하는지 확인한다. |
| 07 | 허용 필드만 DTO로 전달 | 코드 검토 | 엔드포인트별로 허용할 필드를 정하고 검증한 값만 새 객체에 담아 ORM에 넘긴다. 미등록 필드 처리 정책도 정한다. | 허용 필드와 추가 필드를 함께 보냈을 때 실제 ORM 인자와 오류 응답이 문서화한 정책과 같은지 검사한다. |
| 08 | 런타임 타입과 형식 | 코드 검토 | HTTP·큐 등 입력 경계에서 ID·숫자·상태를 검사한다. 암묵적 숫자 변환이 배열·빈 문자열까지 수락하는지 살핀다. | 올바른 값은 보존되고 빈 문자열·배열·지원하지 않는 상태값은 DB 호출 전에 거절되는지 확인한다. |
| 09 | 입력 크기와 범위 | 코드 검토 | 서비스 계약과 비용에 맞춰 검색어 길이, 목록 개수와 페이지 크기의 상한을 정하고 DB 호출 전에 검사한다. | 빈 값, 상한과 같은 값, 상한보다 하나 큰 값을 넣어 결과 및 DB 호출 수를 확인한다. |
| 10 | 동적 식별자와 정렬 방향 | 코드 검토 | 외부 정렬 키·식별자·방향을 각 작업에서 허용한 SQL 상수에 매핑한다. 선택 가능한 열은 해당 주체의 권한에도 맞춰 정한다. | 등록된 키의 정렬 결과를 확인하고 미등록 키는 DB에 도달하기 전에 거절되는지 검사한다. |
| 11 | 목록과 대량 입력 | 코드 검토 | ID 타입과 빈 목록·NULL의 기존 의미를 확인한 뒤 ANY 배열이나 unnest를 적용한다. 열별 배치 배열은 길이도 검사한다. | 빈 목록·한 원소·중복·NULL의 결과를 기존 계약과 대조하고 길이가 다른 입력 배열을 거절하는지 검사한다. |
| 12 | 문자 검색과 패턴 검색 | 코드 검토 | 검색 UI에서 문자 검색과 패턴 검색 중 무엇을 제공하는지 정한다. 문자 검색은 %, _, 지정한 탈출 문자까지 처리한 값을 바인딩한다. | 샘플 상품 ‘50% 할인’과 ‘500원’을 두고 문자 검색 ‘50%’가 첫 상품만 반환하는지 확인한다. |
| 13 | JSON 경로와 비교값 | 코드 검토 | 클라이언트가 선택할 수 있는 JSON 필드·경로를 제한한다. 고정된 경로식과 비교값을 분리하고 필요한 값을 변수로 전달한다. | 비교값을 바꿔도 읽는 경로가 같고 허용 목록 밖의 필드는 거절되는지 샘플 JSON으로 확인한다. |
| 14 | 전문 검색의 문법 | 코드 검토 | UI가 제공할 단어·구문·웹 검색 문법과 사전을 정한 뒤 해당 tsquery 함수를 선택하고 검색어를 바인딩한다. | 지원 언어의 두 단어, 구문, 공백 검색에 대해 미리 지정한 문서 ID가 반환되는지 확인한다. |
| 15 | 트랜잭션 로컬 설정 | 코드 검토 | 요청 범위 설정은 같은 pg 클라이언트에서 BEGIN 뒤에 적용한다. set_config의 로컬 플래그와 오류 시 롤백·연결 처리를 점검한다. | 풀 크기 1인 테스트에서 커밋과 롤백 직후 각각 같은 연결을 다시 빌려 이전 요청의 테넌트 설정이 남는지 확인한다. |
| 16 | 저장 함수 내부의 동적 SQL | 코드 검토 | 필요한 식별자만 허용 목록과 %I로 조합하고 값은 EXECUTE의 USING에 넘긴다. DO 블록 본문의 동적 SQL에도 같은 규칙을 적용한다. 함수 소유자·search_path·실행 권한도 검토한다. SECURITY DEFINER 함수는 SET search_path를 신뢰 스키마와 마지막 pg_temp로 고정하고, 만든 트랜잭션 안에서 PUBLIC의 EXECUTE를 회수한다. | 미등록 이름 거절, 승인된 호출자의 결과 행, 같은 값에 대한 일관된 결과를 테스트 역할로 확인한다. |
| 17 | 스키마 소유자와 런타임 역할 | 외부 증거 | 마이그레이션·런타임·배치 역할을 구별하고 실제 접속 역할과 테이블 소유권을 대조한다. 필요한 작업별 권한을 확인한다. | 런타임 역할의 업무 조회는 성공하고 불필요한 스키마 변경은 거절되는지 격리된 DB에서 점검한다. 로그인할 수 있는 역할 가운데 VALID UNTIL이 지났거나 담당자가 없는 휴면 역할 수도 함께 기록한다. |
| 18 | 직접·상속 권한 점검 | 외부 증거 | 직접 권한과 역할 멤버십을 합쳐 스키마 생성, 서버 파일 접근, 프로그램 실행 등의 유효 권한을 점검한다. PUBLIC 기본 권한(public 스키마 CREATE, DB TEMPORARY·CONNECT, 함수 EXECUTE)의 회수 여부와 설정 매개변수 권한도 포함한다. SQL 파일의 GRANT ... TO PUBLIC, WITH GRANT OPTION, WITH ADMIN OPTION·ADMIN TRUE와 ALTER DEFAULT PRIVILEGES ... TO PUBLIC은 위반이 아닌 검토 신호로 표시되므로, 각 부여가 의도한 것인지 확인한다. | 배포와 동일한 역할의 실제 멤버십·ACL을 승인 목록과 대조하고 불필요한 권한은 마이그레이션 검토 대상으로 남긴다. PostgreSQL 19부터 pg_read_all_data·pg_write_all_data는 대형 객체도 읽고 쓴다는 점을 반영한다. |
| 19 | 행 수준 보안의 읽기와 쓰기 | 외부 증거 | 대상 테이블마다 USING과 WITH CHECK의 효과를 구분하고 항상 참(true)인 정책을 금지한다. 최상위 OR 분기에 true·1=1 같은 항상 참인 식이나, 인증되지 않은 세션에서 참이 되는 auth.uid()·auth.role()·auth.jwt()·current_setting(이름, true)의 IS NULL 분기를 두지 않는다. 소유자·BYPASSRLS·다른 역할의 정책까지 포함해 실제 역할을 확인한다. 런타임 역할이 소유한 RLS 테이블은 FORCE ROW LEVEL SECURITY를 켜고, RLS 테이블을 읽는 뷰는 PostgreSQL 15 이상에서 security_invoker = true로 만든다. 파티션 자식 테이블(PARTITION OF·ATTACH PARTITION)의 개별 RLS·직접 조회 권한과 테이블 RULE·NOT VALID 제약·ON CONFLICT DO UPDATE 경로도 함께 점검한다. | 테넌트 A의 읽기 및 쓰기와 다른 테넌트 쓰기에 대한 거절을 비소유자 서비스 역할로 확인한다. 마이너 업그레이드마다 INSERT ... ON CONFLICT(CVE-2026-120154), 역할 변경 뒤 계획 재사용, DROP OWNED를 이용한 과거 우회 경로가 거절되는지 재현한다. |
| 20 | 인증 결과와 테넌트 연결 | 코드 검토 | 테넌트 컨텍스트를 정할 때 인증된 주체의 멤버십을 검증한다. 공유 역할이 설정할 수 있는 값에 별도 인증 효력을 가정하지 않는다. | 동일 연결에서 A와 B가 차례로 요청할 때 각각 승인된 행만 보이며 미가입 테넌트 요청이 거절되는지 확인한다. |
| 21 | 쿼리·잠금·트랜잭션 제한 | 외부 증거 | 설치된 서버 버전과 서비스 지연 예산을 확인하고 역할별 문장·잠금·트랜잭션 제한을 정한다. 업무 배치 요구 사항을 반영한다. | 배포 역할의 유효 설정을 조회하고 격리된 테스트에서 정상 작업 성공, 기한 초과 취소와 연결 반환을 확인한다. |
| 22 | SQL과 실제 스키마 대조 | 외부 증거 | 현재 마이그레이션을 적용한 일회용 PostgreSQL과 쿼리 타입 검사를 CI에 연결한다. 검사 밖의 동적 쿼리 범위를 파악한다. | 검사에 포함한 쿼리의 열 이름·타입이 실제 스키마와 다른 테스트 변경에서 빌드가 실패하는지 확인한다. |
| 23 | 제한된 API 린트 | 코드 검토 | 각 ORM에서 구조를 받는 API를 식별해 린트 대상으로 지정한다. 승인된 모듈과 외부 모듈의 경계를 규칙에 반영한다. | 정상 바인딩 예제와 승인 경로 밖 호출 예제를 CI에서 실행해 실제로 로드된 규칙과 경고 위치를 대조한다. |
| 24 | 서비스별 데이터 흐름 검사 | 코드 검토 | 서비스 입력 지점, 쿼리 래퍼와 SQL 본문 인자 위치를 기존 데이터 흐름 분석기에 등록한다. 값 배열은 별도 인자로 모델링한다. | 정상 값 바인딩과 SQL 본문에 입력이 흐르는 자체 규칙 검증 예제를 대조하고 실제 분석 대상 파일을 기록한다. |
| 25 | 고정 SQL 회귀 검사 | 코드 검토 | 같은 함수를 서로 다른 정상 입력으로 호출해 모의 pg 클라이언트에 전달된 본문과 값 배열을 각각 비교한다. | 작은따옴표를 포함한 정상 이름과 평범한 이름을 넣어 두 SQL 본문이 같고 전달값과 기대 행이 각각 맞는지 확인한다. |
| 26 | 실제 PostgreSQL 통합 검사 | 외부 증거 | 비운영 PostgreSQL에 서비스 역할과 합성 행을 준비하고 실제 권한·RLS·연결 재사용을 검사한다. 접속 정보는 보고서에 넣지 않는다. | 허용·거절된 행 ID, 다른 테넌트 쓰기 결과, 커밋·롤백 후 같은 연결을 재사용한 결과를 독립적으로 확인한다. |
| 27 | 오류 응답과 로그 | 코드 검토 | 외부 오류 메시지를 제한하고 내부 기록·트레이스 속성에 허용한 요청 ID·SQLSTATE·쿼리 이름만 포함한다. 서비스별 민감 필드 기준을 적용한다. | 합성 오류와 트레이스를 만들고 응답·로그·스팬 속성 양쪽에서 SQL 본문·바인드 값·DB 계정·개인정보가 노출되지 않는지 확인한다. |
| 28 | 감사 범위와 보존 | 외부 증거 | 수집할 DB 작업, 열람 권한, 보존 기간 및 민감 정보 제외 기준을 운영 담당자와 정한다. 실제 로그 수집·삭제 경로를 대조한다. postgresql.conf·postgresql.auto.conf에서 log_connections·log_disconnections를 끄지 않고, 쿼리 트리를 서버 로그에 쓰는 debug_print_parse·debug_print_rewritten·debug_print_plan은 켜지 않는다. | 테스트 작업을 수행해 감사 저장소에서 찾을 수 있는지와 정한 보존 기간 및 접근 제한이 적용되는지 확인한다. 배포 서버에서 SHOW로 log_connections·log_disconnections가 켜져 있고 debug_print_parse·debug_print_rewritten·debug_print_plan이 꺼져 있는지도 조회한다. |
| 29 | 쿼리 지문과 배포 이력 | 외부 증거 | DB 버전·역할·배포 단위로 지문, 호출 수와 행 수의 기준을 정한다. 통계 초기화와 마이그레이션 시각도 함께 기록한다. | 새 지문에 대한 알림을 배포·통계 초기화 이력에 대조하고 담당자가 승인한 쿼리 변경과 연결할 수 있는지 확인한다. |
| 30 | 패키지·서버 패치 대조 | 외부 증거 | 잠금 파일 또는 설치 인벤토리의 정확한 버전, 서버·풀러의 실행 버전과 방언을 각 공급자의 보안 공지 수정 범위에 대조한다. 기본 검사는 package.json의 정확한 버전, package-lock.json·npm-shrinkwrap.json과 컨테이너 이미지 태그를 오프라인 패치 하한과 대조한다. 기본 검사는 pnpm-lock.yaml·yarn.lock을 내장 패치 하한과 대조하지 않는다. 별도 CI에서는 이 두 형식에 OSV 검사 증거를 사용할 수 있다. 범위 버전은 실제 설치 버전을 확인한다. | 해결한 패키지·버전·방언·공지(예: PgBouncer CVE-2026-107350, Drizzle CVE-2026-39356, Sequelize CVE-2026-30951, pg-promise CVE-2025-29744, PostgreSQL CVE-2026-120154)와 실제 배포본의 버전을 함께 기록한다. 범위 버전이나 패키지 이름만으로 완료 처리하지 않는다. 수정판 설치 뒤 보정 SQL을 실행해야 하는 공지(예: CVE-2024-4317)는 클러스터의 모든 DB와 template0·template1에서 실행했는지까지 확인하고, libpq를 쓰는 드라이버는 앱 호스트의 libpq 판도 대조한다. |
| 31 | 서버 파일·프로그램 실행 SQL | 코드 검토 | 앱·마이그레이션의 COPY ... PROGRAM, 서버 경로 COPY, 서버 파일 함수와 서버 측 lo_import·lo_export 호출을 없앤다. 파일 적재는 COPY ... FROM STDIN이나 클라이언트 쪽 처리로 바꾸고, 꼭 필요한 명령은 사용자 입력이 섞이지 않는 고정 문자열로 둔다. | 런타임 역할로 COPY ... TO PROGRAM, 서버 경로 COPY, pg_read_file 호출이 권한 오류로 거절되는지 일회용 DB에서 확인한다. |
| 32 | 확장 기능의 서버 밖 접근 | 코드 검토 | dblink·file_fdw·adminpack(PostgreSQL 16 이하)·postgres_fdw와 신뢰하지 않는 절차 언어(plperlu·plpython3u·pltclu)는 쓰는 곳과 근거를 승인 목록으로 관리하고, 쓰지 않으면 설치하지 않는다. 확장은 public 스키마 대신 전용 스키마에 설치한다. 사용자 매핑은 원격 접속이 필요한 역할마다 만들고 PUBLIC 매핑과 password_required 'false'를 쓰지 않는다. | 배포 DB의 pg_extension·pg_language 목록과 public 스키마 확장·PUBLIC 사용자 매핑 수를 승인 목록과 대조하고, 런타임 역할의 dblink_connect_u 호출이 거절되는지 확인한다. |
| 33 | 고위험 역할 속성과 사전 정의 역할 | 코드 검토 | 앱·배치·운영 역할의 SUPERUSER·BYPASSRLS·CREATEROLE·REPLICATION 속성과 pg_read_server_files·pg_write_server_files·pg_execute_server_program·pg_read_all_data·pg_write_all_data 부여마다 필요 근거를 남기고, 근거가 없으면 제거한다. 직접 부여와 상속을 합친 실제 접속 역할 기준으로 판단한다. | 배포 DB에서 rolsuper·rolbypassrls·rolcreaterole·rolreplication이 참인 로그인 역할과 위 사전 정의 역할의 실효 구성원 수를 승인 목록과 대조한다. 이름 대신 건수로 기록한다. |
| 34 | ALTER SYSTEM과 매개변수 권한 위임 | 코드 검토 | 앱 코드와 마이그레이션에서 ALTER SYSTEM을 쓰지 않는다. GRANT SET·ALTER SYSTEM ON PARAMETER는 위임할 설정을 승인 목록으로 정하고, archive_command·restore_command·ssl_passphrase_command처럼 서버가 명령으로 실행하는 설정과 shared_preload_libraries 등 라이브러리 적재 설정에는 주지 않는다. | 배포 DB에서 has_parameter_privilege()로 위임된 매개변수 권한을 승인 목록과 대조하고, 런타임 역할의 ALTER SYSTEM이 거절되는지 확인한다. |
| 35 | 하드코딩 DB 연결 문자열과 자격증명 | 코드 검토 | 소스 코드·SQL 파일·package.json 스크립트·Dockerfile·Compose 파일과 커밋된 .pgpass·pg_service.conf·.pg_service.conf에서 PostgreSQL 연결 문자열의 내장 비밀번호, POSTGRES_PASSWORD·PGPASSWORD 리터럴, CREATE·ALTER ROLE/USER의 비밀번호 리터럴과 미리 해시한 SCRAM·MD5 검증자, USER MAPPING OPTIONS와 dblink 연결 문자열의 비밀번호를 제거하고, 시크릿 저장소나 런타임 환경 변수, 저장소 밖의 비밀번호 파일로만 주입한다. 보고서에는 자격증명 값을 절대 기록하지 않는다. | 저장소와 배포 매니페스트에서 하드코딩된 DB 자격증명 건수가 0건인지 확인하고, 노출된 자격증명이 있었다면 즉시 회전한다. |
| 36 | 전송 TLS와 인증서 검증 | 코드 검토 | rejectUnauthorized: false, NODE_TLS_REJECT_UNAUTHORIZED=0, ssl: false(Sequelize v6는 node-postgres에 전달되지 않는 최상위 ssl이 아니라 dialectOptions.ssl: false, Sequelize v7(@sequelize/core)은 최상위 ssl: false), 연결 URI의 ssl=0·ssl=no-verify와 PGSSLMODE=disable·allow·no-verify(컨테이너 설정은 prefer 포함)를 제거하고, 서버·풀러의 TLS 비활성 설정을 켠다. 서버의 ssl_min_protocol_version은 TLSv1.2 이상으로 두고, ssl_ciphers는 PostgreSQL 기본값을 쓰거나 NULL·익명·export·LOW·MD5·RC4·단일 DES 암호군을 뺀다. pg v9 / pg-connection-string v3에서 sslmode=prefer·require·verify-ca의 검증이 약화되므로 연결 문자열에는 sslmode=verify-full을 명시한다. node-postgres는 연결 URI의 sslmode 키와 PGSSLMODE 값을 대소문자를 구분해 비교하고, 인식하지 못한 PGSSLMODE 값(대문자 표기나 verify_full 같은 오타 포함)은 무시해 코드가 ssl을 지정하지 않으면 TLS 없이 연결하므로 verify-full처럼 소문자로 정확히 쓴다. | 비운영 DB에서 pg_stat_ssl의 ssl=true와 TLS 버전·암호군을 확인하고, 자체 서명·호스트명 불일치 인증서가 거절되는지 검증한다. |
| 37 | 호스트 인증과 비밀번호 해시 | 외부 증거 | pg_hba.conf와 pgbouncer.ini에서 trust·password·md5 인증과 광역 CIDR(0.0.0.0/0, ::/0) 허용을 제거하고 hostssl + scram-sha-256 또는 cert로 제한한다. postgresql.conf·postgresql.auto.conf의 password_encryption은 scram-sha-256으로 고정한다. | 배포 서버의 pg_hba_file_rules와 SHOW password_encryption을 조회해 trust·md5 규칙 0건과 기존 MD5 해시 역할의 비밀번호 재설정을 확인한다. |
| 38 | 논리 복제 슬롯과 비신뢰 덤프 메타명령 | 코드 검토 | 논리 디코딩 슬롯 생성·호출과 REPLICATION 권한을 승인된 복제 역할로만 제한하고 PostgreSQL 18.6·17.11·16.15 이상(CVE-2026-6471)을 유지한다. 비신뢰 출처의 SQL 덤프는 실행 코드로 간주하고 \unrestrict·\! 같은 psql 메타명령을 차단하며 패치된 pg_dump·psql(CVE-2025-8714/8715, CVE-2026-18408)을 사용한다. | 비복제 런타임 역할의 논리 슬롯 생성이 거절되는지와 복원 절차에서 비신뢰 평문 덤프를 슈퍼유저 psql로 직접 실행하지 않는지 점검한다. |

19·26번의 [풀 연결 재사용 시험](rls-verification.md)은 합성 정책을 사용한다. 서비스 정책은 해당 서비스의 역할과 기대 결과를 넣어 별도로 검사한다. [JS·TS 비교 시험](ts-coverage.md)은 24번의 래퍼 인자 위치를 검증하고, 36번의 TLS 옵션을 포함한 고정 예제에서 버전별 탐지와 수동 검토 결과를 대조한다. 30번의 [잠금 파일과 libpq 증거 검사](dependency-evidence.md)는 별도 보고서를 생성한다.

## 분류별 번호

JSON 결과의 각 통제에는 숫자 `categoryId`와 한국어 분류명 `category`가 함께 들어 있다.

| 분류 ID | 분류명 | 통제 ID | 개수 |
| --- | --- | --- | ---: |
| 1 | SQL 값 바인딩 | 01–03 | 3 |
| 2 | 안전한 데이터 접근 API | 04–06 | 3 |
| 3 | 입력 검증 | 07–09 | 3 |
| 4 | 동적 SQL 처리 | 10–16 | 7 |
| 5 | DB 권한과 피해 범위 | 17–21 | 5 |
| 6 | 배포 전 검증 | 22–26 | 5 |
| 7 | 운영 탐지와 유지관리 | 27–30 | 4 |
| 8 | 서버 기능과 권한 상승 경로 | 31–34 | 4 |
| 9 | 전송 암호화·인증·자격증명과 백업 경계 | 35–38 | 4 |
